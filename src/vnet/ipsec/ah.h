/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#ifndef __AH_H__
#define __AH_H__

#include <vnet/ip/ip.h>
#include <vnet/ipsec/ipsec.h>

#define ah_encrypt_errors(_)                                                                       \
  _ (I, PACKETS, RX_PKTS, "AH pkts received")                                                      \
  _ (E, PACKETS, CRYPTO_ENGINE_ERROR, "crypto engine error (packet dropped)")                      \
  _ (E, PACKETS, SEQ_CYCLED, "sequence number cycled (packet dropped)")

VLIB_NODE_COUNTERS_ENUM (AH_ENCRYPT_ERROR, ah_encrypt_errors);

#define ah_decrypt_errors(_)                                                                       \
  _ (I, PACKETS, RX_PKTS, "AH pkts received")                                                      \
  _ (E, PACKETS, DECRYPTION_FAILED, "AH decryption failed")                                        \
  _ (E, PACKETS, INTEG_ERROR, "Integrity check failed")                                            \
  _ (E, PACKETS, NO_TAIL_SPACE, "not enough buffer tail space (dropped)")                          \
  _ (E, PACKETS, DROP_FRAGMENTS, "IP fragments drop")                                              \
  _ (E, PACKETS, REPLAY, "SA replayed packet")                                                     \
  _ (E, PACKETS, MALFORMED, "AH header malformed, packet dropped")

VLIB_NODE_COUNTERS_ENUM (AH_DECRYPT_ERROR, ah_decrypt_errors);

typedef struct
{
  unsigned char nexthdr;
  unsigned char hdrlen;
  unsigned short reserved;
  unsigned int spi;
  unsigned int seq_no;
  unsigned char auth_data[0];
} ah_header_t;


typedef CLIB_PACKED (struct {
  ip4_header_t ip4;
  ah_header_t ah;
}) ip4_and_ah_header_t;

typedef CLIB_PACKED (struct {
  ip6_header_t ip6;
  ah_header_t ah;
}) ip6_and_ah_header_t;

always_inline u32
ah_encrypt_err_to_sa_err (u32 err)
{
  switch (err)
    {
    case AH_ENCRYPT_ERROR_CRYPTO_ENGINE_ERROR:
      return IPSEC_SA_ERROR_CRYPTO_ENGINE_ERROR;
    case AH_ENCRYPT_ERROR_SEQ_CYCLED:
      return IPSEC_SA_ERROR_SEQ_CYCLED;
    }
  return ~0;
}

always_inline u32
ah_decrypt_err_to_sa_err (u32 err)
{
  switch (err)
    {
    case AH_DECRYPT_ERROR_DECRYPTION_FAILED:
      return IPSEC_SA_ERROR_DECRYPTION_FAILED;
    case AH_DECRYPT_ERROR_INTEG_ERROR:
      return IPSEC_SA_ERROR_INTEG_ERROR;
    case AH_DECRYPT_ERROR_NO_TAIL_SPACE:
      return IPSEC_SA_ERROR_NO_TAIL_SPACE;
    case AH_DECRYPT_ERROR_DROP_FRAGMENTS:
      return IPSEC_SA_ERROR_DROP_FRAGMENTS;
    case AH_DECRYPT_ERROR_REPLAY:
      return IPSEC_SA_ERROR_REPLAY;
    }
  return ~0;
}

always_inline void
ah_encrypt_set_next_index (vlib_buffer_t *b, vlib_node_runtime_t *node,
			   clib_thread_index_t thread_index, u32 err,
			   u16 index, u16 *nexts, u16 drop_next, u32 sa_index)
{
  ipsec_set_next_index (b, node, thread_index, err,
			ah_encrypt_err_to_sa_err (err), index, nexts,
			drop_next, sa_index);
}

always_inline void
ah_decrypt_set_next_index (vlib_buffer_t *b, vlib_node_runtime_t *node,
			   clib_thread_index_t thread_index, u32 err,
			   u16 index, u16 *nexts, u16 drop_next, u32 sa_index)
{
  ipsec_set_next_index (b, node, thread_index, err,
			ah_decrypt_err_to_sa_err (err), index, nexts,
			drop_next, sa_index);
}

always_inline u8
ah_calc_icv_padding_len (u8 icv_size, int is_ipv6)
{
  ASSERT (0 == is_ipv6 || 1 == is_ipv6);
  const u8 req_multiple = 4 + 4 * is_ipv6;	// 4 for ipv4, 8 for ipv6
  const u8 total_size = sizeof (ah_header_t) + icv_size;
  return (req_multiple - total_size % req_multiple) % req_multiple;
}

#endif /* __AH_H__ */
