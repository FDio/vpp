/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_uet_native_udp_h
#define included_uet_native_udp_h

#include <string.h>
#include <vppinfra/clib.h>
#include <vppinfra/crc32.h>

#define UET_NATIVE_UDP_PORT    49150
#define UET_NATIVE_IP_PROTOCOL 253

/* zero[power][nibble][value] advances a four-bit slice of the CRC32C
 * state by 2^power zero bytes. The 16 powers cover the IP length field. */
typedef struct
{
  u32 zero[16][8][16];
} uet_native_udp_crc_t;

static_always_inline u32
uet_udp_crc_update (u32 initial, const u8 *data, u32 length)
{
#ifdef clib_crc32c_uses_intrinsics
  return clib_crc32c_with_init ((u8 *) data, length, initial);
#else
  return _clib_crc32c (initial, data, length);
#endif
}

static_always_inline u32
uet_udp_matrix_times (const u32 *matrix, u32 value)
{
  u32 result = 0;
  while (value)
    {
      u32 bit = __builtin_ctz (value);
      result ^= matrix[bit];
      value &= value - 1;
    }
  return result;
}

static inline void
uet_native_udp_crc_init (uet_native_udp_crc_t *state)
{
  u32 basis[32], next[32];
  const u8 zero = 0;
  for (u32 bit = 0; bit < 32; bit++)
    basis[bit] = uet_udp_crc_update (1U << bit, &zero, 1);
  for (u32 power = 0; power < 16; power++)
    {
      for (u32 nibble = 0; nibble < 8; nibble++)
	for (u32 value = 0; value < 16; value++)
	  state->zero[power][nibble][value] = uet_udp_matrix_times (basis, value << (4 * nibble));
      /* Square the transform for the next power of two. */
      for (u32 bit = 0; bit < 32; bit++)
	next[bit] = uet_udp_matrix_times (basis, basis[bit]);
      memcpy (basis, next, sizeof (basis));
    }
}

static_always_inline u32
uet_udp_crc_shift (const uet_native_udp_crc_t *state, u32 delta, u32 length)
{
  while (length)
    {
      u32 power = __builtin_ctz (length);
      const u32 (*row)[16] = state->zero[power];
      u32 value = 0;
      for (u32 n = 0; n < 8; n++)
	value ^= row[n][(delta >> (4 * n)) & 15];
      delta = value;
      length &= length - 1;
    }
  return delta;
}

static_always_inline u16
uet_udp_get16 (const u8 *p)
{
  return ((u16) p[0] << 8) | p[1];
}

static_always_inline void
uet_udp_put16 (u8 *p, u16 value)
{
  p[0] = value >> 8;
  p[1] = value;
}

static_always_inline u16
uet_udp_ip4_checksum (const u8 *ip)
{
  u32 sum = 0;
  for (u32 offset = 0; offset < 20; offset += 2)
    sum += uet_udp_get16 (ip + offset);
  sum = (sum & 65535) + (sum >> 16);
  sum = (sum & 65535) + (sum >> 16);
  return ~sum;
}

/* packet is a contiguous, exclusively owned IP buffer. Encapsulation needs
 * four writable bytes immediately before it. PDS/payload and the CRC address
 * never move. RX Ethernet metadata is adjusted by the VPP wrapper below.
 * Returns zero on malformed/unsupported input without modifying the packet.
 * TSS, IP options/extensions, fragments and packets above wire_mtu are outside
 * this initial unencrypted PDS experiment. */
static_always_inline int
uet_native_udp_convert (const uet_native_udp_crc_t *state, u8 **packet, u32 *length, u32 headroom,
			u32 wire_mtu, int encapsulate)
{
  u8 *old = *packet;
  u32 old_length = *length;
  if (old_length < 20)
    return 0;
  int ip4 = (old[0] >> 4) == 4;
  u32 header = ip4 ? 20 : 40;
  u32 old_l4 = encapsulate ? 4 : 8;
  u32 new_l4 = encapsulate ? 8 : 4;
  u32 address = ip4 ? 12 : 8;
  u32 protocol = ip4 ? 9 : 6;
  u32 new_length = encapsulate ? old_length + 4 : old_length - 4;
  if ((!ip4 && old[0] >> 4 != 6) || old_length < header + old_l4 + 2 + 4 || old_length > 65535 ||
      (encapsulate && headroom < 4) || (encapsulate ? new_length : old_length) > wire_mtu ||
      old[protocol] != (encapsulate ? UET_NATIVE_IP_PROTOCOL : 17))
    return 0;
  if (ip4)
    {
      if (old[0] != 0x45 || uet_udp_get16 (old + 2) != old_length ||
	  (uet_udp_get16 (old + 6) & 0x3fff) || uet_udp_ip4_checksum (old))
	return 0;
    }
  else if (uet_udp_get16 (old + 4) != old_length - header)
    return 0;
  if (!encapsulate && (uet_udp_get16 (old + header + 2) != UET_NATIVE_UDP_PORT ||
		       uet_udp_get16 (old + header + 4) != old_length - header))
    return 0;
  u32 type = old[header + old_l4] >> 3;
  if (type < 2 || type > 14)
    return 0;

  u16 entropy = uet_udp_get16 (old + header);
  u32 tail_length = old_length - header - old_l4 - 4;
  u32 old_prefix = uet_udp_crc_update (~0U, old + address, header - address + old_l4);
  u8 *trailer = old + old_length - 4;
  u32 original_crc;
  memcpy (&original_crc, trailer, 4);
  u8 *ip = old + (encapsulate ? -4 : 4);
  memmove (ip, old, header);
  uet_udp_put16 (ip + header, entropy);
  if (encapsulate)
    {
      uet_udp_put16 (ip + header + 2, UET_NATIVE_UDP_PORT);
      uet_udp_put16 (ip + header + 4, new_length - header);
      uet_udp_put16 (ip + header + 6, 0);
    }
  else
    uet_udp_put16 (ip + header + 2, 0);
  ip[protocol] = encapsulate ? 17 : UET_NATIVE_IP_PROTOCOL;
  if (ip4)
    {
      uet_udp_put16 (ip + 2, new_length);
      uet_udp_put16 (ip + 10, 0);
      uet_udp_put16 (ip + 10, uet_udp_ip4_checksum (ip));
    }
  else
    uet_udp_put16 (ip + 4, new_length - header);
  u32 new_prefix = uet_udp_crc_update (~0U, ip + address, header - address + new_l4);
  u32 new_crc = original_crc ^ uet_udp_crc_shift (state, old_prefix ^ new_prefix, tail_length);
  memcpy (trailer, &new_crc, 4);
  *packet = ip;
  *length = new_length;
  return 1;
}

#ifndef UET_NATIVE_UDP_PACKET_TEST
#include <vlib/vlib.h>
#include <vnet/buffer.h>
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  u64 tx, rx, tx_errors, rx_errors;
  u16 last_tx_source, last_rx_source;
} uet_native_udp_worker_t;

typedef struct
{
  uet_native_udp_crc_t crc;
  uet_native_udp_worker_t *workers;
  u32 enabled, wire_mtu;
} uet_native_udp_main_t;

extern uet_native_udp_main_t uet_native_udp_main;
static_always_inline int
uet_native_udp_tx (vlib_main_t *vm, vlib_buffer_t *b)
{
  uet_native_udp_worker_t *w = uet_native_udp_main.workers + vm->thread_index;
  u8 *ip = vlib_buffer_get_current (b);
  u32 length = b->current_length;
  if ((b->flags & VLIB_BUFFER_NEXT_PRESENT) || b->ref_count != 1 ||
      !uet_native_udp_convert (&uet_native_udp_main.crc, &ip, &length,
			       VLIB_BUFFER_PRE_DATA_SIZE + b->current_data,
			       uet_native_udp_main.wire_mtu, 1))
    {
      w->tx_errors++;
      return 0;
    }
  w->last_tx_source = uet_udp_get16 (ip + ((ip[0] >> 4) == 4 ? 20 : 40));
  b->current_data = ip - b->data;
  b->current_length = length;
  vnet_buffer (b)->l3_hdr_offset = b->current_data;
  w->tx++;
  return 1;
}

static_always_inline int
uet_native_udp_rx (vlib_main_t *vm, vlib_buffer_t *b)
{
  uet_native_udp_worker_t *w = uet_native_udp_main.workers + vm->thread_index;
  i16 l3 = vnet_buffer (b)->l3_hdr_offset;
  i16 l2 = vnet_buffer (b)->l2_hdr_offset;
  u8 *ip = b->data + l3;
  u8 *end = vlib_buffer_get_current (b) + b->current_length;
  /* The borrowed-frame shim expects Ethernet immediately before IP. Keep it
   * that way by moving only the L2 header, not the payload. Reject VLAN/chains
   * in this initial experiment rather than falling back to a payload copy. */
  if (!(b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID) || l3 - l2 != 14 ||
      l2 < -VLIB_BUFFER_PRE_DATA_SIZE || ip >= end || (uword) (end - ip) < 6 ||
      (b->flags & VLIB_BUFFER_NEXT_PRESENT) || b->ref_count != 1)
    goto invalid;
  u32 length = (ip[0] >> 4) == 4 ? uet_udp_get16 (ip + 2) : 40 + uet_udp_get16 (ip + 4);
  if (length > (uword) (end - ip) ||
      !uet_native_udp_convert (&uet_native_udp_main.crc, &ip, &length, 0,
			       uet_native_udp_main.wire_mtu, 0))
    goto invalid;
  w->last_rx_source = uet_udp_get16 (ip + ((ip[0] >> 4) == 4 ? 20 : 40));
  memmove (b->data + l2 + 4, b->data + l2, 14);
  vnet_buffer (b)->l2_hdr_offset = l2 + 4;
  vnet_buffer (b)->l3_hdr_offset = l3 + 4;
  w->rx++;
  return 1;
invalid:
  w->rx_errors++;
  return 0;
}
#endif
#endif
