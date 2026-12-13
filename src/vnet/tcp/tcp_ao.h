/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The TCP Authentication Option, RFC 5925, with the algorithms of RFC 5926,
   the TCP MD5 signature option, RFC 2385, and the Generalized TTL Security
   Mechanism, RFC 5082 */

#pragma once

#include <vnet/tcp/tcp_types.h>
#include <vnet/crypto/crypto.h>

/* A master key tuple of a connection or a listener */
typedef struct
{
  /* the key is the one the KDF takes, see tcp_ao_key_init */
  transport_ao_key_t cfg;
  /* keyed with the master key, derives the traffic keys */
  vnet_crypto_ctx_t *kdf_ctx;
  /* the traffic keys, derived once both ISNs are known */
  vnet_crypto_ctx_t *tx_ctx, *rx_ctx;
} tcp_ao_key_t;

/* The protection of a connection or a listener with the PROTECTED flag, in
   the pool of its thread */
typedef struct
{
  /* the TCP-AO or the MD5 keys, 0 if there are none */
  tcp_ao_key_t *keys;
  /* the key of the segments which are sent, and the one whose RecvID is
     their RNextKeyID */
  u8 cur, rnext;
  /* the application chose rnext, otherwise it is the key the peer uses */
  u8 rnext_is_set;
  /* the connection has an MD5 key instead of TCP-AO keys */
  u8 is_md5;
  /* of the received segments, 0 for any */
  u8 min_ttl;
  /* sequence number extensions, and the snd_una and rcv_nxt they go with */
  u32 snd_sne, snd_sne_seq;
  u32 rcv_sne, rcv_sne_seq;
  u32 n_good, n_bad, n_no_key, n_missing;
} tcp_protect_t;

typedef struct
{
  vnet_crypto_op_chunk_t *chunks;
  /* by algorithm, keyed again for each segment with a temporary traffic key, see tcp_ao_tmp_ctx */
  vnet_crypto_ctx_t *tmp_ctx[TRANSPORT_AO_ALG_TCP_MD5];
} tcp_ao_per_thread_t;

typedef struct
{
  /* connections and listeners with TCP-AO */
  u32 n_conns;
  tcp_ao_per_thread_t *per_thread;
  /* 0 if there is no engine with MD5 */
  vnet_crypto_hash_ctx_t *md5_ctx;
} tcp_ao_main_t;

extern tcp_ao_main_t tcp_ao_main;

/* The minimum TTL and the keys of the TCP-AO cfg of an endpoint with the PROTECTED flag, the keys
   of the app crypto of its app with the indices of the cfg. A connection takes the keys for its
   peer, the endpoint, it is an error if there are none. A listener keeps them all. A cfg with a
   minimum TTL may have no keys. */
__clib_export int tcp_protect_init (tcp_protect_t *p, transport_endpoint_cfg_t *tep, u8 is_listen);
/* The connection, or the listener, gets the protection of tcp_protect_init for the endpoint */
int tcp_protect_init_from_endpoint (tcp_connection_t *tc, transport_endpoint_cfg_t *tep);
/* Adds the keys to p, which has the minimum TTL, as tcp_protect_init does for the peer */
__clib_export int tcp_protect_init_keys (tcp_protect_t *p, transport_ao_key_t *keys, u32 n_keys,
					 ip46_address_t *peer, u8 is_ip4, u8 is_listen);
/* Frees the keys of p, which is not in a pool */
void tcp_protect_free_keys (tcp_protect_t *p);
/* The connection gets p, if p has a minimum TTL or keys */
__clib_export void tcp_protect_attach (tcp_connection_t *tc, tcp_protect_t *p);
/* Gives the child of the listener the minimum TTL of the listener and its
   keys for the peer, the MD5 key if the SYN b has the MD5 option, and
   checks the SYN with them. Returns TCP_ERROR_NONE if it is authentic. */
__clib_export u32 tcp_protect_init_from_listener (tcp_connection_t *child, tcp_connection_t *lc,
						  vlib_buffer_t *b);
/* tc is a copy of a protected connection of the thread base_thread, it gets
   a protection of its own */
void tcp_protect_dup (tcp_connection_t *tc, clib_thread_index_t base_thread);
__clib_export void tcp_protect_free (tcp_connection_t *tc);
void tcp_protect_set_min_ttl (tcp_connection_t *tc, u8 min_ttl);

int tcp_ao_key_add (tcp_connection_t *tc, transport_ao_key_t *key);
int tcp_ao_key_del (tcp_connection_t *tc, transport_ao_key_id_t *id);
void tcp_ao_info (tcp_connection_t *tc, transport_ao_info_t *info);
u8 *format_tcp_ao_conn (u8 *s, va_list *args);

/* Sets the MAC of the TCP-AO option, or the digest of the MD5 option, of
   the segment which starts at the current data of b */
__clib_export void tcp_ao_sign (tcp_connection_t *tc, vlib_buffer_t *b);
/* Checks a received segment of the connection, returns TCP_ERROR_NONE if
   it is authentic */
__clib_export u32 tcp_ao_verify (tcp_connection_t *tc, vlib_buffer_t *b);
/* the TCP-AO or MD5 option of the segment, 0 if it has none */
__clib_export u8 *tcp_ao_option (tcp_header_t *th);

static_always_inline int
tcp_ao_is_enabled (void)
{
  return tcp_ao_main.n_conns != 0;
}

/* Adds the option of the protection p to opts if it has keys, returns its
   length */
static_always_inline u8
tcp_ao_opts_add (tcp_protect_t *p, tcp_options_t *opts)
{
  if (p->keys == 0)
    return 0;
  if (p->is_md5)
    {
      opts->flags |= TCP_OPTS_FLAG_MD5;
      return TCP_OPTION_LEN_MD5;
    }
  opts->flags |= TCP_OPTS_FLAG_AO;
  return TCP_OPTION_LEN_AO;
}
