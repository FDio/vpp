/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The TCP Authentication Option, RFC 5925, with the algorithms of RFC 5926 */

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

typedef struct tcp_ao_conn_
{
  tcp_ao_key_t *keys;
  /* the key of the segments which are sent, and the one whose RecvID is
     their RNextKeyID */
  u8 cur, rnext;
  /* the application chose rnext, otherwise it is the key the peer uses */
  u8 rnext_is_set;
  /* sequence number extensions, and the snd_una and rcv_nxt they go with */
  u32 snd_sne, snd_sne_seq;
  u32 rcv_sne, rcv_sne_seq;
  u32 n_good, n_bad, n_no_key, n_missing;
} tcp_ao_conn_t;

typedef struct
{
  /* connections and listeners with TCP-AO */
  u32 n_conns;
  vnet_crypto_op_chunk_t **chunks_by_thread;
} tcp_ao_main_t;

extern tcp_ao_main_t tcp_ao_main;

/* The AO state with the keys of the TCP-AO config of the endpoint, *aop is
   0 if there is no config. A connection takes the keys for its peer, the
   endpoint, it is an error if there are none. A listener keeps them all. */
__clib_export int tcp_ao_conn_create (transport_endpoint_cfg_t *tep, u8 is_listen,
				      tcp_ao_conn_t **aop);
/* Gives the child of the listener the keys of the listener for its peer,
   returns 1 if there are some, -1 on error */
int tcp_ao_conn_init_from_listener (tcp_connection_t *child, tcp_connection_t *lc);
/* tc is a copy of a connection with TCP-AO, it gets an AO state of its own */
void tcp_ao_conn_dup (tcp_connection_t *tc);
__clib_export void tcp_ao_conn_free (tcp_ao_conn_t *ao);

int tcp_ao_key_add (tcp_connection_t *tc, transport_ao_key_t *key);
int tcp_ao_key_del (tcp_connection_t *tc, transport_ao_key_t *key);
void tcp_ao_info (tcp_connection_t *tc, transport_ao_info_t *info);
u8 *format_tcp_ao_conn (u8 *s, va_list *args);

/* Sets the MAC of the TCP-AO option of the segment which starts at the
   current data of b */
__clib_export void tcp_ao_sign (tcp_connection_t *tc, vlib_buffer_t *b);
/* Checks a received segment of the connection, returns TCP_ERROR_NONE if
   it is authentic */
__clib_export u32 tcp_ao_verify (tcp_connection_t *tc, vlib_buffer_t *b);
/* the TCP-AO option of the segment, 0 if it has none */
__clib_export u8 *tcp_ao_option (tcp_header_t *th);

static_always_inline int
tcp_ao_is_enabled (void)
{
  return tcp_ao_main.n_conns != 0;
}
