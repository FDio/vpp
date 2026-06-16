/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (c) 2026 Cisco and/or its affiliates. */

#ifndef __tcp_fastopen_h__
#define __tcp_fastopen_h__

#include <vnet/tcp/tcp_types.h>
#include <vnet/tcp/tcp_packet.h>
#include <vppinfra/llist.h>

#define TCP_TFO_BLACKHOLE_THRESH    3
#define TCP_TFO_BLACKHOLE_TIMEOUT   300
#define TCP_TFO_CACHE_EXPIRATION    3600
#define TCP_TFO_KEY_ROTATE_INTERVAL 120
#define TCP_TFO_PENDING_MAX	    300000

#define tcp_tfo_enabled(tc) ((tc)->cfg_flags & TCP_CFG_F_TFO)
/* FAST_OPENED owns one pending reservation until handshake completion. */
#define tcp_fast_opened(tc)	 ((tc)->flags & TCP_CONN_FAST_OPENED)
#define tcp_fast_opened_on(tc)	 ((tc)->flags |= TCP_CONN_FAST_OPENED)
#define tcp_fast_opened_off(tc)	 ((tc)->flags &= ~TCP_CONN_FAST_OPENED)
#define tcp_tfo_syn_sent(tc)	 ((tc)->flags & TCP_CONN_TFO_SYN_SENT)
#define tcp_tfo_syn_sent_on(tc)	 ((tc)->flags |= TCP_CONN_TFO_SYN_SENT)
#define tcp_tfo_syn_sent_off(tc) ((tc)->flags &= ~TCP_CONN_TFO_SYN_SENT)
/* rcv_opts is reparsed on each segment; retain the SYN option separately. */
#define tcp_tfo_opt_rcvd(tc)	((tc)->flags & TCP_CONN_TFO_OPT_RCVD)
#define tcp_tfo_opt_rcvd_on(tc) ((tc)->flags |= TCP_CONN_TFO_OPT_RCVD)

typedef enum tcp_tfo_listen_action_
{
  TCP_TFO_LISTEN_NONE = 0,
  TCP_TFO_LISTEN_COOKIE_SENT,
  TCP_TFO_LISTEN_FAST_OPEN,
  TCP_TFO_LISTEN_COOKIE_INVALID,
  TCP_TFO_LISTEN_PENDING_FULL,
} tcp_tfo_listen_action_t;

/* Explicit padding keeps memory-hash keys deterministic. Cookie reuse is
 * conservatively scoped to the local/remote addresses, VRF and service. */
typedef struct
{
  ip46_address_t local;
  ip46_address_t remote;
  u32 fib_index;
  u16 port;
  u8 is_ip4;
  u8 pad;
} tcp_tfo_cache_key_t;

/* Entries are ordered by insertion/refresh time for bounded expiry scans.
 * Hash keys are separately allocated because these pools can relocate. */
typedef struct tcp_tfo_cc_entry_
{
  clib_llist_anchor_t lru_anchor;
  tcp_tfo_cache_key_t key;
  u8 cookie[TCP_TFO_COOKIE_LEN_MAX];
  u8 cookie_len;
  f64 timestamp;
} tcp_tfo_cc_entry_t;

typedef struct tcp_tfo_bh_entry_
{
  clib_llist_anchor_t lru_anchor;
  tcp_tfo_cache_key_t key;
  u8 failures;
  f64 last_failure;
} tcp_tfo_bh_entry_t;

__clib_export void tcp_tfo_get_cookie (tcp_connection_t *tc, u8 *cookie, u8 *len);
__clib_export int tcp_tfo_cookie_is_valid (tcp_connection_t *tc, u8 *cookie, u8 len);
__clib_export void tcp_tfo_cache_cookie (tcp_connection_t *tc, u8 *cookie, u8 len);
__clib_export int tcp_tfo_lookup_cookie (tcp_connection_t *tc, u8 *cookie, u8 *len);
__clib_export void tcp_tfo_blackhole_record (tcp_connection_t *tc);
__clib_export int tcp_tfo_blackhole_check (tcp_connection_t *tc);
__clib_export void tcp_tfo_blackhole_clear (tcp_connection_t *tc);
__clib_export void tcp_tfo_cache_flush (u32 *n_cache_freed, u32 *n_bh_freed);
__clib_export void tcp_fastopen_init (vlib_main_t *vm);
/* Control-plane only: obtains entropy and publishes keys under the lock. */
__clib_export void tcp_tfo_rotate_keys (vlib_main_t *vm);
__clib_export tcp_tfo_listen_action_t tcp_tfo_listen_handle (tcp_connection_t *lc,
							     tcp_connection_t *child,
							     vlib_buffer_t *b);
__clib_export void tcp_tfo_synack_options (tcp_connection_t *tc, tcp_options_t *opts,
					   u8 *cookie_buf, u8 *tcp_opts_len);
__clib_export u8 tcp_tfo_prepare_send_syn (tcp_connection_t *tc, vlib_main_t *vm, u8 *cookie_buf,
					   u8 *cookie_len);
void tcp_tfo_handle_synack_cookie (tcp_connection_t *tc, tcp_header_t *th);
__clib_export void tcp_tfo_syn_retransmit_cleanup (tcp_connection_t *tc);
/* Release is idempotent and must run on the connection's owning worker. */
__clib_export void tcp_tfo_connection_cleanup (tcp_connection_t *tc);

#endif /* __tcp_fastopen_h__ */
