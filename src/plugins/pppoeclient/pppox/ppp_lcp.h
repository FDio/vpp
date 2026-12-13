/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#ifndef included_pppox_ppp_lcp_h
#define included_pppox_ppp_lcp_h

#include <vppinfra/types.h>
#include <pppoeclient/pppox/ppp_proto.h>
#include <pppoeclient/pppox/ppp_fsm.h>

typedef struct ppp_ctx_s ppp_ctx_t;

typedef struct
{
  void (*on_phase_change) (ppp_ctx_t *ctx, ppp_phase_t phase);
  void (*on_mtu_change) (ppp_ctx_t *ctx, u32 l3_mtu);
  void (*on_link_down) (ppp_ctx_t *ctx, u8 disconnect_reason);
  void (*on_note_disconnect_reason) (ppp_ctx_t *ctx, u8 disconnect_reason);
  void (*on_auth_start) (ppp_ctx_t *ctx);
  void (*on_auth_stop) (ppp_ctx_t *ctx);
  void (*on_network_start) (ppp_ctx_t *ctx);
  void (*on_network_stop) (ppp_ctx_t *ctx);
  void (*on_ipcp_up) (ppp_ctx_t *ctx);
  void (*on_ipcp_down) (ppp_ctx_t *ctx);
  void (*on_ipv6cp_up) (ppp_ctx_t *ctx);
  void (*on_ipv6cp_down) (ppp_ctx_t *ctx);
} ppp_ctx_hooks_t;

struct ppp_ctx_s
{
  u32 vif_index;
  u32 pppoeclient_index;
  u32 sw_if_index;
  u64 session_seq;
  u32 *rng_seed;
  ppp_phase_t phase;
  u8 pending_disconnect_reason;
  u8 has_mac;
  u8 hw_mac[6];
  const ppp_ctx_hooks_t *hooks;

  ppp_fsm_t lcp_fsm;
  ppp_fsm_t ipcp_fsm;
  ppp_fsm_t ipv6cp_fsm;

  /* LCP options & Echo state */
  struct
  {
    u16 configured_mru;
    u16 max_payload;
    u16 want_mru;
    u16 got_mru;
    u16 peer_mru;
    u8 got_mru_neg;
    u8 peer_mru_neg;
    u32 want_magic;
    u32 got_magic;
    u32 peer_magic;
    u8 want_magic_neg;
    u8 got_magic_neg;
    u8 peer_magic_neg;
    u32 loopback_count;
    u16 auth_proto;
    u8 auth_mdtype;
    u8 peer_auth_neg;
    u8 allow_pap;
    u8 allow_chap_md5;
    u8 lcp_echo_interval;
    u8 lcp_echo_fails;
    u8 echo_pending;
    u8 echo_seq;
    u32 echo_timer_handle;
  } lcp;

  /* PAP & CHAP-MD5 credentials and runtime state */
  struct
  {
    u8 *username;
    u8 *password;
    u16 negotiated_method;
    u8 pap_state;
    u8 pap_id;
    u8 pap_tx_count;
    u8 pap_max_tx;
    u8 chap_flags;
    u8 chap_state;
    u8 chap_id;
    u32 auth_timer_handle;
    u8 auth_failed_reported;
  } auth;

  /* IPCP state (RFC 1332 / 1877, network byte order IPv4) */
  struct
  {
    u32 want_addr;
    u32 got_addr;
    u32 peer_addr;
    u32 installed_addr;
    u32 installed_peer_addr;
    u64 install_gen;
    u32 dns1;
    u32 dns2;
    u8 neg_addr;
    u8 req_dns1;
    u8 req_dns2;
    u8 neg_dns1;
    u8 neg_dns2;
    u8 default_route4;
    u8 use_peer_dns;
    u8 installed_valid;
    u8 is_open;
  } ipcp;

  /* IPv6CP state (RFC 5072) */
  struct
  {
    u8 want_iid[8];
    u8 got_iid[8];
    u8 peer_iid[8];
    u8 installed_iid[8];
    u8 installed_peer_iid[8];
    u64 install_gen;
    u8 neg_iid;
    u8 iid_set;
    u8 default_route6;
    u8 installed_valid;
    u8 is_open;
  } ipv6cp;

  /* Per-session rate limit for LCP Protocol-Reject emissions */
  f64 last_protrej_sec;
  u8 protrej_burst;
};

void ppp_lcp_init (ppp_ctx_t *ctx);
void ppp_lcp_open (ppp_ctx_t *ctx);
void ppp_lcp_close (ppp_ctx_t *ctx, const char *reason);
void ppp_lcp_lower_up (ppp_ctx_t *ctx);
void ppp_lcp_lower_down (ppp_ctx_t *ctx);
void ppp_lcp_echo_timeout (ppp_ctx_t *ctx);
void ppp_lcp_set_phase (ppp_ctx_t *ctx, ppp_phase_t phase);
void ppp_lcp_send_protrej (ppp_ctx_t *ctx, u16 protocol, const u8 *info, u32 info_len, f64 now);

#endif /* included_pppox_ppp_lcp_h */
