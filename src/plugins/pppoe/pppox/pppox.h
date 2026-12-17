/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2017 RaydoNetworks.
 * Copyright (c) 2026 Jiajun Liang.
 */
/*
 * Modified 2026: consolidated into src/plugins/pppoe and adapted to the
 * in-tree VPP plugin; see PROVENANCE.md.
 */

#ifndef included_pppox_h
#define included_pppox_h

#include <vnet/plugin/plugin.h>
#include <vppinfra/error.h>
#include <vppinfra/hash.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/dpo/dpo.h>
#include <vnet/adj/adj_types.h>
#include <vnet/fib/fib_table.h>
#include <vlib/vlib.h>
#include <vppinfra/bihash_8_8.h>

#include <pppoe/pppox/ppp_lcp.h>
#include <pppoe/pppox/ppp_auth.h>
#include <pppoe/pppox/ppp_ncp.h>

typedef struct
{
  u32 len;
} pppox_vnet_buffer_opaque_t;

STATIC_ASSERT (sizeof (pppox_vnet_buffer_opaque_t) <= VNET_BUFFER_OPAQUE_SIZE,
	       "pppox_vnet_buffer_opaque_t too large");

#define pppox_buffer(b) ((pppox_vnet_buffer_opaque_t *) vnet_buffer_get_opaque (b))

typedef enum
{
#define pppox_error(n, s) PPPOX_ERROR_##n,
#include <pppoe/pppox/pppox_error.def>
#undef pppox_error
  PPPOX_N_ERROR,
} pppox_error_t;

#define foreach_pppox_input_next _ (DROP, "error-drop")

typedef enum
{
#define _(s, n) PPPOX_INPUT_NEXT_##s,
  foreach_pppox_input_next
#undef _
    PPPOX_INPUT_N_NEXT,
} pppox_input_next_t;

typedef struct
{
  /* vnet intfc index */
  u32 sw_if_index;
  u32 hw_if_index;

  /* Back-pointer to the owning PPPoE client for the current PPPoX session. */
  u32 pppoeclient_index;
  u64 session_seq;
  u64 ipv4_install_gen;
  u64 ipv6_install_gen;
  u32 ipv6_peer_ll_fib_index;
  /* record pppoe session status */
  u8 pppoe_session_allocated;
  /* explicit delete in progress: do teardown without reconnect */
  u8 delete_pending;

  /* Actual data-plane installation state on VPP interface / FIB. */
  u8 ipv4_installed;
  u8 ipv4_addr_installed;
  u8 ipv4_peer_route_installed;
  u8 ipv4_default_route_installed;
  u8 ipv4_dns_installed;
  u8 ipv6_installed;
  u8 ipv6_ll_installed;
  u8 ipv6_link_enabled_by_plugin;
  u8 ipv6_peer_route_installed;
  u8 has_prev_ipv6_ll;
  u8 default_route6_installed;

  /* Installed IPv4 addresses and default gateway. */
  u32 our_addr;
  u32 his_addr;
  u32 ipv4_default_gw;
  /* Installed IPv6 link-local addresses and default gateway. */
  ip6_address_t our_ipv6;
  ip6_address_t his_ipv6;
  ip6_address_t prev_ipv6_ll;
  ip6_address_t ipv6_default_gw;

  /* IPCP options derived from the PPPoE client CLI. */
  u8 add_default_route4; /* add IPv4 default route via peer */
  u8 add_default_route6; /* add IPv6 default route via peer */
  u8 use_peer_dns;

  /* LCP MRU, session PPPoE payload cap (RFC 2516/4638), and L3 MTU cap.
   * max_payload defaults to PPP_PPPOE_DEF_MRU (1492) unless confirmed higher
   * via RFC 4638 PPP-Max-Payload negotiation. */
  u16 configured_mru;
  u16 max_payload;
  u32 configured_mtu;
  u32 negotiated_l3_mtu;

  /* Optional operator-supplied interface name (e.g. "wan0", "ppp0").
   * format_pppox_name prefers this over the generic "pppoxN" pattern.
   * Owned by the vector; released on interface free. */
  u8 *custom_name;

  /* Dynamic per-session native PPP control context and auth failure sticky bit. */
  u8 auth_failed;
  ppp_ctx_t ppp;
} pppox_virtual_interface_t;

typedef struct
{
  u8 present;
  u8 phase;
  u8 lcp_state;
  u8 ipcp_state;
  u8 ipv6cp_state;
  int lcp_timeout;
  int ipcp_timeout;
  int ipv6cp_timeout;
  u8 req_dns1;
  u8 req_dns2;
  u8 default_route4;
  u32 negotiated_dns1;
  u32 negotiated_dns2;
  /* Populated iff lcp_state == OPENED.  negotiated_mtu is the peer's acked
   * MRU = our transmit MTU; negotiated_mru is what we receive.  Both are
   * 0 until LCP reaches OPENED. */
  u32 negotiated_mtu;
  u32 negotiated_mru;
} pppox_ppp_debug_runtime_t;

typedef struct
{
  /* pool of pppox interfaces. */
  pppox_virtual_interface_t *virtual_interfaces;

  /* Free vlib hw_if_indices */
  u32 *free_pppox_hw_if_indices;

  /* Mapping from sw_if_index to session index */
  u32 *virtual_interface_index_by_sw_if_index;

  /* Handoff queue delivering PPP control packets (LCP/PAP/CHAP/IPCP/IPv6CP)
   * from worker threads to the main-thread pppox-input node. ~0 until init. */
  u32 input_fq_index;

  /* convenience */
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
  vlib_log_class_t log_class;
  u64 next_session_seq;
  u64 next_install_gen;
  u32 rng_seed;
  u8 is_shutting_down;
} pppox_main_t;

extern pppox_main_t pppox_main;

static_always_inline ppp_ctx_t *
ppp_fsm_get_ctx (const ppp_fsm_t *f)
{
  pppox_main_t *pom = &pppox_main;

  if (f == 0 || f->vif_index == ~0U || f->vif_index >= vec_len (pom->virtual_interfaces) ||
      pool_is_free_index (pom->virtual_interfaces, f->vif_index))
    return 0;

  return &pool_elt_at_index (pom->virtual_interfaces, f->vif_index)->ppp;
}

extern vlib_node_registration_t pppox_input_node;

int consume_pppox_ctrl_pkt (u32, vlib_buffer_t *);

u32 pppox_allocate_interface (u32);

void pppox_free_interface (u32);

/* Assign an operator-supplied name (e.g. "wan0", "ppp0") to the PPPoX
 * virtual interface owning sw_if_index. Call right after
 * pppox_allocate_interface; pass name=NULL or vec_len(name)==0 to revert
 * to the default "pppoxN" formatting. */
int pppox_set_interface_name (u32 sw_if_index, const u8 *name);

void pppox_lazy_init (vlib_main_t *vm);

void pppox_lower_up (u32);
void pppox_lower_down (u32);
void pppox_lcp_terminate (u32);

/* Resolve pppoeclient-session-output as the pppox TX node at plugin init
 * (main thread).  The old pppox-output pass-through node was merged into
 * session-output to remove a graph hop and its cross-thread stats state. */
void pppox_resolve_tx_node (vlib_main_t *vm);
u32 pppox_get_tx_node_index (void);

int pppox_set_auth (u32, u8 *, u8 *);
int pppox_set_auth_no_open (u32, u8 *, u8 *);
int pppox_set_add_default_route (u32, u8);  /* sets both IPv4 and IPv6 */
int pppox_set_add_default_route4 (u32, u8); /* IPv4 only */
int pppox_set_add_default_route6 (u32, u8); /* IPv6 only */
int pppox_set_use_peer_dns (u32, u8);
u8 pppox_get_ppp_debug_runtime (u32, pppox_ppp_debug_runtime_t *);
int pppox_set_configured_mru (u32 sw_if_index, u16 mru);
int pppox_set_configured_mtu (u32 sw_if_index, u32 mtu);
int pppox_set_max_payload (u32 sw_if_index, u16 max_payload);

/* Direct intra-plugin callbacks implemented in pppoeclient.c. */
void pppoeclient_set_auth (u32 client_index, u8 *username, u8 *password);
void pppoeclient_open_session (u32 client_index);
void pppoeclient_restart_session (u32 client_index);
void pppoeclient_restart_session_with_reason (u32 client_index, u8 disconnect_reason);
void pppoeclient_note_disconnect_reason (u32 client_index, u8 disconnect_reason);
void pppoeclient_clear_auth_failures (u32 client_index);
int pppoeclient_output_ctrl_pkt (u32 pppox_sw_if_index, u8 *ppp_data, int ppp_len);
void pppoeclient_set_peer_dns (u32 pppox_sw_if_index, u32 dns1, u32 dns2);
void pppoeclient_set_ipv6_state (u32 pppox_sw_if_index, const ip6_address_t *ip6_addr,
				 const ip6_address_t *ip6_peer_addr, u8 prefix_len);
void pppoeclient_set_effective_tx_mtu (u32 pppox_sw_if_index, u32 l3_mtu);
u8 pppoeclient_get_access_mac (u32 client_index, u8 mac_out[6]);
void pppoeclient_tw_start (u32 *handle_ptr, u8 kind, u32 obj_index, f64 delay_sec);
void pppoeclient_tw_stop (u32 *handle_ptr);
u32 *pppox_get_tw_timer_slot (u8 kind, u32 vif_index);
void pppox_handle_tw_timer (u8 kind, u32 vif_index);

#endif /* included_pppox_h */
