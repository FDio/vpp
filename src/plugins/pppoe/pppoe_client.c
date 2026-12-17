/* SPDX-License-Identifier: Apache-2.0 */
/*
 *------------------------------------------------------------------
 * Copyright (c) 2017 RaydoNetworks.
 *
 * Copyright (c) 2026 Jiajun Liang.
 *------------------------------------------------------------------
 */
/*
 * Modified 2026: consolidated into src/plugins/pppoe and adapted to the
 * in-tree VPP plugin; see PROVENANCE.md.
 */
#include <stdint.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <inttypes.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#ifdef __linux__
#include <net/if_arp.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#endif

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vlib/log.h>
#include <vlib/handoff.h>
#include <vlib/unix/unix.h>
#include <vlib/unix/plugin.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/ip/ip_interface.h>
#include <vnet/interface/cli_types.h>
#include <vnet/ethernet/cli_types.h>
#include <dhcp/dhcp6_ia_na_client_dp.h>
#include <dhcp/dhcp6_pd_client_dp.h>
#include <ppp/packet.h>
#include <pppoe/pppox/ppp_proto.h>
#include <pppoe/pppox/pppox.h>
#include <pppoe/pppoe_client.h>

#include <vppinfra/hash.h>
#include <vppinfra/random.h>
#include <vppinfra/time.h>

#include "pppoe_client_internal.h"

pppoeclient_main_t pppoeclient_main;

vlib_log_class_t pppoeclient_log_class;

#ifdef __linux__
#define PPPOECLIENT_RAW_PADT_LINK_UP_WAIT_US 200000
#endif

static vlib_node_registration_t pppoeclient_process_node;

static const char *
pppoeclient_get_runtime_dir (void)
{
  const char *dir = vlib_unix_get_runtime_dir ();
  return (dir && dir[0] != '\0') ? dir : "/run/vpp";
}

f64
pppoeclient_effective_cooldown (const pppoeclient_t *c)
{
  return (c && c->rediscovery_cooldown > 0) ? (f64) c->rediscovery_cooldown :
					      PPPOECLIENT_REDISCOVERY_COOLDOWN;
}

u8
pppoeclient_is_wildcard_client (const pppoeclient_t *c)
{
  if (c->vlan_match.default_sub)
    return 1;
  if (c->vlan_match.n_tags == 0)
    return 0;
  if (!c->vlan_match.exact_match)
    return 1;
  if (c->vlan_match.outer_any)
    return 1;
  if (c->vlan_match.n_tags > 1 && c->vlan_match.inner_any)
    return 1;
  return 0;
}

static int
pppoeclient_access_if_ref (pppoeclient_main_t *pem, u32 sw_if_index)
{
  /* The unified pppoe-input node selects the client branch from this
   * refcount after the standard ethernet-input VLAN demux.  It is per
   * access interface (physical port or VLAN sub-interface), not per
   * physical parent: eth_identify_subint() already resolved the frame. */
  vec_validate_init_empty (pem->client_refcount_by_sw_if_index, sw_if_index, 0);
  pem->client_refcount_by_sw_if_index[sw_if_index]++;
  return 0;
}

static int
pppoeclient_client_if_add (pppoeclient_main_t *pem, pppoeclient_t *c, u32 client_index)
{
  (void) client_index;
  return pppoeclient_access_if_ref (pem, c->sw_if_index);
}

static void
pppoeclient_client_if_del (pppoeclient_main_t *pem, pppoeclient_t *c, u32 client_index)
{
  u32 sw_if_index = c->sw_if_index;

  (void) client_index;
  if (sw_if_index < vec_len (pem->client_refcount_by_sw_if_index) &&
      pem->client_refcount_by_sw_if_index[sw_if_index] != 0)
    pem->client_refcount_by_sw_if_index[sw_if_index]--;
}

u8 *
format_pppoeclient_control_match_reason (u8 *s, va_list *args)
{
  pppoeclient_control_match_reason_t reason = va_arg (*args, int);

  switch (reason)
    {
    case PPPOECLIENT_CONTROL_MATCH_NONE:
      return format (s, "none");
    case PPPOECLIENT_CONTROL_MATCH_HOST_UNIQ:
      return format (s, "host-uniq");
    case PPPOECLIENT_CONTROL_MATCH_AC_NAME:
      return format (s, "ac-name");
    case PPPOECLIENT_CONTROL_MATCH_SERVICE_NAME:
      return format (s, "service-name");
    case PPPOECLIENT_CONTROL_MATCH_ANY:
      return format (s, "any");
    case PPPOECLIENT_CONTROL_MATCH_COOKIE:
      return format (s, "cookie");
    case PPPOECLIENT_CONTROL_MATCH_UNIQUE:
      return format (s, "unique");
    case PPPOECLIENT_CONTROL_MATCH_SESSION:
      return format (s, "session");
    case PPPOECLIENT_CONTROL_MATCH_AC_AND_SERVICE:
      return format (s, "ac+service");
    case PPPOECLIENT_CONTROL_MATCH_AC_MAC:
      return format (s, "ac-mac");
    case PPPOECLIENT_CONTROL_MATCH_AC_MAC_AND_SERVICE:
      return format (s, "ac-mac+service");
    case PPPOECLIENT_CONTROL_MATCH_COOKIE_AND_SERVICE:
      return format (s, "cookie+service");
    default:
      return format (s, "%u", reason);
    }
}

u8 *
format_pppoeclient_control_disposition (u8 *s, va_list *args)
{
  pppoeclient_control_disposition_t disposition = va_arg (*args, int);

  switch (disposition)
    {
    case PPPOECLIENT_CONTROL_DISPOSITION_NONE:
      return format (s, "none");
    case PPPOECLIENT_CONTROL_DISPOSITION_ACCEPTED:
      return format (s, "accepted");
    case PPPOECLIENT_CONTROL_DISPOSITION_IGNORED:
      return format (s, "ignored");
    case PPPOECLIENT_CONTROL_DISPOSITION_ERROR:
      return format (s, "error");
    case PPPOECLIENT_CONTROL_DISPOSITION_ORPHAN:
      return format (s, "orphan");
    default:
      return format (s, "%u", disposition);
    }
}

u8 *
format_pppoeclient_control_host_uniq (u8 *s, va_list *args)
{
  u32 host_uniq = va_arg (*args, u32);
  u32 present = va_arg (*args, u32);

  if (!present)
    return format (s, "<none>");

  return format (s, "%u", host_uniq);
}

pppoeclient_control_client_state_t
pppoeclient_control_client_state_from_client_state (pppoeclient_state_t state)
{
  switch (state)
    {
    case PPPOE_CLIENT_DISCOVERY:
      return PPPOECLIENT_CONTROL_CLIENT_STATE_DISCOVERY;
    case PPPOE_CLIENT_REQUEST:
      return PPPOECLIENT_CONTROL_CLIENT_STATE_REQUEST;
    case PPPOE_CLIENT_SESSION:
      return PPPOECLIENT_CONTROL_CLIENT_STATE_SESSION;
    default:
      return PPPOECLIENT_CONTROL_CLIENT_STATE_UNKNOWN;
    }
}

u8 *
format_pppoeclient_control_client_state (u8 *s, va_list *args)
{
  pppoeclient_control_client_state_t state = va_arg (*args, int);

  switch (state)
    {
    case PPPOECLIENT_CONTROL_CLIENT_STATE_UNKNOWN:
      return format (s, "unknown");
    case PPPOECLIENT_CONTROL_CLIENT_STATE_DISCOVERY:
      return format (s, "discovery");
    case PPPOECLIENT_CONTROL_CLIENT_STATE_REQUEST:
      return format (s, "request");
    case PPPOECLIENT_CONTROL_CLIENT_STATE_SESSION:
      return format (s, "session");
    default:
      return format (s, "%u", state);
    }
}

static u8 pppoeclient_score_pado_candidate (pppoeclient_t *c,
					    pppoeclient_control_match_reason_t *reason);

static u8 pppoeclient_score_pads_candidate (pppoeclient_t *c, const pppoeclient_parsed_tags_t *tags,
					    pppoeclient_control_match_reason_t *reason);

u8
pppoeclient_ac_name_compatible (pppoeclient_t *c, const pppoeclient_parsed_tags_t *tags)
{
  return (c->ac_name_filter == 0 || vec_len (c->ac_name_filter) == 0 ||
	  (tags->has_ac_name && vec_len (c->ac_name_filter) == tags->ac_name_len &&
	   (tags->ac_name_len == 0 ||
	    clib_memcmp (c->ac_name_filter, tags->ac_name, tags->ac_name_len) == 0)));
}

u8
pppoeclient_service_name_compatible (pppoeclient_t *c, const pppoeclient_parsed_tags_t *tags,
				     u8 is_pads)
{
  u32 want_len;
  u32 inline_count;
  u32 i;

  /* RFC 2516 section 5.4: a successful PADS MUST carry exactly one
   * Service-Name tag even when the client requested any service. */
  if (is_pads)
    {
      if (tags->service_name_count != 1)
	return 0;
      if (c->service_name == 0 || vec_len (c->service_name) == 0)
	return 1;
      want_len = vec_len (c->service_name);
      return (tags->service_names[0].len == want_len &&
	      clib_memcmp (c->service_name, tags->service_names[0].data, want_len) == 0);
    }

  if (c->service_name == 0 || vec_len (c->service_name) == 0)
    return 1;
  if (!tags->has_service_name)
    return 0;

  want_len = vec_len (c->service_name);

  inline_count = clib_min (tags->service_name_count, (u32) PPPOECLIENT_MAX_INLINE_SERVICE_NAMES);
  for (i = 0; i < inline_count; i++)
    {
      if (tags->service_names[i].len == want_len &&
	  clib_memcmp (c->service_name, tags->service_names[i].data, want_len) == 0)
	return 1;
    }

  for (i = 0; i < vec_len (tags->extra_service_names); i++)
    {
      if (tags->extra_service_names[i].len == want_len &&
	  clib_memcmp (c->service_name, tags->extra_service_names[i].data, want_len) == 0)
	return 1;
    }

  return 0;
}

static_always_inline void
pppoeclient_fallback_selection_consider (pppoeclient_fallback_selection_t *selection,
					 pppoeclient_t *candidate,
					 pppoeclient_control_match_reason_t reason, u8 score)
{
  if (selection->candidate_count < ~0U)
    selection->candidate_count++;
  if (selection->candidate_count == 1)
    selection->unique_candidate = candidate;
  else
    selection->unique_candidate = 0;

  if (score > selection->top_match_score)
    {
      selection->top_match_score = score;
      selection->top_match_count = 1;
      selection->selected_candidate = candidate;
      selection->selected_reason = reason;
      selection->top_match_reason = reason;
    }
  else if (score == selection->top_match_score)
    {
      if (selection->top_match_count < ~0U)
	selection->top_match_count++;
      selection->selected_candidate = 0;
    }
}

void
pppoeclient_fill_direct_match_summary (pppoeclient_control_event_t *summary,
				       pppoeclient_control_match_reason_t reason)
{
  summary->match_reason = reason;
  summary->match_score = 0;
  summary->candidate_count = 1;
  summary->top_match_count = 1;
  summary->top_match_reason = reason;
  summary->top_match_score = 0;
}

void
pppoeclient_fill_fallback_selection_summary (pppoeclient_control_event_t *summary,
					     pppoeclient_fallback_selection_t *selection)
{
  summary->candidate_count = selection->candidate_count;
  summary->top_match_count = selection->top_match_count;
  summary->top_match_reason = selection->top_match_reason;
  summary->top_match_score = selection->top_match_score;
}

static_always_inline int
pppoeclient_evaluate_hostuniqless_candidate (pppoeclient_t *candidate, u8 packet_code,
					     const u8 *peer_mac,
					     const pppoeclient_parsed_tags_t *tags,
					     pppoeclient_control_match_reason_t *reason, u8 *score)
{
  if (packet_code == PPPOE_PADO)
    {
      if (!pppoeclient_ac_name_compatible (candidate, tags) ||
	  !pppoeclient_service_name_compatible (candidate, tags, 0 /* is_pads */))
	return 0;

      *score = pppoeclient_score_pado_candidate (candidate, reason);
      return 1;
    }

  if (clib_memcmp (candidate->ac_mac_address, peer_mac, sizeof (candidate->ac_mac_address)) != 0)
    return 0;

  if (!tags->discovery_error &&
      !pppoeclient_service_name_compatible (candidate, tags, 1 /* is_pads */))
    return 0;

  *score = pppoeclient_score_pads_candidate (candidate, tags, reason);
  return 1;
}

pppoeclient_t *
pppoeclient_select_hostuniqless_candidate (pppoeclient_main_t *pem, u8 packet_code, u32 sw_if_index,
					   const u8 *peer_mac,
					   const pppoeclient_parsed_tags_t *tags,
					   pppoeclient_fallback_selection_t *selection)
{
  pppoeclient_t *it;
  pppoeclient_state_t expected_state =
    (packet_code == PPPOE_PADO) ? PPPOE_CLIENT_DISCOVERY : PPPOE_CLIENT_REQUEST;

  pppoeclient_fallback_selection_init (selection);

  pool_foreach (it, pem->clients)
    {
      pppoeclient_control_match_reason_t reason;
      u8 score;

      if (it->admin_stopped || it->sw_if_index != sw_if_index || it->state != expected_state)
	continue;

      if (!pppoeclient_evaluate_hostuniqless_candidate (it, packet_code, peer_mac, tags, &reason,
							&score))
	continue;

      pppoeclient_fallback_selection_consider (selection, it, reason, score);
    }

  if (selection->top_match_count == 1 && selection->selected_candidate)
    {
      selection->selected_score = selection->top_match_score;
      return selection->selected_candidate;
    }

  if (selection->candidate_count == 1 && selection->unique_candidate)
    {
      selection->selected_candidate = selection->unique_candidate;
      selection->selected_reason = PPPOECLIENT_CONTROL_MATCH_UNIQUE;
      selection->selected_score = 1;
      return selection->selected_candidate;
    }

  return 0;
}

static u8
pppoeclient_score_match_flags (u8 flags, u8 packet_code, pppoeclient_control_match_reason_t *reason)
{
  if (packet_code == PPPOE_PADO)
    {
      if ((flags & (PPPOECLIENT_MATCH_FLAG_AC_NAME | PPPOECLIENT_MATCH_FLAG_SERVICE_NAME)) ==
	  (PPPOECLIENT_MATCH_FLAG_AC_NAME | PPPOECLIENT_MATCH_FLAG_SERVICE_NAME))
	{
	  *reason = PPPOECLIENT_CONTROL_MATCH_AC_AND_SERVICE;
	  return 4;
	}
      if (flags & PPPOECLIENT_MATCH_FLAG_AC_NAME)
	{
	  *reason = PPPOECLIENT_CONTROL_MATCH_AC_NAME;
	  return 3;
	}
      if (flags & PPPOECLIENT_MATCH_FLAG_SERVICE_NAME)
	{
	  *reason = PPPOECLIENT_CONTROL_MATCH_SERVICE_NAME;
	  return 2;
	}

      *reason = PPPOECLIENT_CONTROL_MATCH_ANY;
      return 1;
    }

  if ((flags & (PPPOECLIENT_MATCH_FLAG_COOKIE | PPPOECLIENT_MATCH_FLAG_SERVICE_NAME)) ==
      (PPPOECLIENT_MATCH_FLAG_COOKIE | PPPOECLIENT_MATCH_FLAG_SERVICE_NAME))
    {
      *reason = PPPOECLIENT_CONTROL_MATCH_COOKIE_AND_SERVICE;
      return 4;
    }
  if (flags & PPPOECLIENT_MATCH_FLAG_COOKIE)
    {
      *reason = PPPOECLIENT_CONTROL_MATCH_COOKIE;
      return 3;
    }
  if (flags & PPPOECLIENT_MATCH_FLAG_SERVICE_NAME)
    {
      *reason = PPPOECLIENT_CONTROL_MATCH_AC_MAC_AND_SERVICE;
      return 2;
    }

  *reason = PPPOECLIENT_CONTROL_MATCH_AC_MAC;
  return 1;
}

static u8
pppoeclient_score_pado_candidate (pppoeclient_t *c, pppoeclient_control_match_reason_t *reason)
{
  u8 flags = 0;

  if (c->ac_name_filter && vec_len (c->ac_name_filter) > 0)
    flags |= PPPOECLIENT_MATCH_FLAG_AC_NAME;
  if (c->service_name && vec_len (c->service_name) > 0)
    flags |= PPPOECLIENT_MATCH_FLAG_SERVICE_NAME;

  return pppoeclient_score_match_flags (flags, PPPOE_PADO, reason);
}

static u8
pppoeclient_score_pads_candidate (pppoeclient_t *c, const pppoeclient_parsed_tags_t *tags,
				  pppoeclient_control_match_reason_t *reason)
{
  u8 flags = PPPOECLIENT_MATCH_FLAG_AC_MAC;
  u8 cookie_matches =
    (tags->has_cookie && tags->cookie_len > 0 && vec_len (c->cookie_value) == tags->cookie_len &&
     clib_memcmp (c->cookie_value, tags->cookie, tags->cookie_len) == 0);

  if (cookie_matches)
    flags |= PPPOECLIENT_MATCH_FLAG_COOKIE;
  if (c->service_name && vec_len (c->service_name) > 0 && tags->has_service_name &&
      pppoeclient_service_name_compatible (c, tags, 1 /* is_pads */))
    flags |= PPPOECLIENT_MATCH_FLAG_SERVICE_NAME;

  return pppoeclient_score_match_flags (flags, PPPOE_PADS, reason);
}

void
pppoeclient_reset_request_offer (pppoeclient_t *c)
{
  if (c->cookie_value)
    clib_memset (c->cookie_value, 0, vec_len (c->cookie_value));
  vec_reset_length (c->cookie_value);
  if (c->relay_session_id)
    clib_memset (c->relay_session_id, 0, vec_len (c->relay_session_id));
  vec_reset_length (c->relay_session_id);
  vec_free (c->ac_name);
  clib_memset (c->ac_mac_address, 0, sizeof (c->ac_mac_address));
  c->negotiated_max_payload = 0;
  __atomic_store_n (&c->session_max_payload, 0, __ATOMIC_RELEASE);
  __atomic_store_n (&c->effective_tx_mtu, 0, __ATOMIC_RELEASE);
  clib_memset (&c->session_vlan, 0, sizeof (c->session_vlan));
  clib_memset (c->tx_l2_template, 0, sizeof (c->tx_l2_template));
  __atomic_store_n (&c->tx_l2_len, 0, __ATOMIC_RELEASE);
}

static void
pppoeclient_clear_runtime_state (pppoeclient_t *c)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u8 barrier_taken = 0;

  /* Defensive drain if called outside pppoeclient_teardown_session() while
   * workers could still observe encapsulation fields for an active session. */
  if ((__atomic_load_n (&c->state, __ATOMIC_ACQUIRE) == PPPOE_CLIENT_SESSION ||
       __atomic_load_n (&c->tx_l2_len, __ATOMIC_ACQUIRE) != 0) &&
      vlib_num_workers () > 0 && !vlib_worker_thread_barrier_held ())
    {
      if (__atomic_load_n (&c->state, __ATOMIC_ACQUIRE) == PPPOE_CLIENT_SESSION)
	__atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
      vlib_worker_thread_barrier_sync (pem->vlib_main);
      barrier_taken = 1;
    }

  pppoeclient_tw_stop (&c->discovery_timer_handle);
  c->dns1 = 0;
  c->dns2 = 0;
  ip6_address_set_zero (&c->ip6_addr);
  ip6_address_set_zero (&c->ip6_peer_addr);
  c->ipv6_prefix_len = 0;
  c->use_peer_ipv6 = 0;
  pppoeclient_reset_request_offer (c);
  c->next_transmit = 0;
  c->retry_count = 0;

  /* Clear cached data-plane fields so stale values are never visible
   * if the client is reused after teardown. */
  c->discovery_error = 0;
  c->pending_disconnect_reason = PPPOECLIENT_DISCONNECT_NONE;
  c->ctrl_rl_window = 0;
  c->ctrl_rl_count = 0;

  if (barrier_taken)
    vlib_worker_thread_barrier_release (pem->vlib_main);
}

/*
 * Session persistence — save (session_id, ac_mac, src_mac, linux_ifname, vlan)
 * to a runtime file so that pppoeclient_exit() can emit a raw AF_PACKET PADT
 * on graceful VPP shutdown.  This is necessary because vlib_put_frame_to_node()
 * during VLIB_MAIN_LOOP_EXIT only enqueues the frame after the graph main loop
 * has already stopped dispatching.  Startup intentionally does not transmit
 * raw PADTs; see the shutdown-cleanup note below.
 */
static void
pppoeclient_session_file_path (u32 sw_if_index, u32 host_uniq, char *buf, size_t buf_len)
{
  /* Include host_uniq: multiple clients can share one access interface and
   * must not clobber each other's persistence record (the exit path reads
   * the file to send a raw PADT on shutdown). */
  snprintf (buf, buf_len, "%s/pppoeclient-%u-%u.session", pppoeclient_get_runtime_dir (),
	    sw_if_index, host_uniq);
}

/* Resolve the VLAN tag stack the shutdown raw PADT must carry.  Prefer the
 * tag stack observed on ingress by pppoe-input: for wildcard ("default")
 * sub-interfaces it is the only place the concrete VLAN is known.  Fall back
 * to an exact sub-interface configuration when nothing was learned. */
static void
pppoeclient_padt_vlan_from_client (pppoeclient_t *c, u8 *valid, u8 *n_tags, u8 *dot1ad,
				   u16 *outer_vlan_id, u16 *inner_vlan_id)
{
  *valid = 0;
  *n_tags = 0;
  *dot1ad = 0;
  *outer_vlan_id = 0;
  *inner_vlan_id = 0;

  if (c->session_vlan.valid)
    {
      *valid = 1;
      *n_tags = c->session_vlan.n_tags;
      *dot1ad = c->session_vlan.dot1ad;
      *outer_vlan_id = c->session_vlan.outer_vlan_id;
      *inner_vlan_id = c->session_vlan.inner_vlan_id;
    }
  else if (c->vlan_match.n_tags == 0 && !c->vlan_match.default_sub)
    *valid = 1;
  else if (!c->vlan_match.default_sub && c->vlan_match.exact_match && !c->vlan_match.outer_any &&
	   (c->vlan_match.n_tags < 2 || !c->vlan_match.inner_any))
    {
      *valid = 1;
      *n_tags = c->vlan_match.n_tags;
      *dot1ad = c->vlan_match.dot1ad;
      *outer_vlan_id = c->vlan_match.outer_vlan_id;
      *inner_vlan_id = c->vlan_match.inner_vlan_id;
    }
}

/* Rebuild the cached session-data L2 header.  Called at client creation and
 * whenever the session is established (the AC MAC becomes known), so the TX
 * fast path can copy the encap instead of re-resolving the access interface.
 * Build into a stack buffer first so workers never observe a half-written L2
 * template. */
void
pppoeclient_update_tx_l2_template (pppoeclient_t *c)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vnet_hw_interface_t *hw = vnet_get_hw_interface (pem->vnet_main, c->hw_if_index);
  u8 tmp[sizeof (ethernet_header_t) + 2 * sizeof (ethernet_vlan_header_t)] = { 0 };
  ethernet_header_t *eth = (ethernet_header_t *) tmp;
  u8 valid, n_tags, dot1ad;
  u16 outer_vlan_id, inner_vlan_id;
  u16 l2_len = sizeof (ethernet_header_t);

  clib_memcpy (eth->dst_address, c->ac_mac_address, sizeof (eth->dst_address));
  if (hw)
    clib_memcpy (eth->src_address, hw->hw_address, sizeof (eth->src_address));

  pppoeclient_padt_vlan_from_client (c, &valid, &n_tags, &dot1ad, &outer_vlan_id, &inner_vlan_id);
  if (!valid)
    n_tags = 0;

  if (n_tags == 2)
    {
      ethernet_vlan_header_t *outer = (ethernet_vlan_header_t *) (eth + 1);
      ethernet_vlan_header_t *inner = outer + 1;

      eth->type = clib_host_to_net_u16 (dot1ad ? ETHERNET_TYPE_DOT1AD : ETHERNET_TYPE_VLAN);
      outer->priority_cfi_and_id = clib_host_to_net_u16 (outer_vlan_id & 0xfff);
      outer->type = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
      inner->priority_cfi_and_id = clib_host_to_net_u16 (inner_vlan_id & 0xfff);
      inner->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
      l2_len += 2 * sizeof (ethernet_vlan_header_t);
    }
  else if (n_tags == 1)
    {
      ethernet_vlan_header_t *vlan = (ethernet_vlan_header_t *) (eth + 1);

      eth->type = clib_host_to_net_u16 (dot1ad ? ETHERNET_TYPE_DOT1AD : ETHERNET_TYPE_VLAN);
      vlan->priority_cfi_and_id = clib_host_to_net_u16 (outer_vlan_id & 0xfff);
      vlan->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
      l2_len += sizeof (ethernet_vlan_header_t);
    }
  else
    eth->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);

  clib_memcpy_fast (c->tx_l2_template, tmp, l2_len);
  __atomic_store_n (&c->tx_l2_len, (u8) l2_len, __ATOMIC_RELEASE);
}

void
pppoeclient_save_session_to_file (pppoeclient_t *c)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vnet_main_t *vnm = pem->vnet_main;
  const char *runtime_dir = pppoeclient_get_runtime_dir ();
  char path[512];
  char tmp_path[sizeof (path) + 8];
  char linux_ifname[IFNAMSIZ];
  u8 src_mac[6];
  u8 vlan_valid = 0, vlan_n_tags = 0, vlan_dot1ad = 0;
  u16 vlan_outer = 0, vlan_inner = 0;
  u16 vlan_outer_net, vlan_inner_net;
  /* v1 layout: session_id (2B) + ac_mac (6B) + src_mac (6B) + linux_ifname
   * (16B) = 30B.  v2 appends the session's VLAN tag stack (8B) so the
   * shutdown raw PADT can be emitted with the correct tags; readers accept
   * both lengths for backward compatibility. */
  u8 buf[sizeof (u16) + 6 + 6 + IFNAMSIZ + 8];
  size_t off;
  int fd;

  pppoeclient_session_file_path (c->sw_if_index, c->host_uniq, path, sizeof (path));
  mkdir (runtime_dir, 0755);

  /* Prefer the cached linux_ifname resolved at client creation; fall back to
   * a fresh lookup only if the cache was empty (e.g. hot-plugged netdev). */
  clib_memset (linux_ifname, 0, sizeof (linux_ifname));
  clib_memset (src_mac, 0, sizeof (src_mac));
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, c->sw_if_index);
  if (hw)
    {
      clib_memcpy (src_mac, hw->hw_address, 6);
      if (c->linux_ifname[0] != '\0')
	snprintf (linux_ifname, sizeof (linux_ifname), "%s", c->linux_ifname);
      else if (pppoeclient_get_linux_ifname (vnm, c->sw_if_index, linux_ifname,
					     sizeof (linux_ifname), 1) == 0)
	snprintf (c->linux_ifname, sizeof (c->linux_ifname), "%s", linux_ifname);
      else
	vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class,
		  "save_session: get_linux_ifname FAILED for sw_if_index %u", c->sw_if_index);
    }
  else
    vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class,
	      "save_session: no hw interface for sw_if_index %u", c->sw_if_index);

  u16 sid = clib_host_to_net_u16 (c->session_id);
  off = 0;
  clib_memcpy (buf + off, &sid, sizeof (sid));
  off += sizeof (sid);
  clib_memcpy (buf + off, c->ac_mac_address, 6);
  off += 6;
  clib_memcpy (buf + off, src_mac, 6);
  off += 6;
  clib_memcpy (buf + off, linux_ifname, IFNAMSIZ);
  off += IFNAMSIZ;

  pppoeclient_padt_vlan_from_client (c, &vlan_valid, &vlan_n_tags, &vlan_dot1ad, &vlan_outer,
				     &vlan_inner);
  if (!vlan_valid)
    vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class,
	      "save_session: wildcard sub-interface has no learned VLAN; "
	      "shutdown PADT will be untagged");
  vlan_outer_net = clib_host_to_net_u16 (vlan_outer);
  vlan_inner_net = clib_host_to_net_u16 (vlan_inner);
  buf[off++] = vlan_valid;
  buf[off++] = vlan_n_tags;
  buf[off++] = vlan_dot1ad;
  buf[off++] = 0; /* reserved */
  clib_memcpy (buf + off, &vlan_outer_net, sizeof (vlan_outer_net));
  off += sizeof (vlan_outer_net);
  clib_memcpy (buf + off, &vlan_inner_net, sizeof (vlan_inner_net));
  off += sizeof (vlan_inner_net);
  ASSERT (off == sizeof (buf));

  /* Atomic replace: write the full record to <path>.tmp, then rename() onto
   * <path>.  Guarantees that a reader on the next boot sees either the
   * previous file or the complete new one, never a torn partial file from
   * a crash between open(O_TRUNC) and the last write(). */
  snprintf (tmp_path, sizeof (tmp_path), "%s.tmp", path);
  fd = open (tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0)
    {
      int saved_errno = errno;

      vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class, "save_session: cannot create %s: %s",
		tmp_path, strerror (saved_errno));
      return;
    }

  size_t remaining = sizeof (buf);
  while (remaining > 0)
    {
      ssize_t n = write (fd, buf + (sizeof (buf) - remaining), remaining);
      if (n < 0)
	{
	  if (errno == EINTR)
	    continue;
	  {
	    int saved_errno = errno;

	    vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class,
		      "save_session: write %s failed: %s", tmp_path, strerror (saved_errno));
	  }
	  close (fd);
	  unlink (tmp_path);
	  return;
	}
      if (n == 0)
	break;
      remaining -= (size_t) n;
    }
  close (fd);

  if (remaining != 0)
    {
      vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class,
		"save_session: finalize %s failed: short write", path);
      unlink (tmp_path);
      return;
    }
  if (rename (tmp_path, path) < 0)
    {
      int saved_errno = errno;

      vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class, "save_session: finalize %s failed: %s",
		path, strerror (saved_errno));
      unlink (tmp_path);
      return;
    }

  vlib_log (VLIB_LOG_LEVEL_INFO, pppoeclient_log_class,
	    "saved session file %s: session_id=%u linux_ifname='%s' "
	    "src_mac=%02x:%02x:%02x:%02x:%02x:%02x ac_mac=%02x:%02x:%02x:%02x:%02x:%02x "
	    "vlan-valid=%u n-tags=%u outer=%u inner=%u",
	    path, c->session_id, linux_ifname, src_mac[0], src_mac[1], src_mac[2], src_mac[3],
	    src_mac[4], src_mac[5], c->ac_mac_address[0], c->ac_mac_address[1],
	    c->ac_mac_address[2], c->ac_mac_address[3], c->ac_mac_address[4], c->ac_mac_address[5],
	    vlan_valid, vlan_n_tags, vlan_outer, vlan_inner);
}

static void
pppoeclient_delete_session_file (u32 sw_if_index, u32 host_uniq)
{
  char path[512];
  pppoeclient_session_file_path (sw_if_index, host_uniq, path, sizeof (path));
  unlink (path);
}

static void
pppoeclient_mark_session_down (pppoeclient_t *c)
{
  pppox_main_t *pom = &pppox_main;
  u32 unit = ~0;

  if (c->pppox_sw_if_index != ~0 &&
      c->pppox_sw_if_index < vec_len (pom->virtual_interface_index_by_sw_if_index))
    {
      unit = pom->virtual_interface_index_by_sw_if_index[c->pppox_sw_if_index];
      if (unit != ~0 && !pool_is_free_index (pom->virtual_interfaces, unit))
	{
	  pppox_virtual_interface_t *t = pool_elt_at_index (pom->virtual_interfaces, unit);
	  t->pppoe_session_allocated = 0;
	}
    }
}

/* Lower the PPP/LCP state machine for a session that is going away.  Without
 * this the LCP echo timer keeps running after teardown, and a later echo
 * timeout drives cleanup_callback() into an unwanted automatic redial.
 *
 * NB: only call from explicit, non-reentrant main-thread admin paths such
 * as stop_session() / restart_session().  Do NOT call from
 * pppoeclient_teardown_session(), which is reachable from pppox
 * cleanup_callback() -> restart_session_with_reason(). */
void
pppoeclient_lower_ppp (pppoeclient_t *c)
{
  if (c->pppox_sw_if_index == ~0)
    return;

  pppox_lower_down (c->pppox_sw_if_index);
}

void
pppoeclient_teardown_session (pppoeclient_t *c, u8 send_padt)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u8 was_session = (__atomic_load_n (&c->state, __ATOMIC_ACQUIRE) == PPPOE_CLIENT_SESSION ||
		    c->session_id != 0 || __atomic_load_n (&c->tx_l2_len, __ATOMIC_ACQUIRE) != 0);
  u8 barrier_taken = 0;

  /* Close the session-duration bookkeeping before the session state is
   * cleared.  session_start_time is set to 0 on entry to SESSION only if
   * the client has never actually reached it; guard on the sentinel so
   * spurious teardowns from non-SESSION states don't double-count. */
  if (c->session_start_time > 0)
    {
      f64 now = vlib_time_now (pem->vlib_main);
      f64 duration = now - c->session_start_time;
      if (duration > 0)
	{
	  c->last_session_duration_seconds = (u32) duration;
	  c->total_session_seconds += (u64) duration;
	}
      c->session_start_time = 0;
    }

  if (c->session_id)
    {
      if (send_padt)
	{
	  if (send_pppoe_pkt (pem, c, PPPOE_PADT, c->session_id, 0 /* is_broadcast */) != 0)
	    vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class,
		      "failed to send PADT for session %u on %U, "
		      "BAS will hold stale session until its own timeout",
		      c->session_id, format_vnet_sw_if_index_name, vnet_get_main (),
		      c->sw_if_index);
	  else
	    pppoeclient_delete_session_file (c->sw_if_index, c->host_uniq);
	}
      else
	{
	  pppoeclient_delete_session_file (c->sw_if_index, c->host_uniq);
	}
      pppoeclient_delete_session_1 (c->sw_if_index, c->ac_mac_address, c->session_id);
    }

  /* Leave SESSION state first and drain in-flight workers before zeroing
   * session_id, tx_l2_len, tx_l2_template, ac_mac_address, or session_vlan. */
  if (__atomic_load_n (&c->state, __ATOMIC_ACQUIRE) == PPPOE_CLIENT_SESSION)
    __atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);

  if (was_session && vlib_num_workers () > 0 && !vlib_worker_thread_barrier_held ())
    {
      vlib_worker_thread_barrier_sync (pem->vlib_main);
      barrier_taken = 1;
    }

  c->session_id = 0;
  pppoeclient_mark_session_down (c);
  pppoeclient_clear_runtime_state (c);

  if (barrier_taken)
    vlib_worker_thread_barrier_release (pem->vlib_main);
}

void
pppoeclient_schedule_discovery (pppoeclient_t *c, f64 next_transmit)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 client_id = c - pem->clients;
  f64 now = vlib_time_now (pem->vlib_main);

  ASSERT (vlib_get_thread_index () == 0);
  __atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
  c->next_transmit = next_transmit;
  c->retry_count = 0;
  c->discovery_start_time = 0;
  if (next_transmit <= now)
    {
      pppoeclient_tw_stop (&c->discovery_timer_handle);
      vlib_process_signal_event_mt (pem->vlib_main, pppoeclient_process_node.index,
				    EVENT_PPPOE_CLIENT_WAKEUP, client_id);
    }
  else
    {
      pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY, client_id,
			    next_transmit - now);
    }
}

int
sync_pppoe_client_live_auth (pppoeclient_t *c)
{
  if (c->pppox_sw_if_index == ~0 || (c->username == 0 && c->password == 0))
    return 0;

  return pppox_set_auth (c->pppox_sw_if_index, c->username, c->password);
}

int
sync_pppoe_client_live_default_route4 (pppoeclient_t *c)
{
  if (c->pppox_sw_if_index == ~0)
    return 0;

  return pppox_set_add_default_route4 (c->pppox_sw_if_index, c->use_peer_route4);
}

int
sync_pppoe_client_live_default_route6 (pppoeclient_t *c)
{
  if (c->pppox_sw_if_index == ~0)
    return 0;

  return pppox_set_add_default_route6 (c->pppox_sw_if_index, c->use_peer_route6);
}

int
sync_pppoe_client_live_use_peer_dns (pppoeclient_t *c)
{
  if (c->pppox_sw_if_index == ~0)
    return 0;

  return pppox_set_use_peer_dns (c->pppox_sw_if_index, c->use_peer_dns);
}

void
pppoeclient_set_peer_dns (u32 pppox_sw_if_index, u32 dns1, u32 dns2)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  u32 client_index;

  if (pppox_sw_if_index == ~0 ||
      pppox_sw_if_index >= vec_len (pem->client_index_by_pppox_sw_if_index))
    return;

  client_index = pem->client_index_by_pppox_sw_if_index[pppox_sw_if_index];
  if (client_index == ~0 || pool_is_free_index (pem->clients, client_index))
    return;

  c = pool_elt_at_index (pem->clients, client_index);
  c->dns1 = dns1;
  c->dns2 = dns2;
}

void
pppoeclient_set_ipv6_state (u32 pppox_sw_if_index, const ip6_address_t *ip6_addr,
			    const ip6_address_t *ip6_peer_addr, u8 prefix_len)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  u32 client_index;

  if (pppox_sw_if_index == ~0 ||
      pppox_sw_if_index >= vec_len (pem->client_index_by_pppox_sw_if_index))
    return;

  client_index = pem->client_index_by_pppox_sw_if_index[pppox_sw_if_index];
  if (client_index == ~0 || pool_is_free_index (pem->clients, client_index))
    return;

  c = pool_elt_at_index (pem->clients, client_index);

  if (ip6_addr)
    c->ip6_addr = *ip6_addr;
  else
    ip6_address_set_zero (&c->ip6_addr);

  if (ip6_peer_addr)
    c->ip6_peer_addr = *ip6_peer_addr;
  else
    ip6_address_set_zero (&c->ip6_peer_addr);

  c->ipv6_prefix_len = prefix_len;
  c->use_peer_ipv6 = (prefix_len != 0 && !ip6_address_is_zero (&c->ip6_peer_addr));
}

u32
pppoeclient_access_max_ppp_payload (vnet_main_t *vnm, const pppoeclient_t *c)
{
  u32 link_mtu = 0;
  vnet_hw_interface_t *hw;
  vnet_sw_interface_t *sup_sw, *sw;

  if (vnm == 0 || c == 0)
    return PPPOECLIENT_MTU_DEFAULT;

  hw = vnet_get_hw_interface_or_null (vnm, c->hw_if_index);
  if (hw && hw->max_frame_size > hw->frame_overhead)
    link_mtu = vnet_hw_interface_get_mtu (vnm, c->hw_if_index);

  sup_sw = vnet_get_sw_interface_or_null (vnm, c->sup_sw_if_index);
  if (sup_sw && sup_sw->mtu[VNET_MTU_L3] > 0)
    link_mtu = link_mtu ? clib_min (link_mtu, sup_sw->mtu[VNET_MTU_L3]) : sup_sw->mtu[VNET_MTU_L3];

  sw = vnet_get_sw_interface_or_null (vnm, c->sw_if_index);
  if (sw && sw->mtu[VNET_MTU_L3] > 0)
    link_mtu = link_mtu ? clib_min (link_mtu, sw->mtu[VNET_MTU_L3]) : sw->mtu[VNET_MTU_L3];

  if (link_mtu == 0)
    return PPPOECLIENT_MTU_DEFAULT;

  if (link_mtu < PPP_MIN_MRU + 8)
    return 0;

  return clib_min (link_mtu - 8, (u32) 0xffffU);
}

u32
pppoeclient_padr_encoded_len (u16 l2_len, const pppoeclient_t *c, u16 cookie_len, u16 relay_len,
			      u16 max_payload)
{
  u16 service_name_len = c->service_name ? vec_len (c->service_name) : 0;
  u8 include_max_payload = (max_payload > PPPOECLIENT_MTU_DEFAULT);

  return l2_len + sizeof (pppoe_header_t) + sizeof (pppoe_tag_header_t) + service_name_len +
	 sizeof (pppoe_tag_header_t) + sizeof (u32) +
	 (cookie_len ? sizeof (pppoe_tag_header_t) + cookie_len : 0) +
	 (relay_len ? sizeof (pppoe_tag_header_t) + relay_len : 0) +
	 (include_max_payload ? sizeof (pppoe_tag_header_t) + sizeof (u16) : 0);
}

void
pppoeclient_set_effective_tx_mtu (u32 pppox_sw_if_index, u32 l3_mtu)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  u32 cap;

  c = pppoeclient_get_client_by_pppox_sw_if_index (pem, pppox_sw_if_index, 0);
  if (c == 0)
    return;

  if (__atomic_load_n (&c->state, __ATOMIC_ACQUIRE) != PPPOE_CLIENT_SESSION)
    {
      __atomic_store_n (&c->effective_tx_mtu, 0, __ATOMIC_RELEASE);
      return;
    }

  /* Cache only session/LCP/configured MTU bounds; TX paths clamp against the
   * live access carrier MTU per packet so a temporary carrier drop to <136B
   * never writes 0 here and erases a lower negotiated LCP peer MRU. */
  cap = __atomic_load_n (&c->session_max_payload, __ATOMIC_ACQUIRE);
  if (cap == 0)
    cap = PPPOECLIENT_MTU_DEFAULT;
  if (l3_mtu > 0 && l3_mtu < cap)
    cap = l3_mtu;
  if (c->mtu > 0 && c->mtu < cap)
    cap = c->mtu;
  if (cap < PPP_MIN_MRU)
    cap = PPP_MIN_MRU;
  __atomic_store_n (&c->effective_tx_mtu, (u16) clib_min (cap, (u32) 0xffffU), __ATOMIC_RELEASE);
}

u16
pppoeclient_requested_max_payload (vnet_main_t *vnm, const pppoeclient_t *c)
{
  u32 desired;
  u32 carrier_max;

  if (c == 0)
    return 0;

  desired = clib_max (c->mtu, c->mru);
  if (desired <= PPPOECLIENT_MTU_DEFAULT)
    return 0;

  carrier_max = pppoeclient_access_max_ppp_payload (vnm, c);
  desired = clib_min (desired, carrier_max);
  if (desired <= PPPOECLIENT_MTU_DEFAULT)
    return 0;

  return (u16) clib_min (desired, (u32) 0xffffU);
}

static_always_inline void
pppoeclient_append_tlv (unsigned char **cursor, u16 *tags_len, u16 type, const void *val, u16 len)
{
  unsigned char *p = *cursor;

  clib_mem_unaligned (p, u16) = clib_host_to_net_u16 (type);
  clib_mem_unaligned (p + 2, u16) = clib_host_to_net_u16 (len);
  if (len > 0 && val != 0)
    clib_memcpy (p + sizeof (pppoe_tag_header_t), val, len);

  *tags_len += sizeof (pppoe_tag_header_t) + len;
  *cursor = p + sizeof (pppoe_tag_header_t) + len;
}

int
send_pppoe_pkt (pppoeclient_main_t *pem, pppoeclient_t *c, u8 packet_code, u16 session_id,
		int is_broadcast)
{
  vlib_main_t *vm = pem->vlib_main;
  vnet_main_t *vnm = pem->vnet_main;
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, c->sw_if_index);
  vnet_sw_interface_t *sup_sw = vnet_get_sup_sw_interface (vnm, c->sw_if_index);
  vnet_sw_interface_t *sw = vnet_get_sw_interface (vnm, c->sw_if_index);
  vlib_buffer_t *b;
  u32 bi;
  pppoe_header_t *pppoe;
  u32 *to_next;
  vlib_frame_t *f;
  u8 src_mac[6];

  if (PREDICT_FALSE (hw == 0 || sup_sw == 0 || sw == 0))
    return -1;

  /* Interface(s) down? */
  if ((hw->flags & VNET_HW_INTERFACE_FLAG_LINK_UP) == 0)
    return -1;
  if ((sup_sw->flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) == 0)
    return -1;
  if ((sw->flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) == 0)
    return -1;

  /* Use packet template to get buffer (better performance via buffer reuse) */
  void *pkt = vlib_packet_template_get_packet (vm, &pem->packet_template, &bi);
  if (pkt == 0)
    {
      vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class, "buffer allocation failure");
      return -1;
    }

  /* Build a PPPOE discovery pkt from whole cloth */
  b = vlib_get_buffer (vm, bi);

  ASSERT (b->current_data == 0);

  f = vlib_get_frame_to_node (vm, hw->output_node_index);
  {
    static const u8 broadcast_mac[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    const u8 *dst_address = is_broadcast ? broadcast_mac : c->ac_mac_address;
    clib_memcpy (src_mac, hw->hw_address, 6);

    pppoe = pppoeclient_push_client_l2_header (vnm, c, b, ETHERNET_TYPE_PPPOE_DISCOVERY, src_mac,
					       dst_address);
  }

  pppoe->ver_type = PPPOE_VER_TYPE;
  pppoe->code = packet_code;
  pppoe->session_id = clib_host_to_net_u16 (session_id);
  /*
   * Append the PPPoE discovery tags inline so the final packet layout stays
   * explicit at the call site. Per RFC 2516 section 5.5, PADT carries zero
   * payload bytes (no Service-Name, Host-Uniq, or cookie tags).
   */
  {
    u16 l2_len = pppoeclient_get_client_tx_l2_len (vnm, c);

    if (packet_code == PPPOE_PADT)
      {
	pppoe->length = 0;
	b->current_length = l2_len + sizeof (pppoe_header_t);
      }
    else
      {
	unsigned char *cursor = (unsigned char *) (pppoe + 1);
	u16 tags_len = 0;
	u16 service_name_len = c->service_name ? vec_len (c->service_name) : 0;
	u16 cookie_len =
	  ((packet_code == PPPOE_PADR || packet_code == PPPOE_PADS) && vec_len (c->cookie_value)) ?
	    vec_len (c->cookie_value) :
	    0;
	/* RFC 2516 0x0110: echo the Relay-Session-Id we saw in the accepted
	 * PADO.  Only PADR answers a PADO, so only PADR carries it. */
	u16 relay_len = (packet_code == PPPOE_PADR && vec_len (c->relay_session_id)) ?
			  vec_len (c->relay_session_id) :
			  0;
	u16 tx_max_payload = 0;
	if (packet_code == PPPOE_PADI)
	  tx_max_payload = pppoeclient_requested_max_payload (vnm, c);
	else if (packet_code == PPPOE_PADR && c->negotiated_max_payload > PPPOECLIENT_MTU_DEFAULT)
	  tx_max_payload = (u16) clib_min ((u32) c->negotiated_max_payload,
					   pppoeclient_access_max_ppp_payload (vnm, c));
	u8 include_max_payload = (tx_max_payload > PPPOECLIENT_MTU_DEFAULT);
	u32 host_uniq_net = clib_host_to_net_u32 (c->host_uniq);

	/* Compute total packet size BEFORE writing to catch overflow early. */
	u32 total_len = l2_len + sizeof (pppoe_header_t) + sizeof (pppoe_tag_header_t) +
			service_name_len + sizeof (pppoe_tag_header_t) + sizeof (host_uniq_net) +
			(cookie_len ? sizeof (pppoe_tag_header_t) + cookie_len : 0) +
			(relay_len ? sizeof (pppoe_tag_header_t) + relay_len : 0) +
			(include_max_payload ? sizeof (pppoe_tag_header_t) + sizeof (u16) : 0);

	if (PREDICT_FALSE (total_len > vlib_buffer_get_default_data_size (vm)))
	  {
	    vlib_node_increment_counter (vm, pppoe_discovery_input_node.index,
					 PPPOE_N_ERROR + PPPOECLIENT_ERROR_BAD_LENGTH, 1);
	    vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class,
		      "discovery pkt too large (%u > %u), dropping", total_len,
		      vlib_buffer_get_default_data_size (vm));
	    vlib_buffer_free (vm, &bi, 1);
	    vlib_frame_free (vm, f);
	    return -2;
	  }

	/* add ServiceName tag. zero length means "accept any service" per RFC 2516. */
	pppoeclient_append_tlv (&cursor, &tags_len, PPPOE_TAG_SERVICE_NAME, c->service_name,
				service_name_len);

	/* adding HOST-UNIQ tag in network byte order. */
	pppoeclient_append_tlv (&cursor, &tags_len, PPPOE_TAG_HOST_UNIQ, &host_uniq_net,
				sizeof (host_uniq_net));

	/* attach cookie for padr/pads. */
	if (cookie_len)
	  pppoeclient_append_tlv (&cursor, &tags_len, PPPOE_TAG_AC_COOKIE, c->cookie_value,
				  cookie_len);

	/* echo the Relay-Session-Id of the accepted PADO (RFC 2516 0x0110). */
	if (relay_len)
	  pppoeclient_append_tlv (&cursor, &tags_len, PPPOE_TAG_RELAY_SESSION_ID,
				  c->relay_session_id, relay_len);

	/* RFC 4638: advertise PPP-Max-Payload when MTU/MRU > 1492 and carrier allows it. */
	if (include_max_payload)
	  {
	    u16 max_payload = clib_host_to_net_u16 (tx_max_payload);
	    pppoeclient_append_tlv (&cursor, &tags_len, PPPOE_TAG_PPP_MAX_PAYLOAD, &max_payload,
				    sizeof (max_payload));
	  }

	pppoe->length = clib_host_to_net_u16 (tags_len);
	b->current_length = l2_len + sizeof (pppoe_header_t) + tags_len;
      }
  }

  vnet_buffer (b)->sw_if_index[VLIB_TX] = c->sw_if_index;

  /* Enqueue the packet right now */
  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;

  vlib_put_frame_to_node (vm, hw->output_node_index, f);
  return 0;
}

/*
 * pppoeclient_output_ctrl_pkt - Send a PPP control packet directly to the
 * physical interface, bypassing the pppoeclient-session-output path which
 * does not work reliably from the main thread (process node context).
 *
 * @pppox_sw_if_index: software interface index of the pppox virtual interface
 * @ppp_data: PPP payload (protocol field + data, no address/control)
 * @ppp_len: length of ppp_data
 */
int
pppoeclient_output_ctrl_pkt (u32 pppox_sw_if_index, u8 *ppp_data, int ppp_len)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vlib_main_t *vm = vlib_get_main ();
  vnet_main_t *vnm = pem->vnet_main;
  pppoeclient_t *c;
  vlib_buffer_t *b;
  u32 bi;
  pppoe_header_t *pppoe;
  u32 *to_next;
  vlib_frame_t *f;
  vnet_hw_interface_t *hw;
  u8 src_mac[6];

  c = pppoeclient_get_client_by_pppox_sw_if_index (pem, pppox_sw_if_index, 0);
  if (c == 0 || __atomic_load_n (&c->state, __ATOMIC_ACQUIRE) != PPPOE_CLIENT_SESSION)
    return -1;

  {
    u32 max_ctrl_payload = __atomic_load_n (&c->effective_tx_mtu, __ATOMIC_ACQUIRE);
    u32 session_cap = __atomic_load_n (&c->session_max_payload, __ATOMIC_ACQUIRE);
    u32 carrier_max = pppoeclient_access_max_ppp_payload (vnm, c);

    if (PREDICT_FALSE (carrier_max < PPP_MIN_MRU))
      {
	vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class,
		  "access carrier MTU too small for ctrl pkt (carrier_max=%u), dropping",
		  carrier_max);
	return -1;
      }

    if (session_cap == 0)
      session_cap = PPPOECLIENT_MTU_DEFAULT;
    if (max_ctrl_payload == 0 || session_cap < max_ctrl_payload)
      max_ctrl_payload = session_cap;
    if (carrier_max < max_ctrl_payload)
      max_ctrl_payload = carrier_max;

    if (PREDICT_FALSE (ppp_len < (int) sizeof (u16) ||
		       (u32) ppp_len > max_ctrl_payload + sizeof (u16)))
      {
	vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class,
		  "ctrl pkt exceeds effective payload cap (%d > %u), dropping", ppp_len,
		  max_ctrl_payload + (u32) sizeof (u16));
	return -1;
      }
  }

  hw = vnet_get_sup_hw_interface (vnm, c->sw_if_index);
  if (PREDICT_FALSE (hw == 0))
    return -1;

  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return -1;

  b = vlib_get_buffer (vm, bi);
  ASSERT (b->current_data == 0);

  f = vlib_get_frame_to_node (vm, hw->output_node_index);

  /* Build complete PPPoE session frame: Ethernet + PPPoE + PPP payload.
   * Check total length BEFORE writing into the buffer. */
  u32 l2_len = pppoeclient_get_client_tx_l2_len (vnm, c);
  u32 total_len = l2_len + sizeof (pppoe_header_t) + ppp_len;

  if (PREDICT_FALSE (total_len > vlib_buffer_get_default_data_size (vm)))
    {
      vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class,
		"ctrl pkt too large (%u > %u), dropping", total_len,
		vlib_buffer_get_default_data_size (vm));
      vlib_buffer_free (vm, &bi, 1);
      vlib_frame_free (vm, f);
      return -1;
    }

  clib_memcpy (src_mac, hw->hw_address, 6);
  pppoe = pppoeclient_push_client_l2_header (vnm, c, b, ETHERNET_TYPE_PPPOE_SESSION, src_mac,
					     c->ac_mac_address);
  pppoe->ver_type = PPPOE_VER_TYPE;
  pppoe->code = PPPOE_SESSION_DATA;
  pppoe->session_id = clib_host_to_net_u16 (c->session_id);
  pppoe->length = clib_host_to_net_u16 (ppp_len);

  clib_memcpy ((u8 *) (pppoe + 1), ppp_data, ppp_len);
  b->current_length = total_len;

  vnet_buffer (b)->sw_if_index[VLIB_TX] = c->sw_if_index;

  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;

  vlib_put_frame_to_node (vm, hw->output_node_index, f);
  return 0;
}

u8
pppoeclient_get_access_mac (u32 client_index, u8 mac_out[6])
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  vnet_hw_interface_t *hw;

  if (mac_out == 0 || pool_is_free_index (pem->clients, client_index))
    return 0;

  c = pool_elt_at_index (pem->clients, client_index);
  hw = vnet_get_sup_hw_interface (pem->vnet_main, c->sw_if_index);
  if (hw == 0 || vec_len (hw->hw_address) < 6)
    return 0;

  clib_memcpy (mac_out, hw->hw_address, 6);
  return 1;
}

/*
 * Shutdown PADT cleanup is handled exclusively by pppoeclient_exit():
 * when VPP shuts down gracefully, the exit function reads the persisted
 * session file and sends a raw AF_PACKET PADT on the Linux netdev.  Startup
 * intentionally does not send raw PADTs because bringing the Linux interface
 * UP via AF_PACKET interferes with active RDMA ibverbs receive paths.
 *
 * If VPP crashes before pppoeclient_exit() runs, stale sessions are cleared
 * by BAS keepalive timeout or an external cleanup tool prior to restart.
 */

static int
pppoeclient_discovery_state (pppoeclient_main_t *pem, pppoeclient_t *c, f64 now)
{
  /*
   * State machine "DISCOVERY" state. Send a PADI packet
   * with exponential back-off: 1s → 2s → 4s → 8s → 16s → 30s (cap).
   */
  if (send_pppoe_pkt (pem, c, PPPOE_PADI, 0, 1 /* is_broadcast */) != 0)
    {
      /* Link was down or the buffer pool was exhausted — nothing went on
       * the wire, so don't burn a retry slot.  Poll again in a second. */
      c->next_transmit = now + 1.0;
      return 0;
    }

  c->retry_count++;

  f64 backoff;
  if (c->retry_count <= 5)
    backoff = (f64) (1 << (c->retry_count - 1)); /* 1, 2, 4, 8, 16 */
  else
    backoff = 30.0; /* cap at 30s */

  c->next_transmit = now + backoff;
  return 0;
}

static int
pppoeclient_request_state (pppoeclient_main_t *pem, pppoeclient_t *c, f64 now)
{
  /*
   * State machine "REQUEST" state. Send a PADR packet
   * with back-off: 1s -> 2s -> 4s -> 8s, then fall back to DISCOVERY.
   */
  int send_rv = send_pppoe_pkt (pem, c, PPPOE_PADR, 0, 0 /* is_broadcast */);
  if (send_rv == -2)
    {
      /* Permanent PADR oversize error (e.g. oversized cookie/relay): drop the
       * unencodable offer and fall back to DISCOVERY immediately. */
      pppoeclient_reset_request_offer (c);
      __atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
      c->next_transmit = now + 1.0;
      c->retry_count = 0;
      return 0;
    }

  c->retry_count++;
  if (c->retry_count > 7)
    {
      pppoeclient_reset_request_offer (c);
      __atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
      c->next_transmit = now;
      c->retry_count = 0;
      return 1;
    }

  if (send_rv != 0)
    {
      /* Transient link-down / buffer-alloc failure: poll again in 1s, bounded
       * by the retry_count budget above so REQUEST cannot spin forever. */
      c->next_transmit = now + 1.0;
      return 0;
    }

  f64 backoff;
  if (c->retry_count <= 4)
    backoff = (f64) (1 << (c->retry_count - 1)); /* 1, 2, 4, 8 */
  else
    backoff = 8.0; /* cap at 8s for REQUEST */

  c->next_transmit = now + backoff;
  return 0;
}

void
pppoeclient_tw_stop (u32 *handle_ptr)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 handle;

  if (handle_ptr == 0 || *handle_ptr == ~0U)
    return;

  handle = *handle_ptr;
  *handle_ptr = ~0U;

  if (!pem->tw_initialized)
    return;

  tw_timer_stop_1t_3w_1024sl_ov (&pem->tw, handle);
  if (pool_elts (pem->tw.timers) <= pem->tw_base_elts && pem->tw.fast_slot_bitmap)
    clib_memset (pem->tw.fast_slot_bitmap, 0, vec_len (pem->tw.fast_slot_bitmap) * sizeof (uword));
}

void
pppoeclient_tw_start (u32 *handle_ptr, u8 kind, u32 obj_index, f64 delay_sec)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vlib_main_t *vm = pem->vlib_main ? pem->vlib_main : vlib_get_main ();
  f64 now;
  f64 lag_sec = 0.0;
  f64 total_sec;
  f64 raw_ticks;
  u64 ticks;

  if (handle_ptr == 0)
    return;

  pppoeclient_tw_stop (handle_ptr);
  if (!pem->tw_initialized)
    return;

  now = vlib_time_now (vm);
  if (pool_elts (pem->tw.timers) <= pem->tw_base_elts)
    {
      pem->tw.last_run_time = clib_max (now, 1e-6);
      pem->tw.next_run_time = pem->tw.last_run_time + pem->tw.timer_interval;
    }
  else if (now > pem->tw.last_run_time)
    {
      lag_sec = now - pem->tw.last_run_time;
    }

  total_sec = lag_sec + clib_max (0.0, delay_sec);
  raw_ticks = total_sec * pem->tw.ticks_per_second;
  if (raw_ticks <= 1.0)
    ticks = 1;
  else if (raw_ticks >= (f64) (1ULL << 50))
    ticks = (1ULL << 50);
  else
    {
      ticks = (u64) raw_ticks;
      if ((f64) ticks < raw_ticks)
	ticks++;
    }

  *handle_ptr =
    tw_timer_start_1t_3w_1024sl_ov (&pem->tw, PPPOE_TW_USER_ID (kind, obj_index), 0, ticks);
  if (!pem->tw_in_process)
    vlib_process_signal_event (vm, pppoeclient_process_node.index, EVENT_PPPOE_CLIENT_TIMER, 0);
}

static void
pppoeclient_sm (f64 now, uword pool_index)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;

  /* Skip clients that have been freed from the pool. */
  if (pool_is_free_index (pem->clients, pool_index))
    return;

  c = pool_elt_at_index (pem->clients, pool_index);

  /* Administratively stopped or active-session clients do not run discovery
   * retransmissions. */
  if (c->admin_stopped || c->state == PPPOE_CLIENT_SESSION ||
      PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED (c->next_transmit))
    {
      pppoeclient_tw_stop (&c->discovery_timer_handle);
      return;
    }

  /* Time for us to do something with this client? */
  if (now < c->next_transmit)
    {
      if (c->discovery_timer_handle == ~0U)
	pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY, (u32) pool_index,
			      c->next_transmit - now);
      return;
    }

  if (c->state == PPPOE_CLIENT_DISCOVERY || c->state == PPPOE_CLIENT_REQUEST)
    {
      if (c->discovery_start_time <= 0)
	c->discovery_start_time = now;
      else if (c->timeout > 0 && (now - c->discovery_start_time) >= (f64) c->timeout)
	{
	  vlib_log (VLIB_LOG_LEVEL_DEBUG, pppoeclient_log_class,
		    "client %u discovery timeout (%us) elapsed, restarting PADI cycle",
		    (u32) (c - pem->clients), c->timeout);
	  pppoeclient_reset_request_offer (c);
	  __atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
	  c->retry_count = 0;
	  c->discovery_start_time = now;
	}
    }

again:
  switch (c->state)
    {
    case PPPOE_CLIENT_DISCOVERY: /* send a discover */
      if (pppoeclient_discovery_state (pem, c, now))
	goto again;
      break;

    case PPPOE_CLIENT_REQUEST: /* send a request */
      if (pppoeclient_request_state (pem, c, now))
	goto again;
      break;

    case PPPOE_CLIENT_SESSION: /* session allocated */
      pppoeclient_tw_stop (&c->discovery_timer_handle);
      return;

    default:
      vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class, "client %wd bogus state %d",
		c - pem->clients, (int) c->state);
      pppoeclient_tw_stop (&c->discovery_timer_handle);
      return;
    }

  if (!c->admin_stopped && c->state != PPPOE_CLIENT_SESSION &&
      !PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED (c->next_transmit))
    pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY, (u32) pool_index,
			  clib_max (pem->tw.timer_interval, c->next_transmit - now));
}

static_always_inline void
pppoeclient_client_free_resources (pppoeclient_t *c)
{
  pppoeclient_tw_stop (&c->discovery_timer_handle);
  vec_free (c->ac_name);
  vec_free (c->ac_name_filter);
  vec_free (c->service_name);
  if (c->username)
    pppoeclient_mem_zero_explicit (c->username, vec_len (c->username));
  vec_free (c->username);
  if (c->password)
    pppoeclient_mem_zero_explicit (c->password, vec_len (c->password));
  vec_free (c->password);
  vec_free (c->cookie_value);
  vec_free (c->relay_session_id);
  vec_free (c->control_history);
}

static u32 *
pppoeclient_tw_slot_ptr (pppoeclient_main_t *pem, u32 uid)
{
  u8 kind = (u8) PPPOE_TW_GET_KIND (uid);
  u32 idx = PPPOE_TW_GET_IDX (uid);

  if (kind == PPPOE_TW_KIND_DISCOVERY)
    {
      if (idx >= vec_len (pem->clients) || pool_is_free_index (pem->clients, idx))
	return 0;
      return &pool_elt_at_index (pem->clients, idx)->discovery_timer_handle;
    }

  return pppox_get_tw_timer_slot (kind, idx);
}

static void
pppoeclient_tw_expire (vlib_main_t *vm)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  f64 now = vlib_time_now (vm);
  u32 i, n;

  vec_reset_length (pem->tw_expired_vec);
  pem->tw_expired_vec =
    tw_timer_expire_timers_vec_1t_3w_1024sl_ov (&pem->tw, now, pem->tw_expired_vec);
  n = vec_len (pem->tw_expired_vec);
  if (n == 0)
    return;

  /* Pass 1: clear expired slot handles before running callbacks so a callback
   * that stops or re-arms a sibling timer in the same batch cannot collide. */
  for (i = 0; i < n; i++)
    {
      u32 uid = pem->tw_expired_vec[i];
      u32 *slot = pppoeclient_tw_slot_ptr (pem, uid);
      if (slot == 0 || *slot == ~0U || !tw_timer_handle_is_free_1t_3w_1024sl_ov (&pem->tw, *slot))
	{
	  pem->tw_expired_vec[i] = ~0U;
	  continue;
	}
      *slot = ~0U;
    }

  /* Pass 2: dispatch validated expirations. */
  for (i = 0; i < n; i++)
    {
      u32 uid = pem->tw_expired_vec[i];
      u32 *slot;
      u8 kind;
      u32 idx;

      if (uid == ~0U)
	continue;
      slot = pppoeclient_tw_slot_ptr (pem, uid);
      if (slot == 0 || *slot != ~0U)
	continue;

      kind = (u8) PPPOE_TW_GET_KIND (uid);
      idx = PPPOE_TW_GET_IDX (uid);
      if (kind == PPPOE_TW_KIND_DISCOVERY)
	{
	  pppoeclient_t *c = pool_elt_at_index (pem->clients, idx);
	  if (c->next_transmit > now && !PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED (c->next_transmit) &&
	      (c->next_transmit - now) <= pem->tw.timer_interval + 1e-3)
	    c->next_transmit = now;
	  pppoeclient_sm (now, idx);
	}
      else
	{
	  pppox_handle_tw_timer (kind, idx);
	}
    }

  vec_reset_length (pem->tw_expired_vec);
  if (pool_elts (pem->tw.timers) <= pem->tw_base_elts && pem->tw.fast_slot_bitmap)
    clib_memset (pem->tw.fast_slot_bitmap, 0, vec_len (pem->tw.fast_slot_bitmap) * sizeof (uword));
}

static uword
pppoeclient_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  uword event_type;
  uword *event_data = 0;
  pppoeclient_main_t *pem = &pppoeclient_main;

  while (1)
    {
      if (!pem->tw_initialized || pool_elts (pem->tw.timers) <= pem->tw_base_elts)
	vlib_process_wait_for_event (vm);
      else
	{
	  u32 ticks = tw_timer_first_expires_in_ticks_1t_3w_1024sl_ov (&pem->tw);
	  f64 now_wait = vlib_time_now (vm);
	  f64 target;
	  f64 wait_sec;

	  if (ticks == 0)
	    ticks = 1;
	  target = clib_max (pem->tw.next_run_time,
			     pem->tw.last_run_time + (f64) ticks * pem->tw.timer_interval);
	  wait_sec = clib_max (0.001, target - now_wait + 1e-4);
	  vlib_process_wait_for_event_or_clock (vm, wait_sec);
	}

      pem->tw_in_process = 1;
      for (;;)
	{
	  event_type = vlib_process_get_events (vm, &event_data);
	  if (event_type == ~0)
	    {
	      vec_reset_length (event_data);
	      break;
	    }
	  if (event_type == EVENT_PPPOE_CLIENT_WAKEUP)
	    {
	      f64 now = vlib_time_now (vm);
	      uword i;
	      for (i = 0; i < vec_len (event_data); i++)
		pppoeclient_sm (now, event_data[i]);
	    }
	  vec_reset_length (event_data);
	}

      if (pem->tw_initialized && pool_elts (pem->tw.timers) > pem->tw_base_elts)
	pppoeclient_tw_expire (vm);
      pem->tw_in_process = 0;
    }

  /* NOTREACHED */
  return 0;
}

void
pppoeclient_wakeup (uword client_index)
{
  vlib_process_signal_event_mt (vlib_get_main (), pppoeclient_process_node.index,
				EVENT_PPPOE_CLIENT_WAKEUP, client_index);
}

void
pppoeclient_set_auth (u32 client_index, u8 *username, u8 *password)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  u8 *new_username = 0;
  u8 *new_password = 0;

  if (pool_is_free_index (pem->clients, client_index))
    return;

  c = pool_elt_at_index (pem->clients, client_index);

  if (username)
    {
      new_username = vec_dup (username);
      pppoeclient_cli_trim_c_string (&new_username);
    }
  if (password)
    {
      new_password = vec_dup (password);
      pppoeclient_cli_trim_c_string (&new_password);
    }

  if (c->username)
    pppoeclient_mem_zero_explicit (c->username, vec_len (c->username));
  vec_free (c->username);
  if (c->password)
    pppoeclient_mem_zero_explicit (c->password, vec_len (c->password));
  vec_free (c->password);
  c->username = new_username;
  c->password = new_password;
}

void
pppoeclient_cli_trim_c_string (u8 **s)
{
  if (s == 0 || *s == 0)
    return;

  if (vec_len (*s) > 0 && vec_elt (*s, vec_len (*s) - 1) == 0)
    vec_set_len (*s, vec_len (*s) - 1);
}

VLIB_REGISTER_NODE (pppoeclient_process_node, static) = {
  .function = pppoeclient_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "pppoe-client-process",
  .process_log2_n_stack_bytes = 18,
};

void
pppoeclient_open_session (u32 client_index)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vlib_main_t *vm = pem->vlib_main;
  pppoeclient_t *c;

  if (pool_is_free_index (pem->clients, client_index))
    return;

  c = pool_elt_at_index (pem->clients, client_index);

  /* An explicit open always clears a previous administrative stop. */
  c->admin_stopped = 0;

  /* If already in SESSION or REQUEST, tear down the existing state first
   * so we don't leak the BAS session or leave stale bihash entries. Lower
   * PPP before teardown when leaving an active SESSION so echo/IPCP state and
   * installed routes/addresses are withdrawn immediately. */
  if (c->state == PPPOE_CLIENT_SESSION)
    {
      pppoeclient_lower_ppp (c);
      pppoeclient_teardown_session (c, 1 /* send_padt */);
    }
  else if (c->state == PPPOE_CLIENT_REQUEST)
    pppoeclient_teardown_session (c, 1 /* send_padt */);
  else
    pppoeclient_reset_request_offer (c);

  pppoeclient_tw_stop (&c->discovery_timer_handle);
  c->state = PPPOE_CLIENT_DISCOVERY;
  c->next_transmit = 0;
  c->retry_count = 0;
  c->discovery_start_time = vlib_time_now (vm);
  vlib_process_signal_event (vm, pppoeclient_process_node.index, EVENT_PPPOE_CLIENT_WAKEUP,
			     c - pem->clients);
}

static f64
pppoeclient_auth_backoff_delay (u32 failures)
{
  f64 delay;

  if (failures == 0)
    return PPPOECLIENT_AUTH_BACKOFF_BASE_SEC;

  /* 30s base, double each consecutive failure, hard-cap at 300s.
   * Cap failures before the shift to avoid undefined behavior when
   * failures >= 33 (shift by >= 32 on a 32-bit unsigned). */
  if (failures > 16)
    return PPPOECLIENT_AUTH_BACKOFF_CAP_SEC;
  delay = PPPOECLIENT_AUTH_BACKOFF_BASE_SEC * (f64) (1u << (failures - 1));
  if (delay > PPPOECLIENT_AUTH_BACKOFF_CAP_SEC)
    delay = PPPOECLIENT_AUTH_BACKOFF_CAP_SEC;
  return delay;
}

void
pppoeclient_restart_session_with_reason (u32 client_index, u8 disconnect_reason)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vlib_main_t *vm = pem->vlib_main;
  pppoeclient_t *c;
  f64 now = vlib_time_now (vm);
  f64 cooldown;

  if (pool_is_free_index (pem->clients, client_index))
    return;

  c = pool_elt_at_index (pem->clients, client_index);

  /* Automatic redials (PPP death, auth failure) must not resurrect a client
   * that the operator explicitly stopped.  An explicit restart carries the
   * ADMIN reason and clears the stop before proceeding. */
  if (c->admin_stopped && disconnect_reason != PPPOECLIENT_DISCONNECT_ADMIN)
    return;
  c->admin_stopped = 0;

  if (c->state == PPPOE_CLIENT_DISCOVERY && c->next_transmit > now &&
      !PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED (c->next_transmit))
    return;

  if (disconnect_reason == PPPOECLIENT_DISCONNECT_PPP_DEAD &&
      c->pending_disconnect_reason != PPPOECLIENT_DISCONNECT_NONE)
    disconnect_reason = c->pending_disconnect_reason;
  c->pending_disconnect_reason = PPPOECLIENT_DISCONNECT_NONE;

  c->last_disconnect_reason = disconnect_reason;
  c->total_reconnects++;

  if (disconnect_reason == PPPOECLIENT_DISCONNECT_AUTH_FAIL)
    {
      c->consecutive_auth_failures++;
      cooldown = pppoeclient_auth_backoff_delay (c->consecutive_auth_failures);
    }
  else
    {
      cooldown = pppoeclient_effective_cooldown (c);
    }

  cooldown *= pppoeclient_backoff_jitter_factor (pem->auth_backoff_jitter_fraction, &pem->rng_seed);

  /* On an explicit admin restart, PPP has not yet been torn down by
   * cleanup_callback; lower it first on the main thread so IPv4/IPv6
   * addresses and default routes are cleaned up immediately. */
  if (c->state == PPPOE_CLIENT_SESSION && disconnect_reason == PPPOECLIENT_DISCONNECT_ADMIN)
    pppoeclient_lower_ppp (c);

  pppoeclient_teardown_session (c, 1 /* send_padt */);
  pppoeclient_schedule_discovery (c, now + cooldown);
}

void
pppoeclient_restart_session (u32 client_index)
{
  pppoeclient_restart_session_with_reason (client_index, PPPOECLIENT_DISCONNECT_ADMIN);
}

void
pppoeclient_note_disconnect_reason (u32 client_index, u8 disconnect_reason)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;

  if (pool_is_free_index (pem->clients, client_index))
    return;

  c = pool_elt_at_index (pem->clients, client_index);
  if (disconnect_reason != PPPOECLIENT_DISCONNECT_NONE)
    c->pending_disconnect_reason = disconnect_reason;
}

void
pppoeclient_clear_auth_failures (u32 client_index)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;

  if (pool_is_free_index (pem->clients, client_index))
    return;
  c = pool_elt_at_index (pem->clients, client_index);
  __atomic_store_n (&c->consecutive_auth_failures, 0, __ATOMIC_RELEASE);
}

void
pppoeclient_stop_session (u32 client_index)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;

  if (pool_is_free_index (pem->clients, client_index))
    return;

  c = pool_elt_at_index (pem->clients, client_index);
  c->admin_stopped = 1;
  c->last_disconnect_reason = PPPOECLIENT_DISCONNECT_ADMIN;
  if (c->state == PPPOE_CLIENT_SESSION)
    pppoeclient_lower_ppp (c);
  pppoeclient_teardown_session (c, 1 /* send_padt */);
  pppoeclient_tw_stop (&c->discovery_timer_handle);
  c->state = PPPOE_CLIENT_DISCOVERY;
  /* Park the client so the process node does not retransmit PADI.
   * open_session or restart_session will reset next_transmit to 0. */
  c->next_transmit = PPPOECLIENT_NEXT_TRANSMIT_PARKED;
}

#define foreach_copy_field                                                                         \
  _ (sw_if_index)                                                                                  \
  _ (host_uniq)

static int
pppoeclient_add_del_internal (vnet_pppoeclient_add_del_args_t *a, u32 *pppox_sw_if_index)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c = 0;
  vlib_main_t *vm = pem->vlib_main;
  vnet_main_t *vnm = pem->vnet_main;
  pppoeclient_result_t result;
  u32 pppox_hw_if_index = ~0;
  vnet_sw_interface_t *sw;

  pppoeclient_lookup_1 (&pem->client_table, a->sw_if_index, a->host_uniq, &result);
  if (a->is_add)
    {
      /* adding a client: client must not already exist */
      if (result.fields.client_index != ~0)
	return VNET_API_ERROR_TUNNEL_EXIST;

      /* host-uniq 0 is indistinguishable from "tag absent" in the matching
       * code, so a client configured with 0 can never be matched when more
       * than one client shares the access interface. */
      if (a->host_uniq == 0)
	return VNET_API_ERROR_INVALID_VALUE;

      if ((a->mtu > 0 && (a->mtu < 576 || a->mtu > 0xFFFF)) ||
	  (a->mru > 0 && (a->mru < 576 || a->mru > 0xFFFF)) ||
	  (a->timeout > 0 && a->timeout > 86400) || (a->username && vec_len (a->username) > 255) ||
	  (a->password && vec_len (a->password) > 255))
	return VNET_API_ERROR_INVALID_VALUE;

      pool_get_aligned (pem->clients, c, CLIB_CACHE_LINE_BYTES);
      clib_memset (c, 0, sizeof (*c));
      c->discovery_timer_handle = ~0U;

      /* copy from arg structure */
#define _(x) c->x = a->x;
      foreach_copy_field;
#undef _
      c->ac_name_filter = vec_dup (a->ac_name_filter);
      c->service_name = vec_dup (a->service_name);

      sw = vnet_get_sw_interface_or_null (vnm, a->sw_if_index);
      if (sw == 0)
	{
	  pppoeclient_client_free_resources (c);
	  pool_put (pem->clients, c);
	  return VNET_API_ERROR_INVALID_INTERFACE;
	}

      /* Record the parent port and the configured VLAN classification.
       * pppoe-input runs after the standard ethernet-input demux, so it
       * only needs the resolved access sw_if_index; the classification is
       * kept to build an exact L2 template and the shutdown PADT. */
      if (sw->type == VNET_SW_INTERFACE_TYPE_SUB)
	{
	  vnet_sw_interface_t *sup_sw = vnet_get_sw_interface_or_null (vnm, sw->sup_sw_if_index);
	  if (sup_sw == 0 || sup_sw->type != VNET_SW_INTERFACE_TYPE_HARDWARE)
	    {
	      pppoeclient_client_free_resources (c);
	      pool_put (pem->clients, c);
	      return VNET_API_ERROR_INVALID_INTERFACE;
	    }
	  c->sup_sw_if_index = sw->sup_sw_if_index;
	  c->hw_if_index = sup_sw->hw_if_index;
	  c->vlan_match.n_tags =
	    sw->sub.eth.flags.two_tags ? 2 : (sw->sub.eth.flags.one_tag ? 1 : 0);
	  c->vlan_match.dot1ad = sw->sub.eth.flags.dot1ad;
	  c->vlan_match.outer_vlan_id = sw->sub.eth.outer_vlan_id;
	  c->vlan_match.inner_vlan_id = sw->sub.eth.inner_vlan_id;
	  c->vlan_match.default_sub = sw->sub.eth.flags.default_sub;
	  c->vlan_match.exact_match = sw->sub.eth.flags.exact_match;
	  /* outer_vlan_id_any is recorded so the client never fabricates an
	   * exact tag stack from an unset outer VLAN.  VPP's ethernet-input
	   * does not implement outer-any matching (interface_cli.c rejects
	   * "dot1q any", ethernet_sw_interface_get_config() marks the
	   * interface unsupported), so this only keeps the API path
	   * consistent; inner_vlan_id_any is the wildcard that actually
	   * matches traffic. */
	  c->vlan_match.outer_any = sw->sub.eth.flags.outer_vlan_id_any;
	  c->vlan_match.inner_any = sw->sub.eth.flags.inner_vlan_id_any;
	}
      else if (sw->type == VNET_SW_INTERFACE_TYPE_HARDWARE)
	{
	  c->sup_sw_if_index = a->sw_if_index;
	  c->hw_if_index = sw->hw_if_index;
	  c->vlan_match.n_tags = 0;
	  c->vlan_match.exact_match = 1;
	}
      else
	{
	  pppoeclient_client_free_resources (c);
	  pool_put (pem->clients, c);
	  return VNET_API_ERROR_INVALID_INTERFACE;
	}

      /* Check if interface is an ethernet hardware interface */
      {
	vnet_hw_interface_t *hw = vnet_get_hw_interface_or_null (vnm, c->hw_if_index);
	if (hw == 0)
	  {
	    pppoeclient_client_free_resources (c);
	    pool_put (pem->clients, c);
	    return VNET_API_ERROR_INVALID_INTERFACE;
	  }
	vnet_hw_interface_class_t *hw_class = vnet_get_hw_interface_class (vnm, hw->hw_class_index);
	if (hw_class->index != ethernet_hw_interface_class.index)
	  {
	    pppoeclient_client_free_resources (c);
	    pool_put (pem->clients, c);
	    return VNET_API_ERROR_INVALID_INTERFACE;
	  }
      }

      if (pppoeclient_access_max_ppp_payload (vnm, c) < PPP_MIN_MRU)
	{
	  pppoeclient_client_free_resources (c);
	  pool_put (pem->clients, c);
	  return VNET_API_ERROR_INVALID_VALUE;
	}

      /* Cache the Linux interface name while the NIC device is active. */
      (void) pppoeclient_get_linux_ifname (vnm, c->sw_if_index, c->linux_ifname,
					   sizeof (c->linux_ifname), 0);

      /* Cache the session-data L2 encap; the AC MAC is filled in when the
       * session is established. */
      pppoeclient_update_tx_l2_template (c);

      result.fields.client_index = c - pem->clients;

      pppox_hw_if_index = pppox_allocate_interface (result.fields.client_index);
      if (pppox_hw_if_index == ~0)
	{
	  pppoeclient_client_free_resources (c);
	  pool_put (pem->clients, c);
	  return VNET_API_ERROR_LIMIT_EXCEEDED;
	}
      c->pppox_hw_if_index = pppox_hw_if_index;
      vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, pppox_hw_if_index);
      c->pppox_sw_if_index = *pppox_sw_if_index = hi->sw_if_index;

      /* Apply the operator-supplied interface name (if any) before the
       * session surfaces anywhere observable. Falls back to pppoxN when
       * custom_ifname is empty. */
      if (a->custom_ifname && vec_len (a->custom_ifname))
	{
	  int name_rv = pppox_set_interface_name (*pppox_sw_if_index, a->custom_ifname);
	  if (name_rv != 0)
	    {
	      *pppox_sw_if_index = ~0;
	      pppox_free_interface (pppox_hw_if_index);
	      pppoeclient_client_free_resources (c);
	      pool_put (pem->clients, c);
	      return name_rv;
	    }
	}

      /* Apply optional single-step options and credentials before dialing. */
      if (a->mtu > 0)
	{
	  c->mtu = a->mtu;
	  pppox_set_configured_mtu (*pppox_sw_if_index, a->mtu);
	}
      if (a->mru > 0)
	{
	  c->mru = a->mru;
	  pppox_set_configured_mru (*pppox_sw_if_index, (u16) a->mru);
	}
      if (a->timeout > 0)
	c->timeout = a->timeout;
      if (a->use_peer_dns)
	{
	  c->use_peer_dns = 1;
	  pppox_set_use_peer_dns (*pppox_sw_if_index, 1);
	}
      if (a->add_default_route4)
	{
	  c->use_peer_route4 = 1;
	  pppox_set_add_default_route4 (*pppox_sw_if_index, 1);
	}
      if (a->add_default_route6)
	{
	  c->use_peer_route6 = 1;
	  pppox_set_add_default_route6 (*pppox_sw_if_index, 1);
	}
      if (a->username)
	{
	  c->username = vec_dup (a->username);
	  pppoeclient_cli_trim_c_string (&c->username);
	}
      if (a->password)
	{
	  c->password = vec_dup (a->password);
	  pppoeclient_cli_trim_c_string (&c->password);
	}
      if (c->username != 0 || c->password != 0)
	pppox_set_auth_no_open (*pppox_sw_if_index, c->username, c->password);

      c->discovery_start_time = vlib_time_now (vm);

      if (pppoeclient_update_1 (&pem->client_table, a->sw_if_index, a->host_uniq, &result) != 0)
	{
	  *pppox_sw_if_index = ~0;
	  pppox_free_interface (pppox_hw_if_index);
	  pppoeclient_client_free_resources (c);
	  pool_put (pem->clients, c);
	  return VNET_API_ERROR_LIMIT_EXCEEDED;
	}

      vec_validate_init_empty (pem->client_index_by_pppox_sw_if_index, *pppox_sw_if_index, ~0);
      pem->client_index_by_pppox_sw_if_index[*pppox_sw_if_index] = result.fields.client_index;

      {
	int if_rv = pppoeclient_client_if_add (pem, c, result.fields.client_index);
	if (if_rv != 0)
	  {
	    pppoeclient_client_if_del (pem, c, result.fields.client_index);
	    pem->client_index_by_pppox_sw_if_index[*pppox_sw_if_index] = ~0;
	    pppoeclient_delete_1 (&pem->client_table, a->sw_if_index, a->host_uniq);
	    *pppox_sw_if_index = ~0;
	    pppox_free_interface (pppox_hw_if_index);
	    pppoeclient_client_free_resources (c);
	    pool_put (pem->clients, c);
	    return if_rv;
	  }
      }

      /* Add the interface output node to pppoeclient_session_output_node if not already
       * present.  Physical interfaces are few, so once added the entry is never removed. */
      {
	vnet_hw_interface_t *phy_hi = vnet_get_hw_interface (vnm, c->hw_if_index);
	u32 edge =
	  vlib_node_get_next (vm, pppoeclient_session_output_node.index, phy_hi->output_node_index);
	if (~0 == edge)
	  {
	    c->hw_output_next_index = vlib_node_add_next (vm, pppoeclient_session_output_node.index,
							  phy_hi->output_node_index);
	  }
	else
	  {
	    c->hw_output_next_index = edge;
	  }
      }
      /* Wake the process node: a bare 'create pppoe client' should start
       * dialing immediately instead of waiting for the idle-timeout wakeup
       * (up to 100 s). */
      pppoeclient_wakeup (result.fields.client_index);
    }
  else
    {
      /* deleting a client: client must exist */
      if (result.fields.client_index == ~0)
	return VNET_API_ERROR_NO_SUCH_ENTRY;

      c = pool_elt_at_index (pem->clients, result.fields.client_index);

      /* Send an LCP Terminate-Request while the session is still
       * SESSION-state and the pppox mapping is intact, then tear the
       * session down (PADT + park) and free the pppox interface.
       * Note above operations should be done synchronously in main
       * thread, otherwise the packet might be lost. */
      pppox_lcp_terminate (c->pppox_sw_if_index);

      pppoeclient_stop_session (result.fields.client_index);

      pppox_free_interface (c->pppox_hw_if_index);

      pppoeclient_client_if_del (pem, c, result.fields.client_index);
      pppoeclient_delete_session_file (c->sw_if_index, c->host_uniq);

      pppoeclient_delete_1 (&pem->client_table, a->sw_if_index, a->host_uniq);

      /* Workers dereference pem->clients (session-input/session-output) and
       * client_index_by_pppox_sw_if_index (pppoeclient_get_client_by_pppox_sw_if_index)
       * after bihash lookups.  Barrier-sync so no worker can still hold the
       * freed pool entry or a stale mapping vector pointer. */
      vlib_worker_thread_barrier_sync (vm);
      pem->client_index_by_pppox_sw_if_index[c->pppox_sw_if_index] = ~0;
      pppoeclient_client_free_resources (c);
      pool_put (pem->clients, c);
      vlib_worker_thread_barrier_release (vm);
    }

  return 0;
}

int
vnet_pppoeclient_add_del (vnet_pppoeclient_add_del_args_t *a, u32 *pppox_sw_if_index)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vlib_main_t *vm = pem->vlib_main;
  int rv;

  /* The client pool, the bihash tables and the per-super-interface client
   * list are read by worker data paths.  Hold the barrier across the whole
   * add/del so a worker can never observe a half-published client, a freed
   * pool slot or a reallocated vector.  Recursive barriers are tolerated,
   * which matters because the interface add/del callback below re-enters
   * this function. */
  vlib_worker_thread_barrier_sync (vm);
  rv = pppoeclient_add_del_internal (a, pppox_sw_if_index);
  vlib_worker_thread_barrier_release (vm);

  return rv;
}

/* An access interface (physical port or one of its sub-interfaces) is going
 * away: delete every client configured on it before the sw_if_index is
 * recycled.  Without this, discovery retransmits keep dereferencing the
 * freed interface (debug ASSERT, release stale-slot use). */
static clib_error_t *
pppoeclient_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 *victims = 0;
  pppoeclient_t *c;
  u32 i;

  if (is_add || pem->vlib_main == 0)
    return 0;

  pool_foreach (c, pem->clients)
    {
      if (c->sw_if_index == sw_if_index || c->sup_sw_if_index == sw_if_index)
	vec_add1 (victims, (u32) (c - pem->clients));
    }

  if (vec_len (victims) == 0)
    return 0;

  /* The interface is going away: clear its client refcount so a recycled
   * sw_if_index cannot be mistaken for a live client port. */
  if (sw_if_index < vec_len (pem->client_refcount_by_sw_if_index))
    pem->client_refcount_by_sw_if_index[sw_if_index] = 0;

  for (i = 0; i < vec_len (victims); i++)
    {
      pppoeclient_t *victim;
      vnet_pppoeclient_add_del_args_t a;
      u32 pppox_sw_if_index = ~0;

      if (pool_is_free_index (pem->clients, victims[i]))
	continue;
      victim = pool_elt_at_index (pem->clients, victims[i]);

      clib_memset (&a, 0, sizeof (a));
      a.is_add = 0;
      a.sw_if_index = victim->sw_if_index;
      a.host_uniq = victim->host_uniq;
      (void) vnet_pppoeclient_add_del (&a, &pppox_sw_if_index);
    }

  vec_free (victims);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (pppoeclient_sw_interface_add_del);

clib_error_t *
pppoeclient_init (vlib_main_t *vm)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u8 *packet_data;
  ethernet_header_t *eth;
  pppoe_header_t *pppoe;

  pem->vnet_main = vnet_get_main ();
  pem->vlib_main = vm;

  pem->discovery_fq_index = ~0;
  {
    vlib_node_t *dn = vlib_get_node_by_name (vm, (u8 *) "pppoe-discovery-input");
    if (dn)
      {
	vlib_handoff_alloc_queues_args_t args = {
	  .node_index = dn->index,
	  .queue_size = 1024,
	};
	pem->discovery_fq_index = vlib_handoff_alloc_queues (&args);
      }
    else
      clib_warning ("pppoeclient: discovery-input node not found");
  }

  pppoeclient_log_class = vlib_log_register_class ("pppoeclient", "main");

  /* Create the hash table  */
  clib_bihash_init_8_8 (&pem->client_table, "pppoe client table", PPPOE_CLIENT_NUM_BUCKETS,
			PPPOE_CLIENT_MEMORY_SIZE);
  pem->lazy_initialized = 1;

  /* Initialize packet template for PPPoE discovery packets */
  packet_data = 0;
  vec_validate (packet_data, sizeof (ethernet_header_t) + sizeof (pppoe_header_t) - 1);
  eth = (ethernet_header_t *) packet_data;
  eth->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_DISCOVERY);
  clib_memset (eth->dst_address, 0, 6);
  clib_memset (eth->src_address, 0, 6);
  pppoe = (pppoe_header_t *) (eth + 1);
  pppoe->ver_type = PPPOE_VER_TYPE;
  pppoe->code = 0;
  pppoe->session_id = 0;
  pppoe->length = 0;

  vlib_packet_template_init (vm, &pem->packet_template, packet_data, vec_len (packet_data), 4,
			     "pppoe-discovery-packet");
  vec_free (packet_data);

  pem->auth_backoff_jitter_fraction = 0.0;
  tw_timer_wheel_init_1t_3w_1024sl_ov (&pem->tw, 0, 0.05 /* 50ms tick */, ~0U);
  pem->tw.last_run_time = clib_max (vlib_time_now (vm), 1e-6);
  pem->tw.next_run_time = pem->tw.last_run_time + pem->tw.timer_interval;
  pem->tw_base_elts = pool_elts (pem->tw.timers);
  pem->tw_expired_vec = 0;
  pem->tw_initialized = 1;
  pem->tw_in_process = 0;
  {
    f64 t = vlib_time_now (vm);
    u64 tb = 0;
    u64 mixed;

    clib_memcpy (&tb, &t, sizeof (tb));
    mixed = clib_cpu_time_now () ^ tb ^ (tb >> 32);
    pem->rng_seed = (u32) (mixed ^ (mixed >> 32)) ^ random_default_seed ();
    if (pem->rng_seed == 0)
      pem->rng_seed = 0x9e3779b9U;
  }

  /* The 0x8863/0x8864 ethertypes are registered once for the whole plugin
   * by pppoe_init() (pppoe.c), which owns pppoe-input.  This module does
   * not call ethernet_register_input_type(): pppoe-input selects the client
   * or AC branch from the ingress sw_if_index after the standard
   * ethernet-input VLAN demux, so both roles share the ethertypes without
   * overwriting each other's handler. */

  return 0;
}

VLIB_INIT_FUNCTION (pppoeclient_init);

typedef struct
{
  char linux_ifname[IFNAMSIZ];
  u8 src_mac[6];
  u8 dst_mac[6];
  u16 session_id;
  u8 vlan_valid;
  u8 n_tags;
  u8 dot1ad;
  u16 outer_vlan_id;
  u16 inner_vlan_id;
} pppoeclient_exit_padt_t;

typedef struct
{
  char linux_ifname[IFNAMSIZ];
  u8 was_down;
} pppoeclient_exit_iface_t;

/*
 * pppoeclient_send_padt_raw_on_iface — send a single PADT frame via AF_PACKET
 * on a Linux netdev that the caller has already brought UP.
 */
static void
pppoeclient_send_padt_raw_on_iface (const pppoeclient_exit_padt_t *p)
{
  int fd;
  struct sockaddr_ll addr;
  u8 frame[64];
  struct ifreq ifr;
  u16 off;
  u16 tci;

  fd = socket (AF_PACKET, SOCK_RAW, htons (ETH_P_ALL));
  if (fd < 0)
    {
      int saved_errno = errno;

      vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class, "raw socket failed: %s",
		strerror (saved_errno));
      return;
    }

  clib_memset (&ifr, 0, sizeof (ifr));
  snprintf (ifr.ifr_name, sizeof (ifr.ifr_name), "%s", p->linux_ifname);
  if (ioctl (fd, SIOCGIFINDEX, &ifr) < 0)
    {
      int saved_errno = errno;

      vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class, "SIOCGIFINDEX(%s) failed: %s",
		p->linux_ifname, strerror (saved_errno));
      close (fd);
      return;
    }

  /* Build PADT: Ethernet addresses, optional 802.1Q/802.1ad tag stack, then
   * the 6-byte PPPoE header. */
  clib_memcpy (frame + 0, p->dst_mac, 6);
  clib_memcpy (frame + 6, p->src_mac, 6);
  off = 12;
  if (p->vlan_valid && p->n_tags > 0)
    {
      frame[off++] = p->dot1ad ? 0x88 : 0x81;
      frame[off++] = p->dot1ad ? 0xa8 : 0x00;
      tci = clib_host_to_net_u16 (p->outer_vlan_id & 0xfff);
      clib_memcpy (frame + off, &tci, sizeof (tci));
      off += sizeof (tci);
      if (p->n_tags > 1)
	{
	  frame[off++] = 0x81;
	  frame[off++] = 0x00; /* inner tag is always 802.1Q */
	  tci = clib_host_to_net_u16 (p->inner_vlan_id & 0xfff);
	  clib_memcpy (frame + off, &tci, sizeof (tci));
	  off += sizeof (tci);
	}
    }
  frame[off++] = 0x88;
  frame[off++] = 0x63; /* EtherType PPPoE Discovery */
  frame[off++] = 0x11; /* ver=1 type=1 */
  frame[off++] = 0xa7; /* code = PADT */
  frame[off++] = (p->session_id >> 8) & 0xff;
  frame[off++] = p->session_id & 0xff;
  frame[off++] = 0x00;
  frame[off++] = 0x00; /* payload length = 0 */

  clib_memset (&addr, 0, sizeof (addr));
  addr.sll_family = AF_PACKET;
  addr.sll_ifindex = ifr.ifr_ifindex;
  addr.sll_halen = 6;
  clib_memcpy (addr.sll_addr, p->dst_mac, 6);

  if (sendto (fd, frame, off, 0, (struct sockaddr *) &addr, sizeof (addr)) < 0)
    {
      int saved_errno = errno;

      vlib_log (VLIB_LOG_LEVEL_ERR, pppoeclient_log_class, "raw PADT sendto failed: %s",
		strerror (saved_errno));
    }
  else
    vlib_log (VLIB_LOG_LEVEL_INFO, pppoeclient_log_class,
	      "sent PADT via raw socket on %s session %u vlan-valid %u n-tags %u outer %u "
	      "inner %u",
	      p->linux_ifname, p->session_id, p->vlan_valid, p->n_tags, p->outer_vlan_id,
	      p->inner_vlan_id);

  close (fd);
}

/*
 * pppoeclient_get_linux_ifname — resolve the Linux network interface name
 * for a VPP sw_if_index.  For RDMA interfaces the Linux device coexists
 * with VPP, so we can send raw frames through it during shutdown.
 *
 * Strategy: read the VPP hw interface's PCI address from /sys, then scan
 * /sys/class/net/ to find a Linux interface on the same PCI device.
 * This works even when VPP has changed the MAC address (locally administered).
 */
int
pppoeclient_get_linux_ifname (vnet_main_t *vnm, u32 sw_if_index, char *buf, size_t buf_len,
			      u8 noisy)
{
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  if (!hw)
    return -1;

  /* Use VPP's device_class format function to extract the Linux interface name.
   * For RDMA, format_rdma_device() outputs "netdev <linux_ifname> pci-addr ..."
   * This avoids MAC matching (which fails when VPP uses locally-administered
   * MAC) and avoids depending on RDMA internal struct layout. */
  vnet_device_class_t *dc = vnet_get_device_class (vnm, hw->dev_class_index);
  if (noisy)
    vlib_log (VLIB_LOG_LEVEL_DEBUG, pppoeclient_log_class,
	      "get_linux_ifname: sw_if_index=%u dev_class='%s' "
	      "format_device=%p dev_instance=%u",
	      sw_if_index, dc ? dc->name : "NULL", dc ? (void *) dc->format_device : 0,
	      hw->dev_instance);
  if (dc && dc->format_device)
    {
      u8 *s = 0;
      s = format (s, "%U", dc->format_device, hw->dev_instance, /* verbose */ 0);
      if (s && vec_len (s) > 0)
	{
	  /* Null-terminate the vec for strstr */
	  vec_add1 (s, 0);
	  if (noisy)
	    vlib_log (VLIB_LOG_LEVEL_DEBUG, pppoeclient_log_class,
		      "get_linux_ifname: format_device output='%s'", (char *) s);
	  /* Output looks like: "netdev enp6s0f1 pci-addr 0000:06:00.1\n..."
	   * Parse out the interface name after "netdev " */
	  char *p = strstr ((char *) s, "netdev ");
	  if (p)
	    {
	      p += 7; /* skip "netdev " */
	      char *end = p;
	      while (*end && *end != ' ' && *end != '\n' && *end != '\t')
		end++;
	      size_t len = end - p;
	      if (len > 0 && len < buf_len)
		{
		  clib_memcpy (buf, p, len);
		  buf[len] = '\0';
		  if (noisy)
		    vlib_log (VLIB_LOG_LEVEL_DEBUG, pppoeclient_log_class,
			      "get_linux_ifname: resolved '%s'", buf);
		  vec_free (s);
		  return 0;
		}
	    }
	  else if (noisy)
	    vlib_log (VLIB_LOG_LEVEL_DEBUG, pppoeclient_log_class,
		      "get_linux_ifname: 'netdev ' not found in output");
	}
      else if (noisy)
	vlib_log (VLIB_LOG_LEVEL_DEBUG, pppoeclient_log_class,
		  "get_linux_ifname: format_device returned empty");
      vec_free (s);
    }

  /* Fallback: scan /sys/class/net/ for an interface whose hw address matches.
   * This works for non-RDMA interfaces (e.g., af_packet, tap) where VPP
   * doesn't modify the MAC. */
  {
    struct if_nameindex *ifs = if_nameindex (), *p;
    if (!ifs)
      return -1;

    int sfd = socket (AF_INET, SOCK_DGRAM, 0);
    if (sfd < 0)
      {
	if_freenameindex (ifs);
	return -1;
      }

    for (p = ifs; p->if_index != 0; p++)
      {
	struct ifreq ifr;
	clib_memset (&ifr, 0, sizeof (ifr));
	snprintf (ifr.ifr_name, sizeof (ifr.ifr_name), "%s", p->if_name);
	if (ioctl (sfd, SIOCGIFHWADDR, &ifr) == 0)
	  {
	    if (clib_memcmp (ifr.ifr_hwaddr.sa_data, hw->hw_address, 6) == 0)
	      {
		snprintf (buf, buf_len, "%s", p->if_name);
		close (sfd);
		if_freenameindex (ifs);
		return 0;
	      }
	  }
      }
    close (sfd);
    if_freenameindex (ifs);
  }

  return -1;
}

static clib_error_t *
pppoeclient_exit (vlib_main_t *vm)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  pppox_main_t *pom = &pppox_main;
  pppoeclient_exit_padt_t *padts = 0;
  pppoeclient_exit_iface_t *ifaces = 0;
  u32 i;

  pom->is_shutting_down = 1;

  /* Collect active sessions (from persisted session files or live memory)
   * so we can bring each unique Linux netdev UP once, sleep once for link
   * settle, emit all raw PADTs, and restore DOWN state cleanly. */
  pool_foreach (c, pem->clients)
    {
      char path[512];
      char linux_ifname[IFNAMSIZ];
      u8 file_ac_mac[6] = { 0 }, file_src_mac[6] = { 0 };
      u16 file_sid = 0;
      u8 file_vlan_valid = 0, file_vlan_n_tags = 0, file_vlan_dot1ad = 0;
      u16 file_vlan_outer = 0, file_vlan_inner = 0;
      int fd, ok = 0;

      clib_memset (linux_ifname, 0, sizeof (linux_ifname));
      pppoeclient_session_file_path (c->sw_if_index, c->host_uniq, path, sizeof (path));
      fd = open (path, O_RDONLY);
      if (fd >= 0)
	{
	  u8 buf[sizeof (u16) + 6 + 6 + IFNAMSIZ + 8];
	  size_t got = 0;

	  while (got < sizeof (buf))
	    {
	      ssize_t n = read (fd, buf + got, sizeof (buf) - got);
	      if (n < 0)
		{
		  if (errno == EINTR)
		    continue;
		  break;
		}
	      if (n == 0)
		break;
	      got += (size_t) n;
	    }
	  close (fd);

	  if (got == sizeof (buf) || got == sizeof (buf) - 8)
	    {
	      size_t off = 0;
	      clib_memcpy (&file_sid, buf + off, sizeof (file_sid));
	      file_sid = clib_net_to_host_u16 (file_sid);
	      off += sizeof (file_sid);
	      clib_memcpy (file_ac_mac, buf + off, 6);
	      off += 6;
	      clib_memcpy (file_src_mac, buf + off, 6);
	      off += 6;
	      clib_memcpy (linux_ifname, buf + off, IFNAMSIZ);
	      linux_ifname[IFNAMSIZ - 1] = '\0';
	      off += IFNAMSIZ;
	      if (got == sizeof (buf))
		{
		  u16 vlan_tmp;
		  file_vlan_valid = buf[off++];
		  file_vlan_n_tags = buf[off++];
		  file_vlan_dot1ad = buf[off++];
		  off++; /* reserved */
		  clib_memcpy (&vlan_tmp, buf + off, sizeof (vlan_tmp));
		  off += sizeof (vlan_tmp);
		  file_vlan_outer = clib_net_to_host_u16 (vlan_tmp);
		  clib_memcpy (&vlan_tmp, buf + off, sizeof (vlan_tmp));
		  off += sizeof (vlan_tmp);
		  file_vlan_inner = clib_net_to_host_u16 (vlan_tmp);
		}
	      ok = (linux_ifname[0] != '\0');
	    }
	}

      if (ok && file_sid != 0)
	{
	  pppoeclient_exit_padt_t p = { 0 };
	  u8 vlan_valid = file_vlan_valid, vlan_n_tags = file_vlan_n_tags;
	  u8 vlan_dot1ad = file_vlan_dot1ad;
	  u16 vlan_outer = file_vlan_outer, vlan_inner = file_vlan_inner;

	  if (!vlan_valid)
	    pppoeclient_padt_vlan_from_client (c, &vlan_valid, &vlan_n_tags, &vlan_dot1ad,
					       &vlan_outer, &vlan_inner);
	  clib_memcpy (p.linux_ifname, linux_ifname, IFNAMSIZ);
	  clib_memcpy (p.src_mac, file_src_mac, 6);
	  clib_memcpy (p.dst_mac, file_ac_mac, 6);
	  p.session_id = file_sid;
	  p.vlan_valid = vlan_valid;
	  p.n_tags = vlan_n_tags;
	  p.dot1ad = vlan_dot1ad;
	  p.outer_vlan_id = vlan_outer;
	  p.inner_vlan_id = vlan_inner;
	  vec_add1 (padts, p);
	}
      else
	{
	  u16 sid = c->session_id ? c->session_id : file_sid;
	  if (sid)
	    {
	      vnet_main_t *vnm = pem->vnet_main;
	      if (c->linux_ifname[0] != '\0')
		snprintf (linux_ifname, sizeof (linux_ifname), "%s", c->linux_ifname);
	      if (linux_ifname[0] != '\0' ||
		  pppoeclient_get_linux_ifname (vnm, c->sw_if_index, linux_ifname,
						sizeof (linux_ifname), 1) == 0)
		{
		  pppoeclient_exit_padt_t p = { 0 };
		  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, c->sw_if_index);
		  clib_memcpy (p.linux_ifname, linux_ifname, IFNAMSIZ);
		  if (hw)
		    clib_memcpy (p.src_mac, hw->hw_address, 6);
		  clib_memcpy (p.dst_mac, c->ac_mac_address, 6);
		  p.session_id = sid;
		  pppoeclient_padt_vlan_from_client (c, &p.vlan_valid, &p.n_tags, &p.dot1ad,
						     &p.outer_vlan_id, &p.inner_vlan_id);
		  vec_add1 (padts, p);
		}
	    }
	}

      pppoeclient_delete_session_file (c->sw_if_index, c->host_uniq);
    }

  if (vec_len (padts) > 0)
    {
      int ctl_fd = socket (AF_INET, SOCK_DGRAM, 0);
      u8 any_brought_up = 0;

      for (i = 0; i < vec_len (padts); i++)
	{
	  u8 seen = 0;
	  u32 j;
	  for (j = 0; j < vec_len (ifaces); j++)
	    {
	      if (strncmp (ifaces[j].linux_ifname, padts[i].linux_ifname, IFNAMSIZ) == 0)
		{
		  seen = 1;
		  break;
		}
	    }
	  if (!seen)
	    {
	      pppoeclient_exit_iface_t iface = { 0 };
	      clib_memcpy (iface.linux_ifname, padts[i].linux_ifname, IFNAMSIZ);
	      if (ctl_fd >= 0)
		{
		  struct ifreq ifr;
		  clib_memset (&ifr, 0, sizeof (ifr));
		  snprintf (ifr.ifr_name, sizeof (ifr.ifr_name), "%s", iface.linux_ifname);
		  if (ioctl (ctl_fd, SIOCGIFFLAGS, &ifr) == 0 && !(ifr.ifr_flags & IFF_UP))
		    {
		      iface.was_down = 1;
		      ifr.ifr_flags |= IFF_UP;
		      if (ioctl (ctl_fd, SIOCSIFFLAGS, &ifr) == 0)
			any_brought_up = 1;
		    }
		}
	      vec_add1 (ifaces, iface);
	    }
	}

      if (any_brought_up)
	usleep (PPPOECLIENT_RAW_PADT_LINK_UP_WAIT_US);

      for (i = 0; i < vec_len (padts); i++)
	pppoeclient_send_padt_raw_on_iface (&padts[i]);

      if (ctl_fd >= 0)
	{
	  for (i = 0; i < vec_len (ifaces); i++)
	    {
	      if (ifaces[i].was_down)
		{
		  struct ifreq ifr;
		  clib_memset (&ifr, 0, sizeof (ifr));
		  snprintf (ifr.ifr_name, sizeof (ifr.ifr_name), "%s", ifaces[i].linux_ifname);
		  if (ioctl (ctl_fd, SIOCGIFFLAGS, &ifr) == 0)
		    {
		      ifr.ifr_flags &= ~IFF_UP;
		      (void) ioctl (ctl_fd, SIOCSIFFLAGS, &ifr);
		    }
		}
	    }
	  close (ctl_fd);
	}
    }

  vec_free (padts);
  vec_free (ifaces);

  /* Also do the normal VPP-level cleanup (session table, pppox state). */
  vlib_worker_thread_barrier_sync (vlib_get_main ());
  pool_foreach (c, pem->clients)
    {
      if (c->session_id)
	{
	  pppoeclient_teardown_session (c, 0 /* send_padt */);
	  pppoeclient_mark_session_down (c);
	}
    }
  vlib_worker_thread_barrier_release (vlib_get_main ());

  /* Release per-client allocations. */
  {
    pppoeclient_t *_c;
    pool_foreach (_c, pem->clients)
      pppoeclient_client_free_resources (_c);
  }

  /* Release global resources */
  if (pem->tw_initialized)
    {
      tw_timer_wheel_free_1t_3w_1024sl_ov (&pem->tw);
      pem->tw_initialized = 0;
    }
  vec_free (pem->tw_expired_vec);
  clib_bihash_free_8_8 (&pem->client_table);
  pem->lazy_initialized = 0;
  vlib_packet_template_free (vm, &pem->packet_template);
  pool_free (pem->clients);
  vec_free (pem->client_refcount_by_sw_if_index);
  vec_free (pem->client_index_by_pppox_sw_if_index);

  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (pppoeclient_exit);
