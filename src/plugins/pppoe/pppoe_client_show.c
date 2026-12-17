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

u8 *
format_pppoe_client_state (u8 *s, va_list *va)
{
  pppoeclient_state_t state = va_arg (*va, pppoeclient_state_t);
  char *str = "BOGUS!";

  switch (state)
    {
#define _(a)                                                                                       \
  case a:                                                                                          \
    str = #a;                                                                                      \
    break;
      foreach_pppoe_client_state;
#undef _
    default:
      break;
    }

  s = format (s, "%s", str);
  return s;
}

static pppox_virtual_interface_t *
pppoeclient_get_detail_virtual_interface (pppoeclient_main_t *pem, pppoeclient_t *c,
					  u32 client_index, u32 *unit, u8 *unit_from_hw)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t = 0;

  *unit = ~0;
  *unit_from_hw = 0;

  if (c->pppox_sw_if_index == ~0)
    return 0;

  if (c->pppox_sw_if_index < vec_len (pom->virtual_interface_index_by_sw_if_index))
    *unit = pom->virtual_interface_index_by_sw_if_index[c->pppox_sw_if_index];

  if (*unit == ~0)
    {
      vnet_sw_interface_t *sw =
	vnet_get_sw_interface_or_null (pem->vnet_main, c->pppox_sw_if_index);

      if (sw)
	{
	  vnet_hw_interface_t *hi = vnet_get_hw_interface (pem->vnet_main, sw->hw_if_index);
	  *unit = hi->dev_instance;
	  *unit_from_hw = 1;
	}
    }

  if (*unit != ~0 && *unit < vec_len (pom->virtual_interfaces) &&
      !pool_is_free_index (pom->virtual_interfaces, *unit))
    {
      pppox_virtual_interface_t *candidate = pool_elt_at_index (pom->virtual_interfaces, *unit);

      if (candidate->sw_if_index == c->pppox_sw_if_index &&
	  candidate->pppoeclient_index == client_index)
	t = candidate;
    }

  return t;
}

static u8
pppoeclient_get_detail_global_ipv6 (u32 sw_if_index, ip6_address_t *addr, u8 *prefix_len)
{
  ip_lookup_main_t *lm = &ip6_main.lookup_main;
  ip_interface_address_t *ia = 0;

  if (addr)
    ip6_address_set_zero (addr);
  if (prefix_len)
    *prefix_len = 0;

  if (sw_if_index == ~0)
    return 0;

  foreach_ip_interface_address (lm, ia, sw_if_index, 1 /* honor unnumbered */, ({
				  ip6_address_t *candidate =
				    ip_interface_address_get_address (lm, ia);

				  if (ip6_address_is_link_local_unicast (candidate))
				    continue;

				  if (addr)
				    *addr = *candidate;
				  if (prefix_len)
				    *prefix_len = ia->address_length;
				  return 1;
				}));

  return 0;
}

static u8
pppoeclient_get_detail_dhcp6_ia_na (u32 sw_if_index, dhcp6_ia_na_client_runtime_t *rt)
{
  static u8 (*dhcp6_ia_na_client_get_runtime_func) (u32, dhcp6_ia_na_client_runtime_t *) = 0;
  static u8 attempted = 0;

  if (rt == 0)
    return 0;

  clib_memset (rt, 0, sizeof (*rt));

  if (!attempted)
    {
      dhcp6_ia_na_client_get_runtime_func =
	vlib_get_plugin_symbol ("dhcp_plugin.so", "dhcp6_ia_na_client_get_runtime");
      attempted = 1;
    }

  if (dhcp6_ia_na_client_get_runtime_func == 0)
    return 0;

  /* The dhcp plugin accessor returns 0 on success and 1 when the client is
   * not enabled.  The caller only needs to know whether a snapshot was
   * obtained; rt->enabled carries the enable state. */
  (void) (*dhcp6_ia_na_client_get_runtime_func) (sw_if_index, rt);
  return 1;
}

static u8
pppoeclient_get_detail_dhcp6_pd (u32 sw_if_index, dhcp6_pd_client_runtime_t *rt,
				 dhcp6_pd_active_prefix_runtime_t *prefix_rt)
{
  static u8 (*dhcp6_pd_client_get_runtime_func) (u32, dhcp6_pd_client_runtime_t *) = 0;
  static u8 (*dhcp6_pd_client_get_active_prefix_runtime_func) (
    u32, dhcp6_pd_active_prefix_runtime_t *) = 0;
  static u8 attempted = 0;
  u8 have_runtime = 0;

  if (rt == 0 || prefix_rt == 0)
    return 0;

  clib_memset (rt, 0, sizeof (*rt));
  clib_memset (prefix_rt, 0, sizeof (*prefix_rt));

  if (!attempted)
    {
      dhcp6_pd_client_get_runtime_func =
	vlib_get_plugin_symbol ("dhcp_plugin.so", "dhcp6_pd_client_get_runtime");
      dhcp6_pd_client_get_active_prefix_runtime_func =
	vlib_get_plugin_symbol ("dhcp_plugin.so", "dhcp6_pd_client_get_active_prefix_runtime");
      attempted = 1;
    }

  if (dhcp6_pd_client_get_runtime_func)
    {
      /* Accessor returns 0 on success; availability here only means the
       * snapshot call was made.  rt->enabled reports the client state. */
      (void) (*dhcp6_pd_client_get_runtime_func) (sw_if_index, rt);
      have_runtime = 1;
    }
  if (dhcp6_pd_client_get_active_prefix_runtime_func)
    (void) (*dhcp6_pd_client_get_active_prefix_runtime_func) (sw_if_index, prefix_rt);

  return have_runtime;
}

static u8
pppoeclient_get_detail_dhcp6_pd_consumer (u32 sw_if_index, dhcp6_pd_consumer_runtime_t *rt)
{
  static u8 (*dhcp6_pd_client_get_consumer_runtime_func) (u32, dhcp6_pd_consumer_runtime_t *) = 0;
  static u8 attempted = 0;

  if (rt == 0)
    return 0;

  clib_memset (rt, 0, sizeof (*rt));

  if (!attempted)
    {
      dhcp6_pd_client_get_consumer_runtime_func =
	vlib_get_plugin_symbol ("dhcp_plugin.so", "dhcp6_pd_client_get_consumer_runtime");
      attempted = 1;
    }

  if (dhcp6_pd_client_get_consumer_runtime_func == 0)
    return 0;

  /* As above: 0 from the accessor means the snapshot is valid; report
   * availability via the symbol lookup, presence via rt->present. */
  (void) (*dhcp6_pd_client_get_consumer_runtime_func) (sw_if_index, rt);
  return 1;
}

static u8 *
format_ppp_phase_name (u8 *s, va_list *args)
{
  static const char *phase_names[] = {
    "DEAD",    "INITIALIZE", "SERIALCONN", "DORMANT",	 "ESTABLISH", "AUTHENTICATE", "CALLBACK",
    "NETWORK", "RUNNING",    "TERMINATE",  "DISCONNECT", "HOLDOFF",   "MASTER",
  };
  int value = va_arg (*args, int);

  if (value >= 0 && value < ARRAY_LEN (phase_names))
    return format (s, "%s", phase_names[value]);

  return format (s, "%d", value);
}

static u8 *
format_ppp_fsm_state_name (u8 *s, va_list *args)
{
  static const char *fsm_state_names[] = {
    "INITIAL",	"STARTING", "CLOSED",  "STOPPED", "CLOSING",
    "STOPPING", "REQSENT",  "ACKRCVD", "ACKSENT", "OPENED",
  };
  int value = va_arg (*args, int);

  if (value >= 0 && value < ARRAY_LEN (fsm_state_names))
    return format (s, "%s", fsm_state_names[value]);

  return format (s, "%d", value);
}

static u8 *
format_pppoe_disconnect_reason_name (u8 *s, va_list *args)
{
  static const char *reason_names[] = {
    [PPPOECLIENT_DISCONNECT_NONE] = "none",
    [PPPOECLIENT_DISCONNECT_PADT] = "padt",
    [PPPOECLIENT_DISCONNECT_ECHO_TIMEOUT] = "echo-timeout",
    [PPPOECLIENT_DISCONNECT_ADMIN] = "admin",
    [PPPOECLIENT_DISCONNECT_PPP_DEAD] = "ppp-dead",
    [PPPOECLIENT_DISCONNECT_AUTH_FAIL] = "auth-fail",
  };
  int value = va_arg (*args, int);

  if (value >= 0 && value < ARRAY_LEN (reason_names) && reason_names[value])
    return format (s, "%s", reason_names[value]);

  return format (s, "%d", value);
}

u8 *
format_pppoe_packet_code_name (u8 *s, va_list *args)
{
  int value = va_arg (*args, int);

  switch (value)
    {
    case PPPOE_PADI:
      return format (s, "PADI");
    case PPPOE_PADO:
      return format (s, "PADO");
    case PPPOE_PADR:
      return format (s, "PADR");
    case PPPOE_PADS:
      return format (s, "PADS");
    case PPPOE_PADT:
      return format (s, "PADT");
    default:
      return format (s, "0x%x", value);
    }
}

void
show_pppoeclient_detail_one (vlib_main_t *vm, pppoeclient_t *c)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 client_index = c - pem->clients;
  pppox_virtual_interface_t *t = 0;
  u32 unit = ~0;
  u8 unit_from_hw = 0;
  u8 *session_ac_name = 0;
  u8 *configured_ac_name = 0;
  u8 *configured_service_name = 0;
  u8 *configured_auth_user = 0;
  dhcp6_ia_na_client_runtime_t dhcp6_ia_na_rt;
  dhcp6_pd_client_runtime_t dhcp6_pd_rt;
  dhcp6_pd_active_prefix_runtime_t dhcp6_pd_prefix_rt;
  dhcp6_pd_consumer_runtime_t dhcp6_pd_consumer_rt;
  u8 dhcp6_ia_na_available = 0;
  u8 dhcp6_pd_available = 0;
  u8 dhcp6_pd_consumer_available = 0;

  t = pppoeclient_get_detail_virtual_interface (pem, c, client_index, &unit, &unit_from_hw);

  if (c->ac_name)
    session_ac_name = format (0, "%v", c->ac_name);
  else
    session_ac_name = format (0, "<none>");

  if (c->ac_name_filter && vec_len (c->ac_name_filter) > 0)
    configured_ac_name = format (0, "%v", c->ac_name_filter);
  else
    configured_ac_name = format (0, "<any>");

  if (c->service_name && vec_len (c->service_name) > 0)
    configured_service_name = format (0, "%v", c->service_name);
  else
    configured_service_name = format (0, "<any>");

  if (c->username)
    configured_auth_user = format (0, "%v", c->username);
  else
    configured_auth_user = format (0, "<unset>");

  dhcp6_ia_na_available =
    pppoeclient_get_detail_dhcp6_ia_na (c->pppox_sw_if_index, &dhcp6_ia_na_rt);
  dhcp6_pd_available =
    pppoeclient_get_detail_dhcp6_pd (c->pppox_sw_if_index, &dhcp6_pd_rt, &dhcp6_pd_prefix_rt);
  dhcp6_pd_consumer_available =
    pppoeclient_get_detail_dhcp6_pd_consumer (c->pppox_sw_if_index, &dhcp6_pd_consumer_rt);

  vlib_cli_output (vm, "[%u] access-interface %U host-uniq %u", client_index,
		   format_vnet_sw_if_index_name, pem->vnet_main, c->sw_if_index, c->host_uniq);
  vlib_cli_output (vm, "    runtime session-state %U session-id %u ac-mac %U ac-name %v",
		   format_pppoe_client_state, c->state, c->session_id, format_ethernet_address,
		   c->ac_mac_address, session_ac_name);

  if (t)
    {
      ip6_address_t observed_local_ip6;
      u8 observed_prefix_len = 0;
      u8 observed_local_present = 0;
      const ip6_address_t *ipv6cp_local_ip6 =
	ip6_address_is_zero (&c->ip6_addr) ? &t->our_ipv6 : &c->ip6_addr;
      const ip6_address_t *ipv6cp_peer_ip6 =
	ip6_address_is_zero (&c->ip6_peer_addr) ? &t->his_ipv6 : &c->ip6_peer_addr;
      const char *wan_ipv6_mode = "unset";

      observed_local_present = pppoeclient_get_detail_global_ipv6 (
	c->pppox_sw_if_index, &observed_local_ip6, &observed_prefix_len);

      if (observed_local_present)
	wan_ipv6_mode = "global-address-observed";
      else if (!ip6_address_is_zero (ipv6cp_local_ip6) || !ip6_address_is_zero (ipv6cp_peer_ip6))
	wan_ipv6_mode = "link-local-only";

      vlib_cli_output (vm,
		       "    runtime pppox-interface %U sw-if-index %u unit %u session-allocated %u",
		       format_vnet_sw_if_index_name, pem->vnet_main, c->pppox_sw_if_index,
		       c->pppox_sw_if_index, unit, t->pppoe_session_allocated);
      vlib_cli_output (vm, "    runtime ipv4 local %U peer %U", format_ip4_address, &t->our_addr,
		       format_ip4_address, &t->his_addr);
      if (c->dns1)
	vlib_cli_output (vm, "    runtime peer-dns4 primary %U", format_ip4_address, &c->dns1);
      else
	vlib_cli_output (vm, "    runtime peer-dns4 primary <none>");
      if (c->dns2)
	vlib_cli_output (vm, "    runtime peer-dns4 secondary %U", format_ip4_address, &c->dns2);
      else
	vlib_cli_output (vm, "    runtime peer-dns4 secondary <none>");
      if (dhcp6_ia_na_rt.dns_server_count > 0)
	{
	  vlib_cli_output (vm, "    runtime peer-dns6 primary %U", format_ip6_address,
			   &dhcp6_ia_na_rt.dns_servers[0]);
	  if (dhcp6_ia_na_rt.dns_server_count > 1)
	    vlib_cli_output (vm, "    runtime peer-dns6 secondary %U", format_ip6_address,
			     &dhcp6_ia_na_rt.dns_servers[1]);
	  else
	    vlib_cli_output (vm, "    runtime peer-dns6 secondary <none>");
	}
      else
	vlib_cli_output (vm, "    runtime peer-dns6 <none>");
      vlib_cli_output (vm, "    runtime ipv6cp-link-local local %U peer %U", format_ip6_address,
		       ipv6cp_local_ip6, format_ip6_address, ipv6cp_peer_ip6);
      if (observed_local_present)
	vlib_cli_output (vm, "    runtime wan-ipv6 observed %U/%u", format_ip6_address,
			 &observed_local_ip6, observed_prefix_len);
      else
	vlib_cli_output (vm, "    runtime wan-ipv6 observed <none>");
      vlib_cli_output (
	vm, "    runtime wan-ipv6-mode %s peer-host-route %u default-route4 %u default-route6 %u",
	wan_ipv6_mode, !ip6_address_is_zero (ipv6cp_peer_ip6), c->use_peer_route4,
	c->use_peer_route6);
    }
  else if (unit != ~0)
    {
      vlib_cli_output (vm, "    runtime pppox-interface sw-if-index %u unit %u detail-source %s",
		       c->pppox_sw_if_index, unit, unit_from_hw ? "hw-dev-instance" : "sw-if-map");
      vlib_cli_output (vm, "    runtime peer-dns4 primary <none>");
      vlib_cli_output (vm, "    runtime peer-dns4 secondary <none>");
      vlib_cli_output (vm, "    runtime peer-dns6 <none>");
    }
  else
    {
      vlib_cli_output (vm, "    runtime pppox-interface sw-if-index %u unit unavailable",
		       c->pppox_sw_if_index);
      vlib_cli_output (vm, "    runtime peer-dns4 primary <none>");
      vlib_cli_output (vm, "    runtime peer-dns4 secondary <none>");
      vlib_cli_output (vm, "    runtime peer-dns6 <none>");
    }

  if (dhcp6_ia_na_available)
    {
      if (dhcp6_ia_na_rt.enabled)
	{
	  if (dhcp6_ia_na_rt.T1)
	    vlib_cli_output (vm,
			     "    dhcp6 ia-na enabled addresses %u server-index %u T1 %u (%u "
			     "remaining) T2 %u (%u remaining)%s",
			     dhcp6_ia_na_rt.address_count, dhcp6_ia_na_rt.server_index,
			     dhcp6_ia_na_rt.T1, dhcp6_ia_na_rt.t1_remaining, dhcp6_ia_na_rt.T2,
			     dhcp6_ia_na_rt.t2_remaining,
			     dhcp6_ia_na_rt.rebinding ? " REBINDING" : "");
	  else
	    vlib_cli_output (vm, "    dhcp6 ia-na enabled addresses %u%s",
			     dhcp6_ia_na_rt.address_count,
			     dhcp6_ia_na_rt.rebinding ? " REBINDING" : "");
	  if (dhcp6_ia_na_rt.first_address_present)
	    vlib_cli_output (
	      vm, "    dhcp6 ia-na first-address %U/64 preferred-lifetime %u valid-lifetime %u",
	      format_ip6_address, &dhcp6_ia_na_rt.first_address,
	      dhcp6_ia_na_rt.first_address_preferred_lt, dhcp6_ia_na_rt.first_address_valid_lt);
	}
      else
	vlib_cli_output (vm, "    dhcp6 ia-na disabled");
    }
  else
    vlib_cli_output (vm, "    dhcp6 ia-na <unavailable>");

  if (dhcp6_pd_available)
    {
      if (dhcp6_pd_rt.enabled)
	{
	  if (dhcp6_pd_rt.T1)
	    vlib_cli_output (vm,
			     "    dhcp6 pd enabled prefix-group %s prefixes %u server-index %u T1 "
			     "%u (%u remaining) T2 %u (%u remaining)%s",
			     dhcp6_pd_rt.prefix_group[0] ? dhcp6_pd_rt.prefix_group : "<unset>",
			     dhcp6_pd_rt.prefix_count, dhcp6_pd_rt.server_index, dhcp6_pd_rt.T1,
			     dhcp6_pd_rt.t1_remaining, dhcp6_pd_rt.T2, dhcp6_pd_rt.t2_remaining,
			     dhcp6_pd_rt.rebinding ? " REBINDING" : "");
	  else
	    vlib_cli_output (vm, "    dhcp6 pd enabled prefix-group %s prefixes %u%s",
			     dhcp6_pd_rt.prefix_group[0] ? dhcp6_pd_rt.prefix_group : "<unset>",
			     dhcp6_pd_rt.prefix_count, dhcp6_pd_rt.rebinding ? " REBINDING" : "");

	  if (dhcp6_pd_prefix_rt.present)
	    vlib_cli_output (vm,
			     "    dhcp6 delegated-prefix %U/%u preferred-lifetime %u "
			     "valid-lifetime %u (%u remaining)",
			     format_ip6_address, &dhcp6_pd_prefix_rt.prefix,
			     dhcp6_pd_prefix_rt.prefix_length, dhcp6_pd_prefix_rt.preferred_lt,
			     dhcp6_pd_prefix_rt.valid_lt, dhcp6_pd_prefix_rt.valid_remaining);
	  else
	    vlib_cli_output (vm, "    dhcp6 delegated-prefix <none>");

	  if (dhcp6_pd_consumer_available)
	    {
	      if (dhcp6_pd_consumer_rt.present)
		vlib_cli_output (vm, "    dhcp6 pd downstream %U address %U/%u consumers %u",
				 format_vnet_sw_if_index_name, pem->vnet_main,
				 dhcp6_pd_consumer_rt.sw_if_index, format_ip6_address,
				 &dhcp6_pd_consumer_rt.address, dhcp6_pd_consumer_rt.prefix_length,
				 dhcp6_pd_consumer_rt.consumer_count);
	      else
		vlib_cli_output (vm, "    dhcp6 pd downstream <none>");
	    }
	}
      else
	vlib_cli_output (vm, "    dhcp6 pd disabled");
    }
  else
    vlib_cli_output (vm, "    dhcp6 pd <unavailable>");

  vlib_cli_output (vm,
		   "    stored-config ac-name %v service-name %v auth-user %v use-peer-dns4 %u "
		   "add-default-route4 %u add-default-route6 %u",
		   configured_ac_name, configured_service_name, configured_auth_user,
		   c->use_peer_dns, c->use_peer_route4, c->use_peer_route6);
  if (c->mtu || c->mru || c->timeout)
    vlib_cli_output (vm, "    stored-config mtu %u mru %u timeout %u", c->mtu, c->mru, c->timeout);

  vec_free (session_ac_name);
  vec_free (configured_ac_name);
  vec_free (configured_service_name);
  vec_free (configured_auth_user);
}

void
show_pppoeclient_debug_one (vlib_main_t *vm, pppoeclient_t *c,
			    pppoeclient_history_cli_filter_t *filter)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 client_index = c - pem->clients;
  f64 now = vlib_time_now (vm);
  pppox_virtual_interface_t *t = 0;
  u32 unit = ~0;
  u8 unit_from_hw = 0;
  u8 *configured_ac_name = 0;
  u8 *configured_service_name = 0;
  u8 *configured_auth_user = 0;
  u8 *next_discovery = 0;
  char linux_ifname[IFNAMSIZ];
  pppox_ppp_debug_runtime_t ppp_debug_rt;

  t = pppoeclient_get_detail_virtual_interface (pem, c, client_index, &unit, &unit_from_hw);

  if (c->ac_name_filter && vec_len (c->ac_name_filter) > 0)
    configured_ac_name = format (0, "%v", c->ac_name_filter);
  else
    configured_ac_name = format (0, "<any>");

  if (c->service_name && vec_len (c->service_name) > 0)
    configured_service_name = format (0, "%v", c->service_name);
  else
    configured_service_name = format (0, "<any>");

  if (c->username)
    configured_auth_user = format (0, "%v", c->username);
  else
    configured_auth_user = format (0, "<unset>");

  if (c->state != PPPOE_CLIENT_DISCOVERY)
    next_discovery = format (0, "n/a");
  else if (PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED (c->next_transmit))
    next_discovery = format (0, "parked");
  else if (c->next_transmit <= now)
    next_discovery = format (0, "due");
  else
    next_discovery = format (0, "in %.2fs", c->next_transmit - now);

  clib_memset (&ppp_debug_rt, 0, sizeof (ppp_debug_rt));
  if (c->pppox_sw_if_index != ~0)
    (void) pppox_get_ppp_debug_runtime (c->pppox_sw_if_index, &ppp_debug_rt);

  vlib_cli_output (vm, "[%u] access-interface %U host-uniq %u", client_index,
		   format_vnet_sw_if_index_name, pem->vnet_main, c->sw_if_index, c->host_uniq);
  vlib_cli_output (vm, "    pppoe state %U session-id %u pppox-sw-if-index %u",
		   format_pppoe_client_state, c->state, c->session_id, c->pppox_sw_if_index);
  vlib_cli_output (vm, "    reconnects %u last-disconnect %U next-discovery %v",
		   c->total_reconnects, format_pppoe_disconnect_reason_name,
		   c->last_disconnect_reason, next_discovery);
  vlib_cli_output (vm, "    auth-failures %u", c->consecutive_auth_failures);
  vlib_cli_output (vm, "    vlan configured n-tags %u dot1ad %u outer %u inner %u any %u/%u",
		   c->vlan_match.n_tags, c->vlan_match.dot1ad, c->vlan_match.outer_vlan_id,
		   c->vlan_match.inner_vlan_id, c->vlan_match.outer_any, c->vlan_match.inner_any);
  vlib_cli_output (vm, "    vlan session %s n-tags %u dot1ad %u outer %u inner %u",
		   c->session_vlan.valid ? "learned" : "unlearned", c->session_vlan.n_tags,
		   c->session_vlan.dot1ad, c->session_vlan.outer_vlan_id,
		   c->session_vlan.inner_vlan_id);

  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (pem->vnet_main, c->sw_if_index);

  clib_memset (linux_ifname, 0, sizeof (linux_ifname));
  if (c->linux_ifname[0] != '\0')
    snprintf (linux_ifname, sizeof (linux_ifname), "%s", c->linux_ifname);
  else
    pppoeclient_get_linux_ifname (pem->vnet_main, c->sw_if_index, linux_ifname,
				  sizeof (linux_ifname), 0);

  if (hw == 0)
    vlib_cli_output (vm, "    access-link linux-ifname %s vpp-mac <unavailable>",
		     linux_ifname[0] != '\0' ? linux_ifname : "<unresolved>");
  else if (linux_ifname[0] != '\0')
    vlib_cli_output (vm, "    access-link linux-ifname %s vpp-mac %U", linux_ifname,
		     format_ethernet_address, hw->hw_address);
  else
    vlib_cli_output (vm, "    access-link linux-ifname <unresolved> vpp-mac %U",
		     format_ethernet_address, hw->hw_address);

  if (t && unit != ~0)
    {
      vlib_cli_output (vm,
		       "    pppox unit %u detail-source %s session-allocated %u delete-pending %u",
		       unit, unit_from_hw ? "hw-dev-instance" : "sw-if-map",
		       t->pppoe_session_allocated, t->delete_pending);
      if (ppp_debug_rt.present)
	{
	  vlib_cli_output (vm, "    ppp phase %U lcp %U ipcp %U ipv6cp %U", format_ppp_phase_name,
			   ppp_debug_rt.phase, format_ppp_fsm_state_name, ppp_debug_rt.lcp_state,
			   format_ppp_fsm_state_name, ppp_debug_rt.ipcp_state,
			   format_ppp_fsm_state_name, ppp_debug_rt.ipv6cp_state);
	  vlib_cli_output (vm, "    ppp timeouts lcp %d ipcp %d ipv6cp %d",
			   ppp_debug_rt.lcp_timeout, ppp_debug_rt.ipcp_timeout,
			   ppp_debug_rt.ipv6cp_timeout);
	  vlib_cli_output (vm,
			   "    ipcp requested default-route4 %u req-dns1 %u req-dns2 %u "
			   "negotiated-dns1 %U negotiated-dns2 %U",
			   ppp_debug_rt.default_route4, ppp_debug_rt.req_dns1,
			   ppp_debug_rt.req_dns2, format_ip4_address, &ppp_debug_rt.negotiated_dns1,
			   format_ip4_address, &ppp_debug_rt.negotiated_dns2);
	  if (ppp_debug_rt.negotiated_mtu || ppp_debug_rt.negotiated_mru)
	    vlib_cli_output (
	      vm, "    lcp negotiated tx-mtu %u rx-mru %u (configured mtu %u mru %u)",
	      ppp_debug_rt.negotiated_mtu, ppp_debug_rt.negotiated_mru, c->mtu, c->mru);
	  else
	    vlib_cli_output (vm, "    lcp negotiated <pending> (configured mtu %u mru %u)", c->mtu,
			     c->mru);
	}
      else
	vlib_cli_output (vm, "    ppp debug-runtime <unavailable>");
    }
  else
    vlib_cli_output (vm, "    pppox unit unavailable");

  vlib_cli_output (vm,
		   "    stored-config ac-name %v service-name %v auth-user %v use-peer-dns4 %u "
		   "add-default-route4 %u add-default-route6 %u",
		   configured_ac_name, configured_service_name, configured_auth_user,
		   c->use_peer_dns, c->use_peer_route4, c->use_peer_route6);
  vlib_cli_output (vm, "    stored-config mtu %u mru %u timeout %u", c->mtu, c->mru, c->timeout);

  if (filter && c->control_history_count)
    {
      pppoeclient_show_filtered_control_history_summary (
	vm, "    ", "recent-control-summary", &c->control_history[0], c->control_history_count,
	c->control_history_next, filter);
      pppoeclient_show_filtered_control_history_entries (
	vm, "    ", "recent-control", &c->control_history[0], c->control_history_count,
	c->control_history_next, 0, filter);
    }
  else if (c->control_history_count)
    {
      pppoeclient_show_control_history_summary (vm, "    ", "recent-control-summary",
						&c->control_history[0], c->control_history_count,
						c->control_history_next);
      pppoeclient_show_control_history_entries (vm, "    ", "recent-control",
						&c->control_history[0], c->control_history_count,
						c->control_history_next, 0);
    }

  vec_free (configured_ac_name);
  vec_free (configured_service_name);
  vec_free (configured_auth_user);
  vec_free (next_discovery);
}

void
show_pppoeclient_orphan_control_history (vlib_main_t *vm)
{
  pppoeclient_main_t *pem = &pppoeclient_main;

  if (pem->orphan_control_history_count == 0)
    return;

  pppoeclient_show_control_history_summary (
    vm, "", "orphan-control-summary", &pem->orphan_control_history[0],
    pem->orphan_control_history_count, pem->orphan_control_history_next);
  pppoeclient_show_control_history_entries (
    vm, "", "orphan-control", &pem->orphan_control_history[0], pem->orphan_control_history_count,
    pem->orphan_control_history_next, 1);
}

void
show_pppoeclient_summary_filtered_one (vlib_main_t *vm, pppoeclient_t *c,
				       pppoeclient_history_cli_filter_t *filter)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 client_index = c - pem->clients;
  u8 match_indices[PPPOECLIENT_CONTROL_HISTORY_LEN];
  u8 matched;

  vlib_cli_output (vm, "[%u] access-interface %U host-uniq %u", client_index,
		   format_vnet_sw_if_index_name, pem->vnet_main, c->sw_if_index, c->host_uniq);
  vlib_cli_output (vm, "    pppoe state %U session-id %u pppox-sw-if-index %u",
		   format_pppoe_client_state, c->state, c->session_id, c->pppox_sw_if_index);

  matched = pppoeclient_collect_control_history_cli_matches (
    c->control_history, c->control_history_count, c->control_history_next, filter, match_indices);
  if (!matched)
    {
      vlib_cli_output (vm, "    recent-control-summary <empty>");
      return;
    }

  pppoeclient_show_filtered_control_history_summary (
    vm, "    ", "recent-control-summary", &c->control_history[0], c->control_history_count,
    c->control_history_next, filter);
}

void
show_pppoeclient_orphan_control_summary_filtered (vlib_main_t *vm,
						  pppoeclient_history_cli_filter_t *filter)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u8 match_indices[PPPOECLIENT_CONTROL_HISTORY_LEN];
  u8 matched;

  matched = pppoeclient_collect_control_history_cli_matches (
    pem->orphan_control_history, pem->orphan_control_history_count,
    pem->orphan_control_history_next, filter, match_indices);
  if (!matched)
    {
      vlib_cli_output (vm, "orphan-control-summary <empty>");
      return;
    }

  pppoeclient_show_filtered_control_history_summary (
    vm, "", "orphan-control-summary", &pem->orphan_control_history[0],
    pem->orphan_control_history_count, pem->orphan_control_history_next, filter);
}

void
show_pppoeclient_history_filtered_one (vlib_main_t *vm, pppoeclient_t *c,
				       pppoeclient_history_cli_filter_t *filter)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 client_index = c - pem->clients;
  u8 matched = 0;
  u8 i;
  u8 first;

  vlib_cli_output (vm, "[%u] access-interface %U host-uniq %u", client_index,
		   format_vnet_sw_if_index_name, pem->vnet_main, c->sw_if_index, c->host_uniq);
  vlib_cli_output (vm, "    pppoe state %U session-id %u pppox-sw-if-index %u",
		   format_pppoe_client_state, c->state, c->session_id, c->pppox_sw_if_index);

  if (c->control_history_count)
    {
      first =
	(c->control_history_next + PPPOECLIENT_CONTROL_HISTORY_LEN - c->control_history_count) %
	PPPOECLIENT_CONTROL_HISTORY_LEN;
      for (i = 0; i < c->control_history_count; i++)
	{
	  pppoeclient_control_event_t *event =
	    &c->control_history[(first + i) % PPPOECLIENT_CONTROL_HISTORY_LEN];
	  if (!pppoeclient_control_event_matches_cli_filter (event, filter))
	    continue;
	  matched++;
	}
    }

  if (!matched)
    {
      vlib_cli_output (vm, "    recent-control-summary <empty>");
      return;
    }

  pppoeclient_show_filtered_control_history_summary (
    vm, "    ", "recent-control-summary", &c->control_history[0], c->control_history_count,
    c->control_history_next, filter);
  pppoeclient_show_filtered_control_history_entries (
    vm, "    ", "recent-control", &c->control_history[0], c->control_history_count,
    c->control_history_next, 0, filter);
}

void
show_pppoeclient_orphan_control_history_filtered (vlib_main_t *vm,
						  pppoeclient_history_cli_filter_t *filter)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u8 matched = 0;
  u8 i;
  u8 first;

  if (pem->orphan_control_history_count)
    {
      first = (pem->orphan_control_history_next + PPPOECLIENT_CONTROL_HISTORY_LEN -
	       pem->orphan_control_history_count) %
	      PPPOECLIENT_CONTROL_HISTORY_LEN;
      for (i = 0; i < pem->orphan_control_history_count; i++)
	{
	  pppoeclient_control_event_t *event =
	    &pem->orphan_control_history[(first + i) % PPPOECLIENT_CONTROL_HISTORY_LEN];
	  if (!pppoeclient_control_event_matches_cli_filter (event, filter))
	    continue;
	  matched++;
	}
    }

  if (!matched)
    {
      vlib_cli_output (vm, "orphan-control-summary <empty>");
      return;
    }

  pppoeclient_show_filtered_control_history_summary (
    vm, "", "orphan-control-summary", &pem->orphan_control_history[0],
    pem->orphan_control_history_count, pem->orphan_control_history_next, filter);
  pppoeclient_show_filtered_control_history_entries (
    vm, "", "orphan-control", &pem->orphan_control_history[0], pem->orphan_control_history_count,
    pem->orphan_control_history_next, 1, filter);
}

u8 *
format_pppoe_client (u8 *s, va_list *args)
{
  pppoeclient_t *c = va_arg (*args, pppoeclient_t *);
  pppoeclient_main_t *pem = &pppoeclient_main;

  s = format (s,
	      "[%u] sw-if-index %u host-uniq %u pppox-sw-if-index %u state %U session-id %u "
	      "ac-mac-address %U",
	      (u32) (c - pem->clients), c->sw_if_index, c->host_uniq, c->pppox_sw_if_index,
	      format_pppoe_client_state, c->state, c->session_id, format_ethernet_address,
	      c->ac_mac_address);
  return s;
}
