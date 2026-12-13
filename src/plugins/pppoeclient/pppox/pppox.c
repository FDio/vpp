/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2017 RaydoNetworks.
 * Copyright (c) 2026 Jiajun Liang.
 */

#include <stdint.h>
#include <string.h>
#include <inttypes.h>

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vlib/unix/unix.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vppinfra/random.h>
#include <vppinfra/time.h>

#include <pppoeclient/pppox/ppp_proto.h>
#include <pppoeclient/pppox/pppox.h>

#define PPPOX_PPPOECLIENT_DISCONNECT_PPP_DEAD  4
#define PPPOX_PPPOECLIENT_DISCONNECT_AUTH_FAIL 5
#define PPPOX_IPV6CP_PREFIX_LEN		       64

pppox_main_t pppox_main;

static const ppp_ctx_hooks_t pppox_ppp_hooks;

static pppox_virtual_interface_t *
pppox_get_virtual_interface_by_unit (pppox_main_t *pom, u32 unit)
{
  if (unit == ~0 || unit >= vec_len (pom->virtual_interfaces) ||
      pool_is_free_index (pom->virtual_interfaces, unit))
    return 0;

  return pool_elt_at_index (pom->virtual_interfaces, unit);
}

static u8
pppox_consume_auth_failed_flag (pppox_virtual_interface_t *t)
{
  u8 was_set;

  if (t == 0)
    return 0;
  was_set = t->auth_failed;
  t->auth_failed = 0;
  return was_set;
}

static void pppox_clear_allocated_runtime_state (pppox_virtual_interface_t *t);
static_always_inline void pppox_main_thread_effect (void *callback, u8 *args, u32 arg_size);

static void
pppox_disarm_all_timers (pppox_virtual_interface_t *t)
{
  if (t == 0)
    return;

  pppoeclient_tw_stop (&t->ppp.lcp_fsm.timer_handle);
  pppoeclient_tw_stop (&t->ppp.lcp.echo_timer_handle);
  pppoeclient_tw_stop (&t->ppp.auth.auth_timer_handle);
  pppoeclient_tw_stop (&t->ppp.ipcp_fsm.timer_handle);
  pppoeclient_tw_stop (&t->ppp.ipv6cp_fsm.timer_handle);
}

static void
pppox_init_ppp_context (pppox_virtual_interface_t *t, u32 unit)
{
  pppox_main_t *pom = &pppox_main;

  t->ppp.vif_index = unit;
  t->ppp.pppoeclient_index = t->pppoeclient_index;
  t->ppp.sw_if_index = t->sw_if_index;
  t->ppp.session_seq = t->session_seq;
  t->ppp.rng_seed = &pom->rng_seed;
  t->ppp.pending_disconnect_reason = 0;
  t->ppp.has_mac = pppoeclient_get_access_mac (t->pppoeclient_index, t->ppp.hw_mac);
  t->ppp.hooks = &pppox_ppp_hooks;

  t->ppp.lcp.configured_mru = t->configured_mru;
  t->ppp.ipcp.default_route4 = t->add_default_route4;
  t->ppp.ipcp.use_peer_dns = t->use_peer_dns;
  t->ppp.ipv6cp.default_route6 = t->add_default_route6;

  ppp_lcp_init (&t->ppp);
  ppp_auth_init (&t->ppp);
  ppp_ipcp_init (&t->ppp);
  ppp_ipv6cp_init (&t->ppp);
  ppp_lcp_set_phase (&t->ppp, PPP_PHASE_DEAD);
}

static pppox_virtual_interface_t *
pppox_get_virtual_interface_by_sw_if_index (pppox_main_t *pom, u32 sw_if_index, u32 *unit)
{
  pppox_virtual_interface_t *t;
  u32 pool_index;

  if (unit)
    *unit = ~0;

  if (sw_if_index >= vec_len (pom->virtual_interface_index_by_sw_if_index))
    return 0;

  pool_index = pom->virtual_interface_index_by_sw_if_index[sw_if_index];
  t = pppox_get_virtual_interface_by_unit (pom, pool_index);
  if (t && unit)
    *unit = pool_index;

  return t;
}

int
consume_pppox_ctrl_pkt (u32 bi, vlib_buffer_t *b)
{
  pppox_main_t *pom = &pppox_main;
  u32 sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  pppox_virtual_interface_t *t = 0;
  const u8 *p = 0;
  u16 protocol = 0;
  u32 len;
  u32 unit;

  (void) bi;
  ASSERT (vlib_get_thread_index () == 0);

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0 || !t->pppoe_session_allocated || t->delete_pending)
    return 1;

  len = clib_min ((u32) pppox_buffer (b)->len, (u32) b->current_length);
  if (len < 2)
    return 1;

  p = vlib_buffer_get_current (b);
  protocol = ppp_get_u16_be (p);
  p += 2;
  len -= 2;

  if (protocol == PPP_PROTO_LCP)
    {
      ppp_fsm_input (&t->ppp.lcp_fsm, p, len);
      return 0;
    }

  if (t->ppp.lcp_fsm.state != PPP_FSM_OPENED)
    return 1;

  if (protocol == PPP_PROTO_PAP || protocol == PPP_PROTO_CHAP)
    {
      ppp_auth_input (&t->ppp, protocol, p, len);
      return 0;
    }

  if (t->ppp.phase < PPP_PHASE_NETWORK)
    return 1;

  if (protocol == PPP_PROTO_IPCP)
    {
      ppp_fsm_input (&t->ppp.ipcp_fsm, p, len);
      return 0;
    }

  if (protocol == PPP_PROTO_IPV6CP)
    {
      ppp_fsm_input (&t->ppp.ipv6cp_fsm, p, len);
      return 0;
    }

  ppp_lcp_send_protrej (&t->ppp, protocol, p, len,
			vlib_time_now (pom->vlib_main ? pom->vlib_main : vlib_get_main ()));
  return 1;
}

static void
pppox_cleanup_virtual_interface (pppox_virtual_interface_t *t)
{
  if (t == 0)
    return;

  pppox_disarm_all_timers (t);
  ppp_auth_clear_credentials (&t->ppp);
  t->auth_failed = 0;
}

static void
pppox_apply_ipv4_address_and_peer_route (vlib_main_t *vm, u32 sw_if_index, u32 our_addr,
					 u32 his_addr, u8 is_add)
{
  if (our_addr != 0)
    {
      ip4_address_t our_adr_ipv4 = {
	.as_u32 = our_addr,
      };
      clib_error_t *err;

      err = ip4_add_del_interface_address (vm, sw_if_index, &our_adr_ipv4, 32, !is_add);
      if (err)
	clib_error_free (err);
    }

  if (his_addr != 0)
    {
      fib_prefix_t pfx = {
	.fp_len = 32,
	.fp_proto = FIB_PROTOCOL_IP4,
	.fp_addr.ip4.as_u32 = his_addr,
      };
      u32 fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw_if_index);

      if (is_add)
	fib_table_entry_path_add (fib_index, &pfx, FIB_SOURCE_API, FIB_ENTRY_FLAG_NONE,
				  fib_proto_to_dpo (pfx.fp_proto), &pfx.fp_addr, sw_if_index, ~0, 1,
				  NULL, FIB_ROUTE_PATH_FLAG_NONE);
      else
	fib_table_entry_path_remove (fib_index, &pfx, FIB_SOURCE_API,
				     fib_proto_to_dpo (pfx.fp_proto), &pfx.fp_addr, sw_if_index, ~0,
				     1, FIB_ROUTE_PATH_FLAG_NONE);
    }
}

static void
pppox_apply_ipv4_default_route (u32 sw_if_index, u32 gateway, u8 is_add)
{
  fib_prefix_t all_0s = {
    .fp_len = 0,
    .fp_proto = FIB_PROTOCOL_IP4,
  };
  ip46_address_t nh = {
    .ip4.as_u32 = gateway,
  };
  u32 fib_index;

  if (gateway == 0)
    return;

  fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw_if_index);
  if (is_add)
    fib_table_entry_path_add (fib_index, &all_0s, FIB_SOURCE_API, FIB_ENTRY_FLAG_NONE,
			      DPO_PROTO_IP4, &nh, sw_if_index, ~0, 1, NULL,
			      FIB_ROUTE_PATH_FLAG_NONE);
  else
    fib_table_entry_path_remove (fib_index, &all_0s, FIB_SOURCE_API, DPO_PROTO_IP4, &nh,
				 sw_if_index, ~0, 1, FIB_ROUTE_PATH_FLAG_NONE);
}

static_always_inline void
pppox_make_ipv6_link_local_address (ip6_address_t *addr, const u8 *ifaceid)
{
  clib_memset (addr, 0, sizeof (*addr));
  addr->as_u64[0] = clib_host_to_net_u64 (0xFE80000000000000ULL);
  clib_memcpy (&addr->as_u8[8], ifaceid, 8);
}

static void
pppox_apply_ipv6_address_and_peer_route (vlib_main_t *vm, u32 sw_if_index,
					 const ip6_address_t *our_ipv6,
					 const ip6_address_t *his_ipv6, u8 is_add)
{
  if (!ip6_address_is_zero (our_ipv6))
    {
      clib_error_t *err;

      err = ip6_add_del_interface_address (vm, sw_if_index, (ip6_address_t *) our_ipv6,
					   PPPOX_IPV6CP_PREFIX_LEN, !is_add);
      if (err)
	clib_error_free (err);
    }

  if (!ip6_address_is_zero (his_ipv6))
    {
      fib_prefix_t peer_pfx = {
	.fp_len = 128,
	.fp_proto = FIB_PROTOCOL_IP6,
	.fp_addr.ip6 = *his_ipv6,
      };
      ip46_address_t nh = {
	.ip6 = *his_ipv6,
      };
      u32 fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP6, sw_if_index);

      if (is_add)
	fib_table_entry_path_add (fib_index, &peer_pfx, FIB_SOURCE_API, FIB_ENTRY_FLAG_NONE,
				  DPO_PROTO_IP6, &nh, sw_if_index, ~0, 1, NULL,
				  FIB_ROUTE_PATH_FLAG_NONE);
      else
	fib_table_entry_path_remove (fib_index, &peer_pfx, FIB_SOURCE_API, DPO_PROTO_IP6, &nh,
				     sw_if_index, ~0, 1, FIB_ROUTE_PATH_FLAG_NONE);
    }
}

static void
pppox_apply_ipv6_default_route (u32 sw_if_index, const ip6_address_t *gateway, u8 is_add)
{
  fib_prefix_t default_pfx = {
    .fp_len = 0,
    .fp_proto = FIB_PROTOCOL_IP6,
  };
  ip46_address_t nh;
  u32 fib_index;

  if (ip6_address_is_zero (gateway))
    return;

  clib_memset (&nh, 0, sizeof (nh));
  nh.ip6 = *gateway;
  fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP6, sw_if_index);
  if (is_add)
    fib_table_entry_path_add (fib_index, &default_pfx, FIB_SOURCE_API, FIB_ENTRY_FLAG_NONE,
			      DPO_PROTO_IP6, &nh, sw_if_index, ~0, 1, NULL,
			      FIB_ROUTE_PATH_FLAG_NONE);
  else
    fib_table_entry_path_remove (fib_index, &default_pfx, FIB_SOURCE_API, DPO_PROTO_IP6, &nh,
				 sw_if_index, ~0, 1, FIB_ROUTE_PATH_FLAG_NONE);
}

static void
pppox_clear_allocated_runtime_state (pppox_virtual_interface_t *t)
{
  pppox_main_t *pom = &pppox_main;
  ip6_address_t zero_addr = { 0 };

  if (t->ipv4_default_route_installed)
    {
      pppox_apply_ipv4_default_route (t->sw_if_index, t->his_addr, 0);
      t->ipv4_default_route_installed = 0;
    }

  if (t->ipv4_installed)
    {
      pppox_apply_ipv4_address_and_peer_route (pom->vlib_main, t->sw_if_index, t->our_addr,
					       t->his_addr, 0);
      t->ipv4_installed = 0;
    }
  t->our_addr = 0;
  t->his_addr = 0;

  if (t->default_route6_installed)
    {
      pppox_apply_ipv6_default_route (t->sw_if_index, &t->his_ipv6, 0);
      t->default_route6_installed = 0;
    }

  if (t->ipv6_installed)
    {
      pppox_apply_ipv6_address_and_peer_route (pom->vlib_main, t->sw_if_index, &t->our_ipv6,
					       &t->his_ipv6, 0);
      t->ipv6_installed = 0;
      pppoeclient_set_ipv6_state (t->sw_if_index, &zero_addr, &zero_addr, 0);
    }
  ip6_address_set_zero (&t->our_ipv6);
  ip6_address_set_zero (&t->his_ipv6);
}

void
pppox_lazy_init (vlib_main_t *vm)
{
  pppox_main_t *pom = &pppox_main;

  (void) vm;
  if (pom->input_fq_index == ~0)
    {
      vlib_handoff_alloc_queues_args_t args = {
	.node_index = pppox_input_node.index,
	.queue_size = 1024,
      };
      pom->input_fq_index = vlib_handoff_alloc_queues (&args);
    }
}

static u8 *
format_pppox_name (u8 *s, va_list *args)
{
  u32 dev_instance = va_arg (*args, u32);
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;

  if (!pool_is_free_index (pom->virtual_interfaces, dev_instance))
    {
      t = pool_elt_at_index (pom->virtual_interfaces, dev_instance);
      if (vec_len (t->custom_name))
	return format (s, "%v", t->custom_name);
    }
  return format (s, "pppox%d", dev_instance);
}

static clib_error_t *
pppox_interface_admin_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  u32 hw_flags = (flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) ? VNET_HW_INTERFACE_FLAG_LINK_UP : 0;
  vnet_error_report (vnet_hw_interface_set_flags (vnm, hw_if_index, hw_flags));

  return /* no error */ 0;
}

static u8 *
pppox_build_rewrite (vnet_main_t *vnm, u32 sw_if_index, vnet_link_t link_type,
		     const void *dst_address)
{
  /* Append 2-byte PPP protocol field. */
  int len = 2;
  u8 *rw = 0;

  (void) vnm;
  (void) sw_if_index;
  (void) dst_address;
  vec_validate (rw, len - 1);

  switch (link_type)
    {
    case VNET_LINK_IP4:
      ppp_put_u16_be (rw, PPP_PROTO_IP4);
      break;
    case VNET_LINK_IP6:
      ppp_put_u16_be (rw, PPP_PROTO_IP6);
      break;
    default:
      vec_free (rw);
      return NULL;
    }

  return rw;
}

VNET_DEVICE_CLASS (pppox_device_class, static) = {
  .name = "PPPOX",
  .format_device_name = format_pppox_name,
  /* Deliberately no tx_function/tx_fn_registrations: vnet_register_interface()
   * then takes the no_output_nodes path and does not register a per-interface
   * "<name>-output"/"<name>-tx" node pair.  PPPoX TX always enters the shared
   * pppoeclient-session-output node via hi->output_node_index, so those nodes
   * would be orphaned -- and registering them dominates session setup time
   * (two graph nodes per session, never reclaimed). */
  .admin_up_down_function = pppox_interface_admin_up_down,
};

VNET_HW_INTERFACE_CLASS (pppox_hw_class, static) = {
  .link_encap = VNET_LINK_ENCAP_PPP,
  .name = "PPPOX",
  .build_rewrite = pppox_build_rewrite,
  .flags = VNET_HW_INTERFACE_CLASS_FLAG_P2P,
};

u32
pppox_allocate_interface (u32 pppoeclient_index)
{
  pppox_main_t *pom = &pppox_main;
  u32 hw_if_index = ~0;
  u32 sw_if_index = ~0;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si;
  vnet_main_t *vnm = pom->vnet_main;
  pppox_virtual_interface_t *t = 0;
  u32 unit;

  ASSERT (vlib_get_thread_index () == 0);
  pppox_lazy_init (pom->vlib_main);

  pool_get_aligned (pom->virtual_interfaces, t, CLIB_CACHE_LINE_BYTES);
  clib_memset (t, 0, sizeof (*t));

  /* Initialize all timer handles to ~0U BEFORE invoking *_init()/tw_stop(). */
  t->ppp.lcp_fsm.timer_handle = ~0U;
  t->ppp.lcp.echo_timer_handle = ~0U;
  t->ppp.auth.auth_timer_handle = ~0U;
  t->ppp.ipcp_fsm.timer_handle = ~0U;
  t->ppp.ipv6cp_fsm.timer_handle = ~0U;

  unit = t - pom->virtual_interfaces;
  t->auth_failed = 0;
  t->pppoeclient_index = pppoeclient_index;

  if (vec_len (pom->free_pppox_hw_if_indices) > 0)
    {
      vnet_interface_main_t *im = &vnm->interface_main;
      u8 *default_name;
      hw_if_index = pom->free_pppox_hw_if_indices[vec_len (pom->free_pppox_hw_if_indices) - 1];
      vec_pop (pom->free_pppox_hw_if_indices);

      hi = vnet_get_hw_interface (vnm, hw_if_index);
      hi->dev_instance = unit;
      hi->hw_instance = unit;

      /* Clear old stats and MTU of freed interface before reuse. */
      sw_if_index = hi->sw_if_index;
      vnet_sw_interface_set_mtu (vnm, sw_if_index, 0);
      vnet_interface_counter_lock (im);
      vlib_zero_combined_counter (&im->combined_sw_if_counters[VNET_INTERFACE_COUNTER_TX],
				  sw_if_index);
      vlib_zero_combined_counter (&im->combined_sw_if_counters[VNET_INTERFACE_COUNTER_RX],
				  sw_if_index);
      vlib_zero_simple_counter (&im->sw_if_counters[VNET_INTERFACE_COUNTER_DROP], sw_if_index);
      vnet_interface_counter_unlock (im);

      default_name = format (0, "pppox%u", unit);
      vec_terminate_c_string (default_name);
      if (vec_len (hi->name) != vec_len (default_name) ||
	  clib_memcmp (hi->name, default_name, vec_len (default_name)) != 0)
	{
	  clib_error_t *err = vnet_rename_interface (vnm, hw_if_index, (char *) default_name);
	  if (err)
	    clib_error_free (err);
	}
      vec_free (default_name);
    }
  else
    {
      hw_if_index =
	vnet_register_interface (vnm, pppox_device_class.index, unit, pppox_hw_class.index, unit);
      hi = vnet_get_hw_interface (vnm, hw_if_index);
    }

  /* Feed pppoeclient-session-output directly via hi->output_node_index. */
  hi->output_node_index = pppox_get_tx_node_index ();

  t->hw_if_index = hw_if_index;
  t->sw_if_index = sw_if_index = hi->sw_if_index;

  vec_validate_init_empty (pom->virtual_interface_index_by_sw_if_index, sw_if_index, ~0);
  pom->virtual_interface_index_by_sw_if_index[sw_if_index] = unit;

  si = vnet_get_sw_interface (vnm, sw_if_index);
  si->flags &= ~VNET_SW_INTERFACE_FLAG_HIDDEN;
  vnet_error_report (
    vnet_sw_interface_set_flags (vnm, sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP));

  pppox_init_ppp_context (t, unit);

  return hw_if_index;
}

void
pppox_free_interface (u32 hw_if_index)
{
  pppox_main_t *pom = &pppox_main;
  vlib_main_t *vm = pom->vlib_main ? pom->vlib_main : vlib_get_main ();
  vnet_main_t *vnm = pom->vnet_main;
  vnet_hw_interface_t *hi;
  pppox_virtual_interface_t *t = 0;
  u32 unit = ~0;
  u8 need_barrier = 0;

  ASSERT (vlib_get_thread_index () == 0);

  if (vlib_get_thread_index () == 0 && vlib_num_workers () > 0 &&
      !vlib_worker_thread_barrier_held ())
    {
      vlib_worker_thread_barrier_sync (vm);
      need_barrier = 1;
    }

  hi = vnet_get_hw_interface (vnm, hw_if_index);

  t = pppox_get_virtual_interface_by_sw_if_index (pom, hi->sw_if_index, &unit);
  if (t == 0)
    {
      if (need_barrier)
	vlib_worker_thread_barrier_release (vm);
      return;
    }

  t->delete_pending = 1;

  u8 *custom_name = t->custom_name;
  t->custom_name = 0;

  ppp_ipcp_lower_down (&t->ppp);
  ppp_ipv6cp_lower_down (&t->ppp);
  ppp_auth_stop (&t->ppp);
  ppp_lcp_lower_down (&t->ppp);
  ppp_lcp_set_phase (&t->ppp, PPP_PHASE_DEAD);
  pppox_disarm_all_timers (t);
  t->auth_failed = 0;

  pppox_clear_allocated_runtime_state (t);
  t->pppoe_session_allocated = 0;

  vec_add1 (pom->free_pppox_hw_if_indices, hw_if_index);
  pom->virtual_interface_index_by_sw_if_index[hi->sw_if_index] = ~0;
  pppox_cleanup_virtual_interface (t);
  pool_put (pom->virtual_interfaces, t);

  vnet_sw_interface_set_mtu (vnm, hi->sw_if_index, 0);
  vnet_error_report (vnet_sw_interface_set_flags (vnm, hi->sw_if_index, 0 /* down */));
  {
    vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, hi->sw_if_index);
    si->flags |= VNET_SW_INTERFACE_FLAG_HIDDEN;
  }

  if (vec_len (custom_name))
    {
      u8 *default_name = format (0, "pppox%u", unit);
      vec_terminate_c_string (default_name);
      clib_error_t *err = vnet_rename_interface (vnm, hw_if_index, (char *) default_name);
      vec_free (default_name);
      if (err)
	clib_error_free (err);
    }
  vec_free (custom_name);

  if (need_barrier)
    vlib_worker_thread_barrier_release (vm);
}

int
pppox_set_interface_name (u32 sw_if_index, const u8 *name)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  vnet_hw_interface_t *hw;
  u32 unit = ~0;
  u32 raw_len, len, i;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  raw_len = name ? vec_len (name) : 0;
  len = raw_len;
  if (len > 0 && name[len - 1] == 0)
    len--;

  hw = vnet_get_hw_interface (pom->vnet_main, t->hw_if_index);

  if (len == 0)
    {
      if (vec_len (t->custom_name) > 0)
	{
	  u8 *default_name = format (0, "pppox%u", unit);
	  u8 *old_custom = t->custom_name;
	  clib_error_t *err;

	  vec_terminate_c_string (default_name);
	  t->custom_name = 0;
	  err = vnet_rename_interface (pom->vnet_main, t->hw_if_index, (char *) default_name);
	  vec_free (default_name);
	  if (err)
	    {
	      clib_error_free (err);
	      t->custom_name = old_custom;
	      return VNET_API_ERROR_INVALID_VALUE;
	    }
	  vec_free (old_custom);
	}
      else
	{
	  vec_free (t->custom_name);
	}
      return 0;
    }

  if (len > 63)
    return VNET_API_ERROR_INVALID_VALUE;

  for (i = 0; i < len; i++)
    {
      u8 ch = name[i];

      if (ch <= 0x20 || ch == 0x7f || ch == '/')
	return VNET_API_ERROR_INVALID_VALUE;
    }

  {
    u8 *key_vec = 0;
    u8 *c_name = 0;
    u8 *old_custom;
    u8 same_as_current;

    vec_add (key_vec, name, len);
    vec_add (c_name, name, len);
    vec_terminate_c_string (c_name);

    if (strncmp ((const char *) c_name, "pppox", 5) == 0)
      {
	vec_free (key_vec);
	vec_free (c_name);
	return VNET_API_ERROR_INVALID_VALUE;
      }

    same_as_current =
      (hw && vec_len (hw->name) == len && clib_memcmp (hw->name, key_vec, len) == 0);
    if (!same_as_current)
      {
	unformat_input_t _in;
	u32 existing_sw_if_index = ~0;
	u8 exists =
	  (hash_get_mem (pom->vnet_main->interface_main.hw_interface_by_name, key_vec) != NULL);

	if (!exists)
	  {
	    unformat_init_vector (&_in, vec_dup (key_vec));
	    if (unformat (&_in, "%U", unformat_vnet_sw_interface, pom->vnet_main,
			  &existing_sw_if_index) &&
		unformat_check_input (&_in) == UNFORMAT_END_OF_INPUT &&
		existing_sw_if_index != sw_if_index)
	      exists = 1;
	    unformat_free (&_in);
	  }

	if (exists)
	  {
	    vec_free (key_vec);
	    vec_free (c_name);
	    return VNET_API_ERROR_VALUE_EXIST;
	  }
      }

    old_custom = t->custom_name;
    t->custom_name = key_vec;

    if (!same_as_current)
      {
	clib_error_t *err = vnet_rename_interface (pom->vnet_main, t->hw_if_index, (char *) c_name);
	if (err)
	  {
	    clib_warning ("pppox: rename to %v failed: %U", t->custom_name, format_clib_error, err);
	    clib_error_free (err);
	    vec_free (t->custom_name);
	    t->custom_name = old_custom;
	    vec_free (c_name);
	    return VNET_API_ERROR_INVALID_VALUE;
	  }
      }

    vec_free (old_custom);
    vec_free (c_name);
  }

  return 0;
}

void
pppox_lower_up (u32 sw_if_index)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t = 0;
  u32 unit = ~0;

  ASSERT (vlib_get_thread_index () == 0);
  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return;

  pppox_disarm_all_timers (t);

  t->session_seq++;
  if (t->session_seq == 0)
    t->session_seq = 1;
  t->pppoe_session_allocated = 1;
  t->delete_pending = 0;
  t->negotiated_l3_mtu = 0;
  t->auth_failed = 0;

  pppox_init_ppp_context (t, unit);
  ppp_lcp_set_phase (&t->ppp, PPP_PHASE_INITIALIZE);
  ppp_lcp_open (&t->ppp);
  ppp_lcp_lower_up (&t->ppp);
}

void
pppox_lower_down (u32 sw_if_index)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t = 0;
  u32 unit = ~0;

  ASSERT (vlib_get_thread_index () == 0);
  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return;

  t->pppoe_session_allocated = 0;
  ppp_ipcp_lower_down (&t->ppp);
  ppp_ipv6cp_lower_down (&t->ppp);
  ppp_auth_stop (&t->ppp);
  ppp_lcp_lower_down (&t->ppp);
  ppp_lcp_set_phase (&t->ppp, PPP_PHASE_DEAD);
  pppox_disarm_all_timers (t);
}

/* Send an LCP Terminate-Request on a still-open session before teardown. */
void
pppox_lcp_terminate (u32 sw_if_index)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;

  ASSERT (vlib_get_thread_index () == 0);
  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return;

  t->delete_pending = 1;
  t->ppp.lcp_fsm.max_term_tx = 0;
  ppp_lcp_close (&t->ppp, "pppoeclient delete");
}

static int
pppox_set_auth_internal (u32 sw_if_index, u8 *username, u8 *password, u8 trigger_open)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t = 0;
  u32 client_index;
  u32 unit;
  u32 ulen;
  u32 plen;

  ASSERT (vlib_get_thread_index () == 0);
  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  ulen = username ? clib_strnlen ((const char *) username, vec_len (username)) : 0;
  plen = password ? clib_strnlen ((const char *) password, vec_len (password)) : 0;
  if (ulen > 255 || plen > 255)
    return VNET_API_ERROR_INVALID_VALUE;

  client_index = t->pppoeclient_index;
  ppp_auth_set_credentials (&t->ppp, username, ulen, password, plen);

  pppoeclient_set_auth (client_index, username, password);
  if (trigger_open)
    pppoeclient_open_session (client_index);

  return 0;
}

int
pppox_set_auth (u32 sw_if_index, u8 *username, u8 *password)
{
  return pppox_set_auth_internal (sw_if_index, username, password, 1);
}

int
pppox_set_auth_no_open (u32 sw_if_index, u8 *username, u8 *password)
{
  return pppox_set_auth_internal (sw_if_index, username, password, 0);
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  int is_add;
  u32 gateway;
} default_route_arg_t;

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  int is_add;
  ip6_address_t gateway;
} default_route6_arg_t;

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  u32 mtu;
} mtu_arg_t;

static void *default_route_callback (void *arg);
static void *default_route6_callback (void *arg);
static void *mtu_callback (void *arg);

int
pppox_set_add_default_route4 (u32 sw_if_index, u8 enabled)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;
  u8 want = !!enabled;
  default_route_arg_t a;
  u8 apply_now = 0;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  clib_memset (&a, 0, sizeof (a));
  t->add_default_route4 = want;
  t->ppp.ipcp.default_route4 = want;
  if (t->ipv4_installed && t->his_addr != 0 && t->ipv4_default_route_installed != want)
    {
      a.unit = (int) unit;
      a.sw_if_index = sw_if_index;
      a.pppoeclient_index = t->pppoeclient_index;
      a.session_seq = t->session_seq;
      a.is_add = want;
      a.gateway = t->his_addr;
      apply_now = 1;
    }

  if (apply_now)
    pppox_main_thread_effect ((void *) default_route_callback, (u8 *) &a, sizeof (a));

  return 0;
}

int
pppox_set_add_default_route6 (u32 sw_if_index, u8 enabled)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;
  u8 want = !!enabled;
  default_route6_arg_t a;
  u8 apply_now = 0;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  clib_memset (&a, 0, sizeof (a));
  t->add_default_route6 = want;
  t->ppp.ipv6cp.default_route6 = want;
  if (t->ipv6_installed && !ip6_address_is_zero (&t->his_ipv6) &&
      t->default_route6_installed != want)
    {
      a.unit = (int) unit;
      a.sw_if_index = sw_if_index;
      a.pppoeclient_index = t->pppoeclient_index;
      a.session_seq = t->session_seq;
      a.is_add = want;
      a.gateway = t->his_ipv6;
      apply_now = 1;
    }

  if (apply_now)
    pppox_main_thread_effect ((void *) default_route6_callback, (u8 *) &a, sizeof (a));

  return 0;
}

int
pppox_set_add_default_route (u32 sw_if_index, u8 enabled)
{
  int rv;

  rv = pppox_set_add_default_route4 (sw_if_index, enabled);
  if (rv)
    return rv;
  return pppox_set_add_default_route6 (sw_if_index, enabled);
}

int
pppox_set_use_peer_dns (u32 sw_if_index, u8 enabled)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;
  u8 want = !!enabled;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  t->use_peer_dns = want;
  t->ppp.ipcp.use_peer_dns = want;
  t->ppp.ipcp.req_dns1 = want;
  t->ppp.ipcp.req_dns2 = want;
  if (!want)
    {
      t->ppp.ipcp.neg_dns1 = 0;
      t->ppp.ipcp.neg_dns2 = 0;
    }

  return 0;
}

int
pppox_set_configured_mru (u32 sw_if_index, u16 mru)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  t->configured_mru = mru;
  t->ppp.lcp.configured_mru = mru;

  return 0;
}

int
pppox_set_configured_mtu (u32 sw_if_index, u32 mtu)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;
  mtu_arg_t a;
  u8 apply_now = 0;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  clib_memset (&a, 0, sizeof (a));
  t->configured_mtu = mtu;
  if (t->negotiated_l3_mtu > 0)
    {
      a.unit = (int) unit;
      a.sw_if_index = sw_if_index;
      a.pppoeclient_index = t->pppoeclient_index;
      a.session_seq = t->session_seq;
      a.mtu = t->negotiated_l3_mtu;
      apply_now = 1;
    }

  if (apply_now)
    pppox_main_thread_effect ((void *) mtu_callback, (u8 *) &a, sizeof (a));

  return 0;
}

u8
pppox_get_ppp_debug_runtime (u32 sw_if_index, pppox_ppp_debug_runtime_t *rt)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;

  if (rt == 0)
    return 0;

  clib_memset (rt, 0, sizeof (*rt));

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return 0;

  rt->present = 1;
  rt->phase = (u8) t->ppp.phase;
  rt->lcp_state = (u8) t->ppp.lcp_fsm.state;
  rt->ipcp_state = (u8) t->ppp.ipcp_fsm.state;
  rt->ipv6cp_state = (u8) t->ppp.ipv6cp_fsm.state;
  rt->lcp_timeout = (int) t->ppp.lcp_fsm.timeout_sec;
  rt->ipcp_timeout = (int) t->ppp.ipcp_fsm.timeout_sec;
  rt->ipv6cp_timeout = (int) t->ppp.ipv6cp_fsm.timeout_sec;
  rt->req_dns1 = t->ppp.ipcp.req_dns1;
  rt->req_dns2 = t->ppp.ipcp.req_dns2;
  rt->default_route4 = t->ppp.ipcp.default_route4;
  rt->negotiated_dns1 = t->ppp.ipcp.neg_dns1 ? t->ppp.ipcp.dns1 : 0;
  rt->negotiated_dns2 = t->ppp.ipcp.neg_dns2 ? t->ppp.ipcp.dns2 : 0;
  if (t->ppp.lcp_fsm.state == PPP_FSM_OPENED)
    {
      rt->negotiated_mtu = t->ppp.lcp.peer_mru_neg ? t->ppp.lcp.peer_mru : PPP_DEF_MRU;
      rt->negotiated_mru =
	t->ppp.lcp.got_mru_neg ? clib_max (t->ppp.lcp.want_mru, t->ppp.lcp.got_mru) : PPP_DEF_MRU;
    }

  return 1;
}

clib_error_t *
pppox_init (vlib_main_t *vm)
{
  pppox_main_t *pom = &pppox_main;
  f64 t = vlib_time_now (vm);
  u64 tb = 0;
  u64 mixed;

  pom->vnet_main = vnet_get_main ();
  pom->vlib_main = vm;
  pom->log_class = vlib_log_register_class ("pppoeclient", "ppp");
  pom->is_shutting_down = 0;
  clib_memcpy (&tb, &t, sizeof (tb));
  mixed = clib_cpu_time_now () ^ tb ^ (tb >> 32);
  pom->rng_seed = (u32) (mixed ^ (mixed >> 32)) ^ random_default_seed ();
  if (pom->rng_seed == 0)
    pom->rng_seed = 0x9e3779b9U;

  pppox_resolve_tx_node (vm);
  pom->input_fq_index = ~0;

  return 0;
}

VLIB_INIT_FUNCTION (pppox_init);

static clib_error_t *
pppox_exit (vlib_main_t *vm)
{
  pppox_main_t *pom = &pppox_main;
  u32 unit;

  (void) vm;
  pom->is_shutting_down = 1;
  pool_foreach_index (unit, pom->virtual_interfaces)
    {
      pppox_virtual_interface_t *t = pool_elt_at_index (pom->virtual_interfaces, unit);
      vec_free (t->custom_name);
      pppox_cleanup_virtual_interface (t);
    }
  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (pppox_exit);

u32 *
pppox_get_tw_timer_slot (u8 kind, u32 vif_index)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, vif_index);

  if (t == 0)
    return 0;

  switch (kind)
    {
    case PPPOE_TW_KIND_LCP_FSM:
      return &t->ppp.lcp_fsm.timer_handle;
    case PPPOE_TW_KIND_LCP_ECHO:
      return &t->ppp.lcp.echo_timer_handle;
    case PPPOE_TW_KIND_AUTH:
      return &t->ppp.auth.auth_timer_handle;
    case PPPOE_TW_KIND_IPCP_FSM:
      return &t->ppp.ipcp_fsm.timer_handle;
    case PPPOE_TW_KIND_IPV6CP_FSM:
      return &t->ppp.ipv6cp_fsm.timer_handle;
    default:
      return 0;
    }
}

void
pppox_handle_tw_timer (u8 kind, u32 vif_index)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;

  if (pom->is_shutting_down)
    return;

  t = pppox_get_virtual_interface_by_unit (pom, vif_index);
  if (t == 0 || !t->pppoe_session_allocated || t->delete_pending)
    return;

  switch (kind)
    {
    case PPPOE_TW_KIND_LCP_FSM:
      ppp_fsm_timeout (&t->ppp.lcp_fsm);
      break;
    case PPPOE_TW_KIND_LCP_ECHO:
      ppp_lcp_echo_timeout (&t->ppp);
      break;
    case PPPOE_TW_KIND_AUTH:
      ppp_auth_timeout (&t->ppp);
      break;
    case PPPOE_TW_KIND_IPCP_FSM:
      ppp_fsm_timeout (&t->ppp.ipcp_fsm);
      break;
    case PPPOE_TW_KIND_IPV6CP_FSM:
      ppp_fsm_timeout (&t->ppp.ipv6cp_fsm);
      break;
    default:
      break;
    }
}

static pppox_virtual_interface_t *
pppox_match_callback_session (pppox_main_t *pom, int unit, u32 sw_if_index, u32 pppoeclient_index)
{
  pppox_virtual_interface_t *t;

  if (unit < 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0 || t->sw_if_index != sw_if_index || t->pppoeclient_index != pppoeclient_index)
    return 0;

  return t;
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  int is_add;
  u32 our_adr;
  u32 his_adr;
  u32 net_mask;
} ifaddr_arg_t;

static void *
ifaddr_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  ifaddr_arg_t *a = arg;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0)
    return 0;

  if (a->is_add)
    {
      if (t->delete_pending || !t->pppoe_session_allocated || t->session_seq != a->session_seq)
	return 0;

      if (t->ipv4_installed)
	{
	  pppox_apply_ipv4_address_and_peer_route (pom->vlib_main, t->sw_if_index, t->our_addr,
						   t->his_addr, 0);
	  t->ipv4_installed = 0;
	}

      t->our_addr = a->our_adr;
      t->his_addr = a->his_adr;
      pppox_apply_ipv4_address_and_peer_route (pom->vlib_main, t->sw_if_index, t->our_addr,
					       t->his_addr, 1);
      t->ipv4_installed = (t->our_addr != 0 || t->his_addr != 0);
    }
  else
    {
      u32 del_our = a->our_adr ? a->our_adr : t->our_addr;
      u32 del_his = a->his_adr ? a->his_adr : t->his_addr;

      if (t->ipv4_default_route_installed)
	{
	  pppox_apply_ipv4_default_route (a->sw_if_index, t->his_addr ? t->his_addr : del_his, 0);
	  t->ipv4_default_route_installed = 0;
	}

      if (t->ipv4_installed)
	{
	  pppox_apply_ipv4_address_and_peer_route (pom->vlib_main, a->sw_if_index, del_our, del_his,
						   0);
	  t->ipv4_installed = 0;
	}

      t->our_addr = 0;
      t->his_addr = 0;
    }

  return 0;
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  int is_add;
  ip6_address_t our_ipv6;
  ip6_address_t his_ipv6;
} if6addr_arg_t;

static void *
if6addr_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  if6addr_arg_t *a = arg;
  ip6_address_t zero_addr = { 0 };

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0)
    return 0;

  if (a->is_add)
    {
      if (t->delete_pending || !t->pppoe_session_allocated || t->session_seq != a->session_seq)
	return 0;

      if (t->default_route6_installed)
	{
	  pppox_apply_ipv6_default_route (t->sw_if_index, &t->his_ipv6, 0);
	  t->default_route6_installed = 0;
	}
      if (t->ipv6_installed)
	{
	  pppox_apply_ipv6_address_and_peer_route (pom->vlib_main, t->sw_if_index, &t->our_ipv6,
						   &t->his_ipv6, 0);
	  t->ipv6_installed = 0;
	}

      t->our_ipv6 = a->our_ipv6;
      t->his_ipv6 = a->his_ipv6;
      pppox_apply_ipv6_address_and_peer_route (pom->vlib_main, t->sw_if_index, &t->our_ipv6,
					       &t->his_ipv6, 1);
      t->ipv6_installed =
	(!ip6_address_is_zero (&t->our_ipv6) || !ip6_address_is_zero (&t->his_ipv6));

      if (t->add_default_route6 && !ip6_address_is_zero (&t->his_ipv6))
	{
	  pppox_apply_ipv6_default_route (t->sw_if_index, &t->his_ipv6, 1);
	  t->default_route6_installed = 1;
	}

      pppoeclient_set_ipv6_state (t->sw_if_index, &a->our_ipv6, &a->his_ipv6,
				  PPPOX_IPV6CP_PREFIX_LEN);
    }
  else
    {
      ip6_address_t del_our = !ip6_address_is_zero (&a->our_ipv6) ? a->our_ipv6 : t->our_ipv6;
      ip6_address_t del_his = !ip6_address_is_zero (&a->his_ipv6) ? a->his_ipv6 : t->his_ipv6;

      if (t->default_route6_installed)
	{
	  pppox_apply_ipv6_default_route (a->sw_if_index, &del_his, 0);
	  t->default_route6_installed = 0;
	}

      if (t->ipv6_installed)
	{
	  pppox_apply_ipv6_address_and_peer_route (pom->vlib_main, a->sw_if_index, &del_our,
						   &del_his, 0);
	  t->ipv6_installed = 0;
	}

      ip6_address_set_zero (&t->our_ipv6);
      ip6_address_set_zero (&t->his_ipv6);
      pppoeclient_set_ipv6_state (a->sw_if_index, &zero_addr, &zero_addr, 0);
    }

  return 0;
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  u32 dns1;
  u32 dns2;
} dns_arg_t;

static void *
dns_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  dns_arg_t *a = arg;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0 || t->delete_pending)
    return 0;

  if ((a->dns1 != 0 || a->dns2 != 0) &&
      (!t->pppoe_session_allocated || t->session_seq != a->session_seq))
    return 0;

  pppoeclient_set_peer_dns (t->sw_if_index, a->dns1, a->dns2);

  return 0;
}

/* Execute a main-thread effect callback safely across single-core and
 * multi-worker setups: invoke directly only on the main thread when no
 * workers exist or the worker barrier is already held; otherwise enqueue an
 * asynchronous main-thread RPC via vlib_force_rpc_call_main_thread(). */
static_always_inline void
pppox_main_thread_effect (void *callback, u8 *args, u32 arg_size)
{
  if (vlib_get_thread_index () == 0 &&
      (vlib_num_workers () == 0 || vlib_worker_thread_barrier_held ()))
    {
      ((void (*) (void *)) callback) (args);
      return;
    }
  vlib_force_rpc_call_main_thread (callback, args, arg_size);
}

static void *
mtu_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  mtu_arg_t *a = arg;
  u32 effective_mtu;

  if (a->mtu == 0)
    return 0;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0 || t->delete_pending || !t->pppoe_session_allocated ||
      t->session_seq != a->session_seq)
    return 0;

  t->negotiated_l3_mtu = a->mtu;
  effective_mtu = (t->configured_mtu > 0) ? clib_min (a->mtu, t->configured_mtu) : a->mtu;
  vnet_sw_interface_set_mtu (pom->vnet_main, t->sw_if_index, effective_mtu);
  return 0;
}

static void *
default_route_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  default_route_arg_t *a = arg;

  if (a->gateway == 0)
    return 0;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0)
    return 0;

  if (a->is_add)
    {
      if (t->delete_pending || !t->pppoe_session_allocated || t->session_seq != a->session_seq ||
	  !t->add_default_route4)
	return 0;

      if (!t->ipv4_default_route_installed)
	{
	  pppox_apply_ipv4_default_route (t->sw_if_index, a->gateway, 1);
	  t->ipv4_default_route_installed = 1;
	}
    }
  else
    {
      if (t->ipv4_default_route_installed)
	{
	  pppox_apply_ipv4_default_route (a->sw_if_index, a->gateway, 0);
	  t->ipv4_default_route_installed = 0;
	}
    }

  return 0;
}

static void *
default_route6_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  default_route6_arg_t *a = arg;

  if (ip6_address_is_zero (&a->gateway))
    return 0;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0)
    return 0;

  if (a->is_add)
    {
      if (t->delete_pending || !t->pppoe_session_allocated || t->session_seq != a->session_seq ||
	  !t->add_default_route6)
	return 0;

      if (!t->default_route6_installed)
	{
	  pppox_apply_ipv6_default_route (t->sw_if_index, &a->gateway, 1);
	  t->default_route6_installed = 1;
	}
    }
  else
    {
      if (t->default_route6_installed)
	{
	  pppox_apply_ipv6_default_route (a->sw_if_index, &a->gateway, 0);
	  t->default_route6_installed = 0;
	}
    }

  return 0;
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  u8 disconnect_reason;
} cleanup_arg_t;

static void *
cleanup_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  cleanup_arg_t *a = arg;
  pppox_virtual_interface_t *t;
  u32 client_index;
  u8 delete_pending;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0 || t->session_seq != a->session_seq)
    return 0;

  client_index = t->pppoeclient_index;
  delete_pending = t->delete_pending;
  t->pppoe_session_allocated = 0;
  t->negotiated_l3_mtu = 0;

  if (client_index == ~0 || pom->is_shutting_down)
    return 0;

  if (!delete_pending)
    {
      u8 reason = a->disconnect_reason;

      if (reason == PPPOX_PPPOECLIENT_DISCONNECT_AUTH_FAIL)
	(void) pppox_consume_auth_failed_flag (t);
      else if (reason == 0)
	reason = pppox_consume_auth_failed_flag (t) ? PPPOX_PPPOECLIENT_DISCONNECT_AUTH_FAIL :
						      PPPOX_PPPOECLIENT_DISCONNECT_PPP_DEAD;

      pppoeclient_restart_session_with_reason (client_index, reason);
    }

  return 0;
}

static void
pppox_ppp_on_mtu_change (ppp_ctx_t *ctx, u32 l3_mtu)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, ctx->vif_index);
  mtu_arg_t a;

  if (t == 0 || l3_mtu == 0)
    return;

  clib_memset (&a, 0, sizeof (a));
  a.unit = (int) ctx->vif_index;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.mtu = l3_mtu;
  pppox_main_thread_effect ((void *) mtu_callback, (u8 *) &a, sizeof (a));
}

static void
pppox_ppp_on_note_disconnect_reason (ppp_ctx_t *ctx, u8 disconnect_reason)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, ctx->vif_index);

  if (t == 0)
    return;

  if (disconnect_reason == PPPOX_PPPOECLIENT_DISCONNECT_AUTH_FAIL)
    t->auth_failed = 1;
  pppoeclient_note_disconnect_reason (t->pppoeclient_index, disconnect_reason);
}

static void
pppox_ppp_on_auth_start (ppp_ctx_t *ctx)
{
  ppp_auth_start (ctx);
}

static void
pppox_ppp_on_auth_stop (ppp_ctx_t *ctx)
{
  ppp_auth_stop (ctx);
}

static void
pppox_ppp_on_network_start (ppp_ctx_t *ctx)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, ctx->vif_index);

  if (t == 0)
    return;

  pppoeclient_clear_auth_failures (t->pppoeclient_index);
  ctx->ipcp.default_route4 = t->add_default_route4;
  ctx->ipcp.use_peer_dns = t->use_peer_dns;
  ctx->ipv6cp.default_route6 = t->add_default_route6;

  ppp_ipcp_lower_up (ctx);
  ppp_ipcp_open (ctx);
  ppp_ipv6cp_lower_up (ctx);
  ppp_ipv6cp_open (ctx);
}

static void
pppox_ppp_on_network_stop (ppp_ctx_t *ctx)
{
  ppp_ipcp_lower_down (ctx);
  ppp_ipv6cp_lower_down (ctx);
}

static void
pppox_ppp_on_ipcp_up (ppp_ctx_t *ctx)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, ctx->vif_index);
  ifaddr_arg_t ifa;

  if (t == 0)
    return;

  clib_memset (&ifa, 0, sizeof (ifa));
  ifa.unit = (int) ctx->vif_index;
  ifa.sw_if_index = t->sw_if_index;
  ifa.pppoeclient_index = t->pppoeclient_index;
  ifa.session_seq = t->session_seq;
  ifa.is_add = 1;
  ifa.our_adr = ctx->ipcp.got_addr;
  ifa.his_adr = ctx->ipcp.peer_addr;
  ifa.net_mask = 32;
  pppox_main_thread_effect ((void *) ifaddr_callback, (u8 *) &ifa, sizeof (ifa));

  if (t->add_default_route4 && ctx->ipcp.peer_addr != 0)
    {
      default_route_arg_t dr;

      clib_memset (&dr, 0, sizeof (dr));
      dr.unit = (int) ctx->vif_index;
      dr.sw_if_index = t->sw_if_index;
      dr.pppoeclient_index = t->pppoeclient_index;
      dr.session_seq = t->session_seq;
      dr.is_add = 1;
      dr.gateway = ctx->ipcp.peer_addr;
      pppox_main_thread_effect ((void *) default_route_callback, (u8 *) &dr, sizeof (dr));
    }

  if (t->use_peer_dns)
    {
      dns_arg_t dns;

      clib_memset (&dns, 0, sizeof (dns));
      dns.unit = (int) ctx->vif_index;
      dns.sw_if_index = t->sw_if_index;
      dns.pppoeclient_index = t->pppoeclient_index;
      dns.session_seq = t->session_seq;
      dns.dns1 = ctx->ipcp.neg_dns1 ? ctx->ipcp.dns1 : 0;
      dns.dns2 = ctx->ipcp.neg_dns2 ? ctx->ipcp.dns2 : 0;
      pppox_main_thread_effect ((void *) dns_callback, (u8 *) &dns, sizeof (dns));
    }
}

static void
pppox_ppp_on_ipcp_down (ppp_ctx_t *ctx)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, ctx->vif_index);
  u32 gw;
  ifaddr_arg_t ifa;
  dns_arg_t dns;

  if (t == 0)
    return;

  gw = ctx->ipcp.peer_addr ? ctx->ipcp.peer_addr : t->his_addr;
  if (gw != 0)
    {
      default_route_arg_t dr;

      clib_memset (&dr, 0, sizeof (dr));
      dr.unit = (int) ctx->vif_index;
      dr.sw_if_index = t->sw_if_index;
      dr.pppoeclient_index = t->pppoeclient_index;
      dr.session_seq = t->session_seq;
      dr.is_add = 0;
      dr.gateway = gw;
      pppox_main_thread_effect ((void *) default_route_callback, (u8 *) &dr, sizeof (dr));
    }

  clib_memset (&ifa, 0, sizeof (ifa));
  ifa.unit = (int) ctx->vif_index;
  ifa.sw_if_index = t->sw_if_index;
  ifa.pppoeclient_index = t->pppoeclient_index;
  ifa.session_seq = t->session_seq;
  ifa.is_add = 0;
  ifa.our_adr = ctx->ipcp.got_addr ? ctx->ipcp.got_addr : t->our_addr;
  ifa.his_adr = gw;
  ifa.net_mask = 32;
  pppox_main_thread_effect ((void *) ifaddr_callback, (u8 *) &ifa, sizeof (ifa));

  clib_memset (&dns, 0, sizeof (dns));
  dns.unit = (int) ctx->vif_index;
  dns.sw_if_index = t->sw_if_index;
  dns.pppoeclient_index = t->pppoeclient_index;
  dns.session_seq = t->session_seq;
  pppox_main_thread_effect ((void *) dns_callback, (u8 *) &dns, sizeof (dns));
}

static void
pppox_ppp_on_ipv6cp_up (ppp_ctx_t *ctx)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, ctx->vif_index);
  if6addr_arg_t a;

  if (t == 0)
    return;

  clib_memset (&a, 0, sizeof (a));
  a.unit = (int) ctx->vif_index;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.is_add = 1;
  pppox_make_ipv6_link_local_address (&a.our_ipv6, ctx->ipv6cp.got_iid);
  pppox_make_ipv6_link_local_address (&a.his_ipv6, ctx->ipv6cp.peer_iid);
  pppox_main_thread_effect ((void *) if6addr_callback, (u8 *) &a, sizeof (a));
}

static void
pppox_ppp_on_ipv6cp_down (ppp_ctx_t *ctx)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, ctx->vif_index);
  if6addr_arg_t a;

  if (t == 0)
    return;

  clib_memset (&a, 0, sizeof (a));
  a.unit = (int) ctx->vif_index;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.is_add = 0;
  pppox_make_ipv6_link_local_address (&a.our_ipv6, ctx->ipv6cp.got_iid);
  pppox_make_ipv6_link_local_address (&a.his_ipv6, ctx->ipv6cp.peer_iid);
  pppox_main_thread_effect ((void *) if6addr_callback, (u8 *) &a, sizeof (a));
}

static void
pppox_ppp_on_link_down (ppp_ctx_t *ctx, u8 disconnect_reason)
{
  pppox_virtual_interface_t *t = pppox_get_virtual_interface_by_unit (&pppox_main, ctx->vif_index);
  cleanup_arg_t a;

  if (t == 0)
    return;

  pppox_disarm_all_timers (t);

  clib_memset (&a, 0, sizeof (a));
  a.unit = (int) ctx->vif_index;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.disconnect_reason = disconnect_reason;
  pppox_main_thread_effect ((void *) cleanup_callback, (u8 *) &a, sizeof (a));
}

static const ppp_ctx_hooks_t pppox_ppp_hooks = {
  .on_mtu_change = pppox_ppp_on_mtu_change,
  .on_link_down = pppox_ppp_on_link_down,
  .on_note_disconnect_reason = pppox_ppp_on_note_disconnect_reason,
  .on_auth_start = pppox_ppp_on_auth_start,
  .on_auth_stop = pppox_ppp_on_auth_stop,
  .on_network_start = pppox_ppp_on_network_start,
  .on_network_stop = pppox_ppp_on_network_stop,
  .on_ipcp_up = pppox_ppp_on_ipcp_up,
  .on_ipcp_down = pppox_ppp_on_ipcp_down,
  .on_ipv6cp_up = pppox_ppp_on_ipv6cp_up,
  .on_ipv6cp_down = pppox_ppp_on_ipv6cp_down,
};
