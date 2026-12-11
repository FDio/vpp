/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip6_link.h>
#include <osi/osi.h>
#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "config",
};

isis_main_t isis_main;

const u8 isis_macs[ISIS_N_MACS][6] = {
  [ISIS_MAC_ALL_L1] = ISIS_ALL_L1_ISS,
  [ISIS_MAC_ALL_L2] = ISIS_ALL_L2_ISS,
  [ISIS_MAC_ALL] = ISIS_ALL_ISS,
};

void
isis_signal (isis_event_t event, uword data)
{
  vlib_main_t *vm = vlib_get_main ();

  vlib_process_signal_event (vm, isis_main.process_node_index, event, data);
}

void
isis_timer_start (u32 *handle, isis_timer_kind_t kind, u32 index, f64 interval)
{
  isis_main_t *im = &isis_main;
  vlib_main_t *vm = vlib_get_main ();
  u64 ticks = interval / ISIS_TIMER_TICK;

  ASSERT (index < (1 << ISIS_TIMER_INDEX_BITS));
  isis_timer_stop (handle);
  *handle = TW (tw_timer_start) (&im->timer_wheel, kind << ISIS_TIMER_INDEX_BITS | index, 0,
				 clib_max (ticks, 1));

  /* the process sleeps until the first timer which was running before, a
   * timer is also started outside of any process, e.g. by an interface
   * deleted at exit */
  if (vlib_in_process_context (vm) == 0 ||
      vlib_get_current_process_node_index (vm) != im->process_node_index)
    isis_signal (ISIS_EVENT_KICK, 0);
}

void
isis_timer_stop (u32 *handle)
{
  if (*handle != ~0 && *handle != ISIS_TIMER_EXPIRED)
    TW (tw_timer_stop) (&isis_main.timer_wheel, *handle);
  *handle = ~0;
}

/* where the object of a timer keeps its handle, 0 if the object is gone */
static u32 *
isis_timer_handle (u32 kind, u32 index)
{
  isis_main_t *im = &isis_main;

  if (kind < ISIS_IF_N_TIMERS)
    {
      if (pool_is_free_index (im->interfaces, index))
	return 0;
      return isis_if_get (index)->timers + kind;
    }

  switch (kind)
    {
    case ISIS_TIMER_ADJ_HOLD:
      if (pool_is_free_index (im->adjs, index))
	return 0;
      return &isis_adj_get (index)->hold_timer;

    case ISIS_TIMER_INSTANCE_LSP:
    case ISIS_TIMER_INSTANCE_LSP_L2:
      if (pool_is_free_index (im->instances, index))
	return 0;
      return isis_instance_get (index)->lsp_timer + kind - ISIS_TIMER_INSTANCE_LSP;

    case ISIS_TIMER_INSTANCE_SPF:
      if (pool_is_free_index (im->instances, index))
	return 0;
      return &isis_instance_get (index)->spf_timer;

    case ISIS_TIMER_INSTANCE_REDIST:
      if (pool_is_free_index (im->instances, index))
	return 0;
      return &isis_instance_get (index)->redist_timer;

    case ISIS_TIMER_AGER:
      return &im->ager_timer;

    default:
      ASSERT (0);
      return 0;
    }
}

/* the interval of the hellos, the DIS of a LAN sends them more often */
static f64
isis_if_hello_interval (isis_if_t *iif, u32 li)
{
  if (isis_if_is_lan (iif) && iif->is_dis[li])
    return clib_max ((f64) iif->hello_interval / ISIS_DIS_HELLO_DIVISOR, 1);
  return iif->hello_interval;
}

u16
isis_if_holding_time (isis_if_t *iif, u32 li)
{
  return clib_min (isis_if_hello_interval (iif, li) * iif->hello_multiplier, 65535);
}

static void
isis_timer_expired (u32 kind, u32 index)
{
  isis_if_t *iif;

  switch (kind)
    {
    case ISIS_TIMER_IF_HELLO:
    case ISIS_TIMER_IF_HELLO_L2:
      iif = isis_if_get (index);
      isis_iih_send (iif, kind - ISIS_TIMER_IF_HELLO);
      isis_timer_start (&iif->timers[kind], kind, index,
			isis_if_hello_interval (iif, kind - ISIS_TIMER_IF_HELLO));
      break;

    case ISIS_TIMER_IF_CSNP:
    case ISIS_TIMER_IF_CSNP_L2:
      iif = isis_if_get (index);
      isis_csnp_send (iif, kind - ISIS_TIMER_IF_CSNP);
      if (isis_if_is_lan (iif) && iif->is_dis[kind - ISIS_TIMER_IF_CSNP])
	isis_timer_start (&iif->timers[kind], kind, index, iif->csnp_interval);
      break;

    case ISIS_TIMER_IF_PSNP:
    case ISIS_TIMER_IF_PSNP_L2:
      isis_psnp_send (isis_if_get (index), kind - ISIS_TIMER_IF_PSNP);
      break;

    case ISIS_TIMER_IF_FLOOD:
      isis_if_flood (isis_if_get (index));
      break;

    case ISIS_TIMER_IF_RXMT:
      isis_if_rxmt (isis_if_get (index));
      break;

    case ISIS_TIMER_ADJ_HOLD:
      isis_adj_hold_expired (isis_adj_get (index));
      break;

    case ISIS_TIMER_INSTANCE_LSP:
    case ISIS_TIMER_INSTANCE_LSP_L2:
      isis_lsp_originate (index, kind - ISIS_TIMER_INSTANCE_LSP);
      break;

    case ISIS_TIMER_INSTANCE_SPF:
      isis_spf_run (index);
      break;

    case ISIS_TIMER_INSTANCE_REDIST:
      isis_redistribute_update (index);
      break;

    case ISIS_TIMER_AGER:
      isis_ager ();
      break;

    default:
      ASSERT (0);
    }
}

/* The timers of a batch are gone from the wheel before the first one runs,
 * and running one can stop, restart or free the object of another one. Their
 * handles are marked first, so that they are not stopped in the wheel, and a
 * timer only runs if its handle is still marked when its turn comes. */
static void
isis_timers_expired (u32 *expired)
{
  u32 *h, *p;

  vec_foreach (h, expired)
    {
      p = isis_timer_handle (*h >> ISIS_TIMER_INDEX_BITS, *h & pow2_mask (ISIS_TIMER_INDEX_BITS));
      if (p)
	*p = ISIS_TIMER_EXPIRED;
    }

  vec_foreach (h, expired)
    {
      u32 kind = *h >> ISIS_TIMER_INDEX_BITS, index = *h & pow2_mask (ISIS_TIMER_INDEX_BITS);

      p = isis_timer_handle (kind, index);
      if (p == 0 || *p != ISIS_TIMER_EXPIRED)
	continue;
      *p = ~0;
      isis_timer_expired (kind, index);
    }
}

static void
isis_rx_drain (void)
{
  isis_main_t *im = &isis_main;
  isis_rx_packet_t **queue = im->rx_queue;

  im->rx_queue = 0;

  vec_foreach_pointer (rp, queue)
    {
      isis_pdu_input (rp);
      clib_mem_free (rp);
    }

  vec_free (queue);
}

static uword
isis_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  isis_main_t *im = &isis_main;
  uword *event_data = 0, event_type;
  u32 *expired = 0;
  isis_if_t *iif;

  while (1)
    {
      /* 0 is a timer in the current slot, it expires with the next tick */
      u32 ticks = TW (tw_timer_first_expires_in_ticks) (&im->timer_wheel);

      vlib_process_wait_for_event_or_clock (vm, clib_max (ticks, 1) * ISIS_TIMER_TICK);
      event_type = vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      isis_rx_drain ();

      expired = TW (tw_timer_expire_timers_vec) (&im->timer_wheel, vlib_time_now (vm), expired);
      isis_timers_expired (expired);
      vec_reset_length (expired);

      /* interface changes are rechecked for all interfaces, they are rare */
      if (event_type == ISIS_EVENT_IF_CHANGE)
	pool_foreach (iif, im->interfaces)
	  isis_if_update (iif);
    }

  return 0;
}

VLIB_REGISTER_NODE (isis_process_node) = {
  .function = isis_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "isis-process",
};

int
isis_system_id_is_self (isis_instance_t *inst, u8 *system_id)
{
  return memcmp (inst->system_id, system_id, ISIS_SYSTEM_ID_LEN) == 0;
}

/* a level 1 adjacency needs an area in common, section 8.2.5.2 */
int
isis_areas_match (isis_instance_t *inst, isis_area_addr_t *areas)
{
  isis_area_addr_t *a, *b;

  vec_foreach (a, inst->areas)
    vec_foreach (b, areas)
      if (a->len == b->len && memcmp (a->addr, b->addr, a->len) == 0)
	return 1;

  return 0;
}

isis_instance_t *
isis_instance_get_by_table_id (u32 table_id)
{
  isis_main_t *im = &isis_main;
  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, table_id);

  if (fib_index == ~0 || fib_index >= vec_len (im->instance_by_fib_index) ||
      im->instance_by_fib_index[fib_index] == ~0)
    return 0;

  return isis_instance_get (im->instance_by_fib_index[fib_index]);
}

typedef int (*isis_osi_register_fn_t) (osi_protocol_t protocol, u32 node_index);

/* the PDUs come from osi-input, which gets the frames of the OSI network
 * layer SAP from llc-input, they go there only while IS-IS runs */
static clib_error_t *
isis_osi_register (int is_enable)
{
  vlib_main_t *vm = vlib_get_main ();
  isis_osi_register_fn_t fn;
  u32 node_index = isis_input_node.index;

  fn = vlib_get_plugin_symbol ("osi_plugin.so", "osi_register_input_protocol");
  if (fn == 0)
    return clib_error_return (0, "IS-IS needs the osi plugin");

  if (is_enable == 0)
    node_index = vlib_get_node_by_name (vm, (u8 *) "error-drop")->index;

  if (fn (OSI_PROTOCOL_isis, node_index))
    return clib_error_return (0, "the osi plugin does not take IS-IS PDUs");

  return 0;
}

static isis_instance_t *
isis_instance_create (u32 table_id, u8 *system_id, clib_error_t **err)
{
  isis_main_t *im = &isis_main;
  u32 fib_index4 = fib_table_find (FIB_PROTOCOL_IP4, table_id);
  u32 fib_index6 = fib_table_find (FIB_PROTOCOL_IP6, table_id);
  isis_instance_t *inst;

  if (fib_index4 == ~0 || fib_index6 == ~0)
    {
      *err = clib_error_return (0, "vrf %u does not exist", table_id);
      return 0;
    }

  if (pool_elts (im->instances) == 0)
    {
      *err = isis_osi_register (1);
      if (*err)
	return 0;
    }

  pool_get_zero (im->instances, inst);
  inst->table_id = table_id;
  inst->fib_index[FIB_PROTOCOL_IP4] = fib_index4;
  inst->fib_index[FIB_PROTOCOL_IP6] = fib_index6;
  clib_memcpy (inst->system_id, system_id, ISIS_SYSTEM_ID_LEN);
  inst->levels = ISIS_LEVEL_1_2;
  inst->lsp_lifetime = ISIS_MAX_AGE;
  inst->lsp_refresh = ISIS_DEFAULT_LSP_REFRESH;
  inst->lsp_mtu = ISIS_DEFAULT_LSP_MTU;
  inst->spf_timer = ~0;
  inst->redist_timer = ~0;
  foreach_isis_level (li)
  {
    inst->lsp_timer[li] = ~0;
    /* the first LSPs go out at once */
    inst->lsp_gen_time[li] = -ISIS_LSP_GEN_INTERVAL;
  }
  mhash_init (&inst->route_by_prefix, sizeof (uword), sizeof (isis_prefix_t));

  for (fib_protocol_t fp = FIB_PROTOCOL_IP4; fp <= FIB_PROTOCOL_IP6; fp++)
    fib_table_lock (inst->fib_index[fp], fp, im->fib_source);
  vec_validate_init_empty (im->instance_by_fib_index, fib_index4, ~0);
  im->instance_by_fib_index[fib_index4] = inst - im->instances;

  log_notice ("instance vrf %u system-id %U created", table_id, format_isis_system_id, system_id);
  return inst;
}

clib_error_t *
isis_net_add_del (u32 table_id, u8 *net, int is_add)
{
  isis_instance_t *inst = isis_instance_get_by_table_id (table_id);
  u32 area_len = vec_len (net) - ISIS_SYSTEM_ID_LEN - 1;
  u8 *system_id = net + area_len;
  /* coverity[overflow_assign] - the callers pass a valid NET */
  isis_area_addr_t area = { .len = area_len }, *a;
  clib_error_t *err = 0;

  ASSERT (area_len >= 1 && area_len <= ISIS_AREA_ADDR_MAX_LEN);
  clib_memcpy (area.addr, net, area_len);

  if (inst && isis_system_id_is_self (inst, system_id) == 0)
    return clib_error_return (0, "the system id of vrf %u is %U", table_id, format_isis_system_id,
			      inst->system_id);

  if (inst)
    vec_foreach (a, inst->areas)
      if (a->len == area.len && memcmp (a->addr, area.addr, area.len) == 0)
	break;

  if (is_add == 0)
    {
      if (inst == 0 || a == vec_end (inst->areas))
	return clib_error_return (0, "vrf %u has no area %U", table_id, format_isis_area_addr,
				  &area);
      if (vec_len (inst->areas) == 1)
	return clib_error_return (0, "the last area goes with 'delete isis'");

      vec_del1 (inst->areas, a - inst->areas);
    }
  else
    {
      if (inst && a != vec_end (inst->areas))
	return 0;
      if (inst && vec_len (inst->areas) == ISIS_MAX_AREA_ADDRS)
	return clib_error_return (0, "a router has up to %u areas", ISIS_MAX_AREA_ADDRS);

      if (inst == 0)
	{
	  inst = isis_instance_create (table_id, system_id, &err);
	  if (inst == 0)
	    return err;
	}
      vec_add1 (inst->areas, area);
    }

  /* the areas are in the hellos and the LSPs, level 1 adjacencies form on
   * the next hellos */
  foreach_isis_level (li) isis_lsp_schedule (inst, li);
  return 0;
}

static void
isis_circuit_id_alloc (isis_if_t *iif)
{
  isis_instance_t *inst = isis_if_instance (iif);
  u32 id = 1;

  while (clib_bitmap_get (inst->circuit_ids, id))
    id++;

  /* more than 255 LANs share the last id */
  id = clib_min (id, 255);
  inst->circuit_ids = clib_bitmap_set (inst->circuit_ids, id, 1);
  iif->circuit_id = id;
}

static void
isis_if_macs_join (isis_if_t *iif, int is_join)
{
  isis_main_t *im = &isis_main;
  vnet_main_t *vnm = vnet_get_main ();
  u32 hw_if_index = vnet_get_sup_hw_interface (vnm, iif->sw_if_index)->hw_if_index;

  for (int m = 0; m < ISIS_N_MACS; m++)
    {
      vec_validate (im->n_mac_users[m], hw_if_index);
      if (is_join == 0)
	im->n_mac_users[m][hw_if_index]--;

      /* the first and the last user change the filter of the interface */
      if (im->n_mac_users[m][hw_if_index] == 0)
	{
	  clib_error_t *err =
	    vnet_hw_interface_add_del_mac_address (vnm, hw_if_index, isis_macs[m], is_join);
	  if (err)
	    clib_error_free (err);
	}

      if (is_join)
	im->n_mac_users[m][hw_if_index]++;
    }
}

/* the networks and addresses of the interface, returns 1 if they changed */
static int
isis_if_addrs_refresh (isis_if_t *iif)
{
  ip_lookup_main_t *lm4 = &ip4_main.lookup_main, *lm6 = &ip6_main.lookup_main;
  const ip6_address_t *ll = ip6_get_link_local_address (iif->sw_if_index);
  isis_prefix_t *prefixes = 0;
  ip4_address_t *ip4_addrs = 0;
  ip6_address_t *ip6_addrs = 0;
  ip_interface_address_t *ia;
  int changed;

  foreach_ip_interface_address (lm4, ia, iif->sw_if_index, 1, ({
				  ip4_address_t *a = ip_interface_address_get_address (lm4, ia);
				  isis_prefix_t p = {
				    .addr.ip4 = *a,
				    .plen = ia->address_length,
				  };

				  ip4_address_normalize (&p.addr.ip4, p.plen);
				  vec_add1 (prefixes, p);
				  vec_add1 (ip4_addrs, *a);
				}));

  foreach_ip_interface_address (lm6, ia, iif->sw_if_index, 1, ({
				  ip6_address_t *a = ip_interface_address_get_address (lm6, ia);
				  isis_prefix_t p = {
				    .addr.ip6 = *a,
				    .plen = ia->address_length,
				    .is_ip6 = 1,
				  };

				  if (ip6_address_is_link_local_unicast (a))
				    continue;
				  ip6_address_normalize (&p.addr.ip6, p.plen);
				  vec_add1 (prefixes, p);
				  vec_add1 (ip6_addrs, *a);
				}));

  changed = vec_len (prefixes) != vec_len (iif->prefixes) ||
	    memcmp (prefixes, iif->prefixes, vec_bytes (prefixes)) ||
	    vec_len (ip4_addrs) != vec_len (iif->ip4_addrs) ||
	    memcmp (ip4_addrs, iif->ip4_addrs, vec_bytes (ip4_addrs)) ||
	    vec_len (ip6_addrs) != vec_len (iif->ip6_addrs) ||
	    memcmp (ip6_addrs, iif->ip6_addrs, vec_bytes (ip6_addrs)) ||
	    iif->has_ip6_ll != (ll != 0) || (ll && ip6_address_is_equal (ll, &iif->ip6_ll) == 0);

  vec_free (iif->prefixes);
  vec_free (iif->ip4_addrs);
  vec_free (iif->ip6_addrs);
  iif->prefixes = prefixes;
  iif->ip4_addrs = ip4_addrs;
  iif->ip6_addrs = ip6_addrs;
  iif->has_ip6_ll = ll != 0;
  if (ll)
    iif->ip6_ll = *ll;
  return changed;
}

void
isis_if_addrs_check (isis_if_t *iif)
{
  if (isis_if_addrs_refresh (iif) && iif->up)
    foreach_isis_level (li) isis_lsp_schedule (isis_if_instance (iif), li);
}

static void
isis_if_down (isis_if_t *iif)
{
  isis_instance_t *inst = isis_if_instance (iif);

  iif->up = 0;
  isis_if_adjs_delete (iif);

  for (int i = 0; i < ISIS_IF_N_TIMERS; i++)
    isis_timer_stop (&iif->timers[i]);

  foreach_isis_level (li)
  {
    iif->is_dis[li] = 0;
    clib_memset (iif->lan_id[li], 0, ISIS_NODE_ID_LEN);
    vec_free (iif->requests[li]);
    isis_lsp_schedule (inst, li);
  }

  isis_if_lsp_flags_clear (iif);
  if (iif->passive == 0)
    isis_if_macs_join (iif, 0);
  isis_spf_schedule (inst);
  log_info ("%U: down", format_vnet_sw_if_index_name, vnet_get_main (), iif->sw_if_index);
}

static void
isis_if_up (isis_if_t *iif)
{
  vnet_main_t *vnm = vnet_get_main ();
  isis_instance_t *inst = isis_if_instance (iif);
  u32 index = isis_if_index (iif);

  iif->up = 1;
  iif->mtu = vnet_sw_interface_get_mtu (vnm, iif->sw_if_index, VNET_MTU_L3) - ISIS_LLC_LEN;

  if (iif->passive == 0)
    {
      ethernet_interface_t *ei = ethernet_get_interface (
	&ethernet_main, vnet_get_sup_hw_interface (vnm, iif->sw_if_index)->hw_if_index);

      /* coverity[dereference] - only ethernet interfaces can be non-passive */
      clib_memcpy (iif->mac, ei->address.mac.bytes, sizeof (iif->mac));
      isis_if_macs_join (iif, 1);

      /* the first hellos go out soon, a LAN sends one per level */
      if (isis_if_is_lan (iif))
	{
	  foreach_isis_level (li) if (isis_if_levels (iif) & (1 << li))
	    isis_timer_start (&iif->timers[ISIS_TIMER_IF_HELLO + li], ISIS_TIMER_IF_HELLO + li,
			      index, ISIS_TIMER_TICK);
	}
      else
	isis_timer_start (&iif->timers[ISIS_TIMER_IF_HELLO], ISIS_TIMER_IF_HELLO, index,
			  ISIS_TIMER_TICK);
    }

  foreach_isis_level (li) isis_lsp_schedule (inst, li);
  log_info ("%U: up", format_vnet_sw_if_index_name, vnm, iif->sw_if_index);
}

/* the interface goes up or down with its state, its VRF, and the
 * networks it has */
void
isis_if_update (isis_if_t *iif)
{
  vnet_main_t *vnm = vnet_get_main ();
  isis_instance_t *inst = isis_if_instance (iif);
  int up, changed;

  up = vnet_sw_interface_is_up (vnm, iif->sw_if_index) &&
       fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, iif->sw_if_index) ==
	 inst->fib_index[FIB_PROTOCOL_IP4];

  changed = isis_if_addrs_refresh (iif);

  if (up && iif->up == 0)
    isis_if_up (iif);
  else if (up == 0 && iif->up)
    isis_if_down (iif);
  else if (changed && iif->up)
    foreach_isis_level (li) isis_lsp_schedule (inst, li);
}

static void
isis_if_free (isis_if_t *iif)
{
  isis_main_t *im = &isis_main;
  isis_instance_t *inst = isis_if_instance (iif);
  u32 index = isis_if_index (iif);

  if (iif->up)
    isis_if_down (iif);

  for (int i = 0; i < ISIS_IF_N_TIMERS; i++)
    isis_timer_stop (&iif->timers[i]);

  if (iif->circuit_id)
    inst->circuit_ids = clib_bitmap_set (inst->circuit_ids, iif->circuit_id, 0);
  vec_del1 (inst->if_indices, vec_search (inst->if_indices, index));
  im->if_by_sw_if_index[iif->sw_if_index] = ~0;
  vec_free (iif->adj_indices);
  vec_free (iif->prefixes);
  vec_free (iif->ip4_addrs);
  vec_free (iif->ip6_addrs);
  foreach_isis_level (li) vec_free (iif->requests[li]);
  isis_auth_free (&iif->auth);
  pool_put (im->interfaces, iif);

  foreach_isis_level (li) isis_lsp_schedule (inst, li);
}

clib_error_t *
isis_if_enable (u32 sw_if_index, isis_if_config_t *cfg)
{
  isis_main_t *im = &isis_main;
  vnet_main_t *vnm = vnet_get_main ();
  u32 fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw_if_index);
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, sw_if_index);
  isis_instance_t *inst;
  isis_auth_t auth = {};
  isis_if_t *iif;
  u8 *rewrite;

  if (fib_index >= vec_len (im->instance_by_fib_index) ||
      im->instance_by_fib_index[fib_index] == ~0)
    return clib_error_return (0, "isis is not enabled in the vrf of the interface, "
				 "set the net first");

  /* the PDUs go in 802.3 frames, an interface which does not send them can
   * only be passive */
  if (cfg->passive == 0)
    {
      if (ethernet_get_interface (&ethernet_main, hw->hw_if_index) == 0)
	return clib_error_return (0, "isis runs on ethernet interfaces, others can be passive");

      rewrite = ethernet_build_rewrite (vnm, sw_if_index, VNET_LINK_ARP, 0);
      if (rewrite == 0)
	return clib_error_return (0, "the encapsulation of the interface is not supported");
      vec_free (rewrite);
    }

  inst = isis_instance_get (im->instance_by_fib_index[fib_index]);
  iif = isis_if_get_by_sw_if_index (sw_if_index);

  /* a different network type or instance is a new interface */
  if (iif &&
      ((cfg->type_set && iif->type != cfg->type) || iif->instance_index != inst - im->instances))
    {
      /* the authentication stays */
      auth = iif->auth;
      iif->auth = (isis_auth_t) {};
      isis_if_free (iif);
      iif = 0;
    }

  if (iif == 0)
    {
      pool_get_zero (im->interfaces, iif);
      iif->instance_index = inst - im->instances;
      iif->sw_if_index = sw_if_index;
      iif->auth = auth;
      for (int i = 0; i < ISIS_IF_N_TIMERS; i++)
	iif->timers[i] = ~0;

      if (cfg->type_set)
	iif->type = cfg->type;
      else if (vnet_sw_interface_is_p2p (vnm, sw_if_index))
	iif->type = ISIS_IF_TYPE_P2P;
      else
	iif->type = ISIS_IF_TYPE_BROADCAST;

      if (isis_if_is_lan (iif))
	isis_circuit_id_alloc (iif);
      else
	iif->circuit_id = 1;

      vec_add1 (inst->if_indices, isis_if_index (iif));
      vec_validate_init_empty (im->if_by_sw_if_index, sw_if_index, ~0);
      im->if_by_sw_if_index[sw_if_index] = isis_if_index (iif);
    }
  else if (iif->up &&
	   (iif->levels != cfg->levels || iif->passive != cfg->passive ||
	    iif->hello_interval != cfg->hello_interval ||
	    iif->hello_multiplier != cfg->hello_multiplier || iif->priority != cfg->priority))
    {
      /* the adjacencies start again with the new parameters */
      isis_if_down (iif);
    }

  iif->levels = cfg->levels;
  iif->passive = cfg->passive;
  iif->metric = cfg->metric;
  iif->priority = cfg->priority;
  iif->hello_interval = cfg->hello_interval;
  iif->hello_multiplier = cfg->hello_multiplier;
  iif->csnp_interval = cfg->csnp_interval;
  iif->psnp_interval = cfg->psnp_interval;
  iif->rxmt_interval = cfg->rxmt_interval;

  isis_if_update (iif);

  /* the metric is in the LSPs */
  foreach_isis_level (li) isis_lsp_schedule (inst, li);
  return 0;
}

clib_error_t *
isis_if_disable (u32 sw_if_index)
{
  isis_if_t *iif = isis_if_get_by_sw_if_index (sw_if_index);

  if (iif == 0)
    return clib_error_return (0, "isis is not enabled on the interface");

  isis_if_free (iif);
  return 0;
}

clib_error_t *
isis_instance_del (u32 table_id)
{
  isis_main_t *im = &isis_main;
  isis_instance_t *inst = isis_instance_get_by_table_id (table_id);

  if (inst == 0)
    return clib_error_return (0, "isis is not enabled in vrf %u", table_id);

  /* the own LSPs are purged, so that the neighbors forget them at once */
  foreach_isis_level (li)
  {
    u32 *lsp_indices = vec_dup (inst->lsp_indices[li]);

    for (u32 i = 0; i < vec_len (lsp_indices); i++)
      {
	isis_lsp_t *lsp = isis_lsp_get (lsp_indices[i]);

	if (lsp->is_self && lsp->expired == 0)
	  isis_lsp_purge (lsp);
      }
    vec_free (lsp_indices);
  }

  for (u32 i = 0; i < vec_len (inst->if_indices); i++)
    {
      isis_if_t *iif = isis_if_get (inst->if_indices[i]);

      if (isis_if_is_active (iif))
	isis_if_flood (iif);
    }

  while (vec_len (inst->if_indices))
    isis_if_free (isis_if_get (inst->if_indices[0]));

  foreach_isis_level (li)
  {
    isis_timer_stop (&inst->lsp_timer[li]);
    while (vec_len (inst->lsp_indices[li]))
      isis_lsp_delete (isis_lsp_get (vec_elt (inst->lsp_indices[li], 0)));
    vec_free (inst->lsp_indices[li]);
    isis_auth_free (&inst->auth[li]);
  }

  isis_timer_stop (&inst->redist_timer);
  isis_spf_instance_delete (inst);
  im->instance_by_fib_index[inst->fib_index[FIB_PROTOCOL_IP4]] = ~0;
  for (fib_protocol_t fp = FIB_PROTOCOL_IP4; fp <= FIB_PROTOCOL_IP6; fp++)
    fib_table_unlock (inst->fib_index[fp], fp, im->fib_source);
  vec_free (inst->areas);
  vec_free (inst->hostname);
  vec_free (inst->if_indices);
  vec_free (inst->redistributed);
  vec_free (inst->l1_leaks);
  clib_bitmap_free (inst->circuit_ids);
  mhash_free (&inst->route_by_prefix);
  pool_put (im->instances, inst);

  if (pool_elts (im->instances) == 0)
    {
      clib_error_t *err = isis_osi_register (0);
      if (err)
	clib_error_free (err);
    }

  log_notice ("instance vrf %u deleted", table_id);
  return 0;
}

void
isis_instance_config_get (isis_instance_t *inst, isis_instance_config_t *cfg)
{
  *cfg = (isis_instance_config_t) {
    .levels = inst->levels,
    .hostname = inst->hostname,
    .overload = inst->overload,
    .multi_topology = inst->multi_topology,
    .lsp_lifetime = inst->lsp_lifetime,
    .lsp_refresh = inst->lsp_refresh,
    .lsp_mtu = inst->lsp_mtu,
  };
}

/* the levels of the router or the topologies changed, the adjacencies
 * start again and the LSPs of a level which no longer runs go */
static void
isis_instance_restart (isis_instance_t *inst, u8 old_levels)
{
  for (u32 i = 0; i < vec_len (inst->if_indices); i++)
    {
      isis_if_t *iif = isis_if_get (inst->if_indices[i]);

      if (iif->up)
	isis_if_down (iif);
      isis_if_update (iif);
    }

  foreach_isis_level (li) if ((old_levels & ~inst->levels) & (1 << li)) while (vec_len (
    inst->lsp_indices[li])) isis_lsp_delete (isis_lsp_get (vec_elt (inst->lsp_indices[li], 0)));
}

clib_error_t *
isis_instance_config_set (u32 table_id, isis_instance_config_t *cfg)
{
  isis_instance_t *inst = isis_instance_get_by_table_id (table_id);
  u8 old_levels, old_mt;

  if (inst == 0)
    return clib_error_return (0, "isis is not enabled in vrf %u", table_id);

  if (cfg->lsp_refresh >= cfg->lsp_lifetime)
    return clib_error_return (0, "lsp-refresh-interval has to be shorter than lsp-lifetime");

  if (vec_len (cfg->hostname) > ISIS_TLV_MAX_LEN)
    return clib_error_return (0, "the hostname has up to %u characters", ISIS_TLV_MAX_LEN);

  old_levels = inst->levels;
  old_mt = inst->multi_topology;

  if (cfg->hostname != inst->hostname)
    {
      vec_free (inst->hostname);
      inst->hostname = vec_dup (cfg->hostname);
    }

  inst->levels = cfg->levels;
  inst->overload = cfg->overload;
  inst->multi_topology = cfg->multi_topology;
  inst->lsp_lifetime = cfg->lsp_lifetime;
  inst->lsp_refresh = cfg->lsp_refresh;
  inst->lsp_mtu = cfg->lsp_mtu;

  if (old_levels != inst->levels || old_mt != inst->multi_topology)
    isis_instance_restart (inst, old_levels);

  foreach_isis_level (li) isis_lsp_schedule (inst, li);
  isis_spf_schedule (inst);
  return 0;
}

static clib_error_t *
isis_sw_interface_admin_up_down (vnet_main_t *vnm, u32 sw_if_index, u32 flags)
{
  if (isis_if_get_by_sw_if_index (sw_if_index))
    isis_signal (ISIS_EVENT_IF_CHANGE, sw_if_index);
  return 0;
}

VNET_SW_INTERFACE_ADMIN_UP_DOWN_FUNCTION (isis_sw_interface_admin_up_down);

static clib_error_t *
isis_hw_interface_link_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  if (pool_elts (isis_main.interfaces))
    isis_signal (ISIS_EVENT_IF_CHANGE, ~0);
  return 0;
}

VNET_HW_INTERFACE_LINK_UP_DOWN_FUNCTION (isis_hw_interface_link_up_down);

static clib_error_t *
isis_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  isis_if_t *iif = isis_if_get_by_sw_if_index (sw_if_index);

  if (is_add == 0 && iif)
    isis_if_free (iif);

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (isis_sw_interface_add_del);

static void
isis_ip4_add_del_interface_address (ip4_main_t *im, uword opaque, u32 sw_if_index,
				    ip4_address_t *address, u32 address_length,
				    u32 if_address_index, u32 is_del)
{
  if (isis_if_get_by_sw_if_index (sw_if_index))
    isis_signal (ISIS_EVENT_IF_CHANGE, sw_if_index);
}

static void
isis_ip6_add_del_interface_address (ip6_main_t *im, uword opaque, u32 sw_if_index,
				    ip6_address_t *address, u32 address_length,
				    u32 if_address_index, u32 is_del)
{
  if (isis_if_get_by_sw_if_index (sw_if_index))
    isis_signal (ISIS_EVENT_IF_CHANGE, sw_if_index);
}

static void
isis_ip4_table_bind (ip4_main_t *im, uword opaque, u32 sw_if_index, u32 new_fib_index,
		     u32 old_fib_index)
{
  if (isis_if_get_by_sw_if_index (sw_if_index))
    isis_signal (ISIS_EVENT_IF_CHANGE, sw_if_index);
}

static clib_error_t *
isis_init (vlib_main_t *vm)
{
  isis_main_t *im = &isis_main;
  ip4_add_del_interface_address_callback_t cba4 = {
    .function = isis_ip4_add_del_interface_address,
  };
  ip6_add_del_interface_address_callback_t cba6 = {
    .function = isis_ip6_add_del_interface_address,
  };
  ip4_table_bind_callback_t cbt = {
    .function = isis_ip4_table_bind,
  };

  im->fib_source = fib_source_allocate ("isis", ISIS_FIB_SOURCE_PRIORITY, FIB_SOURCE_BH_API);
  im->process_node_index = isis_process_node.index;
  im->ager_timer = ~0;
  mhash_init (&im->lsp_by_key, sizeof (uword), sizeof (isis_lsp_key_t));
  im->handoff_queue_index = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t) {
    .node_index = isis_input_node.index,
  });
  TW (tw_timer_wheel_init) (&im->timer_wheel, 0, ISIS_TIMER_TICK, ~0);
  vec_add1 (ip4_main.add_del_interface_address_callbacks, cba4);
  vec_add1 (ip6_main.add_del_interface_address_callbacks, cba6);
  vec_add1 (ip4_main.table_bind_callbacks, cbt);

  return 0;
}

VLIB_INIT_FUNCTION (isis_init) = {
  .runs_after = VLIB_INITS ("ip4_lookup_init", "ip6_lookup_init"),
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Intermediate System to Intermediate System (IS-IS)",
};
