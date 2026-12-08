/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/fib/fib_table.h>
#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "config",
};

ospf_main_t ospf_main;

void
ospf_signal (ospf_event_t event, uword data)
{
  vlib_main_t *vm = vlib_get_main ();
  ospf_main_t *om = &ospf_main;

  vlib_process_signal_event (vm, om->process_node_index, event, data);
}

void
ospf_timer_start (u32 *handle, ospf_timer_kind_t kind, u32 index, f64 interval)
{
  ospf_main_t *om = &ospf_main;
  vlib_main_t *vm = vlib_get_main ();
  u64 ticks = interval / OSPF_TIMER_TICK;

  ASSERT (index < (1 << OSPF_TIMER_INDEX_BITS));
  ospf_timer_stop (handle);
  *handle = TW (tw_timer_start) (&om->timer_wheel, kind << OSPF_TIMER_INDEX_BITS | index, 0,
				 clib_max (ticks, 1));

  /* the process sleeps until the first timer which was running before, a
   * timer is also started outside of any process, e.g. by an interface
   * deleted at exit */
  if (vlib_in_process_context (vm) == 0 ||
      vlib_get_current_process_node_index (vm) != om->process_node_index)
    ospf_signal (OSPF_EVENT_KICK, 0);
}

void
ospf_timer_stop (u32 *handle)
{
  if (*handle != ~0 && *handle != OSPF_TIMER_EXPIRED)
    TW (tw_timer_stop) (&ospf_main.timer_wheel, *handle);
  *handle = ~0;
}

/* where the object of a timer keeps its handle, 0 if the object is gone */
static u32 *
ospf_timer_handle (u32 kind, u32 index)
{
  ospf_main_t *om = &ospf_main;
  static const u8 if_timer[] = {
    [OSPF_TIMER_IF_HELLO] = OSPF_IF_TIMER_HELLO,
    [OSPF_TIMER_IF_WAIT] = OSPF_IF_TIMER_WAIT,
    [OSPF_TIMER_IF_ACK] = OSPF_IF_TIMER_ACK,
    [OSPF_TIMER_IF_NETWORK_LSA] = OSPF_IF_TIMER_NETWORK_LSA,
  };

  switch (kind)
    {
    case OSPF_TIMER_IF_HELLO:
    case OSPF_TIMER_IF_WAIT:
    case OSPF_TIMER_IF_ACK:
    case OSPF_TIMER_IF_NETWORK_LSA:
      if (pool_is_free_index (om->interfaces, index))
	return 0;
      return ospf_if_get (index)->timers + if_timer[kind];

    case OSPF_TIMER_NBR_INACTIVITY:
    case OSPF_TIMER_NBR_RXMT:
    case OSPF_TIMER_NBR_GRACE:
      if (pool_is_free_index (om->neighbors, index))
	return 0;
      if (kind == OSPF_TIMER_NBR_INACTIVITY)
	return ospf_nbr_get (index)->timers + OSPF_NBR_TIMER_INACTIVITY;
      if (kind == OSPF_TIMER_NBR_GRACE)
	return ospf_nbr_get (index)->timers + OSPF_NBR_TIMER_GRACE;
      return ospf_nbr_get (index)->timers + OSPF_NBR_TIMER_RXMT;

    case OSPF_TIMER_AREA_ROUTER_LSA:
      if (pool_is_free_index (om->areas, index))
	return 0;
      return &ospf_area_get (index)->router_lsa_timer;

    case OSPF_TIMER_AGER:
      return &om->ager_timer;

    case OSPF_TIMER_INSTANCE_SPF:
      if (pool_is_free_index (om->instances, index))
	return 0;
      return &ospf_instance_get (index)->spf_timer;

    case OSPF_TIMER_INSTANCE_EXTERNAL:
      if (pool_is_free_index (om->instances, index))
	return 0;
      return &ospf_instance_get (index)->external_timer;

    default:
      ASSERT (0);
      return 0;
    }
}

static void
ospf_timer_expired (u32 kind, u32 index)
{
  ospf_if_t *oif;

  switch (kind)
    {
    case OSPF_TIMER_IF_HELLO:
      oif = ospf_if_get (index);
      ospf_hello_send (oif);
      ospf_timer_start (&oif->timers[OSPF_IF_TIMER_HELLO], OSPF_TIMER_IF_HELLO, index,
			oif->hello_interval);
      break;

    case OSPF_TIMER_IF_WAIT:
      ospf_ism_event (ospf_if_get (index), OSPF_ISM_EV_WAIT_TIMER);
      break;

    case OSPF_TIMER_IF_ACK:
      ospf_delayed_ack_send (ospf_if_get (index));
      break;

    case OSPF_TIMER_IF_NETWORK_LSA:
      ospf_network_lsa_originate (ospf_if_get (index));
      break;

    case OSPF_TIMER_NBR_INACTIVITY:
      ospf_nsm_event (ospf_nbr_get (index), OSPF_NSM_EV_INACTIVITY_TIMER);
      break;

    case OSPF_TIMER_NBR_RXMT:
      ospf_nbr_rxmt_timer (ospf_nbr_get (index));
      break;

    case OSPF_TIMER_NBR_GRACE:
      ospf_gr_helper_exit (ospf_nbr_get (index), "the grace period ended");
      break;

    case OSPF_TIMER_AREA_ROUTER_LSA:
      ospf_router_lsa_originate (ospf_area_get (index));
      break;

    case OSPF_TIMER_AGER:
      ospf_ager ();
      break;

    case OSPF_TIMER_INSTANCE_SPF:
      ospf_spf_run (index);
      break;

    case OSPF_TIMER_INSTANCE_EXTERNAL:
      ospf_external_update (index);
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
ospf_timers_expired (u32 *expired)
{
  u32 *h, *p;

  vec_foreach (h, expired)
    {
      p = ospf_timer_handle (*h >> OSPF_TIMER_INDEX_BITS, *h & pow2_mask (OSPF_TIMER_INDEX_BITS));
      if (p)
	*p = OSPF_TIMER_EXPIRED;
    }

  vec_foreach (h, expired)
    {
      u32 kind = *h >> OSPF_TIMER_INDEX_BITS, index = *h & pow2_mask (OSPF_TIMER_INDEX_BITS);

      p = ospf_timer_handle (kind, index);
      if (p == 0 || *p != OSPF_TIMER_EXPIRED)
	continue;
      *p = ~0;
      ospf_timer_expired (kind, index);
    }
}

static void
ospf_rx_drain (void)
{
  ospf_main_t *om = &ospf_main;
  ospf_rx_packet_t **queue = om->rx_queue;

  om->rx_queue = 0;

  vec_foreach_pointer (rp, queue)
    {
      ospf_packet_input (rp);
      clib_mem_free (rp);
    }

  vec_free (queue);
}

static uword
ospf_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  ospf_main_t *om = &ospf_main;
  uword *event_data = 0, event_type;
  u32 *expired = 0;
  ospf_if_t *oif;

  while (1)
    {
      /* 0 is a timer in the current slot, it expires with the next tick */
      u32 ticks = TW (tw_timer_first_expires_in_ticks) (&om->timer_wheel);

      vlib_process_wait_for_event_or_clock (vm, clib_max (ticks, 1) * OSPF_TIMER_TICK);
      event_type = vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      ospf_rx_drain ();

      expired = TW (tw_timer_expire_timers_vec) (&om->timer_wheel, vlib_time_now (vm), expired);
      ospf_timers_expired (expired);
      vec_reset_length (expired);

      /* interface changes are rechecked for all interfaces, they are rare */
      if (event_type == OSPF_EVENT_IF_CHANGE)
	pool_foreach (oif, om->interfaces)
	  ospf_if_update (oif);
    }

  return 0;
}

VLIB_REGISTER_NODE (ospf_process_node) = {
  .function = ospf_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "ospf-process",
};

ospf_instance_t *
ospf_instance_get_by_table_id (u32 table_id)
{
  ospf_main_t *om = &ospf_main;
  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, table_id);
  if (fib_index == ~0 || fib_index >= vec_len (om->instance_by_fib_index) ||
      om->instance_by_fib_index[fib_index] == ~0)
    return 0;

  return ospf_instance_get (om->instance_by_fib_index[fib_index]);
}

clib_error_t *
ospf_instance_add (u32 table_id, ip4_address_t router_id)
{
  ospf_main_t *om = &ospf_main;
  ospf_instance_t *inst;
  ospf_lsa_t *lsa;
  ospf_if_t *oif;
  u32 fib_index;

  if (router_id.as_u32 == 0)
    return clib_error_return (0, "router-id 0.0.0.0 is not valid");

  inst = ospf_instance_get_by_table_id (table_id);
  if (inst)
    {
      if (inst->router_id.as_u32 == router_id.as_u32)
	return 0;

      /* our LSAs go away, neighbors know us by the router id, start again
       * with the new one */
      pool_foreach (lsa, om->lsas)
	if (lsa->instance_index == inst - om->instances && lsa->is_self &&
	    ospf_lsa_is_maxage (lsa) == 0)
	  ospf_lsa_flush (lsa);

      inst->router_id = router_id;

      pool_foreach (oif, om->interfaces)
	if (oif->instance_index == inst - om->instances && oif->state != OSPF_ISM_DOWN)
	  {
	    ospf_ism_event (oif, OSPF_ISM_EV_INTERFACE_DOWN);
	    ospf_if_update (oif);
	  }

      return 0;
    }

  fib_index = fib_table_find (FIB_PROTOCOL_IP4, table_id);
  if (fib_index == ~0)
    return clib_error_return (0, "vrf %u does not exist", table_id);

  if (pool_elts (om->instances) == 0)
    ip4_register_protocol (IP_PROTOCOL_OSPF, ospf4_input_node.index);

  pool_get_zero (om->instances, inst);
  inst->table_id = table_id;
  inst->fib_index = fib_index;
  inst->router_id = router_id;
  inst->spf_timer = ~0;
  inst->external_timer = ~0;
  fib_table_lock (fib_index, FIB_PROTOCOL_IP4, om->fib_source);
  vec_validate_init_empty (om->instance_by_fib_index, fib_index, ~0);
  om->instance_by_fib_index[fib_index] = inst - om->instances;

  log_notice ("instance vrf %u router-id %U created", table_id, format_ip4_address, &router_id);
  return 0;
}

ospf_area_t *
ospf_area_find (ospf_instance_t *inst, u32 area_id)
{
  u32 *ai;

  vec_foreach (ai, inst->area_indices)
    if (ospf_area_get (*ai)->area_id == area_id)
      return ospf_area_get (*ai);

  return 0;
}

static ospf_area_t *
ospf_area_find_or_create (ospf_instance_t *inst, u32 area_id)
{
  ospf_main_t *om = &ospf_main;
  ospf_area_t *area = ospf_area_find (inst, area_id);
  if (area)
    return area;

  pool_get_zero (om->areas, area);
  area->area_id = area_id;
  /* the first router-LSA goes out at once */
  area->router_lsa_time = -OSPF_MIN_LS_INTERVAL;
  area->router_lsa_timer = ~0;
  area->default_cost = OSPF_DEFAULT_STUB_COST;
  area->instance_index = inst - om->instances;
  vec_add1 (inst->area_indices, area - om->areas);
  return area;
}

static void
ospf_area_delete_if_unused (ospf_area_t *area)
{
  ospf_main_t *om = &ospf_main;
  ospf_instance_t *inst = ospf_instance_get (area->instance_index);
  u32 index = area - om->areas;

  /* a configured area stays without interfaces */
  if (vec_len (area->if_indices) || area->stub || area->nssa || vec_len (area->ranges))
    return;

  ospf_timer_stop (&area->router_lsa_timer);
  while (vec_len (area->lsa_indices))
    ospf_lsa_delete (ospf_lsa_get (vec_elt (area->lsa_indices, 0)));
  vec_free (area->lsa_indices);
  vec_del1 (inst->area_indices, vec_search (inst->area_indices, index));
  vec_free (area->if_indices);
  vec_free (area->ranges);
  pool_put (om->areas, area);
}

static void
ospf_if_free (ospf_if_t *oif)
{
  ospf_main_t *om = &ospf_main;
  ospf_area_t *area = ospf_if_area (oif);
  u32 index = ospf_if_index (oif);

  if (oif->state != OSPF_ISM_DOWN)
    ospf_ism_event (oif, OSPF_ISM_EV_INTERFACE_DOWN);

  for (int i = 0; i < OSPF_IF_N_TIMERS; i++)
    ospf_timer_stop (&oif->timers[i]);

  vec_del1 (area->if_indices, vec_search (area->if_indices, index));
  if (oif->type != OSPF_IF_TYPE_VIRTUAL)
    om->if_by_sw_if_index[oif->sw_if_index] = ~0;
  vec_free (oif->nbr_indices);
  vec_free (oif->delayed_acks);
  vec_free (oif->vlink_nexthops);
  vec_free (oif->lsa_indices);
  ospf_auth_free (&oif->auth);
  pool_put (om->interfaces, oif);
  ospf_area_delete_if_unused (area);
}

clib_error_t *
ospf_instance_del (u32 table_id)
{
  ospf_main_t *om = &ospf_main;
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  while (vec_len (inst->area_indices))
    {
      ospf_area_t *area = ospf_area_get (inst->area_indices[0]);

      /* the configuration of the area goes with the instance */
      area->stub = 0;
      area->nssa = 0;
      vec_free (area->ranges);

      while (vec_len (area->if_indices) > 1)
	ospf_if_free (ospf_if_get (area->if_indices[0]));

      /* the last interface takes the area with it */
      if (vec_len (area->if_indices))
	ospf_if_free (ospf_if_get (area->if_indices[0]));
      else
	ospf_area_delete_if_unused (area);
    }

  ospf_asbr_instance_delete (inst);
  while (vec_len (inst->lsa_indices))
    ospf_lsa_delete (ospf_lsa_get (vec_elt (inst->lsa_indices, 0)));
  vec_free (inst->lsa_indices);
  ospf_spf_instance_delete (inst);
  om->instance_by_fib_index[inst->fib_index] = ~0;
  fib_table_unlock (inst->fib_index, FIB_PROTOCOL_IP4, om->fib_source);
  vec_free (inst->area_indices);
  vec_free (inst->nbma_nbrs);
  pool_put (om->instances, inst);

  if (pool_elts (om->instances) == 0)
    ip4_unregister_protocol (IP_PROTOCOL_OSPF);

  log_notice ("instance vrf %u deleted", table_id);
  return 0;
}

clib_error_t *
ospf_if_enable (u32 sw_if_index, ospf_if_config_t *cfg)
{
  ospf_main_t *om = &ospf_main;
  vnet_main_t *vnm = vnet_get_main ();
  u32 fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw_if_index);
  ospf_instance_t *inst;
  ospf_area_t *area;
  ospf_auth_t auth = {};
  ospf_if_t *oif;

  if (fib_index >= vec_len (om->instance_by_fib_index) ||
      om->instance_by_fib_index[fib_index] == ~0)
    return clib_error_return (0, "ospf is not enabled in the vrf of the interface, "
				 "set the router-id first");

  if (cfg->dead_interval <= cfg->hello_interval)
    return clib_error_return (0, "dead-interval has to be larger than hello-interval");

  inst = ospf_instance_get (om->instance_by_fib_index[fib_index]);
  oif = ospf_if_get_by_sw_if_index (sw_if_index);

  /* a different area or network type is a new interface */
  if (oif &&
      (ospf_if_area (oif)->area_id != cfg->area_id || (cfg->type_set && oif->type != cfg->type) ||
       oif->instance_index != inst - om->instances))
    {
      /* the authentication stays */
      auth = oif->auth;
      oif->auth = (ospf_auth_t) {};
      ospf_if_free (oif);
      oif = 0;
    }

  if (oif == 0)
    {
      area = ospf_area_find_or_create (inst, cfg->area_id);
      pool_get_zero (om->interfaces, oif);
      oif->instance_index = inst - om->instances;
      oif->area_index = area - om->areas;
      oif->sw_if_index = sw_if_index;
      oif->state = OSPF_ISM_DOWN;
      oif->network_lsa_time = -OSPF_MIN_LS_INTERVAL;
      oif->auth = auth;
      for (int i = 0; i < OSPF_IF_N_TIMERS; i++)
	oif->timers[i] = ~0;

      if (cfg->type_set)
	oif->type = cfg->type;
      else if (vnet_sw_interface_is_p2p (vnm, sw_if_index))
	oif->type = OSPF_IF_TYPE_P2P;
      else
	oif->type = OSPF_IF_TYPE_BROADCAST;

      vec_add1 (area->if_indices, ospf_if_index (oif));
      vec_validate_init_empty (om->if_by_sw_if_index, sw_if_index, ~0);
      om->if_by_sw_if_index[sw_if_index] = ospf_if_index (oif);
    }
  else if (oif->hello_interval != cfg->hello_interval || oif->dead_interval != cfg->dead_interval ||
	   oif->passive != cfg->passive)
    {
      /* neighbors drop us when the timers change, so do we */
      if (oif->state != OSPF_ISM_DOWN)
	ospf_ism_event (oif, OSPF_ISM_EV_INTERFACE_DOWN);
    }

  oif->passive = cfg->passive;
  oif->cost = cfg->cost;
  oif->priority = cfg->priority;
  oif->hello_interval = cfg->hello_interval;
  oif->dead_interval = cfg->dead_interval;
  oif->rxmt_interval = cfg->rxmt_interval;
  oif->transmit_delay = cfg->transmit_delay;
  oif->poll_interval = cfg->poll_interval;

  ospf_if_update (oif);
  return 0;
}

static int
ospf_area_has_vlinks (ospf_instance_t *inst, u32 area_id)
{
  ospf_area_t *backbone = ospf_area_find (inst, 0);
  u32 *ii;

  if (backbone)
    vec_foreach (ii, backbone->if_indices)
      {
	ospf_if_t *oif = ospf_if_get (*ii);

	if (oif->type == OSPF_IF_TYPE_VIRTUAL && oif->transit_area_id == area_id)
	  return 1;
      }

  return 0;
}

/* neighbors have to agree on the options of the area, the adjacencies
 * start again */
static void
ospf_area_restart (ospf_area_t *area)
{
  u32 *ii;

  vec_foreach (ii, area->if_indices)
    {
      ospf_if_t *oif = ospf_if_get (*ii);

      if (oif->state != OSPF_ISM_DOWN)
	ospf_ism_event (oif, OSPF_ISM_EV_INTERFACE_DOWN);
      ospf_if_update (oif);
    }
}

clib_error_t *
ospf_area_stub_set (u32 table_id, u32 area_id, int is_add, u8 no_summary, u32 default_cost)
{
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  ospf_area_t *area;
  u8 was_stub;

  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  if (area_id == 0 && is_add)
    return clib_error_return (0, "the backbone can not be a stub area");

  if (is_add && ospf_area_has_vlinks (inst, area_id))
    return clib_error_return (0, "a transit area can not be a stub area");

  area = is_add ? ospf_area_find_or_create (inst, area_id) : ospf_area_find (inst, area_id);
  if (area == 0 || (is_add == 0 && area->stub == 0))
    return clib_error_return (0, "area %U is not a stub area", format_ospf_area_id, area_id);

  if (area->nssa)
    return clib_error_return (0, "area %U is an NSSA", format_ospf_area_id, area_id);

  was_stub = area->stub;
  area->stub = is_add;
  area->no_summary = is_add && no_summary;
  area->default_cost = default_cost;

  if (was_stub != area->stub)
    ospf_area_restart (area);
  ospf_spf_schedule (area->instance_index);

  if (is_add == 0)
    ospf_area_delete_if_unused (area);
  return 0;
}

clib_error_t *
ospf_area_nssa_set (u32 table_id, u32 area_id, int is_add, ospf_nssa_config_t *cfg)
{
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  ospf_area_t *area;
  u8 was_nssa;

  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  if (area_id == 0 && is_add)
    return clib_error_return (0, "the backbone can not be an NSSA");

  if (is_add && ospf_area_has_vlinks (inst, area_id))
    return clib_error_return (0, "a transit area can not be an NSSA");

  area = is_add ? ospf_area_find_or_create (inst, area_id) : ospf_area_find (inst, area_id);
  if (area == 0 || (is_add == 0 && area->nssa == 0))
    return clib_error_return (0, "area %U is not an NSSA", format_ospf_area_id, area_id);

  if (area->stub)
    return clib_error_return (0, "area %U is a stub area", format_ospf_area_id, area_id);

  was_nssa = area->nssa;
  area->nssa = is_add;
  area->no_summary = is_add && cfg->no_summary;
  area->default_cost = cfg->default_cost;
  area->nssa_default_originate = is_add && cfg->default_originate;
  area->nssa_translate = cfg->translate;

  if (was_nssa != area->nssa)
    ospf_area_restart (area);

  /* the Nt bit of the router-LSA, the NSSA-LSAs and their translation */
  ospf_router_lsa_schedule (area);
  ospf_spf_schedule (area->instance_index);
  ospf_external_schedule (area->instance_index);

  if (is_add == 0)
    ospf_area_delete_if_unused (area);
  return 0;
}

/* the interface on the network of the address, of an NBMA neighbor */
static ospf_if_t *
ospf_nbma_if_find (ospf_instance_t *inst, ip4_address_t addr)
{
  ospf_main_t *om = &ospf_main;
  ospf_if_t *oif;

  pool_foreach (oif, om->interfaces)
    if (oif->instance_index == inst - om->instances && oif->type == OSPF_IF_TYPE_NBMA &&
	oif->state != OSPF_ISM_DOWN && oif->passive == 0 &&
	((addr.as_u32 ^ oif->addr.as_u32) & ospf_plen_to_mask (oif->plen)) == 0)
      return oif;

  return 0;
}

clib_error_t *
ospf_nbma_nbr_add_del (u32 table_id, ip4_address_t addr, u8 priority, int is_add)
{
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  ospf_nbma_nbr_config_t *c;
  ospf_nbr_t *nbr = 0;
  ospf_if_t *oif;

  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  vec_foreach (c, inst->nbma_nbrs)
    if (c->addr.as_u32 == addr.as_u32)
      break;

  if (is_add == 0 && c == vec_end (inst->nbma_nbrs))
    return clib_error_return (0, "no neighbor %U", format_ip4_address, &addr);

  if (is_add && c == vec_end (inst->nbma_nbrs))
    vec_add2 (inst->nbma_nbrs, c, 1);

  if (is_add)
    *c = (ospf_nbma_nbr_config_t) {
      .addr = addr,
      .priority = priority,
    };
  else
    vec_del1 (inst->nbma_nbrs, c - inst->nbma_nbrs);

  oif = ospf_nbma_if_find (inst, addr);
  if (oif == 0)
    return 0;

  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    if (ospf_nbr_get (oif->nbr_indices[i])->addr.as_u32 == addr.as_u32)
      nbr = ospf_nbr_get (oif->nbr_indices[i]);

  if (is_add == 0)
    {
      if (nbr && nbr->configured)
	{
	  nbr->configured = 0;
	  ospf_nsm_event (nbr, OSPF_NSM_EV_KILL_NBR);
	}

      return 0;
    }

  /* a neighbor which was heard already is configured from now on */
  if (nbr)
    {
      nbr->configured = 1;
      if (nbr->state == OSPF_NSM_DOWN)
	nbr->priority = priority;
      return 0;
    }

  nbr = ospf_nbr_create (oif, (ip4_address_t) {}, addr);
  nbr->configured = 1;
  nbr->priority = priority;
  if (oif->priority && priority)
    ospf_nsm_event (nbr, OSPF_NSM_EV_START);
  return 0;
}

clib_error_t *
ospf_area_range_add_del (u32 table_id, u32 area_id, ip4_address_t prefix, u8 plen, int is_add,
			 u8 not_advertise, u32 cost)
{
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  ospf_area_range_t *r = 0;
  ospf_area_t *area;

  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  prefix.as_u32 &= ospf_plen_to_mask (plen);
  area = is_add ? ospf_area_find_or_create (inst, area_id) : ospf_area_find (inst, area_id);
  if (area)
    r = ospf_area_range_find (area, prefix, plen);

  if (is_add == 0)
    {
      if (r == 0)
	return clib_error_return (0, "area %U has no range %U/%u", format_ospf_area_id, area_id,
				  format_ip4_address, &prefix, plen);

      vec_del1 (area->ranges, r - area->ranges);
      ospf_spf_schedule (area->instance_index);
      ospf_area_delete_if_unused (area);
      return 0;
    }

  if (r == 0)
    {
      vec_add2 (area->ranges, r, 1);
      *r = (ospf_area_range_t) {
	.prefix = prefix,
	.plen = plen,
      };
    }

  r->not_advertise = not_advertise;
  r->cost = cost;
  ospf_spf_schedule (area->instance_index);
  return 0;
}

ospf_if_t *
ospf_vlink_find (u32 instance_index, u32 transit_area_id, ip4_address_t peer)
{
  ospf_area_t *backbone = ospf_area_find (ospf_instance_get (instance_index), 0);
  u32 *ii;

  if (backbone == 0)
    return 0;

  vec_foreach (ii, backbone->if_indices)
    {
      ospf_if_t *oif = ospf_if_get (*ii);

      if (oif->type == OSPF_IF_TYPE_VIRTUAL && oif->transit_area_id == transit_area_id &&
	  oif->vlink_peer.as_u32 == peer.as_u32)
	return oif;
    }

  return 0;
}

/* a virtual link is an interface of the backbone, it comes up when the
 * routing table calculation of the transit area finds the other end */
clib_error_t *
ospf_vlink_add_del (u32 table_id, u32 transit_area_id, ip4_address_t peer, int is_add,
		    ospf_if_config_t *cfg)
{
  ospf_main_t *om = &ospf_main;
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  ospf_area_t *backbone, *transit;
  ospf_if_t *vl;
  u32 index;

  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  index = inst - om->instances;
  vl = ospf_vlink_find (index, transit_area_id, peer);

  if (is_add == 0)
    {
      if (vl == 0)
	return clib_error_return (0, "no virtual link to %U through area %U", format_ip4_address,
				  &peer, format_ospf_area_id, transit_area_id);

      ospf_if_free (vl);
      return 0;
    }

  transit = ospf_area_find (inst, transit_area_id);
  if (transit_area_id == 0)
    return clib_error_return (0, "the backbone can not be a transit area");
  if (transit && (transit->stub || transit->nssa))
    return clib_error_return (0, "a stub area or an NSSA can not be a transit area");
  if (cfg->dead_interval <= cfg->hello_interval)
    return clib_error_return (0, "dead-interval has to be larger than hello-interval");

  if (vl == 0)
    {
      backbone = ospf_area_find_or_create (inst, 0);
      pool_get_zero (om->interfaces, vl);
      vl->instance_index = index;
      vl->area_index = backbone - om->areas;
      vl->sw_if_index = ~0;
      vl->type = OSPF_IF_TYPE_VIRTUAL;
      vl->state = OSPF_ISM_DOWN;
      vl->vlink_peer = peer;
      vl->transit_area_id = transit_area_id;
      for (int i = 0; i < OSPF_IF_N_TIMERS; i++)
	vl->timers[i] = ~0;
      vec_add1 (backbone->if_indices, ospf_if_index (vl));
    }
  else if (vl->state != OSPF_ISM_DOWN &&
	   (vl->hello_interval != cfg->hello_interval || vl->dead_interval != cfg->dead_interval))
    ospf_ism_event (vl, OSPF_ISM_EV_INTERFACE_DOWN);

  vl->hello_interval = cfg->hello_interval;
  vl->dead_interval = cfg->dead_interval;
  vl->rxmt_interval = cfg->rxmt_interval;
  vl->transmit_delay = cfg->transmit_delay;

  ospf_spf_schedule (index);
  return 0;
}

clib_error_t *
ospf_if_disable (u32 sw_if_index)
{
  ospf_if_t *oif = ospf_if_get_by_sw_if_index (sw_if_index);
  if (oif == 0)
    return clib_error_return (0, "ospf is not enabled on the interface");

  ospf_if_free (oif);
  return 0;
}

static clib_error_t *
ospf_sw_interface_admin_up_down (vnet_main_t *vnm, u32 sw_if_index, u32 flags)
{
  if (ospf_if_get_by_sw_if_index (sw_if_index))
    ospf_signal (OSPF_EVENT_IF_CHANGE, sw_if_index);
  return 0;
}

VNET_SW_INTERFACE_ADMIN_UP_DOWN_FUNCTION (ospf_sw_interface_admin_up_down);

static clib_error_t *
ospf_sw_interface_mtu_change (vnet_main_t *vnm, u32 sw_if_index, u32 flags)
{
  if (ospf_if_get_by_sw_if_index (sw_if_index))
    ospf_signal (OSPF_EVENT_IF_CHANGE, sw_if_index);
  return 0;
}

VNET_SW_INTERFACE_MTU_CHANGE_FUNCTION (ospf_sw_interface_mtu_change);

static clib_error_t *
ospf_hw_interface_link_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  if (pool_elts (ospf_main.interfaces))
    ospf_signal (OSPF_EVENT_IF_CHANGE, ~0);
  return 0;
}

VNET_HW_INTERFACE_LINK_UP_DOWN_FUNCTION (ospf_hw_interface_link_up_down);

static clib_error_t *
ospf_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  ospf_main_t *om = &ospf_main;
  ospf_if_t *oif = ospf_if_get_by_sw_if_index (sw_if_index);

  if (is_add)
    return 0;

  if (oif)
    ospf_if_free (oif);

  if (sw_if_index < vec_len (om->mcast_adj_by_sw_if_index) &&
      om->mcast_adj_by_sw_if_index[sw_if_index] != ADJ_INDEX_INVALID)
    {
      adj_unlock (om->mcast_adj_by_sw_if_index[sw_if_index]);
      om->mcast_adj_by_sw_if_index[sw_if_index] = ADJ_INDEX_INVALID;
    }

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (ospf_sw_interface_add_del);

static void
ospf_ip4_add_del_interface_address (ip4_main_t *im, uword opaque, u32 sw_if_index,
				    ip4_address_t *address, u32 address_length,
				    u32 if_address_index, u32 is_del)
{
  if (ospf_if_get_by_sw_if_index (sw_if_index))
    ospf_signal (OSPF_EVENT_IF_CHANGE, sw_if_index);
}

static void
ospf_ip4_table_bind (ip4_main_t *im, uword opaque, u32 sw_if_index, u32 new_fib_index,
		     u32 old_fib_index)
{
  if (ospf_if_get_by_sw_if_index (sw_if_index))
    ospf_signal (OSPF_EVENT_IF_CHANGE, sw_if_index);
}

static clib_error_t *
ospf_init (vlib_main_t *vm)
{
  ospf_main_t *om = &ospf_main;
  ip4_main_t *im = &ip4_main;
  ip4_add_del_interface_address_callback_t cba = {
    .function = ospf_ip4_add_del_interface_address,
  };
  ip4_table_bind_callback_t cbt = {
    .function = ospf_ip4_table_bind,
  };

  om->fib_source = fib_source_allocate ("ospf", OSPF_FIB_SOURCE_PRIORITY, FIB_SOURCE_BH_API);
  om->process_node_index = ospf_process_node.index;
  om->ager_timer = ~0;
  mhash_init (&om->lsa_by_key, sizeof (uword), sizeof (ospf_lsa_key_t));
  om->handoff_queue_index = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t) {
    .node_index = ospf4_input_node.index,
  });
  TW (tw_timer_wheel_init) (&om->timer_wheel, 0, OSPF_TIMER_TICK, ~0);
  vec_add1 (im->add_del_interface_address_callbacks, cba);
  vec_add1 (im->table_bind_callbacks, cbt);

  return 0;
}

VLIB_INIT_FUNCTION (ospf_init) = {
  .runs_after = VLIB_INITS ("ip4_lookup_init"),
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Open Shortest Path First version 2 (OSPFv2)",
};
