/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Interface state machine and DR election, RFC 2328 section 9. */

#include <vnet/mfib/mfib_table.h>
#include <vnet/fib/fib_table.h>
#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "ism",
};

static const mfib_prefix_t ospf_group_prefix[2] = {
  {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = 32,
    .fp_grp_addr.ip4.as_u8 = { 224, 0, 0, 5 },
  },
  {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = 32,
    .fp_grp_addr.ip4.as_u8 = { 224, 0, 0, 6 },
  },
};

static void
ospf_if_join_leave (ospf_if_t *oif, int group, int is_join)
{
  ospf_main_t *om = &ospf_main;
  vlib_main_t *vm = vlib_get_main ();
  const mfib_prefix_t *pfx = &ospf_group_prefix[group];
  u8 *joined = group ? &oif->joined_all_dr : &oif->joined_all_spf;
  fib_route_path_t for_us = {
    .frp_proto = DPO_PROTO_IP4,
    .frp_sw_if_index = ~0,
    .frp_weight = 1,
    .frp_flags = FIB_ROUTE_PATH_LOCAL,
    .frp_mitf_flags = MFIB_ITF_FLAG_FORWARD,
  };
  fib_route_path_t via_itf = {
    .frp_proto = DPO_PROTO_IP4,
    .frp_sw_if_index = oif->sw_if_index,
    .frp_weight = 1,
    .frp_mitf_flags = MFIB_ITF_FLAG_ACCEPT,
  };
  u32 mfib_index;

  /* packets of virtual links and NBMA networks are unicast */
  if (*joined == is_join || ospf_if_is_multicast (oif) == 0)
    return;

  vlib_worker_thread_barrier_sync (vm);

  if (is_join)
    {
      mfib_index = mfib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, oif->sw_if_index);
      oif->mfib_index = mfib_index;
      vec_validate (om->n_joined[group], mfib_index);

      if (om->n_joined[group][mfib_index]++ == 0)
	mfib_table_entry_path_update (mfib_index, pfx, MFIB_SOURCE_PLUGIN_LOW, MFIB_ENTRY_FLAG_NONE,
				      &for_us);

      mfib_table_entry_path_update (mfib_index, pfx, MFIB_SOURCE_PLUGIN_LOW, MFIB_ENTRY_FLAG_NONE,
				    &via_itf);
    }
  else
    {
      mfib_index = oif->mfib_index;
      mfib_table_entry_path_remove (mfib_index, pfx, MFIB_SOURCE_PLUGIN_LOW, &via_itf);
      if (--om->n_joined[group][mfib_index] == 0)
	mfib_table_entry_path_remove (mfib_index, pfx, MFIB_SOURCE_PLUGIN_LOW, &for_us);
    }

  vlib_worker_thread_barrier_release (vm);

  *joined = is_join;
}

int
ospf_if_is_dr_or_bdr (ospf_if_t *oif)
{
  return oif->state == OSPF_ISM_DR || oif->state == OSPF_ISM_BACKUP;
}

int
ospf_if_is_dr (ospf_if_t *oif)
{
  return oif->state == OSPF_ISM_DR;
}

typedef struct
{
  u32 router_id; /* host order */
  u8 priority;
  ip4_address_t addr;
  u8 declares_dr, declares_bdr;
} ospf_dr_candidate_t;

static int
ospf_dr_candidate_better (ospf_dr_candidate_t *a, ospf_dr_candidate_t *b)
{
  if (b == 0)
    return 1;
  if (a->priority != b->priority)
    return a->priority > b->priority;
  return a->router_id > b->router_id;
}

/* section 9.4, steps 2 and 3 */
static void
ospf_dr_elect_once (ospf_dr_candidate_t *c, ip4_address_t *dr, ip4_address_t *bdr)
{
  ospf_dr_candidate_t *e, *best = 0, *best_declared = 0;

  vec_foreach (e, c)
    {
      if (e->declares_dr)
	continue;
      if (e->declares_bdr && ospf_dr_candidate_better (e, best_declared))
	best_declared = e;
      if (ospf_dr_candidate_better (e, best))
	best = e;
    }

  if (best_declared)
    best = best_declared;
  bdr->as_u32 = best ? best->addr.as_u32 : 0;

  best = 0;

  vec_foreach (e, c)
    if (e->declares_dr && ospf_dr_candidate_better (e, best))
      best = e;

  dr->as_u32 = best ? best->addr.as_u32 : bdr->as_u32;
}

static ospf_ism_state_t
ospf_dr_elect (ospf_if_t *oif)
{
  ospf_instance_t *inst = ospf_if_instance (oif);
  ospf_dr_candidate_t *c = 0, *self;
  ip4_address_t dr, bdr, old_dr = oif->dr, old_bdr = oif->bdr;
  ospf_ism_state_t state;
  int was_dr, was_bdr, is_dr, is_bdr;

  vec_add2 (c, self, 1);
  self->router_id = clib_net_to_host_u32 (inst->router_id.as_u32);
  self->priority = oif->priority;
  self->addr = oif->addr;

  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);
      ospf_dr_candidate_t *e;

      if (nbr->state < OSPF_NSM_TWO_WAY || nbr->priority == 0)
	continue;

      vec_add2 (c, e, 1);
      e->router_id = clib_net_to_host_u32 (nbr->router_id.as_u32);
      e->priority = nbr->priority;
      e->addr = nbr->addr;
      e->declares_dr = nbr->dr.as_u32 == nbr->addr.as_u32;
      e->declares_bdr = nbr->bdr.as_u32 == nbr->addr.as_u32;
    }

  self = c;

  /* a router with priority 0 is not eligible, it never declares itself */
  if (self->priority)
    {
      self->declares_dr = oif->dr.as_u32 == oif->addr.as_u32;
      self->declares_bdr = oif->bdr.as_u32 == oif->addr.as_u32;
    }
  else
    vec_del1 (c, 0);

  ospf_dr_elect_once (c, &dr, &bdr);

  was_dr = old_dr.as_u32 == oif->addr.as_u32;
  was_bdr = old_bdr.as_u32 == oif->addr.as_u32;
  is_dr = dr.as_u32 == oif->addr.as_u32;
  is_bdr = bdr.as_u32 == oif->addr.as_u32;

  /* step 4: a change of our own role is redone with the new declaration */
  if (oif->priority && (was_dr != is_dr || was_bdr != is_bdr))
    {
      self = c;
      self->declares_dr = is_dr;
      self->declares_bdr = is_bdr;
      ospf_dr_elect_once (c, &dr, &bdr);
      is_dr = dr.as_u32 == oif->addr.as_u32;
      is_bdr = bdr.as_u32 == oif->addr.as_u32;
    }

  vec_free (c);
  oif->dr = dr;
  oif->bdr = bdr;

  if (is_dr)
    state = OSPF_ISM_DR;
  else if (is_bdr)
    state = OSPF_ISM_BACKUP;
  else
    state = OSPF_ISM_DROTHER;

  if (old_dr.as_u32 != dr.as_u32 || old_bdr.as_u32 != bdr.as_u32)
    log_notice ("%U: dr %U bdr %U", format_ospf_if_name, oif, format_ip4_address, &dr,
		format_ip4_address, &bdr);

  /* the transit link of the router LSA points to the DR */
  if (old_dr.as_u32 != dr.as_u32)
    ospf_router_lsa_schedule (ospf_if_area (oif));

  /* step 7: neighbors which have to become adjacent or stop being it */
  if (old_dr.as_u32 != dr.as_u32 || old_bdr.as_u32 != bdr.as_u32)
    for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
      {
	ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

	if (nbr->state >= OSPF_NSM_TWO_WAY)
	  ospf_nsm_event (nbr, OSPF_NSM_EV_ADJ_OK);
      }

  return state;
}

static void
ospf_ism_set_state (ospf_if_t *oif, ospf_ism_state_t state)
{
  ospf_ism_state_t old = oif->state;

  if (old == state)
    return;

  oif->state = state;
  log_notice ("%U: interface state %U -> %U", format_ospf_if_name, oif, format_ospf_ism_state, old,
	      format_ospf_ism_state, state);

  ospf_router_lsa_schedule (ospf_if_area (oif));
  if (old == OSPF_ISM_DR || state == OSPF_ISM_DR)
    ospf_network_lsa_schedule (oif);
  ospf_spf_schedule (oif->instance_index);
  ospf_abr_update (ospf_if_instance (oif));

  /* the NSSA-LSAs have the address of an interface of the area as their
   * forwarding address */
  if (ospf_if_area (oif)->nssa)
    ospf_external_schedule (oif->instance_index);

  if (oif->passive || state == OSPF_ISM_DOWN)
    return;

  ospf_if_join_leave (oif, 1, state == OSPF_ISM_DR || state == OSPF_ISM_BACKUP);
}

static void
ospf_ism_up (ospf_if_t *oif)
{
  u32 index = ospf_if_index (oif);

  if (oif->passive)
    {
      ospf_ism_set_state (oif, OSPF_ISM_DROTHER);
      return;
    }

  ospf_if_join_leave (oif, 0, 1);
  ospf_timer_start (&oif->timers[OSPF_IF_TIMER_HELLO], OSPF_TIMER_IF_HELLO, index, 0);

  if (oif->type == OSPF_IF_TYPE_NBMA)
    ospf_nbma_nbrs_create (oif);

  if (ospf_if_elects_dr (oif) == 0)
    ospf_ism_set_state (oif, OSPF_ISM_P2P);
  else if (oif->priority == 0)
    ospf_ism_set_state (oif, OSPF_ISM_DROTHER);
  else
    {
      ospf_ism_set_state (oif, OSPF_ISM_WAITING);
      ospf_timer_start (&oif->timers[OSPF_IF_TIMER_WAIT], OSPF_TIMER_IF_WAIT, index,
			oif->dead_interval);
    }

  /* section 9.3, an eligible router starts with the eligible neighbors */
  if (oif->type == OSPF_IF_TYPE_NBMA && oif->priority)
    for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
      {
	ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

	if (nbr->priority)
	  ospf_nsm_event (nbr, OSPF_NSM_EV_START);
      }
}

static void
ospf_ism_down (ospf_if_t *oif)
{
  for (int i = 0; i < OSPF_IF_N_TIMERS; i++)
    ospf_timer_stop (&oif->timers[i]);

  while (vec_len (oif->nbr_indices))
    ospf_nbr_delete (ospf_nbr_get (oif->nbr_indices[0]));

  while (vec_len (oif->lsa_indices))
    ospf_lsa_delete (ospf_lsa_get (vec_elt (oif->lsa_indices, 0)));

  ospf_if_join_leave (oif, 1, 0);
  ospf_if_join_leave (oif, 0, 0);

  vec_reset_length (oif->delayed_acks);
  oif->dr.as_u32 = 0;
  oif->bdr.as_u32 = 0;
  ospf_ism_set_state (oif, OSPF_ISM_DOWN);

  /* the network LSA goes now, the interface can be on its way out */
  ospf_timer_stop (&oif->timers[OSPF_IF_TIMER_NETWORK_LSA]);
  ospf_network_lsa_originate (oif);
}

void
ospf_ism_event (ospf_if_t *oif, ospf_ism_event_t event)
{
  ospf_ism_state_t state = oif->state;

  log_debug ("%U: interface event %U in state %U", format_ospf_if_name, oif, format_ospf_ism_event,
	     event, format_ospf_ism_state, state);

  switch (event)
    {
    case OSPF_ISM_EV_INTERFACE_UP:
      if (state == OSPF_ISM_DOWN)
	ospf_ism_up (oif);
      break;

    case OSPF_ISM_EV_WAIT_TIMER:
    case OSPF_ISM_EV_BACKUP_SEEN:
      if (state == OSPF_ISM_WAITING)
	{
	  ospf_timer_stop (&oif->timers[OSPF_IF_TIMER_WAIT]);
	  ospf_ism_set_state (oif, ospf_dr_elect (oif));
	}

      break;

    case OSPF_ISM_EV_NEIGHBOR_CHANGE:
      if (state == OSPF_ISM_DROTHER || state == OSPF_ISM_BACKUP || state == OSPF_ISM_DR)
	ospf_ism_set_state (oif, ospf_dr_elect (oif));
      break;

    case OSPF_ISM_EV_INTERFACE_DOWN:
      if (state != OSPF_ISM_DOWN)
	ospf_ism_down (oif);
      break;

    default:
      ASSERT (0);
    }
}

void
ospf_if_update (ospf_if_t *oif)
{
  vnet_main_t *vnm = vnet_get_main ();
  ip4_main_t *im = &ip4_main;
  ospf_instance_t *inst = ospf_if_instance (oif);
  ip_interface_address_t *ia = 0;
  ip4_address_t *addr = 0;
  u32 mtu = 0;
  int up;

  /* the routing table calculation brings virtual links up and down */
  if (oif->type == OSPF_IF_TYPE_VIRTUAL)
    return;

  up = vnet_sw_interface_is_up (vnm, oif->sw_if_index) &&
       fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, oif->sw_if_index) == inst->fib_index;

  if (up)
    {
      addr = ip4_interface_first_address (im, oif->sw_if_index, &ia);
      up = addr != 0;
    }

  if (up)
    mtu = vnet_sw_interface_get_mtu (vnm, oif->sw_if_index, VNET_MTU_IP4);

  /* the neighbors check the mtu in the database description packets, a new
   * one starts the interface again like a new address */
  if (oif->state != OSPF_ISM_DOWN && (up == 0 || addr->as_u32 != oif->addr.as_u32 ||
				      ia->address_length != oif->plen || mtu != oif->mtu))
    ospf_ism_event (oif, OSPF_ISM_EV_INTERFACE_DOWN);

  if (oif->state == OSPF_ISM_DOWN && up)
    {
      oif->addr = *addr;
      oif->plen = ia->address_length;
      oif->mtu = mtu;
      ospf_ism_event (oif, OSPF_ISM_EV_INTERFACE_UP);
    }
}
