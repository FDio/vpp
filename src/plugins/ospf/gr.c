/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Helper of restarting neighbors, RFC 3623 section 3. The neighbor stays
 * fully adjacent in our LSAs while it restarts, its forwarding goes on. A
 * restart of our own is not graceful, the control plane and the forwarding
 * of VPP are one process. */

#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "gr",
};

typedef struct
{
  u32 period;
  ospf_grace_reason_t reason;
  u8 have_period, have_reason, have_if_addr;
  ip4_address_t if_addr;
} ospf_grace_t;

/* appendix A, the grace period and the reason are mandatory */
static int
ospf_grace_parse (u8 *data, ospf_grace_t *g)
{
  u8 *p = data + sizeof (ospf_lsa_header_t), *end = data + vec_len (data);

  *g = (ospf_grace_t) {};

  while (p + sizeof (ospf_tlv_t) <= end)
    {
      ospf_tlv_t *t = (ospf_tlv_t *) p;
      u16 len = clib_net_to_host_u16 (t->length);

      if (t->value + len > end)
	return 0;

      switch (clib_net_to_host_u16 (t->type))
	{
	case OSPF_GRACE_TLV_PERIOD:
	  if (len != sizeof (u32))
	    return 0;
	  g->period = clib_net_to_host_u32 (*(u32u *) t->value);
	  g->have_period = 1;
	  break;

	case OSPF_GRACE_TLV_REASON:
	  if (len != 1)
	    return 0;
	  g->reason = t->value[0];
	  g->have_reason = 1;
	  break;

	case OSPF_GRACE_TLV_IF_ADDR:
	  if (len != sizeof (ip4_address_t))
	    return 0;
	  g->if_addr.as_u32 = *(u32u *) t->value;
	  g->have_if_addr = 1;
	  break;
	}

      p = t->value + round_pow2 (len, 4);
    }

  return g->have_period && g->have_reason;
}

/* the restarting router, on a network with more of them the address of
 * its interface tells which one it is */
static ospf_nbr_t *
ospf_gr_nbr_find (ospf_if_t *oif, ospf_lsa_header_t *h, ospf_grace_t *g)
{
  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

      if (ospf_if_is_p2p (oif) || g->have_if_addr == 0)
	{
	  if (nbr->router_id.as_u32 == h->adv_router.as_u32)
	    return nbr;
	}
      else if (nbr->addr.as_u32 == g->if_addr.as_u32)
	return nbr;
    }

  return 0;
}

/* section 3.1, a changed LSA waits to be sent to the neighbor */
static int
ospf_gr_rxmt_has_change (ospf_nbr_t *nbr)
{
  for (u32 i = 0; i < vec_len (nbr->rxmt); i++)
    {
      ospf_lsa_t *lsa = ospf_lsa_get (nbr->rxmt[i]);

      if (lsa->changed && ospf_lsa_is_grace (ospf_lsa_hdr (lsa)) == 0)
	return 1;
    }

  return 0;
}

/* section 3.2, the LSAs and the DR are the ones without the help, a
 * neighbor which did not come back is gone */
void
ospf_gr_helper_exit (ospf_nbr_t *nbr, char *reason)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  ospf_area_t *transit;

  if (nbr->gr_helper == 0)
    return;

  log_notice ("%U: helper of neighbor %U ends: %s", format_ospf_if_name, oif, format_ip4_address,
	      &nbr->router_id, reason);

  nbr->gr_helper = 0;
  ospf_timer_stop (&nbr->timers[OSPF_NBR_TIMER_GRACE]);

  ospf_router_lsa_schedule (ospf_if_area (oif));
  if (ospf_if_is_dr (oif))
    ospf_network_lsa_schedule (oif);
  ospf_spf_schedule (oif->instance_index);

  if (oif->type == OSPF_IF_TYPE_VIRTUAL)
    {
      transit = ospf_area_find (ospf_if_instance (oif), oif->transit_area_id);
      if (transit)
	ospf_router_lsa_schedule (transit);
    }

  /* the inactivity timer expired during the help */
  if (nbr->timers[OSPF_NBR_TIMER_INACTIVITY] == ~0)
    {
      ospf_nsm_event (nbr, OSPF_NSM_EV_INACTIVITY_TIMER);
      return;
    }

  ospf_ism_event (oif, OSPF_ISM_EV_NEIGHBOR_CHANGE);
}

void
ospf_gr_helper_topology_change (ospf_nbr_t *nbr)
{
  if (ospf_if_instance (ospf_nbr_if (nbr))->gr_helper.no_strict_lsa_checking == 0)
    ospf_gr_helper_exit (nbr, "the topology changed");
}

/* section 3.1, a new instance of the grace-LSA of a neighbor */
void
ospf_gr_helper_grace_lsa (ospf_if_t *oif, ospf_lsa_t *lsa)
{
  ospf_instance_t *inst = ospf_if_instance (oif);
  ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);
  f64 now = vlib_time_now (vlib_get_main ());
  u16 age = ospf_lsa_age (lsa, now);
  char *reject = 0;
  ospf_nbr_t *nbr;
  ospf_grace_t g;
  int valid;

  /* a flushed grace-LSA ends the help also without its TLVs */
  valid = ospf_grace_parse (lsa->data, &g);
  nbr = ospf_gr_nbr_find (oif, h, &g);
  if (nbr == 0)
    return;

  /* section 3.2, the restart is over */
  if (age >= OSPF_MAX_AGE)
    {
      ospf_gr_helper_exit (nbr, "the restart is over");
      return;
    }

  if (valid == 0)
    reject = "the grace-LSA is malformed";
  else if (inst->gr_helper.disabled)
    reject = "the helper is disabled";
  else if (nbr->gr_helper == 0 && nbr->state != OSPF_NSM_FULL)
    reject = "the neighbor is not fully adjacent";
  else if (age >= g.period)
    reject = "the grace period is over";
  else if (inst->gr_helper.planned_only && g.reason == OSPF_GRACE_REASON_UNKNOWN)
    reject = "the restart is not planned";
  else if (inst->gr_helper.no_strict_lsa_checking == 0 && nbr->gr_helper == 0 &&
	   ospf_gr_rxmt_has_change (nbr))
    reject = "the topology changed";

  if (reject)
    {
      log_notice ("%U: neighbor %U restarts, no help: %s", format_ospf_if_name, oif,
		  format_ip4_address, &nbr->router_id, reject);
      ospf_gr_helper_exit (nbr, reject);
      return;
    }

  if (nbr->gr_helper == 0)
    log_notice ("%U: neighbor %U restarts, reason %U, helping for %u seconds", format_ospf_if_name,
		oif, format_ip4_address, &nbr->router_id, format_ospf_grace_reason, g.reason,
		g.period - age);

  nbr->gr_helper = 1;
  nbr->gr_reason = g.reason;
  ospf_timer_start (&nbr->timers[OSPF_NBR_TIMER_GRACE], OSPF_TIMER_NBR_GRACE, ospf_nbr_index (nbr),
		    g.period - age);
}

clib_error_t *
ospf_gr_helper_set (u32 table_id, ospf_gr_helper_config_t *cfg)
{
  ospf_main_t *om = &ospf_main;
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  u32 index, *helped = 0, *ni;
  ospf_nbr_t *nbr;

  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  inst->gr_helper = *cfg;
  index = inst - om->instances;

  if (cfg->disabled == 0)
    return 0;

  pool_foreach (nbr, om->neighbors)
    if (nbr->gr_helper && ospf_nbr_if (nbr)->instance_index == index)
      vec_add1 (helped, ospf_nbr_index (nbr));

  /* the end of the help can take a neighbor with it */
  vec_foreach (ni, helped)
    if (pool_is_free_index (om->neighbors, *ni) == 0)
      ospf_gr_helper_exit (ospf_nbr_get (*ni), "the helper is disabled");

  vec_free (helped);
  return 0;
}
