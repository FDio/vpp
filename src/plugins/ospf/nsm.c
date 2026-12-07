/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Neighbor state machine, RFC 2328 section 10. */

#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "nsm",
};

ospf_nbr_t *
ospf_nbr_create (ospf_if_t *oif, ip4_address_t router_id, ip4_address_t addr)
{
  ospf_main_t *om = &ospf_main;
  ospf_nbr_t *nbr;

  pool_get_zero (om->neighbors, nbr);
  nbr->if_index = ospf_if_index (oif);
  nbr->state = OSPF_NSM_DOWN;
  nbr->router_id = router_id;
  nbr->addr = addr;
  nbr->state_change_time = vlib_time_now (vlib_get_main ());
  for (int i = 0; i < OSPF_NBR_N_TIMERS; i++)
    nbr->timers[i] = ~0;
  vec_add1 (oif->nbr_indices, ospf_nbr_index (nbr));
  return nbr;
}

/* section C.6, the configured neighbors on the network of the NBMA
 * interface, they start in the state down */
void
ospf_nbma_nbrs_create (ospf_if_t *oif)
{
  ospf_instance_t *inst = ospf_if_instance (oif);
  u32 mask = ospf_plen_to_mask (oif->plen);
  ospf_nbma_nbr_config_t *c;

  vec_foreach (c, inst->nbma_nbrs)
    {
      ospf_nbr_t *nbr;

      if (((c->addr.as_u32 ^ oif->addr.as_u32) & mask) || c->addr.as_u32 == oif->addr.as_u32)
	continue;

      nbr = ospf_nbr_create (oif, (ip4_address_t) {}, c->addr);
      nbr->configured = 1;
      nbr->priority = c->priority;
    }
}

static void
ospf_nbr_clear_lists (ospf_nbr_t *nbr)
{
  vec_reset_length (nbr->summary);
  vec_reset_length (nbr->requests);
  ospf_rxmt_clear (nbr);
  vec_free (nbr->last_tx_dd);
  nbr->have_rx_dd = 0;
  ospf_timer_stop (&nbr->timers[OSPF_NBR_TIMER_RXMT]);
}

void
ospf_nbr_delete (ospf_nbr_t *nbr)
{
  ospf_main_t *om = &ospf_main;
  ospf_if_t *oif = ospf_nbr_if (nbr);
  u32 index = ospf_nbr_index (nbr);

  for (int i = 0; i < OSPF_NBR_N_TIMERS; i++)
    ospf_timer_stop (&nbr->timers[i]);

  ospf_nbr_clear_lists (nbr);
  vec_free (nbr->summary);
  vec_free (nbr->requests);
  vec_free (nbr->rxmt);
  vec_del1 (oif->nbr_indices, vec_search (oif->nbr_indices, index));
  pool_put (om->neighbors, nbr);
}

/* a configured neighbor which went down waits to be polled, it keeps its
 * configured priority until it is heard again */
static void
ospf_nbr_reset (ospf_nbr_t *nbr)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  ospf_nbma_nbr_config_t *c;

  for (int i = 0; i < OSPF_NBR_N_TIMERS; i++)
    ospf_timer_stop (&nbr->timers[i]);

  ospf_nbr_clear_lists (nbr);
  nbr->dr.as_u32 = 0;
  nbr->bdr.as_u32 = 0;
  nbr->last_poll_time = 0;
  nbr->gr_helper = 0;

  vec_foreach (c, ospf_if_instance (oif)->nbma_nbrs)
    if (c->addr.as_u32 == nbr->addr.as_u32)
      nbr->priority = c->priority;
}

void
ospf_nbr_rxmt_timer (ospf_nbr_t *nbr)
{
  int pending = 0;

  if (nbr->state == OSPF_NSM_EXSTART || (nbr->state == OSPF_NSM_EXCHANGE && nbr->is_master))
    {
      u8 *pkt = vec_dup (nbr->last_tx_dd);

      ospf_packet_send_to_nbr (nbr, pkt);
      vec_free (pkt);
      pending = 1;
    }

  if (nbr->state >= OSPF_NSM_EXCHANGE && vec_len (nbr->requests))
    {
      ospf_lsr_send (nbr);
      pending = 1;
    }

  if (nbr->state >= OSPF_NSM_EXCHANGE && vec_len (nbr->rxmt))
    {
      ospf_lsu_send_rxmt (nbr);
      pending = 1;
    }

  if (pending && nbr->timers[OSPF_NBR_TIMER_RXMT] == ~0)
    ospf_timer_start (&nbr->timers[OSPF_NBR_TIMER_RXMT], OSPF_TIMER_NBR_RXMT, ospf_nbr_index (nbr),
		      ospf_nbr_if (nbr)->rxmt_interval);
}

/* section 10.4 */
static int
ospf_nbr_should_be_adjacent (ospf_nbr_t *nbr)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);

  if (ospf_if_elects_dr (oif) == 0)
    return 1;

  if (oif->dr.as_u32 == oif->addr.as_u32 || oif->bdr.as_u32 == oif->addr.as_u32)
    return 1;

  return oif->dr.as_u32 == nbr->addr.as_u32 || oif->bdr.as_u32 == nbr->addr.as_u32;
}

static void
ospf_nsm_set_state (ospf_nbr_t *nbr, ospf_nsm_state_t state)
{
  ospf_nsm_state_t old = nbr->state;
  ospf_if_t *oif = ospf_nbr_if (nbr);

  if (old == state)
    return;

  nbr->state = state;
  nbr->state_change_time = vlib_time_now (vlib_get_main ());
  log_notice ("%U: neighbor %U (%U) state %U -> %U", format_ospf_if_name, oif, format_ip4_address,
	      &nbr->router_id, format_ip4_address, &nbr->addr, format_ospf_nsm_state, old,
	      format_ospf_nsm_state, state);

  if (old >= OSPF_NSM_EXSTART && state < OSPF_NSM_EXSTART)
    ospf_nbr_clear_lists (nbr);

  if (state == OSPF_NSM_EXSTART)
    {
      ospf_nbr_clear_lists (nbr);
      ospf_dd_start (nbr);
    }

  if (state == OSPF_NSM_EXCHANGE)
    {
      ospf_summary_build (nbr);
      /* the slave answers the first packet of the master */
      if (nbr->is_master == 0)
	ospf_dd_send (nbr);
    }

  /* section 12.4, the router LSA lists full adjacencies, so does the
   * network LSA of the DR */
  if ((old == OSPF_NSM_FULL) != (state == OSPF_NSM_FULL))
    {
      ospf_router_lsa_schedule (ospf_if_area (oif));
      if (ospf_if_is_dr (oif))
	ospf_network_lsa_schedule (oif);

      /* the V bit of the transit area */
      if (oif->type == OSPF_IF_TYPE_VIRTUAL)
	{
	  ospf_area_t *transit = ospf_area_find (ospf_if_instance (oif), oif->transit_area_id);
	  if (transit)
	    ospf_router_lsa_schedule (transit);
	}

      /* the next hops to the neighbor */
      ospf_spf_schedule (oif->instance_index);
    }

  /* section 9.2, bidirectional communication was established or lost */
  if ((old >= OSPF_NSM_TWO_WAY) != (state >= OSPF_NSM_TWO_WAY))
    ospf_ism_event (oif, OSPF_ISM_EV_NEIGHBOR_CHANGE);
}

static void
ospf_nsm_adjacency (ospf_nbr_t *nbr)
{
  if (ospf_nbr_should_be_adjacent (nbr))
    ospf_nsm_set_state (nbr, OSPF_NSM_EXSTART);
  else
    ospf_nsm_set_state (nbr, OSPF_NSM_TWO_WAY);
}

void
ospf_nsm_event (ospf_nbr_t *nbr, ospf_nsm_event_t event)
{
  ospf_nsm_state_t state = nbr->state;
  ospf_if_t *oif = ospf_nbr_if (nbr);

  log_debug ("%U: neighbor %U event %U in state %U", format_ospf_if_name, oif, format_ip4_address,
	     &nbr->router_id, format_ospf_nsm_event, event, format_ospf_nsm_state, state);

  switch (event)
    {
    /* section 10.3, an NBMA neighbor is sent a hello before one came */
    case OSPF_NSM_EV_START:
      if (state == OSPF_NSM_DOWN)
	{
	  ospf_nsm_set_state (nbr, OSPF_NSM_ATTEMPT);
	  ospf_hello_send_to (oif, nbr->addr);
	  ospf_timer_start (&nbr->timers[OSPF_NBR_TIMER_INACTIVITY], OSPF_TIMER_NBR_INACTIVITY,
			    ospf_nbr_index (nbr), oif->dead_interval);
	}

      break;

    case OSPF_NSM_EV_HELLO_RECEIVED:
      if (state <= OSPF_NSM_ATTEMPT)
	ospf_nsm_set_state (nbr, OSPF_NSM_INIT);
      nbr->last_hello_time = vlib_time_now (vlib_get_main ());
      ospf_timer_start (&nbr->timers[OSPF_NBR_TIMER_INACTIVITY], OSPF_TIMER_NBR_INACTIVITY,
			ospf_nbr_index (nbr), oif->dead_interval);
      break;

    case OSPF_NSM_EV_TWO_WAY_RECEIVED:
      if (state == OSPF_NSM_INIT)
	ospf_nsm_adjacency (nbr);
      break;

    /* RFC 3623 section 3.1, a restarting neighbor forgot us, it stays
     * adjacent while it is helped */
    case OSPF_NSM_EV_ONE_WAY:
      if (state >= OSPF_NSM_TWO_WAY && nbr->gr_helper == 0)
	ospf_nsm_set_state (nbr, OSPF_NSM_INIT);
      break;

    case OSPF_NSM_EV_ADJ_OK:
      if (state == OSPF_NSM_TWO_WAY && ospf_nbr_should_be_adjacent (nbr))
	ospf_nsm_set_state (nbr, OSPF_NSM_EXSTART);
      else if (state >= OSPF_NSM_EXSTART && ospf_nbr_should_be_adjacent (nbr) == 0)
	ospf_nsm_set_state (nbr, OSPF_NSM_TWO_WAY);

      break;

    case OSPF_NSM_EV_NEGOTIATION_DONE:
      if (state == OSPF_NSM_EXSTART)
	ospf_nsm_set_state (nbr, OSPF_NSM_EXCHANGE);
      break;

    case OSPF_NSM_EV_EXCHANGE_DONE:
      if (state == OSPF_NSM_EXCHANGE)
	ospf_nsm_set_state (nbr, vec_len (nbr->requests) ? OSPF_NSM_LOADING : OSPF_NSM_FULL);
      break;

    case OSPF_NSM_EV_LOADING_DONE:
      if (state == OSPF_NSM_LOADING)
	ospf_nsm_set_state (nbr, OSPF_NSM_FULL);
      break;

    case OSPF_NSM_EV_BAD_LS_REQ:
    case OSPF_NSM_EV_SEQ_NUMBER_MISMATCH:
      if (state >= OSPF_NSM_EXCHANGE)
	{
	  /* set_state does nothing for the same state, ExStart is entered
	   * from the state below it */
	  ospf_nsm_set_state (nbr, OSPF_NSM_TWO_WAY);
	  ospf_nsm_set_state (nbr, OSPF_NSM_EXSTART);
	}

      break;

    /* the end of the help decides, ospf_gr_helper_exit */
    case OSPF_NSM_EV_INACTIVITY_TIMER:
      if (nbr->gr_helper)
	break;
      /* fallthrough */

    case OSPF_NSM_EV_KILL_NBR:
    case OSPF_NSM_EV_LL_DOWN:
      ospf_nsm_set_state (nbr, OSPF_NSM_DOWN);

      if (nbr->configured)
	ospf_nbr_reset (nbr);
      else
	ospf_nbr_delete (nbr);

      break;

    default:
      ASSERT (0);
    }
}
