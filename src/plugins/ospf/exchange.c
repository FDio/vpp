/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Database exchange, RFC 2328 sections 10.6 to 10.9. */

#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "exchange",
};

void
ospf_summary_build (ospf_nbr_t *nbr)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  ospf_area_t *area = ospf_if_area (oif);
  ospf_instance_t *inst = ospf_if_instance (oif);
  f64 now = vlib_time_now (vlib_get_main ());
  u32 *scopes[2] = { area->lsa_indices, inst->lsa_indices };
  int n_scopes = ospf_if_floods_as_scope (oif) ? 2 : 1;

  vec_reset_length (nbr->summary);

  for (int s = 0; s < n_scopes; s++)
    for (u32 i = 0; i < vec_len (scopes[s]); i++)
      {
	ospf_lsa_t *lsa = ospf_lsa_get (scopes[s][i]);
	ospf_lsa_header_t *h;

	/* MaxAge LSAs are sent with the flooding, not described */
	if (ospf_lsa_age (lsa, now) >= OSPF_MAX_AGE)
	  {
	    ospf_rxmt_add (nbr, lsa);
	    continue;
	  }

	vec_add2 (nbr->summary, h, 1);
	ospf_lsa_header_copy (lsa, h, now);
      }
}

static u32
ospf_dd_max_lsas (ospf_if_t *oif)
{
  u32 len = ospf_packet_max_len (oif) - sizeof (ospf_header_t) - sizeof (ospf_dd_t);

  return len / sizeof (ospf_lsa_header_t);
}

static void
ospf_nbr_rxmt_timer_start (ospf_nbr_t *nbr)
{
  if (nbr->timers[OSPF_NBR_TIMER_RXMT] == ~0)
    ospf_timer_start (&nbr->timers[OSPF_NBR_TIMER_RXMT], OSPF_TIMER_NBR_RXMT, ospf_nbr_index (nbr),
		      ospf_nbr_if (nbr)->rxmt_interval);
}

static void
ospf_dd_resend (ospf_nbr_t *nbr)
{
  u8 *pkt = vec_dup (nbr->last_tx_dd);

  ospf_packet_send_to_nbr (nbr, pkt);
  vec_free (pkt);
}

/* the next DD packet, its LSA headers are taken from the summary list */
void
ospf_dd_send (ospf_nbr_t *nbr)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  u8 *pkt = ospf_packet_header (oif, OSPF_PACKET_DD);
  ospf_dd_t *dd = ospf_pkt_add (&pkt, sizeof (ospf_dd_t));
  u32 n = 0;

  *dd = (ospf_dd_t) {
    .mtu = clib_host_to_net_u16 (oif->mtu),
    .options.e = ospf_area_is_external (ospf_if_area (oif)),
    .flags.ms = nbr->is_master,
    .seq = clib_host_to_net_u32 (nbr->dd_seq),
  };

  if (oif->type == OSPF_IF_TYPE_VIRTUAL)
    dd->mtu = 0;

  if (nbr->state == OSPF_NSM_EXSTART)
    {
      dd->flags.i = 1;
      dd->flags.m = 1;
    }
  else
    {
      ospf_lsa_header_t *h;

      n = clib_min (vec_len (nbr->summary), ospf_dd_max_lsas (oif));
      h = ospf_pkt_add (&pkt, n * sizeof (ospf_lsa_header_t));
      clib_memcpy (h, nbr->summary, n * sizeof (ospf_lsa_header_t));
      vec_delete (nbr->summary, n, 0);
      dd = (ospf_dd_t *) (pkt + sizeof (ospf_header_t));
      dd->flags.m = vec_len (nbr->summary) > 0;
    }

  vec_free (nbr->last_tx_dd);
  nbr->last_tx_dd = pkt;
  nbr->last_tx_dd_more = dd->flags.m;
  nbr->last_tx_dd_time = vlib_time_now (vlib_get_main ());
  ospf_dd_resend (nbr);

  if (nbr->is_master)
    ospf_nbr_rxmt_timer_start (nbr);
}

/* entering ExStart, section 10.3 */
void
ospf_dd_start (ospf_nbr_t *nbr)
{
  if (nbr->dd_seq == 0)
    nbr->dd_seq = vlib_time_now (vlib_get_main ()) * 1e3;
  else
    nbr->dd_seq++;

  nbr->is_master = 1;
  nbr->have_rx_dd = 0;
  ospf_dd_send (nbr);
}

static void
ospf_request_add (ospf_nbr_t *nbr, ospf_lsa_header_t *h)
{
  for (u32 i = 0; i < vec_len (nbr->requests); i++)
    {
      ospf_lsa_header_t *r = nbr->requests + i;

      if (r->type == h->type && r->ls_id.as_u32 == h->ls_id.as_u32 &&
	  r->adv_router.as_u32 == h->adv_router.as_u32)
	{
	  if (ospf_lsa_cmp_hdr (h, clib_net_to_host_u16 (h->age), r,
				clib_net_to_host_u16 (r->age)) > 0)
	    *r = *h;

	  return;
	}
    }

  vec_add1 (nbr->requests, *h);
}

int
ospf_request_remove (ospf_nbr_t *nbr, ospf_lsa_header_t *h, int *cmp)
{
  for (u32 i = 0; i < vec_len (nbr->requests); i++)
    {
      ospf_lsa_header_t *r = nbr->requests + i;

      if (r->type != h->type || r->ls_id.as_u32 != h->ls_id.as_u32 ||
	  r->adv_router.as_u32 != h->adv_router.as_u32)
	continue;

      *cmp = ospf_lsa_cmp_hdr (h, clib_net_to_host_u16 (h->age) & 0x7fff, r,
			       clib_net_to_host_u16 (r->age) & 0x7fff);
      if (*cmp < 0)
	return 1;

      vec_delete (nbr->requests, 1, i);
      if (vec_len (nbr->requests) == 0 && nbr->state == OSPF_NSM_LOADING)
	ospf_nsm_event (nbr, OSPF_NSM_EV_LOADING_DONE);
      return 1;
    }

  return 0;
}

static int
ospf_dd_is_duplicate (ospf_nbr_t *nbr, ospf_dd_t *dd)
{
  return nbr->have_rx_dd && dd->flags.as_u8 == nbr->last_rx_dd_flags.as_u8 &&
	 dd->options.as_u8 == nbr->last_rx_dd_options.as_u8 &&
	 clib_net_to_host_u32 (dd->seq) == nbr->last_rx_dd_seq;
}

static void
ospf_dd_mismatch (ospf_nbr_t *nbr, char *reason)
{
  log_debug ("neighbor %U: database description mismatch: %s", format_ip4_address, &nbr->router_id,
	     reason);
  ospf_nsm_event (nbr, OSPF_NSM_EV_SEQ_NUMBER_MISMATCH);
}

/* section 10.8, the packet is the next one of the exchange */
static void
ospf_dd_accept (ospf_nbr_t *nbr, ospf_dd_t *dd, u32 n_lsas)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  u32 had_requests = vec_len (nbr->requests);

  nbr->have_rx_dd = 1;
  nbr->last_rx_dd_flags = dd->flags;
  nbr->last_rx_dd_options = dd->options;
  nbr->last_rx_dd_seq = clib_net_to_host_u32 (dd->seq);

  for (u32 i = 0; i < n_lsas; i++)
    {
      ospf_lsa_header_t *h = dd->lsas + i;
      ospf_lsa_t *lsa;

      if (h->type == 0 || h->type >= OSPF_LSA_N_TYPES)
	{
	  ospf_dd_mismatch (nbr, "unknown LSA type");
	  return;
	}

      /* section 10.6 */
      if (ospf_lsa_type_is_as_scope (h->type) && ospf_if_floods_as_scope (oif) == 0)
	{
	  ospf_dd_mismatch (nbr, "AS-external-LSA in a stub area or on a virtual link");
	  return;
	}

      lsa = ospf_lsa_lookup_hdr (oif->instance_index, oif->area_index, h);
      if (lsa == 0 || ospf_lsa_cmp (h, lsa) > 0)
	ospf_request_add (nbr, h);
    }

  if (nbr->is_master)
    {
      nbr->dd_seq++;

      if (nbr->last_tx_dd_more == 0 && dd->flags.m == 0)
	ospf_nsm_event (nbr, OSPF_NSM_EV_EXCHANGE_DONE);
      else
	ospf_dd_send (nbr);
    }
  else
    {
      nbr->dd_seq = clib_net_to_host_u32 (dd->seq);
      ospf_dd_send (nbr);
      if (dd->flags.m == 0 && nbr->last_tx_dd_more == 0)
	ospf_nsm_event (nbr, OSPF_NSM_EV_EXCHANGE_DONE);
    }

  if (had_requests == 0 && vec_len (nbr->requests) && nbr->state >= OSPF_NSM_EXCHANGE)
    ospf_lsr_send (nbr);
}

/* section 10.6 */
void
ospf_dd_input (ospf_nbr_t *nbr, ospf_rx_packet_t *rp)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  ospf_dd_t *dd = (ospf_dd_t *) (rp->data + sizeof (ospf_header_t));
  u32 n_lsas, rid, self;

  if (rp->len < sizeof (ospf_header_t) + sizeof (ospf_dd_t))
    return;

  n_lsas = (rp->len - sizeof (ospf_header_t) - sizeof (ospf_dd_t)) / sizeof (ospf_lsa_header_t);

  /* virtual links have no MTU, section 10.6 */
  if (oif->type != OSPF_IF_TYPE_VIRTUAL && clib_net_to_host_u16 (dd->mtu) > oif->mtu)
    {
      log_warn ("neighbor %U: interface mtu %u is larger than ours, %u", format_ip4_address,
		&nbr->router_id, clib_net_to_host_u16 (dd->mtu), oif->mtu);
      return;
    }

  switch (nbr->state)
    {
    case OSPF_NSM_INIT:
      ospf_nsm_event (nbr, OSPF_NSM_EV_TWO_WAY_RECEIVED);
      if (nbr->state != OSPF_NSM_EXSTART)
	return;
      /* fallthrough */

    case OSPF_NSM_EXSTART:
      rid = clib_net_to_host_u32 (nbr->router_id.as_u32);
      self = clib_net_to_host_u32 (ospf_if_instance (oif)->router_id.as_u32);

      if (dd->flags.i && dd->flags.m && dd->flags.ms && n_lsas == 0 && rid > self)
	{
	  nbr->is_master = 0;
	  nbr->dd_seq = clib_net_to_host_u32 (dd->seq);
	  nbr->options = dd->options;
	  nbr->have_rx_dd = 1;
	  nbr->last_rx_dd_flags = dd->flags;
	  nbr->last_rx_dd_options = dd->options;
	  nbr->last_rx_dd_seq = nbr->dd_seq;
	  ospf_nsm_event (nbr, OSPF_NSM_EV_NEGOTIATION_DONE);
	}
      else if (dd->flags.i == 0 && dd->flags.ms == 0 &&
	       clib_net_to_host_u32 (dd->seq) == nbr->dd_seq && rid < self)
	{
	  nbr->is_master = 1;
	  nbr->options = dd->options;
	  ospf_nsm_event (nbr, OSPF_NSM_EV_NEGOTIATION_DONE);
	  ospf_dd_accept (nbr, dd, n_lsas);
	}

      return;

    case OSPF_NSM_EXCHANGE:
      if (ospf_dd_is_duplicate (nbr, dd))
	{
	  if (nbr->is_master == 0)
	    ospf_dd_resend (nbr);
	  return;
	}

      if (dd->flags.ms == nbr->is_master)
	ospf_dd_mismatch (nbr, "master/slave");
      else if (dd->flags.i)
	ospf_dd_mismatch (nbr, "initialize bit");
      else if (nbr->have_rx_dd && dd->options.as_u8 != nbr->last_rx_dd_options.as_u8)
	ospf_dd_mismatch (nbr, "options");
      else if (clib_net_to_host_u32 (dd->seq) != nbr->dd_seq + (nbr->is_master ? 0 : 1))
	ospf_dd_mismatch (nbr, "sequence number");
      else
	ospf_dd_accept (nbr, dd, n_lsas);

      return;

    case OSPF_NSM_LOADING:
    case OSPF_NSM_FULL:
      if (ospf_dd_is_duplicate (nbr, dd))
	{
	  /* the slave answers duplicates for a dead interval */
	  if (nbr->is_master == 0 &&
	      vlib_time_now (vlib_get_main ()) - nbr->last_tx_dd_time < oif->dead_interval)
	    ospf_dd_resend (nbr);

	  return;
	}

      ospf_dd_mismatch (nbr, "unexpected packet");
      return;

    default:
      return;
    }
}

void
ospf_lsr_send (ospf_nbr_t *nbr)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  u32 n = (ospf_packet_max_len (oif) - sizeof (ospf_header_t)) / sizeof (ospf_lsr_entry_t);
  u8 *pkt = ospf_packet_header (oif, OSPF_PACKET_LSR);

  n = clib_min (n, vec_len (nbr->requests));
  for (u32 i = 0; i < n; i++)
    {
      ospf_lsr_entry_t *e = ospf_pkt_add (&pkt, sizeof (ospf_lsr_entry_t));

      e->type = clib_host_to_net_u32 (nbr->requests[i].type);
      e->ls_id = nbr->requests[i].ls_id;
      e->adv_router = nbr->requests[i].adv_router;
    }

  ospf_packet_send_to_nbr (nbr, pkt);
  vec_free (pkt);
  ospf_nbr_rxmt_timer_start (nbr);
}

/* section 10.7 */
void
ospf_lsr_input (ospf_nbr_t *nbr, ospf_rx_packet_t *rp)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  ospf_lsr_entry_t *e = (ospf_lsr_entry_t *) (rp->data + sizeof (ospf_header_t));
  u32 n = (rp->len - sizeof (ospf_header_t)) / sizeof (ospf_lsr_entry_t);
  u32 max_len = ospf_packet_max_len (oif);
  f64 now = vlib_time_now (vlib_get_main ());
  u32 *lsas = 0;
  u8 *pkt = 0;

  if (nbr->state < OSPF_NSM_EXCHANGE)
    return;

  for (u32 i = 0; i < n; i++, e++)
    {
      u32 type = clib_net_to_host_u32 (e->type);
      ospf_lsa_t *lsa = 0;

      if (type && type < OSPF_LSA_N_TYPES)
	lsa = ospf_lsa_lookup (oif->instance_index, oif->area_index, type, e->ls_id.as_u32,
			       e->adv_router.as_u32);

      if (lsa == 0)
	{
	  vec_free (lsas);
	  ospf_nsm_event (nbr, OSPF_NSM_EV_BAD_LS_REQ);
	  return;
	}

      vec_add1 (lsas, ospf_lsa_index (lsa));
    }

  for (u32 i = 0; i < vec_len (lsas); i++)
    {
      ospf_lsa_t *lsa = ospf_lsa_get (lsas[i]);
      ospf_lsu_t *lsu;
      ospf_lsa_header_t *h;
      u32 age;

      if (pkt && vec_len (pkt) + vec_len (lsa->data) > max_len)
	{
	  ospf_packet_send_to_nbr (nbr, pkt);
	  vec_free (pkt);
	}

      if (pkt == 0)
	{
	  pkt = ospf_packet_header (oif, OSPF_PACKET_LSU);
	  ospf_pkt_add (&pkt, sizeof (ospf_lsu_t));
	}

      h = ospf_pkt_add (&pkt, vec_len (lsa->data));
      clib_memcpy (h, lsa->data, vec_len (lsa->data));
      age = ospf_lsa_age (lsa, now) + oif->transmit_delay;
      h->age = clib_host_to_net_u16 (clib_min (age, OSPF_MAX_AGE));
      lsu = (ospf_lsu_t *) (pkt + sizeof (ospf_header_t));
      lsu->n_lsas = clib_host_to_net_u32 (clib_net_to_host_u32 (lsu->n_lsas) + 1);
    }

  if (pkt)
    ospf_packet_send_to_nbr (nbr, pkt);
  vec_free (pkt);
  vec_free (lsas);
}
