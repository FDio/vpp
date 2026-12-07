/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The flooding procedure, RFC 2328 section 13. */

#include <ospf/ospf.h>

static u8 *
ospf_lsu_start (ospf_if_t *oif)
{
  u8 *pkt = ospf_packet_header (oif, OSPF_PACKET_LSU);

  ospf_pkt_add (&pkt, sizeof (ospf_lsu_t));
  return pkt;
}

/* section 13.3, the age grows by InfTransDelay on the way */
static void
ospf_lsu_add (u8 **pkt, ospf_if_t *oif, ospf_lsa_t *lsa, f64 now)
{
  u32 len = vec_len (lsa->data);
  ospf_lsa_header_t *h = ospf_pkt_add (pkt, len);
  u32 age = ospf_lsa_age (lsa, now) + oif->transmit_delay;
  ospf_lsu_t *lsu;

  clib_memcpy (h, lsa->data, len);

  h->age = clib_host_to_net_u16 (clib_min (age, OSPF_MAX_AGE));
  lsu = (ospf_lsu_t *) (*pkt + sizeof (ospf_header_t));
  lsu->n_lsas = clib_host_to_net_u32 (clib_net_to_host_u32 (lsu->n_lsas) + 1);
}

static int
ospf_lsu_is_empty (u8 *pkt)
{
  return vec_len (pkt) == sizeof (ospf_header_t) + sizeof (ospf_lsu_t);
}

static int
ospf_if_floods_scope (ospf_if_t *oif, ospf_lsa_t *lsa)
{
  if (oif->instance_index != lsa->instance_index || oif->passive || oif->state == OSPF_ISM_DOWN)
    return 0;

  if (lsa->if_index != ~0)
    return ospf_if_index (oif) == lsa->if_index;

  if (lsa->area_index == ~0)
    return ospf_if_floods_as_scope (oif);

  return oif->area_index == lsa->area_index;
}

/* section 13.3, returns 1 if the LSA was flooded back out of rx_oif */
int
ospf_flood (ospf_lsa_t *lsa, ospf_if_t *rx_oif, ospf_nbr_t *from)
{
  ospf_main_t *om = &ospf_main;
  ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);
  f64 now = vlib_time_now (vlib_get_main ());
  u32 *gr_changed = 0, *ni;
  int flooded_back = 0;
  ospf_if_t *oif;

  pool_foreach (oif, om->interfaces)
    {
      int added = 0;
      u8 *pkt;

      if (ospf_if_floods_scope (oif, lsa) == 0)
	continue;

      for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
	{
	  ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);
	  int cmp;

	  if (nbr->state < OSPF_NSM_EXCHANGE)
	    continue;

	  if (nbr->state != OSPF_NSM_FULL && ospf_request_remove (nbr, h, &cmp) && cmp <= 0)
	    continue;

	  if (nbr == from || ospf_nbr_lsa_type_ok (nbr, h->type) == 0)
	    continue;

	  if (nbr->gr_helper && lsa->changed && ospf_lsa_is_grace (h) == 0)
	    vec_add1 (gr_changed, ospf_nbr_index (nbr));

	  ospf_rxmt_add (nbr, lsa);
	  added = 1;
	}

      if (added == 0)
	continue;

      if (oif == rx_oif && from && ospf_if_elects_dr (oif) &&
	  (from->addr.as_u32 == oif->dr.as_u32 || from->addr.as_u32 == oif->bdr.as_u32))
	continue;

      if (oif == rx_oif && oif->state == OSPF_ISM_BACKUP)
	continue;

      if (oif == rx_oif)
	flooded_back = 1;

      pkt = ospf_lsu_start (oif);
      ospf_lsu_add (&pkt, oif, lsa, now);
      ospf_packet_send_to_all (oif, pkt);
      vec_free (pkt);
    }

  /* the neighbors can go away, after the interfaces are walked */
  vec_foreach (ni, gr_changed)
    if (pool_is_free_index (om->neighbors, *ni) == 0)
      ospf_gr_helper_topology_change (ospf_nbr_get (*ni));

  vec_free (gr_changed);
  return flooded_back;
}

/* premature aging, section 14.1 */
void
ospf_lsa_flush (ospf_lsa_t *lsa)
{
  ospf_lsa_hdr (lsa)->age = clib_host_to_net_u16 (OSPF_MAX_AGE);
  lsa->install_time = vlib_time_now (vlib_get_main ());
  lsa->maxage_flooded = 1;
  ospf_rxmt_remove_all (lsa);
  ospf_flood (lsa, 0, 0);
}

static void
ospf_delayed_ack_add (ospf_if_t *oif, ospf_lsa_header_t *h)
{
  vec_add1 (oif->delayed_acks, *h);

  if (oif->timers[OSPF_IF_TIMER_ACK] == ~0)
    ospf_timer_start (&oif->timers[OSPF_IF_TIMER_ACK], OSPF_TIMER_IF_ACK, ospf_if_index (oif),
		      OSPF_DELAYED_ACK_INTERVAL);
}

static void
ospf_lsack_send_one (ospf_if_t *oif, ospf_nbr_t *nbr, u8 *pkt)
{
  if (nbr)
    ospf_packet_send_to_nbr (nbr, pkt);
  else
    ospf_packet_send_to_all (oif, pkt);
}

/* to the neighbor, or to all routers of the network if it is 0 */
static void
ospf_lsack_send (ospf_if_t *oif, ospf_nbr_t *nbr, ospf_lsa_header_t *headers)
{
  u32 max_len = ospf_packet_max_len (oif);
  u8 *pkt = 0;

  for (u32 i = 0; i < vec_len (headers); i++)
    {
      ospf_lsa_header_t *h;

      if (pkt && vec_len (pkt) + sizeof (ospf_lsa_header_t) > max_len)
	{
	  ospf_lsack_send_one (oif, nbr, pkt);
	  vec_free (pkt);
	}

      if (pkt == 0)
	pkt = ospf_packet_header (oif, OSPF_PACKET_LSACK);

      h = ospf_pkt_add (&pkt, sizeof (ospf_lsa_header_t));
      *h = headers[i];
    }

  if (pkt)
    ospf_lsack_send_one (oif, nbr, pkt);
  vec_free (pkt);
}

void
ospf_delayed_ack_send (ospf_if_t *oif)
{
  ospf_lsack_send (oif, 0, oif->delayed_acks);
  vec_reset_length (oif->delayed_acks);
}

static int
ospf_request_find (ospf_nbr_t *nbr, ospf_lsa_header_t *h)
{
  for (u32 i = 0; i < vec_len (nbr->requests); i++)
    {
      ospf_lsa_header_t *r = nbr->requests + i;

      if (r->type == h->type && r->ls_id.as_u32 == h->ls_id.as_u32 &&
	  r->adv_router.as_u32 == h->adv_router.as_u32)
	return 1;
    }

  return 0;
}

static void
ospf_lsu_send_back (ospf_nbr_t *nbr, ospf_lsa_t *lsa, f64 now)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  u8 *pkt;

  if (now - lsa->tx_back_time < OSPF_MIN_LS_ARRIVAL)
    return;

  lsa->tx_back_time = now;
  pkt = ospf_lsu_start (oif);
  ospf_lsu_add (&pkt, oif, lsa, now);
  ospf_packet_send_to_nbr (nbr, pkt);
  vec_free (pkt);
}

void
ospf_lsu_input (ospf_nbr_t *nbr, ospf_rx_packet_t *rp)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  u32 instance_index = oif->instance_index, area_index = oif->area_index;
  ospf_lsu_t *lsu = (ospf_lsu_t *) (rp->data + sizeof (ospf_header_t));
  u8 *p = lsu->lsas, *end = rp->data + rp->len;
  f64 now = vlib_time_now (vlib_get_main ());
  ospf_lsa_header_t *direct_acks = 0;
  u32 n_lsas, nbr_index = ospf_nbr_index (nbr);
  int from_dr = nbr->addr.as_u32 == oif->dr.as_u32;

  if (nbr->state < OSPF_NSM_EXCHANGE || rp->len < sizeof (ospf_header_t) + sizeof (ospf_lsu_t))
    return;

  n_lsas = clib_net_to_host_u32 (lsu->n_lsas);

  for (u32 i = 0; i < n_lsas; i++)
    {
      ospf_lsa_header_t *h = (ospf_lsa_header_t *) p;
      u32 len, age, scope_area;
      ospf_lsa_t *db, *lsa;
      int cmp;

      if (p + sizeof (ospf_lsa_header_t) > end)
	break;

      len = clib_net_to_host_u16 (h->length);
      if (len < sizeof (ospf_lsa_header_t) || p + len > end)
	break;
      p += len;

      if (ospf_lsa_checksum_ok ((u8 *) h, len) == 0)
	continue;

      /* step 3, no AS-external-LSAs where they are not flooded */
      if (ospf_if_lsa_type_ok (oif, h->type) == 0)
	continue;

      db = ospf_lsa_lookup_hdr (oif, h);
      age = clib_net_to_host_u16 (h->age) & 0x7fff;
      scope_area = ospf_lsa_type_scope (h->type) == OSPF_LSA_SCOPE_AS ? ~0 : area_index;

      /* step 4 */
      if (age >= OSPF_MAX_AGE && db == 0 &&
	  ospf_any_nbr_exchanging (instance_index, scope_area) == 0)
	{
	  vec_add1 (direct_acks, *h);
	  continue;
	}

      cmp = db ? ospf_lsa_cmp (h, db) : 1;

      /* step 5, a new instance */
      if (cmp > 0)
	{
	  int flooded_back;
	  u8 *data = 0;

	  if (db && db->rx_time && now - db->rx_time < OSPF_MIN_LS_ARRIVAL)
	    continue;

	  vec_add (data, h, len);
	  lsa = ospf_lsa_install (instance_index, area_index, ospf_if_index (oif), data);
	  lsa->rx_time = now;
	  flooded_back = ospf_flood (lsa, oif, nbr);

	  /* the neighbor can be gone, e.g. after LoadingDone and a
	   * reorigination which changed the state of others */
	  if (pool_is_free_index (ospf_main.neighbors, nbr_index))
	    break;

	  if (oif->state == OSPF_ISM_BACKUP)
	    {
	      if (from_dr)
		ospf_delayed_ack_add (oif, h);
	    }
	  else if (flooded_back == 0)
	    ospf_delayed_ack_add (oif, h);

	  if (lsa->is_self)
	    ospf_self_lsa_received (lsa);
	  else if (ospf_lsa_is_grace (ospf_lsa_hdr (lsa)))
	    ospf_gr_helper_grace_lsa (oif, lsa);

	  /* a neighbor which did not come back is gone at the end of the
	   * help */
	  if (pool_is_free_index (ospf_main.neighbors, nbr_index))
	    break;

	  continue;
	}

      /* step 6 */
      if (ospf_request_find (nbr, h))
	{
	  ospf_nsm_event (nbr, OSPF_NSM_EV_BAD_LS_REQ);
	  vec_free (direct_acks);
	  return;
	}

      /* step 7, the same instance */
      if (cmp == 0)
	{
	  if (ospf_rxmt_remove (nbr, db))
	    {
	      if (oif->state == OSPF_ISM_BACKUP && from_dr)
		ospf_delayed_ack_add (oif, h);
	    }
	  else
	    vec_add1 (direct_acks, *h);

	  continue;
	}

      /* step 8, ours is more recent */
      if (ospf_lsa_is_maxage (db) && clib_net_to_host_u32 (ospf_lsa_hdr (db)->seq) == OSPF_MAX_SEQ)
	continue;

      ospf_lsu_send_back (nbr, db, now);
    }

  if (vec_len (direct_acks) && pool_is_free_index (ospf_main.neighbors, nbr_index) == 0)
    ospf_lsack_send (oif, nbr, direct_acks);
  vec_free (direct_acks);

  /* more of the requested LSAs can be asked for now */
  if (pool_is_free_index (ospf_main.neighbors, nbr_index) == 0 && vec_len (nbr->requests) &&
      nbr->state >= OSPF_NSM_EXCHANGE)
    ospf_lsr_send (nbr);
}

/* section 13.7 */
void
ospf_lsack_input (ospf_nbr_t *nbr, ospf_rx_packet_t *rp)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  ospf_lsa_header_t *h = (ospf_lsa_header_t *) (rp->data + sizeof (ospf_header_t));
  u32 n = (rp->len - sizeof (ospf_header_t)) / sizeof (ospf_lsa_header_t);

  if (nbr->state < OSPF_NSM_EXCHANGE)
    return;

  for (u32 i = 0; i < n; i++, h++)
    {
      ospf_lsa_t *lsa = ospf_lsa_lookup_hdr (oif, h);
      if (lsa && ospf_lsa_cmp (h, lsa) == 0)
	ospf_rxmt_remove (nbr, lsa);
    }
}

void
ospf_lsu_send_rxmt (ospf_nbr_t *nbr)
{
  ospf_if_t *oif = ospf_nbr_if (nbr);
  f64 now = vlib_time_now (vlib_get_main ());
  u32 max_len = ospf_packet_max_len (oif);
  u8 *pkt = ospf_lsu_start (oif);

  for (u32 i = 0; i < vec_len (nbr->rxmt); i++)
    {
      ospf_lsa_t *lsa = ospf_lsa_get (nbr->rxmt[i]);

      if (ospf_lsu_is_empty (pkt) == 0 && vec_len (pkt) + vec_len (lsa->data) > max_len)
	{
	  ospf_packet_send_to_nbr (nbr, pkt);
	  vec_free (pkt);
	  pkt = ospf_lsu_start (oif);
	}

      ospf_lsu_add (&pkt, oif, lsa, now);
    }

  if (ospf_lsu_is_empty (pkt) == 0)
    ospf_packet_send_to_nbr (nbr, pkt);
  vec_free (pkt);
}
