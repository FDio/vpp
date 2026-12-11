/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Origination of LSAs, RFC 2328 sections 12.4 and 13.4. */

#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "originate",
};

/* installs and floods a new instance of one of our LSAs, data is the whole
 * LSA, its header is filled here, or flushes the current one if data is 0.
 * Takes data, returns 1 if a new instance was originated. */
static int
ospf_lsa_originate (u32 instance_index, u32 area_index, u8 type, ip4_address_t ls_id, u8 *data,
		    int force)
{
  ospf_instance_t *inst = ospf_instance_get (instance_index);
  ospf_lsa_t *db =
    ospf_lsa_lookup (instance_index, area_index, type, ls_id.as_u32, inst->router_id.as_u32);
  u32 seq = OSPF_INITIAL_SEQ, len = vec_len (data), hlen = sizeof (ospf_lsa_header_t);
  ospf_lsa_header_t *h = (ospf_lsa_header_t *) data;
  ospf_options_t options = {};
  ospf_lsa_t *lsa;

  /* section 12.1.2, no E option in a stub area */
  options.e = area_index == ~0 || ospf_area_is_external (ospf_area_get (area_index));

  /* RFC 3101 section 2.4, the P bit asks the NSSA border routers to
   * translate, one of them originates the AS-external-LSAs itself */
  options.np = type == OSPF_LSA_NSSA && inst->is_abr == 0;

  if (data == 0)
    {
      if (db && ospf_lsa_is_maxage (db) == 0)
	ospf_lsa_flush (db);
      return 0;
    }

  if (db)
    {
      int maxage = ospf_lsa_is_maxage (db);

      if (force == 0 && maxage == 0 && vec_len (db->data) == len &&
	  ospf_lsa_hdr (db)->options.as_u8 == options.as_u8 &&
	  memcmp (db->data + hlen, data + hlen, len - hlen) == 0)
	{
	  vec_free (data);
	  return 0;
	}

      /* section 12.1.6, the sequence number wraps after a flush */
      if (clib_net_to_host_u32 (ospf_lsa_hdr (db)->seq) == OSPF_MAX_SEQ)
	{
	  if (maxage == 0)
	    ospf_lsa_flush (db);
	  vec_free (data);
	  return 0;
	}

      seq = clib_net_to_host_u32 (ospf_lsa_hdr (db)->seq) + 1;
    }

  *h = (ospf_lsa_header_t) {
    .options = options,
    .type = type,
    .ls_id = ls_id,
    .adv_router = inst->router_id,
    .seq = clib_host_to_net_u32 (seq),
    .length = clib_host_to_net_u16 (len),
  };
  ospf_lsa_checksum (data, len);

  lsa = ospf_lsa_install (instance_index, area_index, ~0, data);
  ospf_flood (lsa, 0, 0);
  log_debug ("originated %U", format_ospf_lsa_header, ospf_lsa_hdr (lsa));
  return 1;
}

static void
ospf_router_link_add (u8 **body, ospf_link_type_t type, u32 link_id, u32 link_data, u16 metric)
{
  ospf_router_link_t *l = ospf_pkt_add (body, sizeof (ospf_router_link_t));

  *l = (ospf_router_link_t) {
    .link_id.as_u32 = link_id,
    .link_data.as_u32 = link_data,
    .type = type,
    .metric = clib_host_to_net_u16 (metric),
  };
}

static int
ospf_if_has_full_nbr (ospf_if_t *oif, ip4_address_t *addr)
{
  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

      if (ospf_nbr_is_full (nbr) && (addr == 0 || addr->as_u32 == nbr->addr.as_u32))
	return 1;
    }

  return 0;
}

/* section 12.4.1 */
static void
ospf_router_lsa_if_links (ospf_if_t *oif, u8 **body)
{
  u32 mask = ospf_plen_to_mask (oif->plen), net = oif->addr.as_u32 & mask;
  ip_lookup_main_t *lm = &ip4_main.lookup_main;
  ip_interface_address_t *ia;

  /* section 12.4.1.3 */
  if (oif->type == OSPF_IF_TYPE_VIRTUAL)
    {
      if (ospf_if_has_full_nbr (oif, 0))
	ospf_router_link_add (body, OSPF_LINK_VIRTUAL, oif->vlink_peer.as_u32, oif->addr.as_u32,
			      oif->cost);

      return;
    }

  if (oif->passive)
    ospf_router_link_add (body, OSPF_LINK_STUB, net, mask, oif->cost);
  else if (oif->type == OSPF_IF_TYPE_P2P)
    {
      for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
	{
	  ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

	  if (ospf_nbr_is_full (nbr))
	    ospf_router_link_add (body, OSPF_LINK_P2P, nbr->router_id.as_u32, oif->addr.as_u32,
				  oif->cost);
	}

      ospf_router_link_add (body, OSPF_LINK_STUB, net, mask, oif->cost);
    }
  else if (oif->type == OSPF_IF_TYPE_P2MP)
    {
      /* section 12.4.1.4, a link to each neighbor and the address of the
       * interface, the network itself is not described */
      for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
	{
	  ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

	  if (ospf_nbr_is_full (nbr))
	    ospf_router_link_add (body, OSPF_LINK_P2P, nbr->router_id.as_u32, oif->addr.as_u32,
				  oif->cost);
	}

      ospf_router_link_add (body, OSPF_LINK_STUB, oif->addr.as_u32, ~0, 0);
    }
  else if (oif->state != OSPF_ISM_WAITING &&
	   ((ospf_if_is_dr (oif) && ospf_if_has_full_nbr (oif, 0)) ||
	    ospf_if_has_full_nbr (oif, &oif->dr)))
    ospf_router_link_add (body, OSPF_LINK_TRANSIT, oif->dr.as_u32, oif->addr.as_u32, oif->cost);
  else
    ospf_router_link_add (body, OSPF_LINK_STUB, net, mask, oif->cost);

  /* the other addresses of the interface are stub networks */
  foreach_ip_interface_address (lm, ia, oif->sw_if_index, 0, ({
				  ip4_address_t *a = ip_interface_address_get_address (lm, ia);
				  u32 m = ospf_plen_to_mask (ia->address_length);

				  if (a->as_u32 != oif->addr.as_u32)
				    ospf_router_link_add (body, OSPF_LINK_STUB, a->as_u32 & m, m,
							  oif->cost);
				}));
}

static u8 *
ospf_router_lsa_build (ospf_area_t *area)
{
  ospf_router_lsa_t *r;
  u8 *body = 0;
  u32 n_links;

  ospf_pkt_add (&body, sizeof (ospf_router_lsa_t));

  for (u32 i = 0; i < vec_len (area->if_indices); i++)
    {
      ospf_if_t *oif = ospf_if_get (area->if_indices[i]);

      if (oif->state != OSPF_ISM_DOWN)
	ospf_router_lsa_if_links (oif, &body);
    }

  /* coverity[overflow_assign] - the body starts with the fixed part */
  n_links = (vec_len (body) - sizeof (ospf_router_lsa_t)) / sizeof (ospf_router_link_t);
  r = (ospf_router_lsa_t *) body;
  r->flags.b = ospf_instance_get (area->instance_index)->is_abr;
  r->flags.e = ospf_instance_get (area->instance_index)->is_asbr;
  r->flags.v = ospf_area_is_transit (area);
  r->flags.nt = r->flags.b && area->nssa && area->nssa_translate == OSPF_NSSA_TRANSLATE_ALWAYS;
  r->n_links = clib_host_to_net_u16 (n_links);
  return body;
}

static void
ospf_router_lsa_originate_i (ospf_area_t *area, int force)
{
  ospf_main_t *om = &ospf_main;
  ospf_instance_t *inst = ospf_instance_get (area->instance_index);
  u8 *data = ospf_router_lsa_build (area);

  if (ospf_lsa_originate (area->instance_index, area - om->areas, OSPF_LSA_ROUTER, inst->router_id,
			  data, force))
    area->router_lsa_time = vlib_time_now (vlib_get_main ());
}

void
ospf_router_lsa_originate (ospf_area_t *area)
{
  ospf_router_lsa_originate_i (area, 0);
}

/* section 12.4, MinLSInterval apart */
void
ospf_router_lsa_schedule (ospf_area_t *area)
{
  f64 now = vlib_time_now (vlib_get_main ());
  f64 delay = area->router_lsa_time + OSPF_MIN_LS_INTERVAL - now;

  if (area->router_lsa_timer != ~0)
    return;

  ospf_timer_start (&area->router_lsa_timer, OSPF_TIMER_AREA_ROUTER_LSA, area - ospf_main.areas,
		    clib_max (delay, 0));
}

/* section 12.4.2 */
static u8 *
ospf_network_lsa_build (ospf_if_t *oif)
{
  ospf_network_lsa_t *n;
  ip4_address_t *a;
  u8 *body = 0;

  if (oif->state != OSPF_ISM_DR || ospf_if_has_full_nbr (oif, 0) == 0)
    return 0;

  n = ospf_pkt_add (&body, sizeof (ospf_network_lsa_t));
  n->mask.as_u32 = ospf_plen_to_mask (oif->plen);

  a = ospf_pkt_add (&body, sizeof (ip4_address_t));
  *a = ospf_if_instance (oif)->router_id;

  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

      if (ospf_nbr_is_full (nbr) == 0)
	continue;
      a = ospf_pkt_add (&body, sizeof (ip4_address_t));
      *a = nbr->router_id;
    }

  return body;
}

static void
ospf_network_lsa_originate_i (ospf_if_t *oif, int force)
{
  u8 *data = ospf_network_lsa_build (oif);

  if (ospf_lsa_originate (oif->instance_index, oif->area_index, OSPF_LSA_NETWORK, oif->addr, data,
			  force))
    oif->network_lsa_time = vlib_time_now (vlib_get_main ());
}

void
ospf_network_lsa_originate (ospf_if_t *oif)
{
  ospf_network_lsa_originate_i (oif, 0);
}

void
ospf_network_lsa_schedule (ospf_if_t *oif)
{
  f64 now = vlib_time_now (vlib_get_main ());
  f64 delay = oif->network_lsa_time + OSPF_MIN_LS_INTERVAL - now;

  if (oif->timers[OSPF_IF_TIMER_NETWORK_LSA] != ~0)
    return;

  ospf_timer_start (&oif->timers[OSPF_IF_TIMER_NETWORK_LSA], OSPF_TIMER_IF_NETWORK_LSA,
		    ospf_if_index (oif), clib_max (delay, 0));
}

static ospf_if_t *
ospf_if_find_by_addr (u32 instance_index, ip4_address_t addr)
{
  ospf_main_t *om = &ospf_main;
  ospf_if_t *oif;

  pool_foreach (oif, om->interfaces)
    if (oif->instance_index == instance_index && oif->state != OSPF_ISM_DOWN &&
	oif->type != OSPF_IF_TYPE_VIRTUAL && oif->addr.as_u32 == addr.as_u32)
      return oif;

  return 0;
}

/* a new instance of one of our LSAs, or the flush of one which we do not
 * originate any more, section 13.4 */
static void
ospf_lsa_reoriginate (ospf_lsa_t *lsa)
{
  ospf_instance_t *inst = ospf_instance_get (lsa->instance_index);
  ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);
  ospf_if_t *oif;

  if (h->adv_router.as_u32 == inst->router_id.as_u32)
    switch (h->type)
      {
      case OSPF_LSA_ROUTER:
	if (h->ls_id.as_u32 == inst->router_id.as_u32)
	  {
	    ospf_router_lsa_originate_i (ospf_area_get (lsa->area_index), 1);
	    return;
	  }

	break;

      case OSPF_LSA_NETWORK:
	oif = ospf_if_find_by_addr (lsa->instance_index, h->ls_id);
	if (oif && oif->area_index == lsa->area_index)
	  {
	    ospf_network_lsa_originate_i (oif, 1);
	    return;
	  }

	break;

      case OSPF_LSA_SUMMARY:
      case OSPF_LSA_ASBR_SUMMARY:
      case OSPF_LSA_EXTERNAL:
      case OSPF_LSA_NSSA:
	/* the next routing table calculation, or walk of the FIB, finds
	 * out if it is still needed and what it says */
	if (ospf_lsa_is_maxage (lsa) == 0)
	  {
	    ospf_lsa_originate (lsa->instance_index, lsa->area_index, h->type, h->ls_id,
				vec_dup (lsa->data), 1);
	    return;
	  }

	break;

      default:
	break;
      }

  if (ospf_lsa_is_maxage (lsa) == 0)
    ospf_lsa_flush (lsa);
}

void
ospf_lsa_refresh (ospf_lsa_t *lsa)
{
  ospf_lsa_reoriginate (lsa);
}

void
ospf_self_lsa_received (ospf_lsa_t *lsa)
{
  log_debug ("received our own %U", format_ospf_lsa_header, ospf_lsa_hdr (lsa));
  ospf_lsa_reoriginate (lsa);
}

/* a new instance of an LSA with other content comes MinLSInterval after
 * the last one, returns the time until then if it has to wait, 0 if it
 * was originated */
static f64
ospf_lsa_originate_paced (u32 instance_index, u32 area_index, u8 type, ip4_address_t ls_id,
			  u8 *data)
{
  ospf_instance_t *inst = ospf_instance_get (instance_index);
  ospf_lsa_t *db =
    ospf_lsa_lookup (instance_index, area_index, type, ls_id.as_u32, inst->router_id.as_u32);
  f64 wait = 0, now = vlib_time_now (vlib_get_main ());
  u32 hlen = sizeof (ospf_lsa_header_t);

  /* coverity[overrun-buffer-arg] - an LSA is never shorter than its header */
  if (db && ospf_lsa_is_maxage (db) == 0 && db->install_time + OSPF_MIN_LS_INTERVAL > now &&
      (vec_len (db->data) != vec_len (data) ||
       memcmp (db->data + hlen, data + hlen, vec_len (data) - hlen)))
    wait = db->install_time + OSPF_MIN_LS_INTERVAL - now;

  if (wait > 0)
    vec_free (data);
  else
    ospf_lsa_originate (instance_index, area_index, type, ls_id, data, 0);

  return wait;
}

/* a summary-LSA of a network outside of the area, or an ASBR-summary-LSA of
 * an AS boundary router outside of it, section 12.4.3 */
f64
ospf_summary_lsa_originate (ospf_area_t *area, u8 type, ip4_address_t ls_id, u32 mask, u32 cost)
{
  ospf_summary_lsa_t *s;
  u8 *data = 0;

  s = ospf_pkt_add (&data, sizeof (ospf_summary_lsa_t));
  s->mask.as_u32 = mask;
  s->metric = clib_host_to_net_u32 (cost);

  return ospf_lsa_originate_paced (area->instance_index, area - ospf_main.areas, type, ls_id, data);
}

/* section 12.4.4, an AS-external-LSA, or an NSSA-LSA of RFC 3101 if the
 * area is given, which has the same format */
f64
ospf_external_lsa_originate (u32 instance_index, u32 area_index, ip4_address_t ls_id, u32 mask,
			     ospf_external_t *e)
{
  u8 type = area_index == ~0 ? OSPF_LSA_EXTERNAL : OSPF_LSA_NSSA;
  ospf_external_lsa_t *x;
  u8 *data = 0;

  x = ospf_pkt_add (&data, sizeof (ospf_external_lsa_t));
  x->mask.as_u32 = mask;
  x->metric = clib_host_to_net_u32 ((e->type2 ? OSPF_EXTERNAL_E_BIT : 0) | e->metric);
  x->forwarding_address = e->forwarding_address;
  x->tag = clib_host_to_net_u32 (e->tag);

  return ospf_lsa_originate_paced (instance_index, area_index, type, ls_id, data);
}
