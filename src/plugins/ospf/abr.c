/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Area border routers, the area address ranges and the summary-LSAs which
 * describe the networks and the AS boundary routers of one area to the
 * others, RFC 2328 sections 3.5 and 12.4.3. */

#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "abr",
};

typedef struct
{
  ip4_address_t prefix;
  u8 plen;
  u32 cost;
} ospf_summary_t;

int
ospf_area_is_attached (ospf_area_t *area)
{
  u32 *ii;

  vec_foreach (ii, area->if_indices)
    if (ospf_if_get (*ii)->state != OSPF_ISM_DOWN)
      return 1;

  return 0;
}

/* a fully adjacent virtual link goes through the area */
int
ospf_area_is_transit (ospf_area_t *area)
{
  ospf_area_t *backbone;
  u32 *ii;

  if (area->area_id == 0)
    return 0;

  backbone = ospf_area_find (ospf_instance_get (area->instance_index), 0);
  if (backbone == 0)
    return 0;

  vec_foreach (ii, backbone->if_indices)
    {
      ospf_if_t *oif = ospf_if_get (*ii);

      if (oif->type == OSPF_IF_TYPE_VIRTUAL && oif->transit_area_id == area->area_id &&
	  oif->state != OSPF_ISM_DOWN && vec_len (oif->nbr_indices) &&
	  ospf_nbr_is_full (ospf_nbr_get (oif->nbr_indices[0])))
	return 1;
    }

  return 0;
}

void
ospf_abr_update (ospf_instance_t *inst)
{
  u32 n_attached = 0, *ai;
  u8 is_abr;

  vec_foreach (ai, inst->area_indices)
    n_attached += ospf_area_is_attached (ospf_area_get (*ai));

  is_abr = n_attached > 1;
  if (is_abr == inst->is_abr)
    return;

  inst->is_abr = is_abr;
  log_notice ("vrf %u: %s an area border router", inst->table_id, is_abr ? "now" : "no longer");

  /* the B bit of the router-LSAs */
  vec_foreach (ai, inst->area_indices)
    ospf_router_lsa_schedule (ospf_area_get (*ai));
  ospf_spf_schedule (inst - ospf_main.instances);

  /* the P bit of the NSSA-LSAs, the default route into the NSSAs */
  ospf_external_schedule (inst - ospf_main.instances);
}

ospf_area_range_t *
ospf_area_range_find (ospf_area_t *area, ip4_address_t prefix, u8 plen)
{
  ospf_area_range_t *r;

  vec_foreach (r, area->ranges)
    if (r->prefix.as_u32 == prefix.as_u32 && r->plen == plen)
      return r;

  return 0;
}

/* the most specific range of the area which contains the network */
static ospf_area_range_t *
ospf_area_range_lookup (ospf_area_t *area, ospf_route_t *route)
{
  ospf_area_range_t *r, *best = 0;

  vec_foreach (r, area->ranges)
    if (route->plen >= r->plen &&
	(route->prefix.as_u32 & ospf_plen_to_mask (r->plen)) == r->prefix.as_u32 &&
	(best == 0 || r->plen > best->plen))
      best = r;

  return best;
}

/* a range is active if an intra-area route of its area is in it, its cost
 * is the largest one of these */
void
ospf_area_ranges_update (ospf_instance_t *inst, ospf_route_t *routes)
{
  ospf_area_range_t *range;
  ospf_route_t *r;
  u32 *ai;

  vec_foreach (ai, inst->area_indices)
    vec_foreach (range, ospf_area_get (*ai)->ranges)
      {
	range->active = 0;
	range->max_cost = 0;
      }

  vec_foreach (r, routes)
    {
      ospf_area_t *area;

      if (r->path_type != OSPF_PATH_INTRA_AREA)
	continue;

      area = ospf_area_find (inst, r->area_id);
      range = area ? ospf_area_range_lookup (area, r) : 0;
      if (range == 0)
	continue;

      range->active = 1;
      range->max_cost = clib_max (range->max_cost, r->cost);
    }
}

static void
ospf_summary_add (ospf_summary_t **s, ip4_address_t prefix, u8 plen, u32 cost)
{
  vec_add1 (*s, ((ospf_summary_t) {
		  .prefix = prefix,
		  .plen = plen,
		  .cost = cost,
		}));
}

/* the shorter masks first, so that a network keeps its address as the link
 * state id when one with a longer mask comes, the cheapest first */
static int
ospf_summary_cmp (void *a, void *b)
{
  ospf_summary_t *x = a, *y = b;
  u32 px = clib_net_to_host_u32 (x->prefix.as_u32), py = clib_net_to_host_u32 (y->prefix.as_u32);

  if (x->plen != y->plen)
    return x->plen < y->plen ? -1 : 1;
  if (px != py)
    return px < py ? -1 : 1;
  return (x->cost > y->cost) - (x->cost < y->cost);
}

static int
ospf_nexthops_go_through (ospf_nexthop_t *nexthops, ospf_area_t *area)
{
  ospf_nexthop_t *nh;

  vec_foreach (nh, nexthops)
    {
      ospf_if_t *oif = ospf_if_get_by_sw_if_index (nh->sw_if_index);
      if (oif && oif->area_index == area - ospf_main.areas)
	return 1;
    }

  return 0;
}

/* the networks area B gets summary-LSAs for, section 12.4.3 */
static ospf_summary_t *
ospf_abr_summaries (ospf_instance_t *inst, ospf_area_t *b, ospf_summary_t *s)
{
  ip4_address_t zero = {};
  ospf_area_range_t *range;
  ospf_route_t *r;
  int transit = ospf_area_is_transit (b);
  u32 *ai;

  vec_reset_length (s);
  if (inst->is_abr == 0 || ospf_area_is_attached (b) == 0)
    return s;

  /* RFC 3101 section 2.3, an NSSA gets the default route only if it gets
   * no other summary-LSAs */
  if (b->stub || (b->nssa && b->no_summary))
    ospf_summary_add (&s, zero, 0, b->default_cost);

  if ((b->stub || b->nssa) && b->no_summary)
    return s;

  /* the inter-area routes come from the backbone, they go to the other
   * areas, the intra-area routes go to all areas but their own, no route
   * goes back to the area of its next hops */
  vec_foreach (r, inst->routes)
    {
      ospf_area_t *a;

      if (r->path_type > OSPF_PATH_INTER_AREA || r->cost >= OSPF_LS_INFINITY ||
	  r->area_id == b->area_id || ospf_nexthops_go_through (r->nexthops, b))
	continue;

      /* the networks of the backbone go into a transit area as they are */
      a = ospf_area_find (inst, r->area_id);
      if (r->path_type == OSPF_PATH_INTRA_AREA && a && (a->area_id != 0 || transit == 0) &&
	  ospf_area_range_lookup (a, r))
	continue;

      ospf_summary_add (&s, r->prefix, r->plen, r->cost);
    }

  /* the ranges stand for the networks in them */
  vec_foreach (ai, inst->area_indices)
    {
      ospf_area_t *a = ospf_area_get (*ai);

      if (a == b || (a->area_id == 0 && transit))
	continue;

      vec_foreach (range, a->ranges)
	if (range->active && range->not_advertise == 0)
	  ospf_summary_add (&s, range->prefix, range->plen,
			    range->cost ? range->cost : range->max_cost);
    }

  return s;
}

/* the AS boundary routers area B gets ASBR-summary-LSAs for, none in a
 * stub area or an NSSA, they go the way of the routes */
static ospf_summary_t *
ospf_abr_asbr_summaries (ospf_instance_t *inst, ospf_area_t *b, ospf_summary_t *s)
{
  ospf_asbr_route_t *a;

  vec_reset_length (s);
  if (inst->is_abr == 0 || ospf_area_is_attached (b) == 0 || ospf_area_is_external (b) == 0)
    return s;

  vec_foreach (a, inst->asbrs)
    if (a->cost < OSPF_LS_INFINITY && a->area_id != b->area_id &&
	ospf_nexthops_go_through (a->nexthops, b) == 0)
      ospf_summary_add (&s, a->router_id, 32, a->cost);

  return s;
}

/* originates the LSAs of the type into area B and flushes the ones which
 * are not needed any more, the time until one of them can go is in wait */
static void
ospf_abr_originate_type (ospf_area_t *b, u8 type, ospf_summary_t *want, f64 *wait)
{
  ospf_summary_t *w;
  u32 *flush = 0, *li;
  uword *ls_ids = 0;

  vec_sort_with_function (want, ospf_summary_cmp);

  vec_foreach (w, want)
    {
      u32 mask = ospf_plen_to_mask (w->plen);
      ip4_address_t ls_id = w->prefix;
      f64 t;

      /* the same destination from several areas, the cheapest one */
      if (w > want && w[-1].prefix.as_u32 == w->prefix.as_u32 && w[-1].plen == w->plen)
	continue;

      /* appendix E, the network with the longer mask gets the host bits
       * set in its link state id */
      if (hash_get (ls_ids, ls_id.as_u32))
	ls_id.as_u32 |= ~mask;
      if (hash_get (ls_ids, ls_id.as_u32))
	continue;
      hash_set (ls_ids, ls_id.as_u32, 1);

      /* an ASBR-summary-LSA has no mask */
      if (type == OSPF_LSA_ASBR_SUMMARY)
	mask = 0;

      t = ospf_summary_lsa_originate (b, type, ls_id, mask, w->cost);
      if (t > 0 && (*wait == 0 || t < *wait))
	*wait = t;
    }

  vec_foreach (li, b->lsa_indices)
    {
      ospf_lsa_t *lsa = ospf_lsa_get (*li);
      ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);

      if (lsa->is_self && h->type == type && ospf_lsa_is_maxage (lsa) == 0 &&
	  hash_get (ls_ids, h->ls_id.as_u32) == 0)
	vec_add1 (flush, *li);
    }

  vec_foreach (li, flush)
    ospf_lsa_flush (ospf_lsa_get (*li));
  vec_free (flush);
  hash_free (ls_ids);
}

/* originates the summary-LSAs and ASBR-summary-LSAs of all areas, returns
 * the time until the next calculation if one of them has to wait for
 * MinLSInterval */
f64
ospf_abr_originate (ospf_instance_t *inst)
{
  ospf_summary_t *want = 0;
  f64 wait = 0;
  u32 *ai;

  vec_foreach (ai, inst->area_indices)
    {
      ospf_area_t *b = ospf_area_get (*ai);

      want = ospf_abr_summaries (inst, b, want);
      ospf_abr_originate_type (b, OSPF_LSA_SUMMARY, want, &wait);
      want = ospf_abr_asbr_summaries (inst, b, want);
      ospf_abr_originate_type (b, OSPF_LSA_ASBR_SUMMARY, want, &wait);
    }

  vec_free (want);
  return wait;
}
