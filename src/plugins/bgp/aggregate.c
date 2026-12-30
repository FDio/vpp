/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* Aggregates, RFC 4271 section 9.2.2.2: a network which the speaker originates
   while a more specific one has a best path. The packets to it which no more
   specific route takes are dropped, so that they do not go back to a peer with
   a default route. */

#include <bgp/bgp.h>

/* 1 if the network b is in a, or a itself */
int
bgp_prefix_covers (bgp_prefix_t *a, bgp_prefix_t *b)
{
  ip46_address_t addr = b->addr;

  if (a->table_id != b->table_id || a->af != b->af || a->af == BGP_AF_L2VPN_EVPN || a->len > b->len)
    return 0;
  if (a->af == BGP_AF_IP4_UNICAST)
    {
      ip4_address_normalize (&addr.ip4, a->len);
      return addr.ip4.as_u32 == a->addr.ip4.as_u32;
    }
  ip6_address_normalize (&addr.ip6, a->len);
  return ip6_address_is_equal (&addr.ip6, &a->addr.ip6);
}

static int
bgp_aggregate_has (bgp_aggregate_t *g, bgp_prefix_t *pfx)
{
  return pfx->len > g->pfx.len && bgp_prefix_covers (&g->pfx, pfx);
}

static bgp_aggregate_t *
bgp_aggregate_find (bgp_prefix_t *pfx)
{
  bgp_aggregate_t *g;

  vec_foreach (g, bgp_main.aggregates)
    if (memcmp (&g->pfx, pfx, sizeof (*pfx)) == 0)
      return g;
  return 0;
}

static void
bgp_aggregates_schedule (void)
{
  bgp_main.aggregates_changed = 1;
  bgp_kick ();
}

/* the best path of the destination was chosen */
void
bgp_aggregates_dest_update (bgp_dest_t *d)
{
  bgp_main_t *bm = &bgp_main;
  int has_best = d->best != ~0;
  bgp_aggregate_t *g;

  if (vec_len (bm->aggregates) == 0 || d->in_aggregates == has_best)
    return;

  d->in_aggregates = has_best;
  vec_foreach (g, bm->aggregates)
    if (bgp_aggregate_has (g, &d->pfx))
      {
	g->n_routes += has_best ? 1 : -1;
	if (g->is_originated != (g->n_routes != 0))
	  bgp_aggregates_schedule ();
      }
}

/* 1 if the route is not advertised, the aggregate is in its place */
int
bgp_aggregates_suppress (bgp_prefix_t *pfx)
{
  bgp_aggregate_t *g;

  vec_foreach (g, bgp_main.aggregates)
    if (g->summary_only && bgp_aggregate_has (g, pfx))
      return 1;
  return 0;
}

static void
bgp_aggregate_originate (bgp_aggregate_t *g)
{
  bgp_speaker_config_t *cfg = bgp_speaker_config (g->pfx.table_id);
  bgp_attr_t a = {
    .origin = BGP_ORIGIN_IGP,
    .atomic_aggregate = 1,
    .aggregator_as = cfg->confed_id ? cfg->confed_id : cfg->asn,
    .aggregator_addr = cfg->router_id,
  };

  g->is_originated = 1;
  bgp_rib_path_add (&g->pfx, ~0, BGP_LOCAL_PATH_AGGREGATE, bgp_attr_intern (&a));
}

static void
bgp_aggregate_withdraw (bgp_aggregate_t *g)
{
  if (g->is_originated)
    bgp_rib_path_del (&g->pfx, ~0, BGP_LOCAL_PATH_AGGREGATE);
  g->is_originated = 0;
}

void
bgp_aggregates_run (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_aggregate_t *g;

  if (bm->aggregates_changed == 0)
    return;

  bm->aggregates_changed = 0;
  vec_foreach (g, bm->aggregates)
    if (g->n_routes && !g->is_originated)
      bgp_aggregate_originate (g);
    else if (g->n_routes == 0)
      bgp_aggregate_withdraw (g);
}

/* the ASN or the router ID changed */
void
bgp_aggregates_update (void)
{
  bgp_aggregate_t *g;

  vec_foreach (g, bgp_main.aggregates)
    if (g->is_originated)
      bgp_aggregate_originate (g);
}

clib_error_t *
bgp_aggregate_set (u32 table_id, ip_prefix_t *ip, u8 summary_only)
{
  bgp_main_t *bm = &bgp_main;
  bgp_aggregate_t *g;
  bgp_prefix_t pfx;
  bgp_dest_t *d;
  int is_first = vec_len (bm->aggregates) == 0;

  bgp_network_prefix (table_id, ip, &pfx);
  g = bgp_aggregate_find (&pfx);
  if (g == 0)
    {
      vec_add2 (bm->aggregates, g, 1);
      g->pfx = pfx;
      /* the destinations are only counted while there are aggregates */
      pool_foreach (d, bm->dests)
	{
	  if (is_first)
	    d->in_aggregates = d->best != ~0;
	  if (d->in_aggregates && bgp_aggregate_has (g, &d->pfx))
	    g->n_routes++;
	}
      bgp_aggregates_schedule ();
    }

  if (g->summary_only != summary_only)
    {
      g->summary_only = summary_only;
      bgp_rib_readvertise (&pfx);
    }
  return 0;
}

clib_error_t *
bgp_aggregate_del (u32 table_id, ip_prefix_t *ip)
{
  bgp_main_t *bm = &bgp_main;
  bgp_aggregate_t *g;
  bgp_prefix_t pfx;

  bgp_network_prefix (table_id, ip, &pfx);
  g = bgp_aggregate_find (&pfx);
  if (g == 0)
    return clib_error_return (0, "%U is not an aggregate", format_bgp_prefix, &pfx);

  bgp_aggregate_withdraw (g);
  vec_del1 (bm->aggregates, g - bm->aggregates);
  bgp_rib_readvertise (&pfx);
  return 0;
}

/* before the RIB is disabled */
void
bgp_aggregates_del_all (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_aggregate_t *g;

  vec_foreach (g, bm->aggregates)
    bgp_aggregate_withdraw (g);
  vec_free (bm->aggregates);
  bm->aggregates_changed = 0;
}
