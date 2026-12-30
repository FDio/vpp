/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* VPP stops when an allocation fails, so the routes of the peers are refused
   before the main heap is full, and the tunnels of EVPN are not created. Only
   new paths are refused, one which is there can always change. The peers send
   the refused ones again after a ROUTE-REFRESH once there is room. */

#include <vlib/vlib.h>
#include <vlib/stats/stats.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_table.h>
#include <bgp/bgp.h>
#include <bgp/evpn.h>

/* seconds between two looks at the heap, two messages about refused routes and
   two requests for them */
#define BGP_LIMITS_SAMPLE_INTERVAL  5
#define BGP_LIMITS_LOG_INTERVAL	    10
#define BGP_LIMITS_REFRESH_INTERVAL 30
/* which doubles up to this one while they are refused again */
#define BGP_LIMITS_REFRESH_INTERVAL_MAX 3600

/* What a route takes in the FIB, apart from the growing tables */
#define BGP_LIMITS_FIB_ROUTE_SIZE 512

/* The heap is looked at after so many new routes as well, so that they do not
   use the reserve up before. More than what a route takes. */
#define BGP_LIMITS_ROUTE_SIZE  4096
#define BGP_LIMITS_MIN_SAMPLES 1024
#define BGP_LIMITS_MAX_SAMPLES (64 << 10)

/* 64 MB, or an eighth of a small heap */
u64
bgp_limits_default_min_free (void)
{
  return clib_min (64ULL << 20, clib_mem_get_heap_size (clib_mem_get_heap ()) / 8);
}

/* there is room again once the number is below 90 % of the maximum */
static int
bgp_limit_has_room (u32 n, u32 max)
{
  return max == 0 || (u64) n * 10 < (u64) max * 9;
}

static u64
bgp_limits_vni_key (u32 table_id, u32 vni)
{
  return (u64) table_id << 32 | vni;
}

static bgp_vni_count_t *
bgp_limits_vni_find (u32 table_id, u32 vni)
{
  bgp_limits_main_t *lm = &bgp_main.limits;
  uword *p = hash_get (lm->vni_by_key, bgp_limits_vni_key (table_id, vni));

  return p ? pool_elt_at_index (lm->vnis, p[0]) : 0;
}

/* Memory which the next n routes may need at once in a table. A vector or pool
   gets half as much again once it is full, or a hash twice as much, maybe a few
   times for so many routes, and the old memory is freed after that. */
static uword
bgp_limits_table_grows (uword n_elts, uword n, uword n_max, uword elt_size)
{
  return n_elts + n > n_max ? clib_max (n_elts + n, n_max) * elt_size / 2 * 3 + 4096 : 0;
}

#define bgp_limits_vec_grows(v, n)                                                                 \
  bgp_limits_table_grows (vec_len (v), n, vec_max_len (v), sizeof ((v)[0]))
#define bgp_limits_pool_grows(p, n)                                                                \
  bgp_limits_table_grows (pool_elts (p), n, pool_elts (p) + pool_free_elts (p), sizeof ((p)[0]))

static uword
bgp_limits_hash_grows (uword *h, u32 n)
{
  uword n_max = h ? hash_capacity (h) : 0, n_elts = (h ? hash_elts (h) : 0) + n;

  return 4 * n_elts > 3 * n_max ? 2 * max_pow2 (n_elts / 3 * 4) * sizeof (hash_pair_t) + 4096 : 0;
}

/* 1 if the blocks fit into the heap all at once, its free memory may be in
   pieces which are too small for them */
static int
bgp_limits_heap_fits (clib_mem_heap_t *heap, uword *sizes)
{
  void **blocks = 0, **b;
  uword *size;
  int fits = 1;

  vec_foreach (size, sizes)
    {
      void *p = clib_mem_heap_alloc_or_null (heap, *size);

      if (p == 0)
	{
	  fits = 0;
	  break;
	}
      vec_add1 (blocks, p);
    }
  vec_foreach (b, blocks)
    clib_mem_heap_free (heap, *b);
  vec_free (blocks);
  return fits;
}

/* what the tables of the main heap need for the next n routes */
static uword *
bgp_limits_main_heap_grows (u32 n)
{
  fib_prefix_t default_route = { .fp_proto = FIB_PROTOCOL_IP4 };
  fib_node_index_t fei = fib_table_lookup_exact_match (0, &default_route);
  bgp_main_t *bm = &bgp_main;
  uword *sizes = 0, size;
  bgp_group_t *g;

#define _(e)                                                                                       \
  if ((size = (e)))                                                                                \
    vec_add1 (sizes, size);

  _ (bgp_limits_pool_grows (bm->dests, n));
  _ (bgp_limits_pool_grows (bm->attrs, n));
  _ (bgp_limits_hash_grows (bm->attr_by_key, n));
  _ (bgp_limits_vec_grows (bm->dest_queue, n));
  pool_foreach (g, bm->groups)
    for (int af = 0; af < BGP_N_AFS; af++)
      {
	_ (bgp_limits_hash_grows (g->adj_out[af], n));
	_ (bgp_limits_hash_grows (g->pending[af], n));
      }

  /* The FIB, a route has an entry and a load-balance there. The pool of the
     entries starts at the one with index 0. */
  _ (bgp_limits_pool_grows (load_balance_pool, n));
  if (fei != FIB_NODE_INDEX_INVALID)
    {
      fib_entry_t *entries = fib_entry_get (fei) - fei;

      _ (bgp_limits_pool_grows (entries, n));
    }
  /* its hash of the IPv4 prefixes, of 16 bytes each, as if it always grows */
  _ (2 * sizeof (hash_pair_t) * max_pow2 (pool_elts (load_balance_pool) + n));
#undef _
  return sizes;
}

/* the counters of the load-balances are in the heap of the stats segment */
static uword *
bgp_limits_stats_heap_grows (u32 n)
{
  vlib_combined_counter_main_t *cms[] = { &load_balance_main.lbm_to_counters,
					  &load_balance_main.lbm_via_counters };
  uword *sizes = 0, size;
  vlib_counter_t **c;

  for (int i = 0; i < ARRAY_LEN (cms); i++)
    vec_foreach (c, cms[i]->counters)
      {
	size = bgp_limits_table_grows (pool_elts (load_balance_pool), n, vec_max_len (*c),
				       sizeof (vlib_counter_t));
	if (size)
	  vec_add1 (sizes, size);
      }
  return sizes;
}

static u64
bgp_limits_heap_free (clib_mem_heap_t *heap)
{
  uword size = clib_mem_get_heap_size (heap);
  clib_mem_usage_t usage;

  clib_mem_get_heap_usage (heap, &usage);
  return size > usage.bytes_used ? size - usage.bytes_used : 0;
}

static void
bgp_limits_sample (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_limits_main_t *lm = &bm->limits;
  clib_mem_heap_t *heap = clib_mem_get_heap ();
  /* accepted, but not in the FIB yet */
  u32 n_queued = vec_len (bm->dest_queue) - bm->dest_queue_next;
  u64 min_free = lm->cfg.min_free_memory;
  u64 need = min_free + (u64) n_queued * BGP_LIMITS_FIB_ROUTE_SIZE;
  uword *sizes, *size;
  char *reason = 0;

  lm->mem_free = bgp_limits_heap_free (heap);
  lm->n_new = 0;
  lm->sample_routes = BGP_LIMITS_MIN_SAMPLES;
  if (min_free == 0)
    {
      lm->mem_low = 0;
      return;
    }
  if (lm->mem_free > need)
    lm->sample_routes = clib_clamp ((lm->mem_free - need) / BGP_LIMITS_ROUTE_SIZE / 2,
				    BGP_LIMITS_MIN_SAMPLES, BGP_LIMITS_MAX_SAMPLES);

  sizes = bgp_limits_main_heap_grows (n_queued + lm->sample_routes);
  vec_foreach (size, sizes)
    need += *size;
  /* it does not go back and forth around the limit */
  if (lm->mem_low)
    need += need / 8;
  if (lm->mem_free < need)
    reason = "the main heap is almost full";
  else if (!bgp_limits_heap_fits (heap, sizes))
    reason = "the free memory of the main heap is in small pieces";
  vec_free (sizes);

  if (reason == 0)
    {
      sizes = bgp_limits_stats_heap_grows (n_queued + lm->sample_routes);
      if (!bgp_limits_heap_fits (vlib_stats_get_segment ()->heap, sizes))
	reason = "the stats segment has no memory for their counters, see the size of statseg";
      vec_free (sizes);
    }

  if (reason && !lm->mem_low)
    bgp_log_warn ("new routes and tunnels are refused, %s, %U of the main heap are free, "
		  "%U are needed",
		  reason, format_memory_size, (uword) lm->mem_free, format_memory_size,
		  (uword) need);
  else if (lm->mem_low && reason == 0)
    bgp_log_notice ("%U of the main heap are free, new routes are accepted again",
		    format_memory_size, (uword) lm->mem_free);
  lm->mem_low = reason != 0;
}

/* 1 if the new path of a peer may be added */
int
bgp_limits_admit (bgp_prefix_t *pfx, u32 peer_index, bgp_attr_t *a)
{
  bgp_limits_main_t *lm = &bgp_main.limits;
  u32 vni = bgp_evpn_route_vni (pfx, a), max = lm->cfg.max_routes[pfx->af];
  bgp_peer_t *p = bgp_peer_get (peer_index);
  bgp_vni_count_t *c;
  char *reason;
  f64 now;

  /* only the timer looks if there is memory again */
  if (!lm->mem_low && ++lm->n_new > lm->sample_routes)
    bgp_limits_sample ();

  if (max && lm->n_routes[pfx->af] >= max)
    {
      reason = "the maximum of the family is reached";
      lm->refused_afs |= 1 << pfx->af;
    }
  else if (vni && lm->cfg.max_routes_per_vni && (c = bgp_limits_vni_find (pfx->table_id, vni)) &&
	   c->n_routes >= lm->cfg.max_routes_per_vni)
    {
      reason = "the maximum of the VNI is reached";
      c->is_refused = 1;
      c->n_refused++;
    }
  else if (lm->mem_low)
    {
      reason = "the memory is low";
      lm->refused_afs |= 1 << pfx->af;
    }
  else
    return 1;

  lm->n_refused[pfx->af]++;
  p->n_refused++;
  now = vlib_time_now (vlib_get_main ());
  if (now >= lm->log_at)
    {
      lm->log_at = now + BGP_LIMITS_LOG_INTERVAL;
      bgp_log_warn ("peer %U: route %U refused, %s, %lu of %U so far", format_bgp_peer, p,
		    format_bgp_prefix, pfx, reason, lm->n_refused[pfx->af], format_bgp_afs,
		    1 << pfx->af);
      bgp_api_route_refused_event (p, pfx, reason);
    }
  return 0;
}

/* a path of a peer is there, or goes away with -1 */
void
bgp_limits_count (bgp_prefix_t *pfx, bgp_attr_t *a, int n)
{
  bgp_limits_main_t *lm = &bgp_main.limits;
  u32 vni = bgp_evpn_route_vni (pfx, a);
  bgp_vni_count_t *c;

  lm->n_routes[pfx->af] += n;
  if (vni == 0)
    return;

  c = bgp_limits_vni_find (pfx->table_id, vni);
  if (c == 0)
    {
      pool_get_zero (lm->vnis, c);
      c->table_id = pfx->table_id;
      c->vni = vni;
      hash_set (lm->vni_by_key, bgp_limits_vni_key (c->table_id, vni), c - lm->vnis);
    }

  c->n_routes += n;
  if (c->is_refused && bgp_limit_has_room (c->n_routes, lm->cfg.max_routes_per_vni))
    {
      c->is_refused = 0;
      lm->refresh_afs |= 1 << BGP_AF_L2VPN_EVPN;
    }
  if (c->n_routes == 0)
    {
      hash_unset (lm->vni_by_key, bgp_limits_vni_key (c->table_id, vni));
      pool_put (lm->vnis, c);
    }
}

/* 1 if EVPN may have another tunnel */
int
bgp_limits_tunnel_admit (u32 n_tunnels, char **reason)
{
  bgp_limits_main_t *lm = &bgp_main.limits;

  *reason = 0;
  if (lm->cfg.max_tunnels && n_tunnels >= lm->cfg.max_tunnels)
    *reason = "the maximum number of tunnels is reached";
  else if (lm->mem_low)
    *reason = "the memory is low";
  return *reason == 0;
}

/* returns when it runs next, 0 if there are no peers */
f64
bgp_limits_run (f64 now)
{
  bgp_main_t *bm = &bgp_main;
  bgp_limits_main_t *lm = &bm->limits;
  bgp_conn_t *c;

  if (pool_elts (bm->peers) == 0)
    return 0;

  if (now >= lm->sample_at)
    {
      bgp_limits_sample ();
      lm->sample_at = now + BGP_LIMITS_SAMPLE_INTERVAL;
    }

  if (lm->mem_low)
    return lm->sample_at;

  if (lm->import_refused)
    {
      lm->import_refused = 0;
      bgp_rib_queue_all ();
    }

  for (int af = 0; af < BGP_N_AFS; af++)
    if (lm->refused_afs & 1 << af && bgp_limit_has_room (lm->n_routes[af], lm->cfg.max_routes[af]))
      {
	lm->refused_afs &= ~(1 << af);
	lm->refresh_afs |= 1 << af;
      }

  if (now < lm->refresh_at)
    return lm->refresh_afs ? clib_min (lm->sample_at, lm->refresh_at) : lm->sample_at;
  if (lm->refresh_afs == 0)
    {
      lm->refresh_interval = BGP_LIMITS_REFRESH_INTERVAL;
      return lm->sample_at;
    }

  pool_foreach (c, bm->conns)
    if (c->state == BGP_STATE_ESTABLISHED && c->caps & BGP_PEER_CAP_ROUTE_REFRESH)
      for (int af = 0; af < BGP_N_AFS; af++)
	if (c->afs & lm->refresh_afs & 1 << af)
	  bgp_route_refresh_send (c, af, BGP_RR_REQUEST);
  bgp_log_info ("the peers send the refused routes of %U again", format_bgp_afs, lm->refresh_afs);
  lm->refresh_afs = 0;
  lm->refresh_at = now + lm->refresh_interval;
  lm->refresh_interval = clib_min (lm->refresh_interval * 2, BGP_LIMITS_REFRESH_INTERVAL_MAX);
  return lm->sample_at;
}

clib_error_t *
bgp_limits_set (bgp_limits_t *cfg)
{
  bgp_main_t *bm = &bgp_main;
  bgp_limits_main_t *lm = &bm->limits;
  bgp_vni_count_t *c;

  if (bm->is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");

  lm->cfg = *cfg;
  pool_foreach (c, lm->vnis)
    if (c->is_refused && bgp_limit_has_room (c->n_routes, cfg->max_routes_per_vni))
      {
	c->is_refused = 0;
	lm->refresh_afs |= 1 << BGP_AF_L2VPN_EVPN;
      }
  lm->sample_at = 0;
  /* a change asks for the refused routes at once */
  lm->refresh_at = 0;
  lm->refresh_interval = BGP_LIMITS_REFRESH_INTERVAL;
  bgp_kick ();
  return 0;
}

void
bgp_limits_enable (void)
{
  bgp_main.limits.refresh_interval = BGP_LIMITS_REFRESH_INTERVAL;
  bgp_main.limits.cfg = (bgp_limits_t) {
    .max_routes[BGP_AF_L2VPN_EVPN] = BGP_DEFAULT_MAX_EVPN_ROUTES,
    .max_routes_per_vni = BGP_DEFAULT_MAX_VNI_ROUTES,
    .max_tunnels = BGP_DEFAULT_MAX_TUNNELS,
    .min_free_memory = bgp_limits_default_min_free (),
  };
  /* the first look at the heap, the next ones are for the routes of peers */
  bgp_limits_sample ();
}

/* after the RIB is empty */
void
bgp_limits_disable (void)
{
  bgp_limits_main_t *lm = &bgp_main.limits;

  ASSERT (pool_elts (lm->vnis) == 0);
  pool_free (lm->vnis);
  hash_free (lm->vni_by_key);
  *lm = (bgp_limits_main_t) {};
}
