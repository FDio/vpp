/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* Route flap damping, RFC 2439: a route of an eBGP peer gets a penalty when it
   is withdrawn and when its attributes change, which halves every half-life.
   The route is not used while the penalty was above the suppress limit and is
   not below the reuse limit yet. */

#include <math.h>
#include <bgp/bgp.h>

#define BGP_DAMP_PENALTY_WITHDRAWN 1000
#define BGP_DAMP_PENALTY_CHANGED   500

/* seconds between two looks at the penalties */
#define BGP_DAMP_INTERVAL 5

static bgp_damp_t *
bgp_damp_find (bgp_prefix_t *pfx, u32 peer_index, u32 path_id)
{
  bgp_damp_main_t *dm = &bgp_main.damp;
  bgp_damp_key_t key = { .pfx = *pfx, .peer_index = peer_index, .path_id = path_id };
  uword *p = dm->by_key ? hash_get_mem (dm->by_key, &key) : 0;

  return p ? pool_elt_at_index (dm->routes, p[0]) : 0;
}

/* 1 if the routes of the peer may be suppressed */
int
bgp_damp_applies (bgp_prefix_t *pfx, u32 peer_index)
{
  return bgp_main.damp.cfg.is_enabled && peer_index != ~0 && pfx->af != BGP_AF_L2VPN_EVPN &&
	 !bgp_peer_is_internal (bgp_peer_get (peer_index));
}

f64
bgp_damp_penalty (bgp_damp_t *r, f64 now)
{
  return r->penalty * exp2 ((r->updated - now) / bgp_main.damp.cfg.half_life);
}

/* it is not suppressed for longer than the maximum with this one */
static f64
bgp_damp_max_penalty (bgp_damp_config_t *cfg)
{
  return cfg->reuse * exp2 ((f64) cfg->max_suppress / cfg->half_life);
}

static bgp_damp_t *
bgp_damp_event (bgp_prefix_t *pfx, u32 peer_index, u32 path_id, u32 penalty)
{
  bgp_damp_main_t *dm = &bgp_main.damp;
  f64 now = vlib_time_now (vlib_get_main ());
  bgp_damp_t *r;

  if (!bgp_damp_applies (pfx, peer_index))
    return 0;

  r = bgp_damp_find (pfx, peer_index, path_id);
  if (r == 0)
    {
      if (bgp_main.limits.mem_low)
	return 0;
      if (dm->by_key == 0)
	dm->by_key = hash_create_mem (0, sizeof (bgp_damp_key_t), sizeof (uword));
      pool_get_zero (dm->routes, r);
      r->key = (bgp_damp_key_t) { .pfx = *pfx, .peer_index = peer_index, .path_id = path_id };
      hash_set_mem_alloc (&dm->by_key, &r->key, r - dm->routes);
      if (dm->run_at == 0)
	dm->run_at = now + BGP_DAMP_INTERVAL;
    }
  else
    r->penalty = bgp_damp_penalty (r, now);

  r->penalty = clib_min (r->penalty + penalty, bgp_damp_max_penalty (&dm->cfg));
  r->updated = now;
  r->n_flaps++;
  if (!r->is_suppressed && r->penalty >= dm->cfg.suppress)
    {
      r->is_suppressed = 1;
      dm->n_suppressed++;
      bgp_log_info ("peer %U: route %U flaps, it is suppressed", format_bgp_peer,
		    bgp_peer_get (peer_index), format_bgp_prefix, pfx);
    }
  return r;
}

void
bgp_damp_withdrawn (bgp_prefix_t *pfx, u32 peer_index, u32 path_id)
{
  bgp_dest_t *d;

  /* the withdrawal of a route which is not there is no flap */
  if (bgp_damp_applies (pfx, peer_index) && (d = bgp_dest_find (pfx)) &&
      bgp_dest_path (d, peer_index, path_id, ~0))
    bgp_damp_event (pfx, peer_index, path_id, BGP_DAMP_PENALTY_WITHDRAWN);
}

/* returns 1 if the route is suppressed */
int
bgp_damp_changed (bgp_prefix_t *pfx, u32 peer_index, u32 path_id)
{
  bgp_damp_t *r = bgp_damp_event (pfx, peer_index, path_id, BGP_DAMP_PENALTY_CHANGED);

  return r && r->is_suppressed;
}

int
bgp_damp_is_suppressed (bgp_prefix_t *pfx, u32 peer_index, u32 path_id)
{
  bgp_damp_t *r;

  if (!bgp_damp_applies (pfx, peer_index))
    return 0;
  r = bgp_damp_find (pfx, peer_index, path_id);
  return r && r->is_suppressed;
}

/* the route is used again */
static void
bgp_damp_release (bgp_damp_t *r)
{
  bgp_dest_t *d = bgp_dest_find (&r->key.pfx);
  bgp_path_t *path;

  if (!r->is_suppressed)
    return;
  r->is_suppressed = 0;
  bgp_main.damp.n_suppressed--;
  path = d ? bgp_dest_path (d, r->key.peer_index, r->key.path_id, ~0) : 0;
  if (path)
    {
      path->damped = 0;
      bgp_dest_queue (d);
    }
}

static void
bgp_damp_free (bgp_damp_t *r)
{
  bgp_damp_main_t *dm = &bgp_main.damp;
  bgp_damp_key_t key = r->key;

  hash_unset_mem_free (&dm->by_key, &key);
  pool_put (dm->routes, r);
}

/* of the peer, or of all with ~0 */
void
bgp_damp_peer_del (u32 peer_index)
{
  bgp_damp_main_t *dm = &bgp_main.damp;
  u32 *indices = 0, *i;
  bgp_damp_t *r;

  pool_foreach (r, dm->routes)
    if (peer_index == ~0 || r->key.peer_index == peer_index)
      vec_add1 (indices, r - dm->routes);
  vec_foreach (i, indices)
    {
      r = pool_elt_at_index (dm->routes, *i);
      bgp_damp_release (r);
      bgp_damp_free (r);
    }
  vec_free (indices);
}

void
bgp_damp_clear (void)
{
  bgp_damp_peer_del (~0);
  bgp_kick ();
}

/* returns when it runs next, 0 if no route flapped */
f64
bgp_damp_run (f64 now)
{
  bgp_damp_main_t *dm = &bgp_main.damp;
  u32 *indices = 0, *i;
  bgp_damp_t *r;

  if (dm->run_at == 0 || now < dm->run_at)
    return dm->run_at;

  pool_foreach (r, dm->routes)
    {
      f64 penalty = bgp_damp_penalty (r, now);

      if (r->is_suppressed && penalty < dm->cfg.reuse)
	{
	  bgp_log_info ("peer %U: route %U is used again", format_bgp_peer,
			bgp_peer_get (r->key.peer_index), format_bgp_prefix, &r->key.pfx);
	  bgp_damp_release (r);
	}
      if (penalty < dm->cfg.reuse / 2)
	vec_add1 (indices, r - dm->routes);
    }
  vec_foreach (i, indices)
    bgp_damp_free (pool_elt_at_index (dm->routes, *i));
  vec_free (indices);

  dm->run_at = pool_elts (dm->routes) ? now + BGP_DAMP_INTERVAL : 0;
  return dm->run_at;
}

/* a setting which is 0 has its default */
clib_error_t *
bgp_damp_set (bgp_damp_config_t *in)
{
  bgp_damp_main_t *dm = &bgp_main.damp;
  bgp_damp_config_t cfg = *in;

  if (bgp_main.is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");

  cfg.half_life = cfg.half_life ? cfg.half_life : BGP_DAMP_HALF_LIFE;
  cfg.reuse = cfg.reuse ? cfg.reuse : BGP_DAMP_REUSE;
  cfg.suppress = cfg.suppress ? cfg.suppress : BGP_DAMP_SUPPRESS;
  cfg.max_suppress = cfg.max_suppress ? cfg.max_suppress : 4 * cfg.half_life;
  if (cfg.is_enabled)
    {
      if (cfg.reuse >= cfg.suppress)
	return clib_error_return (0, "the reuse limit has to be below the suppress limit");
      if (bgp_damp_max_penalty (&cfg) < cfg.suppress)
	return clib_error_return (0, "the penalty never reaches the suppress limit with this "
				     "maximum suppress time");
    }

  /* the penalties are those of the old settings */
  bgp_damp_clear ();
  dm->cfg = cfg;
  return 0;
}
