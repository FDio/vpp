/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Routes of other sources in the FIB which the speaker originates, with
 * the origin INCOMPLETE. The FIB has no notification of the routes of a
 * source, it is walked every BGP_REDIST_INTERVAL seconds while a source is
 * redistributed. A network of the speaker wins over a redistributed route
 * of the same prefix. */

#include <vnet/fib/fib_table.h>
#include <bgp/bgp.h>

#define BGP_REDIST_INTERVAL 5

typedef struct
{
  bgp_prefix_t pfx;
  u8 has_med;
  u32 med;
} bgp_redist_route_t;

typedef struct
{
  bgp_redist_t *r;
  bgp_redist_route_t *want;
  /* the FIB source of a routing protocol plugin */
  fib_source_t source;
} bgp_redist_walk_t;

/* the FIB sources of the routing protocol plugins have their names */
static const char *bgp_redist_source_names[] = {
#define _(f, s) [BGP_REDISTRIBUTE_##f] = s,
  foreach_bgp_redistribute
#undef _
};

static fib_table_walk_rc_t
bgp_redist_walk_fn (fib_node_index_t fei, void *arg)
{
  bgp_redist_walk_t *w = arg;
  const fib_prefix_t *fp = fib_entry_get_prefix (fei);
  fib_entry_flag_t flags = fib_entry_get_flags (fei);
  bgp_redist_route_t *rt;
  int match;

  if (w->r->source == BGP_REDISTRIBUTE_CONNECTED)
    match = fib_entry_is_sourced (fei, FIB_SOURCE_INTERFACE) &&
	    (flags & FIB_ENTRY_FLAG_CONNECTED) && (flags & FIB_ENTRY_FLAG_LOCAL) == 0;
  else if (w->r->source == BGP_REDISTRIBUTE_STATIC)
    match =
      fib_entry_is_sourced (fei, FIB_SOURCE_API) || fib_entry_is_sourced (fei, FIB_SOURCE_CLI);
  else
    match = fib_entry_is_sourced (fei, w->source);

  /* the link-local networks stay on their links */
  if (!match ||
      (fp->fp_proto == FIB_PROTOCOL_IP6 && ip6_address_is_link_local_unicast (&fp->fp_addr.ip6)))
    return FIB_TABLE_WALK_CONTINUE;

  vec_add2 (w->want, rt, 1);
  *rt = (bgp_redist_route_t) {
    .pfx = {
      .addr = fp->fp_addr,
      .table_id = w->r->table_id,
      .len = fp->fp_len,
      .af = w->r->af,
    },
    .has_med = w->r->has_med,
    .med = w->r->med,
  };

  /* connected prefixes have the address of the interface */
  if (w->r->af == BGP_AF_IP4_UNICAST)
    ip4_address_normalize (&rt->pfx.addr.ip4, rt->pfx.len);
  else
    ip6_address_normalize (&rt->pfx.addr.ip6, rt->pfx.len);

  return FIB_TABLE_WALK_CONTINUE;
}

static walk_rc_t
bgp_redist_source_fn (fib_source_t id, const char *name, fib_source_priority_t prio,
		      fib_source_behaviour_t bh, void *ctx)
{
  bgp_redist_walk_t *w = ctx;

  if (strcmp (name, bgp_redist_source_names[w->r->source]))
    return WALK_CONTINUE;

  w->source = id;
  return WALK_STOP;
}

static int
bgp_redist_route_cmp (void *a, void *b)
{
  return memcmp (a, b, sizeof (bgp_prefix_t));
}

static void
bgp_redist_route_originate (bgp_redist_route_t *rt)
{
  bgp_attr_t a = {
    .origin = BGP_ORIGIN_INCOMPLETE,
    .has_med = rt->has_med,
    .med = rt->med,
  };

  bgp_rib_path_add (&rt->pfx, ~0, 0, bgp_attr_intern (&a));
}

/* adds the routes of the source of w->r to w->want */
static void
bgp_redist_collect (bgp_redist_walk_t *w)
{
  fib_protocol_t proto = w->r->af == BGP_AF_IP4_UNICAST ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;
  u32 fib_index = fib_table_find (proto, w->r->table_id);

  /* a routing protocol whose plugin is not loaded has no routes */
  w->source = FIB_SOURCE_INVALID;
  if (w->r->source != BGP_REDISTRIBUTE_CONNECTED && w->r->source != BGP_REDISTRIBUTE_STATIC)
    {
      fib_source_walk (bgp_redist_source_fn, w);
      if (w->source == FIB_SOURCE_INVALID)
	return;
    }

  if (fib_index != ~0)
    fib_table_walk (fib_index, proto, bgp_redist_walk_fn, w);
}

/* adds the prefixes of the source in the FIB */
void
bgp_redist_prefixes (u32 table_id, bgp_af_t af, bgp_redistribute_t source, bgp_prefix_t **prefixes)
{
  bgp_redist_t r = { .table_id = table_id, .af = af, .source = source };
  bgp_redist_walk_t w = { .r = &r };
  bgp_redist_route_t *rt;

  bgp_redist_collect (&w);
  vec_foreach (rt, w.want)
    vec_add1 (*prefixes, rt->pfx);
  vec_free (w.want);
}

/* the routes which are wanted now are originated, the other ones which
   were are withdrawn */
static void
bgp_redist_update (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_redist_walk_t w = {};
  bgp_prefix_t *old = bm->redist_prefixes, *o = old, *pfx;
  bgp_redist_route_t *rt;
  u32 n = 0;

  vec_foreach (w.r, bm->redists)
    bgp_redist_collect (&w);

  /* a prefix of two sources is originated once, a network of the speaker
     wins */
  vec_sort_with_function (w.want, bgp_redist_route_cmp);
  vec_foreach (rt, w.want)
    if ((n == 0 || memcmp (&w.want[n - 1].pfx, &rt->pfx, sizeof (rt->pfx))) &&
	!bgp_network_find (&rt->pfx))
      w.want[n++] = *rt;
  if (w.want)
    vec_set_len (w.want, n);

  bm->redist_prefixes = 0;
  vec_foreach (rt, w.want)
    {
      /* the old ones before it are not wanted any more */
      for (; o < vec_end (old) && memcmp (o, &rt->pfx, sizeof (*o)) < 0; o++)
	if (!bgp_network_find (o))
	  bgp_rib_path_del (o, ~0, 0);
      if (o < vec_end (old) && memcmp (o, &rt->pfx, sizeof (*o)) == 0)
	o++;

      bgp_redist_route_originate (rt);
      vec_add1 (bm->redist_prefixes, rt->pfx);
    }

  for (pfx = o; pfx < vec_end (old); pfx++)
    if (!bgp_network_find (pfx))
      bgp_rib_path_del (pfx, ~0, 0);

  vec_free (old);
  vec_free (w.want);
}

/* the routes are originated again soon, after a change */
void
bgp_redist_schedule (void)
{
  bgp_main.redist_at = 0;
  bgp_kick ();
}

/* returns when it runs next, 0 if no source is redistributed */
f64
bgp_redist_run (f64 now)
{
  bgp_main_t *bm = &bgp_main;

  if (!bm->is_enabled || (vec_len (bm->redists) == 0 && vec_len (bm->redist_prefixes) == 0))
    return 0;

  if (now < bm->redist_at)
    return bm->redist_at;

  bgp_redist_update ();
  if (vec_len (bm->redists) == 0)
    return 0;

  bm->redist_at = now + BGP_REDIST_INTERVAL;
  return bm->redist_at;
}

clib_error_t *
bgp_redistribute_set (u32 table_id, bgp_af_t af, bgp_redistribute_t source, int is_add, u8 has_med,
		      u32 med)
{
  bgp_main_t *bm = &bgp_main;
  bgp_redist_t *r;

  if (af == BGP_AF_L2VPN_EVPN)
    return clib_error_return (0, "the FIB has no routes of the family");

  vec_foreach (r, bm->redists)
    if (r->table_id == table_id && r->af == af && r->source == source)
      break;

  if (!is_add)
    {
      if (r == vec_end (bm->redists))
	return clib_error_return (0, "the source is not redistributed");
      vec_del1 (bm->redists, r - bm->redists);
    }
  else
    {
      if (r == vec_end (bm->redists))
	vec_add2 (bm->redists, r, 1);
      *r = (bgp_redist_t) {
	.table_id = table_id,
	.af = af,
	.source = source,
	.has_med = has_med,
	.med = med,
      };
    }

  bgp_redist_schedule ();
  return 0;
}

/* before the RIB is disabled */
void
bgp_redist_disable (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_prefix_t *pfx;

  vec_foreach (pfx, bm->redist_prefixes)
    if (!bgp_network_find (pfx))
      bgp_rib_path_del (pfx, ~0, 0);
  vec_free (bm->redist_prefixes);
  vec_free (bm->redists);
  bm->redist_at = 0;
}
