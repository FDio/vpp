/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The RIB: the destinations of the VRFs with the paths of the peers and of
 * the speaker, the choice of their best paths, RFC 4271 section 9.1, and the
 * Adj-RIB-Out of each established connection. The best paths are chosen in
 * batches, after the received messages are processed. */

#include <bgp/bgp.h>
#include <vppinfra/bihash_template.c>

static bgp_dest_t *
bgp_dest_find (bgp_prefix_t *pfx)
{
  bgp_main_t *bm = &bgp_main;
  clib_bihash_kv_24_8_t kv;

  clib_memcpy (kv.key, pfx, sizeof (*pfx));
  if (clib_bihash_search_inline_24_8 (&bm->dest_by_prefix, &kv))
    return 0;
  return bgp_dest_get (kv.value);
}

static bgp_dest_t *
bgp_dest_find_or_create (bgp_prefix_t *pfx)
{
  bgp_main_t *bm = &bgp_main;
  clib_bihash_kv_24_8_t kv;
  bgp_dest_t *d = bgp_dest_find (pfx);

  if (d)
    return d;

  pool_get_zero (bm->dests, d);
  d->pfx = *pfx;
  d->best = d->best_peer = d->best_attr = ~0;

  clib_memcpy (kv.key, pfx, sizeof (*pfx));
  kv.value = d - bm->dests;
  clib_bihash_add_del_24_8 (&bm->dest_by_prefix, &kv, 1 /* is_add */);
  return d;
}

/* a destination is kept while it has paths, or a peer may still need its
   withdrawal */
static void
bgp_dest_maybe_free (bgp_dest_t *d)
{
  bgp_main_t *bm = &bgp_main;
  clib_bihash_kv_24_8_t kv;

  if (vec_len (d->paths) || d->n_adj_out || d->n_pending || d->in_queue || d->best_peer != ~0 ||
      d->best_attr != ~0)
    return;

  clib_memcpy (kv.key, &d->pfx, sizeof (d->pfx));
  clib_bihash_add_del_24_8 (&bm->dest_by_prefix, &kv, 0 /* is_add */);
  vec_free (d->paths);
  pool_put (bm->dests, d);
}

/* the best paths of all destinations are chosen again */
void
bgp_rib_queue_all (void)
{
  bgp_dest_t *d;

  pool_foreach (d, bgp_main.dests)
    bgp_dest_queue (d);
  bgp_kick ();
}

void
bgp_dest_queue (bgp_dest_t *d)
{
  bgp_main_t *bm = &bgp_main;

  if (d->in_queue)
    return;
  d->in_queue = 1;
  vec_add1 (bm->dest_queue, d - bm->dests);
}

static bgp_path_t *
bgp_dest_path (bgp_dest_t *d, u32 peer_index, u32 path_id)
{
  bgp_path_t *path;

  vec_foreach (path, d->paths)
    if (path->peer_index == peer_index && path->path_id == path_id)
      return path;
  return 0;
}

/* the smallest local ID which no path of the destination has, so that the
   IDs stay few */
static u32
bgp_dest_local_id (bgp_dest_t *d)
{
  bgp_path_t *path;

  for (u32 id = 1;; id++)
    {
      vec_foreach (path, d->paths)
	if (path->local_id == id)
	  break;
      if (path == vec_end (d->paths))
	{
	  d->max_local_id = clib_max (d->max_local_id, id);
	  return id;
	}
    }
}

/* the accepted paths of the peers, for their maximum number of prefixes */
static void
bgp_path_count (bgp_dest_t *d, bgp_path_t *path, int n)
{
  if (path->peer_index != ~0 && !path->rejected)
    bgp_peer_get (path->peer_index)->n_accepted[d->pfx.af] += n;
}

/* The next hop of the path in the FIB: of a peer on a link-local address,
   the link-local next hop with the interface of the peer, RFC 2545 */
void
bgp_path_fib_nh (bgp_path_t *path, bgp_fib_nh_t *nh)
{
  bgp_attr_t *a = bgp_attr_get (path->attr_index);
  u32 sw_if_index = path->peer_index == ~0 ? ~0 : bgp_peer_get (path->peer_index)->cfg.sw_if_index;

  *nh = (bgp_fib_nh_t) {
    .addr = a->next_hop,
    .sw_if_index = ~0,
  };

  if (sw_if_index == ~0)
    return;
  if (!ip6_address_is_zero (&a->next_hop_ll))
    nh->addr.ip6 = a->next_hop_ll;
  if (ip6_address_is_link_local_unicast (&nh->addr.ip6))
    nh->sw_if_index = sw_if_index;
}

/* the attributes of a route of the peer after its import policy, with a
   reference, the received ones if it is rejected */
static u32
bgp_import (bgp_peer_t *p, bgp_prefix_t *pfx, u32 attr_in, u8 *rejected)
{
  bgp_attr_t *in = bgp_attr_get (attr_in), a;
  bgp_policy_term_t *t;

  *rejected = 0;
  if (p->cfg.import_policy == 0)
    {
      /* RFC 8212, nothing comes from an eBGP peer without a policy */
      *rejected = !bgp_peer_is_ibgp (p);
      bgp_attr_lock (attr_in);
      return attr_in;
    }

  t = bgp_policy_eval (p->cfg.import_policy, pfx, in);
  if (t == 0 || !bgp_policy_term_modifies (t))
    {
      *rejected = t == 0;
      bgp_attr_lock (attr_in);
      return attr_in;
    }

  a = *in;
  a.refcount = 0;
  a.key = 0;
  a.as_path = vec_dup (in->as_path);
  a.communities = vec_dup (in->communities);
  a.ext_communities = vec_dup (in->ext_communities);
  a.large_communities = vec_dup (in->large_communities);
  a.cluster_list = vec_dup (in->cluster_list);
  a.unknown = vec_dup (in->unknown);
  bgp_policy_term_apply (t, &a, p->local_as);
  return bgp_attr_intern (&a);
}

/* takes the reference of the caller to the received attributes */
void
bgp_rib_path_add (bgp_prefix_t *pfx, u32 peer_index, u32 path_id, u32 attr_in)
{
  bgp_main_t *bm = &bgp_main;
  bgp_dest_t *d = bgp_dest_find_or_create (pfx);
  bgp_path_t *path = bgp_dest_path (d, peer_index, path_id);
  u32 di = d - bm->dests, nh_index = ~0, attr_index = attr_in;
  u8 rejected = 0;

  if (path && path->attr_in == attr_in)
    {
      bgp_attr_unlock (attr_in);
      path->stale = 0;
      return;
    }

  if (peer_index == ~0)
    bgp_attr_lock (attr_in);
  else
    {
      bgp_path_t tmp = { .peer_index = peer_index };
      bgp_fib_nh_t nh;

      attr_index = bgp_import (bgp_peer_get (peer_index), pfx, attr_in, &rejected);
      tmp.attr_index = attr_index;
      bgp_path_fib_nh (&tmp, &nh);

      /* the new next hop is locked first, the same one stays tracked. A
	 link-local one is not tracked, it is there while the session is. */
      if (nh.sw_if_index == ~0)
	nh_index = bgp_nh_lock (pfx->table_id, &nh.addr, pfx->af == BGP_AF_IP4_UNICAST, di);
    }

  if (path)
    {
      bgp_path_count (d, path, -1);
      bgp_attr_unlock (path->attr_in);
      bgp_attr_unlock (path->attr_index);
      if (path->nh_index != ~0)
	bgp_nh_unlock (path->nh_index, di);
    }
  else
    {
      u32 local_id = bgp_dest_local_id (d);

      vec_add2 (d->paths, path, 1);
      path->path_id = path_id;
      path->local_id = local_id;
    }

  path->peer_index = peer_index;
  path->attr_in = attr_in;
  path->attr_index = attr_index;
  path->nh_index = nh_index;
  path->rejected = rejected;
  path->stale = 0;
  bgp_path_count (d, path, 1);
  bgp_dest_queue (d);
}

/* the import policy of the peer changed */
void
bgp_rib_peer_reimport (u32 peer_index)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p = bgp_peer_get (peer_index);
  bgp_dest_t *d;

  pool_foreach (d, bm->dests)
    {
      bgp_path_t *path;

      vec_foreach (path, d->paths)
	{
	  u32 attr_index;
	  u8 rejected;

	  if (path->peer_index != peer_index)
	    continue;

	  attr_index = bgp_import (p, &d->pfx, path->attr_in, &rejected);
	  if (attr_index == path->attr_index && rejected == path->rejected)
	    {
	      bgp_attr_unlock (attr_index);
	      continue;
	    }

	  bgp_path_count (d, path, -1);
	  bgp_attr_unlock (path->attr_index);
	  path->attr_index = attr_index;
	  path->rejected = rejected;
	  bgp_path_count (d, path, 1);
	  bgp_dest_queue (d);
	}
    }

  bgp_peer_prefix_check (p);
}

static void
bgp_dest_path_del (bgp_dest_t *d, bgp_path_t *path)
{
  bgp_attr_unlock (path->attr_in);
  bgp_attr_unlock (path->attr_index);
  bgp_path_count (d, path, -1);
  if (path->nh_index != ~0)
    bgp_nh_unlock (path->nh_index, d - bgp_main.dests);
  vec_del1 (d->paths, path - d->paths);
  bgp_dest_queue (d);
}

void
bgp_rib_path_del (bgp_prefix_t *pfx, u32 peer_index, u32 path_id)
{
  bgp_dest_t *d = bgp_dest_find (pfx);
  bgp_path_t *path;

  if (d && (path = bgp_dest_path (d, peer_index, path_id)))
    bgp_dest_path_del (d, path);
}

static u32
bgp_path_local_pref (bgp_attr_t *a)
{
  return a->has_local_pref ? a->local_pref : BGP_DEFAULT_LOCAL_PREF;
}

/* < 0 if path a is better than b, RFC 4271 section 9.1.2.2, up to the
   steps which decide between the paths which are used together, ECMP. A
   network of the speaker comes first after the local preference. */
static int
bgp_path_cmp_multipath (bgp_path_t *pa, bgp_path_t *pb)
{
  bgp_attr_t *a = bgp_attr_get (pa->attr_index), *b = bgp_attr_get (pb->attr_index);
  bgp_peer_t *peer_a, *peer_b;
  u32 x, y;

  if (bgp_path_local_pref (a) != bgp_path_local_pref (b))
    return bgp_path_local_pref (a) > bgp_path_local_pref (b) ? -1 : 1;

  if ((pa->peer_index == ~0) != (pb->peer_index == ~0))
    return pa->peer_index == ~0 ? -1 : 1;
  if (pa->peer_index == ~0)
    return 0;

  x = bgp_as_path_len (a->as_path);
  y = bgp_as_path_len (b->as_path);
  if (x != y)
    return x < y ? -1 : 1;

  if (a->origin != b->origin)
    return a->origin < b->origin ? -1 : 1;

  /* MEDs are compared between the routes of the same neighbor AS */
  if (bgp_as_path_first (a->as_path) == bgp_as_path_first (b->as_path))
    {
      x = a->has_med ? a->med : 0;
      y = b->has_med ? b->med : 0;
      if (x != y)
	return x < y ? -1 : 1;
    }

  peer_a = bgp_peer_get (pa->peer_index);
  peer_b = bgp_peer_get (pb->peer_index);
  if (bgp_peer_is_ibgp (peer_a) != bgp_peer_is_ibgp (peer_b))
    return bgp_peer_is_ibgp (peer_a) ? 1 : -1;

  return 0;
}

/* the BGP identifier of the speaker which advertised the route, the
   ORIGINATOR_ID of a reflected one, RFC 4456 section 9 */
static u32
bgp_path_router_id (bgp_peer_t *p, bgp_attr_t *a)
{
  return clib_net_to_host_u32 (a->originator_id.as_u32 ? a->originator_id.as_u32 :
							 p->remote_id.as_u32);
}

/* < 0 if path a is better than b, RFC 4271 section 9.1.2.2 */
static int
bgp_path_cmp (bgp_path_t *pa, bgp_path_t *pb)
{
  bgp_attr_t *a = bgp_attr_get (pa->attr_index), *b = bgp_attr_get (pb->attr_index);
  bgp_peer_t *peer_a, *peer_b;
  u32 x, y;
  int r;

  r = bgp_path_cmp_multipath (pa, pb);
  if (r || pa->peer_index == ~0)
    return r;

  peer_a = bgp_peer_get (pa->peer_index);
  peer_b = bgp_peer_get (pb->peer_index);
  x = bgp_path_router_id (peer_a, a);
  y = bgp_path_router_id (peer_b, b);
  if (x != y)
    return x < y ? -1 : 1;

  /* the shorter CLUSTER_LIST, RFC 4456 section 9 */
  x = vec_len (a->cluster_list);
  y = vec_len (b->cluster_list);
  if (x != y)
    return x < y ? -1 : 1;

  r = ip_address_cmp (&peer_a->cfg.addr, &peer_b->cfg.addr);
  if (r || pa->path_id == pb->path_id)
    return r;

  /* the paths of a peer with add-path, RFC 7911 */
  return pa->path_id < pb->path_id ? -1 : 1;
}

/* the established connections of the VRF and the family of the destination
   get it into their Adj-RIB-Out, only those which send all paths with
   add-path if the best path did not change */
static void
bgp_dest_advertise (bgp_dest_t *d, int add_path_only)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p;

  pool_foreach (p, bm->peers)
    {
      bgp_conn_t *c;

      if (p->established_conn == ~0 || p->cfg.table_id != d->pfx.table_id)
	continue;

      c = bgp_conn_get (p->established_conn);
      if ((c->afs & 1 << d->pfx.af) == 0 || hash_get (c->pending[d->pfx.af], d - bm->dests) ||
	  (add_path_only && (c->add_path_tx & 1 << d->pfx.af) == 0))
	continue;

      hash_set (c->pending[d->pfx.af], d - bm->dests, 1);
      d->n_pending++;
      if (!c->in_out_queue)
	{
	  c->in_out_queue = 1;
	  vec_add1 (bm->out_queue, p->established_conn);
	}
    }
}

static int
bgp_path_is_usable (bgp_path_t *path)
{
  return !path->rejected && bgp_nh_is_reachable (path->nh_index);
}

static int
bgp_path_sort_cmp (void *a, void *b)
{
  return bgp_path_cmp (a, b);
}

static int
bgp_nh_sort_cmp (void *a, void *b)
{
  return memcmp (a, b, sizeof (bgp_fib_nh_t));
}

/* The sorted next hops of the paths which are used with the best one, at
   most max of them, 0 if there is only one. They are equal to the best
   path up to the router ID, and the routes of eBGP peers come from the
   same neighbor AS. */
static bgp_fib_nh_t *
bgp_dest_multipath (bgp_dest_t *d, bgp_path_t *best, u32 max)
{
  bgp_main_t *bm = &bgp_main;
  bgp_path_t *path, *paths = bm->multipath_paths;
  bgp_fib_nh_t *nhs = 0, *nh;
  u32 first_as = bgp_as_path_first (bgp_attr_get (best->attr_index)->as_path);
  u8 ebgp = !bgp_peer_is_ibgp (bgp_peer_get (best->peer_index));

  vec_reset_length (paths);
  vec_foreach (path, d->paths)
    if (bgp_path_is_usable (path) && bgp_path_cmp_multipath (path, best) == 0 &&
	(!ebgp || bgp_as_path_first (bgp_attr_get (path->attr_index)->as_path) == first_as))
      vec_add1 (paths, *path);

  /* the best of them when there are more than max */
  vec_sort_with_function (paths, bgp_path_sort_cmp);
  vec_foreach (path, paths)
    {
      bgp_fib_nh_t a;

      if (vec_len (nhs) == max)
	break;
      bgp_path_fib_nh (path, &a);
      vec_foreach (nh, nhs)
	if (memcmp (nh, &a, sizeof (a)) == 0)
	  break;
      if (nh == vec_end (nhs))
	vec_add1 (nhs, a);
    }
  bm->multipath_paths = paths;

  if (vec_len (nhs) < 2)
    {
      vec_free (nhs);
      return 0;
    }
  vec_sort_with_function (nhs, bgp_nh_sort_cmp);
  return nhs;
}

static void
bgp_dest_best (bgp_dest_t *d)
{
  bgp_path_t *path, *best = 0;
  u32 best_peer = ~0, best_attr = ~0;
  u8 max = bgp_speaker_config (d->pfx.table_id)->maximum_paths;
  bgp_fib_nh_t *multipath = 0;
  int best_changed;

  vec_foreach (path, d->paths)
    if (bgp_path_is_usable (path) && (best == 0 || bgp_path_cmp (path, best) < 0))
      best = path;

  d->best = best ? best - d->paths : ~0;
  if (best)
    {
      best_peer = best->peer_index;
      best_attr = best->attr_index;
      if (max > 1 && best_peer != ~0)
	multipath = bgp_dest_multipath (d, best, max);
    }

  best_changed = best_peer != d->best_peer || best_attr != d->best_attr;
  if (!best_changed && vec_is_equal (multipath, d->multipath))
    {
      vec_free (multipath);
      bgp_dest_advertise (d, 1 /* add_path_only */);
      return;
    }

  vec_free (d->multipath);
  d->multipath = multipath;
  if (!best_changed)
    {
      bgp_fib_update (d);
      bgp_dest_advertise (d, 1 /* add_path_only */);
      return;
    }

  /* the reference keeps the index of the attributes from being reused */
  if (best_attr != ~0)
    bgp_attr_lock (best_attr);
  if (d->best_attr != ~0)
    bgp_attr_unlock (d->best_attr);
  d->best_peer = best_peer;
  d->best_attr = best_attr;
  bgp_fib_update (d);
  bgp_dest_advertise (d, 0 /* add_path_only */);
}

/* a global IPv6 address of the interface, 0 if it has none. Not one an
   unnumbered interface borrows, which is not on the link of the peer. */
static ip6_address_t *
bgp_ip6_global (u32 sw_if_index)
{
  ip_lookup_main_t *lm = &ip6_main.lookup_main;
  ip_interface_address_t *ia;
  ip6_address_t *a, *global = 0;

  foreach_ip_interface_address (lm, ia, sw_if_index, 0 /* unnumbered */, ({
				  a = ip_interface_address_get_address (lm, ia);
				  if (global == 0 && !ip6_address_is_link_local_unicast (a))
				    global = a;
				}));
  return global;
}

/* the attributes of the path for the peer of the connection, with a
   reference, ~0 if the path is not advertised to it */
static u32
bgp_export (bgp_conn_t *c, bgp_dest_t *d, bgp_path_t *path)
{
  bgp_peer_t *to = bgp_peer_get (c->peer_index), *from = 0;
  u8 is_ip4 = d->pfx.af == BGP_AF_IP4_UNICAST;
  bgp_attr_t *a, out = {};
  ip6_address_t *global;
  u64 *ec;

  if (path->peer_index == c->peer_index)
    return ~0;

  a = bgp_attr_get (path->attr_index);
  if (path->peer_index != ~0)
    {
      from = bgp_peer_get (path->peer_index);
      /* a route of an iBGP peer goes to the other iBGP peers only if the
	 speaker reflects it: from a client to all, from a non-client to the
	 clients, RFC 4456 section 6. It does not go back to its originator. */
      if (bgp_peer_is_ibgp (from) && bgp_peer_is_ibgp (to) &&
	  ((!from->cfg.route_reflector_client && !to->cfg.route_reflector_client) ||
	   bgp_path_router_id (from, a) == clib_net_to_host_u32 (to->remote_id.as_u32)))
	return ~0;
    }

  /* RFC 8212, nothing goes to an eBGP peer without an export policy */
  if (!bgp_peer_is_ibgp (to) && to->cfg.export_policy == 0)
    return ~0;

  if (bgp_attr_has_community (a, BGP_COMMUNITY_NO_ADVERTISE))
    return ~0;
  if (!bgp_peer_is_ibgp (to) && (bgp_attr_has_community (a, BGP_COMMUNITY_NO_EXPORT) ||
				 bgp_attr_has_community (a, BGP_COMMUNITY_NO_EXPORT_SUBCONFED)))
    return ~0;

  out.origin = a->origin;
  out.atomic_aggregate = a->atomic_aggregate;
  out.aggregator_as = a->aggregator_as;
  out.aggregator_addr = a->aggregator_addr;
  out.as_path = vec_dup (a->as_path);
  out.communities = vec_dup (a->communities);
  out.large_communities = vec_dup (a->large_communities);
  /* the non-transitive extended communities stay in the AS, RFC 4360
     section 6 */
  vec_foreach (ec, a->ext_communities)
    if (bgp_peer_is_ibgp (to) || (*ec >> 56 & BGP_EXT_COMMUNITY_NON_TRANSITIVE) == 0)
      vec_add1 (out.ext_communities, *ec);
  out.unknown = vec_dup (a->unknown);

  if (bgp_peer_is_ibgp (to))
    {
      out.has_local_pref = 1;
      out.local_pref = bgp_path_local_pref (a);
      out.has_med = a->has_med;
      out.med = a->med;
    }

  /* a reflected route gets the ORIGINATOR_ID and the cluster, RFC 4456
     section 8 */
  if (from && bgp_peer_is_ibgp (from) && bgp_peer_is_ibgp (to))
    {
      out.originator_id.as_u32 =
	a->originator_id.as_u32 ? a->originator_id.as_u32 : from->remote_id.as_u32;
      vec_add1 (out.cluster_list, to->cluster_id.as_u32);
      vec_append (out.cluster_list, a->cluster_list);
    }
  else if (from == 0)
    {
      /* a MED of a neighbor AS does not go to another one */
      out.has_med = a->has_med;
      out.med = a->med;
    }

  if (to->cfg.export_policy)
    {
      bgp_policy_term_t *t = bgp_policy_eval (to->cfg.export_policy, &d->pfx, &out);

      if (t == 0)
	{
	  bgp_attr_free (&out);
	  return ~0;
	}
      bgp_policy_term_apply (t, &out, to->local_as);
    }

  if (!bgp_peer_is_ibgp (to))
    {
      out.has_local_pref = 0;
      out.local_pref = 0;
      bgp_as_path_prepend (&out.as_path, to->local_as);
    }

  /* the next hop of an iBGP route is kept, but a link-local one, the
     speaker is the next hop of the others, which needs a local address of
     the family. Over a link-local session it is a global address of the
     interface with the link-local one, RFC 2545 section 3. */
  if (from && bgp_peer_is_ibgp (to) &&
      (is_ip4 || !ip6_address_is_link_local_unicast (&a->next_hop.ip6)))
    out.next_hop = a->next_hop;
  else if (ip46_address_is_ip4 (&c->lcl_ip) != is_ip4)
    {
      bgp_attr_free (&out);
      return ~0;
    }
  else if (!is_ip4 && to->cfg.sw_if_index != ~0 && (global = bgp_ip6_global (to->cfg.sw_if_index)))
    {
      out.next_hop.ip6 = *global;
      out.next_hop_ll = c->lcl_ip.ip6;
    }
  else
    out.next_hop = c->lcl_ip;

  return bgp_attr_intern (&out);
}

static void
bgp_conn_adj_out_set (bgp_conn_t *c, bgp_af_t af, bgp_dest_t *d, u64 key, u32 attr_index)
{
  uword *p = hash_get (c->adj_out[af], key);

  if (p)
    {
      bgp_attr_unlock (p[0]);
      d->n_adj_out--;
      hash_unset (c->adj_out[af], key);
    }

  if (attr_index != ~0)
    {
      hash_set (c->adj_out[af], key, attr_index);
      d->n_adj_out++;
    }
}

/* the UPDATEs of a flush of the Adj-RIB-Out of a family */
typedef struct
{
  u64 *withdrawn;
  /* the routes of each of the attributes, in their order */
  u32 *attrs;
  u64 **by_attr;
  /* index in attrs by the attributes */
  uword *groups;
} bgp_flush_t;

/* the route of the key gets the attributes, with their reference, or is
   withdrawn with ~0 */
static void
bgp_conn_route_set (bgp_conn_t *c, bgp_af_t af, bgp_dest_t *d, u64 key, u32 attr_index,
		    bgp_flush_t *f)
{
  uword *old = hash_get (c->adj_out[af], key), *p;

  if (old && old[0] == attr_index)
    {
      bgp_attr_unlock (attr_index);
      return;
    }

  if (attr_index == ~0)
    {
      if (old)
	{
	  vec_add1 (f->withdrawn, key);
	  bgp_conn_adj_out_set (c, af, d, key, ~0);
	}
      return;
    }

  p = hash_get (f->groups, attr_index);
  if (p == 0)
    {
      hash_set (f->groups, attr_index, vec_len (f->attrs));
      vec_add1 (f->attrs, attr_index);
      vec_add1 (f->by_attr, 0);
      p = hash_get (f->groups, attr_index);
    }
  vec_add1 (f->by_attr[p[0]], key);
  bgp_conn_adj_out_set (c, af, d, key, attr_index);
}

/* flushes at most budget destinations, returns how many */
static u32
bgp_conn_flush_af (bgp_conn_t *c, bgp_af_t af, u32 budget)
{
  bgp_flush_t f = { .groups = hash_create (0, sizeof (uword)) };
  u32 *ai, first, n;
  hash_pair_t *hp;

  if (vec_len (c->flushing[af]) == 0)
    {
      hash_foreach_pair (hp, c->pending[af], ({ vec_add1 (c->flushing[af], hp->key); }));
      hash_free (c->pending[af]);
      c->flush_next[af] = 0;
    }

  first = c->flush_next[af];
  n = clib_min (budget, vec_len (c->flushing[af]) - first);
  for (u32 i = first; i < first + n; i++)
    {
      u32 di = c->flushing[af][i];
      bgp_dest_t *d = bgp_dest_get (di);
      bgp_path_t *path;

      d->n_pending--;
      if ((c->add_path_tx & 1 << af) == 0)
	{
	  u32 attr_index = ~0;

	  if (d->best != ~0)
	    attr_index = bgp_export (c, d, vec_elt_at_index (d->paths, d->best));
	  bgp_conn_route_set (c, af, d, bgp_adj_out_key (di, 0), attr_index, &f);
	  continue;
	}

      /* all the usable paths with their local IDs, RFC 7911, the IDs of the
	 paths which went away are withdrawn */
      for (u32 id = 1; id <= d->max_local_id; id++)
	{
	  u32 attr_index = ~0;

	  vec_foreach (path, d->paths)
	    if (path->local_id == id)
	      {
		if (bgp_path_is_usable (path))
		  attr_index = bgp_export (c, d, path);
		break;
	      }
	  bgp_conn_route_set (c, af, d, bgp_adj_out_key (di, id), attr_index, &f);
	}
    }

  if (vec_len (f.withdrawn))
    bgp_withdraw_send (c, af, f.withdrawn);

  vec_foreach (ai, f.attrs)
    {
      bgp_update_send (c, af, *ai, f.by_attr[ai - f.attrs]);
      vec_free (f.by_attr[ai - f.attrs]);
    }

  /* the destinations which are not needed any more */
  for (u32 i = first; i < first + n; i++)
    bgp_dest_maybe_free (bgp_dest_get (c->flushing[af][i]));

  c->flush_next[af] += n;
  if (c->flush_next[af] == vec_len (c->flushing[af]))
    vec_free (c->flushing[af]);
  hash_free (f.groups);
  vec_free (f.withdrawn);
  vec_free (f.by_attr);
  vec_free (f.attrs);
  return n;
}

/* 1 while the connection has destinations to flush */
static int
bgp_conn_busy (bgp_conn_t *c)
{
  for (int af = 0; af < BGP_N_AFS; af++)
    if (hash_elts (c->pending[af]) || vec_len (c->flushing[af]))
      return 1;
  return 0;
}

/* returns the part of the budget used, the End-of-RIB of a family is sent
   once the flush of the family which is in progress is done */
static u32
bgp_conn_flush (bgp_conn_t *c, u32 budget)
{
  u32 n = 0;

  for (int af = 0; af < BGP_N_AFS; af++)
    {
      if (hash_elts (c->pending[af]) || vec_len (c->flushing[af]))
	n += bgp_conn_flush_af (c, af, budget - n);
      if (vec_len (c->flushing[af]))
	continue;
      if (c->eor_pending & 1 << af)
	bgp_eor_send (c, af);
      c->eor_pending &= ~(1 << af);
    }

  return n;
}

static void
bgp_conn_queue (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;

  if (c->in_out_queue)
    return;
  c->in_out_queue = 1;
  vec_add1 (bm->out_queue, c - bm->conns);
}

static void
bgp_conn_pending_add_all (bgp_conn_t *c, bgp_af_t af)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_dest_t *d;

  pool_foreach (d, bm->dests)
    if (d->pfx.table_id == p->cfg.table_id && d->pfx.af == af &&
	hash_get (c->pending[af], d - bm->dests) == 0)
      {
	hash_set (c->pending[af], d - bm->dests, 1);
	d->n_pending++;
      }
}

/* the export policy of the peer changed, the routes which change are sent
   again */
void
bgp_rib_peer_reexport (u32 peer_index)
{
  bgp_peer_t *p = bgp_peer_get (peer_index);
  bgp_conn_t *c;

  if (p->established_conn == ~0)
    return;

  c = bgp_conn_get (p->established_conn);
  for (int af = 0; af < BGP_N_AFS; af++)
    if (c->afs & 1 << af)
      bgp_conn_pending_add_all (c, af);
  bgp_conn_queue (c);
}

/* the initial advertisement of the routes to an established peer */
void
bgp_rib_conn_up (bgp_conn_t *c)
{
  for (int af = 0; af < BGP_N_AFS; af++)
    if (c->afs & 1 << af)
      bgp_conn_pending_add_all (c, af);

  c->eor_pending = c->afs;
  bgp_conn_queue (c);
}

/* sends the routes of the family again, RFC 2918 */
void
bgp_rib_refresh (bgp_conn_t *c, bgp_af_t af)
{
  u64 key;
  u32 ai;

  hash_foreach (key, ai, c->adj_out[af], ({
		  bgp_attr_unlock (ai);
		  bgp_dest_get (bgp_adj_out_key_dest (key))->n_adj_out--;
		}));
  hash_free (c->adj_out[af]);

  bgp_conn_pending_add_all (c, af);
  bgp_conn_queue (c);
}

void
bgp_rib_conn_down (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  u32 *dests = 0, *di, ai;
  hash_pair_t *hp;
  bgp_dest_t *d;
  u64 key;

  /* the paths of the families of a graceful restart stay as stale ones, a
     deleted path is replaced by the last one */
  pool_foreach (d, bm->dests)
    for (int i = vec_len (d->paths) - 1; i >= 0; i--)
      {
	bgp_path_t *path = vec_elt_at_index (d->paths, i);

	if (path->peer_index != c->peer_index)
	  continue;
	if (c->stale_afs & 1 << d->pfx.af)
	  path->stale = 1;
	else
	  bgp_dest_path_del (d, path);
      }

  for (int af = 0; af < BGP_N_AFS; af++)
    {
      hash_foreach (key, ai, c->adj_out[af], ({
		      u32 i = bgp_adj_out_key_dest (key);

		      bgp_attr_unlock (ai);
		      bgp_dest_get (i)->n_adj_out--;
		      vec_add1 (dests, i);
		    }));
      hash_foreach_pair (hp, c->pending[af], ({
			   bgp_dest_get (hp->key)->n_pending--;
			   vec_add1 (dests, hp->key);
			 }));
      for (u32 i = c->flush_next[af]; i < vec_len (c->flushing[af]); i++)
	{
	  bgp_dest_get (c->flushing[af][i])->n_pending--;
	  vec_add1 (dests, c->flushing[af][i]);
	}
      hash_free (c->adj_out[af]);
      hash_free (c->pending[af]);
      vec_free (c->flushing[af]);
    }

  vec_foreach (di, dests)
    if (!pool_is_free_index (bm->dests, *di))
      bgp_dest_maybe_free (bgp_dest_get (*di));

  c->eor_pending = 0;
  vec_free (dests);
}

/* the stale paths of the peer in the families go away */
void
bgp_rib_peer_flush_stale (u32 peer_index, u8 afs)
{
  bgp_dest_t *d;

  pool_foreach (d, bgp_main.dests)
    {
      if ((afs & 1 << d->pfx.af) == 0)
	continue;
      for (int i = vec_len (d->paths) - 1; i >= 0; i--)
	{
	  bgp_path_t *path = vec_elt_at_index (d->paths, i);

	  if (path->peer_index == peer_index && path->stale)
	    bgp_dest_path_del (d, path);
	}
    }
  bgp_kick ();
}

/* returns 1 if the budget ran out before the queues were empty */
int
bgp_rib_run (void)
{
  bgp_main_t *bm = &bgp_main;
  u32 budget = BGP_RIB_BUDGET;

  bgp_nh_run ();

  while (budget && bm->dest_queue_next < vec_len (bm->dest_queue))
    {
      bgp_dest_t *d = bgp_dest_get (bm->dest_queue[bm->dest_queue_next++]);

      d->in_queue = 0;
      bgp_dest_best (d);
      bgp_dest_maybe_free (d);
      budget--;
    }

  if (bm->dest_queue_next == vec_len (bm->dest_queue))
    {
      vec_reset_length (bm->dest_queue);
      bm->dest_queue_next = 0;
    }

  /* a connection stays first in the queue while it has more to flush */
  while (budget && bm->out_queue_next < vec_len (bm->out_queue))
    {
      u32 ci = bm->out_queue[bm->out_queue_next];
      bgp_conn_t *c;

      if (pool_is_free_index (bm->conns, ci) || bgp_conn_get (ci)->in_out_queue == 0)
	{
	  bm->out_queue_next++;
	  continue;
	}

      c = bgp_conn_get (ci);
      budget -= bgp_conn_flush (c, budget);
      if (bgp_conn_busy (c))
	continue;
      c->in_out_queue = 0;
      bm->out_queue_next++;
    }

  if (bm->out_queue_next == vec_len (bm->out_queue))
    {
      vec_reset_length (bm->out_queue);
      bm->out_queue_next = 0;
    }

  return vec_len (bm->dest_queue) || vec_len (bm->out_queue);
}

static void
bgp_network_prefix (u32 table_id, ip_prefix_t *ip, bgp_prefix_t *pfx)
{
  ip_prefix_t p = *ip;

  ip_prefix_normalize (&p);
  *pfx = (bgp_prefix_t) {
    .table_id = table_id,
    .len = p.len,
    .af = ip_prefix_version (&p) == AF_IP4 ? BGP_AF_IP4_UNICAST : BGP_AF_IP6_UNICAST,
  };
  ip_address_to_46 (&p.addr, &pfx->addr);
}

bgp_network_t *
bgp_network_find (bgp_prefix_t *pfx)
{
  bgp_network_t *n;

  vec_foreach (n, bgp_main.networks)
    if (memcmp (&n->pfx, pfx, sizeof (*pfx)) == 0)
      return n;
  return 0;
}

static void
bgp_network_originate (bgp_network_t *n)
{
  bgp_attr_t a = {
    .origin = BGP_ORIGIN_IGP,
  };

  bgp_rib_path_add (&n->pfx, ~0, 0, bgp_attr_intern (&a));
}

void
bgp_network_add (u32 table_id, ip_prefix_t *ip)
{
  bgp_main_t *bm = &bgp_main;
  bgp_network_t *n;
  bgp_prefix_t pfx;

  bgp_network_prefix (table_id, ip, &pfx);
  if (bgp_network_find (&pfx))
    return;

  vec_add2 (bm->networks, n, 1);
  n->table_id = table_id;
  n->pfx = pfx;
  if (bm->is_enabled)
    bgp_network_originate (n);
  bgp_kick ();
}

clib_error_t *
bgp_network_del (u32 table_id, ip_prefix_t *ip)
{
  bgp_main_t *bm = &bgp_main;
  bgp_network_t *n;
  bgp_prefix_t pfx;

  bgp_network_prefix (table_id, ip, &pfx);
  n = bgp_network_find (&pfx);
  if (n == 0)
    return clib_error_return (0, "network %U is not originated", format_bgp_prefix, &pfx);

  if (bm->is_enabled)
    bgp_rib_path_del (&pfx, ~0, 0);
  vec_del1 (bm->networks, n - bm->networks);
  /* a redistributed route of the prefix takes its place */
  bgp_redist_schedule ();
  return 0;
}

void
bgp_rib_enable (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_network_t *n;

  if (bm->dest_by_prefix.buckets == 0)
    clib_bihash_init_24_8 (&bm->dest_by_prefix, "bgp rib", 1 << 10, 0);

  vec_foreach (n, bm->networks)
    bgp_network_originate (n);
}

/* after the connections are gone */
void
bgp_rib_disable (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_network_t *n;

  vec_foreach (n, bm->networks)
    bgp_rib_path_del (&n->pfx, ~0, 0);
  vec_free (bm->networks);
  while (bgp_rib_run ())
    ;
  vec_free (bm->dest_queue);
  vec_free (bm->out_queue);
  vec_free (bm->nh_queue);
  vec_free (bm->multipath_paths);
  bgp_fib_disable ();

  ASSERT (pool_elts (bm->dests) == 0);
  ASSERT (pool_elts (bm->attrs) == 0);
}
