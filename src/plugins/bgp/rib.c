/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The RIB: the destinations of the VRFs with the paths of the peers and of
 * the speaker, the choice of their best paths, RFC 4271 section 9.1, and the
 * Adj-RIB-Out of each update group. The best paths are chosen in
 * batches, after the received messages are processed. */

#include <bgp/bgp.h>
#include <vppinfra/bihash_template.c>

bgp_dest_t *
bgp_dest_find (bgp_prefix_t *pfx)
{
  bgp_main_t *bm = &bgp_main;
  clib_bihash_kv_48_8_t kv;

  clib_memcpy (kv.key, pfx, sizeof (*pfx));
  if (clib_bihash_search_inline_48_8 (&bm->dest_by_prefix, &kv))
    return 0;
  return bgp_dest_get (kv.value);
}

static bgp_dest_t *
bgp_dest_find_or_create (bgp_prefix_t *pfx)
{
  bgp_main_t *bm = &bgp_main;
  clib_bihash_kv_48_8_t kv;
  bgp_dest_t *d = bgp_dest_find (pfx);

  if (d)
    return d;

  pool_get_zero (bm->dests, d);
  d->pfx = *pfx;
  d->best = d->best_peer = d->best_attr = ~0;
  d->evpn_vni = d->evpn_l3vni = d->evpn_segment = ~0;

  clib_memcpy (kv.key, pfx, sizeof (*pfx));
  kv.value = d - bm->dests;
  clib_bihash_add_del_48_8 (&bm->dest_by_prefix, &kv, 1 /* is_add */);
  return d;
}

/* a destination is kept while it has paths, or a peer may still need its
   withdrawal */
static void
bgp_dest_maybe_free (bgp_dest_t *d)
{
  bgp_main_t *bm = &bgp_main;
  clib_bihash_kv_48_8_t kv;

  if (vec_len (d->paths) || d->n_adj_out || d->n_pending || d->in_queue || d->best_peer != ~0 ||
      d->best_attr != ~0)
    return;

  clib_memcpy (kv.key, &d->pfx, sizeof (d->pfx));
  clib_bihash_add_del_48_8 (&bm->dest_by_prefix, &kv, 0 /* is_add */);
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
  /* also when the change is one of the configuration, as a deleted peer */
  if (vec_len (bm->dest_queue) == 1)
    bgp_kick ();
}

/* from_table is ~0 for a path of the VRF of the destination */
bgp_path_t *
bgp_dest_path (bgp_dest_t *d, u32 peer_index, u32 path_id, u32 from_table)
{
  bgp_path_t *path;

  vec_foreach (path, d->paths)
    if (path->peer_index == peer_index && path->path_id == path_id &&
	path->from_table == from_table)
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

/* a path which the peer sent, not one which another VRF imported */
static int
bgp_path_is_from (bgp_path_t *path, u32 peer_index)
{
  return path->peer_index == peer_index && path->from_table == ~0;
}

/* the accepted paths of the peers, for their maximum number of prefixes */
static void
bgp_path_count (bgp_dest_t *d, bgp_path_t *path, int n)
{
  bgp_peer_t *p;

  if (path->peer_index == ~0 || path->from_table != ~0)
    return;
  p = bgp_peer_get (path->peer_index);
  p->n_received[d->pfx.af] += n;
  if (!path->rejected)
    p->n_accepted[d->pfx.af] += n;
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
    .table_id = path->from_table,
  };

  if (sw_if_index == ~0)
    return;
  if (!ip6_address_is_zero (&a->next_hop_ll))
    nh->addr.ip6 = a->next_hop_ll;
  if (ip6_address_is_link_local_unicast (&nh->addr.ip6))
    nh->sw_if_index = sw_if_index;
}

/* The next hop of the path is tracked for the destination, returns ~0 if there
   is nothing to track: a route of the speaker, or a link-local address, which is
   there while the session is */
static u32
bgp_path_nh_lock (bgp_dest_t *d, u32 peer_index, u32 from_table, u32 attr_index)
{
  bgp_path_t tmp = { .peer_index = peer_index, .from_table = from_table, .attr_index = attr_index };
  bgp_fib_nh_t nh;

  if (peer_index == ~0)
    return ~0;
  bgp_path_fib_nh (&tmp, &nh);
  if (nh.sw_if_index != ~0)
    return ~0;
  return bgp_nh_lock (from_table == ~0 ? d->pfx.table_id : from_table, &nh.addr,
		      ip46_address_is_ip4 (&nh.addr), d - bgp_main.dests);
}

/* the next hop which the import policy sets for an IPv4 or IPv6 route */
static void
bgp_import_next_hop (bgp_peer_t *p, bgp_prefix_t *pfx, bgp_policy_term_t *t, bgp_attr_t *a)
{
  ip46_address_t nh;

  if (pfx->af == BGP_AF_L2VPN_EVPN)
    return;
  if (t->next_hop_type == BGP_POLICY_NEXT_HOP_ADDRESS)
    nh = t->next_hop;
  else if (t->next_hop_type == BGP_POLICY_NEXT_HOP_PEER)
    ip_address_to_46 (&p->cfg.addr, &nh);
  else
    return;
  if (pfx->af == BGP_AF_IP6_UNICAST && ip46_address_is_ip4 (&nh))
    return;
  a->next_hop = nh;
  a->next_hop_ll = (ip6_address_t) {};
}

/* the attributes of a route of the peer after its import policy, with a
   reference, the received ones if it is rejected */
static u32
bgp_import_policy (bgp_peer_t *p, bgp_prefix_t *pfx, u32 attr_in, u8 *rejected)
{
  bgp_attr_t *in = bgp_attr_get (attr_in), a;
  bgp_policy_term_t *t;

  *rejected = 0;
  if (p->cfg.import_policy == 0)
    {
      /* RFC 8212, nothing comes from an eBGP peer without a policy, the
	 member ASes of the confederation are not eBGP peers there */
      *rejected = !bgp_peer_is_internal (p);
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

  a = bgp_attr_dup (in);
  bgp_policy_term_apply (t, &a, p->local_as, 0);
  bgp_import_next_hop (p, pfx, t, &a);
  return bgp_attr_intern (&a);
}

static u32
bgp_import (bgp_peer_t *p, bgp_prefix_t *pfx, u32 attr_in, u8 *rejected)
{
  u32 attr_index = bgp_import_policy (p, pfx, attr_in, rejected);

  if (bgp_main.rpki.reject_invalid &&
      bgp_rpki_route_state (pfx, bgp_attr_get (attr_in)) == BGP_RPKI_INVALID)
    *rejected = 1;
  return attr_index;
}

/* takes the reference of the caller to the received attributes */
void
bgp_rib_path_add (bgp_prefix_t *pfx, u32 peer_index, u32 path_id, u32 attr_in)
{
  bgp_main_t *bm = &bgp_main;
  bgp_dest_t *d = bgp_dest_find (pfx);
  bgp_path_t *path = d ? bgp_dest_path (d, peer_index, path_id, ~0) : 0;
  u32 di, nh_index = ~0, attr_index = attr_in;
  u8 rejected = 0, damped;

  if (path == 0 && peer_index != ~0 &&
      bgp_limits_admit (pfx, peer_index, bgp_attr_get (attr_in)) == 0)
    {
      bgp_attr_unlock (attr_in);
      return;
    }

  if (d == 0)
    d = bgp_dest_find_or_create (pfx);
  di = d - bm->dests;

  if (path && path->attr_in == attr_in)
    {
      bgp_attr_unlock (attr_in);
      path->stale = 0;
      return;
    }

  /* a peer which restarted may send other attributes */
  if (path && !path->stale)
    damped = bgp_damp_changed (pfx, peer_index, path_id);
  else
    damped = bgp_damp_is_suppressed (pfx, peer_index, path_id);

  if (peer_index == ~0)
    bgp_attr_lock (attr_in);
  else
    {
      attr_index = bgp_import (bgp_peer_get (peer_index), pfx, attr_in, &rejected);
      /* the new next hop is locked first, the same one stays tracked */
      nh_index = bgp_path_nh_lock (d, peer_index, ~0, attr_index);
    }

  if (peer_index != ~0)
    bgp_limits_count (pfx, bgp_attr_get (attr_in), 1);

  if (path)
    {
      if (peer_index != ~0)
	bgp_limits_count (pfx, bgp_attr_get (path->attr_in), -1);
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
  path->damped = damped;
  path->from_table = ~0;
  bgp_path_count (d, path, 1);
  bgp_dest_queue (d);
}

/* the VRF of the prefix imports the path of from_table with the attributes */
void
bgp_rib_path_import (bgp_prefix_t *pfx, bgp_path_t *src, u32 from_table, u32 attr_index)
{
  bgp_dest_t *d = bgp_dest_find (pfx);
  bgp_path_t *path = d ? bgp_dest_path (d, src->peer_index, src->path_id, from_table) : 0;
  u32 nh_index;

  if (path && path->attr_index == attr_index)
    return;
  /* it is tried again when its route changes, or at the next look at the
     memory which finds some */
  if (path == 0 && bgp_main.limits.mem_low)
    {
      bgp_main.limits.import_refused = 1;
      return;
    }

  if (d == 0)
    d = bgp_dest_find_or_create (pfx);
  nh_index = bgp_path_nh_lock (d, src->peer_index, from_table, attr_index);
  bgp_attr_lock (attr_index);
  bgp_attr_lock (attr_index);

  if (path)
    {
      bgp_attr_unlock (path->attr_in);
      bgp_attr_unlock (path->attr_index);
      if (path->nh_index != ~0)
	bgp_nh_unlock (path->nh_index, d - bgp_main.dests);
    }
  else
    {
      u32 local_id = bgp_dest_local_id (d);

      vec_add2 (d->paths, path, 1);
      *path = (bgp_path_t) {
	.peer_index = src->peer_index,
	.path_id = src->path_id,
	.local_id = local_id,
	.from_table = from_table,
      };
    }
  path->attr_in = path->attr_index = attr_index;
  path->nh_index = nh_index;
  bgp_dest_queue (d);
}

/* the import policy of the peer changed, or what the policies of all peers
   depend on with ~0 */
void
bgp_rib_peer_reimport (u32 peer_index)
{
  bgp_main_t *bm = &bgp_main;
  bgp_dest_t *d;
  bgp_peer_t *p;

  pool_foreach (d, bm->dests)
    {
      bgp_path_t *path;

      vec_foreach (path, d->paths)
	{
	  u32 attr_index, nh_index;
	  u8 rejected;

	  if (path->peer_index == ~0 || path->from_table != ~0 ||
	      (peer_index != ~0 && path->peer_index != peer_index))
	    continue;

	  p = bgp_peer_get (path->peer_index);
	  attr_index = bgp_import (p, &d->pfx, path->attr_in, &rejected);
	  if (attr_index == path->attr_index && rejected == path->rejected)
	    {
	      bgp_attr_unlock (attr_index);
	      continue;
	    }

	  /* the policy may set another next hop */
	  nh_index = bgp_path_nh_lock (d, path->peer_index, ~0, attr_index);
	  if (path->nh_index != ~0)
	    bgp_nh_unlock (path->nh_index, d - bm->dests);
	  path->nh_index = nh_index;
	  bgp_path_count (d, path, -1);
	  bgp_attr_unlock (path->attr_index);
	  path->attr_index = attr_index;
	  path->rejected = rejected;
	  bgp_path_count (d, path, 1);
	  bgp_dest_queue (d);
	}
    }

  pool_foreach (p, bm->peers)
    if (peer_index == ~0 || p - bm->peers == peer_index)
      bgp_peer_prefix_check (p);
}

void
bgp_rib_reimport_all (void)
{
  bgp_rib_peer_reimport (~0);
}

void
bgp_dest_path_del (bgp_dest_t *d, bgp_path_t *path)
{
  u32 peer_index = path->peer_index, path_id = path->path_id, from_table = path->from_table;

  if (peer_index != ~0 && from_table == ~0)
    bgp_limits_count (&d->pfx, bgp_attr_get (path->attr_in), -1);
  bgp_attr_unlock (path->attr_in);
  bgp_attr_unlock (path->attr_index);
  bgp_path_count (d, path, -1);
  if (path->nh_index != ~0)
    bgp_nh_unlock (path->nh_index, d - bgp_main.dests);
  vec_del1 (d->paths, path - d->paths);
  bgp_dest_queue (d);
  /* its peer may go away before the destination is looked at */
  if (from_table == ~0)
    bgp_vrf_import_path_del (&d->pfx, peer_index, path_id);
}

void
bgp_rib_path_del (bgp_prefix_t *pfx, u32 peer_index, u32 path_id)
{
  bgp_dest_t *d = bgp_dest_find (pfx);
  bgp_path_t *path;

  if (d && (path = bgp_dest_path (d, peer_index, path_id, ~0)))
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
bgp_path_cmp_multipath_why (bgp_path_t *pa, bgp_path_t *pb, char **why)
{
  bgp_attr_t *a = bgp_attr_get (pa->attr_index), *b = bgp_attr_get (pb->attr_index);
  bgp_peer_t *peer_a, *peer_b;
  u32 x, y;

  /* a route of a peer which did not come back in its restart time is the last
     choice, RFC 9494 section 4.3 */
  *why = "long-lived stale";
  if (a->llgr_stale != b->llgr_stale)
    return a->llgr_stale ? 1 : -1;

  /* a MAC address is where it moved to last, or where it is static, before
     all else, RFC 7432 section 15 */
  if (a->evpn && b->evpn)
    {
      u8 static_a, static_b;

      *why = "static address";
      x = bgp_evpn_mac_mobility (a, &static_a);
      y = bgp_evpn_mac_mobility (b, &static_b);
      if (static_a != static_b)
	return static_a ? -1 : 1;
      *why = "sequence number";
      if (x != y)
	return x > y ? -1 : 1;
    }

  *why = "local preference";
  if (bgp_path_local_pref (a) != bgp_path_local_pref (b))
    return bgp_path_local_pref (a) > bgp_path_local_pref (b) ? -1 : 1;

  *why = "route of the speaker";
  if ((pa->peer_index == ~0) != (pb->peer_index == ~0))
    return pa->peer_index == ~0 ? -1 : 1;
  if (pa->peer_index == ~0)
    return 0;

  *why = "AS path length";
  x = bgp_as_path_len (a->as_path);
  y = bgp_as_path_len (b->as_path);
  if (x != y)
    return x < y ? -1 : 1;

  *why = "origin";
  if (a->origin != b->origin)
    return a->origin < b->origin ? -1 : 1;

  *why = "MED";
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
  *why = "eBGP over iBGP";
  /* a peer in another member AS of the confederation is not an eBGP
     peer there, RFC 5065 section 5.3 */
  if (bgp_peer_is_internal (peer_a) != bgp_peer_is_internal (peer_b))
    return bgp_peer_is_internal (peer_a) ? 1 : -1;

  return 0;
}

int
bgp_path_cmp_multipath (bgp_path_t *pa, bgp_path_t *pb)
{
  char *why;

  return bgp_path_cmp_multipath_why (pa, pb, &why);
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
bgp_path_cmp_why (bgp_path_t *pa, bgp_path_t *pb, char **why)
{
  bgp_attr_t *a = bgp_attr_get (pa->attr_index), *b = bgp_attr_get (pb->attr_index);
  bgp_peer_t *peer_a, *peer_b;
  u32 x, y;
  int r;

  r = bgp_path_cmp_multipath_why (pa, pb, why);
  if (r)
    return r;

  *why = "route of another VRF";
  if (pa->from_table != pb->from_table)
    return pa->from_table == ~0		   ? -1 :
	   pb->from_table == ~0		   ? 1 :
	   pa->from_table < pb->from_table ? -1 :
					     1;
  if (pa->peer_index == ~0)
    return (pa->path_id > pb->path_id) - (pa->path_id < pb->path_id);

  peer_a = bgp_peer_get (pa->peer_index);
  peer_b = bgp_peer_get (pb->peer_index);
  *why = "router ID";
  x = bgp_path_router_id (peer_a, a);
  y = bgp_path_router_id (peer_b, b);
  if (x != y)
    return x < y ? -1 : 1;

  /* the shorter CLUSTER_LIST, RFC 4456 section 9 */
  *why = "cluster list length";
  x = vec_len (a->cluster_list);
  y = vec_len (b->cluster_list);
  if (x != y)
    return x < y ? -1 : 1;

  *why = "address of the peer";
  r = ip_address_cmp (&peer_a->cfg.addr, &peer_b->cfg.addr);
  if (r || pa->path_id == pb->path_id)
    return r;

  *why = "path identifier";
  /* the paths of a peer with add-path, RFC 7911 */
  return pa->path_id < pb->path_id ? -1 : 1;
}

static int
bgp_path_cmp (bgp_path_t *pa, bgp_path_t *pb)
{
  char *why;

  return bgp_path_cmp_why (pa, pb, &why);
}

/* why the path is not the best one, 0 if it is */
char *
bgp_path_why (bgp_dest_t *d, bgp_path_t *path)
{
  char *why = 0;

  if (path->rejected)
    return "rejected by the import policy";
  if (path->damped)
    return "it flapped";
  if (!bgp_nh_is_reachable (path->nh_index))
    return "its next hop is not reachable";
  if (d->in_queue || d->best == ~0)
    return "the best path is not chosen yet";
  if (path - d->paths == d->best)
    return 0;
  bgp_path_cmp_why (path, vec_elt_at_index (d->paths, d->best), &why);
  return why;
}

/* the established connections of the VRF and the family of the destination
   get it into their Adj-RIB-Out, only those which send all paths with
   add-path if the best path did not change */
static void
bgp_dest_advertise (bgp_dest_t *d, int add_path_only)
{
  bgp_main_t *bm = &bgp_main;
  bgp_group_t *g;

  pool_foreach (g, bm->groups)
    {
      if (g->table_id != d->pfx.table_id || (g->afs & 1 << d->pfx.af) == 0 ||
	  hash_get (g->pending[d->pfx.af], d - bm->dests) ||
	  (add_path_only && (g->add_path_tx & 1 << d->pfx.af) == 0))
	continue;

      hash_set (g->pending[d->pfx.af], d - bm->dests, 1);
      d->n_pending++;
      if (!g->in_out_queue)
	{
	  g->in_out_queue = 1;
	  vec_add1 (bm->out_queue, g - bm->groups);
	}
    }
}

int
bgp_path_is_usable (bgp_path_t *path)
{
  return !path->rejected && !path->damped && bgp_nh_is_reachable (path->nh_index);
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
   same neighbor AS unless the VRF takes those of any. */
static bgp_fib_nh_t *
bgp_dest_multipath (bgp_dest_t *d, bgp_path_t *best, u32 max)
{
  bgp_main_t *bm = &bgp_main;
  bgp_path_t *path, *paths = bm->multipath_paths;
  bgp_fib_nh_t *nhs = 0, *nh;
  u32 first_as = bgp_as_path_first (bgp_attr_get (best->attr_index)->as_path);
  u8 same_as = !bgp_peer_is_internal (bgp_peer_get (best->peer_index)) &&
	       !bgp_speaker_config (d->pfx.table_id)->multipath_any_as;

  vec_reset_length (paths);
  vec_foreach (path, d->paths)
    if (bgp_path_is_usable (path) && bgp_path_cmp_multipath (path, best) == 0 &&
	(!same_as || bgp_as_path_first (bgp_attr_get (path->attr_index)->as_path) == first_as))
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

  /* coverity[overflow_assign] - ~0 means no best path */
  d->best = best ? best - d->paths : ~0;
  if (best)
    {
      best_peer = best->peer_index;
      best_attr = best->attr_index;
      if (max > 1 && best_peer != ~0 && d->pfx.af != BGP_AF_L2VPN_EVPN)
	multipath = bgp_dest_multipath (d, best, max);
    }

  if (d->pfx.af != BGP_AF_L2VPN_EVPN)
    bgp_aggregates_dest_update (d);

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

/* the index of the attributes, with a reference, ~0 if the route does not fit
   into an UPDATE for the peers of the group, RFC 8654 section 4 */
static u32
bgp_export_intern (bgp_group_t *g, bgp_dest_t *d, bgp_attr_t *a)
{
  if (bgp_update_fits (g, &d->pfx, a))
    return bgp_attr_intern (a);

  bgp_log_warn ("%U is not advertised to update group %u, its attributes are longer than a message",
		format_bgp_prefix, &d->pfx, (u32) (g - bgp_main.groups));
  bgp_attr_free (a);
  return ~0;
}

/* the attributes of the path for the peer of the connection, with a
   reference, ~0 if the path is not advertised to it */
static u32
bgp_export (bgp_group_t *g, bgp_dest_t *d, bgp_path_t *path)
{
  bgp_peer_t *from = 0;
  u8 is_ip4 = d->pfx.af == BGP_AF_IP4_UNICAST;
  /* the families of the next hops the group takes for the route, an IPv6
     one of IPv4 unicast with RFC 8950 */
  u8 nh4_ok = is_ip4, nh6_ok = !is_ip4 || g->ext_nh, nh_is_ip4, lcl_is_ip4;
  u8 internal = g->is_ibgp || g->is_confed;
  bgp_policy_next_hop_t next_hop_type = BGP_POLICY_NEXT_HOP_NONE;
  bgp_attr_t *a, out = {};
  ip6_address_t *global;
  ip46_address_t nh;
  u64 *ec;

  if (vec_len (bgp_main.aggregates) && bgp_aggregates_suppress (&d->pfx))
    return ~0;

  a = bgp_attr_get (path->attr_index);
  if (path->peer_index != ~0)
    {
      from = bgp_peer_get (path->peer_index);
      /* a route of an iBGP peer goes to the other iBGP peers only if the
	 speaker reflects it: from a client to all, from a non-client to the
	 clients, RFC 4456 section 6. A client gets its own routes back, and
	 drops them by their ORIGINATOR_ID, section 8. */
      if (bgp_peer_is_ibgp (from) && g->is_ibgp && !from->cfg.route_reflector_client &&
	  !g->route_reflector_client)
	return ~0;
    }

  /* an eBGP peer drops the routes whose AS path has its AS, the ones it
     sent among them */
  if (!g->is_ibgp && !g->allowas_out && bgp_as_path_contains (a->as_path, g->peer_as))
    return ~0;

  /* a long-lived stale route stays among the speakers which know what it is,
     RFC 9494 section 4.3 */
  if (a->llgr_stale && !g->llgr)
    return ~0;

  /* RFC 8212, nothing goes to an eBGP peer without an export policy */
  if (!internal && g->export_policy == 0)
    return ~0;

  /* NO_EXPORT stays in the confederation, NO_EXPORT_SUBCONFED in the
     member AS, RFC 1997 */
  if (bgp_attr_has_community (a, BGP_COMMUNITY_NO_ADVERTISE))
    return ~0;
  if (!internal && bgp_attr_has_community (a, BGP_COMMUNITY_NO_EXPORT))
    return ~0;
  if (!g->is_ibgp && bgp_attr_has_community (a, BGP_COMMUNITY_NO_EXPORT_SUBCONFED))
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
    if (internal || (*ec >> 56 & BGP_EXT_COMMUNITY_NON_TRANSITIVE) == 0)
      vec_add1 (out.ext_communities, *ec);
  out.pmsi = vec_dup (a->pmsi);
  out.evpn = vec_dup (a->evpn);
  out.unknown = vec_dup (a->unknown);

  if (internal)
    {
      out.has_local_pref = 1;
      out.local_pref = bgp_path_local_pref (a);
      out.has_med = a->has_med;
      out.med = a->med;
    }

  /* a reflected route gets the ORIGINATOR_ID and the cluster, RFC 4456
     section 8 */
  if (from && bgp_peer_is_ibgp (from) && g->is_ibgp)
    {
      out.originator_id.as_u32 =
	a->originator_id.as_u32 ? a->originator_id.as_u32 : from->remote_id.as_u32;
      vec_add1 (out.cluster_list, g->cluster_id.as_u32);
      vec_append (out.cluster_list, a->cluster_list);
    }
  else if (from == 0)
    {
      /* a MED of a neighbor AS does not go to another one */
      out.has_med = a->has_med;
      out.med = a->med;
    }

  if (g->export_policy)
    {
      bgp_policy_term_t *t = bgp_policy_eval (g->export_policy, &d->pfx, &out);

      if (t == 0)
	{
	  bgp_attr_free (&out);
	  return ~0;
	}

      /* before the policy prepends the AS of the speaker, which may be a
	 private one */
      if (g->remove_private_as && !internal)
	{
	  bgp_as_path_strip_confed (&out.as_path);
	  if (g->remove_private_as == BGP_REMOVE_PRIVATE_AS_ALL ||
	      bgp_as_path_is_private (out.as_path))
	    bgp_as_path_remove_private (&out.as_path);
	}
      bgp_policy_term_apply (t, &out, g->local_as, g->is_confed);
      next_hop_type = t->next_hop_type;
      nh = t->next_hop;
    }

  /* the member AS goes into the segment of the confederation, a route
     leaves the confederation without it, with its AS, RFC 5065 section
     5.3 */
  if (g->is_confed)
    bgp_as_path_prepend_confed (&out.as_path, g->local_as);
  else if (!g->is_ibgp)
    {
      out.has_local_pref = 0;
      out.local_pref = 0;
      bgp_as_path_strip_confed (&out.as_path);
      if (g->dual_as)
	bgp_as_path_prepend (&out.as_path, g->dual_as);
      bgp_as_path_prepend (&out.as_path, g->local_as);
    }

  /* the next hop of an iBGP route is kept, but a link-local one or one of
     a family the group does not take, the speaker is the next hop of the
     others, which needs a local address of a family the group takes. Over
     a link-local session it is a global address of the interface with the
     link-local one, RFC 2545 section 3. The next hop of a route which the
     VRF imported is in another one, and the export policy may choose. */
  /* of an EVPN route it is the end of the tunnel, which stays the same */
  if (d->pfx.af == BGP_AF_L2VPN_EVPN)
    {
      out.next_hop = a->next_hop;
      return bgp_export_intern (g, d, &out);
    }

  if (next_hop_type == BGP_POLICY_NEXT_HOP_ADDRESS && (ip46_address_is_ip4 (&nh) ? nh4_ok : nh6_ok))
    {
      out.next_hop = nh;
      return bgp_export_intern (g, d, &out);
    }

  nh_is_ip4 = ip46_address_is_ip4 (&a->next_hop);
  lcl_is_ip4 = ip46_address_is_ip4 (&g->lcl_ip);
  if (from && path->from_table == ~0 && next_hop_type != BGP_POLICY_NEXT_HOP_SELF &&
      ((internal && !g->next_hop_self) || next_hop_type == BGP_POLICY_NEXT_HOP_UNCHANGED) &&
      (nh_is_ip4 ? nh4_ok : nh6_ok) &&
      (nh_is_ip4 || !ip6_address_is_link_local_unicast (&a->next_hop.ip6)))
    out.next_hop = a->next_hop;
  else if (!(lcl_is_ip4 ? nh4_ok : nh6_ok))
    {
      bgp_attr_free (&out);
      return ~0;
    }
  else if (!lcl_is_ip4 && g->sw_if_index != ~0 && (global = bgp_ip6_global (g->sw_if_index)))
    {
      out.next_hop.ip6 = *global;
      out.next_hop_ll = g->lcl_ip.ip6;
    }
  else
    out.next_hop = g->lcl_ip;

  return bgp_export_intern (g, d, &out);
}

static void
bgp_group_adj_out_set (bgp_group_t *g, bgp_af_t af, bgp_dest_t *d, u64 key, u32 attr_index)
{
  uword *p = hash_get (g->adj_out[af], key);

  if (p)
    {
      bgp_attr_unlock (p[0]);
      if (attr_index == ~0)
	{
	  d->n_adj_out--;
	  hash_unset (g->adj_out[af], key);
	  return;
	}
    }
  if (attr_index != ~0)
    {
      if (p == 0)
	d->n_adj_out++;
      hash_set (g->adj_out[af], key, attr_index);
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

static void
bgp_flush_add (bgp_flush_t *f, u64 key, u32 attr_index)
{
  uword *p = hash_get (f->groups, attr_index);

  if (p == 0)
    {
      hash_set (f->groups, attr_index, vec_len (f->attrs));
      vec_add1 (f->attrs, attr_index);
      vec_add1 (f->by_attr, 0);
      p = hash_get (f->groups, attr_index);
    }
  /* coverity[null_returns] - the group has just been added */
  vec_add1 (f->by_attr[p[0]], key);
}

/* the withdrawals and the UPDATEs go to the connections */
static void
bgp_flush_send (bgp_group_t *g, u32 *conns, bgp_af_t af, bgp_flush_t *f)
{
  u32 *ai;

  if (vec_len (conns) && vec_len (f->withdrawn))
    bgp_withdraw_send (g, conns, af, f->withdrawn);

  vec_foreach (ai, f->attrs)
    {
      if (vec_len (conns))
	bgp_update_send (g, conns, af, *ai, f->by_attr[ai - f->attrs]);
      vec_free (f->by_attr[ai - f->attrs]);
    }

  hash_free (f->groups);
  vec_free (f->withdrawn);
  vec_free (f->by_attr);
  vec_free (f->attrs);
}

/* the route of the key gets the attributes, with their reference, or is
   withdrawn with ~0 */
static void
bgp_group_route_set (bgp_group_t *g, bgp_af_t af, bgp_dest_t *d, u64 key, u32 attr_index,
		     bgp_flush_t *f)
{
  uword *old = hash_get (g->adj_out[af], key);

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
	  bgp_group_adj_out_set (g, af, d, key, ~0);
	}
      return;
    }

  bgp_flush_add (f, key, attr_index);
  bgp_group_adj_out_set (g, af, d, key, attr_index);
}

static void
bgp_group_unhold (bgp_group_t *g, bgp_af_t af, bgp_dest_t *d)
{
  u32 di = d - bgp_main.dests;

  if (hash_get (g->held[af], di) == 0)
    return;
  hash_unset (g->held[af], di);
  d->n_pending--;
}

/* A network is advertised once per advertisement interval, RFC 4271 section
   9.2.1.1, the first time at once, a withdrawal always. Returns 1 if the
   attributes, whose reference it takes then, have to wait. */
static int
bgp_group_hold (bgp_group_t *g, bgp_af_t af, bgp_dest_t *d, u32 attr_index, f64 now)
{
  u32 di = d - bgp_main.dests;
  uword *old = hash_get (g->adj_out[af], bgp_adj_out_key (di, 0));
  uword *sent = hash_get (g->sent_at[af], di);
  f64 due = sent ? sent[0] * 1e-3 + g->advertisement_interval : 0;

  if (attr_index == ~0 || (old && old[0] == attr_index))
    {
      bgp_group_unhold (g, af, d);
      return 0;
    }

  if (now >= due)
    {
      bgp_group_unhold (g, af, d);
      hash_set (g->sent_at[af], di, (uword) (now * 1e3));
      /* sent_at is cleaned up then */
      if (g->held_at == 0)
	g->held_at = now + g->advertisement_interval;
      return 0;
    }

  bgp_attr_unlock (attr_index);
  if (hash_get (g->held[af], di) == 0)
    {
      hash_set (g->held[af], di, 1);
      d->n_pending++;
    }
  g->held_at = bgp_timer_min (g->held_at, due);
  return 1;
}

/* the connections which got the Adj-RIB-Out of the family */
static u32 *
bgp_group_synced_conns (bgp_group_t *g, bgp_af_t af)
{
  u32 *conns = 0, *ci;

  vec_foreach (ci, g->conns)
    if ((bgp_conn_get (*ci)->replay_afs & 1 << af) == 0)
      vec_add1 (conns, *ci);
  return conns;
}

/* flushes at most budget destinations, returns how many */
static u32
bgp_group_flush_af (bgp_group_t *g, bgp_af_t af, u32 budget)
{
  bgp_flush_t f = { .groups = hash_create (0, sizeof (uword)) };
  f64 now = vlib_time_now (vlib_get_main ());
  u32 *conns, first, n;
  hash_pair_t *hp;

  if (vec_len (g->flushing[af]) == 0)
    {
      hash_foreach_pair (hp, g->pending[af], ({ vec_add1 (g->flushing[af], hp->key); }));
      hash_free (g->pending[af]);
      g->flush_next[af] = 0;
    }

  first = g->flush_next[af];
  n = clib_min (budget, vec_len (g->flushing[af]) - first);
  for (u32 i = first; i < first + n; i++)
    {
      u32 di = g->flushing[af][i];
      bgp_dest_t *d = bgp_dest_get (di);
      bgp_path_t *path;

      d->n_pending--;
      if ((g->add_path_tx & 1 << af) == 0)
	{
	  u32 attr_index = ~0;

	  if (d->best != ~0)
	    attr_index = bgp_export (g, d, vec_elt_at_index (d->paths, d->best));
	  if (g->advertisement_interval && bgp_group_hold (g, af, d, attr_index, now))
	    continue;
	  bgp_group_route_set (g, af, d, bgp_adj_out_key (di, 0), attr_index, &f);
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
		  attr_index = bgp_export (g, d, path);
		break;
	      }
	  bgp_group_route_set (g, af, d, bgp_adj_out_key (di, id), attr_index, &f);
	}
    }

  conns = bgp_group_synced_conns (g, af);
  bgp_flush_send (g, conns, af, &f);
  vec_free (conns);

  /* the destinations which are not needed any more */
  for (u32 i = first; i < first + n; i++)
    bgp_dest_maybe_free (bgp_dest_get (g->flushing[af][i]));

  g->flush_next[af] += n;
  if (g->flush_next[af] == vec_len (g->flushing[af]))
    vec_free (g->flushing[af]);
  return n;
}

/* the keys which a connection had from its old group go away */
static void
bgp_conn_old_keys_free (bgp_conn_t *c, bgp_af_t af)
{
  u64 *key;

  vec_foreach (key, c->old_keys[af])
    {
      bgp_dest_t *d = bgp_dest_get (bgp_adj_out_key_dest (*key));

      d->n_pending--;
      bgp_dest_maybe_free (d);
    }
  vec_free (c->old_keys[af]);
}

/* a new connection of the group gets its Adj-RIB-Out, and the withdrawals
   of what it had from its old group */
static void
bgp_group_replay_af (bgp_group_t *g, bgp_conn_t *c, bgp_af_t af)
{
  bgp_flush_t f = { .groups = hash_create (0, sizeof (uword)) };
  u32 *conns = 0;
  u64 key, *k;
  u32 ai;

  vec_foreach (k, c->old_keys[af])
    if (hash_get (g->adj_out[af], *k) == 0)
      vec_add1 (f.withdrawn, *k);

  hash_foreach (key, ai, g->adj_out[af], ({ bgp_flush_add (&f, key, ai); }));

  vec_add1 (conns, c - bgp_main.conns);
  bgp_flush_send (g, conns, af, &f);
  vec_free (conns);
  bgp_conn_old_keys_free (c, af);
}

/* 1 while the group has destinations to flush */
static int
bgp_group_busy (bgp_group_t *g)
{
  for (int af = 0; af < BGP_N_AFS; af++)
    if (hash_elts (g->pending[af]) || vec_len (g->flushing[af]))
      return 1;
  return 0;
}

/* returns the part of the budget used, a new connection gets the whole
   Adj-RIB-Out of a family, and its End-of-RIB, once the flush of the family
   which is in progress is done */
static u32
bgp_group_flush (bgp_group_t *g, u32 budget)
{
  u32 n = 0, *ci;

  for (int af = 0; af < BGP_N_AFS; af++)
    if (hash_elts (g->pending[af]) || vec_len (g->flushing[af]))
      n += bgp_group_flush_af (g, af, budget - n);

  vec_foreach (ci, g->conns)
    {
      bgp_conn_t *c = bgp_conn_get (*ci);

      for (int af = 0; af < BGP_N_AFS; af++)
	{
	  if (vec_len (g->flushing[af]))
	    continue;
	  if (c->replay_afs & 1 << af)
	    {
	      /* a refresh with its begin and end, RFC 7313 */
	      if (c->refresh_tx_afs & 1 << af)
		bgp_route_refresh_send (c, af, BGP_RR_BORR);
	      n += hash_elts (g->adj_out[af]);
	      bgp_group_replay_af (g, c, af);
	      if (c->refresh_tx_afs & 1 << af)
		bgp_route_refresh_send (c, af, BGP_RR_EORR);
	    }
	  if (c->eor_pending & 1 << af)
	    bgp_eor_send (c, af);
	  c->replay_afs &= ~(1 << af);
	  c->eor_pending &= ~(1 << af);
	  c->refresh_tx_afs &= ~(1 << af);
	}
    }

  return clib_min (n, budget);
}

static void
bgp_group_queue (bgp_group_t *g)
{
  bgp_main_t *bm = &bgp_main;

  if (g->in_out_queue)
    return;
  g->in_out_queue = 1;
  vec_add1 (bm->out_queue, g - bm->groups);
}

static void
bgp_group_pending_add_all (bgp_group_t *g, bgp_af_t af)
{
  bgp_main_t *bm = &bgp_main;
  bgp_dest_t *d;

  pool_foreach (d, bm->dests)
    if (d->pfx.table_id == g->table_id && d->pfx.af == af &&
	hash_get (g->pending[af], d - bm->dests) == 0)
      {
	hash_set (g->pending[af], d - bm->dests, 1);
	d->n_pending++;
      }
  bgp_group_queue (g);
}

/* the key of the group of an established connection */
static void
bgp_group_key (bgp_conn_t *c, bgp_group_t *k)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  int is_ibgp = bgp_peer_is_ibgp (p);

  *k = (bgp_group_t) {
    .table_id = p->cfg.table_id,
    .local_as = bgp_peer_open_as (p),
    .peer_as = is_ibgp ? 0 : p->cfg.remote_as,
    .cluster_id = p->cluster_id,
    .lcl_ip = c->lcl_ip,
    .sw_if_index = p->cfg.sw_if_index,
    .is_ibgp = is_ibgp,
    .is_confed = p->is_confed,
    .route_reflector_client = p->cfg.route_reflector_client,
    .as4 = (c->caps & BGP_PEER_CAP_AS4) != 0,
    .afs = c->afs,
    .add_path_tx = c->add_path_tx,
    .ext_nh = c->ext_nh,
    .ext_msg = (c->caps & BGP_PEER_CAP_EXTENDED_MESSAGE) != 0,
    .llgr = (c->caps & BGP_PEER_CAP_LLGR) != 0,
    .next_hop_self = p->cfg.next_hop_self,
    .remove_private_as = p->cfg.remove_private_as,
    .allowas_out = p->cfg.allowas_out,
    .dual_as = p->cfg.local_as_dual && p->speaker_as != p->local_as ? p->speaker_as : 0,
    .advertisement_interval = p->cfg.advertisement_interval,
    .export_policy = p->cfg.export_policy,
  };
}

static int
bgp_group_key_equal (bgp_group_t *a, bgp_group_t *b)
{
  return a->table_id == b->table_id && a->local_as == b->local_as && a->peer_as == b->peer_as &&
	 a->cluster_id.as_u32 == b->cluster_id.as_u32 &&
	 ip46_address_is_equal (&a->lcl_ip, &b->lcl_ip) && a->sw_if_index == b->sw_if_index &&
	 a->is_ibgp == b->is_ibgp && a->is_confed == b->is_confed &&
	 a->route_reflector_client == b->route_reflector_client && a->as4 == b->as4 &&
	 a->afs == b->afs && a->add_path_tx == b->add_path_tx && a->ext_nh == b->ext_nh &&
	 a->ext_msg == b->ext_msg && a->llgr == b->llgr && a->next_hop_self == b->next_hop_self &&
	 a->remove_private_as == b->remove_private_as && a->allowas_out == b->allowas_out &&
	 a->dual_as == b->dual_as && a->advertisement_interval == b->advertisement_interval &&
	 vec_is_equal (a->export_policy, b->export_policy);
}

/* the connection joins the group of its key, a new one if there is none,
   and gets the Adj-RIB-Out of the group when it is flushed next */
static void
bgp_group_join (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  bgp_group_t k, *i, *g = 0;

  bgp_group_key (c, &k);
  pool_foreach (i, bm->groups)
    if (g == 0 && bgp_group_key_equal (i, &k))
      g = i;

  if (g == 0)
    {
      pool_get (bm->groups, g);
      *g = k;
      g->export_policy = vec_dup (k.export_policy);
      for (int af = 0; af < BGP_N_AFS; af++)
	if (g->afs & 1 << af)
	  bgp_group_pending_add_all (g, af);
    }

  vec_add1 (g->conns, c - bm->conns);
  c->group_index = g - bm->groups;
  c->replay_afs = c->afs;
  bgp_group_queue (g);
}

/* the connection leaves its group, which goes away with its last one */
static void
bgp_group_leave (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  bgp_group_t *g = pool_elt_at_index (bm->groups, c->group_index);
  u32 *dests = 0, *di, ai;
  hash_pair_t *hp;
  u64 key;

  vec_del1 (g->conns, vec_search (g->conns, c - bm->conns));
  c->group_index = ~0;
  if (vec_len (g->conns))
    return;

  for (int af = 0; af < BGP_N_AFS; af++)
    {
      hash_foreach (key, ai, g->adj_out[af], ({
		      u32 i = bgp_adj_out_key_dest (key);

		      bgp_attr_unlock (ai);
		      bgp_dest_get (i)->n_adj_out--;
		      vec_add1 (dests, i);
		    }));
      hash_foreach_pair (hp, g->pending[af], ({
			   bgp_dest_get (hp->key)->n_pending--;
			   vec_add1 (dests, hp->key);
			 }));
      hash_foreach_pair (hp, g->held[af], ({
			   bgp_dest_get (hp->key)->n_pending--;
			   vec_add1 (dests, hp->key);
			 }));
      for (u32 i = g->flush_next[af]; i < vec_len (g->flushing[af]); i++)
	{
	  bgp_dest_get (g->flushing[af][i])->n_pending--;
	  vec_add1 (dests, g->flushing[af][i]);
	}
      hash_free (g->adj_out[af]);
      hash_free (g->pending[af]);
      hash_free (g->held[af]);
      hash_free (g->sent_at[af]);
      vec_free (g->flushing[af]);
    }

  vec_foreach (di, dests)
    if (!pool_is_free_index (bm->dests, *di))
      bgp_dest_maybe_free (bgp_dest_get (*di));

  vec_free (dests);
  vec_free (g->conns);
  vec_free (g->export_policy);
  pool_put (bm->groups, g);
}

/* the export policy of the peer, or its terms, changed: the routes which
   change are sent again, in another group if it needs one */
void
bgp_rib_peer_reexport (u32 peer_index)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p = bgp_peer_get (peer_index);
  bgp_group_t k, *g;
  bgp_conn_t *c;
  u64 key;
  u32 ai;

  if (p->established_conn == ~0)
    return;

  c = bgp_conn_get (p->established_conn);
  g = pool_elt_at_index (bm->groups, c->group_index);
  bgp_group_key (c, &k);
  if (bgp_group_key_equal (g, &k))
    {
      for (int af = 0; af < BGP_N_AFS; af++)
	if (g->afs & 1 << af)
	  bgp_group_pending_add_all (g, af);
      return;
    }

  /* what the connection got from its old group is withdrawn when the new
     one does not have it, unless it gets it from there already */
  for (int af = 0; af < BGP_N_AFS; af++)
    {
      if (c->replay_afs & 1 << af)
	continue;
      hash_foreach (key, ai, g->adj_out[af], ({
		      vec_add1 (c->old_keys[af], key);
		      bgp_dest_get (bgp_adj_out_key_dest (key))->n_pending++;
		    }));
    }
  bgp_group_leave (c);
  bgp_group_join (c);
}

/* the initial advertisement of the routes to an established peer */
void
bgp_rib_conn_up (bgp_conn_t *c)
{
  c->eor_pending = c->afs;
  bgp_group_join (c);
}

/* sends the routes of the family again, RFC 2918 */
void
bgp_rib_refresh (bgp_conn_t *c, bgp_af_t af)
{
  c->replay_afs |= 1 << af;
  /* not before the End-of-RIB of the initial routes, RFC 7313 section 4 */
  if (c->caps & BGP_PEER_CAP_ENHANCED_ROUTE_REFRESH && (c->eor_pending & 1 << af) == 0)
    c->refresh_tx_afs |= 1 << af;
  bgp_group_queue (pool_elt_at_index (bgp_main.groups, c->group_index));
}

/* the routes in the network are advertised again, or not any more */
void
bgp_rib_readvertise (bgp_prefix_t *in)
{
  bgp_dest_t *d;

  pool_foreach (d, bgp_main.dests)
    if (bgp_prefix_covers (in, &d->pfx))
      bgp_dest_advertise (d, 0 /* add_path_only */);
  bgp_kick ();
}

/* what the export policies depend on changed */
void
bgp_rib_reexport_all (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_group_t *g;

  pool_foreach (g, bm->groups)
    for (int af = 0; af < BGP_N_AFS; af++)
      if (g->afs & 1 << af)
	bgp_group_pending_add_all (g, af);
  bgp_kick ();
}

void
bgp_rib_conn_down (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  bgp_dest_t *d;

  /* the paths of the families of a graceful restart stay as stale ones, a
     deleted path is replaced by the last one */
  pool_foreach (d, bm->dests)
    /* coverity[overflow_const] - an empty vector ends the loop at once */
    for (int i = vec_len (d->paths) - 1; i >= 0; i--)
      {
	bgp_path_t *path = vec_elt_at_index (d->paths, i);

	if (!bgp_path_is_from (path, c->peer_index))
	  continue;
	if (c->stale_afs & 1 << d->pfx.af)
	  path->stale = 1;
	else
	  bgp_dest_path_del (d, path);
      }

  for (int af = 0; af < BGP_N_AFS; af++)
    bgp_conn_old_keys_free (c, af);
  bgp_group_leave (c);
  c->replay_afs = c->eor_pending = c->refresh_tx_afs = 0;
}

/* the paths of the peer in the families are stale until it sends them again */
void
bgp_rib_peer_mark_stale (u32 peer_index, u8 afs)
{
  bgp_dest_t *d;
  bgp_path_t *path;

  pool_foreach (d, bgp_main.dests)
    if (afs & 1 << d->pfx.af)
      vec_foreach (path, d->paths)
	if (bgp_path_is_from (path, peer_index))
	  path->stale = 1;
}

/* The stale paths of the peer in the families get the community LLGR_STALE,
   those with NO_LLGR go away, RFC 9494 section 4.2 */
void
bgp_rib_peer_llgr (u32 peer_index, u8 afs)
{
  bgp_dest_t *d;

  pool_foreach (d, bgp_main.dests)
    {
      if ((afs & 1 << d->pfx.af) == 0)
	continue;
      /* coverity[overflow_const] - an empty vector ends the loop at once */
      for (int i = vec_len (d->paths) - 1; i >= 0; i--)
	{
	  bgp_path_t *path = vec_elt_at_index (d->paths, i);
	  bgp_attr_t *in = bgp_attr_get (path->attr_in), a;

	  if (!bgp_path_is_from (path, peer_index) || !path->stale)
	    continue;
	  if (bgp_attr_has_community (in, BGP_COMMUNITY_NO_LLGR))
	    {
	      bgp_dest_path_del (d, path);
	      continue;
	    }
	  if (in->llgr_stale)
	    continue;

	  a = bgp_attr_dup (in);
	  vec_add1 (a.communities, BGP_COMMUNITY_LLGR_STALE);
	  /* the path is there, it stays where it is */
	  bgp_rib_path_add (&d->pfx, peer_index, path->path_id, bgp_attr_intern (&a));
	  path->stale = 1;
	}
    }
  bgp_kick ();
}

/* the destinations which waited for the advertisement interval of their group
   are flushed, returns when the next one is due, 0 if there is none */
f64
bgp_rib_held_run (f64 now)
{
  bgp_group_t *g;
  hash_pair_t *hp;
  f64 next = 0;
  u32 *dis = 0, *di;

  pool_foreach (g, bgp_main.groups)
    {
      if (g->held_at == 0)
	continue;
      if (now < g->held_at)
	{
	  next = bgp_timer_min (next, g->held_at);
	  continue;
	}

      g->held_at = 0;
      for (int af = 0; af < BGP_N_AFS; af++)
	{
	  f64 at;

	  vec_reset_length (dis);
	  hash_foreach_pair (hp, g->sent_at[af], ({
			       at = hp->value[0] * 1e-3 + g->advertisement_interval;
			       if (now >= at)
				 vec_add1 (dis, hp->key);
			       else
				 g->held_at = bgp_timer_min (g->held_at, at);
			     }));
	  vec_foreach (di, dis)
	    {
	      hash_unset (g->sent_at[af], *di);
	      if (hash_get (g->held[af], *di) == 0)
		continue;

	      /* its count of the held ones goes to the pending ones */
	      hash_unset (g->held[af], *di);
	      if (hash_get (g->pending[af], *di))
		bgp_dest_get (*di)->n_pending--;
	      else
		hash_set (g->pending[af], *di, 1);
	      bgp_group_queue (g);
	    }
	}

      /* those which are due soon go together */
      if (g->held_at)
	g->held_at = clib_max (g->held_at, now + 0.1);
      next = bgp_timer_min (next, g->held_at);
    }

  vec_free (dis);
  return next;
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
      /* coverity[overflow_const] - an empty vector ends the loop at once */
      for (int i = vec_len (d->paths) - 1; i >= 0; i--)
	{
	  bgp_path_t *path = vec_elt_at_index (d->paths, i);

	  if (bgp_path_is_from (path, peer_index) && path->stale)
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
  bgp_aggregates_run ();

  while (budget && bm->dest_queue_next < vec_len (bm->dest_queue))
    {
      u32 di = bm->dest_queue[bm->dest_queue_next++];
      bgp_dest_t *d;

      bgp_vrf_import_run (di);
      d = bgp_dest_get (di);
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

  /* a group stays first in the queue while it has more to flush */
  while (budget && bm->out_queue_next < vec_len (bm->out_queue))
    {
      u32 gi = bm->out_queue[bm->out_queue_next];
      bgp_group_t *g;

      if (pool_is_free_index (bm->groups, gi) ||
	  pool_elt_at_index (bm->groups, gi)->in_out_queue == 0)
	{
	  bm->out_queue_next++;
	  continue;
	}

      g = pool_elt_at_index (bm->groups, gi);
      budget -= bgp_group_flush (g, budget);
      if (bgp_group_busy (g))
	continue;
      g->in_out_queue = 0;
      bm->out_queue_next++;
    }

  if (bm->out_queue_next == vec_len (bm->out_queue))
    {
      vec_reset_length (bm->out_queue);
      bm->out_queue_next = 0;
    }

  return vec_len (bm->dest_queue) || vec_len (bm->out_queue) || bm->aggregates_changed;
}

void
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

  bgp_rib_path_add (&n->pfx, ~0, BGP_LOCAL_PATH_NETWORK, bgp_attr_intern (&a));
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
    bgp_rib_path_del (&pfx, ~0, BGP_LOCAL_PATH_NETWORK);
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
    clib_bihash_init_48_8 (&bm->dest_by_prefix, "bgp rib", 1 << 10, 0);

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
    bgp_rib_path_del (&n->pfx, ~0, BGP_LOCAL_PATH_NETWORK);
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
