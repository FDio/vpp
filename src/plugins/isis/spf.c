/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The shortest path tree of each level and topology, ISO 10589 section
 * 7.2.6 with the wide metrics of RFC 5305, the routes it gives and their
 * installation in the FIB. Level 1 routes win over level 2 ones, a level 1
 * router has a default route to the nearest attached level 1-2 router, and
 * a level 1-2 router describes its level 1 routes in level 2. */

#include <vnet/fib/fib_table.h>
#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "spf",
};

typedef struct
{
  u8 node_id[ISIS_NODE_ID_LEN];
  /* the fragments, the first one is fragment 0 */
  u32 *lsp_indices;
  u32 dist;
  u8 in_tree;
  u8 candidate;
  u8 overload;
  u8 attached;
  /* a pseudonode of a LAN the root is on, the interface */
  u32 lan_if_index;
  /* the adjacencies of the first hops */
  u32 *adjs;
} isis_vertex_t;

typedef struct
{
  isis_instance_t *inst;
  u32 li;
  u16 mt;
  isis_vertex_t *vertices;
  uword *vertex_by_key;
  isis_route_t *routes;
  mhash_t route_by_prefix;
} isis_spf_t;

static uword
isis_node_key (u8 *node_id)
{
  u64 v = 0;

  clib_memcpy (&v, node_id, ISIS_NODE_ID_LEN);
  return v;
}

static isis_vertex_t *
isis_spf_vertex (isis_spf_t *spf, u8 *node_id)
{
  uword *p = hash_get (spf->vertex_by_key, isis_node_key (node_id));

  return p ? spf->vertices + p[0] : 0;
}

static int
isis_lsp_frag_cmp (void *a, void *b)
{
  isis_lsp_t *x = isis_lsp_get (*(u32 *) a), *y = isis_lsp_get (*(u32 *) b);

  return isis_lsp_hdr (x)->lsp_id.fragment - isis_lsp_hdr (y)->lsp_id.fragment;
}

/* the overload and attached bits of the topology, from fragment 0 */
static void
isis_vertex_flags (isis_spf_t *spf, isis_vertex_t *v, isis_lsp_t *lsp)
{
  isis_lsp_header_t *h = isis_lsp_hdr (lsp);
  u8 *end = lsp->data + isis_lsp_len (lsp);

  if (spf->mt == ISIS_MT_STANDARD)
    {
      v->overload = h->flags.overload;
      v->attached = h->flags.att & 1;
      return;
    }

  foreach_isis_tlv_in (t, lsp->data + sizeof (*h),
		       end) if (t->type == ISIS_TLV_MT) for (u32 i = 0; i + 2 <= t->len; i += 2)
  {
    u16 mt = clib_net_to_host_u16 (*(u16u *) (t->value + i));

    if ((mt & ISIS_MT_ID_MASK) == spf->mt)
      {
	v->overload = (mt & ISIS_MT_OVERLOAD) != 0;
	v->attached = (mt & ISIS_MT_ATTACHED) != 0;
      }
  }
}

/* the vertices of the LSPs which are alive, a node without fragment 0 is
 * ignored, section 7.2.5 */
static void
isis_spf_vertices (isis_spf_t *spf)
{
  isis_instance_t *inst = spf->inst;
  f64 now = vlib_time_now (vlib_get_main ());
  isis_vertex_t *v;

  for (u32 i = 0; i < vec_len (inst->lsp_indices[spf->li]); i++)
    {
      isis_lsp_t *lsp = isis_lsp_get (inst->lsp_indices[spf->li][i]);
      isis_lsp_id_t *id = &isis_lsp_hdr (lsp)->lsp_id;

      if (isis_lsp_lifetime (lsp, now) == 0)
	continue;

      v = isis_spf_vertex (spf, id->as_u8);
      if (v == 0)
	{
	  vec_add2 (spf->vertices, v, 1);
	  clib_memcpy (v->node_id, id->as_u8, ISIS_NODE_ID_LEN);
	  v->dist = ~0;
	  v->lan_if_index = ~0;
	  hash_set (spf->vertex_by_key, isis_node_key (id->as_u8), v - spf->vertices);
	}
      vec_add1 (v->lsp_indices, isis_lsp_index (lsp));
    }

  vec_foreach (v, spf->vertices)
    {
      vec_sort_with_function (v->lsp_indices, isis_lsp_frag_cmp);
      if (isis_lsp_hdr (isis_lsp_get (v->lsp_indices[0]))->lsp_id.fragment)
	{
	  /* without fragment 0 */
	  vec_free (v->lsp_indices);
	  continue;
	}
      isis_vertex_flags (spf, v, isis_lsp_get (v->lsp_indices[0]));
    }
}

typedef struct
{
  u8 *node_id;
  u32 metric;
} isis_link_t;

/* the links of a vertex in the topology: the extended IS reachability of
 * the standard one, the MT IS reachability of another, a pseudonode has
 * the same links in all */
static isis_link_t *
isis_vertex_links (isis_spf_t *spf, isis_vertex_t *v, isis_link_t *links)
{
  int pseudonode = v->node_id[ISIS_SYSTEM_ID_LEN] != 0;

  vec_reset_length (links);

  for (u32 f = 0; f < vec_len (v->lsp_indices); f++)
    {
      isis_lsp_t *lsp = isis_lsp_get (v->lsp_indices[f]);
      u8 *end = lsp->data + isis_lsp_len (lsp);

      foreach_isis_tlv_in (t, lsp->data + sizeof (isis_lsp_header_t), end)
      {
	u32 start = 0;

	if (spf->mt == ISIS_MT_STANDARD || pseudonode)
	  {
	    if (t->type != ISIS_TLV_EXT_IS_REACH)
	      continue;
	  }
	else if (t->type != ISIS_TLV_MT_IS_REACH || t->len < 2 ||
		 (clib_net_to_host_u16 (*(u16u *) t->value) & ISIS_MT_ID_MASK) != spf->mt)
	  continue;
	else
	  start = 2;

	for (u32 i = start; i + sizeof (isis_ext_is_reach_t) <= t->len;)
	  {
	    isis_ext_is_reach_t *e = (isis_ext_is_reach_t *) (t->value + i);

	    vec_add1 (links, ((isis_link_t) {
			       .node_id = e->node_id,
			       .metric = isis_get_metric24 (e->metric),
			     }));
	    i += sizeof (*e) + e->subtlv_len;
	  }
      }
    }

  return links;
}

/* the two-way check of section 7.2.6, w has a link back to v */
static int
isis_vertex_links_back (isis_spf_t *spf, isis_vertex_t *w, isis_vertex_t *v)
{
  isis_link_t *links = isis_vertex_links (spf, w, 0), *l;
  int found = 0;

  vec_foreach (l, links)
    if (memcmp (l->node_id, v->node_id, ISIS_NODE_ID_LEN) == 0)
      found = 1;

  vec_free (links);
  return found;
}

static void
isis_adjs_merge (u32 **dst, u32 *src)
{
  for (u32 i = 0; i < vec_len (src); i++)
    if (vec_search (*dst, src[i]) == ~0)
      vec_add1 (*dst, src[i]);
}

/* the first hops of the path to w through v: the adjacencies of the root
 * to w, the neighbors on a LAN of the root, else the ones of v */
static u32 *
isis_spf_first_hops (isis_spf_t *spf, isis_vertex_t *v, isis_vertex_t *w, int v_is_root)
{
  isis_instance_t *inst = spf->inst;
  u32 *adjs = 0;

  if (v_is_root && w->node_id[ISIS_SYSTEM_ID_LEN] == 0)
    {
      for (u32 i = 0; i < vec_len (inst->if_indices); i++)
	{
	  isis_if_t *iif = isis_if_get (inst->if_indices[i]);
	  isis_adj_t *adj;

	  if (isis_if_is_lan (iif) || isis_if_is_active (iif) == 0)
	    continue;
	  adj = isis_adj_find_up (iif, spf->li, w->node_id);
	  if (adj && (spf->mt == ISIS_MT_STANDARD || adj->mt_ip6))
	    vec_add1 (adjs, isis_adj_index (adj));
	}
      return adjs;
    }

  if (v_is_root)
    {
      /* the pseudonode of a LAN of the router */
      for (u32 i = 0; i < vec_len (inst->if_indices); i++)
	{
	  isis_if_t *iif = isis_if_get (inst->if_indices[i]);

	  if (isis_if_is_lan (iif) && isis_if_is_active (iif) &&
	      memcmp (iif->lan_id[spf->li], w->node_id, ISIS_NODE_ID_LEN) == 0)
	    w->lan_if_index = isis_if_index (iif);
	}
      return 0;
    }

  if (v->lan_if_index != ~0)
    {
      isis_adj_t *adj = isis_adj_find_up (isis_if_get (v->lan_if_index), spf->li, w->node_id);

      if (adj)
	vec_add1 (adjs, isis_adj_index (adj));
      return adjs;
    }

  return vec_dup (v->adjs);
}

static void
isis_spf_tree (isis_spf_t *spf)
{
  u8 root_id[ISIS_NODE_ID_LEN] = {};
  isis_vertex_t *root, *v;
  isis_link_t *links = 0, *l;

  clib_memcpy (root_id, spf->inst->system_id, ISIS_SYSTEM_ID_LEN);
  root = isis_spf_vertex (spf, root_id);
  if (root == 0 || vec_len (root->lsp_indices) == 0)
    return;

  root->dist = 0;
  root->candidate = 1;

  while (1)
    {
      u32 vi = ~0, best = ~0;

      vec_foreach (v, spf->vertices)
	if (v->candidate && v->dist < best)
	  {
	    best = v->dist;
	    vi = v - spf->vertices;
	  }

      if (vi == ~0)
	break;

      v = spf->vertices + vi;
      v->candidate = 0;
      v->in_tree = 1;

      /* an overloaded router is no transit, section 7.2.8.1 */
      if (vi != root - spf->vertices && v->overload && v->node_id[ISIS_SYSTEM_ID_LEN] == 0)
	continue;

      links = isis_vertex_links (spf, v, links);
      vec_foreach (l, links)
	{
	  isis_vertex_t *w = isis_spf_vertex (spf, l->node_id);
	  u32 d, *adjs;

	  /* RFC 5305 section 3, a link with the maximum metric is not used */
	  if (l->metric == ISIS_MAX_LINK_METRIC || w == 0 || w->in_tree ||
	      vec_len (w->lsp_indices) == 0)
	    continue;

	  d = v->dist + l->metric;
	  if (d > ISIS_MAX_PATH_METRIC || d > w->dist)
	    continue;

	  if (isis_vertex_links_back (spf, w, v) == 0)
	    continue;

	  adjs = isis_spf_first_hops (spf, v, w, vi == root - spf->vertices);

	  if (d < w->dist)
	    {
	      vec_free (w->adjs);
	      w->adjs = adjs;
	      w->dist = d;
	      w->candidate = 1;
	    }
	  else
	    {
	      isis_adjs_merge (&w->adjs, adjs);
	      vec_free (adjs);
	    }
	}
    }

  vec_free (links);
}

static isis_route_t *
isis_spf_route_get (isis_spf_t *spf, isis_prefix_t *p)
{
  uword *e = mhash_get (&spf->route_by_prefix, p);

  return e ? spf->routes + e[0] : 0;
}

static void
isis_nexthop_add (isis_nexthop_t **nhs, isis_nexthop_t *nh)
{
  isis_nexthop_t *x;

  vec_foreach (x, *nhs)
    if (x->sw_if_index == nh->sw_if_index && ip46_address_is_equal (&x->addr, &nh->addr))
      return;

  vec_add1 (*nhs, *nh);
}

/* the next hops of the first hop adjacencies, the address of the
 * neighbor on the link of each */
static void
isis_route_nexthops (isis_route_t *r, u32 *adjs)
{
  for (u32 i = 0; i < vec_len (adjs); i++)
    {
      isis_adj_t *adj = isis_adj_get (adjs[i]);
      isis_nexthop_t nh = { .sw_if_index = isis_adj_if (adj)->sw_if_index };

      if (r->prefix.is_ip6 == 0)
	{
	  if (vec_len (adj->ip4_addrs) == 0)
	    continue;
	  ip46_address_set_ip4 (&nh.addr, adj->ip4_addrs);
	}
      else
	{
	  if (adj->has_ip6_ll == 0)
	    continue;
	  nh.addr.ip6 = adj->ip6_ll;
	}

      isis_nexthop_add (&r->nexthops, &nh);
    }
}

static void
isis_spf_route_add (isis_spf_t *spf, isis_prefix_t *p, u32 metric, u8 down, isis_vertex_t *v,
		    int connected)
{
  isis_route_t *r = isis_spf_route_get (spf, p);

  if (r && (r->connected || metric > r->metric))
    return;

  if (r == 0 || metric < r->metric || connected)
    {
      if (r == 0)
	{
	  vec_add2 (spf->routes, r, 1);
	  mhash_set (&spf->route_by_prefix, p, r - spf->routes, 0);
	}
      vec_free (r->nexthops);
      *r = (isis_route_t) {
	.prefix = *p,
	.level = spf->li + 1,
	.metric = metric,
	.connected = connected,
	.down = down,
      };
    }

  if (connected == 0)
    isis_route_nexthops (r, v->adjs);
}

/* the prefixes of a vertex in the topology, the IPv4 ones are in the
 * standard topology, the IPv6 ones too unless they have their own */
static void
isis_vertex_prefixes (isis_spf_t *spf, isis_vertex_t *v, int is_root)
{
  int mt = spf->inst->multi_topology;

  for (u32 f = 0; f < vec_len (v->lsp_indices); f++)
    {
      isis_lsp_t *lsp = isis_lsp_get (v->lsp_indices[f]);
      u8 *end = lsp->data + isis_lsp_len (lsp);

      foreach_isis_tlv_in (t, lsp->data + sizeof (isis_lsp_header_t), end)
      {
	int is_ip6, want;
	u32 i = 0;

	if (t->type == ISIS_TLV_EXT_IP4_REACH)
	  {
	    is_ip6 = 0;
	    want = spf->mt == ISIS_MT_STANDARD;
	  }
	else if (t->type == ISIS_TLV_IP6_REACH)
	  {
	    is_ip6 = 1;
	    want = spf->mt == ISIS_MT_STANDARD && mt == 0;
	  }
	else if (t->type == ISIS_TLV_MT_IP6_REACH && t->len >= 2)
	  {
	    is_ip6 = 1;
	    i = 2;
	    want = mt && spf->mt == ISIS_MT_IP6 &&
		   (clib_net_to_host_u16 (*(u16u *) t->value) & ISIS_MT_ID_MASK) == spf->mt;
	  }
	else
	  continue;

	if (want == 0)
	  continue;

	while (i + 5 <= t->len)
	  {
	    u32 metric = clib_net_to_host_u32 (*(u32u *) (t->value + i));
	    isis_prefix_t p = { .is_ip6 = is_ip6 };
	    u8 flags, sub = 0, down;
	    u32 n;

	    if (is_ip6)
	      {
		flags = t->value[i + 4];
		p.plen = t->value[i + 5];
		i += 6;
		sub = flags & ISIS_IP6_REACH_SUBTLV;
		down = (flags & ISIS_IP6_REACH_DOWN) != 0;
		if (p.plen > 128)
		  break;
	      }
	    else
	      {
		flags = t->value[i + 4];
		p.plen = flags & ISIS_IP4_REACH_PLEN;
		i += 5;
		sub = flags & ISIS_IP4_REACH_SUBTLV;
		down = (flags & ISIS_IP4_REACH_DOWN) != 0;
		if (p.plen > 32)
		  break;
	      }

	    n = (p.plen + 7) / 8;
	    if (i + n > t->len)
	      break;
	    if (is_ip6)
	      {
		clib_memcpy (&p.addr.ip6, t->value + i, n);
		ip6_address_normalize (&p.addr.ip6, p.plen);
	      }
	    else
	      {
		clib_memcpy (&p.addr.ip4, t->value + i, n);
		ip4_address_normalize (&p.addr.ip4, p.plen);
	      }
	    i += n;

	    if (sub && i < t->len)
	      i += 1 + t->value[i];

	    if (metric > ISIS_MAX_PATH_METRIC || v->dist + metric > ISIS_MAX_PATH_METRIC)
	      continue;

	    isis_spf_route_add (spf, &p, v->dist + metric, down, v, is_root);
	  }
      }
    }
}

/* the area addresses of a router are in fragment 0 */
static int
isis_vertex_in_other_area (isis_spf_t *spf, isis_vertex_t *v)
{
  isis_lsp_t *lsp = isis_lsp_get (v->lsp_indices[0]);
  isis_area_addr_t *areas = 0;
  int other;

  foreach_isis_tlv_in (
    t, lsp->data + sizeof (isis_lsp_header_t),
    lsp->data + isis_lsp_len (lsp)) if (t->type ==
					ISIS_TLV_AREA_ADDRS) for (u32 i = 0;
								  i < t->len &&
								  i + 1 + t->value[i] <= t->len;
								  i += 1 + t->value[i])
  {
    isis_area_addr_t a = { .len = clib_min (t->value[i], ISIS_AREA_ADDR_MAX_LEN) };

    clib_memcpy (a.addr, t->value + i + 1, a.len);
    vec_add1 (areas, a);
  }

  other = vec_len (areas) && isis_areas_match (spf->inst, areas) == 0;
  vec_free (areas);
  return other;
}

/* RFC 1195 section 3.1, a level 1 router has a default route to the
 * nearest level 1-2 routers which set the attached bit */
static void
isis_spf_default (isis_spf_t *spf, mhash_t *by_prefix)
{
  u32 best = ~0;
  isis_vertex_t *v;

  vec_foreach (v, spf->vertices)
    if (v->in_tree && v->dist && v->attached && v->node_id[ISIS_SYSTEM_ID_LEN] == 0 &&
	v->dist < best)
      best = v->dist;

  if (best == ~0)
    return;

  for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
    {
      isis_prefix_t p = { .is_ip6 = is_ip6 };
      isis_route_t *r;

      if ((spf->mt == ISIS_MT_IP6) != is_ip6 && spf->inst->multi_topology)
	continue;

      if (mhash_get (by_prefix, &p) || isis_spf_route_get (spf, &p))
	continue;

      vec_add2 (spf->routes, r, 1);
      mhash_set (&spf->route_by_prefix, &p, r - spf->routes, 0);
      *r = (isis_route_t) {
	.prefix = p,
	.level = 1,
	.metric = best,
      };

      vec_foreach (v, spf->vertices)
	if (v->in_tree && v->attached && v->dist == best && v->node_id[ISIS_SYSTEM_ID_LEN] == 0)
	  isis_route_nexthops (r, v->adjs);
    }
}

static void
isis_spf_free (isis_spf_t *spf)
{
  isis_vertex_t *v;

  vec_foreach (v, spf->vertices)
    {
      vec_free (v->lsp_indices);
      vec_free (v->adjs);
    }
  vec_free (spf->vertices);
  hash_free (spf->vertex_by_key);
}

/* one level and topology, the routes go to routes unless a better level
 * has them already, returns whether a router of another area is reached */
static int
isis_spf_level (isis_instance_t *inst, u32 li, u16 mt, isis_route_t **routes, mhash_t *by_prefix)
{
  isis_spf_t spf = { .inst = inst, .li = li, .mt = mt };
  isis_vertex_t *v;
  isis_route_t *r;
  int other_area = 0;

  mhash_init (&spf.route_by_prefix, sizeof (uword), sizeof (isis_prefix_t));
  isis_spf_vertices (&spf);
  isis_spf_tree (&spf);

  vec_foreach (v, spf.vertices)
    {
      if (v->in_tree == 0)
	continue;
      isis_vertex_prefixes (&spf, v,
			    v->dist == 0 && v->node_id[ISIS_SYSTEM_ID_LEN] == 0 &&
			      isis_system_id_is_self (inst, v->node_id));
      if (v->dist && v->node_id[ISIS_SYSTEM_ID_LEN] == 0 && isis_vertex_in_other_area (&spf, v))
	other_area = 1;
    }

  if (li == 0 && inst->levels == ISIS_LEVEL_1)
    isis_spf_default (&spf, by_prefix);

  vec_foreach (r, spf.routes)
    {
      if (mhash_get (by_prefix, &r->prefix) || (r->connected == 0 && vec_len (r->nexthops) == 0))
	{
	  vec_free (r->nexthops);
	  continue;
	}

      mhash_set (by_prefix, &r->prefix, vec_len (*routes), 0);
      vec_add1 (*routes, *r);
    }

  vec_free (spf.routes);
  mhash_free (&spf.route_by_prefix);
  isis_spf_free (&spf);
  return other_area;
}

static int
isis_nexthop_cmp (void *a, void *b)
{
  isis_nexthop_t *x = a, *y = b;

  if (x->sw_if_index != y->sw_if_index)
    return x->sw_if_index < y->sw_if_index ? -1 : 1;
  return memcmp (&x->addr, &y->addr, sizeof (x->addr));
}

static int
isis_route_is_installed (isis_route_t *r)
{
  return r && r->connected == 0 && vec_len (r->nexthops);
}

static int
isis_route_fib_changed (isis_route_t *old, isis_route_t *new)
{
  if (isis_route_is_installed (old) == 0)
    return 1;
  if (vec_len (old->nexthops) != vec_len (new->nexthops))
    return 1;
  return memcmp (old->nexthops, new->nexthops, vec_bytes (new->nexthops));
}

static fib_prefix_t
isis_route_fib_prefix (isis_route_t *r)
{
  fib_prefix_t pfx = {
    .fp_len = r->prefix.plen,
    .fp_addr = r->prefix.addr,
    .fp_proto = r->prefix.is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4,
  };

  return pfx;
}

static void
isis_route_fib_update (isis_instance_t *inst, isis_route_t *r)
{
  fib_prefix_t pfx = isis_route_fib_prefix (r);
  fib_route_path_t *paths = 0;
  isis_nexthop_t *nh;

  vec_foreach (nh, r->nexthops)
    vec_add1 (paths, ((fib_route_path_t) {
		       .frp_proto = r->prefix.is_ip6 ? DPO_PROTO_IP6 : DPO_PROTO_IP4,
		       .frp_addr = nh->addr,
		       .frp_sw_if_index = nh->sw_if_index,
		       .frp_fib_index = ~0,
		       .frp_weight = 1,
		     }));

  fib_table_entry_update (inst->fib_index[pfx.fp_proto], &pfx, isis_main.fib_source,
			  FIB_ENTRY_FLAG_NONE, paths);
  vec_free (paths);
}

static void
isis_route_fib_delete (isis_instance_t *inst, isis_route_t *r)
{
  fib_prefix_t pfx = isis_route_fib_prefix (r);

  fib_table_entry_delete (inst->fib_index[pfx.fp_proto], &pfx, isis_main.fib_source);
}

static void
isis_routes_free (isis_route_t **routes)
{
  isis_route_t *r;

  vec_foreach (r, *routes)
    vec_free (r->nexthops);
  vec_free (*routes);
}

static isis_route_t *
isis_route_find (isis_route_t *routes, mhash_t *by_prefix, isis_route_t *r)
{
  uword *p = mhash_get (by_prefix, &r->prefix);

  return p ? routes + p[0] : 0;
}

/* the new routing table replaces the one of the instance, the FIB gets the
 * difference */
static void
isis_routes_replace (isis_instance_t *inst, isis_route_t *routes, mhash_t *by_prefix)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 *update = 0, *delete = 0;
  isis_route_t *r, *other;

  vec_foreach (r, routes)
    {
      other = isis_route_find (inst->routes, &inst->route_by_prefix, r);
      if (isis_route_is_installed (r) && isis_route_fib_changed (other, r))
	vec_add1 (update, r - routes);
    }

  vec_foreach (r, inst->routes)
    {
      other = isis_route_find (routes, by_prefix, r);
      if (isis_route_is_installed (r) && isis_route_is_installed (other) == 0)
	vec_add1 (delete, r - inst->routes);
    }

  if (vec_len (update) || vec_len (delete))
    {
      vlib_worker_thread_barrier_sync (vm);
      for (u32 i = 0; i < vec_len (delete); i++)
	isis_route_fib_delete (inst, inst->routes + delete[i]);
      for (u32 i = 0; i < vec_len (update); i++)
	isis_route_fib_update (inst, routes + update[i]);
      vlib_worker_thread_barrier_release (vm);
    }

  vec_free (update);
  vec_free (delete);
  isis_routes_free (&inst->routes);
  mhash_free (&inst->route_by_prefix);
  inst->routes = routes;
  inst->route_by_prefix = *by_prefix;
}

/* the level 1 routes a level 1-2 router describes in level 2, not the
 * ones which came down from level 2, RFC 5302 section 3.3 */
static void
isis_spf_l1_leaks (isis_instance_t *inst)
{
  isis_external_t *leaks = 0;
  isis_route_t *r;

  if (inst->levels == ISIS_LEVEL_1_2)
    vec_foreach (r, inst->routes)
      if (r->level == 1 && r->down == 0 && (r->prefix.plen || r->connected))
	vec_add1 (leaks, ((isis_external_t) {
			   .prefix = r->prefix,
			   .metric = r->metric,
			   .levels = ISIS_LEVEL_2,
			 }));

  if (vec_len (leaks) != vec_len (inst->l1_leaks) ||
      memcmp (leaks, inst->l1_leaks, vec_bytes (leaks)))
    {
      vec_free (inst->l1_leaks);
      inst->l1_leaks = leaks;
      isis_lsp_schedule (inst, 1);
    }
  else
    vec_free (leaks);
}

void
isis_spf_run (u32 instance_index)
{
  isis_instance_t *inst = isis_instance_get (instance_index);
  u16 mts[2] = { ISIS_MT_STANDARD, ISIS_MT_IP6 };
  u32 n_mts = inst->multi_topology ? 2 : 1;
  u8 attached = 0, attached_mt = 0;
  isis_route_t *routes = 0, *r;
  mhash_t by_prefix = {};

  mhash_init (&by_prefix, sizeof (uword), sizeof (isis_prefix_t));

  /* level 1 first, its routes win */
  foreach_isis_level (li) for (u32 m = 0; m < n_mts; m++)
  {
    int other;

    if ((inst->levels & (1 << li)) == 0)
      continue;

    other = isis_spf_level (inst, li, mts[m], &routes, &by_prefix);
    if (li == 1 && m == 0)
      attached = other;
    if (li == 1 && m == 1)
      attached_mt = other;
  }

  vec_foreach (r, routes)
    vec_sort_with_function (r->nexthops, isis_nexthop_cmp);

  isis_routes_replace (inst, routes, &by_prefix);
  inst->n_spf_runs++;
  isis_spf_l1_leaks (inst);

  /* section 7.2.9.2, a level 1-2 router which reaches another area tells
   * the level 1 routers */
  if (inst->levels != ISIS_LEVEL_1_2)
    attached = attached_mt = 0;
  if (attached != inst->attached || attached_mt != inst->attached_mt)
    {
      inst->attached = attached;
      inst->attached_mt = attached_mt;
      log_info ("vrf %u: %s attached", inst->table_id, attached ? "now" : "no longer");
      isis_lsp_schedule (inst, 0);
    }

  log_debug ("spf vrf %u: %u routes", inst->table_id, vec_len (inst->routes));
}

void
isis_spf_schedule (isis_instance_t *inst)
{
  if (inst->spf_timer == ~0)
    isis_timer_start (&inst->spf_timer, ISIS_TIMER_INSTANCE_SPF, inst - isis_main.instances,
		      ISIS_SPF_DELAY);
}

void
isis_spf_instance_delete (isis_instance_t *inst)
{
  mhash_t empty = {};

  isis_timer_stop (&inst->spf_timer);
  mhash_init (&empty, sizeof (uword), sizeof (isis_prefix_t));
  isis_routes_replace (inst, 0, &empty);
}
