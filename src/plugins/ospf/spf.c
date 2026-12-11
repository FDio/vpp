/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The shortest path tree of each area and the routes it gives, RFC 2328
 * sections 16.1 to 16.4, and their installation in the FIB. */

#include <ospf/ospf.h>
#include <vnet/fib/fib_table.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "spf",
};

typedef struct
{
  u32 id;
  u32 lsa_index;
  u32 dist;
  u8 type;
  u8 in_tree;
  /* a network the root is attached to */
  u8 attached;
  ospf_nexthop_t *nexthops;
} ospf_vertex_t;

/* an area border router or AS boundary router reached in an area, the
 * path to an AS boundary router in another area is inter-area */
typedef struct
{
  u32 area_index;
  u32 router_id;
  u32 cost;
  u8 path_type;
  ospf_router_lsa_flags_t flags;
  ospf_nexthop_t *nexthops;
} ospf_router_route_t;

typedef struct
{
  u32 instance_index;
  u32 area_index;
  ospf_vertex_t *vertices;
  uword *vertex_by_key;
  /* the links of the vertex being examined and of its neighbor */
  ospf_router_link_t **links, **w_links;
  ospf_route_t *routes;
  uword *route_by_prefix;
  ospf_router_route_t *routers;
  uword *router_by_key;
} ospf_spf_t;

static_always_inline uword
ospf_vertex_key (u8 type, u32 id)
{
  return (uword) type << 32 | id;
}

static_always_inline uword
ospf_route_key (ip4_address_t prefix, u8 plen)
{
  return (uword) prefix.as_u32 << 8 | plen;
}

static ospf_router_link_t **
ospf_router_links (ospf_lsa_t *lsa, ospf_router_link_t **links)
{
  ospf_router_lsa_t *r = (ospf_router_lsa_t *) lsa->data;
  u8 *p = (u8 *) r->links, *end = lsa->data + vec_len (lsa->data);

  vec_reset_length (links);

  for (u32 i = 0; i < clib_net_to_host_u16 (r->n_links); i++)
    {
      ospf_router_link_t *l = (ospf_router_link_t *) p;

      if (p + sizeof (*l) > end)
	break;

      p += sizeof (*l) + l->n_tos * sizeof (ospf_tos_metric_t);
      if (p > end)
	break;
      vec_add1 (links, l);
    }

  return links;
}

static u32
ospf_network_lsa_n_routers (ospf_lsa_t *lsa)
{
  /* coverity[overflow_sink] - ospf_spf_network_lsa skips shorter LSAs */
  return (vec_len (lsa->data) - sizeof (ospf_network_lsa_t)) / sizeof (ip4_address_t);
}

static ospf_lsa_t *
ospf_spf_router_lsa (ospf_spf_t *spf, u32 router_id)
{
  ospf_lsa_t *lsa =
    ospf_lsa_lookup (spf->instance_index, spf->area_index, OSPF_LSA_ROUTER, router_id, router_id);

  if (lsa == 0 || ospf_lsa_is_maxage (lsa))
    return 0;
  return lsa;
}

/* the network LSA has the address of the DR as its id, the transit links
 * which point to it do not say which router the DR is */
static ospf_lsa_t *
ospf_spf_network_lsa (ospf_spf_t *spf, u32 ls_id)
{
  ospf_area_t *area = ospf_area_get (spf->area_index);
  u32 *li;

  vec_foreach (li, area->lsa_indices)
    {
      ospf_lsa_t *lsa = ospf_lsa_get (*li);
      ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);

      if (h->type == OSPF_LSA_NETWORK && h->ls_id.as_u32 == ls_id &&
	  ospf_lsa_is_maxage (lsa) == 0 && vec_len (lsa->data) >= sizeof (ospf_network_lsa_t))
	return lsa;
    }

  return 0;
}

/* step 2b, the LSA of W has to link back to V */
static int
ospf_spf_links_back (ospf_spf_t *spf, ospf_lsa_t *w, u8 w_type, ospf_vertex_t *v)
{
  ospf_router_link_t **l;

  if (w_type == OSPF_LSA_NETWORK)
    {
      ospf_network_lsa_t *n = (ospf_network_lsa_t *) w->data;

      for (u32 i = 0; i < ospf_network_lsa_n_routers (w); i++)
	if (n->routers[i].as_u32 == v->id)
	  return 1;

      return 0;
    }

  spf->w_links = ospf_router_links (w, spf->w_links);
  vec_foreach (l, spf->w_links)
    {
      if (l[0]->link_id.as_u32 != v->id)
	continue;

      if (v->type == OSPF_LSA_ROUTER &&
	  (l[0]->type == OSPF_LINK_P2P || l[0]->type == OSPF_LINK_VIRTUAL))
	return 1;

      if (v->type == OSPF_LSA_NETWORK && l[0]->type == OSPF_LINK_TRANSIT)
	return 1;
    }

  return 0;
}

static void
ospf_nexthop_add (ospf_nexthop_t **nexthops, ospf_nexthop_t nh)
{
  ospf_nexthop_t *n;

  vec_foreach (n, *nexthops)
    if (n->addr.as_u32 == nh.addr.as_u32 && n->sw_if_index == nh.sw_if_index)
      return;

  vec_add1 (*nexthops, nh);
}

static ospf_if_t *
ospf_spf_if_by_addr (ospf_spf_t *spf, ip4_address_t addr)
{
  ospf_area_t *area = ospf_area_get (spf->area_index);
  u32 *ii;

  vec_foreach (ii, area->if_indices)
    {
      ospf_if_t *oif = ospf_if_get (*ii);

      if (oif->state != OSPF_ISM_DOWN && oif->type != OSPF_IF_TYPE_VIRTUAL &&
	  oif->addr.as_u32 == addr.as_u32)
	return oif;
    }

  return 0;
}

static ospf_nbr_t *
ospf_spf_full_nbr (ospf_if_t *oif, ip4_address_t router_id)
{
  u32 *ni;

  vec_foreach (ni, oif->nbr_indices)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (*ni);

      if (ospf_nbr_is_full (nbr) && nbr->router_id.as_u32 == router_id.as_u32)
	return nbr;
    }

  return 0;
}

/* a fully adjacent virtual link of the backbone to the router */
static ospf_if_t *
ospf_spf_vlink (ospf_spf_t *spf, ip4_address_t peer)
{
  ospf_area_t *area = ospf_area_get (spf->area_index);
  u32 *ii;

  vec_foreach (ii, area->if_indices)
    {
      ospf_if_t *oif = ospf_if_get (*ii);

      if (oif->type == OSPF_IF_TYPE_VIRTUAL && oif->vlink_peer.as_u32 == peer.as_u32 &&
	  oif->state != OSPF_ISM_DOWN && ospf_spf_full_nbr (oif, peer))
	return oif;
    }

  return 0;
}

/* step 2d, W is a candidate at the distance dist */
static void
ospf_spf_candidate (ospf_spf_t *spf, u8 type, u32 id, ospf_lsa_t *lsa, u32 dist,
		    ospf_nexthop_t *nexthops, u8 attached)
{
  uword *p = hash_get (spf->vertex_by_key, ospf_vertex_key (type, id));
  ospf_nexthop_t *nh;
  ospf_vertex_t *w;

  if (p)
    w = vec_elt_at_index (spf->vertices, p[0]);
  else
    {
      vec_add2 (spf->vertices, w, 1);
      *w = (ospf_vertex_t) {
	.id = id,
	.type = type,
	.dist = ~0,
      };
      hash_set (spf->vertex_by_key, ospf_vertex_key (type, id), w - spf->vertices);
    }

  if (w->in_tree || dist > w->dist)
    return;

  if (dist < w->dist)
    {
      w->dist = dist;
      w->lsa_index = ospf_lsa_index (lsa);
      w->attached = attached;
      vec_reset_length (w->nexthops);
    }

  vec_foreach (nh, nexthops)
    ospf_nexthop_add (&w->nexthops, *nh);
}

/* the next hops of W, a router, reached through the network V */
static ospf_nexthop_t *
ospf_spf_nexthops_from_network (ospf_spf_t *spf, ospf_vertex_t *v, ospf_lsa_t *w,
				ospf_nexthop_t *nexthops)
{
  ospf_router_link_t **l;
  ospf_nexthop_t *nh;

  vec_reset_length (nexthops);

  if (v->attached == 0)
    {
      vec_append (nexthops, v->nexthops);
      return nexthops;
    }

  /* section 16.1.1, the address of W on the network the root is on */
  spf->w_links = ospf_router_links (w, spf->w_links);
  vec_foreach (l, spf->w_links)
    if (l[0]->type == OSPF_LINK_TRANSIT && l[0]->link_id.as_u32 == v->id)
      {
	vec_foreach (nh, v->nexthops)
	  vec_add1 (nexthops, ((ospf_nexthop_t) {
				.addr = l[0]->link_data,
				.sw_if_index = nh->sw_if_index,
			      }));

	break;
      }

  return nexthops;
}

/* RFC 3101 section 2.5 step 6e, an NSSA-LSA with the P bit before an
 * AS-external-LSA before an NSSA-LSA without it */
static u8
ospf_external_pref (ospf_lsa_t *lsa)
{
  ospf_lsa_header_t *h;

  if (lsa == 0)
    return 0;

  h = ospf_lsa_hdr (lsa);
  if (h->type == OSPF_LSA_EXTERNAL)
    return 1;
  return h->options.np ? 0 : 2;
}

/* asbr_cost is the cost to the AS boundary router of type 2 external
 * routes, the next criterion after the cost, lsa the one of an external
 * route */
static void
ospf_spf_route_add (ospf_spf_t *spf, ip4_address_t prefix, u8 plen, u32 cost, u8 connected,
		    ospf_nexthop_t *nexthops, ospf_path_type_t path_type, u32 asbr_cost,
		    ospf_lsa_t *lsa)
{
  uword key = ospf_route_key (prefix, plen), *p = hash_get (spf->route_by_prefix, key);
  u8 pref = ospf_external_pref (lsa);
  ospf_nexthop_t *nh;
  ospf_route_t *r;
  int cmp;

  if (p)
    r = vec_elt_at_index (spf->routes, p[0]);
  else
    {
      vec_add2 (spf->routes, r, 1);
      *r = (ospf_route_t) {
	.prefix = prefix,
	.plen = plen,
	.path_type = path_type,
	.cost = ~0,
	.lsa_index = ~0,
      };
      hash_set (spf->route_by_prefix, key, r - spf->routes);
    }

  /* section 11, the type of the path first, then the cost */
  if (path_type != r->path_type)
    cmp = path_type < r->path_type ? -1 : 1;
  else if (cost != r->cost)
    cmp = cost < r->cost ? -1 : 1;
  else if (asbr_cost != r->asbr_cost)
    cmp = asbr_cost < r->asbr_cost ? -1 : 1;
  else
    cmp = (pref > r->external_pref) - (pref < r->external_pref);

  if (cmp > 0)
    return;

  if (cmp < 0)
    {
      r->path_type = path_type;
      r->cost = cost;
      r->asbr_cost = asbr_cost;
      r->external_pref = pref;
      r->lsa_index = lsa ? ospf_lsa_index (lsa) : ~0;
      r->connected = 0;
      r->area_id = 0;
      if (spf->area_index != ~0)
	r->area_id = ospf_area_get (spf->area_index)->area_id;
      vec_reset_length (r->nexthops);
    }

  /* the networks of the router itself are reached directly */
  if (connected)
    {
      r->connected = 1;
      vec_reset_length (r->nexthops);
    }

  if (r->connected)
    return;

  vec_foreach (nh, nexthops)
    ospf_nexthop_add (&r->nexthops, *nh);
}

static u32
ospf_spf_next_vertex (ospf_spf_t *spf)
{
  ospf_vertex_t *v;
  u32 best = ~0;

  /* networks go first at the same distance, section 16.1 step 3 */
  vec_foreach (v, spf->vertices)
    {
      ospf_vertex_t *b = best == ~0 ? 0 : spf->vertices + best;

      if (v->in_tree || v->dist == ~0)
	continue;
      if (b == 0 || v->dist < b->dist || (v->dist == b->dist && v->type == OSPF_LSA_NETWORK))
	best = v - spf->vertices;
    }

  return best;
}

static void
ospf_spf_examine_network (ospf_spf_t *spf, u32 vi)
{
  ospf_vertex_t *v = spf->vertices + vi;
  ospf_lsa_t *lsa = ospf_lsa_get (v->lsa_index);
  ospf_network_lsa_t *n = (ospf_network_lsa_t *) lsa->data;
  ospf_nexthop_t *nexthops = 0;

  for (u32 i = 0; i < ospf_network_lsa_n_routers (lsa); i++)
    {
      ospf_lsa_t *w = ospf_spf_router_lsa (spf, n->routers[i].as_u32);

      v = spf->vertices + vi;
      if (w == 0 || ospf_spf_links_back (spf, w, OSPF_LSA_ROUTER, v) == 0)
	continue;

      nexthops = ospf_spf_nexthops_from_network (spf, v, w, nexthops);
      if (vec_len (nexthops))
	ospf_spf_candidate (spf, OSPF_LSA_ROUTER, n->routers[i].as_u32, w, v->dist, nexthops, 0);
    }

  vec_free (nexthops);
}

static void
ospf_spf_examine_router (ospf_spf_t *spf, u32 vi)
{
  ospf_lsa_t *lsa = ospf_lsa_get (spf->vertices[vi].lsa_index);
  ospf_router_link_t **l;
  ospf_nexthop_t *nexthops = 0;

  spf->links = ospf_router_links (lsa, spf->links);
  vec_foreach (l, spf->links)
    {
      ospf_vertex_t *v = spf->vertices + vi;
      ospf_router_link_t *link = l[0];
      u8 w_type, attached = 0;
      ospf_lsa_t *w;

      if (link->type == OSPF_LINK_P2P || link->type == OSPF_LINK_VIRTUAL)
	{
	  w_type = OSPF_LSA_ROUTER;
	  w = ospf_spf_router_lsa (spf, link->link_id.as_u32);
	}
      else if (link->type == OSPF_LINK_TRANSIT)
	{
	  w_type = OSPF_LSA_NETWORK;
	  w = ospf_spf_network_lsa (spf, link->link_id.as_u32);
	}
      else
	continue;

      if (w == 0 || ospf_spf_links_back (spf, w, w_type, v) == 0)
	continue;

      vec_reset_length (nexthops);

      if (vi == 0 && link->type == OSPF_LINK_VIRTUAL)
	{
	  /* section 16.1.1, a virtual link goes the path through the transit
	   * area */
	  ospf_if_t *vl = ospf_spf_vlink (spf, link->link_id);
	  if (vl == 0)
	    continue;
	  vec_append (nexthops, vl->vlink_nexthops);
	}
      else if (vi == 0)
	{
	  /* section 16.1.1, a neighbor of the root, the link data is the
	   * address of our interface */
	  ospf_if_t *oif = ospf_spf_if_by_addr (spf, link->link_data);
	  ospf_nbr_t *nbr;

	  if (oif == 0)
	    continue;

	  if (w_type == OSPF_LSA_NETWORK)
	    {
	      vec_add1 (nexthops, ((ospf_nexthop_t) { .sw_if_index = oif->sw_if_index }));
	      attached = 1;
	    }
	  else
	    {
	      nbr = ospf_spf_full_nbr (oif, link->link_id);
	      if (nbr == 0)
		continue;
	      vec_add1 (nexthops, ((ospf_nexthop_t) {
				    .addr = nbr->addr,
				    .sw_if_index = oif->sw_if_index,
				  }));
	    }
	}
      else
	vec_append (nexthops, v->nexthops);

      ospf_spf_candidate (spf, w_type, link->link_id.as_u32, w,
			  v->dist + clib_net_to_host_u16 (link->metric), nexthops, attached);
    }

  vec_free (nexthops);
}

static_always_inline uword
ospf_router_key (u32 area_index, u32 router_id)
{
  return (uword) area_index << 32 | router_id;
}

static ospf_router_route_t *
ospf_spf_router_find (ospf_spf_t *spf, u32 area_index, u32 router_id)
{
  uword *p = hash_get (spf->router_by_key, ospf_router_key (area_index, router_id));

  return p ? vec_elt_at_index (spf->routers, p[0]) : 0;
}

/* a path to a router, the shorter one wins, equal ones are merged */
static void
ospf_spf_router_set (ospf_spf_t *spf, u32 router_id, u32 cost, ospf_path_type_t path_type,
		     ospf_router_lsa_flags_t flags, ospf_nexthop_t *nexthops)
{
  ospf_router_route_t *rr = ospf_spf_router_find (spf, spf->area_index, router_id);
  ospf_nexthop_t *nh;

  if (rr == 0)
    {
      vec_add2 (spf->routers, rr, 1);
      *rr = (ospf_router_route_t) {
	.area_index = spf->area_index,
	.router_id = router_id,
	.cost = ~0,
	.path_type = path_type,
      };
      hash_set (spf->router_by_key, ospf_router_key (spf->area_index, router_id),
		rr - spf->routers);
    }

  if (path_type > rr->path_type || (path_type == rr->path_type && cost > rr->cost))
    return;

  if (path_type < rr->path_type || cost < rr->cost)
    {
      rr->path_type = path_type;
      rr->cost = cost;
      vec_reset_length (rr->nexthops);
    }

  rr->flags.as_u8 |= flags.as_u8;
  vec_foreach (nh, nexthops)
    ospf_nexthop_add (&rr->nexthops, *nh);
}

/* the routers which other routes go through, the area border routers and
 * the AS boundary routers */
static void
ospf_spf_router_add (ospf_spf_t *spf, ospf_vertex_t *v, ospf_router_lsa_flags_t flags)
{
  if (flags.b || flags.e)
    ospf_spf_router_set (spf, v->id, v->dist, OSPF_PATH_INTRA_AREA, flags, v->nexthops);
}

/* step 2 of section 16.1, the stub networks and the transit networks */
static void
ospf_spf_area_routes (ospf_spf_t *spf)
{
  ospf_vertex_t *v;
  ospf_router_link_t **l;

  vec_foreach (v, spf->vertices)
    {
      ospf_lsa_t *lsa = ospf_lsa_get (v->lsa_index);
      ip4_address_t prefix;

      if (v->in_tree == 0)
	continue;

      if (v->type == OSPF_LSA_NETWORK)
	{
	  ospf_network_lsa_t *n = (ospf_network_lsa_t *) lsa->data;

	  prefix.as_u32 = n->header.ls_id.as_u32 & n->mask.as_u32;
	  ospf_spf_route_add (spf, prefix, count_set_bits (n->mask.as_u32), v->dist, v->attached,
			      v->nexthops, OSPF_PATH_INTRA_AREA, 0, 0);
	  continue;
	}

      if (v != spf->vertices)
	ospf_spf_router_add (spf, v, ((ospf_router_lsa_t *) lsa->data)->flags);

      spf->links = ospf_router_links (lsa, spf->links);
      vec_foreach (l, spf->links)
	{
	  if (l[0]->type != OSPF_LINK_STUB)
	    continue;
	  prefix.as_u32 = l[0]->link_id.as_u32 & l[0]->link_data.as_u32;
	  ospf_spf_route_add (spf, prefix, count_set_bits (l[0]->link_data.as_u32),
			      v->dist + clib_net_to_host_u16 (l[0]->metric), v == spf->vertices,
			      v->nexthops, OSPF_PATH_INTRA_AREA, 0, 0);
	}
    }
}

static void
ospf_vlink_down (ospf_if_t *vl)
{
  if (vl->state != OSPF_ISM_DOWN)
    ospf_ism_event (vl, OSPF_ISM_EV_INTERFACE_DOWN);
  vec_reset_length (vl->vlink_nexthops);
}

/* an address of the router, from its router-LSA */
static ip4_address_t
ospf_spf_router_addr (ospf_spf_t *spf, ospf_lsa_t *lsa)
{
  ospf_router_link_t **l;
  ip4_address_t addr = {};

  spf->w_links = ospf_router_links (lsa, spf->w_links);
  vec_foreach (l, spf->w_links)
    if (l[0]->type == OSPF_LINK_P2P || l[0]->type == OSPF_LINK_TRANSIT)
      {
	addr = l[0]->link_data;
	break;
      }

  return addr;
}

/* section 15, a virtual link is up while the router at its other end is
 * reachable in the transit area, its cost is the one of the path there */
static void
ospf_spf_vlink_update (ospf_spf_t *spf, ospf_if_t *vl)
{
  uword *p =
    hash_get (spf->vertex_by_key, ospf_vertex_key (OSPF_LSA_ROUTER, vl->vlink_peer.as_u32));
  ospf_vertex_t *v = p ? spf->vertices + p[0] : 0;
  ip4_address_t peer_addr = {};
  ospf_if_t *oif = 0;
  u16 cost;

  if (v && v->in_tree && vec_len (v->nexthops))
    {
      peer_addr = ospf_spf_router_addr (spf, ospf_lsa_get (v->lsa_index));
      oif = ospf_if_get_by_sw_if_index (v->nexthops[0].sw_if_index);
    }

  if (oif == 0 || peer_addr.as_u32 == 0)
    {
      ospf_vlink_down (vl);
      return;
    }

  /* other addresses are another link */
  if (vl->state != OSPF_ISM_DOWN &&
      (vl->addr.as_u32 != oif->addr.as_u32 || vl->vlink_peer_addr.as_u32 != peer_addr.as_u32))
    ospf_ism_event (vl, OSPF_ISM_EV_INTERFACE_DOWN);

  cost = clib_min (v->dist, 0xffff);
  if (vl->cost != cost)
    ospf_router_lsa_schedule (ospf_if_area (vl));
  vl->cost = cost;
  vl->mtu = oif->mtu;
  vec_reset_length (vl->vlink_nexthops);
  vec_append (vl->vlink_nexthops, v->nexthops);

  if (vl->state == OSPF_ISM_DOWN)
    {
      vl->addr = oif->addr;
      vl->vlink_peer_addr = peer_addr;
      ospf_ism_event (vl, OSPF_ISM_EV_INTERFACE_UP);
    }
}

/* the virtual links through the area, after its calculation */
static void
ospf_spf_vlinks (ospf_spf_t *spf)
{
  ospf_instance_t *inst = ospf_instance_get (spf->instance_index);
  ospf_area_t *transit = ospf_area_get (spf->area_index), *backbone = ospf_area_find (inst, 0);
  u32 *ii;

  if (backbone == 0 || transit == backbone)
    return;

  vec_foreach (ii, backbone->if_indices)
    {
      ospf_if_t *vl = ospf_if_get (*ii);

      if (vl->type == OSPF_IF_TYPE_VIRTUAL && vl->transit_area_id == transit->area_id)
	ospf_spf_vlink_update (spf, vl);
    }
}

static void
ospf_spf_area (ospf_spf_t *spf)
{
  ospf_instance_t *inst = ospf_instance_get (spf->instance_index);
  ospf_lsa_t *root = ospf_spf_router_lsa (spf, inst->router_id.as_u32);
  ospf_vertex_t *v;
  u32 vi;

  if (root == 0)
    {
      ospf_spf_vlinks (spf);
      return;
    }

  ospf_spf_candidate (spf, OSPF_LSA_ROUTER, inst->router_id.as_u32, root, 0, 0, 0);

  while ((vi = ospf_spf_next_vertex (spf)) != ~0)
    {
      spf->vertices[vi].in_tree = 1;

      if (spf->vertices[vi].type == OSPF_LSA_NETWORK)
	ospf_spf_examine_network (spf, vi);
      else
	ospf_spf_examine_router (spf, vi);
    }

  ospf_spf_area_routes (spf);
  ospf_spf_vlinks (spf);

  vec_foreach (v, spf->vertices)
    vec_free (v->nexthops);
  vec_reset_length (spf->vertices);
  hash_free (spf->vertex_by_key);
}

static int
ospf_nexthop_cmp (void *a, void *b)
{
  ospf_nexthop_t *x = a, *y = b;
  u32 ax = clib_net_to_host_u32 (x->addr.as_u32), ay = clib_net_to_host_u32 (y->addr.as_u32);

  if (x->sw_if_index != y->sw_if_index)
    return x->sw_if_index < y->sw_if_index ? -1 : 1;
  return (ax > ay) - (ax < ay);
}

static int
ospf_route_is_installed (ospf_route_t *r)
{
  return r && r->connected == 0 && vec_len (r->nexthops);
}

static int
ospf_route_fib_changed (ospf_route_t *old, ospf_route_t *new)
{
  if (ospf_route_is_installed (old) == 0)
    return 1;
  if (vec_len (old->nexthops) != vec_len (new->nexthops))
    return 1;
  return memcmp (old->nexthops, new->nexthops, vec_len (new->nexthops) * sizeof (new->nexthops[0]));
}

static void
ospf_route_fib_update (ospf_instance_t *inst, ospf_route_t *r)
{
  ospf_main_t *om = &ospf_main;
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = r->plen,
    .fp_addr.ip4 = r->prefix,
  };
  fib_route_path_t *paths = 0;
  ospf_nexthop_t *nh;

  vec_foreach (nh, r->nexthops)
    vec_add1 (paths, ((fib_route_path_t) {
		       .frp_proto = DPO_PROTO_IP4,
		       .frp_addr.ip4 = nh->addr,
		       .frp_sw_if_index = nh->sw_if_index,
		       .frp_fib_index = ~0,
		       .frp_weight = 1,
		     }));

  fib_table_entry_update (inst->fib_index, &pfx, om->fib_source, FIB_ENTRY_FLAG_NONE, paths);
  vec_free (paths);
}

static void
ospf_route_fib_delete (ospf_instance_t *inst, ospf_route_t *r)
{
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = r->plen,
    .fp_addr.ip4 = r->prefix,
  };

  fib_table_entry_delete (inst->fib_index, &pfx, ospf_main.fib_source);
}

static ospf_route_t *
ospf_route_find (ospf_route_t *routes, uword *by_prefix, ospf_route_t *r)
{
  uword *p = hash_get (by_prefix, ospf_route_key (r->prefix, r->plen));

  return p ? vec_elt_at_index (routes, p[0]) : 0;
}

static void
ospf_routes_free (ospf_route_t **routes, uword **by_prefix)
{
  ospf_route_t *r;

  vec_foreach (r, *routes)
    vec_free (r->nexthops);
  vec_free (*routes);
  hash_free (*by_prefix);
}

/* the new routing table replaces the one of the instance, the FIB gets the
 * difference */
static void
ospf_routes_replace (ospf_instance_t *inst, ospf_route_t *routes, uword *by_prefix)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 *update = 0, *delete = 0;
  ospf_route_t *r, *other;

  vec_foreach (r, routes)
    {
      other = ospf_route_find (inst->routes, inst->route_by_prefix, r);
      if (ospf_route_is_installed (r) && ospf_route_fib_changed (other, r))
	vec_add1 (update, r - routes);
    }

  vec_foreach (r, inst->routes)
    {
      other = ospf_route_find (routes, by_prefix, r);
      if (ospf_route_is_installed (r) && ospf_route_is_installed (other) == 0)
	vec_add1 (delete, r - inst->routes);
    }

  if (vec_len (update) || vec_len (delete))
    {
      vlib_worker_thread_barrier_sync (vm);
      for (u32 i = 0; i < vec_len (delete); i++)
	ospf_route_fib_delete (inst, inst->routes + delete[i]);
      for (u32 i = 0; i < vec_len (update); i++)
	ospf_route_fib_update (inst, routes + update[i]);
      vlib_worker_thread_barrier_release (vm);
    }

  vec_free (update);
  vec_free (delete);
  ospf_routes_free (&inst->routes, &inst->route_by_prefix);
  inst->routes = routes;
  inst->route_by_prefix = by_prefix;
}

static int
ospf_spf_own_active_range (ospf_instance_t *inst, ip4_address_t prefix, u8 plen)
{
  u32 *ai;

  vec_foreach (ai, inst->area_indices)
    {
      ospf_area_range_t *r = ospf_area_range_find (ospf_area_get (*ai), prefix, plen);
      if (r && r->active)
	return 1;
    }

  return 0;
}

/* a summary-LSA or ASBR-summary-LSA of another router which can be used,
 * its destination and metric, and the area border router which
 * originated it */
static ospf_router_route_t *
ospf_spf_summary (ospf_spf_t *spf, u32 area_index, ospf_lsa_t *lsa, u8 type, ip4_address_t *prefix,
		  u8 *plen, u32 *metric)
{
  ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);
  ospf_summary_lsa_t *s = (ospf_summary_lsa_t *) lsa->data;
  ospf_router_route_t *abr;

  if (h->type != type || lsa->is_self || ospf_lsa_is_maxage (lsa) ||
      vec_len (lsa->data) < sizeof (*s))
    return 0;

  *metric = clib_net_to_host_u32 (s->metric) & OSPF_LS_INFINITY;
  if (*metric == OSPF_LS_INFINITY)
    return 0;

  /* an ASBR-summary-LSA is about the router in its link state id */
  if (type == OSPF_LSA_ASBR_SUMMARY)
    {
      *prefix = h->ls_id;
      *plen = 32;
    }
  else
    {
      prefix->as_u32 = h->ls_id.as_u32 & s->mask.as_u32;
      *plen = count_set_bits (s->mask.as_u32);
    }

  abr = ospf_spf_router_find (spf, area_index, h->adv_router.as_u32);
  if (abr == 0 || abr->flags.b == 0 || abr->path_type != OSPF_PATH_INTRA_AREA)
    return 0;
  return abr;
}

/* section 16.2, the summary-LSAs, an area border router looks only at the
 * ones of the backbone */
static void
ospf_spf_inter_area (ospf_spf_t *spf)
{
  ospf_instance_t *inst = ospf_instance_get (spf->instance_index);
  u32 *ai, *li;

  vec_foreach (ai, inst->area_indices)
    {
      ospf_area_t *area = ospf_area_get (*ai);

      if (inst->is_abr && area->area_id != 0)
	continue;

      spf->area_index = *ai;

      vec_foreach (li, area->lsa_indices)
	{
	  ospf_router_route_t *abr;
	  ip4_address_t prefix;
	  u32 metric;
	  u8 plen;

	  ospf_lsa_t *lsa = ospf_lsa_get (*li);
	  ospf_router_lsa_flags_t asbr = { .e = 1 };

	  abr = ospf_spf_summary (spf, *ai, lsa, OSPF_LSA_ASBR_SUMMARY, &prefix, &plen, &metric);
	  if (abr && prefix.as_u32 != inst->router_id.as_u32)
	    ospf_spf_router_set (spf, prefix.as_u32, abr->cost + metric, OSPF_PATH_INTER_AREA, asbr,
				 abr->nexthops);

	  abr = ospf_spf_summary (spf, *ai, lsa, OSPF_LSA_SUMMARY, &prefix, &plen, &metric);

	  /* step 3, a range of our own stands for the networks in it */
	  if (abr == 0 || ospf_spf_own_active_range (inst, prefix, plen))
	    continue;

	  ospf_spf_route_add (spf, prefix, plen, abr->cost + metric, 0, abr->nexthops,
			      OSPF_PATH_INTER_AREA, 0, 0);
	}
    }
}

/* section 16.3, the summary-LSAs of the transit areas can give shorter
 * paths to the networks of the backbone and the ones beyond it */
static void
ospf_spf_transit_areas (ospf_spf_t *spf)
{
  ospf_instance_t *inst = ospf_instance_get (spf->instance_index);
  u32 *ai, *li;

  if (inst->is_abr == 0)
    return;

  vec_foreach (ai, inst->area_indices)
    {
      if (ospf_area_is_transit (ospf_area_get (*ai)) == 0)
	continue;

      vec_foreach (li, ospf_area_get (*ai)->lsa_indices)
	{
	  ospf_router_route_t *abr;
	  ip4_address_t prefix;
	  ospf_nexthop_t *nh;
	  ospf_route_t *r;
	  u32 metric, cost;
	  uword *p;
	  u8 plen;

	  abr = ospf_spf_summary (spf, *ai, ospf_lsa_get (*li), OSPF_LSA_SUMMARY, &prefix, &plen,
				  &metric);
	  if (abr == 0)
	    continue;

	  p = hash_get (spf->route_by_prefix, ospf_route_key (prefix, plen));
	  r = p ? vec_elt_at_index (spf->routes, p[0]) : 0;
	  if (r == 0 || r->area_id != 0 || r->connected || r->path_type > OSPF_PATH_INTER_AREA)
	    continue;

	  cost = abr->cost + metric;
	  if (cost > r->cost)
	    continue;

	  if (cost < r->cost)
	    {
	      r->cost = cost;
	      vec_reset_length (r->nexthops);
	    }

	  vec_foreach (nh, abr->nexthops)
	    ospf_nexthop_add (&r->nexthops, *nh);
	}
    }
}

static void
ospf_asbrs_free (ospf_instance_t *inst)
{
  ospf_asbr_route_t *a;

  vec_foreach (a, inst->asbrs)
    vec_free (a->nexthops);
  vec_reset_length (inst->asbrs);
}

/* the best path to each AS boundary router, the type of the path first,
 * then the cost */
static void
ospf_spf_asbrs (ospf_spf_t *spf, ospf_instance_t *inst)
{
  ospf_router_route_t *rr;
  uword *by_id = 0, *p;

  ospf_asbrs_free (inst);

  vec_foreach (rr, spf->routers)
    {
      ospf_asbr_route_t *a;
      ospf_nexthop_t *nh;

      /* RFC 3101 section 2.5, an AS boundary router of an NSSA has only
       * NSSA-LSAs */
      if (rr->flags.e == 0 || ospf_area_get (rr->area_index)->nssa)
	continue;

      p = hash_get (by_id, rr->router_id);
      if (p)
	a = vec_elt_at_index (inst->asbrs, p[0]);
      else
	{
	  vec_add2 (inst->asbrs, a, 1);
	  *a = (ospf_asbr_route_t) {
	    .router_id.as_u32 = rr->router_id,
	    .path_type = rr->path_type,
	    .cost = ~0,
	  };
	  hash_set (by_id, rr->router_id, a - inst->asbrs);
	}

      if (rr->path_type > a->path_type || (rr->path_type == a->path_type && rr->cost > a->cost))
	continue;

      if (rr->path_type < a->path_type || rr->cost < a->cost)
	{
	  a->path_type = rr->path_type;
	  a->cost = rr->cost;
	  a->area_id = ospf_area_get (rr->area_index)->area_id;
	  vec_reset_length (a->nexthops);
	}

      vec_foreach (nh, rr->nexthops)
	ospf_nexthop_add (&a->nexthops, *nh);
    }

  hash_free (by_id);
}

static ospf_asbr_route_t *
ospf_asbr_find (ospf_instance_t *inst, ip4_address_t router_id)
{
  ospf_asbr_route_t *a;

  vec_foreach (a, inst->asbrs)
    if (a->router_id.as_u32 == router_id.as_u32)
      return a;

  return 0;
}

/* the most specific intra-area or inter-area route to the address */
static ospf_route_t *
ospf_spf_lookup (ospf_spf_t *spf, ip4_address_t addr)
{
  ospf_route_t *r, *best = 0;

  vec_foreach (r, spf->routes)
    if (r->path_type <= OSPF_PATH_INTER_AREA &&
	((addr.as_u32 ^ r->prefix.as_u32) & ospf_plen_to_mask (r->plen)) == 0 &&
	(best == 0 || r->plen > best->plen))
      best = r;

  return best;
}

/* the interface on the network of the address */
static ospf_if_t *
ospf_spf_if_on_network (ospf_instance_t *inst, ip4_address_t addr)
{
  u32 *ai, *ii;

  vec_foreach (ai, inst->area_indices)
    vec_foreach (ii, ospf_area_get (*ai)->if_indices)
      {
	ospf_if_t *oif = ospf_if_get (*ii);

	if (oif->state != OSPF_ISM_DOWN && oif->type != OSPF_IF_TYPE_VIRTUAL &&
	    ((addr.as_u32 ^ oif->addr.as_u32) & ospf_plen_to_mask (oif->plen)) == 0)
	  return oif;
      }

  return 0;
}

/* section 16.4, an AS-external-LSA, or an NSSA-LSA of the area, RFC 3101
 * section 2.5 */
static void
ospf_spf_external (ospf_spf_t *spf, ospf_lsa_t *lsa, ospf_area_t *nssa,
		   ospf_nexthop_t **fwd_nexthops)
{
  ospf_instance_t *inst = ospf_instance_get (spf->instance_index);
  ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);
  ospf_external_lsa_t *x = (ospf_external_lsa_t *) lsa->data;
  ospf_nexthop_t *nexthops;
  ospf_router_route_t *rr;
  ospf_asbr_route_t *asbr;
  ip4_address_t prefix;
  u32 metric, cost;
  ospf_route_t *r;
  ospf_if_t *oif;
  u8 plen;

  if (lsa->is_self || ospf_lsa_is_maxage (lsa) || vec_len (lsa->data) < sizeof (*x))
    return;

  metric = clib_net_to_host_u32 (x->metric);
  if ((metric & OSPF_LS_INFINITY) == OSPF_LS_INFINITY)
    return;

  prefix.as_u32 = h->ls_id.as_u32 & x->mask.as_u32;
  plen = count_set_bits (x->mask.as_u32);

  if (nssa)
    {
      /* the default route of another NSSA border router is not for one */
      if (plen == 0 && inst->is_abr)
	return;

      /* the AS boundary router is in the NSSA */
      rr = ospf_spf_router_find (spf, nssa - ospf_main.areas, h->adv_router.as_u32);
      if (rr == 0 || rr->path_type != OSPF_PATH_INTRA_AREA)
	return;

      cost = rr->cost;
      nexthops = rr->nexthops;
    }
  else
    {
      asbr = ospf_asbr_find (inst, h->adv_router);
      if (asbr == 0)
	return;

      cost = asbr->cost;
      nexthops = asbr->nexthops;
    }

  /* step 3, the traffic goes to the forwarding address instead of the AS
   * boundary router, the one of an NSSA-LSA is in the NSSA */
  if (x->forwarding_address.as_u32)
    {
      r = ospf_spf_lookup (spf, x->forwarding_address);
      if (r == 0 || (nssa && (r->path_type != OSPF_PATH_INTRA_AREA || r->area_id != nssa->area_id)))
	return;

      cost = r->cost;
      nexthops = r->nexthops;

      if (r->connected)
	{
	  oif = ospf_spf_if_on_network (inst, x->forwarding_address);
	  if (oif == 0)
	    return;
	  vec_reset_length (*fwd_nexthops);
	  vec_add1 (*fwd_nexthops, ((ospf_nexthop_t) {
				     .addr = x->forwarding_address,
				     .sw_if_index = oif->sw_if_index,
				   }));
	  nexthops = *fwd_nexthops;
	}
    }

  /* coverity[overflow_assign] - ~0 means no area */
  spf->area_index = nssa ? nssa - ospf_main.areas : ~0;

  /* a type 2 metric is larger than any path inside the AS */
  if (metric & OSPF_EXTERNAL_E_BIT)
    ospf_spf_route_add (spf, prefix, plen, metric & OSPF_LS_INFINITY, 0, nexthops,
			OSPF_PATH_EXTERNAL_2, cost, lsa);
  else
    ospf_spf_route_add (spf, prefix, plen, cost + metric, 0, nexthops, OSPF_PATH_EXTERNAL_1, 0,
			lsa);
}

/* after the paths inside the AS */
static void
ospf_spf_externals (ospf_spf_t *spf)
{
  ospf_instance_t *inst = ospf_instance_get (spf->instance_index);
  ospf_nexthop_t *fwd_nexthops = 0;
  u32 *li, *ai;

  vec_foreach (li, inst->lsa_indices)
    if (ospf_lsa_hdr (ospf_lsa_get (*li))->type == OSPF_LSA_EXTERNAL)
      ospf_spf_external (spf, ospf_lsa_get (*li), 0, &fwd_nexthops);

  vec_foreach (ai, inst->area_indices)
    {
      ospf_area_t *area = ospf_area_get (*ai);

      if (area->nssa == 0)
	continue;

      vec_foreach (li, area->lsa_indices)
	if (ospf_lsa_hdr (ospf_lsa_get (*li))->type == OSPF_LSA_NSSA)
	  ospf_spf_external (spf, ospf_lsa_get (*li), area, &fwd_nexthops);
    }

  vec_free (fwd_nexthops);
}

/* RFC 3101 section 3.1, an NSSA border router translates the NSSA-LSAs of
 * the area if it is configured to, or if no other one is and its router id
 * is the highest one, after it lost the election it goes on for
 * TranslatorStabilityInterval, the time until then is in wait */
static int
ospf_spf_nssa_translator (ospf_spf_t *spf, ospf_area_t *area, f64 *wait)
{
  ospf_instance_t *inst = ospf_instance_get (spf->instance_index);
  u32 self = clib_net_to_host_u32 (inst->router_id.as_u32), area_index = area - ospf_main.areas;
  f64 now = vlib_time_now (vlib_get_main ()), t;
  u8 was_translating = area->nssa_translating;
  ospf_router_route_t *rr;
  int elected = 1;

  if (inst->is_abr == 0 || area->nssa == 0 || area->nssa_translate == OSPF_NSSA_TRANSLATE_NEVER)
    elected = 0;
  else if (area->nssa_translate == OSPF_NSSA_TRANSLATE_CANDIDATE)
    vec_foreach (rr, spf->routers)
      if (rr->area_index == area_index && rr->path_type == OSPF_PATH_INTRA_AREA && rr->flags.b &&
	  (rr->flags.nt || clib_net_to_host_u32 (rr->router_id) > self))
	elected = 0;

  if (elected)
    {
      area->nssa_translating = 1;
      area->nssa_translator_lost_time = 0;
    }
  else if (area->nssa_translating && inst->is_abr && area->nssa &&
	   area->nssa_translate == OSPF_NSSA_TRANSLATE_CANDIDATE)
    {
      if (area->nssa_translator_lost_time == 0)
	area->nssa_translator_lost_time = now;

      t = area->nssa_translator_lost_time + OSPF_NSSA_TRANSLATOR_STABILITY - now;
      if (t > 0)
	{
	  if (*wait == 0 || t < *wait)
	    *wait = t;
	}
      else
	area->nssa_translating = 0;
    }
  else
    area->nssa_translating = 0;

  if (was_translating != area->nssa_translating)
    log_notice ("vrf %u: %s the NSSA translator of area %U", inst->table_id,
		area->nssa_translating ? "now" : "no longer", format_ospf_area_id, area->area_id);

  return area->nssa_translating;
}

static int
ospf_external_cmp (void *a, void *b)
{
  ospf_external_t *x = a, *y = b;
  u32 px = clib_net_to_host_u32 (x->prefix.as_u32), py = clib_net_to_host_u32 (y->prefix.as_u32);

  if (px != py)
    return px < py ? -1 : 1;
  return (x->plen > y->plen) - (x->plen < y->plen);
}

static int
ospf_external_equal (ospf_external_t *a, ospf_external_t *b)
{
  return a->prefix.as_u32 == b->prefix.as_u32 && a->plen == b->plen && a->type2 == b->type2 &&
	 a->metric == b->metric && a->tag == b->tag &&
	 a->forwarding_address.as_u32 == b->forwarding_address.as_u32;
}

/* RFC 3101 section 3.2, the NSSA-LSAs of the routes, of the areas the
 * router translates, with the P bit and a forwarding address, the default
 * route is not translated */
static void
ospf_spf_nssa_translate (ospf_spf_t *spf, ospf_instance_t *inst, f64 *wait)
{
  ospf_external_t *want = 0;
  int changed;
  ospf_route_t *r;
  u32 *ai;

  vec_foreach (ai, inst->area_indices)
    ospf_spf_nssa_translator (spf, ospf_area_get (*ai), wait);

  vec_foreach (r, inst->routes)
    {
      ospf_area_t *area;
      ospf_lsa_header_t *h;
      ospf_external_lsa_t *x;
      u32 metric;

      if (r->path_type < OSPF_PATH_EXTERNAL_1 || r->lsa_index == ~0 || r->plen == 0)
	continue;

      h = ospf_lsa_hdr (ospf_lsa_get (r->lsa_index));
      x = (ospf_external_lsa_t *) h;
      area = ospf_area_find (inst, r->area_id);

      if (h->type != OSPF_LSA_NSSA || h->options.np == 0 || x->forwarding_address.as_u32 == 0 ||
	  area == 0 || area->nssa_translating == 0)
	continue;

      metric = clib_net_to_host_u32 (x->metric);
      vec_add1 (want, ((ospf_external_t) {
			.prefix = r->prefix,
			.plen = r->plen,
			.type2 = (metric & OSPF_EXTERNAL_E_BIT) != 0,
			.metric = metric & OSPF_LS_INFINITY,
			.tag = clib_net_to_host_u32 (x->tag),
			.forwarding_address = x->forwarding_address,
		      }));
    }

  vec_sort_with_function (want, ospf_external_cmp);

  changed = vec_len (want) != vec_len (inst->nssa_translated);
  for (u32 i = 0; changed == 0 && i < vec_len (want); i++)
    changed = ospf_external_equal (want + i, inst->nssa_translated + i) == 0;

  if (changed == 0)
    {
      vec_free (want);
      return;
    }

  vec_free (inst->nssa_translated);
  inst->nssa_translated = want;
  ospf_external_schedule (spf->instance_index);
}

/* virtual links through areas which do not exist */
static void
ospf_vlinks_orphaned (ospf_instance_t *inst, u32 backbone_index)
{
  u32 *ii;

  vec_foreach (ii, ospf_area_get (backbone_index)->if_indices)
    {
      ospf_if_t *vl = ospf_if_get (*ii);

      if (vl->type == OSPF_IF_TYPE_VIRTUAL && ospf_area_find (inst, vl->transit_area_id) == 0)
	ospf_vlink_down (vl);
    }
}

void
ospf_spf_run (u32 instance_index)
{
  ospf_instance_t *inst = ospf_instance_get (instance_index);
  ospf_spf_t spf = { .instance_index = instance_index };
  ospf_router_route_t *rr;
  ospf_route_t *r;
  f64 wait = 0, t;
  u32 *ai;

  /* the backbone last, its virtual links come from the transit areas */
  vec_foreach (ai, inst->area_indices)
    if (ospf_area_get (*ai)->area_id != 0)
      {
	spf.area_index = *ai;
	ospf_spf_area (&spf);
      }

  vec_foreach (ai, inst->area_indices)
    if (ospf_area_get (*ai)->area_id == 0)
      {
	spf.area_index = *ai;
	ospf_spf_area (&spf);
	ospf_vlinks_orphaned (inst, *ai);
      }

  ospf_area_ranges_update (inst, spf.routes);
  ospf_spf_inter_area (&spf);
  ospf_spf_transit_areas (&spf);
  ospf_spf_asbrs (&spf, inst);
  ospf_spf_externals (&spf);

  vec_foreach (r, spf.routes)
    vec_sort_with_function (r->nexthops, ospf_nexthop_cmp);

  ospf_routes_replace (inst, spf.routes, spf.route_by_prefix);
  ospf_spf_nssa_translate (&spf, inst, &wait);
  vec_foreach (rr, spf.routers)
    vec_free (rr->nexthops);
  vec_free (spf.routers);
  hash_free (spf.router_by_key);
  vec_free (spf.vertices);
  vec_free (spf.links);
  vec_free (spf.w_links);

  log_debug ("spf vrf %u: %u routes", inst->table_id, vec_len (inst->routes));

  /* the summary-LSAs follow the routing table */
  t = ospf_abr_originate (inst);
  if (t > 0 && (wait == 0 || t < wait))
    wait = t;
  if (wait > 0 && inst->spf_timer == ~0)
    ospf_timer_start (&inst->spf_timer, OSPF_TIMER_INSTANCE_SPF, instance_index, wait);
}

void
ospf_spf_schedule (u32 instance_index)
{
  ospf_instance_t *inst = ospf_instance_get (instance_index);

  if (inst->spf_timer == ~0)
    ospf_timer_start (&inst->spf_timer, OSPF_TIMER_INSTANCE_SPF, instance_index, OSPF_SPF_DELAY);
}

void
ospf_spf_instance_delete (ospf_instance_t *inst)
{
  ospf_timer_stop (&inst->spf_timer);
  ospf_routes_replace (inst, 0, 0);
  ospf_asbrs_free (inst);
  vec_free (inst->asbrs);
}
