/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* IP prefixes in EVPN, RFC 9136, with symmetric routing between the VTEPs, RFC
 * 9135. A VNI of IP routing has a bridge domain with the tunnels and a BVI in
 * the VRF of the prefixes. A route of a peer goes into the FIB of the VRF with
 * the VTEP as the next hop on the BVI. There the VTEP is a neighbor with the
 * router MAC address of its routes, which the L2 FIB has behind the tunnel. */

#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip-neighbor/ip_neighbor.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_fib.h>
#include <bgp/evpn.h>

static void
bgp_evpn_u64_to_mac (u64 v, u8 *mac)
{
  v = clib_host_to_net_u64 (v << 16);
  clib_memcpy (mac, &v, 6);
}

/* the MAC address of the router, 0 if the route has none */
static int
bgp_evpn_router_mac (bgp_attr_t *a, u8 *mac)
{
  u64 *c;

  vec_foreach (c, a->ext_communities)
    if (*c >> 48 == (BGP_EXT_COMMUNITY_EVPN << 8 | BGP_EXT_COMMUNITY_ROUTER_MAC))
      {
	bgp_evpn_u64_to_mac (*c, mac);
	return !ethernet_address_cast (mac);
      }
  return 0;
}

/* the router MAC addresses of the tunnels */

static void
bgp_evpn_tunnel_neighbor (bgp_evpn_vni_t *v, bgp_evpn_tunnel_t *t, int is_add)
{
  int is_ip4 = ip46_address_is_ip4 (&t->addr);
  mac_address_t mac;
  /* the neighbors are found by all bytes of it */
  ip_address_t ip = {};

  if (v->bvi_sw_if_index == ~0)
    return;

  if (is_ip4)
    ip_address_set (&ip, &t->addr.ip4, AF_IP4);
  else
    ip_address_set (&ip, &t->addr.ip6, AF_IP6);
  if (is_add)
    {
      mac_address_from_bytes (&mac, t->rmac);
      ip_neighbor_add (&ip, &mac, v->bvi_sw_if_index,
		       IP_NEIGHBOR_FLAG_STATIC | IP_NEIGHBOR_FLAG_NO_FIB_ENTRY, 0);
    }
  else
    ip_neighbor_del (&ip, v->bvi_sw_if_index);
}

/* the entry of the L2 FIB, when there is an interface for it */
void
bgp_evpn_tunnel_rmac_install (bgp_evpn_vni_t *v, bgp_evpn_tunnel_t *t)
{
  if (t->n_prefixes && t->sw_if_index != ~0)
    l2fib_add_entry (t->rmac, v->bd_index, t->sw_if_index,
		     L2FIB_ENTRY_RESULT_FLAG_STATIC | L2FIB_ENTRY_RESULT_FLAG_AGE_NOT);
}

static void
bgp_evpn_tunnel_rmac_remove (bgp_evpn_vni_t *v, bgp_evpn_tunnel_t *t)
{
  bgp_evpn_tunnel_t *o;

  if (t->sw_if_index != ~0)
    l2fib_del_entry (t->rmac, v->bd_index, t->sw_if_index);

  /* another VTEP may have the same one */
  pool_foreach (o, v->tunnels)
    if (o != t && memcmp (o->rmac, t->rmac, sizeof (t->rmac)) == 0)
      bgp_evpn_tunnel_rmac_install (v, o);
}

/* one more next hop of a prefix is behind the tunnel */
static void
bgp_evpn_tunnel_nh_lock (bgp_evpn_vni_t *v, u32 index, u8 *rmac)
{
  bgp_evpn_tunnel_t *t = pool_elt_at_index (v->tunnels, index);
  u32 n = t->n_prefixes++;

  if (n && memcmp (t->rmac, rmac, sizeof (t->rmac)) == 0)
    return;

  if (n)
    bgp_evpn_tunnel_rmac_remove (v, t);
  clib_memcpy (t->rmac, rmac, sizeof (t->rmac));
  bgp_evpn_tunnel_rmac_install (v, t);
  bgp_evpn_tunnel_neighbor (v, t, 1);
}

static void
bgp_evpn_tunnel_nh_unlock (bgp_evpn_vni_t *v, u32 index)
{
  bgp_evpn_tunnel_t *t = pool_elt_at_index (v->tunnels, index);

  if (--t->n_prefixes)
    return;
  bgp_evpn_tunnel_neighbor (v, t, 0);
  bgp_evpn_tunnel_rmac_remove (v, t);
  bgp_evpn_tunnel_put (v, index);
}

/* the prefixes */

static int
bgp_evpn_ip_nh_cmp (void *a, void *b)
{
  return ip46_address_cmp (&((bgp_evpn_ip_nh_t *) a)->addr, &((bgp_evpn_ip_nh_t *) b)->addr);
}

static int
bgp_evpn_ip_dest_cmp (bgp_dest_t *a, bgp_dest_t *b)
{
  bgp_path_t pa = { .peer_index = a->best_peer, .attr_index = a->best_attr };
  bgp_path_t pb = { .peer_index = b->best_peer, .attr_index = b->best_attr };

  return bgp_path_cmp_multipath (&pa, &pb);
}

/* The next hops of the best routes, sorted, at most maximum-paths of them. The
   PEs have route distinguishers of their own, so their routes for a prefix are
   different destinations. */
static bgp_evpn_ip_nh_t *
bgp_evpn_ip_nhs (bgp_evpn_vni_t *v, bgp_evpn_ip_t *p)
{
  u32 *di;
  bgp_evpn_ip_nh_t *nhs = 0, *nh;
  bgp_dest_t *best = 0;

  if (v->bvi_sw_if_index == ~0)
    return 0;

  vec_foreach (di, p->dests)
    if (best == 0 || bgp_evpn_ip_dest_cmp (bgp_dest_get (*di), best) < 0)
      best = bgp_dest_get (*di);

  vec_foreach (di, p->dests)
    {
      bgp_dest_t *d = bgp_dest_get (*di);
      bgp_attr_t *a = bgp_attr_get (d->best_attr);
      bgp_evpn_ip_nh_t n = { .addr = a->next_hop };

      if (bgp_evpn_ip_dest_cmp (d, best))
	continue;

      /* RFC 9136 section 4.1 */
      if (!ip46_address_is_zero (&a->evpn->gw))
	{
	  n.addr = a->evpn->gw;
	  n.tunnel = ~0;
	}
      else
	{
	  /* packets to it would stay here */
	  bgp_evpn_router_mac (a, n.rmac);
	  if (memcmp (n.rmac, v->bvi_mac, sizeof (n.rmac)) == 0)
	    {
	      bgp_log_warn ("VNI %u: %U has the router MAC address %U of this BVI, not used",
			    v->cfg.vni, format_ip46_address, &n.addr, IP46_TYPE_ANY,
			    format_ethernet_address, n.rmac);
	      continue;
	    }
	}

      vec_foreach (nh, nhs)
	if (ip46_address_is_equal (&nh->addr, &n.addr))
	  break;
      if (nh == vec_end (nhs))
	vec_add1 (nhs, n);
    }

  if (vec_len (nhs) > 1)
    vec_sort_with_function (nhs, bgp_evpn_ip_nh_cmp);
  if (vec_len (nhs) > v->maximum_paths)
    vec_set_len (nhs, v->maximum_paths);
  return nhs;
}

static void
bgp_evpn_ip_fib_update (bgp_evpn_vni_t *v, bgp_evpn_ip_t *p, bgp_evpn_ip_nh_t *nhs)
{
  fib_protocol_t proto = p->key.is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4;
  fib_source_t src = bgp_main.fib_source_evpn;
  fib_route_path_t *paths = 0;
  bgp_evpn_ip_nh_t *nh;
  fib_prefix_t pfx = {
    .fp_proto = proto,
    .fp_len = p->key.len,
    .fp_addr = p->key.addr,
  };

  if (vec_len (nhs) == 0)
    {
      fib_table_entry_delete (v->fib_index[proto], &pfx, src);
      return;
    }

  vec_foreach (nh, nhs)
    {
      fib_route_path_t path = {
	.frp_proto = ip46_address_is_ip4 (&nh->addr) ? DPO_PROTO_IP4 : DPO_PROTO_IP6,
	.frp_addr = nh->addr,
	.frp_sw_if_index = v->bvi_sw_if_index,
	.frp_fib_index = ~0,
	.frp_weight = 1,
      };

      /* a gateway is resolved in the VRF */
      if (nh->tunnel == ~0)
	{
	  path.frp_proto = fib_proto_to_dpo (proto);
	  path.frp_sw_if_index = ~0;
	  path.frp_fib_index = v->fib_index[proto];
	}
      vec_add1 (paths, path);
    }
  fib_table_entry_update (v->fib_index[proto], &pfx, src, FIB_ENTRY_FLAG_NONE, paths);
  vec_free (paths);
}

/* The routes of the prefix changed, or the BVI. It is freed if it has no
   routes. */
static void
bgp_evpn_ip_update (bgp_evpn_vni_t *v, bgp_evpn_ip_t *p)
{
  bgp_evpn_ip_nh_t *nhs = bgp_evpn_ip_nhs (v, p), *old = p->nhs, *nh;

  vec_foreach (nh, nhs)
    if (nh->tunnel != ~0)
      {
	nh->tunnel = bgp_evpn_tunnel_get (v, &nh->addr);
	bgp_evpn_tunnel_nh_lock (v, nh->tunnel, nh->rmac);
      }

  if (!vec_is_equal (nhs, old))
    bgp_evpn_ip_fib_update (v, p, nhs);
  p->nhs = nhs;

  vec_foreach (nh, old)
    if (nh->tunnel != ~0)
      bgp_evpn_tunnel_nh_unlock (v, nh->tunnel);
  vec_free (old);

  if (vec_len (p->dests) == 0)
    {
      mhash_unset (&v->ip_by_key, &p->key, 0);
      vec_free (p->dests);
      vec_free (p->nhs);
      pool_put (v->ips, p);
    }
}

static void
bgp_evpn_ip_update_all (bgp_evpn_vni_t *v)
{
  bgp_evpn_ip_t *p;
  u32 *indices = 0, *i;

  pool_foreach (p, v->ips)
    vec_add1 (indices, p - v->ips);
  vec_foreach (i, indices)
    bgp_evpn_ip_update (v, pool_elt_at_index (v->ips, *i));
  vec_free (indices);
}

/* the import of the routes of the peers */

/* The index of the VNI of IP routing which imports the best path, ~0 if none
   does, with the reason: of an IP prefix route, or of a MAC/IP route with a second label, whose
   address is routed to the VTEP, RFC 9135 section 5 */
u32
bgp_evpn_ip_import (bgp_dest_t *d, char **why)
{
  bgp_evpn_vni_t *v;
  bgp_attr_t *a;
  u8 mac[6];
  u32 vni;

  *why = "";
  if (d->best_attr == ~0 || d->best_peer == ~0)
    return ~0;
  a = bgp_attr_get (d->best_attr);
  if (a->evpn == 0)
    return ~0;

  if (d->pfx.route_type == BGP_EVPN_ROUTE_IP_PREFIX)
    {
      /* a segment as the next hop is not supported */
      *why = "it has a segment as its next hop, or neither a gateway nor a router MAC address";
      if (!bgp_evpn_esi_is_zero (a->evpn->esi) ||
	  (ip46_address_is_zero (&a->evpn->gw) && !bgp_evpn_router_mac (a, mac)))
	return ~0;
      vni = a->evpn->labels[0];
    }
  else if (d->pfx.route_type == BGP_EVPN_ROUTE_MAC_IP && d->pfx.len && a->evpn->n_labels == 2 &&
	   bgp_evpn_router_mac (a, mac))
    vni = a->evpn->labels[1];
  else
    return ~0;

  v = bgp_evpn_vni_find (d->pfx.table_id, vni);
  if (v == 0)
    *why = "its VNI is not configured";
  else if (v->bd_index == ~0)
    *why = "the bridge domain of its VNI does not exist";
  else if (!v->cfg.is_l3)
    *why = "its VNI is not one of IP routing";
  else if (!bgp_evpn_has_import_rt (v, a))
    *why = "none of its route targets is imported";
  else if (!bgp_evpn_vtep_is_usable (v, &a->next_hop))
    *why = "its VTEP is this one, or of the other version of IP";
  else
    return v - bgp_evpn_main.vnis;
  return ~0;
}

/* the best path of the destination changed */
void
bgp_evpn_ip_dest_update (bgp_dest_t *d)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  char *why;
  u32 old = d->evpn_l3vni, new = bgp_evpn_ip_import (d, &why), di = d - bgp_main.dests, i;
  bgp_evpn_ip_key_t key = {
    .addr = d->pfx.addr,
    .len = d->pfx.len,
    .is_ip6 = d->pfx.is_ip6 || d->pfx.len == 128,
  };
  bgp_evpn_ip_t *p;
  bgp_evpn_vni_t *v;
  uword *u;

  d->evpn_l3vni = new;

  if (old != ~0 && old != new)
    {
      v = pool_elt_at_index (em->vnis, old);
      u = mhash_get (&v->ip_by_key, &key);
      if (u)
	{
	  p = pool_elt_at_index (v->ips, u[0]);
	  i = vec_search (p->dests, di);
	  if (i != ~0)
	    vec_del1 (p->dests, i);
	  bgp_evpn_ip_update (v, p);
	}
    }

  if (new == ~0)
    return;

  v = pool_elt_at_index (em->vnis, new);
  u = mhash_get (&v->ip_by_key, &key);
  if (u)
    p = pool_elt_at_index (v->ips, u[0]);
  else
    {
      pool_get_zero (v->ips, p);
      p->key = key;
      mhash_set (&v->ip_by_key, &key, p - v->ips, 0);
    }
  if (vec_search (p->dests, di) == ~0)
    vec_add1 (p->dests, di);
  bgp_evpn_ip_update (v, p);
}

/* the prefixes which the VNI originates */

static void
bgp_evpn_ip_originate (bgp_evpn_vni_t *v)
{
  static const bgp_af_t afs[] = {
    [FIB_PROTOCOL_IP4] = BGP_AF_IP4_UNICAST,
    [FIB_PROTOCOL_IP6] = BGP_AF_IP6_UNICAST,
  };
  bgp_prefix_t *want = 0, *old = v->originated, *o = old, *pfx;
  bgp_evpn_attr_t evpn = {
    .n_labels = 1,
    .labels = { v->cfg.vni },
  };
  u64 rmac = 0;
  ip_prefix_t *ip;
  u32 n = 0;

  if (v->bvi_sw_if_index != ~0)
    {
      for (int proto = 0; proto < ARRAY_LEN (afs); proto++)
	for (int src = 0; src < BGP_N_REDISTRIBUTE; src++)
	  if (v->cfg.redistribute & 1 << src)
	    bgp_redist_prefixes (fib_table_get_table_id (v->fib_index[proto], proto), afs[proto],
				 src, &want);
      vec_foreach (ip, v->cfg.networks)
	{
	  ip_prefix_t norm = *ip;
	  bgp_prefix_t p = {
	    .len = ip->len,
	    .af = ip_prefix_version (ip) == AF_IP4 ? BGP_AF_IP4_UNICAST : BGP_AF_IP6_UNICAST,
	  };

	  ip_prefix_normalize (&norm);
	  ip_address_to_46 (&norm.addr, &p.addr);
	  vec_add1 (want, p);
	}
      clib_memcpy ((u8 *) &rmac + 2, v->bvi_mac, 6);
      rmac = clib_net_to_host_u64 (rmac);
    }

  vec_foreach (pfx, want)
    {
      bgp_prefix_t p = {
	.addr = pfx->addr,
	.table_id = v->cfg.table_id,
	.len = pfx->len,
	.af = BGP_AF_L2VPN_EVPN,
	.route_type = BGP_EVPN_ROUTE_IP_PREFIX,
	.is_ip6 = pfx->af == BGP_AF_IP6_UNICAST,
      };

      clib_memcpy (p.rd, v->rd, sizeof (p.rd));
      *pfx = p;
    }

  /* a prefix of two sources is originated once */
  if (vec_len (want) > 1)
    vec_sort_with_function (want, bgp_evpn_prefix_cmp);
  vec_foreach (pfx, want)
    if (n == 0 || bgp_evpn_prefix_cmp (&want[n - 1], pfx))
      want[n++] = *pfx;
  if (want)
    vec_set_len (want, n);

  vec_foreach (pfx, want)
    {
      bgp_attr_t a;

      /* the old ones before it are not wanted any more */
      for (; o < vec_end (old) && bgp_evpn_prefix_cmp (o, pfx) < 0; o++)
	bgp_rib_path_del (o, ~0, 0);
      if (o < vec_end (old) && bgp_evpn_prefix_cmp (o, pfx) == 0)
	o++;

      bgp_evpn_attr_init (v, v->export_rts, &a);
      vec_add1 (a.evpn, evpn);
      vec_add1 (a.ext_communities, (u64) BGP_EXT_COMMUNITY_EVPN << 56 |
				     (u64) BGP_EXT_COMMUNITY_ROUTER_MAC << 48 | rmac);
      bgp_rib_path_add (pfx, ~0, 0, bgp_attr_intern (&a));
    }
  for (; o < vec_end (old); o++)
    bgp_rib_path_del (o, ~0, 0);

  vec_free (old);
  v->originated = want;
}

/* the BVI */

/* takes the prefixes out of the FIB */
void
bgp_evpn_ip_detach (bgp_evpn_vni_t *v)
{
  u32 sw_if_index = v->bvi_sw_if_index;
  bgp_evpn_tunnel_t *t;

  if (sw_if_index == ~0)
    return;

  pool_foreach (t, v->tunnels)
    if (t->n_prefixes)
      bgp_evpn_tunnel_neighbor (v, t, 0);
  v->bvi_sw_if_index = ~0;
  bgp_evpn_ip_update_all (v);
  for (int proto = 0; proto < ARRAY_LEN (v->fib_index); proto++)
    fib_table_unlock (v->fib_index[proto], proto, bgp_main.fib_source_evpn);
  v->originate_at = 0;
}

/* another VNI with the same prefixes would replace the routes in the FIB */
static int
bgp_evpn_ip_fib_is_used (bgp_evpn_vni_t *v, u32 *fib_index)
{
  bgp_evpn_vni_t *o;

  pool_foreach (o, bgp_evpn_main.vnis)
    if (o != v && o->cfg.is_l3 && o->bvi_sw_if_index != ~0 &&
	(o->fib_index[0] == fib_index[0] || o->fib_index[1] == fib_index[1]))
      return 1;
  return 0;
}

void
bgp_evpn_ip_run (bgp_evpn_vni_t *v, f64 now)
{
  u32 bvi = l2input_main.bd_configs[v->bd_index].bvi_sw_if_index, fib_index[2] = { ~0, ~0 };
  u32 max = clib_max (bgp_speaker_config (v->cfg.table_id)->maximum_paths, 1);
  vnet_main_t *vnm = vnet_get_main ();
  int changed = 0;
  const u8 *mac;

  if (bvi != ~0 && !vnet_sw_interface_is_valid (vnm, bvi))
    bvi = ~0;
  if (bvi != ~0)
    {
      for (int proto = 0; proto < ARRAY_LEN (fib_index); proto++)
	fib_index[proto] = fib_table_get_index_for_sw_if_index (proto, bvi);
      if (fib_index[0] == ~0 || fib_index[1] == ~0 || bgp_evpn_ip_fib_is_used (v, fib_index))
	bvi = ~0;
    }

  if (v->bvi_sw_if_index != ~0 && (bvi != v->bvi_sw_if_index || fib_index[0] != v->fib_index[0] ||
				   fib_index[1] != v->fib_index[1]))
    bgp_evpn_ip_detach (v);

  if (bvi != ~0)
    {
      if (v->bvi_sw_if_index == ~0)
	{
	  v->bvi_sw_if_index = bvi;
	  for (int proto = 0; proto < ARRAY_LEN (fib_index); proto++)
	    {
	      v->fib_index[proto] = fib_index[proto];
	      fib_table_lock (fib_index[proto], proto, bgp_main.fib_source_evpn);
	    }
	  changed = 1;
	}

      mac = vnet_sw_interface_get_hw_address (vnm, bvi);
      if (memcmp (mac, v->bvi_mac, sizeof (v->bvi_mac)))
	{
	  clib_memcpy (v->bvi_mac, mac, sizeof (v->bvi_mac));
	  changed = 1;
	}
    }

  if (changed || max != v->maximum_paths)
    {
      v->maximum_paths = max;
      bgp_evpn_ip_update_all (v);
      v->originate_at = 0;
    }

  if (now >= v->originate_at)
    {
      bgp_evpn_ip_originate (v);
      v->originate_at = now + BGP_EVPN_PREFIX_INTERVAL;
    }
}

void
bgp_evpn_ip_start (bgp_evpn_vni_t *v)
{
  mhash_init (&v->ip_by_key, sizeof (uword), sizeof (bgp_evpn_ip_key_t));
  v->bvi_sw_if_index = ~0;
  v->originate_at = 0;
}

/* withdraws the prefixes and takes those of the peers out of the FIB */
void
bgp_evpn_ip_stop (bgp_evpn_vni_t *v)
{
  u32 vi = v - bgp_evpn_main.vnis;
  bgp_evpn_ip_t *p;
  bgp_dest_t *d;

  bgp_evpn_ip_detach (v);
  bgp_evpn_ip_originate (v);

  pool_foreach (d, bgp_main.dests)
    if (d->evpn_l3vni == vi)
      d->evpn_l3vni = ~0;
  pool_foreach (p, v->ips)
    {
      vec_free (p->dests);
      vec_free (p->nhs);
    }
  pool_free (v->ips);
  mhash_free (&v->ip_by_key);
  vec_free (v->originated);
}
