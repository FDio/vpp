/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The best paths in the FIB, with a source for the routes of eBGP peers,
 * which win over OSPF, and one for those of iBGP peers, which lose to it.
 * The next hops of the paths are tracked, a path is used only while the
 * FIB has a route to its next hop, which can be a route of BGP too. */

#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry_track.h>
#include <vnet/dpo/load_balance.h>
#include <bgp/bgp.h>

#define BGP_FIB_SOURCE_PRIORITY_EBGP 0x88
#define BGP_FIB_SOURCE_PRIORITY_IBGP 0x8c
#define BGP_FIB_SOURCE_PRIORITY_EVPN 0x8d

typedef struct
{
  ip46_address_t addr;
  u32 table_id;
  u32 is_ip4;
} bgp_nh_key_t;

static bgp_nh_t *
bgp_nh_get (u32 index)
{
  return pool_elt_at_index (bgp_main.nhs, index);
}

static fib_protocol_t
bgp_fib_proto (u8 is_ip4)
{
  return is_ip4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;
}

static int
bgp_nh_resolved (bgp_nh_t *nh)
{
  if (nh->fei == FIB_NODE_INDEX_INVALID)
    return 0;
  return !load_balance_is_drop (fib_entry_contribute_ip_forwarding (nh->fei));
}

/* the destinations of the paths with the next hop choose their best path
   again if its reachability changed */
static void
bgp_nh_check (bgp_nh_t *nh)
{
  u8 reachable = bgp_nh_resolved (nh);
  u32 di, n;

  nh->in_queue = 0;
  if (reachable == nh->reachable)
    return;

  nh->reachable = reachable;
  bgp_log_debug ("next hop %U vrf %u is %s", format_ip46_address, &nh->addr, IP46_TYPE_ANY,
		 nh->table_id, reachable ? "reachable" : "unreachable");
  hash_foreach (di, n, nh->dests, ({ bgp_dest_queue (bgp_dest_get (di)); }));
}

void
bgp_nh_run (void)
{
  bgp_main_t *bm = &bgp_main;
  u32 *queue = bm->nh_queue, *i;

  bm->nh_queue = 0;
  vec_foreach (i, queue)
    if (!pool_is_free_index (bm->nhs, *i))
      bgp_nh_check (bgp_nh_get (*i));
  vec_free (queue);
}

/* the paths of the destination with the next hop are one more, returns
   the index of the next hop */
u32
bgp_nh_lock (u32 table_id, ip46_address_t *addr, u8 is_ip4, u32 dest_index)
{
  bgp_main_t *bm = &bgp_main;
  bgp_nh_key_t key = {
    .addr = *addr,
    .table_id = table_id,
    .is_ip4 = is_ip4,
  };
  uword *p, *n;
  bgp_nh_t *nh;

  if (bm->nh_by_key == 0)
    bm->nh_by_key = hash_create_mem (0, sizeof (bgp_nh_key_t), sizeof (uword));

  p = hash_get_mem (bm->nh_by_key, &key);
  if (p)
    nh = bgp_nh_get (p[0]);
  else
    {
      fib_prefix_t pfx;

      pool_get_zero (bm->nhs, nh);
      fib_node_init (&nh->node, bm->fib_node_type);
      nh->table_id = table_id;
      nh->is_ip4 = is_ip4;
      nh->addr = *addr;
      nh->fei = FIB_NODE_INDEX_INVALID;
      nh->fib_index = fib_table_find (bgp_fib_proto (is_ip4), table_id);

      if (nh->fib_index != ~0)
	{
	  fib_prefix_from_ip46_addr (bgp_fib_proto (is_ip4), addr, &pfx);
	  nh->fei =
	    fib_entry_track (nh->fib_index, &pfx, bm->fib_node_type, nh - bm->nhs, &nh->sibling);
	}
      nh->reachable = bgp_nh_resolved (nh);

      hash_set_mem_alloc (&bm->nh_by_key, &key, nh - bm->nhs);
    }

  nh->refcount++;
  n = hash_get (nh->dests, dest_index);
  hash_set (nh->dests, dest_index, n ? n[0] + 1 : 1);
  return nh - bm->nhs;
}

void
bgp_nh_unlock (u32 nh_index, u32 dest_index)
{
  bgp_main_t *bm = &bgp_main;
  bgp_nh_t *nh = bgp_nh_get (nh_index);
  bgp_nh_key_t key = {
    .addr = nh->addr,
    .table_id = nh->table_id,
    .is_ip4 = nh->is_ip4,
  };
  uword *n = hash_get (nh->dests, dest_index);

  ASSERT (n && nh->refcount);
  /* coverity[null_returns] - the next hop has a reference for each destination */
  if (n[0] > 1)
    n[0]--;
  else
    hash_unset (nh->dests, dest_index);

  if (--nh->refcount)
    return;

  if (nh->fei != FIB_NODE_INDEX_INVALID)
    fib_entry_untrack (nh->fei, nh->sibling);

  hash_unset_mem_free (&bm->nh_by_key, &key);
  hash_free (nh->dests);
  pool_put (bm->nhs, nh);
}

static fib_node_t *
bgp_nh_node_get (fib_node_index_t index)
{
  return &bgp_nh_get (index)->node;
}

static bgp_nh_t *
bgp_nh_from_node (fib_node_t *node)
{
  return (bgp_nh_t *) ((u8 *) node - STRUCT_OFFSET_OF (bgp_nh_t, node));
}

/* the next hops are owned by the paths, not by the FIB */
static void
bgp_nh_last_lock_gone (fib_node_t *node)
{
}

/* the FIB is changed in its walks, the reachability is checked after them */
static fib_node_back_walk_rc_t
bgp_nh_back_walk (fib_node_t *node, fib_node_back_walk_ctx_t *ctx)
{
  bgp_main_t *bm = &bgp_main;
  bgp_nh_t *nh = bgp_nh_from_node (node);

  if (!nh->in_queue)
    {
      nh->in_queue = 1;
      vec_add1 (bm->nh_queue, nh - bm->nhs);
      bgp_kick ();
    }

  return FIB_NODE_BACK_WALK_CONTINUE;
}

static const fib_node_vft_t bgp_nh_vft = {
  .fnv_get = bgp_nh_node_get,
  .fnv_last_lock = bgp_nh_last_lock_gone,
  .fnv_back_walk = bgp_nh_back_walk,
};

static u32
bgp_fib_table (u8 is_ip4, u32 table_id)
{
  bgp_main_t *bm = &bgp_main;
  fib_protocol_t proto = bgp_fib_proto (is_ip4);
  uword key = (uword) proto << 32 | table_id, *p = hash_get (bm->fib_tables, key);
  u32 fib_index;

  if (p)
    return p[0];

  fib_index = fib_table_find (proto, table_id);
  if (fib_index == ~0)
    return ~0;

  fib_table_lock (fib_index, proto, bm->fib_source_ebgp);
  hash_set (bm->fib_tables, key, fib_index);
  return fib_index;
}

/* an IPv6 next hop of an IPv4 route resolves in the IPv6 table, RFC 8950, that
   of a route of another VRF in the table of that one */
static void
bgp_fib_path_add (fib_route_path_t **paths, bgp_fib_nh_t *nh, bgp_prefix_t *pfx)
{
  u32 table_id = nh->table_id == ~0 ? pfx->table_id : nh->table_id;
  u8 is_lookup = ip46_address_is_zero (&nh->addr);
  u8 is_ip4 = is_lookup ? pfx->af == BGP_AF_IP4_UNICAST : ip46_address_is_ip4 (&nh->addr);
  fib_route_path_t rpath = {
    .frp_proto = is_ip4 ? DPO_PROTO_IP4 : DPO_PROTO_IP6,
    .frp_addr = nh->addr,
    .frp_sw_if_index = nh->sw_if_index,
    .frp_fib_index = bgp_fib_table (is_ip4, table_id),
    .frp_weight = 1,
    .frp_flags = is_lookup ? FIB_ROUTE_PATH_DEAG : FIB_ROUTE_PATH_FLAG_NONE,
  };

  vec_add1 (*paths, rpath);
}

/* the best path of a peer goes into the FIB, a network of the speaker does
   not, the FIB has its routes already. One of another VRF looks the packets up
   there, an aggregate drops those which no other route takes. */
void
bgp_fib_update (bgp_dest_t *d)
{
  bgp_main_t *bm = &bgp_main;
  u8 is_ip4 = d->pfx.af == BGP_AF_IP4_UNICAST;
  fib_prefix_t pfx = {
    .fp_proto = bgp_fib_proto (is_ip4),
    .fp_len = d->pfx.len,
    .fp_addr = d->pfx.addr,
  };
  bgp_path_t *path = 0;
  u32 fib_index;
  fib_source_t src;
  u8 ebgp = 0, is_aggregate = 0;

  if (d->pfx.af == BGP_AF_L2VPN_EVPN)
    {
      bgp_evpn_dest_update (d);
      return;
    }

  fib_index = bgp_fib_table (is_ip4, d->pfx.table_id);
  if (fib_index == ~0)
    return;

  if (d->best != ~0)
    {
      path = vec_elt_at_index (d->paths, d->best);
      if (path->peer_index == ~0 && path->from_table == ~0)
	{
	  is_aggregate = path->path_id == BGP_LOCAL_PATH_AGGREGATE;
	  if (!is_aggregate)
	    path = 0;
	}
    }
  if (path && path->peer_index != ~0)
    ebgp = !bgp_peer_is_internal (bgp_peer_get (path->peer_index));

  if (d->in_fib && (path == 0 || d->fib_ebgp != ebgp))
    {
      src = d->fib_ebgp ? bm->fib_source_ebgp : bm->fib_source_ibgp;
      fib_table_entry_delete (fib_index, &pfx, src);
      d->in_fib = 0;
    }

  if (path)
    {
      fib_route_path_t *paths = 0;
      bgp_fib_nh_t best, *nh;

      if (is_aggregate)
	{
	  fib_route_path_t drop = {
	    .frp_proto = is_ip4 ? DPO_PROTO_IP4 : DPO_PROTO_IP6,
	    .frp_sw_if_index = ~0,
	    .frp_weight = 1,
	    .frp_flags = FIB_ROUTE_PATH_DROP,
	  };

	  vec_add1 (paths, drop);
	}
      else if (d->multipath == 0)
	{
	  bgp_path_fib_nh (path, &best);
	  bgp_fib_path_add (&paths, &best, &d->pfx);
	}
      vec_foreach (nh, d->multipath)
	bgp_fib_path_add (&paths, nh, &d->pfx);
      src = ebgp ? bm->fib_source_ebgp : bm->fib_source_ibgp;
      fib_table_entry_update (fib_index, &pfx, src, FIB_ENTRY_FLAG_NONE, paths);
      vec_free (paths);
      d->in_fib = 1;
      d->fib_ebgp = ebgp;
    }
}

/* after the routes are gone */
void
bgp_fib_disable (void)
{
  bgp_main_t *bm = &bgp_main;
  uword key, fib_index;

  ASSERT (pool_elts (bm->nhs) == 0);
  hash_foreach (key, fib_index, bm->fib_tables,
		({ fib_table_unlock (fib_index, key >> 32, bm->fib_source_ebgp); }));
  hash_free (bm->fib_tables);
}

void
bgp_fib_init (void)
{
  bgp_main_t *bm = &bgp_main;

  bm->fib_node_type = fib_node_register_new_type ("bgp-next-hop", &bgp_nh_vft);
  bm->fib_source_ebgp =
    fib_source_allocate ("bgp-ebgp", BGP_FIB_SOURCE_PRIORITY_EBGP, FIB_SOURCE_BH_API);
  bm->fib_source_ibgp =
    fib_source_allocate ("bgp-ibgp", BGP_FIB_SOURCE_PRIORITY_IBGP, FIB_SOURCE_BH_API);
  bm->fib_source_evpn =
    fib_source_allocate ("bgp-evpn", BGP_FIB_SOURCE_PRIORITY_EVPN, FIB_SOURCE_BH_API);
}
