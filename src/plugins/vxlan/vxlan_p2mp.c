/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 IPng Networks GmbH
 */

/*
 * Point-to-multipoint VXLAN tunnels: the remote VTEPs (endpoints) of P2MP
 * tunnels, their FIB tracking and decap entries, and their API and CLI.
 *
 * The encap node (encap_p2mp.c) reads t->endpoint_indices and the endpoints
 * without a lock or the barrier. The control plane therefore never changes
 * the vector in place: it builds a new one, publishes it and waits for each
 * worker to finish its current loop before freeing the old vector or an
 * endpoint that was removed (vxlan_endpoints_publish). Only growing the
 * endpoint pool, which moves it, takes the barrier (vxlan_endpoint_get).
 *
 * Each endpoint owns an l2_remote_t, whose opaque is the endpoint index.
 * Decap gives its index to l2-learn, and l2-fwd gives the endpoint index to
 * the encap node. vxlan_endpoints_remove has the order that keeps this safe.
 */

#include <vxlan/vxlan_p2mp.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_entry_track.h>
#include <vnet/interface/cli_types.h>
#include <vnet/ip/cli_types.h>
#include <vnet/l2/l2_remote.h>

/* Default for startup.conf "vxlan { endpoints <n> }" */
#define VXLAN_ENDPOINT_POOL_CHUNK (64 << 10)

vxlan_p2mp_main_t vxlan_p2mp_main;

static void
vxlan_endpoint_restack_dpo (vxlan_endpoint_t *ep)
{
  u32 encap_index =
    ip46_address_is_ip4 (&ep->dst) ? vxlan4_p2mp_encap_node.index : vxlan6_p2mp_encap_node.index;
  vxlan_restack_dpo (ep->fib_entry_index, &ep->dst, encap_index, &ep->next_dpo);
}

static fib_node_back_walk_rc_t
vxlan_endpoint_back_walk (fib_node_t *node, fib_node_back_walk_ctx_t *ctx)
{
  vxlan_endpoint_restack_dpo (
    (vxlan_endpoint_t *) ((char *) node - STRUCT_OFFSET_OF (vxlan_endpoint_t, node)));
  return (FIB_NODE_BACK_WALK_CONTINUE);
}

static fib_node_t *
vxlan_endpoint_fib_node_get (fib_node_index_t index)
{
  return (&pool_elt_at_index (vxlan_p2mp_main.endpoint_pool, index)->node);
}

static void
vxlan_endpoint_last_lock_gone (fib_node_t *node)
{
  /* Endpoints, like tunnels, are roots of the graph and never locked */
  ASSERT (0);
}

const static fib_node_vft_t vxlan_endpoint_vft = {
  .fnv_get = vxlan_endpoint_fib_node_get,
  .fnv_last_lock = vxlan_endpoint_last_lock_gone,
  .fnv_back_walk = vxlan_endpoint_back_walk,
};

VLIB_REGISTER_LOG_CLASS (vxlan_p2mp_log, static) = {
  .class_name = "vxlan",
  .subclass_name = "p2mp",
};

/*
 * Get a free endpoint. Workers read the endpoint pool, so growing it, which
 * moves it, takes the barrier. It grows by endpoint_pool_chunk endpoints at a
 * time; startup.conf "vxlan { endpoints <n> }" sets how many.
 */
static vxlan_endpoint_t *
vxlan_endpoint_get (void)
{
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;
  vxlan_endpoint_t *ep;

  if (pool_get_will_expand (vpm->endpoint_pool))
    {
      vlib_main_t *vm = vlib_get_main ();

      if (vpm->endpoint_pool)
	vlib_log_warn (vxlan_p2mp_log.class,
		       "endpoint pool full at %u, growing by %u; consider raising vxlan "
		       "{ endpoints <n> } in startup.conf",
		       (u32) pool_elts (vpm->endpoint_pool), vpm->endpoint_pool_chunk);
      vlib_worker_thread_barrier_sync (vm);
      pool_alloc_aligned (vpm->endpoint_pool, vpm->endpoint_pool_chunk, CLIB_CACHE_LINE_BYTES);
      vlib_worker_thread_barrier_release (vm);
    }

  pool_get_aligned_zero (vpm->endpoint_pool, ep, CLIB_CACHE_LINE_BYTES);
  return ep;
}

/*
 * Replace the endpoint vector of a P2MP tunnel and return the old one. The
 * encap node walks the vector without a lock, so it is never changed in
 * place. On return no worker uses the old vector, nor an endpoint that is
 * only in the old vector.
 */
static u32 *
vxlan_endpoints_publish (vxlan_tunnel_t *t, u32 *new)
{
  u32 *old = t->endpoint_indices;

  clib_atomic_store_rel_n (&t->endpoint_indices, new);
  vlib_worker_wait_one_loop ();
  return old;
}

/*
 * Decap keys that accept packets from one remote VTEP of a P2MP tunnel. They
 * are the same as those of a P2P tunnel to that VTEP, so a P2P tunnel and a
 * P2MP endpoint cannot share a VTEP.
 */
static vxlan4_tunnel_key_t
vxlan4_endpoint_key (const vxlan_tunnel_t *t, const ip46_address_t *dst)
{
  return (vxlan4_tunnel_key_t) {
    .key[0] = dst->ip4.as_u32 | (((u64) t->src.ip4.as_u32) << 32),
    .key[1] = ((u64) clib_host_to_net_u16 (t->src_port) << 48) |
	      (((u64) t->encap_fib_index) << 32) | clib_host_to_net_u32 (t->vni << 8),
  };
}

static vxlan6_tunnel_key_t
vxlan6_endpoint_key (const vxlan_tunnel_t *t, const ip46_address_t *dst)
{
  return (vxlan6_tunnel_key_t) {
    .key[0] = dst->ip6.as_u64[0],
    .key[1] = dst->ip6.as_u64[1],
    .key[2] = ((u64) clib_host_to_net_u16 (t->src_port) << 48) | ((u64) t->encap_fib_index << 32) |
	      clib_host_to_net_u32 (t->vni << 8),
  };
}

static int
vxlan_endpoint_decap_exists (const vxlan_tunnel_t *t, const ip46_address_t *dst)
{
  vxlan_main_t *vxm = &vxlan_main;

  if (ip46_address_is_ip4 (&t->src))
    {
      vxlan4_tunnel_key_t key4 = vxlan4_endpoint_key (t, dst);
      return !clib_bihash_search_16_8 (&vxm->vxlan4_tunnel_by_key, &key4, &key4);
    }

  vxlan6_tunnel_key_t key6 = vxlan6_endpoint_key (t, dst);
  return !clib_bihash_search_24_8 (&vxm->vxlan6_tunnel_by_key, &key6, &key6);
}

static int
vxlan_endpoint_decap_add_del (const vxlan_tunnel_t *t, const vxlan_endpoint_t *ep, int is_add)
{
  vxlan_main_t *vxm = &vxlan_main;

  if (ip46_address_is_ip4 (&t->src))
    {
      vxlan4_tunnel_key_t key4 = vxlan4_endpoint_key (t, &ep->dst);
      vxlan_decap_info_t di = {
	.remote_index = ep->remote_index,
	.next_index = t->decap_next_index,
	.is_p2mp = 1,
      };
      key4.value = di.as_u64;
      return clib_bihash_add_del_16_8 (&vxm->vxlan4_tunnel_by_key, &key4, is_add);
    }

  /* a P2P tunnel has 0 in the upper half, see vxlan6_find_tunnel */
  vxlan6_tunnel_key_t key6 = vxlan6_endpoint_key (t, &ep->dst);
  key6.value = ((u64) ep->remote_index + 1) << 32 | t->dev_instance;
  return clib_bihash_add_del_24_8 (&vxm->vxlan6_tunnel_by_key, &key6, is_add);
}

/* Release an endpoint that is no longer published, see vxlan_endpoints_publish */
static void
vxlan_endpoint_free (u32 ep_index)
{
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;
  vxlan_endpoint_t *ep = pool_elt_at_index (vpm->endpoint_pool, ep_index);

  fib_entry_untrack (ep->fib_entry_index, ep->sibling_index);
  dpo_reset (&ep->next_dpo);
  fib_node_deinit (&ep->node);
  l2_remote_free (ep->remote_index);
  pool_put (vpm->endpoint_pool, ep);
}

/*
 * Take endpoints out of service and free them; new is the endpoint vector
 * without them. Waits for two worker loops, however many endpoints there are:
 * 1. without decap keys, no worker learns from the remotes any more. If one
 *    still did after the flush, its entry would look valid.
 * 2. after the flush, l2-fwd no longer resolves to the endpoints; the encap
 *    node has then sent the frames that did.
 */
static void
vxlan_endpoints_remove (vxlan_tunnel_t *t, const u32 *del, u32 *new)
{
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;
  const u32 *ep_index;

  vec_foreach (ep_index, del)
    {
      vxlan_endpoint_t *ep = pool_elt_at_index (vpm->endpoint_pool, *ep_index);
      vxlan_endpoint_decap_add_del (t, ep, 0);
      hash_unset_mem_free (&t->endpoint_by_dst, &ep->dst);
    }
  vlib_worker_wait_one_loop ();

  vec_foreach (ep_index, del)
    l2fib_flush_remote (pool_elt_at_index (vpm->endpoint_pool, *ep_index)->remote_index);
  u32 *old = vxlan_endpoints_publish (t, new);

  vec_foreach (ep_index, del)
    vxlan_endpoint_free (*ep_index);
  vec_free (old);
}

/* Delete all remote VTEPs of a P2MP tunnel */
static void
vxlan_endpoints_flush (vxlan_tunnel_t *t)
{
  vxlan_endpoints_remove (t, t->endpoint_indices, 0);
}

/* Show an l2_remote_t of a P2MP tunnel by its VTEP address */
static u8 *
format_vxlan_remote (u8 *s, va_list *args)
{
  u32 ep_index = va_arg (*args, u32);
  vxlan_endpoint_t *ep = pool_elt_at_index (vxlan_p2mp_main.endpoint_pool, ep_index);

  return format (s, "%U", format_ip46_address, &ep->dst, IP46_TYPE_ANY);
}

u8 *
format_vxlan_p2mp_endpoints (u8 *s, va_list *args)
{
  vxlan_tunnel_t *t = va_arg (*args, vxlan_tunnel_t *);
  int verbose = va_arg (*args, int);
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;
  u32 *ep_index;

  s = format (s, "endpoints %u", vec_len (t->endpoint_indices));
  if (!verbose)
    return s;
  vec_foreach (ep_index, t->endpoint_indices)
    {
      vxlan_endpoint_t *ep = pool_elt_at_index (vpm->endpoint_pool, *ep_index);
      s = format (s, "\n    dst %U encap-dpo-idx %d remote %u", format_ip46_address, &ep->dst,
		  IP46_TYPE_ANY, ep->next_dpo.dpoi_index, ep->remote_index);
    }
  return s;
}

/*
 * A new P2MP tunnel holds the one reference to its local VTEP address; the
 * endpoints do not add their own. Creating a tunnel holds the barrier, so
 * this is where the endpoint pool is first allocated.
 */
void
vxlan_p2mp_tunnel_add (vxlan_tunnel_t *t)
{
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;

  l2_remote_register_format (
    vnet_get_hw_interface (vnet_get_main (), t->hw_if_index)->dev_class_index, format_vxlan_remote);
  vtep_addr_ref (&vxlan_main.vtep_table, t->encap_fib_index, &t->src);
  t->endpoint_by_dst = hash_create_mem (0, sizeof (ip46_address_t), sizeof (uword));
  if (!vpm->endpoint_pool)
    pool_alloc_aligned (vpm->endpoint_pool, vpm->endpoint_pool_chunk, CLIB_CACHE_LINE_BYTES);
}

void
vxlan_p2mp_tunnel_del (vxlan_tunnel_t *t)
{
  vxlan_endpoints_flush (t);
  hash_free (t->endpoint_by_dst);
  vtep_addr_unref (&vxlan_main.vtep_table, t->encap_fib_index, &t->src);
}

static vxlan_tunnel_t *
vxlan_p2mp_tunnel_get (u32 sw_if_index)
{
  vxlan_main_t *vxm = &vxlan_main;
  u32 t_index = vnet_vxlan_get_tunnel_index (sw_if_index);

  if (t_index == ~0)
    return 0;
  vxlan_tunnel_t *t = pool_elt_at_index (vxm->tunnels, t_index);
  return t->is_p2mp ? t : 0;
}

/* Position of the endpoint with this dst in t->endpoint_indices, or ~0 */
static u32
vxlan_endpoint_find (vxlan_tunnel_t *t, const ip46_address_t *dst)
{
  uword *p = hash_get_mem (t->endpoint_by_dst, dst);

  return p ? p[0] : ~0;
}

/*
 * Add or delete one remote VTEP of a P2MP tunnel. This does not need the
 * barrier, so its API and CLI are mp-safe: the encap node only sees
 * endpoint vectors and endpoints that are complete, see
 * vxlan_endpoints_publish. Growing the endpoint pool is the exception, see
 * vxlan_endpoint_get.
 */
int
vnet_vxlan_add_del_endpoint (u32 sw_if_index, const ip46_address_t *dst, bool is_add,
			     u32 *remote_indexp)
{
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;
  vxlan_tunnel_t *t = vxlan_p2mp_tunnel_get (sw_if_index);
  vxlan_endpoint_t *ep;
  u32 ep_index, pos, *new, *old, *del = 0;

  *remote_indexp = ~0;
  if (!t)
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  u8 is_ip6 = !ip46_address_is_ip4 (&t->src);
  if (is_ip6 != !ip46_address_is_ip4 (dst))
    return VNET_API_ERROR_INVALID_ADDRESS_FAMILY;

  pos = vxlan_endpoint_find (t, dst);

  if (!is_add)
    {
      if (pos == ~0)
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      ep_index = t->endpoint_indices[pos];
      new = vec_dup (t->endpoint_indices);
      /* vec_del1 moves the last endpoint into pos */
      vec_del1 (new, pos);
      if (pos < vec_len (new))
	hash_set_mem (t->endpoint_by_dst, &pool_elt_at_index (vpm->endpoint_pool, new[pos])->dst,
		      pos);
      vec_add1 (del, ep_index);
      vxlan_endpoints_remove (t, del, new);
      vec_free (del);
      return 0;
    }

  if (pos != ~0)
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
  if (ip46_address_is_multicast (dst) || ip46_address_is_zero (dst) ||
      ip46_address_cmp (dst, &t->src) == 0)
    return VNET_API_ERROR_INVALID_DST_ADDRESS;
  if (vxlan_endpoint_decap_exists (t, dst))
    return VNET_API_ERROR_TUNNEL_EXIST;

  ep = vxlan_endpoint_get ();
  ep_index = ep - vpm->endpoint_pool;
  ep->dst = *dst;
  ep->next_dpo = (dpo_id_t) DPO_INVALID;

  vxlan_rewrite (t, dst, &ep->rewrite_header, is_ip6);

  /* Track the FIB entry for dst so that route changes restack this endpoint */
  fib_prefix_t dst_pfx;
  fib_prefix_from_ip46_addr (fib_ip_proto (is_ip6), dst, &dst_pfx);
  fib_node_init (&ep->node, vpm->fib_node_type);
  ep->fib_entry_index = fib_entry_track (t->encap_fib_index, &dst_pfx, vpm->fib_node_type, ep_index,
					 &ep->sibling_index);
  vxlan_endpoint_restack_dpo (ep);

  /* Workers can learn from the remote, and so send to the endpoint, as soon
   * as the decap key is there: it comes last */
  ep->remote_index = l2_remote_alloc (t->sw_if_index, ep_index);
  vxlan_endpoint_decap_add_del (t, ep, 1);

  new = vec_dup (t->endpoint_indices);
  vec_add1 (new, ep_index);
  old = vxlan_endpoints_publish (t, new);
  vec_free (old);
  hash_set_mem_alloc (&t->endpoint_by_dst, dst, vec_len (new) - 1);
  *remote_indexp = ep->remote_index;
  return 0;
}

int
vnet_vxlan_flush_endpoints (u32 sw_if_index)
{
  vxlan_tunnel_t *t = vxlan_p2mp_tunnel_get (sw_if_index);

  if (!t)
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  vxlan_endpoints_flush (t);
  return 0;
}

static clib_error_t *
vxlan_tunnel_endpoint_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u32 sw_if_index = cli_index (ctx, "interface");
  cli_value_t *vdst = cli_get (ctx, "dst");
  ip46_address_t dst = ip46_address_initializer;
  u32 remote_index;
  int rv;

  if (cli_flag (ctx, "flush"))
    rv = vnet_vxlan_flush_endpoints (sw_if_index);
  else
    {
      vxlan_cli_address (vdst, &dst);
      rv = vnet_vxlan_add_del_endpoint (sw_if_index, &dst, !cli_flag (ctx, "del"), &remote_index);
    }

  switch (rv)
    {
    case 0:
      return 0;
    case VNET_API_ERROR_INVALID_SW_IF_INDEX:
      return clib_error_return (0, "not a P2MP VXLAN tunnel");
    case VNET_API_ERROR_NO_SUCH_ENTRY:
      return clib_error_return (0, "endpoint does not exist");
    case VNET_API_ERROR_ENTRY_ALREADY_EXISTS:
      return clib_error_return (0, "endpoint already exists");
    case VNET_API_ERROR_TUNNEL_EXIST:
      return clib_error_return (0, "a tunnel to this VTEP already exists");
    case VNET_API_ERROR_INVALID_ADDRESS_FAMILY:
      return clib_error_return (0, "dst address family does not match the tunnel src");
    case VNET_API_ERROR_INVALID_DST_ADDRESS:
      return clib_error_return (0, "dst must be a unicast address other than src");
    default:
      return clib_error_return (0, "error %d", rv);
    }
}

/*?
 * Add, delete or flush the remote VTEPs of a P2MP VXLAN tunnel.
 *
 * @cliexpar
 * @cliexcmd{create vxlan tunnel src 10.0.3.1 p2mp vni 13}
 * @cliexcmd{vxlan tunnel endpoint vxlan_tunnel0 dst 10.0.3.3}
 * @cliexcmd{vxlan tunnel endpoint vxlan_tunnel0 dst 10.0.3.3 del}
 * @cliexcmd{vxlan tunnel endpoint vxlan_tunnel0 flush}
 ?*/
VLIB_CLI_COMMAND (vxlan_tunnel_endpoint_command, static) = {
  .path = "vxlan tunnel endpoint",
  .short_help = "Add, delete or flush the remote VTEPs of a P2MP VXLAN tunnel",
  .args = CLI_ARGS (
    CLI_VALUE ("interface", cli_type_sw_interface, .help = "the P2MP VXLAN tunnel"),
    CLI_ONEOF ("what", 0, CLI_KEYWORD ("dst", cli_type_ip_address, .help = "remote VTEP address"),
	       CLI_FLAG ("flush", .help = "delete all remote VTEPs")),
    CLI_FLAG ("del", .help = "delete the remote VTEP")),
  .handler = vxlan_tunnel_endpoint_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
vxlan_config (vlib_main_t *vm, unformat_input_t *input)
{
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;
  u32 n;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "endpoints %u", &n))
	{
	  if (n == 0)
	    return clib_error_return (0, "endpoints must be at least 1");
	  vpm->endpoint_pool_chunk = n;
	}
      else
	return clib_error_return (0, "unknown input `%U'", format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (vxlan_config, "vxlan");

static clib_error_t *
vxlan_p2mp_init (vlib_main_t *vm)
{
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;

  vpm->fib_node_type = fib_node_register_new_type ("vxlan-endpoint", &vxlan_endpoint_vft);
  vpm->endpoint_pool_chunk = VXLAN_ENDPOINT_POOL_CHUNK;
  return 0;
}

VLIB_INIT_FUNCTION (vxlan_p2mp_init);
