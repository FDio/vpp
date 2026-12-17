/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 */

#include <stdint.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <inttypes.h>

#include <vlib/vlib.h>
#include <vlib/unix/unix.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_table.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <ppp/packet.h>
#include <pppoe/pppoe.h>
#include <vnet/adj/adj_midchain.h>
#include <vnet/adj/adj_mcast.h>
#include <vnet/interface/cli_types.h>
#include <vnet/ip/cli_types.h>
#include <vnet/ethernet/cli_types.h>

#include <vppinfra/hash.h>
#include <vppinfra/bihash_template.c>

pppoe_main_t pppoe_main;

static fib_source_t pppoe_fib_src;

u8 *
format_pppoe_session (u8 *s, va_list *args)
{
  pppoe_session_t *t = va_arg (*args, pppoe_session_t *);
  pppoe_main_t *pem = &pppoe_main;

  s = format (s, "[%wd] sw-if-index %d client-ip %U session-id %d ", t - pem->sessions,
	      t->sw_if_index, format_ip46_address, &t->client_ip, IP46_TYPE_ANY, t->session_id);

  s = format (s, "encap-if-index %d decap-fib-index %d\n", t->encap_if_index, t->decap_fib_index);

  s = format (s, "    local-mac %U  client-mac %U", format_ethernet_address, t->local_mac,
	      format_ethernet_address, t->client_mac);

  return s;
}

static u8 *
format_pppoe_name (u8 *s, va_list *args)
{
  u32 dev_instance = va_arg (*args, u32);
  return format (s, "pppoe_session%d", dev_instance);
}

static clib_error_t *
pppoe_interface_admin_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  u32 hw_flags = (flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) ? VNET_HW_INTERFACE_FLAG_LINK_UP : 0;
  vnet_error_report (vnet_hw_interface_set_flags (vnm, hw_if_index, hw_flags));

  return /* no error */ 0;
}

VNET_DEVICE_CLASS (pppoe_device_class, static) = {
  .name = "PPPoE",
  .format_device_name = format_pppoe_name,
  .admin_up_down_function = pppoe_interface_admin_up_down,
};

static u8 *
format_pppoe_header_with_length (u8 *s, va_list *args)
{
  u32 dev_instance = va_arg (*args, u32);
  s = format (s, "unimplemented dev %u", dev_instance);
  return s;
}

/* Length of the Ethernet header plus the VLAN tags of the subscriber-facing
 * interface.  The AC rewrite uses the same 0/1/2-tag layout as the client
 * path, so a session created on a QinQ sub-interface gets both tags instead
 * of silently emitting an untagged frame. */
static u32
pppoe_encap_l2_len (vnet_sw_interface_t *si)
{
  u32 len = sizeof (ethernet_header_t);

  if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      if (si->sub.eth.flags.two_tags)
	len += 2 * sizeof (ethernet_vlan_header_t);
      else if (si->sub.eth.flags.one_tag)
	len += sizeof (ethernet_vlan_header_t);
    }

  return len;
}

static u8 *
pppoe_build_rewrite (vnet_main_t *vnm, u32 sw_if_index, vnet_link_t link_type,
		     const void *dst_address)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si;
  pppoe_header_t *pppoe;
  u32 session_id;
  u8 *rw = 0;

  session_id = pem->session_index_by_sw_if_index[sw_if_index];
  t = pool_elt_at_index (pem->sessions, session_id);
  si = vnet_get_sw_interface (vnm, t->encap_if_index);

  /* The rewrite carries Ethernet + the 6-byte PPPoE header + the 2-byte
   * PPP protocol field (the latter lives outside pppoe_header_t). */
  int len = PPPOE_SESSION_OVERHEAD + pppoe_encap_l2_len (si);

  vec_validate_aligned (rw, len - 1, CLIB_CACHE_LINE_BYTES);

  ethernet_header_t *eth_hdr = (ethernet_header_t *) rw;
  eth_hdr->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
  pppoe = (pppoe_header_t *) (eth_hdr + 1);

  if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      u8 two_tags = si->sub.eth.flags.two_tags;
      u8 one_tag = si->sub.eth.flags.one_tag;
      u16 outer_tpid = si->sub.eth.flags.dot1ad ? ETHERNET_TYPE_DOT1AD : ETHERNET_TYPE_VLAN;

      if (one_tag || two_tags)
	{
	  ethernet_vlan_header_t *vlan = (ethernet_vlan_header_t *) (eth_hdr + 1);

	  eth_hdr->type = clib_host_to_net_u16 (outer_tpid);
	  vlan->type =
	    clib_host_to_net_u16 (two_tags ? ETHERNET_TYPE_VLAN : ETHERNET_TYPE_PPPOE_SESSION);
	  vlan->priority_cfi_and_id = clib_host_to_net_u16 (si->sub.eth.outer_vlan_id);
	  pppoe = (pppoe_header_t *) (vlan + 1);

	  if (two_tags)
	    {
	      vlan[1].type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
	      vlan[1].priority_cfi_and_id = clib_host_to_net_u16 (si->sub.eth.inner_vlan_id);
	      pppoe = (pppoe_header_t *) (vlan + 2);
	    }
	}
      si = vnet_get_sw_interface (vnm, si->sup_sw_if_index);
    }

  // set the right mac addresses
  hi = vnet_get_hw_interface (vnm, si->hw_if_index);
  clib_memcpy (eth_hdr->src_address, hi->hw_address, 6);
  clib_memcpy (eth_hdr->dst_address, t->client_mac, 6);

  pppoe->ver_type = PPPOE_VER_TYPE;
  pppoe->code = 0;
  pppoe->session_id = clib_host_to_net_u16 (t->session_id);
  pppoe->length = 0; /* To be filled in at run-time */

  switch (link_type)
    {
    case VNET_LINK_IP4:
      pppoe_set_ppp_proto (pppoe, PPP_PROTOCOL_ip4);
      break;
    case VNET_LINK_IP6:
      pppoe_set_ppp_proto (pppoe, PPP_PROTOCOL_ip6);
      break;
    default:
      break;
    }

  return rw;
}

/**
 * @brief Fixup the adj rewrite post encap. Insert the packet's length
 */
static void
pppoe_fixup (vlib_main_t *vm, const ip_adjacency_t *adj, vlib_buffer_t *b0, const void *data)
{
  // const pppoe_session_t *t;
  pppoe_header_t *pppoe0;
  uword len = (uword) data;

  /* update the rewrite string */
  pppoe0 = vlib_buffer_get_current (b0) + len;

  pppoe0->length =
    clib_host_to_net_u16 (vlib_buffer_length_in_chain (vm, b0) - sizeof (pppoe_header_t) - len);
}

static void
pppoe_update_adj (vnet_main_t *vnm, u32 sw_if_index, adj_index_t ai)
{
  pppoe_main_t *pem = &pppoe_main;
  dpo_id_t dpo = DPO_INVALID;
  ip_adjacency_t *adj;
  pppoe_session_t *t;
  vnet_sw_interface_t *si;
  u32 session_id;

  ASSERT (ADJ_INDEX_INVALID != ai);

  adj = adj_get (ai);
  session_id = pem->session_index_by_sw_if_index[sw_if_index];
  t = pool_elt_at_index (pem->sessions, session_id);

  uword len;

  si = vnet_get_sw_interface (vnm, t->encap_if_index);
  len = pppoe_encap_l2_len (si);

  switch (adj->lookup_next_index)
    {
    case IP_LOOKUP_NEXT_ARP:
    case IP_LOOKUP_NEXT_GLEAN:
    case IP_LOOKUP_NEXT_BCAST:
      adj_nbr_midchain_update_rewrite (ai, pppoe_fixup, (void *) len, ADJ_FLAG_NONE,
				       pppoe_build_rewrite (vnm, sw_if_index, adj->ia_link, NULL));
      break;
    case IP_LOOKUP_NEXT_MCAST:
      /*
       * Construct a partial rewrite from the known ethernet mcast dest MAC
       * There's no MAC fixup, so the last 2 parameters are 0
       */
      adj_mcast_midchain_update_rewrite (ai, pppoe_fixup, (void *) len, ADJ_FLAG_NONE,
					 pppoe_build_rewrite (vnm, sw_if_index, adj->ia_link, NULL),
					 0, 0);
      break;

    case IP_LOOKUP_NEXT_DROP:
    case IP_LOOKUP_NEXT_PUNT:
    case IP_LOOKUP_NEXT_LOCAL:
    case IP_LOOKUP_NEXT_REWRITE:
    case IP_LOOKUP_NEXT_MIDCHAIN:
    case IP_LOOKUP_NEXT_MCAST_MIDCHAIN:
    case IP_LOOKUP_NEXT_ICMP_ERROR:
    case IP_LOOKUP_N_NEXT:
      ASSERT (0);
      break;
    }

  interface_tx_dpo_add_or_lock (vnet_link_to_dpo_proto (adj->ia_link), t->encap_if_index, &dpo);

  adj_nbr_midchain_stack (ai, &dpo);

  dpo_reset (&dpo);
}

VNET_HW_INTERFACE_CLASS (pppoe_hw_class) = {
  .link_encap = VNET_LINK_ENCAP_PPPOE,
  .name = "PPPoE",
  .format_header = format_pppoe_header_with_length,
  .build_rewrite = pppoe_build_rewrite,
  .update_adjacency = pppoe_update_adj,
  .flags = VNET_HW_INTERFACE_CLASS_FLAG_P2P,
};

#define foreach_copy_field                                                                         \
  _ (session_id)                                                                                   \
  _ (encap_if_index)                                                                               \
  _ (decap_fib_index)                                                                              \
  _ (client_ip)

static bool
pppoe_decap_next_is_valid (pppoe_main_t *pem, u32 is_ip6, u32 decap_fib_index)
{
  vlib_main_t *vm = pem->vlib_main;
  u32 input_idx = (!is_ip6) ? ip4_input_node.index : ip6_input_node.index;
  vlib_node_runtime_t *r = vlib_node_get_runtime (vm, input_idx);

  return decap_fib_index < r->n_next_nodes;
}

int
vnet_pppoe_add_del_session (vnet_pppoe_add_del_session_args_t *a, u32 *sw_if_indexp)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t = 0;
  vnet_main_t *vnm = pem->vnet_main;
  u32 hw_if_index = ~0;
  u32 sw_if_index = ~0;
  u32 is_ip6 = a->is_ip6;
  pppoe_entry_key_t cached_link_key;
  pppoe_entry_result_t cached_link_result;
  u32 bucket;
  pppoe_entry_key_t link_key;
  pppoe_entry_result_t link_result;
  pppoe_session_key_t session_key;
  pppoe_session_value_t session_result;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si;
  fib_prefix_t pfx;

  cached_link_key.raw = ~0;
  cached_link_result.raw = ~0; /* warning be gone */
  clib_memset (&pfx, 0, sizeof (pfx));

  if (!is_ip6)
    {
      pfx.fp_addr.ip4.as_u32 = a->client_ip.ip4.as_u32;
      pfx.fp_len = 32;
      pfx.fp_proto = FIB_PROTOCOL_IP4;
    }
  else
    {
      pfx.fp_addr.ip6.as_u64[0] = a->client_ip.ip6.as_u64[0];
      pfx.fp_addr.ip6.as_u64[1] = a->client_ip.ip6.as_u64[1];
      pfx.fp_len = 128;
      pfx.fp_proto = FIB_PROTOCOL_IP6;
    }

  /* Get encap_if_index and local mac address from link_table */
  pppoe_lookup_1 (&pem->link_table, &cached_link_key, &cached_link_result, a->client_mac, 0,
		  &link_key, &bucket, &link_result);
  a->encap_if_index = link_result.fields.sw_if_index;

  if (a->encap_if_index == ~0)
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  si = vnet_get_sw_interface (vnm, a->encap_if_index);
  hi = vnet_get_hw_interface (vnm, si->hw_if_index);

  /* lookup the unified AC/client session table */
  pppoe_session_make_key (&session_key, PPPOE_SESSION_ROLE_AC, a->session_id, 0, a->client_mac);
  pppoe_session_lookup (&pem->session_table, &session_key, &session_result);

  if (a->is_add)
    {
      /* adding a session: session must not already exist */
      if (session_result.ac.session_index != ~0)
	return VNET_API_ERROR_TUNNEL_EXIST;

      /*if not set explicitly, default to ip4 */
      if (!pppoe_decap_next_is_valid (pem, is_ip6, a->decap_fib_index))
	return VNET_API_ERROR_INVALID_DECAP_NEXT;

      pool_get_aligned (pem->sessions, t, CLIB_CACHE_LINE_BYTES);
      clib_memset (t, 0, sizeof (*t));

      clib_memcpy (t->local_mac, hi->hw_address, vec_len (hi->hw_address));

      /* copy from arg structure */
#define _(x) t->x = a->x;
      foreach_copy_field;
#undef _

      clib_memcpy (t->client_mac, a->client_mac, 6);

      /* publish the session in the unified table with the full result */
      session_result.ac.sw_if_index = a->encap_if_index;
      session_result.ac.session_index = t - pem->sessions;
      if (PREDICT_FALSE (
	    pppoe_session_update (&pem->session_table, &session_key, &session_result) != 0))
	{
	  pool_put (pem->sessions, t);
	  return VNET_API_ERROR_LIMIT_EXCEEDED;
	}

      vnet_hw_interface_t *hi;
      if (vec_len (pem->free_pppoe_session_hw_if_indices) > 0)
	{
	  vnet_interface_main_t *im = &vnm->interface_main;
	  hw_if_index =
	    pem->free_pppoe_session_hw_if_indices[vec_len (pem->free_pppoe_session_hw_if_indices) -
						  1];
	  vec_dec_len (pem->free_pppoe_session_hw_if_indices, 1);

	  hi = vnet_get_hw_interface (vnm, hw_if_index);
	  hi->dev_instance = t - pem->sessions;
	  hi->hw_instance = hi->dev_instance;

	  /* clear old stats of freed session before reuse */
	  sw_if_index = hi->sw_if_index;
	  vnet_interface_counter_lock (im);
	  vlib_zero_combined_counter (&im->combined_sw_if_counters[VNET_INTERFACE_COUNTER_TX],
				      sw_if_index);
	  vlib_zero_combined_counter (&im->combined_sw_if_counters[VNET_INTERFACE_COUNTER_RX],
				      sw_if_index);
	  vlib_zero_simple_counter (&im->sw_if_counters[VNET_INTERFACE_COUNTER_DROP], sw_if_index);
	  vnet_interface_counter_unlock (im);
	}
      else
	{
	  hw_if_index = vnet_register_interface (vnm, pppoe_device_class.index, t - pem->sessions,
						 pppoe_hw_class.index, t - pem->sessions);
	  hi = vnet_get_hw_interface (vnm, hw_if_index);
	}

      t->hw_if_index = hw_if_index;
      t->sw_if_index = sw_if_index = hi->sw_if_index;

      vec_validate_init_empty (pem->session_index_by_sw_if_index, sw_if_index, ~0);
      pem->session_index_by_sw_if_index[sw_if_index] = t - pem->sessions;

      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
      si->flags &= ~VNET_SW_INTERFACE_FLAG_HIDDEN;
      vnet_error_report (
	vnet_sw_interface_set_flags (vnm, sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP));
      vnet_set_interface_l3_output_node (vnm->vlib_main, sw_if_index, (u8 *) "tunnel-output");

      /* add reverse route for client ip */
      fib_table_entry_path_add (a->decap_fib_index, &pfx, pppoe_fib_src, FIB_ENTRY_FLAG_NONE,
				fib_proto_to_dpo (pfx.fp_proto), &pfx.fp_addr, sw_if_index, ~0, 1,
				NULL, FIB_ROUTE_PATH_FLAG_NONE);
    }
  else
    {
      /* deleting a session: session must exist */
      if (session_result.ac.session_index == ~0)
	return VNET_API_ERROR_NO_SUCH_ENTRY;

      t = pool_elt_at_index (pem->sessions, session_result.ac.session_index);
      sw_if_index = t->sw_if_index;

      vnet_reset_interface_l3_output_node (vnm->vlib_main, sw_if_index);
      vnet_error_report (vnet_sw_interface_set_flags (vnm, t->sw_if_index, 0 /* down */));
      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, t->sw_if_index);
      si->flags |= VNET_SW_INTERFACE_FLAG_HIDDEN;

      vec_add1 (pem->free_pppoe_session_hw_if_indices, t->hw_if_index);

      pem->session_index_by_sw_if_index[t->sw_if_index] = ~0;

      /* remove the session entry from the unified table */
      pppoe_session_delete (&pem->session_table, &session_key);

      /* delete reverse route for client ip */
      fib_table_entry_path_remove (a->decap_fib_index, &pfx, pppoe_fib_src,
				   fib_proto_to_dpo (pfx.fp_proto), &pfx.fp_addr, sw_if_index, ~0,
				   1, FIB_ROUTE_PATH_FLAG_NONE);

      pool_put (pem->sessions, t);
    }

  if (sw_if_indexp)
    *sw_if_indexp = sw_if_index;

  return 0;
}

static clib_error_t *
pppoe_add_del_session_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vnet_pppoe_add_del_session_args_t _a, *a = &_a;
  cli_value_t *v;
  u32 session_sw_if_index = ~0;
  u32 decap_vrf_id;
  int rv;

  clib_memset (a, 0, sizeof (*a));

  a->is_add = !cli_flag (ctx, "del");
  a->session_id = cli_u64 (ctx, "session-id", 0);

  v = cli_get (ctx, "client-ip");
  a->is_ip6 = v->prefix.is_ip6;
  if (a->is_ip6)
    clib_memcpy (&a->client_ip.ip6, v->prefix.addr, sizeof (a->client_ip.ip6));
  else
    clib_memcpy (&a->client_ip.ip4, v->prefix.addr, sizeof (a->client_ip.ip4));

  v = cli_get (ctx, "client-mac");
  clib_memcpy (a->client_mac, v->prefix.addr, 6);

  /* The TX interface is learned from the discovery frames (link table);
   * decap-vrf-id only selects the inner FIB.  Keep the historical
   * "unspecified means FIB index 0" semantic. */
  v = cli_get (ctx, "decap-vrf-id");
  if (v)
    {
      decap_vrf_id = v->u64;
      a->decap_fib_index =
	fib_table_find (a->is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4, decap_vrf_id);
      if (a->decap_fib_index == ~0)
	return clib_error_return (0, "nonexistent decap vrf %u", decap_vrf_id);
    }

  rv = vnet_pppoe_add_del_session (a, &session_sw_if_index);

  switch (rv)
    {
    case 0:
      if (a->is_add)
	vlib_cli_output (vm, "%U\n", format_vnet_sw_if_index_name, vnet_get_main (),
			 session_sw_if_index);
      return 0;

    case VNET_API_ERROR_TUNNEL_EXIST:
      return clib_error_return (0, "session already exists...");

    case VNET_API_ERROR_NO_SUCH_ENTRY:
      return clib_error_return (0, "session does not exist...");

    default:
      return clib_error_return (0, "vnet_pppoe_add_del_session returned %d", rv);
    }
}

/*?
 * Add or delete a PPPoE Session.
 *
 * @cliexpar
 * Example of how to create a PPPoE Session:
 * @cliexcmd{create pppoe session client-ip 10.0.3.1 session-id 13
 *             client-mac 00:01:02:03:04:05 }
 * Example of how to delete a PPPoE Session:
 * @cliexcmd{create pppoe session client-ip 10.0.3.1 session-id 13
 *             client-mac 00:01:02:03:04:05 del }
 ?*/
VLIB_CLI_COMMAND (create_pppoe_session_command, static) = {
  .path = "create pppoe session",
  .short_help = "create pppoe session client-ip <ip> session-id <nn> client-mac <mac> "
		"[decap-vrf-id <nn>] [del]",
  .args = CLI_ARGS (CLI_KEYWORD ("session-id", cli_type_u32, .help = "PPPoE session ID"),
		    CLI_KEYWORD ("client-ip", cli_type_ip_address, .help = "client IP address"),
		    CLI_KEYWORD ("client-mac", cli_type_mac_address, .help = "client MAC address"),
		    CLI_OPT_KEYWORD ("decap-vrf-id", cli_type_u32, .help = "VRF of the inner FIB"),
		    CLI_FLAG ("del", .help = "delete the session")),
  .handler = pppoe_add_del_session_command_fn,
};

static clib_error_t *
show_pppoe_session_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoe_main_t *pem = &pppoe_main;

  (void) ctx;
  pppoe_session_t *t;

  if (pool_elts (pem->sessions) == 0)
    vlib_cli_output (vm, "No pppoe sessions configured...");

  pool_foreach (t, pem->sessions)
    {
      vlib_cli_output (vm, "%U", format_pppoe_session, t);
    }

  return 0;
}

/*?
 * Display all the PPPoE Session entries.
 *
 * @cliexpar
 * Example of how to display the PPPoE Session entries:
 * @cliexstart{show pppoe session}
 * [0] client-ip 10.0.3.1 session_id 13 encap-if-index 0 decap-vrf-id 13 sw_if_index 5
 *     local-mac a0:b0:c0:d0:e0:f0 client-mac 00:01:02:03:04:05
 * @cliexend
 ?*/
VLIB_CLI_COMMAND (show_pppoe_session_command, static) = {
  .path = "show pppoe session",
  .short_help = "show pppoe session",
  .handler = show_pppoe_session_command_fn,
};

typedef struct pppoe_show_walk_ctx_t_
{
  vlib_main_t *vm;
  u8 first_entry;
  u32 total_entries;
} pppoe_show_walk_ctx_t;

static int
pppoe_show_walk_cb (clib_bihash_kv_16_8_t *kvp, void *arg)
{
  pppoe_show_walk_ctx_t *ctx = arg;
  pppoe_session_key_t key;
  pppoe_session_value_t result;

  key.raw[0] = kvp->key[0];
  key.raw[1] = kvp->key[1];
  result.raw = kvp->value;

  /* The table is shared with the client role; this command only shows the
   * access-concentrator FIB. */
  if (key.fields.role != PPPOE_SESSION_ROLE_AC)
    return (BIHASH_WALK_CONTINUE);

  if (ctx->first_entry)
    {
      ctx->first_entry = 0;
      vlib_cli_output (ctx->vm, "%=19s%=12s%=13s%=14s", "Mac-Address", "session_id", "sw_if_index",
		       "session_index");
    }

  vlib_cli_output (ctx->vm, "%=19U%=12d%=13d%=14d", format_ethernet_address, key.fields.mac,
		   key.fields.session_id, result.ac.sw_if_index == ~0 ? -1 : result.ac.sw_if_index,
		   result.ac.session_index == ~0 ? -1 : result.ac.session_index);
  ctx->total_entries++;

  return (BIHASH_WALK_CONTINUE);
}

/** Display the contents of the PPPoE Fib. */
static clib_error_t *
show_pppoe_fib_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoe_main_t *pem = &pppoe_main;

  (void) ctx;
  pppoe_show_walk_ctx_t walk = {
    .first_entry = 1,
    .vm = vm,
  };

  clib_bihash_foreach_key_value_pair_16_8 (&pem->session_table, pppoe_show_walk_cb, &walk);

  if (walk.total_entries == 0)
    vlib_cli_output (vm, "no pppoe fib entries");
  else
    vlib_cli_output (vm, "%d pppoe fib entries", walk.total_entries);

  return 0;
}

/*?
 * This command displays the MAC Address entries of the PPPoE FIB table.
 * Output can be filtered to just get the number of MAC Addresses or display
 * each MAC Address.
 *
 * @cliexpar
 * Example of how to display the number of MAC Address entries in the PPPoE
 * FIB table:
 * @cliexstart{show pppoe fib}
 *    Mac Address    session_id    Interface         sw_if_index session_index
 * 52:54:00:53:18:33   1        GigabitEthernet0/8/0      2          0
 * 52:54:00:53:18:55   2        GigabitEthernet0/8/1      3          1
 * @cliexend
?*/
VLIB_CLI_COMMAND (show_pppoe_fib_command, static) = {
  .path = "show pppoe fib",
  .short_help = "show pppoe fib",
  .handler = show_pppoe_fib_command_fn,
};

clib_error_t *
pppoe_init (vlib_main_t *vm)
{
  pppoe_main_t *pem = &pppoe_main;

  pem->vnet_main = vnet_get_main ();
  pem->vlib_main = vm;
  pem->cp_if_index = ~0;

  /* Create the hash tables. */
  clib_bihash_init_8_8 (&pem->link_table, "pppoe link table", PPPOE_NUM_BUCKETS, PPPOE_MEMORY_SIZE);

  clib_bihash_init_16_8 (&pem->session_table, "pppoe session table", PPPOE_NUM_BUCKETS,
			 PPPOE_MEMORY_SIZE);

  /*
   * Single owner of the PPPoE ethertypes for the whole tree.  pppoe-input
   * runs after ethernet-input (standard VLAN demux), parses the L2 header
   * once, and routes the frame to the AC or client branch based on the
   * ingress sw_if_index.  ethernet_register_input_type() silently replaces
   * any previous handler, so this must stay the only registration for these
   * two ethertypes.
   */
  ethernet_register_input_type (vm, ETHERNET_TYPE_PPPOE_SESSION, pppoe_input_node.index);

  ethernet_register_input_type (vm, ETHERNET_TYPE_PPPOE_DISCOVERY, pppoe_input_node.index);

  pppoe_fib_src = fib_source_allocate ("pppoe", FIB_SOURCE_PRIORITY_HI, FIB_SOURCE_BH_API);

  return 0;
}

VLIB_INIT_FUNCTION (pppoe_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "PPP over Ethernet (PPPoE AC and client roles)",
};
