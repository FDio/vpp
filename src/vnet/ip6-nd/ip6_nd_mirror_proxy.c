/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2021 Cisco and/or its affiliates.
 */

#include <vlib/vlib.h>

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip-neighbor/ip6_neighbor.h>
#include <vnet/ip-neighbor/ip_neighbor.h>
#include <vnet/ip-neighbor/ip_neighbor_dp.h>
#include <vnet/ip6-nd/ip6_nd_inline.h>
#include <vnet/ip6-nd/ip6_nd.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/ip/ip6_forward.h>
#include <vnet/ip/ip6_ll_table.h>

#include <vppinfra/error.h>

int
ip6_nd_proxy_enable_disable (u32 sw_if_index, u8 enable, ip6_nd_proxy_if_flags_t flags)
{
  ip6_nd_main_t *i6ndm = &ip6_nd_main;
  bool unicast_enabled =
    vnet_feature_is_enabled ("ip6-unicast", "ip6-unicast-nd-proxy", sw_if_index) > 0;
  bool multicast_enabled =
    vnet_feature_is_enabled ("ip6-multicast", "ip6-multicast-nd-proxy", sw_if_index) > 0;

  vec_validate_init_empty (i6ndm->flags_by_sw_if_indices, sw_if_index, IP6_ND_PROXY_IF_FLAG_NONE);

  if (enable)
    {
      if (!unicast_enabled)
	vnet_feature_enable_disable ("ip6-unicast", "ip6-unicast-nd-proxy", sw_if_index, 1, NULL,
				     0);
      if (!multicast_enabled)
	vnet_feature_enable_disable ("ip6-multicast", "ip6-multicast-nd-proxy", sw_if_index, 1,
				     NULL, 0);
    }
  else
    {
      if (unicast_enabled)
	vnet_feature_enable_disable ("ip6-unicast", "ip6-unicast-nd-proxy", sw_if_index, 0, NULL,
				     0);
      if (multicast_enabled)
	vnet_feature_enable_disable ("ip6-multicast", "ip6-multicast-nd-proxy", sw_if_index, 0,
				     NULL, 0);
    }
  i6ndm->flags_by_sw_if_indices[sw_if_index] = enable ? flags : IP6_ND_PROXY_IF_FLAG_NONE;
  return 0;
}

static clib_error_t *
set_int_ip6_nd_proxy_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  ip6_nd_proxy_if_flags_t flags = IP6_ND_PROXY_IF_FLAG_NONE;
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index = ~0;
  int enable = -1;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_vnet_sw_interface, vnm, &sw_if_index))
	;
      else if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else if (unformat (input, "all-dst"))
	flags |= IP6_ND_PROXY_IF_FLAG_NO_DST_FILTER;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (~0 == sw_if_index)
    return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
  if (enable == -1)
    return clib_error_return (0, "specify enable or disable");

  ip6_nd_proxy_enable_disable (sw_if_index, enable, flags);

  return 0;
}

VLIB_CLI_COMMAND (set_int_ip6_nd_proxy_enable_command, static) = {
  .path = "set interface ip6-nd proxy",
  .short_help = "set interface ip6-nd proxy <intfc> <enable|disable> [all-dst]",
  .function = set_int_ip6_nd_proxy_command_fn,
};

typedef struct
{
  u8 is_multicast;
  u32 sw_if_index;
} vnet_ip6_nd_proxy_trace_t;

static u8 *
format_ip6_nd_proxy_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  vnet_main_t *vnm = vnet_get_main ();
  vnet_ip6_nd_proxy_trace_t *t = va_arg (*args, vnet_ip6_nd_proxy_trace_t *);
  u32 indent = format_get_indent (s);

  if (t->is_multicast)
    s = format (s, "%U %U multicast ", format_white_space, indent, format_vnet_sw_if_index_name,
		vnm, t->sw_if_index);
  else
    s = format (s, "%U %U unicast ", format_white_space, indent, format_vnet_sw_if_index_name, vnm,
		t->sw_if_index);

  return s;
}

typedef struct
{
  icmp6_neighbor_solicitation_or_advertisement_header_t header;
  icmp6_neighbor_discovery_ethernet_link_layer_address_option_t ll;
  u32 ll_offset;
} ip6_nd_proxy_packet_t;

/* Options may cross buffer boundaries; offsets are relative to the IPv6 header. */
static bool
ip6_nd_proxy_buffer_access (vlib_main_t *vm, vlib_buffer_t *b, u32 offset, void *data, u32 length,
			    bool write)
{
  u8 *bytes = data;

  while (length)
    {
      if (offset < b->current_length)
	{
	  u32 n = clib_min (length, b->current_length - offset);
	  u8 *packet = (u8 *) vlib_buffer_get_current (b) + offset;
	  if (write)
	    clib_memcpy_fast (packet, bytes, n);
	  else
	    clib_memcpy_fast (bytes, packet, n);
	  bytes += n;
	  length -= n;
	  offset += n;
	  if (!length)
	    return true;
	}
      offset -= b->current_length;
      if (!(b->flags & VLIB_BUFFER_NEXT_PRESENT))
	return false;
      b = vlib_get_buffer (vm, b->next_buffer);
    }
  return true;
}

/* The mirror runs before ip6-local and ip6-icmp-input validation. */
static bool
ip6_nd_proxy_parse (vlib_main_t *vm, vlib_buffer_t *b, ip6_header_t *ip6, ip6_nd_proxy_packet_t *nd,
		    bool is_ns)
{
  u32 payload = clib_net_to_host_u16 (ip6->payload_length);
  u32 offset = sizeof (*ip6) + sizeof (nd->header);
  u32 end = sizeof (*ip6) + payload;
  u8 ll_type = is_ns ? ICMP6_NEIGHBOR_DISCOVERY_OPTION_source_link_layer_address :
		       ICMP6_NEIGHBOR_DISCOVERY_OPTION_target_link_layer_address;
  bool unspecified = ip6_address_is_unspecified (&ip6->src_address);
  int bogus_length;

  if (payload < sizeof (nd->header) || end > vlib_buffer_length_in_chain (vm, b) ||
      ip6->hop_limit != 255 || ip6_address_is_multicast (&ip6->src_address) ||
      (!is_ns && unspecified) ||
      !ip6_nd_proxy_buffer_access (vm, b, sizeof (*ip6), &nd->header, sizeof (nd->header), false))
    return false;
  if (nd->header.icmp.code || ip6_address_is_unspecified (&nd->header.target_address) ||
      ip6_address_is_multicast (&nd->header.target_address))
    return false;
  if (is_ns)
    {
      if (unspecified && !ip6_is_solicited_node_multicast_address (&ip6->dst_address))
	return false;
      if (ip6_address_is_multicast (&ip6->dst_address) &&
	  (!ip6_is_solicited_node_multicast_address (&ip6->dst_address) ||
	   (ip6->dst_address.as_u32[3] & clib_host_to_net_u32 (0x00ffffff)) !=
	     (nd->header.target_address.as_u32[3] & clib_host_to_net_u32 (0x00ffffff))))
	return false;
    }
  else if (ip6_address_is_multicast (&ip6->dst_address) &&
	   (nd->header.advertisement_flags &
	    clib_host_to_net_u32 (ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_SOLICITED)))
    return false;
  if (ip6_tcp_udp_icmp_compute_checksum (vm, b, ip6, &bogus_length) || bogus_length)
    return false;

  while (offset < end)
    {
      icmp6_neighbor_discovery_option_header_t option;
      u32 length;

      if (end - offset < sizeof (option) ||
	  !ip6_nd_proxy_buffer_access (vm, b, offset, &option, sizeof (option), false))
	return false;
      length = (u32) option.n_data_u64s * 8;
      if (!length || length > end - offset)
	return false;
      if (option.type == ll_type)
	{
	  if (length != sizeof (nd->ll) || (is_ns && unspecified))
	    return false;
	  if (!nd->ll_offset)
	    {
	      nd->ll_offset = offset;
	      if (!ip6_nd_proxy_buffer_access (vm, b, offset, &nd->ll, sizeof (nd->ll), false))
		return false;
	    }
	}
      offset += length;
    }
  return true;
}

/* Only independent attachment can authorize a new adjacency FIB entry. */
static bool
ip6_nd_proxy_na_is_attached (u32 sw_if_index, const ip6_address_t *addr)
{
  u32 fib_index = ip6_fib_table_get_index_for_sw_if_index (sw_if_index);
  fib_node_index_t fei;
  fib_source_t source;
  fib_entry_flag_t flags;
  u32 resolved;
  const vnet_sw_interface_t *si;

  if (ip6_address_is_link_local_unicast (addr))
    return true;
  if (fib_index == ~0)
    return false;
  fei = ip6_fib_table_lookup (fib_index, addr, 128);
  if (fei == FIB_NODE_INDEX_INVALID)
    return false;
  source = fib_entry_get_best_source (fei);
  /* Our own ADJ entry is not attachment evidence; inspect its cover. */
  if (source == FIB_SOURCE_ADJ &&
      fib_entry_get_resolving_interface_for_source (fei, source) == sw_if_index)
    {
      const fib_prefix_t *prefix = fib_entry_get_prefix (fei);
      if (!prefix->fp_len)
	return false;
      fei = ip6_fib_table_lookup (fib_index, addr, prefix->fp_len - 1);
      if (fei == FIB_NODE_INDEX_INVALID)
	return false;
      source = fib_entry_get_best_source (fei);
    }
  flags = fib_entry_get_flags_for_source (fei, source);
  if (source == FIB_SOURCE_ADJ || (flags & FIB_ENTRY_FLAG_LOCAL) ||
      (!(flags & (FIB_ENTRY_FLAG_ATTACHED | FIB_ENTRY_FLAG_CONNECTED)) &&
       source != FIB_SOURCE_IP6_ND_PROXY))
    return false;
  resolved = fib_entry_get_resolving_interface_for_source (fei, source);
  si = vnet_get_sw_interface (vnet_get_main (), sw_if_index);
  return resolved == sw_if_index || ((si->flags & VNET_SW_INTERFACE_FLAG_UNNUMBERED) &&
				     si->unnumbered_sw_if_index == resolved);
}

static void
ip6_nd_proxy_na_learn (u32 sw_if_index, const ip6_nd_proxy_packet_t *na)
{
  ip_neighbor_learn_t learn = {
    .sw_if_index = sw_if_index,
    .ip = { .version = AF_IP6, .ip.ip6 = na->header.target_address },
    .is_na = true,
    .update_fib = true,
    .override = !!(na->header.advertisement_flags &
		   clib_host_to_net_u32 (ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_OVERRIDE)),
  };

  if (!na->ll_offset || ip6_nd_addr_is_local (sw_if_index, &na->header.target_address))
    return;
  if (!ip6_nd_proxy_na_is_attached (sw_if_index, &na->header.target_address))
    learn.flags = IP_NEIGHBOR_FLAG_NO_FIB_ENTRY;
  mac_address_from_bytes (&learn.mac, na->ll.ethernet_address);
  ip_neighbor_learn_dp (&learn);
}

static void
ip6_nd_proxy_ns_learn (u32 sw_if_index, const ip6_header_t *ip6, const ip6_nd_proxy_packet_t *nd)
{
  ip_neighbor_learn_t learn = {
    .sw_if_index = sw_if_index,
    .ip = { .version = AF_IP6, .ip.ip6 = ip6->src_address },
    .update_fib = true,
  };

  if (!nd->ll_offset || ip6_address_is_unspecified (&ip6->src_address) ||
      (ip6_address_is_link_local_unicast (&ip6->src_address) &&
       ip6_nd_addr_is_local (sw_if_index, &ip6->src_address)))
    return;
  /* The host may share our global address; keep that mapping cache-only. */
  if (!ip6_nd_proxy_na_is_attached (sw_if_index, &ip6->src_address))
    learn.flags = IP_NEIGHBOR_FLAG_NO_FIB_ENTRY;
  mac_address_from_bytes (&learn.mac, nd->ll.ethernet_address);
  ip_neighbor_learn_dp (&learn);
}

/* Construct a fresh NA: request options may be absent or span buffer chains. */
static bool
ip6_nd_proxy_ns_reply (vlib_main_t *vm, vlib_buffer_t *b, ip6_header_t *ip6,
		       const ip6_nd_proxy_packet_t *nd, u32 sw_if_index)
{
  const ethernet_interface_t *eth_if = ethernet_get_interface (
    &ethernet_main, vnet_get_sup_hw_interface (vnet_get_main (), sw_if_index)->hw_if_index);
  icmp6_neighbor_solicitation_or_advertisement_header_t *header = ip6_next_header (ip6);
  icmp6_neighbor_discovery_ethernet_link_layer_address_option_t *ll = (void *) (header + 1);
  ethernet_header_t *eth;
  u32 length = sizeof (*ip6) + sizeof (*header) + sizeof (*ll);
  int bogus_length;

  if (!eth_if || ip6_address_is_unspecified (&ip6->src_address) ||
      length > b->current_length + vlib_buffer_space_left_at_end (vm, b))
    return false;
  if (b->flags & VLIB_BUFFER_NEXT_PRESENT)
    {
      vlib_buffer_free_one (vm, b->next_buffer);
      b->flags &= ~VLIB_BUFFER_NEXT_PRESENT;
    }
  b->current_length = length;
  b->total_length_not_including_first_buffer = 0;
  b->flags &= ~(VLIB_BUFFER_TOTAL_LENGTH_VALID | VNET_BUFFER_F_L4_CHECKSUM_COMPUTED |
		VNET_BUFFER_F_L4_CHECKSUM_CORRECT);
  *header = nd->header;
  clib_memset (ll, 0, sizeof (*ll));
  ll->header.type = ICMP6_NEIGHBOR_DISCOVERY_OPTION_target_link_layer_address;
  ll->header.n_data_u64s = sizeof (*ll) / 8;
  mac_address_to_bytes (&eth_if->address.mac, ll->ethernet_address);
  ip6->dst_address = ip6->src_address;
  ip6->src_address = nd->header.target_address;
  ip6->hop_limit = 255;
  ip6->payload_length = clib_host_to_net_u16 (sizeof (*header) + sizeof (*ll));
  header->icmp.type = ICMP6_neighbor_advertisement;
  header->advertisement_flags = clib_host_to_net_u32 (ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_SOLICITED);
  if (ip6_nd_addr_is_local (sw_if_index, &nd->header.target_address))
    header->advertisement_flags |=
      clib_host_to_net_u32 (ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_OVERRIDE);
  if (ip6_ra_adv_enabled (sw_if_index))
    header->advertisement_flags |= clib_host_to_net_u32 (ICMP6_NEIGHBOR_ADVERTISEMENT_FLAG_ROUTER);
  header->icmp.checksum = 0;
  header->icmp.checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip6, &bogus_length);
  ASSERT (!bogus_length);
  vlib_buffer_advance (b, -ethernet_buffer_header_size (b));
  eth = vlib_buffer_get_current (b);
  clib_memcpy_fast (eth->dst_address, eth->src_address, sizeof (eth->dst_address));
  mac_address_to_bytes (&eth_if->address.mac, eth->src_address);
  vnet_buffer (b)->sw_if_index[VLIB_TX] = sw_if_index;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = vnet_get_main ()->local_interface_sw_if_index;
  vlib_increment_simple_counter (&ip_neighbor_counters[AF_IP6].ipnc[VLIB_TX][IP_NEIGHBOR_CTR_REPLY],
				 vm->thread_index, sw_if_index, 1);
  return true;
}

/* Local delivery remains ordinary ND; Ethernet relay must stay at Hop Limit 255. */
static void
ip6_nd_proxy_na_forward (vlib_main_t *vm, vlib_buffer_t *b, ip6_header_t *ip6, u32 sw_if_index,
			 u32 *next)
{
  const load_balance_t *lb;
  const dpo_id_t *dpo;
  const ip_adjacency_t *adj;
  const ethernet_interface_t *eth;
  u32 lbi, hash;
  u32 fib_index;
  u32 offset = sizeof (*ip6) + sizeof (icmp6_neighbor_solicitation_or_advertisement_header_t);
  u32 end = sizeof (*ip6) + clib_net_to_host_u16 (ip6->payload_length);
  u16 checksum = 0;
  int bogus_length;

  ip_lookup_set_buffer_fib_index (ip6_main.fib_index_by_sw_if_index, b);
  fib_index = ip6_address_is_link_local_unicast (&ip6->dst_address) ? ip6_ll_fib_get (sw_if_index) :
								      vnet_buffer (b)->ip.fib_index;
  if (fib_index == ~0)
    goto drop;
  lbi = ip6_fib_table_fwding_lookup (fib_index, &ip6->dst_address);
  lb = load_balance_get (lbi);
  hash = lb->lb_n_buckets == 1 ? 0 : ip6_compute_flow_hash (ip6, lb->lb_hash_config);
  dpo = load_balance_get_fwd_bucket (lb, hash & lb->lb_n_buckets_minus_1);
  if (dpo->dpoi_type == DPO_RECEIVE || dpo->dpoi_type == DPO_DROP || dpo->dpoi_type == DPO_PUNT)
    return;
  if (dpo->dpoi_type != DPO_ADJACENCY && dpo->dpoi_type != DPO_ADJACENCY_INCOMPLETE)
    goto drop;
  adj = adj_get (dpo->dpoi_index);
  if (adj->rewrite_header.sw_if_index == sw_if_index)
    {
      *next = ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
      return;
    }
  eth = ethernet_get_interface (
    &ethernet_main,
    vnet_get_sup_hw_interface (vnet_get_main (), adj->rewrite_header.sw_if_index)->hw_if_index);
  if (!eth)
    goto drop;
  while (offset < end)
    {
      icmp6_neighbor_discovery_option_header_t option;
      if (!ip6_nd_proxy_buffer_access (vm, b, offset, &option, sizeof (option), false))
	goto drop;
      if (option.type == ICMP6_NEIGHBOR_DISCOVERY_OPTION_target_link_layer_address &&
	  !ip6_nd_proxy_buffer_access (
	    vm, b,
	    offset +
	      STRUCT_OFFSET_OF (icmp6_neighbor_discovery_ethernet_link_layer_address_option_t,
				ethernet_address),
	    (void *) &eth->address.mac, sizeof (eth->address.mac), true))
	goto drop;
      offset += (u32) option.n_data_u64s * 8;
    }
  if (!ip6_nd_proxy_buffer_access (vm, b,
				   sizeof (*ip6) + STRUCT_OFFSET_OF (icmp46_header_t, checksum),
				   &checksum, sizeof (checksum), true))
    goto drop;
  checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip6, &bogus_length);
  if (bogus_length || !ip6_nd_proxy_buffer_access (
			vm, b, sizeof (*ip6) + STRUCT_OFFSET_OF (icmp46_header_t, checksum),
			&checksum, sizeof (checksum), true))
    goto drop;
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  b->flags &= ~(VNET_BUFFER_F_L4_CHECKSUM_COMPUTED | VNET_BUFFER_F_L4_CHECKSUM_CORRECT);
  return;

drop:
  *next = ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
}

static bool
ip6_nd_proxy_unicast_is_valid (u32 sw_if_index, const ip6_header_t *ip6, u32 *next)
{
  ip6_nd_main_t *i6ndm = &ip6_nd_main;
  u32 fib_index;

  if (PREDICT_FALSE (sw_if_index >= vec_len (i6ndm->flags_by_sw_if_indices)))
    return false;
  if (i6ndm->flags_by_sw_if_indices[sw_if_index] & IP6_ND_PROXY_IF_FLAG_NO_DST_FILTER)
    return true;

  fib_index = ip6_fib_table_get_index_for_sw_if_index (sw_if_index);
  if (fib_index == ~0)
    {
      *next = ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
      return false;
    }
  if (ip6_address_is_link_local_unicast (&ip6->dst_address))
    fib_index = ip6_ll_fib_get (sw_if_index);
  return fib_index != ~0 && ip6_fib_table_lookup_exact_match (fib_index, &ip6->dst_address, 128) !=
			      FIB_NODE_INDEX_INVALID;
}

static_always_inline void
ip6_nd_proxy_unicast (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b0,
		      ip6_header_t *ip6, u32 *next0)
{
  ip6_nd_proxy_packet_t nd = { 0 };
  u32 sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
  u8 type0;

  if (ip6->protocol != IP_PROTOCOL_ICMP6)
    return;
  if (!ip6_nd_proxy_buffer_access (vm, b0, sizeof (*ip6), &type0, sizeof (type0), false))
    {
      *next0 = ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
      return;
    }
  if (type0 != ICMP6_neighbor_solicitation && type0 != ICMP6_neighbor_advertisement)
    return;
  if (!ip6_nd_proxy_parse (vm, b0, ip6, &nd, type0 == ICMP6_neighbor_solicitation))
    {
      *next0 = ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
      return;
    }
  if (b0->flags & VLIB_BUFFER_IS_TRACED)
    {
      vnet_ip6_nd_proxy_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
      t->sw_if_index = sw_if_index0;
      t->is_multicast = 0;
    }
  if (!ip6_nd_proxy_unicast_is_valid (sw_if_index0, ip6, next0))
    return;
  if (type0 == ICMP6_neighbor_solicitation)
    {
      ip6_nd_proxy_ns_learn (sw_if_index0, ip6, &nd);
      *next0 = ip6_nd_proxy_ns_reply (vm, b0, ip6, &nd, sw_if_index0) ?
		 ICMP6_NEIGHBOR_SOLICITATION_NEXT_REPLY :
		 ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
    }
  else
    {
      ip6_nd_proxy_na_learn (sw_if_index0, &nd);
      ip6_nd_proxy_na_forward (vm, b0, ip6, sw_if_index0, next0);
    }
}

static_always_inline void
ip6_nd_proxy_multicast (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b0,
			ip6_header_t *ip6, u32 *next0)
{
  ip6_nd_proxy_packet_t nd = { 0 };
  u32 sw_if_index = vnet_buffer (b0)->sw_if_index[VLIB_RX];
  u8 type;

  if (ip6->protocol != IP_PROTOCOL_ICMP6)
    return;
  if (!ip6_nd_proxy_buffer_access (vm, b0, sizeof (*ip6), &type, sizeof (type), false))
    goto drop;
  if (type != ICMP6_neighbor_solicitation && type != ICMP6_neighbor_advertisement)
    return;
  if (!ip6_nd_proxy_parse (vm, b0, ip6, &nd, type == ICMP6_neighbor_solicitation))
    goto drop;
  if (nd.ll_offset && !ip6_address_is_unspecified (&ip6->src_address) &&
      !ip6_address_is_link_local_unicast (&ip6->src_address))
    {
      if (type == ICMP6_neighbor_solicitation)
	{
	  ip6_nd_proxy_ns_learn (sw_if_index, ip6, &nd);
	  *next0 = ip6_nd_proxy_ns_reply (vm, b0, ip6, &nd, sw_if_index) ?
		     ICMP6_NEIGHBOR_SOLICITATION_NEXT_REPLY :
		     ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
	}
      else
	{
	  ip6_nd_proxy_na_learn (sw_if_index, &nd);
	  *next0 = ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
	}
    }
  if (b0->flags & VLIB_BUFFER_IS_TRACED)
    {
      vnet_ip6_nd_proxy_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
      t->sw_if_index = sw_if_index;
      t->is_multicast = 1;
    }
  return;

drop:
  *next0 = ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP;
}

static_always_inline uword
ip6_nd_proxy_node_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame,
			  u8 is_multicast)
{
  u32 n_left_from, *from, *to_next;
  u32 next_index, n_left_to_next;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  next_index = node->cached_next_index;

  vlib_get_buffers (vm, from, bufs, n_left_from);

  while (n_left_from > 0)
    {
      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 4 && n_left_to_next > 2)
	{
	  ip6_header_t *ip6_0, *ip6_1;
	  u32 next0, next1;
	  u32 bi0, bi1;

	  /* Prefetch next iteration. */
	  {
	    vlib_prefetch_buffer_header (b[2], LOAD);
	    vlib_prefetch_buffer_header (b[3], LOAD);

	    vlib_prefetch_buffer_data (b[2], LOAD);
	    vlib_prefetch_buffer_data (b[3], LOAD);
	  }

	  /*
	   * speculatively enqueue b0 and b1 to the current next frame
	   */
	  to_next[0] = bi0 = from[0];
	  to_next[1] = bi1 = from[1];
	  to_next += 2;
	  n_left_to_next -= 2;

	  vnet_feature_next (&next0, b[0]);
	  vnet_feature_next (&next1, b[1]);

	  ip6_0 = vlib_buffer_get_current (b[0]);
	  ip6_1 = vlib_buffer_get_current (b[1]);

	  if (is_multicast)
	    {
	      ip6_nd_proxy_multicast (vm, node, b[0], ip6_0, &next0);
	      ip6_nd_proxy_multicast (vm, node, b[1], ip6_1, &next1);
	    }
	  else
	    {
	      ip6_nd_proxy_unicast (vm, node, b[0], ip6_0, &next0);
	      ip6_nd_proxy_unicast (vm, node, b[1], ip6_1, &next1);
	    }
	  vlib_validate_buffer_enqueue_x2 (vm, node, next_index, to_next, n_left_to_next, bi0, bi1,
					   next0, next1);

	  b += 2;
	  from += 2;
	  n_left_from -= 2;
	}

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  ip6_header_t *ip6_0;
	  u32 next0, bi0;

	  /* speculatively enqueue b0 to the current next frame */
	  to_next[0] = bi0 = from[0];
	  to_next += 1;
	  n_left_to_next -= 1;

	  vnet_feature_next (&next0, b[0]);
	  ip6_0 = vlib_buffer_get_current (b[0]);

	  if (is_multicast)
	    ip6_nd_proxy_multicast (vm, node, b[0], ip6_0, &next0);
	  else
	    ip6_nd_proxy_unicast (vm, node, b[0], ip6_0, &next0);

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					   next0);
	  b += 1;
	  from += 1;
	  n_left_from -= 1;
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  return frame->n_vectors;
}

VLIB_NODE_FN (ip6_unicast_nd_proxy_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return ip6_nd_proxy_node_inline (vm, node, frame, 0 /* is_multicast */);
}

VLIB_REGISTER_NODE (ip6_unicast_nd_proxy_node) = {
  .vector_size = sizeof (u32),
  .format_trace = format_ip6_nd_proxy_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = 0,
  .n_next_nodes = ICMP6_NEIGHBOR_SOLICITATION_N_NEXT,
  .next_nodes = {
    [ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP] = "ip6-drop",
    [ICMP6_NEIGHBOR_SOLICITATION_NEXT_REPLY] = "interface-output",
  },
  .name = "ip6-unicast-nd-proxy",
};

VLIB_NODE_FN (ip6_multicast_nd_proxy_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return ip6_nd_proxy_node_inline (vm, node, frame, 1 /* is_multicast */);
}

VLIB_REGISTER_NODE (ip6_multicast_nd_proxy_node) = {
  .vector_size = sizeof (u32),
  .format_trace = format_ip6_nd_proxy_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = 0,
  .n_next_nodes = ICMP6_NEIGHBOR_SOLICITATION_N_NEXT,
  .next_nodes = {
    [ICMP6_NEIGHBOR_SOLICITATION_NEXT_DROP] = "ip6-drop",
    [ICMP6_NEIGHBOR_SOLICITATION_NEXT_REPLY] = "interface-output",
  },
  .name = "ip6-multicast-nd-proxy",
};

VNET_FEATURE_INIT (ip6_unicast_nd_proxy_node, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "ip6-unicast-nd-proxy",
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};

VNET_FEATURE_INIT (ip6_multicast_nd_proxy_node, static) = {
  .arc_name = "ip6-multicast",
  .node_name = "ip6-multicast-nd-proxy",
  .runs_before = VNET_FEATURES ("ip6-mfib-forward-lookup"),
};
