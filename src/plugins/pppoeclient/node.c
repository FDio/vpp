/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2017 RaydoNetworks.
 * Copyright (c) 2026 Jiajun Liang.
 *
 * node.c: pppoe client related packet logic.
 */

#include <vlib/vlib.h>

#include <ppp/packet.h>

#include <vnet/ip/ip.h>
#include <vnet/interface_output.h>
#include <vnet/tcp/tcp_packet.h>
#include <pppoeclient/pppox/pppox.h>
#include <pppoeclient/pppoeclient.h>

/* PPP protocol numbers — canonical values in pppoeclient.h;
 * map the PPP_PROTOCOL_* names used by the session-input/output nodes. */
#define PPP_PROTOCOL_ipcp   PPP_IPCP
#define PPP_PROTOCOL_ipv6cp PPP_IPV6CP
#define PPP_PROTOCOL_lcp    PPP_LCP
#define PPP_PROTOCOL_pap    PPP_PAP
#define PPP_PROTOCOL_chap   PPP_CHAP
#define PPP_PROTOCOL_ip4    PPP_IP
#define PPP_PROTOCOL_ip6    PPP_IPV6

#ifndef CLIB_MARCH_VARIANT
static char *pppoeclient_error_strings[] = {
#define pppoeclient_error(n, s) s,
#include <pppoeclient/pppoeclient_error.def>
#undef pppoeclient_error
};
#endif /* CLIB_MARCH_VARIANT */

typedef struct
{
  u32 sw_if_index;
  u32 host_uniq;
  u16 session_id;
  u8 packet_code;
  u8 rsv;
  u32 error;
} pppoeclient_discovery_rx_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_pppoeclient_discovery_rx_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  pppoeclient_discovery_rx_trace_t *t = va_arg (*args, pppoeclient_discovery_rx_trace_t *);

  s = format (s, "PPPoE discovery sw_if_index %u code 0x%02x host_uniq %u session_id %u error %u",
	      t->sw_if_index, t->packet_code, t->host_uniq, t->session_id, t->error);
  return s;
}
#endif /* CLIB_MARCH_VARIANT */

static_always_inline u32
pppoeclient_trace_extract_host_uniq (const pppoe_header_t *pppoe, u32 buf_len)
{
  u32 payload_len, avail;
  const u8 *cur, *end;

  if (buf_len < sizeof (*pppoe))
    return 0;

  payload_len = clib_net_to_host_u16 (pppoe->length);
  avail = buf_len - (u32) sizeof (*pppoe);
  if (payload_len > avail)
    payload_len = avail;

  cur = (const u8 *) (pppoe + 1);
  end = cur + payload_len;
  while ((uword) (end - cur) >= sizeof (pppoe_tag_header_t))
    {
      u16 tag_type = clib_net_to_host_u16 (clib_mem_unaligned (cur, u16));
      u16 tag_len = clib_net_to_host_u16 (clib_mem_unaligned (cur + 2, u16));

      if (tag_type == PPPOE_TAG_END_OF_LIST)
	break;
      if ((uword) tag_len > (uword) (end - cur) - sizeof (pppoe_tag_header_t))
	break;
      if (tag_type == PPPOE_TAG_HOST_UNIQ && tag_len == sizeof (u32))
	return clib_net_to_host_u32 (clib_mem_unaligned (cur + sizeof (pppoe_tag_header_t), u32));

      cur += sizeof (pppoe_tag_header_t) + tag_len;
    }

  return 0;
}

static_always_inline void
pppoeclient_copy_buffer_chain (vlib_main_t *vm, vlib_buffer_t *b, u8 *dst, u32 len)
{
  vlib_buffer_t *cur = b;
  u32 off = 0;

  while (cur && off < len)
    {
      u32 copy_len = clib_min ((u32) cur->current_length, len - off);
      if (copy_len > 0)
	{
	  clib_memcpy_fast (dst + off, vlib_buffer_get_current (cur), copy_len);
	  off += copy_len;
	}
      if (!(cur->flags & VLIB_BUFFER_NEXT_PRESENT))
	break;
      cur = vlib_get_buffer (vm, cur->next_buffer);
    }
}

VLIB_NODE_FN (pppoeclient_discovery_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame)
{
  u32 n_left_from, next_index, *from, *to_next;
  u32 discovery_pkts = 0;

  from = vlib_frame_vector_args (from_frame);
  n_left_from = from_frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0;
	  vlib_buffer_t *b0;
	  u32 next0 = PPPOECLIENT_DISCOVERY_INPUT_NEXT_DROP;
	  pppoe_header_t *pppoe0;
	  u8 linear_stack[2048];
	  u8 *linear_vec = 0;
	  u32 pppoe_len;
	  u32 error0 = 0;
	  u16 trace_session_id = 0;
	  u8 trace_code = 0;
	  u32 trace_host_uniq = 0;

	  bi0 = from[0];
	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  discovery_pkts++;

	  /* Slow-path discovery packets may arrive in chained buffers: build
	   * a read-only contiguous view spanning the entire buffer chain
	   * without mutating b0 before parsing the PPPoE header and TLVs. */
	  pppoe_len = vlib_buffer_length_in_chain (vm, b0);
	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_NEXT_PRESENT))
	    {
	      u32 copy_len = clib_min (pppoe_len, (u32) (sizeof (pppoe_header_t) + 0xffffU));
	      if (copy_len == 0)
		{
		  pppoe0 = vlib_buffer_get_current (b0);
		}
	      else if (copy_len <= sizeof (linear_stack))
		{
		  pppoeclient_copy_buffer_chain (vm, b0, linear_stack, copy_len);
		  pppoe0 = (pppoe_header_t *) linear_stack;
		}
	      else
		{
		  vec_validate (linear_vec, copy_len - 1);
		  pppoeclient_copy_buffer_chain (vm, b0, linear_vec, copy_len);
		  pppoe0 = (pppoe_header_t *) linear_vec;
		}
	      pppoe_len = copy_len;
	    }
	  else
	    {
	      /* leaves current_data pointing at the pppoe header */
	      pppoe0 = vlib_buffer_get_current (b0);
	    }

	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED) &&
	      pppoe_len >= sizeof (pppoe_header_t))
	    {
	      trace_session_id = clib_net_to_host_u16 (pppoe0->session_id);
	      trace_code = pppoe0->code;
	      trace_host_uniq = pppoeclient_trace_extract_host_uniq (pppoe0, pppoe_len);
	    }

	  if (PREDICT_FALSE (pppoe_len < sizeof (pppoe_header_t)))
	    {
	      error0 = PPPOECLIENT_ERROR_BAD_VER_TYPE;
	      goto trace00;
	    }

	  if (PREDICT_FALSE (pppoe0->ver_type != PPPOE_VER_TYPE))
	    {
	      error0 = PPPOECLIENT_ERROR_BAD_VER_TYPE;
	      goto trace00;
	    }

	  switch (pppoe0->code)
	    {
	    case PPPOE_PADO:
	    case PPPOE_PADS:
	    case PPPOE_PADT:
	      break;

	    default:
	      error0 = PPPOECLIENT_ERROR_BAD_CODE_IN_DISCOVERY;
	      goto trace00;
	    }

	  error0 = consume_pppoe_discovery_pkt (bi0, b0, pppoe0, pppoe_len);

	trace00:
	  vec_free (linear_vec);
	  b0->error = error0 ? node->errors[error0] : 0;

	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      pppoeclient_discovery_rx_trace_t *tr = vlib_add_trace (vm, node, b0, sizeof (*tr));

	      clib_memset (tr, 0, sizeof (*tr));
	      tr->error = error0;
	      tr->sw_if_index = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	      tr->host_uniq = trace_host_uniq;
	      tr->session_id = trace_session_id;
	      tr->packet_code = trace_code;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					   next0);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_DISCOVERY_PKT_RCVED,
			       discovery_pkts);

  return from_frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (pppoeclient_discovery_input_node) = {
  .name = "pppoeclient-discovery-input",
  .vector_size = sizeof (u32),
  .n_errors = PPPOECLIENT_N_ERROR,
  .error_strings = pppoeclient_error_strings,
  .n_next_nodes = PPPOECLIENT_DISCOVERY_INPUT_N_NEXT,
  .next_nodes = {
#define _(s, n) [PPPOECLIENT_DISCOVERY_INPUT_NEXT_##s] = n,
    foreach_pppoeclient_discovery_input_next
#undef _
  },
  .format_trace = format_pppoeclient_discovery_rx_trace,
};
#endif /* CLIB_MARCH_VARIANT */

/* SESSION NODE */

static_always_inline u16
pppoeclient_get_tcp_mss_limit (vnet_main_t *vnm, u32 sw_if_index, u8 is_ip6)
{
  vnet_sw_interface_t *sw;
  u32 mtu = PPPOECLIENT_MTU_DEFAULT;
  u32 headers = sizeof (tcp_header_t) + (is_ip6 ? sizeof (ip6_header_t) : sizeof (ip4_header_t));

  if (sw_if_index != ~0)
    {
      sw = vnet_get_sw_interface (vnm, sw_if_index);
      if (sw->mtu[VNET_MTU_L3] > 0)
	mtu = sw->mtu[VNET_MTU_L3];
    }

  if (mtu <= headers)
    return 0;

  return (u16) (mtu - headers);
}

static_always_inline u32
pppoeclient_tcp_mss_fixup (tcp_header_t *tcp, u16 max_mss, u32 tcp_avail)
{
  ip_csum_t sum;

  if (max_mss == 0 || !tcp_syn (tcp))
    return 0;

  /* tcp_doff is the TCP data-offset field in 32-bit words; RFC 9293
   * requires it to be at least 5 (the fixed tcp_header_t is 20 bytes).
   * An attacker-supplied doff below 5 would make the subtraction below
   * underflow and walk off the buffer looking for options. */
  if (PREDICT_FALSE (tcp_doff (tcp) < 5))
    return 0;

  u32 tcp_hdr_len = (u32) (tcp_doff (tcp) << 2);
  if (PREDICT_FALSE (tcp_avail < tcp_hdr_len))
    return 0;

  u8 opts_len = tcp_hdr_len - sizeof (tcp_header_t);
  const u8 *data = (const u8 *) (tcp + 1);

  for (; opts_len > 0;)
    {
      u8 kind = data[0];
      u8 opt_len;

      if (kind == TCP_OPTION_EOL)
	break;
      if (kind == TCP_OPTION_NOOP)
	{
	  data++;
	  opts_len--;
	  continue;
	}

      if (opts_len < 2)
	return 0;
      opt_len = data[1];
      if (opt_len < 2 || opt_len > opts_len)
	return 0;

      if (kind == TCP_OPTION_MSS && opt_len == 4)
	{
	  /* The MSS option value is not guaranteed to land on a two-byte
	   * boundary inside the TCP options block (a preceding one-byte NOP
	   * is enough), so use the unaligned helper for the load/store. */
	  u16 old_mss = clib_mem_unaligned (data + 2, u16);
	  if (clib_net_to_host_u16 (old_mss) > max_mss)
	    {
	      u16 new_mss = clib_host_to_net_u16 (max_mss);
	      u16 old_csum = old_mss;
	      u16 new_csum = new_mss;

	      clib_mem_unaligned (data + 2, u16) = new_mss;

	      /* ip_csum_update() assumes the changed field sits at an even
	       * offset in the checksummed 16-bit word stream.  When the MSS
	       * value starts at an odd offset it straddles two words and
	       * contributes its byte-swapped value, so swap the operands to
	       * keep the incremental checksum delta correct. */
	      if (PREDICT_FALSE (((data + 2) - (const u8 *) tcp) & 1))
		{
		  old_csum = clib_byte_swap_u16 (old_mss);
		  new_csum = clib_byte_swap_u16 (new_mss);
		}
	      sum = tcp->checksum;
	      sum = ip_csum_update (sum, old_csum, new_csum, tcp_header_t, checksum);
	      tcp->checksum = ip_csum_fold (sum);
	      return 1;
	    }
	  break;
	}

      data += opt_len;
      opts_len -= opt_len;
    }

  return 0;
}

/* Locate a TCP header in an IPv6 packet, refusing non-first fragments.
 * ip6_ext_header_walk() records the protocol named by a fragment header's
 * next-header field even when the fragment offset is non-zero, so the bytes
 * it points at after such a fragment are payload rather than a TCP header. */
static_always_inline tcp_header_t *
pppoeclient_ip6_find_tcp (vlib_buffer_t *b, ip6_header_t *ip6)
{
  ip6_ext_hdr_chain_t chain;
  int res;

  res = ip6_ext_header_walk (b, ip6, IP_PROTOCOL_TCP, &chain);
  if (res < 0 || chain.eh[res].protocol != IP_PROTOCOL_TCP)
    return 0;

  for (int i = 0; i < res; i++)
    {
      if (chain.eh[i].protocol == IP_PROTOCOL_IPV6_FRAGMENTATION)
	{
	  ip6_frag_hdr_t *frag = ip6_ext_next_header_offset (ip6, chain.eh[i].offset);
	  if (ip6_frag_hdr_offset (frag) != 0)
	    return 0;
	}
    }

  return ip6_ext_next_header_offset (ip6, chain.eh[res].offset);
}

static_always_inline void
pppoeclient_try_update_tcp_mss (vnet_main_t *vnm, vlib_buffer_t *b, u32 sw_if_index)
{
  u8 *ppp = vlib_buffer_get_current (b);

  /* Need at least 2 bytes for PPP protocol field */
  if (PREDICT_FALSE (b->current_length < 2))
    return;

  /* The PPP protocol field sits right after the ethertype-stripped frame;
   * it is not guaranteed to be two-byte aligned after VLAN tag handling,
   * so avoid a direct u16 load. */
  u16 ppp_protocol = clib_net_to_host_u16 (clib_mem_unaligned (ppp, u16));

  if (ppp_protocol == PPP_PROTOCOL_ip4)
    {
      /* Need PPP proto (2) + IP4 header (20) minimum */
      if (PREDICT_FALSE (b->current_length < 2 + sizeof (ip4_header_t)))
	return;
      ip4_header_t *ip4 = (ip4_header_t *) (ppp + 2);
      /* Only the first fragment carries the TCP header — rewriting a
       * non-first fragment's payload (and its "checksum") is wrong. */
      if (ip4->protocol == IP_PROTOCOL_TCP && !ip4_is_fragment (ip4) &&
	  PREDICT_TRUE (ip4_header_bytes (ip4) >= sizeof (ip4_header_t)))
	{
	  /* Need PPP proto (2) + IP4 header + TCP header (20) minimum */
	  if (PREDICT_FALSE (b->current_length <
			     2 + ip4_header_bytes (ip4) + sizeof (tcp_header_t)))
	    return;
	  tcp_header_t *tcp = ip4_next_header (ip4);
	  /* The overwhelming majority of TCP packets are non-SYN: skip the
	   * cold interface-pool lookup for the mss limit until we know the
	   * packet can actually be clamped. */
	  if (tcp_syn (tcp))
	    {
	      u32 tcp_avail = b->current_length - 2 - ip4_header_bytes (ip4);
	      u16 max_mss = pppoeclient_get_tcp_mss_limit (vnm, sw_if_index, 0);
	      (void) pppoeclient_tcp_mss_fixup (tcp, max_mss, tcp_avail);
	    }
	}
    }
  else if (ppp_protocol == PPP_PROTOCOL_ip6)
    {
      /* Need PPP proto (2) + IP6 header (40) minimum */
      if (PREDICT_FALSE (b->current_length < 2 + sizeof (ip6_header_t)))
	return;
      ip6_header_t *ip6 = (ip6_header_t *) (ppp + 2);
      tcp_header_t *tcp = pppoeclient_ip6_find_tcp (b, ip6);
      if (tcp)
	{
	  u32 tcp_offset = (u8 *) tcp - (u8 *) vlib_buffer_get_current (b);
	  u32 tcp_avail = b->current_length > tcp_offset ? b->current_length - tcp_offset : 0;
	  /* ip6_ext_header_find() only bounds the extension-header chain, not
	   * the TCP header itself - require a full header before the fixup
	   * dereferences tcp_syn()/tcp_doff() (mirrors upstream mss_clamp). */
	  if (tcp_avail >= sizeof (tcp_header_t) && tcp_syn (tcp))
	    {
	      u16 max_mss = pppoeclient_get_tcp_mss_limit (vnm, sw_if_index, 1);
	      (void) pppoeclient_tcp_mss_fixup (tcp, max_mss, tcp_avail);
	    }
	}
    }
}

typedef struct
{
  u32 sw_if_index;
  u16 session_id;
  u16 rsv;
  u32 pppox_sw_if_index;
  u32 error;
} pppoeclient_session_rx_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_pppoeclient_session_rx_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  pppoeclient_session_rx_trace_t *t = va_arg (*args, pppoeclient_session_rx_trace_t *);

  s = format (s, "PPPoE session sw_if_index %u session_id %u error %u pppox_sw_if_index %u",
	      t->sw_if_index, t->session_id, t->error, t->pppox_sw_if_index);
  return s;
}
#endif /* CLIB_MARCH_VARIANT */

/* Shared helper to account per-pppox interface counters in local accumulators. */
static_always_inline void
pppoeclient_session_account (vnet_interface_main_t *im, vnet_interface_counter_type_t counter_type,
			     u32 thread_index, u32 *stats_sw_if_index, u32 *stats_n_packets,
			     u32 *stats_n_bytes, u32 pppox_sw_if_index, u32 bytes)
{
  if (*stats_n_packets && *stats_sw_if_index != pppox_sw_if_index)
    {
      vlib_increment_combined_counter (im->combined_sw_if_counters + counter_type, thread_index,
				       *stats_sw_if_index, *stats_n_packets, *stats_n_bytes);
      *stats_n_packets = 0;
      *stats_n_bytes = 0;
    }
  *stats_sw_if_index = pppox_sw_if_index;
  (*stats_n_packets)++;
  *stats_n_bytes += bytes;
}

static_always_inline void
pppoeclient_trim_buffer_chain (vlib_main_t *vm, vlib_buffer_t *b, u32 target_len)
{
  vlib_buffer_t *cur;
  u32 rem;

  if (PREDICT_TRUE (!(b->flags & VLIB_BUFFER_NEXT_PRESENT)))
    {
      b->current_length = (u16) target_len;
      return;
    }

  cur = b;
  rem = target_len;
  while (cur)
    {
      if (cur->current_length >= rem)
	{
	  cur->current_length = (u16) rem;
	  if (cur->flags & VLIB_BUFFER_NEXT_PRESENT)
	    {
	      u32 tail = cur->next_buffer;
	      cur->flags &= ~VLIB_BUFFER_NEXT_PRESENT;
	      cur->next_buffer = 0;
	      vlib_buffer_free_one (vm, tail);
	    }
	  if (cur == b)
	    {
	      b->flags &= ~VLIB_BUFFER_TOTAL_LENGTH_VALID;
	      b->total_length_not_including_first_buffer = 0;
	    }
	  else
	    {
	      b->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
	      b->total_length_not_including_first_buffer = target_len - b->current_length;
	    }
	  return;
	}
      rem -= cur->current_length;
      if (!(cur->flags & VLIB_BUFFER_NEXT_PRESENT))
	return;
      cur = vlib_get_buffer (vm, cur->next_buffer);
    }
}

/* Per-packet worker for pppoeclient_session_input.  Runs every session-data
 * packet through the same validation-lookup-rewrite pipeline so the x2 and
 * x1 loops below only need to differ in prefetch/enqueue bookkeeping. */
typedef struct
{
  u32 next;
  u32 error;
  pppoeclient_t *c;
  pppoe_header_t *pppoe;
  u32 rx_sw_if_index;
  u32 pppox_sw_if_index;
  u32 bytes;
  /* PPP control packet handed off to the main-thread pppox-input queue;
   * the caller must NOT enqueue this buffer to a next node. */
  u8 handoff;
  u8 forwarded;
} pppoeclient_session_input_result_t;

static_always_inline void
pppoeclient_session_input_one (vlib_main_t *vm, pppoeclient_main_t *pem, vlib_buffer_t *b,
			       pppoeclient_session_input_result_t *r)
{
  vnet_main_t *vnm = pem->vnet_main;
  ethernet_header_t *h;
  pppoe_header_t *pppoe = 0;
  u8 pppoe_hdr_valid = 0;
  u16 l2_hdr_len = sizeof (ethernet_header_t);
  pppoeclient_l2_tags_t rx_tags = { 0 };
  u8 have_rx_tags = 0;
  u32 rx_sw_if_index;
  u32 error = 0;
  u32 next = PPPOECLIENT_SESSION_INPUT_NEXT_DROP;
  u16 ppp_proto;
  u16 decl_len = 0;
  u32 avail_len;
  pppoeclient_result_t lookup;
  pppoeclient_t *c = 0;

  r->handoff = 0;
  r->forwarded = 0;
  r->pppox_sw_if_index = ~0;
  r->bytes = 0;

  rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];

  /* Ensure chained buffers have enough bytes in the first segment so that
   * advancing past L2 + PPPoE + 2-byte PPP protocol never violates
   * vlib_buffer_advance()'s VLIB_BUFFER_MIN_CHAIN_SEG_SIZE (128B) assert. */
  if (PREDICT_FALSE ((b->flags & VLIB_BUFFER_NEXT_PRESENT) &&
		     b->current_length < sizeof (ethernet_header_t) +
					   2 * sizeof (ethernet_vlan_header_t) + sizeof (*pppoe) +
					   sizeof (u16) + VLIB_BUFFER_MIN_CHAIN_SEG_SIZE))
    {
      if (vlib_buffer_chain_linearize (vm, b) == 0)
	{
	  error = PPPOECLIENT_ERROR_BAD_LENGTH;
	  goto out;
	}
    }

  l2_hdr_len = rx_sw_if_index < vec_len (pem->l2_encap_len_by_sw_if_index) ?
		 (u16) pem->l2_encap_len_by_sw_if_index[rx_sw_if_index] :
		 0;

  if (PREDICT_FALSE (l2_hdr_len == 0))
    {
      if (!pppoeclient_get_l2_info (b, &h, &pppoe, 0, &l2_hdr_len, &rx_tags))
	{
	  error = PPPOECLIENT_ERROR_BAD_VER_TYPE;
	  goto out;
	}
      have_rx_tags = 1;
    }
  else
    {
      h = vlib_buffer_get_current (b);
      pppoe = (pppoe_header_t *) ((u8 *) h + l2_hdr_len);
    }

  if (PREDICT_FALSE (b->current_length < l2_hdr_len + sizeof (*pppoe) + 2 ||
		     pppoe->ver_type != PPPOE_VER_TYPE))
    {
      error = PPPOECLIENT_ERROR_BAD_VER_TYPE;
      goto out;
    }
  pppoe_hdr_valid = 1;
  decl_len = clib_net_to_host_u16 (pppoe->length);
  avail_len = vlib_buffer_length_in_chain (vm, b);

  if (PREDICT_FALSE (decl_len > avail_len - l2_hdr_len - sizeof (*pppoe) ||
		     decl_len < sizeof (u16)))
    {
      error = PPPOECLIENT_ERROR_BAD_LENGTH;
      goto out;
    }

  ppp_proto = clib_net_to_host_u16 (clib_mem_unaligned (pppoe + 1, u16));

  if (pppoe->code != PPPOE_SESSION_DATA)
    {
      error = PPPOECLIENT_ERROR_BAD_CODE_IN_SESSION;
      goto out;
    }

  if (ppp_proto == PPP_PROTOCOL_ip4)
    {
      if (PREDICT_FALSE (decl_len < sizeof (u16) + sizeof (ip4_header_t)))
	{
	  error = PPPOECLIENT_ERROR_BAD_LENGTH;
	  goto out;
	}
    }
  else if (ppp_proto == PPP_PROTOCOL_ip6)
    {
      if (PREDICT_FALSE (decl_len < sizeof (u16) + sizeof (ip6_header_t)))
	{
	  error = PPPOECLIENT_ERROR_BAD_LENGTH;
	  goto out;
	}
    }

  pppoeclient_lookup_session_1 (&pem->session_table, rx_sw_if_index, h->src_address,
				clib_net_to_host_u16 (pppoe->session_id), &lookup);
  if (PREDICT_FALSE (lookup.fields.client_index == ~0))
    {
      error = PPPOECLIENT_ERROR_NO_SUCH_SESSION;
      goto out;
    }
  if (pool_is_free_index (pem->clients, lookup.fields.client_index))
    {
      error = PPPOECLIENT_ERROR_CLIENT_DELETED;
      goto out;
    }

  c = pool_elt_at_index (pem->clients, lookup.fields.client_index);
  if (PREDICT_FALSE (__atomic_load_n (&c->state, __ATOMIC_ACQUIRE) != PPPOE_CLIENT_SESSION))
    {
      error = PPPOECLIENT_ERROR_NO_SUCH_SESSION;
      goto out;
    }
  if (PREDICT_FALSE (clib_memcmp (h->dst_address,
				  ((const ethernet_header_t *) c->tx_l2_template)->src_address,
				  sizeof (h->dst_address)) != 0))
    {
      error = PPPOECLIENT_ERROR_NO_SUCH_SESSION;
      goto out;
    }
  if (PREDICT_FALSE (
	have_rx_tags && c->session_vlan.valid &&
	(rx_tags.n_tags != c->session_vlan.n_tags ||
	 (rx_tags.n_tags > 0 &&
	  (rx_tags.dot1ad != c->session_vlan.dot1ad ||
	   rx_tags.outer_vlan_id != c->session_vlan.outer_vlan_id ||
	   (rx_tags.n_tags > 1 && rx_tags.inner_vlan_id != c->session_vlan.inner_vlan_id))))))
    {
      error = PPPOECLIENT_ERROR_NO_SUCH_SESSION;
      goto out;
    }

  if (PREDICT_FALSE ((b->flags & VLIB_BUFFER_NEXT_PRESENT) &&
		     b->current_length < l2_hdr_len + sizeof (*pppoe) + sizeof (u16) +
					   VLIB_BUFFER_MIN_CHAIN_SEG_SIZE))
    {
      error = PPPOECLIENT_ERROR_BAD_LENGTH;
      goto out;
    }

  vlib_buffer_advance (b, l2_hdr_len + sizeof (*pppoe));
  pppoeclient_trim_buffer_chain (vm, b, decl_len);
  vnet_buffer (b)->sw_if_index[VLIB_RX] = c->pppox_sw_if_index;

  if (ppp_proto == PPP_PROTOCOL_ip4)
    {
      if (PREDICT_FALSE ((b->flags & VLIB_BUFFER_NEXT_PRESENT) &&
			 b->current_length < sizeof (u16) + VLIB_BUFFER_MIN_CHAIN_SEG_SIZE &&
			 vlib_buffer_chain_linearize (vm, b) == 0))
	{
	  error = PPPOECLIENT_ERROR_BAD_LENGTH;
	  goto out;
	}
      pppoeclient_try_update_tcp_mss (vnm, b, c->pppox_sw_if_index);
      vlib_buffer_advance (b, sizeof (u16));
      next = PPPOECLIENT_SESSION_INPUT_NEXT_IP4_INPUT;
      r->forwarded = 1;
      r->pppox_sw_if_index = c->pppox_sw_if_index;
      r->bytes = decl_len - sizeof (u16);
    }
  else if (ppp_proto == PPP_PROTOCOL_ip6)
    {
      if (PREDICT_FALSE ((b->flags & VLIB_BUFFER_NEXT_PRESENT) &&
			 b->current_length < sizeof (u16) + VLIB_BUFFER_MIN_CHAIN_SEG_SIZE &&
			 vlib_buffer_chain_linearize (vm, b) == 0))
	{
	  error = PPPOECLIENT_ERROR_BAD_LENGTH;
	  goto out;
	}
      pppoeclient_try_update_tcp_mss (vnm, b, c->pppox_sw_if_index);
      vlib_buffer_advance (b, sizeof (u16));
      next = PPPOECLIENT_SESSION_INPUT_NEXT_IP6_INPUT;
      r->forwarded = 1;
      r->pppox_sw_if_index = c->pppox_sw_if_index;
      r->bytes = decl_len - sizeof (u16);
    }
  else if (ppp_proto == PPP_PROTOCOL_lcp || ppp_proto == PPP_PROTOCOL_pap ||
	   ppp_proto == PPP_PROTOCOL_ipcp || ppp_proto == PPP_PROTOCOL_ipv6cp ||
	   ppp_proto == PPP_PROTOCOL_chap)
    {
      /* Set full PPP control frame length (across buffer chain) for pppox-input. */
      pppox_buffer (b)->len = decl_len;
      if (PREDICT_TRUE (pppox_main.input_fq_index != ~0))
	r->handoff = 1;
      else
	{
	  error = PPPOECLIENT_ERROR_HANDOFF_DROP;
	  next = PPPOECLIENT_SESSION_INPUT_NEXT_DROP;
	}
    }
  else if (ppp_proto >= 0x8000)
    {
      /* RFC 1661 Section 5.7: unknown PPP control protocols (>= 0x8000) are
       * handed off to pppox-input under a per-client 100 ms rate limit so LCP
       * can reply with a compliant Protocol-Reject without flooding thread 0. */
      u64 rl_win = (u64) (vlib_time_now (vm) * 10.0);
      u64 prev_win = __atomic_load_n (&c->ctrl_rl_window, __ATOMIC_RELAXED);
      u32 count;

      if (prev_win != rl_win)
	{
	  __atomic_store_n (&c->ctrl_rl_window, rl_win, __ATOMIC_RELAXED);
	  __atomic_store_n (&c->ctrl_rl_count, 1, __ATOMIC_RELAXED);
	  count = 1;
	}
      else
	{
	  count = __atomic_add_fetch (&c->ctrl_rl_count, 1, __ATOMIC_RELAXED);
	}

      if (count <= 16)
	{
	  pppox_buffer (b)->len = decl_len;
	  if (PREDICT_TRUE (pppox_main.input_fq_index != ~0))
	    r->handoff = 1;
	  else
	    {
	      error = PPPOECLIENT_ERROR_HANDOFF_DROP;
	      next = PPPOECLIENT_SESSION_INPUT_NEXT_DROP;
	    }
	}
      else
	{
	  error = PPPOECLIENT_ERROR_UNSUPPORTED_PPP_PROTOCOL;
	}
    }
  else
    {
      error = PPPOECLIENT_ERROR_UNSUPPORTED_PPP_PROTOCOL;
    }

out:
  r->next = next;
  r->error = error;
  r->c = c;
  r->pppoe = pppoe_hdr_valid ? pppoe : 0;
  r->rx_sw_if_index = rx_sw_if_index;
}

static_always_inline void
pppoeclient_session_input_trace (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
				 const pppoeclient_session_input_result_t *r)
{
  b->error = r->error ? node->errors[r->error] : 0;
  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
    {
      pppoeclient_session_rx_trace_t *tr = vlib_add_trace (vm, node, b, sizeof (*tr));
      tr->error = r->error;
      tr->sw_if_index = r->rx_sw_if_index;
      tr->session_id = r->pppoe ? clib_net_to_host_u16 (r->pppoe->session_id) : 0;
      tr->pppox_sw_if_index = r->c ? r->c->pppox_sw_if_index : ~0;
    }
}

VLIB_NODE_FN (pppoeclient_session_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vnet_interface_main_t *im = &pem->vnet_main->interface_main;
  u32 thread_index = vlib_get_thread_index ();
  u32 n_left_from, next_index, *from, *to_next;
  u32 session_pkts = from_frame->n_vectors;
  u32 stats_pppox_sw_if_index = ~0;
  u32 stats_n_packets = 0;
  u32 stats_n_bytes = 0;

  from = vlib_frame_vector_args (from_frame);
  n_left_from = from_frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from >= 4 && n_left_to_next >= 2)
	{
	  u32 bi0, bi1;
	  vlib_buffer_t *b0, *b1;
	  pppoeclient_session_input_result_t r0, r1;

	  /* Prefetch next iteration. */
	  {
	    vlib_buffer_t *p2, *p3;
	    p2 = vlib_get_buffer (vm, from[2]);
	    p3 = vlib_get_buffer (vm, from[3]);
	    vlib_prefetch_buffer_header (p2, LOAD);
	    vlib_prefetch_buffer_header (p3, LOAD);
	    CLIB_PREFETCH (p2->data, 2 * CLIB_CACHE_LINE_BYTES, LOAD);
	    CLIB_PREFETCH (p3->data, 2 * CLIB_CACHE_LINE_BYTES, LOAD);
	  }

	  bi0 = from[0];
	  bi1 = from[1];
	  from += 2;
	  n_left_from -= 2;

	  b0 = vlib_get_buffer (vm, bi0);
	  b1 = vlib_get_buffer (vm, bi1);

	  pppoeclient_session_input_one (vm, pem, b0, &r0);
	  pppoeclient_session_input_one (vm, pem, b1, &r1);

	  if (r0.forwarded)
	    pppoeclient_session_account (im, VNET_INTERFACE_COUNTER_RX, thread_index,
					 &stats_pppox_sw_if_index, &stats_n_packets, &stats_n_bytes,
					 r0.pppox_sw_if_index, r0.bytes);
	  if (r1.forwarded)
	    pppoeclient_session_account (im, VNET_INTERFACE_COUNTER_RX, thread_index,
					 &stats_pppox_sw_if_index, &stats_n_packets, &stats_n_bytes,
					 r1.pppox_sw_if_index, r1.bytes);

	  if (PREDICT_TRUE (!(r0.handoff || r1.handoff)))
	    {
	      to_next[0] = bi0;
	      to_next[1] = bi1;
	      to_next += 2;
	      n_left_to_next -= 2;

	      pppoeclient_session_input_trace (vm, node, b0, &r0);
	      pppoeclient_session_input_trace (vm, node, b1, &r1);

	      vlib_validate_buffer_enqueue_x2 (vm, node, next_index, to_next, n_left_to_next, bi0,
					       bi1, r0.next, r1.next);
	      continue;
	    }

	  /* Rare path: at least one PPP control packet.  Hand it to the main
	   * thread and enqueue the other buffer individually. */
	  {
	    if (r0.handoff)
	      {
		pppoeclient_session_input_trace (vm, node, b0, &r0);
		if (vlib_buffer_enqueue_to_single_thread (vm, node, pppox_main.input_fq_index, &bi0,
							  0, 1) == 0)
		  vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_HANDOFF_DROP,
					       1);
	      }
	    else
	      {
		to_next[0] = bi0;
		to_next += 1;
		n_left_to_next -= 1;
		pppoeclient_session_input_trace (vm, node, b0, &r0);
		vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
						 r0.next);
	      }
	    if (r1.handoff)
	      {
		pppoeclient_session_input_trace (vm, node, b1, &r1);
		if (vlib_buffer_enqueue_to_single_thread (vm, node, pppox_main.input_fq_index, &bi1,
							  0, 1) == 0)
		  vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_HANDOFF_DROP,
					       1);
	      }
	    else
	      {
		to_next[0] = bi1;
		to_next += 1;
		n_left_to_next -= 1;
		pppoeclient_session_input_trace (vm, node, b1, &r1);
		vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi1,
						 r1.next);
	      }
	  }
	}

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0;
	  vlib_buffer_t *b0;
	  pppoeclient_session_input_result_t r0;

	  bi0 = from[0];
	  from += 1;
	  n_left_from -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  pppoeclient_session_input_one (vm, pem, b0, &r0);

	  if (r0.forwarded)
	    pppoeclient_session_account (im, VNET_INTERFACE_COUNTER_RX, thread_index,
					 &stats_pppox_sw_if_index, &stats_n_packets, &stats_n_bytes,
					 r0.pppox_sw_if_index, r0.bytes);

	  if (PREDICT_FALSE (r0.handoff))
	    {
	      pppoeclient_session_input_trace (vm, node, b0, &r0);
	      if (vlib_buffer_enqueue_to_single_thread (vm, node, pppox_main.input_fq_index, &bi0,
							0, 1) == 0)
		vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_HANDOFF_DROP,
					     1);
	      continue;
	    }

	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;
	  pppoeclient_session_input_trace (vm, node, b0, &r0);

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					   r0.next);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (stats_n_packets)
    vlib_increment_combined_counter (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
				     thread_index, stats_pppox_sw_if_index, stats_n_packets,
				     stats_n_bytes);

  vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_SESSION_PKT_RCVED,
			       session_pkts);

  return from_frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (pppoeclient_session_input_node) = {
  .name = "pppoeclient-session-input",
  .flags = VLIB_NODE_FLAG_ALLOW_LAZY_NEXT_NODES,
  .vector_size = sizeof (u32),
  .n_errors = PPPOECLIENT_N_ERROR,
  .error_strings = pppoeclient_error_strings,
  .n_next_nodes = PPPOECLIENT_SESSION_INPUT_N_NEXT,
  .next_nodes = {
#define _(s, n) [PPPOECLIENT_SESSION_INPUT_NEXT_##s] = n,
    foreach_pppoeclient_session_input_next
#undef _
  },
  .format_trace = format_pppoeclient_session_rx_trace,
};
#endif /* CLIB_MARCH_VARIANT */

typedef struct
{
  u32 sw_if_index;
  u16 session_id;
  u16 rsv;
  u32 pppox_sw_if_index;
  u32 error;
} pppoeclient_session_tx_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_pppoeclient_session_tx_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  pppoeclient_session_tx_trace_t *t = va_arg (*args, pppoeclient_session_tx_trace_t *);

  s = format (s, "PPPoE session sw_if_index %u session_id %u pppox_sw_if_index %u error %u",
	      t->sw_if_index, t->session_id, t->pppox_sw_if_index, t->error);
  return s;
}
#endif /* CLIB_MARCH_VARIANT */

/* Per-packet worker for pppoeclient_session_output.  Applies the same
 * link-up checks, pppoe/L2 header push and next-node selection regardless
 * of whether the dual-packet or single-packet loop drives it.  The result
 * struct carries the counter-increment bit (forwarded) so callers can fold
 * it into session_out_pkts without re-inspecting the client pointer. */
typedef struct
{
  u32 next;
  u32 error;
  pppoeclient_t *c;
  u32 pppox_sw_if_index;
  u32 bytes;
  u8 forwarded;
} pppoeclient_session_output_result_t;

static_always_inline void
pppoeclient_session_output_one (vlib_main_t *vm, pppoeclient_main_t *pem, vlib_buffer_t *b,
				pppoeclient_session_output_result_t *r)
{
  vnet_main_t *vnm = pem->vnet_main;
  vnet_hw_interface_t *hw;
  vnet_sw_interface_t *sup_sw, *sw;
  pppoe_header_t *pppoe;
  u8 src_mac[6];
  u32 ppp_len = 0;
  u32 error = 0;
  u32 next = PPPOECLIENT_SESSION_OUTPUT_NEXT_DROP;
  u32 pppox_sw_if_index;
  pppoeclient_t *c;
  u8 forwarded = 0;

  pppox_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_TX];
  c = pppoeclient_get_client_by_pppox_sw_if_index (pem, pppox_sw_if_index, 0);
  if (c == 0)
    {
      error = PPPOECLIENT_ERROR_CLIENT_DELETED;
      goto out;
    }

  if (PREDICT_FALSE (__atomic_load_n (&c->state, __ATOMIC_ACQUIRE) != PPPOE_CLIENT_SESSION ||
		     c->session_id == 0))
    {
      error = PPPOECLIENT_ERROR_LINK_DOWN;
      goto out;
    }

  /* The client caches hw_if_index/sup_sw_if_index at creation, so use direct
   * pool lookups instead of vnet_get_sup_* walking the interface chain. */
  hw = vnet_get_hw_interface (vnm, c->hw_if_index);
  sup_sw = vnet_get_sw_interface (vnm, c->sup_sw_if_index);
  sw = vnet_get_sw_interface (vnm, c->sw_if_index);

  if ((hw->flags & VNET_HW_INTERFACE_FLAG_LINK_UP) == 0 ||
      (sup_sw->flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) == 0 ||
      (sw->flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) == 0)
    {
      error = PPPOECLIENT_ERROR_LINK_DOWN;
      goto out;
    }

  ppp_len = vlib_buffer_length_in_chain (vm, b);
  {
    u32 max_l3_mtu = __atomic_load_n (&c->effective_tx_mtu, __ATOMIC_ACQUIRE);
    u32 session_cap = __atomic_load_n (&c->session_max_payload, __ATOMIC_ACQUIRE);
    u32 link_mtu = 0;
    u32 carrier_max = PPPOECLIENT_MTU_DEFAULT;
    vnet_sw_interface_t *pppox_sw = vnet_get_sw_interface (vnm, pppox_sw_if_index);

    if (hw->max_frame_size > hw->frame_overhead)
      link_mtu = hw->max_frame_size - hw->frame_overhead;
    if (sup_sw->mtu[VNET_MTU_L3] > 0)
      link_mtu =
	link_mtu ? clib_min (link_mtu, sup_sw->mtu[VNET_MTU_L3]) : sup_sw->mtu[VNET_MTU_L3];
    if (sw->mtu[VNET_MTU_L3] > 0)
      link_mtu = link_mtu ? clib_min (link_mtu, sw->mtu[VNET_MTU_L3]) : sw->mtu[VNET_MTU_L3];
    if (link_mtu > 0)
      carrier_max = (link_mtu >= PPP_MIN_MRU + 8) ? clib_min (link_mtu - 8, (u32) 0xffffU) : 0;

    if (PREDICT_FALSE (carrier_max < PPP_MIN_MRU))
      {
	error = PPPOECLIENT_ERROR_BAD_LENGTH;
	goto out;
      }

    if (PREDICT_FALSE (session_cap == 0))
      session_cap = PPPOECLIENT_MTU_DEFAULT;
    if (PREDICT_FALSE (max_l3_mtu == 0))
      max_l3_mtu = session_cap;
    else if (session_cap < max_l3_mtu)
      max_l3_mtu = session_cap;
    if (carrier_max < max_l3_mtu)
      max_l3_mtu = carrier_max;
    if (pppox_sw && pppox_sw->mtu[VNET_MTU_L3] > 0 && pppox_sw->mtu[VNET_MTU_L3] < max_l3_mtu)
      max_l3_mtu = pppox_sw->mtu[VNET_MTU_L3];

    if (PREDICT_FALSE (max_l3_mtu < PPP_MIN_MRU || ppp_len < sizeof (u16) ||
		       ppp_len > max_l3_mtu + sizeof (u16) || ppp_len > 0xffff))
      {
	error = PPPOECLIENT_ERROR_BAD_LENGTH;
	goto out;
      }
  }

  if (PREDICT_FALSE (b->flags & VNET_BUFFER_F_OFFLOAD))
    vnet_calc_checksums_inline (vm, b, b->flags & VNET_BUFFER_F_IS_IP4,
				b->flags & VNET_BUFFER_F_IS_IP6);

  pppoeclient_try_update_tcp_mss (vnm, b, c->pppox_sw_if_index);
  vlib_buffer_advance (b, -sizeof (pppoe_header_t));

  pppoe = vlib_buffer_get_current (b);
  pppoe->ver_type = PPPOE_VER_TYPE;
  pppoe->code = PPPOE_SESSION_DATA;
  pppoe->session_id = clib_host_to_net_u16 (c->session_id);
  pppoe->length = clib_host_to_net_u16 ((u16) ppp_len);

  {
    u8 tx_l2_len = __atomic_load_n (&c->tx_l2_len, __ATOMIC_ACQUIRE);
    if (PREDICT_TRUE (tx_l2_len != 0))
      {
	/* Copy the precomputed L2 template and refresh the source MAC so a
	 * runtime MAC change still takes effect without rebuilding it. */
	vlib_buffer_advance (b, -(word) tx_l2_len);
	u8 *l2 = vlib_buffer_get_current (b);
	clib_memcpy (l2, c->tx_l2_template, tx_l2_len);
	clib_memcpy (l2 + 6, hw->hw_address, 6);
      }
    else
      {
	/* Defensive fallback for a client whose template was never built. */
	clib_memcpy (src_mac, hw->hw_address, 6);
	pppoeclient_push_client_l2_header (vnm, c, b, ETHERNET_TYPE_PPPOE_SESSION, src_mac,
					   c->ac_mac_address);
      }
  }

  next = c->hw_output_next_index;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = c->sw_if_index;
  forwarded = 1;

out:
  r->next = next;
  r->error = error;
  r->c = c;
  r->pppox_sw_if_index = pppox_sw_if_index;
  r->bytes = ppp_len >= sizeof (u16) ? ppp_len - sizeof (u16) : 0;
  r->forwarded = forwarded;
}

static_always_inline void
pppoeclient_session_output_trace (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
				  const pppoeclient_session_output_result_t *r)
{
  b->error = r->error ? node->errors[r->error] : 0;
  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
    {
      pppoeclient_session_tx_trace_t *tr = vlib_add_trace (vm, node, b, sizeof (*tr));
      tr->sw_if_index = r->c ? r->c->sw_if_index : ~0;
      tr->session_id = r->c ? r->c->session_id : 0;
      tr->pppox_sw_if_index = r->pppox_sw_if_index;
      tr->error = r->error;
    }
}

VLIB_NODE_FN (pppoeclient_session_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vnet_interface_main_t *im = &pem->vnet_main->interface_main;
  u32 thread_index = vlib_get_thread_index ();
  u32 n_left_from, next_index, *from, *to_next;
  u32 session_out_pkts = 0;
  u32 stats_pppox_sw_if_index = ~0;
  u32 stats_n_packets = 0;
  u32 stats_n_bytes = 0;

  from = vlib_frame_vector_args (from_frame);
  n_left_from = from_frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from >= 4 && n_left_to_next >= 2)
	{
	  u32 bi0, bi1;
	  vlib_buffer_t *b0, *b1;
	  pppoeclient_session_output_result_t r0, r1;

	  /* Prefetch next iteration. */
	  {
	    vlib_buffer_t *p2, *p3;
	    p2 = vlib_get_buffer (vm, from[2]);
	    p3 = vlib_get_buffer (vm, from[3]);
	    vlib_prefetch_buffer_header (p2, LOAD);
	    vlib_prefetch_buffer_header (p3, LOAD);
	    CLIB_PREFETCH (p2->data, 2 * CLIB_CACHE_LINE_BYTES, LOAD);
	    CLIB_PREFETCH (p3->data, 2 * CLIB_CACHE_LINE_BYTES, LOAD);
	  }

	  bi0 = from[0];
	  bi1 = from[1];
	  to_next[0] = bi0;
	  to_next[1] = bi1;
	  from += 2;
	  to_next += 2;
	  n_left_to_next -= 2;
	  n_left_from -= 2;

	  b0 = vlib_get_buffer (vm, bi0);
	  b1 = vlib_get_buffer (vm, bi1);

	  pppoeclient_session_output_one (vm, pem, b0, &r0);
	  pppoeclient_session_output_one (vm, pem, b1, &r1);

	  session_out_pkts += r0.forwarded + r1.forwarded;

	  if (r0.forwarded)
	    pppoeclient_session_account (im, VNET_INTERFACE_COUNTER_TX, thread_index,
					 &stats_pppox_sw_if_index, &stats_n_packets, &stats_n_bytes,
					 r0.pppox_sw_if_index, r0.bytes);
	  if (r1.forwarded)
	    pppoeclient_session_account (im, VNET_INTERFACE_COUNTER_TX, thread_index,
					 &stats_pppox_sw_if_index, &stats_n_packets, &stats_n_bytes,
					 r1.pppox_sw_if_index, r1.bytes);

	  pppoeclient_session_output_trace (vm, node, b0, &r0);
	  pppoeclient_session_output_trace (vm, node, b1, &r1);

	  vlib_validate_buffer_enqueue_x2 (vm, node, next_index, to_next, n_left_to_next, bi0, bi1,
					   r0.next, r1.next);
	}

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0;
	  vlib_buffer_t *b0;
	  pppoeclient_session_output_result_t r0;

	  bi0 = from[0];
	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  pppoeclient_session_output_one (vm, pem, b0, &r0);
	  session_out_pkts += r0.forwarded;
	  if (r0.forwarded)
	    pppoeclient_session_account (im, VNET_INTERFACE_COUNTER_TX, thread_index,
					 &stats_pppox_sw_if_index, &stats_n_packets, &stats_n_bytes,
					 r0.pppox_sw_if_index, r0.bytes);
	  pppoeclient_session_output_trace (vm, node, b0, &r0);

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					   r0.next);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (stats_n_packets)
    vlib_increment_combined_counter (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_TX,
				     thread_index, stats_pppox_sw_if_index, stats_n_packets,
				     stats_n_bytes);

  vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_SESSION_OUTPUT_PKTS,
			       session_out_pkts);

  return from_frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (pppoeclient_session_output_node) = {
  .name = "pppoeclient-session-output",
  .vector_size = sizeof (u32),
  .n_errors = PPPOECLIENT_N_ERROR,
  .error_strings = pppoeclient_error_strings,
  .n_next_nodes = PPPOECLIENT_SESSION_OUTPUT_N_NEXT,
  .next_nodes = {
#define _(s, n) [PPPOECLIENT_SESSION_OUTPUT_NEXT_##s] = n,
    foreach_pppoeclient_session_output_next
#undef _
  },
  .format_trace = format_pppoeclient_session_tx_trace,
};
#endif /* CLIB_MARCH_VARIANT */

/* DISPATCH FEATURE NODE
 * This node runs on the "device-input" feature arc, before "ethernet-input".
 * It inspects the Ethertype: if PPPoE Discovery (0x8863) or Session (0x8864),
 * it advances past the Ethernet/VLAN header and dispatches to the appropriate
 * pppoeclient input node. Otherwise, it passes through to the next feature
 * in the device-input arc.
 * This avoids the Ethertype registration conflict with the pppoe plugin. */

#define foreach_pppoeclient_dispatch_next                                                          \
  _ (DROP, "error-drop")                                                                           \
  _ (DISCOVERY_INPUT, "pppoeclient-discovery-input")                                               \
  _ (SESSION_INPUT, "pppoeclient-session-input")

typedef enum
{
#define _(s, n) PPPOECLIENT_DISPATCH_NEXT_##s,
  foreach_pppoeclient_dispatch_next
#undef _
    PPPOECLIENT_DISPATCH_N_NEXT,
} pppoeclient_dispatch_next_t;

typedef struct
{
  u32 next_index;
  u32 sw_if_index;
  u16 ethertype;
} pppoeclient_dispatch_trace_t;

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_pppoeclient_dispatch_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  pppoeclient_dispatch_trace_t *t = va_arg (*args, pppoeclient_dispatch_trace_t *);
  s = format (s, "pppoeclient-dispatch: sw_if_index %u ethertype 0x%04x next %u", t->sw_if_index,
	      t->ethertype, t->next_index);
  return s;
}
#endif /* CLIB_MARCH_VARIANT */

static_always_inline void
pppoeclient_dispatch_trace_one (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
				u32 next, u16 ethertype)
{
  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
    {
      pppoeclient_dispatch_trace_t *tr = vlib_add_trace (vm, node, b, sizeof (*tr));
      tr->next_index = next;
      tr->sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
      tr->ethertype = ethertype;
    }
}

/* Map an ingress PPPoE frame on a physical port to the configured access
 * sw_if_index.  The device-input feature runs on the physical port, before
 * ethernet-input demultiplexes tagged frames to sub-interfaces, so the
 * frame's tag stack is matched against each client's stored sub-interface
 * classification.  Returns ~0 when no client owns the frame, in which case
 * the caller must pass it along the feature arc (e.g. to the pppoe plugin's
 * ethertype handler) instead of consuming it. */
static_always_inline u32
pppoeclient_resolve_access_sw_if_index (pppoeclient_main_t *pem, u32 sup_sw_if_index,
					const pppoeclient_l2_tags_t *tags)
{
  u32 *indices;
  u32 best = ~0;
  u32 best_score = 0;
  u32 i;

  if (PREDICT_TRUE (pem->dispatch_table_initialized))
    {
      clib_bihash_kv_8_8_t kv;

      kv.key = pppoeclient_make_dispatch_key (sup_sw_if_index, tags->n_tags, tags->dot1ad,
					      tags->outer_vlan_id, tags->inner_vlan_id);
      kv.value = ~0ULL;
      clib_bihash_search_inline_8_8 (&pem->dispatch_table, &kv);
      if (kv.value != ~0ULL)
	return (u32) kv.value;
    }

  if (sup_sw_if_index >= vec_len (pem->wildcard_client_indices_by_sup_sw_if_index))
    return ~0;

  indices = pem->wildcard_client_indices_by_sup_sw_if_index[sup_sw_if_index];
  for (i = 0; i < vec_len (indices); i++)
    {
      pppoeclient_t *c;
      u32 score;

      if (pool_is_free_index (pem->clients, indices[i]))
	continue;
      c = pool_elt_at_index (pem->clients, indices[i]);
      if (c->vlan_match.default_sub)
	{
	  if (tags->n_tags == 0)
	    continue;
	  score = 1;
	}
      else
	{
	  if (c->vlan_match.exact_match)
	    {
	      if (tags->n_tags != c->vlan_match.n_tags)
		continue;
	    }
	  else
	    {
	      if (tags->n_tags < c->vlan_match.n_tags)
		continue;
	    }

	  if (c->vlan_match.n_tags > 0)
	    {
	      if (c->vlan_match.dot1ad != tags->dot1ad)
		continue;
	      if (!c->vlan_match.outer_any && c->vlan_match.outer_vlan_id != tags->outer_vlan_id)
		continue;
	    }
	  if (c->vlan_match.n_tags > 1 && !c->vlan_match.inner_any &&
	      c->vlan_match.inner_vlan_id != tags->inner_vlan_id)
	    continue;

	  /* Prefer the most specific sub-interface match over default_sub. */
	  score = 2;
	  if (c->vlan_match.exact_match)
	    score += 1;
	  if (c->vlan_match.n_tags > 0 && !c->vlan_match.outer_any)
	    score += 2;
	  if (c->vlan_match.n_tags > 1 && !c->vlan_match.inner_any)
	    score += 2;
	}

      if (score > best_score)
	{
	  best_score = score;
	  best = c->sw_if_index;
	}
    }

  return best;
}

/* Classify one PPPoE frame.  Discovery packets are handed off to the
 * main thread (via pem->discovery_fq_index) so every control-plane state
 * transition runs there; session frames continue on the worker data path.
 * Returns 1 when the buffer was handed off (caller must NOT enqueue it to a
 * next node), 0 otherwise with *next set. */
static_always_inline u8
pppoeclient_dispatch_one (vlib_main_t *vm, vlib_node_runtime_t *node, u32 bi, u32 *next,
			  u16 *ethertype_out)
{
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  u16 ethertype = 0;
  u16 l2_hdr_len = sizeof (ethernet_header_t);
  pppoeclient_l2_tags_t tags = { 0 };
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 sup_sw_if_index;
  u32 access_sw_if_index;

  (void) pppoeclient_get_l2_info (b, 0, 0, &ethertype, &l2_hdr_len, &tags);
  *ethertype_out = ethertype;

  if (ethertype != ETHERNET_TYPE_PPPOE_DISCOVERY && ethertype != ETHERNET_TYPE_PPPOE_SESSION)
    {
      vnet_feature_next (next, b);
      return 0;
    }

  sup_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  access_sw_if_index = pppoeclient_resolve_access_sw_if_index (pem, sup_sw_if_index, &tags);
  if (access_sw_if_index == ~0)
    {
      /* No configured pppoeclient owns this (port, tag stack): pass the frame
       * along device-input to ethernet-input so other VLAN sub-interfaces or
       * the official pppoe plugin ethertype handlers still receive it. */
      vnet_feature_next (next, b);
      return 0;
    }

  /* Save L2 header offset while current_data still points at the Ethernet
   * header, and set the configured access interface for downstream lookups. */
  vnet_buffer (b)->l2_hdr_offset = b->current_data;
  b->flags |= VNET_BUFFER_F_L2_HDR_OFFSET_VALID;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = access_sw_if_index;

  if (ethertype == ETHERNET_TYPE_PPPOE_DISCOVERY)
    {
      if (PREDICT_FALSE ((b->flags & VLIB_BUFFER_NEXT_PRESENT) &&
			 b->current_length <
			   l2_hdr_len + sizeof (pppoe_header_t) + VLIB_BUFFER_MIN_CHAIN_SEG_SIZE))
	{
	  if (vlib_buffer_chain_linearize (vm, b) == 0)
	    {
	      vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_BAD_LENGTH, 1);
	      *next = PPPOECLIENT_DISPATCH_NEXT_DROP;
	      return 0;
	    }
	}
      vlib_buffer_advance (b, l2_hdr_len);
      if (pem->discovery_fq_index != ~0)
	{
	  pppoeclient_dispatch_trace_one (vm, node, b, PPPOECLIENT_DISPATCH_NEXT_DISCOVERY_INPUT,
					  ethertype);
	  if (vlib_buffer_enqueue_to_single_thread (vm, node, pem->discovery_fq_index, &bi, 0, 1) ==
	      0)
	    vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_HANDOFF_DROP, 1);
	  return 1;
	}
      /* Handoff queue unavailable: processing discovery on a worker would
       * violate the main-thread-only control-plane invariant, so drop the
       * frame (and account for it) instead of falling back. */
      vlib_node_increment_counter (vm, node->node_index, PPPOECLIENT_ERROR_HANDOFF_DROP, 1);
      *next = PPPOECLIENT_DISPATCH_NEXT_DROP;
    }
  else
    {
      /* Leave the buffer at the ethernet header: session-input derives the
       * PPPoE header position from the cached per-interface encap length,
       * avoiding a second L2 parse + reset per packet. */
      *next = PPPOECLIENT_DISPATCH_NEXT_SESSION_INPUT;
    }

  return 0;
}

VLIB_NODE_FN (pppoeclient_dispatch_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame)
{
  u32 n_left_from, *from, *to_next;
  u32 next_index;

  from = vlib_frame_vector_args (from_frame);
  n_left_from = from_frame->n_vectors;
  next_index = node->cached_next_index;

  while (n_left_from > 0)
    {
      u32 n_left_to_next;
      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      /* Process two buffers per iteration with a two-ahead prefetch,
       * mirroring pppoeclient-session-input on the same device-input path.
       * Discovery buffers may be handed off to the main thread inside
       * pppoeclient_dispatch_one(), so the mixed case enqueues only the
       * buffers that were not handed off. */
      while (n_left_from >= 4 && n_left_to_next >= 2)
	{
	  u32 bi0, bi1;
	  vlib_buffer_t *b0, *b1;
	  u32 next0 = PPPOECLIENT_DISPATCH_NEXT_DROP;
	  u32 next1 = PPPOECLIENT_DISPATCH_NEXT_DROP;
	  u16 ethertype0 = 0, ethertype1 = 0;
	  u8 handoff0, handoff1;

	  /* Prefetch next iteration. */
	  {
	    vlib_buffer_t *p2, *p3;

	    p2 = vlib_get_buffer (vm, from[2]);
	    p3 = vlib_get_buffer (vm, from[3]);
	    vlib_prefetch_buffer_header (p2, LOAD);
	    vlib_prefetch_buffer_header (p3, LOAD);
	    CLIB_PREFETCH (p2->data, 2 * CLIB_CACHE_LINE_BYTES, LOAD);
	    CLIB_PREFETCH (p3->data, 2 * CLIB_CACHE_LINE_BYTES, LOAD);
	  }

	  bi0 = from[0];
	  bi1 = from[1];
	  from += 2;
	  n_left_from -= 2;

	  b0 = vlib_get_buffer (vm, bi0);
	  b1 = vlib_get_buffer (vm, bi1);

	  handoff0 = pppoeclient_dispatch_one (vm, node, bi0, &next0, &ethertype0);
	  handoff1 = pppoeclient_dispatch_one (vm, node, bi1, &next1, &ethertype1);

	  if (!handoff0 && !handoff1)
	    {
	      to_next[0] = bi0;
	      to_next[1] = bi1;
	      to_next += 2;
	      n_left_to_next -= 2;

	      pppoeclient_dispatch_trace_one (vm, node, b0, next0, ethertype0);
	      pppoeclient_dispatch_trace_one (vm, node, b1, next1, ethertype1);

	      vlib_validate_buffer_enqueue_x2 (vm, node, next_index, to_next, n_left_to_next, bi0,
					       bi1, next0, next1);
	      continue;
	    }

	  if (!handoff0)
	    {
	      to_next[0] = bi0;
	      to_next += 1;
	      n_left_to_next -= 1;
	      pppoeclient_dispatch_trace_one (vm, node, b0, next0, ethertype0);
	      vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					       next0);
	    }
	  if (!handoff1)
	    {
	      to_next[0] = bi1;
	      to_next += 1;
	      n_left_to_next -= 1;
	      pppoeclient_dispatch_trace_one (vm, node, b1, next1, ethertype1);
	      vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi1,
					       next1);
	    }
	}

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0 = from[0];
	  u32 next0 = PPPOECLIENT_DISPATCH_NEXT_DROP;
	  u16 ethertype0 = 0;
	  vlib_buffer_t *b0;

	  from += 1;
	  n_left_from -= 1;

	  b0 = vlib_get_buffer (vm, bi0);

	  if (pppoeclient_dispatch_one (vm, node, bi0, &next0, &ethertype0))
	    {
	      /* Buffer ownership moved to the main thread. */
	      continue;
	    }

	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;

	  pppoeclient_dispatch_trace_one (vm, node, b0, next0, ethertype0);

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					   next0);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  return from_frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (pppoeclient_dispatch_node) = {
  .name = "pppoeclient-dispatch",
  .vector_size = sizeof (u32),
  .n_errors = PPPOECLIENT_N_ERROR,
  .error_strings = pppoeclient_error_strings,
  .n_next_nodes = PPPOECLIENT_DISPATCH_N_NEXT,
  .next_nodes = {
#define _(s, n) [PPPOECLIENT_DISPATCH_NEXT_##s] = n,
    foreach_pppoeclient_dispatch_next
#undef _
  },
  .format_trace = format_pppoeclient_dispatch_trace,
};

/* Register pppoeclient-dispatch on device-input before ethernet-input so
 * pppoeclient avoids conflicting with the official pppoe plugin's global
 * 0x8863/0x8864 ethertype registrations.  Ordering after pppoe-input allows
 * coexistence across separate physical ports; enabling the official pppoe
 * server device-input feature and pppoeclient on the same physical parent
 * port (even on different VLAN sub-interfaces) is mutually exclusive because
 * device-input runs on the physical port and pppoe-input runs first. */
VNET_FEATURE_INIT (pppoeclient_dispatch_feat, static) = {
  .arc_name = "device-input",
  .node_name = "pppoeclient-dispatch",
  .runs_after = VNET_FEATURES ("pppoe-input"),
  .runs_before = VNET_FEATURES ("ethernet-input"),
};
#endif /* CLIB_MARCH_VARIANT */
