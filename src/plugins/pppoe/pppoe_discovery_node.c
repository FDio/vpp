/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 * Copyright (c) 2026 Jiajun Liang.
 */

/* discovery.c: single PPPoE discovery/control-plane input node.
 *
 * All slow-path PPPoE frames - client discovery, AC discovery, and AC
 * session-control frames - are handed to this node on the main thread by
 * pppoe-input.  The ingress interface and the PPPoE code select the branch:
 *
 *   - frames received on the AC control-plane interface are replies coming
 *     from pppd: look up the subscriber MAC in the link table and send the
 *     frame back out of the subscriber interface;
 *   - frames received on a configured client interface are PADO/PADS/PADT
 *     discovery packets for the client FSM;
 *   - every other frame is an AC subscriber request: learn the subscriber
 *     MAC and punt the raw frame to the control-plane interface.
 *
 * Client discovery packets go through the shared TLV walker
 * (parse_pppoe_packet) in the client FSM; the AC role deliberately punts
 * subscriber discovery/control frames verbatim, because pppd owns server
 * discovery parsing.
 */

#include <vlib/vlib.h>
#include <vppinfra/vec.h>
#include <vnet/vnet.h>
#include <vnet/interface.h>
#include <ppp/packet.h>
#include <pppoe/pppoe.h>
#include <pppoe/pppoe_client.h>
#include <pppoe/pppoe_client_internal.h>

#define foreach_pppoe_discovery_next                                                               \
  _ (DROP, "error-drop")                                                                           \
  _ (INTERFACE, "interface-output")

typedef enum
{
#define _(s, n) PPPOE_DISCOVERY_NEXT_##s,
  foreach_pppoe_discovery_next
#undef _
    PPPOE_DISCOVERY_N_NEXT,
} pppoe_discovery_next_t;

/* Error ids returned by the client discovery parser live in their own
 * namespace; offset them so both roles share this node's error vector. */
#define PPPOE_DISCOVERY_CLIENT_ERROR(e) (PPPOE_N_ERROR + (e))

typedef struct
{
  u32 sw_if_index;
  u32 host_uniq;
  u32 next_index;
  u32 error;
  u16 session_id;
  u8 packet_code;
  u8 is_client;
} pppoe_discovery_trace_t;

#ifndef CLIB_MARCH_VARIANT
static char *pppoe_discovery_error_strings[] = {
#define pppoe_error(n, s) s,
#include <pppoe/pppoe_error.def>
#undef pppoe_error
#define pppoeclient_error(n, s) s,
#include <pppoe/pppoe_client_error.def>
#undef pppoeclient_error
  NULL
};

static u8 *
format_pppoe_discovery_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  pppoe_discovery_trace_t *t = va_arg (*args, pppoe_discovery_trace_t *);

  s = format (s,
	      "PPPoE discovery %s sw_if_index %u code 0x%02x session_id %u host_uniq %u "
	      "next %d error %u",
	      t->is_client ? "client" : "ac", t->sw_if_index, t->packet_code, t->session_id,
	      t->host_uniq, t->next_index, t->error);
  return s;
}
#endif /* CLIB_MARCH_VARIANT */

static_always_inline u32
pppoe_discovery_trace_extract_host_uniq (const pppoe_header_t *pppoe, u32 buf_len)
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
pppoe_discovery_copy_buffer_chain (vlib_main_t *vm, vlib_buffer_t *b, u8 *dst, u32 len)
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

static_always_inline ethernet_header_t *
pppoe_discovery_eth_header (vlib_buffer_t *b)
{
  if (PREDICT_FALSE (!(b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID)))
    return 0;
  return (ethernet_header_t *) (b->data + vnet_buffer (b)->l2_hdr_offset);
}

/* AC control-plane interface: a frame coming back from pppd is addressed to
 * the subscriber MAC.  Resolve the subscriber interface from the link table
 * and refresh the source MAC with the interface it leaves through. */
static_always_inline u32
pppoe_discovery_ac_reply (vlib_main_t *vm, vlib_buffer_t *b, pppoe_main_t *pem, vnet_main_t *vnm)
{
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;
  pppoe_entry_key_t key;
  pppoe_entry_result_t result;
  ethernet_header_t *h;
  u32 bucket, tx_sw_if_index;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si;

  cached_key.raw = ~0;
  cached_result.raw = ~0;

  pppoe_buffer_rewind_l2 (b);
  h = vlib_buffer_get_current (b);

  pppoe_lookup_1 (&pem->link_table, &cached_key, &cached_result, h->dst_address, 0, &key, &bucket,
		  &result);
  tx_sw_if_index = result.fields.sw_if_index;
  if (PREDICT_FALSE (tx_sw_if_index == ~0))
    return PPPOE_ERROR_NO_SUCH_SESSION;

  vnet_buffer (b)->sw_if_index[VLIB_TX] = tx_sw_if_index;

  si = vnet_get_sw_interface (vnm, tx_sw_if_index);
  if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    si = vnet_get_sw_interface (vnm, si->sup_sw_if_index);
  hi = vnet_get_hw_interface (vnm, si->hw_if_index);
  clib_memcpy_fast (vlib_buffer_get_current (b) + 6, hi->hw_address, 6);

  (void) vm;
  return 0;
}

/* AC subscriber request: learn the source MAC (the API needs it to create a
 * session) and punt the raw Ethernet frame to pppd. */
static_always_inline u32
pppoe_discovery_ac_request (vlib_buffer_t *b, pppoe_main_t *pem, u32 rx_sw_if_index)
{
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;
  pppoe_entry_key_t key;
  pppoe_entry_result_t result;
  ethernet_header_t *h;
  u32 bucket;

  pppoe_buffer_rewind_l2 (b);
  h = vlib_buffer_get_current (b);

  cached_key.raw = ~0;
  cached_result.raw = ~0;
  pppoe_lookup_1 (&pem->link_table, &cached_key, &cached_result, h->src_address, 0, &key, &bucket,
		  &result);
  pppoe_learn_process (&pem->link_table, rx_sw_if_index, &key, &cached_key, &bucket, &result);

  /* No control-plane interface configured: the client MAC is still learned
   * above (session creation by API needs it), but there is nowhere to punt
   * the frame. */
  if (PREDICT_FALSE (pem->cp_if_index == ~0))
    return PPPOE_ERROR_NO_CP_INTERFACE;

  vnet_buffer (b)->sw_if_index[VLIB_TX] = pem->cp_if_index;
  return 0;
}

VLIB_NODE_FN (pppoe_discovery_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoeclient_main_t *pcm = &pppoeclient_main;
  vnet_main_t *vnm = pem->vnet_main;
  vnet_interface_main_t *im = &vnm->interface_main;
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  u32 stats_sw_if_index = node->runtime_data[0];
  u32 stats_n_packets = 0;
  u32 stats_n_bytes = 0;
  u32 control_pkts = 0;
  u32 pkts_decapsulated = 0;
  u32 n_left_from, next_index, *from, *to_next;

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
	  pppoe_header_t *pppoe0;
	  ethernet_header_t *eth0;
	  u8 linear_stack[2048];
	  u8 *linear_vec = 0;
	  u32 pppoe_len;
	  u32 next0 = PPPOE_DISCOVERY_NEXT_DROP;
	  u32 error0 = 0;
	  u32 rx_sw_if_index0;
	  u16 trace_session_id = 0;
	  u32 trace_host_uniq = 0;
	  u8 trace_code = 0;
	  u8 is_client = 0;

	  bi0 = from[0];
	  to_next[0] = bi0;
	  from += 1;
	  to_next += 1;
	  n_left_from -= 1;
	  n_left_to_next -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  rx_sw_if_index0 = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  eth0 = pppoe_discovery_eth_header (b0);
	  control_pkts++;

	  /* Discovery packets may arrive in chained buffers.  Build a
	   * read-only contiguous view for header and TLV parsing without
	   * mutating b0; the AC branches still forward the original chain. */
	  pppoe_len = vlib_buffer_length_in_chain (vm, b0);
	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_NEXT_PRESENT))
	    {
	      u32 copy_len = clib_min (pppoe_len, (u32) (sizeof (pppoe_header_t) + 0xffffU));
	      if (copy_len == 0)
		pppoe0 = vlib_buffer_get_current (b0);
	      else if (copy_len <= sizeof (linear_stack))
		{
		  pppoe_discovery_copy_buffer_chain (vm, b0, linear_stack, copy_len);
		  pppoe0 = (pppoe_header_t *) linear_stack;
		}
	      else
		{
		  vec_validate (linear_vec, copy_len - 1);
		  pppoe_discovery_copy_buffer_chain (vm, b0, linear_vec, copy_len);
		  pppoe0 = (pppoe_header_t *) linear_vec;
		}
	      pppoe_len = copy_len;
	    }
	  else
	    pppoe0 = vlib_buffer_get_current (b0);

	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED) &&
	      pppoe_len >= sizeof (pppoe_header_t))
	    {
	      trace_session_id = clib_net_to_host_u16 (pppoe0->session_id);
	      trace_code = pppoe0->code;
	      trace_host_uniq = pppoe_discovery_trace_extract_host_uniq (pppoe0, pppoe_len);
	    }

	  if (PREDICT_FALSE (pppoe_len < sizeof (pppoe_header_t) ||
			     pppoe0->ver_type != PPPOE_VER_TYPE))
	    {
	      error0 = PPPOE_ERROR_BAD_VER_TYPE;
	      goto trace00;
	    }

	  if (rx_sw_if_index0 == pem->cp_if_index)
	    {
	      /* Frames from pppd are never client discovery. */
	      error0 = pppoe_discovery_ac_reply (vm, b0, pem, vnm);
	      if (PREDICT_TRUE (error0 == 0))
		next0 = PPPOE_DISCOVERY_NEXT_INTERFACE;
	      goto trace00;
	    }

	  if (pppoeclient_is_client_interface (pcm, rx_sw_if_index0))
	    {
	      is_client = 1;

	      switch (pppoe0->code)
		{
		case PPPOE_PADO:
		case PPPOE_PADS:
		case PPPOE_PADT:
		  break;

		default:
		  error0 = PPPOE_DISCOVERY_CLIENT_ERROR (PPPOECLIENT_ERROR_BAD_CODE_IN_DISCOVERY);
		  goto trace00;
		}

	      error0 = consume_pppoe_discovery_pkt (bi0, b0, pppoe0, pppoe_len);
	      if (PREDICT_FALSE (error0 != 0))
		error0 = PPPOE_DISCOVERY_CLIENT_ERROR (error0);
	      goto trace00;
	    }

	  /* AC subscriber side.  Frames are punted verbatim to the control
	   * plane: pppd owns discovery/control parsing for the server role,
	   * while the client role above uses the shared TLV walker. */
	  if (PREDICT_FALSE (eth0 == 0))
	    {
	      error0 = PPPOE_ERROR_BAD_VER_TYPE;
	      goto trace00;
	    }

	  error0 = pppoe_discovery_ac_request (b0, pem, rx_sw_if_index0);
	  if (PREDICT_TRUE (error0 == 0))
	    {
	      next0 = PPPOE_DISCOVERY_NEXT_INTERFACE;
	      pkts_decapsulated++;
	    }

	trace00:
	  vec_free (linear_vec);
	  b0->error = error0 ? node->errors[error0] : 0;

	  if (PREDICT_TRUE (next0 == PPPOE_DISCOVERY_NEXT_INTERFACE))
	    {
	      u32 len0 = vlib_buffer_length_in_chain (vm, b0);

	      if (PREDICT_FALSE (rx_sw_if_index0 != stats_sw_if_index))
		{
		  if (stats_n_packets)
		    vlib_increment_combined_counter (
		      im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX, thread_index,
		      stats_sw_if_index, stats_n_packets, stats_n_bytes);
		  stats_sw_if_index = rx_sw_if_index0;
		  stats_n_packets = 0;
		  stats_n_bytes = 0;
		}
	      stats_n_packets++;
	      stats_n_bytes += len0;
	    }

	  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      pppoe_discovery_trace_t *tr = vlib_add_trace (vm, node, b0, sizeof (*tr));

	      clib_memset (tr, 0, sizeof (*tr));
	      tr->sw_if_index = rx_sw_if_index0;
	      tr->host_uniq = trace_host_uniq;
	      tr->next_index = next0;
	      tr->error = error0;
	      tr->session_id = trace_session_id;
	      tr->packet_code = trace_code;
	      tr->is_client = is_client;
	    }

	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					   next0);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (stats_n_packets)
    vlib_increment_combined_counter (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
				     thread_index, stats_sw_if_index, stats_n_packets,
				     stats_n_bytes);
  node->runtime_data[0] = stats_sw_if_index;

  /* Role-neutral counter: this node receives both client discovery and AC
   * control-plane frames. */
  vlib_node_increment_counter (vm, node->node_index, PPPOE_ERROR_CONTROL_PLANE, control_pkts);
  vlib_node_increment_counter (vm, pppoe_input_node.index, PPPOE_ERROR_DECAPSULATED,
			       pkts_decapsulated);

  return from_frame->n_vectors;
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (pppoe_discovery_input_node) = {
  .name = "pppoe-discovery-input",
  .vector_size = sizeof (u32),

  .n_errors = PPPOE_N_ERROR + PPPOECLIENT_N_ERROR,
  .error_strings = pppoe_discovery_error_strings,

  .n_next_nodes = PPPOE_DISCOVERY_N_NEXT,
  .next_nodes = {
#define _(s, n) [PPPOE_DISCOVERY_NEXT_##s] = n,
    foreach_pppoe_discovery_next
#undef _
  },

  .format_trace = format_pppoe_discovery_trace,
};
#endif /* CLIB_MARCH_VARIANT */
