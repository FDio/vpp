/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 * Copyright (c) 2026 Jiajun Liang.
 */

/* decap.c: unified PPPoE input node.
 *
 * A single node now owns both the AC and the client ingress roles.  It runs
 * after the standard ethernet-input VLAN demux (or as the device-input
 * feature on the control-plane interface), so the L2 header is parsed once:
 * current_data points at the PPPoE header and l2_hdr_offset at the Ethernet
 * header.  The ingress sw_if_index selects the role:
 *
 *   - an interface with configured PPPoE clients -> client branch: validate
 *     against the shared session table and feed the pppox/IP stack;
 *   - anything else -> access concentrator branch: decap a subscriber
 *     session; discovery and control traffic goes to the shared
 *     pppoe-discovery-input node on the main thread.
 *
 * Both roles share pem->session_table (16-byte key carrying a role byte),
 * so an AC entry and a client entry can never alias.
 */

#include <vlib/vlib.h>
#include <ppp/packet.h>
#include <pppoe/pppoe.h>
#include <pppoe/pppoe_client.h>
#include <pppoe/pppox/pppox.h>

#ifndef CLIB_MARCH_VARIANT
char *pppoe_error_strings[] = {
#define pppoe_error(n, s) s,
#include <pppoe/pppoe_error.def>
#undef pppoe_error
  NULL
};
#endif /* CLIB_MARCH_VARIANT */

typedef struct
{
  u32 next_index;
  u32 session_index;
  u32 sw_if_index;
  u32 error;
  u16 session_id;
  u8 is_client;
} pppoe_rx_trace_t;

static u8 *
format_pppoe_rx_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  pppoe_rx_trace_t *t = va_arg (*args, pppoe_rx_trace_t *);

  s = format (s, "PPPoE %s rx %u session_id %u session_index %d next %d error %d",
	      t->is_client ? "client" : "ac", t->sw_if_index, t->session_id,
	      t->session_index == ~0 ? -1 : (int) t->session_index, t->next_index, t->error);
  return s;
}

typedef struct
{
  u32 next;
  u32 error;
  u32 session_index;
  u32 sw_if_index;
  u32 pppox_sw_if_index;
  u32 bytes;
  u16 session_id;
  u8 forwarded;
  u8 handoff;
  u8 already_sent;
  u8 is_client;
} pppoe_input_result_t;

/* Batch per-interface RX counter updates so the common case of a burst on a
 * single session only touches the combined counter once. */
static_always_inline void
pppoe_input_account (vnet_interface_main_t *im, u32 thread_index, u32 *stats_sw_if_index,
		     u32 *stats_n_packets, u32 *stats_n_bytes, u32 sw_if_index, u32 bytes)
{
  if (*stats_n_packets && *stats_sw_if_index != sw_if_index)
    {
      vlib_increment_combined_counter (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
				       thread_index, *stats_sw_if_index, *stats_n_packets,
				       *stats_n_bytes);
      *stats_n_packets = 0;
      *stats_n_bytes = 0;
    }
  *stats_sw_if_index = sw_if_index;
  (*stats_n_packets)++;
  *stats_n_bytes += bytes;
}

/* Normalize an ingress buffer to "current_data at the PPPoE header".
 * After ethernet-input that is already the case (l2_hdr_offset is valid); on
 * the device-input feature arc (control-plane interface) the buffer still
 * starts at the Ethernet header, so parse and advance once.  On success the
 * L2 offset is always valid for downstream users (discovery handoff). */
static_always_inline int
pppoe_input_normalize_l2 (vlib_main_t *vm, vlib_buffer_t *b, ethernet_header_t **h,
			  pppoe_header_t **pppoe)
{
  u16 l2_len = 0;

  if (PREDICT_TRUE (b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID))
    {
      *h = (ethernet_header_t *) (b->data + vnet_buffer (b)->l2_hdr_offset);
      *pppoe = vlib_buffer_get_current (b);
      return 0;
    }

  if (PREDICT_FALSE (!pppoeclient_get_l2_info (b, h, pppoe, 0, &l2_len, 0)))
    return -1;

  vnet_buffer (b)->l2_hdr_offset = b->current_data;
  b->flags |= VNET_BUFFER_F_L2_HDR_OFFSET_VALID;
  vlib_buffer_advance (b, l2_len);
  return 0;
}

/* Hand a slow-path frame to the main-thread discovery/control-plane node.
 * Returns the PPPoE error code (0 on success).  Whenever the handoff queue
 * takes ownership - enqueued, or dropped and freed because the queue is
 * full - the buffer must not be touched or enqueued by the caller. */
static_always_inline u32
pppoe_input_handoff_discovery (vlib_main_t *vm, vlib_node_runtime_t *node, u32 bi,
			       pppoe_input_result_t *r)
{
  pppoeclient_main_t *pcm = &pppoeclient_main;

  if (PREDICT_FALSE (pcm->discovery_fq_index == ~0))
    return PPPOE_ERROR_HANDOFF_DROP;

  if (PREDICT_FALSE (
	vlib_buffer_enqueue_to_single_thread (vm, node, pcm->discovery_fq_index, &bi, 0, 1) == 0))
    {
      /* The handoff queue freed the buffer when congested: the caller must
       * not enqueue the same index to the drop node. */
      r->already_sent = 1;
      r->next = PPPOE_INPUT_NEXT_DROP;
      return PPPOE_ERROR_HANDOFF_DROP;
    }

  r->already_sent = 1;
  r->next = PPPOE_INPUT_NEXT_DROP;
  return 0;
}

static_always_inline void
pppoe_input_one (vlib_main_t *vm, vlib_node_runtime_t *node, u32 bi, vlib_buffer_t *b,
		 pppoe_input_result_t *r)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoeclient_main_t *pcm = &pppoeclient_main;
  ethernet_header_t *h;
  pppoe_header_t *pppoe;
  pppoe_session_key_t key;
  pppoe_session_value_t value;
  pppoe_session_t *t;
  u32 rx_sw_if_index;
  u32 error = 0;
  u32 next = PPPOE_INPUT_NEXT_DROP;
  u32 session_index = ~0;
  u32 sw_if_index = ~0;
  u16 ppp_proto;
  u16 decl_len;
  u32 avail_len;
  u8 is_client;

  r->forwarded = 0;
  r->handoff = 0;
  r->already_sent = 0;
  r->pppox_sw_if_index = ~0;
  r->bytes = 0;
  r->session_id = 0;

  rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  is_client = pppoeclient_is_client_interface (pcm, rx_sw_if_index);

  if (PREDICT_FALSE (pppoe_input_normalize_l2 (vm, b, &h, &pppoe) != 0))
    {
      error = PPPOE_ERROR_BAD_VER_TYPE;
      goto out;
    }

  if (PREDICT_FALSE (b->current_length < sizeof (*pppoe) || pppoe->ver_type != PPPOE_VER_TYPE))
    {
      error = PPPOE_ERROR_BAD_VER_TYPE;
      goto out;
    }

  r->session_id = clib_net_to_host_u16 (pppoe->session_id);

  /* Shared upper bound: LENGTH must fit in the frame.  Discovery frames
   * legitimately declare zero payload (e.g. PADT), so the minimum of two
   * bytes for the PPP protocol is enforced only on session data below.
   * Trailing Ethernet padding is allowed and trimmed before forwarding. */
  decl_len = clib_net_to_host_u16 (pppoe->length);
  avail_len = vlib_buffer_length_in_chain (vm, b);
  if (PREDICT_FALSE (decl_len > avail_len - (u32) sizeof (*pppoe)))
    {
      error = PPPOE_ERROR_BAD_LENGTH;
      goto out;
    }

  if (is_client)
    {
      pppoeclient_input_result_t cr;

      if (pppoe->code != PPPOE_SESSION_DATA)
	{
	  /* Discovery (PADI/PADO/PADR/PADS/PADT) always runs on the main
	   * thread so the control-plane state machine never races. */
	  error = pppoe_input_handoff_discovery (vm, node, bi, r);
	  goto out;
	}

      (void) pppoeclient_input_one (vm, b, &cr);
      next = cr.next;
      error = cr.error;
      r->forwarded = cr.forwarded;
      r->handoff = cr.handoff;
      r->pppox_sw_if_index = cr.pppox_sw_if_index;
      r->bytes = cr.bytes;
      if (r->forwarded)
	sw_if_index = cr.pppox_sw_if_index;
      goto out;
    }

  /* Access concentrator role.  Frames from the control-plane interface
   * (pppd replies) and all discovery/control traffic run on the main
   * thread in the shared discovery node; only subscriber session data is
   * decapsulated here. */
  if (rx_sw_if_index == pem->cp_if_index || pppoe->code != PPPOE_SESSION_DATA)
    {
      error = pppoe_input_handoff_discovery (vm, node, bi, r);
      goto out;
    }

  if (PREDICT_FALSE (decl_len < sizeof (u16)))
    {
      error = PPPOE_ERROR_BAD_LENGTH;
      goto out;
    }

  /* pppoe_ppp_proto() reads two bytes past the PPPoE header: make sure the
   * first segment of a chained buffer carries them before parsing. */
  if (PREDICT_FALSE ((b->flags & VLIB_BUFFER_NEXT_PRESENT) &&
		     b->current_length <
		       sizeof (*pppoe) + sizeof (u16) + VLIB_BUFFER_MIN_CHAIN_SEG_SIZE))
    {
      if (vlib_buffer_chain_linearize (vm, b) == 0)
	{
	  error = PPPOE_ERROR_BAD_LENGTH;
	  goto out;
	}
    }

  /* Linearization can succeed without extending the first segment when it
   * has no tailroom; do not read the PPP protocol past current_length. */
  if (PREDICT_FALSE (b->current_length < sizeof (*pppoe) + sizeof (u16)))
    {
      error = PPPOE_ERROR_BAD_LENGTH;
      goto out;
    }

  ppp_proto = pppoe_ppp_proto (pppoe);
  if (ppp_proto != PPP_PROTOCOL_ip4 && ppp_proto != PPP_PROTOCOL_ip6)
    {
      error = pppoe_input_handoff_discovery (vm, node, bi, r);
      goto out;
    }

  pppoe_session_make_key (&key, PPPOE_SESSION_ROLE_AC, r->session_id, 0, h->src_address);
  pppoe_session_lookup (&pem->session_table, &key, &value);
  session_index = value.ac.session_index;
  if (PREDICT_FALSE (session_index == ~0))
    {
      error = PPPOE_ERROR_NO_SUCH_SESSION;
      goto out;
    }

  t = pool_elt_at_index (pem->sessions, session_index);

  /* Strict checks shared with the client branch: the frame must target the
   * session's local MAC and carry a complete L3 header as declared. */
  if (PREDICT_FALSE (clib_memcmp (h->dst_address, t->local_mac, sizeof (h->dst_address)) != 0))
    {
      error = PPPOE_ERROR_NO_SUCH_SESSION;
      goto out;
    }
  if (ppp_proto == PPP_PROTOCOL_ip4 &&
      PREDICT_FALSE (decl_len < sizeof (u16) + sizeof (ip4_header_t)))
    {
      error = PPPOE_ERROR_BAD_LENGTH;
      goto out;
    }
  if (ppp_proto == PPP_PROTOCOL_ip6 &&
      PREDICT_FALSE (decl_len < sizeof (u16) + sizeof (ip6_header_t)))
    {
      error = PPPOE_ERROR_BAD_LENGTH;
      goto out;
    }

  vlib_buffer_advance (b, sizeof (*pppoe));
  pppoe_trim_buffer_chain (vm, b, decl_len);
  vlib_buffer_advance (b, sizeof (u16));

  sw_if_index = t->sw_if_index;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = sw_if_index;
  next = (ppp_proto == PPP_PROTOCOL_ip4) ? PPPOE_INPUT_NEXT_IP4_INPUT : PPPOE_INPUT_NEXT_IP6_INPUT;
  r->forwarded = 1;
  r->bytes = decl_len - sizeof (u16);

out:
  r->next = next;
  r->error = error;
  r->session_index = session_index;
  r->sw_if_index = sw_if_index != ~0 ? sw_if_index : rx_sw_if_index;
  r->is_client = is_client;
}

/* Buffers that are still owned by this node can be traced; those already
 * handed to another thread (already_sent) must not be touched. */
static_always_inline void
pppoe_input_trace (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
		   const pppoe_input_result_t *r)
{
  pppoe_rx_trace_t *tr;

  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) && (b->flags & VLIB_BUFFER_IS_TRACED)))
    {
      tr = vlib_add_trace (vm, node, b, sizeof (*tr));
      clib_memset (tr, 0, sizeof (*tr));
      tr->next_index = r->next;
      tr->error = r->error;
      tr->session_index = r->session_index;
      tr->sw_if_index = r->sw_if_index;
      tr->session_id = r->session_id;
      tr->is_client = r->is_client;
    }
}

VLIB_NODE_FN (pppoe_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame)
{
  u32 n_left_from, next_index, *from, *to_next;
  pppoe_main_t *pem = &pppoe_main;
  vnet_main_t *vnm = pem->vnet_main;
  vnet_interface_main_t *im = &vnm->interface_main;
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  u32 stats_sw_if_index = node->runtime_data[0];
  u32 stats_n_packets = 0;
  u32 stats_n_bytes = 0;
  u32 pkts_decapsulated = 0;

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
	  pppoe_input_result_t r0, r1;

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

	  pppoe_input_one (vm, node, bi0, b0, &r0);
	  pppoe_input_one (vm, node, bi1, b1, &r1);

	  if (r0.forwarded)
	    {
	      pppoe_input_account (im, thread_index, &stats_sw_if_index, &stats_n_packets,
				   &stats_n_bytes, r0.sw_if_index, r0.bytes);
	      if (!r0.is_client)
		pkts_decapsulated++;
	    }
	  if (r1.forwarded)
	    {
	      pppoe_input_account (im, thread_index, &stats_sw_if_index, &stats_n_packets,
				   &stats_n_bytes, r1.sw_if_index, r1.bytes);
	      if (!r1.is_client)
		pkts_decapsulated++;
	    }

	  if (PREDICT_TRUE (!(r0.handoff || r1.handoff || r0.already_sent || r1.already_sent)))
	    {
	      to_next[0] = bi0;
	      to_next[1] = bi1;
	      to_next += 2;
	      n_left_to_next -= 2;

	      if (PREDICT_FALSE (r0.error))
		b0->error = node->errors[r0.error];
	      if (PREDICT_FALSE (r1.error))
		b1->error = node->errors[r1.error];
	      pppoe_input_trace (vm, node, b0, &r0);
	      pppoe_input_trace (vm, node, b1, &r1);

	      vlib_validate_buffer_enqueue_x2 (vm, node, next_index, to_next, n_left_to_next, bi0,
					       bi1, r0.next, r1.next);
	      continue;
	    }

	  /* Rare path: at least one PPP control frame was handed off to the
	   * main thread.  Enqueue the other buffer individually. */
	  if (r0.already_sent)
	    {
	      if (PREDICT_FALSE (r0.error))
		vlib_node_increment_counter (vm, node->node_index, r0.error, 1);
	    }
	  else
	    {
	      pppoe_input_trace (vm, node, b0, &r0);
	      if (PREDICT_FALSE (r0.handoff))
		{
		  if (vlib_buffer_enqueue_to_single_thread (vm, node, pppox_main.input_fq_index,
							    &bi0, 0, 1) == 0)
		    vlib_node_increment_counter (vm, node->node_index, PPPOE_ERROR_HANDOFF_DROP, 1);
		}
	      else
		{
		  if (PREDICT_FALSE (r0.error))
		    b0->error = node->errors[r0.error];
		  to_next[0] = bi0;
		  to_next += 1;
		  n_left_to_next -= 1;
		  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next,
						   bi0, r0.next);
		}
	    }
	  if (r1.already_sent)
	    {
	      if (PREDICT_FALSE (r1.error))
		vlib_node_increment_counter (vm, node->node_index, r1.error, 1);
	    }
	  else
	    {
	      pppoe_input_trace (vm, node, b1, &r1);
	      if (PREDICT_FALSE (r1.handoff))
		{
		  if (vlib_buffer_enqueue_to_single_thread (vm, node, pppox_main.input_fq_index,
							    &bi1, 0, 1) == 0)
		    vlib_node_increment_counter (vm, node->node_index, PPPOE_ERROR_HANDOFF_DROP, 1);
		}
	      else
		{
		  if (PREDICT_FALSE (r1.error))
		    b1->error = node->errors[r1.error];
		  to_next[0] = bi1;
		  to_next += 1;
		  n_left_to_next -= 1;
		  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next,
						   bi1, r1.next);
		}
	    }
	}

      while (n_left_from > 0 && n_left_to_next > 0)
	{
	  u32 bi0;
	  vlib_buffer_t *b0;
	  pppoe_input_result_t r0;

	  bi0 = from[0];
	  from += 1;
	  n_left_from -= 1;

	  b0 = vlib_get_buffer (vm, bi0);
	  pppoe_input_one (vm, node, bi0, b0, &r0);

	  if (r0.forwarded)
	    {
	      pppoe_input_account (im, thread_index, &stats_sw_if_index, &stats_n_packets,
				   &stats_n_bytes, r0.sw_if_index, r0.bytes);
	      if (!r0.is_client)
		pkts_decapsulated++;
	    }

	  if (PREDICT_FALSE (r0.already_sent))
	    {
	      /* The handoff queue freed the buffer: it never reaches
	       * error-drop, so account its error here. */
	      if (PREDICT_FALSE (r0.error))
		vlib_node_increment_counter (vm, node->node_index, r0.error, 1);
	      continue;
	    }

	  pppoe_input_trace (vm, node, b0, &r0);

	  if (PREDICT_FALSE (r0.handoff))
	    {
	      if (vlib_buffer_enqueue_to_single_thread (vm, node, pppox_main.input_fq_index, &bi0,
							0, 1) == 0)
		vlib_node_increment_counter (vm, node->node_index, PPPOE_ERROR_HANDOFF_DROP, 1);
	      continue;
	    }

	  if (PREDICT_FALSE (r0.error))
	    b0->error = node->errors[r0.error];

	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					   r0.next);
	}

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (stats_n_packets)
    vlib_increment_combined_counter (im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX,
				     thread_index, stats_sw_if_index, stats_n_packets,
				     stats_n_bytes);
  node->runtime_data[0] = stats_sw_if_index;

  vlib_node_increment_counter (vm, node->node_index, PPPOE_ERROR_DECAPSULATED, pkts_decapsulated);

  return from_frame->n_vectors;
}

VLIB_REGISTER_NODE (pppoe_input_node) = {
  .name = "pppoe-input",
  /* Takes a vector of packets. */
  .vector_size = sizeof (u32),

  .n_errors = PPPOE_N_ERROR,
  .error_strings = pppoe_error_strings,

  .n_next_nodes = PPPOE_INPUT_N_NEXT,
  .next_nodes = {
#define _(s, n) [PPPOE_INPUT_NEXT_##s] = n,
    foreach_pppoe_input_next
#undef _
  },

  .format_trace = format_pppoe_rx_trace,
};

VNET_FEATURE_INIT (pppoe_input_node, static) = {
  .arc_name = "device-input",
  .node_name = "pppoe-input",
  .runs_before = VNET_FEATURES ("ethernet-input"),
};
