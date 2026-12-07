/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* ospf4-input receives the OSPF packets for this router, the workers hand
 * them to the main thread, where the protocol runs. */

#include <ospf/ospf.h>

#define foreach_ospf_input_error                                                                   \
  _ (QUEUED, "packets queued for the ospf process")                                                \
  _ (HANDOFF_DROP, "handoff to the main thread failed")                                            \
  _ (TOO_SHORT, "packet too short")                                                                \
  _ (BAD_VERSION, "not ospf version 2")

typedef enum
{
#define _(f, s) OSPF_INPUT_ERROR_##f,
  foreach_ospf_input_error
#undef _
    OSPF_INPUT_N_ERROR,
} ospf_input_error_t;

static char *ospf_input_error_strings[] = {
#define _(f, s) s,
  foreach_ospf_input_error
#undef _
};

typedef struct
{
  u32 sw_if_index;
  ip4_address_t src, dst;
  u8 error;
  ospf_header_t header;
} ospf_input_trace_t;

static u8 *
format_ospf_input_trace (u8 *s, va_list *args)
{
  __clib_unused vlib_main_t *vm = va_arg (*args, vlib_main_t *);
  __clib_unused vlib_node_t *node = va_arg (*args, vlib_node_t *);
  ospf_input_trace_t *t = va_arg (*args, ospf_input_trace_t *);
  u32 indent = format_get_indent (s);

  s = format (s, "sw_if_index %u %U -> %U: %s", t->sw_if_index, format_ip4_address, &t->src,
	      format_ip4_address, &t->dst, ospf_input_error_strings[t->error]);
  if (t->error == OSPF_INPUT_ERROR_TOO_SHORT)
    return s;
  s = format_newline (s, indent);
  return format (s, "%U", format_ospf_header, &t->header);
}

static u8
ospf_input_one (vlib_main_t *vm, u32 bi, ospf_rx_packet_t **rpp)
{
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  ip4_header_t *ip = vlib_buffer_get_current (b);
  u32 hlen = ip4_header_bytes (ip), total = clib_net_to_host_u16 (ip->length);
  ospf_header_t *h = (ospf_header_t *) ((u8 *) ip + hlen);
  ospf_rx_packet_t *rp;

  if (total > vlib_buffer_length_in_chain (vm, b) || total < hlen + sizeof (ospf_header_t) ||
      b->current_length < hlen + sizeof (ospf_header_t))
    return OSPF_INPUT_ERROR_TOO_SHORT;

  if (h->version != OSPF_VERSION)
    return OSPF_INPUT_ERROR_BAD_VERSION;

  rp = clib_mem_alloc (sizeof (ospf_rx_packet_t) + vlib_buffer_length_in_chain (vm, b));
  *rp = (ospf_rx_packet_t) {
    .sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX],
    .src = ip->src_address,
    .dst = ip->dst_address,
    .ttl = ip->ttl,
    .len = total - hlen,
  };

  vlib_buffer_contents (vm, bi, rp->data);
  clib_memmove (rp->data, rp->data + hlen, rp->len);
  *rpp = rp;

  return OSPF_INPUT_ERROR_QUEUED;
}

VLIB_NODE_FN (ospf4_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  ospf_main_t *om = &ospf_main;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  u32 n_errors[OSPF_INPUT_N_ERROR] = {};
  ospf_rx_packet_t **packets = 0;
  u8 *errors = 0;
  int was_empty;

  if (vm->thread_index)
    {
      u16 thread_indices[VLIB_FRAME_SIZE] = {};
      u32 n_enq;

      n_enq = vlib_buffer_enqueue_to_thread (vm, node, om->handoff_queue_index, from,
					     thread_indices, n_left);
      if (n_enq < n_left)
	vlib_node_increment_counter (vm, node->node_index, OSPF_INPUT_ERROR_HANDOFF_DROP,
				     n_left - n_enq);

      return n_left;
    }

  vec_validate (errors, n_left - 1);

  for (u32 i = 0; i < n_left; i++)
    {
      ospf_rx_packet_t *rp = 0;

      errors[i] = ospf_input_one (vm, from[i], &rp);
      n_errors[errors[i]]++;
      if (rp)
	vec_add1 (packets, rp);
    }

  if (PREDICT_FALSE (node->flags & VLIB_NODE_FLAG_TRACE))
    for (u32 i = 0; i < n_left; i++)
      {
	vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
	ip4_header_t *ip = vlib_buffer_get_current (b);
	ospf_input_trace_t *t;

	if ((b->flags & VLIB_BUFFER_IS_TRACED) == 0)
	  continue;

	t = vlib_add_trace (vm, node, b, sizeof (*t));
	t->sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
	t->src = ip->src_address;
	t->dst = ip->dst_address;
	t->error = errors[i];
	if (errors[i] != OSPF_INPUT_ERROR_TOO_SHORT)
	  t->header = *(ospf_header_t *) ((u8 *) ip + ip4_header_bytes (ip));
      }

  if (vec_len (packets))
    {
      was_empty = vec_len (om->rx_queue) == 0;
      vec_append (om->rx_queue, packets);

      if (was_empty)
	vlib_process_signal_event (vm, om->process_node_index, OSPF_EVENT_RX, 0);
    }

  for (u32 i = 0; i < OSPF_INPUT_N_ERROR; i++)
    if (n_errors[i])
      vlib_node_increment_counter (vm, node->node_index, i, n_errors[i]);

  vlib_buffer_free (vm, from, n_left);
  vec_free (packets);
  vec_free (errors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (ospf4_input_node) = {
  .name = "ospf4-input",
  .vector_size = sizeof (u32),
  .format_trace = format_ospf_input_trace,
  .n_errors = OSPF_INPUT_N_ERROR,
  .error_strings = ospf_input_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "ip4-drop",
  },
};
