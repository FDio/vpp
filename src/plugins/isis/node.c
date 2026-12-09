/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* isis-input receives the IS-IS PDUs from osi-input, the workers hand
 * them to the main thread, where the protocol runs. */

#include <vnet/ethernet/ethernet.h>
#include <isis/isis.h>

#define foreach_isis_input_error                                                                   \
  _ (QUEUED, "PDUs queued for the isis process")                                                   \
  _ (HANDOFF_DROP, "handoff to the main thread failed")                                            \
  _ (TOO_SHORT, "PDU too short")                                                                   \
  _ (BAD_HEADER, "not an IS-IS PDU of version 1")

typedef enum
{
#define _(f, s) ISIS_INPUT_ERROR_##f,
  foreach_isis_input_error
#undef _
    ISIS_INPUT_N_ERROR,
} isis_input_error_t;

static char *isis_input_error_strings[] = {
#define _(f, s) s,
  foreach_isis_input_error
#undef _
};

typedef struct
{
  u32 sw_if_index;
  u8 src_mac[6];
  u8 error;
  isis_header_t header;
} isis_input_trace_t;

static u8 *
format_isis_input_trace (u8 *s, va_list *args)
{
  __clib_unused vlib_main_t *vm = va_arg (*args, vlib_main_t *);
  __clib_unused vlib_node_t *node = va_arg (*args, vlib_node_t *);
  isis_input_trace_t *t = va_arg (*args, isis_input_trace_t *);
  u32 indent = format_get_indent (s);

  s = format (s, "sw_if_index %u from %U: %s", t->sw_if_index, format_ethernet_address, t->src_mac,
	      isis_input_error_strings[t->error]);
  if (t->error == ISIS_INPUT_ERROR_TOO_SHORT)
    return s;
  s = format_newline (s, indent);
  return format (s, "%U", format_isis_header, &t->header);
}

static u8
isis_input_one (vlib_main_t *vm, u32 bi, isis_rx_packet_t **rpp)
{
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  ethernet_header_t *e = (ethernet_header_t *) (b->data + vnet_buffer (b)->l2_hdr_offset);
  isis_header_t *h = vlib_buffer_get_current (b);
  u32 len = vlib_buffer_length_in_chain (vm, b);
  isis_rx_packet_t *rp;

  if (len < sizeof (isis_header_t) || b->current_length < sizeof (isis_header_t))
    return ISIS_INPUT_ERROR_TOO_SHORT;

  if (h->irpd != ISIS_IRPD || h->version != ISIS_VERSION || h->version2 != ISIS_VERSION)
    return ISIS_INPUT_ERROR_BAD_HEADER;

  rp = clib_mem_alloc (sizeof (isis_rx_packet_t) + len);
  *rp = (isis_rx_packet_t) {
    .sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX],
    .len = len,
  };
  clib_memcpy (rp->src_mac, e->src_address, sizeof (rp->src_mac));
  clib_memcpy (rp->dst_mac, e->dst_address, sizeof (rp->dst_mac));
  vlib_buffer_contents (vm, bi, rp->data);
  *rpp = rp;

  return ISIS_INPUT_ERROR_QUEUED;
}

VLIB_NODE_FN (isis_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  isis_main_t *im = &isis_main;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  u32 n_errors[ISIS_INPUT_N_ERROR] = {};
  isis_rx_packet_t **packets = 0;
  u8 *errors = 0;
  int was_empty;

  if (vm->thread_index)
    {
      u16 thread_indices[VLIB_FRAME_SIZE] = {};
      u32 n_enq;

      n_enq = vlib_buffer_enqueue_to_thread (vm, node, im->handoff_queue_index, from,
					     thread_indices, n_left);
      if (n_enq < n_left)
	vlib_node_increment_counter (vm, node->node_index, ISIS_INPUT_ERROR_HANDOFF_DROP,
				     n_left - n_enq);

      return n_left;
    }

  vec_validate (errors, n_left - 1);

  for (u32 i = 0; i < n_left; i++)
    {
      isis_rx_packet_t *rp = 0;

      errors[i] = isis_input_one (vm, from[i], &rp);
      n_errors[errors[i]]++;
      if (rp)
	vec_add1 (packets, rp);
    }

  if (PREDICT_FALSE (node->flags & VLIB_NODE_FLAG_TRACE))
    for (u32 i = 0; i < n_left; i++)
      {
	vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
	ethernet_header_t *e = (ethernet_header_t *) (b->data + vnet_buffer (b)->l2_hdr_offset);
	isis_input_trace_t *t;

	if ((b->flags & VLIB_BUFFER_IS_TRACED) == 0)
	  continue;

	t = vlib_add_trace (vm, node, b, sizeof (*t));
	t->sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
	clib_memcpy (t->src_mac, e->src_address, sizeof (t->src_mac));
	t->error = errors[i];
	if (errors[i] != ISIS_INPUT_ERROR_TOO_SHORT)
	  t->header = *(isis_header_t *) vlib_buffer_get_current (b);
      }

  if (vec_len (packets))
    {
      was_empty = vec_len (im->rx_queue) == 0;
      vec_append (im->rx_queue, packets);

      if (was_empty)
	vlib_process_signal_event (vm, im->process_node_index, ISIS_EVENT_RX, 0);
    }

  for (u32 i = 0; i < ISIS_INPUT_N_ERROR; i++)
    if (n_errors[i])
      vlib_node_increment_counter (vm, node->node_index, i, n_errors[i]);

  vlib_buffer_free (vm, from, n_left);
  vec_free (packets);
  vec_free (errors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (isis_input_node) = {
  .name = "isis-input",
  .vector_size = sizeof (u32),
  .format_trace = format_isis_input_trace,
  .n_errors = ISIS_INPUT_N_ERROR,
  .error_strings = isis_input_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};
