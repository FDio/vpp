/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/devices/devices.h>
#include <rge.h>
#include <vnet/ethernet/ethernet.h>

static_always_inline u32
rge_rx_status_err (rge_rx_status_t s, int v4)
{
  return v4 ? s.v4.rx_err : s.v1.rx_err;
}

static_always_inline void
rge_rx_csum (vlib_buffer_t *b, rge_rx_status_t s, int v4, u32 *ip4_bad)
{
  u32 ipv4 = s.v1.ipv4, ipv6 = s.v1.ipv6, ip_err, is_tcp, is_udp, l4_err, l4;

  /* error bits are only valid for the protocol the packet is */
  if (v4)
    {
      ip_err = s.v4.ip_cksum_err;
      is_tcp = s.v4.is_tcp;
      is_udp = s.v4.is_udp;
      l4_err = is_tcp ? s.v4.tcp_cksum_err : s.v4.udp_cksum_err;
    }
  else
    {
      ip_err = s.v1.ip_cksum_err;
      is_tcp = s.v1.proto == 1;
      is_udp = s.v1.proto == 2;
      l4_err = is_tcp ? s.v1.tcp_cksum_err : s.v1.udp_cksum_err;
    }

  l4 = (is_tcp | is_udp) & ((ipv4 & (ip_err == 0)) | ipv6);
  b->flags |= l4 * VNET_BUFFER_F_L4_CHECKSUM_COMPUTED |
	      (l4 & (l4_err == 0)) * VNET_BUFFER_F_L4_CHECKSUM_CORRECT;
  *ip4_bad |= ipv4 & ip_err;

  if (PREDICT_FALSE ((ipv4 | ipv6) == 0))
    {
      /* not classified, may still be IPv4 */
      u16 type = ((ethernet_header_t *) vlib_buffer_get_current (b))->type;
      *ip4_bad |= type == clib_host_to_net_u16 (ETHERNET_TYPE_IP4) ||
		  type == clib_host_to_net_u16 (ETHERNET_TYPE_VLAN) ||
		  type == clib_host_to_net_u16 (ETHERNET_TYPE_DOT1AD);
    }
}

static_always_inline u16
rge_rxq_refill_no_wrap (vlib_main_t *vm, u32 *buffer_indices, rge_rx_desc_t *descs, u16 n_refill,
			u16 ring_end, u8 buffer_pool_index, u16 buffer_size, int use_va_dma, int v4)
{
  u16 n_alloc;

  n_alloc = vlib_buffer_alloc_from_pool (vm, buffer_indices, n_refill, buffer_pool_index);

  for (u32 i = 0; i < n_alloc; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, buffer_indices[i]);
      u64 addr = use_va_dma ? vlib_buffer_get_va (b) : vlib_buffer_get_pa (vm, b);

      rge_rx_desc_post (descs + i, addr, buffer_size, i == ring_end, v4);
    }

  return n_alloc;
}

static_always_inline void
rge_rxq_refill (vlib_main_t *vm, vlib_node_runtime_t *node, vnet_dev_rx_queue_t *rxq,
		int use_va_dma, int v4)
{
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  u16 n, n_want, off, n_before_wrap, size, mask, n_refill, tail;
  u8 bpi = vnet_dev_get_rx_queue_buffer_pool_index (rxq);

  tail = rq->tail;
  size = rxq->size;
  n_refill = rq->head + size - tail;

  if (n_refill < 8)
    return;

  mask = size - 1;
  off = tail & mask;
  n_before_wrap = size - off;
  n_want = clib_min (n_refill, n_before_wrap);

  n = rge_rxq_refill_no_wrap (vm, rq->buffer_indices + off, rq->descs + off, n_want,
			      n_before_wrap - 1, bpi, rq->buffer_size, use_va_dma, v4);
  tail += n;

  if (PREDICT_FALSE (n != n_want))
    vlib_error_count (vm, node->node_index, RGE_RX_NODE_CTR_BUFFER_ALLOC, 1);
  else if (n == n_before_wrap && n_refill > n_before_wrap)
    {
      n_want = n_refill - n_before_wrap;
      n = rge_rxq_refill_no_wrap (vm, rq->buffer_indices, rq->descs, n_want, size - 1, bpi,
				  rq->buffer_size, use_va_dma, v4);
      tail += n;

      if (PREDICT_FALSE (n != n_want))
	vlib_error_count (vm, node->node_index, RGE_RX_NODE_CTR_BUFFER_ALLOC, 1);
    }

  if (rq->tail != tail)
    {
      rq->tail = tail;
      rge_rxq_rdu_ack (rxq->port->dev, rxq->queue_id);
    }
}

static_always_inline u32
rge_rx_deq_64_desc (vlib_main_t *vm, vlib_node_runtime_t *node, vnet_dev_rx_queue_t *rxq,
		    vlib_buffer_template_t bt, u32 *to, u32 max_pkts, u32 *n_rx_bytes, u32 *n_trace,
		    u32 *ip4_bad, int v4)
{
  u16 mask = rxq->size - 1;
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  u16 first_slot = rq->head & mask, slot = first_slot;
  rge_rx_desc_t *descs = rq->descs;
  rge_rx_status_t st[64];
  u32 bc[64], *buffer_indices = rq->buffer_indices;
  vlib_buffer_t *buffers[64];
  u32 n_descs = 0, n_complete = 0, n_pkts = 0, n_err = 0, n_drop = 0, n_trim = 0;
  u32 drop[ARRAY_LEN (st)], trim[ARRAY_LEN (st)];

  while (n_descs < ARRAY_LEN (st) && n_pkts < max_pkts)
    {
      rge_rx_status_t s = rge_rx_desc_status (descs + slot, v4);

      if (s.v1.own)
	break;

      st[n_descs] = s;
      bc[n_descs] = buffer_indices[slot];
      n_pkts += s.v1.ls;
      n_err += rge_rx_status_err (s, v4);
      n_descs++;
      n_complete = s.v1.ls ? n_descs : n_complete;
      slot = (slot + 1) & mask;
    }

  if (n_pkts == 0)
    return 0;

  n_descs = n_complete;
  rq->head += n_descs;

  vlib_get_buffers (vm, bc, buffers, n_descs);

  if (PREDICT_TRUE (n_pkts == n_descs && n_err == 0))
    {
      for (u32 i = 0; i < n_descs; i++)
	{
	  u32 len = st[i].v1.len - VNET_DEV_ETH_FCS_LEN;
	  vlib_buffer_copy_template (buffers[i], &bt);
	  buffers[i]->current_length = len;
	  rge_rx_csum (buffers[i], st[i], v4, ip4_bad);
	  *n_rx_bytes += len;
	}
      vlib_buffer_copy_indices (to, bc, n_pkts);
    }
  else
    {
      u32 hi = 0, tlnif = 0, err = 0;

      for (u32 i = 0; i < n_descs; i++)
	{
	  vlib_buffer_t *b = buffers[i];

	  vlib_buffer_copy_template (b, &bt);
	  b->current_length = st[i].v1.len;
	  err |= rge_rx_status_err (st[i], v4);

	  if (i > hi)
	    {
	      buffers[i - 1]->next_buffer = bc[i];
	      buffers[i - 1]->flags |= VLIB_BUFFER_NEXT_PRESENT;
	      tlnif += st[i].v1.len;
	    }

	  if (st[i].v1.ls == 0)
	    continue;

	  if (err || (i == hi && b->current_length <= VNET_DEV_ETH_FCS_LEN))
	    drop[n_drop++] = bc[hi];
	  else
	    {
	      if (b->current_length > VNET_DEV_ETH_FCS_LEN)
		{
		  b->current_length -= VNET_DEV_ETH_FCS_LEN;
		  if (i > hi)
		    tlnif -= VNET_DEV_ETH_FCS_LEN;
		}
	      else
		{
		  /* FCS spans the last two buffers, drop the last one */
		  u32 rem = VNET_DEV_ETH_FCS_LEN - b->current_length;
		  tlnif -= b->current_length;
		  buffers[i - 1]->current_length -= rem;
		  buffers[i - 1]->flags &= ~VLIB_BUFFER_NEXT_PRESENT;
		  if (i - 1 > hi)
		    tlnif -= rem;
		  trim[n_trim++] = bc[i];
		}

	      if (tlnif)
		{
		  buffers[hi]->total_length_not_including_first_buffer = tlnif;
		  buffers[hi]->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
		}

	      rge_rx_csum (buffers[hi], st[i], v4, ip4_bad);
	      *n_rx_bytes += buffers[hi]->current_length + tlnif;
	      to++[0] = bc[hi];
	    }

	  hi = i + 1;
	  tlnif = 0;
	  err = 0;
	}
    }

  if (PREDICT_FALSE (*n_trace))
    {
      u32 next_index = vnet_dev_get_rx_queue_if_next_index (rxq);
      u32 hw_if_index = vnet_dev_get_rx_queue_if_hw_if_index (rxq);

      for (u32 i = 0, n_desc; i < n_descs && *n_trace > 0; i += n_desc)
	{
	  u32 packet_length = 0;

	  n_desc = 0;
	  while (1)
	    {
	      packet_length += st[i + n_desc].v1.len;
	      if (st[i + n_desc++].v1.ls)
		break;
	    }

	  if (vlib_trace_buffer (vm, node, next_index, buffers[i], 0))
	    {
	      u32 size = sizeof (rge_rx_trace_t) + n_desc * sizeof (rge_rx_desc_t);
	      rge_rx_trace_t *tr = vlib_add_trace (vm, node, buffers[i], size);

	      tr->next_index = next_index;
	      tr->hw_if_index = hw_if_index;
	      tr->queue_id = rxq->queue_id;
	      tr->buffer_index = bc[i];
	      tr->n_desc = n_desc;
	      tr->desc_v4 = v4;
	      tr->packet_length = packet_length;
	      for (u32 j = 0; j < n_desc; j++)
		tr->desc[j] = descs[(first_slot + i + j) & mask];
	      (*n_trace)--;
	    }
	}
    }

  if (PREDICT_FALSE (n_trim))
    vlib_buffer_free_no_next (vm, trim, n_trim);

  if (PREDICT_FALSE (n_drop))
    {
      vlib_buffer_free (vm, drop, n_drop);
      vlib_error_count (vm, node->node_index, RGE_RX_NODE_CTR_DESC_ERROR, n_drop);
    }

  return n_pkts - n_drop;
}

static_always_inline u32
rge_rx_one_queue (vlib_main_t *vm, vlib_node_runtime_t *node, vnet_dev_rx_queue_t *rxq, int v4)
{
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  u16 next_index = vnet_dev_get_rx_queue_if_next_index (rxq);
  vlib_buffer_template_t bt;
  vnet_main_t *vnm;
  u32 n_trace, sw_if_index, n_rx = 0, n_rx_bytes = 0, *to_next, n, ip4_bad = 0;
  uword n_left_to_next;
  u16 mask = rxq->size - 1;
  u16 slot = rq->head & mask;
  rge_rx_status_t s = rge_rx_desc_status (rq->descs + slot, v4);

  if (s.v1.own)
    return 0;

  while (s.v1.ls == 0)
    {
      slot = (slot + 1) & mask;
      s = rge_rx_desc_status (rq->descs + slot, v4);
      if (s.v1.own)
	return 0;
    }

  bt = vnet_dev_get_rx_queue_if_buffer_template (rxq);

  vlib_get_new_next_frame (vm, node, next_index, to_next, n_left_to_next);
  n_trace = vlib_get_trace_count (vm, node);

  while (n_left_to_next >= 64)
    {
      n = rge_rx_deq_64_desc (vm, node, rxq, bt, to_next, 64, &n_rx_bytes, &n_trace, &ip4_bad, v4);

      n_rx += n;
      to_next += n;
      n_left_to_next -= n;
      if (n < (64 - 3))
	goto rxq_empty;
    }

  if (n_left_to_next > 0)
    {
      n = rge_rx_deq_64_desc (vm, node, rxq, bt, to_next, n_left_to_next, &n_rx_bytes, &n_trace,
			      &ip4_bad, v4);

      n_rx += n;
      to_next += n;
      n_left_to_next -= n;
    }

rxq_empty:

  if (PREDICT_FALSE (node->flags & VLIB_NODE_FLAG_TRACE))
    vlib_set_trace_count (vm, node, n_trace);
  sw_if_index = vnet_dev_get_rx_queue_if_sw_if_index (rxq);

  if (PREDICT_TRUE (next_index == VNET_DEV_ETH_RX_PORT_NEXT_ETH_INPUT))
    {
      vlib_next_frame_t *nf;
      vlib_frame_t *f;
      ethernet_input_frame_t *ef;
      nf = vlib_node_runtime_get_next_frame (vm, node, next_index);
      f = vlib_get_frame (vm, nf->frame);
      f->flags = ETH_INPUT_FRAME_F_SINGLE_SW_IF_IDX;
      if (ip4_bad == 0)
	f->flags |= ETH_INPUT_FRAME_F_IP4_CKSUM_OK;

      ef = vlib_frame_scalar_args (f);
      ef->sw_if_index = sw_if_index;
      ef->hw_if_index = vnet_dev_get_rx_queue_if_hw_if_index (rxq);

      vlib_frame_no_append (f);
    }

  vlib_put_next_frame (vm, node, next_index, n_left_to_next);

  vnm = vnet_get_main ();
  vlib_increment_combined_counter (vnm->interface_main.combined_sw_if_counters +
				     VNET_INTERFACE_COUNTER_RX,
				   vm->thread_index, sw_if_index, n_rx, n_rx_bytes);

  return n_rx;
}

static_always_inline u32
rge_rx_queue (vlib_main_t *vm, vlib_node_runtime_t *node, vnet_dev_rx_queue_t *rxq, int v4)
{
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  u32 n = rge_rx_one_queue (vm, node, rxq, v4);

  if (rxq->port->dev->va_dma)
    rge_rxq_refill (vm, node, rxq, /* use_va_dma */ 1, v4);
  else
    rge_rxq_refill (vm, node, rxq, /* use_va_dma */ 0, v4);

  /* more completed descriptors or a refill to retry */
  if (PREDICT_FALSE (rxq->interrupt_mode) &&
      (rq->tail == rq->head ||
       rge_rx_desc_status (rq->descs + (rq->head & (rxq->size - 1)), v4).v1.own == 0))
    vlib_node_set_interrupt_pending (vm, node->node_index);

  return n;
}

VNET_DEV_NODE_FN (rge_rx_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 rv = 0;

  foreach_vnet_dev_rx_queue_runtime (rxq, node)
    {
      if (rge_get_chip_info (rxq->port->dev)->rx_desc_v4)
	rv += rge_rx_queue (vm, node, rxq, /* v4 */ 1);
      else
	rv += rge_rx_queue (vm, node, rxq, /* v4 */ 0);
    }

  return rv;
}
