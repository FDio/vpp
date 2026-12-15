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

static_always_inline u32
rge_rx_csum_flags (rge_rx_status_t s, int v4, u32 *ip4_bad)
{
  /* error bits are only valid for the protocol the packet is */
  const rge_rx_status_t ip6 = { .v1 = { .ipv6 = 1 } };
  rge_rx_status_t ip4_m, ip4_v, tcp_m, tcp_v, udp_m, udp_v;
  int l3_ok, l4_ok;

  if (v4)
    {
      ip4_m = (rge_rx_status_t) { .v4 = { .ipv4 = 1, .ipv6 = 1, .ip_cksum_err = 1 } };
      ip4_v = (rge_rx_status_t) { .v4 = { .ipv4 = 1 } };
      tcp_m = (rge_rx_status_t) { .v4 = { .is_tcp = 1, .is_udp = 1, .tcp_cksum_err = 1 } };
      tcp_v = (rge_rx_status_t) { .v4 = { .is_tcp = 1 } };
      udp_m = (rge_rx_status_t) { .v4 = { .is_tcp = 1, .is_udp = 1, .udp_cksum_err = 1 } };
      udp_v = (rge_rx_status_t) { .v4 = { .is_udp = 1 } };
    }
  else
    {
      ip4_m = (rge_rx_status_t) { .v1 = { .ipv4 = 1, .ipv6 = 1, .ip_cksum_err = 1 } };
      ip4_v = (rge_rx_status_t) { .v1 = { .ipv4 = 1 } };
      tcp_m = (rge_rx_status_t) { .v1 = { .proto = 3, .tcp_cksum_err = 1 } };
      tcp_v = (rge_rx_status_t) { .v1 = { .proto = 1 } };
      udp_m = (rge_rx_status_t) { .v1 = { .proto = 3, .udp_cksum_err = 1 } };
      udp_v = (rge_rx_status_t) { .v1 = { .proto = 2 } };
    }

  l3_ok = (s.as_u64 & ip4_m.as_u64) == ip4_v.as_u64 || (s.as_u64 & ip6.as_u64);
  l4_ok = (s.as_u64 & tcp_m.as_u64) == tcp_v.as_u64 || (s.as_u64 & udp_m.as_u64) == udp_v.as_u64;

  /* an unclassified packet may still be IPv4 */
  *ip4_bad |= !l3_ok;

  if (l3_ok && l4_ok)
    return VNET_BUFFER_F_L4_CHECKSUM_COMPUTED | VNET_BUFFER_F_L4_CHECKSUM_CORRECT;

  return 0;
}

/* the header is written as one cache line, without reading it first */
static_always_inline u32
rge_rx_buffer_init (vlib_buffer_t *b, const vlib_buffer_template_t *bt, rge_rx_status_t s, int v4,
		    u32 *ip4_bad)
{
  vlib_buffer_template_t t = *bt;

  t.current_length = s.v1.len;
  t.flags |= rge_rx_csum_flags (s, v4, ip4_bad);
  vlib_buffer_copy_template (b, &t);
  return t.current_length;
}

static_always_inline void
rge_rxq_refill (vlib_main_t *vm, vlib_node_runtime_t *node, vnet_dev_rx_queue_t *rxq, int v4)
{
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  vnet_dev_t *dev = rxq->port->dev;
  rge_rx_desc_t *descs = rq->descs;
  u32 *bi = rq->buffer_indices;
  u16 size = rxq->size, mask = size - 1, tail = rq->tail;
  u16 n_refill = rq->head + size - tail, buffer_size = rq->buffer_size;
  u8 bpi = vnet_dev_get_rx_queue_buffer_pool_index (rxq);
  const u32 batch_size = RGE_RX_REFILL_BATCH_SIZE;
  const i32 data_offset = STRUCT_OFFSET_OF (vlib_buffer_t, data);
  uword addrs[RGE_RX_REFILL_BATCH_SIZE];

  while (n_refill >= batch_size)
    {
      u16 slot = tail & mask;

      if (PREDICT_FALSE (!vlib_buffer_strict_alloc_from_pool (vm, bi + slot, batch_size, bpi)))
	{
	  vlib_error_count (vm, node->node_index, RGE_RX_NODE_CTR_BUFFER_ALLOC, 1);
	  break;
	}

      vlib_get_buffers_with_offset (vm, bi + slot, (void **) addrs, batch_size, data_offset);

      if (PREDICT_FALSE (!dev->va_dma))
	vlib_physmem_convert_to_phys_addrs (vm, addrs, batch_size);

      for (u32 i = 1; i < batch_size; i++)
	rge_rx_desc_post (descs + slot + i, addrs[i], buffer_size, slot + i == mask, v4, 0);

      /* the hardware stops at the first descriptor it does not own */
      rge_rx_desc_post (descs + slot, addrs[0], buffer_size, 0, v4, 1);

      tail += batch_size;
      n_refill -= batch_size;
    }

  if (rq->tail != tail)
    {
      rq->tail = tail;
      rge_rxq_rdu_ack (dev, rxq->queue_id);
    }
}

static_always_inline u32
rge_rx_deq_64 (vlib_main_t *vm, vlib_node_runtime_t *node, vnet_dev_rx_queue_t *rxq,
	       vlib_buffer_template_t bt, u32 *to, u32 max_pkts, u32 *n_rx_bytes, u32 *ip4_bad,
	       int v4)
{
  u16 mask = rxq->size - 1;
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  u16 first_slot = rq->head & mask, slot = first_slot;
  rge_rx_desc_t *descs = rq->descs;
  rge_rx_status_t st[64];
  u32 bc[64], *buffer_indices = rq->buffer_indices;
  vlib_buffer_t *buffers[64 + 4];
  u32 n_descs = 0, n_complete = 0, n_pkts = 0, n_err = 0, n_drop = 0;
  u32 drop[ARRAY_LEN (st)], n_trace;

  /* v4 descriptors keep the status in the upper half, check 4 single
   * buffer packets at once: all done, no error */
  if (v4)
    {
      const u32x4 chk =
	u32x4_splat ((rge_rx_status_t) { .v4 = { .ls = 1, .rx_err = 1, .own = 1 } }.as_u64);
      const u32x4 ok = u32x4_splat ((rge_rx_status_t) { .v4 = { .ls = 1 } }.as_u64);

      while (n_descs + 4 <= ARRAY_LEN (st) && n_pkts + 4 <= max_pkts && slot + 4 <= mask + 1)
	{
	  u32x4 *d = (u32x4 *) (descs + slot);
	  u32x4 a = u32x4_shuffle2 (d[0], d[1], 3, 7, 2, 6);
	  u32x4 b = u32x4_shuffle2 (d[2], d[3], 3, 7, 2, 6);
	  u32x4 opts1 = u32x4_shuffle2 (a, b, 0, 1, 4, 5);
	  u32x4 opts2 = u32x4_shuffle2 (a, b, 2, 3, 6, 7);

	  if (!u32x4_is_all_zero ((opts1 & chk) ^ ok))
	    break;

	  *(u32x4u *) (st + n_descs) = u32x4_interleave_lo (opts1, opts2);
	  *(u32x4u *) (st + n_descs + 2) = u32x4_interleave_hi (opts1, opts2);
	  *(u32x4u *) (bc + n_descs) = *(u32x4u *) (buffer_indices + slot);
	  n_descs += 4;
	  n_pkts += 4;
	  n_complete = n_descs;
	  slot = (slot + 4) & mask;
	}

      /* the vector loads above are not acquire loads */
      __atomic_thread_fence (__ATOMIC_ACQUIRE);
    }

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
      vlib_buffer_t **b = buffers;
      rge_rx_status_t *s = st;
      u32 n_left = n_descs;

      vlib_buffers_prefetch_pad (buffers, n_descs, 4);

      for (; n_left >= 4; b += 4, s += 4, n_left -= 4)
	{
	  clib_prefetch_store (b[4]);
	  clib_prefetch_store (b[5]);
	  clib_prefetch_store (b[6]);
	  clib_prefetch_store (b[7]);

	  *n_rx_bytes += rge_rx_buffer_init (b[0], &bt, s[0], v4, ip4_bad);
	  *n_rx_bytes += rge_rx_buffer_init (b[1], &bt, s[1], v4, ip4_bad);
	  *n_rx_bytes += rge_rx_buffer_init (b[2], &bt, s[2], v4, ip4_bad);
	  *n_rx_bytes += rge_rx_buffer_init (b[3], &bt, s[3], v4, ip4_bad);
	}

      for (; n_left; b++, s++, n_left--)
	*n_rx_bytes += rge_rx_buffer_init (b[0], &bt, s[0], v4, ip4_bad);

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

	  if (err)
	    drop[n_drop++] = bc[hi];
	  else
	    {
	      if (tlnif)
		{
		  buffers[hi]->total_length_not_including_first_buffer = tlnif;
		  buffers[hi]->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
		}

	      buffers[hi]->flags |= rge_rx_csum_flags (st[i], v4, ip4_bad);
	      *n_rx_bytes += buffers[hi]->current_length + tlnif;
	      to++[0] = bc[hi];
	    }

	  hi = i + 1;
	  tlnif = 0;
	  err = 0;
	}
    }

  n_trace = vlib_get_trace_count (vm, node);
  if (PREDICT_FALSE (n_trace))
    {
      u32 next_index = vnet_dev_get_rx_queue_if_next_index (rxq);
      u32 hw_if_index = vnet_dev_get_rx_queue_if_hw_if_index (rxq);

      for (u32 i = 0, n_desc; i < n_descs && n_trace > 0; i += n_desc)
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
	      n_trace--;
	    }
	}

      vlib_set_trace_count (vm, node, n_trace);
    }

  if (PREDICT_FALSE (n_drop))
    {
      vlib_buffer_free (vm, drop, n_drop);
      vlib_error_count (vm, node->node_index, RGE_RX_NODE_CTR_DESC_ERROR, n_drop);
    }

  return n_pkts - n_drop;
}

/* for chips which cannot strip the FCS in hardware */
static_always_inline void
rge_rx_trim_fcs (vlib_main_t *vm, u32 *bi, u32 n)
{
  for (u32 i = 0; i < n; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, bi[i]), *lb = b, *pb = b;

      if (PREDICT_TRUE ((b->flags & VLIB_BUFFER_NEXT_PRESENT) == 0))
	{
	  b->current_length -= VNET_DEV_ETH_FCS_LEN;
	  continue;
	}

      while (lb->flags & VLIB_BUFFER_NEXT_PRESENT)
	{
	  pb = lb;
	  lb = vlib_get_buffer (vm, lb->next_buffer);
	}

      if (lb->current_length > VNET_DEV_ETH_FCS_LEN)
	{
	  lb->current_length -= VNET_DEV_ETH_FCS_LEN;
	  b->total_length_not_including_first_buffer -= VNET_DEV_ETH_FCS_LEN;
	  continue;
	}

      /* the last buffer holds only FCS bytes */
      pb->current_length -= VNET_DEV_ETH_FCS_LEN - lb->current_length;
      pb->flags &= ~VLIB_BUFFER_NEXT_PRESENT;
      if (pb == b)
	b->total_length_not_including_first_buffer = 0;
      else
	b->total_length_not_including_first_buffer -= VNET_DEV_ETH_FCS_LEN;
      vlib_buffer_free_one (vm, pb->next_buffer);
    }
}

static_always_inline u32
rge_rx_one_queue (vlib_main_t *vm, vlib_node_runtime_t *node, vnet_dev_rx_queue_t *rxq, int v4)
{
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  u16 next_index = vnet_dev_get_rx_queue_if_next_index (rxq);
  vlib_buffer_template_t bt;
  vnet_main_t *vnm;
  u32 sw_if_index, n_rx = 0, n_rx_bytes = 0, *to_next, n, ip4_bad = 0;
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
  while (n_left_to_next >= 64)
    {
      n = rge_rx_deq_64 (vm, node, rxq, bt, to_next, 64, &n_rx_bytes, &ip4_bad, v4);

      n_rx += n;
      to_next += n;
      n_left_to_next -= n;
      if (n < (64 - 3))
	goto rxq_empty;
    }

  if (n_left_to_next > 0)
    {
      n = rge_rx_deq_64 (vm, node, rxq, bt, to_next, n_left_to_next, &n_rx_bytes, &ip4_bad, v4);

      n_rx += n;
      to_next += n;
      n_left_to_next -= n;
    }

rxq_empty:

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

  if (!rq->hw_crc_strip)
    {
      rge_rx_trim_fcs (vm, to_next - n_rx, n_rx);
      n_rx_bytes -= n_rx * VNET_DEV_ETH_FCS_LEN;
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

  rge_rxq_refill (vm, node, rxq, v4);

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
