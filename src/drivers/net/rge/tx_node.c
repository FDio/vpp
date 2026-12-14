/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <vppinfra/vector/ip_csum.h>
#include <vnet/dev/dev.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/ip_psh_cksum.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <rge.h>

/* DPDK r8169 PMD limit (nb_seg_max) */
#define RGE_TX_MAX_SEGS 64

/* the MAC does not pad short frames */
#define RGE_TX_MIN_FRAME_LEN 60

/* widths of the descriptor fields */
#define RGE_TX_GSO_L4_OFFSET_MAX pow2_mask (7)
#define RGE_TX_MSS_MAX		 pow2_mask (11)

/* the hardware adds the L4 payload to a pseudo-header checksum seed, without
 * the length for segmentation; returns 0 if the headers do not fit the
 * descriptor fields */
static_always_inline int
rge_tx_prepare_offload (vlib_buffer_t *b, rge_tx_opts1_t *o1, rge_tx_opts2_t *o2)
{
  vnet_buffer_oflags_t oflags = vnet_buffer (b)->oflags;
  u32 is_tcp = oflags & VNET_BUFFER_OFFLOAD_F_TCP_CKSUM;
  u32 is_udp = oflags & VNET_BUFFER_OFFLOAD_F_UDP_CKSUM;
  u32 is_gso = b->flags & VNET_BUFFER_F_GSO;
  u32 is_ip4 = b->flags & VNET_BUFFER_F_IS_IP4;
  i16 l3_hdr_offset = vnet_buffer (b)->l3_hdr_offset;
  i16 l4_hdr_offset = vnet_buffer (b)->l4_hdr_offset;
  ip4_header_t *ip4 = (void *) (b->data + l3_hdr_offset);
  ip6_header_t *ip6 = (void *) (b->data + l3_hdr_offset);
  u32 l4_offset = l4_hdr_offset - b->current_data;
  u16 l3_len = l4_hdr_offset - l3_hdr_offset, sum;

  if (is_gso)
    is_tcp = 1;

  if (is_ip4 && (is_gso || is_tcp || is_udp || (oflags & VNET_BUFFER_OFFLOAD_F_IP_CKSUM)))
    {
      ip4->checksum = 0;
      o2->ip_cksum = 1;
    }

  if (!is_tcp && !is_udp)
    return 1;

  if (is_ip4)
    {
      ip4_psh_t psh = {
	.src = ip4->src_address,
	.dst = ip4->dst_address,
	.proto = ip4->protocol,
	.l4len = is_gso ? 0 : clib_host_to_net_u16 (clib_net_to_host_u16 (ip4->length) - l3_len),
      };
      sum = ~clib_ip_csum ((u8 *) &psh, sizeof (psh));
    }
  else
    {
      ip6_psh_t psh = {
	.src = ip6->src_address,
	.dst = ip6->dst_address,
	.l4len = is_gso ? 0 :
			  clib_host_to_net_u32 (clib_net_to_host_u16 (ip6->payload_length) -
						(l3_len - sizeof (*ip6))),
	.proto = clib_host_to_net_u32 (is_tcp ? IP_PROTOCOL_TCP : IP_PROTOCOL_UDP),
      };
      sum = ~clib_ip_csum ((u8 *) &psh, sizeof (psh));
    }

  if (is_tcp)
    ((tcp_header_t *) (b->data + l4_hdr_offset))->checksum = sum;
  else
    ((udp_header_t *) (b->data + l4_hdr_offset))->checksum = sum;

  if (is_gso)
    {
      if (l4_offset > RGE_TX_GSO_L4_OFFSET_MAX)
	return 0;
      o1->gso_ipv4 = is_ip4 != 0;
      o1->gso_ipv6 = is_ip4 == 0;
      o1->gso_l4_offset = l4_offset;
      o2->mss = clib_min (vnet_buffer2 (b)->gso_size, RGE_TX_MSS_MAX);
      return 1;
    }

  o2->tcp_cksum = is_tcp != 0;
  o2->udp_cksum = is_udp != 0;
  if (!is_ip4)
    {
      o2->ipv6 = 1;
      o2->l4_offset = l4_offset;
    }
  return 1;
}

static_always_inline void
rge_txq_complete (vlib_main_t *vm, vnet_dev_tx_queue_t *txq)
{
  rge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
  vnet_dev_t *dev = txq->port->dev;
  u32 head = tq->head, n_done, closed;

  if (head == tq->tail)
    return;

  if (tq->ptr_16bit)
    closed = rge_reg_rd16 (dev, tq->close_reg);
  else
    closed = rge_reg_rd32 (dev, tq->close_reg);

  n_done = (closed - head) & tq->ptr_mask;

  if (n_done == 0)
    return;

  ASSERT (n_done <= tq->tail - head);
  vlib_buffer_free_from_ring_no_next (vm, tq->buffer_indices, head & (txq->size - 1), txq->size,
				      n_done);
  tq->head = head + n_done;
}

static_always_inline void
rge_tx_pad (vlib_main_t *vm, vlib_buffer_t *b, u32 pkt_len)
{
  vlib_buffer_t *lb = b;
  u32 pad = RGE_TX_MIN_FRAME_LEN - pkt_len;

  while (lb->flags & VLIB_BUFFER_NEXT_PRESENT)
    lb = vlib_get_buffer (vm, lb->next_buffer);

  clib_memset_u8 (vlib_buffer_get_tail (lb), 0, pad);
  lb->current_length += pad;
  if (lb != b)
    b->total_length_not_including_first_buffer += pad;
}

static_always_inline u32
rge_txq_enq (vlib_main_t *vm, vnet_dev_tx_queue_t *txq, u32 *from, u32 max_pkts, int use_va,
	     u32 *drop_too_long, u32 *n_drop_too_long)
{
  rge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
  rge_tx_desc_t *descs = tq->descs;
  u32 *bi = tq->buffer_indices;
  const u16 size = txq->size;
  const u16 mask = size - 1;
  u32 tail = tq->tail;
  u32 n_free = size - (tail - tq->head);
  u32 n_pkts = 0;

  while (n_pkts < max_pkts)
    {
      u32 hbi = from[n_pkts];
      vlib_buffer_t *b = vlib_get_buffer (vm, hbi), *tb = b;
      u32 n_segs = 1, cbi = hbi, first_slot = tail & mask;
      rge_tx_opts1_t o1 = {};
      rge_tx_opts2_t o2 = {};
      u64 first_qw0 = 0;

      if (PREDICT_FALSE (b->flags & VLIB_BUFFER_NEXT_PRESENT))
	{
	  while (tb->flags & VLIB_BUFFER_NEXT_PRESENT)
	    {
	      tb = vlib_get_buffer (vm, tb->next_buffer);
	      n_segs++;
	    }

	  if (n_segs > RGE_TX_MAX_SEGS)
	    {
	      drop_too_long[(*n_drop_too_long)++] = hbi;
	      n_pkts++;
	      continue;
	    }
	}

      if (n_segs > n_free)
	break;

      if (PREDICT_FALSE (b->flags & (VNET_BUFFER_F_OFFLOAD | VNET_BUFFER_F_GSO)) &&
	  !rge_tx_prepare_offload (b, &o1, &o2))
	{
	  drop_too_long[(*n_drop_too_long)++] = hbi;
	  n_pkts++;
	  continue;
	}

      if (PREDICT_FALSE (vlib_buffer_length_in_chain (vm, b) < RGE_TX_MIN_FRAME_LEN))
	rge_tx_pad (vm, b, vlib_buffer_length_in_chain (vm, b));

      tb = b;
      for (u32 i = 0; i < n_segs; i++)
	{
	  u32 slot = tail & mask;
	  rge_tx_desc_t d = { .opts1 = o1, .opts2 = o2 };

	  d.opts1.len = tb->current_length;
	  d.opts1.fs = i == 0;
	  d.opts1.ls = i == n_segs - 1;
	  d.opts1.eor = slot == mask;
	  d.opts1.own = i != 0;

	  descs[slot].addr =
	    use_va ? vlib_buffer_get_current_va (tb) : vlib_buffer_get_current_pa (vm, tb);
	  bi[slot] = cbi;

	  if (i == 0)
	    first_qw0 = d.qwords[0];
	  else
	    __atomic_store_n (&descs[slot].qwords[0], d.qwords[0], __ATOMIC_RELEASE);

	  tail++;
	  if (i < n_segs - 1)
	    {
	      cbi = tb->next_buffer;
	      tb = vlib_get_buffer (vm, cbi);
	    }
	}

      /* hand over the first descriptor last */
      first_qw0 |= (rge_tx_desc_t) { .opts1.own = 1 }.qwords[0];
      __atomic_store_n (&descs[first_slot].qwords[0], first_qw0, __ATOMIC_RELEASE);

      n_free -= n_segs;
      n_pkts++;
    }

  if (tq->tail != tail)
    {
      if (tq->ptr_16bit)
	rge_reg_wr16 (txq->port->dev, tq->tail_reg, tail);
      else
	rge_reg_wr32 (txq->port->dev, tq->tail_reg, tail);
      tq->tail = tail;
    }

  return n_pkts;
}

static void
rge_tx_trace_frame (vlib_main_t *vm, vlib_node_runtime_t *node, vnet_dev_tx_queue_t *txq, u32 *from,
		    u32 n_bufs, u32 n_processed, u32 first)
{
  rge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
  u16 mask = txq->size - 1;
  u32 end = tq->tail;

  for (u32 i = 0; i < n_bufs; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      u32 start = first;
      u16 n_desc = 0;
      rge_tx_trace_t *t;

      if (first != end && tq->buffer_indices[first & mask] == from[i])
	{
	  do
	    n_desc++;
	  while (tq->descs[(first + n_desc - 1) & mask].opts1.ls == 0);
	  first += n_desc;
	}

      if ((b->flags & VLIB_BUFFER_IS_TRACED) == 0)
	continue;

      t = vlib_add_trace (vm, node, b, sizeof (*t) + n_desc * sizeof (t->desc[0]));
      t->hw_if_index = vnet_dev_get_tx_queue_if_hw_if_index (txq);
      t->queue_id = txq->queue_id;
      t->buffer_index = from[i];
      t->n_desc = n_desc;
      if (n_desc)
	t->error = 0;
      else if (i >= n_processed)
	t->error = node->errors[RGE_TX_NODE_CTR_NO_FREE_SLOTS];
      else
	t->error = node->errors[RGE_TX_NODE_CTR_BUFFER_CHAIN_TOO_LONG];
      for (u32 j = 0; j < n_desc; j++)
	t->desc[j] = tq->descs[(start + j) & mask];
    }
}

VNET_DEV_NODE_FN (rge_tx_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  vnet_dev_tx_node_runtime_t *rt = vnet_dev_get_tx_node_runtime (node);
  vnet_dev_tx_queue_t *txq = rt->tx_queue;
  rge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
  u32 *from = vlib_frame_vector_args (frame);
  u32 *const frame_from = from;
  u32 drop_too_long[VLIB_FRAME_SIZE];
  u32 n_drop_too_long = 0;
  u32 n, n_left = frame->n_vectors, first_tail;
  int n_retries = 2;

  vnet_dev_tx_queue_lock_if_needed (txq);
  first_tail = tq->tail;

  while (n_retries--)
    {
      rge_txq_complete (vm, txq);

      if (txq->port->dev->va_dma)
	n = rge_txq_enq (vm, txq, from, n_left, 1, drop_too_long, &n_drop_too_long);
      else
	n = rge_txq_enq (vm, txq, from, n_left, 0, drop_too_long, &n_drop_too_long);

      from += n;
      n_left -= n;

      if (n == 0 || n_left == 0)
	break;
    }

  if (PREDICT_FALSE (node->flags & VLIB_NODE_FLAG_TRACE))
    rge_tx_trace_frame (vm, node, txq, frame_from, frame->n_vectors, frame->n_vectors - n_left,
			first_tail);

  if (n_drop_too_long)
    {
      vlib_error_count (vm, node->node_index, RGE_TX_NODE_CTR_BUFFER_CHAIN_TOO_LONG,
			n_drop_too_long);
      vlib_buffer_free (vm, drop_too_long, n_drop_too_long);
    }

  if (n_left)
    {
      vlib_buffer_free (vm, from, n_left);
      vlib_error_count (vm, node->node_index, RGE_TX_NODE_CTR_NO_FREE_SLOTS, n_left);
    }

  vnet_dev_tx_queue_unlock_if_needed (txq);

  return frame->n_vectors - n_left;
}
