/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 IPng Networks GmbH
 */

/*
 * P2MP encap node: head-end replication of every packet to all remote VTEPs
 * of the tunnel (N endpoints, N-1 buffer copies plus the original). Choosing
 * a single VTEP for known unicast is left to the L2FIB, see BD-P2MP.md.
 *
 * The outer header handling is the same as that of vxlan4-encap and
 * vxlan6-encap in encap.c, which P2P tunnels use unchanged.
 */

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/interface_output.h>
#include <vnet/qos/qos_types.h>
#include <vnet/adj/rewrite.h>
#include <vxlan/vxlan_p2mp.h>

/* _(sym, stats-name, severity, description) */
#define foreach_vxlan_p2mp_encap_error                                                             \
  _ (FLOODED, "flooded", INFO, "packets flooded to all endpoints")                                 \
  _ (UNICAST, "unicast", INFO, "packets sent to one endpoint")                                     \
  _ (NO_ENDPOINTS, "no-endpoints", ERROR, "packets dropped: no endpoints")                         \
  _ (INVALID_REMOTE, "invalid-remote", ERROR, "packets dropped: invalid remote")                   \
  _ (REPLICATION_FAILED, "replication-failed", ERROR, "replicas not sent: no buffers")

static vlib_error_desc_t vxlan_p2mp_encap_error_counters[] = {
#define _(sym, name, sev, desc) { name, desc, VL_COUNTER_SEVERITY_##sev },
  foreach_vxlan_p2mp_encap_error
#undef _
};

typedef enum
{
#define _(sym, name, sev, desc) VXLAN_P2MP_ENCAP_ERROR_##sym,
  foreach_vxlan_p2mp_encap_error
#undef _
    VXLAN_P2MP_ENCAP_N_ERROR,
} vxlan_p2mp_encap_error_t;

typedef enum
{
  VXLAN_P2MP_ENCAP_NEXT_DROP,
  VXLAN_P2MP_ENCAP_N_NEXT,
} vxlan_p2mp_encap_next_t;

typedef struct
{
  u32 tunnel_index;
  u32 vni;
  ip46_address_t dst;
  u32 remote_index;
  u8 is_unicast;
} vxlan_p2mp_encap_trace_t;

static u8 *
format_vxlan_p2mp_encap_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  vxlan_p2mp_encap_trace_t *t = va_arg (*args, vxlan_p2mp_encap_trace_t *);

  return format (s, "VXLAN P2MP encap to vxlan_tunnel%d@%u vni %d dst %U %s", t->tunnel_index,
		 t->remote_index, t->vni, format_ip46_address, &t->dst, IP46_TYPE_ANY,
		 t->is_unicast ? "unicast" : "flood");
}

always_inline vxlan_tunnel_t *
vxlan_p2mp_tx_tunnel (u32 sw_if_index)
{
  vxlan_main_t *vxm = &vxlan_main;

  return vxm->tunnels + vnet_get_sup_hw_interface (vxm->vnet_main, sw_if_index)->dev_instance;
}

/* Encapsulate b for one endpoint, and return its next node */
always_inline u32
vxlan_p2mp_encap_one (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b, u32 sw_if_index,
		      vxlan_endpoint_t *ep, u32 flow_hash, u8 is_unicast, u8 is_ip4, u64 *n_bytes)
{
  u8 const underlay_hdr_len = is_ip4 ? sizeof (ip4_vxlan_header_t) : sizeof (ip6_vxlan_header_t);
  u16 const l3_len = is_ip4 ? sizeof (ip4_header_t) : sizeof (ip6_header_t);
  u32 const outer_packet_csum_offload_flags =
    is_ip4 ? (VNET_BUFFER_OFFLOAD_F_OUTER_IP_CKSUM | VNET_BUFFER_OFFLOAD_F_TNL_VXLAN) :
	     (VNET_BUFFER_OFFLOAD_F_OUTER_UDP_CKSUM | VNET_BUFFER_OFFLOAD_F_TNL_VXLAN);

  vnet_buffer (b)->ip.adj_index[VLIB_TX] = ep->next_dpo.dpoi_index;
  ASSERT (ep->rewrite_header.data_bytes == underlay_hdr_len);
  vnet_rewrite_one_header (*ep, vlib_buffer_get_current (b), underlay_hdr_len);
  vlib_buffer_advance (b, -underlay_hdr_len);
  void *underlay = vlib_buffer_get_current (b);
  u32 len = vlib_buffer_length_in_chain (vm, b);
  u16 payload_l = clib_host_to_net_u16 (len - l3_len);

  udp_header_t *udp;
  ip4_header_t *ip4 = NULL;
  qos_bits_t ip4_tos = 0;
  ip6_header_t *ip6 = NULL;
  u8 *l3;
  if (is_ip4)
    {
      ip4_vxlan_header_t *hdr = underlay;
      ip4 = &hdr->ip4;
      ip4->length = clib_host_to_net_u16 (len);
      if (PREDICT_FALSE (b->flags & VNET_BUFFER_F_QOS_DATA_VALID))
	{
	  ip4_tos = vnet_buffer2 (b)->qos.bits;
	  ip4->tos = ip4_tos;
	}
      l3 = (u8 *) ip4;
      udp = &hdr->udp;
    }
  else
    {
      ip6_vxlan_header_t *hdr = underlay;
      ip6 = &hdr->ip6;
      ip6->payload_length = payload_l;
      l3 = (u8 *) ip6;
      udp = &hdr->udp;
    }

  udp->length = payload_l;
  udp->src_port = flow_hash;

  if (b->flags & VNET_BUFFER_F_OFFLOAD)
    {
      vnet_buffer2 (b)->outer_l3_hdr_offset = l3 - b->data;
      vnet_buffer2 (b)->outer_l4_hdr_offset = (u8 *) udp - b->data;
      vnet_buffer_offload_flags_set (b, outer_packet_csum_offload_flags);
    }
  else if (is_ip4)
    {
      ip_csum_t sum = ip4->checksum;
      sum = ip_csum_update (sum, 0, ip4->length, ip4_header_t, length /* changed member */);
      if (PREDICT_FALSE (ip4_tos))
	sum = ip_csum_update (sum, 0, ip4_tos, ip4_header_t, tos /* changed member */);
      ip4->checksum = ip_csum_fold (sum);
    }
  else
    {
      int bogus = 0;
      udp->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip6, &bogus);
      ASSERT (bogus == 0);
      if (udp->checksum == 0)
	udp->checksum = 0xffff;
    }

  vnet_buffer (b)->ip.flow_hash = flow_hash;
  *n_bytes += len;

  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
    {
      vxlan_p2mp_encap_trace_t *tr = vlib_add_trace (vm, node, b, sizeof (*tr));
      vxlan_tunnel_t *t = vxlan_p2mp_tx_tunnel (sw_if_index);
      tr->tunnel_index = t->dev_instance;
      tr->vni = t->vni;
      tr->dst = ep->dst;
      tr->remote_index = ep->remote_index;
      tr->is_unicast = is_unicast;
    }

  return ep->next_dpo.dpoi_next_node;
}

always_inline uword
vxlan_p2mp_encap_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame,
			 u8 is_ip4)
{
  vxlan_p2mp_main_t *vpm = &vxlan_p2mp_main;
  vlib_combined_counter_main_t *tx_counter =
    vnet_get_main ()->interface_main.combined_sw_if_counters + VNET_INTERFACE_COUNTER_TX;
  u32 pkts_flooded = 0, pkts_unicast = 0, replicas_failed = 0;
  u32 n_tx_pkts = 0;
  u64 n_tx_bytes = 0;
  u32 sw_if_index0 = ~0;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 *from = vlib_frame_vector_args (from_frame);
  u32 n_left_from = from_frame->n_vectors;
  u32 next_index = node->cached_next_index;
  u32 *to_next, n_left_to_next;

  vlib_get_buffers (vm, from, bufs, n_left_from);
  vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

  while (n_left_from > 0)
    {
      /* count TX once for each run of frames on the same interface */
      if (sw_if_index0 != vnet_buffer (b[0])->sw_if_index[VLIB_TX])
	{
	  if (n_tx_pkts)
	    vlib_increment_combined_counter (tx_counter, vm->thread_index, sw_if_index0, n_tx_pkts,
					     n_tx_bytes);
	  n_tx_pkts = 0;
	  n_tx_bytes = 0;
	  sw_if_index0 = vnet_buffer (b[0])->sw_if_index[VLIB_TX];
	}

      vlib_buffer_t *b0 = b[0];
      u32 bi0 = from[0];
      u32 flow_hash0 = vnet_l2_compute_flow_hash (b0);
      u32 flags0 = b0->flags;
      u32 next0 = VXLAN_P2MP_ENCAP_NEXT_DROP;
      u32 *eps = 0;
      u32 n_eps = 0;

      from++;
      b++;
      n_left_from--;

      if (flags0 & VNET_BUFFER_F_L2_REMOTE_TX)
	{
	  u32 ep_index0 = vnet_buffer (b0)->l2.remote;

	  if (PREDICT_FALSE (pool_is_free_index (vpm->endpoint_pool, ep_index0)))
	    b0->error = node->errors[VXLAN_P2MP_ENCAP_ERROR_INVALID_REMOTE];
	  else
	    {
	      next0 = vxlan_p2mp_encap_one (vm, node, b0, sw_if_index0,
					    pool_elt_at_index (vpm->endpoint_pool, ep_index0),
					    flow_hash0, 1, is_ip4, &n_tx_bytes);
	      n_tx_pkts++;
	      pkts_unicast++;
	    }
	  /* Both flags end here. Clearing them before the rewrite costs 5 to 9
	   * clocks per packet. */
	  b0->flags &= ~(VNET_BUFFER_F_L2_REMOTE_RX | VNET_BUFFER_F_L2_REMOTE_TX);
	}
      else
	{
	  /* Read the vector once: the control plane may publish a new one, see
	   * vxlan_endpoints_publish */
	  eps = clib_atomic_load_acq_n (&vxlan_p2mp_tx_tunnel (sw_if_index0)->endpoint_indices);
	  n_eps = vec_len (eps);
	  if (PREDICT_FALSE (n_eps == 0))
	    b0->error = node->errors[VXLAN_P2MP_ENCAP_ERROR_NO_ENDPOINTS];
	}

      /* unicast or dropped: only b0 */
      if (n_eps == 0)
	{
	  to_next[0] = bi0;
	  to_next += 1;
	  n_left_to_next -= 1;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bi0,
					   next0);
	  if (PREDICT_FALSE (0 == n_left_to_next))
	    {
	      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
	      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);
	    }
	  continue;
	}

      pkts_flooded++;

      /* the copies must not have this flag either */
      b0->flags &= ~VNET_BUFFER_F_L2_REMOTE_RX;

      /* Replicate to all endpoints; the original buffer is used for the last one. */
      for (u32 ei = 0; ei < n_eps; ei++)
	{
	  vxlan_endpoint_t *ep = pool_elt_at_index (vpm->endpoint_pool, eps[ei]);

	  if (ei + 1 < n_eps)
	    clib_prefetch_load (pool_elt_at_index (vpm->endpoint_pool, eps[ei + 1]));

	  u32 bic;
	  vlib_buffer_t *bc;

	  if (ei < n_eps - 1)
	    {
	      bc = vlib_buffer_copy (vm, b0);
	      if (PREDICT_FALSE (bc == NULL))
		{
		  replicas_failed++;
		  continue;
		}
	      bic = vlib_get_buffer_index (vm, bc);
	    }
	  else
	    {
	      bic = bi0;
	      bc = b0;
	    }

	  u32 next = vxlan_p2mp_encap_one (vm, node, bc, sw_if_index0, ep, flow_hash0, 0, is_ip4,
					   &n_tx_bytes);
	  n_tx_pkts++;
	  to_next[0] = bic;
	  to_next += 1;
	  n_left_to_next -= 1;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next, n_left_to_next, bic,
					   next);
	  if (PREDICT_FALSE (0 == n_left_to_next))
	    {
	      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
	      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);
	    }
	}
    }

  vlib_put_next_frame (vm, node, next_index, n_left_to_next);

  if (n_tx_pkts)
    vlib_increment_combined_counter (tx_counter, vm->thread_index, sw_if_index0, n_tx_pkts,
				     n_tx_bytes);
  vlib_node_increment_counter (vm, node->node_index, VXLAN_P2MP_ENCAP_ERROR_FLOODED, pkts_flooded);
  vlib_node_increment_counter (vm, node->node_index, VXLAN_P2MP_ENCAP_ERROR_UNICAST, pkts_unicast);
  if (PREDICT_FALSE (replicas_failed))
    vlib_node_increment_counter (vm, node->node_index, VXLAN_P2MP_ENCAP_ERROR_REPLICATION_FAILED,
				 replicas_failed);
  return from_frame->n_vectors;
}

VLIB_NODE_FN (vxlan4_p2mp_encap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame)
{
  return vxlan_p2mp_encap_inline (vm, node, from_frame, /* is_ip4 */ 1);
}

VLIB_NODE_FN (vxlan6_p2mp_encap_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *from_frame)
{
  return vxlan_p2mp_encap_inline (vm, node, from_frame, /* is_ip4 */ 0);
}

VLIB_REGISTER_NODE (vxlan4_p2mp_encap_node) = {
  .name = "vxlan4-p2mp-encap",
  .vector_size = sizeof (u32),
  .format_trace = format_vxlan_p2mp_encap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (vxlan_p2mp_encap_error_counters),
  .error_counters = vxlan_p2mp_encap_error_counters,
  .n_next_nodes = VXLAN_P2MP_ENCAP_N_NEXT,
  .next_nodes = {
    [VXLAN_P2MP_ENCAP_NEXT_DROP] = "error-drop",
  },
};

VLIB_REGISTER_NODE (vxlan6_p2mp_encap_node) = {
  .name = "vxlan6-p2mp-encap",
  .vector_size = sizeof (u32),
  .format_trace = format_vxlan_p2mp_encap_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (vxlan_p2mp_encap_error_counters),
  .error_counters = vxlan_p2mp_encap_error_counters,
  .n_next_nodes = VXLAN_P2MP_ENCAP_N_NEXT,
  .next_nodes = {
    [VXLAN_P2MP_ENCAP_NEXT_DROP] = "error-drop",
  },
};
