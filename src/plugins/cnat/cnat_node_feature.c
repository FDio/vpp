/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#include <vlib/api/api.h>
#include <cnat/cnat_node.h>
#include <cnat/cnat_translation.h>
#include <cnat/cnat_inline.h>
#include <cnat/cnat_src_policy.h>
#include <cnat/cnat_snat_policy.h>
#include <cnat/cnat_feature_hook.h>

#include <vnet/dpo/load_balance.h>
#include <vnet/dpo/load_balance_map.h>

#include <vnet/ip/ip4_inlines.h>
#include <vnet/ip/ip6_inlines.h>

vlib_node_registration_t cnat_input_feature_ip4_node;
vlib_node_registration_t cnat_input_feature_ip6_node;
vlib_node_registration_t cnat_output_feature_ip4_node;
vlib_node_registration_t cnat_output_feature_ip6_node;

static_always_inline cnat_timestamp_rewrite_t *
cnat_input_feature_new_flow_inline (vlib_main_t *vm, vlib_buffer_t *b, ip_address_family_t af,
				    cnat_timestamp_t *ts)
{
  cnat_main_t *cm = &cnat_main;
  const cnat_translation_t *ct = NULL;
  cnat_timestamp_rewrite_t *rw = NULL;
  cnat_client_t *cc;
  ip_protocol_t iproto;
  index_t trk0_i;
  cnat_ep_trk_t *trk0;
  u32 dpoi_index = -1;
  ip4_header_t *ip4 = NULL;
  ip6_header_t *ip6 = NULL;
  udp_header_t *udp0;
  index_t cti;

  if (AF_IP4 == af)
    {
      ip4 = vlib_buffer_get_current (b);
      udp0 = (udp_header_t *) (ip4 + 1);
    }
  else
    {
      ip6 = vlib_buffer_get_current (b);
      udp0 = (udp_header_t *) (ip6 + 1);
    }

  u32 fwd_fib_index = vnet_buffer (b)->ip.fib_index;
  cc = AF_IP4 == af ? cnat_client_ip4_find (&ip4->dst_address, fwd_fib_index) :
		      cnat_client_ip6_find (&ip6->dst_address, fwd_fib_index);
  if (!cc)
    return NULL; /* dst address is not a vip */

  iproto = AF_IP4 == af ? ip4->protocol : ip6->protocol;

  ct = cnat_find_translation (cc->parent_cci, clib_host_to_net_u16 (udp0->dst_port), iproto);
  if (!ct)
    /* Don't translate, follow fib  */
    return NULL;

  cti = ct - cnat_translation_pool;
  if (!(cm->metrics_flags & CNAT_METRICS_TRANSLATION))
    vlib_increment_combined_counter (&cnat_translation_counters, vm->thread_index, cti, 1,
				     vlib_buffer_length_in_chain (vm, b));

  /* add the rewrite object */
  rw = &ts->cts_rewrites[CNAT_LOCATION_INPUT];
  ts->ts_rw_bm |= 1 << CNAT_LOCATION_INPUT;

  rw->cts_lbi = (u32) ~0;
  rw->cts_dpoi_next_node = CTS_DPOI_NEXT_UNSET;
  /* record the forward-direction fib_index in the canonical FIB slot */
  ts->cts_rewrites[CNAT_LOCATION_FIB].rw_fib_index = vnet_buffer (b)->ip.fib_index;

  cnat_make_buffer_5tuple (b, af, &rw->tuple, 0 /* iph_offset */, 0 /* swap */);

  /* session table miss */
  trk0 = cnat_load_balance (ct, af, ip4, ip6, &dpoi_index, cm->maglev_len);

  if (PREDICT_FALSE (!trk0))
    {
      /* Load balance is empty or not resolved, drop  */
      if (cm->metrics_flags & CNAT_METRICS_TRANSLATION)
	vlib_increment_simple_counter (&cnat_translation_drops_no_backends, vm->thread_index, cti,
				       1);
      rw->cts_dpoi_next_node = IP_LOOKUP_NEXT_DROP;
      return (rw);
    }
  /* Feature-arc DNAT puts the reverse rewrite in ip4/6-output (after L2
   * rewrite), which cannot redirect packets across VRFs. Cross-VRF VIPs
   * must use FIB DPO mode (ip4/6-cnat-tx + ip4/6-cnat-return). */
  if (PREDICT_FALSE (trk0->ct_fib_idx != fwd_fib_index &&
		     !(ct->flags & CNAT_TR_FLAG_NO_RETURN_SESSION)))
    {
      rw->cts_flags |= CNAT_TS_RW_FLAG_CROSS_VRF_DROP;
      rw->cts_dpoi_next_node = IP_LOOKUP_NEXT_DROP;
      return (rw);
    }
  trk0_i = trk0 - cnat_ep_trk_pool;
  /* never source nat in this node */
  ip46_address_copy (&rw->tuple.ip[VLIB_TX], &ip_addr_46 (&trk0->ct_ep[VLIB_TX].ce_ip));
  rw->tuple.port[VLIB_TX] = trk0->ct_ep[VLIB_TX].ce_port ?
			      clib_host_to_net_u16 (trk0->ct_ep[VLIB_TX].ce_port) :
			      rw->tuple.port[VLIB_TX];

  cnat_session_bind_metrics (ts, cti, trk0_i, vm->thread_index, cm->metrics_flags);
  if (!(trk0->ct_flags & CNAT_TRK_FLAG_NO_NAT) && trk0->ct_fib_idx != fwd_fib_index)
    cnat_rw_set_tx_fib_index (rw, trk0->ct_fib_idx);
  if (trk0->ct_flags & CNAT_TRK_FLAG_NO_NAT)
    {
      const dpo_id_t *dpo0;
      const load_balance_t *lb1;

      lb1 = load_balance_get (trk0->ct_dpo.dpoi_index);
      /* Assume backend has exactly one item in LB :: FIXME */
      dpo0 = load_balance_get_bucket_i (lb1, 0);

      rw->cts_dpoi_next_node = dpo0->dpoi_next_node;
      rw->cts_lbi = dpo0->dpoi_index;
      rw->cts_flags |= CNAT_TS_RW_FLAG_NO_NAT;
    }

  /* refcnt session in current client */
  cnat_client_cnt_session (cc);
  ts->ts_fwd_cci = cc->parent_cci;
  ts->ts_fwd_fib_index = ct->ct_vip.ce_fib_idx;
  if (ct->flags & CNAT_TR_FLAG_NO_RETURN_SESSION)
    vnet_buffer2 (b)->session.flags |= CNAT_BUFFER_SESSION_FLAG_NO_RETURN;
  else
    {
      cnat_timestamp_rewrite_t *rrw;
      /*
       * Add the reverse flow, located in output
       */
      rrw = &ts->cts_rewrites[CNAT_IS_RETURN + CNAT_LOCATION_OUTPUT];
      ts->ts_rw_bm |= 1 << (CNAT_IS_RETURN + CNAT_LOCATION_OUTPUT);

      rrw->cts_lbi = (u32) ~0;
      rrw->cts_dpoi_next_node = CTS_DPOI_NEXT_UNSET;
      ts->cts_rewrites[CNAT_LOCATION_FIB + CNAT_IS_RETURN].rw_fib_index = trk0->ct_fib_idx;

      cnat_make_buffer_5tuple (b, af, &rrw->tuple, 0 /* iph_offset */, 1 /* swap */);
    }

  return rw;
}

void
cnat_dnat_input_slow_path (vlib_main_t *vm, vlib_buffer_t *b, ip_address_family_t af,
			   cnat_timestamp_t *ts)
{
  cnat_main_t *cm = &cnat_main;
  cnat_timestamp_rewrite_t *rw = cnat_input_feature_new_flow_inline (vm, b, af, ts);
  if (ts->ts_rw_bm & (1 << CNAT_LOCATION_INPUT))
    {
      cnat_translation (b, af, &ts->cts_rewrites[CNAT_LOCATION_INPUT], &ts->lifetime,
			cm->tcp_max_age, 0);
      if (cm->metrics_flags && rw && rw->cts_dpoi_next_node != IP_LOOKUP_NEXT_DROP &&
	  ts->ts_cti != INDEX_INVALID)
	{
	  cnat_account_vip_pkt (vm, ts, vlib_buffer_length_in_chain (vm, b), false /* is_return */,
				cm->metrics_flags);
	}
    }
}

always_inline cnat_timestamp_rewrite_t *
cnat_input_feature_svc_chain (vlib_main_t *vm, cnat_main_t *cm, vlib_buffer_t *b,
			      ip_address_family_t af, cnat_timestamp_t *ts)
{
  cnat_timestamp_rewrite_t *rw;

  if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_OK)
    {
      rw = &ts->cts_rewrites[CNAT_LOCATION_INPUT];
      if (ts->ts_rw_bm & (1 << CNAT_LOCATION_INPUT))
	{
	  cnat_translation (b, af, rw, &ts->lifetime, cm->tcp_max_age, 0);
	  if (cm->metrics_flags && rw->cts_dpoi_next_node != IP_LOOKUP_NEXT_DROP &&
	      ts->ts_cti != INDEX_INVALID)
	    {
	      cnat_account_vip_pkt (vm, ts, vlib_buffer_length_in_chain (vm, b),
				    false /* is_return */, cm->metrics_flags);
	    }
	}
      return rw;
    }
  if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_RETURN)
    {
      rw = &ts->cts_rewrites[CNAT_IS_RETURN + CNAT_LOCATION_INPUT];
      if (ts->ts_rw_bm & (1 << (CNAT_IS_RETURN + CNAT_LOCATION_INPUT)))
	{
	  cnat_translation (b, af, rw, &ts->lifetime, cm->tcp_max_age, 0);
	  if (cm->metrics_flags && ts->ts_cti != INDEX_INVALID)
	    {
	      cnat_account_vip_pkt (vm, ts, vlib_buffer_length_in_chain (vm, b),
				    true /* is_return */, cm->metrics_flags);
	    }
	}
      return rw;
    }
  if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_NEW)
    {
      rw = &ts->cts_rewrites[CNAT_LOCATION_INPUT];
      cnat_slow_path_fn_t *f;
      vec_foreach (f, cm->slow_path_input_func)
	{
	  (*f) (vm, b, af, ts);
	  /* Short-circuit — do not run further hooks. */
	  if (rw->cts_dpoi_next_node == CTS_DPOI_NEXT_DROP)
	    return rw;
	}
      return rw;
    }

  /* IS_ERR / IS_DONE: return the slot initialised to sentinel values
   * (cts_dpoi_next_node == ~0, cts_lbi == ~0) so cnat_set_rw_next_node
   * leaves next unchanged. */
  return &ts->cts_rewrites[CNAT_LOCATION_INPUT];
}

static_always_inline void
cnat_input_set_drop_error (vlib_node_runtime_t *node, vlib_buffer_t *b,
			   const cnat_timestamp_rewrite_t *rw, u16 next0)
{
  if (PREDICT_FALSE (next0 == IP_LOOKUP_NEXT_DROP && rw &&
		     (rw->cts_flags & CNAT_TS_RW_FLAG_CROSS_VRF_DROP)))
    b->error = node->errors[CNAT_ERROR_CROSS_VRF_NO_RETURN];
}

always_inline uword
cnat_input_feature_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame,
		       ip_address_family_t af, u8 do_trace)
{
  u32 n_left, *from;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
  vlib_buffer_t **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next;
  cnat_main_t *cm = &cnat_main;

  cnat_timestamp_rewrite_t *rw[4];
  cnat_timestamp_t *ts[4];

  from = vlib_frame_vector_args (frame);
  n_left = frame->n_vectors;
  next = nexts;
  vlib_get_buffers (vm, from, bufs, n_left);

  /* kickstart out state */
  if (n_left >= 4)
    {
      vnet_feature_next_u16 (&next[0], b[0]);
      vnet_feature_next_u16 (&next[1], b[1]);
      vnet_feature_next_u16 (&next[2], b[2]);
      vnet_feature_next_u16 (&next[3], b[3]);

      ts[0] = cnat_timestamp_get (b[0]->flow_id);
      ts[1] = cnat_timestamp_get (b[1]->flow_id);
      ts[2] = cnat_timestamp_get (b[2]->flow_id);
      ts[3] = cnat_timestamp_get (b[3]->flow_id);
    }

  while (n_left >= 4)
    {

      rw[0] = cnat_input_feature_svc_chain (vm, cm, b[0], af, ts[0]);
      rw[1] = cnat_input_feature_svc_chain (vm, cm, b[1], af, ts[1]);
      rw[2] = cnat_input_feature_svc_chain (vm, cm, b[2], af, ts[2]);
      rw[3] = cnat_input_feature_svc_chain (vm, cm, b[3], af, ts[3]);

      cnat_set_rw_next_node (b[0], rw[0], &next[0], 1 /* allow_tx_fib */);
      cnat_set_rw_next_node (b[1], rw[1], &next[1], 1 /* allow_tx_fib */);
      cnat_set_rw_next_node (b[2], rw[2], &next[2], 1 /* allow_tx_fib */);
      cnat_set_rw_next_node (b[3], rw[3], &next[3], 1 /* allow_tx_fib */);

      cnat_input_set_drop_error (node, b[0], rw[0], next[0]);
      cnat_input_set_drop_error (node, b[1], rw[1], next[1]);
      cnat_input_set_drop_error (node, b[2], rw[2], next[2]);
      cnat_input_set_drop_error (node, b[3], rw[3], next[3]);

      if (PREDICT_FALSE (do_trace))
	{
	  cnat_add_trace (vm, node, b[0], ts[0], rw[0]);
	  cnat_add_trace (vm, node, b[1], ts[1], rw[1]);
	  cnat_add_trace (vm, node, b[2], ts[2], rw[2]);
	  cnat_add_trace (vm, node, b[3], ts[3], rw[3]);
	}

      /* Prefetch next iteration. */
      if (n_left >= 8)
	{
	  vnet_feature_next_u16 (&next[4], b[4]);
	  vnet_feature_next_u16 (&next[5], b[5]);
	  vnet_feature_next_u16 (&next[6], b[6]);
	  vnet_feature_next_u16 (&next[7], b[7]);

	  ts[0] = cnat_timestamp_get (b[4]->flow_id);
	  ts[1] = cnat_timestamp_get (b[5]->flow_id);
	  ts[2] = cnat_timestamp_get (b[6]->flow_id);
	  ts[3] = cnat_timestamp_get (b[7]->flow_id);

	  vlib_prefetch_buffer_data (b[4], LOAD);
	  vlib_prefetch_buffer_data (b[5], LOAD);
	  vlib_prefetch_buffer_data (b[6], LOAD);
	  vlib_prefetch_buffer_data (b[7], LOAD);
	}

      if (n_left >= 12)
	{
	  vlib_prefetch_buffer_header (b[8], LOAD);
	  vlib_prefetch_buffer_header (b[9], LOAD);
	  vlib_prefetch_buffer_header (b[10], LOAD);
	  vlib_prefetch_buffer_header (b[11], LOAD);
	}

      b += 4;
      next += 4;
      n_left -= 4;
    }

  while (n_left > 0)
    {
      vnet_feature_next_u16 (&next[0], b[0]);
      ts[0] = cnat_timestamp_get (b[0]->flow_id);

      rw[0] = cnat_input_feature_svc_chain (vm, cm, b[0], af, ts[0]);
      cnat_set_rw_next_node (b[0], rw[0], &next[0], 1 /* allow_tx_fib */);
      cnat_input_set_drop_error (node, b[0], rw[0], next[0]);

      if (PREDICT_FALSE (do_trace))
	cnat_add_trace (vm, node, b[0], ts[0], rw[0]);

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);

  return frame->n_vectors;
}

VLIB_NODE_FN (cnat_input_feature_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)))
    return cnat_input_feature_fn (vm, node, frame, AF_IP4, 1 /* do_trace */);
  return cnat_input_feature_fn (vm, node, frame, AF_IP4, 0 /* do_trace */);
}

VLIB_REGISTER_NODE (cnat_input_feature_ip4_node) = {
  .name = "cnat-input-ip4",
  .vector_size = sizeof (u32),
  .format_trace = format_cnat_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CNAT_N_ERROR,
  .error_strings = cnat_error_strings,
  .sibling_of = "ip4-lookup",
};

VNET_FEATURE_INIT (cnat_in_ip4_feature, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "cnat-input-ip4",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip4-fa"),
  .runs_after = VNET_FEATURES ("cnat-lookup-ip4"),
};

VLIB_NODE_FN (cnat_input_feature_ip6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)))
    return cnat_input_feature_fn (vm, node, frame, AF_IP6, 1 /* do_trace */);
  return cnat_input_feature_fn (vm, node, frame, AF_IP6, 0 /* do_trace */);
}

VLIB_REGISTER_NODE (cnat_input_feature_ip6_node) = {
  .name = "cnat-input-ip6",
  .vector_size = sizeof (u32),
  .format_trace = format_cnat_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CNAT_N_ERROR,
  .error_strings = cnat_error_strings,
  .sibling_of = "ip6-lookup",
};

VNET_FEATURE_INIT (cnat_in_ip6_feature, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "cnat-input-ip6",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip6-fa"),
  .runs_after = VNET_FEATURES ("cnat-lookup-ip6"),
};

static_always_inline cnat_timestamp_rewrite_t *
cnat_output_feature_new_flow_inline (vlib_main_t *vm, vlib_buffer_t *b, ip_address_family_t af,
				     cnat_timestamp_t *ts)
{
  cnat_timestamp_rewrite_t *rw = NULL;

  u32 fwd_fib_index = vnet_buffer (b)->ip.fib_index;
  cnat_snat_policy_entry_t *cpe = cnat_snat_policy_entry_get__ (af, fwd_fib_index);
  if (!cpe)
    return 0; /* no policy for this vrf */

  int rv;
  u16 sport;
  u8 do_snat = 0;
  u32 iph_offset = vnet_buffer (b)->ip.save_rewrite_length;

  /* new session */
  rw = &ts->cts_rewrites[CNAT_LOCATION_OUTPUT];
  cnat_make_buffer_5tuple (b, af, &rw->tuple, iph_offset, 0 /* swap */);

  if (PREDICT_FALSE (rw->tuple.iproto == 0))
    return NULL;

  do_snat = cpe->snat_policy (&rw->tuple, cpe, b, af);
  if (do_snat != 1)
    return (NULL);

  ts->ts_rw_bm |= 1 << (CNAT_LOCATION_OUTPUT);

  rw->cts_lbi = (u32) ~0;
  rw->cts_dpoi_next_node = CTS_DPOI_NEXT_UNSET;
  rw->rw_fib_index = ~0;

  if (AF_IP4 == af)
    {
      if (!(cpe->snat_ip4.ce_flags & CNAT_EP_FLAG_RESOLVED))
	{
	  rw->cts_dpoi_next_node = CNAT_FEATURE_NEXT_DROP;
	  return (rw);
	}
      cnat_node_select_ip4 (&rw->tuple.ip[VLIB_RX].ip4, &ip_addr_v4 (&cpe->snat_ip4.ce_ip),
			    cpe->snat_ip4_mask);
    }
  else
    {
      if (!(cpe->snat_ip6.ce_flags & CNAT_EP_FLAG_RESOLVED))
	{
	  rw->cts_dpoi_next_node = CNAT_FEATURE_NEXT_DROP;
	  return (rw);
	}
      cnat_node_select_ip6 (&rw->tuple.ip[VLIB_RX].ip6, &ip_addr_v6 (&cpe->snat_ip6.ce_ip),
			    cpe->snat_ip6_mask);
    }

  sport = 0;
  rv = cnat_allocate_port (fwd_fib_index, &sport, rw->tuple.iproto);
  if (rv)
    {
      vlib_node_registration_t *node =
	(AF_IP4 == af) ? &cnat_output_feature_ip4_node : &cnat_output_feature_ip6_node;
      vlib_node_increment_counter (vm, node->index, CNAT_ERROR_EXHAUSTED_PORTS, 1);
      rw->cts_dpoi_next_node = CNAT_FEATURE_NEXT_DROP;
      return (rw);
    }
  rw->tuple.port[VLIB_RX] = sport;

  /* For ICMP, both src and dst port fields store the identifier.
   * Set port[VLIB_TX] to the allocated sport so the return session
   * key matches the forward session's identifier. */
  if (rw->tuple.iproto == IP_PROTOCOL_ICMP || rw->tuple.iproto == IP_PROTOCOL_ICMP6)
    rw->tuple.port[VLIB_TX] = sport;

  rw->cts_lbi = INDEX_INVALID;
  rw->cts_flags |= CNAT_TS_RW_FLAG_HAS_ALLOCATED_PORT;
  /* needed by cnat_timestamp_rewrite_free to return the allocated port */
  rw->rw_fib_index = fwd_fib_index;
  /* record the forward-direction fib_index in the canonical FIB slot
   * for reverse session reconstruction via cnat_get_rsession_from_ts */
  ts->cts_rewrites[CNAT_LOCATION_FIB].rw_fib_index = fwd_fib_index;

  /*
   * Add the reverse flow, located in input
   */
  cnat_timestamp_rewrite_t *rrw;

  rrw = &ts->cts_rewrites[CNAT_IS_RETURN + CNAT_LOCATION_INPUT];
  ts->ts_rw_bm |= 1 << (CNAT_IS_RETURN + CNAT_LOCATION_INPUT);

  rrw->cts_lbi = (u32) ~0;
  rrw->cts_dpoi_next_node = CTS_DPOI_NEXT_UNSET;
  /* record the return-direction fib_index in the canonical FIB slot */
  ts->cts_rewrites[CNAT_IS_RETURN + CNAT_LOCATION_FIB].rw_fib_index =
    AF_IP4 == af ? cpe->ret_fib_index4 : cpe->ret_fib_index6;

  cnat_make_buffer_5tuple (b, af, &rrw->tuple, iph_offset, 1 /* swap */);

  return rw;
}

void
cnat_snat_output_slow_path (vlib_main_t *vm, vlib_buffer_t *b, ip_address_family_t af,
			    cnat_timestamp_t *ts)
{
  cnat_main_t *cm = &cnat_main;
  u32 iph_offset = vnet_buffer (b)->ip.save_rewrite_length;
  cnat_output_feature_new_flow_inline (vm, b, af, ts);
  if (ts->ts_rw_bm & (1 << CNAT_LOCATION_OUTPUT))
    cnat_translation (b, af, &ts->cts_rewrites[CNAT_LOCATION_OUTPUT], &ts->lifetime,
		      cm->tcp_max_age, iph_offset);
}

always_inline cnat_timestamp_rewrite_t *
cnat_output_feature_svc_chain (vlib_main_t *vm, cnat_main_t *cm, vlib_buffer_t *b,
			       ip_address_family_t af, cnat_timestamp_t *ts)
{
  cnat_timestamp_rewrite_t *rw;
  u32 iph_offset = vnet_buffer (b)->ip.save_rewrite_length;

  if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_OK)
    {
      rw = &ts->cts_rewrites[CNAT_LOCATION_OUTPUT];
      if (ts->ts_rw_bm & (1 << CNAT_LOCATION_OUTPUT))
	cnat_translation (b, af, rw, &ts->lifetime, cm->tcp_max_age, iph_offset);
      return rw;
    }
  if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_RETURN)
    {
      rw = &ts->cts_rewrites[CNAT_IS_RETURN + CNAT_LOCATION_OUTPUT];
      if (ts->ts_rw_bm & (1 << (CNAT_IS_RETURN + CNAT_LOCATION_OUTPUT)))
	{
	  cnat_translation (b, af, rw, &ts->lifetime, cm->tcp_max_age, iph_offset);
	  if (cm->metrics_flags && ts->ts_cti != INDEX_INVALID)
	    {
	      uword tot_len = vlib_buffer_length_in_chain (vm, b);
	      uword l3_bytes = (tot_len > iph_offset) ? (tot_len - iph_offset) : 0;
	      cnat_account_vip_pkt (vm, ts, l3_bytes, true /* is_return */, cm->metrics_flags);
	    }
	}
      return rw;
    }
  if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_NEW)
    {
      rw = &ts->cts_rewrites[CNAT_LOCATION_OUTPUT];
      cnat_slow_path_fn_t *f;
      vec_foreach (f, cm->slow_path_output_func)
	{
	  (*f) (vm, b, af, ts);
	  /* Short-circuit — do not run further hooks. */
	  if (rw->cts_dpoi_next_node == CTS_DPOI_NEXT_DROP)
	    return rw;
	}
      return rw;
    }

  /* IS_ERR / IS_DONE: return the slot initialised to sentinel values
   * (cts_dpoi_next_node == ~0, cts_lbi == ~0) so cnat_set_rw_next_node
   * leaves next unchanged. */
  return &ts->cts_rewrites[CNAT_LOCATION_OUTPUT];
}

/* output feature node, creates snat sessions when required and
 * translates back for existing sessions */
always_inline uword
cnat_output_feature_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame,
			ip_address_family_t af, u8 do_trace)
{
  u32 n_left, *from;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
  vlib_buffer_t **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next;
  cnat_main_t *cm = &cnat_main;
  cnat_timestamp_rewrite_t *rw[4];
  cnat_timestamp_t *ts[4];

  from = vlib_frame_vector_args (frame);
  n_left = frame->n_vectors;
  next = nexts;
  vlib_get_buffers (vm, from, bufs, n_left);

  /* kickstart out state */
  if (n_left >= 4)
    {
      vnet_feature_next_u16 (&next[0], b[0]);
      vnet_feature_next_u16 (&next[1], b[1]);
      vnet_feature_next_u16 (&next[2], b[2]);
      vnet_feature_next_u16 (&next[3], b[3]);

      ts[0] = cnat_timestamp_get (b[0]->flow_id);
      ts[1] = cnat_timestamp_get (b[1]->flow_id);
      ts[2] = cnat_timestamp_get (b[2]->flow_id);
      ts[3] = cnat_timestamp_get (b[3]->flow_id);
    }

  while (n_left >= 4)
    {

      rw[0] = cnat_output_feature_svc_chain (vm, cm, b[0], af, ts[0]);
      rw[1] = cnat_output_feature_svc_chain (vm, cm, b[1], af, ts[1]);
      rw[2] = cnat_output_feature_svc_chain (vm, cm, b[2], af, ts[2]);
      rw[3] = cnat_output_feature_svc_chain (vm, cm, b[3], af, ts[3]);

      cnat_set_rw_next_node (b[0], rw[0], &next[0], 0 /* allow_tx_fib */);
      cnat_set_rw_next_node (b[1], rw[1], &next[1], 0 /* allow_tx_fib */);
      cnat_set_rw_next_node (b[2], rw[2], &next[2], 0 /* allow_tx_fib */);
      cnat_set_rw_next_node (b[3], rw[3], &next[3], 0 /* allow_tx_fib */);

      /* Prefetch next iteration. */

      if (n_left >= 8)
	{
	  vnet_feature_next_u16 (&next[4], b[4]);
	  vnet_feature_next_u16 (&next[5], b[5]);
	  vnet_feature_next_u16 (&next[6], b[6]);
	  vnet_feature_next_u16 (&next[7], b[7]);

	  ts[0] = cnat_timestamp_get (b[4]->flow_id);
	  ts[1] = cnat_timestamp_get (b[5]->flow_id);
	  ts[2] = cnat_timestamp_get (b[6]->flow_id);
	  ts[3] = cnat_timestamp_get (b[7]->flow_id);

	  vlib_prefetch_buffer_data (b[4], LOAD);
	  vlib_prefetch_buffer_data (b[5], LOAD);
	  vlib_prefetch_buffer_data (b[6], LOAD);
	  vlib_prefetch_buffer_data (b[7], LOAD);
	}

      if (n_left >= 12)
	{
	  vlib_prefetch_buffer_header (b[8], LOAD);
	  vlib_prefetch_buffer_header (b[9], LOAD);
	  vlib_prefetch_buffer_header (b[10], LOAD);
	  vlib_prefetch_buffer_header (b[11], LOAD);
	}

      if (PREDICT_FALSE (do_trace))
	{
	  cnat_add_trace (vm, node, b[0], ts[0], rw[0]);
	  cnat_add_trace (vm, node, b[1], ts[1], rw[1]);
	  cnat_add_trace (vm, node, b[2], ts[2], rw[2]);
	  cnat_add_trace (vm, node, b[3], ts[3], rw[3]);
	}

      b += 4;
      next += 4;
      n_left -= 4;
    }

  while (n_left > 0)
    {
      /* By default follow arc default next */
      vnet_feature_next_u16 (&next[0], b[0]);

      ts[0] = cnat_timestamp_get (b[0]->flow_id);
      rw[0] = cnat_output_feature_svc_chain (vm, cm, b[0], af, ts[0]);
      cnat_set_rw_next_node (b[0], rw[0], &next[0], 0 /* allow_tx_fib */);

      if (PREDICT_FALSE (do_trace))
	cnat_add_trace (vm, node, b[0], ts[0], rw[0]);

      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);

  return frame->n_vectors;
}
VLIB_NODE_FN (cnat_output_feature_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)))
    return cnat_output_feature_fn (vm, node, frame, AF_IP4, 1 /* do_trace */);
  return cnat_output_feature_fn (vm, node, frame, AF_IP4, 0 /* do_trace */);
}

VLIB_REGISTER_NODE (cnat_output_feature_ip4_node) = {
  .name = "cnat-output-ip4",
  .vector_size = sizeof (u32),
  .format_trace = format_cnat_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CNAT_N_ERROR,
  .error_strings = cnat_error_strings,
  .n_next_nodes = CNAT_FEATURE_N_NEXT,
  .next_nodes = {
      [CNAT_FEATURE_NEXT_DROP] = "error-drop",
  },
};

VNET_FEATURE_INIT (cnat_out_ip4_feature, static) = {
  .arc_name = "ip4-output",
  .node_name = "cnat-output-ip4",
  .runs_before = VNET_FEATURES ("gso-ip4", "cnat-writeback-ip4"),
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip4-fa"),
};

VLIB_NODE_FN (cnat_output_feature_ip6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)))
    return cnat_output_feature_fn (vm, node, frame, AF_IP6, 1 /* do_trace */);
  return cnat_output_feature_fn (vm, node, frame, AF_IP6, 0 /* do_trace */);
}

VLIB_REGISTER_NODE (cnat_output_feature_ip6_node) = {
  .name = "cnat-output-ip6",
  .vector_size = sizeof (u32),
  .format_trace = format_cnat_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CNAT_N_ERROR,
  .error_strings = cnat_error_strings,
  .n_next_nodes = CNAT_FEATURE_N_NEXT,
  .next_nodes = {
      [CNAT_FEATURE_NEXT_DROP] = "error-drop",
  },
};

VNET_FEATURE_INIT (cnat_out_ip6_feature, static) = {
  .arc_name = "ip6-output",
  .node_name = "cnat-output-ip6",
  .runs_before = VNET_FEATURES ("gso-ip6", "cnat-writeback-ip6"),
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip6-fa"),
};
