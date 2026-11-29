/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#include <vlib/api/api.h>
#include <cnat/cnat_node.h>
#include <cnat/cnat_inline.h>
#include <vnet/fib/fib_table.h>
#include <cnat/cnat_src_policy.h>

vlib_node_registration_t cnat_vip_ip4_node;
vlib_node_registration_t cnat_vip_ip6_node;

static_always_inline cnat_timestamp_rewrite_t *
cnat_vip_feature_new_flow_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
				  ip_address_family_t af, cnat_timestamp_t *ts, cnat_client_t *cc,
				  const cnat_translation_t *ct, index_t *out_trki,
				  const u8 metrics_flags)
{
  cnat_src_policy_main_t *cspm = &cnat_src_policy_main;
  cnat_main_t *cm = &cnat_main;
  cnat_timestamp_rewrite_t *rw = NULL;
  ip4_header_t *ip4 = NULL;
  ip6_header_t *ip6 = NULL;
  ip_protocol_t iproto;
  cnat_ep_trk_t *trk0;
  u32 dpoi_index = -1;
  u8 do_snat = 0;
  index_t cti = ct - cnat_translation_pool;
  int rv;

  *out_trki = CNAT_EP_TRK_INVALID_INDEX;

  if (AF_IP4 == af)
    {
      ip4 = vlib_buffer_get_current (b);
      iproto = ip4->protocol;
    }
  else
    {
      ip6 = vlib_buffer_get_current (b);
      iproto = ip6->protocol;
    }

  fib_protocol_t fproto = ip_address_family_to_fib_proto (af);
  u32 fwd_fib_index = vnet_buffer (b)->ip.fib_index;
  u32 rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  /* rx_sw_if_index == 0 is local0 (host-originated packets); for real L3/BVI
   * interfaces (including l2_to_bvi), use the ingress interface's VRF. */
  u32 client_fib_index = (rx_sw_if_index != (u32) ~0 && rx_sw_if_index != 0) ?
			   fib_table_get_index_for_sw_if_index (fproto, rx_sw_if_index) :
			   fwd_fib_index;

  /* Preserve legacy first-packet-per-new-flow accounting when full per-packet
   * translation metrics are disabled (CNAT_METRICS_NONE or BACKEND-only). */
  if (!(metrics_flags & CNAT_METRICS_TRANSLATION))
    vlib_increment_combined_counter (&cnat_translation_counters, vm->thread_index, cti, 1,
				     vlib_buffer_length_in_chain (vm, b));

  /* add the rewrite object */
  rw = &ts->cts_rewrites[CNAT_LOCATION_FIB];
  ts->ts_rw_bm |= 1 << CNAT_LOCATION_FIB;
  rw->rw_fib_index = client_fib_index;

  trk0 = cnat_load_balance (ct, af, ip4, ip6, &dpoi_index, cm->maglev_len);

  if (PREDICT_FALSE (!trk0))
    {
      /* Load balance is empty or not resolved, drop  */
      if (metrics_flags & CNAT_METRICS_TRANSLATION)
	vlib_increment_simple_counter (&cnat_translation_drops_no_backends, vm->thread_index, cti,
				       1);
      rw->cts_dpoi_next_node = CNAT_NODE_VIP_NEXT_DROP;
      return (rw);
    }

  u32 ret_fib_index = (trk0->ct_ep[VLIB_RX].ce_fib_idx != INDEX_INVALID) ?
			trk0->ct_ep[VLIB_RX].ce_fib_idx :
			trk0->ct_fib_idx;
  u8 use_lockless_sport = 0;
  u8 drop_on_exhaustion = 0;
  index_t trk0_i = trk0 - cnat_ep_trk_pool;

  cnat_make_buffer_5tuple (b, af, &rw->tuple, 0 /* iph_offset */, 0 /* swap */);

  ip46_address_copy (&rw->tuple.ip[VLIB_TX], &ip_addr_46 (&trk0->ct_ep[VLIB_TX].ce_ip));
  rw->tuple.port[VLIB_TX] = trk0->ct_ep[VLIB_TX].ce_port ?
			      clib_host_to_net_u16 (trk0->ct_ep[VLIB_TX].ce_port) :
			      rw->tuple.port[VLIB_TX];

  if (!ip_address_is_zero (&trk0->ct_ep[VLIB_RX].ce_ip) && !(trk0->ct_flags & CNAT_TRK_FLAG_NO_NAT))
    {
      /* We source NAT with the translation */
      do_snat = 1;
      ip46_address_copy (&rw->tuple.ip[VLIB_RX], &ip_addr_46 (&trk0->ct_ep[VLIB_RX].ce_ip));
      rw->tuple.port[VLIB_RX] = trk0->ct_ep[VLIB_RX].ce_port ?
				  clib_host_to_net_u16 (trk0->ct_ep[VLIB_RX].ce_port) :
				  rw->tuple.port[VLIB_RX];
      if (cspm->vip_policy != cspm->default_policy && (ct->flags & CNAT_TR_FLAG_ALLOCATE_PORT))
	{
	  rv = cspm->vip_policy (iproto, &rw->tuple.port[VLIB_RX]);
	  if (CNAT_SOURCE_ERROR_USE_DEFAULT == rv)
	    {
	      use_lockless_sport = 1;
	      drop_on_exhaustion = 1;
	    }
	  else if (rv)
	    {
	      if (CNAT_SOURCE_ERROR_EXHAUSTED_PORTS == rv)
		{
		  vlib_node_increment_counter (vm, node->node_index, CNAT_ERROR_EXHAUSTED_PORTS, 1);
		  if (metrics_flags & CNAT_METRICS_TRANSLATION)
		    vlib_increment_simple_counter (&cnat_translation_drops_port_exhausted,
						   vm->thread_index, cti, 1);
		}
	      rw->cts_dpoi_next_node = CNAT_NODE_VIP_NEXT_DROP;
	      return (rw);
	    }
	  else
	    rw->cts_flags |=
	      CNAT_TS_RW_FLAG_HAS_ALLOCATED_PORT | CNAT_TS_RW_FLAG_ALLOC_PORT_DEFAULT_FIB;
	}
      else if (trk0->ct_ep[VLIB_RX].ce_port != 0)
	{
	  /* Fixed non-zero src_ep port: with ALLOCATE_PORT, use it as initial
	   * hint for lockless probing; without ALLOCATE_PORT, drop on
	   * collision rather than overwriting an active return session. */
	  if (ct->flags & CNAT_TR_FLAG_ALLOCATE_PORT)
	    use_lockless_sport = 1;
	  drop_on_exhaustion = 1;
	}
      else
	{
	  /* Lockless per-(snat_ip, backend, ret_fib) port selection via cnat_session_db
	   * across the [1024..65535] port range. */
	  use_lockless_sport = 1;
	  drop_on_exhaustion = 1;
	  if ((ct->flags & CNAT_TR_FLAG_ALLOCATE_PORT) &&
	      clib_net_to_host_u16 (rw->tuple.port[VLIB_RX]) < 1024)
	    {
	      u16 hport = (u16) clib_xxhash (b->flow_id);
	      u16 cand_port = 1024 + (hport % (65536 - 1024));
	      rw->tuple.port[VLIB_RX] = clib_host_to_net_u16 (cand_port);
	    }
	}
    }
  (void) rv;

  rw->cts_dpoi_next_node = ct->ct_lb.dpoi_next_node;
  rw->cts_lbi = dpoi_index;

  /* refcnt session in current client */
  cnat_client_cnt_session (cc);
  ts->ts_fwd_cci = cc->parent_cci;
  ts->ts_fwd_fib_index = ct->ct_vip.ce_fib_idx;
  if (!(ct->flags & CNAT_TR_FLAG_NO_RETURN_SESSION))
    {
      cnat_timestamp_rewrite_t *rrw = NULL;
      int sport_retries = 0, sport_failures = 0;

      rrw = &ts->cts_rewrites[CNAT_LOCATION_FIB + CNAT_IS_RETURN];
      ts->ts_rw_bm |= 1 << (CNAT_LOCATION_FIB + CNAT_IS_RETURN);
      rrw->rw_fib_index = ret_fib_index;

      /* Route return traffic back in the original client FIB when SNATed or cross-VRF */
      if (do_snat || ret_fib_index != client_fib_index)
	{
	  rrw->cts_dpoi_next_node = CNAT_NODE_VIP_NEXT_LOOKUP;
	  cnat_rw_set_tx_fib_index (rrw, client_fib_index);
	}
      else
	{
	  rrw->cts_dpoi_next_node = CTS_DPOI_NEXT_UNSET;
	  cnat_rw_set_tx_fib_index (rrw, INDEX_INVALID);
	}

      cnat_make_buffer_5tuple (b, af, &rrw->tuple, 0 /* iph_offset */, 1 /* swap */);

      clib_atomic_add_fetch (&ts->ts_session_refcnt, 1);
      CLIB_MEMORY_STORE_BARRIER ();

      int rs_rv = cnat_rsession_create (rw, b->flow_id, ret_fib_index, 1 /* add client */,
					use_lockless_sport ? &rw->tuple.port[VLIB_RX] : NULL,
					&sport_retries, &sport_failures, drop_on_exhaustion);
      if (PREDICT_FALSE (sport_retries > 0))
	vlib_node_increment_counter (vm, node->node_index, CNAT_ERROR_RETRIES_PORTS, 1);
      if (PREDICT_FALSE (sport_failures > 0))
	vlib_node_increment_counter (vm, node->node_index, CNAT_ERROR_EXHAUSTED_PORTS, 1);
      if (PREDICT_FALSE (rs_rv != 0))
	{
	  /* Port space exhausted or fixed port in use: drop new flow cleanly
	   * instead of overwriting a live session */
	  if (rw->cts_flags & CNAT_TS_RW_FLAG_HAS_ALLOCATED_PORT)
	    {
	      cnat_timestamp_rewrite_free (rw);
	      rw->cts_flags &=
		~(CNAT_TS_RW_FLAG_HAS_ALLOCATED_PORT | CNAT_TS_RW_FLAG_ALLOC_PORT_DEFAULT_FIB);
	    }
	  if (metrics_flags & CNAT_METRICS_TRANSLATION)
	    vlib_increment_simple_counter (&cnat_translation_drops_port_exhausted, vm->thread_index,
					   cti, 1);
	  clib_atomic_sub_fetch (&ts->ts_session_refcnt, 1);
	  ts->ts_rw_bm &= ~(1 << (CNAT_LOCATION_FIB + CNAT_IS_RETURN));
	  rw->cts_dpoi_next_node = CNAT_NODE_VIP_NEXT_DROP;
	  return (rw);
	}
    }

  ts->ts_trk_index = trk0_i;
  *out_trki = trk0_i;
  return rw;
}

static_always_inline void
cnat_vip_rollback_new_ts (index_t session_index, u32 fib_index, bool is_v6)
{
  cnat_timestamp_mpool_t *ctm = &cnat_timestamps;
  clib_spinlock_lock (&ctm->ts_lock);
  int *sessions_per_vrf = is_v6 ? ctm->sessions_per_vrf_ip6 : ctm->sessions_per_vrf_ip4;
  vec_elt (sessions_per_vrf, fib_index)++;
  clib_spinlock_unlock (&ctm->ts_lock);
  cnat_timestamp_free (session_index, is_v6);
}

/* CNat sub for NAT behind a fib entry (VIP or interposed real IP) */
static_always_inline void
cnat_vip_node_fn_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b, u16 *next0,
			 ip_address_family_t af, f64 now, u8 do_trace, bool *frame_created_session,
			 const u8 metrics_flags)
{
  cnat_timestamp_rewrite_t *rw = NULL;
  cnat_main_t *cm = &cnat_main;
  cnat_timestamp_t *ts = NULL;
  cnat_client_t *cc;

  cc = cnat_client_get (vnet_buffer (b)->ip.adj_index[VLIB_TX]);
  /* By default dont translate & Follow the fib programming */
  vnet_buffer (b)->ip.adj_index[VLIB_TX] = cc->cc_parent.dpoi_index;
  *next0 = cc->cc_parent.dpoi_next_node;

  if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_OK)
    {
      ts = cnat_timestamp_get (b->flow_id);
      /* Translate & follow the translation given LB */
      if (PREDICT_TRUE ((ts->ts_rw_bm & (1 << CNAT_LOCATION_FIB)) != 0))
	{
	  rw = &ts->cts_rewrites[CNAT_LOCATION_FIB];
	}
      else if (ts->ts_rw_bm == 0)
	{
	  /* Ingress cnat-lookup feature arc pre-allocated an empty ts in the
	   * client VRF before route-leaking into the VIP's FIB. Populate the
	   * FIB VIP rewrite directly on this ts if a translation matches. */
	  cnat_5tuple_t tup;
	  cnat_make_buffer_5tuple (b, af, &tup, 0 /* iph_offset */, 0 /* swap */);
	  if (tup.iproto != 0)
	    {
	      u16 dport = (PREDICT_FALSE (tup.iproto == IP_PROTOCOL_ICMP ||
					  tup.iproto == IP_PROTOCOL_ICMP6)) ?
			    0 :
			    clib_net_to_host_u16 (tup.port[VLIB_TX]);
	      const cnat_translation_t *ct =
		cnat_find_translation (cc->parent_cci, dport, tup.iproto);
	      if (ct)
		{
		  index_t trki = CNAT_EP_TRK_INVALID_INDEX;
		  vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_NEW;
		  rw = cnat_vip_feature_new_flow_inline (vm, node, b, af, ts, cc, ct, &trki,
							 metrics_flags);
		  if (PREDICT_FALSE (rw && rw->cts_dpoi_next_node == CNAT_NODE_VIP_NEXT_DROP))
		    {
		      ts->ts_rw_bm &= ~(1 << CNAT_LOCATION_FIB);
		      if (INDEX_INVALID != ts->ts_fwd_cci)
			{
			  cnat_client_free_by_cci (ts->ts_fwd_cci, ts->ts_fwd_fib_index);
			  ts->ts_fwd_cci = INDEX_INVALID;
			}
		      vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_ERR;
		      *next0 = CNAT_NODE_VIP_NEXT_DROP;
		      rw = NULL;
		    }
		  else if (PREDICT_TRUE (rw != NULL))
		    {
		      cnat_session_bind_metrics (ts, ct - cnat_translation_pool, trki,
						 vm->thread_index, metrics_flags);
		    }
		}
	    }
	}
    }
  else if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_RETURN)
    {
      ts = cnat_timestamp_get (b->flow_id);
      rw = (ts->ts_rw_bm & (1 << (CNAT_IS_RETURN + CNAT_LOCATION_FIB))) ?
	     &ts->cts_rewrites[CNAT_IS_RETURN + CNAT_LOCATION_FIB] :
	     NULL;
    }
  else
    {
      /* Outer ICMP/ICMPv6 error messages must ONLY match an existing session,
       * never allocate a new forward VIP session from their inner L4 5-tuple. */
      u8 is_icmp_err = 0;
      if (AF_IP4 == af)
	{
	  if (PREDICT_TRUE (b->current_length >= sizeof (ip4_header_t)))
	    {
	      ip4_header_t *ip4 = vlib_buffer_get_current (b);
	      u32 ihl = ip4_header_bytes (ip4);
	      if (PREDICT_FALSE (ip4->protocol == IP_PROTOCOL_ICMP &&
				 b->current_length >= ihl + sizeof (icmp46_header_t)))
		{
		  icmp46_header_t *icmp = (icmp46_header_t *) ((u8 *) ip4 + ihl);
		  if (icmp_type_is_error_message (icmp->type))
		    is_icmp_err = 1;
		}
	    }
	}
      else
	{
	  if (PREDICT_TRUE (b->current_length >= sizeof (ip6_header_t) + sizeof (icmp46_header_t)))
	    {
	      ip6_header_t *ip6 = vlib_buffer_get_current (b);
	      if (PREDICT_FALSE (ip6->protocol == IP_PROTOCOL_ICMP6))
		{
		  icmp46_header_t *icmp = (icmp46_header_t *) (ip6 + 1);
		  if (icmp6_type_is_error_message (icmp->type))
		    is_icmp_err = 1;
		}
	    }
	}

      /* Lazy allocation: only create a session if a configured translation
       * matches this (VIP, port, proto). Non-LB traffic to an interposed IP
       * passes straight through cc->cc_parent with zero session allocations. */
      if (PREDICT_TRUE (!is_icmp_err))
	{
	  cnat_bihash_kv_t bkey;
	  cnat_session_t *ksession = (cnat_session_t *) &bkey;

	  clib_memset_u8 (&ksession->key, 0, sizeof (ksession->key));
	  cnat_make_buffer_5tuple (b, af, &ksession->key.cs_5tuple, 0 /* iph_offset */,
				   0 /* swap */);
	  if (ksession->key.cs_5tuple.iproto != 0)
	    {
	      ip_protocol_t iproto = ksession->key.cs_5tuple.iproto;
	      u16 dport =
		(PREDICT_FALSE (iproto == IP_PROTOCOL_ICMP || iproto == IP_PROTOCOL_ICMP6)) ?
		  0 :
		  clib_net_to_host_u16 (ksession->key.cs_5tuple.port[VLIB_TX]);
	      const cnat_translation_t *ct = cnat_find_translation (cc->parent_cci, dport, iproto);
	      if (ct)
		{
		  cnat_bihash_kv_t bval;
		  fib_protocol_t fproto = ip_address_family_to_fib_proto (af);
		  u32 rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
		  ksession->key.fib_index =
		    (rx_sw_if_index != (u32) ~0 && rx_sw_if_index != 0) ?
		      fib_table_get_index_for_sw_if_index (fproto, rx_sw_if_index) :
		      vnet_buffer (b)->ip.fib_index;

		  /* Re-check session DB only when an earlier buffer in this
		   * frame created a session; cross-worker races are caught
		   * below on no-overwrite add. */
		  if (PREDICT_FALSE (*frame_created_session) &&
		      0 == cnat_bihash_search_i2 (&cnat_session_db, &bkey, &bval))
		    {
		      cnat_session_t *ws = (cnat_session_t *) &bval;
		      b->flow_id = ws->value.cs_session_index;
		      if (ws->value.cs_flags & CNAT_SESSION_IS_RETURN)
			{
			  vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_RETURN;
			  ts = cnat_timestamp_update (b->flow_id, now);
			  rw = (ts->ts_rw_bm & (1 << (CNAT_IS_RETURN + CNAT_LOCATION_FIB))) ?
				 &ts->cts_rewrites[CNAT_IS_RETURN + CNAT_LOCATION_FIB] :
				 NULL;
			}
		      else
			{
			  vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_OK;
			  ts = cnat_timestamp_update (b->flow_id, now);
			  rw = (ts->ts_rw_bm & (1 << CNAT_LOCATION_FIB)) ?
				 &ts->cts_rewrites[CNAT_LOCATION_FIB] :
				 NULL;
			}
		    }
		  else
		    {
		      bool is_v6 = (AF_IP6 == af);
		      index_t cti = ct - cnat_translation_pool;
		      index_t session_index =
			cnat_timestamp_new ((u32) now, ksession->key.fib_index, is_v6);
		      if (PREDICT_FALSE (INDEX_INVALID == session_index ||
					 session_index >= CNAT_MAX_SESSIONS))
			{
			  if (metrics_flags & CNAT_METRICS_TRANSLATION)
			    vlib_increment_simple_counter (&cnat_translation_drops_session_oom,
							   vm->thread_index, cti, 1);
			  b->error = node->errors[CNAT_ERROR_SESSION_ALLOCATION_FAILURE];
			  *next0 = CNAT_NODE_VIP_NEXT_DROP;
			}
		      else
			{
			  index_t trki = CNAT_EP_TRK_INVALID_INDEX;
			  ksession->value.cs_session_index = session_index;
			  ksession->value.cs_flags = 0;
			  b->flow_id = session_index;
			  vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_NEW;
			  ts = cnat_timestamp_get (session_index);
			  ts->cts_rewrites[CNAT_LOCATION_INPUT].tuple = ksession->key.cs_5tuple;
			  ts->cts_rewrites[CNAT_LOCATION_FIB].rw_fib_index =
			    ksession->key.fib_index;

			  rw = cnat_vip_feature_new_flow_inline (vm, node, b, af, ts, cc, ct, &trki,
								 metrics_flags);
			  if (PREDICT_FALSE (rw &&
					     rw->cts_dpoi_next_node == CNAT_NODE_VIP_NEXT_DROP))
			    {
			      cnat_vip_rollback_new_ts (session_index, ksession->key.fib_index,
							is_v6);
			      b->flow_id = 0;
			      vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_ERR;
			      ts = NULL;
			      rw = NULL;
			      *next0 = CNAT_NODE_VIP_NEXT_DROP;
			    }
			  else
			    {
			      CLIB_MEMORY_STORE_BARRIER ();
			      int add_rv =
				cnat_bihash_add_del (&cnat_session_db, &bkey, 2 /* no overwrite */);
			      if (PREDICT_TRUE (0 == add_rv))
				{
				  *frame_created_session = true;
				  cnat_session_bind_metrics (ts, cti, trki, vm->thread_index,
							     metrics_flags);
				  cnat_log_session_create (ksession);
				}
			      else
				{
				  /* Either concurrent worker won the race on the same 5-tuple, or
				   * bihash OOM */
				  if (ts->ts_rw_bm & (1 << (CNAT_LOCATION_FIB + CNAT_IS_RETURN)))
				    cnat_reverse_session_free (ksession);
				  cnat_vip_rollback_new_ts (session_index, ksession->key.fib_index,
							    is_v6);

				  if (0 == cnat_bihash_search_i2 (&cnat_session_db, &bkey, &bval))
				    {
				      cnat_session_t *ws = (cnat_session_t *) &bval;
				      u8 rw_idx = (ws->value.cs_flags & CNAT_SESSION_IS_RETURN) ?
						    (CNAT_IS_RETURN + CNAT_LOCATION_FIB) :
						    CNAT_LOCATION_FIB;
				      b->flow_id = ws->value.cs_session_index;
				      vnet_buffer2 (b)->session.state =
					(ws->value.cs_flags & CNAT_SESSION_IS_RETURN) ?
					  CNAT_LOOKUP_IS_RETURN :
					  CNAT_LOOKUP_IS_OK;
				      ts = cnat_timestamp_update (b->flow_id, now);
				      rw = (ts->ts_rw_bm & (1 << rw_idx)) ?
					     &ts->cts_rewrites[rw_idx] :
					     NULL;
				    }
				  else
				    {
				      if (metrics_flags & CNAT_METRICS_TRANSLATION)
					vlib_increment_simple_counter (
					  &cnat_translation_drops_session_oom, vm->thread_index,
					  cti, 1);
				      b->flow_id = 0;
				      vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_ERR;
				      ts = NULL;
				      rw = NULL;
				      b->error =
					node->errors[CNAT_ERROR_SESSION_ALLOCATION_FAILURE];
				      *next0 = CNAT_NODE_VIP_NEXT_DROP;
				    }
				}
			    }
			}
		    }
		}
	    }
	}
    }

  if (ts)
    cnat_translation (b, af, rw, &ts->lifetime, cm->tcp_max_age, 0 /* iph_offset */);
  cnat_set_rw_next_node (b, rw, next0, 1 /* allow_tx_fib */);

  if (metrics_flags && PREDICT_TRUE (rw != NULL && *next0 != CNAT_NODE_VIP_NEXT_DROP))
    {
      bool is_ret = (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_RETURN);
      cnat_account_vip_pkt (vm, ts, vlib_buffer_length_in_chain (vm, b), is_ret, metrics_flags);
    }

  if (PREDICT_FALSE (do_trace))
    cnat_add_trace (vm, node, b, ts, rw);

  if (vnet_buffer2 (b)->session.state == CNAT_LOOKUP_IS_NEW)
    vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_DONE;
}

#define DEFINE_CNAT_VIP_SUB(suffix, mflags)                                                        \
  static void cnat_vip_node_fn_##suffix (vlib_main_t *vm, vlib_node_runtime_t *node,               \
					 vlib_buffer_t *b, u16 *next0, ip_address_family_t af,     \
					 f64 now, u8 do_trace, bool *frame_created_session)        \
  {                                                                                                \
    cnat_vip_node_fn_inline (vm, node, b, next0, af, now, do_trace, frame_created_session,         \
			     (mflags));                                                            \
  }

DEFINE_CNAT_VIP_SUB (m0, CNAT_METRICS_NONE)
DEFINE_CNAT_VIP_SUB (m1, CNAT_METRICS_TRANSLATION)
DEFINE_CNAT_VIP_SUB (m2, CNAT_METRICS_BACKEND)
DEFINE_CNAT_VIP_SUB (m3, CNAT_METRICS_ALL)

static_always_inline uword
cnat_vip_dispatch_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame,
			  const ip_address_family_t af)
{
  const u8 mflags = cnat_main.metrics_flags & CNAT_METRICS_ALL;
  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)))
    {
      cnat_node_sub_t sub = (mflags == CNAT_METRICS_ALL)	 ? cnat_vip_node_fn_m3 :
			    (mflags == CNAT_METRICS_TRANSLATION) ? cnat_vip_node_fn_m1 :
			    (mflags == CNAT_METRICS_BACKEND)	 ? cnat_vip_node_fn_m2 :
								   cnat_vip_node_fn_m0;
      return cnat_lookup_inline (vm, node, frame, af, 1 /* do_trace */, sub, 0 /* is_feature */,
				 false /* alloc_if_not_found */, 1 /* use_rx_if_fib */);
    }
  switch (mflags)
    {
    case CNAT_METRICS_NONE:
      return cnat_lookup_inline (vm, node, frame, af, 0 /* do_trace */, cnat_vip_node_fn_m0,
				 0 /* is_feature */, false /* alloc_if_not_found */,
				 1 /* use_rx_if_fib */);
    case CNAT_METRICS_TRANSLATION:
      return cnat_lookup_inline (vm, node, frame, af, 0 /* do_trace */, cnat_vip_node_fn_m1,
				 0 /* is_feature */, false /* alloc_if_not_found */,
				 1 /* use_rx_if_fib */);
    case CNAT_METRICS_BACKEND:
      return cnat_lookup_inline (vm, node, frame, af, 0 /* do_trace */, cnat_vip_node_fn_m2,
				 0 /* is_feature */, false /* alloc_if_not_found */,
				 1 /* use_rx_if_fib */);
    default:
      return cnat_lookup_inline (vm, node, frame, af, 0 /* do_trace */, cnat_vip_node_fn_m3,
				 0 /* is_feature */, false /* alloc_if_not_found */,
				 1 /* use_rx_if_fib */);
    }
}

VLIB_NODE_FN (cnat_vip_ip4_node) (vlib_main_t * vm,
				  vlib_node_runtime_t * node,
				  vlib_frame_t * frame)
{
  return cnat_vip_dispatch_inline (vm, node, frame, AF_IP4);
}

VLIB_NODE_FN (cnat_vip_ip6_node) (vlib_main_t * vm,
				  vlib_node_runtime_t * node,
				  vlib_frame_t * frame)
{
  return cnat_vip_dispatch_inline (vm, node, frame, AF_IP6);
}

VLIB_REGISTER_NODE (cnat_vip_ip4_node) =
{
  .name = "ip4-cnat-tx",
  .vector_size = sizeof (u32),
  .format_trace = format_cnat_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CNAT_N_ERROR,
  .error_strings = cnat_error_strings,
  .n_next_nodes = CNAT_NODE_VIP_N_NEXT,
  .next_nodes =
  {
    [CNAT_NODE_VIP_NEXT_DROP] = "ip4-drop",
    [CNAT_NODE_VIP_NEXT_LOOKUP] = "ip4-lookup",
  },
};

VLIB_REGISTER_NODE (cnat_vip_ip6_node) =
{
  .name = "ip6-cnat-tx",
  .vector_size = sizeof (u32),
  .format_trace = format_cnat_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CNAT_N_ERROR,
  .error_strings = cnat_error_strings,
  .n_next_nodes = CNAT_NODE_VIP_N_NEXT,
  .next_nodes =
  {
    [CNAT_NODE_VIP_NEXT_DROP] = "ip6-drop",
    [CNAT_NODE_VIP_NEXT_LOOKUP] = "ip6-lookup",
  },
};

static_always_inline void
cnat_return_node_fn_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
			    u16 *next0, ip_address_family_t af, f64 now, u8 do_trace,
			    bool *frame_created_session, const u8 metrics_flags)
{
  cnat_timestamp_rewrite_t *rw = 0;
  cnat_main_t *cm = &cnat_main;
  cnat_timestamp_t *ts;
  (void) frame_created_session;

  if (PREDICT_FALSE (vnet_buffer2 (b)->session.state != CNAT_LOOKUP_IS_RETURN))
    {
      b->error = node->errors[CNAT_ERROR_UNKNOWN_SESSION];
      *next0 = CNAT_NODE_VIP_NEXT_DROP;
      ts = NULL;
      goto trace;
    }

  ts = cnat_timestamp_get (b->flow_id);
  rw = (ts->ts_rw_bm & (1 << (CNAT_IS_RETURN + CNAT_LOCATION_FIB))) ?
	 &ts->cts_rewrites[CNAT_IS_RETURN + CNAT_LOCATION_FIB] :
	 NULL;

  *next0 = CNAT_NODE_VIP_NEXT_DROP;
  cnat_translation (b, af, rw, &ts->lifetime, cm->tcp_max_age, 0 /* iph_offset */);
  cnat_set_rw_next_node (b, rw, next0, 1 /* allow_tx_fib */);

  if (metrics_flags && PREDICT_TRUE (rw != NULL && *next0 != CNAT_NODE_VIP_NEXT_DROP))
    {
      cnat_account_vip_pkt (vm, ts, vlib_buffer_length_in_chain (vm, b), true /* is_return */,
			    metrics_flags);
    }

trace:
  if (PREDICT_FALSE (do_trace))
    cnat_add_trace (vm, node, b, ts, rw);
}

#define DEFINE_CNAT_RETURN_SUB(suffix, mflags)                                                     \
  static void cnat_return_node_fn_##suffix (vlib_main_t *vm, vlib_node_runtime_t *node,            \
					    vlib_buffer_t *b, u16 *next0, ip_address_family_t af,  \
					    f64 now, u8 do_trace, bool *frame_created_session)     \
  {                                                                                                \
    cnat_return_node_fn_inline (vm, node, b, next0, af, now, do_trace, frame_created_session,      \
				(mflags));                                                         \
  }

DEFINE_CNAT_RETURN_SUB (m0, CNAT_METRICS_NONE)
DEFINE_CNAT_RETURN_SUB (m1, CNAT_METRICS_TRANSLATION)
DEFINE_CNAT_RETURN_SUB (m2, CNAT_METRICS_BACKEND)
DEFINE_CNAT_RETURN_SUB (m3, CNAT_METRICS_ALL)

static_always_inline uword
cnat_return_dispatch_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame,
			     const ip_address_family_t af)
{
  const u8 mflags = cnat_main.metrics_flags & CNAT_METRICS_ALL;
  if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)))
    {
      cnat_node_sub_t sub = (mflags == CNAT_METRICS_ALL)	 ? cnat_return_node_fn_m3 :
			    (mflags == CNAT_METRICS_TRANSLATION) ? cnat_return_node_fn_m1 :
			    (mflags == CNAT_METRICS_BACKEND)	 ? cnat_return_node_fn_m2 :
								   cnat_return_node_fn_m0;
      return cnat_lookup_inline (vm, node, frame, af, 1 /* do_trace */, sub, 0 /* is_feature */,
				 false /* alloc_if_not_found */, 0 /* use_rx_if_fib */);
    }
  switch (mflags)
    {
    case CNAT_METRICS_NONE:
      return cnat_lookup_inline (vm, node, frame, af, 0 /* do_trace */, cnat_return_node_fn_m0,
				 0 /* is_feature */, false /* alloc_if_not_found */,
				 0 /* use_rx_if_fib */);
    case CNAT_METRICS_TRANSLATION:
      return cnat_lookup_inline (vm, node, frame, af, 0 /* do_trace */, cnat_return_node_fn_m1,
				 0 /* is_feature */, false /* alloc_if_not_found */,
				 0 /* use_rx_if_fib */);
    case CNAT_METRICS_BACKEND:
      return cnat_lookup_inline (vm, node, frame, af, 0 /* do_trace */, cnat_return_node_fn_m2,
				 0 /* is_feature */, false /* alloc_if_not_found */,
				 0 /* use_rx_if_fib */);
    default:
      return cnat_lookup_inline (vm, node, frame, af, 0 /* do_trace */, cnat_return_node_fn_m3,
				 0 /* is_feature */, false /* alloc_if_not_found */,
				 0 /* use_rx_if_fib */);
    }
}

VLIB_NODE_FN (cnat_return_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cnat_return_dispatch_inline (vm, node, frame, AF_IP4);
}

VLIB_NODE_FN (cnat_return_ip6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return cnat_return_dispatch_inline (vm, node, frame, AF_IP6);
}

VLIB_REGISTER_NODE (cnat_return_ip4_node) =
{
  .name = "ip4-cnat-return",
  .vector_size = sizeof (u32),
  .format_trace = format_cnat_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CNAT_N_ERROR,
  .error_strings = cnat_error_strings,
  .n_next_nodes = CNAT_NODE_VIP_N_NEXT,
  .next_nodes =
  {
    [CNAT_NODE_VIP_NEXT_DROP] = "ip4-drop",
    [CNAT_NODE_VIP_NEXT_LOOKUP] = "ip4-lookup",
  },
};

VLIB_REGISTER_NODE (cnat_return_ip6_node) =
{
  .name = "ip6-cnat-return",
  .vector_size = sizeof (u32),
  .format_trace = format_cnat_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = CNAT_N_ERROR,
  .error_strings = cnat_error_strings,
  .n_next_nodes = CNAT_NODE_VIP_N_NEXT,
  .next_nodes =
  {
    [CNAT_NODE_VIP_NEXT_DROP] = "ip6-drop",
    [CNAT_NODE_VIP_NEXT_LOOKUP] = "ip6-lookup",
  },
};
