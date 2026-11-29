/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#ifndef __CNAT_INLINE_H__
#define __CNAT_INLINE_H__

#include <cnat/cnat_session.h>
#include <cnat/cnat_client.h>
#include <cnat/cnat_types.h>
#include <cnat/cnat_translation.h>
#include <cnat/cnat_bihash.h>
#include "cnat_log.h"

#include <vnet/ip/ip4_inlines.h>
#include <vnet/ip/ip6_inlines.h>
#include <vnet/ip/icmp46_packet.h>

static_always_inline u8
icmp_type_is_error_message (u8 icmp_type)
{
  switch (icmp_type)
    {
    case ICMP4_destination_unreachable:
    case ICMP4_time_exceeded:
    case ICMP4_parameter_problem:
    case ICMP4_source_quench:
    case ICMP4_redirect:
    case ICMP4_alternate_host_address:
      return 1;
    }
  return 0;
}

static_always_inline u8
icmp6_type_is_error_message (u8 icmp_type)
{
  switch (icmp_type)
    {
    case ICMP6_packet_too_big:
    case ICMP6_destination_unreachable:
    case ICMP6_time_exceeded:
    case ICMP6_parameter_problem:
      return 1;
    }
  return 0;
}

always_inline cnat_timestamp_t *
cnat_timestamp_get_if_exists (u32 index)
{
  cnat_timestamp_mpool_t *ctm = &cnat_timestamps;
  u32 log2_pool_sz = ctm->log2_pool_sz;
  u32 pidx = index >> log2_pool_sz;
  cnat_timestamp_t *ts = 0;

  if (PREDICT_FALSE (pidx >= ctm->pool_max))
    return 0;
  index = index & ((1 << log2_pool_sz) - 1);

  clib_spinlock_lock (&ctm->ts_lock);
  cnat_timestamp_t *pool = __atomic_load_n (&vec_elt (ctm->ts_pools, pidx), __ATOMIC_ACQUIRE);
  if (pool && !pool_is_free_index (pool, index))
    ts = pool_elt_at_index (pool, index);
  clib_spinlock_unlock (&ctm->ts_lock);

  return ts;
}

always_inline cnat_timestamp_t *
cnat_timestamp_get (u32 index)
{
  cnat_timestamp_mpool_t *ctm = &cnat_timestamps;
  u32 log2_pool_sz = ctm->log2_pool_sz;
  u32 pidx = index >> log2_pool_sz;

  index = index & ((1 << log2_pool_sz) - 1);

  /* ts_pools is preallocated to pool_max at init and each pool slot at pidx is
   * published with store-release in cnat_timestamp_alloc before any bihash
   * entry references it, so hot-path timestamp reads require zero locks. */
  cnat_timestamp_t *pool = __atomic_load_n (&vec_elt (ctm->ts_pools, pidx), __ATOMIC_ACQUIRE);
  return pool_elt_at_index (pool, index);
}

always_inline index_t
cnat_timestamp_alloc (u32 fib_index, bool is_v6)
{
  cnat_timestamp_mpool_t *ctm = &cnat_timestamps;
  u32 log2_pool_sz = ctm->log2_pool_sz;
  u32 pool_sz = 1 << log2_pool_sz;
  cnat_timestamp_t *pool;
  cnat_timestamp_t *ts;
  u32 index;
  u32 pidx;

  clib_spinlock_lock (&ctm->ts_lock);
  if (is_v6)
    {
      if (PREDICT_FALSE (fib_index >= vec_len (ctm->sessions_per_vrf_ip6)))
	vec_validate_init_empty_aligned (ctm->sessions_per_vrf_ip6, fib_index,
					 ctm->max_sessions_per_vrf, CLIB_CACHE_LINE_BYTES);
    }
  else
    {
      if (PREDICT_FALSE (fib_index >= vec_len (ctm->sessions_per_vrf_ip4)))
	vec_validate_init_empty_aligned (ctm->sessions_per_vrf_ip4, fib_index,
					 ctm->max_sessions_per_vrf, CLIB_CACHE_LINE_BYTES);
    }
  int *sessions_per_vrf = is_v6 ? ctm->sessions_per_vrf_ip6 : ctm->sessions_per_vrf_ip4;
  if (PREDICT_FALSE (vec_elt (sessions_per_vrf, fib_index) <= 0))
    goto err;

  pidx = clib_bitmap_first_set (ctm->ts_free);
  if (PREDICT_FALSE (pidx >= ctm->pool_max))
    goto err; /* too many sessions... */

  if (PREDICT_FALSE (!vec_elt (ctm->ts_pools, pidx)))
    {
      cnat_timestamp_t *new_pool = 0;
      pool_init_fixed (new_pool, pool_sz);
      __atomic_store_n (&vec_elt (ctm->ts_pools, pidx), new_pool, __ATOMIC_RELEASE);
    }

  pool = vec_elt (ctm->ts_pools, pidx);
  pool_get (pool, ts);
  index = ts - pool;

  if (PREDICT_FALSE (pool_elts (pool) == pool_sz))
    ctm->ts_free = clib_bitmap_set (ctm->ts_free, pidx, 0); /* pool is full */

  vec_elt (sessions_per_vrf, fib_index)--;

  clib_spinlock_unlock (&ctm->ts_lock);

  clib_memset_u8 (ts, 0, sizeof (*ts));
  ts->ts_cti = INDEX_INVALID;
  /* (u16)~0 means "do not override next node"; 0 means drop
   * (CNAT_FEATURE_NEXT_DROP == IP_LOOKUP_NEXT_DROP == 0).
   * cnat_set_rw_next_node relies on this. */
  for (int i = 0; i < VLIB_N_DIR * CNAT_N_LOCATIONS; i++)
    {
      ts->cts_rewrites[i].cts_dpoi_next_node = CTS_DPOI_NEXT_UNSET;
      ts->cts_rewrites[i].cts_lbi = (u32) ~0;
      ts->cts_rewrites[i].rw_fib_index = CNAT_FIB_INDEX_UNSET;
      cnat_rw_set_tx_fib_index (&ts->cts_rewrites[i], INDEX_INVALID);
    }

  ASSERT ((u64) index + (pidx << log2_pool_sz) <= CLIB_U32_MAX);
  return index + (pidx << log2_pool_sz);

err:
  clib_spinlock_unlock (&ctm->ts_lock);
  return INDEX_INVALID;
}

always_inline void
cnat_timestamp_destroy (u32 index, bool is_v6)
{
  cnat_timestamp_mpool_t *ctm = &cnat_timestamps;
  u32 log2_pool_sz = ctm->log2_pool_sz;
  u32 pidx = index >> log2_pool_sz;
  cnat_timestamp_t *pool;
  cnat_timestamp_t *ts;

  index = index & ((1 << log2_pool_sz) - 1);

  clib_spinlock_lock (&ctm->ts_lock);
  pool = vec_elt (ctm->ts_pools, pidx);
  ts = pool_elt_at_index (pool, index);
  pool_put (pool, ts);
  ctm->ts_free = clib_bitmap_set (ctm->ts_free, pidx, 1);
  clib_spinlock_unlock (&ctm->ts_lock);
}

always_inline index_t
cnat_timestamp_new (u32 t, u32 fib_index, bool is_v6)
{
  index_t index = cnat_timestamp_alloc (fib_index, is_v6);
  if (PREDICT_FALSE (INDEX_INVALID == index))
    return INDEX_INVALID; /* alloc failure */
  cnat_timestamp_t *ts = cnat_timestamp_get (index);
  ts->last_seen = t;
  ts->lifetime = cnat_main.session_max_age;
  /* Initial number of timestamps for a session
   * this will be incremented when adding the reverse
   * session in cnat_rsession_create */
  ts->ts_session_refcnt = 1;
  ts->ts_fwd_cci = INDEX_INVALID;
  ts->ts_fwd_fib_index = ~0;
  return index;
}

always_inline cnat_timestamp_t *
cnat_timestamp_update (u32 index, u32 t)
{
  cnat_timestamp_t *ts = cnat_timestamp_get (index);
  ts->last_seen = t;
  return ts;
}

always_inline u32
cnat_timestamp_exp (u32 index)
{
  cnat_timestamp_t *ts = cnat_timestamp_get (index);
  return ts->last_seen + ts->lifetime;
}

always_inline void
cnat_timestamp_rewrite_free (cnat_timestamp_rewrite_t *rw)
{
  if (rw->cts_flags & CNAT_TS_RW_FLAG_HAS_ALLOCATED_PORT)
    {
      u32 fib_index = (rw->cts_flags & CNAT_TS_RW_FLAG_ALLOC_PORT_DEFAULT_FIB) ? CNAT_FIB_TABLE :
										 rw->rw_fib_index;
      cnat_free_port_cb (fib_index, rw->tuple.port[VLIB_RX], rw->tuple.iproto);
    }
}

always_inline void
cnat_timestamp_free (u32 index, bool is_v6)
{
  cnat_timestamp_t *ts = cnat_timestamp_get (index);
  ASSERT (ts);
  if (0 == clib_atomic_sub_fetch (&ts->ts_session_refcnt, 1))
    {
      u8 counted = ts->ts_metrics_counted;
      if (counted)
	{
	  u32 thread_index = vlib_get_thread_index ();
	  if ((counted & CNAT_METRICS_TRANSLATION) && ts->ts_cti != INDEX_INVALID &&
	      ts->ts_cti < vec_len (cnat_translation_gen_vec) &&
	      cnat_translation_gen_vec[ts->ts_cti] == ts->ts_ct_gen)
	    {
	      vlib_increment_simple_counter (&cnat_translation_sessions_freed, thread_index,
					     ts->ts_cti, 1);
	    }
	  if ((counted & CNAT_METRICS_BACKEND) && ts->ts_trk_index != CNAT_EP_TRK_INVALID_INDEX &&
	      ts->ts_trk_index < vec_len (cnat_ep_trk_gen_vec) &&
	      cnat_ep_trk_gen_vec[ts->ts_trk_index] == ts->ts_trk_gen)
	    {
	      vlib_increment_simple_counter (&cnat_backend_sessions_freed, thread_index,
					     ts->ts_trk_index, 1);
	    }
	}

      for (int i = 0; i < CNAT_N_LOCATIONS * VLIB_N_DIR; i++)
	if (ts->ts_rw_bm & (1 << i))
	  cnat_timestamp_rewrite_free (&ts->cts_rewrites[i]);

      if (INDEX_INVALID != ts->ts_fwd_cci)
	{
	  cnat_client_free_by_cci (ts->ts_fwd_cci, ts->ts_fwd_fib_index);
	  ts->ts_fwd_cci = INDEX_INVALID;
	}
      cnat_timestamp_destroy (index, is_v6);
    }
}

static_always_inline void
cnat_lookup_create_or_return (vlib_buffer_t *b, int rv, cnat_bihash_kv_t *bkey,
			      cnat_bihash_kv_t *bvalue, u32 now, u64 hash, bool is_v6,
			      bool alloc_if_not_found)
{
  vnet_buffer2 (b)->session.flags = 0;
  cnat_session_t *ksession = (cnat_session_t *) bkey;
  if (PREDICT_TRUE (!rv))
    {
      cnat_session_t *session = (cnat_session_t *) bvalue;
      b->flow_id = session->value.cs_session_index;
      vnet_buffer2 (b)->session.state = session->value.cs_flags & CNAT_SESSION_IS_RETURN ?
					  CNAT_LOOKUP_IS_RETURN :
					  CNAT_LOOKUP_IS_OK;
      cnat_timestamp_update (session->value.cs_session_index, now);
    }
  /* avoid garbage traffic */
  else if (ksession->key.cs_5tuple.iproto != 0)
    {
      if (!alloc_if_not_found)
	goto err;
      index_t session_index = cnat_timestamp_new (now, ksession->key.fib_index, is_v6);
      ASSERT ((session_index < CNAT_MAX_SESSIONS || INDEX_INVALID == session_index));
      if (PREDICT_FALSE (session_index >= CNAT_MAX_SESSIONS))
	goto err; /* too many sessions */
      ksession->value.cs_session_index = session_index;
      ksession->value.cs_flags = 0;
      cnat_bihash_add_del_hash (&cnat_session_db, bkey, hash, 1 /* add */);
      b->flow_id = ksession->value.cs_session_index;
      vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_NEW;
      cnat_log_session_create (ksession);
      cnat_timestamp_t *ts = cnat_timestamp_get (session_index);
      /* we put the original 5tuple in the rewrite of the session to use it
       * later in the writeback if there is no nat (i.e no actual rewrites) in
       * the case where we have actual rewrites this is going to be overridden.
       * Also this is used to find a reverse session of a non-natted session*/
      ts->cts_rewrites[CNAT_LOCATION_INPUT].tuple = ksession->key.cs_5tuple;
      /* store the forward fib_index in the canonical FIB slot so
       * cnat_get_rsession_from_ts can reconstruct the reverse session key */
      ts->cts_rewrites[CNAT_LOCATION_FIB].rw_fib_index = ksession->key.fib_index;
    }
  else
    goto err;

  return;

err:
  b->flow_id = 0;
  vnet_buffer2 (b)->session.state = CNAT_LOOKUP_IS_ERR;
}

/* INPUT node stores FWD@INPUT + RETURN@OUTPUT, OUTPUT node stores the reverse.
 * FIB node stores both at FIB. This table maps a location to where its paired
 * return rewrite lives. */
static const cnat_session_location_t cnat_paired_location[] = {
  [CNAT_LOCATION_INPUT] = CNAT_LOCATION_OUTPUT,
  [CNAT_LOCATION_OUTPUT] = CNAT_LOCATION_INPUT,
  [CNAT_LOCATION_FIB] = CNAT_LOCATION_FIB,
};

/* Reconstruct the reverse session key (5-tuple + fib_index) from the
 * timestamp's rewrite array.
 *
 * fib_index: always read from cts_rewrites[CNAT_LOCATION_FIB + rdir].rw_fib_index,
 *            decoupled from the 5-tuple search below.
 * 5-tuple:   chosen from the highest-priority rewrite pair that has both
 *            a forward and a matching return entry populated in ts_rw_bm.
 *            Priority: OUTPUT > FIB > INPUT. */
static_always_inline int
cnat_get_rsession_from_ts (cnat_timestamp_t *ts, const cnat_timestamp_direction_t dir,
			   cnat_session_t *session)
{
  cnat_timestamp_direction_t rdir = (dir == CNAT_IS_FWD) ? CNAT_IS_RETURN : CNAT_IS_FWD;
  /* fib_index always comes from the dedicated FIB slot, independent of
   * which rewrite location provides the 5-tuple below */
  session->key.fib_index = ts->cts_rewrites[CNAT_LOCATION_FIB + rdir].rw_fib_index;
  u8 locations[] = { CNAT_LOCATION_OUTPUT, CNAT_LOCATION_FIB, CNAT_LOCATION_INPUT };
  int i;
  for (i = 0; i < ARRAY_LEN (locations); i++)
    {
      u8 rw_index = locations[i] + dir;
      u8 rrw_index = cnat_paired_location[locations[i]] + rdir;
      u8 rw_bm = (1 << rw_index) | (1 << rrw_index);
      if ((ts->ts_rw_bm & rw_bm) != rw_bm)
	continue;
      cnat_timestamp_rewrite_t *rw = &ts->cts_rewrites[rw_index];
      if (rw->cts_flags & CNAT_TS_RW_FLAG_NO_NAT)
	continue;
      if (rw->tuple.iproto == 0)
	continue;
      cnat_5tuple_copy (&session->key.cs_5tuple, &rw->tuple, 1 /* swap */);
      return 0;
    }
  return 1;
}

#endif
