/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#ifndef __CNAT_INLINE_H__
#define __CNAT_INLINE_H__

#include <cnat/cnat_session.h>
#include <cnat/cnat_types.h>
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

  index = index & ((1 << log2_pool_sz) - 1);

  clib_rwlock_reader_lock (&ctm->ts_lock);
  if (!pool_is_free_index (vec_elt (ctm->ts_pools, pidx), index))
    ts = pool_elt_at_index (vec_elt (ctm->ts_pools, pidx), index);
  clib_rwlock_reader_unlock (&ctm->ts_lock);

  return ts;
}

always_inline cnat_timestamp_t *
cnat_timestamp_get (u32 index)
{
  cnat_timestamp_mpool_t *ctm = &cnat_timestamps;
  u32 log2_pool_sz = ctm->log2_pool_sz;
  u32 pidx = index >> log2_pool_sz;
  cnat_timestamp_t *ts;

  index = index & ((1 << log2_pool_sz) - 1);

  clib_rwlock_reader_lock (&ctm->ts_lock);
  ts = pool_elt_at_index (vec_elt (ctm->ts_pools, pidx), index);
  clib_rwlock_reader_unlock (&ctm->ts_lock);

  return ts;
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

  clib_rwlock_writer_lock (&ctm->ts_lock);
  int *sessions_per_vrf = is_v6 ? ctm->sessions_per_vrf_ip6 : ctm->sessions_per_vrf_ip4;
  if (PREDICT_FALSE (vec_elt (sessions_per_vrf, fib_index) <= 0))
    goto err;

  pidx = clib_bitmap_first_set (ctm->ts_free);
  if (PREDICT_FALSE (pidx >= vec_len (ctm->ts_pools)))
    {
      pidx = vec_len (ctm->ts_pools);
      if (pidx >= ctm->pool_max)
	goto err; /* too many sessions... */
      /* add a new pool */
      vec_validate (ctm->ts_pools, pidx);
      pool_init_fixed (vec_elt (ctm->ts_pools, pidx), pool_sz);
      ctm->ts_free = clib_bitmap_set (ctm->ts_free, pidx, 1);
    }

  pool = vec_elt (ctm->ts_pools, pidx);
  pool_get (pool, ts);
  index = ts - pool;

  if (PREDICT_FALSE (pool_elts (pool) == pool_sz))
    ctm->ts_free = clib_bitmap_set (ctm->ts_free, pidx, 0); /* pool is full */

  vec_elt (sessions_per_vrf, fib_index)--;

  clib_rwlock_writer_unlock (&ctm->ts_lock);

  clib_memset_u8 (ts, 0, sizeof (*ts));
  /* (u16)~0 means "do not override next node"; 0 means drop
   * (CNAT_FEATURE_NEXT_DROP == IP_LOOKUP_NEXT_DROP == 0).
   * cnat_set_rw_next_node relies on this. */
  for (int i = 0; i < VLIB_N_DIR * CNAT_N_LOCATIONS; i++)
    {
      ts->cts_rewrites[i].cts_dpoi_next_node = CTS_DPOI_NEXT_UNSET;
      ts->cts_rewrites[i].cts_lbi = (u32) ~0;
    }

  ASSERT ((u64) index + (pidx << log2_pool_sz) <= CLIB_U32_MAX);
  return index + (pidx << log2_pool_sz);

err:
  clib_rwlock_writer_unlock (&ctm->ts_lock);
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

  clib_rwlock_writer_lock (&ctm->ts_lock);
  pool = vec_elt (ctm->ts_pools, pidx);
  ts = pool_elt_at_index (pool, index);
  pool_put (pool, ts);
  ctm->ts_free = clib_bitmap_set (ctm->ts_free, pidx, 1);
  clib_rwlock_writer_unlock (&ctm->ts_lock);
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
    cnat_free_port_cb (rw->rw_fib_index, rw->tuple.port[VLIB_RX], rw->tuple.iproto);
}

always_inline void
cnat_timestamp_free (u32 index, bool is_v6)
{
  cnat_timestamp_t *ts = cnat_timestamp_get (index);
  ASSERT (ts);
  if (0 == clib_atomic_sub_fetch (&ts->ts_session_refcnt, 1))
    {
      for (int i = 0; i < CNAT_N_LOCATIONS * VLIB_N_DIR; i++)
	if (ts->ts_rw_bm & (1 << i))
	  cnat_timestamp_rewrite_free (&ts->cts_rewrites[i]);

      cnat_timestamp_destroy (index, is_v6);
    }
}

static_always_inline bool
cnat_buffer_is_icmp_error (vlib_buffer_t *b, bool is_v6)
{
  if (is_v6)
    {
      if (PREDICT_FALSE (b->current_length < sizeof (ip6_header_t) + sizeof (icmp46_header_t)))
	return false;
      ip6_header_t *ip6 = vlib_buffer_get_current (b);
      if (PREDICT_TRUE (ip6->protocol != IP_PROTOCOL_ICMP6))
	return false;
      icmp46_header_t *icmp = (icmp46_header_t *) (ip6 + 1);
      return icmp6_type_is_error_message (icmp->type);
    }
  else
    {
      if (PREDICT_FALSE (b->current_length < sizeof (ip4_header_t)))
	return false;
      ip4_header_t *ip4 = vlib_buffer_get_current (b);
      if (PREDICT_TRUE (ip4->protocol != IP_PROTOCOL_ICMP) ||
	  PREDICT_FALSE (ip4_get_fragment_offset (ip4)))
	return false;
      u32 ihl = ip4_header_bytes (ip4);
      if (PREDICT_FALSE (ihl < sizeof (ip4_header_t) ||
			 b->current_length < ihl + sizeof (icmp46_header_t)))
	return false;
      icmp46_header_t *icmp = (icmp46_header_t *) ((u8 *) ip4 + ihl);
      return icmp_type_is_error_message (icmp->type);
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
      if (!alloc_if_not_found || cnat_buffer_is_icmp_error (b, is_v6))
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
