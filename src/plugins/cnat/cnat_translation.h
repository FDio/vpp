/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#ifndef __CNAT_TRANSLATION_H__
#define __CNAT_TRANSLATION_H__

#include <cnat/cnat_types.h>
#include <vnet/ip/ip_types.h>
#include <vppinfra/bihash_8_8.h>

/**
 * Counters and generation guards for each translation and backend tracker
 */
extern vlib_combined_counter_main_t cnat_translation_counters;
extern vlib_combined_counter_main_t cnat_translation_tx_counters;
extern vlib_simple_counter_main_t cnat_translation_sessions_created;
extern vlib_simple_counter_main_t cnat_translation_sessions_freed;
extern vlib_simple_counter_main_t cnat_translation_drops_no_backends;
extern vlib_simple_counter_main_t cnat_translation_drops_port_exhausted;
extern vlib_simple_counter_main_t cnat_translation_drops_session_oom;

extern vlib_combined_counter_main_t cnat_backend_rx_counters;
extern vlib_combined_counter_main_t cnat_backend_tx_counters;
extern vlib_simple_counter_main_t cnat_backend_sessions_created;
extern vlib_simple_counter_main_t cnat_backend_sessions_freed;

extern u32 *cnat_translation_gen_vec;
extern u32 *cnat_ep_trk_gen_vec;

typedef enum cnat_translation_flag_t_
{
  /* Do allocate a source port */
  CNAT_TR_FLAG_ALLOCATE_PORT = (1 << 0),
  /* Has this translation been satcked ?
   * this allow not being called twice when
   * with more then FIB_PATH_LIST_POPULAR backends  */
  CNAT_TR_FLAG_STACKED = (1 << 1),
  /* Do not create a return session */
  CNAT_TR_FLAG_NO_RETURN_SESSION = (1 << 2),
  /* Do not create a client */
  CNAT_TR_FLAG_NO_CLIENT = (1 << 3),
  /* IP already present in the FIB, need to interpose dpo */
  CNAT_TR_FLAG_EXCLUSIVE = (1 << 4),
  /* only return traffic is allowed through this translation */
  CNAT_TR_FLAG_RETURN_ONLY = (1 << 5),
  /* this is a SNAT+DNAT translation */
  CNAT_TR_FLAG_SNAT_DNAT = (1 << 6),
  /* Auto-create missing VRF tables on cnat_translation_update_v2 */
  CNAT_TR_FLAG_AUTO_FIB = (1 << 7),
} __clib_packed cnat_translation_flag_t;

typedef enum
{
  CNAT_RESOLV_ADDR_ANY,
  CNAT_RESOLV_ADDR_BACKEND,
  CNAT_RESOLV_ADDR_SNAT,
  CNAT_RESOLV_ADDR_TRANSLATION,
  CNAT_ADDR_N_RESOLUTIONS,
} cnat_addr_resol_type_t;

typedef enum
{
  CNAT_LB_DEFAULT,
  CNAT_LB_MAGLEV,
} __clib_packed cnat_lb_type_t;

/**
 * Entry used to account for a translation's backend
 * waiting for address resolution
 */
typedef struct addr_resolution_t_
{
  /**
   * The interface index to resolve
   */
  u32 sw_if_index;
  /**
   * ip4 or ip6 resolution
   */
  ip_address_family_t af;
  /**
   * The cnat_addr_resolution_t
   */
  cnat_addr_resol_type_t type;
  /**
   * Translation index
   */
  index_t cti;
  /**
   * Callback data
   */
  u64 opaque;
} addr_resolution_t;

/**
 * A Translation represents the translation of a VEP to one of a set
 * of real server addresses
 */
typedef struct cnat_translation_t_
{
  /**
   * Linkage into the FIB graph
   */
  fib_node_t ct_node;

  /**
   * The LB used to forward to the backends
   */
  dpo_id_t ct_lb;

  /**
   * The Virtual end point
   */
  cnat_endpoint_t ct_vip;

  /**
   * The vector of tracked back-ends
   */
  index_t *ct_paths_indexes;

  /**
   * The vector of active tracked back-ends
   */
  index_t *ct_active_paths_indexes;

  /**
   * The ip protocol for the translation
   */
  ip_protocol_t ct_proto;

  /**
   * The client object this translation belongs on
   * INDEX_INVALID if vip is unresolved
   */
  index_t ct_cci;

  /**
   * Own index (if copied for trace)
   */
  index_t ct_index;

  /**
   * Translation flags
   */
  cnat_translation_flag_t flags;
  u8 ct_vip_fib_locked;
  u8 ct_in_db;

  /**
   * Type of load balancing
   */
  cnat_lb_type_t lb_type;

  /**
   * Type of flow hash config
   */
  flow_hash_config_t fhc;

  union
  {
    u32 *lb_maglev;
  };
} cnat_translation_t;

extern cnat_translation_t *cnat_translation_pool;
extern cnat_ep_trk_t *cnat_ep_trk_pool;
extern void cnat_ep_trk_delete_notify (index_t *trk_index);

extern u8 *format_cnat_translation (u8 * s, va_list * args);

/**
 * create or update a translation
 *
 * @param vip The Virtual Endpoint
 * @param ip_proto The ip protocol to translate
 * @param backends the backends to choose from
 *
 * @return the ID of the translation. used to delete and gather stats
 */
extern u32 cnat_translation_update (cnat_endpoint_t *vip,
				    ip_protocol_t ip_proto,
				    cnat_endpoint_tuple_t *backends, u8 flags,
				    cnat_lb_type_t lb_type,
				    flow_hash_config_t fhc);

/**
 * Delete a translation
 *
 * @param id the ID as returned from the create
 */
extern int cnat_translation_delete (u32 id, u32 fib_index);

/**
 * Callback function invoked during a walk of all translations
 */
typedef walk_rc_t (*cnat_translation_walk_cb_t) (index_t index, void *ctx);

/**
 * Walk/visit each of the translations
 */
extern void cnat_translation_walk (cnat_translation_walk_cb_t cb, void *ctx);

/**
 * Purge all the trahslations
 */
extern int cnat_translation_purge (void);

/**
 * Add an address resolution request
 */
extern void cnat_translation_watch_addr (index_t cti, u64 opaque,
					 cnat_endpoint_t * ep,
					 cnat_addr_resol_type_t type);

/**
 * Cleanup matching addr resolution requests
 */
extern void cnat_translation_unwatch_addr (u32 cti,
					   cnat_addr_resol_type_t type);

/**
 * Register a call back for endpoint->address resolution
 */
typedef void (*cnat_if_addr_add_cb_t) (addr_resolution_t *ar,
				       ip_address_t *address, u8 is_del);

extern void cnat_translation_register_addr_add_cb (cnat_addr_resol_type_t typ,
						   cnat_if_addr_add_cb_t fn);

/*
 * Data plane functions
 */
extern clib_bihash_8_8_t cnat_translation_db;

static_always_inline cnat_translation_t *
cnat_translation_get (index_t cti)
{
  return (pool_elt_at_index (cnat_translation_pool, cti));
}

static_always_inline cnat_translation_t *
cnat_find_translation (index_t cci, u16 port, ip_protocol_t proto)
{
  clib_bihash_kv_8_8_t bkey, bvalue;
  u64 key;
  int rv;

  key = ((u64) proto << 24) | port;
  key = key << 32 | (u32) cci;

  bkey.key = key;
  rv = clib_bihash_search_inline_2_8_8 (&cnat_translation_db, &bkey, &bvalue);
  if (!rv)
    return (pool_elt_at_index (cnat_translation_pool, bvalue.value));

  return (NULL);
}

static_always_inline void
cnat_session_bind_metrics (cnat_timestamp_t *ts, index_t cti, index_t trki, u32 thread_index,
			   const u8 metrics_flags)
{
  ts->ts_cti = cti;
  ts->ts_ct_gen = cnat_translation_gen_vec[cti];
  ts->ts_trk_index = trki;
  ts->ts_trk_gen = (trki != CNAT_EP_TRK_INVALID_INDEX) ? cnat_ep_trk_gen_vec[trki] : 0;

  if (metrics_flags & CNAT_METRICS_TRANSLATION)
    {
      ts->ts_metrics_counted |= CNAT_METRICS_TRANSLATION;
      vlib_increment_simple_counter (&cnat_translation_sessions_created, thread_index, cti, 1);
    }
  if ((metrics_flags & CNAT_METRICS_BACKEND) && trki != CNAT_EP_TRK_INVALID_INDEX)
    {
      ts->ts_metrics_counted |= CNAT_METRICS_BACKEND;
      vlib_increment_simple_counter (&cnat_backend_sessions_created, thread_index, trki, 1);
    }
}

static_always_inline void
cnat_account_vip_pkt (vlib_main_t *vm, const cnat_timestamp_t *ts, uword l3_bytes, bool is_return,
		      const u8 metrics_flags)
{
  if (0 == metrics_flags)
    return;

  u32 thread_index = vm->thread_index;
  if (metrics_flags & CNAT_METRICS_TRANSLATION)
    {
      index_t cti = ts->ts_cti;
      if (PREDICT_TRUE (cti != INDEX_INVALID && cnat_translation_gen_vec[cti] == ts->ts_ct_gen))
	{
	  vlib_increment_combined_counter (is_return ? &cnat_translation_tx_counters :
						       &cnat_translation_counters,
					   thread_index, cti, 1, l3_bytes);
	}
    }
  if (metrics_flags & CNAT_METRICS_BACKEND)
    {
      index_t trki = ts->ts_trk_index;
      if (PREDICT_TRUE (trki != CNAT_EP_TRK_INVALID_INDEX &&
			cnat_ep_trk_gen_vec[trki] == ts->ts_trk_gen))
	{
	  vlib_increment_combined_counter (is_return ? &cnat_backend_tx_counters :
						       &cnat_backend_rx_counters,
					   thread_index, trki, 1, l3_bytes);
	}
    }
}
#endif
