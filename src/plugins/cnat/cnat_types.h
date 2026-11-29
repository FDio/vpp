/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#ifndef __CNAT_TYPES_H__
#define __CNAT_TYPES_H__

#include <vppinfra/bihash_24_8.h>
#include <vnet/fib/fib_node.h>
#include <vnet/fib/fib_source.h>
#include <vnet/ip/ip_types.h>
#include <vnet/ip/ip.h>
#include <vnet/util/throttle.h>

/* only in the default table for v4 and v6 */
#define CNAT_FIB_TABLE 0

/* we support max 2^24 timetamps */
#define CNAT_MAX_SESSIONS (1 << 24)

/* default lifetime of NAT sessions (seconds) */
#define CNAT_DEFAULT_SESSION_MAX_AGE 30
/* lifetime of TCP conn NAT sessions after SYNACK (seconds) */
#define CNAT_DEFAULT_TCP_MAX_AGE 3600
/* lifetime of TCP conn NAT sessions after RST/FIN (seconds) */
#define CNAT_DEFAULT_TCP_RST_TIMEOUT 5
#define CNAT_DEFAULT_SCANNER_TIMEOUT (1.0)
#define CNAT_DEFAULT_SCANNER_MAX_TIME (10e-5)
/* max number of port retries when in use during reverse session creation */
#define CNAT_DEFAULT_SESSION_MAX_PORT_RETRIES 100

#define CNAT_DEFAULT_TRANSLATION_BUCKETS 1024
#define CNAT_DEFAULT_CLIENT_BUCKETS	 1024
#define CNAT_DEFAULT_SNAT_BUCKETS        1024
#define CNAT_DEFAULT_SNAT_IF_MAP_LEN	 4096

#define CNAT_DEFAULT_TRANSLATION_MEMORY  (256 << 10)
#define CNAT_DEFAULT_CLIENT_MEMORY	 (256 << 10)
#define CNAT_DEFAULT_SNAT_MEMORY	 (64 << 10)

/* Should be prime >~ 100 * numBackends */
#define CNAT_DEFAULT_MAGLEV_LEN 1009

/* 65536 NAT session is ~20MB */
#define CNAT_DEFAULT_TS_LOG2_POOL_SZ 16

/* This should be strictly lower than FIB_SOURCE_INTERFACE
 * from fib_source.h */
#define CNAT_FIB_SOURCE_PRIORITY  0x02
#define CNAT_EP_TRK_INVALID_INDEX 0

#define MIN_SRC_PORT ((u16) 0xC000)

#define CTS_DPOI_NEXT_UNSET (u16) ~0
#define CTS_DPOI_NEXT_DROP  0
#define CNAT_FIB_INDEX_UNSET 0xFFFFFF

typedef struct
{
  /* Source and destination port. */
  u16 src_port, dst_port;

  /* Random value to distinguish connections. */
  u32 verification_tag;

  u32 checksum;
} sctp_header_t;

typedef enum cnat_trk_flag_t_
{
  /* Don't translate this endpoint, but still
   * forward. Used by maglev for DSR */
  CNAT_TRK_FLAG_NO_NAT = (1 << 1),
  /* Endpoint is active (static or dhcp resolved) */
  CNAT_TRK_ACTIVE = (1 << 2),
  /* endpoint marked to be deleted */
  CNAT_TRK_MARKED_FOR_DELETE = (1 << 3),
  /* Drain existing sessions without scheduling new flows */
  CNAT_TRK_FLAG_DRAIN = (1 << 4),
  /* */
  CNAT_TRK_FLAG_TEST_DISABLED = (1 << 7),
} cnat_trk_flag_t;

typedef enum cnat_metrics_flags_t_
{
  CNAT_METRICS_NONE = 0,
  CNAT_METRICS_TRANSLATION = (1 << 0),
  CNAT_METRICS_BACKEND = (1 << 1),
  CNAT_METRICS_ALL = (CNAT_METRICS_TRANSLATION | CNAT_METRICS_BACKEND),
} cnat_metrics_flags_t;

typedef enum
{
  /* Endpoint addr has been resolved */
  CNAT_EP_FLAG_RESOLVED = (1 << 0),
  /* Endpoint FIB follows its interface's current IP table */
  CNAT_EP_FLAG_IF_FIB = (1 << 1),
} cnat_ep_flag_t;

typedef struct cnat_endpoint_t_
{
  ip_address_t ce_ip;
  u32 ce_sw_if_index;
  u32 ce_fib_idx;
  u16 ce_port;
  u8 ce_flags;
} cnat_endpoint_t;

typedef struct cnat_endpoint_tuple_t_
{
  cnat_endpoint_t dst_ep;
  cnat_endpoint_t src_ep;
  u8 ep_flags; /* cnat_trk_flag_t */
  u8 weight;
} cnat_endpoint_tuple_t;

/**
 * Data used to track an EP in the FIB
 */
typedef struct cnat_ep_trk_t_
{
  /**
   * The EP being tracked
   */
  cnat_endpoint_t ct_ep[VLIB_N_DIR];

  /**
   * The FIB entry for the EP
   */
  fib_node_index_t ct_fei;

  /**
   * The sibling on the entry's child list
   */
  u32 ct_sibling;

  /**
   * The forwarding contributed by the entry
   */
  dpo_id_t ct_dpo;

  /**
   * Backend destination FIB index and return SNAT client FIB/index
   */
  u32 ct_fib_idx;
  u32 ct_ret_fib_idx;
  index_t ct_src_cci;

  /**
   * Allows to disable if not resolved yet
   */
  u8 ct_flags; /* cnat_trk_flag_t */
  u8 ct_weight;
  u8 ct_fib_locked;
  u8 ct_src_fib_locked;
} cnat_ep_trk_t;

typedef struct
{
  u16 identifier;
  u16 sequence;
} cnat_echo_header_t;

typedef struct __attribute__ ((__packed__)) cnat_5tuple_t_
{
  ip46_address_t ip[VLIB_N_DIR];
  u16 port[VLIB_N_DIR];
  ip_protocol_t iproto;
} cnat_5tuple_t;

static_always_inline void
cnat_5tuple_copy (cnat_5tuple_t *dst, const cnat_5tuple_t *src, u8 swap)
{
  dst->ip[VLIB_RX] = src->ip[VLIB_RX ^ swap];
  dst->ip[VLIB_TX] = src->ip[VLIB_TX ^ swap];
  dst->port[VLIB_RX] = src->port[VLIB_RX ^ swap];
  dst->port[VLIB_TX] = src->port[VLIB_TX ^ swap];
  dst->iproto = src->iproto;
}

int cnat_endpoint_cmp (cnat_endpoint_t *ep1, cnat_endpoint_t *ep2);

typedef struct cnat_cksum_diff_t_
{
  u16 l3;
  u16 l4;
} cnat_cksum_diff_t;

typedef struct cnat_timestamp_rewrite_t_
{
  /**
   * The 5tuple to rewrite to
   */
  cnat_5tuple_t tuple;

  /**
   * Persist translation->ct_lb.dpoi_next_node
   */
  u16 cts_dpoi_next_node;

  /**
   * Forward load-balance DPO index, or target FIB index passed via
   * sw_if_index[VLIB_TX] to ip4/6-lookup when CNAT_TS_RW_FLAG_TX_FIB is set
   */
  union
  {
    index_t cts_lbi;
    u32 cts_tx_fib_index;
  };

  cnat_cksum_diff_t cksum;

  /* FIB index for this rewrite. Used for port deallocation (when
   * CNAT_TS_RW_FLAG_HAS_ALLOCATED_PORT is set) and, in the CNAT_LOCATION_FIB
   * slots, as the authoritative per-direction fib_index for reverse session
   * reconstruction via cnat_get_rsession_from_ts. */
  u32 rw_fib_index : 24;
  u32 cts_flags : 8;
} cnat_timestamp_rewrite_t;
STATIC_ASSERT_SIZEOF (cnat_timestamp_rewrite_t, 52);

typedef enum cnat_session_location_t_
{
  CNAT_LOCATION_INPUT,
  CNAT_LOCATION_OUTPUT,
  CNAT_LOCATION_FIB,
  CNAT_N_LOCATIONS,
} cnat_session_location_t;

typedef enum cnat_timestamp_direction_t_
{
  CNAT_IS_FWD = 0,
  CNAT_IS_RETURN = CNAT_N_LOCATIONS,
} cnat_timestamp_direction_t;

typedef enum cnat_feature_next_
{
  CNAT_FEATURE_NEXT_DROP,
  CNAT_FEATURE_N_NEXT,
} cnat_feature_next_t;

typedef enum cnat_lookup_state_t_
{
  CNAT_LOOKUP_IS_OK = 0,
  CNAT_LOOKUP_IS_NEW = 1,
  CNAT_LOOKUP_IS_ERR = 2,
  CNAT_LOOKUP_IS_RETURN = 3,
  /* Reset session state so encap processing does not traverse output nodes
   * twice */
  CNAT_LOOKUP_IS_DONE = 4,
} cnat_lookup_state_t;

typedef struct cnat_timestamp_t_
{
  /* Last time said session was seen */
  u32 last_seen;

  /* identifies which translation endpoint is used for these sessions */
  index_t ts_trk_index;

  /* forward VIP client index & FIB for session_refcnt cleanup */
  index_t ts_fwd_cci;
  u32 ts_fwd_fib_index;

  /* translation index & generation guards for accurate VIP/backend accounting */
  index_t ts_cti;
  u32 ts_ct_gen;
  u32 ts_trk_gen;

  /* expire after N seconds */
  u16 lifetime;

  /* Session refcount, can be 2 (session, rsession) */
  u8 ts_session_refcnt;

  u8 ts_rw_bm;
  u8 ts_metrics_counted;
  cnat_timestamp_rewrite_t cts_rewrites[VLIB_N_DIR * CNAT_N_LOCATIONS];

} cnat_timestamp_t;
STATIC_ASSERT (VLIB_N_DIR *CNAT_N_LOCATIONS <= 8, "Too many locations");

/* slow-path hook function type — called once per new flow, registered via
 * cnat_feature_hook_input/output_add_del.
 *
 * Contract: the hook communicates its result by writing directly into
 * ts->cts_rewrites[] and setting ts->ts_rw_bm.  To deny the flow it must
 * additionally set rw->cts_dpoi_next_node = CNAT_FEATURE_NEXT_DROP (== 0).
 */
typedef void (*cnat_slow_path_fn_t) (vlib_main_t *vm, vlib_buffer_t *b, ip_address_family_t af,
				     cnat_timestamp_t *ts);

/* Create the first pool with 1 << CNAT_TS_BASE_SIZE elts */
#define CNAT_TS_BASE_SIZE (8)
/* reserve the top CNAT_TS_MPOOL_BITS bits for finding the pool */
#define CNAT_TS_MPOOL_BITS (6)

typedef struct cnat_timestamp_mpool_t_
{
  /* ts allocation/deallocation spinlock (hot-path get is lock-free) */
  clib_spinlock_t ts_lock;
  /* preallocated vector of timestamps fixed size pools */
  cnat_timestamp_t **ts_pools;
  /* Bitmap of pools with free space */
  clib_bitmap_t *ts_free;
  /* How many sessions per VRF */
  int *sessions_per_vrf_ip4;
  int *sessions_per_vrf_ip6;
  /* max number of sessions per vrf */
  int max_sessions_per_vrf;
  /* max number of pools */
  u32 pool_max;
  /* fixed pool size */
  u8 log2_pool_sz;
} cnat_timestamp_mpool_t;

typedef struct cnat_main_
{
  /* Memory size of the session bihash */
  uword session_hash_memory;

  /* Number of buckets of the  session bihash */
  u32 session_hash_buckets;

  /* Memory size of the translation bihash */
  uword translation_hash_memory;

  /* Number of buckets of the  translation bihash */
  u32 translation_hash_buckets;

  /* Memory size of the client bihash */
  uword client_hash_memory;

  /* Number of buckets of the  client bihash */
  u32 client_hash_buckets;

  /* Memory size of the source NAT prefix bihash */
  uword snat_hash_memory;

  /* Number of buckets of the  source NAT prefix bihash */
  u32 snat_hash_buckets;

  /* Bit map for include / exclude sw_if_index
   * so max number of expected interfaces */
  u32 snat_if_map_length;

  /* Timeout after which to clear sessions (in seconds) */
  u32 session_max_age;

  /* Timeout after which to clear an established TCP
   * session (in seconds) */
  u32 tcp_max_age;

  /* Maximum number of retries when port is in use
   * during reverse session creation */
  u32 session_max_port_retries;

  /* delay in seconds between two scans of session/clients tables */
  f64 scanner_timeout;

  /* max time spent scanning session buckets per scanner wakeup */
  f64 scanner_max_time;

  /* Index of the scanner process node */
  uword scanner_node_index;

  /* Did we do lazy init ? */
  u8 lazy_init_done;

  /* Enable or Disable the scanner on startup */
  u8 default_scanner_state;

  /* Number of buckets for maglev, should be a
   * prime >= 100 * max num bakends */
  u32 maglev_len;

  /* slow path input/output hooks, called once per new flow only.
   * empty by default — zero overhead when nothing is loaded. */
  cnat_slow_path_fn_t *slow_path_input_func;
  cnat_slow_path_fn_t *slow_path_output_func;

  /* This tells whether the default DNAT/SNAT hooks have been registered.
   * Set on first cnat_sw_interface_enable_disable.*/
  u8 feature_hook_init_done;

  /* Bitmask of enabled dataplane metrics (cnat_metrics_flags_t) */
  u8 metrics_flags;
} cnat_main_t;

cnat_main_t *cnat_get_main ();
extern u8 *format_cnat_endpoint (u8 * s, va_list * args);
extern u8 *format_cnat_rewrite (u8 *s, va_list *args);
extern u8 *format_cnat_rewrite_type (u8 *s, va_list *args);
extern u8 *format_cnat_5tuple (u8 *s, va_list *args);
extern uword unformat_cnat_ep_tuple (unformat_input_t * input,
				     va_list * args);
extern uword unformat_cnat_ep (unformat_input_t * input, va_list * args);
extern cnat_timestamp_mpool_t cnat_timestamps;
extern cnat_main_t cnat_main;

extern char *cnat_error_strings[];
extern cnat_ep_trk_t *cnat_ep_trk_pool;

typedef enum
{
#define cnat_error(n,s) CNAT_ERROR_##n,
#include <cnat/cnat_error.def>
#undef cnat_error
  CNAT_N_ERROR,
} cnat_error_t;

typedef enum cnat_scanner_cmd_t_
{
  CNAT_SCANNER_OFF,
  CNAT_SCANNER_ON,
} cnat_scanner_cmd_t;

int cnat_sw_interface_enable_disable (u32 sw_if_index, u8 enable);

/**
 * Lazy initialization when first adding a translation
 * or using snat
 */
extern void cnat_lazy_init ();

/**
 * Enable/Disable session cleanup
 */
extern void cnat_enable_disable_scanner (cnat_scanner_cmd_t event_type);

/**
 * Resolve endpoint address
 */
extern u8 cnat_resolve_ep (cnat_endpoint_t * ep);
extern u8 cnat_resolve_addr (u32 sw_if_index, ip_address_family_t af,
			     ip_address_t * addr);
extern u8 cnat_resolve_addr_except (u32 sw_if_index, ip_address_family_t af,
				    const ip_address_t *skip_addr, ip_address_t *addr);

static_always_inline int
cnat_ip_address_equal (const ip_address_t *a, const ip_address_t *b)
{
  if (ip_addr_version (a) != ip_addr_version (b))
    return 0;
  if (AF_IP4 == ip_addr_version (a))
    return (ip_addr_v4 (a).as_u32 == ip_addr_v4 (b).as_u32);
  return (ip_addr_v6 (a).as_u64[0] == ip_addr_v6 (b).as_u64[0] &&
	  ip_addr_v6 (a).as_u64[1] == ip_addr_v6 (b).as_u64[1]);
}

#endif
