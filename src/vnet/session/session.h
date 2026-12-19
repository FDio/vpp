/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017-2019 Cisco and/or its affiliates.
 */

#ifndef __included_session_h__
#define __included_session_h__

#include <vppinfra/llist.h>
#include <vnet/session/session_types.h>
#include <vnet/session/session_deferred_io.h>
#include <vnet/session/session_lookup.h>
#include <vnet/session/session_debug.h>
#include <svm/message_queue.h>
#include <svm/fifo_segment.h>
#include <vlib/dma/dma.h>

typedef struct session_wrk_stats_
{
  u32 errors[SESSION_N_ERRORS];
} session_wrk_stats_t;

typedef struct session_tx_context_
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  session_t *s;
  transport_connection_t *tc; /**< peek and dgram transports only */
  transport_send_params_t sp;
  u32 left_to_snd;
  u32 max_len_to_snd;
  u16 deq_per_first_buf;
  u16 deq_per_buf;
  u16 n_segs_per_evt;
  u16 n_bufs_needed;
  u8 n_bufs_per_seg;
  u16 dgram_len;    /**< dgram bursts, length of the dgrams after the first */
  u32 dgram_offset; /**< dgram bursts, tx fifo offset of the current dgram */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  session_dgram_hdr_t hdr; /**< dgram bursts, header of the current dgram */
  vlib_buffer_t **transport_pending_bufs;

  /** Vector of tx buffer free lists, for bursts of chained segments */
  u32 *tx_buffers;
} session_tx_context_t;

typedef struct session_evt_elt
{
  clib_llist_anchor_t evt_list;
  session_event_t evt;
} session_evt_elt_t;

typedef struct session_ctrl_evt_data_
{
  u8 data[SESSION_CTRL_MSG_MAX_SIZE];
} session_evt_ctrl_data_t;

typedef enum session_wrk_state_
{
  SESSION_WRK_POLLING,
  SESSION_WRK_INTERRUPT,
  SESSION_WRK_IDLE,
} __clib_packed session_wrk_state_t;

typedef enum session_wrk_flags_
{
  SESSION_WRK_F_ADAPTIVE = 1 << 0,
  SESSION_WRK_F_DIO_RX_PENDING = 1 << 1,
} __clib_packed session_wrk_flag_t;

#define DMA_TRANS_SIZE 1024
typedef struct
{
  u32 *pending_tx_buffers;
  u16 *pending_tx_nexts;
} session_dma_transfer;

typedef void (*session_update_time_fn) (f64 time_now, u8 thread_index);
typedef struct _session_switch_pool_args
{
  session_handle_tu_t old_sh;
  session_handle_t new_sh;
} session_switch_pool_args_t;

typedef struct session_worker_
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /** Worker session pool */
  session_t *sessions;

  /** vpp event message queue for worker */
  svm_msg_q_t *vpp_event_queue;

  /** vlib_time_now last time around the track */
  clib_time_type_t last_vlib_time;

  /** vlib_time_now rounded to us precision and as u64 */
  clib_us_time_t last_vlib_us_time;

  /** Convenience pointer to this worker's vlib_main */
  vlib_main_t *vm;

  /** Per-worker vector of transport update time functions */
  session_update_time_fn *update_time_fns;

  /** Per-proto vector of session handles to enqueue */
  session_handle_t **session_to_enqueue;

  /** Timerfd used to periodically signal wrk session queue node */
  int timerfd;

  /** Worker flags */
  session_wrk_flag_t flags;

  /** Worker state */
  session_wrk_state_t state;

  /** Context for session tx */
  session_tx_context_t ctx;

  /** Pool of session event list elements */
  session_evt_elt_t *event_elts;

  /** Pool of ctrl events data buffers */
  session_evt_ctrl_data_t *ctrl_evts_data;

  /** Head of control events list */
  clib_llist_index_t ctrl_head;

  /** Head of list of elements */
  clib_llist_index_t new_head;

  /** Head of list of pending events */
  clib_llist_index_t old_head;

  /** List head for first worker evts pending handling on main. Next to the
   * other list heads, it pairs the u32s that would leave holes before
   * pointers */
  clib_llist_index_t evts_pending_main;

  /** Vector of buffers to be sent */
  u32 *pending_tx_buffers;

  /** Vector of nexts for the pending tx buffers */
  u16 *pending_tx_nexts;

  /** Clib file for timerfd. Used only if adaptive mode is on */
  uword timerfd_file;

  /** List of pending connects for first worker */
  clib_llist_index_t pending_connects;

  /** Flag that is set if main thread signaled to handle connects */
  u32 n_pending_connects;

  /** Per-app-worker bitmap of pending notifications */
  uword *app_wrks_pending_ntf;

  svm_fifo_seg_t *rx_segs;

  session_switch_pool_args_t *session_migrate_requests;
  session_switch_pool_args_t *session_migrate_requests_handling;
  clib_spinlock_t session_migrate_lock;

  int config_index;
  u8 dma_enabled;
  session_dma_transfer *dma_trans;
  u16 trans_head;
  u16 trans_tail;
  u16 trans_size;
  u16 batch_num;
  vlib_dma_batch_t *batch;

  session_wrk_stats_t stats;

  /** Deferred io state, in what was tail padding. Keep the worker at 512
   * bytes, a shift when indexing workers, mind holes when adding fields */
  session_dio_ctx_t dio;

#if SESSION_DEBUG
  /** last event poll time by thread */
  clib_time_type_t last_event_poll;
#endif
} session_worker_t;

u8 session_node_lookup_fifo_event (svm_fifo_t * f, session_event_t * e);

typedef void (*nat44_original_dst_lookup_fn) (
  ip4_address_t *i2o_src, u16 i2o_src_port, ip4_address_t *i2o_dst,
  u16 i2o_dst_port, ip_protocol_t proto, u32 *original_dst,
  u16 *original_dst_port);

#define foreach_rt_engine                                                     \
  _ (DISABLE, "disable")                                                      \
  _ (RULE_TABLE, "enable with rt-backend rule table")                         \
  _ (NONE, "enable without rt-backend")                                       \
  _ (SDL, "enable with rt-backend sdl")

typedef enum
{
#define _(v, s) RT_BACKEND_ENGINE_##v,
  foreach_rt_engine
#undef _
} session_rt_engine_type_t;

typedef struct session_stats_seg_indices_
{
  u32 tp_port_alloc_max_tries;
} session_stats_segs_indicies_t;

/* In by_listener counts, marks a transport listener whose stop waits for closed sessions */
#define SESSION_CL_DRAIN_STOP_PENDING ((uword) 1 << 63)
/* Seconds after which what tx could not send, e.g., an incomplete dgram, is dropped */
#define SESSION_CL_CLOSE_TIMEOUT 5.0

typedef struct session_cl_closing_
{
  u32 session_index;
  /** Set once a timeout dropped what tx could not send */
  u8 tx_dropped;
  f64 close_time;
} session_cl_closing_t;

/** Closed app worker sessions of cl listeners, kept until tx sends what they queued */
typedef struct session_cl_closes_
{
  /** Count per transport listener, on main. The top bit marks a pending listener stop */
  uword *by_listener;
  /** Not yet drained, checked on the cl thread. Main adds to it with the barrier */
  session_cl_closing_t *closing;
} session_cl_closes_t;

typedef struct session_main_
{
  /** Worker contexts */
  session_worker_t *wrk;

  /** Per session type transport tx type */
  transport_tx_fn_type_t *session_type_to_tx_type;

  /** Thread used for allocating active open connections, i.e., half-opens
   * for transports like tcp, and sessions that will be migrated for cl
   * transports like udp. If vpp has workers, this will be first worker. */
  u32 transport_cl_thread;

  /** Number of workers at pool realloc barrier */
  volatile u32 pool_realloc_at_barrier;

  /** Number of workers doing reallocs */
  volatile u32 pool_realloc_doing_work;

  /** Generation of the last listen session allocated */
  u32 last_listener_gen;

  /** Lock to synchronize parallel forced reallocs */
  clib_spinlock_t pool_realloc_lock;

  /** Event queues memfd segment */
  fifo_segment_t wrk_mqs_segment;

  /** Last transport proto registered with session layer */
  transport_proto_t last_transport_proto_type;

  /*
   * Config parameters
   */

  /** Session manager is enabled */
  u8 is_enabled;

  /** Session manager initialized (not necessarily enabled) */
  u8 is_initialized;

  /** Enable session manager at startup */
  u8 session_enable_asap;

  /** Session engine type */
  session_rt_engine_type_t rt_engine_type;

  /** Poll session node in main thread */
  u8 poll_main;

  /** Allocate private rx mqs for external apps */
  u8 use_private_rx_mqs;

  /** Do not enable session queue node adaptive mode */
  u8 no_adaptive;

  /** vpp fifo event queue configured length */
  u32 configured_wrk_mq_length;

  /** max deferred rx segments per worker */
  u32 dio_rx_max_segs;

  /** Session ssvm segment configs*/
  uword wrk_mqs_segment_size;

  /** Session enable dma*/
  u8 dma_enabled;

  /** Session table size parameters */
  u32 configured_v4_session_table_buckets;
  u32 configured_v4_session_table_memory;
  u32 configured_v4_halfopen_table_buckets;
  u32 configured_v4_halfopen_table_memory;
  u32 configured_v6_session_table_buckets;
  u32 configured_v6_session_table_memory;
  u32 configured_v6_halfopen_table_buckets;
  u32 configured_v6_halfopen_table_memory;

  /** Transport table (preallocation) size parameters */
  u32 local_endpoints_table_memory;
  u32 local_endpoints_table_buckets;
  /** Initial size of the local endpoints pool, which can still grow */
  u32 initial_local_endpoints;

  /** Transport source port allocation range */
  u16 port_allocator_min_src_port;
  u16 port_allocator_max_src_port;

  /** Preallocate session config parameter */
  u32 preallocated_sessions;

  /** Initial size of each worker's session pool, which can still grow */
  u32 initial_sessions_per_worker;

  /** Query nat44-ed session to get original dst ip4 & dst port. */
  nat44_original_dst_lookup_fn original_dst_lookup;

  /** Do not dump segments in core file */
  u8 no_dump_segments;

  /** Fifos get first chunks on first enqueue, not when allocated */
  u8 lazy_fifo_chunks;

  /** Grow rx fifos of transports that support it as needed */
  u8 rx_fifo_autotune;

  /** Grow tx fifos of transports that support it as needed */
  u8 tx_fifo_autotune;

  u16 msg_id_base;

  session_stats_segs_indicies_t stats_seg_idx;

  /** Maximum events dispatched in one application worker flush. */
  u32 max_app_events;

  /** Closed cl sessions still sending */
  session_cl_closes_t cl_closes;
} session_main_t;

__clib_export extern session_main_t session_main;
__clib_export extern vlib_node_registration_t session_queue_node;
extern vlib_node_registration_t session_input_node;
extern vlib_node_registration_t session_queue_process_node;
extern vlib_node_registration_t session_queue_pre_input_node;

typedef enum session_q_process_evt_
{
  SESSION_Q_PROCESS_RUN_ON_MAIN = 1,
  SESSION_Q_PROCESS_STOP
} session_q_process_evt_t;

typedef struct _session_enable_disable_args_t
{
  session_rt_engine_type_t rt_engine_type;
  u8 is_en;
} session_enable_disable_args_t;

#define TRANSPORT_PROTO_INVALID (session_main.last_transport_proto_type + 1)
#define TRANSPORT_N_PROTOS (session_main.last_transport_proto_type + 1)

/*
 * Session layer functions
 */

always_inline session_main_t *
vnet_get_session_main ()
{
  return &session_main;
}

always_inline session_worker_t *
session_main_get_worker (clib_thread_index_t thread_index)
{
  return vec_elt_at_index (session_main.wrk, thread_index);
}

static inline session_worker_t *
session_main_get_worker_if_valid (clib_thread_index_t thread_index)
{
  if (thread_index >= vec_len (session_main.wrk))
    return 0;
  return session_main_get_worker (thread_index);
}

always_inline svm_msg_q_t *
session_main_get_vpp_event_queue (clib_thread_index_t thread_index)
{
  return session_main_get_worker (thread_index)->vpp_event_queue;
}

always_inline u8
session_main_is_enabled ()
{
  return session_main.is_enabled == 1;
}

always_inline void
session_worker_stat_error_inc (session_worker_t *wrk, int error, int value)
{
  if ((-(error) >= 0 && -(error) < SESSION_N_ERRORS))
    wrk->stats.errors[-error] += value;
  else
    SESSION_DBG ("unknown session counter");
}

always_inline void
session_stat_error_inc (int error, int value)
{
  session_worker_t *wrk;
  wrk = session_main_get_worker (vlib_get_thread_index ());
  session_worker_stat_error_inc (wrk, error, value);
}

#define session_cli_return_if_not_enabled()                                   \
  do                                                                          \
    {                                                                         \
      if (!session_main.is_enabled)                                           \
	return clib_error_return (0, "session layer is not enabled");         \
    }                                                                         \
  while (0)

static inline void
session_evt_add_old (session_worker_t * wrk, session_evt_elt_t * elt)
{
  clib_llist_add_tail (wrk->event_elts, evt_list, elt,
		       clib_llist_elt (wrk->event_elts, wrk->old_head));
}

static inline void
session_evt_add_head_old (session_worker_t * wrk, session_evt_elt_t * elt)
{
  clib_llist_add (wrk->event_elts, evt_list, elt,
		  clib_llist_elt (wrk->event_elts, wrk->old_head));
}


static inline u32
session_evt_ctrl_data_alloc (session_worker_t * wrk)
{
  session_evt_ctrl_data_t *data;
  pool_get (wrk->ctrl_evts_data, data);
  return (data - wrk->ctrl_evts_data);
}

static inline session_evt_elt_t *
session_evt_alloc_ctrl (session_worker_t * wrk)
{
  session_evt_elt_t *elt;
  clib_llist_get (wrk->event_elts, elt);
  clib_llist_add_tail (wrk->event_elts, evt_list, elt,
		       clib_llist_elt (wrk->event_elts, wrk->ctrl_head));
  return elt;
}

static inline void *
session_evt_ctrl_data (session_worker_t * wrk, session_evt_elt_t * elt)
{
  return (void *) (pool_elt_at_index (wrk->ctrl_evts_data,
				      elt->evt.ctrl_data_index));
}

static inline void
session_evt_ctrl_data_free (session_worker_t * wrk, session_evt_elt_t * elt)
{
  ASSERT (elt->evt.event_type >= SESSION_CTRL_EVT_RPC);
  pool_put_index (wrk->ctrl_evts_data, elt->evt.ctrl_data_index);
}

static inline session_evt_elt_t *
session_evt_alloc_new (session_worker_t * wrk)
{
  session_evt_elt_t *elt;
  clib_llist_get (wrk->event_elts, elt);
  clib_llist_add_tail (wrk->event_elts, evt_list, elt,
		       clib_llist_elt (wrk->event_elts, wrk->new_head));
  return elt;
}

static inline session_evt_elt_t *
session_evt_alloc_old (session_worker_t * wrk)
{
  session_evt_elt_t *elt;
  clib_llist_get (wrk->event_elts, elt);
  clib_llist_add_tail (wrk->event_elts, evt_list, elt,
		       clib_llist_elt (wrk->event_elts, wrk->old_head));
  return elt;
}

int session_wrk_handle_mq (session_worker_t *wrk, svm_msg_q_t *mq);

__clib_export session_t *session_alloc (clib_thread_index_t thread_index);
__clib_export void session_free (session_t *s);
void session_cleanup (session_t *s);
__clib_export void session_program_cleanup (session_t *s);
__clib_export void session_cleanup_half_open (session_handle_t ho_handle);
__clib_export u8 session_is_valid (u32 si, u8 thread_index);

always_inline session_t *
session_get (u32 si, clib_thread_index_t thread_index)
{
  ASSERT (session_is_valid (si, thread_index));
  return pool_elt_at_index (session_main.wrk[thread_index].sessions, si);
}

always_inline session_t *
session_get_if_valid (u64 si, clib_thread_index_t thread_index)
{
  if (thread_index >= vec_len (session_main.wrk))
    return 0;

  if (pool_is_free_index (session_main.wrk[thread_index].sessions, si))
    return 0;

  ASSERT (session_is_valid (si, thread_index));
  return pool_elt_at_index (session_main.wrk[thread_index].sessions, si);
}

always_inline session_t *
session_get_from_handle (session_handle_tu_t handle)
{
  session_main_t *smm = &session_main;
  return pool_elt_at_index (smm->wrk[handle.thread_index].sessions,
			    handle.session_index);
}

always_inline session_t *
session_get_from_handle_if_valid (session_handle_tu_t handle)
{
  return session_get_if_valid (handle.session_index, handle.thread_index);
}

/**
 * Get session from handle and avoid pool validation if no same thread
 *
 * Peekers are fine because pool grows with barrier (see @ref session_alloc)
 */
always_inline session_t *
session_get_from_handle_safe (session_handle_tu_t handle)
{
  session_worker_t *wrk = &session_main.wrk[handle.thread_index];

  if (handle.thread_index == vlib_get_thread_index ())
    {
      return pool_elt_at_index (wrk->sessions, handle.session_index);
    }
  else
    {
      /* Don't use pool_elt_at index to avoid pool bitmap reallocs */
      return wrk->sessions + handle.session_index;
    }
}

always_inline session_t *
session_clone_safe (u32 session_index, clib_thread_index_t thread_index)
{
  u32 current_thread_index = vlib_get_thread_index (), new_index;
  session_t *old_s, *new_s;

  new_s = session_alloc (current_thread_index);
  new_index = new_s->session_index;
  /* Session pools are reallocated with barrier (see @ref session_alloc) */
  old_s = session_main.wrk[thread_index].sessions + session_index;
  clib_memcpy_fast (new_s, old_s, sizeof (*new_s));
  new_s->thread_index = current_thread_index;
  new_s->session_index = new_index;
  return new_s;
}

int session_open (session_endpoint_cfg_t *sep, session_handle_t *rsh);
int session_open_stream (session_endpoint_cfg_t *sep, session_handle_t *rsh);
int session_listen (session_t * s, session_endpoint_cfg_t * sep);
int session_stop_listen (session_t * s);
__clib_export void session_half_close (session_t *s, u8 is_rx);
__clib_export void session_close (session_t *s);
__clib_export void session_reset (session_t *s);
void session_cl_close (session_t *s);
void session_detach_app (session_t *s);
void session_transport_half_close (session_t *s, u8 is_rx);
void session_transport_close (session_t * s);
void session_transport_reset (session_t * s);
__clib_export void session_transport_cleanup (session_t *s);
__clib_export int session_enqueue_notify (session_t *s);
__clib_export int session_dequeue_notify (session_t *s);
int session_enqueue_notify_cl (session_t *s);
/* Deprecated, use session_program_* functions */
__clib_export int session_send_io_evt_to_thread (svm_fifo_t *f, session_evt_type_t evt_type);
/* Deprecated, use session_program_* functions */
__clib_export int session_send_io_evt_to_thread_custom (void *data,
							clib_thread_index_t thread_index,
							session_evt_type_t evt_type);
__clib_export int session_program_tx_io_evt (session_handle_tu_t sh, session_evt_type_t evt_type);
__clib_export int session_program_rx_io_evt (session_handle_tu_t sh);
__clib_export int session_program_transport_io_evt (session_handle_tu_t sh,
						    session_evt_type_t evt_type);
__clib_export void session_send_rpc_evt_to_thread (clib_thread_index_t thread_index, void *fp,
						   void *rpc_args);
__clib_export void session_send_rpc_evt_to_thread_force (clib_thread_index_t thread_index, void *fp,
							 void *rpc_args);
void session_add_self_custom_tx_evt (transport_connection_t * tc,
				     u8 has_prio);
void sesssion_reschedule_tx (transport_connection_t * tc);
__clib_export transport_connection_t *session_get_transport (session_t *s);
__clib_export void session_get_endpoint (session_t *s, transport_endpoint_t *tep_rmt,
					 transport_endpoint_t *tep_lcl);
__clib_export int session_transport_attribute (session_t *s, u8 is_get,
					       transport_endpt_attr_t *attr);
u64 session_segment_handle (session_t *s);

__clib_export u8 *format_session (u8 *s, va_list *args) __clib_va_args ("session_t *, int");
uword unformat_session (unformat_input_t *input, va_list *args) __clib_va_args ("session_t **");
uword unformat_transport_connection (unformat_input_t *input, va_list *args)
  __clib_va_args ("transport_connection_t **, u32");

/*
 * Interface to transport protos
 */

static inline void
transport_cleanup_cb (void *cb_fn, transport_connection_t *tc)
{
  ((void (*) (transport_connection_t *)) cb_fn) (tc);
}

__clib_export int session_stream_connect_notify (transport_connection_t *tc, session_error_t err);
__clib_export int session_dgram_connect_notify (transport_connection_t *tc, session_handle_tu_t osh,
						session_t **new_session);
__clib_export void session_migrate_accept (session_t *s);
__clib_export int session_stream_accept_notify (transport_connection_t *tc);
__clib_export void session_transport_closing_notify (transport_connection_t *tc);
__clib_export void session_transport_delete_notify (transport_connection_t *tc);
__clib_export void session_half_open_delete_notify (transport_connection_t *tc);
void session_half_open_delete_request (transport_connection_t *tc, transport_cleanup_cb_fn cb_fn);
__clib_export void session_half_open_migrate_notify (transport_connection_t *tc);
__clib_export int session_half_open_migrated_notify (transport_connection_t *tc);
__clib_export void session_transport_closed_notify (transport_connection_t *tc);
__clib_export void session_transport_reset_notify (transport_connection_t *tc);
__clib_export int session_stream_accept (transport_connection_t *tc, u32 listener_index,
					 clib_thread_index_t thread_index, u8 notify);
__clib_export int session_dgram_accept (transport_connection_t *tc, u32 listener_index,
					clib_thread_index_t thread_index);
__clib_export void session_transport_delete_request (transport_connection_t *tc,
						     transport_cleanup_cb_fn cb_fn);

/**
 * Initialize session layer for given transport proto and ip version
 *
 * Allocates per session type (transport proto + ip version) data structures
 * and adds arc from session queue node to session type output node.
 *
 * @param transport_proto 	transport proto to be registered
 * @param vft			virtual function table for transport
 * @param is_ip4		flag that indicates if transports uses ipv4
 * 				as underlying network layer
 * @param output_node		output node for transport
 */
void session_register_transport (transport_proto_t transport_proto,
				 const transport_proto_vft_t * vft, u8 is_ip4,
				 u32 output_node);
transport_proto_t session_add_transport_proto (void);
void session_register_update_time_fn (session_update_time_fn fn, u8 is_add);
__clib_export void session_register_update_time_fn_w_thread (session_update_time_fn fn, u8 is_add,
							     clib_thread_index_t thread_index);
void session_main_flush_enqueue_events (transport_proto_t transport_proto,
					clib_thread_index_t thread_index);
/** Free a stream RX frame, skipping retained buffers.
 * Use instead of vlib_buffer_free() after stream enqueues.
 * May compact buffer_indices in place. */
always_inline void
session_free_frame_buffers (vlib_main_t *vm, u32 *buffer_indices, u32 n_buffers)
{
  session_worker_t *wrk = session_main_get_worker (vm->thread_index);

  if (PREDICT_FALSE (wrk->flags & SESSION_WRK_F_DIO_RX_PENDING))
    {
      n_buffers = session_dio_rx_compact_buffer_indices (&wrk->dio, buffer_indices, n_buffers);
      wrk->flags &= ~SESSION_WRK_F_DIO_RX_PENDING;
    }

  vlib_buffer_free (vm, buffer_indices, n_buffers);
}

void session_queue_run_on_main_thread (vlib_main_t *vm);
int session_tx_fifo_peek_bytes (transport_connection_t * tc, u8 * buffer,
				u32 offset, u32 max_bytes);
__clib_export u32 session_tx_fifo_dequeue_drop (transport_connection_t *tc, u32 max_bytes);
int session_enqueue_dgram_connection_cl (session_t *s,
					 session_dgram_hdr_t *hdr,
					 vlib_buffer_t *b, u8 proto,
					 u8 queue_event);
__clib_export void session_fifo_tuning_custom (session_t *s, svm_fifo_t *f, session_ft_action_t act,
					       u32 len);

/**
 * Notify app of fifo changes, if it tunes its fifos
 */
static inline void
session_fifo_tuning (session_t *s, svm_fifo_t *f, session_ft_action_t act, u32 len)
{
  if (PREDICT_FALSE (s->flags & SESSION_F_CUSTOM_FIFO_TUNING))
    session_fifo_tuning_custom (s, f, act, len);
}

/**
 * Enqueue buffer chain at a->offset, see @ref svm_fifo_enqueue_segments2
 *
 * In order, the chain may be partially enqueued. Out of order, like a single
 * buffer, it is enqueued entirely or not at all. Sets a's allow_partial
 * accordingly.
 */
always_inline int
session_enqueue_chain (session_t *s, vlib_buffer_t *b, svm_fifo_enq_args_t *a)
{
  session_worker_t *wrk = session_main_get_worker (s->thread_index);
  vlib_buffer_t *chain_b = b;
  svm_fifo_seg_t *seg;
  int rv;

  while (chain_b)
    {
      vec_add2 (wrk->rx_segs, seg, 1);
      seg->data = vlib_buffer_get_current (chain_b);
      seg->len = chain_b->current_length;
      chain_b = (chain_b->flags & VLIB_BUFFER_NEXT_PRESENT) ?
		  vlib_get_buffer (wrk->vm, chain_b->next_buffer) :
		  0;
    }

  a->allow_partial = !a->offset;
  rv = svm_fifo_enqueue_segments2 (s->rx_fifo, wrk->rx_segs, vec_len (wrk->rx_segs), a);

  vec_reset_length (wrk->rx_segs);

  return rv;
}

/** Deferred rx stream enqueue, out of line to keep it off the rx path */
__clib_export int session_dio_rx_enqueue_stream (session_t *s, transport_connection_t *tc,
						 vlib_buffer_t *b, u8 queue_event,
						 svm_fifo_enq_args_t *a);

always_inline int
session_enqueue_stream_inline (session_t *s, transport_connection_t *tc, vlib_buffer_t *b,
			       u8 queue_event, svm_fifo_enq_args_t *a)
{
  int enqueued;

  if (PREDICT_TRUE (!(b->flags & VLIB_BUFFER_NEXT_PRESENT)))
    enqueued = svm_fifo_enqueue2 (s->rx_fifo, b->current_length, vlib_buffer_get_current (b), a);
  else
    enqueued = session_enqueue_chain (s, b, a);

  if (queue_event)
    {
      /* Queue RX event on this fifo. Eventually these will need to be
       * flushed by calling @ref session_main_flush_enqueue_events () */
      if (!(s->flags & SESSION_F_RX_EVT))
	{
	  session_worker_t *wrk = session_main_get_worker (s->thread_index);
	  ASSERT (s->thread_index == vlib_get_thread_index ());
	  s->flags |= SESSION_F_RX_EVT;
	  vec_add1 (wrk->session_to_enqueue[tc->proto], session_handle (s));
	}

      session_fifo_tuning (s, s->rx_fifo, SESSION_FT_ACTION_ENQUEUED, 0);
    }

  return enqueued;
}

/*
 * Enqueue data for delivery to app. If requested, it queues app notification
 * event for later delivery.
 *
 * @param tc Transport connection which is to be enqueued data
 * @param b Buffer to be enqueued
 * @param queue_event Flag to indicate if peer is to be notified or if event
 *                    is to be queued. The former is useful when more data is
 *                    enqueued and only one event is to be generated. Not for
 *                    out-of-order data, which the app only sees once in-order
 *                    data fills the gap before it.
 * @param a Enqueue args, offset of the data from the rx fifo tail and what
 *          the enqueue found of the fifo's out-of-order data, see
 *          @ref svm_fifo_enq_args_t
 * @return In order, number of bytes enqueued, which may exceed the buffer
 *         length if out-of-order data was collected. Out of order, the
 *         buffer is enqueued entirely or not at all and its length is
 *         returned. Negative svm fifo error if nothing could be enqueued.
 */
always_inline int
session_enqueue_stream_connection (transport_connection_t *tc, vlib_buffer_t *b, u8 queue_event,
				   svm_fifo_enq_args_t *a)
{
  session_t *s;

  s = session_get (tc->s_index, tc->thread_index);
  if (PREDICT_FALSE (s->flags & SESSION_F_DIO_RX))
    return session_dio_rx_enqueue_stream (s, tc, b, queue_event, a);
  return session_enqueue_stream_inline (s, tc, b, queue_event, a);
}

always_inline int
session_enqueue_dgram_connection_inline (session_t *s,
					 session_dgram_hdr_t *hdr,
					 vlib_buffer_t *b, u8 proto,
					 u8 queue_event, u32 is_cl)
{
  int rv;

  ASSERT (svm_fifo_max_enqueue_prod (s->rx_fifo) >=
	  b->current_length + sizeof (*hdr));

  if (PREDICT_TRUE (!(b->flags & VLIB_BUFFER_NEXT_PRESENT)))
    {
      svm_fifo_seg_t segs[2] = { { (u8 *) hdr, sizeof (*hdr) },
				 { vlib_buffer_get_current (b),
				   b->current_length } };

      rv =
	svm_fifo_enqueue_segments (s->rx_fifo, segs, 2, 0 /* allow_partial */);
    }
  else
    {
      vlib_main_t *vm = vlib_get_main ();
      svm_fifo_seg_t *segs = 0, *seg;
      vlib_buffer_t *it = b;
      u32 n_segs = 1;

      vec_add2 (segs, seg, 1);
      seg->data = (u8 *) hdr;
      seg->len = sizeof (*hdr);
      while (it)
	{
	  vec_add2 (segs, seg, 1);
	  seg->data = vlib_buffer_get_current (it);
	  seg->len = it->current_length;
	  n_segs++;
	  if (!(it->flags & VLIB_BUFFER_NEXT_PRESENT))
	    break;
	  it = vlib_get_buffer (vm, it->next_buffer);
	}
      rv = svm_fifo_enqueue_segments (s->rx_fifo, segs, n_segs,
				      0 /* allow partial */);
      vec_free (segs);
    }

  if (queue_event && rv > 0)
    {
      /* Queue RX event on this fifo. Eventually these will need to be
       * flushed by calling @ref session_main_flush_enqueue_events () */
      if (!(s->flags & SESSION_F_RX_EVT))
	{
	  clib_thread_index_t thread_index =
	    is_cl ? vlib_get_thread_index () : s->thread_index;
	  session_worker_t *wrk = session_main_get_worker (thread_index);
	  ASSERT (s->thread_index == vlib_get_thread_index () || is_cl);
	  s->flags |= SESSION_F_RX_EVT;
	  vec_add1 (wrk->session_to_enqueue[proto], session_handle (s));
	}

      session_fifo_tuning (s, s->rx_fifo, SESSION_FT_ACTION_ENQUEUED, 0);
    }
  return rv > 0 ? rv : 0;
}

always_inline int
session_enqueue_dgram_connection (session_t *s, session_dgram_hdr_t *hdr,
				  vlib_buffer_t *b, u8 proto, u8 queue_event)
{
  return session_enqueue_dgram_connection_inline (s, hdr, b, proto,
						  queue_event, 0 /* is_cl */);
}

always_inline int
session_enqueue_dgram_connection2 (session_t *s, session_dgram_hdr_t *hdr,
				   vlib_buffer_t *b, u8 proto, u8 queue_event)
{
  return session_enqueue_dgram_connection_inline (s, hdr, b, proto,
						  queue_event, 1 /* is_cl */);
}

always_inline void
session_set_state (session_t *s, session_state_t session_state)
{
  s->session_state = session_state;
  SESSION_EVT (SESSION_EVT_STATE_CHANGE, s);
}

always_inline u32
transport_max_rx_enqueue (transport_connection_t * tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);
  return svm_fifo_max_enqueue_prod (s->rx_fifo);
}

__clib_export void session_rx_fifo_autotune_epoch (transport_connection_t *tc, svm_fifo_t *f,
						   u32 tail, f64 now, u32 rtt_us);
#define TRANSPORT_FIFO_AUTOTUNE_RETRY ((u32) ~0)
__clib_export u32 session_fifo_autotune_grow (svm_fifo_t *f);

/** Tx fifos are autotuned, see @ref transport_tx_fifo_autotune */
always_inline u8
transport_tx_fifo_autotune_enabled (void)
{
  return session_main.tx_fifo_autotune;
}

/** Half of the 16 blocks rx autotuning splits fifos in */
#define SESSION_RX_TUNE_HALF_BLOCKS 8

/** Rx autotuning epoch start time, 24 bits of us */
#define SESSION_RX_TUNE_TIME_MASK ((1 << 24) - 1)

/** A 16th of the largest power of 2 not larger than the fifo */
always_inline u32
session_rx_fifo_block_size (u32 size)
{
  return 1 << (min_log2 (size) - 4);
}

/** Blocks are aligned in position space, so epochs keep only an 8-bit index */
always_inline u8
session_rx_fifo_block (u32 pos, u32 size)
{
  return (u8) (pos >> (min_log2 (size) - 4));
}

/**
 * Autotune rx fifo size
 *
 * Called when transports compute the window to advertise. Epochs last at least an rtt and end once
 * half the fifo is enqueued. If more than half arrived per rtt and the app kept up, the fifo limits
 * the peer, so it grows.
 *
 * @param tc	transport connection
 * @param now	current time, in seconds
 * @param rtt_us transport's rtt estimate, in us
 */
always_inline void
transport_rx_fifo_autotune (transport_connection_t *tc, f64 now, u32 rtt_us)
{
  session_t *s;
  svm_fifo_t *f;
  u32 tail;

  if (PREDICT_TRUE (!session_main.rx_fifo_autotune))
    return;

  s = session_get (tc->s_index, tc->thread_index);
  f = s->rx_fifo;
  /* Producer owned */
  tail = f->shr->tail;
  if ((u8) (session_rx_fifo_block (tail, svm_fifo_size (f)) - (u8) tc->rx_tune) <
      SESSION_RX_TUNE_HALF_BLOCKS)
    return;

  /* Only the fifo's owner, e.g., not a proxy's other leg, and not if the app tunes fifos */
  if (f->vpp_sh != s->handle || (s->flags & SESSION_F_CUSTOM_FIFO_TUNING))
    return;

  session_rx_fifo_autotune_epoch (tc, f, tail, now, rtt_us);
}

/**
 * Autotune tx fifo size
 *
 * Grow the fifo if the app filled it, to within slack bytes, but what it holds can't fill the send
 * window, so the fifo limits what transports have in flight.
 *
 * @return new fifo size, 0 if not autotuned or it can't grow, or TRANSPORT_FIFO_AUTOTUNE_RETRY if
 *	   it shouldn't grow now
 */
always_inline u32
transport_tx_fifo_autotune (transport_connection_t *tc, u32 snd_wnd, u32 slack)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);
  svm_fifo_t *f = s->tx_fifo;
  u32 n_bytes;

  /* Only the fifo's owner, and not if the app tunes fifos */
  if (f->vpp_sh != s->handle || (s->flags & SESSION_F_CUSTOM_FIFO_TUNING))
    return 0;

  n_bytes = svm_fifo_max_dequeue_cons (f);
  if ((u64) n_bytes + slack <= svm_fifo_size (f) || n_bytes >= snd_wnd)
    return TRANSPORT_FIFO_AUTOTUNE_RETRY;

  return session_fifo_autotune_grow (f);
}

always_inline u32
transport_max_tx_dequeue (transport_connection_t * tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);
  return svm_fifo_max_dequeue_cons (s->tx_fifo);
}

always_inline u32
transport_max_rx_dequeue (transport_connection_t * tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);
  return svm_fifo_max_dequeue (s->rx_fifo);
}

always_inline u32
transport_rx_fifo_size (transport_connection_t * tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);
  return svm_fifo_size (s->rx_fifo);
}

always_inline u32
transport_tx_fifo_size (transport_connection_t * tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);
  return svm_fifo_size (s->tx_fifo);
}

always_inline u8
transport_rx_fifo_has_ooo_data (transport_connection_t * tc)
{
  session_t *s = session_get (tc->c_index, tc->thread_index);
  return svm_fifo_has_ooo_data (s->rx_fifo);
}

always_inline u32
transport_tx_fifo_has_dgram (transport_connection_t *tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);
  u32 max_deq = svm_fifo_max_dequeue_cons (s->tx_fifo);
  session_dgram_pre_hdr_t phdr;

  if (max_deq <= sizeof (session_dgram_hdr_t))
    return 0;
  svm_fifo_peek (s->tx_fifo, 0, sizeof (phdr), (u8 *) &phdr);
  return max_deq >= phdr.data_length + sizeof (session_dgram_hdr_t);
}

always_inline void
transport_rx_fifo_req_deq_ntf (transport_connection_t *tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);

  /* Avoid an atomic write to the shared fifo header if already requested */
  if (!(svm_fifo_get_want_deq_ntf (s->rx_fifo) & SVM_FIFO_WANT_DEQ_NOTIF))
    svm_fifo_add_want_deq_ntf (s->rx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
}

always_inline clib_time_type_t
transport_time_now (clib_thread_index_t thread_index)
{
  return session_main.wrk[thread_index].last_vlib_time;
}

always_inline clib_us_time_t
transport_us_time_now (clib_thread_index_t thread_index)
{
  return session_main.wrk[thread_index].last_vlib_us_time;
}

always_inline clib_time_type_t
transport_seconds_per_loop (clib_thread_index_t thread_index)
{
  return session_main.wrk[thread_index].vm->seconds_per_loop;
}

always_inline void
transport_add_tx_event (transport_connection_t * tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);
  if (svm_fifo_has_event (s->tx_fifo))
    return;
  session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
}

always_inline u32
transport_cl_thread (void)
{
  return session_main.transport_cl_thread;
}

/* Connects run on the first worker, or on main if there are no workers.
 * Other threads use vnet_connect2 */
always_inline u32
session_vlib_thread_is_cl_thread (void)
{
  return vlib_get_thread_index () == transport_cl_thread ();
}

/*
 * Listen sessions
 */

always_inline session_handle_t
listen_session_get_handle (session_t *s)
{
  ASSERT (s->session_state == SESSION_STATE_LISTENING ||
	  session_get_transport_proto (s) == TRANSPORT_PROTO_QUIC);
  return session_handle (s);
}

always_inline session_t *
listen_session_get_from_handle (session_handle_t handle)
{
  return session_get_from_handle (handle);
}

always_inline void
listen_session_parse_handle (session_handle_t handle, u32 * index,
			     u32 * thread_index)
{
  session_parse_handle (handle, index, thread_index);
}

always_inline session_t *
listen_session_alloc (u8 thread_index, session_type_t type)
{
  session_main_t *smm = &session_main;
  session_t *s;
  s = session_alloc (thread_index);
  s->session_type = type;
  s->session_state = SESSION_STATE_LISTENING;
  /* Never the invalid index, which sessions not accepted on listeners keep in al_index */
  if (PREDICT_FALSE (++smm->last_listener_gen == (u32) ~0))
    smm->last_listener_gen = 0;
  s->listener_gen = smm->last_listener_gen;
  return s;
}

always_inline session_t *
listen_session_get (u32 ls_index)
{
  return session_get (ls_index, 0);
}

always_inline void
listen_session_free (session_t * s)
{
  ASSERT (!s->rx_fifo);
  session_free (s);
}

/**
 * Check, as its accept is delivered, that the listener a session was accepted on still listens
 * and is the one it was accepted on, not a listener that reused its index. Sessions accepted on
 * other sessions, e.g., quic or http streams, need those to still be with their apps, i.e., not
 * rejected or detached
 */
always_inline u8
session_accept_listener_is_valid (session_t *s)
{
  session_t *ls = session_get_from_handle_if_valid (s->listener_handle);

  if (PREDICT_TRUE (!(s->flags & SESSION_F_STREAM)))
    return (ls && ls->session_state == SESSION_STATE_LISTENING && ls->listener_gen == s->al_index);
  return ls && ls->app_wrk_index != (u32) ~0 /* APP_INVALID_INDEX */;
}

always_inline session_t *
ho_session_alloc (void)
{
  session_t *s;
  ASSERT (session_vlib_thread_is_cl_thread ());
  s = session_alloc (transport_cl_thread ());
  s->session_state = SESSION_STATE_CONNECTING;
  s->flags |= SESSION_F_HALF_OPEN;
  return s;
}

always_inline session_t *
ho_session_get (u32 ho_index)
{
  return session_get (ho_index, transport_cl_thread ());
}

always_inline void
ho_session_free (session_t *s)
{
  ASSERT (!s->rx_fifo && s->thread_index == 0);
  session_free (s);
}

transport_connection_t *listen_session_get_transport (session_t * s);

/**
 * Add session node pending buffer with custom node
 *
 * @param thread_index 	worker thread expected to send the buffer
 * @param bi		buffer index
 * @param next_node	next node edge index for buffer. Edge to next node
 * 			must exist
 */
always_inline void
session_add_pending_tx_buffer (clib_thread_index_t thread_index, u32 bi,
			       u32 next_node)
{
  session_worker_t *wrk = session_main_get_worker (thread_index);
  vec_add1 (wrk->pending_tx_buffers, bi);
  vec_add1 (wrk->pending_tx_nexts, next_node);
  if (PREDICT_FALSE (wrk->state == SESSION_WRK_INTERRUPT))
    vlib_node_set_interrupt_pending (wrk->vm, session_queue_node.index);
}

/** Burst of segments built from a session's tx fifo for transport custom tx */
typedef struct session_tx_burst_
{
  vlib_buffer_t **bufs; /**< segment head buffers, for transport headers */
  u32 n_bytes;		/**< payload bytes, set by stream transports */
  u32 max_dequeue;	/**< dgram bursts, bytes that were ready */
  u32 next_node;	/**< set by transports, session queue node next */
  u16 n_segs;		/**< segments in the burst */
} session_tx_burst_t;

/**
 * Bytes in the tx fifo of the session custom tx is called for. Apps only add
 * data, so transports read it once they know they can send, and the session
 * layer reads it again to reschedule.
 *
 * @param sp	send params custom tx was called with
 */
always_inline u32
session_tx_max_dequeue (transport_send_params_t *sp)
{
  session_worker_t *wrk;

  wrk = (session_worker_t *) ((u8 *) sp - STRUCT_OFFSET_OF (session_worker_t, ctx.sp));
  return svm_fifo_max_dequeue_cons (wrk->ctx.s->tx_fifo);
}

/**
 * Build a burst of n_bytes from the tx fifo of the session custom tx is
 * called for, in segments of snd_mss bytes, and queue it for output to
 * next_node
 *
 * Transports size the burst within what is ready after tx_offset, set the
 * send params passed to custom tx, and push their headers onto the burst's
 * buffers. The data is read from tx_offset, which is advanced.
 *
 * @param sp	send params custom tx was called with, they locate the
 *		session worker and its tx context
 * @return segments built, -1 if out of buffers
 */
int session_tx_burst_stream (transport_send_params_t *sp, session_tx_burst_t *b);

/**
 * Build a burst from the dgrams in the tx fifo, in up to max_burst_size
 * segments of at most snd_mss bytes, and queue it for output to next_node.
 * Sets n_bytes, max_dequeue and bytes_dequeued.
 *
 * @param sp	send params custom tx was called with, as for
 *		session_tx_burst_stream
 * @return segments built, 0 if no dgram is ready, -1 if out of buffers
 */
int session_tx_burst_dgram (transport_send_params_t *sp, session_tx_burst_t *b);

/** Send for the tx event in elt, of the session in wrk's tx context, as the
 * session queue node does. For tests. */
__clib_export void session_tx_event_dispatch (session_worker_t *wrk, vlib_node_runtime_t *node,
					      session_evt_elt_t *elt, int *n_tx_packets);

always_inline void
session_wrk_update_time (session_worker_t *wrk, f64 now)
{
  wrk->last_vlib_time = now;
  wrk->last_vlib_us_time = wrk->last_vlib_time * CLIB_US_TIME_FREQ;
}

void session_wrk_enable_adaptive_mode (session_worker_t *wrk);
fifo_segment_t *session_main_get_wrk_mqs_segment (void);
void session_node_enable_disable (u8 is_en);
__clib_export clib_error_t *vnet_session_enable_disable (vlib_main_t *vm,
							 session_enable_disable_args_t *args);
void session_wrk_handle_evts_main_rpc (void *);
void session_wrk_program_app_wrk_evts (session_worker_t *wrk,
				       u32 app_wrk_index);

session_t *session_alloc_for_connection (transport_connection_t * tc);
session_t *session_alloc_for_half_open (transport_connection_t *tc);
void session_get_original_dst (transport_endpoint_t *i2o_src,
			       transport_endpoint_t *i2o_dst,
			       transport_proto_t transport_proto,
			       u32 *original_dst, u16 *original_dst_port);

typedef void (pool_safe_realloc_rpc_fn) (void *rpc_args);

typedef struct
{
  u8 ph[STRUCT_OFFSET_OF (pool_header_t, max_elts) + 4];
  u32 flag;
} pool_safe_realloc_header_t;

STATIC_ASSERT_SIZEOF (pool_safe_realloc_header_t, sizeof (pool_header_t));

#define POOL_REALLOC_SAFE_ELT_THRESH 32

#define pool_realloc_flag(PH)                                                 \
  ((pool_safe_realloc_header_t *) pool_header (PH))->flag

typedef struct pool_realloc_rpc_args_
{
  void **pool;
  uword elt_size;
  uword align;
} pool_realloc_rpc_args_t;

always_inline void
pool_program_safe_realloc_rpc (void *args)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 free_elts, max_elts, n_alloc;
  pool_realloc_rpc_args_t *pra;

  ASSERT (vlib_get_thread_index () == 0);
  pra = (pool_realloc_rpc_args_t *) args;

  vlib_worker_thread_barrier_sync (vm);

  free_elts = _pool_free_elts (*pra->pool, pra->elt_size);
  if (free_elts < POOL_REALLOC_SAFE_ELT_THRESH)
    {
      max_elts = _vec_max_len (*pra->pool, pra->elt_size);
      n_alloc = clib_max (2 * max_elts, POOL_REALLOC_SAFE_ELT_THRESH);
      _pool_alloc (pra->pool, n_alloc, pra->align, 0, pra->elt_size);
    }
  pool_realloc_flag (*pra->pool) = 0;
  clib_mem_free (args);

  vlib_worker_thread_barrier_release (vm);
}

always_inline void
pool_program_safe_realloc (void **p, u32 elt_size, u32 align)
{
  pool_realloc_rpc_args_t *pra;

  /* Reuse pad as a realloc flag */
  if (pool_realloc_flag (*p))
    return;

  pra = clib_mem_alloc (sizeof (*pra));
  pra->pool = p;
  pra->elt_size = elt_size;
  pra->align = align;
  pool_realloc_flag (*p) = 1;

  session_send_rpc_evt_to_thread (0 /* thread index */,
				  pool_program_safe_realloc_rpc, pra);
}

#define pool_needs_realloc(P)                                                 \
  ((!P) ||                                                                    \
   (vec_len (pool_header (P)->free_indices) < POOL_REALLOC_SAFE_ELT_THRESH && \
    pool_free_elts (P) < POOL_REALLOC_SAFE_ELT_THRESH))

#define pool_get_aligned_safe(P, E, align)                                    \
  do                                                                          \
    {                                                                         \
      if (PREDICT_FALSE (pool_needs_realloc (P)))                             \
	{                                                                     \
	  if (PREDICT_FALSE (!(P)))                                           \
	    {                                                                 \
	      pool_alloc_aligned (P, POOL_REALLOC_SAFE_ELT_THRESH, align);    \
	    }                                                                 \
	  else if (PREDICT_FALSE (!pool_free_elts (P)))                       \
	    {                                                                 \
	      vlib_workers_sync ();                                           \
	      pool_alloc_aligned (P, pool_max_len (P), align);                \
	      vlib_workers_continue ();                                       \
	      ALWAYS_ASSERT (pool_free_elts (P) > 0);                         \
	    }                                                                 \
	  else                                                                \
	    {                                                                 \
	      pool_program_safe_realloc ((void **) &(P), sizeof ((P)[0]),     \
					 _vec_align (P, align));              \
	    }                                                                 \
	}                                                                     \
      pool_get_aligned (P, E, align);                                         \
    }                                                                         \
  while (0)

always_inline u8
session_is_enabled_without_rt_backend (void)
{
  session_main_t *smm = vnet_get_session_main ();

  return (smm->rt_engine_type == RT_BACKEND_ENGINE_NONE);
}

always_inline u8
session_sdl_is_enabled (void)
{
  session_main_t *smm = vnet_get_session_main ();

  return (smm->rt_engine_type == RT_BACKEND_ENGINE_SDL);
}

always_inline u8
session_rule_table_is_enabled (void)
{
  session_main_t *smm = vnet_get_session_main ();

  return (smm->rt_engine_type == RT_BACKEND_ENGINE_RULE_TABLE);
}

#endif /* __included_session_h__ */
