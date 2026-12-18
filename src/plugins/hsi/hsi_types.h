/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#ifndef SRC_PLUGINS_HSI_HSI_TYPES_H_
#define SRC_PLUGINS_HSI_HSI_TYPES_H_

#include <vnet/ip/ip46_address.h>
#include <vnet/session/session.h>
#include <vppinfra/tw_timer_2t_1w_2048sl.h>

#define HSI_TCP_DRAIN_CACHE_DEFAULT_PACKETS	  16
#define HSI_TCP_DRAIN_NO_PROGRESS_DEFAULT_TIMEOUT 10.0
/* Drains complete on events, timeouts are checked at this interval */
#define HSI_TCP_DRAIN_SCAN_INTERVAL		  0.1
/* Udp has no acks, so drains are also checked at this interval */
#define HSI_UDP_DRAIN_SCAN_INTERVAL 1e-3
/* Timer handlers return this when they have nothing pending */
#define HSI_TIMER_NONE				  1e30
#define HSI_UDP_DRAIN_CACHE_DEFAULT_PACKETS	  3
#define HSI_UDP_DRAIN_NO_PROGRESS_DEFAULT_TIMEOUT 10.0
#define HSI_UDP_IDLE_DEFAULT_TIMEOUT		  300.0
#define HSI_TCP_FIN_WAIT_DEFAULT_TIMEOUT	  2.0
/* Like tcp's fin-wait-1 timeout, which bounds half-closes */
#define HSI_TCP_HALF_CLOSE_DEFAULT_TIMEOUT	  60.0
#define HSI_TCP_IDLE_TIMEOUT_NEVER		  ((u32) ~0)
/* Like tcp, which keeps idle established connections */
#define HSI_TCP_IDLE_DEFAULT_TIMEOUT		  HSI_TCP_IDLE_TIMEOUT_NEVER
#define HSI_POSTPONED_CLEANUP_TIME		  0.1
#define HSI_MQ_DEFAULT_LENGTH			  4096

/* Timer wheel tick. Timers fire at most this late, or twice this if armed for
 * less than a tick, so idle flows are detected that late */
#define HSI_WHEEL_TICK 1.0
/* Longest a wheel timer can be armed for, one wheel turn */
#define HSI_WHEEL_MAX_TICKS	 2047
#define HSI_WHEEL_HANDLE_INVALID ((u32) ~0)

/* Wheel timers, the wheel supports two */
typedef enum hsi_wheel_timer_
{
  HSI_WHEEL_TIMER_UDP_IDLE,
  HSI_WHEEL_TIMER_TCP_IDLE,
  HSI_WHEEL_N_TIMERS,
} hsi_wheel_timer_t;

typedef struct hsi_tcp_track_snapshot_
{
  session_handle_t session_handle;
  u32 conn_index;
  u32 fib_index;
  ip46_address_t lcl_ip;
  ip46_address_t rmt_ip;
  u16 lcl_port;
  u16 rmt_port;
  u32 snd_nxt;
  u32 rcv_nxt;
  u32 snd_wnd;
  u32 ts_now;
  u32 tsval_recent;
  clib_thread_index_t thread_index;
  u8 rcv_wscale;
  u8 snd_wscale;
  u32 next_node_opaque;
  /** Pair's idle timeout, see hsi_track_args_t */
  u32 idle_timeout;
} hsi_tcp_track_snapshot_t;

typedef struct hsi_tcp_track_commit_req_
{
  session_handle_t session_handle;
  hsi_tcp_track_snapshot_t self;
  hsi_tcp_track_snapshot_t peer;
} hsi_tcp_track_commit_req_t;

typedef struct hsi_tcp_track_ready_req_
{
  session_handle_t session_handle;
  hsi_tcp_track_snapshot_t snapshot;
} hsi_tcp_track_ready_req_t;

typedef struct hsi_tcp_drain_ hsi_tcp_drain_t;
typedef struct hsi_tcp_drain_start_req_ hsi_tcp_drain_start_req_t;
typedef struct hsi_tcp_fin_ack_req_ hsi_tcp_fin_ack_req_t;
typedef struct hsi_tcp_peer_fin_req_ hsi_tcp_peer_fin_req_t;
typedef struct hsi_session_fifos_cleanup_req_ hsi_session_fifos_cleanup_req_t;
typedef struct hsi_udp_track_commit_req_ hsi_udp_track_commit_req_t;
typedef struct hsi_udp_peer_update_req_ hsi_udp_peer_update_req_t;
typedef struct hsi_udp_drain_ hsi_udp_drain_t;
typedef struct hsi_udp_drain_start_req_ hsi_udp_drain_start_req_t;
typedef struct hsi_udp_drain_cache_req_ hsi_udp_drain_cache_req_t;
typedef struct hsi_msg_ hsi_msg_t;

#define foreach_hsi_wrk_stat                                                                       \
  _ (tcp_track_accepted, u64, "tcp-track-accepted")                                                \
  _ (tcp_track_failed, u64, "tcp-track-failed")                                                    \
  _ (tcp_track_fail_peer, u64, "tcp-track-fail-peer")                                              \
  _ (tcp_track_fail_closing, u64, "tcp-track-fail-closing")                                        \
  _ (tcp_track_fail_peer_closing, u64, "tcp-track-fail-peer-closing")                              \
  _ (tcp_track_fail_tracked, u64, "tcp-track-fail-tracked")                                        \
  _ (tcp_track_fail_options, u64, "tcp-track-fail-options")                                        \
  _ (tcp_track_fail_ooo, u64, "tcp-track-fail-ooo")                                                \
  _ (tcp_track_fail_loss, u64, "tcp-track-fail-loss")                                              \
  _ (tcp_track_peer_rpc_failed, u64, "tcp-peer-rpc-failed")                                        \
  _ (tcp_drain_started, u64, "tcp-drain-started")                                                  \
  _ (tcp_drain_completed, u64, "tcp-drain-completed")                                              \
  _ (tcp_drain_stalled, u64, "tcp-drain-stalled")                                                  \
  _ (tcp_drain_transport_closed, u64, "tcp-drain-transport-closed")                                \
  _ (tcp_drain_cached, u64, "tcp-drain-cached")                                                    \
  _ (tcp_drain_cache_overflow, u64, "tcp-drain-cache-overflow")                                    \
  _ (tcp_drain_cache_dropped, u64, "tcp-drain-cache-dropped")                                      \
  _ (tcp_drain_cache_flushed, u64, "tcp-drain-cache-flushed")                                      \
  _ (tcp_cleanup_scheduled, u64, "tcp-cleanup-scheduled")                                          \
  _ (tcp_cleanup_completed, u64, "tcp-cleanup-completed")                                          \
  _ (tcp_cleanup_peer_gone, u64, "tcp-cleanup-peer-gone")                                          \
  _ (tcp_cleanup_deferred, u64, "tcp-cleanup-deferred")                                            \
  _ (tcp_abort_cleanup, u64, "tcp-abort-cleanup")                                                  \
  _ (tcp_fin_cleanup, u64, "tcp-fin-cleanup")                                                      \
  _ (tcp_fin_wait_started, u64, "tcp-fin-wait-started")                                            \
  _ (tcp_fin_wait_cleanup, u64, "tcp-fin-wait-cleanup")                                            \
  _ (tcp_half_close_cleanup, u64, "tcp-half-close-cleanup")                                        \
  _ (tcp_idle_cleanup, u64, "tcp-idle-cleanup")                                                    \
  _ (tcp_rst_cleanup, u64, "tcp-rst-cleanup")                                                      \
  _ (udp_track_accepted, u64, "udp-track-accepted")                                                \
  _ (udp_track_failed, u64, "udp-track-failed")                                                    \
  _ (udp_track_fail_peer, u64, "udp-track-fail-peer")                                              \
  _ (udp_track_fail_closing, u64, "udp-track-fail-closing")                                        \
  _ (udp_track_fail_peer_closing, u64, "udp-track-fail-peer-closing")                              \
  _ (udp_track_fail_tracked, u64, "udp-track-fail-tracked")                                        \
  _ (udp_track_fail_unconnected, u64, "udp-track-fail-unconnected")                                \
  _ (udp_track_peer_rpc_failed, u64, "udp-peer-rpc-failed")                                        \
  _ (udp_track_migrated, u64, "udp-track-migrated")                                                \
  _ (udp_track_migration_failed, u64, "udp-track-migration-failed")                                \
  _ (udp_drain_started, u64, "udp-drain-started")                                                  \
  _ (udp_drain_completed, u64, "udp-drain-completed")                                              \
  _ (udp_drain_stalled, u64, "udp-drain-stalled")                                                  \
  _ (udp_drain_transport_closed, u64, "udp-drain-transport-closed")                                \
  _ (udp_drain_cached, u64, "udp-drain-cached")                                                    \
  _ (udp_drain_cache_overflow, u64, "udp-drain-cache-overflow")                                    \
  _ (udp_drain_cache_dropped, u64, "udp-drain-cache-dropped")                                      \
  _ (udp_drain_cache_flushed, u64, "udp-drain-cache-flushed")                                      \
  _ (udp_idle_timeout, u64, "udp-idle-timeout")                                                    \
  _ (udp_idle_cleanup_scheduled, u64, "udp-idle-cleanup-scheduled")                                \
  _ (udp_cleanup_completed, u64, "udp-cleanup-completed")                                          \
  _ (rpc_remote, u64, "rpc-remote")                                                                \
  _ (rpc_self, u64, "rpc-self")                                                                    \
  _ (mq_msgs, u64, "mq-msgs")                                                                      \
  _ (mq_doorbells, u64, "mq-doorbells")                                                            \
  _ (local_msgs, u64, "local-msgs")                                                                \
  _ (mq_full, u64, "mq-full")

typedef struct hsi_worker_stats_
{
#define _(name, type, str) type name;
  foreach_hsi_wrk_stat
#undef _
} hsi_worker_stats_t;

typedef struct hsi_cleanup_req_
{
  f64 free_time;
  session_handle_t sh;
  /** Session's connection when the cleanup was programmed. Only this
   * cleanup cleans the session up, so it still has it when it's due */
  u32 conn_index;
} hsi_cleanup_req_t;

typedef struct hsi_tcp_fin_wait_elt_
{
  uword key;
  f64 start;
} hsi_tcp_fin_wait_elt_t;

typedef struct hsi_udp_idle_elt_
{
  /** Flow key, see hsi_udp_session_conn_key_from_connection */
  uword key;
  /** Last activity seen, flow can't be idle before this plus the timeout */
  f64 last_active;
  /** Idle timer, HSI_WHEEL_HANDLE_INVALID if not armed */
  u32 timer_handle;
  /** See hsi_udp_idle_state_t */
  u8 state;
} hsi_udp_idle_elt_t;

typedef struct hsi_worker_
{
  /** Messages from other workers, see hsi_mq_send. Other workers write
   * these, so they don't share a cache line with what the worker uses */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  clib_spinlock_t mq_lock;
  hsi_msg_t *mq;

  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  /** Messages being handled, owned by this worker */
  hsi_msg_t *mq_msgs;
  hsi_tcp_drain_t *tcp_drains;
  uword *tcp_drain_by_session_conn;
  session_handle_t *tcp_drain_update_handles;
  f64 tcp_drain_next_scan;
  uword *tcp_fin_wait_by_session_conn;
  /** Fin-wait entries, also of half-closed pairs, in the order they expire,
   * deleted ones included */
  hsi_tcp_fin_wait_elt_t *tcp_fin_wait_fifo;
  hsi_worker_stats_t stats;
  uword *udp_track_peer_by_session_conn;
  hsi_udp_drain_t *udp_drains;
  uword *udp_drain_by_session_conn;
  session_handle_t *udp_drain_update_handles;
  f64 udp_drain_next_scan;
  /** Udp idle entry index by flow key */
  uword *udp_idle_by_session_conn;
  hsi_udp_idle_elt_t *udp_idle_elts;
  hsi_cleanup_req_t *pending_cleanups;
  /** Messages this worker sent itself, see hsi_mq_send */
  hsi_msg_t *local_msgs;
  /** Main loop the last local message was added in */
  u32 local_msgs_loop;
  /** Next time hsi timers have to run, see hsi_timer_schedule */
  f64 timer_next;
  u8 timer_registered;
  u32 wheel_n_armed;
  /** Indices of expired timers, by timer */
  u32 *wheel_expired[HSI_WHEEL_N_TIMERS];
  /** Long timers, e.g., for idle flows, see hsi_wheel_arm. Last, it's big */
  tw_timer_wheel_2t_1w_2048sl_t wheel;
} hsi_worker_t;

#define hsi_worker_counter_inc(_wrk, _counter)                                                     \
  do                                                                                               \
    {                                                                                              \
      (_wrk)->stats._counter++;                                                                    \
    }                                                                                              \
  while (0)

#define hsi_worker_counter_add(_wrk, _counter, _value)                                             \
  do                                                                                               \
    {                                                                                              \
      (_wrk)->stats._counter += (_value);                                                          \
    }                                                                                              \
  while (0)

#define hsi_worker_proto_counter_inc(_wrk, _proto, _counter)                                       \
  do                                                                                               \
    {                                                                                              \
      if ((_proto) == TRANSPORT_PROTO_UDP)                                                         \
	hsi_worker_counter_inc (_wrk, udp_##_counter);                                             \
      else                                                                                         \
	hsi_worker_counter_inc (_wrk, tcp_##_counter);                                             \
    }                                                                                              \
  while (0)

typedef enum _hsi_error
{
#define hsi_error(n, s) HSI_ERROR_##n,
#include <hsi/hsi_error.def>
#undef hsi_error
  HSI_N_ERROR,
} hsi_error_t;

typedef struct hsi_main_
{
  hsi_worker_t *wrk;
  u8 intercept_type;
  u32 tcp_drain_cache_max_packets;
  f64 tcp_drain_no_progress_timeout;
  u32 udp_drain_cache_max_packets;
  f64 udp_drain_no_progress_timeout;
  f64 udp_idle_timeout;
  f64 tcp_fin_wait_timeout;
  f64 tcp_half_close_timeout;
  /** For pairs tracked without their own, see hsi_track_args_t. Seconds,
   * HSI_TCP_IDLE_TIMEOUT_NEVER if idle pairs are kept */
  u32 tcp_idle_timeout;
  f64 postponed_cleanup_time;
  u32 mq_length;
  /** Tcp flows each worker's tracking state is sized for up front */
  u32 tcp_initial_flows;

  /* ipv4 and ipv6 for tcp and udp */
  session_handle_t intercept_listeners[2][2];
} hsi_main_t;

extern hsi_main_t hsi_main;

void hsi_mq_init (hsi_worker_t *wrk);

#endif /* SRC_PLUGINS_HSI_HSI_TYPES_H_ */
