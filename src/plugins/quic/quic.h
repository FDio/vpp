/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#ifndef __included_quic_h__
#define __included_quic_h__

#include <vlib/unix/plugin.h>
#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/session.h>

#include <vppinfra/clib.h>
#include <vppinfra/llist.h>

#include <vnet/crypto/crypto.h>

#define QUIC_LOG2_TW_TIMERS_PER_OBJECT 1

#undef TW_TIMER_WHEELS
#undef TW_SLOTS_PER_RING
#undef TW_RING_SHIFT
#undef TW_RING_MASK
#undef TW_TIMERS_PER_OBJECT
#undef LOG2_TW_TIMERS_PER_OBJECT
#undef TW_SUFFIX
#undef TW_OVERFLOW_VECTOR
#undef TW_FAST_WHEEL_BITMAP
#undef TW_TIMER_ALLOW_DUPLICATE_STOP
#undef TW_START_STOP_TRACE_SIZE

#define TW_TIMER_WHEELS		      3
#define TW_SLOTS_PER_RING	      1024
#define TW_RING_SHIFT		      10
#define TW_RING_MASK		      (TW_SLOTS_PER_RING - 1)
#define TW_TIMERS_PER_OBJECT	      2
#define LOG2_TW_TIMERS_PER_OBJECT     QUIC_LOG2_TW_TIMERS_PER_OBJECT
#define TW_SUFFIX		      _quic_twslov
#define TW_OVERFLOW_VECTOR	      1
#define TW_FAST_WHEEL_BITMAP	      1
#define TW_TIMER_ALLOW_DUPLICATE_STOP 1

#include <vppinfra/tw_timer_template.h>

typedef tw_timer_wheel_quic_twslov_t quic_timer_wheel_t;

/* QUIC log levels
 * 1 - errors
 * 2 - connection/stream events
 * 3 - packet events
 * 4 - timer events
 **/

#define QUIC_DEBUG		  0
#define QUIC_CTX_INVALID_INDEX	  ((u32) ~0)
#define QUIC_TIMER_HANDLE_INVALID ((u32) ~0)
#define QUIC_SESSION_INVALID ((u32) ~0 - 1)
#define QUIC_MAX_PACKET_SIZE 1280

#define QUIC_INT_MAX  0x3FFFFFFFFFFFFFFF
#define QUIC_DEFAULT_FIFO_SIZE (512 << 10)

#define DEFAULT_MAX_PACKETS_PER_KEY	     16777216
#define QUIC_CTX_POOL_PER_THREAD_SIZE	     256
#define QUIC_CRYPTO_CTX_POOL_PER_THREAD_SIZE 256

#define QUIC_CRCTX_CTX_INDEX_DECODE_INDEX(I)  ((I) &0x00ffffff)
#define QUIC_CRCTX_CTX_INDEX_DECODE_THREAD(I) ((I) >> 24)
#define QUIC_CRCTX_CTX_INDEX_ENCODE(T, I)     (((u32) (T)) << 24 | (I))

#if QUIC_DEBUG
#define QUIC_DBG(_lvl, _fmt, _args...)   \
  if (_lvl <= QUIC_DEBUG)                \
    clib_warning (_fmt, ##_args)
#else
#define QUIC_DBG(_lvl, _fmt, _args...)
#endif

#if CLIB_ASSERT_ENABLE
#define QUIC_ASSERT(truth) ASSERT ((truth))
#else
#define QUIC_ASSERT(truth)                        \
  do {                                            \
    if (PREDICT_FALSE (! (truth)))                \
      QUIC_ERR ("ASSERT(%s) failed", # truth);    \
  } while (0)
#endif

#define QUIC_ERR(_fmt, _args...)                \
  do {                                          \
    clib_warning ("QUIC-ERR: " _fmt, ##_args);  \
  } while (0)

typedef enum quic_engine_type_
{
  QUIC_ENGINE_NONE,
  QUIC_ENGINE_QUICLY,
  QUIC_ENGINE_OPENSSL,
  QUIC_ENGINE_LAST = QUIC_ENGINE_OPENSSL,
} quic_engine_type_t;

static_always_inline char *
quic_engine_type_str (quic_engine_type_t engine_type)
{
  switch (engine_type)
    {
    case QUIC_ENGINE_NONE:
      return ("none");
    case QUIC_ENGINE_QUICLY:
      return ("quicly");
    case QUIC_ENGINE_OPENSSL:
      return ("openssl");
    default:
      return ("unknown");
    }
}

typedef i64 quic_stream_id_t;
#define QUIC_INVALID_STREAM_ID INT64_MAX

typedef i64 quic_app_err_code_t;

typedef enum : u64
{
  QUIC_PEER_CLOSE_NONE,
  QUIC_PEER_CLOSE_APPLICATION = TRANSPORT_PEER_CLOSE_APPLICATION + 1,
  QUIC_PEER_CLOSE_TRANSPORT = TRANSPORT_PEER_CLOSE_TRANSPORT + 1,
  QUIC_PEER_CLOSE_STATELESS_RESET = TRANSPORT_PEER_CLOSE_STATELESS_RESET + 1,
} quic_peer_close_type_t;

typedef struct
{
  u64 error_code : 62;
  quic_peer_close_type_t type : 2;
} quic_peer_close_t;

STATIC_ASSERT (sizeof (quic_peer_close_t) == sizeof (u64), "peer close must fit in one word");

typedef struct transport_endpt_cfg_quic_
{
  u32 connection_timeout;
  u32 max_streams_bidi;
  u32 max_streams_uni;
} transport_endpt_cfg_quic_t;

#define foreach_quic_stat(GROUP, STAT)                                                             \
  GROUP ("Setup failures")                                                                         \
  STAT (UDP_CONNECT_FAILED, "UDP connect failures")                                                \
  STAT (UDP_LISTEN_FAILED, "UDP listen failures")                                                  \
  STAT (CRYPTO_SETUP_FAILED, "Crypto setup failures")                                              \
  STAT (ACCEPT_TIMEOUT, "Accept timeouts before QUIC Initial")                                     \
  STAT (CLIENT_HANDSHAKE_TIMEOUT, "Client handshake timeouts")                                     \
  STAT (CLIENT_HANDSHAKE_ALPN, "Client handshake ALPN failures")                                   \
  STAT (CLIENT_HANDSHAKE_CERT, "Client handshake certificate failures")                            \
  STAT (CLIENT_HANDSHAKE_OTHER, "Client handshake other failures")                                 \
  STAT (SERVER_HANDSHAKE_TIMEOUT, "Server handshake timeouts")                                     \
  STAT (SERVER_HANDSHAKE_ALPN, "Server handshake ALPN failures")                                   \
  STAT (SERVER_HANDSHAKE_CERT, "Server handshake certificate failures")                            \
  STAT (SERVER_HANDSHAKE_OTHER, "Server handshake other failures")                                 \
  GROUP ("Receive rejects")                                                                        \
  STAT (RX_DGRAM_TOO_LARGE, "Oversized RX UDP datagrams")                                          \
  STAT (RX_DGRAM_EMPTY, "Zero-length RX UDP datagrams")                                            \
  STAT (RX_DECODE_FAILED, "QUIC packet decode failures")                                           \
  STAT (RX_UNSUPPORTED_VERSION, "Unsupported QUIC version packets")                                \
  STAT (RX_DECRYPT_FAILED, "QUIC packet decryption failures")                                      \
  STAT (RX_INITIAL_REJECTED, "Other QUIC Initial rejects")                                         \
  GROUP ("Local failures")                                                                         \
  STAT (CONNECTION_FIFO_ALLOC_FAILED, "Connection FIFO setup failures")                            \
  STAT (STREAM_FIFO_ALLOC_FAILED, "Peer stream FIFO setup failures")                               \
  STAT (STREAM_RX_ENQUEUE_FAILED, "Stream RX FIFO enqueue failures")                               \
  STAT (UDP_TX_FIFO_ALLOC_FAILED, "UDP TX FIFO provisioning failures")                             \
  STAT (TX_EVENT_FAILED, "TX event enqueue failures")                                              \
  STAT (ENGINE_NO_MEMORY, "QUIC engine memory failures")                                           \
  STAT (ENGINE_STATE_EXHAUSTED, "QUIC engine state exhaustion")                                    \
  STAT (ENGINE_SEND_FAILED, "Other QUIC engine send failures")                                     \
  STAT (LOCAL_TRANSPORT_CLOSE, "Local QUIC transport error closes")                                \
  GROUP ("Traffic and backpressure")                                                               \
  STAT (RX_DGRAMS, "RX UDP datagrams")                                                             \
  STAT (RX_BYTES, "RX UDP payload bytes")                                                          \
  STAT (RX_PACKETS, "RX decoded QUIC packets")                                                     \
  STAT (TX_DGRAMS, "TX UDP datagrams enqueued")                                                    \
  STAT (TX_BYTES, "TX UDP payload bytes enqueued")                                                 \
  STAT (UDP_TX_BACKPRESSURE, "UDP TX FIFO backpressure")                                           \
  GROUP ("Path and peer events")                                                                   \
  STAT (PACKETS_SENT, "QUIC packets sent")                                                         \
  STAT (PACKETS_ACKED, "QUIC packets acknowledged")                                                \
  STAT (PACKETS_LOST, "QUIC packets marked lost")                                                  \
  STAT (PACKETS_LATE_ACKED, "QUIC packets acknowledged late")                                      \
  STAT (PTOS, "QUIC probe timeouts (PTOs)")                                                        \
  STAT (PEER_CONNECTION_CLOSE, "Peer connection closes")                                           \
  STAT (RX_STATELESS_RESET, "RX stateless resets")                                                 \
  STAT (TX_STATELESS_RESET, "TX stateless resets enqueued")                                        \
  GROUP ("Connection and stream events")                                                           \
  STAT (OPENED_CONNECTION, "Opened connections")                                                   \
  STAT (ACCEPTED_CONNECTION, "Accepted connections")                                               \
  STAT (CLOSED_CONNECTION, "Closed connections")                                                   \
  STAT (OPENED_STREAM, "Opened streams")                                                           \
  STAT (ACCEPTED_STREAM, "Accepted streams")                                                       \
  STAT (CLOSED_STREAM, "Closed streams")

typedef enum
{
#define QUIC_STATS_GROUP(label)
#define QUIC_STAT(name, label) QUIC_STAT_##name,
  foreach_quic_stat (QUIC_STATS_GROUP, QUIC_STAT) QUIC_N_STATS,
#undef QUIC_STAT
#undef QUIC_STATS_GROUP
} quic_stat_t;

#define foreach_quic_conn_state                                                                    \
  _ (OPENED)                                                                                       \
  _ (HANDSHAKE)                                                                                    \
  _ (READY)                                                                                        \
  _ (PASSIVE_CLOSING)                                                                              \
  _ (PASSIVE_CLOSING_APP_CLOSED)                                                                   \
  _ (PASSIVE_CLOSING_QUIC_CLOSED)                                                                  \
  _ (ACTIVE_CLOSING)                                                                               \
  _ (TRANSPORT_CLOSED)                                                                             \
  _ (CLOSED)

typedef enum quic_ctx_conn_state_ : u8
{
#define _(sym) QUIC_CONN_STATE_##sym,
  foreach_quic_conn_state
#undef _
} quic_ctx_conn_state_t;

typedef enum quic_packet_type_ : u8
{
  QUIC_PACKET_TYPE_NONE,
  QUIC_PACKET_TYPE_RECEIVE,
  QUIC_PACKET_TYPE_ACCEPT,
  QUIC_PACKET_TYPE_RESET,
  QUIC_PACKET_TYPE_DROP,
} quic_packet_type_t;

typedef enum quic_ctx_flags_
{
  QUIC_F_IS_STREAM = (1 << 0),
  QUIC_F_IS_LISTENER = (1 << 1),
  QUIC_F_STREAM_TX_DRAINED = (1 << 2),
  QUIC_F_NO_APP_SESSION = (1 << 3),
  QUIC_F_STREAM_DESCHEDULED = (1 << 4),
  QUIC_F_APP_CLOSED = (1 << 5),
  QUIC_F_APP_CLOSED_TX = (1 << 6),
  QUIC_F_STREAM_TX_CLOSED = (1 << 7),
  QUIC_F_APP_CLOSED_RX = (1 << 8),
  QUIC_F_STREAM_DELETING = (1 << 9),
  QUIC_F_PEER_STREAM_RESET = (1 << 11),
} quic_ctx_flags_t;

typedef enum quic_cc_type
{
  QUIC_CC_RENO,
  QUIC_CC_CUBIC,
} quic_cc_type_t;

#define foreach_quic_timer                                                                         \
  _ (ACCEPT, "ACCEPT")                                                                             \
  _ (TX, "TX")

typedef enum quic_timers_ : u8
{
#define _(sym, str) QUIC_TIMER_##sym,
  foreach_quic_timer
#undef _
    QUIC_N_TIMERS
} quic_timers_t;

/* This structure is used to implement the concept of VPP connection for QUIC.
 * We create one per connection and one per stream. */
typedef struct quic_ctx_
{
  union
  {
    transport_connection_t connection;
    struct
    {	      /** QUIC ctx case */
      void *conn;
      u32 listener_ctx_id;
      u32 client_opaque;
      u8 *srv_hostname;
      quic_ctx_conn_state_t conn_state;
      u8 udp_is_ip4;
      u8 handshake_error;
      u8 _qctx_end_marker;	/* Leave this at the end */
    };
    struct
    {	      /** STREAM ctx case */
      void *stream;
      quic_stream_id_t stream_id; /* retained after the engine stream is destroyed */
      u64 bytes_written;
      u32 quic_connection_ctx_id;
      u64 peer_stream_reset_code;
      u8 _sctx_end_marker;	/* Leave this at the end */
    };
  };
  session_handle_t udp_session_handle;
  u32 timers[QUIC_N_TIMERS];
  u32 parent_app_wrk_id;
  u32 parent_app_id;
  u32 crypto_owner_app_wrk_id;
  u32 ckpair_index;
  u32 tls_profile_index; /**< TLS profile index, ~0 = use defaults */
  crypto_engine_type_t crypto_engine;
  tls_alpn_proto_t alpn_selected;
  tls_verify_cfg_t verify_cfg;
  /* 2-byte hole */
  u32 ca_trust_index;
  u32 crypto_context_index;
  union
  {
    u8 alpn_protos[4];
    u32 alpn_protos_as_u32;
  };
  u32 connection_timeout;
  u32 max_streams_bidi;
  u32 max_streams_uni;
  quic_ctx_flags_t flags;
  int key_phase_ingress;
  struct
  {
    void *hp_ctx;
    void *aead_ctx;
  } ingress_keys;
  void *peer_cert; /* X509 * stored as void * to avoid including openssl headers */
  quic_app_err_code_t app_err_code;
  union
  {
    quic_app_err_code_t app_err_code_rx;   /* Stream STOP_SENDING code. */
    quic_peer_close_t peer_close;	   /* Connection peer close. */
  };
  u64 opaque; /* engine can store something here */
  /* Head on a connection, list entry on a stream retained after engine destruction. */
  clib_llist_anchor_t retained_streams;
} quic_ctx_t;

/* Make sure our custom fields don't overlap with the fields we use in
   .connection
*/
STATIC_ASSERT (offsetof (quic_ctx_t, _qctx_end_marker) <=
	       TRANSPORT_CONN_ID_LEN,
	       "connection data must be less than TRANSPORT_CONN_ID_LEN bytes");
STATIC_ASSERT (offsetof (quic_ctx_t, _sctx_end_marker) <=
	       TRANSPORT_CONN_ID_LEN,
	       "connection data must be less than TRANSPORT_CONN_ID_LEN bytes");

typedef struct quic_stream_data_
{
  u32 ctx_id;
  clib_thread_index_t thread_index;
  u32 app_rx_data_len;		/**< bytes received, to be read by external app */
  u32 app_tx_data_len;		/**< bytes sent */
} quic_stream_data_t;

typedef struct quic_stats_
{
  u64 num_bytes_sent;
  u64 num_bytes_received;
  u64 num_packets_sent;
  u64 num_packets_received;
  u64 num_packets_ack_received;
  u64 num_packets_lost;
  u64 num_loss_episodes_undone;
  f64 rtt_smoothed;
  f64 rtt_minimum;
  f64 rtt_variance;
  u8 rtt_valid; /**< At least one RTT measurement is available. */
} quic_stats_t;

#define foreach_quic_rx_pkt_ctx_field                                                              \
  _ (u32, ctx_index)                                                                               \
  _ (clib_thread_index_t, thread_index)                                                            \
  _ (quic_packet_type_t, ptype)

typedef struct crypto_ctx_
{
  u32 ctx_index;     /**< index in crypto context pool */
  u32 parent_app_id; /**< parent app id is key for quic transport parameters */
  volatile u32 n_subscribers; /**< refcount of sessions using said context */
  u32 ckpair_index;  /**< certificate & key */
  u32 ca_trust_index;
  u32 crypto_owner_app_wrk_id;
  u32 tls_profile_index; /**< TLS profile index baked into this context (~0 = defaults) */
  tls_verify_cfg_t verify_cfg;
  u8 crypto_engine;
} quic_crypto_context_t;

typedef struct
{
  u64 counters[QUIC_N_STATS];
  /* Objects can be freed on a different worker from the one that allocated
   * them. Sum these signed deltas to get the number of live objects. */
  i64 n_connections;
  i64 n_streams;
} quic_worker_stats_t;

typedef struct quic_worker_ctx_
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  f64 time_now;
  quic_timer_wheel_t timer_wheel;
  quic_ctx_t *ctx_pool;
  quic_worker_stats_t stats;
} quic_worker_ctx_t;

typedef struct quic_main_
{
  u32 app_index;
  quic_worker_ctx_t *wrk_ctx;
  u8 enable_vnet_crypto;
  u8 default_crypto_engine; /**< Used if you do connect with CRYPTO_ENGINE_NONE (0) */
  u64 max_packets_per_key;  /**< number of packets that can be sent without a key update */
  u8 default_quic_cc;
  u8 enable_tx_pacing; /**< enable tx pacing for connections */
  u8 respect_app_limited; /**< if CC should take app-limited into consideration */
  u32 initial_cwnd_packets;   /**< zero uses the engine default */
  u32 jumpstart_cwnd_packets; /**< zero disables Jumpstart */

  u64 first_seg_size;
  u64 add_seg_size;
  u32 udp_fifo_size;
  u32 udp_fifo_prealloc;
  u32 connection_timeout;
  u32 num_threads;
  quic_engine_type_t engine_type;
  u8 engine_is_initialized[QUIC_ENGINE_LAST + 1];
} quic_main_t;

__clib_export extern quic_main_t quic_main;

static_always_inline void
quic_ctx_timers_init (quic_ctx_t *ctx)
{
#define _(sym, str) ctx->timers[QUIC_TIMER_##sym] = QUIC_TIMER_HANDLE_INVALID;
  foreach_quic_timer
#undef _
}

typedef void (*quic_timer_expiration_handler) (u32 conn_index, clib_thread_index_t thread_index);

static_always_inline quic_worker_ctx_t *
quic_wrk_ctx_get (quic_main_t *qm, clib_thread_index_t thread_index)
{
  return &qm->wrk_ctx[thread_index];
}

static_always_inline u32
quic_ctx_alloc (quic_main_t *qm, clib_thread_index_t thread_index)
{
  quic_ctx_t *ctx;
  u32 ctx_index;

  pool_get_aligned_safe (qm->wrk_ctx[thread_index].ctx_pool, ctx,
			 CLIB_CACHE_LINE_BYTES);

  clib_memset (ctx, 0, sizeof (quic_ctx_t));
  ctx->c_thread_index = thread_index;
  ctx->retained_streams.next = ctx->retained_streams.prev = CLIB_LLIST_INVALID_INDEX;
  quic_ctx_timers_init (ctx);
  ctx_index = ctx - qm->wrk_ctx[thread_index].ctx_pool;
  QUIC_DBG (3, "Allocated quic_ctx %u on thread %u", ctx_index, thread_index);
  return ctx_index;
}

static_always_inline quic_ctx_t *
quic_ctx_get (u32 ctx_index, clib_thread_index_t thread_index)
{
  return pool_elt_at_index (
    quic_wrk_ctx_get (&quic_main, thread_index)->ctx_pool, ctx_index);
}

static_always_inline void
quic_ctx_free (quic_main_t *qm, quic_ctx_t *ctx)
{
  QUIC_DBG (2, "Free ctx %u %x", ctx->c_thread_index, ctx->c_c_index);
  clib_thread_index_t thread_index = ctx->c_thread_index;
#define _(sym, str) ASSERT (ctx->timers[QUIC_TIMER_##sym] == QUIC_TIMER_HANDLE_INVALID);
  foreach_quic_timer
#undef _
    if (CLIB_DEBUG) clib_memset (ctx, 0xfb, sizeof (*ctx));
  pool_put (qm->wrk_ctx[thread_index].ctx_pool, ctx);
}

static_always_inline void
quic_stat_add (quic_main_t *qm, quic_stat_t stat, u64 count)
{
  quic_wrk_ctx_get (qm, vlib_get_thread_index ())->stats.counters[stat] += count;
}

static_always_inline int
quic_ctx_is_stream (quic_ctx_t *ctx)
{
  return (ctx->flags & QUIC_F_IS_STREAM);
}

static_always_inline int
quic_ctx_is_listener (quic_ctx_t *ctx)
{
  return (ctx->flags & QUIC_F_IS_LISTENER);
}

static_always_inline int
quic_ctx_is_conn (quic_ctx_t *ctx)
{
  return !(quic_ctx_is_listener (ctx) || quic_ctx_is_stream (ctx));
}

static_always_inline void
quic_build_sockaddr (struct sockaddr *sa, ip46_address_t *addr, u16 port, u8 is_ip4)
{
  if (is_ip4)
    {
      struct sockaddr_in *sa4 = (struct sockaddr_in *) sa;
      sa4->sin_family = AF_INET;
      sa4->sin_port = port;
      sa4->sin_addr.s_addr = addr->ip4.as_u32;
    }
  else
    {
      struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *) sa;
      sa6->sin6_family = AF_INET6;
      sa6->sin6_port = port;
      clib_memcpy (&sa6->sin6_addr, &addr->ip6, 16);
    }
}

static_always_inline void
quic_disconnect_transport (quic_ctx_t *ctx, u32 app_index)
{
  QUIC_DBG (2, "Disconnecting transport 0x%lx", ctx->udp_session_handle);
  vnet_disconnect_args_t a = {
    .handle = ctx->udp_session_handle,
    .app_index = app_index,
  };

  if (vnet_disconnect_session (&a))
    clib_warning ("UDP session 0x%lx disconnect errored",
		  ctx->udp_session_handle);
}

/* TODO: Define appropriate QUIC return values for quic_engine_vft functions!
 */
typedef struct quic_engine_vft_
{
  void (*engine_init) (quic_main_t *qm);
  int (*crypto_context_acquire_listen) (quic_ctx_t *ctx);
  int (*crypto_context_acquire_accept) (quic_ctx_t *ctx);
  int (*crypto_context_acquire_connect) (quic_ctx_t *ctx);
  void (*crypto_context_release) (u32 crypto_context_index, u8 thread_index);
  quic_crypto_context_t *(*crypto_context_get) (quic_ctx_t *ctx);
  void (*crypto_context_list) (vlib_main_t *vm);
  int (*connect) (quic_ctx_t *ctx, u32 ctx_index,
		  clib_thread_index_t thread_index, struct sockaddr *sa);
  int (*connect_stream) (void *conn, void **quic_stream,
			 quic_stream_data_t **quic_stream_data, u8 is_unidir);
  void (*connection_migrate) (quic_ctx_t *ctx);
  void (*connection_migrate_rpc) (quic_ctx_t *ctx);
  void (*connection_get_stats) (void *conn, quic_stats_t *conn_stats);
  int (*udp_session_rx_packets) (session_t *udp_session);
  void (*ack_rx_data) (session_t *stream_session);
  u64 (*stream_tx) (quic_ctx_t *ctx, session_t *stream_session);
  void (*send_packets) (quic_ctx_t *ctx, u8 from_conn_tx);
  u8 *(*format_connection_stats) (u8 *s, va_list *args);
  u8 *(*format_stream_stats) (u8 *s, va_list *args);
  quic_stream_id_t (*stream_get_stream_id) (quic_ctx_t *ctx);
  void (*proto_on_close) (u32 ctx_index, clib_thread_index_t thread_index);
  void (*proto_on_half_close) (u32 ctx_index, clib_thread_index_t thread_index, u8 is_rx);
  void (*proto_on_reset) (u32 ctx_index, clib_thread_index_t thread_index);
  void (*transport_closed) (quic_ctx_t *ctx);
  int (*ctx_attribute) (quic_ctx_t *ctx, u8 is_get, transport_endpt_attr_t *attr);
  void (*conn_tx_timer_expired) (u32 conn_index, clib_thread_index_t thread_index);
  void (*set_initial_cwnd_packets) (u32 packets);
} quic_engine_vft_t;

__clib_export extern quic_engine_vft_t *quic_engine_vfts;
void quic_register_engine (const quic_engine_vft_t *vft, quic_engine_type_t engine_type);

void quic_update_fifo_size ();

u8 *format_quic_listener (u8 *s, va_list *args);
u8 *format_quic_half_open (u8 *s, va_list *args);
u8 *format_quic_connection (u8 *s, va_list *args);

static_always_inline u8 *
format_quic_crypto_context (u8 *s, va_list *args)
{
  quic_crypto_context_t *crctx = va_arg (*args, quic_crypto_context_t *);
  application_t *app;
  app_tls_profile_t *prof = 0;

  app = app_worker_get_app (crctx->crypto_owner_app_wrk_id);
  if (app)
    prof = app_crypto_get_tls_profile_if_valid (crctx->crypto_owner_app_wrk_id,
						crctx->tls_profile_index);

  s = format (s, "[%u][%v n_sub: %u, ckpair: %u]", crctx->ctx_index, app ? app->name : 0,
	      crctx->n_subscribers, crctx->ckpair_index);
  if (crctx->verify_cfg)
    s = format (s, "[verify: %U]", format_tls_verify_cfg, crctx->verify_cfg);
  if (crctx->tls_profile_index != SESSION_INVALID_INDEX && prof)
    s = format (s, "[tls_profile: %u]", crctx->tls_profile_index);
  s = format (s, "[crypto-engine: %U]", format_crypto_engine, crctx->crypto_engine);
  return s;
}

typedef void (*quic_register_engine_fn_t) (const quic_engine_vft_t *vft,
					   quic_engine_type_t engine_type);
typedef void (*quic_conn_tx_timer_update_fn_t) (quic_worker_ctx_t *wc, quic_ctx_t *ctx,
						f64 next_timeout, u8 from_conn_tx);
typedef void (*quic_conn_tx_timer_stop_fn_t) (quic_worker_ctx_t *wc, quic_ctx_t *ctx);
typedef void (*quic_conn_accept_timer_stop_fn_t) (quic_worker_ctx_t *wc, quic_ctx_t *ctx);

#define foreach_quic_plugin_exported_method_name                                                   \
  _ (register_engine)                                                                              \
  _ (conn_tx_timer_update)                                                                         \
  _ (conn_accept_timer_stop)                                                                       \
  _ (conn_tx_timer_stop)

typedef struct
{
#define _(name) quic_##name##_fn_t name;
  foreach_quic_plugin_exported_method_name
#undef _
} quic_plugin_methods_t;

#define QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO(p, s, st)                                                  \
  ({                                                                                               \
    (st) = vlib_get_plugin_symbol (p, #s);                                                         \
    if (!(st))                                                                                     \
      return clib_error_return (0, "Plugin %s and/or symbol %s not found.", p, #s);                \
  })

typedef clib_error_t *(*quic_plugin_methods_vtable_init_fn_t) (quic_plugin_methods_t *m);

clib_error_t *quic_plugin_methods_vtable_init (quic_plugin_methods_t *m);

static inline clib_error_t *
quic_plugin_exports_init (quic_plugin_methods_t *m)
{
  quic_plugin_methods_vtable_init_fn_t mvi;

  QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO ("quic_plugin.so", quic_plugin_methods_vtable_init, mvi);

  return (mvi (m));
}

#endif /* __included_quic_h__ */
