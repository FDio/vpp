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
#include <vppinfra/lock.h>
#include <vppinfra/bihash_16_8.h>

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

#define QUIC_MAX_COALESCED_PACKET 4

#define QUIC_DECRYPT_PACKET_OK 0
#define QUIC_DECRYPT_PACKET_NOTOFFLOADED 1
#define QUIC_DECRYPT_PACKET_ERROR 2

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
extern vlib_node_registration_t quic_input_node;

typedef i64 quic_stream_id_t;
#define QUIC_INVALID_STREAM_ID INT64_MAX

typedef i64 quic_app_err_code_t;

typedef struct transport_endpt_cfg_quic_
{
  u32 connection_timeout;
  u32 max_streams_bidi;
  u32 max_streams_uni;
} transport_endpt_cfg_quic_t;

typedef enum
{
#define quic_error(f, n, s, d) QUIC_ERROR_##f,
#include <plugins/quic/quic_error.def>
#undef quic_error
  QUIC_N_ERROR,
} quic_error_t;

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
  QUIC_F_UDP_GSO = (1 << 10),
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
      u8 _qctx_end_marker;	/* Leave this at the end */
    };
    struct
    {	      /** STREAM ctx case */
      void *stream;
      u64 bytes_written;
      u32 quic_connection_ctx_id;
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
  quic_app_err_code_t app_err_code_rx;
  u64 opaque; /* engine can store something here */
  /* 8 bytes left to next cache line */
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
  u64 rtt_smoothed;
  u64 rtt_minimum;
  u64 rtt_variance;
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

typedef struct quic_worker_ctx_
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  int64_t time_now;
  quic_timer_wheel_t timer_wheel;
  quic_ctx_t *ctx_pool;
} quic_worker_ctx_t;

typedef struct quic_main_
{
  vlib_node_registration_t *quic_input_node;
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
  u8 allow_uso;		      /**< allow use of UDP segmentation offload */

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

  pool_get_aligned_safe (qm->wrk_ctx[thread_index].ctx_pool, ctx,
			 CLIB_CACHE_LINE_BYTES);

  clib_memset (ctx, 0, sizeof (quic_ctx_t));
  ctx->c_thread_index = thread_index;
  quic_ctx_timers_init (ctx);
  QUIC_DBG (3, "Allocated quic_ctx %u on thread %u",
	    ctx - qm->wrk_ctx[thread_index].ctx_pool, thread_index);
  return ctx - qm->wrk_ctx[thread_index].ctx_pool;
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
quic_increment_counter (quic_main_t *qm, u8 evt, u8 val)
{
  vlib_main_t *vm = vlib_get_main ();
  vlib_node_increment_counter (vm, qm->quic_input_node->index, evt, val);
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

static_always_inline void
quic_check_udp_gso (quic_ctx_t *ctx)
{
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_FLAGS };
  session_transport_attribute (session_get_from_handle (ctx->udp_session_handle), 1 /* is_get */,
			       &attr);
  ctx->flags |= (attr.flags & TRANSPORT_ENDPT_ATTR_F_GSO) ? QUIC_F_UDP_GSO : 0;
  QUIC_DBG (2, "udp-gso %s",
	    (attr.flags & TRANSPORT_ENDPT_ATTR_F_GSO) ? "supported" : "not supported");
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
  void (*engine_show_stats) (vlib_main_t *vm);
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
						int64_t next_timeout, u8 from_conn_tx);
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
