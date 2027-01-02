/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <vlib/vlib.h>
#include <vlib/unix/plugin.h>
#include <vpp/app/version.h>
#include <quic/quic.h>
#include <quic_quicly/quic_quicly.h>
#include <quic_quicly/quic_quicly_error.h>
#include <quic_quicly/quic_quicly_crypto.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vnet/session/session_lookup.h>

quic_quicly_main_t quic_quicly_main;
quic_plugin_methods_t quic_mvt;

/* quicly assume that the buffer provided by the caller of quicly_send is no greater than the burst
 * size of the pacer (10 packets) */
#define QUIC_QUICLY_SEND_PACKET_VEC_SIZE 10

#define QUIC_QUICLY_RCV_MAX_DGRAMS  16
#define QUIC_QUICLY_RCV_MAX_PACKETS 64
#define QUIC_QUICLY_TX_FIFO_MIN_ALLOC_CAP (16 << 10)

/* RFC 9000, Section 10.3: at least five bytes precede the reset token. */
#define QUIC_QUICLY_RX_STATELESS_RESET_MIN_LEN (5 + QUICLY_STATELESS_RESET_TOKEN_LEN)

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Quicly QUIC Engine",
};

typedef enum quic_quicly_rx_error_
{
  QUIC_QUICLY_RX_ERROR_NONE = 0,
  QUIC_QUICLY_RX_ERROR_CRITICAL = -1,
  QUIC_QUICLY_RX_ERROR_WARNING = 1,
} quic_quicly_rx_error_t;

typedef quic_quicly_rx_error_t (*quic_quicly_rx_handler) (quic_ctx_t *ctx,
							  quic_quicly_rx_packet_ctx_t *pctx,
							  struct sockaddr *src_addr);

static void quic_quicly_close_retained_streams (quic_ctx_t *ctx);

static_always_inline quicly_context_t *
quic_quicly_get_quicly_ctx_from_ctx (quic_ctx_t *ctx)
{
  quic_quicly_crypto_ctx_t *crctx = quic_quicly_crypto_context_get (ctx->crypto_context_index);
  return &crctx->quicly_ctx;
}

static_always_inline quicly_context_t *
quic_quicly_get_quicly_ctx_from_udp (u64 udp_session_handle)
{
  session_t *udp_session = session_get_from_handle (udp_session_handle);
  quic_ctx_t *ctx =
    quic_quicly_get_quic_ctx (udp_session->opaque, udp_session->thread_index);
  return quic_quicly_get_quicly_ctx_from_ctx (ctx);
}

static_always_inline int
quic_quicly_sendable_packet_count (session_t *udp_session)
{
  u32 max_enqueue;
  u32 packet_size = QUIC_MAX_PACKET_SIZE + SESSION_CONN_HDR_LEN;
  max_enqueue = svm_fifo_max_enqueue (udp_session->tx_fifo);
  return clib_min (max_enqueue / packet_size, QUIC_QUICLY_SEND_PACKET_VEC_SIZE);
}

static_always_inline int
quic_quicly_count_resource_error (quicly_error_t err)
{
  quic_main_t *qm = quic_quicly_main.qm;

  if (err == PTLS_ERROR_NO_MEMORY)
    quic_stat_add (qm, QUIC_STAT_ENGINE_NO_MEMORY, 1);
  else if (err == QUICLY_ERROR_STATE_EXHAUSTION)
    quic_stat_add (qm, QUIC_STAT_ENGINE_STATE_EXHAUSTED, 1);
  else
    return 0;

  return 1;
}

static void
quic_quicly_count_handshake_failure (quic_ctx_t *ctx, quicly_error_t err)
{
  const struct _st_quicly_conn_public_t *conn = ctx->conn;
  quic_stat_t stat;
  u8 client = ctx->listener_ctx_id == QUIC_CTX_INVALID_INDEX;

  if (ctx->handshake_error == QUIC_QUICLY_HANDSHAKE_RECORDED)
    return;

  if (err == PTLS_ERROR_NO_MEMORY || ctx->handshake_error == QUIC_QUICLY_HANDSHAKE_NO_MEMORY)
    stat = QUIC_STAT_ENGINE_NO_MEMORY;
  else if (err == QUICLY_ERROR_STATE_EXHAUSTION)
    stat = QUIC_STAT_ENGINE_STATE_EXHAUSTED;
  else if (ctx->handshake_error == QUIC_QUICLY_HANDSHAKE_ALPN)
    stat = client ? QUIC_STAT_CLIENT_HANDSHAKE_ALPN : QUIC_STAT_SERVER_HANDSHAKE_ALPN;
  else if (ctx->handshake_error == QUIC_QUICLY_HANDSHAKE_CERTIFICATE)
    stat = client ? QUIC_STAT_CLIENT_HANDSHAKE_CERT : QUIC_STAT_SERVER_HANDSHAKE_CERT;
  else if (conn && conn->stats.num_handshake_timeouts)
    stat = client ? QUIC_STAT_CLIENT_HANDSHAKE_TIMEOUT : QUIC_STAT_SERVER_HANDSHAKE_TIMEOUT;
  else
    stat = client ? QUIC_STAT_CLIENT_HANDSHAKE_OTHER : QUIC_STAT_SERVER_HANDSHAKE_OTHER;

  quic_stat_add (quic_quicly_main.qm, stat, 1);
  ctx->handshake_error = QUIC_QUICLY_HANDSHAKE_RECORDED;
}

static void
quic_quicly_connection_delete (quic_ctx_t *ctx)
{
  quic_quicly_main_t *qqm = &quic_quicly_main;
  quic_main_t *qm = qqm->qm;
  quicly_conn_t *conn = ctx->conn;

  if (ctx->opaque == QUIC_QUICLY_RX_STATE_CLOSED)
    return;

  ctx->opaque = QUIC_QUICLY_RX_STATE_CLOSED;
  ctx->conn_state = QUIC_CONN_STATE_CLOSED;
  ctx->conn = NULL;

  /* Free the connection's peer certificate, including failed handshakes. */
  if (ctx->peer_cert)
    {
      X509_free ((X509 *) ctx->peer_cert);
      ctx->peer_cert = NULL;
    }

  QUIC_DBG (2, "Deleting connection %u", ctx->c_c_index);

  QUIC_ASSERT (!quic_ctx_is_stream (ctx));
  quic_mvt.conn_tx_timer_stop (quic_wrk_ctx_get (qm, ctx->c_thread_index), ctx);
  quic_mvt.conn_accept_timer_stop (quic_wrk_ctx_get (qm, ctx->c_thread_index), ctx);
  QUIC_DBG (4, "Stopped timer for ctx %u", ctx->c_c_index);

  quic_disconnect_transport (ctx, qm->app_index);
  if (conn)
    {
      quicly_free (conn);
      quic_stat_add (qm, QUIC_STAT_CLOSED_CONNECTION, 1);
    }
  quic_quicly_close_retained_streams (ctx);
  if (ctx->c_s_index != QUIC_SESSION_INVALID && !(ctx->flags & QUIC_F_NO_APP_SESSION))
    session_transport_delete_notify (&ctx->connection);
}

static int
quic_quicly_notify_app_connected (quic_ctx_t *ctx, session_error_t err)
{
  session_t *app_session;
  app_worker_t *app_wrk;

  app_wrk = app_worker_get_if_valid (ctx->parent_app_wrk_id);
  /* App might have detached while the handshake was in progress */
  if (!app_wrk || (ctx->flags & QUIC_F_NO_APP_SESSION))
    {
      ctx->flags |= QUIC_F_NO_APP_SESSION;
      return -1;
    }

  /* Cleanup half-open session as we don't get notification from udp */
  session_half_open_delete_notify (&ctx->connection);

  if (err)
    {
      ctx->flags |= QUIC_F_NO_APP_SESSION;
      goto send_reply;
    }

  app_session = session_alloc (ctx->c_thread_index);
  app_session->session_state = SESSION_STATE_CREATED;
  app_session->session_type =
    session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, ctx->udp_is_ip4);
  app_session->listener_handle = SESSION_INVALID_HANDLE;
  app_session->app_wrk_index = ctx->parent_app_wrk_id;
  app_session->opaque = ctx->client_opaque;
  app_session->connection_index = ctx->c_c_index;
  ctx->c_s_index = app_session->session_index;

  if (ctx->alpn_protos[0])
    {
      const char *proto =
	ptls_get_negotiated_protocol (quicly_get_tls (ctx->conn));
      if (proto)
	{
	  QUIC_DBG (2, "alpn proto selected %s", proto);
	  tls_alpn_proto_id_t id = { .base = (u8 *) proto,
				     .len = strlen (proto) };
	  ctx->alpn_selected = tls_alpn_proto_by_str (&id);
	}
    }

  if ((err = app_worker_init_connected (app_wrk, app_session)))
    {
      quic_stat_add (quic_quicly_main.qm, QUIC_STAT_CONNECTION_FIFO_ALLOC_FAILED, 1);
      QUIC_ERR ("failed to app_worker_init_connected");
      app_worker_connect_notify (app_wrk, 0, err, ctx->client_opaque);
      ctx->flags |= QUIC_F_NO_APP_SESSION;
      segment_manager_dealloc_fifos (app_session->rx_fifo, app_session->tx_fifo);
      session_free (app_session);
      ctx->c_s_index = QUIC_SESSION_INVALID;
      return -1;
    }

  svm_fifo_init_ooo_lookup (app_session->rx_fifo, 0 /* ooo enq */);
  svm_fifo_init_ooo_lookup (app_session->tx_fifo, 1 /* ooo deq */);

  session_set_state (app_session, SESSION_STATE_READY);
  if ((err = app_worker_connect_notify (app_wrk, app_session, SESSION_E_NONE,
					ctx->client_opaque)))
    {
      QUIC_ERR ("failed to notify app %d", err);
      segment_manager_dealloc_fifos (app_session->rx_fifo, app_session->tx_fifo);
      session_free (app_session);
      ctx->c_s_index = QUIC_SESSION_INVALID;
      ctx->flags |= QUIC_F_NO_APP_SESSION;
      return -1;
    }

  return 0;

send_reply:
  return app_worker_connect_notify (app_wrk, 0, err, ctx->client_opaque);
}

/**
 * Called when Quicly or the UDP transport closes the connection.
 * This function interacts tightly with quic_quicly_proto_on_close
 */
static void
quic_quicly_connection_closed (quic_ctx_t *ctx, quicly_error_t err)
{
  QUIC_DBG (2, "QUIC connection %u/%u closed, state %d", ctx->c_thread_index,
	    ctx->c_c_index, ctx->conn_state);

  switch (ctx->conn_state)
    {
    case QUIC_CONN_STATE_TRANSPORT_CLOSED:
      /* UDP can disconnect before an application session is created. */
      if (ctx->c_s_index != QUIC_SESSION_INVALID && !(ctx->flags & QUIC_F_NO_APP_SESSION))
	session_transport_reset_notify (&ctx->connection);
      quic_quicly_connection_delete (ctx);
      break;
    case QUIC_CONN_STATE_READY:
      /* Error on an opened connection (timeout...)
	 This puts the session in closing state, we should receive a
	 notification when the app has closed its session */
      if (!(ctx->flags & QUIC_F_NO_APP_SESSION))
	session_transport_reset_notify (&ctx->connection);
      quic_quicly_close_retained_streams (ctx);
      /* fall through */
    case QUIC_CONN_STATE_PASSIVE_CLOSING:
      ctx->conn_state = QUIC_CONN_STATE_PASSIVE_CLOSING_QUIC_CLOSED;
      /* Discard late RX while waiting for the app to confirm the close. */
      ctx->opaque = QUIC_QUICLY_RX_STATE_DRAINING;
      break;
    case QUIC_CONN_STATE_PASSIVE_CLOSING_APP_CLOSED:
      /* App already confirmed close, we can delete the connection */
      quic_quicly_connection_delete (ctx);
      break;
    case QUIC_CONN_STATE_HANDSHAKE:
      quic_quicly_count_handshake_failure (ctx, err);
      /* handshake failed, notify app only if this was a client connection */
      if (ctx->listener_ctx_id == QUIC_CTX_INVALID_INDEX)
	quic_quicly_notify_app_connected (ctx, SESSION_E_TLS_HANDSHAKE);
      quic_quicly_connection_delete (ctx);
      break;
    case QUIC_CONN_STATE_OPENED:
    case QUIC_CONN_STATE_ACTIVE_CLOSING:
      quic_quicly_connection_delete (ctx);
      break;
    default:
      QUIC_DBG (0, "BUG %d", ctx->conn_state);
      break;
    }
}

static void
quic_quicly_abort_connection (quic_ctx_t *ctx, quicly_error_t err)
{
  QUIC_ERR ("Aborting QUIC connection: %U", quic_quicly_format_err, err);
  if (ctx->conn_state == QUIC_CONN_STATE_HANDSHAKE)
    {
      quic_quicly_connection_closed (ctx, err);
      return;
    }

  quic_quicly_count_resource_error (err);
  if (ctx->conn_state == QUIC_CONN_STATE_READY && ctx->c_s_index != QUIC_SESSION_INVALID &&
      !(ctx->flags & QUIC_F_NO_APP_SESSION))
    session_transport_reset_notify (&ctx->connection);
  quic_quicly_connection_delete (ctx);
}

static_always_inline bool
quic_quicly_close_reason_missing (quicly_conn_t *conn)
{
  const char *reason;

  if (quicly_get_state (conn) < QUICLY_STATE_CLOSING)
    return false;

  /* quicly can enter the closing state before the reason allocation fails */
  quicly_get_close_reason (conn, NULL, &reason, NULL);
  return reason == NULL;
}

static void
quic_quicly_reschedule_ctx (quic_ctx_t *ctx)
{
  ASSERT (!quic_ctx_is_stream (ctx));
  f64 next_timeout = quicly_get_first_timeout (ctx->conn);
  quic_mvt.conn_tx_timer_update (quic_wrk_ctx_get (quic_quicly_main.qm, ctx->c_thread_index), ctx,
				 next_timeout, 0);
}

static_always_inline void
quic_quicly_set_udp_tx_evt (session_t *udp_session)
{
  int rv;
  if (svm_fifo_set_event (udp_session->tx_fifo))
    {
      rv = session_program_tx_io_evt (udp_session->handle, SESSION_IO_EVT_TX);
      if (PREDICT_FALSE (rv))
	{
	  quic_stat_add (quic_quicly_main.qm, QUIC_STAT_TX_EVENT_FAILED, 1);
	  clib_warning ("Event enqueue errored %d", rv);
	}
    }
}

static_always_inline int
quic_quicly_enqueue_dgram (session_t *udp_session, const void *data, u32 len)
{
  quic_worker_stats_t *stats = quic_quicly_get_worker_stats (vlib_get_thread_index ());
  session_dgram_hdr_t hdr = { .data_length = len };
  svm_fifo_seg_t segs[2] = { { (u8 *) &hdr, sizeof (hdr) }, { (u8 *) data, len } };
  int rv;

  rv = svm_fifo_enqueue_segments (udp_session->tx_fifo, segs, 2, 0 /* allow partial */);
  if (PREDICT_FALSE (rv < 0))
    {
      quic_stat_t stat =
	rv == SVM_FIFO_EFULL ? QUIC_STAT_UDP_TX_BACKPRESSURE : QUIC_STAT_UDP_TX_FIFO_ALLOC_FAILED;
      ASSERT (rv == SVM_FIFO_EFULL || rv == SVM_FIFO_EGROW);
      stats->counters[stat]++;
      return rv;
    }

  stats->counters[QUIC_STAT_TX_DGRAMS]++;
  stats->counters[QUIC_STAT_TX_BYTES] += len;
  return 0;
}

static_always_inline quicly_error_t
quic_quicly_send (quicly_conn_t *conn, quicly_address_t *dest, quicly_address_t *src,
		  struct iovec *packets, size_t *num_packets, void *buf, size_t buf_size)
{
  const struct _st_quicly_conn_public_t *conn_public =
    (const struct _st_quicly_conn_public_t *) conn;
  u64 sent = conn_public->stats.num_packets.sent;
  u64 lost = conn_public->stats.num_packets.lost;
  u64 ptos = conn_public->stats.num_ptos;
  quicly_error_t err = quicly_send (conn, dest, src, packets, num_packets, buf, buf_size);
  u64 *counters = quic_quicly_get_worker_stats (vlib_get_thread_index ())->counters;

  /* Count engine activity at each call so a stats clear needs no per-connection reset. */
  counters[QUIC_STAT_PACKETS_SENT] += conn_public->stats.num_packets.sent - sent;
  counters[QUIC_STAT_PACKETS_LOST] += conn_public->stats.num_packets.lost - lost;
  counters[QUIC_STAT_PTOS] += conn_public->stats.num_ptos - ptos;
  return err;
}

static void
quic_quicly_send_packets (quic_ctx_t *ctx, u8 from_conn_tx)
{
  quic_quicly_main_t *qqm = &quic_quicly_main;
  struct iovec *packets = qqm->tx_packets[ctx->c_thread_index];
  session_t *udp_session;
  quicly_conn_t *conn;
  size_t num_packets, i, max_packets;
  quicly_error_t err;
  quicly_address_t quicly_rmt_ip, quicly_lcl_ip;
  u8 *buf = qqm->tx_bufs[ctx->c_thread_index];
  f64 next_timeout;
  int ret;

  ASSERT (vec_len (buf) >= (QUIC_QUICLY_SEND_PACKET_VEC_SIZE * QUIC_MAX_PACKET_SIZE));
  ASSERT (vec_len (packets) >= QUIC_QUICLY_SEND_PACKET_VEC_SIZE);
  ASSERT (!quic_ctx_is_stream (ctx));

  /* UDP dequeue notifications can outlive QUIC transport closure. */
  conn = ctx->conn;
  if (PREDICT_FALSE (!conn || ctx->conn_state == QUIC_CONN_STATE_PASSIVE_CLOSING_QUIC_CLOSED))
    return;

  /* quicly requires a reason string when preparing a close frame */
  if (PREDICT_FALSE (quic_quicly_close_reason_missing (conn)))
    {
      quic_quicly_abort_connection (ctx, PTLS_ERROR_NO_MEMORY);
      return;
    }

  udp_session = session_get_from_handle (ctx->udp_session_handle);
  if (PREDICT_FALSE (udp_session->session_state == SESSION_STATE_TRANSPORT_DELETED))
    return;

  /* Keep driving Quicly's close timer without queuing datagrams while draining. */
  u8 draining = ctx->opaque == QUIC_QUICLY_RX_STATE_DRAINING;
  max_packets =
    draining ? QUIC_QUICLY_SEND_PACKET_VEC_SIZE : quic_quicly_sendable_packet_count (udp_session);
  if (PREDICT_FALSE (max_packets < 2))
    {
      quic_stat_add (qqm->qm, QUIC_STAT_UDP_TX_BACKPRESSURE, 1);
      svm_fifo_add_want_deq_ntf (udp_session->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
      return;
    }

  /* If under memory pressure and chunks cannot be allocated try reschedule */
  if (!draining &&
      svm_fifo_provision_chunks (udp_session->tx_fifo, 0, 0,
				 max_packets * (QUIC_MAX_PACKET_SIZE + SESSION_CONN_HDR_LEN)))
    {
      quic_worker_ctx_t *wc = quic_wrk_ctx_get (qqm->qm, ctx->c_thread_index);
      quic_stat_add (qqm->qm, QUIC_STAT_UDP_TX_FIFO_ALLOC_FAILED, 1);
      quic_mvt.conn_tx_timer_update (wc, ctx, wc->time_now + 1.0, from_conn_tx);
      return;
    }

  num_packets = max_packets;
  err = quic_quicly_send (conn, &quicly_rmt_ip, &quicly_lcl_ip, packets, &num_packets, buf,
			  vec_len (buf));
  if (PREDICT_FALSE (err))
    {
      QUIC_DBG (2, "quicly_send error %U'", quic_quicly_format_err, err);
      goto conn_close;
    }

  QUIC_DBG (3, "num_packets %wu, packets %p, buf %p, buf_size %u", (uword) num_packets,
	    (void *) packets, (void *) buf, vec_len (buf));

  if (PREDICT_FALSE (draining || !num_packets))
    goto reschedule;

  for (i = 0; i < num_packets; i++)
    {
      ret = quic_quicly_enqueue_dgram (udp_session, packets[i].iov_base, packets[i].iov_len);
      ASSERT (!ret);
    }
  quic_quicly_set_udp_tx_evt (udp_session);

  QUIC_DBG (3, "%u[TX] %u[RX]", svm_fifo_max_dequeue (udp_session->tx_fifo),
	    svm_fifo_max_dequeue (udp_session->rx_fifo));

reschedule:
  next_timeout = quicly_get_first_timeout (ctx->conn);
  quic_mvt.conn_tx_timer_update (quic_wrk_ctx_get (quic_quicly_main.qm, ctx->c_thread_index), ctx,
				 next_timeout, from_conn_tx);

  return;

conn_close:
  if (ctx->conn_state != QUIC_CONN_STATE_HANDSHAKE && err != QUICLY_ERROR_FREE_CONNECTION &&
      !quic_quicly_count_resource_error (err))
    quic_stat_add (qqm->qm, QUIC_STAT_ENGINE_SEND_FAILED, 1);
  QUIC_DBG (2, "connection closed, ctx_index %u, thread_index %u", ctx->c_c_index,
	    ctx->c_thread_index);
  quic_quicly_connection_closed (ctx, err);
}

static void
quic_quicly_tx_timer_expired (u32 conn_index, clib_thread_index_t thread_index)
{
  quic_ctx_t *ctx;

  ctx = quic_quicly_get_quic_ctx (conn_index, thread_index);
  ctx->timers[QUIC_TIMER_TX] = QUIC_TIMER_HANDLE_INVALID;
  quic_quicly_send_packets (ctx, 0);
}

static_always_inline session_t *
get_stream_session_and_ctx_from_stream (quicly_stream_t *stream,
					quic_ctx_t **ctx)
{
  quic_stream_data_t *stream_data;

  stream_data = (quic_stream_data_t *) stream->data;
  *ctx =
    quic_quicly_get_quic_ctx (stream_data->ctx_id, stream_data->thread_index);
  return session_get ((*ctx)->c_s_index, stream_data->thread_index);
}

/* Quicly callbacks */

static void
quic_quicly_stream_shutdown_tx (quic_ctx_t *ctx, session_t *stream_session)
{
  quicly_stream_t *stream = ctx->stream;
  int rv;

  /* quicly ignore STOP_SENDING once final_size is set, keep send side open
   * until all queued data is acknowledged, so peer can cancel blocked stream */
  if (svm_fifo_max_dequeue (stream_session->tx_fifo))
    return;

  quicly_sendstate_shutdown (&stream->sendstate, ctx->bytes_written);
  rv = quicly_stream_sync_sendbuf (stream, 1);
  ASSERT (!rv);
  quic_quicly_reschedule_ctx (
    quic_quicly_get_quic_ctx (ctx->quic_connection_ctx_id, ctx->c_thread_index));
}

static void
quic_quicly_stream_cleanup (transport_connection_t *tc)
{
  quic_ctx_t *sctx = quic_quicly_get_quic_ctx (tc->c_index, tc->thread_index);

  quic_ctx_free (quic_quicly_main.qm, sctx);
}

static void
quic_quicly_stream_delete (quic_ctx_t *ctx)
{
  /* close/reset confirmation can arrive while cleanup is already queued */
  if (ctx->flags & QUIC_F_STREAM_DELETING)
    return;

  if (clib_llist_elt_is_linked (ctx, retained_streams))
    {
      quic_ctx_t *pool = quic_wrk_ctx_get (quic_quicly_main.qm, ctx->c_thread_index)->ctx_pool;
      clib_llist_remove (pool, retained_streams, ctx);
    }

  session_transport_closed_notify (&ctx->connection);
  if (session_get (ctx->c_s_index, ctx->c_thread_index)->session_state ==
      SESSION_STATE_TRANSPORT_DELETED)
    quic_ctx_free (quic_quicly_main.qm, ctx);
  else
    {
      ctx->flags |= QUIC_F_STREAM_DELETING;
      session_transport_delete_request (&ctx->connection, quic_quicly_stream_cleanup);
    }
}

static void
quic_quicly_close_retained_streams (quic_ctx_t *ctx)
{
  if (!clib_llist_elt_is_linked (ctx, retained_streams))
    return;

  quic_ctx_t *pool = quic_wrk_ctx_get (quic_quicly_main.qm, ctx->c_thread_index)->ctx_pool;
  while (!clib_llist_is_empty (pool, retained_streams, ctx))
    quic_quicly_stream_delete (clib_llist_next (pool, retained_streams, ctx));
}

static void
quic_quicly_on_stream_destroy (quicly_stream_t *stream, quicly_error_t err)
{
  quic_stream_data_t *stream_data = (quic_stream_data_t *) stream->data;
  quic_ctx_t *sctx;
  quic_quicly_get_worker_stats (stream_data->thread_index)->n_streams--;
  session_t *stream_session = get_stream_session_and_ctx_from_stream (stream, &sctx);
  app_worker_t *app_wrk = app_worker_get_if_valid (stream_session->app_wrk_index);
  bool builtin = app_wrk && app_worker_application_is_builtin (app_wrk);
  quic_ctx_t *parent = (!app_wrk || builtin) ? quic_quicly_get_conn_ctx (stream->conn) : 0;

  QUIC_DBG (2,
	    "DESTROYED_STREAM: stream_session handle 0x%lx, sctx_index %u, "
	    "thread %u, flags 0x%x, err %U",
	    session_handle (stream_session), sctx->c_c_index, sctx->c_thread_index, sctx->flags,
	    quic_quicly_format_err, err);

  sctx->flags |= QUIC_F_STREAM_TX_CLOSED;
  sctx->stream = 0;
  sctx->udp_session_handle = SESSION_INVALID_HANDLE;

  /* A parent close or peer reset after receive FIN must still report full
   * closure to builtin apps. Direct deletion marks the parent CLOSED before
   * quicly_free runs the stream callbacks, even if quicly is still connected.
   * A half-closed sender can retain unacknowledged TX bytes after STOP_SENDING;
   * preserve its receive side until the app acknowledges full close. */
  if ((sctx->flags & QUIC_F_APP_CLOSED) ||
      (parent && ((sctx->c_flags & TRANSPORT_CONNECTION_F_ERROR) ||
		  quicly_get_state (stream->conn) >= QUICLY_STATE_CLOSING ||
		  parent->conn_state >= QUIC_CONN_STATE_PASSIVE_CLOSING)) ||
      (!(sctx->flags & QUIC_F_APP_CLOSED_TX) &&
       svm_fifo_max_dequeue_cons (stream_session->tx_fifo)))
    quic_quicly_stream_delete (sctx);
  else
    {
      if (builtin)
	{
	  /* Quicly will no longer call on_destroy for this stream. */
	  ASSERT (parent->c_thread_index == sctx->c_thread_index);
	  quic_ctx_t *pool = quic_wrk_ctx_get (quic_quicly_main.qm, sctx->c_thread_index)->ctx_pool;
	  if (!clib_llist_elt_is_linked (parent, retained_streams))
	    clib_llist_anchor_init (pool, retained_streams, parent);
	  clib_llist_add_tail (pool, retained_streams, sctx, parent);
	}
      session_transport_closing_notify (&sctx->connection);
    }

  quic_stat_add (quic_quicly_main.qm, QUIC_STAT_CLOSED_STREAM, 1);
  clib_mem_free (stream->data);
}

static void
quic_quicly_fifo_egress_shift (quicly_stream_t *stream, size_t delta)
{
  quic_stream_data_t *stream_data;
  session_t *stream_session;
  quic_ctx_t *sctx;
  svm_fifo_t *f;
  u32 rv, max_deq;

  stream_data = (quic_stream_data_t *) stream->data;
  stream_session = get_stream_session_and_ctx_from_stream (stream, &sctx);
  f = stream_session->tx_fifo;

  ASSERT (stream_data->app_tx_data_len >= delta);
  sctx->bytes_written += delta;
  rv = svm_fifo_dequeue_drop (f, delta);
  ASSERT (rv == delta);

  if (svm_fifo_needs_deq_ntf (f, delta))
    session_dequeue_notify (stream_session);

  max_deq = svm_fifo_max_dequeue (f);
  if (max_deq)
    {
      if (max_deq > stream_data->app_tx_data_len - delta)
	{
	  rv = quicly_stream_sync_sendbuf (stream, 1);
	  ASSERT (!rv);
	  sctx->flags &= ~QUIC_F_STREAM_TX_DRAINED;
	  quic_quicly_reschedule_ctx (quic_quicly_get_quic_ctx (
	    sctx->quic_connection_ctx_id, sctx->c_thread_index));
	}
      stream_data->app_tx_data_len = max_deq;
    }
  else
    {
      stream_data->app_tx_data_len = 0;
      ASSERT (sctx->flags & QUIC_F_STREAM_TX_DRAINED);
      /* All data drained and acked, clear fifo flag to allow new events from
       * app. Then check if we need to reschedule as session layer would */
      svm_fifo_unset_event (f);
      if (svm_fifo_max_dequeue (f))
	if (svm_fifo_set_event (f))
	  {
	    /* New data added as we cleared the flag, reschedule ctx */
	    sctx->flags &= ~QUIC_F_STREAM_TX_DRAINED;
	    stream_data->app_tx_data_len = svm_fifo_max_dequeue (f);
	    rv = quicly_stream_sync_sendbuf (stream, 1);
	    quic_quicly_reschedule_ctx (quic_quicly_get_quic_ctx (
	      sctx->quic_connection_ctx_id, sctx->c_thread_index));
	  }
      if ((sctx->flags & QUIC_F_APP_CLOSED_TX) && quicly_sendstate_is_open (&stream->sendstate))
	quic_quicly_stream_shutdown_tx (sctx, stream_session);
    }
}

static void
quic_quicly_fifo_egress_emit (quicly_stream_t *stream, size_t off, void *dst,
			      size_t *len, int *wrote_all)
{
  quic_stream_data_t *stream_data;
  quic_ctx_t *ctx;
  session_t *stream_session;
  svm_fifo_t *f;
  u32 deq_max;

  stream_data = (quic_stream_data_t *) stream->data;
  stream_session = get_stream_session_and_ctx_from_stream (stream, &ctx);
  f = stream_session->tx_fifo;

  QUIC_DBG (3, "Emitting %wu, offset %wu", (uword) *len, (uword) off);

  deq_max = svm_fifo_max_dequeue_cons (f);
  ASSERT (off <= deq_max);
  if (off + *len < deq_max)
    {
      *wrote_all = 0;
    }
  else
    {
      *wrote_all = 1;
      *len = deq_max - off;
      /* if we send all data (final size is known) mark stream as TX_CLOSED */
      ctx->flags |= (ctx->flags & QUIC_F_APP_CLOSED_TX) ?
		      QUIC_F_STREAM_TX_DRAINED | QUIC_F_STREAM_TX_CLOSED :
		      QUIC_F_STREAM_TX_DRAINED;
    }
  ASSERT (*len > 0);

  if (off + *len > stream_data->app_tx_data_len)
    {
      stream_data->app_tx_data_len = off + *len;
    }
  svm_fifo_peek (f, off, *len, dst);
}

static void
quic_quicly_on_stop_sending (quicly_stream_t *stream, quicly_error_t quicly_error)
{
  quic_stream_data_t *stream_data = (quic_stream_data_t *) stream->data;
  quic_ctx_t *sctx =
    quic_quicly_get_quic_ctx (stream_data->ctx_id, stream_data->thread_index);

  QUIC_DBG (2, "STOP_SENDING: session 0x%lx, sctx_index %u, thread %u, flags 0x%x, err %U",
	    session_handle (session_get (sctx->c_s_index, sctx->c_thread_index)), sctx->c_c_index,
	    sctx->c_thread_index, sctx->flags, quic_quicly_format_err, quicly_error);

  /* The application has already ended TX, but can still be awaiting RX. A peer
   * cancelling that send side must not turn its response into a stream reset. */
  if (!(sctx->flags & (QUIC_F_APP_CLOSED | QUIC_F_APP_CLOSED_TX)))
    {
      sctx->app_err_code = QUICLY_ERROR_GET_ERROR_CODE (quicly_error);
      sctx->c_flags |= TRANSPORT_CONNECTION_F_ERROR;
      session_transport_reset_notify (&sctx->connection);
    }
}

static void
quic_quicly_ack_rx_data (session_t *stream_session)
{
  u32 max_deq;
  quic_ctx_t *sctx;
  svm_fifo_t *f;
  quicly_stream_t *stream;
  quic_stream_data_t *stream_data;

  sctx = quic_quicly_get_quic_ctx (stream_session->connection_index,
				   stream_session->thread_index);
  ASSERT (quic_ctx_is_stream (sctx));
  if (!sctx->stream || (sctx->flags & QUIC_F_APP_CLOSED_RX))
    return;
  stream = sctx->stream;
  stream_data = (quic_stream_data_t *) stream->data;

  f = stream_session->rx_fifo;
  max_deq = svm_fifo_max_dequeue (f);

  ASSERT (stream_data->app_rx_data_len >= max_deq);
  quicly_stream_sync_recvbuf (stream, stream_data->app_rx_data_len - max_deq);
  QUIC_DBG (3, "Acking %u bytes", stream_data->app_rx_data_len - max_deq);
  stream_data->app_rx_data_len = max_deq;

  /* Need to send packets (acks may never be sent otherwise) */
  if (sctx->flags & QUIC_F_STREAM_TX_DRAINED)
    {
      quic_quicly_reschedule_ctx (quic_quicly_get_quic_ctx (
	sctx->quic_connection_ctx_id, sctx->c_thread_index));
    }
}

static void
quic_quicly_on_receive (quicly_stream_t *stream, size_t off, const void *src,
			size_t len)
{
  QUIC_DBG (3, "received data: %lu bytes, offset %lu", len, off);
  u32 max_enq;
  quic_ctx_t *sctx;
  session_t *stream_session;
  app_worker_t *app_wrk;
  svm_fifo_t *f;
  quic_stream_data_t *stream_data;
  int rlen;

  stream_data = (quic_stream_data_t *) stream->data;
  sctx =
    quic_quicly_get_quic_ctx (stream_data->ctx_id, stream_data->thread_index);
  stream_session = session_get (sctx->c_s_index, stream_data->thread_index);
  f = stream_session->rx_fifo;

  /* when rx was abandoned in-flight data and FIN must not notify the app */
  if (sctx->flags & QUIC_F_APP_CLOSED_RX)
    return;

  /* this happen only when we receive EOS without any data */
  if (PREDICT_FALSE (!len))
    goto check_eos;

  max_enq = svm_fifo_max_enqueue_prod (f);
  QUIC_DBG (3, "Enqueuing %wu at off %wu in %u space", (uword) len, (uword) off, max_enq);
  /* handle overlapping data */
  if (off < stream_data->app_rx_data_len)
    {
      size_t overlap = stream_data->app_rx_data_len - off;

      QUIC_DBG (3,
		"Session [idx %u, app_wrk %u, thread %u, rx-fifo %p]: "
		"DUPLICATE PACKET (max_enq %u, len %wu, "
		"app_rx_data_len %u, off %wu, ToBeNQ %wu)",
		stream_session->session_index, stream_session->app_wrk_index,
		stream_session->thread_index, (void *) f, max_enq, (uword) len,
		stream_data->app_rx_data_len, (uword) off, (uword) (len - clib_min (len, overlap)));
      if (overlap >= len)
	return;

      /* Skip the bytes already present in the FIFO. */
      src = (const u8 *) src + overlap;
      len -= overlap;
      off = stream_data->app_rx_data_len;
    }
  if (PREDICT_FALSE ((off - stream_data->app_rx_data_len + len) > max_enq))
    {
      quic_stat_add (quic_quicly_main.qm, QUIC_STAT_STREAM_RX_ENQUEUE_FAILED, 1);
      QUIC_ERR ("Session [idx %u, app_wrk %u, thread %u, rx-fifo %p]: "
		"RX FIFO IS FULL (max_enq %u, len %wu, "
		"app_rx_data_len %u, off %wu, ToBeNQ %wu)",
		stream_session->session_index, stream_session->app_wrk_index,
		stream_session->thread_index, (void *) f, max_enq, (uword) len,
		stream_data->app_rx_data_len, (uword) off,
		(uword) (off - stream_data->app_rx_data_len + len));
      return; /* This shouldn't happen */
    }

  if (off == stream_data->app_rx_data_len)
    {
      /* Streams live on the same thread so (f, stream_data) should stay
       * consistent */
      rlen = svm_fifo_enqueue (f, len, (u8 *) src);
      if (PREDICT_FALSE (rlen < 0))
	{
	  quic_stat_add (quic_quicly_main.qm, QUIC_STAT_STREAM_RX_ENQUEUE_FAILED, 1);
	  return;
	}
      QUIC_DBG (3,
		"Session [idx %u, app_wrk %u, ti %u, rx-fifo %p]: "
		"Enqueuing %wu (rlen %u) at off %wu in %u space, ",
		stream_session->session_index, stream_session->app_wrk_index,
		stream_session->thread_index, (void *) f, (uword) len, rlen, (uword) off, max_enq);
      stream_data->app_rx_data_len += rlen;
      ASSERT (rlen >= len);
      ASSERT (stream_data->app_rx_data_len ==
	      quicly_recvstate_bytes_available (&stream->recvstate));
    }
  else
    {
      rlen = svm_fifo_enqueue_with_offset (f, off - stream_data->app_rx_data_len, len, (u8 *) src);
      if (PREDICT_FALSE (rlen < 0))
	{
	  quic_stat_add (quic_quicly_main.qm, QUIC_STAT_STREAM_RX_ENQUEUE_FAILED, 1);
	  return;
	}
      ASSERT (rlen == 0);
      ASSERT (stream_data->app_rx_data_len ==
	      quicly_recvstate_bytes_available (&stream->recvstate));
    }

  if (!(stream_session->flags & SESSION_F_RX_EVT))
    {
      app_wrk = app_worker_get_if_valid (stream_session->app_wrk_index);
      if (PREDICT_TRUE (app_wrk != 0))
	{
	  stream_session->flags |= SESSION_F_RX_EVT;
	  app_worker_rx_notify (app_wrk, stream_session);
	}
    }

  /* Ask app for deq ntf because we sent zero-window to our peer */
  if (quicly_stream_get_receive_window (stream) == stream_data->app_rx_data_len)
    svm_fifo_add_want_deq_ntf (f, SVM_FIFO_WANT_DEQ_NOTIF);

check_eos:
  /* RX completion is independent of TX shutdown and pending TX acknowledgments.
   * Notify while unread data is still available. */
  if (quicly_recvstate_transfer_complete (&stream->recvstate))
    {
      QUIC_DBG (2,
		"stream half-close: rcv side closed, stream_session handle 0x%lx, ctx_index "
		"%u, thread_index %u",
		session_handle (session_get (sctx->c_s_index, sctx->c_thread_index)),
		sctx->c_c_index, sctx->c_thread_index);
      session_transport_closing_notify (&sctx->connection);
    }
}

static void
quic_quicly_on_receive_reset (quicly_stream_t *stream, quicly_error_t quicly_error)
{
  quic_stream_data_t *stream_data = (quic_stream_data_t *) stream->data;
  quic_ctx_t *sctx =
    quic_quicly_get_quic_ctx (stream_data->ctx_id, stream_data->thread_index);

  QUIC_DBG (2,
	    "RESET_STREAM: stream_session handle 0x%lx, sctx_index %u, "
	    "thread %u, flags 0x%x, err %U",
	    session_handle (session_get (sctx->c_s_index, sctx->c_thread_index)), sctx->c_c_index,
	    sctx->c_thread_index, sctx->flags, quic_quicly_format_err, quicly_error);

  sctx->peer_stream_reset_code = QUICLY_ERROR_GET_ERROR_CODE (quicly_error);
  sctx->flags |= QUIC_F_PEER_STREAM_RESET;
  /* A RESET_STREAM solicited by our STOP_SENDING only completes RX. */
  if (!(sctx->flags & (QUIC_F_APP_CLOSED | QUIC_F_APP_CLOSED_RX)))
    {
      sctx->app_err_code = sctx->peer_stream_reset_code;
      sctx->c_flags |= TRANSPORT_CONNECTION_F_ERROR;
      session_transport_reset_notify (&sctx->connection);
    }
}

const quicly_stream_callbacks_t quic_quicly_stream_callbacks = {
  .on_destroy = quic_quicly_on_stream_destroy,
  .on_send_shift = quic_quicly_fifo_egress_shift,
  .on_send_emit = quic_quicly_fifo_egress_emit,
  .on_send_stop = quic_quicly_on_stop_sending,
  .on_receive = quic_quicly_on_receive,
  .on_receive_reset = quic_quicly_on_receive_reset
};

static quicly_stream_callbacks_t quic_quicly_rejected_stream_callbacks;

static void
quic_quicly_on_rejected_stream_destroy (quicly_stream_t *stream, quicly_error_t err)
{
  quic_quicly_get_worker_stats (vlib_get_thread_index ())->n_streams--;
  quic_stat_add (quic_quicly_main.qm, QUIC_STAT_CLOSED_STREAM, 1);
}

static void
quic_quicly_reject_stream (quicly_stream_t *stream)
{
  clib_mem_free (stream->data);
  stream->data = 0;
  stream->callbacks = &quic_quicly_rejected_stream_callbacks;

  if (quicly_stream_has_receive_side (quicly_is_client (stream->conn), stream->stream_id))
    quicly_request_stop (stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (0));
  if (quicly_stream_has_send_side (quicly_is_client (stream->conn), stream->stream_id))
    quicly_reset_stream (stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (0));
}

quic_ctx_t *
quic_quicly_get_conn_ctx (void *conn)
{
  u64 conn_data;
  conn_data = (u64) *quicly_get_data ((quicly_conn_t *) conn);
  return quic_quicly_get_quic_ctx (conn_data & UINT32_MAX, conn_data >> 32);
}

static_always_inline void
quic_quicly_store_conn_ctx (void *conn, quic_ctx_t *ctx)
{
  *quicly_get_data ((quicly_conn_t *) conn) =
    (void *) (((u64) ctx->c_thread_index) << 32 | (u64) ctx->c_c_index);
}

static quicly_error_t
quic_quicly_start_close (quic_ctx_t *ctx, u64 app_err_code, const char *reason_phrase)
{
  ctx->conn_state = QUIC_CONN_STATE_ACTIVE_CLOSING;
  quicly_error_t err = quicly_close (
    ctx->conn, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (app_err_code), reason_phrase);
  /* A stream-open callback can reach this path while Quicly owns the stream. */
  if (PREDICT_FALSE (err))
    return err;

  quic_quicly_close_retained_streams (ctx);
  quic_quicly_reschedule_ctx (ctx);
  return 0;
}

static quicly_error_t
quic_quicly_conn_app_init_failed (quic_ctx_t *ctx, const char *reason_phrase)
{
  ctx->flags |= QUIC_F_NO_APP_SESSION;
  return quic_quicly_start_close (ctx, 0, reason_phrase);
}

static quicly_error_t
quic_quicly_on_quic_session_accepted (quic_ctx_t *ctx)
{
  session_t *quic_session;
  app_worker_t *app_wrk;
  quic_ctx_t *lctx;
  const char *reason;
  int rv;

  quic_session = session_alloc (ctx->c_thread_index);
  QUIC_DBG (2,
	    "Accept connection (new quic_session): session 0x%lx, "
	    "session_index %u, ctx_index %u, thread %u",
	    session_handle (quic_session), quic_session->session_index, ctx->c_c_index,
	    ctx->c_thread_index);
  ctx->c_s_index = quic_session->session_index;

  lctx = quic_quicly_get_quic_ctx (ctx->listener_ctx_id, 0);

  quic_session->connection_index = ctx->c_c_index;
  quic_session->session_type =
    session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, ctx->udp_is_ip4);
  quic_session->listener_handle = lctx->c_s_index;

  if (lctx->alpn_protos[0])
    {
      const char *proto = ptls_get_negotiated_protocol (quicly_get_tls (ctx->conn));
      if (proto)
	{
	  tls_alpn_proto_id_t id = { .base = (u8 *) proto, .len = strlen (proto) };
	  ctx->alpn_selected = tls_alpn_proto_by_str (&id);
	}
    }

  rv = app_worker_init_accepted (quic_session);
  if (rv)
    {
      /* The proxy's early-data callback can fail after the FIFOs are allocated. */
      if (rv != SESSION_E_REFUSED && !quic_session->rx_fifo)
	quic_stat_add (quic_quicly_main.qm, QUIC_STAT_CONNECTION_FIFO_ALLOC_FAILED, 1);
      QUIC_ERR ("Accept connection: failed to initialize app session %d", rv);
      reason = "failed to initialize app session";
      goto failed;
    }

  svm_fifo_init_ooo_lookup (quic_session->rx_fifo, 0 /* ooo enq */);
  svm_fifo_init_ooo_lookup (quic_session->tx_fifo, 1 /* ooo deq */);

  app_wrk = app_worker_get (quic_session->app_wrk_index);
  quic_session->session_state = SESSION_STATE_ACCEPTING;
  rv = app_worker_accept_notify (app_wrk, quic_session);
  if (rv)
    {
      QUIC_ERR ("Accept connection: failed to notify accept worker app");
      reason = "failed to notify app worker";
      goto failed;
    }

  ctx->parent_app_wrk_id = quic_session->app_wrk_index;
  ctx->conn_state = QUIC_CONN_STATE_READY;
  return 0;

failed:
  segment_manager_dealloc_fifos (quic_session->rx_fifo, quic_session->tx_fifo);
  session_free (quic_session);
  ctx->c_s_index = QUIC_SESSION_INVALID;
  return quic_quicly_conn_app_init_failed (ctx, reason);
}

static_always_inline quicly_error_t
quic_quicly_try_establish (quic_ctx_t *ctx)
{
  /* Conn may be set to null if the connection is terminated */
  if (!ctx->conn || ctx->conn_state != QUIC_CONN_STATE_HANDSHAKE)
    return 0;

  if (!quic_quicly_handshake_is_complete (ctx->conn))
    return 0;

  ctx->conn_state = QUIC_CONN_STATE_READY;
  ctx->opaque = quic_quicly_crypto_engine_is_vpp () ? QUIC_QUICLY_RX_STATE_READY_VPP_CRYPTO :
						      QUIC_QUICLY_RX_STATE_READY;

  if (!quicly_is_client (ctx->conn))
    return quic_quicly_on_quic_session_accepted (ctx);
  if (quic_quicly_notify_app_connected (ctx, SESSION_E_NONE))
    return quic_quicly_conn_app_init_failed (ctx, "notify app connected failed");
  return 0;
}

static quicly_error_t
quic_quicly_on_stream_open (quicly_stream_open_t *self, quicly_stream_t *stream)
{
  /* Return code for this function ends either
   * - in quicly_receive : if not QUICLY_ERROR_PACKET_IGNORED, will close
   * connection
   * - in quicly_open_stream, returned directly
   */

  session_t *stream_session, *quic_session;
  quic_stream_data_t *stream_data;
  app_worker_t *app_wrk;
  quic_ctx_t *qctx, *sctx;
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  u32 sctx_id;
  int rv;

  QUIC_DBG (2, "on_stream_open called");
  stream->data = clib_mem_alloc (sizeof (quic_stream_data_t));
  stream->callbacks = &quic_quicly_stream_callbacks;
  quic_quicly_get_worker_stats (thread_index)->n_streams++;
  /* Notify accept on parent qsession, but only if this is not a locally
   * initiated stream */
  if (quicly_stream_is_self_initiated (stream))
    {
      QUIC_DBG (2, "Nothing to do on locally initiated stream");
      return 0;
    }

  quic_stat_add (quic_quicly_main.qm, QUIC_STAT_ACCEPTED_STREAM, 1);
  sctx_id = quic_ctx_alloc (quic_quicly_main.qm, thread_index);
  qctx = quic_quicly_get_conn_ctx (stream->conn);

  /* Might need to signal that the connection is ready if the first thing the
   * server does is open a stream */
  quicly_error_t err = quic_quicly_try_establish (qctx);
  /* ctx might be invalidated */
  qctx = quic_quicly_get_conn_ctx (stream->conn);
  sctx = quic_quicly_get_quic_ctx (sctx_id, thread_index);
  QUIC_DBG (2, "qctx->c_s_index %u, qctx->c_c_index %u", qctx->c_s_index,
	    qctx->c_c_index);

  if (qctx->c_s_index == QUIC_SESSION_INVALID || (qctx->flags & QUIC_F_NO_APP_SESSION))
    {
      QUIC_DBG (2, "Invalid session index on quic c_index %u",
		qctx->c_c_index);
      quic_ctx_free (quic_quicly_main.qm, sctx);
      quic_quicly_reject_stream (stream);
      return err;
    }
  stream_session = session_alloc (qctx->c_thread_index);
  stream_session->flags |= SESSION_F_STREAM;
  QUIC_DBG (2, "ACCEPTED stream_session 0x%lx ctx %u",
	    session_handle (stream_session), sctx_id);
  sctx->parent_app_wrk_id = qctx->parent_app_wrk_id;
  sctx->parent_app_id = qctx->parent_app_id;
  sctx->crypto_owner_app_wrk_id = qctx->crypto_owner_app_wrk_id;
  sctx->quic_connection_ctx_id = qctx->c_c_index;
  sctx->c_c_index = sctx_id;
  sctx->c_s_index = stream_session->session_index;
  sctx->stream = stream;
  sctx->stream_id = stream->stream_id;
  sctx->c_flags |= TRANSPORT_CONNECTION_F_NO_LOOKUP;
  /* Start TX-drained so RX consumption can schedule receive-window updates
   * before the first application write. */
  sctx->flags |= QUIC_F_IS_STREAM | QUIC_F_STREAM_TX_DRAINED;
  sctx->crypto_context_index = qctx->crypto_context_index;
  sctx->udp_session_handle = qctx->udp_session_handle;

  if (quicly_stream_is_unidirectional (stream->stream_id))
    stream_session->flags |= SESSION_F_UNIDIRECTIONAL;

  stream_data = (quic_stream_data_t *) stream->data;
  stream_data->ctx_id = sctx_id;
  stream_data->thread_index = sctx->c_thread_index;
  stream_data->app_rx_data_len = 0;
  stream_data->app_tx_data_len = 0;

  stream_session->session_state = SESSION_STATE_CREATED;
  stream_session->app_wrk_index = sctx->parent_app_wrk_id;
  stream_session->connection_index = sctx->c_c_index;
  stream_session->session_type =
    session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, qctx->udp_is_ip4);
  quic_session = session_get (qctx->c_s_index, qctx->c_thread_index);
  stream_session->listener_handle = listen_session_get_handle (quic_session);

  app_wrk = app_worker_get (stream_session->app_wrk_index);
  if ((rv = app_worker_init_connected (app_wrk, stream_session)))
    {
      quic_stat_add (quic_quicly_main.qm, QUIC_STAT_STREAM_FIFO_ALLOC_FAILED, 1);
      QUIC_ERR ("failed to allocate fifos");
      /* App never saw the stream, so release it and reject it. Failing the
       * open would leave quicly's stream counts inconsistent */
      session_free (stream_session);
      quic_ctx_free (quic_quicly_main.qm, sctx);
      quic_quicly_reject_stream (stream);
      return 0;
    }
  svm_fifo_add_want_deq_ntf (stream_session->rx_fifo,
			     SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL |
			       SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY);
  svm_fifo_init_ooo_lookup (stream_session->rx_fifo, 0 /* ooo enq */);
  svm_fifo_init_ooo_lookup (stream_session->tx_fifo, 1 /* ooo deq */);

  stream_session->session_state = SESSION_STATE_ACCEPTING;
  if ((rv = app_worker_accept_notify (app_wrk, stream_session)))
    {
      QUIC_ERR ("failed to notify accept worker app");
      return -1; /* close connection */
    }

  return 0;
}

static void
quic_quicly_enter_draining (quic_ctx_t *ctx)
{
  session_t *udp_session = session_get_from_handle (ctx->udp_session_handle);

  quic_stat_add (quic_quicly_main.qm, QUIC_STAT_RX_STATELESS_RESET, 1);
  if (ctx->peer_close.type == QUIC_PEER_CLOSE_NONE)
    ctx->peer_close = (quic_peer_close_t) { .type = QUIC_PEER_CLOSE_STATELESS_RESET };
  if (ctx->conn_state == QUIC_CONN_STATE_HANDSHAKE)
    quic_quicly_count_handshake_failure (ctx, 0);
  ctx->opaque = QUIC_QUICLY_RX_STATE_DRAINING;
  svm_fifo_dequeue_drop_all (udp_session->tx_fifo);
}

static void
quic_quicly_on_closed (quicly_closed_t *self, quicly_conn_t *conn)
{
  const char *reason;
  uint64_t frame_type;
  int is_remote;
  quicly_error_t code = quicly_get_close_reason (conn, &frame_type, &reason, &is_remote);

  if (!is_remote)
    {
      /* Match the transport errors quicly sends on the wire. */
      if (code == QUICLY_ERROR_STATE_EXHAUSTION)
	code = QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
      else if (code && PTLS_ERROR_GET_CLASS (code) == PTLS_ERROR_CLASS_SELF_ALERT)
	code = QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ERROR_TO_ALERT (code));
      else if (code && !QUICLY_ERROR_IS_QUIC (code))
	code = QUICLY_TRANSPORT_ERROR_INTERNAL;

      if ((u64) code > (u64) QUICLY_TRANSPORT_ERROR_NONE && QUICLY_ERROR_IS_QUIC_TRANSPORT (code))
	{
	  quic_stat_add (quic_quicly_main.qm, QUIC_STAT_LOCAL_TRANSPORT_CLOSE, 1);
	  QUIC_DBG (2,
		    "Local QUIC transport error 0x%lx (%U), frame type 0x%lx, reason %s, thread %u",
		    QUICLY_ERROR_GET_ERROR_CODE (code), quic_quicly_format_err, code, frame_type,
		    reason, vlib_get_thread_index ());
	}
      return;
    }

  quic_ctx_t *ctx = quic_quicly_get_conn_ctx (conn);
  if (PTLS_ERROR_GET_CLASS (code) == PTLS_ERROR_CLASS_PEER_ALERT)
    code = QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ERROR_TO_ALERT (code));

  bool is_quic_error = QUICLY_ERROR_IS_QUIC (code);

  if (code == QUICLY_ERROR_RECEIVED_STATELESS_RESET)
    quic_quicly_enter_draining (ctx);
  else if (is_quic_error)
    quic_stat_add (quic_quicly_main.qm, QUIC_STAT_PEER_CONNECTION_CLOSE, 1);

#if QUIC_DEBUG >= 2
  if (ctx->c_s_index == QUIC_SESSION_INVALID)
    {
      clib_warning ("Unopened Session closed by peer: error %U, reason %s, "
		    "ctx_index %u, thread %u",
		    quic_quicly_format_err, code, reason, ctx->c_c_index, ctx->c_thread_index);
    }
  else
    {
      session_t *quic_session = session_get (ctx->c_s_index, ctx->c_thread_index);
      clib_warning ("Session closed by peer: session 0x%lx, error %U, reason "
		    "%s, ctx_index %u, thread %u",
		    session_handle (quic_session), quic_quicly_format_err, code, reason,
		    ctx->c_c_index, ctx->c_thread_index);
    }
#endif
  if (ctx->conn_state == QUIC_CONN_STATE_HANDSHAKE)
    {
      if (ctx->handshake_error == QUIC_QUICLY_HANDSHAKE_UNCLASSIFIED)
	{
	  switch (code)
	    {
	    case QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ALERT_NO_APPLICATION_PROTOCOL):
	      ctx->handshake_error = QUIC_QUICLY_HANDSHAKE_ALPN;
	      break;
	    case QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ALERT_BAD_CERTIFICATE):
	    case QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ALERT_UNSUPPORTED_CERTIFICATE):
	    case QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ALERT_CERTIFICATE_REVOKED):
	    case QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ALERT_CERTIFICATE_EXPIRED):
	    case QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ALERT_CERTIFICATE_UNKNOWN):
	    case QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ALERT_UNKNOWN_CA):
	    case QUICLY_TRANSPORT_ERROR_CRYPTO (PTLS_ALERT_CERTIFICATE_REQUIRED):
	      ctx->handshake_error = QUIC_QUICLY_HANDSHAKE_CERTIFICATE;
	      break;
	    }
	}
      QUIC_DBG (2, "Handshake failed: ctx_index %u, thread %u", ctx->c_c_index,
		ctx->c_thread_index);
      return;
    }
  ctx->conn_state = QUIC_CONN_STATE_PASSIVE_CLOSING;
  if (ctx->c_s_index != QUIC_SESSION_INVALID)
    {
      if (is_quic_error)
	{
	  ctx->app_err_code = QUICLY_ERROR_GET_ERROR_CODE (code);
	  ctx->peer_close = (quic_peer_close_t) {
	    .type = QUICLY_ERROR_IS_QUIC_APPLICATION (code) ? QUIC_PEER_CLOSE_APPLICATION :
							      QUIC_PEER_CLOSE_TRANSPORT,
	    .error_code = ctx->app_err_code,
	  };
	}
      session_transport_closing_notify (&ctx->connection);
    }
  quic_quicly_close_retained_streams (ctx);
}

static void
quic_quicly_get_time (quicly_now_t *self, double *now)
{
  *now = quic_wrk_ctx_get (quic_quicly_main.qm, vlib_get_thread_index ())->time_now;
}

static quicly_stream_open_t on_stream_open = { quic_quicly_on_stream_open };
static quicly_closed_t on_closed = { quic_quicly_on_closed };
static quicly_now_t quicly_vpp_now_cb = { quic_quicly_get_time };

static void
quic_quicly_crypto_context_release (u32 crctx_ndx, u8 thread_index)
{
  quic_quicly_crypto_context_free (crctx_ndx);
}

static quic_crypto_context_t *
quic_quicly_get_crypto_context (quic_ctx_t *ctx)
{
  quic_quicly_crypto_ctx_t *crctx = quic_quicly_crypto_context_get (ctx->crypto_context_index);
  return &crctx->ctx;
}

static_always_inline int
quic_quicly_crypto_ctx_get_or_init (quic_ctx_t *ctx)
{
  quic_quicly_crypto_ctx_t *crctx = quic_quicly_crypto_context_get_or_alloc (ctx);
  if (PREDICT_FALSE (!crctx))
    return SESSION_E_INVALID;
  if (PREDICT_FALSE (!crctx->quicly_ctx.stream_open))
    {
      crctx->quicly_ctx.stream_open = &on_stream_open;
      crctx->quicly_ctx.closed = &on_closed;
      crctx->quicly_ctx.now = &quicly_vpp_now_cb;
    }
  return 0;
}

static int
quic_quicly_crypto_context_acquire_listen (quic_ctx_t *ctx)
{
  /* for server we init data (or reuse existing) when app start listen */
  return quic_quicly_crypto_ctx_get_or_init (ctx);
}

static int
quic_quicly_crypto_context_acquire_accept (quic_ctx_t *ctx)
{
  quic_ctx_t *lctx;
  quic_quicly_crypto_ctx_t *crctx;

  /* listener already created data */
  lctx = quic_quicly_get_quic_ctx (ctx->listener_ctx_id, 0);
  ctx->crypto_context_index = lctx->crypto_context_index;
  crctx = quic_quicly_crypto_context_get (ctx->crypto_context_index);
  quic_quicly_crypto_context_reserve_data (crctx);
  return 0;
}

static int
quic_quicly_crypto_context_acquire_connect (quic_ctx_t *ctx)
{
  /* connects are always done from same thread, init data for all workers here if needed because it
   * needs to stay same once used in quicly connection */
  return quic_quicly_crypto_ctx_get_or_init (ctx);
}

static void
quic_quicly_connection_migrate (quic_ctx_t *ctx)
{
  quic_quicly_crypto_ctx_t *crctx;

  /* increment ref count to be sure data is not freed before we process migrate rpc */
  crctx = quic_quicly_crypto_context_get (ctx->crypto_context_index);
  quic_quicly_crypto_context_reserve_data (crctx);
}

static void
quic_quicly_connection_migrate_rpc (quic_ctx_t *ctx)
{
  u32 new_ctx_index, thread_index = vlib_get_thread_index ();
  quic_ctx_t *new_ctx;
  quicly_conn_t *conn;
  session_t *udp_session;

  new_ctx_index = quic_ctx_alloc (quic_quicly_main.qm, thread_index);
  new_ctx = quic_quicly_get_quic_ctx (new_ctx_index, thread_index);

  QUIC_DBG (
    2, "Migrate conn (ctx_index %u, thread %u) to new_ctx_index %u, thread %u",
    ctx->c_c_index, ctx->c_thread_index, new_ctx_index, thread_index);

  clib_memcpy (new_ctx, ctx, sizeof (quic_ctx_t));
  clib_mem_free (ctx);

  new_ctx->c_thread_index = thread_index;
  new_ctx->c_c_index = new_ctx_index;

  conn = new_ctx->conn;
  quic_quicly_store_conn_ctx (conn, new_ctx);
  new_ctx->timers[QUIC_TIMER_TX] = QUIC_TIMER_HANDLE_INVALID;

  quic_quicly_reschedule_ctx (new_ctx);

  udp_session = session_get_from_handle (new_ctx->udp_session_handle);
  udp_session->opaque = new_ctx_index;
  udp_session->tx_fifo->shr->min_alloc =
    clib_min (QUIC_QUICLY_TX_FIFO_MIN_ALLOC_CAP, udp_session->tx_fifo->shr->min_alloc);

  /* app might detach meanwhile */
  if (session_half_open_migrated_notify (&new_ctx->connection))
    {
      quicly_error_t err = quic_quicly_conn_app_init_failed (new_ctx, "app detach");
      if (err)
	quic_quicly_abort_connection (new_ctx, err);
      return;
    }
  session_migrate_accept (udp_session);
}

static bool
quic_quicly_stateless_reset (session_handle_t udp_session_handle, quic_quicly_rx_packet_ctx_t *pctx)
{
  /* short header packet; potentially a dead connection. No need to check the
   * length of the incoming packet, because loop is prevented by authenticating
   * the CID (by checking thread_id). If the peer is also sending a
   * reset, then the next CID is highly likely to contain a non-authenticating
   * CID, ... */
  QUIC_DBG (2, "Sending stateless reset");
  quic_quicly_main_t *qqm = &quic_quicly_main;
  session_t *udp_session;
  quicly_context_t *quicly_ctx;

  quicly_ctx = quic_quicly_get_quicly_ctx_from_udp (udp_session_handle);
  udp_session = session_get_from_handle (udp_session_handle);

  u8 *payload = qqm->tx_bufs[udp_session->thread_index];
  size_t payload_len =
    quicly_send_stateless_reset (quicly_ctx, pctx->packet.cid.dest.encrypted.base, payload);
  if (payload_len == 0 || quic_quicly_enqueue_dgram (udp_session, payload, payload_len))
    return false;

  quic_stat_add (qqm->qm, QUIC_STAT_TX_STATELESS_RESET, 1);
  quic_quicly_set_udp_tx_evt (udp_session);
  return true;
}

static_always_inline quic_ctx_t *
quic_quicly_get_quic_ctx_if_valid (u32 ctx_index,
				   clib_thread_index_t thread_index)
{
  quic_worker_ctx_t *wrk_ctx =
    quic_wrk_ctx_get (quic_quicly_main.qm, thread_index);

  if (pool_is_free_index (wrk_ctx->ctx_pool, ctx_index))
    return 0;
  return pool_elt_at_index (wrk_ctx->ctx_pool, ctx_index);
}

static void
quic_quicly_on_app_closed (u32 ctx_index, clib_thread_index_t thread_index)
{
  quic_ctx_t *ctx =
    quic_quicly_get_quic_ctx_if_valid (ctx_index, thread_index);
  if (!ctx)
    {
      return;
    }
  ctx->flags |= QUIC_F_APP_CLOSED;
  /* Connections closed before their handshake completes have no session */
  QUIC_DBG (2, "App closing ctx_index %u", ctx->c_c_index);
  if (quic_ctx_is_stream (ctx))
    {
      session_t *stream_session = session_get (ctx->c_s_index, ctx->c_thread_index);
      if (!ctx->stream)
	{
	  QUIC_DBG (
	    2,
	    "App confirm stream close going to free ctx: stream_session handle 0x%lx, ctx_index %u "
	    "thread_index %u",
	    session_handle (session_get (ctx->c_s_index, ctx->c_thread_index)), ctx->c_c_index,
	    ctx->c_thread_index);
	  quic_quicly_stream_delete (ctx);
	  return;
	}
      quicly_stream_t *stream = ctx->stream;
      if (!quicly_stream_has_send_side (quicly_is_client (stream->conn),
					stream->stream_id))
	{
	  QUIC_ERR ("stream doesn't have send side: ctx_index %u, thread %u",
		    ctx_index, thread_index);
	  return;
	}
      if (!quicly_sendstate_is_open (&stream->sendstate))
	{
	  QUIC_DBG (2, "send side already closed");
	  return;
	}
      QUIC_DBG (2, "App closed stream, ctx_index %u thread_index %u", ctx->c_c_index,
		ctx->c_thread_index);
      ctx->flags |= QUIC_F_APP_CLOSED_TX;
      quic_quicly_stream_shutdown_tx (ctx, stream_session);
      return;
    }

  switch (ctx->conn_state)
    {
    case QUIC_CONN_STATE_OPENED:
    case QUIC_CONN_STATE_HANDSHAKE:
    case QUIC_CONN_STATE_READY:
      {
	quicly_error_t err = quic_quicly_start_close (ctx, ctx->app_err_code, "shutting down");
	if (err)
	  quic_quicly_abort_connection (ctx, err);
	break;
      }
    case QUIC_CONN_STATE_PASSIVE_CLOSING:
      ctx->conn_state = QUIC_CONN_STATE_PASSIVE_CLOSING_APP_CLOSED;
      /* send_packets will eventually return an error, we delete the conn at
	 that point */
      break;
    case QUIC_CONN_STATE_PASSIVE_CLOSING_QUIC_CLOSED:
      quic_quicly_connection_delete (ctx);
      break;
    case QUIC_CONN_STATE_ACTIVE_CLOSING:
    case QUIC_CONN_STATE_CLOSED:
      break;
    default:
      QUIC_ERR ("Trying to close conn in state %d", ctx->conn_state);
      break;
    }
}

static void
quic_quicly_on_app_half_closed (u32 ctx_index, clib_thread_index_t thread_index, u8 is_rx)
{
  session_t *stream_session;
  quic_ctx_t *ctx;
  quicly_stream_t *stream;

  ctx = quic_quicly_get_quic_ctx_if_valid (ctx_index, thread_index);
  if (!ctx)
    {
      return;
    }
  if (!quic_ctx_is_stream (ctx))
    {
      QUIC_ERR ("Trying to half-close connection");
      return;
    }
  stream = ctx->stream;
  if (!stream)
    return;
  if (is_rx)
    {
      if (!quicly_stream_has_receive_side (quicly_is_client (stream->conn), stream->stream_id))
	{
	  QUIC_ERR ("Trying to half-close stream without receive side");
	  return;
	}
      if (ctx->flags & QUIC_F_APP_CLOSED_RX)
	return;

      ctx->flags |= QUIC_F_APP_CLOSED_RX;
      if (!quicly_recvstate_transfer_complete (&stream->recvstate))
	{
	  quicly_request_stop (stream,
			       QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (ctx->app_err_code_rx));
	  quic_quicly_reschedule_ctx (
	    quic_quicly_get_quic_ctx (ctx->quic_connection_ctx_id, ctx->c_thread_index));
	}
      return;
    }

  if (!quicly_stream_has_send_side (quicly_is_client (stream->conn),
				    stream->stream_id))
    {
      QUIC_ERR ("Trying to half-close stream without send side");
      return;
    }
  if (!quicly_sendstate_is_open (&stream->sendstate))
    {
      QUIC_DBG (2, "send side already closed");
      return;
    }

  stream_session = session_get (ctx->c_s_index, ctx->c_thread_index);
  QUIC_DBG (2, "App half-closing session 0x%lx ctx_index %u", session_handle (stream_session),
	    ctx->c_c_index);
  ctx->flags |= QUIC_F_APP_CLOSED_TX;
  quic_quicly_stream_shutdown_tx (ctx, stream_session);
}

static void
quic_quicly_on_app_reset (u32 ctx_index, clib_thread_index_t thread_index)
{
  quic_ctx_t *ctx;
  quicly_stream_t *stream;

  ctx = quic_quicly_get_quic_ctx_if_valid (ctx_index, thread_index);
  if (!ctx)
    {
      return;
    }
  if (!quic_ctx_is_stream (ctx))
    {
      /* quic has no connection reset, close it */
      quic_quicly_on_app_closed (ctx_index, thread_index);
      return;
    }

  QUIC_DBG (2,
	    "App reset session 0x%lx ctx_index %u, app proto error code 0x%lx",
	    session_handle (session_get (ctx->c_s_index, ctx->c_thread_index)),
	    ctx->c_c_index, ctx->app_err_code);
  ctx->flags |= QUIC_F_APP_CLOSED;
  /* stream might get destroyed by quicly meanwhile */
  if (!ctx->stream)
    {
      quic_quicly_stream_delete (ctx);
      return;
    }
  stream = ctx->stream;
  if (quicly_stream_has_receive_side (quicly_is_client (stream->conn),
				      stream->stream_id) &&
      !quicly_recvstate_transfer_complete (&stream->recvstate))
    {
      quicly_request_stop (
	stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (ctx->app_err_code));
    }
  if (quicly_stream_has_send_side (quicly_is_client (stream->conn),
				   stream->stream_id) &&
      !quicly_sendstate_transfer_complete (&stream->sendstate))
    {
      quicly_reset_stream (
	stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (ctx->app_err_code));
    }

  /* schedule reset frames explicitly, it may never be sent otherwise */
  quic_quicly_reschedule_ctx (
    quic_quicly_get_quic_ctx (ctx->quic_connection_ctx_id, ctx->c_thread_index));
}

static quic_quicly_rx_error_t
quic_quicly_accept_connection (quic_ctx_t *ctx, quic_quicly_rx_packet_ctx_t *pctx,
			       struct sockaddr *src_addr)
{
  quicly_context_t *quicly_ctx;
  quicly_conn_t *conn;
  quicly_state_t quicly_state;
  quicly_error_t rv;
  quic_quicly_main_t *qqm = &quic_quicly_main;
  quic_main_t *qm = qqm->qm;
  session_t *udp_session;

  QUIC_DBG (2, "Accept connection: pkt ctx_index %u, thread %u", ctx->c_c_index,
	    ctx->c_thread_index);

  ASSERT (ctx->c_s_index == QUIC_SESSION_INVALID);

  udp_session = session_get_from_handle (ctx->udp_session_handle);
  udp_session->tx_fifo->shr->min_alloc =
    clib_min (QUIC_QUICLY_TX_FIFO_MIN_ALLOC_CAP, udp_session->tx_fifo->shr->min_alloc);

  quicly_ctx = quic_quicly_get_quicly_ctx_from_ctx (ctx);
  rv = quicly_accept (&conn, quicly_ctx, NULL, src_addr, &pctx->packet, NULL,
		      &qqm->next_cid[ctx->c_thread_index], NULL,
		      (void *) (((u64) ctx->c_thread_index) << 32 | (u64) ctx->c_c_index));
  quic_mvt.conn_accept_timer_stop (quic_wrk_ctx_get (qm, ctx->c_thread_index), ctx);
  if (rv)
    {
      /* Invalid packet, pass */
      ASSERT (conn == NULL);
      if (rv == QUICLY_ERROR_DECRYPTION_FAILED)
	quic_stat_add (qm, QUIC_STAT_RX_DECRYPT_FAILED, 1);
      else if (!quic_quicly_count_resource_error (rv) &&
	       QUICLY_PACKET_IS_INITIAL (pctx->packet.octets.base[0]) &&
	       quicly_is_supported_version (pctx->packet.version))
	quic_stat_add (qm, QUIC_STAT_RX_INITIAL_REJECTED, 1);
      QUIC_ERR ("Accept connection: failed with %U", quic_quicly_format_err, rv);
      quic_quicly_connection_delete (ctx);
      return QUIC_QUICLY_RX_ERROR_CRITICAL;
    }
  ASSERT (conn != NULL);

  ++qqm->next_cid[ctx->c_thread_index].master_id;
  ctx->conn = conn;
  ctx->opaque = quic_quicly_crypto_engine_is_vpp () ? QUIC_QUICLY_RX_STATE_HANDSHAKE_VPP_CRYPTO :
						      QUIC_QUICLY_RX_STATE_HANDSHAKE;
  quic_stat_add (qm, QUIC_STAT_ACCEPTED_CONNECTION, 1);

  QUIC_DBG (2, "Accept connection: ctx_index %u, thread %u", ctx->c_c_index, ctx->c_thread_index);

  quicly_state = quicly_get_state (conn);
  /* A failed close can leave quicly_accept returning success in ACCEPTING. */
  if (quicly_state == QUICLY_STATE_ACCEPTING || quic_quicly_close_reason_missing (conn))
    {
      quic_quicly_count_handshake_failure (ctx, PTLS_ERROR_NO_MEMORY);
      quic_quicly_connection_delete (ctx);
      return QUIC_QUICLY_RX_ERROR_CRITICAL;
    }

  /* if handshake failed (e.g. ALPN negotiation failed) quicly connection is in
   * closing state, in this case we don't need to create session and notify
   * app, connection will be closed when error response is sent */
  if (quicly_state >= QUICLY_STATE_CLOSING)
    {
      quic_quicly_count_handshake_failure (ctx, 0);
      QUIC_DBG (2, "Handshake failed, closing: ctx_index %u, thread %u",
		ctx->c_c_index, ctx->c_thread_index);
      ctx->conn_state = QUIC_CONN_STATE_ACTIVE_CLOSING;
      return QUIC_QUICLY_RX_ERROR_WARNING;
    }
  if (!quic_quicly_handshake_is_complete (conn))
    {
      QUIC_DBG (2, "Handshake not yet completed: ctx_index %u, thread %u", ctx->c_c_index,
		ctx->c_thread_index);
      ctx->conn_state = QUIC_CONN_STATE_HANDSHAKE;
      return QUIC_QUICLY_RX_ERROR_NONE;
    }

  ctx->opaque = quic_quicly_crypto_engine_is_vpp () ? QUIC_QUICLY_RX_STATE_READY_VPP_CRYPTO :
						      QUIC_QUICLY_RX_STATE_READY;
  rv = quic_quicly_on_quic_session_accepted (ctx);
  if (rv)
    {
      quic_quicly_abort_connection (ctx, rv);
      return QUIC_QUICLY_RX_ERROR_CRITICAL;
    }
  return QUIC_QUICLY_RX_ERROR_NONE;
}

static int
quic_quicly_match_stateless_reset (quicly_conn_t *conn, quicly_decoded_packet_t *packet)
{
  const struct _st_quicly_conn_public_t *conn_public =
    (const struct _st_quicly_conn_public_t *) conn;
  const quicly_remote_cid_set_t *peers = &conn_public->remote.cid_set;
  const u8 *token;

  if (packet->octets.len < QUIC_QUICLY_RX_STATELESS_RESET_MIN_LEN ||
      packet->octets.len != packet->datagram_size ||
      QUICLY_PACKET_IS_LONG_HEADER (packet->octets.base[0]))
    return 0;

  token = packet->octets.base + packet->octets.len - QUICLY_STATELESS_RESET_TOKEN_LEN;
  for (u32 i = 0; i < ARRAY_LEN (peers->cids); i++)
    {
      const quicly_remote_cid_t *cid = &peers->cids[i];

      if (cid->state == QUICLY_REMOTE_CID_IN_USE &&
	  ptls_mem_equal (cid->stateless_reset_token, token, QUICLY_STATELESS_RESET_TOKEN_LEN))
	{
	  packet->_is_stateless_reset_cached = QUICLY__DECODED_PACKET_CACHED_IS_STATELESS_RESET;
	  return 1;
	}
    }
  return 0;
}

static int
quic_quicly_has_unsupported_version (const u8 *data, size_t len)
{
  const size_t dcid_len_offset = 1 + sizeof (u32);

  if (len < dcid_len_offset + 2 || !QUICLY_PACKET_IS_LONG_HEADER (data[0]))
    return 0;

  size_t scid_len_offset = dcid_len_offset + 1 + data[dcid_len_offset];
  if (scid_len_offset >= len || data[scid_len_offset] > len - scid_len_offset - 1)
    return 0;

  u32 version = clib_net_to_host_u32 (clib_mem_unaligned (data + 1, u32));
  return version && !quicly_is_supported_version (version);
}

static_always_inline int
quic_quicly_process_one_rx_dgram (quic_ctx_t *ctx, quicly_context_t *quicly_ctx,
				  svm_fifo_t *rx_fifo, u32 data_length, u32 fifo_offset,
				  u32 *packets_num, quic_quicly_rx_dgram_ctx_t *dctx,
				  quic_quicly_rx_packet_ctx_t **unroutable)
{
  clib_thread_index_t thread_index = ctx->c_thread_index;
  size_t plen;
  int rv;
  quic_quicly_rx_packet_ctx_t *pctx;
  quic_quicly_main_t *qqm = &quic_quicly_main;

  ASSERT (ctx->conn || (ctx->opaque == QUIC_QUICLY_RX_STATE_ACCEPT &&
			ctx->conn_state == QUIC_CONN_STATE_OPENED));

  if (PREDICT_FALSE (!data_length))
    {
      quic_stat_add (qqm->qm, QUIC_STAT_RX_DGRAM_EMPTY, 1);
      return 1;
    }

  if (PREDICT_FALSE (data_length > sizeof (dctx->data)))
    {
      QUIC_ERR ("UDP datagram too large: %u bytes", data_length);
      quic_stat_add (qqm->qm, QUIC_STAT_RX_DGRAM_TOO_LARGE, 1);
      return 1;
    }

  rv = svm_fifo_peek (rx_fifo, fifo_offset, data_length, dctx->data);
  ASSERT (rv == data_length);

  size_t off = 0;

  /* quic packets might be coalesced into single udp datagram */
  while (off < data_length)
    {
      size_t packet_start = off;

      /* Finish this datagram even if it exceeds the usual batch capacity. */
      if (PREDICT_FALSE (*packets_num == vec_len (qqm->rx_packets[thread_index])))
	vec_validate (qqm->rx_packets[thread_index], *packets_num);
      pctx = vec_elt_at_index (qqm->rx_packets[thread_index], *packets_num);
      plen = quicly_decode_packet (quicly_ctx, &pctx->packet, dctx->data, data_length, &off);

      if (PREDICT_FALSE (plen == SIZE_MAX))
	{
	  /* Quicly can reject an unknown version's CID after parsing the invariant header. */
	  if (quic_quicly_has_unsupported_version (dctx->data + packet_start,
						   data_length - packet_start))
	    quic_stat_add (qqm->qm, QUIC_STAT_RX_UNSUPPORTED_VERSION, 1);
	  else
	    quic_stat_add (qqm->qm, QUIC_STAT_RX_DECODE_FAILED, 1);
	  QUIC_ERR ("packet decode failed");
	  return 1;
	}

      /* Quicly can decode an unknown version's invariant header. Skip the
       * version lookup for v1 and version 0 (short headers and Version Negotiation). */
      if (PREDICT_FALSE (pctx->packet.version > QUICLY_PROTOCOL_VERSION_1) &&
	  !quicly_is_supported_version (pctx->packet.version))
	quic_stat_add (qqm->qm, QUIC_STAT_RX_UNSUPPORTED_VERSION, 1);
      (*packets_num)++;

      if (ctx->conn)
	{
	  const quicly_cid_plaintext_t *our_cid = quicly_get_master_id (ctx->conn);
	  if (our_cid->master_id != pctx->packet.cid.dest.plaintext.master_id ||
	      our_cid->thread_id != pctx->packet.cid.dest.plaintext.thread_id)
	    {
	      if (QUICLY_PACKET_IS_LONG_HEADER (pctx->packet.octets.base[0]))
		{
		  const quicly_cid_t *odcid = quicly_get_original_dcid (ctx->conn);
		  if (!(odcid->len == pctx->packet.cid.dest.encrypted.len &&
			0 == clib_memcmp (odcid->cid, pctx->packet.cid.dest.encrypted.base,
					  odcid->len)))
		    goto cid_mismatch;
		}
	      else
		goto cid_mismatch;
	    }
	}
      else
	{
	  if (!pctx->packet.cid.dest.might_be_client_generated ||
	      !QUICLY_PACKET_IS_LONG_HEADER (pctx->packet.octets.base[0]))
	    goto cid_mismatch;
	}
    }
  return 0;

cid_mismatch:
  /* End the batch here so earlier packets can update the peer CID set first. */
  *unroutable = pctx;
  return 1;
}

static int
quic_quicly_connect (quic_ctx_t *ctx, u32 ctx_index,
		     clib_thread_index_t thread_index, struct sockaddr *sa)
{
  quic_quicly_crypto_ctx_t *crctx = quic_quicly_crypto_context_get (ctx->crypto_context_index);
  ptls_handshake_properties_t hs_properties = {
    .client.negotiated_protocols.list = crctx->alpn_list,
    .client.negotiated_protocols.count = crctx->alpn_count,
  };
  quic_quicly_main_t *qqm = &quic_quicly_main;
  quicly_error_t ret;
  session_t *udp_session;
  size_t num_packets = 1;
  quicly_conn_t *conn;
  quicly_address_t quicly_rmt_ip, quicly_lcl_ip;
  struct iovec *packets = qqm->tx_packets[ctx->c_thread_index];
  u8 *buf = qqm->tx_bufs[ctx->c_thread_index];

  ctx->opaque = quic_quicly_crypto_engine_is_vpp () ? QUIC_QUICLY_RX_STATE_HANDSHAKE_VPP_CRYPTO :
						      QUIC_QUICLY_RX_STATE_HANDSHAKE;

  udp_session = session_get_from_handle (ctx->udp_session_handle);
  udp_session->tx_fifo->shr->min_alloc =
    clib_min (QUIC_QUICLY_TX_FIFO_MIN_ALLOC_CAP, udp_session->tx_fifo->shr->min_alloc);

  ret = quicly_connect ((quicly_conn_t **) &ctx->conn, &crctx->quicly_ctx,
			(char *) ctx->srv_hostname, sa, NULL, &qqm->next_cid[thread_index],
			ptls_iovec_init (NULL, 0), &hs_properties, NULL,
			(void *) (((u64) ctx->c_thread_index) << 32 | (u64) ctx->c_c_index));
  ++qqm->next_cid[thread_index].master_id;
  if (PREDICT_FALSE (ret))
    goto handshake_failed;

  conn = ctx->conn;
  quic_stat_add (qqm->qm, QUIC_STAT_OPENED_CONNECTION, 1);

  ret = quic_quicly_send (conn, &quicly_rmt_ip, &quicly_lcl_ip, packets, &num_packets, buf,
			  QUIC_MAX_PACKET_SIZE);
  if (PREDICT_FALSE (ret))
    goto handshake_failed;

  if (num_packets &&
      !quic_quicly_enqueue_dgram (udp_session, packets[0].iov_base, packets[0].iov_len))
    quic_quicly_set_udp_tx_evt (udp_session);
  quic_quicly_reschedule_ctx (ctx);
  return 0;

handshake_failed:
  quic_quicly_connection_closed (ctx, ret);
  return 0;
}

static quic_stream_id_t
quic_quicly_stream_get_stream_id (quic_ctx_t *ctx)
{
  quicly_stream_t *stream = (quicly_stream_t *) ctx->stream;

  return stream ? stream->stream_id : QUIC_INVALID_STREAM_ID;
}

static u8 *
quic_quicly_format_tx_credit (u8 *s, u64 limit, u64 used)
{
  u64 credit = limit - clib_min (limit, used);

  return format (s, " tx flow control: limit %lu used %lu credit %lu\n", limit, used, credit);
}

static const char *
quic_quicly_sender_state_name (quicly_sender_state_t state)
{
  static const char *const sender_states[] = {
    [QUICLY_SENDER_STATE_NONE] = "none",
    [QUICLY_SENDER_STATE_SEND] = "pending",
    [QUICLY_SENDER_STATE_UNACKED] = "unacked",
    [QUICLY_SENDER_STATE_ACKED] = "acked",
  };

  return (u32) state < ARRAY_LEN (sender_states) ? sender_states[state] : "unknown";
}

static u8 *
quic_quicly_format_received_ranges (u8 *s, const quicly_bplus_ranges_node_t *node, u8 height)
{
  if (height == 1)
    {
      for (u32 i = 0; i < ARRAY_LEN (node->ranges) && node->ranges[i].start != UINT64_MAX; i++)
	s = format (s, " [%lu - %lu]", node->ranges[i].start, node->ranges[i].end);
      return s;
    }

  s = quic_quicly_format_received_ranges (s, node->children[0], height - 1);
  for (u32 i = 1; i < ARRAY_LEN (node->children) && node->keys[i] != UINT64_MAX; i++)
    s = quic_quicly_format_received_ranges (s, node->children[i], height - 1);
  return s;
}

static u8 *
quic_quicly_format_stream_stats (u8 *s, va_list *args)
{
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);
  quicly_stream_t *stream = (quicly_stream_t *) ctx->stream;
  quic_stream_data_t *stream_data;
  u32 i;

  if (!stream)
    s = format (s, " destroyed\n");
  else
    {
      stream_data = (quic_stream_data_t *) stream->data;
      s =
	format (s, " rcv-wnd %u app_rx_data_len %u app_tx_data_len %u\n", stream->_recv_aux.window,
		stream_data->app_rx_data_len, stream_data->app_tx_data_len);
      int is_client = quicly_is_client (stream->conn);
      if (quicly_stream_has_receive_side (is_client, stream->stream_id))
	{
	  quicly_sender_state_t stop_state = stream->_send_aux.stop_sending.sender_state;

	  s = format (s, " app-rx-closed %s\n",
		      (ctx->flags & (QUIC_F_APP_CLOSED | QUIC_F_APP_CLOSED_RX)) ? "yes" : "no");
	  if (stop_state != QUICLY_SENDER_STATE_NONE)
	    s = format (s, " stop-sending-frame %s error-code 0x%lx\n",
			quic_quicly_sender_state_name (stop_state),
			stream->_send_aux.stop_sending.error_code);
	  if (quicly_recvstate_transfer_complete (&stream->recvstate))
	    s = format (s, " rcv-side-closed\n");
	  s = format (s, " received-ranges");
	  const quicly_bplus_ranges_t *received = &stream->recvstate.received;
	  s = quic_quicly_format_received_ranges (s, received->root, received->height);
	  s = format (s, "\n");
	  s = format (s, " data-offset %lu\n", stream->recvstate.data_off);
	  if (stream->recvstate.eos != UINT64_MAX)
	    s = format (s, " eos-offset %lu\n", stream->recvstate.eos);
	}
      if (quicly_stream_has_send_side (is_client, stream->stream_id))
	{
	  quicly_sendstate_t *sendstate = &stream->sendstate;

	  s = quic_quicly_format_tx_credit (s, stream->_send_aux.max_stream_data,
					    stream->sendstate.size_inflight);
	  s = format (s, " streams-blocked %s stream-data-blocked-frame %s\n",
		      stream->streams_blocked ? "yes" : "no",
		      quic_quicly_sender_state_name (stream->_send_aux.blocked));
	  s = format (s, " app-tx-closed %s tx-drained %s\n",
		      (ctx->flags & (QUIC_F_APP_CLOSED | QUIC_F_APP_CLOSED_TX)) ? "yes" : "no",
		      (ctx->flags & QUIC_F_STREAM_TX_DRAINED) ? "yes" : "no");
	  if (!quicly_sendstate_is_open (sendstate))
	    s = format (s, " snd-side-closed tx-final-size %lu\n", sendstate->final_size);
	  if (sendstate->app_error_code != UINT64_MAX)
	    {
	      static const char *const reset_state_names[] = {
		[QUICLY_SENDSTATE_EOS_STATE_UNSENT] = "pending",
		[QUICLY_SENDSTATE_EOS_STATE_INFLIGHT] = "unacked",
		[QUICLY_SENDSTATE_EOS_STATE_DELIVERED] = "acked",
	      };
	      s = format (s, " reset-stream-frame %s error-code 0x%lx\n",
			  reset_state_names[sendstate->eos_state], sendstate->app_error_code);
	    }
	  else
	    s = format (s, " tx-transfer-complete %s\n",
			quicly_sendstate_transfer_complete (sendstate) ? "yes" : "no");
	  s = format (s, " acked-ranges");
	  for (i = 0; i < stream->sendstate.acked.num_ranges; i++)
	    s = format (s, " [%lu - %lu]", stream->sendstate.acked.ranges[i].start,
			stream->sendstate.acked.ranges[i].end);
	  s = format (s, "\n");
	  s = format (s, " pending-ranges");
	  for (i = 0; i < stream->sendstate.pending.num_ranges; i++)
	    s = format (s, " [%lu - %lu]", stream->sendstate.pending.ranges[i].start,
			stream->sendstate.pending.ranges[i].end);
	  s = format (s, "\n");
	}
    }
  return s;
}

static_always_inline void
quic_quicly_connection_get_stats (void *conn, quic_stats_t *conn_stats)
{
  quicly_stats_t qstats;

  quicly_get_stats ((quicly_conn_t *) conn, &qstats);
  conn_stats->rtt_valid = qstats.rtt.minimum != FLT_MAX;
  conn_stats->rtt_smoothed = qstats.rtt.smoothed;
  conn_stats->rtt_minimum = conn_stats->rtt_valid ? qstats.rtt.minimum : 0;
  conn_stats->rtt_variance = qstats.rtt.variance;
  conn_stats->num_packets_received = qstats.num_packets.received;
  conn_stats->num_packets_sent = qstats.num_packets.sent;
  conn_stats->num_packets_lost = qstats.num_packets.lost;
  conn_stats->num_packets_ack_received = qstats.num_packets.ack_received;
  conn_stats->num_loss_episodes_undone = qstats.cc.num_loss_episodes_undone;
  conn_stats->num_bytes_received = qstats.num_bytes.received;
  conn_stats->num_bytes_sent = qstats.num_bytes.sent;
}

static u8 *
quic_quicly_format_rx_frame_stats (u8 *s, va_list *args)
{
  quicly_stats_t *quicly_stats = va_arg (*args, quicly_stats_t *);
  u32 indent = format_get_indent (s);

  s = format (
    s, "reset-stream %lu stop-sending %lu max-data %lu max-stream-data %lu\n",
    quicly_stats->num_frames_received.reset_stream, quicly_stats->num_frames_received.stop_sending,
    quicly_stats->num_frames_received.max_data, quicly_stats->num_frames_received.max_stream_data);
  s = format (s, "%Udata-blocked %lu stream-data-blocked %lu transport-close %lu app-close %lu\n",
	      format_white_space, indent, quicly_stats->num_frames_received.data_blocked,
	      quicly_stats->num_frames_received.stream_data_blocked,
	      quicly_stats->num_frames_received.transport_close,
	      quicly_stats->num_frames_received.application_close);
  s = format (s, "%Umax-streams-bidi %lu max-streams-uni %lu streams-blocked %lu\n",
	      format_white_space, indent, quicly_stats->num_frames_received.max_streams_bidi,
	      quicly_stats->num_frames_received.max_streams_uni,
	      quicly_stats->num_frames_received.streams_blocked);
  s =
    format (s, "%Unew-conn-id %lu retire-conn-id %lu crypto %lu new-token %lu\n",
	    format_white_space, indent, quicly_stats->num_frames_received.new_connection_id,
	    quicly_stats->num_frames_received.retire_connection_id,
	    quicly_stats->num_frames_received.crypto, quicly_stats->num_frames_received.new_token);
  return s;
}

static u8 *
quic_quicly_format_tx_frame_stats (u8 *s, va_list *args)
{
  quicly_stats_t *quicly_stats = va_arg (*args, quicly_stats_t *);
  u32 indent = format_get_indent (s);

  s =
    format (s, "reset-stream %lu stop-sending %lu max-data %lu max-stream-data %lu\n",
	    quicly_stats->num_frames_sent.reset_stream, quicly_stats->num_frames_sent.stop_sending,
	    quicly_stats->num_frames_sent.max_data, quicly_stats->num_frames_sent.max_stream_data);
  s = format (s, "%Udata-blocked %lu stream-data-blocked %lu transport-close %lu app-close %lu\n",
	      format_white_space, indent, quicly_stats->num_frames_sent.data_blocked,
	      quicly_stats->num_frames_sent.stream_data_blocked,
	      quicly_stats->num_frames_sent.transport_close,
	      quicly_stats->num_frames_sent.application_close);
  s = format (s, "%Umax-streams-bidi %lu max-streams-uni %lu streams-blocked %lu\n",
	      format_white_space, indent, quicly_stats->num_frames_sent.max_streams_bidi,
	      quicly_stats->num_frames_sent.max_streams_uni,
	      quicly_stats->num_frames_sent.streams_blocked);
  s = format (s, "%Unew-conn-id %lu retire-conn-id %lu crypto %lu new-token %lu\n",
	      format_white_space, indent, quicly_stats->num_frames_sent.new_connection_id,
	      quicly_stats->num_frames_sent.retire_connection_id,
	      quicly_stats->num_frames_sent.crypto, quicly_stats->num_frames_sent.new_token);
  return s;
}

static u8 *
quic_quicly_format_connection_stats (u8 *s, va_list *args)
{
  static const char *const state_names[] = {
    [QUICLY_STATE_FIRSTFLIGHT] = "firstflight", [QUICLY_STATE_ACCEPTING] = "accepting",
    [QUICLY_STATE_CONNECTED] = "connected",	[QUICLY_STATE_CLOSING] = "closing",
    [QUICLY_STATE_DRAINING] = "draining",
  };
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);
  quicly_conn_t *conn = ctx->conn;
  quicly_stats_t quicly_stats;
  uint64_t tx_limit, tx_used;
  const char *draining = ctx->opaque == QUIC_QUICLY_RX_STATE_DRAINING ? "yes" : "no";

  if (!conn)
    return format (s, " quicly-state destroyed vpp-draining %s\n", draining);

  quicly_get_stats (conn, &quicly_stats);
  quicly_get_max_data (conn, &tx_limit, &tx_used, NULL, NULL);

  u32 state = quicly_get_state (conn);
  const quicly_cid_t *dcid = quicly_get_original_dcid (conn);
  s = format (s, " quicly-state %s vpp-draining %s role %s quic-version 0x%08x\n",
	      state < ARRAY_LEN (state_names) ? state_names[state] : "unknown", draining,
	      quicly_is_client (conn) ? "client" : "server", quicly_get_protocol_version (conn));
  if (dcid->len)
    s = format (s, " original-dcid %U\n", format_hex_bytes_no_wrap, (u8 *) dcid->cid,
		(int) dcid->len);
  else
    s = format (s, " original-dcid none\n");
  if (quicly_stats.handshake_confirmed_msec == UINT64_MAX)
    s = format (s, " handshake-confirmed pending\n");
  else
    s = format (s, " handshake-confirmed after %lu ms\n", quicly_stats.handshake_confirmed_msec);
  s = quic_quicly_format_tx_credit (s, tx_limit, tx_used);
  s = format (s, " active streams: local-bidi %u local-uni %u peer-bidi %u peer-uni %u\n",
	      quicly_num_streams_by_group (conn, 0, 1), quicly_num_streams_by_group (conn, 1, 1),
	      quicly_num_streams_by_group (conn, 0, 0), quicly_num_streams_by_group (conn, 1, 0));
  s = format (s, " rtt: min %.3f smoothed %.3f var %.3f last %.3f\n",
	      quicly_stats.rtt.minimum == FLT_MAX ? 0 : quicly_stats.rtt.minimum,
	      quicly_stats.rtt.smoothed, quicly_stats.rtt.variance, quicly_stats.rtt.latest);
  s =
    format (s, " rx: pkt %lu initial %lu zero-rtt %lu handshake %lu ack %lu\n",
	    quicly_stats.num_packets.received,
	    quicly_stats.num_packets.initial_received,
	    quicly_stats.num_packets.zero_rtt_received,
	    quicly_stats.num_packets.handshake_received,
	    quicly_stats.num_packets.ack_received);
  s = format (s, " tx: pkt %lu initial %lu zero-rtt %lu handshake %lu\n",
	      quicly_stats.num_packets.sent,
	      quicly_stats.num_packets.initial_sent,
	      quicly_stats.num_packets.zero_rtt_sent,
	      quicly_stats.num_packets.handshake_sent);
  s =
    format (s, " pkt-lost %lu late-ack %lu decrypt-failed %lu pkt-ooo %lu\n",
	    quicly_stats.num_packets.lost, quicly_stats.num_packets.late_acked,
	    quicly_stats.num_packets.decryption_failed,
	    quicly_stats.num_packets.received_out_of_order);
  s = format (s, " quic bytes: rx %lu tx %lu acked %lu lost %lu\n", quicly_stats.num_bytes.received,
	      quicly_stats.num_bytes.sent, quicly_stats.num_bytes.ack_received,
	      quicly_stats.num_bytes.lost);
  s = format (s, " retransmitted payload (STREAM/CRYPTO): %lu\n",
	      quicly_stats.num_bytes.stream_data_resent);
  s = format (s, " recovery: ptos %lu time-threshold-losses %lu loss-episodes %u undone %u\n",
	      quicly_stats.num_ptos, quicly_stats.num_packets.lost_time_threshold,
	      quicly_stats.cc.num_loss_episodes, quicly_stats.cc.num_loss_episodes_undone);
  s = format (s, " cc-algo %s cwnd %u ssthresh %u recovery_end %lu\n", quicly_stats.cc.type->name,
	      quicly_stats.cc.cwnd, quicly_stats.cc.ssthresh, quicly_stats.cc.recovery_end);
  u32 cwnd_max = clib_max (quicly_stats.cc.cwnd_maximum, quicly_stats.jumpstart.cwnd);
  s = format (s, " cwnd: cwnd-init %u cwnd-min %u cwnd-max %u jumpstart-cwnd %u\n",
	      quicly_stats.cc.cwnd_initial, quicly_stats.cc.cwnd_minimum, cwnd_max,
	      quicly_stats.jumpstart.cwnd);
  s = format (s, " delivery-rate: latest %lu smoothed %lu variation %lu\n",
	      quicly_stats.delivery_rate.latest, quicly_stats.delivery_rate.smoothed,
	      quicly_stats.delivery_rate.variation);
  s = format (s, " rx frames: %U", quic_quicly_format_rx_frame_stats, &quicly_stats);
  s = format (s, " tx frames: %U", quic_quicly_format_tx_frame_stats, &quicly_stats);
  s = format (s, " alpn-selected: %U crctx: %u\n", format_tls_alpn_proto, ctx->alpn_selected,
	      ctx->crypto_context_index);
  return s;
}

static_always_inline quic_quicly_rx_error_t
quic_quicly_receive_a_packet (quic_ctx_t *ctx, quic_quicly_rx_packet_ctx_t *pctx,
			      struct sockaddr *src_addr, u8 *plaintext, u8 try_establish)
{
  quicly_decoded_packet_t decrypted, *packet = &pctx->packet;

  QUIC_DBG (2, "ctx_index %u, thread_index %u, vpp_crypto %u, try_establish %u", ctx->c_c_index,
	    ctx->c_thread_index, plaintext != 0, try_establish);

  ASSERT (ctx->conn);

  u32 ctx_index = ctx->c_c_index;
  clib_thread_index_t thread_index = ctx->c_thread_index;

  /* Quicly only checks unconfirmed resets of at least its send size. VPP also
   * needs to recognize resets while Quicly is closing to suppress TX. */
  if (PREDICT_FALSE (packet->_is_stateless_reset_cached ==
		       QUICLY__DECODED_PACKET_CACHED_MAYBE_STATELESS_RESET &&
		     (packet->octets.len < QUICLY_STATELESS_RESET_PACKET_MIN_LEN ||
		      quicly_get_state (ctx->conn) == QUICLY_STATE_CLOSING)))
    quic_quicly_match_stateless_reset (ctx->conn, packet);

  if (plaintext &&
      packet->_is_stateless_reset_cached != QUICLY__DECODED_PACKET_CACHED_IS_STATELESS_RESET &&
      quic_quicly_crypto_decrypt_packet (ctx, packet, &decrypted, plaintext))
    packet = &decrypted;

  quicly_conn_t *conn = ctx->conn;
  const struct _st_quicly_conn_public_t *conn_public =
    (const struct _st_quicly_conn_public_t *) conn;
  u64 decrypt_failed = conn_public->stats.num_packets.decryption_failed;
  u64 acked = conn_public->stats.num_packets.ack_received;
  u64 lost = conn_public->stats.num_packets.lost;
  u64 late_acked = conn_public->stats.num_packets.late_acked;
  quicly_error_t rv = quicly_receive (conn, NULL, src_addr, packet);
  u64 *counters = quic_quicly_get_worker_stats (thread_index)->counters;

  counters[QUIC_STAT_PACKETS_ACKED] += conn_public->stats.num_packets.ack_received - acked;
  counters[QUIC_STAT_PACKETS_LOST] += conn_public->stats.num_packets.lost - lost;
  counters[QUIC_STAT_PACKETS_LATE_ACKED] += conn_public->stats.num_packets.late_acked - late_acked;
  decrypt_failed = conn_public->stats.num_packets.decryption_failed - decrypt_failed;
  if (PREDICT_FALSE (decrypt_failed))
    counters[QUIC_STAT_RX_DECRYPT_FAILED] += decrypt_failed;
  ctx = quic_quicly_get_quic_ctx (ctx_index, thread_index);
  if (PREDICT_FALSE (ctx->opaque == QUIC_QUICLY_RX_STATE_DRAINING))
    return QUIC_QUICLY_RX_ERROR_WARNING;

  /* Some quicly receive paths swallow the error from recording the close. */
  if (PREDICT_FALSE (quic_quicly_close_reason_missing (conn)))
    rv = PTLS_ERROR_NO_MEMORY;

  if (PREDICT_FALSE (rv == 0 && packet->_is_stateless_reset_cached ==
				  QUICLY__DECODED_PACKET_CACHED_IS_STATELESS_RESET))
    {
      /* Quicly skips the remote close callback when already closing. */
      quic_quicly_enter_draining (ctx);
      return QUIC_QUICLY_RX_ERROR_WARNING;
    }

  /* bail out if fatal error */
  if (PREDICT_FALSE (rv == QUICLY_ERROR_STATE_EXHAUSTION || rv == PTLS_ERROR_NO_MEMORY))
    {
      quic_quicly_abort_connection (ctx, rv);
      return QUIC_QUICLY_RX_ERROR_CRITICAL;
    }

  if (try_establish && ctx->conn_state == QUIC_CONN_STATE_HANDSHAKE)
    {
      if (quicly_get_state (conn) >= QUICLY_STATE_CLOSING)
	quic_quicly_count_handshake_failure (ctx, 0);
      else if ((rv = quic_quicly_try_establish (ctx)))
	{
	  quic_quicly_abort_connection (ctx, rv);
	  return QUIC_QUICLY_RX_ERROR_CRITICAL;
	}
    }

  return QUIC_QUICLY_RX_ERROR_NONE;
}

static quic_quicly_rx_error_t
quic_quicly_rx_state_ready (quic_ctx_t *ctx, quic_quicly_rx_packet_ctx_t *pctx,
			    struct sockaddr *src_addr)
{
  return quic_quicly_receive_a_packet (ctx, pctx, src_addr, 0, 0);
}

static quic_quicly_rx_error_t
quic_quicly_rx_state_handshake (quic_ctx_t *ctx, quic_quicly_rx_packet_ctx_t *pctx,
				struct sockaddr *src_addr)
{
  return quic_quicly_receive_a_packet (ctx, pctx, src_addr, 0, 1);
}

static quic_quicly_rx_error_t
quic_quicly_rx_state_ready_vpp_crypto (quic_ctx_t *ctx, quic_quicly_rx_packet_ctx_t *pctx,
				       struct sockaddr *src_addr)
{
  u8 plaintext[QUIC_MAX_PACKET_SIZE];

  return quic_quicly_receive_a_packet (ctx, pctx, src_addr, plaintext, 0);
}

static quic_quicly_rx_error_t
quic_quicly_rx_state_handshake_vpp_crypto (quic_ctx_t *ctx, quic_quicly_rx_packet_ctx_t *pctx,
					   struct sockaddr *src_addr)
{
  u8 plaintext[QUIC_MAX_PACKET_SIZE];

  return quic_quicly_receive_a_packet (ctx, pctx, src_addr, plaintext, 1);
}

static_always_inline int
quic_quicly_connect_stream (void *quic_conn, void **quic_stream,
			    quic_stream_data_t **quic_stream_data,
			    u8 is_unidir)
{
  quicly_conn_t *conn = quic_conn;
  quicly_stream_t *quicly_stream;
  quicly_error_t rv;

  if (quicly_get_state (conn) >= QUICLY_STATE_CLOSING)
    return SESSION_E_NOSESSION;

  rv = quicly_open_stream (conn, (quicly_stream_t **) quic_stream, is_unidir);
  if (rv)
    {
      QUIC_DBG (2, "quicly_open_stream() failed with %U", quic_quicly_format_err, rv);
      /* TODO: Define appropriate QUIC return values for QUIC VFT's!
       */
      quic_quicly_count_resource_error (rv);
      if (rv == QUICLY_TRANSPORT_ERROR_STREAM_LIMIT)
	return SESSION_E_MAX_STREAMS_HIT;
      return -1;
    }

  quicly_stream = *(quicly_stream_t **) quic_stream;
  *quic_stream_data = (quic_stream_data_t *) quicly_stream->data;

  QUIC_DBG (2, "Opened quicly_stream %lld, creating session",
	    (unsigned long long) quicly_stream->stream_id);
  return 0;
}

static_always_inline u64
quic_quicly_stream_tx (quic_ctx_t *ctx, session_t *stream_session)
{
  quic_stream_data_t *stream_data;
  quicly_stream_t *stream;
  u32 max_deq;

  if (ctx->flags & QUIC_F_STREAM_TX_CLOSED)
    {
      QUIC_DBG (1, "tried to send on tx-closed stream");
      return 0;
    }

  stream = ctx->stream;
  ASSERT (stream);
  stream_data = (quic_stream_data_t *) stream->data;
  max_deq = svm_fifo_max_dequeue (stream_session->tx_fifo);
  ASSERT (max_deq >= stream_data->app_tx_data_len);

  /* Spurious send, nothing else to do */
  if (max_deq == stream_data->app_tx_data_len)
    {
      QUIC_DBG (3, "No new data: %u max_deq %d", stream_session->session_index,
		max_deq);
      return 0;
    }

  stream_data->app_tx_data_len = max_deq;
  int rv = quicly_stream_sync_sendbuf (stream, 1);
  ASSERT (!rv);

  /* Just in case engine is waiting for new app data */
  quic_quicly_reschedule_ctx (quic_quicly_get_quic_ctx (
    ctx->quic_connection_ctx_id, ctx->c_thread_index));
  ctx->flags &= ~QUIC_F_STREAM_TX_DRAINED;

  return 1;
}

static void
quic_quicly_engine_init (quic_main_t *qm)
{
  quic_quicly_main_t *qqm = &quic_quicly_main;
  quicly_cid_plaintext_t *next_cid;
  u32 i;

  QUIC_DBG (2, "Quic engine init: quicly");
  qm->default_crypto_engine = CRYPTO_ENGINE_PICOTLS;
  qm->default_quic_cc = QUIC_CC_RENO;
  qm->max_packets_per_key = DEFAULT_MAX_PACKETS_PER_KEY;
  qqm->qm = qm;
  quic_quicly_rejected_stream_callbacks = quicly_stream_noop_callbacks;
  quic_quicly_rejected_stream_callbacks.on_destroy = quic_quicly_on_rejected_stream_destroy;

  vec_validate (qqm->next_cid, qm->num_threads - 1);
  vec_validate (qqm->rx_packets, qm->num_threads - 1);
  vec_validate (qqm->rx_dgrams, qm->num_threads - 1);
  vec_validate (qqm->tx_packets, qm->num_threads - 1);
  vec_validate (qqm->tx_bufs, qm->num_threads - 1);
  next_cid = qqm->next_cid;
  quic_quicly_crypto_init (qqm);

  for (i = 0; i < qm->num_threads; i++)
    {
      next_cid[i].thread_id = i;
      vec_validate (qqm->rx_packets[i], QUIC_QUICLY_RCV_MAX_PACKETS - 1);
      vec_validate (qqm->rx_dgrams[i], QUIC_QUICLY_RCV_MAX_DGRAMS - 1);
      vec_validate (qqm->tx_packets[i], QUIC_QUICLY_SEND_PACKET_VEC_SIZE - 1);
      vec_validate (qqm->tx_bufs[i], QUIC_QUICLY_SEND_PACKET_VEC_SIZE * QUIC_MAX_PACKET_SIZE);
    }
}

static const quic_quicly_rx_handler quic_quicly_rx_state_funcs[] = {
  [QUIC_QUICLY_RX_STATE_ACCEPT] = quic_quicly_accept_connection,
  [QUIC_QUICLY_RX_STATE_READY] = quic_quicly_rx_state_ready,
  [QUIC_QUICLY_RX_STATE_HANDSHAKE] = quic_quicly_rx_state_handshake,
  [QUIC_QUICLY_RX_STATE_READY_VPP_CRYPTO] = quic_quicly_rx_state_ready_vpp_crypto,
  [QUIC_QUICLY_RX_STATE_HANDSHAKE_VPP_CRYPTO] = quic_quicly_rx_state_handshake_vpp_crypto,
};

static int
quic_quicly_udp_session_rx_packets (session_t *us)
{
  /*  Read data from UDP rx_fifo and pass it to the quic_eng conn. */
  quic_quicly_main_t *qqm = &quic_quicly_main;
  clib_thread_index_t thread_index = us->thread_index;
  quic_worker_ctx_t *wc = quic_wrk_ctx_get (qqm->qm, thread_index);
  session_handle_t udp_session_handle = session_handle (us);
  u32 fifo_offset, i, max_deq, left_deq, packets_num, full_len;
  u32 rx_dgrams, rx_bytes;
  quic_ctx_t *ctx;
  quic_quicly_rx_packet_ctx_t *packet_ctx, *unroutable;
  quic_quicly_rx_dgram_ctx_t *dgram_ctx;
  int rv;
  transport_connection_t *tc;
  quicly_address_t src_addr;
  svm_fifo_t *rx_fifo = us->rx_fifo;
  u32 opaque = us->opaque;
  quicly_context_t *quicly_ctx;
  session_dgram_pre_hdr_t ph; /* only pre-header dgram because the session is connected */
  bool close_after_reset = false;

  ASSERT (thread_index == vlib_get_thread_index ());

  if (PREDICT_FALSE (us->flags & SESSION_F_IS_MIGRATING))
    {
      QUIC_DBG (3, "RX on migrating udp session");
      return 0;
    }

  ctx = quic_quicly_get_quic_ctx (opaque, thread_index);
  ASSERT (!quic_ctx_is_stream (ctx));
  if (PREDICT_FALSE (ctx->conn_state == QUIC_CONN_STATE_CLOSED ||
		     ctx->opaque == QUIC_QUICLY_RX_STATE_DRAINING ||
		     ctx->opaque == QUIC_QUICLY_RX_STATE_CLOSED))
    goto retired;

  max_deq = svm_fifo_max_dequeue (us->rx_fifo);
  if (PREDICT_FALSE (max_deq < SESSION_CONN_HDR_LEN))
    {
      return 0;
    }
  left_deq = max_deq;
  fifo_offset = 0;

  /* we can do it here because the session is connected */
  tc = session_get_transport (us);
  quic_build_sockaddr (&src_addr.sa, &tc->rmt_ip, tc->rmt_port, tc->is_ip4);
  quicly_ctx = quic_quicly_get_quicly_ctx_from_ctx (ctx);

rx_start:
  packets_num = rx_dgrams = rx_bytes = 0;
  unroutable = 0;

  /* Leave room for common combinations of coalesced packets. */
  for (i = 0; i < QUIC_QUICLY_RCV_MAX_DGRAMS && packets_num < (QUIC_QUICLY_RCV_MAX_PACKETS - 4) &&
	      left_deq >= SESSION_CONN_HDR_LEN;
       i++)
    {
      dgram_ctx = vec_elt_at_index (qqm->rx_dgrams[thread_index], i);
      rv = svm_fifo_peek (rx_fifo, fifo_offset, sizeof (ph), (u8 *) &ph);
      ASSERT (rv == sizeof (ph));
      ASSERT (ph.data_offset == 0);
      full_len = ph.data_length + SESSION_CONN_HDR_LEN;
      if (full_len > left_deq)
	{
	  QUIC_DBG (3, "Not enough data in fifo RX");
	  left_deq = 0;
	  break;
	}
      fifo_offset += SESSION_CONN_HDR_LEN;
      left_deq -= full_len;
      rx_dgrams++;
      rx_bytes += ph.data_length;
      rv = quic_quicly_process_one_rx_dgram (ctx, quicly_ctx, rx_fifo, ph.data_length, fifo_offset,
					     &packets_num, dgram_ctx, &unroutable);
      fifo_offset += ph.data_length;
      if (rv)
	break;
    }
  wc->stats.counters[QUIC_STAT_RX_DGRAMS] += rx_dgrams;
  wc->stats.counters[QUIC_STAT_RX_BYTES] += rx_bytes;
  wc->stats.counters[QUIC_STAT_RX_PACKETS] += packets_num - (unroutable != 0);

  for (i = 0; i < packets_num; i++)
    {
      ctx = quic_quicly_get_quic_ctx (opaque, thread_index);
      if (PREDICT_FALSE (ctx->opaque == QUIC_QUICLY_RX_STATE_DRAINING ||
			 ctx->opaque == QUIC_QUICLY_RX_STATE_CLOSED))
	goto retired;

      packet_ctx = vec_elt_at_index (qqm->rx_packets[thread_index], i);
      if (PREDICT_FALSE (packet_ctx == unroutable))
	{
	  if (ctx->conn && quicly_get_state (ctx->conn) == QUICLY_STATE_DRAINING)
	    break;
	  if (!ctx->conn || !quic_quicly_match_stateless_reset (ctx->conn, &packet_ctx->packet))
	    {
	      if (quic_quicly_stateless_reset (udp_session_handle, packet_ctx) && !ctx->conn)
		close_after_reset = true;
	      break;
	    }
	  wc->stats.counters[QUIC_STAT_RX_PACKETS]++;
	}
      rv = quic_quicly_rx_state_funcs[ctx->opaque](ctx, packet_ctx, &src_addr.sa);
      if (PREDICT_FALSE (rv))
	{
	  /* connection closed? */
	  if (rv == QUIC_QUICLY_RX_ERROR_CRITICAL)
	    goto retired;
	  /* otherwise stop processing and send response */
	  left_deq = 0;
	  goto send;
	}
    }

send:
  /* pool might grow */
  ctx = quic_quicly_get_quic_ctx (opaque, thread_index);
  if (PREDICT_FALSE (ctx->opaque == QUIC_QUICLY_RX_STATE_CLOSED))
    goto retired;
  if (PREDICT_TRUE (ctx->conn != NULL))
    {
      if (quicly_get_first_timeout (ctx->conn) <= wc->time_now)
	quic_quicly_send_packets (ctx, 0);
      else
	quic_quicly_reschedule_ctx (ctx);
    }

  /* sending can retire connection */
  if (PREDICT_FALSE (ctx->opaque == QUIC_QUICLY_RX_STATE_DRAINING ||
		     ctx->opaque == QUIC_QUICLY_RX_STATE_CLOSED))
    goto retired;
  if (left_deq >= SESSION_CONN_HDR_LEN)
    goto rx_start;

  /* Give queued Initials a chance to connect, then let the listener receive
   * new datagrams while the old UDP session drains its reset. */
  if (PREDICT_FALSE (close_after_reset && !ctx->conn))
    {
      tc = session_get_transport (us);
      if ((tc->flags & TRANSPORT_CONNECTION_F_NO_LOOKUP) || !session_lookup_del_connection (tc))
	{
	  /* Cleanup must leave any replacement session's lookup entry intact. */
	  tc->flags |= TRANSPORT_CONNECTION_F_NO_LOOKUP;
	  quic_quicly_connection_delete (ctx);
	  goto retired;
	}
    }

  svm_fifo_dequeue_drop (rx_fifo, fifo_offset);

  return 0;

retired:
  svm_fifo_dequeue_drop_all (rx_fifo);
  return -1;
}

static void
quic_quicly_transport_closed (quic_ctx_t *ctx)
{
  if (ctx->opaque == QUIC_QUICLY_RX_STATE_CLOSED)
    return;

  quic_quicly_connection_closed (ctx, 0);
}

static int
quic_quicly_ctx_attribute (quic_ctx_t *ctx, u8 is_get, transport_endpt_attr_t *attr)
{
  if (!is_get)
    return -1;

  switch (attr->type)
    {
    case TRANSPORT_ENDPT_ATTR_TLS_PEER_CERT:
      {
	u32 requested = attr->tls_peer_cert.flags;

	attr->tls_peer_cert.cert = 0;
	attr->tls_peer_cert.chain = 0;
	attr->tls_peer_cert.flags = 0;

	if (!requested)
	  requested = TLS_CERT_F_LEAF;
	if (!(requested & TLS_CERT_F_LEAF))
	  return -1;

	if (quic_ctx_is_stream (ctx))
	  ctx = quic_quicly_get_quic_ctx (ctx->quic_connection_ctx_id, ctx->c_thread_index);
	X509 *peer_cert = quic_quicly_crypto_get_peer_cert (ctx);
	if (peer_cert)
	  {
	    attr->tls_peer_cert.cert = peer_cert;
	    attr->tls_peer_cert.flags = TLS_CERT_F_LEAF;
	    return 0;
	  }
	return -1;
      }
    case TRANSPORT_ENDPT_ATTR_TLS_SERVER_NAME:
      {
	const char *server_name;

	attr->tls_server_name = 0;
	if (quic_ctx_is_stream (ctx))
	  ctx = quic_quicly_get_quic_ctx (ctx->quic_connection_ctx_id, ctx->c_thread_index);
	if (!ctx->conn)
	  return -1;
	server_name = ptls_get_server_name (quicly_get_tls (ctx->conn));
	if (server_name)
	  attr->tls_server_name = format (0, "%s", server_name);
	return 0;
      }
    case TRANSPORT_ENDPT_ATTR_TLS_PROFILE_INFO:
      {
	ptls_t *tls;
	ptls_cipher_suite_t *cipher;
	ptls_key_exchange_algorithm_t **kexs;

	if (quic_ctx_is_stream (ctx))
	  ctx = quic_quicly_get_quic_ctx (ctx->quic_connection_ctx_id, ctx->c_thread_index);
	if (!ctx->conn || !ptls_handshake_is_complete (quicly_get_tls (ctx->conn)))
	  return -1;

	tls = quicly_get_tls (ctx->conn);

	cipher = ptls_get_cipher (tls);
	if (cipher)
	  attr->tls_profile_info.cipher = format (0, "%s", cipher->name);
	else
	  attr->tls_profile_info.cipher = 0;

	/* QUIC always uses TLS 1.3 */
	attr->tls_profile_info.tls_version = ptls_get_protocol_version (tls);

	/* Picotls has no public API to retrieve the negotiated key exchange
	 * group after the handshake.  As a best-effort, return the first
	 * group from the configured key_exchanges list — which is what was
	 * selected when the profile restricts to a single group. */
	kexs = ptls_get_context (tls)->key_exchanges;
	if (kexs && kexs[0])
	  attr->tls_profile_info.key_agreement = format (0, "%s", kexs[0]->name);
	else
	  attr->tls_profile_info.key_agreement = 0;

	/* Picotls has no public API for the negotiated signature algorithm;
	 * leave NULL. Can potentially extend handshake to track this */
	attr->tls_profile_info.signature_algo = 0;

	return 0;
      }
    default:
      return -1;
    }
}

const static quic_engine_vft_t quic_quicly_engine_vft = {
  .engine_init = quic_quicly_engine_init,
  .set_initial_cwnd_packets = quic_quicly_set_initial_cwnd_packets,
  .crypto_context_acquire_listen = quic_quicly_crypto_context_acquire_listen,
  .crypto_context_acquire_accept = quic_quicly_crypto_context_acquire_accept,
  .crypto_context_acquire_connect = quic_quicly_crypto_context_acquire_connect,
  .crypto_context_release = quic_quicly_crypto_context_release,
  .crypto_context_get = quic_quicly_get_crypto_context,
  .crypto_context_list = quic_quicly_crypto_context_list,
  .connect = quic_quicly_connect,
  .connect_stream = quic_quicly_connect_stream,
  .connection_migrate = quic_quicly_connection_migrate,
  .connection_migrate_rpc = quic_quicly_connection_migrate_rpc,
  .connection_get_stats = quic_quicly_connection_get_stats,
  .udp_session_rx_packets = quic_quicly_udp_session_rx_packets,
  .ack_rx_data = quic_quicly_ack_rx_data,
  .stream_tx = quic_quicly_stream_tx,
  .send_packets = quic_quicly_send_packets,
  .format_connection_stats = quic_quicly_format_connection_stats,
  .format_stream_stats = quic_quicly_format_stream_stats,
  .stream_get_stream_id = quic_quicly_stream_get_stream_id,
  .proto_on_close = quic_quicly_on_app_closed,
  .proto_on_half_close = quic_quicly_on_app_half_closed,
  .proto_on_reset = quic_quicly_on_app_reset,
  .transport_closed = quic_quicly_transport_closed,
  .ctx_attribute = quic_quicly_ctx_attribute,
  .conn_tx_timer_expired = quic_quicly_tx_timer_expired,
};

static clib_error_t *
quic_quicly_init (vlib_main_t *vm)
{
  clib_error_t *err = quic_plugin_exports_init (&quic_mvt);
  if (err)
    return err;

  quic_mvt.register_engine (&quic_quicly_engine_vft, QUIC_ENGINE_QUICLY);

  return 0;
}

VLIB_INIT_FUNCTION (quic_quicly_init) = {
  .runs_after = VLIB_INITS ("quic_init"),
};
