/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <http/http3/http3.h>
#include <http/http3/frame.h>
#include <http/http3/qpack.h>
#include <http/http2/hpack_inlines.h>

#define HTTP3_SERVER_MAX_STREAM_ID (HTTP_VARINT_MAX - 3)
/* RFC-9114 doesn't specify any limit, this is used to prevent suspicious activity fast */
#define HTTP3_SETTINGS_FRAME_MAX_LENGTH 4096

/* estimated http response/request overhead, excluded app headers and target */
#define HTTP3_HEADERS_OVERHEAD 256

#define HTTP3_UDP_TX_DISCARD_BUDGET (32 * sizeof (session_dgram_hdr_t))

static http_token_t http3_ext_connect_proto[] = { { http_token_lit ("bug") },
#define _(sym, str) { http_token_lit (str) },
						  foreach_http_upgrade_proto
#undef _
};

static_always_inline int
http3_set_application_error_code (session_t *ts, http3_error_t err)
{
  ASSERT (err >= 0); /* negative values are for internal use only */
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE,
				  .app_proto_err_code = (u64) err };
  return session_transport_attribute (ts, 0 /* is_set */, &attr);
}

static_always_inline void
http3_set_conn_error_code (http_ctx_t *hc, http3_error_t err)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  if (!http3_set_application_error_code (ts, err) &&
      ts->session_state < SESSION_STATE_TRANSPORT_CLOSING)
    http3_close_stat_inc (hc->c_thread_index, HTTP_STAT_SENT, err);
}

static_always_inline void
http3_reset_stream_with_error (http_ctx_t *stream, http3_error_t err)
{
  session_t *ts = session_get_from_handle (stream->hc_tc_session_handle);
  if (!http3_set_application_error_code (ts, err) && !(ts->flags & SESSION_F_APP_CLOSED) &&
      ts->session_state < SESSION_STATE_CLOSING)
    http3_reset_stat_inc (stream->c_thread_index, HTTP_STAT_SENT, err);
  http_reset_transport_stream (stream);
}

static_always_inline http_ctx_t *
http3_stream_alloc_req (u32 stream_index, clib_thread_index_t thread_index, u8 is_parent)
{
  http_ctx_t *req, *hc, *stream;
  u32 req_index;
  http_req_handle_t sh;

  req_index = http_ctx_alloc_w_thread (thread_index);
  req = http_ctx_get_w_thread (req_index, thread_index);
  stream = http_ctx_get_w_thread (stream_index, thread_index);
  sh.version = HTTP_VERSION_3;
  sh.req_index = req_index;
  req->hr_req_handle = sh.as_u32;
  req->hr_hc_index = stream->hc_hc_index;
  req->c_s_index = SESSION_INVALID_INDEX;
  req->c_thread_index = stream->c_thread_index;
  req->c_flags |= TRANSPORT_CONNECTION_F_NO_LOOKUP;
  req->stream_type = HTTP3_STREAM_TYPE_UNKNOWN;
  if (is_parent)
    {
      hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
      ASSERT (hc->hc_parent_req_index == SESSION_INVALID_INDEX);
      req->req_flags |= HTTP_REQ_F_IS_PARENT;
      hc->hc_parent_req_index = req_index;
    }
  HTTP_DBG_LIFECYCLE ("transport=%U req=%U parent=%U", HTTP_CTX_FMT_ARGS (stream),
		      HTTP_REQ_FMT_ARGS (req),
		      HTTP_CTX_INDEX_FMT_ARGS (stream->c_thread_index, stream->hc_http_conn_index));

  return req;
}

static_always_inline void
http3_stream_close (http_ctx_t *stream, http_ctx_t *req)
{
  http_ctx_t *hc;

  http_body_abort (stream, req);
  http_close_transport_stream (stream);
  if (stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM)
    {
      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_APP_STREAMS_CLOSED);
      if (req->req_flags & HTTP_REQ_F_APP_CLOSED)
	{
	  HTTP_DBG_LIFECYCLE ("transport=%U req=%U app already closed, confirm",
			      HTTP_CTX_FMT_ARGS (stream), HTTP_REQ_FMT_ARGS (req));
	  session_transport_closed_notify (&req->connection);
	}
      else
	{
	  HTTP_DBG_LIFECYCLE ("transport=%U req=%U all done closing, notify app",
			      HTTP_CTX_FMT_ARGS (stream), HTTP_REQ_FMT_ARGS (req));
	  session_transport_closing_notify (&req->connection);
	}
    }
  else
    {
      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_CTRL_STREAMS_CLOSED);
      hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
      switch (req->stream_type)
	{
	case HTTP3_STREAM_TYPE_CONTROL:
	  hc->peer_ctrl_stream_index = SESSION_INVALID_INDEX;
	  break;
	case HTTP3_STREAM_TYPE_DECODER:
	  hc->peer_decoder_stream_index = SESSION_INVALID_INDEX;
	  break;
	case HTTP3_STREAM_TYPE_ENCODER:
	  hc->peer_encoder_stream_index = SESSION_INVALID_INDEX;
	  break;
	default:
	  /* ignore */
	  break;
	}
    }
}

static_always_inline void
http3_stream_log_response_headers (http_ctx_t *stream, http_ctx_t *req, http_status_code_t status)
{
  if (PREDICT_FALSE (req->access_log != 0))
    {
      session_t *ts = session_get_from_handle (stream->hc_tc_session_handle);
      if (session_get_transport (ts)->flags & TRANSPORT_CONNECTION_F_ERROR)
	http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
      else
	http_access_log_set_status (req, status);
    }
}

static_always_inline void
http3_stream_complete (http_ctx_t *stream, http_ctx_t *req)
{
  if (PREDICT_FALSE (req->access_log != 0))
    {
      /* QUIC can close the parent before HTTP processes its close event.
       * A request-stream FIN alone still leaves the response direction open. */
      http_ctx_t *hc =
	http_ctx_get_w_thread_if_valid (stream->hc_http_conn_index, stream->c_thread_index);
      session_t *parent = hc ? session_get_from_handle_if_valid (hc->hc_tc_session_handle) : 0;
      session_t *ts = session_get_from_handle (stream->hc_tc_session_handle);
      bool aborted = !parent || parent->session_state >= SESSION_STATE_TRANSPORT_CLOSING ||
		     (session_get_transport (ts)->flags & TRANSPORT_CONNECTION_F_ERROR);
      http_access_log_response_end (req, aborted);
    }
  http3_stream_close (stream, req);
}

static_always_inline void
http3_stream_notify_error (http_ctx_t *stream, http_ctx_t *req)
{
  if (PREDICT_FALSE (req->access_log != 0))
    http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
  http_body_abort (stream, req);
  /* Mark the stream closed before notifying the application. */
  stream->state = HTTP_CONN_STATE_CLOSED;
  if (stream->flags & HTTP_CONN_F_NO_APP_SESSION)
    return;
  if (!(req->req_flags & HTTP_REQ_F_APP_CLOSED) &&
      ((stream->flags & HTTP_CONN_F_IS_SERVER) || !(req->req_flags & HTTP_REQ_F_RX_EOF)))
    session_transport_reset_notify (&req->connection);
  session_transport_closed_notify (&req->connection);
}

static bool
http3_stream_mark_tunnel_reset (http_ctx_t *stream, http_ctx_t *req, bool reset_notified)
{
  session_t *as, *ts;

  if (!(stream->flags & HTTP_CONN_F_IS_SERVER) || (stream->flags & HTTP_CONN_F_NO_APP_SESSION) ||
      !http_req_is_tcp_tunnel (req))
    return false;

  as = session_get (req->c_s_index, req->c_thread_index);
  if (as->flags & SESSION_F_APP_CLOSED)
    return false;

  if (!reset_notified)
    {
      /* A peer abort can be reported through closure after an earlier FIN. */
      ts = session_get_from_handle (stream->hc_tc_session_handle);
      if (!(session_get_transport (ts)->flags & TRANSPORT_CONNECTION_F_ERROR))
	return false;
    }

  if (!(req->c_flags & TRANSPORT_CONNECTION_F_ERROR))
    {
      /* The application still owns the queued upload bytes. */
      req->c_flags |= TRANSPORT_CONNECTION_F_ERROR;
      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_STREAM_RESET_BY_PEER);
    }
  return true;
}

static_always_inline int
http3_stream_close_if_conn_closed (http_ctx_t *stream)
{
  http_ctx_t *hc, *req;

  if (stream->state == HTTP_CONN_STATE_CLOSED)
    return 1;
  hc = http_ctx_get_w_thread_if_valid (stream->hc_http_conn_index, stream->c_thread_index);
  if (hc && hc->state != HTTP_CONN_STATE_CLOSED)
    return 0;

  /* FIN already notified QUIC closing, so connection destruction may not
   * notify again. Finish this stream before discarding its pending events. */
  if (stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM)
    {
      if (stream->http_req_index != SESSION_INVALID_INDEX)
	{
	  req = http_ctx_get_w_thread (stream->http_req_index, stream->c_thread_index);
	  http3_stream_notify_error (stream, req);
	}
      http_close_transport_stream (stream);
    }
  return 1;
}

static_always_inline void
http3_stream_terminate (http_ctx_t *stream, http_ctx_t *req, http3_error_t err)
{
  /* this should not happen since we don't support server push */
  ASSERT (stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM);

  if (http3_stream_close_if_conn_closed (stream))
    return;
  switch (err)
    {
    case HTTP3_ERROR_DECODED_HEADER_LIMIT:
      http_error_stat_inc (stream->c_thread_index, HTTP_VERSION_3, HTTP_ERROR_STAT_HEADER_LIMIT);
      err = HTTP3_ERROR_EXCESSIVE_LOAD;
      break;
    case HTTP3_ERROR_INTERNAL_ERROR:
    case HTTP3_ERROR_EXCESSIVE_LOAD:   /* failure to cancel transport RX */
    case HTTP3_ERROR_REQUEST_REJECTED: /* failure to accept the app session */
      http_error_stat_inc (stream->c_thread_index, HTTP_VERSION_3, HTTP_ERROR_STAT_LOCAL);
      break;
    case HTTP3_ERROR_CONNECT_ERROR: /* app closed the tunnel */
    case HTTP3_ERROR_REQUEST_CANCELLED:
      break;
    default:
      http_error_stat_inc (stream->c_thread_index, HTTP_VERSION_3, HTTP_ERROR_STAT_STREAM_PROTOCOL);
      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_STREAM_RESET_BY_PROTOCOL);
      break;
    }
  http3_stream_notify_error (stream, req);
  http3_reset_stream_with_error (stream, err);
}

static_always_inline void
http3_conn_terminate (http_ctx_t *hc, http3_error_t err)
{
  http_ctx_t *parent_req;
  http_error_stat_t stat;

  if (hc->state == HTTP_CONN_STATE_CLOSED)
    return;
  switch (err)
    {
    case HTTP3_ERROR_ENCODED_HEADER_LIMIT:
      err = HTTP3_ERROR_EXCESSIVE_LOAD;
      stat = HTTP_ERROR_STAT_HEADER_LIMIT;
      break;
    case HTTP3_ERROR_DECODED_HEADER_LIMIT:
      err = HTTP3_ERROR_INTERNAL_ERROR;
      stat = HTTP_ERROR_STAT_HEADER_LIMIT;
      break;
    case HTTP3_ERROR_INTERNAL_ERROR:
      stat = HTTP_ERROR_STAT_LOCAL;
      break;
    default:
      stat = HTTP_ERROR_STAT_CONNECTION_PROTOCOL;
      break;
    }
  http_error_stat_inc (hc->c_thread_index, HTTP_VERSION_3, stat);
  http3_set_conn_error_code (hc, err);
  hc->state = HTTP_CONN_STATE_CLOSED;
  if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
    {
      parent_req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
      if (!(hc->flags & HTTP_CONN_F_NO_APP_SESSION))
	{
	  if (!(parent_req->req_flags & (HTTP_REQ_F_APP_CLOSED | HTTP_REQ_F_RX_EOF)))
	    session_transport_reset_notify (&parent_req->connection);
	  session_transport_closed_notify (&parent_req->connection);
	}
    }
  http_disconnect_transport (hc);
}

static_always_inline void
http3_stream_error_terminate_conn (http_ctx_t *stream, http_ctx_t *req, http3_error_t err)
{
  http_ctx_t *hc;

  hc = http_ctx_get_w_thread_if_valid (stream->hc_http_conn_index, stream->c_thread_index);
  if (!hc || hc->state == HTTP_CONN_STATE_CLOSED)
    return;
  if (err == HTTP3_ERROR_CLOSED_CRITICAL_STREAM)
    {
      /* The stream's close event can arrive before the parent connection's event. */
      session_t *ts = session_get_from_handle_if_valid (hc->hc_tc_session_handle);
      if (!ts || ts->session_state >= SESSION_STATE_TRANSPORT_CLOSING)
	return;
      http_stream_stat_inc (hc->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_CRITICAL_STREAM_CLOSED);
    }
  http3_conn_terminate (hc, err);
  /* A stream that already delivered FIN will not notify closing again when
   * QUIC destroys it. Acknowledge its close and notify the application now. */
  if (stream->state != HTTP_CONN_STATE_CLOSED && (stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM))
    {
      http3_stream_notify_error (stream, req);
      http_close_transport_stream (stream);
    }
}

static int
http3_stream_cancel_rx (http_ctx_t *stream, http_ctx_t *req)
{
  if (stream->flags & HTTP_CONN_F_RX_CANCELLED)
    return 0;

  if (http_cancel_transport_stream_rx (stream, HTTP3_ERROR_NO_ERROR))
    {
      /* The transport cannot preserve the response while protecting RX resources. */
      http3_stream_terminate (stream, req, HTTP3_ERROR_EXCESSIVE_LOAD);
      return -1;
    }
  stream->flags |= HTTP_CONN_F_RX_CANCELLED;
  http_body_finish (stream, req, HTTP_STAT_RECEIVED, HTTP_BODY_STAT_ABORTED);
  return 0;
}

static_always_inline u32
http3_stream_drain_rx (http_ctx_t *stream)
{
  u32 n_deq = http_io_ts_max_read (stream);
  if (n_deq)
    http_io_ts_drain_all (stream);
  return n_deq;
}

static_always_inline void
http3_stream_discard_rx (http_ctx_t *stream)
{
  u32 n_deq = http3_stream_drain_rx (stream);
  if (n_deq)
    http_io_ts_program_rx_evt (stream, n_deq);
}

static void
http3_discard_upload (http_ctx_t *stream, http_ctx_t *req)
{
  http_body_finish (stream, req, HTTP_STAT_SENT, HTTP_BODY_STAT_ABORTED);
  http_buffer_free (&req->tx_buf);
  http_io_as_drain_all (req);
  req->req_flags |= HTTP_REQ_F_TX_EOF | HTTP_REQ_F_TX_CANCELLED;
  req->req_flags &= ~HTTP_REQ_F_TX_PTR_WAIT_CONTINUE;
}

static bool
http3_finish_upload_abort (http_ctx_t *stream, http_ctx_t *req)
{
  if (!(req->req_flags & HTTP_REQ_F_TX_ABORT_PENDING))
    return false;

  req->req_flags &= ~HTTP_REQ_F_TX_ABORT_PENDING;
  http3_reset_stream_with_error (stream, HTTP3_ERROR_REQUEST_CANCELLED);
  return true;
}

static void
http3_send_continue (http_ctx_t *stream, http_ctx_t *req)
{
  if (http_req_rx_body_pending (req) && !(req->req_flags & HTTP_REQ_F_PEER_CLOSED))
    {
      hpack_response_control_data_t control = { .sc = HTTP_STATUS_CONTINUE };
      u8 fh[HTTP3_FRAME_HEADER_MAX_LEN];
      vec_reset_length (http_tx_buf (stream));
      qpack_serialize_response (0, 0, &control, &http_tx_buf (stream));
      u32 len = vec_len (http_tx_buf (stream));
      u32 fh_len = http3_frame_header_write (HTTP3_FRAME_TYPE_HEADERS, len, fh);
      svm_fifo_seg_t segs[2] = { { fh, fh_len }, { http_tx_buf (stream), len } };
      if (!http_io_ts_write_segs (stream, segs, 2, 0, 1))
	{
	  http_io_ts_add_want_deq_ntf (stream);
	  return;
	}
      http_io_ts_after_write (stream, 0);
      http_response_tx_stat_inc (stream->c_thread_index, HTTP_VERSION_3, control.sc);
    }
  req->req_flags &= ~HTTP_REQ_F_RX_CONTINUE_PENDING;
}

static_always_inline int
http3_stream_ctx_reset (http_ctx_t *old_stream, http_ctx_t *req)
{
  http_ctx_t *new_stream, *hc;
  u32 hc_index = old_stream->hc_http_conn_index;
  u32 req_index = ((http_req_handle_t) req->hr_req_handle).req_index;
  clib_thread_index_t thread_index = old_stream->c_thread_index;
  int rv;

  ASSERT (old_stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM);
  ASSERT (!(old_stream->flags & HTTP_CONN_F_IS_SERVER));

  http_body_abort (old_stream, req);
  bool upload_aborted = http3_finish_upload_abort (old_stream, req);
  if (http_req_close_cancelled_fifo (req))
    return 0;

  /* confirm close if quic was waiting for us to read all data */
  if (!upload_aborted && old_stream->state == HTTP_CONN_STATE_TRANSPORT_CLOSED)
    http_close_transport_stream (old_stream);

  hc = http_ctx_get_w_thread (hc_index, thread_index);
  /* we don't need to open new quic stream if connection is closing */
  if (hc->state > HTTP_CONN_STATE_ESTABLISHED)
    return -1;

  old_stream->http_req_index = SESSION_INVALID_INDEX;
  /* open new quic stream */
  rv = http_connect_transport_stream (hc_index, thread_index, 0, &new_stream);
  /* pool grow, regrab connection and request */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  req = http_ctx_get_w_thread (req_index, thread_index);
  if (rv)
    {
      HTTP_DBG_LIFECYCLE ("failed to open request stream");
      if (req->req_flags & HTTP_REQ_F_IS_PARENT)
	http_disconnect_transport (hc);
      if (!(req->req_flags & HTTP_REQ_F_APP_CLOSED))
	session_transport_reset_notify (&req->connection);
      session_transport_closed_notify (&req->connection);
      return -1;
    }
  new_stream->http_req_index = req_index;
  req->hr_hc_index = new_stream->hc_hc_index;
  if (req->tx_buf.type == HTTP_BUFFER_PTR &&
      (req->req_flags & (HTTP_REQ_F_TX_EXPECT_CONTINUE | HTTP_REQ_F_TX_CANCELLED)) ==
	(HTTP_REQ_F_TX_EXPECT_CONTINUE | HTTP_REQ_F_TX_CANCELLED))
    req->req_flags &= ~(HTTP_REQ_F_TX_EOF | HTTP_REQ_F_TX_CANCELLED);
  return 0;
}

static void
http3_stream_ctx_reset_rpc (void *arg)
{
  session_t *as = session_get_from_handle_if_valid (pointer_to_uword (arg));
  http_ctx_t *stream, *req;
  http_req_handle_t handle;
  u32 stream_index;
  clib_thread_index_t thread_index;

  if (!as || as->session_state != SESSION_STATE_READY ||
      session_get_transport_proto (as) != TRANSPORT_PROTO_HTTP)
    return;
  handle.as_u32 = as->connection_index;
  if (handle.version != HTTP_VERSION_3)
    return;
  thread_index = as->thread_index;
  req = http_ctx_get_w_thread (handle.req_index, thread_index);
  if (!req->stream_reuse_pending)
    return;
  stream_index = req->hr_hc_index;
  stream = http_ctx_get_w_thread (stream_index, thread_index);
  if (http3_stream_close_if_conn_closed (stream))
    return;

  req->stream_reuse_pending = 0;
  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_METHOD);
  http3_stream_ctx_reset (stream, req);
  req = http_ctx_get_w_thread (handle.req_index, thread_index);
  if (req->hr_hc_index != stream_index && transport_connection_is_descheduled (&req->connection))
    transport_connection_reschedule (&req->connection);
}

static_always_inline int
http3_conn_init (u32 parent_index, clib_thread_index_t thread_index, http_ctx_t *hc)
{
  http_main_t *hm = &http_main;
  http_ctx_t *ctrl_stream;
  u8 *p;
  u32 hc_index = hc->hc_hc_index;

  /* open control stream */
  if (http_connect_transport_stream (parent_index, thread_index, 1,
				     &ctrl_stream))
    {
      HTTP_DBG_LIFECYCLE ("failed to open control stream");
      return -1;
    }
  ctrl_stream->http_req_index = SESSION_INVALID_INDEX;
  /* pool grow, regrab connection */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  hc->our_ctrl_stream_index = ctrl_stream->hc_hc_index;
  hc->peer_max_push_id = HTTP_INVALID_VARINT;
  hc->peer_goaway_id = HTTP_INVALID_VARINT;
  hc->settings = hm->h3_settings;
  /* Clients need app RX FIFO space for an unread Continue record and the final reply metadata. */
  u32 msg_space = (hc->flags & HTTP_CONN_F_IS_SERVER ? 1 : 2) * sizeof (http_msg_t);
  hc->settings.max_field_section_size =
    clib_min (hc->settings.max_field_section_size, hc->hc_app_rx_fifo_size - msg_space);
  http_stream_stat_inc (thread_index, HTTP_VERSION_3, HTTP_STREAM_STAT_CTRL_STREAMS_OPENED);

  vec_reset_length (http_tx_buf (ctrl_stream));
  /* write stream type first; reserve the bytes via vec_add2() so the
   * buffer is grown/unpoisoned before writing through the raw pointer */
  vec_add2 (http_tx_buf (ctrl_stream), p, http_varint_len (HTTP3_STREAM_TYPE_CONTROL));
  http_encode_varint (p, HTTP3_STREAM_TYPE_CONTROL);
  /* write settings frame */
  http3_frame_settings_write (&hm->h3_settings, &http_tx_buf (ctrl_stream));
  /* this should not fail, it's fresh fifo with 4kB chunk */
  http_io_ts_write (ctrl_stream, http_tx_buf (ctrl_stream), vec_len (http_tx_buf (ctrl_stream)), 0,
		    0);
  http_io_ts_after_write (ctrl_stream, 1);
  return 0;
}

__clib_export void
http3_send_goaway (http_ctx_t *hc)
{
  http_ctx_t *ctrl_stream;
  /* for client set to 0 since we don't support push for server use max stream id */
  u64 stream_or_push_id = hc->flags & HTTP_CONN_F_IS_SERVER ? HTTP3_SERVER_MAX_STREAM_ID : 0;

  ctrl_stream = http_ctx_get_w_thread_if_valid (hc->our_ctrl_stream_index, hc->c_thread_index);
  if (!ctrl_stream || ctrl_stream->state == HTTP_CONN_STATE_CLOSED)
    return;
  vec_reset_length (http_tx_buf (ctrl_stream));
  http3_frame_goaway_write (stream_or_push_id, &http_tx_buf (ctrl_stream));
  /* Skip GOAWAY if the entire frame cannot fit before closing the connection. */
  u32 len = vec_len (http_tx_buf (ctrl_stream));
  if (http_io_ts_provision_chunks (ctrl_stream, false, len))
    return;
  http_io_ts_write (ctrl_stream, http_tx_buf (ctrl_stream), len, 0, 0);
  http3_goaway_stat_inc (hc->c_thread_index, HTTP_STAT_SENT);
  http_io_ts_after_write (ctrl_stream, 1);
}

static void
http3_stream_app_close (http_ctx_t *req, http_ctx_t *stream, u8 is_shutdown)
{
  /* Wait for all data to be written to ts */
  if (http_io_as_max_read (req))
    {
      HTTP_DBG_IO ("wait for all data to be written to ts");
      stream->state = HTTP_CONN_STATE_APP_CLOSED;
      return;
    }

  HTTP_DBG_LIFECYCLE ("nothing more to send, confirm close");
  if (PREDICT_FALSE (req->access_log != 0))
    http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
  session_transport_closed_notify (&req->connection);
  http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			HTTP_STREAM_STAT_APP_STREAMS_CLOSED);
  if (!is_shutdown && stream->http_req_index != SESSION_INVALID_INDEX)
    {
      HTTP_DBG_LIFECYCLE ("closing stream");
      http_close_transport_stream (stream);
    }
}

static void
http3_stream_app_close_parent (http_ctx_t *req, http_ctx_t *stream, u8 is_shutdown)
{
  http_ctx_t *hc;

  ASSERT (http_hc_is_valid (stream->hc_http_conn_index, stream->c_thread_index));
  hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
  /* send goaway if shutdown */
  if (is_shutdown)
    http3_send_goaway (hc);

  /* Wait for all data to be written to ts */
  if (http_io_as_max_read (req))
    {
      HTTP_DBG_IO ("wait for all data to be written to ts");
      stream->state = HTTP_CONN_STATE_APP_CLOSED;
      return;
    }

  HTTP_DBG_LIFECYCLE ("nothing more to send, confirm close");
  session_transport_closed_notify (&req->connection);
  http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			HTTP_STREAM_STAT_APP_STREAMS_CLOSED);
  HTTP_DBG_LIFECYCLE ("app closed parent, closing connection");
  http3_set_conn_error_code (hc, HTTP3_ERROR_NO_ERROR);
  http_disconnect_transport (hc);
}

static void
http3_stream_app_close_tunnel (http_ctx_t *req, http_ctx_t *stream, u8 is_shutdown)
{
  http_ctx_t *hc;

  req->req_flags |= is_shutdown ? HTTP_REQ_F_SHUTDOWN_TUNNEL : 0;
  /* Wait for all data to be written to ts */
  if (http_io_as_max_read (req))
    {
      HTTP_DBG_IO ("wait for all data to be written to ts, %U", format_http_conn_state, stream);
      stream->state = HTTP_CONN_STATE_APP_CLOSED;
      return;
    }

  if (stream->flags & HTTP_CONN_F_TUNNEL_RX_CLOSED)
    {
      http3_stream_complete (stream, req);
      return;
    }

  switch (stream->state)
    {
    case HTTP_CONN_STATE_ESTABLISHED:
    case HTTP_CONN_STATE_APP_CLOSED: /* postponed cleanup */
      HTTP_DBG_LIFECYCLE ("app want to close tunnel");
      if (!(req->req_flags & HTTP_REQ_F_SHUTDOWN_TUNNEL) && http_io_ts_max_read (stream))
	{
	  if (req->req_flags & HTTP_REQ_F_IS_PARENT)
	    {
	      HTTP_DBG_LIFECYCLE ("app closed parent, going to reset connection");
	      hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
	      session_reset (session_get_from_handle (hc->hc_tc_session_handle));
	      return;
	    }
	  HTTP_DBG_LIFECYCLE ("app has unread data, going to reset stream");
	  http3_stream_terminate (stream, req, HTTP3_ERROR_CONNECT_ERROR);
	  return;
	}
      HTTP_DBG_LIFECYCLE ("nothing more to send, closing tunnel");
      http_half_close_transport_stream (stream);
      break;
    case HTTP_CONN_STATE_HALF_CLOSED:
      if (!is_shutdown && !http3_stream_cancel_rx (stream, req))
	{
	  http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
	  http3_stream_close (stream, req);
	}
      break;
    case HTTP_CONN_STATE_TRANSPORT_CLOSED:
      if (is_shutdown)
	{
	  /* QUIC FIN can arrive before HTTP delivers the buffered tunnel data. */
	  http_half_close_transport_stream (stream);
	  break;
	}
      HTTP_DBG_LIFECYCLE ("app confirmed tunnel close");
      http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_APP_STREAMS_CLOSED);
      http_close_transport_stream (stream);
      break;
    default:
      ASSERT (0);
      break;
    }
}

/*************************************/
/* request state machine handlers TX */
/*************************************/

static void
http3_client_tx_complete (http_ctx_t *req, transport_send_params_t *sp)
{
  if (!(req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED))
    http_req_state_change (req, HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY);
  else if (req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD)
    {
      /* Opening a replacement stream can relocate the session pool. Defer it
	 until the session-node custom-TX caller has returned. */
      session_t *as = session_get (req->c_s_index, req->c_thread_index);
      req->stream_reuse_pending = 1;
      http_req_state_change (req, HTTP_REQ_STATE_IDLE);
      /* Keep producer events coalesced until the RPC reactivates TX. */
      /* coverity[check_return] - the RPC is queued regardless of the previous flag value */
      svm_fifo_set_event (as->tx_fifo);
      if (sp)
	http_req_deschedule (req, sp);
      else
	transport_connection_deschedule (&req->connection);
      session_send_rpc_evt_to_thread_force (req->c_thread_index, http3_stream_ctx_reset_rpc,
					    uword_to_pointer (as->handle, void *));
    }
}

static void
http3_stream_tx_complete (http_ctx_t *stream, http_ctx_t *req, transport_send_params_t *sp)
{
  http_buffer_free (&req->tx_buf);
  if (!(stream->flags & HTTP_CONN_F_IS_SERVER) && (req->req_flags & HTTP_REQ_F_APP_CLOSED) &&
      http3_stream_cancel_rx (stream, req))
    return;
  http_body_finish (stream, req, HTTP_STAT_SENT, HTTP_BODY_STAT_COMPLETED);
  if ((stream->flags & HTTP_CONN_F_IS_SERVER) || (req->req_flags & HTTP_REQ_F_APP_CLOSED))
    {
      http_req_state_change (req, HTTP_REQ_STATE_IDLE);
      http3_stream_complete (stream, req);
    }
  else
    {
      http_half_close_transport_stream (stream);
      http3_client_tx_complete (req, sp);
    }
}

static http_sm_result_t
http3_req_state_wait_app_reply (http_ctx_t *stream, http_ctx_t *req, transport_send_params_t *sp,
				http3_error_t *error, u32 *n_sent)
{
  http_msg_t msg;
  http_reply_framing_t framing;
  hpack_response_control_data_t control_data;
  u8 *date, *app_headers = 0;
  u32 headers_len, n_written;
  u8 fh_buf[HTTP3_FRAME_HEADER_MAX_LEN];
  u8 fh_len;
  http_sm_result_t rv = HTTP_SM_STOP;
  http_req_state_t new_state;

  http_get_app_msg (req, &msg, 1);
  ASSERT (msg.type == HTTP_MSG_REPLY);

  /* make sure ts tx fifo can actually buffer response message, this should be overestimated since
   * strings are huffman encoded, cap it up to fifo size */
  if (PREDICT_FALSE (
	http_io_ts_provision_chunks (stream, true,
				     clib_min (HTTP3_HEADERS_OVERHEAD + msg.data.headers_len,
					       http_io_ts_fifo_size (stream, 0)))))
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      return HTTP_SM_STOP;
    }

  http_io_as_drain (req, sizeof (msg));

  vec_reset_length (http_tx_buf (stream));
  date = format (0, "%U", format_http_time_now, stream);

  control_data.server_name = stream->app_name;
  control_data.server_name_len = vec_len (stream->app_name);
  control_data.date = date;
  control_data.date_len = vec_len (date);

  if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
    {
      /* Remap an accepted extended CONNECT response. */
      if (msg.code == HTTP_STATUS_SWITCHING_PROTOCOLS)
	msg.code = HTTP_STATUS_OK;

      if (http_status_is_success (msg.code))
	{
	  new_state = http_req_connect_tunnel_state (stream, req);
	  http_access_log_accept_tunnel (req, new_state);
	  http_req_state_change (req, new_state);
	  if (http_req_state_is_udp_tunnel (new_state))
	    req->capsule_rx = (http_capsule_rx_ctx_t) {};
	  req->app_closed_cb = http3_stream_app_close_tunnel;
	}
      else
	{
	  /* Discard RX locally so STOP_SENDING cannot preempt the rejection. */
	  req->req_flags &= ~HTTP_REQ_F_IS_TUNNEL;
	  stream->flags |= HTTP_CONN_F_RX_CANCELLED;
	  http3_stream_discard_rx (stream);
	}
    }
  control_data.sc = msg.code;
  if (http_reply_get_framing (req, &msg, &framing))
    {
      vec_free (date);
      http3_stream_terminate (stream, req, HTTP3_ERROR_INTERNAL_ERROR);
      return HTTP_SM_STOP;
    }
  control_data.content_len = msg.data.body_len;
  control_data.send_content_length = framing.send_content_length;

  if (msg.data.headers_len)
    app_headers = http_get_app_header_list (req, &msg);

  qpack_serialize_response (app_headers, msg.data.headers_len, &control_data,
			    &http_tx_buf (stream));
  vec_free (date);
  headers_len = vec_len (http_tx_buf (stream));

  fh_len =
    http3_frame_header_write (HTTP3_FRAME_TYPE_HEADERS, headers_len, fh_buf);

  svm_fifo_seg_t segs[2] = { { fh_buf, fh_len }, { http_tx_buf (stream), headers_len } };
  /* if this assert adjust formula in the beginning where we try to provision ts fifo chunks */
  ASSERT ((HTTP3_HEADERS_OVERHEAD + msg.data.headers_len) > headers_len);
  n_written = http_io_ts_write_segs (stream, segs, 2, 0, 0);
  *n_sent += n_written;
  ASSERT (n_written == (fh_len + headers_len));
  http_response_tx_stat_inc (stream->c_thread_index, HTTP_VERSION_3, control_data.sc);
  if (n_written == fh_len + headers_len)
    http3_stream_log_response_headers (stream, req, control_data.sc);

  if (framing.has_body)
    {
      ASSERT (!(req->req_flags & HTTP_REQ_F_IS_TUNNEL));
      http_req_tx_buffer_init (req, &msg);
      http_req_state_change (req, framing.streaming ? HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA :
						      HTTP_REQ_STATE_APP_IO_MORE_DATA);
      rv = HTTP_SM_CONTINUE;
      if (framing.streaming)
	{
	  sp->bytes_dequeued += sizeof (msg) + msg.data.headers_len;
	  if (!http_io_as_max_read (req))
	    {
	      if (req->req_flags & HTTP_REQ_F_TX_EOF)
		http3_stream_tx_complete (stream, req, sp);
	      rv = HTTP_SM_STOP;
	    }
	}
    }
  else
    {
      /* all done, close stream */
      if (!(req->req_flags & HTTP_REQ_F_IS_TUNNEL))
	http3_stream_complete (stream, req);
      else if (http_io_ts_max_read (stream) || (req->req_flags & HTTP_REQ_F_PEER_CLOSED))
	{
	  /* Resume RX if DATA or FIN arrived while CONNECT was being established. */
	  session_t *as = session_get (req->c_s_index, req->c_thread_index);
	  session_program_transport_io_evt (as->handle, SESSION_IO_EVT_RX);
	}
    }

  return rv;
}

static http_sm_result_t
http3_req_state_wait_app_method (http_ctx_t *stream, http_ctx_t *req, transport_send_params_t *sp,
				 http3_error_t *error, u32 *n_sent)
{
  http_msg_t msg;
  hpack_request_control_data_t control_data;
  u8 *app_headers = 0;
  u32 headers_len, n_written;
  u8 fh_buf[HTTP3_FRAME_HEADER_MAX_LEN];
  u8 fh_len;
  http_req_state_t new_state = HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY;

  req->response_is_informational = 0;
  req->req_flags &= ~(HTTP_REQ_F_RX_STREAMING | HTTP_REQ_F_RX_EOF | HTTP_REQ_F_RX_HEADERS_RECEIVED |
		      HTTP_REQ_F_RX_TRAILERS | HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_TX_BODY_STARTED);
  http_get_app_msg (req, &msg, 1);
  ASSERT (msg.type == HTTP_MSG_REQUEST);
  if (msg.data.type == HTTP_MSG_DATA_STREAMING &&
      (msg.method_type == HTTP_REQ_CONNECT || msg.method_type == HTTP_REQ_CONNECT_UDP))
    {
      http3_stream_terminate (stream, req, HTTP3_ERROR_INTERNAL_ERROR);
      return HTTP_SM_STOP;
    }

  /* make sure ts tx fifo can actually buffer request message, this should be overestimated since
   * strings are huffman encoded, cap it up to fifo size */
  if (PREDICT_FALSE (http_io_ts_provision_chunks (
	stream, true,
	clib_min (HTTP3_HEADERS_OVERHEAD + msg.data.headers_len + msg.data.target_path_len +
		    msg.data.target_authority_len,
		  http_io_ts_fifo_size (stream, 0)))))
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      return HTTP_SM_STOP;
    }

  http_io_as_drain (req, sizeof (msg));

  vec_reset_length (http_tx_buf (stream));

  req->method = msg.method_type;
  control_data.method = req->method;
  control_data.parsed_bitmap = HPACK_PSEUDO_HEADER_AUTHORITY_PARSED;
  if (msg.method_type == HTTP_REQ_CONNECT || msg.method_type == HTTP_REQ_CONNECT_UDP)
    {
      req->req_flags |= HTTP_REQ_F_IS_TUNNEL;
      req->upgrade_proto = msg.data.upgrade_proto;
      /* deschedule until connect response, app might start enqueue tunneled data */
      http_req_deschedule (req, sp);
      if (msg.data.upgrade_proto != HTTP_UPGRADE_PROTO_NA)
	{
	  control_data.authority = stream->host;
	  control_data.authority_len = vec_len (stream->host);
	  control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_SCHEME_PARSED;
	  control_data.scheme = HTTP_URL_SCHEME_HTTPS;
	  control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_PATH_PARSED;
	  control_data.path =
	    http_get_app_target (req, &msg, &control_data.authority, &control_data.authority_len);
	  control_data.path_len = msg.data.target_path_len;
	  control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_PROTOCOL_PARSED;
	  control_data.protocol = (u8 *) http3_ext_connect_proto[msg.data.upgrade_proto].base;
	  control_data.protocol_len = http3_ext_connect_proto[msg.data.upgrade_proto].len;
	  HTTP_DBG_DETAIL ("extended connect %s %U",
			   http3_ext_connect_proto[msg.data.upgrade_proto].base, format_http_bytes,
			   control_data.path, (uword) control_data.path_len);
	}
      else
	{
	  /* tunnels to a target connect to it, so it is their authority */
	  control_data.authority = http_get_app_target (req, &msg, 0, 0);
	  control_data.authority_len = msg.data.target_path_len;
	  HTTP_DBG_DETAIL (
	    "opening %s tunnel to %U", msg.method_type == HTTP_REQ_CONNECT_UDP ? "udp" : "tcp",
	    format_http_bytes, control_data.authority, (uword) control_data.authority_len);
	  if (msg.method_type == HTTP_REQ_CONNECT_UDP)
	    {
	      /* path is always "/", we set it here, app send us just authority part */
	      control_data.path = (u8 *) http_masque_draft03_path.base;
	      control_data.path_len = http_masque_draft03_path.len;
	      control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_PATH_PARSED;
	      /* scheme is always masque */
	      control_data.scheme = HTTP_URL_SCHEME_MASQUE;
	      control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_SCHEME_PARSED;
	      req->req_flags |= HTTP_REQ_F_CONNECT_UDP_DRAFT03;
	    }
	}
    }
  else
    {
      control_data.authority = stream->host;
      control_data.authority_len = vec_len (stream->host);
      control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_SCHEME_PARSED;
      control_data.scheme = HTTP_URL_SCHEME_HTTPS;
      control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_PATH_PARSED;
      control_data.path =
	http_get_app_target (req, &msg, &control_data.authority, &control_data.authority_len);
      control_data.path_len = msg.data.target_path_len;
      HTTP_DBG_DETAIL ("%U %U", format_http_method, control_data.method, format_http_bytes,
		       control_data.path, (uword) control_data.path_len);
    }
  control_data.user_agent = stream->app_name;
  control_data.user_agent_len = vec_len (stream->app_name);
  control_data.content_len = msg.data.type == HTTP_MSG_DATA_STREAMING || !msg.data.body_len ?
			       HPACK_ENCODER_SKIP_CONTENT_LEN :
			       msg.data.body_len;

  if (msg.data.headers_len)
    app_headers = http_get_app_header_list (req, &msg);

  http_req_set_tx_expect (req, &msg);

  qpack_serialize_request (app_headers, msg.data.headers_len, &control_data, &http_tx_buf (stream));

  headers_len = vec_len (http_tx_buf (stream));

  fh_len =
    http3_frame_header_write (HTTP3_FRAME_TYPE_HEADERS, headers_len, fh_buf);

  svm_fifo_seg_t segs[2] = { { fh_buf, fh_len }, { http_tx_buf (stream), headers_len } };
  /* if this assert adjust formula in the beginning where we try to provision ts fifo chunks */
  ASSERT ((HTTP3_HEADERS_OVERHEAD + msg.data.headers_len + msg.data.target_path_len +
	   msg.data.target_authority_len) > headers_len);
  n_written = http_io_ts_write_segs (stream, segs, 2, 0, 0);
  ASSERT (n_written == (fh_len + headers_len));
  http_message_stat_inc (stream->c_thread_index, HTTP_VERSION_3, HTTP_MESSAGE_STAT_REQUESTS_SENT);

  if (msg.data.body_len || msg.data.type == HTTP_MSG_DATA_STREAMING)
    {
      ASSERT (!(req->req_flags & HTTP_REQ_F_IS_TUNNEL));
      http_req_tx_buffer_init (req, &msg);
      new_state = msg.data.type == HTTP_MSG_DATA_STREAMING ?
		    HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA :
		    HTTP_REQ_STATE_APP_IO_MORE_DATA;
    }
  else if (!(req->req_flags & HTTP_REQ_F_IS_TUNNEL))
    {
      /* all done, close stream for sending */
      http_half_close_transport_stream (stream);
    }

  *n_sent += n_written;
  http_req_state_change (req, new_state);
  if (msg.data.type == HTTP_MSG_DATA_STREAMING)
    sp->bytes_dequeued += sizeof (msg) + msg.data.target_path_len + msg.data.target_authority_len +
			  msg.data.headers_len;
  else if (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE)
    http_io_as_dequeue_notify (req, sizeof (msg));

  if (PREDICT_FALSE (req->req_flags & HTTP_REQ_F_TX_PTR_WAIT_CONTINUE))
    {
      sp->tx_offset = sizeof (uword);
      return HTTP_SM_STOP;
    }
  if (msg.data.type == HTTP_MSG_DATA_STREAMING && !http_io_as_max_read (req))
    {
      if (req->req_flags & HTTP_REQ_F_TX_EOF)
	http3_stream_tx_complete (stream, req, sp);
      return HTTP_SM_STOP;
    }

  return new_state == HTTP_REQ_STATE_APP_IO_MORE_DATA ||
	     new_state == HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA ?
	   HTTP_SM_CONTINUE :
	   HTTP_SM_STOP;
}

static http_sm_result_t
http3_req_state_app_io_more_streaming_data (http_ctx_t *stream, http_ctx_t *req,
					    transport_send_params_t *sp, http3_error_t *error,
					    u32 *n_sent)
{
  svm_fifo_seg_t segs[HTTP_BUFFER_MAX_SEGS + 1], *app_segs;
  u8 fh[HTTP3_FRAME_HEADER_MAX_LEN];
  u32 max_write, n_read, n_segs, n_written;

  max_write = http_io_ts_max_write (stream, sp);
  if (max_write <= HTTP3_FRAME_HEADER_MAX_LEN)
    {
      if (http_io_ts_max_write (stream, 0) <= HTTP3_FRAME_HEADER_MAX_LEN)
	{
	  http_io_ts_note_fifo_blocked (stream);
	  http_req_deschedule (req, sp);
	  http_io_ts_add_want_deq_ntf (stream);
	}
      return HTTP_SM_STOP;
    }
  n_read =
    http_buffer_get_segs (&req->tx_buf, max_write - HTTP3_FRAME_HEADER_MAX_LEN, &app_segs, &n_segs);
  ASSERT (n_read > 0);
  if (PREDICT_FALSE (
	http_io_ts_provision_chunks (stream, true, n_read + HTTP3_FRAME_HEADER_MAX_LEN)))
    return HTTP_SM_STOP;

  segs[0].data = fh;
  segs[0].len = http3_frame_header_write (HTTP3_FRAME_TYPE_DATA, n_read, fh);
  clib_memcpy_fast (segs + 1, app_segs, n_segs * sizeof (*segs));
  n_written = http_io_ts_write_segs (stream, segs, n_segs + 1, sp, 0);
  *n_sent += n_written;
  ASSERT (n_written == n_read + segs[0].len);
  http_body_bytes_add (stream, req, HTTP_STAT_SENT, n_written - segs[0].len);
  if (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE)
    req->req_flags |= HTTP_REQ_F_TX_BODY_STARTED;
  http_buffer_drain (&req->tx_buf, n_read);
  if ((req->req_flags & HTTP_REQ_F_TX_EOF) && !http_io_as_max_read (req))
    http3_stream_tx_complete (stream, req, sp);
  return HTTP_SM_STOP;
}

static http_sm_result_t
http3_req_state_app_io_more_data (http_ctx_t *stream, http_ctx_t *req, transport_send_params_t *sp,
				  http3_error_t *error, u32 *n_sent)
{
  http_buffer_t *hb = &req->tx_buf;
  u32 max_write, n_read, n_segs, n_written;
  svm_fifo_seg_t segs[HTTP_BUFFER_MAX_SEGS + 1], *app_segs;
  u8 fh_buf[HTTP3_FRAME_HEADER_MAX_LEN];
  u8 fh_len, finished;

  ASSERT (http_buffer_bytes_left (hb) > 0);

  max_write = http_io_ts_max_write (stream, 0);
  if (max_write <= HTTP3_FRAME_HEADER_MAX_LEN)
    {
      HTTP_DBG_IO ("ts tx fifo full");
      http_io_ts_note_fifo_blocked (stream);
      http_req_deschedule (req, sp);
      http_io_ts_add_want_deq_ntf (stream);
      return HTTP_SM_STOP;
    }
  max_write -= HTTP3_FRAME_HEADER_MAX_LEN;

  n_read = http_buffer_get_segs (hb, max_write, &app_segs, &n_segs);
  if (n_read == 0)
    {
      HTTP_DBG_IO ("no data to deq");
      return HTTP_SM_STOP;
    }

  ASSERT (n_read);

  /* make sure ts tx fifo can actually buffer frame */
  if (PREDICT_FALSE (
	http_io_ts_provision_chunks (stream, true, n_read + HTTP3_FRAME_HEADER_MAX_LEN)))
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      return HTTP_SM_STOP;
    }

  fh_len = http3_frame_header_write (HTTP3_FRAME_TYPE_DATA, n_read, fh_buf);
  segs[0].len = fh_len;
  segs[0].data = fh_buf;
  clib_memcpy_fast (segs + 1, app_segs, n_segs * sizeof (*segs));
  n_written = http_io_ts_write_segs (stream, segs, n_segs + 1, sp, 0);
  *n_sent += n_written;
  n_written -= fh_len;
  ASSERT (n_written == n_read);
  http_body_bytes_add (stream, req, HTTP_STAT_SENT, n_written);
  if (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE)
    req->req_flags |= HTTP_REQ_F_TX_BODY_STARTED;
  http_buffer_drain (hb, n_written);
  finished = (http_buffer_bytes_left (hb) == 0);

  if (finished)
    {
      http_body_finish (stream, req, HTTP_STAT_SENT, HTTP_BODY_STAT_COMPLETED);
      if (stream->flags & HTTP_CONN_F_IS_SERVER)
	{ /* all done, close stream */
	  http_buffer_free (hb);
	  http3_stream_complete (stream, req);
	}
      else
	{
	  /* all done, close stream for sending */
	  http_buffer_free (hb);
	  http_half_close_transport_stream (stream);
	  http3_client_tx_complete (req, sp);
	}
    }

  return HTTP_SM_STOP;
}

static http_sm_result_t
http3_req_state_tunnel_tx (http_ctx_t *stream, http_ctx_t *req, transport_send_params_t *sp,
			   http3_error_t *error, u32 *n_sent)
{
  u32 max_write, max_read, n_read, n_segs = 2, n_written;
  svm_fifo_seg_t segs[n_segs + 1];
  u8 fh_buf[HTTP3_FRAME_HEADER_MAX_LEN];
  u8 fh_len;

  max_read = http_io_as_max_read (req);
  if (max_read == 0)
    {
      HTTP_DBG_IO ("max_read == 0");
      return HTTP_SM_STOP;
    }
  max_write = http_io_ts_max_write (stream, 0);
  if (max_write <= HTTP3_FRAME_HEADER_MAX_LEN)
    {
      HTTP_DBG_IO ("ts tx fifo full");
      http_io_ts_note_fifo_blocked (stream);
      http_req_deschedule (req, sp);
      http_io_ts_add_want_deq_ntf (stream);
      return HTTP_SM_STOP;
    }
  max_write -= HTTP3_FRAME_HEADER_MAX_LEN;
  max_read = clib_min (max_write, max_read);

  n_read = http_io_as_read_segs (req, segs + 1, &n_segs, max_read);

  /* make sure ts tx fifo can actually buffer frame */
  if (PREDICT_FALSE (
	http_io_ts_provision_chunks (stream, true, n_read + HTTP3_FRAME_HEADER_MAX_LEN)))
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      return HTTP_SM_STOP;
    }

  fh_len = http3_frame_header_write (HTTP3_FRAME_TYPE_DATA, n_read, fh_buf);
  segs[0].len = fh_len;
  segs[0].data = fh_buf;
  n_written = http_io_ts_write_segs (stream, segs, n_segs + 1, sp, 0);
  *n_sent += n_written;
  n_written -= fh_len;
  HTTP_DBG_IO ("written %u", n_written);
  ASSERT (n_written == n_read);
  http_access_log_body_bytes_add (req, HTTP_STAT_SENT, n_written);
  http_io_as_drain (req, n_written);

  return HTTP_SM_STOP;
}

static_always_inline http_sm_result_t
http3_req_state_udp_tunnel_tx_inline (http_ctx_t *stream, http_ctx_t *req,
				      transport_send_params_t *sp, http3_error_t *error,
				      u32 *n_sent, u8 is_draft03)
{
  u32 max_read, max_write, n_written, dgram_size, capsule_size, n_segs = 2;
  session_dgram_hdr_t hdr;
  svm_fifo_seg_t segs[n_segs + 2]; /* 2 extra segments for frame and caspule headers */
  u8 *payload;
  u8 fh_buf[HTTP3_FRAME_HEADER_MAX_LEN];
  u8 fh_len;
  u8 capsule_header[HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD];
  u8 capsule_header_len;

  max_read = http_io_as_max_read (req);
  if (max_read < sizeof (hdr))
    {
      HTTP_DBG_IO ("max_read == 0");
      return HTTP_SM_STOP;
    }
  /* read datagram header */
  http_io_as_peek (req, (u8 *) &hdr, sizeof (hdr), 0);
  HTTP_DBG_IO ("datagram len %u", hdr.data_length);
  if (PREDICT_FALSE (hdr.data_length == 0))
    {
      http_io_as_drain (req, sizeof (hdr));
      sp->bytes_dequeued += sizeof (hdr);
      if (max_read == sizeof (hdr))
	return HTTP_SM_STOP;

      /* Discards do not consume transport FIFO space. */
      if (sp->bytes_dequeued >= HTTP3_UDP_TX_DISCARD_BUDGET)
	{
	  sp->flags |= TRANSPORT_SND_F_POSTPONE;
	  return HTTP_SM_STOP;
	}

      return HTTP_SM_CONTINUE;
    }
  ASSERT (hdr.data_length <= HTTP_UDP_PAYLOAD_MAX_LEN);
  dgram_size = hdr.data_length + SESSION_CONN_HDR_LEN;
  if (PREDICT_FALSE (max_read < dgram_size))
    {
      HTTP_DBG_IO ("datagram incomplete");
      return HTTP_SM_STOP;
    }
  ASSERT (max_read >= dgram_size);
  max_write = http_io_ts_max_write (stream, 0);
  if (PREDICT_FALSE (max_write < (hdr.data_length + HTTP3_FRAME_HEADER_MAX_LEN +
				  HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD)))
    {
      HTTP_DBG_IO ("ts tx fifo full");
      http_io_ts_note_fifo_blocked (stream);
      http_req_deschedule (req, sp);
      http_io_ts_add_want_deq_ntf (stream);
      return HTTP_SM_STOP;
    }

  /* make sure ts tx fifo can actually buffer frame */
  if (PREDICT_FALSE (http_io_ts_provision_chunks (stream, true,
						  hdr.data_length + HTTP3_FRAME_HEADER_MAX_LEN +
						    HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD)))
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      return HTTP_SM_STOP;
    }

  http_io_as_drain (req, sizeof (hdr));
  /* create capsule header */
  payload = http_encap_udp_payload_datagram (capsule_header, hdr.data_length, is_draft03);
  capsule_header_len = payload - capsule_header;
  ASSERT (capsule_header_len <= HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD);
  capsule_size = capsule_header_len + hdr.data_length;
  /* read payload */
  http_io_as_read_segs (req, segs + 2, &n_segs, hdr.data_length);
  fh_len = http3_frame_header_write (HTTP3_FRAME_TYPE_DATA, capsule_size, fh_buf);
  segs[0].len = fh_len;
  segs[0].data = fh_buf;
  segs[1].len = capsule_header_len;
  segs[1].data = capsule_header;
  n_written = http_io_ts_write_segs (stream, segs, n_segs + 2, 0, 0);
  *n_sent += n_written;
  ASSERT (n_written == (fh_len + capsule_size));
  if (n_written == fh_len + capsule_size)
    http_access_log_body_bytes_add (req, HTTP_STAT_SENT, hdr.data_length);
  http_io_as_drain (req, hdr.data_length);
  sp->bytes_dequeued += dgram_size;
  HTTP_DBG_IO ("capsule payload len %u", hdr.data_length);
  return (max_read - dgram_size) ? HTTP_SM_CONTINUE : HTTP_SM_STOP;
}

static http_sm_result_t
http3_req_state_udp_tunnel_tx (http_ctx_t *stream, http_ctx_t *req, transport_send_params_t *sp,
			       http3_error_t *error, u32 *n_sent)
{
  return http3_req_state_udp_tunnel_tx_inline (stream, req, sp, error, n_sent, 0);
}

static http_sm_result_t
http3_req_state_udp_tunnel_draft03_tx (http_ctx_t *stream, http_ctx_t *req,
				       transport_send_params_t *sp, http3_error_t *error,
				       u32 *n_sent)
{
  return http3_req_state_udp_tunnel_tx_inline (stream, req, sp, error, n_sent, 1);
}

static_always_inline void
http3_stream_respond_early (http_ctx_t *stream, http_ctx_t *req, http_status_code_t status)
{
  if (http3_stream_cancel_rx (stream, req))
    return;

  u8 fh_buf[HTTP3_FRAME_HEADER_MAX_LEN];
  u8 fh_len;
  u32 headers_len, n_written;
  u8 *date = format (0, "%U", format_http_time_now, stream);
  hpack_response_control_data_t control_data = {
    .content_len = 0,
    .send_content_length = 1,
    .server_name = stream->app_name,
    .server_name_len = vec_len (stream->app_name),
    .date = date,
    .date_len = vec_len (date),
    .sc = status,
  };

  vec_reset_length (http_tx_buf (stream));
  qpack_serialize_response (0, 0, &control_data, &http_tx_buf (stream));
  vec_free (date);
  headers_len = vec_len (http_tx_buf (stream));
  fh_len = http3_frame_header_write (HTTP3_FRAME_TYPE_HEADERS, headers_len, fh_buf);
  svm_fifo_seg_t segs[2] = { { fh_buf, fh_len }, { http_tx_buf (stream), headers_len } };
  /* this should not fail, it's fresh fifo with 4kB chunk and we are sending small response */
  n_written = http_io_ts_write_segs (stream, segs, 2, 0, 0);
  ASSERT (n_written == (fh_len + headers_len));
  http_response_tx_stat_inc (stream->c_thread_index, HTTP_VERSION_3, control_data.sc);
  if (n_written == fh_len + headers_len)
    http3_stream_log_response_headers (stream, req, status);
  http3_stream_complete (stream, req);
  http_io_ts_after_write (stream, 0);
}

static void
http3_send_431 (http_ctx_t *stream, http_ctx_t *req)
{
  hpack_response_control_data_t control_data = {};
  u8 *date;
  u8 fh_buf[HTTP3_FRAME_HEADER_MAX_LEN];
  u8 fh_len;
  u32 headers_len;

  ASSERT (stream->flags & HTTP_CONN_F_IS_SERVER);
  http_error_stat_inc (stream->c_thread_index, HTTP_VERSION_3, HTTP_ERROR_STAT_HEADER_LIMIT);
  if (http3_stream_cancel_rx (stream, req))
    return;

  vec_reset_length (http_tx_buf (stream));
  date = format (0, "%U", format_http_time_now, stream);
  control_data.server_name = stream->app_name;
  control_data.server_name_len = vec_len (stream->app_name);
  control_data.date = date;
  control_data.date_len = vec_len (date);
  control_data.sc = HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE;
  qpack_serialize_response (0, 0, &control_data, &http_tx_buf (stream));
  vec_free (date);
  headers_len = vec_len (http_tx_buf (stream));
  fh_len = http3_frame_header_write (HTTP3_FRAME_TYPE_HEADERS, headers_len, fh_buf);
  svm_fifo_seg_t segs[2] = { { fh_buf, fh_len }, { http_tx_buf (stream), headers_len } };
  /* this should not fail, it's fresh fifo with 4kB chunk and we are sending small response */
  http_io_ts_write_segs (stream, segs, 2, 0, 0);
  http_response_tx_stat_inc (stream->c_thread_index, HTTP_VERSION_3, control_data.sc);
  http_io_ts_after_write (stream, 0);
  /* notify app that nothing will happen */
  if (!(req->req_flags & HTTP_REQ_F_APP_CLOSED))
    session_transport_reset_notify (&req->connection);
  session_transport_closed_notify (&req->connection);
  http_close_transport_stream (stream);
}

static http_sm_result_t
http3_req_state_wait_transport_method (http_ctx_t *stream, http_ctx_t *req,
				       transport_send_params_t *sp, http3_error_t *error,
				       u32 *n_deq)
{
  http_ctx_t *hc;
  hpack_request_control_data_t control_data;
  http_msg_t msg;
  http_req_state_t new_state = HTTP_REQ_STATE_WAIT_APP_REPLY;
  http_worker_t *wrk = http_worker_get (stream->c_thread_index);
  u8 *rx_buf;
  http_sm_result_t res = HTTP_SM_STOP;

  if (PREDICT_FALSE (req->fh.length > http_io_ts_fifo_size (stream, 1)))
    {
      HTTP_DBG_IO ("ts rx fifo too small to hold headers frame (%lu)", req->fh.length);
      *n_deq = 0;
      http3_send_431 (stream, req);
      return HTTP_SM_STOP;
    }

  if (http_io_ts_max_read (stream) < req->fh.length)
    {
      HTTP_DBG_IO ("headers frame incomplete");
      *n_deq = 0;
      return HTTP_SM_STOP;
    }

  rx_buf = http_get_rx_buf_len (stream, req->fh.length);
  http_io_ts_read (stream, rx_buf, req->fh.length, 0);
  *n_deq = req->fh.length;

  hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
  *error = qpack_parse_request (rx_buf, req->fh.length, wrk->header_list,
				hc->settings.max_field_section_size, &control_data, &req->headers,
				&hc->qpack_decoder_ctx);
  if (*error != HTTP3_ERROR_NO_ERROR)
    {
      HTTP_DBG_DETAIL ("qpack_parse_request failed: %U", format_http3_error, *error);
      /* message error is only stream error */
      if (*error == HTTP3_ERROR_MESSAGE_ERROR)
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	  return HTTP_SM_STOP;
	}
      else if (*error == HTTP3_ERROR_DECODED_HEADER_LIMIT)
	{
	  HTTP_DBG_DETAIL ("MAX_FIELD_SECTION_SIZE exceeded");
	  http3_send_431 (stream, req);
	  return HTTP_SM_STOP;
	}
      /* otherwise it's connection error */
      return HTTP_SM_ERROR;
    }

  req->control_data_len = control_data.control_data_len;
  req->headers_offset = control_data.headers - wrk->header_list;
  req->headers_len = control_data.headers_len;
  req->body_len = 0;

  if (hpack_validate_request_pseudo_headers (&control_data, hc->settings.enable_connect_protocol))
    {
      http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
      return HTTP_SM_STOP;
    }
  req->method = control_data.method;
  /* coverity[overflow_assign] - ~0 is truncated to ~0 */
  req->content_len_header_index = control_data.content_len_header_index;
  if (req->content_len_header_index != ~0)
    {
      if (http_parse_content_length (req, wrk->header_list))
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	  return HTTP_SM_STOP;
	}
    }
  http_message_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			 HTTP_MESSAGE_STAT_REQUESTS_RECEIVED);
  if (PREDICT_FALSE (http_access_log_is_enabled (hc)))
    {
      transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_STREAM_ID };
      session_t *ts = session_get_from_handle (stream->hc_tc_session_handle);

      if (!session_transport_attribute (ts, 1 /* is_get */, &attr))
	http_access_log_start_multiplexed (hc, req, attr.stream_id, &control_data);
    }
  if ((control_data.parsed_bitmap & HPACK_PSEUDO_HEADER_SCHEME_PARSED) &&
      control_data.scheme == HTTP_URL_SCHEME_UNKNOWN)
    {
      http3_stream_respond_early (stream, req, HTTP_STATUS_MISDIRECTED_REQUEST);
      return HTTP_SM_STOP;
    }
  if (control_data.method == HTTP_REQ_CONNECT)
    {
      if (control_data.parsed_bitmap & HPACK_PSEUDO_HEADER_PROTOCOL_PARSED)
	{
	  /* extended CONNECT (RFC9220), parse protocol header value */
	  if (0)
	    ;
#define _(sym, str)                                                                                \
  else if (http_token_is_case ((const char *) control_data.protocol, control_data.protocol_len,    \
			       http_token_lit (str))) req->upgrade_proto =                         \
    HTTP_UPGRADE_PROTO_##sym;
	  foreach_http_upgrade_proto
#undef _
	    else
	  {
	    HTTP_DBG_DETAIL ("unsupported extended connect protocol %U", format_http_bytes,
			     control_data.protocol, (uword) control_data.protocol_len);
	    http3_stream_respond_early (stream, req, HTTP_STATUS_NOT_IMPLEMENTED);
	    return HTTP_SM_STOP;
	  }
	}
      else
	{
	  req->upgrade_proto = HTTP_UPGRADE_PROTO_NA;
	}
      if (req->upgrade_proto == HTTP_UPGRADE_PROTO_CONNECT_UDP)
	http_access_log_set_udp_format (req, false);
      req->req_flags |= HTTP_REQ_F_IS_TUNNEL;
    }
  else if (control_data.method == HTTP_REQ_CONNECT_UDP)
    {
      if (!(hc->flags & HTTP_CONN_F_CONNECT_UDP_DRAFT03))
	{
	  HTTP_DBG_DETAIL ("CONNECT-UDP method but masque-connect-udp-draft-03 not enabled");
	  http3_stream_respond_early (stream, req, HTTP_STATUS_NOT_IMPLEMENTED);
	  return HTTP_SM_STOP;
	}
      req->req_flags |= HTTP_REQ_F_IS_TUNNEL;
      req->req_flags |= HTTP_REQ_F_CONNECT_UDP_DRAFT03;
      http_access_log_set_udp_format (req, true);
      req->upgrade_proto = HTTP_UPGRADE_PROTO_NA;
    }

  if (control_data.method == HTTP_REQ_UNKNOWN)
    {
      HTTP_DBG_DETAIL ("unsupported method");
      http3_stream_respond_early (stream, req, HTTP_STATUS_NOT_IMPLEMENTED);
      return HTTP_SM_STOP;
    }

  /* Body processing follows validation and the early response decisions. */
  if (req->content_len_header_index != ~0 && req->body_len)
    new_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
  else if (req->content_len_header_index == ~0 && !(req->req_flags & HTTP_REQ_F_IS_TUNNEL) &&
	   !(!http_io_ts_max_read (stream) && (req->req_flags & HTTP_REQ_F_PEER_CLOSED)))
    {
      req->req_flags |= HTTP_REQ_F_RX_STREAMING;
      new_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA;
    }
  res = (req->req_flags & HTTP_REQ_F_IS_TUNNEL) ? HTTP_SM_STOP : HTTP_SM_CONTINUE;
  if (req->body_len || (control_data.expect_continue && (req->req_flags & HTTP_REQ_F_RX_STREAMING)))
    http_body_start_rx (req);
  req->to_recv = req->body_len;

  http_set_target_path (req, wrk->header_list, control_data.path, control_data.path_len,
			control_data.query_offset);

  msg.type = HTTP_MSG_REQUEST;
  msg.method_type = req->method;
  msg.data.flags = 0;
  if (control_data.expect_continue && !(req->req_flags & HTTP_REQ_F_IS_TUNNEL))
    {
      req->req_flags |= HTTP_REQ_F_RX_EXPECT_CONTINUE;
      msg.data.flags = HTTP_MSG_DATA_F_EXPECT_CONTINUE;
    }
  msg.data.type =
    req->req_flags & HTTP_REQ_F_RX_STREAMING ? HTTP_MSG_DATA_STREAMING : HTTP_MSG_DATA_INLINE;
  msg.data.len = req->control_data_len;
  msg.data.scheme = control_data.scheme;
  msg.data.target_form =
    !(control_data.parsed_bitmap & HPACK_PSEUDO_HEADER_PATH_PARSED) ?
      HTTP_TARGET_AUTHORITY_FORM :
      (control_data.path_len == 1 && control_data.path[0] == '*' ? HTTP_TARGET_ASTERISK_FORM :
								   HTTP_TARGET_ORIGIN_FORM);
  msg.data.target_authority_offset = control_data.authority - wrk->header_list;
  msg.data.target_authority_len = control_data.authority_len;
  msg.data.target_path_offset = req->target_path_offset;
  msg.data.target_path_len = req->target_path_len;
  msg.data.target_query_offset = req->target_query_offset;
  msg.data.target_query_len = req->target_query_len;
  msg.data.headers_offset = req->headers_offset;
  msg.data.headers_len = req->headers_len;
  msg.data.headers_ctx = pointer_to_uword (req->headers);
  msg.data.upgrade_proto = HTTP_UPGRADE_PROTO_NA;
  msg.data.body_offset = req->control_data_len;
  msg.data.body_len = req->body_len;
  msg.data.upgrade_proto = req->upgrade_proto;

  svm_fifo_seg_t segs[2] = { { (u8 *) &msg, sizeof (msg) },
			     { wrk->header_list, req->control_data_len } };
  HTTP_DBG_DETAIL ("%U", format_http_bytes, wrk->header_list, (uword) req->control_data_len);
  http_io_as_write_segs (req, segs, 2, 0);
  http_req_state_change (req, new_state);
  req->req_flags |= HTTP_REQ_F_RX_HEADERS_RECEIVED;
  req->fh.length = 0;
  http_app_worker_rx_notify (req);

  return res;
}

static http_sm_result_t
http3_req_state_wait_transport_reply (http_ctx_t *stream, http_ctx_t *req,
				      transport_send_params_t *sp, http3_error_t *error, u32 *n_deq)
{
  http_ctx_t *hc;
  hpack_response_control_data_t control_data = {};
  http_msg_t msg;
  http_req_state_t new_state = HTTP_REQ_STATE_WAIT_APP_METHOD;
  http_worker_t *wrk = http_worker_get (stream->c_thread_index);
  u8 *rx_buf;
  http_sm_result_t res = HTTP_SM_STOP;

  if (PREDICT_FALSE (req->fh.length > http_io_ts_fifo_size (stream, 1)))
    {
      HTTP_DBG_IO ("ts rx fifo too small to hold headers frame (%lu)", req->fh.length);
      *error = HTTP3_ERROR_ENCODED_HEADER_LIMIT;
      *n_deq = 0;
      return HTTP_SM_ERROR;
    }

  if (http_io_ts_max_read (stream) < req->fh.length)
    {
      HTTP_DBG_IO ("headers frame incomplete");
      *error = HTTP3_ERROR_INCOMPLETE;
      *n_deq = 0;
      return HTTP_SM_ERROR;
    }

  rx_buf = http_get_rx_buf_len (stream, req->fh.length);
  http_io_ts_read (stream, rx_buf, req->fh.length, 0);
  *n_deq = req->fh.length;

  hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);

  vec_reset_length (req->headers);
  *error = qpack_parse_response (rx_buf, req->fh.length, wrk->header_list,
				 hc->settings.max_field_section_size, &control_data, &req->headers,
				 &hc->qpack_decoder_ctx);
  if (*error != HTTP3_ERROR_NO_ERROR)
    {
      HTTP_DBG_DETAIL ("qpack_parse_response failed");
      /* message error is only stream error, otherwise it's connection error */
      if (*error == HTTP3_ERROR_MESSAGE_ERROR)
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	  return HTTP_SM_STOP;
	}
      return HTTP_SM_ERROR;
    }

  if (!(control_data.parsed_bitmap & HPACK_PSEUDO_HEADER_STATUS_PARSED))
    {
      HTTP_DBG_DETAIL (":status pseudo-header missing in response");
      http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
      return HTTP_SM_STOP;
    }

  req->control_data_len = control_data.control_data_len;
  req->headers_offset = control_data.headers - wrk->header_list;
  req->headers_len = control_data.headers_len;
  req->status_code = http_sc_by_u16 (control_data.wire_status);
  req->body_len = 0;
  /* coverity[overflow_assign] - ~0 is truncated to ~0 */
  req->content_len_header_index = control_data.content_len_header_index;

  /* Informational headers do not start or complete the response body. */
  if (control_data.wire_status < 200)
    {
      if (control_data.content_len_header_index != ~0)
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	  return HTTP_SM_STOP;
	}
      http_response_rx_stat_inc (stream->c_thread_index, HTTP_VERSION_3, req->status_code);
      req->response_is_informational = 1;
      if (control_data.wire_status == 100)
	http_req_notify_continue (req);
      req->fh.length = 0;
      return HTTP_SM_CONTINUE;
    }

  req->response_is_informational = 0;
  bool success = http_status_is_success (req->status_code);
  /* Rejections may stop the upload; successful responses can be full-duplex. */
  bool expecting = (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE) && req->tx_buf.vft;
  if ((expecting && !(req->req_flags & HTTP_REQ_F_TX_BODY_STARTED)) ||
      (!success && (expecting || http_req_tx_streaming_pending (req))))
    {
      http3_discard_upload (stream, req);
      if (req->req_flags & HTTP_REQ_F_TX_STREAMING)
	{
	  http_half_close_transport_stream (stream);
	  if (req->req_flags & HTTP_REQ_F_PEER_CLOSED)
	    stream->state = HTTP_CONN_STATE_TRANSPORT_CLOSED;
	}
      else
	/* Preserve response RX before resetting the truncated fixed-length request. */
	req->req_flags |= HTTP_REQ_F_TX_ABORT_PENDING;
    }

  if ((req->req_flags & HTTP_REQ_F_IS_TUNNEL) && success)
    {
      new_state = http_req_connect_tunnel_state (stream, req);
      req->app_closed_cb = http3_stream_app_close_tunnel;
      /* reschedule, we can now transfer tunnel data */
      transport_connection_reschedule (&req->connection);
      /* cleanup some stuff we don't need anymore in tunnel mode */
      vec_free (req->headers);
    }
  else
    {
      /* failed CONNECT response use ordinary HTTP body framing */
      req->req_flags &= ~HTTP_REQ_F_IS_TUNNEL;
      if (req->content_len_header_index != ~0 && http_parse_content_length (req, wrk->header_list))
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	  return HTTP_SM_STOP;
	}
      if (req->method == HTTP_REQ_HEAD)
	{
	  http_response_rx_stat_inc (stream->c_thread_index, HTTP_VERSION_3, req->status_code);
	  req->to_recv = 0;
	  if (http_stage_bodyless_reply (req, wrk->header_list))
	    {
	      http3_stream_terminate (stream, req, HTTP3_ERROR_INTERNAL_ERROR);
	      return HTTP_SM_STOP;
	    }
	  req->req_flags |= HTTP_REQ_F_RX_HEADERS_RECEIVED;
	  http_req_state_change (req, HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA);
	  req->fh.length = 0;
	  return HTTP_SM_CONTINUE;
	}
      if (req->status_code == HTTP_STATUS_NO_CONTENT ||
	  req->status_code == HTTP_STATUS_NOT_MODIFIED)
	req->body_len = 0;
      if (req->body_len)
	{
	  new_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
	  res = HTTP_SM_CONTINUE;
	}
      else if (req->content_len_header_index == ~0 && req->status_code != HTTP_STATUS_NO_CONTENT &&
	       req->status_code != HTTP_STATUS_NOT_MODIFIED &&
	       !(!http_io_ts_max_read (stream) && (req->req_flags & HTTP_REQ_F_PEER_CLOSED)))
	{
	  req->req_flags |= HTTP_REQ_F_RX_STREAMING;
	  new_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA;
	  res = HTTP_SM_CONTINUE;
	}
      else if (req->tx_buf.vft)
	http_req_rx_mark_eof (req);
      if (req->body_len)
	http_body_start_rx (req);
    }
  http_response_rx_stat_inc (stream->c_thread_index, HTTP_VERSION_3, req->status_code);
  req->to_recv = req->body_len;

  msg.type = HTTP_MSG_REPLY;
  msg.code = req->status_code;
  msg.data.flags = 0;
  msg.data.len = req->control_data_len;
  msg.data.headers_offset = req->headers_offset;
  msg.data.headers_len = req->headers_len;
  msg.data.headers_ctx = pointer_to_uword (req->headers);
  msg.data.body_offset = req->control_data_len;
  msg.data.body_len = req->body_len;
  msg.data.type =
    req->req_flags & HTTP_REQ_F_RX_STREAMING ? HTTP_MSG_DATA_STREAMING : HTTP_MSG_DATA_INLINE;

  svm_fifo_seg_t segs[2] = { { (u8 *) &msg, sizeof (msg) },
			     { wrk->header_list, req->control_data_len } };
  HTTP_DBG_DETAIL ("%U", format_http_bytes, wrk->header_list, (uword) req->control_data_len);
  http_io_as_write_segs (req, segs, 2, 0);
  http_req_state_change (req, new_state);
  if (http_req_state_is_udp_tunnel (new_state))
    {
      req->capsule_rx = (http_capsule_rx_ctx_t) {};
      res = HTTP_SM_CONTINUE;
    }
  req->req_flags |= HTTP_REQ_F_RX_HEADERS_RECEIVED;
  http_app_worker_rx_notify (req);
  req->fh.length = 0;
  if (new_state == HTTP_REQ_STATE_WAIT_APP_METHOD && !req->tx_buf.vft)
    http3_stream_ctx_reset (stream, req);

  return res;
}

static http_sm_result_t
http3_req_state_transport_trailers (http_ctx_t *stream, http_ctx_t *req,
				    transport_send_params_t *sp, http3_error_t *error, u32 *n_deq)
{
  http_worker_t *wrk = http_worker_get (stream->c_thread_index);
  http_ctx_t *hc;
  u8 *buf;

  *n_deq = 0;
  if (req->fh.length > http_io_ts_fifo_size (stream, 1))
    {
      *error = HTTP3_ERROR_ENCODED_HEADER_LIMIT;
      return HTTP_SM_ERROR;
    }
  if (req->fh.length > http_io_ts_max_read (stream))
    {
      *error = HTTP3_ERROR_INCOMPLETE;
      return HTTP_SM_ERROR;
    }
  buf = http_get_rx_buf_len (stream, clib_max (req->fh.length, 1));
  if (req->fh.length)
    http_io_ts_read (stream, buf, req->fh.length, 0);
  *n_deq = req->fh.length;
  hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
  *error = qpack_parse_trailers (buf, req->fh.length, wrk->header_list,
				 hc->settings.max_field_section_size, &hc->qpack_decoder_ctx);
  if (*error == HTTP3_ERROR_MESSAGE_ERROR || *error == HTTP3_ERROR_DECODED_HEADER_LIMIT)
    {
      http3_stream_terminate (stream, req, *error);
      return HTTP_SM_STOP;
    }
  if (*error != HTTP3_ERROR_NO_ERROR)
    return HTTP_SM_ERROR;
  if (req->content_len_header_index != ~0 && req->to_recv)
    {
      http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
      return HTTP_SM_STOP;
    }
  req->req_flags |= HTTP_REQ_F_RX_TRAILERS;
  req->fh.length = 0;
  return HTTP_SM_CONTINUE;
}

static http_sm_result_t
http3_req_state_transport_io_more_streaming_data (http_ctx_t *stream, http_ctx_t *req,
						  transport_send_params_t *sp, http3_error_t *error,
						  u32 *n_deq)
{
  u32 max_deq, max_enq, n_written, n_segs = 2;
  svm_fifo_seg_t segs[2];
  http_sm_result_t res = HTTP_SM_CONTINUE;

  *n_deq = 0;
  max_deq = clib_min (http_io_ts_max_read (stream), req->fh.length);
  if (!max_deq)
    return HTTP_SM_STOP;
  max_enq = http_io_as_max_write (req);
  if (!max_enq)
    {
      http_io_as_add_want_deq_ntf (stream, req);
      return HTTP_SM_STOP;
    }

  http_io_ts_read_segs (stream, segs, &n_segs, clib_min (max_deq, max_enq));
  n_written = http_io_as_write_segs (req, segs, n_segs, 0);
  http_body_bytes_add (stream, req, HTTP_STAT_RECEIVED, n_written);
  req->fh.length -= n_written;
  http_io_ts_drain (stream, n_written);
  *n_deq = n_written;
  if (n_written < max_deq)
    {
      http_io_as_add_want_deq_ntf (stream, req);
      res = HTTP_SM_STOP;
    }
  http_app_worker_rx_notify (req);
  return res;
}

static http_sm_result_t
http3_req_state_transport_io_more_data (http_ctx_t *stream, http_ctx_t *req,
					transport_send_params_t *sp, http3_error_t *error,
					u32 *n_deq)
{
  u32 max_enq, max_deq, n_written, n_segs = 2;
  svm_fifo_seg_t segs[n_segs];
  http_sm_result_t res = HTTP_SM_CONTINUE;
  u8 is_server = (stream->flags & HTTP_CONN_F_IS_SERVER) != 0;

  max_deq = http_io_ts_max_read (stream);
  if (max_deq == 0)
    {
      HTTP_DBG_IO ("nothing to deq");
      *n_deq = 0;
      return HTTP_SM_STOP;
    }
  max_deq = clib_min (max_deq, req->fh.length);

  if (req->fh.length > req->to_recv)
    {
      HTTP_DBG_DETAIL ("received more data than expected, fh.len %lu to_recv %lu", req->fh.length,
		       req->to_recv);
      *n_deq = 0;
      http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
      return HTTP_SM_STOP;
    }

  max_enq = http_io_as_max_write (req);
  if (max_enq == 0)
    {
      HTTP_DBG_IO ("app's rx fifo full");
      http_io_as_add_want_deq_ntf (stream, req);
      *n_deq = 0;
      return HTTP_SM_STOP;
    }

  http_io_ts_read_segs (stream, segs, &n_segs, clib_min (max_deq, max_enq));
  n_written = http_io_as_write_segs (req, segs, n_segs, 0);
  http_body_bytes_add (stream, req, HTTP_STAT_RECEIVED, n_written);
  ASSERT (req->fh.length >= n_written);
  req->to_recv -= n_written;
  req->fh.length -= n_written;
  http_io_ts_drain (stream, n_written);
  *n_deq = n_written;
  HTTP_DBG_IO ("written %u to recv %llu", n_written, (unsigned long long) req->to_recv);

  if (req->to_recv == 0)
    {
      http_body_finish (stream, req, HTTP_STAT_RECEIVED, HTTP_BODY_STAT_COMPLETED);
      if (stream->flags & HTTP_CONN_F_IS_SERVER)
	http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_REPLY);
      else
	{
	  /* we are done wait for the next app request */
	  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_METHOD);
	  if (req->tx_buf.vft)
	    http_req_rx_mark_eof (req);
	}
      res = is_server ? HTTP_SM_CONTINUE : HTTP_SM_STOP;
    }

  if (max_deq > n_written)
    {
      http_io_as_add_want_deq_ntf (stream, req);
      res = HTTP_SM_STOP;
    }
  http_app_worker_rx_notify (req);
  if (!is_server && !req->to_recv && !req->tx_buf.vft)
    http3_stream_ctx_reset (stream, req);

  return res;
}

static http_sm_result_t
http3_req_state_tunnel_rx (http_ctx_t *stream, http_ctx_t *req, transport_send_params_t *sp,
			   http3_error_t *error, u32 *n_deq)
{
  u32 max_enq, max_deq, n_written, n_segs = 2;
  svm_fifo_seg_t segs[n_segs];
  http_sm_result_t res = HTTP_SM_CONTINUE;

  if ((req->req_flags & HTTP_REQ_F_APP_CLOSED) && !(req->req_flags & HTTP_REQ_F_SHUTDOWN_TUNNEL))
    {
      HTTP_DBG_LIFECYCLE ("proxy app closed, going to reset stream");
      http3_stream_terminate (stream, req, HTTP3_ERROR_CONNECT_ERROR);
      *n_deq = 0;
      return HTTP_SM_STOP;
    }

  max_deq = http_io_ts_max_read (stream);
  if (max_deq == 0)
    {
      HTTP_DBG_IO ("nothing to deq");
      *n_deq = 0;
      return HTTP_SM_STOP;
    }
  max_deq = clib_min (max_deq, req->fh.length);

  max_enq = http_io_as_max_write (req);
  if (max_enq == 0)
    {
      HTTP_DBG_IO ("app's rx fifo full");
      http_io_as_add_want_deq_ntf (stream, req);
      *n_deq = 0;
      return HTTP_SM_STOP;
    }
  http_io_ts_read_segs (stream, segs, &n_segs, clib_min (max_deq, max_enq));
  n_written = http_io_as_write_segs (req, segs, n_segs, 0);
  http_access_log_body_bytes_add (req, HTTP_STAT_RECEIVED, n_written);
  ASSERT (req->fh.length >= n_written);
  req->fh.length -= n_written;
  http_io_ts_drain (stream, n_written);
  *n_deq = n_written;
  http_app_worker_rx_notify (req);
  HTTP_DBG_IO ("written %u", n_written);

  return res;
}

static http_sm_result_t
http3_req_state_udp_tunnel_rx_inline (http_ctx_t *stream, http_ctx_t *req, u32 *n_deq,
				      u8 is_draft03)
{
  http_capsule_rx_ctx_t *rx = &req->capsule_rx;
  u32 available = clib_min (req->fh.length, http_io_ts_max_read (stream));

  *n_deq = 0;
  if (!available)
    return HTTP_SM_STOP;

  /* DATA frame boundaries do not delimit capsules (RFC 9297 section 3.1). */
  if (rx->state != HTTP_CAPSULE_RX_PAYLOAD && rx->state != HTTP_CAPSULE_RX_SKIP)
    {
      u8 buf[HTTP_CAPSULE_HEADER_MAX_SIZE], *p = buf;
      u32 len = clib_min (available, sizeof (buf));
      http_capsule_rx_ctx_t next = *rx;

      http_io_ts_read (stream, buf, len, 1);
      http_capsule_error_t rv = http_capsule_parse_header (&next, &p, buf + len, is_draft03);
      if (rv == HTTP_CAPSULE_INVALID)
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_DATAGRAM_ERROR);
	  return HTTP_SM_STOP;
	}
      if (rv == HTTP_CAPSULE_NO_ERROR)
	{
	  u32 dgram_size = sizeof (session_dgram_hdr_t) + next.payload_len;
	  if (http_io_as_max_write (req) < dgram_size)
	    {
	      session_t *as = session_get (req->c_s_index, req->c_thread_index);
	      if (dgram_size > svm_fifo_size (as->rx_fifo))
		{
		  HTTP_DBG_IO ("skip datagram exceeding app rx fifo capacity (%u)", dgram_size);
		  next.state = HTTP_CAPSULE_RX_SKIP;
		}
	      else
		{
		  /* Leave the header in the transport FIFO until the datagram fits. */
		  http_io_as_add_want_deq_ntf_len (stream, req, dgram_size);
		  return HTTP_SM_STOP;
		}
	    }
	}

      *rx = next;
      u32 header_len = p - buf;
      http_io_ts_drain (stream, header_len);
      req->fh.length -= header_len;
      available -= header_len;
      *n_deq = header_len;
      if (rv == HTTP_CAPSULE_INCOMPLETE)
	return HTTP_SM_CONTINUE;
    }

  u32 n_read = clib_min (rx->value_left, available);
  if (n_read)
    {
      u32 n_consumed;

      if (rx->state == HTTP_CAPSULE_RX_SKIP)
	n_consumed = http_io_ts_drain (stream, n_read);
      else
	{
	  /* Stage the payload behind the unpublished datagram header. */
	  u32 offset = sizeof (session_dgram_hdr_t) + rx->payload_len - rx->value_left;
	  n_consumed = http_io_ts_move_to_as (stream, req, offset, n_read);
	}
      req->fh.length -= n_consumed;
      rx->value_left -= n_consumed;
      *n_deq += n_consumed;
      if (n_consumed != n_read)
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_INTERNAL_ERROR);
	  return HTTP_SM_STOP;
	}
    }

  if (rx->value_left)
    return HTTP_SM_CONTINUE;

  u8 deliver = rx->state == HTTP_CAPSULE_RX_PAYLOAD;
  rx->state = HTTP_CAPSULE_RX_TYPE;
  if (deliver)
    {
      session_dgram_hdr_t hdr = { .data_length = rx->payload_len };
      if (http_io_as_rx_publish_with_header (req, &hdr, sizeof (hdr), hdr.data_length))
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_INTERNAL_ERROR);
	  return HTTP_SM_STOP;
	}
      http_access_log_body_bytes_add (req, HTTP_STAT_RECEIVED, hdr.data_length);
      http_app_worker_rx_notify (req);
    }
  return HTTP_SM_CONTINUE;
}

static http_sm_result_t
http3_req_state_udp_tunnel_rx (http_ctx_t *stream, http_ctx_t *req,
			       CLIB_UNUSED (transport_send_params_t *sp),
			       CLIB_UNUSED (http3_error_t *error), u32 *n_deq)
{
  return http3_req_state_udp_tunnel_rx_inline (stream, req, n_deq, 0);
}

static http_sm_result_t
http3_req_state_udp_tunnel_draft03_rx (http_ctx_t *stream, http_ctx_t *req,
				       CLIB_UNUSED (transport_send_params_t *sp),
				       CLIB_UNUSED (http3_error_t *error), u32 *n_deq)
{
  return http3_req_state_udp_tunnel_rx_inline (stream, req, n_deq, 1);
}

/*************************/
/* request state machine */
/*************************/

typedef http_sm_result_t (*http3_sm_handler) (http_ctx_t *hc, http_ctx_t *req,
					      transport_send_params_t *sp, http3_error_t *error,
					      u32 *n_deq);

static http3_sm_handler tx_state_funcs[HTTP_REQ_N_STATES] = {
  0, /* idle */
  http3_req_state_wait_app_method,
  0, /* wait transport reply */
  0, /* transport io more data */
  0, /* wait transport method */
  http3_req_state_wait_app_reply,
  0, /* app io more data */
  http3_req_state_tunnel_tx,
  http3_req_state_udp_tunnel_tx,
  http3_req_state_udp_tunnel_draft03_tx,
  0, /* app io more streaming data */
};

static http3_sm_handler rx_state_funcs[HTTP_REQ_N_STATES] = {
  0, /* idle */
  0, /* wait app method */
  http3_req_state_wait_transport_reply,
  http3_req_state_transport_io_more_data,
  http3_req_state_wait_transport_method,
  0, /* wait app reply */
  0, /* app io more data */
  http3_req_state_tunnel_rx,
  http3_req_state_udp_tunnel_rx,
  http3_req_state_udp_tunnel_draft03_rx,
  0, /* app io more streaming data */
  0, /* transport io drop */
  http3_req_state_transport_io_more_streaming_data,
};

static_always_inline http3_sm_handler
http3_req_tx_handler (http_ctx_t *req)
{
  /* Response processing can change the request state while the upload is active. */
  if (req->tx_buf.vft)
    return (req->req_flags & HTTP_REQ_F_TX_STREAMING) ? http3_req_state_app_io_more_streaming_data :
							http3_req_state_app_io_more_data;
  return tx_state_funcs[req->req_state];
}

static_always_inline http3_error_t
http3_req_run_tx_state_machine (http_ctx_t *stream, http_ctx_t *req, transport_send_params_t *sp)
{
  http_sm_result_t res;
  http3_error_t error;
  u32 n_sent = 0;

  do
    {
      http3_sm_handler handler = http3_req_tx_handler (req);
      res = handler (stream, req, sp, &error, &n_sent);
      if (res == HTTP_SM_ERROR)
	{
	  HTTP_DBG_LIFECYCLE ("protocol error %U", format_http3_error, error);
	  return error;
	}
    }
  while (res == HTTP_SM_CONTINUE);

  if (n_sent)
    http_io_ts_after_write (stream, 0);

  return HTTP3_ERROR_NO_ERROR;
}

/******************/
/* frame handlers */
/******************/

static_always_inline int
http3_stream_read_frame_header (http_ctx_t *req, http_ctx_t *stream, u32 *to_deq,
				http3_frame_header_t *fh)
{
  http3_error_t err;
  u8 *rx_buf;
  u32 to_read, hdr_size;

  rx_buf = http_get_rx_buf (stream);
  to_read = clib_min (*to_deq, HTTP3_FRAME_HEADER_MAX_LEN);
  http_io_ts_read (stream, rx_buf, to_read, 1);
  err = http3_frame_header_read (rx_buf, to_read, req->stream_type, fh);
  if (err != HTTP3_ERROR_NO_ERROR)
    {
      if (err == HTTP3_ERROR_INCOMPLETE)
	{
	  HTTP_DBG_IO ("frame header incomplete");
	  return 1;
	}
      else
	{
	  HTTP_DBG_DETAIL ("invalid frame: %U", format_http3_error, err);
	  http3_stream_error_terminate_conn (stream, req, err);
	  return 1;
	}
    }
  HTTP_DBG_IO ("transport=%U req=%U frame type: %llx, payload len: %llu",
	       HTTP_CTX_FMT_ARGS (stream), HTTP_REQ_FMT_ARGS (req), (unsigned long long) fh->type,
	       (unsigned long long) fh->length);
  hdr_size = (fh->payload - rx_buf);
  *to_deq -= hdr_size;
  if (*to_deq < fh->length)
    {
      if (PREDICT_FALSE (http_io_ts_fifo_size (stream, 1) < (fh->length + hdr_size)))
	{
	  HTTP_DBG_IO ("ts rx fifo too small to hold frame (%lu)", fh->length + hdr_size);
	  http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_EXCESSIVE_LOAD);
	  return 1;
	}
      HTTP_DBG_IO ("incomplete frame payload");
      return 1;
    }
  http_io_ts_drain (stream, hdr_size);
  return 0;
}

static_always_inline http3_error_t
http3_stream_peek_frame_header (http_ctx_t *req, http_ctx_t *stream)
{
  u8 *rx_buf;
  u32 n_read;

  rx_buf = http_get_rx_buf (stream);
  n_read = http_io_ts_read (stream, rx_buf, HTTP3_FRAME_HEADER_MAX_LEN, 1);
  return http3_frame_header_read (rx_buf, n_read, req->stream_type, &req->fh);
}

static_always_inline void
http3_stream_drop_frame_header (http_ctx_t *req, http_ctx_t *stream)
{
  http_io_ts_drain (stream, req->fh.header_len);
}

static_always_inline int
http3_stream_read_settings (http_ctx_t *req, http_ctx_t *stream, u32 *to_deq,
			    http3_frame_header_t *fh)
{
  http3_error_t err;
  http_ctx_t *hc;
  u8 *rx_buf;

  hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
  if (!(hc->flags & HTTP_CONN_F_EXPECT_PEER_SETTINGS))
    {
      HTTP_DBG_DETAIL ("second settings frame received");
      http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_FRAME_UNEXPECTED);
      return -1;
    }
  hc->flags &= ~HTTP_CONN_F_EXPECT_PEER_SETTINGS;
  if (fh->length == 0)
    return 0;
  if (PREDICT_FALSE (fh->length > HTTP3_SETTINGS_FRAME_MAX_LENGTH))
    {
      HTTP_DBG_DETAIL ("settings frame length too large");
      http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_EXCESSIVE_LOAD);
      return -1;
    }

  rx_buf = http_get_rx_buf (stream);
  http_io_ts_read (stream, rx_buf, fh->length, 0);
  *to_deq -= fh->length;
  err = http3_frame_settings_read (rx_buf, fh->length, &hc->peer_settings);
  if (err != HTTP3_ERROR_NO_ERROR)
    {
      HTTP_DBG_DETAIL ("settings error");
      http3_stream_error_terminate_conn (stream, req, err);
      return -1;
    }
  return 0;
}

static u32
http3_stream_transport_rx_drain (CLIB_UNUSED (http_ctx_t *req), http_ctx_t *stream)
{
  return http3_stream_drain_rx (stream);
}

static_always_inline int
http3_stream_read_goaway (http_ctx_t *req, http_ctx_t *stream, u32 *to_deq,
			  http3_frame_header_t *fh)
{
  http3_error_t err;
  http_ctx_t *parent_req;
  http_ctx_t *hc;
  u8 *rx_buf;
  u64 stream_or_push_id;

  if (PREDICT_FALSE (fh->length == 0 || fh->length > HTTP_VARINT_MAX_LEN))
    {
      HTTP_DBG_DETAIL ("invalid goaway length");
      http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_FRAME_ERROR);
      return -1;
    }

  rx_buf = http_get_rx_buf (stream);
  http_io_ts_read (stream, rx_buf, fh->length, 0);
  *to_deq -= fh->length;
  err = http3_frame_goaway_read (rx_buf, fh->length, &stream_or_push_id);
  if (err != HTTP3_ERROR_NO_ERROR)
    {
      HTTP_DBG_DETAIL ("invalid stream id/push id in goaway frame");
      http3_stream_error_terminate_conn (stream, req, err);
      return -1;
    }
  hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
  if (stream_or_push_id > hc->peer_goaway_id)
    {
      HTTP_DBG_DETAIL ("goaway identifier increased");
      http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_ID_ERROR);
      return -1;
    }
  hc->peer_goaway_id = stream_or_push_id;
  http3_goaway_stat_inc (hc->c_thread_index, HTTP_STAT_RECEIVED);
  /* graceful shutdown (no new streams for client) */
  if (!(stream->flags & HTTP_CONN_F_IS_SERVER) && hc->hc_parent_req_index != SESSION_INVALID_INDEX)
    {
      parent_req = http_ctx_get_w_thread (hc->hc_parent_req_index, stream->c_thread_index);
      session_transport_closing_notify (&parent_req->connection);
    }
  return 0;
}

static_always_inline int
http3_stream_read_push_id (http_ctx_t *req, http_ctx_t *stream, u32 *to_deq,
			   http3_frame_header_t *fh)
{
  http3_error_t err = HTTP3_ERROR_FRAME_ERROR;
  u8 buf[HTTP_VARINT_MAX_LEN], *p = buf;
  http_ctx_t *hc;
  u64 push_id;

  if (fh->type == HTTP3_FRAME_TYPE_MAX_PUSH_ID && !(stream->flags & HTTP_CONN_F_IS_SERVER))
    {
      err = HTTP3_ERROR_FRAME_UNEXPECTED;
      goto error;
    }
  if (fh->length == 0 || fh->length > HTTP_VARINT_MAX_LEN)
    goto error;

  http_io_ts_read (stream, buf, fh->length, 0);
  *to_deq -= fh->length;
  push_id = http_decode_varint (&p, buf + fh->length);
  if (push_id == HTTP_INVALID_VARINT || p != buf + fh->length)
    goto error;

  hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
  /* we never promise pushes as server or grant push IDs as client */
  if (fh->type == HTTP3_FRAME_TYPE_CANCEL_PUSH ||
      (hc->peer_max_push_id != HTTP_INVALID_VARINT && push_id < hc->peer_max_push_id))
    {
      err = HTTP3_ERROR_ID_ERROR;
      goto error;
    }
  hc->peer_max_push_id = push_id;
  return 0;

error:
  HTTP_DBG_DETAIL ("push ID frame error: %U", format_http3_error, err);
  http3_stream_error_terminate_conn (stream, req, err);
  return -1;
}

static u32
http3_stream_transport_rx_ctrl (http_ctx_t *req, http_ctx_t *stream)
{
  u32 to_deq, max_deq;
  http_ctx_t *hc;

  max_deq = to_deq = http_io_ts_max_read (stream);
  while (to_deq)
    {
      http3_frame_header_t fh = {};
      if (PREDICT_FALSE (http3_stream_read_frame_header (req, stream, &to_deq, &fh)))
	goto done;
      hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
      if (hc->flags & HTTP_CONN_F_EXPECT_PEER_SETTINGS && fh.type != HTTP3_FRAME_TYPE_SETTINGS)
	{
	  HTTP_DBG_DETAIL ("expected settings frame");
	  http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_MISSING_SETTINGS);
	  goto done;
	}
      switch (fh.type)
	{
	case HTTP3_FRAME_TYPE_SETTINGS:
	  HTTP_DBG_LIFECYCLE ("settings received");
	  if (PREDICT_FALSE (http3_stream_read_settings (req, stream, &to_deq, &fh)))
	    goto done;
	  break;
	case HTTP3_FRAME_TYPE_GOAWAY:
	  HTTP_DBG_LIFECYCLE ("goaway received");
	  if (PREDICT_FALSE (http3_stream_read_goaway (req, stream, &to_deq, &fh)))
	    goto done;
	  break;
	case HTTP3_FRAME_TYPE_CANCEL_PUSH:
	case HTTP3_FRAME_TYPE_MAX_PUSH_ID:
	  /* not supported but we need to do validation anyway */
	  if (PREDICT_FALSE (http3_stream_read_push_id (req, stream, &to_deq, &fh)))
	    goto done;
	  break;
	default:
	  /* discard payload of unknown frame */
	  if (fh.length)
	    {
	      http_io_ts_drain (stream, fh.length);
	      to_deq -= fh.length;
	    }
	  break;
	}
    }
done:
  return max_deq - to_deq;
}

static_always_inline u64
http3_stream_peek_type (http_ctx_t *stream, u32 *type_len)
{
  u8 buf[HTTP_VARINT_MAX_LEN], *p = buf;
  u32 to_read;
  u64 stream_type;

  *type_len = 0;
  to_read = clib_min (http_io_ts_max_read (stream), HTTP_VARINT_MAX_LEN);
  if (!to_read)
    return HTTP3_STREAM_TYPE_UNKNOWN;
  http_io_ts_read (stream, buf, to_read, 1);
  stream_type = http_decode_varint (&p, p + to_read);
  *type_len = p - buf;
  return stream_type;
}

static u32
http3_stream_transport_rx_unknown_type (http_ctx_t *req, http_ctx_t *stream)
{
  u32 n_deq;
  u64 stream_type;
  http_ctx_t *hc;

  stream_type = http3_stream_peek_type (stream, &n_deq);
  if (stream_type == HTTP_INVALID_VARINT)
    {
      HTTP_DBG_IO ("stream type incomplete");
      return 0;
    }
  http_io_ts_drain (stream, n_deq);
  req->stream_type = stream_type;
  HTTP_DBG_LIFECYCLE ("transport=%U req=%U stream_type=0x%lx", HTTP_CTX_FMT_ARGS (stream),
		      HTTP_REQ_FMT_ARGS (req), stream_type);

  hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);

  switch (stream_type)
    {
    case HTTP3_STREAM_TYPE_CONTROL:
      if (hc->peer_ctrl_stream_index != SESSION_INVALID_INDEX)
	{
	  HTTP_DBG_DETAIL ("second control stream opened");
	  http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
				HTTP_STREAM_STAT_DUPLICATE_CRITICAL_STREAM);
	  http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_STREAM_CREATION_ERROR);
	  return n_deq;
	}
      hc->peer_ctrl_stream_index = ((http_req_handle_t) req->hr_req_handle).req_index;
      req->transport_rx_cb = http3_stream_transport_rx_ctrl;
      break;
    case HTTP3_STREAM_TYPE_DECODER:
      if (hc->peer_decoder_stream_index != SESSION_INVALID_INDEX)
	{
	  HTTP_DBG_DETAIL ("second decoder stream opened");
	  http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
				HTTP_STREAM_STAT_DUPLICATE_CRITICAL_STREAM);
	  http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_STREAM_CREATION_ERROR);
	  return n_deq;
	}
      hc->peer_decoder_stream_index = ((http_req_handle_t) req->hr_req_handle).req_index;
      req->transport_rx_cb = http3_stream_transport_rx_drain;
      break;
    case HTTP3_STREAM_TYPE_ENCODER:
      if (hc->peer_encoder_stream_index != SESSION_INVALID_INDEX)
	{
	  HTTP_DBG_DETAIL ("second encoder stream opened");
	  http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
				HTTP_STREAM_STAT_DUPLICATE_CRITICAL_STREAM);
	  http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_STREAM_CREATION_ERROR);
	  return n_deq;
	}
      hc->peer_encoder_stream_index = ((http_req_handle_t) req->hr_req_handle).req_index;
      req->transport_rx_cb = http3_stream_transport_rx_drain;
      break;
    case HTTP3_STREAM_TYPE_PUSH:
      if (stream->flags & HTTP_CONN_F_IS_SERVER)
	{
	  HTTP_DBG_DETAIL ("client initiated push stream");
	  http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_STREAM_CREATION_ERROR);
	  return n_deq;
	}
      /* push not supported (we do not send MAX_PUSH_ID frame)*/
      HTTP_DBG_DETAIL ("server initiated push stream, not supported");
      http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_ID_ERROR);
      return n_deq;
    default:
      req->transport_rx_cb = http3_stream_transport_rx_drain;
      break;
    }

  n_deq += req->transport_rx_cb (req, stream);
  return n_deq;
}

static void
http3_stream_tunnel_rx_closed (http_ctx_t *stream, http_ctx_t *req)
{
  if (stream->flags & HTTP_CONN_F_TUNNEL_RX_CLOSED)
    return;

  if (stream->state < HTTP_CONN_STATE_TRANSPORT_CLOSED)
    stream->state = HTTP_CONN_STATE_TRANSPORT_CLOSED;
  stream->flags |= HTTP_CONN_F_TUNNEL_RX_CLOSED;
  if (req->req_flags & HTTP_REQ_F_APP_CLOSED)
    http3_stream_app_close_tunnel (req, stream, 0 /* is_shutdown */);
  else
    {
      HTTP_DBG_LIFECYCLE ("peer want to close tunnel");
      session_transport_closing_notify (&req->connection);
    }
}

static_always_inline void
http3_stream_rx_closed (http_ctx_t *stream, http_ctx_t *req)
{
  u32 available;

  if (!(req->req_flags & HTTP_REQ_F_PEER_CLOSED) || http3_stream_close_if_conn_closed (stream) ||
      (stream->flags & HTTP_CONN_F_RX_CANCELLED) ||
      ((req->req_flags & HTTP_REQ_F_IS_TUNNEL) && req->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY))
    return;

  if (!(stream->flags & HTTP_CONN_F_IS_SERVER) && req->method == HTTP_REQ_HEAD)
    {
      if (req->fh.length > http_io_ts_max_read (stream))
	{
	  http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_FRAME_ERROR);
	  return;
	}
      if (!http_io_ts_max_read (stream))
	{
	  if (!(req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED))
	    {
	      http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	      return;
	    }
	  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_METHOD);
	  /* Publish the completed reply before stream reuse can report failure. */
	  if (req->req_flags & HTTP_REQ_F_RX_REPLY_PENDING)
	    {
	      if (http_publish_bodyless_reply (req))
		{
		  http_error_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
				       HTTP_ERROR_STAT_LOCAL);
		  session_transport_reset_notify (&req->connection);
		  session_transport_closed_notify (&req->connection);
		  return;
		}
	      http_app_worker_rx_notify (req);
	    }
	  if (req->tx_buf.vft)
	    http_req_rx_mark_eof (req);
	  else
	    http3_stream_ctx_reset (stream, req);
	}
      return;
    }

  available = http_io_ts_max_read (stream);
  if (req->fh.length > available)
    {
      http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_FRAME_ERROR);
      return;
    }
  /* A complete frame may still be waiting for application FIFO space. */
  if (available)
    return;
  if (req->req_state == HTTP_REQ_STATE_TUNNEL)
    {
      http3_stream_tunnel_rx_closed (stream, req);
      return;
    }
  if (http_req_state_is_udp_tunnel (req->req_state))
    {
      if (!http_capsule_rx_at_boundary (&req->capsule_rx))
	http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
      else
	http3_stream_tunnel_rx_closed (stream, req);
      return;
    }
  if (!(req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED))
    http3_stream_terminate (stream, req,
			    stream->flags & HTTP_CONN_F_IS_SERVER ? HTTP3_ERROR_REQUEST_INCOMPLETE :
								    HTTP3_ERROR_MESSAGE_ERROR);
  else if (req->content_len_header_index != ~0 && req->to_recv)
    http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
  else if (req->req_flags & HTTP_REQ_F_RX_STREAMING)
    {
      http_body_finish (stream, req, HTTP_STAT_RECEIVED, HTTP_BODY_STAT_COMPLETED);
      req->req_flags |= HTTP_REQ_F_RX_EOF;
      http_req_state_change (req, stream->flags & HTTP_CONN_F_IS_SERVER ?
				    HTTP_REQ_STATE_WAIT_APP_REPLY :
				    HTTP_REQ_STATE_IDLE);
      http3_finish_upload_abort (stream, req);
      session_transport_closing_notify (&req->connection);
    }
}

static u32
http3_stream_transport_rx_req (http_ctx_t *req, http_ctx_t *stream, http_req_state_t headers_state)
{
  http3_error_t err;
  http_sm_result_t res = HTTP_SM_CONTINUE;
  u32 max_deq, left_deq, n_deq;
  u32 stream_index = stream->hc_hc_index;
  u32 req_index = stream->http_req_index;
  clib_thread_index_t thread_index = stream->c_thread_index;

  /* Both RX entry callbacks check connection state before dispatching here. */
  if (req->req_flags & (HTTP_REQ_F_RX_PROCESSING | HTTP_REQ_F_RX_EOF))
    return 0;
  if ((req->req_state == headers_state ||
       (headers_state == HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY &&
	req->req_state == HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA)) &&
      !(req->req_flags & (HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_IS_TUNNEL)))
    {
      session_t *ts = session_get_from_handle (stream->hc_tc_session_handle);
      if (PREDICT_FALSE (ts->session_state >= SESSION_STATE_TRANSPORT_CLOSING))
	return 0;
    }
  /* CONNECT payload waits for the application's tunnel establishment reply. */
  if ((req->req_flags & HTTP_REQ_F_IS_TUNNEL) && req->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY)
    return 0;
  req->req_flags |= HTTP_REQ_F_RX_PROCESSING;

  max_deq = http_io_ts_max_read (stream);
  left_deq = max_deq;

  while (res == HTTP_SM_CONTINUE && left_deq)
    {
      if (req->fh.length == 0)
	{
	  err = http3_stream_peek_frame_header (req, stream);
	  if (err != HTTP3_ERROR_NO_ERROR)
	    {
	      req->fh.length = 0;
	      goto error;
	    }
	  /* A FIN can arrive separately after bodyless initial HEADERS. For an
	   * unknown length, DATA or trailers confirm that the stream carries a body. */
	  if (req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA &&
	      (req->fh.type == HTTP3_FRAME_TYPE_DATA || req->fh.type == HTTP3_FRAME_TYPE_HEADERS))
	    req->req_flags |= HTTP_REQ_F_RX_BODY_PENDING;
	  /* PUSH_PROMISE is permitted on request streams only from a server. */
	  if (req->fh.type == HTTP3_FRAME_TYPE_PUSH_PROMISE &&
	      (stream->flags & HTTP_CONN_F_IS_SERVER))
	    {
	      err = HTTP3_ERROR_FRAME_UNEXPECTED;
	      goto error;
	    }
	  http3_stream_drop_frame_header (req, stream);
	  left_deq -= req->fh.header_len;
	}

      /* FIN means all remaining message bytes are already in the FIFO. */
      if ((req->req_flags & HTTP_REQ_F_PEER_CLOSED) && req->fh.length > left_deq)
	{
	  err = HTTP3_ERROR_FRAME_ERROR;
	  goto error;
	}

      http3_sm_handler rx_handler = rx_state_funcs[req->req_state];
      switch (req->fh.type)
	{
	case HTTP3_FRAME_TYPE_HEADERS:
	  HTTP_DBG_IO ("headers received");
	  if (req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED)
	    {
	      if (req->req_flags & (HTTP_REQ_F_RX_TRAILERS | HTTP_REQ_F_IS_TUNNEL))
		{
		  err = HTTP3_ERROR_FRAME_UNEXPECTED;
		  goto error;
		}
	      rx_handler = http3_req_state_transport_trailers;
	      break;
	    }
	  if (req->req_state != headers_state &&
	      !(!(stream->flags & HTTP_CONN_F_IS_SERVER) &&
		(req->req_state == HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA ||
		 (req->req_state == HTTP_REQ_STATE_APP_IO_MORE_DATA &&
		  (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE)))))
	    {
	      HTTP_DBG_DETAIL ("unexpected frame, state: %U", format_http_req_state,
			       req->req_state);
	      err = HTTP3_ERROR_FRAME_UNEXPECTED;
	      goto error;
	    }
	  rx_handler = rx_state_funcs[headers_state];
	  break;
	case HTTP3_FRAME_TYPE_DATA:
	  HTTP_DBG_IO ("data received");
	  if (!(stream->flags & HTTP_CONN_F_IS_SERVER) && req->fh.length &&
	      req->response_is_informational)
	    {
	      http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	      goto done;
	    }
	  if (req->req_flags & HTTP_REQ_F_RX_TRAILERS)
	    {
	      err = HTTP3_ERROR_FRAME_UNEXPECTED;
	      goto error;
	    }
	  if (!(stream->flags & HTTP_CONN_F_IS_SERVER) && req->method == HTTP_REQ_HEAD &&
	      (req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED) && req->fh.length)
	    {
	      http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	      goto done;
	    }
	  if ((req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED) &&
	      !(req->req_flags & HTTP_REQ_F_IS_TUNNEL) && req->content_len_header_index != ~0 &&
	      req->fh.length > req->to_recv)
	    {
	      http3_stream_terminate (stream, req, HTTP3_ERROR_MESSAGE_ERROR);
	      goto done;
	    }
	  if ((req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED) &&
	      !(req->req_flags & HTTP_REQ_F_IS_TUNNEL) && !req->to_recv && !req->fh.length)
	    continue;
	  if (!(req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA ||
		req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA ||
		req->req_state == HTTP_REQ_STATE_TUNNEL ||
		http_req_state_is_udp_tunnel (req->req_state)))
	    {
	      HTTP_DBG_DETAIL ("unexpected frame, state: %U", format_http_req_state,
			       req->req_state);
	      err = HTTP3_ERROR_FRAME_UNEXPECTED;
	      goto error;
	    }
	  if (!req->fh.length)
	    continue;
	  break;
	default:
	  /* discard payload of unknown frame */
	  if (req->fh.length && left_deq)
	    {
	      u32 n_drained = http_io_ts_drain (stream, clib_min (req->fh.length, (u64) left_deq));
	      req->fh.length -= n_drained;
	      left_deq -= n_drained;
	    }
	  continue;
	}

      res = rx_handler (stream, req, 0, &err, &n_deq);
      left_deq -= n_deq;
      /* pool grow, regrab stream and request */
      stream = http_ctx_get_w_thread (stream_index, thread_index);
      req = http_ctx_get_w_thread (req_index, thread_index);
      if (stream->http_req_index != req_index || http3_stream_close_if_conn_closed (stream))
	goto done;
      ASSERT (left_deq == http_io_ts_max_read (stream));
    }

  if (res == HTTP_SM_ERROR)
    {
    error:
      if (err == HTTP3_ERROR_INCOMPLETE)
	{
	  if (req->req_flags & HTTP_REQ_F_PEER_CLOSED)
	    {
	      http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_FRAME_ERROR);
	      goto done;
	    }
	  /* this should prevent quic stream to stuck if we can't read all data in fifo, quic want
	   * notification on transition from full or to empty */
	  http_io_ts_force_rx_evt (stream);
	}
      else
	http3_stream_error_terminate_conn (stream, req, err);
    }
done:
  req->req_flags &= ~HTTP_REQ_F_RX_PROCESSING;
  if (stream->http_req_index == req_index)
    http3_stream_rx_closed (stream, req);
  return max_deq - left_deq;
}

static u32
http3_stream_transport_rx_req_server (http_ctx_t *req, http_ctx_t *stream)
{
  return http3_stream_transport_rx_req (req, stream, HTTP_REQ_STATE_WAIT_TRANSPORT_METHOD);
}

static u32
http3_stream_transport_rx_req_client (http_ctx_t *req, http_ctx_t *stream)
{
  return http3_stream_transport_rx_req (req, stream, HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY);
}

/*****************/
/* http core VFT */
/*****************/

static int
http3_update_settings (http3_settings_t type, u64 value)
{
  http_main_t *hm = &http_main;

  switch (type)
    {
#define _(v, label, member, min, max, default_value, server, client)                               \
  case HTTP3_SETTINGS_##label:                                                                     \
    if (!(value >= (min) && value <= (max)))                                                       \
      return -1;                                                                                   \
    hm->h3_settings.member = value;                                                                \
    return 0;
      foreach_http3_settings
#undef _
	default : return -1;
    }
}

static uword
http3_unformat_config_callback (unformat_input_t *input)
{
  u64 value;

  if (!input)
    return 0;

  unformat_skip_white_space (input);
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (!unformat (input, "max-field-section-size %lu", &value) ||
	  http3_update_settings (HTTP3_SETTINGS_MAX_FIELD_SECTION_SIZE, value))
	return 0;
    }
  return 1;
}

static transport_connection_t *
http3_req_get_connection (u32 req_index, clib_thread_index_t thread_index)
{
  http_ctx_t *req;
  req = http_ctx_get_w_thread (req_index, thread_index);
  return &(req->connection);
}

static u8 *
format_http3_req (u8 *s, va_list *args)
{
  http_ctx_t *req = va_arg (*args, http_ctx_t *);
  http_ctx_t *stream = va_arg (*args, http_ctx_t *);
  session_t *ts;

  ts = session_get_from_handle (stream->hc_tc_session_handle);
  s = format (s, "[%d:%d][H3] app_wrk %u hc_index %u ts %u:%u", req->c_thread_index, req->c_s_index,
	      req->hr_pa_wrk_index, req->hr_hc_index, ts->thread_index, ts->session_index);

  return s;
}

static u8 *
format_http3_req_vars (u8 *s, va_list *args)
{
  http_ctx_t *req = va_arg (*args, http_ctx_t *);
  http_ctx_t *stream = va_arg (*args, http_ctx_t *);
  http_ctx_t *hc;
  http_ctx_t *c_req;
  http_ctx_t *c_stream;
  session_t *ts;

  if (!(stream->flags & HTTP_CONN_F_IS_SERVER && req->req_flags & HTTP_REQ_F_IS_PARENT))
    s = format (s, " %U\n", format_http3_stream_type, req->stream_type);
  s = format (s, " req state: %U\n", format_http_req_state, req->req_state);
  s = format (s, " flags: %U\n", format_http_req_flags, req);
  if (http_ctx_is_stream (stream))
    s = format (s, " stream_flags: %U\n", format_http_conn_flags, stream);
  if (req->req_flags & HTTP_REQ_F_IS_PARENT)
    {
      hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
      s = format (s, " conn_state: %U\n", format_http_conn_state, hc);
      s = format (s, " hc_flags: %U\n", format_http_conn_flags, hc);
      if (hc->peer_goaway_id != HTTP_INVALID_VARINT)
	s = format (s, " peer_goaway_id: %llu\n", (unsigned long long) hc->peer_goaway_id);
      if (hc->our_ctrl_stream_index != SESSION_INVALID_INDEX)
	{
	  c_stream = http_ctx_get_w_thread (hc->our_ctrl_stream_index, stream->c_thread_index);
	  ts = session_get_from_handle (c_stream->hc_tc_session_handle);
	  s = format (s, " our_ctrl_stream: hc_index %u ts %u:%u\n", hc->our_ctrl_stream_index,
		      ts->thread_index, ts->session_index);
	}
      else
	{
	  s = format (s, " our_ctrl_stream not opened\n");
	}
      if (hc->peer_ctrl_stream_index != SESSION_INVALID_INDEX)
	{
	  c_req = http_ctx_get_w_thread (hc->peer_ctrl_stream_index, stream->c_thread_index);
	  c_stream = http_ctx_get_w_thread (c_req->hr_hc_index, stream->c_thread_index);
	  ts = session_get_from_handle (c_stream->hc_tc_session_handle);
	  s = format (s, " peer_ctrl_stream hc_index %u ts %u:%u\n", c_req->hr_hc_index,
		      ts->thread_index, ts->session_index);
	}
      else
	{
	  s = format (s, " peer_ctrl_stream not opened\n");
	}
      if (hc->peer_encoder_stream_index != SESSION_INVALID_INDEX)
	{
	  c_req = http_ctx_get_w_thread (hc->peer_encoder_stream_index, stream->c_thread_index);
	  c_stream = http_ctx_get_w_thread (c_req->hr_hc_index, stream->c_thread_index);
	  ts = session_get_from_handle (c_stream->hc_tc_session_handle);
	  s = format (s, " peer_encoder_stream hc_index %u ts %u:%u\n", c_req->hr_hc_index,
		      ts->thread_index, ts->session_index);
	}
      else
	{
	  s = format (s, " peer_encoder_stream not opened\n");
	}
      if (hc->peer_decoder_stream_index != SESSION_INVALID_INDEX)
	{
	  c_req = http_ctx_get_w_thread (hc->peer_decoder_stream_index, stream->c_thread_index);
	  c_stream = http_ctx_get_w_thread (c_req->hr_hc_index, stream->c_thread_index);
	  ts = session_get_from_handle (c_stream->hc_tc_session_handle);
	  s = format (s, " peer_decoder_stream hc_index %u ts %u:%u\n", c_req->hr_hc_index,
		      ts->thread_index, ts->session_index);
	}
      else
	{
	  s = format (s, " peer_decoder_stream not opened\n");
	}
    }
  return s;
}

static u8 *
http3_format_req (u8 *s, va_list *args)
{
  u32 req_index = va_arg (*args, u32);
  clib_thread_index_t thread_index = va_arg (*args, u32);
  http_ctx_t *stream = va_arg (*args, http_ctx_t *);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };
  http_ctx_t *req;

  req = http_ctx_get_w_thread (req_index, thread_index);

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_http3_req, req, stream);
      if (fmt.level)
	{
	  s = format (s, "%-" SESSION_CLI_STATE_LEN "U", format_http_conn_state, stream);
	  if (fmt.level > 1)
	    s = format (s, "\n%U", format_http3_req_vars, req, stream);
	}
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_http3_req, req, stream);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%U", format_http_conn_state, stream);
    }
  if (fmt.transport_detail)
    s = format (s, "\n%U", format_http3_req_vars, req, stream);

  return s;
}

static void
http3_app_tx_callback (http_ctx_t *stream, u32 req_index, transport_send_params_t *sp)
{
  http_ctx_t *req;
  http3_error_t err;
  u32 stream_index = stream->hc_hc_index;
  clib_thread_index_t thread_index = stream->c_thread_index;

  req = http_ctx_get_w_thread (req_index, thread_index);
  HTTP_DBG_IO ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (stream), HTTP_REQ_FMT_ARGS (req));
  /* Ignore late producer events after the upload was cancelled. */
  if (req->req_flags & HTTP_REQ_F_TX_CANCELLED)
    {
      http_io_as_drain_all (req);
      http_req_deschedule (req, sp);
      return;
    }
  if (PREDICT_FALSE (req->req_flags & HTTP_REQ_F_RX_EXPECT_CONTINUE) &&
      http_req_read_app_continue (stream, req, sp) && !http_io_as_max_read (req))
    return;
  if (PREDICT_FALSE (req->req_flags & HTTP_REQ_F_RX_CONTINUE_PENDING))
    {
      http3_send_continue (stream, req);
      if (req->req_flags & HTTP_REQ_F_RX_CONTINUE_PENDING)
	{
	  http_req_deschedule (req, sp);
	  return;
	}
    }
  if (!http3_req_tx_handler (req))
    {
      if (req->stream_reuse_pending)
	{
	  if (sp->flags & TRANSPORT_SND_F_FLUSH)
	    req->req_flags |= HTTP_REQ_F_TX_FLUSH_PENDING;
	  http_req_deschedule (req, sp);
	  return;
	}
      if ((req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA ||
	   req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA) &&
	  (stream->flags & HTTP_CONN_F_IS_SERVER))
	{
	  /* server app might send error earlier */
	  req->req_flags &= ~HTTP_REQ_F_RX_EXPECT_CONTINUE;
	  if (http3_stream_cancel_rx (stream, req))
	    return;
	  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_REPLY);
	}
      else
	{
	  clib_warning ("transport=%U req=%U invalid tx state: http req state "
			"'%U', session state '%U'",
			HTTP_CTX_INDEX_FMT_ARGS (thread_index, stream_index),
			HTTP_REQ_FMT_ARGS (req), format_http_req_state, req->req_state,
			format_http_conn_state, stream);
	  http3_stream_terminate (stream, req, HTTP3_ERROR_INTERNAL_ERROR);
	  return;
	}
    }
  err = http3_req_run_tx_state_machine (stream, req, sp);
  if (err != HTTP3_ERROR_NO_ERROR)
    {
      ASSERT (err != HTTP3_ERROR_INCOMPLETE);
      req = http_ctx_get_w_thread (req_index, thread_index);
      http3_stream_error_terminate_conn (stream, req, err);
      return;
    }
}

static void
http3_app_rx_evt_callback (http_ctx_t *stream, u32 req_index, clib_thread_index_t thread_index)
{
  http_ctx_t *req;
  u32 n_deq;
  u32 stream_index = stream->hc_hc_index;

  HTTP_DBG_IO ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (stream),
	       HTTP_CTX_INDEX_FMT_ARGS (thread_index, req_index));

  ASSERT (http_ctx_is_stream (stream));

  if (stream->flags & HTTP_CONN_F_RX_CANCELLED)
    {
      http3_stream_discard_rx (stream);
      return;
    }

  if (http3_stream_close_if_conn_closed (stream))
    return;
  req = http_ctx_get_w_thread (req_index, thread_index);
  n_deq = req->transport_rx_cb (req, stream);
  /* pool grow, regrab stream */
  stream = http_ctx_get_w_thread (stream_index, thread_index);
  if (!http3_stream_close_if_conn_closed (stream))
    http_io_ts_program_rx_evt (stream, n_deq);
}

static void
http3_app_close_callback (http_ctx_t *stream, u32 req_index, clib_thread_index_t thread_index,
			  u8 is_shutdown)
{
  http_ctx_t *req;

  HTTP_DBG_LIFECYCLE ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (stream),
		      HTTP_CTX_INDEX_FMT_ARGS (thread_index, req_index));

  req = http_ctx_get_w_thread (req_index, thread_index);
  if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
    req->req_flags |= HTTP_REQ_F_APP_CLOSED;
  else
    http_req_app_close (req, is_shutdown);

  /* An app can release the body after reading the complete response. */
  bool cancel_pointer = !is_shutdown && !(stream->flags & HTTP_CONN_F_IS_SERVER) &&
			(req->req_flags & HTTP_REQ_F_RX_EOF) && req->tx_buf.vft &&
			req->tx_buf.type == HTTP_BUFFER_PTR;
  if (cancel_pointer || (req->req_flags & HTTP_REQ_F_TX_PTR_WAIT_CONTINUE))
    {
      if (is_shutdown)
	return;
      http3_discard_upload (stream, req);
      if (!(req->req_flags & HTTP_REQ_F_IS_PARENT))
	{
	  http3_stream_terminate (stream, req, HTTP3_ERROR_REQUEST_CANCELLED);
	  return;
	}
    }
  if (req->req_flags & HTTP_REQ_F_TX_CANCELLED)
    {
      if (is_shutdown)
	return;
      http_io_as_drain_all (req);
      http3_finish_upload_abort (stream, req);
      if ((req->req_flags & (HTTP_REQ_F_IS_PARENT | HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_RX_EOF)) ==
	  (HTTP_REQ_F_IS_PARENT | HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_RX_EOF))
	{
	  /* The peer can leave the cancelled upload blocked on stream credit. */
	  http3_stream_app_close_parent (req, stream, 0);
	  return;
	}
    }

  if (http_req_tx_streaming_pending (req))
    {
      if (!http_io_as_max_read (req))
	http3_stream_tx_complete (stream, req, 0);
      else if (transport_connection_is_descheduled (&req->connection))
	transport_connection_reschedule (&req->connection);
      return;
    }

  /* EOF can precede parsing the message metadata. */
  if ((req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD ||
       req->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY) &&
      !(req->req_flags & HTTP_REQ_F_TX_CANCELLED) &&
      http_io_as_max_read (req) >= sizeof (http_msg_t))
    {
      http_msg_t msg;
      http_get_app_msg (req, &msg, 1);
      if (msg.data.type == HTTP_MSG_DATA_STREAMING)
	return;
    }
  if ((req->req_flags & HTTP_REQ_F_TX_STREAMING) && !(stream->flags & HTTP_CONN_F_IS_SERVER))
    {
      if (is_shutdown)
	return;
      if (!http3_stream_cancel_rx (stream, req))
	http3_stream_close (stream, req);
      return;
    }
  req->app_closed_cb (req, stream, is_shutdown);
}

static void
http3_app_reset_callback (http_ctx_t *stream, u32 req_index, clib_thread_index_t thread_index)
{
  http_ctx_t *req;
  http_ctx_t *hc;
  u32 hc_index = stream->hc_http_conn_index;
  u8 is_parent;

  HTTP_DBG_LIFECYCLE ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (stream),
		      HTTP_CTX_INDEX_FMT_ARGS (thread_index, req_index));
  req = http_ctx_get_w_thread (req_index, thread_index);
  req->req_flags |= HTTP_REQ_F_APP_CLOSED;
  is_parent = (req->req_flags & HTTP_REQ_F_IS_PARENT) != 0;
  if (http_ctx_is_stream (stream))
    {
      http_stream_stat_inc (thread_index, HTTP_VERSION_3, HTTP_STREAM_STAT_STREAM_RESET_BY_APP);
      http3_stream_terminate (stream, req,
			      (req->req_flags & HTTP_REQ_F_IS_TUNNEL) ?
				HTTP3_ERROR_CONNECT_ERROR :
				HTTP3_ERROR_REQUEST_CANCELLED);
    }
  else
    {
      /* A server parent session represents the connection itself. */
      ASSERT (is_parent);
      session_transport_closed_notify (&req->connection);
    }
  if (is_parent)
    {
      HTTP_DBG_LIFECYCLE ("app closed parent, closing connection");
      hc = http_ctx_get_w_thread (hc_index, thread_index);
      if (hc->state == HTTP_CONN_STATE_CLOSED)
	return;
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_RESET_BY_APP);
      http3_set_conn_error_code (hc, HTTP3_ERROR_INTERNAL_ERROR);
      http_disconnect_transport (hc);
    }
}

static int
http3_transport_connected_callback (http_ctx_t *hc)
{
  http_ctx_t *req;
  u32 stream_index, hc_index = hc->hc_hc_index;
  clib_thread_index_t thread_index = hc->c_thread_index;
  http_ctx_t *stream;
  int rv;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  hc->hc_http_conn_index = hc->hc_hc_index;
  hc->our_ctrl_stream_index = SESSION_INVALID_INDEX;
  hc->peer_ctrl_stream_index = SESSION_INVALID_INDEX;
  hc->peer_decoder_stream_index = SESSION_INVALID_INDEX;
  hc->peer_encoder_stream_index = SESSION_INVALID_INDEX;
  hc->hc_parent_req_index = SESSION_INVALID_INDEX;
  hc->peer_settings = http3_default_conn_settings;
  hc->flags |= HTTP_CONN_F_EXPECT_PEER_SETTINGS;
  if (PREDICT_FALSE (http3_conn_init (hc_index, thread_index, hc)))
    {
      HTTP_DBG_LIFECYCLE ("failed to initialize connection");
      hc = http_ctx_get_w_thread (hc_index, thread_index);
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_HTTP);
      /* returning error lets session layer close transport */
      app_worker_t *app_wrk = app_worker_get_if_valid (hc->hc_pa_wrk_index);
      if (!app_wrk)
	{
	  HTTP_DBG_LIFECYCLE ("no app worker");
	  return -1;
	}
      app_worker_connect_notify (app_wrk, 0, SESSION_E_UNKNOWN, hc->hc_pa_app_api_ctx);
      return -1;
    }

  /* open quic stream */
  rv = http_connect_transport_stream (hc_index, thread_index, 0, &stream);
  if (rv)
    {
      HTTP_DBG_LIFECYCLE ("failed to open request stream");
      hc = http_ctx_get_w_thread (hc_index, thread_index);
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_HTTP);
      /* not much to do here, just notify app */
      app_worker_t *app_wrk = app_worker_get_if_valid (hc->hc_pa_wrk_index);
      if (!app_wrk)
	{
	  HTTP_DBG_LIFECYCLE ("no app worker");
	  return -1;
	}
      app_worker_connect_notify (app_wrk, 0, SESSION_E_UNKNOWN, hc->hc_pa_app_api_ctx);
      return -1;
    }
  stream_index = stream->hc_hc_index;

  req = http3_stream_alloc_req (stream_index, thread_index, 1);
  /* pool grow, regrab connection and stream */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  stream = http_ctx_get_w_thread (stream_index, thread_index);
  stream->http_req_index = ((http_req_handle_t) req->hr_req_handle).req_index;
  req->hr_hc_index = stream_index;
  req->stream_type = HTTP3_STREAM_TYPE_REQUEST;
  req->transport_rx_cb = http3_stream_transport_rx_req_client;
  req->app_closed_cb = http3_stream_app_close_parent;
  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_METHOD);
  http_stream_stat_inc (thread_index, HTTP_VERSION_3, HTTP_STREAM_STAT_APP_STREAMS_OPENED);
  rv = http_conn_established (hc, req, hc->hc_pa_app_api_ctx);
  if (!rv)
    {
      /* pool grow, regrab stream after the application callback */
      stream = http_ctx_get_w_thread (stream_index, thread_index);
      stream->flags &= ~HTTP_CONN_F_NO_APP_SESSION;
    }
  return rv;
}

static void
http3_transport_rx_callback (http_ctx_t *stream)
{
  http_ctx_t *req;
  u32 n_deq;
  u32 stream_index = stream->hc_hc_index;
  clib_thread_index_t thread_index = stream->c_thread_index;

  ASSERT (http_ctx_is_stream (stream));

  if (stream->flags & HTTP_CONN_F_RX_CANCELLED)
    {
      http3_stream_discard_rx (stream);
      return;
    }

  if (http3_stream_close_if_conn_closed (stream) || stream->http_req_index == SESSION_INVALID_INDEX)
    return;
  HTTP_DBG_IO ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (stream),
	       HTTP_CTX_INDEX_FMT_ARGS (stream->c_thread_index, stream->http_req_index));
  req = http_ctx_get_w_thread (stream->http_req_index, stream->c_thread_index);
  n_deq = req->transport_rx_cb (req, stream);
  /* pool might grow, regrab stream */
  stream = http_ctx_get_w_thread_if_valid (stream_index, thread_index);
  if (stream && !http3_stream_close_if_conn_closed (stream))
    http_io_ts_program_rx_evt (stream, n_deq);
}

static void
http3_transport_close_callback (http_ctx_t *hc, CLIB_UNUSED (bool is_timeout))
{
  http_ctx_t *parent_req;

  HTTP_DBG_LIFECYCLE ("transport=%U error code: %U", HTTP_CTX_FMT_ARGS (hc), format_http3_error,
		      http3_get_application_error_code (hc));
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_PEER_APP_PROTO_ERR_CODE };
  if (!session_transport_attribute (ts, 1 /* is_get */, &attr))
    {
      transport_peer_close_type_t type =
	attr.peer_app_proto_err_code >> TRANSPORT_PEER_CLOSE_TYPE_SHIFT;
      u64 error_code = attr.peer_app_proto_err_code & TRANSPORT_PEER_CLOSE_CODE_MASK;
      if (type == TRANSPORT_PEER_CLOSE_APPLICATION)
	http3_close_stat_inc (hc->c_thread_index, HTTP_STAT_RECEIVED, error_code);
    }
  if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
    {
      parent_req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
      if ((parent_req->req_flags & HTTP_REQ_F_RX_STREAMING) &&
	  !(parent_req->req_flags & HTTP_REQ_F_RX_EOF))
	{
	  session_transport_reset_notify (&parent_req->connection);
	  session_transport_closed_notify (&parent_req->connection);
	}
      else
	session_transport_closing_notify (&parent_req->connection);
    }
  hc->our_ctrl_stream_index = SESSION_INVALID_INDEX;
  hc->peer_ctrl_stream_index = SESSION_INVALID_INDEX;
  hc->peer_decoder_stream_index = SESSION_INVALID_INDEX;
  hc->peer_encoder_stream_index = SESSION_INVALID_INDEX;
  if (hc->state != HTTP_CONN_STATE_CLOSED)
    http_disconnect_transport (hc);
}

static void
http3_transport_reset_callback (http_ctx_t *hc)
{
  http_ctx_t *parent_req;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
    {
      parent_req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
      if (!(parent_req->req_flags & HTTP_REQ_F_RX_EOF))
	{
	  session_transport_reset_notify (&parent_req->connection);
	  session_transport_closed_notify (&parent_req->connection);
	}
    }
  hc->our_ctrl_stream_index = SESSION_INVALID_INDEX;
  hc->peer_ctrl_stream_index = SESSION_INVALID_INDEX;
  hc->peer_decoder_stream_index = SESSION_INVALID_INDEX;
  hc->peer_encoder_stream_index = SESSION_INVALID_INDEX;
}

static void
http3_transport_conn_reschedule_callback (http_ctx_t *stream)
{
  http_ctx_t *req;

  HTTP_DBG_IO ("transport=%U", HTTP_CTX_FMT_ARGS (stream));
  ASSERT (http_ctx_is_stream (stream));
  if (stream->http_req_index == SESSION_INVALID_INDEX || http3_stream_close_if_conn_closed (stream))
    return;
  req = http_ctx_get_w_thread (stream->http_req_index, stream->c_thread_index);
  if (req->req_flags & HTTP_REQ_F_RX_CONTINUE_PENDING)
    http3_send_continue (stream, req);
  if (transport_connection_is_descheduled (&req->connection))
    transport_connection_reschedule (&req->connection);
}

static int
http3_transport_stream_accept_callback (http_ctx_t *stream, http_ctx_t *hc)
{
  http_ctx_t *req;
  u32 stream_index = stream->hc_hc_index;
  clib_thread_index_t thread_index = stream->c_thread_index;

  req = http3_stream_alloc_req (stream_index, thread_index, 0);
  /* pool grow, regrab stream */
  stream = http_ctx_get_w_thread (stream_index, thread_index);
  stream->http_req_index = ((http_req_handle_t) req->hr_req_handle).req_index;

  if (stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM)
    {
      if (!(stream->flags & HTTP_CONN_F_IS_SERVER))
	{
	  HTTP_DBG_DETAIL ("server initiated bidirectional stream");
	  http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_STREAM_CREATION_ERROR);
	  return 0;
	}
      req->stream_type = HTTP3_STREAM_TYPE_REQUEST;
      req->transport_rx_cb = http3_stream_transport_rx_req_server;
      req->app_closed_cb = http3_stream_app_close;
      HTTP_DBG_LIFECYCLE ("transport=%U req=%U accepted request stream", HTTP_CTX_FMT_ARGS (stream),
			  HTTP_REQ_FMT_ARGS (req));
      if (http_conn_accept_request (stream, req, 1))
	{
	  HTTP_DBG_LIFECYCLE ("http_conn_accept_request failed");
	  http_stream_stat_inc (thread_index, HTTP_VERSION_3, HTTP_STREAM_STAT_PEER_STREAM_REFUSED);
	  http3_stream_terminate (stream, req, HTTP3_ERROR_REQUEST_REJECTED);
	  return 0;
	}
      stream->flags &= ~HTTP_CONN_F_NO_APP_SESSION;
      http_req_state_change (req, HTTP_REQ_STATE_WAIT_TRANSPORT_METHOD);
      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_APP_STREAMS_OPENED);
    }
  else
    {
      req->transport_rx_cb = http3_stream_transport_rx_unknown_type;
      HTTP_DBG_LIFECYCLE ("transport=%U req=%U accepted unidirectional stream",
			  HTTP_CTX_FMT_ARGS (stream), HTTP_REQ_FMT_ARGS (req));
      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_CTRL_STREAMS_OPENED);
    }
  return 0;
}

static void
http3_transport_stream_close_callback (http_ctx_t *stream)
{
  http_ctx_t *req;
  http_ctx_t *hc;
  u32 stream_index = stream->hc_hc_index;
  clib_thread_index_t thread_index = stream->c_thread_index;

  HTTP_DBG_LIFECYCLE ("transport=%U req=%U state=%U", HTTP_CTX_FMT_ARGS (stream),
		      HTTP_CTX_INDEX_FMT_ARGS (stream->c_thread_index, stream->http_req_index),
		      format_http_conn_state, stream);
  if (stream->state != HTTP_CONN_STATE_CLOSED)
    {
      if (stream->flags & HTTP_CONN_F_UNIDIRECTIONAL_STREAM)
	{
	  /* we don't allocate req for unidirectional streams initiated by us
	   */
	  if (stream->http_req_index == SESSION_INVALID_INDEX)
	    {
	      HTTP_DBG_LIFECYCLE ("our control stream closed");
	      hc = http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
	      hc->our_ctrl_stream_index = SESSION_INVALID_INDEX;
	      http_close_transport_stream (stream);
	      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
				    HTTP_STREAM_STAT_CTRL_STREAMS_CLOSED);
	      return;
	    }
	  HTTP_DBG_LIFECYCLE ("peer control stream closed");
	  req = http_ctx_get_w_thread (stream->http_req_index, stream->c_thread_index);
	  u64 stream_type = req->stream_type;
	  if (stream_type == HTTP3_STREAM_TYPE_UNKNOWN)
	    {
	      /* FIN can precede the queued RX event that identifies the stream. */
	      u32 type_len;
	      stream_type = http3_stream_peek_type (stream, &type_len);
	    }
	  if (stream_type == HTTP3_STREAM_TYPE_CONTROL ||
	      stream_type == HTTP3_STREAM_TYPE_ENCODER || stream_type == HTTP3_STREAM_TYPE_DECODER)
	    {
	      http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_CLOSED_CRITICAL_STREAM);
	      /* The application notification can grow the context pool. */
	      stream = http_ctx_get_w_thread_if_valid (stream_index, thread_index);
	      if (!stream || stream->state == HTTP_CONN_STATE_CLOSED ||
		  stream->http_req_index == SESSION_INVALID_INDEX)
		return;
	      req = http_ctx_get_w_thread (stream->http_req_index, thread_index);
	    }
	  http3_stream_close (stream, req);
	}
      else
	{
	  /* client old stream, already doing request on new */
	  if (stream->http_req_index == SESSION_INVALID_INDEX)
	    {
	      HTTP_DBG_LIFECYCLE ("no request closing");
	      http_close_transport_stream (stream);
	      return;
	    }
	  req = http_ctx_get_w_thread (stream->http_req_index, stream->c_thread_index);
	  if (http3_stream_mark_tunnel_reset (stream, req, false))
	    {
	      http3_stream_notify_error (stream, req);
	      http_reset_transport_stream (stream);
	      return;
	    }
	  hc = http_ctx_get_w_thread_if_valid (stream->hc_http_conn_index, thread_index);
	  if (!hc || hc->state == HTTP_CONN_STATE_CLOSED)
	    {
	      http_body_abort (stream, req);
	      /* A connection error still needs each stream's close acknowledgement
	       * and application notification, without parsing or choosing a new error. */
	      if ((req->req_flags & HTTP_REQ_F_RX_STREAMING) &&
		  !(req->req_flags & HTTP_REQ_F_RX_EOF))
		http3_stream_notify_error (stream, req);
	      if (stream->flags & HTTP_CONN_F_IS_SERVER)
		{
		  http3_stream_close (stream, req);
		}
	      else
		{
		  if (!(req->req_flags & HTTP_REQ_F_APP_CLOSED))
		    session_transport_closing_notify (&req->connection);
		  http_close_transport_stream (stream);
		}
	      return;
	    }
	  /* for tunnel peer can initiate or confirm tunnel close */
	  if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
	    {
	      if (!(req->req_flags & HTTP_REQ_F_PEER_CLOSED))
		{
		  req->req_flags |= HTTP_REQ_F_PEER_CLOSED;
		  http3_transport_rx_callback (stream);
		}
	      return;
	    }
	  /* FIN can precede RX, including when the client already half-closed TX. */
	  req->req_flags |= HTTP_REQ_F_PEER_CLOSED;
	  if (!(stream->flags & HTTP_CONN_F_IS_SERVER) && req->method == HTTP_REQ_HEAD &&
	      !req->tx_buf.vft)
	    stream->state = HTTP_CONN_STATE_TRANSPORT_CLOSED;
	  if (req->req_flags & HTTP_REQ_F_RX_PROCESSING)
	    return;
	  /* FIN can precede the queued RX event. Parse buffered bytes now,
	   * including headers, before deciding whether the message is complete. */
	  http3_transport_rx_callback (stream);
	  /* pool grow, regrab stream after processing buffered input */
	  stream = http_ctx_get_w_thread_if_valid (stream_index, thread_index);
	  if (stream && !http3_stream_close_if_conn_closed (stream) &&
	      stream->http_req_index != SESSION_INVALID_INDEX)
	    {
	      req = http_ctx_get_w_thread (stream->http_req_index, thread_index);
	      if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
		return;
	      /* A request FIN leaves the response direction open. */
	      if ((stream->flags & HTTP_CONN_F_IS_SERVER) &&
		  stream->state == HTTP_CONN_STATE_TRANSPORT_CLOSED)
		stream->state = HTTP_CONN_STATE_HALF_CLOSED;
	    }
	  else
	    return;
	  if (stream->flags & HTTP_CONN_F_IS_SERVER)
	    return;
	  /* for client we can confirm close if app already close (read all data) */
	  if (req->req_flags & HTTP_REQ_F_APP_CLOSED)
	    {
	      HTTP_DBG_LIFECYCLE ("app already closed confirm");
	      http_close_transport_stream (stream);
	    }
	}
    }
}

static_always_inline int
http3_stream_reset_is_ignored (http_ctx_t *req, int error_code)
{
  return req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD && !req->tx_buf.vft &&
	 (error_code == HTTP3_ERROR_NO_ERROR || error_code == HTTP3_ERROR_REQUEST_REJECTED);
}

static void
http3_transport_stream_closed_callback (http_ctx_t *stream)
{
  http_ctx_t *req;

  if (!(stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM) ||
      (stream->flags & HTTP_CONN_F_NO_APP_SESSION) ||
      stream->http_req_index == SESSION_INVALID_INDEX)
    return;

  /* receive side FIN can precede cancellation of the response, full closure must
   * still reach app after its rx EOF notification */
  req = http_ctx_get_w_thread (stream->http_req_index, stream->c_thread_index);
  if (PREDICT_FALSE (req->access_log != 0))
    http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
  http_body_abort (stream, req);
  /* Preserve the reset exemption for an unused, pre-opened client stream. */
  if (!(req->req_flags & HTTP_REQ_F_APP_CLOSED) &&
      req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD &&
      http3_stream_reset_is_ignored (req, http3_get_application_error_code (stream)))
    return;
  if (req->req_flags & HTTP_REQ_F_IS_PARENT)
    http_req_app_close (req, 0 /* is_shutdown */);
  http3_stream_mark_tunnel_reset (stream, req, false);
  session_transport_closed_notify (&req->connection);
}

static void
http3_transport_stream_reset_callback (http_ctx_t *stream)
{
  http_ctx_t *req;
  int error_code;

  error_code = http3_get_application_error_code (stream);
  HTTP_DBG_LIFECYCLE ("transport=%U req=%U error code: %U", HTTP_CTX_FMT_ARGS (stream),
		      HTTP_CTX_INDEX_FMT_ARGS (stream->c_thread_index, stream->http_req_index),
		      format_http3_error, error_code);
  /* client may have moved its request to new stream before reset notification is delivered */
  if ((stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM) &&
      stream->http_req_index == SESSION_INVALID_INDEX)
    {
      HTTP_DBG_LIFECYCLE ("request moved to another stream, ignoring reset");
      return;
    }
  req = http_ctx_get_w_thread (stream->http_req_index, stream->c_thread_index);
  if (stream->flags & HTTP_CONN_F_UNIDIRECTIONAL_STREAM)
    {
      HTTP_DBG_LIFECYCLE ("%U closed", format_http3_stream_type, req->stream_type);
      if (req->stream_type == HTTP3_STREAM_TYPE_CONTROL ||
	  req->stream_type == HTTP3_STREAM_TYPE_DECODER ||
	  req->stream_type == HTTP3_STREAM_TYPE_ENCODER)
	http3_stream_error_terminate_conn (stream, req, HTTP3_ERROR_CLOSED_CRITICAL_STREAM);
      else
	http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			      HTTP_STREAM_STAT_CTRL_STREAMS_CLOSED);
    }
  else
    {
      /* this might happen when client is doing multiplexing because we open quic stream for
       * next request in advance */
      if (http3_stream_reset_is_ignored (req, error_code))
	{
	  http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
				HTTP_STREAM_STAT_APP_STREAMS_CLOSED);
	  return;
	}
      if (http3_stream_mark_tunnel_reset (stream, req, true))
	{
	  http3_stream_notify_error (stream, req);
	  http_reset_transport_stream (stream);
	  return;
	}
      http_stream_stat_inc (stream->c_thread_index, HTTP_VERSION_3,
			    HTTP_STREAM_STAT_STREAM_RESET_BY_PEER);
      http3_stream_notify_error (stream, req);
    }
}

static void
http3_conn_accept_callback (http_ctx_t *hc)
{
  http_ctx_t *parent_req;
  u32 hc_index = hc->hc_hc_index;
  clib_thread_index_t thread_index = hc->c_thread_index;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  hc->hc_http_conn_index = hc->hc_hc_index;
  hc->our_ctrl_stream_index = SESSION_INVALID_INDEX;
  hc->peer_ctrl_stream_index = SESSION_INVALID_INDEX;
  hc->peer_decoder_stream_index = SESSION_INVALID_INDEX;
  hc->peer_encoder_stream_index = SESSION_INVALID_INDEX;
  hc->hc_parent_req_index = SESSION_INVALID_INDEX;
  hc->peer_settings = http3_default_conn_settings;
  hc->flags |= HTTP_CONN_F_EXPECT_PEER_SETTINGS;
  if (PREDICT_FALSE (http3_conn_init (hc_index, thread_index, hc)))
    {
      hc = http_ctx_get_w_thread (hc_index, thread_index);
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_HTTP);
      http3_conn_terminate (hc, HTTP3_ERROR_INTERNAL_ERROR);
      return;
    }
  parent_req = http3_stream_alloc_req (hc_index, thread_index, 1);
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  if (http_conn_accept_request (hc, parent_req, 0))
    {
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_APP);
      http_error_stat_inc (thread_index, HTTP_VERSION_3, HTTP_ERROR_STAT_LOCAL);
      hc->hc_parent_req_index = SESSION_INVALID_INDEX;
      http_req_free (&parent_req->connection);
      http_disconnect_transport (hc);
      return;
    }
  parent_req->app_closed_cb = http3_stream_app_close_parent;
  hc->flags &= ~HTTP_CONN_F_NO_APP_SESSION;
  http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_ACCEPTED);
}

static int
http3_conn_connect_stream_callback (http_ctx_t *parent_stream, u32 *req_handle)
{
  http_ctx_t *req;
  u32 pa_wrk_index = parent_stream->hc_pa_wrk_index;
  u32 hc_index = parent_stream->hc_http_conn_index;
  u32 stream_index;
  clib_thread_index_t thread_index = parent_stream->c_thread_index;
  http_ctx_t *stream;
  int rv;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_INDEX_FMT_ARGS (thread_index, hc_index));

  /* open quic stream */
  rv = http_connect_transport_stream (hc_index, thread_index, 0, &stream);
  if (rv)
    {
      HTTP_DBG_LIFECYCLE ("failed to open request stream");
      return SESSION_E_UNKNOWN;
    }
  stream_index = stream->hc_hc_index;
  req = http3_stream_alloc_req (stream_index, thread_index, 0);
  /* pool grow, regrab stream */
  stream = http_ctx_get_w_thread (stream_index, thread_index);
  stream->http_req_index = ((http_req_handle_t) req->hr_req_handle).req_index;
  req->hr_hc_index = stream_index;
  req->stream_type = HTTP3_STREAM_TYPE_REQUEST;
  req->transport_rx_cb = http3_stream_transport_rx_req_client;
  req->app_closed_cb = http3_stream_app_close;
  req->hr_pa_wrk_index = pa_wrk_index;
  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_METHOD);
  http_stream_stat_inc (thread_index, HTTP_VERSION_3, HTTP_STREAM_STAT_APP_STREAMS_OPENED);
  *req_handle = req->hr_req_handle;
  return SESSION_E_NONE;
}

static void
http3_conn_cleanup_callback (http_ctx_t *hc)
{
  http_ctx_t *parent_req, *stream;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
    {
      parent_req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
      /* Connection cleanup can run before the client request stream cleanup. */
      if (parent_req->hr_hc_index != hc->hc_hc_index)
	{
	  stream = http_ctx_get_w_thread_if_valid (parent_req->hr_hc_index, hc->c_thread_index);
	  if (stream && (stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM) &&
	      stream->hc_http_conn_index == hc->hc_hc_index &&
	      stream->http_req_index == hc->hc_parent_req_index)
	    stream->http_req_index = SESSION_INVALID_INDEX;
	}
      hc->hc_parent_req_index = SESSION_INVALID_INDEX;
      session_transport_delete_request (&parent_req->connection, http_req_free);
    }
}

static void
http3_stream_cleanup_callback (http_ctx_t *stream)
{
  http_ctx_t *req;

  HTTP_DBG_LIFECYCLE ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (stream),
		      HTTP_CTX_INDEX_FMT_ARGS (stream->c_thread_index, stream->http_req_index));
  /* The stream may have no request or have already detached from it. */
  if (stream->http_req_index == SESSION_INVALID_INDEX)
    return;
  req = http_ctx_get_w_thread (stream->http_req_index, stream->c_thread_index);
  if (PREDICT_FALSE (req->access_log != 0))
    http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
  http_body_abort (stream, req);
  /* Parent requests belong to the connection. */
  if ((stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM) && (req->req_flags & HTTP_REQ_F_IS_PARENT))
    {
      req->hr_hc_index = stream->hc_http_conn_index;
      if (req->req_flags & HTTP_REQ_F_APP_CLOSED)
	{
	  http_ctx_t *hc =
	    http_ctx_get_w_thread (stream->hc_http_conn_index, stream->c_thread_index);
	  if (hc->state != HTTP_CONN_STATE_CLOSED)
	    http_disconnect_transport (hc);
	}
      return;
    }

  if ((stream->flags & HTTP_CONN_F_BIDIRECTIONAL_STREAM) &&
      !(stream->flags & HTTP_CONN_F_NO_APP_SESSION))
    /* The app can still inspect the request in its queued notifications. */
    session_transport_delete_request (&req->connection, http_req_free);
  else
    http_req_free (&req->connection);
}

const static http_engine_vft_t http3_engine = {
  .name = "http3",
  .unformat_cfg_callback = http3_unformat_config_callback,
  .req_get_connection = http3_req_get_connection,
  .format_req = http3_format_req,
  .app_tx_callback = http3_app_tx_callback,
  .send_continue = http3_send_continue,
  .app_rx_evt_callback = http3_app_rx_evt_callback,
  .app_close_callback = http3_app_close_callback,
  .app_reset_callback = http3_app_reset_callback,
  .transport_connected_callback = http3_transport_connected_callback,
  .transport_rx_callback = http3_transport_rx_callback,
  .transport_close_callback = http3_transport_close_callback,
  .transport_reset_callback = http3_transport_reset_callback,
  .transport_conn_reschedule_callback = http3_transport_conn_reschedule_callback,
  .transport_stream_accept_callback = http3_transport_stream_accept_callback,
  .transport_stream_close_callback = http3_transport_stream_close_callback,
  .transport_stream_closed_callback = http3_transport_stream_closed_callback,
  .transport_stream_reset_callback = http3_transport_stream_reset_callback,
  .conn_accept_callback = http3_conn_accept_callback,
  .conn_connect_stream_callback = http3_conn_connect_stream_callback,
  .conn_cleanup_callback = http3_conn_cleanup_callback,
  .stream_cleanup_callback = http3_stream_cleanup_callback,
};

clib_error_t *
http3_init (vlib_main_t *vm)
{
  http_main_t *hm = &http_main;
  hm->h3_settings = http3_default_conn_settings;
  hm->h3_settings.max_field_section_size = 1 << 14; /* by default unlimited */
  hm->h3_settings.enable_connect_protocol = 1;	    /* enable extended connect */
  http_register_engine (&http3_engine, HTTP_VERSION_3);

  return 0;
}

VLIB_INIT_FUNCTION (http3_init) = {
  .runs_after = VLIB_INITS ("http_transport_init"),
};
