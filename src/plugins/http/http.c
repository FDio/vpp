/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2022 Cisco and/or its affiliates.
 */

#include <vpp/app/version.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/application.h>

#include <quic/quic.h>
#include <http/http.h>
#include <http/http_private.h>
#include <http/http_timer.h>

__clib_export http_main_t http_main = { .app_index = APP_INVALID_INDEX };

http_engine_vft_t *http_vfts;

const http_buffer_type_t msg_to_buf_type[] = {
  [HTTP_MSG_DATA_INLINE] = HTTP_BUFFER_FIFO,
  [HTTP_MSG_DATA_PTR] = HTTP_BUFFER_PTR,
  [HTTP_MSG_DATA_STREAMING] = HTTP_BUFFER_FIFO,
};

#define HTTP_MAX_STREAMS_UNI  3 /* control + QPACK encoder and decoder */
#define HTTP_MAX_STREAMS_BIDI 100

void
http_register_engine (const http_engine_vft_t *vft, http_version_t version)
{
  vec_validate (http_vfts, version);
  http_vfts[version] = *vft;
}

u8 *
format_http_time_now (u8 *s, va_list *args)
{
  http_ctx_t *hc = va_arg (*args, http_ctx_t *);
  http_worker_t *wrk;
  f64 now;

  ASSERT (hc->c_thread_index == vlib_get_thread_index ());
  wrk = http_worker_get (hc->c_thread_index);
  now = clib_timebase_now (&wrk->timebase);
  return format (s, "%U", format_clib_timebase_time, now);
}

u32
http_ctx_alloc_w_thread (clib_thread_index_t thread_index)
{
  http_worker_t *wrk = http_worker_get (thread_index);
  http_ctx_t *hc;

  pool_get_aligned_safe (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
  clib_memset (hc, 0, sizeof (*hc));
  hc->c_proto = TRANSPORT_PROTO_HTTP;
  HTTP_DBG_LIFECYCLE ("ctx=%U allocated",
		      HTTP_CTX_INDEX_FMT_ARGS (thread_index, hc - wrk->ctx_pool));
  return (hc - wrk->ctx_pool);
}

http_ctx_t *
http_ctx_get_w_thread (u32 hc_index, clib_thread_index_t thread_index)
{
  http_worker_t *wrk = http_worker_get (thread_index);
  return pool_elt_at_index (wrk->ctx_pool, hc_index);
}

http_ctx_t *
http_ctx_get_w_thread_if_valid (u32 hc_index, clib_thread_index_t thread_index)
{
  http_worker_t *wrk = http_worker_get (thread_index);
  if (pool_is_free_index (wrk->ctx_pool, hc_index))
    return 0;
  return pool_elt_at_index (wrk->ctx_pool, hc_index);
}

void
http_ctx_free (http_ctx_t *hc)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  HTTP_DBG_LIFECYCLE ("ctx=%U freeing",
		      HTTP_CTX_INDEX_FMT_ARGS (hc->c_thread_index, hc - wrk->ctx_pool));
  if (CLIB_DEBUG)
    memset (hc, 0xba, sizeof (*hc));
  pool_put (wrk->ctx_pool, hc);
}

void
http_ctx_free_w_index (u32 hc_index, clib_thread_index_t thread_index)
{
  http_worker_t *wrk = http_worker_get (thread_index);
  HTTP_DBG_LIFECYCLE ("ctx=%U freeing", HTTP_CTX_INDEX_FMT_ARGS (thread_index, hc_index));
  http_ctx_t *hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  if (CLIB_DEBUG)
    memset (hc, 0xba, sizeof (*hc));
  pool_put (wrk->ctx_pool, hc);
}

void
http_req_free (transport_connection_t *tc)
{
  http_ctx_t *req = (http_ctx_t *) tc;

  vec_free (req->headers);
  vec_free (req->target);
  http_buffer_free (&req->tx_buf);
  if (req->access_log)
    clib_mem_free (req->access_log);
  http_ctx_free (req);
}

static void
http_add_postponed_ho_cleanups (u32 ho_hc_index)
{
  http_main_t *hm = &http_main;
  vec_add1 (hm->postponed_ho_free, ho_hc_index);
}

http_ctx_t *
http_ho_conn_get (u32 ho_hc_index)
{
  return http_ctx_get_w_thread (ho_hc_index, transport_cl_thread ());
}

static void
http_ho_try_free (u32 ho_hc_index)
{
  http_ctx_t *ho_hc;
  HTTP_DBG_LIFECYCLE ("half_open=%U",
		      HTTP_CTX_INDEX_FMT_ARGS (transport_cl_thread (), ho_hc_index));
  ho_hc = http_ho_conn_get (ho_hc_index);
  if (!(ho_hc->flags & HTTP_CONN_F_HO_DONE))
    {
      HTTP_DBG_LIFECYCLE ("postponed cleanup");
      ho_hc->hc_tc_session_handle = SESSION_INVALID_HANDLE;
      http_add_postponed_ho_cleanups (ho_hc_index);
      return;
    }
  if (!(ho_hc->flags & HTTP_CONN_F_NO_APP_SESSION))
    session_half_open_delete_notify (&ho_hc->connection);
  http_ctx_free (ho_hc);
}

static void
http_flush_postponed_ho_cleanups ()
{
  http_main_t *hm = &http_main;
  u32 *ho_indexp, *tmp;

  tmp = hm->postponed_ho_free;
  hm->postponed_ho_free = hm->ho_free_list;
  hm->ho_free_list = tmp;

  vec_foreach (ho_indexp, hm->ho_free_list)
    http_ho_try_free (*ho_indexp);

  vec_reset_length (hm->ho_free_list);
}

static inline u32
http_ho_conn_alloc (void)
{
  http_main_t *hm = &http_main;
  http_ctx_t *ho_hc;
  u32 ho_hc_index;

  if (vec_len (hm->postponed_ho_free))
    http_flush_postponed_ho_cleanups ();

  ASSERT (vlib_get_thread_index () == transport_cl_thread ());
  ho_hc_index = http_ctx_alloc_w_thread (transport_cl_thread ());
  ho_hc = http_ctx_get_w_thread (ho_hc_index, transport_cl_thread ());
  ho_hc->hc_hc_index = ho_hc_index;
  ho_hc->c_thread_index = transport_cl_thread ();
  ho_hc->hc_pa_app_api_ctx = ENDPOINT_INVALID_INDEX;
  ho_hc->hc_tc_session_handle = SESSION_INVALID_HANDLE;
  ho_hc->hc_timeout = HTTP_CONN_TIMEOUT;
  ho_hc->version = HTTP_VERSION_NA;
  return ho_hc->hc_hc_index;
}

static http_listener_metadata_t *
http_listener_metadata_alloc (const http_listener_metadata_t *config)
{
  http_listener_metadata_t *metadata;

  metadata = clib_mem_alloc_aligned (sizeof (*metadata), CLIB_CACHE_LINE_BYTES);
  *metadata = (http_listener_metadata_t) {};
  metadata->refcnt = 1; /* listener reference */
  if (config)
    {
      metadata->tcp_connect_rx_deq_threshold = config->tcp_connect_rx_deq_threshold;
      metadata->endpt_flags = config->endpt_flags;
      metadata->app_listener_handle = config->app_listener_handle;
      metadata->app_name = vec_dup (config->app_name);
      metadata->h3_alt_svc_port = vec_dup (config->h3_alt_svc_port);
    }
  return metadata;
}

static_always_inline void
http_listener_metadata_ref (http_listener_metadata_t *metadata)
{
  ASSERT (metadata->refcnt > 0);
  metadata->refcnt++;
}

static_always_inline void
http_listener_metadata_unref (http_listener_metadata_t *metadata)
{
  ASSERT (metadata->refcnt > 0);
  if (--metadata->refcnt)
    return;

  vec_free (metadata->app_name);
  vec_free (metadata->h3_alt_svc_port);
  clib_mem_free (metadata);
}

static void
http_transport_ctx_free (http_ctx_t *hc)
{
  if (hc->flags & HTTP_CONN_F_IS_SERVER)
    http_listener_metadata_unref (hc->hc_listener_metadata);
  http_ctx_free (hc);
}

static u32
http_listener_alloc (void)
{
  http_ctx_t *lhc;
  u32 lhc_index;

  lhc_index = http_ctx_alloc_w_thread (0);
  lhc = http_ctx_get_w_thread (lhc_index, 0);
  lhc->hc_hc_index = lhc_index;
  lhc->hc_timeout = HTTP_CONN_TIMEOUT;
  lhc->version = HTTP_VERSION_NA;
  lhc->hc_tl_handle_tcp = SESSION_INVALID_HANDLE;
  lhc->hc_tl_handle_quic = SESSION_INVALID_HANDLE;
  vec_add1 (lhc->hl_metadata_by_thread, http_listener_metadata_alloc (0));
  return lhc->hc_hc_index;
}

http_ctx_t *
http_listener_get (u32 lhc_index)
{
  return http_ctx_get_w_thread (lhc_index, 0);
}

static void
http_listener_free (http_ctx_t *lhc)
{
  http_listener_metadata_t **metadata;

  ASSERT (vlib_thread_is_main_w_barrier ());
  vec_foreach (metadata, lhc->hl_metadata_by_thread)
    http_listener_metadata_unref (*metadata);
  vec_free (lhc->hl_metadata_by_thread);
  http_ctx_free (lhc);
}

u32
http_hc_index_get_by_req_index (u32 req_index, clib_thread_index_t thread_index)
{
  http_ctx_t *req;

  req = http_ctx_get_w_thread (req_index, thread_index);
  return req->hr_hc_index;
}

void
http_disconnect_transport (http_ctx_t *hc)
{
  vnet_disconnect_args_t a = {
    .handle = hc->hc_tc_session_handle,
    .app_index = http_main.app_index,
  };

  hc->state = HTTP_CONN_STATE_CLOSED;
  http_access_log_abort_pending (hc);
  if (hc->is_draining)
    {
      http_conn_timer_stop (hc);
      hc->is_draining = 0;
    }

  if (vnet_disconnect_session (&a))
    clib_warning ("disconnect returned");
}

void
http_conn_timeout (http_ctx_t *hc)
{
  clib_thread_index_t thread_index = hc->c_thread_index;
  u32 hc_index = hc->hc_hc_index;
  bool was_draining = hc->is_draining;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  if ((hc->rx_headers_blocked || http_conn_rx_fifo_blocked (hc)) &&
      hc->state != HTTP_CONN_STATE_CLOSED)
    {
      /* Retry buffered RX even if there was no app dequeue. */
      if (hc->state == HTTP_CONN_STATE_TRANSPORT_CLOSED)
	http_vfts[hc->version].transport_close_callback (hc, false);
      else
	http_vfts[hc->version].transport_rx_callback (hc);
      hc = http_ctx_get_w_thread (hc_index, thread_index);

      if (hc->state == HTTP_CONN_STATE_CLOSED || hc->timer_handle != HTTP_TIMER_HANDLE_INVALID)
	return;

      bool fifo_blocked = http_conn_rx_fifo_blocked (hc);
      if (fifo_blocked && vlib_time_now (vlib_get_main ()) < hc->http1_rx_fifo_retry_deadline)
	{
	  http_conn_timer_start (hc);
	  return;
	}
      if (!fifo_blocked && !hc->rx_headers_blocked)
	return;
    }
  http_vfts[hc->version].transport_close_callback (hc, true);
  /* Buffered HTTP/2 frames can allocate streams and move the pool. */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  if (!was_draining && hc->is_draining)
    {
      /* The timeout callback queued terminal output such as a GOAWAY. */
      http_conn_timer_start (hc);
      return;
    }
  http_conn_stat_t stat = was_draining ? HTTP_CONN_STAT_DRAIN_TIMEOUT : HTTP_CONN_STAT_IDLE_TIMEOUT;
  http_conn_stat_inc_for_ctx (hc, stat);
  http_disconnect_transport (hc);
}

void
http_shutdown_transport (http_ctx_t *hc)
{
  vnet_shutdown_args_t a = {
    .handle = hc->hc_tc_session_handle,
    .app_index = http_main.app_index,
  };

  if (hc->is_draining)
    return;

  /* Give the queued output a fixed drain interval before full disconnect. */
  http_conn_timer_update (hc);
  hc->state = HTTP_CONN_STATE_CLOSED;
  hc->is_draining = 1;

  if (vnet_shutdown_session (&a))
    clib_warning ("shutdown returned");
}

int
http_connect_transport_stream (u32 parent_index, clib_thread_index_t thread_index,
			       u8 is_unidirectional, http_ctx_t **stream)
{
  vnet_connect_args_t _cargs, *cargs = &_cargs;
  http_main_t *hm = &http_main;
  http_ctx_t *hc, *parent;
  http_conn_handle_t hc_handle;
  u32 hc_index;
  int error;

  hc_index = http_ctx_alloc_w_thread (thread_index);
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  parent = http_ctx_get_w_thread (parent_index, thread_index);
  clib_memcpy_fast (hc, parent, sizeof (*parent));
  hc->hc_hc_index = hc_index;
  hc->hc_http_conn_index = parent->hc_hc_index;
  hc->hc_ho_index = SESSION_INVALID_INDEX;
  if (hc->flags & HTTP_CONN_F_IS_SERVER)
    http_listener_metadata_ref (hc->hc_listener_metadata);

  hc_handle.version = parent->version;
  hc_handle.conn_index = hc_index;
  clib_memset (cargs, 0, sizeof (*cargs));
  cargs->sep.transport_proto = TRANSPORT_PROTO_QUIC;
  cargs->sep_ext.parent_handle = parent->hc_tc_session_handle;
  cargs->app_index = hm->app_index;
  cargs->api_context = hc_handle.as_u32;
  if (is_unidirectional)
    {
      cargs->sep.transport_flags |= TRANSPORT_CFG_F_UNIDIRECTIONAL;
      hc->flags |= HTTP_CONN_F_UNIDIRECTIONAL_STREAM;
    }
  else
    hc->flags |= HTTP_CONN_F_BIDIRECTIONAL_STREAM;

  if ((error = vnet_connect_stream (cargs)))
    {
      HTTP_DBG_LIFECYCLE ("stream connect failed: %U", format_session_error, error);
      if (error == SESSION_E_MAX_STREAMS_HIT && !is_unidirectional)
	http_stream_stat_inc (thread_index, HTTP_VERSION_3, HTTP_STREAM_STAT_STREAM_OPEN_BLOCKED);
      http_transport_ctx_free (http_ctx_get_w_thread (hc_index, thread_index));
      return error;
    }

  /* Transport callbacks can allocate more HTTP contexts. */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  HTTP_DBG_LIFECYCLE ("stream connected");
  hc->hc_tc_session_handle = cargs->sh;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  *stream = hc;

  return 0;
}

void
http_reset_transport_stream (http_ctx_t *stream)
{
  ASSERT (http_ctx_is_stream (stream));
  stream->state = HTTP_CONN_STATE_CLOSED;
  session_reset (session_get_from_handle (stream->hc_tc_session_handle));
}

void
http_close_transport_stream (http_ctx_t *stream)
{
  ASSERT (http_ctx_is_stream (stream));

  vnet_disconnect_args_t a = {
    .handle = stream->hc_tc_session_handle,
    .app_index = http_main.app_index,
  };

  stream->state = HTTP_CONN_STATE_CLOSED;

  if (vnet_disconnect_session (&a))
    clib_warning ("disconnect returned");
}

int
http_cancel_transport_stream_rx (http_ctx_t *stream, u64 error_code)
{
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE_RX,
				  .app_proto_err_code_rx = error_code };
  session_t *ts;
  int rv;

  ASSERT (http_ctx_is_stream (stream));
  ts = session_get_from_handle (stream->hc_tc_session_handle);
  if ((rv = session_transport_attribute (ts, 0 /* is_set */, &attr)))
    return rv;
  session_half_close (ts, 1 /* is_rx */);
  return 0;
}

void
http_half_close_transport_stream (http_ctx_t *stream)
{
  ASSERT (http_ctx_is_stream (stream));

  vnet_shutdown_args_t a = {
    .handle = stream->hc_tc_session_handle,
    .app_index = http_main.app_index,
  };

  /* Preserve a received FIN until the transport close is acknowledged. */
  if (stream->state != HTTP_CONN_STATE_TRANSPORT_CLOSED)
    stream->state = HTTP_CONN_STATE_HALF_CLOSED;

  if (vnet_shutdown_session (&a))
    clib_warning ("shutdown returned");
}

http_status_code_t
http_sc_by_u16 (u16 status_code)
{
  http_main_t *hm = &http_main;
  return hm->sc_by_u16[status_code];
}

u8 *
http_get_app_header_list (http_ctx_t *req, http_msg_t *msg)
{
  http_main_t *hm = &http_main;
  session_t *as;
  u8 *app_headers;
  int rv;

  as = session_get (req->c_s_index, req->c_thread_index);

  if (msg->data.type == HTTP_MSG_DATA_PTR)
    {
      uword app_headers_ptr;
      rv = svm_fifo_dequeue (as->tx_fifo, sizeof (app_headers_ptr),
			     (u8 *) &app_headers_ptr);
      ASSERT (rv == sizeof (app_headers_ptr));
      app_headers = uword_to_pointer (app_headers_ptr, u8 *);
    }
  else
    {
      vec_validate (hm->app_header_lists[as->thread_index], msg->data.headers_len - 1);
      app_headers = hm->app_header_lists[as->thread_index];
      rv = svm_fifo_dequeue (as->tx_fifo, msg->data.headers_len, app_headers);
      ASSERT (rv == msg->data.headers_len);
    }

  return app_headers;
}

int
http_req_notify_continue (http_ctx_t *req)
{
  if ((req->req_flags & (HTTP_REQ_F_TX_EXPECT_CONTINUE | HTTP_REQ_F_RX_CONTINUE_REPORTED)) !=
      HTTP_REQ_F_TX_EXPECT_CONTINUE)
    return 0;

  http_msg_t msg = { .type = HTTP_MSG_REPLY, .code = HTTP_STATUS_CONTINUE };
  int rv = http_io_as_rx_publish (req, &msg, 0);
  if (rv)
    return rv;
  req->req_flags |= HTTP_REQ_F_RX_CONTINUE_REPORTED;
  http_app_worker_rx_notify (req);
  return 0;
}

u8
http_req_read_app_continue (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp)
{
  http_msg_t msg;
  if (http_io_as_max_read (req) < sizeof (msg))
    return 0;
  http_get_app_msg (req, &msg, 1);
  req->req_flags &= ~HTTP_REQ_F_RX_EXPECT_CONTINUE;
  if (msg.type != HTTP_MSG_REPLY || msg.code != HTTP_STATUS_CONTINUE ||
      msg.data.type != HTTP_MSG_DATA_INLINE || msg.data.len || msg.data.headers_len ||
      msg.data.body_len)
    return 0;

  http_io_as_drain (req, sizeof (msg));
  sp->bytes_dequeued += sizeof (msg);
  if (http_req_rx_body_pending (req) && !(req->req_flags & HTTP_REQ_F_PEER_CLOSED) &&
      hc->state < HTTP_CONN_STATE_TRANSPORT_CLOSED)
    {
      req->req_flags |= HTTP_REQ_F_RX_CONTINUE_PENDING;
      http_vfts[hc->version].send_continue (hc, req);
    }
  return 1;
}

u8 *
http_get_app_target (http_ctx_t *req, http_msg_t *msg, u8 **authority, u32 *authority_len)
{
  u32 len = msg->data.target_path_len + msg->data.target_authority_len;
  u8 *target, *app_authority;
  session_t *as;
  int rv;

  as = session_get (req->c_s_index, req->c_thread_index);

  if (msg->data.type == HTTP_MSG_DATA_PTR)
    {
      /* target pointer, followed by the authority pointer if the app named one */
      uword ptrs[2] = {};
      u32 ptrs_len = (msg->data.target_authority_len ? 2 : 1) * sizeof (uword);
      rv = svm_fifo_dequeue (as->tx_fifo, ptrs_len, (u8 *) ptrs);
      ASSERT (rv == ptrs_len);
      target = uword_to_pointer (ptrs[0], u8 *);
      app_authority = uword_to_pointer (ptrs[1], u8 *);
    }
  else
    {
      vec_reset_length (req->target);
      vec_validate (req->target, len - 1);
      rv = svm_fifo_dequeue (as->tx_fifo, len, req->target);
      ASSERT (rv == len);
      target = req->target;
      app_authority = target + msg->data.target_path_len;
    }

  /* the authority the app named, if any, replaces the default */
  if (msg->data.target_authority_len && authority)
    {
      *authority = app_authority;
      *authority_len = msg->data.target_authority_len;
    }

  return target;
}

u8 *
http_get_rx_buf (http_ctx_t *hc)
{
  http_main_t *hm = &http_main;
  u8 *buf = hm->rx_bufs[hc->c_thread_index];
  vec_reset_length (buf);
  /* buffer is used as raw scratch storage written through svm_fifo_read/peek;
   * unpoison its full pre-allocated capacity since callers write past the zero
   * length via raw pointers (vec_reset_length() poisons it under ASAN) */
  clib_mem_unpoison (buf, vec_max_len (buf));
  return buf;
}

u8 *
http_get_rx_buf_len (http_ctx_t *hc, u32 len)
{
  http_main_t *hm = &http_main;
  /* reset vector length first so correct length is set always */
  vec_reset_length (hm->rx_bufs[hc->c_thread_index]);
  vec_validate (hm->rx_bufs[hc->c_thread_index], len - 1);
  return hm->rx_bufs[hc->c_thread_index];
}

__clib_export void
http_req_tx_buffer_init (http_ctx_t *req, const http_msg_t *msg)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  u64 len = msg->data.body_len;

  if (msg->data.type == HTTP_MSG_DATA_STREAMING)
    {
      req->req_flags |= HTTP_REQ_F_TX_STREAMING;
      len = CLIB_U64_MAX;
    }
  else
    req->req_flags &= ~HTTP_REQ_F_TX_STREAMING;
  req->req_flags |= HTTP_REQ_F_TX_BODY_PENDING;
  http_buffer_init (&req->tx_buf, msg_to_buf_type[msg->data.type], as->tx_fifo, len);
}

/*************************/
/* session VFT callbacks */
/*************************/

static int
http_ts_accept_connection (session_t *ts)
{
  session_t *ts_listener;
  http_ctx_t *lhc, *hc;
  u32 hc_index, thresh;
  http_conn_handle_t hc_handle;
  transport_proto_t tp;
  tls_alpn_proto_t alpn_proto;

  ts_listener = listen_session_get_from_handle (ts->listener_handle);
  hc_index = http_ctx_alloc_w_thread (ts->thread_index);
  hc = http_ctx_get_w_thread (hc_index, ts->thread_index);
  lhc = http_listener_get (ts_listener->opaque);
  clib_memcpy_fast (hc, lhc, sizeof (*lhc));
  hc->hc_listener_metadata = lhc->hl_metadata_by_thread[ts->thread_index];
  http_listener_metadata_ref (hc->hc_listener_metadata);
  hc->app_name = hc->hc_listener_metadata->app_name;
  hc->timer_handle = HTTP_TIMER_HANDLE_INVALID;
  hc->c_thread_index = ts->thread_index;
  hc->hc_hc_index = hc_index;
  hc->flags |= HTTP_CONN_F_NO_APP_SESSION;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->c_flags |= TRANSPORT_CONNECTION_F_NO_LOOKUP;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;

  tp = session_get_transport_proto (ts);
  if (tp == TRANSPORT_PROTO_TLS || tp == TRANSPORT_PROTO_QUIC)
    {
      transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_TLS_ALPN };
      session_transport_attribute (ts, 1 /* is_get */, &attr);
      alpn_proto = attr.tls_alpn;
      HTTP_DBG_LIFECYCLE ("ALPN selected: %U", format_tls_alpn_proto, alpn_proto);
      switch (alpn_proto)
	{
	case TLS_ALPN_PROTO_HTTP_2:
	  ASSERT (tp == TRANSPORT_PROTO_TLS);
	  hc->version = HTTP_VERSION_2;
	  break;
	case TLS_ALPN_PROTO_HTTP_3:
	  ASSERT (tp == TRANSPORT_PROTO_QUIC);
	  hc->version = HTTP_VERSION_3;
	  break;
	case TLS_ALPN_PROTO_NONE:
	  if (tp == TRANSPORT_PROTO_QUIC)
	    {
	      /* ALPN is mandatory but not all clients set it so default to H3 */
	      hc->version = HTTP_VERSION_3;
	      break;
	    }
	  /* TLS: fallback to http/1.1 */
	  __attribute__ ((fallthrough));
	case TLS_ALPN_PROTO_HTTP_1_1:
	  hc->version = HTTP_VERSION_1;
	  break;
	default:
	  ASSERT (0);
	  http_transport_ctx_free (hc);
	  return -1;
	}
    }
  else
    {
      /* start parsing as http/1.1, if method is PRI we switch to http/2 */
      hc->version = HTTP_VERSION_1;
      hc->version_pending = 1;
    }
  ts->session_state = SESSION_STATE_READY;

  HTTP_DBG_LIFECYCLE ("identified %U", format_http_version, hc->version);
  hc_handle.version = hc->version;
  hc_handle.conn_index = hc_index;
  ts->opaque = hc_handle.as_u32;

  HTTP_DBG_LIFECYCLE ("transport=%U listener=%U accepted connection", HTTP_CTX_FMT_ARGS (hc),
		      HTTP_CTX_INDEX_FMT_ARGS (0, ts_listener->opaque));

  /* Avoid enqueuing small chunks of data on transport tx notifications. If
   * the fifo is small (under 16K) we set the threshold to it's size, meaning
   * a notification will be given when the fifo empties.
   */
  thresh = clib_min (svm_fifo_size (ts->tx_fifo), HTTP_FIFO_THRESH);
  svm_fifo_set_deq_thresh (ts->tx_fifo, thresh);

  ASSERT (hc->version != HTTP_VERSION_NA);

  if (hc->version != HTTP_VERSION_3)
    http_conn_timer_start (hc);

  http_vfts[hc->version].conn_accept_callback (hc);

  return 0;
}

static int
http_ts_accept_stream (session_t *stream_session)
{
  session_t *conn_session;
  http_ctx_t *hc, *stream;
  u32 stream_index, thresh;
  clib_thread_index_t thread_index;
  http_conn_handle_t hc_handle;
  int rv;

  ASSERT (session_get_transport_proto (stream_session) ==
	  TRANSPORT_PROTO_QUIC);
  ASSERT (stream_session->thread_index ==
	  session_thread_from_handle (stream_session->listener_handle));

  /* stream and its parent connection are always on the same thread */
  thread_index = stream_session->thread_index;
  stream_index = http_ctx_alloc_w_thread (thread_index);

  conn_session = session_get_from_handle (stream_session->listener_handle);
  hc = http_ctx_get_w_thread (((http_conn_handle_t) conn_session->opaque).conn_index, thread_index);
  ASSERT (hc->version == HTTP_VERSION_3);

  stream = http_ctx_get_w_thread (stream_index, thread_index);
  clib_memcpy_fast (stream, hc, sizeof (*hc));
  stream->hc_hc_index = stream_index;
  stream->flags |= HTTP_CONN_F_NO_APP_SESSION;
  stream->flags |= stream_session->flags & SESSION_F_UNIDIRECTIONAL ?
		     HTTP_CONN_F_UNIDIRECTIONAL_STREAM :
		     HTTP_CONN_F_BIDIRECTIONAL_STREAM;
  stream->hc_tc_session_handle = session_handle (stream_session);
  stream->c_flags |= TRANSPORT_CONNECTION_F_NO_LOOKUP;
  stream->state = HTTP_CONN_STATE_ESTABLISHED;
  stream->hc_http_conn_index = hc->hc_hc_index;
  if (stream->flags & HTTP_CONN_F_IS_SERVER)
    http_listener_metadata_ref (stream->hc_listener_metadata);

  if ((rv = http_vfts[stream->version].transport_stream_accept_callback (stream, hc)))
    {
      http_transport_ctx_free (http_ctx_get_w_thread (stream_index, thread_index));
      return rv;
    }

  /* the accept callback may allocate http ctxs and grow (realloc) the pool,
   * invalidating hc/stream; regrab stream. hc is not dereferenced afterwards */
  stream = http_ctx_get_w_thread (stream_index, thread_index);

  hc_handle.version = stream->version;
  hc_handle.conn_index = stream_index;
  /* session pool might be reallocated meanwhile */
  stream_session = session_get_from_handle (stream->hc_tc_session_handle);
  stream_session->opaque = hc_handle.as_u32;
  stream_session->session_state = SESSION_STATE_READY;
  HTTP_DBG_LIFECYCLE ("transport=%U parent=%U accepted stream", HTTP_CTX_FMT_ARGS (stream),
		      HTTP_CTX_INDEX_FMT_ARGS (thread_index, stream->hc_http_conn_index));

  /* Avoid enqueuing small chunks of data on transport tx notifications. If
   * the fifo is small (under 16K) we set the threshold to it's size, meaning
   * a notification will be given when the fifo empties.
   */
  thresh =
    clib_min (svm_fifo_size (stream_session->tx_fifo), HTTP_FIFO_THRESH);
  svm_fifo_set_deq_thresh (stream_session->tx_fifo, thresh);

  return 0;
}

int
http_ts_accept_callback (session_t *ts)
{
  if (ts->flags & SESSION_F_STREAM)
    return http_ts_accept_stream (ts);
  else
    return http_ts_accept_connection (ts);
}

static int
http_ts_connected_callback (u32 http_app_index, u32 ho_hc_index, session_t *ts,
			    session_error_t err)
{
  u32 new_hc_index;
  http_ctx_t *hc, *ho_hc;
  app_worker_t *app_wrk;
  http_conn_handle_t hc_handle;
  transport_proto_t tp;
  tls_alpn_proto_t alpn_proto;
  int rv;

  if (err)
    {
      HTTP_DBG_LIFECYCLE ("half_open=%U connect failed: %U",
			  HTTP_CTX_INDEX_FMT_ARGS (transport_cl_thread (), ho_hc_index),
			  format_session_error, err);
      ho_hc = http_ho_conn_get (ho_hc_index);
      http_conn_stat_inc (vlib_get_thread_index (), ho_hc->version,
			  HTTP_CONN_STAT_SETUP_FAILED_TRANSPORT);
      ho_hc->flags |= HTTP_CONN_F_HO_DONE;
      app_wrk = app_worker_get_if_valid (ho_hc->hc_pa_wrk_index);
      /* App might have detached while the transport connected */
      if (app_wrk && !(ho_hc->flags & HTTP_CONN_F_NO_APP_SESSION))
	app_worker_connect_notify (app_wrk, 0, err, ho_hc->hc_pa_app_api_ctx);
      return 0;
    }

  new_hc_index = http_ctx_alloc_w_thread (ts->thread_index);
  hc = http_ctx_get_w_thread (new_hc_index, ts->thread_index);
  ho_hc = http_ho_conn_get (ho_hc_index);
  ASSERT (ho_hc->state == HTTP_CONN_STATE_CONNECTING);

  clib_memcpy_fast (hc, ho_hc, sizeof (*hc));

  hc->timer_handle = HTTP_TIMER_HANDLE_INVALID;
  hc->c_thread_index = ts->thread_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->hc_hc_index = new_hc_index;
  hc->c_flags |= TRANSPORT_CONNECTION_F_NO_LOOKUP;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  ts->session_state = SESSION_STATE_READY;
  hc->flags |= HTTP_CONN_F_NO_APP_SESSION;
  hc->hc_ho_index = ho_hc_index;
  tp = session_get_transport_proto (ts);
  /* TLS set by ALPN result, TCP and QUIC: prior knowledge (set in ho) */
  if (tp == TRANSPORT_PROTO_TLS)
    {
      transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_TLS_ALPN };
      session_transport_attribute (ts, 1 /* is_get */, &attr);
      alpn_proto = attr.tls_alpn;
      HTTP_DBG_LIFECYCLE ("ALPN selected: %U", format_tls_alpn_proto, alpn_proto);
      switch (alpn_proto)
	{
	case TLS_ALPN_PROTO_HTTP_2:
	  hc->version = HTTP_VERSION_2;
	  break;
	case TLS_ALPN_PROTO_HTTP_1_1:
	case TLS_ALPN_PROTO_NONE:
	  hc->version = HTTP_VERSION_1;
	  break;
	default:
	  ASSERT (0);
	  return -1;
	}
    }

  HTTP_DBG_LIFECYCLE ("identified version %U", format_http_version, hc->version);
  hc_handle.version = hc->version;
  hc_handle.conn_index = new_hc_index;
  ts->opaque = hc_handle.as_u32;

  HTTP_DBG_LIFECYCLE ("transport=%U half_open=%U connected", HTTP_CTX_FMT_ARGS (hc),
		      HTTP_CTX_INDEX_FMT_ARGS (transport_cl_thread (), ho_hc_index));

  if (hc->version != HTTP_VERSION_3)
    http_conn_timer_start (hc);

  clib_thread_index_t thread_index = hc->c_thread_index;
  if ((rv = http_vfts[hc->version].transport_connected_callback (hc)))
    {
      http_error_stat_inc (thread_index, hc_handle.version, HTTP_ERROR_STAT_LOCAL);
      clib_warning ("transport_connected_callback failed, rv=%d", rv);
      __atomic_fetch_or (&ho_hc->flags, HTTP_CONN_F_HO_DONE, __ATOMIC_RELEASE);
      return rv;
    }

  return 0;
}

static void
http_ts_disconnect_callback (session_t *ts)
{
  http_ctx_t *hc;
  http_conn_handle_t hc_handle;

  hc_handle.as_u32 = ts->opaque;

  HTTP_DBG_LIFECYCLE ("transport=%U",
		      HTTP_CTX_INDEX_FMT_ARGS (ts->thread_index, hc_handle.conn_index));

  ASSERT (http_hc_is_valid (hc_handle.conn_index, ts->thread_index));
  hc = http_ctx_get_w_thread (hc_handle.conn_index, ts->thread_index);

  if (hc->state < HTTP_CONN_STATE_TRANSPORT_CLOSED)
    {
      if (!http_ctx_is_stream (hc))
	hc->closed_by_transport = 1;
      hc->state = HTTP_CONN_STATE_TRANSPORT_CLOSED;
    }

  if (http_ctx_is_stream (hc))
    http_vfts[hc->version].transport_stream_close_callback (hc);
  else
    http_vfts[hc->version].transport_close_callback (hc, false);
}

static void
http_ts_reset_callback (session_t *ts)
{
  http_ctx_t *hc;
  http_conn_handle_t hc_handle;

  hc_handle.as_u32 = ts->opaque;

  HTTP_DBG_LIFECYCLE ("transport=%U",
		      HTTP_CTX_INDEX_FMT_ARGS (ts->thread_index, hc_handle.conn_index));

  ASSERT (http_hc_is_valid (hc_handle.conn_index, ts->thread_index));
  hc = http_ctx_get_w_thread (hc_handle.conn_index, ts->thread_index);
  if (hc->state != HTTP_CONN_STATE_CLOSED && !http_ctx_is_stream (hc))
    {
      if (hc->version == HTTP_VERSION_3)
	{
	  /* QUIC also delivers idle expiry through a reset notification. */
	  hc->closed_by_transport = 1;
	}
      else
	http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_RESET_BY_PEER);
    }
  hc->state = HTTP_CONN_STATE_CLOSED;

  if (http_ctx_is_stream (hc))
    {
      ASSERT (hc->version == HTTP_VERSION_3);
      http_vfts[hc->version].transport_stream_reset_callback (hc);
    }
  else
    http_vfts[hc->version].transport_reset_callback (hc);
  http_disconnect_transport (hc);
}

static int
http_ts_rx_callback (session_t *ts)
{
  http_ctx_t *hc;
  http_conn_handle_t hc_handle;
  clib_thread_index_t thread_index = ts->thread_index;

  hc_handle.as_u32 = ts->opaque;

  HTTP_DBG_IO ("transport=%U", HTTP_CTX_INDEX_FMT_ARGS (ts->thread_index, hc_handle.conn_index));

  ASSERT (http_hc_is_valid (hc_handle.conn_index, thread_index));
  hc = http_ctx_get_w_thread (hc_handle.conn_index, thread_index);

  /* A rejected HTTP/3 CONNECT can still receive DATA after sending its response. */
  if (hc->state == HTTP_CONN_STATE_CLOSED && !(hc->flags & HTTP_CONN_F_RX_CANCELLED))
    {
      HTTP_DBG_IO ("conn closed");
      svm_fifo_dequeue_drop_all (ts->rx_fifo);
      return 0;
    }

  ASSERT (hc_handle.version != HTTP_VERSION_NA);
  http_vfts[hc_handle.version].transport_rx_callback (hc);

  /* pool might grow, regrab connection */
  hc = http_ctx_get_w_thread (hc_handle.conn_index, thread_index);
  if (hc->state == HTTP_CONN_STATE_TRANSPORT_CLOSED)
    {
      if (http_ctx_is_stream (hc))
	http_vfts[hc->version].transport_stream_close_callback (hc);
      else
	http_vfts[hc->version].transport_close_callback (hc, false);
    }
  return 0;
}

int
http_ts_builtin_tx_callback (session_t *ts)
{
  http_ctx_t *hc;
  http_conn_handle_t hc_handle;

  hc_handle.as_u32 = ts->opaque;

  ASSERT (http_hc_is_valid (hc_handle.conn_index, ts->thread_index));
  hc = http_ctx_get_w_thread (hc_handle.conn_index, ts->thread_index);
  HTTP_DBG_IO ("transport connection reschedule");
  http_vfts[hc->version].transport_conn_reschedule_callback (hc);

  return 0;
}

static void
http_ts_closed_callback (session_t *ts)
{
  http_conn_handle_t hc_handle;
  http_ctx_t *hc;

  hc_handle.as_u32 = ts->opaque;
  HTTP_DBG_LIFECYCLE ("transport=%U",
		      HTTP_CTX_INDEX_FMT_ARGS (ts->thread_index, hc_handle.conn_index));
  ASSERT (http_hc_is_valid (hc_handle.conn_index, ts->thread_index));
  hc = http_ctx_get_w_thread (hc_handle.conn_index, ts->thread_index);

  if (http_ctx_is_stream (hc))
    http_vfts[hc->version].transport_stream_closed_callback (hc);
  else if (http_vfts[hc->version].transport_conn_closed_callback &&
	   http_vfts[hc->version].transport_conn_closed_callback (hc))
    return;

  http_disconnect_transport (hc);
  hc->state = HTTP_CONN_STATE_CLOSED;
}

static void
http_ts_cleanup_callback (session_t *ts, session_cleanup_ntf_t ntf)
{
  http_ctx_t *hc;
  http_conn_handle_t hc_handle;

  hc_handle.as_u32 = ts->opaque;
  if (ntf == SESSION_CLEANUP_TRANSPORT)
    {
      /* QUIC retains the stream context until this callback returns. */
      if (hc_handle.version == HTTP_VERSION_3 && (ts->flags & SESSION_F_STREAM))
	{
	  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_PEER_APP_PROTO_ERR_CODE };
	  if (!session_transport_attribute (ts, 1 /* is_get */, &attr))
	    http3_reset_stat_inc (ts->thread_index, HTTP_STAT_RECEIVED,
				  attr.peer_app_proto_err_code);
	}
      return;
    }

  ASSERT (http_hc_is_valid (hc_handle.conn_index, ts->thread_index));
  hc = http_ctx_get_w_thread (hc_handle.conn_index, ts->thread_index);

  HTTP_DBG_LIFECYCLE ("transport=%U freeing", HTTP_CTX_FMT_ARGS (hc));

  if (http_ctx_is_stream (hc))
    {
      ASSERT (hc->version == HTTP_VERSION_3);
      http_vfts[hc->version].stream_cleanup_callback (hc);
    }
  else
    {
      if (!(hc->flags & HTTP_CONN_F_NO_APP_SESSION))
	{
	  http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_CLOSED);
	  if (hc->closed_by_transport)
	    http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_TRANSPORT_CLOSED);
	}
      http_access_log_abort_pending (hc);
      http_conn_timer_stop (hc);
      http_vfts[hc->version].conn_cleanup_callback (hc);

      if (!(hc->flags & HTTP_CONN_F_IS_SERVER))
	{
	  vec_free (hc->app_name);
	  vec_free (hc->host);
	}
    }
  http_transport_ctx_free (hc);
}

static void
http_ts_ho_cleanup_callback (session_t *ts)
{
  HTTP_DBG_LIFECYCLE ("half_open=%U", HTTP_CTX_INDEX_FMT_ARGS (transport_cl_thread (), ts->opaque));
  http_ho_try_free (ts->opaque);
}

int
http_add_segment_callback (u32 client_index, u64 segment_handle)
{
  /* No-op for builtin */
  return 0;
}

int
http_del_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static session_cb_vft_t http_app_cb_vft = {
  .session_accept_callback = http_ts_accept_callback,
  .session_disconnect_callback = http_ts_disconnect_callback,
  .session_connected_callback = http_ts_connected_callback,
  .session_reset_callback = http_ts_reset_callback,
  .session_transport_closed_callback = http_ts_closed_callback,
  .session_cleanup_callback = http_ts_cleanup_callback,
  .half_open_cleanup_callback = http_ts_ho_cleanup_callback,
  .add_segment_callback = http_add_segment_callback,
  .del_segment_callback = http_del_segment_callback,
  .builtin_app_rx_callback = http_ts_rx_callback,
  .builtin_app_tx_callback = http_ts_builtin_tx_callback,
};

/*********************************/
/* transport proto VFT callbacks */
/*********************************/

static clib_error_t *
http_transport_enable (CLIB_UNUSED (vlib_main_t *vm), u8 is_en)
{
  vlib_thread_main_t *vtm = vlib_get_thread_main ();
  vnet_app_detach_args_t _da, *da = &_da;
  vnet_app_attach_args_t _a, *a = &_a;
  u64 options[APP_OPTIONS_N_OPTIONS];
  http_main_t *hm = &http_main;
  u32 num_threads, i, head_index;
  http_worker_t *wrk;
  http_ctx_t *head;
  clib_thread_index_t ti;

  if (!is_en)
    {
      if (hm->app_index == APP_INVALID_INDEX)
	return 0;

      http_timers_disable ();
      da->app_index = hm->app_index;
      da->api_client_index = APP_INVALID_INDEX;
      vnet_application_detach (da);
      hm->app_index = APP_INVALID_INDEX;
      return 0;
    }

  num_threads = 1 /* main thread */ + vtm->n_threads;

  clib_memset (a, 0, sizeof (*a));
  clib_memset (options, 0, sizeof (options));

  a->session_cb_vft = &http_app_cb_vft;
  a->api_client_index = APP_INVALID_INDEX;
  a->options = options;
  a->name = format (0, "http");
  a->options[APP_OPTIONS_SEGMENT_SIZE] = hm->first_seg_size;
  a->options[APP_OPTIONS_ADD_SEGMENT_SIZE] = hm->add_seg_size;
  a->options[APP_OPTIONS_RX_FIFO_SIZE] = hm->fifo_size;
  a->options[APP_OPTIONS_TX_FIFO_SIZE] = hm->fifo_size;
  a->options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  a->options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  a->options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_IS_TRANSPORT_APP;

  if (vnet_application_attach (a))
    return clib_error_return (0, "failed to attach http app");

  hm->app_index = a->app_index;
  vec_free (a->name);

  if (hm->is_init)
    return 0;

  vec_validate (hm->wrk, num_threads - 1);
  vec_foreach (wrk, hm->wrk)
    {
      ti = wrk - hm->wrk;
      wrk->vm = vlib_get_main_by_index (ti);
      tw_timer_wheel_init_1t_3w_1024sl_ov (&wrk->timer_wheel, 0, 1.0, ~0);
      clib_memset (&wrk->stats, 0, sizeof (wrk->stats));
      wrk->h2_n_sessions = 0;
      head_index = http_ctx_alloc_w_thread (ti);
      head = http_ctx_get_w_thread (head_index, ti);
      memset (head, 0xff, sizeof (*head));
      clib_llist_anchor_init (wrk->ctx_pool, sched_list, head);
      wrk->sched_head = (clib_llist_index_t) (head_index);
      vec_validate (wrk->header_list, clib_max (hm->h2_settings.max_header_list_size,
						hm->h3_settings.max_field_section_size) -
					1);
      clib_timebase_init (&wrk->timebase, 0 /* GMT */, CLIB_TIMEBASE_DAYLIGHT_NONE,
			  &wrk->vm->clib_time);
    }
  vec_validate (hm->rx_bufs, num_threads - 1);
  vec_validate (hm->tx_bufs, num_threads - 1);
  vec_validate (hm->app_header_lists, num_threads - 1);
  for (i = 0; i < num_threads; i++)
    {
      vec_validate (hm->rx_bufs[i],
		    HTTP_UDP_PAYLOAD_MAX_LEN +
		      HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD);
      vec_validate (hm->tx_bufs[i],
		    HTTP_UDP_PAYLOAD_MAX_LEN +
		      HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD);
      vec_validate (hm->app_header_lists[i], 64 << 10);
    }

  hm->is_init = 1;

  return 0;
}

static int
http_connect_connection (session_endpoint_cfg_t *sep)
{
  vnet_connect_args_t _cargs, *cargs = &_cargs;
  http_main_t *hm = &http_main;
  application_t *app;
  http_ctx_t *ho_hc;
  int error;
  u32 ho_hc_index;
  transport_endpt_ext_cfg_t *ext_cfg;
  segment_manager_props_t *props;
  app_worker_t *app_wrk = app_worker_get (sep->app_wrk_index);

  clib_memset (cargs, 0, sizeof (*cargs));
  clib_memcpy (&cargs->sep_ext, sep, sizeof (session_endpoint_cfg_t));
  cargs->sep.transport_proto = TRANSPORT_PROTO_TCP;
  cargs->app_index = hm->app_index;
  app = application_get (app_wrk->app_index);
  cargs->sep_ext.ns_index = app->ns_index;

  ho_hc_index = http_ho_conn_alloc ();
  ho_hc = http_ho_conn_get (ho_hc_index);
  ho_hc->hc_pa_wrk_index = sep->app_wrk_index;
  ho_hc->hc_pa_app_api_ctx = sep->opaque;
  ho_hc->state = HTTP_CONN_STATE_CONNECTING;
  ho_hc->version = HTTP_VERSION_1;
  cargs->api_context = ho_hc_index;

  ext_cfg = session_endpoint_get_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_HTTP);
  if (ext_cfg)
    {
      transport_endpt_cfg_http_t *http_cfg =
	(transport_endpt_cfg_http_t *) ext_cfg->data;
      HTTP_DBG_LIFECYCLE ("app set timeout %u", http_cfg->timeout);
      ho_hc->hc_timeout = http_cfg->timeout;
      ho_hc->flags |=
	http_cfg->udp_tunnel_mode == HTTP_UDP_TUNNEL_DGRAM ? HTTP_CONN_F_UDP_TUNNEL_DGRAM : 0;
      if (http_cfg->flags & HTTP_ENDPT_CFG_F_HTTP2_PRIOR_KNOWLEDGE)
	{
	  HTTP_DBG_LIFECYCLE ("app want http2 with prior knowledge");
	  ho_hc->version = HTTP_VERSION_2;
	}
    }

  ext_cfg = session_endpoint_get_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_CRYPTO);
  if (ext_cfg)
    {
      if (ext_cfg->crypto.owner_app_wrk_index == ENDPOINT_INVALID_INDEX)
	ext_cfg->crypto.owner_app_wrk_index = sep->app_wrk_index;

      HTTP_DBG_LIFECYCLE ("app want secure connection");
      switch (ext_cfg->crypto.alpn_protos[0])
	{
	case TLS_ALPN_PROTO_HTTP_3:
	  HTTP_DBG_LIFECYCLE ("app want to use http/3");
	  cargs->sep.transport_proto = TRANSPORT_PROTO_QUIC;
	  transport_endpt_cfg_quic_t quic_cfg = { .connection_timeout = ho_hc->hc_timeout * 1000,
						  .max_streams_uni = HTTP_MAX_STREAMS_UNI,
						  /* server should not open bidirectional stream */
						  .max_streams_bidi = 0 };
	  ext_cfg = session_endpoint_add_ext_cfg (&cargs->sep_ext, TRANSPORT_ENDPT_EXT_CFG_QUIC,
						  sizeof (quic_cfg));
	  clib_memcpy (ext_cfg->data, &quic_cfg, sizeof (quic_cfg));
	  ho_hc->version = HTTP_VERSION_3;
	  break;
	case TLS_ALPN_PROTO_NONE:
	  HTTP_DBG_LIFECYCLE ("app do not set alpn list, using default (h2,http/1.1)");
	  ext_cfg->crypto.alpn_protos[0] = TLS_ALPN_PROTO_HTTP_2;
	  ext_cfg->crypto.alpn_protos[1] = TLS_ALPN_PROTO_HTTP_1_1;
	default:
	  ho_hc->version = HTTP_VERSION_NA;
	  cargs->sep.transport_proto = TRANSPORT_PROTO_TLS;
	  break;
	}
    }

  if (vec_len (app->name))
    ho_hc->app_name = vec_dup (app->name);
  else
    ho_hc->app_name = format (0, "VPP HTTP client");

  if (sep->is_ip4)
    ho_hc->host =
      format (0, "%U:%d", format_ip4_address, &sep->ip.ip4, clib_net_to_host_u16 (sep->port));
  else
    ho_hc->host =
      format (0, "[%U]:%d", format_ip6_address, &sep->ip.ip6, clib_net_to_host_u16 (sep->port));

  HTTP_DBG_LIFECYCLE ("half_open=%U", HTTP_CTX_FMT_ARGS (ho_hc));

  if ((error = vnet_connect (cargs)))
    {
      http_conn_stat_inc (vlib_get_thread_index (), ho_hc->version,
			  HTTP_CONN_STAT_SETUP_FAILED_TRANSPORT);
      vec_free (ho_hc->app_name);
      vec_free (ho_hc->host);
      http_ctx_free (ho_hc);
      return error;
    }

  ho_hc->hc_tc_session_handle = cargs->sh;
  props = application_segment_manager_properties (app);
  ho_hc->hc_app_rx_fifo_size = props->rx_fifo_size;

  return ho_hc_index;
}

static int
http_connect_stream (u64 parent_handle, u32 *req_index)
{
  session_t *hs;
  http_req_handle_t rh;
  u32 hc_index;
  http_ctx_t *hc;

  hs = session_get_from_handle (parent_handle);
  if (hs->session_state >= SESSION_STATE_TRANSPORT_DELETED)
    return SESSION_E_REFUSED;

  if (session_type_transport_proto (hs->session_type) != TRANSPORT_PROTO_HTTP)
    {
      HTTP_DBG_LIFECYCLE ("received incompatible session");
      return -1;
    }

  rh.as_u32 = hs->connection_index;
  if (rh.version < HTTP_VERSION_2)
    {
      HTTP_DBG_LIFECYCLE ("%U multiplexing not supported", format_http_version, rh.version);
      return -1;
    }

  hc_index = http_hc_index_get_by_req_index (rh.req_index, hs->thread_index);
  HTTP_DBG_LIFECYCLE ("transport=%U req=%U", HTTP_CTX_INDEX_FMT_ARGS (hs->thread_index, hc_index),
		      HTTP_CTX_INDEX_FMT_ARGS (hs->thread_index, rh.req_index));

  hc = http_ctx_get_w_thread (hc_index, hs->thread_index);

  if (hc->state == HTTP_CONN_STATE_CLOSED)
    {
      HTTP_DBG_LIFECYCLE ("conn closed");
      return -1;
    }

  return http_vfts[rh.version].conn_connect_stream_callback (hc, req_index);
}

static int
http_transport_connect (transport_endpoint_cfg_t *tep)
{
  session_endpoint_cfg_t *sep = (session_endpoint_cfg_t *) tep;

  ASSERT (sep->parent_handle == SESSION_INVALID_HANDLE);
  return http_connect_connection (sep);
}

static int
http_transport_connect_stream (transport_endpoint_cfg_t *tep,
			       CLIB_UNUSED (session_t *stream_session),
			       u32 *conn_index)
{
  session_endpoint_cfg_t *sep = (session_endpoint_cfg_t *) tep;

  return http_connect_stream (sep->parent_handle, conn_index);
}

always_inline void
http_listener_link_with_tl (session_handle_t tlh, u32 hl_index)
{
  app_listener_t *tl;
  session_t *ts_listener;

  /* Grab transport connection listener and link to http listener */
  tl = app_listener_get_w_handle (tlh);
  ts_listener = app_listener_get_session (tl);
  ts_listener->opaque = hl_index;
}

static u32
http_start_listen (u32 app_listener_index, transport_endpoint_cfg_t *tep)
{
  vnet_listen_args_t _args = {}, *args = &_args;
  session_t *app_listener;
  http_main_t *hm = &http_main;
  session_endpoint_cfg_t *sep;
  app_worker_t *app_wrk;
  application_t *app;
  http_ctx_t *lhc;
  http_listener_metadata_t *metadata;
  u32 lhc_index;
  transport_endpt_ext_cfg_t *ext_cfg;
  segment_manager_props_t *props;
  u8 alpn_protos[2] = {};
  int i;
  transport_endpt_crypto_cfg_t *cc;
  u8 listen_tls = 0, listen_quic = 0;

  sep = (session_endpoint_cfg_t *) tep;

  app_wrk = app_worker_get (sep->app_wrk_index);
  app = application_get (app_wrk->app_index);

  args->app_index = hm->app_index;
  args->sep_ext = *sep;
  args->sep_ext.ns_index = app->ns_index;

  lhc_index = http_listener_alloc ();
  lhc = http_listener_get (lhc_index);
  metadata = lhc->hl_metadata_by_thread[0];
  HTTP_DBG_LIFECYCLE ("listener=%U app_listener_index=%u", HTTP_CTX_FMT_ARGS (lhc),
		      app_listener_index);

  ext_cfg = session_endpoint_get_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_HTTP);
  if (ext_cfg)
    {
      const transport_endpt_cfg_http_t *http_cfg =
	(const transport_endpt_cfg_http_t *) ext_cfg->data;
      metadata->endpt_flags = http_cfg->flags;
      metadata->tcp_connect_rx_deq_threshold = http_cfg->tcp_connect_rx_deq_threshold;

      /* A zero timeout historically skips the Alt-Svc and CONNECT-UDP options. */
      if (http_cfg->timeout)
	{
	  HTTP_DBG_LIFECYCLE ("app set timeout %u", http_cfg->timeout);
	  lhc->hc_timeout = http_cfg->timeout;
	  if (http_cfg->h3_alt_svc_port)
	    metadata->h3_alt_svc_port = format (0, "h3=\":%u\"", http_cfg->h3_alt_svc_port);
	  lhc->flags |=
	    http_cfg->udp_tunnel_mode == HTTP_UDP_TUNNEL_DGRAM ? HTTP_CONN_F_UDP_TUNNEL_DGRAM : 0;
	  if (http_cfg->flags & HTTP_ENDPT_CFG_F_ENABLE_CONNECT_UDP_DRAFT03)
	    {
	      HTTP_DBG_LIFECYCLE ("app enabled masque-connect-udp-draft-03");
	      lhc->flags |= HTTP_CONN_F_CONNECT_UDP_DRAFT03;
	    }
	}
    }

  ext_cfg = session_endpoint_get_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_CRYPTO);
  if (ext_cfg)
    {
      HTTP_DBG_LIFECYCLE ("app want secure listen");
      cc = &ext_cfg->crypto;
      if (cc->owner_app_wrk_index == ENDPOINT_INVALID_INDEX)
	cc->owner_app_wrk_index = sep->app_wrk_index;
      if (cc->alpn_protos[0] == TLS_ALPN_PROTO_NONE)
	{
	  HTTP_DBG_LIFECYCLE ("app do not set alpn list, using default (h2,http/1.1)");
	  alpn_protos[0] = TLS_ALPN_PROTO_HTTP_2;
	  alpn_protos[1] = TLS_ALPN_PROTO_HTTP_1_1;
	  listen_tls = 1;
	  goto tls_listen;
	}
      else
	{
	  for (i = 0; i < sizeof (cc->alpn_protos) && cc->alpn_protos[i]; i++)
	    {
	      switch (cc->alpn_protos[i])
		{
		case TLS_ALPN_PROTO_HTTP_1_1:
		case TLS_ALPN_PROTO_HTTP_2:
		  alpn_protos[listen_tls++] = cc->alpn_protos[i];
		  break;
		case TLS_ALPN_PROTO_HTTP_3:
		  listen_quic = 1;
		  break;
		default:
		  ASSERT (0);
		  break;
		}
	      cc->alpn_protos[i] = TLS_ALPN_PROTO_NONE;
	    }
	}
      if (listen_quic)
	{
	  HTTP_DBG_LIFECYCLE ("app want listen quic");
	  args->sep_ext.transport_proto = TRANSPORT_PROTO_QUIC;
	  args->sep.transport_proto = TRANSPORT_PROTO_QUIC;
	  transport_endpt_cfg_quic_t quic_cfg = { .connection_timeout = lhc->hc_timeout * 1000,
						  .max_streams_uni = HTTP_MAX_STREAMS_UNI,
						  .max_streams_bidi = HTTP_MAX_STREAMS_BIDI };
	  ext_cfg = session_endpoint_add_ext_cfg (&args->sep_ext, TRANSPORT_ENDPT_EXT_CFG_QUIC,
						  sizeof (quic_cfg));
	  clib_memcpy (ext_cfg->data, &quic_cfg, sizeof (quic_cfg));
	  cc->alpn_protos[0] = TLS_ALPN_PROTO_HTTP_3;

	  if (listen_tls)
	    {
	      vec_free (metadata->h3_alt_svc_port);
	      metadata->h3_alt_svc_port =
		format (0, "h3=\":%u\"", clib_net_to_host_u16 (sep->port));
	    }

	  if (vnet_listen (args))
	    {
	      http_listener_free (lhc);
	      return SESSION_INVALID_INDEX;
	    }
	  lhc->hc_tl_handle_quic = args->handle;
	  http_listener_link_with_tl (args->handle, lhc_index);
	}
    tls_listen:
      if (listen_tls)
	{
	  HTTP_DBG_LIFECYCLE ("app want listen tls");
	  args->sep_ext.transport_proto = TRANSPORT_PROTO_TLS;
	  cc->alpn_protos[0] = alpn_protos[0];
	  cc->alpn_protos[1] = alpn_protos[1];

	  if (vnet_listen (args))
	    {
	      if (lhc->hc_tl_handle_quic != SESSION_INVALID_HANDLE)
		{
		  vnet_unlisten_args_t a = {
		    .handle = lhc->hc_tl_handle_quic,
		    .app_index = http_main.app_index,
		    .wrk_map_index = 0,
		  };
		  vnet_unlisten (&a);
		}
	      http_listener_free (lhc);
	      return SESSION_INVALID_INDEX;
	    }
	  lhc->hc_tl_handle_tcp = args->handle;
	  http_listener_link_with_tl (args->handle, lhc_index);
	}
    }
  else
    {
      HTTP_DBG_LIFECYCLE ("app want unsecure listen");
      args->sep_ext.transport_proto = TRANSPORT_PROTO_TCP;

      if (vnet_listen (args))
	{
	  http_listener_free (lhc);
	  return SESSION_INVALID_INDEX;
	}
      lhc->hc_tl_handle_tcp = args->handle;
      http_listener_link_with_tl (args->handle, lhc_index);
    }

  /* Grab application listener and link to http listener */
  app_listener = listen_session_get (app_listener_index);
  lhc->hc_pa_wrk_index = SESSION_INVALID_INDEX;
  lhc->hc_pa_session_handle = listen_session_get_handle (app_listener);
  metadata->app_listener_handle = lhc->hc_pa_session_handle;
  lhc->c_s_index = app_listener_index;
  lhc->c_flags |= TRANSPORT_CONNECTION_F_NO_LOOKUP;

  lhc->flags |= HTTP_CONN_F_IS_SERVER;

  props = application_segment_manager_properties (app);
  lhc->hc_app_rx_fifo_size = props->rx_fifo_size;
  lhc->hr_hc_index = lhc_index;

  if (vec_len (app->name))
    metadata->app_name = vec_dup (app->name);
  else
    metadata->app_name = format (0, "VPP server app");
  lhc->app_name = metadata->app_name;

  for (u32 i = 1; i < vec_len (hm->wrk); i++)
    vec_add1 (lhc->hl_metadata_by_thread, http_listener_metadata_alloc (metadata));

  return lhc_index;
}

static u32
http_stop_listen (u32 listener_index)
{
  http_ctx_t *lhc;
  int rv;

  lhc = http_listener_get (listener_index);
  HTTP_DBG_LIFECYCLE ("listener=%U app_listener_index=%u", HTTP_CTX_FMT_ARGS (lhc), lhc->c_s_index);

  if (lhc->hc_tl_handle_tcp != SESSION_INVALID_HANDLE)
    {
      vnet_unlisten_args_t a = {
	.handle = lhc->hc_tl_handle_tcp,
	.app_index = http_main.app_index,
	.wrk_map_index = 0 /* default wrk */
      };

      if ((rv = vnet_unlisten (&a)))
	clib_warning ("unlisten returned %d", rv);
    }

  if (lhc->hc_tl_handle_quic != SESSION_INVALID_HANDLE)
    {
      vnet_unlisten_args_t a = {
	.handle = lhc->hc_tl_handle_quic,
	.app_index = http_main.app_index,
	.wrk_map_index = 0 /* default wrk */
      };

      if ((rv = vnet_unlisten (&a)))
	clib_warning ("unlisten returned %d", rv);
    }

  http_listener_free (lhc);

  return 0;
}

static_always_inline void
http_app_close (u32 rh, clib_thread_index_t thread_index, u8 is_shutdown)
{
  http_ctx_t *hc;
  u32 hc_index;
  http_req_handle_t hr_handle;

  hr_handle.as_u32 = rh;

  hc_index = http_hc_index_get_by_req_index (hr_handle.req_index, thread_index);
  HTTP_DBG_LIFECYCLE ("transport=%U app disconnecting is_shutdown=%u",
		      HTTP_CTX_INDEX_FMT_ARGS (thread_index, hc_index), is_shutdown);

  ASSERT (http_hc_is_valid (hc_index, thread_index));
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  if (hc->state == HTTP_CONN_STATE_CONNECTING)
    {
      HTTP_DBG_LIFECYCLE ("in connecting state, close now");
      hc->state = HTTP_CONN_STATE_APP_CLOSED;
      http_disconnect_transport (hc);
      return;
    }
  else if (hc->state == HTTP_CONN_STATE_CLOSED)
    {
      HTTP_DBG_LIFECYCLE ("nothing to do, already closed");
      return;
    }

  http_vfts[hc->version].app_close_callback (hc, hr_handle.req_index,
					     thread_index, is_shutdown);
}

static void
http_transport_shutdown (u32 rh, clib_thread_index_t thread_index, u8 is_rx)
{
  if (PREDICT_FALSE (is_rx))
    return;
  http_app_close (rh, thread_index, 1);
}

static void
http_transport_close (u32 rh, clib_thread_index_t thread_index)
{
  http_app_close (rh, thread_index, 0);
}

static void
http_transport_reset (u32 rh, clib_thread_index_t thread_index)
{
  http_ctx_t *hc;
  u32 hc_index;
  http_req_handle_t hr_handle;

  hr_handle.as_u32 = rh;
  hc_index = http_hc_index_get_by_req_index (hr_handle.req_index, thread_index);
  HTTP_DBG_LIFECYCLE ("transport=%U app resetting",
		      HTTP_CTX_INDEX_FMT_ARGS (thread_index, hc_index));

  ASSERT (http_hc_is_valid (hc_index, thread_index));
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  if (hc->state == HTTP_CONN_STATE_CLOSED)
    {
      HTTP_DBG_LIFECYCLE ("nothing to do, already closed");
      return;
    }

  http_vfts[hc->version].app_reset_callback (hc, hr_handle.req_index,
					     thread_index);
}

static transport_connection_t *
http_transport_get_connection (u32 rh, clib_thread_index_t thread_index)
{
  http_req_handle_t hr_handle;

  hr_handle.as_u32 = rh;
  return http_vfts[hr_handle.version].req_get_connection (hr_handle.req_index,
							  thread_index);
}

static transport_connection_t *
http_transport_get_listener (u32 listener_index)
{
  http_ctx_t *lhc = http_listener_get (listener_index);
  return &lhc->connection;
}

static int
http_app_tx_callback (void *session, transport_send_params_t *sp)
{
  session_t *as = (session_t *) session;
  u32 max_burst_sz, sent, hc_index;
  http_ctx_t *hc, *req;
  http_req_handle_t hr_handle;
  clib_thread_index_t thread_index = as->thread_index;
  hr_handle.as_u32 = as->connection_index;

  req = http_ctx_get_w_thread (hr_handle.req_index, thread_index);
  hc_index = req->hr_hc_index;
  HTTP_DBG_IO ("transport=%U req=%U", HTTP_CTX_INDEX_FMT_ARGS (thread_index, hc_index),
	       HTTP_REQ_FMT_ARGS (req));

  ASSERT (http_hc_is_valid (hc_index, thread_index));
  hc = http_ctx_get_w_thread (hc_index, thread_index);

  if (hc->state == HTTP_CONN_STATE_CLOSED)
    {
      HTTP_DBG_IO ("conn closed");
      http_io_as_drain_all (req);
      return 0;
    }

  max_burst_sz = sp->max_burst_size * TRANSPORT_PACER_MIN_MSS;
  sp->max_burst_size = max_burst_sz;

  bool held_pointer = req->req_flags & HTTP_REQ_F_TX_PTR_WAIT_CONTINUE;
  if (PREDICT_FALSE (held_pointer))
    {
      if (!(sp->flags & TRANSPORT_SND_F_FLUSH))
	{
	  /* Exclude the held pointer from session rescheduling. */
	  sp->tx_offset = sizeof (uword);
	  goto check_close;
	}
      req->req_flags &= ~HTTP_REQ_F_TX_PTR_WAIT_CONTINUE;
    }

  u32 queued_bytes = svm_fifo_max_dequeue_cons (as->tx_fifo);
  if (PREDICT_TRUE (queued_bytes))
    {
      /* A flush can arrive while the previous upload still occupies the FIFO head. */
      if (PREDICT_FALSE ((sp->flags & TRANSPORT_SND_F_FLUSH) && !held_pointer &&
			 req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD &&
			 http_req_has_queued_request (req, queued_bytes)))
	req->req_flags |= HTTP_REQ_F_TX_FLUSH_PENDING;
      http_vfts[hc->version].app_tx_callback (hc, hr_handle.req_index, sp);
    }
  else
    HTTP_DBG_IO ("ignoring tx callback with empty app fifo");

check_close:
  if (hc->state == HTTP_CONN_STATE_APP_CLOSED || hc->state == HTTP_CONN_STATE_APP_SHUTDOWN)
    http_vfts[hc->version].app_close_callback (hc, hr_handle.req_index, thread_index,
					       hc->state == HTTP_CONN_STATE_APP_SHUTDOWN);

  sent = max_burst_sz - sp->max_burst_size;

  return sent > 0 ? clib_max (sent / TRANSPORT_PACER_MIN_MSS, 1) : 0;
}

static int
http_app_rx_evt_cb (transport_connection_t *tc)
{
  http_ctx_t *req = (http_ctx_t *) tc;
  http_ctx_t *hc;
  http_req_handle_t hr_handle;
  u32 hc_index = req->hr_hc_index;
  clib_thread_index_t thread_index = req->c_thread_index;

  HTTP_DBG_IO ("transport=%U req=%U", HTTP_CTX_INDEX_FMT_ARGS (thread_index, hc_index),
	       HTTP_REQ_FMT_ARGS (req));

  hr_handle.as_u32 = req->hr_req_handle;
  ASSERT (http_hc_is_valid (hc_index, thread_index));
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  http_vfts[hr_handle.version].app_rx_evt_callback (hc, hr_handle.req_index, thread_index);
  /* Stream reuse can grow the HTTP context pool. */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  if (hc->state == HTTP_CONN_STATE_TRANSPORT_CLOSED)
    {
      if (http_ctx_is_stream (hc))
	http_vfts[hc->version].transport_stream_close_callback (hc);
      else
	http_vfts[hc->version].transport_close_callback (hc, false);
    }

  return 0;
}

static void
http_transport_get_endpoint (u32 rh, clib_thread_index_t thread_index,
			     transport_endpoint_t *tep_rmt,
			     transport_endpoint_t *tep_lcl)
{
  http_ctx_t *hc;
  session_t *ts;
  u32 hc_index;
  http_req_handle_t hr_handle;

  hr_handle.as_u32 = rh;
  hc_index = http_hc_index_get_by_req_index (hr_handle.req_index, thread_index);
  hc = http_ctx_get_w_thread (hc_index, thread_index);

  ts = session_get_from_handle (hc->hc_tc_session_handle);
  session_get_endpoint (ts, tep_rmt, tep_lcl);
}

static transport_connection_t *
http_transport_get_ho (u32 ho_hc_index)
{
  http_ctx_t *ho_hc;

  HTTP_DBG_LIFECYCLE ("half_open=%U",
		      HTTP_CTX_INDEX_FMT_ARGS (transport_cl_thread (), ho_hc_index));
  ho_hc = http_ho_conn_get (ho_hc_index);
  return &ho_hc->connection;
}

static void
http_transport_cleanup_ho (u32 ho_hc_index)
{
  http_ctx_t *ho_hc;
  session_t *ts;

  HTTP_DBG_LIFECYCLE ("half_open=%U",
		      HTTP_CTX_INDEX_FMT_ARGS (transport_cl_thread (), ho_hc_index));
  ho_hc = http_ho_conn_get (ho_hc_index);
  if (ho_hc->hc_tc_session_handle == SESSION_INVALID_HANDLE)
    {
      HTTP_DBG_LIFECYCLE ("already pending cleanup");
      ho_hc->flags |= HTTP_CONN_F_NO_APP_SESSION;
      return;
    }
  /* If the transport is still connecting, force cleanup now. Otherwise, its connect and half-open
   * cleanup notifications are pending, so set no app session and let them clean up */
  ts = session_get_from_handle (ho_hc->hc_tc_session_handle);
  if (ts->session_state < SESSION_STATE_TRANSPORT_CLOSED)
    {
      session_cleanup_half_open (ho_hc->hc_tc_session_handle);
      http_ctx_free (ho_hc);
    }
  else
    ho_hc->flags |= HTTP_CONN_F_NO_APP_SESSION;
}

static int
http_session_attribute (u32 rh, clib_thread_index_t thread_index, u8 is_get,
			transport_endpt_attr_t *attr)
{
  http_req_handle_t hr_handle = { .as_u32 = rh };
  u32 hc_index = http_hc_index_get_by_req_index (hr_handle.req_index, thread_index);
  http_ctx_t *hc = http_ctx_get_w_thread (hc_index, thread_index);
  session_t *ts;

  if (!is_get)
    return -1;

  switch (attr->type)
    {
    case TRANSPORT_ENDPT_ATTR_TLS_PEER_CERT:
    case TRANSPORT_ENDPT_ATTR_TLS_SERVER_NAME:
      if (hc->hc_tc_session_handle == SESSION_INVALID_HANDLE)
	return -1;
      ts = session_get_from_handle (hc->hc_tc_session_handle);
      if (session_transport_attribute (ts, 1 /* is_get */, attr) < 0)
	return -1;
      break;
    case TRANSPORT_ENDPT_ATTR_NEXT_TRANSPORT:
      /* Assume that if tc session handle is not set, it's a quic session */
      attr->next_transport = hc->hc_tc_session_handle != SESSION_INVALID_HANDLE ?
			       hc->hc_tc_session_handle :
			       hc->hc_tl_handle_quic;
      break;
    default:
      return -1;
    }
  return 0;
}

static const transport_proto_vft_t http_proto = {
  .enable = http_transport_enable,
  .connect = http_transport_connect,
  .connect_stream = http_transport_connect_stream,
  .start_listen = http_start_listen,
  .stop_listen = http_stop_listen,
  .half_close = http_transport_shutdown,
  .close = http_transport_close,
  .reset = http_transport_reset,
  .cleanup_ho = http_transport_cleanup_ho,
  .custom_tx = http_app_tx_callback,
  .app_rx_evt = http_app_rx_evt_cb,
  .get_connection = http_transport_get_connection,
  .get_listener = http_transport_get_listener,
  .get_half_open = http_transport_get_ho,
  .get_transport_endpoint = http_transport_get_endpoint,
  .attribute = http_session_attribute,
  .format_connection = format_http_transport_connection,
  .format_listener = format_http_transport_listener,
  .format_half_open = format_http_transport_half_open,
  .transport_options = {
    .name = "http",
    .short_name = "H",
    .tx_type = TRANSPORT_TX_INTERNAL,
    .service_type = TRANSPORT_SERVICE_VC,
  },
};

static clib_error_t *
http_transport_init (vlib_main_t *vm)
{
  http_main_t *hm = &http_main;
  int i;

  transport_register_protocol (TRANSPORT_PROTO_HTTP, &http_proto,
			       FIB_PROTOCOL_IP4, ~0);
  transport_register_protocol (TRANSPORT_PROTO_HTTP, &http_proto,
			       FIB_PROTOCOL_IP6, ~0);

  /* Default values, configurable via startup conf */
  hm->add_seg_size = 256 << 20;
  hm->first_seg_size = 32 << 20;
  hm->fifo_size = 512 << 10;
  hm->access_log_backlog_limit = 1024;

  /* Setup u16 to http_status_code_t map */
  /* Unrecognized status code is equivalent to the x00 status */
  vec_validate (hm->sc_by_u16, 599);
  for (i = 100; i < 200; i++)
    hm->sc_by_u16[i] = HTTP_STATUS_CONTINUE;
  for (i = 200; i < 300; i++)
    hm->sc_by_u16[i] = HTTP_STATUS_OK;
  for (i = 300; i < 400; i++)
    hm->sc_by_u16[i] = HTTP_STATUS_MULTIPLE_CHOICES;
  for (i = 400; i < 500; i++)
    hm->sc_by_u16[i] = HTTP_STATUS_BAD_REQUEST;
  for (i = 500; i < 600; i++)
    hm->sc_by_u16[i] = HTTP_STATUS_INTERNAL_ERROR;

    /* Registered status codes */
#define _(c, s, str) hm->sc_by_u16[c] = HTTP_STATUS_##s;
  foreach_http_status_code
#undef _

    return 0;
}

VLIB_INIT_FUNCTION (http_transport_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Hypertext Transfer Protocol (HTTP)",
  .default_disabled = 0,
};
