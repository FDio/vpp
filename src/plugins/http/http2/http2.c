/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <vppinfra/ring.h>
#include <http/http2/http2_inlines.h>
#include <http/http2/hpack.h>
#include <http/http2/hpack_inlines.h>
#include <http/http2/frame.h>
#include <http/http_timer.h>

#define HTTP2_MAX_HEADER_TABLE_SIZE (64 << 10)
#define HTTP2_PENDING_STREAM_TAG    0x80000000u
#define HTTP2_MAX_STREAM_ID	    (HTTP2_PENDING_STREAM_TAG - 1)

#define HTTP2_INITIAL_WIN_SIZE 65535
/* connection-level flow control window kind of mirrors TCP flow control */
/* TODO: configurable? */
#define HTTP2_CONNECTION_WINDOW_SIZE (10 << 20)

typedef enum
{
  HTTP2_SCHED_WEIGHT_DATA_PTR = 1,
  HTTP2_SCHED_WEIGHT_HEADERS_CONTINUATION = 1,
  HTTP2_SCHED_WEIGHT_DATA_INLINE = 2,
  HTTP2_SCHED_WEIGHT_HEADERS_PTR = 3,
  HTTP2_SCHED_WEIGHT_HEADERS_INLINE = 4,
} http2_sched_weight_t;

#define HTTP2_SCHED_MAX_EMISSIONS 32
#define HTTP2_SCHED_MAX_CTRL_MSGS 32

static http_token_t http2_ext_connect_proto[] = { { http_token_lit ("bug") },
#define _(sym, str) { http_token_lit (str) },
						  foreach_http_upgrade_proto
#undef _
};

typedef void (*http2_rx_expect_cb) (http_ctx_t *hc);

void http2_update_time_callback (f64 now, u8 thread_index);
int http2_sched_dispatch_postponed_headers (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions,
					    clib_llist_index_t *next_ri);

always_inline void
http2_send_client_preface (http_ctx_t *hc)
{
  u8 *p;
  http2_settings_entry_t *setting, *settings_list = 0;

  vec_reset_length (http_tx_buf (hc));
  vec_add2 (http_tx_buf (hc), p, http2_conn_preface.len);
  clib_memcpy_fast (p, http2_conn_preface.base, http2_conn_preface.len);

#define _(v, label, member, min, max, default_value, err_code, server, client)                     \
  if (hc->settings.member != (default_value) && (client))                                          \
    {                                                                                              \
      vec_add2 (settings_list, setting, 1);                                                        \
      setting->identifier = HTTP2_SETTINGS_##label;                                                \
      setting->value = hc->settings.member;                                                        \
    }
  foreach_http2_settings
#undef _

    http2_frame_write_settings (settings_list, &http_tx_buf (hc));
  /* this should not fail, it's fresh fifo with 4kB chunk */
  http_io_ts_write (hc, http_tx_buf (hc), vec_len (http_tx_buf (hc)), 0, 0);
  http_io_ts_after_write (hc, 1);
  vec_free (settings_list);
}

static void
http2_init_hpack_decoder (http_ctx_t *hc)
{
  hpack_dynamic_table_t *table = &hc->decoder_dynamic_table;

  /* Reserve entries for the configured maximum. The table starts at the
   * protocol default until the peer sends a size update. */
  hpack_dynamic_table_init (table, hc->settings.header_table_size);
  table->size = HPACK_DEFAULT_HEADER_TABLE_SIZE;
  if (!(hc->flags & HTTP_CONN_F_H2_SETTINGS_ACKED))
    table->max_size = HPACK_DEFAULT_HEADER_TABLE_SIZE;
}

static_always_inline void
http2_conn_init (http_ctx_t *hc, u8 is_client)
{
  http_main_t *hm = &http_main;
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http_ctx_t *new_head, *old_head;
  u32 new_head_index, old_head_index, cnt, hc_index;
  clib_thread_index_t thread_index;

  hc->peer_settings = http2_default_conn_settings;
  hc->peer_window = HTTP2_INITIAL_WIN_SIZE;
  hc->our_window = HTTP2_INITIAL_WIN_SIZE;
  hc->settings = hm->h2_settings;
  /* adjust settings according to app rx_fifo size */
  hc->settings.max_header_list_size =
    clib_min (hc->settings.max_header_list_size, (hc->hc_app_rx_fifo_size >> 1));
  u32 msg_space = (1 + is_client) * sizeof (http_msg_t);
  hc->settings.initial_window_size =
    clib_min (hc->settings.initial_window_size,
	      (hc->hc_app_rx_fifo_size - hc->settings.max_header_list_size - msg_space));
  hc->req_by_stream_id = hash_create (0, sizeof (uword));
  hc->hc_parent_req_index = SESSION_INVALID_INDEX;
  hc_index = hc->hc_hc_index;
  thread_index = hc->c_thread_index;
  new_head_index = http_ctx_alloc_w_thread (thread_index);
  old_head_index = http_ctx_alloc_w_thread (thread_index);
  new_head = http_ctx_get_w_thread (new_head_index, thread_index);
  old_head = http_ctx_get_w_thread (old_head_index, thread_index);
  /* pool grow, regrab connection */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  clib_llist_anchor_init (wrk->ctx_pool, stream_sched_list, new_head);
  hc->new_tx_streams = (clib_llist_index_t) (new_head_index);
  clib_llist_anchor_init (wrk->ctx_pool, stream_sched_list, old_head);
  hc->old_tx_streams = (clib_llist_index_t) (old_head_index);
  hc->sched_list.next = CLIB_LLIST_INVALID_INDEX;
  hc->sched_list.prev = CLIB_LLIST_INVALID_INDEX;
  hc->pending_ctrl_frames = clib_llist_make_head (wrk->ctrl_msg_pool, sched_list);
  cnt = wrk->h2_n_sessions++;
  /* (re)start stream tx scheduler if this is first connection */
  if (cnt == 0)
    session_register_update_time_fn_w_thread (http2_update_time_callback, 1, thread_index);
  if (is_client)
    {
      http2_send_client_preface (hc);
      hc->rx_expect = HTTP2_RX_EXPECT_PEER_SETTINGS;
    }
  else
    hc->rx_expect = HTTP2_RX_EXPECT_CLIENT_PREFACE;
}

static_always_inline u64
http2_end_stream_key (const http_ctx_t *hc, u32 stream_id)
{
  return ((u64) hc->hc_hc_index << 32) | stream_id;
}

static_always_inline void
http2_ctrl_msg_free (http_worker_t *wrk, const http_ctx_t *hc, http_ctrl_msg_t *msg)
{
  if (msg->msg_type == HTTP_CTRL_MSG_END_STREAM)
    hash_unset (wrk->h2_pending_end_streams, http2_end_stream_key (hc, msg->stream_id));
  clib_llist_remove (wrk->ctrl_msg_pool, sched_list, msg);
  clib_llist_put (wrk->ctrl_msg_pool, msg);
}

static_always_inline void
http2_cancel_end_stream (http_worker_t *wrk, const http_ctx_t *hc, u32 stream_id)
{
  uword *fin = hash_get (wrk->h2_pending_end_streams, http2_end_stream_key (hc, stream_id));

  if (fin)
    http2_ctrl_msg_free (wrk, hc, clib_llist_elt (wrk->ctrl_msg_pool, *fin));
}

static inline void
http2_conn_destroy (http_ctx_t *hc)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u32 cnt;
  http_ctrl_msg_t *ctrl_he, *ctrl_e;

  ASSERT (hc->hc_parent_req_index == SESSION_INVALID_INDEX);
  ASSERT (!clib_llist_elt_is_linked (hc, sched_list));
  ASSERT (hc->req_num == 0);
  http_ctx_free_w_index (hc->new_tx_streams, hc->c_thread_index);
  http_ctx_free_w_index (hc->old_tx_streams, hc->c_thread_index);
  ctrl_he = clib_llist_elt (wrk->ctrl_msg_pool, hc->pending_ctrl_frames);
  clib_llist_foreach_safe (wrk->ctrl_msg_pool, sched_list, ctrl_he, ctrl_e,
			   ({ http2_ctrl_msg_free (wrk, hc, ctrl_e); }));
  clib_llist_put (wrk->ctrl_msg_pool, ctrl_he);
  hash_free (hc->req_by_stream_id);
  vec_free (hc->unparsed_headers);
  vec_free (hc->unsent_headers);
  if (hc->flags & HTTP_CONN_F_HAS_REQUEST)
    hpack_dynamic_table_free (&hc->decoder_dynamic_table);
  cnt = wrk->h2_n_sessions--;
  ASSERT (cnt > 0);
  /* stop stream tx scheduler if this was last active connection so we are not
   * running empty */
  if (cnt == 1)
    {
      ASSERT (!hash_elts (wrk->h2_pending_end_streams));
      hash_free (wrk->h2_pending_end_streams);
      session_register_update_time_fn_w_thread (http2_update_time_callback, 0, hc->c_thread_index);
    }
}

static inline http_ctx_t *
http2_conn_alloc_req (u32 hc_index, clib_thread_index_t thread_index, u8 is_parent)
{
  http_ctx_t *req, *hc;
  u32 req_index;
  http_req_handle_t hr_handle;

  req_index = http_ctx_alloc_w_thread (thread_index);
  req = http_ctx_get_w_thread (req_index, thread_index);
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  req->c_s_index = SESSION_INVALID_INDEX;
  hr_handle.version = HTTP_VERSION_2;
  hr_handle.req_index = req_index;
  req->hr_req_handle = hr_handle.as_u32;
  req->hr_hc_index = hc->hc_hc_index;
  req->c_thread_index = hc->c_thread_index;
  req->c_flags |= TRANSPORT_CONNECTION_F_NO_LOOKUP;
  req->stream_state = HTTP2_STREAM_STATE_IDLE;
  req->stream_sched_list.next = CLIB_LLIST_INVALID_INDEX;
  req->stream_sched_list.prev = CLIB_LLIST_INVALID_INDEX;
  HTTP_DBG_LIFECYCLE ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (hc),
		      HTTP_CTX_INDEX_FMT_ARGS (hc->c_thread_index, req_index));
  req->peer_stream_window = hc->peer_settings.initial_window_size;
  req->our_stream_window = hc->settings.initial_window_size;
  if (!(is_parent && hc->flags & HTTP_CONN_F_IS_SERVER))
    {
      hc->req_num++;
      http_stream_stat_inc (hc->c_thread_index, HTTP_VERSION_2,
			    HTTP_STREAM_STAT_APP_STREAMS_OPENED);
    }
  if (is_parent)
    {
      HTTP_DBG_LIFECYCLE ("is parent");
      ASSERT (hc->hc_parent_req_index == SESSION_INVALID_INDEX);
      req->req_flags |= HTTP_REQ_F_IS_PARENT;
      hc->hc_parent_req_index = req_index;
    }
  return req;
}

static_always_inline u32
http2_req_table_key (const http_ctx_t *req)
{
  if (req->stream_id)
    return req->stream_id;

  /* The frame parser masks this bit, so a wire ID cannot match an idle key. */
  http_req_handle_t handle = { .as_u32 = req->hr_req_handle };
  return clib_host_to_net_u32 (HTTP2_PENDING_STREAM_TAG | handle.req_index);
}

static_always_inline bool
http2_conn_maybe_retire (http_ctx_t *hc)
{
  http_ctx_t *req;
  u32 stream_id, req_index;

  /* END_STREAM can close a stream before its response headers are complete. */
  if (PREDICT_TRUE (hc->last_opened_stream_id != HTTP2_MAX_STREAM_ID) ||
      hc->state == HTTP_CONN_STATE_CLOSED || (hc->flags & HTTP_CONN_F_IS_SERVER) ||
      hc->rx_expect == HTTP2_RX_EXPECT_CONTINUATION)
    return false;

  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http_ctrl_msg_t *ctrl_head = clib_llist_elt (wrk->ctrl_msg_pool, hc->pending_ctrl_frames);
  if (hc->state != HTTP_CONN_STATE_TRANSPORT_CLOSED &&
      (hc->tx_continuation_stream_id ||
       !clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list, ctrl_head)))
    return false;

  hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
		  req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
		  /* A queued request already owns a wire ID while still idle. */
		  if (req->stream_id && ((req->stream_state != HTTP2_STREAM_STATE_IDLE &&
					  req->stream_state != HTTP2_STREAM_STATE_CLOSED) ||
					 clib_llist_elt_is_linked (req, stream_sched_list)))
		    return false;
		}));

  hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
		  req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
		  if (req->c_s_index != SESSION_INVALID_INDEX)
		    session_transport_closing_notify (&req->connection);
		}));
  if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
    {
      req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
      /* A parent used only to open child streams has no entry in the hash. */
      if (!req->stream_id && req->c_s_index != SESSION_INVALID_INDEX)
	session_transport_closing_notify (&req->connection);
    }
  if (clib_llist_elt_is_linked (hc, sched_list))
    clib_llist_remove (wrk->ctx_pool, sched_list, hc);
  http_disconnect_transport (hc);
  return true;
}

static_always_inline void
http2_req_set_stream_id (http_ctx_t *req, http_ctx_t *hc, u32 stream_id, u8 unset_old)
{
  HTTP_DBG_LIFECYCLE ("transport=%U req=%U stream_id=%u", HTTP_CTX_FMT_ARGS (hc),
		      HTTP_REQ_FMT_ARGS (req), clib_net_to_host_u32 (stream_id));
  if (unset_old && (req->stream_id || !(req->req_flags & HTTP_REQ_F_IS_PARENT)))
    hash_unset (hc->req_by_stream_id, http2_req_table_key (req));
  req->stream_id = stream_id;
  hash_set (hc->req_by_stream_id, stream_id, ((http_req_handle_t) req->hr_req_handle).req_index);
}

static inline void
http2_req_unlink_tx (http_ctx_t *hc, http_ctx_t *req, http_worker_t *wrk)
{
  if (clib_llist_elt_is_linked (req, stream_sched_list))
    clib_llist_remove (wrk->ctx_pool, stream_sched_list, req);
  req->req_flags &= ~HTTP_REQ_F_TX_WINDOW_BLOCKED;
  /* Only discard the block if no HEADERS frame has been sent. */
  if (req->dispatch_headers_cb == http2_sched_dispatch_postponed_headers)
    vec_free (hc->unsent_headers);
  req->dispatch_headers_cb = 0;
}

static inline void
http2_conn_free_req (http_ctx_t *hc, http_ctx_t *req, clib_thread_index_t thread_index)
{
  http_worker_t *wrk = http_worker_get (thread_index);

  if (PREDICT_FALSE (req->req_flags & HTTP_REQ_F_H2_TUNNEL_CLOSE_PENDING))
    http2_cancel_end_stream (wrk, hc, req->stream_id);
  if (PREDICT_FALSE (req->access_log != 0))
    http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
  http_body_abort (hc, req);
  HTTP_DBG_LIFECYCLE ("transport=%U req=%U stream_id=%u", HTTP_CTX_FMT_ARGS (hc),
		      HTTP_REQ_FMT_ARGS (req), clib_net_to_host_u32 (req->stream_id));
  http2_req_unlink_tx (hc, req, wrk);
  if (req->stream_id || !(req->req_flags & HTTP_REQ_F_IS_PARENT))
    hash_unset (hc->req_by_stream_id, http2_req_table_key (req));
  if (req->req_flags & HTTP_REQ_F_IS_PARENT)
    hc->hc_parent_req_index = SESSION_INVALID_INDEX;
  if (!(hc->flags & HTTP_CONN_F_IS_SERVER && req->req_flags & HTTP_REQ_F_IS_PARENT))
    {
      hc->req_num--;
      http_stream_stat_inc (thread_index, HTTP_VERSION_2, HTTP_STREAM_STAT_APP_STREAMS_CLOSED);
    }
  /* keep the transport valid until queued app notifications are handled */
  if (req->c_s_index != SESSION_INVALID_INDEX)
    session_transport_delete_request (&req->connection, http_req_free);
  else
    http_req_free (&req->connection);
}

static void
http2_conn_abort_access_logs (http_ctx_t *hc)
{
  u32 stream_id, req_index;

  /* The first access record assigns the connection its log ID. */
  if (!hc->access_log_connection_id)
    return;

  hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
		  http_ctx_t *req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
		  http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
		}));
}

always_inline void
http2_conn_schedule (http_ctx_t *hc, clib_thread_index_t thread_index)
{
  http2_conn_schedule_w_worker (http_worker_get (thread_index), hc);
}

always_inline void
http2_schedule_rst_stream (http_ctx_t *hc, u32 stream_id, http2_error_t error)
{
  http_ctrl_msg_t *ctrl_msg = http_conn_alloc_ctrl_msg (hc);
  ctrl_msg->msg_type = HTTP_CTRL_MSG_RST_STREAM;
  ctrl_msg->stream_id = stream_id;
  ctrl_msg->error = error;
  http2_conn_schedule (hc, hc->c_thread_index);
}

static_always_inline void
http2_schedule_protocol_rst_stream (http_ctx_t *hc, u32 stream_id, http2_error_t error)
{
  http_error_stat_inc (hc->c_thread_index, HTTP_VERSION_2, HTTP_ERROR_STAT_STREAM_PROTOCOL);
  http_stream_stat_inc (hc->c_thread_index, HTTP_VERSION_2,
			HTTP_STREAM_STAT_STREAM_RESET_BY_PROTOCOL);
  http2_schedule_rst_stream (hc, stream_id, error);
}

static inline void
http2_finish_upload_abort (http_ctx_t *hc, http_ctx_t *req)
{
  if (req->req_flags & HTTP_REQ_F_TX_ABORT_PENDING)
    {
      http2_schedule_rst_stream (hc, req->stream_id, HTTP2_ERROR_CANCEL);
      req->req_flags &= ~HTTP_REQ_F_TX_ABORT_PENDING;
    }
}

static inline void
http2_conn_reset_req (http_ctx_t *hc, http_ctx_t *req, clib_thread_index_t thread_index)
{
  http_worker_t *wrk = http_worker_get (thread_index);
  http_body_abort (hc, req);
  http2_finish_upload_abort (hc, req);
  /* Pointer-backed uploads have no producer left after cancellation. */
  if (req->tx_buf.type == HTTP_BUFFER_PTR)
    req->req_flags &= ~HTTP_REQ_F_TX_CANCELLED;
  req->req_flags &=
    ~(HTTP_REQ_F_TX_EXPECT_CONTINUE | HTTP_REQ_F_RX_EXPECT_CONTINUE |
      HTTP_REQ_F_RX_CONTINUE_PENDING | HTTP_REQ_F_RX_CONTINUE_REPORTED |
      HTTP_REQ_F_RX_BODY_ABORTED | HTTP_REQ_F_TX_BODY_STARTED | HTTP_REQ_F_TX_PTR_WAIT_CONTINUE);

  http2_req_unlink_tx (hc, req, wrk);
  http_buffer_free (&req->tx_buf);
  req->req_flags &= ~HTTP_REQ_F_PEER_CLOSED;
  req->req_flags &= ~(HTTP_REQ_F_NEED_WINDOW_UPDATE | HTTP_REQ_F_AS_RX_FIFO_BLOCKED);
  req->req_flags &= ~HTTP_REQ_F_PENDING_SND_WIN_UPDATE;
  req->req_flags &= ~(HTTP_REQ_F_RX_STREAMING | HTTP_REQ_F_RX_EOF | HTTP_REQ_F_RX_HEADERS_RECEIVED |
		      HTTP_REQ_F_RX_TRAILERS);
  req->req_flags &= ~(HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_EOF);
  req->stream_state = HTTP2_STREAM_STATE_IDLE;
  req->peer_stream_window = hc->peer_settings.initial_window_size;
  req->our_stream_window = hc->settings.initial_window_size;
}

http_ctx_t *
http2_conn_get_req (http_ctx_t *hc, u32 stream_id)
{
  uword *p;

  p = hash_get (hc->req_by_stream_id, stream_id);
  if (p)
    {
      return http_ctx_get_w_thread (p[0], hc->c_thread_index);
    }
  else
    {
      HTTP_DBG_DETAIL ("transport=%U stream_id=%u not found", HTTP_CTX_FMT_ARGS (hc),
		       clib_net_to_host_u32 (stream_id));
      return 0;
    }
}

always_inline u32
http2_conn_get_next_stream_id (http_ctx_t *hc)
{
  if (hc->last_opened_stream_id)
    hc->last_opened_stream_id += 2;
  else
    hc->last_opened_stream_id = 1;
  return clib_host_to_net_u32 (hc->last_opened_stream_id);
}

static_always_inline bool
http2_transport_tx_closed (const http_ctx_t *hc)
{
  /* A peer FIN leaves the session TRANSPORT_CLOSING and TX can still run. */
  const session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  return ts->session_state >= SESSION_STATE_TRANSPORT_CLOSED;
}

always_inline void
http2_schedule_end_stream (http_ctx_t *hc, u32 stream_id)
{
  if (http2_transport_tx_closed (hc))
    return;

  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u64 key = http2_end_stream_key (hc, stream_id);
  ASSERT (!hash_get (wrk->h2_pending_end_streams, key));
  if (!wrk->h2_pending_end_streams)
    {
      wrk->h2_pending_end_streams = hash_create (0, sizeof (uword));
      /* A peer reset must be able to delete an entry without rehashing. */
      hash_header (wrk->h2_pending_end_streams)->flags |= HASH_FLAG_NO_AUTO_SHRINK;
    }
  http_ctrl_msg_t *ctrl_msg = http_conn_alloc_ctrl_msg (hc);
  ctrl_msg->msg_type = HTTP_CTRL_MSG_END_STREAM;
  ctrl_msg->stream_id = stream_id;
  hash_set (wrk->h2_pending_end_streams, key, ctrl_msg - wrk->ctrl_msg_pool);
  http2_conn_schedule_w_worker (wrk, hc);
}

always_inline void
http2_queue_win_update (http_ctx_t *hc, u32 stream_id)
{
  ASSERT (hc->c_thread_index == vlib_get_thread_index ());
  http_ctrl_msg_t *ctrl_msg = http_conn_alloc_ctrl_msg (hc);
  ctrl_msg->msg_type = HTTP_CTRL_MSG_WIN_UPDATE;
  ctrl_msg->stream_id = stream_id;
  http2_conn_schedule (hc, hc->c_thread_index);
}

static_always_inline void
http2_req_schedule_win_update (http_ctx_t *hc, http_ctx_t *req)
{
  if (req->req_flags & (HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_PENDING_SND_WIN_UPDATE))
    return;
  req->req_flags |= HTTP_REQ_F_PENDING_SND_WIN_UPDATE;
  http2_queue_win_update (hc, req->stream_id);
}

static_always_inline bool
http2_req_can_stage_tunnel_rx (const http_ctx_t *req)
{
  return (req->req_flags & HTTP_REQ_F_IS_TUNNEL) &&
	 (http_req_is_tcp_connect (req) ||
	  http_req_state_is_udp_tunnel (req->app_reply_next_state));
}

static_always_inline bool
http2_req_is_pending_tunnel (const http_ctx_t *req)
{
  return req->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY && http2_req_can_stage_tunnel_rx (req);
}

static_always_inline void
http2_req_wait_app_reply (http_ctx_t *req)
{
  /* The capsule parser reuses storage for the request body and headers. */
  if (http_req_state_is_udp_tunnel (req->app_reply_next_state))
    req->capsule_rx = (http_capsule_rx_ctx_t) {};
  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_REPLY);
}

static_always_inline bool
http2_req_uses_tunnel_rx_watermark (const http_ctx_t *hc, const http_ctx_t *req)
{
  return (hc->flags & HTTP_CONN_F_IS_SERVER) && hc->hc_listener_metadata &&
	 (hc->hc_listener_metadata->endpt_flags & HTTP_ENDPT_CFG_F_TCP_CONNECT_RX_WATERMARK) &&
	 http_req_is_tcp_tunnel (req);
}

static void
http2_req_check_tunnel_win_update (http_ctx_t *hc, http_ctx_t *req)
{
  if (req->stream_state == HTTP2_STREAM_STATE_CLOSED ||
      (req->req_flags & (HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_PENDING_SND_WIN_UPDATE)))
    return;

  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_t *fifo = as->rx_fifo;
  u32 remaining = req->our_stream_window;
  u32 space = svm_fifo_max_enqueue_prod (fifo);
  u32 credit = clib_min (space, (u32) HTTP2_WIN_SIZE_MAX);
  if (credit <= remaining)
    return;

  /* The peer may need more credit before the app can drain another batch.
   * When the FIFO is full, the existing dequeue notification retries this. */
  if (remaining)
    {
      u32 capacity = svm_fifo_size (fifo);
      u32 threshold = hc->hc_listener_metadata->tcp_connect_rx_deq_threshold;
      u32 low_credit = clib_min (16 << 10, capacity / 2);

      if (!threshold)
	threshold = clib_min (capacity / 8, 128 << 10);
      if (credit - remaining < threshold && (space != capacity || remaining > low_credit))
	return;
    }

  http2_req_schedule_win_update (hc, req);
}

static_always_inline void
http2_req_discard_tx_body (http_ctx_t *hc, http_ctx_t *req)
{
  http_body_finish (hc, req, HTTP_STAT_SENT, HTTP_BODY_STAT_ABORTED);
  http_buffer_free (&req->tx_buf);
  http_io_as_drain_all (req);
  req->req_flags &= ~(HTTP_REQ_F_NEED_WINDOW_UPDATE | HTTP_REQ_F_TX_PTR_WAIT_CONTINUE);
  req->req_flags |= HTTP_REQ_F_TX_EOF | HTTP_REQ_F_TX_CANCELLED;
}

static_always_inline void
http2_req_cancel_tx (http_ctx_t *hc, http_ctx_t *req)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);

  http2_req_unlink_tx (hc, req, wrk);
  http2_req_discard_tx_body (hc, req);
}

always_inline void
http2_schedule_ack_settings (http_ctx_t *hc)
{
  ASSERT (hc->c_thread_index == vlib_get_thread_index ());
  http_ctrl_msg_t *ctrl_msg = http_conn_alloc_ctrl_msg (hc);
  ctrl_msg->msg_type = HTTP_CTRL_MSG_ACK_SETTINGS;
  http2_conn_schedule (hc, hc->c_thread_index);
}

always_inline void
http2_schedule_ping_response (http_ctx_t *hc, u8 *payload)
{
  ASSERT (hc->c_thread_index == vlib_get_thread_index ());
  http_ctrl_msg_t *ctrl_msg = http_conn_alloc_ctrl_msg (hc);
  ctrl_msg->msg_type = HTTP_CTRL_MSG_PING_RESPONSE;
  clib_memcpy_fast (ctrl_msg->ping_payload, payload, HTTP2_PING_PAYLOAD_LEN);
  http2_conn_schedule (hc, hc->c_thread_index);
}

always_inline void
http2_req_schedule_data_tx (http_ctx_t *hc, http_ctx_t *req)
{
  http2_req_schedule_data_tx_w_worker (http_worker_get (hc->c_thread_index), hc, req);
}

static void
http2_client_setup_failed (http_ctx_t *hc, session_error_t error)
{
  http_ctx_t *ho_hc = http_ho_conn_get (hc->hc_ho_index);
  http_conn_flags_t ho_flags;
  app_worker_t *app_wrk;

  HTTP_DBG_LIFECYCLE ("setup failed before server SETTINGS: %U", format_session_error, error);
  hc->flags &= ~HTTP_CONN_F_EXPECT_SERVER_SETTINGS;
  http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_HTTP);
  ho_flags = __atomic_fetch_or (&ho_hc->flags, HTTP_CONN_F_HO_DONE, __ATOMIC_RELEASE);
  app_wrk = app_worker_get_if_valid (hc->hc_pa_wrk_index);
  if (app_wrk && !(ho_flags & HTTP_CONN_F_NO_APP_SESSION))
    app_worker_connect_notify (app_wrk, 0, error, hc->hc_pa_app_api_ctx);
}

/* send GOAWAY frame and close TCP connection */
static void
http2_connection_error (http_ctx_t *hc, http2_error_t error, transport_send_params_t *sp)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u32 req_index, stream_id;
  http_ctx_t *req;
  http_error_stat_t stat;

  HTTP_DBG_LIFECYCLE ("transport=%U last_stream_id=%u connection error %U", HTTP_CTX_FMT_ARGS (hc),
		      clib_net_to_host_u32 (hc->last_processed_stream_id), format_http2_error,
		      error);
  switch (error)
    {
    case HTTP2_ERROR_ENCODED_HEADER_LIMIT:
      error = HTTP2_ERROR_COMPRESSION_ERROR;
      stat = HTTP_ERROR_STAT_HEADER_LIMIT;
      break;
    case HTTP2_ERROR_DECODED_HEADER_LIMIT:
      error = HTTP2_ERROR_INTERNAL_ERROR;
      stat = HTTP_ERROR_STAT_HEADER_LIMIT;
      break;
    case HTTP2_ERROR_INTERNAL_ERROR:
      stat = HTTP_ERROR_STAT_LOCAL;
      break;
    default:
      stat = HTTP_ERROR_STAT_CONNECTION_PROTOCOL;
      break;
    }
  http_error_stat_inc (hc->c_thread_index, HTTP_VERSION_2, stat);
  http2_conn_abort_access_logs (hc);
  /* check if we have enough space in fifo, otherwise just reset connection */
  if (PREDICT_TRUE (
	!http_io_ts_provision_chunks (hc, false, HTTP2_FRAME_HEADER_SIZE + HTTP2_GOAWAY_MIN_SIZE)))
    {
      vec_reset_length (http_tx_buf (hc));
      http2_frame_write_goaway (error, hc->last_processed_stream_id, &http_tx_buf (hc));
      http_io_ts_write (hc, http_tx_buf (hc), vec_len (http_tx_buf (hc)), sp, 0);
      http2_goaway_stat_inc (hc->c_thread_index, HTTP_STAT_SENT, error);
      http_io_ts_after_write (hc, 1);
      http_shutdown_transport (hc);
    }
  else
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      hc->state = HTTP_CONN_STATE_CLOSED;
      session_reset (session_get_from_handle (hc->hc_tc_session_handle));
    }

  if (hc->flags & HTTP_CONN_F_IS_SERVER)
    {
      hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
		      req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
		      if (req->stream_state != HTTP2_STREAM_STATE_CLOSED)
			session_transport_reset_notify (&req->connection);
		      session_transport_closed_notify (&req->connection);
		    }));
      if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
	{
	  req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
	  session_transport_reset_notify (&req->connection);
	  session_transport_closed_notify (&req->connection);
	}
    }
  else
    {
      if (hc->flags & HTTP_CONN_F_EXPECT_SERVER_SETTINGS)
	http2_client_setup_failed (hc, SESSION_E_UNKNOWN);
      /* preceding RST_STREAM may already have removed parent request */
      else if (!(hc->flags & HTTP_CONN_F_NO_APP_SESSION) &&
	       hc->hc_parent_req_index != SESSION_INVALID_INDEX)
	{
	  req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
	  session_transport_reset_notify (&req->connection);
	  session_transport_closed_notify (&req->connection);
	}
      else
	{
	  http_disconnect_transport (hc);
	  return;
	}
    }
  if (clib_llist_elt_is_linked (hc, sched_list))
    clib_llist_remove (wrk->ctx_pool, sched_list, hc);
}

static void
http2_stream_reset (http_ctx_t *hc, http_ctx_t *req)
{
  req->stream_state = HTTP2_STREAM_STATE_CLOSED;

  if ((hc->flags & HTTP_CONN_F_IS_SERVER) && http_req_is_tcp_tunnel (req))
    {
      session_t *as = session_get (req->c_s_index, req->c_thread_index);

      if (!(as->flags & SESSION_F_APP_CLOSED))
	{
	  /* The application owns the queued tunnel bytes. The closed notification
	   * carries the error if a preceding END_STREAM already notified it. */
	  req->c_flags |= TRANSPORT_CONNECTION_F_ERROR;
	  session_transport_reset_notify (&req->connection);
	}
    }
  else if (!(req->req_flags & HTTP_REQ_F_APP_CLOSED))
    {
      http_io_as_drain_unread (req);
      session_transport_reset_notify (&req->connection);
    }
  session_transport_closed_notify (&req->connection);

  http2_conn_free_req (hc, req, hc->c_thread_index);
}

/* send RST_STREAM frame and notify app */
static void
http2_stream_error (http_ctx_t *hc, http_ctx_t *req, http2_error_t error)
{
  ASSERT (req->stream_state > HTTP2_STREAM_STATE_IDLE);
  /* CONNECT_ERROR here terminates a tunnel after app close. */
  if (error == HTTP2_ERROR_INTERNAL_ERROR || error == HTTP2_ERROR_CONNECT_ERROR)
    {
      if (error == HTTP2_ERROR_INTERNAL_ERROR)
	http_error_stat_inc (hc->c_thread_index, HTTP_VERSION_2, HTTP_ERROR_STAT_LOCAL);
      http2_schedule_rst_stream (hc, req->stream_id, error);
    }
  else
    http2_schedule_protocol_rst_stream (hc, req->stream_id, error);
  http2_stream_reset (hc, req);
}

static_always_inline bool
http2_req_body_received (const http_ctx_t *req)
{
  return req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA && !req->to_recv &&
	 !(req->req_flags & HTTP_REQ_F_RX_REPLY_PENDING);
}

always_inline void
http2_stream_close (http_ctx_t *req, http_ctx_t *hc)
{
  if (req->req_flags & HTTP_REQ_F_TX_ABORT_PENDING)
    http2_finish_upload_abort (hc, req);
  else if ((hc->flags & HTTP_CONN_F_IS_SERVER) &&
	   (req->req_flags &
	    (HTTP_REQ_F_RX_STREAMING | HTTP_REQ_F_TUNNEL_REJECTED | HTTP_REQ_F_RX_BODY_ABORTED)) &&
	   !(req->req_flags & HTTP_REQ_F_PEER_CLOSED) &&
	   req->stream_state != HTTP2_STREAM_STATE_CLOSED)
    http2_schedule_rst_stream (hc, req->stream_id, HTTP2_ERROR_NO_ERROR);
  else if (!(hc->flags & HTTP_CONN_F_IS_SERVER) && (req->req_flags & HTTP_REQ_F_APP_CLOSED) &&
	   !(req->req_flags & (HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_IS_PARENT)) &&
	   req->stream_state != HTTP2_STREAM_STATE_IDLE &&
	   req->stream_state != HTTP2_STREAM_STATE_CLOSED)
    http2_schedule_rst_stream (hc, req->stream_id, HTTP2_ERROR_CANCEL);
  req->stream_state = HTTP2_STREAM_STATE_CLOSED;
  if (req->req_flags & HTTP_REQ_F_APP_CLOSED)
    {
      HTTP_DBG_LIFECYCLE ("req=%U app already closed, confirm", HTTP_REQ_FMT_ARGS (req));
      session_transport_closed_notify (&req->connection);
    }
  else
    {
      HTTP_DBG_LIFECYCLE ("req=%U all done closing, notify app", HTTP_REQ_FMT_ARGS (req));
      session_transport_closing_notify (&req->connection);
    }

  http2_conn_free_req (hc, req, hc->c_thread_index);
}

always_inline bool
http2_ctrl_frame_fits (http_ctx_t *hc, u32 fifo_space, u32 frame_size)
{
  if (PREDICT_TRUE (fifo_space >= frame_size))
    return true;
  http_io_ts_note_fifo_blocked (hc);
  return false;
}

always_inline int
http2_try_send_rst_stream (http_ctx_t *hc, u32 error, u32 stream_id, u32 *fifo_space)
{
  if (!http2_ctrl_frame_fits (hc, *fifo_space, HTTP2_RST_STREAM_FRAME_SIZE))
    return 1;
  vec_reset_length (http_tx_buf (hc));
  http2_frame_write_rst_stream (error, stream_id, &http_tx_buf (hc));
  svm_fifo_seg_t segment = { http_tx_buf (hc), vec_len (http_tx_buf (hc)) };
  if (PREDICT_TRUE (http_io_ts_write_segs (hc, &segment, 1, 0, 1)))
    {
      *fifo_space -= HTTP2_RST_STREAM_FRAME_SIZE;
      http2_reset_stat_inc (hc->c_thread_index, HTTP_STAT_SENT, error);
      return 0;
    }
  HTTP_DBG_IO ("http_io_ts_write_segs failed");
  return 1;
}

always_inline int
http2_try_send_window_update (http_ctx_t *hc, u32 increment, u32 stream_id, u32 *fifo_space)
{
  if (!http2_ctrl_frame_fits (hc, *fifo_space, HTTP2_WINDOW_UPDATE_FRAME_SIZE))
    return 1;
  vec_reset_length (http_tx_buf (hc));
  http2_frame_write_window_update (increment, stream_id, &http_tx_buf (hc));
  svm_fifo_seg_t segment = { http_tx_buf (hc), vec_len (http_tx_buf (hc)) };
  if (PREDICT_TRUE (http_io_ts_write_segs (hc, &segment, 1, 0, 1)))
    {
      *fifo_space -= HTTP2_WINDOW_UPDATE_FRAME_SIZE;
      return 0;
    }
  HTTP_DBG_IO ("http_io_ts_write_segs failed");
  return 1;
}

always_inline int
http2_try_send_ack_settings (http_ctx_t *hc, u32 *fifo_space)
{
  if (!http2_ctrl_frame_fits (hc, *fifo_space, HTTP2_FRAME_HEADER_SIZE))
    return 1;
  vec_reset_length (http_tx_buf (hc));
  http2_frame_write_settings_ack (&http_tx_buf (hc));
  svm_fifo_seg_t segment = { http_tx_buf (hc), vec_len (http_tx_buf (hc)) };
  if (PREDICT_TRUE (http_io_ts_write_segs (hc, &segment, 1, 0, 1)))
    {
      *fifo_space -= HTTP2_FRAME_HEADER_SIZE;
      return 0;
    }
  HTTP_DBG_IO ("http_io_ts_write_segs failed");
  return 1;
}

always_inline int
http2_try_send_end_stream (http_ctx_t *hc, u32 stream_id, u32 *fifo_space)
{
  u8 fh[HTTP2_FRAME_HEADER_SIZE];
  if (!http2_ctrl_frame_fits (hc, *fifo_space, HTTP2_FRAME_HEADER_SIZE))
    return 1;
  http2_frame_write_data_header (0, stream_id, HTTP2_FRAME_FLAG_END_STREAM, fh);
  svm_fifo_seg_t segment = { fh, HTTP2_FRAME_HEADER_SIZE };
  if (PREDICT_TRUE (http_io_ts_write_segs (hc, &segment, 1, 0, 1)))
    {
      *fifo_space -= HTTP2_FRAME_HEADER_SIZE;
      return 0;
    }
  HTTP_DBG_IO ("http_io_ts_write_segs failed");
  return 1;
}

static_always_inline int
http2_try_send_ping_response (http_ctx_t *hc, u8 *payload, u32 *fifo_space)
{
  if (!http2_ctrl_frame_fits (hc, *fifo_space, HTTP2_PING_FRAME_SIZE))
    return 1;
  vec_reset_length (http_tx_buf (hc));
  http2_frame_write_ping (1, payload, &http_tx_buf (hc));
  svm_fifo_seg_t segment = { http_tx_buf (hc), vec_len (http_tx_buf (hc)) };
  if (PREDICT_TRUE (http_io_ts_write_segs (hc, &segment, 1, 0, 1)))
    {
      *fifo_space -= HTTP2_PING_FRAME_SIZE;
      return 0;
    }
  HTTP_DBG_IO ("http_io_ts_write_segs failed");
  return 1;
}

always_inline u32
http2_req_get_win_increment (http_ctx_t *req)
{
  u32 increment;

  /* Unpublished tunnel bytes occupy space that the FIFO does not count. */
  if (http2_req_is_pending_tunnel (req))
    return 0;

  u32 max_write = http_io_as_max_write (req);
  u8 is_udp_tunnel = http_req_state_is_udp_tunnel (req->req_state);

  if (is_udp_tunnel)
    {
      u32 capsule_credit = 0;
      if (req->capsule_rx.state == HTTP_CAPSULE_RX_PAYLOAD)
	{
	  u32 dgram_size = sizeof (session_dgram_hdr_t) + req->capsule_rx.payload_len;
	  if (max_write >= dgram_size)
	    {
	      /* Reserve the full FIFO record and grant credit for the remaining payload. */
	      max_write -= dgram_size;
	      capsule_credit = req->capsule_rx.value_left;
	    }
	}

      /* Leave room for datagram headers when decoding capsules into the FIFO. */
      max_write = (max_write >> 1) + capsule_credit;
      if (max_write <= req->our_stream_window)
	return 0;
    }
  max_write = clib_min (max_write, (u32) HTTP2_WIN_SIZE_MAX);
  ASSERT (max_write >= req->our_stream_window);
  increment = max_write - req->our_stream_window;
  HTTP_DBG_IO ("stream %u window increment %u", clib_net_to_host_u32 (req->stream_id), increment);
  return increment;
}

always_inline void
http2_send_server_preface (http_ctx_t *hc)
{
  http2_settings_entry_t *setting, *settings_list = 0;

#define _(v, label, member, min, max, default_value, err_code, server, client)                     \
  if (hc->settings.member != (default_value) && (server))                                          \
    {                                                                                              \
      vec_add2 (settings_list, setting, 1);                                                        \
      setting->identifier = HTTP2_SETTINGS_##label;                                                \
      setting->value = hc->settings.member;                                                        \
    }
  foreach_http2_settings
#undef _

    vec_reset_length (http_tx_buf (hc));
  http2_frame_write_settings (settings_list, &http_tx_buf (hc));
  /* this should not fail, it's fresh fifo with 4kB chunk */
  http_io_ts_write (hc, http_tx_buf (hc), vec_len (http_tx_buf (hc)), 0, 0);
  http_io_ts_after_write (hc, 1);
  vec_free (settings_list);
}

/***********************/
/* stream TX scheduler */
/***********************/

static_always_inline void
http2_req_tx_complete (http_ctx_t *req, http_ctx_t *hc)
{
  http_buffer_free (&req->tx_buf);
  req->req_flags &= ~HTTP_REQ_F_NEED_WINDOW_UPDATE;
  if (hc->flags & HTTP_CONN_F_IS_SERVER)
    {
      if (PREDICT_FALSE (req->access_log != 0))
	http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_COMPLETED);
      http2_stream_close (req, hc);
    }
  else if (req->req_flags & HTTP_REQ_F_APP_CLOSED)
    {
      u8 is_parent = req->req_flags & HTTP_REQ_F_IS_PARENT;
      http2_stream_close (req, hc);
      if (is_parent)
	http_shutdown_transport (hc);
    }
  else
    {
      req->stream_state = req->req_flags & HTTP_REQ_F_PEER_CLOSED ? HTTP2_STREAM_STATE_CLOSED :
								    HTTP2_STREAM_STATE_HALF_CLOSED;
      if (req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED)
	{
	  /* RX can finish before TX in a full-duplex exchange. */
	  if (req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD)
	    {
	      http2_conn_reset_req (hc, req, hc->c_thread_index);
	      if (transport_connection_is_descheduled (&req->connection))
		transport_connection_reschedule (&req->connection);
	    }
	}
      else
	http_req_state_change (req, HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY);
    }
}

static_always_inline int
http2_sched_dispatch_data_inline (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions, u8 is_streaming)
{
  u32 max_write, n_segs, n_read, n_written = 0;
  svm_fifo_seg_t segs[HTTP_BUFFER_MAX_SEGS + 1], *app_segs;
  http_buffer_t *hb = &req->tx_buf;
  u8 fh[HTTP2_FRAME_HEADER_SIZE];
  u8 finished = 0, flags = 0;

  ASSERT (http_buffer_bytes_left (hb) > 0);

  if (is_streaming && (req->req_flags & HTTP_REQ_F_TX_EOF) && !http_io_as_max_read (req))
    {
      if (http_io_ts_provision_chunks (hc, true, HTTP2_FRAME_HEADER_SIZE))
	{
	  http2_req_schedule_data_tx (hc, req);
	  return 1;
	}
      http2_frame_write_data_header (0, req->stream_id, HTTP2_FRAME_FLAG_END_STREAM, fh);
      http_io_ts_write (hc, fh, sizeof (fh), 0, 0);
      *n_emissions += HTTP2_SCHED_WEIGHT_DATA_INLINE;
      http_body_finish (hc, req, HTTP_STAT_SENT, HTTP_BODY_STAT_COMPLETED);
      http2_req_tx_complete (req, hc);
      return 0;
    }
  if (req->peer_stream_window <= 0)
    {
      http2_req_wait_for_stream_window (http_worker_get (hc->c_thread_index), req,
					http2_req_tx_stream_credit_needed (req) != 0);
      return 0;
    }

  max_write = http_io_ts_max_write (hc, 0);
  max_write -= HTTP2_FRAME_HEADER_SIZE;
  max_write = clib_min (max_write, (u32) req->peer_stream_window);
  max_write = clib_min (max_write, hc->peer_window);
  max_write = clib_min (max_write, hc->peer_settings.max_frame_size);

  n_read = http_buffer_get_segs (hb, max_write, &app_segs, &n_segs);
  if (n_read == 0)
    {
      HTTP_DBG_IO ("no data to deq");
      if (transport_connection_is_descheduled (&req->connection))
	transport_connection_reschedule (&req->connection);
      return 0;
    }

  /* make sure ts tx fifo can actually buffer frame */
  if (PREDICT_FALSE (http_io_ts_provision_chunks (hc, true, n_read + HTTP2_FRAME_HEADER_SIZE)))
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      http2_req_schedule_data_tx (hc, req);
      return 1;
    }

  *n_emissions += !is_streaming && hb->type == HTTP_BUFFER_PTR ? HTTP2_SCHED_WEIGHT_DATA_PTR :
								 HTTP2_SCHED_WEIGHT_DATA_INLINE;

  finished = is_streaming ?
	       (req->req_flags & HTTP_REQ_F_TX_EOF) && n_read == http_io_as_max_read (req) :
	       n_read == http_buffer_bytes_left (hb);
  flags = finished ? HTTP2_FRAME_FLAG_END_STREAM : 0;
  http2_frame_write_data_header (n_read, req->stream_id, flags, fh);
  segs[0].len = HTTP2_FRAME_HEADER_SIZE;
  segs[0].data = fh;
  clib_memcpy_fast (segs + 1, app_segs, n_segs * sizeof (*segs));

  n_written = http_io_ts_write_segs (hc, segs, n_segs + 1, 0, 0);
  n_written -= HTTP2_FRAME_HEADER_SIZE;
  http_body_bytes_add (hc, req, HTTP_STAT_SENT, n_written);
  if (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE)
    req->req_flags |= HTTP_REQ_F_TX_BODY_STARTED;
  http_buffer_drain (hb, n_written);
  req->peer_stream_window -= (i32) n_written;
  hc->peer_window -= n_written;
  req->req_flags &= ~HTTP_REQ_F_TX_WINDOW_BLOCKED;

  if (finished)
    {
      http_body_finish (hc, req, HTTP_STAT_SENT, HTTP_BODY_STAT_COMPLETED);
      http2_req_tx_complete (req, hc);
    }
  else
    {
      http_io_as_dequeue_notify (req, n_written);
      if (req->peer_stream_window == 0)
	{
	  /* mark that we need window update on stream */
	  HTTP_DBG_IO ("stream window is full");
	  http2_req_wait_for_stream_window (http_worker_get (hc->c_thread_index), req,
					    http2_req_tx_stream_credit_needed (req) != 0);
	}
      else
	{
	  /* schedule for next round */
	  HTTP_DBG_IO ("req=%U adding to data queue", HTTP_REQ_FMT_ARGS (req));
	  http2_req_schedule_data_tx (hc, req);
	}
    }
  return 0;
}

static int
http2_sched_dispatch_data (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions)
{
  return http2_sched_dispatch_data_inline (req, hc, n_emissions, 0 /* is_streaming */);
}

static int
http2_sched_dispatch_streaming_data (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions)
{
  return http2_sched_dispatch_data_inline (req, hc, n_emissions, 1 /* is_streaming */);
}

static_always_inline void
http2_tunnel_close (http_ctx_t *req, http_ctx_t *hc)
{
  if (PREDICT_FALSE (req->access_log != 0))
    {
      http_worker_t *wrk = http_worker_get (hc->c_thread_index);
      bool tx_closed = http2_transport_tx_closed (hc);

      if (!tx_closed &&
	  hash_get (wrk->h2_pending_end_streams, http2_end_stream_key (hc, req->stream_id)))
	{
	  /* Keep the request and its record until the queued FIN is sent or canceled. */
	  req->req_flags |= HTTP_REQ_F_H2_TUNNEL_CLOSE_PENDING;
	  req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
	  return;
	}
      http_access_log_response_end (req, tx_closed);
    }
  http2_stream_close (req, hc);
}

static_always_inline void
http2_req_tunnel_tx_complete (http_ctx_t *req, http_ctx_t *hc)
{
  req->req_flags &= ~HTTP_REQ_F_NEED_WINDOW_UPDATE;
  if (req->stream_state == HTTP2_STREAM_STATE_OPEN)
    req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
  else
    http2_tunnel_close (req, hc);
}

static_always_inline void
http2_req_tunnel_schedule_fin (http_ctx_t *req, http_ctx_t *hc)
{
  ASSERT (!req->dispatch_headers_cb);
  http2_req_unlink_tx (hc, req, http_worker_get (hc->c_thread_index));
  /* An empty END_STREAM can be sent even when DATA credit is exhausted. */
  http2_schedule_end_stream (hc, req->stream_id);
  http2_req_tunnel_tx_complete (req, hc);
}

static int
http2_sched_dispatch_tunnel (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions)
{
  u32 max_write, max_read, to_deq, n_segs = 2, n_read, n_written = 0;
  svm_fifo_seg_t segs[n_segs + 1];
  u8 fh[HTTP2_FRAME_HEADER_SIZE];
  u8 flags = 0;

  max_read = http_io_as_max_read (req);
  if (max_read == 0)
    {
      HTTP_DBG_IO ("max_read == 0");
      if (req->req_flags & HTTP_REQ_F_APP_CLOSED && req->req_flags & HTTP_REQ_F_PEER_CLOSED)
	http2_req_tunnel_schedule_fin (req, hc);
      else if (transport_connection_is_descheduled (&req->connection))
	transport_connection_reschedule (&req->connection);
      return 0;
    }
  if (req->peer_stream_window <= 0)
    {
      /* mark that we need window update on stream */
      HTTP_DBG_IO ("stream window is full");
      http2_req_wait_for_stream_window (http_worker_get (hc->c_thread_index), req, true);
      return 0;
    }

  max_write = http_io_ts_max_write (hc, 0);
  max_write -= HTTP2_FRAME_HEADER_SIZE;
  max_write = clib_min (max_write, (u32) req->peer_stream_window);
  max_write = clib_min (max_write, hc->peer_window);
  max_write = clib_min (max_write, hc->peer_settings.max_frame_size);

  to_deq = clib_min (max_write, max_read);
  n_read = http_io_as_read_segs (req, segs + 1, &n_segs, to_deq);

  /* make sure ts tx fifo can actually buffer frame */
  if (PREDICT_FALSE (http_io_ts_provision_chunks (hc, true, n_read + HTTP2_FRAME_HEADER_SIZE)))
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      http2_req_schedule_data_tx (hc, req);
      return 1;
    }

  *n_emissions += HTTP2_SCHED_WEIGHT_DATA_INLINE;

  if ((req->req_flags & HTTP_REQ_F_APP_CLOSED) && !(max_read - n_read))
    flags = HTTP2_FRAME_FLAG_END_STREAM;

  http2_frame_write_data_header (n_read, req->stream_id, flags, fh);
  segs[0].len = HTTP2_FRAME_HEADER_SIZE;
  segs[0].data = fh;

  n_written = http_io_ts_write_segs (hc, segs, n_segs + 1, 0, 0);
  ASSERT (n_written == (HTTP2_FRAME_HEADER_SIZE + n_read));
  n_written -= HTTP2_FRAME_HEADER_SIZE;
  http_access_log_body_bytes_add (req, HTTP_STAT_SENT, n_written);
  http_io_as_drain (req, n_written);
  req->peer_stream_window -= (i32) n_written;
  hc->peer_window -= n_written;
  req->req_flags &= ~HTTP_REQ_F_TX_WINDOW_BLOCKED;
  HTTP_DBG_IO ("written %u", n_written);

  if (max_read - n_written)
    {
      /* schedule for next round if we have more data */
      HTTP_DBG_IO ("req=%U adding to data queue", HTTP_REQ_FMT_ARGS (req));
      http2_req_schedule_data_tx (hc, req);
    }
  else
    {
      if (transport_connection_is_descheduled (&req->connection))
	transport_connection_reschedule (&req->connection);
    }

  http_io_as_dequeue_notify (req, n_written);

  if (flags & HTTP2_FRAME_FLAG_END_STREAM)
    http2_req_tunnel_tx_complete (req, hc);
  return 0;
}

static_always_inline void
http2_sched_udp_tunnel_schedule_next (http_ctx_t *req, http_ctx_t *hc, u32 remaining)
{
  if (remaining)
    {
      HTTP_DBG_IO ("req=%U adding to data queue", HTTP_REQ_FMT_ARGS (req));
      http2_req_schedule_data_tx (hc, req);
      /* Local discards can still run when the connection is out of credit. */
      if (!hc->peer_window && http2_req_tx_empty_dgram (req))
	http2_conn_schedule (hc, hc->c_thread_index);
    }
  else if (req->req_flags & HTTP_REQ_F_APP_CLOSED)
    {
      ASSERT (req->capsule_ctx_tx.state == HTTP2_CAPSULE_TX_START);
      http2_req_tunnel_schedule_fin (req, hc);
    }
  else if (transport_connection_is_descheduled (&req->connection))
    transport_connection_reschedule (&req->connection);
}

static_always_inline int
http2_sched_dispatch_udp_tunnel_inline (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions,
					u8 is_draft03)
{
  u32 dgram_size, max_write, max_read, n_written, n_read = 0, frame_size = 0, n_segs = 1,
						  n_app_segs = 5, n_deq = 0;
  session_dgram_hdr_t hdr;
  u8 fh[HTTP2_FRAME_HEADER_SIZE];
  u8 *capsule_hdr_end;
  svm_fifo_seg_t segs[2 + n_app_segs];

  if (req->peer_stream_window <= 0)
    req->req_flags |= HTTP_REQ_F_NEED_WINDOW_UPDATE;
  if ((req->req_flags & HTTP_REQ_F_NEED_WINDOW_UPDATE) && !http2_req_tx_empty_dgram (req))
    {
      http2_req_wait_for_stream_window (http_worker_get (hc->c_thread_index), req,
					http2_req_tx_stream_credit_needed (req) != 0);
      return 0;
    }

  max_write = http_io_ts_max_write (hc, 0);
  /* we always keep free space in underlying transport fifo */
  ASSERT (max_write > HTTP2_FRAME_HEADER_SIZE);
  max_write -= HTTP2_FRAME_HEADER_SIZE;
  max_write = clib_min (max_write, (u32) req->peer_stream_window);
  max_write = clib_min (max_write, hc->peer_window);
  max_write = clib_min (max_write, hc->peer_settings.max_frame_size);

  max_read = http_io_as_max_read (req);

  switch (req->capsule_ctx_tx.state)
    {
    case HTTP2_CAPSULE_TX_START:
      /* read datagram header */
      if (max_read < sizeof (hdr))
	{
	  HTTP_DBG_IO ("max_read < session dgram hdr");
	  if (transport_connection_is_descheduled (&req->connection))
	    transport_connection_reschedule (&req->connection);
	  return 0;
	}
      http_io_as_peek (req, (u8 *) &hdr, sizeof (hdr), 0);
      HTTP_DBG_IO ("datagram len %u", hdr.data_length);
      if (PREDICT_FALSE (hdr.data_length == 0))
	{
	  http_io_as_drain (req, sizeof (hdr));
	  http_io_as_dequeue_notify (req, sizeof (hdr));
	  http2_sched_udp_tunnel_schedule_next (req, hc, max_read - sizeof (hdr));
	  return HTTP2_SCHED_DATA_DISCARDED;
	}
      ASSERT (hdr.data_length <= HTTP_UDP_PAYLOAD_MAX_LEN);
      dgram_size = hdr.data_length + SESSION_CONN_HDR_LEN;
      if (PREDICT_FALSE (max_read < dgram_size))
	{
	  HTTP_DBG_IO ("datagram incomplete");
	  if (transport_connection_is_descheduled (&req->connection))
	    transport_connection_reschedule (&req->connection);
	  return 0;
	}
      /* check stream level window */
      if ((u32) req->peer_stream_window < http2_dgram_stream_credit_needed (hdr.data_length))
	{
	  HTTP_DBG_IO ("not enough space in stream window (%d) for capsule",
		       req->peer_stream_window);
	  /* mark that we need window update on stream */
	  http2_req_wait_for_stream_window (http_worker_get (hc->c_thread_index), req, true);
	  return 0;
	}
      http_io_as_drain (req, sizeof (hdr));
      n_deq += sizeof (hdr);
      max_read -= sizeof (hdr);
      /* create capsule header */
      capsule_hdr_end =
	http_encap_udp_payload_datagram (req->capsule_header_tx, hdr.data_length, is_draft03);
      req->capsule_ctx_tx.hdr_left = capsule_hdr_end - req->capsule_header_tx;
      req->capsule_ctx_tx.payload_left = hdr.data_length;
      if (PREDICT_FALSE (req->access_log != 0))
	req->access_log->udp_tx_payload_len = hdr.data_length;
      req->capsule_ctx_tx.state = HTTP2_CAPSULE_TX_HEADER;
      /* now we can start building frame(s) */
      __attribute__ ((fallthrough));
    case HTTP2_CAPSULE_TX_HEADER:
      ASSERT (max_write);
      frame_size += clib_min (req->capsule_ctx_tx.hdr_left, max_write);
      max_write -= frame_size;
      /* make sure ts tx fifo can actually buffer frame and capsule headers */
      if (PREDICT_FALSE (
	    http_io_ts_provision_chunks (hc, true, HTTP2_FRAME_HEADER_SIZE + frame_size)))
	{
	  HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
	  http2_req_schedule_data_tx (hc, req);
	  return 1;
	}
      segs[n_segs].data = req->capsule_header_tx + req->capsule_ctx_tx.hdr_offset;
      segs[n_segs].len = frame_size;
      n_segs++;
      /* can we send full capsule header? */
      if (PREDICT_FALSE (frame_size < req->capsule_ctx_tx.hdr_left))
	{
	  req->capsule_ctx_tx.hdr_left -= frame_size;
	  req->capsule_ctx_tx.hdr_offset += frame_size;
	  break;
	}
      req->capsule_ctx_tx.hdr_left = 0;
      req->capsule_ctx_tx.hdr_offset = 0;
      req->capsule_ctx_tx.state = HTTP2_CAPSULE_TX_PAYLOAD;
      if (PREDICT_FALSE (max_write == 0))
	break;
      /* we have some space for payload */
      __attribute__ ((fallthrough));
    case HTTP2_CAPSULE_TX_PAYLOAD:
      ASSERT (max_read);
      ASSERT (req->capsule_ctx_tx.payload_left);
      /* read app data */
      n_read = http_io_as_read_segs (req, segs + n_segs, &n_app_segs,
				     clib_min (req->capsule_ctx_tx.payload_left, max_write));
      /* make sure ts tx fifo can actually buffer capsule payload */
      if (PREDICT_FALSE (http_io_ts_provision_chunks (hc, true, n_read)))
	{
	  HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
	  http2_req_schedule_data_tx (hc, req);
	  return 1;
	}
      n_segs += n_app_segs;
      frame_size += n_read;
      n_deq += n_read;
      max_read -= n_read;
      if (PREDICT_FALSE (n_read < req->capsule_ctx_tx.payload_left))
	{
	  req->capsule_ctx_tx.payload_left -= n_read;
	  break;
	}
      req->capsule_ctx_tx.payload_left = 0;
      req->capsule_ctx_tx.state = HTTP2_CAPSULE_TX_START;
#if CLIB_DEBUG > 0
      break;
    default:
      clib_warning ("unknown state, bug");
      ASSERT (0);
      break;
#endif
    }

  *n_emissions += HTTP2_SCHED_WEIGHT_DATA_INLINE;

  /* create frame header */
  http2_frame_write_data_header (frame_size, req->stream_id, 0, fh);
  segs[0].len = HTTP2_FRAME_HEADER_SIZE;
  segs[0].data = fh;
  n_written = http_io_ts_write_segs (hc, segs, n_segs, 0, 0);
  ASSERT (n_written == (HTTP2_FRAME_HEADER_SIZE + frame_size));
  if (PREDICT_FALSE (req->access_log != 0) && req->capsule_ctx_tx.state == HTTP2_CAPSULE_TX_START &&
      n_written == HTTP2_FRAME_HEADER_SIZE + frame_size)
    http_access_log_body_bytes_add (req, HTTP_STAT_SENT, req->access_log->udp_tx_payload_len);

  if (PREDICT_TRUE (n_read))
    http_io_as_drain (req, n_read);
  if (PREDICT_TRUE (n_deq))
    http_io_as_dequeue_notify (req, n_deq);

  req->peer_stream_window -= (i32) frame_size;
  hc->peer_window -= frame_size;
  req->req_flags &= ~HTTP_REQ_F_TX_WINDOW_BLOCKED;

  http2_sched_udp_tunnel_schedule_next (req, hc, max_read);
  return 0;
}

static int
http2_sched_dispatch_udp_tunnel (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions)
{
  return http2_sched_dispatch_udp_tunnel_inline (req, hc, n_emissions, 0);
}

static int
http2_sched_dispatch_udp_tunnel_draft03 (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions)
{
  return http2_sched_dispatch_udp_tunnel_inline (req, hc, n_emissions, 1);
}

static_always_inline void
http2_tunnel_notify_peer_eof (http_ctx_t *req)
{
  /* The app may shut down TX in response to EOF. Finish consuming and
   * sending the response headers before it does so. */
  if ((req->req_flags & HTTP_REQ_F_PEER_CLOSED) && !req->dispatch_headers_cb)
    {
      HTTP_DBG_LIFECYCLE ("peer sent tunnel EOF");
      session_transport_closing_notify (&req->connection);
    }
}

static_always_inline void
http2_tunnel_rx_complete (http_ctx_t *hc, http_ctx_t *req)
{
  if (req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED)
    http2_tunnel_notify_peer_eof (req);
  else if (req->stream_state == HTTP2_STREAM_STATE_CLOSED)
    {
      HTTP_DBG_LIFECYCLE ("peer closed tunnel");
      http2_tunnel_close (req, hc);
    }
}

static_always_inline void
http2_req_setup_server_tunnel (http_ctx_t *hc, http_ctx_t *req)
{
  http_req_state_t tunnel_state = req->app_reply_next_state;

  vec_free (req->headers);
  if ((req->req_flags & HTTP_REQ_F_APP_CLOSED) && !http_io_as_max_read (req))
    {
      /* The app shut down TX while the response headers were queued. */
      http2_req_tunnel_schedule_fin (req, hc);
      return;
    }

  if (http_req_state_is_udp_tunnel (tunnel_state))
    {
      req->dispatch_data_cb = tunnel_state == HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03 ?
				http2_sched_dispatch_udp_tunnel_draft03 :
				http2_sched_dispatch_udp_tunnel;
      req->capsule_ctx_tx = (http2_capsule_tx_ctx_t) { .state = HTTP2_CAPSULE_TX_START };
    }
  else
    req->dispatch_data_cb = http2_sched_dispatch_tunnel;

  if (transport_connection_is_descheduled (&req->connection))
    transport_connection_reschedule (&req->connection);
  http2_tunnel_notify_peer_eof (req);
}

static_always_inline void
http2_sched_finish_headers (http_ctx_t *req, http_ctx_t *hc, clib_llist_index_t *next_ri,
			    bool has_body)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);

  *next_ri = clib_llist_next_index (req, stream_sched_list);
  clib_llist_remove (wrk->ctx_pool, stream_sched_list, req);
  req->dispatch_headers_cb = 0;
  if (PREDICT_FALSE ((req->req_flags & (HTTP_REQ_F_APP_CLOSED | HTTP_REQ_F_TX_CANCELLED)) ==
		     (HTTP_REQ_F_APP_CLOSED | HTTP_REQ_F_TX_CANCELLED)))
    {
      http2_stream_close (req, hc);
      return;
    }
  if (req->req_flags & HTTP_REQ_F_TX_PTR_WAIT_CONTINUE)
    return;
  if (PREDICT_FALSE (req->access_log != 0) && req->status_code >= HTTP_STATUS_OK)
    {
      http_access_log_set_status (req, req->status_code);
      if (!has_body && !(req->req_flags & HTTP_REQ_F_IS_TUNNEL))
	http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_COMPLETED);
    }
  if (has_body)
    {
      HTTP_DBG_IO ("req=%U adding to data queue", HTTP_REQ_FMT_ARGS (req));
      http2_req_schedule_data_tx (hc, req);
    }
  else if (hc->flags & HTTP_CONN_F_IS_SERVER)
    {
      if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
	http2_req_setup_server_tunnel (hc, req);
      else
	http2_stream_close (req, hc);
    }
  else
    {
      http_req_state_change (req, HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY);
      if (!(req->req_flags & HTTP_REQ_F_IS_TUNNEL))
	req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
      else if ((req->req_flags & HTTP_REQ_F_APP_CLOSED) && !http_io_as_max_read (req))
	http2_req_tunnel_schedule_fin (req, hc);
    }
}

static_always_inline void
http2_save_unsent_headers (http_ctx_t *hc, const u8 *headers, u32 len)
{
  ASSERT (!hc->unsent_headers);
  /* The vector header holds the send offset. */
  vec_add_ha (hc->unsent_headers, headers, len, sizeof (u32), 0);
}

static int
http2_try_send_continuation (http_ctx_t *hc, u8 *n_emissions)
{
  u8 fh[HTTP2_FRAME_HEADER_SIZE];
  u8 flags = 0;
  u32 n_written, max_write, headers_len, headers_left;

  max_write = http_io_ts_max_write (hc, 0);
  max_write -= HTTP2_FRAME_HEADER_SIZE;
  max_write = clib_min (max_write, hc->peer_settings.max_frame_size);

  u32 *offset = vec_header (hc->unsent_headers);
  ASSERT (vec_len (hc->unsent_headers) > *offset);
  headers_left = vec_len (hc->unsent_headers) - *offset;
  headers_len = clib_min (max_write, headers_left);
  flags |= (headers_len == headers_left) ? HTTP2_FRAME_FLAG_END_HEADERS : 0;
  http2_frame_write_continuation_header (headers_len, hc->tx_continuation_stream_id, flags, fh);
  svm_fifo_seg_t segs[2] = { { fh, HTTP2_FRAME_HEADER_SIZE },
			     { hc->unsent_headers + *offset, headers_len } };
  n_written = http_io_ts_write_segs (hc, segs, 2, 0, 1);
  if (PREDICT_FALSE (!n_written))
    {
      HTTP_DBG_IO ("http_io_ts_write_segs failed");
      return 1;
    }

  *n_emissions += HTTP2_SCHED_WEIGHT_HEADERS_CONTINUATION;

  if (headers_len == headers_left)
    {
      HTTP_DBG_IO ("sent last headers fragment");
      if (!(hc->flags & HTTP_CONN_F_IS_SERVER))
	http_message_stat_inc (hc->c_thread_index, HTTP_VERSION_2, HTTP_MESSAGE_STAT_REQUESTS_SENT);
      vec_free (hc->unsent_headers);
      hc->tx_continuation_stream_id = 0;
    }
  else
    *offset += headers_len;
  return 0;
}

static int
http2_sched_dispatch_continuation (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions,
				   clib_llist_index_t *next_ri)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);

  if (http2_try_send_continuation (hc, n_emissions))
    return 1;

  if (!hc->tx_continuation_stream_id)
    http2_sched_finish_headers (req, hc, next_ri,
				req->tx_buf.vft && http_buffer_bytes_left (&req->tx_buf));
  else
    {
      HTTP_DBG_IO ("need another headers fragment");
      *next_ri = clib_llist_entry_index (wrk->ctx_pool, req);
    }
  return 0;
}

static int
http_sched_dispatch_early_response (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions,
				    clib_llist_index_t *next_ri)
{
  u8 *date;
  u32 headers_len;
  hpack_response_control_data_t control_data = {};
  u8 fh[HTTP2_FRAME_HEADER_SIZE];

  vec_reset_length (http_tx_buf (hc));
  date = format (0, "%U", format_http_time_now, hc);
  control_data.server_name = hc->app_name;
  control_data.server_name_len = vec_len (hc->app_name);
  control_data.date = date;
  control_data.date_len = vec_len (date);
  control_data.sc = req->status_code;
  hpack_serialize_response (0, 0, &control_data, &http_tx_buf (hc));
  vec_free (date);
  headers_len = vec_len (http_tx_buf (hc));
  http2_frame_write_headers_header (headers_len, req->stream_id,
				    HTTP2_FRAME_FLAG_END_HEADERS | HTTP2_FRAME_FLAG_END_STREAM, fh);
  svm_fifo_seg_t segs[2] = { { fh, HTTP2_FRAME_HEADER_SIZE }, { http_tx_buf (hc), headers_len } };
  if (PREDICT_FALSE (!http_io_ts_write_segs (hc, segs, 2, 0, 1)))
    {
      HTTP_DBG_IO ("http_io_ts_write_segs failed");
      return 1;
    }
  *n_emissions += HTTP2_SCHED_WEIGHT_HEADERS_PTR;
  *next_ri = clib_llist_next_index (req, stream_sched_list);
  http_response_tx_stat_inc (hc->c_thread_index, HTTP_VERSION_2, control_data.sc);
  if (PREDICT_FALSE (req->access_log != 0))
    {
      http_access_log_set_status (req, control_data.sc);
      http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_COMPLETED);
    }
  if (!(req->req_flags & HTTP_REQ_F_PEER_CLOSED))
    http2_schedule_rst_stream (hc, req->stream_id, HTTP2_ERROR_NO_ERROR);
  /* notify app that nothing will happen and free request */
  if (!(req->req_flags & HTTP_REQ_F_APP_CLOSED))
    session_transport_reset_notify (&req->connection);
  session_transport_closed_notify (&req->connection);
  http2_conn_free_req (hc, req, hc->c_thread_index);
  return 0;
}

static void
http2_respond_early (http_ctx_t *hc, http_ctx_t *req, http_status_code_t status)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http_ctx_t *head = clib_llist_elt (wrk->ctx_pool, hc->new_tx_streams);
  req->status_code = status;
  req->dispatch_headers_cb = http_sched_dispatch_early_response;
  http_req_state_change (req, HTTP_REQ_STATE_TRANSPORT_IO_DROP);
  clib_llist_add_tail (wrk->ctx_pool, stream_sched_list, req, head);
  http2_conn_schedule (hc, hc->c_thread_index);
}

static int
http2_sched_send_headers (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions,
			  clib_llist_index_t *next_ri, bool has_body, u8 weight)
{
  bool postponed = req->dispatch_headers_cb == http2_sched_dispatch_postponed_headers;
  u8 *headers = postponed ? hc->unsent_headers : http_tx_buf (hc);
  u32 headers_len = vec_len (headers);
  u32 max_write, to_send, n_written;
  u8 fh[HTTP2_FRAME_HEADER_SIZE];
  u8 flags = 0;

  max_write = http_io_ts_max_write (hc, 0);
  max_write -= HTTP2_FRAME_HEADER_SIZE;
  max_write = clib_min (max_write, hc->peer_settings.max_frame_size);
  to_send = clib_min (max_write, headers_len);

  /* make sure ts tx fifo can actually buffer frame */
  if (PREDICT_FALSE (http_io_ts_provision_chunks (hc, true, to_send + HTTP2_FRAME_HEADER_SIZE)))
    {
      HTTP_DBG_IO ("http_io_ts_provision_chunks failed");
      if (!postponed)
	{
	  http2_save_unsent_headers (hc, headers, headers_len);
	  req->dispatch_headers_cb = http2_sched_dispatch_postponed_headers;
	}
      return 1;
    }

  *n_emissions += weight;
  flags |= (headers_len == to_send) ? HTTP2_FRAME_FLAG_END_HEADERS : 0;
  flags |= !has_body && !(req->req_flags & HTTP_REQ_F_IS_TUNNEL) ? HTTP2_FRAME_FLAG_END_STREAM : 0;
  http2_frame_write_headers_header (to_send, req->stream_id, flags, fh);
  svm_fifo_seg_t segs[2] = { { fh, HTTP2_FRAME_HEADER_SIZE }, { headers, to_send } };
  n_written = http_io_ts_write_segs (hc, segs, 2, 0, 0);
  ASSERT (n_written == HTTP2_FRAME_HEADER_SIZE + to_send);

  if (n_written == HTTP2_FRAME_HEADER_SIZE + to_send)
    {
      if (hc->flags & HTTP_CONN_F_IS_SERVER)
	http_response_tx_stat_inc (hc->c_thread_index, HTTP_VERSION_2, req->status_code);
      else if (flags & HTTP2_FRAME_FLAG_END_HEADERS)
	http_message_stat_inc (hc->c_thread_index, HTTP_VERSION_2, HTTP_MESSAGE_STAT_REQUESTS_SENT);
    }

  if (headers_len == to_send)
    {
      if (postponed)
	vec_free (hc->unsent_headers);
      http2_sched_finish_headers (req, hc, next_ri, has_body);
    }
  else
    {
      http_worker_t *wrk = http_worker_get (hc->c_thread_index);

      HTTP_DBG_IO ("send remaining headers in CONTINUATION");
      if (postponed)
	*(u32 *) vec_header (hc->unsent_headers) = to_send;
      else
	http2_save_unsent_headers (hc, headers + to_send, headers_len - to_send);
      hc->tx_continuation_stream_id = req->stream_id;
      req->dispatch_headers_cb = http2_sched_dispatch_continuation;
      *next_ri = clib_llist_entry_index (wrk->ctx_pool, req);
      *n_emissions += HTTP2_SCHED_WEIGHT_HEADERS_CONTINUATION;
    }

  return 0;
}

__clib_export int
http2_sched_dispatch_postponed_headers (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions,
					clib_llist_index_t *next_ri)
{
  bool has_body = req->tx_buf.vft && http_buffer_bytes_left (&req->tx_buf);

  return http2_sched_send_headers (req, hc, n_emissions, next_ri, has_body,
				   HTTP2_SCHED_WEIGHT_HEADERS_INLINE);
}

static int
http2_sched_dispatch_resp_headers (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions,
				   clib_llist_index_t *next_ri)
{
  http_msg_t msg;
  http_reply_framing_t framing;
  u8 *date, *app_headers = 0;
  hpack_response_control_data_t control_data = {};
  u32 n_deq;

  http_get_app_msg (req, &msg, 0);
  ASSERT (msg.type == HTTP_MSG_REPLY);
  n_deq = sizeof (msg);
  vec_reset_length (http_tx_buf (hc));
  date = format (0, "%U", format_http_time_now, hc);

  control_data.server_name = hc->app_name;
  control_data.server_name_len = vec_len (hc->app_name);
  control_data.date = date;
  control_data.date_len = vec_len (date);

  /* Remap an accepted extended CONNECT response. */
  if ((req->req_flags & HTTP_REQ_F_IS_TUNNEL) && msg.code == HTTP_STATUS_SWITCHING_PROTOCOLS)
    msg.code = HTTP_STATUS_OK;
  control_data.sc = msg.code;
  if (http_reply_get_framing (req, &msg, &framing))
    {
      *next_ri = clib_llist_next_index (req, stream_sched_list);
      vec_free (date);
      http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
      return 0;
    }
  control_data.content_len = msg.data.body_len;
  control_data.send_content_length = framing.send_content_length;
  control_data.alt_svc = hc->hc_h3_alt_svc_port;
  control_data.alt_svc_len = vec_len (hc->hc_h3_alt_svc_port);

  if (msg.data.headers_len)
    {
      n_deq += msg.data.type == HTTP_MSG_DATA_PTR ? sizeof (uword) :
						    msg.data.headers_len;
      app_headers = http_get_app_header_list (req, &msg);
    }

  hpack_serialize_response (app_headers, msg.data.headers_len, &control_data, &http_tx_buf (hc));
  req->status_code = control_data.sc;
  vec_free (date);

  if (framing.has_body)
    {
      ASSERT (!(req->req_flags & HTTP_REQ_F_IS_TUNNEL));
      http_req_tx_buffer_init (req, &msg);
      req->dispatch_data_cb =
	framing.streaming ? http2_sched_dispatch_streaming_data : http2_sched_dispatch_data;
      if (framing.streaming)
	http_req_state_change (req, HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA);
    }
  http_io_as_dequeue_notify (req, n_deq);

  u8 weight = msg.data.type == HTTP_MSG_DATA_PTR ? HTTP2_SCHED_WEIGHT_HEADERS_PTR :
						   HTTP2_SCHED_WEIGHT_HEADERS_INLINE;
  return http2_sched_send_headers (req, hc, n_emissions, next_ri, framing.has_body, weight);
}

static int
http2_sched_dispatch_req_headers (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions,
				  clib_llist_index_t *next_ri)
{
  http_msg_t msg;
  u8 *app_headers = 0;
  hpack_request_control_data_t control_data;
  u32 n_deq;

  req->peer_stream_window = hc->peer_settings.initial_window_size;
  req->stream_state = HTTP2_STREAM_STATE_OPEN;
  req->req_flags &= ~(HTTP_REQ_F_RX_HEADERS_RECEIVED | HTTP_REQ_F_RX_TRAILERS);

  http_get_app_msg (req, &msg, 0);
  ASSERT (msg.type == HTTP_MSG_REQUEST);
  if (msg.data.type == HTTP_MSG_DATA_STREAMING &&
      (msg.method_type == HTTP_REQ_CONNECT || msg.method_type == HTTP_REQ_CONNECT_UDP))
    {
      *next_ri = clib_llist_next_index (req, stream_sched_list);
      http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
      return 0;
    }
  n_deq = sizeof (msg);
  vec_reset_length (http_tx_buf (hc));

  req->method = msg.method_type;
  control_data.method = req->method;
  control_data.parsed_bitmap = HPACK_PSEUDO_HEADER_AUTHORITY_PARSED;
  if (msg.method_type == HTTP_REQ_CONNECT || msg.method_type == HTTP_REQ_CONNECT_UDP)
    {
      req->req_flags |= HTTP_REQ_F_IS_TUNNEL;
      req->dispatch_data_cb = http2_sched_dispatch_tunnel;
      req->upgrade_proto = msg.data.upgrade_proto;
      if (msg.data.upgrade_proto != HTTP_UPGRADE_PROTO_NA)
	{
	  if (hc->flags & HTTP_CONN_F_UDP_TUNNEL_DGRAM)
	    {
	      req->dispatch_data_cb = http2_sched_dispatch_udp_tunnel;
	      req->capsule_ctx_tx = (http2_capsule_tx_ctx_t) { .state = HTTP2_CAPSULE_TX_START };
	    }
	  control_data.authority = hc->host;
	  control_data.authority_len = vec_len (hc->host);
	  control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_SCHEME_PARSED;
	  control_data.scheme =
	    http_get_transport_proto (hc) == TRANSPORT_PROTO_TLS ?
	      HTTP_URL_SCHEME_HTTPS :
	      HTTP_URL_SCHEME_HTTP;
	  control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_PATH_PARSED;
	  control_data.path =
	    http_get_app_target (req, &msg, &control_data.authority, &control_data.authority_len);
	  control_data.path_len = msg.data.target_path_len;
	  control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_PROTOCOL_PARSED;
	  control_data.protocol =
	    (u8 *) http2_ext_connect_proto[msg.data.upgrade_proto].base;
	  control_data.protocol_len =
	    http2_ext_connect_proto[msg.data.upgrade_proto].len;
	  HTTP_DBG_DETAIL ("extended connect %s %U",
			   http2_ext_connect_proto[msg.data.upgrade_proto].base, format_http_bytes,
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
	      if (hc->flags & HTTP_CONN_F_UDP_TUNNEL_DGRAM)
		{
		  req->dispatch_data_cb = http2_sched_dispatch_udp_tunnel_draft03;
		  req->capsule_ctx_tx =
		    (http2_capsule_tx_ctx_t) { .state = HTTP2_CAPSULE_TX_START };
		}
	    }
	}
    }
  else
    {
      control_data.authority = hc->host;
      control_data.authority_len = vec_len (hc->host);
      control_data.parsed_bitmap = HPACK_PSEUDO_HEADER_SCHEME_PARSED;
      control_data.scheme =
	http_get_transport_proto (hc) == TRANSPORT_PROTO_TLS ?
	  HTTP_URL_SCHEME_HTTPS :
	  HTTP_URL_SCHEME_HTTP;
      control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_PATH_PARSED;
      control_data.path =
	http_get_app_target (req, &msg, &control_data.authority, &control_data.authority_len);
      control_data.path_len = msg.data.target_path_len;
      HTTP_DBG_DETAIL ("%U %U", format_http_method, control_data.method, format_http_bytes,
		       control_data.path, (uword) control_data.path_len);
    }
  control_data.user_agent = hc->app_name;
  control_data.user_agent_len = vec_len (hc->app_name);

  if (msg.data.headers_len)
    {
      n_deq += msg.data.type == HTTP_MSG_DATA_PTR ? sizeof (uword) :
						    msg.data.headers_len;
      app_headers = http_get_app_header_list (req, &msg);
    }

  http_req_set_tx_expect (req, &msg);
  bool has_body = msg.data.body_len || msg.data.type == HTTP_MSG_DATA_STREAMING;
  if (has_body)
    {
      control_data.content_len = msg.data.type == HTTP_MSG_DATA_STREAMING ?
				   HPACK_ENCODER_SKIP_CONTENT_LEN :
				   msg.data.body_len;
      http_req_tx_buffer_init (req, &msg);
      req->dispatch_data_cb = msg.data.type == HTTP_MSG_DATA_STREAMING ?
				http2_sched_dispatch_streaming_data :
				http2_sched_dispatch_data;
      if (msg.data.type == HTTP_MSG_DATA_STREAMING)
	http_req_state_change (req, HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA);
    }
  else
    control_data.content_len = HPACK_ENCODER_SKIP_CONTENT_LEN;

  hpack_serialize_request (app_headers, msg.data.headers_len, &control_data, &http_tx_buf (hc));
  http_io_as_dequeue_notify (req, n_deq);

  u8 weight = msg.data.type == HTTP_MSG_DATA_PTR ? HTTP2_SCHED_WEIGHT_HEADERS_PTR :
						   HTTP2_SCHED_WEIGHT_HEADERS_INLINE;
  return http2_sched_send_headers (req, hc, n_emissions, next_ri, has_body, weight);
}

static_always_inline int
http2_sched_dispatch_win_update (http_ctx_t *hc, u32 stream_id, u32 *fifo_space)
{
  u32 increment;

  if (!stream_id)
    {
      ASSERT (hc->flags & HTTP_CONN_F_H2_SETTINGS_ACKED);
      increment = HTTP2_CONNECTION_WINDOW_SIZE - hc->our_window;
      if (http2_try_send_window_update (hc, increment, 0, fifo_space))
	return 1;
      hc->our_window += increment;
      return 0;
    }

  http_ctx_t *req = http2_conn_get_req (hc, stream_id);
  if (!req)
    return 0;
  if ((req->req_flags & HTTP_REQ_F_PEER_CLOSED) && http2_req_uses_tunnel_rx_watermark (hc, req))
    {
      req->req_flags &= ~HTTP_REQ_F_PENDING_SND_WIN_UPDATE;
      return 0;
    }
  increment = http2_req_get_win_increment (req);
  if (increment && http2_try_send_window_update (hc, increment, stream_id, fifo_space))
    return 1;
  req->req_flags &= ~HTTP_REQ_F_PENDING_SND_WIN_UPDATE;
  req->our_stream_window += increment;
  if (increment)
    req->req_flags &= ~HTTP_REQ_F_AS_RX_FIFO_BLOCKED;
  return 0;
}

static int
http2_sched_dispatch_continue (http_ctx_t *hc, u32 stream_id, u32 *fifo_space)
{
  http_ctx_t *req = http2_conn_get_req (hc, stream_id);
  if (!req || !(req->req_flags & HTTP_REQ_F_RX_CONTINUE_PENDING))
    return 0;

  if (http_req_rx_body_pending (req) && !(req->req_flags & HTTP_REQ_F_PEER_CLOSED))
    {
      hpack_response_control_data_t control = { .sc = HTTP_STATUS_CONTINUE };
      u8 fh[HTTP2_FRAME_HEADER_SIZE];
      vec_reset_length (http_tx_buf (hc));
      hpack_serialize_response (0, 0, &control, &http_tx_buf (hc));
      u32 len = vec_len (http_tx_buf (hc));
      if (!http2_ctrl_frame_fits (hc, *fifo_space, len + sizeof (fh)))
	return 1;
      http2_frame_write_headers_header (len, req->stream_id, HTTP2_FRAME_FLAG_END_HEADERS, fh);
      svm_fifo_seg_t segs[2] = { { fh, sizeof (fh) }, { http_tx_buf (hc), len } };
      if (!http_io_ts_write_segs (hc, segs, 2, 0, 1))
	return 1;
      *fifo_space -= len + sizeof (fh);
      http_response_tx_stat_inc (hc->c_thread_index, HTTP_VERSION_2, control.sc);
    }
  req->req_flags &= ~HTTP_REQ_F_RX_CONTINUE_PENDING;
  return 0;
}

static void
http2_send_continue (http_ctx_t *hc, http_ctx_t *req)
{
  http_ctrl_msg_t *ctrl_msg = http_conn_alloc_ctrl_msg (hc);
  ctrl_msg->msg_type = HTTP_CTRL_MSG_CONTINUE;
  ctrl_msg->stream_id = req->stream_id;
  http2_conn_schedule (hc, hc->c_thread_index);
}

static int
http2_sched_dispatch_ctrl_msg (http_ctrl_msg_t *ctrl_msg, http_ctx_t *hc, u32 *fifo_space)
{
  switch (ctrl_msg->msg_type)
    {
    case HTTP_CTRL_MSG_CONTINUE:
      return http2_sched_dispatch_continue (hc, ctrl_msg->stream_id, fifo_space);
    case HTTP_CTRL_MSG_RST_STREAM:
      if (PREDICT_FALSE (
	    http2_try_send_rst_stream (hc, ctrl_msg->error, ctrl_msg->stream_id, fifo_space)))
	return 1;
      break;
    case HTTP_CTRL_MSG_END_STREAM:
      /* Keep the terminator independent of response completion and request
       * reuse. Empty DATA needs no stream or connection flow-control credit. */
      if (PREDICT_FALSE (http2_try_send_end_stream (hc, ctrl_msg->stream_id, fifo_space)))
	return 1;
      break;
    case HTTP_CTRL_MSG_WIN_UPDATE:
      return http2_sched_dispatch_win_update (hc, ctrl_msg->stream_id, fifo_space);
    case HTTP_CTRL_MSG_ACK_SETTINGS:
      if (PREDICT_FALSE (http2_try_send_ack_settings (hc, fifo_space)))
	return 1;
      break;
    case HTTP_CTRL_MSG_PING_RESPONSE:
      if (PREDICT_FALSE (http2_try_send_ping_response (hc, ctrl_msg->ping_payload, fifo_space)))
	return 1;
      break;
    }
  return 0;
}

__clib_export void
http2_update_time_callback (f64 now, u8 thread_index)
{
  http_worker_t *wrk = http_worker_get (thread_index);
  http_ctx_t *hc;
  http_ctx_t *req, *new_he, *old_he;
  http_ctrl_msg_t *ctrl_msg, *next_ctrl_msg, *ctrl_he;
  clib_llist_index_t ri, ci;
  u8 n_emissions = 0, n_ctrl_msgs = 0, retry_data = 0;
  bool ctrl_send_failed = false;
  u32 fifo_space;

  /*
   * Run stream tx scheduler, we want to run for short time each heart-beat, so
   * only one connection is processed with cap on frames emission. Since not all
   * frames are equal, from CPU cycles or memory copy perspective, different
   * weights are assigned when incrementing emissions counter. In most of cases
   * connection is schedule only if it will be able to send data, same applies
   * to streams within connection.
   */
  ci = clib_llist_next_index (clib_llist_elt (wrk->ctx_pool, wrk->sched_head), sched_list);
  if (ci != wrk->sched_head)
    {
      hc = clib_llist_elt (wrk->ctx_pool, ci);
      ASSERT (!(hc->flags & HTTP_CONN_F_TS_DESCHED));
      clib_llist_remove (wrk->ctx_pool, sched_list, hc);

      /* Transport deletion can precede delivery of the cleanup notification. */

      if (PREDICT_FALSE (http2_transport_tx_closed (hc)))
	return;

      new_he = clib_llist_elt (wrk->ctx_pool, hc->new_tx_streams);
      old_he = clib_llist_elt (wrk->ctx_pool, hc->old_tx_streams);

      /* Finish the active header block even if its stream was reset. */
      if (PREDICT_FALSE (hc->tx_continuation_stream_id))
	{
	  req = clib_llist_next (wrk->ctx_pool, stream_sched_list, new_he);
	  bool has_req =
	    req != new_he && req->dispatch_headers_cb == http2_sched_dispatch_continuation;
	  ASSERT (!has_req || req->stream_id == hc->tx_continuation_stream_id);
	  while (hc->tx_continuation_stream_id)
	    {
	      if (http_io_ts_check_write_thresh (hc) || n_emissions >= HTTP2_SCHED_MAX_EMISSIONS)
		goto tx_done;
	      if (has_req ? http2_sched_dispatch_continuation (req, hc, &n_emissions, &ri) :
			    http2_try_send_continuation (hc, &n_emissions))
		goto tx_done;
	    }
	}

      /* handle control frames before starting new header blocks */
      fifo_space = http_io_ts_max_write (hc, 0);
      ctrl_he = clib_llist_elt (wrk->ctrl_msg_pool, hc->pending_ctrl_frames);
      ctrl_msg = clib_llist_next (wrk->ctrl_msg_pool, sched_list, ctrl_he);
      while (ctrl_msg != ctrl_he && n_ctrl_msgs < HTTP2_SCHED_MAX_CTRL_MSGS)
	{
	  if (PREDICT_FALSE (http2_sched_dispatch_ctrl_msg (ctrl_msg, hc, &fifo_space)))
	    {
	      ctrl_send_failed = true;
	      goto tx_done;
	    }
	  u32 end_stream_id =
	    ctrl_msg->msg_type == HTTP_CTRL_MSG_END_STREAM ? ctrl_msg->stream_id : 0;
	  next_ctrl_msg = clib_llist_next (wrk->ctrl_msg_pool, sched_list, ctrl_msg);
	  http2_ctrl_msg_free (wrk, hc, ctrl_msg);
	  ctrl_msg = next_ctrl_msg;
	  if (PREDICT_FALSE (end_stream_id && hc->access_log_connection_id))
	    {
	      req = http2_conn_get_req (hc, end_stream_id);
	      if (req && (req->req_flags & HTTP_REQ_F_H2_TUNNEL_CLOSE_PENDING))
		{
		  req->req_flags &= ~HTTP_REQ_F_H2_TUNNEL_CLOSE_PENDING;
		  http2_tunnel_close (req, hc);
		}
	    }
	  n_ctrl_msgs++;
	}

      /* send new responses/requests (HEADERS frames) */
      ri = clib_llist_next_index (new_he, stream_sched_list);
      while (ri != hc->new_tx_streams && !http_io_ts_check_write_thresh (hc) &&
	     n_emissions < HTTP2_SCHED_MAX_EMISSIONS)
	{
	  ASSERT (hc->flags & HTTP_CONN_F_HAS_REQUEST);
	  req = clib_llist_elt (wrk->ctx_pool, ri);
	  if (PREDICT_FALSE (req->req_flags & HTTP_REQ_F_RX_CONTINUE_PENDING))
	    {
	      ri = clib_llist_next_index (req, stream_sched_list);
	      continue;
	    }
	  HTTP_DBG_IO ("req=%U sending headers", HTTP_REQ_FMT_ARGS (req));
	  /* Stop if the transport FIFO cannot buffer the next header fragment. */
	  if (PREDICT_FALSE (req->dispatch_headers_cb (req, hc, &n_emissions, &ri)))
	    goto tx_done;
	}

      /* send DATA round-robin within the remaining emission budget */
      retry_data =
	http2_sched_dispatch_data_queue (wrk, hc, &n_emissions, HTTP2_SCHED_MAX_EMISSIONS);

    tx_done:
      if (PREDICT_TRUE (n_emissions + n_ctrl_msgs))
	http_io_ts_after_write (hc, n_ctrl_msgs);

      if (http2_conn_maybe_retire (hc))
	return;

      /* Header dispatch can enqueue a RST_STREAM and relocate the control pool. */
      ctrl_he = clib_llist_elt (wrk->ctrl_msg_pool, hc->pending_ctrl_frames);
      bool pending_headers_or_control =
	hc->tx_continuation_stream_id ||
	!clib_llist_is_empty (wrk->ctx_pool, stream_sched_list, new_he) ||
	!clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list, ctrl_he);

      /* deschedule http connection and wait for deq notification if underlying
       * transport session tx fifo is almost full */
      if (http_io_ts_check_write_thresh (hc))
	{
	  /* The control frame send path accounts for its own FIFO failures. */
	  if (!ctrl_send_failed &&
	      (pending_headers_or_control || http2_sched_data_waits_for_fifo (wrk, hc, old_he)))
	    http_io_ts_note_fifo_blocked (hc);
	  hc->flags |= HTTP_CONN_F_TS_DESCHED;
	  http_io_ts_add_want_deq_ntf (hc);
	  if (clib_llist_elt_is_linked (hc, sched_list))
	    clib_llist_remove (wrk->ctx_pool, sched_list, hc);
	  return;
	}
      /* reschedule connection if something is waiting in queue */
      if (pending_headers_or_control ||
	  ((hc->peer_window > 0 || retry_data) &&
	   !clib_llist_is_empty (wrk->ctx_pool, stream_sched_list, old_he)))
	http2_conn_schedule (hc, hc->c_thread_index);
    }
}

/*************************************/
/* request state machine handlers RX */
/*************************************/

static http_sm_result_t
http2_req_state_wait_transport_reply (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp,
				      http2_error_t *error)
{
  hpack_response_control_data_t control_data = {};
  http_msg_t msg;
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http_req_state_t new_state = HTTP_REQ_STATE_WAIT_APP_METHOD;

  vec_reset_length (req->headers);
  *error = hpack_parse_response (req->payload, req->payload_len, wrk->header_list,
				 hc->settings.max_header_list_size, &control_data, &req->headers,
				 &hc->decoder_dynamic_table);
  if (*error != HTTP2_ERROR_NO_ERROR)
    {
      if (*error == HTTP2_ERROR_PROTOCOL_ERROR)
	{
	  http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
	  *error = HTTP2_ERROR_NO_ERROR;
	  return HTTP_SM_STOP;
	}
      HTTP_DBG_DETAIL ("hpack_parse_response failed");
      return HTTP_SM_ERROR;
    }

  if (!(control_data.parsed_bitmap & HPACK_PSEUDO_HEADER_STATUS_PARSED))
    {
      HTTP_DBG_DETAIL (":status pseudo-header missing in response");
      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
      return HTTP_SM_STOP;
    }

  HTTP_DBG_DETAIL ("decompressed headers size %u", control_data.headers_len);
  HTTP_DBG_DETAIL ("dynamic table size %u", hc->decoder_dynamic_table.used);

  req->control_data_len = control_data.control_data_len;
  req->headers_offset = control_data.headers - wrk->header_list;
  req->headers_len = control_data.headers_len;
  req->status_code = http_sc_by_u16 (control_data.wire_status);
  req->body_len = 0;
  req->content_len_header_index = control_data.content_len_header_index;

  /* Informational do not start body or complete the response */
  if (control_data.wire_status < 200)
    {
      if (control_data.content_len_header_index != ~0 || (req->req_flags & HTTP_REQ_F_PEER_CLOSED))
	http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
      else
	{
	  http_response_rx_stat_inc (hc->c_thread_index, HTTP_VERSION_2, req->status_code);
	  if (req->tx_buf.vft && http_buffer_bytes_left (&req->tx_buf))
	    http_req_state_change (req, req->req_flags & HTTP_REQ_F_TX_STREAMING ?
					  HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA :
					  HTTP_REQ_STATE_APP_IO_MORE_DATA);
	  if (control_data.wire_status == 100)
	    http_req_notify_continue (req);
	}
      return HTTP_SM_STOP;
    }

  bool success = http_status_is_success (req->status_code);
  /* Rejections may stop the upload; successful responses can be full-duplex. */
  bool expecting = (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE) && req->tx_buf.vft;
  if ((expecting && !(req->req_flags & HTTP_REQ_F_TX_BODY_STARTED)) ||
      (!success && (expecting || http_req_tx_streaming_pending (req))))
    {
      http2_req_cancel_tx (hc, req);
      if (req->req_flags & HTTP_REQ_F_TX_STREAMING)
	http2_schedule_end_stream (hc, req->stream_id);
      else
	req->req_flags |= HTTP_REQ_F_TX_ABORT_PENDING;
      req->stream_state = req->req_flags & HTTP_REQ_F_PEER_CLOSED ? HTTP2_STREAM_STATE_CLOSED :
								    HTTP2_STREAM_STATE_HALF_CLOSED;
    }

  if ((req->req_flags & HTTP_REQ_F_IS_TUNNEL) && success)
    {
      new_state = http_req_connect_tunnel_state (hc, req);
      http_io_as_add_want_read_ntf (req);
      if (transport_connection_is_descheduled (&req->connection))
	transport_connection_reschedule (&req->connection);
      /* cleanup some stuff we don't need anymore in tunnel mode */
      vec_free (req->headers);
    }
  else
    {
      /* failed CONNECT is ordinary HTTP response */
      req->req_flags &= ~HTTP_REQ_F_IS_TUNNEL;
      if (req->content_len_header_index != ~0 && http_parse_content_length (req, wrk->header_list))
	{
	  http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
	  return HTTP_SM_STOP;
	}
      if (req->method == HTTP_REQ_HEAD)
	{
	  http_response_rx_stat_inc (hc->c_thread_index, HTTP_VERSION_2, req->status_code);
	  req->to_recv = 0;
	  if (http_stage_bodyless_reply (req, wrk->header_list))
	    {
	      http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
	      return HTTP_SM_STOP;
	    }
	  req->req_flags |= HTTP_REQ_F_RX_HEADERS_RECEIVED;
	  http_req_state_change (req, HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA);
	  /* Share DATA completion and pending-upload handling for HEADERS END_STREAM. */
	  req->payload = 0;
	  req->payload_len = 0;
	  return req->req_flags & HTTP_REQ_F_PEER_CLOSED ? HTTP_SM_CONTINUE : HTTP_SM_STOP;
	}
      if (req->status_code == HTTP_STATUS_NO_CONTENT ||
	  req->status_code == HTTP_STATUS_NOT_MODIFIED)
	req->body_len = 0;
      http_body_start_rx (req);
      if (req->req_flags & HTTP_REQ_F_PEER_CLOSED)
	{
	  if (req->body_len)
	    {
	      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
	      return HTTP_SM_STOP;
	    }
	  if (transport_connection_is_descheduled (&req->connection))
	    transport_connection_reschedule (&req->connection);
	  if (req->tx_buf.vft)
	    http_req_rx_mark_eof (req);
	  else
	    http2_conn_reset_req (hc, req, hc->c_thread_index);
	}
      else
	{
	  new_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
	  if (req->content_len_header_index == ~0 && req->status_code != HTTP_STATUS_NO_CONTENT &&
	      req->status_code != HTTP_STATUS_NOT_MODIFIED)
	    {
	      req->req_flags |= HTTP_REQ_F_RX_STREAMING;
	      http_body_start_rx (req);
	      new_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA;
	    }
	  http_io_as_add_want_read_ntf (req);
	}
    }
  http_response_rx_stat_inc (hc->c_thread_index, HTTP_VERSION_2, req->status_code);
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
  req->req_flags |= HTTP_REQ_F_RX_HEADERS_RECEIVED;
  if (http_req_state_is_udp_tunnel (new_state))
    req->capsule_rx = (http_capsule_rx_ctx_t) {};
  http_app_worker_rx_notify (req);
  http_req_state_change (req, new_state);
  if (new_state == HTTP_REQ_STATE_WAIT_APP_METHOD)
    http_req_close_cancelled_fifo (req);

  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_wait_transport_method (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp,
				       http2_error_t *error)
{
  hpack_request_control_data_t control_data;
  http_msg_t msg;
  http_status_code_t early_status;
  http_req_state_t new_state = HTTP_REQ_STATE_WAIT_APP_REPLY;
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);

  *error = hpack_parse_request (req->payload, req->payload_len, wrk->header_list,
				hc->settings.max_header_list_size, &control_data, &req->headers,
				&hc->decoder_dynamic_table);
  if (*error != HTTP2_ERROR_NO_ERROR)
    {
      if (*error == HTTP2_ERROR_PROTOCOL_ERROR)
	{
	  http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
	  *error = HTTP2_ERROR_NO_ERROR;
	  return HTTP_SM_STOP;
	}
      if (*error == HTTP2_ERROR_DECODED_HEADER_LIMIT)
	{
	  http_error_stat_inc (hc->c_thread_index, HTTP_VERSION_2, HTTP_ERROR_STAT_HEADER_LIMIT);
	  *error = HTTP2_ERROR_NO_ERROR;
	  http2_respond_early (hc, req, HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
	  return HTTP_SM_STOP;
	}
      HTTP_DBG_DETAIL ("hpack_parse_request failed");
      return HTTP_SM_ERROR;
    }

  HTTP_DBG_DETAIL ("decompressed headers size %u", control_data.headers_len);
  HTTP_DBG_DETAIL ("dynamic table size %u", hc->decoder_dynamic_table.used);

  req->control_data_len = control_data.control_data_len;
  req->headers_offset = control_data.headers - wrk->header_list;
  req->headers_len = control_data.headers_len;
  req->body_len = 0;
  req->content_len_header_index = control_data.content_len_header_index;

  req->app_reply_next_state = HTTP_REQ_STATE_APP_IO_MORE_DATA;

  if (hpack_validate_request_pseudo_headers (&control_data, hc->settings.enable_connect_protocol))
    {
      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
      return HTTP_SM_STOP;
    }
  req->method = control_data.method;
  if (req->content_len_header_index != ~0)
    {
      if (http_parse_content_length (req, wrk->header_list))
	{
	  http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
	  return HTTP_SM_STOP;
	}
    }
  bool body_missing = (req->req_flags & HTTP_REQ_F_PEER_CLOSED) && req->body_len;
  if (!body_missing)
    {
      http_message_stat_inc (hc->c_thread_index, HTTP_VERSION_2,
			     HTTP_MESSAGE_STAT_REQUESTS_RECEIVED);
      if (PREDICT_FALSE (http_access_log_is_enabled (hc)))
	http_access_log_start_multiplexed (hc, req, clib_net_to_host_u32 (req->stream_id),
					   &control_data);
    }
  if ((control_data.parsed_bitmap & HPACK_PSEUDO_HEADER_SCHEME_PARSED) &&
      control_data.scheme == HTTP_URL_SCHEME_UNKNOWN)
    {
      early_status = HTTP_STATUS_MISDIRECTED_REQUEST;
      goto early_response;
    }
  if (control_data.method == HTTP_REQ_UNKNOWN)
    {
      early_status = HTTP_STATUS_NOT_IMPLEMENTED;
      goto early_response;
    }
  if (control_data.method == HTTP_REQ_CONNECT)
    {
      req->app_reply_next_state = HTTP_REQ_STATE_TUNNEL;
      if (control_data.parsed_bitmap & HPACK_PSEUDO_HEADER_PROTOCOL_PARSED)
	{
	  /* extended CONNECT (RFC8441), parse protocol header value */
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
	    early_status = HTTP_STATUS_NOT_IMPLEMENTED;
	    goto early_response;
	  }
	  if (req->upgrade_proto == HTTP_UPGRADE_PROTO_CONNECT_UDP)
	    {
	      http_access_log_set_udp_format (req, false);
	      if (hc->flags & HTTP_CONN_F_UDP_TUNNEL_DGRAM)
		req->app_reply_next_state = HTTP_REQ_STATE_UDP_TUNNEL;
	    }
	}
      else
	{
	  req->upgrade_proto = HTTP_UPGRADE_PROTO_NA;
	}

      req->req_flags |= HTTP_REQ_F_IS_TUNNEL;
      http_io_as_add_want_read_ntf (req);
    }
  else if (control_data.method == HTTP_REQ_CONNECT_UDP)
    {
      if (!(hc->flags & HTTP_CONN_F_CONNECT_UDP_DRAFT03))
	{
	  HTTP_DBG_DETAIL ("CONNECT-UDP method but masque-connect-udp-draft-03 not enabled");
	  early_status = HTTP_STATUS_NOT_IMPLEMENTED;
	  goto early_response;
	}
      req->req_flags |= HTTP_REQ_F_IS_TUNNEL;
      bool draft03 = control_data.scheme != HTTP_URL_SCHEME_HTTPS;
      http_access_log_set_udp_format (req, draft03);
      if (!(hc->flags & HTTP_CONN_F_UDP_TUNNEL_DGRAM))
	req->app_reply_next_state = HTTP_REQ_STATE_TUNNEL;
      /* HTTPS form uses RFC capsules with authority routing. */
      else
	req->app_reply_next_state =
	  draft03 ? HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03 : HTTP_REQ_STATE_UDP_TUNNEL;
      req->upgrade_proto = HTTP_UPGRADE_PROTO_NA;
      http_io_as_add_want_read_ntf (req);
    }

  if (control_data.content_len_header_index != ~0)
    {
      http_body_start_rx (req);
      if (req->req_flags & HTTP_REQ_F_PEER_CLOSED)
	{
	  if (body_missing)
	    {
	      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
	      return HTTP_SM_STOP;
	    }
	}
      else if (req->body_len || !http2_req_can_stage_tunnel_rx (req))
	{
	  new_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
	  http_io_as_add_want_read_ntf (req);
	}
    }
  else if (!(req->req_flags & (HTTP_REQ_F_IS_TUNNEL | HTTP_REQ_F_PEER_CLOSED)))
    {
      req->req_flags |= HTTP_REQ_F_RX_STREAMING;
      http_body_start_rx (req);
      new_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA;
      http_io_as_add_want_read_ntf (req);
    }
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
  msg.data.body_offset = req->control_data_len;
  msg.data.body_len = req->body_len;
  msg.data.upgrade_proto = req->upgrade_proto;

  svm_fifo_seg_t segs[2] = { { (u8 *) &msg, sizeof (msg) },
			     { wrk->header_list, req->control_data_len } };
  HTTP_DBG_DETAIL ("%U", format_http_bytes, wrk->header_list, (uword) req->control_data_len);
  http_io_as_write_segs (req, segs, 2, 0);
  if (new_state == HTTP_REQ_STATE_WAIT_APP_REPLY)
    http2_req_wait_app_reply (req);
  else
    http_req_state_change (req, new_state);
  req->req_flags |= HTTP_REQ_F_RX_HEADERS_RECEIVED;
  http_app_worker_rx_notify (req);

  if (clib_net_to_host_u32 (req->stream_id) > clib_net_to_host_u32 (hc->last_processed_stream_id))
    hc->last_processed_stream_id = req->stream_id;

  return HTTP_SM_STOP;

early_response:
  /* These responses take precedence over the missing-body stream error. */
  if (PREDICT_FALSE (body_missing && http_access_log_is_enabled (hc)))
    http_access_log_start_multiplexed (hc, req, clib_net_to_host_u32 (req->stream_id),
				       &control_data);
  http2_respond_early (hc, req, early_status);
  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_transport_io_drop (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp,
				   http2_error_t *error)
{
  ASSERT (hc->flags & HTTP_CONN_F_IS_SERVER);
  /* nothing to do here we just want drop data */
  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_transport_io_more_streaming_data (http_ctx_t *hc, http_ctx_t *req,
						  transport_send_params_t *sp, http2_error_t *error)
{
  if (req->payload_len > http_io_as_max_write (req))
    {
      http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
      return HTTP_SM_STOP;
    }
  if (req->payload_len)
    {
      http_body_bytes_add (hc, req, HTTP_STAT_RECEIVED,
			   http_io_as_write (req, req->payload, req->payload_len));
      http_app_worker_rx_notify (req);
    }
  if ((req->req_flags & HTTP_REQ_F_PEER_CLOSED) && http_req_rx_mark_eof (req))
    {
      http_body_finish (hc, req, HTTP_STAT_RECEIVED, HTTP_BODY_STAT_COMPLETED);
      http2_finish_upload_abort (hc, req);
      http_req_state_change (req, hc->flags & HTTP_CONN_F_IS_SERVER ?
				    HTTP_REQ_STATE_WAIT_APP_REPLY :
				    HTTP_REQ_STATE_IDLE);
      http_io_as_del_want_read_ntf (req);
      session_transport_closing_notify (&req->connection);
    }
  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_transport_io_more_data (http_ctx_t *hc, http_ctx_t *req,
					transport_send_params_t *sp, http2_error_t *error)
{
  u32 max_enq;

  if (req->payload_len > req->to_recv)
    {
      HTTP_DBG_DETAIL ("received more data than expected");
      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
      return HTTP_SM_STOP;
    }
  if (!(hc->flags & HTTP_CONN_F_IS_SERVER) && req->method == HTTP_REQ_HEAD &&
      !(req->req_flags & HTTP_REQ_F_PEER_CLOSED))
    return HTTP_SM_STOP;
  req->to_recv -= req->payload_len;
  if ((req->req_flags & HTTP_REQ_F_PEER_CLOSED) && req->to_recv != 0)
    {
      HTTP_DBG_LIFECYCLE ("peer closed stream but don't send all data");
      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
      return HTTP_SM_STOP;
    }
  max_enq = http_io_as_max_write (req);
  if (max_enq < req->payload_len)
    {
      HTTP_DBG_IO ("app's rx fifo full");
      http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
      return HTTP_SM_STOP;
    }
  if (req->payload_len)
    http_body_bytes_add (hc, req, HTTP_STAT_RECEIVED,
			 http_io_as_write (req, req->payload, req->payload_len));
  if (req->to_recv == 0)
    {
      http_body_finish (hc, req, HTTP_STAT_RECEIVED, HTTP_BODY_STAT_COMPLETED);
      if (hc->flags & HTTP_CONN_F_IS_SERVER)
	{
	  http2_req_wait_app_reply (req);
	}
      /* Keep the wire stream active after delivering the advertised body. */
      else if (req->req_flags & HTTP_REQ_F_PEER_CLOSED)
	{
	  /* we are done wait for the next app request */
	  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_METHOD);
	  if (transport_connection_is_descheduled (&req->connection))
	    transport_connection_reschedule (&req->connection);
	  if (req->tx_buf.vft)
	    http_req_rx_mark_eof (req);
	  else
	    http2_conn_reset_req (hc, req, hc->c_thread_index);
	  http_io_as_del_want_read_ntf (req);
	}
    }
  if (req->req_flags & HTTP_REQ_F_RX_REPLY_PENDING)
    {
      if (http_publish_bodyless_reply (req))
	{
	  http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
	  return HTTP_SM_STOP;
	}
      http_app_worker_rx_notify (req);
    }
  else if (req->payload_len)
    http_app_worker_rx_notify (req);
  if (req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD)
    http_req_close_cancelled_fifo (req);

  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_tunnel_rx (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp,
			   http2_error_t *error)
{
  u32 max_enq;

  HTTP_DBG_IO ("tunnel received data from peer %u", req->payload_len);
  if (req->req_flags & HTTP_REQ_F_APP_CLOSED && !(req->req_flags & HTTP_REQ_F_SHUTDOWN_TUNNEL))
    {
      HTTP_DBG_LIFECYCLE ("proxy app closed, going to reset stream");
      http2_stream_error (hc, req, HTTP2_ERROR_CONNECT_ERROR);
      return HTTP_SM_STOP;
    }

  max_enq = http_io_as_max_write (req);
  if (max_enq < req->payload_len)
    {
      HTTP_DBG_IO ("not enough space in app fifo (%u)", max_enq);
      http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
      return HTTP_SM_STOP;
    }
  http_access_log_body_bytes_add (req, HTTP_STAT_RECEIVED,
				  http_io_as_write (req, req->payload, req->payload_len));
  if (http2_req_uses_tunnel_rx_watermark (hc, req))
    http2_req_check_tunnel_win_update (hc, req);
  http_app_worker_rx_notify (req);

  http2_tunnel_rx_complete (hc, req);
  return HTTP_SM_STOP;
}

static_always_inline http_sm_result_t
http2_req_state_udp_tunnel_rx_inline (http_ctx_t *hc, http_ctx_t *req, u8 is_draft03, bool pending)
{
  http_capsule_rx_ctx_t *rx = &req->capsule_rx;
  u8 *p = req->payload;
  u8 update_window = 0;

  HTTP_DBG_IO ("udp tunnel received data from peer");

  if (req->payload_len == 0)
    goto check_fin;

  /* Capsules can span DATA frames (RFC 9297 section 3.1). */
  u8 *end = p + req->payload_len;
  while (p < end)
    {
      if (rx->state != HTTP_CAPSULE_RX_PAYLOAD && rx->state != HTTP_CAPSULE_RX_SKIP)
	{
	  switch (http_capsule_parse_header (rx, &p, end, is_draft03))
	    {
	    case HTTP_CAPSULE_INCOMPLETE:
	      update_window |= req->our_stream_window == 0;
	      goto check_fin;
	    case HTTP_CAPSULE_INVALID:
	      HTTP_DBG_DETAIL ("invalid capsule");
	      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
	      return HTTP_SM_STOP;
	    case HTTP_CAPSULE_SKIP:
	    case HTTP_CAPSULE_NO_ERROR:
	      break;
	    }
	}

      u32 n_read = clib_min (rx->value_left, (u64) (end - p));
      if (rx->state == HTTP_CAPSULE_RX_PAYLOAD)
	{
	  u32 dgram_size = sizeof (session_dgram_hdr_t) + rx->payload_len;
	  u32 staged_len = pending ? req->tunnel_rx_staged_len : 0;
	  u32 offset = staged_len + dgram_size - rx->value_left;
	  u32 space = http_io_as_max_write (req);
	  /* Include the preceding unpublished records and reserve the whole datagram. */
	  if (PREDICT_FALSE (space < staged_len || space - staged_len < dgram_size ||
			     http_io_as_rx_stage (req, offset, p, n_read)))
	    {
	      HTTP_DBG_IO ("skip datagram that cannot fit in app rx fifo (%u)", dgram_size);
	      rx->state = HTTP_CAPSULE_RX_SKIP;
	    }
	}
      if (rx->state == HTTP_CAPSULE_RX_SKIP)
	update_window = 1;

      p += n_read;
      rx->value_left -= n_read;
      if (rx->value_left)
	break;

      u8 deliver = rx->state == HTTP_CAPSULE_RX_PAYLOAD;
      rx->state = HTTP_CAPSULE_RX_TYPE;
      if (deliver)
	{
	  session_dgram_hdr_t hdr = { .data_length = rx->payload_len };
	  if (pending)
	    {
	      u32 staged_len = req->tunnel_rx_staged_len;
	      if (!http_io_as_rx_stage (req, staged_len, (const u8 *) &hdr, sizeof (hdr)))
		{
		  req->tunnel_rx_staged_len += sizeof (hdr) + rx->payload_len;
		  if (PREDICT_FALSE (req->access_log != 0))
		    req->access_log->udp_rx_staged_bytes += rx->payload_len;
		}
	      continue;
	    }
	  if (PREDICT_FALSE (
		http_io_as_rx_publish_with_header (req, &hdr, sizeof (hdr), hdr.data_length)))
	    {
	      update_window = 1;
	      continue;
	    }
	  http_access_log_body_bytes_add (req, HTTP_STAT_RECEIVED, hdr.data_length);
	  http_app_worker_rx_notify (req);
	}
    }

check_fin:
  if (PREDICT_FALSE ((req->req_flags & HTTP_REQ_F_PEER_CLOSED) &&
		     !http_capsule_rx_at_boundary (rx)))
    {
      HTTP_DBG_DETAIL ("END_STREAM truncates capsule");
      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
      return HTTP_SM_STOP;
    }
  if (pending)
    return HTTP_SM_STOP;

  /* Capsule parsing can consume credit without an app FIFO dequeue. */
  if (update_window ||
      (rx->state == HTTP_CAPSULE_RX_PAYLOAD && req->our_stream_window < rx->value_left))
    http2_req_schedule_win_update (hc, req);

  http2_tunnel_rx_complete (hc, req);
  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_udp_tunnel_rx (http_ctx_t *hc, http_ctx_t *req,
			       CLIB_UNUSED (transport_send_params_t *sp),
			       CLIB_UNUSED (http2_error_t *error))
{
  return http2_req_state_udp_tunnel_rx_inline (hc, req, 0, false);
}

static http_sm_result_t
http2_req_state_udp_tunnel_draft03_rx (http_ctx_t *hc, http_ctx_t *req,
				       CLIB_UNUSED (transport_send_params_t *sp),
				       CLIB_UNUSED (http2_error_t *error))
{
  return http2_req_state_udp_tunnel_rx_inline (hc, req, 1, false);
}

/*************************************/
/* request state machine handlers TX */
/*************************************/

static http_sm_result_t
http2_req_state_wait_app_reply (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp,
				http2_error_t *error)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http_ctx_t *he;
  http_req_state_t next_state = req->app_reply_next_state;
  bool accept_tunnel = http2_req_can_stage_tunnel_rx (req);
  u32 staged_len = req->tunnel_rx_staged_len;

  ASSERT (!clib_llist_elt_is_linked (req, stream_sched_list));

  if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
    {
      http_msg_t msg;
      /* A rejected CONNECT can carry a response body. */
      http_get_app_msg (req, &msg, 1);

      /* The scheduler remaps the app's legacy 101 reply to 200. */
      if (!http_status_is_success (msg.code) && msg.code != HTTP_STATUS_SWITCHING_PROTOCOLS)
	{
	  req->req_flags &= ~HTTP_REQ_F_IS_TUNNEL;
	  req->req_flags |= HTTP_REQ_F_TUNNEL_REJECTED;
	  accept_tunnel = false;
	  next_state = HTTP_REQ_STATE_APP_IO_MORE_DATA;
	}
      else if (accept_tunnel && staged_len)
	{
	  http_reply_framing_t framing;

	  if ((req->req_flags & HTTP_REQ_F_APP_CLOSED) &&
	      !(req->req_flags & HTTP_REQ_F_SHUTDOWN_TUNNEL))
	    {
	      http2_stream_error (hc, req, HTTP2_ERROR_CONNECT_ERROR);
	      return HTTP_SM_STOP;
	    }
	  if (http_reply_get_framing (req, &msg, &framing) ||
	      staged_len > http_io_as_max_write (req))
	    {
	      http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
	      return HTTP_SM_STOP;
	    }
	}
      http_access_log_accept_tunnel (req, next_state);
    }

  req->tunnel_rx_staged_len = 0;
  /* add response to stream scheduler */
  HTTP_DBG_IO ("req=%U adding to headers queue", HTTP_REQ_FMT_ARGS (req));
  he = clib_llist_elt (wrk->ctx_pool, hc->new_tx_streams);
  clib_llist_add_tail (wrk->ctx_pool, stream_sched_list, req, he);
  req->dispatch_headers_cb = http2_sched_dispatch_resp_headers;
  http2_conn_schedule (hc, hc->c_thread_index);

  http_req_state_change (req, next_state);
  http_req_deschedule (req, sp);

  if (accept_tunnel && staged_len)
    {
      session_t *as = session_get (req->c_s_index, req->c_thread_index);
      /* For UDP, a partial datagram stays unpublished at the new tail. */
      svm_fifo_enqueue_nocopy (as->rx_fifo, staged_len);
      if (PREDICT_FALSE (req->access_log != 0))
	http_access_log_body_bytes_add (req, HTTP_STAT_RECEIVED,
					http_req_state_is_udp_tunnel (next_state) ?
					  req->access_log->udp_rx_staged_bytes :
					  staged_len);
      http_app_worker_rx_notify (req);
    }
  if (http2_req_uses_tunnel_rx_watermark (hc, req))
    http2_req_check_tunnel_win_update (hc, req);
  else if (accept_tunnel)
    http2_req_schedule_win_update (hc, req);

  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_app_io_more_data (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp,
				  http2_error_t *error)
{
  ASSERT (!clib_llist_elt_is_linked (req, stream_sched_list));

  /* add data back to stream scheduler */
  HTTP_DBG_IO ("req=%U adding to data queue", HTTP_REQ_FMT_ARGS (req));
  http2_req_schedule_data_tx (hc, req);
  if (hc->peer_window > 0)
    http2_conn_schedule (hc, hc->c_thread_index);

  http_req_deschedule (req, sp);

  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_app_io_more_streaming_data (http_ctx_t *hc, http_ctx_t *req,
					    transport_send_params_t *sp, http2_error_t *error)
{
  /* shutdown can queue stream before pending app TX event is handled */
  if (!clib_llist_elt_is_linked (req, stream_sched_list))
    {
      HTTP_DBG_IO ("req=%U adding to data queue", HTTP_REQ_FMT_ARGS (req));
      http2_req_schedule_data_tx (hc, req);
      if (hc->peer_window > 0 || http2_req_tx_empty_eof (req))
	http2_conn_schedule (hc, hc->c_thread_index);
    }

  http_req_deschedule (req, sp);
  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_wait_app_method (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp,
				 http2_error_t *error)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http_ctx_t *he;

  if (PREDICT_FALSE (hc->last_opened_stream_id == HTTP2_MAX_STREAM_ID))
    {
      /* Reject the new request and let the app read any queued response. */
      http_req_deschedule (req, sp);
      http_io_as_drain_all (req);
      http2_stream_close (req, hc);
      http2_conn_maybe_retire (hc);
      return HTTP_SM_STOP;
    }

  ASSERT (!clib_llist_elt_is_linked (req, stream_sched_list));

  /* add response to stream scheduler */
  HTTP_DBG_IO ("req=%U adding to headers queue", HTTP_REQ_FMT_ARGS (req));
  he = clib_llist_elt (wrk->ctx_pool, hc->new_tx_streams);
  clib_llist_add_tail (wrk->ctx_pool, stream_sched_list, req, he);
  http2_conn_schedule (hc, hc->c_thread_index);

  u32 stream_id = http2_conn_get_next_stream_id (hc);
  http2_req_set_stream_id (req, hc, stream_id, 1);

  req->dispatch_headers_cb = http2_sched_dispatch_req_headers;
  http_req_state_change (req, HTTP_REQ_STATE_APP_IO_MORE_DATA);
  http_req_deschedule (req, sp);

  return HTTP_SM_STOP;
}

static http_sm_result_t
http2_req_state_tunnel_tx (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp,
			   http2_error_t *error)
{
  HTTP_DBG_IO ("tunnel received data from app");

  /* zero-copy proxy app can program new tx event before we were able to send
   * previous payload, because fifos are shared, UDP/TCP clears evt on rx and
   * proxy app program new tx evt for http */
  if (clib_llist_elt_is_linked (req, stream_sched_list))
    {
      if (!hc->peer_window && http2_req_tx_empty_dgram (req))
	http2_conn_schedule (hc, hc->c_thread_index);
      http_req_deschedule (req, sp);
      return HTTP_SM_STOP;
    }

  /* add data back to stream scheduler */
  HTTP_DBG_IO ("req=%U adding to data queue", HTTP_REQ_FMT_ARGS (req));
  http2_req_schedule_data_tx (hc, req);
  if (hc->peer_window > 0 || http2_req_tx_empty_dgram (req))
    http2_conn_schedule (hc, hc->c_thread_index);

  http_req_deschedule (req, sp);

  return HTTP_SM_STOP;
}

/*************************/
/* request state machine */
/*************************/

typedef http_sm_result_t (*http2_sm_handler) (http_ctx_t *hc, http_ctx_t *req,
					      transport_send_params_t *sp, http2_error_t *error);

static http2_sm_handler tx_state_funcs[HTTP_REQ_N_STATES] = {
  0, /* idle */
  http2_req_state_wait_app_method,
  0, /* wait transport reply */
  0, /* transport io more data */
  0, /* wait transport method */
  http2_req_state_wait_app_reply,
  http2_req_state_app_io_more_data,
  http2_req_state_tunnel_tx, /* we use different scheduler data dispatch cb */
  http2_req_state_tunnel_tx, /* we use different scheduler data dispatch cb */
  http2_req_state_tunnel_tx, /* we use different scheduler data dispatch cb */
  http2_req_state_app_io_more_streaming_data,
  0, /* transport io drop */
};

static http2_sm_handler rx_state_funcs[HTTP_REQ_N_STATES] = {
  0, /* idle */
  0, /* wait app method */
  http2_req_state_wait_transport_reply,
  http2_req_state_transport_io_more_data,
  http2_req_state_wait_transport_method,
  0, /* wait app reply */
  0, /* app io more data */
  http2_req_state_tunnel_rx,
  http2_req_state_udp_tunnel_rx,
  http2_req_state_udp_tunnel_draft03_rx,
  0, /* app io more streaming data */
  http2_req_state_transport_io_drop,
  http2_req_state_transport_io_more_streaming_data,
};

static_always_inline int
http2_req_state_is_tx_valid (http_ctx_t *req)
{
  return tx_state_funcs[req->req_state] ? 1 : 0;
}

static_always_inline int
http2_req_state_is_rx_valid (http_ctx_t *req)
{
  return rx_state_funcs[req->req_state] ? 1 : 0;
}

static_always_inline http2_error_t
http2_req_run_state_machine (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp, u8 is_tx)
{
  http_sm_result_t res;
  http2_error_t error;

  do
    {
      if (is_tx)
	res = tx_state_funcs[req->req_state](hc, req, sp, &error);
      else
	res = rx_state_funcs[req->req_state](hc, req, 0, &error);

      if (res == HTTP_SM_ERROR)
	{
	  HTTP_DBG_DETAIL ("protocol error %U", format_http2_error, error);
	  return error;
	}
    }
  while (res == HTTP_SM_CONTINUE);

  return HTTP2_ERROR_NO_ERROR;
}

/******************/
/* frame handlers */
/******************/

static_always_inline http2_error_t
http2_req_rx_empty_eof (http_ctx_t *hc, http_ctx_t *req)
{
  if (req->req_state != HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA &&
      req->req_state != HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA)
    return HTTP2_ERROR_NO_ERROR;
  req->payload = 0;
  req->payload_len = 0;
  return http2_req_run_state_machine (hc, req, 0, 0);
}

static http2_error_t
http2_receive_header_block (http_ctx_t *hc, http_ctx_t *req, u8 *payload, u32 payload_len)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http2_error_t rv;

  /* Refused and reset streams can still update the connection's HPACK table. */
  if (!req)
    return hpack_discard_header_block (payload, payload_len, &hc->decoder_dynamic_table);
  if (!(req->req_flags & HTTP_REQ_F_RX_TRAILERS))
    {
      req->payload = payload;
      req->payload_len = payload_len;
      return http2_req_run_state_machine (hc, req, 0, 0);
    }

  rv = hpack_parse_trailers (payload, payload_len, wrk->header_list,
			     hc->settings.max_header_list_size, &hc->decoder_dynamic_table);
  if (rv != HTTP2_ERROR_NO_ERROR && rv != HTTP2_ERROR_PROTOCOL_ERROR)
    return rv;
  if (rv == HTTP2_ERROR_PROTOCOL_ERROR || !(req->req_flags & HTTP_REQ_F_PEER_CLOSED) ||
      (req->content_len_header_index != ~0 && req->to_recv &&
       !(req->req_flags & HTTP_REQ_F_RX_BODY_ABORTED)))
    {
      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
      return HTTP2_ERROR_NO_ERROR;
    }
  /* END_STREAM on fragmented trailers takes effect after the full field block
   * has been validated, transport EOF before CONTINUATION must still reset RX */
  req->stream_state = (hc->flags & HTTP_CONN_F_IS_SERVER) || req->tx_buf.vft ?
			HTTP2_STREAM_STATE_HALF_CLOSED :
			HTTP2_STREAM_STATE_CLOSED;
  return http2_req_rx_empty_eof (hc, req);
}

static http2_error_t
http2_handle_headers_frame (http_ctx_t *hc, http2_frame_header_t *fh)
{
  http_ctx_t *req;
  u8 *rx_buf, *headers_start;
  u32 headers_len, stream_id_ho;
  uword n_del, n_dec;
  http2_error_t rv;

  req = http2_conn_get_req (hc, fh->stream_id);
  /* A known-length client response can have completed before its trailers. */
  if (!(hc->flags & HTTP_CONN_F_IS_SERVER) && req && req->stream_state == HTTP2_STREAM_STATE_IDLE)
    req = 0;
  if (req && (req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED))
    {
      if (req->req_flags & (HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_IS_TUNNEL))
	{
	  http2_stream_error (hc, req, HTTP2_ERROR_STREAM_CLOSED);
	  req = 0;
	}
      else
	{
	  req->req_flags |= HTTP_REQ_F_RX_TRAILERS;
	  if (fh->flags & HTTP2_FRAME_FLAG_END_STREAM)
	    req->req_flags |= HTTP_REQ_F_PEER_CLOSED;
	}
      goto read_headers;
    }
  if (hc->flags & HTTP_CONN_F_IS_SERVER)
    {
      stream_id_ho = clib_net_to_host_u32 (fh->stream_id);
      /* streams initiated by client must use odd-numbered stream id */
      if ((stream_id_ho & 1) == 0)
	{
	  HTTP_DBG_DETAIL ("invalid stream id %u", stream_id_ho);
	  return HTTP2_ERROR_PROTOCOL_ERROR;
	}
      /* stream id must be greater than all streams that client has opened */
      if (stream_id_ho <= hc->last_opened_stream_id)
	{
	  HTTP_DBG_DETAIL ("closed stream id %u", stream_id_ho);
	  return HTTP2_ERROR_STREAM_CLOSED;
	}
      hc->last_opened_stream_id = stream_id_ho;
      if (hc->req_num == hc->settings.max_concurrent_streams)
	{
	  HTTP_DBG_DETAIL ("SETTINGS_MAX_CONCURRENT_STREAMS exceeded");
	  http_stream_stat_inc (hc->c_thread_index, HTTP_VERSION_2,
				HTTP_STREAM_STAT_PEER_STREAM_REFUSED);
	  http2_schedule_rst_stream (hc, fh->stream_id, HTTP2_ERROR_REFUSED_STREAM);
	  goto read_headers;
	}
      u32 hc_index = hc->hc_hc_index;
      clib_thread_index_t thread_index = hc->c_thread_index;
      req = http2_conn_alloc_req (hc_index, thread_index, 0);
      /* pool grow, regrab connection */
      hc = http_ctx_get_w_thread (hc_index, thread_index);
      http2_req_set_stream_id (req, hc, fh->stream_id, 0);
      if (http_conn_accept_request (hc, req, 1))
	{
	  http2_conn_free_req (hc, req, hc->c_thread_index);
	  return HTTP2_ERROR_INTERNAL_ERROR;
	}
      http_req_state_change (req, HTTP_REQ_STATE_WAIT_TRANSPORT_METHOD);
      req->stream_state = HTTP2_STREAM_STATE_OPEN;
      if (!(hc->flags & HTTP_CONN_F_HAS_REQUEST))
	{
	  hc->flags |= HTTP_CONN_F_HAS_REQUEST;
	  http2_init_hpack_decoder (hc);
	}
      if (fh->flags & HTTP2_FRAME_FLAG_END_STREAM)
	{
	  req->req_flags |= HTTP_REQ_F_PEER_CLOSED;
	  req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
	}
    }
  else
    {
      if (!req)
	{
	  stream_id_ho = clib_net_to_host_u32 (fh->stream_id);
	  if (!(stream_id_ho & 1) || stream_id_ho > hc->last_opened_stream_id)
	    return HTTP2_ERROR_PROTOCOL_ERROR;
	}

      if (req && !http2_req_state_is_rx_valid (req))
	{
	  if (req->req_state == HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA ||
	      (req->req_state == HTTP_REQ_STATE_APP_IO_MORE_DATA &&
	       (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE)))
	    http_req_state_change (req, HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY);
	  else if (req->req_state == HTTP_REQ_STATE_APP_IO_MORE_DATA)
	    {
	      /* client can receive error response from server when still
	       * sending content */
	      HTTP_DBG_IO ("server send response while client sending data");
	      http_io_as_drain_all (req);
	      hc->state = HTTP_CONN_STATE_CLOSED;
	      http_req_state_change (req, HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY);
	    }
	  else
	    return HTTP2_ERROR_INTERNAL_ERROR;
	}

      if (req && (fh->flags & HTTP2_FRAME_FLAG_END_STREAM))
	{
	  req->req_flags |= HTTP_REQ_F_PEER_CLOSED;
	  req->stream_state =
	    req->tx_buf.vft ? HTTP2_STREAM_STATE_HALF_CLOSED : HTTP2_STREAM_STATE_CLOSED;
	}
    }

read_headers:
  if (!(fh->flags & HTTP2_FRAME_FLAG_END_HEADERS))
    {
      HTTP_DBG_IO ("fragmented headers stream id %u", clib_net_to_host_u32 (fh->stream_id));
      hc->rx_expect = HTTP2_RX_EXPECT_CONTINUATION;
      hc->continuation_stream_id = fh->stream_id;
      vec_validate (hc->unparsed_headers, clib_max (fh->length, 1) - 1);
      vec_set_len (hc->unparsed_headers, fh->length);
      if (fh->length)
	http_io_ts_read (hc, hc->unparsed_headers, fh->length, 0);
      rv = http2_frame_read_headers (&headers_start, &headers_len, hc->unparsed_headers, fh->length,
				     fh->flags);
      if (rv != HTTP2_ERROR_NO_ERROR)
	return rv;

      /* in case frame has padding */
      if (PREDICT_FALSE (headers_start != hc->unparsed_headers))
	{
	  n_dec = fh->length - headers_len;
	  n_del = headers_start - hc->unparsed_headers;
	  n_dec -= n_del;
	  vec_delete (hc->unparsed_headers, n_del, 0);
	  vec_dec_len (hc->unparsed_headers, n_dec);
	}

      return HTTP2_ERROR_EXPECT_CONTINUATION;
    }

  rx_buf = http_get_rx_buf_len (hc, clib_max (fh->length, 1));
  if (fh->length)
    http_io_ts_read (hc, rx_buf, fh->length, 0);

  rv = http2_frame_read_headers (&headers_start, &headers_len, rx_buf, fh->length, fh->flags);
  if (rv != HTTP2_ERROR_NO_ERROR)
    return rv;

  return http2_receive_header_block (hc, req, headers_start, headers_len);
}

static http2_error_t
http2_handle_continuation_frame (http_ctx_t *hc, http2_frame_header_t *fh)
{
  http_ctx_t *req;
  u8 *p;
  http2_error_t rv = HTTP2_ERROR_NO_ERROR;

  if (fh->stream_id != hc->continuation_stream_id)
    {
      HTTP_DBG_DETAIL ("invalid stream id %u", clib_net_to_host_u32 (fh->stream_id));
      return HTTP2_ERROR_PROTOCOL_ERROR;
    }

  /* limit how much we can buffer, max_header_list_size should be fine even for compressed headers,
   * worst case we fail during decompression. A field block that is not decompressed leaves the
   * decoder out of sync, so it is a compression error (RFC 9113 Section 4.3) */
  if ((vec_len (hc->unparsed_headers) + fh->length) > hc->settings.max_header_list_size)
    {
      vec_free (hc->unparsed_headers);
      return HTTP2_ERROR_ENCODED_HEADER_LIMIT;
    }

  vec_add2 (hc->unparsed_headers, p, fh->length);
  if (fh->length)
    http_io_ts_read (hc, p, fh->length, 0);

  if (fh->flags & HTTP2_FRAME_FLAG_END_HEADERS)
    {
      req = http2_conn_get_req (hc, fh->stream_id);
      hc->rx_expect = HTTP2_RX_EXPECT_DEFAULT;
      if (!(hc->flags & HTTP_CONN_F_IS_SERVER) && req &&
	  req->stream_state == HTTP2_STREAM_STATE_IDLE)
	req = 0;
      rv =
	http2_receive_header_block (hc, req, hc->unparsed_headers, vec_len (hc->unparsed_headers));
      vec_free (hc->unparsed_headers);
    }

  return rv;
}

static http2_error_t
http2_handle_data_frame (http_ctx_t *hc, http2_frame_header_t *fh)
{
  http_ctx_t *req;
  u8 *rx_buf;
  http2_error_t rv;
  bool pending_tunnel;

  if (fh->stream_id == 0)
    {
      HTTP_DBG_DETAIL ("DATA frame with stream id 0");
      return HTTP2_ERROR_PROTOCOL_ERROR;
    }

  /* DATA consumes connection credit even when its stream has already closed */
  if (fh->length > hc->our_window)
    return HTTP2_ERROR_FLOW_CONTROL_ERROR;
  hc->our_window -= fh->length;

  req = http2_conn_get_req (hc, fh->stream_id);

  if (!req || req->stream_state == HTTP2_STREAM_STATE_IDLE)
    {
      if (clib_net_to_host_u32 (fh->stream_id) <= hc->last_opened_stream_id)
	{
	  HTTP_DBG_IO ("stream %u closed, ignoring frame", clib_net_to_host_u32 (fh->stream_id));
	  http_io_ts_drain (hc, fh->length);
	  http2_schedule_protocol_rst_stream (hc, fh->stream_id, HTTP2_ERROR_STREAM_CLOSED);
	  return HTTP2_ERROR_NO_ERROR;
	}
      else
	return HTTP2_ERROR_PROTOCOL_ERROR;
    }

  pending_tunnel = http2_req_is_pending_tunnel (req);

  /* A locally half-closed tunnel can still receive DATA. */
  if ((req->req_flags & HTTP_REQ_F_PEER_CLOSED) ||
      ((pending_tunnel || !(req->req_flags & HTTP_REQ_F_IS_TUNNEL)) &&
       (hc->flags & HTTP_CONN_F_IS_SERVER) && req->stream_state != HTTP2_STREAM_STATE_OPEN))
    {
      HTTP_DBG_DETAIL ("error: stream already half-closed");
      http_io_ts_drain (hc, fh->length);
      http2_stream_error (hc, req, HTTP2_ERROR_STREAM_CLOSED);
      return HTTP2_ERROR_NO_ERROR;
    }

  if (!(hc->flags & HTTP_CONN_F_IS_SERVER) && !(req->req_flags & HTTP_REQ_F_RX_HEADERS_RECEIVED))
    {
      http_io_ts_drain (hc, fh->length);
      http2_stream_error (hc, req, HTTP2_ERROR_PROTOCOL_ERROR);
      return HTTP2_ERROR_NO_ERROR;
    }

  if (fh->length > req->our_stream_window)
    {
      /* RFC 9113 section 6.9.3 permits a stream error while the peer applies
       * a reduction in SETTINGS_INITIAL_WINDOW_SIZE. */
      HTTP_DBG_DETAIL ("error: peer violated stream flow control, stream window %u exceeded",
		       req->our_stream_window);
      http_io_ts_drain (hc, fh->length);
      http2_stream_error (hc, req, HTTP2_ERROR_FLOW_CONTROL_ERROR);
      return HTTP2_ERROR_NO_ERROR;
    }
  req->our_stream_window -= fh->length;

  /* Discard DATA while replying to a rejected tunnel or an unfinished request. */
  if ((hc->flags & HTTP_CONN_F_IS_SERVER) &&
      ((req->req_flags & (HTTP_REQ_F_TUNNEL_REJECTED | HTTP_REQ_F_RX_BODY_ABORTED)) ||
       ((req->req_flags & HTTP_REQ_F_RX_STREAMING) && !(req->req_flags & HTTP_REQ_F_RX_EOF) &&
	req->req_state != HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA)))
    {
      if (fh->flags & HTTP2_FRAME_FLAG_END_STREAM)
	{
	  req->req_flags |= HTTP_REQ_F_PEER_CLOSED;
	  req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
	}
      http_io_ts_drain (hc, fh->length);
      return HTTP2_ERROR_NO_ERROR;
    }

  if (fh->flags & HTTP2_FRAME_FLAG_END_STREAM)
    {
      HTTP_DBG_LIFECYCLE ("END_STREAM flag set");
      req->req_flags |= HTTP_REQ_F_PEER_CLOSED;
      if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
	{
	  /* peer can initiate or confirm tunnel close */
	  req->stream_state =
	    req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED ?
	      HTTP2_STREAM_STATE_CLOSED :
	      HTTP2_STREAM_STATE_HALF_CLOSED;
	  /* final DATA frame could be empty */
	  if (fh->length == 0)
	    {
	      http_req_state_t tunnel_state =
		pending_tunnel ? req->app_reply_next_state : req->req_state;
	      if (http_req_state_is_udp_tunnel (tunnel_state))
		{
		  req->payload_len = 0;
		  http2_req_state_udp_tunnel_rx_inline (
		    hc, req, tunnel_state == HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03, pending_tunnel);
		  return HTTP2_ERROR_NO_ERROR;
		}
	      if (!pending_tunnel)
		http2_tunnel_rx_complete (hc, req);
	      return HTTP2_ERROR_NO_ERROR;
	    }
	}
      else
	req->stream_state = (hc->flags & HTTP_CONN_F_IS_SERVER) || req->tx_buf.vft ?
			      HTTP2_STREAM_STATE_HALF_CLOSED :
			      HTTP2_STREAM_STATE_CLOSED;
    }

  if (fh->length == 0)
    {
      HTTP_DBG_IO ("zero length payload");
      if (fh->flags & HTTP2_FRAME_FLAG_END_STREAM)
	return http2_req_rx_empty_eof (hc, req);
      return HTTP2_ERROR_NO_ERROR;
    }

  if (!pending_tunnel && !http2_req_state_is_rx_valid (req))
    {
      HTTP_DBG_DETAIL ("unexpected DATA frame");
      return HTTP2_ERROR_PROTOCOL_ERROR;
    }

  rx_buf = http_get_rx_buf_len (hc, fh->length);
  http_io_ts_read (hc, rx_buf, fh->length, 0);

  rv = http2_frame_read_data (&req->payload, &req->payload_len, rx_buf,
			      fh->length, fh->flags);
  if (rv != HTTP2_ERROR_NO_ERROR)
    return rv;

  if (pending_tunnel)
    {
      if (http_req_state_is_udp_tunnel (req->app_reply_next_state))
	http2_req_state_udp_tunnel_rx_inline (
	  hc, req, req->app_reply_next_state == HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03, true);
      else if (http_io_as_rx_stage (req, req->tunnel_rx_staged_len, req->payload, req->payload_len))
	http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
      else
	req->tunnel_rx_staged_len += req->payload_len;
      return HTTP2_ERROR_NO_ERROR;
    }

  if (fh->length > req->payload_len &&
      ((req->req_flags & HTTP_REQ_F_RX_STREAMING) || req->req_state == HTTP_REQ_STATE_TUNNEL ||
       http_req_state_is_udp_tunnel (req->req_state)) &&
      !http2_req_uses_tunnel_rx_watermark (hc, req))
    http2_req_schedule_win_update (hc, req);

  HTTP_DBG_IO ("req=%U run state machine '%U'", HTTP_REQ_FMT_ARGS (req), format_http_req_state,
	       req->req_state);
  bool window_exhausted = !req->our_stream_window && !(req->req_flags & HTTP_REQ_F_PEER_CLOSED);
  rv = http2_req_run_state_machine (hc, req, 0, 0);
  if (PREDICT_FALSE (window_exhausted && rv == HTTP2_ERROR_NO_ERROR))
    {
      /* The state machine can complete or reset the stream. */
      req = http2_conn_get_req (hc, fh->stream_id);
      if (req && req->stream_state != HTTP2_STREAM_STATE_CLOSED &&
	  req->req_state != HTTP_REQ_STATE_TRANSPORT_IO_DROP && http2_req_state_is_rx_valid (req) &&
	  !http2_req_get_win_increment (req))
	http_io_as_note_fifo_blocked (req, HTTP_VERSION_2);
    }
  return rv;
}

static http2_error_t
http2_handle_window_update_frame (http_ctx_t *hc, http2_frame_header_t *fh)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u8 *rx_buf;
  u32 win_increment;
  http2_error_t rv;
  http_ctx_t *req;

  if (fh->length != HTTP2_WINDOW_UPDATE_LENGTH)
    {
      HTTP_DBG_DETAIL ("invalid payload length");
      return HTTP2_ERROR_FRAME_SIZE_ERROR;
    }

  rx_buf = http_get_rx_buf_len (hc, fh->length);
  http_io_ts_read (hc, rx_buf, fh->length, 0);

  rv = http2_frame_read_window_update (&win_increment, rx_buf, fh->length);
  if (rv != HTTP2_ERROR_NO_ERROR)
    {
      HTTP_DBG_DETAIL ("invalid WINDOW_UPDATE frame (stream id %u)",
		       clib_net_to_host_u32 (fh->stream_id));
      /* error on the connection flow-control window is connection error */
      if (fh->stream_id == 0)
	return rv;
      /* otherwise it is stream error */
      req = http2_conn_get_req (hc, fh->stream_id);
      if (!req)
	http2_schedule_protocol_rst_stream (hc, fh->stream_id, rv);
      else
	http2_stream_error (hc, req, rv);
      return HTTP2_ERROR_NO_ERROR;
    }

  HTTP_DBG_IO ("WINDOW_UPDATE %u (stream id %u)", win_increment,
	       clib_net_to_host_u32 (fh->stream_id));
  if (fh->stream_id == 0)
    {
      if (win_increment > (HTTP2_WIN_SIZE_MAX - hc->peer_window))
	return HTTP2_ERROR_FLOW_CONTROL_ERROR;
      hc->peer_window += win_increment;
      hc->h2_conn_window_blocked = 0;
      /* reschedule connection if we have pending data */
      if (!clib_llist_is_empty (wrk->ctx_pool, stream_sched_list,
				clib_llist_elt (wrk->ctx_pool, hc->old_tx_streams)))
	http2_conn_schedule (hc, hc->c_thread_index);
    }
  else
    {
      req = http2_conn_get_req (hc, fh->stream_id);
      if (!req)
	{
	  if (clib_net_to_host_u32 (fh->stream_id) > hc->last_opened_stream_id)
	    {
	      HTTP_DBG_DETAIL ("received WINDOW_UPDATE frame on idle stream (stream id %u)",
			       clib_net_to_host_u32 (fh->stream_id));
	      return HTTP2_ERROR_PROTOCOL_ERROR;
	    }
	  /* ignore window update on closed stream */
	  return HTTP2_ERROR_NO_ERROR;
	}
      if (req->stream_state != HTTP2_STREAM_STATE_CLOSED)
	{
	  if (http2_req_update_peer_window (wrk, hc, req, win_increment))
	    {
	      http2_stream_error (hc, req, HTTP2_ERROR_FLOW_CONTROL_ERROR);
	      return HTTP2_ERROR_NO_ERROR;
	    }
	}
    }

  return HTTP2_ERROR_NO_ERROR;
}

static http2_error_t
http2_handle_settings_frame (http_ctx_t *hc, http2_frame_header_t *fh)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u8 *rx_buf;
  http2_error_t rv;
  http_conn_settings_t new_settings;
  http_ctx_t *req;
  u32 stream_id, req_index;
  i32 win_size_delta;
  bool is_ack = fh->flags & HTTP2_FRAME_FLAG_ACK;

  if (fh->stream_id != 0 || (is_ack && hc->rx_expect == HTTP2_RX_EXPECT_PEER_SETTINGS))
    {
      http_io_ts_drain (hc, fh->length);
      return HTTP2_ERROR_PROTOCOL_ERROR;
    }

  if (is_ack ? fh->length != 0 : fh->length % sizeof (http2_settings_entry_t) != 0)
    {
      http_io_ts_drain (hc, fh->length);
      return HTTP2_ERROR_FRAME_SIZE_ERROR;
    }

  if (is_ack)
    {
      if (!(hc->flags & HTTP_CONN_F_H2_SETTINGS_ACKED))
	{
	  hc->flags |= HTTP_CONN_F_H2_SETTINGS_ACKED;
	  if (hc->flags & HTTP_CONN_F_HAS_REQUEST)
	    hc->decoder_dynamic_table.max_size = hc->settings.header_table_size;
	  if (hc->state != HTTP_CONN_STATE_CLOSED)
	    http2_queue_win_update (hc, 0);
	}
    }
  else
    {
      new_settings = hc->peer_settings;
      if (fh->length)
	{
	  rx_buf = http_get_rx_buf_len (hc, fh->length);
	  http_io_ts_read (hc, rx_buf, fh->length, 0);
	  rv = http2_frame_read_settings (&new_settings, rx_buf, fh->length);
	  if (rv != HTTP2_ERROR_NO_ERROR)
	    return rv;
	}

      /* ACK peer settings */
      http2_schedule_ack_settings (hc);

      /* change of SETTINGS_INITIAL_WINDOW_SIZE, we must adjust the size of all
       * stream flow-control windows */
      if (hc->peer_settings.initial_window_size != new_settings.initial_window_size)
	{
	  win_size_delta =
	    (i32) new_settings.initial_window_size - (i32) hc->peer_settings.initial_window_size;
	  hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
			  req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
			  if (req->stream_state == HTTP2_STREAM_STATE_OPEN ||
			      req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED)
			    {
			      if (http2_req_update_peer_window (wrk, hc, req, win_size_delta))
				http2_stream_error (hc, req, HTTP2_ERROR_FLOW_CONTROL_ERROR);
			    }
			}));
	}
      hc->peer_settings = new_settings;

      if (hc->flags & HTTP_CONN_F_EXPECT_SERVER_SETTINGS)
	{
	  hc->flags &= ~HTTP_CONN_F_EXPECT_SERVER_SETTINGS;
	  HTTP_DBG_LIFECYCLE ("client connection established");
	  u32 hc_index = hc->hc_hc_index;
	  clib_thread_index_t thread_index = hc->c_thread_index;
	  req = http2_conn_alloc_req (hc_index, thread_index, 1);
	  /* pool grow, regrab connection */
	  hc = http_ctx_get_w_thread (hc_index, thread_index);
	  hc->flags |= HTTP_CONN_F_HAS_REQUEST;
	  http2_init_hpack_decoder (hc);
	  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_METHOD);
	  if (http_conn_established (hc, req, hc->hc_pa_app_api_ctx))
	    {
	      http2_conn_free_req (hc, req, hc->c_thread_index);
	      return HTTP2_ERROR_INTERNAL_ERROR;
	    }
	}
    }

  return HTTP2_ERROR_NO_ERROR;
}

static http2_error_t
http2_handle_rst_stream_frame (http_ctx_t *hc, http2_frame_header_t *fh)
{
  http_ctx_t *req;
  u32 error;

  if (fh->length != HTTP2_RST_STREAM_LENGTH)
    {
      HTTP_DBG_DETAIL ("invalid payload length");
      return HTTP2_ERROR_FRAME_SIZE_ERROR;
    }

  if (fh->stream_id == 0)
    return HTTP2_ERROR_PROTOCOL_ERROR;

  http_io_ts_read (hc, (u8 *) &error, sizeof (error), 0);

  /* A pending END_STREAM can belong to a stream that has already retired. */
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http2_cancel_end_stream (wrk, hc, fh->stream_id);

  req = http2_conn_get_req (hc, fh->stream_id);
  if (!req && clib_net_to_host_u32 (fh->stream_id) > hc->last_opened_stream_id)
    {
      HTTP_DBG_DETAIL ("invalid stream-id");
      return HTTP2_ERROR_PROTOCOL_ERROR;
    }

  /* Count valid frames even if the stream is already closed. */
  http2_reset_stat_inc (hc->c_thread_index, HTTP_STAT_RECEIVED, clib_net_to_host_u32 (error));
  if (!req)
    {
      HTTP_DBG_IO ("stream %u closed, ignoring frame", clib_net_to_host_u32 (fh->stream_id));
      return HTTP2_ERROR_NO_ERROR;
    }

  /* reset after complete response cannot invalidate its delivered body */
  if (!(hc->flags & HTTP_CONN_F_IS_SERVER))
    {
      bool body_received = http2_req_body_received (req);
      bool response_ended =
	(req->req_flags & HTTP_REQ_F_RX_EOF) && req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD;

      if ((body_received || response_ended) && req->tx_buf.vft &&
	  req->tx_buf.type == HTTP_BUFFER_PTR)
	{
	  /* The old body pointer can precede the next request in the app FIFO. */
	  http_io_as_drain (req, sizeof (uword));
	  http2_req_unlink_tx (hc, req, wrk);
	  http_body_finish (hc, req, HTTP_STAT_SENT, HTTP_BODY_STAT_ABORTED);
	  if (response_ended)
	    {
	      http2_req_tx_complete (req, hc);
	      return HTTP2_ERROR_NO_ERROR;
	    }
	  http_buffer_free (&req->tx_buf);
	}
      if (body_received)
	{
	  if (req->tx_buf.vft)
	    http2_req_cancel_tx (hc, req);
	  req->req_flags |= HTTP_REQ_F_PEER_CLOSED;
	  req->stream_state = HTTP2_STREAM_STATE_CLOSED;
	  return http2_req_rx_empty_eof (hc, req);
	}
      if ((req->req_flags & HTTP_REQ_F_RX_EOF) || req->stream_state == HTTP2_STREAM_STATE_IDLE)
	{
	  if (req->tx_buf.vft)
	    {
	      http2_req_cancel_tx (hc, req);
	      req->stream_state = HTTP2_STREAM_STATE_CLOSED;
	      http_req_close_cancelled_fifo (req);
	    }
	  return HTTP2_ERROR_NO_ERROR;
	}
    }

  http_stream_stat_inc (hc->c_thread_index, HTTP_VERSION_2, HTTP_STREAM_STAT_STREAM_RESET_BY_PEER);
  http2_stream_reset (hc, req);
  return HTTP2_ERROR_NO_ERROR;
}

static http2_error_t
http2_handle_goaway_frame (http_ctx_t *hc, http2_frame_header_t *fh)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u8 *rx_buf;
  http2_error_t rv;
  u32 error_code, last_stream_id, req_index, stream_id;
  http_ctx_t *req;

  if (fh->length < HTTP2_GOAWAY_MIN_SIZE)
    {
      HTTP_DBG_DETAIL ("invalid payload length");
      return HTTP2_ERROR_FRAME_SIZE_ERROR;
    }

  if (fh->stream_id != 0)
    return HTTP2_ERROR_PROTOCOL_ERROR;

  rx_buf = http_get_rx_buf_len (hc, fh->length);
  http_io_ts_read (hc, rx_buf, fh->length, 0);

  rv =
    http2_frame_read_goaway (&error_code, &last_stream_id, rx_buf, fh->length);
  if (rv != HTTP2_ERROR_NO_ERROR)
    return rv;

  HTTP_DBG_LIFECYCLE ("transport=%U last_stream_id=%u received GOAWAY %U", HTTP_CTX_FMT_ARGS (hc),
		      last_stream_id, format_http2_error, error_code);
  http2_goaway_stat_inc (hc->c_thread_index, HTTP_STAT_RECEIVED, error_code);

  if (error_code == HTTP2_ERROR_NO_ERROR)
    {
      /* graceful shutdown (no new streams for client) */
      if (!(hc->flags & HTTP_CONN_F_IS_SERVER))
	{
	  ASSERT (hc->flags & HTTP_CONN_F_HAS_REQUEST);
	  hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
			  req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
			  if (req->stream_id)
			    session_transport_closed_notify (&req->connection);
			}));
	}
    }
  else
    {
      if (hc->state != HTTP_CONN_STATE_CLOSED)
	http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_RESET_BY_PEER);
#if HTTP_DEBUG >= HTTP_DEBUG_LEVEL_DETAIL
      if (fh->length > HTTP2_GOAWAY_MIN_SIZE)
	HTTP_DBG_DETAIL ("additional debug data: %U", format_http_bytes,
			 rx_buf + HTTP2_GOAWAY_MIN_SIZE,
			 (uword) (fh->length - HTTP2_GOAWAY_MIN_SIZE));
#endif
      /* connection error */
      http2_conn_abort_access_logs (hc);
      if (hc->flags & HTTP_CONN_F_IS_SERVER)
	{
	  hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
			  req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
			  session_transport_reset_notify (&req->connection);
			  session_transport_closed_notify (&req->connection);
			}));
	}
      if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
	{
	  req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
	  session_transport_reset_notify (&req->connection);
	  session_transport_closed_notify (&req->connection);
	}
      if (clib_llist_elt_is_linked (hc, sched_list))
	clib_llist_remove (wrk->ctx_pool, sched_list, hc);
      http_shutdown_transport (hc);
    }

  return HTTP2_ERROR_NO_ERROR;
}

static http2_error_t
http2_handle_ping_frame (http_ctx_t *hc, http2_frame_header_t *fh)
{
  u8 *rx_buf;

  if (fh->stream_id != 0 || fh->length != HTTP2_PING_PAYLOAD_LEN)
    return HTTP2_ERROR_PROTOCOL_ERROR;

  rx_buf = http_get_rx_buf (hc);
  http_io_ts_read (hc, rx_buf, fh->length, 0);

  /* RFC9113 6.7: The endpoint MUST NOT respond to PING frames with ACK */
  if (fh->flags & HTTP2_FRAME_FLAG_ACK)
    return HTTP2_ERROR_NO_ERROR;

  http2_schedule_ping_response (hc, rx_buf);

  return HTTP2_ERROR_NO_ERROR;
}

static http2_error_t
http2_handle_push_promise (http_ctx_t *hc, http2_frame_header_t *fh)
{
  if (hc->flags & HTTP_CONN_F_IS_SERVER)
    {
      HTTP_DBG_DETAIL ("error: server received PUSH_PROMISE");
      return HTTP2_ERROR_PROTOCOL_ERROR;
    }
  /* TODO: client */
  return HTTP2_ERROR_INTERNAL_ERROR;
}

static_always_inline int
http2_expect_preface (http_ctx_t *hc)
{
  u8 *rx_buf;

  ASSERT (hc->flags & HTTP_CONN_F_IS_SERVER);

  rx_buf = http_get_rx_buf (hc);
  http_io_ts_read (hc, rx_buf, http2_conn_preface.len, 1);
  return memcmp (rx_buf, http2_conn_preface.base, http2_conn_preface.len);
}

/*****************/
/* http core VFT */
/*****************/

static transport_connection_t *
http2_req_get_connection (u32 req_index, clib_thread_index_t thread_index)
{
  http_ctx_t *req;
  req = http_ctx_get_w_thread (req_index, thread_index);
  return &(req->connection);
}

static u8 *
format_http2_req (u8 *s, va_list *args)
{
  http_ctx_t *req = va_arg (*args, http_ctx_t *);
  http_ctx_t *hc = va_arg (*args, http_ctx_t *);
  session_t *ts;

  ts = session_get_from_handle (hc->hc_tc_session_handle);
  s = format (s, "[%d:%d][H2] stream_id %u app_wrk %u hc_index %u ts %d:%d", req->c_thread_index,
	      req->c_s_index, clib_net_to_host_u32 (req->stream_id), req->hr_pa_wrk_index,
	      req->hr_hc_index, ts->thread_index, ts->session_index);

  return s;
}

static u8 *
format_http2_stream_state (u8 *s, va_list *args)
{
  http2_stream_state_t state = va_arg (*args, int);
  u8 *t = 0;

  switch (state)
    {
#define _(s, str)                                                                                  \
  case HTTP2_STREAM_STATE_##s:                                                                     \
    t = (u8 *) (str);                                                                              \
    break;
      foreach_http2_stream_state
#undef _
	default : return format (s, "unknown");
    }
  return format (s, "%s", t);
}

static u8 *
format_http2_req_vars (u8 *s, va_list *args)
{
  http_ctx_t *req = va_arg (*args, http_ctx_t *);
  http_ctx_t *hc = va_arg (*args, http_ctx_t *);
  bool is_server = (hc->flags & HTTP_CONN_F_IS_SERVER) != 0;
  bool is_parent = (req->req_flags & HTTP_REQ_F_IS_PARENT) != 0;

  if (!(is_server && is_parent))
    {
      s = format (s, " our_wnd %u peer_wnd %d scheduled %u\n", req->our_stream_window,
		  req->peer_stream_window, clib_llist_elt_is_linked (req, stream_sched_list));
      s = format (s, " req state: %U\n", format_http_req_state, req->req_state);
    }
  s = format (s, " flags: %U\n", format_http_req_flags, req);
  if (is_parent)
    {
      u32 stream_limit =
	is_server ? hc->settings.max_concurrent_streams : hc->peer_settings.max_concurrent_streams;
      s = format (s, " conn_state: %U\n", format_http_conn_state, hc);
      s = format (s, " hc_flags: %U\n", format_http_conn_flags, hc);
      s = format (s, " conn_wnd_our %u conn_wnd_peer %u scheduled %u\n", hc->our_window,
		  hc->peer_window, clib_llist_elt_is_linked (hc, sched_list));
      s =
	format (s, " streams: %u allocated, %s limit ", hc->req_num, is_server ? "local" : "peer");
      if (stream_limit == CLIB_U32_MAX)
	s = format (s, "unlimited\n");
      else
	s = format (s, "%u\n", stream_limit);
      if (hc->flags & HTTP_CONN_F_HAS_REQUEST)
	s = format (s, " decoder table: %u entries %u bytes\n",
		    clib_ring_n_enq (hc->decoder_dynamic_table.entries),
		    hc->decoder_dynamic_table.used);
    }
  return s;
}

static u8 *
http2_format_req (u8 *s, va_list *args)
{
  u32 req_index = va_arg (*args, u32);
  clib_thread_index_t thread_index = va_arg (*args, u32);
  http_ctx_t *hc = va_arg (*args, http_ctx_t *);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };
  http_ctx_t *req;

  req = http_ctx_get_w_thread (req_index, thread_index);

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_http2_req, req, hc);
      if (fmt.level)
	{
	  s = format (s, "%-" SESSION_CLI_STATE_LEN "U", format_http2_stream_state,
		      req->stream_state);
	  if (fmt.level > 1)
	    s = format (s, "\n%U", format_http2_req_vars, req, hc);
	}
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_http2_req, req, hc);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%U", format_http2_stream_state, req->stream_state);
    }
  if (fmt.transport_detail)
    s = format (s, "\n%U", format_http2_req_vars, req, hc);

  return s;
}

static void
http2_app_tx_callback (http_ctx_t *hc, u32 req_index, transport_send_params_t *sp)
{
  http_ctx_t *req;
  http2_error_t rv;

  HTTP_DBG_IO ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (hc),
	       HTTP_CTX_INDEX_FMT_ARGS (hc->c_thread_index, req_index));
  req = http_ctx_get_w_thread (req_index, hc->c_thread_index);

  /* After pointer cancellation, a fully delivered response can leave a new request queued. */
  bool discard_cancelled_tx =
    (req->req_flags & HTTP_REQ_F_TX_CANCELLED) &&
    (req->tx_buf.type != HTTP_BUFFER_PTR || (req->req_flags & HTTP_REQ_F_APP_CLOSED) ||
     (hc->flags & HTTP_CONN_F_IS_SERVER) || !http2_req_body_received (req));
  if (discard_cancelled_tx || req->stream_state == HTTP2_STREAM_STATE_CLOSED ||
      http2_req_tunnel_tx_closed (req))
    {
      http_io_as_drain_all (req);
      return;
    }

  if (PREDICT_FALSE ((sp->flags & TRANSPORT_SND_F_FLUSH) && req->dispatch_headers_cb))
    {
      if (req->dispatch_headers_cb == http2_sched_dispatch_req_headers)
	req->req_flags |= HTTP_REQ_F_TX_FLUSH_PENDING;
      http_req_deschedule (req, sp);
      return;
    }
  if (PREDICT_FALSE (req->req_flags & HTTP_REQ_F_RX_EXPECT_CONTINUE) &&
      http_req_read_app_continue (hc, req, sp) && !http_io_as_max_read (req))
    return;
  if (http_req_tx_streaming_pending (req))
    {
      http2_req_state_app_io_more_streaming_data (hc, req, sp, &rv);
      http_conn_timer_update (hc);
      return;
    }

  if (PREDICT_FALSE ((sp->flags & TRANSPORT_SND_F_FLUSH) && !(hc->flags & HTTP_CONN_F_IS_SERVER) &&
		     http2_req_body_received (req) &&
		     http_req_has_queued_request (req, http_io_as_max_read (req))))
    req->req_flags |= HTTP_REQ_F_TX_FLUSH_PENDING;

  if (req->tx_buf.vft && !(req->req_flags & HTTP_REQ_F_IS_TUNNEL))
    {
      if (!clib_llist_elt_is_linked (req, stream_sched_list))
	http2_req_state_app_io_more_data (hc, req, sp, &rv);
      else
	http_req_deschedule (req, sp);
      return;
    }

  if (!http2_req_state_is_tx_valid (req))
    {
      if ((req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA ||
	   req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA) &&
	  (hc->flags & HTTP_CONN_F_IS_SERVER))
	{
	  /* server app might send error earlier */
	  http_body_finish (hc, req, HTTP_STAT_RECEIVED, HTTP_BODY_STAT_ABORTED);
	  req->req_flags |= HTTP_REQ_F_RX_BODY_ABORTED;
	  req->req_flags &= ~HTTP_REQ_F_RX_EXPECT_CONTINUE;
	  http2_req_wait_app_reply (req);
	}
      else if (!(hc->flags & HTTP_CONN_F_IS_SERVER) && http2_req_body_received (req))
	{
	  /* Resume this request after the peer ends the previous stream. */
	  http_req_deschedule (req, sp);
	  return;
	}
      else
	{
	  HTTP_DBG_DETAIL ("transport=%U req=%U invalid tx state: http req state "
			   "'%U', session state '%U'",
			   HTTP_CTX_FMT_ARGS (hc), HTTP_REQ_FMT_ARGS (req), format_http_req_state,
			   req->req_state, format_http_conn_state, hc);
	  http2_stream_error (hc, req, HTTP2_ERROR_INTERNAL_ERROR);
	  return;
	}
    }

  HTTP_DBG_IO ("run state machine");
  rv = http2_req_run_state_machine (hc, req, sp, 1);
  if (rv != HTTP2_ERROR_NO_ERROR)
    {
      http2_connection_error (hc, rv, sp);
      return;
    }

  /* reset http connection expiration timer */
  http_conn_timer_update (hc);
}

static void
http2_app_rx_evt_callback (http_ctx_t *hc, u32 req_index, clib_thread_index_t thread_index)
{
  http_ctx_t *req;
  u32 increment;

  if (PREDICT_FALSE (hc->state == HTTP_CONN_STATE_CLOSED))
    return;

  req = http_ctx_get_w_thread (req_index, thread_index);
  HTTP_DBG_IO ("received app read notification stream id %u",
	       clib_net_to_host_u32 (req->stream_id));
  /* send stream window update if app read data in rx fifo and we expect more
   * data (we don't receive frame with END_STREAM flag set) */
  if (!(req->req_flags & HTTP_REQ_F_PEER_CLOSED))
    {
      http_io_as_reset_has_read_ntf (req);
      if (http2_req_uses_tunnel_rx_watermark (hc, req))
	{
	  http2_req_check_tunnel_win_update (hc, req);
	  return;
	}
      increment = http2_req_get_win_increment (req);
      if (increment == 0)
	return;
      http2_req_schedule_win_update (hc, req);
    }
}

static void
http2_app_close_callback (http_ctx_t *hc, u32 req_index, clib_thread_index_t thread_index,
			  u8 is_shutdown)
{
  http_ctx_t *req;
  u8 close_streaming_client;

  HTTP_DBG_LIFECYCLE ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (hc),
		      HTTP_CTX_INDEX_FMT_ARGS (hc->c_thread_index, req_index));
  req = http_ctx_get_w_thread (req_index, thread_index);
  if (!req)
    {
      HTTP_DBG_LIFECYCLE ("req already deleted");
      return;
    }

  if (req->req_flags & HTTP_REQ_F_H2_TUNNEL_CLOSE_PENDING)
    return;

  if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
    req->req_flags |= HTTP_REQ_F_APP_CLOSED;
  else
    http_req_app_close (req, is_shutdown);

  /* The response EOF path below can still send a reset after peer END_STREAM. */
  bool cancel_inline = !is_shutdown && (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE) &&
		       !(req->req_flags & (HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_RX_EOF)) &&
		       req->tx_buf.vft && req->tx_buf.type == HTTP_BUFFER_FIFO &&
		       http_io_as_max_read (req) < http_buffer_bytes_left (&req->tx_buf);
  bool cancel_upload = cancel_inline || (req->req_flags & HTTP_REQ_F_TX_PTR_WAIT_CONTINUE);

  if (!is_shutdown && (cancel_upload || (req->req_flags & HTTP_REQ_F_TX_CANCELLED)))
    {
      if (req->dispatch_headers_cb)
	{
	  if (req->dispatch_headers_cb == http2_sched_dispatch_continuation &&
	      !(req->req_flags & HTTP_REQ_F_IS_PARENT) && hc->state == HTTP_CONN_STATE_ESTABLISHED)
	    {
	      /* Finish the open header block before resetting the child stream. */
	      http2_req_discard_tx_body (hc, req);
	      return;
	    }
	  if (req->dispatch_headers_cb == http2_sched_dispatch_postponed_headers)
	    req->stream_state = HTTP2_STREAM_STATE_IDLE;
	  else if (req->dispatch_headers_cb == http2_sched_dispatch_continuation)
	    {
	      vec_free (hc->unsent_headers);
	      hc->tx_continuation_stream_id = 0;
	    }
	}
      if (cancel_upload)
	http2_req_cancel_tx (hc, req);
    }

  if (http_req_tx_streaming_pending (req) && req->stream_state != HTTP2_STREAM_STATE_CLOSED)
    {
      if (!clib_llist_elt_is_linked (req, stream_sched_list))
	http2_req_schedule_data_tx (hc, req);
      http2_conn_schedule (hc, thread_index);
      return;
    }

  if (!is_shutdown && !(hc->flags & HTTP_CONN_F_IS_SERVER) && req->tx_buf.vft &&
      (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE) && (req->req_flags & HTTP_REQ_F_RX_EOF))
    {
      http2_req_cancel_tx (hc, req);
      if (!(req->req_flags & HTTP_REQ_F_IS_PARENT) && hc->state != HTTP_CONN_STATE_CLOSED)
	req->req_flags |= HTTP_REQ_F_TX_ABORT_PENDING;
    }

  /* EOF can precede processing metadata and initial body bytes */
  if (req->stream_state == HTTP2_STREAM_STATE_IDLE && !(req->req_flags & HTTP_REQ_F_TX_CANCELLED) &&
      http_io_as_max_read (req) >= sizeof (http_msg_t))
    {
      http_msg_t msg;
      http_get_app_msg (req, &msg, 1);
      if (msg.data.type == HTTP_MSG_DATA_STREAMING)
	return;
    }

  close_streaming_client = (req->req_flags & (HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_CANCELLED)) &&
			   !(hc->flags & HTTP_CONN_F_IS_SERVER);
  bool tunnel_tx_closed = http2_req_tunnel_tx_closed (req);
  if (is_shutdown && (close_streaming_client || tunnel_tx_closed))
    return;

  /* A full disconnect after upload EOF also cancels the unfinished response. */
  if (req->stream_state == HTTP2_STREAM_STATE_CLOSED ||
      req->stream_state == HTTP2_STREAM_STATE_IDLE || hc->state == HTTP_CONN_STATE_CLOSED ||
      close_streaming_client || tunnel_tx_closed ||
      (!is_shutdown && !(hc->flags & HTTP_CONN_F_IS_SERVER) && http2_req_body_received (req)))
    {
      u8 is_parent = req->req_flags & HTTP_REQ_F_IS_PARENT;
      HTTP_DBG_LIFECYCLE ("nothing more to send, confirm close");
      if (tunnel_tx_closed && !is_parent)
	http2_schedule_rst_stream (hc, req->stream_id,
				   hc->flags & HTTP_CONN_F_IS_SERVER ? HTTP2_ERROR_NO_ERROR :
								       HTTP2_ERROR_CANCEL);
      http2_stream_close (req, hc);
      if (is_parent)
	{
	  HTTP_DBG_LIFECYCLE ("app closed parent, closing connection");
	  http2_conn_abort_access_logs (hc);
	  if (clib_llist_elt_is_linked (hc, sched_list))
	    clib_llist_remove (http_worker_get (hc->c_thread_index)->ctx_pool, sched_list, hc);
	  http_shutdown_transport (hc);
	}
      else
	http2_conn_maybe_retire (hc);
    }
  else if (req->req_flags & HTTP_REQ_F_IS_TUNNEL)
    {
      req->req_flags |= is_shutdown ? HTTP_REQ_F_SHUTDOWN_TUNNEL : 0;
      if (is_shutdown && req->dispatch_headers_cb)
	return;
      ASSERT (req->stream_state == HTTP2_STREAM_STATE_OPEN ||
	      req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED);
      if (!http_io_as_max_read (req))
	{
	  if (req->stream_state == HTTP2_STREAM_STATE_OPEN && !req->our_stream_window &&
	      !is_shutdown)
	    {
	      HTTP_DBG_LIFECYCLE ("app has unread data, going to reset stream");
	      http2_stream_error (hc, req, HTTP2_ERROR_CONNECT_ERROR);
	    }
	  else if (!req->dispatch_headers_cb)
	    http2_req_tunnel_schedule_fin (req, hc);
	  return;
	}
      if (!clib_llist_elt_is_linked (req, stream_sched_list) &&
	  req->req_state == HTTP_REQ_STATE_TUNNEL)
	{
	  HTTP_DBG_IO ("req=%U adding to data queue", HTTP_REQ_FMT_ARGS (req));
	  http2_req_schedule_data_tx (hc, req);
	  if (hc->peer_window > 0)
	    http2_conn_schedule (hc, hc->c_thread_index);
	}
    }
  HTTP_DBG_IO ("wait for all data to be written to ts");
}

static void
http2_app_reset_callback (http_ctx_t *hc, u32 req_index, clib_thread_index_t thread_index)
{
  http_worker_t *wrk = http_worker_get (thread_index);
  http_ctx_t *req;

  HTTP_DBG_LIFECYCLE ("transport=%U req=%U", HTTP_CTX_FMT_ARGS (hc),
		      HTTP_CTX_INDEX_FMT_ARGS (hc->c_thread_index, req_index));
  req = http_ctx_get_w_thread (req_index, thread_index);
  req->req_flags |= HTTP_REQ_F_APP_CLOSED;
  http_stream_stat_inc (thread_index, HTTP_VERSION_2, HTTP_STREAM_STAT_STREAM_RESET_BY_APP);
  /* in case client app just open stream and don't send request yet */
  if (req->stream_state > HTTP2_STREAM_STATE_IDLE)
    http2_schedule_rst_stream (hc, req->stream_id,
			       (req->req_flags & HTTP_REQ_F_IS_TUNNEL) ?
				 HTTP2_ERROR_CONNECT_ERROR :
				 HTTP2_ERROR_INTERNAL_ERROR);
  if (req->req_flags & HTTP_REQ_F_IS_PARENT)
    {
      HTTP_DBG_LIFECYCLE ("app closed parent, closing connection");
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_RESET_BY_APP);
      http2_conn_abort_access_logs (hc);
      http_disconnect_transport (hc);
      if (clib_llist_elt_is_linked (hc, sched_list))
	clib_llist_remove (wrk->ctx_pool, sched_list, hc);
    }
  http2_conn_free_req (hc, req, hc->c_thread_index);
  http2_conn_maybe_retire (hc);
}

static int
http2_transport_connected_callback (http_ctx_t *hc)
{
  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  hc->flags |= HTTP_CONN_F_EXPECT_SERVER_SETTINGS;
  http2_conn_init (hc, 1);
  return 0;
}

void http2_rx_expect_client_preface (http_ctx_t *hc);
void http2_rx_expect_peer_settings (http_ctx_t *hc);
void http2_rx_expect_default (http_ctx_t *hc);
void http2_rx_expect_continuation (http_ctx_t *hc);

static http2_rx_expect_cb http2_rx_expect_funcs[HTTP2_RX_EXPECT_STATE_NUM] = {
  http2_rx_expect_client_preface,
  http2_rx_expect_peer_settings,
  http2_rx_expect_continuation,
  http2_rx_expect_default,
};

void
http2_rx_expect_client_preface (http_ctx_t *hc)
{
  u32 to_deq;
  http_ctx_t *req;
  u32 hc_index = hc->hc_hc_index;
  clib_thread_index_t thread_index = hc->c_thread_index;

  HTTP_DBG_IO ("transport=%U", HTTP_CTX_FMT_ARGS (hc));

  if (hc->flags & HTTP_CONN_F_NEED_REINIT)
    {
      hc->flags &= ~HTTP_CONN_F_NEED_REINIT;
      http2_conn_init (hc, 0);
      /* pool grow, regrab connection */
      hc = http_ctx_get_w_thread (hc_index, thread_index);
    }

  to_deq = http_io_ts_max_read (hc);
  if (PREDICT_FALSE (to_deq < http2_conn_preface.len))
    {
      HTTP_DBG_IO ("to_deq %u is less than conn preface size", to_deq);
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_HTTP);
      http_error_stat_inc (thread_index, HTTP_VERSION_2, HTTP_ERROR_STAT_CONNECTION_PROTOCOL);
      http_disconnect_transport (hc);
      return;
    }

  if (http2_expect_preface (hc))
    {
      HTTP_DBG_DETAIL ("conn preface verification failed");
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_HTTP);
      http_error_stat_inc (thread_index, HTTP_VERSION_2, HTTP_ERROR_STAT_CONNECTION_PROTOCOL);
      http_disconnect_transport (hc);
      return;
    }
  http2_send_server_preface (hc);
  http_io_ts_drain (hc, http2_conn_preface.len);
  to_deq -= http2_conn_preface.len;

  /* alloc parent session */
  req = http2_conn_alloc_req (hc_index, thread_index, 1);
  /* pool grow, regrab connection */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  if (http_conn_accept_request (hc, req, 0))
    {
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_APP);
      http_error_stat_inc (thread_index, HTTP_VERSION_2, HTTP_ERROR_STAT_LOCAL);
      http2_conn_free_req (hc, req, hc->c_thread_index);
      hc->hc_parent_req_index = SESSION_INVALID_INDEX;
      http_disconnect_transport (hc);
      return;
    }
  http_req_state_change (req, HTTP_REQ_STATE_WAIT_TRANSPORT_METHOD);

  http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_ACCEPTED);
  hc->flags &= ~HTTP_CONN_F_NO_APP_SESSION;
  hc->rx_expect = HTTP2_RX_EXPECT_PEER_SETTINGS;

  if (to_deq != 0)
    http2_rx_expect_funcs[hc->rx_expect](hc);
}

void
http2_rx_expect_peer_settings (http_ctx_t *hc)
{
  http2_error_t rv;
  u32 to_deq;
  u8 *rx_buf;
  http2_frame_header_t fh;
  clib_thread_index_t thread_index = hc->c_thread_index;
  u32 hc_index = hc->hc_hc_index;

  HTTP_DBG_IO ("transport=%U", HTTP_CTX_FMT_ARGS (hc));

  to_deq = http_io_ts_max_read (hc);
  if (PREDICT_FALSE (to_deq < HTTP2_FRAME_HEADER_SIZE))
    {
      HTTP_DBG_IO ("to_deq %u is less than frame header size", to_deq);
      return;
    }

  rx_buf = http_get_rx_buf (hc);
  http_io_ts_read (hc, rx_buf, HTTP2_FRAME_HEADER_SIZE, 1);
  to_deq -= HTTP2_FRAME_HEADER_SIZE;
  http2_frame_header_read (rx_buf, &fh);
  if (PREDICT_FALSE (fh.type != HTTP2_FRAME_TYPE_SETTINGS))
    {
      HTTP_DBG_DETAIL ("expected SETTINGS frame in peer preface");
      http2_connection_error (hc, HTTP2_ERROR_PROTOCOL_ERROR, 0);
      return;
    }
  if (PREDICT_FALSE (fh.length > hc->settings.max_frame_size))
    {
      HTTP_DBG_DETAIL ("frame length %u exceeded SETTINGS_MAX_FRAME_SIZE %u", fh.length,
		       hc->settings.max_frame_size);
      http2_connection_error (hc, HTTP2_ERROR_FRAME_SIZE_ERROR, 0);
      return;
    }
  if (PREDICT_FALSE (fh.length > to_deq))
    {
      HTTP_DBG_IO ("frame payload not yet received, to deq %u, frame length %u", to_deq, fh.length);
      if (http_io_ts_fifo_size (hc, 1) < (fh.length + HTTP2_FRAME_HEADER_SIZE))
	{
	  HTTP_DBG_IO ("ts rx fifo too small to hold frame (%u)",
		       fh.length + HTTP2_FRAME_HEADER_SIZE);
	  http2_connection_error (hc, HTTP2_ERROR_PROTOCOL_ERROR, 0);
	}
      return;
    }
  http_io_ts_drain (hc, HTTP2_FRAME_HEADER_SIZE);
  to_deq -= fh.length;
  rv = http2_handle_settings_frame (hc, &fh);
  /* pool might grow, regrab connection */
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  if (PREDICT_FALSE (rv != HTTP2_ERROR_NO_ERROR))
    {
      http2_connection_error (hc, rv, 0);
      return;
    }
  hc->rx_expect = HTTP2_RX_EXPECT_DEFAULT;

  if (to_deq != 0)
    http2_rx_expect_funcs[hc->rx_expect](hc);
}

void
http2_rx_expect_continuation (http_ctx_t *hc)
{
  http2_error_t rv;
  u32 to_deq;
  u8 *rx_buf;
  http2_frame_header_t fh;

  HTTP_DBG_IO ("transport=%U", HTTP_CTX_FMT_ARGS (hc));

  to_deq = http_io_ts_max_read (hc);
  if (PREDICT_FALSE (to_deq < HTTP2_FRAME_HEADER_SIZE))
    {
      HTTP_DBG_IO ("to_deq %u is less than frame header size", to_deq);
      return;
    }

  rx_buf = http_get_rx_buf (hc);
  http_io_ts_read (hc, rx_buf, HTTP2_FRAME_HEADER_SIZE, 1);
  to_deq -= HTTP2_FRAME_HEADER_SIZE;
  http2_frame_header_read (rx_buf, &fh);
  if (PREDICT_FALSE (fh.type != HTTP2_FRAME_TYPE_CONTINUATION))
    {
      HTTP_DBG_DETAIL ("expected CONTINUATION frame");
      http2_connection_error (hc, HTTP2_ERROR_PROTOCOL_ERROR, 0);
      return;
    }
  if (PREDICT_FALSE (fh.length > hc->settings.max_frame_size))
    {
      HTTP_DBG_DETAIL ("frame length %u exceeded SETTINGS_MAX_FRAME_SIZE %u", fh.length,
		       hc->settings.max_frame_size);
      http2_connection_error (hc, HTTP2_ERROR_FRAME_SIZE_ERROR, 0);
      return;
    }
  if (fh.length > to_deq)
    {
      HTTP_DBG_IO ("frame payload not yet received, to deq %u, frame length %u", to_deq, fh.length);
      if (PREDICT_FALSE (http_io_ts_fifo_size (hc, 1) < (fh.length + HTTP2_FRAME_HEADER_SIZE)))
	{
	  HTTP_DBG_IO ("ts rx fifo too small to hold frame (%u)",
		       fh.length + HTTP2_FRAME_HEADER_SIZE);
	  http2_connection_error (hc, HTTP2_ERROR_PROTOCOL_ERROR, 0);
	}
      return;
    }
  http_io_ts_drain (hc, HTTP2_FRAME_HEADER_SIZE);
  to_deq -= fh.length;
  rv = http2_handle_continuation_frame (hc, &fh);
  if (PREDICT_FALSE (rv != HTTP2_ERROR_NO_ERROR))
    {
      http2_connection_error (hc, rv, 0);
      return;
    }

  if (to_deq == 0)
    return;

  http2_rx_expect_funcs[hc->rx_expect](hc);
}

void
http2_rx_expect_default (http_ctx_t *hc)
{
  http2_frame_header_t fh;
  u32 to_deq;
  u8 fh_buf[HTTP2_FRAME_HEADER_SIZE];
  http2_error_t rv;
  u32 hc_index = hc->hc_hc_index;
  clib_thread_index_t thread_index = hc->c_thread_index;

  to_deq = http_io_ts_max_read (hc);

  while (to_deq >= HTTP2_FRAME_HEADER_SIZE)
    {
      /* only the 9-byte frame header is needed here; read it into a small
       * stack buffer so we don't touch the shared per-thread rx buffer */
      http_io_ts_read (hc, fh_buf, HTTP2_FRAME_HEADER_SIZE, 1);
      to_deq -= HTTP2_FRAME_HEADER_SIZE;
      http2_frame_header_read (fh_buf, &fh);
      if (PREDICT_FALSE (fh.length > hc->settings.max_frame_size))
	{
	  HTTP_DBG_DETAIL ("frame length %u exceeded SETTINGS_MAX_FRAME_SIZE %u", fh.length,
			   hc->settings.max_frame_size);
	  http2_connection_error (hc, HTTP2_ERROR_FRAME_SIZE_ERROR, 0);
	  return;
	}
      if (fh.length > to_deq)
	{
	  HTTP_DBG_IO ("frame payload not yet received, to deq %u, frame length %u", to_deq,
		       fh.length);
	  if (PREDICT_FALSE (http_io_ts_fifo_size (hc, 1) < (fh.length + HTTP2_FRAME_HEADER_SIZE)))
	    {
	      HTTP_DBG_IO ("ts rx fifo too small to hold frame (%u)",
			   fh.length + HTTP2_FRAME_HEADER_SIZE);
	      http2_connection_error (hc, HTTP2_ERROR_PROTOCOL_ERROR, 0);
	    }
	  return;
	}
      http_io_ts_drain (hc, HTTP2_FRAME_HEADER_SIZE);
      to_deq -= fh.length;

      HTTP_DBG_IO ("frame type 0x%02x len %u stream-id %u flags 0x%01x", fh.type, fh.length,
		   clib_net_to_host_u32 (fh.stream_id), fh.flags);

      switch (fh.type)
	{
	case HTTP2_FRAME_TYPE_HEADERS:
	  rv = http2_handle_headers_frame (hc, &fh);
	  break;
	case HTTP2_FRAME_TYPE_DATA:
	  rv = http2_handle_data_frame (hc, &fh);
	  break;
	case HTTP2_FRAME_TYPE_WINDOW_UPDATE:
	  rv = http2_handle_window_update_frame (hc, &fh);
	  break;
	case HTTP2_FRAME_TYPE_SETTINGS:
	  rv = http2_handle_settings_frame (hc, &fh);
	  break;
	case HTTP2_FRAME_TYPE_RST_STREAM:
	  rv = http2_handle_rst_stream_frame (hc, &fh);
	  break;
	case HTTP2_FRAME_TYPE_GOAWAY:
	  rv = http2_handle_goaway_frame (hc, &fh);
	  break;
	case HTTP2_FRAME_TYPE_PING:
	  /* to prevent information leakage, PING frames can be sent from any
	   * endpoint and is expected to be sent with higher priority */
	  if (to_deq && to_deq < HTTP2_FRAME_HEADER_SIZE)
	    {
	      HTTP_DBG_IO ("to_deq %u is less than frame header size", to_deq);
	      http2_connection_error (hc, HTTP2_ERROR_PROTOCOL_ERROR, 0);
	      return;
	    }
	  rv = http2_handle_ping_frame (hc, &fh);
	  break;
	case HTTP2_FRAME_TYPE_CONTINUATION:
	  HTTP_DBG_DETAIL ("unexpected CONTINUATION frame");
	  rv = HTTP2_ERROR_PROTOCOL_ERROR;
	  break;
	case HTTP2_FRAME_TYPE_PUSH_PROMISE:
	  rv = http2_handle_push_promise (hc, &fh);
	  break;
	case HTTP2_FRAME_TYPE_PRIORITY: /* deprecated */
	default:
	  /* ignore unknown frame type */
	  HTTP_DBG_DETAIL ("unknown frame type, dropped");
	  http_io_ts_drain (hc, fh.length);
	  rv = HTTP2_ERROR_NO_ERROR;
	  break;
	}

      /* pool might grow, regrab connection */
      hc = http_ctx_get_w_thread (hc_index, thread_index);

      if (PREDICT_FALSE (rv != HTTP2_ERROR_NO_ERROR))
	{
	  /* continuation might already be in the fifo */
	  if (rv == HTTP2_ERROR_EXPECT_CONTINUATION)
	    {
	      if (to_deq)
		http2_rx_expect_funcs[hc->rx_expect](hc);
	      return;
	    }
	  http2_connection_error (hc, rv, 0);
	  return;
	}
    }
}

static void
http2_transport_rx_callback (http_ctx_t *hc)
{
  u32 hc_index = hc->hc_hc_index;
  u32 prev_window = hc->our_window;
  clib_thread_index_t thread_index = hc->c_thread_index;

  HTTP_DBG_IO ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  http2_rx_expect_funcs[hc->rx_expect](hc);

  /* pool might grow, regrab connection */
  hc = http_ctx_get_w_thread (hc_index, thread_index);

  /* Schedule once when the batch crosses the threshold. The scheduler restores
   * the window only after queuing the update. */
  if (hc->our_window < HTTP2_CONNECTION_WINDOW_SIZE / 2 &&
      prev_window >= HTTP2_CONNECTION_WINDOW_SIZE / 2 && hc->state != HTTP_CONN_STATE_CLOSED &&
      (hc->flags & HTTP_CONN_F_H2_SETTINGS_ACKED))
    http2_queue_win_update (hc, 0);

  if (!http2_conn_maybe_retire (hc))
    http_conn_timer_update (hc);
}

static void
http2_transport_close_callback (http_ctx_t *hc, bool is_timeout)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u32 req_index, stream_id, n_open_streams = 0;
  u32 hc_index = hc->hc_hc_index;
  clib_thread_index_t thread_index = hc->c_thread_index;
  http_ctx_t *req;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));

  /* Buffered SETTINGS or END_STREAM can complete setup or a response before
   * close. During drain, skip buffered input and notify active streams below. */
  if (!hc->is_draining && http_io_ts_max_read (hc))
    {
      http2_rx_expect_funcs[hc->rx_expect](hc);
      hc = http_ctx_get_w_thread (hc_index, thread_index);
    }

  if ((is_timeout || hc->state == HTTP_CONN_STATE_TRANSPORT_CLOSED) &&
      (hc->flags & HTTP_CONN_F_EXPECT_SERVER_SETTINGS))
    http2_client_setup_failed (hc, is_timeout ? SESSION_E_TIMEDOUT : SESSION_E_UNKNOWN);

  /* The client preface initializes the HTTP/2 scheduler during an upgrade. */
  if (hc->flags & HTTP_CONN_F_NEED_REINIT)
    {
      http_disconnect_transport (hc);
      return;
    }

  if (http2_conn_maybe_retire (hc))
    return;

  /* A peer FIN leaves TX open, so pending responses can still complete. */
  bool tx_closed = is_timeout || http2_transport_tx_closed (hc);
  hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
		  req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
		  bool stream_open =
		    req->stream_id && req->stream_state != HTTP2_STREAM_STATE_CLOSED;
		  bool rx_incomplete = (req->req_flags & HTTP_REQ_F_RX_STREAMING) &&
				       !(req->req_flags & HTTP_REQ_F_RX_EOF);
		  if (PREDICT_FALSE (req->access_log != 0) &&
		      (tx_closed || (stream_open && rx_incomplete)))
		    http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
		  if (stream_open)
		    {
		      HTTP_DBG_LIFECYCLE ("req=%U",
					  HTTP_CTX_INDEX_FMT_ARGS (hc->c_thread_index, req_index));
		      if (!(hc->flags & HTTP_CONN_F_IS_SERVER) && req->tx_buf.vft &&
			  (req->req_flags & HTTP_REQ_F_TX_EXPECT_CONTINUE) &&
			  !req->dispatch_headers_cb)
			http2_req_cancel_tx (hc, req);
		      if (tx_closed || rx_incomplete)
			http_body_abort (hc, req);
		      else
			http_body_finish (hc, req, HTTP_STAT_RECEIVED, HTTP_BODY_STAT_ABORTED);
		      if (rx_incomplete)
			{
			  req->stream_state = HTTP2_STREAM_STATE_CLOSED;
			  session_transport_reset_notify (&req->connection);
			  session_transport_closed_notify (&req->connection);
			}
		      else
			session_transport_closing_notify (&req->connection);
		      n_open_streams++;
		    }
		}));
  if ((tx_closed || !n_open_streams) && clib_llist_elt_is_linked (hc, sched_list))
    clib_llist_remove (wrk->ctx_pool, sched_list, hc);
  if (n_open_streams == 0)
    {
      if (!hc->is_draining)
	http_disconnect_transport (hc);
      /* Notify app that transport for parent req is closing to avoid
       * potentially deleting the connection in ready state on transport
       * cleanup */
      if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
	{
	  req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
	  session_transport_closing_notify (&req->connection);
	}
    }
}

static void
http2_transport_reset_callback (http_ctx_t *hc)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u32 req_index, stream_id;
  http_ctx_t *req;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));

  if (hc->flags & HTTP_CONN_F_EXPECT_SERVER_SETTINGS)
    http2_client_setup_failed (hc, SESSION_E_UNKNOWN);

  hash_foreach (stream_id, req_index, hc->req_by_stream_id, ({
		  req = http_ctx_get_w_thread (req_index, hc->c_thread_index);
		  if (PREDICT_FALSE (req->access_log != 0))
		    http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
		  http_body_abort (hc, req);
		  if (req->stream_state != HTTP2_STREAM_STATE_CLOSED)
		    {
		      HTTP_DBG_LIFECYCLE ("req=%U",
					  HTTP_CTX_INDEX_FMT_ARGS (hc->c_thread_index, req_index));
		      if (!(hc->flags & HTTP_CONN_F_IS_SERVER) &&
			  (req->req_flags & HTTP_REQ_F_RX_EOF))
			{
			  /* TCP loss cancels TX, but cannot invalidate completed RX. */
			  if (req->tx_buf.vft)
			    http2_req_cancel_tx (hc, req);
			  req->stream_state = HTTP2_STREAM_STATE_CLOSED;
			}
		      else
			{
			  session_transport_reset_notify (&req->connection);
			  session_transport_closed_notify (&req->connection);
			}
		    }
		}));

  if (hc->hc_parent_req_index != SESSION_INVALID_INDEX)
    {
      req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
      if (!(req->req_flags & HTTP_REQ_F_RX_EOF))
	{
	  session_transport_reset_notify (&req->connection);
	  session_transport_closed_notify (&req->connection);
	}
    }

  if (clib_llist_elt_is_linked (hc, sched_list))
    clib_llist_remove (wrk->ctx_pool, sched_list, hc);
}

static void
http2_transport_conn_reschedule_callback (http_ctx_t *hc)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);

  HTTP_DBG_IO ("transport=%U", HTTP_CTX_FMT_ARGS (hc));

  /* last reschedule data sending */
  if (hc->flags & HTTP_CONN_F_TS_DESCHED)
    {
      hc->flags &= ~HTTP_CONN_F_TS_DESCHED;
      /* reschedule connection if something is waiting in queue */
      if (hc->tx_continuation_stream_id ||
	  !clib_llist_is_empty (wrk->ctx_pool, stream_sched_list,
				clib_llist_elt (wrk->ctx_pool, hc->new_tx_streams)) ||
	  !clib_llist_is_empty (wrk->ctx_pool, stream_sched_list,
				clib_llist_elt (wrk->ctx_pool, hc->old_tx_streams)) ||
	  !clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list,
				clib_llist_elt (wrk->ctrl_msg_pool, hc->pending_ctrl_frames)))
	http2_conn_schedule (hc, hc->c_thread_index);
    }
}

static void
http2_conn_accept_callback (http_ctx_t *hc)
{
  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  http2_conn_init (hc, 0);
}

static int
http2_conn_connect_stream_callback (http_ctx_t *hc, u32 *req_index)
{
  http_ctx_t *req;
  u32 hc_index = hc->hc_hc_index;
  clib_thread_index_t thread_index = hc->c_thread_index;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));
  ASSERT (!(hc->flags & HTTP_CONN_F_IS_SERVER));
  ASSERT (!(hc->flags & HTTP_CONN_F_EXPECT_SERVER_SETTINGS));
  if (hc->last_opened_stream_id == HTTP2_MAX_STREAM_ID)
    return SESSION_E_REFUSED;
  if (hc->req_num >= hc->peer_settings.max_concurrent_streams)
    {
      http_stream_stat_inc (thread_index, HTTP_VERSION_2, HTTP_STREAM_STAT_STREAM_OPEN_BLOCKED);
      return SESSION_E_MAX_STREAMS_HIT;
    }
  req = http2_conn_alloc_req (hc_index, thread_index, 0);
  hc = http_ctx_get_w_thread (hc_index, thread_index);
  hash_set (hc->req_by_stream_id, http2_req_table_key (req),
	    ((http_req_handle_t) req->hr_req_handle).req_index);
  req->hr_pa_wrk_index = hc->hc_pa_wrk_index;
  http_req_state_change (req, HTTP_REQ_STATE_WAIT_APP_METHOD);
  *req_index = req->hr_req_handle;
  return SESSION_E_NONE;
}

static void
http2_conn_cleanup_callback (http_ctx_t *hc)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  u32 req_index, stream_id, *req_index_p, *req_indices = 0;
  http_ctx_t *req;

  HTTP_DBG_LIFECYCLE ("transport=%U", HTTP_CTX_FMT_ARGS (hc));

  if (hc->flags & HTTP_CONN_F_NEED_REINIT)
    return;

  if (clib_llist_elt_is_linked (hc, sched_list))
    clib_llist_remove (wrk->ctx_pool, sched_list, hc);

  hash_foreach (stream_id, req_index, hc->req_by_stream_id,
		({ vec_add1 (req_indices, req_index); }));

  vec_foreach (req_index_p, req_indices)
    {
      req = http_ctx_get_w_thread (*req_index_p, hc->c_thread_index);
      /* Idle children have no wire stream to close from the transport callback. */
      if (!req->stream_id && req->c_s_index != SESSION_INVALID_INDEX)
	session_transport_closing_notify (&req->connection);
      http2_conn_free_req (hc, req, hc->c_thread_index);
    }
  if ((hc->hc_parent_req_index != SESSION_INVALID_INDEX))
    {
      req = http_ctx_get_w_thread (hc->hc_parent_req_index, hc->c_thread_index);
      if (req->stream_state != HTTP2_STREAM_STATE_CLOSED)
	session_transport_closing_notify (&req->connection);
      http2_conn_free_req (hc, req, hc->c_thread_index);
    }

  vec_free (req_indices);
  http2_conn_destroy (hc);
}

static int
http2_update_settings (http_settings_t type, u32 value)
{
  http_main_t *hm = &http_main;

  switch (type)
    {
#define _(v, label, member, min, max, default_value, err_code, server, client)                     \
  case HTTP2_SETTINGS_##label:                                                                     \
    if (!(value >= (min) && value <= (max)))                                                       \
      return -1;                                                                                   \
    hm->h2_settings.member = value;                                                                \
    return 0;
      foreach_http2_settings
#undef _
	default : return -1;
    }
}

static uword
http2_unformat_config_callback (unformat_input_t *input)
{
  u32 value;

  if (!input)
    return 0;

  unformat_skip_white_space (input);
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "initial-window-size %u", &value))
	{
	  if (http2_update_settings (HTTP2_SETTINGS_INITIAL_WINDOW_SIZE,
				     value))
	    return 0;
	}
      else if (unformat (input, "max-frame-size %u", &value))
	{
	  if (http2_update_settings (HTTP2_SETTINGS_MAX_FRAME_SIZE, value))
	    return 0;
	}
      else if (unformat (input, "max-header-list-size %u", &value))
	{
	  if (http2_update_settings (HTTP2_SETTINGS_MAX_HEADER_LIST_SIZE,
				     value))
	    return 0;
	}
      else if (unformat (input, "header-table-size %u", &value))
	{
	  if (value < HPACK_DEFAULT_HEADER_TABLE_SIZE || value > HTTP2_MAX_HEADER_TABLE_SIZE ||
	      http2_update_settings (HTTP2_SETTINGS_HEADER_TABLE_SIZE, value))
	    return 0;
	}
      else if (unformat (input, "max-concurrent-streams %u", &value))
	{
	  if (value == 0 || http2_update_settings (HTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, value))
	    return 0;
	}
      else
	return 0;
    }
  return 1;
}

const static http_engine_vft_t http2_engine = {
  .name = "http2",
  .req_get_connection = http2_req_get_connection,
  .format_req = http2_format_req,
  .app_tx_callback = http2_app_tx_callback,
  .send_continue = http2_send_continue,
  .app_rx_evt_callback = http2_app_rx_evt_callback,
  .app_close_callback = http2_app_close_callback,
  .app_reset_callback = http2_app_reset_callback,
  .transport_connected_callback = http2_transport_connected_callback,
  .transport_rx_callback = http2_transport_rx_callback,
  .transport_close_callback = http2_transport_close_callback,
  .transport_reset_callback = http2_transport_reset_callback,
  .transport_conn_reschedule_callback = http2_transport_conn_reschedule_callback,
  .conn_accept_callback = http2_conn_accept_callback,
  .conn_connect_stream_callback = http2_conn_connect_stream_callback,
  .conn_cleanup_callback = http2_conn_cleanup_callback,
  .unformat_cfg_callback = http2_unformat_config_callback,
};

clib_error_t *
http2_init (vlib_main_t *vm)
{
  http_main_t *hm = &http_main;

  hm->h2_settings = http2_default_conn_settings;
  hm->h2_settings.max_concurrent_streams = 100;	  /* by default unlimited */
  hm->h2_settings.max_header_list_size = 1 << 14; /* by default unlimited */
  hm->h2_settings.enable_connect_protocol = 1;	  /* enable extended connect */
  hm->h2_settings.enable_push = 0;		  /* by default enabled */
  http_register_engine (&http2_engine, HTTP_VERSION_2);

  return 0;
}

VLIB_INIT_FUNCTION (http2_init) = {
  .runs_after = VLIB_INITS ("http_transport_init"),
};
