/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#include <http/http_private.h>
#include <vnet/session/application_eventing.h>

STATIC_ASSERT (sizeof (app_evt_msg_t) + sizeof (app_evt_msg_data_t) +
		   sizeof (app_evt_msg_data_session_stats_t) + sizeof (http_access_log_record_t) +
		   HTTP_ACCESS_LOG_MAX_TARGET_LEN <=
		 STRUCT_SIZE_OF (app_evt_buffer_chunk_t, data),
	       "HTTP access log event must fit in one event buffer chunk");

static u64 http_access_log_connection_id;

void
http_access_log_start (http_ctx_t *hc, http_ctx_t *req, u64 request_id, const u8 *target,
		       u32 target_len, bool prepend_slash)
{
  u32 stored_len = clib_min (target_len, HTTP_ACCESS_LOG_MAX_TARGET_LEN - (u32) prepend_slash);
  transport_endpoint_t peer = {};
  http_access_log_t *log;

  ASSERT (!req->access_log);
  log = clib_mem_alloc_or_null (sizeof (*log) + prepend_slash + stored_len);
  if (!log)
    return;

  if (hc->version == HTTP_VERSION_3)
    {
      http_ctx_t *pool = http_worker_get (hc->c_thread_index)->ctx_pool;
      if (!hc->access_log_connection_id)
	clib_llist_anchor_init (pool, access_log_requests, hc);
      clib_llist_add_tail (pool, access_log_requests, req, hc);
    }

  session_get_endpoint (session_get_from_handle (hc->hc_tc_session_handle), &peer, 0);
  if (!hc->access_log_connection_id)
    hc->access_log_connection_id =
      __atomic_add_fetch (&http_access_log_connection_id, 1, __ATOMIC_RELAXED);

  log->udp_rx_staged_bytes = 0;
  log->udp_tx_payload_len = 0;
  http_access_log_record_t *record = &log->record;
  *record = (http_access_log_record_t) {
    .version = HTTP_ACCESS_LOG_VERSION,
    .http_version = hc->version,
    .method = req->method,
    .flags = stored_len < target_len ? HTTP_ACCESS_LOG_F_TARGET_TRUNCATED : 0,
    .peer_is_ip4 = peer.is_ip4,
    .peer_port = clib_net_to_host_u16 (peer.port),
    .connection_id = hc->access_log_connection_id,
    .request_id = request_id,
    .peer_ip = peer.ip,
    .target_len = prepend_slash + stored_len,
  };
  if (prepend_slash)
    record->target[0] = '/';
  if (stored_len)
    clib_memcpy_fast (record->target + prepend_slash, target, stored_len);

  req->access_log_start_time = vlib_time_now (vlib_get_main ());
  req->access_log = log;
}

void
http_access_log_set_status (http_ctx_t *req, http_status_code_t status)
{
  static const u16 status_numbers[] = {
#define _(code, name, str) [HTTP_STATUS_##name] = code,
    foreach_http_status_code
#undef _
  };

  if (req->access_log && (status >= HTTP_STATUS_OK || status == HTTP_STATUS_SWITCHING_PROTOCOLS))
    req->access_log->record.status_code = status_numbers[status];
}

static void
http_access_log_send (http_ctx_t *req, const http_access_log_record_t *record)
{
  app_evt_collector_t *collector;
  app_evt_collector_wrk_t *worker;
  app_evt_buffer_chunk_t *chunk;
  u32 record_len = sizeof (*record) + record->target_len;
  session_t *as = session_get_if_valid (req->c_s_index, req->c_thread_index);
  application_t *app = as ? app_worker_get_app (as->app_wrk_index) : 0;

  if (!app)
    return;
  if (app->evt_collector_session_filter)
    {
      http_ctx_t *hc = http_ctx_get_w_thread (req->hr_hc_index, req->c_thread_index);

      if (!hash_get (app->evt_collector_session_filter,
		     hc->hc_listener_metadata->app_listener_handle))
	return;
    }
  collector = app_evt_collector_get (app->evt_collector_index);
  if (!collector || !collector->is_ready)
    return;
  worker = app_evt_collector_wrk_get (collector, req->c_thread_index);
  if (worker->session_handle == SESSION_INVALID_HANDLE)
    return;
  if (PREDICT_FALSE (pool_elts (worker->buf.chunks) >= http_main.access_log_backlog_limit))
    {
      /* Give a full queue a chance to drain after a FIFO allocation failure. */
      app_evt_collector_wrk_send (worker);
      if (pool_elts (worker->buf.chunks) >= http_main.access_log_backlog_limit)
	{
	  http_backpressure_stat_inc (req->c_thread_index, record->http_version,
				      HTTP_BACKPRESSURE_STAT_ACCESS_LOG_DROPPED);
	  return;
	}
    }

  app_evt_msg_data_session_stats_t stats = {
    .transport_proto_type = TRANSPORT_PROTO_HTTP,
    .msg_len = sizeof (stats) + record_len,
  };
  app_evt_msg_data_t data = {
    .data_type = APP_EVT_MSG_DATA_SESSION_STATS,
    .msg_len = sizeof (data) + stats.msg_len,
  };
  app_evt_msg_t msg = {
    .msg_type = APP_EVT_MSG_DATA,
    .msg_len = sizeof (msg) + data.msg_len,
  };

  chunk = app_evt_buffer_alloc_chunk (&worker->buf);
  app_evt_buf_chunk_append (chunk, &msg, sizeof (msg));
  app_evt_buf_chunk_append (chunk, &data, sizeof (data));
  app_evt_buf_chunk_append (chunk, &stats, sizeof (stats));
  app_evt_buf_chunk_append (chunk, record, record_len);
  app_evt_buffer_append_chunk (&worker->buf, chunk);
  app_evt_collector_wrk_send (worker);
}

void
http_access_log_finish (http_ctx_t *req, http_access_log_outcome_t outcome)
{
  http_access_log_t *log = req->access_log;

  if (!log)
    return;

  if (((http_req_handle_t) req->hr_req_handle).version == HTTP_VERSION_3)
    {
      http_ctx_t *pool = http_worker_get (req->c_thread_index)->ctx_pool;
      clib_llist_remove (pool, access_log_requests, req);
    }

  req->access_log = 0;
  http_access_log_record_t *record = &log->record;
  record->duration_us = (vlib_time_now (vlib_get_main ()) - req->access_log_start_time) * 1e6;
  req->access_log_start_time = 0;
  record->outcome = outcome;
  http_access_log_send (req, record);
  clib_mem_free (log);
}

void
http_access_log_abort_pending (http_ctx_t *hc)
{
  if (hc->version != HTTP_VERSION_3 || !hc->access_log_connection_id || http_ctx_is_stream (hc))
    return;

  http_ctx_t *pool = http_worker_get (hc->c_thread_index)->ctx_pool;
  while (!clib_llist_is_empty (pool, access_log_requests, hc))
    {
      http_ctx_t *req = clib_llist_next (pool, access_log_requests, hc);
      http_access_log_finish (req, HTTP_ACCESS_LOG_OUTCOME_ABORTED);
    }
}
