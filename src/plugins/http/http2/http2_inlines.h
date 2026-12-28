/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#ifndef SRC_PLUGINS_HTTP_HTTP2_INLINES_H_
#define SRC_PLUGINS_HTTP_HTTP2_INLINES_H_

#include <http/http2/http2.h>

/* DATA dispatch callbacks return 0 to continue the pass and 1 to retry. */
#define HTTP2_SCHED_DATA_DISCARDED 2

static_always_inline void
http2_conn_schedule_w_worker (http_worker_t *wrk, http_ctx_t *hc)
{
  http_ctx_t *he;

  if (!clib_llist_elt_is_linked (hc, sched_list) && !(hc->flags & HTTP_CONN_F_TS_DESCHED))
    {
      he = clib_llist_elt (wrk->ctx_pool, wrk->sched_head);
      clib_llist_add_tail (wrk->ctx_pool, sched_list, hc, he);
    }
}

static_always_inline int
http2_req_tx_empty_eof (http_ctx_t *req)
{
  return req->tx_buf.vft &&
	 (req->req_flags & (HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_EOF)) ==
	   (HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_EOF) &&
	 !http_io_as_max_read (req);
}

static_always_inline int
http2_req_tx_empty_dgram (http_ctx_t *req)
{
  session_dgram_pre_hdr_t hdr;

  if (!http_req_state_is_udp_tunnel (req->req_state) ||
      req->capsule_ctx_tx.state != HTTP2_CAPSULE_TX_START ||
      http_io_as_max_read (req) < SESSION_CONN_HDR_LEN)
    return 0;

  http_io_as_peek (req, (u8 *) &hdr, sizeof (hdr), 0);
  return hdr.data_length == 0;
}

static_always_inline u32
http2_dgram_stream_credit_needed (u32 payload_len)
{
  return payload_len + HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD;
}

/* A new capsule needs credit for the whole datagram. Other DATA can progress
 * with one byte of stream credit. Return zero when there is no payload. */
static_always_inline u32
http2_req_tx_stream_credit_needed (http_ctx_t *req)
{
  if (req->tx_buf.vft && req->tx_buf.type == HTTP_BUFFER_PTR)
    return http_buffer_bytes_left (&req->tx_buf) > 0;
  if (req->c_s_index == SESSION_INVALID_INDEX)
    return 0;

  u32 available = http_io_as_max_read (req);
  if (http_req_state_is_udp_tunnel (req->req_state) &&
      req->capsule_ctx_tx.state == HTTP2_CAPSULE_TX_START)
    {
      session_dgram_pre_hdr_t hdr;
      if (available < SESSION_CONN_HDR_LEN)
	return 0;
      http_io_as_peek (req, (u8 *) &hdr, sizeof (hdr), 0);
      if (!hdr.data_length || available - SESSION_CONN_HDR_LEN < hdr.data_length)
	return 0;
      return http2_dgram_stream_credit_needed (hdr.data_length);
    }
  return available > 0;
}

static_always_inline bool
http2_req_tx_stream_ready (http_ctx_t *req)
{
  if (req->peer_stream_window <= 0 || (req->req_flags & HTTP_REQ_F_NEED_WINDOW_UPDATE))
    return false;
  u32 needed = http2_req_tx_stream_credit_needed (req);
  return needed && (u32) req->peer_stream_window >= needed;
}

static_always_inline bool
http2_sched_data_waits_for_fifo (http_worker_t *wrk, http_ctx_t *hc, http_ctx_t *head)
{
  for (http_ctx_t *req = clib_llist_next (wrk->ctx_pool, stream_sched_list, head); req != head;
       req = clib_llist_next (wrk->ctx_pool, stream_sched_list, req))
    if (http2_req_tx_empty_eof (req) || (hc->peer_window && http2_req_tx_stream_ready (req)))
      return true;
  return false;
}

static_always_inline void
http2_note_connection_window_blocked (http_worker_t *wrk, http_ctx_t *hc, http_ctx_t *req)
{
  if (!hc->h2_conn_window_blocked && http2_req_tx_stream_ready (req))
    {
      hc->h2_conn_window_blocked = 1;
      wrk->stats.backpressure[HTTP_VERSION_2][HTTP_BACKPRESSURE_STAT_CONNECTION_WINDOW_STALL]++;
    }
}

static_always_inline void
http2_req_schedule_data_tx_w_worker (http_worker_t *wrk, http_ctx_t *hc, http_ctx_t *req)
{
  ASSERT (!clib_llist_elt_is_linked (req, stream_sched_list));
  http_ctx_t *head = clib_llist_elt (wrk->ctx_pool, hc->old_tx_streams);
  clib_llist_add_tail (wrk->ctx_pool, stream_sched_list, req, head);
  if (!hc->peer_window)
    http2_note_connection_window_blocked (wrk, hc, req);
}

static_always_inline void
http2_req_wait_for_stream_window (http_worker_t *wrk, http_ctx_t *req, bool has_payload)
{
  req->req_flags |= HTTP_REQ_F_NEED_WINDOW_UPDATE;
  if (has_payload && !(req->req_flags & HTTP_REQ_F_TX_WINDOW_BLOCKED))
    {
      req->req_flags |= HTTP_REQ_F_TX_WINDOW_BLOCKED;
      wrk->stats.backpressure[HTTP_VERSION_2][HTTP_BACKPRESSURE_STAT_STREAM_WINDOW_STALL]++;
    }
}

static_always_inline bool
http2_req_tunnel_tx_closed (const http_ctx_t *req)
{
  return (req->req_flags & HTTP_REQ_F_H2_TUNNEL_CLOSE_PENDING) ||
	 (req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED &&
	  (req->req_flags & (HTTP_REQ_F_IS_TUNNEL | HTTP_REQ_F_PEER_CLOSED)) ==
	    HTTP_REQ_F_IS_TUNNEL);
}

/* Return nonzero if DATA work needs another scheduler pass. */
static_always_inline int
http2_sched_dispatch_data_queue (http_worker_t *wrk, http_ctx_t *hc, u8 *n_emissions,
				 u8 max_emissions)
{
  http_ctx_t *head = clib_llist_elt (wrk->ctx_pool, hc->old_tx_streams);
  clib_llist_index_t ri = clib_llist_next_index (head, stream_sched_list);
  http_ctx_t *req;

  /* TODO: RFC9218 Prioritization (urgency will be weight) */
  while (ri != hc->old_tx_streams && !http_io_ts_check_write_thresh (hc) &&
	 *n_emissions < max_emissions)
    {
      ASSERT (hc->flags & HTTP_CONN_F_HAS_REQUEST);
      req = clib_llist_elt (wrk->ctx_pool, ri);
      ri = clib_llist_next_index (req, stream_sched_list);
      /* Empty END_STREAM DATA and local datagram discards need no credit. */
      if (!hc->peer_window && !http2_req_tx_empty_eof (req) && !http2_req_tx_empty_dgram (req))
	{
	  http2_note_connection_window_blocked (wrk, hc, req);
	  continue;
	}
      HTTP_DBG (1, "sending data req_index %x", ((http_req_handle_t) req->hr_req_handle).req_index);
      clib_llist_remove (wrk->ctx_pool, stream_sched_list, req);
      int result = req->dispatch_data_cb (req, hc, n_emissions);
      if (PREDICT_FALSE (result))
	{
	  if (result != HTTP2_SCHED_DATA_DISCARDED)
	    return 1;
	  /* Charge the discard for scheduler work without recording a wire emission. */
	  max_emissions--;
	}
      /* revisit requeued streams while credit remains */
      if (hc->peer_window > 0)
	ri = clib_llist_next_index (head, stream_sched_list);
    }
  return ri != hc->old_tx_streams;
}

static_always_inline int
http2_req_update_peer_window (http_worker_t *wrk, http_ctx_t *hc, http_ctx_t *req, i64 delta)
{
  i64 new_value;

  new_value = (i64) req->peer_stream_window + delta;
  if (new_value > HTTP2_WIN_SIZE_MAX)
    return -1;
  req->peer_stream_window = (i32) new_value;
  HTTP_DBG (1, "new window size %d", req->peer_stream_window);
  if (req->dispatch_headers_cb || !req->dispatch_data_cb || http2_req_tunnel_tx_closed (req) ||
      (req->req_flags & (HTTP_REQ_F_TX_CANCELLED | HTTP_REQ_F_TX_PTR_WAIT_CONTINUE)))
    return 0;
  /* Late credit must not restart an already finished streaming producer. */
  if ((req->req_flags & HTTP_REQ_F_TX_STREAMING) && !req->tx_buf.vft)
    return 0;
  /* settings change can make stream window negative */
  if (req->peer_stream_window <= 0 && !http2_req_tx_empty_eof (req))
    {
      HTTP_DBG (1, "descheduling need stream window update");
      if (clib_llist_elt_is_linked (req, stream_sched_list) && !http2_req_tx_empty_dgram (req))
	{
	  http2_req_wait_for_stream_window (wrk, req, http2_req_tx_stream_credit_needed (req) != 0);
	  clib_llist_remove (wrk->ctx_pool, stream_sched_list, req);
	}
      else
	req->req_flags |= HTTP_REQ_F_NEED_WINDOW_UPDATE;
      return 0;
    }
  if (req->req_flags & HTTP_REQ_F_NEED_WINDOW_UPDATE)
    {
      req->req_flags &= ~HTTP_REQ_F_NEED_WINDOW_UPDATE;
      if (!clib_llist_elt_is_linked (req, stream_sched_list))
	http2_req_schedule_data_tx_w_worker (wrk, hc, req);
      if (hc->peer_window > 0)
	http2_conn_schedule_w_worker (wrk, hc);
    }
  return 0;
}

#endif /* SRC_PLUGINS_HTTP_HTTP2_INLINES_H_ */
