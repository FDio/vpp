/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/session.h>
#include <http/http.h>
#include <http/http_header_names.h>
#include <http/http_content_types.h>
#include <http/http_status_codes.h>
#include <vppinfra/unix.h>

#define HC_DEBUG 0

#if HC_DEBUG
#define HC_DBG(_fmt, _args...) clib_warning (_fmt, ##_args)
#else
#define HC_DBG(_fmt, _args...)
#endif

#define foreach_hc_s_flag                                                                          \
  _ (1, IS_CLOSED)                                                                                 \
  _ (2, PRINTABLE_BODY)                                                                            \
  _ (4, CHUNKED_BODY)                                                                              \
  _ (8, IS_PARENT)                                                                                 \
  _ (16, TX_EOF)                                                                                   \
  _ (32, RX_STREAMING)                                                                             \
  _ (64, RX_EOF)

typedef enum hc_s_flag_
{
#define _(n, s) HC_S_FLAG_##s = n,
  foreach_hc_s_flag
#undef _
} hc_s_flags;

typedef struct
{
  u64 max_req;
  u64 request_count;
  f64 start, end;
  f64 elapsed_time;
  f64 max_run_time;
} hc_stats_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 session_index;
  clib_thread_index_t thread_index;
  u64 to_recv;
  http_status_code_t sc;
  u8 session_flags;
  hc_stats_t stats;
  u64 data_offset;
  u64 body_recv;
  u64 body_len;
  http_header_table_t resp_headers;
  u8 *http_response;
  u8 *response_status;
  FILE *file_ptr;
  union
  {
    u32 child_count;
    u32 parent_index;
  };
  u32 http_session_index;
} hc_session_t;

typedef struct
{
  hc_session_t *sessions;
  clib_thread_index_t thread_index;
  vlib_main_t *vlib_main;
  u8 *headers_buf;
  http_headers_ctx_t req_headers;
  http_msg_t msg;
  u32 session_index;
  bool has_common_headers;
} hc_worker_t;

typedef struct
{
  u8 *name;
  u8 *value;
} hc_http_header_t;

typedef struct
{
  u32 app_index;
  u32 cli_node_index;
  u8 attached;
  u8 *uri;
  session_endpoint_cfg_t connect_sep;
  u8 *target;
  u8 *authority;
  u8 *data;
  hc_worker_t *wrk;
  hc_http_header_t *custom_header;
  u8 is_file;
  u8 use_ptr;
  u8 *filename;
  bool verbose;
  f64 timeout;
  http_req_method_t req_method;
  u64 reqs_per_session;
  u64 reqs_remainder;
  f64 duration;
  bool repeat;
  bool multi_session;
  u32 done_count;
  u32 connected_counter;
  u32 worker_index;
  u32 max_sessions;
  u32 max_streams;
  u32 private_segment_size;
  u32 prealloc_fifos;
  u32 fifo_size;
  u32 rx_fifo_size;
  u8 *appns_id;
  u64 appns_secret;
  clib_spinlock_t lock;
  bool was_transport_closed;
  u32 ckpair_index;
  u64 max_body_size;
  http_version_t http_version;
  u32 max_redirects;
  u32 redirect_count;
  bool allow_redirect;
} hc_main_t;

typedef enum
{
  HC_CONNECT_FAILED = 1,
  HC_TRANSPORT_CLOSED,
  HC_REPLY_RECEIVED,
  HC_GENERIC_ERR,
  HC_FOPEN_FAILED,
  HC_REPEAT_DONE,
  HC_MAX_STREAMS_HIT,
  HC_MAX_REDIRECTS_HIT,
  HC_NO_LOCATION_HEADER,
  HC_LOC_PARSE_ERROR,
} hc_cli_signal_t;

#define mime_printable_max_len 35
const char mime_printable[][mime_printable_max_len] = {
  "text/\0",
  "application/json\0",
  "application/javascript\0",
  "application/x-yaml\0",
  "application/x-www-form-urlencoded\0",
  "application/xml\0",
  "application/x-sh\0",
  "application/x-tex\0",
  "application/x-javascript\0",
  "application/x-powershell\0"
};
static hc_main_t hc_main;
static hc_stats_t hc_stats;

static inline bool
hc_req_method_has_body (http_req_method_t method)
{
  return (method == HTTP_REQ_POST || method == HTTP_REQ_PUT);
}

static inline http_msg_data_type_t
hc_msg_data_type (hc_main_t *hcm)
{
  if (hcm->req_method == HTTP_REQ_PUT && !hcm->use_ptr)
    return HTTP_MSG_DATA_STREAMING;

  return hcm->use_ptr ? HTTP_MSG_DATA_PTR : HTTP_MSG_DATA_INLINE;
}

static inline void
hc_msg_set_offsets (http_msg_t *msg)
{
  msg->data.target_path_offset = 0;
  msg->data.target_authority_offset = msg->data.target_path_len;
  msg->data.headers_offset = msg->data.target_path_len + msg->data.target_authority_len;
  msg->data.body_offset = msg->data.headers_offset + msg->data.headers_len;
}

static inline hc_worker_t *
hc_worker_get (clib_thread_index_t thread_index)
{
  return &hc_main.wrk[thread_index];
}

static inline hc_session_t *
hc_session_get (u32 session_index, clib_thread_index_t thread_index)
{
  hc_worker_t *wrk = hc_worker_get (thread_index);
  return pool_elt_at_index (wrk->sessions, session_index);
}

static hc_session_t *
hc_session_alloc (hc_worker_t *wrk)
{
  hc_session_t *s;

  pool_get_zero (wrk->sessions, s);
  s->session_index = s - wrk->sessions;
  s->thread_index = wrk->thread_index;
  HC_DBG ("[%u]%u", s->thread_index, s->session_index);

  return s;
}

static int
hc_shutdown_tx (session_t *s, hc_session_t *hs)
{
  hc_main_t *hcm = &hc_main;
  if (hc_msg_data_type (hcm) == HTTP_MSG_DATA_STREAMING &&
      !(hs->session_flags & HC_S_FLAG_TX_EOF) && hs->data_offset == vec_len (hcm->data))
    {
      vnet_shutdown_args_t a = { .handle = s->handle, .app_index = hcm->app_index };
      hs->session_flags |= HC_S_FLAG_TX_EOF;
      return vnet_shutdown_session (&a);
    }
  return 0;
}

static int
hc_request (session_t *s, hc_worker_t *wrk, hc_session_t *hc_session)
{
  hc_main_t *hcm = &hc_main;
  u64 to_send;
  u32 n_enq;
  int rv;

  hc_session->data_offset = 0;

  if (hcm->use_ptr)
    {
      uword ptrs[4], *p = ptrs;
      *p++ = pointer_to_uword (hcm->target);
      if (wrk->msg.data.target_authority_len)
	*p++ = pointer_to_uword (hcm->authority);
      *p++ = pointer_to_uword (wrk->headers_buf);
      if (hc_req_method_has_body (hcm->req_method))
	*p++ = pointer_to_uword (hcm->data);
      svm_fifo_seg_t segs[2] = { { (u8 *) &wrk->msg, sizeof (wrk->msg) },
				 { (u8 *) ptrs, (p - ptrs) * sizeof (uword) } };
      rv = svm_fifo_enqueue_segments (s->tx_fifo, segs, 2, 0 /* allow partial */);
      ASSERT (rv == segs[0].len + segs[1].len);
      goto done;
    }

  rv = svm_fifo_enqueue (s->tx_fifo, sizeof (wrk->msg), (u8 *) &wrk->msg);
  ASSERT (rv == sizeof (wrk->msg));

  rv =
    svm_fifo_enqueue (s->tx_fifo, wrk->msg.data.target_path_len, hcm->target);
  ASSERT (rv == wrk->msg.data.target_path_len);

  if (wrk->msg.data.target_authority_len)
    {
      rv = svm_fifo_enqueue (s->tx_fifo, wrk->msg.data.target_authority_len, hcm->authority);
      ASSERT (rv == wrk->msg.data.target_authority_len);
    }

  rv = svm_fifo_enqueue (s->tx_fifo, wrk->req_headers.tail_offset,
			 wrk->headers_buf);
  ASSERT (rv == wrk->req_headers.tail_offset);
  if (hc_req_method_has_body (hcm->req_method))
    {
      to_send = vec_len (hcm->data);
      n_enq = clib_min (svm_fifo_size (s->tx_fifo), to_send);

      rv = svm_fifo_enqueue (s->tx_fifo, n_enq, hcm->data);
      hc_session->data_offset = (rv > 0) ? rv : 0;
      if (rv < to_send)
	{
	  svm_fifo_add_want_deq_ntf (s->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
	}
    }

done:
  if (svm_fifo_set_event (s->tx_fifo))
    {
      session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
    }
  return hc_shutdown_tx (s, hc_session);
}

static int
hc_connect_streams (u64 parent_handle, u32 parent_index)
{
  hc_main_t *hcm = &hc_main;
  vnet_connect_args_t _a, *a = &_a;
  hc_worker_t *wrk;
  hc_session_t *hs;
  u32 i;
  int rv;
  session_t *s;

  clib_memset (a, 0, sizeof (*a));
  clib_memcpy (&a->sep_ext, &hcm->connect_sep, sizeof (hcm->connect_sep));
  a->sep_ext.parent_handle = parent_handle;
  a->app_index = hcm->app_index;

  wrk = hc_worker_get (session_thread_from_handle (parent_handle));

  for (i = 0; i < (hcm->max_streams - 1); i++)
    {
      hs = hc_session_alloc (wrk);
      hs->parent_index = parent_index;
      a->api_context = hs->session_index;

      rv = vnet_connect_stream (a);
      if (rv)
	{
	  clib_warning ("connect returned: %U", format_session_error, rv);
	  if (rv == SESSION_E_MAX_STREAMS_HIT)
	    vlib_process_signal_event_mt (
	      vlib_get_main (), hcm->cli_node_index, HC_MAX_STREAMS_HIT, 0);
	  else
	    vlib_process_signal_event_mt (
	      vlib_get_main (), hcm->cli_node_index, HC_CONNECT_FAILED, 0);
	  return -1;
	}
      s = session_get_from_handle (a->sh);
      hs->http_session_index = s->session_index;
      hs->stats.max_req = hcm->reqs_per_session;
      hs->stats.max_run_time = hcm->duration;
      hs->stats.start = vlib_time_now (wrk->vlib_main);
      if (hc_request (s, wrk, hs))
	return -1;
    }

  return 0;
}

static void
hc_connect_rpc (void *rpc_args)
{
  vnet_connect_args_t *a = rpc_args;
  int rv = ~0;
  hc_main_t *hcm = &hc_main;
  hc_worker_t *wrk;
  hc_session_t *ho_hs;

  for (u32 i = 0; i < hcm->max_sessions; i++)
    {
      /* allocate half-open session */
      wrk = hc_worker_get (transport_cl_thread ());
      ho_hs = hc_session_alloc (wrk);
      ho_hs->session_flags |= HC_S_FLAG_IS_PARENT;
      a->api_context = ho_hs->session_index;

      rv = vnet_connect (a);
      if (rv)
	clib_warning ("connect returned: %U", format_session_error, rv);
    }

  session_endpoint_free_ext_cfgs (&a->sep_ext);
  vec_free (a);
}

static void
hc_connect ()
{
  hc_main_t *hcm = &hc_main;
  vnet_connect_args_t *a = 0;
  transport_endpt_ext_cfg_t *ext_cfg;
  transport_endpt_cfg_http_t http_cfg = { (u32) hcm->timeout, 0, 0 };

  vec_validate (a, 0);
  clib_memset (a, 0, sizeof (a[0]));
  clib_memcpy (&a->sep_ext, &hcm->connect_sep, sizeof (hcm->connect_sep));
  a->app_index = hcm->app_index;

  if (hcm->connect_sep.flags & SESSION_ENDPT_CFG_F_SECURE)
    {
      ext_cfg = session_endpoint_add_ext_cfg (
	&a->sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO,
	sizeof (transport_endpt_crypto_cfg_t));
      ext_cfg->crypto.ckpair_index = hcm->ckpair_index;
      switch (hcm->http_version)
	{
	case HTTP_VERSION_1:
	  ext_cfg->crypto.alpn_protos[0] = TLS_ALPN_PROTO_HTTP_1_1;
	  break;
	case HTTP_VERSION_2:
	  ext_cfg->crypto.alpn_protos[0] = TLS_ALPN_PROTO_HTTP_2;
	  break;
	case HTTP_VERSION_3:
	  ext_cfg->crypto.alpn_protos[0] = TLS_ALPN_PROTO_HTTP_3;
	  break;
	default:
	  break;
	}
    }
  else
    {
      if (hcm->http_version == HTTP_VERSION_2)
	http_cfg.flags |= HTTP_ENDPT_CFG_F_HTTP2_PRIOR_KNOWLEDGE;
    }

  ext_cfg = session_endpoint_add_ext_cfg (
    &a->sep_ext, TRANSPORT_ENDPT_EXT_CFG_HTTP, sizeof (http_cfg));
  clib_memcpy (ext_cfg->data, &http_cfg, sizeof (http_cfg));

  session_send_rpc_evt_to_thread_force (transport_cl_thread (), hc_connect_rpc,
					a);
}

static int
hc_session_connected_callback (u32 app_index, u32 ho_index, session_t *s,
			       session_error_t err)
{
  hc_main_t *hcm = &hc_main;
  hc_worker_t *wrk;
  hc_session_t *hc_session, *ho_session;
  hc_http_header_t *header;
  http_version_t http_version;
  u8 *f = 0;
  u32 s_index;

  if (err)
    {
      clib_warning ("connected error: %U", format_session_error, err);
      vlib_process_signal_event_mt (vlib_get_main (), hcm->cli_node_index,
				    HC_CONNECT_FAILED, 0);
      return -1;
    }

  wrk = hc_worker_get (s->thread_index);
  hc_session = hc_session_alloc (wrk);
  s_index = hc_session->session_index;
  /* Refetch ho_session after the alloc: hc_session_alloc() may have grown and
   * reallocated the same pool that ho_session points into, invalidating it. */
  ho_session = hc_session_get (ho_index, transport_cl_thread ());
  clib_memcpy_fast (hc_session, ho_session, sizeof (*hc_session));
  hc_session->session_index = s_index;
  hc_session->thread_index = s->thread_index;
  hc_session->http_session_index = s->session_index;

  clib_spinlock_lock_if_init (&hcm->lock);
  hcm->connected_counter++;
  clib_spinlock_unlock_if_init (&hcm->lock);

  hc_session->body_recv = 0;
  s->opaque = hc_session->session_index;
  wrk->session_index = hc_session->session_index;

  hc_session->stats.max_run_time = hcm->duration;
  if (hcm->multi_session)
    {
      hc_session->stats.max_req = hcm->reqs_per_session;
      clib_spinlock_lock_if_init (&hcm->lock);
      /* add remaining requests to the first connected session */
      if (hcm->connected_counter == 1)
	{
	  hc_session->stats.max_req += hcm->reqs_remainder;
	}
      clib_spinlock_unlock_if_init (&hcm->lock);
    }
  else
    {
      hc_session->stats.max_req = hcm->reqs_per_session;
      hcm->worker_index = s->thread_index;
    }
  if (hcm->filename)
    {
      if (hc_session->file_ptr == NULL)
	{
	  f = format (f, "/tmp/%s%c", hcm->filename, 0);
	  hc_session->file_ptr = fopen ((char *) f, "a");
	  vec_free (f);
	  if (hc_session->file_ptr == NULL)
	    {
	      vlib_process_signal_event_mt (
		wrk->vlib_main, hcm->cli_node_index, HC_FOPEN_FAILED, 0);
	      return -1;
	    }
	}
    }

  if (!wrk->has_common_headers)
    {
      wrk->has_common_headers = true;
      if (hc_req_method_has_body (hcm->req_method))
	{
	  if (hcm->is_file)
	    http_add_header (
	      &wrk->req_headers, HTTP_HEADER_CONTENT_TYPE,
	      http_content_type_token (HTTP_CONTENT_APP_OCTET_STREAM));
	  else
	    http_add_header (&wrk->req_headers, HTTP_HEADER_CONTENT_TYPE,
			     http_content_type_token (
			       HTTP_CONTENT_APP_X_WWW_FORM_URLENCODED));
	}
      else
	http_add_header (&wrk->req_headers, HTTP_HEADER_ACCEPT, "*", 1);

      vec_foreach (header, hcm->custom_header)
	http_add_custom_header (&wrk->req_headers, (const char *) header->name,
				vec_len (header->name),
				(const char *) header->value,
				vec_len (header->value));

      wrk->msg.method_type = hcm->req_method;
      if (hc_req_method_has_body (hcm->req_method) &&
	  hc_msg_data_type (hcm) != HTTP_MSG_DATA_STREAMING)
	wrk->msg.data.body_len = vec_len (hcm->data);
      else
	wrk->msg.data.body_len = 0;

      wrk->msg.type = HTTP_MSG_REQUEST;
      wrk->msg.data.flags = 0;
      /* request target len must be without null termination */
      wrk->msg.data.target_path_len = strlen ((char *) hcm->target);
      wrk->msg.data.target_authority_len = vec_len (hcm->authority);
      /* custom headers */
      wrk->msg.data.headers_len = wrk->req_headers.tail_offset;
      /* total length */
      wrk->msg.data.len = wrk->msg.data.target_path_len + wrk->msg.data.target_authority_len +
			  wrk->msg.data.headers_len + wrk->msg.data.body_len;

      wrk->msg.data.type = hc_msg_data_type (hcm);
      if (wrk->msg.data.type != HTTP_MSG_DATA_PTR)
	hc_msg_set_offsets (&wrk->msg);
    }

  hc_session->stats.start = vlib_time_now (wrk->vlib_main);

  if (hc_request (s, wrk, hc_session))
    return -1;

  http_version = http_session_get_version (s);
  if (http_version >= HTTP_VERSION_2 && hcm->max_streams > 1)
    {
      ASSERT (hc_session->session_flags & HC_S_FLAG_IS_PARENT);
      HC_DBG ("parent connected, going to open %u streams", hcm->max_streams - 1);
      hc_session->child_count = hcm->max_streams - 1;
      if (hc_connect_streams (session_handle (s), hc_session->session_index))
	return -1;
    }

  return 0;
}

static void
hc_session_disconnect (session_t *s)
{
  hc_main_t *hcm = &hc_main;
  vnet_disconnect_args_t _a = { 0 }, *a = &_a;
  int rv;
  if (s->flags & SESSION_F_APP_CLOSED)
    return;
  a->handle = session_handle (s);
  a->app_index = hcm->app_index;
  if ((rv = vnet_disconnect_session (a)))
    clib_warning ("warning: disconnect returned: %U", format_session_error,
		  rv);
  clib_spinlock_lock_if_init (&hcm->lock);
  hcm->done_count++;
  clib_spinlock_unlock_if_init (&hcm->lock);
}

static void
hc_session_transport_closed_callback (session_t *s)
{
  hc_main_t *hcm = &hc_main;
  hc_worker_t *wrk = hc_worker_get (s->thread_index);
  hc_session_t *hs = hc_session_get (s->opaque, s->thread_index);

  HC_DBG ("transport closed [%u]%u", s->thread_index, s->opaque);
  if (!hcm->repeat &&
      (hs->session_flags & (HC_S_FLAG_RX_STREAMING | HC_S_FLAG_RX_EOF | HC_S_FLAG_IS_CLOSED)))
    return;
  clib_spinlock_lock_if_init (&hcm->lock);
  if (s->session_state == SESSION_STATE_TRANSPORT_CLOSED && !(hs->session_flags & HC_S_FLAG_RX_EOF))
    {
      hcm->was_transport_closed = true;
    }

  /* send an event when all sessions are closed */
  if (hcm->done_count >= (hcm->max_sessions * hcm->max_streams))
    {
      if (hcm->was_transport_closed)
	{
	  vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index,
					HC_TRANSPORT_CLOSED, 0);
	}
      else
	{
	  vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index,
					HC_REPEAT_DONE, 0);
	}
    }
  clib_spinlock_unlock_if_init (&hcm->lock);
}

static void
hc_session_reset_callback (session_t *s)
{
  hc_main_t *hcm = &hc_main;
  hc_session_t *hc_session;
  vnet_disconnect_args_t _a = { 0 }, *a = &_a;
  hc_worker_t *wrk = hc_worker_get (s->thread_index);
  int rv;

  HC_DBG ("transport reset [%u]%u", s->thread_index, s->opaque);
  vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index,
				HC_TRANSPORT_CLOSED, 0);
  hc_session = hc_session_get (s->opaque, s->thread_index);
  hc_session->session_flags |= HC_S_FLAG_IS_CLOSED;

  a->handle = session_handle (s);
  a->app_index = hcm->app_index;
  if ((rv = vnet_disconnect_session (a)))
    clib_warning ("warning: disconnect returned: %U", format_session_error,
		  rv);
}

static bool
hc_http1_session_is_closing (session_t *s)
{
  return s->session_state >= SESSION_STATE_TRANSPORT_CLOSING &&
	 http_session_get_version (s) == HTTP_VERSION_1;
}

static int
hc_redirect (session_t *s, hc_worker_t *wrk, hc_session_t *hc_session,
	     http_status_code_t sc)
{
  hc_main_t *hcm = &hc_main;
  http_location_t http_location = {};
  int rv = 0;
  int send_err = 0;
  bool reusable = !hc_http1_session_is_closing (s) &&
		  !(hc_session->session_flags & HC_S_FLAG_RX_STREAMING) &&
		  wrk->msg.data.type != HTTP_MSG_DATA_STREAMING;
  const http_token_t *location_header = http_get_header (
    &hc_session->resp_headers, http_header_name_token (HTTP_HEADER_LOCATION));

  if (!location_header)
    {
      vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index,
				    HC_NO_LOCATION_HEADER, 0);
      hc_session_disconnect (s);
      return -2;
    }

  if (hcm->redirect_count >= hcm->max_redirects)
    {
      HC_DBG ("redirect limit hit (count: %d)", hcm->redirect_count);
      vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index,
				    HC_MAX_REDIRECTS_HIT, 0);
      hc_session_disconnect (s);
      goto cleanup;
    }

  /* 301 - 303 */
  if (hcm->req_method == HTTP_REQ_POST &&
      (sc >= HTTP_STATUS_MOVED && sc <= HTTP_STATUS_SEE_OTHER))
    {
      hc_http_header_t *header;
      hcm->req_method = HTTP_REQ_GET;
      vec_reset_length (hcm->data);
      wrk->msg.data.body_len = 0;

      http_truncate_headers_list (&wrk->req_headers);
      http_add_header (&wrk->req_headers, HTTP_HEADER_ACCEPT, "*", 1);
      vec_foreach (header, hcm->custom_header)
	http_add_custom_header (&wrk->req_headers, (const char *) header->name,
				vec_len (header->name),
				(const char *) header->value,
				vec_len (header->value));
    }
  rv = http_parse_from_location_header (location_header, &http_location);
  if (!rv && http_location.uri_type == HTTP_URI_TYPE_ABSOLUTE &&
      http_location.http_authority.host_type == HTTP_URI_HOST_TYPE_REG_NAME)
    rv = SESSION_E_NOSUPPORT;
  if (rv)
    {
      clib_warning ("location header parse error: %U", format_session_error,
		    rv);
      vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index,
				    HC_LOC_PARSE_ERROR, 0);
      hc_session_disconnect (s);
      send_err = rv;
      goto cleanup;
    }

  /* absolute locations name their own authority */
  if (http_location.uri_type == HTTP_URI_TYPE_ABSOLUTE)
    vec_reset_length (hcm->authority);

  vec_reset_length (hcm->target);
  if (http_location.path_offset == 0 &&
      http_location.uri_type == HTTP_URI_TYPE_ABSOLUTE)
    {
      vec_add1 (hcm->target, '/');
      vec_add1 (hcm->target, '\0');
    }
  else
    {
      vec_add (hcm->target, location_header->base + http_location.path_offset,
	       location_header->len - http_location.path_offset);
      vec_add1 (hcm->target, '\0');
    }

  HC_DBG ("parsed target: %s", hcm->target);

  if (reusable &&
      ((http_location.uri_type == HTTP_URI_TYPE_RELATIVE) ||
       (ip46_address_is_equal (&hcm->connect_sep.ip, &http_location.http_authority.ip) &&
	hcm->connect_sep.port == http_location.http_authority.port)))
    {
      HC_DBG ("relative location header or IPs and ports are identical");

      wrk->msg.method_type = hcm->req_method;
      wrk->msg.type = HTTP_MSG_REQUEST;
      wrk->msg.data.flags = 0;
      /* request target len must be without null termination */
      wrk->msg.data.target_path_len = strlen ((char *) hcm->target);
      wrk->msg.data.target_authority_len = vec_len (hcm->authority);
      /* custom headers */
      wrk->msg.data.headers_len = wrk->req_headers.tail_offset;
      /* total length */
      wrk->msg.data.len = wrk->msg.data.target_path_len + wrk->msg.data.target_authority_len +
			  wrk->msg.data.headers_len + wrk->msg.data.body_len;

      wrk->msg.data.type = hc_msg_data_type (hcm);
      if (wrk->msg.data.type != HTTP_MSG_DATA_PTR)
	hc_msg_set_offsets (&wrk->msg);

      send_err = hc_request (s, wrk, hc_session);
      if (send_err)
	{
	  clib_warning ("failed to send request, error %d", send_err);
	  send_err = -3;
	  goto cleanup;
	}
    }
  else
    {
      HC_DBG ("opening a new connection for redirect");
      if (http_location.uri_type == HTTP_URI_TYPE_ABSOLUTE)
	{
	  hcm->connect_sep.ip = http_location.http_authority.ip;
	  hcm->connect_sep.port = http_location.http_authority.port;
	  hcm->connect_sep.transport_proto = TRANSPORT_PROTO_HTTP;
	  if (http_location.scheme == HTTP_URL_SCHEME_HTTP)
	    hcm->connect_sep.flags &= ~SESSION_ENDPT_CFG_F_SECURE;
	  else
	    hcm->connect_sep.flags |= SESSION_ENDPT_CFG_F_SECURE;
	}
      wrk->has_common_headers = false;

      http_truncate_headers_list (&wrk->req_headers);
      if (hc_session->file_ptr)
	{
	  fclose (hc_session->file_ptr);
	  hc_session->file_ptr = 0;
	}
      if (!reusable)
	{
	  /* Retire this session before queued callbacks can finish the redirect. */
	  hc_session->session_flags |= HC_S_FLAG_IS_CLOSED;
	  http_free_header_table (&hc_session->resp_headers);
	  vec_free (hc_session->http_response);
	  vec_free (hc_session->response_status);
	  hc_session_disconnect (s);
	}
      hc_connect ();
    }

  hcm->redirect_count++;
cleanup:
  return send_err;
}

static void
hc_response_complete (session_t *s, hc_session_t *hc_session)
{
  hc_main_t *hcm = &hc_main;
  hc_worker_t *wrk = hc_worker_get (s->thread_index);
  bool closing = hc_http1_session_is_closing (s);
  int send_err = 0;

  if (closing)
    hc_session->session_flags |= HC_S_FLAG_RX_EOF;
  if (!hc_session->body_recv)
    hc_session->session_flags |= HC_S_FLAG_PRINTABLE_BODY;
  hc_session->stats.end = vlib_time_now (wrk->vlib_main);
  hc_session->stats.elapsed_time = hc_session->stats.end - hc_session->stats.start;

  if (hcm->repeat)
    {
      hc_session->stats.request_count++;

      if (closing || (hc_session->stats.elapsed_time >= hc_session->stats.max_run_time &&
		      hc_session->stats.request_count >= hc_session->stats.max_req))
	{
	  HC_DBG ("hc_session [%u]%u repeat done", hc_session->thread_index,
		  hc_session->session_index);
	  if (hc_session->session_flags & HC_S_FLAG_IS_PARENT)
	    {
	      /* parent must be closed last */
	      if (hc_session->child_count != 0)
		hc_session->session_flags |= HC_S_FLAG_IS_CLOSED;
	      else
		hc_session_disconnect (s);
	    }
	  else
	    {
	      hc_session_disconnect (s);
	      hc_session_t *parent =
		hc_session_get (hc_session->parent_index, hc_session->thread_index);
	      parent->child_count--;
	      if (parent->child_count == 0 && parent->session_flags & HC_S_FLAG_IS_CLOSED)
		hc_session_disconnect (
		  session_get (parent->http_session_index, parent->thread_index));
	    }
	}
      else
	{
	  HC_DBG ("hc_session [%u]%u doing another repeat", hc_session->thread_index,
		  hc_session->session_index);
	  send_err = hc_request (s, wrk, hc_session);
	  if (send_err)
	    clib_warning ("failed to send request, error %d", send_err);
	}
    }
  else if (hcm->allow_redirect)
    {
      switch (hc_session->sc)
	{
	case HTTP_STATUS_MOVED:
	case HTTP_STATUS_FOUND:
	case HTTP_STATUS_SEE_OTHER:
	case HTTP_STATUS_TEMPORARY_REDIRECT:
	case HTTP_STATUS_PERMANENT_REDIRECT:
	  send_err = hc_redirect (s, wrk, hc_session, hc_session->sc);
	  if (send_err)
	    clib_warning ("redirect failed, error %d", send_err);
	  break;
	default:
	  vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index, HC_REPLY_RECEIVED, 0);
	  hc_session_disconnect (s);
	  break;
	}
    }
  else
    {
      vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index, HC_REPLY_RECEIVED, 0);
      hc_session_disconnect (s);
    }
}

static void
hc_session_disconnect_callback (session_t *s)
{
  hc_session_t *hc_session;

  HC_DBG ("transport closing [%u]%u", s->thread_index, s->opaque);
  hc_session = hc_session_get (s->opaque, s->thread_index);
  /* stop doing new requests */
  hc_session->stats.max_req = 0;
  hc_session->stats.max_run_time = 0;
  if (hc_session->session_flags & HC_S_FLAG_RX_STREAMING)
    {
      hc_session->session_flags |= HC_S_FLAG_RX_EOF;
      hc_session->to_recv = 0;
      hc_response_complete (s, hc_session);
      return;
    }
  if (hc_session->session_flags & HC_S_FLAG_IS_PARENT)
    {
      /* parent must be closed last */
      if (hc_session->child_count)
	return;
    }
  hc_session_disconnect (s);
}

static int
hc_rx_callback (session_t *s)
{
  hc_main_t *hcm = &hc_main;
  hc_worker_t *wrk = hc_worker_get (s->thread_index);
  hc_session_t *hc_session = hc_session_get (s->opaque, s->thread_index);
  http_msg_t msg;
  int rv;
  u32 max_deq;
  http_version_t http_version;

  if (hc_session->session_flags & HC_S_FLAG_IS_CLOSED)
    {
      clib_warning ("hc_session_index[%d] is closed", s->opaque);
      return -1;
    }

  max_deq = svm_fifo_max_dequeue_cons (s->rx_fifo);
  if (PREDICT_FALSE (max_deq == 0))
    {
      HC_DBG ("no data to deq");
      return 0;
    }

  if (hc_session->to_recv == 0)
    {
      http_reset_header_table (&hc_session->resp_headers);
      rv = svm_fifo_dequeue (s->rx_fifo, sizeof (msg), (u8 *) &msg);
      ASSERT (rv == sizeof (msg));

      if (msg.type != HTTP_MSG_REPLY)
	{
	  clib_warning ("unexpected msg type %d", msg.type);
	  vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index,
					HC_GENERIC_ERR, 0);
	  return -1;
	}

      HC_DBG ("hc_session_index[%u]%u %U content-length: %lu", s->thread_index, s->opaque,
	      format_http_status_code, msg.code, msg.data.body_len);

      hc_session->sc = msg.code;
      hc_session->body_len = msg.data.body_len;
      hc_session->body_recv = 0;
      hc_session->session_flags &= ~(HC_S_FLAG_RX_STREAMING | HC_S_FLAG_RX_EOF |
				     HC_S_FLAG_CHUNKED_BODY | HC_S_FLAG_PRINTABLE_BODY);
      if (msg.data.type == HTTP_MSG_DATA_STREAMING)
	hc_session->session_flags |= HC_S_FLAG_RX_STREAMING;

      if (!hcm->repeat)
	{
	  http_version = http_session_get_version (s);
	  vec_reset_length (hc_session->response_status);
	  hc_session->response_status =
	    format (hc_session->response_status, "%U %U", format_http_version, http_version,
		    format_http_status_code, msg.code);
	}

      if (msg.data.headers_len)
	{
	  http_init_header_table_buf (&hc_session->resp_headers, msg);

	  svm_fifo_dequeue_drop (s->rx_fifo, msg.data.headers_offset);

	  rv = svm_fifo_dequeue (s->rx_fifo, msg.data.headers_len,
				 hc_session->resp_headers.buf);
	  ASSERT (rv == msg.data.headers_len);
	  msg.data.body_offset -=
	    msg.data.headers_len + msg.data.headers_offset;

	  http_build_header_table (&hc_session->resp_headers, msg);
	  HC_DBG ("%U", format_hash, hc_session->resp_headers.value_by_name);
	  const http_token_t *content_type = http_get_header (
	    &hc_session->resp_headers,
	    http_header_name_token (HTTP_HEADER_CONTENT_TYPE));
	  if (content_type)
	    {
	      for (u8 i = 0; i < sizeof (mime_printable) /
				   (sizeof (char) * mime_printable_max_len);
		   i++)
		{
		  u8 mime_len =
		    clib_strnlen (mime_printable[i], mime_printable_max_len);
		  /* content_type->base points into the raw, non-NULL-terminated
		   * header buffer; use a fixed-count compare so we never read
		   * past content_type->len into the ASAN redzone */
		  if (content_type->len >= mime_len &&
		      clib_memcmp (content_type->base, mime_printable[i], mime_len) == 0)
		    {
		      hc_session->session_flags |= HC_S_FLAG_PRINTABLE_BODY;
		      break;
		    }
		}
	    }
	}

      if ((hcm->req_method == HTTP_REQ_HEAD || msg.data.body_len == 0) &&
	  !(hc_session->session_flags & HC_S_FLAG_RX_STREAMING))
	{
	  svm_fifo_dequeue_drop_all (s->rx_fifo);
	  /* we don't need to print warning about binary content */
	  hc_session->session_flags |= HC_S_FLAG_PRINTABLE_BODY;
	  goto done;
	}

      /* drop everything up to body */
      svm_fifo_dequeue_drop (s->rx_fifo, msg.data.body_offset);
      hc_session->to_recv =
	hc_session->session_flags & HC_S_FLAG_RX_STREAMING ? CLIB_U64_MAX : msg.data.body_len;
      if (msg.code != HTTP_STATUS_OK && hc_session->to_recv == 0)
	{
	  goto done;
	}

      if (msg.data.body_len > hcm->max_body_size || hcm->filename)
	hc_session->session_flags |= HC_S_FLAG_CHUNKED_BODY;
      vec_reset_length (hc_session->http_response);
    }

  while ((max_deq = clib_min (hc_session->to_recv, svm_fifo_max_dequeue (s->rx_fifo))))
    {
      u32 n_deq = clib_min (max_deq, hcm->rx_fifo_size);
      u8 *data;

      if (hc_session->body_recv > hcm->max_body_size ||
	  n_deq > hcm->max_body_size - hc_session->body_recv)
	hc_session->session_flags |= HC_S_FLAG_CHUNKED_BODY;
      if (hc_session->session_flags & HC_S_FLAG_CHUNKED_BODY)
	{
	  vec_reset_length (hc_session->http_response);
	  vec_validate (hc_session->http_response, n_deq - 1);
	  data = hc_session->http_response;
	}
      else
	vec_add2 (hc_session->http_response, data, n_deq);

      rv = svm_fifo_dequeue (s->rx_fifo, n_deq, data);
      if (rv < 0)
	{
	  clib_warning ("app dequeue(n=%d) failed; rv = %d", n_deq, rv);
	  vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index, HC_GENERIC_ERR, 0);
	  return -1;
	}
      ASSERT (rv == n_deq);
      if (svm_fifo_needs_deq_ntf (s->rx_fifo, n_deq))
	{
	  svm_fifo_clear_deq_ntf (s->rx_fifo);
	  session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX);
	}
      hc_session->to_recv -= n_deq;
      hc_session->body_recv += n_deq;
      if (hcm->filename)
	{
	  if (!hc_session->file_ptr)
	    {
	      vlib_process_signal_event_mt (wrk->vlib_main, hcm->cli_node_index, HC_FOPEN_FAILED,
					    0);
	      return -1;
	    }
	  fwrite (data, sizeof (u8), n_deq, hc_session->file_ptr);
	}
    }

done:
  if (hc_session->to_recv == 0)
    hc_response_complete (s, hc_session);
  return 0;
}

static int
hc_tx_callback (session_t *s)
{
  hc_main_t *hcm = &hc_main;
  hc_session_t *hc_session = hc_session_get (s->opaque, s->thread_index);
  u64 to_send;
  int rv;

  if (hc_session->session_flags & (HC_S_FLAG_TX_EOF | HC_S_FLAG_IS_CLOSED))
    return 0;
  to_send = vec_len (hcm->data) - hc_session->data_offset;
  if (!to_send)
    return hc_shutdown_tx (s, hc_session);
  rv = svm_fifo_enqueue (s->tx_fifo, to_send,
			 hcm->data + hc_session->data_offset);

  if (rv <= 0)
    {
      svm_fifo_add_want_deq_ntf (s->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
      return 0;
    }

  hc_session->data_offset += rv;
  if (rv < to_send)
    {
      svm_fifo_add_want_deq_ntf (s->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
    }

  if (svm_fifo_set_event (s->tx_fifo))
    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);

  return hc_shutdown_tx (s, hc_session);
}

static void
hc_ho_cleanup_callback (session_t *s)
{
  HC_DBG ("ho index %u", s->opaque);
  hc_worker_t *wrk = hc_worker_get (transport_cl_thread ());
  pool_put_index (wrk->sessions, s->opaque);
}

static int
hc_add_segment_callback (u32 app_index, u64 segment_handle)
{
  return 0;
}

static int
hc_del_segment_callback (u32 app_index, u64 segment_handle)
{
  return 0;
}

static session_cb_vft_t hc_session_cb_vft = {
  .session_connected_callback = hc_session_connected_callback,
  .session_disconnect_callback = hc_session_disconnect_callback,
  .session_transport_closed_callback = hc_session_transport_closed_callback,
  .session_reset_callback = hc_session_reset_callback,
  .builtin_app_rx_callback = hc_rx_callback,
  .builtin_app_tx_callback = hc_tx_callback,
  .half_open_cleanup_callback = hc_ho_cleanup_callback,
  .add_segment_callback = hc_add_segment_callback,
  .del_segment_callback = hc_del_segment_callback,
};

static clib_error_t *
hc_attach ()
{
  hc_main_t *hcm = &hc_main;
  vnet_app_attach_args_t _a, *a = &_a;
  u64 options[18];
  u32 segment_size = 128 << 20;
  vnet_app_add_cert_key_pair_args_t _ck_pair, *ck_pair = &_ck_pair;
  int rv;

  if (hcm->private_segment_size)
    segment_size = hcm->private_segment_size;

  clib_memset (a, 0, sizeof (*a));
  clib_memset (options, 0, sizeof (options));

  a->api_client_index = APP_INVALID_INDEX;
  a->name = format (0, "http_client");
  a->session_cb_vft = &hc_session_cb_vft;
  a->options = options;
  a->options[APP_OPTIONS_SEGMENT_SIZE] = segment_size;
  a->options[APP_OPTIONS_ADD_SEGMENT_SIZE] = segment_size;
  a->options[APP_OPTIONS_RX_FIFO_SIZE] =
    hcm->fifo_size ? hcm->fifo_size : 32 << 10;
  a->options[APP_OPTIONS_TX_FIFO_SIZE] =
    hcm->fifo_size ? hcm->fifo_size : 32 << 10;
  a->options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  a->options[APP_OPTIONS_PREALLOC_FIFO_PAIRS] = hcm->prealloc_fifos;
  a->options[APP_OPTIONS_TLS_ENGINE] = CRYPTO_ENGINE_OPENSSL;
  hcm->rx_fifo_size = a->options[APP_OPTIONS_RX_FIFO_SIZE];
  if (hcm->appns_id)
    {
      a->namespace_id = hcm->appns_id;
      a->options[APP_OPTIONS_NAMESPACE_SECRET] = hcm->appns_secret;
    }

  if ((rv = vnet_application_attach (a)))
    return clib_error_return (0, "attach returned: %U", format_session_error,
			      rv);

  hcm->app_index = a->app_index;
  vec_free (a->name);
  hcm->attached = 1;

  clib_memset (ck_pair, 0, sizeof (*ck_pair));
  ck_pair->cert = (u8 *) test_srv_crt_rsa;
  ck_pair->key = (u8 *) test_srv_key_rsa;
  ck_pair->cert_len = test_srv_crt_rsa_len;
  ck_pair->key_len = test_srv_key_rsa_len;
  vnet_app_add_cert_key_pair (ck_pair);
  hcm->ckpair_index = ck_pair->index;

  return 0;
}

static void
hc_get_req_stats (vlib_main_t *vm)
{
  hc_main_t *hcm = &hc_main;

  if (hcm->repeat || hcm->verbose)
    {
      hc_worker_t *wrk;
      hc_session_t *hc_session;
      vec_foreach (wrk, hcm->wrk)
	{
	  pool_foreach (hc_session, wrk->sessions)
	    {
	      hc_stats.request_count += hc_session->stats.request_count;
	      hc_session->stats.request_count = 0;
	      if (hc_stats.elapsed_time < hc_session->stats.elapsed_time)
		{
		  hc_stats.elapsed_time = hc_session->stats.elapsed_time;
		  hc_session->stats.elapsed_time = 0;
		}
	    }
	}

      if (hcm->repeat)
	{
	  vlib_cli_output (vm,
			   "* %ld request(s) in %.6fs\n"
			   "* avg latency %.4fms\n"
			   "* %.2f req/sec",
			   hc_stats.request_count, hc_stats.elapsed_time,
			   (hc_stats.elapsed_time / hc_stats.request_count) * 1000,
			   hc_stats.request_count / hc_stats.elapsed_time);
	}
      else
	{
	  vlib_cli_output (vm, "* latency: %.4fms\n* redirect count: %d",
			   hc_stats.elapsed_time * 1000, hcm->redirect_count);
	}
    }
}

static clib_error_t *
hc_get_event (vlib_main_t *vm)
{
  hc_main_t *hcm = &hc_main;
  uword event_type, *event_data = 0;
  clib_error_t *err = NULL;
  f64 event_timeout;
  hc_worker_t *wrk;
  hc_session_t *hc_session;

  /* set event timeout 1 second longer than http timeout to prevent race and get more accurate error
   * (failed connect or transport closed) */
  event_timeout = hcm->timeout + 1.;
  if (event_timeout == hcm->duration)
    event_timeout += 5.;
  vlib_process_wait_for_event_or_clock (vm, event_timeout);
  event_type = vlib_process_get_events (vm, &event_data);
  hc_get_req_stats (vm);

  switch (event_type)
    {
    case ~0:
      err = clib_error_return (0, "error: timeout");
      break;
    case HC_CONNECT_FAILED:
      err = clib_error_return (0, "error: failed to connect");
      break;
    case HC_MAX_STREAMS_HIT:
      err = clib_error_return (0, "error: max streams hit");
      break;
    case HC_TRANSPORT_CLOSED:
      err = clib_error_return (0, "error: transport closed");
      break;
    case HC_GENERIC_ERR:
      err = clib_error_return (0, "error: unknown");
      break;
    case HC_FOPEN_FAILED:
      err = clib_error_return (0, "* couldn't open file %v", hcm->filename);
      break;
    case HC_NO_LOCATION_HEADER:
      err = clib_error_return (0, "error: status 3xx but no location header");
      break;
    case HC_LOC_PARSE_ERROR:
      err = clib_error_return (0, "error: failed parsing location header");
      break;
    case HC_MAX_REDIRECTS_HIT:
      vlib_cli_output (vm, "Redirect limit (%d) reached.", hcm->max_redirects);
    case HC_REPLY_RECEIVED:
      if (hcm->filename)
	{
	  wrk = hc_worker_get (hcm->worker_index);
	  hc_session = hc_session_get (wrk->session_index, wrk->thread_index);
	  vlib_cli_output (vm, "< %v\n%U\n* %lu bytes saved to file (/tmp/%s)",
			   hc_session->response_status, format_http_header_table,
			   &hc_session->resp_headers, "< ", hc_session->body_recv, hcm->filename);
	  fclose (hc_session->file_ptr);
	  hc_session->file_ptr = 0;
	}
      else if (hcm->verbose)
	{
	  wrk = hc_worker_get (hcm->worker_index);
	  hc_session = hc_session_get (wrk->session_index, wrk->thread_index);
	  vlib_cli_output (vm, "< %v\n%U\n", hc_session->response_status,
			   format_http_header_table, &hc_session->resp_headers,
			   "< ");
	  if (hcm->req_method == HTTP_REQ_HEAD)
	    {
	      if (http_get_header (&hc_session->resp_headers,
				   http_header_name_token (HTTP_HEADER_CONTENT_LENGTH)))
		vlib_cli_output (vm, "* representation length: %llu", hc_session->body_len);
	      else
		vlib_cli_output (vm, "* representation length: unknown");
	    }
	  /* if the body was read in chunks and not saved to file - that
	     means we've hit the response body size limit */
	  if (hc_session->session_flags & HC_S_FLAG_CHUNKED_BODY)
	    vlib_cli_output (
	      vm, "* response body over limit, read total %llu bytes",
	      hc_session->body_recv);
	  else
	    {
	      if (hc_session->session_flags & HC_S_FLAG_PRINTABLE_BODY)
		vlib_cli_output (vm, "%v", hc_session->http_response);
	      else
		vlib_cli_output (vm,
				 "* binary file, not printing!\n* consider "
				 "saving to file with the 'file' option");
	    }
	}
      break;
    case HC_REPEAT_DONE:
      break;
    default:
      err = clib_error_return (0, "error: unexpected event %wd", event_type);
      break;
    }

  vec_free (event_data);
  return err;
}

static clib_error_t *
hc_run (vlib_main_t *vm)
{
  hc_main_t *hcm = &hc_main;
  u32 num_threads;
  hc_worker_t *wrk;
  clib_error_t *err;

  num_threads = 1 /* main thread */ + vlib_num_workers ();
  if (vlib_num_workers ())
    clib_spinlock_init (&hcm->lock);
  vec_validate (hcm->wrk, num_threads - 1);
  vec_foreach (wrk, hcm->wrk)
    {
      wrk->has_common_headers = false;
      wrk->thread_index = wrk - hcm->wrk;
      wrk->vlib_main = vlib_get_main_by_index (wrk->thread_index);
      /* 4k for headers should be enough */
      vec_validate (wrk->headers_buf, 4095);
      http_init_headers_ctx (&wrk->req_headers, wrk->headers_buf,
			     vec_len (wrk->headers_buf));
    }

  if ((err = hc_attach ()))
    return clib_error_return (0, "http client attach: %U", format_clib_error,
			      err);

  hc_connect ();

  return hc_get_event (vm);
}

static int
hc_detach ()
{
  hc_main_t *hcm = &hc_main;
  vnet_app_detach_args_t _da, *da = &_da;
  int rv;

  if (!hcm->attached)
    return 0;

  da->app_index = hcm->app_index;
  da->api_client_index = APP_INVALID_INDEX;
  rv = vnet_application_detach (da);
  hcm->attached = 0;
  hcm->app_index = APP_INVALID_INDEX;
  vnet_app_del_cert_key_pair (hcm->ckpair_index);

  return rv;
}

static void
hc_worker_cleanup (hc_worker_t *wrk)
{
  hc_session_t *hc_session;
  HC_DBG ("worker and worker sessions cleanup");

  vec_free (wrk->headers_buf);
  pool_foreach (hc_session, wrk->sessions)
    {
      if (hc_session->file_ptr)
	fclose (hc_session->file_ptr);
      http_free_header_table (&hc_session->resp_headers);
      vec_free (hc_session->http_response);
      vec_free (hc_session->response_status);
    }
  pool_free (wrk->sessions);
}

static void
hc_cleanup ()
{
  HC_DBG ("cleanup");
  hc_main_t *hcm = &hc_main;
  hc_worker_t *wrk;
  hc_http_header_t *header;

  vec_foreach (wrk, hcm->wrk)
    hc_worker_cleanup (wrk);

  vec_free (hcm->uri);
  vec_free (hcm->target);
  vec_free (hcm->authority);
  vec_free (hcm->data);
  vec_free (hcm->wrk);
  vec_free (hcm->filename);
  vec_free (hcm->appns_id);
  vec_foreach (header, hcm->custom_header)
    {
      vec_free (header->name);
      vec_free (header->value);
    }
  vec_free (hcm->custom_header);
}

static clib_error_t *
hc_command_fn (vlib_main_t *vm, unformat_input_t *input,
	       vlib_cli_command_t *cmd)
{
  hc_main_t *hcm = &hc_main;
  clib_error_t *err = 0;
  unformat_input_t _line_input, *line_input = &_line_input;
  u64 mem_size, repeat_count = 0;
  u8 *appns_id = 0;
  u8 *path = 0;
  u8 *file_data;
  hc_http_header_t new_header;
  u8 *name;
  u8 *value;
  int rv;
  hcm->timeout = 10;
  hcm->duration = 0;
  hcm->repeat = false;
  hcm->multi_session = false;
  hcm->done_count = 0;
  hcm->connected_counter = 0;
  hcm->max_sessions = 1;
  hcm->max_streams = 1;
  hcm->prealloc_fifos = 0;
  hcm->private_segment_size = 0;
  hcm->fifo_size = 0;
  hcm->was_transport_closed = false;
  hcm->verbose = false;
  hcm->http_version = HTTP_VERSION_NA;
  hcm->is_file = 0;
  hcm->use_ptr = 0;
  hcm->allow_redirect = false;
  hcm->max_redirects = 10;
  hcm->redirect_count = 0;
  hcm->req_method = HTTP_REQ_GET;
  /* default max - 64MB */
  hcm->max_body_size = 64 << 20;
  hc_stats.request_count = 0;
  hc_stats.elapsed_time = 0;
  vec_free (hcm->filename);

  if (hcm->attached)
    return clib_error_return (0, "failed: already running!");

  /* Get a line of input. */
  if (!unformat_user (input, unformat_line_input, line_input))
    return clib_error_return (0, "expected required arguments");

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "post"))
	hcm->req_method = HTTP_REQ_POST;
      else if (unformat (line_input, "put"))
	hcm->req_method = HTTP_REQ_PUT;
      else if (unformat (line_input, "uri %s", &hcm->uri))
	;
      else if (unformat (line_input, "data %v", &hcm->data))
	hcm->is_file = 0;
      else if (unformat (line_input, "file %s", &path))
	hcm->is_file = 1;
      else if (unformat (line_input, "use-ptr"))
	hcm->use_ptr = 1;
      else if (unformat (line_input, "save-to %s", &hcm->filename))
	{
	  if (strstr ((char *) hcm->filename, "..") ||
	      strchr ((char *) hcm->filename, '/'))
	    {
	      err = clib_error_return (
		0, "illegal characters in filename '%v'", hcm->filename);
	      goto done;
	    }
	}
      else if (unformat (line_input, "header %v:%v", &name, &value))
	{
	  new_header.name = name;
	  new_header.value = value;
	  vec_add1 (hcm->custom_header, new_header);
	}
      else if (unformat (line_input, "authority %v", &hcm->authority))
	;
      else if (unformat (line_input, "head"))
	hcm->req_method = HTTP_REQ_HEAD;
      else if (unformat (line_input, "verbose"))
	hcm->verbose = true;
      else if (unformat (line_input, "timeout %f", &hcm->timeout))
	;
      else if (unformat (line_input, "repeat %lu", &repeat_count))
	{
	  hcm->repeat = true;
	}
      else if (unformat (line_input, "duration %f", &hcm->duration))
	hcm->repeat = true;
      else if (unformat (line_input, "sessions %d", &hcm->max_sessions))
	{
	  hcm->multi_session = true;
	  if (hcm->max_sessions <= 1)
	    {
	      err = clib_error_return (0, "sessions must be > 1");
	      goto done;
	    }
	}
      else if (unformat (line_input, "streams %d", &hcm->max_streams))
	{
	  if (hcm->max_streams <= 1)
	    {
	      err = clib_error_return (0, "streams must be > 1");
	      goto done;
	    }
	}
      else if (unformat (line_input, "prealloc-fifos %d",
			 &hcm->prealloc_fifos))
	;
      else if (unformat (line_input, "max-body-size %U", unformat_memory_size,
			 &hcm->max_body_size))
	;
      else if (unformat (line_input, "private-segment-size %U",
			 unformat_memory_size, &mem_size))
	hcm->private_segment_size = mem_size;
      else if (unformat (line_input, "fifo-size %U", unformat_memory_size,
			 &mem_size))
	hcm->fifo_size = mem_size;
      else if (unformat (line_input, "appns %_%v%_", &appns_id))
	;
      else if (unformat (line_input, "secret %lu", &hcm->appns_secret))
	;
      else if (unformat (line_input, "http1"))
	hcm->http_version = HTTP_VERSION_1;
      else if (unformat (line_input, "http2"))
	hcm->http_version = HTTP_VERSION_2;
      else if (unformat (line_input, "redirect"))
	hcm->allow_redirect = true;
      else if (unformat (line_input, "max-redirects %d", &hcm->max_redirects))
	;
      else if (unformat (line_input, "http3"))
	hcm->http_version = HTTP_VERSION_3;
      else
	{
	  err = clib_error_return (0, "unknown input `%U'",
				   format_unformat_error, line_input);
	  goto done;
	}
    }

  if (!hcm->uri)
    {
      err = clib_error_return (0, "URI not defined");
      goto done;
    }

  if (hcm->req_method == HTTP_REQ_PUT)
    {
      if (hcm->http_version == HTTP_VERSION_NA)
	hcm->http_version = HTTP_VERSION_1;

      if (hcm->use_ptr)
	{
	  err = clib_error_return (0, "use-ptr is not supported with put");
	  goto done;
	}
      if (hcm->repeat)
	{
	  err = clib_error_return (0, "repeat and duration are not supported with put");
	  goto done;
	}
    }

  if (!hcm->data && hc_req_method_has_body (hcm->req_method))
    {
      if (path)
	{
	  err = clib_file_contents ((char *) path, &file_data);
	  if (err)
	    goto done;
	  hcm->data = file_data;
	}
      else
	{
	  err = clib_error_return (0, "data not defined");
	  goto done;
	}
    }

  if (hcm->duration && repeat_count)
    {
      err = clib_error_return (
	0, "combining duration and repeat is not supported");
      goto done;
    }

  if (hcm->multi_session && !hcm->repeat)
    {
      err = clib_error_return (
	0, "multiple sessions are only supported with request repeating");
      goto done;
    }

  if (hcm->max_streams > 1 && !hcm->repeat)
    {
      err = clib_error_return (
	0, "multiple streams are only supported with request repeating");
      goto done;
    }

  if (repeat_count)
    {
      hcm->reqs_per_session =
	repeat_count / (hcm->max_sessions * hcm->max_streams);
      hcm->reqs_remainder =
	repeat_count % (hcm->max_sessions * hcm->max_streams);
    }

  if ((rv = parse_target ((char **) &hcm->uri, (char **) &hcm->target)))
    {
      err = clib_error_return (0, "target parse error: %U",
			       format_session_error, rv);
      goto done;
    }

  if ((rv = parse_uri ((char *) hcm->uri, &hcm->connect_sep)))
    {
      err =
	clib_error_return (0, "URI parse error: %U", format_session_error, rv);
      goto done;
    }
  if (hcm->http_version == HTTP_VERSION_3 &&
      !(hcm->connect_sep.flags & SESSION_ENDPT_CFG_F_SECURE))
    {
      err = clib_error_return (0, "http/3 requested for non-https uri");
      goto done;
    }

  if (hcm->duration >= hcm->timeout)
    {
      hcm->timeout = hcm->duration + 10;
    }
  hcm->appns_id = appns_id;

  if (hcm->repeat)
    vlib_cli_output (vm, "* Running, please wait...");

  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_RULE_TABLE };
  vlib_worker_thread_barrier_sync (vm);
  err = vnet_session_enable_disable (vm, &args);
  vlib_worker_thread_barrier_release (vm);
  if (err)
    goto done;

  hcm->cli_node_index = vlib_get_current_process (vm)->node_runtime.node_index;
  err = hc_run (vm);

  vlib_worker_thread_barrier_sync (vm);
  rv = hc_detach ();
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    {
      /* don't override last error */
      if (!err)
	err = clib_error_return (0, "detach returned: %U",
				 format_session_error, rv);
      else
	clib_warning ("warning: detach returned: %U", format_session_error,
		      rv);
    }

done:
  vec_free (path);
  hc_cleanup ();
  unformat_free (line_input);
  return err;
}

VLIB_CLI_COMMAND (hc_command, static) = {
  .path = "http client",
  .short_help = "[post|put|head] uri http://<ip-addr>/<origin-form> "
		"[data <form-urlencoded> | file <file-path>] [use-ptr] "
		"[save-to <filename>] [header <Key:Value>] [authority <host[:port]>] [verbose] "
		"[timeout <seconds> (default = 10)] [repeat <count> | duration <seconds>] "
		"[sessions <# of sessions>] [appns <app-ns> secret <appns-secret>] "
		"[fifo-size <nM|G>] [private-segment-size <nM|G>] [prealloc-fifos <n>] "
		"[max-body-size <nM|G>] [http1|http2|http3] [redirect] [max-redirects <n> "
		"(default 10)]",
  .function = hc_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
hc_main_init (vlib_main_t __clib_unused *vm)
{
  hc_main_t *hcm = &hc_main;
  session_endpoint_cfg_t sep_null = SESSION_ENDPOINT_CFG_NULL;

  hcm->app_index = APP_INVALID_INDEX;
  hcm->connect_sep = sep_null;
  return 0;
}

VLIB_INIT_FUNCTION (hc_main_init);
