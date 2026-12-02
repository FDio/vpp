/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017-2019 Cisco and/or its affiliates.
 */

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/session.h>
#include <http/http.h>
#include <http/http_header_names.h>
#include <http/http_content_types.h>

#define HCS_DEBUG 0

#if HCS_DEBUG
#define HCS_DBG(_fmt, _args...) clib_warning (_fmt, ##_args)
#else
#define HCS_DBG(_fmt, _args...)
#endif

typedef struct
{
  u32 handle;
  u8 *uri;
} hcs_uri_map_t;

typedef struct
{
  u32 hs_index;
  clib_thread_index_t thread_index;
  u64 node_index;
  u8 plain_text;
  u8 *buf;
} hcs_cli_args_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 session_index;
  clib_thread_index_t thread_index;
  u8 *tx_buf;
  u8 *rx_buf;
  hcs_cli_args_t *pending_cli;
  u64 rx_left;
  u64 body_len;
  u8 echo_rx;
  u8 options;
  u8 head;
  u8 not_modified;
  u8 rx_streaming;
  u8 stream;
  u8 close_after_tx;
  u8 eof_after_drain;
  u8 tx_eof;
  u32 tx_offset;
  u32 vpp_session_index;
  http_header_table_t req_headers;
  http_headers_ctx_t resp_headers;
  u8 *resp_headers_buf;
} hcs_session_t;

#define foreach_hcs_listener_flags                                            \
  _ (HTTP1_ONLY)                                                              \
  _ (HTTP3_ENABLED)

typedef enum hcs_listener_flags_bit_
{
#define _(sym) HCS_LISTENER_F_BIT_##sym,
  foreach_hcs_listener_flags
#undef _
} hcs_listener_flags_bit_t;

typedef enum hcs_listener_flags_
{
#define _(sym) HCS_LISTENER_F_##sym = 1 << HCS_LISTENER_F_BIT_##sym,
  foreach_hcs_listener_flags
#undef _
} __clib_packed hcs_listener_flags_t;

typedef struct
{
  hcs_session_t **sessions;
  u32 *free_http_cli_process_node_indices;
  u32 app_index;
  u32 held_reply_index; /* Main-thread session */

  /* Cert key pair for tls */
  u32 ckpair_index;

  u32 prealloc_fifos;
  u32 private_segment_size;
  u32 fifo_size;
  u8 *uri;
  vlib_main_t *vlib_main;
  u8 flags;

  /* hash table to store uri -> uri map pool index */
  uword *index_by_uri;

  /* pool of uri maps */
  hcs_uri_map_t *uri_map_pool;

  /* for appns */
  u8 *appns_id;
  u64 appns_secret;
} hcs_main_t;

static hcs_main_t hcs_main;

static hcs_session_t *
hcs_session_alloc (clib_thread_index_t thread_index)
{
  hcs_main_t *hcm = &hcs_main;
  hcs_session_t *hs;
  pool_get (hcm->sessions[thread_index], hs);
  memset (hs, 0, sizeof (*hs));
  hs->session_index = hs - hcm->sessions[thread_index];
  hs->thread_index = thread_index;
  vec_validate (hs->resp_headers_buf, 255);
  return hs;
}

static hcs_session_t *
hcs_session_get (clib_thread_index_t thread_index, u32 hs_index)
{
  hcs_main_t *hcm = &hcs_main;
  if (pool_is_free_index (hcm->sessions[thread_index], hs_index))
    return 0;
  return pool_elt_at_index (hcm->sessions[thread_index], hs_index);
}

static void
hcs_session_free (hcs_session_t *hs)
{
  hcs_main_t *hcm = &hcs_main;
  u32 thread = hs->thread_index;

  if (thread == 0 && hcm->held_reply_index == hs->session_index)
    hcm->held_reply_index = SESSION_INVALID_INDEX;
  if (CLIB_DEBUG)
    memset (hs, 0xfa, sizeof (*hs));
  pool_put (hcm->sessions[thread], hs);
}

static void
hcs_cli_process_free (hcs_cli_args_t *args)
{
  vlib_main_t *vm = vlib_get_first_main ();
  hcs_main_t *hcm = &hcs_main;
  hcs_cli_args_t **save_args;
  vlib_node_runtime_t *rt;
  vlib_node_t *n;
  u32 node_index;

  node_index = args->node_index;
  ASSERT (node_index != 0);

  n = vlib_get_node (vm, node_index);
  rt = vlib_node_get_runtime (vm, n->index);
  save_args = vlib_node_get_runtime_data (vm, n->index);

  /* Reset process session pointer */
  clib_mem_free (*save_args);
  *save_args = 0;

  /* Turn off the process node */
  vlib_node_set_state (vm, rt->node_index, VLIB_NODE_STATE_DISABLED);

  /* add node index to the freelist */
  vec_add1 (hcm->free_http_cli_process_node_indices, node_index);
}

/* Header, including incantation to suppress favicon.ico requests */
static const char *html_header_template =
    "<html><head><title>%v</title></head>"
    "<link rel=\"icon\" href=\"data:,\">"
    "<body><pre>";

static const char *html_footer =
    "</pre></body></html>\r\n";

static void
hcs_cli_output (uword arg, u8 *buffer, uword buffer_bytes)
{
  u8 **output_vecp = (u8 **) arg;
  u8 *output_vec;
  u32 offset;

  output_vec = *output_vecp;

  offset = vec_len (output_vec);
  vec_validate (output_vec, offset + buffer_bytes - 1);
  clib_memcpy_fast (output_vec + offset, buffer, buffer_bytes);

  *output_vecp = output_vec;
}

static void
hcs_finish_tx (session_t *s, hcs_session_t *hs)
{
  hcs_main_t *hcm = &hcs_main;

  if (((hs->head || !hs->stream) && !hs->rx_streaming) || hs->tx_eof || hs->tx_buf)
    return;
  if (hs->eof_after_drain && svm_fifo_max_dequeue (s->tx_fifo))
    {
      svm_fifo_add_want_deq_ntf (s->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
      return;
    }
  hs->tx_eof = 1;
  if (hs->close_after_tx || !hs->stream || hs->rx_streaming)
    {
      vnet_disconnect_args_t a = { .handle = s->handle, .app_index = hcm->app_index };
      vnet_disconnect_session (&a);
    }
  else
    {
      vnet_shutdown_args_t a = { .handle = s->handle, .app_index = hcm->app_index };
      vnet_shutdown_session (&a);
    }
}

static void
start_send_data (hcs_session_t *hs, http_status_code_t status)
{
  http_msg_t msg = {};
  session_t *ts;
  int rv;

  msg.data.headers_offset = 0;
  msg.data.headers_len = hs->resp_headers.tail_offset;

  msg.type = HTTP_MSG_REPLY;
  msg.code = status;
  msg.data.type = hs->stream ? HTTP_MSG_DATA_STREAMING : HTTP_MSG_DATA_INLINE;
  msg.data.body_len = hs->stream ? 0 : hs->body_len;
  msg.data.body_offset = msg.data.headers_len;
  msg.data.len = (hs->head ? 0 : msg.data.body_len) + msg.data.headers_len;
  if (hs->head)
    vec_free (hs->tx_buf);

  ts = session_get (hs->vpp_session_index, hs->thread_index);
  hs->tx_offset = 0;
  rv = svm_fifo_enqueue (ts->tx_fifo, sizeof (msg), (u8 *) &msg);
  ASSERT (rv == sizeof (msg));

  if (msg.data.headers_len)
    {
      rv = svm_fifo_enqueue (ts->tx_fifo, msg.data.headers_len,
			     hs->resp_headers.buf);
      ASSERT (rv == msg.data.headers_len);
    }

  if (!vec_len (hs->tx_buf))
    {
      vec_free (hs->tx_buf);
      goto done;
    }

  rv = svm_fifo_enqueue (ts->tx_fifo, vec_len (hs->tx_buf), hs->tx_buf);

  if (rv != vec_len (hs->tx_buf))
    {
      hs->tx_offset = (rv > 0) ? rv : 0;
      svm_fifo_add_want_deq_ntf (ts->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
    }
  else
    {
      vec_free (hs->tx_buf);
    }

done:

  if (svm_fifo_set_event (ts->tx_fifo))
    session_program_tx_io_evt (ts->handle, SESSION_IO_EVT_TX);
  hcs_finish_tx (ts, hs);
}

static void
send_data_to_http (void *rpc_args)
{
  hcs_cli_args_t *args = (hcs_cli_args_t *) rpc_args;
  hcs_session_t *hs;
  http_content_type_t type = HTTP_CONTENT_TEXT_HTML;

  hs = hcs_session_get (args->thread_index, args->hs_index);
  if (!hs)
    {
      vec_free (args->buf);
      goto cleanup;
    }

  hs->tx_buf = args->buf;
  hs->body_len = vec_len (hs->tx_buf);
  if (args->plain_text)
    type = HTTP_CONTENT_TEXT_PLAIN;

  http_add_header (&hs->resp_headers, HTTP_HEADER_CONTENT_TYPE,
		   http_content_type_token (type));

  start_send_data (hs, HTTP_STATUS_OK);

cleanup:

  clib_mem_free (rpc_args);
}

static uword
hcs_cli_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  u8 *request = 0, *reply = 0, *html = 0;
  hcs_cli_args_t *args, *rpc_args;
  hcs_main_t *hcm = &hcs_main;
  hcs_cli_args_t **save_args;
  unformat_input_t input;

  save_args = vlib_node_get_runtime_data (hcm->vlib_main, rt->node_index);
  args = *save_args;

  request = args->buf;
  HCS_DBG ("%v", request);

  /* Run the command */
  unformat_init_vector (&input, vec_dup (request));
  vlib_cli_input (vm, &input, hcs_cli_output, (uword) &reply);
  unformat_free (&input);
  request = 0;

  if (args->plain_text)
    {
      html = format (0, "%v", reply);
    }
  else
    {
      /* Generate the html page */
      html = format (0, html_header_template, request /* title */);
      html = format (html, "%v", reply);
      html = format (html, html_footer);
    }

  /* Send it */
  rpc_args = clib_mem_alloc (sizeof (*args));
  clib_memcpy_fast (rpc_args, args, sizeof (*args));
  rpc_args->buf = html;

  session_send_rpc_evt_to_thread_force (args->thread_index, send_data_to_http,
					rpc_args);

  vec_free (reply);
  vec_free (args->buf);
  hcs_cli_process_free (args);

  return (0);
}

static void
alloc_cli_process (hcs_cli_args_t *args)
{
  hcs_main_t *hcm = &hcs_main;
  vlib_main_t *vm = hcm->vlib_main;
  hcs_cli_args_t **save_args;
  vlib_node_t *n;
  uword l;

  l = vec_len (hcm->free_http_cli_process_node_indices);
  if (l > 0)
    {
      n = vlib_get_node (vm, hcm->free_http_cli_process_node_indices[l - 1]);
      vlib_node_set_state (vm, n->index, VLIB_NODE_STATE_POLLING);
      vec_set_len (hcm->free_http_cli_process_node_indices, l - 1);
    }
  else
    {
      static vlib_node_registration_t r = {
	.function = hcs_cli_process,
	.type = VLIB_NODE_TYPE_PROCESS,
	.process_log2_n_stack_bytes = 16,
	.runtime_data_bytes = sizeof (void *),
      };

      vlib_register_node (vm, &r, "http-cli-%lu", l);

      n = vlib_get_node (vm, r.index);
    }

  /* Save the node index in the args. It won't be zero. */
  args->node_index = n->index;

  /* Save the args (pointer) in the node runtime */
  save_args = vlib_node_get_runtime_data (vm, n->index);
  *save_args = clib_mem_alloc (sizeof (*args));
  clib_memcpy_fast (*save_args, args, sizeof (*args));

  vlib_start_process (vm, n->runtime_index);
}

static void
alloc_cli_process_callback (void *cb_args)
{
  alloc_cli_process ((hcs_cli_args_t *) cb_args);
}

static void
hcs_schedule_cli (hcs_cli_args_t *args)
{
  if (vlib_get_thread_index () != 0)
    vlib_rpc_call_main_thread (alloc_cli_process_callback, (u8 *) args, sizeof (*args));
  else
    alloc_cli_process (args);
}

static void
hcs_send_continue (session_t *s, const http_msg_t *request)
{
  if (!(request->data.flags & HTTP_MSG_DATA_F_EXPECT_CONTINUE) ||
      (!request->data.body_len && request->data.type != HTTP_MSG_DATA_STREAMING))
    return;

  http_msg_t msg = { .type = HTTP_MSG_REPLY, .code = HTTP_STATUS_CONTINUE };
  int rv = svm_fifo_enqueue (s->tx_fifo, sizeof (msg), (u8 *) &msg);
  ASSERT (rv == sizeof (msg));
  if (svm_fifo_set_event (s->tx_fifo))
    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
}

static void
hcs_echo_complete (hcs_session_t *hs)
{
  hs->echo_rx = 0;
  if (hs->options)
    {
      start_send_data (hs, HTTP_STATUS_OK);
      return;
    }
  if (hs->not_modified)
    {
      hs->body_len = hs->stream ? 0 : 42;
      start_send_data (hs, HTTP_STATUS_NOT_MODIFIED);
      return;
    }
  if (!hs->head)
    {
      hs->tx_buf = hs->rx_buf;
      hs->rx_buf = 0;
      hs->body_len = vec_len (hs->tx_buf);
    }
  http_add_header (&hs->resp_headers, HTTP_HEADER_CONTENT_TYPE,
		   http_content_type_token (HTTP_CONTENT_APP_OCTET_STREAM));
  start_send_data (hs, HTTP_STATUS_OK);
}

static int
hcs_echo_rx (session_t *ts, hcs_session_t *hs, u32 control_len)
{
  u32 n_deq = svm_fifo_max_dequeue (ts->rx_fifo);
  u8 *data;
  int rv;

  if (!hs->rx_streaming)
    n_deq = clib_min (hs->rx_left, n_deq);
  if (n_deq)
    {
      if (hs->options || hs->head)
	{
	  svm_fifo_dequeue_drop (ts->rx_fifo, n_deq);
	  if (hs->head)
	    hs->body_len += n_deq;
	}
      else
	{
	  vec_add2 (hs->rx_buf, data, n_deq);
	  rv = svm_fifo_dequeue (ts->rx_fifo, n_deq, data);
	  ASSERT (rv == n_deq);
	}
      if (!hs->rx_streaming)
	hs->rx_left -= n_deq;
    }
  if (svm_fifo_needs_deq_ntf (ts->rx_fifo, n_deq + control_len))
    {
      svm_fifo_clear_deq_ntf (ts->rx_fifo);
      session_program_transport_io_evt (ts->handle, SESSION_IO_EVT_RX);
    }
  if (!hs->rx_streaming && !hs->rx_left)
    hcs_echo_complete (hs);
  return 0;
}

static void
hcs_discard_rx (session_t *ts)
{
  u32 n_deq = svm_fifo_max_dequeue (ts->rx_fifo);
  svm_fifo_dequeue_drop_all (ts->rx_fifo);
  if (svm_fifo_needs_deq_ntf (ts->rx_fifo, n_deq))
    {
      svm_fifo_clear_deq_ntf (ts->rx_fifo);
      session_program_transport_io_evt (ts->handle, SESSION_IO_EVT_RX);
    }
}

static void
hcs_path_to_command (u8 *path)
{
  http_path_iter_t iter = http_path_iter_init (path, vec_len (path));
  http_path_segment_t segment;
  u8 *dst = path;

  /* Only literal slashes separate command words. */
  while (http_path_iter_next (&iter, &segment))
    {
      if (segment.data != path)
	*dst++ = ' ';
      if (segment.is_encoded)
	dst += http_percent_decode_to (dst, segment.data, segment.len);
      else
	{
	  if (dst != segment.data)
	    memmove (dst, segment.data, segment.len);
	  dst += segment.len;
	}
    }
  vec_set_len (path, dst - path);
}

static int
hcs_ts_rx_callback (session_t *ts)
{
  hcs_main_t *hcm = &hcs_main;
  hcs_cli_args_t args = {};
  hcs_session_t *hs;
  http_msg_t msg;
  int rv;
  u8 is_echo;

  hs = hcs_session_get (ts->thread_index, ts->opaque);
  if (hs->echo_rx)
    return hcs_echo_rx (ts, hs, 0);
  if (hs->rx_streaming)
    {
      hcs_discard_rx (ts);
      return 0;
    }
  hs->tx_buf = 0;
  hs->body_len = 0;
  hs->not_modified = 0;
  hs->stream = 0;
  hs->close_after_tx = 0;
  hs->eof_after_drain = 0;
  hs->tx_eof = 0;
  http_init_headers_ctx (&hs->resp_headers, hs->resp_headers_buf, vec_len (hs->resp_headers_buf));
  http_reset_header_table (&hs->req_headers);

  /* Read the http message header */
  rv = svm_fifo_dequeue (ts->rx_fifo, sizeof (msg), (u8 *) &msg);
  ASSERT (rv == sizeof (msg));
  hs->rx_streaming = msg.data.type == HTTP_MSG_DATA_STREAMING;
  hs->options = msg.method_type == HTTP_REQ_OPTIONS;
  hs->head = msg.method_type == HTTP_REQ_HEAD;

  if (msg.type != HTTP_MSG_REQUEST ||
      (msg.method_type != HTTP_REQ_GET && msg.method_type != HTTP_REQ_POST &&
       msg.method_type != HTTP_REQ_PUT && msg.method_type != HTTP_REQ_HEAD &&
       msg.method_type != HTTP_REQ_OPTIONS && msg.method_type != HTTP_REQ_DELETE &&
       msg.method_type != HTTP_REQ_PATCH))
    {
      http_add_header (&hs->resp_headers, HTTP_HEADER_ALLOW, http_token_lit ("GET, HEAD, OPTIONS"));
      start_send_data (hs, HTTP_STATUS_METHOD_NOT_ALLOWED);
      goto done;
    }

  if (msg.data.target_path_len == 0 && !hs->options)
    {
      start_send_data (hs, HTTP_STATUS_BAD_REQUEST);
      goto done;
    }

  /* send the command to a new/recycled vlib process */
  if (msg.data.target_path_len)
    {
      vec_validate (args.buf, msg.data.target_path_len - 1);
      rv = svm_fifo_peek (ts->rx_fifo, msg.data.target_path_offset, msg.data.target_path_len,
			  args.buf);
      ASSERT (rv == msg.data.target_path_len);
      hcs_path_to_command (args.buf);
    }

  if (msg.method_type == HTTP_REQ_GET && !msg.data.body_len && !hs->rx_streaming &&
      http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("test_held")))
    {
      vec_free (args.buf);
      if (hs->thread_index == 0 && hcm->held_reply_index == SESSION_INVALID_INDEX)
	hcm->held_reply_index = hs->session_index;
      else
	start_send_data (hs, HTTP_STATUS_SERVICE_UNAVAILABLE);
      goto done;
    }

  is_echo =
    vec_len (args.buf) &&
    (http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("echo")) ||
     http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("echo-stream")) ||
     http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("echo-stream-close")) ||
     http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("echo-stream-drain")));

  if (hs->options)
    {
      if (is_echo || msg.data.target_form == HTTP_TARGET_ASTERISK_FORM)
	http_add_header (&hs->resp_headers, HTTP_HEADER_ALLOW,
			 http_token_lit ("GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS"));
      else
	http_add_header (&hs->resp_headers, HTTP_HEADER_ALLOW,
			 http_token_lit ("GET, HEAD, OPTIONS"));
      u32 control_len =
	(hs->rx_streaming || msg.data.body_len) ? msg.data.body_offset : msg.data.len;
      vec_free (args.buf);
      hs->stream = 0;
      hs->echo_rx = 1;
      hs->rx_left = msg.data.body_len;
      svm_fifo_dequeue_drop (ts->rx_fifo, control_len);
      hcs_send_continue (ts, &msg);
      return hcs_echo_rx (ts, hs, control_len);
    }

  if (hs->head &&
      (http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("head-304")) ||
       http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("head-304-known"))))
    hs->not_modified = 1;

  if (is_echo || hs->not_modified)
    {
      u32 control_len = (msg.data.type == HTTP_MSG_DATA_STREAMING || msg.data.body_len) ?
			  msg.data.body_offset :
			  msg.data.len;
      hs->stream = hs->not_modified ? http_token_is ((char *) args.buf, vec_len (args.buf),
						     http_token_lit ("head-304")) :
				      vec_len (args.buf) > 4;
      hs->close_after_tx =
	http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("echo-stream-close"));
      hs->eof_after_drain =
	http_token_is ((char *) args.buf, vec_len (args.buf), http_token_lit ("echo-stream-drain"));
      vec_free (args.buf);
      hs->echo_rx = 1;
      hs->rx_left = msg.data.body_len;
      svm_fifo_dequeue_drop (ts->rx_fifo, control_len);
      hcs_send_continue (ts, &msg);
      return hcs_echo_rx (ts, hs, control_len);
    }

  if (msg.method_type != HTTP_REQ_GET && msg.method_type != HTTP_REQ_HEAD)
    {
      vec_free (args.buf);
      http_add_header (&hs->resp_headers, HTTP_HEADER_ALLOW, http_token_lit ("GET, HEAD, OPTIONS"));
      start_send_data (hs, HTTP_STATUS_METHOD_NOT_ALLOWED);
      goto done;
    }

  if (msg.data.headers_len)
    {
      http_init_header_table_buf (&hs->req_headers, msg);
      rv = svm_fifo_peek (ts->rx_fifo, msg.data.headers_offset,
			  msg.data.headers_len, hs->req_headers.buf);
      ASSERT (rv == msg.data.headers_len);
      http_build_header_table (&hs->req_headers, msg);
      const http_token_t *accept_value =
	http_get_header (&hs->req_headers, http_header_name_token (HTTP_HEADER_ACCEPT));
      if (accept_value)
	{
	  HCS_DBG ("client accept: %U", format_http_bytes, accept_value->base, accept_value->len);
	  /* just for testing purpose, we don't care about precedence */
	  if (http_token_contains (accept_value->base, accept_value->len,
				   http_token_lit ("text/plain")))
	    args.plain_text = 1;
	}
    }

  args.hs_index = hs->session_index;
  args.thread_index = ts->thread_index;
  /* Wait for request EOF before executing a streamed CLI command. */
  if (hs->rx_streaming)
    {
      hs->pending_cli = clib_mem_alloc (sizeof (args));
      *hs->pending_cli = args;
      hcs_send_continue (ts, &msg);
    }
  else
    hcs_schedule_cli (&args);

done:
  svm_fifo_dequeue_drop (ts->rx_fifo, msg.data.len);
  if (hs->rx_streaming)
    hcs_discard_rx (ts);
  return 0;
}

static int
hcs_ts_tx_callback (session_t *ts)
{
  hcs_session_t *hs;
  u32 to_send;
  int rv;

  hs = hcs_session_get (ts->thread_index, ts->opaque);
  if (!hs)
    return 0;
  if (!hs->tx_buf)
    {
      hcs_finish_tx (ts, hs);
      return 0;
    }

  to_send = vec_len (hs->tx_buf) - hs->tx_offset;
  rv = svm_fifo_enqueue (ts->tx_fifo, to_send, hs->tx_buf + hs->tx_offset);

  if (rv <= 0)
    {
      svm_fifo_add_want_deq_ntf (ts->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
      return 0;
    }

  if (rv < to_send)
    {
      hs->tx_offset += rv;
      svm_fifo_add_want_deq_ntf (ts->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
    }
  else
    {
      vec_free (hs->tx_buf);
    }

  if (svm_fifo_set_event (ts->tx_fifo))
    session_program_tx_io_evt (ts->handle, SESSION_IO_EVT_TX);

  hcs_finish_tx (ts, hs);
  return 0;
}

static int
hcs_ts_accept_callback (session_t *ts)
{
  hcs_session_t *hs;

  hs = hcs_session_alloc (ts->thread_index);
  hs->vpp_session_index = ts->session_index;
  HCS_DBG ("accepted hs_index: %u", hs->session_index);

  ts->opaque = hs->session_index;
  ts->session_state = SESSION_STATE_READY;

  return 0;
}

static int
hcs_ts_connected_callback (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  clib_warning ("called...");
  return -1;
}

static void
hcs_ts_disconnect_callback (session_t *s)
{
  hcs_main_t *hcm = &hcs_main;
  hcs_session_t *hs = hcs_session_get (s->thread_index, s->opaque);
  vnet_disconnect_args_t _a = { 0 }, *a = &_a;

  HCS_DBG ("hs_index: %u", s->opaque);
  if (hs->rx_streaming)
    {
      if (hs->echo_rx)
	hcs_echo_complete (hs);
      else if (hs->pending_cli)
	{
	  hcs_schedule_cli (hs->pending_cli);
	  clib_mem_free (hs->pending_cli);
	  hs->pending_cli = 0;
	}
      return;
    }
  a->handle = session_handle (s);
  a->app_index = hcm->app_index;
  vnet_disconnect_session (a);
}

static void
hcs_ts_reset_callback (session_t *s)
{
  hcs_main_t *hcm = &hcs_main;
  vnet_disconnect_args_t _a = { 0 }, *a = &_a;

  HCS_DBG ("hs_index: %u", s->opaque);
  a->handle = session_handle (s);
  a->app_index = hcm->app_index;
  vnet_disconnect_session (a);
}

static void
hcs_ts_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  hcs_session_t *hs;

  if (ntf == SESSION_CLEANUP_TRANSPORT)
    return;

  HCS_DBG ("hs_index: %u", s->opaque);
  hs = hcs_session_get (s->thread_index, s->opaque);
  if (!hs)
    return;

  vec_free (hs->tx_buf);
  vec_free (hs->rx_buf);
  vec_free (hs->resp_headers_buf);
  if (hs->pending_cli)
    {
      vec_free (hs->pending_cli->buf);
      clib_mem_free (hs->pending_cli);
    }
  http_free_header_table (&hs->req_headers);
  hcs_session_free (hs);
}

static int
hcs_add_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static int
hcs_del_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static session_cb_vft_t hcs_session_cb_vft = {
  .session_accept_callback = hcs_ts_accept_callback,
  .session_disconnect_callback = hcs_ts_disconnect_callback,
  .session_connected_callback = hcs_ts_connected_callback,
  .add_segment_callback = hcs_add_segment_callback,
  .del_segment_callback = hcs_del_segment_callback,
  .builtin_app_rx_callback = hcs_ts_rx_callback,
  .builtin_app_tx_callback = hcs_ts_tx_callback,
  .session_reset_callback = hcs_ts_reset_callback,
  .session_cleanup_callback = hcs_ts_cleanup_callback,
};

static int
hcs_attach ()
{
  vnet_app_add_cert_key_pair_args_t _ck_pair, *ck_pair = &_ck_pair;
  hcs_main_t *hcm = &hcs_main;
  u64 options[APP_OPTIONS_N_OPTIONS];
  vnet_app_attach_args_t _a, *a = &_a;
  u32 segment_size = 128 << 20;

  clib_memset (a, 0, sizeof (*a));
  clib_memset (options, 0, sizeof (options));

  if (hcm->private_segment_size)
    segment_size = hcm->private_segment_size;

  a->api_client_index = ~0;
  a->name = format (0, "http_cli_server");
  a->session_cb_vft = &hcs_session_cb_vft;
  a->options = options;
  a->options[APP_OPTIONS_SEGMENT_SIZE] = segment_size;
  a->options[APP_OPTIONS_ADD_SEGMENT_SIZE] = segment_size;
  a->options[APP_OPTIONS_RX_FIFO_SIZE] =
    hcm->fifo_size ? hcm->fifo_size : 8 << 10;
  a->options[APP_OPTIONS_TX_FIFO_SIZE] =
    hcm->fifo_size ? hcm->fifo_size : 32 << 10;
  a->options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  a->options[APP_OPTIONS_PREALLOC_FIFO_PAIRS] = hcm->prealloc_fifos;
  if (hcm->appns_id)
    {
      a->namespace_id = hcm->appns_id;
      a->options[APP_OPTIONS_NAMESPACE_SECRET] = hcm->appns_secret;
    }

  if (vnet_application_attach (a))
    {
      vec_free (a->name);
      clib_warning ("failed to attach server");
      return -1;
    }
  vec_free (a->name);
  hcm->app_index = a->app_index;

  clib_memset (ck_pair, 0, sizeof (*ck_pair));
  ck_pair->cert = (u8 *) test_srv_crt_rsa;
  ck_pair->key = (u8 *) test_srv_key_rsa;
  ck_pair->cert_len = test_srv_crt_rsa_len;
  ck_pair->key_len = test_srv_key_rsa_len;
  vnet_app_add_cert_key_pair (ck_pair);
  hcm->ckpair_index = ck_pair->index;

  return 0;
}

static int
hcs_listen ()
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  hcs_main_t *hcm = &hcs_main;
  vnet_listen_args_t _a, *a = &_a;
  int rv;
  char *uri;

  clib_memset (a, 0, sizeof (*a));
  a->app_index = hcm->app_index;

  uri = (char *) hcm->uri;
  ASSERT (uri);

  if (parse_uri (uri, &sep))
    return -1;

  sep.transport_proto = TRANSPORT_PROTO_HTTP;
  clib_memcpy (&a->sep_ext, &sep, sizeof (sep));

  if (sep.flags & SESSION_ENDPT_CFG_F_SECURE)
    {
      transport_endpt_ext_cfg_t *ext_cfg = session_endpoint_add_ext_cfg (
	&a->sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO, sizeof (transport_endpt_crypto_cfg_t));
      ext_cfg->crypto.ckpair_index = hcm->ckpair_index;
      if (hcm->flags & HCS_LISTENER_F_HTTP1_ONLY)
	ext_cfg->crypto.alpn_protos[0] = TLS_ALPN_PROTO_HTTP_1_1;
      else if (hcm->flags & HCS_LISTENER_F_HTTP3_ENABLED)
	{
	  ext_cfg->crypto.alpn_protos[0] = TLS_ALPN_PROTO_HTTP_3;
	  ext_cfg->crypto.alpn_protos[1] = TLS_ALPN_PROTO_HTTP_2;
	  ext_cfg->crypto.alpn_protos[2] = TLS_ALPN_PROTO_HTTP_1_1;
	}
    }

  rv = vnet_listen (a);
  if (rv == 0)
    {
      hcs_uri_map_t *map;
      pool_get_zero (hcm->uri_map_pool, map);
      map->uri = vec_dup (uri);
      map->handle = a->handle;
      hash_set_mem (hcm->index_by_uri, map->uri, map - hcm->uri_map_pool);
    }

  session_endpoint_free_ext_cfgs (&a->sep_ext);

  return rv;
}

static void
hcs_detach ()
{
  vnet_app_detach_args_t _a, *a = &_a;
  hcs_main_t *hcm = &hcs_main;
  a->app_index = hcm->app_index;
  a->api_client_index = APP_INVALID_INDEX;
  hcm->held_reply_index = SESSION_INVALID_INDEX;
  hcm->app_index = ~0;
  vnet_application_detach (a);
  vnet_app_del_cert_key_pair (hcm->ckpair_index);
}

static int
hcs_unlisten ()
{
  hcs_main_t *hcm = &hcs_main;
  vnet_unlisten_args_t _a, *a = &_a;
  char *uri;
  int rv = 0;
  uword *value;

  clib_memset (a, 0, sizeof (*a));
  a->app_index = hcm->app_index;

  uri = (char *) hcm->uri;
  ASSERT (uri);

  value = hash_get_mem (hcm->index_by_uri, uri);
  if (value)
    {
      hcs_uri_map_t *map = pool_elt_at_index (hcm->uri_map_pool, *value);

      a->handle = map->handle;
      rv = vnet_unlisten (a);
      if (rv == 0)
	{
	  hash_unset_mem (hcm->index_by_uri, uri);
	  vec_free (map->uri);
	  pool_put (hcm->uri_map_pool, map);
	  if (pool_elts (hcm->uri_map_pool) == 0)
	    hcs_detach ();
	}
    }
  else
    return -1;

  return rv;
}

static int
hcs_create (vlib_main_t *vm)
{
  vlib_thread_main_t *vtm = vlib_get_thread_main ();
  hcs_main_t *hcm = &hcs_main;
  u32 num_threads;

  num_threads = 1 /* main thread */  + vtm->n_threads;
  vec_validate (hcm->sessions, num_threads - 1);

  if (hcs_attach ())
    {
      clib_warning ("failed to attach server");
      return -1;
    }
  if (hcs_listen ())
    {
      hcs_detach ();
      clib_warning ("failed to start listening");
      return -1;
    }

  return 0;
}

static clib_error_t *
hcs_create_command_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  hcs_main_t *hcm = &hcs_main;
  u64 seg_size;
  int rv;
  u32 listener_add = ~0;
  clib_error_t *error = 0;

  hcm->prealloc_fifos = 0;
  hcm->private_segment_size = 0;
  hcm->fifo_size = 0;

  /* Get a line of input. */
  if (!unformat_user (input, unformat_line_input, line_input))
    goto start_server;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "prealloc-fifos %d", &hcm->prealloc_fifos))
	;
      else if (unformat (line_input, "private-segment-size %U",
			 unformat_memory_size, &seg_size))
	hcm->private_segment_size = seg_size;
      else if (unformat (line_input, "fifo-size %d", &hcm->fifo_size))
	hcm->fifo_size <<= 10;
      else if (unformat (line_input, "uri %_%v%_", &hcm->uri))
	;
      else if (unformat (line_input, "appns %_%v%_", &hcm->appns_id))
	;
      else if (unformat (line_input, "secret %lu", &hcm->appns_secret))
	;
      else if (unformat (line_input, "http1-only"))
	hcm->flags |= HCS_LISTENER_F_HTTP1_ONLY;
      else if (unformat (line_input, "http3-enabled"))
	hcm->flags |= HCS_LISTENER_F_HTTP3_ENABLED;
      else if (unformat (line_input, "listener"))
	{
	  if (unformat (line_input, "add"))
	    listener_add = 1;
	  else if (unformat (line_input, "del"))
	    listener_add = 0;
	  else
	    {
	      unformat_free (line_input);
	      error = clib_error_return (0, "unknown input `%U'",
					 format_unformat_error, line_input);
	      goto done;
	    }
	}
      else
	{
	  unformat_free (line_input);
	  error = clib_error_return (0, "unknown input `%U'",
				     format_unformat_error, line_input);
	  goto done;
	}
    }

  unformat_free (line_input);

start_server:

  if (hcm->uri)
    vec_terminate_c_string (hcm->uri);
  else
    hcm->uri = format (0, "http://0.0.0.0%c", 0);

  if (hcm->app_index != (u32) ~0)
    {
      if (hcm->appns_id && (listener_add != ~0))
	{
	  error = clib_error_return (
	    0, "appns must not be specified for listener add/del");
	  goto done;
	}
      if (listener_add == 1)
	{
	  if (hcs_listen ())
	    error =
	      clib_error_return (0, "failed to start listening %v", hcm->uri);
	  goto done;
	}
      else if (listener_add == 0)
	{
	  rv = hcs_unlisten ();
	  if (rv != 0)
	    error = clib_error_return (
	      0, "failed to stop listening %v, rv = %d", hcm->uri, rv);
	  goto done;
	}
      else
	{
	  error = clib_error_return (0, "test http server is already running");
	  goto done;
	}
    }

  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_RULE_TABLE };
  error = vnet_session_enable_disable (vm, &args);
  if (error)
    goto done;

  rv = hcs_create (vm);
  switch (rv)
    {
    case 0:
      break;
    default:
      {
	error = clib_error_return (0, "server_create returned %d", rv);
	goto done;
      }
    }

done:
  vec_free (hcm->appns_id);
  vec_free (hcm->uri);
  return error;
}

VLIB_CLI_COMMAND (hcs_create_command, static) = {
  .path = "http cli server",
  .short_help = "http cli server [uri <uri>] [fifo-size <nbytes>] "
		"[private-segment-size <nMG>] [prealloc-fifos <n>] "
		"[listener <add|del>] [appns <app-ns> secret <appns-secret>] "
		"[http1-only] [http3-enabled]",
  .function = hcs_create_command_fn,
};

static hcs_session_t *
hcs_get_held_reply (void)
{
  hcs_main_t *hcm = &hcs_main;
  app_worker_t *app_wrk;
  hcs_session_t *hs;
  session_t *s;

  if (hcm->held_reply_index == SESSION_INVALID_INDEX)
    return 0;

  hs = hcs_session_get (0, hcm->held_reply_index);
  if (!hs)
    return 0;

  s = session_get_if_valid (hs->vpp_session_index, 0);
  if (!s || s->session_state != SESSION_STATE_READY || s->opaque != hs->session_index)
    return 0;

  app_wrk = app_worker_get_if_valid (s->app_wrk_index);
  if (!app_wrk || app_wrk->app_index != hcm->app_index)
    return 0;

  return hs;
}

static clib_error_t *
hcs_show_held_reply_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  hcs_session_t *hs = hcs_get_held_reply ();
  transport_endpoint_t peer;

  if (hs)
    {
      session_get_endpoint (session_get (hs->vpp_session_index, 0), &peer, 0);
      vlib_cli_output (vm, "held reply for peer %U port %u", format_ip46_address, &peer.ip,
		       IP46_TYPE_ANY, clib_net_to_host_u16 (peer.port));
    }
  return 0;
}

VLIB_CLI_COMMAND (hcs_show_held_reply_command, static) = {
  .path = "show http cli held-reply",
  .short_help = "show http cli held-reply",
  .function = hcs_show_held_reply_command_fn,
};

static clib_error_t *
hcs_release_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  hcs_session_t *hs = hcs_get_held_reply ();

  hcs_main.held_reply_index = SESSION_INVALID_INDEX;
  if (!hs)
    return clib_error_return (0, "no HTTP reply is held");

  hs->tx_buf = format (0, "held data");
  hs->body_len = vec_len (hs->tx_buf);
  http_add_header (&hs->resp_headers, HTTP_HEADER_CONTENT_TYPE,
		   http_content_type_token (HTTP_CONTENT_TEXT_PLAIN));
  start_send_data (hs, HTTP_STATUS_OK);
  return 0;
}

VLIB_CLI_COMMAND (hcs_release_command, static) = {
  .path = "http cli release",
  .short_help = "http cli release",
  .function = hcs_release_command_fn,
};

static clib_error_t *
hcs_main_init (vlib_main_t *vm)
{
  hcs_main_t *hcs = &hcs_main;

  hcs->app_index = ~0;
  hcs->held_reply_index = SESSION_INVALID_INDEX;
  hcs->vlib_main = vm;
  hcs->index_by_uri = hash_create_vec (0, sizeof (u8), sizeof (uword));
  return 0;
}

VLIB_INIT_FUNCTION (hcs_main_init);
