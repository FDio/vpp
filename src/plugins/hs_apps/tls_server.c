/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <vnet/session/application_interface.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vppinfra/unix.h>

typedef struct
{
  u32 app_index;
  u32 listener_handle;
  u8 *uri;
  u32 tls_engine;
  u32 ckpair_index;
  u32 tls_profile_index;
  u8 cert_type; /* 0 = RSA (default), 1 = ECDSA */
  u8 *cert_file;
  u8 *key_file;
  u8 use_last_ckpair;
  u8 alpn_protos[4];
  vlib_main_t *vlib_main;
  u32 accepted_count;
  u64 received_bytes;
  u64 rx_fifo_size;
  u8 echo;
  u8 shutdown;	       /* send a greeting and shut down on accept */
  u8 async_cert;       /* listen without a cert and provide it on request */
  u8 async_cert_hold;  /* hold cert requests until released */
  u32 async_cert_reqs; /* cert requests received */
  app_crypto_async_req_handle_t *held_reqs; /* held cert requests, req_index in opaque */
  u8 *server_name; /* SNI of the last accepted connection */
} tls_server_main_t;

tls_server_main_t tls_server_main;

static void
ts_disconnect (session_t *s)
{
  vnet_disconnect_args_t a = { .handle = session_handle (s),
			       .app_index = tls_server_main.app_index };

  vnet_disconnect_session (&a);
}

/* Close only the write side and keep receiving until the peer closes */
static void
ts_shutdown (session_t *s)
{
  static const char greeting[] = "hello from test tls server\n";
  vnet_shutdown_args_t a = { .handle = session_handle (s), .app_index = tls_server_main.app_index };

  svm_fifo_enqueue (s->tx_fifo, sizeof (greeting) - 1, (u8 *) greeting);
  if (svm_fifo_set_event (s->tx_fifo))
    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
  vnet_shutdown_session (&a);
}

/* Drop whole datagrams and return the number of payload bytes dropped */
static u32
ts_drop_dgrams (svm_fifo_t *f)
{
  session_dgram_pre_hdr_t ph;
  u32 n_data = 0;

  while (svm_fifo_max_dequeue_cons (f) >= SESSION_CONN_HDR_LEN)
    {
      svm_fifo_peek (f, 0, sizeof (ph), (u8 *) &ph);
      svm_fifo_dequeue_drop (f, SESSION_CONN_HDR_LEN + ph.data_length);
      n_data += ph.data_length;
    }
  return n_data;
}

static int
ts_ts_rx_callback (session_t *ts)
{
  tls_server_main_t *sm = &tls_server_main;
  u32 n = svm_fifo_max_dequeue_cons (ts->rx_fifo);
  u32 n_deq = 0;

  if (sm->echo && !(ts->flags & SESSION_F_UNIDIRECTIONAL))
    {
      u8 data[4096];
      int written;

      while ((n = clib_min (svm_fifo_max_dequeue_cons (ts->rx_fifo),
			    svm_fifo_max_enqueue_prod (ts->tx_fifo))))
	{
	  n = clib_min (n, sizeof (data));
	  svm_fifo_peek (ts->rx_fifo, 0, n, data);
	  written = svm_fifo_enqueue (ts->tx_fifo, n, data);
	  if (written <= 0)
	    break;
	  svm_fifo_dequeue_drop (ts->rx_fifo, written);
	  n_deq += written;
	  if (svm_fifo_set_event (ts->tx_fifo))
	    session_program_tx_io_evt (ts->handle, SESSION_IO_EVT_TX);
	}
      if (svm_fifo_max_dequeue_cons (ts->rx_fifo))
	svm_fifo_add_want_deq_ntf (ts->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
    }
  else if (session_get_transport_proto (ts) == TRANSPORT_PROTO_DTLS)
    n_deq = ts_drop_dgrams (ts->rx_fifo);
  else
    {
      svm_fifo_dequeue_drop (ts->rx_fifo, n);
      n_deq = n;
    }
  sm->received_bytes += n_deq;
  if (svm_fifo_needs_deq_ntf (ts->rx_fifo, n_deq))
    {
      svm_fifo_clear_deq_ntf (ts->rx_fifo);
      session_program_transport_io_evt (ts->handle, SESSION_IO_EVT_RX);
    }

  /* Acknowledging the peer's close disables TX dequeue notifications.
   * Keep them enabled until all buffered input has been copied to TX. */
  if (ts->session_state >= SESSION_STATE_TRANSPORT_CLOSING && svm_fifo_is_empty_cons (ts->rx_fifo))
    ts_disconnect (ts);
  return 0;
}

static int
ts_ts_tx_callback (session_t *ts)
{
  if (tls_server_main.echo)
    {
      svm_fifo_clear_deq_ntf (ts->tx_fifo);
      return ts_ts_rx_callback (ts);
    }
  clib_warning ("called...");
  return -1;
}

static int
ts_ts_accept_callback (session_t *ts)
{
  tls_server_main_t *sm = &tls_server_main;
  tls_alpn_proto_t alpn_proto;
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_TLS_ALPN };

  ts->session_state = SESSION_STATE_READY;

  session_transport_attribute (ts, 1 /* is_get */, &attr);
  alpn_proto = attr.tls_alpn;
  clib_warning ("ALPN selected: %U", format_tls_alpn_proto, alpn_proto);

  attr.type = TRANSPORT_ENDPT_ATTR_TLS_SERVER_NAME;
  if (!session_transport_attribute (ts, 1 /* is_get */, &attr))
    {
      vec_free (sm->server_name);
      sm->server_name = attr.tls_server_name;
    }
  sm->accepted_count++;

  /* The option is app wide, so dtls listeners of the same app skip it */
  if (sm->shutdown && session_get_transport_proto (ts) == TRANSPORT_PROTO_TLS)
    ts_shutdown (ts);

  return 0;
}

static int
ts_ts_connected_callback (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  clib_warning ("called...");
  return -1;
}

static void
ts_ts_disconnect_callback (session_t *s)
{
  ts_ts_rx_callback (s);
}

static void
ts_ts_reset_callback (session_t *s)
{
  ts_disconnect (s);
}

static void
ts_ts_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  /* Transport loss can interrupt an echo waiting for TX space. */
  if (ntf == SESSION_CLEANUP_TRANSPORT && !(s->flags & SESSION_F_APP_CLOSED))
    ts_disconnect (s);
}

static int
ts_add_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static int
ts_del_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static void
ts_crypto_async_reply (void *arg)
{
  tls_server_main_t *sm = &tls_server_main;
  app_crypto_async_reply_t reply = {
    .app_index = sm->app_index,
    .req_index = pointer_to_uword (arg),
    .handle.thread_index = vlib_get_thread_index (),
    .req_type = APP_CRYPTO_ASYNC_REQ_TYPE_CERT,
    .async_cert.ckpair_index = sm->ckpair_index,
  };

  app_crypto_async_reply (&reply);
}

static int
ts_crypto_async_callback (app_crypto_async_req_t *req)
{
  tls_server_main_t *sm = &tls_server_main;

  sm->async_cert_reqs++;
  if (sm->async_cert_hold)
    {
      app_crypto_async_req_handle_t h = { .thread_index = req->handle.thread_index,
					  .opaque = req->req_index };
      vec_add1 (sm->held_reqs, h);
      return 0;
    }
  /* Reply later, like apps that look up certs, not from within the request */
  session_send_rpc_evt_to_thread_force (req->handle.thread_index, ts_crypto_async_reply,
					uword_to_pointer (req->req_index, void *));
  return 0;
}

static session_cb_vft_t ts_session_cb_vft = {
  .session_accept_callback = ts_ts_accept_callback,
  .session_disconnect_callback = ts_ts_disconnect_callback,
  .session_connected_callback = ts_ts_connected_callback,
  .add_segment_callback = ts_add_segment_callback,
  .del_segment_callback = ts_del_segment_callback,
  .builtin_app_rx_callback = ts_ts_rx_callback,
  .builtin_app_tx_callback = ts_ts_tx_callback,
  .session_reset_callback = ts_ts_reset_callback,
  .session_cleanup_callback = ts_ts_cleanup_callback,
  .app_crypto_async = ts_crypto_async_callback,
};

static int
ts_attach ()
{
  tls_server_main_t *sm = &tls_server_main;
  vnet_app_add_cert_key_pair_args_t _ck_pair, *ck_pair = &_ck_pair;
  clib_error_t *error;
  u8 *cert_data = 0, *key_data = 0;
  u64 options[APP_OPTIONS_N_OPTIONS];
  vnet_app_attach_args_t _a, *a = &_a;

  clib_memset (a, 0, sizeof (*a));
  clib_memset (options, 0, sizeof (options));

  a->api_client_index = ~0;
  a->name = format (0, "test_tls_server");
  a->session_cb_vft = &ts_session_cb_vft;
  a->options = options;
  a->options[APP_OPTIONS_SEGMENT_SIZE] = 128 << 20;
  a->options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 128 << 20;
  a->options[APP_OPTIONS_RX_FIFO_SIZE] = sm->rx_fifo_size;
  a->options[APP_OPTIONS_TX_FIFO_SIZE] = 8 << 10;
  a->options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  a->options[APP_OPTIONS_PREALLOC_FIFO_PAIRS] = 0;
  a->options[APP_OPTIONS_TLS_ENGINE] = sm->tls_engine;

  if (vnet_application_attach (a))
    {
      /* App already attached (e.g. second listener on the same app) -
       * look it up by name and reuse it. Note: a->name is still a valid
       * VPP vector here because the attach function returns early without
       * touching it. */
      application_t *app = application_lookup_name (a->name);
      if (!app)
	{
	  vec_free (a->name);
	  return -1;
	}
      sm->app_index = app->app_index;
      vec_free (a->name);
      goto add_ckpair;
    }

  vec_free (a->name);
  sm->app_index = a->app_index;

add_ckpair:
  if (sm->use_last_ckpair)
    {
      if (sm->ckpair_index != SESSION_INVALID_INDEX)
	return 0;
    }

  clib_memset (ck_pair, 0, sizeof (*ck_pair));
  if ((sm->cert_file && !sm->key_file) || (!sm->cert_file && sm->key_file))
    return -1;

  if (sm->cert_file && sm->key_file)
    {
      error = clib_file_contents ((char *) sm->cert_file, &cert_data);
      if (error)
	{
	  clib_warning ("failed to read certificate file %s: %U", sm->cert_file, format_clib_error,
			error);
	  clib_error_free (error);
	  return -1;
	}

      error = clib_file_contents ((char *) sm->key_file, &key_data);
      if (error)
	{
	  clib_warning ("failed to read key file %s: %U", sm->key_file, format_clib_error, error);
	  clib_error_free (error);
	  vec_free (cert_data);
	  return -1;
	}

      ck_pair->cert = cert_data;
      ck_pair->key = key_data;
      ck_pair->cert_len = vec_len (cert_data);
      ck_pair->key_len = vec_len (key_data);
    }
  else if (sm->cert_type == 1)
    {
      ck_pair->cert = (u8 *) test_srv_crt_ecdsa;
      ck_pair->key = (u8 *) test_srv_key_ecdsa;
      ck_pair->cert_len = test_srv_crt_ecdsa_len;
      ck_pair->key_len = test_srv_key_ecdsa_len;
    }
  else
    {
      ck_pair->cert = (u8 *) test_srv_crt_rsa;
      ck_pair->key = (u8 *) test_srv_key_rsa;
      ck_pair->cert_len = test_srv_crt_rsa_len;
      ck_pair->key_len = test_srv_key_rsa_len;
    }

  if (vnet_app_add_cert_key_pair (ck_pair))
    {
      vec_free (cert_data);
      vec_free (key_data);
      return -1;
    }
  sm->ckpair_index = ck_pair->index;
  vec_free (cert_data);
  vec_free (key_data);

  return 0;
}

static int
ts_listen ()
{
  tls_server_main_t *sm = &tls_server_main;
  vnet_listen_args_t _a, *a = &_a;
  transport_endpt_ext_cfg_t *ext_cfg;
  char *uri;
  int rv;

  clib_memset (a, 0, sizeof (*a));
  a->app_index = sm->app_index;

  ASSERT (sm->uri);
  vec_terminate_c_string (sm->uri);
  uri = (char *) sm->uri;

  if (parse_uri (uri, &a->sep_ext))
    return -1;

  ext_cfg =
    session_endpoint_add_ext_cfg (&a->sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO,
				  sizeof (transport_endpt_crypto_cfg_t));
  /* Without a cert, the tls engine requests one when a client connects */
  ext_cfg->crypto.ckpair_index = sm->async_cert ? 0 : sm->ckpair_index;
  ext_cfg->crypto.tls_profile_index = sm->tls_profile_index;
  clib_memcpy (ext_cfg->crypto.alpn_protos, sm->alpn_protos, 4);

  rv = vnet_listen (a);
  if (rv == 0)
    {
      sm->listener_handle = a->handle;
    }

  session_endpoint_free_ext_cfgs (&a->sep_ext);

  return rv;
}

static clib_error_t *
tls_server_create_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 tmp;
  tls_server_main_t *sm = &tls_server_main;
  unformat_input_t _line_input, *line_input = &_line_input;
  clib_error_t *error = 0;

  sm->tls_engine = CRYPTO_ENGINE_OPENSSL;
  sm->tls_profile_index = ~0;
  sm->cert_type = 0;
  sm->cert_file = 0;
  sm->key_file = 0;
  sm->use_last_ckpair = 0;
  sm->rx_fifo_size = 8 << 10;
  sm->echo = 0;
  sm->shutdown = 0;
  sm->async_cert = sm->async_cert_hold = 0;
  sm->alpn_protos[0] = sm->alpn_protos[1] = sm->alpn_protos[2] = sm->alpn_protos[3] =
    TLS_ALPN_PROTO_NONE;

  if (!unformat_user (input, unformat_line_input, line_input))
    return clib_error_return (0, "expected URI");

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "uri %_%v%_", &sm->uri))
	;
      else if (unformat (line_input, "tls-engine %d", &sm->tls_engine))
	;
      else if (unformat (line_input, "rx-fifo-size %U", unformat_memory_size, &sm->rx_fifo_size))
	;
      else if (unformat (line_input, "echo"))
	sm->echo = 1;
      else if (unformat (line_input, "shutdown"))
	sm->shutdown = 1;
      else if (unformat (line_input, "alpn-proto1 %d", &tmp))
	sm->alpn_protos[0] = tmp;
      else if (unformat (line_input, "alpn-proto2 %d", &tmp))
	sm->alpn_protos[1] = tmp;
      else if (unformat (line_input, "alpn-proto3 %d", &tmp))
	sm->alpn_protos[2] = tmp;
      else if (unformat (line_input, "alpn-proto4 %d", &tmp))
	sm->alpn_protos[3] = tmp;
      else if (unformat (line_input, "profile-index %d", &sm->tls_profile_index))
	;
      else if (unformat (line_input, "cert-type ecdsa"))
	sm->cert_type = 1;
      else if (unformat (line_input, "cert-type rsa"))
	sm->cert_type = 0;
      else if (unformat (line_input, "cert %s", &sm->cert_file))
	;
      else if (unformat (line_input, "key %s", &sm->key_file))
	;
      else if (unformat (line_input, "use-last-ckpair"))
	sm->use_last_ckpair = 1;
      else if (unformat (line_input, "async-cert-hold"))
	sm->async_cert = sm->async_cert_hold = 1;
      else if (unformat (line_input, "async-cert"))
	sm->async_cert = 1;
      else
	{
	  error = clib_error_return (0, "failed: unknown input `%U'",
				     format_unformat_error, line_input);
	  goto done;
	}
    }

  /* Shut down sessions can't write after the greeting */
  if (sm->shutdown)
    sm->echo = 0;

  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_RULE_TABLE };
  error = vnet_session_enable_disable (vm, &args);
  if (error)
    goto done;

  if (ts_attach ())
    {
      error = clib_error_return (0, "attach failed");
      goto done;
    }
  if (ts_listen ())
    {
      error = clib_error_return (0, "lsiten failed");
      goto done;
    }

  vlib_cli_output (vm, "server started");

done:
  vec_free (sm->uri);
  vec_free (sm->cert_file);
  vec_free (sm->key_file);
  unformat_free (line_input);

  return error;
}

VLIB_CLI_COMMAND (tls_server_create_command, static) = {
  .path = "test tls server",
  .short_help = "test tls server uri <tls://ip/port> [tls-engine %d] "
		"[rx-fifo-size <bytes>[k|m]] [echo] [shutdown] "
		"[profile-index %d] [cert <cert-file> key <key-file>] [async-cert|async-cert-hold]",
  .function = tls_server_create_command_fn,
};

/* Reply to the cert requests held so far */
static clib_error_t *
tls_server_release_certs_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  tls_server_main_t *sm = &tls_server_main;
  app_crypto_async_req_handle_t *h;

  vec_foreach (h, sm->held_reqs)
    session_send_rpc_evt_to_thread_force (h->thread_index, ts_crypto_async_reply,
					  uword_to_pointer (h->opaque, void *));
  vlib_cli_output (vm, "released %u cert requests", vec_len (sm->held_reqs));
  vec_reset_length (sm->held_reqs);
  return 0;
}

VLIB_CLI_COMMAND (tls_server_release_certs_command, static) = {
  .path = "test tls server release-certs",
  .short_help = "test tls server release-certs",
  .function = tls_server_release_certs_fn,
};

static clib_error_t *
show_tls_server_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  tls_server_main_t *sm = &tls_server_main;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);

  vlib_cli_output (vm, "accepted connections %u", sm->accepted_count);
  vlib_cli_output (vm, "received bytes %llu", sm->received_bytes);
  vlib_cli_output (vm, "async cert requests %u", sm->async_cert_reqs);
  if (sm->server_name)
    vlib_cli_output (vm, "server name %v", sm->server_name);
  return 0;
}

VLIB_CLI_COMMAND (show_tls_server, static) = {
  .path = "show test tls server",
  .short_help = "show test tls server",
  .function = show_tls_server_fn,
};

clib_error_t *
tls_server_main_init (vlib_main_t *vm)
{
  tls_server_main_t *sm = &tls_server_main;
  sm->vlib_main = vm;
  sm->ckpair_index = SESSION_INVALID_INDEX;
  return 0;
}

VLIB_INIT_FUNCTION (tls_server_main_init);
