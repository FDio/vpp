/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <vnet/session/application_interface.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vnet/session/application_crypto.h>
#include <vppinfra/unix.h>

typedef struct
{
  u32 app_index;
  u8 *uri;
  u32 tls_engine;
  u32 ckpair_index;
  u32 ca_trust_index;
  u32 tls_profile_index;
  u8 cert_type; /* 0 = RSA (default), 1 = ECDSA */
  u8 get_peer_cert;
  u8 *ca_cert_file;
  u8 *crl_file;
  tls_verify_cfg_t verify_cfg;
  u32 cli_node_index;
  u64 send_bytes;
  u32 nclients;
  u32 completed_count;
  session_endpoint_cfg_t connect_sep;
  tls_alpn_proto_t alpn_proto_selected;
  u8 *negotiated_cipher;
  u16 negotiated_tls_version;
  u8 *negotiated_key_agreement;
  u8 *negotiated_signature_algo;
  u8 alpn_protos[4];
  vlib_main_t *vlib_main;
} tls_client_main_t;

typedef enum
{
  TC_CLI_TEST_DONE = 1,
  TC_CLI_CONNECT_FAILED,
  TC_CLI_PEER_CERT_FAILED,
} tc_cli_signal_t;

tls_client_main_t tls_client_main;

#define TC_DGRAM_SIZE 1000

static int
tc_ts_rx_callback (session_t *ts)
{
  clib_warning ("called...");
  return -1;
}

static void tc_ts_disconnect_callback (session_t *s);

static int
tc_ts_tx_callback (session_t *ts)
{
  tls_client_main_t *cm = &tls_client_main;
  vnet_shutdown_args_t shutdown = { .handle = session_handle (ts), .app_index = cm->app_index };

  if (!cm->send_bytes)
    return 0;
  if (svm_fifo_max_dequeue_cons (ts->tx_fifo))
    {
      svm_fifo_add_want_deq_ntf (ts->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
      return 0;
    }
  if (ts->opaque)
    return 0;
  ts->opaque = 1;
  /* Dtls cannot half-close, so close and do not wait for the server */
  if (session_get_transport_proto (ts) == TRANSPORT_PROTO_DTLS)
    {
      tc_ts_disconnect_callback (ts);
      return 0;
    }
  if (vnet_shutdown_session (&shutdown))
    vlib_process_signal_event_mt (cm->vlib_main, cm->cli_node_index, TC_CLI_CONNECT_FAILED,
				  SESSION_E_REFUSED);
  return 0;
}

static int
tc_ts_accept_callback (session_t *ts)
{
  clib_warning ("called...");
  return -1;
}

static int
tc_check_peer_cert (session_t *s)
{
  /* Leaf, chain and both in one call. Quic only provides the leaf */
  u32 requests[] = { TLS_CERT_F_LEAF, TLS_CERT_F_CHAIN, TLS_CERT_F_LEAF | TLS_CERT_F_CHAIN };
  u32 nrequests = session_get_transport_proto (s) == TRANSPORT_PROTO_QUIC ? 1 : 3;

  for (u32 i = 0; i < nrequests; i++)
    {
      u32 requested = requests[i];
      transport_endpt_attr_t attr = {
	.type = TRANSPORT_ENDPT_ATTR_TLS_PEER_CERT,
	.tls_peer_cert.flags = requested,
      };
      if (session_transport_attribute (s, 1 /* is_get */, &attr))
	return -1;

      if (attr.tls_peer_cert.flags != requested ||
	  ((requested & TLS_CERT_F_LEAF) && !attr.tls_peer_cert.cert) ||
	  ((requested & TLS_CERT_F_CHAIN) && !attr.tls_peer_cert.chain))
	return -1;
    }
  return 0;
}

/* Dtls data goes out as datagrams, each with a header, small enough to not need ip fragmentation */
static int
tc_enqueue_dgrams (svm_fifo_t *f, u8 *data, u32 len)
{
  app_session_transport_t at = {};
  u32 n_enq, n;
  int rv;

  for (n_enq = 0; n_enq < len; n_enq += n)
    {
      n = clib_min (len - n_enq, TC_DGRAM_SIZE);
      rv = app_send_dgram_raw (f, &at, 0, data + n_enq, n, SESSION_IO_EVT_TX, 0 /* do_evt */,
			       0 /* noblock */);
      if (rv != (int) n)
	break;
    }
  return n_enq;
}

static int
tc_ts_connected_callback (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  tls_client_main_t *cm = &tls_client_main;
  vnet_disconnect_args_t _a = { 0 }, *a = &_a;
  transport_endpt_attr_t attr;

  if (err)
    {
      vlib_process_signal_event_mt (cm->vlib_main, cm->cli_node_index, TC_CLI_CONNECT_FAILED, err);
      return -1;
    }

  if (cm->get_peer_cert && tc_check_peer_cert (s))
    {
      vlib_process_signal_event_mt (cm->vlib_main, cm->cli_node_index, TC_CLI_PEER_CERT_FAILED, 0);
      return -1;
    }

  attr.type = TRANSPORT_ENDPT_ATTR_TLS_ALPN;
  session_transport_attribute (s, 1 /* is_get */, &attr);
  cm->alpn_proto_selected = attr.tls_alpn;

  attr.type = TRANSPORT_ENDPT_ATTR_TLS_PROFILE_INFO;
  if (session_transport_attribute (s, 1 /* is_get */, &attr) == 0)
    {
      cm->negotiated_cipher = attr.tls_profile_info.cipher;
      cm->negotiated_tls_version = attr.tls_profile_info.tls_version;
      cm->negotiated_key_agreement = attr.tls_profile_info.key_agreement;
      cm->negotiated_signature_algo = attr.tls_profile_info.signature_algo;
    }
  else
    {
      cm->negotiated_cipher = 0;
      cm->negotiated_tls_version = 0;
      cm->negotiated_key_agreement = 0;
      cm->negotiated_signature_algo = 0;
    }

  if (cm->send_bytes)
    {
      u8 *data = 0;
      int enqueued;

      vec_validate (data, cm->send_bytes - 1);
      clib_memset (data, 0xa5, cm->send_bytes);
      if (session_get_transport_proto (s) == TRANSPORT_PROTO_DTLS)
	enqueued = tc_enqueue_dgrams (s->tx_fifo, data, cm->send_bytes);
      else
	enqueued = svm_fifo_enqueue (s->tx_fifo, cm->send_bytes, data);
      vec_free (data);
      if (enqueued != cm->send_bytes)
	{
	  vlib_process_signal_event_mt (cm->vlib_main, cm->cli_node_index, TC_CLI_CONNECT_FAILED,
					SESSION_E_REFUSED);
	  return -1;
	}
      s->opaque = 0;
      svm_fifo_add_want_deq_ntf (s->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
      if (svm_fifo_set_event (s->tx_fifo))
	session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
      /* Dtls cannot half-close, so close with the datagrams still queued */
      if (session_get_transport_proto (s) != TRANSPORT_PROTO_DTLS)
	return 0;
    }

  a->handle = session_handle (s);
  a->app_index = cm->app_index;
  vnet_disconnect_session (a);

  vlib_process_signal_event_mt (cm->vlib_main, cm->cli_node_index, TC_CLI_TEST_DONE, 0);

  return 0;
}

static void
tc_ts_disconnect_callback (session_t *s)
{
  tls_client_main_t *cm = &tls_client_main;
  vnet_disconnect_args_t _a = { 0 }, *a = &_a;

  a->handle = session_handle (s);
  a->app_index = cm->app_index;
  vnet_disconnect_session (a);
  if (cm->send_bytes)
    {
      if (clib_atomic_add_fetch (&cm->completed_count, 1) == cm->nclients)
	vlib_process_signal_event_mt (cm->vlib_main, cm->cli_node_index, TC_CLI_TEST_DONE, 0);
    }
}

static void
tc_ts_reset_callback (session_t *s)
{
  tls_client_main_t *cm = &tls_client_main;
  vnet_disconnect_args_t _a = { 0 }, *a = &_a;

  a->handle = session_handle (s);
  a->app_index = cm->app_index;
  vnet_disconnect_session (a);
  vlib_process_signal_event_mt (cm->vlib_main, cm->cli_node_index, TC_CLI_CONNECT_FAILED,
				SESSION_E_REFUSED);
}

static void
tc_ts_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  return;
}

static int
tc_add_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static int
tc_del_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static session_cb_vft_t tc_session_cb_vft = {
  .session_accept_callback = tc_ts_accept_callback,
  .session_disconnect_callback = tc_ts_disconnect_callback,
  .session_connected_callback = tc_ts_connected_callback,
  .add_segment_callback = tc_add_segment_callback,
  .del_segment_callback = tc_del_segment_callback,
  .builtin_app_rx_callback = tc_ts_rx_callback,
  .builtin_app_tx_callback = tc_ts_tx_callback,
  .session_reset_callback = tc_ts_reset_callback,
  .session_cleanup_callback = tc_ts_cleanup_callback,
};

static int
tc_attach ()
{
  tls_client_main_t *cm = &tls_client_main;
  vnet_app_attach_args_t _a, *a = &_a;
  app_ca_trust_add_args_t _ca_args = {}, *ca_args = &_ca_args;
  clib_error_t *error;
  u8 *ca_chain = 0, *crl = 0;
  u64 options[18];
  vnet_app_add_cert_key_pair_args_t _ck_pair, *ck_pair = &_ck_pair;

  clib_memset (a, 0, sizeof (*a));
  clib_memset (options, 0, sizeof (options));

  a->api_client_index = ~0;
  a->name = format (0, "test_tls_client");
  a->session_cb_vft = &tc_session_cb_vft;
  a->options = options;
  a->options[APP_OPTIONS_SEGMENT_SIZE] = 128 << 20;
  a->options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 128 << 20;
  a->options[APP_OPTIONS_RX_FIFO_SIZE] = 8 << 10;
  a->options[APP_OPTIONS_TX_FIFO_SIZE] = clib_max (8 << 10, cm->send_bytes);
  a->options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  a->options[APP_OPTIONS_PREALLOC_FIFO_PAIRS] = 0;
  a->options[APP_OPTIONS_TLS_ENGINE] = cm->tls_engine;

  if (vnet_application_attach (a))
    return -1;

  cm->app_index = a->app_index;
  vec_free (a->name);

  clib_memset (ck_pair, 0, sizeof (*ck_pair));
  if (cm->cert_type == 1)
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
    return -1;
  cm->ckpair_index = ck_pair->index;

  if (cm->ca_cert_file)
    {
      error = clib_file_contents ((char *) cm->ca_cert_file, &ca_chain);
      if (error)
	{
	  clib_warning ("failed to read ca cert file %s: %U", cm->ca_cert_file, format_clib_error,
			error);
	  clib_error_free (error);
	  return -1;
	}

      if (cm->crl_file)
	{
	  error = clib_file_contents ((char *) cm->crl_file, &crl);
	  if (error)
	    {
	      clib_warning ("failed to read crl file %s: %U", cm->crl_file, format_clib_error,
			    error);
	      clib_error_free (error);
	      vec_free (ca_chain);
	      return -1;
	    }
	}

      ca_args->ca_chain = ca_chain;
      ca_args->crl = crl;
      if (app_crypto_add_ca_trust (cm->app_index, ca_args))
	{
	  vec_free (ca_chain);
	  vec_free (crl);
	  return -1;
	}
      cm->ca_trust_index = ca_args->index;
    }
  else if (cm->cert_type == 1)
    {
      vec_validate (ca_args->ca_chain, test_ca_chain_ecdsa_len - 1);
      clib_memcpy (ca_args->ca_chain, test_ca_chain_ecdsa, test_ca_chain_ecdsa_len);
      if (app_crypto_add_ca_trust (cm->app_index, ca_args))
	{
	  vec_free (ca_args->ca_chain);
	  return -1;
	}
      cm->ca_trust_index = ca_args->index;
    }
  else
    {
      cm->ca_trust_index = 0;
    }

  return 0;
}

static int
tc_connect_rpc (void *rpc_args)
{
  tls_client_main_t *cm = &tls_client_main;
  vnet_connect_args_t *a = rpc_args;
  int rv;

  rv = vnet_connect (a);
  if (rv)
    {
      clib_warning ("connect returned: %U", format_session_error, rv);
      vlib_process_signal_event_mt (cm->vlib_main, cm->cli_node_index, TC_CLI_CONNECT_FAILED, rv);
    }

  session_endpoint_free_ext_cfgs (&a->sep_ext);
  vec_free (a);

  return rv;
}

static void
tc_program_connect (vnet_connect_args_t *a)
{
  session_send_rpc_evt_to_thread_force (transport_cl_thread (), tc_connect_rpc, a);
}

static void
tc_connect (const u8 *hostname)
{
  tls_client_main_t *cm = &tls_client_main;
  vnet_connect_args_t *a = 0;
  transport_endpt_ext_cfg_t *ext_cfg;

  vec_validate (a, 0);
  clib_memset (a, 0, sizeof (a[0]));

  clib_memcpy (&a->sep_ext, &cm->connect_sep, sizeof (cm->connect_sep));
  a->app_index = cm->app_index;

  ext_cfg =
    session_endpoint_add_ext_cfg (&a->sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO,
				  sizeof (transport_endpt_crypto_cfg_t));
  ext_cfg->crypto.ckpair_index = cm->ckpair_index;
  ext_cfg->crypto.tls_profile_index = cm->tls_profile_index;
  ext_cfg->crypto.ca_trust_index = cm->ca_trust_index;
  ext_cfg->crypto.verify_cfg = cm->verify_cfg;
  if (hostname)
    clib_memcpy (ext_cfg->crypto.hostname, hostname, vec_len (hostname));
  clib_memcpy (ext_cfg->crypto.alpn_protos, cm->alpn_protos, 4);

  tc_program_connect (a);
}

static clib_error_t *
tc_run (vlib_main_t *vm, const u8 *hostname)
{
  tls_client_main_t *cm = &tls_client_main;
  uword event_type, *event_data = 0;
  clib_error_t *error = 0;
  u32 i;
  int rv;

  vlib_worker_thread_barrier_sync (vm);
  rv = tc_attach ();
  vlib_worker_thread_barrier_release (vm);
  if (rv)
    return clib_error_return (0, "attach failed");

  for (i = 0; i < cm->nclients; i++)
    tc_connect (hostname);

  vlib_process_wait_for_event_or_clock (vm, 10);
  event_type = vlib_process_get_events (vm, &event_data);
  switch (event_type)
    {
    case ~0:
      error = clib_error_return (0, "timeout");
      break;
    case TC_CLI_TEST_DONE:
      if (cm->get_peer_cert)
	vlib_cli_output (vm, "Peer certificate lookup succeeded");
      vlib_cli_output (vm, "ALPN selected: %U", format_tls_alpn_proto,
		       cm->alpn_proto_selected);
      if (cm->negotiated_cipher)
	vlib_cli_output (vm, "Cipher: %v", cm->negotiated_cipher);
      if (cm->negotiated_tls_version)
	vlib_cli_output (vm, "TLS version: %U", format_app_tls_version, cm->negotiated_tls_version);
      if (cm->negotiated_key_agreement)
	vlib_cli_output (vm, "Key agreement: %v", cm->negotiated_key_agreement);
      if (cm->negotiated_signature_algo)
	vlib_cli_output (vm, "Signature algorithm: %v", cm->negotiated_signature_algo);
      break;
    case TC_CLI_PEER_CERT_FAILED:
      error = clib_error_return (0, "peer certificate lookup failed");
      break;
    case TC_CLI_CONNECT_FAILED:
      error = clib_error_return (0, "connect error %U", format_session_error,
				 (session_error_t) event_data[0]);
      break;
    default:
      error = clib_error_return (0, "unexpected event %wd", event_type);
      break;
    }

  vec_free (event_data);
  return error;
}

static int
tc_detach ()
{
  tls_client_main_t *cm = &tls_client_main;
  vnet_app_detach_args_t _da, *da = &_da;
  int rv;

  if (cm->app_index == APP_INVALID_INDEX)
    return 0;

  da->app_index = cm->app_index;
  da->api_client_index = ~0;
  rv = vnet_application_detach (da);
  cm->app_index = APP_INVALID_INDEX;
  vnet_app_del_cert_key_pair (cm->ckpair_index);

  return rv;
}

static clib_error_t *
tls_client_run_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 tmp;
  tls_client_main_t *cm = &tls_client_main;
  unformat_input_t _line_input, *line_input = &_line_input;
  clib_error_t *error = 0;
  u8 *hostname = 0;
  int rv;

  cm->tls_engine = CRYPTO_ENGINE_OPENSSL;
  cm->tls_profile_index = ~0;
  cm->ca_trust_index = 0;
  cm->cert_type = 0;
  cm->get_peer_cert = 0;
  cm->verify_cfg = 0;
  cm->ca_cert_file = 0;
  cm->crl_file = 0;
  cm->send_bytes = 0;
  cm->nclients = 1;
  cm->completed_count = 0;

  if (!unformat_user (input, unformat_line_input, line_input))
    return clib_error_return (0, "expected URI");

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "uri %_%v%_", &cm->uri))
	;
      else if (!hostname && unformat (line_input, "hostname %s", &hostname))
	;
      else if (unformat (line_input, "tls-engine %d", &cm->tls_engine))
	;
      else if (unformat (line_input, "send-bytes %U", unformat_memory_size, &cm->send_bytes))
	;
      else if (unformat (line_input, "get-peer-cert"))
	cm->get_peer_cert = 1;
      else if (unformat (line_input, "nclients %u", &cm->nclients))
	;
      else if (unformat (line_input, "alpn-proto1 %d", &tmp))
	cm->alpn_protos[0] = tmp;
      else if (unformat (line_input, "alpn-proto2 %d", &tmp))
	cm->alpn_protos[1] = tmp;
      else if (unformat (line_input, "alpn-proto3 %d", &tmp))
	cm->alpn_protos[2] = tmp;
      else if (unformat (line_input, "alpn-proto4 %d", &tmp))
	cm->alpn_protos[3] = tmp;
      else if (unformat (line_input, "profile-index %d", &cm->tls_profile_index))
	;
      else if (unformat (line_input, "ca-cert %s", &cm->ca_cert_file))
	;
      else if (unformat (line_input, "crl %s", &cm->crl_file))
	;
      else if (unformat (line_input, "verify none"))
	cm->verify_cfg = TLS_VERIFY_F_NONE;
      else if (unformat (line_input, "verify peer-cert"))
	cm->verify_cfg |= TLS_VERIFY_F_PEER_CERT;
      else if (unformat (line_input, "verify peer"))
	cm->verify_cfg |= TLS_VERIFY_F_PEER;
      else if (unformat (line_input, "verify hostname-strict"))
	cm->verify_cfg |= TLS_VERIFY_F_HOSTNAME_STRICT;
      else if (unformat (line_input, "verify hostname"))
	cm->verify_cfg |= TLS_VERIFY_F_HOSTNAME;
      else if (unformat (line_input, "cert-type ecdsa"))
	cm->cert_type = 1;
      else if (unformat (line_input, "cert-type rsa"))
	cm->cert_type = 0;
      else
	{
	  error = clib_error_return (0, "failed: unknown input `%U'",
				     format_unformat_error, line_input);
	  goto done;
	}
    }

  cm->cli_node_index = vlib_get_current_process (vm)->node_runtime.node_index;

  if (cm->uri == 0)
    {
      error = clib_error_return (0, "uri not defined");
      goto done;
    }
  if (vec_len (hostname) > STRUCT_SIZE_OF (transport_endpt_crypto_cfg_t, hostname))
    {
      error = clib_error_return (0, "hostname is too long");
      goto done;
    }
  if (cm->crl_file && !cm->ca_cert_file)
    {
      error = clib_error_return (0, "crl requires ca-cert");
      goto done;
    }
  if (cm->send_bytes > (16 << 20))
    {
      error = clib_error_return (0, "send-bytes exceeds 16m");
      goto done;
    }
  if (!cm->nclients || (cm->nclients != 1 && !cm->send_bytes))
    {
      error = clib_error_return (0, "nclients requires send-bytes");
      goto done;
    }

  vec_terminate_c_string (cm->uri);
  if (parse_uri ((char *) cm->uri, &cm->connect_sep))
    {
      error = clib_error_return (0, "invalid uri");
      goto done;
    }

  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_RULE_TABLE };
  vlib_worker_thread_barrier_sync (vm);
  error = vnet_session_enable_disable (vm, &args);
  vlib_worker_thread_barrier_release (vm);
  if (error)
    goto done;

  error = tc_run (vm, hostname);

  vlib_worker_thread_barrier_sync (vm);
  rv = tc_detach ();
  vlib_worker_thread_barrier_release (vm);
  if (rv)
    {
      if (!error)
	error = clib_error_return (0, "detach failed");
      else
	clib_warning ("detach failed");
    }

done:
  vec_free (hostname);
  vec_free (cm->uri);
  vec_free (cm->ca_cert_file);
  vec_free (cm->crl_file);
  vec_free (cm->negotiated_cipher);
  vec_free (cm->negotiated_key_agreement);
  vec_free (cm->negotiated_signature_algo);
  unformat_free (line_input);
  return error;
}

VLIB_CLI_COMMAND (tls_client_run_command, static) = {
  .path = "test tls client",
  .short_help = "test tls client [uri <tls://ip/port>] [hostname <name>] [tls-engine %d] "
		"[send-bytes <bytes>[k|m]] "
		"[nclients <n>] "
		"[profile-index %d] [verify <mode>] [ca-cert <ca-cert-file>] "
		"[crl <crl-file>] [get-peer-cert]",
  .function = tls_client_run_command_fn,
  .is_mp_safe = 1,
};

clib_error_t *
tls_client_main_init (vlib_main_t *vm)
{
  tls_client_main_t *cm = &tls_client_main;
  cm->vlib_main = vm;
  cm->app_index = APP_INVALID_INDEX;
  return 0;
}

VLIB_INIT_FUNCTION (tls_client_main_init);
