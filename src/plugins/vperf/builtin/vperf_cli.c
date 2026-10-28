/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#include <vperf/builtin/vperf_client.h>
#include <vperf/builtin/vperf_server.h>
#include <vnet/session/application.h>
#include <vnet/tls/tls.h>
#include <vppinfra/unix.h>

#define VP_CLI_APPNS_ARGS                                                                          \
  CLI_OPT_KEYWORD ("appns", cli_type_string, .help = "application namespace"),                     \
    CLI_FLAG ("all-scope", .help = "local and global session scope"),                              \
    CLI_FLAG ("local-scope", .help = "local session scope"),                                       \
    CLI_FLAG ("global-scope", .help = "global session scope"),                                     \
    CLI_OPT_KEYWORD ("secret", cli_type_u64, .help = "secret of the application namespace")

#define VP_CLI_MTLS_ARGS                                                                           \
  CLI_FLAG ("mtls", .requires = "cert,key,ca-cert", .excludes = "local-scope,all-scope",           \
	    .help = "mutual TLS on data connections"),                                             \
    CLI_OPT_KEYWORD ("cert", cli_type_string, .requires = "mtls",                                  \
		     .help = "PEM certificate chain"),                                             \
    CLI_OPT_KEYWORD ("key", cli_type_string, .requires = "mtls", .help = "unencrypted PEM key"),   \
    CLI_OPT_KEYWORD ("ca-cert", cli_type_string, .requires = "mtls",                               \
		     .help = "PEM peer trust bundle")

static clib_error_t *
vp_cli_read_pem (cli_ctx_t *ctx, const char *arg, u8 **pem)
{
  char *path = (char *) format (0, "%v%c", cli_get (ctx, arg)->str, 0);
  clib_error_t *error = clib_file_contents (path, pem);

  if (!error && !vec_len (*pem))
    error = clib_error_return (0, "empty %s file '%s'", arg, path);
  vec_free (path);
  return error;
}

static void
vp_cli_free_credentials (vp_tls_creds_t *creds)
{
  vec_free (creds->cert);
  vec_free (creds->key);
  vec_free (creds->ca_chain);
}

static clib_error_t *
vp_cli_mtls_config (cli_ctx_t *ctx, vp_test_cfg_t *cfg, vp_tls_creds_t *creds)
{
  u8 proto = cfg->sep.transport_proto;
  clib_error_t *error;

  cfg->mtls = cli_flag (ctx, "mtls");
  if (!cfg->mtls)
    return 0;

  if (proto != TRANSPORT_PROTO_TLS && proto != TRANSPORT_PROTO_QUIC &&
      (proto != TRANSPORT_PROTO_HTTP || !(cfg->sep.flags & SESSION_ENDPT_CFG_F_SECURE)))
    return clib_error_return (0, "mtls requires a tls, quic, or https URI");

  if (proto == TRANSPORT_PROTO_TLS ||
      (proto == TRANSPORT_PROTO_HTTP && (cfg->is_server || cfg->http_version != HTTP_VERSION_3)))
    {
      if (cfg->tls_engine != CRYPTO_ENGINE_OPENSSL || vec_len (tls_vfts) <= CRYPTO_ENGINE_OPENSSL ||
	  !tls_vfts[CRYPTO_ENGINE_OPENSSL].ctx_alloc)
	return clib_error_return (0, "mtls requires the OpenSSL TLS engine for TLS connections");
    }

  if (!cfg->is_server)
    {
      cli_value_t *value = cli_get (ctx, "tls-hostname");
      ip46_type_t ip_type = cfg->sep.is_ip4 ? IP46_TYPE_IP4 : IP46_TYPE_IP6;
      u8 *hostname =
	value ? value->str : format (0, "%U", format_ip46_address, &cfg->sep.ip, ip_type);
      uword len = vec_len (hostname);

      if (len && len < sizeof (cfg->tls_hostname))
	{
	  clib_memcpy (cfg->tls_hostname, hostname, len);
	  cfg->tls_hostname[len] = 0;
	}
      if (!value)
	vec_free (hostname);
      if (!len || len >= sizeof (cfg->tls_hostname))
	return clib_error_return (0, "invalid tls-hostname length");
    }

  if ((error = vp_cli_read_pem (ctx, "cert", &creds->cert)) ||
      (error = vp_cli_read_pem (ctx, "key", &creds->key)))
    return error;
  return vp_cli_read_pem (ctx, "ca-cert", &creds->ca_chain);
}

static clib_error_t *
vp_server_create_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vp_server_main_t *vpsm = &vp_server_main;
  cli_value_t *uri = cli_get (ctx, "uri"), *appns = cli_get (ctx, "appns");
  char *default_uri = "tcp://0.0.0.0/1234";
  u64 appns_flags = 0;
  vp_tls_creds_t creds = {};
  clib_error_t *error = 0;
  int rv;

  if (cli_flag (ctx, "stop"))
    {
      if (vpsm->app_index == APP_INVALID_INDEX)
	return clib_error_return (0, "failed: server not running");
      rv = vp_server_detach ();
      if (rv)
	return clib_error_return (0, "failed: server detach %d", rv);
      return 0;
    }

  if (vpsm->app_index != APP_INVALID_INDEX)
    return clib_error_return (0, "failed: server already running");

  vp_server_init (vm);

  if (uri)
    vpsm->cfg.uri = (char *) format (0, "%v%c", uri->str, 0);
  vpsm->cfg.fifo_size = cli_u64 (ctx, "fifo-size", vpsm->cfg.fifo_size);
  vpsm->cfg.prealloc_fifos = cli_u64 (ctx, "prealloc-fifos", vpsm->cfg.prealloc_fifos);
  vpsm->cfg.fifo_pct_first_alloc =
    cli_u64 (ctx, "fifo-pct-first-alloc", vpsm->cfg.fifo_pct_first_alloc);
  vpsm->cfg.private_segment_size =
    cli_u64 (ctx, "private-segment-size", vpsm->cfg.private_segment_size);
  if (cli_flag (ctx, "all-scope"))
    appns_flags |= (APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE);
  if (cli_flag (ctx, "local-scope"))
    appns_flags |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  if (cli_flag (ctx, "global-scope"))
    appns_flags |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  vpsm->cfg.tls_engine = cli_u64 (ctx, "tls-engine", vpsm->cfg.tls_engine);
  vpsm->cfg.report_interval = cli_u64 (ctx, "report-interval", vpsm->cfg.report_interval);
  if (cli_flag (ctx, "connect-tcp"))
    vpsm->cfg.http_connect_proto = VP_HTTP_CONNECT_PROTO_TCP;
  if (cli_flag (ctx, "connect-udp"))
    vpsm->cfg.http_connect_proto = VP_HTTP_CONNECT_PROTO_UDP;

  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE };
  error = vnet_session_enable_disable (vm, &args);
  if (error)
    goto cleanup;

  if (!uri)
    {
      vp_cli ("No uri provided! Using default: %s", default_uri);
      vpsm->cfg.uri = (char *) format (0, "%s%c", default_uri, 0);
    }

  if ((rv = parse_uri (vpsm->cfg.uri, &vpsm->cfg.sep)))
    {
      error = clib_error_return (0, "Uri parse error: %d", rv);
      goto cleanup;
    }
  vp_test_set_proto (&vpsm->cfg);
  error = vp_cli_mtls_config (ctx, &vpsm->cfg, &creds);
  if (error)
    goto cleanup;

  vlib_worker_thread_barrier_sync (vm);
  rv =
    vp_server_create (vm, appns ? appns->str : 0, appns_flags, cli_u64 (ctx, "secret", 0), &creds);
  vlib_worker_thread_barrier_release (vm);
  vp_cli_free_credentials (&creds);
  if (rv)
    {
      vec_free (vpsm->cfg.uri);
      error = clib_error_return (0, "failed: server_create returned %d", rv);
      goto cleanup;
    }

  if (!vpsm->cfg.report_interval)
    goto cleanup;

  u8 pager_old = vlib_unix_cli_enable_disable_pager (0);
  u8 test_running = 0, print_header = 1;
  while (1)
    {
      uword event_type, *event_data = 0;
      if (test_running)
	vlib_process_wait_for_event_or_clock (vm, (f64) vpsm->cfg.report_interval);
      else
	vlib_process_wait_for_event (vm);
      event_type = vlib_process_get_events (vm, &event_data);
      vec_free (event_data);
      switch (event_type)
	{
	case ~0: /* no events => timeout */
	  vp_print_periodic_stats (vm, print_header, &vpsm->cfg, &vpsm->stats, vpsm->wrk);
	  if (print_header)
	    print_header = 0;
	  break;
	case VP_SERVER_CLI_START:
	  test_running = 1;
	  print_header = 1;
	  break;
	case VP_SERVER_CLI_STOP:
	  vp_print_footer (vm, vpsm->cfg.proto);
	  vp_print_final_stats (vm, vpsm->stats.test_end_time - vpsm->stats.test_start_time,
				&vpsm->cfg, &vpsm->stats, vpsm->wrk);
	  test_running = 0;
	  break;
	default:
	  /* someone pressed a key, abort */
	  vlib_cli_output (vm, "Aborted due to a keypress.");
	  vlib_unix_cli_enable_disable_pager (pager_old);
	  rv = vp_server_detach ();
	  if (rv)
	    error = clib_error_return (0, "failed: server detach %d", rv);
	  goto cleanup;
	}
    }

cleanup:
  vp_cli_free_credentials (&creds);
  return error;
}

/*?
 * Server for performing network throughput measurements.
 * It can test TCP, UDP, TLS or QUIC throughput.
 * To perform test you must establish both a server and a client.
 * For TLS, QUIC, or HTTPS, use `mtls cert <pem> key <pem> ca-cert <pem>`
 * on both apps to authenticate the data connections. The control
 * connection uses TCP.
 *
 * @cliexpar
 * Example of how to start server:
 * @cliexcmd{vperf server uri tcp://6.0.1.2:1234}
 ?*/
VLIB_CLI_COMMAND (vp_server_create_command, static) = {
  .path = "vperf server",
  .short_help = "Start a vperf server, which measures the throughput of TCP, UDP, TLS, QUIC or "
		"HTTP",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("uri", cli_type_string,
		     .help = "proto://ip/port to listen on, default tcp://0.0.0.0/1234"),
    CLI_OPT_KEYWORD ("fifo-size", cli_type_size, .max = CLIB_U32_MAX),
    CLI_OPT_KEYWORD ("prealloc-fifos", cli_type_u32, .help = "number of fifos to preallocate"),
    CLI_OPT_KEYWORD ("fifo-pct-first-alloc", cli_type_u32, .max = 100,
		     .help = "percent of the fifo size allocated first"),
    CLI_OPT_KEYWORD ("private-segment-size", cli_type_size), VP_CLI_APPNS_ARGS,
    CLI_OPT_KEYWORD ("tls-engine", cli_type_u32), VP_CLI_MTLS_ARGS,
    CLI_OPT_KEYWORD ("report-interval", cli_type_u64, .implied = "1",
		     .help = "seconds between periodic reports"),
    CLI_FLAG ("connect-tcp", .help = "HTTP CONNECT of TCP", .excludes = "connect-udp"),
    CLI_FLAG ("connect-udp", .help = "HTTP CONNECT of UDP"),
    CLI_FLAG ("stop", .help = "stop the server, the other arguments are not used")),
  .handler = vp_server_create_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
vp_client_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  char *default_uri = "tcp://6.0.1.1/1234";
  vp_client_main_t *vpcm = &vp_client_main;
  cli_value_t *v;
  vp_tls_creds_t creds = {};
  clib_error_t *error = 0;
  int rv, use_default_mode;

  if (vpcm->test_client_attached)
    return clib_error_return (0, "failed: already running!");

  if (vp_client_init (vm))
    {
      error = clib_error_return (0, "failed init");
      goto cleanup;
    }

  if ((v = cli_get (ctx, "uri")))
    vpcm->cfg.uri = (char *) format (0, "%v%c", v->str, 0);
  vpcm->cfg.n_clients = cli_u64 (ctx, "nclients", vpcm->cfg.n_clients);
  vpcm->cfg.n_streams = cli_u64 (ctx, "nstreams", vpcm->cfg.n_streams);
  vpcm->cfg.bytes_to_send = cli_u64 (ctx, "bytes", vpcm->cfg.bytes_to_send);
  if ((v = cli_get (ctx, "test-timeout")))
    vpcm->test_timeout = v->f64;
  if ((v = cli_get (ctx, "syn-timeout")))
    vpcm->syn_timeout = v->f64;
  if ((v = cli_get (ctx, "run-time")))
    vpcm->test_timeout = vpcm->cfg.run_time = v->f64;
  vpcm->cfg.echo_bytes = cli_flag (ctx, "echo-bytes");
  vpcm->cfg.fifo_size = cli_u64 (ctx, "fifo-size", vpcm->cfg.fifo_size);
  vpcm->cfg.private_segment_size =
    cli_u64 (ctx, "private-segment-size", vpcm->cfg.private_segment_size);
  vpcm->throughput = cli_u64 (ctx, "throughput", 0) / 8;
  vpcm->max_chunk_bytes = cli_u64 (ctx, "max-tx-chunk", vpcm->max_chunk_bytes);
  vpcm->prealloc_fifos = cli_flag (ctx, "preallocate-fifos");
  vpcm->cfg.fifo_pct_first_alloc =
    cli_u64 (ctx, "fifo-pct-first-alloc", vpcm->cfg.fifo_pct_first_alloc);
  vpcm->prealloc_sessions = cli_flag (ctx, "preallocate-sessions");
  vpcm->connections_per_batch = cli_u64 (ctx, "client-batch", vpcm->connections_per_batch);
  vpcm->cfg.report_interval_jitter = cli_flag (ctx, "report-jitter");
  if ((v = cli_get (ctx, "report-interval-total")))
    {
      vpcm->cfg.report_interval = v->u64;
      vpcm->cfg.report_interval_total = 1;
    }
  vpcm->cfg.report_interval = cli_u64 (ctx, "report-interval", vpcm->cfg.report_interval);
  if ((v = cli_get (ctx, "appns")))
    vpcm->appns_id = vec_dup (v->str);
  if (cli_flag (ctx, "all-scope"))
    vpcm->attach_flags |= (APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE);
  if (cli_flag (ctx, "local-scope"))
    vpcm->attach_flags |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  if (cli_flag (ctx, "global-scope"))
    vpcm->attach_flags |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  vpcm->appns_secret = cli_u64 (ctx, "secret", 0);
  vpcm->cfg.test_cfg.verbose = cli_flag (ctx, "verbose");
  vpcm->cfg.test_cfg.test_bytes = cli_flag (ctx, "test-bytes");
  vpcm->cfg.test_cfg.zero_copy = cli_flag (ctx, "zero-copy");
  vpcm->dio_tx = cli_flag (ctx, "dio-tx") || cli_flag (ctx, "dio-tx-seg");
  vpcm->dio_tx_seg = cli_u64 (ctx, "dio-tx-seg", 0);
  vpcm->cfg.tls_engine = cli_u64 (ctx, "tls-engine", vpcm->cfg.tls_engine);
  if (cli_flag (ctx, "http1"))
    vpcm->cfg.http_version = HTTP_VERSION_1;
  if (cli_flag (ctx, "http2"))
    vpcm->cfg.http_version = HTTP_VERSION_2;
  if (cli_flag (ctx, "http3"))
    vpcm->cfg.http_version = HTTP_VERSION_3;
  if (cli_flag (ctx, "connect-tcp"))
    vpcm->cfg.http_connect_proto = VP_HTTP_CONNECT_PROTO_TCP;
  if (cli_flag (ctx, "connect-udp"))
    vpcm->cfg.http_connect_proto = VP_HTTP_CONNECT_PROTO_UDP;
  vpcm->cfg.uso = cli_flag (ctx, "uso");

  if (vpcm->max_chunk_bytes > vec_len (vpcm->connect_test_data))
    {
      vp_cli ("Provided max-tx-chunk %U too big, using default %U", format_memory_size,
	      vpcm->max_chunk_bytes, format_memory_size, (uword) vec_len (vpcm->connect_test_data));
      vpcm->max_chunk_bytes = vec_len (vpcm->connect_test_data);
    }

  /* if just uri provided do 10 seconds upload test with 1 second report interval */
  use_default_mode =
    !cli_flag (ctx, "bytes") && !cli_flag (ctx, "run-time") && !cli_flag (ctx, "echo-bytes");
  if (use_default_mode)
    {
      vpcm->test_timeout = vpcm->cfg.run_time = 10.0;
      vpcm->cfg.report_interval = 1;
    }
  /* if running for given time do periodic stats by default */
  else if (vpcm->cfg.run_time && !vpcm->cfg.report_interval)
    vpcm->cfg.report_interval = 1;

  vpcm->cfg.test_cfg.num_test_sessions = vpcm->expected_sessions =
    vpcm->cfg.n_clients * vpcm->cfg.n_streams;

  if (!vpcm->cfg.uri)
    {
      vp_cli ("No uri provided. Using default: %s", default_uri);
      vpcm->cfg.uri = (char *) format (0, "%s%c", default_uri, 0);
    }

  if ((rv = parse_uri (vpcm->cfg.uri, &vpcm->cfg.sep)))
    {
      error = clib_error_return (0, "Uri parse error: %d", rv);
      goto cleanup;
    }
  vp_test_set_proto (&vpcm->cfg);
  error = vp_cli_mtls_config (ctx, &vpcm->cfg, &creds);
  if (error)
    goto cleanup;

  if (vpcm->prealloc_sessions)
    vp_client_prealloc_sessions (vpcm);

  vlib_worker_thread_barrier_sync (vm);
  error = vp_client_attach (&creds);
  vlib_worker_thread_barrier_release (vm);
  vp_cli_free_credentials (&creds);
  if (error)
    goto cleanup;

  error = vp_client_run (vm);

cleanup:
  vp_cli_free_credentials (&creds);
  vpcm->run_test = VP_CLIENT_EXITING;
  if (vpcm->test_client_attached)
    vlib_process_wait_for_event_or_clock (vm, 10e-3);

  /* Detach the application, so we can use different fifo sizes next time */
  if (vp_client_detach ())
    {
      error = clib_error_return (0, "failed: app detach");
      vp_cli ("WARNING: app detach failed...");
    }

  vp_client_cleanup (vpcm);

  if (error)
    vp_cli ("test failed");

  return error;
}

/*?
 * Client for performing network throughput measurements.
 * It can test TCP, UDP, TLS or QUIC throughput.
 * To perform test you must establish both a server and a client.
 *
 * @cliexpar
 * Example of how to measure upload speed, test duration 10 seconds and measurement interval 1
 * second (zero copy):
 * @cliexcmd{vperf client uri tcp://6.0.1.2:1234}
 ?*/
VLIB_CLI_COMMAND (vp_client_command, static) = {
  .path = "vperf client",
  .short_help = "Run a vperf client, which measures the throughput of TCP, UDP, TLS, QUIC or "
		"HTTP; with only the uri it sends for 10 seconds and reports every second",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("uri", cli_type_string,
		     .help = "proto://ip/port to connect to, default tcp://6.0.1.1/1234"),
    CLI_OPT_KEYWORD ("nclients", cli_type_u32, .min = 1, .help = "number of connections"),
    CLI_OPT_KEYWORD ("nstreams", cli_type_u32, .min = 1,
		     .help = "QUIC or HTTP streams per connection"),
    CLI_OPT_KEYWORD ("bytes", cli_type_size, .help = "bytes to send by each client"),
    CLI_OPT_KEYWORD ("run-time", cli_type_duration, .excludes = "bytes,test-timeout",
		     .help = "length of a timed run"),
    CLI_OPT_KEYWORD ("test-timeout", cli_type_duration),
    CLI_OPT_KEYWORD ("syn-timeout", cli_type_duration),
    CLI_FLAG ("echo-bytes", .help = "do not use zero copy, the server echoes the data"),
    CLI_OPT_KEYWORD ("fifo-size", cli_type_size, .max = CLIB_U32_MAX),
    CLI_OPT_KEYWORD ("private-segment-size", cli_type_size),
    CLI_OPT_KEYWORD ("throughput", cli_type_base10, .help = "target bits per second"),
    CLI_OPT_KEYWORD ("max-tx-chunk", cli_type_size, .excludes = "throughput",
		     .help = "largest chunk sent at once"),
    CLI_FLAG ("preallocate-fifos"), CLI_FLAG ("preallocate-sessions"),
    CLI_OPT_KEYWORD ("fifo-pct-first-alloc", cli_type_u32, .max = 100,
		     .help = "percent of the fifo size allocated first"),
    CLI_OPT_KEYWORD ("client-batch", cli_type_u32, .min = 1,
		     .help = "connections to rx and tx at once"),
    CLI_OPT_KEYWORD ("report-interval", cli_type_u64, .implied = "1",
		     .excludes = "report-interval-total",
		     .help = "seconds between periodic reports"),
    CLI_OPT_KEYWORD ("report-interval-total", cli_type_u64,
		     .help = "seconds between periodic reports of the totals since the start"),
    CLI_FLAG ("report-jitter", .help = "report the jitter in the periodic reports"),
    VP_CLI_APPNS_ARGS, CLI_FLAG ("verbose"),
    CLI_FLAG ("test-bytes", .help = "check the content of the received data"),
    CLI_FLAG ("zero-copy", .excludes = "test-bytes",
	      .help = "send, and receive in uni tests, without copying the data"),
    CLI_FLAG ("dio-tx", .help = "tcp only, send vlib buffers instead of writing to the fifo"),
    CLI_OPT_KEYWORD ("dio-tx-seg", cli_type_size, .max = CLIB_U32_MAX,
		     .help = "bytes per deferred tx buffer chain, whole segments, implies dio-tx"),
    CLI_OPT_KEYWORD ("tls-engine", cli_type_u32), VP_CLI_MTLS_ARGS,
    CLI_OPT_KEYWORD ("tls-hostname", cli_type_string, .requires = "mtls",
		     .help = "expected server certificate name, defaults to the URI address"),
    CLI_FLAG ("http1", .excludes = "http2,http3"), CLI_FLAG ("http2", .excludes = "http3"),
    CLI_FLAG ("http3"),
    CLI_FLAG ("connect-tcp", .help = "HTTP CONNECT of TCP", .excludes = "connect-udp"),
    CLI_FLAG ("connect-udp", .help = "HTTP CONNECT of UDP"),
    CLI_FLAG ("uso", .help = "UDP segmentation offload")),
  .handler = vp_client_command_fn,
  .is_mp_safe = 1,
};
