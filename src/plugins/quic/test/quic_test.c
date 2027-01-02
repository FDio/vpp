/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#include <quic/quic.h>
#include <vpp/app/version.h>

#define QUIC_TEST(_cond, _comment, _args...)                                                       \
  do                                                                                               \
    {                                                                                              \
      if (!(_cond))                                                                                \
	{                                                                                          \
	  vlib_cli_output (vm, "FAIL:%d: " _comment, __LINE__, ##_args);                           \
	  res = 1;                                                                                 \
	  goto done;                                                                               \
	}                                                                                          \
      vlib_cli_output (vm, "PASS:%d: " _comment, __LINE__, ##_args);                               \
    }                                                                                              \
  while (0)

typedef struct
{
  int error;
  u32 calls;
  u8 is_unidir;
} quic_test_engine_t;

typedef struct
{
  quic_worker_ctx_t *worker;
  quic_conn_tx_timer_update_fn_t update_timer;
} quic_test_tx_t;

static int
quic_test_connect_stream (void *conn, void **stream, quic_stream_data_t **stream_data, u8 is_unidir)
{
  quic_test_engine_t *engine = conn;

  engine->calls++;
  engine->is_unidir = !!is_unidir;
  *stream = 0;
  *stream_data = 0;
  return engine->error;
}

static void
quic_test_send_packets (quic_ctx_t *ctx, u8 from_conn_tx)
{
  quic_test_tx_t *tx = ctx->conn;

  tx->update_timer (tx->worker, ctx, 0, from_conn_tx);
}

static int
quic_test_tx_rearm (vlib_main_t *vm, quic_main_t *qm, quic_conn_tx_timer_update_fn_t update_timer)
{
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  quic_worker_ctx_t *worker = quic_wrk_ctx_get (qm, thread_index);
  quic_test_tx_t tx = { .worker = worker, .update_timer = update_timer };
  svm_fifo_signals_t signals = {};
  svm_fifo_t fifo = { .signals = &signals };
  transport_send_params_t sp = {};
  session_t *session = session_alloc (thread_index);
  u32 conn_index = quic_ctx_alloc (qm, thread_index);
  quic_ctx_t *ctx = pool_elt_at_index (worker->ctx_pool, conn_index);
  int res = 0;

  session->connection_index = conn_index;
  session->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  session->session_state = SESSION_STATE_READY;
  session->tx_fifo = &fifo;
  ctx->c_s_index = session->session_index;
  ctx->c_c_index = conn_index;
  ctx->c_proto = TRANSPORT_PROTO_QUIC;
  ctx->conn_state = QUIC_CONN_STATE_READY;
  ctx->conn = &tx;

  /* The session layer still owns the FIFO event during custom TX. */
  /* coverity[check_return] - test only needs the event flag set */
  svm_fifo_set_event (&fifo);
  tp_vfts[TRANSPORT_PROTO_QUIC].custom_tx (session, &sp);
  QUIC_TEST (session->flags & SESSION_F_CUSTOM_TX, "immediate TX requests another dispatch");

  session->flags &= ~SESSION_F_CUSTOM_TX;
  update_timer (worker, ctx, 0, 0);
  QUIC_TEST (!(session->flags & SESSION_F_CUSTOM_TX), "outside TX a pending event is coalesced");

done:
  session_free (session);
  quic_ctx_free (qm, ctx);
  return res;
}

static int
quic_test_crypto_acquire_accept (quic_ctx_t *ctx)
{
  return 0;
}

static void
quic_test_crypto_release (u32 crypto_context_index, u8 thread_index)
{
}

static int
quic_test_accept_cleanup (vlib_main_t *vm, quic_main_t *qm)
{
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  quic_worker_ctx_t *worker = quic_wrk_ctx_get (qm, thread_index);
  application_t *app = application_get (qm->app_index);
  u32 lctx_index, n_ctxs, n_timers;
  session_handle_t lsh, ush;
  session_t *ls, *us;
  quic_ctx_t *lctx, *ctx;
  int rv = -1, res = 0;
  u8 cleaned_up = 0;

  /* Udp listener of a quic listener */
  lctx_index = quic_ctx_alloc (qm, thread_index);
  lctx = pool_elt_at_index (worker->ctx_pool, lctx_index);
  lctx->c_c_index = lctx_index;
  lctx->c_is_ip4 = 1;
  lctx->connection_timeout = 1000;
  ls = session_alloc (0);
  ls->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_UDP, 1);
  ls->session_state = SESSION_STATE_LISTENING;
  ls->opaque = lctx_index;
  lsh = session_handle (ls);
  /* Session and context pools can grow, so later accesses use handles and indices */
  us = session_alloc (thread_index);
  us->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_UDP, 1);
  us->listener_handle = lsh;
  ush = session_handle (us);

  n_ctxs = pool_elts (worker->ctx_pool);
  n_timers = pool_elts (worker->timer_wheel.timers);
  rv = app->cb_fns.session_accept_callback (us);
  ctx = pool_elt_at_index (worker->ctx_pool, us->opaque);
  QUIC_TEST (!rv && ctx->timers[QUIC_TIMER_ACCEPT] != QUIC_TIMER_HANDLE_INVALID,
	     "accepted udp session waits for its connection");

  /* Session layer cleans up udp sessions quic did not close, e.g., on quic app detach */
  app->cb_fns.session_cleanup_callback (us, SESSION_CLEANUP_SESSION);
  cleaned_up = 1;
  QUIC_TEST (pool_elts (worker->ctx_pool) == n_ctxs, "cleanup frees the accepting context");
  QUIC_TEST (pool_elts (worker->timer_wheel.timers) == n_timers, "cleanup stops the accept timer");

done:
  /* A failed check before cleanup leaves the accepting context and its timer */
  if (!rv && !cleaned_up)
    app->cb_fns.session_cleanup_callback (session_get_from_handle (ush), SESSION_CLEANUP_SESSION);
  session_free (session_get_from_handle (ush));
  session_free (session_get_from_handle (lsh));
  quic_ctx_free (qm, pool_elt_at_index (worker->ctx_pool, lctx_index));
  return res;
}

static int
quic_test_stream_open_failure (vlib_main_t *vm, quic_main_t *qm, clib_thread_index_t thread_index)
{
  const struct
  {
    const char *name;
    int error;
    u8 no_connection;
  } cases[] = {
    { "engine stream limit", SESSION_E_MAX_STREAMS_HIT, 0 },
    { "engine error", SESSION_E_UNKNOWN, 0 },
    { "missing engine connection", SESSION_E_UNKNOWN, 1 },
  };
  quic_worker_ctx_t *worker = &qm->wrk_ctx[thread_index];
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_t *parent, stream_session = {};
  quic_test_engine_t engine = {};
  quic_ctx_t *ctx, parent_before;
  u32 parent_index, conn_index;
  u32 sessions_before = pool_elts (session_main.wrk[thread_index].sessions);
  int rv, res = 0;

  parent = session_alloc (thread_index);
  parent->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  parent->session_state = SESSION_STATE_READY;
  parent_index = quic_ctx_alloc (qm, thread_index);
  parent->connection_index = parent_index;
  ctx = pool_elt_at_index (worker->ctx_pool, parent_index);
  ctx->c_c_index = parent_index;
  ctx->c_s_index = parent->session_index;
  ctx->c_proto = TRANSPORT_PROTO_QUIC;
  ctx->conn_state = QUIC_CONN_STATE_READY;
  sep.parent_handle = session_handle (parent);
  sep.transport_proto = TRANSPORT_PROTO_QUIC;

  vlib_cli_output (vm, "QUIC stream open cleanup on thread %u", thread_index);
  for (u32 cycle = 0; cycle < 3; cycle++)
    for (u8 is_unidir = 0; is_unidir < 2; is_unidir++)
      for (u32 i = 0; i < ARRAY_LEN (cases); i++)
	{
	  ctx = pool_elt_at_index (worker->ctx_pool, parent_index);
	  ctx->conn = cases[i].no_connection ? 0 : &engine;
	  parent_before = *ctx;
	  engine.error = cases[i].error;
	  engine.calls = 0;
	  engine.is_unidir = !is_unidir;
	  sep.transport_flags = is_unidir ? TRANSPORT_CFG_F_UNIDIRECTIONAL : 0;
	  conn_index = QUIC_CTX_INVALID_INDEX;

	  rv = tp_vfts[TRANSPORT_PROTO_QUIC].connect_stream (
	    session_endpoint_to_transport_cfg (&sep), &stream_session, &conn_index);

	  QUIC_TEST (rv == cases[i].error, "%s propagates its error (cycle %u, unidir %u)",
		     cases[i].name, cycle, is_unidir);
	  QUIC_TEST (conn_index == QUIC_CTX_INVALID_INDEX, "failed open publishes no context");
	  QUIC_TEST (engine.calls == !cases[i].no_connection,
		     "engine is called only with a connection");
	  QUIC_TEST (!engine.calls || engine.is_unidir == is_unidir,
		     "stream direction reaches the engine");
	  QUIC_TEST (pool_elts (worker->ctx_pool) == 1, "failed open releases its context");
	  QUIC_TEST (pool_elts (session_main.wrk[thread_index].sessions) == sessions_before + 1,
		     "failed open leaves only the parent session");
	  ctx = pool_elt_at_index (worker->ctx_pool, parent_index);
	  QUIC_TEST (!memcmp (ctx, &parent_before, sizeof (*ctx)),
		     "failed open preserves the parent");
	}

done:
  session_free (parent);
  ctx = pool_elt_at_index (worker->ctx_pool, parent_index);
  quic_ctx_free (qm, ctx);
  if (pool_elts (session_main.wrk[thread_index].sessions) != sessions_before)
    {
      vlib_cli_output (vm, "FAIL: parent session cleanup on thread %u", thread_index);
      res = 1;
    }
  return res;
}

static void
quic_test_get_connection_stats (void *conn, quic_stats_t *stats)
{
  *stats = *(quic_stats_t *) conn;
}

static void
quic_test_capture_cli_output (uword arg, u8 *data, uword len)
{
  u8 **output = (u8 **) arg;
  vec_add (*output, data, len);
}

static int
quic_test_aggregate_stats (vlib_main_t *vm, quic_main_t *qm)
{
  quic_stats_t stats[] = {
    { .rtt_valid = 1,
      .rtt_minimum = 0.125,
      .rtt_smoothed = 0.250,
      .rtt_variance = 0.125,
      .num_loss_episodes_undone = 2 },
    { .rtt_valid = 1,
      .rtt_minimum = 0.375,
      .rtt_smoothed = 0.750,
      .rtt_variance = 0.375,
      .num_loss_episodes_undone = 3 },
    { .rtt_smoothed = 100, .rtt_variance = 50 },
  };
  quic_worker_ctx_t *worker = quic_wrk_ctx_get (qm, 0);
  u32 reserved = quic_ctx_alloc (qm, 0);
  u32 indices[ARRAY_LEN (stats)];
  unformat_input_t input;
  u8 *output = 0;
  int rv, res = 0;

  for (u32 i = 0; i < ARRAY_LEN (stats); i++)
    {
      indices[i] = quic_ctx_alloc (qm, 0);
      pool_elt_at_index (worker->ctx_pool, indices[i])->conn = &stats[i];
    }

  unformat_init_string (&input, "show quic verbose", sizeof ("show quic verbose") - 1);
  rv = vlib_cli_input (vm, &input, quic_test_capture_cli_output, (uword) &output);
  unformat_free (&input);
  vec_terminate_c_string (output);
  QUIC_TEST (!rv && strstr ((char *) output, "Min      RTT     0.250 ms") &&
	       strstr ((char *) output, "Smoothed RTT     0.500 ms") &&
	       strstr ((char *) output, "Variance on RTT  0.250 ms"),
	     "aggregate RTT preserves fractions and excludes connections without measurements");
  QUIC_TEST (strstr ((char *) output, "Loss episodes undone 5"),
	     "verbose QUIC stats sum undone loss episodes across live connections");

done:
  vec_free (output);
  for (u32 i = 0; i < ARRAY_LEN (indices); i++)
    quic_ctx_free (qm, pool_elt_at_index (worker->ctx_pool, indices[i]));
  quic_ctx_free (qm, pool_elt_at_index (worker->ctx_pool, reserved));
  return res;
}

static clib_error_t *
quic_test (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  quic_main_t *qm;
  quic_worker_ctx_t *workers = 0, *saved_workers;
  session_worker_t *session_workers = 0, *saved_session_workers;
  quic_engine_vft_t *engines = 0, *saved_engines, **engine_vfts;
  quic_conn_tx_timer_update_fn_t update_timer;
  const u32 n_threads = 2;
  u8 test_stream = 0, test_tx = 0, test_accept = 0, test_stats = 0;
  int res = 0;

  if (unformat (input, "all"))
    test_stream = test_tx = test_accept = test_stats = 1;
  else if (unformat (input, "stream-open-failure"))
    test_stream = 1;
  else if (unformat (input, "tx-rearm"))
    test_tx = 1;
  else if (unformat (input, "accept-cleanup"))
    test_accept = 1;
  else if (unformat (input, "stats"))
    test_stats = 1;
  if ((!test_stream && !test_tx && !test_accept && !test_stats) ||
      unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (
      0, "expected stream-open-failure, tx-rearm, accept-cleanup, stats or all");
  QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO ("quic_plugin.so", quic_main, qm);
  QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO ("quic_plugin.so", quic_engine_vfts, engine_vfts);
  QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO ("quic_plugin.so", quic_conn_tx_timer_update, update_timer);

  /* The CLI holds the worker barrier and never yields while the private
   * session/context pools and mock engine replace the runtime tables. The
   * synthetic thread indices exercise pool ownership without real workers. */
  saved_workers = qm->wrk_ctx;
  saved_session_workers = session_main.wrk;
  saved_engines = *engine_vfts;
  vec_validate_aligned (workers, clib_max (n_threads - 1, vlib_get_thread_main ()->n_threads),
			CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (session_workers, n_threads - 1, CLIB_CACHE_LINE_BYTES);
  /* Keep spare elements above the safe-reallocation threshold so no realloc
   * RPC can be queued for a pool that is freed when the fixture is destroyed. */
  for (u32 i = 0; i < n_threads; i++)
    {
      pool_alloc_aligned (workers[i].ctx_pool, 2 * POOL_REALLOC_SAFE_ELT_THRESH,
			  CLIB_CACHE_LINE_BYTES);
      pool_alloc_aligned (session_workers[i].sessions, 2 * POOL_REALLOC_SAFE_ELT_THRESH,
			  CLIB_CACHE_LINE_BYTES);
    }
  vec_validate (engines, qm->engine_type);
  engines[qm->engine_type].connect_stream = quic_test_connect_stream;
  engines[qm->engine_type].send_packets = quic_test_send_packets;
  engines[qm->engine_type].crypto_context_acquire_accept = quic_test_crypto_acquire_accept;
  engines[qm->engine_type].crypto_context_release = quic_test_crypto_release;
  engines[qm->engine_type].connection_get_stats = quic_test_get_connection_stats;
  *engine_vfts = engines;

  /* Udp accepts start timers, so they run on the runtime pools and timer wheels */
  if (test_accept)
    res = quic_test_accept_cleanup (vm, qm);

  qm->wrk_ctx = workers;
  session_main.wrk = session_workers;

  if (!res && test_stream)
    for (u32 thread_index = 0; thread_index < n_threads; thread_index++)
      if ((res = quic_test_stream_open_failure (vm, qm, thread_index)))
	break;
  if (!res && test_tx)
    res = quic_test_tx_rearm (vm, qm, update_timer);
  if (!res && test_stats)
    res = quic_test_aggregate_stats (vm, qm);

  qm->wrk_ctx = saved_workers;
  session_main.wrk = saved_session_workers;
  *engine_vfts = saved_engines;
  /* Also release contexts leaked by a failing implementation, so the test can
   * be rerun without leaving synthetic state in the running instance. */
  for (u32 i = 0; i < n_threads; i++)
    {
      pool_free (workers[i].ctx_pool);
      pool_free (session_workers[i].sessions);
    }
  vec_free (workers);
  vec_free (session_workers);
  vec_free (engines);

  if (res)
    return clib_error_return (0, "QUIC unit test failed");
  vlib_cli_output (vm, "SUCCESS");
  return 0;
}

VLIB_CLI_COMMAND (quic_test_command, static) = {
  .path = "test quic",
  .short_help = "test quic [stream-open-failure|tx-rearm|accept-cleanup|stats|all]",
  .function = quic_test,
  .is_mp_safe = 0,
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "QUIC - Unit Test",
  .load_after = "quic_plugin.so",
  .default_disabled = 1,
};
