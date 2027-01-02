/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <quic/quic.h>
#include <quic/quic_eng_inline.h>
#include <quic/quic_timer.h>
#include <vnet/session/application.h>

#define QUIC_MAX_CWND_PACKETS (((1U << 15) / 4) * (4 + 16) / QUIC_MAX_PACKET_SIZE)

static const char *quic_conn_state_names[] = {
#define _(sym) [QUIC_CONN_STATE_##sym] = #sym,
  foreach_quic_conn_state
#undef _
};

static u8 *
format_quic_ctx_state (u8 *s, va_list *args)
{
  quic_ctx_t *ctx;
  session_t *as;

  ctx = va_arg (*args, quic_ctx_t *);
  as = session_get (ctx->c_s_index, ctx->c_thread_index);
  if (as->session_state == SESSION_STATE_LISTENING)
    s = format (s, "%s", "LISTEN");
  else
    {
      if (as->session_state == SESSION_STATE_READY)
	s = format (s, "%s", "ESTABLISHED");
      else if (as->session_state == SESSION_STATE_ACCEPTING)
	s = format (s, "%s", "ACCEPTING");
      else if (as->session_state == SESSION_STATE_CONNECTING)
	s = format (s, "%s", "CONNECTING");
      else if (as->session_state >= SESSION_STATE_TRANSPORT_CLOSED)
	s = format (s, "%s", "CLOSED");
      else if (as->session_state >= SESSION_STATE_TRANSPORT_CLOSING)
	s = format (s, "%s", "CLOSING");
      else
	s = format (s, "UNHANDLED %u", as->session_state);
    }

  return s;
}

static u8 *
format_quic_connection_id (u8 *s, va_list *args)
{
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);
  u32 udp_si, udp_ti;

  session_parse_handle (ctx->udp_session_handle, &udp_si, &udp_ti);
  s = format (s, "[%d:%d][Q] conn %u app_wrk %u ts %d:%d", ctx->c_thread_index,
	      ctx->c_s_index, ctx->c_c_index, ctx->parent_app_wrk_id, udp_ti,
	      udp_si);
  return s;
}

static u8 *
format_quic_ctx_connection_detail (u8 *s, quic_ctx_t *ctx)
{
  u8 accept_active = ctx->timers[QUIC_TIMER_ACCEPT] != QUIC_TIMER_HANDLE_INVALID;
  u8 tx_active = ctx->timers[QUIC_TIMER_TX] != QUIC_TIMER_HANDLE_INVALID;
  u32 state = ctx->conn_state;

  s = format (s, "\n vpp-state %s\n",
	      state < ARRAY_LEN (quic_conn_state_names) ? quic_conn_state_names[state] : "unknown");
  s = format (s, " timers: ACCEPT %s TX %s\n", accept_active ? "active" : "inactive",
	      tx_active ? "active" : "inactive");
  return format (s, "%U", quic_eng_format_connection_stats, ctx);
}

static u8 *
format_quic_ctx_connection (u8 *s, va_list *args)
{
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_quic_connection_id, ctx);
      if (fmt.level)
	{
	  s = format (s, "%-" SESSION_CLI_STATE_LEN "U", format_quic_ctx_state, ctx);
	  if (fmt.level > 1)
	    s = format_quic_ctx_connection_detail (s, ctx);
	}
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_quic_connection_id, ctx);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%U", format_quic_ctx_state, ctx);
    }
  if (fmt.transport_detail)
    s = format_quic_ctx_connection_detail (s, ctx);

  return s;
}

static u8 *
format_quic_stream_id (u8 *s, va_list *args)
{
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);
  s =
    format (s, "[%d:%d][Q] stream %u stream-id 0x%lx conn %u",
	    ctx->c_thread_index, ctx->c_s_index, ctx->c_c_index,
	    quic_eng_stream_get_stream_id (ctx), ctx->quic_connection_ctx_id);
  return s;
}

static u8 *
format_quic_ctx_stream (u8 *s, va_list *args)
{
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_quic_stream_id, ctx);
      if (fmt.level)
	{
	  s = format (s, "%-" SESSION_CLI_STATE_LEN "U", format_quic_ctx_state, ctx);
	  if (fmt.level > 1)
	    s = format (s, "\n%U", quic_eng_format_stream_stats, ctx);
	}
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_quic_stream_id, ctx);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%U", format_quic_ctx_state, ctx);
    }
  if (fmt.transport_detail)
    s = format (s, "\n%U", quic_eng_format_stream_stats, ctx);

  return s;
}

static u8 *
format_quic_ctx_listener (u8 *s, va_list *args)
{
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);
  app_listener_t *al;
  session_t *lts;

  al = app_listener_get_w_handle (ctx->udp_session_handle);
  lts = app_listener_get_session (al);
  s = format (s, "[%d:%d][Q] app_wrk %u ts %d:%d", ctx->c_thread_index,
	      ctx->c_s_index, ctx->parent_app_wrk_id, lts->thread_index,
	      lts->session_index);
  return s;
}

static u8 *
format_quic_ho_conn_id (u8 *s, va_list *args)
{
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);

  s = format (s, "[%d:%d][Q] half-open app_wrk %u ts %d:%d",
	      ctx->c_thread_index, ctx->c_s_index, ctx->parent_app_wrk_id,
	      session_thread_from_handle (ctx->udp_session_handle),
	      session_index_from_handle (ctx->udp_session_handle));
  return s;
}

u8 *
format_quic_connection (u8 *s, va_list *args)
{
  u32 qc_index = va_arg (*args, u32);
  clib_thread_index_t thread_index = va_arg (*args, u32);
  u32 verbose = va_arg (*args, u32);
  quic_ctx_t *ctx = quic_ctx_get (qc_index, thread_index);

  if (quic_ctx_is_stream (ctx))
    s = format (s, "%U", format_quic_ctx_stream, ctx, verbose);
  else
    s = format (s, "%U", format_quic_ctx_connection, ctx, verbose);
  return s;
}

u8 *
format_quic_half_open (u8 *s, va_list *args)
{
  u32 qc_index = va_arg (*args, u32);
  clib_thread_index_t thread_index = va_arg (*args, u32);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };
  quic_ctx_t *ctx = quic_ctx_get (qc_index, thread_index);
  u8 tx_active = ctx->timers[QUIC_TIMER_TX] != QUIC_TIMER_HANDLE_INVALID;

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_quic_ho_conn_id, ctx);
      if (fmt.level)
	s = format (s, "%-" SESSION_CLI_STATE_LEN "U", format_quic_ctx_state, ctx);
      if (fmt.level > 1)
	s = format (s, "\n timers: TX %s\n", tx_active ? "active" : "inactive");
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_quic_ho_conn_id, ctx);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%U", format_quic_ctx_state, ctx);
    }
  if (fmt.transport_detail)
    s = format (s, "\n timers: TX %s\n", tx_active ? "active" : "inactive");
  return s;
}

u8 *
format_quic_listener_alpn_protos (u8 *s, va_list *args)
{
  quic_ctx_t *ctx = va_arg (*args, quic_ctx_t *);

  if (ctx->alpn_protos[0] == TLS_ALPN_PROTO_NONE)
    return s;

  s = format (s, " alpn-protos: %U", format_tls_alpn_proto, ctx->alpn_protos[0]);
  if (ctx->alpn_protos[1])
    s = format (s, " %U", format_tls_alpn_proto, ctx->alpn_protos[1]);
  if (ctx->alpn_protos[2])
    s = format (s, " %U", format_tls_alpn_proto, ctx->alpn_protos[2]);
  if (ctx->alpn_protos[3])
    s = format (s, " %U", format_tls_alpn_proto, ctx->alpn_protos[3]);
  s = format (s, "\n");
  return s;
}

u8 *
format_quic_listener (u8 *s, va_list *args)
{
  u32 tci = va_arg (*args, u32);
  clib_thread_index_t thread_index = va_arg (*args, u32);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };
  quic_ctx_t *ctx = quic_ctx_get (tci, thread_index);

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_quic_ctx_listener, ctx);
      if (fmt.level)
	{
	  s = format (s, "%-" SESSION_CLI_STATE_LEN "U", format_quic_ctx_state, ctx);
	  if (fmt.level > 1)
	    s = format (s, "\n%U", format_quic_listener_alpn_protos, ctx);
	}
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_quic_ctx_listener, ctx);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%U", format_quic_ctx_state, ctx);
    }
  if (fmt.transport_detail)
    s = format (s, "\n%U", format_quic_listener_alpn_protos, ctx);
  return s;
}

static clib_error_t *
quic_list_crypto_context_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  quic_main_t *qm = &quic_main;

  session_cli_return_if_not_enabled ();
  if (qm->engine_type == QUIC_ENGINE_NONE)
    {
      vlib_cli_output (vm, "No QUIC engine plugin enabled");
      return 0;
    }
  if (qm->engine_is_initialized[qm->engine_type] == 0)
    {
      vlib_cli_output (vm, "quic engine %s not initialized",
		       quic_engine_type_str (qm->engine_type));
      return 0;
    }

  quic_eng_crypto_context_list (vm);
  return 0;
}

static clib_error_t *
quic_set_max_packets_per_key_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *packets;

  cli_foreach (packets, ctx, "packets") quic_main.max_packets_per_key = packets->u64;

  return 0;
}

static clib_error_t *
quic_set_cc_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *algorithm;

  cli_foreach (algorithm, ctx, "algorithm") quic_main.default_quic_cc = algorithm->index;

  return 0;
}

static clib_error_t *
quic_validate_cwnd_packets (u32 packets)
{
  if (packets > QUIC_MAX_CWND_PACKETS)
    return clib_error_return (0, "congestion window must not exceed %u packets",
			      QUIC_MAX_CWND_PACKETS);

  return 0;
}

static clib_error_t *
quic_set_initial_cwnd_packets_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  quic_main_t *qm = &quic_main;
  u32 packets = cli_u64 (ctx, "packets", 0);

  if (qm->engine_is_initialized[qm->engine_type])
    {
      quic_engine_vft_t *vft = &quic_engine_vfts[qm->engine_type];
      if (!vft->set_initial_cwnd_packets)
	return clib_error_return (0, "QUIC engine %s does not support setting the initial window",
				  quic_engine_type_str (qm->engine_type));
      vft->set_initial_cwnd_packets (packets);
    }

  qm->initial_cwnd_packets = packets;
  vlib_cli_output (vm, "QUIC initial cwnd packets for new connections: %u (0 = engine default)",
		   packets);
  return 0;
}

static clib_error_t *
quic_plugin_crypto_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  quic_main_t *qm = &quic_main;
  cli_value_t *crypto_api;

  cli_foreach (crypto_api, ctx, "api")
  {
    if (crypto_api->index == CRYPTO_ENGINE_VPP)
      {
	if (!qm->enable_vnet_crypto)
	  return clib_error_return (0, "vnet crypto was not enabled");
	qm->default_crypto_engine = CRYPTO_ENGINE_VPP;
      }
    else
      {
	qm->default_crypto_engine =
	  (qm->engine_type == QUIC_ENGINE_QUICLY) ?
	    CRYPTO_ENGINE_PICOTLS :
	    ((qm->engine_type == QUIC_ENGINE_OPENSSL) ? CRYPTO_ENGINE_OPENSSL : CRYPTO_ENGINE_NONE);
	if (qm->default_crypto_engine == CRYPTO_ENGINE_NONE)
	  return clib_error_return (0, "No quic engine available");
      }
  }
  return 0;
}

static clib_error_t *
quic_plugin_set_fifo_size_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *size;

  cli_foreach (size, ctx, "size")
  {
    quic_main.udp_fifo_size = size->u64;
    quic_update_fifo_size ();
  }

  return 0;
}

static void
quic_stats_sum (quic_worker_stats_t *total, const quic_worker_stats_t *stats)
{
  for (u32 i = 0; i < QUIC_N_STATS; i++)
    total->counters[i] += stats->counters[i];
  total->n_connections += stats->n_connections;
  total->n_streams += stats->n_streams;
}

static void
quic_show_stat (vlib_main_t *vm, const char *label, quic_stat_t stat,
		const quic_worker_stats_t *total, const quic_worker_stats_t *thread)
{
  if (thread)
    vlib_cli_output (vm, "%-41s %15lu %15lu", label, total->counters[stat], thread->counters[stat]);
  else
    vlib_cli_output (vm, "%-41s %15lu", label, total->counters[stat]);
}

static clib_error_t *
quic_show_stats (vlib_main_t *vm, cli_ctx_t *ctx)
{
  quic_worker_stats_t *snapshot = 0, *stats, total = {};
  const quic_worker_stats_t *thread = 0;
  cli_value_t *selection = cli_get (ctx, "thread");
  u32 n_threads = vec_len (quic_main.wrk_ctx);
  u32 thread_id = selection ? selection->u64 : 0;

  if (!n_threads)
    {
      vlib_cli_output (vm, "QUIC is not initialized");
      return 0;
    }
  if (selection && thread_id >= n_threads)
    return clib_error_return (0, "invalid QUIC thread %u (expected 0 to %u)", thread_id,
			      n_threads - 1);

  vec_validate (snapshot, n_threads - 1);
  vlib_worker_thread_barrier_sync (vm);
  for (u32 i = 0; i < n_threads; i++)
    snapshot[i] = quic_main.wrk_ctx[i].stats;
  vlib_worker_thread_barrier_release (vm);

  vec_foreach (stats, snapshot)
    quic_stats_sum (&total, stats);

  if (selection)
    {
      u8 *name = format (0, "Thread %u", thread_id);
      thread = &snapshot[thread_id];
      vlib_cli_output (vm, "%-41s %15s %15v", "Counter", "Total", name);
      vec_free (name);
    }
  else
    vlib_cli_output (vm, "%-41s %15s", "Counter", "Total");

#define QUIC_STATS_GROUP(label) vlib_cli_output (vm, "\n%s", label);
#define QUIC_STAT(name, label)	quic_show_stat (vm, label, QUIC_STAT_##name, &total, thread);
  foreach_quic_stat (QUIC_STATS_GROUP, QUIC_STAT);
#undef QUIC_STAT
#undef QUIC_STATS_GROUP

  vlib_cli_output (vm, "\nLive engine objects");
  vlib_cli_output (vm, "%-41s %15ld", "Connections", total.n_connections);
  vlib_cli_output (vm, "%-41s %15ld", "Streams", total.n_streams);

  vec_free (snapshot);
  return 0;
}

static clib_error_t *
quic_clear_stats (vlib_main_t *vm, cli_ctx_t *ctx)
{
  quic_worker_ctx_t *worker;

  vec_foreach (worker, quic_main.wrk_ctx)
    clib_memset (worker->stats.counters, 0, sizeof (worker->stats.counters));

  return 0;
}

static void
quic_show_context_details (vlib_main_t *vm, quic_stats_t *agg_stats, u32 *nconn, u32 *nstream,
			   u32 *n_rtt_connections)
{
  u32 num_workers = vlib_num_workers ();
  quic_ctx_t *ctx = NULL;
  quic_stats_t st;
  u32 i;

  clib_memset (agg_stats, 0, sizeof (*agg_stats));
  *nconn = *nstream = *n_rtt_connections = 0;
  vlib_cli_output (vm, "---- VPP Context Details ----");
  for (i = 0; i < num_workers + 1; i++)
    {
      u32 states[ARRAY_LEN (quic_conn_state_names)] = {};
      u32 active_timers[QUIC_N_TIMERS] = {};
      u32 connections = 0, streams = 0, listeners = 0, reserved = 0;
      u32 without_engine = 0, unknown_state = 0, state;
      tw_timer_quic_twslov_t *timer;

      pool_foreach (ctx, quic_main.wrk_ctx[i].ctx_pool)
	{
	  /* Index zero is reserved when the per-thread pool is initialized. */
	  if (ctx == quic_main.wrk_ctx[i].ctx_pool)
	    {
	      reserved++;
	      continue;
	    }
	  if (quic_ctx_is_listener (ctx))
	    {
	      listeners++;
	      continue;
	    }
	  if (quic_ctx_is_stream (ctx))
	    {
	      streams++;
	      (*nstream)++;
	      continue;
	    }

	  connections++;
	  if (ctx->conn_state < ARRAY_LEN (states))
	    states[ctx->conn_state]++;
	  else
	    unknown_state++;
	  if (!ctx->conn)
	    {
	      without_engine++;
	      continue;
	    }

	  quic_eng_connection_get_stats (ctx->conn, &st);
	  if (st.rtt_valid)
	    {
	      agg_stats->rtt_smoothed += st.rtt_smoothed;
	      agg_stats->rtt_minimum += st.rtt_minimum;
	      agg_stats->rtt_variance += st.rtt_variance;
	      (*n_rtt_connections)++;
	    }
	  agg_stats->num_packets_received += st.num_packets_received;
	  agg_stats->num_packets_sent += st.num_packets_sent;
	  agg_stats->num_packets_lost += st.num_packets_lost;
	  agg_stats->num_loss_episodes_undone += st.num_loss_episodes_undone;
	  agg_stats->num_packets_ack_received += st.num_packets_ack_received;
	  agg_stats->num_bytes_received += st.num_bytes_received;
	  agg_stats->num_bytes_sent += st.num_bytes_sent;
	  (*nconn)++;
	}
      pool_foreach (timer, quic_main.wrk_ctx[i].timer_wheel.timers)
	{
	  /* Permanent wheel list heads have no user handle. */
	  if (timer->user_handle == ~0)
	    continue;
	  u32 timer_id = timer->user_handle >> (32 - QUIC_LOG2_TW_TIMERS_PER_OBJECT);
	  if (timer_id < QUIC_N_TIMERS)
	    active_timers[timer_id]++;
	}
      vlib_cli_output (vm, "Thread %u: connections %u streams %u listeners %u reserved %u", i,
		       connections, streams, listeners, reserved);
      vlib_cli_output (vm, "  connections without engine: %u", without_engine);
      vlib_cli_output (vm, "  active timers: ACCEPT %u TX %u", active_timers[QUIC_TIMER_ACCEPT],
		       active_timers[QUIC_TIMER_TX]);
      for (state = 0; state < ARRAY_LEN (states); state++)
	if (states[state])
	  vlib_cli_output (vm, "  conn state %s: %u", quic_conn_state_names[state], states[state]);
      if (unknown_state)
	vlib_cli_output (vm, "  conn state UNKNOWN: %u", unknown_state);
    }
}

static void
quic_show_aggregated_stats (vlib_main_t *vm, u8 verbose)
{
  const char *engine = quic_engine_type_str (quic_main.engine_type);
  quic_worker_ctx_t *worker;
  quic_worker_stats_t total = {};
  quic_stats_t agg_stats;
  u32 nconn = 0, nstream = 0, n_rtt_connections = 0;

  vec_foreach (worker, quic_main.wrk_ctx)
    quic_stats_sum (&total, &worker->stats);

  vlib_cli_output (vm, "------- Engine Objects ------");
  vlib_cli_output (vm, "%s connections: %ld", engine, total.n_connections);
  vlib_cli_output (vm, "%s streams:     %ld", engine, total.n_streams);

  if (verbose)
    quic_show_context_details (vm, &agg_stats, &nconn, &nstream, &n_rtt_connections);

  vlib_cli_output (vm, "-------- Connections --------");
  if (verbose)
    vlib_cli_output (vm, "Current:         %u", nconn);
  vlib_cli_output (vm, "Accepted:        %lu", total.counters[QUIC_STAT_ACCEPTED_CONNECTION]);
  vlib_cli_output (vm, "Opened:          %lu", total.counters[QUIC_STAT_OPENED_CONNECTION]);
  vlib_cli_output (vm, "Closed:          %lu", total.counters[QUIC_STAT_CLOSED_CONNECTION]);
  vlib_cli_output (vm, "---------- Streams ----------");
  if (verbose)
    vlib_cli_output (vm, "Current:         %u", nstream);
  vlib_cli_output (vm, "Accepted:        %lu", total.counters[QUIC_STAT_ACCEPTED_STREAM]);
  vlib_cli_output (vm, "Opened:          %lu", total.counters[QUIC_STAT_OPENED_STREAM]);
  vlib_cli_output (vm, "Closed:          %lu", total.counters[QUIC_STAT_CLOSED_STREAM]);
  vlib_cli_output (vm, "---------- Packets ----------");
  vlib_cli_output (vm, "RX decoded QUIC packets:   %lu", total.counters[QUIC_STAT_RX_PACKETS]);
  vlib_cli_output (vm, "TX UDP datagrams enqueued: %lu", total.counters[QUIC_STAT_TX_DGRAMS]);
  if (!verbose)
    return;

  vlib_cli_output (vm, "----------- Stats -----------");
  if (n_rtt_connections)
    {
      vlib_cli_output (vm, "Min      RTT     %.3f ms", agg_stats.rtt_minimum / n_rtt_connections);
      vlib_cli_output (vm, "Smoothed RTT     %.3f ms", agg_stats.rtt_smoothed / n_rtt_connections);
      vlib_cli_output (vm, "Variance on RTT  %.3f ms", agg_stats.rtt_variance / n_rtt_connections);
    }
  else
    vlib_cli_output (vm, "Min      RTT     n/a\nSmoothed RTT     n/a\nVariance on RTT  n/a");
  vlib_cli_output (vm, "Packets Received %lu", agg_stats.num_packets_received);
  vlib_cli_output (vm, "Packets Sent     %lu", agg_stats.num_packets_sent);
  vlib_cli_output (vm, "Packets Lost     %lu", agg_stats.num_packets_lost);
  vlib_cli_output (vm, "Loss episodes undone %lu", agg_stats.num_loss_episodes_undone);
  vlib_cli_output (vm, "Packets Acks     %lu",
		   agg_stats.num_packets_ack_received);
  vlib_cli_output (vm, "RX bytes         %lu", agg_stats.num_bytes_received);
  vlib_cli_output (vm, "TX bytes         %lu", agg_stats.num_bytes_sent);
}

static clib_error_t *
quic_show_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  quic_main_t *qm = &quic_main;
  u32 num_threads, i;
  vlib_thread_main_t *vtm = vlib_get_thread_main ();
  quic_worker_ctx_t *wrk;
  u8 verbose = cli_flag (ctx, "verbose");

  session_cli_return_if_not_enabled ();
  if (qm->engine_type == QUIC_ENGINE_NONE)
    {
      vlib_cli_output (vm, "No QUIC engine plugin enabled");
      return 0;
    }
  if (qm->engine_is_initialized[qm->engine_type] == 0)
    {
      vlib_cli_output (vm, "quic engine %s not initialized",
		       quic_engine_type_str (qm->engine_type));
      return 0;
    }

  vlib_cli_output (vm, "------- Configuration -------");
  vlib_cli_output (vm, "quic engine: %s",
		   quic_engine_type_str (qm->engine_type));
  vlib_cli_output (vm, "default crypto engine: %s",
		   qm->default_crypto_engine == CRYPTO_ENGINE_PICOTLS ?
		     "picotls" :
		     (qm->default_crypto_engine == CRYPTO_ENGINE_VPP ? "vpp" : "none"));
  vlib_cli_output (vm, "default connection timeout: %u", qm->connection_timeout);
  vlib_cli_output (vm, "default cc algo: %s",
		   qm->default_quic_cc == QUIC_CC_CUBIC ? "cubic" : "reno");
  vlib_cli_output (vm, "initial cwnd packets: %u (0 = engine default)", qm->initial_cwnd_packets);
  vlib_cli_output (vm, "jumpstart cwnd packets: %u (0 = disabled)", qm->jumpstart_cwnd_packets);
  vlib_cli_output (vm, "udp fifo size: %U", format_memory_size, (uword) qm->udp_fifo_size);
  vlib_cli_output (vm, "first segment size: %U", format_memory_size, qm->first_seg_size);
  vlib_cli_output (vm, "add segment size: %U", format_memory_size, qm->add_seg_size);
  vlib_cli_output (vm, "fifo prealloc: %u", qm->udp_fifo_prealloc);
  vlib_cli_output (vm, "max packets per key: %U", format_memory_size, qm->max_packets_per_key);
  vlib_cli_output (vm, "tx-pacing: %s", qm->enable_tx_pacing ? "enabled" : "disabled");
  vlib_cli_output (vm, "respect-app-limited: %s", qm->respect_app_limited ? "enabled" : "disabled");

  num_threads = 1 /* main thread */ + vtm->n_threads;

  vlib_cli_output (vm, "----- VPP Context Pools -----");
  for (i = 0; i < num_threads; i++)
    {
      wrk = quic_wrk_ctx_get (qm, i);
      vlib_cli_output (vm, "Thread %u: ctx pool %wu/%u", i, pool_elts (wrk->ctx_pool),
		       pool_len (wrk->ctx_pool));
    }

  quic_show_aggregated_stats (vm, verbose);
  return 0;
}

VLIB_CLI_COMMAND (quic_plugin_crypto_command, static) = {
  .path = "quic set crypto api",
  .short_help = "Set the default QUIC crypto API",
  .args = CLI_ARGS (CLI_ENUM ("api", CLI_F_OPTIONAL | CLI_F_REPEAT,
			      { "engine-lib", "use the QUIC engine's crypto library",
				CRYPTO_ENGINE_NONE },
			      { "vpp", "use VPP crypto", CRYPTO_ENGINE_VPP })),
  .handler = quic_plugin_crypto_command_fn,
};
VLIB_CLI_COMMAND (quic_plugin_set_fifo_size_command, static) = {
  .path = "quic set fifo-size",
  .short_help = "Set the QUIC UDP FIFO size",
  .args = CLI_ARGS (CLI_VALUE ("size", cli_type_size, .flags = CLI_F_OPTIONAL | CLI_F_REPEAT,
			       .max = CLIB_U32_MAX, .help = "FIFO size in bytes (default 512K)")),
  .handler = quic_plugin_set_fifo_size_command_fn,
};
VLIB_CLI_COMMAND (quic_show_ctx_command, static) = {
  .path = "show quic",
  .short_help = "Show QUIC configuration and context counts",
  .args = CLI_ARGS (CLI_FLAG ("verbose", .flags = CLI_F_REPEAT,
			      .help = "include live connection, stream, and timer details")),
  .handler = quic_show_command_fn,
};
VLIB_CLI_COMMAND (quic_show_stats_command, static) = {
  .path = "show quic stats",
  .short_help = "Show QUIC statistics",
  .args = CLI_ARGS (CLI_OPT_KEYWORD (
    "thread", cli_type_u32, .help = "show counters for this VPP thread beside the totals")),
  .handler = quic_show_stats,
  .is_mp_safe = 1,
};
VLIB_CLI_COMMAND (quic_clear_stats_command, static) = {
  .path = "clear quic stats",
  .short_help = "Clear cumulative QUIC statistics",
  .handler = quic_clear_stats,
};
VLIB_CLI_COMMAND (quic_list_crypto_context_command, static) = {
  .path = "show quic crypto context",
  .short_help = "Show shared QUIC TLS contexts",
  .handler = quic_list_crypto_context_command_fn,
};
VLIB_CLI_COMMAND (quic_set_max_packets_per_key, static) = {
  .path = "set quic max_packets_per_key",
  .short_help = "Set the QUIC packet limit per key",
  .args = CLI_ARGS (CLI_VALUE ("packets", cli_type_size, .flags = CLI_F_OPTIONAL | CLI_F_REPEAT,
			       .help = "maximum packets per key (default 16777216)")),
  .handler = quic_set_max_packets_per_key_fn,
};
VLIB_CLI_COMMAND (quic_set_cc, static) = {
  .path = "set quic cc",
  .short_help = "Set the default QUIC congestion control algorithm",
  .args = CLI_ARGS (CLI_ENUM ("algorithm", CLI_F_OPTIONAL | CLI_F_REPEAT,
			      { "reno", "use Reno congestion control", QUIC_CC_RENO },
			      { "cubic", "use CUBIC congestion control", QUIC_CC_CUBIC })),
  .handler = quic_set_cc_fn,
};
VLIB_CLI_COMMAND (quic_set_initial_cwnd_packets, static) = {
  .path = "set quic initial-cwnd-packets",
  .short_help = "Set the initial QUIC congestion window for new connections",
  .args = CLI_ARGS (CLI_VALUE ("packets", cli_type_u32, .max = QUIC_MAX_CWND_PACKETS,
			       .help = "initial window in packets (0 = engine default)")),
  .handler = quic_set_initial_cwnd_packets_fn,
};

static clib_error_t *
quic_config_fn (vlib_main_t *vm, unformat_input_t *input)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  quic_main_t *qm = &quic_main;
  clib_error_t *error = 0;
  uword tmp;
  u32 i;

  qm->udp_fifo_size = QUIC_DEFAULT_FIFO_SIZE;
  qm->udp_fifo_prealloc = 0;
  qm->connection_timeout = QUIC_DEFAULT_CONN_TIMEOUT;
  qm->enable_tx_pacing = 1;
  qm->respect_app_limited = 0;
  qm->first_seg_size = 32 << 20;
  qm->add_seg_size = 256 << 20;

  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "fifo-size %U", unformat_memory_size, &tmp))
	{
	  if (tmp >= 0x100000000ULL)
	    {
	      error = clib_error_return (
		0, "fifo-size %llu (0x%llx) too large", tmp, tmp);
	      goto done;
	    }
	  qm->udp_fifo_size = tmp;
	}
      else if (unformat (line_input, "first-segment-size %U", unformat_memory_size,
			 &qm->first_seg_size))
	;
      else if (unformat (line_input, "add-segment-size %U", unformat_memory_size,
			 &qm->add_seg_size))
	;
      else if (unformat (line_input, "conn-timeout %u", &i))
	qm->connection_timeout = i;
      else if (unformat (line_input, "fifo-prealloc %u", &i))
	qm->udp_fifo_prealloc = i;
      else if (unformat (line_input, "no-tx-pacing"))
	qm->enable_tx_pacing = 0;
      else if (unformat (line_input, "respect-app-limited"))
	qm->respect_app_limited = 1;
      else if (unformat (line_input, "initial-cwnd-packets %u", &i))
	{
	  if ((error = quic_validate_cwnd_packets (i)))
	    goto done;
	  qm->initial_cwnd_packets = i;
	}
      else if (unformat (line_input, "jumpstart-cwnd-packets %u", &i))
	{
	  if ((error = quic_validate_cwnd_packets (i)))
	    goto done;
	  qm->jumpstart_cwnd_packets = i;
	}
      else if (unformat (line_input, "enable-vnet-crypto"))
	qm->enable_vnet_crypto = 1;
      /* TODO: add cli selection of quic_eng_<types> */
      else
	{
	  error = clib_error_return (0, "unknown input '%U'",
				     format_unformat_error, line_input);
	  goto done;
	}
    }
done:
  unformat_free (line_input);
  return error;
}

VLIB_EARLY_CONFIG_FUNCTION (quic_config_fn, "quic");
