/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#include <http/http_private.h>
#include <vnet/session/application_eventing.h>

u8 *
format_http_req_state (u8 *s, va_list *va)
{
  http_req_state_t state = va_arg (*va, int);
  u8 *t = 0;

  switch (state)
    {
#define _(n, s, str)                                                                               \
  case HTTP_REQ_STATE_##s:                                                                         \
    t = (u8 *) (str);                                                                              \
    break;
      foreach_http_req_state
#undef _
	default : return format (s, "unknown");
    }
  return format (s, "%s", t);
}

u8 *
format_http_conn_state (u8 *s, va_list *args)
{
  http_ctx_t *hc = va_arg (*args, http_ctx_t *);
  u8 *t = 0;

  switch (hc->state)
    {
#define _(s, str)                                                                                  \
  case HTTP_CONN_STATE_##s:                                                                        \
    t = (u8 *) (str);                                                                              \
    break;
      foreach_http_conn_state
#undef _
	default : return format (s, "unknown");
    }
  return format (s, "%s", t);
}

static u8 *
format_http_flags (u8 *s, u32 flags, const char *const *names, u32 n_flags)
{
  const char *separator = "";

  for (u32 i = 0; i < n_flags; i++)
    if (flags & (1u << i))
      {
	s = format (s, "%s%s", separator, names[i]);
	separator = " | ";
      }
  return s;
}

static const char *const http_conn_flags_str[] = {
#define _(sym, str) str,
  foreach_http_conn_flags
#undef _
};

u8 *
format_http_conn_flags (u8 *s, va_list *args)
{
  http_ctx_t *hc = va_arg (*args, http_ctx_t *);

  return format_http_flags (s, hc->flags, http_conn_flags_str, HTTP_CONN_N_F_BITS);
}

static const char *const http_req_flags_str[] = {
#define _(sym, str) str,
  foreach_http_req_flags
#undef _
};

u8 *
format_http_req_flags (u8 *s, va_list *args)
{
  http_ctx_t *req = va_arg (*args, http_ctx_t *);

  return format_http_flags (s, req->req_flags, http_req_flags_str, HTTP_REQ_N_F_BITS);
}

static u8 *
format_http_listener (u8 *s, va_list *args)
{
  http_ctx_t *lhc = va_arg (*args, http_ctx_t *);
  app_listener_t *al;
  session_t *lts;

  s =
    format (s, "[%d:%d][H] app_wrk %u", lhc->c_thread_index, lhc->c_s_index, lhc->hc_pa_wrk_index);

  if (lhc->hc_tl_handle_tcp != SESSION_INVALID_HANDLE)
    {
      al = app_listener_get_w_handle (lhc->hc_tl_handle_tcp);
      lts = app_listener_get_session (al);
      s = format (s, " ts %d:%d", lts->thread_index, lts->session_index);
    }

  if (lhc->hc_tl_handle_quic != SESSION_INVALID_HANDLE)
    {
      al = app_listener_get_w_handle (lhc->hc_tl_handle_quic);
      lts = app_listener_get_session (al);
      s = format (s, " ts %d:%d", lts->thread_index, lts->session_index);
    }

  return s;
}

u8 *
format_http_transport_connection (u8 *s, va_list *args)
{
  http_req_handle_t rh = va_arg (*args, http_req_handle_t);
  clib_thread_index_t thread_index = va_arg (*args, u32);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };
  u32 hc_index;
  http_ctx_t *hc;

  hc_index = http_hc_index_get_by_req_index (rh.req_index, thread_index);
  hc = http_ctx_get_w_thread (hc_index, thread_index);

  s =
    format (s, "%U", http_vfts[rh.version].format_req, rh.req_index, thread_index, hc, fmt.as_u32);
  return s;
}

u8 *
format_http_transport_listener (u8 *s, va_list *args)
{
  u32 tc_index = va_arg (*args, u32);
  u32 __clib_unused thread_index = va_arg (*args, u32);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };
  http_ctx_t *lhc = http_listener_get (tc_index);

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_http_listener, lhc);
      if (fmt.level)
	s = format (s, "%-" SESSION_CLI_STATE_LEN "U", format_http_conn_state, lhc);
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_http_listener, lhc);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%U", format_http_conn_state, lhc);
    }
  if (fmt.transport_detail)
    s = format (s, "\n");
  return s;
}

static u8 *
format_http_ho_conn_id (u8 *s, va_list *args)
{
  http_ctx_t *ho_hc = va_arg (*args, http_ctx_t *);

  s =
    format (s, "[%d:%d][H] half-open app_wrk %u ts %d:%d", ho_hc->c_thread_index, ho_hc->c_s_index,
	    ho_hc->hc_pa_wrk_index, session_thread_from_handle (ho_hc->hc_tc_session_handle),
	    session_index_from_handle (ho_hc->hc_tc_session_handle));

  return s;
}

static const char *
http_half_open_state_str (http_ctx_t *ho_hc)
{
  return ((ho_hc->hc_tc_session_handle == SESSION_INVALID_HANDLE) ?
	    ((ho_hc->flags & HTTP_CONN_F_HO_DONE) ? "CLOSED" : "CLOSED-PNDG") :
	    "CONNECTING");
}

u8 *
format_http_transport_half_open (u8 *s, va_list *args)
{
  u32 ho_index = va_arg (*args, u32);
  u32 __clib_unused thread_index = va_arg (*args, u32);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };
  http_ctx_t *ho_hc;

  ho_hc = http_ho_conn_get (ho_index);

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_http_ho_conn_id, ho_hc);
      if (fmt.level)
	s = format (s, "%-" SESSION_CLI_STATE_LEN "s", http_half_open_state_str (ho_hc));
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_http_ho_conn_id, ho_hc);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%s", http_half_open_state_str (ho_hc));
    }
  if (fmt.transport_detail)
    s = format (s, "\n");

  return s;
}

static clib_error_t *
show_http_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_thread_main_t *vtm = vlib_get_thread_main ();
  http_main_t *hm = &http_main;
  http_worker_t *wrk;
  u32 num_threads, i;

  if (!hm->is_init)
    return clib_error_return (0, "http transport disabled");

  num_threads = 1 /* main thread */ + vtm->n_threads;

  for (i = 0; i < num_threads; i++)
    {
      wrk = http_worker_get (i);
      vlib_cli_output (vm, "Thread %u: ctx pool %wu/%u", i, pool_elts (wrk->ctx_pool),
		       pool_len (wrk->ctx_pool));
    }

  return 0;
}

VLIB_CLI_COMMAND (show_http_command, static) = {
  .path = "show http",
  .short_help = "Show HTTP context pool usage",
  .handler = show_http_fn,
};

static void
http_show_stat (vlib_main_t *vm, const char *label, u64 total, bool show_thread, u64 thread)
{
  if (show_thread)
    vlib_cli_output (vm, "%-41s %15lu %15lu", label, total, thread);
  else
    vlib_cli_output (vm, "%-41s %15lu", label, total);
}

static u64
http_conn_stat_value (const http_wrk_stats_t *stats, http_conn_stat_t stat, http_version_t version)
{
  if (version != HTTP_VERSION_NA)
    return stats->connections[version][stat];

  u64 total = 0;
  for (u32 i = 0; i < HTTP_N_CONN_STAT_VERSIONS; i++)
    total += stats->connections[i][stat];
  return total;
}

static u64
http_conn_timeout_stat_value (const http_wrk_stats_t *stats, http_version_t version)
{
  return http_conn_stat_value (stats, HTTP_CONN_STAT_IDLE_TIMEOUT, version) +
	 http_conn_stat_value (stats, HTTP_CONN_STAT_DRAIN_TIMEOUT, version);
}

static u64
http_message_stat_value (const http_wrk_stats_t *stats, http_message_stat_t stat,
			 http_version_t version)
{
  if (version != HTTP_VERSION_NA)
    return stats->messages[version][stat];

  u64 total = 0;
  for (u32 i = 0; i < HTTP_N_STAT_VERSIONS; i++)
    total += stats->messages[i][stat];
  return total;
}

static u64
http_response_stat_total (const http_wrk_stats_t *stats, http_message_stat_t first,
			  http_version_t version)
{
  u64 total = 0;
  for (u32 i = 0; i < HTTP_N_STATUS_CLASSES; i++)
    total += http_message_stat_value (stats, first + i, version);
  return total;
}

static u64
http_body_stat_value (const http_wrk_stats_t *stats, http_body_flow_t flow, http_body_stat_t stat,
		      http_version_t version)
{
  if (version != HTTP_VERSION_NA)
    return stats->bodies[version][flow][stat];

  u64 total = 0;
  for (u32 v = 0; v < HTTP_N_STAT_VERSIONS; v++)
    total += stats->bodies[v][flow][stat];
  return total;
}

static u64
http_error_stat_value (const http_wrk_stats_t *stats, http_error_stat_t stat,
		       http_version_t version)
{
  if (version != HTTP_VERSION_NA)
    return stats->errors[version][stat];

  u64 total = 0;
  for (u32 i = 0; i < HTTP_N_STAT_VERSIONS; i++)
    total += stats->errors[i][stat];
  return total;
}

static u64
http_backpressure_stat_value (const http_wrk_stats_t *stats, http_backpressure_stat_t stat,
			      http_version_t version)
{
  if (version != HTTP_VERSION_NA)
    return stats->backpressure[version][stat];

  u64 total = 0;
  for (u32 i = 0; i < HTTP_N_STAT_VERSIONS; i++)
    total += stats->backpressure[i][stat];
  return total;
}

static u64
http_stream_stat_value (const http_wrk_stats_t *stats, http_stream_stat_t stat,
			http_version_t version)
{
  if (version != HTTP_VERSION_NA)
    return stats->streams[version - HTTP_VERSION_2][stat];

  u64 total = 0;
  for (u32 i = 0; i < HTTP_N_STREAM_STAT_VERSIONS; i++)
    total += stats->streams[i][stat];
  return total;
}

static const char *const http_stat_direction_names[] = {
  [HTTP_STAT_SENT] = "sent",
  [HTTP_STAT_RECEIVED] = "received",
};

static const char *const http2_error_names[] = {
#define _(s, str, val) [val] = str,
  foreach_http2_wire_error (_)
#undef _
    [HTTP2_STAT_UNKNOWN_ERROR] = "UNKNOWN",
};

static const char *const http3_error_names[] = {
#define _(sym, str, val) [HTTP3_STAT_##sym] = str,
  foreach_http3_wire_error (_)
#undef _
    [HTTP3_STAT_UNKNOWN] = "UNKNOWN",
};

static u64
http_code_stats_total (const u64 *stats, u32 n_codes)
{
  u64 total = 0;
  for (u32 code = 0; code < n_codes; code++)
    total += stats[code];
  return total;
}

static u64
http_goaway_stat_total (const http_wrk_stats_t *stats, http_stat_direction_t direction,
			http_version_t version)
{
  u64 total = version == HTTP_VERSION_2 ? 0 : stats->h3_goaway[direction];
  if (version != HTTP_VERSION_3)
    total += http_code_stats_total (stats->h2_goaway[direction], HTTP2_N_ERROR_CODES);
  return total;
}

static void
http_show_code_stats (vlib_main_t *vm, const char *prefix, http_stat_direction_t direction,
		      const char *const *error_names, u32 n_codes, const u64 *total,
		      const u64 *thread)
{
  for (u32 code = 0; code < n_codes; code++)
    {
      if (!total[code])
	continue;
      u8 *label = format (0, "%s %s %s%c", prefix, http_stat_direction_names[direction],
			  error_names[code], 0);
      http_show_stat (vm, (char *) label, total[code], thread != 0, thread ? thread[code] : 0);
      vec_free (label);
    }
}

static void
http_show_goaway_stats (vlib_main_t *vm, const http_wrk_stats_t *total,
			const http_wrk_stats_t *thread, http_version_t version)
{
  for (u32 direction = 0; direction < HTTP_N_STAT_DIRECTIONS; direction++)
    {
      u8 *label = format (0, "goaway frames %s%c", http_stat_direction_names[direction], 0);
      http_show_stat (vm, (char *) label, http_goaway_stat_total (total, direction, version),
		      thread != 0,
		      thread ? http_goaway_stat_total (thread, direction, version) : 0);
      vec_free (label);
      if (version != HTTP_VERSION_3)
	http_show_code_stats (vm, "goaway", direction, http2_error_names, HTTP2_N_ERROR_CODES,
			      total->h2_goaway[direction],
			      thread ? thread->h2_goaway[direction] : 0);
    }
}

static void
http_show_error_code_stats (vlib_main_t *vm, const char *prefix, const char *const *labels,
			    const char *const *error_names, u32 n_codes, const u64 total[][n_codes],
			    const u64 thread[][n_codes])
{
  for (u32 direction = 0; direction < HTTP_N_STAT_DIRECTIONS; direction++)
    {
      const u64 *counts = total[direction];
      const u64 *thread_counts = thread ? thread[direction] : 0;
      http_show_stat (vm, labels[direction], http_code_stats_total (counts, n_codes), thread != 0,
		      thread ? http_code_stats_total (thread_counts, n_codes) : 0);
      http_show_code_stats (vm, prefix, direction, error_names, n_codes, counts, thread_counts);
    }
}

static clib_error_t *
show_http_stats_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  http_wrk_stats_t *snapshot = 0, *stats, total = {};
  const http_wrk_stats_t *thread = 0;
  const cli_value_t *selection = cli_get (ctx, "thread");
  const cli_value_t *version_arg = cli_get (ctx, "version");
  http_version_t version = version_arg ? version_arg->u64 - 1 : HTTP_VERSION_NA;
  u32 n_threads = vec_len (http_main.wrk);
  u32 thread_id = selection ? selection->u64 : 0;

  if (!http_main.is_init)
    return clib_error_return (0, "http transport disabled");
  if (selection && thread_id >= n_threads)
    return clib_error_return (0, "invalid HTTP thread %u (expected 0 to %u)", thread_id,
			      n_threads - 1);

  vec_validate (snapshot, n_threads - 1);
  vlib_worker_thread_barrier_sync (vm);
  for (u32 i = 0; i < n_threads; i++)
    snapshot[i] = *http_worker_get_stats (i);
  vlib_worker_thread_barrier_release (vm);

  vec_foreach (stats, snapshot)
    {
      for (u32 direction = 0; direction < HTTP_N_STAT_DIRECTIONS; direction++)
	{
	  total.h3_goaway[direction] += stats->h3_goaway[direction];
	  for (u32 code = 0; code < HTTP2_N_ERROR_CODES; code++)
	    {
	      total.h2_goaway[direction][code] += stats->h2_goaway[direction][code];
	      total.h2_reset[direction][code] += stats->h2_reset[direction][code];
	    }
	  for (u32 code = 0; code < HTTP3_N_ERROR_CODES; code++)
	    {
	      total.h3_close[direction][code] += stats->h3_close[direction][code];
	      total.h3_reset[direction][code] += stats->h3_reset[direction][code];
	    }
	}
      for (u32 v = 0; v < HTTP_N_STREAM_STAT_VERSIONS; v++)
	for (u32 i = 0; i < HTTP_N_STREAM_STATS; i++)
	  total.streams[v][i] += stats->streams[v][i];
      for (u32 v = 0; v < HTTP_N_STAT_VERSIONS; v++)
	{
	  for (u32 i = 0; i < HTTP_N_MESSAGE_STATS; i++)
	    total.messages[v][i] += stats->messages[v][i];
	  for (u32 flow = 0; flow < HTTP_N_BODY_FLOWS; flow++)
	    for (u32 i = 0; i < HTTP_N_BODY_STATS; i++)
	      total.bodies[v][flow][i] += stats->bodies[v][flow][i];
	  for (u32 i = 0; i < HTTP_N_ERROR_STATS; i++)
	    total.errors[v][i] += stats->errors[v][i];
	  for (u32 i = 0; i < HTTP_N_BACKPRESSURE_STATS; i++)
	    total.backpressure[v][i] += stats->backpressure[v][i];
	}
      for (u32 v = 0; v < HTTP_N_CONN_STAT_VERSIONS; v++)
	for (u32 i = 0; i < HTTP_N_CONN_STATS; i++)
	  total.connections[v][i] += stats->connections[v][i];
    }

  if (selection)
    {
      u8 *name = format (0, "Thread %u", thread_id);
      thread = &snapshot[thread_id];
      vlib_cli_output (vm, "%-41s %15s %15v", "Counter", "Total", name);
      vec_free (name);
    }
  else
    vlib_cli_output (vm, "%-41s %15s", "Counter", "Total");

  vlib_cli_output (vm, "\nConnections");
  http_show_stat (vm, "connections timeout", http_conn_timeout_stat_value (&total, version),
		  thread != 0, thread ? http_conn_timeout_stat_value (thread, version) : 0);
#define HTTP_CONN_STAT(name, label)                                                                \
  http_show_stat (vm, label, http_conn_stat_value (&total, HTTP_CONN_STAT_##name, version),        \
		  thread != 0,                                                                     \
		  thread ? http_conn_stat_value (thread, HTTP_CONN_STAT_##name, version) : 0);
  foreach_http_conn_stat (HTTP_CONN_STAT);
#undef HTTP_CONN_STAT

  if (version == HTTP_VERSION_NA || version == HTTP_VERSION_3)
    {
      static const char *const labels[] = {
	[HTTP_STAT_SENT] = "connection close errors sent",
	[HTTP_STAT_RECEIVED] = "connection close errors received",
      };
      http_show_error_code_stats (vm, "close", labels, http3_error_names, HTTP3_N_ERROR_CODES,
				  total.h3_close, thread ? thread->h3_close : 0);
    }

  if (version != HTTP_VERSION_1)
    {
      http_show_goaway_stats (vm, &total, thread, version);

#define HTTP_STREAM_STAT(name, label)                                                              \
  http_show_stat (vm, label, http_stream_stat_value (&total, HTTP_STREAM_STAT_##name, version),    \
		  thread != 0,                                                                     \
		  thread ? http_stream_stat_value (thread, HTTP_STREAM_STAT_##name, version) : 0);
      vlib_cli_output (vm, "\nStreams");
      foreach_http_stream_stat (HTTP_STREAM_STAT);
      if (version == HTTP_VERSION_NA || version == HTTP_VERSION_2)
	{
	  static const char *const labels[] = {
	    [HTTP_STAT_SENT] = "rst stream frames sent",
	    [HTTP_STAT_RECEIVED] = "rst stream frames received",
	  };
	  http_show_error_code_stats (vm, "rst stream", labels, http2_error_names,
				      HTTP2_N_ERROR_CODES, total.h2_reset,
				      thread ? thread->h2_reset : 0);
	}
      if (version == HTTP_VERSION_NA || version == HTTP_VERSION_3)
	{
	  foreach_http3_control_stream_stat (HTTP_STREAM_STAT);
	  static const char *const labels[] = {
	    [HTTP_STAT_SENT] = "reset stream requests sent",
	    [HTTP_STAT_RECEIVED] = "reset stream frames received",
	  };
	  http_show_error_code_stats (vm, "reset stream", labels, http3_error_names,
				      HTTP3_N_ERROR_CODES, total.h3_reset,
				      thread ? thread->h3_reset : 0);
	}
#undef HTTP_STREAM_STAT
    }

  vlib_cli_output (vm, "\nRequests and responses");
#define HTTP_MESSAGE_STAT(name, label)                                                             \
  http_show_stat (                                                                                 \
    vm, label, http_message_stat_value (&total, HTTP_MESSAGE_STAT_##name, version), thread != 0,   \
    thread ? http_message_stat_value (thread, HTTP_MESSAGE_STAT_##name, version) : 0);
  foreach_http_request_stat (HTTP_MESSAGE_STAT);
  http_show_stat (
    vm, "responses received",
    http_response_stat_total (&total, HTTP_MESSAGE_STAT_RESPONSES_RECEIVED_1XX, version),
    thread != 0,
    thread ? http_response_stat_total (thread, HTTP_MESSAGE_STAT_RESPONSES_RECEIVED_1XX, version) :
	     0);
  http_show_stat (
    vm, "responses sent",
    http_response_stat_total (&total, HTTP_MESSAGE_STAT_RESPONSES_SENT_1XX, version), thread != 0,
    thread ? http_response_stat_total (thread, HTTP_MESSAGE_STAT_RESPONSES_SENT_1XX, version) : 0);
  foreach_http_response_stat (HTTP_MESSAGE_STAT);
#undef HTTP_MESSAGE_STAT

  static const char *const body_labels[HTTP_N_BODY_FLOWS][HTTP_N_BODY_STATS] = {
    [HTTP_BODY_REQUEST_SENT] = { "request body bytes sent", "completed request bodies sent",
				 "aborted request bodies sent" },
    [HTTP_BODY_REQUEST_RECEIVED] = { "request body bytes received",
				     "completed request bodies received",
				     "aborted request bodies received" },
    [HTTP_BODY_RESPONSE_SENT] = { "response body bytes sent", "completed response bodies sent",
				  "aborted response bodies sent" },
    [HTTP_BODY_RESPONSE_RECEIVED] = { "response body bytes received",
				      "completed response bodies received",
				      "aborted response bodies received" },
  };
  vlib_cli_output (vm, "\nMessage bodies");
  for (u32 flow = 0; flow < HTTP_N_BODY_FLOWS; flow++)
    for (u32 stat = 0; stat < HTTP_N_BODY_STATS; stat++)
      http_show_stat (vm, body_labels[flow][stat],
		      http_body_stat_value (&total, flow, stat, version), thread != 0,
		      thread ? http_body_stat_value (thread, flow, stat, version) : 0);

  vlib_cli_output (vm, "\nErrors");
#define HTTP_ERROR_STAT(name, label)                                                               \
  http_show_stat (vm, label, http_error_stat_value (&total, HTTP_ERROR_STAT_##name, version),      \
		  thread != 0,                                                                     \
		  thread ? http_error_stat_value (thread, HTTP_ERROR_STAT_##name, version) : 0);
  foreach_http_error_stat (HTTP_ERROR_STAT);
#undef HTTP_ERROR_STAT

  vlib_cli_output (vm, "\nBackpressure");
#define HTTP_BACKPRESSURE_STAT(name, label)                                                        \
  http_show_stat (                                                                                 \
    vm, label, http_backpressure_stat_value (&total, HTTP_BACKPRESSURE_STAT_##name, version),      \
    thread != 0,                                                                                   \
    thread ? http_backpressure_stat_value (thread, HTTP_BACKPRESSURE_STAT_##name, version) : 0);
  foreach_http_common_backpressure_stat (HTTP_BACKPRESSURE_STAT);
  if (version == HTTP_VERSION_NA || version == HTTP_VERSION_2)
    {
      foreach_http2_window_stat (HTTP_BACKPRESSURE_STAT);
    }
#undef HTTP_BACKPRESSURE_STAT

  vec_free (snapshot);
  return 0;
}

VLIB_CLI_COMMAND (show_http_stats_command, static) = {
  .path = "show http stats",
  .short_help = "Show HTTP worker statistics",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("thread", cli_type_u32,
				     .help = "show counters for this VPP thread beside the totals"),
		    CLI_OPT_KEYWORD ("version", cli_type_u32, .min = 1, .max = HTTP_N_STAT_VERSIONS,
				     .help = "show counters for this HTTP version")),
  .handler = show_http_stats_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
clear_http_stats_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  http_worker_t *wrk;

  if (!http_main.is_init)
    return clib_error_return (0, "http transport disabled");

  vec_foreach (wrk, http_main.wrk)
    clib_memset (&wrk->stats, 0, sizeof (wrk->stats));

  return 0;
}

VLIB_CLI_COMMAND (clear_http_stats_command, static) = {
  .path = "clear http stats",
  .short_help = "Clear cumulative HTTP statistics",
  .handler = clear_http_stats_fn,
};

static uword
unformat_http_version_cfg (unformat_input_t *input, va_list *va)
{
  http_engine_vft_t *http_version;

  vec_foreach (http_version, http_vfts)
    {
      if (!unformat (input, http_version->name))
	continue;

      unformat_input_t sub_input;
      if (!http_version->unformat_cfg_callback ||
	  !unformat (input, "%U", unformat_vlib_cli_sub_input, &sub_input))
	return 0;

      uword parsed = http_version->unformat_cfg_callback (&sub_input);
      unformat_free (&sub_input);
      return parsed;
    }
  return 0;
}

static clib_error_t *
http_config_fn (vlib_main_t *vm, unformat_input_t *input)
{
  http_main_t *hm = &http_main;
  uword mem_sz;
  u32 access_log_limit;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "first-segment-size %U", unformat_memory_size, &mem_sz))
	{
	  hm->first_seg_size = clib_max (mem_sz, 1 << 20);
	  if (hm->first_seg_size != mem_sz)
	    clib_warning ("first seg size too small %wu", mem_sz);
	}
      else if (unformat (input, "add-segment-size %U", unformat_memory_size, &mem_sz))
	{
	  hm->add_seg_size = clib_max (mem_sz, 1 << 20);
	  if (hm->add_seg_size != mem_sz)
	    clib_warning ("add seg size too small %wu", mem_sz);
	}
      else if (unformat (input, "fifo-size %U", unformat_memory_size, &mem_sz))
	{
	  hm->fifo_size = clib_clamp (mem_sz, 4 << 10, 2 << 30);
	  if (hm->fifo_size != mem_sz)
	    clib_warning ("invalid fifo size %wu", mem_sz);
	}
      else if (unformat (input, "access-log-backlog-limit %u", &access_log_limit))
	{
	  /* The collector tracks queued bytes in a u32. */
	  const u32 max_chunks = CLIB_U32_MAX / STRUCT_SIZE_OF (app_evt_buffer_chunk_t, data);
	  if (!access_log_limit || access_log_limit > max_chunks)
	    return clib_error_return (0, "access-log-backlog-limit must be between 1 and %u",
				      max_chunks);
	  hm->access_log_backlog_limit = access_log_limit;
	}
      else if (unformat (input, "%U", unformat_http_version_cfg))
	;
      else
	return clib_error_return (0, "unknown input `%U'", format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (http_config_fn, "http");
