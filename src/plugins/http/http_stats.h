/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#ifndef SRC_PLUGINS_HTTP_HTTP_STATS_H_
#define SRC_PLUGINS_HTTP_HTTP_STATS_H_

#include <http/http_status_codes.h>
#include <http/http2/error.h>
#include <http/http3/error.h>

#define foreach_http_conn_stat(STAT)                                                               \
  STAT (ACCEPTED, "connections accepted")                                                          \
  STAT (ESTABLISHED, "connections established")                                                    \
  STAT (CLOSED, "connections closed")                                                              \
  STAT (TRANSPORT_CLOSED, "connections transport closed")                                          \
  STAT (RESET_BY_PEER, "connections reset by peer")                                                \
  STAT (RESET_BY_APP, "connections reset by app")                                                  \
  STAT (IDLE_TIMEOUT, "connections idle timeout")                                                  \
  STAT (DRAIN_TIMEOUT, "connections drain timeout")                                                \
  STAT (SETUP_FAILED_TRANSPORT, "connections setup failed transport")                              \
  STAT (SETUP_FAILED_HTTP, "connections setup failed HTTP")                                        \
  STAT (SETUP_FAILED_APP, "connections setup failed application")

typedef enum
{
#define HTTP_CONN_STAT(name, label) HTTP_CONN_STAT_##name,
  foreach_http_conn_stat (HTTP_CONN_STAT) HTTP_N_CONN_STATS,
#undef HTTP_CONN_STAT
} http_conn_stat_t;

typedef enum
{
  HTTP_STAT_SENT,
  HTTP_STAT_RECEIVED,
  HTTP_N_STAT_DIRECTIONS,
} http_stat_direction_t;

enum
{
  HTTP2_STAT_UNKNOWN_ERROR = HTTP2_ERROR_HTTP_1_1_REQUIRED + 1,
  HTTP2_N_ERROR_CODES,
};

typedef enum
{
#define _(sym, str, val) HTTP3_STAT_##sym,
  foreach_http3_wire_error (_)
#undef _
    HTTP3_STAT_UNKNOWN,
  HTTP3_N_ERROR_CODES,
} http3_code_stat_t;

#define foreach_http_stream_stat(STAT)                                                             \
  STAT (APP_STREAMS_OPENED, "application streams opened")                                          \
  STAT (APP_STREAMS_CLOSED, "application streams closed")                                          \
  STAT (STREAM_RESET_BY_PEER, "streams reset by peer")                                             \
  STAT (STREAM_RESET_BY_APP, "streams reset by app")                                               \
  STAT (STREAM_RESET_BY_PROTOCOL, "streams reset by protocol")                                     \
  STAT (PEER_STREAM_REFUSED, "peer streams refused")                                               \
  STAT (STREAM_OPEN_BLOCKED, "stream opens blocked by peer limit")

#define foreach_http3_control_stream_stat(STAT)                                                    \
  STAT (CTRL_STREAMS_OPENED, "control streams opened")                                             \
  STAT (CTRL_STREAMS_CLOSED, "control streams closed")                                             \
  STAT (DUPLICATE_CRITICAL_STREAM, "duplicate critical streams")                                   \
  STAT (CRITICAL_STREAM_CLOSED, "critical streams closed unexpectedly")

#define foreach_http_common_backpressure_stat(STAT)                                                \
  STAT (TS_FIFO_EFULL, "ts tx fifo efull")                                                         \
  STAT (TS_FIFO_EGROW, "ts tx fifo egrow")                                                         \
  STAT (AS_FIFO_EFULL, "as rx fifo efull")                                                         \
  STAT (AS_FIFO_EGROW, "as rx fifo egrow")                                                         \
  STAT (ACCESS_LOG_DROPPED, "access log records dropped")

#define foreach_http2_window_stat(STAT)                                                            \
  STAT (CONNECTION_WINDOW_STALL, "connection tx window stalls")                                    \
  STAT (STREAM_WINDOW_STALL, "stream tx window stalls")

typedef enum
{
#define HTTP_BACKPRESSURE_STAT(name, label) HTTP_BACKPRESSURE_STAT_##name,
  foreach_http_common_backpressure_stat (HTTP_BACKPRESSURE_STAT)
    foreach_http2_window_stat (HTTP_BACKPRESSURE_STAT) HTTP_N_BACKPRESSURE_STATS,
#undef HTTP_BACKPRESSURE_STAT
} http_backpressure_stat_t;

typedef enum
{
#define HTTP_STREAM_STAT(name, label) HTTP_STREAM_STAT_##name,
  foreach_http_stream_stat (HTTP_STREAM_STAT) foreach_http3_control_stream_stat (HTTP_STREAM_STAT)
    HTTP_N_STREAM_STATS,
#undef HTTP_STREAM_STAT
} http_stream_stat_t;

#define foreach_http_request_stat(STAT)                                                            \
  STAT (REQUESTS_RECEIVED, "requests received")                                                    \
  STAT (REQUESTS_SENT, "requests sent")

#define foreach_http_response_stat(STAT)                                                           \
  STAT (RESPONSES_RECEIVED_1XX, "responses received 1xx")                                          \
  STAT (RESPONSES_RECEIVED_2XX, "responses received 2xx")                                          \
  STAT (RESPONSES_RECEIVED_3XX, "responses received 3xx")                                          \
  STAT (RESPONSES_RECEIVED_4XX, "responses received 4xx")                                          \
  STAT (RESPONSES_RECEIVED_5XX, "responses received 5xx")                                          \
  STAT (RESPONSES_SENT_1XX, "responses sent 1xx")                                                  \
  STAT (RESPONSES_SENT_2XX, "responses sent 2xx")                                                  \
  STAT (RESPONSES_SENT_3XX, "responses sent 3xx")                                                  \
  STAT (RESPONSES_SENT_4XX, "responses sent 4xx")                                                  \
  STAT (RESPONSES_SENT_5XX, "responses sent 5xx")

typedef enum
{
#define HTTP_MESSAGE_STAT(name, label) HTTP_MESSAGE_STAT_##name,
  foreach_http_request_stat (HTTP_MESSAGE_STAT) foreach_http_response_stat (HTTP_MESSAGE_STAT)
    HTTP_N_MESSAGE_STATS,
#undef HTTP_MESSAGE_STAT
} http_message_stat_t;

#define HTTP_N_STATUS_CLASSES 5

typedef enum
{
  HTTP_BODY_REQUEST_SENT,
  HTTP_BODY_REQUEST_RECEIVED,
  HTTP_BODY_RESPONSE_SENT,
  HTTP_BODY_RESPONSE_RECEIVED,
  HTTP_N_BODY_FLOWS,
} http_body_flow_t;

typedef enum
{
  HTTP_BODY_STAT_BYTES,
  HTTP_BODY_STAT_COMPLETED,
  HTTP_BODY_STAT_ABORTED,
  HTTP_N_BODY_STATS,
} http_body_stat_t;

#define foreach_http_error_stat(STAT)                                                              \
  STAT (CONNECTION_PROTOCOL, "connections protocol error")                                         \
  STAT (STREAM_PROTOCOL, "streams protocol error")                                                 \
  STAT (HEADER_LIMIT, "header limit rejections")                                                   \
  STAT (LOCAL, "local HTTP failures")

typedef enum
{
#define HTTP_ERROR_STAT(name, label) HTTP_ERROR_STAT_##name,
  foreach_http_error_stat (HTTP_ERROR_STAT) HTTP_N_ERROR_STATS,
#undef HTTP_ERROR_STAT
} http_error_stat_t;

#define HTTP_N_STAT_VERSIONS	       (HTTP_VERSION_3 + 1)
#define HTTP_N_STREAM_STAT_VERSIONS    (HTTP_VERSION_3 - HTTP_VERSION_2 + 1)
#define HTTP_CONN_STAT_UNKNOWN_VERSION HTTP_N_STAT_VERSIONS
#define HTTP_N_CONN_STAT_VERSIONS      (HTTP_N_STAT_VERSIONS + 1)

typedef struct
{
  u64 h2_goaway[HTTP_N_STAT_DIRECTIONS][HTTP2_N_ERROR_CODES];
  u64 h2_reset[HTTP_N_STAT_DIRECTIONS][HTTP2_N_ERROR_CODES];
  u64 h3_goaway[HTTP_N_STAT_DIRECTIONS];
  u64 h3_close[HTTP_N_STAT_DIRECTIONS][HTTP3_N_ERROR_CODES];
  u64 h3_reset[HTTP_N_STAT_DIRECTIONS][HTTP3_N_ERROR_CODES];
  u64 streams[HTTP_N_STREAM_STAT_VERSIONS][HTTP_N_STREAM_STATS];
  u64 messages[HTTP_N_STAT_VERSIONS][HTTP_N_MESSAGE_STATS];
  u64 bodies[HTTP_N_STAT_VERSIONS][HTTP_N_BODY_FLOWS][HTTP_N_BODY_STATS];
  u64 errors[HTTP_N_STAT_VERSIONS][HTTP_N_ERROR_STATS];
  u64 backpressure[HTTP_N_STAT_VERSIONS][HTTP_N_BACKPRESSURE_STATS];
  u64 connections[HTTP_N_CONN_STAT_VERSIONS][HTTP_N_CONN_STATS];
} http_wrk_stats_t;

static_always_inline http_wrk_stats_t *http_worker_get_stats (clib_thread_index_t thread_index);

static_always_inline void
http2_goaway_stat_inc (clib_thread_index_t thread_index, http_stat_direction_t direction,
		       u32 error_code)
{
  u32 bucket = clib_min (error_code, HTTP2_STAT_UNKNOWN_ERROR);
  http_worker_get_stats (thread_index)->h2_goaway[direction][bucket]++;
}

static_always_inline void
http2_reset_stat_inc (clib_thread_index_t thread_index, http_stat_direction_t direction,
		      u32 error_code)
{
  u32 bucket = clib_min (error_code, HTTP2_STAT_UNKNOWN_ERROR);
  http_worker_get_stats (thread_index)->h2_reset[direction][bucket]++;
}

static_always_inline void
http3_goaway_stat_inc (clib_thread_index_t thread_index, http_stat_direction_t direction)
{
  http_worker_get_stats (thread_index)->h3_goaway[direction]++;
}

static_always_inline http3_code_stat_t
http3_error_code_index (u64 error_code)
{
  switch (error_code)
    {
#define _(sym, str, val)                                                                           \
  case val:                                                                                        \
    return HTTP3_STAT_##sym;
      foreach_http3_wire_error (_)
#undef _
	default : return HTTP3_STAT_UNKNOWN;
    }
}

static_always_inline void
http3_close_stat_inc (clib_thread_index_t thread_index, http_stat_direction_t direction,
		      u64 error_code)
{
  if (error_code != HTTP3_ERROR_NO_ERROR)
    http_worker_get_stats (thread_index)
      ->h3_close[direction][http3_error_code_index (error_code)]++;
}

static_always_inline void
http3_reset_stat_inc (clib_thread_index_t thread_index, http_stat_direction_t direction,
		      u64 error_code)
{
  http_worker_get_stats (thread_index)->h3_reset[direction][http3_error_code_index (error_code)]++;
}

static_always_inline void
http_stream_stat_inc (clib_thread_index_t thread_index, http_version_t version,
		      http_stream_stat_t stat)
{
  ASSERT (version == HTTP_VERSION_2 || version == HTTP_VERSION_3);
  http_worker_get_stats (thread_index)->streams[version - HTTP_VERSION_2][stat]++;
}

static_always_inline void
http_backpressure_stat_inc (clib_thread_index_t thread_index, http_version_t version,
			    http_backpressure_stat_t stat)
{
  ASSERT (version < HTTP_N_STAT_VERSIONS);
  http_worker_get_stats (thread_index)->backpressure[version][stat]++;
}

static_always_inline void
http_message_stat_inc (clib_thread_index_t thread_index, http_version_t version,
		       http_message_stat_t stat)
{
  ASSERT (version < HTTP_N_STAT_VERSIONS);
  http_worker_get_stats (thread_index)->messages[version][stat]++;
}

static_always_inline u8
http_status_class_index (http_status_code_t code)
{
  ASSERT (code < HTTP_N_STATUS);
  return http_status_code_str[code][0] - '1';
}

static_always_inline void
http_response_rx_stat_inc (clib_thread_index_t thread_index, http_version_t version,
			   http_status_code_t code)
{
  http_message_stat_inc (thread_index, version,
			 HTTP_MESSAGE_STAT_RESPONSES_RECEIVED_1XX + http_status_class_index (code));
}

static_always_inline void
http_response_tx_stat_inc (clib_thread_index_t thread_index, http_version_t version,
			   http_status_code_t code)
{
  http_message_stat_inc (thread_index, version,
			 HTTP_MESSAGE_STAT_RESPONSES_SENT_1XX + http_status_class_index (code));
}

static_always_inline void
http_conn_stat_inc (clib_thread_index_t thread_index, http_version_t version, http_conn_stat_t stat)
{
  u32 bucket = version == HTTP_VERSION_NA ? HTTP_CONN_STAT_UNKNOWN_VERSION : version;

  ASSERT (bucket < HTTP_N_CONN_STAT_VERSIONS);
  http_worker_get_stats (thread_index)->connections[bucket][stat]++;
}

static_always_inline void
http_error_stat_inc (clib_thread_index_t thread_index, http_version_t version,
		     http_error_stat_t stat)
{
  ASSERT (version < HTTP_N_STAT_VERSIONS);
  http_worker_get_stats (thread_index)->errors[version][stat]++;
}

#endif /* SRC_PLUGINS_HTTP_HTTP_STATS_H_ */
