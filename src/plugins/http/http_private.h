/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#ifndef SRC_PLUGINS_HTTP_HTTP_PRIVATE_H_
#define SRC_PLUGINS_HTTP_HTTP_PRIVATE_H_

#include <vppinfra/llist.h>
#include <vppinfra/time_range.h>
#include <vppinfra/tw_timer_1t_3w_1024sl_ov.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vnet/session/transport.h>
#include <http/http.h>
#include <http/http_access_log.h>
#include <http/http_buffer.h>
#include <http/http_stats.h>
#include <http/http1/chunked.h>

#define HTTP_FIFO_THRESH (16 << 10)

static const http_token_t http2_conn_preface = { http_token_lit (
  "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") };

#define HTTP2_PING_PAYLOAD_LEN 8

static const http_token_t http_masque_draft03_path = { http_token_lit ("/") };

typedef union
{
  struct
  {
    u32 version : 3;
    u32 conn_index : 29;
  };
  u32 as_u32;
} http_conn_handle_t;

STATIC_ASSERT (sizeof (http_conn_handle_t) == sizeof (u32), "must fit in u32");

#define foreach_http_conn_state                                                                    \
  _ (LISTEN, "LISTEN")                                                                             \
  _ (CONNECTING, "CONNECTING")                                                                     \
  _ (ESTABLISHED, "ESTABLISHED")                                                                   \
  _ (HALF_CLOSED, "HALF-CLOSED")                                                                   \
  _ (TRANSPORT_CLOSED, "TRANSPORT-CLOSED")                                                         \
  _ (APP_SHUTDOWN, "APP-SHUTDOWN")                                                                 \
  _ (APP_CLOSED, "APP-CLOSED")                                                                     \
  _ (CLOSED, "CLOSED")

typedef enum http_conn_state_ : u8
{
#define _(s, str) HTTP_CONN_STATE_##s,
  foreach_http_conn_state
#undef _
    HTTP_CONN_STATE_NUM
} http_conn_state_t;

#define HTTP_CONN_STATE_BITS 5
STATIC_ASSERT (HTTP_CONN_STATE_NUM <= (1u << HTTP_CONN_STATE_BITS),
	       "HTTP connection states must fit in the state bitfield");

#define foreach_http_req_state                                                                     \
  _ (0, IDLE, "idle")                                                                              \
  _ (1, WAIT_APP_METHOD, "wait app method")                                                        \
  _ (2, WAIT_TRANSPORT_REPLY, "wait transport reply")                                              \
  _ (3, TRANSPORT_IO_MORE_DATA, "transport io more data")                                          \
  _ (4, WAIT_TRANSPORT_METHOD, "wait transport method")                                            \
  _ (5, WAIT_APP_REPLY, "wait app reply")                                                          \
  _ (6, APP_IO_MORE_DATA, "app io more data")                                                      \
  _ (7, TUNNEL, "tunnel")                                                                          \
  _ (8, UDP_TUNNEL, "udp tunnel")                                                                  \
  _ (9, UDP_TUNNEL_DRAFT03, "udp tunnel draft03")                                                  \
  _ (10, APP_IO_MORE_STREAMING_DATA, "app io more streaming data")                                 \
  _ (11, TRANSPORT_IO_DROP, "transport io drop")                                                   \
  _ (12, TRANSPORT_IO_MORE_STREAMING_DATA, "transport io more streaming data")

typedef enum http_req_state_ : u8
{
#define _(n, s, str) HTTP_REQ_STATE_##s = (n),
  foreach_http_req_state
#undef _
    HTTP_REQ_N_STATES
} http_req_state_t;

static_always_inline u8
http_req_state_is_udp_tunnel (http_req_state_t state)
{
  return state == HTTP_REQ_STATE_UDP_TUNNEL || state == HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03;
}

static_always_inline bool
http_req_state_is_tunnel (http_req_state_t state)
{
  return state == HTTP_REQ_STATE_TUNNEL || http_req_state_is_udp_tunnel (state);
}

#define foreach_http_req_flags                                                                     \
  _ (APP_CLOSED, "app-closed")                                                                     \
  _ (SHUTDOWN_TUNNEL, "shutdown-tunnel")                                                           \
  _ (NEED_WINDOW_UPDATE, "need-window-update")                                                     \
  _ (IS_PARENT, "is-parent")                                                                       \
  _ (PENDING_SND_WIN_UPDATE, "pending-snd-win-update")                                             \
  _ (IS_TUNNEL, "is-tunnel")                                                                       \
  _ (CONNECT_UDP_DRAFT03, "connect-udp-draft03")                                                   \
  _ (PEER_CLOSED, "peer-closed")                                                                   \
  _ (TX_STREAMING, "tx-streaming")                                                                 \
  _ (TX_EOF, "tx-eof")                                                                             \
  _ (RX_STREAMING, "rx-streaming")                                                                 \
  _ (RX_EOF, "rx-eof")                                                                             \
  _ (RX_PROCESSING, "rx-processing")                                                               \
  _ (RX_HEADERS_RECEIVED, "rx-headers-received")                                                   \
  _ (RX_TRAILERS, "rx-trailers")                                                                   \
  _ (TX_CANCELLED, "tx-cancelled")                                                                 \
  _ (RX_REPLY_PENDING, "rx-reply-pending")                                                         \
  _ (TUNNEL_REJECTED, "tunnel-rejected")                                                           \
  _ (TX_EXPECT_CONTINUE, "tx-expect-continue")                                                     \
  _ (RX_EXPECT_CONTINUE, "rx-expect-continue")                                                     \
  _ (RX_CONTINUE_PENDING, "rx-continue-pending")                                                   \
  _ (RX_BODY_ABORTED, "rx-body-aborted")                                                           \
  _ (TX_ABORT_PENDING, "tx-abort-pending")                                                         \
  _ (TX_BODY_STARTED, "tx-body-started")                                                           \
  _ (RX_CONTINUE_REPORTED, "rx-continue-reported")                                                 \
  _ (TX_PTR_WAIT_CONTINUE, "tx-ptr-wait-continue")                                                 \
  _ (TX_FLUSH_PENDING, "tx-flush-pending")                                                         \
  _ (AS_RX_FIFO_BLOCKED, "as-rx-fifo-blocked")                                                     \
  _ (TX_WINDOW_BLOCKED, "tx-window-blocked")                                                       \
  _ (RX_BODY_PENDING, "rx-body-pending")                                                           \
  _ (TX_BODY_PENDING, "tx-body-pending")                                                           \
  _ (H2_TUNNEL_CLOSE_PENDING, "h2-tunnel-close-pending")

typedef enum http_req_flags_bit_
{
#define _(sym, str) HTTP_REQ_F_BIT_##sym,
  foreach_http_req_flags
#undef _
    HTTP_REQ_N_F_BITS
} http_req_flags_bit_t;

typedef enum http_req_flags_ : u32
{
#define _(sym, str) HTTP_REQ_F_##sym = 1u << HTTP_REQ_F_BIT_##sym,
  foreach_http_req_flags
#undef _
} http_req_flags_t;

STATIC_ASSERT (HTTP_REQ_N_F_BITS <= 32, "HTTP request flags must fit in u32");

#define foreach_http2_stream_state                                                                 \
  _ (IDLE, "IDLE")                                                                                 \
  _ (OPEN, "OPEN")                                                                                 \
  _ (HALF_CLOSED, "HALF-CLOSED")                                                                   \
  _ (CLOSED, "CLOSED")

typedef enum http2_stream_state_ : u8
{
#define _(s, str) HTTP2_STREAM_STATE_##s,
  foreach_http2_stream_state
#undef _
} http2_stream_state_t;

typedef u64 http3_stream_type_t;

typedef struct
{
  u64 type;
  u64 length;
  u8 *payload;
  u8 header_len;
} http3_frame_header_t;

#define foreach_http_conn_flags                                                                    \
  _ (HO_DONE, "ho-done")                                                                           \
  _ (NO_APP_SESSION, "no-app-session")                                                             \
  _ (IS_SERVER, "is-server")                                                                       \
  _ (HAS_REQUEST, "has-request")                                                                   \
  _ (UNIDIRECTIONAL_STREAM, "unidirectional-stream")                                               \
  _ (BIDIRECTIONAL_STREAM, "bidirectional-stream")                                                 \
  _ (EXPECT_SERVER_SETTINGS, "expect-server-settings")                                             \
  _ (NEED_REINIT, "need-reinit")                                                                   \
  _ (TS_DESCHED, "ts-descheduled")                                                                 \
  _ (EXPECT_PEER_SETTINGS, "expect-peer-settings")                                                 \
  _ (UDP_TUNNEL_DGRAM, "udp-tunnel-dgram")                                                         \
  _ (CONNECT_UDP_DRAFT03, "connect-udp-draft03")                                                   \
  _ (TUNNEL_RX_CLOSED, "tunnel-rx-closed")                                                         \
  _ (PENDING_LAST_CHUNK, "pending-last-chunk")                                                     \
  _ (RX_CANCELLED, "rx-cancelled")                                                                 \
  _ (H2_SETTINGS_ACKED, "h2-settings-acked")

typedef enum http_conn_flags_bit_
{
#define _(sym, str) HTTP_CONN_F_BIT_##sym,
  foreach_http_conn_flags
#undef _
    HTTP_CONN_N_F_BITS
} http_conn_flags_bit_t;

typedef enum http_conn_flags_ : u16
{
#define _(sym, str) HTTP_CONN_F_##sym = 1 << HTTP_CONN_F_BIT_##sym,
  foreach_http_conn_flags
#undef _
} http_conn_flags_t;

typedef struct http_conn_id_
{
  union
  {
    session_handle_t app_session_handle; /* server */
    u32 parent_app_api_ctx;		 /* client */
  };
  union
  {
    struct
    {
      /* connection case */
      session_handle_t tc_session_handle;
      u32 ho_index;
      u32 http_connection_index;
    };
    struct
    {
      /* listener case */
      session_handle_t tl_handle_tcp;
      session_handle_t tl_handle_quic;
    };
  };
  u32 parent_app_wrk_index;
  u32 app_rx_fifo_size;
  u32 timeout;
  union
  {
    u32 parent_req_index; /* connection/stream case */
    u32 hc_index;	  /* request case */
  };
} http_ctx_id_t;

STATIC_ASSERT (sizeof (http_ctx_id_t) <= TRANSPORT_CONN_ID_LEN,
	       "ctx id must be less than TRANSPORT_CONN_ID_LEN");

typedef struct
{
  u8 *buf;
  uword name_len;
} hpack_dynamic_table_entry_t;

typedef struct
{
  /* SETTINGS_HEADER_TABLE_SIZE */
  u32 max_size;
  /* dynamic table size update */
  u32 size;
  /* current usage (each entry = 32 + name len + value len) */
  u32 used;
  /* ring buffer */
  hpack_dynamic_table_entry_t *entries;
} hpack_dynamic_table_t;

typedef struct
{
  uword req_insert_count;
  uword delta_base;
  u8 delta_base_sign;
} qpack_decoder_ctx_t;

typedef struct
{
  union
  {
    struct
    {
      u32 header_table_size;
      u32 max_concurrent_streams;
    };
    u64 qpack_max_table_capacity;
  };
  union
  {
    struct
    {
      u32 max_header_list_size;
      i32 initial_window_size;
    };
    u64 max_field_section_size;
  };
  union
  {
    u32 max_frame_size;
    u64 qpack_blocked_streams;
  };
  u8 enable_connect_protocol;
  u8 h3_datagram;
  u8 enable_push;
} http_conn_settings_t;

typedef enum http_capsule_rx_state_ : u8
{
  HTTP_CAPSULE_RX_TYPE,
  HTTP_CAPSULE_RX_LENGTH,
  HTTP_CAPSULE_RX_CONTEXT_ID,
  HTTP_CAPSULE_RX_PAYLOAD,
  HTTP_CAPSULE_RX_SKIP,
} http_capsule_rx_state_t;

typedef struct
{
  u64 value_left;
  u8 varint[HTTP_VARINT_MAX_LEN];
  u8 varint_len;
  u8 is_datagram;
  http_capsule_rx_state_t state;
  u16 payload_len;
} http_capsule_rx_ctx_t;

static_always_inline bool
http_capsule_rx_at_boundary (const http_capsule_rx_ctx_t *rx)
{
  return rx->state == HTTP_CAPSULE_RX_TYPE && !rx->varint_len;
}

always_inline u64
http_capsule_read_varint (http_capsule_rx_ctx_t *rx, u8 **pos, u8 *end)
{
  if (*pos == end)
    return HTTP_INVALID_VARINT;

  if (rx->varint_len == 0)
    {
      u64 value = http_decode_varint (pos, end);
      if (value != HTTP_INVALID_VARINT)
	return value;
    }

  u8 first = rx->varint_len ? rx->varint[0] : **pos;
  u8 width = 1 << (first >> 6);
  u8 n_read = clib_min (width - rx->varint_len, end - *pos);

  clib_memcpy_fast (rx->varint + rx->varint_len, *pos, n_read);
  rx->varint_len += n_read;
  *pos += n_read;
  if (rx->varint_len < width)
    return HTTP_INVALID_VARINT;

  u8 *p = rx->varint;
  rx->varint_len = 0;
  return http_decode_varint (&p, p + width);
}

/* Start with a zero-initialized rx context. Advance *pos over header bytes and
 * retain state across chunks. On success or skip, value_left is the number of
 * bytes left to deliver or skip. On success, payload_len records the full UDP
 * payload length for the FIFO record.
 */
always_inline http_capsule_error_t
http_capsule_parse_header (http_capsule_rx_ctx_t *rx, u8 **pos, u8 *end, u8 is_draft03)
{
  u64 value;

  if (rx->state == HTTP_CAPSULE_RX_TYPE)
    {
      value = http_capsule_read_varint (rx, pos, end);
      if (value == HTTP_INVALID_VARINT)
	return HTTP_CAPSULE_INCOMPLETE;
      rx->is_datagram = value == HTTP_CAPSULE_TYPE_DATAGRAM;
      rx->state = HTTP_CAPSULE_RX_LENGTH;
    }

  if (rx->state == HTTP_CAPSULE_RX_LENGTH)
    {
      value = http_capsule_read_varint (rx, pos, end);
      if (value == HTTP_INVALID_VARINT)
	return HTTP_CAPSULE_INCOMPLETE;
      rx->value_left = value;
      if (!rx->is_datagram || value == 0)
	goto skip;
      if (!is_draft03)
	rx->state = HTTP_CAPSULE_RX_CONTEXT_ID;
    }

  if (rx->state == HTTP_CAPSULE_RX_CONTEXT_ID)
    {
      u8 *start = *pos;
      u8 *context_end = start + clib_min (rx->value_left, (u64) (end - start));

      value = http_capsule_read_varint (rx, pos, context_end);
      rx->value_left -= *pos - start;
      if (value == HTTP_INVALID_VARINT && rx->value_left != 0)
	return HTTP_CAPSULE_INCOMPLETE;
      if (value != 0 || rx->value_left == 0)
	goto skip;
    }

  if (rx->value_left > HTTP_UDP_PAYLOAD_MAX_LEN)
    return HTTP_CAPSULE_INVALID;
  rx->payload_len = rx->value_left;
  rx->state = HTTP_CAPSULE_RX_PAYLOAD;
  return HTTP_CAPSULE_NO_ERROR;

skip:
  rx->varint_len = 0;
  rx->state = HTTP_CAPSULE_RX_SKIP;
  return HTTP_CAPSULE_SKIP;
}

enum
{
  HTTP2_CAPSULE_TX_HEADER,
  HTTP2_CAPSULE_TX_PAYLOAD,
  HTTP2_CAPSULE_TX_START,
};

typedef struct
{
  u8 hdr_left;
  u8 hdr_offset;
  u16 payload_left; /* we can't send more than 65527 bytes */
  u32 padding : 30;
  u32 state : 2;
} http2_capsule_tx_ctx_t;

typedef enum
{
  HTTP2_RX_EXPECT_CLIENT_PREFACE,
  HTTP2_RX_EXPECT_PEER_SETTINGS,
  HTTP2_RX_EXPECT_CONTINUATION,
  HTTP2_RX_EXPECT_DEFAULT,
  HTTP2_RX_EXPECT_STATE_NUM,
} http2_rx_expect_t;

STATIC_ASSERT (HTTP2_RX_EXPECT_STATE_NUM <= 4, "no more than 4 http2 rx expect states allowed");

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  /* Each worker owns its count, listener references are dropped under the barrier. */
  u32 refcnt;
  u32 tcp_connect_rx_deq_threshold;
  http_endpt_cfg_flags_t endpt_flags;
  session_handle_t app_listener_handle;
  u8 *app_name;
  u8 *h3_alt_svc_port;
} http_listener_metadata_t;

/* Pending datagram lengths stay local to the logged request. */
typedef struct
{
  u32 udp_rx_staged_bytes;
  u32 udp_tx_payload_len;
  http_access_log_record_t record;
} http_access_log_t;

typedef enum : u8
{
  HTTP1_CONNECTION_OPTION_START = 0,
  HTTP1_CONNECTION_CLOSE = 1 << 0,
  HTTP1_CONNECTION_UPGRADE = 1 << 1,
  HTTP1_CONNECTION_OPTION_SKIP,
} http1_connection_option_t;

typedef struct
{
  http1_connection_option_t option : 2;
  u8 matched : 3;
  u8 options : 2;
} http1_connection_value_t;

static inline u8
http1_connection_value_options (const http1_connection_value_t *value)
{
  if ((value->option == HTTP1_CONNECTION_CLOSE && value->matched == sizeof ("close") - 1) ||
      (value->option == HTTP1_CONNECTION_UPGRADE && value->matched == sizeof ("upgrade") - 1))
    return value->options | value->option;

  return value->options;
}

static inline void
http1_connection_value_parse (http1_connection_value_t *value, const u8 *p, u32 len)
{
  static const http_token_t close = { http_token_lit ("close") };
  static const http_token_t upgrade = { http_token_lit ("upgrade") };
  const u8 *end = p + len;

  for (; p < end; p++)
    {
      u8 c = *p;
      if (c == ',')
	{
	  value->options = http1_connection_value_options (value);
	  value->option = HTTP1_CONNECTION_OPTION_START;
	  value->matched = 0;
	  continue;
	}
      if (value->option == HTTP1_CONNECTION_OPTION_SKIP)
	continue;

      bool ows = c == ' ' || c == '\t';
      u8 lower = c | 0x20;
      if (value->option == HTTP1_CONNECTION_OPTION_START)
	{
	  if (ows)
	    continue;
	  if (lower == 'c')
	    value->option = HTTP1_CONNECTION_CLOSE;
	  else if (lower == 'u')
	    value->option = HTTP1_CONNECTION_UPGRADE;
	  else
	    {
	      value->option = HTTP1_CONNECTION_OPTION_SKIP;
	      continue;
	    }
	}

      const http_token_t *option = value->option == HTTP1_CONNECTION_CLOSE ? &close : &upgrade;
      if (value->matched < option->len && lower == option->base[value->matched])
	value->matched++;
      else if (!ows || value->matched != option->len)
	value->option = HTTP1_CONNECTION_OPTION_SKIP;
    }
}

typedef struct http_ctx_
{
  union
  {
    transport_connection_t connection;
    struct
    {
      http_ctx_id_t c_http_ctx_id;
      u32 timer_expiry_slot; /* One-based index in the wheel's current expiration batch. */
    };
  };
#define hc_tc_session_handle c_http_ctx_id.tc_session_handle
#define hc_tl_handle_tcp     c_http_ctx_id.tl_handle_tcp
#define hc_tl_handle_quic    c_http_ctx_id.tl_handle_quic
#define hc_pa_wrk_index	     c_http_ctx_id.parent_app_wrk_index
#define hc_pa_session_handle c_http_ctx_id.app_session_handle
#define hc_pa_app_api_ctx    c_http_ctx_id.parent_app_api_ctx
#define hc_ho_index	     c_http_ctx_id.ho_index
#define hc_http_conn_index   c_http_ctx_id.http_connection_index
#define hc_app_rx_fifo_size  c_http_ctx_id.app_rx_fifo_size
#define hc_timeout	     c_http_ctx_id.timeout
#define hc_parent_req_index  c_http_ctx_id.parent_req_index
#define hc_hc_index	     connection.c_index
#define hr_pa_wrk_index	     c_http_ctx_id.parent_app_wrk_index
#define hr_hc_index	     c_http_ctx_id.hc_index
#define hr_req_handle	     connection.c_index

  /* HTTP/3 connection list head or pending request link. */
  clib_llist_anchor_t access_log_requests;

  union
  {
    struct
    {
      /* transport connection/stream */
      http_conn_flags_t flags;
      http_version_t version : 3; /* HTTP_VERSION_NA is 7 */
      u8 ts_tx_fifo_blocked : 1;
      u8 h2_conn_window_blocked : 1;
      u8 rx_headers_blocked : 1;
      http_conn_state_t state : HTTP_CONN_STATE_BITS;
      u8 is_draining : 1;
      u8 version_pending : 1;
      u8 closed_by_transport : 1;
      u32 timer_handle;
      u8 *app_name;
      u8 *host;
      union
      {
	http_listener_metadata_t *metadata;
	http_listener_metadata_t **metadata_by_thread;
      } listener_data;
#define hc_listener_metadata  listener_data.metadata
#define hl_metadata_by_thread listener_data.metadata_by_thread
#define hc_h3_alt_svc_port    listener_data.metadata->h3_alt_svc_port
      u64 access_log_connection_id;
      u64 access_log_request_id;
      http_conn_settings_t peer_settings;
      http_conn_settings_t settings;
      union
      {
	struct
	{
	  /* http1 */
	  f64 http1_rx_fifo_retry_deadline;
	  u32 http1_rx_fifo_retry_delay;
	};
	struct
	{
	  /* http2 */
	  u32 last_opened_stream_id;	/* host order */
	  u32 last_processed_stream_id; /* network order */
	  u32 continuation_stream_id;	/* network order */
	  u32 peer_window;
	  u32 our_window;
	  u32 tx_continuation_stream_id; /* network order */
	  u32 req_num : 30;
	  u32 rx_expect : 2;
	  clib_llist_index_t pending_ctrl_frames; /* pending control frames */
	  clib_llist_index_t new_tx_streams; /* headers */
	  clib_llist_index_t old_tx_streams; /* data */
	  clib_llist_anchor_t sched_list;
	  uword *req_by_stream_id; /* wire IDs and tagged keys for idle client sessions */
	  u8 *unparsed_headers; /* temporary storing rx fragmented headers */
	  u8 *unsent_headers;	/* temporary storing tx fragmented headers */
	  hpack_dynamic_table_t decoder_dynamic_table;
	};
	struct
	{
	  /* http3 */
	  u32 our_ctrl_stream_index;
	  u32 peer_ctrl_stream_index;
	  u32 peer_decoder_stream_index;
	  u32 peer_encoder_stream_index;
	  u32 http_req_index;
	  qpack_decoder_ctx_t qpack_decoder_ctx;
	  u64 peer_max_push_id; /* HTTP_INVALID_VARINT until MAX_PUSH_ID is received */
	  u64 peer_goaway_id;	/* HTTP_INVALID_VARINT until GOAWAY is received */
	};
      };
    };
    struct
    {
      /* request (app session) */
      http_buffer_t tx_buf; /* message body from app to be sent */
      u32 control_data_len; /* start line / pseudo-headers + headers */
      u32 content_len_header_index;
      http_status_code_t status_code;
      http_req_method_t method;
      http_req_state_t req_state; /* state-machine state */
      http_req_flags_t req_flags;
      http_upgrade_proto_t upgrade_proto;
      u32 target_path_offset;
      u32 target_query_offset;
      u16 target_path_len;
      u16 target_query_len;
      u8 *target;
      http_field_line_t *headers;
      http_access_log_t *access_log;
      f64 access_log_start_time;
      /* Receive state for ordinary HTTP messages and capsule tunnels. */
      union
      {
	struct
	{
	  u64 to_recv; /* remaining bytes of body to receive from transport */
	  u32 headers_offset;
	  u32 headers_len;
	  u64 body_len;
	};
	u64 h1_capsule_skip_left;
	http_capsule_rx_ctx_t capsule_rx;
      };
      union
      {
	struct
	{
	  /* http1 */
	  u32 body_offset;
	  u32 rx_buf_offset; /* current offset during parsing */
	  u32 http1_rx_staged_len; /* unpublished bytes after reserved http_msg_t */
	  u8 http1_parse_state : 4;
	  u8 http1_close_after_response : 1;
	  u8 status_is_continue : 1;
	  u8 http1_peer_close : 1;
	  u8 http1_peer_upgrade : 1;
	  u8 http1_parsing_connection : 1;
	  u8 http1_header_retry_pending : 1;
	  u8 http1_minor_version;
	  http1_connection_value_t http1_connection_value;
	  u32 target_authority_offset;
	  u32 target_authority_len;
	  u32 host_header_index;
	  u32 upgrade_header_index;
	  u32 transfer_encoding_header_index;
	  u32 expect_header_index;
	  http_target_form_t target_form;
	  http_url_scheme_t scheme;
	  http1_chunked_decoder_t chunked_decoder;
	};
	struct
	{
	  /* http2 */
	  http2_stream_state_t stream_state;
	  http_req_state_t app_reply_next_state;
	  u32 stream_id;	  /* network order */
	  i32 peer_stream_window; /* can become negative after settings change */
	  u32 our_stream_window;
	  u32 tunnel_rx_staged_len; /* unpublished CONNECT bytes or complete datagram records */
	  u32 payload_len;
	  u8 *payload;
	  clib_llist_anchor_t stream_sched_list;
	  int (*dispatch_headers_cb) (struct http_ctx_ *req, struct http_ctx_ *hc, u8 *n_emissions,
				      clib_llist_index_t *next_ri);
	  int (*dispatch_data_cb) (struct http_ctx_ *req, struct http_ctx_ *hc, u8 *n_emissions);
	  u8 capsule_header_tx[HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD];
	  http2_capsule_tx_ctx_t capsule_ctx_tx;
	};
	struct
	{
	  /* http3 */
	  http3_stream_type_t stream_type;
	  http3_frame_header_t fh;
	  u32 (*transport_rx_cb) (struct http_ctx_ *sctx, struct http_ctx_ *stream);
	  void (*app_closed_cb) (struct http_ctx_ *sctx, struct http_ctx_ *stream, u8 is_shutdown);
	  u8 stream_reuse_pending;
	  u8 response_is_informational;
	};
      };
    };
  };
} http_ctx_t;

static_always_inline bool
http_access_log_is_enabled (const http_ctx_t *hc)
{
  return (hc->flags & HTTP_CONN_F_IS_SERVER) &&
	 (hc->hc_listener_metadata->endpt_flags & HTTP_ENDPT_CFG_F_ACCESS_LOG);
}

static_always_inline void
http_conn_stat_inc_for_ctx (const http_ctx_t *hc, http_conn_stat_t stat)
{
  http_version_t version = hc->version_pending ? HTTP_VERSION_NA : hc->version;

  http_conn_stat_inc (hc->c_thread_index, version, stat);
}

STATIC_ASSERT_FITS_IN (http_ctx_t, timer_expiry_slot, TRANSPORT_CONN_ID_LEN);

static_always_inline bool
http_req_is_tcp_connect (const http_ctx_t *req)
{
  return req->method == HTTP_REQ_CONNECT && req->upgrade_proto == HTTP_UPGRADE_PROTO_NA;
}

static_always_inline bool
http_req_is_tcp_tunnel (const http_ctx_t *req)
{
  return req->req_state == HTTP_REQ_STATE_TUNNEL && http_req_is_tcp_connect (req);
}

static_always_inline http_req_state_t
http_req_connect_tunnel_state (const http_ctx_t *hc, const http_ctx_t *req)
{
  if (hc->flags & HTTP_CONN_F_UDP_TUNNEL_DGRAM)
    {
      if (req->upgrade_proto == HTTP_UPGRADE_PROTO_CONNECT_UDP)
	return HTTP_REQ_STATE_UDP_TUNNEL;
      if (req->req_flags & HTTP_REQ_F_CONNECT_UDP_DRAFT03)
	return HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03;
    }
  return HTTP_REQ_STATE_TUNNEL;
}

typedef struct
{
  u8 has_body;
  u8 streaming;
  u8 send_content_length;
} http_reply_framing_t;

static_always_inline bool
http_status_is_success (http_status_code_t code)
{
  return code >= HTTP_STATUS_OK && code < HTTP_STATUS_MULTIPLE_CHOICES;
}

/* Representation length is independent of payload buffering and EOF handling. */
always_inline int
http_reply_get_framing (const http_ctx_t *req, const http_msg_t *msg, http_reply_framing_t *f)
{
  const u8 head = req->method == HTTP_REQ_HEAD;
  const u8 unknown_length = msg->data.type == HTTP_MSG_DATA_STREAMING;
  const u8 informational = msg->code < HTTP_STATUS_OK;
  const u8 no_content = msg->code == HTTP_STATUS_NO_CONTENT;
  const u8 reset_content = msg->code == HTTP_STATUS_RESET_CONTENT;
  const u8 not_modified = msg->code == HTTP_STATUS_NOT_MODIFIED;
  const u8 bodyless_status = informational || no_content || reset_content || not_modified;
  const u8 tunnel =
    (req->req_flags & HTTP_REQ_F_IS_TUNNEL) &&
    (http_status_is_success (msg->code) || msg->code == HTTP_STATUS_SWITCHING_PROTOCOLS);

  *f = (http_reply_framing_t) {};
  if (tunnel)
    return unknown_length || msg->data.body_len ? -1 : 0;

  if ((unknown_length || informational || no_content || reset_content) && msg->data.body_len)
    return -1;
  /* Unknown-length HEAD responses carry no payload, including status 304. */
  if (unknown_length && bodyless_status && (!head || informational))
    return -1;

  f->streaming = unknown_length && !head;
  f->has_body = !head && !bodyless_status && (f->streaming || msg->data.body_len);
  f->send_content_length = !unknown_length && !informational && !no_content;
  return 0;
}

#define http_ctx_is_stream(_hc)                                                                    \
  ((_hc)->flags & (HTTP_CONN_F_UNIDIRECTIONAL_STREAM | HTTP_CONN_F_BIDIRECTIONAL_STREAM))

typedef enum http_ctrl_msg_type_ : u8
{
  HTTP_CTRL_MSG_ACK_SETTINGS,
  HTTP_CTRL_MSG_PING_RESPONSE,
  HTTP_CTRL_MSG_WIN_UPDATE,
  HTTP_CTRL_MSG_RST_STREAM,
  HTTP_CTRL_MSG_END_STREAM,
  HTTP_CTRL_MSG_CONTINUE,
} http_ctrl_msg_type_t;

typedef struct
{
  clib_llist_anchor_t sched_list;
  union
  {
    u8 ping_payload[HTTP2_PING_PAYLOAD_LEN];
    struct
    {
      u32 stream_id;
      u32 error;
    };
  };
  http_ctrl_msg_type_t msg_type;
} http_ctrl_msg_t;

typedef struct http_worker_
{
  http_ctx_t *ctx_pool;
  http_ctrl_msg_t *ctrl_msg_pool;
  uword *h2_pending_end_streams; /* (connection index, stream ID) -> control message index */
  u8 *header_list; /* buffer for headers decompression */
  clib_llist_index_t sched_head;
  u32 h2_n_sessions;
  http_wrk_stats_t stats;
  clib_timebase_t timebase; /* uses this thread's clock */
  vlib_main_t *vm;
  u32 n_timers;
  u32 n_pending_timers;
  u32 timer_expiry_cursor;
  u32 timer_dispatch_loop;
  bool timer_dispatch_queued;
  tw_timer_wheel_1t_3w_1024sl_ov_t timer_wheel;
} http_worker_t;

typedef struct http_main_
{
  http_worker_t *wrk;
  u32 *postponed_ho_free;
  u32 *ho_free_list;
  u32 app_index;

  u8 **rx_bufs;
  u8 **tx_bufs;
  u8 **app_header_lists;

  http_status_code_t *sc_by_u16;
  /*
   * Runtime config
   */
  u8 is_init;

  /*
   * Config
   */
  u64 first_seg_size;
  u64 add_seg_size;
  u32 fifo_size;
  u32 access_log_backlog_limit; /* queued collector chunks per worker */

  /* http/1 */
  u32 h1_max_header_list_size;
  /* http/2 */
  http_conn_settings_t h2_settings;
  /* http/3 */
  http_conn_settings_t h3_settings;
} http_main_t;

typedef struct http_engine_vft_
{
  const char *name;
  transport_connection_t *(*req_get_connection) (
    u32 req_index, clib_thread_index_t thread_index);
  u8 *(*format_req) (u8 *s, va_list *args);
  void (*app_tx_callback) (http_ctx_t *hc, u32 req_index, transport_send_params_t *sp);
  void (*send_continue) (http_ctx_t *hc, http_ctx_t *req);
  void (*app_rx_evt_callback) (http_ctx_t *hc, u32 req_index, clib_thread_index_t thread_index);
  void (*app_close_callback) (http_ctx_t *hc, u32 req_index, clib_thread_index_t thread_index,
			      u8 is_shutdown);
  void (*app_reset_callback) (http_ctx_t *hc, u32 req_index, clib_thread_index_t thread_index);
  int (*transport_connected_callback) (http_ctx_t *hc);
  void (*transport_rx_callback) (http_ctx_t *hc);
  void (*transport_close_callback) (http_ctx_t *hc, bool is_timeout);
  bool (*transport_conn_closed_callback) (http_ctx_t *hc); /* optional */
  void (*transport_reset_callback) (http_ctx_t *hc);
  void (*transport_conn_reschedule_callback) (http_ctx_t *hc);
  int (*transport_stream_accept_callback) (http_ctx_t *stream, http_ctx_t *hc);
  void (*transport_stream_close_callback) (http_ctx_t *stream);
  void (*transport_stream_closed_callback) (http_ctx_t *stream);
  void (*transport_stream_reset_callback) (http_ctx_t *stream);
  void (*conn_accept_callback) (http_ctx_t *hc);
  int (*conn_connect_stream_callback) (http_ctx_t *hc, u32 *req_index); /* optional */
  void (*conn_cleanup_callback) (http_ctx_t *hc);
  void (*stream_cleanup_callback) (http_ctx_t *stream);
  uword (*unformat_cfg_callback) (unformat_input_t *input); /* optional */
} http_engine_vft_t;

extern http_engine_vft_t *http_vfts;

void http_register_engine (const http_engine_vft_t *vft,
			   http_version_t version);

/* HTTP state machine result */
typedef enum http_sm_result_t_
{
  HTTP_SM_STOP = 0,
  HTTP_SM_CONTINUE = 1,
  HTTP_SM_RX_FIFO_EGROW = 2,
  HTTP_SM_ERROR = -1,
} http_sm_result_t;

typedef http_sm_result_t (*http_sm_handler) (http_ctx_t *hc, http_ctx_t *req,
					     transport_send_params_t *sp);

#define expect_char(c)                                                                             \
  if (*p++ != (c))                                                                                 \
    {                                                                                              \
      HTTP_DBG_DETAIL ("unexpected character");                                                    \
      return -1;                                                                                   \
    }

#define parse_int(val, mul)                                                                        \
  do                                                                                               \
    {                                                                                              \
      if (!isdigit (*p))                                                                           \
	{                                                                                          \
	  HTTP_DBG_DETAIL ("expected digit");                                                      \
	  return -1;                                                                               \
	}                                                                                          \
      (val) += (mul) * (*p++ - '0');                                                               \
    }                                                                                              \
  while (0)

#define http_field_line_value_token(_fl, _req, _rx_buf)                       \
  (const char *) ((_rx_buf) + (_req)->headers_offset + (_fl)->value_offset),  \
    (_fl)->value_len

extern http_main_t http_main;

static_always_inline http_worker_t *
http_worker_get (clib_thread_index_t thread_index)
{
  return &http_main.wrk[thread_index];
}

static_always_inline http_wrk_stats_t *
http_worker_get_stats (clib_thread_index_t thread_index)
{
  return &http_worker_get (thread_index)->stats;
}

/* Log worker-pool indices as decimal thread:index pairs. A missing index prints as '-'. */
static inline u8 *__clib_va_args ("u32, u32") format_http_ctx_index (u8 *s, va_list *va)
{
  u32 thread_index = va_arg (*va, u32);
  u32 index = va_arg (*va, u32);

  if (index == SESSION_INVALID_INDEX)
    return format (s, "-");
  return format (s, "%u:%u", thread_index, index);
}

#define HTTP_CTX_INDEX_FMT_ARGS(_thread, _index)                                                   \
  format_http_ctx_index, (u32) (_thread), (u32) (_index)
#define HTTP_CTX_FMT_ARGS(_ctx)                                                                    \
  HTTP_CTX_INDEX_FMT_ARGS ((_ctx)->c_thread_index, (_ctx)->hc_hc_index)
#define HTTP_REQ_FMT_ARGS(_req)                                                                    \
  HTTP_CTX_INDEX_FMT_ARGS ((_req)->c_thread_index,                                                 \
			   ((http_req_handle_t) (_req)->hr_req_handle).req_index)

u8 *format_http_req_state (u8 *s, va_list *va);
u8 *format_http_conn_state (u8 *s, va_list *args);
u8 *format_http_conn_flags (u8 *s, va_list *args);
u8 *format_http_req_flags (u8 *s, va_list *args);
u8 *format_http_transport_connection (u8 *s, va_list *args);
u8 *format_http_transport_listener (u8 *s, va_list *args);
u8 *format_http_transport_half_open (u8 *s, va_list *args);
u8 *format_http_time_now (u8 *s, va_list *args);

u32 http_ctx_alloc_w_thread (clib_thread_index_t thread_index);
http_ctx_t *http_ctx_get_w_thread (u32 hc_index, clib_thread_index_t thread_index);
http_ctx_t *http_ctx_get_w_thread_if_valid (u32 hc_index, clib_thread_index_t thread_index);
http_ctx_t *http_listener_get (u32 lhc_index);
u32 http_hc_index_get_by_req_index (u32 req_index, clib_thread_index_t thread_index);
void http_ctx_free (http_ctx_t *hc);
void http_ctx_free_w_index (u32 hc_index, clib_thread_index_t thread_index);
void http_req_free (transport_connection_t *tc);

http_ctx_t *http_ho_conn_get (u32 ho_hc_index);

/**
 * Disconnect HTTP connection.
 *
 * @param hc HTTP connection to disconnect.
 */
void http_disconnect_transport (http_ctx_t *hc);

/**
 * Shutdown HTTP connection.
 *
 * Close TX side of the underlying transport.
 *
 * @param hc HTTP connection to shutdown.
 */
void http_shutdown_transport (http_ctx_t *hc);

/**
 * Convert numeric representation of status code to @c http_status_code_t.
 *
 * @param status_code Status code within the range of 100 to 599, inclusive.
 *
 * @return Registered status code or in case of unrecognized status code as
 * equivalent to the x00 status code of that class.
 */
http_status_code_t http_sc_by_u16 (u16 status_code);

/**
 * Read header list sent by app.
 *
 * @param req HTTP request.
 * @param msg HTTP msg sent by app.
 *
 * @return Pointer to the header list.
 *
 * @note For immediate processing, not for buffering.
 */
u8 *http_get_app_header_list (http_ctx_t *req, http_msg_t *msg);

#define http_tx_buf(_hc) (http_main.tx_bufs[(_hc)->c_thread_index])

/**
 * Get pre-allocated RX buffer/vector.
 *
 * @param hc HTTP connection.
 *
 * @return Pointer to the vector.
 *
 * @note Vector length is reset to zero, use as temporary storage.
 * @warning Do not resize vector.
 *
 */
u8 *http_get_rx_buf (http_ctx_t *hc);

/**
 * Get pre-allocated RX buffer/vector and make sure it is long enough.
 *
 * @param hc  HTTP connection.
 * @param len Expected buffer length.
 *
 * @return Pointer to the vector.
 *
 * @warning Do not resize vector.
 */
u8 *http_get_rx_buf_len (http_ctx_t *hc, u32 len);

/**
 * Read request target path, and authority if any, sent by app.
 *
 * @param req HTTP request.
 * @param msg HTTP msg sent by app.
 * @param authority Request authority, replaced by the one the app named, if any. May be 0.
 * @param authority_len Request authority length.
 *
 * @return Pointer to the target path.
 *
 * @note Valid only with request lifetime.
 */
u8 *http_get_app_target (http_ctx_t *req, http_msg_t *msg, u8 **authority, u32 *authority_len);

/**
 * Initialize per-request HTTP TX buffer.
 *
 * @param req HTTP request.
 * @param msg HTTP msg sent by app.
 *
 * @note STREAMING uses a FIFO buffer with an internal unlimited length.
 */
void http_req_tx_buffer_init (http_ctx_t *req, const http_msg_t *msg);

int http_req_notify_continue (http_ctx_t *req);
u8 http_req_read_app_continue (http_ctx_t *hc, http_ctx_t *req, transport_send_params_t *sp);

static_always_inline bool
http_req_has_queued_request (http_ctx_t *req, u32 queued_bytes)
{
  if (!req->tx_buf.vft)
    return queued_bytes != 0;
  if (req->req_flags & HTTP_REQ_F_TX_STREAMING)
    return false;

  u64 upload_bytes =
    req->tx_buf.type == HTTP_BUFFER_PTR ? sizeof (uword) : http_buffer_bytes_left (&req->tx_buf);
  return queued_bytes > upload_bytes;
}

static_always_inline void
http_req_set_tx_expect (http_ctx_t *req, const http_msg_t *msg)
{
  bool flushed = req->req_flags & HTTP_REQ_F_TX_FLUSH_PENDING;
  req->req_flags &= ~(HTTP_REQ_F_TX_EXPECT_CONTINUE | HTTP_REQ_F_RX_CONTINUE_REPORTED |
		      HTTP_REQ_F_TX_PTR_WAIT_CONTINUE | HTTP_REQ_F_TX_FLUSH_PENDING);
  if ((req->req_flags & HTTP_REQ_F_IS_TUNNEL) ||
      (!msg->data.body_len && msg->data.type != HTTP_MSG_DATA_STREAMING) ||
      !(msg->data.flags & HTTP_MSG_DATA_F_EXPECT_CONTINUE))
    return;
  req->req_flags |= HTTP_REQ_F_TX_EXPECT_CONTINUE;
  if (msg->data.type == HTTP_MSG_DATA_PTR && !flushed)
    req->req_flags |= HTTP_REQ_F_TX_PTR_WAIT_CONTINUE;
}

static_always_inline u8
http_req_rx_body_pending (const http_ctx_t *req)
{
  return !(req->req_flags & (HTTP_REQ_F_IS_TUNNEL | HTTP_REQ_F_RX_EOF)) &&
	 (req->to_recv || (req->req_flags & HTTP_REQ_F_RX_STREAMING));
}

static_always_inline void
http_body_stat_add (const http_ctx_t *hc, http_stat_direction_t direction, http_body_stat_t stat,
		    u32 value)
{
  bool is_server = (hc->flags & HTTP_CONN_F_IS_SERVER) != 0;
  http_body_flow_t flow;

  if (direction == HTTP_STAT_SENT)
    flow = is_server ? HTTP_BODY_RESPONSE_SENT : HTTP_BODY_REQUEST_SENT;
  else
    flow = is_server ? HTTP_BODY_REQUEST_RECEIVED : HTTP_BODY_RESPONSE_RECEIVED;

  http_worker_get_stats (hc->c_thread_index)->bodies[hc->version][flow][stat] += value;
}

static_always_inline void
http_access_log_body_bytes_add (http_ctx_t *req, http_stat_direction_t direction, u32 bytes)
{
  if (PREDICT_FALSE (req->access_log != 0))
    {
      http_access_log_record_t *record = &req->access_log->record;
      if (record->flags & HTTP_ACCESS_LOG_F_UDP_PAYLOAD_UNAVAILABLE)
	return;
      if (direction == HTTP_STAT_RECEIVED)
	record->request_body_bytes += bytes;
      else
	record->response_body_bytes += bytes;
    }
}

static_always_inline void
http_access_log_set_udp_format (http_ctx_t *req, bool draft03)
{
  if (PREDICT_FALSE (req->access_log != 0))
    req->access_log->record.flags |=
      draft03 ? HTTP_ACCESS_LOG_F_UDP_CAPSULE_DRAFT03 : HTTP_ACCESS_LOG_F_UDP_CAPSULE_RFC9297;
}

static_always_inline void
http_access_log_accept_tunnel (http_ctx_t *req, http_req_state_t state)
{
  if (PREDICT_FALSE (req->access_log != 0) && state == HTTP_REQ_STATE_TUNNEL &&
      (req->access_log->record.flags & HTTP_ACCESS_LOG_F_UDP_CAPSULE_FORMAT))
    req->access_log->record.flags |= HTTP_ACCESS_LOG_F_UDP_PAYLOAD_UNAVAILABLE;
}

static_always_inline void
http_body_bytes_add (const http_ctx_t *hc, http_ctx_t *req, http_stat_direction_t direction,
		     u32 bytes)
{
  http_body_stat_add (hc, direction, HTTP_BODY_STAT_BYTES, bytes);
  http_access_log_body_bytes_add (req, direction, bytes);
}

static_always_inline void
http_access_log_response_end (http_ctx_t *req, bool aborted)
{
  if (PREDICT_FALSE (req->access_log != 0))
    http_access_log_finish (req, aborted || !req->access_log->record.status_code ?
				   HTTP_ACCESS_LOG_OUTCOME_ABORTED :
				   HTTP_ACCESS_LOG_OUTCOME_COMPLETED);
}

static_always_inline void
http_body_start_rx (http_ctx_t *req)
{
  if (!(req->req_flags & HTTP_REQ_F_IS_TUNNEL) &&
      (req->body_len || (req->req_flags & HTTP_REQ_F_RX_STREAMING)))
    req->req_flags |= HTTP_REQ_F_RX_BODY_PENDING;
}

static_always_inline void
http_body_finish (const http_ctx_t *hc, http_ctx_t *req, http_stat_direction_t direction,
		  http_body_stat_t stat)
{
  http_req_flags_t pending =
    direction == HTTP_STAT_SENT ? HTTP_REQ_F_TX_BODY_PENDING : HTTP_REQ_F_RX_BODY_PENDING;

  if (req->req_flags & pending)
    {
      req->req_flags &= ~pending;
      http_body_stat_add (hc, direction, stat, 1);
    }
}

static_always_inline void
http_body_abort (const http_ctx_t *hc, http_ctx_t *req)
{
  http_body_finish (hc, req, HTTP_STAT_RECEIVED, HTTP_BODY_STAT_ABORTED);
  http_body_finish (hc, req, HTTP_STAT_SENT, HTTP_BODY_STAT_ABORTED);
}

always_inline void
http_req_app_close (http_ctx_t *req, u8 is_shutdown)
{
  req->req_flags |= HTTP_REQ_F_TX_EOF;
  if (!is_shutdown)
    req->req_flags |= HTTP_REQ_F_APP_CLOSED;
}

always_inline int
http_req_tx_streaming_pending (http_ctx_t *req)
{
  return (req->req_flags & HTTP_REQ_F_TX_STREAMING) && req->tx_buf.vft;
}

always_inline int
http_req_rx_mark_eof (http_ctx_t *req)
{
  if (req->req_flags & HTTP_REQ_F_RX_EOF)
    return 0;
  req->req_flags |= HTTP_REQ_F_RX_EOF;
  return 1;
}

/**
 * Open new stream on existing transport connection.
 *
 * @param parent_index      Parent connection index.
 * @param thread_index      Thread index.
 * @param is_unidirectional Stream can be unidirectional or bidirectional.
 * @param stream            Opened stream ctx.
 *
 * @return @c 0 if stream was opened, non-zero value otherwise.
 */
int http_connect_transport_stream (u32 parent_index, clib_thread_index_t thread_index,
				   u8 is_unidirectional, http_ctx_t **stream);

/**
 * Reset stream.
 *
 * @param stream Stream ctx.
 */
void http_reset_transport_stream (http_ctx_t *stream);

/** Stop receiving without closing TX or releasing the transport session. */
int http_cancel_transport_stream_rx (http_ctx_t *stream, u64 error_code);

/**
 * Close stream.
 *
 * @param stream Stream ctx.
 */
void http_close_transport_stream (http_ctx_t *stream);

/**
 * Close stream for sending.
 *
 * @param stream Stream ctx.
 */
void http_half_close_transport_stream (http_ctx_t *stream);

/**
 * Change state of given HTTP request.
 *
 * @param req   HTTP request.
 * @param state New state.
 */
always_inline void
http_req_state_change (http_ctx_t *req, http_req_state_t state)
{
  HTTP_DBG_LIFECYCLE ("req=%U changing http req state: %U -> %U", HTTP_REQ_FMT_ARGS (req),
		      format_http_req_state, req->req_state, format_http_req_state, state);
  ASSERT (req->req_state != HTTP_REQ_STATE_TUNNEL);
  req->req_state = state;
}

static_always_inline bool
http_req_close_cancelled_fifo (http_ctx_t *req)
{
  if (!(req->req_flags & HTTP_REQ_F_TX_CANCELLED) || req->tx_buf.type != HTTP_BUFFER_FIFO)
    return false;

  /* Late producer bytes can still arrive after the final reply. */
  http_req_rx_mark_eof (req);
  http_req_state_change (req, HTTP_REQ_STATE_IDLE);
  session_transport_closing_notify (&req->connection);
  return true;
}

/**
 * Send RX event to the app worker.
 *
 * @param req HTTP request.
 */
always_inline void
http_app_worker_rx_notify (http_ctx_t *req)
{
  session_t *as;
  app_worker_t *app_wrk;

  as = session_get (req->c_s_index, req->c_thread_index);
  if (!(as->flags & SESSION_F_RX_EVT))
    {
      app_wrk = app_worker_get_if_valid (as->app_wrk_index);
      if (app_wrk)
	{
	  as->flags |= SESSION_F_RX_EVT;
	  app_worker_rx_notify (app_wrk, as);
	}
    }
}

/**
 * Get underlying transport protocol of the HTTP connection.
 *
 * @param hc HTTP connection.
 *
 * @return Transport protocol, @ref transport_proto_t.
 */
always_inline transport_proto_t
http_get_transport_proto (http_ctx_t *hc)
{
  return session_get_transport_proto (
    session_get_from_handle (hc->hc_tc_session_handle));
}

/**
 * Read HTTP msg sent by app.
 *
 * @param req HTTP request.
 * @param msg HTTP msq will be stored here.
 */
always_inline void
http_get_app_msg (http_ctx_t *req, http_msg_t *msg, u8 peek)
{
  session_t *as;
  int rv;

  as = session_get (req->c_s_index, req->c_thread_index);
  if (peek)
    rv = svm_fifo_peek (as->tx_fifo, 0, sizeof (*msg), (u8 *) msg);
  else
    rv = svm_fifo_dequeue (as->tx_fifo, sizeof (*msg), (u8 *) msg);
  ASSERT (rv == sizeof (*msg));
}

typedef struct
{
  u8 *host;
  u32 host_len;
  u32 port;
  u8 has_port;
  u8 is_ip6;
  ip6_address_t ip6;
} http_target_authority_t;

/* Validate the authority on the wire and retain its components for comparison. */
always_inline u8
http_target_authority_parse (u8 *value, u32 len, u8 require_port, u8 allow_userinfo,
			     http_target_authority_t *out)
{
  u8 *p, *end, *host = value;
  clib_memset (out, 0, sizeof (*out));
  if (!len)
    return 0;
  end = value + len;
  p = memchr (value, '@', len);
  if (p)
    {
      if (!allow_userinfo ||
	  http_validate_uri_component (value, p - value, HTTP_URI_COMPONENT_USERINFO, 0))
	return 0;
      host = p + 1;
    }
  if (host == end)
    return 0;
  if (*host == '[')
    {
      u8 *close = memchr (host, ']', end - host);
      if (!close || close - host < 3)
	return 0;
      p = host + 1;
      if (*p == 'v' || *p == 'V')
	{
	  /* IPvFuture = 'v' 1*HEXDIG '.' 1*(unreserved / sub-delims / ':') */
	  u8 *version = ++p;
	  while (p < close && isxdigit (*p))
	    p++;
	  if (p == version || p == close || *p++ != '.' || p == close)
	    return 0;
	  for (; p < close; p++)
	    if (!http_uri_reg_name_char_is_valid (*p) && *p != ':')
	      return 0;
	}
      else
	{
	  if (_http_parse_ip6 (&p, close, &out->ip6) || p != close)
	    return 0;
	  out->is_ip6 = 1;
	}
      out->host_len = close + 1 - host;
      p = close + 1;
    }
  else
    {
      p = memchr (host, ':', end - host);
      if (!p)
	p = end;
      out->host_len = p - host;
      if (!out->host_len ||
	  http_validate_uri_component (host, out->host_len, HTTP_URI_COMPONENT_REG_NAME, 0))
	return 0;
    }
  out->host = host;
  if (p != end)
    {
      if (*p++ != ':')
	return 0;
      out->has_port = p != end;
      if (out->has_port)
	{
	  u16 port;
	  if (_http_parse_port (&p, end, &port) || p != end)
	    return 0;
	  out->port = clib_net_to_host_u16 (port);
	}
    }
  return !require_port || out->has_port;
}

always_inline void
http_set_target_path (http_ctx_t *req, const u8 *rx_buf, const u8 *path, u32 len, u32 query_offset)
{
  req->target_path_offset = req->target_path_len = 0;
  req->target_query_offset = req->target_query_len = 0;
  if (!len)
    return;

  u32 path_offset = path - rx_buf;
  u8 leading_slash = path[0] == '/';
  req->target_path_offset = path_offset + leading_slash;
  req->target_path_len = query_offset - leading_slash;
  if (query_offset < len)
    {
      req->target_query_offset = path_offset + query_offset + 1;
      req->target_query_len = len - query_offset - 1;
    }
}

always_inline int
http_parse_content_length (http_ctx_t *req, u8 *rx_buf)
{
  int i;
  http_field_line_t *field_line;
  u8 *p;
  u64 body_len = 0, digit;

  field_line = vec_elt_at_index (req->headers, req->content_len_header_index);
  if (!field_line->value_len)
    {
      HTTP_DBG_DETAIL ("empty content-length value");
      return -1;
    }
  p = rx_buf + req->headers_offset + field_line->value_offset;
  for (i = 0; i < field_line->value_len; i++)
    {
      /* check for digit */
      if (!isdigit (*p))
	{
	  HTTP_DBG_DETAIL ("expected digit");
	  return -1;
	}
      digit = *p - '0';
      /* check for overflow before multiplication */
      if (body_len > (CLIB_U64_MAX - digit) / 10)
	{
	  HTTP_DBG_DETAIL ("content-length value too big number, overflow");
	  return -1;
	}
      body_len = body_len * 10 + digit;
      p++;
    }

  req->body_len = body_len;

  return 0;
}

always_inline void
http_req_deschedule (http_ctx_t *req, transport_send_params_t *sp)
{
  transport_connection_deschedule (&req->connection);
  sp->flags |= TRANSPORT_SND_F_DESCHED;
}

static_always_inline u8
http_hc_is_valid (u32 hc_index, clib_thread_index_t thread_index)
{
  http_ctx_t *hc;

  hc = http_ctx_get_w_thread (hc_index, thread_index);
  if (hc->c_thread_index != thread_index || hc->hc_hc_index != hc_index)
    return 0;

  if (http_ctx_is_stream (hc) && hc->version != HTTP_VERSION_3)
    return 0;

  return 1;
}

/* Abstraction of app session fifo operations */

always_inline u32
http_io_as_fifo_size (http_ctx_t *req, u8 is_rx)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  if (is_rx)
    return svm_fifo_size (as->rx_fifo);
  else
    return svm_fifo_size (as->tx_fifo);
}

always_inline void
http_io_as_note_fifo_blocked (http_ctx_t *req, http_version_t version)
{
  if (!(req->req_flags & HTTP_REQ_F_AS_RX_FIFO_BLOCKED))
    {
      req->req_flags |= HTTP_REQ_F_AS_RX_FIFO_BLOCKED;
      http_backpressure_stat_inc (req->c_thread_index, version,
				  HTTP_BACKPRESSURE_STAT_AS_FIFO_EFULL);
    }
}

/* Ask the app to notify once it dequeues, so more can be written to its rx fifo. Check again after
 * asking, as the app may have dequeued before the request and not do so again. If there's now room
 * for len bytes, notify as the app would */
always_inline bool
http_io_as_wait_for_deq (http_ctx_t *req, u32 len)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_add_want_deq_ntf (as->rx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
  if (svm_fifo_max_enqueue_prod (as->rx_fifo) < len)
    return true;

  session_program_transport_io_evt (as->handle, SESSION_IO_EVT_RX);
  return false;
}

always_inline void
http_io_as_add_want_deq_ntf_len (http_ctx_t *hc, http_ctx_t *req, u32 len)
{
  if (http_io_as_wait_for_deq (req, len))
    http_io_as_note_fifo_blocked (req, hc->version);
}

always_inline void
http_io_as_add_want_deq_ntf (http_ctx_t *hc, http_ctx_t *req)
{
  http_io_as_add_want_deq_ntf_len (hc, req, 1);
}

always_inline void
http_io_as_add_want_read_ntf (http_ctx_t *req)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_add_want_deq_ntf (as->rx_fifo, SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL |
					    SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY);
}

always_inline void
http_io_as_del_want_read_ntf (http_ctx_t *req)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_del_want_deq_ntf (as->rx_fifo, SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL |
					    SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY);
}

always_inline void
http_io_as_reset_has_read_ntf (http_ctx_t *req)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_reset_has_deq_ntf (as->rx_fifo);
}

always_inline void
http_io_as_dequeue_notify (http_ctx_t *req, u32 n_last_deq)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  if (svm_fifo_needs_deq_ntf (as->tx_fifo, n_last_deq))
    session_dequeue_notify (as);
}

always_inline u32
http_io_as_max_write (http_ctx_t *req)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  return svm_fifo_max_enqueue_prod (as->rx_fifo);
}

always_inline int
http_io_as_rx_provision (http_ctx_t *req, u32 offset, svm_fifo_seg_t *segs, u32 n_segs, u32 len)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  return svm_fifo_provision_chunks_at_offset (as->rx_fifo, offset, segs, n_segs, len);
}

/* Read unpublished data relative to the producer tail, independently of the consumer head. */
always_inline u32
http_io_as_rx_peek (http_ctx_t *req, u32 offset, u32 len, u8 *buf)
{
  svm_fifo_seg_t segs[2];
  u32 copied = 0;
  int n_segs;

  while (copied < len)
    {
      n_segs = http_io_as_rx_provision (req, offset + copied, segs, ARRAY_LEN (segs), len - copied);
      ASSERT (n_segs > 0);
      for (int i = 0; i < n_segs; i++)
	{
	  clib_memcpy_fast (buf + copied, segs[i].data, segs[i].len);
	  copied += segs[i].len;
	}
    }
  return copied;
}

always_inline int
http_io_as_rx_stage (http_ctx_t *req, u32 offset, const u8 *data, u32 len)
{
  svm_fifo_seg_t segs[2];
  u32 copied = 0;

  while (copied < len)
    {
      int n_segs =
	http_io_as_rx_provision (req, offset + copied, segs, ARRAY_LEN (segs), len - copied);
      if (n_segs < 0)
	return n_segs;
      for (int i = 0; i < n_segs; i++)
	{
	  clib_memcpy_fast (segs[i].data, data + copied, segs[i].len);
	  copied += segs[i].len;
	}
    }
  return 0;
}

/* Publish the header and staged bytes with one release-store of the FIFO tail. */
always_inline int
http_io_as_rx_publish_with_header (http_ctx_t *req, const void *header, u32 header_len, u32 len)
{
  int rv = http_io_as_rx_stage (req, 0, header, header_len);
  if (rv < 0)
    return rv;
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_enqueue_nocopy (as->rx_fifo, header_len + len);
  req->req_flags &= ~HTTP_REQ_F_AS_RX_FIFO_BLOCKED;
  return 0;
}

always_inline int
http_io_as_rx_publish (http_ctx_t *req, const http_msg_t *msg, u32 len)
{
  return http_io_as_rx_publish_with_header (req, msg, sizeof (*msg), len);
}

/* Stage bodyless reply headers until END_STREAM/FIN has been handled. */
always_inline int
http_stage_bodyless_reply (http_ctx_t *req, const u8 *headers)
{
  svm_fifo_seg_t segs[2];
  u32 copied = 0;
  int n_segs;

  if (http_io_as_max_write (req) < sizeof (http_msg_t) + req->control_data_len)
    return -1;
  while (copied < req->control_data_len)
    {
      n_segs = http_io_as_rx_provision (req, sizeof (http_msg_t) + copied, segs, ARRAY_LEN (segs),
					req->control_data_len - copied);
      if (n_segs <= 0)
	return -1;
      for (int i = 0; i < n_segs; i++)
	{
	  clib_memcpy_fast (segs[i].data, headers + copied, segs[i].len);
	  copied += segs[i].len;
	}
    }
  req->req_flags |= HTTP_REQ_F_RX_REPLY_PENDING;
  return 0;
}

always_inline int
http_publish_bodyless_reply (http_ctx_t *req)
{
  http_msg_t msg = {};

  ASSERT (req->req_flags & HTTP_REQ_F_RX_REPLY_PENDING);
  msg.type = HTTP_MSG_REPLY;
  msg.code = req->status_code;
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.len = req->control_data_len;
  msg.data.headers_offset = req->headers_offset;
  msg.data.headers_len = req->headers_len;
  msg.data.headers_ctx = pointer_to_uword (req->headers);
  msg.data.body_offset = req->control_data_len;
  msg.data.body_len = req->body_len;
  if (http_io_as_rx_publish (req, &msg, req->control_data_len))
    return -1;
  req->req_flags &= ~HTTP_REQ_F_RX_REPLY_PENDING;
  return 0;
}

always_inline u32
http_io_as_max_read (http_ctx_t *req)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  return svm_fifo_max_dequeue_cons (as->tx_fifo);
}

always_inline int
http_io_as_write_partial (http_ctx_t *req, const u8 *data, u32 len)
{
  int n_written;
  session_t *as = session_get (req->c_s_index, req->c_thread_index);

  n_written = svm_fifo_enqueue (as->rx_fifo, len, data);
  if (n_written > 0)
    req->req_flags &= ~HTTP_REQ_F_AS_RX_FIFO_BLOCKED;
  return n_written;
}

always_inline u32
http_io_as_write (http_ctx_t *req, u8 *data, u32 len)
{
  int n_written = http_io_as_write_partial (req, data, len);
  ASSERT (n_written == len);
  return clib_max (n_written, 0);
}

always_inline u32
http_io_as_write_segs (http_ctx_t *req, const svm_fifo_seg_t segs[], u32 n_segs, u8 allow_fail)
{
  int n_written;
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  n_written = svm_fifo_enqueue_segments (as->rx_fifo, segs, n_segs, 0);
  if (PREDICT_FALSE (n_written <= 0))
    {
      ASSERT (allow_fail && n_written == SVM_FIFO_EGROW);
      if (allow_fail)
	{
	  http_req_handle_t handle = { .as_u32 = req->hr_req_handle };
	  http_backpressure_stat_inc (req->c_thread_index, handle.version,
				      HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW);
	}
      return 0;
    }

  req->req_flags &= ~HTTP_REQ_F_AS_RX_FIFO_BLOCKED;
  return n_written;
}

always_inline u32
http_io_as_peek (http_ctx_t *req, u8 *buf, u32 len, u32 offset)
{
  int n_read;
  session_t *as = session_get (req->c_s_index, req->c_thread_index);

  n_read = svm_fifo_peek (as->tx_fifo, offset, len, buf);
  ASSERT (n_read > 0);
  return (u32) n_read;
}

always_inline u32
http_io_as_read_segs (http_ctx_t *req, svm_fifo_seg_t *segs, u32 *n_segs, u32 max_bytes)
{
  int n_read;
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  n_read = svm_fifo_segments (as->tx_fifo, 0, segs, n_segs, max_bytes);
  ASSERT (n_read > 0);
  return (u32) n_read;
}

always_inline void
http_io_as_drain (http_ctx_t *req, u32 len)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_dequeue_drop (as->tx_fifo, len);
}

always_inline void
http_io_as_drain_all (http_ctx_t *req)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  req->req_flags &= ~HTTP_REQ_F_TX_FLUSH_PENDING;
  svm_fifo_dequeue_drop_all (as->tx_fifo);
}

always_inline void
http_io_as_drain_unread (http_ctx_t *req)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_dequeue_drop_all (as->rx_fifo);
}

/* Abstraction of transport session fifo operations */

always_inline u32
http_io_ts_fifo_size (http_ctx_t *hc, u8 is_rx)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  if (is_rx)
    return svm_fifo_size (ts->rx_fifo);
  else
    return svm_fifo_size (ts->tx_fifo);
}

always_inline u32
http_io_ts_max_read (http_ctx_t *hc)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  return svm_fifo_max_dequeue_cons (ts->rx_fifo);
}

always_inline u32
http_io_ts_max_write (http_ctx_t *hc, transport_send_params_t *sp)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  if (sp)
    return clib_min (svm_fifo_max_enqueue_prod (ts->tx_fifo),
		     sp->max_burst_size);
  else
    return svm_fifo_max_enqueue_prod (ts->tx_fifo);
}

always_inline int
http_io_ts_check_write_thresh (http_ctx_t *hc)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  return (svm_fifo_max_enqueue_prod (ts->tx_fifo) < HTTP_FIFO_THRESH);
}

always_inline void
http_io_ts_add_want_deq_ntf (http_ctx_t *hc)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  svm_fifo_add_want_deq_ntf (ts->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
}

always_inline u32
http_io_ts_read (http_ctx_t *hc, u8 *buf, u32 len, u8 peek)
{
  int n_read;
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);

  if (peek)
    {
      n_read = svm_fifo_peek (ts->rx_fifo, 0, len, buf);
      ASSERT (n_read > 0);
      return (u32) n_read;
    }

  n_read = svm_fifo_dequeue (ts->rx_fifo, len, buf);
  ASSERT (n_read == len);
  return (u32) n_read;
}

always_inline u32
http_io_ts_peek (http_ctx_t *hc, u32 offset, u32 len, u8 *buf)
{
  int n_read;
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);

  n_read = svm_fifo_peek (ts->rx_fifo, offset, len, buf);
  ASSERT (n_read == len);
  return (u32) n_read;
}

always_inline void
http_io_ts_read_segs (http_ctx_t *hc, svm_fifo_seg_t *segs, u32 *n_segs, u32 max_bytes)
{
  int n_read;
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  n_read = svm_fifo_segments (ts->rx_fifo, 0, segs, n_segs, max_bytes);
  ASSERT (n_read > 0);
}

always_inline u32
http_io_ts_drain (http_ctx_t *hc, u32 len)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  return svm_fifo_dequeue_drop (ts->rx_fifo, len);
}

/* Move bytes into unpublished app RX storage. Either segment array may map
 * only part of the range; drain each copied prefix before mapping the next. */
always_inline u32
http_io_ts_move_to_as_with_error (http_ctx_t *hc, http_ctx_t *req, u32 offset, u32 len, int *error)
{
  svm_fifo_seg_t src[2], dst[2];
  u32 total = 0, n_src, copied, si, di, src_offset, dst_offset, n;
  int n_dst;

  if (error)
    *error = 0;
  while (total < len)
    {
      n_src = ARRAY_LEN (src);
      http_io_ts_read_segs (hc, src, &n_src, len - total);
      n_dst = http_io_as_rx_provision (req, offset + total, dst, ARRAY_LEN (dst), len - total);
      if (n_dst < 0)
	{
	  if (error)
	    *error = n_dst;
	  break;
	}

      copied = si = di = src_offset = dst_offset = 0;
      while (si < n_src && di < (u32) n_dst)
	{
	  n = clib_min (src[si].len - src_offset, dst[di].len - dst_offset);
	  clib_memcpy_fast (dst[di].data + dst_offset, src[si].data + src_offset, n);
	  copied += n;
	  src_offset += n;
	  dst_offset += n;
	  if (src_offset == src[si].len)
	    {
	      si++;
	      src_offset = 0;
	    }
	  if (dst_offset == dst[di].len)
	    {
	      di++;
	      dst_offset = 0;
	    }
	}
      if (!copied)
	break;
      http_io_ts_drain (hc, copied);
      total += copied;
    }
  if (total)
    req->req_flags &= ~HTTP_REQ_F_AS_RX_FIFO_BLOCKED;
  return total;
}

always_inline u32
http_io_ts_move_to_as (http_ctx_t *hc, http_ctx_t *req, u32 offset, u32 len)
{
  return http_io_ts_move_to_as_with_error (hc, req, offset, len, 0);
}

always_inline void
http_io_ts_drain_all (http_ctx_t *hc)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  svm_fifo_dequeue_drop_all (ts->rx_fifo);
}

always_inline void
http_io_ts_after_read (http_ctx_t *hc, u8 clear_evt)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  if (clear_evt)
    {
      if (svm_fifo_is_empty_cons (ts->rx_fifo))
	svm_fifo_unset_event (ts->rx_fifo);
    }
  else
    {
      if (svm_fifo_max_dequeue_cons (ts->rx_fifo))
	session_program_rx_io_evt (hc->hc_tc_session_handle);
    }
}

always_inline void
http_io_ts_force_rx_evt (http_ctx_t *hc)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  svm_fifo_clear_deq_ntf (ts->rx_fifo);
  session_program_transport_io_evt (ts->handle, SESSION_IO_EVT_RX);
}

always_inline void
http_io_ts_program_rx_evt (http_ctx_t *hc, u32 n_last_deq)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  if (svm_fifo_needs_deq_ntf (ts->rx_fifo, n_last_deq))
    {
      svm_fifo_clear_deq_ntf (ts->rx_fifo);
      session_program_transport_io_evt (ts->handle, SESSION_IO_EVT_RX);
    }
}

always_inline void
http_io_ts_note_fifo_blocked (http_ctx_t *hc)
{
  if (!hc->ts_tx_fifo_blocked)
    {
      hc->ts_tx_fifo_blocked = 1;
      http_backpressure_stat_inc (hc->c_thread_index, hc->version,
				  HTTP_BACKPRESSURE_STAT_TS_FIFO_EFULL);
    }
}

always_inline void
http_io_ts_record_fifo_error (http_ctx_t *hc, int rv, bool retry)
{
  if (rv == SVM_FIFO_EGROW)
    http_backpressure_stat_inc (hc->c_thread_index, hc->version,
				HTTP_BACKPRESSURE_STAT_TS_FIFO_EGROW);
  else if (rv == SVM_FIFO_EFULL && retry)
    http_io_ts_note_fifo_blocked (hc);
}

always_inline int
http_io_ts_provision_chunks (http_ctx_t *hc, bool retry, u32 len)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  int rv = svm_fifo_provision_chunks (ts->tx_fifo, 0, 0, len);
  if (PREDICT_FALSE (rv < 0))
    http_io_ts_record_fifo_error (hc, rv, retry);
  return rv;
}

always_inline u32
http_io_ts_write (http_ctx_t *hc, u8 *data, u32 len, transport_send_params_t *sp, u8 allow_fail)
{
  int n_written;
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);

  n_written = svm_fifo_enqueue (ts->tx_fifo, len, data);
  if (!allow_fail)
    ASSERT (n_written == len);
  else
    {
      if (PREDICT_FALSE (n_written <= 0))
	{
	  http_io_ts_record_fifo_error (hc, n_written, false);
	  return 0;
	}
    }

  if (sp)
    {
      ASSERT (sp->max_burst_size >= len);
      sp->bytes_dequeued += len;
      sp->max_burst_size -= len;
    }

  if (n_written > 0)
    hc->ts_tx_fifo_blocked = 0;
  return (u32) n_written;
}

always_inline u32
http_io_ts_write_segs (http_ctx_t *hc, const svm_fifo_seg_t segs[], u32 n_segs,
		       transport_send_params_t *sp, u8 allow_fail)
{
  int n_written;
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  n_written = svm_fifo_enqueue_segments (ts->tx_fifo, segs, n_segs, 0);
  if (!allow_fail)
    ASSERT (n_written > 0);
  else
    {
      if (PREDICT_FALSE (n_written <= 0))
	{
	  http_io_ts_record_fifo_error (hc, n_written, true);
	  return 0;
	}
    }

  if (sp)
    {
      sp->bytes_dequeued += n_written;
      sp->max_burst_size -= n_written;
    }

  if (n_written > 0)
    hc->ts_tx_fifo_blocked = 0;
  return (u32) n_written;
}

always_inline void
http_io_ts_after_write (http_ctx_t *hc, u8 flush)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);

  if (!flush)
    {
      if (svm_fifo_set_event (ts->tx_fifo))
	session_program_tx_io_evt (ts->handle, SESSION_IO_EVT_TX);
    }
  else
    {
      if (svm_fifo_set_event (ts->tx_fifo))
	session_program_tx_io_evt (ts->handle, SESSION_IO_EVT_TX_FLUSH);
    }
}

always_inline void
http_conn_upgrade_version (http_ctx_t *hc, http_version_t new_version)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  http_conn_handle_t hc_handle = { .as_u32 = ts->opaque };
  hc_handle.version = hc->version = new_version;
  hc->version_pending = 0;
  ts->opaque = hc_handle.as_u32;
  hc->flags |= HTTP_CONN_F_NEED_REINIT;
  if (session_program_transport_io_evt (ts->handle, SESSION_IO_EVT_BUILTIN_RX))
    clib_warning ("failed to enqueue self-tap");
}

always_inline int
http_conn_prepare_request (http_ctx_t *hc, http_ctx_t *req, u8 is_stream)
{
  session_t *as, *asl, *asp;
  int rv;

  HTTP_DBG_LIFECYCLE ("transport=%U req=%U preparing request", HTTP_CTX_FMT_ARGS (hc),
		      HTTP_REQ_FMT_ARGS (req));

  /* allocate app session and initialize */
  as = session_alloc (hc->c_thread_index);
  HTTP_DBG_LIFECYCLE ("allocated session 0x%lx", session_handle (as));
  req->c_s_index = as->session_index;
  as->connection_index = req->hr_req_handle;
  as->session_state = SESSION_STATE_ACCEPTING;
  if (is_stream)
    {
      as->flags |= SESSION_F_STREAM;
      asp = session_get_from_handle (hc->hc_pa_session_handle);
      asl = session_get_from_handle_if_valid (asp->listener_handle);
      /* we need listener handle for init */
      as->listener_handle = asp->listener_handle;
    }
  else
    {
      as->listener_handle = hc->hc_pa_session_handle;
      asl = session_get_from_handle_if_valid (hc->hc_pa_session_handle);
    }
  /* the listener can go away while the handshake runs */
  if (PREDICT_FALSE (!asl || asl->session_state != SESSION_STATE_LISTENING))
    {
      req->c_s_index = SESSION_INVALID_INDEX;
      session_free (as);
      return SESSION_E_NOLISTEN;
    }
  as->session_type = asl->session_type;

  /* initialize session FIFOs; the caller decides when to notify the app */
  if ((rv = app_worker_init_accepted (as)))
    {
      HTTP_DBG_LIFECYCLE ("failed to allocate fifos");
      req->c_s_index = SESSION_INVALID_INDEX;
      session_free (as);
      return rv;
    }

  /* now we can change it to parent */
  if (is_stream)
    as->listener_handle = hc->hc_pa_session_handle;
  else
    hc->hc_pa_session_handle = session_handle (as);

  req->hr_pa_wrk_index = as->app_wrk_index;
  return 0;
}

always_inline int
http_conn_notify_accept (http_ctx_t *req)
{
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  app_worker_t *app_wrk = app_worker_get (as->app_wrk_index);

  return app_worker_accept_notify (app_wrk, as);
}

always_inline int
http_conn_accept_request (http_ctx_t *hc, http_ctx_t *req, u8 is_stream)
{
  session_t *as;
  int rv;

  if ((rv = http_conn_prepare_request (hc, req, is_stream)))
    return rv;

  if ((rv = http_conn_notify_accept (req)))
    {
      HTTP_DBG_LIFECYCLE ("app accept returned");
      as = session_get (req->c_s_index, req->c_thread_index);
      if (!is_stream)
	hc->hc_pa_session_handle = as->listener_handle;
      req->c_s_index = SESSION_INVALID_INDEX;
      segment_manager_dealloc_fifos (as->rx_fifo, as->tx_fifo);
      session_free (as);
      return rv;
    }

  return 0;
}

always_inline int
http_conn_established (http_ctx_t *hc, http_ctx_t *req, u32 parent_app_api_ctx)
{
  http_conn_flags_t ho_flags;
  session_t *as;
  app_worker_t *app_wrk;
  session_t *ts;
  http_ctx_t *ho_hc;
  int rv;

  ho_hc = http_ho_conn_get (hc->hc_ho_index);
  /* in chain with TLS there is race on half-open cleanup */
  ho_flags = __atomic_fetch_or (&ho_hc->flags, HTTP_CONN_F_HO_DONE, __ATOMIC_RELEASE);

  /* App might have detached while the transport connected, and its worker index be reused */
  app_wrk = app_worker_get_if_valid (hc->hc_pa_wrk_index);
  if (!app_wrk || (ho_flags & HTTP_CONN_F_NO_APP_SESSION))
    {
      HTTP_DBG_LIFECYCLE ("no app worker");
      req->c_s_index = SESSION_INVALID_INDEX;
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_APP);
      return -1;
    }

  /* allocate app session and initialize */
  as = session_alloc (hc->c_thread_index);
  HTTP_DBG_LIFECYCLE ("allocated session 0x%lx", session_handle (as));
  req->c_s_index = as->session_index;
  as->app_wrk_index = hc->hc_pa_wrk_index;
  as->connection_index = req->hr_req_handle;
  as->session_state = SESSION_STATE_READY;
  as->opaque = parent_app_api_ctx;
  ts = session_get_from_handle (hc->hc_tc_session_handle);
  as->session_type = session_type_from_proto_and_ip (
    TRANSPORT_PROTO_HTTP, session_type_is_ip4 (ts->session_type));

  /* init session fifos and notify app */
  if ((rv = app_worker_init_connected (app_wrk, as)))
    {
      HTTP_DBG_LIFECYCLE ("failed to allocate fifos");
      session_free (as);
      req->c_s_index = SESSION_INVALID_INDEX;
      http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_SETUP_FAILED_APP);
      app_worker_connect_notify (app_wrk, 0, rv, parent_app_api_ctx);
      return rv;
    }

  app_worker_connect_notify (app_wrk, as, 0, parent_app_api_ctx);

  req->hr_pa_wrk_index = as->app_wrk_index;
  hc->flags &= ~HTTP_CONN_F_NO_APP_SESSION;
  http_conn_stat_inc_for_ctx (hc, HTTP_CONN_STAT_ESTABLISHED);

  return 0;
}

static_always_inline http_ctrl_msg_t *
http_conn_alloc_ctrl_msg (http_ctx_t *hc)
{
  http_worker_t *wrk = http_worker_get (hc->c_thread_index);
  http_ctrl_msg_t *msg;
  clib_llist_get (wrk->ctrl_msg_pool, msg);
  clib_llist_add_tail (wrk->ctrl_msg_pool, sched_list, msg,
		       clib_llist_elt (wrk->ctrl_msg_pool, hc->pending_ctrl_frames));
  return msg;
}

#endif /* SRC_PLUGINS_HTTP_HTTP_PRIVATE_H_ */
