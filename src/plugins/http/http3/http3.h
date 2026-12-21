/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#ifndef SRC_PLUGINS_HTTP_HTTP3_H_
#define SRC_PLUGINS_HTTP_HTTP3_H_

#include <vppinfra/format.h>
#include <vppinfra/types.h>
#include <http/http.h>
#include <http/http_private.h>

#include <http/http3/error.h>

static inline u8 *
format_http3_error (u8 *s, va_list *va)
{
  int e = va_arg (*va, int);
  u8 *t = 0;

  switch (e)
    {
#define _(sym, str, val)                                                                           \
  case HTTP3_ERROR_##sym:                                                                          \
    t = (u8 *) (str);                                                                              \
    break;
      foreach_http3_wire_error (_) foreach_http3_internal_error (_)
#undef _
	default : return format (s, "unknown 0x%x", e);
    }
  return format (s, "%s", t);
}

#define HTTP3_SETTING_VALUE_UNLIMITED (((u64) 1) << 62)

/* value, label, member, min, max, default_value, server, client */
#define foreach_http3_settings                                                                     \
  _ (0x01, QPACK_MAX_TABLE_CAPACITY, qpack_max_table_capacity, 0, HTTP_VARINT_MAX, 0, 1, 1)        \
  _ (0x06, MAX_FIELD_SECTION_SIZE, max_field_section_size, 0, HTTP_VARINT_MAX,                     \
     HTTP3_SETTING_VALUE_UNLIMITED, 1, 1)                                                          \
  _ (0x07, QPACK_BLOCKED_STREAMS, qpack_blocked_streams, 0, HTTP_VARINT_MAX, 0, 1, 1)              \
  _ (0x08, ENABLE_CONNECT_PROTOCOL, enable_connect_protocol, 0, 1, 0, 1, 0)                        \
  _ (0x33, H3_DATAGRAM, h3_datagram, 0, 1, 0, 1, 1)

typedef enum
{
#define _(value, label, member, min, max, default_value, server, client)                           \
  HTTP3_SETTINGS_##label = (value),
  foreach_http3_settings
#undef _
} http3_settings_t;

static const http_conn_settings_t http3_default_conn_settings = {
#define _(value, label, member, min, max, default_value, server, client) .member = (default_value),
  foreach_http3_settings
#undef _
};

#define HTTP3_STREAM_TYPE_CONTROL 0x00
#define HTTP3_STREAM_TYPE_PUSH	  0x01
#define HTTP3_STREAM_TYPE_ENCODER 0x02
#define HTTP3_STREAM_TYPE_DECODER 0x03
#define HTTP3_STREAM_TYPE_REQUEST (((u64) 1) << 62) /* internal use only */
#define HTTP3_STREAM_TYPE_UNKNOWN ((u64) ~0)

static inline u8 *
format_http3_stream_type (u8 *s, va_list *va)
{
  http3_stream_type_t t = va_arg (*va, http3_stream_type_t);

  switch (t)
    {
    case HTTP3_STREAM_TYPE_CONTROL:
      return format (s, "control-stream");
    case HTTP3_STREAM_TYPE_PUSH:
      return format (s, "push-stream");
    case HTTP3_STREAM_TYPE_ENCODER:
      return format (s, "qpack-encoder-stream");
    case HTTP3_STREAM_TYPE_DECODER:
      return format (s, "qpack-decoder-stream");
    case HTTP3_STREAM_TYPE_REQUEST:
      return format (s, "request-stream");
    default:
      return format (s, "unknown-stream-type");
    }
}

static_always_inline int
http3_get_application_error_code (http_ctx_t *hc)
{
  session_t *ts = session_get_from_handle (hc->hc_tc_session_handle);
  transport_endpt_attr_t attr = { .type =
				    TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE };
  session_transport_attribute (ts, 1 /* is_get */, &attr);
  return (int) attr.app_proto_err_code;
}

#endif /* SRC_PLUGINS_HTTP_HTTP3_H_ */
