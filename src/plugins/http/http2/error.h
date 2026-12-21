/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#ifndef SRC_PLUGINS_HTTP_HTTP2_ERROR_H_
#define SRC_PLUGINS_HTTP_HTTP2_ERROR_H_

#include <vppinfra/types.h>

/* RFC 9113 section 7. */
#define foreach_http2_wire_error(_)                                                                \
  _ (NO_ERROR, "NO_ERROR", 0x00)                                                                   \
  _ (PROTOCOL_ERROR, "PROTOCOL_ERROR", 0x01)                                                       \
  _ (INTERNAL_ERROR, "INTERNAL_ERROR", 0x02)                                                       \
  _ (FLOW_CONTROL_ERROR, "FLOW_CONTROL_ERROR", 0x03)                                               \
  _ (SETTINGS_TIMEOUT, "SETTINGS_TIMEOUT", 0x04)                                                   \
  _ (STREAM_CLOSED, "STREAM_CLOSED", 0x05)                                                         \
  _ (FRAME_SIZE_ERROR, "FRAME_SIZE_ERROR", 0x06)                                                   \
  _ (REFUSED_STREAM, "REFUSED_STREAM", 0x07)                                                       \
  _ (CANCEL, "CANCEL", 0x08)                                                                       \
  _ (COMPRESSION_ERROR, "COMPRESSION_ERROR", 0x09)                                                 \
  _ (CONNECT_ERROR, "CONNECT_ERROR", 0x0A)                                                         \
  _ (ENHANCE_YOUR_CALM, "ENHANCE_YOUR_CALM", 0x0B)                                                 \
  _ (INADEQUATE_SECURITY, "INADEQUATE_SECURITY", 0x0C)                                             \
  _ (HTTP_1_1_REQUIRED, "HTTP_1_1_REQUIRED", 0x0D)

/* Internal results, translated before sending a frame. */
#define foreach_http2_internal_error(_)                                                            \
  _ (EXPECT_CONTINUATION, "EXPECT_CONTINUATION", 0xFFFFFFFF)                                       \
  _ (ENCODED_HEADER_LIMIT, "ENCODED_HEADER_LIMIT", 0xFFFFFFFE)                                     \
  _ (DECODED_HEADER_LIMIT, "DECODED_HEADER_LIMIT", 0xFFFFFFFD)

typedef enum http2_error_ : u32
{
#define _(s, str, val) HTTP2_ERROR_##s = (val),
  foreach_http2_wire_error (_) foreach_http2_internal_error (_)
#undef _
} http2_error_t;

#endif /* SRC_PLUGINS_HTTP_HTTP2_ERROR_H_ */
