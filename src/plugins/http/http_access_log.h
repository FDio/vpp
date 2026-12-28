/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#ifndef SRC_PLUGINS_HTTP_HTTP_ACCESS_LOG_H_
#define SRC_PLUGINS_HTTP_HTTP_ACCESS_LOG_H_

#include <http/http.h>

#define HTTP_ACCESS_LOG_VERSION	       1
#define HTTP_ACCESS_LOG_MAX_TARGET_LEN 384

typedef enum http_access_log_outcome_ : u8
{
  HTTP_ACCESS_LOG_OUTCOME_COMPLETED = 0,
  HTTP_ACCESS_LOG_OUTCOME_ABORTED = 1,
} http_access_log_outcome_t;

enum
{
  HTTP_ACCESS_LOG_F_TARGET_TRUNCATED = 1 << 0,
  HTTP_ACCESS_LOG_F_UDP_CAPSULE_RFC9297 = 1 << 1,
  HTTP_ACCESS_LOG_F_UDP_CAPSULE_DRAFT03 = 1 << 2,
  HTTP_ACCESS_LOG_F_UDP_PAYLOAD_UNAVAILABLE = 1 << 3,
};

#define HTTP_ACCESS_LOG_F_UDP_CAPSULE_FORMAT                                                       \
  (HTTP_ACCESS_LOG_F_UDP_CAPSULE_RFC9297 | HTTP_ACCESS_LOG_F_UDP_CAPSULE_DRAFT03)

/* One terminal record per server-side request, carried in the
 * APP_EVT_MSG_DATA_SESSION_STATS payload for TRANSPORT_PROTO_HTTP.
 * Integers are in host byte order and IP addresses are in network byte order.
 * The payload length is sizeof (http_access_log_record_t) + target_len.
 */
typedef struct http_access_log_record_
{
  u8 version; /**< Access log record format version. */
  http_version_t http_version;
  http_req_method_t method;
  http_access_log_outcome_t outcome;
  u8 flags; /**< HTTP_ACCESS_LOG_F_* bitmask. */
  u8 peer_is_ip4;
  u16 peer_port;
  u64 connection_id;	   /**< Opaque ID shared by requests on the same HTTP connection. */
  u64 request_id;	   /**< HTTP/1.1 request sequence or HTTP/2 or HTTP/3 wire stream ID. */
  u64 duration_us;	   /**< Elapsed time from request acceptance to completion or abort. */
  u64 request_body_bytes;  /**< Request body or tunnel payload queued to the application. */
  u64 response_body_bytes; /**< Response body or tunnel payload queued to the transport. */
  ip46_address_t peer_ip;
  u16 status_code; /**< Numeric final HTTP status, or zero if none was sent. */
  u16 target_len;  /**< Stored length, at most HTTP_ACCESS_LOG_MAX_TARGET_LEN. */
  /** Path without query, "*", or authority for an authority-form request.
   * Exactly target_len bytes, with no trailing NUL.
   */
  u8 target[];
} __clib_packed http_access_log_record_t;

STATIC_ASSERT_SIZEOF (http_access_log_record_t, 68);

struct http_ctx_;

void http_access_log_start (struct http_ctx_ *hc, struct http_ctx_ *req, u64 request_id,
			    const u8 *target, u32 target_len, bool prepend_slash);
void http_access_log_set_status (struct http_ctx_ *req, http_status_code_t status);
void http_access_log_finish (struct http_ctx_ *req, http_access_log_outcome_t outcome);
void http_access_log_abort_pending (struct http_ctx_ *hc);

#endif /* SRC_PLUGINS_HTTP_HTTP_ACCESS_LOG_H_ */
