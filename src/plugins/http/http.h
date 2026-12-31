/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2022 Cisco and/or its affiliates.
 */

#ifndef SRC_PLUGINS_HTTP_HTTP_H_
#define SRC_PLUGINS_HTTP_HTTP_H_

#include <ctype.h>
#include <vppinfra/vector.h>
#include <vnet/plugin/plugin.h>
#include <vnet/ip/format.h>
#include <vnet/ip/ip46_address.h>
#include <vnet/session/session.h>

#define HTTP_DEBUG_LEVEL_OFF	   0
#define HTTP_DEBUG_LEVEL_LIFECYCLE 1
#define HTTP_DEBUG_LEVEL_IO	   2
#define HTTP_DEBUG_LEVEL_DETAIL	   3

#ifndef HTTP_DEBUG
#define HTTP_DEBUG HTTP_DEBUG_LEVEL_OFF
#endif

/* Connection, stream, and request milestones. */
#if HTTP_DEBUG >= HTTP_DEBUG_LEVEL_LIFECYCLE
#define HTTP_DBG_LIFECYCLE(...) clib_warning (__VA_ARGS__)
#else
#define HTTP_DBG_LIFECYCLE(...) ((void) 0)
#endif

/* Per-frame and per-I/O work, including scheduling and backpressure. */
#if HTTP_DEBUG >= HTTP_DEBUG_LEVEL_IO
#define HTTP_DBG_IO(...) clib_warning (__VA_ARGS__)
#else
#define HTTP_DBG_IO(...) ((void) 0)
#endif

/* Protocol parsing, validation, and raw data dumps. */
#if HTTP_DEBUG >= HTTP_DEBUG_LEVEL_DETAIL
#define HTTP_DBG_DETAIL(...) clib_warning (__VA_ARGS__)
#else
#define HTTP_DBG_DETAIL(...) ((void) 0)
#endif

typedef enum http_version_ : u8
{
  HTTP_VERSION_1,
  HTTP_VERSION_2,
  HTTP_VERSION_3,
  HTTP_VERSION_NA = 7,
} http_version_t;

typedef enum http_udp_tunnel_mode_ : u8
{
  HTTP_UDP_TUNNEL_CAPSULE, /**< app receive raw capsule */
  HTTP_UDP_TUNNEL_DGRAM,   /**< convert capsule to datagram (zc proxy) */
} http_udp_tunnel_mode_t;

#define foreach_http_endpt_cfg_flags                                                               \
  _ (HTTP2_PRIOR_KNOWLEDGE)	 /**< HTTP/2 connections over cleartext TCP */                     \
  _ (ENABLE_CONNECT_UDP_DRAFT03) /**< enable masque-connect-udp-draft-03 */                        \
  _ (TCP_CONNECT_RX_WATERMARK) /**< batch HTTP/2 TCP CONNECT credit for same-worker FIFO drains */ \
  _ (ACCESS_LOG)	       /**< emit HTTP request access events */

typedef enum http_endpt_cfg_flags_bit_
{
#define _(sym) HTTP_ENDPT_CFG_F_BIT_##sym,
  foreach_http_endpt_cfg_flags
#undef _
} http_endpt_cfg_flags_bit_t;

typedef enum http_endpt_cfg_flags_ : u8
{
#define _(sym) HTTP_ENDPT_CFG_F_##sym = 1 << HTTP_ENDPT_CFG_F_BIT_##sym,
  foreach_http_endpt_cfg_flags
#undef _
} http_endpt_cfg_flags_t;

typedef struct transport_endpt_cfg_http
{
  u32 timeout; /**< HTTP session timeout in seconds */
  http_udp_tunnel_mode_t udp_tunnel_mode; /**< connect-udp mode */
  /** For TCP_CONNECT_RX_WATERMARK the listener app must drain the HTTP RX FIFO
   * on the owning HTTP worker and honor its dequeue notifications. */
  http_endpt_cfg_flags_t flags;
  /** HTTP/3 port, in host byte order, zero if not set. */
  u16 h3_alt_svc_port;
  /** HTTP/2 TCP CONNECT dequeue threshold in bytes for TCP_CONNECT_RX_WATERMARK.
   * Zero selects one-eighth of the RX FIFO size, capped at 128 KiB. */
  u32 tcp_connect_rx_deq_threshold;
} transport_endpt_cfg_http_t;

typedef struct
{
  char *base;
  uword len;
} http_token_t;

#define http_token_lit(s) (s), sizeof (s) - 1

#define foreach_http_method                                                                        \
  _ (GET, "GET")                                                                                   \
  _ (POST, "POST")                                                                                 \
  _ (PUT, "PUT")                                                                                   \
  _ (CONNECT, "CONNECT")                                                                           \
  _ (CONNECT_UDP, "CONNECT-UDP")                                                                   \
  _ (HEAD, "HEAD")                                                                                 \
  _ (OPTIONS, "OPTIONS")                                                                           \
  _ (DELETE, "DELETE")                                                                             \
  _ (PATCH, "PATCH")                                                                               \
  _ (UNKNOWN, "UNKNOWN") /* for internal use */

typedef enum http_req_method_ : u8
{
#define _(s, str) HTTP_REQ_##s,
  foreach_http_method
#undef _
} http_req_method_t;

typedef enum http_msg_type_
{
  HTTP_MSG_REQUEST,
  HTTP_MSG_REPLY
} http_msg_type_t;

#define foreach_http_content_type                                             \
  _ (APP_7Z, ".7z", "application/x-7z-compressed")                            \
  _ (APP_DOC, ".doc", "application/msword")                                   \
  _ (APP_DOCX, ".docx",                                                       \
     "application/vnd.openxmlformats-"                                        \
     "officedocument.wordprocessingml.document")                              \
  _ (APP_EPUB, ".epub", "application/epub+zip")                               \
  _ (APP_FONT, ".eot", "application/vnd.ms-fontobject")                       \
  _ (APP_JAR, ".jar", "application/java-archive")                             \
  _ (APP_JSON, ".json", "application/json")                                   \
  _ (APP_JSON_LD, ".jsonld", "application/ld+json")                           \
  _ (APP_MPKG, ".mpkg", "application/vnd.apple.installer+xml")                \
  _ (APP_ODP, ".odp", "application/vnd.oasis.opendocument.presentation")      \
  _ (APP_ODS, ".ods", "application/vnd.oasis.opendocument.spreadsheet")       \
  _ (APP_ODT, ".odt", "application/vnd.oasis.opendocument.text")              \
  _ (APP_OGX, ".ogx", "application/ogg")                                      \
  _ (APP_PDF, ".pdf", "application/pdf")                                      \
  _ (APP_PHP, ".php", "application/x-httpd-php")                              \
  _ (APP_PPT, ".ppt", "application/vnd.ms-powerpoint")                        \
  _ (APP_PPTX, ".pptx", "application/vnd.ms-powerpoint")                      \
  _ (APP_RAR, ".rar", "application/vnd.rar")                                  \
  _ (APP_RTF, ".rtf", "application/rtf")                                      \
  _ (APP_SH, ".sh", "application/x-sh")                                       \
  _ (APP_TAR, ".tar", "application/x-tar")                                    \
  _ (APP_VSD, ".vsd", "application/vnd.visio")                                \
  _ (APP_XHTML, ".xhtml", "application/xhtml+xml")                            \
  _ (APP_XLS, ".xls", "application/vnd.ms-excel")                             \
  _ (APP_XML, ".xml", "application/xml")                                      \
  _ (APP_XSLX, ".xlsx",                                                       \
     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")     \
  _ (APP_XUL, ".xul", "application/vnd.mozilla.xul+xml")                      \
  _ (APP_X_WWW_FORM_URLENCODED, ".invalid",                                   \
     "application/x-www-form-urlencoded")                                     \
  _ (APP_ZIP, ".zip", "application/zip")                                      \
  _ (AUDIO_AAC, ".aac", "audio/aac")                                          \
  _ (AUDIO_CD, ".cda", "application/x-cdf")                                   \
  _ (AUDIO_WAV, ".wav", "audio/wav")                                          \
  _ (AUDIO_WEBA, ".weba", "audio/webm")                                       \
  _ (AUDO_MIDI, ".midi", "audio/midi")                                        \
  _ (AUDO_MID, ".mid", "audo/midi")                                           \
  _ (AUDO_MP3, ".mp3", "audio/mpeg")                                          \
  _ (AUDO_OGA, ".oga", "audio/ogg")                                           \
  _ (AUDO_OPUS, ".opus", "audio/opus")                                        \
  _ (APP_OCTET_STREAM, ".bin", "application/octet-stream")                    \
  _ (BZIP2, ".bz2", "application/x-bzip2")                                    \
  _ (BZIP, ".bz", "application/x-bzip")                                       \
  _ (FONT_OTF, ".otf", "font/otf")                                            \
  _ (FONT_TTF, ".ttf", "font/ttf")                                            \
  _ (FONT_WOFF2, ".woff2", "font/woff2")                                      \
  _ (FONT_WOFF, ".woff", "font/woff")                                         \
  _ (GZIP, ".gz", "application/gzip")                                         \
  _ (IMAGE_AVIF, ".avif", "image/avif")                                       \
  _ (IMAGE_BMP, ".bmp", "image/bmp")                                          \
  _ (IMAGE_GIF, ".gif", "image/gif")                                          \
  _ (IMAGE_ICON, ".ico", "image/vnd.microsoft.icon")                          \
  _ (IMAGE_JPEG, ".jpeg", "image/jpeg")                                       \
  _ (IMAGE_JPG, ".jpg", "image/jpeg")                                         \
  _ (IMAGE_PNG, ".png", "image/png")                                          \
  _ (IMAGE_SVG, ".svg", "image/svg+xml")                                      \
  _ (IMAGE_TIFF, ".tiff", "image/tiff")                                       \
  _ (IMAGE_TIF, ".tif", "image/tiff")                                         \
  _ (IMAGE_WEBP, ".webp", "image/webp")                                       \
  _ (SCRIPT_CSH, ".csh", "application/x-csh")                                 \
  _ (TEXT_ABIWORD, ".abw", "application/x-abiword")                           \
  _ (TEXT_ARCHIVE, ".arc", "application/x-freearc")                           \
  _ (TEXT_AZW, ".azw", "application/vnd.amazon.ebook")                        \
  _ (TEXT_CALENDAR, ".ics", "text/calendar")                                  \
  _ (TEXT_CSS, ".css", "text/css")                                            \
  _ (TEXT_CSV, ".csv", "text/csv")                                            \
  _ (TEXT_HTM, ".htm", "text/html")                                           \
  _ (TEXT_HTML, ".html", "text/html")                                         \
  _ (TEXT_JS, ".js", "text/javascript")                                       \
  _ (TEXT_MJS, ".mjs", "text/javascript")                                     \
  _ (TEXT_PLAIN, ".txt", "text/plain")                                        \
  _ (VIDEO_3GP2, ".3g2", "video/3gpp2")                                       \
  _ (VIDEO_3GP, ".3gp", "video/3gpp")                                         \
  _ (VIDEO_AVI, ".avi", "video/x-msvideo")                                    \
  _ (VIDEO_MP4, ".mp4", "video/mp4")                                          \
  _ (VIDEO_MPEG, ".mpeg", "video/mpeg")                                       \
  _ (VIDEO_OGG, ".ogv", "video/ogg")                                          \
  _ (VIDEO_TS, ".ts", "video/mp2t")                                           \
  _ (VIDEO_WEBM, ".webm", "video/webm")

typedef enum http_content_type_
{
#define _(s, ext, str) HTTP_CONTENT_##s,
  foreach_http_content_type
#undef _
} http_content_type_t;

#define foreach_http_status_code                                              \
  _ (100, CONTINUE, "100 Continue")                                           \
  _ (101, SWITCHING_PROTOCOLS, "101 Switching Protocols")                     \
  _ (102, PROCESSING, "102 Processing")                                       \
  _ (103, EARLY_HINTS, "103 Early Hints")                                     \
  _ (200, OK, "200 OK")                                                       \
  _ (201, CREATED, "201 Created")                                             \
  _ (202, ACCEPTED, "202 Accepted")                                           \
  _ (203, NON_UTHORITATIVE_INFORMATION, "203 Non-Authoritative Information")  \
  _ (204, NO_CONTENT, "204 No Content")                                       \
  _ (205, RESET_CONTENT, "205 Reset Content")                                 \
  _ (206, PARTIAL_CONTENT, "206 Partial Content")                             \
  _ (300, MULTIPLE_CHOICES, "300 Multiple Choices")                           \
  _ (301, MOVED, "301 Moved Permanently")                                     \
  _ (302, FOUND, "302 Found")                                                 \
  _ (303, SEE_OTHER, "303 See Other")                                         \
  _ (304, NOT_MODIFIED, "304 Not Modified")                                   \
  _ (305, USE_PROXY, "305 Use Proxy")                                         \
  _ (307, TEMPORARY_REDIRECT, "307 Temporary Redirect")                       \
  _ (308, PERMANENT_REDIRECT, "308 Permanent Redirect")                       \
  _ (400, BAD_REQUEST, "400 Bad Request")                                     \
  _ (401, UNAUTHORIZED, "401 Unauthorized")                                   \
  _ (402, PAYMENT_REQUIRED, "402 Payment Required")                           \
  _ (403, FORBIDDEN, "403 Forbidden")                                         \
  _ (404, NOT_FOUND, "404 Not Found")                                         \
  _ (405, METHOD_NOT_ALLOWED, "405 Method Not Allowed")                       \
  _ (406, NOT_ACCEPTABLE, "406 Not Acceptable")                               \
  _ (407, PROXY_AUTHENTICATION_REQUIRED, "407 Proxy Authentication Required") \
  _ (408, REQUEST_TIMEOUT, "408 Request Timeout")                             \
  _ (409, CONFLICT, "409 Conflict")                                           \
  _ (410, GONE, "410 Gone")                                                   \
  _ (411, LENGTH_REQUIRED, "411 Length Required")                             \
  _ (412, PRECONDITION_FAILED, "412 Precondition Failed")                     \
  _ (413, CONTENT_TOO_LARGE, "413 Content Too Large")                         \
  _ (414, URI_TOO_LONG, "414 URI Too Long")                                   \
  _ (415, UNSUPPORTED_MEDIA_TYPE, "415 Unsupported Media Type")               \
  _ (416, RANGE_NOT_SATISFIABLE, "416 Range Not Satisfiable")                 \
  _ (417, EXPECTATION_FAILED, "417 Expectation Failed")                       \
  _ (421, MISDIRECTED_REQUEST, "421 Misdirected Request")                     \
  _ (422, UNPROCESSABLE_CONTENT, "422 Unprocessable_Content")                 \
  _ (423, LOCKED, "423 Locked")                                               \
  _ (424, FAILED_DEPENDENCY, "424 Failed Dependency")                         \
  _ (425, TOO_EARLY, "425 Too Early")                                         \
  _ (426, UPGRADE_REQUIRED, "426 Upgrade Required")                           \
  _ (428, PRECONDITION_REQUIRED, "428 Precondition Required")                 \
  _ (429, TOO_MANY_REQUESTS, "429 Too Many Requests")                         \
  _ (431, REQUEST_HEADER_FIELDS_TOO_LARGE,                                    \
     "431 Request Header Fields Too Large")                                   \
  _ (451, UNAVAILABLE_FOR_LEGAL_REASONS, "451 Unavailable For Legal Reasons") \
  _ (500, INTERNAL_ERROR, "500 Internal Server Error")                        \
  _ (501, NOT_IMPLEMENTED, "501 Not Implemented")                             \
  _ (502, BAD_GATEWAY, "502 Bad Gateway")                                     \
  _ (503, SERVICE_UNAVAILABLE, "503 Service Unavailable")                     \
  _ (504, GATEWAY_TIMEOUT, "504 Gateway Timeout")                             \
  _ (505, HTTP_VERSION_NOT_SUPPORTED, "505 HTTP Version Not Supported")       \
  _ (506, VARIANT_ALSO_NEGOTIATES, "506 Variant Also Negotiates")             \
  _ (507, INSUFFICIENT_STORAGE, "507 Insufficient Storage")                   \
  _ (508, LOOP_DETECTED, "508 Loop Detected")                                 \
  _ (511, NETWORK_AUTHENTICATION_REQUIRED,                                    \
     "511 Network Authentication Required")

typedef enum http_status_code_ : u8
{
#define _(c, s, str) HTTP_STATUS_##s,
  foreach_http_status_code
#undef _
    HTTP_N_STATUS
} http_status_code_t;

typedef enum http_field_line_flags_ : u16
{
  HTTP_FIELD_LINE_F_INTERNAL = 1 << 0,
  HTTP_FIELD_LINE_F_NEVER_INDEX = 1 << 1,
  HTTP_FIELD_LINE_F_CUSTOM_NAME = 1 << 2,
  HTTP_FIELD_LINE_F_HOP_BY_HOP = 1 << 3,
} http_field_line_flags_t;

#define foreach_http_header_name                                                                   \
  _ (ACCEPT_CHARSET, "Accept-Charset", "accept-charset", 15, 0)                                    \
  _ (ACCEPT_ENCODING, "Accept-Encoding", "accept-encoding", 16, 0)                                 \
  _ (ACCEPT_LANGUAGE, "Accept-Language", "accept-language", 17, 0)                                 \
  _ (ACCEPT_RANGES, "Accept-Ranges", "accept-ranges", 18, 0)                                       \
  _ (ACCEPT, "Accept", "accept", 19, 0)                                                            \
  _ (ACCESS_CONTROL_ALLOW_CREDENTIALS, "Access-Control-Allow-Credentials",                         \
     "access-control-allow-credentials", 0, 0)                                                     \
  _ (ACCESS_CONTROL_ALLOW_HEADERS, "Access-Control-Allow-Headers", "access-control-allow-headers", \
     0, 0)                                                                                         \
  _ (ACCESS_CONTROL_ALLOW_METHODS, "Access-Control-Allow-Methods", "access-control-allow-methods", \
     0, 0)                                                                                         \
  _ (ACCESS_CONTROL_ALLOW_ORIGIN, "Access-Control-Allow-Origin", "access-control-allow-origin",    \
     20, 0)                                                                                        \
  _ (ACCESS_CONTROL_EXPOSE_HEADERS, "Access-Control-Expose-Headers",                               \
     "access-control-expose-headers", 0, 0)                                                        \
  _ (ACCESS_CONTROL_MAX_AGE, "Access-Control-Max-Age", "access-control-max-age", 0, 0)             \
  _ (ACCESS_CONTROL_REQUEST_HEADERS, "Access-Control-Request-Headers",                             \
     "access-control-request-headers", 0, 0)                                                       \
  _ (ACCESS_CONTROL_REQUEST_METHOD, "Access-Control-Request-Method",                               \
     "access-control-request-method", 0, 0)                                                        \
  _ (AGE, "Age", "age", 21, 0)                                                                     \
  _ (ALLOW, "Allow", "allow", 22, 0)                                                               \
  _ (ALPN, "ALPN", "alpn", 0, 0)                                                                   \
  _ (ALT_SVC, "Alt-Svc", "alt-svc", 0, 0)                                                          \
  _ (ALT_USED, "Alt-Used", "alt-used", 0, 0)                                                       \
  _ (ALTERNATES, "Alternates", "alternates", 0, 0)                                                 \
  _ (AUTHENTICATION_CONTROL, "Authentication-Control", "authentication-control", 0, 0)             \
  _ (AUTHENTICATION_INFO, "Authentication-Info", "authentication-info", 0, 0)                      \
  _ (AUTHORIZATION, "Authorization", "authorization", 23, 0)                                       \
  _ (CACHE_CONTROL, "Cache-Control", "cache-control", 24, 0)                                       \
  _ (CACHE_STATUS, "Cache-Status", "cache-status", 0, 0)                                           \
  _ (CAPSULE_PROTOCOL, "Capsule-Protocol", "capsule-protocol", 0, 0)                               \
  _ (CDN_CACHE_CONTROL, "CDN-Cache-Control", "cdn-cache-control", 0, 0)                            \
  _ (CDN_LOOP, "CDN-Loop", "cdn-loop", 0, 0)                                                       \
  _ (CLIENT_CERT, "Client-Cert", "client-cert", 0, 0)                                              \
  _ (CLIENT_CERT_CHAIN, "Client-Cert-Chain", "client-cert-chain", 0, 0)                            \
  _ (CLOSE, "Close", "close", 0, 0)                                                                \
  _ (CONNECTION, "Connection", "connection", 0,                                                    \
     HTTP_FIELD_LINE_F_INTERNAL | HTTP_FIELD_LINE_F_HOP_BY_HOP)                                    \
  _ (CONTENT_DIGEST, "Content-Digest", "content-digest", 0, 0)                                     \
  _ (CONTENT_DISPOSITION, "Content-Disposition", "content-disposition", 25, 0)                     \
  _ (CONTENT_ENCODING, "Content-Encoding", "content-encoding", 26, 0)                              \
  _ (CONTENT_LANGUAGE, "Content-Language", "content-language", 27, 0)                              \
  _ (CONTENT_LENGTH, "Content-Length", "content-length", 28, HTTP_FIELD_LINE_F_INTERNAL)           \
  _ (CONTENT_LOCATION, "Content-Location", "content-location", 29, 0)                              \
  _ (CONTENT_RANGE, "Content-Range", "content-range", 30, 0)                                       \
  _ (CONTENT_SECURITY_POLICY, "Content-Security-Policy", "content-security-policy", 0, 0)          \
  _ (CONTENT_TYPE, "Content-Type", "content-type", 31, 0)                                          \
  _ (COOKIE, "Cookie", "cookie", 32, 0)                                                            \
  _ (DATE, "Date", "date", 33, HTTP_FIELD_LINE_F_INTERNAL)                                         \
  _ (DIGEST, "Digest", "digest", 0, 0)                                                             \
  _ (DPOP, "DPoP", "dpop", 0, 0)                                                                   \
  _ (DPOP_NONCE, "DPoP-Nonce", "dpop-nonce", 0, 0)                                                 \
  _ (EARLY_DATA, "Early-Data", "early-data", 0, 0)                                                 \
  _ (ETAG, "ETag", "etag", 34, 0)                                                                  \
  _ (EXPECT, "Expect", "expect", 35, 0)                                                            \
  _ (EXPECT_CT, "Expect-CT", "expect-ct", 0, 0)                                                    \
  _ (EXPIRES, "Expires", "expires", 36, 0)                                                         \
  _ (FORWARDED, "Forwarded", "forwarded", 0, 0)                                                    \
  _ (FROM, "From", "from", 37, 0)                                                                  \
  _ (HOST, "Host", "host", 38, HTTP_FIELD_LINE_F_INTERNAL)                                         \
  _ (IF_MATCH, "If-Match", "if-match", 39, 0)                                                      \
  _ (IF_MODIFIED_SINCE, "If-Modified-Since", "if-modified-since", 40, 0)                           \
  _ (IF_NONE_MATCH, "If-None-Match", "if-none-match", 41, 0)                                       \
  _ (IF_RANGE, "If-Range", "if-range", 42, 0)                                                      \
  _ (IF_UNMODIFIED_SINCE, "If-Unmodified-Since", "if-unmodified-since", 43, 0)                     \
  _ (KEEP_ALIVE, "Keep-Alive", "keep-alive", 0, HTTP_FIELD_LINE_F_HOP_BY_HOP)                      \
  _ (LAST_MODIFIED, "Last-Modified", "last-modified", 44, 0)                                       \
  _ (LINK, "Link", "link", 45, 0)                                                                  \
  _ (LOCATION, "Location", "location", 46, 0)                                                      \
  _ (MAX_FORWARDS, "Max-Forwards", "max-forwards", 47, 0)                                          \
  _ (ORIGIN, "Origin", "origin", 0, 0)                                                             \
  _ (PRIORITY, "Priority", "priority", 0, 0)                                                       \
  _ (PROXY_AUTHENTICATE, "Proxy-Authenticate", "proxy-authenticate", 48,                           \
     HTTP_FIELD_LINE_F_HOP_BY_HOP)                                                                 \
  _ (PROXY_AUTHENTICATION_INFO, "Proxy-Authentication-Info", "proxy-authentication-info", 0,       \
     HTTP_FIELD_LINE_F_HOP_BY_HOP)                                                                 \
  _ (PROXY_AUTHORIZATION, "Proxy-Authorization", "proxy-authorization", 49,                        \
     HTTP_FIELD_LINE_F_HOP_BY_HOP)                                                                 \
  _ (PROXY_CONNECTION, "Proxy-Connection", "proxy-connection", 0, HTTP_FIELD_LINE_F_HOP_BY_HOP)    \
  _ (PROXY_STATUS, "Proxy-Status", "proxy-status", 0, HTTP_FIELD_LINE_F_HOP_BY_HOP)                \
  _ (PURPOSE, "Purpose", "purpose", 0, 0)                                                          \
  _ (RANGE, "Range", "range", 50, 0)                                                               \
  _ (REFERER, "Referer", "referer", 51, 0)                                                         \
  _ (REFRESH, "Refresh", "refresh", 52, 0)                                                         \
  _ (REPR_DIGEST, "Repr-Digest", "repr-digest", 0, 0)                                              \
  _ (RETRY_AFTER, "Retry-After", "retry-after", 53, 0)                                             \
  _ (SERVER, "Server", "server", 54, HTTP_FIELD_LINE_F_INTERNAL)                                   \
  _ (SET_COOKIE, "Set-Cookie", "set-cookie", 55, 0)                                                \
  _ (SIGNATURE, "Signature", "signature", 0, 0)                                                    \
  _ (SIGNATURE_INPUT, "Signature-Input", "signature-input", 0, 0)                                  \
  _ (STRICT_TRANSPORT_SECURITY, "Strict-Transport-Security", "strict-transport-security", 56, 0)   \
  _ (TE, "TE", "te", 0, HTTP_FIELD_LINE_F_HOP_BY_HOP)                                              \
  _ (TIMING_ALLOW_ORIGIN, "Timing-Allow-Origin", "timing-allow-origin", 0, 0)                      \
  _ (TRAILER, "Trailer", "trailer", 0, HTTP_FIELD_LINE_F_HOP_BY_HOP)                               \
  _ (TRANSFER_ENCODING, "Transfer-Encoding", "transfer-encoding", 57,                              \
     HTTP_FIELD_LINE_F_INTERNAL | HTTP_FIELD_LINE_F_HOP_BY_HOP)                                    \
  _ (UPGRADE, "Upgrade", "upgrade", 0, HTTP_FIELD_LINE_F_INTERNAL | HTTP_FIELD_LINE_F_HOP_BY_HOP)  \
  _ (UPGRADE_INSECURE_REQUESTS, "Upgrade-Insecure-Requests", "upgrade-insecure-requests", 0, 0)    \
  _ (USER_AGENT, "User-Agent", "user-agent", 58, HTTP_FIELD_LINE_F_INTERNAL)                       \
  _ (VARY, "Vary", "vary", 59, 0)                                                                  \
  _ (VIA, "Via", "via", 60, 0)                                                                     \
  _ (WANT_CONTENT_DIGEST, "Want-Content-Digest", "want-content-digest", 0, 0)                      \
  _ (WANT_REPR_DIGEST, "Want-Repr-Digest", "want-repr-digest", 0, 0)                               \
  _ (WWW_AUTHENTICATE, "WWW-Authenticate", "www-authenticate", 61, 0)                              \
  _ (X_CONTENT_TYPE_OPTIONS, "X-Content-Type-Options", "x-content-type-options", 0, 0)             \
  _ (X_FORWARDED_FOR, "X-Forwarded-For", "x-forwarded-for", 0, 0)                                  \
  _ (X_FRAME_OPTIONS, "X-Frame-Options", "x-frame-options", 0, 0)                                  \
  _ (X_XSS_PROTECTION, "X-XSS-Protection", "x-xss-protection", 0, 0)

typedef enum http_header_name_ : u16
{
#define _(sym, str_canonical, str_lower, hpack_index, flags) HTTP_HEADER_##sym,
  foreach_http_header_name
#undef _
    HTTP_HEADER_UNKNOWN, /* last, internal use only */
} http_header_name_t;

#define HTTP_BOOLEAN_TRUE "?1"

#define foreach_http_upgrade_proto                                            \
  _ (CONNECT_UDP, "connect-udp")                                              \
  _ (CONNECT_IP, "connect-ip")                                                \
  _ (WEBSOCKET, "websocket")

typedef enum http_upgrade_proto_ : u8
{
  HTTP_UPGRADE_PROTO_NA = 0, /* indicating standard CONNECT where protocol is omitted */
#define _(sym, str) HTTP_UPGRADE_PROTO_##sym,
  foreach_http_upgrade_proto
#undef _
} http_upgrade_proto_t;

typedef enum http_msg_data_type_
{
  HTTP_MSG_DATA_INLINE,
  HTTP_MSG_DATA_PTR,
  HTTP_MSG_DATA_STREAMING,
  /* The value below is used for boundary checks of http_msg_data_type_t */
  HTTP_MSG_DATA_N_TYPES,
} http_msg_data_type_t;

typedef enum http_msg_data_flags_ : u8
{
  HTTP_MSG_DATA_F_EXPECT_CONTINUE = 1 << 0,
} http_msg_data_flags_t;

typedef struct http_field_line_
{
  u32 name_offset;
  u16 name_len;
  http_field_line_flags_t flags;
  u32 value_offset;
  u32 value_len;
} http_field_line_t;

typedef enum http_url_scheme_ : u8
{
  HTTP_URL_SCHEME_HTTP,
  HTTP_URL_SCHEME_HTTPS,
  HTTP_URL_SCHEME_MASQUE,
  HTTP_URL_SCHEME_UNKNOWN, /* for internal use */
} http_url_scheme_t;

typedef enum http_uri_type_
{
  HTTP_URI_TYPE_RELATIVE,
  HTTP_URI_TYPE_ABSOLUTE,
} http_uri_type_t;

typedef enum http_target_form_ : u8
{
  HTTP_TARGET_ORIGIN_FORM,
  HTTP_TARGET_ABSOLUTE_FORM,
  HTTP_TARGET_AUTHORITY_FORM,
  HTTP_TARGET_ASTERISK_FORM
} http_target_form_t;

typedef struct http_msg_data_
{
  http_msg_data_type_t type;
  http_msg_data_flags_t flags;
  u64 len;
  http_url_scheme_t scheme;
  http_target_form_t target_form;
  u32 target_authority_offset;
  u32 target_authority_len;
  u32 target_path_offset;
  u32 target_path_len;
  u32 target_query_offset;
  u32 target_query_len;
  u32 headers_offset;
  u32 headers_len;
  u32 body_offset;
  u64 body_len;
  uword headers_ctx;
  http_upgrade_proto_t upgrade_proto;
  u8 data[0];
} http_msg_data_t;

typedef struct http_msg_
{
  http_msg_type_t type;
  union
  {
    http_req_method_t method_type;
    http_status_code_t code;
  };
  http_msg_data_t data;
} http_msg_t;

typedef union
{
  struct
  {
    /* req first to overlap with listeners and ho connections indices */
    u32 req_index : 29;
    u32 version : 3;
  };
  u32 as_u32;
} http_req_handle_t;

STATIC_ASSERT (sizeof (http_req_handle_t) == sizeof (u32), "must fit in u32");

always_inline http_version_t
http_session_get_version (session_t *s)
{
  http_req_handle_t h;
  h.as_u32 = s->connection_index;
  return (http_version_t) h.version;
}

always_inline u8 *
format_http_version (u8 *s, va_list *va)
{
  http_version_t v = va_arg (*va, int);
  switch (v)
    {
    case HTTP_VERSION_1:
      s = format (s, "HTTP/1.1");
      break;
    case HTTP_VERSION_2:
      s = format (s, "HTTP/2");
      break;
    case HTTP_VERSION_3:
      s = format (s, "HTTP/3");
      break;
    default:
      s = format (s, "unknown");
      break;
    }
  return s;
}

always_inline u8 *
format_http_method (u8 *s, va_list *va)
{
  http_req_method_t method = va_arg (*va, int);
  u8 *t = 0;

  switch (method)
    {
#define _(s, str)                                                                                  \
  case HTTP_REQ_##s:                                                                               \
    t = (u8 *) (str);                                                                              \
    break;
      foreach_http_method
#undef _
	default : return format (s, "unknown");
    }
  return format (s, "%s", t);
}

/* The %U length argument is a uword. */
always_inline u8 *
format_http_bytes (u8 *s, va_list *va)
{
  const u8 *bytes = va_arg (*va, void *);
  uword n_bytes = va_arg (*va, uword);

  for (uword i = 0; i < n_bytes; i++)
    {
      if (isprint (bytes[i]))
	s = format (s, "%c", bytes[i]);
      else
	s = format (s, "\\x%02x", bytes[i]);
    }

  return s;
}

#define HTTP_U64_MAX_DECIMAL_DIGITS 20

/**
 * Encode an unsigned integer as decimal ASCII, writing backwards from end.
 * The caller must provide HTTP_U64_MAX_DECIMAL_DIGITS bytes before end.
 * Returns the first digit; no terminating NUL is written.
 */
always_inline u8 *
http_encode_u64_decimal (u8 *end, u64 value)
{
  do
    {
      *--end = '0' + value % 10;
      value /= 10;
    }
  while (value);
  return end;
}

always_inline u8
http_token_char_is_valid (u8 c)
{
  /* RFC 9110 tchar */
  static uword tchar[4] = {
    0x03ff6cfa00000000,
    0x57ffffffc7fffffe,
    0x0000000000000000,
    0x0000000000000000,
  };
  return clib_bitmap_get_no_check (tchar, c);
}

always_inline u8
http_token_is_valid (u8 *value, u32 len)
{
  if (!len)
    return 0;
  for (u32 i = 0; i < len; i++)
    if (!http_token_char_is_valid (value[i]))
      return 0;
  return 1;
}

always_inline u8
http_scheme_is_valid (u8 *value, u32 len)
{
  /* RFC 3986 3.1: ALPHA *(ALPHA / DIGIT / '+' / '-' / '.') */
  if (!len || !isalpha (value[0]) || value[0] >= 0x80)
    return 0;
  for (u32 i = 1; i < len; i++)
    if (value[i] >= 0x80 ||
	!(isalnum (value[i]) || value[i] == '+' || value[i] == '-' || value[i] == '.'))
      return 0;
  return 1;
}

always_inline u8
http_uri_unreserved_char_is_valid (u8 c)
{
  return (c < 0x80 && isalnum (c)) || (c && strchr ("-._~", c));
}

always_inline u8
http_uri_reg_name_char_is_valid (u8 c)
{
  /* unreserved / sub-delims */
  static uword valid_chars[4] = {
    0x2bff7fd200000000,
    0x47fffffe87fffffe,
    0x0000000000000000,
    0x0000000000000000,
  };
  return clib_bitmap_get_no_check (valid_chars, c);
}

typedef enum
{
  HTTP_URI_COMPONENT_REG_NAME,
  HTTP_URI_COMPONENT_USERINFO,
  HTTP_URI_COMPONENT_PATH,
  HTTP_URI_COMPONENT_QUERY,
} http_uri_component_t;

always_inline u8
http_uri_hex_digit_is_valid (u8 c)
{
  return (u8) (c - '0') <= 9 || (u8) ((c | 0x20) - 'a') <= 5;
}

always_inline u8
http_uri_escape_digits_are_valid (const u8 *value, u32 len, u32 pos)
{
  return len - pos >= 3 && http_uri_hex_digit_is_valid (value[pos + 1]) &&
	 http_uri_hex_digit_is_valid (value[pos + 2]);
}

/* For a combined path and query, optionally report the first '?' or len. */
always_inline int
_http_validate_uri_component (const u8 *value, u32 len, http_uri_component_t component,
			      int *is_encoded, u32 *query_offset)
{
  int encoded = 0;
  u32 i = 0, query = len;

#if defined(CLIB_HAVE_VEC128_UNALIGNED_LOAD_STORE) && defined(CLIB_HAVE_VEC128_MSB_MASK) &&        \
  defined(CLIB_VEC128_DYNAMIC_SHUFFLE_DEFINED)
  if (len >= 16)
    {
      /* Each low-nibble entry has one bit per allowed high nibble.
       * Start with the reg-name alphabet and add the component delimiters. */
      u8x16 allowed_lo = { 0xa8, 0xfc, 0xf8, 0xf8, 0xfc, 0xf8, 0xfc, 0xfc,
			   0xfc, 0xfc, 0xf4, 0x5c, 0x54, 0x5c, 0xd4, 0x70 };
      const u8x16 high_bit = { 1, 2, 4, 8, 16, 32, 64, 128 };

      if (component != HTTP_URI_COMPONENT_REG_NAME)
	allowed_lo[':' & 0xf] |= 1 << (':' >> 4);
      if (component >= HTTP_URI_COMPONENT_PATH)
	{
	  allowed_lo['@' & 0xf] |= 1 << ('@' >> 4);
	  allowed_lo['/' & 0xf] |= 1 << ('/' >> 4);
	}
      if (component == HTTP_URI_COMPONENT_QUERY)
	allowed_lo['?' & 0xf] |= 1 << ('?' >> 4);

      for (; len - i >= 16; i += 16)
	{
	  u8x16 bytes = u8x16_load_unaligned ((void *) (value + i));
	  u8x16 lo = bytes & u8x16_splat (0xf), hi = bytes >> 4;
	  u8x16 allowed =
	    u8x16_shuffle_dynamic (allowed_lo, lo) & u8x16_shuffle_dynamic (high_bit, hi);
	  u32 special = u8x16_msb_mask (allowed == u8x16_splat (0));

	  if (query_offset && query == len)
	    {
	      u32 questions = u8x16_msb_mask (bytes == u8x16_splat ('?'));
	      if (questions)
		query = i + count_trailing_zeros (questions);
	    }
	  /* Hex digits are already allowed bytes, so check only the '%' lane. */
	  for (; special; special &= special - 1)
	    {
	      u32 pos = i + count_trailing_zeros (special);
	      if (value[pos] != '%' || !http_uri_escape_digits_are_valid (value, len, pos))
		return -1;
	      encoded = 1;
	    }
	}
    }
#endif

  for (; i < len; i++)
    {
      u8 c = value[i];
      if (http_uri_reg_name_char_is_valid (c) ||
	  (component != HTTP_URI_COMPONENT_REG_NAME && c == ':') ||
	  (component >= HTTP_URI_COMPONENT_PATH && (c == '@' || c == '/')))
	continue;
      if (component == HTTP_URI_COMPONENT_QUERY && c == '?')
	{
	  if (query_offset && query == len)
	    query = i;
	  continue;
	}
      if (c != '%' || !http_uri_escape_digits_are_valid (value, len, i))
	return -1;
      i += 2;
      encoded = 1;
    }
  if (is_encoded)
    *is_encoded = encoded;
  if (query_offset)
    *query_offset = query;
  return 0;
}

/* Validate encoded URI components without decoding, QUERY covers combined path and query. */
always_inline int
http_validate_uri_component (u8 *value, u32 len, http_uri_component_t component, int *is_encoded)
{
  return _http_validate_uri_component (value, len, component, is_encoded, 0);
}

always_inline int
http_validate_target_syntax (u8 *target, u32 len, int is_query, int *is_encoded)
{
  return http_validate_uri_component (
    target, len, is_query ? HTTP_URI_COMPONENT_QUERY : HTTP_URI_COMPONENT_PATH, is_encoded);
}

/**
 * An "absolute-path" rule validation (RFC9110 section 4.1).
 *
 * @param path       Vector of target path to validate.
 * @param is_encoded Return flag that indicates if percent-encoded (optional).
 *
 * @return @c 0 on success.
 */
always_inline int
http_validate_abs_path_syntax (u8 *path, int *is_encoded)
{
  return http_validate_target_syntax (path, vec_len (path), 0, is_encoded);
}

/**
 * A "query" rule validation (RFC3986 section 2.1).
 *
 * @param query      Target query to validate.
 * @param is_encoded Return flag that indicates if percent-encoded (optional).
 *
 * @return @c 0 on success.
 */
always_inline int
http_validate_query_syntax (u8 *query, int *is_encoded)
{
  return http_validate_target_syntax (query, vec_len (query), 1, is_encoded);
}

typedef struct
{
  const u8 *next;
  const u8 *end;
  u16 slash_mask;
  u16 percent_mask;
  u8 block_len;
} http_path_iter_t;

typedef struct
{
  const u8 *data;
  u32 len;
  u8 is_encoded;
} http_path_segment_t;

/** Initialize an iterator over a validated, encoded path slice. */
always_inline http_path_iter_t
http_path_iter_init (const u8 *path, u32 len)
{
  if (!len)
    return (http_path_iter_t) {};
  return (http_path_iter_t) { .next = path, .end = path + len };
}

/**
 * Return 1 and a borrowed segment slice, or 0 when the path is exhausted.
 * Literal slashes delimit segments. Empty segments, including the segment
 * after a trailing slash, are returned. An empty path has no segments.
 */
always_inline u8
http_path_iter_next (http_path_iter_t *iter, http_path_segment_t *segment)
{
  const u8 *p = iter->next;
  u8 is_encoded = 0;

  if (!p)
    return 0;

#if defined(CLIB_HAVE_VEC128_UNALIGNED_LOAD_STORE) && defined(CLIB_HAVE_VEC128_MSB_MASK)
  while (iter->block_len || iter->end - p >= 16)
    {
      if (!iter->block_len)
	{
	  u8x16 bytes = u8x16_load_unaligned ((void *) p);
	  iter->slash_mask = u8x16_msb_mask (bytes == u8x16_splat ('/'));
	  iter->percent_mask = u8x16_msb_mask (bytes == u8x16_splat ('%'));
	  iter->block_len = 16;
	}
      if (iter->slash_mask)
	{
	  u32 slash = count_trailing_zeros (iter->slash_mask);
	  is_encoded |= (iter->percent_mask & pow2_mask (slash)) != 0;
	  /* Retain the masks for unread bytes after this slash. */
	  iter->slash_mask >>= slash + 1;
	  iter->percent_mask >>= slash + 1;
	  iter->block_len -= slash + 1;
	  p += slash;
	  break;
	}
      is_encoded |= iter->percent_mask != 0;
      p += iter->block_len;
      iter->block_len = 0;
    }
#endif

  while (p != iter->end && *p != '/')
    is_encoded |= *p++ == '%';

  *segment =
    (http_path_segment_t) { .data = iter->next, .len = p - iter->next, .is_encoded = is_encoded };
  iter->next = p == iter->end ? 0 : p + 1;
  return 1;
}

#define htoi(x) (isdigit (x) ? ((x) - '0') : (tolower (x) - 'a' + 10))

/**
 * Decode validated percent escapes into a buffer with room for len bytes.
 * The buffers may overlap when dst starts at or before src.
 * Return the number of bytes written.
 */
always_inline u32
http_percent_decode_to (u8 *dst, const u8 *src, u32 len)
{
  u32 written = 0;

  for (u32 i = 0; i < len; i++)
    {
      u8 c = src[i];
      if (c == '%')
	{
	  c = (htoi (src[i + 1]) << 4) | htoi (src[i + 2]);
	  i += 2;
	}
      dst[written++] = c;
    }
  return written;
}

/**
 * Decode data with validated percent escapes.
 *
 * @param src Data to decode.
 * @param len Length of data to decode.
 *
 * @return New vector with decoded data.
 *
 * The caller is always responsible to free the returned vector.
 */
always_inline u8 *
http_percent_decode (u8 *src, u32 len)
{
  if (!len)
    return 0;
  u8 *decoded_uri = vec_new (u8, len);
  vec_set_len (decoded_uri, http_percent_decode_to (decoded_uri, src, len));
  return decoded_uri;
}

/**
 * Sanitize HTTP path by squashing repeating slashes and removing
 * dot segments from path (RFC3986 section 5.2.4)
 *
 * @param path Path to sanitize.
 *
 * @return New vector with sanitized path.
 *
 * The caller is always responsible to free the returned vector.
 */
always_inline u8 *
http_path_sanitize (u8 *path)
{
  u32 *segments = 0, *segments_len = 0, segment_len;
  u8 *new_path = 0;
  int i, ii;

  if (!path || vec_len (path) == 0)
    return vec_new (u8, 0);

  segments = vec_new (u32, 1);
  /* first segment */
  segments[0] = (path[0] == '/' ? 1 : 0);
  /* find all segments */
  for (i = 1; i < (vec_len (path) - 1); i++)
    {
      if (path[i] == '/')
	vec_add1 (segments, i + 1);
    }
  /* dummy tail */
  vec_add1 (segments, vec_len (path));

  /* scan all segments for "." and ".." */
  segments_len = vec_new (u32, vec_len (segments) - 1);
  for (i = 0; i < vec_len (segments_len); i++)
    {
      segment_len = segments[i + 1] - segments[i];
      /* aside from dots, skip empty segments (double slashes) */
      if ((segment_len == 2 && path[segments[i]] == '.') || segment_len == 1)
	segment_len = 0;
      else if (segment_len == 3 && path[segments[i]] == '.' &&
	       path[segments[i] + 1] == '.')
	{
	  segment_len = 0;
	  /* remove parent (if any) */
	  for (ii = i - 1; ii >= 0; ii--)
	    {
	      if (segments_len[ii])
		{
		  segments_len[ii] = 0;
		  break;
		}
	    }
	}
      segments_len[i] = segment_len;
    }

  /* we might end with empty path, so return at least empty vector */
  new_path = vec_new (u8, 0);
  /* append all valid segments */
  for (i = 0; i < vec_len (segments_len); i++)
    {
      if (segments_len[i])
	vec_add (new_path, path + segments[i], segments_len[i]);
    }
  vec_free (segments);
  vec_free (segments_len);
  return new_path;
}

typedef struct
{
  http_token_t name;
  http_token_t value;
} http_header_t;

typedef struct
{
  http_token_t *values;
  uword *value_by_name;
  u8 *buf;
  char **concatenated_values;
} http_header_table_t;

#define HTTP_HEADER_TABLE_NULL                                                \
  {                                                                           \
    .values = 0, .value_by_name = 0, .buf = 0, .concatenated_values = 0,      \
  }

/**
 * Case-sensitive comparison of two tokens.
 *
 * @param actual       Pointer to the first token.
 * @param actual_len   Length of the first token.
 * @param expected     Pointer to the second token.
 * @param expected_len Length of the second token.
 *
 * @return @c 1 if tokens are same, @c 0 otherwise.
 */
always_inline u8
http_token_is (const char *actual, uword actual_len, const char *expected,
	       uword expected_len)
{
  ASSERT (actual != 0);
  if (actual_len != expected_len)
    return 0;
  return memcmp (actual, expected, expected_len) == 0 ? 1 : 0;
}

/* Based on searching for a value in a given range from Hacker's Delight */
always_inline uword
http_tolower_word (uword x)
{
#if uword_bits == 64
  uword all_bytes = 0x0101010101010101;
#else
  uword all_bytes = 0x01010101;
#endif
  uword d, y;
  d = (x | (0x80 * all_bytes)) - (0x41 * all_bytes);
  d = ~((x | (0x7F * all_bytes)) ^ d);
  y = (d & (0x7F * all_bytes)) + (0x66 * all_bytes);
  y = y | d;
  y = y | (0x7F * all_bytes);
  y = ~y;
  y = (y >> 2) & (0x20 * all_bytes);
  return (x | y);
}

/**
 * Case-insensitive comparison of two tokens.
 *
 * @param actual       Pointer to the first token.
 * @param actual_len   Length of the first token.
 * @param expected     Pointer to the second token.
 * @param expected_len Length of the second token.
 *
 * @return @c 1 if tokens are same, @c 0 otherwise.
 */
always_inline u8
http_token_is_case (const char *actual, uword actual_len, const char *expected, uword expected_len)
{
  uword i = expected_len;
  ASSERT (actual != 0);
  if (actual_len != expected_len)
    return 0;

#ifdef CLIB_HAVE_VEC128_UNALIGNED_LOAD_STORE
  if (i >= 16)
    {
      const u8x16 upper_a = u8x16_splat ('A'), upper_z = u8x16_splat ('Z');
      const u8x16 case_bit = u8x16_splat (0x20);
      for (;;)
	{
	  u8x16 a = u8x16_load_unaligned ((void *) actual);
	  u8x16 e = u8x16_load_unaligned ((void *) expected);
	  a |= ((a >= upper_a) & (a <= upper_z)) & case_bit;
	  e |= ((e >= upper_a) & (e <= upper_z)) & case_bit;
	  if (!u8x16_is_equal (a, e))
	    return 0;
	  if (i == 16)
	    return 1;

	  /* Overlap the final loads so they stay within both tokens. */
	  uword step = clib_min (i - 16, 16);
	  actual += step;
	  expected += step;
	  i -= step;
	}
    }
#endif

  /* Tokens may be unaligned, so use memcpy for word loads. */
  while (i >= sizeof (uword))
    {
      uword a, e;
      clib_memcpy_fast (&a, actual, sizeof (a));
      clib_memcpy_fast (&e, expected, sizeof (e));
      if (http_tolower_word (a) != http_tolower_word (e))
	return 0;
      actual += sizeof (uword);
      expected += sizeof (uword);
      i -= sizeof (uword);
    }
  if (i > 0)
    {
      uword a = 0, e = 0;
      clib_memcpy_fast (&a, actual, i);
      clib_memcpy_fast (&e, expected, i);
      if (http_tolower_word (a) != http_tolower_word (e))
	return 0;
    }
  return 1;
}

static inline u8
http_expect_has_continue (const char *value, u32 len)
{
  static const char continue_token[] = "100-continue";
  if (len <= sizeof (continue_token) - 1)
    return len == sizeof (continue_token) - 1 &&
	   http_token_is_case (value, len, http_token_lit (continue_token));

  const char *end = value + len;
  while (value < end)
    {
      const char *next = value;
      bool quoted = false;
      for (; next < end; next++)
	{
	  if (*next == ',' && !quoted)
	    break;
	  if (*next == '"')
	    quoted = !quoted;
	  else if (quoted && *next == '\\' && next + 1 < end)
	    next++;
	}

      const char *last = next;
      while (value < last && (*value == ' ' || *value == '\t'))
	value++;
      while (value < last && (last[-1] == ' ' || last[-1] == '\t'))
	last--;
      if (value < last && http_token_is_case (value, last - value, http_token_lit (continue_token)))
	return 1;
      value = next < end ? next + 1 : end;
    }
  return 0;
}

/**
 * Check if there is occurrence of token in another token.
 *
 * @param haystack     Pointer to the token being searched.
 * @param haystack_len Length of the token being searched.
 * @param needle       The token to search for.
 * @param needle_len   Length of the token to search for.
 *
 * @return @c 1 if in case of success, @c 0 otherwise.
 */
always_inline u8
http_token_contains (const char *haystack, uword haystack_len,
		     const char *needle, uword needle_len)
{
  uword end_index, i;
  ASSERT (haystack != 0);
  if (haystack_len < needle_len)
    return 0;
  end_index = haystack_len - needle_len;
  for (i = 0; i <= end_index; i++)
    {
      if (!memcmp (haystack + i, needle, needle_len))
	return 1;
    }
  return 0;
}

/**
 * Reset header table before reuse.
 *
 * @param ht Header table to reset.
 */
always_inline void
http_reset_header_table (http_header_table_t *ht)
{
  int i;
  hash_pair_t *p;
  for (i = 0; i < vec_len (ht->concatenated_values); i++)
    vec_free (ht->concatenated_values[i]);
  vec_reset_length (ht->concatenated_values);
  vec_reset_length (ht->values);
  vec_reset_length (ht->buf);
  hash_foreach_pair (p, ht->value_by_name, ({
		       void *k = uword_to_pointer (p->key, void *);
		       clib_mem_free (k);
		     }));
  hash_free (ht->value_by_name);
}

/**
 * Initialize header table input buffer.
 * @param ht  Header table.
 * @param msg HTTP transport message metadata.
 */
always_inline void
http_init_header_table_buf (http_header_table_t *ht, http_msg_t msg)
{
  vec_validate (ht->buf, msg.data.headers_len - 1);
}

/**
 * Free header table's memory.
 *
 * @param ht Header table to free.
 */
always_inline void
http_free_header_table (http_header_table_t *ht)
{
  int i;
  hash_pair_t *p;
  for (i = 0; i < vec_len (ht->concatenated_values); i++)
    vec_free (ht->concatenated_values[i]);
  vec_free (ht->concatenated_values);
  vec_free (ht->values);
  vec_free (ht->buf);
  hash_foreach_pair (p, ht->value_by_name, ({
		       void *k = uword_to_pointer (p->key, void *);
		       clib_mem_free (k);
		     }));
  hash_free (ht->value_by_name);
}

static uword
_http_ht_hash_key_sum (hash_t *h, uword key)
{
  http_token_t *name = uword_to_pointer (key, http_token_t *);
  uword last[3] = {};
  const uwordu *q = (const uwordu *) name->base;
  u64 a, b, c, n;

  a = b = (uword_bits == 64) ? 0x9e3779b97f4a7c13LL : 0x9e3779b9;
  c = 0;
  n = name->len;

  while (n >= 3 * sizeof (uword))
    {
      a += http_tolower_word (q[0]);
      b += http_tolower_word (q[1]);
      c += http_tolower_word (q[2]);
      hash_mix (a, b, c);
      n -= 3 * sizeof (uword);
      q += 3;
    }

  c += name->len;

  if (n > 0)
    {
      clib_memcpy_fast (&last, q, n);
      a += http_tolower_word (last[0]);
      b += http_tolower_word (last[1]);
      c += http_tolower_word (last[2]);
    }

  hash_mix (a, b, c);

  return c;
}

static uword
_http_ht_hash_key_equal (hash_t *h, uword key1, uword key2)
{
  http_token_t *name1 = uword_to_pointer (key1, http_token_t *);
  http_token_t *name2 = uword_to_pointer (key2, http_token_t *);
  return name1 && name2 &&
	 http_token_is_case (name1->base, name1->len, name2->base, name2->len);
}

static u8 *
_http_ht_format_pair (u8 *s, va_list *args)
{
  http_header_table_t *ht = va_arg (*args, http_header_table_t *);
  void *CLIB_UNUSED (*v) = va_arg (*args, void *);
  hash_pair_t *p = va_arg (*args, hash_pair_t *);
  http_token_t *name = uword_to_pointer (p->key, http_token_t *);
  http_token_t *value = vec_elt_at_index (ht->values, p->value[0]);

  s = format (s, "%U: %U", format_http_bytes, name->base, name->len,
	      format_http_bytes, value->base, value->len);

  return s;
}

/**
 * Build header table.
 *
 * @param header_table Header table with loaded buffer.
 * @param msg HTTP transport message metadata.
 *
 * @note If reusing already allocated header table use
 * @c http_reset_header_table first.
 */
always_inline void
http_build_header_table (http_header_table_t *ht, http_msg_t msg)
{
  http_token_t name, *value;
  http_field_line_t *field_lines, *field_line;
  uword *p;

  ASSERT (ht);
  field_lines = uword_to_pointer (msg.data.headers_ctx, http_field_line_t *);
  ht->value_by_name = hash_create2 (
    0, sizeof (http_token_t), sizeof (uword), _http_ht_hash_key_sum,
    _http_ht_hash_key_equal, _http_ht_format_pair, ht);

  vec_foreach (field_line, field_lines)
    {
      name.base = (char *) (ht->buf + field_line->name_offset);
      name.len = field_line->name_len;
      /* check if header is repeated */
      p = hash_get_mem (ht->value_by_name, &name);
      if (p)
	{
	  char *new_value = 0;
	  value = vec_elt_at_index (ht->values, p[0]);
	  u32 new_len = value->len + field_line->value_len + 2;
	  vec_validate (new_value, new_len - 1);
	  clib_memcpy (new_value, value->base, value->len);
	  new_value[value->len] = ',';
	  new_value[value->len + 1] = ' ';
	  clib_memcpy (new_value + value->len + 2,
		       ht->buf + field_line->value_offset,
		       field_line->value_len);
	  vec_add1 (ht->concatenated_values, new_value);
	  value->base = new_value;
	  value->len = new_len;
	  continue;
	}
      /* or create new record */
      vec_add2 (ht->values, value, 1);
      value->base = (char *) (ht->buf + field_line->value_offset);
      value->len = field_line->value_len;
      hash_set_mem_alloc (&ht->value_by_name, &name, value - ht->values);
    }
}

/**
 * Try to find given header name in header table.
 *
 * @param header_table Header table to search.
 * @param name Header name to match.
 *
 * @return Header value in case of success, @c 0 otherwise.
 */
always_inline const http_token_t *
http_get_header (http_header_table_t *header_table, const char *name,
		 uword name_len)
{
  uword *p;
  http_token_t *value;
  http_token_t name_token = { (char *) name, name_len };

  p = hash_get_mem (header_table->value_by_name, &name_token);
  if (p)
    {
      value = vec_elt_at_index (header_table->values, p[0]);
      return value;
    }

  return 0;
}

/**
 * Print all headers in http header table.
 *
 * @note arg0 - http_header_table_t *ht, arg1 - char *line_prefix
 */
always_inline u8 *
format_http_header_table (u8 *s, va_list *va)
{
  http_header_table_t *ht = va_arg (*va, http_header_table_t *);
  char *prefix = va_arg (*va, char *);
  void *v = (void *) ht->value_by_name;
  hash_t *h = hash_header (v);
  hash_pair_t *p;

  hash_foreach_pair (p, v, {
    s = format (s, "%s%U\n", prefix, h->format_pair, h->format_pair_arg, v, p);
  });

  return s;
}

typedef struct
{
  u32 len;	   /**< length of the header data buffer */
  u32 tail_offset; /**< current tail in header data */
  u8 *buf;	   /**< start of header data */
} http_headers_ctx_t;

/* Serialized headers follow variable-length tokens without alignment padding. */
typedef struct
{
  u32 len;
  u8 token[0];
} __clib_packed http_custom_token_t;

typedef struct
{
  http_field_line_flags_t flags;
  union
  {
    http_header_name_t name;
    struct
    {
      u16 len;
      u8 token[0];
    };
  };
} __clib_packed http_app_header_name_t;

typedef struct
{
  http_app_header_name_t name;
  http_custom_token_t value;
} __clib_packed http_app_header_t;

STATIC_ASSERT_SIZEOF (http_custom_token_t, 4);
STATIC_ASSERT_SIZEOF (http_app_header_name_t, 4);
STATIC_ASSERT_OFFSET_OF (http_app_header_name_t, len, 2);
STATIC_ASSERT_SIZEOF (http_app_header_t, 8);
STATIC_ASSERT_OFFSET_OF (http_app_header_t, value, 4);

/**
 * Initialize headers list context.
 *
 * @param ctx Headers list context.
 * @param buf Buffer, which store headers list, provided by app.
 * @param len Length of headers list buffer.
 */
always_inline void
http_init_headers_ctx (http_headers_ctx_t *ctx, u8 *buf, u32 len)
{
  ctx->len = len;
  ctx->tail_offset = 0;
  ctx->buf = buf;
}

always_inline int
http_add_header2 (http_headers_ctx_t *ctx, http_header_name_t name, const char *value,
		  uword value_len, u8 never_index)
{
  http_app_header_t *header;

  if ((ctx->tail_offset + sizeof (http_app_header_t) + value_len) > ctx->len)
    return -1;

  header = (http_app_header_t *) (ctx->buf + ctx->tail_offset);
  header->name.name = name;
  header->name.flags = never_index ? HTTP_FIELD_LINE_F_NEVER_INDEX : 0;
  header->value.len = (u32) value_len;
  clib_memcpy (header->value.token, (u8 *) value, value_len);
  ctx->tail_offset += sizeof (http_app_header_t) + value_len;
  return 0;
}

/**
 * Add header with predefined name to the headers list.
 *
 * @param ctx       Headers list context.
 * @param name      Header name ID (see @ref http_header_name_t).
 * @param value     Header value pointer.
 * @param value_len Header value length.
 *
 * @return @c 0 if in case of success, @c -1 otherwise.
 */
always_inline int
http_add_header (http_headers_ctx_t *ctx, http_header_name_t name, const char *value,
		 uword value_len)
{
  return http_add_header2 (ctx, name, value, value_len, 0);
}

always_inline int
http_add_custom_header2 (http_headers_ctx_t *ctx, const char *name, uword name_len,
			 const char *value, uword value_len, u8 never_index)
{
  http_custom_token_t *value_token;
  http_app_header_name_t *name_token;

  /* Custom header names store their length in 16 bits */
  if (name_len > CLIB_U16_MAX ||
      (ctx->tail_offset + 2 * sizeof (http_custom_token_t) + name_len + value_len) > ctx->len)
    return -1;

  /* name */
  name_token = (http_app_header_name_t *) (ctx->buf + ctx->tail_offset);
  name_token->len = (u16) name_len;
  clib_memcpy (name_token->token, (u8 *) name, name_token->len);
  name_token->flags = never_index ? HTTP_FIELD_LINE_F_NEVER_INDEX | HTTP_FIELD_LINE_F_CUSTOM_NAME :
				    HTTP_FIELD_LINE_F_CUSTOM_NAME;
  ctx->tail_offset += sizeof (http_app_header_name_t) + name_len;
  /* value */
  value_token = (http_custom_token_t *) (ctx->buf + ctx->tail_offset);
  value_token->len = (u32) value_len;
  clib_memcpy (value_token->token, (u8 *) value, value_token->len);
  ctx->tail_offset += sizeof (http_custom_token_t) + value_len;
  return 0;
}

/**
 * Add header with custom name to the headers list.
 *
 * @param ctx       Headers list context.
 * @param name      Header name pointer.
 * @param name_len  Header name length.
 * @param value     Header value pointer.
 * @param value_len Header value length.
 *
 * @return @c 0 if in case of success, @c -1 otherwise.
 */
always_inline int
http_add_custom_header (http_headers_ctx_t *ctx, const char *name, uword name_len,
			const char *value, uword value_len)
{
  return http_add_custom_header2 (ctx, name, name_len, value, value_len, 0);
}

/**
 * Truncate the header list
 *
 * @param ctx Headers list context.
 */
always_inline void
http_truncate_headers_list (http_headers_ctx_t *ctx)
{
  ctx->tail_offset = 0;
}

typedef enum http_uri_host_type_
{
  HTTP_URI_HOST_TYPE_IP4,
  HTTP_URI_HOST_TYPE_IP6,
  HTTP_URI_HOST_TYPE_REG_NAME
} http_uri_host_type_t;

typedef struct
{
  http_uri_host_type_t host_type;
  union
  {
    ip46_address_t ip;
    http_token_t reg_name;
  };
  u16 port;
} http_uri_authority_t;

always_inline int
_http_parse_ip4 (u8 **p, u8 *end, ip4_address_t *ip4)
{
  u8 n_octets = 0, digit, n_digits = 0;
  u16 dec_octet = 0;
  int rv = 0;

  while (*p != end)
    {
      if (**p >= '0' && **p <= '9')
	{
	  digit = **p - '0';
	  dec_octet = dec_octet * 10 + digit;
	  n_digits++;
	  /* must fit in 8 bits */
	  if (dec_octet > 255)
	    return -1;
	}
      else if (**p == '.' && n_digits)
	{
	  ip4->as_u8[n_octets++] = (u8) dec_octet;
	  dec_octet = 0;
	  n_digits = 0;
	  /* too many octets */
	  if (n_octets >= ARRAY_LEN (ip4->as_u8))
	    return -1;
	}
      else
	{
	  /* probably more data (delimiter) after IPv4 address */
	  rv = **p;
	  break;
	}

      (*p)++;
    }

  /* must end with octet */
  if (!n_digits)
    return -1;

  ip4->as_u8[n_octets++] = (u8) dec_octet;

  /* too few octets */
  if (n_octets < ARRAY_LEN (ip4->as_u8))
    return -1;

  return rv;
}

/* Parse through end or a delimiter, leaving *p at the delimiter. */
always_inline int
_http_parse_ip6 (u8 **p, u8 *end, ip6_address_t *ip6)
{
  u8 *pos = *p;
  u32 n_hex_quads = 0, double_colon_index = ~0U;

  if (pos == end)
    return -1;
  if (*pos == ':')
    {
      if (end - pos < 2 || pos[1] != ':')
	return -1;
      double_colon_index = 0;
      pos += 2;
    }

  while (pos != end)
    {
      u8 *quad_start = pos;
      u32 hex_quad = 0, n_hex_digits = 0;
      while (pos != end && isxdigit (*pos))
	{
	  if (++n_hex_digits > 4)
	    return -1;
	  hex_quad = (hex_quad << 4) | htoi (*pos);
	  pos++;
	}

      if (pos != end && *pos == '.')
	{
	  /* IPv4 tail occupies the final two hex quads */
	  if (n_hex_quads > ARRAY_LEN (ip6->as_u16) - 2)
	    return -1;
	  pos = quad_start;
	  for (u32 i = 0; i < 4; i++)
	    {
	      u8 *octet_start = pos;
	      u32 octet = 0, n_digits = 0;
	      while (pos != end && *pos >= '0' && *pos <= '9')
		{
		  octet = octet * 10 + *pos++ - '0';
		  if (++n_digits > 3 || octet > 255)
		    return -1;
		}
	      if (!n_digits || (n_digits > 1 && *octet_start == '0'))
		return -1;
	      ip6->as_u8[2 * n_hex_quads + i] = octet;
	      if (i < 3)
		{
		  if (pos == end || *pos++ != '.')
		    return -1;
		}
	    }
	  n_hex_quads += 2;
	  break;
	}

      if (!n_hex_digits)
	break;
      if (n_hex_quads == ARRAY_LEN (ip6->as_u16))
	return -1;
      ip6->as_u16[n_hex_quads++] = clib_host_to_net_u16 ((u16) hex_quad);
      if (pos == end || *pos != ':')
	break;
      pos++;
      if (pos != end && *pos == ':')
	{
	  if (double_colon_index != ~0U)
	    return -1;
	  double_colon_index = n_hex_quads;
	  pos++;
	}
      else if (pos == end || !isxdigit (*pos))
	return -1;
    }

  if (pos != end && (*pos == ':' || *pos == '.'))
    return -1;

  /* expand :: to appropriate number of zero hex quads */
  if (double_colon_index != ~0U)
    {
      u32 n_zero = ARRAY_LEN (ip6->as_u16) - n_hex_quads;
      if (!n_zero)
	return -1;

      for (u32 i = n_hex_quads; i > double_colon_index; i--)
	ip6->as_u16[n_zero + i - 1] = ip6->as_u16[i - 1];
      for (u32 i = 0; i < n_zero; i++)
	/* coverity[overflow_sink] - double_colon_index + n_zero is at most 8 */
	ip6->as_u16[double_colon_index + i] = 0;

      n_hex_quads = ARRAY_LEN (ip6->as_u16);
    }

  if (n_hex_quads != ARRAY_LEN (ip6->as_u16))
    return -1;

  *p = pos;
  return pos == end ? 0 : *pos;
}

always_inline int
_http_parse_port (u8 **pos, u8 *end, u16 *port)
{
  u32 value = 0;
  u8 *p = *pos;

  if (p == end || !isdigit (*p))
    return -1;
  value = *p - '0';
  p++;

  while (p != end)
    {
      if (!isdigit (*p))
	break;
      value = value * 10 + *p - '0';
      if (value > CLIB_U16_MAX)
	return -1;
      p++;
    }
  *pos = p;
  *port = clib_host_to_net_u16 ((u16) value);
  return 0;
}

always_inline int
_http_parse_authority (u8 *authority, u32 authority_len, http_uri_authority_t *parsed,
		       u8 require_port)
{
  u8 *token_start, *p, *end;
  int rv;

  /* reg-name max 255 chars + colon + port max 5 chars */
  if (!authority_len || authority_len > 261)
    return -1;

  end = authority + authority_len;
  token_start = authority;
  parsed->port = 0;

  /* parse host */
  if (*token_start == '[')
    {
      /* IPv6 address */
      if (authority_len < 4)
	return -1;

      p = ++token_start;
      rv = _http_parse_ip6 (&p, end, &parsed->ip.ip6);
      if (rv != ']')
	return -1;

      parsed->host_type = HTTP_URI_HOST_TYPE_IP6;
      token_start = ++p;
    }
  else if (isdigit (*token_start))
    {
      /* maybe IPv4 address */
      p = token_start;

      if (authority_len < 7)
	goto reg_name;

      rv = _http_parse_ip4 (&p, end, &parsed->ip.ip4);
      if (rv == 0 || rv == ':')
	{
	  parsed->host_type = HTTP_URI_HOST_TYPE_IP4;
	  token_start = p;
	}
      else
	goto reg_name;
    }
  else
    {
      /* registered name */
    reg_name:
      p = memchr (token_start, ':', end - token_start);
      if (!p)
	p = end;
      if (p == token_start)
	return -1;
      parsed->reg_name.len = p - token_start;
      if (parsed->reg_name.len > 255)
	{
	  HTTP_DBG_DETAIL ("reg-name too long");
	  return -1;
	}
      parsed->host_type = HTTP_URI_HOST_TYPE_REG_NAME;
      parsed->reg_name.base = (char *) token_start;
      token_start = p;
    }

  /* parse port, if any */
  if (token_start != end && *token_start++ != ':')
    return -1;
  if (token_start == end)
    return require_port ? -1 : 0;
  if (_http_parse_port (&token_start, end, &parsed->port))
    {
      HTTP_DBG_DETAIL ("invalid port");
      return -1;
    }

  return token_start == end ? 0 : -1;
}

/**
 * Parse and validate an authority.
 *
 * @param authority     Authority to parse.
 * @param authority_len Length of authority.
 * @param parsed        Parsed authority (port is 0 if omitted or empty).
 *
 * @return @c 0 on success.
 */
always_inline int
http_parse_authority (u8 *authority, u32 authority_len, http_uri_authority_t *parsed)
{
  int rv = _http_parse_authority (authority, authority_len, parsed, 0);
  if (rv == 0 && parsed->host_type == HTTP_URI_HOST_TYPE_REG_NAME &&
      http_validate_uri_component ((u8 *) parsed->reg_name.base, parsed->reg_name.len,
				   HTTP_URI_COMPONENT_REG_NAME, 0))
    {
      HTTP_DBG_DETAIL ("invalid reg-name");
      return -1;
    }

  return rv;
}

/**
 * Parse a CONNECT authority supplied by the HTTP transport.
 *
 * @pre The HTTP transport has already validated the authority syntax.
 */
always_inline int
http_parse_connect_authority (u8 *authority, u32 authority_len, http_uri_authority_t *parsed)
{
  return _http_parse_authority (authority, authority_len, parsed, 1);
}

typedef struct
{
  http_uri_authority_t http_authority;
  http_url_scheme_t scheme;
  http_uri_type_t uri_type;
  u32 path_offset;
} http_location_t;

/**
 * Update session endpoint and target from location header.
 * For relative URLs ("/example"), it updates only the target path.
 *
 * @param location_header Location header to parse.
 * @param http_location   Parsed values (path_offset = 0 if no path was found)
 *
 * @return @c 0 on success.
 */
always_inline int
http_parse_from_location_header (const http_token_t *location_header,
				 http_location_t *http_location)
{
  int rv = 0;

  if (*location_header->base == '/')
    http_location->uri_type = HTTP_URI_TYPE_RELATIVE;
  else
    {
      u32 authority_offset;
      http_location->uri_type = HTTP_URI_TYPE_ABSOLUTE;
      if (http_token_contains (location_header->base, location_header->len,
			       http_token_lit ("http://")))
	{
	  http_location->scheme = HTTP_URL_SCHEME_HTTP;
	  http_location->path_offset = 7;
	}
      else if (http_token_contains (location_header->base,
				    location_header->len,
				    http_token_lit ("https://")))
	{
	  http_location->scheme = HTTP_URL_SCHEME_HTTPS;
	  http_location->path_offset = 8;
	}
      else
	{
	  HTTP_DBG_DETAIL ("parse error: missing scheme");
	  return -1;
	}

      authority_offset = http_location->path_offset;
      while (http_location->path_offset < location_header->len &&
	     location_header->base[http_location->path_offset] != '/')
	http_location->path_offset++;

      if ((rv = http_parse_authority ((u8 *) location_header->base + authority_offset,
				      http_location->path_offset - authority_offset,
				      &http_location->http_authority)))
	return rv;

      if (http_location->path_offset == location_header->len)
	http_location->path_offset = 0;
    }

  return 0;
}

/**
 * Format given authority (RFC3986 section 3.2)
 *
 * @param authority Authority to format.
 *
 * @return New vector with formated authority.
 *
 * The caller is always responsible to free the returned vector.
 */
always_inline u8 *
http_serialize_authority (http_uri_authority_t *authority)
{
  u8 *s;

  if (authority->host_type == HTTP_URI_HOST_TYPE_IP4)
    s = format (0, "%U", format_ip4_address, &authority->ip.ip4);
  else if (authority->host_type == HTTP_URI_HOST_TYPE_IP6)
    s = format (0, "[%U]", format_ip6_address, &authority->ip.ip6);
  else
    s = format (0, "%U", format_http_bytes, authority->reg_name.base,
		authority->reg_name.len);

  if (authority->port)
    s = format (s, ":%d", clib_net_to_host_u16 (authority->port));

  return s;
}

/**
 * Parse target host and port of UDP tunnel over HTTP.
 *
 * @param path     Path in format "{target_host}/{target_port}/".
 * @param path_len Length of given path.
 * @param parsed   Parsed target in case of success.
 *
 * @return @c 0 on success.
 *
 * @pre The caller must validate URI syntax before calling this function.
 *
 * @note Registered names are validated after percent-decoding. The returned
 * reg_name references the original path and may still be percent-encoded.
 * The caller must keep the path valid while using reg_name.
 */
always_inline int
http_parse_masque_host_port (u8 *path, u32 path_len,
			     http_uri_authority_t *parsed)
{
  u8 *p, *end, *decoded_host, *host_end, *p4, *p6;
  u32 host_len;

  static uword valid_chars[4] = {
    /* -.0123456789 */
    0x03ff600000000000,
    /* ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz */
    0x07fffffe07fffffe,
    0x0000000000000000,
    0x0000000000000000,
  };

  p = path;
  end = path + path_len;
  clib_memset (parsed, 0, sizeof (*parsed));

  while (p != end && *p != '/')
    p++;

  host_len = p - path;
  if (!host_len || (host_len == path_len) || (host_len + 1 == path_len))
    return -1;
  decoded_host = http_percent_decode (path, host_len);
  host_end = decoded_host + vec_len (decoded_host);
  p4 = p6 = decoded_host;
  if (0 == _http_parse_ip6 (&p6, host_end, &parsed->ip.ip6) && p6 == host_end)
    parsed->host_type = HTTP_URI_HOST_TYPE_IP6;
  else if (0 == _http_parse_ip4 (&p4, host_end, &parsed->ip.ip4) && p4 == host_end)
    parsed->host_type = HTTP_URI_HOST_TYPE_IP4;
  else
    {
      u8 *name;

      if (vec_len (decoded_host) > 255)
	{
	  vec_free (decoded_host);
	  HTTP_DBG_DETAIL ("reg-name too long");
	  return -1;
	}
      for (name = decoded_host; name != host_end; name++)
	{
	  if (!clib_bitmap_get_no_check (valid_chars, *name))
	    {
	      HTTP_DBG_DETAIL ("invalid target_host character '%u'", *name);
	      vec_free (decoded_host);
	      return -1;
	    }
	}
      parsed->host_type = HTTP_URI_HOST_TYPE_REG_NAME;
      parsed->reg_name.base = (char *) path;
      parsed->reg_name.len = host_len;
    }
  vec_free (decoded_host);

  p++;
  if (_http_parse_port (&p, end, &parsed->port))
    {
      HTTP_DBG_DETAIL ("invalid port");
      return -1;
    }

  if (p == end || *p != '/')
    return -1;

  return 0;
}

#define HTTP_INVALID_VARINT			 ((u64) ~0)
#define HTTP_VARINT_MAX				 0x3FFFFFFFFFFFFFFF
#define HTTP_VARINT_MAX_LEN			 8
/* Received capsule type, length and context ID can each use a full varint. */
#define HTTP_CAPSULE_HEADER_MAX_SIZE (3 * HTTP_VARINT_MAX_LEN)
/* Type (1 byte), length (4 byte varint for the max payload) and context ID (1 byte) */
#define HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD 6
#define HTTP_UDP_PAYLOAD_MAX_LEN		 65527
#define HTTP_VARINT_MASK			 0x3F

#define foreach_http_capsule_type _ (0, DATAGRAM)

typedef enum http_capsule_type_
{
#define _(n, s) HTTP_CAPSULE_TYPE_##s = (n),
  foreach_http_capsule_type
#undef _
} __clib_packed http_capsule_type_t;

/* variable-length integer (RFC9000 section 16) */
always_inline u64
http_decode_varint (u8 **pos, u8 *end)
{
  u8 *p;
  u64 value;

  p = *pos;

  ASSERT (p <= end);
  switch (*p >> 6)
    {
    case 0:
      (*pos)++;
      return *p;
    case 1:
      if ((end - p) < 2)
	return HTTP_INVALID_VARINT;
      (*pos) += 2;
      return (u64) (p[0] & HTTP_VARINT_MASK) << 8 | p[1];
    case 2:
      if ((end - p) < 4)
	return HTTP_INVALID_VARINT;
      (*pos) += 4;
      return (u64) (p[0] & HTTP_VARINT_MASK) << 24 | (u64) p[1] << 16 | (u64) p[2] << 8 | p[3];
    default:
      if ((end - p) < 8)
	return HTTP_INVALID_VARINT;
      (*pos) += 8;
      clib_memcpy_fast (&value, p, sizeof (u64));
      return clib_net_to_host_u64 (value) & HTTP_VARINT_MAX;
    }
}

always_inline u8 *
http_encode_varint (u8 *dst, u64 value)
{
  ASSERT (value <= HTTP_VARINT_MAX);
  if (value <= 0x3F)
    {
      *dst++ = (u8) value;
      return dst;
    }
  else if (value <= 0x3FFF)
    {
      *dst++ = (0b01 << 6) | (u8) (value >> 8);
      *dst++ = (u8) value;
      return dst;
    }
  else if (value <= 0x3FFFFFFF)
    {
      *dst++ = (0b10 << 6) | (u8) (value >> 24);
      *dst++ = (u8) (value >> 16);
      *dst++ = (u8) (value >> 8);
      *dst++ = (u8) value;
      return dst;
    }
  else
    {
      *dst++ = (0b11 << 6) | (u8) (value >> 56);
      *dst++ = (u8) (value >> 48);
      *dst++ = (u8) (value >> 40);
      *dst++ = (u8) (value >> 32);
      *dst++ = (u8) (value >> 24);
      *dst++ = (u8) (value >> 16);
      *dst++ = (u8) (value >> 8);
      *dst++ = (u8) value;
      return dst;
    }
}

always_inline u8
http_varint_len (u64 value)
{
  if (value > 0x3F)
    {
      if (value > 0x3FFF)
	{
	  if (value > 0x3FFFFFFF)
	    return 8;
	  return 4;
	}
      return 2;
    }
  return 1;
}

typedef enum
{
  HTTP_CAPSULE_NO_ERROR = 0,
  HTTP_CAPSULE_SKIP = 1,
  HTTP_CAPSULE_INVALID = -1,
  HTTP_CAPSULE_INCOMPLETE = -2,
} http_capsule_error_t;

always_inline http_capsule_error_t
_http_parse_capsule (u8 *data, u64 len, u64 *type, u8 *value_offset, u64 *value_len)
{
  u64 capsule_type, capsule_value_len;
  u8 *p = data;
  u8 *end = data + len;

  capsule_type = http_decode_varint (&p, end);
  if (capsule_type == HTTP_INVALID_VARINT)
    {
      HTTP_DBG_DETAIL ("failed to parse capsule type");
      return HTTP_CAPSULE_INCOMPLETE;
    }

  if (p == end)
    {
      HTTP_DBG_DETAIL ("capsule length missing");
      return HTTP_CAPSULE_INCOMPLETE;
    }

  capsule_value_len = http_decode_varint (&p, end);
  if (capsule_value_len == HTTP_INVALID_VARINT)
    {
      HTTP_DBG_DETAIL ("failed to parse capsule length");
      return HTTP_CAPSULE_INCOMPLETE;
    }

  *type = capsule_type;
  *value_offset = p - data;
  *value_len = capsule_value_len;
  return HTTP_CAPSULE_NO_ERROR;
}

/**
 * Decapsulate UDP payload from datagram capsule.
 *
 * @param data           Input buffer.
 * @param len            Length of given buffer.
 * @param payload_offset Offset of the UDP proxying payload (ignore if capsule
 *                       should be skipped).
 * @param payload_len    Length of the UDP proxying payload (or number of bytes
 *                       to skip).
 * @param is_draft03     Flag for masque-draft03 support (no context ID).
 *
 * @return @c HTTP_CAPSULE_NO_ERROR if capsule contains a nonempty UDP payload
 * @return @c HTTP_CAPSULE_SKIP if capsule should be skipped
 * @return @c HTTP_CAPSULE_INVALID if capsule datagram is invalid (session need to be aborted)
 * @return @c HTTP_CAPSULE_INCOMPLETE if capsule header is incomplete (some bytes are missing)
 */
always_inline http_capsule_error_t
http_decap_udp_payload_datagram (u8 *data, u64 len, u8 *payload_offset, u64 *payload_len,
				 u8 is_draft03)
{
  int rv;
  u8 *p = data;
  u8 *end = data + len;
  u64 capsule_type, value_len, context_id;
  u8 value_offset;

  rv = _http_parse_capsule (p, len, &capsule_type, &value_offset, &value_len);
  if (rv != HTTP_CAPSULE_NO_ERROR)
    return rv;

  /* skip unknown capsule type or empty capsule */
  if ((capsule_type != HTTP_CAPSULE_TYPE_DATAGRAM) || (value_len == 0))
    goto skip;

  p += value_offset;

  if (!is_draft03)
    {

      u8 *context_start = p;
      u64 available = end - p;

      if (available == 0)
	{
	  HTTP_DBG_DETAIL ("context ID missing");
	  return HTTP_CAPSULE_INCOMPLETE;
	}

      /* context ID field should be zero (RFC9298 section 4) */
      context_id = http_decode_varint (&p, p + clib_min (available, value_len));
      if (context_id == HTTP_INVALID_VARINT && available < value_len)
	return HTTP_CAPSULE_INCOMPLETE;
      /* Skip if the capsule value contains only the Context ID. */
      if (context_id != 0 || value_len == (u64) (p - context_start))
	goto skip;
      value_len -= p - context_start;
    }

  *payload_offset = p - data;
  *payload_len = value_len;

  /* payload longer than 65527 is considered as error (RFC9298 section 5) */
  if (*payload_len > HTTP_UDP_PAYLOAD_MAX_LEN)
    {
      HTTP_DBG_DETAIL ("UDP payload length too long");
      return HTTP_CAPSULE_INVALID;
    }

  return HTTP_CAPSULE_NO_ERROR;

skip:
  *payload_len = value_len + value_offset;
  return HTTP_CAPSULE_SKIP;
}

/**
 * Encapsulate UDP payload to datagram capsule.
 *
 * @param buf         Capsule buffer under construction.
 * @param payload_len Length of the UDP proxying payload.
 * @param is_draft03  Flag for masque-draft03 support (no context ID).
 *
 * @return Pointer to the UDP payload in capsule buffer.
 *
 * @note Capsule buffer need extra @c HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD
 * bytes to be allocated.
 */
always_inline u8 *
http_encap_udp_payload_datagram (u8 *buf, u64 payload_len, u8 is_draft03)
{
  /* capsule type */
  *buf++ = HTTP_CAPSULE_TYPE_DATAGRAM;

  /* capsule length */
  buf = http_encode_varint (buf, is_draft03 ? payload_len : payload_len + 1);

  /* context ID */
  if (!is_draft03)
    *buf++ = 0;

  return buf;
}

#endif /* SRC_PLUGINS_HTTP_HTTP_H_ */
