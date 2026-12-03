/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_uet_native_api_h
#define included_uet_native_api_h
#define UET_NATIVE_PLUGIN_NAME "uet_native_plugin.so"

#include <stddef.h>
#include <stdint.h>

#define UET_NATIVE_API_VERSION		1
#define UET_NATIVE_QUEUE_DEPTH		64
#define UET_NATIVE_MAX_MESSAGE		65536
#define UET_NATIVE_CAPABILITIES_VERSION 1

enum
{
  UET_NATIVE_CAP_TAGGED = 1ULL << 0,
  UET_NATIVE_CAP_SHARED_ENDPOINTS = 1ULL << 1,
  UET_NATIVE_CAP_DESCRIPTOR_SUBMISSION = 1ULL << 2,
  UET_NATIVE_CAP_RMA = 1ULL << 3,
  UET_NATIVE_CAP_CANCEL = 1ULL << 4,
  UET_NATIVE_CAP_MULTICORE_TRANSPORT = 1ULL << 5,
  UET_NATIVE_CAP_ZERO_COPY_TRANSPORT = 1ULL << 6,
  UET_NATIVE_CAP_REGISTERED_MEMORY = 1ULL << 7,
  UET_NATIVE_CAP_RMA_SEGMENTS = 1ULL << 8,
};

typedef struct
{
  uint32_t version, size;
  uint64_t features;
  uint32_t max_transport_owners, max_endpoints, max_sessions, max_message_bytes;
  uint32_t max_submitting_workers, queue_depth, data_credits_per_worker;
} uet_native_capabilities_t;

typedef enum
{
  UET_NATIVE_ENDPOINT_OPEN = 1,
  UET_NATIVE_ENDPOINT_CLOSE,
  UET_NATIVE_SESSION_OPEN,
  UET_NATIVE_SESSION_CLOSE,
  UET_NATIVE_SEND,
  UET_NATIVE_RECEIVE,
  UET_NATIVE_CANCEL,
  UET_NATIVE_INFO,
  UET_NATIVE_START,
  UET_NATIVE_STOP,
  /* Available only through native_memory_api.h; v1 rejects these opcodes. */
  UET_NATIVE_MR_REGISTER,
  UET_NATIVE_MR_UNREGISTER,
  UET_NATIVE_WRITE_SEGMENTS,
  UET_NATIVE_READ_SEGMENTS,
} uet_native_opcode_t;

typedef struct
{
  uint8_t ip_version;
  uint8_t reserved;
  uint16_t pid_on_fep;
  uint16_t resource_index;
  uint16_t padding;
  uint32_t initiator_id;
  uint32_t job_id;
  uint8_t ip[16];
} uet_native_address_t;

typedef struct
{
  uet_native_opcode_t opcode;
  uint64_t cookie;
  uint64_t endpoint;
  uint64_t session;
  uint64_t tag;
  uint64_t cancel_cookie;
  void *buffer;
  size_t length;
  uet_native_address_t peer;
} uet_native_request_t;

typedef struct
{
  uet_native_opcode_t opcode;
  int32_t status;
  uint64_t cookie;
  uint64_t handle;
  size_t length;
  uet_native_address_t address;
  uint64_t sends, receives, tx_bytes, rx_bytes;
  uint64_t pending;
} uet_native_completion_t;

/* One producer/consumer per VPP packet-worker thread index. The main-thread
 * channel belongs to the diagnostic CLI. submit/poll must stay on that worker.
 * Admission allows 63 data operations and reserves a 64th control credit.
 * Cookies must be unique within a worker until its completion is consumed.
 * Buffers remain valid until terminal completion, including after
 * cancellation. Submission copies descriptors, not payload. Each request has
 * exactly one completion; -EAGAIN means the request was not accepted.
 *
 * Version 1 implements tagged SEND/RECV with shared endpoints and one transport
 * owner. It does not claim multicore transport, RMA, zero-copy transport, NVMe
 * mapping, or production readiness. START/STOP are reserved for the main CLI.
 * The audited reference returns -ENOSYS for cancel: the original operation
 * remains pending. Stop returns -EBUSY until every pending operation completes.
 * The worker build returns -ENOTSUP for endpoint close and for stop with an
 * open endpoint. The reference's synchronous close cannot run on its worker.
 * Optional TX admission retains SEND/READ/WRITE descriptors before calling
 * libuet. Queued requests count as pending and keep buffer/MR ownership until
 * their terminal completion. Per-session TX FIFO order is preserved; there is
 * no total order between independent session AVs or concurrent submitters.
 * In-flight logical bytes are telemetry; there is no adapter byte budget.
 * A separate optional READ cap limits accepted reads per peer-IP group while
 * leaving other sessions' SEND/WRITE eligible. A blocked FIFO head is never
 * bypassed within its session. Queueing does not provide a deadline or cancel
 * an operation; the unchanged reference timeout starts after libuet admission.
 * Receives bypass TX admission. Cancellation also remains unsupported while
 * a request is queued; a rejected cancel does not release its ownership.
 * Only one consumer may poll a worker's queue; applications on that worker
 * must share a dispatcher. Memory pointers are valid only within VPP.
 */
typedef struct
{
  uint32_t version;
  uint32_t max_transport_owners;
  int (*submit) (const uet_native_request_t *request);
  int (*poll) (uet_native_completion_t *completion);
} uet_native_api_t;

/* Resolve through vlib_get_plugin_symbol(UET_NATIVE_PLUGIN_NAME, "uet_native_get_api"). */
const uet_native_api_t *uet_native_get_api (uint32_t version);
/* Owner-worker entry point for SEND/RECEIVE with an explicit per-operation tag. */
int uet_native_submit_tagged (const uet_native_request_t *request);
/* Constant capabilities, available before service startup. Resolve this symbol
 * separately so the version-1 request/completion API layout stays unchanged. */
const uet_native_capabilities_t *uet_native_get_capabilities (uint32_t version);
#endif
