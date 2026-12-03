/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_uet_native_memory_api_h
#define included_uet_native_memory_api_h
#include "native_api.h"

/* An additive extension: the version-1 ABI and its capabilities stay intact. */
#define UET_NATIVE_MEMORY_API_VERSION 1
#define UET_NATIVE_MAX_SEGMENTS	      8
#define UET_NATIVE_MAX_REGIONS	      128

enum
{
  UET_NATIVE_LOCAL_READ = 1 << 0,
  UET_NATIVE_LOCAL_WRITE = 1 << 1,
  UET_NATIVE_REMOTE_READ = 1 << 2,
  UET_NATIVE_REMOTE_WRITE = 1 << 3,
};
/* Caller assertion, NOT a transport fence. See the lifetime contract below. */
#define UET_NATIVE_PEERS_QUIESCED 1U

typedef struct
{
  uint64_t region, offset, length;
} uet_native_segment_t;

typedef struct
{
  uint64_t region, remote_offset, remote_key;
  uint32_t access, flags, segment_count, reserved;
  uet_native_segment_t segments[UET_NATIVE_MAX_SEGMENTS];
} uet_native_memory_descriptor_t;

typedef struct
{
  uet_native_request_t base;
  uet_native_memory_descriptor_t memory;
} uet_native_memory_request_t;

typedef struct
{
  uet_native_completion_t base;
  uint64_t remote_key, region_length;
  /* Process totals at this completion (tagged v1 counters stay separate). */
  uint64_t reads, writes, read_bytes, write_bytes, registered_regions;
} uet_native_memory_completion_t;

/* The same worker dispatcher/credits as v1: choose one poll interface per
 * worker, never run competing consumers. This interface also accepts v1 ops.
 * REGISTER uses base.endpoint, base.buffer/length and memory.access; completion
 * returns base.handle, remote_key and region_length. Registration borrows the
 * allocation: it must remain at the same address until successful UNREGISTER.
 * Regions belong to the endpoint, not to a session or submitting worker.
 *
 * READ/WRITE use base.session and an inline list of {region, offset, length}.
 * The plugin copies descriptors, never payload. Local offsets are checked;
 * remote_offset/key are the peer's exported zero-based MR address/key.
 * All local regions must belong to the session's endpoint. Local buffers and
 * their contents must obey operation ownership until terminal completion.
 * The segment sum is the transfer size (1..UET_NATIVE_MAX_MESSAGE).
 *
 * UNREGISTER uses memory.region. It returns -EBUSY while locally referenced.
 * Local references include RMA descriptors waiting for TX admission.
 * For remote-access regions it also requires PEERS_QUIESCED: the caller must
 * have stopped all peers and drained their RMA AND target-side responses /
 * retries before asserting this flag. This API cannot discover remote work
 * or provide a distributed revocation fence. Never unregister on a timeout.
 * STOP and endpoint close refuse registered regions; they never free borrowed
 * buffers implicitly. Registration does not pin pages or promise transport ZC.
 */
typedef struct
{
  uint32_t version, size;
  uint32_t max_regions, max_segments;
  uint64_t features;
  int (*submit) (const uet_native_memory_request_t *request);
  int (*poll) (uet_native_memory_completion_t *completion);
} uet_native_memory_api_t;

const uet_native_memory_api_t *uet_native_get_memory_api (uint32_t version);
#endif
