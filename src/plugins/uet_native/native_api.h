/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_uet_native_api_h
#define included_uet_native_api_h

#include <stddef.h>
#include <stdint.h>

#define UET_CONTEXT_PLUGIN_NAME	    "uet_native_context_plugin.so"
#define UET_OFI_CHANNEL_PLUGIN_NAME "uet_native_ofi_channel_plugin.so"

typedef enum
{
  UET_NATIVE_SEND = 1,
  UET_NATIVE_RECEIVE,
} uet_native_opcode_t;

/* Submission and polling run on the context owner. There is one completion
 * consumer per worker. Accepted operations retain their buffers until
 * completion; -EAGAIN leaves ownership with the caller. */
typedef struct
{
  uet_native_opcode_t opcode;
  uint64_t cookie;
  uint64_t context_index;
  uint64_t tag;
  void *buffer;
  size_t length;
} uet_native_request_t;

typedef struct
{
  int32_t status;
  uint64_t cookie;
  size_t length;
} uet_native_completion_t;

#endif
