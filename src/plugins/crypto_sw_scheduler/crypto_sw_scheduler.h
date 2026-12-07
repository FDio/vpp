/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Intel and/or its affiliates.
 */

#include <vnet/crypto/crypto.h>

#ifndef __crypto_sw_scheduler_h__
#define __crypto_sw_scheduler_h__

#define CRYPTO_SW_SCHEDULER_QUEUE_SIZE 64
#define CRYPTO_SW_SCHEDULER_QUEUE_MASK (CRYPTO_SW_SCHEDULER_QUEUE_SIZE - 1)

STATIC_ASSERT ((0 == (CRYPTO_SW_SCHEDULER_QUEUE_SIZE &
		      (CRYPTO_SW_SCHEDULER_QUEUE_SIZE - 1))),
	       "CRYPTO_SW_SCHEDULER_QUEUE_SIZE is not pow2");

typedef enum crypto_sw_scheduler_queue_type_t_
{
  CRYPTO_SW_SCHED_QUEUE_TYPE_ENCRYPT = 0,
  CRYPTO_SW_SCHED_QUEUE_TYPE_DECRYPT,
  CRYPTO_SW_SCHED_QUEUE_N_TYPES
} crypto_sw_scheduler_queue_type_t;

typedef enum
{
  CRYPTO_SW_SCHED_JOB_STATE_PENDING = 1,
  CRYPTO_SW_SCHED_JOB_STATE_WORK_IN_PROGRESS,
  CRYPTO_SW_SCHED_JOB_STATE_COMPLETED,
} crypto_sw_scheduler_job_state_t;

typedef struct
{
  vlib_frame_t *frame; /* 0 if the slot is free */
  u8 state;
  u8 is_traced;
  vnet_crypto_op_status_t status[VLIB_FRAME_SIZE];
} crypto_sw_scheduler_job_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 head;
  u32 tail;
  crypto_sw_scheduler_job_t *jobs;
} crypto_sw_scheduler_queue_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  crypto_sw_scheduler_queue_t queue[CRYPTO_SW_SCHED_QUEUE_N_TYPES];
  u32 last_serve_lcore_id;
  u8 last_serve_encrypt;
  u8 last_return_queue;
  vnet_crypto_op_t *crypto_ops;
  vnet_crypto_op_t *chained_crypto_ops;
  vnet_crypto_op_chunk_t *chunks;
  u8 self_crypto_enabled;
} crypto_sw_scheduler_per_thread_data_t;

typedef struct
{
  u32 crypto_engine_index;
  u32 deq_node_index;
  crypto_sw_scheduler_per_thread_data_t *per_thread_data;
  vnet_crypto_ctx_t *ctxs;
  u32 crypto_sw_scheduler_queue_mask;
} crypto_sw_scheduler_main_t;

extern crypto_sw_scheduler_main_t crypto_sw_scheduler_main;

#define CRYPTO_SW_SCHEDULER_PLUGIN_INTERNAL 1
#include <crypto_sw_scheduler/export.h>
#undef CRYPTO_SW_SCHEDULER_PLUGIN_INTERNAL

extern clib_error_t *crypto_sw_scheduler_api_init (vlib_main_t * vm);

#endif // __crypto_native_h__
