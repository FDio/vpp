/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2009-2026 Cisco and/or its affiliates.
 */

#pragma once

#include <vlib/api/api.h>

typedef struct
{
  u32 reg_index;
  u8 *data;
} vl_socket_args_for_process_t;

typedef struct
{
  /* Server port number */
  u8 *socket_name;

  /* By default, localhost... */
  u32 bind_address;

  /*
   * (listen, server, client) registrations. Shared memory
   * registrations are in shared memory
   */
  vl_api_registration_t *registration_pool;
  /*
   * Chain-drag variables, so message API handlers
   * (generally) don't know whether they're talking to a socket
   * or to a shared-memory connection.
   */
  vl_api_registration_t *current_rp;
  /* One input buffer, shared across all sockets */
  i8 *input_buffer;

  /* pool of process args for socket clients */
  vl_socket_args_for_process_t *process_args;

  /* Listen for API connections here */
  clib_socket_t socksvr_listen_socket;
} socket_main_t;

/*
 * vl_api_clnt process data used by transports (socket api in particular)
 */
typedef enum vl_api_clnt_process_events
{
  QUEUE_SIGNAL_EVENT = 1,
  SOCKET_READ_EVENT
} vl_api_clnt_process_events_t;

#define foreach_histogram_bucket                                                                   \
  _ (400)                                                                                          \
  _ (200)                                                                                          \
  _ (100)                                                                                          \
  _ (10)

typedef enum
{
#define _(n) SLEEP_##n##_US,
  foreach_histogram_bucket
#undef _
    SLEEP_N_BUCKETS,
} histogram_index_t;

/* api.c */
void vl_api_call_reaper_functions (u32 client_index);

/* memclnt_api.c */
extern vlib_node_registration_t vl_api_clnt_node;
extern u64 vector_rate_histogram[];

/* memory_api.c */
extern volatile int **vl_api_queue_cursizes;
void vl_mem_api_dead_client_scan (api_main_t *am, vl_shmem_hdr_t *shm, f64 now);
int vl_mem_api_handle_msg_main (vlib_main_t *vm, vlib_node_runtime_t *node);
void vl_mem_api_send_msg (vl_api_registration_t *rp, u8 *elem);
int vl_mem_api_handle_msg_private (vlib_main_t *vm, vlib_node_runtime_t *node, u32 reg_index);

/* socket_api.c */
#define API_SOCKET_FILENAME "api.sock"
extern socket_main_t socket_main;
void vl_socket_api_send (vl_api_registration_t *rp, u8 *elem);
clib_error_t *vl_sock_api_init (vlib_main_t *vm);
void vl_socket_process_api_msg (vl_api_registration_t *rp, i8 *input_v);
void vl_sock_api_dump_clients (vlib_main_t *vm, api_main_t *am);
vl_api_registration_t *vl_api_sock_client_index_to_registration (u32 idx);
u8 vl_socket_api_registration_handle_is_valid (u32 reg_index);

always_inline vl_api_registration_t *
vl_socket_get_registration (u32 reg_index)
{
  if (pool_is_free_index (socket_main.registration_pool, reg_index))
    return 0;
  return pool_elt_at_index (socket_main.registration_pool, reg_index);
}

/* each file which logs registers its own class as api_log */
#define log_debug(...) vlib_log_debug (api_log.class, __VA_ARGS__)
#define log_info(...)  vlib_log_info (api_log.class, __VA_ARGS__)
#define log_warn(...)  vlib_log_warn (api_log.class, __VA_ARGS__)
#define log_err(...)   vlib_log_err (api_log.class, __VA_ARGS__)
