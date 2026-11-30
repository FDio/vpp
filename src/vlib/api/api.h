/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2009-2026 Cisco and/or its affiliates.
 */

#pragma once

#include <svm/svm.h>
#include <svm/ssvm.h>
#include <svm/queue.h>
#include <vppinfra/file.h>
#include <vlib/vlib.h>
#include <vlib/file.h>
#include <vlib/unix/unix.h>
#include <vlibapi/api.h>
#include <vlibapi/api_desc.h>
#include <vlibapi/memory_shared.h>
#include <vlibapi/memory_client.h>
#include <vlibapi/socket_client.h>

/* api.c */
vl_api_registration_t *vl_api_client_index_to_registration (u32 index);
void vl_api_send_msg (vl_api_registration_t *rp, u8 *elem);
void vl_api_send_msg_end (vl_api_registration_t *rp, void *msg);
int vl_api_can_send_msg (vl_api_registration_t *rp);

/* memclnt_api.c */
void vlib_api_enable_disable (vlib_main_t *vm, int yesno);

/* memory_api.c */
clib_error_t *vlib_api_server_init (vlib_main_t *vm);
vl_api_registration_t *vl_api_mem_client_index_to_registration (u32 handle);
u32 vl_api_memclnt_create_internal (char *, svm_queue_t *);

/* socket_api.c */
clib_error_t *vl_api_send_fd_msg (vl_api_registration_t *reg, int fds[], int n_fds);

static inline u32
vl_msg_api_handle_from_index_and_epoch (u32 index, u32 epoch)
{
  u32 handle;
  ASSERT (index < 0x00FFFFFF);

  handle = (index << VL_API_EPOCH_SHIFT) | (epoch & VL_API_EPOCH_MASK);
  return handle;
}

/*
 * Suggests to an API handler to relinguish control. Currently limits
 * an handler to a maximum of 1ms or it earlier if the client queue is
 * full.
 *
 * May be enhanced in the future based on other performance
 * characteristics of the main thread.
 */
#define VL_API_MAX_TIME_IN_HANDLER 0.001 /* 1 ms */
always_inline int
vl_api_process_may_suspend (vlib_main_t *vm, vl_api_registration_t *rp, f64 start)
{
  /* Is client queue full (leave space for reply message) */
  if (rp->registration_type <= REGISTRATION_TYPE_SHMEM &&
      rp->vl_input_queue->cursize + 1 >= rp->vl_input_queue->maxsize)
    return true;
  if (vlib_time_now (vm) > start + VL_API_MAX_TIME_IN_HANDLER)
    return true;
  return false;
}

always_inline u32
vl_api_registration_file_index (vl_api_registration_t *reg)
{
  return reg->clib_file_index;
}

#define VLIB_API_INIT_FUNCTION(x) VLIB_DECLARE_INIT_FUNCTION (x, api_init)

#define _VL_MSG_API_FUNCTION_SYMBOL(x, type) _vl_msg_api_##type##_function_##x

#define VL_MSG_API_FUNCTION_SYMBOL(x) _VL_MSG_API_FUNCTION_SYMBOL (x, reaper)

#define VLIB_DECLARE_REAPER_FUNCTION(x, tag)                                                       \
  vl_msg_api_init_function_t *_VL_MSG_API_FUNCTION_SYMBOL (x, tag) = x;                            \
  static void __vl_msg_api_add_##tag##_function_##x (void) __attribute__ ((__constructor__));      \
                                                                                                   \
  static void __vl_msg_api_add_##tag##_function_##x (void)                                         \
  {                                                                                                \
    api_main_t *am = vlibapi_get_main ();                                                          \
    static _vl_msg_api_function_list_elt_t _vl_msg_api_function;                                   \
    _vl_msg_api_function.next_init_function = am->tag##_function_registrations;                    \
    am->tag##_function_registrations = &_vl_msg_api_function;                                      \
    _vl_msg_api_function.f = &x;                                                                   \
  }

#define VL_MSG_API_REAPER_FUNCTION(x) VLIB_DECLARE_REAPER_FUNCTION (x, reaper)
