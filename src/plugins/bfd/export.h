/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* BFD sessions for other plugins, which take the functions with
   vlib_get_plugin_symbol ("bfd_plugin.so", "<name>") */

#pragma once

#include <vnet/ip/ip46_address.h>
#include <vnet/api_errno.h>

typedef enum
{
  BFD_EXPORT_STATE_DOWN,
  BFD_EXPORT_STATE_UP,
  /* the session went away */
  BFD_EXPORT_STATE_DELETED,
} bfd_export_state_t;

/* Called on the main thread when a session is created, changes or goes
   away. A multihop session has the sw_if_index ~0. */
typedef void (bfd_export_listener_fn_t) (u32 sw_if_index, const ip46_address_t *local_addr,
					 const ip46_address_t *peer_addr, bfd_export_state_t state);

/* A UDP session, a single-hop one on the interface, or a multihop one in
   the table 0 with the sw_if_index ~0, which enables multihop sessions as
   the API does */
typedef struct
{
  u32 sw_if_index;
  ip46_address_t local_addr, peer_addr;
  /* in microseconds */
  u32 desired_min_tx_usec, required_min_rx_usec;
  u8 detect_mult;
} bfd_export_session_add_args_t;

typedef struct
{
  u32 sw_if_index;
  ip46_address_t local_addr, peer_addr;
} bfd_export_session_del_args_t;

typedef vnet_api_error_t (bfd_export_session_add_fn_t) (bfd_export_session_add_args_t *args);
typedef vnet_api_error_t (bfd_export_session_del_fn_t) (bfd_export_session_del_args_t *args);
typedef void (bfd_export_listener_register_fn_t) (bfd_export_listener_fn_t *fn);
typedef void (bfd_export_listener_unregister_fn_t) (bfd_export_listener_fn_t *fn);

bfd_export_session_add_fn_t bfd_export_session_add;
bfd_export_session_del_fn_t bfd_export_session_del;
bfd_export_listener_register_fn_t bfd_export_listener_register;
bfd_export_listener_unregister_fn_t bfd_export_listener_unregister;
