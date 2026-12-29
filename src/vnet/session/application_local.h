/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2019 Cisco and/or its affiliates.
 */

#ifndef SRC_VNET_SESSION_APPLICATION_LOCAL_H_
#define SRC_VNET_SESSION_APPLICATION_LOCAL_H_

#include <vnet/session/application.h>
#include <vnet/session/transport.h>

/* Free space a typical datagram needs, header included */
#define CT_DEQ_NTF_DGRAM_LVL (SESSION_CONN_HDR_LEN + 1500)

#define foreach_ct_flags                                                                           \
  _ (CLIENT, "client")                                                                             \
  _ (HALF_OPEN, "half-open")                                                                       \
  _ (RESET, "reset")                                                                               \
  _ (DGRAM, "dgram")

enum
{
#define _(sym, str) CT_CONN_BIT_F_##sym,
  foreach_ct_flags
#undef _
};

typedef enum
{
#define _(sym, str) CT_CONN_F_##sym = 1 << CT_CONN_BIT_F_##sym,
  foreach_ct_flags
#undef _
} ct_connection_flags_t;

typedef struct ct_connection_
{
  transport_connection_t connection;
  u32 client_wrk;
  u32 server_wrk;
  u32 client_opaque;
  u32 peer_index;
  u64 segment_handle;
  u32 seg_ctx_index;
  u32 ct_seg_index;
  svm_fifo_t *client_rx_fifo;
  svm_fifo_t *client_tx_fifo;
  transport_proto_t actual_tp;
  ct_connection_flags_t flags;
} ct_connection_t;

__clib_export session_t *ct_session_get_peer (session_t *s);
void ct_session_endpoint (session_t * ll, session_endpoint_t * sep);
int ct_session_connect_notify (session_t *ls, session_error_t err);
int ct_session_tx (session_t * s);
ct_connection_t *ct_connection_get (u32 ct_index,
				    clib_thread_index_t thread_index);

#endif /* SRC_VNET_SESSION_APPLICATION_LOCAL_H_ */
