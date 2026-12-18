/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2023 Cisco and/or its affiliates.
 */

/* vperf_test.h */

#ifndef __included_vperf_test_h__
#define __included_vperf_test_h__

#include <vperf/vperf_cfg.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/session.h>

static inline u16
vperf_make_data_port (u16 p)
{
  p = clib_net_to_host_u16 (p);
  return clib_host_to_net_u16 (p + 1);
}

static inline void
vperf_app_session_init_ (app_session_t *as, session_t *s)
{
  as->rx_fifo = s->rx_fifo;
  as->tx_fifo = s->tx_fifo;
  as->vpp_evt_q = session_main_get_vpp_event_queue (s->thread_index);
  if (session_get_transport_proto (s) == TRANSPORT_PROTO_UDP)
    {
      transport_connection_t *tc;
      tc = session_get_transport (s);
      clib_memcpy_fast (&as->transport, tc, sizeof (as->transport));
      as->is_dgram = 1;
    }
}

#define vperf_app_session_init(_as, _s) vperf_app_session_init_ ((app_session_t *) (_as), (_s))

#endif /* __included_vperf_test_h__ */
