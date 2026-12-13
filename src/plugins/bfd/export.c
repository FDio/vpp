/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <bfd/bfd_main.h>
#include <bfd/export.h>

static bfd_export_listener_fn_t **bfd_export_listeners;

__clib_export vnet_api_error_t
bfd_export_session_add (bfd_export_session_add_args_t *args)
{
  bool multihop = args->sw_if_index == ~0;

  if (multihop)
    bfd_main.multihop_enabled = true;
  /* the plugin acts on the state itself, blocking forwarding would also
     block the protocol which brings the session up */
  return bfd_udp_add_export_session (multihop, args->sw_if_index, &args->local_addr,
				     &args->peer_addr, args->desired_min_tx_usec,
				     args->required_min_rx_usec, args->detect_mult);
}

__clib_export vnet_api_error_t
bfd_export_session_del (bfd_export_session_del_args_t *args)
{
  return bfd_udp_del_session (args->sw_if_index == ~0, args->sw_if_index, &args->local_addr,
			      &args->peer_addr);
}

__clib_export void
bfd_export_listener_register (bfd_export_listener_fn_t *fn)
{
  if (vec_search (bfd_export_listeners, fn) == ~0)
    vec_add1 (bfd_export_listeners, fn);
}

__clib_export void
bfd_export_listener_unregister (bfd_export_listener_fn_t *fn)
{
  /* coverity[overflow_assign] - ~0 means not found */
  u32 i = vec_search (bfd_export_listeners, fn);

  if (i != ~0)
    vec_del1 (bfd_export_listeners, i);
}

void
bfd_export_notify (bfd_listen_event_e event, const bfd_session_t *bs)
{
  bfd_export_state_t state = BFD_EXPORT_STATE_DOWN;
  const bfd_udp_key_t *key = &bs->udp.key;
  /* coverity[overflow_assign] - ~0 means no interface */
  u32 sw_if_index = bs->hop_type == BFD_HOP_TYPE_MULTI ? ~0 : key->sw_if_index;
  bfd_export_listener_fn_t **fn;

  if (event == BFD_LISTEN_EVENT_DELETE)
    state = BFD_EXPORT_STATE_DELETED;
  else if (bs->local_state == BFD_STATE_up)
    state = BFD_EXPORT_STATE_UP;

  vec_foreach (fn, bfd_export_listeners)
    (*fn) (sw_if_index, &key->local_addr, &key->peer_addr, state);
}
