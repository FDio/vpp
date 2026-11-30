/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2009-2026 Cisco and/or its affiliates.
 */

#include <vlib/api/api.h>
#include <vlib/api/internal.h>

vl_api_registration_t *
vl_api_client_index_to_registration (u32 index)
{
  if (vl_socket_api_registration_handle_is_valid (ntohl (index)))
    return vl_api_sock_client_index_to_registration (ntohl (index));
  return vl_api_mem_client_index_to_registration (index);
}

void
vl_api_send_msg (vl_api_registration_t *rp, u8 *elem)
{
  if (PREDICT_FALSE (rp->registration_type > REGISTRATION_TYPE_SHMEM))
    vl_socket_api_send (rp, elem);
  else
    vl_msg_api_send_shmem (rp->vl_input_queue, (u8 *) &elem);
}

/* send a message whose fields, also its id, are in host byte order */
void
vl_api_send_msg_end (vl_api_registration_t *rp, void *msg)
{
  vl_api_msg_endian (vlibapi_get_main (), *(u16 *) msg, msg, 1 /* to network */);
  vl_api_send_msg (rp, msg);
}

int
vl_api_can_send_msg (vl_api_registration_t *rp)
{
  if (PREDICT_FALSE (rp->registration_type > REGISTRATION_TYPE_SHMEM))
    return 1;
  else
    return rp->vl_input_queue ? vl_mem_api_can_send (rp->vl_input_queue) : 0;
}

void
vl_api_call_reaper_functions (u32 client_index)
{
  clib_error_t *error = 0;
  _vl_msg_api_function_list_elt_t *i;

  i = vlibapi_get_main ()->reaper_function_registrations;
  while (i)
    {
      error = i->f (client_index);
      if (error)
	clib_error_report (error);
      i = i->next_init_function;
    }
}
