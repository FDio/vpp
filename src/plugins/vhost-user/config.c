/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <vnet/api_errno.h>
#include <vhost-user/vhost_user.h>

/* the interfaces of type vhost-user of a YAML config */

typedef struct
{
  u8 *socket;
  u8 server, gso, packed, event_idx, in_order;
} vhost_user_config_interface_t;

static clib_config_field_t vhost_user_config_interface_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("socket", vhost_user_config_interface_t, socket, clib_config_type_string,
		     .required = 1, .help = "path of the socket file"),
  CLIB_CONFIG_VALUE ("server", vhost_user_config_interface_t, server, clib_config_type_bool,
		     .help = "VPP is the server of the socket, it creates the file"),
  CLIB_CONFIG_VALUE ("gso", vhost_user_config_interface_t, gso, clib_config_type_bool,
		     .help = "offer GSO and checksum offload"),
  CLIB_CONFIG_VALUE ("packed", vhost_user_config_interface_t, packed, clib_config_type_bool,
		     .help = "offer packed rings"),
  CLIB_CONFIG_VALUE ("event-idx", vhost_user_config_interface_t, event_idx, clib_config_type_bool,
		     .help = "offer the event index notification suppression"),
  CLIB_CONFIG_VALUE ("in-order", vhost_user_config_interface_t, in_order, clib_config_type_bool,
		     .help = "offer in order use of the buffers"));

static clib_error_t *
vhost_user_config_interface_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  vhost_user_config_interface_t *c = data;
  vhost_user_create_if_args_t args = {
    .sock_filename = (char *) format (0, "%v%c", c->socket, 0),
    .name = format (0, "%s", name),
    .is_server = c->server,
    .enable_gso = c->gso,
    .enable_packed = c->packed,
    .enable_event_idx = c->event_idx,
    .enable_in_order = c->in_order,
    .feature_mask = ~0ULL,
  };
  clib_error_t *err = 0;
  int rv;

  /* the features which are not asked for are not offered */
  args.feature_mask &= ~FEATURE_VIRTIO_NET_F_HOST_GUEST_TSO_FEATURE_BITS;
  args.feature_mask &= ~VIRTIO_FEATURE (VIRTIO_F_RING_PACKED);
  args.feature_mask &= ~VIRTIO_FEATURE (VIRTIO_RING_F_EVENT_IDX);

  rv = vhost_user_create_if (vnet_get_main (), vm, &args);
  if (rv)
    err = clib_error_return (0, "%U", format_vnet_api_errno, rv);
  else
    *sw_if_index = args.sw_if_index;

  vec_free (args.sock_filename);
  vec_free (args.name);
  return err;
}

VNET_INTERFACE_CONFIG_TYPE (vhost_user_interface_config_type) = {
  .name = "vhost-user",
  .help = "vhost-user interface, the host side of a virtio device of a VM or container",
  .fields = vhost_user_config_interface_fields,
  .data_size = sizeof (vhost_user_config_interface_t),
  .opaque = vhost_user_config_interface_create,
};
