/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <pipe/pipe.h>

/* interfaces of type pipe of a YAML config, the ends of the pipe are the
   interfaces <name>.0 and <name>.1, which are configured by listing them
   without a type */

static clib_error_t *
pipe_config_interface_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  u32 ends[2];

  if (vnet_create_pipe_interface (0, ~0, sw_if_index, ends))
    return clib_error_return (0, "failed to create the pipe");
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (pipe_interface_config_type) = {
  .name = "pipe",
  .help = "pair of interfaces, the packets sent to one end are received on the other",
  .opaque = pipe_config_interface_create,
};
