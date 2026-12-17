/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 */

#include <vnet/interface/cli_types.h>
#include <pppoe/pppoe.h>

int
pppoe_add_del_cp (u32 cp_if_index, u8 is_add)
{
  pppoe_main_t *pem = &pppoe_main;

  if (cp_if_index == 0)
    {
      return ~0;
    }

  vnet_feature_enable_disable ("device-input", "pppoe-input", cp_if_index, is_add, 0, 0);

  if (is_add)
    {
      pem->cp_if_index = cp_if_index;
    }
  else
    {
      pem->cp_if_index = ~0;
    }
  return 0;
}

static clib_error_t *
pppoe_add_del_cp_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u32 cp_if_index = cli_index (ctx, "cp-if-index");
  u8 is_add = !cli_flag (ctx, "del");

  (void) vm;

  if (pppoe_add_del_cp (cp_if_index, is_add))
    return clib_error_return (0, "cannot use interface as PPPoE control-plane interface");

  return 0;
}

VLIB_CLI_COMMAND (create_pppoe_cp_cmd, static) = {
  .path = "create pppoe cp",
  .short_help = "create pppoe cp-if-index <intfc> [del]",
  .args = CLI_ARGS (CLI_KEYWORD ("cp-if-index", cli_type_sw_interface,
				 .help = "control-plane interface receiving the punts "
					 "(tap facing pppoe-server/pppd)"),
		    CLI_FLAG ("del", .help = "disable the punt")),
  .handler = pppoe_add_del_cp_command_fn,
};
