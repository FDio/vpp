/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2017 RaydoNetworks.
 * Copyright (c) 2026 Jiajun Liang.
 */
/*
 * Modified 2026: consolidated into src/plugins/pppoe and adapted to the
 * in-tree VPP plugin; see PROVENANCE.md.
 */
#include <stdint.h>
#include <net/if.h>
#include <inttypes.h>

#include <vlib/vlib.h>
#include <vlib/unix/unix.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/interface/cli_types.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <ppp/packet.h>
#include <pppoe/pppox/ppp_proto.h>
#include <pppoe/pppox/pppox.h>

static clib_error_t *
pppox_set_auth_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u32 sw_if_index = ~0;
  cli_value_t *v;
  u8 *username = 0;
  u8 *password = 0;
  int r;

  (void) vm;

  if ((v = cli_get (ctx, "interface")))
    sw_if_index = v->index;
  if ((v = cli_get (ctx, "sw-if-index")))
    sw_if_index = v->u64;
  if (sw_if_index == ~0)
    return clib_error_return (0, "missing required argument: <interface>|sw-if-index <nn>");

  if ((v = cli_get (ctx, "username")))
    username = vec_dup (v->str);
  if ((v = cli_get (ctx, "password")))
    password = vec_dup (v->str);

  if (!username || !password)
    {
      r = -1;
      goto done;
    }

  r = pppox_set_auth (sw_if_index, username, password);

done:

  if (username)
    {
      pppoeclient_mem_zero_explicit (username, vec_len (username));
      vec_free (username);
    }
  if (password)
    {
      pppoeclient_mem_zero_explicit (password, vec_len (password));
      vec_free (password);
    }

  if (r == -1)
    return clib_error_return (0, "missing required argument 'username' or 'password'");
  if (r == VNET_API_ERROR_INVALID_INTERFACE)
    return clib_error_return (0, "Invalid interface name");
  if (r == VNET_API_ERROR_INVALID_VALUE)
    return clib_error_return (0, "username and password must be <= 255 bytes");
  if (r)
    return clib_error_return (0, "pppox set auth failed (rv=%d)", r);

  return 0;
}

/*?
 * Set pppox auth username and password
 *
 * @cliexpar
 * Example of how to set pppox pap secret:
 * @cliexcmd{pppox set auth username 027 password 720}
 ?*/
VLIB_CLI_COMMAND (pppox_set_auth_command, static) = {
  .path = "pppox set auth",
  .short_help = "pppox set auth <interface>|sw-if-index <nn> username <string> password <string>",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface, .flags = CLI_F_OPTIONAL,
			       .help = "pppox interface"),
		    CLI_OPT_KEYWORD ("sw-if-index", cli_type_u32, .help = "pppox interface index"),
		    CLI_KEYWORD ("username", cli_type_string, .help = "PAP/CHAP username"),
		    CLI_KEYWORD ("password", cli_type_string, .help = "PAP/CHAP password")),
  .handler = pppox_set_auth_command_fn,
};
