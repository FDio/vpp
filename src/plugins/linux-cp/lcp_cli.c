/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Rubicon Communications, LLC.
 */

#include <sys/socket.h>
#include <linux/if.h>

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/interface/cli_types.h>

#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vpp/app/version.h>

#include <plugins/linux-cp/lcp_interface.h>

/* NUL terminated copy of a string value, as unformat %s returns it */
static u8 *
lcp_cli_cstring (cli_ctx_t *ctx, const char *name)
{
  cli_value_t *v = cli_get (ctx, name);

  return v ? format (0, "%v%c", v->str, 0) : 0;
}

static u8 *
parse_ethertype (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  unformat_input_t in;
  ethernet_type_t ethertype;
  int ok;

  unformat_init_vector (&in, vec_dup (tok));
  ok = unformat (&in, "%U", unformat_ethernet_type_host_byte_order, &ethertype) &&
       unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);

  if (!ok)
    return format (0, "'%v' is not an ethertype", tok);

  v->index = ethertype;
  return 0;
}

CLIB_CLI_TYPE (cli_type_lcp_ethertype, static) = {
  .name = "ethertype",
  .help = "ethertype number, 0x8847, or name, MPLS",
  .parse = parse_ethertype,
};

static clib_error_t *
lcp_itf_pair_create_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u32 sw_if_index = cli_index (ctx, "interface");
  lip_host_type_t host_if_type = cli_flag (ctx, "tun") ? LCP_ITF_HOST_TUN : LCP_ITF_HOST_TAP;
  u8 *host_if_name = lcp_cli_cstring (ctx, "host-if");
  u8 *ns = lcp_cli_cstring (ctx, "netns");
  clib_error_t *error = 0;
  int r;

  if (ns && strlen ((char *) ns) >= LCP_NS_LEN)
    error = clib_error_return (0, "Namespace name should be fewer than %d characters", LCP_NS_LEN);
  else if ((r = lcp_itf_pair_create (sw_if_index, host_if_name, host_if_type, ns, NULL)))
    error = clib_error_return (0, "linux-cp pair creation failed (%d)", r);

  vec_free (host_if_name);
  vec_free (ns);

  return error;
}

VLIB_CLI_COMMAND (lcp_itf_pair_create_command, static) = {
  .path = "lcp create",
  .short_help = "Create a linux-cp interface pair",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface, .help = "VPP interface"),
		    CLI_KEYWORD ("host-if", cli_type_string, .help = "name of the host interface"),
		    CLI_OPT_KEYWORD ("netns", cli_type_string,
				     .help = "network namespace of the host interface"),
		    CLI_FLAG ("tun", .help = "create a tun instead of a tap")),
  .handler = lcp_itf_pair_create_command_fn,
};

static const cli_arg_t lcp_onoff_args[] = {
  CLI_VALUE ("state", cli_type_bool, .flags = CLI_F_OPTIONAL,
	     .help = "on|enable or off|disable, shows the current state if not given"),
  {},
};

static clib_error_t *
lcp_onoff (vlib_main_t *vm, cli_ctx_t *ctx, const char *what, int (*get) (void), void (*set) (u8))
{
  cli_value_t *v = cli_get (ctx, "state");

  if (v)
    set (v->index);
  else
    vlib_cli_output (vm, "lcp %s %s", what, get () ? "on" : "off");

  return 0;
}

static clib_error_t *
lcp_sync_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return lcp_onoff (vm, ctx, "lcp-sync", lcp_sync, lcp_set_sync);
}

VLIB_CLI_COMMAND (lcp_sync_command, static) = {
  .path = "lcp lcp-sync",
  .short_help = "Synchronize the state of VPP interfaces to Linux",
  .args = lcp_onoff_args,
  .handler = lcp_sync_command_fn,
};

static clib_error_t *
lcp_sync_unnumbered_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return lcp_onoff (vm, ctx, "lcp-sync-unnumbered", lcp_sync_unnumbered, lcp_set_sync_unnumbered);
}

VLIB_CLI_COMMAND (lcp_sync_unnumbered_command, static) = {
  .path = "lcp lcp-sync-unnumbered",
  .short_help = "Synchronize unnumbered interfaces to Linux",
  .args = lcp_onoff_args,
  .handler = lcp_sync_unnumbered_command_fn,
};

static clib_error_t *
lcp_auto_subint_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return lcp_onoff (vm, ctx, "lcp-auto-subint", lcp_auto_subint, lcp_set_auto_subint);
}

VLIB_CLI_COMMAND (lcp_auto_subint_command, static) = {
  .path = "lcp lcp-auto-subint",
  .short_help = "Create linux-cp pairs for sub-interfaces automatically",
  .args = lcp_onoff_args,
  .handler = lcp_auto_subint_command_fn,
};

static clib_error_t *
lcp_param_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *v;

  if ((v = cli_get (ctx, "del-static-on-link-down")))
    lcp_set_del_static_on_link_down (v->index);
  if ((v = cli_get (ctx, "del-dynamic-on-link-down")))
    lcp_set_del_dynamic_on_link_down (v->index);

  return 0;
}

VLIB_CLI_COMMAND (lcp_param_command, static) = {
  .path = "lcp param",
  .short_help = "Set linux-cp parameters",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("del-static-on-link-down", cli_type_bool,
				     .help = "remove static routes when the link goes down"),
		    CLI_OPT_KEYWORD ("del-dynamic-on-link-down", cli_type_bool,
				     .help = "remove dynamic routes when the link goes down")),
  .handler = lcp_param_command_fn,
};

static clib_error_t *
lcp_default_netns_set (vlib_main_t *vm, u8 *ns)
{
  int r;

  vlib_cli_output (vm, "lcp set default netns '%s'\n", ns ? (char *) ns : "");

  r = lcp_set_default_ns (ns);
  if (r)
    return clib_error_return (0, "linux-cp set default netns failed (%d)", r);

  return 0;
}

static clib_error_t *
lcp_default_netns_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u8 *ns = lcp_cli_cstring (ctx, "namespace");
  clib_error_t *error;

  error = lcp_default_netns_set (vm, ns);
  vec_free (ns);

  return error;
}

VLIB_CLI_COMMAND (lcp_default_netns_command, static) = {
  .path = "lcp default netns",
  .short_help = "Set the default network namespace of the host interfaces",
  .args = CLI_ARGS (CLI_VALUE ("namespace", cli_type_string, .help = "network namespace")),
  .handler = lcp_default_netns_command_fn,
};

static clib_error_t *
lcp_default_netns_clear_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return lcp_default_netns_set (vm, 0);
}

VLIB_CLI_COMMAND (lcp_default_netns_clear_command, static) = {
  .path = "lcp default clear netns",
  .short_help = "Clear the default network namespace of the host interfaces",
  .handler = lcp_default_netns_clear_command_fn,
};

static clib_error_t *
lcp_itf_pair_delete_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  int r;

  r = lcp_itf_pair_delete (cli_index (ctx, "interface"));
  if (r)
    return clib_error_return (0, "linux-cp pair deletion failed (%d)", r);

  return 0;
}

VLIB_CLI_COMMAND (lcp_itf_pair_delete_command, static) = {
  .path = "lcp delete",
  .short_help = "Delete a linux-cp interface pair",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface,
			       .help = "VPP interface of the pair")),
  .handler = lcp_itf_pair_delete_command_fn,
};

static const cli_column_t lcp_itf_pair_columns[] = {
  { "index", "Idx" },	  { "phy", "Phy" },   { "host", "Host" },   { "host_if_name", "Host-if" },
  { "vif_index", "Vif" }, { "type", "Type" }, { "netns", "Netns" }, {},
};

static void
lcp_itf_pair_add_json (clib_json_text_t *j, index_t api)
{
  vnet_main_t *vnm = vnet_get_main ();
  lcp_itf_pair_t *lip = lcp_itf_pair_get (api);

  if (!lip)
    return;

  clib_json_add_object (j, 0);
  clib_json_add_number (j, "index", api);
  clib_json_add_string (j, "phy", "%U", format_vnet_sw_if_index_name, vnm,
			lip->lip_phy_sw_if_index);
  clib_json_add_number (j, "phy_sw_if_index", lip->lip_phy_sw_if_index);
  clib_json_add_string (j, "host", "%U", format_vnet_sw_if_index_name, vnm,
			lip->lip_host_sw_if_index);
  clib_json_add_number (j, "host_sw_if_index", lip->lip_host_sw_if_index);
  clib_json_add_string (j, "host_if_name", "%s", (char *) lip->lip_host_name);
  clib_json_add_number (j, "vif_index", lip->lip_vif_index);
  clib_json_add_string (j, "type", "%s", (lip->lip_host_type == LCP_ITF_HOST_TAP) ? "tap" : "tun");
  clib_json_add_string (j, "netns", "%s", lip->lip_namespace ? (char *) lip->lip_namespace : "");
  clib_json_parent (j);
}

static walk_rc_t
lcp_itf_pair_walk_json_cb (index_t api, void *arg)
{
  lcp_itf_pair_add_json (arg, api);
  return WALK_CONTINUE;
}

static clib_error_t *
lcp_itf_pair_show_cmd (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u32 phy_sw_if_index = cli_index (ctx, "phy");
  clib_json_text_t j;
  index_t api;

  if (!cli_is_structured (ctx))
    {
      lcp_itf_pair_show (phy_sw_if_index);
      return 0;
    }

  clib_json_init (&j);
  clib_json_add_array (&j, 0);
  if (phy_sw_if_index == ~0)
    lcp_itf_pair_walk (lcp_itf_pair_walk_json_cb, &j);
  else if ((api = lcp_itf_pair_find_by_phy (phy_sw_if_index)) != INDEX_INVALID)
    lcp_itf_pair_add_json (&j, api);
  clib_json_parent (&j);

  return cli_emit_table (ctx, &j, lcp_itf_pair_columns);
}

VLIB_CLI_COMMAND (lcp_itf_pair_show_cmd_node, static) = {
  .path = "show lcp",
  .short_help = "Show the linux-cp settings and interface pairs",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("phy", cli_type_sw_interface,
				     .help = "only the pair of this VPP interface")),
  .handler = lcp_itf_pair_show_cmd,
  .is_mp_safe = 1,
};

static clib_error_t *
lcp_ethertype_enable_cmd (vlib_main_t *vm, cli_ctx_t *ctx)
{
  int rv;

  rv = lcp_ethertype_enable (cli_index (ctx, "ethertype"));
  if (rv)
    return clib_error_return (0, "Failed to enable ethertype (%d)", rv);

  return 0;
}

VLIB_CLI_COMMAND (lcp_ethertype_enable_command, static) = {
  .path = "lcp ethertype enable",
  .short_help = "Punt an ethertype to the host interfaces",
  .args = CLI_ARGS (CLI_VALUE ("ethertype", cli_type_lcp_ethertype)),
  .handler = lcp_ethertype_enable_cmd,
};

static clib_error_t *
lcp_ethertype_show_cmd (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ethernet_type_t *ethertypes = vec_new (ethernet_type_t, 0);
  ethernet_type_t *etype;
  int rv;

  rv = lcp_ethertype_get_enabled (&ethertypes);
  if (rv)
    {
      vec_free (ethertypes);
      return clib_error_return (0, "Failed to get enabled ethertypes (%d)", rv);
    }

  vec_foreach (etype, ethertypes)
    vlib_cli_output (vm, "0x%04x", *etype);

  vec_free (ethertypes);
  return 0;
}

VLIB_CLI_COMMAND (lcp_ethertype_show_command, static) = {
  .path = "show lcp ethertype",
  .short_help = "Show the ethertypes punted to the host interfaces",
  .handler = lcp_ethertype_show_cmd,
};

static clib_error_t *
lcp_osi_proto_enable_cmd (vlib_main_t *vm, cli_ctx_t *ctx)
{
  int rv;

  rv = lcp_osi_proto_enable ((u8) cli_u64 (ctx, "proto", 0));
  if (rv)
    return clib_error_return (0, "Failed to enable OSI proto (%d)", rv);

  return 0;
}

VLIB_CLI_COMMAND (lcp_osi_proto_enable_command, static) = {
  .path = "lcp osi-proto enable",
  .short_help = "Punt an OSI protocol to the host interfaces",
  .args = CLI_ARGS (CLI_VALUE ("proto", cli_type_u32, .max = 255,
			       .help = "OSI protocol number, 0x83 or 131")),
  .handler = lcp_osi_proto_enable_cmd,
};

static clib_error_t *
lcp_osi_proto_show_cmd (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u8 *proto, *protos = NULL;
  clib_error_t *error = NULL;
  int rv;

  rv = lcp_osi_proto_get_enabled (&protos);
  if (rv)
    error = clib_error_return (0, "Failed to get enabled OSI protos (%d)", rv);
  else
    vec_foreach (proto, protos)
      vlib_cli_output (vm, "0x%02x", *proto);

  vec_free (protos);

  return error;
}

VLIB_CLI_COMMAND (lcp_osi_proto_show_command, static) = {
  .path = "show lcp osi-proto",
  .short_help = "Show the OSI protocols punted to the host interfaces",
  .handler = lcp_osi_proto_show_cmd,
};

clib_error_t *
lcp_cli_init (vlib_main_t *vm)
{
  return 0;
}

VLIB_INIT_FUNCTION (lcp_cli_init);
