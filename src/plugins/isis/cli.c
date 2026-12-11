/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/interface/cli_types.h>
#include <vnet/ip/cli_types.h>
#include <vnet/ethernet/ethernet.h>
#include <vppinfra/format_table.h>
#include <isis/isis.h>

static const cli_choice_t isis_is_type_choices[] = {
#define _(l, n) { n, 0, l },
  foreach_isis_is_type
#undef _
  {},
};

static const cli_choice_t isis_circuit_type_choices[] = {
#define _(l, n) { n, 0, l },
  foreach_isis_circuit_type
#undef _
  {},
};

static const cli_choice_t isis_network_choices[] = {
#define _(f, s) { s, 0, ISIS_IF_TYPE_##f },
  foreach_isis_if_type
#undef _
  {},
};

static const cli_choice_t isis_on_off_choices[] = {
  { "on", 0, 1 },
  { "off", 0, 0 },
  {},
};

static const cli_choice_t isis_redistribute_choices[] = {
#define _(f, s) { s, 0, ISIS_REDISTRIBUTE_##f },
  foreach_isis_redistribute
#undef _
  {},
};

static const cli_choice_t isis_auth_alg_choices[] = {
#define _(f, n, t) { n, 0, ISIS_AUTH_ALG_##f },
  foreach_isis_auth_alg
#undef _
  {},
};

#define ISIS_CLI_VRF CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")

static u32
isis_cli_table_id (cli_ctx_t *ctx)
{
  return cli_u64 (ctx, "vrf", 0);
}

static clib_error_t *
isis_cli_net (cli_ctx_t *ctx, int is_add)
{
  cli_value_t *v = cli_get (ctx, "net");
  unformat_input_t in;
  clib_error_t *err;
  u8 *net = 0;

  unformat_init_vector (&in, vec_dup (v->str));
  if (unformat (&in, "%U", unformat_isis_net, &net) == 0 ||
      unformat_check_input (&in) != UNFORMAT_END_OF_INPUT)
    {
      unformat_free (&in);
      vec_free (net);
      return clib_error_return (0, "'%v' is not a NET, expected e.g. 49.0001.1921.6800.1001.00",
				v->str);
    }

  unformat_free (&in);
  err = isis_net_add_del (isis_cli_table_id (ctx), net, is_add);
  vec_free (net);
  return err;
}

static clib_error_t *
set_isis_net_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return isis_cli_net (ctx, 1);
}

VLIB_CLI_COMMAND (set_isis_net_command, static) = {
  .path = "set isis net",
  .short_help = "Enable IS-IS in a VRF with the area and the system id of a NET, or add an area",
  .args = CLI_ARGS (CLI_VALUE ("net", cli_type_string,
			       .help = "area address, system id and selector 00, e.g. "
				       "49.0001.1921.6800.1001.00"),
		    ISIS_CLI_VRF),
  .handler = set_isis_net_command_fn,
};

static clib_error_t *
delete_isis_net_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return isis_cli_net (ctx, 0);
}

VLIB_CLI_COMMAND (delete_isis_net_command, static) = {
  .path = "delete isis net",
  .short_help = "Remove an area of a VRF",
  .args = CLI_ARGS (CLI_VALUE ("net", cli_type_string), ISIS_CLI_VRF),
  .handler = delete_isis_net_command_fn,
};

static clib_error_t *
delete_isis_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return isis_instance_del (isis_cli_table_id (ctx));
}

VLIB_CLI_COMMAND (delete_isis_command, static) = {
  .path = "delete isis",
  .short_help = "Disable IS-IS in a VRF",
  .args = CLI_ARGS (ISIS_CLI_VRF),
  .handler = delete_isis_command_fn,
};

static clib_error_t *
isis_cli_instance_config (cli_ctx_t *ctx, isis_instance_config_t *cfg)
{
  u32 table_id = isis_cli_table_id (ctx);
  isis_instance_t *inst = isis_instance_get_by_table_id (table_id);

  if (inst == 0)
    return clib_error_return (0, "isis is not enabled in vrf %u", table_id);

  isis_instance_config_get (inst, cfg);
  return 0;
}

static clib_error_t *
set_isis_router_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_instance_config_t cfg;
  clib_error_t *err;

  err = isis_cli_instance_config (ctx, &cfg);
  if (err)
    return err;

  if (cli_get (ctx, "is-type"))
    /* coverity[overflow_assign] - the value is one of the choices */
    cfg.levels = cli_index (ctx, "is-type");
  if (cli_get (ctx, "overload"))
    /* coverity[overflow_assign] - the value is one of the choices */
    cfg.overload = cli_index (ctx, "overload");
  if (cli_get (ctx, "multi-topology"))
    /* coverity[overflow_assign] - the value is one of the choices */
    cfg.multi_topology = cli_index (ctx, "multi-topology");
  cfg.lsp_lifetime = cli_u64 (ctx, "lsp-lifetime", cfg.lsp_lifetime);
  cfg.lsp_refresh = cli_u64 (ctx, "lsp-refresh-interval", cfg.lsp_refresh);
  cfg.lsp_mtu = cli_u64 (ctx, "lsp-mtu", cfg.lsp_mtu);

  return isis_instance_config_set (isis_cli_table_id (ctx), &cfg);
}

VLIB_CLI_COMMAND (set_isis_router_command, static) = {
  .path = "set isis router",
  .short_help = "Set the parameters of the IS-IS instance of a VRF, the ones not given stay",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("is-type", cli_type_enum, .choices = isis_is_type_choices,
		     .help = "the levels of the router, level-1-2 by default"),
    CLI_OPT_KEYWORD ("overload", cli_type_enum, .choices = isis_on_off_choices,
		     .help = "the overload bit, the router carries no transit traffic"),
    CLI_OPT_KEYWORD ("multi-topology", cli_type_enum, .choices = isis_on_off_choices,
		     .help = "IPv6 has its own topology (RFC 5120)"),
    CLI_OPT_KEYWORD ("lsp-lifetime", cli_type_u32, .min = 350, .max = 65535,
		     .help = "seconds, " CLIB_STRINGIFY (ISIS_MAX_AGE) " by default"),
    CLI_OPT_KEYWORD ("lsp-refresh-interval", cli_type_u32, .min = 1, .max = 65235,
		     .help = "seconds, " CLIB_STRINGIFY (ISIS_DEFAULT_LSP_REFRESH) " by default"),
    CLI_OPT_KEYWORD ("lsp-mtu", cli_type_u32, .min = ISIS_MIN_LSP_MTU, .max = 9000,
		     .help = "largest LSP, " CLIB_STRINGIFY (ISIS_DEFAULT_LSP_MTU) " by default"),
    ISIS_CLI_VRF),
  .handler = set_isis_router_command_fn,
};

static clib_error_t *
isis_cli_hostname (cli_ctx_t *ctx, u8 *hostname)
{
  isis_instance_config_t cfg;
  clib_error_t *err;

  err = isis_cli_instance_config (ctx, &cfg);
  if (err)
    return err;

  cfg.hostname = hostname;
  return isis_instance_config_set (isis_cli_table_id (ctx), &cfg);
}

static clib_error_t *
set_isis_hostname_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return isis_cli_hostname (ctx, cli_get (ctx, "hostname")->str);
}

VLIB_CLI_COMMAND (set_isis_hostname_command, static) = {
  .path = "set isis hostname",
  .short_help = "The name of the router in its LSPs (RFC 5301)",
  .args = CLI_ARGS (CLI_VALUE ("hostname", cli_type_string), ISIS_CLI_VRF),
  .handler = set_isis_hostname_command_fn,
};

static clib_error_t *
delete_isis_hostname_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return isis_cli_hostname (ctx, 0);
}

VLIB_CLI_COMMAND (delete_isis_hostname_command, static) = {
  .path = "delete isis hostname",
  .short_help = "Remove the name of the router from its LSPs",
  .args = CLI_ARGS (ISIS_CLI_VRF),
  .handler = delete_isis_hostname_command_fn,
};

static clib_error_t *
set_isis_interface_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *network = cli_get (ctx, "network");
  isis_if_config_t cfg = {
    /* coverity[overflow_assign] - the argument has a default */
    .levels = cli_index (ctx, "circuit-type"),
    .passive = cli_flag (ctx, "passive"),
    .metric = cli_u64 (ctx, "metric", 0),
    .priority = cli_u64 (ctx, "priority", 0),
    .hello_interval = cli_u64 (ctx, "hello-interval", 0),
    .hello_multiplier = cli_u64 (ctx, "hello-multiplier", 0),
    .csnp_interval = cli_u64 (ctx, "csnp-interval", 0),
    .psnp_interval = cli_u64 (ctx, "psnp-interval", 0),
    .rxmt_interval = cli_u64 (ctx, "retransmit-interval", 0),
  };

  if (network)
    {
      cfg.type = network->index;
      cfg.type_set = 1;
    }

  return isis_if_enable (cli_index (ctx, "interface"), &cfg);
}

VLIB_CLI_COMMAND (set_isis_interface_command, static) = {
  .path = "set isis interface",
  .short_help = "Enable IS-IS on an interface, or change its parameters",
  .args = CLI_ARGS (
    CLI_VALUE ("interface", cli_type_sw_interface),
    CLI_OPT_KEYWORD ("circuit-type", cli_type_enum, .choices = isis_circuit_type_choices,
		     .def = "level-1-2", .help = "the levels on the interface"),
    CLI_OPT_KEYWORD ("network", cli_type_enum, .choices = isis_network_choices,
		     .help = "network type, the default follows the interface"),
    CLI_OPT_KEYWORD ("metric", cli_type_u32, .min = 1, .max = ISIS_MAX_LINK_METRIC - 1,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_METRIC)),
    CLI_OPT_KEYWORD ("priority", cli_type_u32, .max = ISIS_MAX_PRIORITY,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_PRIORITY),
		     .help = "priority in the DIS election"),
    CLI_OPT_KEYWORD ("hello-interval", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_HELLO_INTERVAL), .help = "seconds"),
    CLI_OPT_KEYWORD ("hello-multiplier", cli_type_u32, .min = 2, .max = 100,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_HELLO_MULT),
		     .help = "the holding time is this many hello intervals"),
    CLI_OPT_KEYWORD ("csnp-interval", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_CSNP_INTERVAL),
		     .help = "seconds, of the CSNPs of the DIS"),
    CLI_OPT_KEYWORD ("psnp-interval", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_PSNP_INTERVAL), .help = "seconds"),
    CLI_OPT_KEYWORD ("retransmit-interval", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_RXMT_INTERVAL),
		     .help = "seconds, of the LSPs on point-to-point circuits"),
    CLI_FLAG ("passive", .help = "advertise the networks, but send and accept no PDUs")),
  .handler = set_isis_interface_command_fn,
};

static clib_error_t *
delete_isis_interface_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return isis_if_disable (cli_index (ctx, "interface"));
}

VLIB_CLI_COMMAND (delete_isis_interface_command, static) = {
  .path = "delete isis interface",
  .short_help = "Disable IS-IS on an interface",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface)),
  .handler = delete_isis_interface_command_fn,
};

/* the hellos of an interface, or the LSPs and SNPs of a level */
static clib_error_t *
isis_cli_auth (cli_ctx_t *ctx, isis_auth_t **ap, isis_instance_t **instp, u32 *lip)
{
  u32 sw_if_index = cli_index (ctx, "interface"), table_id = isis_cli_table_id (ctx);
  cli_value_t *level = cli_get (ctx, "level");
  isis_if_t *iif;

  if ((sw_if_index != ~0) == (level != 0))
    return clib_error_return (0, "one of interface or level is expected");

  if (sw_if_index != ~0)
    {
      iif = isis_if_get_by_sw_if_index (sw_if_index);
      if (iif == 0)
	return clib_error_return (0, "isis is not enabled on the interface");
      *ap = &iif->auth;
      *instp = isis_if_instance (iif);
      *lip = ~0;
      return 0;
    }

  *instp = isis_instance_get_by_table_id (table_id);
  if (*instp == 0)
    return clib_error_return (0, "isis is not enabled in vrf %u", table_id);

  *lip = level->index - 1;
  *ap = &(*instp)->auth[*lip];
  return 0;
}

/* the own LSPs of a level carry its authentication */
static void
isis_cli_auth_changed (isis_instance_t *inst, u32 li)
{
  if (li != ~0)
    isis_lsp_auth_changed (inst, li);
}

static clib_error_t *
set_isis_authentication_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *password = cli_get (ctx, "password"), *key = cli_get (ctx, "key");
  isis_instance_t *inst;
  clib_error_t *err;
  isis_auth_t *a = 0;
  u32 li = ~0;

  err = isis_cli_auth (ctx, &a, &inst, &li);
  if (err)
    return err;

  if ((password != 0) == (key != 0))
    return clib_error_return (0, "one of password or key is expected");

  if (password)
    err = isis_auth_password_set (a, password->str);
  else if (cli_get (ctx, "key-id") == 0)
    return clib_error_return (0, "key-id is expected with key");
  else
    err = isis_auth_key_add (a, cli_u64 (ctx, "key-id", 0), cli_index (ctx, "algorithm"), key->str);

  if (err == 0)
    isis_cli_auth_changed (inst, li);
  return err;
}

#define ISIS_CLI_AUTH_TARGET                                                                       \
  CLI_OPT_KEYWORD ("interface", cli_type_sw_interface, .help = "the hellos of the interface"),     \
    CLI_OPT_KEYWORD ("level", cli_type_u32, .min = 1, .max = 2,                                    \
		     .help = "the LSPs and SNPs of level 1 or 2")

VLIB_CLI_COMMAND (set_isis_authentication_command, static) = {
  .path = "set isis authentication",
  .short_help = "Authenticate the hellos of an interface, or the LSPs and SNPs of a level, with "
		"a cleartext password or HMAC-SHA keys (RFC 5310), a new key signs the PDUs "
		"from then on",
  .args = CLI_ARGS (ISIS_CLI_AUTH_TARGET,
		    CLI_OPT_KEYWORD ("password", cli_type_string,
				     .help = "cleartext password, sent as it is"),
		    CLI_OPT_KEYWORD ("key-id", cli_type_u32, .max = 65535),
		    CLI_OPT_KEYWORD ("algorithm", cli_type_enum, .choices = isis_auth_alg_choices,
				     .def = "hmac-sha-256"),
		    CLI_OPT_KEYWORD ("key", cli_type_string), ISIS_CLI_VRF),
  .handler = set_isis_authentication_command_fn,
};

static clib_error_t *
delete_isis_authentication_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_instance_t *inst;
  clib_error_t *err;
  isis_auth_t *a = 0;
  u32 li = ~0;

  err = isis_cli_auth (ctx, &a, &inst, &li);
  if (err)
    return err;

  if (cli_get (ctx, "key-id"))
    err = isis_auth_key_del (a, cli_u64 (ctx, "key-id", 0));
  else
    isis_auth_free (a);

  if (err == 0)
    isis_cli_auth_changed (inst, li);
  return err;
}

VLIB_CLI_COMMAND (delete_isis_authentication_command, static) = {
  .path = "delete isis authentication",
  .short_help = "Remove a key of an interface or a level, or all of its authentication",
  .args = CLI_ARGS (ISIS_CLI_AUTH_TARGET, CLI_OPT_KEYWORD ("key-id", cli_type_u32, .max = 65535),
		    ISIS_CLI_VRF),
  .handler = delete_isis_authentication_command_fn,
};

static clib_error_t *
set_isis_redistribute_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_redistribute_config_t cfg = {
    .enabled = 1,
    .metric = cli_u64 (ctx, "metric", ISIS_DEFAULT_REDIST_METRIC),
    /* coverity[overflow_assign] - the argument has a default */
    .levels = cli_index (ctx, "level"),
  };

  return isis_redistribute_set (isis_cli_table_id (ctx), cli_index (ctx, "source"), &cfg);
}

VLIB_CLI_COMMAND (set_isis_redistribute_command, static) = {
  .path = "set isis redistribute",
  .short_help = "Describe the routes of a source in the FIB in the LSPs, the FIB is walked "
		"periodically",
  .args = CLI_ARGS (
    CLI_VALUE ("source", cli_type_enum, .choices = isis_redistribute_choices,
	       .help = "connected: networks of the interfaces IS-IS does not run on, static: "
		       "routes from the API and the CLI"),
    CLI_OPT_KEYWORD ("metric", cli_type_u32, .max = ISIS_MAX_PATH_METRIC,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_REDIST_METRIC)),
    CLI_OPT_KEYWORD ("level", cli_type_enum, .choices = isis_circuit_type_choices, .def = "level-2",
		     .help = "the levels whose LSPs describe the routes"),
    ISIS_CLI_VRF),
  .handler = set_isis_redistribute_command_fn,
};

static clib_error_t *
delete_isis_redistribute_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_redistribute_config_t cfg = {};

  return isis_redistribute_set (isis_cli_table_id (ctx), cli_index (ctx, "source"), &cfg);
}

VLIB_CLI_COMMAND (delete_isis_redistribute_command, static) = {
  .path = "delete isis redistribute",
  .short_help = "Stop describing the routes of a source in the FIB",
  .args = CLI_ARGS (CLI_VALUE ("source", cli_type_enum, .choices = isis_redistribute_choices),
		    ISIS_CLI_VRF),
  .handler = delete_isis_redistribute_command_fn,
};

static clib_error_t *
set_isis_graceful_restart_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_gr_helper_config_t cfg = {
    .planned_only = cli_flag (ctx, "planned-only"),
  };

  return isis_gr_helper_set (isis_cli_table_id (ctx), &cfg);
}

VLIB_CLI_COMMAND (set_isis_graceful_restart_command, static) = {
  .path = "set isis graceful-restart",
  .short_help = "Help restarting neighbors (RFC 8706), their adjacencies stay up while they "
		"restart, the help is enabled if not configured",
  .args = CLI_ARGS (CLI_FLAG ("planned-only",
			      .help = "only neighbors which announced a planned restart"),
		    ISIS_CLI_VRF),
  .handler = set_isis_graceful_restart_command_fn,
};

static clib_error_t *
delete_isis_graceful_restart_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_gr_helper_config_t cfg = { .disabled = 1 };

  return isis_gr_helper_set (isis_cli_table_id (ctx), &cfg);
}

VLIB_CLI_COMMAND (delete_isis_graceful_restart_command, static) = {
  .path = "delete isis graceful-restart",
  .short_help = "Stop helping restarting neighbors",
  .args = CLI_ARGS (ISIS_CLI_VRF),
  .handler = delete_isis_graceful_restart_command_fn,
};

/* the output of the show commands, JSON if structured output is asked for, a
 * styled table otherwise, cells are given by the key of their column */
typedef struct
{
  cli_ctx_t *ctx;
  const cli_column_t *cols;
  int structured;
  clib_json_text_t j;
  table_t t;
  int row;
} isis_show_t;

static void
isis_show_init (isis_show_t *s, cli_ctx_t *ctx, const cli_column_t *cols)
{
  *s = (isis_show_t) {
    .ctx = ctx,
    .cols = cols,
    .structured = cli_is_structured (ctx),
    .row = -1,
  };

  if (s->structured)
    {
      clib_json_init (&s->j);
      clib_json_add_array (&s->j, 0);
      return;
    }

  table_add_hdr_row (&s->t, 0);

  for (int c = 0; cols[c].key; c++)
    {
      table_format_cell (&s->t, -1, c, "%s", cols[c].header);
      table_set_cell_align (&s->t, -1, c, TTAA_LEFT);
    }
}

static void
isis_show_row (isis_show_t *s)
{
  s->row++;
  if (s->structured)
    clib_json_add_object (&s->j, 0);
}

static void
isis_show_row_end (isis_show_t *s)
{
  if (s->structured)
    clib_json_parent (&s->j);
}

static int
isis_show_col (isis_show_t *s, char *key)
{
  int c = 0;

  while (strcmp (s->cols[c].key, key))
    c++;
  return c;
}

static void
isis_show_str (isis_show_t *s, char *key, char *fmt, ...)
{
  va_list va;
  int c;
  u8 *v;

  va_start (va, fmt);
  v = va_format (0, fmt, &va);
  va_end (va);

  if (s->structured)
    clib_json_add_string (&s->j, key, "%v", v);
  else
    {
      c = isis_show_col (s, key);
      table_format_cell (&s->t, s->row, c, "%v", v);
      table_set_cell_align (&s->t, s->row, c, TTAA_LEFT);
    }

  vec_free (v);
}

/* numbers are aligned to the right, so is the heading of their column */
static void
isis_show_num (isis_show_t *s, char *key, u64 n)
{
  int c;

  if (s->structured)
    {
      clib_json_add_number (&s->j, key, n);
      return;
    }

  c = isis_show_col (s, key);
  table_format_cell (&s->t, s->row, c, "%lu", n);
  table_set_cell_align (&s->t, s->row, c, TTAA_RIGHT);
  table_set_cell_align (&s->t, -1, c, TTAA_RIGHT);
}

static void
isis_show_styled_text (vlib_main_t *vm, styled_text_t *st)
{
  if (vec_len (st->string))
    vlib_cli_output (vm, "%U", format_styled_text, st);
  styled_text_free (st);
}

static clib_error_t *
isis_show_emit (vlib_main_t *vm, isis_show_t *s)
{
  styled_text_t st = { .output = s->ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN };

  if (s->structured)
    {
      clib_json_parent (&s->j);
      return cli_emit_table (s->ctx, &s->j, s->cols);
    }

  styled_text_add (&st, "%T", format_styled_table, &s->t);
  table_free (&s->t);
  isis_show_styled_text (vm, &st);
  return 0;
}

static const cli_column_t isis_instance_columns[] = {
  { "vrf", "VRF" },
  { "system_id", "System ID" },
  { "hostname", "Hostname" },
  { "is_type", "IS Type" },
  { "areas", "Areas" },
  { "interfaces", "Interfaces" },
  { "adjacencies", "Adjacencies" },
  { "flags", "Flags" },
  { "gr_helper", "GR Helper" },
  { "spf_runs", "SPF Runs" },
  {},
};

static clib_error_t *
show_isis_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_main_t *im = &isis_main;
  isis_instance_t *inst;
  isis_show_t show;

  isis_show_init (&show, ctx, isis_instance_columns);

  pool_foreach (inst, im->instances)
    {
      u32 n_adjs = 0;
      isis_area_addr_t *a;
      u8 *areas = 0;

      for (u32 i = 0; i < vec_len (inst->if_indices); i++)
	{
	  isis_if_t *iif = isis_if_get (inst->if_indices[i]);

	  for (u32 j = 0; j < vec_len (iif->adj_indices); j++)
	    n_adjs += isis_adj_get (iif->adj_indices[j])->state == ISIS_ADJ_UP;
	}

      vec_foreach (a, inst->areas)
	areas = format (areas, "%s%U", areas ? " " : "", format_isis_area_addr, a);

      isis_show_row (&show);
      isis_show_num (&show, "vrf", inst->table_id);
      isis_show_str (&show, "system_id", "%U", format_isis_system_id, inst->system_id);
      if (inst->hostname)
	isis_show_str (&show, "hostname", "%v", inst->hostname);
      else
	isis_show_str (&show, "hostname", "-");
      isis_show_str (&show, "is_type", "%U", format_isis_is_type, inst->levels);
      isis_show_str (&show, "areas", "%v", areas);
      isis_show_num (&show, "interfaces", vec_len (inst->if_indices));
      isis_show_num (&show, "adjacencies", n_adjs);
      isis_show_str (&show, "flags", "%s%s%s%s", inst->attached ? "attached " : "",
		     inst->overload ? "overload " : "", inst->multi_topology ? "mt " : "",
		     inst->attached || inst->overload || inst->multi_topology ? "" : "-");
      if (inst->gr_helper.disabled)
	isis_show_str (&show, "gr_helper", "disabled");
      else
	isis_show_str (&show, "gr_helper", "%s",
		       inst->gr_helper.planned_only ? "planned-only" : "on");
      isis_show_num (&show, "spf_runs", inst->n_spf_runs);
      isis_show_row_end (&show);
      vec_free (areas);
    }

  return isis_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_isis_command, static) = {
  .path = "show isis",
  .short_help = "Show the IS-IS instances",
  .handler = show_isis_command_fn,
  .is_structured = 1,
};

static const cli_column_t isis_if_columns[] = {
  { "interface", "Interface" }, { "vrf", "VRF" },
  { "network", "Network" },	{ "levels", "Levels" },
  { "state", "State" },		{ "circuit_id", "Circuit" },
  { "metric", "Metric" },	{ "priority", "Pri" },
  { "dis_l1", "L1 DIS" },	{ "dis_l2", "L2 DIS" },
  { "adjacencies", "Adjs" },	{ "hello", "Hello" },
  { "auth", "Auth" },		{},
};

static clib_error_t *
show_isis_interface_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_main_t *im = &isis_main;
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index = cli_index (ctx, "interface");
  isis_show_t show;
  isis_if_t *iif;

  isis_show_init (&show, ctx, isis_if_columns);

  pool_foreach (iif, im->interfaces)
    {
      if (sw_if_index != ~0 && iif->sw_if_index != sw_if_index)
	continue;

      isis_show_row (&show);
      isis_show_str (&show, "interface", "%U", format_vnet_sw_if_index_name, vnm, iif->sw_if_index);
      isis_show_num (&show, "vrf", isis_if_instance (iif)->table_id);
      isis_show_str (&show, "network", "%U", format_isis_if_type, iif->type);
      isis_show_str (&show, "levels", "%U", format_isis_levels, isis_if_levels (iif));
      isis_show_str (&show, "state", "%s", iif->up == 0 ? "down" : iif->passive ? "passive" : "up");
      isis_show_num (&show, "circuit_id", iif->circuit_id);
      isis_show_num (&show, "metric", iif->metric);
      isis_show_num (&show, "priority", iif->priority);

      foreach_isis_level (li)
      {
	char *key = li ? "dis_l2" : "dis_l1";

	if (isis_if_is_lan (iif) == 0 || isis_node_id_is_zero (iif->lan_id[li]))
	  isis_show_str (&show, key, "-");
	else
	  isis_show_str (&show, key, "%U%s", format_isis_node_id, iif->lan_id[li],
			 iif->is_dis[li] ? " (self)" : "");
      }

      isis_show_num (&show, "adjacencies", vec_len (iif->adj_indices));
      isis_show_num (&show, "hello", iif->hello_interval);
      isis_show_str (&show, "auth", "%U", format_isis_auth, &iif->auth);
      isis_show_row_end (&show);
    }

  return isis_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_isis_interface_command, static) = {
  .path = "show isis interface",
  .short_help = "Show the IS-IS interfaces, the DIS of each level of a LAN",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface, .flags = CLI_F_OPTIONAL)),
  .handler = show_isis_interface_command_fn,
  .is_structured = 1,
};

static const cli_column_t isis_adj_columns[] = {
  { "interface", "Interface" },
  { "system_id", "System ID" },
  { "hostname", "Hostname" },
  { "levels", "Levels" },
  { "state", "State" },
  { "snpa", "SNPA" },
  { "priority", "Pri" },
  { "holding", "Holding" },
  { "uptime", "Uptime" },
  { "restart", "Restart" },
  {},
};

static clib_error_t *
show_isis_adjacency_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_main_t *im = &isis_main;
  vnet_main_t *vnm = vnet_get_main ();
  f64 now = vlib_time_now (vm);
  isis_show_t show;
  isis_adj_t *adj;

  isis_show_init (&show, ctx, isis_adj_columns);

  pool_foreach (adj, im->adjs)
    {
      isis_if_t *iif = isis_adj_if (adj);
      f64 holding = adj->holding_time - (now - adj->last_hello_time);
      u8 *name = isis_hostname_lookup (iif->instance_index, adj->system_id);

      isis_show_row (&show);
      isis_show_str (&show, "interface", "%U", format_vnet_sw_if_index_name, vnm, iif->sw_if_index);
      isis_show_str (&show, "system_id", "%U", format_isis_system_id, adj->system_id);
      if (name)
	isis_show_str (&show, "hostname", "%v", name);
      else
	isis_show_str (&show, "hostname", "-");
      isis_show_str (&show, "levels", "%U", format_isis_levels, adj->levels);
      isis_show_str (&show, "state", "%U", format_isis_adj_state, adj->state);
      isis_show_str (&show, "snpa", "%U", format_ethernet_address, adj->mac);
      isis_show_num (&show, "priority", adj->priority);
      isis_show_num (&show, "holding", clib_max (holding, 0));
      isis_show_num (&show, "uptime", now - adj->state_change_time);
      if (adj->gr_restarting)
	isis_show_str (&show, "restart", "helping");
      else if (adj->suppressed)
	isis_show_str (&show, "restart", "suppressed");
      else
	isis_show_str (&show, "restart", "-");
      isis_show_row_end (&show);
      vec_free (name);
    }

  return isis_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_isis_adjacency_command, static) = {
  .path = "show isis adjacency",
  .short_help = "Show the IS-IS adjacencies, holding is the number of seconds until the "
		"neighbor is declared down, uptime the time since the last change of the state",
  .handler = show_isis_adjacency_command_fn,
  .is_structured = 1,
};

static const cli_column_t isis_lsp_columns[] = {
  { "vrf", "VRF" },	      { "level", "Level" },
  { "lsp_id", "LSP ID" },     { "hostname", "Hostname" },
  { "seq", "Seq" },	      { "checksum", "Checksum" },
  { "lifetime", "Lifetime" }, { "flags", "Flags" },
  { "length", "Length" },     {},
};

static int
isis_cli_lsp_cmp (void *a, void *b)
{
  isis_lsp_t *x = isis_lsp_get (*(u32 *) a), *y = isis_lsp_get (*(u32 *) b);

  if (x->instance_index != y->instance_index)
    return x->instance_index - y->instance_index;
  if (x->level != y->level)
    return x->level - y->level;
  return isis_lsp_id_cmp (&isis_lsp_hdr (x)->lsp_id, &isis_lsp_hdr (y)->lsp_id);
}

static clib_error_t *
show_isis_database_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_main_t *im = &isis_main;
  f64 now = vlib_time_now (vm);
  u32 level = cli_index (ctx, "level"), *sorted = 0;
  isis_show_t show;
  isis_lsp_t *lsp;

  pool_foreach (lsp, im->lsps)
    if (level == ~0 || lsp->level == level)
      vec_add1 (sorted, isis_lsp_index (lsp));
  vec_sort_with_function (sorted, isis_cli_lsp_cmp);

  if (cli_flag (ctx, "detail") && cli_is_structured (ctx) == 0)
    {
      for (u32 i = 0; i < vec_len (sorted); i++)
	{
	  lsp = isis_lsp_get (sorted[i]);
	  vlib_cli_output (vm, "%U %U", format_isis_levels, 1 << lsp->level, format_isis_lsp,
			   lsp->data, isis_lsp_lifetime (lsp, now));
	}
      vec_free (sorted);
      return 0;
    }

  isis_show_init (&show, ctx, isis_lsp_columns);

  for (u32 i = 0; i < vec_len (sorted); i++)
    {
      isis_lsp_header_t *h;
      u8 *name;

      lsp = isis_lsp_get (sorted[i]);
      h = isis_lsp_hdr (lsp);
      name = isis_hostname_lookup (lsp->instance_index, h->lsp_id.system_id);

      isis_show_row (&show);
      isis_show_num (&show, "vrf", isis_instance_get (lsp->instance_index)->table_id);
      isis_show_num (&show, "level", lsp->level + 1);
      isis_show_str (&show, "lsp_id", "%U", format_isis_lsp_id, &h->lsp_id);
      if (name)
	isis_show_str (&show, "hostname", "%v", name);
      else
	isis_show_str (&show, "hostname", "-");
      isis_show_str (&show, "seq", "0x%08x", clib_net_to_host_u32 (h->seq));
      isis_show_str (&show, "checksum", "0x%04x", clib_net_to_host_u16 (h->checksum));
      isis_show_num (&show, "lifetime", isis_lsp_lifetime (lsp, now));
      isis_show_str (&show, "flags", "%s%s%s%s", lsp->is_self ? "self " : "",
		     h->flags.att ? "att " : "", h->flags.overload ? "overload " : "",
		     lsp->is_self || h->flags.att || h->flags.overload ? "" : "-");
      isis_show_num (&show, "length", isis_lsp_len (lsp));
      isis_show_row_end (&show);
      vec_free (name);
    }

  vec_free (sorted);
  return isis_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_isis_database_command, static) = {
  .path = "show isis database",
  .short_help = "Show the IS-IS link state database",
  .args = CLI_ARGS (CLI_ENUM ("level", CLI_F_OPTIONAL, { "level-1", 0, 0 }, { "level-2", 0, 1 }),
		    CLI_FLAG ("detail", .help = "the TLVs of the LSPs")),
  .handler = show_isis_database_command_fn,
  .is_structured = 1,
};

static const cli_column_t isis_route_columns[] = {
  { "vrf", "VRF" },	  { "prefix", "Prefix" },      { "level", "Level" },
  { "metric", "Metric" }, { "nexthops", "Next Hops" }, {},
};

static clib_error_t *
show_isis_route_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  isis_main_t *im = &isis_main;
  vnet_main_t *vnm = vnet_get_main ();
  isis_instance_t *inst;
  isis_show_t show;

  isis_show_init (&show, ctx, isis_route_columns);

  pool_foreach (inst, im->instances)
    {
      isis_route_t *r;

      vec_foreach (r, inst->routes)
	{
	  u8 *s = 0;

	  if (r->connected)
	    s = format (s, "connected");

	  for (u32 i = 0; i < vec_len (r->nexthops); i++)
	    s =
	      format (s, "%s%U %U", i ? ", " : "", format_ip46_address, &r->nexthops[i].addr,
		      IP46_TYPE_ANY, format_vnet_sw_if_index_name, vnm, r->nexthops[i].sw_if_index);

	  isis_show_row (&show);
	  isis_show_num (&show, "vrf", inst->table_id);
	  isis_show_str (&show, "prefix", "%U", format_isis_prefix, &r->prefix);
	  isis_show_num (&show, "level", r->level);
	  isis_show_num (&show, "metric", r->metric);
	  isis_show_str (&show, "nexthops", "%v", s);
	  isis_show_row_end (&show);
	  vec_free (s);
	}
    }

  return isis_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_isis_route_command, static) = {
  .path = "show isis route",
  .short_help = "Show the routes IS-IS calculated, the connected ones are not installed",
  .handler = show_isis_route_command_fn,
  .is_structured = 1,
};
