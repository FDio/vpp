/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/interface/cli_types.h>
#include <vnet/ip/cli_types.h>
#include <vppinfra/format_table.h>
#include <ospf/ospf.h>

static u8 *
parse_ospf_area_id (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  unformat_input_t in;
  ip4_address_t addr;
  u32 id;
  u8 *err = 0;

  unformat_init_vector (&in, vec_dup (tok));

  if (unformat (&in, "%U", unformat_ip4_address, &addr) &&
      unformat_check_input (&in) == UNFORMAT_END_OF_INPUT)
    v->index = clib_net_to_host_u32 (addr.as_u32);
  else
    {
      unformat_free (&in);
      unformat_init_vector (&in, vec_dup (tok));

      if (unformat (&in, "%u", &id) && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT)
	v->index = id;
      else
	err = format (0, "'%v' is not an area id, expected a number or a.b.c.d", tok);
    }

  unformat_free (&in);
  return err;
}

CLIB_CLI_TYPE (cli_type_ospf_area_id, static) = {
  .name = "ospf-area-id",
  .help = "OSPF area id, a number or a.b.c.d",
  .parse = parse_ospf_area_id,
};

static u8 *
parse_ospf_ip4_address (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  unformat_input_t in;
  ip4_address_t addr;
  u8 *err = 0;

  unformat_init_vector (&in, vec_dup (tok));

  if (unformat (&in, "%U", unformat_ip4_address, &addr) &&
      unformat_check_input (&in) == UNFORMAT_END_OF_INPUT)
    v->index = addr.as_u32;
  else
    err = format (0, "'%v' is not an IPv4 address", tok);

  unformat_free (&in);
  return err;
}

/* value->index is the address in network byte order */
CLIB_CLI_TYPE (cli_type_ospf_ip4_address, static) = {
  .name = "ospf-ipv4-address",
  .help = "IPv4 address, a.b.c.d",
  .parse = parse_ospf_ip4_address,
};

/* virtual links are configured on their transit area */
static const cli_choice_t ospf_network_choices[] = {
  { "broadcast", 0, OSPF_IF_TYPE_BROADCAST },
  { "point-to-point", 0, OSPF_IF_TYPE_P2P },
  { "non-broadcast", 0, OSPF_IF_TYPE_NBMA },
  { "point-to-multipoint", 0, OSPF_IF_TYPE_P2MP },
  {},
};

static u32
ospf_cli_table_id (cli_ctx_t *ctx)
{
  return cli_u64 (ctx, "vrf", 0);
}

static clib_error_t *
set_ospf_router_id_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip4_address_t router_id = { .as_u32 = cli_index (ctx, "router-id") };

  return ospf_instance_add (ospf_cli_table_id (ctx), router_id);
}

VLIB_CLI_COMMAND (set_ospf_router_id_command, static) = {
  .path = "set ospf router-id",
  .short_help = "Enable OSPF in a VRF with the given router-id, or change the router-id",
  .args = CLI_ARGS (CLI_VALUE ("router-id", cli_type_ospf_ip4_address),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = set_ospf_router_id_command_fn,
};

static clib_error_t *
delete_ospf_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return ospf_instance_del (ospf_cli_table_id (ctx));
}

VLIB_CLI_COMMAND (delete_ospf_command, static) = {
  .path = "delete ospf",
  .short_help = "Disable OSPF in a VRF",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = delete_ospf_command_fn,
};

static clib_error_t *
set_ospf_interface_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *network = cli_get (ctx, "network");
  ospf_if_config_t cfg = {
    .area_id = cli_index (ctx, "area"),
    .passive = cli_flag (ctx, "passive"),
    .cost = cli_u64 (ctx, "cost", 0),
    .priority = cli_u64 (ctx, "priority", 0),
    .hello_interval = cli_u64 (ctx, "hello-interval", 0),
    .dead_interval = cli_u64 (ctx, "dead-interval", 0),
    .rxmt_interval = cli_u64 (ctx, "retransmit-interval", 0),
    .transmit_delay = cli_u64 (ctx, "transmit-delay", 0),
    .poll_interval = cli_u64 (ctx, "poll-interval", 0),
  };

  if (network)
    {
      cfg.type = network->index;
      cfg.type_set = 1;
    }

  if (cli_get (ctx, "dead-interval")->is_default)
    cfg.dead_interval = 4 * cfg.hello_interval;

  return ospf_if_enable (cli_index (ctx, "interface"), &cfg);
}

VLIB_CLI_COMMAND (set_ospf_interface_command, static) = {
  .path = "set ospf interface",
  .short_help = "Enable OSPF on an interface, or change its parameters",
  .args = CLI_ARGS (
    CLI_VALUE ("interface", cli_type_sw_interface), CLI_KEYWORD ("area", cli_type_ospf_area_id),
    CLI_OPT_KEYWORD ("network", cli_type_enum, .choices = ospf_network_choices,
		     .help = "network type, the default follows the interface"),
    CLI_OPT_KEYWORD ("cost", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_COST)),
    CLI_OPT_KEYWORD ("priority", cli_type_u32, .max = 255,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_PRIORITY),
		     .help = "priority in the DR election, 0 never becomes DR"),
    CLI_OPT_KEYWORD ("hello-interval", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_HELLO_INTERVAL), .help = "seconds"),
    CLI_OPT_KEYWORD ("dead-interval", cli_type_u32, .min = 2, .max = 65535,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_DEAD_INTERVAL),
		     .help = "seconds, 4 times the hello-interval if not given"),
    CLI_OPT_KEYWORD ("retransmit-interval", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_RXMT_INTERVAL), .help = "seconds"),
    CLI_OPT_KEYWORD ("transmit-delay", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_TRANSMIT_DELAY), .help = "seconds"),
    CLI_OPT_KEYWORD ("poll-interval", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_POLL_INTERVAL),
		     .help = "seconds, hellos to the neighbors of an NBMA network which are down"),
    CLI_FLAG ("passive", .help = "advertise the network, but send and accept no packets")),
  .handler = set_ospf_interface_command_fn,
};

static clib_error_t *
delete_ospf_interface_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return ospf_if_disable (cli_index (ctx, "interface"));
}

VLIB_CLI_COMMAND (delete_ospf_interface_command, static) = {
  .path = "delete ospf interface",
  .short_help = "Disable OSPF on an interface",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface)),
  .handler = delete_ospf_interface_command_fn,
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
} ospf_show_t;

static void
ospf_show_init (ospf_show_t *s, cli_ctx_t *ctx, const cli_column_t *cols)
{
  *s = (ospf_show_t) {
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
ospf_show_row (ospf_show_t *s)
{
  s->row++;
  if (s->structured)
    clib_json_add_object (&s->j, 0);
}

static void
ospf_show_row_end (ospf_show_t *s)
{
  if (s->structured)
    clib_json_parent (&s->j);
}

static int
ospf_show_col (ospf_show_t *s, char *key)
{
  int c = 0;

  while (strcmp (s->cols[c].key, key))
    c++;
  return c;
}

static void
ospf_show_str (ospf_show_t *s, char *key, char *fmt, ...)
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
      c = ospf_show_col (s, key);
      table_format_cell (&s->t, s->row, c, "%v", v);
      table_set_cell_align (&s->t, s->row, c, TTAA_LEFT);
    }

  vec_free (v);
}

/* numbers are aligned to the right, so is the heading of their column */
static void
ospf_show_num (ospf_show_t *s, char *key, u64 n)
{
  int c;

  if (s->structured)
    {
      clib_json_add_number (&s->j, key, n);
      return;
    }

  c = ospf_show_col (s, key);
  table_format_cell (&s->t, s->row, c, "%lu", n);
  table_set_cell_align (&s->t, s->row, c, TTAA_RIGHT);
  table_set_cell_align (&s->t, -1, c, TTAA_RIGHT);
}

static void
ospf_show_styled_text (vlib_main_t *vm, styled_text_t *st)
{
  if (vec_len (st->string))
    vlib_cli_output (vm, "%U", format_styled_text, st);
  styled_text_free (st);
}

static clib_error_t *
ospf_show_emit (vlib_main_t *vm, ospf_show_t *s)
{
  styled_text_t st = { .output = s->ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN };

  if (s->structured)
    {
      clib_json_parent (&s->j);
      return cli_emit_table (s->ctx, &s->j, s->cols);
    }

  styled_text_add (&st, "%T", format_styled_table, &s->t);
  table_free (&s->t);
  ospf_show_styled_text (vm, &st);
  return 0;
}

static const cli_column_t ospf_instance_columns[] = {
  { "vrf", "VRF" },
  { "router_id", "Router ID" },
  { "areas", "Areas" },
  { "interfaces", "Interfaces" },
  { "neighbors", "Neighbors" },
  { "adjacencies", "Full" },
  { "border", "Border" },
  { "gr_helper", "GR Helper" },
  {},
};

static clib_error_t *
show_ospf_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  static char *border[] = { "-", "abr", "asbr", "abr asbr" };
  ospf_main_t *om = &ospf_main;
  ospf_instance_t *inst;
  ospf_show_t show;

  ospf_show_init (&show, ctx, ospf_instance_columns);

  pool_foreach (inst, om->instances)
    {
      u32 index = inst - om->instances, n_ifs = 0, n_nbrs = 0, n_full = 0;
      ospf_if_t *oif;
      ospf_nbr_t *nbr;

      pool_foreach (oif, om->interfaces)
	n_ifs += oif->instance_index == index;

      pool_foreach (nbr, om->neighbors)
	if (ospf_nbr_if (nbr)->instance_index == index)
	  {
	    n_nbrs++;
	    n_full += nbr->state == OSPF_NSM_FULL;
	  }

      ospf_show_row (&show);
      ospf_show_num (&show, "vrf", inst->table_id);
      ospf_show_str (&show, "router_id", "%U", format_ip4_address, &inst->router_id);
      ospf_show_num (&show, "areas", vec_len (inst->area_indices));
      ospf_show_num (&show, "interfaces", n_ifs);
      ospf_show_num (&show, "neighbors", n_nbrs);
      ospf_show_num (&show, "adjacencies", n_full);
      ospf_show_str (&show, "border", "%s", border[inst->is_abr + 2 * inst->is_asbr]);

      if (inst->gr_helper.disabled)
	ospf_show_str (&show, "gr_helper", "disabled");
      else
	ospf_show_str (&show, "gr_helper", "%s%s",
		       inst->gr_helper.no_strict_lsa_checking ? "no-strict-lsa-checking" : "strict",
		       inst->gr_helper.planned_only ? " planned-only" : "");

      ospf_show_row_end (&show);
    }

  return ospf_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_ospf_command, static) = {
  .path = "show ospf",
  .short_help = "Show the OSPF instances",
  .handler = show_ospf_command_fn,
  .is_structured = 1,
};

static const cli_column_t ospf_if_columns[] = {
  { "interface", "Interface" },
  { "vrf", "VRF" },
  { "area", "Area" },
  { "network", "Network" },
  { "state", "State" },
  { "address", "Address" },
  { "cost", "Cost" },
  { "priority", "Pri" },
  { "dr", "DR" },
  { "bdr", "BDR" },
  { "neighbors", "Nbrs" },
  { "hello", "Hello" },
  { "dead", "Dead" },
  { "auth", "Auth" },
  {},
};

static clib_error_t *
show_ospf_interface_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_main_t *om = &ospf_main;
  u32 sw_if_index = cli_index (ctx, "interface");
  ospf_show_t show;
  ospf_if_t *oif;

  ospf_show_init (&show, ctx, ospf_if_columns);

  pool_foreach (oif, om->interfaces)
    {
      if (sw_if_index != ~0 && oif->sw_if_index != sw_if_index)
	continue;

      ospf_show_row (&show);
      ospf_show_str (&show, "interface", "%U", format_ospf_if_name, oif);
      ospf_show_num (&show, "vrf", ospf_if_instance (oif)->table_id);
      ospf_show_str (&show, "area", "%U", format_ospf_area_id, ospf_if_area (oif)->area_id);
      ospf_show_str (&show, "network", "%U", format_ospf_if_type, oif->type);

      if (oif->passive)
	ospf_show_str (&show, "state", "passive");
      else
	ospf_show_str (&show, "state", "%U", format_ospf_ism_state, oif->state);

      if (oif->state == OSPF_ISM_DOWN)
	ospf_show_str (&show, "address", "-");
      else if (oif->type == OSPF_IF_TYPE_VIRTUAL)
	ospf_show_str (&show, "address", "%U", format_ip4_address, &oif->addr);
      else
	ospf_show_str (&show, "address", "%U/%u", format_ip4_address, &oif->addr, oif->plen);

      ospf_show_num (&show, "cost", oif->cost);
      ospf_show_num (&show, "priority", oif->priority);
      ospf_show_str (&show, "dr", "%U", format_ip4_address, &oif->dr);
      ospf_show_str (&show, "bdr", "%U", format_ip4_address, &oif->bdr);
      ospf_show_num (&show, "neighbors", vec_len (oif->nbr_indices));
      ospf_show_num (&show, "hello", oif->hello_interval);
      ospf_show_num (&show, "dead", oif->dead_interval);
      ospf_show_str (&show, "auth", "%U", format_ospf_auth, &oif->auth);
      ospf_show_row_end (&show);
    }

  return ospf_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_ospf_interface_command, static) = {
  .path = "show ospf interface",
  .short_help = "Show the OSPF interfaces",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface, .flags = CLI_F_OPTIONAL)),
  .handler = show_ospf_interface_command_fn,
  .is_structured = 1,
};

static const cli_column_t ospf_nbr_columns[] = {
  { "interface", "Interface" },
  { "router_id", "Router ID" },
  { "address", "Address" },
  { "priority", "Pri" },
  { "state", "State" },
  { "dr", "DR" },
  { "bdr", "BDR" },
  { "dead", "Dead" },
  { "uptime", "Uptime" },
  { "restart", "Restart" },
  {},
};

static clib_error_t *
show_ospf_neighbor_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_main_t *om = &ospf_main;
  f64 now = vlib_time_now (vm);
  ospf_show_t show;
  ospf_nbr_t *nbr;

  ospf_show_init (&show, ctx, ospf_nbr_columns);

  pool_foreach (nbr, om->neighbors)
    {
      ospf_if_t *oif = ospf_nbr_if (nbr);
      f64 dead = oif->dead_interval - (now - nbr->last_hello_time);

      ospf_show_row (&show);
      ospf_show_str (&show, "interface", "%U", format_ospf_if_name, oif);
      ospf_show_str (&show, "router_id", "%U", format_ip4_address, &nbr->router_id);
      ospf_show_str (&show, "address", "%U", format_ip4_address, &nbr->addr);
      ospf_show_num (&show, "priority", nbr->priority);
      ospf_show_str (&show, "state", "%U", format_ospf_nsm_state, nbr->state);
      ospf_show_str (&show, "dr", "%U", format_ip4_address, &nbr->dr);
      ospf_show_str (&show, "bdr", "%U", format_ip4_address, &nbr->bdr);
      ospf_show_num (&show, "dead", clib_max (dead, 0));
      ospf_show_num (&show, "uptime", now - nbr->state_change_time);

      if (nbr->gr_helper)
	ospf_show_str (&show, "restart", "%U", format_ospf_grace_reason, nbr->gr_reason);
      else
	ospf_show_str (&show, "restart", "-");

      ospf_show_row_end (&show);
    }

  return ospf_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_ospf_neighbor_command, static) = {
  .path = "show ospf neighbor",
  .short_help = "Show the OSPF neighbors, dead is the number of seconds until the neighbor is "
		"declared down, uptime the time since the last change of the state, restart the "
		"reason of the graceful restart of a neighbor which is helped",
  .handler = show_ospf_neighbor_command_fn,
  .is_structured = 1,
};

static const cli_column_t ospf_lsa_columns[] = {
  { "vrf", "VRF" },
  { "area", "Area" },
  { "type", "Type" },
  { "ls_id", "Link State ID" },
  { "adv_router", "Adv Router" },
  { "age", "Age" },
  { "seq", "Seq" },
  { "checksum", "Checksum" },
  { "length", "Length" },
  {},
};

static int
ospf_cli_lsa_selected (cli_ctx_t *ctx, ospf_lsa_t *lsa)
{
  u32 type = cli_index (ctx, "type");
  cli_value_t *v = cli_get (ctx, "area");

  if (type != ~0 && ospf_lsa_hdr (lsa)->type != type)
    return 0;

  if (v && (lsa->area_index == ~0 || ospf_area_get (lsa->area_index)->area_id != v->index))
    return 0;

  return 1;
}

static clib_error_t *
show_ospf_database_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_main_t *om = &ospf_main;
  f64 now = vlib_time_now (vm);
  ospf_show_t show;
  ospf_lsa_t *lsa;

  if (cli_flag (ctx, "detail") && cli_is_structured (ctx) == 0)
    {
      styled_text_t st = { .output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN };

      pool_foreach (lsa, om->lsas)
	{
	  ospf_lsa_header_t h;
	  u8 *data;

	  if (ospf_cli_lsa_selected (ctx, lsa) == 0)
	    continue;

	  /* the LSA with its current age */
	  data = vec_dup (lsa->data);
	  ospf_lsa_header_copy (lsa, &h, now);
	  *(ospf_lsa_header_t *) data = h;
	  styled_text_add (&st, "%T", format_styled_ospf_lsa, data);
	  vec_free (data);
	}

      ospf_show_styled_text (vm, &st);
      return 0;
    }

  ospf_show_init (&show, ctx, ospf_lsa_columns);

  pool_foreach (lsa, om->lsas)
    {
      ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);

      if (ospf_cli_lsa_selected (ctx, lsa) == 0)
	continue;

      ospf_show_row (&show);
      ospf_show_num (&show, "vrf", ospf_instance_get (lsa->instance_index)->table_id);

      if (lsa->area_index == ~0)
	ospf_show_str (&show, "area", "-");
      else
	ospf_show_str (&show, "area", "%U", format_ospf_area_id,
		       ospf_area_get (lsa->area_index)->area_id);

      ospf_show_str (&show, "type", "%U", format_ospf_lsa_type, h->type);
      ospf_show_str (&show, "ls_id", "%U", format_ip4_address, &h->ls_id);
      ospf_show_str (&show, "adv_router", "%U", format_ip4_address, &h->adv_router);
      ospf_show_num (&show, "age", ospf_lsa_age (lsa, now));
      ospf_show_str (&show, "seq", "0x%08x", clib_net_to_host_u32 (h->seq));
      ospf_show_str (&show, "checksum", "0x%04x", clib_net_to_host_u16 (h->checksum));
      ospf_show_num (&show, "length", clib_net_to_host_u16 (h->length));
      ospf_show_row_end (&show);
    }

  return ospf_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_ospf_database_command, static) = {
  .path = "show ospf database",
  .short_help = "Show the OSPF link state database",
  .args = CLI_ARGS (
    CLI_ENUM ("type", CLI_F_OPTIONAL, { "router", 0, OSPF_LSA_ROUTER },
	      { "network", 0, OSPF_LSA_NETWORK }, { "summary", 0, OSPF_LSA_SUMMARY },
	      { "asbr-summary", 0, OSPF_LSA_ASBR_SUMMARY }, { "external", 0, OSPF_LSA_EXTERNAL },
	      { "nssa-external", 0, OSPF_LSA_NSSA }, { "opaque-link", 0, OSPF_LSA_OPAQUE_LINK },
	      { "opaque-area", 0, OSPF_LSA_OPAQUE_AREA }, { "opaque-as", 0, OSPF_LSA_OPAQUE_AS }),
    CLI_OPT_KEYWORD ("area", cli_type_ospf_area_id),
    CLI_FLAG ("detail", .help = "the contents of the LSAs")),
  .handler = show_ospf_database_command_fn,
  .is_structured = 1,
};

static const cli_column_t ospf_route_columns[] = {
  { "vrf", "VRF" },
  { "prefix", "Prefix" },
  { "type", "Type" },
  { "cost", "Cost" },
  { "area", "Area" },
  { "nexthops", "Next Hops" },
  {},
};

static clib_error_t *
show_ospf_route_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_main_t *om = &ospf_main;
  vnet_main_t *vnm = vnet_get_main ();
  ospf_show_t show;
  ospf_instance_t *inst;

  ospf_show_init (&show, ctx, ospf_route_columns);

  pool_foreach (inst, om->instances)
    {
      ospf_route_t *r;

      vec_foreach (r, inst->routes)
	{
	  u8 *s = 0;

	  if (r->connected)
	    s = format (s, "connected");

	  for (u32 i = 0; i < vec_len (r->nexthops); i++)
	    s = format (s, "%s%U %U", i ? ", " : "", format_ip4_address, &r->nexthops[i].addr,
			format_vnet_sw_if_index_name, vnm, r->nexthops[i].sw_if_index);

	  ospf_show_row (&show);
	  ospf_show_num (&show, "vrf", inst->table_id);
	  ospf_show_str (&show, "prefix", "%U/%u", format_ip4_address, &r->prefix, r->plen);
	  ospf_show_str (&show, "type", "%U", format_ospf_path_type, r->path_type);
	  ospf_show_num (&show, "cost", r->cost);

	  /* the routes to networks outside of the AS are in no area */
	  if (r->path_type > OSPF_PATH_INTER_AREA)
	    ospf_show_str (&show, "area", "-");
	  else
	    ospf_show_str (&show, "area", "%U", format_ospf_area_id, r->area_id);

	  ospf_show_str (&show, "nexthops", "%v", s);
	  ospf_show_row_end (&show);
	  vec_free (s);
	}
    }

  return ospf_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_ospf_route_command, static) = {
  .path = "show ospf route",
  .short_help = "Show the routes OSPF calculated, the connected ones are not installed",
  .handler = show_ospf_route_command_fn,
  .is_structured = 1,
};

static clib_error_t *
ospf_area_command (cli_ctx_t *ctx, int is_add)
{
  u32 table_id = ospf_cli_table_id (ctx), area_id = cli_index (ctx, "area");
  cli_value_t *range = cli_get (ctx, "range"), *vlink = cli_get (ctx, "virtual-link");
  int stub = cli_flag (ctx, "stub"), nssa = cli_flag (ctx, "nssa");
  ip4_address_t prefix;

  if (stub + nssa + (range != 0) + (vlink != 0) != 1)
    return clib_error_return (0, "one of stub, nssa, range or virtual-link is expected");

  if (vlink)
    {
      ip4_address_t peer = { .as_u32 = vlink->index };
      ospf_if_config_t cfg = {
	.hello_interval = cli_u64 (ctx, "hello-interval", OSPF_DEFAULT_HELLO_INTERVAL),
	.dead_interval = cli_u64 (ctx, "dead-interval", 0),
	.rxmt_interval = cli_u64 (ctx, "retransmit-interval", OSPF_DEFAULT_RXMT_INTERVAL),
	.transmit_delay = cli_u64 (ctx, "transmit-delay", OSPF_DEFAULT_TRANSMIT_DELAY),
      };

      if (cfg.dead_interval == 0)
	cfg.dead_interval = 4 * cfg.hello_interval;
      return ospf_vlink_add_del (table_id, area_id, peer, is_add, &cfg);
    }

  if (stub)
    return ospf_area_stub_set (table_id, area_id, is_add, cli_flag (ctx, "no-summary"),
			       cli_u64 (ctx, "default-cost", OSPF_DEFAULT_STUB_COST));

  if (nssa)
    {
      ospf_nssa_config_t cfg = {
	.no_summary = cli_flag (ctx, "no-summary"),
	.default_originate = cli_flag (ctx, "default-originate"),
	.translate = cli_get (ctx, "translate") ? cli_index (ctx, "translate") : 0,
	.default_cost = cli_u64 (ctx, "default-cost", OSPF_DEFAULT_STUB_COST),
      };

      return ospf_area_nssa_set (table_id, area_id, is_add, &cfg);
    }

  if (range->prefix.is_ip6)
    return clib_error_return (0, "the range has to be an IPv4 prefix");

  clib_memcpy (&prefix, range->prefix.addr, sizeof (prefix));
  return ospf_area_range_add_del (table_id, area_id, prefix, range->prefix.len, is_add,
				  cli_flag (ctx, "not-advertise"), cli_u64 (ctx, "cost", 0));
}

static const cli_choice_t ospf_nssa_translate_choices[] = {
#define _(f, s) { s, 0, OSPF_NSSA_TRANSLATE_##f },
  foreach_ospf_nssa_translate
#undef _
  {},
};

static clib_error_t *
set_ospf_area_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return ospf_area_command (ctx, 1);
}

VLIB_CLI_COMMAND (set_ospf_area_command, static) = {
  .path = "set ospf area",
  .short_help = "Make an area a stub area or an NSSA (RFC 3101), add an address range to it, "
		"or a virtual link through it",
  .args = CLI_ARGS (
    CLI_VALUE ("area", cli_type_ospf_area_id),
    CLI_OPT_KEYWORD ("virtual-link", cli_type_ospf_ip4_address,
		     .help = "router-id of the area border router at the other end"),
    CLI_OPT_KEYWORD ("hello-interval", cli_type_u32, .min = 1, .max = 65535,
		     .help = "seconds, of the virtual link"),
    CLI_OPT_KEYWORD ("dead-interval", cli_type_u32, .min = 2, .max = 65535,
		     .help = "seconds, of the virtual link, 4 times the hello-interval if not "
			     "given"),
    CLI_OPT_KEYWORD ("retransmit-interval", cli_type_u32, .min = 1, .max = 65535,
		     .help = "seconds, of the virtual link"),
    CLI_OPT_KEYWORD ("transmit-delay", cli_type_u32, .min = 1, .max = 65535,
		     .help = "seconds, of the virtual link"),
    CLI_FLAG ("stub", .help = "no AS-external-LSAs in the area, area border routers advertise "
			      "a default route into it"),
    CLI_FLAG ("nssa", .help = "a stub area which has AS boundary routers, their routes go to the "
			      "rest of the AS through an area border router"),
    CLI_FLAG ("no-summary", .help = "only the default route from the area border routers"),
    CLI_FLAG ("default-originate",
	      .help = "an area border router advertises a default route into the NSSA"),
    CLI_OPT_KEYWORD ("translate", cli_type_enum, .choices = ospf_nssa_translate_choices,
		     .def = "candidate",
		     .help = "how an area border router describes the routes of the NSSA to the "
			     "rest of the AS, candidate: if it is elected"),
    CLI_OPT_KEYWORD ("default-cost", cli_type_u32, .min = 1, .max = OSPF_LS_INFINITY - 1,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_STUB_COST),
		     .help = "cost of the default route an area border router advertises"),
    CLI_OPT_KEYWORD ("range", cli_type_ip_prefix,
		     .help = "networks of the area in it go to other areas as one"),
    CLI_FLAG ("not-advertise", .help = "the networks of the range go nowhere"),
    CLI_OPT_KEYWORD ("cost", cli_type_u32, .max = OSPF_LS_INFINITY - 1,
		     .help = "cost of the range, the largest one of its networks if not given"),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = set_ospf_area_command_fn,
};

static clib_error_t *
delete_ospf_area_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return ospf_area_command (ctx, 0);
}

VLIB_CLI_COMMAND (delete_ospf_area_command, static) = {
  .path = "delete ospf area",
  .short_help = "Make a stub area or an NSSA a normal one, remove an address range or a virtual "
		"link",
  .args = CLI_ARGS (CLI_VALUE ("area", cli_type_ospf_area_id), CLI_FLAG ("stub"), CLI_FLAG ("nssa"),
		    CLI_OPT_KEYWORD ("range", cli_type_ip_prefix),
		    CLI_OPT_KEYWORD ("virtual-link", cli_type_ospf_ip4_address),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = delete_ospf_area_command_fn,
};

static clib_error_t *
set_ospf_neighbor_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip4_address_t addr = { .as_u32 = cli_index (ctx, "address") };

  return ospf_nbma_nbr_add_del (ospf_cli_table_id (ctx), addr,
				cli_u64 (ctx, "priority", OSPF_DEFAULT_PRIORITY), 1);
}

VLIB_CLI_COMMAND (set_ospf_neighbor_command, static) = {
  .path = "set ospf neighbor",
  .short_help = "Add a neighbor of an NBMA network, the interface is the one on its network",
  .args = CLI_ARGS (CLI_VALUE ("address", cli_type_ospf_ip4_address),
		    CLI_OPT_KEYWORD ("priority", cli_type_u32, .max = 255,
				     .def = CLIB_STRINGIFY (OSPF_DEFAULT_PRIORITY),
				     .help = "0 if it can not become DR, it is polled then only "
					     "by the DR and BDR"),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = set_ospf_neighbor_command_fn,
};

static clib_error_t *
delete_ospf_neighbor_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip4_address_t addr = { .as_u32 = cli_index (ctx, "address") };

  return ospf_nbma_nbr_add_del (ospf_cli_table_id (ctx), addr, 0, 0);
}

VLIB_CLI_COMMAND (delete_ospf_neighbor_command, static) = {
  .path = "delete ospf neighbor",
  .short_help = "Remove a neighbor of an NBMA network",
  .args = CLI_ARGS (CLI_VALUE ("address", cli_type_ospf_ip4_address),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = delete_ospf_neighbor_command_fn,
};

static const cli_choice_t ospf_auth_alg_choices[] = {
#define _(f, n, t) { n, 0, OSPF_AUTH_ALG_##f },
  foreach_ospf_auth_alg
#undef _
  {},
};

/* an interface, or a virtual link given by its transit area and the
 * router-id of the other end */
static clib_error_t *
ospf_cli_auth_if (cli_ctx_t *ctx, ospf_if_t **oifp)
{
  u32 sw_if_index = cli_index (ctx, "interface"), table_id = ospf_cli_table_id (ctx);
  cli_value_t *vlink = cli_get (ctx, "virtual-link"), *area = cli_get (ctx, "area");
  ospf_instance_t *inst;
  ip4_address_t peer;

  if ((sw_if_index != ~0) == (vlink != 0))
    return clib_error_return (0, "one of interface or virtual-link is expected");

  if (sw_if_index != ~0)
    {
      *oifp = ospf_if_get_by_sw_if_index (sw_if_index);
      if (*oifp == 0)
	return clib_error_return (0, "ospf is not enabled on the interface");
      return 0;
    }

  inst = ospf_instance_get_by_table_id (table_id);
  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);
  if (area == 0)
    return clib_error_return (0, "the transit area of the virtual link is expected");

  peer.as_u32 = vlink->index;

  *oifp = ospf_vlink_find (inst - ospf_main.instances, area->index, peer);
  if (*oifp == 0)
    return clib_error_return (0, "no virtual link to %U through area %U", format_ip4_address, &peer,
			      format_ospf_area_id, area->index);

  return 0;
}

static clib_error_t *
set_ospf_authentication_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *password = cli_get (ctx, "password"), *key = cli_get (ctx, "key");
  clib_error_t *err;
  ospf_if_t *oif;

  err = ospf_cli_auth_if (ctx, &oif);
  if (err)
    return err;

  if ((password != 0) == (key != 0))
    return clib_error_return (0, "one of password or key is expected");

  if (password)
    return ospf_auth_password_set (oif, password->str);

  if (cli_get (ctx, "key-id") == 0)
    return clib_error_return (0, "key-id is expected with key");

  /* coverity[overrun-call] - the algorithm has a default */
  return ospf_auth_key_add (oif, cli_u64 (ctx, "key-id", 0), cli_index (ctx, "algorithm"),
			    key->str);
}

VLIB_CLI_COMMAND (set_ospf_authentication_command, static) = {
  .path = "set ospf authentication",
  .short_help = "Authenticate the packets of an interface or a virtual link, with a simple "
		"password or HMAC-SHA keys (RFC 5709), a new key signs the packets from then on",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("interface", cli_type_sw_interface),
    CLI_OPT_KEYWORD ("virtual-link", cli_type_ospf_ip4_address,
		     .help = "router-id of the other end of a virtual link"),
    CLI_OPT_KEYWORD ("area", cli_type_ospf_area_id, .help = "transit area of the virtual link"),
    CLI_OPT_KEYWORD ("password", cli_type_string,
		     .help = "simple password of up to 8 characters, sent in clear text"),
    CLI_OPT_KEYWORD ("key-id", cli_type_u32, .max = 255),
    CLI_OPT_KEYWORD ("algorithm", cli_type_enum, .choices = ospf_auth_alg_choices,
		     .def = "hmac-sha-256"),
    CLI_OPT_KEYWORD ("key", cli_type_string),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = set_ospf_authentication_command_fn,
};

static clib_error_t *
delete_ospf_authentication_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  clib_error_t *err;
  ospf_if_t *oif;

  err = ospf_cli_auth_if (ctx, &oif);
  if (err)
    return err;

  if (cli_get (ctx, "key-id"))
    return ospf_auth_key_del (oif, cli_u64 (ctx, "key-id", 0));

  ospf_auth_clear (oif);
  return 0;
}

VLIB_CLI_COMMAND (delete_ospf_authentication_command, static) = {
  .path = "delete ospf authentication",
  .short_help = "Remove a key of an interface or a virtual link, or all of its authentication",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("interface", cli_type_sw_interface),
		    CLI_OPT_KEYWORD ("virtual-link", cli_type_ospf_ip4_address),
		    CLI_OPT_KEYWORD ("area", cli_type_ospf_area_id),
		    CLI_OPT_KEYWORD ("key-id", cli_type_u32, .max = 255),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = delete_ospf_authentication_command_fn,
};

static const cli_column_t ospf_area_columns[] = {
  { "vrf", "VRF" },
  { "area", "Area" },
  { "type", "Type" },
  { "interfaces", "Interfaces" },
  { "lsas", "LSAs" },
  { "ranges", "Ranges" },
  {},
};

static clib_error_t *
show_ospf_area_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_main_t *om = &ospf_main;
  ospf_show_t show;
  ospf_area_t *area;

  ospf_show_init (&show, ctx, ospf_area_columns);

  pool_foreach (area, om->areas)
    {
      ospf_area_range_t *r;
      u8 *s = 0;

      vec_foreach (r, area->ranges)
	{
	  s = format (s, "%s%U/%u", s ? ", " : "", format_ip4_address, &r->prefix, r->plen);

	  if (r->not_advertise)
	    s = format (s, " not-advertise");
	  else if (r->cost)
	    s = format (s, " cost %u", r->cost);

	  if (r->active)
	    s = format (s, " active");
	}

      ospf_show_row (&show);
      ospf_show_num (&show, "vrf", ospf_instance_get (area->instance_index)->table_id);
      ospf_show_str (&show, "area", "%U", format_ospf_area_id, area->area_id);

      if (area->stub)
	ospf_show_str (&show, "type", "stub%s default-cost %u",
		       area->no_summary ? " no-summary" : "", area->default_cost);
      else if (area->nssa)
	ospf_show_str (&show, "type", "nssa%s%s default-cost %u translate %U%s",
		       area->no_summary ? " no-summary" : "",
		       area->nssa_default_originate ? " default-originate" : "", area->default_cost,
		       format_ospf_nssa_translate, area->nssa_translate,
		       area->nssa_translating ? " translating" : "");
      else
	ospf_show_str (&show, "type", "normal");

      ospf_show_num (&show, "interfaces", vec_len (area->if_indices));
      ospf_show_num (&show, "lsas", vec_len (area->lsa_indices));
      ospf_show_str (&show, "ranges", "%v", s);
      ospf_show_row_end (&show);
      vec_free (s);
    }

  return ospf_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_ospf_area_command, static) = {
  .path = "show ospf area",
  .short_help = "Show the OSPF areas",
  .handler = show_ospf_area_command_fn,
  .is_structured = 1,
};

static const cli_choice_t ospf_redistribute_choices[] = {
#define _(f, s) { s, 0, OSPF_REDISTRIBUTE_##f },
  foreach_ospf_redistribute
#undef _
  {},
};

static clib_error_t *
set_ospf_redistribute_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_redistribute_config_t cfg = {
    .enabled = 1,
    .type2 = cli_u64 (ctx, "type", 2) == 2,
    .metric = cli_u64 (ctx, "metric", OSPF_DEFAULT_EXTERNAL_METRIC),
    .tag = cli_u64 (ctx, "tag", 0),
  };

  return ospf_redistribute_set (ospf_cli_table_id (ctx), cli_index (ctx, "source"), &cfg);
}

VLIB_CLI_COMMAND (set_ospf_redistribute_command, static) = {
  .path = "set ospf redistribute",
  .short_help = "Describe the routes of a source in the FIB in AS-external-LSAs, the FIB is "
		"walked periodically",
  .args = CLI_ARGS (
    CLI_VALUE ("source", cli_type_enum, .choices = ospf_redistribute_choices,
	       .help = "connected: networks of the interfaces OSPF does not run on, static: "
		       "routes from the API and the CLI"),
    CLI_OPT_KEYWORD ("metric", cli_type_u32, .max = OSPF_LS_INFINITY - 1,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_EXTERNAL_METRIC)),
    CLI_OPT_KEYWORD ("type", cli_type_u32, .min = 1, .max = 2, .def = "2",
		     .help = "1: the metric adds to the cost of the path to us, 2: it does not"),
    CLI_OPT_KEYWORD ("tag", cli_type_u32, .help = "for other AS boundary routers"),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = set_ospf_redistribute_command_fn,
};

static clib_error_t *
delete_ospf_redistribute_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_redistribute_config_t cfg = {};

  return ospf_redistribute_set (ospf_cli_table_id (ctx), cli_index (ctx, "source"), &cfg);
}

VLIB_CLI_COMMAND (delete_ospf_redistribute_command, static) = {
  .path = "delete ospf redistribute",
  .short_help = "Stop describing the routes of a source in the FIB",
  .args = CLI_ARGS (CLI_VALUE ("source", cli_type_enum, .choices = ospf_redistribute_choices),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = delete_ospf_redistribute_command_fn,
};

static clib_error_t *
ospf_external_command (cli_ctx_t *ctx, int is_add)
{
  cli_value_t *p = cli_get (ctx, "prefix");
  ospf_external_t e = {
    .plen = p->prefix.len,
    .type2 = cli_u64 (ctx, "type", 2) == 2,
    .metric = cli_u64 (ctx, "metric", OSPF_DEFAULT_EXTERNAL_METRIC),
    .tag = cli_u64 (ctx, "tag", 0),
  };

  if (p->prefix.is_ip6)
    return clib_error_return (0, "the network has to be an IPv4 prefix");

  clib_memcpy (&e.prefix, p->prefix.addr, sizeof (e.prefix));
  e.prefix.as_u32 &= ospf_plen_to_mask (e.plen);
  return ospf_external_add_del (ospf_cli_table_id (ctx), &e, is_add);
}

static clib_error_t *
set_ospf_external_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return ospf_external_command (ctx, 1);
}

VLIB_CLI_COMMAND (set_ospf_external_command, static) = {
  .path = "set ospf external",
  .short_help = "Describe a network outside of OSPF in an AS-external-LSA",
  .args = CLI_ARGS (
    CLI_VALUE ("prefix", cli_type_ip_prefix),
    CLI_OPT_KEYWORD ("metric", cli_type_u32, .max = OSPF_LS_INFINITY - 1,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_EXTERNAL_METRIC)),
    CLI_OPT_KEYWORD ("type", cli_type_u32, .min = 1, .max = 2, .def = "2",
		     .help = "1: the metric adds to the cost of the path to us, 2: it does not"),
    CLI_OPT_KEYWORD ("tag", cli_type_u32, .help = "for other AS boundary routers"),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = set_ospf_external_command_fn,
};

static clib_error_t *
delete_ospf_external_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return ospf_external_command (ctx, 0);
}

VLIB_CLI_COMMAND (delete_ospf_external_command, static) = {
  .path = "delete ospf external",
  .short_help = "Stop describing a network outside of OSPF",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = delete_ospf_external_command_fn,
};

static clib_error_t *
set_ospf_graceful_restart_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_gr_helper_config_t cfg = {
    .no_strict_lsa_checking = cli_flag (ctx, "no-strict-lsa-checking"),
    .planned_only = cli_flag (ctx, "planned-only"),
  };

  return ospf_gr_helper_set (ospf_cli_table_id (ctx), &cfg);
}

VLIB_CLI_COMMAND (set_ospf_graceful_restart_command, static) = {
  .path = "set ospf graceful-restart",
  .short_help = "Help restarting neighbors (RFC 3623), they stay fully adjacent until they are "
		"back, the help is enabled with strict LSA checking if not configured",
  .args = CLI_ARGS (
    CLI_FLAG ("no-strict-lsa-checking", .help = "the help goes on when the topology changes"),
    CLI_FLAG ("planned-only", .help = "only neighbors which give the reason of their restart"),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = set_ospf_graceful_restart_command_fn,
};

static clib_error_t *
delete_ospf_graceful_restart_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ospf_gr_helper_config_t cfg = { .disabled = 1 };

  return ospf_gr_helper_set (ospf_cli_table_id (ctx), &cfg);
}

VLIB_CLI_COMMAND (delete_ospf_graceful_restart_command, static) = {
  .path = "delete ospf graceful-restart",
  .short_help = "Stop helping restarting neighbors",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "IPv4 table id, 0 if not given")),
  .handler = delete_ospf_graceful_restart_command_fn,
};
