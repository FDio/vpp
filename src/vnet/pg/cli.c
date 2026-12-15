/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* pg_cli.c: packet generator cli */

#include <sys/stat.h>

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/pg/pg.h>
#include <vnet/interface/cli_types.h>
#include <vnet/ethernet/cli_types.h>

#include <strings.h>
#include <vppinfra/stack.h>
#include <vppinfra/pcap.h>


/* Root of all packet generator cli commands. */
VLIB_CLI_COMMAND (vlib_cli_pg_command, static) = {
  .path = "packet-generator",
  .short_help = "Packet generator commands",
};

void
pg_enable_disable (u32 stream_index, int is_enable)
{
  pg_main_t *pg = &pg_main;
  pg_stream_t *s;

  if (stream_index == ~0)
    {
      /* No stream specified: enable/disable all streams. */
        pool_foreach (s, pg->streams)  {
            pg_stream_enable_disable (pg, s, is_enable);
        }
    }
  else
    {
      /* enable/disable specified stream. */
      s = pool_elt_at_index (pg->streams, stream_index);
      pg_stream_enable_disable (pg, s, is_enable);
    }
}

clib_error_t *
pg_capture (pg_capture_args_t * a)
{
  pg_main_t *pg = &pg_main;
  pg_interface_t *pi;
  clib_error_t *error;

  if (a->is_enabled == 1)
    {
      struct stat sb;
      if (stat (a->pcap_file_name, &sb) != -1)
	return clib_error_return (0, "pcap file '%s' already exists.",
				  a->pcap_file_name);
    }

  pi = pool_elt_at_index (pg->interfaces, a->dev_instance);
  vec_free (pi->pcap_file_name);
  if ((pi->pcap_main.flags & PCAP_MAIN_INIT_DONE))
    vnet_error_report (pcap_close (&pi->pcap_main));
  pcap_buffer_free (&pi->pcap_main);
  clib_memset (&pi->pcap_main, 0, sizeof (pi->pcap_main));
  pi->pcap_main.file_descriptor = -1;

  if (a->is_enabled == 0)
    return 0;

  /* the packets of a frame, they are written after each one */
  error = pcap_buffer_alloc (
    &pi->pcap_main, VLIB_FRAME_SIZE * (sizeof (pcap_packet_header_t) + ETHERNET_MAX_PACKET_BYTES));
  if (error)
    return error;

  /* the caller keeps its own copy of the name */
  pi->pcap_file_name = (char *) format (0, "%s%c", a->pcap_file_name, 0);
  pi->pcap_main.file_name = (char *) pi->pcap_file_name;
  pi->pcap_main.n_packets_to_capture = a->count;
  pi->pcap_main.packet_type = PCAP_PACKET_TYPE_ethernet;

  return 0;
}

static u8 *
parse_pg_stream (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  uword *p = hash_get_mem (pg_main.stream_index_by_name, tok);

  if (!p)
    return format (0, "unknown stream '%v'", tok);

  v->index = p[0];
  return 0;
}

static void
complete_pg_stream (const cli_arg_t *a, u8 *prefix, cli_candidate_t **out)
{
  pg_stream_t *s;

  pool_foreach (s, pg_main.streams)
    {
      u8 *name = format (0, "%v%c", s->name, 0);

      if (cli_prefix_match ((char *) name, prefix))
	cli_candidate_add (out, (char *) name, 0);
      vec_free (name);
    }
}

CLIB_CLI_TYPE (cli_type_pg_stream, static) = {
  .name = "stream",
  .help = "name of a packet generator stream",
  .parse = parse_pg_stream,
  .complete = complete_pg_stream,
};

static clib_error_t *
enable_stream (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pg_enable_disable (cli_index (ctx, "stream"), 1);
  return 0;
}

static clib_error_t *
disable_stream (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pg_enable_disable (cli_index (ctx, "stream"), 0);
  return 0;
}

VLIB_CLI_COMMAND (enable_streams_cli, static) = {
  .path = "packet-generator enable-stream",
  .short_help = "Enable packet generator streams",
  .long_help = "Enables the stream, or all streams if none is given.",
  .args = CLI_ARGS (CLI_VALUE ("stream", cli_type_pg_stream, .flags = CLI_F_OPTIONAL)),
  .handler = enable_stream,
};

VLIB_CLI_COMMAND (disable_streams_cli, static) = {
  .path = "packet-generator disable-stream",
  .short_help = "Disable packet generator streams",
  .long_help = "Disables the stream, or all streams if none is given.",
  .args = CLI_ARGS (CLI_VALUE ("stream", cli_type_pg_stream, .flags = CLI_F_OPTIONAL)),
  .handler = disable_stream,
};

static u8 *
format_pg_edit_group (u8 * s, va_list * va)
{
  pg_edit_group_t *g = va_arg (*va, pg_edit_group_t *);

  s =
    format (s, "hdr-size %d, offset %d, ", g->n_packet_bytes,
	    g->start_byte_offset);
  if (g->edit_function)
    {
      u8 *function_name;
      u8 *junk_after_name;
      function_name = format (0, "%U%c", format_clib_symbol_with_address, g->edit_function, 0);
      junk_after_name = function_name;
      while (*junk_after_name && *junk_after_name != ' ')
	junk_after_name++;
      *junk_after_name = 0;
      s = format (s, "edit-function %s, ", function_name);
      vec_free (function_name);
    }

  return s;
}

static u8 *
format_pg_stream (u8 * s, va_list * va)
{
  pg_stream_t *t = va_arg (*va, pg_stream_t *);
  int verbose = va_arg (*va, int);

  if (!t)
    return format (s, "%-16s%=12s%=16s%s",
		   "Name", "Enabled", "Count", "Parameters");

  s = format (s, "%-16v%=12s%=16Ld",
	      t->name,
	      pg_stream_is_enabled (t) ? "Yes" : "No",
	      t->n_packets_generated);

  int indent = format_get_indent (s);

  s = format (s, "limit %Ld, ", t->n_packets_limit);
  s = format (s, "rate %.2e pps, ", t->rate_packets_per_second);
  s = format (s, "size %d%c%d, ",
	      t->min_packet_bytes,
	      t->packet_size_edit_type == PG_EDIT_RANDOM ? '+' : '-',
	      t->max_packet_bytes);
  s = format (s, "worker %d, ", t->worker_index);

  if (verbose)
    {
      pg_edit_group_t *g;
  vec_foreach (g, t->edit_groups)
    {
      s = format (s, "\n%U%U", format_white_space, indent, format_pg_edit_group, g);
    }
    }

  return s;
}

static clib_error_t *
show_streams (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pg_main_t *pg = &pg_main;
  pg_stream_t *s;
  int verbose = cli_flag (ctx, "verbose");

  if (pool_elts (pg->streams) == 0)
    {
      vlib_cli_output (vm, "no streams currently defined");
      goto done;
    }

  vlib_cli_output (vm, "%U", format_pg_stream, NULL, 0);
  pool_foreach (s, pg->streams)  {
      vlib_cli_output (vm, "%U", format_pg_stream, s, verbose);
    }

done:
  return 0;
}

VLIB_CLI_COMMAND (show_streams_cli, static) = {
  .path = "show packet-generator",
  .short_help = "Show packet generator streams",
  .args = CLI_ARGS (CLI_FLAG ("verbose", .help = "show the edits of the streams")),
  .handler = show_streams,
};

static clib_error_t *
pg_pcap_read (pg_stream_t * s, char *file_name)
{
#ifndef CLIB_UNIX
  return clib_error_return (0, "no pcap support");
#else
  pcap_main_t pm;
  clib_error_t *error;
  clib_memset (&pm, 0, sizeof (pm));
  pm.file_name = file_name;
  error = pcap_read (&pm);
  s->replay_packet_templates = pm.packets_read;
  s->replay_packet_timestamps = pm.timestamps;
  s->min_packet_bytes = pm.min_packet_bytes;
  s->max_packet_bytes = pm.max_packet_bytes;

  if (s->n_packets_limit == 0)
    s->n_packets_limit = vec_len (pm.packets_read);

  return error;
#endif /* CLIB_UNIX */
}

static uword
unformat_pg_stream_parameter (unformat_input_t * input, va_list * args)
{
  pg_stream_t *s = va_arg (*args, pg_stream_t *);
  f64 x;

  if (unformat (input, "limit %f", &x))
    s->n_packets_limit = x;

  else if (unformat (input, "rate %f", &x))
    s->rate_packets_per_second = x;

  else if (unformat (input, "size %d-%d", &s->min_packet_bytes,
		     &s->max_packet_bytes))
    s->packet_size_edit_type = PG_EDIT_INCREMENT;

  else if (unformat (input, "size %d+%d", &s->min_packet_bytes,
		     &s->max_packet_bytes))
    s->packet_size_edit_type = PG_EDIT_RANDOM;

  else
    return 0;

  return 1;
}

static clib_error_t *
validate_stream (pg_stream_t * s)
{
  if (s->max_packet_bytes < s->min_packet_bytes)
    return clib_error_create ("max-size < min-size");

  u32 hdr_size = pg_edit_group_n_bytes (s, 0);
  if (s->min_packet_bytes < hdr_size)
    return clib_error_create ("min-size < total header size %d", hdr_size);

  if (s->rate_packets_per_second < 0)
    return clib_error_create ("negative rate");

  return 0;
}

const char *
pg_interface_get_input_node (pg_interface_t *pi)
{
  switch (pi->mode)
    {
    case PG_MODE_ETHERNET:
      return ("ethernet-input");
    case PG_MODE_IP4:
      return ("ip4-input");
    case PG_MODE_IP6:
      return ("ip6-input");
    }

  ASSERT (0);
  return ("ethernet-input");
}

static clib_error_t *
new_stream_from_input (vlib_main_t *vm, unformat_input_t *input)
{
  clib_error_t *error = 0;
  u8 *tmp = 0;
  u32 maxframe, hw_if_index;
  unformat_input_t sub_input = { 0 };
  int sub_input_given = 0;
  vnet_main_t *vnm = vnet_get_main ();
  pg_main_t *pg = &pg_main;
  pg_stream_t s = { 0 };
  char *pcap_file_name;

  s.sw_if_index[VLIB_RX] = s.sw_if_index[VLIB_TX] = ~0;
  s.node_index = ~0;
  s.max_packet_bytes = s.min_packet_bytes = 64;
  s.if_id = ~0;
  s.n_max_frame = VLIB_FRAME_SIZE;
  pcap_file_name = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "name %v", &tmp))
	{
	  if (s.name)
	    vec_free (s.name);
	  s.name = tmp;
	}

      else if (unformat (input, "node %U",
			 unformat_vnet_hw_interface, vnm, &hw_if_index))
	{
	  vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, hw_if_index);

	  s.node_index = hi->output_node_index;
	  s.sw_if_index[VLIB_TX] = hi->sw_if_index;
	}

      else if (unformat (input, "source pg%u", &s.if_id))
	;

      else if (unformat (input, "buffer-flags %U",
			 unformat_vnet_buffer_flags, &s.buffer_flags))
	{
	  if (s.buffer_flags & VNET_BUFFER_F_GSO)
	    {
	      if (unformat (input, "gso-size %u", &s.gso_size))
		;
	    }
	}
      else if (unformat (input, "buffer-offload-flags %U",
			 unformat_vnet_buffer_offload_flags, &s.buffer_oflags))
	;
      else if (unformat (input, "node %U",
			 unformat_vlib_node, vm, &s.node_index))
	;
      else if (unformat (input, "maxframe %u", &maxframe))
	s.n_max_frame = s.n_max_frame < maxframe ? s.n_max_frame : maxframe;
      else if (unformat (input, "worker %u", &s.worker_index))
	;

      else if (unformat (input, "interface %U",
			 unformat_vnet_sw_interface, vnm,
			 &s.sw_if_index[VLIB_RX]))
	;
      else if (unformat (input, "tx-interface %U",
			 unformat_vnet_sw_interface, vnm,
			 &s.sw_if_index[VLIB_TX]))
	;

      else if (unformat (input, "pcap %s", &tmp))
	{
	  vec_free (pcap_file_name);
	  pcap_file_name = (char *) tmp;
	}

      else if (!sub_input_given
	       && unformat (input, "data %U", unformat_input, &sub_input))
	sub_input_given++;

      else if (unformat_user (input, unformat_pg_stream_parameter, &s))
	;

      else
	{
	  error = clib_error_create ("unknown input `%U'",
				     format_unformat_error, input);
	  goto done;
	}
    }

  if (!sub_input_given && !pcap_file_name)
    {
      error = clib_error_create ("no packet data given");
      goto done;
    }

  if (s.node_index == ~0)
    {
      if (pcap_file_name != 0)
	{
	  uword *p = hash_get (pg->if_index_by_if_id, s.if_id);
	  vlib_node_t *n;

	  /* a new interface of the stream is an ethernet one */
	  if (p)
	    n = vlib_get_node_by_name (
	      vm, (u8 *) pg_interface_get_input_node (pool_elt_at_index (pg->interfaces, p[0])));
	  else
	    n = vlib_get_node_by_name (vm, (u8 *) "ethernet-input");
	  s.node_index = n->index;
	}
      else
	{
	  error = clib_error_create ("output interface or node not given");
	  goto done;
	}
    }

  {
    pg_node_t *n;

    if (s.node_index < vec_len (pg->nodes))
      n = pg->nodes + s.node_index;
    else
      n = 0;

    /* without workers, worker 0 is the main thread */
    if (s.worker_index >= clib_max (vlib_num_workers (), 1))
      {
	error = clib_error_create ("worker %u does not exist", s.worker_index);
	goto done;
      }

    if (pcap_file_name != 0)
      {
	error = pg_pcap_read (&s, pcap_file_name);
	if (error)
	  goto done;
	vec_free (pcap_file_name);
      }

    else if (n && n->unformat_edit
	     && unformat_user (&sub_input, n->unformat_edit, &s))
      ;

    else if (!unformat_user (&sub_input, unformat_pg_payload, &s))
      {
	error = clib_error_create
	  ("failed to parse packet data from `%U'",
	   format_unformat_error, &sub_input);
	goto done;
      }
  }

  error = validate_stream (&s);
  if (error)
    goto done;

  pg_stream_add (pg, &s);
  unformat_free (&sub_input);
  return 0;

done:
  vec_free (pcap_file_name);
  pg_stream_free (&s);
  unformat_free (&sub_input);
  return error;
}

/* the parameters, with the data of the packets, keep the syntax they had
 * before the declarative CLI and are parsed by the code of the nodes */
static clib_error_t *
new_stream (vlib_main_t *vm, cli_ctx_t *ctx)
{
  unformat_input_t input;
  clib_error_t *error;

  unformat_init_vector (&input, vec_dup (cli_get (ctx, "parameters")->str));
  error = new_stream_from_input (vm, &input);
  unformat_free (&input);
  return error;
}

VLIB_CLI_COMMAND (new_stream_cli, static) = {
  .path = "packet-generator new",
  .args = CLI_ARGS (CLI_VALUE ("parameters", cli_type_rest,
			       .help = "parameters and data of the stream")),
  .handler = new_stream,
  .short_help = "Create packet generator stream",
  .long_help =
    "The parameters of the stream, in any order:\n"
    "\n"
    "  name <name>                  name of the stream\n"
    "  data { <headers> }           headers and payload of the packets\n"
    "  pcap <file>                  packets read from a pcap file, in place of data\n"
    "  node <node>|<interface>      node, or output of the interface, which gets the packets\n"
    "  source pg<id>                packet-generator interface of the stream\n"
    "  interface <interface>        rx interface of the packets\n"
    "  tx-interface <interface>     tx interface of the packets\n"
    "  limit <n>                    number of packets, 0 for no limit\n"
    "  rate <pps>                   packets per second\n"
    "  size <min>-<max>             increasing size of the packets\n"
    "  size <min>+<max>             random size of the packets\n"
    "  worker <n>                   worker which sends the packets\n"
    "  maxframe <n>                 maximum number of packets in a frame\n"
    "  buffer-flags <flags> [gso-size <n>]\n"
    "  buffer-offload-flags <flags>\n",
};

static clib_error_t *
del_stream (vlib_main_t *vm, cli_ctx_t *ctx)
{
  /* coverity[overrun-call] - the stream argument is required */
  pg_stream_del (&pg_main, cli_index (ctx, "stream"));
  return 0;
}

VLIB_CLI_COMMAND (del_stream_cli, static) = {
  .path = "packet-generator delete",
  .args = CLI_ARGS (CLI_VALUE ("stream", cli_type_pg_stream)),
  .handler = del_stream,
  .short_help = "Delete stream with given name",
};

typedef struct
{
  u32 min, max;
  u8 is_random;
} pg_cli_size_t;

static u8 *
parse_pg_size (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  pg_cli_size_t sz = {};
  unformat_input_t in;
  int ok;

  unformat_init_vector (&in, vec_dup (tok));
  if (unformat (&in, "%u+%u", &sz.min, &sz.max))
    ok = sz.is_random = 1;
  else
    ok = unformat (&in, "%u-%u", &sz.min, &sz.max);
  ok = ok && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);

  if (!ok)
    return format (0, "'%v' is not a size, expected <min>-<max> or <min>+<max>", tok);

  vec_add (v->str, (u8 *) &sz, sizeof (sz));
  return 0;
}

CLIB_CLI_TYPE (cli_type_pg_size, static) = {
  .name = "pg-size",
  .help = "packet size, <min>-<max> increments it and <min>+<max> makes it random",
  .usage = "<min>{-|+}<max>",
  .owns_str = 1,
  .parse = parse_pg_size,
};

static clib_error_t *
change_stream_parameters (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pg_main_t *pg = &pg_main;
  pg_stream_t *s, s_new;
  cli_value_t *v;
  clib_error_t *error;

  s = pool_elt_at_index (pg->streams, cli_index (ctx, "stream"));
  s_new = s[0];

  if ((v = cli_get (ctx, "limit")))
    s_new.n_packets_limit = v->u64;
  if ((v = cli_get (ctx, "rate")))
    s_new.rate_packets_per_second = v->f64;
  if ((v = cli_get (ctx, "size")))
    {
      pg_cli_size_t *sz = (pg_cli_size_t *) v->str;

      s_new.min_packet_bytes = sz->min;
      s_new.max_packet_bytes = sz->max;
      s_new.packet_size_edit_type = sz->is_random ? PG_EDIT_RANDOM : PG_EDIT_INCREMENT;
    }

  error = validate_stream (&s_new);
  if (!error)
    {
      s[0] = s_new;
      pg_stream_change (pg, s);
    }

  return error;
}

VLIB_CLI_COMMAND (change_stream_parameters_cli, static) = {
  .path = "packet-generator configure",
  .short_help = "Change packet generator stream parameters",
  .args = CLI_ARGS (CLI_VALUE ("stream", cli_type_pg_stream),
		    CLI_OPT_KEYWORD ("limit", cli_type_u64,
				     .help = "number of packets, 0 for no limit"),
		    CLI_OPT_KEYWORD ("rate", cli_type_f64, .help = "packets per second"),
		    CLI_OPT_KEYWORD ("size", cli_type_pg_size)),
  .handler = change_stream_parameters,
};

static clib_error_t *
pg_capture_cmd_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 hw_if_index = cli_index (ctx, "interface");
  vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, hw_if_index);
  cli_value_t *pcap = cli_get (ctx, "pcap");
  u8 *pcap_file_name = 0;
  clib_error_t *error;

  if (hi->dev_class_index != pg_dev_class.index)
    return clib_error_return (0, "%v is not a packet-generator interface", hi->name);

  if (!pcap && !cli_flag (ctx, "disable"))
    return clib_error_return (0, "Please specify pcap file name");

  if (pcap)
    pcap_file_name = format (0, "%v%c", pcap->str, 0);

  error = pg_capture (&(pg_capture_args_t) {
    .hw_if_index = hw_if_index,
    .dev_instance = hi->dev_instance,
    .is_enabled = !cli_flag (ctx, "disable"),
    .pcap_file_name = (char *) pcap_file_name,
    .count = cli_u64 (ctx, "count", ~0),
  });

  vec_free (pcap_file_name);
  return error;
}

VLIB_CLI_COMMAND (pg_capture_cmd, static) = {
  .path = "packet-generator capture",
  .short_help = "Capture the packets sent by a packet-generator interface",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_hw_interface),
		    CLI_OPT_KEYWORD ("pcap", cli_type_file, .help = "file to write the packets to"),
		    CLI_OPT_KEYWORD ("count", cli_type_u32, .help = "number of packets to capture"),
		    CLI_FLAG ("disable", .help = "stop capturing")),
  .handler = pg_capture_cmd_fn,
};

static u8 *
parse_pg_name (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  unformat_input_t in;
  int ok;

  unformat_init_vector (&in, vec_dup (tok));
  ok = unformat (&in, "pg%u", &v->index) && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);

  if (!ok)
    return format (0, "'%v' is not a packet-generator interface name, expected pg<id>", tok);
  return 0;
}

CLIB_CLI_TYPE (cli_type_pg_name, static) = {
  .name = "pg-name",
  .help = "name of a packet-generator interface, pg<id>",
  .usage = "pg<id>",
  .parse = parse_pg_name,
};

static const cli_choice_t pg_mode_choices[] = {
  { "ethernet", "ethernet frames", PG_MODE_ETHERNET },
  { "ip4", "IPv4 packets", PG_MODE_IP4 },
  { "ip6", "IPv6 packets", PG_MODE_IP6 },
  {},
};

static clib_error_t *
create_pg_if_cmd_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *hw_addr = cli_get (ctx, "hw-addr");
  pg_interface_args_t args = {
    .if_id = cli_index (ctx, "name"),
    .gso_size = cli_u64 (ctx, "gso-size", 0),
    .mode = cli_index (ctx, "mode"),
  };

  if (cli_flag (ctx, "coalesce-enabled"))
    args.flags |= PG_INTERFACE_FLAG_GRO_COALESCE;
  if (cli_flag (ctx, "gso-enabled"))
    args.flags |= PG_INTERFACE_FLAG_GSO;
  if (cli_flag (ctx, "csum-offload-enabled"))
    args.flags |= PG_INTERFACE_FLAG_CSUM_OFFLOAD;

  if (hw_addr)
    {
      clib_memcpy (args.hw_addr.bytes, hw_addr->prefix.addr, sizeof (args.hw_addr.bytes));
      args.hw_addr_set = 1;
    }

  pg_interface_add_or_get (&pg_main, &args);
  return 0;
}

VLIB_CLI_COMMAND (create_pg_if_cmd, static) = {
  .path = "create packet-generator interface",
  .short_help = "Create a packet-generator interface",
  .args = CLI_ARGS (CLI_VALUE ("name", cli_type_pg_name),
		    CLI_OPT_KEYWORD ("hw-addr", cli_type_mac_address, .help = "MAC address"),
		    CLI_FLAG ("gso-enabled", .help = "send GSO packets", .requires = "gso-size"),
		    CLI_OPT_KEYWORD ("gso-size", cli_type_u32, .help = "GSO segment size",
				     .requires = "gso-enabled"),
		    CLI_FLAG ("coalesce-enabled", .help = "coalesce the received packets"),
		    CLI_FLAG ("csum-offload-enabled", .help = "offload the checksums"),
		    CLI_OPT_KEYWORD ("mode", cli_type_enum, .choices = pg_mode_choices,
				     .def = "ethernet",
				     .help = "what the interface sends and receives")),
  .handler = create_pg_if_cmd_fn,
};

static clib_error_t *
delete_pg_if_cmd_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  int rv = pg_interface_delete (cli_index (ctx, "interface"));

  if (rv == VNET_API_ERROR_INVALID_SW_IF_INDEX)
    return clib_error_return (0, "not a pg interface");
  else if (rv != 0)
    return clib_error_return (0, "error on deleting pg interface");

  return 0;
}

VLIB_CLI_COMMAND (delete_pg_if_cmd, static) = {
  .path = "delete packet-generator interface",
  .short_help = "Delete a packet-generator interface",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface, .alt_keyword = "sw_if_index")),
  .handler = delete_pg_if_cmd_fn,
};

static u8 *
format_pg_interface_mode (u8 *s, va_list *va)
{
  pg_interface_mode_t mode = va_arg (*va, pg_interface_mode_t);

  if (mode == PG_MODE_IP4)
    s = format (s, "ip4");
  else if (mode == PG_MODE_IP6)
    s = format (s, "ip6");
  else // mode == PG_MODE_ETHERNET
    s = format (s, "ethernet");
  return s;
}

static clib_error_t *
show_pg_if_cmd_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index = cli_index (ctx, "interface");
  pg_interface_details_t pid = {};
  int rv;

  rv = pg_interface_details (sw_if_index, &pid);
  if (rv == VNET_API_ERROR_INVALID_SW_IF_INDEX)
    return clib_error_return (0, "not a pg interface");

  vlib_cli_output (vm, "Interface: %U", format_vnet_hw_if_index_name, vnm,
		   pid.hw_if_index);
  vlib_cli_output (vm, "  id: %d", pid.id);
  vlib_cli_output (vm, "  mode: %U", format_pg_interface_mode, pid.mode);
  if (pid.mode == PG_MODE_ETHERNET)
    vlib_cli_output (vm, "  hw-addr: %U", format_ethernet_address,
		     pid.hw_addr.bytes);
  vlib_cli_output (vm, "  csum_offload_enabled: %d", pid.csum_offload_enabled);
  vlib_cli_output (vm, "  gso_enabled: %d", pid.gso_enabled);
  if (pid.gso_enabled)
    vlib_cli_output (vm, "    gso_size: %d", pid.gso_size);
  vlib_cli_output (vm, "  coalesce_enabled: %d", pid.coalesce_enabled);

  return 0;
}

VLIB_CLI_COMMAND (show_pg_if_cmd, static) = {
  .path = "show packet-generator interface",
  .short_help = "Show a packet-generator interface",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_sw_interface, .alt_keyword = "sw_if_index")),
  .handler = show_pg_if_cmd_fn,
};

/* Dummy init function so that we can be linked in. */
static clib_error_t *
pg_cli_init (vlib_main_t * vm)
{
  return 0;
}

VLIB_INIT_FUNCTION (pg_cli_init);
