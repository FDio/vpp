/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#include <vnet/vnet.h>
#include <perfmon/perfmon.h>
#include <vppinfra/format_table.h>

/* the value of the name types is the pointer to the bundle or source */
static u8 *
parse_perfmon_name (uword *by_name, char *what, u8 *tok, cli_value_t *v)
{
  u8 *name = format (0, "%v%c", tok, 0);
  uword *p = hash_get_mem (by_name, name);

  vec_free (name);

  if (p == 0)
    return format (0, "unknown %s '%v'", what, tok);

  v->u64 = p[0];

  return 0;
}

static u8 *
parse_perfmon_bundle (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  return parse_perfmon_name (perfmon_main.bundle_by_name, "bundle", tok, v);
}

static void
complete_perfmon_bundle (const cli_arg_t *a, u8 *prefix, cli_candidate_t **out)
{
  perfmon_bundle_t *b;
  char *name;

  hash_foreach_mem (name, b, perfmon_main.bundle_by_name, {
    if (cli_prefix_match (name, prefix))
      cli_candidate_add (out, name, b->description);
  });
}

CLIB_CLI_TYPE (cli_type_perfmon_bundle, static) = {
  .name = "bundle-name",
  .help = "perfmon bundle",
  .parse = parse_perfmon_bundle,
  .complete = complete_perfmon_bundle,
};

static u8 *
parse_perfmon_source (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  return parse_perfmon_name (perfmon_main.source_by_name, "source", tok, v);
}

static void
complete_perfmon_source (const cli_arg_t *a, u8 *prefix, cli_candidate_t **out)
{
  perfmon_source_t *src;
  char *name;

  hash_foreach_mem (name, src, perfmon_main.source_by_name, {
    if (cli_prefix_match (name, prefix))
      cli_candidate_add (out, name, src->description);
  });
}

CLIB_CLI_TYPE (cli_type_perfmon_source, static) = {
  .name = "source-name",
  .help = "perfmon source",
  .parse = parse_perfmon_source,
  .complete = complete_perfmon_source,
};

static void
perfmon_styled_text_init (styled_text_t *st, cli_ctx_t *ctx)
{
  *st = (styled_text_t) {
    .output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN,
    .width = ctx->terminal_width,
  };
}

static void
perfmon_styled_text_output (vlib_main_t *vm, styled_text_t *st)
{
  vlib_cli_output (vm, "%U", format_styled_text, st);
  styled_text_free (st);
}

static u8 *
format_perfmon_bundle_types (u8 *s, va_list *args)
{
  perfmon_bundle_t *b = va_arg (*args, perfmon_bundle_t *);
  const char *names[PERFMON_BUNDLE_TYPE_MAX] = {
#define _(type, pstr) [type] = pstr,
    foreach_perfmon_bundle_type
#undef _
  };
  char *sep = "";

  for (int i = PERFMON_BUNDLE_TYPE_NODE; i < PERFMON_BUNDLE_TYPE_MAX; i++)
    if (b->type_flags & 1 << i)
      {
	s = format (s, "%s%s", sep, names[i]);
	sep = ",";
      }
  return s;
}

static u8 *
format_perfmon_event_config (u8 *s, va_list *args)
{
  perfmon_source_t *src = va_arg (*args, perfmon_source_t *);
  perfmon_event_t *e = va_arg (*args, perfmon_event_t *);

  if (src->format_config)
    return format (s, "%U", src->format_config, e->config);
  return format (s, "0x%lx", e->config);
}

static int
bundle_name_sort_cmp (void *a1, void *a2)
{
  perfmon_bundle_t **n1 = a1;
  perfmon_bundle_t **n2 = a2;

  return clib_strcmp ((char *) (*n1)->name, (char *) (*n2)->name);
}

static int
source_name_sort_cmp (void *a1, void *a2)
{
  perfmon_source_t **n1 = a1;
  perfmon_source_t **n2 = a2;

  return clib_strcmp ((char *) (*n1)->name, (char *) (*n2)->name);
}

static void
perfmon_add_bundle_details (styled_text_t *st, perfmon_bundle_t *b, int show_config)
{
  int width = 0;

  styled_text_add_role (st, ST_R_HEADING, "%s\n", b->name);
  styled_text_add_marked (st, ST_R_KEY, "  %{description%} %s\n", b->description);
  styled_text_add_marked (st, ST_R_KEY, "  %{source%}      %s\n", b->src->name);
  styled_text_add_marked (st, ST_R_KEY, "  %{types%}       %U\n", format_perfmon_bundle_types, b);
  styled_text_add_marked (st, ST_R_KEY, "  %{events%}\n");
  for (int i = 0; i < b->n_events; i++)
    width = clib_max (width, strlen (b->src->events[b->events[i]].name));
  for (int i = 0; i < b->n_events; i++)
    {
      perfmon_event_t *e = b->src->events + b->events[i];

      styled_text_add_marked (st, ST_R_VALUE, "    %u %{%-*s%}", i, width, e->name);
      if (show_config)
	styled_text_add_role (st, ST_R_COMMENT, " %U", format_perfmon_event_config, b->src, e);
      styled_text_add (st, "\n");
    }
}

static const cli_column_t show_perfmon_bundle_columns[] = {
  { "name", "Name" },
  { "types", "Type(s)" },
  { "source", "Source" },
  { "description", "Description" },
  {},
};

static clib_error_t *
show_perfmon_bundle_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  perfmon_main_t *pm = &perfmon_main;
  perfmon_bundle_t *b = 0, **vb = 0;
  int verbose = cli_flag (ctx, "verbose");
  int details = verbose;
  styled_text_t st;
  cli_value_t *v;

  cli_foreach (v, ctx, "bundle-name")
    {
      b = uword_to_pointer (v->u64, perfmon_bundle_t *);
      vec_add1 (vb, b);
      details = 1;
    }

    if (vb == 0)
      {
	char *key;
	hash_foreach_mem (key, b, pm->bundle_by_name, vec_add (vb, &b, 1););
	vec_sort_with_function (vb, bundle_name_sort_cmp);
      }

    if (cli_is_structured (ctx))
      {
	clib_json_text_t j;

	clib_json_init (&j);
	clib_json_add_array (&j, 0);
	vec_foreach_pointer (b, vb)
	  {
	    /* the bundle type is unknown if no cpu_supports matched */
	    if (b->type_flags == 0)
	      continue;
	    clib_json_add_object (&j, 0);
	    clib_json_add_string (&j, "name", "%s", b->name);
	    clib_json_add_string (&j, "types", "%U", format_perfmon_bundle_types, b);
	    clib_json_add_string (&j, "source", "%s", b->src->name);
	    clib_json_add_string (&j, "description", "%s", b->description);
	    clib_json_parent (&j);
	  }
	clib_json_parent (&j);
	vec_free (vb);
	return cli_emit_table (ctx, &j, show_perfmon_bundle_columns);
      }

    perfmon_styled_text_init (&st, ctx);

    if (details)
      {
	vec_foreach_pointer (b, vb)
	  if (b->type_flags)
	    perfmon_add_bundle_details (&st, b, verbose);
      }
    else
      {
	table_t table = {}, *t = &table;
	u32 row = 0;

	table_add_hdr_row (t, 4, "Name", "Type(s)", "Source", "Description");
	vec_foreach_pointer (b, vb)
	  {
	    if (b->type_flags == 0)
	      continue;
	    table_format_cell (t, row, 0, "%s", b->name);
	    table_format_cell (t, row, 1, "%U", format_perfmon_bundle_types, b);
	    table_format_cell (t, row, 2, "%s", b->src->name);
	    table_format_cell (t, row, 3, "%s", b->description);
	    for (u32 col = 0; col < 4; col++)
	      table_set_cell_align (t, row, col, TTAA_LEFT);
	    row++;
	  }
	for (u32 col = 0; col < 4; col++)
	  table_set_cell_align (t, -1, col, TTAA_LEFT);
	styled_text_add (&st, "%T\n", format_styled_table, t);
	table_free (t);
      }

    perfmon_styled_text_output (vm, &st);
    vec_free (vb);
    return 0;
}

VLIB_CLI_COMMAND (show_perfmon_bundle_command, static) = {
  .path = "show perfmon bundle",
  .short_help = "Show the perfmon bundles",
  .args = CLI_ARGS (CLI_VALUE ("bundle-name", cli_type_perfmon_bundle,
			       .flags = CLI_F_OPTIONAL | CLI_F_REPEAT),
		    CLI_FLAG ("verbose", .help = "show the event configuration")),
  .handler = show_perfmon_bundle_command_fn,
  .is_mp_safe = 1,
};

static void
perfmon_add_source_details (styled_text_t *st, perfmon_source_t *src)
{
  int width = 0;

  styled_text_add_role (st, ST_R_HEADING, "%s\n", src->name);
  styled_text_add_marked (st, ST_R_KEY, "  %{description%} %s\n", src->description);
  styled_text_add_marked (st, ST_R_KEY, "  %{events%}\n");
  for (int i = 0; i < src->n_events; i++)
    width = clib_max (width, strlen (src->events[i].name));
  for (int i = 0; i < src->n_events; i++)
    {
      perfmon_event_t *e = src->events + i;

      styled_text_add_marked (st, ST_R_VALUE, "    %{%-*s%}", width, e->name);
      styled_text_add_role (st, ST_R_COMMENT, " %U\n", format_perfmon_event_config, src, e);
      if (e->description)
	styled_text_add (st, "      %s\n", e->description);
    }

  for (int i = 0; i < vec_len (src->instances_by_type); i++)
    {
      perfmon_instance_type_t *it = vec_elt_at_index (src->instances_by_type, i);

      if (vec_len (it->instances) == 0)
	continue;
      styled_text_add_marked (st, ST_R_KEY, "  %{%s instances%}\n   ", it->name);
      for (int j = 0; j < vec_len (it->instances); j++)
	styled_text_add_marked (st, ST_R_VALUE, " %{%s%}",
				vec_elt_at_index (it->instances, j)->name);
      styled_text_add (st, "\n");
    }
}

static const cli_column_t show_perfmon_source_columns[] = {
  { "name", "Name" },
  { "events", "Events" },
  { "description", "Description" },
  {},
};

static clib_error_t *
show_perfmon_source_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  perfmon_main_t *pm = &perfmon_main;
  perfmon_source_t *s = 0, **vs = 0;
  int verbose = cli_flag (ctx, "verbose");
  styled_text_t st;
  cli_value_t *v;

  cli_foreach (v, ctx, "source-name")
  {
    s = uword_to_pointer (v->u64, perfmon_source_t *);
    vec_add1 (vs, s);
    verbose = 1;
  }

  if (vs == 0)
    {
      char *key;
      hash_foreach_mem (key, s, pm->source_by_name, vec_add (vs, &s, 1););
      vec_sort_with_function (vs, source_name_sort_cmp);
    }

  if (cli_is_structured (ctx))
    {
      clib_json_text_t j;

      clib_json_init (&j);
      clib_json_add_array (&j, 0);
      vec_foreach_pointer (s, vs)
	{
	  clib_json_add_object (&j, 0);
	  clib_json_add_string (&j, "name", "%s", s->name);
	  clib_json_add_number (&j, "events", s->n_events);
	  clib_json_add_string (&j, "description", "%s", s->description);
	  clib_json_parent (&j);
	}
      clib_json_parent (&j);
      vec_free (vs);
      return cli_emit_table (ctx, &j, show_perfmon_source_columns);
    }

  perfmon_styled_text_init (&st, ctx);

  if (verbose)
    {
      vec_foreach_pointer (s, vs)
	perfmon_add_source_details (&st, s);
    }
  else
    {
      table_t table = {}, *t = &table;
      u32 row = 0;

      table_add_hdr_row (t, 3, "Name", "Events", "Description");
      vec_foreach_pointer (s, vs)
	{
	  table_format_cell (t, row, 0, "%s", s->name);
	  table_format_cell (t, row, 1, "%u", s->n_events);
	  table_format_cell (t, row, 2, "%s", s->description);
	  table_set_cell_align (t, row, 0, TTAA_LEFT);
	  table_set_cell_align (t, row, 2, TTAA_LEFT);
	  row++;
	}
      table_set_cell_align (t, -1, 0, TTAA_LEFT);
      table_set_cell_align (t, -1, 2, TTAA_LEFT);
      styled_text_add (&st, "%T\n", format_styled_table, t);
      table_free (t);
    }

  perfmon_styled_text_output (vm, &st);
  vec_free (vs);
  return 0;
}

VLIB_CLI_COMMAND (show_perfmon_source_command, static) = {
  .path = "show perfmon source",
  .short_help = "Show the perfmon event sources",
  .args = CLI_ARGS (CLI_VALUE ("source-name", cli_type_perfmon_source,
			       .flags = CLI_F_OPTIONAL | CLI_F_REPEAT),
		    CLI_FLAG ("verbose", .help = "show the events")),
  .handler = show_perfmon_source_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
show_perfmon_active_bundle_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  perfmon_main_t *pm = &perfmon_main;
  perfmon_bundle_t *b = pm->active_bundle;
  const char *names[PERFMON_BUNDLE_TYPE_MAX] = {
#define _(type, pstr) [type] = pstr,
    foreach_perfmon_bundle_type
#undef _
  };
  styled_text_t st;

  perfmon_styled_text_init (&st, ctx);

  if (b == 0)
    styled_text_add_role (&st, ST_R_COMMENT, "no active bundle\n");
  else
    {
      perfmon_add_bundle_details (&st, b, 1);
      styled_text_add_marked (&st, ST_R_KEY, "  %{active type%} %s\n",
			      b->active_type < PERFMON_BUNDLE_TYPE_MAX ? names[b->active_type] :
									 "unknown");
      styled_text_add_marked (&st, ST_R_KEY, "  %{state%}       ");
      if (pm->is_running)
	styled_text_add_role (&st, ST_R_SUCCESS, "running\n");
      else
	styled_text_add_role (&st, ST_R_WARNING, "stopped\n");
    }

  perfmon_styled_text_output (vm, &st);
  return 0;
}

VLIB_CLI_COMMAND (show_perfmon_active_bundle_command, static) = {
  .path = "show perfmon active-bundle",
  .short_help = "Show the active perfmon bundle",
  .handler = show_perfmon_active_bundle_command_fn,
  .is_mp_safe = 1,
};

/* "Clocks/Packet" is clocks_per_packet, "% MisPred" pct_mispred */
static u8 *
perfmon_column_key (char *header)
{
  u8 *key = 0;

  for (char *c = header; *c; c++)
    {
      u8 *add = 0;

      if (*c >= 'A' && *c <= 'Z')
	add = format (0, "%c", *c - 'A' + 'a');
      else if ((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9'))
	add = format (0, "%c", *c);
      else if (*c == '/')
	add = format (0, "_per_");
      else if (*c == '%')
	add = format (0, "pct_");
      else
	add = format (0, "_");

      for (u8 *a = add; a < vec_end (add); a++)
	if (a[0] != '_' || (vec_len (key) && vec_end (key)[-1] != '_'))
	  vec_add1 (key, a[0]);
      vec_free (add);
    }

  while (vec_len (key) && vec_end (key)[-1] == '_')
    vec_dec_len (key, 1);
  vec_add1 (key, 0);
  return key;
}

static void
perfmon_stats_add_number (clib_json_text_t *j, u8 *key, u8 *cell)
{
  char *end;
  f64 v;

  vec_add1 (cell, 0);
  v = strtod ((char *) cell, &end);
  if (end == (char *) cell)
    clib_json_add_null (j, "%s", key);
  else
    clib_json_add_number (j, "%s", v, key);
}

/* the values of the events of a node, in the order of the bundle */
static void
perfmon_node_stats_aligned (perfmon_bundle_t *b, perfmon_node_stats_t *tr_ns,
			    perfmon_node_stats_t *ns)
{
  int num_enabled_events;

  if (PREDICT_TRUE (clib_bitmap_is_zero (b->event_disabled)))
    {
      *ns = *tr_ns;
      return;
    }

  /* if some events are not implemented, the values are realigned to show
     under the correct column headers */
  ns->n_calls = tr_ns->n_calls;
  ns->n_packets = tr_ns->n_packets;
  num_enabled_events = b->n_events - clib_bitmap_count_set_bits (b->event_disabled);
  for (int i = 0, k = 0; k < num_enabled_events; i++)
    if (!clib_bitmap_get (b->event_disabled, i))
      ns->value[i] = tr_ns->value[k++];
}

static void
perfmon_reading_aligned (perfmon_bundle_t *b, perfmon_reading_t *r, perfmon_reading_t *aligned)
{
  int num_enabled_events;

  if (PREDICT_TRUE (clib_bitmap_is_zero (b->event_disabled)))
    {
      *aligned = *r;
      return;
    }

  aligned->nr = r->nr;
  aligned->time_enabled = r->time_enabled;
  aligned->time_running = r->time_running;
  num_enabled_events = b->n_events - clib_bitmap_count_set_bits (b->event_disabled);
  for (int i = 0, k = 0; k < num_enabled_events; i++)
    if (!clib_bitmap_get (b->event_disabled, i))
      aligned->value[i] = r->value[k++];
}

typedef struct
{
  vlib_main_t *vm;
  perfmon_bundle_t *b;
  u32 n_cols;
  /* text output */
  table_t *t;
  u32 row;
  /* structured output */
  clib_json_text_t *j;
  u8 **keys;
} perfmon_stats_out_t;

static void
perfmon_stats_add_row (perfmon_stats_out_t *o, char *thread, u32 node_index, void *data)
{
  perfmon_bundle_t *b = o->b;

  if (o->j)
    {
      clib_json_add_object (o->j, 0);
      clib_json_add_string (o->j, "thread", "%s", thread);
      if (node_index != ~0)
	clib_json_add_string (o->j, "node", "%U", format_vlib_node_name, o->vm, node_index);
      for (u32 c = 0; c < o->n_cols; c++)
	{
	  if (clib_bitmap_get (b->column_disabled, c))
	    clib_json_add_null (o->j, "%s", o->keys[c]);
	  else
	    {
	      u8 *cell = format (0, "%U", b->format_fn, data, c, b->active_type);

	      perfmon_stats_add_number (o->j, o->keys[c], cell);
	      vec_free (cell);
	    }
	}
      clib_json_parent (o->j);
      return;
    }

  if (node_index == ~0)
    table_format_cell (o->t, o->row, 0, "%s", thread);
  else
    table_format_cell (o->t, o->row, 0, "%U", format_vlib_node_name, o->vm, node_index);
  table_set_cell_align (o->t, o->row, 0, TTAA_LEFT);

  for (u32 c = 0; c < o->n_cols; c++)
    if (clib_bitmap_get (b->column_disabled, c))
      table_format_cell (o->t, o->row, c + 1, "-");
    else
      table_format_cell (o->t, o->row, c + 1, "%U", b->format_fn, data, c, b->active_type);
  o->row++;
}

/* a new table, its first column is named by first */
static void
perfmon_stats_table_start (perfmon_stats_out_t *o, char *first)
{
  table_t *t = o->t;

  *t = (table_t) {};
  table_add_hdr_row (t, 0);
  table_format_cell (t, -1, 0, "%s", first);
  table_set_cell_align (t, -1, 0, TTAA_LEFT);
  for (u32 c = 0; c < o->n_cols; c++)
    table_format_cell (t, -1, c + 1, "%s", o->b->column_headers[c]);
  o->row = 0;
}

static int
perfmon_node_name_cmp (void *a1, void *a2)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 *i1 = a1, *i2 = a2;

  return strcmp ((char *) vlib_get_node (vm, *i1)->name, (char *) vlib_get_node (vm, *i2)->name);
}

static clib_error_t *
show_perfmon_stats_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  perfmon_main_t *pm = &perfmon_main;
  perfmon_bundle_t *b = pm->active_bundle;
  perfmon_instance_type_t *it = pm->active_instance_type;
  perfmon_reading_t *readings = 0;
  cli_column_t *cols = 0;
  perfmon_stats_out_t o = { .vm = vm, .b = b };
  table_t table = {}, *t = &table;
  clib_json_text_t j;
  styled_text_t st;
  clib_error_t *err = 0;
  u32 n_instances, n_tables = 0;

  if (b == 0)
    return clib_error_return (0, "no bundle selected");

  n_instances = vec_len (it->instances);
  vec_validate (readings, n_instances - 1);

  /* only THREAD and SYSTEM bundles are read () */
  for (int i = 0; i < n_instances && b->active_type != PERFMON_BUNDLE_TYPE_NODE; i++)
    if (read (pm->group_fds[i], readings + i, (b->n_events + 3) * sizeof (u64)) == -1)
      {
	err = clib_error_return_unix (0, "read");
	goto done;
      }

  for (char **hdr = b->column_headers; hdr && hdr[0]; hdr++)
    o.n_cols++;

  if (cli_is_structured (ctx))
    {
      clib_json_init (&j);
      clib_json_add_array (&j, 0);
      o.j = &j;
      vec_add1 (cols, ((cli_column_t) { "thread", "Thread" }));
      if (b->active_type == PERFMON_BUNDLE_TYPE_NODE)
	vec_add1 (cols, ((cli_column_t) { "node", "Node" }));
      for (u32 c = 0; c < o.n_cols; c++)
	{
	  vec_add1 (o.keys, perfmon_column_key (b->column_headers[c]));
	  vec_add1 (cols, ((cli_column_t) { (char *) o.keys[c], b->column_headers[c] }));
	}
      vec_add1 (cols, ((cli_column_t) {}));
    }
  else
    {
      o.t = t;
      perfmon_styled_text_init (&st, ctx);
      styled_text_add_role (&st, ST_R_HEADING, "%s\n", b->description);
      if (b->active_type != PERFMON_BUNDLE_TYPE_NODE)
	perfmon_stats_table_start (&o, "Thread");
    }

  for (int i = 0; i < n_instances; i++)
    {
      perfmon_instance_t *in = vec_elt_at_index (it->instances, i);

      if (b->active_type == PERFMON_BUNDLE_TYPE_NODE)
	{
	  perfmon_thread_runtime_t *tr = vec_elt_at_index (pm->thread_runtimes, i);
	  u32 *nodes = 0, *n;

	  for (u32 ni = 0; ni < tr->n_nodes; ni++)
	    if (tr->node_stats[ni].n_calls)
	      vec_add1 (nodes, ni);

	  if (nodes == 0)
	    continue;

	  vec_sort_with_function (nodes, perfmon_node_name_cmp);
	  if (o.t)
	    {
	      styled_text_add_role (&st, ST_R_KEY, "\nThread %s\n", in->name);
	      perfmon_stats_table_start (&o, "Node");
	    }

	  vec_foreach (n, nodes)
	    {
	      perfmon_node_stats_t ns;

	      perfmon_node_stats_aligned (b, tr->node_stats + n[0], &ns);
	      perfmon_stats_add_row (&o, in->name, n[0], &ns);
	    }

	  if (o.t)
	    {
	      styled_text_add (&st, "%T\n", format_styled_table, t);
	      table_free (t);
	      n_tables++;
	    }
	  vec_free (nodes);
	}
      else
	{
	  perfmon_reading_t aligned[b->n_events];

	  perfmon_reading_aligned (b, readings + i, aligned);
	  perfmon_stats_add_row (&o, in->name, ~0, aligned);
	}
    }

  if (o.j)
    {
      clib_json_parent (&j);
      err = cli_emit_table (ctx, &j, cols);
    }
  else
    {
      if (b->active_type != PERFMON_BUNDLE_TYPE_NODE)
	{
	  styled_text_add (&st, "\n%T\n", format_styled_table, t);
	  table_free (t);
	}
      else if (n_tables == 0)
	styled_text_add_role (&st, ST_R_COMMENT, "\nno node has handled packets yet\n");
      if (b->footer)
	styled_text_add_role (&st, ST_R_COMMENT, "\n%s\n", b->footer);
      perfmon_styled_text_output (vm, &st);
    }

done:
  for (u32 c = 0; c < vec_len (o.keys); c++)
    vec_free (o.keys[c]);
  vec_free (o.keys);
  vec_free (cols);
  vec_free (readings);
  return err;
}

VLIB_CLI_COMMAND (show_perfmon_stats_command, static) = {
  .path = "show perfmon statistics",
  .short_help = "Show the perfmon statistics",
  /* "raw" was accepted and ignored, scripts may still give it */
  .args = CLI_ARGS (CLI_FLAG ("raw", .flags = CLI_F_HIDDEN)),
  .handler = show_perfmon_stats_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
perfmon_reset_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  perfmon_reset (vm);
  return 0;
}

VLIB_CLI_COMMAND (perfmon_reset_command, static) = {
  .path = "perfmon reset",
  .short_help = "Reset the perfmon statistics",
  .handler = perfmon_reset_command_fn,
  .is_mp_safe = 1,
};

static const cli_choice_t perfmon_type_choices[] = {
  { "node", "per graph node", PERFMON_BUNDLE_TYPE_NODE },
  { "thread", "per thread", PERFMON_BUNDLE_TYPE_THREAD },
  { "system", "for the whole system", PERFMON_BUNDLE_TYPE_SYSTEM },
  {},
};

static clib_error_t *
perfmon_start_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  perfmon_main_t *pm = &perfmon_main;
  perfmon_bundle_t *b = uword_to_pointer (cli_get (ctx, "bundle")->u64, perfmon_bundle_t *);
  perfmon_bundle_type_t bundle_type = PERFMON_BUNDLE_TYPE_UNKNOWN;
  cli_value_t *v = cli_get (ctx, "type");

  if (pm->is_running)
    return clib_error_return (0, "please stop first");

  /* a type the bundle does not have counts as not given */
  if (v && (b->type_flags & 1 << v->index))
    bundle_type = v->index;

  /* if there is more than one valid mode */
  if (count_set_bits (b->type_flags) > 1)
    {
      /* what did the user indicate */
      if (!bundle_type)
	return clib_error_return (0, "please specify a valid type");
    }
  /* otherwise just use the default  */
  else if (!bundle_type)
    {
      bundle_type =
	(perfmon_bundle_type_t) count_trailing_zeros (b->type_flags);
    }

  b->active_type = bundle_type;

  return perfmon_start (vm, b);
}

VLIB_CLI_COMMAND (perfmon_start_command, static) = {
  .path = "perfmon start",
  .short_help = "Start collecting the events of a perfmon bundle",
  .args = CLI_ARGS (CLI_KEYWORD ("bundle", cli_type_perfmon_bundle),
		    CLI_OPT_KEYWORD ("type", cli_type_enum, .choices = perfmon_type_choices,
				     .help = "needed if the bundle has more than one type")),
  .handler = perfmon_start_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
perfmon_stop_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return perfmon_stop (vm);
}

VLIB_CLI_COMMAND (perfmon_stop_command, static) = {
  .path = "perfmon stop",
  .short_help = "Stop collecting perfmon events",
  .handler = perfmon_stop_command_fn,
  .is_mp_safe = 1,
};
