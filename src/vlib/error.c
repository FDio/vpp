/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* error.c: VLIB error handler */

#include <vlib/vlib.h>
#include <vppinfra/heap.h>
#include <vlib/stats/stats.h>
#include <vppinfra/format_table.h>

uword
vlib_error_drop_buffers (vlib_main_t * vm,
			 vlib_node_runtime_t * node,
			 u32 * buffers,
			 u32 next_buffer_stride,
			 u32 n_buffers,
			 u32 next_index,
			 u32 drop_error_node, u32 drop_error_code)
{
  u32 n_left_this_frame, n_buffers_left, *args, n_args_left;
  vlib_error_t drop_error;
  vlib_node_t *n;

  n = vlib_get_node (vm, drop_error_node);
  drop_error = n->error_heap_index + drop_error_code;

  n_buffers_left = n_buffers;
  while (n_buffers_left > 0)
    {
      vlib_get_next_frame (vm, node, next_index, args, n_args_left);

      n_left_this_frame = clib_min (n_buffers_left, n_args_left);
      n_buffers_left -= n_left_this_frame;
      n_args_left -= n_left_this_frame;

      while (n_left_this_frame >= 4)
	{
	  u32 bi0, bi1, bi2, bi3;
	  vlib_buffer_t *b0, *b1, *b2, *b3;

	  args[0] = bi0 = buffers[0];
	  args[1] = bi1 = buffers[1];
	  args[2] = bi2 = buffers[2];
	  args[3] = bi3 = buffers[3];

	  b0 = vlib_get_buffer (vm, bi0);
	  b1 = vlib_get_buffer (vm, bi1);
	  b2 = vlib_get_buffer (vm, bi2);
	  b3 = vlib_get_buffer (vm, bi3);

	  b0->error = drop_error;
	  b1->error = drop_error;
	  b2->error = drop_error;
	  b3->error = drop_error;

	  buffers += 4;
	  args += 4;
	  n_left_this_frame -= 4;
	}

      while (n_left_this_frame >= 1)
	{
	  u32 bi0;
	  vlib_buffer_t *b0;

	  args[0] = bi0 = buffers[0];

	  b0 = vlib_get_buffer (vm, bi0);
	  b0->error = drop_error;

	  buffers += 1;
	  args += 1;
	  n_left_this_frame -= 1;
	}

      vlib_put_next_frame (vm, node, next_index, n_args_left);
    }

  return n_buffers;
}

static u8 *
format_stats_counter_name (u8 *s, va_list *va)
{
  u8 *id = va_arg (*va, u8 *);

  for (u32 i = 0; id[i] != 0; i++)
    vec_add1 (s, id[i] == ' ' ? ' ' : id[i]);

  return s;
}

void
vlib_unregister_errors (vlib_main_t *vm, u32 node_index)
{
  vlib_error_main_t *em = &vm->error_main;
  vlib_node_t *n = vlib_get_node (vm, node_index);
  vlib_error_desc_t *cd;

  if (n->n_errors > 0)
    {
      cd = vec_elt_at_index (em->counters_heap, n->error_heap_index);
      for (u32 i = 0; i < n->n_errors; i++)
	vlib_stats_remove_entry (cd[i].stats_entry_index);
      heap_dealloc (em->counters_heap, n->error_heap_handle);
      n->n_errors = 0;
    }
}

/* Makes the error codes of a node whose errors were registered after the
 * node was created visible to the node function through node->errors[]. */
void
vlib_node_update_runtime_errors (vlib_main_t *vm, u32 node_index)
{
  vlib_node_t *n = vlib_get_node (vm, node_index);
  vlib_node_runtime_t *rt = vlib_node_get_runtime (vm, node_index);

  ASSERT (vlib_get_thread_index () == 0);

  vec_reset_length (rt->errors);

  if (n->n_errors)
    vec_validate (rt->errors, n->n_errors - 1);

  for (u32 i = 0; i < n->n_errors; i++)
    rt->errors[i] = n->error_heap_index + i;

  vlib_worker_thread_node_runtime_update ();
}

/* Reserves given number of error codes for given node. */
void
vlib_register_errors (vlib_main_t *vm, u32 node_index, u32 n_errors,
		      char *error_strings[], vlib_error_desc_t counters[])
{
  vlib_error_main_t *em = &vm->error_main;
  vlib_node_main_t *nm = &vm->node_main;
  vlib_node_t *n = vlib_get_node (vm, node_index);
  vlib_error_desc_t *cd;
  u32 n_threads = vlib_get_n_threads ();
  elog_event_type_t t = {};
  uword l;
  u64 **sc;

  ASSERT (vlib_get_thread_index () == 0);

  vlib_stats_segment_lock ();

  /* Free up any previous error strings. */
  vlib_unregister_errors (vm, node_index);

  /* counters without a number end with an empty item */
  if (n_errors == 0 && counters)
    while (counters[n_errors].name)
      n_errors++;

  n->n_errors = n_errors;
  n->error_counters = counters;

  if (n_errors == 0)
    goto done;

  n->error_heap_index =
    heap_alloc (em->counters_heap, n_errors, n->error_heap_handle);
  l = vec_len (em->counters_heap);
  cd = vec_elt_at_index (em->counters_heap, n->error_heap_index);

  /*  Legacy node */
  if (!counters)
    {
      for (int i = 0; i < n_errors; i++)
	{
	  cd[i].name = error_strings[i];
	  cd[i].desc = error_strings[i];
	  cd[i].severity = VL_COUNTER_SEVERITY_ERROR;
	}
    }
  else
    {
      for (u32 i = 0; i < n_errors; i++)
	{
	  ASSERT (counters[i].name);
	  if (counters[i].name_is_symbol == 0)
	    continue;

	  for (char *c = counters[i].name; *c; c++)
	    if (*c >= 'A' && *c <= 'Z')
	      *c += 'a' - 'A';
	  counters[i].name_is_symbol = 0;
	}
      clib_memcpy (cd, counters, n_errors * sizeof (counters[0]));
    }

  vec_validate (vm->error_elog_event_types, l - 1);

  if (em->stats_err_entry_index == 0)
    em->stats_err_entry_index = vlib_stats_add_counter_vector ("/node/errors");

  ASSERT (em->stats_err_entry_index != 0 && em->stats_err_entry_index != ~0);

  vlib_stats_validate (em->stats_err_entry_index, n_threads - 1, l - 1);
  sc = vlib_stats_get_entry_data_pointer (em->stats_err_entry_index);

  for (int i = 0; i < n_threads; i++)
    {
      vlib_main_t *tvm = vlib_get_main_by_index (i);
      vlib_error_main_t *tem = &tvm->error_main;
      tem->counters = sc[i];

      /* Zero counters for re-registrations of errors. */
      if (n->error_heap_index + n_errors <= vec_len (tem->counters_last_clear))
	clib_memcpy (tem->counters + n->error_heap_index,
		     tem->counters_last_clear + n->error_heap_index,
		     n_errors * sizeof (tem->counters[0]));
      else
	clib_memset (tem->counters + n->error_heap_index, 0,
		     n_errors * sizeof (tem->counters[0]));
    }

  /* Register counter indices in the stat segment directory */
  for (int i = 0; i < n_errors; i++)
    cd[i].stats_entry_index = vlib_stats_add_symlink (
      em->stats_err_entry_index, n->error_heap_index + i, "/err/%v/%U",
      n->name, format_stats_counter_name, cd[i].name);

  vec_validate (nm->node_by_error, n->error_heap_index + n_errors - 1);

  for (u32 i = 0; i < n_errors; i++)
    {
      t.format = (char *) format (0, "%v %s: %%d", n->name, cd[i].name);
      vec_free (vm->error_elog_event_types[n->error_heap_index + i].format);
      vm->error_elog_event_types[n->error_heap_index + i] = t;
      nm->node_by_error[n->error_heap_index + i] = n->index;
    }

done:
  vlib_stats_segment_unlock ();
}

uword
unformat_vlib_error (unformat_input_t *input, va_list *args)
{
  vlib_main_t *vm = va_arg (*args, vlib_main_t *);
  const vlib_error_main_t *em = &vm->error_main;
  vlib_error_t *error_index = va_arg (*args, vlib_error_t *);
  const vlib_node_t *node;
  char *error_name;
  u32 node_index;
  vlib_error_t i;

  if (!unformat (input, "%U.%s", unformat_vlib_node, vm, &node_index,
		 &error_name))
    return 0;

  node = vlib_get_node (vm, node_index);
  for (i = 0; i < node->n_errors; i++)
    {
      vlib_error_t ei = node->error_heap_index + i;
      if (strcmp (em->counters_heap[ei].name, error_name) == 0)
	{
	  *error_index = ei;
	  vec_free (error_name);
	  return 1;
	}
    }

  vec_free (error_name);
  return 0;
}

static u8 *
parse_error (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  vlib_main_t *vm = vlib_get_main ();
  vlib_error_t error;
  unformat_input_t in;
  int ok;

  unformat_init_vector (&in, vec_dup (tok));
  ok = unformat (&in, "%U", unformat_vlib_error, vm, &error) &&
       unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);

  if (!ok)
    return format (0, "unknown error '%v', expected <node>.<error>", tok);

  v->u64 = error;
  return 0;
}

CLIB_CLI_TYPE (cli_type_error) = {
  .name = "error",
  .help = "node error, <node>.<error>",
  .parse = parse_error,
};

static char *
sev2str (enum vl_counter_severity_e s)
{
  switch (s)
    {
    case VL_COUNTER_SEVERITY_ERROR:
      return "error";
    case VL_COUNTER_SEVERITY_WARN:
      return "warn";
    case VL_COUNTER_SEVERITY_INFO:
      return "info";
    default:
      return "unknown";
    }
}

static char *vlib_node_counter_unit_names[] = {
#define _(u, s) [VLIB_NODE_COUNTER_UNIT_##u] = s,
  foreach_vlib_node_counter_unit
#undef _
};

/* the output of show errors, JSON rows if structured output is asked for,
 * a styled table otherwise */
typedef struct
{
  int verbose, structured, row;
  clib_json_text_t j;
  table_t t;
} show_errors_t;

static const cli_column_t show_errors_columns[] = {
  { "name", "Name" },	{ "index", "Index" },	{ "thread", "Thread" },
  { "count", "Count" }, { "unit", "Unit" },	{ "severity", "Severity" },
  { "node", "Node" },	{ "reason", "Reason" }, {},
};

/* numbers on the right, text on the left */
static void
show_errors_align (show_errors_t *s, int row)
{
  int n_cols = s->verbose ? 8 : 6, n_numbers = s->verbose ? 3 : 1;

  for (int c = 0; c < n_cols; c++)
    table_set_cell_align (&s->t, row, c, c > 0 && c <= n_numbers ? TTAA_RIGHT : TTAA_LEFT);
}

static void
show_errors_row (show_errors_t *s, u32 thread, u64 count, vlib_node_t *n, vlib_error_desc_t *d,
		 u32 index)
{
  table_t *t = &s->t;
  int row = s->row++, c = 0;

  if (s->structured)
    {
      clib_json_text_t *j = &s->j;

      clib_json_add_object (j, 0);
      clib_json_add_string (j, "name", "%s", d->name);
      if (s->verbose)
	{
	  clib_json_add_number (j, "index", index);
	  clib_json_add_number (j, "thread", thread);
	}
      clib_json_add_number (j, "count", count);
      clib_json_add_string (j, "unit", "%s", vlib_node_counter_unit_names[d->unit]);
      clib_json_add_string (j, "severity", "%s", sev2str (d->severity));
      clib_json_add_string (j, "node", "%v", n->name);
      clib_json_add_string (j, "reason", "%s", d->desc);
      clib_json_parent (j);
      return;
    }

  table_format_cell (t, row, c++, "%s", d->name);
  if (s->verbose)
    {
      table_format_cell (t, row, c++, "%u", index);
      table_format_cell (t, row, c++, "%u", thread);
    }
  table_format_cell (t, row, c++, "%lu", count);
  table_format_cell (t, row, c++, "%s", vlib_node_counter_unit_names[d->unit]);
  table_format_cell (t, row, c++, "%s", sev2str (d->severity));
  table_format_cell (t, row, c++, "%v", n->name);
  table_format_cell (t, row, c++, "%s", d->desc);
  show_errors_align (s, row);
}

typedef struct
{
  u32 index, node_index, thread;
  u64 count;
} show_errors_entry_t;

static int
show_errors_entry_cmp (void *a1, void *a2)
{
  show_errors_entry_t *e1 = a1, *e2 = a2;

  if (e1->index != e2->index)
    return e1->index < e2->index ? -1 : 1;
  return (int) e1->thread - (int) e2->thread;
}

/* the counters of one node, or of all nodes if node_index is ~0, summed over
 * the threads, or of every thread if verbose */
clib_error_t *
vlib_node_counters_show (vlib_main_t *vm, cli_ctx_t *ctx, u32 node_index)
{
  vlib_error_desc_t *counters = vm->error_main.counters_heap;
  show_errors_t s = {
    .verbose = cli_u64 (ctx, "level", cli_flag (ctx, "verbose")),
    .structured = cli_is_structured (ctx),
  };
  styled_text_t st = { .output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN };
  show_errors_entry_t *entries = 0, *e, *end;
  vlib_node_t *n;
  u32 first = 0, last = vec_len (vm->node_main.nodes), thread = 0;
  u64 c;
  /* the counters of a node are shown also when they are zero */
  int show_zero = s.verbose >= 2 || node_index != ~0;

  if (node_index != ~0)
    {
      first = node_index;
      last = node_index + 1;
    }

  /* the counters of all threads at one moment, shown after the barrier */
  vlib_worker_thread_barrier_sync (vm);
  foreach_vlib_main ()
    {
      vlib_error_main_t *em = &this_vlib_main->error_main;

      for (u32 ni = first; ni < last; ni++)
	{
	  n = vlib_get_node (this_vlib_main, ni);
	  for (u32 i = n->error_heap_index; i < n->error_heap_index + n->n_errors; i++)
	    {
	      c = em->counters[i];
	      if (i < vec_len (em->counters_last_clear))
		c -= em->counters_last_clear[i];
	      vec_add1 (entries, ((show_errors_entry_t) {
				   .index = i,
				   .node_index = ni,
				   .thread = thread,
				   .count = c,
				 }));
	    }
	}
      thread++;
    }
  vlib_worker_thread_barrier_release (vm);

  vec_sort_with_function (entries, show_errors_entry_cmp);

  if (s.structured)
    {
      clib_json_init (&s.j);
      clib_json_add_array (&s.j, 0);
    }
  else if (s.verbose)
    table_add_hdr_row (&s.t, 8, "Name", "Index", "Thread", "Count", "Unit", "Severity", "Node",
		       "Reason");
  else
    table_add_hdr_row (&s.t, 6, "Name", "Count", "Unit", "Severity", "Node", "Reason");

  for (e = entries; e < vec_end (entries); e = end)
    {
      n = vlib_get_node (vm, e->node_index);

      if (s.verbose)
	{
	  if (e->count || show_zero)
	    show_errors_row (&s, e->thread, e->count, n, counters + e->index, e->index);
	  end = e + 1;
	  continue;
	}

      /* the entries of a counter are next to each other, one per thread */
      /* coverity[reverse_inull] - the loop runs only if entries has an element */
      for (end = e, c = 0; end < vec_end (entries) && end->index == e->index; end++)
	c += end->count;
      if (c || show_zero)
	show_errors_row (&s, 0, c, n, counters + e->index, e->index);
    }

  vec_free (entries);

  if (s.structured)
    {
      clib_json_parent (&s.j);
      return cli_emit_table (ctx, &s.j, show_errors_columns);
    }

  show_errors_align (&s, -1);
  styled_text_add (&st, "%T", format_styled_table, &s.t);
  table_free (&s.t);
  vlib_cli_output (vm, "%U", format_styled_text, &st);
  styled_text_free (&st);

  return 0;
}

static clib_error_t *
show_errors (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return vlib_node_counters_show (vm, ctx, ~0);
}

VLIB_CLI_COMMAND (vlib_cli_show_errors) = {
  .path = "show errors",
  .short_help = "Show error counts",
  .args = CLI_ARGS (CLI_FLAG ("verbose",
			      .help = "show the counters of every thread and their index"),
		    CLI_VALUE ("level", cli_type_u32, .flags = CLI_F_OPTIONAL,
			       .help = "verbosity, 2 also shows the counters which are zero")),
  .handler = show_errors,
  .is_mp_safe = 1,
  .is_structured = 1,
};

VLIB_CLI_COMMAND (cli_show_node_counters, static) = {
  .path = "show node counters",
  .short_help = "Show node counters",
  .args = CLI_ARGS (CLI_FLAG ("verbose",
			      .help = "show the counters of every thread and their index"),
		    CLI_VALUE ("level", cli_type_u32, .flags = CLI_F_OPTIONAL,
			       .help = "verbosity, 2 also shows the counters which are zero")),
  .handler = show_errors,
  .is_mp_safe = 1,
  .is_structured = 1,
};

static clib_error_t *
clear_error_counters (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_error_main_t *em;
  u32 i;

  foreach_vlib_main ()
    {
      em = &this_vlib_main->error_main;
      vec_validate (em->counters_last_clear, vec_len (em->counters) - 1);
      for (i = 0; i < vec_len (em->counters); i++)
	em->counters_last_clear[i] = em->counters[i];
    }
  return 0;
}

VLIB_CLI_COMMAND (cli_clear_error_counters, static) = {
  .path = "clear errors",
  .short_help = "Clear error counters",
  .handler = clear_error_counters,
};

VLIB_CLI_COMMAND (cli_clear_node_counters, static) = {
  .path = "clear node counters",
  .short_help = "Clear node counters",
  .handler = clear_error_counters,
};
