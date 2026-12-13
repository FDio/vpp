/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* node_cli.c: node CLI */

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vlib/stats/stats.h>
#include <math.h>

static int
node_cmp (void *a1, void *a2)
{
  vlib_node_t **n1 = a1;
  vlib_node_t **n2 = a2;

  return vec_cmp (n1[0]->name, n2[0]->name);
}

static clib_error_t *
show_node_graph (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_node_main_t *nm = &vm->node_main;
  vlib_node_t *n;
  u32 node_index = cli_index (ctx, "node");

  vlib_cli_output (vm, "%U\n", format_vlib_node_graph, nm, NULL);

  if (node_index != ~0)
    {
      n = vlib_get_node (vm, node_index);
      vlib_cli_output (vm, "%U\n", format_vlib_node_graph, nm, n);
    }
  else
    {
      vlib_node_t **nodes = vec_dup (nm->nodes);
      uword i;

      vec_sort_with_function (nodes, node_cmp);

      for (i = 0; i < vec_len (nodes); i++)
	vlib_cli_output (vm, "%U\n\n", format_vlib_node_graph, nm, nodes[i]);

      vec_free (nodes);
    }

  return 0;
}

VLIB_CLI_COMMAND (show_node_graph_command, static) = {
  .path = "show vlib graph",
  .short_help = "Show packet processing node graph",
  .args = CLI_ARGS (CLI_VALUE ("node", cli_type_node, .flags = CLI_F_OPTIONAL,
			       .help = "only this node")),
  .handler = show_node_graph,
};

static clib_error_t *
show_node_graphviz (vlib_main_t *vm, cli_ctx_t *ctx)
{
  clib_error_t *error = 0;
  vlib_node_main_t *nm = &vm->node_main;
  vlib_node_t **nodes = nm->nodes;
  vlib_node_stats_t *sums = 0;
  u8 *chroot_filename = 0;
  int fd = -1;
  uword *active = 0;
  u32 i, j;
  u8 filter = cli_flag (ctx, "filter"), calls_filter = cli_flag (ctx, "calls");
  u8 vectors_filter = cli_flag (ctx, "vectors"), both = 0;
  cli_value_t *file = cli_get (ctx, "file");

  if (file)
    {
      unformat_input_t in;

      unformat_init_vector (&in, vec_dup (file->str));
      if (!unformat (&in, "%U", unformat_vlib_tmpfile, &chroot_filename))
	error = clib_error_return (0, "illegal characters in filename '%v'", file->str);
      unformat_free (&in);
      if (error)
	return error;
      fd = open ((char *) chroot_filename, O_CREAT | O_TRUNC | O_WRONLY, 0664);
    }

  /*both is set to true if calls_filter and vectors_filter are, or neither */
  both = filter & (!(calls_filter ^ vectors_filter));

#define format__(vm__, fd__, ...) \
  if ((fd) < 0) \
    { \
      vlib_cli_output((vm__), ## __VA_ARGS__); \
    } \
  else \
    { \
      fdformat((fd__), ## __VA_ARGS__); \
    }

  format__ (vm, fd, "%s", "digraph {\n");

  clib_bitmap_alloc (active, vec_len (nodes));
  clib_bitmap_set_region (active, 0, 1, vec_len (nodes));
  if (filter)
    {
      /*Adding the legend to the dot file*/
      format__ (vm, fd, "%s",
		"  rankdir=\"LR\"\n  nodesep=2\n  subgraph cluster_legend {\n "
		"   label=\"Legend\"\n    style=\"solid\"\n    labelloc = b\n "
		"   subgraph cluster_colors {\n      label=\"Packets/Call\"\n "
		"     style=\"solid\"\n      labelloc = b\n");
      format__ (vm, fd, "%s",
		"      0 [label=\"No packet\", fixedsize=true shape=circle "
		"width=2 fontsize=17]\n"
		"      1 [label=\"1-32\", fillcolor=1 style=filled "
		"colorscheme=ylorrd8 fixedsize=true shape=circle width=2 "
		"fontsize=17]\n"
		"      2 [label=\"33-64\", fillcolor=2 style=filled "
		"colorscheme=ylorrd8 fixedsize=true shape=circle width=2 "
		"fontsize=17]\n"
		"      3 [label=\"65-96\", fillcolor=3 style=filled "
		"colorscheme=ylorrd8 fixedsize=true shape=circle width=2 "
		"fontsize=17]\n"
		"      4 [label=\"97-128\", fillcolor=4 style=filled "
		"colorscheme=ylorrd8 fixedsize=true shape=circle width=2 "
		"fontsize=17]\n"
		"      5 [label=\"129-160\", fillcolor=5 style=filled "
		"colorscheme=ylorrd8 fixedsize=true shape=circle width=2 "
		"fontsize=17]\n"
		"      6 [label=\"161-192\", fillcolor=6 style=filled "
		"colorscheme=ylorrd8 fixedsize=true shape=circle width=2 "
		"fontsize=17]\n"
		"      7 [label=\"193-224\", fillcolor=7 style=filled "
		"colorscheme=ylorrd8 fixedsize=true shape=circle width=2 "
		"fontsize=17]\n"
		"      8 [label=\"224+\", fillcolor=8 style=filled "
		"colorscheme=ylorrd8 fixedsize=true shape=circle width=2 "
		"fontsize=17]\n");
      format__ (vm, fd, "%s",
		"      0 -> 1 -> 2 -> 3 -> 4 [style=\"invis\",weight =100]\n  "
		"    5 -> 6 -> 7 -> 8 [style=\"invis\",weight =100]\n    }\n  "
		"  subgraph cluster_size {\n      label=\"Cycles/Packet\"\n   "
		"   style=\"solid\"\n      labelloc = b\n");
      format__ (
	vm, fd, "%s",
	"      a[label=\"0\",fixedsize=true shape=circle width=1] \n"
	"      b[label=\"10\",fixedsize=true shape=circle width=2 "
	"fontsize=17]\n"
	"      c[label=\"100\",fixedsize=true shape=circle width=3 "
	"fontsize=20]\n"
	"      d[label=\"1000\",fixedsize=true shape=circle width=4 "
	"fontsize=23]\n"
	"      a -> b -> c -> d  [style=\"invis\",weight =100]\n    }\n  }\n");

      vec_validate (sums, vec_len (nodes) - 1);
      vlib_worker_thread_barrier_sync (vm);

      foreach_vlib_main ()
	for (j = 0; j < vec_len (nodes); j++)
	  {
	    vlib_node_thread_data_t *td = vlib_node_get_thread_data (this_vlib_main, j);

	    vlib_node_sync_stats (this_vlib_main, vlib_get_node (this_vlib_main, j));
	    sums[j].calls += td->stats_total.calls - td->stats_last_clear.calls;
	    sums[j].vectors += td->stats_total.vectors - td->stats_last_clear.vectors;
	    sums[j].clocks += td->stats_total.clocks - td->stats_last_clear.clocks;
	  }

      vlib_worker_thread_barrier_release (vm);

      for (i = 0; i < vec_len (nodes); i++)
	{
	  u64 p, c, l;
	  c = sums[i].calls;
	  p = sums[i].vectors;
	  l = sums[i].clocks;

	  if ((both && c > 0 && p > 0) || (calls_filter && c > 0) ||
	      (vectors_filter && p > 0))
	    {
	      format__ (vm, fd, "  \"%v\" [shape=circle", nodes[i]->name);
	      /*Changing the size and the font of nodes that receive packets*/
	      if (p > 0)
		{
		  f64 x = (f64) l / (f64) p;
		  f64 size_ratio = (1 + log10 (x + 1));
		  format__ (vm, fd, " width=%.2f fontsize=%.2f fixedsize=true",
			    size_ratio, 11 + 3 * size_ratio);
		  /*Coloring nodes that are indeed called*/
		  if (c > 0)
		    {
		      u64 color = ((p - 1) / (32 * c)) + 1;
		      color = clib_min (color, 8);
		      format__ (vm, fd, " fillcolor=%llu style=filled colorscheme=ylorrd8", color);
		    }
		}
	      format__ (vm, fd, "]\n");
	    }
	  else
	    {
	      clib_bitmap_set (active, i, 0);
	    }
	}
    }

  clib_bitmap_foreach (i, active)
    {
      for (j = 0; j < vec_len (nodes[i]->next_nodes); j++)
	{
	  if (nodes[i]->next_nodes[j] == VLIB_INVALID_NODE_INDEX)
	    continue;

	  if (!filter || clib_bitmap_get (active, nodes[i]->next_nodes[j]))
	    {
	      format__ (vm, fd, "  \"%v\" -> \"%v\"\n", nodes[i]->name,
			nodes[nodes[i]->next_nodes[j]]->name);
	    }
	}
    }

  format__ (vm, fd, "}\n");

  if (fd >= 0)
    {
      /*Dumping all the nodes saturates dot capacities to render a directed
       * graph. In this case, prefer using he fdp command to generate an
       * undirected graph. */
      const char *soft = filter ? "dot" : "fdp";
      vlib_cli_output (
	vm, "vlib graph dumped into `%s'. Run eg. `%s -Tsvg -O %s'.",
	chroot_filename, soft, chroot_filename);
    }

  clib_bitmap_free (active);
  vec_free (chroot_filename);
  vec_free (sums);
  if (fd >= 0)
    close (fd);
  return error;
}

/*?
 * Dump dot files data to draw a graph of all the nodes.
 * If the argument 'filter' is provided, only the active nodes (since the last
 * "clear run" command) are selected and they are scaled and colored according
 * to their utilization. You can choose to filter nodes that are called,
 * nodes that receive vectors or both (default).
 * The 'file' option allows to save data in a temp file.
 *
 * @cliexpar
 * @clistart
 * show vlib graphviz
 * show vlib graphviz filter file tmpfile
 * show vlib graphviz filter calls file tmpfile
 * @cliend
 * @cliexcmd{show vlib graphviz [filter][calls][vectors][file <filename>]}
?*/
VLIB_CLI_COMMAND (show_node_graphviz_command, static) = {
  .path = "show vlib graphviz",
  .short_help = "Dump packet processing node graph as a graphviz dotfile",
  .args = CLI_ARGS (CLI_GROUP ("filter", "show only the nodes with calls or vectors",
			       CLI_FLAG ("calls", .help = "nodes with calls"),
			       CLI_FLAG ("vectors", .help = "nodes with vectors")),
		    CLI_OPT_KEYWORD ("file", cli_type_string,
				     .help = "write the dot file to /tmp/<file>")),
  .handler = show_node_graphviz,
  .is_mp_safe = 1,
};

static u8 *
format_vlib_node_state (u8 * s, va_list * va)
{
  vlib_main_t *vm = va_arg (*va, vlib_main_t *);
  vlib_node_t *n = va_arg (*va, vlib_node_t *);
  char *state;

  state = "active";
  if (n->type == VLIB_NODE_TYPE_PROCESS)
    {
      char *state_str[] = {
#define _(n, s) [VLIB_PROCESS_STATE_##n] = s,
	foreach_vlib_process_state
      };
      vlib_process_t *p = vlib_get_process_from_node (vm, n);

      if (p->state >= ARRAY_LEN (state_str) || state_str[p->state] == 0)
	state = "unknown";
      else
	state = state_str[p->state];
    }
  else if (n->type != VLIB_NODE_TYPE_INTERNAL)
    {
      vlib_node_state_t ns = vlib_node_get_state (vm, n->index);

      state = "polling";
      if (ns == VLIB_NODE_STATE_DISABLED)
	state = "disabled";
      else if (ns == VLIB_NODE_STATE_INTERRUPT)
	state = "interrupt wait";
    }

  return format (s, "%s", state);
}

static u8 *
format_vlib_node_stats (u8 * s, va_list * va)
{
  vlib_main_t *vm = va_arg (*va, vlib_main_t *);
  vlib_node_t *n = va_arg (*va, vlib_node_t *);
  int max = va_arg (*va, int);
  int use_time = va_arg (*va, int);
  vlib_node_thread_data_t *td;
  f64 v;
  u8 *ns;
  u8 *misc_info = 0;
  u64 c, p, l, d;
  f64 x;
  f64 maxc, maxcn;
  u32 maxn;
  u32 indent;

  if (!n)
    {
      if (max)
	{
	  if (use_time)
	    s = format (s, "%=30s%=17s%=16s%=16s%=16s%=16s", "Name",
			"Max Node Clocks", "Vectors at Max", "Max Clocks",
			"Avg Time (ns)", "Avg Vectors/Call");
	  else
	    s = format (s, "%=30s%=17s%=16s%=16s%=16s%=16s", "Name",
			"Max Node Clocks", "Vectors at Max", "Max Clocks",
			"Avg Clocks", "Avg Vectors/Call");
	}
      else
	{
	  if (use_time)
	    s = format (s, "%=30s%=12s%=16s%=16s%=16s%=16s%=16s", "Name",
			"State", "Calls", "Vectors", "Suspends", "Packet-Time",
			"Vectors/Call");
	  else
	    s = format (s, "%=30s%=12s%=16s%=16s%=16s%=16s%=16s", "Name",
			"State", "Calls", "Vectors", "Suspends",
			"Packet-Clocks", "Vectors/Call");
	}
      return s;
    }

  indent = format_get_indent (s);
  td = vlib_node_get_thread_data (vm, n->index);

  l = td->stats_total.clocks - td->stats_last_clear.clocks;
  c = td->stats_total.calls - td->stats_last_clear.calls;
  p = td->stats_total.vectors - td->stats_last_clear.vectors;
  d = td->stats_total.suspends - td->stats_last_clear.suspends;
  maxc = (f64) td->stats_total.max_clock;
  maxn = td->stats_total.max_clock_n;
  if (td->stats_total.max_clock_n)
    maxcn = (f64) td->stats_total.max_clock / (f64) maxn;
  else
    maxcn = 0.0;

  /* Clocks per packet, per call or per suspend. */

  if (use_time)
    l *= 1e9 * vm->clib_time.seconds_per_clock;

  x = 0;
  if (p > 0)
    x = (f64) l / (f64) p;
  else if (c > 0)
    x = (f64) l / (f64) c;
  else if (d > 0)
    x = (f64) l / (f64) d;

  if (c > 0)
    v = (double) p / (double) c;
  else
    v = 0;

  if (n->type == VLIB_NODE_TYPE_PROCESS)
    {
      vlib_process_t *p = vlib_get_process_from_node (vm, n);

      /* Show processes with events pending.  This helps spot bugs where events are not
         being handled. */
      if (!clib_bitmap_is_zero (p->non_empty_event_type_bitmap))
	misc_info = format (misc_info, "events pending, ");
    }
  ns = n->name;

  if (max)
    s = format (s, "%-30v%=17.2e%=16d%=16.2e%=16.2e%=16.2e",
		ns, maxc, maxn, maxcn, x, v);
  else
    s = format (s, "%-30v%=12U%16Ld%16Ld%16Ld%16.2e%16.2f", ns,
		format_vlib_node_state, vm, n, c, p, d, x, v);

  if (ns != n->name)
    vec_free (ns);

  if (misc_info)
    {
      s = format (s, "\n%U%v", format_white_space, indent + 4, misc_info);
      vec_free (misc_info);
    }

  return s;
}

static const cli_column_t runtime_columns_clocks[] = {
  { "thread", "Thread" },
  { "name", "Name" },
  { "state", "State" },
  { "calls", "Calls" },
  { "vectors", "Vectors" },
  { "suspends", "Suspends" },
  { "packet_cost", "Packet-Clocks" },
  { "vectors_per_call", "Vectors/Call" },
  {},
};

static const cli_column_t runtime_columns_time[] = {
  { "thread", "Thread" },
  { "name", "Name" },
  { "state", "State" },
  { "calls", "Calls" },
  { "vectors", "Vectors" },
  { "suspends", "Suspends" },
  { "packet_cost", "Packet-Time" },
  { "vectors_per_call", "Vectors/Call" },
  {},
};

static const cli_column_t runtime_columns_max_clocks[] = {
  { "thread", "Thread" },
  { "name", "Name" },
  { "max_node_clocks", "Max Node Clocks" },
  { "vectors_at_max", "Vectors at Max" },
  { "max_clocks", "Max Clocks" },
  { "packet_cost", "Avg Clocks" },
  { "vectors_per_call", "Avg Vectors/Call" },
  {},
};

static const cli_column_t runtime_columns_max_time[] = {
  { "thread", "Thread" },
  { "name", "Name" },
  { "max_node_clocks", "Max Node Clocks" },
  { "vectors_at_max", "Vectors at Max" },
  { "max_clocks", "Max Clocks" },
  { "packet_cost", "Avg Time (ns)" },
  { "vectors_per_call", "Avg Vectors/Call" },
  {},
};

static const cli_column_t runtime_summary_columns[] = {
  { "thread", "Thread" },
  { "time", "Time" },
  { "internal_vector_rate", "Internal Vector Rate" },
  { "loops_per_second", "Loops/sec" },
  { "vector_rate_in", "Rate In" },
  { "vector_rate_out", "Rate Out" },
  { "vector_rate_drop", "Rate Drop" },
  { "vector_rate_punt", "Rate Punt" },
  {},
};

static const cli_column_t *
runtime_columns (int max, int use_time)
{
  if (max)
    return use_time ? runtime_columns_max_time : runtime_columns_max_clocks;
  return use_time ? runtime_columns_time : runtime_columns_clocks;
}

/* the thread of a runtime row, its name and the cpu it is pinned to */
static void
json_add_runtime_thread (clib_json_text_t *j, u32 thread)
{
  vlib_worker_thread_t *w = vlib_worker_threads + thread;

  clib_json_add_number (j, "thread", thread);
  clib_json_add_string (j, "thread_name", "%s", w->name);
  if (w->cpu_id > -1)
    clib_json_add_number (j, "cpu", w->cpu_id);
}

static void
json_add_node_runtime (clib_json_text_t *j, vlib_main_t *vm, u32 thread, vlib_node_t *n,
		       int use_time)
{
  vlib_node_thread_data_t *td = vlib_node_get_thread_data (vm, n->index);
  u64 l = td->stats_total.clocks - td->stats_last_clear.clocks;
  u64 c = td->stats_total.calls - td->stats_last_clear.calls;
  u64 p = td->stats_total.vectors - td->stats_last_clear.vectors;
  u64 d = td->stats_total.suspends - td->stats_last_clear.suspends;
  f64 cost = 0, max_per_vector = 0;

  if (use_time)
    l *= 1e9 * vm->clib_time.seconds_per_clock;

  if (p > 0)
    cost = (f64) l / (f64) p;
  else if (c > 0)
    cost = (f64) l / (f64) c;
  else if (d > 0)
    cost = (f64) l / (f64) d;

  if (td->stats_total.max_clock_n)
    max_per_vector = (f64) td->stats_total.max_clock / (f64) td->stats_total.max_clock_n;

  clib_json_add_object (j, 0);
  json_add_runtime_thread (j, thread);
  clib_json_add_string (j, "name", "%v", n->name);
  clib_json_add_string (j, "state", "%U", format_vlib_node_state, vm, n);
  clib_json_add_number (j, "calls", c);
  clib_json_add_number (j, "vectors", p);
  clib_json_add_number (j, "suspends", d);
  clib_json_add_number (j, "packet_cost", cost);
  clib_json_add_number (j, "vectors_per_call", c ? (f64) p / (f64) c : 0);
  clib_json_add_number (j, "max_node_clocks", td->stats_total.max_clock);
  clib_json_add_number (j, "vectors_at_max", td->stats_total.max_clock_n);
  clib_json_add_number (j, "max_clocks", max_per_vector);
  clib_json_parent (j);
}

static clib_error_t *
show_node_runtime (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_node_main_t *nm = &vm->node_main;
  vlib_node_t *n;
  f64 time_now;
  u32 node_index = cli_index (ctx, "node");
  vlib_node_t ***node_dups = 0, **node_copies = 0;
  f64 *internal_node_vector_rates = 0;

  time_now = vlib_time_now (vm);

  if (node_index != ~0)
    {
      n = vlib_get_node (vm, node_index);
      vlib_node_sync_stats (vm, n);

      if (cli_is_structured (ctx))
	{
	  clib_json_text_t j;

	  clib_json_init (&j);
	  clib_json_add_array (&j, 0);
	  json_add_node_runtime (&j, vm, vm->thread_index, n, cli_flag (ctx, "time"));
	  clib_json_parent (&j);
	  return cli_emit_table (ctx, &j,
				 runtime_columns (cli_flag (ctx, "max"), cli_flag (ctx, "time")));
	}

      vlib_cli_output (vm, "%U\n", format_vlib_node_stats, vm, NULL, 0, 0);
      vlib_cli_output (vm, "%U\n", format_vlib_node_stats, vm, n, 0, 0);
    }
  else
    {
      vlib_node_t **nodes;
      uword i, j;
      f64 dt;
      u64 n_input, n_output, n_drop, n_punt;
      u64 n_clocks, l, v, c, d;
      int brief = !cli_flag (ctx, "verbose");
      int summary = cli_flag (ctx, "summary");
      int max = cli_flag (ctx, "max");
      int use_time = cli_flag (ctx, "time");
      vlib_main_t **stat_vms = 0, *stat_vm;
      vlib_node_thread_data_t *td;

      for (i = 0; i < vlib_get_n_threads (); i++)
	{
	  stat_vm = vlib_get_main_by_index (i);
	  if (stat_vm)
	    vec_add1 (stat_vms, stat_vm);
	}

      /*
       * Barrier sync across stats scraping.
       * Otherwise, the counts will be grossly inaccurate.
       */
      vlib_worker_thread_barrier_sync (vm);

      for (j = 0; j < vec_len (stat_vms); j++)
	{
	  stat_vm = stat_vms[j];
	  nm = &stat_vm->node_main;

	  /* the nodes of the workers are copies, which are made again when the
	   * barrier is released and a node was changed, so the nodes are copied
	   * here, with the name of the node of the main thread which is not freed
	   * by a rename of the node */
	  vlib_node_t *copies = 0;
	  for (i = 0; i < vec_len (nm->nodes); i++)
	    {
	      n = nm->nodes[i];
	      vlib_node_sync_stats (stat_vm, n);
	      vec_add1 (copies, *n);
	      copies[i].name = vlib_get_node (vm, i)->name;
	    }

	  nodes = 0;
	  for (i = 0; i < vec_len (copies); i++)
	    vec_add1 (nodes, copies + i);

	  vec_add1 (node_copies, copies);
	  vec_add1 (node_dups, nodes);
	  vec_add1 (internal_node_vector_rates,
		    vlib_internal_node_vector_rate (stat_vm));
	}
      vlib_worker_thread_barrier_release (vm);

      if (cli_is_structured (ctx))
	{
	  clib_json_text_t jt;

	  clib_json_init (&jt);
	  clib_json_add_array (&jt, 0);

	  for (j = 0; j < vec_len (stat_vms); j++)
	    {
	      stat_vm = stat_vms[j];
	      nm = &stat_vm->node_main;
	      nodes = node_dups[j];
	      vec_sort_with_function (nodes, node_cmp);

	      if (summary)
		{
		  n_input = n_output = n_drop = n_punt = 0;
		  for (i = 0; i < vec_len (nodes); i++)
		    {
		      n = nodes[i];
		      td = vlib_node_get_thread_data (stat_vm, n->index);
		      v = td->stats_total.vectors - td->stats_last_clear.vectors;

		      if (n->type == VLIB_NODE_TYPE_INPUT)
			n_input += v;
		      else if (n->type == VLIB_NODE_TYPE_INTERNAL)
			{
			  n_output += (n->flags & VLIB_NODE_FLAG_IS_OUTPUT) ? v : 0;
			  n_drop += (n->flags & VLIB_NODE_FLAG_IS_DROP) ? v : 0;
			  n_punt += (n->flags & VLIB_NODE_FLAG_IS_PUNT) ? v : 0;
			  n_input += (n->flags & VLIB_NODE_FLAG_IS_HANDOFF) ? v : 0;
			}
		    }

		  dt = time_now - nm->time_last_runtime_stats_clear;
		  clib_json_add_object (&jt, 0);
		  json_add_runtime_thread (&jt, j);
		  clib_json_add_number (&jt, "time", dt);
		  clib_json_add_number (&jt, "internal_vector_rate", internal_node_vector_rates[j]);
		  clib_json_add_number (&jt, "loops_per_second", stat_vm->loops_per_second);
		  clib_json_add_number (&jt, "vector_rate_in", (f64) n_input / dt);
		  clib_json_add_number (&jt, "vector_rate_out", (f64) n_output / dt);
		  clib_json_add_number (&jt, "vector_rate_drop", (f64) n_drop / dt);
		  clib_json_add_number (&jt, "vector_rate_punt", (f64) n_punt / dt);
		  clib_json_parent (&jt);
		  continue;
		}

	      for (i = 0; i < vec_len (nodes); i++)
		{
		  td = vlib_node_get_thread_data (stat_vm, nodes[i]->index);
		  c = td->stats_total.calls - td->stats_last_clear.calls;
		  d = td->stats_total.suspends - td->stats_last_clear.suspends;
		  if (c || d || !brief)
		    json_add_node_runtime (&jt, stat_vm, j, nodes[i], use_time);
		}
	    }
	  clib_json_parent (&jt);

	  for (j = 0; j < vec_len (stat_vms); j++)
	    {
	      vec_free (node_dups[j]);
	      vec_free (node_copies[j]);
	    }
	  vec_free (stat_vms);
	  vec_free (node_dups);
	  vec_free (node_copies);
	  vec_free (internal_node_vector_rates);

	  return cli_emit_table (
	    ctx, &jt, summary ? runtime_summary_columns : runtime_columns (max, use_time));
	}

      for (j = 0; j < vec_len (stat_vms); j++)
	{
	  stat_vm = stat_vms[j];
	  nodes = node_dups[j];

	  vec_sort_with_function (nodes, node_cmp);

	  n_input = n_output = n_drop = n_punt = n_clocks = 0;
	  for (i = 0; i < vec_len (nodes); i++)
	    {
	      n = nodes[i];
	      td = vlib_node_get_thread_data (stat_vm, n->index);

	      l = td->stats_total.clocks - td->stats_last_clear.clocks;
	      n_clocks += l;

	      v = td->stats_total.vectors - td->stats_last_clear.vectors;

	      switch (n->type)
		{
		default:
		  continue;

		case VLIB_NODE_TYPE_INTERNAL:
		  n_output += (n->flags & VLIB_NODE_FLAG_IS_OUTPUT) ? v : 0;
		  n_drop += (n->flags & VLIB_NODE_FLAG_IS_DROP) ? v : 0;
		  n_punt += (n->flags & VLIB_NODE_FLAG_IS_PUNT) ? v : 0;
		  if (n->flags & VLIB_NODE_FLAG_IS_HANDOFF)
		    n_input += v;
		  break;

		case VLIB_NODE_TYPE_INPUT:
		  n_input += v;
		  break;
		}
	    }

	  if (vlib_get_n_threads () > 1)
	    {
	      vlib_worker_thread_t *w = vlib_worker_threads + j;
	      if (j > 0)
		vlib_cli_output (vm, "---------------");

	      if (w->cpu_id > -1)
		vlib_cli_output (vm, "Thread %wd %s (lcore %u)", j, w->name, w->cpu_id);
	      else
		vlib_cli_output (vm, "Thread %wd %s", j, w->name);
	    }

	  dt = time_now - nm->time_last_runtime_stats_clear;
	  vlib_cli_output (
	    vm,
	    "Time %.1f, %f sec internal node vector rate %.2f loops/sec %.2f\n"
	    "  vector rates in %.4e, out %.4e, drop %.4e, punt %.4e",
	    dt, vlib_stats_get_segment_update_rate (),
	    internal_node_vector_rates[j], stat_vm->loops_per_second,
	    (f64) n_input / dt, (f64) n_output / dt, (f64) n_drop / dt,
	    (f64) n_punt / dt);

	  if (summary == 0)
	    {
	      vlib_cli_output (vm, "%U", format_vlib_node_stats, stat_vm, NULL, max, use_time);
	      for (i = 0; i < vec_len (nodes); i++)
		{
		  td = vlib_node_get_thread_data (stat_vm, nodes[i]->index);
		  c = td->stats_total.calls - td->stats_last_clear.calls;
		  d = td->stats_total.suspends - td->stats_last_clear.suspends;
		  if (c || d || !brief)
		    {
		      vlib_cli_output (vm, "%U", format_vlib_node_stats,
				       stat_vm, nodes[i], max, use_time);
		    }
		}
	    }
	  vec_free (nodes);
	  vec_free (node_copies[j]);
	}
      vec_free (stat_vms);
      vec_free (node_dups);
      vec_free (node_copies);
      vec_free (internal_node_vector_rates);
    }

  return 0;
}

VLIB_CLI_COMMAND (show_node_runtime_command, static) = {
  .path = "show runtime",
  .short_help = "Show the runtime statistics of the nodes",
  .args =
    CLI_ARGS (CLI_VALUE ("node", cli_type_node, .flags = CLI_F_OPTIONAL, .help = "only this node"),
	      CLI_FLAG ("time", .alias = "t", .help = "show the time instead of the clocks"),
	      CLI_FLAG ("brief", .alias = "b", .help = "hide the nodes without calls (default)"),
	      CLI_FLAG ("verbose", .alias = "v", .help = "show the nodes without calls too"),
	      CLI_FLAG ("max", .alias = "m", .help = "show the maximum instead of the average"),
	      CLI_FLAG ("summary", .alias = "sum", .help = "show only the summary")),
  .handler = show_node_runtime,
  .is_mp_safe = 1,
  .is_structured = 1,
};

static clib_error_t *
clear_node_runtime (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_node_main_t *nm;
  vlib_node_t *n;
  int i, j;
  vlib_main_t **stat_vms = 0, *stat_vm;
  vlib_node_runtime_t *r;
  vlib_node_thread_data_t *td;

  for (i = 0; i < vlib_get_n_threads (); i++)
    {
      stat_vm = vlib_get_main_by_index (i);
      if (stat_vm)
	vec_add1 (stat_vms, stat_vm);
    }

  vlib_worker_thread_barrier_sync (vm);

  for (j = 0; j < vec_len (stat_vms); j++)
    {
      stat_vm = stat_vms[j];
      nm = &stat_vm->node_main;

      for (i = 0; i < vec_len (nm->nodes); i++)
	{
	  n = nm->nodes[i];
	  vlib_node_sync_stats (stat_vm, n);
	  td = vlib_node_get_thread_data (stat_vm, n->index);
	  td->stats_last_clear = td->stats_total;

	  r = vlib_node_get_runtime (stat_vm, n->index);
	  r->max_clock = 0;
	}
      /* Note: input/output rates computed using vlib_global_main */
      nm->time_last_runtime_stats_clear = vlib_time_now (vm);
    }

  vlib_stats_set_timestamp (STAT_COUNTER_LAST_STATS_CLEAR,
			    vm->node_main.time_last_runtime_stats_clear);
  vlib_worker_thread_barrier_release (vm);

  vec_free (stat_vms);

  return 0;
}

VLIB_CLI_COMMAND (clear_node_runtime_command, static) = {
  .path = "clear runtime",
  .short_help = "Clear packet processing runtime statistics",
  .handler = clear_node_runtime,
};

static clib_error_t *
show_node (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_node_main_t *nm = &vm->node_main;
  vlib_node_t *n;
  u8 *s = 0, *s2 = 0;
  u32 i, node_index = ~0, verbose = cli_flag (ctx, "verbose");
  char *type_str;
  vlib_node_stats_t *stats = 0;

  if (cli_flag (ctx, "index"))
    node_index = cli_u64 (ctx, "index", ~0);
  else
    node_index = cli_index (ctx, "node");

  if (node_index >= vec_len (vm->node_main.nodes))
    return clib_error_return (0, "please specify valid node");

  if (cli_flag (ctx, "counters"))
    return vlib_node_counters_show (vm, ctx, node_index);

  if (cli_is_structured (ctx))
    return clib_error_return (0, "structured output is only for the counters of the node");

  n = vlib_get_node (vm, node_index);

  /* the workers update the stats of their nodes, they are synced and taken
   * at one moment, the rest of the node is changed only by this thread */
  vlib_worker_thread_barrier_sync (vm);
  vlib_node_sync_stats (vm, n);
  for (i = 0; verbose && i < vlib_get_n_threads (); i++)
    {
      vlib_main_t *tvm = vlib_get_main_by_index (i);
      vlib_node_thread_data_t *td = vlib_node_get_thread_data (tvm, node_index);

      vlib_node_sync_stats (tvm, vlib_get_node (tvm, node_index));
      vec_add1 (stats, ((vlib_node_stats_t) {
			 .calls = td->stats_total.calls - td->stats_last_clear.calls,
			 .clocks = td->stats_total.clocks - td->stats_last_clear.clocks,
			 .vectors = td->stats_total.vectors - td->stats_last_clear.vectors,
			 .max_clock = td->stats_total.max_clock,
			 .max_clock_n = td->stats_total.max_clock_n,
		       }));
    }
  vlib_worker_thread_barrier_release (vm);

  switch (n->type)
    {
    case VLIB_NODE_TYPE_INTERNAL:
      type_str = "internal";
      break;
    case VLIB_NODE_TYPE_INPUT:
      type_str = "input";
      break;
    case VLIB_NODE_TYPE_PRE_INPUT:
      type_str = "pre-input";
      break;
    case VLIB_NODE_TYPE_PROCESS:
      type_str = "process";
      break;
    case VLIB_NODE_TYPE_SCHED:
      type_str = "sched";
      break;
    default:
      type_str = "unknown";
    }

  if (n->sibling_of)
    s = format (s, ", sibling-of %s", n->sibling_of);

  vlib_cli_output (vm, "node %v, type %s, state %U, index %d%v\n",
		   n->name, type_str, format_vlib_node_state, vm, n,
		   n->index, s);
  vec_reset_length (s);

  if (n->node_fn_registrations)
    {
      vlib_node_fn_registration_t *fnr = n->node_fn_registrations;
      vlib_node_fn_variant_t *v;
      while (fnr)
	{
	  v = vec_elt_at_index (vm->node_main.variants, fnr->march_variant);
	  if (vec_len (s) == 0)
	    s = format (s, "\n    %-15s  %=8s  %6s  %s", "Name", "Priority",
			"Active", "Description");
	  s = format (s, "\n    %-15s  %8d  %=6s  %s", v->suffix, v->priority,
		      fnr->function == n->function ? "yes" : "", v->desc);
	  fnr = fnr->next_registration;
	}
    }
  else
    s = format (s, "\n    default only");
  vlib_cli_output (vm, "  node function variants:%v\n", s);
  vec_reset_length (s);

  for (i = 0; i < vec_len (n->next_nodes); i++)
    {
      vlib_node_t *pn;
      if (n->next_nodes[i] == VLIB_INVALID_NODE_INDEX)
	continue;

      pn = vec_elt (nm->nodes, n->next_nodes[i]);

      if (vec_len (s) == 0)
	s = format (s, "\n    %10s  %10s  %=30s %8s",
		    "next-index", "node-index", "Node", "Vectors");

      s = format (s, "\n    %=10u  %=10u  %=30v %=8llu", i, n->next_nodes[i],
		  pn->name, vec_elt (n->n_vectors_by_next_node, i));
    }

  if (vec_len (s) == 0)
    s = format (s, "\n    none");
  vlib_cli_output (vm, "\n  next nodes:%v\n", s);
  vec_reset_length (s);

  if (n->type == VLIB_NODE_TYPE_INTERNAL)
    {
      int j = 0;
      clib_bitmap_foreach (i, n->prev_node_bitmap)  {
	    vlib_node_t *pn = vlib_get_node (vm, i);
	    if (j++ % 3 == 0)
	      s = format (s, "\n    ");
	    s2 = format (s2, "%v (%u)", pn->name, i);
	    s = format (s, "%-35v", s2);
	    vec_reset_length (s2);
	  }

      if (vec_len (s) == 0)
	s = format (s, "\n    none");
      vlib_cli_output (vm, "\n  known previous nodes:%v\n", s);
      vec_reset_length (s);
      vec_free (s2);
    }

  if (!verbose)
    goto done;

  s = format (s, "\n%8s %=12s %=12s %=12s %=12s %=12s\n", "Thread", "Calls",
	      "Clocks", "Vectors", "Max Clock", "Max Vectors");
  vec_foreach_index (i, stats)
    s = format (s, "%=8u %=12lu %=12lu %=12lu %=12llu %=12llu\n", i, stats[i].calls,
		stats[i].clocks, stats[i].vectors, stats[i].max_clock, stats[i].max_clock_n);

  vlib_cli_output (vm, "%v", s);

done:

  vec_free (stats);
  vec_free (s);
  return 0;
}

VLIB_CLI_COMMAND (show_node_command, static) = {
  .path = "show node",
  .short_help = "Show a node",
  .args = CLI_ARGS (CLI_ONEOF ("which", 0, CLI_VALUE ("node", cli_type_node, .help = "node name"),
			       CLI_KEYWORD ("index", cli_type_u32, .help = "node index")),
		    CLI_FLAG ("counters", .help = "show the counters of the node"),
		    CLI_FLAG ("verbose", .help = "more details")),
  .handler = show_node,
  .is_mp_safe = 1,
  .is_structured = 1,
};

static clib_error_t *
set_node_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u32 node_index = cli_index (ctx, "node"), march_variant;
  unformat_input_t in;
  vlib_node_t *n;
  clib_error_t *err = 0;
  int ok;

  unformat_init_vector (&in, vec_dup (cli_get (ctx, "variant")->str));
  ok = unformat (&in, "%U", unformat_vlib_node_variant, &march_variant) &&
       unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);
  if (!ok)
    return clib_error_return (0, "unknown node function variant '%v'",
			      cli_get (ctx, "variant")->str);

  n = vlib_get_node (vm, node_index);

  if (n->node_fn_registrations == 0)
    {
      err = clib_error_return (0, "node doesn't have function variants");
      goto done;
    }

  if (vlib_node_set_march_variant (vm, node_index, march_variant))
    {
      vlib_node_fn_variant_t *v;
      v = vec_elt_at_index (vm->node_main.variants, march_variant);
      err = clib_error_return (0, "node function variant '%s' not found",
			       v->suffix);
      goto done;
    }


done:
  return err;
}

VLIB_CLI_COMMAND (set_node_fn_command, static) = {
  .path = "set node function",
  .short_help = "Set the function variant of a node",
  .args = CLI_ARGS (CLI_VALUE ("node", cli_type_node),
		    CLI_VALUE ("variant", cli_type_string, .help = "name of the function variant")),
  .handler = set_node_fn,
};

/* Dummy function to get us linked in. */
void
vlib_node_cli_reference (void)
{
}
