/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* cli.h: command line interface */

#ifndef included_vlib_cli_h
#define included_vlib_cli_h

#include <vppinfra/format.h>
#include <vppinfra/cli.h>
#include <vlib/log.h>

struct vlib_cli_command_t;

typedef struct
{
  u32 min_char;

  /* Indexed by name[position] - min_char. */
  uword **bitmaps;
} vlib_cli_parse_position_t;

typedef struct
{
  u8 *name;

  u32 index;
} vlib_cli_sub_command_t;

typedef struct
{
  u8 *name;

  u32 rule_index;

  u32 command_index;
} vlib_cli_sub_rule_t;

typedef struct
{
  char *name;
  char *short_help;
  char *long_help;

  /* Number of bytes in parsed data.  Zero for vector. */
  uword data_size;

  unformat_function_t *unformat_function;

  /* Opaque for unformat function. */
  uword unformat_function_arg[2];
} vlib_cli_parse_rule_t;

/* CLI command callback function. */
typedef clib_error_t *(vlib_cli_command_function_t)
  (struct vlib_main_t * vm,
   unformat_input_t * input, struct vlib_cli_command_t * cmd);

typedef struct vlib_cli_command_t
{
  /* Command path (e.g. "show something").
     Spaces delimit elements of path. */
  char *path;

  /* Short/long help strings. */
  char *short_help;
  char *long_help;

  /* Callback function. */
  vlib_cli_command_function_t *function;

  /* Opaque. */
  uword function_arg;

  /* Known MP-safe? */
  uword is_mp_safe;

  /* Can emit structured output, see vppinfra/cli.h. */
  u8 is_structured;

  /* Declarative command, see vppinfra/cli.h. A command with a handler is parsed
     using args and its function is set when the command is registered, a
     command which has a function is parsed by the function itself. */
  const cli_arg_t *args;
  clib_error_t *(*handler) (struct vlib_main_t *vm, cli_ctx_t *ctx);

  /* Sub commands for this command. */
  vlib_cli_sub_command_t *sub_commands;

  /* Hash table mapping name (e.g. last path element) to sub command index. */
  uword *sub_command_index_by_name;

  /* bitmap[p][c][i] says whether sub-command i has character
     c in position p. */
  vlib_cli_parse_position_t *sub_command_positions;

  /* Hash table mapping name (e.g. last path element) to sub rule index. */
  uword *sub_rule_index_by_name;

  /* Vector of possible parse rules for this path. */
  vlib_cli_sub_rule_t *sub_rules;

  /* List of CLI commands, built by constructors */
  struct vlib_cli_command_t *next_cli_command;

  /* Hit counter */
  u32 hit_counter;

  /* Index in the vector of all the commands, set when it is registered. */
  u32 index;
} vlib_cli_command_t;

typedef void (vlib_cli_output_function_t) (uword arg,
					   u8 * buffer, uword buffer_bytes);
typedef struct vlib_cli_main_t
{
  /* Vector of all known commands. Each of them is allocated on its own, so a
     pointer to a command stays valid when commands are registered later,
     for example while a command is running. */
  vlib_cli_command_t **commands;

  /* Hash table mapping normalized path to index into all_commands. */
  uword *command_index_by_path;

  /* registration list added by constructors */
  vlib_cli_command_t *cli_command_registrations;

  /* index vector, to sort commands, etc. */
  u32 *sort_vector;


  /* performance counter callback */
  void (**perf_counter_cbs)
    (struct vlib_cli_main_t *, u32 id, int before_or_after);
  void (**perf_counter_cbs_tmp)
    (struct vlib_cli_main_t *, u32 id, int before_or_after);

  /* the error being returned is from a declarative command */
  u8 error_from_declarative_command;

  /* cli log */
  vlib_log_class_t log;

} vlib_cli_main_t;

void vlib_cli_command_registration_helper (vlib_cli_command_t *x);

/* argument type for graph nodes, the value is the node index */
__clib_export extern cli_type_t cli_type_node;
/* v->u64 is the vlib_trace_filter_function_registration_t */
__clib_export extern cli_type_t cli_type_trace_filter_function;
/* v->u64 is the error index, <node>.<error> */
__clib_export extern cli_type_t cli_type_error;
/* v->str is /tmp/<name>, the name has no directories */
__clib_export extern cli_type_t cli_type_tmpfile;

/* shows the counters of a node, of all nodes if node_index is ~0 */
clib_error_t *vlib_node_counters_show (struct vlib_main_t *vm, cli_ctx_t *ctx, u32 node_index);

#ifndef CLIB_MARCH_VARIANT
#define VLIB_CLI_COMMAND(x, ...)                                              \
  __VA_ARGS__ vlib_cli_command_t x;                                           \
  static void __vlib_cli_command_registration_##x (void)                      \
    __attribute__ ((__constructor__));                                        \
  static void __vlib_cli_command_registration_##x (void)                      \
  {                                                                           \
    vlib_cli_command_registration_helper (&x);                                \
  }                                                                           \
  static void __vlib_cli_command_unregistration_##x (void)                    \
    __attribute__ ((__destructor__));                                         \
  static void __vlib_cli_command_unregistration_##x (void)                    \
  {                                                                           \
    vlib_global_main_t *vgm = vlib_get_global_main ();                        \
    vlib_cli_main_t *cm = &vgm->cli_main;                                     \
    VLIB_REMOVE_FROM_LINKED_LIST (cm->cli_command_registrations, &x,          \
				  next_cli_command);                          \
  }                                                                           \
  __VA_ARGS__ vlib_cli_command_t x
#else
/* create unused pointer to silence compiler warnings and get whole
   function optimized out */
#define VLIB_CLI_COMMAND(x,...)                                         \
static __clib_unused vlib_cli_command_t __clib_unused_##x
#endif

#define VLIB_CLI_PARSE_RULE(x) vlib_cli_parse_rule_t x
/* Output to current CLI connection. */
__clib_borrows __clib_format_fn (2) void vlib_cli_output (struct vlib_main_t *vm, char *fmt, ...);

/* Process CLI input. */
int vlib_cli_input (struct vlib_main_t *vm, unformat_input_t *input,
		    vlib_cli_output_function_t *function, uword function_arg);

clib_error_t *vlib_cli_register (struct vlib_main_t *vm, vlib_cli_command_t *c);
clib_error_t *vlib_cli_register_parse_rule (struct vlib_main_t *vm, vlib_cli_parse_rule_t *c);

unformat_function_t unformat_vlib_cli_line __clib_va_args ("unformat_input_t *");
uword unformat_vlib_cli_sub_input (unformat_input_t *i, va_list *args)
  __clib_va_args ("unformat_input_t *");

/* Return an vector of strings consisting of possible auto-completions
 * for a given input string */
u8 **vlib_cli_get_possible_completions (u8 *input_str);

/* Completion candidate: text replaces the last word of the input, help is an
 * optional description. Both are owned vectors. */
typedef cli_candidate_t vlib_cli_completion_t;

/* Return a vector of completion candidates for a given input string, this
 * includes argument completion for commands registered with
 * VLIB_CLI_COMMAND with a handler. Free with vlib_cli_completions_free (). */
__clib_returns_owned vlib_cli_completion_t *vlib_cli_get_completions (u8 *input_str);
void vlib_cli_completions_free (vlib_cli_completion_t *c);

#endif /* included_vlib_cli_h */
