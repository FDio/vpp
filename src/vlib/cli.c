/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015-2026 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* cli.c: command line interface */

#include <vlib/vlib.h>
#include <vlib/cli_decl.h>
#include <vlib/stats/stats.h>
#include <vlib/file.h>
#include <vlib/unix/unix.h>
#include <vlibapi/api.h>
#include <vppinfra/callback.h>
#include <vppinfra/cpu.h>
#include <vppinfra/elog.h>
#include <unistd.h>
#include <ctype.h>

/** \file src/vlib/cli.c Debug CLI Implementation
 */

static void *current_traced_heap;

/* Root of all show commands. */
VLIB_CLI_COMMAND (vlib_cli_show_command, static) = {
  .path = "show",
  .short_help = "Show commands",
};

/* Root of all clear commands. */
VLIB_CLI_COMMAND (vlib_cli_clear_command, static) = {
  .path = "clear",
  .short_help = "Clear commands",
};

/* Root of all set commands. */
VLIB_CLI_COMMAND (vlib_cli_set_command, static) = {
  .path = "set",
  .short_help = "Set commands",
};

/* Root of all test commands. */
VLIB_CLI_COMMAND (vlib_cli_test_command, static) = {
  .path = "test",
  .short_help = "Test commands",
};

/* Returns bitmap of commands which match key. */
static uword *
vlib_cli_sub_command_match (vlib_cli_command_t * c, unformat_input_t * input)
{
  int i, n;
  uword *match = 0;
  vlib_cli_parse_position_t *p;

  unformat_skip_white_space (input);

  for (i = 0;; i++)
    {
      uword k;

      k = unformat_get_input (input);
      switch (k)
	{
	case 'a' ... 'z':
	case 'A' ... 'Z':
	case '0' ... '9':
	case '-':
	case '_':
	  break;

	case ' ':
	case '\t':
	case '\r':
	case '\n':
	case UNFORMAT_END_OF_INPUT:
	  /* White space or end of input removes any non-white
	     matches that were before possible. */
	  if (i < vec_len (c->sub_command_positions)
	      && clib_bitmap_count_set_bits (match) > 1)
	    {
	      p = vec_elt_at_index (c->sub_command_positions, i);
	      for (n = 0; n < vec_len (p->bitmaps); n++)
		match = clib_bitmap_andnot (match, p->bitmaps[n]);
	    }
	  goto done;

	default:
	  unformat_put_input (input);
	  goto done;
	}

      if (i >= vec_len (c->sub_command_positions))
	{
	no_match:
	  clib_bitmap_free (match);
	  return 0;
	}

      p = vec_elt_at_index (c->sub_command_positions, i);
      if (vec_len (p->bitmaps) == 0)
	goto no_match;

      n = k - p->min_char;
      if (n < 0 || n >= vec_len (p->bitmaps))
	goto no_match;

      if (i == 0)
	match = clib_bitmap_dup (p->bitmaps[n]);
      else
	match = clib_bitmap_and (match, p->bitmaps[n]);

      if (clib_bitmap_is_zero (match))
	goto no_match;
    }

done:
  return match;
}

uword
unformat_vlib_cli_line (unformat_input_t *i, va_list *va)
{
  unformat_input_t *result = va_arg (*va, unformat_input_t *);
  u8 *line = 0;
  uword c;
  int skip;

next_line:
  skip = 0;

  /* skip leading whitespace if any */
  unformat_skip_white_space (i);

  if (unformat_is_eof (i))
    return 0;

  while ((c = unformat_get_input (i)) != UNFORMAT_END_OF_INPUT)
    {
      if (c == '\\')
	{
	  c = unformat_get_input (i);

	  if (c == '\n')
	    {
	      if (!skip)
		vec_add1 (line, '\n');
	      skip = 0;
	      continue;
	    }

	  if (!skip)
	    vec_add1 (line, '\\');

	  if (c == UNFORMAT_END_OF_INPUT)
	    break;

	  if (!skip)
	    vec_add1 (line, c);
	  continue;
	}

      if (c == '#')
	skip = 1;
      else if (c == '\n')
	break;

      if (!skip)
	vec_add1 (line, c);
    }

  if (line == 0)
    goto next_line;

  unformat_init_vector (result, line);
  return 1;
}

/* Looks for string based sub-input formatted { SUB-INPUT }. */
uword
unformat_vlib_cli_sub_input (unformat_input_t * i, va_list * args)
{
  unformat_input_t *sub_input = va_arg (*args, unformat_input_t *);
  u8 *s;
  uword c;

  while (1)
    {
      c = unformat_get_input (i);
      switch (c)
	{
	case ' ':
	case '\t':
	case '\n':
	case '\r':
	case '\f':
	  break;

	case '{':
	default:
	  /* Put back paren. */
	  if (c != UNFORMAT_END_OF_INPUT)
	    unformat_put_input (i);

	  if (c == '{' && unformat (i, "%v", &s))
	    {
	      unformat_init_vector (sub_input, s);
	      return 1;
	    }
	  return 0;
	}
    }
  return 0;
}

static vlib_cli_command_t *
get_sub_command (vlib_cli_main_t * cm, vlib_cli_command_t * parent, u32 si)
{
  vlib_cli_sub_command_t *s = vec_elt_at_index (parent->sub_commands, si);
  return *vec_elt_at_index (cm->commands, s->index);
}

static uword
unformat_vlib_cli_sub_command (unformat_input_t * i, va_list * args)
{
  vlib_main_t __clib_unused *vm = va_arg (*args, vlib_main_t *);
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_cli_command_t *c = va_arg (*args, vlib_cli_command_t *);
  vlib_cli_command_t **result = va_arg (*args, vlib_cli_command_t **);
  vlib_cli_main_t *cm = &vgm->cli_main;
  uword *match_bitmap, is_unique, index;

  match_bitmap = vlib_cli_sub_command_match (c, i);
  is_unique = clib_bitmap_count_set_bits (match_bitmap) == 1;
  index = ~0;
  if (is_unique)
    {
      index = clib_bitmap_first_set (match_bitmap);
      *result = get_sub_command (cm, c, index);
    }
  clib_bitmap_free (match_bitmap);

  return is_unique;
}

static int
vlib_cli_next_word_is_sub_command (vlib_cli_command_t *c, unformat_input_t *input)
{
  uword index = input->index, *match;
  int rv;

  match = vlib_cli_sub_command_match (c, input);
  rv = clib_bitmap_count_set_bits (match) == 1 && isspace (input->buffer[input->index - 1]);
  input->index = index;
  clib_bitmap_free (match);
  return rv;
}

static int
vlib_cli_cmp_strings (void *a1, void *a2)
{
  u8 *c1 = *(u8 **) a1;
  u8 *c2 = *(u8 **) a2;

  return vec_cmp (c1, c2);
}

/* Walks the command tree following the words of str. Returns the names
 * which complete the last word (not owned). If a command with arguments is reached and
 * its name is terminated by white space, *leaf is set to it and *rest to the
 * remaining text (owned), the caller completes the arguments. parent is set
 * to the command whose sub-commands are returned. */
static u8 **
vlib_cli_complete_path (u8 *str, vlib_cli_command_t **parent, vlib_cli_command_t **leaf, u8 **rest)
{
  vlib_cli_command_t *c;
  vlib_cli_sub_command_t *sc;
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_cli_main_t *vcm = &vgm->cli_main;
  uword *match_bitmap = 0;
  uword index, is_unique, help_next_level;
  u8 **result = 0;
  unformat_input_t input;
  unformat_init_vector (&input, vec_dup (str));
  c = *vec_elt_at_index (vcm->commands, 0);
  *parent = c;
  *leaf = 0;
  *rest = 0;

  /* remove trailing whitespace, except for one of them */
  while (vec_len (input.buffer) >= 2 &&
	 isspace (input.buffer[vec_len (input.buffer) - 1]) &&
	 isspace (input.buffer[vec_len (input.buffer) - 2]))
    {
      vec_del1 (input.buffer, vec_len (input.buffer) - 1);
    }

  /* if input is empty, directly return list of root commands */
  if (vec_len (input.buffer) == 0 ||
      (vec_len (input.buffer) == 1 && isspace (input.buffer[0])))
    {
      vec_foreach (sc, c->sub_commands)
      {
	vec_add1 (result, (u8 *) sc->name);
      }
      goto done;
    }

  /* add a trailing '?' so that vlib_cli_sub_command_match can find
   * all commands starting with the input string */
  vec_add1 (input.buffer, '?');

  while (1)
    {
      match_bitmap = vlib_cli_sub_command_match (c, &input);
      /* no match: return no result */
      if (match_bitmap == 0)
	{
	  goto done;
	}
      is_unique = clib_bitmap_count_set_bits (match_bitmap) == 1;
      /* unique match: try to step one subcommand level further */
      if (is_unique)
	{
	  index = clib_bitmap_first_set (match_bitmap);

	  /* command with arguments followed by white space: complete them */
	  if (input.index > 0 && isspace (input.buffer[input.index - 1]))
	    {
	      vlib_cli_command_t *next = get_sub_command (vcm, c, index);

	      if (next->handler && !vlib_cli_next_word_is_sub_command (next, &input))
		{
		  u32 n = vec_len (input.buffer) - 1 - input.index;

		  *leaf = next;
		  vec_add (*rest, input.buffer + input.index, n);
		  goto done;
		}
	    }

	  /* stop if no more input */
	  if (input.index >= vec_len (input.buffer) - 1)
	    {
	      break;
	    }

	  c = get_sub_command (vcm, c, index);
	  clib_bitmap_free (match_bitmap);
	  continue;
	}
      /* multiple matches: stop here, return all matches */
      break;
    }

  /* remove trailing '?' */
  vec_del1 (input.buffer, vec_len (input.buffer) - 1);

  /* if we have a space at the end of input, and a unique match,
   * autocomplete the next level of subcommands */
  help_next_level = (vec_len (str) == 0) || isspace (str[vec_len (str) - 1]);
  clib_bitmap_foreach (index, match_bitmap) {
    if (help_next_level && is_unique) {
	c = get_sub_command (vcm, c, index);
	vec_foreach (sc, c->sub_commands) {
	  vec_add1 (result, (u8*) sc->name);
	}
	goto done; /* break doesn't work in this macro-loop */
    }
    sc = &c->sub_commands[index];
    vec_add1(result, (u8*) sc->name);
  }

done:
  *parent = c;
  clib_bitmap_free (match_bitmap);
  unformat_free (&input);

  if (result)
    vec_sort_with_function (result, vlib_cli_cmp_strings);
  return result;
}

u8 **
vlib_cli_get_possible_completions (u8 *str)
{
  vlib_cli_command_t *parent, *leaf;
  u8 **result, *rest;

  result = vlib_cli_complete_path (str, &parent, &leaf, &rest);
  vec_free (rest);
  return result;
}

vlib_cli_completion_t *
vlib_cli_get_completions (u8 *str)
{
  vlib_cli_command_t *parent, *leaf;
  vlib_cli_completion_t *out = 0, *o;
  u8 **names, **n, *rest;

  names = vlib_cli_complete_path (str, &parent, &leaf, &rest);
  if (leaf)
    {
      vlib_cli_sub_command_t *sc;
      u32 start = 0, n = vec_len (rest);

      cli_complete_args (((vlib_cli_command_t *) leaf->function_arg)->args, rest, &out);

      /* a command with arguments can have legacy sub-commands */
      while (start < n && isspace (rest[start]))
	start++;
      for (u32 i = start; i < n; i++)
	if (isspace (rest[i]))
	  goto no_sub_commands;

      vec_foreach (sc, leaf->sub_commands)
	{
	  vlib_cli_command_t *sub =
	    *vec_elt_at_index (vlib_get_global_main ()->cli_main.commands, sc->index);

	  if (vec_len (sc->name) < n - start || memcmp (sc->name, rest + start, n - start))
	    continue;
	  vec_add2 (out, o, 1);
	  o->text = format (0, "%v", sc->name);
	  if (sub->short_help)
	    o->help = format (0, "%s", sub->short_help);
	}
    no_sub_commands:;
    }
  vec_free (rest);

  vec_foreach (n, names)
    {
      vlib_cli_sub_command_t *sc;
      vlib_cli_command_t *sub = 0;

      vec_foreach (sc, parent->sub_commands)
	if (sc->name == *n)
	  sub = *vec_elt_at_index (vlib_get_global_main ()->cli_main.commands, sc->index);

      vec_add2 (out, o, 1);
      o->text = format (0, "%v", *n);
      if (sub && sub->short_help)
	o->help = format (0, "%s", sub->short_help);
    }
  vec_free (names);
  return out;
}

static u8 *
format_vlib_cli_command_help (u8 * s, va_list * args)
{
  vlib_cli_command_t *c = va_arg (*args, vlib_cli_command_t *);
  int is_long = va_arg (*args, int);
  if (is_long && c->handler)
    {
      vlib_cli_command_t *cmd = (vlib_cli_command_t *) c->function_arg;

      s = format (s, "%U", format_cli_help, cmd->path, cmd->short_help, cmd->long_help, cmd->args);
    }
  else if (is_long && c->long_help)
    s = format (s, "%s", c->long_help);
  else if (c->short_help)
    s = format (s, "%s", c->short_help);
  else
    s = format (s, "%v commands", c->path);
  return s;
}

static u8 *
format_vlib_cli_path (u8 * s, va_list * args)
{
  u8 *path = va_arg (*args, u8 *);

  s = format (s, "%v", path);

  return s;
}

static vlib_cli_command_t *
all_subs (vlib_cli_main_t * cm, vlib_cli_command_t * subs, u32 command_index)
{
  vlib_cli_command_t *c = *vec_elt_at_index (cm->commands, command_index);
  vlib_cli_sub_command_t *sc;

  if (c->function)
    vec_add1 (subs, c[0]);

  vec_foreach (sc, c->sub_commands) subs = all_subs (cm, subs, sc->index);

  return subs;
}

static int
vlib_cli_cmp_rule (void *a1, void *a2)
{
  vlib_cli_sub_rule_t *r1 = a1;
  vlib_cli_sub_rule_t *r2 = a2;

  return vec_cmp (r1->name, r2->name);
}

static int
vlib_cli_cmp_command (void *a1, void *a2)
{
  vlib_cli_command_t *c1 = a1;
  vlib_cli_command_t *c2 = a2;

  return vec_cmp (c1->path, c2->path);
}

static clib_error_t *
vlib_cli_dispatch_sub_commands (vlib_main_t * vm,
				vlib_cli_main_t * cm,
				unformat_input_t * input,
				uword parent_command_index)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_cli_command_t *parent, *c;
  clib_error_t *error = 0;
  unformat_input_t sub_input;
  u8 *string;
  uword is_main_dispatch = cm == &vgm->cli_main;

  parent = *vec_elt_at_index (cm->commands, parent_command_index);
  if (is_main_dispatch && unformat (input, "help"))
    {
      uword help_at_end_of_line, i;

      help_at_end_of_line =
	unformat_check_input (input) == UNFORMAT_END_OF_INPUT;
      while (1)
	{
	  c = parent;
	  if (unformat_user
	      (input, unformat_vlib_cli_sub_command, vm, c, &parent))
	    ;

	  else if (!(unformat_check_input (input) == UNFORMAT_END_OF_INPUT))
	    goto unknown;

	  else
	    break;
	}

      /* help SUB-COMMAND => long format help.
         "help" at end of line: show all commands. */
      if (!help_at_end_of_line)
	vlib_cli_output (vm, "%U", format_vlib_cli_command_help, c,
			 /* is_long */ 1);

      else if (vec_len (c->sub_commands) == 0)
	vlib_cli_output (vm, "%v: no sub-commands", c->path);

      else
	{
	  vlib_cli_sub_rule_t *sr, *subs = 0;
	  vlib_cli_sub_command_t *sc;

	  vec_foreach (sc, c->sub_commands)
	  {
	    vec_add2 (subs, sr, 1);
	    sr->name = sc->name;
	    sr->command_index = sc->index;
	    sr->rule_index = ~0;
	  }

	  vec_sort_with_function (subs, vlib_cli_cmp_rule);

	  for (i = 0; i < vec_len (subs); i++)
	    {
	      vlib_cli_command_t *d;

	      d = *vec_elt_at_index (cm->commands, subs[i].command_index);
	      vlib_cli_output
		(vm, "  %-30v %U", subs[i].name,
		 format_vlib_cli_command_help, d, /* is_long */ 0);
	    }

	  vec_free (subs);
	}
    }

  else if (is_main_dispatch
	   && (unformat (input, "choices") || unformat (input, "?")))
    {
      vlib_cli_command_t *sub, *subs;

      subs = all_subs (cm, 0, parent_command_index);
      vec_sort_with_function (subs, vlib_cli_cmp_command);
      vec_foreach (sub, subs)
	vlib_cli_output (vm, "  %-40U %U",
			 format_vlib_cli_path, sub->path,
			 format_vlib_cli_command_help, sub, /* is_long */ 0);
      vec_free (subs);
    }

  else if (unformat (input, "comment %v", &string))
    {
      vec_free (string);
    }

  else if (unformat (input, "vpplog %v", &string))
    {
      int i;
      /*
       * Delete leading whitespace, so "vpplog { this and that }"
       * and "vpplog this" line up nicely.
       */
      for (i = 0; i < vec_len (string); i++)
	if (string[i] != ' ')
	  break;
      if (i > 0)
	vec_delete (string, i, 0);

      vlib_log_notice (cm->log, "CLI: %v", string);
      vec_free (string);
    }

  else if (unformat (input, "uncomment %U",
		     unformat_vlib_cli_sub_input, &sub_input))
    {
      error =
	vlib_cli_dispatch_sub_commands (vm, cm, &sub_input,
					parent_command_index);
      unformat_free (&sub_input);
    }
  else if (unformat (input, "leak-check %U",
		     unformat_vlib_cli_sub_input, &sub_input))
    {
      u8 *leak_report;
      if (current_traced_heap)
	{
	  void *oldheap;
	  oldheap = clib_mem_set_heap (current_traced_heap);
	  clib_mem_trace (0);
	  clib_mem_set_heap (oldheap);
	  current_traced_heap = 0;
	}
      clib_mem_trace (1);
      error =
	vlib_cli_dispatch_sub_commands (vm, cm, &sub_input,
					parent_command_index);
      unformat_free (&sub_input);

      /* Otherwise, the clib_error_t shows up as a leak... */
      if (error)
	{
	  vlib_cli_output (vm, "%v", error->what);
	  clib_error_free (error);
	  error = 0;
	}

      (void) clib_mem_trace_enable_disable (0);
      leak_report = format (0, "%U", format_clib_mem_heap, NULL, 1 /* verbose, i.e. print leaks */);
      clib_mem_trace (0);
      vlib_cli_output (vm, "%v", leak_report);
      vec_free (leak_report);
    }

  else
    if (unformat_user (input, unformat_vlib_cli_sub_command, vm, parent, &c))
    {
      unformat_input_t *si;
      uword has_sub_commands =
	vec_len (c->sub_commands) + vec_len (c->sub_rules) > 0;

      si = input;
      if (unformat_user (input, unformat_vlib_cli_sub_input, &sub_input))
	si = &sub_input;

      if (has_sub_commands)
	error = vlib_cli_dispatch_sub_commands (vm, cm, si, c->index);

      /* An error of a declarative sub-command is its own, it does not mean that
       * the function of the parent command should handle the line instead. */
      if (has_sub_commands && (!error || cm->error_from_declarative_command))
	/* Found valid sub-command. */ ;

      else if (c->function)
	{
	  clib_error_t *c_error;

	  /* Skip white space for benefit of called function. */
	  unformat_skip_white_space (si);

	  if (unformat (si, "?"))
	    {
	      if (c->handler)
		vlib_cli_output (vm, "%U", format_vlib_cli_command_help, c,
				 /* is_long */ 1);
	      else
		vlib_cli_output (vm, "  %-40U %U", format_vlib_cli_path, c->path,
				 format_vlib_cli_command_help, c, /* is_long */
				 0);
	    }
	  else
	    {
	      if (PREDICT_FALSE (vm->elog_trace_cli_commands))
		{
                  ELOG_TYPE_DECLARE (e) =
                    {
                      .format = "cli-cmd: %s",
                      .format_args = "T4",
                    };
		  struct
		  {
		    u32 c;
		  } *ed;
		  ed = ELOG_DATA (vlib_get_elog_main (), e);
		  ed->c = elog_string (vlib_get_elog_main (), "%v", c->path);
		}

	      if (!c->is_mp_safe)
		vlib_worker_thread_barrier_sync (vm);
	      if (PREDICT_FALSE (vec_len (cm->perf_counter_cbs) != 0))
		clib_call_callbacks (cm->perf_counter_cbs, cm, c->index, 0 /* before */);

	      /* a declarative command takes one line, in braces its arguments
	       * can be on several lines */
	      if (c->handler && si == &sub_input)
		for (u8 *p = sub_input.buffer; p < vec_end (sub_input.buffer); p++)
		  if (p[0] == '\n')
		    p[0] = ' ';

	      c->hit_counter++;
	      c_error = vlib_cli_call_function (vm, si, c);
	      cm->error_from_declarative_command = c->handler && c_error;

	      if (PREDICT_FALSE (vec_len (cm->perf_counter_cbs) != 0))
		clib_call_callbacks (cm->perf_counter_cbs, cm, c->index, 1 /* after */);
	      if (!c->is_mp_safe)
		vlib_worker_thread_barrier_release (vm);

	      if (PREDICT_FALSE (vm->elog_trace_cli_commands))
		{
                  ELOG_TYPE_DECLARE (e) =
                    {
                      .format = "cli-cmd: %s %s",
                      .format_args = "T4T4",
                    };
		  struct
		  {
		    u32 c, err;
		  } *ed;
		  ed = ELOG_DATA (vlib_get_elog_main (), e);
		  ed->c = elog_string (vlib_get_elog_main (), "%v", c->path);
		  if (c_error)
		    {
		      vec_add1 (c_error->what, 0);
		      ed->err = elog_string (vlib_get_elog_main (),
					     (char *) c_error->what);
		      vec_dec_len (c_error->what, 1);
		    }
		  else
		    ed->err = elog_string (vlib_get_elog_main (), "OK");
		}

	      if (c_error)
		{
		  error =
		    clib_error_return (0, "%v: %v", c->path, c_error->what);
		  clib_error_free (c_error);
		  /* Free sub input. */
		  if (si != input)
		    unformat_free (si);

		  return error;
		}
	    }

	  /* Free any previous error. */
	  clib_error_free (error);
	}

      else if (!error)
	error = clib_error_return (0, "%v: no sub-commands", c->path);

      /* Free sub input. */
      if (si != input)
	unformat_free (si);
    }

  else
    goto unknown;

  return error;

unknown:
  if (parent->path)
    return clib_error_return (0, "%v: unknown input `%U'", parent->path,
			      format_unformat_error, input);
  else
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);
}


void vlib_unix_error_report (vlib_main_t *, clib_error_t *)
  __attribute__ ((weak));

void
vlib_unix_error_report (vlib_main_t * vm, clib_error_t * error)
{
}

/* Process CLI input. */
int
vlib_cli_input (vlib_main_t * vm,
		unformat_input_t * input,
		vlib_cli_output_function_t * function, uword function_arg)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_process_t *cp = vlib_get_current_process (vm);
  clib_error_t *error;
  vlib_cli_output_function_t *save_function;
  uword save_function_arg;
  int rv = 0;

  save_function = cp->output_function;
  save_function_arg = cp->output_function_arg;

  cp->output_function = function;
  cp->output_function_arg = function_arg;

  vgm->cli_main.error_from_declarative_command = 0;

  do
    {
      error = vlib_cli_dispatch_sub_commands (vm, &vgm->cli_main, input,
					      /* parent */ 0);
    }
  while (!error && !unformat (input, "%U", unformat_eof));

  if (error)
    {
      vlib_cli_output (vm, "%v", error->what);
      vlib_unix_error_report (vm, error);
      /* clib_error_return is unfortunately often called with a '0'
         return code */
      rv = error->code != 0 ? error->code : -1;
      clib_error_free (error);
    }

  cp->output_function = save_function;
  cp->output_function_arg = save_function_arg;
  return rv;
}

/* Output to current CLI connection. */
void
vlib_cli_output (vlib_main_t * vm, char *fmt, ...)
{
  vlib_process_t *cp = vlib_get_current_process (vm);
  va_list va;
  u8 *s;

  va_start (va, fmt);
  s = va_format (0, fmt, &va);
  va_end (va);

  /* some format functions might return 0
   * e.g. show int addr */
  if (NULL == s)
    return;

  /* Terminate with \n if not present. */
  if (vec_len (s) > 0 && s[vec_len (s) - 1] != '\n')
    vec_add1 (s, '\n');

  if ((!cp) || (!cp->output_function))
    fformat (stdout, "%v", s);
  else
    cp->output_function (cp->output_function_arg, s, vec_len (s));

  vec_free (s);
}

static clib_error_t *
show_memory_usage (vlib_main_t *vm, cli_ctx_t *ctx)
{
  clib_mem_main_t *mm = &clib_mem_main;
  int verbose = cli_flag (ctx, "verbose");
  int api_segment = cli_flag (ctx, "api-segment");
  int stats_segment = cli_flag (ctx, "stats-segment");
  int main_heap = cli_flag (ctx, "main-heap");
  int map = cli_flag (ctx, "map");
  uword clib_mem_trace_enable_disable (uword enable);
  styled_text_output_t output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN;
  uword was_enabled;

  if ((api_segment + stats_segment + main_heap + map) == 0)
    {
      was_enabled = clib_mem_trace_enable_disable (0);
      vec_foreach_pointer (h, clib_mem_main.heaps)
	{
	  styled_text_t st = {
	    .output = output,
	  };

	  styled_text_add (&st, "%T\n\n", styled_format_clib_mem_heap, h, 1 + verbose);
	  vlib_cli_output (vm, "%U", format_styled_text, &st);
	  styled_text_free (&st);
	}

      clib_mem_trace_enable_disable (was_enabled);
      return 0;
    }

  if (api_segment)
    {
      void *oldheap = vl_msg_push_heap ();
      was_enabled = clib_mem_trace_enable_disable (0);
      u8 *s_in_svm = format (0, "%U\n", format_clib_mem_heap, NULL, 1);
      vl_msg_pop_heap (oldheap);
      u8 *s = vec_dup (s_in_svm);

      oldheap = vl_msg_push_heap ();
      vec_free (s_in_svm);
      clib_mem_trace_enable_disable (was_enabled);
      vl_msg_pop_heap (oldheap);
      vlib_cli_output (vm, "API segment");
      vlib_cli_output (vm, "%v", s);
      vec_free (s);
    }
  if (stats_segment)
    {
      void *oldheap = vlib_stats_set_heap ();
      was_enabled = clib_mem_trace_enable_disable (0);
      u8 *s_in_svm = format (0, "%U\n", format_clib_mem_heap, NULL, 1);
      if (oldheap)
	clib_mem_set_heap (oldheap);
      u8 *s = vec_dup (s_in_svm);

      oldheap = vlib_stats_set_heap ();
      vec_free (s_in_svm);
      if (oldheap)
	{
	  clib_mem_trace_enable_disable (was_enabled);
	  clib_mem_set_heap (oldheap);
	}
      vlib_cli_output (vm, "Stats segment");
      vlib_cli_output (vm, "%v", s);
      vec_free (s);
    }


  {
    if (main_heap)
      {
	styled_text_t st = {
	  .output = output,
	};

	was_enabled = clib_mem_trace_enable_disable (0);

	styled_text_add (&st, "  %T\n", styled_format_clib_mem_heap, mm->main_heap,
			 verbose ? 2 : 0);
	vlib_cli_output (vm, "%U", format_styled_text, &st);
	styled_text_free (&st);

	/* Restore the trace flag */
	clib_mem_trace_enable_disable (was_enabled);
      }
    if (map)
      {
	clib_mem_page_stats_t stats = { };
	clib_mem_vm_map_hdr_t *hdr = 0;
	u8 *s = 0;
	int numa = -1;

	s = format (s, "\n%-16s%7s%5s%7s%7s",
		    "StartAddr", "size", "FD", "PageSz", "Pages");
	while ((numa = vlib_mem_get_next_numa_node (numa)) != -1)
	  s = format (s, " Numa%u", numa);
	s = format (s, " NotPop");
	s = format (s, " Name");
	vlib_cli_output (vm, "%v", s);
	vec_reset_length (s);

	while ((hdr = clib_mem_vm_get_next_map_hdr (hdr)))
	  {
	    clib_mem_get_page_stats ((void *) hdr->base_addr,
				     hdr->log2_page_sz, hdr->num_pages,
				     &stats);
	    s = format (s, "%016lx%7U",
			hdr->base_addr, format_memory_size,
			hdr->num_pages << hdr->log2_page_sz);

	    if (hdr->fd != -1)
	      s = format (s, "%5d", hdr->fd);
	    else
	      s = format (s, "%5s", " ");

	    s = format (s, "%7U%7lu",
			format_log2_page_size, hdr->log2_page_sz,
			hdr->num_pages);
	    while ((numa = vlib_mem_get_next_numa_node (numa)) != -1)
	      s = format (s, "%6lu", stats.per_numa[numa]);
	    s = format (s, "%7lu", stats.not_populated);
	    s = format (s, " %s", hdr->name);
	    vlib_cli_output (vm, "%v", s);
	    vec_reset_length (s);
	  }
	vec_free (s);
      }
  }
  return 0;
}

VLIB_CLI_COMMAND (show_memory_usage_command, static) = {
  .path = "show memory",
  .short_help = "Show memory usage of the heaps",
  .args = CLI_ARGS (CLI_FLAG ("api-segment", .help = "API segment"),
		    CLI_FLAG ("stats-segment", .help = "stats segment"),
		    CLI_FLAG ("main-heap", .help = "main heap"),
		    CLI_FLAG ("map", .help = "memory maps"),
		    CLI_FLAG ("verbose", .help = "more details")),
  .handler = show_memory_usage,
};

static clib_error_t *
show_cpu (vlib_main_t *vm, cli_ctx_t *ctx)
{
#define _(a,b,c) vlib_cli_output (vm, "%-25s " b, a ":", c);
  _("Model name", "%U", format_cpu_model_name);
  _("Microarch model (family)", "%U", format_cpu_uarch);
  _("Flags", "%U", format_cpu_flags);
  _ ("Base frequency", "%.4f GHz",
     ((f64) vm->clib_time.clocks_per_second) * 1e-9);
#undef _
  return 0;
}

/*?
 * Displays various information about the CPU.
 *
 * @cliexpar
 * @cliexstart{show cpu}
 * Model name:               Intel(R) Xeon(R) CPU E5-2667 v4 @ 3.20GHz
 * Microarchitecture:        Broadwell (Broadwell-EP/EX)
 * Flags:                    sse3 ssse3 sse41 sse42 avx avx2 aes
 * Base Frequency:           3.20 GHz
 * @cliexend
?*/
VLIB_CLI_COMMAND (show_cpu_command, static) = {
  .path = "show cpu",
  .short_help = "Show cpu information",
  .handler = show_cpu,
};

static clib_error_t *
enable_disable_memory_trace (vlib_main_t *vm, cli_ctx_t *ctx)
{
  int enable = cli_index (ctx, "state") != 0;
  int api_segment = cli_flag (ctx, "api-segment");
  int stats_segment = cli_flag (ctx, "stats-segment");
  int main_heap = cli_flag (ctx, "main-heap");
  void *oldheap;

  if ((api_segment + stats_segment + main_heap + (enable == 0)) == 0)
    {
      return clib_error_return (
	0, "Need one of main-heap, stats-segment, api-segment,\n"
	   "or disable");
    }

  /* Turn off current trace, if any */
  if (current_traced_heap)
    {
      void *oldheap;
      oldheap = clib_mem_set_heap (current_traced_heap);
      clib_mem_trace (0);
      clib_mem_set_heap (oldheap);
      current_traced_heap = 0;
    }

  if (enable == 0)
    return 0;

  /* API segment */
  if (api_segment)
    {
      oldheap = vl_msg_push_heap ();
      current_traced_heap = clib_mem_get_heap ();
      clib_mem_trace (1);
      vl_msg_pop_heap (oldheap);

    }

  /* Stats segment */
  if (stats_segment)
    {
      oldheap = vlib_stats_set_heap ();
      current_traced_heap = clib_mem_get_heap ();
      clib_mem_trace (stats_segment);
      /* We don't want to call vlib_stats_pop_heap... */
      if (oldheap)
	clib_mem_set_heap (oldheap);
    }

  /* main_heap */
  if (main_heap)
    {
      current_traced_heap = clib_mem_get_heap ();
      clib_mem_trace (main_heap);
    }

  return 0;
}

VLIB_CLI_COMMAND (enable_disable_memory_trace_command, static) = {
  .path = "memory-trace",
  .short_help = "Trace memory allocations of a heap",
  .args = CLI_ARGS (CLI_VALUE ("state", cli_type_bool, .flags = CLI_F_OPTIONAL),
		    CLI_FLAG ("api-segment", .help = "trace the API segment"),
		    CLI_FLAG ("stats-segment", .help = "trace the stats segment"),
		    CLI_FLAG ("main-heap", .help = "trace the main heap")),
  .handler = enable_disable_memory_trace,
};

static clib_error_t *
save_memory_trace (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *filename = cli_get (ctx, "filename");
  char *file = (char *) format (0, "%v%c", filename->str, 0), *chroot_file;
  uword was_enabled;
  clib_mem_trace_t *t, *mem_traces = 0;
  clib_json_text_t j;
  int i;
  FILE *fp;
  u8 *json_str;

  /* Release the parser's temporary filename before taking the snapshot. */
  vec_free (filename->str);

  /* It's fairly hard to get "../oopsie" through unformat; just in case */
  if (strstr (file, "..") || strchr (file, '/'))
    {
      vlib_cli_output (vm, "illegal characters in filename '%s'", file);
      vec_free (file);
      return 0;
    }
  chroot_file = (char *) format (0, "/tmp/%s%c", file, 0);
  vec_free (file);
  fp = fopen ((char *) chroot_file, "w");
  if (fp == NULL)
    {
      vlib_cli_output (vm, "couldn't open output file '%s'", chroot_file);
      vec_free (chroot_file);
      return 0;
    }

  was_enabled = clib_mem_trace_enable_disable (0);
  vlib_cli_output (vm, "Saving trace to '%s'", chroot_file);
  mem_traces = clib_mem_trace_dup (current_traced_heap);
  clib_json_init (&j);
  clib_json_add_array (&j, 0);
  vec_foreach (t, mem_traces)
    {
      /* Skip over free elements. */
      if (t->n_allocations == 0)
	continue;

      clib_json_add_object (&j, 0);
      clib_json_add_number (&j, "count", t->n_allocations);
      clib_json_add_number (&j, "bytes", t->n_bytes);
      clib_json_add_string (&j, "sample", "%p", t->offset);
      clib_json_add_array (&j, "traceback");
      for (i = 0; i < ARRAY_LEN (t->callers) && t->callers[i]; i++)
#if defined(CLIB_UNIX) && !defined(__APPLE__)
	clib_json_add_string (&j, 0, "%U", format_clib_elf_symbol_with_address, t->callers[i]);
#else
	clib_json_add_string (&j, 0, "%p", t->callers[i]);
#endif
      clib_json_parent (&j);
      clib_json_parent (&j);
    }

  clib_json_set_indent (&j, 0);
  json_str = format (0, "%U", format_clib_json_text, &j);
  clib_json_free (&j);
  fwrite (json_str, 1, vec_len (json_str), fp);
  fclose (fp);
  vec_free (json_str);

  vec_free (mem_traces);
  clib_mem_trace_enable_disable (was_enabled);

  vec_free (chroot_file);

  return 0;
}

/*?
 * Save memory traces of the currently traced heap in JSON format to file.
 * Only filename can be specified, path is fixed (/tmp/<filename>).
 *
 * @cliexpar
 * @cliexcmd{save memory-trace mem_trace.json}
?*/
VLIB_CLI_COMMAND (save_memory_trace_command, static) = {
  .path = "save memory-trace",
  .short_help = "Save the memory traces of the traced heap as JSON to /tmp/<filename>",
  .args = CLI_ARGS (CLI_VALUE ("filename", cli_type_string)),
  .handler = save_memory_trace,
};

static clib_error_t *
restart_cmd_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  clib_file_main_t *fm = &file_main;

  /* environ(7) does not indicate a header for this */
  extern char **environ;

  /* Close all known open files */
  pool_foreach_pointer (f, fm->file_pool)
    {
      if (f->file_descriptor > 2)
        close(f->file_descriptor);
    }

  /* Exec ourself */
  if (execve ((void *) vgm->argv[0], (char **) vgm->argv, environ))
    return clib_error_return_unix (0, "execve failed");

  return 0;
}

VLIB_CLI_COMMAND (restart_cmd, static) = {
  .path = "restart",
  .short_help = "restart process",
  .handler = restart_cmd_fn,
};

#ifdef TEST_CODE
/*
 * A trivial test harness to verify the per-process output_function
 * is working correcty.
 */

static clib_error_t *
sleep_ten_seconds (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u16 i;
  u16 my_id = rand ();

  vlib_cli_output (vm, "Starting 10 seconds sleep with id %u\n", my_id);

  for (i = 0; i < 10; i++)
    {
      vlib_process_wait_for_event_or_clock (vm, 1.0);
      vlib_cli_output (vm, "Iteration number %u, my id: %u\n", i, my_id);
    }
  vlib_cli_output (vm, "Done with sleep with id %u\n", my_id);
  return 0;
}

VLIB_CLI_COMMAND (ping_command, static) = {
  .path = "test sleep",
  .handler = sleep_ten_seconds,
  .short_help = "Sleep for 10 seconds",
};
#endif /* ifdef TEST_CODE */

static uword
vlib_cli_normalize_path (char *input, char **result)
{
  char *i = input;
  char *s = 0;
  uword l = 0;
  uword index_of_last_space = ~0;

  while (*i != 0)
    {
      u8 c = *i++;
      /* Multiple white space -> single space. */
      switch (c)
	{
	case ' ':
	case '\t':
	case '\n':
	case '\r':
	  if (l > 0 && s[l - 1] != ' ')
	    {
	      vec_add1 (s, ' ');
	      l++;
	    }
	  break;

	default:
	  if (l > 0 && s[l - 1] == ' ')
	    index_of_last_space = vec_len (s);
	  vec_add1 (s, c);
	  l++;
	  break;
	}
    }

  /* Remove any extra space at end. */
  if (l > 0 && s[l - 1] == ' ')
    vec_dec_len (s, 1);

  *result = s;
  return index_of_last_space;
}

always_inline uword
parent_path_len (char *path)
{
  word i;
  for (i = vec_len (path) - 1; i >= 0; i--)
    {
      if (path[i] == ' ')
	return i;
    }
  return ~0;
}

static void
add_sub_command (vlib_cli_main_t * cm, uword parent_index, uword child_index)
{
  vlib_cli_command_t *p, *c;
  vlib_cli_sub_command_t *sub_c;
  u8 *sub_name;
  word i, l;

  p = *vec_elt_at_index (cm->commands, parent_index);
  c = *vec_elt_at_index (cm->commands, child_index);

  l = parent_path_len (c->path);
  if (l == ~0)
    sub_name = vec_dup ((u8 *) c->path);
  else
    {
      ASSERT (l + 1 < vec_len (c->path));
      sub_name = 0;
      vec_add (sub_name, c->path + l + 1, vec_len (c->path) - (l + 1));
    }

  /* "Can't happen," check mainly to shut up coverity */
  ALWAYS_ASSERT (sub_name != 0);

  if (sub_name[0] == '%')
    {
      uword *q;
      vlib_cli_sub_rule_t *sr;

      /* Remove %. */
      vec_delete (sub_name, 1, 0);

      if (!p->sub_rule_index_by_name)
	p->sub_rule_index_by_name = hash_create_vec ( /* initial length */ 32,
						     sizeof (sub_name[0]),
						     sizeof (uword));
      q = hash_get_mem (p->sub_rule_index_by_name, sub_name);
      if (q)
	{
	  sr = vec_elt_at_index (p->sub_rules, q[0]);
	  ASSERT (sr->command_index == child_index);
	  return;
	}

      hash_set_mem (p->sub_rule_index_by_name, sub_name,
		    vec_len (p->sub_rules));
      vec_add2 (p->sub_rules, sr, 1);
      sr->name = sub_name;
      sr->rule_index = sr - p->sub_rules;
      sr->command_index = child_index;
      return;
    }

  if (!p->sub_command_index_by_name)
    p->sub_command_index_by_name = hash_create_vec ( /* initial length */ 32,
						    sizeof (c->path[0]),
						    sizeof (uword));

  /* Check if sub-command has already been created. */
  if (hash_get_mem (p->sub_command_index_by_name, sub_name))
    {
      vec_free (sub_name);
      return;
    }

  vec_add2 (p->sub_commands, sub_c, 1);
  sub_c->index = child_index;
  sub_c->name = sub_name;
  hash_set_mem (p->sub_command_index_by_name, sub_c->name,
		sub_c - p->sub_commands);

  vec_validate (p->sub_command_positions, vec_len (sub_c->name) - 1);
  for (i = 0; i < vec_len (sub_c->name); i++)
    {
      int n;
      vlib_cli_parse_position_t *pos;

      pos = vec_elt_at_index (p->sub_command_positions, i);

      if (!pos->bitmaps)
	pos->min_char = sub_c->name[i];

      n = sub_c->name[i] - pos->min_char;
      if (n < 0)
	{
	  pos->min_char = sub_c->name[i];
	  vec_insert (pos->bitmaps, -n, 0);
	  n = 0;
	}

      vec_validate (pos->bitmaps, n);
      pos->bitmaps[n] =
	clib_bitmap_ori (pos->bitmaps[n], sub_c - p->sub_commands);
    }
}

static vlib_cli_command_t *
vlib_cli_alloc_command (vlib_cli_main_t *cm)
{
  vlib_cli_command_t *c = clib_mem_alloc (sizeof (*c));

  clib_memset (c, 0, sizeof (*c));
  c->index = vec_len (cm->commands);
  vec_add1 (cm->commands, c);
  return c;
}

static void
vlib_cli_make_parent (vlib_cli_main_t * cm, uword ci)
{
  uword p_len, pi, *p;
  char *p_path;
  vlib_cli_command_t *c, *parent;

  /* Root command (index 0) should have already been added. */
  ASSERT (vec_len (cm->commands) > 0);

  c = *vec_elt_at_index (cm->commands, ci);
  p_len = parent_path_len (c->path);

  /* No space?  Parent is root command. */
  if (p_len == ~0)
    {
      add_sub_command (cm, 0, ci);
      return;
    }

  p_path = 0;
  vec_add (p_path, c->path, p_len);

  p = hash_get_mem (cm->command_index_by_path, p_path);

  /* Parent exists? */
  if (!p)
    {
      /* Parent does not exist; create it. */
      parent = vlib_cli_alloc_command (cm);
      parent->path = p_path;
      hash_set_mem (cm->command_index_by_path, parent->path, parent->index);
      pi = parent->index;
    }
  else
    {
      pi = p[0];
      vec_free (p_path);
    }

  add_sub_command (cm, pi, ci);

  /* Create parent's parent. */
  if (!p)
    vlib_cli_make_parent (cm, pi);
}

always_inline uword
vlib_cli_command_is_empty (vlib_cli_command_t * c)
{
  return (c->long_help == 0 && c->short_help == 0 && c->function == 0);
}

void
vlib_cli_command_registration_helper (vlib_cli_command_t *x)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_cli_main_t *cm = &vgm->cli_main;

  if (x->handler)
    {
      ASSERT (x->function == 0);
      x->function = cli_dispatch;
      x->function_arg = (uword) x;
    }
  x->next_cli_command = cm->cli_command_registrations;
  cm->cli_command_registrations = x;
  if (cm->command_index_by_path)
    {
      clib_error_t *error = vlib_cli_register (vgm->vlib_mains[0], x);
      clib_error_report (error);
    }
}

clib_error_t *
vlib_cli_register (vlib_main_t * vm, vlib_cli_command_t * c)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_cli_main_t *cm = &vgm->cli_main;
  clib_error_t *error = 0;
  vlib_cli_command_t *n;
  uword ci, *p;
  char *normalized_path;

  if ((error = vlib_call_init_function (vm, vlib_cli_init)))
    return error;

  (void) vlib_cli_normalize_path (c->path, &normalized_path);

  if (!cm->command_index_by_path)
    cm->command_index_by_path = hash_create_vec ( /* initial length */ 32,
						 sizeof (c->path[0]),
						 sizeof (uword));

  /* See if command already exists with given path. */
  p = hash_get_mem (cm->command_index_by_path, normalized_path);
  if (p)
    {
      vlib_cli_command_t *d;

      ci = p[0];
      d = *vec_elt_at_index (cm->commands, ci);

      /* If existing command was created via vlib_cli_make_parent
	 replaced it with callers data. */
      if (vlib_cli_command_is_empty (d))
	{
	  vlib_cli_command_t save = d[0];

	  ASSERT (!vlib_cli_command_is_empty (c));

	  /* Copy callers fields. */
	  d[0] = c[0];

	  /* Save internal fields. */
	  d->path = save.path;
	  d->index = save.index;
	  d->sub_commands = save.sub_commands;
	  d->sub_command_index_by_name = save.sub_command_index_by_name;
	  d->sub_command_positions = save.sub_command_positions;
	  d->sub_rules = save.sub_rules;
	}
      else
	error =
	  clib_error_return (0, "duplicate command name with path %v",
			     normalized_path);

      vec_free (normalized_path);
      if (error)
	return error;
    }
  else
    {
      /* Command does not exist: create it. */

      /* Add root command (index 0). */
      if (vec_len (cm->commands) == 0)
	{
	  /* Create command with index 0; path is empty string. */
	  vlib_cli_alloc_command (cm);
	}

      ci = vec_len (cm->commands);
      hash_set_mem (cm->command_index_by_path, normalized_path, ci);
      n = vlib_cli_alloc_command (cm);
      *n = c[0];
      n->index = ci;
      c = n;
      c->path = normalized_path;

      /* Don't inherit from registration. */
      c->sub_commands = 0;
      c->sub_command_index_by_name = 0;
      c->sub_command_positions = 0;
    }

  vlib_cli_make_parent (cm, ci);
  return 0;
}

#if 0
/* $$$ turn back on again someday, maybe */
clib_error_t *
vlib_cli_register_parse_rule (vlib_main_t * vm, vlib_cli_parse_rule_t * r_reg)
{
  vlib_cli_main_t *cm = &vm->cli_main;
  vlib_cli_parse_rule_t *r;
  clib_error_t *error = 0;
  u8 *r_name;
  uword *p;

  if (!cm->parse_rule_index_by_name)
    cm->parse_rule_index_by_name = hash_create_vec ( /* initial length */ 32,
						    sizeof (r->name[0]),
						    sizeof (uword));

  /* Make vector copy of name. */
  r_name = format (0, "%s", r_reg->name);

  if ((p = hash_get_mem (cm->parse_rule_index_by_name, r_name)))
    {
      vec_free (r_name);
      return clib_error_return (0, "duplicate parse rule name `%s'",
				r_reg->name);
    }

  vec_add2 (cm->parse_rules, r, 1);
  r[0] = r_reg[0];
  r->name = (char *) r_name;
  hash_set_mem (cm->parse_rule_index_by_name, r->name, r - cm->parse_rules);

  return error;
}

static clib_error_t *vlib_cli_register_parse_rules (vlib_main_t * vm,
						    vlib_cli_parse_rule_t *
						    lo,
						    vlib_cli_parse_rule_t *
						    hi)
  __attribute__ ((unused))
{
  clib_error_t *error = 0;
  vlib_cli_parse_rule_t *r;

  for (r = lo; r < hi; r = clib_elf_section_data_next (r, 0))
    {
      if (!r->name || strlen (r->name) == 0)
	{
	  error = clib_error_return (0, "parse rule with no name");
	  goto done;
	}

      error = vlib_cli_register_parse_rule (vm, r);
      if (error)
	goto done;
    }

done:
  return error;
}
#endif

static clib_error_t *
event_logger_trace_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  int enable = cli_index (ctx, "state") != 0;
  int api = cli_flag (ctx, "api"), cli = cli_flag (ctx, "cli"), barrier = cli_flag (ctx, "barrier");
  int dispatch = cli_flag (ctx, "dispatch"), circuit = cli_flag (ctx, "circuit-node");
  int tw_expiration = cli_flag (ctx, "timers");
  u32 circuit_node_index = cli_index (ctx, "circuit-node");

  if (vec_len (ctx->values) == 0)
    goto print_status;

  vl_api_set_elog_trace_api_messages
    (api ? enable : vl_api_get_elog_trace_api_messages ());
  vm->elog_trace_cli_commands = cli ? enable : vm->elog_trace_cli_commands;
  vm->elog_trace_graph_dispatch = dispatch ?
    enable : vm->elog_trace_graph_dispatch;
  vm->elog_trace_tw_expiration = tw_expiration ? enable : vm->elog_trace_tw_expiration;
  vm->elog_trace_graph_circuit = circuit ?
    enable : vm->elog_trace_graph_circuit;
  vlib_worker_threads->barrier_elog_enabled =
    barrier ? enable : vlib_worker_threads->barrier_elog_enabled;
  vm->elog_trace_graph_circuit_node_index = circuit_node_index;

  /*
   * Set up start-of-buffer logic-analyzer trigger
   * for main loop event logs, which are fairly heavyweight.
   * See src/vlib/main/vlib_elog_main_loop_event(...), which
   * will fully disable the scheme when the elog buffer fills.
   */
  if (dispatch || circuit)
    {
      elog_main_t *em = vlib_get_elog_main ();

      em->n_total_events_disable_limit =
	em->n_total_events + vec_len (em->event_ring);
    }


print_status:
  vlib_cli_output (vm, "Current status:");

  vlib_cli_output
    (vm, "    Event log API message trace: %s\n    CLI command trace: %s",
     vl_api_get_elog_trace_api_messages ()? "on" : "off",
     vm->elog_trace_cli_commands ? "on" : "off");
  vlib_cli_output
    (vm, "    Barrier sync trace: %s",
     vlib_worker_threads->barrier_elog_enabled ? "on" : "off");
  vlib_cli_output
    (vm, "    Graph Dispatch: %s",
     vm->elog_trace_graph_dispatch ? "on" : "off");
  vlib_cli_output (vm, "    Timing Wheel: %s", vm->elog_trace_tw_expiration ? "on" : "off");
  vlib_cli_output
    (vm, "    Graph Circuit: %s",
     vm->elog_trace_graph_circuit ? "on" : "off");
  if (vm->elog_trace_graph_circuit)
    vlib_cli_output
      (vm, "                   node %U",
       format_vlib_node_name, vm, vm->elog_trace_graph_circuit_node_index);

  return 0;
}

/*?
 * Control event logging of api, cli, and thread barrier events
 * With no arguments, displays the current trace status.
 * Name the event groups you wish to trace or stop tracing.
 *
 * @cliexpar
 * @clistart
 * event-logger trace api cli barrier
 * event-logger trace api cli barrier disable
 * event-logger trace dispatch
 * event-logger trace circuit-node ethernet-input
 * @cliend
 * @cliexcmd{event-logger trace [api][cli][dispatch][timers][barrier][disable]}
?*/
VLIB_CLI_COMMAND (event_logger_trace_command, static) = {
  .path = "event-logger trace",
  .short_help = "Control event logging of api, cli, and thread barrier events",
  .args = CLI_ARGS (CLI_FLAG ("api", .help = "API messages"),
		    CLI_FLAG ("cli", .help = "CLI commands"),
		    CLI_FLAG ("barrier", .help = "worker barrier syncs"),
		    CLI_FLAG ("dispatch", .help = "graph node dispatch"),
		    CLI_FLAG ("timers", .help = "timing wheel expiration"),
		    CLI_OPT_KEYWORD ("circuit-node", cli_type_node,
				     .help = "graph circuit of a node, e.g. ethernet-input"),
		    CLI_VALUE ("state", cli_type_bool, .flags = CLI_F_OPTIONAL)),
  .handler = event_logger_trace_command_fn,
};

static clib_error_t *
suspend_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_process_suspend (vm, 30e-3);
  return 0;
}

VLIB_CLI_COMMAND (suspend_command, static) = {
  .path = "suspend",
  .short_help = "suspend debug CLI for 30ms",
  .handler = suspend_command_fn,
  .is_mp_safe = 1,
};

static int
sort_cmds_by_path (void *a1, void *a2)
{
  u32 *index1 = a1;
  u32 *index2 = a2;
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_cli_main_t *cm = &vgm->cli_main;
  vlib_cli_command_t *c1, *c2;
  int i, lmin;

  c1 = *vec_elt_at_index (cm->commands, *index1);
  c2 = *vec_elt_at_index (cm->commands, *index2);

  lmin = vec_len (c1->path);
  lmin = (vec_len (c2->path) >= lmin) ? lmin : vec_len (c2->path);

  for (i = 0; i < lmin; i++)
    {
      if (c1->path[i] < c2->path[i])
	return -1;
      else if (c1->path[i] > c2->path[i])
	return 1;
    }

  return 0;
}

typedef struct
{
  vlib_cli_main_t *cm;
  u32 parent_command_index;
  int show_mp_safe;
  int show_not_mp_safe;
  int show_legacy;
  int show_not_legacy;
  int show_structured;
  int show_hit;
  int clear_hit;
} vlib_cli_walk_args_t;

static void
cli_recursive_walk (vlib_cli_walk_args_t * aa)
{
  vlib_cli_command_t *parent;
  vlib_cli_sub_command_t *sub;
  vlib_cli_walk_args_t _a, *a = &_a;
  vlib_cli_main_t *cm;
  int i;

  /* Copy args into this stack frame */
  *a = *aa;
  cm = a->cm;

  parent = *vec_elt_at_index (cm->commands, a->parent_command_index);

  if (parent->function)
    {
      if (((a->show_mp_safe && parent->is_mp_safe) ||
	   (a->show_not_mp_safe && !parent->is_mp_safe)) &&
	  ((a->show_legacy && !parent->handler) || (a->show_not_legacy && parent->handler)) &&
	  (!a->show_structured || parent->is_structured) &&
	  (a->show_hit == 0 || parent->hit_counter))
	{
	  vec_add1 (cm->sort_vector, a->parent_command_index);
	}

      if (a->clear_hit)
	parent->hit_counter = 0;
    }

  for (i = 0; i < vec_len (parent->sub_commands); i++)
    {
      sub = vec_elt_at_index (parent->sub_commands, i);
      a->parent_command_index = sub->index;
      cli_recursive_walk (a);
    }
}

static u8 *
format_mp_safe (u8 * s, va_list * args)
{
  vlib_cli_main_t *cm = va_arg (*args, vlib_cli_main_t *);
  int show_mp_safe = va_arg (*args, int);
  int show_not_mp_safe = va_arg (*args, int);
  int show_legacy = va_arg (*args, int);
  int show_not_legacy = va_arg (*args, int);
  int show_structured = va_arg (*args, int);
  int show_hit = va_arg (*args, int);
  int clear_hit = va_arg (*args, int);
  vlib_cli_command_t *c;
  vlib_cli_walk_args_t _a, *a = &_a;
  int i;
  char *format_string = "\n%v";

  if (show_hit)
    format_string = "\n%v: %u";

  vec_reset_length (cm->sort_vector);

  a->cm = cm;
  a->parent_command_index = 0;
  a->show_mp_safe = show_mp_safe;
  a->show_not_mp_safe = show_not_mp_safe;
  a->show_legacy = show_legacy;
  a->show_not_legacy = show_not_legacy;
  a->show_structured = show_structured;
  a->show_hit = show_hit;
  a->clear_hit = clear_hit;

  cli_recursive_walk (a);

  vec_sort_with_function (cm->sort_vector, sort_cmds_by_path);

  for (i = 0; i < vec_len (cm->sort_vector); i++)
    {
      c = *vec_elt_at_index (cm->commands, cm->sort_vector[i]);
      s = format (s, format_string, c->path, c->hit_counter);
    }

  return s;
}

static void
show_cli_summary (vlib_main_t *vm, vlib_cli_main_t *cm)
{
  vlib_cli_walk_args_t a = {
    .cm = cm,
    .show_mp_safe = 1,
    .show_not_mp_safe = 1,
    .show_legacy = 1,
    .show_not_legacy = 1,
  };
  u32 n_legacy = 0, n_mp_safe = 0, *ci;

  vec_reset_length (cm->sort_vector);
  cli_recursive_walk (&a);

  vec_foreach (ci, cm->sort_vector)
    {
      vlib_cli_command_t *c = *vec_elt_at_index (cm->commands, *ci);

      n_legacy += c->handler == 0;
      n_mp_safe += c->is_mp_safe != 0;
    }

  vlib_cli_output (vm, "total    %u", vec_len (cm->sort_vector));
  vlib_cli_output (vm, "legacy   %u", n_legacy);
  vlib_cli_output (vm, "mp-safe  %u", n_mp_safe);
}

static clib_error_t *
show_cli_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  int show_mp_safe = cli_flag (ctx, "mp-safe");
  int show_not_mp_safe = cli_flag (ctx, "not-mp-safe");
  int show_legacy = cli_flag (ctx, "legacy");
  int show_not_legacy = cli_flag (ctx, "not-legacy");
  int show_structured = cli_flag (ctx, "structured");
  int show_hit = cli_flag (ctx, "hit");
  int clear_hit = cli_flag (ctx, "clear-hit");

  if (cli_flag (ctx, "summary"))
    {
      show_cli_summary (vm, &vgm->cli_main);
      return 0;
    }

  /* default set: all cli commands */
  if (clear_hit == 0 && (show_mp_safe + show_not_mp_safe) == 0)
    show_mp_safe = show_not_mp_safe = 1;
  if (show_legacy + show_not_legacy == 0)
    show_legacy = show_not_legacy = 1;

  vlib_cli_output (vm, "%U", format_mp_safe, &vgm->cli_main, show_mp_safe, show_not_mp_safe,
		   show_legacy, show_not_legacy, show_structured, show_hit, clear_hit);
  if (clear_hit)
    vlib_cli_output (vm, "hit counters cleared...");

  return 0;
}

/*?
 * Displays debug cli command information
 *
 * @cliexpar
 * @cliexstart{show cli
[mp-safe][not-mp-safe][legacy][not-legacy][structured][summary][hit][clear-hit]}
 *
 * "show cli" displays the entire debug cli:
 *
 * abf attach
 * abf policy
 * adjacency counters
 * api trace
 * app ns
 * bfd key del
 * ... and so on ...
 *
 * "show cli mp-safe" displays mp-safe debug CLI commands:
 *
 * abf policy
 * binary-api
 * create vhost-user
 * exec
 * ip container
 * ip mroute
 * ip probe-neighbor
 * ip route
 * ip scan-neighbor
 * ip table
 * ip6 table
 *
 * "show cli not-mp-safe" displays debug CLI commands
 * which cause worker thread barrier synchronization
 *
 * "show cli legacy" displays the commands which are not converted to
 * typed arguments, "show cli not-legacy" the ones which are.
 *
 * "show cli structured" displays the commands which can emit structured
 * output (json, where).
 *
 * "show cli summary" displays the total number of commands and how many of
 * them are legacy and mp-safe.
 *
 * "show cli hit" displays commands which have been executed. Qualify
 * as desired with "mp-safe" or "not-mp-safe".
 *
 * "show cli clear-hit" clears the per-command hit counters.
 * @cliexend
?*/

VLIB_CLI_COMMAND (show_cli_command, static) = {
  .path = "show cli",
  .short_help = "Show the CLI commands",
  .args = CLI_ARGS (CLI_FLAG ("mp-safe", .help = "only commands which are mp-safe"),
		    CLI_FLAG ("not-mp-safe", .help = "only commands which are not mp-safe"),
		    CLI_FLAG ("legacy",
			      .help = "only commands which are not converted to typed arguments"),
		    CLI_FLAG ("not-legacy", .help = "only commands with typed arguments"),
		    CLI_FLAG ("structured", .help = "only commands with structured output"),
		    CLI_FLAG ("summary", .help = "show the number of commands"),
		    CLI_FLAG ("hit", .help = "show the hit counters"),
		    CLI_FLAG ("clear-hit", .help = "clear the hit counters")),
  .handler = show_cli_command_fn,
  .is_mp_safe = 1,
};

static clib_error_t *
vlib_cli_init (vlib_main_t * vm)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_cli_main_t *cm = &vgm->cli_main;
  clib_error_t *error = 0;
  vlib_cli_command_t *cmd;

  cmd = cm->cli_command_registrations;

  while (cmd)
    {
      error = vlib_cli_register (vm, cmd);
      if (error)
	return error;
      cmd = cmd->next_cli_command;
    }

  cm->log = vlib_log_register_class_rate_limit (
    "cli", "log", 0x7FFFFFFF /* aka no rate limit */);
  return error;
}

VLIB_INIT_FUNCTION (vlib_cli_init);
