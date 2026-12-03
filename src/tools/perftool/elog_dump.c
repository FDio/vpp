/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2005 Eliot Dresselhaus
 */

#include <vppinfra/elog.h>
#include <vppinfra/error.h>
#include <vppinfra/format.h>
#include <vppinfra/random.h>
#include <vppinfra/serialize.h>
#include <vppinfra/unix.h>
#include <vppinfra/pool.h>
#include <vppinfra/hash.h>

int
elog_dump_main (unformat_input_t *input)
{
  clib_error_t *error = 0;
  elog_main_t _em, *em = &_em;
  u32 verbose;
  u32 print;
  char *dump_file __clib_vec_auto_free = 0, *merge_file;
  char **merge_files __clib_vec_auto_free = 0;
  u8 *tag, **tags __clib_vec_auto_free = 0;
  f64 align_tweak;
  f64 *align_tweaks __clib_vec_auto_free = 0;
  uword i;
  elog_main_t *ems;

  verbose = 0;
  print = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "dump %s", &dump_file))
	;
      else if (unformat (input, "tag %s", &tag))
	vec_add1 (tags, tag);
      else if (unformat (input, "merge %s", &merge_file))
	vec_add1 (merge_files, merge_file);
      else if (unformat (input, "verbose %=", &verbose, 1))
	;
      else if (unformat (input, "print %=", &print, 1))
	;
      else if (unformat (input, "align-tweak %f", &align_tweak))
	vec_add1 (align_tweaks, align_tweak);
      /* bare filename: treat as implicit merge */
      else if (unformat (input, "%s", &merge_file))
	vec_add1 (merge_files, merge_file);
      else
	{
	  error = clib_error_create ("unknown input `%U'\n",
				     format_unformat_error, input);
	  goto done;
	}
    }

  if (vec_len (merge_files) == 0)
    {
      fformat (stderr, "usage: elog_dump [merge <file>]... [tag <tag>]... "
		       "[dump <out-file>] [print] [verbose] [align-tweak <f>]\n"
		       "       elog_dump <file>   (bare filename: dump to stdout)\n");
      return 1;
    }

  /* if no explicit output requested, default to print */
  if (!dump_file && !verbose)
    print = 1;

  vec_clone (ems, merge_files);

  /* Supply default tags as needed */
  if (vec_len (tags) < vec_len (ems))
    {
      for (i = vec_len (tags); i < vec_len (ems); i++)
	vec_add1 (tags, format (0, "F%wd%c", i, 0));
    }

  for (i = 0; i < vec_len (ems); i++)
    {
      if ((error = elog_read_file ((i == 0) ? em : &ems[i], merge_files[i])))
	goto done;
      if (i > 0)
	{
	  align_tweak = 0.0;
	  if (i <= vec_len (align_tweaks))
	    align_tweak = align_tweaks[i - 1];
	  elog_merge (em, tags[0], &ems[i], tags[i], align_tweak);
	  tags[0] = 0;
	}
    }

  if (dump_file)
    {
      if ((error =
	   elog_write_file (em, dump_file, 0 /* do not flush ring */ )))
	goto done;
    }

  /* After unserialize, events are in em->events (not the ring). */
  if (print)
    {
      elog_event_t *e;
      fformat (stdout, "%u events\n", vec_len (em->events));
      vec_foreach (e, em->events)
	fformat (stdout, "%18.9f %-24U %U\n", e->time, format_elog_track_name, em, e,
		 format_elog_event, em, e);
    }

  if (verbose)
    {
      elog_event_t *e;
      vec_foreach (e, em->events)
	clib_warning ("%18.9f: %12U %U\n", e->time, format_elog_track_name, em, e,
		      format_elog_event, em, e);
    }

done:
  if (error)
    clib_error_report (error);
  return 0;
}

int
main (int argc, char *argv[])
{
  unformat_input_t i;
  int r;

  clib_mem_init (0, 3ULL << 30);

  unformat_init_command_line (&i, argv);
  r = elog_dump_main (&i);
  unformat_free (&i);
  return r;
}

/*
 * GDB callable function: vl - Return vector length of vector
 */
u32
vl (void *p)
{
  return vec_len (p);
}

/*
 * GDB callable function: pe - call pool_elts - number of elements in a pool
 */
uword
pe (void *v)
{
  return (pool_elts (v));
}

/*
 * GDB callable function: he - call hash_elts - number of elements in a hash
 */
uword
he (void *v)
{
  return (hash_elts (v));
}
