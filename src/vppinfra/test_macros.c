/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2014 Cisco and/or its affiliates.
 */

#include <vppinfra/macros.h>

clib_macro_main_t clib_macro_main;

__clib_export int
test_macros_main (unformat_input_t *input)
{
  clib_macro_main_t *mm = &clib_macro_main;
  int rv = 0;

  clib_macro_init (mm);

  fformat (stdout, "hostname: %s\n",
	   clib_macro_eval_dollar (mm, (i8 *) "hostname", 1 /* complain */ ));

  clib_macro_set_value (mm, "foo", "this is foo which contains $(bar)");
  clib_macro_set_value (mm, "bar", "bar");

  fformat (stdout, "evaluate: %s\n",
	   clib_macro_eval (mm, (i8 *) "returns '$(foo)'", 1 /* complain */ ,
			    0 /* recursion_level */ ,
			    8 /* max recursion level */ ));

  clib_macro_set_value (mm, "baz", "bar");
  clib_macro_set_value (mm, "qux", "other");

  clib_macro_set_value (mm, "loop", "$(loop)");
  clib_macro_set_value (mm, "paren", "a\\(b");

  {
    static const struct
    {
      const char *in, *out;
    } cases[] = {
      { "$(if $(bar) == $(baz))", "uncomment" },
      { "$(if $(bar) != $(baz))", "comment" },
      { "$(if $(bar) == $(qux))", "comment" },
      { "$(if $(bar) != $(qux))", "uncomment" },
      { "x $(if $(foo) == this is foo which contains bar) y", "x uncomment y" },
      { "$(if eq == eq)", "uncomment" },
      { "$(if $(bar) eq $(baz))", "comment" },
      { "$(if $(if $(bar) == $(baz)) == uncomment)", "uncomment" },
      /* failed expansions never satisfy either operator */
      { "$(if $(nosuch) != INACTIVE)", "comment" },
      { "$(if $(nosuch) == UNSET)", "comment" },
      { "$(if $(loop) != INACTIVE)", "comment" },
      { "$(if $(loop) == $(loop))", "comment" },
      /* unterminated */
      { "$(if $(bar) == $(baz)", "comment" },
      /* escaped parens are not delimiters */
      { "$(if $(paren) == a\\(b)", "uncomment" },
      { "$(if a\\) == a\\))", "uncomment" },
    };
    int i;
    for (i = 0; i < ARRAY_LEN (cases); i++)
      {
	i8 *r = clib_macro_eval (mm, (i8 *) cases[i].in, 0, 0, 8);
	int bad = strcmp ((char *) r, cases[i].out);
	fformat (stdout, "%s: %s -> %s\n", bad ? "FAIL" : "ok", cases[i].in, r);
	vec_free (r);
	if (bad)
	  rv = 1;
      }
  }

  clib_macro_free (mm);

  return rv;
}

#ifdef CLIB_UNIX
int
main (int argc, char *argv[])
{
  unformat_input_t i;
  int ret;

  clib_mem_init (0, 64ULL << 20);

  unformat_init_command_line (&i, argv);
  ret = test_macros_main (&i);
  unformat_free (&i);

  return ret;
}
#endif /* CLIB_UNIX */
