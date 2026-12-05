/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2001, 2002, 2003 Eliot Dresselhaus
 */

#include <vppinfra/format.h>

static int verbose;
static u8 *test_vec;

static u8 *
format_test1 (u8 * s, va_list * va)
{
  uword x = va_arg (*va, uword);
  f64 y = va_arg (*va, f64);
  return format (s, "%12d %12f%12.4e", x, y, y);
}

static int
expectation (const char *exp, char *fmt, ...)
{
  int ret = 0;

  va_list va;
  va_start (va, fmt);
  test_vec = va_format (test_vec, fmt, &va);
  va_end (va);

  vec_add1 (test_vec, 0);
  if (strcmp (exp, (char *) test_vec))
    {
      fformat (stdout, "FAIL: %s (expected vs. result)\n\"%s\"\n\"%v\"\n",
	       fmt, exp, test_vec);
      ret = 1;
    }
  else if (verbose)
    fformat (stdout, "PASS: %s\n", fmt);
  vec_delete (test_vec, vec_len (test_vec), 0);
  return ret;
}

int
test_format_main (unformat_input_t * input)
{
  int ret = 0;
  u8 *food = format (0, "food");

  ret |= expectation ("foo", "foo");
  ret |= expectation ("foo", "%s", "foo");
  ret |= expectation ("9876", "%d", 9876);
  ret |= expectation ("-9876", "%wd", (word) - 9876);
  ret |= expectation ("98765432", "%u", 98765432);
  ret |= expectation ("1200ffee", "%x", 0x1200ffee);
  ret |= expectation ("BABEBABE", "%X", 0xbabebabe);
  ret |= expectation ("10%a", "%d%%%c", 10, 'a');
  ret |= expectation ("123456789abcdef0", "%016Lx", 0x123456789abcdef0LL);
  ret |= expectation ("00000123", "%08x", 0x123);
  ret |=
    expectation ("             23    23.036700    2.3036e1", "%40U", format_test1, 23, 23.0367);
  ret |= expectation ("left      ", "%-10s", "left");
  ret |= expectation ("  center  ", "%=10s", "center");
  ret |= expectation ("     right", "%+10s", "right");
  ret |= expectation ("123456", "%.0f", 123456.);
  ret |= expectation ("1234567.0", "%.1f", 1234567.);
  ret |= expectation ("foo", "%.*s", 3, "food");
  ret |= expectation ("food      ", "%.*s", 10, "food          ");
  ret |= expectation ("(nil)", "%.*s", 3, (void *) 0);
  ret |= expectation ("foo", "%.*v", 3, food);
  ret |= expectation ("foobar", "%.*v%s", 3, food, "bar");
  ret |= expectation ("foo bar", "%S", "foo_bar");
  vec_free (food);
  vec_free (test_vec);
  return ret;
}

/* Integer unformat accumulates in uword then stores to u8/u16/u32/u64.
   Values wider than the destination must be rejected (no silent truncation). */
static int
test_unformat_integer_width (void)
{
  int ret = 0;
  unformat_input_t in;
  u32 u, a0, a1, a2, a3;

#if uword_bits == 64
#define U64_2_32 "4294967296"
  unformat_init_cstring (&in, U64_2_32);
  u = 0xdeadbeef;
  if (unformat (&in, "%u", &u))
    {
      fformat (stdout, "FAIL: %%u " U64_2_32 " must be rejected (got u=%u)\n", u);
      ret = 1;
    }
  unformat_free (&in);

  unformat_init_cstring (&in, U64_2_32);
  u = 0xdeadbeef;
  if (unformat (&in, "%d", &u))
    {
      fformat (stdout, "FAIL: %%d " U64_2_32 " must be rejected\n");
      ret = 1;
    }
  unformat_free (&in);

  unformat_init_cstring (&in, "4294967297");
  u = 0xdeadbeef;
  if (unformat (&in, "%d", &u))
    {
      fformat (stdout, "FAIL: %%d 4294967297 must be rejected\n");
      ret = 1;
    }
  unformat_free (&in);

  unformat_init_cstring (&in, U64_2_32 ".0.0.1");
  a0 = a1 = a2 = a3 = 111;
  if (unformat (&in, "%d.%d.%d.%d", &a0, &a1, &a2, &a3))
    {
      fformat (stdout, "FAIL: first octet " U64_2_32 " must not parse as u32 octet\n");
      ret = 1;
    }
  unformat_free (&in);
#undef U64_2_32
#endif /* uword_bits == 64 */

  unformat_init_cstring (&in, "4294967295");
  u = 0;
  if (!unformat (&in, "%u", &u) || u != 4294967295u)
    {
      fformat (stdout, "FAIL: %%u UINT32_MAX decimal\n");
      ret = 1;
    }
  unformat_free (&in);

  unformat_init_cstring (&in, "4294967295");
  u = 0;
  if (unformat (&in, "%d", &u))
    {
      fformat (stdout, "FAIL: %%d 4294967295 must be rejected for int store\n");
      ret = 1;
    }
  unformat_free (&in);

  unformat_init_cstring (&in, "2147483647");
  u = 0;
  if (!unformat (&in, "%d", &u) || u != 2147483647u)
    {
      fformat (stdout, "FAIL: %%d INT32_MAX\n");
      ret = 1;
    }
  unformat_free (&in);

  unformat_init_cstring (&in, "2147483648");
  u = 0;
  if (unformat (&in, "%d", &u))
    {
      fformat (stdout, "FAIL: %%d 2147483648 must be rejected\n");
      ret = 1;
    }
  unformat_free (&in);

#if uword_bits == 64
  {
    u64 v = 0;

    /* 10 * 3000000000000000000 wraps to a value larger than the previous one */
    unformat_init_cstring (&in, "30000000000000000000");
    if (unformat (&in, "%lu", &v))
      {
	fformat (stdout, "FAIL: %%lu 30000000000000000000 must be rejected, got %lu\n", v);
	ret = 1;
      }
    unformat_free (&in);

    unformat_init_cstring (&in, "18446744073709551615");
    if (!unformat (&in, "%lu", &v) || v != CLIB_U64_MAX)
      {
	fformat (stdout, "FAIL: %%lu 18446744073709551615\n");
	ret = 1;
      }
    unformat_free (&in);
  }
#endif

  {
    char *bad_sizes[] = { "-1", "20000000000G" };
    uword size = 0;

    for (int i = 0; i < ARRAY_LEN (bad_sizes); i++)
      {
	unformat_init_cstring (&in, bad_sizes[i]);
	if (unformat (&in, "%U", unformat_memory_size, &size))
	  {
	    fformat (stdout, "FAIL: size %s must be rejected, got %lu\n", bad_sizes[i], size);
	    ret = 1;
	  }
	unformat_free (&in);
      }

    unformat_init_cstring (&in, "4M");
    if (!unformat (&in, "%U", unformat_memory_size, &size) || size != 4 << 20)
      {
	fformat (stdout, "FAIL: size 4M\n");
	ret = 1;
      }
    unformat_free (&in);
  }

  return ret;
}

typedef struct
{
  int a, b;
} foo_t;

static u8 *
format_foo (u8 * s, va_list * va)
{
  foo_t *foo = va_arg (*va, foo_t *);
  return format (s, "{a %d, b %d}", foo->a, foo->b);
}

static uword
unformat_foo (unformat_input_t * i, va_list * va)
{
  foo_t *foo = va_arg (*va, foo_t *);
  return unformat (i, "{%D,%D}",
		   sizeof (foo->a), &foo->a, sizeof (foo->b), &foo->b);
}

int
test_unformat_main (unformat_input_t * input)
{
  u32 v[8];
  long l;
  long long ll;
  f64 f;
  u8 *s;
  foo_t foo = {.a = ~0,.b = ~0 };

  v[0] = v[1] = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "01 %d %d", &v[0], &v[1]))
	fformat (stdout, "got 01 %d %d\n", v[0], v[1]);
      else if (unformat (input, "d %d", &v[0]))
	fformat (stdout, "got it d %d\n", v[0]);
      else if (unformat (input, "ld %ld", &l))
	fformat (stdout, "got it ld %ld\n", l);
      else if (unformat (input, "lld %lld", &ll))
	fformat (stdout, "got it lld %lld\n", ll);
      else if (unformat (input, "string %s", &s))
	fformat (stdout, "got string `%s'\n", s);
      else if (unformat (input, "float %f", &f))
	fformat (stdout, "got float `%.4f'\n", f);
      else if (unformat (input, "foo %U", unformat_foo, &foo))
	fformat (stdout, "got a foo `%U'\n", format_foo, &foo);
      else if (unformat (input, "ignore-me1"))
	fformat (stdout, "got an `ignore-me1'\n");
      else if (unformat (input, "ignore-me2"))
	fformat (stdout, "got an `ignore-me2'\n");
      else if (unformat (input, "gi%d_%d@-", &v[0], &v[1]))
	fformat (stdout, "got `gi%d_%d@-'\n", v[0], v[1]);
      else if (unformat (input, "%_%d.%d.%d.%d%_->%_%d.%d.%d.%d%_",
			 &v[0], &v[1], &v[2], &v[3],
			 &v[4], &v[5], &v[6], &v[7]))
	fformat (stdout, "got %d.%d.%d.%d -> %d.%d.%d.%d",
		 v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
      else
	{
	  clib_warning ("unknown input `%U'\n", format_unformat_error, input);
	  return 1;
	}
    }

  return 0;
}

#ifdef CLIB_UNIX
int
main (int argc, char *argv[])
{
  unformat_input_t i;
  int ret;

  clib_mem_init (0, 3ULL << 30);

  verbose = (argc > 1);
  unformat_init_command_line (&i, argv);

  if (unformat (&i, "unformat"))
    return test_unformat_main (&i);
  else
    {
      ret = test_format_main (&i);
      ret |= test_unformat_integer_width ();
      return ret;
    }
}
#endif
