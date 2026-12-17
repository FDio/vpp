/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vppinfra/cli.h>
#include <vppinfra/pool.h>
#include <vppinfra/time_range.h>

#define TEST_ASSERT(c)                                                                             \
  if (!(c))                                                                                        \
    return clib_error_return (0, "%s:%d: assertion failed: %s", __func__, __LINE__, #c);

static const char *names[] = { "alpha", "beta", "gamma", 0 };

static u8 *
parse_name (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  for (u32 i = 0; names[i]; i++)
    if (strlen (names[i]) == vec_len (tok) && memcmp (names[i], tok, vec_len (tok)) == 0)
      {
	v->index = i;
	return 0;
      }
  return format (0, "unknown name '%v'", tok);
}

static void
complete_name (const cli_arg_t *a, u8 *prefix, cli_candidate_t **out)
{
  for (u32 i = 0; names[i]; i++)
    if (cli_prefix_match (names[i], prefix))
      cli_candidate_add (out, names[i], "a name");
}

CLIB_CLI_TYPE (test_type_name) = {
  .name = "name",
  .help = "one of the test names",
  .parse = parse_name,
  .complete = complete_name,
};

static const cli_arg_t test_args[] = {
  CLI_ONEOF ("op", 0, CLI_KEYWORD ("add", cli_type_u32), CLI_KEYWORD ("del", cli_type_u32)),
  CLI_VALUE ("name", test_type_name),
  CLI_OPT_KEYWORD ("count", cli_type_u32, .max = 100),
  CLI_FLAG ("verbose", .alias = "v"),
  CLI_ENUM ("mode", CLI_F_OPTIONAL, { "fast", "go fast", 1 }, { "slow", "go slow", 2 }),
  CLI_GROUP ("tunnel", "tunnel options", CLI_OPT_KEYWORD ("src", test_type_name), CLI_FLAG ("mp")),
  CLI_VALUE ("range", cli_type_range, .max = 1000, .flags = CLI_F_OPTIONAL),
  {},
};

static const cli_column_t test_columns[] = { { "name", "Name" }, { "n", "N" }, {} };

static int
contains (const clib_error_t *e, const char *s)
{
  return e && e->what && strstr ((char *) format (0, "%v%c", e->what, 0), s);
}

static u8 *
complete (char *line)
{
  cli_candidate_t *c, *cands = 0;
  u8 *l = format (0, "%s", line), *s = 0;

  cli_complete_args (test_args, l, &cands);
  vec_foreach (c, cands)
    s = format (s, "%s%v", c == cands ? "" : ",", c->text);
  s = format (s, "%c", 0);
  cli_candidates_free (cands);
  vec_free (l);
  return s;
}

#define TEST_COMPLETE(line, expected)                                                              \
  {                                                                                                \
    u8 *s = complete (line);                                                                       \
    int ok = strcmp ((char *) s, expected) == 0;                                                   \
    vec_free (s);                                                                                  \
    TEST_ASSERT (ok);                                                                              \
  }

static clib_error_t *
test_parse (void)
{
  cli_ctx_t ctx = {};
  u8 *line = format (0, "add 5 beta count 7 v slow tunnel src gamma mp 10-20");
  clib_error_t *e = cli_parse_line (test_args, line, &ctx);
  cli_value_t *v;

  TEST_ASSERT (e == 0);
  TEST_ASSERT (cli_get (&ctx, "add")->u64 == 5);
  TEST_ASSERT (cli_get (&ctx, "del") == 0);
  TEST_ASSERT (cli_index (&ctx, "name") == 1);
  TEST_ASSERT (cli_u64 (&ctx, "count", 0) == 7);
  TEST_ASSERT (cli_flag (&ctx, "verbose"));
  TEST_ASSERT (cli_index (&ctx, "mode") == 2);
  TEST_ASSERT (cli_flag (&ctx, "tunnel") && cli_flag (&ctx, "mp"));
  TEST_ASSERT (cli_index (&ctx, "src") == 2);
  v = cli_get (&ctx, "range");
  TEST_ASSERT (v && v->range.start == 10 && v->range.stop == 20);
  cli_ctx_free (&ctx);

  /* order of keywords and flags does not matter, unique prefix of enum */
  vec_reset_length (line);
  line = format (line, "del 9 alpha fa verbose count 1");
  e = cli_parse_line (test_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_get (&ctx, "del")->u64 == 9 && cli_index (&ctx, "mode") == 1);
  cli_ctx_free (&ctx);

  /* quoted tokens and the alias */
  vec_reset_length (line);
  line = format (line, "add 1 \"alpha\" v");
  e = cli_parse_line (test_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_flag (&ctx, "verbose"));
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "add 1 alpha ?");
  e = cli_parse_line (test_args, line, &ctx);
  TEST_ASSERT (e == 0 && ctx.help);
  cli_ctx_free (&ctx);

  vec_free (line);
  return 0;
}

#define TEST_ERROR(line_, substr)                                                                  \
  {                                                                                                \
    cli_ctx_t c = {};                                                                              \
    u8 *l = format (0, "%s", line_);                                                               \
    clib_error_t *e = cli_parse_line (test_args, l, &c);                                           \
    int ok = contains (e, substr);                                                                 \
    clib_error_t *r =                                                                              \
      ok ? 0 :                                                                                     \
	   clib_error_return (0, "'%s': expected '%s' in '%v'", line_, substr, e ? e->what : 0);   \
    clib_error_free (e);                                                                           \
    cli_ctx_free (&c);                                                                             \
    vec_free (l);                                                                                  \
    if (r)                                                                                         \
      return r;                                                                                    \
  }

static clib_error_t *
test_errors (void)
{
  TEST_ERROR ("add 5 alpah", "did you mean 'alpha'");
  TEST_ERROR ("add 5 alpah", "^^^^^");
  TEST_ERROR ("add 5", "missing argument");
  TEST_ERROR ("", "missing argument");
  TEST_ERROR ("add x alpha", "'x' is not a number");
  TEST_ERROR ("add 5 alpha count 101", "out of range");
  TEST_ERROR ("add 5 alpha count", "missing value");
  TEST_ERROR ("add 5 alpha count 1 count 2", "given more than once");
  TEST_ERROR ("add 5 alpha tunnel src alpha src beta", "'src' given more than once");
  TEST_ERROR ("add 5 alpha tunnel mp count 1 mp", "'mp' given more than once");
  TEST_ERROR ("add 5 alpha src beta", "only valid after 'tunnel'");
  TEST_ERROR ("add 5 alpha verbos", "did you mean 'verbose'");
  TEST_ERROR ("add 5 alpha verb", "did you mean 'verbose'");
  TEST_ERROR ("add 5 alpha mode", "unexpected argument");
  TEST_ERROR ("add 5 alpha 20-10", "larger than its end");
  TEST_ERROR ("add 5 alpha 2000-3000", "out of range");
  TEST_ERROR ("add 5 alpha bogus", "unexpected argument 'bogus': 'bogus' is not a range");
  TEST_ERROR ("add 5 alpha | foo", "unknown filter 'foo'");
  TEST_ERROR ("add 5 alpha | grep", "grep needs a pattern");
  TEST_ERROR ("add 5 alpha | where n ?? 3", "unknown operator");
  return 0;
}

static clib_error_t *
test_completion (void)
{
  TEST_COMPLETE ("", "add,count,del,tunnel,verbose");
  TEST_COMPLETE ("a", "add");
  TEST_COMPLETE ("add ", "");
  TEST_COMPLETE ("add 5 ", "alpha,beta,count,gamma,tunnel,verbose");
  TEST_COMPLETE ("add 5 b", "beta");
  TEST_COMPLETE ("add 5 beta ", "count,fast,slow,tunnel,verbose");
  TEST_COMPLETE ("add 5 beta count ", "");
  TEST_COMPLETE ("add 5 beta f", "fast");
  TEST_COMPLETE ("add 5 beta tunnel ", "count,fast,mp,slow,src,verbose");
  TEST_COMPLETE ("add 5 beta tunnel src ", "alpha,beta,gamma");
  TEST_COMPLETE ("add 5 beta tunnel mp ", "count,fast,slow,src,verbose");
  TEST_COMPLETE ("add 5 beta tunnel src gamma ", "count,fast,mp,slow,verbose");
  TEST_COMPLETE ("add 5 beta count 5 verbose count", "");
  TEST_COMPLETE ("add 5 beta | ", "json,where,grep,head,tail,count");
  TEST_COMPLETE ("add 5 beta | g", "grep");
  TEST_COMPLETE ("bogus ", "");
  return 0;
}

static clib_error_t *
test_filters (void)
{
  cli_ctx_t ctx = {};
  u8 *line = format (0, "add 1 alpha | grep -i B | head 2 | tail 1");
  u8 *text = format (0, "a\nB1\nb2\nb3\nc\n"), *out;
  clib_error_t *e = cli_parse_line (test_args, line, &ctx);

  TEST_ASSERT (e == 0 && cli_has_text_filters (&ctx));
  out = cli_apply_text_filters (&ctx, text);
  TEST_ASSERT (vec_len (out) == 3 && memcmp (out, "b2\n", 3) == 0);
  vec_free (out);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "add 1 alpha | grep -v b | count");
  e = cli_parse_line (test_args, line, &ctx);
  TEST_ASSERT (e == 0);
  out = cli_apply_text_filters (&ctx, text);
  TEST_ASSERT (vec_len (out) == 2 && memcmp (out, "3\n", 2) == 0);
  vec_free (out);
  cli_ctx_free (&ctx);

  vec_free (text);
  vec_free (line);
  return 0;
}

static void
make_rows (clib_json_text_t *j)
{
  clib_json_init (j);
  clib_json_add_array (j, 0);
  for (u32 i = 0; i < 3; i++)
    {
      clib_json_add_object (j, 0);
      clib_json_add_string (j, "name", "row%u", i);
      clib_json_add_number (j, "n", i);
      clib_json_parent (j);
    }
  clib_json_parent (j);
}

static clib_error_t *
test_output (void)
{
  cli_ctx_t ctx = {};
  clib_json_text_t j;
  u8 *line = format (0, "| where n >= 1 | where name != row2");
  clib_error_t *e = cli_parse_line (0, line, &ctx);

  TEST_ASSERT (e == 0 && cli_is_structured (&ctx) && !cli_is_json (&ctx));
  make_rows (&j);
  e = cli_emit_table (&ctx, &j, test_columns);
  TEST_ASSERT (e == 0 && cli_check_output (&ctx) == 0);
  TEST_ASSERT (strstr ((char *) format (ctx.out, "%c", 0), "row1") != 0);
  TEST_ASSERT (vec_len (ctx.out) > 0 && !strstr ((char *) format (0, "%v%c", ctx.out, 0), "row0"));
  TEST_ASSERT (!strstr ((char *) format (0, "%v%c", ctx.out, 0), "row2"));
  cli_ctx_free (&ctx);

  /* unknown field */
  vec_reset_length (line);
  line = format (line, "| where foo == 1");
  e = cli_parse_line (0, line, &ctx);
  TEST_ASSERT (e == 0);
  make_rows (&j);
  e = cli_emit_table (&ctx, &j, test_columns);
  TEST_ASSERT (contains (e, "unknown field 'foo'"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  /* json */
  vec_reset_length (line);
  line = format (line, "| json");
  e = cli_parse_line (0, line, &ctx);
  TEST_ASSERT (e == 0 && cli_is_json (&ctx));
  TEST_ASSERT (cli_check_output (&ctx) != 0);
  make_rows (&j);
  e = cli_emit_table (&ctx, &j, test_columns);
  TEST_ASSERT (e == 0 && cli_check_output (&ctx) == 0);
  TEST_ASSERT (ctx.out[0] == '[' && strstr ((char *) format (0, "%v%c", ctx.out, 0), "\"row2\""));
  cli_ctx_free (&ctx);

  vec_free (line);
  return 0;
}

static const cli_arg_t rest_args[] = {
  CLI_VALUE ("name", test_type_name),
  CLI_VALUE ("text", cli_type_rest, .flags = CLI_F_OPTIONAL),
  CLI_OPT_KEYWORD ("delay", cli_type_f64),
  {},
};

static const cli_arg_t dash_args[] = {
  CLI_VALUE ("first", cli_type_u32),
  CLI_VALUE ("sep", cli_type_dash),
  CLI_VALUE ("last", cli_type_u32),
  {},
};

static clib_error_t *
test_dash (void)
{
  cli_ctx_t ctx = {};
  u8 *line = format (0, "1 - 5");
  clib_error_t *e = cli_parse_line (dash_args, line, &ctx);

  TEST_ASSERT (e == 0 && cli_u64 (&ctx, "first", 0) == 1 && cli_u64 (&ctx, "last", 0) == 5);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "1 5");
  e = cli_parse_line (dash_args, line, &ctx);
  TEST_ASSERT (contains (e, "expected '-', not '5'"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  vec_free (line);
  return 0;
}

static clib_error_t *
test_rest_and_pipeline (void)
{
  cli_ctx_t ctx = {};
  u8 *line = format (0, "alpha  two   words \"and quotes\" delay 1");
  clib_error_t *e = cli_parse_line (rest_args, line, &ctx);
  cli_value_t *v;

  /* the rest of the line is kept as typed, keywords in it are not special */
  TEST_ASSERT (e == 0 && !cli_flag (&ctx, "delay"));
  v = cli_get (&ctx, "text");
  TEST_ASSERT (v && vec_len (v->str) == strlen ("two   words \"and quotes\" delay 1"));
  TEST_ASSERT (memcmp (v->str, "two   words \"and quotes\" delay 1", vec_len (v->str)) == 0);
  cli_ctx_free (&ctx);

  /* it stops at a '|' and the filters apply to the output */
  vec_reset_length (line);
  line = format (line, "beta hello world | grep h | count");
  e = cli_parse_line (rest_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_has_text_filters (&ctx));
  v = cli_get (&ctx, "text");
  TEST_ASSERT (v && vec_len (v->str) == strlen ("hello world") &&
	       memcmp (v->str, "hello world", vec_len (v->str)) == 0);
  cli_ctx_free (&ctx);

  /* optional */
  vec_reset_length (line);
  line = format (line, "gamma");
  e = cli_parse_line (rest_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_get (&ctx, "text") == 0);
  cli_ctx_free (&ctx);

  /* float */
  vec_reset_length (line);
  line = format (line, "gamma delay 1.5");
  e = cli_parse_line (rest_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_get (&ctx, "delay")->f64 == 1.5);
  cli_ctx_free (&ctx);
  vec_reset_length (line);
  line = format (line, "gamma delay abc");
  e = cli_parse_line (rest_args, line, &ctx);
  TEST_ASSERT (contains (e, "'abc' is not a number"));
  clib_error_free (e);
  cli_ctx_free (&ctx);
  vec_free (line);

  /* pipelines of commands which parse their own arguments */
  line = format (0, "grep -v x | head 3");
  e = cli_parse_pipeline (line, &ctx);
  TEST_ASSERT (e == 0 && cli_has_text_filters (&ctx) && !ctx.json);
  cli_ctx_free (&ctx);
  vec_reset_length (line);
  line = format (line, "grep");
  e = cli_parse_pipeline (line, &ctx);
  TEST_ASSERT (contains (e, "grep needs a pattern"));
  clib_error_free (e);
  cli_ctx_free (&ctx);
  vec_reset_length (line);
  line = format (line, "json");
  e = cli_parse_pipeline (line, &ctx);
  TEST_ASSERT (e == 0 && ctx.json);
  cli_ctx_free (&ctx);
  vec_free (line);
  return test_dash ();
}

static const cli_arg_t lead_args[] = {
  CLI_VALUE ("profile", cli_type_string),
  CLI_ONEOF (
    "what", 0,
    CLI_SEQ_LEAD (
      CLI_FLAG ("auth"),
      CLI_ONEOF ("method", 0,
		 CLI_SEQ_LEAD (CLI_FLAG ("rsa-sig"), CLI_KEYWORD ("cert-file", cli_type_file)),
		 CLI_SEQ_LEAD (CLI_FLAG ("psk"), CLI_KEYWORD ("string", cli_type_string)))),
    CLI_KEYWORD ("window", cli_type_u32), CLI_FLAG ("udp-encap"),
    CLI_SEQ_LEAD (CLI_FLAG ("range"), CLI_VALUE ("first", cli_type_u32),
		  CLI_VALUE ("last", cli_type_u32)),
    CLI_SEQ_LEAD (CLI_FLAG ("responder"), CLI_VALUE ("interface", test_type_name),
		  CLI_VALUE ("address", cli_type_string))),
  {},
};

static clib_error_t *
test_lead (void)
{
  cli_ctx_t ctx = {};
  cli_candidate_t *cands = 0;
  clib_error_t *e;
  u8 *line = format (0, "p1 window 4096");
  u8 *c = format (0, "p1 ");

  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_u64 (&ctx, "window", 0) == 4096 && !cli_flag (&ctx, "auth"));
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "p1 anything udp-encap");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e != 0);
  clib_error_free (e);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "p1 udp-encap");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_flag (&ctx, "udp-encap") && !cli_flag (&ctx, "responder"));
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "p1 auth rsa-sig cert-file /tmp/x.pem");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_flag (&ctx, "auth") && cli_flag (&ctx, "rsa-sig") &&
	       cli_get (&ctx, "cert-file") && !cli_flag (&ctx, "psk"));
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "p1 auth psk string key");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_flag (&ctx, "psk") && cli_get (&ctx, "string"));
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "p1 range 1 5");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_u64 (&ctx, "first", 0) == 1 && cli_u64 (&ctx, "last", 0) == 5);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "p1 range 1");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e != 0);
  clib_error_free (e);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "p1 responder beta 1.2.3.4");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_index (&ctx, "interface") == 1);
  cli_ctx_free (&ctx);

  /* the keyword selects, other words do not match a sequence */
  vec_reset_length (line);
  line = format (line, "p1 bogus");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e && contains (e, "auth"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "p1");
  e = cli_parse_line (lead_args, line, &ctx);
  TEST_ASSERT (e != 0);
  clib_error_free (e);
  cli_ctx_free (&ctx);

  /* completion offers the leading keywords only */
  cli_complete_args (lead_args, c, &cands);
  TEST_ASSERT (vec_len (cands) == 5);
  cli_candidates_free (cands);
  cands = 0;
  vec_reset_length (c);
  c = format (c, "p1 auth ");
  cli_complete_args (lead_args, c, &cands);
  TEST_ASSERT (vec_len (cands) == 2);
  cli_candidates_free (cands);

  vec_free (c);
  vec_free (line);
  return 0;
}

static clib_error_t *
test_help_and_schema (void)
{
  u8 *s = format (0, "%U%c", format_cli_help, "test cmd", "short help", 0, test_args, 0);
  clib_json_text_t j;
  u8 *js;

  TEST_ASSERT (strstr ((char *) s, "usage: test cmd (add <add> | del <del>) <name>") != 0);
  TEST_ASSERT (strstr ((char *) s, "[count <count>]") != 0);
  TEST_ASSERT (strstr ((char *) s, "tunnel [src <src>] [mp]") != 0 ||
	       strstr ((char *) s, "[tunnel") != 0);
  TEST_ASSERT (strstr ((char *) s, "arguments:") != 0 && strstr ((char *) s, "short help"));
  vec_free (s);

  clib_json_init (&j);
  clib_json_add_object (&j, 0);
  clib_json_add_array (&j, "args");
  cli_args_to_json (&j, test_args);
  clib_json_parent (&j);
  clib_json_add_array (&j, "types");
  cli_types_to_json (&j);
  clib_json_parent (&j);
  clib_json_parent (&j);
  js = format (0, "%U%c", format_clib_json_text, &j, 0);
  TEST_ASSERT (strstr ((char *) js, "\"kind\": \"group\"") != 0);
  TEST_ASSERT (strstr ((char *) js, "\"name\": \"fast\"") != 0);
  TEST_ASSERT (strstr ((char *) js, "\"name\": \"name\"") != 0);
  vec_free (js);
  clib_json_free (&j);
  return test_lead ();
}

/* defaults, constraints and deprecated arguments */
static const cli_arg_t constraint_args[] = {
  CLI_OPT_KEYWORD ("count", cli_type_u32, .def = "3", .max = 10),
  CLI_OPT_KEYWORD ("salt", cli_type_u32, .requires = "crypto"),
  CLI_OPT_KEYWORD ("crypto", cli_type_u32),
  CLI_FLAG ("fast", .excludes = "slow,careful"),
  CLI_FLAG ("slow"),
  CLI_FLAG ("careful"),
  CLI_OPT_KEYWORD ("old-name", cli_type_u32, .deprecated = "use 'count'"),
  CLI_OPT_KEYWORD_F ("secret", cli_type_u32, CLI_F_HIDDEN),
  CLI_GROUP ("tunnel", "tunnel", CLI_KEYWORD ("ttl", cli_type_u32, .def = "64")),
  {},
};

/* a group which needs some of its keywords */
static const cli_arg_t group_args[] = {
  CLI_GROUP_REQUIRES ("tun", "tunnel", "a,b", CLI_OPT_KEYWORD ("a", cli_type_u32),
		      CLI_OPT_KEYWORD ("b", cli_type_u32)),
  {},
};

static const cli_arg_t group_scope_args[] = {
  CLI_FLAG ("enable"),
  CLI_OPT_KEYWORD ("id", cli_type_u32),
  CLI_GROUP ("source", "source", CLI_OPT_KEYWORD ("id", cli_type_u32)),
  CLI_GROUP_REQUIRES ("target", "target", "id,enable", CLI_OPT_KEYWORD ("id", cli_type_u32)),
  CLI_GROUP_REPEAT (
    "path", "path",
    CLI_GROUP_REQUIRES ("via", "next hop", "id", CLI_OPT_KEYWORD ("id", cli_type_u32))),
  {},
};

static clib_error_t *
test_group_requirements (void)
{
  static const struct
  {
    const char *input;
    const char *error;
  } cases[] = {
    { "source id 1 target enable", "'target' needs 'id'" },
    { "id 1 target enable", "'target' needs 'id'" },
    { "source id 1 target id 2", "'target' needs 'enable'" },
    { "source id 1 target id 2 enable", 0 },
    { "path via id 1 path via", "'via' needs 'id'" },
    { "path via id 1 path via id 2", 0 },
  };

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      cli_ctx_t ctx = {};
      u8 *line = format (0, "%s", cases[i].input);
      clib_error_t *e = cli_parse_line (group_scope_args, line, &ctx);
      int ok = cases[i].error ? contains (e, cases[i].error) : e == 0;

      clib_error_free (e);
      cli_ctx_free (&ctx);
      vec_free (line);
      if (!ok)
	{
	  return clib_error_return (0, "unexpected parse result for '%s'", cases[i].input);
	}
    }

  return 0;
}

static clib_error_t *
test_constraints (void)
{
  cli_ctx_t ctx = {};
  u8 *line = format (0, "");
  clib_error_t *e;
  cli_value_t *v;
  u8 *s;

  /* default */
  e = cli_parse_line (constraint_args, line, &ctx);
  TEST_ASSERT (e == 0);
  v = cli_get (&ctx, "count");
  TEST_ASSERT (v && v->u64 == 3 && v->is_default);
  TEST_ASSERT (cli_get (&ctx, "ttl") == 0);
  cli_ctx_free (&ctx);

  /* given, and the default of the group only with the group */
  vec_reset_length (line);
  line = format (line, "count 5 tunnel");
  e = cli_parse_line (constraint_args, line, &ctx);
  TEST_ASSERT (e == 0);
  v = cli_get (&ctx, "count");
  TEST_ASSERT (v && v->u64 == 5 && !v->is_default);
  v = cli_get (&ctx, "ttl");
  TEST_ASSERT (v && v->u64 == 64 && v->is_default);
  cli_ctx_free (&ctx);

  /* requires */
  vec_reset_length (line);
  line = format (line, "salt 1");
  e = cli_parse_line (constraint_args, line, &ctx);
  TEST_ASSERT (contains (e, "'salt' needs 'crypto'") && contains (e, "^^^^"));
  clib_error_free (e);
  cli_ctx_free (&ctx);
  vec_reset_length (line);
  line = format (line, "salt 1 crypto 2");
  e = cli_parse_line (constraint_args, line, &ctx);
  TEST_ASSERT (e == 0);
  cli_ctx_free (&ctx);

  /* excludes, either of the list */
  vec_reset_length (line);
  line = format (line, "fast careful");
  e = cli_parse_line (constraint_args, line, &ctx);
  TEST_ASSERT (contains (e, "'fast' can not be used together with 'careful'"));
  clib_error_free (e);
  cli_ctx_free (&ctx);
  vec_reset_length (line);
  line = format (line, "slow fast");
  e = cli_parse_line (constraint_args, line, &ctx);
  TEST_ASSERT (contains (e, "'fast' can not be used together with 'slow'"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  /* deprecated: accepted, warns, not advertised */
  vec_reset_length (line);
  line = format (line, "old-name 4");
  e = cli_parse_line (constraint_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_get (&ctx, "old-name")->u64 == 4);
  TEST_ASSERT (ctx.warnings && strstr ((char *) format (0, "%v%c", ctx.warnings, 0),
				       "'old-name' is deprecated, use 'count'"));
  cli_ctx_free (&ctx);

  s = format (0, "%U%c", format_cli_help, "test", "short", 0, constraint_args, 0);
  TEST_ASSERT (strstr ((char *) s, "old-name") == 0 && strstr ((char *) s, "secret") == 0);
  TEST_ASSERT (strstr ((char *) s, "(default 3)") && strstr ((char *) s, "(needs crypto)"));
  TEST_ASSERT (strstr ((char *) s, "(not with slow,careful)"));
  vec_free (s);

  /* a group which needs some of its keywords */
  {
    u8 *l = format (0, "tun a 1");

    e = cli_parse_line (group_args, l, &ctx);
    TEST_ASSERT (contains (e, "'tun' needs 'b'"));
    clib_error_free (e);
    cli_ctx_free (&ctx);
    vec_reset_length (l);
    l = format (l, "tun a 1 b 2");
    e = cli_parse_line (group_args, l, &ctx);
    TEST_ASSERT (e == 0);
    cli_ctx_free (&ctx);
    vec_reset_length (l);
    e = cli_parse_line (group_args, l, &ctx);
    TEST_ASSERT (e == 0 && !cli_flag (&ctx, "tun"));
    cli_ctx_free (&ctx);
    vec_free (l);
  }

  /* a type can say how its values are shown in the usage */
  {
    static const cli_arg_t bool_args[] = { CLI_VALUE ("state", cli_type_bool), {} };

    s = format (0, "%U%c", format_cli_help, "test", "short", 0, bool_args, 0);
    TEST_ASSERT (strstr ((char *) s, "usage: test {on|off}"));
    vec_free (s);
  }

  /* hidden and deprecated arguments are accepted, but not completed */
  {
    cli_candidate_t *cands = 0;
    u8 *rest = format (0, "");
    int found_hidden = 0;

    cli_complete_args (constraint_args, rest, &cands);
    for (u32 i = 0; i < vec_len (cands); i++)
      if (strstr ((char *) format (0, "%v%c", cands[i].text, 0), "secret") ||
	  strstr ((char *) format (0, "%v%c", cands[i].text, 0), "old-name"))
	found_hidden = 1;
    TEST_ASSERT (!found_hidden && vec_len (cands) > 3);
    cli_candidates_free (cands);
    vec_free (rest);
  }

  vec_free (line);
  return 0;
}

/* the types which are not tied to a component */
static const char *obj_names[] = { "alpha", "beta", 0 };

static const char *
next_obj_name (const cli_arg_t *a, u32 *iter, u32 *value, const char **help)
{
  const char *n = obj_names[*iter];

  if (!n)
    return 0;
  *value = 100 + *iter;
  /* no description, the callers must cope */
  (*iter)++;
  return n;
}

CLIB_CLI_TYPE (test_type_obj) = {
  .name = "object",
  .help = "an object",
  .next_name = next_obj_name,
  .parse = cli_names_parse,
  .complete = cli_names_complete,
};

static const cli_choice_t test_flag_choices[] = {
  { "no-stats", "no stats", 1 },
  { "interrupt_mode", "interrupts", 4 },
  { "queue", "queue", 8 },
  {},
};

static const cli_arg_t type_args[] = {
  CLI_OPT_KEYWORD ("time", cli_type_duration),
  CLI_OPT_KEYWORD ("size", cli_type_size, .min = 512, .max = 1 << 30),
  CLI_OPT_KEYWORD ("state", cli_type_bool),
  CLI_OPT_KEYWORD ("key", cli_type_hex, .max = 4),
  CLI_OPT_KEYWORD ("pct", cli_type_percent),
  CLI_OPT_KEYWORD ("flags", cli_type_flags, .choices = test_flag_choices),
  CLI_OPT_KEYWORD ("list", cli_type_u32_list, .max = 10),
  CLI_OPT_KEYWORD ("obj", test_type_obj),
  CLI_OPT_KEYWORD ("path", cli_type_file),
  CLI_OPT_KEYWORD ("interval", cli_type_u32, .implied = "1"),
  CLI_OPT_KEYWORD ("rate", cli_type_base10, .max = 10000000000ULL),
  {},
};

#define PARSE_OK(line_)                                                                            \
  do                                                                                               \
    {                                                                                              \
      u8 *l = format (0, "%s", line_);                                                             \
      e = cli_parse_line (type_args, l, &ctx);                                                     \
      vec_free (l);                                                                                \
      TEST_ASSERT (e == 0);                                                                        \
    }                                                                                              \
  while (0)

#define PARSE_FAIL(line_, substr)                                                                  \
  do                                                                                               \
    {                                                                                              \
      u8 *l = format (0, "%s", line_);                                                             \
      cli_ctx_t c = {};                                                                            \
      e = cli_parse_line (type_args, l, &c);                                                       \
      vec_free (l);                                                                                \
      TEST_ASSERT (contains (e, substr));                                                          \
      clib_error_free (e);                                                                         \
      cli_ctx_free (&c);                                                                           \
    }                                                                                              \
  while (0)

static clib_error_t *
test_types (void)
{
  cli_ctx_t ctx = {};
  clib_error_t *e;
  cli_value_t *v;
  u32 *list;

  PARSE_OK ("time 250ms");
  TEST_ASSERT (cli_get (&ctx, "time")->f64 == 0.25);
  cli_ctx_free (&ctx);
  PARSE_OK ("time 2h");
  TEST_ASSERT (cli_get (&ctx, "time")->f64 == 7200.0);
  cli_ctx_free (&ctx);
  PARSE_OK ("time 1.5");
  TEST_ASSERT (cli_get (&ctx, "time")->f64 == 1.5);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("time 5x", "not a duration");
  PARSE_FAIL ("time ms", "not a duration");

  PARSE_OK ("size 4K");
  TEST_ASSERT (cli_get (&ctx, "size")->u64 == 4096);
  cli_ctx_free (&ctx);
  PARSE_OK ("size 1MB");
  TEST_ASSERT (cli_get (&ctx, "size")->u64 == 1 << 20);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("size 100", "out of range");
  PARSE_FAIL ("size 2G", "out of range");
  PARSE_FAIL ("size 4Q", "not a size");

  PARSE_OK ("rate 12m");
  TEST_ASSERT (cli_get (&ctx, "rate")->u64 == 12000000);
  cli_ctx_free (&ctx);
  PARSE_OK ("rate 100000");
  TEST_ASSERT (cli_get (&ctx, "rate")->u64 == 100000);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("rate 11G", "out of range");
  PARSE_FAIL ("rate 4MB", "not a number");

  /* a keyword with an implied value, alone, with a value and before another one */
  PARSE_OK ("interval");
  TEST_ASSERT (cli_get (&ctx, "interval")->u64 == 1);
  cli_ctx_free (&ctx);
  PARSE_OK ("interval 5");
  TEST_ASSERT (cli_get (&ctx, "interval")->u64 == 5);
  cli_ctx_free (&ctx);
  PARSE_OK ("interval state off");
  TEST_ASSERT (cli_get (&ctx, "interval")->u64 == 1 && cli_index (&ctx, "state") == 0);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("interval 5x", "unexpected argument '5x'");

  PARSE_OK ("state off");
  TEST_ASSERT (cli_get (&ctx, "state") && cli_index (&ctx, "state") == 0);
  cli_ctx_free (&ctx);
  PARSE_OK ("state Enable");
  TEST_ASSERT (cli_index (&ctx, "state") == 1);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("state maybe", "not on or off");

  PARSE_OK ("key 0xDEadbeef");
  v = cli_get (&ctx, "key");
  TEST_ASSERT (vec_len (v->str) == 4 && v->str[0] == 0xde && v->str[3] == 0xef);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("key 0xdeadbeef00", "longer than 4 bytes");
  PARSE_FAIL ("key abc", "even number");
  PARSE_FAIL ("key zz", "not a hex string");

  PARSE_OK ("pct 12.5%");
  TEST_ASSERT (cli_get (&ctx, "pct")->f64 == 12.5);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("pct 101", "not a percentage");

  PARSE_OK ("flags NO_STATS,Interrupt-Mode");
  TEST_ASSERT (cli_get (&ctx, "flags")->u64 == 5);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("flags bogus", "unknown flag 'bogus'");

  PARSE_OK ("list 3,1,5-7");
  list = (u32 *) cli_get (&ctx, "list")->str;
  TEST_ASSERT (vec_len (list) == 5 && list[0] == 3 && list[1] == 1 && list[4] == 7);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("list 1,,2", "not a list");
  PARSE_FAIL ("list 7-5", "not a list");
  PARSE_FAIL ("list 1-20", "not a list of up to 10");

  PARSE_OK ("obj beta");
  TEST_ASSERT (cli_index (&ctx, "obj") == 101);
  cli_ctx_free (&ctx);
  PARSE_FAIL ("obj bata", "unknown object 'bata', did you mean 'beta'");

  PARSE_OK ("path /tmp/x");
  TEST_ASSERT (vec_len (cli_get (&ctx, "path")->str) == 6);
  cli_ctx_free (&ctx);

  /* completion of the flags continues after the comma */
  {
    cli_candidate_t *cands = 0;
    u8 *rest = format (0, "flags no-stats,qu");

    cli_complete_args (type_args, rest, &cands);
    TEST_ASSERT (vec_len (cands) == 1 &&
		 strstr ((char *) format (0, "%v%c", cands[0].text, 0), "no-stats,queue"));
    cli_candidates_free (cands);
    vec_free (rest);
  }
  return 0;
}

static const cli_arg_t *leak_args =
  CLI_ARGS (CLI_VALUE ("text", cli_type_string), CLI_VALUE ("n", cli_type_u32),
	    CLI_OPT_KEYWORD ("count", cli_type_u32),
	    CLI_OPT_KEYWORD_F ("tag", cli_type_string, CLI_F_REPEAT));

/* every parse, completion and cleanup path must free the owned strings */
static clib_error_t *
test_leaks (void)
{
  const char *lines[] = {
    "hello bad", "hello 5 | head 3", "hello 5", "hello 5 | tail 2", "hello 5 count 2 tag a tag b", 0
  };
  clib_mem_usage_t before, after;

  for (u32 pass = 0; pass < 2; pass++)
    {
      if (pass)
	clib_mem_get_heap_usage (clib_mem_get_heap (), &before);

      for (u32 i = 0; i < 5000; i++)
	for (u32 j = 0; lines[j]; j++)
	  {
	    cli_ctx_t ctx = {};
	    u8 *l = format (0, "%s", lines[j]), *c = format (0, "hello ");
	    cli_candidate_t *cands = 0;
	    clib_error_t *e = cli_parse_line (leak_args, l, &ctx);

	    if (e)
	      clib_error_free (e);
	    cli_ctx_free (&ctx);
	    cli_complete_args (leak_args, c, &cands);
	    cli_candidates_free (cands);
	    vec_free (c);
	    vec_free (l);
	  }
    }

  clib_mem_get_heap_usage (clib_mem_get_heap (), &after);
  TEST_ASSERT (after.bytes_used < before.bytes_used + 4096);
  return 0;
}

static const cli_arg_t alt_args[] = {
  CLI_VALUE ("target", test_type_name, .alt_keyword = "index", .help = "name or index"),
  CLI_OPT_KEYWORD ("count", cli_type_u32),
  {},
};

static clib_error_t *
test_alt_keyword (void)
{
  cli_ctx_t ctx = {};
  cli_candidate_t *cands = 0;
  clib_error_t *e;
  u8 *line = format (0, "beta count 2");
  u8 *c = format (0, "in");

  e = cli_parse_line (alt_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_index (&ctx, "target") == 1 && cli_u64 (&ctx, "count", 0) == 2);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "index 7 count 2");
  e = cli_parse_line (alt_args, line, &ctx);
  TEST_ASSERT (e == 0 && cli_index (&ctx, "target") == 7 && cli_u64 (&ctx, "count", 0) == 2);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "index");
  e = cli_parse_line (alt_args, line, &ctx);
  TEST_ASSERT (contains (e, "missing value for 'index'"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "index x");
  e = cli_parse_line (alt_args, line, &ctx);
  TEST_ASSERT (contains (e, "'x' is not a number"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "nobody");
  e = cli_parse_line (alt_args, line, &ctx);
  TEST_ASSERT (contains (e, "unknown name 'nobody'"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  cli_complete_args (alt_args, c, &cands);
  TEST_ASSERT (vec_len (cands) == 1 &&
	       strcmp ((char *) format (0, "%v%c", cands[0].text, 0), "index") == 0);
  cli_candidates_free (cands);

  vec_free (c);
  vec_free (line);
  return 0;
}

static const cli_arg_t time_range_args[] = {
  CLI_OPT_KEYWORD_F ("range", cli_type_time_range, CLI_F_REPEAT),
  {},
};

static clib_error_t *
test_time_range (void)
{
  static const char *bad[][2] = {
    { "mon", "is not days and hours" },
    { "mon/", "is not days and hours" },
    { "mox/09:00-10:00", "is not days and hours" },
    { "mo/09:00-10:00", "is not days and hours" },
    { "mon-/09:00-10:00", "is not days and hours" },
    { "/09:00-10:00", "is not days and hours" },
    { "mon/09:00", "is not days and hours" },
    { "mon/09:00-10:00x", "is not days and hours" },
    { "mon/25:00-26:00", "is not days and hours" },
    { "mon/09:60-10:00", "is not days and hours" },
    { "mon/09:00:60-10:00", "is not days and hours" },
    { "mon/09:00-24:01", "is not days and hours" },
    { "fri-mon/09:00-10:00", "the last day is before the first" },
    { "mon/10:00-10:00", "the end time is not after the start time" },
  };
  clib_timebase_range_t *r;
  cli_ctx_t ctx = {};
  clib_error_t *e;
  cli_value_t *v;
  u8 *line = format (0, "range Monday-tue/7:59-18:01 range sat/22:00:30-24:00");

  e = cli_parse_line (time_range_args, line, &ctx);
  TEST_ASSERT (e == 0);
  v = cli_get (&ctx, "range");
  r = (clib_timebase_range_t *) v->str;
  TEST_ASSERT (vec_len (r) == 2);
  TEST_ASSERT (r[0].start == 86400 + 28740 && r[0].end == 86400 + 64860);
  TEST_ASSERT (r[1].start == 2 * 86400 + 28740 && r[1].end == 2 * 86400 + 64860);
  v = cli_get_next (&ctx, v);
  r = (clib_timebase_range_t *) v->str;
  TEST_ASSERT (vec_len (r) == 1);
  TEST_ASSERT (r[0].start == 6 * 86400 + 79230 && r[0].end == 7 * 86400);
  TEST_ASSERT (cli_get_next (&ctx, v) == 0);
  cli_ctx_free (&ctx);

  for (u32 i = 0; i < ARRAY_LEN (bad); i++)
    {
      vec_reset_length (line);
      line = format (line, "range %s", bad[i][0]);
      e = cli_parse_line (time_range_args, line, &ctx);
      TEST_ASSERT (contains (e, (char *) bad[i][1]));
      clib_error_free (e);
      cli_ctx_free (&ctx);
    }

  vec_free (line);
  return 0;
}

static const cli_arg_t time_ranges_args[] = {
  CLI_OPT_KEYWORD ("range", cli_type_time_ranges),
  CLI_OPT_KEYWORD ("count", cli_type_u32),
  CLI_OPT_KEYWORD ("weekend", cli_type_time_ranges, .def = "Sun 10 - 12 Sat 10 - 12"),
  {},
};

static u8 *
complete_time_ranges (char *line)
{
  cli_candidate_t *c, *cands = 0;
  u8 *l = format (0, "%s", line), *s = 0;

  cli_complete_args (time_ranges_args, l, &cands);
  vec_foreach (c, cands)
    s = format (s, "%s%v", c == cands ? "" : ",", c->text);
  s = format (s, "%c", 0);
  cli_candidates_free (cands);
  vec_free (l);
  return s;
}

/* a value of several words, see cli_type_t.parse_words */
static clib_error_t *
test_time_ranges (void)
{
  static const char *bad[][2] = {
    { "range", "missing value" },
    { "range count 3", "'count' is not days and hours" },
    { "range Mon", "'Mon' is not days and hours" },
    { "range Mon 09:00", "'Mon' is not days and hours" },
    { "range Mon - 09:00 - 17:00", "'Mon' is not days and hours" },
    { "range Mon 09:00 - 17:00x", "'17:00x' is not days and hours" },
    { "range Mon 09:00 - 17:00 Tue 10:00", "'Tue' is not days and hours" },
    { "range Mon 25 - 26", "'Mon' is not days and hours" },
    { "range Fri - Mon 9 - 17", "the last day is before the first" },
    { "range Mon 17:00 - 09:00", "the end time is not after the start time" },
    { "range Mon 9 - 17 bogus", "unexpected argument 'bogus'" },
  };
  static const char *completions[][2] = {
    { "range ", "" },
    { "range m", "Mon" },
    { "range Mon - ", "" },
    { "range Mon - Fri 9 - 17 ", "count,weekend" },
    { "range Mon - Fri 9 - 17 s", "Sat,Sun" },
    { "range Mon - Fri 9 - 17 c", "count" },
  };
  clib_timebase_range_t *r;
  cli_ctx_t ctx = {};
  clib_error_t *e;
  cli_value_t *v;
  u8 *s, *line = format (0, "range Mon - Wed 09:00 - 17:00 sat 8-20:30:15 count 3");

  e = cli_parse_line (time_ranges_args, line, &ctx);
  TEST_ASSERT (e == 0);
  v = cli_get (&ctx, "range");
  TEST_ASSERT (v->tok == 0);
  r = (clib_timebase_range_t *) v->str;
  TEST_ASSERT (vec_len (r) == 4);
  TEST_ASSERT (r[0].start == 86400 + 32400 && r[0].end == 86400 + 61200);
  TEST_ASSERT (r[2].start == 3 * 86400 + 32400 && r[2].end == 3 * 86400 + 61200);
  TEST_ASSERT (r[3].start == 6 * 86400 + 28800 && r[3].end == 6 * 86400 + 73815);
  TEST_ASSERT (cli_u64 (&ctx, "count", 0) == 3);
  v = cli_get (&ctx, "weekend");
  TEST_ASSERT (v->is_default);
  r = (clib_timebase_range_t *) v->str;
  TEST_ASSERT (vec_len (r) == 2 && r[0].start == 36000 && r[1].end == 6 * 86400 + 43200);
  cli_ctx_free (&ctx);

  for (u32 i = 0; i < ARRAY_LEN (bad); i++)
    {
      vec_reset_length (line);
      line = format (line, "%s", bad[i][0]);
      e = cli_parse_line (time_ranges_args, line, &ctx);
      TEST_ASSERT (contains (e, (char *) bad[i][1]));
      clib_error_free (e);
      cli_ctx_free (&ctx);
    }

  for (u32 i = 0; i < ARRAY_LEN (completions); i++)
    {
      int ok;

      s = complete_time_ranges ((char *) completions[i][0]);
      ok = strcmp ((char *) s, completions[i][1]) == 0;
      vec_free (s);
      TEST_ASSERT (ok);
    }

  vec_free (line);
  return 0;
}

/* a group with a keyword of its own name */
static const cli_arg_t same_name_args[] = {
  CLI_GROUP ("list", "a group", CLI_OPT_KEYWORD_F ("list", cli_type_u32, CLI_F_REPEAT)),
  {},
};

static clib_error_t *
test_group_same_name (void)
{
  cli_ctx_t ctx = {};
  u8 *line = format (0, "list list 1 list 2");
  clib_error_t *e = cli_parse_line (same_name_args, line, &ctx);
  cli_value_t *v;

  TEST_ASSERT (e == 0 && vec_len (ctx.values) == 3);
  v = ctx.values;
  TEST_ASSERT (v[0].arg == same_name_args);
  TEST_ASSERT (v[1].arg == same_name_args[0].children && v[1].u64 == 1);
  TEST_ASSERT (v[2].arg == same_name_args[0].children && v[2].u64 == 2);
  cli_ctx_free (&ctx);
  vec_free (line);
  return 0;
}

/* a name used by two groups and outside of them */
static const cli_arg_t shared_name_args[] = {
  CLI_OPT_KEYWORD ("weight", cli_type_u32),
  CLI_GROUP ("match", "a group", CLI_OPT_KEYWORD ("weight", cli_type_u32), CLI_FLAG ("exact")),
  CLI_GROUP ("rewrite", "a second group", CLI_OPT_KEYWORD ("weight", cli_type_u32)),
  CLI_GROUP ("other", "a group without the name", CLI_FLAG ("fast")),
  {},
};

static clib_error_t *
test_group_shared_name (void)
{
  const cli_arg_t *outer = &shared_name_args[0];
  const cli_arg_t *match = shared_name_args[1].children;
  const cli_arg_t *rewrite = shared_name_args[2].children;
  cli_ctx_t ctx = {};
  u8 *line = format (0, "weight 1 match weight 2 rewrite weight 3 exact");
  clib_error_t *e = cli_parse_line (shared_name_args, line, &ctx);
  cli_value_t *v;

  TEST_ASSERT (e == 0 && vec_len (ctx.values) == 6);
  v = ctx.values;
  TEST_ASSERT (v[0].arg == outer && v[0].u64 == 1);
  TEST_ASSERT (v[2].arg == match && v[2].u64 == 2);
  TEST_ASSERT (v[4].arg == rewrite && v[4].u64 == 3);
  /* only an earlier group has it */
  TEST_ASSERT (v[5].arg == &match[1]);
  cli_ctx_free (&ctx);
  vec_free (line);

  /* the keyword outside comes before those of earlier groups */
  line = format (0, "match other weight 4");
  e = cli_parse_line (shared_name_args, line, &ctx);
  TEST_ASSERT (e == 0 && vec_len (ctx.values) == 3);
  v = ctx.values;
  TEST_ASSERT (v[2].arg == outer && v[2].u64 == 4);
  cli_ctx_free (&ctx);
  vec_free (line);
  return 0;
}

/* a repeated group with a repeated group in it */
static const cli_arg_t nested_args[] = {
  CLI_GROUP ("route", "a group", CLI_OPT_KEYWORD ("table", cli_type_u32),
	     CLI_GROUP_REPEAT ("path", "a repeated group",
			       CLI_OPT_KEYWORD ("weight", cli_type_u32, .def = "1"),
			       CLI_OPT_KEYWORD_F ("label", cli_type_u32, CLI_F_REPEAT),
			       CLI_FLAG ("local", .requires = "weight"))),
  CLI_OPT_KEYWORD ("count", cli_type_u32),
  {},
};

static const cli_arg_t long_choice_args[] = {
  CLI_ENUM ("m", 0, { "a-choice-with-a-long-name", "help", 1 }),
  {},
};

static clib_error_t *
test_group_nested (void)
{
  const cli_arg_t *route = &nested_args[0];
  const cli_arg_t *table = &route->children[0];
  const cli_arg_t *path = &route->children[1];
  const cli_arg_t *weight = &path->children[0];
  const cli_arg_t *label = &path->children[1];
  cli_candidate_t *cands = 0;
  cli_ctx_t ctx = {};
  u8 *line = format (0, "route path weight 2 label 5 label 6 path label 7 table 3 count 4");
  clib_error_t *e = cli_parse_line (nested_args, line, &ctx);
  cli_value_t *v;
  u8 *s;

  /* the 9 values which were typed and the default weight of the second path */
  TEST_ASSERT (e == 0 && vec_len (ctx.values) == 10);
  v = ctx.values;
  TEST_ASSERT (v[0].arg == route && v[0].group == 0);
  TEST_ASSERT (v[1].arg == path && v[1].group == 1);
  TEST_ASSERT (v[2].arg == weight && v[2].group == 2 && v[2].u64 == 2);
  TEST_ASSERT (v[3].arg == label && v[3].group == 2 && v[3].u64 == 5);
  TEST_ASSERT (v[4].arg == label && v[4].group == 2 && v[4].u64 == 6);
  TEST_ASSERT (v[5].arg == path && v[5].group == 1);
  TEST_ASSERT (v[6].arg == label && v[6].group == 6 && v[6].u64 == 7);
  /* a keyword of the group which the paths are in */
  TEST_ASSERT (v[7].arg == table && v[7].group == 1 && v[7].u64 == 3);
  TEST_ASSERT (v[8].arg == &nested_args[1] && v[8].group == 0);
  TEST_ASSERT (v[9].arg == weight && v[9].group == 6 && v[9].is_default && v[9].u64 == 1);
  cli_ctx_free (&ctx);

  /* a keyword can be given once in each instance */
  vec_reset_length (line);
  line = format (line, "route path weight 2 path weight 3");
  e = cli_parse_line (nested_args, line, &ctx);
  TEST_ASSERT (e == 0 && vec_len (ctx.values) == 5);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "route path weight 2 weight 3");
  e = cli_parse_line (nested_args, line, &ctx);
  TEST_ASSERT (contains (e, "'weight' given more than once"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  /* a group which is not repeated */
  vec_reset_length (line);
  line = format (line, "route path route");
  e = cli_parse_line (nested_args, line, &ctx);
  TEST_ASSERT (contains (e, "'route' given more than once"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  /* the keyword of an inner group needs the outer ones */
  vec_reset_length (line);
  line = format (line, "weight 2");
  e = cli_parse_line (nested_args, line, &ctx);
  TEST_ASSERT (contains (e, "only valid after 'path'"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  /* what one instance has does not satisfy another one */
  vec_reset_length (line);
  line = format (line, "route path weight 2 local path local");
  e = cli_parse_line (nested_args, line, &ctx);
  TEST_ASSERT (contains (e, "'local' needs 'weight'"));
  clib_error_free (e);
  cli_ctx_free (&ctx);

  vec_reset_length (line);
  line = format (line, "route path ");
  cli_complete_args (nested_args, line, &cands);
  /* weight, label, local, path again, table of route, and count */
  TEST_ASSERT (vec_len (cands) == 6);
  cli_candidates_free (cands);

  s = format (0, "%U%c", format_cli_help, "test", "short", 0, nested_args, 0);
  TEST_ASSERT (strstr ((char *) s, "\n    path ") &&
	       strstr ((char *) s, "\n      weight <number>"));
  vec_free (s);

  /* the name of a choice which is longer than the labels is not cut */
  s = format (0, "%U%c", format_cli_help, "test", "short", 0, long_choice_args, 0);
  TEST_ASSERT (strstr ((char *) s, "a-choice-with-a-long-name help"));
  vec_free (s);

  vec_free (line);
  return 0;
}

/* a name which selects the arguments which follow it */
static const cli_arg_t alpha_args[] = {
  CLI_OPT_KEYWORD ("count", cli_type_u32, .def = "3"),
  CLI_FLAG ("verbose"),
  {},
};

static const cli_arg_t beta_args[] = {
  CLI_KEYWORD ("size", cli_type_u32),
  {},
};

static const cli_arg_t *
next_args_of_name (const cli_arg_t *a, const cli_value_t *v, const char **help)
{
  if (help && v->index == 0)
    *help = "the first name";

  return v->index == 0 ? alpha_args : v->index == 1 ? beta_args : 0;
}

CLIB_CLI_TYPE (test_type_selector) = {
  .name = "selector",
  .help = "one of the test names",
  .parse = parse_name,
  .complete = complete_name,
  .next_args = next_args_of_name,
};

static const cli_arg_t selector_args[] = {
  CLI_VALUE ("target", test_type_selector),
  {},
};

static const cli_arg_t keyword_selector_args[] = {
  CLI_KEYWORD ("target", test_type_selector),
  {},
};

/* whether the only candidate is name, the text of a candidate is a vector */
static int
is_only_candidate (cli_candidate_t *c, const char *name)
{
  return vec_len (c) == 1 && vec_len (c->text) == strlen (name) &&
	 memcmp (c->text, name, vec_len (c->text)) == 0;
}

static clib_error_t *
test_next_args (void)
{
  cli_candidate_t *cands = 0;
  cli_ctx_t ctx = {};
  clib_error_t *e;
  u8 *line = 0;

#define LINE(args, text)                                                                           \
  vec_reset_length (line);                                                                         \
  line = format (line, "%s", text);                                                                \
  e = cli_parse_line (args, line, &ctx)
#define FAILS(text, msg)                                                                           \
  LINE (selector_args, text);                                                                      \
  TEST_ASSERT (contains (e, msg));                                                                 \
  clib_error_free (e);                                                                             \
  cli_ctx_free (&ctx)
#define COMPLETE(text)                                                                             \
  cli_candidates_free (cands);                                                                     \
  cands = 0;                                                                                       \
  vec_reset_length (line);                                                                         \
  line = format (line, "%s", text);                                                                \
  cli_complete_args (selector_args, line, &cands)

  LINE (selector_args, "alpha count 5 verbose");
  TEST_ASSERT (e == 0 && cli_index (&ctx, "target") == 0 && cli_u64 (&ctx, "count", 0) == 5);
  TEST_ASSERT (cli_flag (&ctx, "verbose"));
  cli_ctx_free (&ctx);

  /* the selected arguments have their defaults */
  LINE (selector_args, "alpha");
  TEST_ASSERT (e == 0 && cli_u64 (&ctx, "count", 0) == 3);
  cli_ctx_free (&ctx);

  LINE (selector_args, "gamma");
  TEST_ASSERT (e == 0 && cli_index (&ctx, "target") == 2 && !cli_get (&ctx, "count"));
  cli_ctx_free (&ctx);

  /* the keyword is at the right token after a value which selects arguments */
  LINE (keyword_selector_args, "target beta size 2");
  TEST_ASSERT (e == 0 && cli_get (&ctx, "target")->tok == 0 && cli_u64 (&ctx, "size", 0) == 2);
  cli_ctx_free (&ctx);

  FAILS ("beta", "missing argument size <size>");
  FAILS ("beta size 2 count 2", "unexpected argument 'count'");
  FAILS ("gamma size 2", "unexpected argument 'size'");
  FAILS ("alpha cout 2", "did you mean 'count'");

  COMPLETE ("al");
  TEST_ASSERT (is_only_candidate (cands, "alpha"));
  COMPLETE ("beta ");
  TEST_ASSERT (is_only_candidate (cands, "size"));
  COMPLETE ("alpha v");
  TEST_ASSERT (is_only_candidate (cands, "verbose"));
  cli_candidates_free (cands);

  LINE (selector_args, "alpha ?");
  TEST_ASSERT (e == 0 && ctx.help && ctx.help_args == alpha_args);
  TEST_ASSERT (strcmp (ctx.help_text, "the first name") == 0);
  TEST_ASSERT (vec_len (ctx.help_words) == 5 && memcmp (ctx.help_words, "alpha", 5) == 0);
  cli_ctx_free (&ctx);

  /* help of an incomplete line */
  LINE (selector_args, "beta size ?");
  TEST_ASSERT (e == 0 && ctx.help && ctx.help_args == beta_args && !ctx.help_text);
  cli_ctx_free (&ctx);

  LINE (selector_args, "nobody ?");
  TEST_ASSERT (e == 0 && ctx.help && !ctx.help_args);
  cli_ctx_free (&ctx);

#undef LINE
#undef FAILS
#undef COMPLETE
  vec_free (line);
  return 0;
}

int
main (int argc, char *argv[])
{
  clib_error_t *err;

  clib_mem_init (0, 256 << 20);

  if ((err = test_parse ()) || (err = test_errors ()) || (err = test_completion ()) ||
      (err = test_filters ()) || (err = test_output ()) || (err = test_rest_and_pipeline ()) ||
      (err = test_help_and_schema ()) || (err = test_constraints ()) || (err = test_types ()) ||
      (err = test_alt_keyword ()) || (err = test_next_args ()) || (err = test_group_same_name ()) ||
      (err = test_group_shared_name ()) || (err = test_group_nested ()) ||
      (err = test_group_requirements ()) || (err = test_time_range ()) ||
      (err = test_time_ranges ()) || (err = test_leaks ()))
    {
      fformat (stdout, "%U\n", format_clib_error, err);
      clib_error_free (err);
      return 1;
    }

  return 0;
}
