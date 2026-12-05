/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vppinfra/format.h>
#include <vppinfra/json.h>
#include <vppinfra/yaml.h>

#define TEST_ASSERT(c)                                                                             \
  if (!(c))                                                                                        \
    return clib_error_return (0, "%s:%d: assertion failed: %s", __func__, __LINE__, #c);

/* map values are named by their key, which can be empty */
static void
yaml_to_json (clib_json_text_t *j, clib_yaml_doc_t *d, u32 ni)
{
  clib_yaml_node_t *n = clib_yaml_node (d, ni);
  int named = n->key != CLIB_YAML_INVALID_INDEX;
  u8 *name = named ? clib_yaml_node (d, n->key)->scalar : 0;

  if (n->type == CLIB_YAML_NODE_SCALAR)
    {
      if (named)
	clib_json_add_string (j, "%v", "%v", name, n->scalar);
      else
	clib_json_add_string (j, 0, "%v", n->scalar);
      return;
    }

  if (n->type == CLIB_YAML_NODE_MAP)
    {
      if (named)
	clib_json_add_object (j, "%v", name);
      else
	clib_json_add_object (j, 0);

      for (u32 i = 0; i < vec_len (n->pairs); i++)
	yaml_to_json (j, d, n->pairs[i].value);
    }
  else
    {
      if (named)
	clib_json_add_array (j, "%v", name);
      else
	clib_json_add_array (j, 0);

      for (u32 i = 0; i < vec_len (n->items); i++)
	yaml_to_json (j, d, n->items[i]);
    }
  clib_json_parent (j);
}

/* expected values are from PyYAML BaseLoader, which does not type scalars */
static const struct
{
  const char *yaml, *json;
} valid[] = {
  { "", "null" },
  { "# only a comment\n", "null" },
  { "---\n", "\"\"" },
  { "--- # c\na: 1\n", "{\"a\":\"1\"}" },
  { "\357\273\277a: 1\n", "{\"a\":\"1\"}" },
  { "a", "\"a\"" },
  { "a: 1\nb: 2\n", "{\"a\":\"1\",\"b\":\"2\"}" },
  { "a:\nb: x\n", "{\"a\":\"\",\"b\":\"x\"}" },
  { "a: # c\n  b: 1\n", "{\"a\":{\"b\":\"1\"}}" },
  { "a:\n  b:\n    c: d\n  e: f\ng: h\n", "{\"a\":{\"b\":{\"c\":\"d\"},\"e\":\"f\"},\"g\":\"h\"}" },
  { "a:\n- 1\n- 2\nb: 3\n", "{\"a\":[\"1\",\"2\"],\"b\":\"3\"}" },
  { "a:\n  - 1\n  -\n  - 3\n", "{\"a\":[\"1\",\"\",\"3\"]}" },
  { "- - a\n  - b\n- c\n", "[[\"a\",\"b\"],\"c\"]" },
  { "- a: 1\n  b: 2\n- c: 3\n", "[{\"a\":\"1\",\"b\":\"2\"},{\"c\":\"3\"}]" },
  { "-\n  a: 1\n", "[{\"a\":\"1\"}]" },
  { "- a: 1\n  b:\n  - x\n  c: 2\n", "[{\"a\":\"1\",\"b\":[\"x\"],\"c\":\"2\"}]" },
  { "a: []\nb: {}\n", "{\"a\":[],\"b\":{}}" },
  { "a: {x: 1, y: [2, 3], z: {w: v}}\n",
    "{\"a\":{\"x\":\"1\",\"y\":[\"2\",\"3\"],\"z\":{\"w\":\"v\"}}}" },
  { "[a, b,]\n", "[\"a\",\"b\"]" },
  { "a: [1,\n  2]\n", "{\"a\":[\"1\",\"2\"]}" },
  { "a: [\n  1,\n  2\n]\n", "{\"a\":[\"1\",\"2\"]}" },
  { "{\"a\":1, \"b\":[true,false,null]}", "{\"a\":\"1\",\"b\":[\"true\",\"false\",\"null\"]}" },
  { "a: {b: }\n", "{\"a\":{\"b\":\"\"}}" },
  { "a: 'it''s'\n", "{\"a\":\"it's\"}" },
  { "a: \"q\\\"x\\\\y\\n\\t\\u00e9\\x41\\U0001F600\\/\\e\"\n",
    "{\"a\":\"q\\\"x\\\\y\\n\\t\303\251A\360\237\230\200/\\u001b\"}" },
  { "a: ''\nb: \"\"\n", "{\"a\":\"\",\"b\":\"\"}" },
  { "'a b': 1\n\"k\": v\n", "{\"a b\":\"1\",\"k\":\"v\"}" },
  { "a: b c  # comment\n", "{\"a\":\"b c\"}" },
  { "a: b#c\n", "{\"a\":\"b#c\"}" },
  { "a: http://x.y/z\n", "{\"a\":\"http://x.y/z\"}" },
  { "a: -b\n", "{\"a\":\"-b\"}" },
  { "a: :x\n", "{\"a\":\":x\"}" },
  { "dev 0000:01:00.0:\n  name: eth0\n", "{\"dev 0000:01:00.0\":{\"name\":\"eth0\"}}" },
  { "a: 2001:db8::1/64\n", "{\"a\":\"2001:db8::1/64\"}" },
  { "  a: 1\n  b: 2\n", "{\"a\":\"1\",\"b\":\"2\"}" },
  { "a: true\nb: no\nc: null\nd: ~\ne: 1.10\nf: 0755\n",
    "{\"a\":\"true\",\"b\":\"no\",\"c\":\"null\",\"d\":\"~\",\"e\":\"1.10\",\"f\":\"0755\"}" },
  { "a: \303\251\n\303\274: x\n", "{\"a\":\"\303\251\",\"\303\274\":\"x\"}" },
  { "a:\r\n  b: 1\r\n", "{\"a\":{\"b\":\"1\"}}" },
  { "a:\n  [1, 2]\n", "{\"a\":[\"1\",\"2\"]}" },
  { "a  :  1  \n", "{\"a\":\"1\"}" },
  { "a: [a b, c d]\n", "{\"a\":[\"a b\",\"c d\"]}" },
  { "a: x,y\n", "{\"a\":\"x,y\"}" },
  { "-a: 1\n", "{\"-a\":\"1\"}" },
  { ":a: 1\n", "{\":a\":\"1\"}" },
  { "a: '#x'\n", "{\"a\":\"#x\"}" },
  { "a:\n\n  b: 1\n", "{\"a\":{\"b\":\"1\"}}" },
  { "a: ' x '\n", "{\"a\":\" x \"}" },
  { "'': x\n", "{\"\":\"x\"}" },
};

static const struct
{
  const char *yaml;
  u32 line, col;
  const char *error;
} invalid[] = {
  { "a: 1\na: 2\n", 2, 1, "duplicate key 'a'" },
  { "{a: 1, a: 2}", 1, 8, "duplicate key" },
  { "<<: x\n", 1, 1, "merge keys" },
  { "a: &x 1\n", 1, 4, "anchors" },
  { "a: *x\n", 1, 4, "aliases" },
  { "a: !!str 1\n", 1, 4, "tags" },
  { "a: |\n  x\n", 1, 4, "block scalars" },
  { "a: >\n  x\n", 1, 4, "block scalars" },
  { "? a\n: b\n", 1, 1, "complex mapping keys" },
  { "%YAML 1.2\n---\na: 1\n", 1, 1, "directives" },
  { "a: 1\n---\nb: 2\n", 2, 1, "multiple documents" },
  { "a: 1\n...\n", 2, 1, "document end" },
  { "a:\tb\n", 1, 3, "tab" },
  { "\ta: 1\n", 1, 1, "tab" },
  { "a: 'x\n  y'\n", 1, 4, "multi-line quoted" },
  { "a: \"\\0\"\n", 1, 5, "NUL" },
  { "a: b\n   c\n", 2, 4, "bad indentation" },
  { "a: x: y\n", 1, 4, "mapping values" },
  { "a: - b\n", 1, 4, "block sequence" },
  { "a: [1, 2\n", 2, 1, "unterminated flow" },
  { "a: [1 [2]]\n", 1, 7, "expected ','" },
  { "a: {b}\n", 1, 6, "expected ':'" },
  { "[a: 1]\n", 1, 3, "mappings in flow sequences" },
  { "a: [::1]\n", 1, 5, "':' can not" },
  { "a: \"\\q\"\n", 1, 5, "invalid escape" },
  { "a: \001\n", 1, 4, "control characters" },
  { "a: \377\n", 1, 4, "invalid UTF-8" },
  { "a: 1\n  b: 2\n", 2, 3, "bad indentation" },
  { "- a\nb: 1\n", 2, 1, "unexpected content" },
  { "a: 'x\n", 1, 4, "multi-line" },
  { "a: @x\n", 1, 4, "can not start" },
  { "a: {[1]: 2}\n", 1, 5, "collections as mapping keys" },
};

/* the document as compact JSON, 'null' for an empty one */
static u8 *
format_yaml_as_json (u8 *s, va_list *args)
{
  clib_yaml_doc_t *d = va_arg (*args, clib_yaml_doc_t *);
  clib_json_text_t j;

  if (d->root == CLIB_YAML_INVALID_INDEX)
    return format (s, "null");

  clib_json_init (&j);
  clib_json_set_indent (&j, 0);
  yaml_to_json (&j, d, d->root);
  s = format (s, "%U", format_clib_json_text, &j);
  clib_json_free (&j);
  return s;
}

static clib_error_t *
test_yaml_valid (void)
{
  for (int n = 0; n < ARRAY_LEN (valid); n++)
    {
      clib_yaml_doc_t d, d2;
      clib_json_text_t j;
      u8 *got, *want, *text;
      clib_error_t *err;

      err = clib_yaml_parse (&d, (u8 *) valid[n].yaml, strlen (valid[n].yaml));
      if (err)
	return clib_error_return (0, "'%s' failed: %U", valid[n].yaml, format_clib_error, err);

      /* the expected text, formatted the same way as the result */
      TEST_ASSERT (
	clib_json_init_from_string (&j, (char *) valid[n].json, strlen (valid[n].json)) == 0);
      clib_json_set_indent (&j, 0);
      want = format (0, "%U", format_clib_json_text, &j);
      clib_json_free (&j);
      got = format (0, "%U", format_yaml_as_json, &d);
      if (!vec_is_equal (got, want))
	return clib_error_return (0, "'%s' is %v, expected %v", valid[n].yaml, got, want);
      vec_free (got);

      /* what the writer writes reads back the same */
      text = format (0, "%U", format_clib_yaml_doc, &d);
      clib_yaml_free (&d);
      err = clib_yaml_parse (&d2, text, vec_len (text));
      if (err)
	return clib_error_return (0, "'%s' written as '%v' failed: %U", valid[n].yaml, text,
				  format_clib_error, err);
      got = format (0, "%U", format_yaml_as_json, &d2);
      if (!vec_is_equal (got, want))
	return clib_error_return (0, "'%s' written as '%v' is %v", valid[n].yaml, text, got);
      clib_yaml_free (&d2);
      vec_free (got);
      vec_free (want);
      vec_free (text);
    }
  return 0;
}

static clib_error_t *
test_yaml_invalid (void)
{
  for (int n = 0; n < ARRAY_LEN (invalid); n++)
    {
      clib_yaml_doc_t d;
      clib_error_t *err = clib_yaml_parse (&d, (u8 *) invalid[n].yaml, strlen (invalid[n].yaml));
      u8 *msg, *want;
      int ok;

      if (err == 0)
	return clib_error_return (0, "'%s' was accepted", invalid[n].yaml);

      msg = format (0, "%v%c", err->what, 0);
      want = format (0, "line %u column %u: %c", invalid[n].line, invalid[n].col, 0);
      ok = strstr ((char *) msg, (char *) want) && strstr ((char *) msg, invalid[n].error);
      clib_error_free (err);
      if (!ok)
	return clib_error_return (0, "'%s' failed with '%s', expected '%s%s'", invalid[n].yaml, msg,
				  want, invalid[n].error);
      vec_free (msg);
      vec_free (want);
      TEST_ASSERT (d.nodes == 0 && d.root == CLIB_YAML_INVALID_INDEX);
    }
  return 0;
}

static int
yaml_format_is (u8 *s, char *expected)
{
  int equal = vec_len (s) == strlen (expected) && memcmp (s, expected, vec_len (s)) == 0;

  vec_free (s);
  return equal;
}

static clib_error_t *
test_yaml_nodes (void)
{
  char *text = "a: 1\n"
	       "b:\n"
	       "  - x\n"
	       "  - y: 2\n"
	       "    'z': [1, \"2\", {é: q}]\n"
	       "c: \"1.10\"\n";
  clib_yaml_doc_t d;
  clib_yaml_node_t *n;
  u32 b, y, z, q, c;

  TEST_ASSERT (clib_yaml_parse (&d, (u8 *) text, strlen (text)) == 0);
  TEST_ASSERT (clib_yaml_node (&d, d.root)->type == CLIB_YAML_NODE_MAP);
  TEST_ASSERT (clib_yaml_map_get (&d, d.root, "nope") == CLIB_YAML_INVALID_INDEX);

  b = clib_yaml_map_get (&d, d.root, "b");
  n = clib_yaml_node (&d, b);
  TEST_ASSERT (n->type == CLIB_YAML_NODE_SEQ && vec_len (n->items) == 2);
  TEST_ASSERT (n->line == 3 && n->col == 3);

  y = clib_yaml_node (&d, b)->items[1];
  z = clib_yaml_map_get (&d, y, "z");
  n = clib_yaml_node (&d, z);
  TEST_ASSERT (n->type == CLIB_YAML_NODE_SEQ && n->line == 5 && n->col == 10);
  TEST_ASSERT (clib_yaml_node (&d, n->key)->style == CLIB_YAML_STYLE_SINGLE_QUOTED);
  TEST_ASSERT (clib_yaml_node (&d, n->items[1])->style == CLIB_YAML_STYLE_DOUBLE_QUOTED);

  q = clib_yaml_map_get (&d, clib_yaml_node (&d, z)->items[2], "é");
  n = clib_yaml_node (&d, q);
  /* columns count characters */
  TEST_ASSERT (yaml_format_is (format (0, "%v", n->scalar), "q"));
  TEST_ASSERT (n->line == 5 && n->col == 23);

  TEST_ASSERT (yaml_format_is (format (0, "%U", format_clib_yaml_path, &d, q), "b[1].z[2].é"));
  TEST_ASSERT (yaml_format_is (
    format (0, "%U", format_clib_yaml_path, &d, clib_yaml_node (&d, q)->key), "b[1].z[2].é"));
  TEST_ASSERT (yaml_format_is (format (0, "%U", format_clib_yaml_path, &d, d.root), ""));

  c = clib_yaml_map_get (&d, d.root, "c");
  TEST_ASSERT (yaml_format_is (format (0, "%v", clib_yaml_node (&d, c)->scalar), "1.10"));

  /* the writer indents to the column it starts at */
  TEST_ASSERT (yaml_format_is (format (0, "x %U", format_clib_yaml_node, &d, y),
			       "x y: 2\n  'z':\n    - 1\n    - \"2\"\n    - é: q"));

  clib_yaml_free (&d);
  return 0;
}

int
main (int argc, char *argv[])
{
  clib_error_t *err = 0;
  unformat_input_t i;
  clib_yaml_doc_t d;
  u8 *path = 0, *json_path = 0;

  clib_mem_init (0, 256 << 20);

  unformat_init_command_line (&i, argv);

  while (unformat_check_input (&i) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (&i, "yaml %s", &path))
	;
      else if (unformat (&i, "json %s", &json_path))
	;
      else
	{
	  err = clib_error_return (0, "unknown input `%U'", format_unformat_error, &i);
	  goto done;
	}
    }

  if (path || json_path)
    {
      err = clib_yaml_parse_file (&d, (char *) (path ? path : json_path));
      if (err)
	goto done;
      if (path)
	fformat (stdout, "%U", format_clib_yaml_doc, &d);
      else
	fformat (stdout, "%U\n", format_yaml_as_json, &d);
      clib_yaml_free (&d);
      goto done;
    }

  if ((err = test_yaml_valid ()) || (err = test_yaml_invalid ()) || (err = test_yaml_nodes ()))
    goto done;

  fformat (stdout, "yaml tests passed\n");

done:
  unformat_free (&i);
  vec_free (path);
  vec_free (json_path);
  if (err)
    {
      fformat (stderr, "%U\n", format_clib_error, err);
      clib_error_free (err);
      return 1;
    }
  return 0;
}
