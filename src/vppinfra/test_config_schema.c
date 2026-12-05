/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vppinfra/bitmap.h>
#include <vppinfra/config_schema.h>

#define TEST_ASSERT(c)                                                                             \
  if (!(c))                                                                                        \
    return clib_error_return (0, "%s:%d: assertion failed: %s", __func__, __LINE__, #c);

typedef struct
{
  u8 *name;
  u32 n_queues;
  u8 promisc;
} test_dev_t;

typedef struct
{
  u32 n_desc;
  u8 bypass;
} test_rx_t;

typedef struct
{
  u8 *src;
  u32 ttl;
} test_tun_t;

typedef struct
{
  u8 *name;
  u32 mtu;
  clib_config_variant_value_t type;
  clib_config_variant_value_t *ext;
} test_if_t;

static clib_config_variant_t *test_if_types;

static clib_config_field_t tun_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("src", test_tun_t, src, clib_config_type_string, .required = 1),
  CLIB_CONFIG_VALUE ("ttl", test_tun_t, ttl, clib_config_type_uint, .def = "64"));

CLIB_CONFIG_REGISTER_VARIANT (test_if_types, test_if_type_loop) = {
  .name = "loop",
};

CLIB_CONFIG_REGISTER_VARIANT (test_if_types, test_if_type_tun) = {
  .name = "tun",
  .fields = tun_fields,
  .data_size = sizeof (test_tun_t),
};

static clib_config_variant_t *test_if_extensions;

typedef struct
{
  u32 size;
  u8 on;
} test_rss_t;

static clib_config_field_t rss_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("size", test_rss_t, size, clib_config_type_uint),
  CLIB_CONFIG_VALUE ("on", test_rss_t, on, clib_config_type_bool, .def = "true"));

CLIB_CONFIG_REGISTER_VARIANT (test_if_extensions, test_if_ext_rss) = {
  .name = "rss",
  .fields = rss_fields,
  .data_size = sizeof (test_rss_t),
};

typedef struct
{
  u32 *vlans;
} test_vlans_t;

static clib_config_field_t vlans_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST ("vlans", test_vlans_t, vlans, u32, clib_config_type_uint, .whole = 1));

CLIB_CONFIG_REGISTER_VARIANT (test_if_extensions, test_if_ext_vlans) = {
  .name = "vlans",
  .fields = vlans_fields,
  .data_size = sizeof (test_vlans_t),
};

static clib_config_field_t if_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("mtu", test_if_t, mtu, clib_config_type_uint),
		      CLIB_CONFIG_VARIANT ("type", test_if_t, type, test_if_types),
		      CLIB_CONFIG_EXTENSIONS ("extensions", test_if_t, ext, test_if_extensions));

typedef struct
{
  u32 buffers;
  u8 small;
  u8 enabled;
  u8 *name;
  uword heap_size;
  clib_mem_page_sz_t page_size;
  u32 mode;
  clib_bitmap_t *workers;
  u32 *cpus;
  test_rx_t rx;
  u16 *ports;
  test_dev_t *devs;
  u32 id;
  f64 interval;
  u32 limit;
  test_if_t *ifs;
} test_config_t;

static clib_config_field_t rx_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("descriptors", test_rx_t, n_desc, clib_config_type_uint, .def = "1024"),
  CLIB_CONFIG_VALUE ("bypass", test_rx_t, bypass, clib_config_type_bool));

static clib_config_field_t dev_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("queues", test_dev_t, n_queues, clib_config_type_uint,
					 .def = "1", .min = 1, .max = 64),
		      CLIB_CONFIG_VALUE ("promisc", test_dev_t, promisc, clib_config_type_bool));

static clib_config_field_t test_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("buffers", test_config_t, buffers, clib_config_type_uint, .def = "16384"),
  CLIB_CONFIG_VALUE ("small", test_config_t, small, clib_config_type_uint, .min = 2, .max = 10),
  CLIB_CONFIG_VALUE ("enabled", test_config_t, enabled, clib_config_type_bool, .def = "true"),
  CLIB_CONFIG_VALUE ("name", test_config_t, name, clib_config_type_string, .def = "vpp"),
  CLIB_CONFIG_VALUE ("heap-size", test_config_t, heap_size, clib_config_type_size, .def = "1G"),
  CLIB_CONFIG_VALUE ("page-size", test_config_t, page_size, clib_config_type_page_size,
		     .def = "4K"),
  CLIB_CONFIG_VALUE (
    "mode", test_config_t, mode, clib_config_type_enum, .def = "poll",
    .choices =
      (clib_config_choice_t[]) { { "poll", 1 }, { "interrupt", 2 }, { "adaptive", 3 }, {} }),
  CLIB_CONFIG_VALUE ("workers", test_config_t, workers, clib_config_type_bitmap),
  CLIB_CONFIG_VALUE ("cpus", test_config_t, cpus, clib_config_type_cpu_list),
  CLIB_CONFIG_SECTION ("rx", test_config_t, rx, rx_fields),
  CLIB_CONFIG_LIST ("ports", test_config_t, ports, u16, clib_config_type_uint),
  CLIB_CONFIG_MAP ("dev", test_config_t, devs, test_dev_t, name, clib_config_type_string,
		   dev_fields),
  CLIB_CONFIG_VALUE ("id", test_config_t, id, clib_config_type_uint, .required = 1),
  CLIB_CONFIG_VALUE ("interval", test_config_t, interval, clib_config_type_float, .def = "10"),
  CLIB_CONFIG_VALUE ("limit", test_config_t, limit, clib_config_type_uint, .absent_is_ones = 1),
  CLIB_CONFIG_MAP ("ifs", test_config_t, ifs, test_if_t, name, clib_config_type_string, if_fields));

static clib_error_t *
decode (char *text, test_config_t *c)
{
  clib_yaml_doc_t d;
  clib_error_t *err;

  *c = (test_config_t) {};
  err = clib_yaml_parse (&d, (u8 *) text, strlen (text));
  if (err)
    return err;
  err = clib_config_decode (test_fields, &d, d.root, c);
  clib_yaml_free (&d);
  return err;
}

static int
str_is (u8 *v, char *s)
{
  return vec_len (v) == strlen (s) && memcmp (v, s, vec_len (v)) == 0;
}

static clib_error_t *
test_decode (void)
{
  test_config_t c;
  clib_error_t *err;
  char *text = "id: 7\n"
	       "buffers: 0x100\n"
	       "small: 3\n"
	       "enabled: false\n"
	       "name: 'my vpp'\n"
	       "heap-size: 2M\n"
	       "page-size: default-hugepage\n"
	       "mode: interrupt\n"
	       "workers: 2-4,8\n"
	       "cpus: 11,13,5-8,4\n"
	       "rx:\n"
	       "  bypass: true\n"
	       "ports: [80, 443]\n"
	       "dev:\n"
	       "  0000:01:00.0: { queues: 4, promisc: true }\n"
	       "  0000:02:00.0:\n"
	       "interval: 0.1\n"
	       "limit: 0\n";

  if ((err = decode (text, &c)))
    return err;

  TEST_ASSERT (c.id == 7 && c.buffers == 256 && c.small == 3 && c.enabled == 0);
  TEST_ASSERT (str_is (c.name, "my vpp"));
  TEST_ASSERT (c.heap_size == 2 << 20 && c.page_size == CLIB_MEM_PAGE_SZ_DEFAULT_HUGE);
  TEST_ASSERT (c.mode == 2 && c.interval == 0.1 && c.limit == 0);
  TEST_ASSERT (clib_bitmap_count_set_bits (c.workers) == 4 && clib_bitmap_get (c.workers, 8));
  TEST_ASSERT (vec_len (c.cpus) == 7 && c.cpus[0] == 11 && c.cpus[1] == 13 && c.cpus[2] == 5 &&
	       c.cpus[5] == 8 && c.cpus[6] == 4);
  TEST_ASSERT (c.rx.n_desc == 1024 && c.rx.bypass == 1);
  TEST_ASSERT (vec_len (c.ports) == 2 && c.ports[0] == 80 && c.ports[1] == 443);
  TEST_ASSERT (vec_len (c.devs) == 2);
  TEST_ASSERT (str_is (c.devs[0].name, "0000:01:00.0") && c.devs[0].n_queues == 4 &&
	       c.devs[0].promisc == 1);
  TEST_ASSERT (str_is (c.devs[1].name, "0000:02:00.0") && c.devs[1].n_queues == 1 &&
	       c.devs[1].promisc == 0);
  clib_config_free (test_fields, &c);

  /* only defaults */
  if ((err = decode ("id: 1\n", &c)))
    return err;
  TEST_ASSERT (c.buffers == 16384 && c.small == 0 && c.enabled == 1 && str_is (c.name, "vpp"));
  TEST_ASSERT (c.heap_size == 1 << 30 && c.page_size == CLIB_MEM_PAGE_SZ_4K && c.mode == 1);
  TEST_ASSERT (c.workers == 0 && c.rx.n_desc == 1024 && c.ports == 0 && c.devs == 0);
  TEST_ASSERT (c.interval == 10 && c.limit == ~0);
  clib_config_free (test_fields, &c);
  return 0;
}

static clib_error_t *
test_variant (void)
{
  test_config_t c;
  clib_error_t *err;
  test_tun_t *tun;

  if ((err = decode ("id: 1\n"
		     "ifs:\n"
		     "  a: { mtu: 9000, type: tun, src: 10.0.0.1 }\n"
		     "  b: { type: loop }\n"
		     "  c: { mtu: 1500 }\n",
		     &c)))
    return err;

  TEST_ASSERT (vec_len (c.ifs) == 3);
  tun = c.ifs[0].type.data;
  TEST_ASSERT (c.ifs[0].mtu == 9000 && c.ifs[0].type.variant == &test_if_type_tun);
  TEST_ASSERT (str_is (tun->src, "10.0.0.1") && tun->ttl == 64);
  TEST_ASSERT (c.ifs[1].type.variant == &test_if_type_loop && c.ifs[1].mtu == 0);
  TEST_ASSERT (c.ifs[2].type.variant == 0 && c.ifs[2].type.data == 0);
  clib_config_free (test_fields, &c);
  TEST_ASSERT (c.ifs == 0);
  return 0;
}

typedef struct
{
  test_dev_t *devs;
} test_whole_t;

static clib_config_field_t whole_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_MAP (
  "devs", test_whole_t, devs, test_dev_t, name, clib_config_type_string, dev_fields, .whole = 1));

/* a map which is the whole mapping, e.g. a section of names */
static clib_error_t *
test_whole (void)
{
  char *text = "a: { queues: 2 }\nb:\n";
  test_whole_t w = {};
  clib_yaml_doc_t d;
  clib_error_t *err;
  u8 *s;

  if ((err = clib_yaml_parse (&d, (u8 *) text, strlen (text))))
    return err;
  err = clib_config_decode (whole_fields, &d, d.root, &w);
  clib_yaml_free (&d);
  if (err)
    return err;

  TEST_ASSERT (vec_len (w.devs) == 2 && str_is (w.devs[1].name, "b") && w.devs[0].n_queues == 2);
  s = format (0, "%U%c", format_clib_config, whole_fields, &w, 0);
  TEST_ASSERT (strcmp ((char *) s, "a:\n  queues: 2\nb:\n  queues: 1") == 0);
  vec_free (s);
  clib_config_free (whole_fields, &w);

  text = "a: { queues: 0 }\n";
  if ((err = clib_yaml_parse (&d, (u8 *) text, strlen (text))))
    return err;
  err = clib_config_decode (whole_fields, &d, d.root, &w);
  clib_yaml_free (&d);
  clib_config_free (whole_fields, &w);
  TEST_ASSERT (err && strstr ((char *) err->what, "a.queues: line 1 column 14: 0 is not in"));
  clib_error_free (err);
  return 0;
}

typedef struct
{
  test_dev_t *devs;
} test_whole_list_t;

static clib_config_field_t whole_list_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST_OF_SECTIONS (
  "devs", test_whole_list_t, devs, test_dev_t, dev_fields, .whole = 1));

/* a list of mappings which is the whole section is written as a list */
static clib_error_t *
test_whole_list (void)
{
  char *text = "- { queues: 2 }\n- { promisc: true }\n";
  test_whole_list_t w = {};
  clib_yaml_doc_t d;
  clib_error_t *err;
  u8 *s;

  if ((err = clib_yaml_parse (&d, (u8 *) text, strlen (text))))
    return err;
  err = clib_config_decode (whole_list_fields, &d, d.root, &w);
  clib_yaml_free (&d);
  if (err)
    return err;

  TEST_ASSERT (vec_len (w.devs) == 2 && w.devs[0].n_queues == 2 && w.devs[1].promisc == 1);
  s = format (0, "%U%c", format_clib_config, whole_list_fields, &w, 0);
  TEST_ASSERT (strcmp ((char *) s, "- queues: 2\n- queues: 1\n  promisc: true") == 0);
  vec_free (s);
  clib_config_free (whole_list_fields, &w);
  return 0;
}

/* what format_clib_config writes decodes to the same config */
static clib_error_t *
test_round_trip (void)
{
  test_config_t c, c2;
  clib_error_t *err;
  u8 *s1, *s2;

  if ((err = decode ("id: 9\nname: 'a: b'\nworkers: 1,3\nports: [1]\n"
		     "dev: { x: { queues: 2 }, y: }\nheap-size: 1536K\ninterval: 0.3\n"
		     "ifs: { t: { type: tun, src: a, ttl: 3 }, l: { type: loop }, e: }\n",
		     &c)))
    return err;
  s1 = format (0, "%U\n%c", format_clib_config, test_fields, &c, 0);
  if ((err = decode ((char *) s1, &c2)))
    return clib_error_return (0, "'%s' failed: %U", s1, format_clib_error, err);
  s2 = format (0, "%U\n%c", format_clib_config, test_fields, &c2, 0);
  TEST_ASSERT (vec_is_equal (s1, s2));
  TEST_ASSERT (strstr ((char *) s1, "name: \"a: b\"\n") &&
	       strstr ((char *) s1, "heap-size: 1536K"));
  TEST_ASSERT (
    strstr ((char *) s1, "dev:\n  x:\n    queues: 2\n  y:\n    queues: 1\nid: 9\ninterval: 0.3\n"));
  TEST_ASSERT (strstr ((char *) s1, "limit") == 0);
  TEST_ASSERT (strstr ((char *) s1, "ifs:\n  t:\n    type: tun\n    src: a\n    ttl: 3\n"
				    "  l:\n    type: loop\n  e:"));
  vec_free (s1);
  vec_free (s2);
  clib_config_free (test_fields, &c);
  clib_config_free (test_fields, &c2);
  return 0;
}

static clib_error_t *
test_errors (void)
{
  static const struct
  {
    char *text, *error;
  } bad[] = {
    { "id: 1\nbufers: 1\n",
      "bufers: line 2 column 1: unknown key 'bufers', expected one of buffers, small," },
    { "id: 1\nbuffers: -1\n", "buffers: line 2 column 10: '-1' is not an unsigned integer" },
    { "id: 1\nbuffers: 4294967296\n", "4294967296 is not in the range 0-4294967295" },
    { "id: 1\nsmall: 11\n", "small: line 2 column 8: 11 is not in the range 2-10" },
    { "id: 1\nsmall: 1\n", "1 is not in the range 2-10" },
    { "id: 1\nenabled: yes\n", "'yes' is not true or false" },
    { "id: 1\nheap-size: 2Q\n", "'2Q' is not a size" },
    { "id: 1\nmode: busy\n", "'busy' is not one of poll, interrupt, adaptive" },
    { "id: 1\nworkers: x\n", "'x' is not a list of numbers and ranges" },
    { "id: 1\ncpus: x\n", "'x' is not a list of numbers and ranges" },
    { "id: 1\ncpus: 1,,2\n", "'1,,2' is not a list of numbers and ranges" },
    { "id: 1\ncpus: 1,\n", "'1,' is not a list of numbers and ranges" },
    { "id: 1\ncpus: 99999\n", "'99999' is not a list of numbers and ranges" },
    { "id: 1\ncpus: 8-5\n", "cpus: line 2 column 7: range 8-5 is descending" },
    { "id: 1\ncpus: 5-8,6\n", "cpus: line 2 column 7: cpu 6 is given twice" },
    { "id: 1\nrx: 5\n", "rx: line 2 column 5: expected a mapping" },
    { "id: 1\nrx:\n  descriptors: [1]\n",
      "rx.descriptors: line 3 column 16: expected a single value (unsigned integer)" },
    { "id: 1\nports: 80\n", "ports: line 2 column 8: expected a list" },
    { "id: 1\nports: [80, 65536]\n", "ports[1]: line 2 column 13: 65536 is not in the range" },
    { "id: 1\ndev: { x: { queues: 0 } }\n",
      "dev.x.queues: line 2 column 21: 0 is not in the range 1-64" },
    { "buffers: 1\n", "line 1 column 1: 'id' is required" },
    { "- 1\n", "line 1 column 1: expected a mapping" },
    { "id: 1\ninterval: 1x\n", "'1x' is not a number" },
    { "id: 1\ninterval: nan\n", "'nan' is not a number" },
    { "id: 1\ninterval: 1e999\n", "'1e999' is not a number" },
    { "id: 1\nifs: { a: { type: loop, src: x } }\n",
      "ifs.a.src: line 2 column 25: unknown key 'src', expected one of mtu, type" },
    { "id: 1\nifs: { a: { type: tun, srx: x } }\n",
      "unknown key 'srx', expected one of mtu, type, rss, vlans, src, ttl" },
    { "id: 1\nifs: { a: { type: tunnel } }\n",
      "ifs.a.type: line 2 column 19: 'tunnel' is not one of loop, tun" },
    { "id: 1\nifs: { a: { type: [tun] } }\n", "expected one of" },
    { "id: 1\nifs: { a: { type: tun } }\n", "ifs.a: line 2 column 11: 'src' is required" },
  };

  for (int i = 0; i < ARRAY_LEN (bad); i++)
    {
      test_config_t c;
      clib_error_t *err = decode (bad[i].text, &c);
      u8 *msg;
      int ok;

      clib_config_free (test_fields, &c);
      if (err == 0)
	return clib_error_return (0, "'%s' was accepted", bad[i].text);

      msg = format (0, "%v%c", err->what, 0);
      ok = strstr ((char *) msg, bad[i].error) != 0;
      clib_error_free (err);
      if (!ok)
	return clib_error_return (0, "'%s' failed with '%s', expected '%s'", bad[i].text, msg,
				  bad[i].error);
      vec_free (msg);
    }

  /* a missing section is only defaults, required keys are still required */
  {
    test_config_t c = {};
    clib_error_t *err = clib_config_decode (test_fields, 0, CLIB_YAML_INVALID_INDEX, &c);

    clib_config_free (test_fields, &c);
    TEST_ASSERT (err && strstr ((char *) err->what, "'id' is required"));
    clib_error_free (err);
  }

  /* required keys of a section are only required if it is given */
  {
    static clib_config_field_t sub_fields[] = CLIB_CONFIG_FIELDS (
      CLIB_CONFIG_VALUE ("descriptors", test_rx_t, n_desc, clib_config_type_uint, .required = 1),
      CLIB_CONFIG_VALUE ("bypass", test_rx_t, bypass, clib_config_type_bool, .def = "true"));
    static clib_config_field_t fields[] =
      CLIB_CONFIG_FIELDS (CLIB_CONFIG_SECTION ("rx", test_config_t, rx, sub_fields));
    test_config_t c = {};
    clib_yaml_doc_t d;
    clib_error_t *err;

    TEST_ASSERT (clib_yaml_parse (&d, (u8 *) "{}", 2) == 0);
    err = clib_config_decode (fields, &d, d.root, &c);
    clib_yaml_free (&d);
    TEST_ASSERT (err == 0 && c.rx.bypass == 1);

    TEST_ASSERT (clib_yaml_parse (&d, (u8 *) "rx: {}", 6) == 0);
    err = clib_config_decode (fields, &d, d.root, &c);
    clib_yaml_free (&d);
    TEST_ASSERT (err && strstr ((char *) err->what, "rx: line 1 column 5: 'descriptors' is"));
    clib_error_free (err);
  }
  return 0;
}

static u8 *
schema_text_opts (const clib_config_field_t *fields, const clib_config_schema_opts_t *o)
{
  styled_text_t st = { .output = ST_O_PLAIN };
  u8 *s;

  styled_text_add (&st, "%T", styled_format_clib_config_schema, fields, o);
  s = format (0, "%U", format_styled_text, &st);
  styled_text_free (&st);
  return s;
}

static u8 *
schema_text_help (const clib_config_field_t *fields, int help)
{
  return schema_text_opts (fields, &(clib_config_schema_opts_t) { .help = help });
}

static u8 *
schema_text (const clib_config_field_t *fields)
{
  return schema_text_help (fields, 1);
}

static clib_error_t *
test_schema (void)
{
  char *expected = "mtu: uint\n"
		   "type: one of loop, tun\n"
		   "rss: section\n"
		   "  size: uint\n"
		   "  on: bool (default true)\n"
		   "vlans: list of uint\n"
		   "# with type: tun\n"
		   "src: string, required\n"
		   "ttl: uint (default 64)";
  u8 *s = schema_text (if_fields);
  int ok = str_is (s, expected);

  if (!ok)
    {
      clib_error_t *err = clib_error_return (0, "schema is\n%v\nexpected\n%s", s, expected);
      vec_free (s);
      return err;
    }
  vec_free (s);

  s = schema_text (dev_fields);
  ok = str_is (s, "queues: uint 1-64 (default 1)\npromisc: bool");
  vec_free (s);
  TEST_ASSERT (ok);

  {
    static clib_config_field_t helped[] = CLIB_CONFIG_FIELDS (
      CLIB_CONFIG_VALUE ("mtu", test_if_t, mtu, clib_config_type_uint, .help = "the MTU"));

    s = schema_text_help (helped, 1);
    ok = str_is (s, "mtu: uint\n  # the MTU");
    vec_free (s);
    TEST_ASSERT (ok);
    s = schema_text_help (helped, 0);
    ok = str_is (s, "mtu: uint");
    vec_free (s);
    TEST_ASSERT (ok);
  }
  return 0;
}

static clib_error_t *
test_json_schema (void)
{
  clib_json_text_t j, k;
  clib_error_t *err;
  u8 *s;

  clib_json_init (&j);
  clib_json_set_indent (&j, 0);
  clib_config_schema_to_json (&j, 0, if_fields);
  s = format (0, "%U%c", format_clib_json_text, &j, 0);
  clib_json_free (&j);

  /* the keys of variants are allowed only with their variant */
  TEST_ASSERT (strstr ((char *) s, "\"ttl\":{\"type\":\"integer\",\"default\":64}"));
  TEST_ASSERT (strstr ((char *) s,
		       "\"then\":{\"required\":[\"src\"],\"properties\":{\"src\":{"
		       "\"type\":\"string\"},\"ttl\":{\"type\":\"integer\",\"default\":64}}}"));
  TEST_ASSERT (strstr ((char *) s, "\"properties\":{\"src\":false,\"ttl\":false}"));
  TEST_ASSERT (strstr ((char *) s, "\"enum\":[\"loop\",\"tun\"]"));

  err = clib_json_init_from_string (&k, (char *) s, strlen ((char *) s));
  vec_free (s);
  if (err)
    return err;
  clib_json_free (&k);
  return 0;
}

static clib_error_t *
test_extensions (void)
{
  char *text = "id: 1\nifs:\n  a:\n    vlans: [5, 7]\n    rss: { size: 4 }\n    mtu: 1500\n";
  test_config_t c;
  clib_error_t *err = decode (text, &c);
  test_if_t *i;
  u8 *s;
  int ok;

  if (err)
    return err;
  i = c.ifs;
  TEST_ASSERT (vec_len (c.ifs) == 1 && vec_len (i->ext) == 2 && i->mtu == 1500);
  TEST_ASSERT (i->ext[0].variant == &test_if_ext_vlans && i->ext[1].variant == &test_if_ext_rss);
  TEST_ASSERT (vec_len (((test_vlans_t *) i->ext[0].data)->vlans) == 2);
  TEST_ASSERT (((test_rss_t *) i->ext[1].data)->size == 4 && ((test_rss_t *) i->ext[1].data)->on);

  s = format (0, "%U", format_clib_config, if_fields, i);
  ok = str_is (s, "mtu: 1500\nvlans:\n  - 5\n  - 7\nrss:\n  size: 4\n  on: true");
  if (!ok)
    err = clib_error_return (0, "written as\n%v", s);
  vec_free (s);
  clib_config_free (test_fields, &c);
  if (err)
    return err;

  err = decode ("id: 1\nifs: { a: { rss: { bogus: 1 } } }\n", &c);
  clib_config_free (test_fields, &c);
  TEST_ASSERT (err && strstr ((char *) err->what, "unknown key 'bogus'"));
  clib_error_free (err);

  err = decode ("id: 1\nifs: { a: { nope: 1 } }\n", &c);
  clib_config_free (test_fields, &c);
  TEST_ASSERT (err && strstr ((char *) err->what, "expected one of mtu, type, rss, vlans"));
  clib_error_free (err);
  return 0;
}

typedef struct
{
  u8 *key;
} test_hex_t;

static clib_config_field_t hex_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("key", test_hex_t, key, clib_config_type_hex));

static clib_error_t *
test_hex (void)
{
  char *good = "key: 6d5a56da\n", *bad = "key: 6d5x\n";
  test_hex_t h = {};
  clib_yaml_doc_t d;
  clib_error_t *err;
  u8 *s;
  int ok;

  if ((err = clib_yaml_parse (&d, (u8 *) good, strlen (good))))
    return err;
  err = clib_config_decode (hex_fields, &d, d.root, &h);
  clib_yaml_free (&d);
  if (err)
    return err;
  TEST_ASSERT (vec_len (h.key) == 4 && h.key[0] == 0x6d && h.key[3] == 0xda);
  s = format (0, "%U", format_clib_config, hex_fields, &h);
  ok = str_is (s, "key: 6d5a56da");
  vec_free (s);
  clib_config_free (hex_fields, &h);
  TEST_ASSERT (ok);

  if ((err = clib_yaml_parse (&d, (u8 *) bad, strlen (bad))))
    return err;
  err = clib_config_decode (hex_fields, &d, d.root, &h);
  clib_yaml_free (&d);
  clib_config_free (hex_fields, &h);
  TEST_ASSERT (err && strstr ((char *) err->what, "is not a string of hex digits"));
  clib_error_free (err);
  return 0;
}

typedef struct
{
  test_dev_t *rules;
} test_rules_t;

static clib_config_field_t rules_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST_OF_SECTIONS ("rules", test_rules_t, rules, test_dev_t, dev_fields));

static clib_error_t *
decode_rules (char *text, test_rules_t *r)
{
  clib_yaml_doc_t d;
  clib_error_t *err;

  *r = (test_rules_t) {};
  if ((err = clib_yaml_parse (&d, (u8 *) text, strlen (text))))
    return err;
  err = clib_config_decode (rules_fields, &d, d.root, r);
  clib_yaml_free (&d);
  return err;
}

/* elements of a list are mappings with their own keys */
static clib_error_t *
test_list_of_sections (void)
{
  test_rules_t r, r2;
  clib_error_t *err;
  u8 *s, *s2;

  if ((err = decode_rules ("rules:\n  - { queues: 4, promisc: true }\n  - {}\n", &r)))
    return err;
  TEST_ASSERT (vec_len (r.rules) == 2 && r.rules[0].n_queues == 4 && r.rules[0].promisc &&
	       r.rules[1].n_queues == 1);

  s = format (0, "%U\n%c", format_clib_config, rules_fields, &r, 0);
  TEST_ASSERT (!strcmp ((char *) s, "rules:\n  - queues: 4\n    promisc: true\n  - queues: 1\n"));
  if ((err = decode_rules ((char *) s, &r2)))
    return clib_error_return (0, "'%s' failed: %U", s, format_clib_error, err);
  s2 = format (0, "%U\n%c", format_clib_config, rules_fields, &r2, 0);
  TEST_ASSERT (vec_is_equal (s, s2));
  vec_free (s);
  vec_free (s2);
  clib_config_free (rules_fields, &r);
  clib_config_free (rules_fields, &r2);

  err = decode_rules ("rules:\n  - { queues: 2 }\n  - { queues: 0 }\n", &r);
  clib_config_free (rules_fields, &r);
  TEST_ASSERT (err && strstr ((char *) err->what, "rules[1].queues: line 3 column 15"));
  clib_error_free (err);

  s = schema_text (rules_fields);
  vec_add1 (s, 0);
  TEST_ASSERT (strstr ((char *) s, "rules: list of sections\n  - queues: uint 1-64"));
  vec_free (s);

  {
    clib_json_text_t j;

    clib_json_init (&j);
    clib_json_set_indent (&j, 0);
    clib_config_schema_to_json (&j, 0, rules_fields);
    s = format (0, "%U%c", format_clib_json_text, &j, 0);
    clib_json_free (&j);
    TEST_ASSERT (strstr ((char *) s, "\"type\":\"array\",\"items\":{\"type\":\"object\","));
    vec_free (s);
  }
  return 0;
}

typedef struct
{
  clib_config_range_t ports;
} test_range_t;

static clib_config_field_t range_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("ports", test_range_t, ports, clib_config_type_range, .max = 65535));

static clib_error_t *
test_range (void)
{
  static const struct
  {
    char *text, *result;
  } cases[] = {
    { "1000-1999", 0 },
    { "80", 0 },
    { "0-65535", 0 },
    { "2-1", "'2-1' is not a range from low to high" },
    { "1-65536", "65536 is not in the range 0-65535" },
    { "1-", "'' is not an unsigned integer" },
    { "a-2", "'a' is not an unsigned integer" },
  };

  for (int i = 0; i < ARRAY_LEN (cases); i++)
    {
      test_range_t r = {};
      u8 *text = format (0, "%s", cases[i].text), *msg, *out;

      msg = clib_config_type_range.parse (range_fields, text, &r.ports, sizeof (r.ports));
      if (cases[i].result)
	{
	  TEST_ASSERT (msg);
	  msg = format (msg, "%c", 0);
	  TEST_ASSERT (strstr ((char *) msg, cases[i].result));
	  vec_free (msg);
	}
      else
	{
	  TEST_ASSERT (msg == 0);
	  out = clib_config_type_range.format (0, range_fields, &r.ports, sizeof (r.ports));
	  TEST_ASSERT (vec_is_equal (out, text));
	  vec_free (out);
	}
      vec_free (text);
    }
  return 0;
}

typedef struct
{
  u8 *name;
  u32 size;
} test_limit_t;

typedef struct
{
  test_limit_t *limits;
} test_limits_t;

static clib_config_field_t limit_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("size", test_limit_t, size, clib_config_type_uint, .whole = 1));

static clib_config_field_t limits_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_MAP (
  "limits", test_limits_t, limits, test_limit_t, name, clib_config_type_string, limit_fields));

/* the value of each key of a map is a single value */
static clib_error_t *
test_map_of_values (void)
{
  char *text = "limits:\n  a: 1\n  b: 2\n";
  test_limits_t l = {};
  clib_yaml_doc_t d;
  clib_error_t *err;
  u8 *s;

  if ((err = clib_yaml_parse (&d, (u8 *) text, strlen (text))))
    return err;
  err = clib_config_decode (limits_fields, &d, d.root, &l);
  clib_yaml_free (&d);
  if (err)
    return err;
  TEST_ASSERT (vec_len (l.limits) == 2 && l.limits[1].size == 2);

  s = format (0, "%U\n%c", format_clib_config, limits_fields, &l, 0);
  TEST_ASSERT (!strcmp ((char *) s, text));
  vec_free (s);
  clib_config_free (limits_fields, &l);

  s = schema_text (limits_fields);
  vec_add1 (s, 0);
  TEST_ASSERT (!strcmp ((char *) s, "limits: map keyed by string\n  <string>: uint"));
  vec_free (s);
  return 0;
}

typedef struct
{
  u32 node;
  u32 count;
} test_node_t;

typedef struct
{
  test_node_t *nodes;
} test_nodes_t;

static clib_config_field_t node_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("count", test_node_t, count, clib_config_type_uint, .whole = 1));

static clib_config_field_t nodes_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("nodes", test_nodes_t, nodes, test_node_t, node, clib_config_type_uint,
		   node_fields, .choices = (clib_config_choice_t[]) { { "default", ~0U }, {} },
		   .scalar_key = "default", .max = 31));

static clib_error_t *
test_nodes_decode (const char *text, test_nodes_t *n)
{
  clib_yaml_doc_t d;
  clib_error_t *err;

  if ((err = clib_yaml_parse (&d, (u8 *) text, strlen (text))))
    return err;
  err = clib_config_decode (nodes_fields, &d, d.root, n);
  clib_yaml_free (&d);
  return err;
}

/* a map with a name for a key and a single value for the entry of a name */
static clib_error_t *
test_map_scalar_key (void)
{
  test_nodes_t n = {};
  clib_error_t *err;
  u8 *s;

  /* a single value is the entry of the name */
  if ((err = test_nodes_decode ("nodes: 7\n", &n)))
    return err;
  TEST_ASSERT (vec_len (n.nodes) == 1 && n.nodes[0].node == ~0U && n.nodes[0].count == 7);
  clib_config_free (nodes_fields, &n);

  n = (test_nodes_t) {};
  if ((err = test_nodes_decode ("nodes:\n  default: 7\n  3: 9\n", &n)))
    return err;
  TEST_ASSERT (vec_len (n.nodes) == 2 && n.nodes[0].node == ~0U && n.nodes[1].node == 3);

  /* both are written as a mapping */
  s = format (0, "%U\n%c", format_clib_config, nodes_fields, &n, 0);
  TEST_ASSERT (!strcmp ((char *) s, "nodes:\n  default: 7\n  3: 9\n"));
  vec_free (s);
  clib_config_free (nodes_fields, &n);

  n = (test_nodes_t) {};
  err = test_nodes_decode ("nodes: { 32: 1 }\n", &n);
  TEST_ASSERT (err && strstr ((char *) err->what, "32"));
  clib_error_free (err);
  clib_config_free (nodes_fields, &n);

  n = (test_nodes_t) {};
  err = test_nodes_decode ("nodes: { other: 1 }\n", &n);
  TEST_ASSERT (err && strstr ((char *) err->what, "other"));
  clib_error_free (err);
  clib_config_free (nodes_fields, &n);

  /* a map without scalar_key does not take a single value */
  {
    test_limits_t l = {};
    clib_yaml_doc_t d;
    char *text = "limits: 7\n";

    if ((err = clib_yaml_parse (&d, (u8 *) text, strlen (text))))
      return err;
    err = clib_config_decode (limits_fields, &d, d.root, &l);
    clib_yaml_free (&d);
    TEST_ASSERT (err && strstr ((char *) err->what, "expected a mapping"));
    clib_error_free (err);
    clib_config_free (limits_fields, &l);
  }

  s = schema_text (nodes_fields);
  vec_add1 (s, 0);
  TEST_ASSERT (strstr ((char *) s, "map keyed by uint or default 0-31, a single value is the one "
				   "of default"));
  TEST_ASSERT (strstr ((char *) s, "<uint>|default: uint"));
  vec_free (s);
  return 0;
}

/* the styled config is the text of format_clib_config with the keys and values styled */
static clib_error_t *
test_styled_config (void)
{
  styled_text_t st = { .output = ST_O_PLAIN };
  test_config_t c;
  clib_error_t *err;
  u8 *plain, *out, *expected, *line;

  if ((err = decode ("id: 9\nname: 'a: b'\nports: [1]\ndev: { x: { queues: 2 } }\n", &c)))
    return err;
  plain = format (0, "%U", format_clib_config, test_fields, &c);

  /* every line is indented */
  expected = 0;
  for (line = plain; line < plain + vec_len (plain);)
    {
      u8 *nl = memchr (line, '\n', plain + vec_len (plain) - line);
      u8 *eol = nl ? nl : plain + vec_len (plain);

      expected = format (expected, "  %.*s\n", (int) (eol - line), line);
      line = eol + 1;
    }
  vec_set_len (expected, vec_len (expected) - 1);

  styled_text_add (&st, "%T", styled_format_clib_config, test_fields, &c, 2, 0);
  out = format (0, "%U", format_styled_text, &st);
  TEST_ASSERT (vec_is_equal (out, expected));
  vec_free (out);
  styled_text_free (&st);

  /* keys and values have their own colors */
  st = (styled_text_t) { .output = ST_O_256 };
  styled_text_add (&st, "%T", styled_format_clib_config, test_fields, &c, 0, 0);
  out = format (0, "%U%c", format_styled_text, &st, 0);
  TEST_ASSERT (strstr ((char *) out, "\033[38;5;222mid\033[39m: \033[38;5;153m9"));
  TEST_ASSERT (strstr ((char *) out, "\033[38;5;153m\"a: b\""));
  vec_free (out);
  styled_text_free (&st);

  vec_free (plain);
  vec_free (expected);
  clib_config_free (test_fields, &c);
  return 0;
}

typedef struct
{
  u32 a, b;
  u8 *c;
} test_def_inner_t;

typedef struct
{
  u32 x;
  test_def_inner_t in;
} test_def_t;

static clib_config_field_t def_inner_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("a", test_def_inner_t, a, clib_config_type_uint, .def = "5"),
  CLIB_CONFIG_VALUE ("b", test_def_inner_t, b, clib_config_type_uint, .def = "7"),
  CLIB_CONFIG_VALUE ("c", test_def_inner_t, c, clib_config_type_string, .def = "x"));

static clib_config_field_t def_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("x", test_def_t, x, clib_config_type_uint, .def = "1"),
		      CLIB_CONFIG_SECTION ("in", test_def_t, in, def_inner_fields));

/* only the values which are not the default are written by the changed format */
static clib_error_t *
test_changed (void)
{
  test_def_t d = {};
  clib_yaml_doc_t doc;
  clib_error_t *err;
  char *text = "x: 1\nin: { a: 5, b: 8, c: x }\n";
  u8 *s;

  if ((err = clib_yaml_parse (&doc, (u8 *) text, strlen (text))))
    return err;
  err = clib_config_decode (def_fields, &doc, doc.root, &d);
  clib_yaml_free (&doc);
  if (err)
    return err;

  s = format (0, "%U%c", format_clib_config, def_fields, &d, 0);
  TEST_ASSERT (!strcmp ((char *) s, "x: 1\nin:\n  a: 5\n  b: 8\n  c: x"));
  vec_free (s);
  s = format (0, "%U%c", format_clib_config_changed, def_fields, &d, 0);
  TEST_ASSERT (!strcmp ((char *) s, "in:\n  b: 8"));
  vec_free (s);
  TEST_ASSERT (clib_config_is_set (def_fields, &d, 0) && clib_config_is_set (def_fields, &d, 1));

  /* nothing is written when all values are the default */
  clib_config_free (def_fields, &d);
  d = (test_def_t) {};
  text = "x: 1\n";
  if ((err = clib_yaml_parse (&doc, (u8 *) text, strlen (text))))
    return err;
  err = clib_config_decode (def_fields, &doc, doc.root, &d);
  clib_yaml_free (&doc);
  if (err)
    return err;
  TEST_ASSERT (clib_config_is_set (def_fields, &d, 0) && !clib_config_is_set (def_fields, &d, 1));
  clib_config_free (def_fields, &d);
  return 0;
}

/* the module of data is the name it gives, or its shared object */
static clib_error_t *
test_module (void)
{
  char **names = 0, **n;
  static int data;

  TEST_ASSERT (clib_config_module_is (&data, "ip4", "ip4"));
  TEST_ASSERT (!clib_config_module_is (&data, "ip4", "vnet"));
  TEST_ASSERT (!clib_config_module_is (&data, "ip4", "ip"));
  TEST_ASSERT (!clib_config_module_is (&data, "ip", "ip4"));

  clib_config_add_module (&names, &data, "ip4");
  clib_config_add_module (&names, &data, "ip6");
  clib_config_add_module (&names, &data, "ip4");
  TEST_ASSERT (vec_len (names) == 2 && !strcmp (names[0], "ip4") && !strcmp (names[1], "ip6"));
  vec_foreach (n, names)
    vec_free (*n);
  vec_free (names);
  return 0;
}

int
main (int argc, char *argv[])
{
  clib_error_t *err;

  clib_mem_init (0, 64 << 20);

  if ((err = test_decode ()) || (err = test_variant ()) || (err = test_whole ()) ||
      (err = test_whole_list ()) || (err = test_round_trip ()) || (err = test_errors ()) ||
      (err = test_schema ()) || (err = test_json_schema ()) || (err = test_extensions ()) ||
      (err = test_hex ()) || (err = test_list_of_sections ()) || (err = test_range ()) ||
      (err = test_map_of_values ()) || (err = test_map_scalar_key ()) ||
      (err = test_styled_config ()) || (err = test_changed ()) || (err = test_module ()))
    {
      fformat (stderr, "%U\n", format_clib_error, err);
      clib_error_free (err);
      return 1;
    }

  fformat (stdout, "config schema tests passed\n");
  return 0;
}
