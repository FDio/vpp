/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <vppinfra/bitmap.h>
#include <vppinfra/config_schema.h>

static_always_inline int
config_is_digit (u8 c)
{
  return c >= '0' && c <= '9';
}

static_always_inline u64
config_uint_max (u32 size)
{
  return size >= 8 ? CLIB_U64_MAX : (1ULL << (size * 8)) - 1;
}

static void
config_store_uint (void *dst, u32 size, u64 v)
{
  switch (size)
    {
    case 1:
      *(u8 *) dst = v;
      break;
    case 2:
      *(u16 *) dst = v;
      break;
    case 4:
      *(u32 *) dst = v;
      break;
    default:
      ASSERT (size == 8);
      *(u64 *) dst = v;
      break;
    }
}

static u64
config_load_uint (void *src, u32 size)
{
  switch (size)
    {
    case 1:
      return *(u8 *) src;
    case 2:
      return *(u16 *) src;
    case 4:
      return *(u32 *) src;
    default:
      ASSERT (size == 8);
      return *(u64 *) src;
    }
}

__clib_export int
clib_config_unformat (u8 *p, uword len, char *fmt, ...)
{
  unformat_input_t in;
  va_list va;
  int ok;

  unformat_init_string (&in, (char *) p, len);
  va_start (va, fmt);
  ok = va_unformat (&in, fmt, &va) && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  va_end (va);
  unformat_free (&in);
  return ok;
}

static u8 *
config_check_range (const clib_config_field_t *f, u64 v, u32 size, void *dst)
{
  u64 max = config_uint_max (size);

  if (f->max && f->max < max)
    max = f->max;

  if (v < f->min || v > max)
    return format (0, "%lu is not in the range %lu-%lu", v, f->min, max);

  config_store_uint (dst, size, v);
  return 0;
}

static u8 *
config_parse_uint (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  uword len = vec_len (text);
  u64 v;
  int ok;

  /* unformat skips white space, the number has to start right away */
  if (len > 2 && text[0] == '0' && (text[1] | 0x20) == 'x')
    ok = text[2] != ' ' && clib_config_unformat (text + 2, len - 2, "%lx", &v);
  else
    ok = len && config_is_digit (text[0]) && clib_config_unformat (text, len, "%lu", &v);

  if (!ok)
    return format (0, "'%v' is not an unsigned integer", text);
  return config_check_range (f, v, size, dst);
}

static u8 *
config_format_uint (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%lu", config_load_uint (src, size));
}

__clib_export const clib_config_type_t clib_config_type_uint = {
  .name = "uint",
  .json_types = CLIB_CONFIG_JSON_INTEGER,
  .help = "unsigned integer",
  .parse = config_parse_uint,
  .format = config_format_uint,
};

static u8 *
config_parse_range (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  clib_config_range_t *r = dst;
  uword len = vec_len (text), i;
  u8 *a, *b, *msg;

  ASSERT (size == sizeof (clib_config_range_t));
  for (i = 0; i < len && text[i] != '-'; i++)
    ;

  a = format (0, "%v", text);
  vec_set_len (a, i);
  b = i < len ? format (0, "%v", text) : vec_dup (a);
  if (i < len)
    vec_delete (b, i + 1, 0);

  if (!(msg = config_parse_uint (f, a, &r->start, sizeof (r->start))) &&
      !(msg = config_parse_uint (f, b, &r->stop, sizeof (r->stop))) && r->start > r->stop)
    msg = format (0, "'%v' is not a range from low to high", text);
  vec_free (a);
  vec_free (b);
  return msg;
}

static u8 *
config_format_range (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  clib_config_range_t *r = src;

  if (r->start == r->stop)
    return format (s, "%u", r->start);
  return format (s, "%u-%u", r->start, r->stop);
}

__clib_export const clib_config_type_t clib_config_type_range = {
  .name = "range",
  .help = "range of unsigned integers or one of them, e.g. 1000-1999",
  .parse = config_parse_range,
  .format = config_format_range,
};

static u8 *
config_parse_bool (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  if (clib_config_unformat (text, vec_len (text), "true"))
    config_store_uint (dst, size, 1);
  else if (clib_config_unformat (text, vec_len (text), "false"))
    config_store_uint (dst, size, 0);
  else
    return format (0, "'%v' is not true or false", text);
  return 0;
}

static u8 *
config_format_bool (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%s", config_load_uint (src, size) ? "true" : "false");
}

__clib_export const clib_config_type_t clib_config_type_bool = {
  .name = "bool",
  .json_types = CLIB_CONFIG_JSON_BOOLEAN,
  .help = "true or false",
  .parse = config_parse_bool,
  .format = config_format_bool,
};

static u8 *
config_parse_string (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  ASSERT (size == sizeof (u8 *));
  *(u8 **) dst = vec_dup (text);
  return 0;
}

static u8 *
config_format_string (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%v", *(u8 **) src);
}

static void
config_free_vec (void *dst)
{
  vec_free (*(u8 **) dst);
}

__clib_export const clib_config_type_t clib_config_type_string = {
  .name = "string",
  .help = "text",
  .parse = config_parse_string,
  .format = config_format_string,
  .free = config_free_vec,
};

static u8 *
config_parse_hex (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  u8 *v = 0;

  ASSERT (size == sizeof (u8 *));
  if (!clib_config_unformat (text, vec_len (text), "%U", unformat_hex_string, &v))
    {
      vec_free (v);
      return format (0, "'%v' is not a string of hex digits, e.g. 6d5a56da", text);
    }
  *(u8 **) dst = v;
  return 0;
}

static u8 *
config_format_hex (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%U", format_hex_bytes_no_wrap, *(u8 **) src, vec_len (*(u8 **) src));
}

__clib_export const clib_config_type_t clib_config_type_hex = {
  .name = "hex",
  .help = "bytes as hex digits, e.g. 6d5a56da",
  .parse = config_parse_hex,
  .format = config_format_hex,
  .free = config_free_vec,
};

static u8 *
config_parse_size (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  uword v;

  if (vec_len (text) == 0 || !config_is_digit (text[0]) ||
      !clib_config_unformat (text, vec_len (text), "%U", unformat_memory_size, &v))
    return format (0, "'%v' is not a size, e.g. 512K, 2M or 1G", text);
  return config_check_range (f, v, size, dst);
}

static u8 *
config_format_size (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  u64 v = config_load_uint (src, size);

  if (v == 0)
    return format (s, "0");

  for (int shift = 30; shift >= 10; shift -= 10)
    if ((v & ((1ULL << shift) - 1)) == 0)
      return format (s, "%lu%c", v >> shift, "KMG"[shift / 10 - 1]);
  return format (s, "%lu", v);
}

__clib_export const clib_config_type_t clib_config_type_size = {
  .name = "size",
  .json_types = CLIB_CONFIG_JSON_STRING | CLIB_CONFIG_JSON_INTEGER,
  .help = "amount of memory, e.g. 512K, 2M or 1G",
  .parse = config_parse_size,
  .format = config_format_size,
};

static u8 *
config_parse_page_size (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  clib_mem_page_sz_t v;

  ASSERT (size == sizeof (clib_mem_page_sz_t));
  if (!clib_config_unformat (text, vec_len (text), "%U", unformat_log2_page_size, &v))
    return format (0, "'%v' is not a page size, e.g. 4K, 2M, default or default-hugepage", text);
  *(clib_mem_page_sz_t *) dst = v;
  return 0;
}

static u8 *
config_format_page_size (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%U", format_log2_page_size, *(clib_mem_page_sz_t *) src);
}

__clib_export const clib_config_type_t clib_config_type_page_size = {
  .name = "page-size",
  .json_types = CLIB_CONFIG_JSON_STRING | CLIB_CONFIG_JSON_INTEGER,
  .help = "page size, e.g. 4K, 2M, default or default-hugepage",
  .parse = config_parse_page_size,
  .format = config_format_page_size,
};

static u8 *
config_parse_float (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  char buf[64], *end;
  f64 v;

  ASSERT (size == sizeof (f64));
  if (vec_len (text) == 0 || vec_len (text) >= sizeof (buf))
    goto error;

  clib_memcpy (buf, text, vec_len (text));
  buf[vec_len (text)] = 0;
  v = strtod (buf, &end);
  if (*end || !isfinite (v) || !(buf[0] == '-' || config_is_digit (buf[0]) || buf[0] == '.'))
    goto error;

  *(f64 *) dst = v;
  return 0;

error:
  return format (0, "'%v' is not a number", text);
}

static u8 *
config_format_float (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  f64 v = *(f64 *) src;
  char buf[32];

  /* the shortest text which is parsed back to the same value */
  for (int prec = 15; prec <= 17; prec++)
    {
      snprintf (buf, sizeof (buf), "%.*g", prec, v);
      if (strtod (buf, 0) == v)
	break;
    }
  return format (s, "%s", buf);
}

__clib_export const clib_config_type_t clib_config_type_float = {
  .name = "float",
  .json_types = CLIB_CONFIG_JSON_NUMBER | CLIB_CONFIG_JSON_INTEGER,
  .help = "number, e.g. 10 or 0.5",
  .parse = config_parse_float,
  .format = config_format_float,
};

static u8 *
config_parse_enum (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  const clib_config_choice_t *c;
  u8 *s;

  ASSERT (f->choices);
  for (c = f->choices; c->name; c++)
    if (vec_is_cstr (text, c->name))
      {
	config_store_uint (dst, size, c->value);
	return 0;
      }

  s = format (0, "'%v' is not one of", text);
  for (c = f->choices; c->name; c++)
    s = format (s, "%s %s", c == f->choices ? "" : ",", c->name);
  return s;
}

static u8 *
config_format_enum (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  u64 v = config_load_uint (src, size);

  for (const clib_config_choice_t *c = f->choices; c->name; c++)
    if (c->value == v)
      return format (s, "%s", c->name);
  return format (s, "%lu", v);
}

__clib_export const clib_config_type_t clib_config_type_enum = {
  .name = "enum",
  .help = "one of the names",
  .parse = config_parse_enum,
  .format = config_format_enum,
};

static u8 *
config_parse_bitmap (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  clib_bitmap_t *bmp = 0;

  ASSERT (size == sizeof (clib_bitmap_t *));
  if (!clib_config_unformat (text, vec_len (text), "%U", unformat_bitmap_list, &bmp))
    {
      clib_bitmap_free (bmp);
      return format (0, "'%v' is not a list of numbers and ranges, e.g. 1-3,5", text);
    }
  *(clib_bitmap_t **) dst = bmp;
  return 0;
}

static u8 *
config_format_bitmap (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%U", format_bitmap_list, *(clib_bitmap_t **) src);
}

static void
config_free_bitmap (void *dst)
{
  clib_bitmap_free (*(clib_bitmap_t **) dst);
}

__clib_export const clib_config_type_t clib_config_type_bitmap = {
  .name = "bitmap",
  .json_types = CLIB_CONFIG_JSON_STRING | CLIB_CONFIG_JSON_INTEGER,
  .help = "list of numbers and ranges, e.g. 1-3,5",
  .parse = config_parse_bitmap,
  .format = config_format_bitmap,
  .free = config_free_bitmap,
};

/* far more than any host has, the list is checked for duplicates */
#define CONFIG_CPU_LIST_MAX 4095

static u8 *
config_parse_cpu_list (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  u32 *list = 0, *c;
  u8 *p = text, *end = text + vec_len (text);
  u8 *msg = 0;

  ASSERT (size == sizeof (u32 *));
  if (p == end)
    goto bad;

  while (p < end)
    {
      u64 first = 0, last;
      u8 *digits = p;

      while (p < end && *p >= '0' && *p <= '9' && first <= CONFIG_CPU_LIST_MAX)
	first = first * 10 + (*p++ - '0');
      if (p == digits || first > CONFIG_CPU_LIST_MAX)
	goto bad;
      last = first;

      if (p < end && *p == '-')
	{
	  digits = ++p;
	  for (last = 0; p < end && *p >= '0' && *p <= '9' && last <= CONFIG_CPU_LIST_MAX; p++)
	    last = last * 10 + (*p - '0');
	  if (p == digits || last > CONFIG_CPU_LIST_MAX)
	    goto bad;
	  if (last < first)
	    {
	      msg = format (0, "range %lu-%lu is descending", first, last);
	      goto done;
	    }
	}

      for (u64 i = first; i <= last; i++)
	{
	  vec_foreach (c, list)
	    if (*c == i)
	      {
		msg = format (0, "cpu %lu is given twice", i);
		goto done;
	      }
	  vec_add1 (list, i);
	}

      if (p < end)
	{
	  if (*p++ != ',' || p == end)
	    goto bad;
	}
    }

  *(u32 **) dst = list;
  return 0;

bad:
  msg = format (0, "'%v' is not a list of numbers and ranges, e.g. 7,3,5-8", text);
done:
  vec_free (list);
  return msg;
}

static u8 *
config_format_cpu_list (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  u32 *list = *(u32 **) src;
  u32 i = 0, n = vec_len (list);

  while (i < n)
    {
      u32 j = i;

      while (j + 1 < n && list[j + 1] == list[j] + 1)
	j++;
      if (i)
	s = format (s, ",");
      if (j == i)
	s = format (s, "%u", list[i]);
      else
	s = format (s, "%u-%u", list[i], list[j]);
      i = j + 1;
    }
  return s;
}

static void
config_free_cpu_list (void *dst)
{
  vec_free (*(u32 **) dst);
}

__clib_export const clib_config_type_t clib_config_type_cpu_list = {
  .name = "cpu-list",
  .json_types = CLIB_CONFIG_JSON_STRING | CLIB_CONFIG_JSON_INTEGER,
  .help = "list of numbers and ranges in the given order, e.g. 7,3,5-8",
  .parse = config_parse_cpu_list,
  .format = config_format_cpu_list,
  .free = config_free_cpu_list,
};

static clib_error_t *
config_error (clib_yaml_doc_t *d, u32 ni, u8 *msg)
{
  clib_yaml_node_t *n = clib_yaml_node (d, ni);
  u8 *path = format (0, "%U", format_clib_yaml_path, d, ni);
  clib_error_t *err;

  if (vec_len (path))
    err = clib_config_error_return ("%v: line %u column %u: %v", path, n->line, n->col, msg);
  else
    err = clib_config_error_return ("line %u column %u: %v", n->line, n->col, msg);

  vec_free (path);
  vec_free (msg);
  return err;
}

static int
config_is_empty (clib_yaml_doc_t *d, u32 ni)
{
  clib_yaml_node_t *n = clib_yaml_node (d, ni);
  return n->type == CLIB_YAML_NODE_SCALAR && n->style == CLIB_YAML_STYLE_PLAIN &&
	 vec_len (n->scalar) == 0;
}

static clib_error_t *
config_parse_scalar (const clib_config_field_t *f, clib_yaml_doc_t *d, u32 ni, void *dst, u32 size)
{
  clib_yaml_node_t *n = clib_yaml_node (d, ni);
  u8 *msg;

  if (n->type != CLIB_YAML_NODE_SCALAR)
    return config_error (d, ni, format (0, "expected a single value (%s)", f->type->help));

  if (f->type->free)
    f->type->free (dst);

  msg = f->type->parse (f, n->scalar, dst, size);
  return msg ? config_error (d, ni, msg) : 0;
}

static void *
config_add_elt (void *base, const clib_config_field_t *f)
{
  void **vp = base + f->offset, *p;

  _vec_add2 (vp, &p, 1, 0, sizeof (u64), f->elt_size);
  clib_memset (p, 0, f->elt_size);
  return p;
}

static clib_error_t *config_decode_map (const clib_config_field_t *fields, clib_yaml_doc_t *d,
					u32 ni, void *base);
static clib_error_t *config_set_default (const clib_config_field_t *f, void *base);

static void *
config_variant_data (const clib_config_variant_t *v)
{
  void *data = clib_mem_alloc (clib_max (v->data_size, 1));

  clib_memset (data, 0, v->data_size);
  return data;
}

/* An extension with a single whole field is that field under the name of
 * the extension, e.g. a list; tf is filled with it, terminated. */
static int
config_extension_as_field (const clib_config_variant_t *v, clib_config_field_t tf[2])
{
  if (!v->fields || !v->fields->whole)
    return 0;

  tf[0] = v->fields[0];
  tf[0].name = v->name;
  tf[0].whole = 0;
  if (v->help)
    tf[0].help = v->help;
  tf[1] = (clib_config_field_t) {};
  return 1;
}

/* the key of an extension of fields, which is decoded into its own data */
static clib_error_t *
config_decode_extension (const clib_config_field_t *fields, u8 *key, clib_yaml_doc_t *d, u32 ni,
			 void *base, int *found)
{
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    {
      if (f->kind != CLIB_CONFIG_KIND_EXTENSIONS)
	continue;

      for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	if (vec_is_cstr (key, v->name))
	  {
	    clib_config_variant_value_t *vv = config_add_elt (base, f);

	    *found = 1;
	    vv->variant = v;
	    vv->data = config_variant_data (v);
	    return config_decode_map (v->fields, d, ni, vv->data);
	  }
    }
  return 0;
}

static clib_error_t *
config_decode_variant (const clib_config_field_t *f, clib_yaml_doc_t *d, u32 ni, void *base)
{
  clib_config_variant_value_t *vv = base + f->offset;
  clib_yaml_node_t *n = clib_yaml_node (d, ni);
  clib_config_variant_t *v;
  clib_error_t *err;
  u8 *msg;

  if (n->type == CLIB_YAML_NODE_SCALAR)
    for (v = *f->variants; v; v = v->next)
      if (vec_is_cstr (n->scalar, v->name))
	{
	  vv->variant = v;
	  vv->data = config_variant_data (v);
	  for (const clib_config_field_t *vf = v->fields; vf && vf->name; vf++)
	    if ((err = config_set_default (vf, vv->data)))
	      return err;
	  return 0;
	}

  msg = n->type == CLIB_YAML_NODE_SCALAR ? format (0, "'%v' is not", n->scalar) :
					   format (0, "expected");
  msg = format (msg, " one of");
  for (v = *f->variants; v; v = v->next)
    msg = format (msg, "%s %s", v == *f->variants ? "" : ",", v->name);
  return config_error (d, ni, msg);
}

/* the key of an entry of map f, a name of the choices or what the type parses */
static u8 *
config_parse_key (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  for (const clib_config_choice_t *c = f->choices; c && c->name; c++)
    if (vec_is_cstr (text, c->name))
      {
	config_store_uint (dst, size, c->value);
	return 0;
      }
  return f->type->parse (f, text, dst, size);
}

static clib_error_t *
config_decode_field (const clib_config_field_t *f, clib_yaml_doc_t *d, u32 ni, void *base)
{
  clib_yaml_node_t *n = clib_yaml_node (d, ni);
  clib_error_t *err;

  switch (f->kind)
    {
    case CLIB_CONFIG_KIND_VALUE:
      return config_parse_scalar (f, d, ni, base + f->offset, f->size);

    case CLIB_CONFIG_KIND_SECTION:
      return config_decode_map (f->fields, d, ni, base + f->offset);

    case CLIB_CONFIG_KIND_VARIANT:
      return config_decode_variant (f, d, ni, base);

    case CLIB_CONFIG_KIND_EXTENSIONS:
      break;

    case CLIB_CONFIG_KIND_LIST:
      if (config_is_empty (d, ni))
	return 0;
      if (n->type != CLIB_YAML_NODE_SEQ)
	return config_error (d, ni, format (0, "expected a list"));

      for (u32 i = 0; i < vec_len (clib_yaml_node (d, ni)->items); i++)
	{
	  u32 item = clib_yaml_node (d, ni)->items[i];

	  if (f->fields)
	    err = config_decode_map (f->fields, d, item, config_add_elt (base, f));
	  else
	    err = config_parse_scalar (f, d, item, config_add_elt (base, f), f->elt_size);
	  if (err)
	    return err;
	}
      return 0;

    case CLIB_CONFIG_KIND_MAP:
      if (config_is_empty (d, ni))
	return 0;
      if (f->scalar_key && n->type == CLIB_YAML_NODE_SCALAR)
	{
	  void *elt = config_add_elt (base, f);
	  u8 *key = format (0, "%s", f->scalar_key);
	  u8 *msg = config_parse_key (f, key, elt + f->key_offset, f->key_size);

	  vec_free (key);
	  if (msg)
	    return config_error (d, ni, msg);
	  return config_decode_map (f->fields, d, ni, elt);
	}
      if (n->type != CLIB_YAML_NODE_MAP)
	return config_error (d, ni, format (0, "expected a mapping"));

      for (u32 i = 0; i < vec_len (clib_yaml_node (d, ni)->pairs); i++)
	{
	  clib_yaml_pair_t pair = clib_yaml_node (d, ni)->pairs[i];
	  void *elt = config_add_elt (base, f);
	  u8 *msg = config_parse_key (f, clib_yaml_node (d, pair.key)->scalar, elt + f->key_offset,
				      f->key_size);

	  if (msg)
	    return config_error (d, pair.key, msg);

	  err = config_decode_map (f->fields, d, pair.value, elt);
	  if (err)
	    return err;
	}
      return 0;
    }

  ASSERT (0);
  return 0;
}

static clib_error_t *
config_set_default (const clib_config_field_t *f, void *base)
{
  clib_config_field_t df = *f;
  clib_error_t *err;
  u8 *text, *msg;

  /* keys of an absent section are not required, as in JSON Schema */
  if (f->kind == CLIB_CONFIG_KIND_SECTION)
    {
      for (const clib_config_field_t *sf = f->fields; sf && sf->name; sf++)
	if ((err = config_set_default (sf, base + f->offset)))
	  return err;
      return 0;
    }

  if (f->kind != CLIB_CONFIG_KIND_VALUE)
    return 0;

  if (f->absent_is_ones)
    {
      clib_memset (base + f->offset, 0xff, f->size);
      return 0;
    }

  if (f->def == 0)
    return 0;

  /* the range does not apply to defaults, e.g. 0 meaning unset */
  df.min = 0;
  df.max = 0;
  text = format (0, "%s", f->def);
  if (f->type->free)
    f->type->free (base + f->offset);
  msg = f->type->parse (&df, text, base + f->offset, f->size);
  vec_free (text);

  if (msg)
    {
      clib_error_t *err = clib_config_error_return ("invalid default of '%s': %v", f->name, msg);
      vec_free (msg);
      return err;
    }
  return 0;
}

static const clib_config_field_t *
config_find_field (const clib_config_field_t *fields, u8 *key)
{
  for (const clib_config_field_t *f = fields; f->name; f++)
    if (f->kind != CLIB_CONFIG_KIND_EXTENSIONS && vec_is_cstr (key, f->name))
      return f;
  return 0;
}

static u8 *
config_format_keys (u8 *s, const clib_config_field_t *fields, int first)
{
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    if (f->kind == CLIB_CONFIG_KIND_EXTENSIONS)
      for (clib_config_variant_t *v = *f->variants; v; v = v->next, first = 0)
	s = format (s, "%s %s", first ? "" : ",", v->name);
    else
      {
	s = format (s, "%s %s", first ? "" : ",", f->name);
	first = 0;
      }
  return s;
}

static clib_error_t *
config_check_required (const clib_config_field_t *fields, uword *given, clib_yaml_doc_t *d, u32 ni)
{
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    if (f->required && !clib_bitmap_get (given, f - fields))
      {
	if (ni == CLIB_YAML_INVALID_INDEX)
	  return clib_config_error_return ("'%s' is required", f->name);
	return config_error (d, ni, format (0, "'%s' is required", f->name));
      }
  return 0;
}

static clib_error_t *
config_decode_map (const clib_config_field_t *fields, clib_yaml_doc_t *d, u32 ni, void *base)
{
  const clib_config_field_t *variant_field = 0, *vfields = 0;
  clib_config_variant_value_t *vv = 0;
  uword *given = 0, *vgiven = 0;
  clib_error_t *err = 0;
  clib_yaml_node_t *n;
  int found = 0;

  for (const clib_config_field_t *f = fields; f && f->name; f++)
    {
      if ((err = config_set_default (f, base)))
	return err;
      if (f->kind == CLIB_CONFIG_KIND_VARIANT)
	{
	  ASSERT (variant_field == 0);
	  variant_field = f;
	  vv = base + f->offset;
	}
    }

  if (fields->whole)
    {
      ASSERT (fields[1].name == 0);
      if (ni == CLIB_YAML_INVALID_INDEX)
	return 0;
      return config_decode_field (fields, d, ni, base);
    }

  if (ni != CLIB_YAML_INVALID_INDEX && !config_is_empty (d, ni))
    {
      n = clib_yaml_node (d, ni);
      if (n->type != CLIB_YAML_NODE_MAP)
	return config_error (d, ni, format (0, "expected a mapping"));

      /* the variant decides which other keys are known */
      if (variant_field)
	{
	  u32 vi = clib_yaml_map_get (d, ni, (char *) variant_field->name);

	  if (vi != CLIB_YAML_INVALID_INDEX)
	    {
	      if ((err = config_decode_variant (variant_field, d, vi, base)))
		return err;
	      vfields = vv->variant->fields;
	    }
	}

      for (u32 i = 0; i < vec_len (clib_yaml_node (d, ni)->pairs); i++)
	{
	  clib_yaml_pair_t pair = clib_yaml_node (d, ni)->pairs[i];
	  u8 *key = clib_yaml_node (d, pair.key)->scalar;
	  const clib_config_field_t *f = config_find_field (fields, key);

	  if (f)
	    {
	      given = clib_bitmap_set (given, f - fields, 1);
	      if (f != variant_field)
		err = config_decode_field (f, d, pair.value, base);
	    }
	  else if (vfields && (f = config_find_field (vfields, key)))
	    {
	      vgiven = clib_bitmap_set (vgiven, f - vfields, 1);
	      err = config_decode_field (f, d, pair.value, vv->data);
	    }
	  else if ((err = config_decode_extension (fields, key, d, pair.value, base, &found)) ||
		   found)
	    found = 0;
	  else
	    {
	      u8 *msg = format (0, "unknown key '%v', expected one of", key);

	      msg = config_format_keys (msg, fields, 1);
	      msg = config_format_keys (msg, vfields, 0);
	      err = config_error (d, pair.key, msg);
	    }

	  if (err)
	    goto done;
	}
    }

  if ((err = config_check_required (fields, given, d, ni)) == 0)
    err = config_check_required (vfields, vgiven, d, ni);

done:
  clib_bitmap_free (given);
  clib_bitmap_free (vgiven);
  return err;
}

__clib_export clib_error_t *
clib_config_decode (const clib_config_field_t *fields, clib_yaml_doc_t *d, u32 node, void *dst)
{
  return config_decode_map (fields, d, node, dst);
}

__clib_export void
clib_config_free (const clib_config_field_t *fields, void *dst)
{
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    {
      void *p = dst + f->offset;

      switch (f->kind)
	{
	case CLIB_CONFIG_KIND_VALUE:
	  if (f->type->free)
	    f->type->free (p);
	  break;

	case CLIB_CONFIG_KIND_SECTION:
	  clib_config_free (f->fields, p);
	  break;

	case CLIB_CONFIG_KIND_VARIANT:
	  {
	    clib_config_variant_value_t *vv = p;

	    if (vv->variant)
	      {
		clib_config_free (vv->variant->fields, vv->data);
		clib_mem_free (vv->data);
	      }
	    *vv = (clib_config_variant_value_t) {};
	  }
	  break;

	case CLIB_CONFIG_KIND_EXTENSIONS:
	  {
	    clib_config_variant_value_t *vv;

	    vec_foreach (vv, *(clib_config_variant_value_t **) p)
	      {
		clib_config_free (vv->variant->fields, vv->data);
		clib_mem_free (vv->data);
	      }
	    vec_free (*(clib_config_variant_value_t **) p);
	  }
	  break;

	case CLIB_CONFIG_KIND_LIST:
	case CLIB_CONFIG_KIND_MAP:
	  for (u32 i = 0; i < vec_len (*(void **) p); i++)
	    {
	      void *elt = *(void **) p + i * f->elt_size;

	      if (f->fields)
		clib_config_free (f->fields, elt);
	      if (f->type && f->type->free)
		f->type->free (f->kind == CLIB_CONFIG_KIND_MAP ? elt + f->key_offset : elt);
	    }
	  _vec_free ((void **) p);
	  break;
	}
    }
}

/* args: const clib_config_type_t *, const clib_config_field_t *, void *src,
 * u32 size */
static u8 *
format_config_value (u8 *s, va_list *args)
{
  const clib_config_type_t *type = va_arg (*args, const clib_config_type_t *);
  const clib_config_field_t *f = va_arg (*args, const clib_config_field_t *);
  void *src = va_arg (*args, void *);
  u32 size = va_arg (*args, u32);
  u8 *v = type->format (0, f, src, size);

  s = format (s, "%U", format_clib_yaml_scalar, v);
  vec_free (v);
  return s;
}

static int
config_is_ones (void *p, u32 size)
{
  for (u32 i = 0; i < size; i++)
    if (((u8 *) p)[i] != 0xff)
      return 0;
  return 1;
}

static int
config_is_zero (void *p, u32 size)
{
  for (u32 i = 0; i < size; i++)
    if (((u8 *) p)[i])
      return 0;
  return 1;
}

/* 1 if the value of f at p is what the default of f gives */
static int
config_is_default (const clib_config_field_t *f, void *p)
{
  clib_config_field_t df = *f;
  u8 *def = 0, *a, *b, *text, *msg;
  int same = 0;

  /* the range does not apply to defaults, e.g. 0 meaning unset */
  df.min = 0;
  df.max = 0;
  vec_validate (def, f->size - 1);
  clib_memset (def, 0, f->size);
  text = format (0, "%s", f->def);
  msg = f->type->parse (&df, text, def, f->size);
  vec_free (text);
  if (msg)
    vec_free (msg);
  else
    {
      a = f->type->format (0, f, p, f->size);
      b = f->type->format (0, f, def, f->size);
      same = vec_is_equal (a, b);
      vec_free (a);
      vec_free (b);
    }
  if (f->type->free)
    f->type->free (def);
  vec_free (def);
  return same;
}

static int config_is_written (const clib_config_field_t *f, void *src, int changed);

static int
config_any_written (const clib_config_field_t *fields, void *src, int changed)
{
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    if (config_is_written (f, src, changed))
      return 1;
  return 0;
}

/* Fields without a default which are still zero were not given, they are
 * not written, so the text decodes to the same struct. */
static int
config_is_written (const clib_config_field_t *f, void *src, int changed)
{
  void *p = src + f->offset;

  switch (f->kind)
    {
    case CLIB_CONFIG_KIND_VALUE:
      if (f->absent_is_ones)
	return !config_is_ones (p, f->size);
      if (changed && f->def)
	return !config_is_default (f, p);
      return f->def || !config_is_zero (p, f->size);
    case CLIB_CONFIG_KIND_SECTION:
      return config_any_written (f->fields, p, changed);
    case CLIB_CONFIG_KIND_VARIANT:
      return ((clib_config_variant_value_t *) p)->variant != 0;
    default:
      return vec_len (*(void **) p) > 0;
    }
}

__clib_export int
clib_config_is_set (const clib_config_field_t *fields, void *src, int changed)
{
  return config_any_written (fields, src, changed);
}

/* args: const clib_config_field_t *f, void *src, u32 size, the key of an entry of map f */
static u8 *
format_config_key (u8 *s, va_list *args)
{
  const clib_config_field_t *f = va_arg (*args, const clib_config_field_t *);
  void *src = va_arg (*args, void *);
  u32 size = va_arg (*args, u32);

  if (f->choices)
    {
      u64 v = config_load_uint (src, size);

      for (const clib_config_choice_t *c = f->choices; c->name; c++)
	if (c->value == v)
	  return format (s, "%s", c->name);
    }
  return format (s, "%U", format_config_value, f->type, f, src, size);
}

static u8 *format_config_fields (u8 *s, va_list *args);

/* args: const clib_config_field_t *f, void *p, the elements of list f, one
   per line */
static u8 *
format_config_list (u8 *s, va_list *args)
{
  const clib_config_field_t *f = va_arg (*args, const clib_config_field_t *);
  void *p = va_arg (*args, void *);
  int changed = va_arg (*args, int);
  u32 indent = format_get_indent (s);

  for (u32 i = 0; i < vec_len (*(void **) p); i++)
    {
      void *elt = *(void **) p + i * f->elt_size;

      if (i)
	s = format_newline (s, indent);
      if (!f->fields)
	s = format (s, "- %U", format_config_value, f->type, f, elt, f->elt_size);
      else if (config_any_written (f->fields, elt, changed))
	s = format (s, "- %U", format_config_fields, f->fields, elt, changed);
      else
	s = format (s, "- {}");
    }
  return s;
}

/* args: const clib_config_field_t *f, void *p, the elements of map f */
static u8 *
format_config_map (u8 *s, va_list *args)
{
  const clib_config_field_t *f = va_arg (*args, const clib_config_field_t *);
  void *p = va_arg (*args, void *);
  int changed = va_arg (*args, int);
  u32 indent = format_get_indent (s);

  for (u32 i = 0; i < vec_len (*(void **) p); i++)
    {
      void *elt = *(void **) p + i * f->elt_size;

      if (i)
	s = format_newline (s, indent);
      s = format (s, "%U:", format_config_key, f, elt + f->key_offset, f->key_size);
      /* the value of the key is a single value */
      if (f->fields && f->fields->whole && f->fields->kind == CLIB_CONFIG_KIND_VALUE)
	s = format (s, " %U", format_config_value, f->fields->type, f->fields,
		    elt + f->fields->offset, f->fields->size);
      else if (f->fields && f->fields->whole && f->fields->kind == CLIB_CONFIG_KIND_LIST)
	{
	  if (vec_len (*(void **) (elt + f->fields->offset)))
	    {
	      s = format_newline (s, indent + 2);
	      s = format (s, "%U", format_config_list, f->fields, elt + f->fields->offset, changed);
	    }
	}
      else if (config_any_written (f->fields, elt, changed))
	{
	  s = format_newline (s, indent + 2);
	  s = format (s, "%U", format_config_fields, f->fields, elt, changed);
	}
    }
  return s;
}

static u8 *
format_config_fields (u8 *s, va_list *args)
{
  const clib_config_field_t *fields = va_arg (*args, const clib_config_field_t *);
  void *src = va_arg (*args, void *);
  int changed = va_arg (*args, int);
  u32 indent = format_get_indent (s);
  int first = 1;

  if (fields && fields->whole && fields->kind == CLIB_CONFIG_KIND_LIST)
    return format (s, "%U", format_config_list, fields, src + fields->offset, changed);
  if (fields && fields->whole)
    return format (s, "%U", format_config_map, fields, src + fields->offset, changed);

  for (const clib_config_field_t *f = fields; f && f->name; f++)
    {
      void *p = src + f->offset;

      if (!config_is_written (f, src, changed))
	continue;

      if (!first)
	s = format_newline (s, indent);
      first = 0;

      /* the keys of extensions are next to the fields */
      if (f->kind == CLIB_CONFIG_KIND_EXTENSIONS)
	{
	  clib_config_variant_value_t *vv, *ext = *(clib_config_variant_value_t **) p;

	  vec_foreach (vv, ext)
	    {
	      clib_config_field_t tf[2];

	      if (vv != ext)
		s = format_newline (s, indent);
	      if (config_extension_as_field (vv->variant, tf))
		{
		  s = format (s, "%U", format_config_fields, tf, vv->data, changed);
		  continue;
		}
	      s = format (s, "%s:", vv->variant->name);
	      if (config_any_written (vv->variant->fields, vv->data, changed))
		{
		  s = format_newline (s, indent + 2);
		  s =
		    format (s, "%U", format_config_fields, vv->variant->fields, vv->data, changed);
		}
	    }
	  continue;
	}

      s = format (s, "%s:", f->name);

      switch (f->kind)
	{
	case CLIB_CONFIG_KIND_VALUE:
	  s = format (s, " %U", format_config_value, f->type, f, p, f->size);
	  break;

	case CLIB_CONFIG_KIND_SECTION:
	  s = format_newline (s, indent + 2);
	  s = format (s, "%U", format_config_fields, f->fields, p, changed);
	  break;

	case CLIB_CONFIG_KIND_VARIANT:
	  {
	    clib_config_variant_value_t *vv = p;
	    u8 *v = format (0, "%s", vv->variant->name);

	    /* the fields of the variant are next to it */
	    s = format (s, " %U", format_clib_yaml_scalar, v);
	    vec_free (v);
	    if (config_any_written (vv->variant->fields, vv->data, changed))
	      {
		s = format_newline (s, indent);
		s = format (s, "%U", format_config_fields, vv->variant->fields, vv->data, changed);
	      }
	  }
	  break;

	case CLIB_CONFIG_KIND_LIST:
	  s = format_newline (s, indent + 2);
	  s = format (s, "%U", format_config_list, f, p, changed);
	  break;

	case CLIB_CONFIG_KIND_MAP:
	  s = format_newline (s, indent + 2);
	  s = format (s, "%U", format_config_map, f, p, changed);
	  break;

	case CLIB_CONFIG_KIND_EXTENSIONS:
	  break;
	}
    }
  return s;
}

__clib_export u8 *
format_clib_config (u8 *s, va_list *args)
{
  const clib_config_field_t *fields = va_arg (*args, const clib_config_field_t *);
  void *src = va_arg (*args, void *);

  return format (s, "%U", format_config_fields, fields, src, 0);
}

__clib_export u8 *
format_clib_config_changed (u8 *s, va_list *args)
{
  const clib_config_field_t *fields = va_arg (*args, const clib_config_field_t *);
  void *src = va_arg (*args, void *);

  return format (s, "%U", format_config_fields, fields, src, 1);
}

/* args: const clib_config_field_t *fields, void *src, u32 indent, int changed, the
 * text of format_clib_config () or of format_clib_config_changed () with the keys
 * and the values styled */
__clib_export void
styled_format_clib_config (styled_text_t *st, va_list *args)
{
  const clib_config_field_t *fields = va_arg (*args, const clib_config_field_t *);
  void *src = va_arg (*args, void *);
  u32 indent = va_arg (*args, u32);
  int changed = va_arg (*args, int);
  u8 *text = format (0, "%U", format_config_fields, fields, src, changed);
  u8 *line = text, *end = text + vec_len (text);

  while (line < end)
    {
      u8 *nl = memchr (line, '\n', end - line);
      u8 *eol = nl ? nl : end, *p = line, *colon;

      while (p < eol && *p == ' ')
	p++;
      styled_text_add (st, "%U", format_white_space, indent + (p - line));
      if (eol - p >= 2 && p[0] == '-' && p[1] == ' ')
	{
	  styled_text_add (st, "- ");
	  p += 2;
	}

      /* the key ends with the first colon which is followed by a space */
      for (colon = p; colon < eol; colon++)
	if (*colon == ':' && (colon + 1 == eol || colon[1] == ' '))
	  break;
      if (colon < eol)
	{
	  styled_text_add_role (st, ST_R_KEY, "%.*s", (int) (colon - p), p);
	  styled_text_add (st, ":");
	  p = colon + 1;
	  if (p < eol)
	    {
	      styled_text_add (st, " ");
	      p++;
	    }
	}
      if (p < eol)
	styled_text_add_role (st, ST_R_VALUE, "%.*s", (int) (eol - p), p);
      if (nl)
	styled_text_add (st, "\n");
      line = eol + 1;
    }
  vec_free (text);
}

static const styled_text_style_t config_schema_key_style = {
  .role = ST_R_KEY,
  .italic = ST_A_ON,
};

static void
styled_config_add_choice (styled_text_t *st, int first, const char *name)
{
  if (!first)
    styled_text_add (st, ", ");
  styled_text_add_role (st, ST_R_VALUE, "%s", name);
}

/* args: const clib_config_field_t *f, the type, range and default of f */
static void
styled_format_config_field_type (styled_text_t *st, va_list *args)
{
  const clib_config_field_t *f = va_arg (*args, const clib_config_field_t *);

  if (f->kind == CLIB_CONFIG_KIND_LIST)
    styled_text_add (st, "list of ");
  else if (f->kind == CLIB_CONFIG_KIND_MAP)
    styled_text_add (st, "map keyed by ");

  if (f->kind == CLIB_CONFIG_KIND_VARIANT)
    {
      styled_text_add (st, "one of ");
      for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	styled_config_add_choice (st, v == *f->variants, v->name);
    }
  else if (f->kind == CLIB_CONFIG_KIND_SECTION)
    styled_text_add_role (st, ST_R_TYPE, "section");
  else if (f->fields && f->kind == CLIB_CONFIG_KIND_LIST)
    styled_text_add_role (st, ST_R_TYPE, "sections");
  else if (f->choices && (f->kind != CLIB_CONFIG_KIND_MAP || f->type == &clib_config_type_enum))
    {
      styled_text_add (st, "one of ");
      for (const clib_config_choice_t *c = f->choices; c->name; c++)
	styled_config_add_choice (st, c == f->choices, c->name);
    }
  else
    styled_text_add_role (st, ST_R_TYPE, "%s", f->type->name);
  if (f->kind == CLIB_CONFIG_KIND_MAP && f->choices && f->type != &clib_config_type_enum)
    {
      styled_text_add (st, " or ");
      for (const clib_config_choice_t *c = f->choices; c->name; c++)
	styled_config_add_choice (st, c == f->choices, c->name);
    }

  if (f->max)
    styled_text_add_marked (st, ST_R_VALUE, " %{%lu-%lu%}", f->min, f->max);
  else if (f->min)
    styled_text_add_marked (st, ST_R_VALUE, " from %{%lu%}", f->min);
  if (f->required)
    styled_text_add_role (st, ST_R_WARNING, ", required");
  if (f->def)
    styled_text_add_marked (st, ST_R_VALUE, " (default %{%s%})", f->def);
  if (f->kind == CLIB_CONFIG_KIND_MAP && f->scalar_key)
    styled_text_add (st, ", a single value is the one of %s", f->scalar_key);
}

__clib_export u8 *
format_clib_config_module (u8 *s, va_list *args)
{
  const void *addr = va_arg (*args, const void *);
  const char *name = va_arg (*args, const char *);
  const char *base, *dot;
  Dl_info info;
  u32 len;

  if (name)
    return format (s, "%s", name);

  if (!dladdr (addr, &info) || !info.dli_fname)
    return s;

  base = strrchr (info.dli_fname, '/');
  base = base ? base + 1 : info.dli_fname;
  if (!strncmp (base, "lib", 3))
    base += 3;
  dot = strstr (base, ".so");
  len = dot ? dot - base : strlen (base);
  if (len > 7 && !strncmp (base + len - 7, "_plugin", 7))
    len -= 7;
  return format (s, "%.*s", len, base);
}

__clib_export int
clib_config_module_is (const void *addr, const char *name, const char *module)
{
  u8 *n = format (0, "%U", format_clib_config_module, addr, name);
  int rv = vec_is_cstr (n, module);

  vec_free (n);
  return rv;
}

static int
config_field_has_module (const clib_config_field_t *f, const char *module)
{
  if (f->kind == CLIB_CONFIG_KIND_EXTENSIONS || f->kind == CLIB_CONFIG_KIND_VARIANT)
    {
      for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	if (clib_config_module_is (v, v->module, module) ||
	    clib_config_schema_has_module (v->fields, module))
	  return 1;
      return 0;
    }
  return clib_config_schema_has_module (f->fields, module);
}

__clib_export int
clib_config_schema_has_module (const clib_config_field_t *fields, const char *module)
{
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    if (config_field_has_module (f, module))
      return 1;
  return 0;
}

__clib_export void
clib_config_add_module (char ***names, const void *addr, const char *module)
{
  u8 *name = format (0, "%U%c", format_clib_config_module, addr, module, 0);
  char **n;

  vec_foreach (n, *names)
    if (!strcmp (*n, (char *) name))
      {
	vec_free (name);
	return;
      }
  vec_add1 (*names, (char *) name);
}

__clib_export void
clib_config_schema_add_modules (const clib_config_field_t *fields, char ***names)
{
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    {
      if (f->kind == CLIB_CONFIG_KIND_EXTENSIONS || f->kind == CLIB_CONFIG_KIND_VARIANT)
	for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	  {
	    clib_config_add_module (names, v, v->module);
	    clib_config_schema_add_modules (v->fields, names);
	  }
      else
	clib_config_schema_add_modules (f->fields, names);
    }
}

static void
styled_config_add_help (styled_text_t *st, const char *help, int show)
{
  if (show && help)
    styled_text_add_role (st, ST_R_COMMENT, "\n  # %s", help);
}

__clib_export void
styled_format_clib_config_schema (styled_text_t *st, va_list *args)
{
  const clib_config_field_t *fields = va_arg (*args, const clib_config_field_t *);
  const clib_config_schema_opts_t *o = va_arg (*args, const clib_config_schema_opts_t *);
  /* what a variant or an extension of the module has is shown completely */
  clib_config_schema_opts_t full = { .help = o->help, .module = o->module, .owned = 1 };
  int first = 1, only_module = o->module && !o->owned;

  for (const clib_config_field_t *f = fields; f && f->name; f++)
    {
      if (o->module && f->kind == CLIB_CONFIG_KIND_EXTENSIONS &&
	  !config_field_has_module (f, o->module))
	continue;
      if (only_module && f->kind != CLIB_CONFIG_KIND_EXTENSIONS &&
	  (f->kind == CLIB_CONFIG_KIND_VARIANT || !config_field_has_module (f, o->module)))
	continue;

      if (!first)
	styled_text_add (st, "\n");
      first = 0;

      if (f->kind == CLIB_CONFIG_KIND_EXTENSIONS)
	{
	  int vfirst = 1;

	  for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	    {
	      clib_config_field_t tf[2];

	      if (o->module && !clib_config_module_is (v, v->module, o->module) &&
		  !clib_config_schema_has_module (v->fields, o->module))
		continue;
	      if (!vfirst)
		styled_text_add (st, "\n");
	      vfirst = 0;
	      if (config_extension_as_field (v, tf))
		{
		  styled_text_add (st, "%T", styled_format_clib_config_schema, tf, &full);
		  continue;
		}
	      styled_text_add_role (st, ST_R_KEY, "%s", v->name);
	      styled_text_add (st, ": ");
	      styled_text_add_role (st, ST_R_TYPE, "section");
	      styled_config_add_help (st, v->help, o->help);
	      styled_text_add (st, "\n  %T", styled_format_clib_config_schema, v->fields, &full);
	    }
	  continue;
	}

      /* the map is the whole mapping, its keys are at this level */
      if (f->whole)
	{
	  styled_text_add_styled (st, config_schema_key_style, "<%s>", f->type->name);
	  styled_text_add (st, ":");
	  styled_config_add_help (st, f->help, o->help);
	  styled_text_add (st, "\n  %T", styled_format_clib_config_schema, f->fields, o);
	  continue;
	}

      styled_text_add_role (st, ST_R_KEY, "%s", f->name);
      styled_text_add (st, ": %T", styled_format_config_field_type, f);
      styled_config_add_help (st, f->help, o->help);

      if (f->kind == CLIB_CONFIG_KIND_SECTION)
	styled_text_add (st, "\n  %T", styled_format_clib_config_schema, f->fields, o);
      else if (f->kind == CLIB_CONFIG_KIND_LIST && f->fields)
	styled_text_add (st, "\n  - %T", styled_format_clib_config_schema, f->fields, o);
      else if (f->kind == CLIB_CONFIG_KIND_MAP)
	{
	  styled_text_add (st, "\n  ");
	  styled_text_add_styled (st, config_schema_key_style, "<%s>", f->type->name);
	  for (const clib_config_choice_t *c = f->choices; c && c->name; c++)
	    if (f->type != &clib_config_type_enum)
	      styled_text_add_styled (st, config_schema_key_style, "|%s", c->name);
	  /* the value of the key is a single value */
	  if (f->fields && f->fields->whole && f->fields->kind == CLIB_CONFIG_KIND_VALUE)
	    styled_text_add (st, ": %T", styled_format_config_field_type, f->fields);
	  else
	    styled_text_add (st, ":\n    %T", styled_format_clib_config_schema, f->fields, o);
	}
    }

  /* the keys of each variant, after all the common keys */
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    if (f->kind == CLIB_CONFIG_KIND_VARIANT)
      for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	{
	  if (!v->fields || !v->fields->name)
	    continue;
	  if (o->module && !clib_config_module_is (v, v->module, o->module))
	    continue;
	  styled_text_add_role (st, ST_R_COMMENT, "%s# with %s: %s", first ? "" : "\n", f->name,
				v->name);
	  first = 0;
	  styled_text_add (st, "\n%T", styled_format_clib_config_schema, v->fields, &full);
	}
}

static int
config_json_is_number (const char *s)
{
  char *end;

  if (!*s)
    return 0;
  strtod (s, &end);
  return *end == 0;
}

/* adds the members which describe a scalar of field f to the current object */
static void
config_scalar_to_json (clib_json_text_t *j, const clib_config_field_t *f)
{
  static const char *names[] = { "string", "integer", "number", "boolean" };
  u8 types = f->type->json_types ? f->type->json_types : CLIB_CONFIG_JSON_STRING;

  if (f->choices)
    {
      clib_json_add_array (j, "enum");
      for (const clib_config_choice_t *c = f->choices; c->name; c++)
	clib_json_add_string (j, 0, "%s", c->name);
      clib_json_parent (j);
    }
  else if (count_set_bits (types) == 1)
    clib_json_add_string (j, "type", "%s", names[count_trailing_zeros (types)]);
  else
    {
      clib_json_add_array (j, "type");
      for (u32 i = 0; i < ARRAY_LEN (names); i++)
	if (types & (1 << i))
	  clib_json_add_string (j, 0, "%s", names[i]);
      clib_json_parent (j);
    }

  if (types & CLIB_CONFIG_JSON_INTEGER && !f->choices)
    {
      if (f->min)
	clib_json_add_number (j, "minimum", f->min);
      if (f->max)
	clib_json_add_number (j, "maximum", f->max);
    }
}

static void
config_default_to_json (clib_json_text_t *j, const clib_config_field_t *f)
{
  u8 types = f->type->json_types;

  if (f->choices || !types)
    clib_json_add_string (j, "default", "%s", f->def);
  else if (types & CLIB_CONFIG_JSON_BOOLEAN)
    {
      if (!strcmp (f->def, "true"))
	clib_json_add_true (j, "default");
      else
	clib_json_add_false (j, "default");
    }
  else if (types & (CLIB_CONFIG_JSON_INTEGER | CLIB_CONFIG_JSON_NUMBER) &&
	   config_json_is_number (f->def))
    clib_json_add_number (j, "default", strtod (f->def, 0));
  else
    clib_json_add_string (j, "default", "%s", f->def);
}

static void config_object_to_json (clib_json_text_t *j, const clib_config_field_t *fields);

/* the members of the schema of field f */
static void
config_field_to_json (clib_json_text_t *j, const clib_config_field_t *f)
{
  if (f->help)
    clib_json_add_string (j, "description", "%s", f->help);

  switch (f->kind)
    {
    case CLIB_CONFIG_KIND_VALUE:
      config_scalar_to_json (j, f);
      if (f->def)
	config_default_to_json (j, f);
      break;

    case CLIB_CONFIG_KIND_LIST:
      clib_json_add_string (j, "type", "array");
      clib_json_add_object (j, "items");
      if (f->fields)
	config_object_to_json (j, f->fields);
      else
	config_scalar_to_json (j, f);
      clib_json_parent (j);
      break;

    case CLIB_CONFIG_KIND_SECTION:
      config_object_to_json (j, f->fields);
      break;

    case CLIB_CONFIG_KIND_MAP:
      /* a single value is the entry of scalar_key */
      if (f->scalar_key)
	{
	  clib_json_add_array (j, "anyOf");
	  clib_json_add_object (j, 0);
	  config_field_to_json (j, f->fields);
	  clib_json_parent (j);
	  clib_json_add_object (j, 0);
	}
      clib_json_add_string (j, "type", "object");
      clib_json_add_object (j, "additionalProperties");
      config_object_to_json (j, f->fields);
      clib_json_parent (j);
      if (f->scalar_key)
	{
	  clib_json_parent (j);
	  clib_json_parent (j);
	}
      break;

    case CLIB_CONFIG_KIND_EXTENSIONS:
      break;

    case CLIB_CONFIG_KIND_VARIANT:
      clib_json_add_array (j, "enum");
      for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	clib_json_add_string (j, 0, "%s", v->name);
      clib_json_parent (j);
      break;
    }
}

static int
config_fields_have (const clib_config_field_t *fields, const char *name)
{
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    if (!strcmp (f->name, name))
      return 1;
  return 0;
}

static void
config_required_to_json (clib_json_text_t *j, const clib_config_field_t *fields)
{
  int any = 0;

  for (const clib_config_field_t *f = fields; f && f->name; f++)
    if (f->required)
      {
	if (!any++)
	  clib_json_add_array (j, "required");
	clib_json_add_string (j, 0, "%s", f->name);
      }
  if (any)
    clib_json_parent (j);
}

/* The keys of variant 'only' are described, keys of the other variants of
 * field vf are not allowed. */
static void
config_variant_keys_to_json (clib_json_text_t *j, const clib_config_field_t *vf,
			     const clib_config_variant_t *only)
{
  clib_json_add_object (j, "properties");
  for (const clib_config_field_t *f = only ? only->fields : 0; f && f->name; f++)
    {
      clib_json_add_object (j, "%s", f->name);
      config_field_to_json (j, f);
      clib_json_parent (j);
    }
  for (clib_config_variant_t *v = *vf->variants; v; v = v->next)
    for (const clib_config_field_t *f = v->fields; f && f->name; f++)
      if (!only || !config_fields_have (only->fields, f->name))
	clib_json_add_false (j, "%s", f->name);
  clib_json_parent (j);
}

/* The keys of variants are given next to the variant field, so they are
 * properties of the same object, allowed only with their variant. */
static void
config_variants_to_json (clib_json_text_t *j, const clib_config_field_t *fields)
{
  const clib_config_field_t *vf = 0;

  for (const clib_config_field_t *f = fields; f && f->name; f++)
    if (f->kind == CLIB_CONFIG_KIND_VARIANT)
      vf = f;
  if (!vf)
    return;

  clib_json_add_array (j, "allOf");
  for (clib_config_variant_t *v = *vf->variants; v; v = v->next)
    {
      clib_json_add_object (j, 0);
      clib_json_add_object (j, "if");
      clib_json_add_object (j, "properties");
      clib_json_add_object (j, "%s", vf->name);
      clib_json_add_string (j, "const", "%s", v->name);
      clib_json_parent (j);
      clib_json_parent (j);
      clib_json_add_array (j, "required");
      clib_json_add_string (j, 0, "%s", vf->name);
      clib_json_parent (j);
      clib_json_parent (j);
      clib_json_add_object (j, "then");
      config_required_to_json (j, v->fields);
      config_variant_keys_to_json (j, vf, v);
      clib_json_parent (j);
      clib_json_parent (j);
    }

  /* without the variant field none of the keys of the variants is given */
  clib_json_add_object (j, 0);
  clib_json_add_object (j, "if");
  clib_json_add_object (j, "not");
  clib_json_add_array (j, "required");
  clib_json_add_string (j, 0, "%s", vf->name);
  clib_json_parent (j);
  clib_json_parent (j);
  clib_json_parent (j);
  clib_json_add_object (j, "then");
  config_variant_keys_to_json (j, vf, 0);
  clib_json_parent (j);
  clib_json_parent (j);
  clib_json_parent (j);
}

/* the members of the schema of a mapping decoded with fields */
static void
config_object_to_json (clib_json_text_t *j, const clib_config_field_t *fields)
{
  /* the map is the whole mapping */
  if (fields && fields->whole)
    {
      config_field_to_json (j, fields);
      return;
    }

  clib_json_add_string (j, "type", "object");
  clib_json_add_false (j, "additionalProperties");
  clib_json_add_object (j, "properties");
  for (const clib_config_field_t *f = fields; f && f->name; f++)
    {
      if (f->kind == CLIB_CONFIG_KIND_EXTENSIONS)
	{
	  for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	    {
	      clib_config_field_t tf[2];

	      clib_json_add_object (j, "%s", v->name);
	      if (config_extension_as_field (v, tf))
		{
		  config_field_to_json (j, tf);
		  clib_json_parent (j);
		  continue;
		}
	      if (v->help)
		clib_json_add_string (j, "description", "%s", v->help);
	      config_object_to_json (j, v->fields);
	      clib_json_parent (j);
	    }
	  continue;
	}

      clib_json_add_object (j, "%s", f->name);
      config_field_to_json (j, f);
      clib_json_parent (j);

      if (f->kind != CLIB_CONFIG_KIND_VARIANT)
	continue;

      for (clib_config_variant_t *v = *f->variants; v; v = v->next)
	for (const clib_config_field_t *vf = v->fields; vf && vf->name; vf++)
	  {
	    int n_variants = 0, first = 1;

	    for (clib_config_variant_t *p = *f->variants; p; p = p->next)
	      if (config_fields_have (p->fields, vf->name))
		{
		  first &= p != v || n_variants == 0;
		  n_variants++;
		}
	    if (!first || config_fields_have (fields, vf->name))
	      continue;

	    /* a key of more than one variant is described in the variants */
	    clib_json_add_object (j, "%s", vf->name);
	    if (n_variants == 1)
	      config_field_to_json (j, vf);
	    clib_json_parent (j);
	  }
    }
  clib_json_parent (j);
  config_required_to_json (j, fields);
  config_variants_to_json (j, fields);
}

__clib_export void
clib_config_schema_to_json (clib_json_text_t *j, char *name, const clib_config_field_t *fields)
{
  if (name)
    clib_json_add_object (j, "%s", name);
  else
    clib_json_add_object (j, 0);
  config_object_to_json (j, fields);
  clib_json_parent (j);
}
