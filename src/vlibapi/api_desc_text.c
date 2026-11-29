/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The values of the types which are written as a string in the API trace or in
 * JSON, because their .api file gives them the option "text" or "json". The
 * descriptors have the options resolved to the formats of the file: the
 * notations of a byte array, a value is written in the first and read in any of
 * them, or the parts of the template of a typedef. vppapigen checks that the
 * values can be parsed. */

#include <vlibapi/api_common.h>
#include <vlibapi/api_desc.h>
#include <vlibapi/api_desc_internal.h>
#include <vlibapi/jsonformat.h>

#define DESC_HEX_DIGITS "0123456789abcdefABCDEF"

/* The notations of byte arrays: IPv6 addresses, and groups of digits of
 * "group" bytes each, in the given base, with a separator between them.
 * vppapigen.py has the same. */
static const struct
{
  const char *name;
  const char *chars; /* of a value */
  u8 group;	     /* 0 for IPv6 addresses */
  u8 base;
  u8 separator;
} desc_notations[VL_API_DN_N] = {
  [VL_API_DN_IP6] = { "ip6", DESC_HEX_DIGITS ":." },
  [VL_API_DN_DEC8_DOT] = { "dec8-dot", "0123456789.", 1, 10, '.' },
  [VL_API_DN_HEX8_COLON] = { "hex8-colon", DESC_HEX_DIGITS ":", 1, 16, ':' },
  [VL_API_DN_HEX16_DOT] = { "hex16-dot", DESC_HEX_DIGITS ".", 2, 16, '.' },
};

vl_api_desc_notation_t
vl_api_desc_find_notation (const char *name, u32 len, u32 size)
{
  for (u32 n = VL_API_DN_NONE + 1; n < VL_API_DN_N; n++)
    {
      u32 group = desc_notations[n].group;

      if (strlen (desc_notations[n].name) == len && !memcmp (desc_notations[n].name, name, len) &&
	  (group ? size % group == 0 : size == 16))
	return n;
    }

  return VL_API_DN_NONE;
}

static u8 *
desc_format_notation (u8 *s, u32 n, const u8 *p, u32 size)
{
  u32 group = desc_notations[n].group;

  if (!group)
    return format (s, "%U", format_ip6_address, p);

  for (u32 i = 0; i < size; i += group)
    {
      u32 v = 0;

      for (u32 k = 0; k < group; k++)
	v = v << 8 | p[i + k];

      if (i)
	vec_add1 (s, desc_notations[n].separator);

      if (desc_notations[n].base == 10)
	s = format (s, "%u", v);
      else
	s = format (s, "%U", format_hex_bytes_no_wrap, p + i, group);
    }

  return s;
}

/* the value of a digit, at least 16 if c is not one */
static u32
desc_digit (u8 c)
{
  if (c >= '0' && c <= '9')
    return c - '0';

  c |= 0x20;
  return c >= 'a' && c <= 'f' ? c - 'a' + 10 : 16;
}

/* returns 0 if all of the string is a value in the notation. A group of digits
 * can have leading zeros, or fewer digits than the largest value of it. */
static int
desc_parse_notation (u32 n, u8 *p, u32 size, const u8 *s, u32 len)
{
  u32 group = desc_notations[n].group, base = desc_notations[n].base;
  const u8 *end = s + len;

  if (!group)
    {
      unformat_input_t input;
      int ok;

      unformat_init_string (&input, (char *) s, len);
      ok = unformat (&input, "%U", unformat_ip6_address, p) &&
	   unformat_check_input (&input) == UNFORMAT_END_OF_INPUT;
      unformat_free (&input);
      return ok ? 0 : -1;
    }

  for (u32 i = 0; i < size; i += group)
    {
      const u8 *first;
      u64 v = 0;

      if (i)
	{
	  if (s == end || *s != desc_notations[n].separator)
	    return -1;

	  s++;
	}

      for (first = s; s < end && desc_digit (*s) < base; s++)
	{
	  v = v * base + desc_digit (*s);

	  if (v >> (8 * group))
	    return -1;
	}

      if (s == first)
	return -1;

      for (u32 k = group; k > 0; k--, v >>= 8)
	p[i + k - 1] = v;
    }

  return s == end ? 0 : -1;
}

/* U8, I8, U16, I16, U32, I32, U64, I64 */
static int
desc_is_integer (u32 kind)
{
  return kind <= VL_API_DK_I64;
}

static int
desc_is_signed (u32 kind)
{
  return kind & 1;
}

static u8 *desc_format_member (u8 *s, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
			       const vl_api_desc_field_t *f, const u8 *base,
			       vl_api_desc_string_t string);

u8 *
vl_api_desc_format_string (u8 *s, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
			   const u8 *p, vl_api_desc_string_t string)
{
  const vl_api_desc_format_t *fmt;
  const vl_api_desc_type_t *d;

  if (!t->formats[string])
    return s;

  fmt = &df->formats[t->formats[string] - 1];

  if (!fmt->n_parts)
    return desc_format_notation (s, fmt->notations[0], p, t->size);

  d = &df->types[fmt->type - 1];

  for (u32 i = 0; i < fmt->n_parts; i++)
    {
      const vl_api_desc_part_t *part = &df->parts[fmt->first_part + i];

      if (part->literal)
	vec_add (s, part->literal, strlen (part->literal));

      if (part->field)
	s = desc_format_member (s, df, d, &vl_api_desc_fields (df, d)[part->field - 1], p, string);
    }

  return s;
}

/* a field of a template, or the arm of a union which a field selects */
static u8 *
desc_format_member (u8 *s, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		    const vl_api_desc_field_t *f, const u8 *base, vl_api_desc_string_t string)
{
  const u8 *p = base + f->offset;

  if (f->flags & VL_API_DF_TAGGED)
    {
      const vl_api_desc_type_t *u = vl_api_desc_ref (df, f);
      const vl_api_desc_field_t *tag = &vl_api_desc_fields (df, t)[f->related];
      u64 v = desc_read_uint (base + tag->offset, vl_api_desc_ref (df, tag)->base);

      for (u32 i = 0; i < u->n_fields; i++)
	{
	  const vl_api_desc_field_t *arm = &vl_api_desc_fields (df, u)[i];

	  if ((arm->flags & VL_API_DF_CASE) && arm->case_value == v)
	    return desc_format_member (s, df, u, arm, p, string);
	}

      return format (s, "unknown-%s", tag->name);
    }

  if (desc_is_integer (f->kind))
    {
      u32 shift = 64 - 8 * desc_kind_size (f->kind);
      u64 v = desc_read_uint (p, f->kind);

      if (desc_is_signed (f->kind))
	return format (s, "%lld", (i64) (v << shift) >> shift);

      return format (s, "%llu", v);
    }

  return vl_api_desc_format_string (s, df, vl_api_desc_ref (df, f), p, string);
}

/* The parsers advance over what they take, and return 0 if it is a value */

static int
desc_parse_integer (u32 kind, u8 *p, const u8 **s, const u8 *end)
{
  u32 size = desc_kind_size (kind);
  int negative = desc_is_signed (kind) && *s < end && **s == '-';
  u64 v = 0, max = ~0ULL >> (64 - 8 * size);
  const u8 *c = *s + negative;

  if (desc_is_signed (kind))
    max = (max >> 1) + negative;

  if (c == end || *c < '0' || *c > '9')
    return -1;

  for (; c < end && *c >= '0' && *c <= '9'; c++)
    {
      u32 digit = *c - '0';

      if (v > (max - digit) / 10)
	return -1;

      v = v * 10 + digit;
    }

  if (negative)
    v = -v;

  memcpy (p, &v, size);
  *s = c;
  return 0;
}

/* if c can be a part of a value in one of the notations */
static int
desc_is_notation_char (const vl_api_desc_format_t *fmt, u8 c)
{
  for (u32 i = 0; i < ARRAY_LEN (fmt->notations) && fmt->notations[i]; i++)
    if (c && strchr (desc_notations[fmt->notations[i]].chars, c))
      return 1;

  return 0;
}

typedef struct
{
  const vl_api_desc_file_t *df;
  /* what is left of the string */
  const u8 *s, *end;
  vl_api_desc_string_t string;
} desc_parser_t;

static int desc_parse_member (desc_parser_t *dp, const vl_api_desc_type_t *t,
			      const vl_api_desc_field_t *f, u8 *base);

static int
desc_parse_type (desc_parser_t *dp, const vl_api_desc_type_t *t, u8 *p)
{
  const vl_api_desc_file_t *df = dp->df;
  const vl_api_desc_format_t *fmt;
  const vl_api_desc_type_t *d;

  if (!t->formats[dp->string])
    return -1;

  fmt = &df->formats[t->formats[dp->string] - 1];

  if (!fmt->n_parts)
    {
      u32 len = 0;

      while (dp->s + len < dp->end && desc_is_notation_char (fmt, dp->s[len]))
	len++;

      if (!len)
	return -1;

      for (u32 i = 0; i < ARRAY_LEN (fmt->notations) && fmt->notations[i]; i++)
	if (!desc_parse_notation (fmt->notations[i], p, t->size, dp->s, len))
	  {
	    dp->s += len;
	    return 0;
	  }

      return -1;
    }

  d = &df->types[fmt->type - 1];

  for (u32 i = 0; i < fmt->n_parts; i++)
    {
      const vl_api_desc_part_t *part = &df->parts[fmt->first_part + i];
      const vl_api_desc_field_t *f;

      if (part->literal)
	{
	  uword len = strlen (part->literal);

	  if (dp->end - dp->s < len || memcmp (dp->s, part->literal, len))
	    return -1;

	  dp->s += len;
	}

      if (!part->field)
	continue;

      f = &vl_api_desc_fields (df, d)[part->field - 1];

      if (desc_parse_member (dp, d, f, p))
	return -1;
    }

  return 0;
}

static int
desc_parse_member (desc_parser_t *dp, const vl_api_desc_type_t *t, const vl_api_desc_field_t *f,
		   u8 *base)
{
  const vl_api_desc_file_t *df = dp->df;
  u8 *p = base + f->offset;

  /* of the arms of a union, the one which takes the most */
  if (f->flags & VL_API_DF_TAGGED)
    {
      const vl_api_desc_type_t *u = vl_api_desc_ref (df, f);
      const vl_api_desc_field_t *tag = &vl_api_desc_fields (df, t)[f->related];
      const vl_api_desc_field_t *best = 0;
      desc_parser_t best_parser = *dp;
      u8 *value = 0, *best_value = 0;

      vec_validate (value, f->size - 1);

      for (u32 i = 0; i < u->n_fields; i++)
	{
	  const vl_api_desc_field_t *arm = &vl_api_desc_fields (df, u)[i];
	  desc_parser_t c = *dp;

	  if (!(arm->flags & VL_API_DF_CASE))
	    continue;

	  clib_memset (value, 0, vec_len (value));

	  if (!desc_parse_member (&c, u, arm, value) && c.s > best_parser.s)
	    {
	      best = arm;
	      best_parser = c;
	      vec_free (best_value);
	      best_value = vec_dup (value);
	    }
	}

      if (best)
	{
	  u64 v = best->case_value;

	  clib_memcpy (p, best_value, f->size);
	  memcpy (base + tag->offset, &v, desc_kind_size (vl_api_desc_ref (df, tag)->base));
	  *dp = best_parser;
	}

      vec_free (value);
      vec_free (best_value);
      return best ? 0 : -1;
    }

  if (desc_is_integer (f->kind))
    {
      if (desc_parse_integer (f->kind, p, &dp->s, dp->end) ||
	  !desc_in_range (f, desc_read_number (p, f->kind)))
	return -1;

      return 0;
    }

  if (!f->ref)
    return -1;

  return desc_parse_type (dp, vl_api_desc_ref (df, f), p);
}

int
vl_api_desc_parse_string (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t, u8 *p,
			  const u8 *str, u32 len, vl_api_desc_string_t string)
{
  desc_parser_t dp = {
    .df = df,
    .s = str,
    .end = str + len,
    .string = string,
  };

  if (desc_parse_type (&dp, t, p) || dp.s != dp.end)
    return -1;

  return 0;
}
