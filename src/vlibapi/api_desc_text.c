/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020-2026 Cisco and/or its affiliates.
 * Copyright (c) 2026 Damjan Marion
 */

/* The values of the types which are written as a string in the API trace or in
 * JSON, because their .api file gives them the option "text" or "json". The
 * descriptors have the options resolved to the formats of the file: the
 * notations of a byte array, a value is written in the first and read in any of
 * them, or the parts of the template of a typedef. vppapigen checks that the
 * values can be parsed. */

#include <stdio.h>
#include <stdlib.h>

#include <vlibapi/api_common.h>
#include <vlibapi/api_desc.h>
#include <vlibapi/api_desc_internal.h>

#define DESC_HEX_DIGITS "0123456789abcdefABCDEF"
#define N_IP6_QUADS	8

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

/* Parse an IP6 address. */
static uword
desc_unformat_ip6 (unformat_input_t *input, va_list *args)
{
  u16u *result = va_arg (*args, u16u *);
  u16 hex_quads[N_IP6_QUADS];
  uword hex_quad, n_hex_quads, hex_digit, n_hex_digits;
  uword c, n_colon, double_colon_index;

  n_hex_quads = hex_quad = n_hex_digits = n_colon = 0;
  double_colon_index = ARRAY_LEN (hex_quads);
  while ((c = unformat_get_input (input)) != UNFORMAT_END_OF_INPUT)
    {
      hex_digit = 16;
      if (c >= '0' && c <= '9')
	hex_digit = c - '0';
      else if (c >= 'a' && c <= 'f')
	hex_digit = c + 10 - 'a';
      else if (c >= 'A' && c <= 'F')
	hex_digit = c + 10 - 'A';
      else if (c == ':' && n_colon < 2)
	n_colon++;
      else
	{
	  unformat_put_input (input);
	  break;
	}

      /* Too many hex quads. */
      if (n_hex_quads >= ARRAY_LEN (hex_quads))
	return 0;

      if (hex_digit < 16)
	{
	  hex_quad = (hex_quad << 4) | hex_digit;

	  /* Hex quad must fit in 16 bits. */
	  if (n_hex_digits >= 4)
	    return 0;

	  n_colon = 0;
	  n_hex_digits++;
	}

      /* Save position of :: */
      if (n_colon == 2)
	{
	  /* More than one :: ? */
	  if (double_colon_index < ARRAY_LEN (hex_quads))
	    return 0;
	  double_colon_index = n_hex_quads;
	}

      if (n_colon > 0 && n_hex_digits > 0)
	{
	  hex_quads[n_hex_quads++] = hex_quad;
	  hex_quad = 0;
	  n_hex_digits = 0;
	}
    }

  if (n_hex_digits > 0)
    hex_quads[n_hex_quads++] = hex_quad;

  {
    word i;

    /* Expand :: to appropriate number of zero hex quads. */
    if (double_colon_index < ARRAY_LEN (hex_quads))
      {
	word n_zero = ARRAY_LEN (hex_quads) - n_hex_quads;

	for (i = n_hex_quads - 1; i >= (signed) double_colon_index; i--)
	  hex_quads[n_zero + i] = hex_quads[i];

	for (i = 0; i < n_zero; i++)
	  {
	    ASSERT ((double_colon_index + i) < ARRAY_LEN (hex_quads));
	    hex_quads[double_colon_index + i] = 0;
	  }

	n_hex_quads = ARRAY_LEN (hex_quads);
      }

    /* Too few hex quads given. */
    if (n_hex_quads < ARRAY_LEN (hex_quads))
      return 0;

    for (i = 0; i < ARRAY_LEN (hex_quads); i++)
      result[i] = clib_host_to_net_u16 (hex_quads[i]);

    return 1;
  }
}

static u8 *
desc_format_ip6 (u8 *s, va_list *args)
{
  u16u *a = va_arg (*args, u16u *);
  u32 max_zero_run = 0, this_zero_run = 0;
  int max_zero_run_index = -1, this_zero_run_index = 0;
  int in_zero_run = 0, i;
  int last_double_colon = 0;

  /* Ugh, this is a pain. Scan forward looking for runs of 0's */
  for (i = 0; i < N_IP6_QUADS; i++)
    {
      if (a[i] == 0)
	{
	  if (in_zero_run)
	    this_zero_run++;
	  else
	    {
	      in_zero_run = 1;
	      this_zero_run = 1;
	      this_zero_run_index = i;
	    }
	}
      else
	{
	  if (in_zero_run)
	    {
	      /* offer to compress the biggest run of > 1 zero */
	      if (this_zero_run > max_zero_run && this_zero_run > 1)
		{
		  max_zero_run_index = this_zero_run_index;
		  max_zero_run = this_zero_run;
		}
	    }
	  in_zero_run = 0;
	  this_zero_run = 0;
	}
    }

  if (in_zero_run)
    {
      if (this_zero_run > max_zero_run && this_zero_run > 1)
	{
	  max_zero_run_index = this_zero_run_index;
	  max_zero_run = this_zero_run;
	}
    }

  for (i = 0; i < N_IP6_QUADS; i++)
    {
      if (i == max_zero_run_index)
	{
	  s = format (s, "::");
	  i += max_zero_run - 1;
	  last_double_colon = 1;
	}
      else
	{
	  s = format (s, "%s%x", (last_double_colon || i == 0) ? "" : ":",
		      clib_net_to_host_u16 (a[i]));
	  last_double_colon = 0;
	}
    }

  return s;
}

static u8 *
desc_format_notation (u8 *s, u32 n, const u8 *p, u32 size)
{
  u32 group = desc_notations[n].group;

  if (!group)
    return format (s, "%U", desc_format_ip6, p);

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
      ok = unformat (&input, "%U", desc_unformat_ip6, (u16u *) p) &&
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

/* the characters of a time of a week, vppapigen.py has the same */
#define DESC_WEEKTIME_CHARS "0123456789abcdefghijklmnopqrstuvwxyz:/."

static const char *const desc_days[] = {
  "sun", "mon", "tue", "wed", "thu", "fri", "sat",
};

/* one or two digits of a number smaller than limit, returns -1 if there is none */
static int
desc_parse_time_part (const u8 **s, const u8 *end, u32 limit)
{
  u32 v = 0, n;

  for (n = 0; n < 2 && *s < end && desc_digit (**s) < 10; n++, (*s)++)
    v = v * 10 + desc_digit (**s);

  return n && v < limit ? v : -1;
}

/* A time of a week is the seconds since Sunday 00:00, written as
 * day/hour:minute[:second[.fraction]]. A value which can't be written so, such
 * as one which is not within a week, is "0x" and the 16 hex digits of the f64.
 * Returns 0 if all of the string is a time. */
static int
desc_parse_weektime (const u8 *s, u32 len, f64 *t)
{
  const u8 *end = s + len;
  int day, hour, minute;
  f64 second = 0;

  if (len == 18 && s[0] == '0' && s[1] == 'x')
    {
      u64 v = 0;

      for (u32 i = 2; i < len; i++)
	{
	  if (desc_digit (s[i]) >= 16)
	    return -1;

	  v = v << 4 | desc_digit (s[i]);
	}

      memcpy (t, &v, sizeof (v));
      return 0;
    }

  if (len < 4 || s[3] != '/')
    return -1;

  for (day = ARRAY_LEN (desc_days) - 1; day >= 0 && memcmp (s, desc_days[day], 3); day--)
    ;

  s += 4;
  hour = desc_parse_time_part (&s, end, 24);

  if (day < 0 || hour < 0 || s == end || *s++ != ':')
    return -1;

  minute = desc_parse_time_part (&s, end, 60);

  if (minute < 0)
    return -1;

  if (s < end)
    {
      char buf[32] = {};
      char *last;

      if (*s++ != ':' || s == end || end - s >= sizeof (buf) || desc_digit (*s) >= 10)
	return -1;

      /* only digits and "." can be in it, strtod () takes more than that */
      for (u32 i = 0; i < end - s; i++)
	{
	  if (desc_digit (s[i]) >= 10 && s[i] != '.')
	    return -1;

	  buf[i] = s[i];
	}

      second = strtod (buf, &last);

      if (*last || second >= 60)
	return -1;
    }

  *t = day * 86400 + hour * 3600 + minute * 60 + second;
  return 0;
}

static u8 *
desc_format_weektime (u8 *s, f64 t)
{
  u64 bits;

  if (t >= 0 && t < 7 * 86400)
    {
      u32 n = t;
      f64 second = t - (n - n % 60);
      u8 *v = format (0, "%s/%02u:%02u", desc_days[n / 86400], n / 3600 % 24, n / 60 % 60);
      u32 len = vec_len (v);

      /* the seconds with the fewest decimals which give the same value */
      for (int decimals = 0; decimals <= 17; decimals++)
	{
	  f64 parsed;

	  vec_set_len (v, len);

	  if (second)
	    {
	      char buf[32];

	      snprintf (buf, sizeof (buf), "%0*.*f", decimals ? decimals + 3 : 2, decimals, second);
	      v = format (v, ":%s", buf);
	    }

	  if (!desc_parse_weektime (v, vec_len (v), &parsed) && !memcmp (&parsed, &t, sizeof (t)))
	    {
	      vec_append (s, v);
	      vec_free (v);
	      return s;
	    }
	}

      vec_free (v);
    }

  memcpy (&bits, &t, sizeof (bits));
  return format (s, "0x%016llx", bits);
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

      if (part->check == VL_API_DC_WEEKTIME)
	{
	  f64 t;

	  memcpy (&t, p + vl_api_desc_fields (df, d)[part->field - 1].offset, sizeof (t));
	  s = desc_format_weektime (s, t);
	}
      else if (part->field)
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

      if (part->check == VL_API_DC_WEEKTIME)
	{
	  u32 len = 0;
	  f64 t;

	  while (dp->s + len < dp->end && dp->s[len] && strchr (DESC_WEEKTIME_CHARS, dp->s[len]))
	    len++;

	  if (desc_parse_weektime (dp->s, len, &t))
	    return -1;

	  memcpy (p + f->offset, &t, sizeof (t));
	  dp->s += len;
	  continue;
	}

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
