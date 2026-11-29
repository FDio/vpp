/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* What the code which interprets the API descriptors shares. */

#ifndef included_vlibapi_api_desc_internal_h
#define included_vlibapi_api_desc_internal_h

#include <vlibapi/api_desc.h>

always_inline int
desc_is_noprint (const char *name)
{
  static const char *const desc_noprint[] = {
    "_vl_msg_id",
    "client_index",
    "context",
  };

  for (u32 i = 0; i < ARRAY_LEN (desc_noprint); i++)
    if (!strcmp (name, desc_noprint[i]))
      return 1;

  return 0;
}

always_inline u32
desc_kind_size (u32 kind)
{
  switch (kind)
    {
    case VL_API_DK_U8:
    case VL_API_DK_I8:
    case VL_API_DK_BOOL:
      return 1;
    case VL_API_DK_U16:
    case VL_API_DK_I16:
      return 2;
    case VL_API_DK_U32:
    case VL_API_DK_I32:
      return 4;
    default:
      return 8;
    }
}

/* unsigned value of an integer, host endian */
always_inline u64
desc_read_uint (const u8 *p, u32 kind)
{
  u64 v = 0;

  memcpy (&v, p, desc_kind_size (kind));
  return v;
}

always_inline f64
desc_read_number (const u8 *p, u32 kind)
{
  switch (kind)
    {
    case VL_API_DK_U8:
      return *p;
    case VL_API_DK_I8:
      return (i8) *p;
    case VL_API_DK_U16:
      return desc_read_uint (p, kind);
    case VL_API_DK_I16:
      return (i16) desc_read_uint (p, kind);
    case VL_API_DK_U32:
      return desc_read_uint (p, kind);
    case VL_API_DK_I32:
      return (i32) desc_read_uint (p, kind);
    case VL_API_DK_U64:
      return desc_read_uint (p, kind);
    case VL_API_DK_I64:
      return (i64) desc_read_uint (p, kind);
    case VL_API_DK_F64:
      {
	f64 d;

	memcpy (&d, p, sizeof (d));
	return d;
      }
    }
  return 0;
}

/* if a value is within the options "min" and "max" of an integer field */
always_inline int
desc_in_range (const vl_api_desc_field_t *f, f64 d)
{
  u64 min, max;

  if (!f->range)
    return 1;

  vl_api_desc_field_limits (f, &min, &max);

  if (f->kind & 1)
    return d >= (f64) (i64) min && d <= (f64) (i64) max;

  return d >= (f64) min && d <= (f64) max;
}

/* value of a length field of the type */
always_inline u32
desc_length_of (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		const vl_api_desc_field_t *f, const u8 *base)
{
  const vl_api_desc_field_t *lf = &vl_api_desc_fields (df, t)[f->related];

  return desc_read_uint (base + lf->offset, lf->kind);
}

/* The notation with the name, VL_API_DN_NONE if there is none which fits a byte
 * array of the size */
vl_api_desc_notation_t vl_api_desc_find_notation (const char *name, u32 len, u32 size);

/* the string of a value of a type which has the format, see t->formats */
u8 *vl_api_desc_format_string (u8 *s, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
			       const u8 *p, vl_api_desc_string_t string);

/* text of an alias, as the generated format function of the alias does it */
u8 *vl_api_desc_format_alias (u8 *s, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
			      const u8 *p, vl_api_desc_string_t string);

#endif /* included_vlibapi_api_desc_internal_h */
