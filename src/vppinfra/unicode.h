/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/vec.h>

always_inline u32
clib_unicode_get_utf8_char (u8 *s, u32 *codepoint)
{
  u32 c0 = s[0], c1, c2, c3;

  if (c0 < 0x80)
    {
      *codepoint = c0;
      return 1;
    }

  c1 = s[1];
  if (c0 >= 0xc2 && c0 <= 0xdf)
    {
      if ((c1 & 0xc0) != 0x80)
	goto invalid;

      *codepoint = ((c0 & 0x1f) << 6) | (c1 & 0x3f);
      return 2;
    }

  c2 = s[2];
  if (c0 >= 0xe0 && c0 <= 0xef)
    {
      if ((c1 & 0xc0) != 0x80 || (c2 & 0xc0) != 0x80)
	goto invalid;

      if ((c0 == 0xe0 && c1 < 0xa0) || (c0 == 0xed && c1 >= 0xa0))
	goto invalid;

      *codepoint = ((c0 & 0x0f) << 12) | ((c1 & 0x3f) << 6) | (c2 & 0x3f);
      return 3;
    }

  c3 = s[3];
  if (c0 >= 0xf0 && c0 <= 0xf4)
    {

      if ((c1 & 0xc0) != 0x80 || (c2 & 0xc0) != 0x80 || (c3 & 0xc0) != 0x80)
	goto invalid;

      if ((c0 == 0xf0 && c1 < 0x90) || (c0 == 0xf4 && c1 >= 0x90))
	goto invalid;

      *codepoint = ((c0 & 0x07) << 18) | ((c1 & 0x3f) << 12) | ((c2 & 0x3f) << 6) | (c3 & 0x3f);
      return 4;
    }

invalid:
  *codepoint = c0;
  return 1;
}

/* Returns the length of the UTF-8 character at s, of which n bytes can be
 * read, or 0 if it is not a valid UTF-8 encoded character. Unlike
 * clib_unicode_get_utf8_char () it never reads past s + n. */
always_inline u32
clib_unicode_decode_utf8 (u8 *s, uword n, u32 *codepoint)
{
  u32 c0 = n ? s[0] : 0, len;

  if (n == 0)
    return 0;

  if (c0 < 0x80)
    len = 1;
  else if (c0 >= 0xc2 && c0 <= 0xdf)
    len = 2;
  else if (c0 >= 0xe0 && c0 <= 0xef)
    len = 3;
  else if (c0 >= 0xf0 && c0 <= 0xf4)
    len = 4;
  else
    return 0;

  if (len > n || clib_unicode_get_utf8_char (s, codepoint) != len)
    return 0;
  return len;
}

/* appends the UTF-8 encoding of the codepoint to the vector s */
always_inline u8 *
clib_unicode_add_utf8 (u8 *s, u32 cp)
{
  u8 *p;

  if (cp < 0x80)
    {
      vec_add1 (s, cp);
      return s;
    }

  if (cp < 0x800)
    {
      vec_add2 (s, p, 2);
      p[0] = 0xc0 | (cp >> 6);
    }
  else if (cp < 0x10000)
    {
      vec_add2 (s, p, 3);
      p[0] = 0xe0 | (cp >> 12);
      p[1] = 0x80 | ((cp >> 6) & 0x3f);
    }
  else
    {
      vec_add2 (s, p, 4);
      p[0] = 0xf0 | (cp >> 18);
      p[1] = 0x80 | ((cp >> 12) & 0x3f);
      p[2] = 0x80 | ((cp >> 6) & 0x3f);
    }

  vec_end (s)[-1] = 0x80 | (cp & 0x3f);
  return s;
}

__clib_export u8 clib_unicode_get_visible_len (u32 cp);
