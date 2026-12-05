/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2001, 2002, 2003 Eliot Dresselhaus
 */

#include <vppinfra/format.h>
#include <ctype.h>

/* Format vectors. */
u8 *
format_vec32 (u8 * s, va_list * va)
{
  u32 *v = va_arg (*va, u32 *);
  char *fmt = va_arg (*va, char *);
  uword i;
  for (i = 0; i < vec_len (v); i++)
    {
      if (i > 0)
	s = format (s, ", ");
      s = format (s, fmt, v[i]);
    }
  return s;
}

u8 *
format_vec_uword (u8 * s, va_list * va)
{
  uword *v = va_arg (*va, uword *);
  char *fmt = va_arg (*va, char *);
  uword i;
  for (i = 0; i < vec_len (v); i++)
    {
      if (i > 0)
	s = format (s, ", ");
      s = format (s, fmt, v[i]);
    }
  return s;
}

/* Ascii buffer and length. */
u8 *
format_ascii_bytes (u8 * s, va_list * va)
{
  u8 *v = va_arg (*va, u8 *);
  uword n_bytes = va_arg (*va, uword);
  vec_add (s, v, n_bytes);
  return s;
}

/* Format hex dump. */
u8 *
format_hex_bytes (u8 * s, va_list * va)
{
  u8 *bytes = va_arg (*va, u8 *);
  int n_bytes = va_arg (*va, int);
  uword i;

  /* Print short or long form depending on byte count. */
  uword short_form = n_bytes <= 32;
  u32 indent = format_get_indent (s);

  if (n_bytes == 0)
    return s;

  for (i = 0; i < n_bytes; i++)
    {
      if (!short_form && (i % 32) == 0)
	s = format (s, "%08wx: ", i);

      s = format (s, "%02x", bytes[i]);

      if (!short_form && ((i + 1) % 32) == 0 && (i + 1) < n_bytes)
	s = format (s, "\n%U", format_white_space, indent);
    }

  return s;
}

u8 *
format_hex_bytes_no_wrap (u8 * s, va_list * va)
{
  u8 *bytes = va_arg (*va, u8 *);
  int n_bytes = va_arg (*va, int);
  uword i;

  if (n_bytes == 0)
    return s;

  for (i = 0; i < n_bytes; i++)
    s = format (s, "%02x", bytes[i]);

  return s;
}

/* Add variable number of spaces. */
u8 *
format_white_space (u8 * s, va_list * va)
{
  u32 n = va_arg (*va, u32);
  while (n-- > 0)
    vec_add1 (s, ' ');
  return s;
}

u8 *
format_duration (u8 *s, va_list *args)
{
  f64 t = va_arg (*args, f64);
  s = format (s, "");

  const f64 seconds_per_minute = 60;
  const f64 seconds_per_hour = 60 * seconds_per_minute;
  const f64 seconds_per_day = 24 * seconds_per_hour;
  uword days, hours, minutes, secs, msecs, usecs;

  days = t / seconds_per_day;
  t -= days * seconds_per_day;

  hours = t / seconds_per_hour;
  t -= hours * seconds_per_hour;

  minutes = t / seconds_per_minute;
  t -= minutes * seconds_per_minute;

  secs = t;
  t -= secs;

  msecs = 1e3 * t;

  usecs = 1e6 * t;
  usecs = usecs % 1000;

  if (t == 0.)
    s = format (s, "0");
  if (days)
    s = format (s, "%wddays ", days);
  if (hours)
    s = format (s, "%wdh ", hours);
  if (minutes)
    s = format (s, "%wdmin ", minutes);
  if (secs)
    s = format (s, "%wds ", secs);
  if (msecs)
    s = format (s, "%wdms ", msecs);
  if (usecs)
    s = format (s, "%wdus", usecs);

  return (s);
}

u8 *
format_time_interval (u8 * s, va_list * args)
{
  u8 *fmt = va_arg (*args, u8 *);
  f64 t = va_arg (*args, f64);
  u8 *f;

  const f64 seconds_per_minute = 60;
  const f64 seconds_per_hour = 60 * seconds_per_minute;
  const f64 seconds_per_day = 24 * seconds_per_hour;
  uword days, hours, minutes, secs, msecs, usecs;

  days = t / seconds_per_day;
  t -= days * seconds_per_day;

  hours = t / seconds_per_hour;
  t -= hours * seconds_per_hour;

  minutes = t / seconds_per_minute;
  t -= minutes * seconds_per_minute;

  secs = t;
  t -= secs;

  msecs = 1e3 * t;
  usecs = 1e6 * t;

  for (f = fmt; *f; f++)
    {
      uword what, c;
      char *what_fmt = "%d";

      switch (c = *f)
	{
	default:
	  vec_add1 (s, c);
	  continue;

	case 'd':
	  what = days;
	  what_fmt = "%d";
	  break;
	case 'h':
	  what = hours;
	  what_fmt = "%02d";
	  break;
	case 'm':
	  what = minutes;
	  what_fmt = "%02d";
	  break;
	case 's':
	  what = secs;
	  what_fmt = "%02d";
	  break;
	case 'f':
	  what = msecs;
	  what_fmt = "%03d";
	  break;
	case 'u':
	  what = usecs;
	  what_fmt = "%06d";
	  break;
	}

      s = format (s, what_fmt, what);
    }

  return s;
}

/* Format base 10 e.g. 100, 100K, 100M, 100G */
__clib_export u8 *
format_base10 (u8 *s, va_list *va)
{
  u64 size = va_arg (*va, u64);

  if (size < 1000)
    s = format (s, "%llu", size);
  else if (size < 1000000)
    s = format (s, "%.2fK", (f64) size / 1000.);
  else if (size < 1000000000)
    s = format (s, "%.2fM", (f64) size / 1000000.);
  else
    s = format (s, "%.2fG", (f64) size / 1000000000.);

  return s;
}

/* Unparse memory size e.g. 100, 100k, 100m, 100g. */
__clib_export u8 *
format_memory_size (u8 * s, va_list * va)
{
  uword size = va_arg (*va, uword);
  uword l, u, log_u;

  l = size > 0 ? min_log2 (size) : 0;
  if (l < 10)
    log_u = 0;
  else if (l < 20)
    log_u = 10;
  else if (l < 30)
    log_u = 20;
  else
    log_u = 30;

  u = (uword) 1 << log_u;
  if (size & (u - 1))
    s = format (s, "%.2f", (f64) size / (f64) u);
  else
    s = format (s, "%wd", size >> log_u);

  if (log_u != 0)
    s = format (s, "%c", " kmg"[log_u / 10]);

  return s;
}

/* Parse memory size e.g. 100, 100k, 100m, 100g. */
__clib_export uword
unformat_memory_size (unformat_input_t * input, va_list * va)
{
  uword amount, shift, c;
  uword *result = va_arg (*va, uword *);

  if (!unformat (input, "%wu%_", &amount))
    return 0;

  c = unformat_get_input (input);
  switch (c)
    {
    case 'k':
    case 'K':
      shift = 10;
      break;
    case 'm':
    case 'M':
      shift = 20;
      break;
    case 'g':
    case 'G':
      shift = 30;
      break;
    default:
      shift = 0;
      unformat_put_input (input);
      break;
    }

  if (amount > (~(uword) 0 >> shift))
    return 0;

  *result = amount << shift;
  return 1;
}

/* Unformat unsigned base 10 e.g 100M, 20G. */
__clib_export uword
unformat_base10 (unformat_input_t *input, va_list *va)
{
  u64 amount, multiplier = 1llu, c;
  u64 *result = va_arg (*va, u64 *);

  if (!unformat (input, "%llu%_", &amount))
    return 0;

  c = unformat_get_input (input);
  switch (c)
    {
    case 'k':
    case 'K':
      multiplier = 1000ull;
      break;
    case 'm':
    case 'M':
      multiplier = 1000ull * 1000ull;
      break;
    case 'g':
    case 'G':
      multiplier = 1000ull * 1000ull * 1000ull;
      break;
    case 't':
    case 'T':
      multiplier = 1000ull * 1000ull * 1000ull * 1000ull;
      break;
    default:
      multiplier = 1;
      unformat_put_input (input);
      break;
    }

  *result = amount * multiplier;
  return 1;
}

/* Unparse memory page size e.g. 4K, 2M */
__clib_export u8 *
format_log2_page_size (u8 * s, va_list * va)
{
  clib_mem_page_sz_t log2_page_sz = va_arg (*va, clib_mem_page_sz_t);

  if (log2_page_sz == CLIB_MEM_PAGE_SZ_UNKNOWN)
    return format (s, "unknown");

  if (log2_page_sz == CLIB_MEM_PAGE_SZ_DEFAULT)
    return format (s, "default");

  if (log2_page_sz == CLIB_MEM_PAGE_SZ_DEFAULT_HUGE)
    return format (s, "default-hugepage");

  if (log2_page_sz >= 30)
    return format (s, "%uG", 1 << (log2_page_sz - 30));

  if (log2_page_sz >= 20)
    return format (s, "%uM", 1 << (log2_page_sz - 20));

  if (log2_page_sz >= 10)
    return format (s, "%uK", 1 << (log2_page_sz - 10));

  return format (s, "%u", 1 << log2_page_sz);
}

/* Parse memory page size e.g. 4K, 2M */
__clib_export uword
unformat_log2_page_size (unformat_input_t * input, va_list * va)
{
  uword amount;
  clib_mem_page_sz_t *result = va_arg (*va, clib_mem_page_sz_t *);

  if (unformat (input, "default-hugepage"))
    *result = CLIB_MEM_PAGE_SZ_DEFAULT_HUGE;
  else if (unformat (input, "default"))
    *result = CLIB_MEM_PAGE_SZ_DEFAULT;
  else if (unformat (input, "%wdk", &amount))
    *result = min_log2 (amount) + 10;
  else if (unformat (input, "%wdK", &amount))
    *result = min_log2 (amount) + 10;
  else if (unformat (input, "%wdm", &amount))
    *result = min_log2 (amount) + 20;
  else if (unformat (input, "%wdM", &amount))
    *result = min_log2 (amount) + 20;
  else if (unformat (input, "%wdg", &amount))
    *result = min_log2 (amount) + 30;
  else if (unformat (input, "%wdG", &amount))
    *result = min_log2 (amount) + 30;
  else
    return 0;
  return 1;
}

/* Format c identifier: e.g. a_name -> "a name".
   Works for both vector names and null terminated c strings. */
__clib_export u8 *
format_c_identifier (u8 * s, va_list * va)
{
  u8 *id = va_arg (*va, u8 *);
  uword i, l;

  l = ~0;

  if (id)
    for (i = 0; i < l && id[i] != 0; i++)
      {
	u8 c = id[i];

	if (c == '_')
	  c = ' ';
	vec_add1 (s, c);
      }

  return s;
}

__clib_export u8 *
format_hexdump (u8 * s, va_list * args)
{
  u8 *data = va_arg (*args, u8 *);
  u32 len = va_arg (*args, u32);
  int i, index = 0;
  const int line_len = 16;
  u8 *line_hex = 0;
  u8 *line_str = 0;
  u32 indent = format_get_indent (s);

  if (!len)
    return s;

  for (i = 0; i < len; i++)
    {
      line_hex = format (line_hex, "%02x ", data[i]);
      line_str = format (line_str, "%c", isprint (data[i]) ? data[i] : '.');
      if (!((i + 1) % line_len))
	{
	  s = format (s, "%U%05x: %v[%v]",
		      format_white_space, index ? indent : 0,
		      index, line_hex, line_str);
	  if (i < len - 1)
	    s = format (s, "\n");
	  index = i + 1;
	  vec_reset_length (line_hex);
	  vec_reset_length (line_str);
	}
    }

  while (i++ % line_len)
    line_hex = format (line_hex, "   ");

  if (vec_len (line_hex))
    s = format (s, "%U%05x: %v[%v]",
		format_white_space, index ? indent : 0,
		index, line_hex, line_str);

  vec_free (line_hex);
  vec_free (line_str);

  return s;
}

__clib_export u8 *
format_hexdump_u16 (u8 *s, va_list *args)
{
  u16 *data = va_arg (*args, u16 *);
  u32 len = va_arg (*args, u32);
  u32 indent = format_get_indent (s);

  if (!len)
    return s;

  for (int i = 0; i < len; i++)
    {
      if (i % 8 == 0)
	{
	  s = format (s, "%s%U%05x: ", i ? "\n" : "", format_white_space,
		      i ? indent : 0, i * 2);
	}
      s = format (s, " %04x", data[i]);
    }
  return s;
}

__clib_export u8 *
format_hexdump_u32 (u8 *s, va_list *args)
{
  u32 *data = va_arg (*args, u32 *);
  u32 len = va_arg (*args, u32);
  u32 indent = format_get_indent (s);

  if (!len)
    return s;

  for (int i = 0; i < len; i++)
    {
      if (i % 4 == 0)
	{
	  s = format (s, "%s%U%05x: ", i ? "\n" : "", format_white_space,
		      i ? indent : 0, i * 4);
	}
      s = format (s, " %08x", data[i]);
    }
  return s;
}

__clib_export u8 *
format_hexdump_u64 (u8 *s, va_list *args)
{
  u64 *data = va_arg (*args, u64 *);
  u32 len = va_arg (*args, u32);
  u32 indent = format_get_indent (s);

  if (!len)
    return s;

  for (int i = 0; i < len; i++)
    {
      if (i % 2 == 0)
	{
	  s = format (s, "%s%U%05x: ", i ? "\n" : "", format_white_space,
		      i ? indent : 0, i * 8);
	}
      s = format (s, " %016lx", data[i]);
    }
  return s;
}

__clib_export u8 *
format_uword_bitmap (u8 *s, va_list *args)
{
  uword *bitmap = va_arg (*args, uword *);
  int n_uword = va_arg (*args, int);
  u32 indent = format_get_indent (s);

  s = format (s, "%6s", "");

  for (int i = uword_bits - 4; i >= 0; i -= 4)
    s = format (s, "%5d", i);

  vec_add1 (s, '\n');

  for (int j = n_uword - 1; j >= 0; j--)
    {
      s = format (s, "%U0x%04x ", format_white_space, indent,
		  j * uword_bits / 8);
      for (int i = uword_bits - 1; i >= 0; i--)
	{
	  vec_add1 (s, (1ULL << i) & bitmap[j] ? '1' : '.');
	  if (i % 4 == 0)
	    vec_add1 (s, ' ');
	}
      s = format (s, uword_bits == 64 ? "0x%016lx" : "0x%08lx", bitmap[j]);
      if (j)
	vec_add1 (s, '\n');
    }

  return s;
}

/*
 * format_hexdump_trunc()
 *  - Pack the head and tail of a packet in a buffer.
 *  - Head starts at buffer[0] and goes to buffer[lenH - 1]
 *  - Tail starts at buffer[lenH] and goes to buffer [lenH + lenT - 1]
 *  - total data length = lenH + lenT
 *  - Also pass the original packet length so that the left-column
 *    index values printed for the tail block will be correct
 *
 *  Parameters:
 *    u8* buffer_start = &buffer[0]
 *    u32 total_display_length = lenH + lenT
 *    u32 total_packet_length = original length
 *    u32 tail_display_length = lenT
 *
 * Example:
 *
 *    u8 pktbuf[2048];
 *    u32 len_packet = 1538;
 *    u32 len_head = 32;
 *    u32 len_tail = 32;
 *
 *    struct trace_foo {
 *      u8 tracebuf[256];
 *      u32 len_head;
 *      u32 len_tail;
 *      u32 len_packet;
 *    } t;
 *
 *    ASSERT(len_head + len_tail <= sizeof(t.tracebuf));
 *    memcpy(t.tracebuf, pktbuf, len_head);
 *    memcpy(t.tracebuf + len_head, pktbuf + len_packet - len_tail, len_tail);
 *    t.len_head = len_head;
 *    t.len_tail = len_tail;
 *    t.len_packet = len_packet;
 *
 *    ...
 *
 *     s = format(s, "%U", format_hexdump_trunc, t.tracebuf,
 *         t.len_head + t.len_tail, len_packet, t.len_tail);
 *
 *   00000: 02 42 0d 0c 0c 0c 02 41 0b 0c 0c 0c 88 e5 4c 00 [.B.....A......L.]
 *   00010: 00 00 00 01 68 85 c3 ae cf e6 51 24 16 4b e4 e5 [....h.....Q$.K..]
 *    ...
 *   005e0:       c6 93 54 76 2c c6 59 97 00 0f e1 a5 e7 93 [  ..Tv,.Y.......]
 *   005f0: fe 8a f5 b7 59 44 38 e3 f4 e2 17 77 b5 be 72 32 [....YD8....w..r2]
 *   00600: 5a a6                                           [Z.]
 */
__clib_export u8 *
format_hexdump_trunc (u8 *s, va_list *args)
{
  u8 *data = va_arg (*args, u8 *);
  u32 total_display_length = va_arg (*args, u32);
  u32 total_packet_length = va_arg (*args, u32);
  u32 tail_display_length = va_arg (*args, u32);
  u32 len = total_display_length;
  u32 i, j, index = 0;
  const u32 line_len = 16;
  u8 *line_hex = 0;
  u8 *line_str = 0;
  u32 indent = format_get_indent (s);

  if (!len)
    return s;

  ASSERT (total_packet_length >= len);
  ASSERT (len > tail_display_length);

  /* Dump first part sans the last N bytes */
  if (tail_display_length)
    len -= tail_display_length;
  i = 0;
again:
  for (; i < len; i++)
    {
      line_hex = format (line_hex, "%02x ", *data);
      line_str = format (line_str, "%c", isprint (*data) ? *data : '.');
      data++;
      if (!((i + 1) % line_len))
	{
	  s = format (s, "%U%05x: %v[%v]\n", format_white_space, index ? indent : 0, index,
		      line_hex, line_str);
	  index = i + 1;
	  vec_reset_length (line_hex);
	  vec_reset_length (line_str);
	}
    }

  j = i;
  while (j++ % line_len)
    line_hex = format (line_hex, "   ");

  if (vec_len (line_hex))
    s = format (s, "%U%05x: %v[%v]\n", format_white_space, index ? indent : 0, index, line_hex,
		line_str);

  vec_free (line_hex);
  vec_free (line_str);

  if (i < total_packet_length)
    {
      s = format (s, "%U ...\n", format_white_space, indent);
      len = total_packet_length;
      i = len - tail_display_length;
      j = i & ~(16 - 1);
      index = j;
      for (; j < i; j++)
	{
	  line_hex = format (line_hex, "   ");
	  line_str = format (line_str, "%c", ' ');
	}

      goto again;
    }
  return s;
}
