/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2001, 2002, 2003 Eliot Dresselhaus
 */

#ifndef included_format_h
#define included_format_h

#include <stdarg.h>

#include <vppinfra/clib.h>	/* for CLIB_UNIX, etc. */
#include <vppinfra/vec.h>
#include <vppinfra/error.h>	/* for ASSERT */
#include <vppinfra/string.h>

typedef u8 *(format_function_t) (u8 * s, va_list * args);

__clib_vec_resized __clib_borrows u8 *va_format (u8 *s, const char *format, va_list *args);
__clib_vec_resized __clib_borrows __clib_format_fn (2) u8 *format (u8 *s, const char *format, ...);
u32 format_get_visible_length (u8 *s);
u8 *format_word_wrap (u8 *s, u32 max_width);
u8 *format_word_wrap_last_line (u8 *s, u32 max_width);
u8 *format_word_wrap_with_indent (u8 *s, u32 max_width, u32 extra_indent);
u8 *format_word_wrap_last_line_with_indent (u8 *s, u32 max_width, u32 extra_indent);

#ifdef CLIB_UNIX

#include <stdio.h>

#else /* ! CLIB_UNIX */

/* We're not Unix and have not stdio.h */
#define FILE void
#define stdin ((FILE *) 0)
#define stdout ((FILE *) 1)
#define stderr ((FILE *) 2)

#endif

word va_fformat (FILE * f, char *fmt, va_list * va);
__clib_borrows __clib_format_fn (2) word fformat (FILE *f, char *fmt, ...);
word fdformat (int fd, char *fmt, ...) __clib_format_fn (2);

__clib_borrows always_inline u32
format_get_indent (u8 *s)
{
  u32 indent = 0;
  u8 *nl;

  if (!s)
    return indent;

  nl = vec_end (s) - 1;
  while (nl >= s)
    {
      if (*nl-- == '\n')
	break;
      indent++;
    }
  return indent;
}

always_inline u8 *
format_newline (u8 *s, u32 indent)
{
  vec_add1 (s, '\n');
  while (indent-- > 0)
    vec_add1 (s, ' ');
  return s;
}

#define _(f, t) __clib_export u8 *f (u8 *s, va_list *va) __clib_va_args (t)

/* Standard user-defined formats. */
_ (format_vec32, "u32 *, char *");
_ (format_vec_uword, "uword *, char *");
_ (format_ascii_bytes, "u8 *, uword");
_ (format_hex_bytes, "u8 *, int");
_ (format_hex_bytes_no_wrap, "u8 *, int");
_ (format_white_space, "u32");
_ (format_time_interval, "u8 *, f64");
_ (format_duration, "f64");

#ifdef CLIB_UNIX
/* Unix specific formats. */
_ (format_address_family, "uword");
_ (format_network_address, "int, u8 *");
_ (format_network_protocol, "uword, uword");
_ (format_network_port, "int, int");
_ (format_sockaddr, "void *");
_ (format_timeval, "char *, struct timeval *");
_ (format_time_float, "u8 *, f64");
_ (format_signal, "uword");
_ (format_ucontext_pc, "ucontext_t *");
_ (format_backtrace, "void **, int");
#endif

#undef _

/* Unformat. */

typedef struct _unformat_input_t
{
  /* Input buffer (vector). */
  u8 *buffer;

  /* Current index in input buffer. */
  uword index;

  /* Vector of buffer marks.  Used to delineate pieces of the buffer
     for error reporting and for parse recovery. */
  uword *buffer_marks;

  /* User's function to fill the buffer when its empty
     (and argument). */
    uword (*fill_buffer) (struct _unformat_input_t * i);

    /* User's function to be called on input_free */
    void (*free) (struct _unformat_input_t *i);

    /* Return values for fill buffer function which indicate whether not
       input has been exhausted. */
#define UNFORMAT_END_OF_INPUT ((uword) (~0))
#define UNFORMAT_MORE_INPUT   ((uword) 0)

    /* User controlled argument to fill buffer function. */
    void *fill_buffer_arg;
} unformat_input_t;

always_inline void
unformat_init (unformat_input_t * i,
	       uword (*fill_buffer) (unformat_input_t *),
	       void *fill_buffer_arg)
{
  clib_memset (i, 0, sizeof (i[0]));
  i->fill_buffer = fill_buffer;
  i->fill_buffer_arg = fill_buffer_arg;
}

always_inline void
unformat_free (unformat_input_t * i)
{
  if (i->free)
    i->free (i);
  vec_free (i->buffer);
  vec_free (i->buffer_marks);
  clib_memset (i, 0, sizeof (i[0]));
}

always_inline uword
unformat_check_input (unformat_input_t * i)
{
  /* Low level fill input function. */
  extern uword _unformat_fill_input (unformat_input_t * i);

  if (i->index >= vec_len (i->buffer) && i->index != UNFORMAT_END_OF_INPUT)
    _unformat_fill_input (i);

  return i->index;
}

/* Return true if input is exhausted */
always_inline uword
unformat_is_eof (unformat_input_t * input)
{
  return unformat_check_input (input) == UNFORMAT_END_OF_INPUT;
}

/* Return next element in input vector,
   possibly calling fill input to get more. */
always_inline uword
unformat_get_input (unformat_input_t * input)
{
  uword i = unformat_check_input (input);
  if (i < vec_len (input->buffer))
    {
      input->index = i + 1;
      i = input->buffer[i];
    }
  return i;
}

/* Back up input pointer by one. */
always_inline void
unformat_put_input (unformat_input_t * input)
{
  input->index -= 1;
}

always_inline uword
is_white_space (uword c)
{
  switch (c)
    {
    case ' ':
    case '\t':
    case '\n':
    case '\r':
      return 1;

    default:
      return 0;
    }
}

/* Peek current input character without advancing. */
always_inline uword
unformat_peek_input (unformat_input_t * input)
{
  uword c = unformat_get_input (input);
  if (c != UNFORMAT_END_OF_INPUT)
    unformat_put_input (input);
  return c;
}

/* Skip current input line. */
always_inline void
unformat_skip_line (unformat_input_t * i)
{
  uword c;

  while ((c = unformat_get_input (i)) != UNFORMAT_END_OF_INPUT && c != '\n')
    ;
}

uword unformat_skip_white_space (unformat_input_t * input);

/* Unformat function. */
typedef uword (unformat_function_t) (unformat_input_t * input,
				     va_list * args);

/* External functions. */

/* General unformatting function with programmable input stream. */
__clib_borrows __clib_unformat_fn (2) uword unformat (unformat_input_t *i, const char *fmt, ...);

/* Call user defined parse function.
   unformat_user (i, f, ...) is equivalent to unformat (i, "%U", f, ...) */
__clib_borrows uword unformat_user (unformat_input_t *input, unformat_function_t *func, ...);

/* Alternate version which allows for extensions. */
uword va_unformat (unformat_input_t * i, const char *fmt, va_list * args);

/* Setup for unformat of Unix style command line. */
void unformat_init_command_line (unformat_input_t * input, char *argv[]);

/* Setup for unformat of given string. */
void unformat_init_string (unformat_input_t *input, const char *string,
			   int string_len);

always_inline void
unformat_init_cstring (unformat_input_t *input, const char *string)
{
  unformat_init_string (input, string, strlen (string));
}

/* Setup for unformat of given vector string; vector will be freed by unformat_string. */
void unformat_init_vector (unformat_input_t * input, u8 * vector_string);

/* Unformat u8 */
unformat_function_t unformat_u8 __clib_va_args ("u8 *");

/* Unformat u16 */
unformat_function_t unformat_u16 __clib_va_args ("u16 *");

/* Format function for unformat input usable when an unformat error
   has occurred. */
u8 *format_unformat_error (u8 *s, va_list *va) __clib_va_args ("unformat_input_t *");

#define unformat_parse_error(input)						\
  clib_error_return (0, "parse error `%U'", format_unformat_error, input)

/* Print all input: not just error context. */
u8 *format_unformat_input (u8 *s, va_list *va) __clib_va_args ("unformat_input_t *");

/* Unformat (parse) function which reads a %s string and converts it
   to and unformat_input_t. */
unformat_function_t unformat_input __clib_va_args ("unformat_input_t *");

/* Parse a line ending with \n and return it. */
unformat_function_t unformat_line __clib_va_args ("u8 **");

/* Parse a line ending with \n and return it as an unformat_input_t. */
unformat_function_t unformat_line_input __clib_va_args ("unformat_input_t *");

/* Parse a token containing given set of characters. */
unformat_function_t unformat_token __clib_va_args ("u8 *, u8 **");

/* Parses a hexstring into a vector of bytes. */
unformat_function_t unformat_hex_string __clib_va_args ("u8 **");

/* Returns non-zero match if input is exhausted.
   Useful to ensure that the entire input matches with no trailing junk. */
unformat_function_t unformat_eof __clib_va_args ("");

/* Parse memory size uword(!) e.g. 100, 100k, 100m, 100g. (base 2) */
unformat_function_t unformat_memory_size __clib_va_args ("uword *");

/* Unformat base 10 e.g 100M, 20G. */
unformat_function_t unformat_base10 __clib_va_args ("u64 *"); /* unsigned */

/* Unformat C string array, takes array length as 2nd argument */
unformat_function_t unformat_c_string_array __clib_va_args ("char *, u32");

/* Unformat sigle and double quoted string */
unformat_function_t unformat_single_quoted_string __clib_va_args ("u8 **");
unformat_function_t unformat_double_quoted_string __clib_va_args ("u8 **");

/* Format base 10 e.g. 100, 100K, 100M, 100G */
u8 *format_base10 (u8 *s, va_list *va) __clib_va_args ("u64");

/* Unparse memory size uword(!) e.g. 100, 100k, 100m, 100g. (base 2) */
u8 *format_memory_size (u8 *s, va_list *va) __clib_va_args ("uword");

/* Parse memory page size e.g. 4K, 2M */
unformat_function_t unformat_log2_page_size __clib_va_args ("clib_mem_page_sz_t *");

/* Unparse memory page size e.g. 4K, 2M */
u8 *format_log2_page_size (u8 *s, va_list *va) __clib_va_args ("clib_mem_page_sz_t");

/* Format c identifier: e.g. a_name -> "a name". */
u8 *format_c_identifier (u8 *s, va_list *va) __clib_va_args ("u8 *");

/* Format hexdump with both hex and printable chars - compatible with text2pcap */
u8 *format_hexdump (u8 *s, va_list *va) __clib_va_args ("u8 *, u32");
u8 *format_hexdump_u16 (u8 *s, va_list *va) __clib_va_args ("u16 *, u32");
u8 *format_hexdump_u32 (u8 *s, va_list *va) __clib_va_args ("u32 *, u32");
u8 *format_hexdump_u64 (u8 *s, va_list *va) __clib_va_args ("u64 *, u32");

/* Format bitmap of array of uword numbers */
u8 *format_uword_bitmap (u8 *s, va_list *va) __clib_va_args ("uword *, int");

/* Format hexdump with both hex and printable chars and buffer tail */
u8 *format_hexdump_trunc (u8 *s, va_list *va) __clib_va_args ("u8 *, u32, u32, u32");

/* Unix specific formats. */
#ifdef CLIB_UNIX
/* Setup input from Unix file. */
void unformat_init_clib_file (unformat_input_t * input, int file_descriptor);

/* Setup input from flesystem path. */
__clib_format_fn (2) uword unformat_init_file (unformat_input_t *input, char *fmt, ...);

/* Take input from Unix environment variable; returns
   1 if variable exists zero otherwise. */
uword unformat_init_unix_env (unformat_input_t * input, char *var);

/* Unformat unix group id (gid) specified as integer or string */
unformat_function_t unformat_unix_gid __clib_va_args ("gid_t *");
#endif /* CLIB_UNIX */

uword unformat_data_size (unformat_input_t *input, va_list *args) __clib_va_args ("u64 *");

/* Test code. */
int test_format_main (unformat_input_t * input);
int test_unformat_main (unformat_input_t * input);

/* This is not the right place for this, but putting it in vec.h
created circular dependency problems. */
int test_vec_main (unformat_input_t * input);

__clib_vec_resized __clib_borrows char *format_c_string (u8 *s, const char *fmt, ...)
  __clib_format_fn (2);

#endif /* included_format_h */
