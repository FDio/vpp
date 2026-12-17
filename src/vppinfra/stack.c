/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2024 Cisco Systems, Inc.
 */

#define _GNU_SOURCE
#include <dlfcn.h>

#include <vppinfra/clib.h>
#include <vppinfra/stack.h>
#include <vppinfra/error.h>

#if HAVE_LIBUNWIND == 1

#define UNW_LOCAL_ONLY
#include <libunwind.h>

static __thread unw_cursor_t cursor;
static __thread unw_context_t context;

#endif /* HAVE_LIBUNWIND */

__clib_export int
clib_stack_frame_get_raw (void **sf, int n, int skip)
{
#if HAVE_LIBUNWIND == 1
  void *sf__[20];
  int n__;

  /* Also skip current frame. */
  skip++;
  n__ = unw_backtrace (sf__, clib_min (ARRAY_LEN (sf__), n + skip));

  if (n__ <= skip)
    return 0;
  else if (n__ - skip < n)
    n = n__ - skip;

  clib_memcpy_fast (&sf[0], &sf__[skip], n * sizeof (sf[0]));
  return n;
#else  /* HAVE_LIBUNWIND */
  return 0;
#endif /* HAVE_LIBUNWIND */
}

__clib_export clib_stack_frame_t *
clib_stack_frame_get (clib_stack_frame_t *sf)
{
#if HAVE_LIBUNWIND == 1
  Dl_info info = {};

  if (sf->index == 0)
    {
      if (unw_getcontext (&context) < 0)
	{
	  clib_warning ("libunwind: cannot get local machine state\n");
	  return 0;
	}
      if (unw_init_local (&cursor, &context) < 0)
	{
	  clib_warning (
	    "libunwind: cannot initialize cursor for local unwinding\n");
	  return 0;
	}
      if (unw_step (&cursor) < 1)
	return 0;
    }
  else if (unw_step (&cursor) < 1)
    return 0;

  if (unw_get_reg (&cursor, UNW_REG_IP, &sf->ip))
    {
      clib_warning ("libunwind: cannot read IP\n");
      return 0;
    }

  if (unw_get_reg (&cursor, UNW_REG_SP, &sf->sp))
    {
      clib_warning ("libunwind: cannot read SP\n");
      return 0;
    }

  int r = unw_get_proc_name (&cursor, sf->name, sizeof (sf->name), &sf->offset);
  if (r == -UNW_ENOMEM)
    memcpy (sf->name + sizeof (sf->name) - 4, "...", 4);
  else if (r < 0)
    sf->name[0] = sf->offset = 0;

  sf->is_signal_frame = unw_is_signal_frame (&cursor) ? 1 : 0;

  if (dladdr ((void *) sf->ip, &info))
    sf->file_name = info.dli_fname;
  else
    sf->file_name = 0;

  sf->index++;
  return sf;
#else
  return 0;
#endif
}

/* Returns 1 if the address belongs to a known symbol, 0 otherwise */
__clib_export int
clib_symbol_by_address (uword address, clib_symbol_t *sym)
{
  Dl_info info;

  /* Unlike dladdr, libunwind also finds static functions. The lookup by address
   * is a macro and only recent versions have it. */
#if HAVE_LIBUNWIND == 1 && (defined(unw_get_proc_name_by_ip) || defined(unw_init_local2))
  unw_word_t offset;
  int r;

#if defined(unw_get_proc_name_by_ip)
  r = unw_get_proc_name_by_ip (unw_local_addr_space, address, sym->name, sizeof (sym->name),
			       &offset, 0);
#else
  /* Older versions can only name the IP of a cursor. A signal frame cursor
   * looks up the IP itself, not the call instruction before it. */
  unw_context_t ctx;
  unw_cursor_t c;

  r = -UNW_EUNSPEC;
  if (unw_getcontext (&ctx) == 0 && unw_init_local2 (&c, &ctx, UNW_INIT_SIGNAL_FRAME) == 0 &&
      unw_set_reg (&c, UNW_REG_IP, address) == 0)
    r = unw_get_proc_name (&c, sym->name, sizeof (sym->name), &offset);
#endif
  if (r == -UNW_ENOMEM)
    memcpy (sym->name + sizeof (sym->name) - 4, "...", 4);

  if (r == 0 || r == -UNW_ENOMEM)
    {
      sym->offset = offset;
      return 1;
    }
#endif

  if (dladdr (uword_to_pointer (address, void *), &info) == 0 || info.dli_sname == 0)
    return 0;

  snprintf (sym->name, sizeof (sym->name), "%s", info.dli_sname);
  sym->offset = address - pointer_to_uword (info.dli_saddr);
  return 1;
}

__clib_export u8 *
format_clib_symbol_with_address (u8 *s, va_list *args)
{
  uword address = va_arg (*args, uword);
  clib_symbol_t sym;

  if (clib_symbol_by_address (address, &sym))
    return format (s, "%s + 0x%wx", sym.name, sym.offset);

  return format (s, "0x%wx", address);
}
