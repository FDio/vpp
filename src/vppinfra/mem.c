/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#include <vppinfra/clib.h>
#include <vppinfra/mem.h>
#include <vppinfra/time.h>
#include <vppinfra/format.h>
#include <vppinfra/clib_error.h>
#include <sys/mman.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE MAP_FIXED
#endif

__clib_export clib_mem_main_t clib_mem_main = {
  .log_level = CLIB_MEM_LOG_LEVEL_WARN,
};
__clib_export __thread clib_mem_thread_main_t clib_mem_thread_main __clib_tls_initial_exec;

__clib_export void
clib_mem_set_log_cb (clib_mem_log_fn_t *fn)
{
  clib_mem_main.log_fn = fn;
}

__clib_export void
clib_mem_set_log_level (clib_mem_log_level_t level)
{
  clib_mem_main.log_level = level;
}

__clib_export void
clib_mem_log (clib_mem_heap_t *h, clib_mem_log_level_t level, char *fmt, ...)
{
  clib_mem_main_t *mm = &clib_mem_main;
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;
  va_list va;

  if (mm->log_fn == 0 || level > mm->log_level || tm->log_active)
    return;

  tm->log_active = 1;
  va_start (va, fmt);
  mm->log_fn (h, level, fmt, &va);
  va_end (va);
  tm->log_active = 0;
}

__clib_export void
clib_mem_thread_init ()
{
  clib_mem_thread_main_t *m = &clib_mem_thread_main;

  clib_mem_thread_main.active_heap = clib_mem_main.main_heap;
  m = __atomic_exchange_n (&clib_mem_main.threads, m, __ATOMIC_RELAXED);
  clib_mem_thread_main.next = m;
  clib_mem_thread_main.thread_index = os_get_thread_index ();
}

__clib_export uword
clib_mem_vm_reserve (uword start, uword size, u8 log2_align)
{
  clib_mem_main_t *mm = &clib_mem_main;
  uword sys_page_sz = 1ULL << mm->log2_page_sz;
  int flags = MAP_PRIVATE | MAP_ANONYMOUS;
  uword off, align;
  void *r;

  align = 1ULL << clib_max (log2_align, mm->log2_page_sz);
  size = round_pow2 (size, align);

  if (start)
    {
      if (start & (align - 1))
	return ~0;

      flags |= MAP_FIXED_NOREPLACE;
      r = (void *) (start - sys_page_sz);
      r = mmap (r, size + sys_page_sz, PROT_NONE, flags, -1, 0);
      if (r == MAP_FAILED)
	return ~0;

      return start;
    }

  r = mmap (0, size + align + sys_page_sz, PROT_NONE, flags, -1, 0);

  if (r == MAP_FAILED)
    return ~0;

  start = round_pow2 (pointer_to_uword (r) + sys_page_sz, align);
  off = start - sys_page_sz - pointer_to_uword (r);

  if (off)
    munmap (r, off);

  if (align - off)
    munmap ((void *) (start + size), align - off);

  return start;
}

__clib_export void *
clib_mem_vm_map (void *base, uword size, clib_mem_page_sz_t log2_page_sz,
		 char *fmt, ...)
{
  va_list va;
  void *rv;
  u8 *s;

  va_start (va, fmt);
  s = va_format (0, fmt, &va);
  vec_add1 (s, 0);
  rv =
    clib_mem_vm_map_internal (base, log2_page_sz, size, -1, 0, 0, (char *) s);
  va_end (va);
  vec_free (s);
  return rv;
}

__clib_export void *
clib_mem_vm_map_stack (uword size, clib_mem_page_sz_t log2_page_sz,
		       char *fmt, ...)
{
  va_list va;
  void *rv;
  u8 *s;

  va_start (va, fmt);
  s = va_format (0, fmt, &va);
  vec_add1 (s, 0);
  rv = clib_mem_vm_map_internal (0, log2_page_sz, size, -1, 0, 0, (char *) s);
  va_end (va);
  vec_free (s);
  return rv;
}

__clib_export void *
clib_mem_vm_map_shared (void *base, uword size, int fd, uword offset,
			char *fmt, ...)
{
  va_list va;
  void *rv;
  u8 *s;
  va_start (va, fmt);
  s = va_format (0, fmt, &va);
  vec_add1 (s, 0);
  rv = clib_mem_vm_map_internal (base, 0, size, fd, 0, offset, (char *) s);
  va_end (va);
  vec_free (s);
  return rv;
}

u8 *
format_clib_mem_page_stats (u8 * s, va_list * va)
{
  clib_mem_page_stats_t *stats = va_arg (*va, clib_mem_page_stats_t *);
  u32 indent = format_get_indent (s) + 2;

  s = format (s,
	      "page stats: page-size %U, total %lu, populated %lu, "
	      "not-populated %lu",
	      format_log2_page_size, stats->log2_page_sz, stats->total,
	      stats->populated, stats->not_populated);

  if (stats->unknown)
    s = format (s, ", unknown %lu", stats->unknown);

  for (int i = 0; i < CLIB_MAX_NUMAS; i++)
    if (stats->per_numa[i])
      s = format (s, "\n%Unuma %u: %lu pages, %U bytes",
		  format_white_space, indent, i,
		  stats->per_numa[i],
		  format_memory_size,
		  stats->per_numa[i] << stats->log2_page_sz);

  return s;
}
