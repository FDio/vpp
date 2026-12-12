/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#include <vppinfra/clib.h>
#include <vppinfra/mem.h>
#include <vppinfra/time.h>
#include <vppinfra/format.h>
#include <vppinfra/clib_error.h>
#include <vppinfra/lock.h>
#include <pthread.h>
#include <sys/mman.h>
#ifndef MAP_FIXED_NOREPLACE
#ifdef __linux__
#define MAP_FIXED_NOREPLACE 0x100000
#else
#define MAP_FIXED_NOREPLACE MAP_FIXED
#endif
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

/* the list of thread mains: a thread adds itself without a lock, removal
 * and the walk which clears them all are serialized */
static pthread_key_t clib_mem_thread_key;
static pthread_once_t clib_mem_thread_key_once = PTHREAD_ONCE_INIT;
static int clib_mem_thread_key_ok;
static u32 clib_mem_threads_lock;

/* a thread which exits leaves the list before its thread main is gone */
static void
clib_mem_thread_exit (void *arg __clib_unused)
{
  clib_mem_main_t *mm = &clib_mem_main;
  clib_mem_thread_main_t *tm = &clib_mem_thread_main, *head, *t;

  CLIB_SPINLOCK_LOCK (clib_mem_threads_lock);

  head = __atomic_load_n (&mm->threads, __ATOMIC_ACQUIRE);

  while (tm->listed)
    {
      /* threads which add themselves change the head only */
      if (head == tm)
	{
	  if (!__atomic_compare_exchange_n (&mm->threads, &head, tm->next, 0, __ATOMIC_RELEASE,
					    __ATOMIC_ACQUIRE))
	    continue;
	}
      else
	{
	  for (t = head; t && t->next != tm; t = t->next)
	    ;

	  if (t)
	    t->next = tm->next;
	}

      tm->listed = 0;
    }

  CLIB_SPINLOCK_UNLOCK (clib_mem_threads_lock);
}

static void
clib_mem_thread_key_create (void)
{
  clib_mem_thread_key_ok = pthread_key_create (&clib_mem_thread_key, clib_mem_thread_exit) == 0;
}

__clib_export void
clib_mem_thread_init ()
{
  clib_mem_main_t *mm = &clib_mem_main;
  clib_mem_thread_main_t *tm = &clib_mem_thread_main, *head;

  tm->active_heap = mm->main_heap;
  tm->thread_index = os_get_thread_index ();

  if (tm->listed)
    return;

  pthread_once (&clib_mem_thread_key_once, clib_mem_thread_key_create);
  if (!clib_mem_thread_key_ok)
    return;

  /* set first, libc may allocate below, which may come back here */
  tm->listed = 1;

  /* a thread goes on the list only when it is sure to be taken off it; one
   * which is not on the list keeps its heap over clib_mem_destroy () */
  if (pthread_setspecific (clib_mem_thread_key, (void *) 1))
    {
      tm->listed = 0;
      return;
    }

  head = __atomic_load_n (&mm->threads, __ATOMIC_ACQUIRE);

  do
    tm->next = head;
  while (
    !__atomic_compare_exchange_n (&mm->threads, &head, tm, 0, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE));
}

__clib_export void
clib_mem_threads_reset (void)
{
  clib_mem_thread_main_t *t, *n;

  CLIB_SPINLOCK_LOCK (clib_mem_threads_lock);

  for (t = __atomic_exchange_n (&clib_mem_main.threads, 0, __ATOMIC_ACQ_REL); t; t = n)
    {
      n = t->next;
      *t = (clib_mem_thread_main_t) {};
    }

  CLIB_SPINLOCK_UNLOCK (clib_mem_threads_lock);

  /* the calling thread may not be on the list */
  clib_mem_thread_main = (clib_mem_thread_main_t) {};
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

      /* a kernel which doesn't know MAP_FIXED_NOREPLACE takes the address
       * as a hint */
      if (pointer_to_uword (r) != start - sys_page_sz)
	{
	  munmap (r, size + sys_page_sz);
	  return ~0;
	}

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
