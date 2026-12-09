/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2018 Cisco and/or its affiliates.
 */

#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef __FreeBSD__
#include <sys/memrange.h>
#endif /* __FreeBSD__ */
#include <fcntl.h>
#include <unistd.h>
#include <sched.h>

#include <vppinfra/format.h>
#include <vppinfra/format_table.h>
#include <vppinfra/lock.h>
#ifdef __linux__
#include <vppinfra/linux/sysfs.h>

#ifndef MAP_HUGE_SHIFT
#define MAP_HUGE_SHIFT 26
#endif
#endif
#include <vppinfra/mem.h>
#include <vppinfra/hash.h>
#include <vppinfra/pmalloc.h>
#include <vppinfra/cpu.h>

#if __SIZEOF_POINTER__ >= 8
#define DEFAULT_RESERVED_MB 16384
#else
#define DEFAULT_RESERVED_MB 256
#endif

static inline clib_pmalloc_chunk_t *
get_chunk (clib_pmalloc_page_t * pp, u32 index)
{
  return pool_elt_at_index (pp->chunks, index);
}

static inline uword
pmalloc_size2pages (uword size, u32 log2_page_sz)
{
  return round_pow2 (size, 1ULL << log2_page_sz) >> log2_page_sz;
}

#ifdef __linux__
typedef struct
{
  void *va;
  uword pa;
} pmalloc_hugepage_t;

static int
pmalloc_hugepage_cmp (void *a1, void *a2)
{
  pmalloc_hugepage_t *p1 = a1;
  pmalloc_hugepage_t *p2 = a2;

  if (p1->pa < p2->pa)
    return -1;
  if (p1->pa > p2->pa)
    return 1;
  return 0;
}

static void
pmalloc_order_hugepages (u32 log2_page_sz, u32 n_pages)
{
  pmalloc_hugepage_t *pages = 0, *p;
  pmalloc_hugepage_t page;
  u64 *pa = 0;
  uword page_size = 1ULL << log2_page_sz;
  int mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | (log2_page_sz << MAP_HUGE_SHIFT);
  void *va;
  u32 i;

  for (i = 0; i < n_pages; i++)
    {
      va = mmap (0, page_size, PROT_READ | PROT_WRITE, mmap_flags, -1, 0);
      if (va == MAP_FAILED)
	break;

      *(volatile u8 *) va = 0;
      pa = clib_mem_vm_get_paddr (va, log2_page_sz, 1);
      if (pa == 0)
	{
	  munmap (va, page_size);
	  break;
	}

      page = (pmalloc_hugepage_t) {
	.va = va,
	.pa = pa[0],
      };
      vec_add1 (pages, page);
      vec_free (pa);
    }

  vec_sort_with_function (pages, pmalloc_hugepage_cmp);

  /* LIFO allocation returns pages in reverse release order. */
  vec_foreach (p, pages)
    munmap (p->va, page_size);
  vec_free (pages);
}
#endif /* __linux__ */

__clib_export int
clib_pmalloc_init (clib_pmalloc_main_t * pm, uword base_addr, uword size)
{
  uword base, pagesize;
  u64 *pt = 0;

  ASSERT (pm->error == 0);

  if (clib_mem_get_log2_default_hugepage_size () != CLIB_MEM_PAGE_SZ_UNKNOWN)
    pagesize = clib_mem_get_default_hugepage_size ();
  else
    pagesize = clib_mem_get_page_size ();
  pm->def_log2_page_sz = min_log2 (pagesize);
  pm->lookup_log2_page_sz = pm->def_log2_page_sz;

  /* check if pagemap is accessible */
  pt = clib_mem_vm_get_paddr (&pt, CLIB_MEM_PAGE_SZ_DEFAULT, 1);
  if (pt == 0 || pt[0] == 0)
    pm->flags |= CLIB_PMALLOC_F_NO_PAGEMAP;
  vec_free (pt);

  size = size ? size : ((u64) DEFAULT_RESERVED_MB) << 20;
  size = round_pow2 (size, pagesize);

  pm->max_pages = size >> pm->def_log2_page_sz;

  base = clib_mem_vm_reserve (base_addr, size, pm->def_log2_page_sz);

  if (base == ~0)
    {
      pm->error = clib_error_return (0, "failed to reserve %u pages",
				     pm->max_pages);
      return -1;
    }

  pm->base = uword_to_pointer (base, void *);
  return 0;
}

/* readers use pages and lookup_table without the lock, so a vector which has to grow is copied
   and the old one is never freed */
static void
_pmalloc_vec_reserve (clib_pmalloc_main_t *pm, void **vp, uword n_add, uword elt_sz, uword align)
{
  const vec_attr_t va = { .elt_sz = elt_sz, .align = align };
  void *old = *vp, *new;
  uword len = vec_len (old);

  if (_vec_resize_will_expand (old, n_add, elt_sz) == 0)
    return;

  new = _vec_alloc_internal (2 * (len + n_add), &va);
  _vec_set_len (new, len, elt_sz);
  if (old)
    {
      clib_memcpy_fast (new, old, len * elt_sz);
      vec_add1 (pm->retired_vecs, old);
    }
  __atomic_store_n (vp, new, __ATOMIC_RELEASE);
}

#define pmalloc_vec_reserve(pm, V, N, A)                                                           \
  _pmalloc_vec_reserve (pm, (void **) &(V), N, _vec_elt_sz (V), _vec_align (V, A))

static inline void *
alloc_chunk_from_page (clib_pmalloc_main_t * pm, clib_pmalloc_page_t * pp,
		       u32 n_blocks, u32 block_align, u32 numa_node)
{
  clib_pmalloc_chunk_t *c = 0;
  clib_pmalloc_arena_t *a;
  void *va;
  u32 off;
  u32 alloc_chunk_index;

  a = pool_elt_at_index (pm->arenas, pp->arena_index);

  if (pp->chunks == 0)
    {
      u32 i, start = 0, prev = ~0;

      for (i = 0; i < a->subpages_per_page; i++)
	{
	  pool_get (pp->chunks, c);
	  c->start = start;
	  c->prev = prev;
	  c->size = pp->n_free_blocks / a->subpages_per_page;
	  start += c->size;
	  if (prev == ~0)
	    pp->first_chunk_index = c - pp->chunks;
	  else
	    pp->chunks[prev].next = c - pp->chunks;
	  prev = c - pp->chunks;
	}
      c->next = ~0;
      pp->n_free_chunks = a->subpages_per_page;
    }

  if (pp->n_free_blocks < n_blocks)
    return 0;

  alloc_chunk_index = pp->first_chunk_index;

next_chunk:
  c = pool_elt_at_index (pp->chunks, alloc_chunk_index);
  off = (block_align - (c->start & (block_align - 1))) & (block_align - 1);

  if (c->used || n_blocks + off > c->size)
    {
      if (c->next == ~0)
	return 0;
      alloc_chunk_index = c->next;
      goto next_chunk;
    }

  /* if alignment is needed create new empty chunk */
  if (off)
    {
      u32 offset_chunk_index;
      clib_pmalloc_chunk_t *co;
      pool_get (pp->chunks, c);
      pp->n_free_chunks++;
      offset_chunk_index = alloc_chunk_index;
      alloc_chunk_index = c - pp->chunks;

      co = pool_elt_at_index (pp->chunks, offset_chunk_index);
      c->size = co->size - off;
      c->next = co->next;
      c->start = co->start + off;
      c->prev = offset_chunk_index;
      co->size = off;
      co->next = alloc_chunk_index;
    }

  c->used = 1;
  if (c->size > n_blocks)
    {
      u32 tail_chunk_index;
      clib_pmalloc_chunk_t *ct;
      pool_get (pp->chunks, ct);
      pp->n_free_chunks++;
      tail_chunk_index = ct - pp->chunks;
      c = pool_elt_at_index (pp->chunks, alloc_chunk_index);
      ct->size = c->size - n_blocks;
      ct->next = c->next;
      ct->prev = alloc_chunk_index;
      ct->start = c->start + n_blocks;

      c->size = n_blocks;
      c->next = tail_chunk_index;
      if (ct->next != ~0)
	pool_elt_at_index (pp->chunks, ct->next)->prev = tail_chunk_index;
    }
  else if (c->next != ~0)
    pool_elt_at_index (pp->chunks, c->next)->prev = alloc_chunk_index;

  c = get_chunk (pp, alloc_chunk_index);
  va = pm->base + ((pp - pm->pages) << pm->def_log2_page_sz) +
    (c->start << PMALLOC_LOG2_BLOCK_SZ);
  hash_set (pm->chunk_index_by_va, pointer_to_uword (va), alloc_chunk_index);
  pp->n_free_blocks -= n_blocks;
  pp->n_free_chunks--;
  return va;
}

static void
pmalloc_update_lookup_table (clib_pmalloc_main_t *pm, u32 first, u32 count)
{
  uword linear_pa_offset;
  u8 linear_pa = 1;
#ifdef __linux
  uword seek, va, pa, p;
  int fd;
  u32 elts_per_page = 1U << (pm->def_log2_page_sz - pm->lookup_log2_page_sz);

  if (vec_len (pm->pages) * elts_per_page > vec_len (pm->lookup_table))
    pmalloc_vec_reserve (pm, pm->lookup_table,
			 vec_len (pm->pages) * elts_per_page - vec_len (pm->lookup_table),
			 CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (pm->lookup_table, vec_len (pm->pages) *
			elts_per_page - 1, CLIB_CACHE_LINE_BYTES);

  p = (uword) first *elts_per_page;
  if (pm->flags & CLIB_PMALLOC_F_NO_PAGEMAP)
    {
      while (p < (uword) elts_per_page * count)
	{
	  pm->lookup_table[p] = pointer_to_uword (pm->base) +
	    (p << pm->lookup_log2_page_sz);
	  p++;
	}
      goto done;
    }

  fd = open ((char *) "/proc/self/pagemap", O_RDONLY);
  while (p < (uword) elts_per_page * count)
    {
      clib_pmalloc_page_t *pp = vec_elt_at_index (pm->pages, p / elts_per_page);
      clib_pmalloc_arena_t *pa_arena = pm->arenas + pp->arena_index;

      if (pa_arena->coherent)
	{
	  p++;
	  continue;
	}

      va = pointer_to_uword (pm->base) + (p << pm->lookup_log2_page_sz);
      pa = 0;
      seek = (va >> clib_mem_get_log2_page_size ()) * sizeof (pa);
      if (fd != -1 && lseek (fd, seek, SEEK_SET) == seek &&
	  read (fd, &pa, sizeof (pa)) == (sizeof (pa)) &&
	  pa & (1ULL << 63) /* page present bit */ )
	{
	  pa = (pa & pow2_mask (55)) << clib_mem_get_log2_page_size ();
	}
      pm->lookup_table[p] = va - pa;
      p++;
    }

  if (fd != -1)
    close (fd);
#elif defined(__FreeBSD__)
  struct mem_extract meme;
  uword p;
  int fd;
  u32 elts_per_page = 1U << (pm->def_log2_page_sz - pm->lookup_log2_page_sz);

  if (vec_len (pm->pages) * elts_per_page > vec_len (pm->lookup_table))
    pmalloc_vec_reserve (pm, pm->lookup_table,
			 vec_len (pm->pages) * elts_per_page - vec_len (pm->lookup_table),
			 CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (pm->lookup_table,
			vec_len (pm->pages) * elts_per_page - 1,
			CLIB_CACHE_LINE_BYTES);

  p = (uword) first * elts_per_page;
  if (pm->flags & CLIB_PMALLOC_F_NO_PAGEMAP)
    {
      while (p < (uword) elts_per_page * count)
	{
	  pm->lookup_table[p] =
	    pointer_to_uword (pm->base) + (p << pm->lookup_log2_page_sz);
	  p++;
	}
      goto done;
    }

  fd = open ((char *) "/dev/mem", O_RDONLY);
  if (fd == -1)
    goto done;

  while (p < (uword) elts_per_page * count)
    {
      meme.me_vaddr =
	pointer_to_uword (pm->base) + (p << pm->lookup_log2_page_sz);
      if (ioctl (fd, MEM_EXTRACT_PADDR, &meme) == -1)
	continue;
      pm->lookup_table[p] = meme.me_vaddr - meme.me_paddr;
      p++;
    }
#else
#error "Unsupported OS"
#endif

done:
  linear_pa_offset = pm->lookup_table[0];
  /* coverity[check_after_deref] - the null check is inside vec_len () */
  /* coverity[tainted_data] - lookup_table is filled from pagemap, length is ours */
  for (p = 1; p < vec_len (pm->lookup_table); p++)
    if (pm->lookup_table[p] != linear_pa_offset)
      {
	linear_pa = 0;
	break;
      }

  if (linear_pa)
    pm->linear_pa_offset = linear_pa_offset;
  pm->linear_pa = linear_pa;
}

static inline clib_pmalloc_page_t *
pmalloc_map_pages (clib_pmalloc_main_t * pm, clib_pmalloc_arena_t * a,
		   u32 numa_node, u32 n_pages)
{
  clib_mem_page_stats_t stats = {};
  clib_pmalloc_page_t *pp = 0;
  int rv, i, mmap_flags;
  void *va = MAP_FAILED;
  uword size = (uword) n_pages << pm->def_log2_page_sz;
  uword page;
  uword coherent_pa = 0;

  clib_error_free (pm->error);

  if (pm->max_pages <= vec_len (pm->pages))
    {
      pm->error = clib_error_return (0, "maximum number of pages reached");
      return 0;
    }

#ifdef __linux__
  if (a->log2_subpage_sz != clib_mem_get_log2_page_size ())
    {
      pm->error = clib_sysfs_prealloc_hugepages (numa_node,
						 a->log2_subpage_sz, n_pages);

      if (pm->error)
	return 0;
    }
#endif /* __linux__ */

  rv = clib_mem_set_numa_affinity (numa_node, /* force */ 1);
  if (rv == CLIB_MEM_ERROR && numa_node != 0)
    {
      pm->error = clib_error_return_unix (0, "failed to set mempolicy for "
					  "numa node %u", numa_node);
      return 0;
    }

  mmap_flags = MAP_FIXED;

#ifdef __linux__
  if (!(pm->flags & CLIB_PMALLOC_F_NO_PAGEMAP) &&
      a->log2_subpage_sz != clib_mem_get_log2_page_size ())
    pmalloc_order_hugepages (a->log2_subpage_sz, size >> a->log2_subpage_sz);
#endif /* __linux__ */

  if (a->shared_mem)
    {
      mmap_flags |= MAP_SHARED;
      a->fd = clib_mem_vm_create_fd (a->log2_subpage_sz, "%s", a->name);
      if (a->fd == -1)
	goto error;
      if ((ftruncate (a->fd, size)) == -1)
	goto error;
    }
  else
    {
#ifdef __linux__
      if (a->log2_subpage_sz != clib_mem_get_log2_page_size ())
	mmap_flags |= MAP_HUGETLB | (a->log2_subpage_sz << MAP_HUGE_SHIFT);
#endif /* __linux__ */

      mmap_flags |= MAP_PRIVATE | MAP_ANONYMOUS;
      a->fd = -1;
    }

  va = pm->base + (((uword) vec_len (pm->pages)) << pm->def_log2_page_sz);
  /* coverity[leaked_storage] - fixed mapping at va, tracked by the arena */
  if (mmap (va, size, PROT_READ | PROT_WRITE, mmap_flags, a->fd, 0) ==
      MAP_FAILED)
    {
      pm->error = clib_error_return_unix (0, "failed to mmap %u pages at %p "
					  "fd %d numa %d flags 0x%x", n_pages,
					  va, a->fd, numa_node, mmap_flags);
      va = MAP_FAILED;
      goto error;
    }

  /* Reverse prefault to obtain ascending PAs from a LIFO hugepage pool. */
  if (!(pm->flags & CLIB_PMALLOC_F_NO_PAGEMAP) &&
      a->log2_subpage_sz != clib_mem_get_log2_page_size ())
    for (page = size >> a->log2_subpage_sz; page > 0; page--)
      *((volatile u8 *) va + ((page - 1) << a->log2_subpage_sz)) = 0;

  if (a->log2_subpage_sz != clib_mem_get_log2_page_size () &&
      mlock (va, size) != 0)
    {
      pm->error = clib_error_return_unix (0, "Unable to lock pages");
      goto error;
    }

  clib_memset (va, 0, size);

  rv = clib_mem_set_default_numa_affinity ();
  if (rv == CLIB_MEM_ERROR && numa_node != 0)
    {
      pm->error = clib_error_return_unix (0, "failed to restore mempolicy");
      goto error;
    }

  /* we tolerate move_pages failure only if request os for numa node 0
     to support non-numa kernels */
  clib_mem_get_page_stats (va, CLIB_MEM_PAGE_SZ_DEFAULT, 1, &stats);

  if (stats.per_numa[numa_node] != 1 &&
      !(numa_node == 0 && stats.unknown == 1))
    {
      u16 allocated_at = ~0;
      if (stats.unknown)
	pm->error = clib_error_return (0, "unable to get information about numa allocation");

      for (u16 i = 0; i < CLIB_MAX_NUMAS; i++)
	if (stats.per_numa[i] == 1)
	  allocated_at = i;

      if (pm->error == 0)
	pm->error = clib_error_return (0,
				       "page allocated on the wrong numa node (%u), "
				       "expected %u",
				       allocated_at, numa_node);

      goto error;
    }

  if (a->coherent)
    {
      if (pm->coherent_page_map_fn == 0)
	{
	  pm->error = clib_error_return (0, "no coherent page map handler registered");
	  goto error;
	}
      if (pm->coherent_page_map_fn (va, size, &coherent_pa) != 0)
	{
	  pm->error = clib_error_return (0, "coherent page map handler failed");
	  goto error;
	}
    }

  pmalloc_vec_reserve (pm, pm->pages, n_pages, 0);
  for (i = 0; i < n_pages; i++)
    {
      vec_add2 (pm->pages, pp, 1);
      pp->n_free_blocks = 1 << (pm->def_log2_page_sz - PMALLOC_LOG2_BLOCK_SZ);
      pp->index = pp - pm->pages;
      pp->arena_index = a->index;
      vec_add1 (a->page_indices, pp->index);
      a->n_pages++;
    }


  /* if new arena is using smaller page size, we need to rebuild whole
     lookup table */
  if (a->log2_subpage_sz < pm->lookup_log2_page_sz)
    {
      pm->lookup_log2_page_sz = a->log2_subpage_sz;
      pmalloc_update_lookup_table (pm, vec_len (pm->pages) - n_pages,
				   n_pages);
    }
  else
    pmalloc_update_lookup_table (pm, 0, vec_len (pm->pages));

  if (a->coherent)
    {
      u32 elts_per_page = 1U << (pm->def_log2_page_sz - pm->lookup_log2_page_sz);
      uword offset = pointer_to_uword (va) - coherent_pa;
      uword first_elt = (pp - (n_pages - 1))->index * elts_per_page;
      uword n_elts = n_pages * elts_per_page;
      uword k;

      for (k = 0; k < n_elts; k++)
	pm->lookup_table[first_elt + k] = offset;
    }

  /* return pointer to 1st page */
  return pp - (n_pages - 1);

error:
  if (va != MAP_FAILED)
    {
      /* unmap & reserve */
      munmap (va, size);
      mmap (va, size, PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
	    -1, 0);
    }
  if (a->fd != -1)
    close (a->fd);
  return 0;
}

static void *
pmalloc_create_shared_arena (clib_pmalloc_main_t *pm, char *name, uword size, u32 log2_page_sz,
			     u32 numa_node)
{
  clib_pmalloc_arena_t *a;
  clib_pmalloc_page_t *pp;
  u32 n_pages;

  clib_error_free (pm->error);

  if (log2_page_sz == 0)
    log2_page_sz = pm->def_log2_page_sz;
  else if (log2_page_sz != pm->def_log2_page_sz &&
	   log2_page_sz != clib_mem_get_log2_page_size ())
    {
      pm->error = clib_error_create ("unsupported page size (%uKB)",
				     1 << (log2_page_sz - 10));
      return 0;
    }

  n_pages = pmalloc_size2pages (size, pm->def_log2_page_sz);

  if (n_pages + vec_len (pm->pages) > pm->max_pages)
    return 0;

  if (numa_node == CLIB_PMALLOC_NUMA_LOCAL)
    numa_node = clib_get_current_numa_node ();

  pool_get (pm->arenas, a);
  a->index = a - pm->arenas;
  a->name = format (0, "%s%c", name, 0);
  a->numa_node = numa_node;
  a->shared_mem = 1;
  a->log2_subpage_sz = log2_page_sz;
  a->subpages_per_page = 1U << (pm->def_log2_page_sz - log2_page_sz);

  if ((pp = pmalloc_map_pages (pm, a, numa_node, n_pages)) == 0)
    {
      vec_free (a->name);
      memset (a, 0, sizeof (*a));
      pool_put (pm->arenas, a);
      return 0;
    }

  return pm->base + ((uword) pp->index << pm->def_log2_page_sz);
}

__clib_export void *
clib_pmalloc_create_shared_arena (clib_pmalloc_main_t *pm, char *name, uword size, u32 log2_page_sz,
				  u32 numa_node)
{
  void *rv;

  CLIB_SPINLOCK_LOCK (pm->lock);
  rv = pmalloc_create_shared_arena (pm, name, size, log2_page_sz, numa_node);
  CLIB_SPINLOCK_UNLOCK (pm->lock);
  return rv;
}

static void *
pmalloc_alloc (clib_pmalloc_main_t *pm, clib_pmalloc_arena_t *a, uword size, uword align,
	       u32 numa_node, u8 coherent)
{
  clib_pmalloc_page_t *pp;
  u32 n_blocks, block_align, *page_index;

  ASSERT (is_pow2 (align));

  if (numa_node == CLIB_PMALLOC_NUMA_LOCAL)
    numa_node = clib_get_current_numa_node ();

  if (a == 0)
    {
      u32 **default_arena_for_numa_node =
	coherent ? &pm->coherent_arena_for_numa_node : &pm->default_arena_for_numa_node;
      char *default_arena_name = coherent ? "coherent-numa-%u%c" : "default-numa-%u%c";

      if (size > 1ULL << pm->def_log2_page_sz)
	return 0;

      vec_validate_init_empty (*default_arena_for_numa_node, numa_node, ~0);
      if ((*default_arena_for_numa_node)[numa_node] == ~0)
	{
	  pool_get (pm->arenas, a);
	  a->index = a - pm->arenas;
	  (*default_arena_for_numa_node)[numa_node] = a->index;
	  a->name = format (0, default_arena_name, numa_node, 0);
	  a->numa_node = numa_node;
	  a->log2_subpage_sz = pm->def_log2_page_sz;
	  a->subpages_per_page = 1;
	  if (coherent)
	    a->coherent = 1;
	}
      else
	a = pool_elt_at_index (pm->arenas, (*default_arena_for_numa_node)[numa_node]);
    }
  else if (size > 1ULL << a->log2_subpage_sz)
    return 0;

  n_blocks = round_pow2 (size, PMALLOC_BLOCK_SZ) / PMALLOC_BLOCK_SZ;
  block_align = align >> PMALLOC_LOG2_BLOCK_SZ;

  vec_foreach (page_index, a->page_indices)
  {
    pp = vec_elt_at_index (pm->pages, *page_index);
    void *rv = alloc_chunk_from_page (pm, pp, n_blocks, block_align,
				      numa_node);

    if (rv)
      return rv;
  }

  if (!a->shared_mem && (pp = pmalloc_map_pages (pm, a, numa_node, 1)))
    return alloc_chunk_from_page (pm, pp, n_blocks, block_align, numa_node);

  return 0;
}

/* pmalloc can be called from worker threads, e.g. to allocate DMA memory for a crypto session */
static inline void *
clib_pmalloc_alloc_inline (clib_pmalloc_main_t *pm, void *arena_va, uword size, uword align,
			   u32 numa_node, u8 coherent)
{
  clib_pmalloc_arena_t *a = 0;
  void *rv;

  CLIB_SPINLOCK_LOCK (pm->lock);
  if (arena_va)
    a = clib_pmalloc_get_arena (pm, arena_va);
  rv = pmalloc_alloc (pm, a, size, align, numa_node, coherent);
  CLIB_SPINLOCK_UNLOCK (pm->lock);
  return rv;
}

__clib_export void *
clib_pmalloc_alloc_aligned_on_numa (clib_pmalloc_main_t * pm, uword size,
				    uword align, u32 numa_node)
{
  return clib_pmalloc_alloc_inline (pm, 0, size, align, numa_node, 0);
}

__clib_export void *
clib_pmalloc_alloc_aligned_on_numa_coherent (clib_pmalloc_main_t *pm, uword size, uword align,
					     u32 numa_node)
{
  return clib_pmalloc_alloc_inline (pm, 0, size, align, numa_node, 1);
}

__clib_export void *
clib_pmalloc_alloc_aligned (clib_pmalloc_main_t *pm, uword size, uword align)
{
  return clib_pmalloc_alloc_inline (pm, 0, size, align, CLIB_PMALLOC_NUMA_LOCAL, 0);
}

__clib_export void *
clib_pmalloc_alloc_from_arena (clib_pmalloc_main_t *pm, void *arena_va,
			       uword size, uword align)
{
  return clib_pmalloc_alloc_inline (pm, arena_va, size, align, 0, 0);
}

static inline int
pmalloc_chunks_mergeable (clib_pmalloc_arena_t * a, clib_pmalloc_page_t * pp,
			  u32 ci1, u32 ci2)
{
  clib_pmalloc_chunk_t *c1, *c2;

  if (ci1 == ~0 || ci2 == ~0)
    return 0;

  c1 = get_chunk (pp, ci1);
  c2 = get_chunk (pp, ci2);

  if (c1->used || c2->used)
    return 0;

  if (c1->start >> (a->log2_subpage_sz - PMALLOC_LOG2_BLOCK_SZ) !=
      c2->start >> (a->log2_subpage_sz - PMALLOC_LOG2_BLOCK_SZ))
    return 0;

  return 1;
}

__clib_export void
clib_pmalloc_set_coherent_page_map_fn (clib_pmalloc_main_t *pm, int (*fn) (void *, uword, uword *))
{
  pm->coherent_page_map_fn = fn;
}

__clib_export void
clib_pmalloc_free (clib_pmalloc_main_t * pm, void *va)
{
  clib_pmalloc_page_t *pp;
  clib_pmalloc_chunk_t *c;
  clib_pmalloc_arena_t *a;
  uword *p;
  u32 chunk_index, page_index;

  CLIB_SPINLOCK_LOCK (pm->lock);
  p = hash_get (pm->chunk_index_by_va, pointer_to_uword (va));

  if (p == 0)
    os_panic ();

  chunk_index = p[0];
  page_index = clib_pmalloc_get_page_index (pm, va);
  hash_unset (pm->chunk_index_by_va, pointer_to_uword (va));

  pp = vec_elt_at_index (pm->pages, page_index);
  c = pool_elt_at_index (pp->chunks, chunk_index);
  a = pool_elt_at_index (pm->arenas, pp->arena_index);
  c->used = 0;
  pp->n_free_blocks += c->size;
  pp->n_free_chunks++;

  /* merge with next if free */
  if (pmalloc_chunks_mergeable (a, pp, chunk_index, c->next))
    {
      clib_pmalloc_chunk_t *next = get_chunk (pp, c->next);
      c->size += next->size;
      c->next = next->next;
      if (next->next != ~0)
	get_chunk (pp, next->next)->prev = chunk_index;
      memset (next, 0, sizeof (*next));
      pool_put (pp->chunks, next);
      pp->n_free_chunks--;
    }

  /* merge with prev if free */
  if (pmalloc_chunks_mergeable (a, pp, c->prev, chunk_index))
    {
      clib_pmalloc_chunk_t *prev = get_chunk (pp, c->prev);
      prev->size += c->size;
      prev->next = c->next;
      if (c->next != ~0)
	get_chunk (pp, c->next)->prev = c->prev;
      memset (c, 0, sizeof (*c));
      pool_put (pp->chunks, c);
      pp->n_free_chunks--;
    }
  CLIB_SPINLOCK_UNLOCK (pm->lock);
}

/* copy the state so the formatters don't hold the lock while printing */
static void
pmalloc_snapshot (clib_pmalloc_main_t *pm, clib_pmalloc_main_t *copy)
{
  clib_pmalloc_page_t *pp;
  clib_pmalloc_arena_t *a;
  clib_error_t *e;

  CLIB_SPINLOCK_LOCK (pm->lock);
  *copy = (clib_pmalloc_main_t) {
    .flags = pm->flags,
    .base = pm->base,
    .def_log2_page_sz = pm->def_log2_page_sz,
    .max_pages = pm->max_pages,
    .pages = vec_dup (pm->pages),
    .arenas = pool_dup (pm->arenas),
    .lookup_table = vec_dup (pm->lookup_table),
    .linear_pa = pm->linear_pa,
    .lookup_log2_page_sz = pm->lookup_log2_page_sz,
    .error = vec_dup (pm->error),
  };
  vec_foreach (pp, copy->pages)
    if (pp->chunks)
      pp->chunks = pool_dup (pp->chunks);
  pool_foreach (a, copy->arenas)
    {
      a->name = vec_dup (a->name);
      a->page_indices = vec_dup (a->page_indices);
    }
  vec_foreach (e, copy->error)
    e->what = vec_dup (e->what);
  CLIB_SPINLOCK_UNLOCK (pm->lock);
}

static void
pmalloc_snapshot_free (clib_pmalloc_main_t *copy)
{
  clib_pmalloc_page_t *pp;
  clib_pmalloc_arena_t *a;

  vec_foreach (pp, copy->pages)
    pool_free (pp->chunks);
  vec_free (copy->pages);
  pool_foreach (a, copy->arenas)
    {
      vec_free (a->name);
      vec_free (a->page_indices);
    }
  pool_free (copy->arenas);
  vec_free (copy->lookup_table);
  clib_error_free (copy->error);
}

static u8 *
format_pmalloc_page (u8 * s, va_list * va)
{
  clib_pmalloc_page_t *pp = va_arg (*va, clib_pmalloc_page_t *);
  int verbose = va_arg (*va, int);
  u32 indent = format_get_indent (s);

  if (pp->chunks == 0)
    return s;

  s = format (s, "free %u chunks %wu free-chunks %d ", (pp->n_free_blocks) << PMALLOC_LOG2_BLOCK_SZ,
	      pool_elts (pp->chunks), pp->n_free_chunks);

  if (verbose >= 2)
    {
      clib_pmalloc_chunk_t *c;
      c = pool_elt_at_index (pp->chunks, pp->first_chunk_index);
      s = format (s, "\n%U%12s%12s%8s%8s%8s%8s",
		  format_white_space, indent + 2,
		  "chunk offset", "size", "used", "index", "prev", "next");
      while (1)
	{
	  s = format (s, "\n%U%12u%12u%8s%8d%8d%8d",
		      format_white_space, indent + 2,
		      c->start << PMALLOC_LOG2_BLOCK_SZ,
		      c->size << PMALLOC_LOG2_BLOCK_SZ,
		      c->used ? "yes" : "no",
		      c - pp->chunks, c->prev, c->next);
	  if (c->next == ~0)
	    break;
	  c = pool_elt_at_index (pp->chunks, c->next);
	}
    }
  return s;
}

__clib_export u8 *
format_pmalloc (u8 * s, va_list * va)
{
  clib_pmalloc_main_t *src = va_arg (*va, clib_pmalloc_main_t *);
  clib_pmalloc_main_t copy, *pm = &copy;
  int verbose = va_arg (*va, int);
  u32 indent = format_get_indent (s);

  clib_pmalloc_page_t *pp;
  clib_pmalloc_arena_t *a;

  pmalloc_snapshot (src, pm);
  s = format (s,
	      "used-pages %u reserved-pages %u default-page-size %U "
	      "lookup-page-size %U%s linear-pa %u",
	      vec_len (pm->pages), pm->max_pages, format_log2_page_size, pm->def_log2_page_sz,
	      format_log2_page_size, pm->lookup_log2_page_sz,
	      pm->flags & CLIB_PMALLOC_F_NO_PAGEMAP ? " no-pagemap" : "", pm->linear_pa);

  if (verbose >= 2)
    s = format (s, " va-start %p", pm->base);

  if (pm->error)
    s = format (s, "\n%Ulast-error: %U", format_white_space, indent + 2,
		format_clib_error, pm->error);


  pool_foreach (a, pm->arenas)
    {
      u32 *page_index;
      s = format (s, "\n%Uarena '%s' pages %u subpage-size %U numa-node %u",
		  format_white_space, indent + 2, a->name,
		  vec_len (a->page_indices), format_log2_page_size,
		  a->log2_subpage_sz, a->numa_node);
      if (a->fd != -1)
        s = format (s, " shared fd %d", a->fd);
      if (verbose >= 1)
	vec_foreach (page_index, a->page_indices)
	  {
	    pp = vec_elt_at_index (pm->pages, *page_index);
	    if (pp->chunks)
	      s = format (s, "\n%U%U", format_white_space, indent + 4, format_pmalloc_page, pp,
			  verbose);
	  }
    }

  pmalloc_snapshot_free (pm);
  return s;
}

__clib_export u8 *
format_pmalloc_map (u8 * s, va_list * va)
{
  clib_pmalloc_main_t *src = va_arg (*va, clib_pmalloc_main_t *);
  clib_pmalloc_main_t copy, *pm = &copy;
  clib_pmalloc_arena_t *a;
  table_t table = {};
  uword pa, map_va;
  u32 *page_index;
  u32 elts_per_page, index, row = 0, subpage;
  u8 first;
  int col;

  pmalloc_snapshot (src, pm);
  table_add_hdr_row (&table, 5, "Arena", "NUMA", "Virtual address", "Physical address", "Size");
  elts_per_page = 1U << (pm->def_log2_page_sz - pm->lookup_log2_page_sz);
  pool_foreach (a, pm->arenas)
    {
      first = 1;
      vec_foreach (page_index, a->page_indices)
	for (subpage = 0; subpage < elts_per_page; subpage++)
	  {
	    index = *page_index * elts_per_page + subpage;
	    map_va = pointer_to_uword (pm->base) + ((uword) index << pm->lookup_log2_page_sz);
	    pa = map_va - pm->lookup_table[index];

	    col = 0;
	    table_format_cell (&table, row, col, "%s", first ? a->name : (u8 *) "");
	    table_set_cell_align (&table, row, col++, TTAA_LEFT);
	    table_format_cell (&table, row, col++, "%u", a->numa_node);
	    table_format_cell (&table, row, col++, "%p", uword_to_pointer (map_va, u64));
	    table_format_cell (&table, row, col++, "%p", uword_to_pointer (pa, u64));
	    table_format_cell (&table, row, col, "%U", format_log2_page_size,
			       pm->lookup_log2_page_sz);
	    first = 0;
	    row++;
	  }
    }

  pmalloc_snapshot_free (pm);
  s = format (s, "%U", format_table, &table);
  table_free (&table);
  return s;
}
