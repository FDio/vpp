/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vppinfra/mem_heap_internal.h>
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif

/* size classes */

/* the kernel tells the size of its transparent hugepages, which depends on
 * the architecture and on the page size */
static u8
clib_mem_get_log2_thp_size (void)
{
  uword sz = 0;
#ifdef __linux__
  char buf[24];
  ssize_t n;
  int fd = open ("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size", O_RDONLY);

  if (fd < 0)
    return 0;

  n = read (fd, buf, sizeof (buf));
  close (fd);

  for (ssize_t i = 0; i < n && buf[i] >= '0' && buf[i] <= '9'; i++)
    sz = sz * 10 + buf[i] - '0';
#endif
  return sz && is_pow2 (sz) ? min_log2 (sz) : 0;
}

static void
clib_mem_classes_init (void)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;

  if (nm->classes_ready)
    return;

  for (u32 c = 0; c < CLIB_MEM_N_CLASSES; c++)
    {
      u32 sz;

      if (c < 8)
	sz = (c + 1) << 4;
      else
	{
	  u32 j = c - 8, p = 128 << (j >> 2);
	  sz = p + (p >> 2) * ((j & 3) + 1);
	}

      nm->class_size[c] = sz;
      nm->class_recip[c] = (1ULL << 32) / sz + 1;
      nm->class_cache_sz[c] = clib_clamp ((1 << clib_mem_log2_cache_bytes) / sz,
					  clib_mem_min_cache_sz, CLIB_MEM_CACHE_SZ);
    }

  for (u32 i = 0, c = 0; i < ARRAY_LEN (nm->class_by_16); i++)
    {
      while (nm->class_size[c] < i << 4)
	c++;
      nm->class_by_16[i] = c;
    }

  for (u32 r = 0; r < ARRAY_LEN (nm->align_class); r++)
    for (u32 c = 0; c < CLIB_MEM_N_CLASSES; c++)
      {
	u32 align = 32 << r, ac = c;
	while (ac < CLIB_MEM_N_CLASSES && nm->class_size[ac] & (align - 1))
	  ac++;
	nm->align_class[r][c] = ac < CLIB_MEM_N_CLASSES ? ac : CLIB_MEM_NO_CLASS;
      }

  nm->log2_thp_sz = clib_mem_get_log2_thp_size ();
  nm->classes_ready = 1;
}

/* slab of at most max_nb blocks for objects of size sz, returns 0 when large
 * runs waste less */
static u32
clib_mem_slab_layout (u32 sz, u32 max_nb, u32 *n_objs)
{
  u32 nb = 0, best_waste = ~0, large_waste;

  /* smallest slab of at least min blocks or max objects, which holds 8
   * objects and wastes at most 1/8; fewer, bigger slabs are cheaper to
   * build and to give back; small heaps can't afford a partly used big slab
   * per class, they take the smallest slab of 2 objects wasting at most 1/16 */
  int small_heap = max_nb < clib_mem_slab_max_blocks;
  u32 min_objs = small_heap ? 2 : 8, log2_waste = small_heap ? 4 : 3;

  for (u32 i = 1; i <= max_nb; i++)
    {
      u32 n = clib_mem_slab_n_objs (i, sz), slab_bytes = i << CLIB_MEM_LOG2_BLOCK_SZ;
      u32 waste = slab_bytes - n * sz;

      if (n >= min_objs && waste << log2_waste <= slab_bytes)
	{
	  nb = i;
	  *n_objs = n;
	}

      if (nb &&
	  (small_heap || i >= 1 << clib_mem_log2_min_slab_blocks || n == CLIB_MEM_SLAB_MAX_OBJS))
	return nb;
    }

  if (nb)
    return nb;

  /* objects which fill the blocks leave no room for the slab record, which
   * then costs the room of an object; one more block holds it */
  if (max_nb == clib_mem_slab_max_blocks)
    {
      nb = max_nb;
      if (clib_mem_slab_n_objs (nb + 1, sz) > clib_mem_slab_n_objs (nb, sz))
	nb++;

      *n_objs = clib_mem_slab_n_objs (nb, sz);
      return nb;
    }

  /* small heap, slab with the least waste per object */
  for (u32 i = 1; i <= max_nb; i++)
    {
      u32 n = clib_mem_slab_n_objs (i, sz), waste;

      if (n == 0)
	continue;

      waste = ((i << CLIB_MEM_LOG2_BLOCK_SZ) - n * sz) / n;
      if (waste < best_waste)
	{
	  best_waste = waste;
	  nb = i;
	  *n_objs = n;
	}
    }

  large_waste = round_pow2 (sz, clib_mem_block_sz) - sz;
  return best_waste <= large_waste ? nb : 0;
}

static void
clib_mem_heap_slab_init (clib_mem_heap_t *h)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  u32 max_nb =
    clib_clamp (h->n_blocks >> clib_mem_log2_heap_slab_ratio, 1, clib_mem_slab_max_blocks);

  h->max_class = CLIB_MEM_N_CLASSES - 1;

  for (u32 c = 0; c < CLIB_MEM_N_CLASSES; c++)
    {
      u32 n_objs = 0, nb = clib_mem_slab_layout (nm->class_size[c], max_nb, &n_objs);

      if (nb == 0)
	{
	  h->max_class = c - 1;
	  break;
	}

      h->slab_blocks[c] = nb;
      h->slab_n_objs[c] = n_objs;
    }
}

/* process-wide registry of heaps, used to find the heap of an object */
static_always_inline void
clib_mem_registry_change_begin (clib_mem_heap_main_t *nm)
{
  __atomic_store_n (&nm->seq, nm->seq + 1, __ATOMIC_RELAXED);
  __atomic_thread_fence (__ATOMIC_RELEASE);
}

static_always_inline void
clib_mem_registry_change_end (clib_mem_heap_main_t *nm)
{
  __atomic_store_n (&nm->seq, nm->seq + 1, __ATOMIC_RELEASE);
}

/* a lookup may read the entry meanwhile, it then starts again */
static_always_inline void
clib_mem_registry_entry_set (clib_mem_registry_entry_t *e, clib_mem_registry_entry_t v)
{
  __atomic_store_n (&e->start, v.start, __ATOMIC_RELAXED);
  __atomic_store_n (&e->end, v.end, __ATOMIC_RELAXED);
  __atomic_store_n (&e->heap, v.heap, __ATOMIC_RELAXED);
}

static void
clib_mem_registry_add (clib_mem_heap_t *h)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  clib_mem_registry_entry_t e = {
    .start = h->data,
    .end = h->data + ((uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ),
    .heap = h,
  };
  clib_mem_registry_entry_t *new_heaps = 0;
  u32 i;

  clib_mem_lock_raw (&nm->lock);

  /* the old array is never freed, a lookup may still read it; arrays double,
   * so all old ones together are smaller than the current one */
  if (nm->n_heaps == nm->max_heaps)
    {
      u32 n = clib_max (64, nm->max_heaps * 2);
      clib_mem_registry_entry_t *heaps = clib_mem_vm_alloc (n * sizeof (heaps[0]));

      if (heaps == 0)
	clib_panic ("cannot grow heap registry");
      if (nm->heaps)
	clib_memcpy_fast (heaps, nm->heaps, nm->n_heaps * sizeof (heaps[0]));
      new_heaps = heaps;
      nm->max_heaps = n;
    }

  /* array and number of heaps change together, a lookup must not use the
   * new number with the old array */
  clib_mem_registry_change_begin (nm);
  if (new_heaps)
    __atomic_store_n (&nm->heaps, new_heaps, __ATOMIC_RELEASE);

  for (i = nm->n_heaps; i > 0 && nm->heaps[i - 1].start > e.start; i--)
    clib_mem_registry_entry_set (nm->heaps + i, nm->heaps[i - 1]);
  clib_mem_registry_entry_set (nm->heaps + i, e);
  __atomic_store_n (&nm->n_heaps, nm->n_heaps + 1, __ATOMIC_RELAXED);
  clib_mem_registry_change_end (nm);

  h->id = ++nm->last_heap_id;

  clib_mem_unlock_raw (&nm->lock);
}

static void
clib_mem_registry_del (clib_mem_heap_t *h)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;

  clib_mem_lock_raw (&nm->lock);

  for (u32 i = 0; i < nm->n_heaps; i++)
    if (nm->heaps[i].heap == h)
      {
	clib_mem_registry_change_begin (nm);
	for (u32 j = i + 1; j < nm->n_heaps; j++)
	  clib_mem_registry_entry_set (nm->heaps + j - 1, nm->heaps[j]);
	__atomic_store_n (&nm->n_heaps, nm->n_heaps - 1, __ATOMIC_RELAXED);
	clib_mem_registry_change_end (nm);
	break;
      }

  clib_mem_unlock_raw (&nm->lock);
}

/* heap creation */
static clib_mem_heap_t *
clib_mem_create_heap_internal (clib_mem_create_heap_args_t *a)
{
  clib_mem_main_t *mm = &clib_mem_main;
  void *base = a->base;
  uword size = a->size;
  clib_mem_page_sz_t log2_page_sz = a->log2_page_sz;
  char *name = a->name ? a->name : "";
  u32 n_blocks, n_segs, n_meta, n_arenas = 1, log2_seg_blocks, meta_segs, ca;
  u32 n_seg_words, n_thp_words = 0, log2_thp_sz, log2_thp_blocks = 0;
  u8 log2_align = 0;
  uword off, arenas_off, blocks_off, seg_off, bmp_off, bsegs_off, runs_off, thp_off;
  uword meta_bytes, bsegs_words;
  u64 *bsegs;
  int self_mapped = base == 0, segmented, collapse, populate_errno = 0;
  clib_mem_heap_t *h;
  u8 *data, *end;
  uword n;

  clib_mem_classes_init ();

  if (self_mapped)
    {
      log2_page_sz = clib_mem_log2_page_size_validate (log2_page_sz);
      size = round_pow2 (size, clib_mem_page_bytes (log2_page_sz));

      /* segments aligned, so their ranges can be collapsed and huge objects
       * aligned to more than a block start at a segment */
      if (size >= 1ULL << clib_mem_log2_min_segmented_heap_sz)
	log2_align = CLIB_MEM_LOG2_MIN_SEG_SZ;

      base = clib_mem_vm_map_internal (0, log2_page_sz, size, -1, log2_align, 0, name);

      if (base == CLIB_MEM_VM_MAP_FAILED)
	return 0;

#ifdef __linux__
      /* kernels before Linux 5.14 can't, the pages are then faulted in as
       * they are used */
      if (a->populate && madvise (base, size, MADV_POPULATE_WRITE))
	populate_errno = errno;
#endif
    }
  else
    log2_page_sz = clib_mem_vm_get_log2_page_size_at (base);

  data = (u8 *) round_pow2 (pointer_to_uword (base), clib_mem_block_sz);
  end = (u8 *) round_down_pow2 (pointer_to_uword (base) + size, clib_mem_block_sz);
  n = end > data ? (end - data) >> CLIB_MEM_LOG2_BLOCK_SZ : 0;

  if (n > clib_mem_max_heap_blocks)
    {
      if (self_mapped)
	clib_mem_vm_unmap (base);
      return 0;
    }

  n_blocks = n;

  segmented =
    self_mapped && n_blocks >= 1U << (clib_mem_log2_min_segmented_heap_sz - CLIB_MEM_LOG2_BLOCK_SZ);

  if (segmented)
    {
      log2_seg_blocks = clib_max (CLIB_MEM_LOG2_MIN_SEG_SZ, log2_page_sz) - CLIB_MEM_LOG2_BLOCK_SZ;
      if (a->numa && count_set_bits (mm->numa_node_bitmap) > 1 &&
	  n_blocks >> (log2_seg_blocks + clib_mem_log2_min_segs_per_arena) >=
	    count_set_bits (mm->numa_node_bitmap))
	n_arenas = count_set_bits (mm->numa_node_bitmap);
    }
  else
    log2_seg_blocks = max_log2 (clib_max (n_blocks, 1));

  n_segs = (n_blocks + (1U << log2_seg_blocks) - 1) >> log2_seg_blocks;
  n_seg_words = clib_mem_bmp_n_words (n_segs);

  /* ranges of hugepage size are made of pages and are part of a segment,
   * the size is 0 if the kernel has no transparent hugepages */
  log2_thp_sz = clib_mem_heap_main.log2_thp_sz;
  collapse = a->collapse && segmented && log2_page_sz == mm->log2_page_sz &&
	     log2_thp_sz > log2_page_sz && log2_thp_sz <= CLIB_MEM_LOG2_MIN_SEG_SZ;
  if (collapse)
    {
      log2_thp_blocks = log2_thp_sz - CLIB_MEM_LOG2_BLOCK_SZ;
      n_thp_words = clib_mem_bmp_n_words (n_blocks >> log2_thp_blocks);
    }

  off = sizeof (clib_mem_heap_t) + strlen (name) + 1;
  arenas_off = off = round_pow2 (off, CLIB_CACHE_LINE_BYTES);
  off += n_arenas * sizeof (clib_mem_arena_t);
  blocks_off = off;
  off += (uword) n_blocks * sizeof (clib_mem_block_t);
  seg_off = off;
  off += 3 * n_segs;
  bmp_off = off = round_pow2 (off, sizeof (u64));
  off += (n_arenas * CLIB_MEM_N_SEG_KINDS + 1) * n_seg_words * sizeof (u64);
  bsegs_off = off;
  off += (uword) n_arenas * CLIB_MEM_N_SEG_KINDS * CLIB_MEM_N_BUCKETS * n_seg_words * sizeof (u64);
  runs_off = off;
  off += n_segs * sizeof (clib_mem_seg_runs_t);
  thp_off = off = round_pow2 (off, sizeof (u64));
  off += n_thp_words * sizeof (u64);
  n_meta = round_pow2 (off, clib_mem_block_sz) >> CLIB_MEM_LOG2_BLOCK_SZ;

  if (n_meta >= n_blocks)
    {
      if (self_mapped)
	clib_mem_vm_unmap (base);
      return 0;
    }

  clib_mem_unpoison (data, (uword) n_meta << CLIB_MEM_LOG2_BLOCK_SZ);
  clib_memset (data, 0, blocks_off);

  h = (clib_mem_heap_t *) data;
  h->base = base;
  h->size = size;
  h->data = data;
  h->blocks = (clib_mem_block_t *) (data + blocks_off);
  h->arenas = (clib_mem_arena_t *) (data + arenas_off);
  h->seg_state = data + seg_off;
  h->seg_numa = data + seg_off + n_segs;
  h->seg_kind = data + seg_off + 2 * n_segs;
  h->seg_free_bmp = (u64 *) (data + bmp_off);
  h->seg_runs = (clib_mem_seg_runs_t *) (data + runs_off);
  h->thp_bmp = (u64 *) (data + thp_off);
  clib_memset (h->thp_bmp, 0, n_thp_words * sizeof (u64));
  h->log2_thp_blocks = log2_thp_blocks;
  h->collapse_seg = ~0;
  h->n_blocks = n_blocks;
  h->n_segs = n_segs;
  h->n_seg_words = n_seg_words;
  h->n_meta_blocks = n_meta;
  h->log2_seg_blocks = log2_seg_blocks;
  h->n_arenas = n_arenas;
  clib_mem_heap_slab_init (h);

  /* largest large run request, bigger ones are huge */
  if (n_segs > 1)
    h->top_bucket = clib_mem_bucket_index_round_up (1U << (log2_seg_blocks - 1));
  else
    h->top_bucket = clib_mem_bucket_index_round_up (clib_mem_max_run (h));

  /* smallest run of the top bucket */
  h->top_run = h->top_bucket;
  if (h->top_bucket >= 4)
    {
      u32 l = (h->top_bucket >> 2) + 1;
      h->top_run = (1U << l) + ((h->top_bucket & 3) << (l - 2));
    }

  ASSERT (clib_mem_bucket_index (h->top_run) == h->top_bucket);
  ASSERT (h->top_run == 0 || clib_mem_bucket_index (h->top_run - 1) < h->top_bucket);

  h->log2_page_sz = log2_page_sz;
  h->locked = !a->unlocked;
  h->unmap_on_destroy = self_mapped;
  h->numa = n_arenas > 1;
  h->return_pages = self_mapped && log2_page_sz == mm->log2_page_sz && !a->no_return_pages;
  h->thread_cache = segmented && !a->unlocked && a->thread_cache;
  h->collapse = collapse;
  h->populated = self_mapped && a->populate && populate_errno == 0;
  strcpy (h->name, name);

  bsegs = (u64 *) (data + bsegs_off);
  bsegs_words = (uword) CLIB_MEM_N_BUCKETS * n_seg_words;

  for (u32 i = 0, numa = 0; i < n_arenas; i++)
    {
      clib_mem_arena_t *a = h->arenas + i;

      if (h->numa)
	{
	  while ((mm->numa_node_bitmap & (1ULL << numa)) == 0)
	    numa++;
	  h->numa_to_arena[numa] = i;
	  a->numa_node = numa++;
	}

      a->index = i;

      for (u32 k = 0; k < CLIB_MEM_N_SEG_KINDS; k++)
	{
	  a->last_run[k] = clib_mem_list_end;
	  a->exhausted_run[k] = ~0;
	  a->seg_bmp[k] = h->seg_free_bmp + (1 + i * CLIB_MEM_N_SEG_KINDS + k) * n_seg_words;
	  clib_memset (a->seg_bmp[k], 0, n_seg_words * sizeof (u64));
	  a->bucket_segs[k] = bsegs + (uword) (i * CLIB_MEM_N_SEG_KINDS + k) * bsegs_words;
	  clib_memset (a->bucket_segs[k], 0, bsegs_words * sizeof (u64));
	}
    }

  for (u32 i = 0; i < n_segs; i++)
    {
      clib_mem_seg_runs_t *sr = h->seg_runs + i;
      sr->bucket_bmp[0] = sr->bucket_bmp[1] = 0;
      for (u32 j = 0; j < CLIB_MEM_N_BUCKETS; j++)
	sr->bucket_head[j] = clib_mem_list_end;
    }

  for (u32 i = 0; i < n_segs; i++)
    {
      h->seg_state[i] = CLIB_MEM_SEG_UNUSED;
      h->seg_numa[i] = clib_mem_seg_not_bound;
      h->seg_kind[i] = CLIB_MEM_SEG_KIND_SLAB;
    }

  clib_mem_bmp_set_first (h->seg_free_bmp, n_segs);
  h->n_pool_segs = n_segs;

  /* metadata lives in the first blocks, owned by the creator's arena */
  ca = clib_mem_numa_arena (h, os_get_numa_index ());
  meta_segs = ((n_meta - 1) >> log2_seg_blocks) + 1;

  for (u32 i = 0; i < meta_segs; i++)
    clib_mem_seg_set_used (h, i, ca);

  if (h->numa)
    clib_mem_seg_bind (h, 0, meta_segs, h->arenas[ca].numa_node);

  for (u32 i = 0; i < n_meta; i++)
    h->blocks[i] = (clib_mem_block_t) {
      .kind = CLIB_MEM_BLOCK_META,
      .arena = ca,
    };

  h->arenas[ca].n_segs = meta_segs;
  h->arenas[ca].meta_blocks = n_meta;

  if (clib_mem_seg_end (h, meta_segs - 1) > n_meta)
    clib_mem_run_insert (h, h->arenas + ca, n_meta, clib_mem_seg_end (h, meta_segs - 1) - n_meta);

  meta_bytes = (uword) n_meta << CLIB_MEM_LOG2_BLOCK_SZ;
  clib_mem_poison (data + meta_bytes, ((uword) n_blocks << CLIB_MEM_LOG2_BLOCK_SZ) - meta_bytes);

  clib_mem_registry_add (h);

  clib_mem_lock_raw (&clib_mem_heap_main.heaps_lock);

  if (mm->heaps)
    {
      clib_mem_heap_t *old = clib_mem_get_heap ();
      clib_mem_set_heap (mm->main_heap);
      vec_add1 (mm->heaps, h);
      clib_mem_set_heap (old);
    }

  clib_mem_unlock_raw (&clib_mem_heap_main.heaps_lock);

  return h;
}

/* Initialize CLIB heap based on memory/size given by user.
   Set memory to 0 and CLIB will try to allocate its own heap. */
static void *
clib_mem_init_internal (clib_mem_init_ex_args_t *a)
{
  clib_mem_heap_t *h;

  clib_mem_main_init ();

  h = clib_mem_create_heap_internal (&(clib_mem_create_heap_args_t) {
    .base = a->base_addr,
    .size = a->memory_size,
    .log2_page_sz = a->log2_page_sz,
    .name = "main heap",
    .thread_cache = !a->no_thread_cache,
    .numa = 1,
    .no_return_pages = a->no_return_pages,
    .collapse = !a->no_collapse,
    .populate = a->populate,
  });
  if (h == 0)
    return 0;

  ASSERT (clib_mem_main.main_heap == 0);
  ASSERT (clib_mem_main.heaps == 0);
  clib_mem_main.main_heap = h;
  clib_mem_main.heaps = 0;
  clib_mem_thread_init ();
  clib_mem_set_heap (h);
  vec_add1 (clib_mem_main.heaps, h);
  clib_mem_main.alloc_free_intercept = a->alloc_free_intercept;

  return h;
}

__clib_export void *
clib_mem_init (void *memory, uword memory_size)
{
  return clib_mem_init_internal (&(clib_mem_init_ex_args_t) {
    .base_addr = memory,
    .memory_size = memory_size,
    .log2_page_sz = CLIB_MEM_PAGE_SZ_DEFAULT,
  });
}

__clib_export void *
clib_mem_init_ex (clib_mem_init_ex_args_t *a)
{
  return clib_mem_init_internal (a);
}

__clib_export void
clib_mem_destroy (void)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  clib_mem_main_t *mm = &clib_mem_main;
  clib_mem_heap_t *heap = clib_mem_main.main_heap;

  if (heap == clib_mem_trace_get_current_heap ())
    clib_mem_trace_heap (heap, 0);

  for (u32 i = vec_len (clib_mem_main.heaps); i > 0; i--)
    clib_mem_destroy_heap (clib_mem_main.heaps[i - 1]);

  clib_mem_set_heap (0);
  clib_mem_main.main_heap = 0;
  mm->alloc_free_intercept = 0;

  clib_mem_threads_reset ();

  clib_mem_lock_raw (&nm->lock);
  if (nm->slot_bmp)
    clib_memset (nm->slot_bmp, 0, nm->n_slot_words * sizeof (u64));
  clib_mem_unlock_raw (&nm->lock);
}

__clib_export clib_mem_heap_t *
clib_mem_create_heap_ex (clib_mem_create_heap_args_t *args)
{
  clib_mem_create_heap_args_t a = *args;
  clib_mem_heap_t *h;

  if (a.log2_page_sz == CLIB_MEM_PAGE_SZ_UNKNOWN)
    a.log2_page_sz = clib_mem_get_log2_page_size ();

  h = clib_mem_create_heap_internal (&a);

  if (h)
    {
      clib_mem_log (h, CLIB_MEM_LOG_LEVEL_INFO, "created, size %U, page size %U",
		    format_memory_size, h->size, format_log2_page_size, h->log2_page_sz);
      clib_mem_slow_path_end (h);
    }
  else
    clib_mem_log (0, CLIB_MEM_LOG_LEVEL_WARN, "cannot create heap '%s' of size %U",
		  a.name ? a.name : "", format_memory_size, a.size);

  return h;
}

__clib_export clib_mem_heap_t *
clib_mem_create_heap (void *base, uword size, int is_locked, char *fmt, ...)
{
  clib_mem_heap_t *h;
  char *name;
  u8 *s = 0;

  if (fmt == 0)
    {
      name = "";
    }
  else if (strchr (fmt, '%'))
    {
      va_list va;
      va_start (va, fmt);
      s = va_format (0, fmt, &va);
      vec_add1 (s, 0);
      va_end (va);
      name = (char *) s;
    }
  else
    name = fmt;

  h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .base = base,
    .size = size,
    .name = name,
    .unlocked = !is_locked,
  });
  vec_free (s);
  return h;
}

__clib_export void
clib_mem_destroy_heap (clib_mem_heap_t *h)
{
  clib_mem_log (h, CLIB_MEM_LOG_LEVEL_INFO, "destroyed");

  if (h == clib_mem_trace_get_current_heap ())
    clib_mem_trace_heap (h, 0);

  clib_mem_lock_raw (&clib_mem_heap_main.heaps_lock);

  for (u32 i = 0; i < vec_len (clib_mem_main.heaps); i++)
    if (clib_mem_main.heaps[i] == h)
      {
	vec_del1 (clib_mem_main.heaps, i);
	if (vec_len (clib_mem_main.heaps) == 0)
	  vec_free (clib_mem_main.heaps);
	break;
      }

  clib_mem_unlock_raw (&clib_mem_heap_main.heaps_lock);

  clib_mem_registry_del (h);
  h->id = 0;

  if (h->unmap_on_destroy)
    clib_mem_vm_unmap (h->base);
}

__clib_export __clib_flatten void *
clib_mem_get_heap_base (clib_mem_heap_t *h)
{
  return h->base;
}

__clib_export __clib_flatten uword
clib_mem_get_heap_size (clib_mem_heap_t *heap)
{
  return heap->size;
}

void
clib_mem_heap_set_trace (clib_mem_heap_t *h, int enabled)
{
  h->traced = (enabled != 0);
}
