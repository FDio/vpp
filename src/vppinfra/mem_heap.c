/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <sys/mman.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#include <linux/mempolicy.h>
#endif
#include <vppinfra/mem_heap_internal.h>
#ifndef MADV_COLLAPSE
#define MADV_COLLAPSE 25
#endif
#include <vppinfra/vector/compress.h>

clib_mem_heap_main_t clib_mem_heap_main;
static pthread_once_t clib_mem_key_once = PTHREAD_ONCE_INIT;

static const u8 clib_mem_iota[CLIB_MEM_SLAB_MAX_OBJS] = {
#define _(i)                                                                                       \
  (i), (i) + 1, (i) + 2, (i) + 3, (i) + 4, (i) + 5, (i) + 6, (i) + 7, (i) + 8, (i) + 9, (i) + 10,  \
    (i) + 11, (i) + 12, (i) + 13, (i) + 14, (i) + 15,
  _ (0) _ (16) _ (32) _ (48) _ (64) _ (80) _ (96) _ (112) _ (128) _ (144) _ (160) _ (176) _ (192)
    _ (208) _ (224) _ (240)
#undef _
};

/* a thread which is not pinned may be preempted with the lock held, the
 * ones waiting for it then give the cpu up instead of spinning */
__clib_noinline void
clib_mem_lock_contended (clib_mem_lock_t *l)
{
  u32 n_spins = 0;
  u8 free;

  do
    {
      while (__atomic_load_n (&l->lock, __ATOMIC_RELAXED))
	if (++n_spins & pow2_mask (clib_mem_log2_spins_per_yield))
	  CLIB_PAUSE ();
	else
	  sched_yield ();

      free = 0;
    }
  while (!__atomic_compare_exchange_n (&l->lock, &free, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
}

/* n is taken, n_missed of it had to be taken from what was given back, and
 * n_left stays kept; returns 1 each time as much was taken as may be kept,
 * and not less than was kept, with how much was kept all that time and not
 * needed */
static_always_inline int
clib_mem_keep_take (clib_mem_keep_t *kp, u32 n, u32 n_missed, u32 n_left, u32 fixed, u32 limit,
		    u32 *not_needed)
{
  kp->credit = clib_min (kp->credit + n_missed, limit);
  kp->low = clib_min (kp->low, n_left);
  kp->n_taken += n;

  if (kp->n_taken <= clib_max (fixed + kp->credit, kp->n_kept))
    return 0;

  *not_needed = kp->low;
  kp->credit -= clib_min (kp->credit, kp->low);
  kp->n_taken = 0;
  kp->low = kp->n_kept = n_left;
  return 1;
}

static_always_inline void
clib_mem_arena_not_exhausted (clib_mem_arena_t *a)
{
  a->exhausted_run[CLIB_MEM_SEG_KIND_SLAB] = a->exhausted_run[CLIB_MEM_SEG_KIND_LARGE] = ~0;
}

/* size must not exceed CLIB_MEM_MAX_SMALL_SZ and align must be below block
 * size */
static_always_inline u32
clib_mem_size_to_class (uword size, uword align)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  u32 c, l, quarter;

  if (size <= 1024)
    c = nm->class_by_16[(size + 15) >> 4];
  else
    {
      /* 4 classes per power of 2, the first one above 1024 is class 20 */
      l = min_log2 (size - 1);
      quarter = ((size - 1) >> (l - 2)) & 3;
      c = 20 + ((l - 10) << 2) + quarter;
    }

  /* an alignment which is not a power of 2 is rounded up to one */
  if (align > 16)
    c = nm->align_class[max_log2 (align) - 5][c];

  return c;
}

static clib_mem_heap_t *
clib_mem_registry_find (void *p)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  clib_mem_heap_t *h;
  u32 seq;

  do
    {
      clib_mem_registry_entry_t *heaps;
      u32 lo = 0, hi;

      while ((seq = __atomic_load_n (&nm->seq, __ATOMIC_ACQUIRE)) & 1)
	CLIB_PAUSE ();

      heaps = __atomic_load_n (&nm->heaps, __ATOMIC_ACQUIRE);
      hi = __atomic_load_n (&nm->n_heaps, __ATOMIC_ACQUIRE);
      h = 0;

      /* the array may be an old one which is too short for the number */
      if (__atomic_load_n (&nm->seq, __ATOMIC_ACQUIRE) != seq)
	continue;

      while (lo < hi)
	{
	  u32 mid = (lo + hi) >> 1;
	  if (__atomic_load_n (&heaps[mid].start, __ATOMIC_RELAXED) <= (u8 *) p)
	    lo = mid + 1;
	  else
	    hi = mid;
	}

      if (lo && (u8 *) p < __atomic_load_n (&heaps[lo - 1].end, __ATOMIC_RELAXED))
	h = __atomic_load_n (&heaps[lo - 1].heap, __ATOMIC_RELAXED);

      __atomic_thread_fence (__ATOMIC_ACQUIRE);
    }
  while (__atomic_load_n (&nm->seq, __ATOMIC_RELAXED) != seq);

  return h;
}

static __clib_noinline clib_mem_heap_t *
clib_mem_heap_find_slow (void *p)
{
  clib_mem_heap_t *h = clib_mem_thread_main.active_heap;

  if (h && clib_mem_heap_contains (h, p))
    return h;

  h = clib_mem_main.main_heap;
  if (h && clib_mem_heap_contains (h, p))
    return h;

  h = clib_mem_registry_find (p);
  if (h == 0)
    clib_panic ("%p is not a heap object", p);

  return h;
}

static_always_inline clib_mem_heap_t *
clib_mem_heap_find (clib_mem_heap_t *h, void *p)
{
  if (PREDICT_TRUE (h && clib_mem_heap_contains (h, p)))
    return h;
  return clib_mem_heap_find_slow (p);
}

/* segments */

/* small heaps have no room to keep slabs and large runs apart */
static_always_inline int
clib_mem_has_kinds (clib_mem_heap_t *h)
{
  return h->n_segs >= clib_mem_min_segs_for_kinds;
}

void
clib_mem_seg_bind (clib_mem_heap_t *h, u32 seg, u32 n_segs, u8 numa_node)
{
#ifdef __linux__
  u32 first = clib_mem_seg_first (h, seg), end = clib_mem_seg_end (h, seg + n_segs - 1);
  u64 mask = 1ULL << numa_node;
  void *addr = clib_mem_block_addr (h, first);
  uword len = (uword) (end - first) << CLIB_MEM_LOG2_BLOCK_SZ;

  if (syscall (__NR_mbind, addr, len, MPOL_PREFERRED, &mask, 64 + 1, MPOL_MF_MOVE) != 0)
    {
      __atomic_store_n (&h->bind_errno, errno, __ATOMIC_RELAXED);
      __atomic_fetch_add (&h->n_bind_failures, 1, __ATOMIC_RELAXED);
      clib_mem_thread_main.bind_failed = 1;

      /* still where they were, the next owner tries again */
      return;
    }
#endif
  for (u32 i = seg; i < seg + n_segs; i++)
    h->seg_numa[i] = numa_node;
}

/* binding walks the pages of the segments, so the ones at the start which
 * are on the node already are left out */
static void
clib_mem_segs_bind (clib_mem_heap_t *h, u32 seg, u32 n_segs, u8 numa_node)
{
  for (u32 i = 0; i < n_segs; i++)
    if (h->seg_numa[seg + i] != numa_node)
      {
	clib_mem_seg_bind (h, seg + i, n_segs - i, numa_node);
	return;
      }
}

static int
clib_mem_seg_return_pages (clib_mem_heap_t *h, u32 seg, u32 n_segs)
{
#ifdef __linux__
  u32 first = clib_mem_seg_first (h, seg), end = clib_mem_seg_end (h, seg + n_segs - 1);

  if (__atomic_load_n (&h->return_pages, __ATOMIC_RELAXED) == 0)
    return 0;

  if (madvise (clib_mem_block_addr (h, first), (uword) (end - first) << CLIB_MEM_LOG2_BLOCK_SZ,
	       MADV_DONTNEED) == 0)
    return 1;

  __atomic_store_n (&h->return_errno, errno, __ATOMIC_RELAXED);
  __atomic_fetch_add (&h->n_return_failures, 1, __ATOMIC_RELAXED);
  clib_mem_thread_main.return_failed = 1;

  /* the kernel can't drop these pages, e.g. locked ones, also next time */
  if (errno == EINVAL)
    __atomic_store_n (&h->return_pages, 0, __ATOMIC_RELAXED);
#endif
  return 0;
}

static void
clib_mem_seg_set_free (clib_mem_heap_t *h, u32 seg, int returned)
{
  u32 first = clib_mem_seg_first (h, seg), end = clib_mem_seg_end (h, seg);
  uword seg_bytes = (uword) (end - first) << CLIB_MEM_LOG2_BLOCK_SZ;

  h->seg_state[seg] = returned ? CLIB_MEM_SEG_RETURNED : CLIB_MEM_SEG_FREE;
  h->n_free_resident += !returned;
  h->n_pool_segs++;
  clib_mem_bmp_set (h->seg_free_bmp, seg);
  __atomic_store_n (&h->pool_epoch, h->pool_epoch + 1, __ATOMIC_RELAXED);
  if (returned)
    __atomic_store_n (&h->returned_bytes, h->returned_bytes + seg_bytes, __ATOMIC_RELAXED);

  /* also after collapsing was turned off, ranges collapsed before count */
  if (returned && h->log2_thp_blocks)
    for (u32 i = first >> h->log2_thp_blocks; i < end >> h->log2_thp_blocks; i++)
      clib_mem_bmp_clear (h->thp_bmp, i);
}

/* the segment leaves the pool if it is there */
static void
clib_mem_seg_set_state (clib_mem_heap_t *h, u32 seg, u8 state)
{
  u32 first = clib_mem_seg_first (h, seg), end = clib_mem_seg_end (h, seg);
  uword seg_bytes = (uword) (end - first) << CLIB_MEM_LOG2_BLOCK_SZ;

  if (h->seg_state[seg] == CLIB_MEM_SEG_RETURNED)
    __atomic_store_n (&h->returned_bytes, h->returned_bytes - seg_bytes, __ATOMIC_RELAXED);
  h->n_free_resident -= h->seg_state[seg] == CLIB_MEM_SEG_FREE;
  h->n_pool_segs -= clib_mem_bmp_is_set (h->seg_free_bmp, seg);
  h->seg_state[seg] = state;
  clib_mem_bmp_clear (h->seg_free_bmp, seg);
}

/* how many free segments the pool keeps with their pages */
static_always_inline u32
clib_mem_seg_keep_max (clib_mem_heap_t *h)
{
  u32 n_used = h->n_segs - h->n_pool_segs;

  return clib_max (n_used >> clib_mem_log2_keep_ratio, clib_mem_min_resident_segs) +
	 h->seg_keep.credit;
}

/* the pages of a segment which is not in the pool go back to the kernel; the
 * caller may hold an arena lock, so a thread which holds no lock does it */
static void
clib_mem_seg_queue_return (clib_mem_heap_t *h, u32 seg)
{
  clib_mem_seg_set_state (h, seg, CLIB_MEM_SEG_RETURN_QUEUED);
  __atomic_store_n (&h->n_returning, h->n_returning + 1, __ATOMIC_RELAXED);
  __atomic_store_n (&h->n_return_queued, h->n_return_queued + 1, __ATOMIC_RELAXED);
}

/* a segment is taken, from the pool unless its state only changes */
void
clib_mem_seg_set_used (clib_mem_heap_t *h, u32 seg, u8 state)
{
  int from_pool = clib_mem_bmp_is_set (h->seg_free_bmp, seg);
  int resident = h->seg_state[seg] == CLIB_MEM_SEG_FREE;
  u32 n_missed = 0, n_max, low;

  if (from_pool && !resident && h->n_released_segs)
    n_missed = 1;

  clib_mem_seg_set_state (h, seg, state);

  if (!from_pool)
    return;

  h->n_released_segs -= n_missed;

  /* a segment which had its pages is taken again, the heap doesn't grow */
  if (__atomic_load_n (&h->collapse, __ATOMIC_RELAXED) && !resident &&
      __atomic_load_n (&h->collapse_budget, __ATOMIC_RELAXED) < clib_mem_collapse_checks_per_trim)
    __atomic_fetch_add (&h->collapse_budget, clib_mem_collapse_per_seg, __ATOMIC_RELAXED);
  n_max = clib_mem_seg_keep_max (h) - h->seg_keep.credit;

  if (PREDICT_TRUE (clib_mem_keep_take (&h->seg_keep, 1, n_missed, h->n_free_resident, n_max,
					h->n_segs, &low) == 0))
    return;

  /* nothing was missed while segments were left over, and those go */
  if (low)
    h->n_released_segs = 0;

  n_max = clib_mem_seg_keep_max (h);

  for (u32 i = 0; i < h->n_segs && h->n_free_resident > n_max && h->return_pages; i++)
    if (h->seg_state[i] == CLIB_MEM_SEG_FREE && i != h->collapse_seg)
      clib_mem_seg_queue_return (h, i);
}

/* k segments which are no longer used go to the pool; those which the pool
 * doesn't keep give their pages back to the kernel first */
static void
clib_mem_segs_free (clib_mem_heap_t *h, u32 seg, u32 k)
{
  clib_mem_lock (h, &h->lock);

  for (u32 i = seg; i < seg + k; i++)
    /* pages which a collapse fills in would stay in a returned segment */
    if (h->return_pages && i != h->collapse_seg && h->n_free_resident >= clib_mem_seg_keep_max (h))
      {
	clib_mem_seg_queue_return (h, i);
	h->n_released_segs++;
      }
    else
      clib_mem_seg_set_free (h, i, 0);

  clib_mem_unlock (h, &h->lock);
}

__clib_noinline void
clib_mem_return_queued_slow (clib_mem_heap_t *h)
{
  clib_mem_lock (h, &h->lock);

  for (u32 seg = 0; seg < h->n_segs && h->n_return_queued; seg++)
    {
      u32 n = 1;
      int returned;

      if (h->seg_state[seg] != CLIB_MEM_SEG_RETURN_QUEUED)
	continue;

      while (seg + n < h->n_segs && h->seg_state[seg + n] == CLIB_MEM_SEG_RETURN_QUEUED)
	n++;

      for (u32 i = seg; i < seg + n; i++)
	h->seg_state[i] = CLIB_MEM_SEG_RETURNING;

      __atomic_store_n (&h->n_return_queued, h->n_return_queued - n, __ATOMIC_RELAXED);
      clib_mem_unlock (h, &h->lock);

      returned = clib_mem_seg_return_pages (h, seg, n);

      clib_mem_lock (h, &h->lock);

      for (u32 i = seg; i < seg + n; i++)
	clib_mem_seg_set_free (h, i, returned);

      __atomic_store_n (&h->n_returning, h->n_returning - n, __ATOMIC_RELAXED);
      seg += n - 1;
    }

  clib_mem_unlock (h, &h->lock);
}

uword
clib_mem_heap_thp_bytes (clib_mem_heap_t *h)
{
  uword n = 0;

  /* a heap which never collapsed has no range size */
  if (h->log2_thp_blocks == 0)
    return 0;

  clib_mem_lock (h, &h->lock);

  for (u32 i = 0; i < clib_mem_bmp_n_words (h->n_blocks >> h->log2_thp_blocks); i++)
    n += count_set_bits (h->thp_bmp[i]);

  clib_mem_unlock (h, &h->lock);

  return n << (h->log2_thp_blocks + CLIB_MEM_LOG2_BLOCK_SZ);
}

/* collapses dense ranges of used segments to transparent hugepages, a few
 * per call since each one copies up to a hugepage, starting after the last range
 * of the call before; the segment being collapsed
 * may be freed meanwhile, but not returned */
static void
clib_mem_heap_collapse (clib_mem_heap_t *h, u32 max_collapsed, u32 max_checked)
{
  u32 log2_thp_blocks = h->log2_thp_blocks, log2_thp_sz = log2_thp_blocks + CLIB_MEM_LOG2_BLOCK_SZ;
  u32 n_ranges = h->n_blocks >> log2_thp_blocks, n_collapsed = 0, n_checked = 0;
  u32 n_pages = 1U << (log2_thp_sz - clib_mem_main.log2_page_sz);
  u8 resident[1 << (CLIB_MEM_LOG2_MIN_SEG_SZ - CLIB_MEM_LOG2_BLOCK_SZ)];
  int rv, err = 0;

  for (u32 i = 0; i < n_ranges && n_collapsed < max_collapsed && n_checked < max_checked; i++)
    {
      u32 r, seg, n_missing = 0;
      void *addr;
      int skip;

      /* next range of a used segment which is not collapsed yet */
      clib_mem_lock (h, &h->lock);

      do
	{
	  r = h->collapse_next;
	  seg = (r << log2_thp_blocks) >> h->log2_seg_blocks;
	  h->collapse_next = r + 1 < n_ranges ? r + 1 : 0;
	  skip = clib_mem_bmp_is_set (h->thp_bmp, r) || h->seg_state[seg] >= CLIB_MEM_SEG_FREE;
	}
      while (skip && ++i < n_ranges);

      clib_mem_unlock (h, &h->lock);

      if (skip)
	break;

      addr = clib_mem_block_addr (h, r << log2_thp_blocks);
      n_checked++;

      if (mincore (addr, 1ULL << log2_thp_sz, resident))
	continue;

      for (u32 j = 0; j < n_pages; j++)
	n_missing += (resident[j] & 1) == 0;

      if (n_missing > n_pages >> clib_mem_log2_thp_max_missing)
	continue;

      clib_mem_lock (h, &h->lock);

      if (h->seg_state[seg] >= CLIB_MEM_SEG_FREE)
	{
	  clib_mem_unlock (h, &h->lock);
	  continue;
	}

      h->collapse_seg = seg;
      clib_mem_unlock (h, &h->lock);

      rv = madvise (addr, 1ULL << log2_thp_sz, MADV_COLLAPSE);
      if (rv)
	err = errno;

      clib_mem_lock (h, &h->lock);
      h->collapse_seg = ~0;
      if (rv == 0)
	clib_mem_bmp_set (h->thp_bmp, r);
      clib_mem_unlock (h, &h->lock);

      /* a range which can't be collapsed now must not keep the ones after
       * it from being tried; without hugepages no range can, the next trim
       * tries again */
      if (rv && (err == EINVAL || err == ENOMEM))
	break;

      n_collapsed += rv == 0;
    }

  if (n_collapsed)
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_DEBUG, "collapsed %U, %U in transparent hugepages",
		  format_memory_size, (uword) n_collapsed << log2_thp_sz, format_memory_size,
		  clib_mem_heap_thp_bytes (h));

  if (err == 0)
    return;

  /* kernel without MADV_COLLAPSE, or transparent hugepages disabled */
  if (err == EINVAL)
    {
      __atomic_store_n (&h->collapse, 0, __ATOMIC_RELAXED);
      clib_mem_log (h, CLIB_MEM_LOG_LEVEL_NOTICE,
		    "transparent hugepages not available, collapsing turned off");
    }
  else
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_DEBUG, "collapse failed: %s", strerror (err));
}

/* the main thread collapses as the heap grows, so no other thread waits for
 * the copies */
__clib_noinline void
clib_mem_heap_collapse_some (clib_mem_heap_t *h)
{
  u32 n;

  if (__atomic_exchange_n (&h->collapsing, 1, __ATOMIC_ACQUIRE))
    return;

  n =
    clib_min (__atomic_load_n (&h->collapse_budget, __ATOMIC_RELAXED), clib_mem_collapse_per_call);
  __atomic_fetch_sub (&h->collapse_budget, n, __ATOMIC_RELAXED);
  clib_mem_heap_collapse (h, n, n);
  __atomic_store_n (&h->collapsing, 0, __ATOMIC_RELEASE);
}

__clib_noinline void
clib_mem_log_failures_slow (clib_mem_heap_t *h, clib_mem_thread_main_t *tm)
{
  int bind_failed = tm->bind_failed, return_failed = tm->return_failed;

  tm->bind_failed = tm->return_failed = 0;

  if (bind_failed)
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_WARN, "numa binding failed: %s",
		  strerror (__atomic_load_n (&h->bind_errno, __ATOMIC_RELAXED)));

  if (return_failed == 0)
    return;

  if (__atomic_load_n (&h->return_pages, __ATOMIC_RELAXED))
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_WARN, "returning pages failed: %s",
		  strerror (__atomic_load_n (&h->return_errno, __ATOMIC_RELAXED)));
  else
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_NOTICE,
		  "pages can't be returned to the kernel, returning turned off");
}

static_always_inline int
clib_mem_run_is_whole_seg (clib_mem_heap_t *h, u32 s, u32 n)
{
  u32 seg = s >> h->log2_seg_blocks;
  return s == clib_mem_seg_first (h, seg) && s + n == clib_mem_seg_end (h, seg);
}

/* all runs which fit the largest possible request share the top bucket, so
 * splitting and merging them doesn't move them between buckets */
static_always_inline u32
clib_mem_run_bucket (clib_mem_heap_t *h, u32 n)
{
  return n >= h->top_run ? h->top_bucket : clib_mem_bucket_index (n);
}

/* length of the segment if s is its first block, 0 otherwise */
static_always_inline u32
clib_mem_seg_len_at (clib_mem_heap_t *h, u32 s)
{
  if (s & pow2_mask (h->log2_seg_blocks))
    return 0;
  return clib_min (1U << h->log2_seg_blocks, h->n_blocks - s);
}

static_always_inline u64 *
clib_mem_bucket_segs (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 k, u32 bi)
{
  return a->bucket_segs[k] + (uword) bi * h->n_seg_words;
}

void
clib_mem_run_insert (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 s, u32 n)
{
  u32 seg = s >> h->log2_seg_blocks, bi = clib_mem_run_bucket (h, n);
  clib_mem_seg_runs_t *sr = h->seg_runs + seg;
  u32 head = sr->bucket_head[bi], k = h->seg_kind[seg];

  h->blocks[s] = (clib_mem_block_t) {
    .n = n,
    .kind = CLIB_MEM_BLOCK_FREE,
    .is_head = 1,
    .size_class = bi,
    .arena = a->index,
    .next = head,
    .prev = clib_mem_list_end,
  };

  if (n > 1)
    h->blocks[s + n - 1] = (clib_mem_block_t) {
      .n = n - 1,
      .kind = CLIB_MEM_BLOCK_FREE,
      .arena = a->index,
    };

  if (head != clib_mem_list_end)
    h->blocks[head].prev = s;

  sr->bucket_head[bi] = s;
  clib_mem_bmp_set (sr->bucket_bmp, bi);
  clib_mem_bmp_set (a->seg_bmp[k], seg);
  clib_mem_bmp_set (clib_mem_bucket_segs (h, a, k, bi), seg);
  if (a->bucket_count[k][bi]++ == 0)
    clib_mem_bmp_set (a->bucket_bmp[k], bi);
  a->free_blocks += n;

  if (clib_mem_run_is_whole_seg (h, s, n))
    a->n_free_segs++;
}

static void
clib_mem_run_remove (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 s)
{
  clib_mem_block_t *b = h->blocks + s;
  u32 seg = s >> h->log2_seg_blocks, bi = b->size_class;
  clib_mem_seg_runs_t *sr = h->seg_runs + seg;
  u32 k = h->seg_kind[seg];

  if (a->last_run[k] == s)
    a->last_run[k] = clib_mem_list_end;

  if (b->prev != clib_mem_list_end)
    h->blocks[b->prev].next = b->next;
  else
    {
      sr->bucket_head[bi] = b->next;

      if (b->next == clib_mem_list_end)
	{
	  clib_mem_bmp_clear (sr->bucket_bmp, bi);
	  clib_mem_bmp_clear (clib_mem_bucket_segs (h, a, k, bi), seg);
	  if ((sr->bucket_bmp[0] | sr->bucket_bmp[1]) == 0)
	    clib_mem_bmp_clear (a->seg_bmp[k], seg);
	}
    }

  if (b->next != clib_mem_list_end)
    h->blocks[b->next].prev = b->prev;

  if (--a->bucket_count[k][bi] == 0)
    clib_mem_bmp_clear (a->bucket_bmp[k], bi);
  a->free_blocks -= b->n;

  if (clib_mem_run_is_whole_seg (h, s, b->n))
    a->n_free_segs--;
}

static_always_inline int
clib_mem_bucket_bmp_has (u64 *bmp, u32 bi)
{
  STATIC_ASSERT (CLIB_MEM_N_BUCKETS == 2 * CLIB_MEM_BMP_WORD_BITS, "two bitmap words expected");

  if (bi < CLIB_MEM_BMP_WORD_BITS)
    return (bmp[0] & ~pow2_mask (bi)) || bmp[1];
  return (bmp[1] & ~pow2_mask (bi - CLIB_MEM_BMP_WORD_BITS)) != 0;
}

static_always_inline u32
clib_mem_bucket_bmp_first (u64 *bmp, u32 bi)
{
  u64 m;

  if (bi < CLIB_MEM_BMP_WORD_BITS && (m = bmp[0] & ~pow2_mask (bi)))
    return count_trailing_zeros (m);
  m = bmp[1];
  if (bi >= CLIB_MEM_BMP_WORD_BITS)
    m &= ~pow2_mask (bi - CLIB_MEM_BMP_WORD_BITS);
  return CLIB_MEM_BMP_WORD_BITS + count_trailing_zeros (m);
}

/* first fitting run of the lowest segment, this keeps used memory at the
 * bottom so higher segments can go back to the pool; the lowest segment of
 * each fitting bucket is found in the bucket's segment bitmap, so segments
 * which only have smaller runs are not looked at */
static u32
clib_mem_bucket_find (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 bi, u32 k)
{
  u32 n_words = h->n_seg_words, seg = ~0;
  clib_mem_seg_runs_t *sr;

  for (u32 b = bi; b < CLIB_MEM_N_BUCKETS && clib_mem_bucket_bmp_has (a->bucket_bmp[k], b); b++)
    {
      u64 *bmp;

      b = clib_mem_bucket_bmp_first (a->bucket_bmp[k], b);
      bmp = clib_mem_bucket_segs (h, a, k, b);

      /* segments above the lowest one found so far are of no use */
      for (u32 w = 0; w < n_words; w++)
	if (bmp[w])
	  {
	    seg =
	      clib_min (seg, (w << CLIB_MEM_LOG2_BMP_WORD_BITS) + count_trailing_zeros (bmp[w]));
	    n_words = w + 1;
	  }
    }

  if (seg == ~0)
    return clib_mem_list_end;

  sr = h->seg_runs + seg;
  return sr->bucket_head[clib_mem_bucket_bmp_first (sr->bucket_bmp, bi)];
}

/* first run of the lowest segment which is in the bucket of want and at
 * least want long; runs of that bucket may be shorter, so the lists are
 * walked */
static u32
clib_mem_bucket_find_fit (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 want, u32 k)
{
  u32 bi = clib_mem_run_bucket (h, want);
  u64 *bmp = clib_mem_bucket_segs (h, a, k, bi);

  if (!clib_mem_bmp_is_set (a->bucket_bmp[k], bi))
    return clib_mem_list_end;

  for (u32 w = 0; w < h->n_seg_words; w++)
    for (u64 m = bmp[w]; m; m &= m - 1)
      {
	u32 seg = (w << CLIB_MEM_LOG2_BMP_WORD_BITS) + count_trailing_zeros (m);
	clib_mem_seg_runs_t *sr = h->seg_runs + seg;

	for (u32 s = sr->bucket_head[bi]; s != clib_mem_list_end; s = h->blocks[s].next)
	  if (h->blocks[s].n >= want)
	    return s;
      }

  return clib_mem_list_end;
}

static void
clib_mem_seg_release (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 s)
{
  u32 seg = s >> h->log2_seg_blocks;

  clib_mem_run_remove (h, a, s);
  a->n_segs--;
  clib_mem_segs_free (h, seg, 1);
}

typedef enum
{
  CLIB_MEM_SEG_PICK_RESIDENT,	  /* pages still mapped, on the node of the arena */
  CLIB_MEM_SEG_PICK_NOT_RESIDENT, /* never used or given back to the kernel */
  CLIB_MEM_SEG_PICK_ANY,
} clib_mem_seg_pick_t;

/* free segment from the bottom for long lived slabs, from the top for
 * transient large runs; resident pages of another node are not picked
 * first, binding would move them all although few may be used */
static u32
clib_mem_seg_pick (clib_mem_heap_t *h, u32 k, clib_mem_seg_pick_t pick, u8 numa_node)
{
  u32 n_words = clib_mem_bmp_n_words (h->n_segs);

  if (pick == CLIB_MEM_SEG_PICK_RESIDENT && h->n_free_resident == 0)
    return ~0;

  for (u32 i = 0; i < n_words; i++)
    {
      u32 w = k == CLIB_MEM_SEG_KIND_SLAB ? i : n_words - 1 - i;

      for (u64 m = h->seg_free_bmp[w]; m;)
	{
	  u32 b, seg;

	  if (k == CLIB_MEM_SEG_KIND_SLAB)
	    b = count_trailing_zeros (m);
	  else
	    b = CLIB_MEM_BMP_WORD_BITS - 1 - count_leading_zeros (m);

	  seg = (w << CLIB_MEM_LOG2_BMP_WORD_BITS) + b;
	  if (pick == CLIB_MEM_SEG_PICK_ANY)
	    return seg;
	  if (pick == CLIB_MEM_SEG_PICK_NOT_RESIDENT && h->seg_state[seg] != CLIB_MEM_SEG_FREE)
	    return seg;

	  if (pick == CLIB_MEM_SEG_PICK_RESIDENT && h->seg_state[seg] == CLIB_MEM_SEG_FREE &&
	      (!h->numa || h->seg_numa[seg] == numa_node))
	    return seg;

	  m &= ~(1ULL << b);
	}
    }

  return ~0;
}

static int
clib_mem_seg_acquire (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 k, clib_mem_seg_pick_t pick)
{
  u32 seg;

  clib_mem_lock (h, &h->lock);

  seg = clib_mem_seg_pick (h, k, pick, a->numa_node);

  if (seg != ~0)
    clib_mem_seg_set_used (h, seg, a->index);

  clib_mem_unlock (h, &h->lock);

  if (seg == ~0)
    return 0;

  if (h->numa && h->seg_numa[seg] != a->numa_node)
    clib_mem_seg_bind (h, seg, 1, a->numa_node);

  a->n_segs++;
  h->seg_kind[seg] = k;
  clib_mem_run_insert (h, a, clib_mem_seg_first (h, seg),
		       clib_mem_seg_end (h, seg) - clib_mem_seg_first (h, seg));
  return 1;
}

/* changes length of a free run in place, the head stays where it is */
static_always_inline void
clib_mem_run_resize (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 s, u32 n)
{
  clib_mem_block_t *b = h->blocks + s;
  u32 old = b->n, len;

  if (b->size_class != clib_mem_run_bucket (h, n))
    {
      u32 k = h->seg_kind[s >> h->log2_seg_blocks], last = a->last_run[k];
      clib_mem_run_remove (h, a, s);
      clib_mem_run_insert (h, a, s, n);
      a->last_run[k] = last;
      return;
    }

  len = clib_mem_seg_len_at (h, s);
  a->n_free_segs = a->n_free_segs + (n == len) - (old == len);
  a->free_blocks = a->free_blocks + n - old;
  b->n = n;

  if (n > 1)
    h->blocks[s + n - 1] = (clib_mem_block_t) {
      .n = n - 1,
      .kind = CLIB_MEM_BLOCK_FREE,
      .arena = a->index,
    };
}

/* head of the free run at old_s moves to s, inside its segment; the run
 * grows down or shrinks from the front */
static_always_inline void
clib_mem_run_move_head (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 old_s, u32 s)
{
  clib_mem_block_t *ob = h->blocks + old_s, *b = h->blocks + s;
  u32 n = old_s + ob->n - s, seg = s >> h->log2_seg_blocks;
  u32 bi = clib_mem_run_bucket (h, n), k = h->seg_kind[seg];

  if (bi != ob->size_class)
    {
      u32 last = a->last_run[k];

      clib_mem_run_remove (h, a, old_s);
      clib_mem_run_insert (h, a, s, n);
      if (last == old_s)
	a->last_run[k] = s;
      return;
    }

  a->free_blocks = a->free_blocks + n - ob->n;
  a->n_free_segs = a->n_free_segs + clib_mem_run_is_whole_seg (h, s, n) -
		   clib_mem_run_is_whole_seg (h, old_s, ob->n);
  *b = *ob;
  b->n = n;

  if (b->prev != clib_mem_list_end)
    h->blocks[b->prev].next = s;
  else
    h->seg_runs[seg].bucket_head[bi] = s;

  if (b->next != clib_mem_list_end)
    h->blocks[b->next].prev = s;

  h->blocks[s + n - 1] = (clib_mem_block_t) {
    .n = n - 1,
    .kind = CLIB_MEM_BLOCK_FREE,
    .arena = a->index,
  };

  if (a->last_run[k] == old_s)
    a->last_run[k] = s;
}

static void
clib_mem_run_free (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 s, u32 n)
{
  u32 seg = s >> h->log2_seg_blocks, e = s + n;
  u32 first = clib_mem_seg_first (h, seg), end = clib_mem_seg_end (h, seg);
  clib_mem_block_t *lb = h->blocks + s - 1, *rb = h->blocks + e;
  int left_free = s > first && lb->kind == CLIB_MEM_BLOCK_FREE;
  int right_free = e < end && rb->kind == CLIB_MEM_BLOCK_FREE;

  ASSERT (!right_free || rb->is_head);
  clib_mem_arena_not_exhausted (a);

  if (left_free)
    {
      if (right_free)
	{
	  e += rb->n;
	  clib_mem_run_remove (h, a, s + n);
	}

      s -= 1 + (lb->is_head ? 0 : lb->n);
      clib_mem_run_resize (h, a, s, e - s);
    }
  else if (right_free)
    {
      e += rb->n;
      clib_mem_run_move_head (h, a, s + n, s);
    }
  else
    clib_mem_run_insert (h, a, s, e - s);

  /* keep one spare free segment per arena, return the rest to the pool */
  if (a->n_free_segs > 1 && clib_mem_run_is_whole_seg (h, s, e - s))
    clib_mem_seg_release (h, a, s);
}

static_always_inline void
clib_mem_run_mark (clib_mem_heap_t *h, u32 s, u32 n, u8 kind, u8 arena)
{
  h->blocks[s] = (clib_mem_block_t) {
    .n = n,
    .kind = kind,
    .is_head = 1,
    .arena = arena,
  };

  if (n > 1)
    h->blocks[s + n - 1] = (clib_mem_block_t) {
      .n = n - 1,
      .kind = kind,
      .arena = arena,
    };
}

/* slabs */
static void
clib_mem_slab_list_add (clib_mem_slab_t **head, clib_mem_slab_t *sl)
{
  sl->prev = 0;
  sl->next = *head;
  if (*head)
    (*head)->prev = sl;
  *head = sl;
}

static void
clib_mem_slab_list_del (clib_mem_slab_t **head, clib_mem_slab_t *sl)
{
  if (sl->prev)
    sl->prev->next = sl->next;
  else
    *head = sl->next;

  if (sl->next)
    sl->next->prev = sl->prev;
}

static_always_inline u32
clib_mem_slab_keep_fixed (clib_mem_arena_t *a)
{
  return clib_max (a->slab_blocks >> clib_mem_log2_keep_ratio, clib_mem_min_empty_slab_blocks);
}

static void
clib_mem_slab_release (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 c, clib_mem_slab_t *sl)
{
  u32 nb = h->slab_blocks[c], head = sl->head_block;

  /* poisoned before the run is freed, its segment may get a new owner
   * right away */
  clib_mem_slab_list_del (a->empty + c, sl);
  clib_mem_poison (sl, CLIB_MEM_SLAB_RECORD_SZ);
  clib_mem_run_free (h, a, head, nb);
  a->slab_blocks -= nb;
  a->empty_slab_blocks -= nb;
  a->n_slabs--;
  a->class_slabs[c]--;
  a->class_free[c] -= h->slab_n_objs[c];
}

/* a slab of class c is taken, n_missed of its blocks were given back before */
static_always_inline void
clib_mem_slab_keep_take (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 c, u32 n_missed)
{
  u32 low;

  a->released_slab_blocks -= n_missed;
  a->class_taken_bmp |= 1ULL << c;
  if (PREDICT_TRUE (clib_mem_keep_take (&a->slab_keep, h->slab_blocks[c], n_missed,
					a->empty_slab_blocks, clib_mem_slab_keep_fixed (a),
					h->n_blocks, &low) == 0))
    return;

  /* nothing was missed while empty slabs were left over, and those of the
   * classes which took none go, so the ones in use have the room */
  if (low)
    a->released_slab_blocks = 0;

  for (u32 i = 0; i < CLIB_MEM_N_CLASSES && low; i++)
    while ((a->class_taken_bmp & 1ULL << i) == 0 && a->empty[i] && low)
      {
	low -= clib_min (low, h->slab_blocks[i]);
	clib_mem_slab_release (h, a, i, a->empty[i]);
      }

  a->class_taken_bmp = 0;
}

/* empty slabs stay for reuse until memory is needed, this keeps repeated
 * allocations on warm memory without building slabs again; they are released
 * until a run of bucket bi fits in a segment of kind k, or all for other k */
static int
clib_mem_release_empty_slabs (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 bi, u32 k)
{
  int n_released = 0;

  if (a->empty_slab_blocks == 0)
    return 0;

  for (u32 c = CLIB_MEM_N_CLASSES; c-- > 0;)
    while (a->empty[c])
      {
	if (k == CLIB_MEM_SEG_KIND_SLAB && clib_mem_bucket_bmp_has (a->bucket_bmp[k], bi))
	  return n_released;

	/* large runs need a whole free segment of their kind */
	if (k == CLIB_MEM_SEG_KIND_LARGE && a->n_free_segs)
	  return n_released;

	clib_mem_slab_release (h, a, c, a->empty[c]);
	n_released++;
      }

  return n_released;
}

/* the spare free segment of the other kind changes kind */
static int
clib_mem_seg_convert (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 k)
{
  if (a->n_free_segs == 0)
    return 0;

  for (u32 w = 0; w < clib_mem_bmp_n_words (h->n_segs); w++)
    for (u64 m = a->seg_bmp[k ^ 1][w]; m; m &= m - 1)
      {
	u32 seg = (w << CLIB_MEM_LOG2_BMP_WORD_BITS) + count_trailing_zeros (m);
	u32 first = clib_mem_seg_first (h, seg), n = h->blocks[first].n;

	if (h->blocks[first].kind == CLIB_MEM_BLOCK_FREE && clib_mem_run_is_whole_seg (h, first, n))
	  {
	    clib_mem_run_remove (h, a, first);
	    h->seg_kind[seg] = k;
	    clib_mem_run_insert (h, a, first, n);
	    return 1;
	  }
      }

  return 0;
}

static __clib_noinline u32
clib_mem_run_find (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 want, u32 k)
{
  u32 bi = clib_mem_bucket_index_round_up (want), s;

  if (want > clib_mem_max_run (h))
    return clib_mem_list_end;

  /* memory which is still resident goes first: a free segment of the pool on
   * the arena's node, the spare segment of the other kind, then empty slabs,
   * which are cheaper to reuse than pages which would have to be faulted in
   * again; resident pages of another node come last */
  while ((s = clib_mem_bucket_find (h, a, bi, k)) == clib_mem_list_end &&
	 (s = clib_mem_bucket_find_fit (h, a, want, k)) == clib_mem_list_end)
    if (!clib_mem_seg_acquire (h, a, k, CLIB_MEM_SEG_PICK_RESIDENT) &&
	!clib_mem_seg_convert (h, a, k) && clib_mem_release_empty_slabs (h, a, bi, k) == 0 &&
	!clib_mem_seg_acquire (h, a, k, CLIB_MEM_SEG_PICK_NOT_RESIDENT) &&
	!clib_mem_seg_acquire (h, a, k, CLIB_MEM_SEG_PICK_ANY))
      return clib_mem_list_end;

  a->last_run[k] = s;
  return s;
}

/* first run which holds n blocks aligned to a_blocks blocks; used when no
 * run is long enough for any alignment, so all runs which may fit are
 * looked at */
static __clib_noinline u32
clib_mem_run_find_aligned (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 n, u32 a_blocks, u32 k)
{
  u32 d0 = pointer_to_uword (h->data) >> CLIB_MEM_LOG2_BLOCK_SZ;

  for (u32 b = clib_mem_run_bucket (h, n);
       b < CLIB_MEM_N_BUCKETS && clib_mem_bucket_bmp_has (a->bucket_bmp[k], b); b++)
    {
      u64 *bmp;

      b = clib_mem_bucket_bmp_first (a->bucket_bmp[k], b);
      bmp = clib_mem_bucket_segs (h, a, k, b);

      for (u32 w = 0; w < h->n_seg_words; w++)
	for (u64 m = bmp[w]; m; m &= m - 1)
	  {
	    u32 seg = (w << CLIB_MEM_LOG2_BMP_WORD_BITS) + count_trailing_zeros (m);

	    for (u32 s = h->seg_runs[seg].bucket_head[b]; s != clib_mem_list_end;
		 s = h->blocks[s].next)
	      {
		/* blocks skipped to get to the alignment */
		u32 n_pad = -(d0 + s) & (a_blocks - 1);

		if (h->blocks[s].n >= n + n_pad)
		  return s;
	      }
	  }
    }

  return clib_mem_list_end;
}

/* allocates n blocks, first block aligned to a_blocks blocks, caller marks
 * the run */
static_always_inline u32
clib_mem_run_alloc (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 n, u32 a_blocks, u32 k)
{
  u32 want = n + a_blocks - 1, d0, s, m, start, tail;
  u32 epoch = __atomic_load_n (&h->pool_epoch, __ATOMIC_RELAXED);

  if (!clib_mem_has_kinds (h))
    k = CLIB_MEM_SEG_KIND_SLAB;

  if (PREDICT_FALSE (a->pool_epoch != epoch))
    {
      a->pool_epoch = epoch;
      clib_mem_arena_not_exhausted (a);
    }

  if (PREDICT_FALSE (n >= a->exhausted_run[k]))
    return clib_mem_list_end;

  s = a->last_run[k];
  if (s == clib_mem_list_end || h->blocks[s].n < want)
    {
      s = clib_mem_list_end;

      if (want < a->exhausted_run[k])
	{
	  s = clib_mem_run_find (h, a, want, k);
	  if (s == clib_mem_list_end)
	    a->exhausted_run[k] = want;
	}

      /* a shorter run may still hold the object where it is aligned */
      if (s == clib_mem_list_end && a_blocks > 1)
	s = clib_mem_run_find_aligned (h, a, n, a_blocks, k);

      if (s == clib_mem_list_end)
	return clib_mem_list_end;
    }

  /* take blocks from the start of the run, so the object can grow in place
   * into what is left */
  m = h->blocks[s].n;
  d0 = pointer_to_uword (h->data) >> CLIB_MEM_LOG2_BLOCK_SZ;
  start = s + (-(d0 + s) & (a_blocks - 1));
  tail = s + m - (start + n);

  if (start > s)
    {
      clib_mem_run_resize (h, a, s, start - s);

      /* the next allocation goes on after the object, not in the blocks
       * skipped before it */
      if (tail)
	{
	  clib_mem_run_insert (h, a, start + n, tail);
	  a->last_run[k] = start + n;
	}
    }
  else if (tail)
    clib_mem_run_move_head (h, a, s, start + n);
  else
    clib_mem_run_remove (h, a, s);

  return start;
}

static_always_inline void
clib_mem_slab_mark_block (clib_mem_heap_t *h, u32 s, u32 i, u32 c, u32 arena)
{
  h->blocks[s + i] = (clib_mem_block_t) {
    .n = i,
    .kind = CLIB_MEM_BLOCK_SLAB,
    .size_class = c,
    .arena = arena,
  };
}

static clib_mem_slab_t *
clib_mem_slab_new (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 c)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  u32 nb = h->slab_blocks[c], n_objs = h->slab_n_objs[c], s;
  uword size = nm->class_size[c];
  clib_mem_slab_t *sl;

  s = clib_mem_run_alloc (h, a, nb, 1, CLIB_MEM_SEG_KIND_SLAB);
  if (s == clib_mem_list_end)
    return 0;

  /* slab record lives in the last bytes of the slab */
  sl = (clib_mem_slab_t *) (clib_mem_block_addr (h, s + nb) - CLIB_MEM_SLAB_RECORD_SZ);
  clib_mem_unpoison (sl, CLIB_MEM_SLAB_RECORD_SZ);

  *sl = (clib_mem_slab_t) {
    .start = clib_mem_block_addr (h, s),
    .head_block = s,
    .n_free = n_objs,
    .size_class = c,
  };

  clib_mem_bmp_set_first (sl->free_bmp, n_objs);

  h->blocks[s] = (clib_mem_block_t) {
    .n = nb,
    .kind = CLIB_MEM_BLOCK_SLAB,
    .is_head = 1,
    .size_class = c,
    .arena = a->index,
    .slab = sl,
  };

  /* lookups only use blocks where an object starts, and merges of the next
   * run check the last block */
  if (size < clib_mem_block_sz)
    for (u32 i = 1; i < nb; i++)
      clib_mem_slab_mark_block (h, s, i, c, a->index);
  else
    for (uword i = 1, off = size; i < n_objs; i++, off += size)
      clib_mem_slab_mark_block (h, s, off >> CLIB_MEM_LOG2_BLOCK_SZ, c, a->index);

  if (nb > 1)
    clib_mem_slab_mark_block (h, s, nb - 1, c, a->index);

  clib_mem_slab_list_add (a->partial + c, sl);
  a->slab_blocks += nb;
  a->n_slabs++;
  a->class_slabs[c]++;
  a->class_free[c] += n_objs;

  /* may release slabs, so after the blocks of this one are marked */
  clib_mem_slab_keep_take (h, a, c, clib_min (nb, a->released_slab_blocks));
  return sl;
}

static_always_inline u64
clib_mem_lowest_set_bits (u64 m, u32 n)
{
#ifdef __BMI2__
  return _pdep_u64 (pow2_mask (n), m);
#else
  u64 r = 0;

  while (n--)
    {
      r |= m & -m;
      m &= m - 1;
    }

  return r;
#endif
}

/* called with arena lock held */
static_always_inline u32
clib_mem_slab_get_objs (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 c, void **objs, u32 n_wanted)
{
  uword size = clib_mem_heap_main.class_size[c];
  u32 n = 0;
  u8 idx[64];

  while (n < n_wanted)
    {
      clib_mem_slab_t *sl = a->partial[c];

      if (sl == 0 && (sl = a->empty[c]))
	{
	  clib_mem_slab_list_del (a->empty + c, sl);
	  clib_mem_slab_list_add (a->partial + c, sl);
	  a->empty_slab_blocks -= h->slab_blocks[c];
	  clib_mem_slab_keep_take (h, a, c, 0);
	}
      else if (sl == 0 && (sl = clib_mem_slab_new (h, a, c)) == 0)
	break;

      for (u32 w = 0; w < ARRAY_LEN (sl->free_bmp) && n < n_wanted; w++)
	{
	  u64 m = sl->free_bmp[w];
	  u8 *start = sl->start;
	  u32 n_idx;

	  if (m == 0)
	    continue;

	  if (count_set_bits (m) > n_wanted - n)
	    m = clib_mem_lowest_set_bits (m, n_wanted - n);

	  sl->free_bmp[w] ^= m;

	  /* few objects, cheaper than compress */
	  if (n_wanted - n <= 8)
	    {
	      u32 base = w << CLIB_MEM_LOG2_BMP_WORD_BITS;

	      n_idx = count_set_bits (m);
	      for (; m; m &= m - 1)
		objs[n++] = start + (base + count_trailing_zeros (m)) * size;
	      sl->n_free -= n_idx;
	      continue;
	    }

	  n_idx = clib_compress_u8_x64 (
		    idx, (u8 *) clib_mem_iota + (w << CLIB_MEM_LOG2_BMP_WORD_BITS), m) -
		  idx;

	  for (u32 i = 0; i < n_idx; i++)
	    objs[n + i] = start + idx[i] * size;

	  n += n_idx;
	  sl->n_free -= n_idx;
	}

      if (sl->n_free == 0)
	clib_mem_slab_list_del (a->partial + c, sl);
    }

  a->used_bytes += n * size;
  a->class_free[c] -= n;
  return n;
}

/* called with arena lock held, all objects must belong to the arena */
static void
clib_mem_slab_put_objs (clib_mem_heap_t *h, clib_mem_arena_t *a, void **objs, u32 n_objs)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  uword n_bytes = 0;
  u32 c = 0;

  for (u32 i = 0; i < n_objs; i++)
    {
      u8 *p = objs[i];
      clib_mem_block_t *b = h->blocks + clib_mem_block_index (h, p);
      clib_mem_slab_t *sl;
      u32 oi;

      if (!b->is_head)
	b -= b->n;

      ASSERT (b->kind == CLIB_MEM_BLOCK_SLAB && b->arena == a->index);
      ASSERT (i == 0 || b->size_class == c);
      sl = b->slab;
      c = b->size_class;
      oi = ((u64) (p - sl->start) * nm->class_recip[c]) >> 32;
      ASSERT (sl->start + oi * nm->class_size[c] == p);
      ASSERT (!clib_mem_bmp_is_set (sl->free_bmp, oi));

      clib_mem_bmp_set (sl->free_bmp, oi);
      n_bytes += nm->class_size[c];

      if (sl->n_free++ == 0)
	clib_mem_slab_list_add (a->partial + c, sl);

      if (sl->n_free == h->slab_n_objs[c])
	{
	  u32 nb = h->slab_blocks[c];

	  clib_mem_slab_list_del (a->partial + c, sl);
	  clib_mem_slab_list_add (a->empty + c, sl);
	  a->empty_slab_blocks += nb;
	  clib_mem_arena_not_exhausted (a);

	  /* more empty slabs than are worth keeping for reuse */
	  if (a->empty_slab_blocks > clib_mem_slab_keep_fixed (a) + a->slab_keep.credit)
	    {
	      a->released_slab_blocks += nb;
	      clib_mem_slab_release (h, a, c, sl);
	    }
	}
    }

  a->used_bytes -= n_bytes;
  a->class_free[c] += n_objs;
}

/* large and huge objects */
static_always_inline int
clib_mem_is_huge (clib_mem_heap_t *h, u32 n)
{
  return h->n_segs > 1 && (n << 1) > (1U << h->log2_seg_blocks);
}

static_always_inline int
clib_mem_seg_aligned (clib_mem_heap_t *h, u32 seg, uword align)
{
  return pointer_is_aligned (clib_mem_block_addr (h, clib_mem_seg_first (h, seg)), align);
}

static u32
clib_mem_huge_find_segs (clib_mem_heap_t *h, u32 n, u32 k, u32 room, uword align)
{
  /* arenas take segments from the bottom, huge objects from the top */
  for (i32 i = h->n_segs - k - room; i >= 0; i--)
    {
      u32 j;

      /* the last segment of the heap may be shorter than the others */
      if (!clib_mem_seg_aligned (h, i, align) ||
	  clib_mem_seg_end (h, i + k - 1) - clib_mem_seg_first (h, i) < n)
	continue;

      for (j = k + room; j > 0; j--)
	if (!clib_mem_bmp_is_set (h->seg_free_bmp, i + j - 1))
	  break;

      if (j == 0)
	return i;

      i -= k + room - j;
    }

  return ~0;
}

static u32
clib_mem_huge_claim (clib_mem_heap_t *h, u32 arena, u32 n, u32 k, uword align)
{
  u32 seg;

  clib_mem_lock (h, &h->lock);

  /* free segments above the object let it grow in place, as long as the
   * heap has them to spare */
  seg = clib_mem_huge_find_segs (h, n, k, k, align);
  if (seg == ~0)
    seg = clib_mem_huge_find_segs (h, n, k, 0, align);

  if (seg != ~0)
    for (u32 j = 0; j < k; j++)
      clib_mem_seg_set_used (h, seg + j, CLIB_MEM_SEG_HUGE | arena);

  clib_mem_unlock (h, &h->lock);
  return seg;
}

/* arenas give back the spare free segments they keep */
static void
clib_mem_release_spare_segs (clib_mem_heap_t *h)
{
  for (u32 i = 0; i < h->n_arenas; i++)
    {
      clib_mem_arena_t *a = h->arenas + i;

      clib_mem_lock (h, &a->lock);

      for (u32 k = 0; k < CLIB_MEM_N_SEG_KINDS && a->n_free_segs; k++)
	for (u32 w = 0; w < clib_mem_bmp_n_words (h->n_segs) && a->n_free_segs; w++)
	  for (u64 m = a->seg_bmp[k][w]; m && a->n_free_segs; m &= m - 1)
	    {
	      u32 seg = (w << CLIB_MEM_LOG2_BMP_WORD_BITS) + count_trailing_zeros (m);
	      u32 first = clib_mem_seg_first (h, seg);

	      if (h->blocks[first].kind == CLIB_MEM_BLOCK_FREE &&
		  clib_mem_run_is_whole_seg (h, first, h->blocks[first].n))
		clib_mem_seg_release (h, a, first);
	    }

      clib_mem_unlock (h, &a->lock);
    }
}

static void
clib_mem_large_free (clib_mem_heap_t *h, clib_mem_block_t *b)
{
  clib_mem_arena_t *a = h->arenas + b->arena;
  u32 n = b->n;

  ASSERT (b->is_head && b->kind == CLIB_MEM_BLOCK_LARGE);

  clib_mem_lock (h, &a->lock);
  a->large_blocks -= n;
  a->used_bytes -= (uword) n << CLIB_MEM_LOG2_BLOCK_SZ;
  clib_mem_run_free (h, a, b - h->blocks, n);
  clib_mem_unlock (h, &a->lock);
  clib_mem_return_queued (h);
}

static void
clib_mem_cache_flush_class (clib_mem_heap_t *h, clib_mem_cache_t *cc, u32 c, u32 n)
{
  clib_mem_arena_t *a = h->arenas + cc->arena;
  u32 left = cc->n_objs[c] - n;

  clib_mem_lock (h, &a->lock);
  clib_mem_slab_put_objs (h, a, cc->objs[c], n);
  clib_mem_unlock (h, &a->lock);
  clib_mem_return_queued (h);

  if (left)
    memmove (cc->objs[c], cc->objs[c] + n, left * sizeof (void *));
  __atomic_store_n (cc->n_objs + c, left, __ATOMIC_RELAXED);
}

static void
clib_mem_cache_flush (clib_mem_heap_t *h, clib_mem_cache_t *cc)
{
  for (u32 c = 0; c < CLIB_MEM_N_CLASSES; c++)
    if (cc->n_objs[c])
      clib_mem_cache_flush_class (h, cc, c, cc->n_objs[c]);

  for (u32 i = 0; i < CLIB_MEM_CACHE_N_LARGE_BINS; i++)
    while (cc->n_large[i])
      clib_mem_large_free (h, h->blocks + cc->large[i][--cc->n_large[i]]);

  __atomic_store_n (&cc->large_blocks, 0, __ATOMIC_RELAXED);
}

/* free segments of the pool go back to the kernel, each is taken out of the
 * pool while madvise runs without the lock */
static void
clib_mem_return_free_segs (clib_mem_heap_t *h)
{
  clib_mem_lock (h, &h->lock);

  for (u32 seg = 0; seg < h->n_segs; seg++)
    {
      int returned;

      if (h->seg_state[seg] != CLIB_MEM_SEG_FREE || seg == h->collapse_seg)
	continue;

      clib_mem_seg_set_state (h, seg, CLIB_MEM_SEG_RETURNING);
      __atomic_store_n (&h->n_returning, h->n_returning + 1, __ATOMIC_RELAXED);
      clib_mem_unlock (h, &h->lock);

      returned = clib_mem_seg_return_pages (h, seg, 1);

      clib_mem_lock (h, &h->lock);
      clib_mem_seg_set_free (h, seg, returned);
      __atomic_store_n (&h->n_returning, h->n_returning - 1, __ATOMIC_RELAXED);
    }

  clib_mem_unlock (h, &h->lock);
}

/* gives empty slabs of all arenas back, so whole free segments beyond the
 * spare of each arena go back to the pool; with spares also the spares, with
 * return_pages free segments of the pool go back to the kernel */
static void
clib_mem_heap_trim (clib_mem_heap_t *h, int spares, int return_pages)
{
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;

  /* the calling thread's cache is the only one safe to flush */
  if (tm->cache_heap == h && tm->cache_heap_id == h->id)
    clib_mem_cache_flush (h, tm->cache);

  for (u32 i = 0; i < h->n_arenas; i++)
    {
      clib_mem_arena_t *a = h->arenas + i;

      clib_mem_lock (h, &a->lock);
      clib_mem_release_empty_slabs (h, a, 0, CLIB_MEM_N_SEG_KINDS);
      clib_mem_unlock (h, &a->lock);
    }

  if (spares)
    clib_mem_release_spare_segs (h);

  clib_mem_return_queued (h);

  /* a segment whose pages another thread returns is back in the pool in a
   * moment, the allocation which is about to fail waits for it */
  while (spares && __atomic_load_n (&h->n_returning, __ATOMIC_RELAXED))
    CLIB_PAUSE ();

  if (return_pages && __atomic_load_n (&h->return_pages, __ATOMIC_RELAXED))
    clib_mem_return_free_segs (h);
}

/* the last segment of a huge object, unless the object fills it, joins the
 * arena of the object as a segment of large runs, with the blocks after the
 * object as a free run; the caller holds the arena lock and marks the object
 * before it unlocks, so a free of the next run doesn't merge into it */
static void
clib_mem_huge_tail_attach (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 seg, u32 used_end)
{
  u32 first = clib_mem_seg_first (h, seg), end = clib_mem_seg_end (h, seg);

  clib_mem_lock (h, &h->lock);
  clib_mem_seg_set_used (h, seg, a->index);
  clib_mem_unlock (h, &h->lock);

  a->n_segs++;
  if (h->n_segs < clib_mem_min_segs_for_kinds)
    h->seg_kind[seg] = CLIB_MEM_SEG_KIND_SLAB;
  else
    h->seg_kind[seg] = CLIB_MEM_SEG_KIND_LARGE;

  /* a stale free run head left in the first block would make the segment
   * look free */
  h->blocks[first] = (clib_mem_block_t) {
    .kind = CLIB_MEM_BLOCK_HUGE,
    .arena = a->index,
  };

  if (used_end < end)
    {
      clib_mem_run_insert (h, a, used_end, end - used_end);
      clib_mem_arena_not_exhausted (a);
    }
}

/* the last segment leaves the arena and belongs to the huge object alone,
 * the caller holds the arena lock and removed the free run after the object */
static void
clib_mem_huge_tail_detach (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 seg)
{
  a->n_segs--;
  clib_mem_lock (h, &h->lock);
  clib_mem_seg_set_used (h, seg, CLIB_MEM_SEG_HUGE | a->index);
  clib_mem_unlock (h, &h->lock);
}

static_always_inline int
clib_mem_huge_has_tail (clib_mem_heap_t *h, u32 seg)
{
  return (h->seg_state[seg] & CLIB_MEM_SEG_HUGE) == 0;
}

/* blocks of the object from s to the end of its last segment last go back,
 * the caller holds the arena lock */
static void
clib_mem_huge_tail_free (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 last, u32 e)
{
  u32 first = clib_mem_seg_first (h, last);

  if (clib_mem_huge_has_tail (h, last))
    clib_mem_run_free (h, a, first, e - first);
  else
    clib_mem_segs_free (h, last, 1);
}

static void *
clib_mem_huge_alloc (clib_mem_heap_t *h, u32 arena, u32 n, uword align)
{
  clib_mem_arena_t *a = h->arenas + arena;
  u32 k = (n + (1U << h->log2_seg_blocks) - 1) >> h->log2_seg_blocks;
  u32 seg = clib_mem_huge_claim (h, arena, n, k, align), s, last;

  if (seg == ~0)
    {
      clib_mem_heap_trim (h, 1, 0);
      seg = clib_mem_huge_claim (h, arena, n, k, align);
    }

  if (seg == ~0)
    return 0;

  if (h->numa)
    clib_mem_segs_bind (h, seg, k, a->numa_node);

  s = clib_mem_seg_first (h, seg);
  last = seg + k - 1;

  if (s + n < clib_mem_seg_end (h, last))
    {
      clib_mem_lock (h, &a->lock);
      clib_mem_huge_tail_attach (h, a, last, s + n);
      clib_mem_run_mark (h, s, n, CLIB_MEM_BLOCK_HUGE, arena);
      clib_mem_unlock (h, &a->lock);
    }
  else
    clib_mem_run_mark (h, s, n, CLIB_MEM_BLOCK_HUGE, arena);

  __atomic_fetch_add (&a->huge_blocks, n, __ATOMIC_RELAXED);
  return clib_mem_block_addr (h, s);
}

static void
clib_mem_huge_free (clib_mem_heap_t *h, clib_mem_block_t *b)
{
  clib_mem_arena_t *a = h->arenas + b->arena;
  u32 s = b - h->blocks, n = b->n, e = s + n;
  u32 seg = s >> h->log2_seg_blocks, last = (e - 1) >> h->log2_seg_blocks;

  __atomic_fetch_sub (&a->huge_blocks, n, __ATOMIC_RELAXED);
  b->kind = CLIB_MEM_BLOCK_UNUSED;
  clib_mem_segs_free (h, seg, last - seg);

  clib_mem_lock (h, &a->lock);
  clib_mem_huge_tail_free (h, a, last, e);
  clib_mem_unlock (h, &a->lock);
  clib_mem_return_queued (h);
}

/* grows the object from end e to e_new beyond its last segment last; the
 * rest of that segment and the segments up to the new last one must be free */
static int
clib_mem_huge_grow_segs (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 last, u32 e, u32 e_new)
{
  u32 end = clib_mem_seg_end (h, last), last_new = (e_new - 1) >> h->log2_seg_blocks;
  int tail = clib_mem_huge_has_tail (h, last), ok = 1;
  clib_mem_block_t *nb = h->blocks + e;

  if (tail && e < end && (nb->kind != CLIB_MEM_BLOCK_FREE || e + nb->n != end))
    return 0;

  clib_mem_lock (h, &h->lock);

  for (u32 j = last + 1; j <= last_new; j++)
    if (!clib_mem_bmp_is_set (h->seg_free_bmp, j))
      ok = 0;

  if (ok)
    for (u32 j = last + 1; j <= last_new; j++)
      clib_mem_seg_set_used (h, j, CLIB_MEM_SEG_HUGE | a->index);

  clib_mem_unlock (h, &h->lock);

  if (!ok)
    return 0;

  if (tail)
    {
      if (e < end)
	clib_mem_run_remove (h, a, e);
      clib_mem_huge_tail_detach (h, a, last);
    }

  if (e_new < clib_mem_seg_end (h, last_new))
    clib_mem_huge_tail_attach (h, a, last_new, e_new);

  return 1;
}

static int
clib_mem_huge_resize (clib_mem_heap_t *h, clib_mem_block_t *b, u32 n_new)
{
  clib_mem_arena_t *a = h->arenas + b->arena;
  u32 s = b - h->blocks, n = b->n, e = s + n, e_new = s + n_new;
  u32 last = (e - 1) >> h->log2_seg_blocks, last_new = (e_new - 1) >> h->log2_seg_blocks;
  clib_mem_block_t *nb = h->blocks + e;
  int ok = 0;

  if (!clib_mem_is_huge (h, n_new) || e_new > h->n_blocks)
    return 0;

  clib_mem_lock (h, &a->lock);

  if (last_new > last)
    ok = clib_mem_huge_grow_segs (h, a, last, e, e_new);
  else if (last_new < last)
    {
      /* the new last segment was filled by the object */
      if (e_new < clib_mem_seg_end (h, last_new))
	clib_mem_huge_tail_attach (h, a, last_new, e_new);
      clib_mem_segs_free (h, last_new + 1, last - last_new - 1);
      clib_mem_huge_tail_free (h, a, last, e);
      ok = 1;
    }
  else if (n_new < n)
    {
      clib_mem_run_mark (h, s, n_new, CLIB_MEM_BLOCK_HUGE, b->arena);

      if (clib_mem_huge_has_tail (h, last))
	clib_mem_run_free (h, a, e_new, e - e_new);
      else
	clib_mem_huge_tail_attach (h, a, last, e_new);

      ok = 1;
    }
  else if (clib_mem_huge_has_tail (h, last) && e < clib_mem_seg_end (h, last) &&
	   nb->kind == CLIB_MEM_BLOCK_FREE && e + nb->n >= e_new)
    {
      u32 m = nb->n;
      clib_mem_run_remove (h, a, e);
      if (e + m > e_new)
	clib_mem_run_insert (h, a, e_new, e + m - e_new);
      ok = 1;
    }

  if (ok)
    {
      clib_mem_run_mark (h, s, n_new, CLIB_MEM_BLOCK_HUGE, b->arena);

      if (n_new > n)
	__atomic_fetch_add (&a->huge_blocks, n_new - n, __ATOMIC_RELAXED);
      else
	__atomic_fetch_sub (&a->huge_blocks, n - n_new, __ATOMIC_RELAXED);
    }

  clib_mem_unlock (h, &a->lock);

  if (ok && last_new > last && h->numa)
    clib_mem_segs_bind (h, last + 1, last_new - last, a->numa_node);

  return ok;
}

static void *
clib_mem_large_alloc_arena (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 n, u32 a_blocks, u32 kind)
{
  u32 s;

  clib_mem_lock (h, &a->lock);

  s = clib_mem_run_alloc (h, a, n, a_blocks, kind);

  if (s != clib_mem_list_end)
    {
      clib_mem_run_mark (h, s, n, CLIB_MEM_BLOCK_LARGE, a->index);
      a->large_blocks += n;
      a->used_bytes += (uword) n << CLIB_MEM_LOG2_BLOCK_SZ;
    }

  clib_mem_unlock (h, &a->lock);

  return s == clib_mem_list_end ? 0 : clib_mem_block_addr (h, s);
}

static void *
clib_mem_large_alloc (clib_mem_heap_t *h, u32 arena, uword size, uword align, u32 kind)
{
  uword heap_size = (uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ;
  u32 n, a_blocks;
  int trimmed = 0;
  void *p;

  /* an alignment which is not a power of 2 is rounded up to one, which
   * at most doubles it */
  if (PREDICT_FALSE (!is_pow2 (align)))
    {
      if (align >> 62)
	return 0;
      align = max_pow2 (align);
    }

  /* more doesn't fit the number of blocks; an alignment bigger than the
   * heap is fine, the heap may hold an address which has it */
  if (size > heap_size || align >> CLIB_MEM_LOG2_BLOCK_SZ >= (u32) ~0 - h->n_blocks)
    return 0;

  /* an object of no bytes still has an address of its own */
  n = round_pow2 (clib_max (size, 1), clib_mem_block_sz) >> CLIB_MEM_LOG2_BLOCK_SZ;
  a_blocks = clib_max (align >> CLIB_MEM_LOG2_BLOCK_SZ, 1);

  if (arena == clib_mem_any_arena)
    arena = clib_mem_numa_arena (h, os_get_numa_index ());

  if (clib_mem_is_huge (h, n + a_blocks - 1))
    {
      p = clib_mem_huge_alloc (h, arena, n, align);

      /* without whole segments a free run may still hold the object where
       * it is aligned; the heap was trimmed before that failed */
      if (p || clib_mem_is_huge (h, n))
	return p;

      trimmed = 1;
    }

  p = clib_mem_large_alloc_arena (h, h->arenas + arena, n, a_blocks, kind);

  /* thread caches and other arenas may keep memory for reuse */
  if (PREDICT_FALSE (p == 0))
    {
      if (!trimmed)
	{
	  clib_mem_heap_trim (h, 1, 0);
	  p = clib_mem_large_alloc_arena (h, h->arenas + arena, n, a_blocks, kind);
	}

      /* memory of another node is better than none */
      for (u32 i = 0; i < h->n_arenas && p == 0; i++)
	if (i != arena)
	  p = clib_mem_large_alloc_arena (h, h->arenas + i, n, a_blocks, kind);

      /* and so is a run in a segment of the other kind, the kind is where
       * an object should go, not where it has to */
      if (p == 0 && clib_mem_has_kinds (h))
	p = clib_mem_large_alloc_arena (h, h->arenas + arena, n, a_blocks, kind ^ 1);

      for (u32 i = 0; i < h->n_arenas && p == 0 && clib_mem_has_kinds (h); i++)
	if (i != arena)
	  p = clib_mem_large_alloc_arena (h, h->arenas + i, n, a_blocks, kind ^ 1);
    }

  return p;
}

static int
clib_mem_large_resize (clib_mem_heap_t *h, clib_mem_block_t *b, u32 n_new)
{
  clib_mem_arena_t *a = h->arenas + b->arena;
  u32 s = b - h->blocks, n = b->n, e = s + n, end = clib_mem_seg_end (h, s >> h->log2_seg_blocks);
  clib_mem_block_t *nb;
  int ok = 0;

  if (clib_mem_is_huge (h, n_new))
    return 0;

  clib_mem_lock (h, &a->lock);

  if (n_new < n)
    {
      clib_mem_run_mark (h, s, n_new, CLIB_MEM_BLOCK_LARGE, b->arena);
      clib_mem_run_free (h, a, s + n_new, n - n_new);
      ok = 1;
    }
  else if (e < end && (nb = h->blocks + e)->kind == CLIB_MEM_BLOCK_FREE && n + nb->n >= n_new)
    {
      u32 m = nb->n;
      clib_mem_run_remove (h, a, e);
      if (n + m > n_new)
	clib_mem_run_insert (h, a, s + n_new, n + m - n_new);
      clib_mem_run_mark (h, s, n_new, CLIB_MEM_BLOCK_LARGE, b->arena);
      ok = 1;
    }

  if (ok)
    {
      a->large_blocks += (uword) n_new - n;
      a->used_bytes += ((uword) n_new - n) << CLIB_MEM_LOG2_BLOCK_SZ;
    }

  clib_mem_unlock (h, &a->lock);
  return ok;
}

/* thread caches */

/* cache of a slot, for readers which don't hold the heap lock: the table
 * only grows and is published before its size, so the size read first fits
 * the table read after it */
static_always_inline clib_mem_cache_t *
clib_mem_cache_of_slot (clib_mem_heap_t *h, u32 slot)
{
  u32 n = __atomic_load_n (&h->n_caches, __ATOMIC_ACQUIRE);
  clib_mem_cache_t **caches = __atomic_load_n (&h->caches, __ATOMIC_ACQUIRE);

  return slot < n ? __atomic_load_n (caches + slot, __ATOMIC_ACQUIRE) : 0;
}

/* called with the lock of the heap main held */
static void
clib_mem_slot_free (u32 slot)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;

  if (slot < nm->n_slot_words << CLIB_MEM_LOG2_BMP_WORD_BITS)
    clib_mem_bmp_clear (nm->slot_bmp, slot);
}

static void
clib_mem_thread_exit (void *arg __clib_unused)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;
  u32 slot;

  if (tm->cache_slot == 0)
    return;

  slot = tm->cache_slot - 1;
  tm->cache_disabled = 1;
  tm->cache_heap = 0;
  tm->cache_slot = 0;

  clib_mem_lock_raw (&nm->lock);

  for (u32 i = 0; i < nm->n_heaps; i++)
    {
      clib_mem_heap_t *h = nm->heaps[i].heap;
      clib_mem_cache_t *cc = h->thread_cache ? clib_mem_cache_of_slot (h, slot) : 0;

      if (cc)
	clib_mem_cache_flush (h, cc);
    }

  clib_mem_slot_free (slot);
  clib_mem_unlock_raw (&nm->lock);
}

static void
clib_mem_key_create (void)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;

  nm->key_ok = pthread_key_create (&nm->key, clib_mem_thread_exit) == 0;
}

static u32
clib_mem_slot_alloc (void)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  u32 slot = ~0;

  pthread_once (&clib_mem_key_once, clib_mem_key_create);
  if (!nm->key_ok)
    return ~0;

  clib_mem_lock_raw (&nm->lock);

  for (u32 w = 0; w < nm->n_slot_words; w++)
    if (~nm->slot_bmp[w])
      {
	slot = (w << CLIB_MEM_LOG2_BMP_WORD_BITS) + count_trailing_zeros (~nm->slot_bmp[w]);
	break;
      }

  if (slot == ~0)
    {
      u32 n = clib_max (4, nm->n_slot_words * 2);
      u64 *bmp = clib_mem_vm_alloc (n * sizeof (u64));

      if (bmp)
	{
	  if (nm->slot_bmp)
	    {
	      clib_memcpy_fast (bmp, nm->slot_bmp, nm->n_slot_words * sizeof (u64));
	      clib_mem_vm_free (nm->slot_bmp, nm->n_slot_words * sizeof (u64));
	    }

	  slot = nm->n_slot_words << CLIB_MEM_LOG2_BMP_WORD_BITS;
	  nm->slot_bmp = bmp;
	  nm->n_slot_words = n;
	}
    }

  if (slot != ~0)
    clib_mem_bmp_set (nm->slot_bmp, slot);

  clib_mem_unlock_raw (&nm->lock);

  return slot;
}

static clib_mem_cache_t *
clib_mem_cache_create (clib_mem_heap_t *h, u32 slot, u32 arena)
{
  clib_mem_cache_t *cc, **table = 0;
  u32 n = 0;

  cc = clib_mem_large_alloc (h, arena, sizeof (clib_mem_cache_t), CLIB_CACHE_LINE_BYTES,
			     CLIB_MEM_SEG_KIND_SLAB);
  if (cc == 0)
    return 0;

  clib_mem_unpoison (cc, sizeof (*cc));
  *cc = (clib_mem_cache_t) {
    .arena = arena,
  };

  /* only a hint, checked again with the lock held */
  if (slot >= __atomic_load_n (&h->n_caches, __ATOMIC_RELAXED))
    {
      n = clib_max (16, 1 << max_log2 (slot + 1));
      table = clib_mem_large_alloc (h, arena, n * sizeof (table[0]), CLIB_CACHE_LINE_BYTES,
				    CLIB_MEM_SEG_KIND_SLAB);
      if (table == 0)
	{
	  clib_mem_large_free (h, h->blocks + clib_mem_block_index (h, cc));
	  return 0;
	}
      clib_mem_unpoison (table, n * sizeof (table[0]));
    }

  clib_mem_lock (h, &h->lock);

  if (table && n > h->n_caches)
    {
      clib_memset (table, 0, n * sizeof (table[0]));
      if (h->n_caches)
	clib_memcpy_fast (table, h->caches, h->n_caches * sizeof (table[0]));
      /* old table stays allocated, other threads may still read it */
      __atomic_store_n (&h->caches, table, __ATOMIC_RELEASE);
      __atomic_store_n (&h->n_caches, n, __ATOMIC_RELEASE);
      table = 0;
    }

  __atomic_store_n (h->caches + slot, cc, __ATOMIC_RELEASE);
  clib_mem_unlock (h, &h->lock);

  if (table)
    clib_mem_large_free (h, h->blocks + clib_mem_block_index (h, table));

  return cc;
}

static __clib_noinline clib_mem_cache_t *
clib_mem_cache_bind (clib_mem_heap_t *h, clib_mem_thread_main_t *tm)
{
  u32 numa = os_get_numa_index (), arena, slot;
  clib_mem_cache_t *cc;

  if (!h->thread_cache || tm->cache_disabled)
    return 0;

  if (tm->cache_slot == 0)
    {
      clib_mem_heap_main_t *nm = &clib_mem_heap_main;

      slot = clib_mem_slot_alloc ();
      if (slot == ~0)
	{
	  tm->cache_disabled = !nm->key_ok;
	  return 0;
	}

      /* libc may allocate here, which comes back to this function and must
       * not use a cache yet; a thread which is not told when it exits would
       * keep the slot and what its caches hold, so it gets no cache */
      tm->cache_disabled = 1;

      if (pthread_setspecific (nm->key, (void *) 1))
	{
	  clib_mem_lock_raw (&nm->lock);
	  clib_mem_slot_free (slot);
	  clib_mem_unlock_raw (&nm->lock);
	  return 0;
	}

      tm->cache_slot = slot + 1;
      tm->cache_disabled = 0;
    }

  slot = tm->cache_slot - 1;
  arena = clib_mem_numa_arena (h, numa);

  cc = clib_mem_cache_of_slot (h, slot);
  if (cc == 0 && (cc = clib_mem_cache_create (h, slot, arena)) == 0)
    return 0;

  if (cc->arena != arena)
    {
      clib_mem_cache_flush (h, cc);
      __atomic_store_n (&cc->arena, arena, __ATOMIC_RELAXED);
    }

  __atomic_store_n (&cc->thread_index, os_get_thread_index (), __ATOMIC_RELAXED);
  tm->cache_heap = h;
  tm->cache_heap_id = h->id;
  tm->cache = cc;
  tm->cache_arena = arena;
  tm->cache_numa = numa;
  return cc;
}

static_always_inline clib_mem_cache_t *
clib_mem_cache_get (clib_mem_heap_t *h, clib_mem_thread_main_t *tm)
{
  if (PREDICT_TRUE (tm->cache_heap == h && tm->cache_heap_id == h->id &&
		    tm->cache_numa == os_get_numa_index ()))
    return tm->cache;
  return clib_mem_cache_bind (h, tm);
}

static_always_inline u32
clib_mem_arena_get_objs (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 c, void **objs, u32 n_wanted)
{
  u32 n;

  clib_mem_lock (h, &a->lock);
  n = clib_mem_slab_get_objs (h, a, c, objs, n_wanted);
  clib_mem_unlock (h, &a->lock);

  /* thread caches and other arenas may keep memory for reuse */
  if (PREDICT_FALSE (n == 0))
    {
      clib_mem_heap_trim (h, 1, 0);
      clib_mem_lock (h, &a->lock);
      n = clib_mem_slab_get_objs (h, a, c, objs, n_wanted);
      clib_mem_unlock (h, &a->lock);
    }

  return n;
}

/* objects of a slab are aligned to the lowest set bit of their size */
static_always_inline uword
clib_mem_class_align (u32 c)
{
  uword size = clib_mem_heap_main.class_size[c];
  return clib_min (size & -size, clib_mem_block_sz);
}

/* a run for one object; what is free in a slab segment may hold the object,
 * but not a slab */
static void *
clib_mem_small_alloc_run (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 n)
{
  void *p = clib_mem_large_alloc_arena (h, a, n, 1, CLIB_MEM_SEG_KIND_LARGE);

  if (p == 0 && clib_mem_has_kinds (h))
    p = clib_mem_large_alloc_arena (h, a, n, 1, CLIB_MEM_SEG_KIND_SLAB);

  return p;
}

/* a free object of a partly used slab of a bigger class with at least the
 * alignment of class c */
static void *
clib_mem_small_alloc_bigger_class (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 c)
{
  uword align = clib_mem_class_align (c);
  void *p = 0;

  clib_mem_lock (h, &a->lock);

  for (u32 bc = c + 1; bc <= h->max_class && p == 0; bc++)
    if (a->partial[bc] && clib_mem_class_align (bc) >= align)
      clib_mem_slab_get_objs (h, a, bc, &p, 1);

  clib_mem_unlock (h, &a->lock);
  return p;
}

/* a run of blocks may still fit when no slab does, else a free object of a
 * bigger class with at least the alignment of class c; a full heap then
 * still serves requests from the partial slabs of other classes; memory of
 * another node is better than none; the caller trimmed the heap */
static void *
clib_mem_small_alloc_as_large (clib_mem_heap_t *h, u32 arena, u32 c)
{
  clib_mem_arena_t *a = h->arenas + arena;
  uword size = clib_mem_heap_main.class_size[c];
  u32 n = round_pow2 (size, clib_mem_block_sz) >> CLIB_MEM_LOG2_BLOCK_SZ;
  void *p = clib_mem_small_alloc_run (h, a, n);

  if (p == 0)
    p = clib_mem_small_alloc_bigger_class (h, a, c);

  for (u32 i = 0; i < h->n_arenas && p == 0; i++)
    if (i != arena)
      {
	a = h->arenas + i;
	clib_mem_lock (h, &a->lock);
	clib_mem_slab_get_objs (h, a, c, &p, 1);
	clib_mem_unlock (h, &a->lock);
      }

  for (u32 i = 0; i < h->n_arenas && p == 0; i++)
    if (i != arena)
      p = clib_mem_small_alloc_run (h, h->arenas + i, n);

  for (u32 i = 0; i < h->n_arenas && p == 0; i++)
    if (i != arena)
      p = clib_mem_small_alloc_bigger_class (h, h->arenas + i, c);

  return p;
}

static __clib_noinline void *
clib_mem_cache_refill (clib_mem_heap_t *h, clib_mem_cache_t *cc, u32 c)
{
  void *p;
  u32 n;

  __atomic_store_n (&cc->n_refills, cc->n_refills + 1, __ATOMIC_RELAXED);
  n = clib_mem_arena_get_objs (h, h->arenas + cc->arena, c, cc->objs[c],
			       clib_mem_heap_main.class_cache_sz[c] >> 1);
  if (n)
    {
      __atomic_store_n (cc->n_objs + c, n - 1, __ATOMIC_RELAXED);
      p = cc->objs[c][n - 1];
    }
  else
    p = clib_mem_small_alloc_as_large (h, cc->arena, c);

  clib_mem_slow_path_end (h);
  return p;
}

/* small objects */
static __clib_noinline void *
clib_mem_small_alloc_uncached (clib_mem_heap_t *h, u32 arena, u32 c)
{
  void *p;

  if (clib_mem_arena_get_objs (h, h->arenas + arena, c, &p, 1) == 0)
    p = clib_mem_small_alloc_as_large (h, arena, c);

  clib_mem_slow_path_end (h);
  return p;
}

static_always_inline void *
clib_mem_small_alloc (clib_mem_heap_t *h, u32 arena, u32 c)
{
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;
  clib_mem_cache_t *cc = clib_mem_cache_get (h, tm);
  u32 n;

  if (PREDICT_FALSE (cc == 0 || (arena != clib_mem_any_arena && arena != cc->arena)))
    {
      if (arena == clib_mem_any_arena)
	arena = clib_mem_numa_arena (h, os_get_numa_index ());
      return clib_mem_small_alloc_uncached (h, arena, c);
    }

  n = cc->n_objs[c];
  if (PREDICT_TRUE (n))
    {
      __atomic_store_n (cc->n_objs + c, n - 1, __ATOMIC_RELAXED);
      return cc->objs[c][n - 1];
    }

  return clib_mem_cache_refill (h, cc, c);
}

static_always_inline void
clib_mem_small_free (clib_mem_heap_t *h, clib_mem_block_t *b, void *p)
{
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;
  clib_mem_cache_t *cc;
  u32 c = b->size_class, n;

  /* the block where an object starts has the class and arena of its slab */
  if (PREDICT_TRUE (tm->cache_heap == h && tm->cache_heap_id == h->id &&
		    tm->cache_arena == b->arena))
    {
      cc = tm->cache;
      n = cc->n_objs[c];

      if (PREDICT_FALSE (n == clib_mem_heap_main.class_cache_sz[c]))
	{
	  clib_mem_cache_flush_class (h, cc, c, n >> 1);
	  __atomic_store_n (&cc->n_flushes, cc->n_flushes + 1, __ATOMIC_RELAXED);
	  n -= n >> 1;
	}

      cc->objs[c][n] = p;
      __atomic_store_n (cc->n_objs + c, n + 1, __ATOMIC_RELAXED);
    }
  else
    {
      clib_mem_arena_t *a = h->arenas + b->arena;
      clib_mem_lock (h, &a->lock);
      clib_mem_slab_put_objs (h, a, &p, 1);
      clib_mem_unlock (h, &a->lock);
      clib_mem_return_queued (h);
    }
}

/* large runs */
static_always_inline void *
clib_mem_large_alloc_cached (clib_mem_heap_t *h, u32 arena, uword size, uword align)
{
  u32 n = round_pow2 (size, clib_mem_block_sz) >> CLIB_MEM_LOG2_BLOCK_SZ;
  u32 bin = n - CLIB_MEM_CACHE_MIN_LARGE_BLOCKS, i;
  clib_mem_cache_t *cc;
  void *p;

  /* a bigger size doesn't fit the number of blocks */
  if (size <= clib_mem_cache_max_large_sz && bin < CLIB_MEM_CACHE_N_LARGE_BINS &&
      align <= clib_mem_block_sz && (cc = clib_mem_cache_get (h, &clib_mem_thread_main)) &&
      (arena == clib_mem_any_arena || arena == cc->arena) && (i = cc->n_large[bin]))
    {
      cc->n_large[bin] = --i;
      __atomic_store_n (&cc->large_blocks, cc->large_blocks - n, __ATOMIC_RELAXED);
      return clib_mem_block_addr (h, cc->large[bin][i]);
    }

  p = clib_mem_large_alloc (h, arena, size, align, CLIB_MEM_SEG_KIND_LARGE);
  clib_mem_slow_path_end (h);
  return p;
}

static_always_inline void
clib_mem_large_free_cached (clib_mem_heap_t *h, clib_mem_block_t *b)
{
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;
  clib_mem_cache_t *cc = tm->cache;
  u32 n = b->n, bin = n - CLIB_MEM_CACHE_MIN_LARGE_BLOCKS, i;

  if (bin < CLIB_MEM_CACHE_N_LARGE_BINS && tm->cache_heap == h && tm->cache_heap_id == h->id &&
      tm->cache_arena == b->arena && (i = cc->n_large[bin]) < CLIB_MEM_CACHE_LARGE_PER_BIN &&
      cc->large_blocks + n <= 1U << clib_mem_log2_cache_large_blocks)
    {
      cc->large[bin][i] = b - h->blocks;
      cc->n_large[bin] = i + 1;
      __atomic_store_n (&cc->large_blocks, cc->large_blocks + n, __ATOMIC_RELAXED);
      return;
    }

  clib_mem_large_free (h, b);
}

/* object lookup */
static_always_inline clib_mem_block_t *
clib_mem_object_block (clib_mem_heap_t *h, void *p)
{
  return h->blocks + clib_mem_block_index (h, p);
}

static_always_inline uword
clib_mem_object_size (clib_mem_heap_t *h, void *p)
{
  clib_mem_block_t *b = clib_mem_object_block (h, p);

  if (PREDICT_TRUE (b->kind == CLIB_MEM_BLOCK_SLAB))
    return clib_mem_heap_main.class_size[b->size_class];

  ASSERT (b->is_head);
  return (uword) b->n << CLIB_MEM_LOG2_BLOCK_SZ;
}

static_always_inline void *
clib_mem_object_alloc (clib_mem_heap_t *h, uword size, uword align, u32 arena)
{
  u8 alloc_numa = clib_mem_thread_main.alloc_numa;

  if (PREDICT_FALSE (alloc_numa))
    arena = clib_mem_numa_arena (h, alloc_numa - 1);

  if (PREDICT_TRUE (size <= CLIB_MEM_MAX_SMALL_SZ && align < clib_mem_block_sz))
    {
      u32 c = clib_mem_size_to_class (size, align);
      if (PREDICT_TRUE (c <= h->max_class))
	return clib_mem_small_alloc (h, arena, c);
    }

  return clib_mem_large_alloc_cached (h, arena, size, align);
}

static_always_inline void
clib_mem_object_free (clib_mem_heap_t *h, clib_mem_block_t *b, void *p)
{
  if (PREDICT_TRUE (b->kind == CLIB_MEM_BLOCK_SLAB))
    clib_mem_small_free (h, b, p);
  else if (b->kind == CLIB_MEM_BLOCK_LARGE)
    clib_mem_large_free_cached (h, b);
  else
    {
      ASSERT (b->kind == CLIB_MEM_BLOCK_HUGE && b->is_head);
      clib_mem_huge_free (h, b);
    }
}

/* Call serial number for debugger breakpoints. */
uword clib_mem_validate_serial = 0;

int
clib_mem_is_traced (void)
{
  clib_mem_heap_t *h = clib_mem_get_heap ();
  return (h->traced) != 0;
}

__clib_export void
clib_mem_trim (clib_mem_heap_t *heap)
{
  clib_mem_heap_t *h = heap ? heap : clib_mem_get_heap ();

  uword returned = __atomic_load_n (&h->returned_bytes, __ATOMIC_RELAXED), returned_now;

  /* users of an unlocked heap serialize access themselves */
  if (h->locked)
    clib_mem_heap_trim (h, 0, 1);

  if (h->locked && __atomic_load_n (&h->collapse, __ATOMIC_RELAXED) &&
      __atomic_exchange_n (&h->collapsing, 1, __ATOMIC_ACQUIRE) == 0)
    {
      clib_mem_heap_collapse (h, clib_mem_collapse_per_trim, clib_mem_collapse_checks_per_trim);
      __atomic_store_n (&h->collapsing, 0, __ATOMIC_RELEASE);
    }

  returned_now = __atomic_load_n (&h->returned_bytes, __ATOMIC_RELAXED);
  if (returned_now > returned)
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_DEBUG, "trim returned %U to the kernel", format_memory_size,
		  returned_now - returned);

  clib_mem_slow_path_end (h);
}

/* thread cache hits need no stack frame, so they are checked before the
 * out of line paths, which handle everything else */
static_always_inline void *
clib_mem_cache_alloc_fast (clib_mem_heap_t *h, uword size, uword align)
{
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;
  clib_mem_cache_t *cc = tm->cache;
  u32 c, n;

  if (PREDICT_FALSE (tm->cache_heap != h || tm->cache_heap_id != h->id ||
		     tm->cache_numa != os_get_numa_index () || tm->alloc_numa || h->traced ||
		     align > clib_mem_block_sz))
    return 0;

  if (PREDICT_TRUE (size <= CLIB_MEM_MAX_SMALL_SZ && align < clib_mem_block_sz))
    {
      /* classes above max_class are never cached */
      c = clib_mem_size_to_class (size, align);
      n = cc->n_objs[c];
      if (PREDICT_FALSE (n == 0))
	return 0;

      __atomic_store_n (cc->n_objs + c, n - 1, __ATOMIC_RELAXED);
      return cc->objs[c][n - 1];
    }

  /* a bigger size doesn't fit the number of blocks */
  if (size > clib_mem_cache_max_large_sz)
    return 0;

  n = round_pow2 (size, clib_mem_block_sz) >> CLIB_MEM_LOG2_BLOCK_SZ;
  c = n - CLIB_MEM_CACHE_MIN_LARGE_BLOCKS;
  if (c >= CLIB_MEM_CACHE_N_LARGE_BINS || cc->n_large[c] == 0)
    return 0;

  __atomic_store_n (&cc->large_blocks, cc->large_blocks - n, __ATOMIC_RELAXED);
  return clib_mem_block_addr (h, cc->large[c][--cc->n_large[c]]);
}

static_always_inline int
clib_mem_cache_free_fast (clib_mem_heap_t *h, void *p)
{
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;
  clib_mem_cache_t *cc = tm->cache;
  clib_mem_block_t *b;
  u32 c, n;

  if (PREDICT_FALSE (tm->cache_heap != h || tm->cache_heap_id != h->id || h->traced ||
		     !clib_mem_heap_contains (h, p)))
    return 0;

  b = clib_mem_object_block (h, p);
  if (PREDICT_FALSE (b->kind != CLIB_MEM_BLOCK_SLAB))
    {
      n = b->n;
      c = n - CLIB_MEM_CACHE_MIN_LARGE_BLOCKS;
      if (b->kind != CLIB_MEM_BLOCK_LARGE || c >= CLIB_MEM_CACHE_N_LARGE_BINS ||
	  b->arena != tm->cache_arena || cc->n_large[c] == CLIB_MEM_CACHE_LARGE_PER_BIN ||
	  cc->large_blocks + n > 1U << clib_mem_log2_cache_large_blocks)
	return 0;

      clib_mem_poison (p, (uword) n << CLIB_MEM_LOG2_BLOCK_SZ);
      cc->large[c][cc->n_large[c]++] = b - h->blocks;
      __atomic_store_n (&cc->large_blocks, cc->large_blocks + n, __ATOMIC_RELAXED);
      return 1;
    }

  c = b->size_class;
  n = cc->n_objs[c];
  if (PREDICT_FALSE (b->arena != tm->cache_arena || n == clib_mem_heap_main.class_cache_sz[c]))
    return 0;

  clib_mem_poison (p, clib_mem_heap_main.class_size[c]);
  cc->objs[c][n] = p;
  __atomic_store_n (cc->n_objs + c, n + 1, __ATOMIC_RELAXED);
  return 1;
}

/* not through the log callback, which would allocate from the exhausted
 * heap */
static void
clib_mem_out_of_memory (clib_mem_heap_t *h, uword size, uword align)
{
  fprintf (stderr, "heap '%s' cannot allocate %lu bytes aligned to %lu\n", h->name, size, align);
  os_out_of_memory ();
}

static __clib_noinline void *
clib_mem_heap_alloc_slow (clib_mem_heap_t *h, uword size, uword align,
			  int os_out_of_memory_on_failure)
{
  void *p = 0;

  if (h == 0)
    h = clib_mem_get_heap ();

  if (size <= clib_mem_max_request_sz)
    p = clib_mem_object_alloc (h, size + CLIB_MEM_REDZONE_SZ, align, clib_mem_any_arena);

  if (PREDICT_FALSE (0 == p))
    {
      if (os_out_of_memory_on_failure)
	clib_mem_out_of_memory (h, size, align);
      return 0;
    }

  if (PREDICT_FALSE (h->traced))
    clib_mem_trace_get (h, pointer_to_uword (p), clib_mem_object_size (h, p));

  clib_mem_unpoison (p, size);
  return p;
}

/* Memory allocator which may call os_out_of_memory() if it fails */
static_always_inline void *
clib_mem_heap_alloc_inline (void *heap, uword size, uword align, int os_out_of_memory_on_failure)
{
  /* the thread's first allocation initializes it on the slow path */
  clib_mem_heap_t *h = heap ? heap : clib_mem_thread_main.active_heap;
  void *p = 0;

  align = clib_max (CLIB_MEM_MIN_ALIGN, align);

  if (PREDICT_TRUE (h != 0 && size <= clib_mem_max_request_sz))
    p = clib_mem_cache_alloc_fast (h, size + CLIB_MEM_REDZONE_SZ, align);

  if (PREDICT_TRUE (p != 0))
    {
      clib_mem_unpoison (p, size);
      return p;
    }

  return clib_mem_heap_alloc_slow (h, size, align, os_out_of_memory_on_failure);
}

/* Memory allocator which calls os_out_of_memory() when it fails */
__clib_export __clib_flatten void *
clib_mem_alloc (uword size)
{
  return clib_mem_heap_alloc_inline (0, size, CLIB_MEM_MIN_ALIGN,
				     /* os_out_of_memory */ 1);
}

__clib_export __clib_flatten void *
clib_mem_alloc_aligned (uword size, uword align)
{
  return clib_mem_heap_alloc_inline (0, size, align,
				     /* os_out_of_memory */ 1);
}

/* Memory allocator which calls os_out_of_memory() when it fails */
__clib_export __clib_flatten void *
clib_mem_alloc_or_null (uword size)
{
  return clib_mem_heap_alloc_inline (0, size, CLIB_MEM_MIN_ALIGN,
				     /* os_out_of_memory */ 0);
}

__clib_export __clib_flatten void *
clib_mem_alloc_aligned_or_null (uword size, uword align)
{
  return clib_mem_heap_alloc_inline (0, size, align,
				     /* os_out_of_memory */ 0);
}

__clib_export __clib_flatten void *
clib_mem_heap_alloc (void *heap, uword size)
{
  return clib_mem_heap_alloc_inline (heap, size, CLIB_MEM_MIN_ALIGN,
				     /* os_out_of_memory */ 1);
}

__clib_export __clib_flatten void *
clib_mem_heap_alloc_aligned (void *heap, uword size, uword align)
{
  return clib_mem_heap_alloc_inline (heap, size, align,
				     /* os_out_of_memory */ 1);
}

__clib_export __clib_flatten void *
clib_mem_heap_alloc_or_null (void *heap, uword size)
{
  return clib_mem_heap_alloc_inline (heap, size, CLIB_MEM_MIN_ALIGN,
				     /* os_out_of_memory */ 0);
}

__clib_export __clib_flatten void *
clib_mem_heap_alloc_aligned_or_null (void *heap, uword size, uword align)
{
  return clib_mem_heap_alloc_inline (heap, size, align,
				     /* os_out_of_memory */ 0);
}

static int
clib_mem_resize_in_place (clib_mem_heap_t *h, void *p, uword new_size)
{
  clib_mem_block_t *b = clib_mem_object_block (h, p);
  u32 n_new;
  int ok;

  /* an object which shrinks to half of its class or less moves to a
   * smaller one */
  if (b->kind == CLIB_MEM_BLOCK_SLAB)
    {
      uword size = clib_mem_heap_main.class_size[b->size_class];
      return new_size <= size && (new_size > size >> 1 || b->size_class == 0);
    }

  /* a bigger size doesn't fit the number of blocks */
  if (new_size > (uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ)
    return 0;

  n_new = round_pow2 (new_size, clib_mem_block_sz) >> CLIB_MEM_LOG2_BLOCK_SZ;
  if (new_size <= clib_mem_heap_main.class_size[h->max_class] >> 1 || n_new == 0)
    return 0;

  if (n_new == b->n)
    return 1;

  if (b->kind == CLIB_MEM_BLOCK_LARGE)
    return clib_mem_large_resize (h, b, n_new);

  ok = clib_mem_huge_resize (h, b, n_new);
  clib_mem_slow_path_end (h);
  return ok;
}

__clib_export __clib_flatten void *
clib_mem_heap_realloc_aligned (void *heap, void *p, uword new_size, uword align)
{
  uword old_alloc_size;
  clib_mem_heap_t *h = heap ? heap : clib_mem_get_heap ();
  void *new;

  ASSERT (count_set_bits (align) == 1);

  if (p == 0)
    return clib_mem_heap_alloc_inline (h, new_size, align, 1);

  h = clib_mem_heap_find (h, p);
  old_alloc_size = clib_mem_object_size (h, p);

  if (new_size > clib_mem_max_request_sz)
    clib_mem_out_of_memory (h, new_size, align);

  if (new_size + CLIB_MEM_REDZONE_SZ == old_alloc_size && pointer_is_aligned (p, align))
    {
      clib_mem_unpoison (p, new_size);
      return p;
    }

  /* what the object gives up must not stay accessible, poisoned before a
   * shrink frees it, the copy below unpoisons it again */
  clib_mem_poison (p, old_alloc_size);

  if (pointer_is_aligned (p, align) &&
      clib_mem_resize_in_place (h, p, new_size + CLIB_MEM_REDZONE_SZ))
    {
      clib_mem_unpoison (p, new_size);

      if (PREDICT_FALSE (h->traced))
	{
	  clib_mem_trace_put (h, pointer_to_uword (p), old_alloc_size);
	  clib_mem_trace_get (h, pointer_to_uword (p), clib_mem_object_size (h, p));
	}

      return p;
    }

  /* the new object stays on the numa node of the old one, unless the
   * thread chose a node */
  new =
    clib_mem_object_alloc (h, new_size + CLIB_MEM_REDZONE_SZ, clib_max (CLIB_MEM_MIN_ALIGN, align),
			   clib_mem_object_block (h, p)->arena);
  if (new == 0)
    {
      /* no room for a smaller object, the old one still holds the data */
      if (pointer_is_aligned (p, align) && new_size + CLIB_MEM_REDZONE_SZ <= old_alloc_size)
	{
	  clib_mem_unpoison (p, new_size);
	  return p;
	}

      clib_mem_out_of_memory (h, new_size, align);
    }

  if (PREDICT_FALSE (h->traced))
    clib_mem_trace_get (h, pointer_to_uword (new), clib_mem_object_size (h, new));

  clib_mem_unpoison (new, new_size);
  clib_mem_unpoison (p, old_alloc_size);
  clib_memcpy_fast (new, p, clib_min (new_size, old_alloc_size));
  clib_mem_heap_free (h, p);
  return new;
}

__clib_export __clib_flatten void *
clib_mem_heap_realloc (void *heap, void *p, uword new_size)
{
  return clib_mem_heap_realloc_aligned (heap, p, new_size, CLIB_MEM_MIN_ALIGN);
}

__clib_export __clib_flatten void *
clib_mem_realloc_aligned (void *p, uword new_size, uword align)
{
  return clib_mem_heap_realloc_aligned (0, p, new_size, align);
}

__clib_export __clib_flatten void *
clib_mem_realloc (void *p, uword new_size)
{
  return clib_mem_heap_realloc_aligned (0, p, new_size, CLIB_MEM_MIN_ALIGN);
}

__clib_export __clib_flatten uword
clib_mem_heap_is_heap_object (void *heap, void *p)
{
  clib_mem_heap_t *h = heap ? heap : clib_mem_get_heap ();
  u8 kind;

  if (!clib_mem_heap_contains (h, p))
    return 0;

  kind = clib_mem_object_block (h, p)->kind;
  return kind == CLIB_MEM_BLOCK_SLAB || kind == CLIB_MEM_BLOCK_LARGE || kind == CLIB_MEM_BLOCK_HUGE;
}

__clib_export __clib_flatten uword
clib_mem_is_heap_object (void *p)
{
  return clib_mem_heap_is_heap_object (0, p);
}

static __clib_noinline void
clib_mem_heap_free_slow (clib_mem_heap_t *h, void *p)
{
  if (p == 0)
    return;

  h = clib_mem_heap_find (h ? h : clib_mem_get_heap (), p);

  if (PREDICT_FALSE (h->traced))
    clib_mem_trace_put (h, pointer_to_uword (p), clib_mem_object_size (h, p));
  clib_mem_poison (p, clib_mem_object_size (h, p));

  clib_mem_object_free (h, clib_mem_object_block (h, p), p);
}

__clib_export __clib_flatten void
clib_mem_heap_free (void *heap, void *p)
{
  clib_mem_heap_t *h = heap ? heap : clib_mem_thread_main.active_heap;

  if (PREDICT_TRUE (h != 0 && clib_mem_cache_free_fast (h, p)))
    return;

  clib_mem_heap_free_slow (h, p);
}

__clib_export __clib_flatten void
clib_mem_free (void *p)
{
  clib_mem_heap_free (0, p);
}

__clib_export __clib_flatten uword
clib_mem_size (void *p)
{
  clib_mem_heap_t *h;

  if (p == 0)
    return 0;

  h = clib_mem_heap_find (clib_mem_thread_main.active_heap, p);
  return clib_mem_object_size (h, p);
}

__clib_export void
clib_mem_free_s (void *p)
{
  uword size = clib_mem_size (p);
  clib_mem_unpoison (p, size);
  memset_s_inline (p, size, 0, size);
  clib_mem_free (p);
}
