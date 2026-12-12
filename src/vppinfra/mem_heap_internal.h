/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <pthread.h>
#include <sched.h>
#include <vppinfra/format.h>
#include <vppinfra/lock.h>

/* sizes of arrays and what they are made of, the compiler needs them as
 * constants */
#define CLIB_MEM_LOG2_BLOCK_SZ	    12
#define CLIB_MEM_MAX_SMALL_SZ	    (1 << 15)
#define CLIB_MEM_SLAB_MAX_OBJS	    (1 << 8)
#define CLIB_MEM_SLAB_RECORD_SZ	    (1 << 6)
#define CLIB_MEM_N_BUCKETS	    (1 << 7)
#define CLIB_MEM_CACHE_SZ	    (1 << 6)
#define CLIB_MEM_LOG2_BMP_WORD_BITS 6
#define CLIB_MEM_BMP_WORD_BITS	    (1 << CLIB_MEM_LOG2_BMP_WORD_BITS)
#define CLIB_MEM_NO_CLASS	    0xff
#define CLIB_MEM_LOG2_MIN_SEG_SZ    22

/* thread caches also keep large runs of up to 256K, at most 1M per thread */
#define CLIB_MEM_CACHE_MIN_LARGE_BLOCKS	     ((CLIB_MEM_MAX_SMALL_SZ >> CLIB_MEM_LOG2_BLOCK_SZ) + 1)
#define CLIB_MEM_LOG2_CACHE_MAX_LARGE_BLOCKS 6
#define CLIB_MEM_CACHE_N_LARGE_BINS                                                                \
  ((1 << CLIB_MEM_LOG2_CACHE_MAX_LARGE_BLOCKS) - CLIB_MEM_CACHE_MIN_LARGE_BLOCKS + 1)
#define CLIB_MEM_CACHE_LARGE_PER_BIN 2

/* objects have no headers between them, so with address sanitizer every
 * object gets a poisoned tail which catches overflows into the next one */
#ifdef CLIB_SANITIZE_ADDR
#define CLIB_MEM_REDZONE_SZ 16
#else
#define CLIB_MEM_REDZONE_SZ 0
#endif

static const uword clib_mem_block_sz = 1ULL << CLIB_MEM_LOG2_BLOCK_SZ;
static const u32 clib_mem_list_end = 0xffffffff;

/* 8 TiB, block and segment counts fit 32 bits also when rounded up */
static const uword clib_mem_max_heap_blocks = 1ULL << 31;
static const u32 clib_mem_any_arena = 0xff;
static const u32 clib_mem_log2_spins_per_yield = 8;

static const u32 clib_mem_slab_max_blocks = 1 << 6;
static const u32 clib_mem_log2_min_slab_blocks = 2;
static const u32 clib_mem_log2_heap_slab_ratio = 6;

static const u32 clib_mem_log2_cache_bytes = 16;
/* big classes still refill several objects per lock */
static const u32 clib_mem_min_cache_sz = 16;
static const u32 clib_mem_log2_cache_large_blocks = 8;
static const uword clib_mem_cache_max_large_sz =
  1ULL << (CLIB_MEM_LOG2_CACHE_MAX_LARGE_BLOCKS + CLIB_MEM_LOG2_BLOCK_SZ);

/* adding the redzone must not wrap the size */
static const uword clib_mem_max_request_sz = ~(uword) 0 - CLIB_MEM_REDZONE_SZ;

/* collapse to transparent hugepages: a range may have at most 1/16 of its
 * pages not resident, the collapse fills them in */
static const u32 clib_mem_log2_thp_max_missing = 4;
static const u32 clib_mem_collapse_per_trim = 32;

/* a trim looks at the resident pages of that many ranges, the next one goes
 * on where it stopped; this bounds the time a trim of a big heap takes */
static const u32 clib_mem_collapse_checks_per_trim = 512;

/* the main thread looks at that many ranges for each segment which is taken
 * from the pool, a few of them each time it leaves a slow path */
static const u32 clib_mem_collapse_per_seg = 2;
static const u32 clib_mem_collapse_per_call = 2;

/* smaller heaps mapped by the allocator are one segment, without arenas per
 * numa node and without thread caches; their slabs are at most 1/64 of the
 * heap */
static const u32 clib_mem_log2_min_segmented_heap_sz = 24;

/* an arena keeps segments for slabs, for large runs and a spare one, so
 * with fewer segments per node the heap is one arena */
static const u32 clib_mem_log2_min_segs_per_arena = 3;

/* free memory which is kept for reuse: empty slabs of an arena up to 1/8 of
 * its slabs, and at least 1 MiB, free segments of the pool with their pages
 * up to 1/8 of the segments in use, and at least 2; what is freed beyond
 * that goes back, empty slabs to free runs and segments to the kernel, so
 * memory freed for good is given back without anybody asking for it, while
 * memory which is freed and allocated again in turns stays */
static const u32 clib_mem_log2_keep_ratio = 3;
static const u32 clib_mem_min_empty_slab_blocks = 256;
static const u32 clib_mem_min_resident_segs = 2;

/* state of a segment, an arena index if it is none of these */
enum
{
  CLIB_MEM_SEG_HUGE = 0x40, /* or'ed with the arena index */
  CLIB_MEM_SEG_FREE = 0x80,
  CLIB_MEM_SEG_RETURNED,
  CLIB_MEM_SEG_RETURNING,
  CLIB_MEM_SEG_RETURN_QUEUED, /* out of the pool, pages to be returned */
  CLIB_MEM_SEG_UNUSED,	      /* never used, not resident */
};

static const u32 clib_mem_seg_not_bound = 0xff; /* numa node of a segment */

/* slabs and large runs use separate segments, so long lived small objects
 * don't pin segments which large runs would leave free */
enum
{
  CLIB_MEM_SEG_KIND_SLAB,
  CLIB_MEM_SEG_KIND_LARGE,
  CLIB_MEM_N_SEG_KINDS,
};

STATIC_ASSERT ((CLIB_MEM_SEG_KIND_SLAB ^ 1) == CLIB_MEM_SEG_KIND_LARGE, "kinds are a pair");

static const u32 clib_mem_min_segs_for_kinds = 4;

STATIC_ASSERT (CLIB_MAX_NUMAS <= CLIB_MEM_SEG_HUGE, "arena index overlaps");

typedef enum
{
  CLIB_MEM_BLOCK_UNUSED = 0,
  CLIB_MEM_BLOCK_META,
  CLIB_MEM_BLOCK_FREE,
  CLIB_MEM_BLOCK_SLAB,
  CLIB_MEM_BLOCK_LARGE,
  CLIB_MEM_BLOCK_HUGE,
} clib_mem_block_kind_t;

struct clib_mem_slab_;

/* one per 4K block, only head and tail of a run are kept up to date, slab
 * blocks are all valid so any object pointer finds its slab */
typedef struct
{
  u32 n; /* run length on the head block, distance to the head otherwise */
  u8 kind;
  u8 is_head;
  u8 size_class; /* size bucket on the head of a free run */
  u8 arena;
  union
  {
    struct
    {
      u32 next, prev; /* free run bucket list */
    };
    struct clib_mem_slab_ *slab;
  };
} clib_mem_block_t;

STATIC_ASSERT_SIZEOF (clib_mem_block_t, 16);

/* how much free memory is kept for reuse on top of the fixed part (credit):
 * what was given back and then needed again is added right away. Each time
 * as much memory was taken as may be kept, what was kept all that time and
 * not needed is taken off. Only allocations change it, so memory which is
 * freed and allocated in turns stays, however long it takes to free it */
typedef struct
{
  u32 credit;
  u32 n_taken;
  u32 n_kept; /* when counting what is taken started */
  u32 low;    /* least which was kept since */
} clib_mem_keep_t;

typedef struct clib_mem_slab_
{
  u64 free_bmp[CLIB_MEM_SLAB_MAX_OBJS >> CLIB_MEM_LOG2_BMP_WORD_BITS];
  struct clib_mem_slab_ *next, *prev;
  u8 *start;
  u32 head_block;
  u16 n_free;
  u8 size_class;
} clib_mem_slab_t;

STATIC_ASSERT (sizeof (clib_mem_slab_t) <= CLIB_MEM_SLAB_RECORD_SZ, "slab record too big");

typedef struct
{
  u8 lock;
} clib_mem_lock_t;

/* free runs of one segment, by size bucket */
typedef struct
{
  u64 bucket_bmp[CLIB_MEM_N_BUCKETS >> CLIB_MEM_LOG2_BMP_WORD_BITS];
  u32 bucket_head[CLIB_MEM_N_BUCKETS];
} clib_mem_seg_runs_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  clib_mem_lock_t lock;
  u8 index;
  u8 numa_node;
  u32 n_segs;
  u32 n_free_segs;
  u64 bucket_bmp[CLIB_MEM_N_SEG_KINDS][CLIB_MEM_N_BUCKETS >> CLIB_MEM_LOG2_BMP_WORD_BITS];
  u32 bucket_count[CLIB_MEM_N_SEG_KINDS][CLIB_MEM_N_BUCKETS];
  u64 *seg_bmp[CLIB_MEM_N_SEG_KINDS]; /* segments with free runs */
  /* a segment bitmap per bucket, segments with free runs of the bucket */
  u64 *bucket_segs[CLIB_MEM_N_SEG_KINDS];
  u32 last_run[CLIB_MEM_N_SEG_KINDS]; /* tried first by next allocation */

  /* shortest run the arena failed to get, ~0 if none; no run of that length
   * or more can be had until memory is freed to the arena or to the pool,
   * so an arena which is out of memory doesn't search again each time */
  u32 exhausted_run[CLIB_MEM_N_SEG_KINDS];
  u32 pool_epoch;
  clib_mem_slab_t *partial[CLIB_MEM_N_CLASSES];
  clib_mem_slab_t *empty[CLIB_MEM_N_CLASSES]; /* kept until memory is needed */

  /* stats */
  uword used_bytes;
  uword free_blocks;
  uword slab_blocks;
  uword large_blocks;
  uword huge_blocks;
  uword meta_blocks;
  uword n_slabs;
  uword empty_slab_blocks;
  clib_mem_keep_t slab_keep;
  u32 released_slab_blocks; /* given back for being too many */
  u64 class_taken_bmp;	    /* classes which took a slab lately */
  u32 class_slabs[CLIB_MEM_N_CLASSES];
  u32 class_free[CLIB_MEM_N_CLASSES]; /* free objects in slabs */
} clib_mem_arena_t;

/* the owner thread writes arena, counters and stats with relaxed atomic
 * stores, as the heap statistics read them without a lock */
typedef struct
{
  u8 arena;
  u16 n_objs[CLIB_MEM_N_CLASSES];
  void *objs[CLIB_MEM_N_CLASSES][CLIB_MEM_CACHE_SZ];

  /* large runs by number of blocks */
  u32 large_blocks;
  u8 n_large[CLIB_MEM_CACHE_N_LARGE_BINS];
  u32 large[CLIB_MEM_CACHE_N_LARGE_BINS][CLIB_MEM_CACHE_LARGE_PER_BIN];

  /* stats, kept on the slow paths only */
  clib_thread_index_t thread_index;
  u64 n_refills, n_flushes;
} clib_mem_cache_t;

#define foreach_clib_mem_heap_flag                                                                 \
  _ (locked, "locked")                                                                             \
  _ (traced, "traced")                                                                             \
  _ (unmap_on_destroy, "unmap-on-destroy")                                                         \
  _ (numa, "numa")                                                                                 \
  _ (thread_cache, "thread-cache")                                                                 \
  _ (populated, "populated")

/* turned off when the kernel can't do it, by any thread which trims, so
 * these and the error numbers are read and written as relaxed atomics */
#define foreach_clib_mem_heap_mode                                                                 \
  _ (return_pages, "return-pages")                                                                 \
  _ (collapse, "collapse")

struct clib_mem_heap_t
{
  void *base;
  uword size;
  u8 *data;
  clib_mem_block_t *blocks;
  clib_mem_arena_t *arenas;
  u8 *seg_state;
  u8 *seg_numa;
  u8 *seg_kind;
  u64 *seg_free_bmp;
  clib_mem_seg_runs_t *seg_runs;
  clib_mem_cache_t **caches;
  u64 id;
  u32 n_blocks;
  u32 n_segs;
  u32 n_seg_words;
  u32 n_caches;
  u32 n_meta_blocks;
  u32 top_run;
  u8 log2_seg_blocks;
  u8 n_arenas;
  u8 top_bucket;
  clib_mem_page_sz_t log2_page_sz : 8;

#define _(f, str) u8 f : 1;
  foreach_clib_mem_heap_flag;
#undef _

#define _(f, str) u8 f;
  foreach_clib_mem_heap_mode;
#undef _

  u8 numa_to_arena[CLIB_MAX_NUMAS];
  clib_mem_lock_t lock;
  uword returned_bytes; /* changed with the heap lock, read without */
  u32 n_free_resident;	/* segments of the pool with their pages */
  u32 n_pool_segs;
  clib_mem_keep_t seg_keep;
  u32 n_released_segs; /* pages returned for being too many */

  /* ranges of transparent hugepage size which were collapsed, and the
   * segment being collapsed, which trim doesn't return meanwhile; one
   * thread collapses at a time */
  u64 *thp_bmp;
  u8 log2_thp_blocks;
  u32 collapse_seg;
  u32 collapse_next;

  /* changes when a segment goes to the pool */
  u32 pool_epoch;

  /* segments out of the pool while their pages are returned, and those of
   * them which wait for a thread which holds no lock to do that */
  u32 n_returning;
  u32 n_return_queued;

  /* ranges the main thread still looks at to collapse them */
  u32 collapse_budget;
  u8 collapsing;

  /* failures happen where no log is possible, the thread logs them when it
   * holds no lock */
  u32 n_bind_failures, n_return_failures;
  int bind_errno, return_errno;

  /* slab layout, classes above max_class use large runs */
  u8 max_class;
  u8 slab_blocks[CLIB_MEM_N_CLASSES];
  u16 slab_n_objs[CLIB_MEM_N_CLASSES];

  /* name - _MUST_ be last */
  char name[0];
};

/* the range is kept here, so a lookup doesn't read the header of a heap
 * which another thread may be destroying */
typedef struct
{
  u8 *start, *end;
  clib_mem_heap_t *heap;
} clib_mem_registry_entry_t;

typedef struct
{
  clib_mem_lock_t lock;

  /* for the list of heaps in clib_mem_main, which is allocated from the
   * main heap, so not with the lock above held */
  clib_mem_lock_t heaps_lock;

  /* heaps created by this process, sorted by address, read without the lock
   * and retried when seq changed; odd seq means a change is in progress */
  clib_mem_registry_entry_t *heaps;
  u32 n_heaps;
  u32 max_heaps;
  u32 seq;
  u64 last_heap_id;

  /* thread cache slots */
  u64 *slot_bmp;
  u32 n_slot_words;
  pthread_key_t key;
  u8 key_ok;

  /* size of a transparent hugepage, 0 if there are none */
  u8 log2_thp_sz;

  /* size classes */
  u8 classes_ready;
  u32 class_size[CLIB_MEM_N_CLASSES];
  u32 class_recip[CLIB_MEM_N_CLASSES];
  u8 class_cache_sz[CLIB_MEM_N_CLASSES];
  u8 class_by_16[65];
  u8 align_class[8][CLIB_MEM_N_CLASSES];
} clib_mem_heap_main_t;

extern clib_mem_heap_main_t clib_mem_heap_main;

void clib_mem_lock_contended (clib_mem_lock_t *l);
void clib_mem_seg_bind (clib_mem_heap_t *h, u32 seg, u32 n_segs, u8 numa_node);
void clib_mem_seg_set_used (clib_mem_heap_t *h, u32 seg, u8 state);
void clib_mem_return_queued_slow (clib_mem_heap_t *h);
uword clib_mem_heap_thp_bytes (clib_mem_heap_t *h);
void clib_mem_heap_collapse_some (clib_mem_heap_t *h);
void clib_mem_log_failures_slow (clib_mem_heap_t *h, clib_mem_thread_main_t *tm);
void clib_mem_run_insert (clib_mem_heap_t *h, clib_mem_arena_t *a, u32 s, u32 n);

static_always_inline void
clib_mem_lock_raw (clib_mem_lock_t *l)
{
  u8 free = 0;

  if (PREDICT_FALSE (
	!__atomic_compare_exchange_n (&l->lock, &free, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)))
    clib_mem_lock_contended (l);
}

static_always_inline void
clib_mem_unlock_raw (clib_mem_lock_t *l)
{
  CLIB_SPINLOCK_UNLOCK (l->lock);
}

static_always_inline void
clib_mem_lock (clib_mem_heap_t *h, clib_mem_lock_t *l)
{
  if (h->locked)
    clib_mem_lock_raw (l);
}

static_always_inline void
clib_mem_unlock (clib_mem_heap_t *h, clib_mem_lock_t *l)
{
  if (h->locked)
    clib_mem_unlock_raw (l);
}

static_always_inline u32
clib_mem_bmp_n_words (u32 n_bits)
{
  return (n_bits + CLIB_MEM_BMP_WORD_BITS - 1) >> CLIB_MEM_LOG2_BMP_WORD_BITS;
}

static_always_inline void
clib_mem_bmp_set (u64 *bmp, u32 i)
{
  u32 word = i >> CLIB_MEM_LOG2_BMP_WORD_BITS, bit = i & (CLIB_MEM_BMP_WORD_BITS - 1);

  bmp[word] |= 1ULL << bit;
}

static_always_inline void
clib_mem_bmp_clear (u64 *bmp, u32 i)
{
  u32 word = i >> CLIB_MEM_LOG2_BMP_WORD_BITS, bit = i & (CLIB_MEM_BMP_WORD_BITS - 1);

  bmp[word] &= ~(1ULL << bit);
}

static_always_inline int
clib_mem_bmp_is_set (u64 *bmp, u32 i)
{
  u32 word = i >> CLIB_MEM_LOG2_BMP_WORD_BITS, bit = i & (CLIB_MEM_BMP_WORD_BITS - 1);

  return (bmp[word] >> bit) & 1;
}

/* sets the first n bits, clears the rest of the last word */
static_always_inline void
clib_mem_bmp_set_first (u64 *bmp, u32 n)
{
  u32 n_full = n >> CLIB_MEM_LOG2_BMP_WORD_BITS;

  for (u32 i = 0; i < n_full; i++)
    bmp[i] = ~0ULL;
  if (n & (CLIB_MEM_BMP_WORD_BITS - 1))
    bmp[n_full] = pow2_mask (n & (CLIB_MEM_BMP_WORD_BITS - 1));
}

static_always_inline u32
clib_mem_block_index (clib_mem_heap_t *h, void *p)
{
  return ((u8 *) p - h->data) >> CLIB_MEM_LOG2_BLOCK_SZ;
}

static_always_inline u8 *
clib_mem_block_addr (clib_mem_heap_t *h, u32 bi)
{
  return h->data + ((uword) bi << CLIB_MEM_LOG2_BLOCK_SZ);
}

static_always_inline int
clib_mem_heap_contains (clib_mem_heap_t *h, void *p)
{
  u8 *b = p;
  return b >= h->data && b < h->data + ((uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ);
}

static_always_inline u32
clib_mem_seg_first (clib_mem_heap_t *h, u32 seg)
{
  return seg << h->log2_seg_blocks;
}

static_always_inline u32
clib_mem_seg_end (clib_mem_heap_t *h, u32 seg)
{
  return clib_min ((seg + 1) << h->log2_seg_blocks, h->n_blocks);
}

static_always_inline u32
clib_mem_numa_arena (clib_mem_heap_t *h, u32 numa)
{
  return h->numa_to_arena[numa & (CLIB_MAX_NUMAS - 1)];
}

static_always_inline u32
clib_mem_slab_n_objs (u32 nb, u32 sz)
{
  u32 obj_bytes = (nb << CLIB_MEM_LOG2_BLOCK_SZ) - CLIB_MEM_SLAB_RECORD_SZ;

  return clib_min (obj_bytes / sz, CLIB_MEM_SLAB_MAX_OBJS);
}

/* called by a thread which holds no lock, after it may have freed segments */
static_always_inline void
clib_mem_return_queued (clib_mem_heap_t *h)
{
  if (PREDICT_FALSE (__atomic_load_n (&h->n_return_queued, __ATOMIC_RELAXED)))
    clib_mem_return_queued_slow (h);
}

/* called by slow paths before they return, with no lock held, since the log
 * callback may allocate; pages of segments which were freed go back */
static_always_inline void
clib_mem_slow_path_end (clib_mem_heap_t *h)
{
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;

  clib_mem_return_queued (h);

  if (PREDICT_FALSE (tm->bind_failed || tm->return_failed))
    clib_mem_log_failures_slow (h, tm);

  if (PREDICT_FALSE (__atomic_load_n (&h->collapse_budget, __ATOMIC_RELAXED)) &&
      os_get_thread_index () == 0)
    clib_mem_heap_collapse_some (h);
}

/* free block runs, kept in size buckets with four buckets per power of two
 * blocks */
static_always_inline u32
clib_mem_bucket_index (u32 n)
{
  u32 l, quarter;

  if (n < 4)
    return n;

  /* 4 buckets per power of 2 */
  l = min_log2 (n);
  quarter = (n >> (l - 2)) & 3;
  return ((l - 1) << 2) + quarter;
}

static_always_inline u32
clib_mem_bucket_index_round_up (u32 n)
{
  u32 step;

  if (n < 4)
    return n;

  /* sizes of a bucket are a quarter of a power of 2 apart */
  step = 1 << (min_log2 (n) - 2);
  return clib_mem_bucket_index (n + step - 1);
}

static_always_inline u32
clib_mem_max_run (clib_mem_heap_t *h)
{
  return clib_min (1U << h->log2_seg_blocks, h->n_blocks);
}
