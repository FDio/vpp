/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#include <linux/mempolicy.h>
#endif
#include <vppinfra/format.h>
#include <vppinfra/format_table.h>
#include <vppinfra/lock.h>
#ifndef MADV_COLLAPSE
#define MADV_COLLAPSE 25
#endif
#include <vppinfra/vector/compress.h>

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

/* smaller heaps mapped by the allocator are one segment, without arenas per
 * numa node and without thread caches; their slabs are at most 1/64 of the
 * heap */
static const u32 clib_mem_log2_min_segmented_heap_sz = 24;

/* an arena keeps segments for slabs, for large runs and a spare one, so
 * with fewer segments per node the heap is one arena */
static const u32 clib_mem_log2_min_segs_per_arena = 3;

/* state of a segment, an arena index if it is none of these */
enum
{
  CLIB_MEM_SEG_HUGE = 0x40, /* or'ed with the arena index */
  CLIB_MEM_SEG_FREE = 0x80,
  CLIB_MEM_SEG_RETURNED,
  CLIB_MEM_SEG_RETURNING,
  CLIB_MEM_SEG_UNUSED, /* never used, not resident */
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
  _ (thread_cache, "thread-cache")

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

  /* ranges of transparent hugepage size which were collapsed, and the
   * segment being collapsed, which trim doesn't return meanwhile; one
   * thread collapses at a time */
  u64 *thp_bmp;
  u8 log2_thp_blocks;
  u32 collapse_seg;
  u32 collapse_next;

  /* changes when a segment goes to the pool */
  u32 pool_epoch;

  /* segments out of the pool while their pages are returned */
  u32 n_returning;
  u8 collapsing;

  /* failures counted where no log is possible, clib_mem_trim reports them */
  u32 n_bind_failures, n_return_failures;
  u32 n_bind_failures_logged, n_return_failures_logged;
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
} clib_mem_native_main_t;

static clib_mem_native_main_t clib_mem_native_main;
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
static __clib_noinline void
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

static_always_inline void
clib_mem_arena_not_exhausted (clib_mem_arena_t *a)
{
  a->exhausted_run[CLIB_MEM_SEG_KIND_SLAB] = a->exhausted_run[CLIB_MEM_SEG_KIND_LARGE] = ~0;
}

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
  clib_mem_native_main_t *nm = &clib_mem_native_main;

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

static_always_inline u32
clib_mem_slab_n_objs (u32 nb, u32 sz)
{
  u32 obj_bytes = (nb << CLIB_MEM_LOG2_BLOCK_SZ) - CLIB_MEM_SLAB_RECORD_SZ;

  return clib_min (obj_bytes / sz, CLIB_MEM_SLAB_MAX_OBJS);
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
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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

/* size must not exceed CLIB_MEM_MAX_SMALL_SZ and align must be below block
 * size */
static_always_inline u32
clib_mem_size_to_class (uword size, uword align)
{
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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

/* process-wide registry of heaps, used to find the heap of an object */

static_always_inline void
clib_mem_registry_change_begin (clib_mem_native_main_t *nm)
{
  __atomic_store_n (&nm->seq, nm->seq + 1, __ATOMIC_RELAXED);
  __atomic_thread_fence (__ATOMIC_RELEASE);
}

static_always_inline void
clib_mem_registry_change_end (clib_mem_native_main_t *nm)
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
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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
  clib_mem_native_main_t *nm = &clib_mem_native_main;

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

static clib_mem_heap_t *
clib_mem_registry_find (void *p)
{
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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

static void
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
  clib_mem_bmp_set (h->seg_free_bmp, seg);
  __atomic_store_n (&h->pool_epoch, h->pool_epoch + 1, __ATOMIC_RELAXED);
  if (returned)
    __atomic_store_n (&h->returned_bytes, h->returned_bytes + seg_bytes, __ATOMIC_RELAXED);

  /* also after collapsing was turned off, ranges collapsed before count */
  if (returned && h->log2_thp_blocks)
    for (u32 i = first >> h->log2_thp_blocks; i < end >> h->log2_thp_blocks; i++)
      clib_mem_bmp_clear (h->thp_bmp, i);
}

static void
clib_mem_seg_set_used (clib_mem_heap_t *h, u32 seg, u8 state)
{
  u32 first = clib_mem_seg_first (h, seg), end = clib_mem_seg_end (h, seg);
  uword seg_bytes = (uword) (end - first) << CLIB_MEM_LOG2_BLOCK_SZ;

  if (h->seg_state[seg] == CLIB_MEM_SEG_RETURNED)
    __atomic_store_n (&h->returned_bytes, h->returned_bytes - seg_bytes, __ATOMIC_RELAXED);
  h->n_free_resident -= h->seg_state[seg] == CLIB_MEM_SEG_FREE;
  h->seg_state[seg] = state;
  clib_mem_bmp_clear (h->seg_free_bmp, seg);
}

static_always_inline int
clib_mem_run_is_whole_seg (clib_mem_heap_t *h, u32 s, u32 n)
{
  u32 seg = s >> h->log2_seg_blocks;
  return s == clib_mem_seg_first (h, seg) && s + n == clib_mem_seg_end (h, seg);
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

static void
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

  clib_mem_lock (h, &h->lock);
  clib_mem_seg_set_free (h, seg, 0);
  clib_mem_unlock (h, &h->lock);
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

static_always_inline u32
clib_mem_max_run (clib_mem_heap_t *h)
{
  return clib_min (1U << h->log2_seg_blocks, h->n_blocks);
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
	clib_mem_slab_t *sl = a->empty[c];
	u32 nb = h->slab_blocks[c];

	if (k == CLIB_MEM_SEG_KIND_SLAB && clib_mem_bucket_bmp_has (a->bucket_bmp[k], bi))
	  return n_released;

	/* large runs need a whole free segment of their kind */
	if (k == CLIB_MEM_SEG_KIND_LARGE && a->n_free_segs)
	  return n_released;

	u32 head = sl->head_block;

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
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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
  uword size = clib_mem_native_main.class_size[c];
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
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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
	  clib_mem_slab_list_del (a->partial + c, sl);
	  clib_mem_slab_list_add (a->empty + c, sl);
	  a->empty_slab_blocks += h->slab_blocks[c];
	  clib_mem_arena_not_exhausted (a);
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
}

static void
clib_mem_cache_flush_class (clib_mem_heap_t *h, clib_mem_cache_t *cc, u32 c, u32 n)
{
  clib_mem_arena_t *a = h->arenas + cc->arena;
  u32 left = cc->n_objs[c] - n;

  clib_mem_lock (h, &a->lock);
  clib_mem_slab_put_objs (h, a, cc->objs[c], n);
  clib_mem_unlock (h, &a->lock);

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

      clib_mem_seg_set_used (h, seg, CLIB_MEM_SEG_RETURNING);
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

static void
clib_mem_huge_free_segs (clib_mem_heap_t *h, u32 seg, u32 k)
{
  clib_mem_lock (h, &h->lock);
  for (u32 j = 0; j < k; j++)
    clib_mem_seg_set_free (h, seg + j, 0);
  clib_mem_unlock (h, &h->lock);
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
    clib_mem_huge_free_segs (h, last, 1);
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
  clib_mem_huge_free_segs (h, seg, last - seg);

  clib_mem_lock (h, &a->lock);
  clib_mem_huge_tail_free (h, a, last, e);
  clib_mem_unlock (h, &a->lock);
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
      clib_mem_huge_free_segs (h, last_new + 1, last - last_new - 1);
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

/* called with the lock of the native main held */
static void
clib_mem_slot_free (u32 slot)
{
  clib_mem_native_main_t *nm = &clib_mem_native_main;

  if (slot < nm->n_slot_words << CLIB_MEM_LOG2_BMP_WORD_BITS)
    clib_mem_bmp_clear (nm->slot_bmp, slot);
}

static void
clib_mem_thread_exit (void *arg __clib_unused)
{
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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
  clib_mem_native_main_t *nm = &clib_mem_native_main;

  nm->key_ok = pthread_key_create (&nm->key, clib_mem_thread_exit) == 0;
}

static u32
clib_mem_slot_alloc (void)
{
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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
      clib_mem_native_main_t *nm = &clib_mem_native_main;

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
  uword size = clib_mem_native_main.class_size[c];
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
  uword size = clib_mem_native_main.class_size[c];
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
  u32 n;

  __atomic_store_n (&cc->n_refills, cc->n_refills + 1, __ATOMIC_RELAXED);
  n = clib_mem_arena_get_objs (h, h->arenas + cc->arena, c, cc->objs[c],
			       clib_mem_native_main.class_cache_sz[c] >> 1);
  if (n == 0)
    return clib_mem_small_alloc_as_large (h, cc->arena, c);

  __atomic_store_n (cc->n_objs + c, n - 1, __ATOMIC_RELAXED);
  return cc->objs[c][n - 1];
}

/* small objects */

static __clib_noinline void *
clib_mem_small_alloc_uncached (clib_mem_heap_t *h, u32 arena, u32 c)
{
  void *p;

  if (clib_mem_arena_get_objs (h, h->arenas + arena, c, &p, 1))
    return p;

  return clib_mem_small_alloc_as_large (h, arena, c);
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

      if (PREDICT_FALSE (n == clib_mem_native_main.class_cache_sz[c]))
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
    }
}

/* large runs */

static_always_inline void *
clib_mem_large_alloc_cached (clib_mem_heap_t *h, u32 arena, uword size, uword align)
{
  u32 n = round_pow2 (size, clib_mem_block_sz) >> CLIB_MEM_LOG2_BLOCK_SZ;
  u32 bin = n - CLIB_MEM_CACHE_MIN_LARGE_BLOCKS, i;
  clib_mem_cache_t *cc;

  /* a bigger size doesn't fit the number of blocks */
  if (size <= clib_mem_cache_max_large_sz && bin < CLIB_MEM_CACHE_N_LARGE_BINS &&
      align <= clib_mem_block_sz && (cc = clib_mem_cache_get (h, &clib_mem_thread_main)) &&
      (arena == clib_mem_any_arena || arena == cc->arena) && (i = cc->n_large[bin]))
    {
      cc->n_large[bin] = --i;
      __atomic_store_n (&cc->large_blocks, cc->large_blocks - n, __ATOMIC_RELAXED);
      return clib_mem_block_addr (h, cc->large[bin][i]);
    }

  return clib_mem_large_alloc (h, arena, size, align, CLIB_MEM_SEG_KIND_LARGE);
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
    return clib_mem_native_main.class_size[b->size_class];

  ASSERT (b->is_head);
  return (uword) b->n << CLIB_MEM_LOG2_BLOCK_SZ;
}

static_always_inline void *
clib_mem_native_alloc (clib_mem_heap_t *h, uword size, uword align, u32 arena)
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
clib_mem_native_free (clib_mem_heap_t *h, clib_mem_block_t *b, void *p)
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
  int self_mapped = base == 0, segmented, collapse;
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
  log2_thp_sz = clib_mem_native_main.log2_thp_sz;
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

  clib_mem_lock_raw (&clib_mem_native_main.heaps_lock);

  if (mm->heaps)
    {
      clib_mem_heap_t *old = clib_mem_get_heap ();
      clib_mem_set_heap (mm->main_heap);
      vec_add1 (mm->heaps, h);
      clib_mem_set_heap (old);
    }

  clib_mem_unlock_raw (&clib_mem_native_main.heaps_lock);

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
    .thread_cache = 1,
    .numa = 1,
    .collapse = 1,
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
  clib_mem_native_main_t *nm = &clib_mem_native_main;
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

__clib_export u8 *
format_clib_mem_usage (u8 *s, va_list *va)
{
  int verbose = va_arg (*va, int);
  return format (s, "$$$$ heap at %llx verbose %d", clib_mem_get_heap (), verbose);
}

static uword
clib_mem_heap_used_bytes (clib_mem_heap_t *h, uword *huge_bytes)
{
  uword used = 0, huge = 0;

  for (u32 i = 0; i < h->n_arenas; i++)
    {
      clib_mem_arena_t *a = h->arenas + i;

      clib_mem_lock (h, &a->lock);
      used += a->used_bytes;
      clib_mem_unlock (h, &a->lock);
      huge += __atomic_load_n (&a->huge_blocks, __ATOMIC_RELAXED) << CLIB_MEM_LOG2_BLOCK_SZ;
    }

  if (huge_bytes)
    *huge_bytes = huge;
  return used + huge;
}

static uword
clib_mem_heap_meta_bytes (clib_mem_heap_t *h)
{
  uword meta = 0;

  for (u32 i = 0; i < h->n_arenas; i++)
    meta += h->arenas[i].meta_blocks;

  return meta << CLIB_MEM_LOG2_BLOCK_SZ;
}

static uword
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

/* used includes huge */
static void
clib_mem_usage_set (clib_mem_heap_t *h, clib_mem_usage_t *usage, uword used, uword huge)
{
  uword total = (uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ, meta = clib_mem_heap_meta_bytes (h);

  *usage = (clib_mem_usage_t) {
    .bytes_total = total,
    .bytes_used = used,
    .bytes_free = total - used - meta,
    .bytes_overhead = meta,
    .bytes_free_reclaimed = __atomic_load_n (&h->returned_bytes, __ATOMIC_RELAXED),
    .bytes_used_mmap = huge,
    .bytes_max = total,
  };
}

__clib_export __clib_flatten void
clib_mem_get_heap_usage (clib_mem_heap_t *heap, clib_mem_usage_t *usage)
{
  uword huge, used = clib_mem_heap_used_bytes (heap, &huge);

  clib_mem_usage_set (heap, usage, used, huge);
}

__clib_export void
clib_mem_heap_get_stats (clib_mem_heap_t *h, clib_mem_heap_stats_t *s, int classes)
{
  clib_mem_native_main_t *nm = &clib_mem_native_main;
  u32 n_caches = __atomic_load_n (&h->n_caches, __ATOMIC_ACQUIRE), n_used_caches = 0;
  clib_mem_cache_t **caches = __atomic_load_n (&h->caches, __ATOMIC_ACQUIRE);
  clib_mem_arena_stats_t *as;
  clib_mem_cache_stats_t *cs;
  uword used = 0, huge = 0;

  vec_reset_length (s->arenas);
  vec_reset_length (s->caches);
  vec_validate (s->arenas, h->n_arenas - 1);

  if (classes && h->thread_cache)
    {
      for (u32 i = 0; i < n_caches; i++)
	n_used_caches += __atomic_load_n (caches + i, __ATOMIC_ACQUIRE) != 0;
      if (n_used_caches)
	vec_validate (s->caches, n_used_caches - 1);
    }

  s->thp_bytes = clib_mem_heap_thp_bytes (h);
  s->n_bind_failures = __atomic_load_n (&h->n_bind_failures, __ATOMIC_RELAXED);
  s->n_return_failures = __atomic_load_n (&h->n_return_failures, __ATOMIC_RELAXED);
  s->n_classes = h->max_class + 1;
  for (u32 c = 0; c < s->n_classes; c++)
    s->class_size[c] = nm->class_size[c];

  for (u32 i = 0; i < h->n_arenas; i++)
    {
      clib_mem_arena_t *a = h->arenas + i;
      uword a_huge = __atomic_load_n (&a->huge_blocks, __ATOMIC_RELAXED) << CLIB_MEM_LOG2_BLOCK_SZ;

      as = s->arenas + i;
      clib_mem_lock (h, &a->lock);
      *as = (clib_mem_arena_stats_t) {
	.numa_node = a->numa_node,
	.n_segs = a->n_segs,
	.n_slabs = a->n_slabs,
	.used_bytes = a->used_bytes + a_huge,
	.free_bytes = a->free_blocks << CLIB_MEM_LOG2_BLOCK_SZ,
	.empty_slab_bytes = a->empty_slab_blocks << CLIB_MEM_LOG2_BLOCK_SZ,
	.large_bytes = a->large_blocks << CLIB_MEM_LOG2_BLOCK_SZ,
	.huge_bytes = a_huge,
      };

      for (u32 c = 0; classes && c < s->n_classes; c++)
	{
	  clib_mem_class_stats_t *cls = as->classes + c;

	  cls->size = nm->class_size[c];
	  cls->n_slabs = a->class_slabs[c];
	  cls->n_objs = (u64) a->class_slabs[c] * h->slab_n_objs[c];
	  cls->slab_bytes = (uword) a->class_slabs[c] * h->slab_blocks[c] << CLIB_MEM_LOG2_BLOCK_SZ;
	  cls->n_free = a->class_free[c];
	}

      clib_mem_unlock (h, &a->lock);
      used += as->used_bytes;
      huge += as->huge_bytes;
    }

  /* totals of what the arenas show, each arena is locked once */
  clib_mem_usage_set (h, &s->usage, used, huge);

  cs = s->caches;
  for (u32 i = 0; i < n_caches && cs < vec_end (s->caches); i++)
    {
      clib_mem_cache_t *cc = __atomic_load_n (caches + i, __ATOMIC_ACQUIRE);
      uword large_blocks;
      u32 arena;

      if (cc == 0)
	continue;

      arena = __atomic_load_n (&cc->arena, __ATOMIC_RELAXED);
      large_blocks = __atomic_load_n (&cc->large_blocks, __ATOMIC_RELAXED);
      *cs = (clib_mem_cache_stats_t) {
	.slot = i,
	.thread_index = __atomic_load_n (&cc->thread_index, __ATOMIC_RELAXED),
	.numa_node = h->arenas[arena].numa_node,
	.large_bytes = large_blocks << CLIB_MEM_LOG2_BLOCK_SZ,
	.n_refills = __atomic_load_n (&cc->n_refills, __ATOMIC_RELAXED),
	.n_flushes = __atomic_load_n (&cc->n_flushes, __ATOMIC_RELAXED),
      };

      for (u32 c = 0; c < s->n_classes; c++)
	{
	  u32 n = __atomic_load_n (cc->n_objs + c, __ATOMIC_RELAXED);

	  cs->n_objs[c] = n;
	  cs->small_bytes += (uword) n * nm->class_size[c];
	  s->arenas[arena].classes[c].n_cached += n;
	}
      cs++;
    }

  /* caches created meanwhile are left out */
  if (s->caches)
    vec_set_len (s->caches, cs - s->caches);

  /* objects in slabs which are neither free nor cached */
  if (classes)
    vec_foreach (as, s->arenas)
      for (u32 c = 0; c < s->n_classes; c++)
	{
	  clib_mem_class_stats_t *cls = as->classes + c;
	  u64 n_idle = cls->n_free + cls->n_cached;
	  cls->n_used = cls->n_objs > n_idle ? cls->n_objs - n_idle : 0;
	}
}

__clib_export void
clib_mem_heap_stats_free (clib_mem_heap_stats_t *s)
{
  vec_free (s->arenas);
  vec_free (s->caches);
}

static void
clib_mem_styled_newline (styled_text_t *st, u32 indent)
{
  styled_text_add (st, "\n%U", format_white_space, indent);
}

static void
clib_mem_arena_class_table (clib_mem_arena_stats_t *as, u32 n_classes, table_t *t)
{
  u32 row = 0;

  table_add_hdr_row (t, 7, "Size", "Slabs", "Objects", "Used", "Free", "Cached", "Memory");

  for (u32 c = 0; c < n_classes; c++)
    {
      clib_mem_class_stats_t *cls = as->classes + c;

      if (cls->n_slabs == 0 && cls->n_cached == 0)
	continue;

      table_format_cell (t, row, 0, "%u", cls->size);
      table_format_cell (t, row, 1, "%u", cls->n_slabs);
      table_format_cell (t, row, 2, "%lu", cls->n_objs);
      table_format_cell (t, row, 3, "%lu", cls->n_used);
      table_format_cell (t, row, 4, "%lu", cls->n_free);
      table_format_cell (t, row, 5, "%lu", cls->n_cached);
      table_format_cell (t, row, 6, "%U", format_memory_size, cls->slab_bytes);
      row++;
    }
}

/* a cache is refilled when empty, and half of a class flushed when full */
static void
clib_mem_heap_cache_table (clib_mem_heap_stats_t *s, table_t *t)
{
  clib_mem_cache_stats_t *cs;
  u32 row = 0;

  table_add_hdr_row (t, 7, "Slot", "Thread", "Numa", "Cached", "Large", "Refills", "Flushes");

  vec_foreach (cs, s->caches)
    {
      table_format_cell (t, row, 0, "%u", cs->slot);
      table_format_cell (t, row, 1, "%u", cs->thread_index);
      table_format_cell (t, row, 2, "%u", cs->numa_node);
      table_format_cell (t, row, 3, "%U", format_memory_size, cs->small_bytes);
      table_format_cell (t, row, 4, "%U", format_memory_size, cs->large_bytes);
      table_format_cell (t, row, 5, "%lu", cs->n_refills);
      table_format_cell (t, row, 6, "%lu", cs->n_flushes);
      row++;
    }
}

/* cached objects of each class by thread cache, for caches which have any;
 * the classes are split in two halves, so each cache takes two rows */
static void
clib_mem_heap_cache_class_table (clib_mem_heap_stats_t *s, table_t *t)
{
  u32 half = (s->n_classes + 1) >> 1, row = 0;
  clib_mem_cache_stats_t *cs;

  table_add_hdr_row (t, 1, "Thread");
  table_add_hdr_row (t, 0);

  for (u32 c = 0; c < s->n_classes; c++)
    table_format_cell (t, c < half ? -2 : -1, 1 + c % half, "%u", s->class_size[c]);

  vec_foreach (cs, s->caches)
    {
      if (cs->small_bytes == 0)
	continue;

      table_format_cell (t, row, 0, "%u", cs->thread_index);
      for (u32 c = 0; c < s->n_classes; c++)
	table_format_cell (t, row + (c >= half), 1 + c % half, "%u", cs->n_objs[c]);
      row += 2;
    }
}

static void
clib_mem_styled_table (styled_text_t *st, u32 indent, table_t *t, char *heading, ...)
{
  va_list va;
  u8 *h;

  va_start (va, heading);
  h = va_format (0, heading, &va);
  va_end (va);

  clib_mem_styled_newline (st, indent);
  styled_text_add_role (st, ST_R_HEADING, "%v", h);
  vec_free (h);
  clib_mem_styled_newline (st, indent + 2);
  styled_text_add (st, "%T", format_styled_table, t);
  table_free (t);
}

/* free runs and segment states, for debugging the allocator */
static void
clib_mem_heap_styled_internals (styled_text_t *st, clib_mem_heap_t *heap, u32 indent)
{
  u8 *map = 0;

  for (u32 i = 0; i < heap->n_arenas; i++)
    {
      clib_mem_arena_t *a = heap->arenas + i;
      clib_mem_styled_newline (st, indent);
      styled_text_add_role (st, ST_R_HEADING, "numa %u free runs:", a->numa_node);

      for (u32 k = 0; k < CLIB_MEM_N_SEG_KINDS; k++)
	for (u32 bi = 0; bi < CLIB_MEM_N_BUCKETS; bi++)
	  if (a->bucket_count[k][bi])
	    styled_text_add (st, " %u:%u/%u", k, bi, a->bucket_count[k][bi]);
    }

  for (u32 i = 0; i < heap->n_segs; i++)
    {
      u8 state = heap->seg_state[i];
      char c;

      if (state == CLIB_MEM_SEG_FREE)
	c = '.';
      else if (state == CLIB_MEM_SEG_RETURNED || state == CLIB_MEM_SEG_RETURNING ||
	       state == CLIB_MEM_SEG_UNUSED)
	c = '_';
      else if (state & CLIB_MEM_SEG_HUGE)
	c = 'H';
      else
	c = heap->seg_kind[i] == CLIB_MEM_SEG_KIND_SLAB ? 's' : 'l';

      vec_add1 (map, c);
    }

  clib_mem_styled_newline (st, indent);
  styled_text_add_role (st, ST_R_HEADING, "segments: ");
  styled_text_add (st, "%v", map);
  vec_free (map);
}

__clib_export void
styled_format_clib_mem_heap (styled_text_t *st, va_list *va)
{
  clib_mem_heap_t *heap = va_arg (*va, clib_mem_heap_t *);
  int verbose = va_arg (*va, int);
  u32 indent = format_get_indent (st->string) + 2;
  clib_mem_heap_stats_t s = {};
  clib_mem_usage_t *u = &s.usage;
  clib_mem_arena_stats_t *as;

  if (heap == 0)
    heap = clib_mem_get_heap ();

  clib_mem_heap_get_stats (heap, &s, verbose > 1);

  styled_text_add_marked (st, ST_R_VALUE, "base %{%p%}, size %{%U%}", heap->base,
			  format_memory_size, heap->size);

#define _(f, str)                                                                                  \
  if (heap->f)                                                                                     \
    styled_text_add (st, ", %s", str);
  foreach_clib_mem_heap_flag;
#undef _

#define _(f, str)                                                                                  \
  if (__atomic_load_n (&heap->f, __ATOMIC_RELAXED))                                                \
    styled_text_add (st, ", %s", str);
  foreach_clib_mem_heap_mode;
#undef _

  styled_text_add_marked (st, ST_R_HEADING, ", name '%{%s%}'", heap->name);

  if (heap->log2_page_sz != CLIB_MEM_PAGE_SZ_UNKNOWN)
    {
      clib_mem_page_stats_t stats;
      uword page_size = 1ull << heap->log2_page_sz;
      uword base = round_down_pow2 (pointer_to_uword (heap->base), page_size);
      uword n_pages = round_pow2 (heap->size, page_size) >> heap->log2_page_sz;
      clib_mem_get_page_stats ((void *) base, heap->log2_page_sz, n_pages, &stats);
      clib_mem_styled_newline (st, indent);
      styled_text_add (st, "%U", format_clib_mem_page_stats, &stats);
    }

  clib_mem_styled_newline (st, indent);
  styled_text_add_marked (st, ST_R_VALUE,
			  "total: %{%U%}, used: %{%U%}, free: %{%U%}, overhead: %{%U%}, "
			  "returned: %{%U%}",
			  format_memory_size, u->bytes_total, format_memory_size, u->bytes_used,
			  format_memory_size, u->bytes_free, format_memory_size, u->bytes_overhead,
			  format_memory_size, u->bytes_free_reclaimed);

  if (__atomic_load_n (&heap->collapse, __ATOMIC_RELAXED))
    {
      clib_mem_styled_newline (st, indent);
      styled_text_add_marked (st, ST_R_VALUE, "transparent hugepages: %{%U%}", format_memory_size,
			      s.thp_bytes);
    }

  if (s.n_bind_failures || s.n_return_failures)
    {
      clib_mem_styled_newline (st, indent);
      styled_text_add_marked (st, ST_R_WARNING, "failed: numa bindings %{%u%}, page returns %{%u%}",
			      s.n_bind_failures, s.n_return_failures);
    }

  if (verbose > 0 || vec_len (s.arenas) > 1)
    vec_foreach (as, s.arenas)
      {
	clib_mem_styled_newline (st, indent + 2);
	styled_text_add_marked (
	  st, ST_R_VALUE,
	  "numa %{%u%}: segments %{%u%}, used %{%U%}, free %{%U%}, slabs %{%lu%}, "
	  "empty slabs %{%U%}, large %{%U%}, huge %{%U%}",
	  as->numa_node, as->n_segs, format_memory_size, as->used_bytes, format_memory_size,
	  as->free_bytes, as->n_slabs, format_memory_size, as->empty_slab_bytes, format_memory_size,
	  as->large_bytes, format_memory_size, as->huge_bytes);
      }

  if (verbose > 1)
    {
      table_t t = {};

      vec_foreach (as, s.arenas)
	{
	  clib_mem_arena_class_table (as, s.n_classes, &t);
	  clib_mem_styled_table (st, indent + 2, &t, "numa %u size classes:", as->numa_node);
	}

      if (vec_len (s.caches))
	{
	  clib_mem_heap_cache_table (&s, &t);
	  clib_mem_styled_table (st, indent + 2, &t, "thread caches:");
	  clib_mem_heap_cache_class_table (&s, &t);
	  clib_mem_styled_table (st, indent + 2, &t, "cached objects by size:");
	}
    }

  if (verbose > 2)
    clib_mem_heap_styled_internals (st, heap, indent + 2);

  if (heap->traced)
    styled_text_add (st, "\n%U", format_clib_mem_trace, clib_mem_trace_get_main (), verbose);

  clib_mem_heap_stats_free (&s);
}

__clib_export u8 *
format_clib_mem_heap (u8 *s, va_list *va)
{
  clib_mem_heap_t *heap = va_arg (*va, clib_mem_heap_t *);
  int verbose = va_arg (*va, int);
  u32 indent = format_get_indent (s);
  styled_text_t st = {
    .output = ST_O_PLAIN,
  };
  u8 *t;

  /* starts at the column of s, so the lines below line up with it */
  styled_text_add (&st, "%U%T", format_white_space, indent, styled_format_clib_mem_heap, heap,
		   verbose);
  t = format (0, "%U", format_styled_text, &st);
  vec_add (s, t + indent, vec_len (t) - indent);
  vec_free (t);
  styled_text_free (&st);
  return s;
}

/* Call serial number for debugger breakpoints. */
uword clib_mem_validate_serial = 0;

int
clib_mem_is_traced (void)
{
  clib_mem_heap_t *h = clib_mem_get_heap ();
  return (h->traced) != 0;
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
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_INFO, "created, size %U, page size %U", format_memory_size,
		  h->size, format_log2_page_size, h->log2_page_sz);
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

  clib_mem_lock_raw (&clib_mem_native_main.heaps_lock);

  for (u32 i = 0; i < vec_len (clib_mem_main.heaps); i++)
    if (clib_mem_main.heaps[i] == h)
      {
	vec_del1 (clib_mem_main.heaps, i);
	if (vec_len (clib_mem_main.heaps) == 0)
	  vec_free (clib_mem_main.heaps);
	break;
      }

  clib_mem_unlock_raw (&clib_mem_native_main.heaps_lock);

  clib_mem_registry_del (h);
  h->id = 0;

  if (h->unmap_on_destroy)
    clib_mem_vm_unmap (h->base);
}

__clib_export __clib_flatten uword
clib_mem_get_heap_free_space (clib_mem_heap_t *h)
{
  uword total = (uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ;
  return total - clib_mem_heap_used_bytes (h, 0) - clib_mem_heap_meta_bytes (h);
}

/* collapses dense ranges of used segments to transparent hugepages, a few
 * per call since each one copies up to a hugepage, starting after the last range
 * of the call before; the segment being collapsed
 * may be freed meanwhile, but not returned */
static void
clib_mem_heap_collapse (clib_mem_heap_t *h)
{
  u32 log2_thp_blocks = h->log2_thp_blocks, log2_thp_sz = log2_thp_blocks + CLIB_MEM_LOG2_BLOCK_SZ;
  u32 n_ranges = h->n_blocks >> log2_thp_blocks, n_collapsed = 0, n_checked = 0;
  u32 n_pages = 1U << (log2_thp_sz - clib_mem_main.log2_page_sz);
  u8 resident[1 << (CLIB_MEM_LOG2_MIN_SEG_SZ - CLIB_MEM_LOG2_BLOCK_SZ)];
  int rv, err = 0;

  for (u32 i = 0; i < n_ranges && n_collapsed < clib_mem_collapse_per_trim &&
		  n_checked < clib_mem_collapse_checks_per_trim;
       i++)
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

__clib_export void
clib_mem_trim (clib_mem_heap_t *heap)
{
  clib_mem_heap_t *h = heap ? heap : clib_mem_get_heap ();

  uword returned = __atomic_load_n (&h->returned_bytes, __ATOMIC_RELAXED), returned_now;
  u32 n_failures, n_bind, n_return;

  /* users of an unlocked heap serialize access themselves */
  if (h->locked)
    clib_mem_heap_trim (h, 0, 1);

  if (h->locked && __atomic_load_n (&h->collapse, __ATOMIC_RELAXED) &&
      __atomic_exchange_n (&h->collapsing, 1, __ATOMIC_ACQUIRE) == 0)
    {
      clib_mem_heap_collapse (h);
      __atomic_store_n (&h->collapsing, 0, __ATOMIC_RELEASE);
    }

  returned_now = __atomic_load_n (&h->returned_bytes, __ATOMIC_RELAXED);
  if (returned_now > returned)
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_DEBUG, "trim returned %U to the kernel", format_memory_size,
		  returned_now - returned);

  /* several threads may trim, each failure is reported by one of them; the
   * log callback runs without the lock */
  clib_mem_lock (h, &h->lock);
  n_failures = __atomic_load_n (&h->n_bind_failures, __ATOMIC_RELAXED);
  n_bind = n_failures - h->n_bind_failures_logged;
  h->n_bind_failures_logged = n_failures;
  n_failures = __atomic_load_n (&h->n_return_failures, __ATOMIC_RELAXED);
  n_return = n_failures - h->n_return_failures_logged;
  h->n_return_failures_logged = n_failures;
  clib_mem_unlock (h, &h->lock);

  if (n_bind)
    clib_mem_log (h, CLIB_MEM_LOG_LEVEL_WARN, "%u numa bindings failed: %s", n_bind,
		  strerror (__atomic_load_n (&h->bind_errno, __ATOMIC_RELAXED)));

  if (n_return)
    {
      if (__atomic_load_n (&h->return_pages, __ATOMIC_RELAXED))
	clib_mem_log (h, CLIB_MEM_LOG_LEVEL_WARN, "returning pages failed %u times: %s", n_return,
		      strerror (__atomic_load_n (&h->return_errno, __ATOMIC_RELAXED)));
      else
	clib_mem_log (h, CLIB_MEM_LOG_LEVEL_NOTICE,
		      "pages can't be returned to the kernel, returning turned off");
    }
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
  if (PREDICT_FALSE (b->arena != tm->cache_arena || n == clib_mem_native_main.class_cache_sz[c]))
    return 0;

  clib_mem_poison (p, clib_mem_native_main.class_size[c]);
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
    p = clib_mem_native_alloc (h, size + CLIB_MEM_REDZONE_SZ, align, clib_mem_any_arena);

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

  /* an object which shrinks to half of its class or less moves to a
   * smaller one */
  if (b->kind == CLIB_MEM_BLOCK_SLAB)
    {
      uword size = clib_mem_native_main.class_size[b->size_class];
      return new_size <= size && (new_size > size >> 1 || b->size_class == 0);
    }

  /* a bigger size doesn't fit the number of blocks */
  if (new_size > (uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ)
    return 0;

  n_new = round_pow2 (new_size, clib_mem_block_sz) >> CLIB_MEM_LOG2_BLOCK_SZ;
  if (new_size <= clib_mem_native_main.class_size[h->max_class] >> 1 || n_new == 0)
    return 0;

  if (n_new == b->n)
    return 1;

  if (b->kind == CLIB_MEM_BLOCK_LARGE)
    return clib_mem_large_resize (h, b, n_new);

  return clib_mem_huge_resize (h, b, n_new);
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
    clib_mem_native_alloc (h, new_size + CLIB_MEM_REDZONE_SZ, clib_max (CLIB_MEM_MIN_ALIGN, align),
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

  clib_mem_native_free (h, clib_mem_object_block (h, p), p);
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

__clib_export u8 *
format_clib_mem_heap_name (u8 *s, va_list *va)
{
  clib_mem_heap_t *h = va_arg (*va, clib_mem_heap_t *);
  return format (s, "%s", h->name);
}

void
clib_mem_heap_set_trace (clib_mem_heap_t *h, int enabled)
{
  h->traced = (enabled != 0);
}
