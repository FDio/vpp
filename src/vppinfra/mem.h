/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2001, 2002, 2003 Eliot Dresselhaus
 */

#ifndef _included_clib_mem_h
#define _included_clib_mem_h

#include <stdarg.h>
#include <unistd.h>
#include <sys/mman.h>

#include <vppinfra/clib.h>	/* uword, etc */
#include <vppinfra/clib_error.h>

#include <vppinfra/os.h>
#include <vppinfra/string.h>	/* memcpy, clib_memset */
#ifdef CLIB_SANITIZE_ADDR
#include <sanitizer/asan_interface.h>
#endif

#define CLIB_MAX_NUMAS		64
#define CLIB_MEM_VM_MAP_FAILED ((void *) ~0)
#define CLIB_MEM_ERROR (-1)
#define CLIB_MEM_LOG2_MIN_ALIGN (3)
#define CLIB_MEM_MIN_ALIGN	(1 << CLIB_MEM_LOG2_MIN_ALIGN)

typedef enum
{
  CLIB_MEM_PAGE_SZ_UNKNOWN = 0,
  CLIB_MEM_PAGE_SZ_DEFAULT = 1,
  CLIB_MEM_PAGE_SZ_DEFAULT_HUGE = 2,
  CLIB_MEM_PAGE_SZ_4K = 12,
  CLIB_MEM_PAGE_SZ_16K = 14,
  CLIB_MEM_PAGE_SZ_64K = 16,
  CLIB_MEM_PAGE_SZ_1M = 20,
  CLIB_MEM_PAGE_SZ_2M = 21,
  CLIB_MEM_PAGE_SZ_16M = 24,
  CLIB_MEM_PAGE_SZ_32M = 25,
  CLIB_MEM_PAGE_SZ_512M = 29,
  CLIB_MEM_PAGE_SZ_1G = 30,
  CLIB_MEM_PAGE_SZ_16G = 34,
} clib_mem_page_sz_t;

typedef struct _clib_mem_vm_map_hdr
{
  /* base address */
  uword base_addr;

  /* number of pages */
  uword num_pages;

  /* page size (log2) */
  clib_mem_page_sz_t log2_page_sz;

  /* file descriptor, -1 if memory is not shared */
  int fd;

  /* allocation mame */
#define CLIB_VM_MAP_HDR_NAME_MAX_LEN 64
  char name[CLIB_VM_MAP_HDR_NAME_MAX_LEN];

  /* linked list */
  struct _clib_mem_vm_map_hdr *prev, *next;
} clib_mem_vm_map_hdr_t;

struct clib_mem_heap_t;
typedef struct clib_mem_heap_t clib_mem_heap_t;

typedef enum
{
  CLIB_MEM_LOG_LEVEL_ERR,
  CLIB_MEM_LOG_LEVEL_WARN,
  CLIB_MEM_LOG_LEVEL_NOTICE,
  CLIB_MEM_LOG_LEVEL_INFO,
  CLIB_MEM_LOG_LEVEL_DEBUG,
} clib_mem_log_level_t;

/* called without any heap lock held, so it may allocate; h is 0 for
 * events which belong to no heap */
typedef void (clib_mem_log_fn_t) (clib_mem_heap_t *h, clib_mem_log_level_t level, char *fmt,
				  va_list *va);

typedef struct clib_mem_thread_main_t
{
  /* active heap */
  clib_mem_heap_t *active_heap;

  /* owning thread index */
  clib_thread_index_t thread_index;

  /* linked list of thread mains */
  struct clib_mem_thread_main_t *next;

  /* per-thread heap trace control */
  int trace_thread_disable;

  /* per-thread object cache of the last used heap */
  clib_mem_heap_t *cache_heap;
  void *cache;
  u64 cache_heap_id;
  u32 cache_slot; /* slot + 1, 0 if not assigned */
  u8 cache_arena;
  u8 cache_numa;
  u8 cache_disabled : 1;
  u8 log_active : 1;
  u8 listed : 1; /* in the list of thread mains */

  /* failures of the thread which are not logged yet */
  u8 bind_failed : 1;
  u8 return_failed : 1;

  /* numa node + 1 of the thread's allocations, 0 for the thread's node */
  u8 alloc_numa;
} clib_mem_thread_main_t;

typedef struct
{
  /* main heap */
  clib_mem_heap_t *main_heap;

  /* list of all heaps */
  clib_mem_heap_t **heaps;

  /* linked list of thread mains */
  struct clib_mem_thread_main_t *threads;

  /* log2 system page size */
  clib_mem_page_sz_t log2_page_sz;

  /* log2 default hugepage size */
  clib_mem_page_sz_t log2_default_hugepage_sz;

  /* log2 system default hugepage size */
  clib_mem_page_sz_t log2_sys_default_hugepage_sz;

  /* flags */
  u8 alloc_free_intercept : 1;

  /* bitmap of available numa nodes */
  u64 numa_node_bitmap;

  /* memory maps */
  clib_mem_vm_map_hdr_t *first_map, *last_map;

  /* map lock */
  u8 map_lock;

  /* last error */
  clib_error_t *error;

  /* heap event logging */
  clib_mem_log_fn_t *log_fn;
  clib_mem_log_level_t log_level;
} clib_mem_main_t;

extern clib_mem_main_t clib_mem_main;
extern __thread clib_mem_thread_main_t clib_mem_thread_main __clib_tls_initial_exec;

/* heap events go to the callback, up to the given level (default warn) */
void clib_mem_set_log_cb (clib_mem_log_fn_t *fn);
void clib_mem_set_log_level (clib_mem_log_level_t level);

/* used by the heap implementations, drops events raised while the
 * callback of the same thread runs */
__clib_format_fn (3) void clib_mem_log (clib_mem_heap_t *h, clib_mem_log_level_t level, char *fmt,
					...);

/* Unspecified NUMA socket */
#define VEC_NUMA_UNSPECIFIED (0xFF)

static_always_inline void
clib_mem_poison (const void volatile *p, uword s)
{
#ifdef CLIB_SANITIZE_ADDR
  ASAN_POISON_MEMORY_REGION (p, s);
#endif
}

static_always_inline void
clib_mem_unpoison (const void volatile *p, uword s)
{
#ifdef CLIB_SANITIZE_ADDR
  ASAN_UNPOISON_MEMORY_REGION (p, s);
#endif
}

/* Memory allocator which calls os_out_of_memory() when it fails */
__clib_returns_owned void *clib_mem_alloc (uword size);
__clib_returns_owned void *clib_mem_alloc_aligned (uword size, uword align);
__clib_returns_owned void *clib_mem_alloc_or_null (uword size);
__clib_returns_owned void *clib_mem_alloc_aligned_or_null (uword size, uword align);
__clib_returns_owned void *clib_mem_realloc (void *p, uword new_size);
__clib_returns_owned void *clib_mem_realloc_aligned (void *p, uword new_size, uword align);
uword clib_mem_is_heap_object (void *p);
void clib_mem_free (void *p);

__clib_returns_owned void *clib_mem_heap_alloc (void *heap, uword size);
__clib_returns_owned void *clib_mem_heap_alloc_aligned (void *heap, uword size, uword align);
__clib_returns_owned void *clib_mem_heap_alloc_or_null (void *heap, uword size);
__clib_returns_owned void *clib_mem_heap_alloc_aligned_or_null (void *heap, uword size,
								uword align);
__clib_returns_owned void *clib_mem_heap_realloc (void *heap, void *p, uword new_size);
__clib_returns_owned void *clib_mem_heap_realloc_aligned (void *heap, void *p, uword new_size,
							  uword align);
uword clib_mem_heap_is_heap_object (void *heap, void *p);
void clib_mem_heap_free (void *heap, void *p);

uword clib_mem_size (void *p);
void clib_mem_free_s (void *p);

/* Memory allocator which panics when it fails.
   Use macro so that clib_panic macro can expand __func__ and __LINE__. */
#define clib_mem_alloc_aligned_no_fail(size, align)                                                \
  ({                                                                                               \
    uword _clib_mem_alloc_size = (size);                                                           \
    void *_clib_mem_alloc_p;                                                                       \
    _clib_mem_alloc_p = clib_mem_alloc_aligned (_clib_mem_alloc_size, (align));                    \
    if (!_clib_mem_alloc_p)                                                                        \
      clib_panic ("failed to allocate %wd bytes", _clib_mem_alloc_size);                           \
    _clib_mem_alloc_p;                                                                             \
  })

#define clib_mem_alloc_no_fail(size) clib_mem_alloc_aligned_no_fail(size,1)

/* Alias to stack allocator for naming consistency. */
#define clib_mem_alloc_stack(bytes) __builtin_alloca(bytes)

void clib_mem_thread_init ();

/* clears the per-thread data of all threads and empties their list */
void clib_mem_threads_reset (void);

always_inline clib_mem_heap_t *
clib_mem_get_heap (void)
{
  if (PREDICT_FALSE (clib_mem_thread_main.active_heap == 0))
    clib_mem_thread_init ();
  return clib_mem_thread_main.active_heap;
}

always_inline clib_mem_heap_t *
clib_mem_set_heap (clib_mem_heap_t * heap)
{
  clib_mem_heap_t *old_heap = clib_mem_thread_main.active_heap;
  clib_mem_thread_main.active_heap = heap;
  return old_heap;
}

void clib_mem_destroy_heap (clib_mem_heap_t * heap);

/* allocations and reallocations of the calling thread go to the given
 * numa node, VEC_NUMA_UNSPECIFIED restores the thread's own node;
 * returns the previous value, so it can be restored */
static_always_inline u8
clib_mem_set_numa (u8 numa)
{
  clib_mem_thread_main_t *tm = &clib_mem_thread_main;
  u8 old = tm->alloc_numa - 1;

  tm->alloc_numa = numa + 1;
  return old;
}

typedef struct
{
  /* memory of the heap, 0 to let the allocator map it */
  void *base;
  uword size;

  /* page size of memory mapped by the allocator, default if not set */
  clib_mem_page_sz_t log2_page_sz;

  char *name;

  /* the caller serializes access to the heap */
  u8 unlocked : 1;

  /* per-thread caches, the common allocation and free take no lock; only
   * in heaps of 16 MiB or more mapped by the allocator */
  u8 thread_cache : 1;

  /* an arena per numa node; only in heaps mapped by the allocator with at
   * least 8 segments per node, which are 4 MiB or a page if that is bigger */
  u8 numa : 1;

  /* free pages stay mapped, so they are not faulted in again */
  u8 no_return_pages : 1;

  /* trim collapses densely used memory to transparent hugepages; only in
   * heaps of 16 MiB or more mapped by the allocator with 4 KiB pages */
  u8 collapse : 1;

  /* all pages are faulted in when the heap is created; only in heaps
   * mapped by the allocator */
  u8 populate : 1;
} clib_mem_create_heap_args_t;

__clib_returns_owned clib_mem_heap_t *clib_mem_create_heap_ex (clib_mem_create_heap_args_t *args);
__clib_returns_owned clib_mem_heap_t *clib_mem_create_heap (void *base, uword size, int is_locked,
							    char *fmt, ...) __clib_format_fn (4);

void clib_mem_main_init ();
void *clib_mem_init (void *base, uword size);

typedef struct
{
  void *base_addr;
  uword memory_size;
  clib_mem_page_sz_t log2_page_sz;

  /* flags */
  u8 alloc_free_intercept : 1;

  /* the main heap has thread caches, returns free pages to the kernel and
   * collapses to transparent hugepages unless told not to */
  u8 no_thread_cache : 1;
  u8 no_return_pages : 1;
  u8 no_collapse : 1;
  u8 populate : 1;
} clib_mem_init_ex_args_t;
void *clib_mem_init_ex (clib_mem_init_ex_args_t *args);

void clib_mem_exit (void);

typedef struct
{
  /* Address of callers: outer first, inner last. */
  void *callers[12];

  /* Count of allocations with this traceback. */
  u64 n_allocations;

  /* Count of bytes allocated with this traceback. */
  u64 n_bytes;

  /* Offset of this item */
  uword offset;
} clib_mem_trace_t;

void clib_mem_trace (int enable);

int clib_mem_is_traced (void);

__clib_returns_owned clib_mem_trace_t *clib_mem_trace_dup (clib_mem_heap_t *heap);
void clib_mem_heap_set_trace (clib_mem_heap_t *h, int enabled);

typedef struct
{
  /* Total number of objects allocated. */
  uword object_count;

  /* Total allocated bytes.  Bytes used and free.
     used + free = total */
  uword bytes_total, bytes_used, bytes_free;

  /* Number of bytes used by mheap data structure overhead
     (e.g. free lists, mheap header). */
  uword bytes_overhead;

  /* Amount of free space returned to operating system. */
  uword bytes_free_reclaimed;

  /* For malloc which puts small objects in sbrk region and
     large objects in mmap'ed regions. */
  uword bytes_used_sbrk;
  uword bytes_used_mmap;

  /* Max. number of bytes in this heap. */
  uword bytes_max;
} clib_mem_usage_t;

void clib_mem_get_heap_usage (clib_mem_heap_t * heap,
			      clib_mem_usage_t * usage);

/* size classes of small objects */
#define CLIB_MEM_N_CLASSES 40

typedef struct
{
  u32 size;
  u32 n_slabs;
  u64 n_objs, n_used, n_free, n_cached; /* free in slabs, cached by threads */
  uword slab_bytes;
} clib_mem_class_stats_t;

typedef struct
{
  u8 numa_node;
  u32 n_segs;
  u64 n_slabs;
  uword used_bytes, free_bytes, empty_slab_bytes, large_bytes, huge_bytes;
  clib_mem_class_stats_t classes[CLIB_MEM_N_CLASSES];
} clib_mem_arena_stats_t;

typedef struct
{
  u32 slot;
  clib_thread_index_t thread_index; /* the thread which used the cache last */
  u8 numa_node;
  uword small_bytes, large_bytes;
  u64 n_refills, n_flushes;
  u16 n_objs[CLIB_MEM_N_CLASSES];
} clib_mem_cache_stats_t;

typedef struct
{
  clib_mem_usage_t usage;
  uword thp_bytes;
  u32 n_bind_failures, n_return_failures;
  u8 n_classes;
  u32 class_size[CLIB_MEM_N_CLASSES];
  clib_mem_arena_stats_t *arenas; /* vec */
  clib_mem_cache_stats_t *caches; /* vec, with classes only */
} clib_mem_heap_stats_t;

/* a snapshot of the heap; with classes also the size classes and the thread
 * caches, which are read without their lock, so their counts are
 * approximate; the vectors are allocated before anything is read */
void clib_mem_heap_get_stats (clib_mem_heap_t *h, clib_mem_heap_stats_t *s, int classes);
void clib_mem_heap_stats_free (clib_mem_heap_stats_t *s);

void *clib_mem_get_heap_base (clib_mem_heap_t * heap);
uword clib_mem_get_heap_size (clib_mem_heap_t * heap);
uword clib_mem_get_heap_free_space (clib_mem_heap_t * heap);

/* gives memory kept for reuse back, free pages go back to the kernel; heaps
 * created unlocked are left alone, since they may be in use by a thread
 * which holds the caller's own lock */
void clib_mem_trim (clib_mem_heap_t *heap);

u8 *format_clib_mem_usage (u8 *s, va_list *args) __clib_va_args ("int");
u8 *format_clib_mem_heap (u8 *s, va_list *va) __clib_va_args ("clib_mem_heap_t *, int");
/* %T of styled_text_add (), the same as format_clib_mem_heap with styles */
struct styled_text_t;
void styled_format_clib_mem_heap (struct styled_text_t *st, va_list *va);
u8 *format_clib_mem_heap_name (u8 *s, va_list *va) __clib_va_args ("clib_mem_heap_t *");
u8 *format_clib_mem_page_stats (u8 *s, va_list *va) __clib_va_args ("clib_mem_page_stats_t *");

/* Allocate virtual address space. */
always_inline void *
clib_mem_vm_alloc (uword size)
{
  void *mmap_addr;
  uword flags = MAP_PRIVATE;

#ifdef MAP_ANONYMOUS
  flags |= MAP_ANONYMOUS;
#endif

  mmap_addr = mmap (0, size, PROT_READ | PROT_WRITE, flags, -1, 0);
  if (mmap_addr == (void *) -1)
    mmap_addr = 0;
  else
    clib_mem_unpoison (mmap_addr, size);

  return mmap_addr;
}

always_inline void
clib_mem_vm_free (void *addr, uword size)
{
  munmap (addr, size);
}

void *clib_mem_vm_map_internal (void *base, clib_mem_page_sz_t log2_page_sz,
				uword size, int fd, u8 log2_align,
				uword offset, char *name);

void *clib_mem_vm_map (void *start, uword size, clib_mem_page_sz_t log2_page_size, char *fmt, ...)
  __clib_format_fn (4);
void *clib_mem_vm_map_stack (uword size, clib_mem_page_sz_t log2_page_size, char *fmt, ...)
  __clib_format_fn (3);
void *clib_mem_vm_map_shared (void *start, uword size, int fd, uword offset, char *fmt, ...)
  __clib_format_fn (5);
int clib_mem_vm_unmap (void *base);
/** Not thread safe, it changes header protection while walking */
clib_mem_vm_map_hdr_t *clib_mem_vm_get_next_map_hdr (clib_mem_vm_map_hdr_t *
						     hdr);
/** Log2 page size of the mapping containing addr, default page size if none */
clib_mem_page_sz_t clib_mem_vm_get_log2_page_size_at (void *addr);

static_always_inline clib_mem_page_sz_t
clib_mem_get_log2_page_size (void)
{
  return clib_mem_main.log2_page_sz;
}

static_always_inline uword
clib_mem_get_page_size (void)
{
  return 1ULL << clib_mem_main.log2_page_sz;
}

static_always_inline void
clib_mem_set_log2_default_hugepage_size (clib_mem_page_sz_t log2_page_sz)
{
  clib_mem_main.log2_default_hugepage_sz = log2_page_sz;
}

static_always_inline clib_mem_page_sz_t
clib_mem_get_log2_default_hugepage_size ()
{
  return clib_mem_main.log2_default_hugepage_sz;
}

static_always_inline uword
clib_mem_get_default_hugepage_size (void)
{
  return 1ULL << clib_mem_main.log2_default_hugepage_sz;
}

int clib_mem_vm_create_fd (clib_mem_page_sz_t log2_page_size, char *fmt, ...) __clib_format_fn (2);
uword clib_mem_get_fd_page_size (int fd);
clib_mem_page_sz_t clib_mem_get_fd_log2_page_size (int fd);
uword clib_mem_vm_reserve (uword start, uword size, u8 log2_align);
__clib_returns_owned u64 *clib_mem_vm_get_paddr (void *mem, clib_mem_page_sz_t log2_page_size,
						 int n_pages);
void clib_mem_destroy (void);
int clib_mem_set_numa_affinity (u8 numa_node, int force);
int clib_mem_set_default_numa_affinity ();
void clib_mem_vm_randomize_va (uword * requested_va,
			       clib_mem_page_sz_t log2_page_size);

/* mem_trace.c */
typedef struct clib_mem_trace_main_t clib_mem_trace_main_t;
void clib_mem_trace_heap (clib_mem_heap_t *v, int enable);
uword clib_mem_trace_enable_disable (uword enable);
void clib_mem_trace (int enable);
clib_mem_heap_t *clib_mem_trace_get_current_heap ();
void clib_mem_trace_get (const clib_mem_heap_t *heap, uword offset,
			 uword size);
void clib_mem_trace_put (const clib_mem_heap_t *heap, uword offset,
			 uword size);
clib_mem_trace_main_t *clib_mem_trace_get_main ();
u8 *format_clib_mem_trace (u8 *s, va_list *args) __clib_va_args ("clib_mem_trace_main_t *, int");

typedef struct
{
  clib_mem_page_sz_t log2_page_sz;
  uword total;
  uword populated;
  uword not_populated;
  uword per_numa[CLIB_MAX_NUMAS];
  uword unknown;
} clib_mem_page_stats_t;

void clib_mem_get_page_stats (void *start, clib_mem_page_sz_t log2_page_size,
			      uword n_pages, clib_mem_page_stats_t * stats);

static_always_inline int
vlib_mem_get_next_numa_node (int numa)
{
  clib_mem_main_t *mm = &clib_mem_main;
  u64 bitmap = mm->numa_node_bitmap;

  if (numa >= 0)
    bitmap &= ~pow2_mask (numa + 1);
  if (bitmap == 0)
    return -1;

  return count_trailing_zeros (bitmap);
}

static_always_inline clib_mem_page_sz_t
clib_mem_log2_page_size_validate (clib_mem_page_sz_t log2_page_size)
{
  if (log2_page_size == CLIB_MEM_PAGE_SZ_DEFAULT)
    return clib_mem_get_log2_page_size ();
  if (log2_page_size == CLIB_MEM_PAGE_SZ_DEFAULT_HUGE)
    return clib_mem_get_log2_default_hugepage_size ();
  return log2_page_size;
}

static_always_inline uword
clib_mem_page_bytes (clib_mem_page_sz_t log2_page_size)
{
  log2_page_size = clib_mem_log2_page_size_validate (log2_page_size);
  return log2_page_size ? 1ULL << log2_page_size : 0;
}

static_always_inline clib_error_t *
clib_mem_get_last_error (void)
{
  return clib_mem_main.error;
}

/* bulk allocator */

typedef void *clib_mem_bulk_handle_t;
clib_mem_bulk_handle_t clib_mem_bulk_init (u32 elt_sz, u32 align,
					   u32 min_elts_per_chunk);
void clib_mem_bulk_destroy (clib_mem_bulk_handle_t h);
__clib_returns_owned void *clib_mem_bulk_alloc (clib_mem_bulk_handle_t h);
void clib_mem_bulk_free (clib_mem_bulk_handle_t h, void *p);
int clib_mem_bulk_is_empty (clib_mem_bulk_handle_t h);
u8 *format_clib_mem_bulk (u8 *s, va_list *args) __clib_va_args ("clib_mem_bulk_handle_t");

#include <vppinfra/error.h>	/* clib_panic */

#endif /* _included_clib_mem_h */
