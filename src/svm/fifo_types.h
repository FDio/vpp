/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#ifndef SRC_SVM_FIFO_TYPES_H_
#define SRC_SVM_FIFO_TYPES_H_

#include <svm/ssvm.h>
#include <vppinfra/clib.h>
#include <vppinfra/rbtree.h>
#include <vppinfra/lock.h>

#define FS_MIN_LOG2_CHUNK_SZ 12 /**< also min fifo size */
#define FS_MAX_LOG2_CHUNK_SZ 22 /**< 4MB max chunk size */
#define FS_CHUNK_VEC_LEN     11 /**< number of chunk sizes */
#define FS_MIN_CHUNK_SZ	     (1 << FS_MIN_LOG2_CHUNK_SZ)

STATIC_ASSERT ((FS_MAX_LOG2_CHUNK_SZ - FS_MIN_LOG2_CHUNK_SZ) ==
		 FS_CHUNK_VEC_LEN - 1,
	       "update chunk sizes");

#define SVM_FIFO_TRACE 			(0)
#define SVM_FIFO_MAX_EVT_SUBSCRIBERS	7

typedef struct fifo_segment_header_ fifo_segment_header_t;
typedef uword fs_sptr_t;

typedef struct svm_fifo_chunk_
{
  u32 start_byte;		/**< chunk start byte */
  u32 length;			/**< length of chunk in bytes */
  fs_sptr_t next;		/**< pointer to next chunk in linked-lists */
  rb_node_index_t enq_rb_index;	/**< enq node index if chunk in rbtree */
  rb_node_index_t deq_rb_index;	/**< deq node index if chunk in rbtree */
  u8 data[0];			/**< start of chunk data */
} svm_fifo_chunk_t;

/** Reserved by fifos without chunks: a minimal first chunk and its header */
#define FS_FIRST_CHUNK_RSV (FS_MIN_CHUNK_SZ + sizeof (svm_fifo_chunk_t))

/** First chunk size of fifos, pct first alloc percent of their size, at least the minimum. The
 * product doesn't fit 32 bits for fifos larger than ~42MB, and pcts above 100 are capped, so first
 * chunks are never larger than fifos */
static inline u32
fs_first_chunk_size (u8 pct_first_alloc, u32 fifo_size)
{
  u64 pct = clib_min (pct_first_alloc, 100);
  return clib_max ((pct * fifo_size) / 100, FS_MIN_CHUNK_SZ);
}

typedef struct
{
  u32 next;	/**< Next linked-list element pool index */
  u32 prev;	/**< Previous linked-list element pool index, last for head */
  u32 start;	/**< Start of segment, normalized*/
  u32 length;	/**< Length of segment */
} ooo_segment_t;

typedef struct
{
  u32 offset;
  u32 len;
  u32 action;
} svm_fifo_trace_elem_t;

#define foreach_svm_fifo_signal_type                                          \
  _ (volatile u32, has_event)	 /**< non-zero if deq event exists */         \
  _ (volatile u32, want_deq_ntf) /**< producer wants nudge */                 \
  _ (volatile u32, has_deq_ntf)	 /**< consumer received req */                \
  _ (volatile u8, n_subscribers) /**< number of subscribers for io evts */    \
  _ (u8, subscribers[SVM_FIFO_MAX_EVT_SUBSCRIBERS])                           \
  _ (u32, deq_thresh) /**< fifo threshold used for notifications */

typedef struct svm_fifo_signals_
{
#define _(t, n) t n;
  foreach_svm_fifo_signal_type
#undef _
} svm_fifo_signals_t;

typedef struct svm_fifo_shr_
{
  CLIB_CACHE_LINE_ALIGN_MARK (shared);
  fs_sptr_t start_chunk;	/**< first chunk in fifo chunk list */
  fs_sptr_t end_chunk;		/**< end chunk in fifo chunk list */
  u32 min_alloc;		/**< min chunk alloc if space available */
  u32 size;			/**< size of the fifo in bytes */
  u8 slice_index;		/**< segment slice for fifo */
  fs_sptr_t next;		/**< next in freelist */
  union
  {
    struct
    {
#define _(t, n) t n;
      foreach_svm_fifo_signal_type
#undef _
    };
    svm_fifo_signals_t signals;
  };

  CLIB_CACHE_LINE_ALIGN_MARK (consumer);
  fs_sptr_t head_chunk; /**< tracks chunk where head lands */
  u32 head;		/**< fifo head position/byte */

  CLIB_CACHE_LINE_ALIGN_MARK (producer);
  fs_sptr_t tail_chunk;	   /**< tracks chunk where tail lands */
  u32 tail;		   /**< fifo tail position/byte */
  svm_fifo_chunk_t anchor; /**< zero length chunk, start and end of fifos without chunks */
} svm_fifo_shared_t;

/** Segment bytes n fifo headers need, with alignment */
#define FS_HDR_BYTES(n) (sizeof (svm_fifo_shared_t) * (n) + CLIB_CACHE_LINE_BYTES)

/** Reserved bytes chunk carves may use */
#define FS_RSV_CREDIT_NONE ((uword) 0)
#define FS_RSV_CREDIT_ALL  (~(uword) 0)

STATIC_ASSERT (sizeof (svm_fifo_shared_t) <= 3 * CLIB_CACHE_LINE_BYTES,
	       "fifo shared header larger than 3 cache lines");

struct _svm_fifo;

/* Prefix segment. Producers embed it in memory they own, next to its bytes,
 * and keep both alive until the list has been acquired or materialized.
 * Segments with SVM_FIFO_ASYNC_OPAQUE_FIFO live in fifo-owned chunk storage
 * and are released with svm_fifo_async_free_segment (). */
typedef struct svm_fifo_async_seg_
{
  struct svm_fifo_async_seg_ *next;
  u8 *data;
  u32 len;
  u32 opaque;
} svm_fifo_async_seg_t;

#define SVM_FIFO_ASYNC_OPAQUE_INVALID ((u32) ~0)
#define SVM_FIFO_ASYNC_OPAQUE_FIFO    ((u32) ~0 - 1)

typedef struct
{
  svm_fifo_async_seg_t *head;
  svm_fifo_async_seg_t *tail;
  u32 n_segs;
  u32 end;	   /**< prefix end */
  u8 sealed;	   /**< later writes use chunks */
  u8 active;	   /**< prefix pending */
  u8 needs_rebase; /**< stale chunk offsets */
} svm_fifo_async_state_t;

typedef struct _svm_fifo
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  svm_fifo_shared_t *shr;	 /**< shared fifo in fifo segment memory */
  fifo_segment_header_t *fs_hdr; /**< fifo segment header for fifo */
  rb_tree_t ooo_enq_lookup;	 /**< rbtree for ooo enq chunk lookup */
  rb_tree_t ooo_deq_lookup;	 /**< rbtree for ooo deq chunk lookup */
  svm_fifo_chunk_t *ooo_deq;	 /**< last chunk used for ooo dequeue */
  svm_fifo_chunk_t *ooo_enq;	 /**< last chunk used for ooo enqueue */
  ooo_segment_t *ooo_segments;	 /**< Pool of ooo segments */
  u32 ooos_list_head;		 /**< Head of out-of-order linked-list */

  u8 flags;		  /**< fifo flags */
  i8 refcnt;		  /**< reference count  */
  u8 client_thread_index; /**< app worker index */
  u32 app_session_index;  /**< app session index */
  union
  {
    struct
    {
      u32 vpp_session_index;   /**< session layer session index */
      u32 master_thread_index; /**< session layer thread index */
    };
    u64 vpp_sh;
  };
  union
  {
    u64 segment_handle;	   /**< vpp: handle of the fifo's segment */
    u32 app_segment_index; /**< apps: index of the fifo's segment in the app's segment table */
  };
  svm_fifo_signals_t *signals;

  struct _svm_fifo *next; /**< prev in active chain */
  struct _svm_fifo *prev; /**< prev in active chain */
  union
  {
    struct _svm_fifo *ct_fifo; /**< ct client's ptr to server fifo */
    struct
    {
      u32 seg_ctx_index; /**< info to locate custom_seg_ctx */
      u32 ct_seg_index;	 /**< info to locate ct_seg within seg_ctx */
    };
  };

  svm_fifo_async_state_t *async_state; /**< async segments state */

#if SVM_FIFO_TRACE
  svm_fifo_trace_elem_t *trace;
#endif
} svm_fifo_t;

#if !SVM_FIFO_TRACE
STATIC_ASSERT (sizeof (svm_fifo_t) <= 128, "svm_fifo_t must not exceed 128 bytes");
#endif

/* To minimize size of svm_fifo_t reuse ooo lookup for tracking chunks and
 * hdr at attach/detach. Fifo being migrated should not receive new data */
#define svm_fifo_chunks_at_attach(f)                                          \
  ((union {                                                                   \
    rb_tree_t *tree;                                                          \
    svm_fifo_chunk_t **chunks;                                                \
  }){ .tree = &(f)->ooo_enq_lookup })                                         \
    .chunks[0]

#define svm_fifo_hdr_at_attach(f)                                             \
  ((union {                                                                   \
    rb_tree_t *tree;                                                          \
    svm_fifo_shared_t **hdr;                                                  \
  }){ .tree = &(f)->ooo_deq_lookup })                                         \
    .hdr[0]

typedef struct fifo_segment_slice_
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  fs_sptr_t free_chunks[FS_CHUNK_VEC_LEN]; /**< Free chunks by size */
  fs_sptr_t free_fifos;			/**< Freelists of fifo shared hdrs  */
  uword n_fl_chunk_bytes;		/**< Chunk bytes on freelist */
  uword virtual_mem;			/**< Slice sum of all fifo sizes */
  u32 num_chunks[FS_CHUNK_VEC_LEN];	/**< Allocated chunks by chunk size */
} fifo_segment_slice_t;

typedef struct fifo_slice_private_
{
  clib_mem_bulk_handle_t fifos; /**< Bulk fifo allocator */
  uword virtual_mem;		/**< Slice sum of all fifo sizes */
  svm_fifo_t *active_fifos;	/**< Linked list of active RX fifos */
} fifo_slice_private_t;

struct fifo_segment_header_
{
  uword n_cached_bytes;			/**< Cached bytes */
  u32 n_active_fifos;			/**< Number of active fifos */
  u32 n_reserved_bytes;			/**< Bytes not to be allocated */
  u32 max_log2_fifo_size;		/**< Max log2(chunk size) for fs */
  u8 n_slices;				/**< Number of slices */
  u8 pct_first_alloc;			/**< Pct of fifo size to alloc */
  u8 n_mqs;				/**< Num mqs for mqs segment */
  uword n_first_rsv_bytes;		/**< bytes reserved for first chunks */
  CLIB_CACHE_LINE_ALIGN_MARK (allocator);
  uword byte_index;
  uword max_byte_index;
  uword start_byte_index;
  CLIB_CACHE_LINE_ALIGN_MARK (slice);
  fifo_segment_slice_t slices[0]; /** Fixed array of slices */
};

void fsh_virtual_mem_update (fifo_segment_header_t *fsh, u32 slice_index, i64 n_bytes);

always_inline void *
fs_ptr (fifo_segment_header_t *fsh, fs_sptr_t sp)
{
  return sp ? (void *) ((u8 *) fsh + sp) : 0;
}

always_inline fs_sptr_t
fs_sptr (fifo_segment_header_t *fsh, void *p)
{
  return p ? (fs_sptr_t) ((u8 *) p - (u8 *) fsh) : 0;
}

always_inline svm_fifo_chunk_t *
fs_chunk_ptr (fifo_segment_header_t *fsh, fs_sptr_t cp)
{
  return cp ? (svm_fifo_chunk_t *) ((u8 *) fsh + cp) : 0;
}

always_inline fs_sptr_t
fs_chunk_sptr (fifo_segment_header_t *fsh, svm_fifo_chunk_t *c)
{
  return c ? (fs_sptr_t) ((u8 *) c - (u8 *) fsh) : 0;
}

#endif /* SRC_SVM_FIFO_TYPES_H_ */
