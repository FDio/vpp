/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016-2019 Cisco and/or its affiliates.
 * Copyright (c) 2019 Arm Limited
 * Copyright (c) 2010-2017 Intel Corporation and/or its affiliates.
 * Copyright (c) 2007-2009 Kip Macy kmacy@freebsd.org
 */

/* Inspired from DPDK rte_ring.h (SPSC only) (derived from freebsd bufring.h).
 */
#ifndef __included_ssvm_fifo_h__
#define __included_ssvm_fifo_h__

#include <vppinfra/clib.h>
#include <vppinfra/vec.h>
#include <vppinfra/pool.h>
#include <vppinfra/format.h>
#include <svm/fifo_types.h>

#define OOO_SEGMENT_INVALID_INDEX 	((u32)~0)
#define SVM_FIFO_INVALID_SESSION_INDEX 	((u32)~0)
#define SVM_FIFO_INVALID_INDEX		((u32)~0)

typedef enum svm_fifo_deq_ntf_
{
  SVM_FIFO_NO_DEQ_NOTIF = 0,		/**< No notification requested */
  SVM_FIFO_WANT_DEQ_NOTIF = 1,		/**< Notify on dequeue */
  SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL = 2,	/**< Notify on transition from full */
  SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY = 4, /**< Notify on transition to empty */
} svm_fifo_deq_ntf_t;

typedef enum svm_fifo_flag_
{
  SVM_FIFO_F_LL_TRACKED = 1 << 0,
  SVM_FIFO_F_SERVER_CT = 1 << 1,
  SVM_FIFO_F_CLIENT_CT = 1 << 2,
  SVM_FIFO_F_CLIENT_CT_DETACHED = 1 << 3,
} svm_fifo_flag_t;

typedef enum
{
  SVM_FIFO_EFULL = -2,
  SVM_FIFO_EEMPTY = -3,
  SVM_FIFO_EGROW = -4,
  SVM_FIFO_EINVAL = -5,
} svm_fifo_err_t;

typedef struct svm_fifo_seg_
{
  u8 *data;
  u32 len;
} svm_fifo_seg_t;

/** Arguments of the enqueues that take them, like @ref svm_fifo_enqueue2,
 * and what the enqueue found of the fifo's out-of-order data. Callers zero
 * it, enqueues only set what they find. Offsets are from the tail before the
 * enqueue */
typedef struct svm_fifo_enq_args_
{
  /* In */
  u32 offset;	    /**< Where the data goes, 0 for in-order data */
  u8 allow_partial; /**< Segment enqueues, enqueue as much as fits */
  /* Out, set by successful out-of-order enqueues, in-order ones only report
   * duplicates */
  u32 seg_offset; /**< Out-of-order enqueues, segment that holds the data */
  u32 seg_len;	  /**< Length of that segment */
  u32 dup_offset; /**< First data the fifo had out of order, 0 if none */
  u32 dup_len;	  /**< Length of that data, 0 if all the data is new */
} svm_fifo_enq_args_t;

#if SVM_FIFO_TRACE
#define svm_fifo_trace_add(_f, _s, _l, _t)		\
{							\
  svm_fifo_trace_elem_t *trace_elt;			\
  vec_add2(_f->trace, trace_elt, 1);			\
  trace_elt->offset = _s;				\
  trace_elt->len = _l;					\
  trace_elt->action = _t;				\
}
#else
#define svm_fifo_trace_add(_f, _s, _l, _t)
#endif

u8 *svm_fifo_dump_trace (u8 * s, svm_fifo_t * f);
u8 *svm_fifo_replay (u8 * s, svm_fifo_t * f, u8 no_read, u8 verbose);

/**
 * Load head and tail optimized for consumer
 *
 * Internal function.
 */
static inline void
f_load_head_tail_cons (svm_fifo_t * f, u32 * head, u32 * tail)
{
  /* load-relaxed: consumer owned index */
  *head = f->shr->head;
  /* load-acq: consumer foreign index (paired with store-rel in producer) */
  *tail = clib_atomic_load_acq_n (&f->shr->tail);
}

/** Load head and tail optimized for producer
 *
 * Internal function
 */
static inline void
f_load_head_tail_prod (svm_fifo_t * f, u32 * head, u32 * tail)
{
  /* load relaxed: producer owned index */
  *tail = f->shr->tail;
  /* load-acq: producer foreign index (paired with store-rel in consumer) */
  *head = clib_atomic_load_acq_n (&f->shr->head);
}

/**
 * Load head and tail independent of producer/consumer role
 *
 * Internal function.
 */
static inline void
f_load_head_tail_all_acq (svm_fifo_t * f, u32 * head, u32 * tail)
{
  /* load-acq : consumer foreign index (paired with store-rel) */
  *tail = clib_atomic_load_acq_n (&f->shr->tail);
  /* load-acq : producer foriegn index (paired with store-rel) */
  *head = clib_atomic_load_acq_n (&f->shr->head);
}

/**
 * Fifo current size, i.e., number of bytes enqueued
 *
 * Internal function.
 */
static inline u32
f_cursize (svm_fifo_t * f, u32 head, u32 tail)
{
  return tail - head;
}

/**
 * Fifo free bytes, i.e., number of free bytes
 *
 * Internal function
 */
static inline u32
f_free_count (svm_fifo_t * f, u32 head, u32 tail)
{
  return (f->shr->size - f_cursize (f, head, tail));
}

always_inline u32
f_chunk_end (svm_fifo_chunk_t * c)
{
  return c->start_byte + c->length;
}

always_inline int
f_pos_lt (u32 a, u32 b)
{
  return ((i32) (a - b) < 0);
}

always_inline int
f_pos_leq (u32 a, u32 b)
{
  return ((i32) (a - b) <= 0);
}

always_inline int
f_pos_gt (u32 a, u32 b)
{
  return ((i32) (a - b) > 0);
}

always_inline int
f_pos_geq (u32 a, u32 b)
{
  return ((i32) (a - b) >= 0);
}

always_inline u32
f_pos_min (u32 a, u32 b)
{
  return f_pos_lt (a, b) ? a : b;
}

always_inline u32
f_pos_max (u32 a, u32 b)
{
  return f_pos_lt (a, b) ? b : a;
}

always_inline u8
f_chunk_includes_pos (svm_fifo_chunk_t * c, u32 pos)
{
  return (f_pos_geq (pos, c->start_byte)
	  && f_pos_lt (pos, c->start_byte + c->length));
}

always_inline svm_fifo_chunk_t *
f_start_cptr (svm_fifo_t *f)
{
  return fs_chunk_ptr (f->fs_hdr, f->shr->start_chunk);
}

always_inline svm_fifo_chunk_t *
f_end_cptr (svm_fifo_t *f)
{
  return fs_chunk_ptr (f->fs_hdr, f->shr->end_chunk);
}

always_inline svm_fifo_chunk_t *
f_head_cptr (svm_fifo_t *f)
{
  return fs_chunk_ptr (f->fs_hdr, f->shr->head_chunk);
}

always_inline svm_fifo_chunk_t *
f_tail_cptr (svm_fifo_t *f)
{
  return fs_chunk_ptr (f->fs_hdr, f->shr->tail_chunk);
}

always_inline svm_fifo_chunk_t *
f_cptr (svm_fifo_t *f, fs_sptr_t cp)
{
  return fs_chunk_ptr (f->fs_hdr, cp);
}

always_inline fs_sptr_t
f_csptr (svm_fifo_t *f, svm_fifo_chunk_t *c)
{
  return fs_chunk_sptr (f->fs_hdr, c);
}

always_inline void
f_csptr_link (svm_fifo_t *f, fs_sptr_t cp, svm_fifo_chunk_t *c)
{
  fs_chunk_ptr (f->fs_hdr, cp)->next = fs_chunk_sptr (f->fs_hdr, c);
}

/* Internal helpers shared by svm_fifo.c and svm_fifo_async.c */

static inline void
svm_fifo_async_state_reset (svm_fifo_async_state_t *state)
{
  clib_memset (state, 0, sizeof (*state));
}

static inline svm_fifo_chunk_t *
svm_fifo_find_next_chunk (svm_fifo_t *f, svm_fifo_chunk_t *start, u32 pos)
{
  svm_fifo_chunk_t *c;

  ASSERT (start != 0);

  c = start;
  while (c && !f_chunk_includes_pos (c, pos))
    c = f_cptr (f, c->next);

  return c;
}

/* Set by CLIB_MARCH_FN (svm_fifo_copy_to_chunk) in svm_fifo.c */
extern void (*svm_fifo_copy_to_chunk_selected) (svm_fifo_t *f, svm_fifo_chunk_t *c, u32 tail_idx,
						const u8 *src, u32 len, fs_sptr_t *last);

static inline void
svm_fifo_copy_to_chunk (svm_fifo_t *f, svm_fifo_chunk_t *c, u32 tail_idx, const u8 *src, u32 len,
			fs_sptr_t *last)
{
  svm_fifo_copy_to_chunk_selected (f, c, tail_idx, src, len, last);
}

/* Copy len bytes at stream position pos out of the chunks, like svm_fifo_peek() at an offset.
 * Defined in svm_fifo.c, next to the ooo lookup helpers it uses. */
void svm_fifo_peek_chunks (svm_fifo_t *f, u32 pos, u32 len, u8 *dst);

/**
 * Create fifo of requested size
 *
 * Allocates fifo on current heap.
 *
 * @param size		data size in bytes for fifo to be allocated. Will be
 * 			rounded to the next highest power-of-two value.
 * @return 		pointer to new fifo
 */
svm_fifo_t *svm_fifo_alloc (u32 size);
/**
 * Initialize fifo
 *
 * @param f		fifo
 * @param size		size for fifo
 */
void svm_fifo_init (svm_fifo_t * f, u32 size);
/**
 * Allocate a fifo chunk on heap
 *
 * If the chunk is allocated on a fifo segment, this should be called
 * with the segment's heap pushed.
 *
 * @param size	chunk size in bytes. Will be rounded to the next highest
 * 		power-of-two
 * @return	new chunk or 0 if alloc failed
 */
__clib_returns_owned svm_fifo_chunk_t *svm_fifo_chunk_alloc (u32 size);
/**
 * Ensure the whole fifo size is writeable
 *
 * Allocates enough chunks to cover the whole fifo size.
 *
 * @param f	fifo
 */
int svm_fifo_fill_chunk_list (svm_fifo_t * f);
/**
 * Provision and return chunks for number of bytes requested
 *
 * Allocates enough chunks to cover the bytes requested and returns them
 * in the fifo segment array. The number of bytes provisioned may be less
 * than requested if not enough segments were provided.
 *
 * @param f		fifo
 * @param fs		array of fifo segments
 * @param n_segs	length of fifo segments array
 * @param len		number of bytes to preallocate
 * @return		number of fifo segments provisioned or error
 */
int svm_fifo_provision_chunks (svm_fifo_t *f, svm_fifo_seg_t *fs, u32 n_segs,
			       u32 len);
/**
 * Provision and return chunks at an offset from the producer tail
 *
 * This is equivalent to @ref svm_fifo_provision_chunks but maps writable
 * memory starting at tail + offset. It does not publish any bytes. The
 * producer must publish completed regions in order with
 * @ref svm_fifo_enqueue_nocopy.
 *
 * This is intended for asynchronous producers that reserve several FIFO
 * regions before the operations filling those regions complete. The caller
 * is responsible for tracking reservations and preventing overlaps.
 *
 * This is a producer-side API and must only be called by the FIFO's single
 * producer.
 *
 * @param f		fifo
 * @param offset	offset from the current producer tail
 * @param fs		array of fifo segments
 * @param n_segs	length of fifo segments array
 * @param len		number of bytes to preallocate and map
 * @return		number of fifo segments provisioned or error
 */
int svm_fifo_provision_chunks_at_offset (svm_fifo_t *f, u32 offset, svm_fifo_seg_t *fs, u32 n_segs,
					 u32 len);
/**
 * Initialize rbtrees used for ooo lookups
 *
 * @param f		fifo
 * @param ooo_type	type of ooo operation (0 enqueue, 1 dequeue)
 */
void svm_fifo_init_ooo_lookup (svm_fifo_t * f, u8 ooo_type);
/**
 * Free fifo and associated state
 *
 * @param f	fifo
 */
void svm_fifo_free (svm_fifo_t * f);
/**
 * Cleanup fifo chunk lookup rb tree
 *
 * The rb tree is allocated in segment heap so this should be called
 * with it pushed.
 *
 * @param f 	fifo to cleanup
 */
void svm_fifo_free_chunk_lookup (svm_fifo_t * f);
/**
 * Cleanup fifo ooo data
 *
 * The ooo data is allocated in producer process memory. The fifo
 * segment heap should not be pushed.
 *
 * @param f	fifo to cleanup
 */
void svm_fifo_free_ooo_data (svm_fifo_t * f);
/**
 * Init fifo head and tail
 *
 * @param f	fifo
 * @param head	head value that will be matched to a chunk
 * @param tail	tail value that will be matched to a chunk
 */
void svm_fifo_init_pointers (svm_fifo_t * f, u32 head, u32 tail);
/**
 * Clone fifo
 *
 * Clones fifo's data, including out-of-order data, size and positions into an empty fifo.
 *
 * @return 0 on success, SVM_FIFO_EFULL if the data doesn't fit the clone's size, which it can't
 *         grow to the source's, or SVM_FIFO_EGROW if the clone can't get chunks for the data. In
 *         both cases the clone is left empty
 */
int svm_fifo_clone (svm_fifo_t *df, svm_fifo_t *sf);
/**
 * Enqueue data to fifo
 *
 * Data is enqueued and tail pointer is updated atomically. If the new data
 * enqueued partly overlaps or "touches" an out-of-order segment, said segment
 * is "consumed" and the number of bytes returned is appropriately updated.
 *
 * @param f	fifo
 * @param len	length of data to copy
 * @param src	buffer from where to copy the data
 * @return	number of contiguous bytes that can be consumed or error
 */
int svm_fifo_enqueue (svm_fifo_t * f, u32 len, const u8 * src);
/**
 * Enqueue data to fifo with offset
 *
 * Data is enqueued without updating tail pointer. Instead, an out-of-order
 * list of segments is generated and maintained. Fifo takes care of coalescing
 * contiguous or overlapping segments.
 *
 * @param f		fifo
 * @param offset	offset at which to copy the data
 * @param len		len of data to copy
 * @param src		buffer from where to copy the data
 * @return		0 if enqueue was successful, error otherwise
 */
int svm_fifo_enqueue_with_offset (svm_fifo_t * f, u32 offset, u32 len,
				  u8 * src);

/**
 * Advance tail pointer
 *
 * Useful for moving tail pointer after external enqueue.
 *
 * @param f		fifo
 * @param len		number of bytes to add to tail
 */
void svm_fifo_enqueue_nocopy (svm_fifo_t * f, u32 len);
/**
 * Enqueue array of @ref svm_fifo_seg_t in order
 *
 * @param f		fifo
 * @param segs		array of segments to enqueue
 * @param n_segs	number of segments
 * @param allow_partial	if set partial enqueues are allowed
 * @return		len if enqueue was successful, error otherwise
 */
int svm_fifo_enqueue_segments (svm_fifo_t * f, const svm_fifo_seg_t segs[],
			       u32 n_segs, u8 allow_partial);

/*
 * In-order (_io) and out-of-order (_ooo) halves of @ref svm_fifo_enqueue2 and
 * @ref svm_fifo_enqueue_segments2, which callers use. They dispatch inline,
 * so callers that know the mode pay for no dispatch, and pass the inputs in
 * registers, so a only carries what the enqueue reports.
 */
int svm_fifo_enqueue_io (svm_fifo_t *f, u32 len, const u8 *src, svm_fifo_enq_args_t *a);
int svm_fifo_enqueue_ooo (svm_fifo_t *f, u32 offset, u32 len, const u8 *src,
			  svm_fifo_enq_args_t *a);
int svm_fifo_enqueue_segments_io (svm_fifo_t *f, const svm_fifo_seg_t segs[], u32 n_segs,
				  u8 allow_partial, svm_fifo_enq_args_t *a);
int svm_fifo_enqueue_segments_ooo (svm_fifo_t *f, u32 offset, const svm_fifo_seg_t segs[],
				   u32 n_segs, u8 allow_partial, svm_fifo_enq_args_t *a);

/** Allocate private async bookkeeping before the first receive packet. */
int svm_fifo_prepare_async (svm_fifo_t *f);

/** Enqueue a buffer-backed segment without copying.
 *
 * Enqueue overwrites seg->next; keep seg and its data valid until acquired or
 * materialized. These bytes count toward FIFO occupancy.
 * Acquire or materialize the prefix before generic reads or read-side chunk
 * access (including svm_fifo_dequeue_drop_all()). Call svm_fifo_seal_async()
 * before ordinary or zero-copy writes (including provisioning) and, after an
 * unsealed acquisition, before chunk access.
 */
int svm_fifo_enqueue_async_segment (svm_fifo_t *f, svm_fifo_async_seg_t *seg);

/** Append segments linked from first to last, n_segs of them with len bytes,
 * at once. Same rules as svm_fifo_enqueue_async_segment(). */
int svm_fifo_enqueue_async_segments (svm_fifo_t *f, svm_fifo_async_seg_t *first,
				     svm_fifo_async_seg_t *last, u32 n_segs, u32 len);

/** Copy bytes into fifo-owned segments at the end of the prefix.
 *
 * Fills the last fifo-owned segment before allocating chunk storage for a new
 * one, and writes as much as fits, like svm_fifo_enqueue(). Same prefix rules
 * as svm_fifo_enqueue_async_segment(). Return bytes written or a FIFO error.
 */
int svm_fifo_enqueue_async_copy (svm_fifo_t *f, const u8 *src, u32 len);

/** Copy pieces back to back into fifo-owned segments at the end of the prefix.
 * Without allow_partial, write all bytes or none. */
int svm_fifo_enqueue_async_copy_segments (svm_fifo_t *f, const svm_fifo_seg_t segs[], u32 n_segs,
					  u8 allow_partial);

/** Return a fifo-owned segment's storage to the fifo segment. */
void svm_fifo_async_free_segment (svm_fifo_t *f, svm_fifo_async_seg_t *seg);

static inline u8
svm_fifo_async_segment_is_fifo_owned (const svm_fifo_async_seg_t *seg)
{
  return seg->opaque == SVM_FIFO_ASYNC_OPAQUE_FIFO;
}

/** Seal the prefix and prepare normal chunks without copying buffer data. */
void svm_fifo_seal_async (svm_fifo_t *f);

/** Check whether sealing or chunk rebasing is needed. */
static inline u8
svm_fifo_async_needs_seal (svm_fifo_t *f)
{
  svm_fifo_async_state_t *state = f->async_state;

  return state && (state->active ? !state->sealed : state->needs_rebase);
}

/** Copy the prefix into normal chunks without moving head or tail.
 *
 * On success, return its linked segments for the caller to release the buffers.
 */
int svm_fifo_commit_async_segments (svm_fifo_t *f, svm_fifo_async_seg_t **segments,
				    u32 *n_segments);

/** Consume the buffer-backed prefix and transfer its linked segments to the caller. */
int svm_fifo_acquire_async_segments (svm_fifo_t *f, svm_fifo_async_seg_t **segments,
				     u32 *n_segments);

/** Copy bytes at offset from head out of the prefix and any sealed suffix.
 * Same as svm_fifo_peek() without a prefix. */
int svm_fifo_async_peek (svm_fifo_t *f, u32 offset, u32 len, u8 *dst);

/** Find the prefix segment holding the byte at offset from head, without
 * copying, and that byte's offset in it. Return 0 past the prefix. The
 * segment stays in the fifo. */
svm_fifo_async_seg_t *svm_fifo_async_peek_segment (svm_fifo_t *f, u32 offset, u32 *seg_offset);

/** Drop bytes from head, prefix first. Detach fully consumed segments, in
 * order, for the caller to release and trim a partly consumed one. Same as
 * svm_fifo_dequeue_drop() without a prefix. */
int svm_fifo_async_dequeue_drop (svm_fifo_t *f, u32 len, svm_fifo_async_seg_t **released,
				 u32 *n_released);

void svm_fifo_free_async_data (svm_fifo_t *f);

static inline u32
svm_fifo_n_async_segments (svm_fifo_t *f)
{
  return f->async_state && f->async_state->active ? f->async_state->n_segs : 0;
}

/**
 * Enqueue data to fifo at a->offset from the tail
 *
 * In-order data, at offset 0, is enqueued like with @ref svm_fifo_enqueue,
 * out-of-order data like with @ref svm_fifo_enqueue_with_offset. Reports
 * what the enqueue found of the fifo's out-of-order data in a.
 *
 * @param f		fifo
 * @param len		length of data to copy
 * @param src		buffer from where to copy the data
 * @param a		args, see @ref svm_fifo_enq_args_t
 * @return		in order, number of contiguous bytes that can be
 *			consumed, out of order, len, as the data is enqueued
 *			entirely or not at all. Error otherwise
 */
static inline int
svm_fifo_enqueue2 (svm_fifo_t *f, u32 len, const u8 *src, svm_fifo_enq_args_t *a)
{
  if (a->offset)
    return svm_fifo_enqueue_ooo (f, a->offset, len, src, a);
  return svm_fifo_enqueue_io (f, len, src, a);
}

/**
 * Enqueue array of @ref svm_fifo_seg_t at a->offset from the tail
 *
 * In-order segments, at offset 0, are enqueued like with
 * @ref svm_fifo_enqueue_segments. Out-of-order segments are copied back to
 * back and added to the out-of-order list as one segment. Partial enqueues
 * are allowed if a->allow_partial is set. Reports what the enqueue found of
 * the fifo's out-of-order data in a.
 *
 * @param f		fifo
 * @param segs		array of segments to enqueue
 * @param n_segs	number of segments
 * @param a		args, see @ref svm_fifo_enq_args_t
 * @return		in order, number of contiguous bytes that can be
 *			consumed, out of order, number of bytes enqueued.
 *			Error otherwise
 */
static inline int
svm_fifo_enqueue_segments2 (svm_fifo_t *f, const svm_fifo_seg_t segs[], u32 n_segs,
			    svm_fifo_enq_args_t *a)
{
  if (a->offset)
    return svm_fifo_enqueue_segments_ooo (f, a->offset, segs, n_segs, a->allow_partial, a);
  return svm_fifo_enqueue_segments_io (f, segs, n_segs, a->allow_partial, a);
}

/**
 * Overwrite fifo head with new data
 *
 * This should be typically used by dgram transport protocols that need
 * to update the dgram header after dequeuing a chunk of data. It assumes
 * that the dgram header is at most spread over two chunks.
 *
 * @param f		fifo
 * @param src		src of new data
 * @param len		length of new data
 */
void svm_fifo_overwrite_head (svm_fifo_t * f, u8 * src, u32 len);
/**
 * Dequeue data from fifo
 *
 * Data is dequeued to consumer provided buffer and head is atomically
 * updated. This should not be used in combination with ooo lookups. If
 * ooo peeking of data is needed in combination with dequeuing use @ref
 * svm_fifo_dequeue_drop.
 *
 * @param f		fifo
 * @param len		length of data to dequeue
 * @param dst		buffer to where to dequeue the data
 * @return		number of bytes dequeued or error
 */
int svm_fifo_dequeue (svm_fifo_t * f, u32 len, u8 * dst);
/**
 * Peek data from fifo
 *
 * Data is copied from requested offset into provided dst buffer. Head is
 * not updated.
 *
 * @param f		fifo
 * @param offset	offset from which to copy the data
 * @param len		length of data to copy
 * @param dst		buffer to where to dequeue the data
 * @return		number of bytes peeked
 */
int svm_fifo_peek (svm_fifo_t * f, u32 offset, u32 len, u8 * dst);
/**
 * Dequeue and drop bytes from fifo
 *
 * Advances fifo head by requested amount of bytes.
 *
 * @param f		fifo
 * @param len		number of bytes to drop
 * @return		number of bytes dropped
 */
int svm_fifo_dequeue_drop (svm_fifo_t * f, u32 len);
/**
 * Dequeue and drop all bytes from fifo
 *
 * Advances head to tail position.
 *
 * @param f		fifo
 */
void svm_fifo_dequeue_drop_all (svm_fifo_t * f);
/**
 * Get pointers to fifo chunks data in @ref svm_fifo_seg_t array
 *
 * Populates fifo segment array with pointers to fifo chunk data and lengths.
 * Because this returns pointers to data, it must be paired with
 * @ref svm_fifo_dequeue_drop to actually release the fifo chunks after the
 * data is consumed.
 *
 * @param f		fifo
 * @param offset	offset from where to retrieve segments
 * @param fs		array of fifo segments allocated by caller
 * @param n_segs	number of fifo segments in array
 * @param max_bytes	max bytes to be mapped to fifo segments
 * @return 		number of bytes in fifo segments or SVM_FIFO_EEMPTY
 */
int svm_fifo_segments (svm_fifo_t *f, u32 offset, svm_fifo_seg_t *fs,
		       u32 *n_segs, u32 max_bytes);
/**
 * Number of out-of-order segments for fifo
 *
 * @param f	fifo
 * @return	number of out of order segments
 */
u32 svm_fifo_n_ooo_segments (svm_fifo_t *f);
/**
 * Out-of-order segment that holds the byte at offset from the tail
 *
 * @param f	fifo
 * @param offset offset from the tail
 * @return	segment, or 0 if the byte was not received out of order
 */
ooo_segment_t *svm_fifo_find_ooo_segment (svm_fifo_t *f, u32 offset);
/**
 * Check if fifo is sane. Debug only.
 *
 * @param f	fifo
 * @return 	1 if sane, 0 otherwise
 */
u8 svm_fifo_is_sane (svm_fifo_t * f);
/**
 * Check if fifo's out-of-order segment list is sane. Debug only.
 *
 * @param f	fifo
 * @return 	1 if sane, 0 otherwise
 */
u8 svm_fifo_ooo_list_is_sane (svm_fifo_t *f);
/**
 * Number of chunks linked into the fifo
 *
 * @param f	fifo
 * @return 	number of chunks in fifo linked list
 */
u32 svm_fifo_n_chunks (svm_fifo_t * f);
format_function_t format_svm_fifo;

/**
 * Fifo max bytes to dequeue optimized for consumer
 *
 * @param f	fifo
 * @return	max number of bytes that can be dequeued
 */
static inline u32
svm_fifo_max_dequeue_cons (svm_fifo_t * f)
{
  u32 tail, head;
  f_load_head_tail_cons (f, &head, &tail);
  return f_cursize (f, head, tail);
}

/**
 * Fifo max bytes to dequeue optimized for producer
 *
 * @param f	fifo
 * @return	max number of bytes that can be dequeued
 */
static inline u32
svm_fifo_max_dequeue_prod (svm_fifo_t * f)
{
  u32 tail, head;
  f_load_head_tail_prod (f, &head, &tail);
  return f_cursize (f, head, tail);
}

/**
 * Fifo max bytes to dequeue
 *
 * Note: use producer or consumer specific functions for performance:
 * @ref svm_fifo_max_dequeue_cons (svm_fifo_t *f)
 * @ref svm_fifo_max_dequeue_prod (svm_fifo_t *f)
 */
static inline u32
svm_fifo_max_dequeue (svm_fifo_t * f)
{
  u32 tail, head;
  f_load_head_tail_all_acq (f, &head, &tail);
  return f_cursize (f, head, tail);
}

/**
 * Check if fifo is full optimized for producer
 *
 * @param f	fifo
 * @return	1 if fifo is full 0 otherwise
 */
static inline int
svm_fifo_is_full_prod (svm_fifo_t * f)
{
  return (svm_fifo_max_dequeue_prod (f) == f->shr->size);
}

/* Check if fifo is full.
 *
 * Note: use producer or consumer specific functions for performance.
 * @ref svm_fifo_is_full_prod (svm_fifo_t * f)
 * add cons version if needed
 */
static inline int
svm_fifo_is_full (svm_fifo_t * f)
{
  return (svm_fifo_max_dequeue (f) == f->shr->size);
}

/**
 * Check if fifo is empty optimized for consumer
 *
 * @param f 	fifo
 * @return	1 if fifo is empty 0 otherwise
 */
static inline int
svm_fifo_is_empty_cons (svm_fifo_t * f)
{
  return (svm_fifo_max_dequeue_cons (f) == 0);
}

/**
 * Check if fifo is empty optimized for producer
 *
 * @param f	fifo
 * @return	1 if fifo is empty 0 otherwise
 */
static inline int
svm_fifo_is_empty_prod (svm_fifo_t * f)
{
  return (svm_fifo_max_dequeue_prod (f) == 0);
}

/**
 * Check if fifo is empty
 *
 * Note: use producer or consumer specific functions for perfomance.
 * @ref svm_fifo_is_empty_cons (svm_fifo_t * f)
 * @ref svm_fifo_is_empty_prod (svm_fifo_t * f)
 */
static inline int
svm_fifo_is_empty (svm_fifo_t * f)
{
  return (svm_fifo_max_dequeue (f) == 0);
}

/**
 * Check if fifo is wrapped
 *
 * @param f	fifo
 * @return 	1 if 'normalized' head is ahead of tail
 */
static inline u8
svm_fifo_is_wrapped (svm_fifo_t * f)
{
  u32 head, tail;
  f_load_head_tail_all_acq (f, &head, &tail);
  return head > tail;
}

/**
 * Maximum number of bytes that can be enqueued into fifo
 *
 * Optimized for producer
 *
 * @param f	fifo
 * @return	max number of bytes that can be enqueued into fifo
 */
static inline u32
svm_fifo_max_enqueue_prod (svm_fifo_t * f)
{
  u32 head, tail;
  f_load_head_tail_prod (f, &head, &tail);
  return f_free_count (f, head, tail);
}

/* Maximum number of bytes that can be enqueued into fifo
 *
 * Note: use producer or consumer specific functions for performance.
 * @ref svm_fifo_max_enqueue_prod (svm_fifo_t *f)
 * add consumer specific version if needed.
 */
static inline u32
svm_fifo_max_enqueue (svm_fifo_t * f)
{
  u32 head, tail;
  f_load_head_tail_all_acq (f, &head, &tail);
  return f_free_count (f, head, tail);
}

/**
 * Max contiguous chunk of data that can be read.
 *
 * Should only be called by consumers.
 */
u32 svm_fifo_max_read_chunk (svm_fifo_t * f);

/**
 * Max contiguous chunk of data that can be written
 *
 * Should only be called by producers
 */
u32 svm_fifo_max_write_chunk (svm_fifo_t * f);

/**
 * Check if fifo has out-of-order data
 *
 * @param f	fifo
 * @return	1 if fifo has ooo data, 0 otherwise
 */
static inline u8
svm_fifo_has_ooo_data (svm_fifo_t * f)
{
  return f->ooos_list_head != OOO_SEGMENT_INVALID_INDEX;
}

/**
 * First out-of-order segment for fifo
 *
 * @param f	fifo
 * @return	first out-of-order segment for fifo, or 0 if it has none
 */
static inline ooo_segment_t *
svm_fifo_first_ooo_segment (svm_fifo_t *f)
{
  if (f->ooos_list_head == OOO_SEGMENT_INVALID_INDEX)
    return 0;
  return pool_elt_at_index (f->ooo_segments, f->ooos_list_head);
}

static inline ooo_segment_t *
svm_fifo_next_ooo_segment (svm_fifo_t *f, ooo_segment_t *s)
{
  if (s->next == OOO_SEGMENT_INVALID_INDEX)
    return 0;
  return pool_elt_at_index (f->ooo_segments, s->next);
}

static inline u32
ooo_segment_offset_prod (svm_fifo_t * f, ooo_segment_t * s)
{
  u32 tail;
  /* load-relaxed: producer owned index */
  tail = f->shr->tail;

  return (s->start - tail);
}

static inline u32
ooo_segment_length (svm_fifo_t * f, ooo_segment_t * s)
{
  return s->length;
}

static inline u32
svm_fifo_size (svm_fifo_t * f)
{
  return f->shr->size;
}

static inline void
svm_fifo_set_size (svm_fifo_t * f, u32 size)
{
  if (size > (1ULL << f->fs_hdr->max_log2_fifo_size))
    return;
  fsh_virtual_mem_update (f->fs_hdr, f->shr->slice_index, (i64) size - (i64) f->shr->size);
  f->shr->size = size;
}

/**
 * Check if fifo has io event
 *
 * @param f	fifo
 * @return	1 if fifo has event, 0 otherwise
 */
static inline int
svm_fifo_has_event (svm_fifo_t * f)
{
  return f->signals->has_event;
}

/**
 * Set fifo event flag.
 *
 * Forces release semantics.
 *
 * @param f	fifo
 * @return 	1 if flag was not set, 0 otherwise
 */
always_inline u8
svm_fifo_set_event (svm_fifo_t * f)
{
  return !clib_atomic_swap_rel_n (&f->signals->has_event, 1);
}

/**
 * Unset fifo event flag.
 *
 * Forces acquire semantics
 *
 * @param f	fifo
 */
always_inline void
svm_fifo_unset_event (svm_fifo_t * f)
{
  clib_atomic_swap_acq_n (&f->signals->has_event, 0);
}

/*
 * Dequeue notifications are a handshake. A producer out of space requests a notification and then
 * checks the fifo again, while the consumer dequeues and then checks for requests. Each side stores
 * and then loads what the other stores, so each store must be ordered before the load that follows
 * it, or both sides can miss each other and nobody notifies. Acquire and release don't order that.
 * Requests and has_deq_ntf resets are seq-cst rmws, which later loads can't pass. The consumer's
 * dequeue is a store-release, so it needs a full barrier before the consumer checks for requests.
 * A request the consumer misses is seen on its next dequeue, so only dequeues a waiting producer
 * may depend on last need it: those that drain the fifo, for notify on dequeue and if empty, and
 * those from a full fifo, for notify if full, which later dequeues don't check. Arm could skip the
 * barrier, as its seq-cst load of requests can't pass the dequeue's store-release of head, so
 * revisit it there if its cost shows.
 */

/**
 * Set specific want notification flag
 *
 * For list of flags see @ref svm_fifo_deq_ntf_t. Seq-cst, so the request is ordered before later
 * loads, e.g., a recheck of the fifo's space
 *
 * @param f		fifo
 * @param ntf_type	type of notification requested
 */
static inline void
svm_fifo_add_want_deq_ntf (svm_fifo_t * f, u8 ntf_type)
{
  __atomic_or_fetch (&f->signals->want_deq_ntf, ntf_type, __ATOMIC_SEQ_CST);
}

/**
 * Clear specific want notification flag
 *
 * For list of flags see @ref svm_fifo_ntf_t
 *
 * @param f 		fifo
 * @param ntf_type	type of notification to be cleared
 */
static inline void
svm_fifo_del_want_deq_ntf (svm_fifo_t * f, u8 ntf_type)
{
  __atomic_and_fetch (&f->signals->want_deq_ntf, ~ntf_type, __ATOMIC_RELEASE);
}

/**
 * Get want notification flag
 *
 * Done atomically with acquire memory ordering
 *
 * @param f	fifo
 * @return 	value of want_deq_ntf flag
 */
static inline u32
svm_fifo_get_want_deq_ntf (svm_fifo_t *f)
{
  return clib_atomic_load_acq_n (&f->signals->want_deq_ntf);
}

/**
 * Clear the want notification flag and set has notification
 *
 * Should be used after enqueuing an event. This clears the
 * SVM_FIFO_WANT_NOTIF flag but it does not clear
 * SVM_FIFO_WANT_NOTIF_IF_FULL. If the latter was set, has_ntf is
 * set to avoid enqueueing events for for all dequeue operations until
 * it is manually cleared.
 *
 * @param f	fifo
 */
static inline void
svm_fifo_clear_deq_ntf (svm_fifo_t * f)
{
  u32 want_deq_ntf = svm_fifo_get_want_deq_ntf (f);
  /* Set the flag if want ntf if full or empty was requested */
  if (want_deq_ntf &
      (SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL | SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY))
    clib_atomic_store_rel_n (&f->signals->has_deq_ntf, 1);
  if (want_deq_ntf & SVM_FIFO_WANT_DEQ_NOTIF)
    svm_fifo_del_want_deq_ntf (f, SVM_FIFO_WANT_DEQ_NOTIF);
}

/**
 * Get has dequeue notification flag
 *
 * Done atomically with acquire memory ordering
 *
 * @param f	fifo
 * @return	has_deq_ntf flag
 */
static inline u32
svm_fifo_has_deq_ntf (svm_fifo_t *f)
{
  return clib_atomic_load_acq_n (&f->signals->has_deq_ntf);
}

/**
 * Clear has notification flag
 *
 * The fifo generates only one event per SVM_FIFO_WANT_NOTIF_IF_FULL
 * request and sets has_ntf. To received new events the flag must be
 * cleared using this function. The reset is ordered before later loads,
 * e.g., a check of the fifo's space, see above
 *
 * @param f	fifo
 */
static inline void
svm_fifo_reset_has_deq_ntf (svm_fifo_t * f)
{
  __atomic_exchange_n (&f->signals->has_deq_ntf, 0, __ATOMIC_SEQ_CST);
}

/**
 * Check if fifo needs dequeue notification
 *
 * Determines based on notification request flags and state of the fifo if
 * an event should be generated. Dequeues that drained the fifo, or that
 * dequeued from a full one, are ordered before the checks, see above
 *
 * @param f		fifo
 * @param n_last_deq	number of bytes last dequeued
 * @return		1 if event should be generated, 0 otherwise
 */
static inline u8
svm_fifo_needs_deq_ntf (svm_fifo_t * f, u32 n_last_deq)
{
  svm_fifo_shared_t *shr = f->shr;
  u32 want_ntf, head = shr->head, size = shr->size, max_deq;

  /* Drained or dequeued from a full fifo, see above */
  max_deq = clib_atomic_load_acq_n (&shr->tail) - head;
  if (PREDICT_FALSE (!max_deq || max_deq + n_last_deq >= size))
    __atomic_thread_fence (__ATOMIC_SEQ_CST);

  want_ntf = __atomic_load_n (&f->signals->want_deq_ntf, __ATOMIC_SEQ_CST);
  if (want_ntf == SVM_FIFO_NO_DEQ_NOTIF)
    return 0;
  else if (want_ntf & SVM_FIFO_WANT_DEQ_NOTIF)
    return (svm_fifo_max_enqueue (f) >= f->signals->deq_thresh);
  if (want_ntf & SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL)
    {
      /* Tail again, the producer may have filled the fifo while the dequeue copied */
      max_deq = svm_fifo_max_dequeue_cons (f);
      if (max_deq < size && max_deq + n_last_deq >= size)
	{
	  __atomic_thread_fence (__ATOMIC_SEQ_CST);
	  if (!svm_fifo_has_deq_ntf (f))
	    return 1;
	}
    }
  if (want_ntf & SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY)
    {
      if (!svm_fifo_has_deq_ntf (f) && svm_fifo_is_empty (f))
	return 1;
    }
  return 0;
}

/**
 * Add io events subscriber to list
 *
 * @param f	fifo
 * @param sub	subscriber opaque index (typically app worker index)
 */
void svm_fifo_add_subscriber (svm_fifo_t *f, u8 sub);

/**
 * Remove io events subscriber form list
 *
 * @param f	fifo
 * @param sub	subscriber index to be removed
 */
void svm_fifo_del_subscriber (svm_fifo_t *f, u8 subscriber);

/**
 * Fifo number of subscribers getter
 *
 * @param f	fifo
 * @return	number of subscribers
 */
static inline u8
svm_fifo_n_subscribers (svm_fifo_t *f)
{
  return f->signals->n_subscribers;
}

/**
 * Set the fifo dequeue threshold which will be used for notifications.
 *
 * Note: If not set, by default threshold is zero, equivalent to
 * generating notification on each dequeue event.
 */
static inline void
svm_fifo_set_deq_thresh (svm_fifo_t *f, u32 thresh)
{
  f->signals->deq_thresh = thresh;
}

#endif /* __included_ssvm_fifo_h__ */
