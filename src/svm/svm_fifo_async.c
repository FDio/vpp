/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

/* Async prefix: stream bytes held outside fifo chunks, in producer-owned segments or fifo-owned
 * chunk storage, until the consumer acquires them or they are copied into chunks. The state is
 * private to the vpp side of the fifo. */

#include <svm/svm_fifo.h>
#include <svm/fifo_segment.h>

static svm_fifo_async_state_t *
svm_fifo_async_state_get (svm_fifo_t *f)
{
  svm_fifo_async_state_t *state = f->async_state;

  if (PREDICT_FALSE (!state))
    {
      state = clib_mem_alloc_or_null (sizeof (*state));
      if (!state)
	return 0;

      clib_memset (state, 0, sizeof (*state));
      f->async_state = state;
    }

  return state;
}

int
svm_fifo_prepare_async (svm_fifo_t *f)
{
  return svm_fifo_async_state_get (f) ? 0 : SVM_FIFO_EGROW;
}

void
svm_fifo_free_async_data (svm_fifo_t *f)
{
  if (!f->async_state)
    return;

  ASSERT (!f->async_state->head && !f->async_state->tail && !f->async_state->n_segs);
  clib_mem_free (f->async_state);
  f->async_state = 0;
}

/* Rebase the empty chunk chain at the given stream offset. */
static void
svm_fifo_async_rebase_chunks (svm_fifo_t *f, u32 start)
{
  svm_fifo_chunk_t *c = f_start_cptr (f);
  svm_fifo_chunk_t *prev = 0;

  ASSERT (f->ooos_list_head == OOO_SEGMENT_INVALID_INDEX);

  while (c)
    {
      /* Peeking may leave cached lookup keys; remove them before rebasing. */
      if (c->enq_rb_index != RBTREE_TNIL_INDEX)
	rb_tree_del_node (&f->ooo_enq_lookup, rb_node (&f->ooo_enq_lookup, c->enq_rb_index));
      if (c->deq_rb_index != RBTREE_TNIL_INDEX)
	rb_tree_del_node (&f->ooo_deq_lookup, rb_node (&f->ooo_deq_lookup, c->deq_rb_index));
      c->start_byte = prev ? f_chunk_end (prev) : start;
      c->enq_rb_index = c->deq_rb_index = RBTREE_TNIL_INDEX;
      prev = c;
      c = f_cptr (f, c->next);
    }

  ASSERT (rb_tree_n_nodes (&f->ooo_enq_lookup) <= 1 && rb_tree_n_nodes (&f->ooo_deq_lookup) <= 1);
  /* Never the anchor, fifos without chunks have no head or tail chunk */
  f->shr->head_chunk = f->shr->tail_chunk = f_csptr (f, f_start_data_cptr (f));
  f->ooo_enq = f->ooo_deq = 0;
}

/* Start normal chunks at the prefix end without copying or allocating. */
void
svm_fifo_seal_async (svm_fifo_t *f)
{
  svm_fifo_async_state_t *state = f->async_state;

  if (!state)
    return;

  if (!state->active)
    {
      if (state->needs_rebase)
	{
	  ASSERT (f->shr->head == f->shr->tail);
	  svm_fifo_async_rebase_chunks (f, f->shr->tail);
	  state->needs_rebase = 0;
	}
      return;
    }

  if (state->sealed)
    return;

  ASSERT (f->shr->tail == state->end);
  svm_fifo_async_rebase_chunks (f, state->end);
  f->shr->head_chunk = 0;
  state->sealed = 1;
  state->needs_rebase = 0;
}

/* The prefix can grow while unsealed, or start in an empty fifo, and never
 * past OOO data. Return its state with at least min_free bytes of room. */
static inline int
svm_fifo_async_append_state (svm_fifo_t *f, u32 head, u32 tail, u32 min_free,
			     svm_fifo_async_state_t **statep)
{
  svm_fifo_async_state_t *state = f->async_state;

  if (PREDICT_FALSE ((state && state->active && state->sealed) ||
		     f->ooos_list_head != OOO_SEGMENT_INVALID_INDEX))
    return SVM_FIFO_EINVAL;

  ASSERT (!state || !state->active || tail == state->end);
  if (PREDICT_FALSE ((!state || !state->active) && tail != head))
    return SVM_FIFO_EINVAL;

  if (PREDICT_FALSE (f_free_count (f, head, tail) < min_free))
    return SVM_FIFO_EFULL;

  if (!state && PREDICT_FALSE (!(state = svm_fifo_async_state_get (f))))
    return SVM_FIFO_EGROW;

  if (PREDICT_FALSE (!state->active && (state->head || state->n_segs)))
    return SVM_FIFO_EINVAL;

  *statep = state;
  return 0;
}

static inline void
svm_fifo_async_link_segment (svm_fifo_async_state_t *state, svm_fifo_async_seg_t *seg)
{
  seg->next = 0;
  if (state->tail)
    state->tail->next = seg;
  else
    state->head = seg;

  state->tail = seg;
  state->n_segs++;
}

int
svm_fifo_enqueue_async_segment (svm_fifo_t *f, svm_fifo_async_seg_t *seg)
{
  svm_fifo_async_state_t *state;
  u32 head, tail;
  int rv;

  if (!seg || !seg->len)
    return SVM_FIFO_EINVAL;

  f_load_head_tail_prod (f, &head, &tail);
  rv = svm_fifo_async_append_state (f, head, tail, seg->len, &state);
  if (PREDICT_FALSE (rv))
    return rv;

  svm_fifo_async_link_segment (state, seg);
  state->end = tail + seg->len;
  state->active = 1;
  svm_fifo_trace_add (f, head, seg->len, 2);
  clib_atomic_store_rel_n (&f->shr->tail, state->end);

  return seg->len;
}

/* Fifo-owned segments sit at the start of their chunk's data */
#define SVM_FIFO_ASYNC_COPY_HDR_SZ round_pow2 (sizeof (svm_fifo_async_seg_t), 8)

static inline svm_fifo_chunk_t *
svm_fifo_async_segment_chunk (svm_fifo_async_seg_t *seg)
{
  return (svm_fifo_chunk_t *) ((u8 *) seg - STRUCT_OFFSET_OF (svm_fifo_chunk_t, data));
}

int
svm_fifo_enqueue_async_copy (svm_fifo_t *f, const u8 *src, u32 len)
{
  svm_fifo_async_state_t *state;
  svm_fifo_async_seg_t *seg;
  u32 head, tail, free_count, room = 0, alloc_size, n, n_copied = 0;
  svm_fifo_chunk_t *c;
  int rv;

  if (!len)
    return SVM_FIFO_EINVAL;

  f_load_head_tail_prod (f, &head, &tail);
  rv = svm_fifo_async_append_state (f, head, tail, 1, &state);
  if (PREDICT_FALSE (rv))
    return rv;

  free_count = f_free_count (f, head, tail);
  len = clib_min (len, free_count);
  seg = state->active ? state->tail : 0;
  if (seg && svm_fifo_async_segment_is_fifo_owned (seg))
    room = svm_fifo_async_segment_chunk (seg)->length - SVM_FIFO_ASYNC_COPY_HDR_SZ - seg->len;

  while (n_copied < len)
    {
      if (!room)
	{
	  /* Grow like normal chunks, by min_alloc capped by free space, so
	   * later copies fill the same storage. One chunk per segment, so give
	   * up if the segment can only provide smaller pieces. */
	  alloc_size = clib_min (free_count - n_copied + SVM_FIFO_ASYNC_COPY_HDR_SZ,
				 clib_max (f->shr->min_alloc, FS_MIN_CHUNK_SZ));
	  c = fsh_alloc_chunk (f->fs_hdr, f->shr->slice_index, alloc_size);
	  if (PREDICT_FALSE (!c || c->next))
	    {
	      if (c)
		fsh_collect_chunks (f->fs_hdr, f->shr->slice_index, c);
	      break;
	    }
	  seg = (svm_fifo_async_seg_t *) c->data;
	  *seg = (svm_fifo_async_seg_t) {
	    .data = c->data + SVM_FIFO_ASYNC_COPY_HDR_SZ,
	    .opaque = SVM_FIFO_ASYNC_OPAQUE_FIFO,
	  };
	  svm_fifo_async_link_segment (state, seg);
	  room = c->length - SVM_FIFO_ASYNC_COPY_HDR_SZ;
	}

      n = clib_min (room, len - n_copied);
      clib_memcpy_fast (seg->data + seg->len, src + n_copied, n);
      seg->len += n;
      room -= n;
      n_copied += n;
    }

  if (PREDICT_FALSE (!n_copied))
    return SVM_FIFO_EGROW;

  state->end = tail + n_copied;
  state->active = 1;
  svm_fifo_trace_add (f, head, n_copied, 2);
  clib_atomic_store_rel_n (&f->shr->tail, state->end);

  return n_copied;
}

void
svm_fifo_async_free_segment (svm_fifo_t *f, svm_fifo_async_seg_t *seg)
{
  svm_fifo_chunk_t *c = svm_fifo_async_segment_chunk (seg);

  ASSERT (svm_fifo_async_segment_is_fifo_owned (seg));
  c->next = 0;
  fsh_collect_chunks (f->fs_hdr, f->shr->slice_index, c);
}

/* Copy the prefix into chunks, reusing an empty chain or prepending new chunks
 * to preserve any suffix and OOO lookups. Allocation failure leaves the FIFO
 * unchanged. */
int
svm_fifo_commit_async_segments (svm_fifo_t *f, svm_fifo_async_seg_t **segments, u32 *n_segments)
{
  svm_fifo_async_state_t *state = f->async_state;
  svm_fifo_chunk_t *new_start = 0, *new_end = 0, *old_start, *c, *dst;
  svm_fifo_async_seg_t *seg;
  fs_sptr_t unused = 0;
  u32 pos, head, alloc_len = 0, n_bytes;
  u8 reuse_chunks;

  if (!segments || !n_segments)
    return SVM_FIFO_EINVAL;

  *segments = 0;
  *n_segments = 0;
  if (!state || !state->active)
    return 0;

  head = f->shr->head;
  n_bytes = state->end - head;

  old_start = f_start_cptr (f);
  /* Sealed chunks are reusable until normal or OOO data is written. */
  reuse_chunks = !state->sealed ||
		 (f->shr->tail == state->end && f->ooos_list_head == OOO_SEGMENT_INVALID_INDEX);
  if (reuse_chunks)
    for (c = old_start; c && alloc_len < n_bytes; c = f_cptr (f, c->next))
      alloc_len += c->length;

  if (alloc_len < n_bytes)
    {
      new_start = fsh_alloc_chunk (f->fs_hdr, f->shr->slice_index, n_bytes - alloc_len);
      if (PREDICT_FALSE (!new_start))
	return SVM_FIFO_EGROW;

      for (c = new_start; c; c = f_cptr (f, c->next))
	{
	  alloc_len += c->length;
	  c->enq_rb_index = c->deq_rb_index = RBTREE_TNIL_INDEX;
	  new_end = c;
	}
    }

  if (reuse_chunks)
    {
      if (new_end)
	{
	  f_csptr_link (f, f->shr->end_chunk, new_start);
	  f->shr->end_chunk = f_csptr (f, new_end);
	}
      svm_fifo_async_rebase_chunks (f, head);
      new_start = old_start;
    }
  else
    {
      /* Put allocation slack before head to preserve the normal chain's offsets. */
      ASSERT (alloc_len >= n_bytes);
      pos = state->end - alloc_len;
      for (c = new_start; c; c = f_cptr (f, c->next))
	{
	  c->start_byte = pos;
	  pos += c->length;
	}
      ASSERT (pos == state->end);
    }

  pos = head;
  dst = new_start;
  for (seg = state->head; seg; seg = seg->next)
    {
      dst = svm_fifo_find_next_chunk (f, dst, pos);
      ASSERT (dst != 0);
      svm_fifo_copy_to_chunk (f, dst, pos, seg->data, seg->len, &unused);
      pos += seg->len;
    }

  ASSERT (pos == state->end);

  if (reuse_chunks)
    f->shr->tail_chunk = f_csptr (f, svm_fifo_find_next_chunk (f, old_start, state->end));
  else
    {
      new_end->next = f_csptr (f, old_start);
      f->shr->start_chunk = f_csptr (f, new_start);
      f->shr->head_chunk = f_csptr (f, svm_fifo_find_next_chunk (f, new_start, head));
    }

  *segments = state->head;
  *n_segments = state->n_segs;
  svm_fifo_async_state_reset (state);

  return n_bytes;
}

int
svm_fifo_acquire_async_segments (svm_fifo_t *f, svm_fifo_async_seg_t **segments, u32 *n_segments)
{
  svm_fifo_async_state_t *state = f->async_state;
  u32 n_bytes, head;
  u8 needs_rebase;

  if (!segments || !n_segments)
    return SVM_FIFO_EINVAL;

  *segments = 0;
  *n_segments = 0;
  if (!state || !state->active)
    return 0;

  head = f->shr->head;
  n_bytes = state->end - head;
  *segments = state->head;
  *n_segments = state->n_segs;
  /* Defer rebasing an unsealed chain until a normal write, avoiding a chunk
   * walk for each deferred batch. */
  needs_rebase = !state->sealed;
  svm_fifo_async_state_reset (state);
  state->needs_rebase = needs_rebase;
  if (needs_rebase)
    f->shr->tail_chunk = 0;

  svm_fifo_trace_add (f, head, n_bytes, 3);
  clib_atomic_store_rel_n (&f->shr->head, head + n_bytes);
  f->shr->head_chunk = needs_rebase ? 0 : f_csptr (f, f_start_data_cptr (f));

  return n_bytes;
}
