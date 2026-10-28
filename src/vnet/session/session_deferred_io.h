/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#ifndef __included_session_deferred_io_h__
#define __included_session_deferred_io_h__

#include <vnet/session/session_types.h>
#include <svm/svm_fifo.h>
#include <vlib/vlib.h>

/* Deferred IO (dio): stream bytes held outside fifo chunks, e.g., retained
 * RX packets or buffers apps enqueue for TX, until consumed or copied into
 * chunks. All operations must run on the session's owning thread. */

/* Default maximum number of retained buffer segments per worker and direction.
 * TX holds buffers until acknowledged, so allow about one 4 MB fifo of 2 KB
 * buffers. Override at startup with session { deferred-rx-max-segs <count> }
 * and session { deferred-tx-max-segs <count> }. */
#define SESSION_DIO_RX_MAX_SEGS (2 * VLIB_FRAME_SIZE)
#define SESSION_DIO_TX_MAX_SEGS (8 * VLIB_FRAME_SIZE)

typedef svm_fifo_async_seg_t session_dio_segment_t;

/* Per-worker state, small enough for the worker's tail padding. Limits are
 * the session main's, chain copies use the worker's rx segments scratch. */
typedef struct
{
  u32 *held_buffers;
  u32 n_rx_segs; /**< retained rx buffer segments */
  u32 n_tx_segs; /**< retained tx buffer segments */
} session_dio_ctx_t;

/** Exclude retained roots from buffer_indices and return the number left to
 * free. The caller clears the worker's pending flag. */
__clib_export u32 session_dio_rx_compact_buffer_indices (session_dio_ctx_t *ctx,
							 u32 *buffer_indices, u32 n_buffers);

/** Enqueue in-order data. Return 1 with *enqueued set, or seal for normal
 * writes and return 0. */
__clib_export u8 session_dio_rx_enqueue_or_seal (session_t *s, transport_connection_t *tc,
						 vlib_buffer_t *b, u8 queue_event, int *enqueued);

/** Seal the prefix before out-of-order data is written into chunks. */
static inline void
session_dio_rx_seal (session_t *s)
{
  if (svm_fifo_async_needs_seal (s->rx_fifo))
    svm_fifo_seal_async (s->rx_fifo);
}

typedef struct
{
  const session_dio_segment_t *segments;
  svm_fifo_t *fifo; /**< owns any fifo-owned segments */
  u32 n_segments;
  u32 data_len;
  u32 owner_thread_index;
} session_dio_rx_batch_t;

/**
 * Enable or disable deferred RX for a built-in TCP session.
 *
 * Retained bytes count toward FIFO occupancy and require the deferred
 * segment APIs. Buffers that cannot be retained, e.g., over the limit or
 * shared, are copied into fifo-owned segments and the prefix stays unsealed.
 * Out-of-order data, data that cannot be copied either because the fifo is
 * full, and data after the app closes seal it. Later writes go into chunks,
 * and a new prefix starts once the fifo is empty.
 * Acquire or flush the prefix before chunk access (including
 * svm_fifo_max_read_chunk() and svm_fifo_dequeue_drop_all()). After an
 * unsealed acquisition, call svm_fifo_seal_async() before chunk access or
 * direct writes.
 *
 * Flush or discard the prefix and release all batches before closing.
 * Pending and acquired buffer segments share a per-worker limit; copied
 * segments do not count toward it.
 */
__clib_export int session_dio_rx_enable_disable (session_t *s, u8 enable);

/**
 * Borrow the linked deferred segment list; walk it with segment->next.
 *
 * The session owns the segments and buffers; use data and len, leaving opaque
 * for cleanup. The view expires when deferred state changes or more RX data
 * is staged; fetch it again across dispatches.
 */
__clib_export const session_dio_segment_t *session_dio_rx_get_segments (session_t *s, u32 *n_segs);

/**
 * Acquire the deferred prefix, advancing FIFO head and preserving any suffix.
 *
 * Ownership of the segments and buffers passes to @p batch until release.
 * @p batch must be zero-initialized or released; release it before reuse or
 * session close.
 *
 * Return acquired bytes, zero if none, or a FIFO error.
 */
__clib_export int session_dio_rx_acquire (session_t *s, session_dio_rx_batch_t *batch);

/** Free the batch's buffers and clear it. Transport accounting occurs on acquisition. */
__clib_export void session_dio_rx_release (session_dio_rx_batch_t *batch);

/** Copy the deferred prefix into normal chunks without moving head or tail.
 * Allocation failure returns a FIFO error and leaves the prefix intact. */
__clib_export int session_dio_rx_flush (session_t *s);

/** Discard all remaining deferred payload without copying it to the rx fifo. */
__clib_export int session_dio_rx_discard (session_t *s);

/**
 * Enable or disable deferred TX for a built-in TCP session.
 *
 * Enable with an empty tx fifo and, once enabled, write it only with the
 * deferred TX enqueue APIs. Retained buffers stay in the fifo until
 * acknowledged; others are copied into fifo-owned segments, so the stream
 * never needs sealing. Disabling copies pending bytes into normal chunks.
 * Retained buffers share a per-worker limit.
 *
 * Acks release pending bytes. If the connection goes away first, e.g., on
 * reset, discard them before the session is freed, at the latest from the
 * cleanup callback.
 *
 * Workers with dma send peek transport bursts through deferred TX too, without
 * the flag, as dma copies are deferred io.
 */
__clib_export int session_dio_tx_enable_disable (session_t *s, u8 enable);

/**
 * Append n buffer chains, given by their head buffer indices, to the tx stream.
 *
 * Chains are taken whole and in order until one does not fit, is empty or
 * cannot be copied. The session owns the chains it takes: each is retained
 * until acknowledged, or copied and freed if it cannot be, e.g., over the limit
 * or shared. Chains of whole segments, up to TRANSPORT_PACER_MAX_BURST bytes and
 * SESSION_DIO_TX_MAX_CHAIN_BUFS buffers, are sent without copies. Segment
 * metadata lives in opaque2, so leave it alone.
 *
 * @return chains taken, or zero or a FIFO error if none was, e.g., if the first
 * does not fit. The caller keeps the chains not taken.
 */
__clib_export int session_dio_tx_enqueue_buffers (session_t *s, u32 *bis, u32 n);

/** Copy bytes into the tx stream. Writes what fits, like svm_fifo_enqueue(). */
__clib_export int session_dio_tx_enqueue (session_t *s, const u8 *data, u32 len);

/** Drop acknowledged bytes and release their buffers. Used by transports. */
__clib_export int session_dio_tx_dequeue_drop (session_t *s, u32 len);

/** Drop all pending bytes without sending them and release their buffers. */
__clib_export int session_dio_tx_discard (session_t *s);

#define SESSION_DIO_TX_COPY ((u32) ~0)
#define SESSION_DIO_TX_WAIT ((u32) ~0 - 1)

/* Most buffers a chain sent without a copy may have. Packets also carry a
 * header buffer and offloads may take a context descriptor, and drivers like
 * i40e hang on packets with more descriptors than their tx rs threshold, 32
 * by default. Copied packets stay within it. */
#define SESSION_DIO_TX_MAX_CHAIN_BUFS 30

/**
 * Plan the tx segment at offset for session tx bursts. Segments carry at most
 * max_seg bytes and the burst has room for room bytes.
 *
 * Return the root of a retained chain that starts at offset and fits both, to
 * be sent whole without a copy, with its length in len. Return
 * SESSION_DIO_TX_WAIT if such a chain fits a segment but not the room, with
 * len set to the room for a copy if waiting is not an option. Otherwise
 * return SESSION_DIO_TX_COPY with len set to the bytes to copy, up to where
 * the next chain starts.
 */
__clib_export u32 session_dio_tx_segment (vlib_main_t *vm, svm_fifo_t *f, u32 offset, u32 max_seg,
					  u32 room, u32 *len);

#endif /* __included_session_deferred_io_h__ */
