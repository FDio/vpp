/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017-2019 Cisco and/or its affiliates.
 */

#ifndef SRC_VNET_SESSION_SEGMENT_MANAGER_H_
#define SRC_VNET_SESSION_SEGMENT_MANAGER_H_

#include <svm/message_queue.h>
#include <vppinfra/lock.h>
#include <vppinfra/valloc.h>
#include <svm/fifo_segment.h>
#include <vnet/session/session_types.h>

typedef struct _segment_manager_props
{
  u32 rx_fifo_size;			/**< receive fifo size */
  u32 tx_fifo_size;			/**< transmit fifo size */
  u32 evt_q_size;			/**< event queue length */
  u32 prealloc_fifos;			/**< preallocated fifo pairs */
  u32 prealloc_fifo_hdrs;		/**< preallocated fifo hdrs */
  uword segment_size;			/**< first segment size */
  uword add_segment_size;		/**< additional segment size */
  u8 add_segment:1;			/**< can add new segments flag */
  u8 use_mq_eventfd:1;			/**< use eventfds for mqs flag */
  u8 use_huge_page : 1;			/**< use hugepage */
  u8 no_dump_segments : 1;		/**< don't dump segs in core files */
  u8 reserved : 4;			/**< reserved flags */
  u8 n_slices;				/**< number of fs slices/threads */
  ssvm_segment_type_t segment_type;	/**< seg type: if set to SSVM_N_TYPES,
					     private segments are used */
  u32 max_fifo_size;			/**< max fifo size */
  u8 high_watermark;			/**< memory usage high watermark % */
  u8 low_watermark;			/**< memory usage low watermark % */
  u8 pct_first_alloc;			/**< pct of fifo size to alloc */
  u32 max_segments; /**< max number of segments, 0 for unlimited */
} segment_manager_props_t;

#define foreach_seg_manager_flag                                              \
  _ (0, DETACHED, detached)                                                   \
  _ (1, DETACHED_LISTENER, detached_listener)                                 \
  _ (2, LISTENER, listener)                                                   \
  _ (3, CONNECTS, connects)

typedef enum seg_manager_flag_
{
#define _(b, v, s) SEG_MANAGER_F_##v = (1 << b),
  foreach_seg_manager_flag
#undef _
} seg_manager_flag_t;

typedef struct _segment_manager
{
  /** Pool of segments allocated by this manager */
  fifo_segment_t *segments;

  /** rwlock that protects the segments pool */
  clib_rwlock_t segments_rwlock;

  /** Owner app worker index */
  u32 app_wrk_index;

  /** Owner app, whose segment properties the manager uses */
  u32 app_index;

  /**
   * First segment should not be deleted unless segment manger is deleted.
   * This also indicates that the segment manager is the first to have been
   * allocated for the app.
   */
  u8 first_is_protected;

  /**
   * App event queue allocated in first segment
   */
  svm_msg_q_t *event_queue;

  u8 flags;

  u32 max_fifo_size;
  u8 high_watermark;
  u8 low_watermark;
} segment_manager_t;

#define SEGMENT_MANAGER_INVALID_APP_INDEX ((u32) ~0)

segment_manager_t *segment_manager_alloc (void);
int segment_manager_init (segment_manager_t * sm);
int segment_manager_init_first (segment_manager_t * sm);

/**
 * Cleanup segment manager
 *
 * @param sm	segment manager to be freed
 */
void segment_manager_free (segment_manager_t * sm);
void segment_manager_free_safe (segment_manager_t *sm);

/**
 * Initiate segment manager cleanup
 *
 * @param sm	segment manager to be freed
 */
void segment_manager_init_free (segment_manager_t * sm);
__clib_export segment_manager_t *segment_manager_get (u32 index);
__clib_export segment_manager_t *segment_manager_get_if_valid (u32 index);
u32 segment_manager_index (segment_manager_t * sm);

/**
 * Add segment without lock. With notify_app, the caller must hold the segment manager's writer
 * lock, so the app's add is queued before other threads can use the segment.
 *
 * @param sm		Segment manager
 * @param segment_size	Size of segment to be added
 * @param notify_app	Flag set if app notification requested
 */
__clib_export int segment_manager_add_segment (segment_manager_t *sm, uword segment_size,
					       u8 notify_app);

/**
 * Add segment with lock
 *
 * @param sm		Segment manager
 * @param segment_size	Size of segment to be added
 * @param flags		Flags to be set on segment
 */
__clib_export fifo_segment_t *segment_manager_get_segment (segment_manager_t *sm,
							   u32 segment_index);
fifo_segment_t *segment_manager_get_segment_w_handle_and_lock (u64 sh);
__clib_export fifo_segment_t *segment_manager_get_segment_w_lock (segment_manager_t *sm,
								  u32 segment_index);
int segment_manager_add_first_segment (segment_manager_t *sm, u32 segment_size);
u64 segment_manager_segment_handle (segment_manager_t * sm,
				    fifo_segment_t * segment);
__clib_export void segment_manager_segment_reader_unlock (segment_manager_t *sm);

__clib_export int segment_manager_alloc_session_fifos (segment_manager_t *sm,
						       clib_thread_index_t thread_index,
						       svm_fifo_t **rx_fifo, svm_fifo_t **tx_fifo);
int segment_manager_alloc_session_fifos_ct (session_t *s,
					    segment_manager_t *sm,
					    clib_thread_index_t thread_index,
					    svm_fifo_t **rx_fifo,
					    svm_fifo_t **tx_fifo);
__clib_export void segment_manager_dealloc_fifos (svm_fifo_t *rx_fifo, svm_fifo_t *tx_fifo);
void segment_manager_dealloc_fifos_ct (svm_fifo_t *rx_fifo, svm_fifo_t *tx_fifo, u32 is_client);
void segment_manager_detach_fifo (svm_fifo_t **f);
void segment_manager_attach_fifo (svm_fifo_t **f, session_t *s);

void segment_manager_set_watermarks (segment_manager_t * sm,
				     u8 high_watermark, u8 low_watermark);

u8 segment_manager_has_fifos (segment_manager_t * sm);

svm_msg_q_t *segment_manager_alloc_queue (fifo_segment_t * fs,
					  segment_manager_props_t * props);
void segment_manager_dealloc_queue (segment_manager_t * sm, svm_queue_t * q);
svm_msg_q_t *segment_manager_event_queue (segment_manager_t * sm);
u32 segment_manager_evt_q_expected_size (u32 q_size);

u8 segment_manager_app_detached (segment_manager_t * sm);
void segment_manager_app_detach (segment_manager_t * sm);

/**
 * Cleanup segment manager sessions
 *
 * Initiates disconnects for all sessions 'owned' by a segment manager by
 * leveraging the backpointers that fifos keep.
 *
 * @param sm	segment manager whose sessions are to be disconnected
 */
void segment_manager_del_sessions (segment_manager_t * sm);
void segment_manager_del_sessions_filter (segment_manager_t *sm,
					  session_state_t *states);
void segment_manager_format_sessions (segment_manager_t * sm, int verbose);

void segment_manager_main_init (u8 no_dump_segments);

segment_manager_props_t *segment_manager_props_init (segment_manager_props_t *
						     sm);

/*
 * Segment handles: [1b ct client][23b segment manager index][16b generation][24b segment index].
 * Segments get a new generation when created, so a deleted segment's handle is not reused with its
 * pool slot, or with its segment manager's index, while notifications for it may still be queued.
 * Cut-through clients map the server's segments, so their handles also set the ct client bit.
 */
#define SEGMENT_HANDLE_CT_CLIENT      (1ULL << 63)
#define SEGMENT_HANDLE_SM_INDEX_BITS  23
#define SEGMENT_HANDLE_GEN_BITS	      16
#define SEGMENT_HANDLE_SEG_INDEX_BITS 24
#define SEGMENT_HANDLE_SM_INDEX_MASK  ((1 << SEGMENT_HANDLE_SM_INDEX_BITS) - 1)
#define SEGMENT_HANDLE_SEG_INDEX_MASK ((1 << SEGMENT_HANDLE_SEG_INDEX_BITS) - 1)

static inline u64
segment_manager_make_segment_handle (u32 segment_manager_index, u16 generation, u32 segment_index)
{
  return (
    ((u64) segment_manager_index << (SEGMENT_HANDLE_GEN_BITS + SEGMENT_HANDLE_SEG_INDEX_BITS)) |
    ((u64) generation << SEGMENT_HANDLE_SEG_INDEX_BITS) | segment_index);
}

static inline u32
segment_manager_handle_sm_index (u64 segment_handle)
{
  return (segment_handle >> (SEGMENT_HANDLE_GEN_BITS + SEGMENT_HANDLE_SEG_INDEX_BITS)) &
	 SEGMENT_HANDLE_SM_INDEX_MASK;
}

static inline u32
segment_manager_handle_segment_index (u64 segment_handle)
{
  return segment_handle & SEGMENT_HANDLE_SEG_INDEX_MASK;
}

static inline void
segment_manager_parse_segment_handle (u64 segment_handle, u32 *sm_index, u32 *segment_index)
{
  *sm_index = segment_manager_handle_sm_index (segment_handle);
  *segment_index = segment_manager_handle_segment_index (segment_handle);
}

extern u8 *format_segment_manager (u8 *s, va_list *args)
  __clib_va_args ("segment_manager_t *, int");

static inline clib_thread_index_t
segment_manager_fifo_alloc_thread (svm_fifo_t *f)
{
  if (f->flags & (SVM_FIFO_F_SERVER_CT | SVM_FIFO_F_CLIENT_CT))
    return f->master_thread_index;
  return f->shr->slice_index;
}

#endif /* SRC_VNET_SESSION_SEGMENT_MANAGER_H_ */
