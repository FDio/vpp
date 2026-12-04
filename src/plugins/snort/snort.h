/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2021 Cisco Systems, Inc.
 * Copyright(c) 2024 Arm Limited
 */

#ifndef __snort_snort_h__
#define __snort_snort_h__

#include <vppinfra/error.h>
#include <vppinfra/socket.h>
#include <vppinfra/file.h>
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <snort/export.h>
#include <snort/daq_vpp_shared.h>

#define SNORT_INVALID_CLIENT_INDEX CLIB_U32_MAX

STATIC_ASSERT (VNET_BUFFER_OPAQUE_SIZE >= sizeof (daq_vpp_pkt_metadata_t),
	       "metadata must fit into vnet buffer opaque");

typedef struct
{
  u32 buffer_index;
  u8 next_index;
  /* descriptors used by the packet, those of a chain stay linked by freelist_next */
  u8 n_segs;
  daq_vpp_desc_index_t freelist_next;
} snort_qpair_entry_t;

typedef struct
{
  daq_vpp_qpair_header_t *hdr;
  daq_vpp_desc_index_t *enq_ring;
  daq_vpp_desc_index_t *deq_ring;
  daq_vpp_empty_buf_desc_t *empty_buf_ring;
  int enq_fd, deq_fd;
  u32 client_index;
  daq_vpp_desc_index_t next_free_desc;
  u16 n_free_descs;
  daq_vpp_head_tail_t deq_tail;
  daq_vpp_head_tail_t empty_buf_tail;
  u8 log2_queue_size;
  u8 log2_empty_buf_queue_size;
  u8 max_segs; /* max descriptors per packet the client takes */
  u32 *empty_buffers;
  u8 cleanup_needed;
  daq_vpp_qpair_id_t qpair_id;
  u32 deq_fd_file_index;
  u32 dequeue_node_index;
  u64 n_packets_by_verdict[DAQ_VPP_MAX_DAQ_VERDICT];
  snort_qpair_entry_t entries[];
} snort_qpair_t;

typedef struct
{
  snort_instance_index_t index;
  u8 drop_bitmap;
  u8 drop_on_disconnect;
  u32 dequeue_node_index;
  void *shm_base;
  u32 shm_size;
  int shm_fd;
  snort_qpair_t **qpairs;
  u8 *name;
  vnet_hash_fn_t ip4_hash_fn;
  vnet_hash_fn_t ip6_hash_fn;
  u16 qpairs_per_thread;
} snort_instance_t;

typedef struct
{
  daq_vpp_msg_reply_t msg;
  int fds[2];
  int n_fds;
} snort_client_msg_queue_elt;

typedef struct
{
  u32 instance_index;
  u32 qpair_index;
} snort_client_qpair_t;

typedef struct
{
  clib_socket_t socket;
  u32 file_index;
  u32 daq_version;
  u32 daq_vpp_version;
  u16 n_instances;
  u8 mode;
  snort_client_msg_queue_elt *msg_queue;
  snort_client_qpair_t *qpairs;
} snort_client_t;

typedef struct
{
  u16 instance_index;
  u16 is_deleted;
} snort_deq_runtime_data_t;

typedef struct
{
  u32 dequeue_node_index;
} snort_deleted_deq_node_t;

typedef struct
{
  clib_socket_t *listener;
  snort_client_t *clients;
  snort_instance_t *instances;
  snort_deleted_deq_node_t *snort_deleted_deq_nodes;
  uword *instance_by_name;
  u16 *input_instance_by_interface;
  u16 *output_instance_by_interface;
  u8 **buffer_pool_base_addrs;
  u8 *socket_name;
  /* API message ID base */
  u16 msg_id_base;
} snort_main_t;

extern snort_main_t snort_main;

#define foreach_snort_enq_next                                                                     \
  _ (DROP, "error-drop")                                                                           \
  _ (IP4_INPUT, "snort-ip4-input-next")                                                            \
  _ (IP6_INPUT, "snort-ip6-input-next")                                                            \
  _ (IP4_OUTPUT, "snort-ip4-output-next")                                                          \
  _ (IP6_OUTPUT, "snort-ip6-output-next")

typedef enum
{
#define _(sym, name) SNORT_ENQ_NEXT_##sym,
  foreach_snort_enq_next
#undef _
    SNORT_ENQ_N_NEXT_NODES,
} snort_enq_next_t;

u32 snort_client_get_instance (const snort_client_t *client);
int snort_set_drop_bitmap (vlib_main_t *vm, snort_instance_index_t instance_index, u8 drop_bitmap);

/* interface.c */
int snort_interface_enable_disable (vlib_main_t *vm, char *instance_name,
				    u32 sw_if_index, int is_enable, int in,
				    int out);
int snort_interface_disable_all (vlib_main_t *vm, u32 sw_if_index);
int snort_strip_instance_interfaces (vlib_main_t *vm,
				     snort_instance_t *instance);
int snort_instance_disconnect_all (vlib_main_t *vm, u32 instance_index);

/* socket.c */
int snort_client_disconnect (vlib_main_t *vm, u32 client_index);
clib_error_t *snort_listener_init ();

/* format.c */
format_function_t format_snort_enq_trace;
format_function_t format_snort_arc_input_trace;
format_function_t format_snort_arc_next_trace;
format_function_t format_snort_deq_trace;
format_function_t format_snort_daq_version;
format_function_t format_snort_verdict;
format_function_t format_snort_mode;
format_function_t format_snort_desc;

/* enqueue.c */
typedef struct
{
  u32 next_index;
  u32 sw_if_index;
  u16 instance;
  daq_vpp_qpair_id_t qpair_id;
  daq_vpp_desc_t desc;
} snort_enq_trace_t;

typedef struct
{
  u32 sw_if_index;
  u16 instance;
} snort_arc_input_trace_t;

#define foreach_snort_enq_error                                                                    \
  _ (SOCKET_ERROR, "write socket error")                                                           \
  _ (NO_CLIENT, "no snort client attached")                                                        \
  _ (NO_ENQ_SLOTS, "no enqueue slots (packet dropped)")                                            \
  _ (NOT_LINEAR, "chain not supported by client")

typedef enum
{
#define _(sym, str) SNORT_ENQ_ERROR_##sym,
  foreach_snort_enq_error
#undef _
    SNORT_ENQ_N_ERROR,
} snort_enq_error_t;

/* dequeue.c */
typedef struct
{
  u32 next_index;
  u32 sw_if_index;
  u32 buffer_index;
  u8 verdict;
} snort_deq_trace_t;

typedef struct
{
  u32 buffer_index;
  u32 next_index;
} snort_arc_next_trace_t;

#define foreach_snort_deq_error                                               \
  _ (BAD_DESC, "bad descriptor")                                              \
  _ (BAD_DESC_INDEX, "bad descriptor index")                                  \
  _ (NO_CLIENT_FREE, "packets freed on client dissapear")                     \
  _ (NO_FREE_BUFFERS, "no free buffers to allocate to snort")

typedef enum
{
#define _(sym, str) SNORT_DEQ_ERROR_##sym,
  foreach_snort_deq_error
#undef _
    SNORT_DEQ_N_ERROR,
} snort_deq_error_t;

/* inlines */
always_inline void
snort_qpair_init (snort_qpair_t *qp)
{
  u16 qsz = 1 << qp->log2_queue_size;
  u16 empty_buf_qsz = 1 << qp->log2_empty_buf_queue_size;
  u16 mask = qsz - 1;
  for (int j = 0; j < qsz; j++)
    {
      qp->entries[j].freelist_next = (j + 1) & mask;
      qp->entries[j].buffer_index = VLIB_BUFFER_INVALID_INDEX;
      qp->entries[j].n_segs = 1;
    }
  qp->max_segs = 1;
  qp->next_free_desc = 0;
  qp->hdr->enq.head = qp->hdr->deq.head = 0;
  qp->hdr->enq.interrupt_pending = qp->hdr->deq.interrupt_pending = 0;
  qp->deq_tail = 0;
  qp->hdr->deq.empty_buf_head = 0;
  qp->hdr->deq.empty_buf_tail = 0;
  qp->empty_buf_tail = 0;
  qp->n_free_descs = qsz;
  vec_validate_aligned (qp->empty_buffers, empty_buf_qsz - 1,
			CLIB_CACHE_LINE_BYTES);

  for (int i = 0; i < empty_buf_qsz; i++)
    qp->empty_buffers[i] = VLIB_BUFFER_INVALID_INDEX;
}

static_always_inline void
snort_qpair_empty_buf_alloc_buffers (vlib_main_t *vm, snort_qpair_t *qp)
{
  snort_main_t *sm = &snort_main;
  u32 i = 0;
  daq_vpp_desc_index_t mask = pow2_mask (qp->log2_empty_buf_queue_size);
  u32 empty_buf_size = 1 << qp->log2_empty_buf_queue_size;
  daq_vpp_head_tail_t head, tail = qp->empty_buf_tail;
  u32 n_alloc, n_req = 0;

  /* allocate new buffers for empty_buf ring */
  head = __atomic_load_n (&qp->hdr->deq.empty_buf_head, __ATOMIC_ACQUIRE);

  n_req = empty_buf_size - (head - tail);
  if (n_req == 0 || n_req < empty_buf_size / 4)
    return;

  if ((head & mask) + n_req <= empty_buf_size)
    n_alloc = vlib_buffer_alloc (vm, &qp->empty_buffers[head & mask], n_req);
  else
    {
      u32 n_first = empty_buf_size - (head & mask);
      u32 n_second = n_req - n_first;

      n_alloc =
	vlib_buffer_alloc (vm, &qp->empty_buffers[head & mask], n_first);
      if (n_alloc == n_first && n_second)
	n_alloc += vlib_buffer_alloc (vm, &qp->empty_buffers[0], n_second);
    }

  while (i < n_alloc)
    {
      daq_vpp_empty_buf_desc_t *empty_buf_desc =
	&qp->empty_buf_ring[head & mask];
      vlib_buffer_t *b = vlib_get_buffer (vm, qp->empty_buffers[head & mask]);
      b->current_data = 0;
      *empty_buf_desc = (daq_vpp_empty_buf_desc_t) {
	.buffer_pool = b->buffer_pool_index,
	.length = vlib_buffer_get_default_data_size (vm),
	.offset = (u8 *) b->data - sm->buffer_pool_base_addrs[b->buffer_pool_index],
      };
      head++;
      i++;
    }
  __atomic_store_n (&qp->hdr->deq.empty_buf_head, head, __ATOMIC_RELEASE);
}

static_always_inline u32
snort_qpair_empty_buf_free_buffers (vlib_main_t *vm, snort_qpair_t *qp)
{
  u32 empty_buf_size = 1 << qp->log2_empty_buf_queue_size;
  u32 n_total = 0;
  u32 n_free = 0;
  u32 buffer_indices[VLIB_FRAME_SIZE];

  for (u32 i = 0; i < empty_buf_size; i++)
    {
      u32 bi = qp->empty_buffers[i];
      if (bi != VLIB_BUFFER_INVALID_INDEX)
	{
	  buffer_indices[n_free] = bi;
	  qp->empty_buffers[i] = VLIB_BUFFER_INVALID_INDEX;
	  n_free++;
	}
      if (n_free == VLIB_FRAME_SIZE)
	{
	  vlib_buffer_free (vm, buffer_indices, VLIB_FRAME_SIZE);
	  n_total += VLIB_FRAME_SIZE;
	  n_free = 0;
	}
    }

  if (n_free)
    vlib_buffer_free (vm, buffer_indices, n_free);
  n_total += n_free;

  vec_free (qp->empty_buffers);
  return n_total;
}

static_always_inline snort_qpair_t **
snort_get_qpairs (snort_instance_t *si, clib_thread_index_t thread_index)
{
  return si->qpairs + (uword) thread_index * si->qpairs_per_thread;
}

static_always_inline snort_instance_t *
snort_get_instance_by_name (char *name)
{
  snort_main_t *sm = &snort_main;
  uword *p;
  if ((p = hash_get_mem (sm->instance_by_name, name)) == 0)
    return 0;

  return vec_elt_at_index (sm->instances, p[0]);
}

static_always_inline snort_instance_t *
snort_get_instance_by_index (u32 instance_index)
{
  snort_main_t *sm = &snort_main;

  if (pool_is_free_index (sm->instances, instance_index))
    return 0;
  return pool_elt_at_index (sm->instances, instance_index);
}

static_always_inline daq_vpp_pkt_metadata_t *
snort_get_buffer_metadata (vlib_buffer_t *b)
{
  return vnet_buffer_get_opaque (b);
}

#define log_debug(fmt, ...)                                                   \
  vlib_log_debug (snort_log.class, "%s: " fmt, __func__, __VA_ARGS__)
#define log_err(fmt, ...) vlib_log_err (snort_log.class, fmt, __VA_ARGS__)

#endif /* __snort_snort_h__ */
