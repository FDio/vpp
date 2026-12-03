/* SPDX-License-Identifier: Apache-2.0 */
#include "native_api.h"
#include "native_ofi_channel.h"

#include <dlfcn.h>
#include <uet_api_private.h>
#include <vlib/vlib.h>
#include <vlib/handoff.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include "native_udp.h"

/* Diagnostic adapter for the experimental PDS context API. The packet graph
 * owns RX/TX. Context creation and teardown are serialized. */
// clang-format off
#define UET_CONTEXT_OPERATIONS(X)     \
  X (uet_initialize)                  \
  X (uet_finalize)                    \
  X (uet_getinfo)                     \
  X (uet_domain)                      \
  X (uet_domain_close)                \
  X (uet_endpoint)                    \
  X (uet_ep_close)                    \
  X (uet_ep_enable)                   \
  X (uet_ep_bind_cq)                  \
  X (uet_ep_context_open)             \
  X (uet_ep_context_av_insert)        \
  X (uet_av_remove)                   \
  X (uet_ep_context_route)            \
  X (uet_ep_context_rx)               \
  X (uet_tsend)                       \
  X (uet_trecv)                       \
  X (uet_cq_read)                     \
  X (uet_cq_readerr)
// clang-format on

#ifdef UET_MAX_PEER_CONTEXTS
enum
{
  CONTEXT_MAX_FLOWS = UET_MAX_PEER_CONTEXTS
};
#else
enum
{
  CONTEXT_MAX_FLOWS = 32
};
#endif

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  uet_ep_handle_t ep;
  uet_cq_handle_t tx, rx;
  uet_addr_handle_t peer;
  u32 owner;
  u32 tx_pending, rx_pending;
  u64 submitted, completed;
} context_flow_t;

#ifdef UET_CONTEXT_RX_BORROW
typedef struct
{
  u32 buffers[VLIB_FRAME_SIZE];
  u32 count;
} context_rx_release_batch_t;
#endif

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  u32 lengths[UET_OFI_DEPTH];
  u64 submitted, completed, frames, tx_frames, rx_errors;
  u64 rx_local, handoff, handoff_drops;
  u64 udp_rx, udp_errors;
  u64 borrowed, released, borrow_fallbacks;
  u64 cq_reads, progress_calls;
  u32 next_completion_flow, cq_next, cq_ready;
  u64 cq_iteration;
  uet_native_completion_t ready[UET_OFI_DEPTH];
  vlib_frame_t *tx_frame;
  bool tx_batching;
#ifdef UET_CONTEXT_RX_BORROW
  context_rx_release_batch_t *rx_release_batch;
#endif
#ifdef UET_NIC_TX_BUFFER_API_VERSION
  u64 tx_reserved, tx_direct, tx_cancelled;
  u64 tx_app_loan, tx_loan_busy;
#endif
#ifdef UET_NIC_TX_BATCH_MAX
  u64 tx_batches, tx_batched_packets;
  u32 tx_max_batch;
#endif
} context_worker_t;

struct uet_nic_rx_buffer;

static struct
{
  void *module, *support;
  __typeof__ (&uet_ep_progress_cqs) progress_cqs;
  void (*freeinfo) (struct fi_info *);
  int (*rx_borrow) (uet_ep_handle_t, const struct uet_nic_rx_buffer *);
#define DECLARE(symbol) __typeof__ (&symbol) symbol;
  UET_CONTEXT_OPERATIONS (DECLARE)
#undef DECLARE
  uet_handle_t instance;
  uet_domain_handle_t domain;
  uet_ep_handle_t parent;
  struct fi_info *info;
  struct uet_addr peer;
  context_worker_t *workers;
  context_flow_t *flows;
  context_flow_t *closing_flow;
  int close_result;
  u32 n_flows, n_owners, rx_flow_offset;
  mac_address_t peer_mac;
  u32 sw_if_index, output_node, frame_queue, wire_mtu, payload_mtu;
  bool active, udp, tx_graph_batch;
  uet_native_udp_crc_t udp_crc;
#if defined(UET_NIC_TX_BUFFER_API_VERSION) && UET_NIC_TX_BUFFER_API_VERSION >= 2
  __typeof__ (&uet_tsendv) uet_tsendv;
  vlib_buffer_t *(*find_tx_loan) (vlib_main_t *, const void *, size_t);
#endif
} cm;

static int
context_next_hop (struct uet_nic *nic, const struct uet_fa *fa, bool ip6, u8 *mac)
{
  (void) nic;
  if (ip6 || fa->v4 != cm.peer.fa.v4)
    return -EHOSTUNREACH;
  clib_memcpy_fast (mac, cm.peer_mac.bytes, sizeof (cm.peer_mac.bytes));
  return 0;
}

static_always_inline int
context_tx_prepare_frame (vlib_buffer_t *b, size_t len)
{
  b->current_length = len;
  if (cm.udp)
    {
      const u32 l2 = sizeof (ethernet_header_t);
      u8 *packet = vlib_buffer_get_current (b);
      u8 *ip4 = packet + l2;
      u32 ip_len = len - l2;
      /* Preserve the Ethernet header before conversion overwrites its tail. */
      memmove (packet - 4, packet, l2);
      if (!uet_native_udp_convert (&cm.udp_crc, &ip4, &ip_len, 4, cm.wire_mtu, 1))
	return -EINVAL;
      b->current_data -= 4;
      b->current_length = l2 + ip_len;
    }
  vnet_buffer (b)->sw_if_index[VLIB_TX] = cm.sw_if_index;
  return 0;
}

static_always_inline void
context_tx_flush (vlib_main_t *vm, context_worker_t *w)
{
  if (w->tx_frame)
    {
      vlib_put_frame_to_node (vm, cm.output_node, w->tx_frame);
      w->tx_frame = NULL;
    }
}

__clib_export void
uet_context_tx_batch (vlib_main_t *vm, bool begin)
{
  if (!cm.tx_graph_batch || !cm.active)
    return;
  context_worker_t *w = &cm.workers[vm->thread_index];
  w->tx_batching = begin;
  if (!begin)
    context_tx_flush (vm, w);
}

static_always_inline void
context_tx_output (vlib_main_t *vm, const u32 *indices, size_t count)
{
  context_worker_t *w = &cm.workers[vm->thread_index];
  w->tx_frames += count;
  if (!w->tx_batching)
    {
      vlib_frame_t *frame = vlib_get_frame_to_node (vm, cm.output_node);
      clib_memcpy_fast (vlib_frame_vector_args (frame), indices, count * sizeof (*indices));
      frame->n_vectors = count;
      vlib_put_frame_to_node (vm, cm.output_node, frame);
      return;
    }
  /* Send all work found in this graph dispatch, including ACKs. */
  while (count)
    {
      vlib_frame_t *frame = w->tx_frame;
      if (!frame)
	{
	  w->tx_frame = frame = vlib_get_frame_to_node (vm, cm.output_node);
	  frame->n_vectors = 0;
	}
      u32 *to = vlib_frame_vector_args (frame);
      u32 n = clib_min (count, VLIB_FRAME_SIZE - frame->n_vectors);
      clib_memcpy_fast (to + frame->n_vectors, indices, n * sizeof (*indices));
      frame->n_vectors += n;
      if (frame->n_vectors == VLIB_FRAME_SIZE)
	context_tx_flush (vm, w);
      indices += n;
      count -= n;
    }
}

static int
context_tx (struct uet_nic *nic, void *packet, void *ip, size_t len)
{
  (void) nic;
  (void) ip;
  vlib_main_t *vm = vlib_get_main ();
  if (len < sizeof (ethernet_header_t) + sizeof (ip4_header_t) ||
      len > vlib_buffer_get_default_data_size (vm))
    return -EMSGSIZE;
  u32 bi;
  if (!vlib_buffer_alloc (vm, &bi, 1))
    return -EAGAIN;
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  clib_memcpy_fast (b->data, packet, len);
  int rc = context_tx_prepare_frame (b, len);
  if (rc)
    vlib_buffer_free_one (vm, bi);
  else
    context_tx_output (vm, &bi, 1);
  return rc;
}

#ifdef UET_NIC_TX_BUFFER_API_VERSION
#if UET_NIC_TX_BUFFER_API_VERSION >= 2
static int
context_tx_acquire_payload (struct uet_nic *nic, const void *payload, size_t header, size_t length,
			    size_t capacity, struct uet_nic_tx_buffer *buffer)
{
  (void) nic;
  vlib_main_t *vm = vlib_get_main ();
  vlib_buffer_t *b = cm.find_tx_loan (vm, payload, length);
  if (!b || header >= UET_OFI_TX_LOAN_HEADROOM)
    return -ENOTSUP;
  context_worker_t *worker = &cm.workers[vm->thread_index];
  if (clib_atomic_load_acq_n (&b->ref_count) != 1)
    {
      worker->tx_loan_busy++;
      return -ENOTSUP;
    }
  size_t offset = UET_OFI_TX_LOAN_HEADROOM - header;
  size_t available = vlib_get_buffer_pool (vm, b->buffer_pool_index)->data_size - offset;
  if (capacity > available)
    return -ENOTSUP;
  /* The graph takes this reference. The bridge retains the payload for PDS. */
  clib_atomic_add_fetch (&b->ref_count, 1);
  *buffer = (struct uet_nic_tx_buffer) { .data = b->data + offset,
					 .capacity = available,
					 .token = vlib_get_buffer_index (vm, b) };
  worker->tx_reserved++;
  return 0;
}
#endif

static int
context_tx_acquire (struct uet_nic *nic, size_t min_capacity, struct uet_nic_tx_buffer *buffer)
{
  (void) nic;
  vlib_main_t *vm = vlib_get_main ();
  if (!vm->thread_index || vm->thread_index > cm.n_owners)
    return -EPERM;
  size_t capacity = vlib_buffer_get_default_data_size (vm);
  if (min_capacity > capacity)
    return -EMSGSIZE;
  u32 bi;
  if (!vlib_buffer_alloc (vm, &bi, 1))
    return -EAGAIN;
  *buffer = (struct uet_nic_tx_buffer) { .data = vlib_get_buffer (vm, bi)->data,
					 .capacity = capacity,
					 .token = bi };
  cm.workers[vm->thread_index].tx_reserved++;
  return 0;
}

static_always_inline int
context_tx_prepare_buffer (vlib_main_t *vm, struct uet_nic_tx_buffer *buffer, size_t ip_offset,
			   size_t len)
{
  if (ip_offset != sizeof (ethernet_header_t) || len < ip_offset + sizeof (ip4_header_t) ||
      len > buffer->capacity)
    return -EINVAL;
  u32 bi = buffer->token;
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  b->current_data = buffer->data - b->data;
  int rc = context_tx_prepare_frame (b, len);
  if (!rc)
    {
      context_worker_t *worker = &cm.workers[vm->thread_index];
      worker->tx_direct++;
      worker->tx_app_loan += buffer->data != b->data;
    }
  return rc;
}

static int
context_tx_submit (struct uet_nic *nic, struct uet_nic_tx_buffer *buffer, size_t ip_offset,
		   size_t len)
{
  (void) nic;
  vlib_main_t *vm = vlib_get_main ();
  int rc = context_tx_prepare_buffer (vm, buffer, ip_offset, len);
  if (!rc)
    context_tx_output (vm, &buffer->token, 1);
  return rc;
}

#ifdef UET_NIC_TX_BATCH_MAX
_Static_assert (UET_NIC_TX_BATCH_MAX <= VLIB_FRAME_SIZE, "UET TX batch must fit in a VPP frame");

static int
context_tx_prepare (struct uet_nic *nic, struct uet_nic_tx_buffer *buffer, size_t ip_offset,
		    size_t len)
{
  (void) nic;
  return context_tx_prepare_buffer (vlib_get_main (), buffer, ip_offset, len);
}

static void
context_tx_submit_batch (struct uet_nic *nic, const u32 *tokens, size_t count)
{
  (void) nic;
  vlib_main_t *vm = vlib_get_main ();
  context_worker_t *w = &cm.workers[vm->thread_index];
  context_tx_output (vm, tokens, count);
  w->tx_batches++;
  w->tx_batched_packets += count;
  w->tx_max_batch = clib_max (w->tx_max_batch, (u32) count);
}
#endif

static void
context_tx_cancel (struct uet_nic *nic, struct uet_nic_tx_buffer *buffer)
{
  (void) nic;
  vlib_main_t *vm = vlib_get_main ();
  vlib_buffer_free_one (vm, buffer->token);
  cm.workers[vm->thread_index].tx_cancelled++;
}
#endif

static_always_inline void *
context_ethernet_frame (vlib_buffer_t *b, size_t *len)
{
  const i16 offset = vnet_buffer (b)->l2_hdr_offset;
  if (!(b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID) || (b->flags & VLIB_BUFFER_NEXT_PRESENT) ||
      b->current_data - offset != sizeof (ethernet_header_t))
    return NULL;
  *len = b->current_length + sizeof (ethernet_header_t);
  return b->data + offset;
}

static_always_inline bool
context_is_udp (vlib_buffer_t *b, const ip4_header_t *ip)
{
  const u8 *udp = (const u8 *) (ip + 1);
  return cm.udp && ip->protocol == IP_PROTOCOL_UDP && ip->ip_version_and_header_length == 0x45 &&
	 b->current_length >= sizeof (*ip) + 8 && uet_udp_get16 (udp + 2) == UET_NATIVE_UDP_PORT;
}

static_always_inline bool
context_udp_rx (vlib_buffer_t *b)
{
  size_t len;
  const u32 l2_len = sizeof (ethernet_header_t);
  void *eth = context_ethernet_frame (b, &len);
  if (!eth || b->ref_count != 1)
    return false;
  u8 *ip = vlib_buffer_get_current (b);
  u32 ip_len = uet_udp_get16 (ip + 2);
  if (ip_len > len - l2_len ||
      !uet_native_udp_convert (&cm.udp_crc, &ip, &ip_len, 0, cm.wire_mtu, 0))
    return false;
  memmove (ip - l2_len, eth, l2_len);
  b->current_data = ip - b->data;
  b->current_length = ip_len;
  vnet_buffer (b)->l2_hdr_offset = b->current_data - l2_len;
  vnet_buffer (b)->l3_hdr_offset = b->current_data;
  return true;
}

#ifdef UET_CONTEXT_RX_BORROW
enum
{
  CONTEXT_RX_LOAN_LIMIT = 128
};

static_always_inline context_worker_t *
context_rx_release_begin (vlib_main_t *vm, context_rx_release_batch_t *batch)
{
  if (!cm.active || !cm.rx_borrow)
    return NULL;
  context_worker_t *worker = &cm.workers[vm->thread_index];
  batch->count = 0;
  worker->rx_release_batch = batch;
  return worker;
}

static_always_inline void
context_rx_release_end (vlib_main_t *vm, context_worker_t *worker)
{
  if (worker)
    {
      context_rx_release_batch_t *batch = worker->rx_release_batch;
      worker->rx_release_batch = NULL;
      if (batch->count)
	vlib_buffer_free (vm, batch->buffers, batch->count);
    }
}

static void
context_release_rx (void *opaque, uint64_t buffer_index, uint32_t token)
{
  (void) token;
  context_worker_t *worker = opaque;
  worker->released++;
  /* Release callbacks run on the loan's owner, including during close. */
  ASSERT (worker == &cm.workers[vlib_get_thread_index ()]);
  context_rx_release_batch_t *batch = worker->rx_release_batch;
  if (!batch)
    {
      vlib_buffer_free_one (vlib_get_main (), buffer_index);
      return;
    }
  batch->buffers[batch->count++] = buffer_index;
  if (batch->count == ARRAY_LEN (batch->buffers))
    {
      vlib_buffer_free (vlib_get_main (), batch->buffers, batch->count);
      batch->count = 0;
    }
}
#endif

static_always_inline void
context_receive_frame (vlib_main_t *vm, context_worker_t *worker, context_flow_t *flow,
		       vlib_buffer_t *b, u32 bi, void *eth, size_t len)
{
  worker->frames++;
#ifdef UET_CONTEXT_RX_BORROW
  if (cm.rx_borrow)
    {
      /* Bound how many VPP buffers PDS can retain for reordering or replay. */
      if (b->ref_count == 1 && worker->borrowed - worker->released < CONTEXT_RX_LOAN_LIMIT)
	{
	  struct uet_nic_rx_buffer loan = {
	    .data = eth,
	    .length = len,
	    .release = { .fn = context_release_rx, .context = worker, .id = bi },
	  };
	  worker->borrowed++;
	  int rc = cm.rx_borrow (flow->ep, &loan);
	  worker->rx_errors += rc && rc != -EEXIST;
	  return;
	}
      worker->borrow_fallbacks++;
    }
#endif
  int rc = cm.uet_ep_context_rx (flow->ep, eth, len);
  worker->rx_errors += rc && rc != -EEXIST;
  vlib_buffer_free_one (vm, bi);
}

static void
context_receive (vlib_main_t *vm, u32 bi)
{
  if (!cm.active)
    {
      vlib_buffer_free_one (vm, bi);
      return;
    }
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  context_worker_t *worker = &cm.workers[vm->thread_index];
  context_flow_t *flow = &cm.flows[b->opaque2[0]];
  size_t len;
  void *eth = context_ethernet_frame (b, &len);
  if (!eth || flow->owner != vm->thread_index)
    {
      worker->frames++;
      worker->rx_errors++;
      vlib_buffer_free_one (vm, bi);
      return;
    }
  context_receive_frame (vm, worker, flow, b, bi, eth, len);
}

VLIB_NODE_FN (context_rx_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  (void) node;
  u32 *from = vlib_frame_vector_args (frame);
#ifdef UET_CONTEXT_RX_BORROW
  context_rx_release_batch_t batch;
  context_worker_t *worker = context_rx_release_begin (vm, &batch);
#endif
  uet_context_tx_batch (vm, true);
  for (u32 i = 0; i < frame->n_vectors; i++)
    context_receive (vm, from[i]);
#ifdef UET_CONTEXT_RX_BORROW
  context_rx_release_end (vm, worker);
#endif
  uet_context_tx_batch (vm, false);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (context_rx_node) = { .name = "uet-context-rx",
					 .type = VLIB_NODE_TYPE_INTERNAL,
					 .vector_size = sizeof (u32) };

VLIB_NODE_FN (context_classify_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 handoff[VLIB_FRAME_SIZE], pass[VLIB_FRAME_SIZE];
  u16 thread_indices[VLIB_FRAME_SIZE], nexts[VLIB_FRAME_SIZE];
  u32 n_handoff = 0, n_pass = 0, n_local = 0;
#ifdef UET_CONTEXT_RX_BORROW
  context_rx_release_batch_t batch;
  context_worker_t *worker = context_rx_release_begin (vm, &batch);
#endif
  uet_context_tx_batch (vm, true);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      const ip4_header_t *ip = vlib_buffer_get_current (b);
      bool ipv4 = cm.active && b->current_length >= sizeof (*ip);
      bool udp = ipv4 && context_is_udp (b, ip);
      if (udp)
	{
	  context_worker_t *w = &cm.workers[vm->thread_index];
	  if (!context_udp_rx (b))
	    {
	      w->udp_errors++;
	      vlib_buffer_free_one (vm, from[i]);
	      continue;
	    }
	  w->udp_rx++;
	}
      if (udp || (ipv4 && ip->protocol == UET_IPPROTO))
	{
	  size_t len;
	  void *eth = context_ethernet_frame (b, &len);
	  uet_ep_handle_t context = NULL;
	  if (eth && !cm.uet_ep_context_route (cm.parent, eth, len, &context) && context)
	    {
	      u32 f = ((const struct uet_ep *) context)->context_slot;
	      if (f < cm.n_flows && cm.flows[f].ep == context)
		{
		  context_flow_t *flow = &cm.flows[f];
		  if (flow->owner == vm->thread_index)
		    {
		      context_receive_frame (vm, &cm.workers[vm->thread_index], flow, b, from[i],
					     eth, len);
		      n_local++;
		    }
		  else
		    {
		      b->opaque2[0] = f;
		      handoff[n_handoff] = from[i];
		      thread_indices[n_handoff++] = flow->owner;
		    }
		  continue;
		}
	    }
	  vlib_buffer_free_one (vm, from[i]);
	}
      else
	{
	  u32 next;
	  vnet_feature_next (&next, b);
	  pass[n_pass] = from[i];
	  nexts[n_pass++] = next;
	}
    }
#ifdef UET_CONTEXT_RX_BORROW
  context_rx_release_end (vm, worker);
#endif
  uet_context_tx_batch (vm, false);
  if (n_pass)
    vlib_buffer_enqueue_to_next (vm, node, pass, nexts, n_pass);
  if (n_local || n_handoff)
    {
      context_worker_t *w = &cm.workers[vm->thread_index];
      w->rx_local += n_local;
      if (n_handoff)
	{
	  u32 sent = vlib_buffer_enqueue_to_thread (vm, node, cm.frame_queue, handoff,
						    thread_indices, n_handoff);
	  w->handoff += sent;
	  w->handoff_drops += n_handoff - sent;
	}
    }
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (context_classify_node) = { .name = "uet-context-classify",
					       .type = VLIB_NODE_TYPE_INTERNAL,
					       .vector_size = sizeof (u32) };
VNET_FEATURE_INIT (context_classify, static) = { .arc_name = "ip4-unicast",
						 .node_name = "uet-context-classify",
						 .runs_before = VNET_FEATURES ("ip4-lookup") };

static int
context_submit (const uet_native_request_t *r, u32 count)
{
  u32 ti = vlib_get_thread_index ();
  if (!cm.active || ti == 0 || r->session != ti || !r->cookie || r->cookie > UET_OFI_DEPTH)
    return -EINVAL;
  u64 index = (r->tag >> 20) - 1;
  if (cm.rx_flow_offset)
    {
      if (index >= cm.rx_flow_offset)
	return -EINVAL;
      if (r->opcode == UET_NATIVE_RECEIVE)
	index += cm.rx_flow_offset;
    }
  if (index >= cm.n_flows || cm.flows[index].owner != ti)
    return -EINVAL;
  context_flow_t *flow = &cm.flows[index];
  context_worker_t *w = &cm.workers[ti];
  void *cookie = (void *) (uintptr_t) r->cookie;
  int rc;
  if (count)
    {
#if defined(UET_NIC_TX_BUFFER_API_VERSION) && UET_NIC_TX_BUFFER_API_VERSION >= 2
      if (!cm.find_tx_loan || r->opcode != UET_NATIVE_SEND)
	return -ENOTSUP;
      rc = cm.uet_tsendv (flow->ep, 1, r->buffer, count, NULL, flow->peer, r->tag, cookie);
#else
      return -ENOTSUP;
#endif
    }
  else if (r->opcode == UET_NATIVE_SEND)
    rc = cm.uet_tsend (flow->ep, 1, r->buffer, r->length, NULL, flow->peer, r->tag, cookie);
  else
    rc = cm.uet_trecv (flow->ep, 1, r->buffer, r->length, NULL, NULL, r->tag, 0, cookie);
  if (!rc)
    {
      w->lengths[r->cookie - 1] = r->length;
      w->submitted++;
      flow->submitted++;
      if (r->opcode == UET_NATIVE_SEND)
	flow->tx_pending++;
      else
	flow->rx_pending++;
    }
  return rc;
}

__clib_export int
uet_context_submit (const uet_native_request_t *r)
{
  return context_submit (r, 0);
}

__clib_export u32
uet_context_payload_mtu (void)
{
  return cm.active ? cm.payload_mtu : 0;
}

#if defined(UET_NIC_TX_BUFFER_API_VERSION) && UET_NIC_TX_BUFFER_API_VERSION >= 2
__clib_export int
uet_context_submitv (const uet_native_request_t *r, u32 count)
{
  return context_submit (r, count);
}
#endif

static int
context_read_completion (context_worker_t *w, context_flow_t *flow, uet_native_completion_t *result)
{
  struct fi_cq_tagged_entry cq;
  /* Both CQs drive the same endpoint. A unidirectional context only needs
   * the CQ where an operation can complete. */
  bool single_cq = (flow->tx_pending != 0) != (flow->rx_pending != 0);
  uet_cq_handle_t handle = single_cq && flow->rx_pending ? flow->rx : flow->tx;
  w->cq_reads++;
  int rc = cm.uet_cq_read (handle, &cq, 1);
  if (!single_cq && (rc == 0 || rc == -FI_EAGAIN))
    {
      handle = flow->rx;
      w->cq_reads++;
      rc = cm.uet_cq_read (handle, &cq, 1);
    }
  if (rc == -FI_EAVAIL)
    {
      struct fi_cq_err_entry err = { 0 };
      if (cm.uet_cq_readerr (handle, &err) != 1)
	return 0;
      *result = (uet_native_completion_t) { .cookie = pointer_to_uword (err.op_context),
					    .status = -err.err };
    }
  else if (rc == 1)
    {
      u64 cookie = pointer_to_uword (cq.op_context);
      if (!cookie || cookie > UET_OFI_DEPTH)
	return 0;
      *result = (uet_native_completion_t) { .cookie = cookie,
					    .length = handle == flow->tx ? w->lengths[cookie - 1] :
									   cq.len };
    }
  else
    return 0;
  u32 *pending = handle == flow->tx ? &flow->tx_pending : &flow->rx_pending;
  if (*pending)
    (*pending)--;
  w->completed++;
  flow->completed++;
  return 1;
}

static void
context_batch_complete (context_worker_t *w, context_flow_t *flow, bool transmit,
			const struct fi_cq_tagged_entry *entries, ssize_t count)
{
  u32 before = w->cq_ready;
  if (count == -FI_EAVAIL)
    {
      struct fi_cq_err_entry err = { 0 };
      uet_cq_handle_t handle = transmit ? flow->tx : flow->rx;
      if (cm.uet_cq_readerr (handle, &err) == 1)
	w->ready[w->cq_ready++] = (uet_native_completion_t) {
	  .cookie = pointer_to_uword (err.op_context),
	  .status = -err.err,
	};
    }
  else
    for (ssize_t i = 0; i < count; i++)
      {
	u64 cookie = pointer_to_uword (entries[i].op_context);
	if (!cookie || cookie > UET_OFI_DEPTH)
	  continue;
	w->ready[w->cq_ready++] = (uet_native_completion_t) {
	  .cookie = cookie,
	  .length = transmit ? w->lengths[cookie - 1] : entries[i].len,
	};
      }
  u32 completed = w->cq_ready - before;
  u32 *pending = transmit ? &flow->tx_pending : &flow->rx_pending;
  *pending -= clib_min (*pending, completed);
  w->completed += completed;
  flow->completed += completed;
}

static void
context_poll_worker_cqs (context_worker_t *w, u32 worker)
{
  struct fi_cq_tagged_entry tx_entries[UET_OFI_DEPTH], rx_entries[UET_OFI_DEPTH];
  u32 first = w->next_completion_flow, index = first;
  w->cq_next = w->cq_ready = 0;

  do
    {
      context_flow_t *flow = &cm.flows[index];
      u32 room = UET_OFI_DEPTH - w->cq_ready;
      u32 ntx = clib_min (room, flow->tx_pending);
      u32 nrx = clib_min (room - ntx, flow->rx_pending);
      struct uet_cq_batch tx = { .entries = tx_entries, .capacity = ntx };
      struct uet_cq_batch rx = { .entries = rx_entries, .capacity = nrx };
      int rc = cm.progress_cqs (flow->ep, ntx ? &tx : NULL, nrx ? &rx : NULL);
      w->progress_calls++;
      if (!rc)
	{
	  w->cq_reads += (ntx != 0) + (nrx != 0);
	  context_batch_complete (w, flow, true, tx_entries, tx.count);
	  context_batch_complete (w, flow, false, rx_entries, rx.count);
	}
      index += cm.n_owners;
      if (index >= cm.n_flows)
	index = worker - 1;
    }
  while (index != first);

  u32 next = first + cm.n_owners;
  w->next_completion_flow = next < cm.n_flows ? next : worker - 1;
}

__clib_export int
uet_context_poll (uet_native_completion_t *result)
{
  if (!cm.active)
    return 0;
  u32 worker = vlib_get_thread_index ();
  if (!worker || worker > cm.n_owners)
    return 0;

  context_worker_t *w = &cm.workers[worker];
  if (cm.progress_cqs)
    {
      u64 iteration = vlib_get_main ()->main_loop_count;
      if (w->cq_next == w->cq_ready && w->cq_iteration != iteration)
	{
	  w->cq_iteration = iteration;
	  context_poll_worker_cqs (w, worker);
	}
      if (w->cq_next == w->cq_ready)
	return 0;
      *result = w->ready[w->cq_next++];
      return 1;
    }
  u32 first = w->next_completion_flow;
  u32 i = first;
  do
    {
      u32 next = i + cm.n_owners;
      if (next >= cm.n_flows)
	next = worker - 1;
      if (context_read_completion (w, &cm.flows[i], result))
	{
	  w->next_completion_flow = next;
	  return 1;
	}
      i = next;
    }
  while (i != first);
  return 0;
}

static int
context_close_flow (context_flow_t *flow)
{
  int rc;
  if (flow->peer)
    {
      if ((rc = cm.uet_av_remove (flow->peer)))
	return rc;
      flow->peer = NULL;
    }
  if (flow->ep)
    {
      if ((rc = cm.uet_ep_close (flow->ep)))
	return rc;
      flow->ep = NULL;
    }
  return 0;
}

VLIB_NODE_FN (context_close_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  (void) node;
  (void) frame;
  if (cm.closing_flow && cm.closing_flow->owner == vm->thread_index)
    {
      cm.close_result = context_close_flow (cm.closing_flow);
      cm.closing_flow = NULL;
    }
  return 0;
}

VLIB_REGISTER_NODE (context_close_node) = {
  .name = "uet-context-close",
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static int
context_close (vlib_main_t *vm)
{
  int rc;
  if (cm.active)
    {
      for (u32 i = 1; i <= cm.n_owners; i++)
	if (cm.workers[i].cq_next != cm.workers[i].cq_ready)
	  return -EBUSY;
      for (u32 i = 0; i < cm.n_flows; i++)
	if (cm.flows[i].submitted != cm.flows[i].completed)
	  return -EBUSY;
      vnet_feature_enable_disable ("ip4-unicast", "uet-context-classify", cm.sw_if_index, 0, NULL,
				   0);
      cm.active = false;
    }
  for (u32 i = 0; i < vec_len (cm.flows); i++)
    {
      context_flow_t *flow = &cm.flows[i];
      if (cm.rx_borrow && flow->ep)
	{
	  /* Keep release callbacks on the origin worker. Close serially
	   * because context destruction also updates the shared endpoint. */
	  cm.closing_flow = flow;
	  vlib_node_set_interrupt_pending (vlib_get_main_by_index (flow->owner),
					   context_close_node.index);
	  vlib_worker_thread_barrier_release (vm);
	  vlib_worker_wait_one_loop ();
	  vlib_worker_thread_barrier_sync (vm);
	  if (cm.closing_flow)
	    {
	      cm.closing_flow = NULL;
	      return -EAGAIN;
	    }
	  if ((rc = cm.close_result))
	    return rc;
	}
      else if ((rc = context_close_flow (flow)))
	return rc;
    }
  if (cm.parent && (rc = cm.uet_ep_close (cm.parent)))
    return rc;
  cm.parent = NULL;
  if (cm.domain && (rc = cm.uet_domain_close (cm.domain)))
    return rc;
  cm.domain = NULL;
  if (cm.info)
    cm.freeinfo (cm.info);
  cm.info = NULL;
  if (cm.instance && (rc = cm.uet_finalize (cm.instance)))
    return rc;
  cm.instance = NULL;
  if (cm.rx_borrow)
    for (u32 i = 1; i <= cm.n_owners; i++)
      {
	const context_worker_t *w = &cm.workers[i];
	if (w->borrowed != w->released)
	  return -EBUSY;
	vlib_cli_output (vm, "worker %u RX-borrowed %llu RX-released %llu RX-copy-fallbacks %llu",
			 i, w->borrowed, w->released, w->borrow_fallbacks);
      }
  vec_free (cm.workers);
  vec_free (cm.flows);
  cm.n_flows = cm.n_owners = 0;
  cm.tx_graph_batch = false;
  return 0;
}

static clib_error_t *
context_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  (void) cmd;
  if (unformat (input, "stats"))
    {
      vlib_cli_output (vm, "wire-mtu %u payload-mtu %u", cm.wire_mtu, cm.payload_mtu);
      for (u32 i = 1; i <= cm.n_owners; i++)
	{
	  context_worker_t *w = &cm.workers[i];
	  vlib_cli_output (vm,
			   "worker %u submitted %llu completed %llu RX %llu TX %llu RX-errors %llu "
			   "local %llu handoff %llu handoff-drops %llu",
			   i, w->submitted, w->completed, w->frames, w->tx_frames, w->rx_errors,
			   w->rx_local, w->handoff, w->handoff_drops);
	  vlib_cli_output (vm, "worker %u CQ-reads %llu", i, w->cq_reads);
	  vlib_cli_output (vm, "worker %u progress-calls %llu", i,
			   cm.progress_cqs ? w->progress_calls : w->cq_reads);
	  if (cm.udp)
	    vlib_cli_output (vm, "worker %u UDP-decap %llu UDP-errors %llu", i, w->udp_rx,
			     w->udp_errors);
#ifdef UET_NIC_TX_BUFFER_API_VERSION
	  vlib_cli_output (vm, "worker %u TX-reserved %llu TX-direct %llu TX-cancelled %llu", i,
			   w->tx_reserved, w->tx_direct, w->tx_cancelled);
	  vlib_cli_output (vm, "worker %u TX-app-loan %llu TX-loan-busy %llu", i, w->tx_app_loan,
			   w->tx_loan_busy);
#endif
#ifdef UET_NIC_TX_BATCH_MAX
	  vlib_cli_output (vm, "worker %u TX-batches %llu TX-batched-packets %llu TX-max-batch %u",
			   i, w->tx_batches, w->tx_batched_packets, w->tx_max_batch);
#endif
	}
      for (u32 i = 0; i < cm.n_flows; i++)
	{
	  const context_flow_t *f = &cm.flows[i];
	  vlib_cli_output (
	    vm, "flow %u owner %u submitted %llu completed %llu pending-tx %u pending-rx %u", i + 1,
	    f->owner, f->submitted, f->completed, f->tx_pending, f->rx_pending);
	}
      return NULL;
    }
  if (unformat (input, "close"))
    {
      int rc = context_close (vm);
      if (rc)
	return clib_error_return (0, "context close failed: %d", rc);
      vlib_cli_output (vm, "contexts closed");
      return NULL;
    }
  const u32 workers = vlib_num_workers ();
  u32 pid, ri, id, peer_pid, peer_ri, peer_id, flows, owners = workers, rx_flow_offset = 0;
  ip4_address_t peer_ip;
  u8 *path = NULL, *support = NULL;
  vnet_main_t *vnm = vnet_get_main ();
  if (cm.module || !workers ||
      !unformat (input,
		 "open interface %U pid %u ri %u initiator %u peer %U pid %u ri %u initiator %u "
		 "mac %U flows %u library %s support %s",
		 unformat_vnet_sw_interface, vnm, &cm.sw_if_index, &pid, &ri, &id,
		 unformat_ip4_address, &peer_ip, &peer_pid, &peer_ri, &peer_id,
		 unformat_mac_address, &cm.peer_mac, &flows, &path, &support) ||
      flows > CONTEXT_MAX_FLOWS)
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (
	0, "expected first context open with interface, endpoint, peer and library");
    }
  unformat (input, "owners %u", &owners);
  if (!owners || owners > workers || flows < owners || flows % owners)
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (0, "expected the same number of contexts on each active owner");
    }
  if (unformat (input, "rx-flow-offset %u", &rx_flow_offset) &&
      (!rx_flow_offset || rx_flow_offset != flows / 2 || flows % 2 || rx_flow_offset % owners))
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (0, "expected equal TX and RX context groups on each active owner");
    }
  bool rx_borrow = unformat (input, "rx-borrow");
  bool tx_direct = unformat (input, "tx-direct");
  bool tx_batch = unformat (input, "tx-batch");
  bool tx_graph_batch = unformat (input, "tx-graph-batch");
  if (tx_batch && !tx_direct)
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (0, "TX batching requires tx-direct");
    }
#ifndef UET_NIC_TX_BATCH_MAX
  if (tx_batch)
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (0, "context adapter was built without the TX batch API");
    }
#endif
  u32 payload_mtu = 0;
  cm.wire_mtu = vnet_sw_interface_get_mtu (vnm, cm.sw_if_index, VNET_MTU_IP4);
  if (unformat (input, "payload-mtu %u", &payload_mtu) &&
      (!uet_ofi_payload_mtu_valid (payload_mtu) ||
       payload_mtu + UET_OFI_TX_LOAN_HEADROOM > cm.wire_mtu ||
       payload_mtu + UET_OFI_TX_LOAN_HEADROOM + sizeof (u32) >
	 vlib_buffer_get_default_data_size (vm)))
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (0, "payload MTU must fit the IPv4 path and a VLIB buffer");
    }
#ifndef UET_CONTEXT_RX_BORROW
  if (rx_borrow)
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (0, "context adapter was built without the RX borrow API");
    }
#endif
#ifndef UET_NIC_TX_BUFFER_API_VERSION
  if (tx_direct)
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (0, "context adapter was built without the TX buffer API");
    }
#endif
  u32 entropy[CONTEXT_MAX_FLOWS] = { 0 };
  cm.udp = unformat (input, "udp");
  if (cm.udp)
    for (u32 i = 0; i < flows; i++)
      {
	if (!unformat (input, "%u", &entropy[i]) || !entropy[i] || entropy[i] > 65535)
	  {
	    vec_free (path);
	    vec_free (support);
	    return clib_error_return (0, "expected one UDP source port per context");
	  }
	for (u32 j = 0; j < i; j++)
	  if (entropy[j] == entropy[i])
	    {
	      vec_free (path);
	      vec_free (support);
	      return clib_error_return (0, "UDP source ports must be distinct");
	    }
      }
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vec_free (path);
      vec_free (support);
      return clib_error_return (0, "unexpected context options");
    }
  if (cm.udp)
    uet_native_udp_crc_init (&cm.udp_crc);
  cm.support = dlopen ((char *) support, RTLD_NOW | RTLD_GLOBAL);
  vec_free (support);
  if (!cm.support)
    {
      vec_free (path);
      return clib_error_return (0, "context support load: %s", dlerror ());
    }
  cm.module = dlopen ((char *) path, RTLD_NOW | RTLD_LOCAL);
  vec_free (path);
  if (!cm.module)
    return clib_error_return (0, "context library load: %s", dlerror ());
#ifdef UET_NIC_TX_BUFFER_API_VERSION
  if (tx_direct)
    {
      unsigned int (*abi_version) (void) = dlsym (cm.module, "uet_nic_tx_buffer_api_version");
      if (!abi_version || abi_version () != UET_NIC_TX_BUFFER_API_VERSION)
	{
	  dlclose (cm.module);
	  dlclose (cm.support);
	  cm.module = cm.support = NULL;
	  return clib_error_return (0, "context library has an incompatible TX buffer ABI");
	}
    }
#endif
#define RESOLVE(symbol)                                                                            \
  cm.symbol = dlsym (cm.module, #symbol);                                                          \
  if (!cm.symbol)                                                                                  \
    return clib_error_return (0, "context library is missing %s", #symbol);
  UET_CONTEXT_OPERATIONS (RESOLVE)
#undef RESOLVE
  cm.progress_cqs = dlsym (cm.module, "uet_ep_progress_cqs");
  if (rx_borrow)
    {
      cm.rx_borrow = dlsym (cm.module, "uet_ep_context_rx_borrow");
      if (!cm.rx_borrow)
	{
	  dlclose (cm.module);
	  dlclose (cm.support);
	  cm.module = cm.support = NULL;
	  return clib_error_return (0, "context library is missing uet_ep_context_rx_borrow");
	}
    }
  cm.freeinfo = dlsym (RTLD_DEFAULT, "fi_freeinfo");
  if (!cm.freeinfo)
    return clib_error_return (0, "libfabric support is unavailable");
  setenv ("UET_NIC_SHIM", "rawsock", 1);
  setenv ("UET_IFNAME", "uet-init", 1);
  cm.peer =
    (struct uet_addr) { .ver = UET_ADDR_VERSION,
			.flags = UET_ADDR_FEP_CAP_V | UET_ADDR_FA_V | UET_ADDR_PID_ON_FEP_V |
				 UET_ADDR_INDEX_V | UET_ADDR_INITIATOR_V,
			.fep_cap = UET_FEP_CAP_AI_FULL,
			.fa.v4 = clib_net_to_host_u32 (peer_ip.as_u32),
			.pid_on_fep = peer_pid,
			.start_index = peer_ri,
			.num_indices = 1,
			.initiator_id = peer_id };
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, cm.sw_if_index);
  cm.output_node = hw->output_node_index;
  const char *step = NULL;
  int rc;
#define CHECK(call)                                                                                \
  do                                                                                               \
    {                                                                                              \
      step = #call;                                                                                \
      rc = (call);                                                                                 \
      if (rc)                                                                                      \
	goto failed;                                                                               \
    }                                                                                              \
  while (0)
  CHECK (cm.uet_initialize (&cm.instance));
  struct uet_instance *instance = cm.instance;
  if (payload_mtu)
    instance->max_payload_len = payload_mtu;
  cm.payload_mtu = instance->max_payload_len;
  instance->nic.nic_get_nh = context_next_hop;
  instance->nic.nic_tx_pkt = context_tx;
#ifdef UET_NIC_TX_BUFFER_API_VERSION
  if (tx_direct)
    {
      instance->nic.nic_tx_acquire = context_tx_acquire;
      instance->nic.nic_tx_submit = context_tx_submit;
      instance->nic.nic_tx_cancel = context_tx_cancel;
#if UET_NIC_TX_BUFFER_API_VERSION >= 2
      cm.uet_tsendv = dlsym (cm.module, "uet_tsendv");
      if (cm.uet_tsendv)
	cm.find_tx_loan =
	  vlib_get_plugin_symbol ("uet_native_ofi_channel_plugin.so", "uet_ofi_context_tx_loan");
      if (cm.find_tx_loan)
	instance->nic.nic_tx_acquire_payload = context_tx_acquire_payload;
#endif
#ifdef UET_NIC_TX_BATCH_MAX
      if (tx_batch)
	{
	  __typeof__ (&uet_pds_set_tx_batch_ops) set_ops =
	    dlsym (cm.module, "uet_pds_set_tx_batch_ops");
	  const struct uet_nic_tx_batch_ops ops = {
	    .prepare = context_tx_prepare,
	    .submit = context_tx_submit_batch,
	  };
	  CHECK (set_ops ? set_ops (instance, &ops) : -ENOTSUP);
	}
#endif
    }
#endif
  clib_memcpy_fast (instance->nic.mac_addr, hw->hw_address, sizeof (cm.peer_mac.bytes));
  CHECK (cm.uet_getinfo (cm.instance, NULL, NULL, &cm.info));
  CHECK (cm.info->src_addr && cm.info->src_addrlen == sizeof (struct uet_addr) ? 0 : -EINVAL);
  struct uet_addr *local = cm.info->src_addr;
  local->pid_on_fep = pid;
  local->start_index = ri;
  local->num_indices = 1;
  local->initiator_id = id;
  local->flags |= UET_ADDR_PID_ON_FEP_V | UET_ADDR_INDEX_V | UET_ADDR_INITIATOR_V;
  cm.info->tx_attr->size = cm.info->rx_attr->size = 64;
  cm.info->tx_attr->op_flags = cm.info->rx_attr->op_flags = FI_COMPLETION;
  cm.info->tx_attr->msg_order = FI_ORDER_SAS;
  CHECK (cm.uet_domain (cm.instance, NULL, cm.info, NULL, NULL, NULL, NULL, &cm.domain));
  CHECK (cm.uet_endpoint (cm.domain, cm.info, NULL, NULL, &cm.parent));
  vec_validate_aligned (cm.workers, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 i = 0; i < owners; i++)
    cm.workers[i + 1].next_completion_flow = i;
  struct fi_cq_attr attr = { .size = 64, .format = FI_CQ_FORMAT_TAGGED };
  cm.n_flows = flows;
  cm.n_owners = owners;
  cm.rx_flow_offset = rx_flow_offset;
  vec_validate_aligned (cm.flows, flows - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 i = 0; i < flows; i++)
    {
      context_flow_t *flow = &cm.flows[i];
      flow->owner = i % owners + 1;
      CHECK (cm.uet_ep_context_open (cm.parent, cm.peer.fa.v4, &flow->ep));
      if (cm.udp)
	((struct uet_ep *) flow->ep)->entropy = entropy[i];
      CHECK (cm.uet_ep_context_av_insert (flow->ep, &cm.peer, &flow->peer));
      CHECK (cm.uet_ep_bind_cq (flow->ep, &attr, NULL, FI_SEND, NULL, &flow->tx));
      CHECK (cm.uet_ep_bind_cq (flow->ep, &attr, NULL, FI_RECV, NULL, &flow->rx));
    }
  if (rx_flow_offset)
    {
      __typeof__ (&uet_ep_context_set_rx_start) set_rx_start =
	dlsym (cm.module, "uet_ep_context_set_rx_start");
      CHECK (set_rx_start ? set_rx_start (cm.parent, rx_flow_offset) : -ENOTSUP);
    }
  for (u32 i = 0; i < flows; i++)
    CHECK (cm.uet_ep_enable (cm.flows[i].ep));
  cm.frame_queue = vlib_handoff_alloc_queues (
    &(vlib_handoff_alloc_queues_args_t) { .node_index = context_rx_node.index });
  CHECK (vnet_feature_enable_disable ("ip4-unicast", "uet-context-classify", cm.sw_if_index, 1,
				      NULL, 0));
  cm.tx_graph_batch = tx_graph_batch;
  cm.active = true;
  vlib_cli_output (vm, "one UET endpoint open with %u contexts on %u workers", flows, owners);
  return NULL;
failed:
  context_close (vm);
  return clib_error_return (0, "%s failed: %d", step, rc);
#undef CHECK
}

VLIB_CLI_COMMAND (context_command, static) = {
  .path = "test uet native contexts",
  .short_help =
    "test uet native contexts open interface <if> pid <pid> ri <ri> initiator <id> peer <ip> pid "
    "<pid> ri <ri> initiator <id> mac <mac> flows <n> library <path> support <path> [owners <n>] "
    "[rx-flow-offset <n>] [rx-borrow] [tx-direct [tx-batch]] [tx-graph-batch] [payload-mtu "
    "<bytes>] [udp <source ports>] | stats | close",
  .function = context_cli,
};

VLIB_PLUGIN_REGISTER () = { .version = VPP_BUILD_VER,
			    .default_disabled = 1,
			    .description = "UET PDS context diagnostic adapter" };
