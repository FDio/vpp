/* SPDX-License-Identifier: Apache-2.0 */

#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "rtc_binding.h"

typedef enum
{
  UET_VPP_SLOT_FREE,
  UET_VPP_SLOT_RESERVED,
  UET_VPP_SLOT_INFLIGHT,
} uet_vpp_slot_state_t;

typedef struct
{
  uint32_t queue_depth;
  uet_vpp_svm_spsc_ring_t *tx_ring, *tx_completion_ring;
  uet_vpp_svm_tx_desc_t *tx_descs;
  uet_vpp_svm_tx_completion_t *tx_completion_entries;
  uint8_t *dma_slot_states;
  uint64_t *dma_slot_request_ids;
  uint64_t *rx_token_ids;
  uint8_t *rx_borrowed;
  uint64_t rx_borrows, rx_borrow_releases;
  uet_vpp_client_rx_t *rx;
  uint32_t dma_next_slot, dma_inflight, rx_inflight;
  uint32_t rx_head, rx_tail, rx_pending;
} uet_vpp_client_channel_t;

struct uet_vpp_client
{
  uet_vpp_client_channel_t channel;
  uint32_t tx_capacity;
  int ready;
};

/* Lifecycle changes are serialized by the native service. The worker owns
 * every packet operation. The main thread reads the pointer to guard unbind. */
static uet_rtc_binding_t rtc;
static _Atomic (uet_vpp_client_t *) receiver;
/* Bound at a worker barrier. The RTC worker owns payload submissions. */
static const uet_rtc_tx_loan_ops_t *tx_loan_ops;

int
uet_vpp_client_rtc_bind_tx_loan (const uet_rtc_tx_loan_ops_t *ops)
{
  if (ops && tx_loan_ops)
    return -EBUSY;
  tx_loan_ops = ops;
  return 0;
}

int
uet_vpp_client_rtc_has_tx_loan (const void *payload, size_t length)
{
  return tx_loan_ops && tx_loan_ops->contains (payload, length);
}

int
uet_vpp_client_rtc_send_tx_loan (const void *ip, size_t head, const void *payload, size_t length,
				 uint32_t crc, int retry)
{
  return tx_loan_ops ? tx_loan_ops->send (ip, head, payload, length, crc, retry) : -ENOTSUP;
}

int
uet_vpp_client_bind_rtc (const uet_rtc_binding_t *binding)
{
  if (atomic_load_explicit (&receiver, memory_order_acquire))
    return -EBUSY;
  rtc = binding ? *binding : (uet_rtc_binding_t) { 0 };
  return 0;
}

static uet_vpp_client_channel_t *
uet_vpp_client_channel (uet_vpp_client_t *client, uint32_t channel_index)
{
  return client && channel_index == 0 ? &client->channel : NULL;
}

int
uet_vpp_client_open (uet_vpp_client_t **out, const char *name, uet_vpp_client_info_t *info)
{
  if (!out || !name)
    return -EINVAL;
  *out = NULL;
  if (!rtc.name || strcmp (rtc.name, name))
    return -ENODEV;
  if (atomic_load_explicit (&receiver, memory_order_acquire))
    return -EBUSY;

  uet_vpp_client_t *client = calloc (1, sizeof (*client));
  if (!client)
    return -ENOMEM;
  uint32_t depth = rtc.state->queue_depth;
  client->tx_capacity = rtc.state->tx_capacity;
  client->channel = (uet_vpp_client_channel_t) {
    .queue_depth = depth,
    .tx_ring = rtc.tx,
    .tx_completion_ring = rtc.tx_completion,
    .tx_descs = (void *) (rtc.tx + 1),
    .tx_completion_entries = (void *) (rtc.tx_completion + 1),
  };
  if (info)
    *info = (uet_vpp_client_info_t) {
      .abi_major = UET_VPP_SVM_ABI_MAJOR,
      .abi_minor = UET_VPP_SVM_ABI_MINOR,
      .channel_count = 1,
      .client_namespace = rtc.state->client_namespace,
      .queue_depth = depth,
      .dma_slot_count = depth,
      .dma_buffer_data_size = client->tx_capacity,
      .tx_ring_size = depth,
      .rx_ring_size = depth,
      .generation = rtc.state->generation,
    };
  __atomic_store_n (&rtc.state->owner_pid, (uint32_t) getpid (), __ATOMIC_RELEASE);
  atomic_store_explicit (&receiver, client, memory_order_release);
  *out = client;
  return 0;
}

static void
uet_rtc_free_buffers (uet_vpp_client_channel_t *channel)
{
  free (channel->dma_slot_states);
  free (channel->dma_slot_request_ids);
  free (channel->rx_borrowed);
  free (channel->rx_token_ids);
  free (channel->rx);
}

int
uet_vpp_client_close (uet_vpp_client_t *client)
{
  if (!client)
    return -EINVAL;
  uet_vpp_client_channel_t *ch = &client->channel;
  if (ch->dma_inflight || ch->rx_inflight || ch->rx_pending)
    return -EBUSY;

  __atomic_store_n (&rtc.state->flags, 0, __ATOMIC_RELEASE);
  __atomic_store_n (&rtc.state->owner_pid, 0, __ATOMIC_RELEASE);
  uet_rtc_free_buffers (ch);
  free (client);
  atomic_store_explicit (&receiver, NULL, memory_order_release);
  return 0;
}

int
uet_vpp_client_set_pds_sng (uet_vpp_client_t *client, int enabled)
{
  if (!client)
    return -EINVAL;
  if (client->ready)
    return -EBUSY;
  return enabled ? -ENOTSUP : 0;
}

/* Kept at the shim ABI boundary. Local buffers are reached through rtc.tx_data. */
int
uet_vpp_client_map_dma (uet_vpp_client_t *client, const char *socket_path)
{
  (void) socket_path;
  if (!client)
    return -EINVAL;
  if (client->ready)
    return -EALREADY;

  uet_vpp_client_channel_t *ch = &client->channel;
  uint32_t depth = ch->queue_depth;
  ch->dma_slot_states = calloc (depth, sizeof (*ch->dma_slot_states));
  ch->dma_slot_request_ids = calloc (depth, sizeof (*ch->dma_slot_request_ids));
  ch->rx_token_ids = calloc (depth, sizeof (*ch->rx_token_ids));
  ch->rx_borrowed = calloc (depth, sizeof (*ch->rx_borrowed));
  ch->rx = calloc (depth, sizeof (*ch->rx));
  if (!ch->dma_slot_states || !ch->dma_slot_request_ids || !ch->rx_token_ids || !ch->rx_borrowed ||
      !ch->rx)
    {
      uet_rtc_free_buffers (ch);
      ch->dma_slot_states = NULL;
      ch->dma_slot_request_ids = NULL;
      ch->rx_token_ids = NULL;
      ch->rx_borrowed = NULL;
      ch->rx = NULL;
      return -ENOMEM;
    }

  client->ready = 1;
  __atomic_store_n (&rtc.state->flags, UET_RTC_READY, __ATOMIC_RELEASE);
  return 0;
}

static int
uet_vpp_client_endpoint_control (uet_vpp_client_t *client, uint16_t operation,
				 const uet_vpp_client_endpoint_t *ep)
{
  if (!client || !ep)
    return -EINVAL;
  if (!client->ready)
    return -ENXIO;
  uet_vpp_svm_control_request_t request = {
    .request_id = 1,
    .operation = operation,
    .endpoint = {
      .ip_version = ep->ip_version,
      .absolute = ep->absolute,
      .pid_on_fep = ep->pid_on_fep,
      .resource_index = ep->resource_index,
      .job_id = ep->absolute ? 0 : ep->job_id,
    },
  };
  memcpy (request.endpoint.ip_address, ep->ip_address, sizeof (ep->ip_address));
  return rtc.endpoint_control (rtc.state->client_namespace, &request);
}

int
uet_vpp_client_endpoint_add (uet_vpp_client_t *client, const uet_vpp_client_endpoint_t *endpoint)
{
  return uet_vpp_client_endpoint_control (client, UET_VPP_SVM_CONTROL_ENDPOINT_ADD, endpoint);
}

int
uet_vpp_client_endpoint_del (uet_vpp_client_t *client, const uet_vpp_client_endpoint_t *endpoint)
{
  return uet_vpp_client_endpoint_control (client, UET_VPP_SVM_CONTROL_ENDPOINT_DEL, endpoint);
}

int
uet_vpp_client_acquire_dma (uet_vpp_client_t *client, uint32_t channel_index, uint32_t *dma_slot,
			    void **data, size_t *capacity)
{
  uet_vpp_client_channel_t *channel = uet_vpp_client_channel (client, channel_index);
  uint32_t i;

  if (!channel || !dma_slot || !data || !capacity)
    return -EINVAL;
  if (!client->ready)
    return -ENXIO;

  for (i = 0; i < channel->queue_depth; i++)
    {
      uint32_t slot = (channel->dma_next_slot + i) % channel->queue_depth;

      if (channel->dma_slot_states[slot] != UET_VPP_SLOT_FREE)
	continue;

      channel->dma_slot_states[slot] = UET_VPP_SLOT_RESERVED;
      channel->dma_next_slot = (slot + 1) % channel->queue_depth;
      *dma_slot = slot;
      *data = rtc.tx_data (rtc.context, slot);
      *capacity = client->tx_capacity;
      return 0;
    }

  return -EAGAIN;
}

int
uet_vpp_client_rtc_acquire_tx (uet_vpp_client_t *client, uint32_t channel_index, size_t headroom,
			       uint32_t *slot, void **data, size_t *capacity)
{
  if (!rtc.state || headroom > rtc.state->tx_headroom)
    return -ENOTSUP;
  int rc = uet_vpp_client_acquire_dma (client, channel_index, slot, data, capacity);
  if (rc)
    return rc;
  *data = (uint8_t *) *data - headroom;
  *capacity += headroom;
  return 0;
}

int
uet_vpp_client_release_dma (uet_vpp_client_t *client, uint32_t channel_index, uint32_t dma_slot)
{
  uet_vpp_client_channel_t *channel = uet_vpp_client_channel (client, channel_index);

  if (!channel || dma_slot >= channel->queue_depth)
    return -EINVAL;
  if (!client->ready)
    return -ENXIO;
  if (channel->dma_slot_states[dma_slot] != UET_VPP_SLOT_RESERVED)
    return -EPERM;

  channel->dma_slot_states[dma_slot] = UET_VPP_SLOT_FREE;
  return 0;
}

int
uet_vpp_client_submit_ip_batch (uet_vpp_client_t *client, uint32_t channel_index,
				const uet_vpp_client_tx_request_t *requests, size_t request_count)
{
  uet_vpp_client_channel_t *channel = uet_vpp_client_channel (client, channel_index);
  uet_vpp_svm_spsc_ring_t *ring;
  uint32_t producer, consumer, i;

  if (!channel || !requests || request_count == 0 || request_count > UINT32_MAX)
    return -EINVAL;
  if (!client->ready)
    return -ENXIO;
  ring = channel->tx_ring;
  producer = __atomic_load_n (&ring->producer, __ATOMIC_RELAXED);
  consumer = __atomic_load_n (&ring->consumer, __ATOMIC_ACQUIRE);
  if (producer - consumer > ring->size)
    return -EPROTO;
  if (request_count > ring->size - (producer - consumer))
    return -EAGAIN;

  for (i = 0; i < request_count; i++)
    {
      uint32_t slot = requests[i].dma_slot;

      if (slot >= channel->queue_depth)
	return -EINVAL;
      if (channel->dma_slot_states[slot] != UET_VPP_SLOT_RESERVED)
	return -EPERM;
      if (requests[i].packet_length < 20 || requests[i].packet_length > client->tx_capacity)
	return -EMSGSIZE;
    }

  for (i = 0; i < request_count; i++)
    {
      const uet_vpp_client_tx_request_t *request = requests + i;
      uint32_t slot = request->dma_slot;
      uint32_t index = ring->mask ? (producer + i) & ring->mask : (producer + i) % ring->size;
      uet_vpp_svm_tx_desc_t *desc = channel->tx_descs + index;

      if (channel->dma_slot_states[slot] != UET_VPP_SLOT_RESERVED)
	{
	  while (i)
	    {
	      slot = requests[--i].dma_slot;
	      channel->dma_slot_request_ids[slot] = 0;
	      channel->dma_slot_states[slot] = UET_VPP_SLOT_RESERVED;
	    }
	  return -EINVAL;
	}
      desc->dma_slot = slot;
      desc->packet_length = request->packet_length;
      desc->request_id = request->request_id;
      desc->user_context = request->user_context;
      desc->reserved = 0;
      channel->dma_slot_request_ids[slot] = request->request_id;
      channel->dma_slot_states[slot] = UET_VPP_SLOT_INFLIGHT;
    }
  channel->dma_inflight += request_count;
  __atomic_store_n (&ring->producer, producer + (uint32_t) request_count, __ATOMIC_RELEASE);
  return 0;
}

int
uet_vpp_client_submit_ip (uet_vpp_client_t *client, uint32_t channel_index, uint32_t dma_slot,
			  uint32_t packet_length, uint64_t request_id, uint64_t user_context)
{
  uet_vpp_client_tx_request_t request = {
    .dma_slot = dma_slot,
    .packet_length = packet_length,
    .request_id = request_id,
    .user_context = user_context,
  };

  return uet_vpp_client_submit_ip_batch (client, channel_index, &request, 1);
}

int
uet_vpp_client_poll_batch (uet_vpp_client_t *client, uint32_t channel_index,
			   uet_vpp_client_completion_t *completions, size_t completion_capacity)
{
  uet_vpp_client_channel_t *channel = uet_vpp_client_channel (client, channel_index);
  uet_vpp_svm_spsc_ring_t *ring;
  uint32_t producer, consumer, available, i;

  if (!channel || !completions || completion_capacity == 0 || completion_capacity > INT32_MAX)
    return -EINVAL;

  ring = channel->tx_completion_ring;
  consumer = __atomic_load_n (&ring->consumer, __ATOMIC_RELAXED);
  producer = __atomic_load_n (&ring->producer, __ATOMIC_ACQUIRE);
  available = producer - consumer;
  if (available > ring->size)
    return -EPROTO;
  available = available < completion_capacity ? available : completion_capacity;

  for (i = 0; i < available; i++)
    {
      uint32_t index = ring->mask ? (consumer + i) & ring->mask : (consumer + i) % ring->size;
      const uet_vpp_svm_tx_completion_t *wire = channel->tx_completion_entries + index;
      uint32_t slot = wire->dma_slot;

      if (wire->reserved || !client->ready || slot >= channel->queue_depth ||
	  channel->dma_slot_states[slot] != UET_VPP_SLOT_INFLIGHT ||
	  channel->dma_slot_request_ids[slot] != wire->request_id)
	return -EPROTO;
    }

  for (i = 0; i < available; i++)
    {
      uint32_t index = ring->mask ? (consumer + i) & ring->mask : (consumer + i) % ring->size;
      const uet_vpp_svm_tx_completion_t *wire = channel->tx_completion_entries + index;
      uet_vpp_client_completion_t *completion = completions + i;
      uint32_t slot = wire->dma_slot;

      completion->status = wire->status;
      completion->completed_length = wire->completed_length;
      completion->dma_slot = slot;
      completion->request_id = wire->request_id;
      completion->user_context = wire->user_context;
      channel->dma_slot_request_ids[slot] = 0;
      channel->dma_slot_states[slot] = UET_VPP_SLOT_FREE;
    }
  if (available)
    {
      channel->dma_inflight -= available;
      __atomic_store_n (&ring->consumer, consumer + available, __ATOMIC_RELEASE);
      return available;
    }
  return 0;
}

int
uet_vpp_client_poll (uet_vpp_client_t *client, uint32_t channel_index,
		     uet_vpp_client_completion_t *completion)
{
  return uet_vpp_client_poll_batch (client, channel_index, completion, 1);
}

int
uet_vpp_client_rtc_push_rx (const uet_vpp_client_rx_t *rx)
{
  uet_vpp_client_t *client = atomic_load_explicit (&receiver, memory_order_relaxed);
  if (!client || !client->ready)
    return -ENXIO;
  uet_vpp_client_channel_t *ch = &client->channel;
  if (ch->rx_pending == ch->queue_depth)
    return -EAGAIN;
  ch->rx[ch->rx_tail] = *rx;
  if (++ch->rx_tail == ch->queue_depth)
    ch->rx_tail = 0;
  ch->rx_pending++;
  return 0;
}

uint32_t
uet_vpp_client_rtc_rx_pending (void)
{
  uet_vpp_client_t *client = atomic_load_explicit (&receiver, memory_order_relaxed);
  return client ? client->channel.rx_pending : 0;
}

int
uet_vpp_client_poll_rx_batch (uet_vpp_client_t *client, uint32_t channel_index,
			      uet_vpp_client_rx_t *rx, size_t capacity)
{
  uet_vpp_client_channel_t *ch = uet_vpp_client_channel (client, channel_index);
  if (!ch || !rx || !capacity || capacity > UINT32_MAX)
    return -EINVAL;
  if (!client->ready)
    return -ENXIO;

  uint32_t available = ch->rx_pending < capacity ? ch->rx_pending : capacity;
  for (uint32_t i = 0; i < available; i++)
    {
      rx[i] = ch->rx[ch->rx_head];
      if (++ch->rx_head == ch->queue_depth)
	ch->rx_head = 0;
      ch->rx_token_ids[rx[i].release_token] = rx[i].rx_id;
    }
  ch->rx_pending -= available;
  ch->rx_inflight += available;
  return available;
}

int
uet_vpp_client_poll_rx (uet_vpp_client_t *client, uint32_t channel_index, uet_vpp_client_rx_t *rx)
{
  return uet_vpp_client_poll_rx_batch (client, channel_index, rx, 1);
}

/* Only the local RTC client can lend a writable Ethernet frame.
 * Leave half of the RX slots available while the PDS retains frames. */
void *
uet_vpp_client_rtc_borrow_frame (uet_vpp_client_t *client, const uet_vpp_client_rx_t *rx)
{
  uet_vpp_client_channel_t *ch = &client->channel;
  uint32_t token = rx->release_token;
  if (!rtc.rx_frame || ch->rx_inflight > ch->queue_depth / 2 || token >= ch->queue_depth ||
      !rx->rx_id || ch->rx_token_ids[token] != rx->rx_id || ch->rx_borrowed[token])
    return NULL;
  void *frame = rtc.rx_frame (rtc.context, rx);
  if (frame)
    {
      ch->rx_borrowed[token] = 1;
      ch->rx_borrows++;
    }
  return frame;
}

void
uet_vpp_client_rtc_rx_stats (uint64_t *borrows, uint64_t *releases)
{
  uet_vpp_client_t *client = atomic_load_explicit (&receiver, memory_order_relaxed);
  *borrows = client ? client->channel.rx_borrows : 0;
  *releases = client ? client->channel.rx_borrow_releases : 0;
}

int
uet_vpp_client_release_rx_batch (uet_vpp_client_t *client, uint32_t channel_index,
				 const uet_vpp_client_rx_t *rx, size_t count)
{
  uet_vpp_client_channel_t *ch = uet_vpp_client_channel (client, channel_index);
  if (!ch || !rx || !count || count > ch->rx_inflight)
    return -EINVAL;

  for (uint32_t i = 0; i < count; i++)
    {
      uint32_t token = rx[i].release_token;
      if (token >= ch->queue_depth || !rx[i].rx_id || ch->rx_token_ids[token] != rx[i].rx_id)
	{
	  while (i)
	    {
	      i--;
	      ch->rx_token_ids[rx[i].release_token] = rx[i].rx_id;
	    }
	  return -EINVAL;
	}
      ch->rx_token_ids[token] = 0;
    }
  for (uint32_t i = 0; i < count; i++)
    {
      uint32_t token = rx[i].release_token;
      ch->rx_borrow_releases += ch->rx_borrowed[token];
      ch->rx_borrowed[token] = 0;
      rtc.rx_release (rtc.context, token, rx[i].rx_id);
    }
  ch->rx_inflight -= count;
  return 0;
}

int
uet_vpp_client_release_rx (uet_vpp_client_t *client, uint32_t channel_index,
			   const uet_vpp_client_rx_t *rx)
{
  return uet_vpp_client_release_rx_batch (client, channel_index, rx, 1);
}
