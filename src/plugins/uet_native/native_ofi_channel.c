/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "native_api.h"
#include "native_memory_api.h"
#include "native_ofi_channel.h"
#include "rtc_binding.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <svm/ssvm.h>
#include <vlib/vlib.h>
#include <vlib/physmem_funcs.h>
#include <vnet/ip/ip.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

enum
{
  RMA_IDLE,
  RMA_REGISTER_LOCAL,
  RMA_REGISTER_REMOTE,
  RMA_UNREGISTER_REMOTE,
  RMA_UNREGISTER_LOCAL,
};

/* Diagnostic bridge-> One endpoint and peer are commissioned by the test CLI. */
typedef struct
{
  uet_ofi_channel_t *shared;
  uet_ofi_attach_t attach;
  int (*poll) (uet_native_completion_t *);
  const uet_native_memory_api_t *memory;
  int (*submit) (const uet_native_request_t *);
  int (*submitv) (const uet_native_request_t *, u32);
  void (*tx_batch) (vlib_main_t *, bool);
  struct sockaddr_un address;
  int listener, connection, event;
  bool detached, context_loans;
  u64 session, endpoint, local_region, remote_region;
  u32 rma_phase;
  int rma_error;
  bool rma_submitted;
  u32 pending;
  u32 loan_fragment_size, loan_fragments_per_slot;
  uet_ofi_entry_t active[UET_OFI_DEPTH];
  u32 loan_buffers[UET_OFI_DEPTH * UET_OFI_TX_FRAGMENTS];
  u32 loan_replacements[UET_OFI_DEPTH][UET_OFI_TX_FRAGMENTS];
  struct iovec loan_vectors[UET_OFI_DEPTH][UET_OFI_TX_FRAGMENTS];
  uword *loan_by_payload;
  vlib_physmem_map_t *loan_map;
  u32 loan_ip4_lookup;
  int (*loan_fib) (u32 *);
  u64 loan_first, loan_retries, loan_busy, loan_held;
  u64 submissions, completions;
} bridge_t;

static bridge_t *bridges;
static ssvm_private_t fabric_segment;
static uet_ofi_channel_t *fabric_channels;
static u32 fabric_users;

static u8 loan_pool_index = (u8) ~0;

/* VLIB creates pools from shared physmem maps. Allocate the dedicated pool
 * before interfaces register their DMA memory. The lab never exports a
 * default pool to clients. */
extern u8 vlib_buffer_pool_create (vlib_main_t *, u32, u32, char *, ...);

static clib_error_t *
bridge_loan_pool_init (vlib_main_t *vm)
{
  const char *enable = getenv ("UET_VPP_OFI_TX_LOAN_POOL");
  if (!enable || (strcmp (enable, "1") && strcmp (enable, "contexts")))
    return NULL;
  u32 data_size = vlib_buffer_get_default_data_size (vm);
  bool jumbo = data_size + sizeof (vlib_buffer_t) > clib_mem_page_bytes (CLIB_MEM_PAGE_SZ_DEFAULT);
  uword bytes = (jumbo ? 24 : strcmp (enable, "contexts") ? 16 : 64) << 20;
  u32 index;
  clib_error_t *error = vlib_physmem_shared_map_create (vm, "uet-ofi-tx-loans", bytes,
							jumbo ? 0 : clib_mem_get_log2_page_size (),
							vm->numa_node, &index);
  if (error)
    return error;
  loan_pool_index = vlib_buffer_pool_create (vm, data_size, index, "uet-ofi-tx-loans");
  return loan_pool_index == (u8) ~0 ? clib_error_return (0, "could not create the loan pool") :
				      NULL;
}

VLIB_INIT_FUNCTION (bridge_loan_pool_init);

static bool
bridge_loan_contains (bridge_t *bridge, const void *payload, size_t length)
{
  uword *entry = hash_get (bridge->loan_by_payload, pointer_to_uword (payload));
  return entry && length && ((const struct iovec *) entry[0])->iov_len == length;
}

static_always_inline u8 *
bridge_loan_payload (const bridge_t *bridge, vlib_buffer_t *buffer)
{
  return buffer->data + (bridge->context_loans ? UET_OFI_TX_LOAN_HEADROOM : 0);
}

/* Keep the address registered while the slot owns the buffer. A zero
 * iov_len means the slot is not currently loaned to the transport. */
static void
bridge_register_loan (bridge_t *bridge, struct iovec *iov, u8 *payload)
{
  *iov = (struct iovec) { .iov_base = payload };
  hash_set (bridge->loan_by_payload, pointer_to_uword (payload), pointer_to_uword (iov));
}

/* Called only on the worker that owns the OFI submission and UET context. */
__clib_export vlib_buffer_t *
uet_ofi_context_tx_loan (vlib_main_t *vm, const void *payload, size_t length)
{
  if (!bridges)
    return NULL;
  bridge_t *bridge = vec_elt_at_index (bridges, vm->thread_index);
  if (!bridge->context_loans || !bridge_loan_contains (bridge, payload, length))
    return NULL;
  return (void *) ((u8 *) payload - UET_OFI_TX_LOAN_HEADROOM - offsetof (vlib_buffer_t, data));
}

static int
bridge_has_loan (const void *payload, size_t length)
{
  /* The current NIC loan binding runs on the single transport owner. */
  bridge_t *bridge = &bridges[1];
  u32 fib;
  return bridge->loan_map && length && !bridge->loan_fib (&fib) &&
	 bridge_loan_contains (bridge, payload, length);
}

static int
bridge_send_loan (const void *ip, size_t head_length, const void *payload, size_t length,
		  uint32_t crc, int retry)
{
  vlib_main_t *vm = vlib_get_main ();
  bridge_t *bridge = &bridges[1];
  u32 fib;
  int rc = bridge->loan_fib (&fib);
  if (rc)
    return rc;
  if (!bridge_loan_contains (bridge, payload, length) || head_length < sizeof (ip4_header_t) ||
      head_length > 256)
    return -EINVAL;
  const ip4_header_t *ip4 = ip;
  if ((ip4->ip_version_and_header_length >> 4) != 4 ||
      clib_net_to_host_u16 (ip4->length) != head_length + length + sizeof (crc))
    return -EINVAL;

  vlib_buffer_t *tail = (void *) ((u8 *) payload - offsetof (vlib_buffer_t, data));
  u8 *trailer = tail->data + length;
  /* Drivers can retain a reference after an ACK. A replay can share an
   * identical tail, or use the ordinary copy path if the CRC has changed. */
  bool exclusive = clib_atomic_load_acq_n (&tail->ref_count) == 1;
  if (!exclusive &&
      (tail->current_length != length + sizeof (crc) || memcmp (trailer, &crc, sizeof (crc))))
    {
      bridge->loan_busy++;
      return -EBUSY;
    }
  u32 head_index;
  if (!vlib_buffer_alloc_from_pool (vm, &head_index, 1, tail->buffer_pool_index))
    return -EAGAIN;
  if (exclusive)
    {
      memcpy (trailer, &crc, sizeof (crc));
      tail->current_length = length + sizeof (crc);
    }
  vlib_buffer_t *head = vlib_get_buffer (vm, head_index);
  clib_memcpy_fast (head->data, ip, head_length);
  head->current_length = head_length;
  head->flags |= VNET_BUFFER_F_IS_IP4 | VNET_BUFFER_F_L3_HDR_OFFSET_VALID;
  vnet_buffer (head)->l3_hdr_offset = 0;
  vnet_buffer (head)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (head)->sw_if_index[VLIB_TX] = fib;
  vlib_buffer_attach_clone (vm, head, tail);
  vlib_frame_t *out = vlib_get_frame_to_node (vm, bridge->loan_ip4_lookup);
  u32 *indices = vlib_frame_vector_args (out);
  indices[out->n_vectors++] = head_index;
  vlib_put_frame_to_node (vm, bridge->loan_ip4_lookup, out);
  if (retry)
    bridge->loan_retries++;
  else
    bridge->loan_first++;
  return 0;
}

static int
bridge_open_loans (vlib_main_t *vm, bridge_t *bridge, uet_ofi_attach_t *attach)
{
  static const uet_rtc_tx_loan_ops_t ops = {
    .contains = bridge_has_loan,
    .send = bridge_send_loan,
  };
  if (loan_pool_index == (u8) ~0)
    return -ENOTSUP;
  u32 fragment_size = UET_OFI_TX_FRAGMENT_SIZE;
  if (bridge->context_loans)
    {
      u32 (*payload_mtu) (void) =
	vlib_get_plugin_symbol ("uet_native_context_plugin.so", "uet_context_payload_mtu");
      if (payload_mtu)
	fragment_size = payload_mtu ();
      if (!uet_ofi_payload_mtu_valid (fragment_size))
	return -ENOTSUP;
    }
  bridge->loan_fragment_size = fragment_size;
  bridge->loan_fragments_per_slot = UET_OFI_BUFFER_SIZE / fragment_size;
  if (!bridge->context_loans)
    bridge->loan_fib = vlib_get_plugin_symbol (UET_NATIVE_PLUGIN_NAME, "uet_native_tx_loan_fib");
  vlib_buffer_pool_t *pool = vlib_get_buffer_pool (vm, loan_pool_index);
  vlib_physmem_map_t *map = vlib_physmem_get_map (vm, pool->physmem_map_index);
  vlib_node_t *lookup = vlib_get_node_by_name (vm, (u8 *) "ip4-lookup");
  u32 headroom = bridge->context_loans ? UET_OFI_TX_LOAN_HEADROOM : 0;
  if (map->fd < 0 || (!bridge->context_loans && (!lookup || !bridge->loan_fib)) ||
      !bridge->submitv || pool->data_size < headroom + fragment_size + sizeof (u32))
    return -ENOTSUP;
  u32 count = UET_OFI_DEPTH * bridge->loan_fragments_per_slot;
  u32 allocated = vlib_buffer_alloc_from_pool (vm, bridge->loan_buffers, count, loan_pool_index);
  int rc = allocated != count	 ? -ENOMEM :
	   bridge->context_loans ? 0 :
				   uet_vpp_client_rtc_bind_tx_loan (&ops);
  if (rc)
    {
      vlib_buffer_free (vm, bridge->loan_buffers, allocated);
      return rc;
    }
  bridge->loan_map = map;
  bridge->loan_by_payload = hash_create (count, sizeof (uword));
  if (bridge->context_loans)
    clib_memset (bridge->loan_replacements, 0, sizeof (bridge->loan_replacements));
  bridge->loan_first = bridge->loan_retries = bridge->loan_busy = bridge->loan_held = 0;
  if (lookup)
    bridge->loan_ip4_lookup = lookup->index;
  attach->loan_size = (u64) map->n_pages << map->log2_page_size;
  attach->features |= UET_OFI_FEATURE_TX_LOAN;
  if (fragment_size != UET_OFI_TX_FRAGMENT_SIZE)
    {
      attach->version = UET_OFI_VERSION_SIZED_LOANS;
      attach->features |= fragment_size << UET_OFI_TX_FRAGMENT_SHIFT;
    }
  for (u32 slot = 0; slot < UET_OFI_DEPTH; slot++)
    for (u32 i = 0; i < bridge->loan_fragments_per_slot; i++)
      {
	u32 bi = bridge->loan_buffers[slot * bridge->loan_fragments_per_slot + i];
	u8 *payload = bridge_loan_payload (bridge, vlib_get_buffer (vm, bi));
	bridge_register_loan (bridge, &bridge->loan_vectors[slot][i], payload);
	atomic_init (&bridge->shared->loan_offsets[slot][i], payload - (u8 *) map->base);
      }
  return 0;
}

static void
bridge_manage_regions (bridge_t *bridge)
{
  uet_native_memory_request_t req = { 0 };
  bool local = bridge->rma_phase == RMA_REGISTER_LOCAL;
  if (local || bridge->rma_phase == RMA_REGISTER_REMOTE)
    {
      req.base.opcode = UET_NATIVE_MR_REGISTER;
      req.base.endpoint = bridge->endpoint;
      req.base.buffer = local ? (void *) bridge->shared->buffers : bridge->shared->rma_window;
      req.base.length =
	local ? sizeof (bridge->shared->buffers) : sizeof (bridge->shared->rma_window);
      req.memory.access = local ? UET_NATIVE_LOCAL_READ | UET_NATIVE_LOCAL_WRITE :
				  UET_NATIVE_REMOTE_READ | UET_NATIVE_REMOTE_WRITE;
    }
  else
    {
      local = bridge->rma_phase == RMA_UNREGISTER_LOCAL;
      req.base.opcode = UET_NATIVE_MR_UNREGISTER;
      req.memory.region = local ? bridge->local_region : bridge->remote_region;
      req.memory.flags = local ? 0 : UET_NATIVE_PEERS_QUIESCED;
    }
  req.base.cookie = UET_OFI_DEPTH + 1;
  uet_native_memory_completion_t completion = { 0 };
  if (!bridge->rma_submitted)
    {
      int rc = bridge->memory->submit (&req);
      if (rc == -EAGAIN)
	return;
      bridge->rma_submitted = rc == 0;
      completion.base.status = rc;
    }
  if (bridge->rma_submitted && bridge->memory->poll (&completion) != 1)
    return;
  ASSERT (!bridge->rma_submitted || completion.base.cookie == req.base.cookie);
  bridge->rma_submitted = false;
  if (completion.base.status)
    {
      bridge->rma_error = completion.base.status;
      bridge->rma_phase = RMA_IDLE;
      return;
    }
  if (req.base.opcode == UET_NATIVE_MR_REGISTER)
    {
      if (local)
	{
	  bridge->local_region = completion.base.handle;
	  bridge->rma_phase = RMA_REGISTER_REMOTE;
	}
      else
	{
	  bridge->remote_region = completion.base.handle;
	  bridge->attach.rma_key = completion.remote_key;
	  bridge->attach.features |= UET_OFI_FEATURE_RMA;
	  bridge->rma_phase = RMA_IDLE;
	}
    }
  else if (local)
    {
      bridge->local_region = 0;
      bridge->rma_phase = RMA_IDLE;
    }
  else
    {
      bridge->remote_region = 0;
      bridge->rma_phase = RMA_UNREGISTER_LOCAL;
    }
}

static bool
bridge_reserve_replacements (vlib_main_t *vm, bridge_t *bridge, u32 slot, u32 count)
{
  u32 *spares = bridge->loan_replacements[slot];
  u32 missing[UET_OFI_TX_FRAGMENTS], n = 0;
  for (u32 i = 0; i < count; i++)
    if (!bridge->context_loans || !spares[i])
      missing[n++] = i;
  if (!n)
    return true;
  u32 fresh[UET_OFI_TX_FRAGMENTS];
  u32 allocated = vlib_buffer_alloc_from_pool (vm, fresh, n, loan_pool_index);
  if (allocated != n)
    {
      vlib_buffer_free (vm, fresh, allocated);
      return false;
    }
  for (u32 i = 0; i < n; i++)
    spares[missing[i]] = fresh[i];
  return true;
}

static int
bridge_submit (vlib_main_t *vm, bridge_t *bridge, const uet_ofi_entry_t *entry)
{
  if (entry->slot >= UET_OFI_DEPTH || bridge->active[entry->slot].opcode || !entry->length ||
      entry->length > UET_OFI_BUFFER_SIZE)
    return -EINVAL;

  uet_native_request_t base = { .cookie = entry->slot + 1,
				.session = bridge->session,
				.length = entry->length };
  if (entry->loan)
    {
      if (!bridge->loan_map || entry->opcode != UET_OFI_SEND)
	return -EINVAL;
      u32 size = bridge->loan_fragment_size;
      u32 count = (entry->length + size - 1) / size;
      if (entry->loan != count)
	return -EINVAL;
      u32 slot = entry->slot;
      if (!bridge_reserve_replacements (vm, bridge, slot, count))
	return -EAGAIN;
      struct iovec *iov = bridge->loan_vectors[slot];
      u32 remaining = entry->length;
      for (u32 i = 0; i < count; i++)
	{
	  iov[i].iov_len = clib_min (remaining, size);
	  remaining -= iov[i].iov_len;
	}
      base.opcode = UET_NATIVE_SEND;
      base.tag = entry->tag;
      base.buffer = count == 1 ? iov[0].iov_base : (void *) iov;
      int rc = count == 1 ? bridge->submit (&base) : bridge->submitv (&base, count);
      if (rc)
	{
	  for (u32 i = 0; i < count; i++)
	    iov[i].iov_len = 0;
	  if (!bridge->context_loans)
	    vlib_buffer_free (vm, bridge->loan_replacements[slot], count);
	}
      return rc;
    }
  switch (entry->opcode)
    {
    case UET_OFI_SEND:
    case UET_OFI_RECV:
      base.opcode = entry->opcode == UET_OFI_SEND ? UET_NATIVE_SEND : UET_NATIVE_RECEIVE;
      base.buffer = bridge->shared->buffers[entry->slot];
      base.tag = entry->tag;
      return bridge->submit (&base);
    case UET_OFI_READ:
    case UET_OFI_WRITE:
      if (!bridge->remote_region || entry->remote_offset > UET_OFI_RMA_WINDOW_SIZE - entry->length)
	return -EINVAL;
      {
	base.opcode =
	  entry->opcode == UET_OFI_READ ? UET_NATIVE_READ_SEGMENTS : UET_NATIVE_WRITE_SEGMENTS;
	uet_native_memory_request_t request = {
	  .base = base,
	  .memory = { .remote_offset = entry->remote_offset,
		      .remote_key = entry->remote_key,
		      .segment_count = 1,
		      .segments = { { .region = bridge->local_region,
				      .offset = (u64) entry->slot * UET_OFI_BUFFER_SIZE,
				      .length = entry->length } } },
	};
	return bridge->memory->submit (&request);
      }
    default:
      return -EINVAL;
    }
}

static int
bridge_attach (bridge_t *bridge, int fd)
{
  struct ucred peer;
  socklen_t size = sizeof (peer);
  if (getsockopt (fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) || size != sizeof (peer) ||
      peer.uid != geteuid ())
    return -EACCES;

  int fds[3] = { fabric_segment.fd };
  u32 count = 1;
  if (bridge->event >= 0)
    fds[count++] = bridge->event;
  if (bridge->loan_map)
    fds[count++] = bridge->loan_map->fd;
  size_t fd_bytes = count * sizeof (fds[0]);
  union
  {
    struct cmsghdr align;
    char bytes[CMSG_SPACE (sizeof (fds))];
  } control = { 0 };
  struct iovec iov = { .iov_base = &bridge->attach, .iov_len = sizeof (bridge->attach) };
  struct msghdr msg = { .msg_iov = &iov,
			.msg_iovlen = 1,
			.msg_control = control.bytes,
			.msg_controllen = CMSG_SPACE (fd_bytes) };
  struct cmsghdr *cmsg = CMSG_FIRSTHDR (&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN (fd_bytes);
  memcpy (CMSG_DATA (cmsg), fds, fd_bytes);
  return sendmsg (fd, &msg, MSG_NOSIGNAL) == sizeof (bridge->attach) ? 0 : -EIO;
}

static uword
bridge_poll (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  (void) node;
  (void) frame;
  bridge_t *bridge = &bridges[vm->thread_index];
  if (bridge->rma_phase)
    {
      bridge_manage_regions (bridge);
      return 0;
    }
  if (bridge->rma_error)
    return 0;
  if (bridge->connection < 0)
    {
      int fd = accept4 (bridge->listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
      if (fd < 0)
	return 0;
      if (bridge_attach (bridge, fd))
	{
	  close (fd);
	  return 0;
	}
      bridge->connection = fd;
    }

  uet_ofi_ring_t *sq = &bridge->shared->submissions, *cq = &bridge->shared->completions;
  if (bridge->detached)
    {
      while (uet_ofi_available (sq))
	uet_ofi_consume (sq);
      while (uet_ofi_available (cq))
	uet_ofi_consume (cq);
    }
  u32 published = 0;
  if (bridge->tx_batch)
    bridge->tx_batch (vm, true);
  for (u32 budget = UET_OFI_DEPTH;
       budget && uet_ofi_available (sq) && uet_ofi_available (cq) < UET_OFI_DEPTH; budget--)
    {
      uet_ofi_entry_t entry = uet_ofi_peek (sq);
      int status = bridge_submit (vm, bridge, &entry);
      if (status == -EAGAIN)
	break;
      uet_ofi_consume (sq);
      bridge->submissions++;
      if (status)
	{
	  entry.status = status;
	  published += uet_ofi_publish (cq, entry);
	}
      else
	{
	  bridge->active[entry.slot] = entry;
	  bridge->pending++;
	}
    }

  uet_native_completion_t completion;
  while (bridge->pending && uet_ofi_available (cq) < UET_OFI_DEPTH &&
	 bridge->poll (&completion) == 1)
    {
      if (!completion.cookie || completion.cookie > UET_OFI_DEPTH ||
	  !bridge->active[completion.cookie - 1].opcode)
	{
	  clib_warning ("foreign completion on the OFI test worker");
	  continue;
	}
      u32 slot = completion.cookie - 1;
      uet_ofi_entry_t entry = bridge->active[slot];
      for (u32 i = 0; i < entry.loan; i++)
	{
	  u32 *buffer = &bridge->loan_buffers[slot * bridge->loan_fragments_per_slot + i];
	  vlib_buffer_t *old = vlib_get_buffer (vm, *buffer);
	  struct iovec *iov = &bridge->loan_vectors[slot][i];
	  iov->iov_len = 0;
	  bool held = clib_atomic_load_acq_n (&old->ref_count) > 1;
	  bridge->loan_held += held;
	  /* With protocol and DMA ownership retired, return the same storage.
	   * Otherwise a spare lets us publish the completion immediately. */
	  if (bridge->context_loans && !held)
	    {
	      old->template = vlib_get_buffer_pool (vm, old->buffer_pool_index)->buffer_template;
	      continue;
	    }
	  hash_unset (bridge->loan_by_payload, pointer_to_uword (iov->iov_base));
	  vlib_buffer_free_one (vm, *buffer);
	  *buffer = bridge->loan_replacements[slot][i];
	  if (bridge->context_loans)
	    bridge->loan_replacements[slot][i] = 0;
	  u8 *payload = bridge_loan_payload (bridge, vlib_get_buffer (vm, *buffer));
	  bridge_register_loan (bridge, iov, payload);
	  atomic_store_explicit (&bridge->shared->loan_offsets[slot][i],
				 payload - (u8 *) bridge->loan_map->base, memory_order_release);
	}
      bridge->active[slot].opcode = 0;
      bridge->pending--;
      bridge->completions++;
      entry.status = completion.status;
      entry.length = completion.length;
      if (!bridge->detached)
	published += uet_ofi_publish (cq, entry);
    }
  if (bridge->tx_batch)
    bridge->tx_batch (vm, false);
  if (published && bridge->event >= 0 && eventfd_write (bridge->event, 1) < 0 && errno != EAGAIN)
    clib_unix_warning ("OFI CQ notification failed");
  return 0;
}

VLIB_REGISTER_NODE (bridge_node, static) = {
  .name = "uet-native-ofi-input",
  .function = bridge_poll,
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
};

static int
open_listener (struct sockaddr_un *address)
{
  int fd = socket (AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -errno;
  if (bind (fd, (struct sockaddr *) address, sizeof (*address)))
    {
      int status = -errno;
      close (fd);
      return status;
    }
  if (chmod (address->sun_path, 0600) || listen (fd, 1))
    {
      int status = -errno;
      close (fd);
      unlink (address->sun_path);
      return status;
    }
  return fd;
}

static uword
unformat_address (unformat_input_t *input, va_list *args)
{
  uet_ofi_address_t *address = va_arg (*args, uet_ofi_address_t *);
  u8 *ip = 0;
  u32 pid, resource, initiator;
  struct in_addr ipv4;
  int ok = unformat (input, "%s %u %u %u", &ip, &pid, &resource, &initiator) &&
	   inet_pton (AF_INET, (char *) ip, &ipv4) == 1 && pid <= 4095 && resource <= 4095;
  vec_free (ip);
  if (!ok)
    return 0;
  *address = (uet_ofi_address_t) {
    .ipv4 = ntohl (ipv4.s_addr), .pid = pid, .resource = resource, .initiator = initiator
  };
  return 1;
}

/* Channel state is built on the main thread under the worker barrier.
 * Each worker gets a separate aligned partition in the same SSVM mapping. */
static int
bridge_allocate (bridge_t *bridge, u32 worker)
{
  if (!fabric_users)
    {
      size_t bytes = (vec_len (bridges) - 1) * sizeof (*fabric_channels);
      fabric_segment = (ssvm_private_t) { .ssvm_size = bytes + (2 << 20), .fd = -1 };
      fabric_segment.name = format (0, "uet-ofi-channels%c", 0);
      int rc = ssvm_server_init (&fabric_segment, SSVM_SEGMENT_MEMFD);
      if (rc)
	{
	  vec_free (fabric_segment.name);
	  return rc;
	}
      u8 *storage = ssvm_mem_alloc (&fabric_segment, bytes + 63);
      fabric_channels = (uet_ofi_channel_t *) round_pow2 (pointer_to_uword (storage), 64);
    }
  fabric_users++;
  bridge->shared = fabric_channels + worker - 1;
  clib_memset (bridge->shared, 0, sizeof (*bridge->shared));
  return 0;
}

static void
bridge_release (bridge_t *bridge)
{
  bridge->shared = NULL;
  if (--fabric_users == 0)
    {
      ssvm_delete (&fabric_segment);
      fabric_channels = NULL;
    }
}

static clib_error_t *
bridge_cli (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *command)
{
  (void) command;
  u32 worker = 1;
  unformat (input, "worker %u", &worker);
  if (worker == 0 || worker >= vlib_get_n_threads ())
    return clib_error_return (0, "invalid OFI worker");
  if (!bridges)
    vec_validate (bridges, vlib_get_n_threads () - 1);
  bridge_t *bridge = &bridges[worker];
  if (unformat (input, "stats"))
    {
      if (!bridge->shared)
	return clib_error_return (0, "OFI channel inactive");
      vlib_cli_output (
	vm,
	"worker %u session %llu segment-size %llu offset %llu submissions %llu completions %llu",
	worker, bridge->session, bridge->attach.segment_size, bridge->attach.offset,
	bridge->submissions, bridge->completions);
      return NULL;
    }
  if (unformat (input, "loans"))
    {
      vlib_cli_output (vm, "first %llu retries %llu busy %llu graph-held %llu", bridge->loan_first,
		       bridge->loan_retries, bridge->loan_busy, bridge->loan_held);
      return NULL;
    }
  if (unformat (input, "close"))
    {
      bool quiesced = unformat (input, "quiesced");
      char byte;
      if (!bridge->shared || (bridge->connection >= 0 &&
			      recv (bridge->connection, &byte, 1, MSG_PEEK | MSG_DONTWAIT) != 0))
	return clib_error_return (0, "OFI channel is busy");
      if (bridge->pending || uet_ofi_available (&bridge->shared->submissions) ||
	  uet_ofi_available (&bridge->shared->completions))
	{
	  /* EOF proves there is no consumer for these completions. The
	   * worker still owns accepted operations until they complete. */
	  bridge->detached = true;
	  vlib_cli_output (vm, "OFI channel draining detached client");
	  return NULL;
	}
      if (bridge->remote_region && !quiesced)
	return clib_error_return (0, "OFI RMA close requires a quiesced peer");
      if (bridge->rma_phase || bridge->remote_region || bridge->local_region)
	{
	  if (!bridge->rma_phase)
	    {
	      bridge->rma_phase =
		bridge->remote_region ? RMA_UNREGISTER_REMOTE : RMA_UNREGISTER_LOCAL;
	      bridge->rma_error = 0;
	    }
	  vlib_cli_output (vm, "OFI channel draining memory regions");
	  return NULL;
	}
      vlib_node_set_state (vlib_get_main_by_index (worker), bridge_node.index,
			   VLIB_NODE_STATE_DISABLED);
      if (bridge->loan_map)
	{
	  if (!bridge->context_loans)
	    uet_vpp_client_rtc_bind_tx_loan (NULL);
	  else
	    for (u32 slot = 0; slot < UET_OFI_DEPTH; slot++)
	      for (u32 i = 0; i < bridge->loan_fragments_per_slot; i++)
		if (bridge->loan_replacements[slot][i])
		  vlib_buffer_free_one (vm, bridge->loan_replacements[slot][i]);
	  vlib_buffer_free (vm, bridge->loan_buffers,
			    UET_OFI_DEPTH * bridge->loan_fragments_per_slot);
	  hash_free (bridge->loan_by_payload);
	  bridge->loan_map = NULL;
	}
      if (bridge->connection >= 0)
	close (bridge->connection);
      if (bridge->event >= 0)
	close (bridge->event);
      close (bridge->listener);
      unlink (bridge->address.sun_path);
      bridge_release (bridge);
      vlib_cli_output (vm, "OFI channel closed");
      return NULL;
    }

  u64 session, endpoint = 0;
  u8 *path = 0;
  u32 wait;
  uet_ofi_attach_t attach = { .version = UET_OFI_VERSION };
  if (bridge->shared ||
      !unformat (input, "session %llu local %U peer %U wait %u socket %s", &session,
		 unformat_address, &attach.local, unformat_address, &attach.peer, &wait, &path))
    {
      vec_free (path);
      return clib_error_return (
	0, "expected an idle worker and commissioned session/local/peer/wait/socket");
    }
  unformat (input, "rma endpoint %llu", &endpoint);
  bool loan = unformat (input, "tx-loan");
  bool contexts = unformat (input, "contexts");
  typedef const uet_native_memory_api_t *(*get_memory_t) (uint32_t);
  get_memory_t get_memory =
    vlib_get_plugin_symbol (UET_NATIVE_PLUGIN_NAME, "uet_native_get_memory_api");
  bridge->memory = endpoint && get_memory ? get_memory (UET_NATIVE_MEMORY_API_VERSION) : NULL;
  typedef const uet_native_api_t *(*get_api_t) (uint32_t);
  get_api_t get_api =
    (get_api_t) vlib_get_plugin_symbol (UET_NATIVE_PLUGIN_NAME, "uet_native_get_api");
  bridge->tx_batch = NULL;
  if (contexts)
    {
      const char *name = "uet_native_context_plugin.so";
      bridge->submit = vlib_get_plugin_symbol (name, "uet_context_submit");
      bridge->poll = vlib_get_plugin_symbol (name, "uet_context_poll");
      bridge->submitv = vlib_get_plugin_symbol (name, "uet_context_submitv");
      bridge->tx_batch = vlib_get_plugin_symbol (name, "uet_context_tx_batch");
    }
  else
    {
      const uet_native_api_t *api = get_api ? get_api (UET_NATIVE_API_VERSION) : NULL;
      bridge->poll = api ? api->poll : NULL;
      bridge->submit = vlib_get_plugin_symbol (UET_NATIVE_PLUGIN_NAME, "uet_native_submit_tagged");
      bridge->submitv =
	vlib_get_plugin_symbol (UET_NATIVE_PLUGIN_NAME, "uet_native_submit_taggedv");
    }
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT || (endpoint && !bridge->memory) ||
      (loan && !contexts && worker != 1) || (contexts && (endpoint || session != worker)) ||
      wait > 1 || strlen ((char *) path) >= sizeof (bridge->address.sun_path) || !bridge->submit ||
      !bridge->poll)
    {
      vec_free (path);
      return clib_error_return (0, "invalid address, wait mode or unavailable native API");
    }
  bridge->address = (struct sockaddr_un) { .sun_family = AF_UNIX };
  strcpy (bridge->address.sun_path, (char *) path);
  vec_free (path);
  bridge->event = wait ? eventfd (0, EFD_CLOEXEC | EFD_NONBLOCK) : -1;
  if (wait)
    attach.features |= UET_OFI_FEATURE_WAIT;
  if (wait && bridge->event < 0)
    return clib_error_return_unix (0, "eventfd");
  int rc = bridge_allocate (bridge, worker);
  if (rc)
    {
      if (bridge->event >= 0)
	close (bridge->event);
      return clib_error_return (0, "SSVM initialization failed: %d", rc);
    }
  bridge->listener = open_listener (&bridge->address);
  if (bridge->listener < 0)
    {
      bridge_release (bridge);
      if (bridge->event >= 0)
	close (bridge->event);
      return clib_error_return (0, "could not listen: %d", bridge->listener);
    }
  atomic_init (&bridge->shared->submissions.head, 0);
  atomic_init (&bridge->shared->submissions.tail, 0);
  atomic_init (&bridge->shared->completions.head, 0);
  atomic_init (&bridge->shared->completions.tail, 0);
  bridge->context_loans = contexts && loan;
  if (loan)
    {
      rc = bridge_open_loans (vm, bridge, &attach);
      if (rc)
	{
	  close (bridge->listener);
	  unlink (bridge->address.sun_path);
	  bridge_release (bridge);
	  if (bridge->event >= 0)
	    close (bridge->event);
	  return clib_error_return (0, "TX loan initialization failed: %d", rc);
	}
    }
  attach.segment_size = fabric_segment.ssvm_size;
  attach.offset = (u8 *) bridge->shared - (u8 *) fabric_segment.sh;
  bridge->attach = attach;
  bridge->connection = -1;
  bridge->detached = false;
  bridge->submissions = bridge->completions = 0;
  bridge->session = session;
  bridge->endpoint = endpoint;
  bridge->rma_error = 0;
  bridge->rma_phase = endpoint ? RMA_REGISTER_LOCAL : RMA_IDLE;
  vlib_node_set_state (vlib_get_main_by_index (worker), bridge_node.index, VLIB_NODE_STATE_POLLING);
  vlib_cli_output (vm, "OFI channel listening");
  return NULL;
}

VLIB_CLI_COMMAND (bridge_command, static) = {
  .path = "test uet native fabric",
  .short_help = "test uet native fabric [worker <index>] close [quiesced] | loans | stats | "
		"session <id> local <ip pid ri initiator> peer <ip pid ri initiator> wait <0|1> "
		"socket <path> [rma endpoint <id>] [tx-loan] [contexts]",
  .function = bridge_cli,
};

VLIB_PLUGIN_REGISTER () = { .version = VPP_BUILD_VER,
			    .default_disabled = 1,
			    .description = "Native UET fabric test channel" };
