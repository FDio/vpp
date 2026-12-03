/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "native_api.h"
#include "native_ofi_channel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>
#include <svm/ssvm.h>
#include <vlib/vlib.h>
#include <vlib/physmem_funcs.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

/* The test CLI configures one channel per transport worker. */
typedef struct
{
  uet_ofi_channel_t *shared;
  uet_ofi_attach_t attach;
  int (*poll) (uet_native_completion_t *);
  int (*submit) (const uet_native_request_t *);
  int (*submitv) (const uet_native_request_t *, u32);
  void (*tx_batch) (vlib_main_t *, bool);
  struct sockaddr_un address;
  int listener, connection, event;
  bool detached;
  u64 session;
  u32 pending;
  u32 loan_fragment_size, loan_fragments_per_slot;
  uet_ofi_entry_t active[UET_OFI_DEPTH];
  u32 loan_buffers[UET_OFI_DEPTH * UET_OFI_TX_FRAGMENTS];
  u32 loan_replacements[UET_OFI_DEPTH][UET_OFI_TX_FRAGMENTS];
  struct iovec loan_vectors[UET_OFI_DEPTH][UET_OFI_TX_FRAGMENTS];
  uword *loan_by_payload;
  vlib_physmem_map_t *loan_map;
  u64 loan_held;
  u64 submissions, completions;
} bridge_t;

static bridge_t *bridges;
static ssvm_private_t fabric_segment;
static uet_ofi_channel_t *fabric_channels;
static u32 fabric_users;

/* Read by the transport CLI under the worker barrier. */
__clib_export bool
uet_ofi_channels_active (void)
{
  return fabric_users != 0;
}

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
  uword bytes = (jumbo ? 24 : 64) << 20;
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
bridge_loan_payload (vlib_buffer_t *buffer)
{
  return buffer->data + UET_OFI_TX_LOAN_HEADROOM;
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
  if (!bridge->loan_map || !bridge_loan_contains (bridge, payload, length))
    return NULL;
  return (void *) ((u8 *) payload - UET_OFI_TX_LOAN_HEADROOM - offsetof (vlib_buffer_t, data));
}

static int
bridge_open_loans (vlib_main_t *vm, bridge_t *bridge, uet_ofi_attach_t *attach, u32 fragment_size)
{
  if (loan_pool_index == (u8) ~0 || !bridge->submitv || !uet_ofi_payload_mtu_valid (fragment_size))
    return -ENOTSUP;
  vlib_buffer_pool_t *pool = vlib_get_buffer_pool (vm, loan_pool_index);
  vlib_physmem_map_t *map = vlib_physmem_get_map (vm, pool->physmem_map_index);
  if (map->fd < 0 || pool->data_size < UET_OFI_TX_LOAN_HEADROOM + fragment_size + sizeof (u32))
    return -ENOTSUP;
  bridge->loan_fragment_size = fragment_size;
  bridge->loan_fragments_per_slot = UET_OFI_BUFFER_SIZE / fragment_size;
  u32 count = UET_OFI_DEPTH * bridge->loan_fragments_per_slot;
  u32 allocated = vlib_buffer_alloc_from_pool (vm, bridge->loan_buffers, count, loan_pool_index);
  if (allocated != count)
    {
      vlib_buffer_free (vm, bridge->loan_buffers, allocated);
      return -ENOMEM;
    }
  bridge->loan_map = map;
  bridge->loan_by_payload = hash_create (count, sizeof (uword));
  clib_memset (bridge->loan_replacements, 0, sizeof (bridge->loan_replacements));
  bridge->loan_held = 0;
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
	u8 *payload = bridge_loan_payload (vlib_get_buffer (vm, bi));
	bridge_register_loan (bridge, &bridge->loan_vectors[slot][i], payload);
	atomic_init (&bridge->shared->loan_offsets[slot][i], payload - (u8 *) map->base);
      }
  return 0;
}

static bool
bridge_reserve_replacements (vlib_main_t *vm, bridge_t *bridge, u32 slot, u32 count)
{
  u32 *spares = bridge->loan_replacements[slot];
  u32 missing[UET_OFI_TX_FRAGMENTS], n = 0;
  for (u32 i = 0; i < count; i++)
    if (!spares[i])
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

  /* The lab client encodes a one-based context in its tags. Translate that
   * convention here and pass the application tag through unchanged. */
  uet_native_request_t base = { .cookie = entry->slot + 1,
				.context_index = (entry->tag >> 20) - 1,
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
	for (u32 i = 0; i < count; i++)
	  iov[i].iov_len = 0;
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
	  if (!held)
	    {
	      old->template = vlib_get_buffer_pool (vm, old->buffer_pool_index)->buffer_template;
	      continue;
	    }
	  hash_unset (bridge->loan_by_payload, pointer_to_uword (iov->iov_base));
	  vlib_buffer_free_one (vm, *buffer);
	  *buffer = bridge->loan_replacements[slot][i];
	  bridge->loan_replacements[slot][i] = 0;
	  u8 *payload = bridge_loan_payload (vlib_get_buffer (vm, *buffer));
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
      vlib_cli_output (vm, "graph-held %llu", bridge->loan_held);
      return NULL;
    }
  if (unformat (input, "close"))
    {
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
      vlib_node_set_state (vlib_get_main_by_index (worker), bridge_node.index,
			   VLIB_NODE_STATE_DISABLED);
      if (bridge->loan_map)
	{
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

  u64 session;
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
  bool loan = unformat (input, "tx-loan");
  /* Older lab launchers include this modifier for the context engine. */
  unformat (input, "contexts");
  bridge->submit = vlib_get_plugin_symbol (UET_CONTEXT_PLUGIN_NAME, "uet_context_submit");
  bridge->poll = vlib_get_plugin_symbol (UET_CONTEXT_PLUGIN_NAME, "uet_context_poll");
  bridge->submitv = vlib_get_plugin_symbol (UET_CONTEXT_PLUGIN_NAME, "uet_context_submitv");
  bridge->tx_batch = vlib_get_plugin_symbol (UET_CONTEXT_PLUGIN_NAME, "uet_context_tx_batch");
  u32 (*payload_mtu) (void) =
    vlib_get_plugin_symbol (UET_CONTEXT_PLUGIN_NAME, "uet_context_payload_mtu");
  u32 mtu = payload_mtu ? payload_mtu () : 0;
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT || session != worker || wait > 1 ||
      strlen ((char *) path) >= sizeof (bridge->address.sun_path) || !bridge->submit ||
      !bridge->poll || !mtu)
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
  if (loan)
    {
      rc = bridge_open_loans (vm, bridge, &attach, mtu);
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
  vlib_node_set_state (vlib_get_main_by_index (worker), bridge_node.index, VLIB_NODE_STATE_POLLING);
  vlib_cli_output (vm, "OFI channel listening");
  return NULL;
}

VLIB_CLI_COMMAND (bridge_command, static) = {
  .path = "test uet native fabric",
  .short_help = "test uet native fabric [worker <index>] close | loans | stats | "
		"session <id> local <ip pid ri initiator> peer <ip pid ri initiator> wait <0|1> "
		"socket <path> [tx-loan]",
  .function = bridge_cli,
};

VLIB_PLUGIN_REGISTER () = { .version = VPP_BUILD_VER,
			    .default_disabled = 1,
			    .description = "Native UET fabric test channel" };
