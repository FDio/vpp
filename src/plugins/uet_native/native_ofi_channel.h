/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_uet_native_ofi_channel_h
#define included_uet_native_ofi_channel_h

#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/uio.h>

#define UET_OFI_VERSION		    6
#define UET_OFI_VERSION_SIZED_LOANS 7
#define UET_OFI_DEPTH		    32
#define UET_OFI_BUFFER_SIZE	    65536
#define UET_OFI_BUFFER_OPS	    "uet-vpp-shared-buffers-v1"
#define UET_OFI_RMA_OPS		    "uet-vpp-rma-window-v1"
#define UET_OFI_TX_LOAN_OPS	    "uet-vpp-tx-loan-v1"
#define UET_OFI_TX_LOAN_SIZE	    512
#define UET_OFI_TX_FRAGMENT_SIZE    1024
/* Version 5 carries the payload MTU in the upper 16 bits of attach.features. */
#define UET_OFI_TX_FRAGMENT_SHIFT 16
#define UET_OFI_TX_FRAGMENTS	  (UET_OFI_BUFFER_SIZE / UET_OFI_TX_FRAGMENT_SIZE)
#define UET_OFI_TX_LOAN_HEADROOM  128
#define UET_OFI_RMA_WINDOW_SIZE	  (UET_OFI_DEPTH * UET_OFI_BUFFER_SIZE)

enum
{
  UET_OFI_SEND = 1,
  UET_OFI_RECV,
  UET_OFI_READ,
  UET_OFI_WRITE
};
enum
{
  UET_OFI_FEATURE_RMA = 1,
  UET_OFI_FEATURE_WAIT = 2,
  UET_OFI_FEATURE_TX_LOAN = 4
};

static inline int
uet_ofi_payload_mtu_valid (uint32_t bytes)
{
  return bytes >= UET_OFI_TX_FRAGMENT_SIZE && bytes <= 8192 && !(bytes & (bytes - 1));
}

typedef struct
{
  uint32_t ipv4, initiator;
  uint16_t pid, resource;
} uet_ofi_address_t;

typedef struct
{
  uint32_t version, features;
  uint64_t segment_size, offset, rma_key, loan_size;
  uet_ofi_address_t local, peer;
} uet_ofi_attach_t;

typedef struct
{
  uint64_t tag, remote_offset, remote_key;
  uint32_t opcode, slot, length;
  int32_t status;
  uint32_t loan;
} uet_ofi_entry_t;

typedef struct
{
  _Alignas (64) _Atomic uint32_t head;
  _Alignas (64) _Atomic uint32_t tail;
  uet_ofi_entry_t entries[UET_OFI_DEPTH];
} uet_ofi_ring_t;

typedef struct
{
  uet_ofi_ring_t submissions, completions;
  _Atomic uint64_t loan_offsets[UET_OFI_DEPTH][UET_OFI_TX_FRAGMENTS];
  _Alignas (64) uint8_t buffers[UET_OFI_DEPTH][UET_OFI_BUFFER_SIZE];
  _Alignas (64) uint8_t rma_window[UET_OFI_RMA_WINDOW_SIZE];
} uet_ofi_channel_t;

static inline uint32_t
uet_ofi_available (uet_ofi_ring_t *ring)
{
  uint32_t tail = atomic_load_explicit (&ring->tail, memory_order_relaxed);
  return atomic_load_explicit (&ring->head, memory_order_acquire) - tail;
}

static inline uet_ofi_entry_t
uet_ofi_peek (uet_ofi_ring_t *ring)
{
  uint32_t tail = atomic_load_explicit (&ring->tail, memory_order_relaxed);
  return ring->entries[tail % UET_OFI_DEPTH];
}

static inline void
uet_ofi_consume (uet_ofi_ring_t *ring)
{
  uint32_t tail = atomic_load_explicit (&ring->tail, memory_order_relaxed);
  atomic_store_explicit (&ring->tail, tail + 1, memory_order_release);
}

static inline int
uet_ofi_publish (uet_ofi_ring_t *ring, uet_ofi_entry_t entry)
{
  uint32_t head = atomic_load_explicit (&ring->head, memory_order_relaxed);
  uint32_t tail = atomic_load_explicit (&ring->tail, memory_order_acquire);
  if (head - tail >= UET_OFI_DEPTH)
    return 0;
  ring->entries[head % UET_OFI_DEPTH] = entry;
  atomic_store_explicit (&ring->head, head + 1, memory_order_release);
  return 1;
}

struct fid_fabric;
struct uet_ofi_buffer_ops
{
  size_t size;
  int (*buffer) (struct fid_fabric *, uint32_t slot, void **buffer, size_t *length);
};

/* The benchmark CLI registers this fixed window for the lifetime of the channel. */
struct uet_ofi_rma_ops
{
  size_t size;
  int (*window) (struct fid_fabric *, void **buffer, size_t *length, uint64_t *key);
};

/* A successful fi_tsend or fi_tsendv transfers ownership of the slot. Obtain
 * fresh buffers after consuming its completion, including on error. If
 * submission is refused, the application retains ownership. One application
 * producer owns a slot between acquisition and submission. */
struct uet_ofi_tx_loan_ops
{
  size_t size;
  int (*buffer) (struct fid_fabric *, uint32_t slot, void **buffer, size_t *length);
  int (*iov) (struct fid_fabric *, uint32_t slot, size_t length, struct iovec *, size_t *count);
};

#endif
