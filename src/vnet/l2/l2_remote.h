/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 IPng Networks GmbH
 */

/* l2_remote.h : next-hops behind a point-to-multipoint interface */

#ifndef included_l2_remote_h
#define included_l2_remote_h

#include <vnet/l2/l2_fib.h>
#include <vnet/l2/l2_input.h>

#define L2_REMOTE_POOL_SIZE (64 << 10)

/* Freed, but the L2FIB may still hold stale entries for it */
#define L2_REMOTE_F_FREED (1 << 0)

/**
 * One peer of a P2MP interface. An L2FIB entry with the REMOTE flag holds the
 * index of an l2_remote_t instead of a sw_if_index.
 */
typedef struct
{
  u32 sw_if_index; /* the P2MP interface */
  u32 opaque;	   /* owner's index for this peer */
  u8 seq_num;	   /* incremented on flush, kept when the slot is reused */
  u8 flags;	   /* L2_REMOTE_F_* */
  u16 reserved;
} l2_remote_t;

STATIC_ASSERT_SIZEOF (l2_remote_t, 12);

typedef struct
{
  l2_remote_t *remotes;

  /* freed remotes, not reused until an L2FIB scan deleted their entries */
  u32 *quarantine;

  /* startup size of the pool, and how much it grows by */
  u32 pool_size;

  /* owner's format function for opaque, by device class */
  format_function_t **format_opaque;
} l2_remote_main_t;

__clib_export extern l2_remote_main_t l2_remote_main;

/* All functions below are for the main thread */

/** Add a remote. Takes the barrier only if the pool must grow. */
__clib_export u32 l2_remote_alloc (u32 sw_if_index, u32 opaque);

/** Free a remote. No worker may still be learning from it. */
__clib_export void l2_remote_free (u32 remote_index);

/** Flush all MACs behind a remote, static ones included. */
__clib_export void l2fib_flush_remote (u32 remote_index);

/** Delete a MAC if it is behind this remote. Return 0 if it was deleted. */
u32 l2fib_del_remote_entry (const u8 *mac, u32 bd_index, u32 remote_index);

/** Check that an L2FIB entry can be added for this remote. */
int l2_remote_validate (u32 remote_index);

/** Set how to format the opaque (u32) of remotes on this device class. */
__clib_export void l2_remote_register_format (u32 dev_class_index, format_function_t *fn);

u8 *format_l2_remote (u8 *s, va_list *args) __clib_va_args ("vnet_main_t *, u32");

/** Show one remote, or all if ~0. Return nonzero if it does not exist. */
int l2_remote_show (vlib_main_t *vm, u32 remote_index);

/* Call around a full L2FIB scan to release the remotes quarantined before it */
u32 l2_remote_scan_start (void);
void l2_remote_scan_done (u32 n_quarantined);

static_always_inline l2_remote_t *
l2_remote_get (u32 remote_index)
{
  return pool_elt_at_index (l2_remote_main.remotes, remote_index);
}

/**
 * The sequence number an entry for this remote must have. Provisioned MACs
 * only follow the remote; like those on an interface, they survive interface
 * and bridge domain flushes.
 */
static_always_inline l2fib_seq_num_t
l2_remote_seq_num (const l2_remote_t *r, u8 bd_sn, int is_provisioned)
{
  if (is_provisioned)
    return l2_fib_mk_seq_num (0, r->seq_num);
  return l2_fib_mk_seq_num (bd_sn, l2_input_seq_num (r->sw_if_index) + r->seq_num);
}

static_always_inline int
l2_remote_entry_is_stale (const l2fib_entry_result_t *result, const l2_remote_t *r, u8 bd_sn)
{
  return result->fields.sn !=
	 l2_remote_seq_num (r, bd_sn, l2fib_entry_result_is_set_AGE_NOT (result));
}

/** The interface of an entry, which for a REMOTE entry is that of its remote */
static_always_inline u32
l2fib_entry_sw_if_index (const l2fib_entry_result_t *result)
{
  if (PREDICT_FALSE (l2fib_entry_result_is_set_REMOTE (result)))
    return l2_remote_get (result->fields.sw_if_index)->sw_if_index;
  return result->fields.sw_if_index;
}

/** l2-fwd: resolve a REMOTE entry. Return 0 if the entry is stale. */
static_always_inline int
l2_remote_forward (vlib_buffer_t *b, const l2fib_entry_result_t *result, u32 *tx_sw_if_index)
{
  l2_remote_t *r = l2_remote_get (result->fields.sw_if_index);

  *tx_sw_if_index = r->sw_if_index;
  if (PREDICT_FALSE (l2_remote_entry_is_stale (result, r, vnet_buffer (b)->l2.l2fib_sn >> 8)))
    return 0;

  vnet_buffer (b)->l2.remote = r->opaque;
  b->flags |= VNET_BUFFER_F_L2_REMOTE_TX;
  return 1;
}

/**
 * l2-learn: find the remote a frame came from. The RX flag outlives the L2
 * path, for example when a frame is routed from one BVI to another, so the
 * remote must also be on the input interface. Return 0 if it is not.
 */
static_always_inline int
l2_remote_learn (vlib_buffer_t *b, u32 sw_if_index, u32 *remote_index, l2fib_seq_num_t *sn)
{
  l2_remote_t *remotes = l2_remote_main.remotes;
  u32 ri = vnet_buffer (b)->l2.remote;

  if (pool_is_free_index (remotes, ri) || remotes[ri].sw_if_index != sw_if_index)
    return 0;

  *remote_index = ri;
  *sn = l2_remote_seq_num (remotes + ri, *sn >> 8, 0);
  return 1;
}

#endif /* included_l2_remote_h */
