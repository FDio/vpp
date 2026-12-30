/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2014-2018 Cisco and/or its affiliates.
 */

/*
 * vhost.c - vhost-user
 */

#include <fcntl.h>		/* for open */
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>		/* for iovec */
#include <netinet/in.h>
#include <sys/vfs.h>

#include <linux/if_arp.h>
#include <linux/if_tun.h>

#include <vlib/vlib.h>
#include <vlib/file.h>

#include <vnet/ethernet/ethernet.h>
#include <vnet/devices/devices.h>
#include <vnet/feature/feature.h>
#include <vnet/interface/rx_queue_funcs.h>
#include <vnet/interface/tx_queue_funcs.h>

#include <vhost-user/vhost_user.h>
#include <vhost-user/inline.h>

/**
 * @file
 * @brief vHost User Device Driver.
 *
 * This file contains the source code for vHost User interface.
 */


vlib_node_registration_t vhost_user_send_interrupt_node;

vhost_user_main_t vhost_user_main = {
  .mtu_bytes = 1518,
};

VNET_HW_INTERFACE_CLASS (vhost_interface_class, static) = {
  .name = "vhost-user",
};

static long
get_huge_page_size (int fd)
{
  struct statfs s;
  fstatfs (fd, &s);
  return s.f_bsize;
}

static void
vhost_user_unmap_log (vhost_user_intf_t *vui)
{
  if (vui->log_map_addr)
    munmap (vui->log_map_addr, vui->log_map_sz);

  vui->log_map_addr = 0;
  vui->log_base_addr = 0;
  vui->log_size = 0;
}

static void
unmap_all_mem_regions (vhost_user_intf_t * vui)
{
  int i, r, q;
  vhost_user_vring_t *vq;

  for (i = 0; i < vui->nregions; i++)
    {
      if (vui->region_mmap_addr[i] != MAP_FAILED)
	{

	  long page_sz = get_huge_page_size (vui->region_mmap_fd[i]);

	  ssize_t map_sz = (vui->regions[i].memory_size +
			    vui->regions[i].mmap_offset +
			    page_sz - 1) & ~(page_sz - 1);

	  r =
	    munmap (vui->region_mmap_addr[i] - vui->regions[i].mmap_offset,
		    map_sz);

	  vu_log_debug (vui,
			"unmap memory region %d addr 0x%lx len 0x%lx "
			"page_sz 0x%lx",
			i, vui->region_mmap_addr[i], map_sz, page_sz);

	  vui->region_mmap_addr[i] = MAP_FAILED;

	  if (r == -1)
	    {
	      vu_log_err (vui, "failed to unmap memory region (errno %d)",
			  errno);
	    }
	  close (vui->region_mmap_fd[i]);
	}
    }
  vui->nregions = 0;

  FOR_ALL_VHOST_RX_TXQ (q, vui)
  {
    vq = &vui->vrings[q];
    vq->avail = 0;
    vq->used = 0;
    vq->desc = 0;
  }
}

/**
 * @brief Whether one queue per worker (worker i on queue i % n_queues) already
 * loads the guest queues evenly: the busiest queue gets at most 25% more than
 * its fair share of the worker traffic.
 */
static_always_inline int
vhost_user_tx_default_is_even (u32 n_workers, u32 n_queues)
{
  u32 busiest = (n_workers + n_queues - 1) / n_queues;

  return 4 * busiest * n_queues <= 5 * n_workers;
}

/**
 * @brief Distribute the workers evenly over the queues.
 *
 * Split the workers into groups whose sizes are powers of 2 (7 workers are
 * 4 + 2 + 1). Each group covers every queue, in equal consecutive blocks, so
 * all queues get the same load and a worker owns a power of 2 number of queues
 * when the guest has a power of 2 number of them. The main thread stays on the
 * first queue.
 */
static_always_inline void
vhost_user_tx_distributed_placement (vnet_main_t *vnm, u32 *queues, u32 n_workers)
{
  u32 n_queues = vec_len (queues);
  u32 last = n_workers; /* highest worker thread index not yet placed */

  vnet_hw_if_tx_queue_assign_thread (vnm, queues[0], 0);

  for (u32 size = 1; last > 0; size <<= 1)
    {
      if (!(n_workers & size))
	continue;

      for (u32 i = 0; i < size; i++)
	{
	  if (size > n_queues)
	    {
	      vnet_hw_if_tx_queue_assign_thread (vnm, queues[i % n_queues], last - i);
	      continue;
	    }
	  for (u32 q = i * n_queues / size; q < (i + 1) * n_queues / size; q++)
	    vnet_hw_if_tx_queue_assign_thread (vnm, queues[q], last - i);
	}
      last -= size;
    }
}

/**
 * @brief Place every worker on all queues. The main thread stays on the first
 * queue.
 */
static_always_inline void
vhost_user_tx_full_placement (vnet_main_t *vnm, u32 *queues, u32 n_workers)
{
  u32 *qi;

  vnet_hw_if_tx_queue_assign_thread (vnm, queues[0], 0);

  vec_foreach (qi, queues)
    for (u32 i = 1; i <= n_workers; i++)
      vnet_hw_if_tx_queue_assign_thread (vnm, *qi, i);
}

/**
 * @brief Place all threads on the guest rx queues that are active now, with
 * the placement configured for the interface. Does nothing if no queue is
 * active.
 */
static_always_inline void
vhost_user_tx_place_threads (vhost_user_intf_t *vui)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 n_workers = vlib_get_n_threads () - 1;
  u32 *queues = 0;
  u32 q;

  FOR_ALL_VHOST_RXQ (q, vui)
  {
    vhost_user_vring_t *rxvq = &vui->vrings[q];

    if (rxvq->queue_index != ~0 && rxvq->started && rxvq->enabled)
      vec_add1 (queues, rxvq->queue_index);
  }

  if (vec_len (queues) == 0)
    return;

  /* also the queues above num_qid, a previous connection may have used them */
  for (q = 0; q < vec_len (vui->vrings); q += 2)
    {
      u32 qi = vui->vrings[q].queue_index;

      if (qi == ~0)
	continue;
      for (u32 i = 0; i <= n_workers; i++)
	vnet_hw_if_tx_queue_unassign_thread (vnm, qi, i);
    }

  if (vui->tx_placement == VNET_TX_QUEUE_BALANCE_FULL)
    vhost_user_tx_full_placement (vnm, queues, n_workers);
  else if (vui->tx_placement == VNET_TX_QUEUE_BALANCE_DISTRIBUTED &&
	   !vhost_user_tx_default_is_even (n_workers, vec_len (queues)))
    vhost_user_tx_distributed_placement (vnm, queues, n_workers);
  else
    {
      for (u32 i = 0; i <= n_workers; i++)
	vnet_hw_if_tx_queue_assign_thread (vnm, queues[i % vec_len (queues)], i);
    }

  vec_free (queues);
  vnet_hw_if_update_runtime_data (vnm, vui->hw_if_index);
}

/**
 * @brief Place the threads again after guest rx queue qid was started, enabled
 * or disabled. The queues can change in any order.
 */
static_always_inline void
vhost_user_tx_thread_placement (vhost_user_intf_t *vui, u32 qid)
{
  vnet_main_t *vnm = vnet_get_main ();
  vhost_user_vring_t *rxvq = &vui->vrings[qid];
  u32 q = qid >> 1;

  ASSERT ((qid & 1) == 0);
  if (rxvq->enabled && !rxvq->started)
    return;

  if (rxvq->queue_index == ~0)
    {
      if (!rxvq->enabled)
	return;
      rxvq->queue_index = vnet_hw_if_register_tx_queue (vnm, vui->hw_if_index, q);
      rxvq->qid = q;
    }

  vhost_user_tx_place_threads (vui);
}

/**
 * @brief Unassign existing interface/queue to thread mappings and re-assign
 * new interface/queue to thread mappings
 */
static_always_inline void
vhost_user_rx_thread_placement (vhost_user_intf_t * vui, u32 qid)
{
  vhost_user_vring_t *txvq = &vui->vrings[qid];
  vnet_main_t *vnm = vnet_get_main ();
  int rv;
  u32 q = qid >> 1;
  vhost_user_main_t *vum = &vhost_user_main;

  ASSERT ((qid & 1) == 1);	// should be odd
  // Assign new queue mappings for the interface
  if (txvq->queue_index != ~0)
    return;
  vnet_hw_if_set_input_node (vnm, vui->hw_if_index,
			     vhost_user_input_node.index);
  txvq->queue_index = vnet_hw_if_register_rx_queue (vnm, vui->hw_if_index, q,
						    VNET_HW_IF_RXQ_THREAD_ANY);
  txvq->thread_index =
    vnet_hw_if_get_rx_queue_thread_index (vnm, txvq->queue_index);

  if (txvq->mode == VNET_HW_IF_RX_MODE_UNKNOWN)
    /* Set polling as the default */
    txvq->mode = VNET_HW_IF_RX_MODE_POLLING;
  if (txvq->mode == VNET_HW_IF_RX_MODE_POLLING)
    {
      vhost_cpu_t *cpu = vec_elt_at_index (vum->cpus, txvq->thread_index);
      /* Keep a polling queue count for each thread */
      cpu->polling_q_count++;
    }
  txvq->qid = q;
  rv = vnet_hw_if_set_rx_queue_mode (vnm, txvq->queue_index, txvq->mode);
  if (rv)
    vu_log_warn (vui, "unable to set rx mode for interface %d, "
		 "queue %d: rc=%d", vui->hw_if_index, q, rv);
  vnet_hw_if_update_runtime_data (vnm, vui->hw_if_index);
}

/** @brief Returns whether at least one TX and one RX vring are enabled */
static_always_inline int
vhost_user_intf_ready (vhost_user_intf_t * vui)
{
  int i, found[2] = { };	//RX + TX

  for (i = 0; i < vui->num_qid; i++)
    if (vui->vrings[i].started && vui->vrings[i].enabled)
      found[i & 1] = 1;

  return found[0] && found[1];
}

static_always_inline void
vhost_user_update_iface_state (vhost_user_intf_t * vui)
{
  /* if we have pointers to descriptor table, go up */
  int is_ready = vhost_user_intf_ready (vui);
  if (is_ready != vui->is_ready)
    {
      vu_log_debug (vui, "interface %d %s", vui->sw_if_index,
		    is_ready ? "ready" : "down");
      if (vui->admin_up)
	vnet_error_report (vnet_hw_interface_set_flags (
	  vnet_get_main (), vui->hw_if_index, is_ready ? VNET_HW_INTERFACE_FLAG_LINK_UP : 0));
      vui->is_ready = is_ready;
    }
}

static clib_error_t *
vhost_user_callfd_read_ready (clib_file_t * uf)
{
  __attribute__ ((unused)) int n;
  u8 buff[8];

  n = read (uf->file_descriptor, ((char *) &buff), 8);

  return 0;
}

static_always_inline void
vhost_user_thread_placement (vhost_user_intf_t * vui, u32 qid)
{
  if (qid & 1)			// RX is odd, TX is even
    {
      if (vui->vrings[qid].queue_index == ~0)
	vhost_user_rx_thread_placement (vui, qid);
    }
  else
    vhost_user_tx_thread_placement (vui, qid);
}

static clib_error_t *
vhost_user_kickfd_read_ready (clib_file_t * uf)
{
  __attribute__ ((unused)) ssize_t n;
  u8 buff[8];
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui =
    pool_elt_at_index (vum->vhost_user_interfaces, uf->private_data >> 8);
  u32 qid = uf->private_data & 0xff;
  u32 is_txq = qid & 1;
  vhost_user_vring_t *vq = &vui->vrings[qid];
  vnet_main_t *vnm = vnet_get_main ();

  n = read (uf->file_descriptor, buff, 8);
  vq->n_kicks++;

  if (is_txq && (vq->mode != VNET_HW_IF_RX_MODE_POLLING) &&
      vhost_user_intf_ready (vui))
    {
      vhost_cpu_t *cpu = vec_elt_at_index (vum->cpus, vq->thread_index);
      /*
       * If the thread has more than 1 queue and the other queue is in polling
       * mode, there is no need to trigger an interrupt
       */
      if (cpu->polling_q_count == 0)
	vnet_hw_if_rx_queue_set_int_pending (vnm, vq->queue_index);
    }

  return 0;
}

static_always_inline void
vhost_user_vring_init (vhost_user_intf_t * vui, u32 qid)
{
  vhost_user_vring_t *vring = &vui->vrings[qid];

  clib_memset (vring, 0, sizeof (*vring));
  vring->kickfd_idx = ~0;
  vring->callfd_idx = ~0;
  vring->errfd = -1;
  vring->qid = -1;
  vring->queue_index = ~0;
  vring->thread_index = ~0;
  vring->mode = VNET_HW_IF_RX_MODE_POLLING;

  clib_spinlock_init (&vring->vring_lock);
  if (vlib_num_workers () > 0)
    clib_spinlock_init (&vring->int_lock);

  /*
   * We have a bug with some qemu 2.5, and this may be a fix.
   * Feel like interpretation holy text, but this is from vhost-user.txt.
   * "
   * One queue pair is enabled initially. More queues are enabled
   * dynamically, by sending message VHOST_USER_SET_VRING_ENABLE.
   * "
   * Don't know who's right, but this is what DPDK does.
   */
  if (qid == 0 || qid == 1)
    vring->enabled = 1;
}

static_always_inline void
vhost_user_vring_close (vhost_user_intf_t * vui, u32 qid)
{
  vhost_user_vring_t *vring = &vui->vrings[qid];

  if (vring->kickfd_idx != ~0)
    {
      clib_file_t *uf = clib_file_get (&file_main, vring->kickfd_idx);
      clib_file_del (&file_main, uf);
      vring->kickfd_idx = ~0;
    }
  if (vring->callfd_idx != ~0)
    {
      clib_file_t *uf = clib_file_get (&file_main, vring->callfd_idx);
      clib_file_del (&file_main, uf);
      vring->callfd_idx = ~0;
    }
  if (vring->errfd != -1)
    {
      close (vring->errfd);
      vring->errfd = -1;
    }

  clib_spinlock_free (&vring->vring_lock);
  clib_spinlock_free (&vring->int_lock);

  // save the needed information in vrings prior to being wiped out
  u16 q = vui->vrings[qid].qid;
  u32 queue_index = vui->vrings[qid].queue_index;
  u32 mode = vui->vrings[qid].mode;
  clib_thread_index_t thread_index = vui->vrings[qid].thread_index;
  vhost_user_vring_init (vui, qid);
  vui->vrings[qid].qid = q;
  vui->vrings[qid].queue_index = queue_index;
  vui->vrings[qid].mode = mode;
  vui->vrings[qid].thread_index = thread_index;
}

static_always_inline void
vhost_user_if_disconnect (vhost_user_intf_t * vui)
{
  vnet_main_t *vnm = vnet_get_main ();
  int q;

  vnet_error_report (vnet_hw_interface_set_flags (vnm, vui->hw_if_index, 0));

  if (vui->clib_file_index != ~0)
    {
      clib_file_del_by_index (&file_main, vui->clib_file_index);
      vui->clib_file_index = ~0;
    }

  vui->is_ready = 0;

  FOR_ALL_VHOST_RX_TXQ (q, vui) { vhost_user_vring_close (vui, q); }

  unmap_all_mem_regions (vui);
  vhost_user_unmap_log (vui);
  vu_log_debug (vui, "interface ifindex %d disconnected", vui->sw_if_index);
}

void
vhost_user_set_operation_mode (vhost_user_intf_t *vui,
			       vhost_user_vring_t *txvq)
{
  if (vhost_user_is_packed_ring_supported (vui))
    {
      if (txvq->used_event)
	{
	  if (txvq->mode == VNET_HW_IF_RX_MODE_POLLING)
	    txvq->used_event->flags = VRING_EVENT_F_DISABLE;
	  else
	    txvq->used_event->flags = 0;
	}
    }
  else
    {
      if (txvq->used)
	{
	  if (txvq->mode == VNET_HW_IF_RX_MODE_POLLING)
	    txvq->used->flags = VRING_USED_F_NO_NOTIFY;
	  else
	    txvq->used->flags = 0;
	}
    }
}

static void
vhost_user_vring_grow (vhost_user_intf_t *vui, u32 q)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 i, new_max_q, old_max_q = vec_len (vui->vrings);

  if (q < vui->num_qid || q >= (VHOST_VRING_MAX_MQ_PAIR_SZ << 1))
    return;

  if (q >= old_max_q)
    {
      /*
       * Double the array size if it is less than 64 entries.
       * Slow down thereafter.
       */
      new_max_q = old_max_q;
      while (new_max_q <= q)
	new_max_q = (new_max_q < (VHOST_VRING_INIT_MQ_PAIR_SZ << 3)) ?
		      new_max_q << 1 :
		      new_max_q + (VHOST_VRING_INIT_MQ_PAIR_SZ << 2);
      if (new_max_q > (VHOST_VRING_MAX_MQ_PAIR_SZ << 1))
	new_max_q = (VHOST_VRING_MAX_MQ_PAIR_SZ << 1);

      /* sync with the worker threads, vrings may move due to realloc */
      vlib_worker_thread_barrier_sync (vm);
      vec_validate_aligned (vui->vrings, new_max_q - 1, CLIB_CACHE_LINE_BYTES);
      vlib_worker_thread_barrier_release (vm);

      for (i = old_max_q; i < vec_len (vui->vrings); i++)
	vhost_user_vring_init (vui, i);
    }

  /* grow vrings by pair (RX + TX) */
  vui->num_qid = (q & 1) ? (q + 1) : (q + 2);
}

static void
vhost_user_vring_sizes (vhost_user_intf_t *vui, vhost_user_vring_t *vq, uword *desc_sz,
			uword *used_sz, uword *avail_sz)
{
  uword n = vq->qsz_mask + 1;

  if (vhost_user_is_packed_ring_supported (vui))
    {
      *desc_sz = n * sizeof (vnet_virtio_vring_packed_desc_t);
      *used_sz = *avail_sz = sizeof (vnet_virtio_vring_desc_event_t);
    }
  else
    {
      *desc_sz = n * sizeof (vnet_virtio_vring_desc_t);
      *used_sz = sizeof (vnet_virtio_vring_used_t) + n * sizeof (vnet_virtio_vring_used_elem_t);
      *avail_sz = sizeof (vnet_virtio_vring_avail_t) + n * sizeof (u16);
    }
}

/* the rings are in the memory of the guest, find them again after the regions have changed */
static void
vhost_user_remap_vrings (vhost_user_intf_t *vui)
{
  u32 q;

  FOR_ALL_VHOST_RX_TXQ (q, vui)
  {
    if (vui->vrings[q].desc_user_addr && vui->vrings[q].used_user_addr &&
	vui->vrings[q].avail_user_addr)
      {
	uword desc_sz, used_sz, avail_sz;

	vhost_user_vring_sizes (vui, &vui->vrings[q], &desc_sz, &used_sz, &avail_sz);
	vui->vrings[q].desc = map_user_mem (vui, vui->vrings[q].desc_user_addr, desc_sz);
	vui->vrings[q].used = map_user_mem (vui, vui->vrings[q].used_user_addr, used_sz);
	vui->vrings[q].avail = map_user_mem (vui, vui->vrings[q].avail_user_addr, avail_sz);
      }
  }
}

static u32
vhost_user_msg_min_size (vhost_user_req_t req)
{
  switch (req)
    {
    case VHOST_USER_SET_FEATURES:
    case VHOST_USER_SET_VRING_CALL:
    case VHOST_USER_SET_VRING_KICK:
    case VHOST_USER_SET_VRING_ERR:
    case VHOST_USER_SET_PROTOCOL_FEATURES:
      return sizeof (u64);
    case VHOST_USER_SET_VRING_NUM:
    case VHOST_USER_SET_VRING_BASE:
    case VHOST_USER_GET_VRING_BASE:
    case VHOST_USER_SET_VRING_ENABLE:
      return sizeof (vhost_vring_state_t);
    case VHOST_USER_SET_VRING_ADDR:
      return sizeof (vhost_vring_addr_t);
    case VHOST_USER_SET_MEM_TABLE:
      return STRUCT_OFFSET_OF (vhost_user_memory_t, regions);
    case VHOST_USER_SET_LOG_BASE:
      return sizeof (vhost_user_log_t);
    case VHOST_USER_ADD_MEM_REG:
    case VHOST_USER_REM_MEM_REG:
      return sizeof (vhost_user_mem_reg_t);
    default:
      return 0;
    }
}

static clib_error_t *
vhost_user_socket_read (clib_file_t * uf)
{
  int n, i, j;
  int fd, number_of_fds = 0;
  int fds[VHOST_MEMORY_MAX_NREGIONS];
  vhost_user_msg_t msg;
  struct msghdr mh;
  struct iovec iov[1];
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;
  struct cmsghdr *cmsg;
  u8 q;
  clib_file_t template = { 0 };
  vnet_main_t *vnm = vnet_get_main ();
  vlib_main_t *vm = vlib_get_main ();

  vui = pool_elt_at_index (vum->vhost_user_interfaces, uf->private_data);

  char control[CMSG_SPACE (VHOST_MEMORY_MAX_NREGIONS * sizeof (int))];

  clib_memset (&mh, 0, sizeof (mh));
  clib_memset (control, 0, sizeof (control));

  for (i = 0; i < VHOST_MEMORY_MAX_NREGIONS; i++)
    fds[i] = -1;

  /* set the payload */
  iov[0].iov_base = (void *) &msg;
  iov[0].iov_len = VHOST_USER_MSG_HDR_SZ;

  mh.msg_iov = iov;
  mh.msg_iovlen = 1;
  mh.msg_control = control;
  mh.msg_controllen = sizeof (control);

  n = recvmsg (uf->file_descriptor, &mh, 0);

  if (n != VHOST_USER_MSG_HDR_SZ)
    {
      if (n == -1)
	{
	  vu_log_debug (vui, "recvmsg returned error %d %s", errno,
			strerror (errno));
	}
      else
	{
	  vu_log_debug (vui, "n (%d) != VHOST_USER_MSG_HDR_SZ (%d)",
			n, VHOST_USER_MSG_HDR_SZ);
	}
      goto close_socket;
    }

  if (mh.msg_flags & MSG_CTRUNC)
    {
      vu_log_debug (vui, "MSG_CTRUNC is set");
      goto close_socket;
    }

  cmsg = CMSG_FIRSTHDR (&mh);

  if (cmsg && (cmsg->cmsg_len > 0) && (cmsg->cmsg_level == SOL_SOCKET) &&
      (cmsg->cmsg_type == SCM_RIGHTS) &&
      (cmsg->cmsg_len - CMSG_LEN (0) <=
       VHOST_MEMORY_MAX_NREGIONS * sizeof (int)))
    {
      number_of_fds = (cmsg->cmsg_len - CMSG_LEN (0)) / sizeof (int);
      clib_memcpy_fast (fds, CMSG_DATA (cmsg), number_of_fds * sizeof (int));
    }

  /* version 1, no reply bit set */
  if ((msg.flags & 7) != 1)
    {
      vu_log_debug (vui, "malformed message received. closing socket");
      goto close_socket;
    }

  if (msg.size > sizeof (msg) - VHOST_USER_MSG_HDR_SZ ||
      msg.size < vhost_user_msg_min_size (msg.request))
    {
      vu_log_debug (vui, "invalid message size %u for request %u", msg.size, msg.request);
      goto close_socket;
    }

  {
    int rv;
    rv =
      read (uf->file_descriptor, ((char *) &msg) + VHOST_USER_MSG_HDR_SZ,
	    msg.size);
    if (rv < 0)
      {
	vu_log_debug (vui, "read failed %s", strerror (errno));
	goto close_socket;
      }
    else if (rv != msg.size)
      {
	vu_log_debug (vui, "message too short (read %dB should be %dB)", rv,
		      msg.size);
	goto close_socket;
      }
  }

  switch (msg.request)
    {
    case VHOST_USER_GET_FEATURES:
      msg.flags |= 4;
      msg.u64 = VIRTIO_FEATURE (VIRTIO_NET_F_MRG_RXBUF) |
	VIRTIO_FEATURE (VIRTIO_NET_F_CTRL_VQ) |
	VIRTIO_FEATURE (VIRTIO_F_ANY_LAYOUT) |
	VIRTIO_FEATURE (VIRTIO_RING_F_INDIRECT_DESC) |
	VIRTIO_FEATURE (VHOST_F_LOG_ALL) |
	VIRTIO_FEATURE (VIRTIO_NET_F_GUEST_ANNOUNCE) |
	VIRTIO_FEATURE (VIRTIO_NET_F_MQ) |
	VIRTIO_FEATURE (VHOST_USER_F_PROTOCOL_FEATURES) |
	VIRTIO_FEATURE (VIRTIO_F_VERSION_1);
      msg.u64 &= vui->feature_mask;

      if (vui->enable_event_idx)
	msg.u64 |= VIRTIO_FEATURE (VIRTIO_RING_F_EVENT_IDX);
      if (vui->enable_gso)
	msg.u64 |= FEATURE_VIRTIO_NET_F_HOST_GUEST_TSO_FEATURE_BITS;
      if (vui->enable_packed)
	msg.u64 |= VIRTIO_FEATURE (VIRTIO_F_RING_PACKED);
      if (vui->enable_in_order)
	msg.u64 |= VIRTIO_FEATURE (VIRTIO_F_IN_ORDER);

      msg.size = sizeof (msg.u64);
      vu_log_debug (vui, "if %d msg VHOST_USER_GET_FEATURES - reply "
		    "0x%016llx", vui->hw_if_index, msg.u64);
      n =
	send (uf->file_descriptor, &msg, VHOST_USER_MSG_HDR_SZ + msg.size, 0);
      if (n != (msg.size + VHOST_USER_MSG_HDR_SZ))
	{
	  vu_log_debug (vui, "could not send message response");
	  goto close_socket;
	}
      break;

    case VHOST_USER_SET_FEATURES:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_FEATURES features "
		    "0x%016llx", vui->hw_if_index, msg.u64);

      vui->features = msg.u64;

      if (vui->features &
	  (VIRTIO_FEATURE (VIRTIO_NET_F_MRG_RXBUF) |
	   VIRTIO_FEATURE (VIRTIO_F_VERSION_1)))
	vui->virtio_net_hdr_sz = 12;
      else
	vui->virtio_net_hdr_sz = 10;

      vui->is_any_layout =
	(vui->features & VIRTIO_FEATURE (VIRTIO_F_ANY_LAYOUT)) ? 1 : 0;

      ASSERT (vui->virtio_net_hdr_sz < VLIB_BUFFER_PRE_DATA_SIZE);
      if (vui->enable_gso &&
	  ((vui->features & FEATURE_VIRTIO_NET_F_HOST_GUEST_TSO_FEATURE_BITS)
	   == FEATURE_VIRTIO_NET_F_HOST_GUEST_TSO_FEATURE_BITS))
	{
	  vnet_hw_if_set_caps (vnm, vui->hw_if_index,
			       VNET_HW_IF_CAP_TCP_GSO |
				 VNET_HW_IF_CAP_TX_TCP_CKSUM |
				 VNET_HW_IF_CAP_TX_UDP_CKSUM);
	}
      else
	{
	  vnet_hw_if_unset_caps (vnm, vui->hw_if_index,
				 VNET_HW_IF_CAP_TCP_GSO |
				   VNET_HW_IF_CAP_L4_TX_CKSUM);
	}
      vnet_error_report (vnet_hw_interface_set_flags (vnm, vui->hw_if_index, 0));
      vui->is_ready = 0;
      vhost_user_update_iface_state (vui);
      break;

    case VHOST_USER_SET_MEM_TABLE:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_MEM_TABLE nregions %d",
		    vui->hw_if_index, msg.memory.nregions);

      if ((msg.memory.nregions < 1) ||
	  (msg.memory.nregions > VHOST_MEMORY_MAX_NREGIONS))
	{
	  vu_log_debug (vui, "number of mem regions must be between 1 and %d",
			VHOST_MEMORY_MAX_NREGIONS);
	  goto close_socket;
	}

      if (msg.memory.nregions != number_of_fds ||
	  msg.size < STRUCT_OFFSET_OF (vhost_user_memory_t, regions) +
		       msg.memory.nregions * sizeof (vhost_user_memory_region_t))
	{
	  vu_log_debug (vui, "each memory region must have FD and a "
			     "descriptor");
	  goto close_socket;
	}

      /* Do the mmap without barrier sync */
      void *region_mmap_addr[VHOST_MEMORY_MAX_NREGIONS];
      ssize_t region_map_sz[VHOST_MEMORY_MAX_NREGIONS];
      for (i = 0; i < msg.memory.nregions; i++)
	{
	  long page_sz = get_huge_page_size (fds[i]);

	  /* align size to page */
	  ssize_t map_sz = (msg.memory.regions[i].memory_size +
			    msg.memory.regions[i].mmap_offset +
			    page_sz - 1) & ~(page_sz - 1);

	  region_map_sz[i] = map_sz;
	  region_mmap_addr[i] = mmap (0, map_sz, PROT_READ | PROT_WRITE,
				      MAP_SHARED, fds[i], 0);
	  if (region_mmap_addr[i] == MAP_FAILED)
	    {
	      vu_log_err (vui, "failed to map memory. errno is %d", errno);
	      for (j = 0; j < i; j++)
		munmap (region_mmap_addr[j], region_map_sz[j]);
	      goto close_socket;
	    }
	  vu_log_debug (vui,
			"map memory region %d addr 0 len 0x%lx fd %d "
			"mapped 0x%lx page_sz 0x%lx",
			i, map_sz, fds[i], region_mmap_addr[i], page_sz);
	}

      vlib_worker_thread_barrier_sync (vm);
      unmap_all_mem_regions (vui);
      for (i = 0; i < msg.memory.nregions; i++)
	{
	  clib_memcpy_fast (&(vui->regions[i]), &msg.memory.regions[i],
			    sizeof (vhost_user_memory_region_t));

	  vui->region_mmap_addr[i] = region_mmap_addr[i];
	  vui->region_guest_addr_lo[i] = vui->regions[i].guest_phys_addr;
	  vui->region_guest_addr_hi[i] = vui->regions[i].guest_phys_addr +
	    vui->regions[i].memory_size;

	  vui->region_mmap_addr[i] += vui->regions[i].mmap_offset;
	  vui->region_mmap_fd[i] = fds[i];
	  fds[i] = -1;

	  vui->nregions++;
	}

      vhost_user_remap_vrings (vui);
      vlib_worker_thread_barrier_release (vm);
      break;

    case VHOST_USER_GET_MAX_MEM_SLOTS:
      msg.flags |= VHOST_USER_MSG_FLAGS_REPLY;
      msg.u64 = VHOST_USER_MAX_MEM_SLOTS;
      msg.size = sizeof (msg.u64);
      vu_log_debug (vui, "if %d msg VHOST_USER_GET_MAX_MEM_SLOTS - reply %llu", vui->hw_if_index,
		    msg.u64);
      n = send (uf->file_descriptor, &msg, VHOST_USER_MSG_HDR_SZ + msg.size, 0);
      if (n != (msg.size + VHOST_USER_MSG_HDR_SZ))
	{
	  vu_log_debug (vui, "could not send message response");
	  goto close_socket;
	}
      break;

    case VHOST_USER_ADD_MEM_REG:
      {
	vhost_user_memory_region_t *r = &msg.mem_reg.region;
	void *addr;
	ssize_t map_sz;
	long page_sz;

	vu_log_debug (vui, "if %d msg VHOST_USER_ADD_MEM_REG gpa 0x%llx size 0x%llx",
		      vui->hw_if_index, r->guest_phys_addr, r->memory_size);

	if (number_of_fds != 1 || vui->nregions >= VHOST_USER_MAX_MEM_SLOTS ||
	    r->memory_size == 0 || r->guest_phys_addr + r->memory_size < r->guest_phys_addr)
	  {
	    vu_log_debug (vui, "invalid VHOST_USER_ADD_MEM_REG: %d fds, %u regions", number_of_fds,
			  vui->nregions);
	    goto close_socket;
	  }

	page_sz = get_huge_page_size (fds[0]);
	map_sz = (r->memory_size + r->mmap_offset + page_sz - 1) & ~(page_sz - 1);
	addr = mmap (0, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
	if (addr == MAP_FAILED)
	  {
	    vu_log_err (vui, "failed to map memory. errno is %d", errno);
	    goto close_socket;
	  }

	vlib_worker_thread_barrier_sync (vm);
	i = vui->nregions++;
	vui->regions[i] = *r;
	vui->region_mmap_addr[i] = addr + r->mmap_offset;
	vui->region_guest_addr_lo[i] = r->guest_phys_addr;
	vui->region_guest_addr_hi[i] = r->guest_phys_addr + r->memory_size;
	vui->region_mmap_fd[i] = fds[0];
	fds[0] = -1;
	vhost_user_remap_vrings (vui);
	vlib_worker_thread_barrier_release (vm);
      }
      break;

    case VHOST_USER_REM_MEM_REG:
      {
	vhost_user_memory_region_t *r = &msg.mem_reg.region;

	vu_log_debug (vui, "if %d msg VHOST_USER_REM_MEM_REG gpa 0x%llx size 0x%llx",
		      vui->hw_if_index, r->guest_phys_addr, r->memory_size);

	for (i = 0; i < vui->nregions; i++)
	  if (vui->regions[i].guest_phys_addr == r->guest_phys_addr &&
	      vui->regions[i].userspace_addr == r->userspace_addr &&
	      vui->regions[i].memory_size == r->memory_size)
	    break;

	if (i == vui->nregions)
	  {
	    vu_log_debug (vui, "VHOST_USER_REM_MEM_REG: no such region");
	    goto close_socket;
	  }

	vlib_worker_thread_barrier_sync (vm);
	{
	  long page_sz = get_huge_page_size (vui->region_mmap_fd[i]);
	  ssize_t map_sz =
	    (vui->regions[i].memory_size + vui->regions[i].mmap_offset + page_sz - 1) &
	    ~(page_sz - 1);

	  munmap (vui->region_mmap_addr[i] - vui->regions[i].mmap_offset, map_sz);
	  close (vui->region_mmap_fd[i]);
	}
	/* the last region takes the place, the lookup wants them without holes */
	vui->nregions--;
	if (i != vui->nregions)
	  {
	    vui->regions[i] = vui->regions[vui->nregions];
	    vui->region_mmap_addr[i] = vui->region_mmap_addr[vui->nregions];
	    vui->region_guest_addr_lo[i] = vui->region_guest_addr_lo[vui->nregions];
	    vui->region_guest_addr_hi[i] = vui->region_guest_addr_hi[vui->nregions];
	    vui->region_mmap_fd[i] = vui->region_mmap_fd[vui->nregions];
	  }
	vui->region_guest_addr_lo[vui->nregions] = 0;
	vui->region_guest_addr_hi[vui->nregions] = 0;
	vhost_user_remap_vrings (vui);
	vlib_worker_thread_barrier_release (vm);
      }
      break;

    case VHOST_USER_SET_VRING_NUM:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_VRING_NUM idx %d num %d",
		    vui->hw_if_index, msg.state.index, msg.state.num);
      vhost_user_vring_grow (vui, msg.state.index);

      if ((msg.state.num > 32768) ||	/* maximum ring size is 32768 */
	  (msg.state.num == 0) ||	/* it cannot be zero */
	  ((msg.state.num - 1) & msg.state.num) ||	/* must be power of 2 */
	  (msg.state.index >= vui->num_qid))
	{
	  vu_log_debug (vui, "invalid VHOST_USER_SET_VRING_NUM: msg.state.num"
			" %d, msg.state.index %d, curruent max q %d",
			msg.state.num, msg.state.index, vui->num_qid);
	  goto close_socket;
	}
      vui->vrings[msg.state.index].qsz_mask = msg.state.num - 1;
      break;

    case VHOST_USER_SET_VRING_ADDR:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_VRING_ADDR idx %d",
		    vui->hw_if_index, msg.state.index);
      vhost_user_vring_grow (vui, msg.state.index);

      if (msg.state.index >= vui->num_qid)
	{
	  vu_log_debug (vui, "invalid vring index VHOST_USER_SET_VRING_ADDR:"
			" %u >= %u", msg.state.index, vui->num_qid);
	  goto close_socket;
	}

      if (msg.size < sizeof (msg.addr))
	{
	  vu_log_debug (vui, "vhost message is too short (%d < %lu)", msg.size, sizeof (msg.addr));
	  goto close_socket;
	}

      uword desc_sz, used_sz, avail_sz;

      vhost_user_vring_sizes (vui, &vui->vrings[msg.state.index], &desc_sz, &used_sz, &avail_sz);

      vnet_virtio_vring_desc_t *desc = map_user_mem (vui, msg.addr.desc_user_addr, desc_sz);
      vnet_virtio_vring_used_t *used = map_user_mem (vui, msg.addr.used_user_addr, used_sz);
      vnet_virtio_vring_avail_t *avail = map_user_mem (vui, msg.addr.avail_user_addr, avail_sz);

      if ((desc == NULL) || (used == NULL) || (avail == NULL))
	{
	  vu_log_debug (vui, "failed to map user memory for hw_if_index %d",
			vui->hw_if_index);
	  goto close_socket;
	}

      vui->vrings[msg.state.index].desc_user_addr = msg.addr.desc_user_addr;
      vui->vrings[msg.state.index].used_user_addr = msg.addr.used_user_addr;
      vui->vrings[msg.state.index].avail_user_addr = msg.addr.avail_user_addr;

      vlib_worker_thread_barrier_sync (vm);
      vui->vrings[msg.state.index].desc = desc;
      vui->vrings[msg.state.index].used = used;
      vui->vrings[msg.state.index].avail = avail;

      vui->vrings[msg.state.index].log_guest_addr = msg.addr.log_guest_addr;
      vui->vrings[msg.state.index].log_used =
	(msg.addr.flags & (1 << VHOST_VRING_F_LOG)) ? 1 : 0;

      /* Spec says: If VHOST_USER_F_PROTOCOL_FEATURES has not been negotiated,
         the ring is initialized in an enabled state. */
      if (!(vui->features & VIRTIO_FEATURE (VHOST_USER_F_PROTOCOL_FEATURES)))
	vui->vrings[msg.state.index].enabled = 1;

      /*
       * A packed ring has no used index in the ring memory, used points to
       * the event suppression area, the position comes from SET_VRING_BASE.
       */
      if (!vhost_user_is_packed_ring_supported (vui))
	{
	  vui->vrings[msg.state.index].last_used_idx = vui->vrings[msg.state.index].last_avail_idx =
	    vui->vrings[msg.state.index].used->idx;
	  vui->vrings[msg.state.index].last_kick = vui->vrings[msg.state.index].last_used_idx;
	}

      /* tell driver that we want interrupts or not */
      vhost_user_set_operation_mode (vui, &vui->vrings[msg.state.index]);
      vlib_worker_thread_barrier_release (vm);
      vhost_user_update_iface_state (vui);
      break;

    case VHOST_USER_SET_OWNER:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_OWNER", vui->hw_if_index);
      break;

    case VHOST_USER_RESET_OWNER:
      vu_log_debug (vui, "if %d msg VHOST_USER_RESET_OWNER",
		    vui->hw_if_index);
      break;

    case VHOST_USER_SET_VRING_CALL:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_VRING_CALL %llu", vui->hw_if_index, msg.u64);

      q = (u8) (msg.u64 & 0xFF);
      vhost_user_vring_grow (vui, q);

      /* if there is old fd, delete and close it */
      if (vui->vrings[q].callfd_idx != ~0)
	{
	  clib_file_t *uf = clib_file_get (&file_main, vui->vrings[q].callfd_idx);
	  clib_file_del (&file_main, uf);
	  vui->vrings[q].callfd_idx = ~0;
	}

      if (!(msg.u64 & VHOST_USER_VRING_NOFD_MASK))
	{
	  if (number_of_fds != 1)
	    {
	      vu_log_debug (vui, "More than one fd received !");
	      goto close_socket;
	    }

	  template.read_function = vhost_user_callfd_read_ready;
	  template.file_descriptor = fds[0];
	  template.private_data =
	    ((vui - vhost_user_main.vhost_user_interfaces) << 8) + q;
	  template.description = format (0, "vhost user");
	  vui->vrings[q].callfd_idx = clib_file_add (&file_main, &template);
	  fds[0] = -1;
	}
      else
	vui->vrings[q].callfd_idx = ~0;
      break;

    case VHOST_USER_SET_VRING_KICK:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_VRING_KICK %llu", vui->hw_if_index, msg.u64);

      q = (u8) (msg.u64 & 0xFF);
      vhost_user_vring_grow (vui, q);
      if (q >= vui->num_qid)
	{
	  vu_log_debug (vui, "invalid vring index VHOST_USER_SET_VRING_KICK:"
			" %u >= %u", q, vui->num_qid);
	  goto close_socket;
	}

      if (vui->vrings[q].kickfd_idx != ~0)
	{
	  clib_file_t *uf =
	    clib_file_get (&file_main, vui->vrings[q].kickfd_idx);
	  clib_file_del (&file_main, uf);
	  vui->vrings[q].kickfd_idx = ~0;
	}

      if (!(msg.u64 & VHOST_USER_VRING_NOFD_MASK))
	{
	  if (number_of_fds != 1)
	    {
	      vu_log_debug (vui, "More than one fd received !");
	      goto close_socket;
	    }

	  template.read_function = vhost_user_kickfd_read_ready;
	  template.file_descriptor = fds[0];
	  template.private_data =
	    (((uword) (vui - vhost_user_main.vhost_user_interfaces)) << 8) +
	    q;
	  vui->vrings[q].kickfd_idx = clib_file_add (&file_main, &template);
	  fds[0] = -1;
	  if (!vui->vrings[q].started)
	    {
	      vui->vrings[q].started = 1;
	      vhost_user_thread_placement (vui, q);
	    }
	  if (q & 1)
	    vnet_hw_if_set_rx_queue_file_index (vnm, vui->vrings[q].queue_index,
						vui->vrings[q].kickfd_idx);
	}
      else
	{
	  //When no kickfd is set, the queue is initialized as started
	  vui->vrings[q].kickfd_idx = ~0;
	  vui->vrings[q].started = 1;
	  vhost_user_thread_placement (vui, q);
	}
      vhost_user_update_iface_state (vui);
      break;

    case VHOST_USER_SET_VRING_ERR:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_VRING_ERR %llu", vui->hw_if_index, msg.u64);

      q = (u8) (msg.u64 & 0xFF);
      vhost_user_vring_grow (vui, q);
      if (q >= vui->num_qid)
	{
	  vu_log_debug (vui, "invalid vring index VHOST_USER_SET_VRING_ERR:"
			" %u >= %u", q, vui->num_qid);
	  goto close_socket;
	}

      if (vui->vrings[q].errfd != -1)
	close (vui->vrings[q].errfd);

      if (!(msg.u64 & VHOST_USER_VRING_NOFD_MASK))
	{
	  if (number_of_fds != 1)
	    goto close_socket;

	  vui->vrings[q].errfd = fds[0];
	  fds[0] = -1;
	}
      else
	vui->vrings[q].errfd = -1;
      break;

    case VHOST_USER_SET_VRING_BASE:
      vu_log_debug (vui,
		    "if %d msg VHOST_USER_SET_VRING_BASE idx %d num 0x%x",
		    vui->hw_if_index, msg.state.index, msg.state.num);
      vhost_user_vring_grow (vui, msg.state.index);
      if (msg.state.index >= vui->num_qid)
	{
	  vu_log_debug (vui, "invalid vring index VHOST_USER_SET_VRING_ADDR:"
			" %u >= %u", msg.state.index, vui->num_qid);
	  goto close_socket;
	}
      vlib_worker_thread_barrier_sync (vm);
      vui->vrings[msg.state.index].last_avail_idx = msg.state.num;
      if (vhost_user_is_packed_ring_supported (vui))
	{
	  /*
	   *  0                   1                   2                   3
	   *  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
	   * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	   * |    last avail idx           | |     last used idx           | |
	   * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	   *                                ^                               ^
	   *                                |                               |
	   *                         avail wrap counter       used wrap counter
	   */
	  /* last avail idx at bit 0-14. */
	  vui->vrings[msg.state.index].last_avail_idx =
	    msg.state.num & 0x7fff;
	  /* avail wrap counter at bit 15 */
	  vui->vrings[msg.state.index].avail_wrap_counter =
	    ! !(msg.state.num & (1 << 15));

	  /*
	   * Although last_used_idx is passed in the upper 16 bits in qemu
	   * implementation, in practice, last_avail_idx and last_used_idx are
	   * usually the same. As a result, DPDK does not bother to pass us
	   * last_used_idx. The spec is not clear on thex coding. I figured it
	   * out by reading the qemu code. So let's just read last_avail_idx
	   * and set last_used_idx equals to last_avail_idx.
	   */
	  vui->vrings[msg.state.index].last_used_idx =
	    vui->vrings[msg.state.index].last_avail_idx;
	  vui->vrings[msg.state.index].last_kick =
	    vui->vrings[msg.state.index].last_used_idx;
	  vui->vrings[msg.state.index].used_wrap_counter =
	    vui->vrings[msg.state.index].avail_wrap_counter;

	  if (vui->vrings[msg.state.index].avail_wrap_counter == 1)
	    vui->vrings[msg.state.index].avail_wrap_counter =
	      VRING_DESC_F_AVAIL;
	}
      else if (vui->vrings[msg.state.index].used)
	{
	  u16 used_idx = vui->vrings[msg.state.index].used->idx;

	  if (msg.state.num != used_idx)
	    vu_log_debug (vui, "vring %u base %u, resuming from used idx %u", msg.state.index,
			  msg.state.num, used_idx);
	  vui->vrings[msg.state.index].last_avail_idx = used_idx;
	}
      vlib_worker_thread_barrier_release (vm);
      break;

    case VHOST_USER_GET_VRING_BASE:
      if (msg.state.index >= vui->num_qid)
	{
	  vu_log_debug (vui, "invalid vring index VHOST_USER_GET_VRING_BASE:"
			" %u >= %u", msg.state.index, vui->num_qid);
	  goto close_socket;
	}

      /* protection is needed to prevent rx/tx from changing last_avail_idx */
      vlib_worker_thread_barrier_sync (vm);
      /*
       * Copy last_avail_idx from the vring before closing it because
       * closing the vring also initializes the vring last_avail_idx
       */
      msg.state.num = vui->vrings[msg.state.index].last_avail_idx;
      if (vhost_user_is_packed_ring_supported (vui))
	{
	  msg.state.num =
	    (vui->vrings[msg.state.index].last_avail_idx & 0x7fff) |
	    (! !vui->vrings[msg.state.index].avail_wrap_counter << 15);
	  msg.state.num |=
	    ((vui->vrings[msg.state.index].last_used_idx & 0x7fff) |
	     (! !vui->vrings[msg.state.index].used_wrap_counter << 15)) << 16;
	}
      msg.flags |= 4;
      msg.size = sizeof (msg.state);

      /*
       * Spec says: Client must [...] stop ring upon receiving
       * VHOST_USER_GET_VRING_BASE
       */
      vhost_user_vring_close (vui, msg.state.index);
      if (!(msg.state.index & 1))
	vhost_user_tx_place_threads (vui);
      vlib_worker_thread_barrier_release (vm);
      vu_log_debug (vui,
		    "if %d msg VHOST_USER_GET_VRING_BASE idx %d num 0x%x",
		    vui->hw_if_index, msg.state.index, msg.state.num);
      n =
	send (uf->file_descriptor, &msg, VHOST_USER_MSG_HDR_SZ + msg.size, 0);
      if (n != (msg.size + VHOST_USER_MSG_HDR_SZ))
	{
	  vu_log_debug (vui, "could not send message response");
	  goto close_socket;
	}
      vhost_user_update_iface_state (vui);
      break;

    case VHOST_USER_NONE:
      vu_log_debug (vui, "if %d msg VHOST_USER_NONE", vui->hw_if_index);
      break;

    case VHOST_USER_SET_LOG_BASE:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_LOG_BASE",
		    vui->hw_if_index);

      if (msg.size != sizeof (msg.log))
	{
	  vu_log_debug (vui,
			"invalid msg size for VHOST_USER_SET_LOG_BASE:"
			" %d instead of %lu",
			msg.size, sizeof (msg.log));
	  goto close_socket;
	}

      if (!(vui->protocol_features & (1 << VHOST_USER_PROTOCOL_F_LOG_SHMFD)))
	{
	  vu_log_debug (vui, "VHOST_USER_PROTOCOL_F_LOG_SHMFD not set but "
			"VHOST_USER_SET_LOG_BASE received");
	  goto close_socket;
	}

      if (number_of_fds != 1)
	{
	  vu_log_debug (vui, "VHOST_USER_SET_LOG_BASE requires one fd");
	  goto close_socket;
	}

      fd = fds[0];
      /* align size to page */
      long page_sz = get_huge_page_size (fd);
      ssize_t map_sz =
	(msg.log.size + msg.log.offset + page_sz - 1) & ~(page_sz - 1);

      void *log_base_addr = mmap (0, map_sz, PROT_READ | PROT_WRITE,
				  MAP_SHARED, fd, 0);

      vu_log_debug (vui, "map log region addr 0 len 0x%lx off 0x%lx fd %d "
		    "mapped 0x%lx", map_sz, msg.log.offset, fd,
		    log_base_addr);

      if (log_base_addr == MAP_FAILED)
	{
	  vu_log_err (vui, "failed to map memory. errno is %d", errno);
	  goto close_socket;
	}

      vlib_worker_thread_barrier_sync (vm);
      vhost_user_unmap_log (vui);
      vui->log_map_addr = log_base_addr;
      vui->log_map_sz = map_sz;
      vui->log_base_addr = log_base_addr + msg.log.offset;
      vui->log_size = msg.log.size;
      vlib_worker_thread_barrier_release (vm);

      msg.flags |= 4;
      msg.size = sizeof (msg.u64);
      n =
	send (uf->file_descriptor, &msg, VHOST_USER_MSG_HDR_SZ + msg.size, 0);
      if (n != (msg.size + VHOST_USER_MSG_HDR_SZ))
	{
	  vu_log_debug (vui, "could not send message response");
	  goto close_socket;
	}
      break;

    case VHOST_USER_SET_LOG_FD:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_LOG_FD", vui->hw_if_index);
      break;

    case VHOST_USER_GET_PROTOCOL_FEATURES:
      msg.flags |= 4;
      msg.u64 = VHOST_USER_PROTOCOL_FEATURES;
      msg.size = sizeof (msg.u64);
      vu_log_debug (vui, "if %d msg VHOST_USER_GET_PROTOCOL_FEATURES - "
		    "reply 0x%016llx", vui->hw_if_index, msg.u64);
      n =
	send (uf->file_descriptor, &msg, VHOST_USER_MSG_HDR_SZ + msg.size, 0);
      if (n != (msg.size + VHOST_USER_MSG_HDR_SZ))
	{
	  vu_log_debug (vui, "could not send message response");
	  goto close_socket;
	}
      break;

    case VHOST_USER_SET_PROTOCOL_FEATURES:
      vu_log_debug (vui, "if %d msg VHOST_USER_SET_PROTOCOL_FEATURES "
		    "features 0x%016llx", vui->hw_if_index, msg.u64);
      vui->protocol_features = msg.u64;
      break;

    case VHOST_USER_GET_QUEUE_NUM:
      msg.flags |= 4;
      msg.u64 = VHOST_VRING_MAX_MQ_PAIR_SZ;
      msg.size = sizeof (msg.u64);
      vu_log_debug (vui, "if %d msg VHOST_USER_GET_QUEUE_NUM - reply %llu", vui->hw_if_index,
		    msg.u64);
      n =
	send (uf->file_descriptor, &msg, VHOST_USER_MSG_HDR_SZ + msg.size, 0);
      if (n != (msg.size + VHOST_USER_MSG_HDR_SZ))
	{
	  vu_log_debug (vui, "could not send message response");
	  goto close_socket;
	}
      break;

    case VHOST_USER_SET_VRING_ENABLE:
      vu_log_debug (vui, "if %d VHOST_USER_SET_VRING_ENABLE: %s queue %d",
		    vui->hw_if_index, msg.state.num ? "enable" : "disable",
		    msg.state.index);
      if (msg.state.index >= vui->num_qid)
	{
	  vu_log_debug (vui, "invalid vring idx VHOST_USER_SET_VRING_ENABLE:"
			" %u >= %u", msg.state.index, vui->num_qid);
	  goto close_socket;
	}

      vui->vrings[msg.state.index].enabled = msg.state.num;
      vhost_user_thread_placement (vui, msg.state.index);
      vhost_user_update_iface_state (vui);
      break;

    default:
      vu_log_debug (vui, "unknown vhost-user message %d received. "
		    "closing socket", msg.request);
      goto close_socket;
    }

  /* the messages with a reply of their own have it sent already */
  if ((msg.flags & VHOST_USER_MSG_FLAGS_NEED_REPLY) && !(msg.flags & VHOST_USER_MSG_FLAGS_REPLY) &&
      (vui->protocol_features & (1ULL << VHOST_USER_PROTOCOL_F_REPLY_ACK)))
    {
      msg.flags = (msg.flags & ~VHOST_USER_MSG_FLAGS_NEED_REPLY) | VHOST_USER_MSG_FLAGS_REPLY;
      msg.size = sizeof (msg.u64);
      msg.u64 = 0;
      n = send (uf->file_descriptor, &msg, VHOST_USER_MSG_HDR_SZ + msg.size, 0);
      if (n != (msg.size + VHOST_USER_MSG_HDR_SZ))
	{
	  vu_log_debug (vui, "could not send the reply ack");
	  goto close_socket;
	}
    }

  for (i = 0; i < VHOST_MEMORY_MAX_NREGIONS; i++)
    if (fds[i] != -1)
      close (fds[i]);

  return 0;

close_socket:
  for (i = 0; i < VHOST_MEMORY_MAX_NREGIONS; i++)
    if (fds[i] != -1)
      close (fds[i]);

  vlib_worker_thread_barrier_sync (vm);
  vhost_user_if_disconnect (vui);
  vlib_worker_thread_barrier_release (vm);
  vhost_user_update_iface_state (vui);
  return 0;
}

static clib_error_t *
vhost_user_socket_error (clib_file_t * uf)
{
  vlib_main_t *vm = vlib_get_main ();
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui =
    pool_elt_at_index (vum->vhost_user_interfaces, uf->private_data);

  vu_log_debug (vui, "socket error on if %d", vui->sw_if_index);
  vlib_worker_thread_barrier_sync (vm);
  vhost_user_if_disconnect (vui);
  vlib_worker_thread_barrier_release (vm);
  return 0;
}

static clib_error_t *
vhost_user_socksvr_accept_ready (clib_file_t * uf)
{
  int client_fd, client_len;
  struct sockaddr_un client;
  clib_file_t template = { 0 };
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;

  vui = pool_elt_at_index (vum->vhost_user_interfaces, uf->private_data);

  client_len = sizeof (client);
  client_fd = accept (uf->file_descriptor,
		      (struct sockaddr *) &client,
		      (socklen_t *) & client_len);

  if (client_fd < 0)
    return clib_error_return_unix (0, "accept");

  if (vui->clib_file_index != ~0)
    {
      vu_log_debug (vui, "Close client socket for vhost interface %d, fd %d",
		    vui->sw_if_index, UNIX_GET_FD (vui->clib_file_index));
      clib_file_del_by_index (&file_main, vui->clib_file_index);
    }

  vu_log_debug (vui, "New client socket for vhost interface %d, fd %d",
		vui->sw_if_index, client_fd);
  template.read_function = vhost_user_socket_read;
  template.error_function = vhost_user_socket_error;
  template.file_descriptor = client_fd;
  template.private_data = vui - vhost_user_main.vhost_user_interfaces;
  template.description = format (0, "vhost interface %d", vui->sw_if_index);
  vui->clib_file_index = clib_file_add (&file_main, &template);
  vui->num_qid = 2;
  return 0;
}

static clib_error_t *
vhost_user_init (vlib_main_t * vm)
{
  vhost_user_main_t *vum = &vhost_user_main;
  vlib_thread_main_t *tm = vlib_get_thread_main ();

  vum->log_default = vlib_log_register_class ("vhost-user", 0);

  vum->coalesce_frames = 32;
  vum->coalesce_time = 1e-3;

  vec_validate (vum->cpus, tm->n_vlib_mains - 1);

  vhost_cpu_t *cpu;
  vec_foreach (cpu, vum->cpus)
  {
    /* This is actually not necessary as validate already zeroes it
     * Just keeping the loop here for later because I am lazy. */
    cpu->rx_buffers_len = 0;
  }

  vum->random = random_default_seed ();

  mhash_init_c_string (&vum->if_index_by_sock_name, sizeof (uword));

  return 0;
}

VLIB_INIT_FUNCTION (vhost_user_init) =
{
  .runs_after = VLIB_INITS("ip4_init"),
};

static uword
vhost_user_send_interrupt_process (vlib_main_t * vm,
				   vlib_node_runtime_t * rt, vlib_frame_t * f)
{
  vhost_user_intf_t *vui;
  f64 timeout = 3153600000.0 /* 100 years */ ;
  uword event_type, *event_data = 0;
  vhost_user_main_t *vum = &vhost_user_main;
  u16 qid;
  f64 now, poll_time_remaining;
  f64 next_timeout;
  u8 stop_timer = 0;

  while (1)
    {
      poll_time_remaining =
	vlib_process_wait_for_event_or_clock (vm, timeout);
      event_type = vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      /*
       * Use the remaining timeout if it is less than coalesce time to avoid
       * resetting the existing timer in the middle of expiration
       */
      timeout = poll_time_remaining;
      if (vlib_process_suspend_time_is_zero (timeout) ||
	  (timeout > vum->coalesce_time))
	timeout = vum->coalesce_time;

      now = vlib_time_now (vm);
      switch (event_type)
	{
	case VHOST_USER_EVENT_STOP_TIMER:
	  stop_timer = 1;
	  break;

	case VHOST_USER_EVENT_START_TIMER:
	  stop_timer = 0;
	  timeout = 1e-3;
	  if (!vlib_process_suspend_time_is_zero (poll_time_remaining))
	    break;
	  /* fall through */

	case ~0:
	  pool_foreach (vui, vum->vhost_user_interfaces) {
	      next_timeout = timeout;
	      FOR_ALL_VHOST_RX_TXQ (qid, vui)
	      {
		u32 is_rxq = (qid & 1) == 0;
		vhost_user_vring_t *vq = &vui->vrings[qid];

		if (vq->started == 0)
		  continue;
		if (is_rxq)
		  clib_spinlock_lock_if_init (&vq->int_lock);
		if (vq->n_since_last_int)
		  {
		    if (now >= vq->int_deadline)
		      {
			vhost_user_reset_int (vm, vq);
			clib_spinlock_unlock_if_init (&vq->int_lock);
			vhost_user_send_call (vm, vui, vq);
		      }
		    else
		      next_timeout = vq->int_deadline - now;
		  }
		clib_spinlock_unlock_if_init (&vq->int_lock);

		if ((next_timeout < timeout) && (next_timeout > 0.0))
		  timeout = next_timeout;
	      }
	  }
	  break;

	default:
	  clib_warning ("BUG: unhandled event type %wd", event_type);
	  break;
	}
      /* No less than 1 millisecond */
      if (timeout < 1e-3)
	timeout = 1e-3;
      if (stop_timer)
	timeout = 3153600000.0;
    }
  return 0;
}

VLIB_REGISTER_NODE (vhost_user_send_interrupt_node) = {
    .function = vhost_user_send_interrupt_process,
    .type = VLIB_NODE_TYPE_PROCESS,
    .name = "vhost-user-send-interrupt-process",
};

static uword
vhost_user_process (vlib_main_t * vm,
		    vlib_node_runtime_t * rt, vlib_frame_t * f)
{
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;
  struct sockaddr_un sun;
  int sockfd;
  clib_file_t template = { 0 };
  f64 timeout = 3153600000.0 /* 100 years */ ;
  uword *event_data = 0;

  sockfd = -1;
  sun.sun_family = AF_UNIX;
  template.read_function = vhost_user_socket_read;
  template.error_function = vhost_user_socket_error;

  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, timeout);
      vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      timeout = 3.0;

      pool_foreach (vui, vum->vhost_user_interfaces) {

	  if (vui->unix_server_index == ~0) { //Nothing to do for server sockets
	      if (vui->clib_file_index == ~0)
		{
		  if ((sockfd < 0) &&
		      ((sockfd = socket (AF_UNIX, SOCK_STREAM, 0)) < 0))
		    {
		      /*
		       * 1st time error or new error for this interface,
		       * spit out the message and record the error
		       */
		      if (!vui->sock_errno || (vui->sock_errno != errno))
			{
			  clib_unix_warning
			    ("Error: Could not open unix socket for %s",
			     vui->sock_filename);
			  vui->sock_errno = errno;
			}
		      continue;
		    }

		  /* try to connect */
		  strncpy (sun.sun_path, (char *) vui->sock_filename,
			   sizeof (sun.sun_path) - 1);
		  sun.sun_path[sizeof (sun.sun_path) - 1] = 0;

		  /* Avoid hanging VPP if the other end does not accept */
		  if (fcntl(sockfd, F_SETFL, O_NONBLOCK) < 0)
                      clib_unix_warning ("fcntl");

		  if (connect (sockfd, (struct sockaddr *) &sun,
			       sizeof (struct sockaddr_un)) == 0)
		    {
		      /* Set the socket to blocking as it was before */
                      if (fcntl(sockfd, F_SETFL, 0) < 0)
                        clib_unix_warning ("fcntl2");

		      vui->sock_errno = 0;
		      template.file_descriptor = sockfd;
		      template.private_data =
			  vui - vhost_user_main.vhost_user_interfaces;
		      template.description = format (0, "vhost user process");
		      vui->clib_file_index = clib_file_add (&file_main, &template);
		      vui->num_qid = 2;

		      /* This sockfd is considered consumed */
		      sockfd = -1;
		    }
		  else
		    {
		      vui->sock_errno = errno;
		    }
		}
	      else
		{
		  /* check if socket is alive */
		  int error = 0;
		  socklen_t len = sizeof (error);
		  int fd = UNIX_GET_FD(vui->clib_file_index);
		  int retval =
		      getsockopt (fd, SOL_SOCKET, SO_ERROR, &error, &len);

		  if (retval)
		    {
		      vu_log_debug (vui, "getsockopt returned %d", retval);
		      vhost_user_if_disconnect (vui);
		    }
		}
	  }
      }
    }
  return 0;
}

VLIB_REGISTER_NODE (vhost_user_process_node,static) = {
    .function = vhost_user_process,
    .type = VLIB_NODE_TYPE_PROCESS,
    .name = "vhost-user-process",
};

/**
 * Disables and reset interface structure.
 * It can then be either init again, or removed from used interfaces.
 */
static void
vhost_user_term_if (vhost_user_intf_t * vui)
{
  int q;
  vhost_user_main_t *vum = &vhost_user_main;

  // disconnect interface sockets
  vhost_user_if_disconnect (vui);
  vhost_user_update_gso_interface_count (vui, 0 /* delete */ );
  vhost_user_update_iface_state (vui);

  for (q = 0; q < vec_len (vui->vrings); q++)
    {
      clib_spinlock_free (&vui->vrings[q].vring_lock);
      clib_spinlock_free (&vui->vrings[q].int_lock);
    }

  if (vui->unix_server_index != ~0)
    {
      //Close server socket
      clib_file_t *uf = clib_file_get (&file_main, vui->unix_server_index);
      clib_file_del (&file_main, uf);
      vui->unix_server_index = ~0;
      unlink (vui->sock_filename);
    }

  mhash_unset (&vum->if_index_by_sock_name, vui->sock_filename,
	       &vui->if_index);
}

int
vhost_user_delete_if (vnet_main_t * vnm, vlib_main_t * vm, u32 sw_if_index)
{
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;
  int rv = 0;
  vnet_hw_interface_t *hwif;
  u16 qid;

  if (!
      (hwif =
       vnet_get_sup_hw_interface_api_visible_or_null (vnm, sw_if_index))
      || hwif->dev_class_index != vhost_user_device_class.index)
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  vui = pool_elt_at_index (vum->vhost_user_interfaces, hwif->dev_instance);

  vu_log_debug (vui, "Deleting vhost-user interface %s (instance %d)",
		hwif->name, hwif->dev_instance);

  FOR_ALL_VHOST_TXQ (qid, vui)
  {
    vhost_user_vring_t *txvq = &vui->vrings[qid];

    if ((txvq->mode == VNET_HW_IF_RX_MODE_POLLING) &&
	(txvq->thread_index != CLIB_INVALID_THREAD_INDEX))
      {
	vhost_cpu_t *cpu = vec_elt_at_index (vum->cpus, txvq->thread_index);
	ASSERT (cpu->polling_q_count != 0);
	cpu->polling_q_count--;
      }

    if ((vum->ifq_count > 0) &&
	((txvq->mode == VNET_HW_IF_RX_MODE_INTERRUPT) ||
	 (txvq->mode == VNET_HW_IF_RX_MODE_ADAPTIVE)))
      {
	vum->ifq_count--;
	// Stop the timer if there is no more interrupt interface/queue
	if (vum->ifq_count == 0)
	  {
	    vlib_process_signal_event (vm,
				       vhost_user_send_interrupt_node.index,
				       VHOST_USER_EVENT_STOP_TIMER, 0);
	    break;
	  }
      }
  }

  // Disable and reset interface
  vhost_user_term_if (vui);

  // Reset renumbered iface
  if (hwif->dev_instance <
      vec_len (vum->show_dev_instance_by_real_dev_instance))
    vum->show_dev_instance_by_real_dev_instance[hwif->dev_instance] = ~0;

  // Delete ethernet interface
  ethernet_delete_interface (vnm, vui->hw_if_index);

  // free vrings
  vec_free (vui->vrings);
  vec_free (vui->name);

  // Back to pool
  pool_put (vum->vhost_user_interfaces, vui);

  return rv;
}

static clib_error_t *
vhost_user_exit (vlib_main_t * vm)
{
  vnet_main_t *vnm = vnet_get_main ();
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;

  vlib_worker_thread_barrier_sync (vlib_get_main ());
  pool_foreach (vui, vum->vhost_user_interfaces) {
      vhost_user_delete_if (vnm, vm, vui->sw_if_index);
  }
  vlib_worker_thread_barrier_release (vlib_get_main ());
  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (vhost_user_exit);

/**
 * Open server unix socket on specified sock_filename.
 */
static int
vhost_user_init_server_sock (const char *sock_filename, int *sock_fd)
{
  int rv = 0;
  struct sockaddr_un un = { };
  int fd;
  /* create listening socket */
  if ((fd = socket (AF_UNIX, SOCK_STREAM, 0)) < 0)
    return VNET_API_ERROR_SYSCALL_ERROR_1;

  un.sun_family = AF_UNIX;
  strncpy ((char *) un.sun_path, (char *) sock_filename,
	   sizeof (un.sun_path) - 1);

  /* remove if exists */
  unlink ((char *) sock_filename);

  if (bind (fd, (struct sockaddr *) &un, sizeof (un)) == -1)
    {
      rv = VNET_API_ERROR_SYSCALL_ERROR_2;
      goto error;
    }

  if (listen (fd, 1) == -1)
    {
      rv = VNET_API_ERROR_SYSCALL_ERROR_3;
      goto error;
    }

  *sock_fd = fd;
  return 0;

error:
  close (fd);
  return rv;
}

/**
 * Create ethernet interface for vhost user interface.
 */
static void
vhost_user_create_ethernet (vnet_main_t *vnm, vlib_main_t *vm,
			    vhost_user_intf_t *vui,
			    vhost_user_create_if_args_t *args)
{
  vhost_user_main_t *vum = &vhost_user_main;
  vnet_eth_interface_registration_t eir = {};
  u8 hwaddr[6];

  /* create hw and sw interface */
  if (args->use_custom_mac)
    {
      clib_memcpy (hwaddr, args->hwaddr, 6);
    }
  else
    {
      random_u32 (&vum->random);
      clib_memcpy (hwaddr + 2, &vum->random, sizeof (vum->random));
      hwaddr[0] = 2;
      hwaddr[1] = 0xfe;
    }

  eir.dev_class_index = vhost_user_device_class.index;
  eir.dev_instance = vui - vum->vhost_user_interfaces /* device instance */,
  eir.address = hwaddr;
  vui->hw_if_index = vnet_eth_register_interface (vnm, &eir);
}

/*
 *  Initialize vui with specified attributes
 */
static void
vhost_user_vui_init (vnet_main_t * vnm, vhost_user_intf_t * vui,
		     int server_sock_fd, vhost_user_create_if_args_t * args,
		     u32 * sw_if_index)
{
  vnet_sw_interface_t *sw;
  int q;
  vhost_user_main_t *vum = &vhost_user_main;

  sw = vnet_get_hw_sw_interface (vnm, vui->hw_if_index);
  if (server_sock_fd != -1)
    {
      clib_file_t template = { 0 };
      template.read_function = vhost_user_socksvr_accept_ready;
      template.file_descriptor = server_sock_fd;
      template.private_data = vui - vum->vhost_user_interfaces;	//hw index
      template.description = format (0, "vhost user %d", sw->sw_if_index);
      vui->unix_server_index = clib_file_add (&file_main, &template);
    }
  else
    {
      vui->unix_server_index = ~0;
    }

  vui->sw_if_index = sw->sw_if_index;
  strncpy (vui->sock_filename, args->sock_filename,
	   ARRAY_LEN (vui->sock_filename) - 1);
  vui->sock_errno = 0;
  vui->is_ready = 0;
  vui->feature_mask = args->feature_mask;
  vui->clib_file_index = ~0;
  vui->log_base_addr = 0;
  vui->log_map_addr = 0;
  vui->if_index = vui - vum->vhost_user_interfaces;
  vui->enable_gso = args->enable_gso;
  vui->enable_event_idx = args->enable_event_idx;
  vui->enable_in_order = args->enable_in_order;
  vui->enable_packed = args->enable_packed;
  /*
   * enable_gso takes precedence over configurable feature mask if there
   * is a clash.
   *   if feature mask disables gso, but enable_gso is configured,
   *     then gso is enable
   *   if feature mask enables gso, but enable_gso is not configured,
   *     then gso is enable
   *
   * if gso is enable via feature mask, it must enable both host and guest
   * gso feature mask, we don't support one sided GSO or partial GSO.
   */
  if ((vui->enable_gso == 0) &&
      ((args->feature_mask & FEATURE_VIRTIO_NET_F_HOST_GUEST_TSO_FEATURE_BITS)
       == (FEATURE_VIRTIO_NET_F_HOST_GUEST_TSO_FEATURE_BITS)))
    vui->enable_gso = 1;
  vhost_user_update_gso_interface_count (vui, 1 /* add */ );
  mhash_set_mem (&vum->if_index_by_sock_name, vui->sock_filename,
		 &vui->if_index, 0);

  vec_validate_aligned (vui->vrings, (VHOST_VRING_INIT_MQ_PAIR_SZ << 1) - 1,
			CLIB_CACHE_LINE_BYTES);
  vui->num_qid = 2;
  for (q = 0; q < vec_len (vui->vrings); q++)
    vhost_user_vring_init (vui, q);

  vnet_hw_if_set_caps (vnm, vui->hw_if_index,
		       VNET_HW_IF_CAP_INT_MODE |
			 VNET_HW_IF_CAP_TX_FIXED_OFFSET);
  vnet_error_report (vnet_hw_interface_set_flags (vnm, vui->hw_if_index, 0));

  if (sw_if_index)
    *sw_if_index = vui->sw_if_index;
}

int
vhost_user_create_if (vnet_main_t * vnm, vlib_main_t * vm,
		      vhost_user_create_if_args_t * args)
{
  vhost_user_intf_t *vui = NULL;
  u32 sw_if_idx = ~0;
  int rv = 0;
  int server_sock_fd = -1;
  vhost_user_main_t *vum = &vhost_user_main;
  uword *if_index;

  if (args->sock_filename == NULL || !(strlen (args->sock_filename) > 0))
    {
      return VNET_API_ERROR_INVALID_ARGUMENT;
    }

  if (args->tx_placement > VNET_TX_QUEUE_BALANCE_FULL)
    return VNET_API_ERROR_INVALID_VALUE;

  if_index = mhash_get (&vum->if_index_by_sock_name,
			(void *) args->sock_filename);
  if (if_index)
    {
      vui = &vum->vhost_user_interfaces[*if_index];
      args->sw_if_index = vui->sw_if_index;
      return VNET_API_ERROR_IF_ALREADY_EXISTS;
    }

  if (args->is_server)
    {
      if ((rv =
	   vhost_user_init_server_sock (args->sock_filename,
					&server_sock_fd)) != 0)
	{
	  return rv;
	}
    }

  if (args->name)
    {
      if (hash_get_mem (vnm->interface_main.hw_interface_by_name, args->name))
	{
	  if (server_sock_fd != -1)
	    close (server_sock_fd);
	  return VNET_API_ERROR_IF_ALREADY_EXISTS;
	}
    }

  /* Protect the uninitialized vui from being dispatched by rx/tx */
  vlib_worker_thread_barrier_sync (vm);
  pool_get (vhost_user_main.vhost_user_interfaces, vui);
  vui->name = vec_dup (args->name);
  vhost_user_create_ethernet (vnm, vm, vui, args);
  vui->tx_placement = args->tx_placement;
  vlib_worker_thread_barrier_release (vm);

  vhost_user_vui_init (vnm, vui, server_sock_fd, args, &sw_if_idx);
  vnet_sw_interface_set_mtu (vnm, vui->sw_if_index, 9000);
  vhost_user_rx_thread_placement (vui, 1);

  if (args->renumber)
    vnet_interface_name_renumber (sw_if_idx, args->custom_dev_instance);

  args->sw_if_index = sw_if_idx;

  // Process node must connect
  vlib_process_signal_event (vm, vhost_user_process_node.index, 0, 0);

  return rv;
}

int
vhost_user_modify_if (vnet_main_t * vnm, vlib_main_t * vm,
		      vhost_user_create_if_args_t * args)
{
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui = NULL;
  u32 sw_if_idx = ~0;
  int server_sock_fd = -1;
  int rv = 0;
  vnet_hw_interface_t *hwif;
  uword *if_index;

  if (!(hwif = vnet_get_sup_hw_interface_api_visible_or_null (vnm,
							      args->sw_if_index))
      || hwif->dev_class_index != vhost_user_device_class.index)
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  if (args->sock_filename == NULL || !(strlen (args->sock_filename) > 0))
    return VNET_API_ERROR_INVALID_ARGUMENT;

  vui = vec_elt_at_index (vum->vhost_user_interfaces, hwif->dev_instance);

  /*
   * Disallow changing the interface to have the same path name
   * as other interface
   */
  if_index = mhash_get (&vum->if_index_by_sock_name,
			(void *) args->sock_filename);
  if (if_index && (*if_index != vui->if_index))
    return VNET_API_ERROR_IF_ALREADY_EXISTS;

  // First try to open server socket
  if (args->is_server)
    if ((rv = vhost_user_init_server_sock (args->sock_filename,
					   &server_sock_fd)) != 0)
      return rv;

  vhost_user_term_if (vui);
  vhost_user_vui_init (vnm, vui, server_sock_fd, args, &sw_if_idx);

  if (args->renumber)
    vnet_interface_name_renumber (sw_if_idx, args->custom_dev_instance);

  // Process node must connect
  vlib_process_signal_event (vm, vhost_user_process_node.index, 0, 0);

  return rv;
}

int
vhost_user_dump_ifs (vnet_main_t * vnm, vlib_main_t * vm,
		     vhost_user_intf_details_t ** out_vuids)
{
  int rv = 0;
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;
  vhost_user_intf_details_t *r_vuids = NULL;
  vhost_user_intf_details_t *vuid = NULL;
  u32 *hw_if_indices = 0;
  vnet_hw_interface_t *hi;
  int i;

  if (!out_vuids)
    return -1;

  pool_foreach (vui, vum->vhost_user_interfaces)
    vec_add1 (hw_if_indices, vui->hw_if_index);

  for (i = 0; i < vec_len (hw_if_indices); i++)
    {
      hi = vnet_get_hw_interface (vnm, hw_if_indices[i]);
      vui = pool_elt_at_index (vum->vhost_user_interfaces, hi->dev_instance);

      vec_add2 (r_vuids, vuid, 1);
      vuid->sw_if_index = vui->sw_if_index;
      vuid->virtio_net_hdr_sz = vui->virtio_net_hdr_sz;
      vuid->features = vui->features;
      vuid->num_regions = vui->nregions;
      vuid->is_server = vui->unix_server_index != ~0;
      vuid->sock_errno = vui->sock_errno;
      snprintf ((char *) vuid->sock_filename, sizeof (vuid->sock_filename),
		"%s", vui->sock_filename);
      memcpy_s (vuid->if_name, sizeof (vuid->if_name), hi->name,
		clib_min (vec_len (hi->name), sizeof (vuid->if_name) - 1));
      vuid->if_name[sizeof (vuid->if_name) - 1] = 0;
    }

  vec_free (hw_if_indices);

  *out_vuids = r_vuids;

  return rv;
}

static clib_error_t *
vhost_user_config (vlib_main_t * vm, unformat_input_t * input)
{
  vhost_user_main_t *vum = &vhost_user_main;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "coalesce-frames %d", &vum->coalesce_frames))
	;
      else if (unformat (input, "coalesce-time %f", &vum->coalesce_time))
	;
      else if (unformat (input, "dont-dump-memory"))
	vum->dont_dump_vhost_user_memory = 1;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  return 0;
}

/* vhost-user { ... } configuration. */
VLIB_CONFIG_FUNCTION (vhost_user_config, "vhost-user");

void
vhost_user_unmap_all (void)
{
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;

  if (vum->dont_dump_vhost_user_memory)
    {
      pool_foreach (vui, vum->vhost_user_interfaces)
	unmap_all_mem_regions (vui);
    }
}

/**
 * @brief Place the worker threads on the guest rx queues again, with the
 * given placement. The choice is kept for the life of the interface: it
 * is used whenever the guest negotiates its queues, reconnects or resets.
 * Replaces placements set with sw_interface_set_tx_placement.
 */
int
vhost_user_rebalance_tx_queues (vnet_main_t *vnm, u32 sw_if_index,
				vnet_tx_queue_balance_t tx_placement)
{
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;
  vnet_hw_interface_t *hwif;

  if (!(hwif = vnet_get_sup_hw_interface_api_visible_or_null (vnm, sw_if_index)) ||
      hwif->dev_class_index != vhost_user_device_class.index)
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  if (tx_placement > VNET_TX_QUEUE_BALANCE_FULL)
    return VNET_API_ERROR_INVALID_VALUE;

  vui = pool_elt_at_index (vum->vhost_user_interfaces, hwif->dev_instance);
  vui->tx_placement = tx_placement;
  vhost_user_tx_place_threads (vui);

  return 0;
}

/* set interface tx-queue <interface> balance default|distributed|full */
clib_error_t *
vhost_user_interface_tx_queue_balance (vnet_main_t *vnm, vnet_hw_interface_t *hi,
				       vnet_tx_queue_balance_t balance)
{
  if (vhost_user_rebalance_tx_queues (vnm, hi->sw_if_index, balance))
    return clib_error_return (0, "unable to balance the tx queues of %v", hi->name);

  return 0;
}
