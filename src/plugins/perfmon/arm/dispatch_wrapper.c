/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2022 Arm and/or its affiliates.
 */

#include <vnet/vnet.h>

#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <linux/limits.h>
#include <sys/ioctl.h>

#include <perfmon/perfmon.h>

#define barrier() asm volatile("dmb ish" : : : "memory");

typedef int64_t s64;

static_always_inline u64
get_pmc_register (u32 pmc_idx)
{
  u64 value = 0;
  if (pmc_idx == 31)
    /* i.e. CPU Cycle event code 0x11 - need to read via pmccntr_el0 */
    asm volatile("mrs %x0, pmccntr_el0" : "=r"(value));
  else
    {
      /* set event register 0x0-0x1F */
      asm volatile("msr pmselr_el0, %x0" : : "r"((pmc_idx)));
      /* get register value */
      asm volatile("mrs %x0, pmxevcntr_el0" : "=r"(value));
    }
  asm volatile("isb" : : : "memory");
  return value;
}

static_always_inline u64
read_pmc_from_mmap (struct perf_event_mmap_page *pc)
{
  u32 seq, idx, width;
  u64 offset = 0;
  s64 pmc = 0;

  do
    {
      seq = pc->lock;
      barrier ();
      idx = pc->index;
      offset = pc->offset;
      if (pc->cap_user_rdpmc && idx)
	{
	  width = pc->pmc_width;
	  pmc = get_pmc_register (idx - 1);
	  /* for 32 bit regs, left shift 32b to zero/discard the top bits */
	  pmc <<= 64 - width;
	  pmc >>= 64 - width;
	}
      barrier ();
    }
  while (pc->lock != seq);

  return pmc + offset;
}

static_always_inline void
perfmon_read_pmcs (u64 *counters, perfmon_thread_runtime_t *rt, u8 n_counters)
{
  switch (n_counters)
    {
    default:
    case 7:
      counters[6] = read_pmc_from_mmap (rt->mmap_pages[6]);
    case 6:
      counters[5] = read_pmc_from_mmap (rt->mmap_pages[5]);
    case 5:
      counters[4] = read_pmc_from_mmap (rt->mmap_pages[4]);
    case 4:
      counters[3] = read_pmc_from_mmap (rt->mmap_pages[3]);
    case 3:
      counters[2] = read_pmc_from_mmap (rt->mmap_pages[2]);
    case 2:
      counters[1] = read_pmc_from_mmap (rt->mmap_pages[1]);
    case 1:
      counters[0] = read_pmc_from_mmap (rt->mmap_pages[0]);
      break;
    }
}

uword
perfmon_dispatch_wrapper (vlib_main_t *vm, vlib_node_runtime_t *node,
			  vlib_frame_t *frame)
{
  perfmon_main_t *pm = &perfmon_main;
  perfmon_thread_runtime_t *rt =
    vec_elt_at_index (pm->thread_runtimes, vm->thread_index);
  perfmon_node_stats_t *s;
  u8 n_events = rt->n_events;
  u64 before[n_events];
  u64 after[n_events];
  uword rv;

  /* nodes created after the start have no stats */
  if (PREDICT_FALSE (node->node_index >= vec_len (rt->node_stats)))
    return node->function (vm, node, frame);

  s = rt->node_stats + node->node_index;

  clib_prefetch_load (s);

  perfmon_read_pmcs (before, rt, n_events);
  rv = node->function (vm, node, frame);
  perfmon_read_pmcs (after, rt, n_events);

  if (rv == 0)
    return rv;

  s->n_calls += 1;
  s->n_packets += rv;

  for (int i = 0; i < n_events; i++)
    {
      s->value[i] += after[i] - before[i];
    }

  return rv;
}

clib_error_t *
arm_config_dispatch_wrapper (perfmon_bundle_t *b,
			     vlib_node_function_t **dispatch_wrapper)
{
  (*dispatch_wrapper) = perfmon_dispatch_wrapper;
  return 0;
}
