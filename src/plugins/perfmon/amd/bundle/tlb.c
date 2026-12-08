/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <perfmon/perfmon.h>
#include <perfmon/amd/core.h>

static u8 *
format_amd_tlb (u8 *s, va_list *args)
{
  perfmon_node_stats_t *ns = va_arg (*args, perfmon_node_stats_t *);
  int row = va_arg (*args, int);

  if (row > 3)
    return s;

  return format (s, "%0.3f", (f64) ns->value[row] / ns->n_packets);
}

static perfmon_cpu_supports_t amd_zen4_node[] = {
  { amd_cpu_is_zen4_or_later, PERFMON_BUNDLE_TYPE_NODE },
};

PERFMON_REGISTER_BUNDLE (amd_tlb) = {
  .name = "tlb-miss",
  .description = "data and instruction TLB misses",
  .source = "amd-core",
  .events[0] = AMD_CORE_E_LS_L1_D_TLB_MISS_ALL,
  .events[1] = AMD_CORE_E_LS_L1_D_TLB_MISS_ALL_L2_MISS,
  .events[2] = AMD_CORE_E_BP_L1_TLB_MISS_L2_TLB_HIT_ALL,
  .events[3] = AMD_CORE_E_BP_L1_TLB_MISS_L2_TLB_MISS_ALL,
  .n_events = 4,
  .cpu_supports = amd_zen4_node,
  .n_cpu_supports = ARRAY_LEN (amd_zen4_node),
  .format_fn = format_amd_tlb,
  .column_headers = PERFMON_STRINGS ("L1 DTLB miss/pkt", "L2 DTLB miss/pkt", "L1 ITLB miss/pkt",
				     "L2 ITLB miss/pkt"),
  .footer = "L2 misses are page table walks, L1 misses include them",
};
