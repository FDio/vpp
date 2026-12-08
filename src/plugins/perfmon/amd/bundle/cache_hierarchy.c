/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <perfmon/perfmon.h>
#include <perfmon/amd/core.h>

static u8 *
format_amd_cache_hierarchy (u8 *s, va_list *args)
{
  perfmon_node_stats_t *ns = va_arg (*args, perfmon_node_stats_t *);
  int row = va_arg (*args, int);
  u64 *v = ns->value, known = v[2] + v[3] + v[4];

  if (row == 5)
    return format (s, "%0.2f", (f64) (v[1] - clib_min (v[1], known)) / ns->n_packets);

  if (row > 5)
    return s;

  return format (s, "%0.2f", (f64) v[row] / ns->n_packets);
}

static perfmon_cpu_supports_t amd_zen4_node[] = {
  { amd_cpu_is_zen4_or_later, PERFMON_BUNDLE_TYPE_NODE },
};

PERFMON_REGISTER_BUNDLE (amd_cache_hierarchy) = {
  .name = "cache-hierarchy",
  .description = "loads and the sources of the L1 data cache demand fills",
  .source = "amd-core",
  .events[0] = AMD_CORE_E_LS_DISPATCH_LD,
  .events[1] = AMD_CORE_E_LS_DMND_FILLS_FROM_SYS_ALL,
  .events[2] = AMD_CORE_E_LS_DMND_FILLS_FROM_SYS_LOCAL_L2,
  .events[3] = AMD_CORE_E_LS_DMND_FILLS_FROM_SYS_LOCAL_CCX,
  .events[4] = AMD_CORE_E_LS_DMND_FILLS_FROM_SYS_DRAM_IO_ALL,
  .n_events = 5,
  .cpu_supports = amd_zen4_node,
  .n_cpu_supports = ARRAY_LEN (amd_zen4_node),
  .format_fn = format_amd_cache_hierarchy,
  .column_headers = PERFMON_STRINGS ("Loads/pkt", "L1 miss/pkt", "L2 hit/pkt", "L3 hit/pkt",
				     "DRAM/pkt", "Other/pkt"),
  .footer = "L1 misses are demand fills, L3 hits include the other L2 caches of the CCX, other is "
	    "the caches of other CCXs and extension memory",
};
