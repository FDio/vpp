/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <perfmon/perfmon.h>
#include <perfmon/intel/core.h>

/* newer cores count all of these on the first 4 counters only */
enum
{
  L1D_FILL,
  LOAD_L1_MISS,
  RFO,
  RFO_MISS,
};

static u8 *
format_intel_core_cache_data (u8 *s, va_list *args)
{
  perfmon_node_stats_t *ns = va_arg (*args, perfmon_node_stats_t *);
  int row = va_arg (*args, int);

  if (row < RFO_MISS + 1)
    return format (s, "%.2f", (f64) ns->value[row] / ns->n_packets);

  return format (s, "%llu", ns->n_packets);
}

PERFMON_REGISTER_BUNDLE (intel_core_cache_data) = {
  .name = "cache-data",
  .description = "L1D line fills by loads and stores, L2 RFO requests per packet",
  .source = "intel-core",
  .type = PERFMON_BUNDLE_TYPE_NODE,
  .events[L1D_FILL] = INTEL_CORE_E_L1D_REPLACEMENT,
  .events[LOAD_L1_MISS] = INTEL_CORE_E_MEM_LOAD_RETIRED_L1_MISS,
  .events[RFO] = INTEL_CORE_E_L2_RQSTS_ALL_RFO,
  .events[RFO_MISS] = INTEL_CORE_E_L2_RQSTS_RFO_MISS,
  .n_events = 4,
  .format_fn = format_intel_core_cache_data,
  .column_headers = PERFMON_STRINGS ("L1D fill", "ld L1 miss", "RFO", "RFO miss", "pkts"),
  .footer = "all stats are per packet\n"
	    "L1D fill: lines brought into L1D by loads, stores and prefetches\n"
	    "ld L1 miss: retired loads which missed L1D\n"
	    "RFO: read for ownership requests to L2, store misses and prefetches\n"
	    "RFO miss: RFO requests which missed L2\n",
};
