/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <perfmon/perfmon.h>
#include <perfmon/amd/core.h>

static u32 amd_topdown_width;

static clib_error_t *
amd_topdown_init (vlib_main_t *vm, perfmon_bundle_t *b)
{
  amd_topdown_width = amd_dispatch_width ();
  return 0;
}

static u8 *
format_amd_topdown (u8 *s, va_list *args)
{
  perfmon_node_stats_t *ns = va_arg (*args, perfmon_node_stats_t *);
  int row = va_arg (*args, int);
  f64 slots = (f64) ns->value[0] * amd_topdown_width;
  u64 retired = ns->value[1], dispatched = ns->value[2];

  switch (row)
    {
    case 0:
      return format (s, "%.1f", 100 * retired / slots);
    case 1:
      return format (s, "%.1f", 100 * (dispatched - clib_min (dispatched, retired)) / slots);
    case 2:
      return format (s, "%.1f", 100 * ns->value[3] / slots);
    case 3:
      return format (s, "%.1f", 100 * ns->value[4] / slots);
    case 4:
      /* the slots which are neither dispatched nor stalled */
      return format (s, "%.1f",
		     100 * (slots - clib_min (slots, dispatched + ns->value[3] + ns->value[4])) /
		       slots);
    }
  return s;
}

static perfmon_cpu_supports_t amd_zen4_node[] = {
  { amd_cpu_is_zen4_or_later, PERFMON_BUNDLE_TYPE_NODE },
};

PERFMON_REGISTER_BUNDLE (amd_topdown) = {
  .name = "topdown",
  .description = "share of the dispatch slots retired, wasted and stalled",
  .source = "amd-core",
  .events[0] = AMD_CORE_E_LS_NOT_HALTED_CYC_ALL,
  .events[1] = AMD_CORE_E_EX_RET_OPS_ALL,
  .events[2] = AMD_CORE_E_DE_SRC_OP_DISP_ALL,
  .events[3] = AMD_CORE_E_DE_NO_DISPATCH_PER_SLOT_NO_OPS_FROM_FRONTEND,
  .events[4] = AMD_CORE_E_DE_NO_DISPATCH_PER_SLOT_BACKEND_STALLS,
  .n_events = 5,
  .cpu_supports = amd_zen4_node,
  .n_cpu_supports = ARRAY_LEN (amd_zen4_node),
  .init_fn = amd_topdown_init,
  .format_fn = format_amd_topdown,
  .column_headers = PERFMON_STRINGS ("% Retiring", "% Bad Spec", "% FE Bound", "% BE Bound",
				     "% SMT Contention"),
  .footer = "SMT contention is the rest of the slots, one counter is left to the NMI watchdog",
};
