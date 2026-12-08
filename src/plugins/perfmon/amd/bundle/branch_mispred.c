/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <perfmon/perfmon.h>
#include <perfmon/amd/core.h>

static u8 *
format_amd_branch_mispred (u8 *s, va_list *args)
{
  perfmon_node_stats_t *ns = va_arg (*args, perfmon_node_stats_t *);
  int row = va_arg (*args, int);

  switch (row)
    {
    case 0:
      return format (s, "%9.2f", ns->value[0] / (f64) ns->n_calls);
    case 1:
      return format (s, "%9.2f", ns->value[0] / (f64) ns->n_packets);
    case 2:
      return format (s, "%9.2f", ns->value[1] / (f64) ns->n_calls);
    case 3:
      return format (s, "%9.2f", ns->value[1] / (f64) ns->n_packets);
    case 4:
      return format (s, "%05.2f", (ns->value[2] / (f64) ns->value[0]) * 100);
    }
  return s;
}

PERFMON_REGISTER_BUNDLE (amd_branch_mispred) = {
  .name = "branch-mispred",
  .description = "Branches, branches taken and mis-predictions",
  .source = "amd-core",
  .type = PERFMON_BUNDLE_TYPE_NODE,
  .events[0] = AMD_CORE_E_EX_RET_BRN_ALL,
  .events[1] = AMD_CORE_E_EX_RET_BRN_TKN_ALL,
  .events[2] = AMD_CORE_E_EX_RET_BRN_MISP_ALL,
  .n_events = 3,
  .format_fn = format_amd_branch_mispred,
  .column_headers = PERFMON_STRINGS ("Branches/call", "Branches/pkt", "Taken/call", "Taken/pkt",
				     "% MisPred"),
};
