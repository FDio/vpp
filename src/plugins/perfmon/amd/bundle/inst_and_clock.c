/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <perfmon/perfmon.h>
#include <perfmon/amd/core.h>

static u8 *
format_amd_inst_and_clock (u8 *s, va_list *args)
{
  perfmon_node_stats_t *ns = va_arg (*args, perfmon_node_stats_t *);
  int row = va_arg (*args, int);

  switch (row)
    {
    case 0:
      return format (s, "%lu", ns->n_calls);
    case 1:
      return format (s, "%lu", ns->n_packets);
    case 2:
      return format (s, "%.2f", (f64) ns->n_packets / ns->n_calls);
    case 3:
      return format (s, "%.2f", (f64) ns->value[1] / ns->n_packets);
    case 4:
      return format (s, "%.2f", (f64) ns->value[0] / ns->n_packets);
    case 5:
      return format (s, "%.2f", (f64) ns->value[0] / ns->value[1]);
    }
  return s;
}

PERFMON_REGISTER_BUNDLE (amd_inst_and_clock) = {
  .name = "inst-and-clock",
  .description = "instructions/packet, cycles/packet and IPC",
  .source = "amd-core",
  .type = PERFMON_BUNDLE_TYPE_NODE,
  .events[0] = AMD_CORE_E_EX_RET_INSTR_ALL,
  .events[1] = AMD_CORE_E_LS_NOT_HALTED_CYC_ALL,
  .n_events = 2,
  .format_fn = format_amd_inst_and_clock,
  .column_headers = PERFMON_STRINGS ("Calls", "Pckts", "Pckts/Call", "Clks/Pckt", "Instr/Pckt",
				     "IPC"),
};
