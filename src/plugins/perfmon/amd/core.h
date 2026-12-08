/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <perfmon/perfmon.h>

/* bits 11:8 of the event select are in bits 35:32 of the config */
#define PERF_AMD_CODE(event, umask) (((event) & 0xff) | (umask) << 8 | (u64) ((event) >> 8) << 32)

/* EventSelect, UnitMask, name, suffix, description */
#define foreach_perf_amd_core_event                                                                \
  _ (0x076, 0x00, LS_NOT_HALTED_CYC, ALL, "Core cycles not in halt")                               \
  _ (0x0c0, 0x00, EX_RET_INSTR, ALL, "Retired instructions")                                       \
  _ (0x0c1, 0x00, EX_RET_OPS, ALL, "Retired macro-ops")                                            \
  _ (0x0c2, 0x00, EX_RET_BRN, ALL, "Retired branch instructions")                                  \
  _ (0x0c3, 0x00, EX_RET_BRN_MISP, ALL, "Retired branch instructions mispredicted")                \
  _ (0x0c4, 0x00, EX_RET_BRN_TKN, ALL, "Retired taken branch instructions")                        \
  _ (0x029, 0x01, LS_DISPATCH, LD, "Load operations dispatched to the load-store unit")            \
  _ (0x043, 0xff, LS_DMND_FILLS_FROM_SYS, ALL, "Demand data cache fills from all sources")         \
  _ (0x043, 0x01, LS_DMND_FILLS_FROM_SYS, LOCAL_L2, "Demand data cache fills from the local L2")   \
  _ (0x043, 0x02, LS_DMND_FILLS_FROM_SYS, LOCAL_CCX,                                               \
     "Demand data cache fills from the L3 or another L2 of the same CCX")                          \
  _ (0x043, 0x48, LS_DMND_FILLS_FROM_SYS, DRAM_IO_ALL,                                             \
     "Demand data cache fills from DRAM or MMIO")                                                  \
  _ (0x045, 0xff, LS_L1_D_TLB_MISS, ALL, "L1 DTLB misses")                                         \
  _ (0x045, 0xf0, LS_L1_D_TLB_MISS, ALL_L2_MISS, "L1 DTLB misses which miss the L2 DTLB too")      \
  _ (0x084, 0x00, BP_L1_TLB_MISS_L2_TLB_HIT, ALL,                                                  \
     "Instruction fetches which miss the L1 ITLB and hit the L2 ITLB")                             \
  _ (0x085, 0x0f, BP_L1_TLB_MISS_L2_TLB_MISS, ALL,                                                 \
     "Instruction fetches which miss the L1 and the L2 ITLB")                                      \
  _ (0x0aa, 0x07, DE_SRC_OP_DISP, ALL, "Ops dispatched from any source")                           \
  _ (0x1a0, 0x01, DE_NO_DISPATCH_PER_SLOT, NO_OPS_FROM_FRONTEND,                                   \
     "Dispatch slots left empty because the front-end did not supply ops")                         \
  _ (0x1a0, 0x1e, DE_NO_DISPATCH_PER_SLOT, BACKEND_STALLS,                                         \
     "Ops unable to dispatch because of back-end stalls")

typedef enum
{
#define _(event, umask, n, suffix, desc) AMD_CORE_E_##n##_##suffix,
  foreach_perf_amd_core_event
#undef _
    AMD_CORE_N_EVENTS,
} perf_amd_core_event_t;

int amd_cpu_is_zen4_or_later (void);
u32 amd_dispatch_width (void);
