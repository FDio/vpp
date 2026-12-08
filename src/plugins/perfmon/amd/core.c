/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <perfmon/perfmon.h>
#include <perfmon/amd/core.h>
#include <perfmon/intel/core.h>
#include <perfmon/intel/dispatch_wrapper.h>

static perfmon_event_t events[] = {
#define _(event, umask, n, suffix, desc)                                                           \
  [AMD_CORE_E_##n##_##suffix] = {                                                                  \
    .type = PERF_TYPE_RAW,                                                                         \
    .config = PERF_AMD_CODE (event, umask),                                                        \
    .name = #n "." #suffix,                                                                        \
    .description = desc,                                                                           \
    .implemented = 1,                                                                              \
    .exclude_kernel = 1,                                                                           \
  },
  foreach_perf_amd_core_event
#undef _
};

static void
amd_cpu_family_model (u32 *family, u32 *model)
{
  u32 eax, ebx, ecx, edx;

  if (clib_get_cpuid (1, &eax, &ebx, &ecx, &edx) == 0)
    {
      *family = *model = 0;
      return;
    }

  *family = (eax >> 8) & 0xf;
  *model = (eax >> 4) & 0xf;
  if (*family == 0xf)
    {
      *family += (eax >> 20) & 0xff;
      *model |= (eax >> 12) & 0xf0;
    }
}

int
amd_cpu_is_zen4_or_later (void)
{
  u32 family, model;

  if (!clib_cpu_is_amd ())
    return 0;

  amd_cpu_family_model (&family, &model);

  /* family 0x19 is Zen 3 and Zen 4, told apart by the model */
  if (family == 0x19)
    return (model >= 0x10 && model <= 0x1f) || (model >= 0x60 && model <= 0xaf);

  return family > 0x19;
}

u32
amd_dispatch_width (void)
{
  u32 family, model;

  amd_cpu_family_model (&family, &model);
  return family >= 0x1a ? 8 : 6;
}

static u8 *
format_amd_core_config (u8 *s, va_list *args)
{
  u64 config = va_arg (*args, u64);

  return format (s, "event=0x%03lx, umask=0x%02lx", (config & 0xff) | ((config >> 24) & 0xf00),
		 (config >> 8) & 0xff);
}

static clib_error_t *
amd_core_init (vlib_main_t *vm, perfmon_source_t *src)
{
  u32 family, model;

  if (!clib_cpu_is_amd ())
    return clib_error_return (0, "not an AMD CPU");

  amd_cpu_family_model (&family, &model);
  if (family < 0x17)
    return clib_error_return (0, "not a Zen CPU");

  return 0;
}

PERFMON_REGISTER_SOURCE (amd_core) = {
  .name = "amd-core",
  .description = "AMD Zen core events",
  .events = events,
  .n_events = ARRAY_LEN (events),
  .init_fn = amd_core_init,
  .format_config = format_amd_core_config,
  .bundle_support = intel_bundle_supported,
  .config_dispatch_wrapper = intel_config_dispatch_wrapper,
};
