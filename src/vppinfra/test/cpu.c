/* SPDX-License-Identifier: Apache-2.0 */

#include <vppinfra/test/test.h>
#include <vppinfra/os.h>

#if defined(__x86_64__)
static clib_error_t *
test_clib_cpu_features (clib_error_t *err)
{
#define _(flag, func, reg, bit)                                                                    \
  {                                                                                                \
    u32 eax = 0, ebx = 0, ecx = 0, edx = 0;                                                        \
    int expected, actual;                                                                          \
                                                                                                   \
    clib_get_cpuid (func, &eax, &ebx, &ecx, &edx);                                                 \
    expected = (reg >> bit) & 1;                                                                   \
    actual = clib_cpu_supports_##flag ();                                                          \
    if (actual != expected)                                                                        \
      return clib_error_return (err, "%s: expected %d, got %d", #flag, expected, actual);          \
  }
  /* Includes avx512vl (EBX bit 31). */
  foreach_x86_64_flags
#undef _
    return err;
}

REGISTER_TEST (clib_cpu_features) = {
  .name = "clib_cpu_features",
  .fn = test_clib_cpu_features,
};

/* A known guest rate must bypass the noisy measured fallback when the
 * architectural frequency leaves are missing. */
static clib_error_t *
test_clib_cpu_kvm_tsc_frequency (clib_error_t *err)
{
  u32 eax = 0, ebx = 0, ecx = 0, edx = 0, max_leaf;
  f64 expected, actual;

  /* Do not mistake an earlier architectural source for the KVM path. */
  clib_get_cpuid (0, &max_leaf, &ebx, &ecx, &edx);
  if (max_leaf >= 0x15)
    {
      clib_get_cpuid (0x15, &eax, &ebx, &ecx, &edx);
      if (ebx && ecx)
	goto not_applicable;
      if (max_leaf >= 0x16)
	{
	  clib_get_cpuid (0x16, &eax, &ebx, &ecx, &edx);
	  if (eax)
	    goto not_applicable;
	}
    }
  if (!clib_get_cpuid (1, &eax, &ebx, &ecx, &edx) || !(ecx & (1U << 31)))
    goto not_applicable;
  __cpuid_count (0x40000000, 0, eax, ebx, ecx, edx);
  if (eax < 0x40000010 || ebx != 0x4b4d564b || ecx != 0x564b4d56 || edx != 0x4d)
    goto not_applicable;
  __cpuid_count (0x40000010, 0, eax, ebx, ecx, edx);
  if (!eax)
    goto not_applicable;

  /* Check the real selector, not just the units conversion in isolation. */
  expected = (u64) eax * 1000;
  actual = os_cpu_clock_frequency ();
  if (actual != expected)
    return clib_error_return (err, "KVM TSC: expected %.0f Hz, got %.0f Hz", expected, actual);
  fformat (stdout, "KVM timing path exercised: %.0f Hz\n", actual);
  return err;

not_applicable:
  fformat (stdout, "NOTE: KVM timing path not exercised on this CPU\n");
  return err;
}

REGISTER_TEST (clib_cpu_kvm_tsc_frequency) = {
  .name = "clib_cpu_kvm_tsc_frequency",
  .fn = test_clib_cpu_kvm_tsc_frequency,
};
#endif
