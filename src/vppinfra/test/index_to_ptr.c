/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2021 Cisco Systems, Inc.
 */

#include <vppinfra/format.h>
#include <vppinfra/random.h>
#include <vppinfra/test/test.h>
#include <vppinfra/vector/index_to_ptr.h>

typedef void (wrapper_fn) (u32 *indices, void *base, u8 shift, void **ptrs,
			   u32 n_elts);

__test_funct_fn void
clib_index_to_ptr_u32_wrapper (u32 *indices, void *base, u8 shift, void **ptrs,
			       u32 n_elts)
{
  clib_index_to_ptr_u32 (indices, base, shift, ptrs, n_elts);
}

static wrapper_fn *wfn = &clib_index_to_ptr_u32_wrapper;

static clib_error_t *
test_clib_index_to_ptr_u32 (clib_error_t *err)
{
  void *_ptrs[512 + 128], **ptrs = _ptrs + 64;
  u32 _indices[512 + 128], *indices = _indices + 64;
  u16 lengths[] = { 1,	3,  5,	7,  9,	15, 16, 17,  31, 32,
		    33, 40, 41, 42, 63, 64, 65, 511, 512 };

  for (int i = 0; i < ARRAY_LEN (_indices); i++)
    _indices[i] = i;

  for (int i = 0; i < ARRAY_LEN (lengths); i++)
    {
      u16 len = lengths[i];
      u8 shift = 6;
      void *base = (void *) 0x100000000 + i;

      for (int j = -64; j < len + 64; j++)
	ptrs[j] = (void *) 0xfefefefefefefefe;

      wfn (indices, base, shift, ptrs, len);
      for (int j = 0; j < len; j++)
	{
	  void *expected = base + ((u64) indices[j] << shift);
	  if (ptrs[j] != expected)
	    return clib_error_return (err,
				      "testcase failed for length %u "
				      "(offset %u, expected %p, found %p)",
				      len, j, expected, ptrs[j]);
	}
    }
  return err;
}

static_always_inline void
index_to_ptr_round_up (u32 *indices, void *base, u8 shift, void **ptrs, u32 n_elts)
{
  /* destination always has room here, same as in vlib_get_buffers () */
  clib_index_to_ptr_u32 (indices, base, shift, ptrs, round_pow2 (n_elts, 8));
}

static_always_inline u16 *
perftest_lengths (test_perf_t *tp)
{
  u16 *len = test_mem_alloc (tp->n_ops * sizeof (len[0]));
  u32 range = tp->arg1 - tp->arg0 + 1;
  static u32 seed = 0xdeadbeef;

  /* low bits of random_u32 () repeat quickly, use the high ones */
  for (u32 i = 0; i < tp->n_ops; i++)
    len[i] = tp->arg0 + (((u64) random_u32 (&seed) * range) >> 32);

  return len;
}

#define _(v, f)                                                                                    \
  __test_perf_fn void perftest_##v (test_perf_t *tp)                                               \
  {                                                                                                \
    u16 *len = perftest_lengths (tp);                                                              \
    u32 *indices = test_mem_alloc (256 * sizeof (indices[0]));                                     \
    void **ptrs = test_mem_alloc (256 * sizeof (ptrs[0]));                                         \
    void *base = (void *) 0x100000000;                                                             \
                                                                                                   \
    test_perf_event_enable (tp);                                                                   \
                                                                                                   \
    for (u32 i = 0; i < tp->n_ops; i++)                                                            \
      {                                                                                            \
	f (indices, base, 6, ptrs, len[i]);                                                        \
	asm volatile ("" : : "r"(ptrs) : "memory");                                                \
      }                                                                                            \
                                                                                                   \
    test_perf_event_disable (tp);                                                                  \
  }
_ (exact, clib_index_to_ptr_u32)
_ (round_up, index_to_ptr_round_up)
#undef _

#define PERF_PAIR(lo, hi, str)                                                                     \
  {                                                                                                \
    .name = str " exact",                                                                          \
    .n_ops = 1 << 16,                                                                              \
    .arg0 = lo,                                                                                    \
    .arg1 = hi,                                                                                    \
    .fn = perftest_exact,                                                                          \
  },                                                                                               \
  {                                                                                                \
    .name = str " round-up", .n_ops = 1 << 16, .arg0 = lo, .arg1 = hi, .fn = perftest_round_up,    \
  }

REGISTER_TEST (clib_index_to_ptr_u32) = {
  .name = "clib_index_to_ptr_u32",
  .fn = test_clib_index_to_ptr_u32,
  .perf_tests = PERF_TESTS (PERF_PAIR (5, 5, "n=5"), PERF_PAIR (13, 13, "n=13"),
			    PERF_PAIR (43, 43, "n=43"), PERF_PAIR (125, 125, "n=125"),
			    PERF_PAIR (253, 253, "n=253"), PERF_PAIR (1, 32, "rand 1-32"),
			    PERF_PAIR (1, 256, "rand 1-256"), PERF_PAIR (224, 256, "rand 224-256")),
};
