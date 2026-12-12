/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vppinfra/format.h>
#include <vppinfra/random.h>
#include <vppinfra/test/test.h>

/* heap allocator performance, the same tests for every allocator; the
 * functional test only checks what any allocator must do */
static clib_error_t *
test_clib_mem_perf (clib_error_t *err)
{
  uword sizes[] = {
    1, 16, 100, 1000, 5000, 40000, 300000, 3 << 20,
  };
  uword aligns[] = {
    8,
    64,
    4096,
  };

  for (u32 i = 0; i < ARRAY_LEN (sizes); i++)
    for (u32 j = 0; j < ARRAY_LEN (aligns); j++)
      {
	uword size = sizes[i], align = aligns[j];
	u8 *p = clib_mem_alloc_aligned (size, align);

	if (!pointer_is_aligned (p, align) || clib_mem_size (p) < size)
	  err = clib_error_return (err, "bad object %p size %lu align %lu", p, size, align);
	clib_memset (p, 0xa5, size);

	p = clib_mem_realloc (p, size * 2);

	for (uword k = 0; k < size && err == 0; k++)
	  if (p[k] != 0xa5)
	    err = clib_error_return (err, "realloc of size %lu lost data", size);

	clib_mem_free (p);
      }

  return err;
}

void __test_perf_fn
perftest_alloc_free (test_perf_t *tp)
{
  u32 n = tp->n_ops;
  uword size = tp->arg0;

  test_perf_event_enable (tp);
  for (u32 i = 0; i < n; i++)
    clib_mem_free (clib_mem_alloc (size));
  test_perf_event_disable (tp);
}

void __test_perf_fn
perftest_alloc_free_batch (test_perf_t *tp)
{
  u32 n = tp->n_ops;
  uword size = tp->arg0, align = tp->arg1;
  void **objs = test_mem_alloc (n * sizeof (void *));

  test_perf_event_enable (tp);
  for (u32 i = 0; i < n; i++)
    objs[i] = clib_mem_alloc_aligned (size, align);
  for (u32 i = 0; i < n; i++)
    clib_mem_free (objs[i]);
  test_perf_event_disable (tp);
}

void __test_perf_fn
perftest_alloc_free_mixed (test_perf_t *tp)
{
  u32 n = tp->n_ops, seed = 1;
  void **objs = test_mem_alloc (n * sizeof (void *));
  u32 *sizes = test_mem_alloc (n * sizeof (u32));

  for (u32 i = 0; i < n; i++)
    sizes[i] = 1 + (((u64) random_u32 (&seed) * tp->arg0) >> 32);

  test_perf_event_enable (tp);
  for (u32 i = 0; i < n; i++)
    objs[i] = clib_mem_alloc (sizes[i]);
  for (u32 i = 0; i < n; i++)
    clib_mem_free (objs[n - 1 - i]);
  test_perf_event_disable (tp);
}

void __test_perf_fn
perftest_vec_add1 (test_perf_t *tp)
{
  u32 n = tp->n_ops;
  u32 *v = 0;

  test_perf_event_enable (tp);
  for (u32 i = 0; i < n; i++)
    vec_add1 (v, i);
  vec_free (v);
  test_perf_event_disable (tp);
}

REGISTER_TEST (clib_mem_perf) = {
  .name = "clib_mem_perf",
  .fn = test_clib_mem_perf,
  .perf_tests = PERF_TESTS (
    {
      .name = "alloc+free 64B",
      .n_ops = 1 << 20,
      .arg0 = 64,
      .fn = perftest_alloc_free,
    },
    {
      .name = "alloc+free 64KB",
      .n_ops = 1 << 16,
      .arg0 = 64 << 10,
      .fn = perftest_alloc_free,
    },
    {
      .name = "batch 64B",
      .n_ops = 1 << 16,
      .arg0 = 64,
      .arg1 = 8,
      .fn = perftest_alloc_free_batch,
    },
    {
      .name = "batch 200B cl aligned",
      .n_ops = 1 << 16,
      .arg0 = 200,
      .arg1 = 64,
      .fn = perftest_alloc_free_batch,
    },
    {
      .name = "batch 4KB",
      .n_ops = 1 << 12,
      .arg0 = 4096,
      .arg1 = 8,
      .fn = perftest_alloc_free_batch,
    },
    {
      .name = "mixed 1-1024B",
      .n_ops = 1 << 16,
      .arg0 = 1024,
      .fn = perftest_alloc_free_mixed,
    },
    {
      .name = "mixed 1-32KB",
      .n_ops = 1 << 11,
      .arg0 = 32768,
      .fn = perftest_alloc_free_mixed,
    },
    {
      .name = "vec_add1",
      .n_ops = 1 << 20,
      .fn = perftest_vec_add1,
    }),
};
