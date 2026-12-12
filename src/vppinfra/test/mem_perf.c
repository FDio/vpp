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

/* large runs in a fragmented heap: objects of 1M fill 3/4 of the heap, then
 * all but every 4th of the first ones are freed, so their segments have
 * room for the bigger objects of the test, and every other one of the rest,
 * which leaves holes too small for them in all the other segments */
void __test_perf_fn
perftest_fragmented (test_perf_t *tp)
{
  u32 n = tp->n_ops;
  uword size = 1 << 20, n_fill = (tp->arg0 / size) * 3 / 4;
  clib_mem_heap_t *h = clib_mem_create_heap (0, tp->arg0, 1, "fragmented");
  void **fill = test_mem_alloc (n_fill * sizeof (void *));
  void **objs = test_mem_alloc (n * sizeof (void *));

  if (h == 0)
    return;

  for (uword i = 0; i < n_fill; i++)
    fill[i] = clib_mem_heap_alloc (h, size);

  for (uword i = 0; i < n_fill; i++)
    if (i < 2 * n ? i & 3 : i & 1)
      clib_mem_heap_free (h, fill[i]);

  test_perf_event_enable (tp);
  for (u32 i = 0; i < n; i++)
    objs[i] = clib_mem_heap_alloc (h, 1200 << 10);
  test_perf_event_disable (tp);

  clib_mem_destroy_heap (h);
}

/* a big object which is allocated, written and freed in turns, in a heap
 * which holds arg1 bytes of other objects */
void __test_perf_fn
perftest_transient (test_perf_t *tp)
{
  u32 n = tp->n_ops, n_other = tp->arg1 >> 20;
  uword size = tp->arg0;
  clib_mem_heap_t *h = clib_mem_create_heap (0, 1ULL << 30, 1, "transient");
  void **other = 0;
  u8 *p;

  if (h == 0)
    return;

  vec_validate (other, n_other);
  for (u32 i = 0; i < n_other; i++)
    other[i] = clib_mem_heap_alloc (h, 1 << 20);

  test_perf_event_enable (tp);
  for (u32 i = 0; i < n; i++)
    {
      p = clib_mem_heap_alloc (h, size);
      for (uword j = 0; j < size; j += 4096)
	p[j] = 1;
      clib_mem_heap_free (h, p);
    }
  test_perf_event_disable (tp);

  vec_free (other);
  clib_mem_destroy_heap (h);
}

/* allocations which fail in a heap which is full */
void __test_perf_fn
perftest_alloc_fail (test_perf_t *tp)
{
  u32 n = tp->n_ops, n_failed = 0;
  uword size = tp->arg0;
  clib_mem_heap_t *h = clib_mem_create_heap (0, 64 << 20, 1, "full");

  if (h == 0)
    return;

  while (clib_mem_heap_alloc_or_null (h, size))
    ;

  test_perf_event_enable (tp);
  for (u32 i = 0; i < n; i++)
    n_failed += clib_mem_heap_alloc_or_null (h, size) == 0;
  test_perf_event_disable (tp);

  ASSERT (n_failed == n);
  clib_mem_destroy_heap (h);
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
      .name = "fail 64B, heap full",
      .n_ops = 1 << 10,
      .arg0 = 64,
      .fn = perftest_alloc_fail,
    },
    {
      .name = "fail 64KB, heap full",
      .n_ops = 1 << 10,
      .arg0 = 64 << 10,
      .fn = perftest_alloc_fail,
    },
    {
      .name = "transient 8MB",
      .n_ops = 32,
      .arg0 = 8 << 20,
      .arg1 = 64 << 20,
      .fn = perftest_transient,
    },
    {
      .name = "transient 64MB",
      .n_ops = 32,
      .arg0 = 64 << 20,
      .arg1 = 64 << 20,
      .fn = perftest_transient,
    },
    {
      .name = "transient 64MB, 512MB used",
      .n_ops = 32,
      .arg0 = 64 << 20,
      .arg1 = 512 << 20,
      .fn = perftest_transient,
    },
    {
      .name = "fragmented 4GB",
      .n_ops = 64,
      .arg0 = 4ULL << 30,
      .fn = perftest_fragmented,
    },
    {
      .name = "fragmented 32GB",
      .n_ops = 64,
      .arg0 = 32ULL << 30,
      .fn = perftest_fragmented,
    }),
};
