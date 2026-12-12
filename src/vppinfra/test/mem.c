/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <pthread.h>
#include <vppinfra/format.h>
#include <vppinfra/lock.h>
#include <vppinfra/random.h>
#include <vppinfra/test/test.h>

#define TEST_HEAP_SZ	 (256ULL << 20)
#define TEST_N_SLOTS	 8192
#define TEST_N_ITER	 200000
#define TEST_N_THREADS	 8
#define TEST_THREAD_ITER 100000

typedef struct
{
  u8 *p;
  uword size;
  u8 tag;
} test_mem_slot_t;

static uword
test_mem_rand_size (u32 *seed, uword max_size)
{
  u32 r = random_u32 (seed);

  switch (r % (max_size > (1 << 21) ? 100 : 95))
    {
    case 0 ... 69:
      return 1 + (r >> 8) % 1024;
    case 70 ... 94:
      return 1 + (r >> 8) % 32768;
    case 95 ... 98:
      return 1 + (r >> 8) % (1 << 21);
    default:
      return (4 << 20) + (r >> 8) % (4 << 20);
    }
}

static uword
test_mem_rand_align (u32 *seed)
{
  u32 r = random_u32 (seed);

  if (r % 4)
    return 8;
  return 16 << ((r >> 8) % 9);
}

static void
test_mem_fill (test_mem_slot_t *s)
{
  if (s->size <= 4096)
    clib_memset (s->p, s->tag, s->size);
  else
    {
      clib_memset (s->p, s->tag, 64);
      clib_memset (s->p + s->size - 64, s->tag, 64);
    }
}

static int
test_mem_check_range (u8 *p, uword n, u8 tag)
{
  for (uword i = 0; i < n; i++)
    if (p[i] != tag)
      return 0;
  return 1;
}

static int
test_mem_check (test_mem_slot_t *s)
{
  if (s->size <= 4096)
    return test_mem_check_range (s->p, s->size, s->tag);
  return test_mem_check_range (s->p, 64, s->tag) &&
	 test_mem_check_range (s->p + s->size - 64, 64, s->tag);
}

static clib_error_t *
test_mem_stress (clib_error_t *err, clib_mem_heap_t *h, u32 seed, uword max_size)
{
  test_mem_slot_t *slots = clib_mem_alloc (TEST_N_SLOTS * sizeof (slots[0]));

  clib_memset (slots, 0, TEST_N_SLOTS * sizeof (slots[0]));

  for (u32 i = 0; i < TEST_N_ITER; i++)
    {
      test_mem_slot_t *s = slots + random_u32 (&seed) % TEST_N_SLOTS;

      if (s->p && random_u32 (&seed) % 8 == 0)
	{
	  uword new_size = test_mem_rand_size (&seed, max_size);
	  uword keep = clib_min (new_size, s->size);

	  if (!test_mem_check (s))
	    {
	      err = clib_error_return (err, "corrupted object %p size %lu", s->p, s->size);
	      goto done;
	    }

	  s->p = clib_mem_heap_realloc (h, s->p, new_size);
	  if (s->p == 0 || clib_mem_size (s->p) < new_size ||
	      !test_mem_check_range (s->p, clib_min (keep, 64), s->tag))
	    {
	      err = clib_error_return (err, "realloc to %lu failed", new_size);
	      goto done;
	    }

	  s->size = new_size;
	  s->tag++;
	  test_mem_fill (s);
	}
      else if (s->p)
	{
	  if (!test_mem_check (s))
	    {
	      err = clib_error_return (err, "corrupted object %p size %lu", s->p, s->size);
	      goto done;
	    }

	  clib_mem_heap_free (h, s->p);
	  s->p = 0;
	}
      else
	{
	  uword align = test_mem_rand_align (&seed);

	  s->size = test_mem_rand_size (&seed, max_size);
	  s->p = clib_mem_heap_alloc_aligned_or_null (h, s->size, align);
	  if (s->p == 0)
	    {
	      err = clib_error_return (err, "alloc size %lu align %lu failed\n%U", s->size, align,
				       format_clib_mem_heap, h, 3);
	      goto done;
	    }

	  if (!pointer_is_aligned (s->p, align) || clib_mem_size (s->p) < s->size ||
	      !clib_mem_heap_is_heap_object (h, s->p))
	    {
	      err = clib_error_return (err, "bad object %p size %lu (%lu) align %lu", s->p, s->size,
				       clib_mem_size (s->p), align);
	      goto done;
	    }

	  s->tag = random_u32 (&seed);
	  test_mem_fill (s);
	}
    }

done:
  for (u32 i = 0; i < TEST_N_SLOTS; i++)
    if (slots[i].p)
      clib_mem_heap_free (h, slots[i].p);

  clib_mem_free (slots);
  return err;
}

/* after everything is freed most of the heap must be available again */
static clib_error_t *
test_mem_check_empty (clib_error_t *err, clib_mem_heap_t *h, char *what)
{
  uword sz = clib_mem_get_heap_size (h) / 4 * 3;
  void *p = clib_mem_heap_alloc_or_null (h, sz);

  if (p == 0)
    return clib_error_return (err, "%s: cannot allocate %U after free\n%U", what,
			      format_memory_size, sz, format_clib_mem_heap, h, 3);
  clib_mem_heap_free (h, p);
  return err;
}

typedef struct
{
  clib_mem_heap_t *heap;
  u32 index;
  void **volatile mailbox;
} test_mem_thread_t;

static void *
test_mem_thread_fn (void *arg)
{
  test_mem_thread_t *t = arg, *next = t + 1;
  u32 seed = t->index;
  void *objs[64] = {};

  if (t->index == TEST_N_THREADS - 1)
    next = t - (TEST_N_THREADS - 1);

  clib_mem_set_heap (t->heap);

  for (u32 i = 0; i < TEST_THREAD_ITER; i++)
    {
      u32 k = random_u32 (&seed) % ARRAY_LEN (objs);
      void **box;

      if (objs[k])
	{
	  /* hand some objects to the next thread, it frees them */
	  if (i & 1)
	    clib_mem_free (objs[k]);
	  else if ((box = clib_mem_alloc (sizeof (void *))))
	    {
	      box[0] = objs[k];
	      box = __atomic_exchange_n (&next->mailbox, box, __ATOMIC_ACQ_REL);
	      if (box)
		{
		  clib_mem_free (box[0]);
		  clib_mem_free (box);
		}
	    }

	  objs[k] = 0;
	}
      else
	objs[k] = clib_mem_alloc (1 + random_u32 (&seed) % 2048);

      if ((box = __atomic_exchange_n (&t->mailbox, 0, __ATOMIC_ACQ_REL)))
	{
	  clib_mem_free (box[0]);
	  clib_mem_free (box);
	}
    }

  for (u32 k = 0; k < ARRAY_LEN (objs); k++)
    if (objs[k])
      clib_mem_free (objs[k]);

  return 0;
}

static clib_error_t *
test_mem_threads (clib_error_t *err, clib_mem_heap_t *h)
{
  test_mem_thread_t t[TEST_N_THREADS] = {};
  pthread_t tid[TEST_N_THREADS];

  for (u32 i = 0; i < TEST_N_THREADS; i++)
    {
      t[i].heap = h;
      t[i].index = i;
    }

  for (u32 i = 0; i < TEST_N_THREADS; i++)
    if (pthread_create (tid + i, 0, test_mem_thread_fn, t + i))
      return clib_error_return_unix (err, "pthread_create");

  for (u32 i = 0; i < TEST_N_THREADS; i++)
    pthread_join (tid[i], 0);

  for (u32 i = 0; i < TEST_N_THREADS; i++)
    if (t[i].mailbox)
      {
	clib_mem_heap_free (h, t[i].mailbox[0]);
	clib_mem_heap_free (h, t[i].mailbox);
      }

  return err;
}

#define TEST_N_HUGE_THREADS 4
#define TEST_HUGE_ITER	    1000

static int
test_mem_huge_ends_ok (u8 *p, uword size, u8 tag)
{
  return test_mem_check_range (p, 64, tag) && test_mem_check_range (p + size - 64, 64, tag);
}

/* each thread has one object of 2 segments at most, so the heap always has
 * room for another one, also while an object is moved */
static void *
test_mem_huge_thread_fn (void *arg)
{
  test_mem_thread_t *t = arg;
  clib_mem_heap_t *h = t->heap;
  u32 seed = t->index + 1;
  u8 tag = 0x80 + t->index, *p = 0;
  uword size = 0;

  for (u32 i = 0; i < TEST_HUGE_ITER; i++)
    {
      uword new_size = (9 << 19) + random_u32 (&seed) % (3 << 20);

      /* small steps stay in the last segment */
      if (p && random_u32 (&seed) % 2)
	new_size = clib_max (size + random_u32 (&seed) % (1 << 20), 11 << 19) - (1 << 19);

      if (p && !test_mem_huge_ends_ok (p, size, tag))
	return "huge object of a thread corrupted";

      if (p && random_u32 (&seed) % 8 == 0)
	{
	  clib_mem_heap_free (h, p);
	  p = 0;
	  continue;
	}

      p = clib_mem_heap_realloc (h, p, new_size);
      if (size && !test_mem_check_range (p, 64, tag))
	return "huge object of a thread lost data";

      size = new_size;
      clib_memset (p, tag, 64);
      clib_memset (p + size - 64, tag, 64);
    }

  clib_mem_heap_free (h, p);
  return 0;
}

/* huge objects of several threads, which take and return segments of the
 * same pool */
static clib_error_t *
test_mem_huge_threads (clib_error_t *err, clib_mem_heap_t *h)
{
  test_mem_thread_t t[TEST_N_HUGE_THREADS] = {};
  pthread_t tid[TEST_N_HUGE_THREADS];
  void *rv;

  for (u32 i = 0; i < TEST_N_HUGE_THREADS; i++)
    {
      t[i].heap = h;
      t[i].index = i;
    }

  for (u32 i = 0; i < TEST_N_HUGE_THREADS; i++)
    if (pthread_create (tid + i, 0, test_mem_huge_thread_fn, t + i))
      return clib_error_return_unix (err, "pthread_create");

  for (u32 i = 0; i < TEST_N_HUGE_THREADS; i++)
    {
      pthread_join (tid[i], &rv);
      if (rv && err == 0)
	err = clib_error_return (err, "%s", rv);
    }

  return err;
}

static void *
test_mem_cache_thread_fn (void *arg)
{
  clib_mem_heap_t *h = arg;
  void *small[1000], *large[16];

  for (u32 i = 0; i < ARRAY_LEN (small); i++)
    small[i] = clib_mem_heap_alloc (h, 64);

  for (u32 i = 0; i < ARRAY_LEN (large); i++)
    large[i] = clib_mem_heap_alloc (h, 64 << 10);

  for (u32 i = 0; i < ARRAY_LEN (small); i++)
    clib_mem_heap_free (h, small[i]);

  for (u32 i = 0; i < ARRAY_LEN (large); i++)
    clib_mem_heap_free (h, large[i]);

  return 0;
}

/* a thread which exits gives what its cache holds back to the heap, and
 * the next thread takes over its cache, which is all the heap still uses */
static clib_error_t *
test_mem_thread_exit (clib_error_t *err)
{
  clib_mem_heap_stats_t s = {};
  uword used = 0, n_used;
  pthread_t tid;
  clib_mem_heap_t *h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = 64 << 20,
    .name = "thread exit test",
    .thread_cache = 1,
  });

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  for (u32 i = 0; i < 2 && err == 0; i++)
    {
      if (pthread_create (&tid, 0, test_mem_cache_thread_fn, h))
	{
	  err = clib_error_return_unix (err, "pthread_create");
	  break;
	}

      pthread_join (tid, 0);
      clib_mem_heap_get_stats (h, &s, 1);
      n_used = 0;

      for (u32 c = 0; c < s.n_classes; c++)
	n_used += s.arenas[0].classes[c].n_used;

      if (i == 0)
	used = s.usage.bytes_used;

      if (vec_len (s.caches) != 1)
	err = clib_error_return (err, "%u caches after %u threads", vec_len (s.caches), i + 1);
      else if (s.caches[0].small_bytes || s.caches[0].large_bytes)
	err = clib_error_return (err, "cache of a thread which is gone holds %lu + %lu bytes",
				 s.caches[0].small_bytes, s.caches[0].large_bytes);
      else if (n_used || s.usage.bytes_used != used)
	err = clib_error_return (err, "%lu objects and %lu bytes used after thread %u is gone",
				 n_used, s.usage.bytes_used, i);
    }

  clib_mem_heap_stats_free (&s);
  clib_mem_destroy_heap (h);
  return err;
}

#define TEST_N_STATS_THREADS 32

typedef struct
{
  clib_mem_heap_t *heap;
  u32 start, n_done;
} test_mem_stats_threads_t;

static void *
test_mem_stats_thread_fn (void *arg)
{
  test_mem_stats_threads_t *t = arg;

  /* all threads take their cache at once, which grows the cache table */
  while (__atomic_load_n (&t->start, __ATOMIC_ACQUIRE) == 0)
    CLIB_PAUSE ();

  for (u32 i = 0; i < 100; i++)
    {
      u8 *p;

      test_mem_cache_thread_fn (t->heap);

      /* memory is given back to the kernel and taken again meanwhile */
      p = clib_mem_heap_alloc (t->heap, 6 << 20);
      p[0] = 1;
      clib_mem_heap_free (t->heap, p);
      clib_mem_trim (t->heap);
    }

  __atomic_fetch_add (&t->n_done, 1, __ATOMIC_RELEASE);
  return 0;
}

/* statistics are taken while threads create their caches and use them, what
 * is read must be sane meanwhile and exact once the threads are gone */
static clib_error_t *
test_mem_stats_threads (clib_error_t *err)
{
  test_mem_stats_threads_t t = {};
  pthread_t tid[TEST_N_STATS_THREADS];
  clib_mem_heap_stats_t s = {};
  clib_mem_cache_stats_t *cs;
  clib_mem_usage_t u;
  u32 n_threads = 0, n_samples = 0;
  uword n_used = 0, max_large = 0;

  t.heap = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    /* every thread may hold a 6M object, which takes 2 segments */
    .size = 512 << 20,
    .name = "stats threads test",
    .thread_cache = 1,
    .collapse = 1,
  });
  if (t.heap == 0)
    return clib_error_return (err, "cannot create heap");

  for (; n_threads < TEST_N_STATS_THREADS; n_threads++)
    if (pthread_create (tid + n_threads, 0, test_mem_stats_thread_fn, &t))
      {
	err = clib_error_return_unix (err, "pthread_create");
	break;
      }

  __atomic_store_n (&t.start, 1, __ATOMIC_RELEASE);

  while (err == 0 && __atomic_load_n (&t.n_done, __ATOMIC_ACQUIRE) < TEST_N_STATS_THREADS)
    {
      clib_mem_heap_get_stats (t.heap, &s, 1);
      clib_mem_get_heap_usage (t.heap, &u);
      n_samples++;

      if (vec_len (s.caches) > TEST_N_STATS_THREADS)
	err = clib_error_return (err, "%u caches of %u threads", vec_len (s.caches),
				 TEST_N_STATS_THREADS);
      else if (s.usage.bytes_used > s.usage.bytes_total || u.bytes_used > u.bytes_total)
	err = clib_error_return (err, "%lu and %lu bytes used of %lu", s.usage.bytes_used,
				 u.bytes_used, u.bytes_total);
      else if (u.bytes_free_reclaimed > u.bytes_total || s.thp_bytes > u.bytes_total)
	err = clib_error_return (err, "%lu bytes returned, %lu in hugepages, of %lu",
				 u.bytes_free_reclaimed, s.thp_bytes, u.bytes_total);

      vec_foreach (cs, s.caches)
	{
	  max_large = clib_max (max_large, cs->large_bytes);

	  for (u32 c = 0; c < s.n_classes && err == 0; c++)
	    if (cs->n_objs[c] > 64)
	      err = clib_error_return (err, "cache %u holds %u objects of class %u", cs->slot,
				       cs->n_objs[c], c);
	}

      if (err == 0 && max_large > 1 << 20)
	err = clib_error_return (err, "cache holds %lu bytes of large runs", max_large);
    }

  for (u32 i = 0; i < n_threads; i++)
    pthread_join (tid[i], 0);

  if (err == 0)
    {
      clib_mem_heap_get_stats (t.heap, &s, 1);

      for (u32 c = 0; c < s.n_classes; c++)
	for (u32 i = 0; i < vec_len (s.arenas); i++)
	  n_used += s.arenas[i].classes[c].n_used;

      if (n_samples == 0)
	err = clib_error_return (err, "no statistics taken while the threads ran");
      else if (vec_len (s.caches) != TEST_N_STATS_THREADS)
	err = clib_error_return (err, "%u caches after %u threads", vec_len (s.caches),
				 TEST_N_STATS_THREADS);
      else if (n_used)
	err = clib_error_return (err, "%lu objects used after the threads are gone", n_used);

      vec_foreach (cs, s.caches)
	if (err == 0 && (cs->small_bytes || cs->large_bytes || cs->n_refills == 0))
	  err = clib_error_return (err, "cache %u: %lu + %lu bytes, %lu refills", cs->slot,
				   cs->small_bytes, cs->large_bytes, cs->n_refills);
    }

  clib_mem_heap_stats_free (&s);
  clib_mem_destroy_heap (t.heap);
  return err;
}

/* an object which shrinks stays where it is when the heap has no room for
 * a smaller one */
static clib_error_t *
test_mem_shrink_full (clib_error_t *err)
{
  clib_mem_heap_t *h = clib_mem_create_heap (0, 256 << 10, 1, "shrink full test");
  void **objs = 0, *o;
  u8 *p, *q;

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  p = clib_mem_heap_alloc (h, 256);
  clib_memset (p, 0x5a, 256);

  while ((o = clib_mem_heap_alloc_or_null (h, 64)))
    vec_add1 (objs, o);

  q = clib_mem_heap_realloc (h, p, 64);
  if (q != p)
    err = clib_error_return (err, "object moved from %p to %p in a full heap", p, q);
  else if (!test_mem_check_range (q, 64, 0x5a))
    err = clib_error_return (err, "shrink in a full heap changed data");

  clib_mem_heap_free (h, q);

  vec_foreach_pointer (o, objs)
    clib_mem_heap_free (h, o);

  vec_free (objs);
  clib_mem_destroy_heap (h);
  return err;
}

/* realloc to the size the object has still has to give the alignment; 96
 * and 112 bytes are classes, and 96 fills the one of 112 with the redzone of
 * address sanitizer */
static clib_error_t *
test_mem_realloc_align (clib_error_t *err, clib_mem_heap_t *h)
{
  uword sizes[] = { 96, 112 };
  u32 n_tested = 0;

  for (u32 j = 0; j < ARRAY_LEN (sizes) && err == 0; j++)
    {
      u8 *objs[16], *p = 0, *q;
      uword sz = sizes[j];

      for (u32 i = 0; i < ARRAY_LEN (objs); i++)
	{
	  objs[i] = clib_mem_heap_alloc (h, sz);
	  if (p == 0 && !pointer_is_aligned (objs[i], 64))
	    p = objs[i];
	}

      if (p)
	{
	  clib_memset (p, 0x3c, sz);
	  q = clib_mem_heap_realloc_aligned (h, p, sz, 64);
	  n_tested++;

	  if (!pointer_is_aligned (q, 64))
	    err = clib_error_return (err, "realloc of %lu bytes aligned to 64 gives %p", sz, q);
	  else if (!test_mem_check_range (q, sz, 0x3c))
	    err = clib_error_return (err, "aligned realloc changed data");

	  for (u32 i = 0; i < ARRAY_LEN (objs); i++)
	    if (objs[i] == p)
	      objs[i] = q;
	}

      for (u32 i = 0; i < ARRAY_LEN (objs); i++)
	clib_mem_heap_free (h, objs[i]);
    }

  if (err == 0 && n_tested == 0)
    err = clib_error_return (err, "no object which is not aligned to 64");

  return err;
}

/* a heap out of whole segments still uses what is free in the segment of
 * the other kind, and a free run which has the alignment asked for */
static clib_error_t *
test_mem_exhaust_fit (clib_error_t *err)
{
  uword sz = (1 << 20) - (4 << 10), align = 2 << 20;
  clib_mem_heap_t *h = clib_mem_create_heap (0, 16 << 20, 1, "exhaust fit test");
  u8 *objs[16], *p, *q;
  u32 n = 0, i;

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  while (n < ARRAY_LEN (objs) && (objs[n] = clib_mem_heap_alloc_or_null (h, sz)))
    n++;

  if (n < 15)
    err = clib_error_return (err, "%u objects of %U in a heap of 16M", n, format_memory_size, sz);

  for (i = 0; i < n && !pointer_is_aligned (objs[i], align); i++)
    ;

  if (err == 0 && i < n && n < ARRAY_LEN (objs))
    {
      p = objs[i];
      clib_mem_heap_free (h, p);
      q = clib_mem_heap_alloc_aligned_or_null (h, sz, align);
      objs[i] = q;

      if (q != p)
	err = clib_error_return (err, "%p instead of the free aligned run at %p", q, p);
    }
  else if (err == 0)
    err = clib_error_return (err, "none of %u objects aligned to %U", n, format_memory_size, align);

  for (i = 0; i < n; i++)
    if (objs[i])
      clib_mem_heap_free (h, objs[i]);

  clib_mem_destroy_heap (h);
  return err;
}

/* memory which is freed for good goes back to the kernel without a trim,
 * memory which is freed and allocated again in turns stays */
static clib_error_t *
test_mem_auto_return (clib_error_t *err)
{
  uword n_small = 400000, n_large = 100;
  clib_mem_usage_t u;
  void **objs = 0;
  u8 *p;
  clib_mem_heap_t *h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = TEST_HEAP_SZ,
    .name = "auto return",
    .thread_cache = 1,
  });

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  /* an object of 2 segments, again and again */
  for (u32 i = 0; i < 100; i++)
    {
      p = clib_mem_heap_alloc (h, 6 << 20);
      clib_memset (p, 1, 6 << 20);
      clib_mem_heap_free (h, p);
    }

  /* the object doesn't get the same segments each time, so one of them
   * may be returned */
  clib_mem_get_heap_usage (h, &u);
  if (u.bytes_free_reclaimed > 4 << 20)
    err = clib_error_return (err, "%U returned while an object was allocated and freed in turns",
			     format_memory_size, u.bytes_free_reclaimed);

  /* 100M of large objects */
  vec_validate (objs, n_small - 1);

  for (u32 i = 0; i < n_large; i++)
    {
      objs[i] = clib_mem_heap_alloc (h, 1 << 20);
      clib_memset (objs[i], 1, 1 << 20);
    }

  for (u32 i = 0; i < n_large; i++)
    clib_mem_heap_free (h, objs[i]);

  clib_mem_get_heap_usage (h, &u);
  if (err == 0 && u.bytes_free_reclaimed < 64 << 20)
    err =
      clib_error_return (err, "%U returned after 100M of large objects were freed\n%U",
			 format_memory_size, u.bytes_free_reclaimed, format_clib_mem_heap, h, 3);

  /* 100M of small objects */
  for (u32 i = 0; i < n_small; i++)
    {
      objs[i] = clib_mem_heap_alloc (h, 256);
      clib_memset (objs[i], 1, 256);
    }

  for (u32 i = 0; i < n_small; i++)
    clib_mem_heap_free (h, objs[i]);

  clib_mem_get_heap_usage (h, &u);
  if (err == 0 && u.bytes_free_reclaimed < 64 << 20)
    err =
      clib_error_return (err, "%U returned after 100M of small objects were freed\n%U",
			 format_memory_size, u.bytes_free_reclaimed, format_clib_mem_heap, h, 3);

  vec_free (objs);
  clib_mem_destroy_heap (h);
  return err;
}

static uword
test_mem_empty_slab_bytes (clib_mem_heap_t *h)
{
  clib_mem_heap_stats_t s = {};
  clib_mem_arena_stats_t *a;
  uword n = 0;

  clib_mem_heap_get_stats (h, &s, 0);
  vec_foreach (a, s.arenas)
    n += a->empty_slab_bytes;
  clib_mem_heap_stats_free (&s);
  return n;
}

static void
test_mem_burst (clib_mem_heap_t *h, u8 ***objs, u32 n, uword size)
{
  for (u32 i = 0; i < n; i++)
    vec_add1 (*objs, clib_mem_heap_alloc (h, size));
}

static void
test_mem_burst_free (clib_mem_heap_t *h, u8 ***objs)
{
  vec_foreach_pointer (o, *objs)
    clib_mem_heap_free (h, o);
  vec_reset_length (*objs);
}

/* empty slabs of a burst which is freed go, the ones of a burst which
 * repeats stay, and they go again when other memory is needed instead */
static clib_error_t *
test_mem_empty_slab_keep (clib_error_t *err)
{
  clib_mem_heap_t *h = clib_mem_create_heap (0, 512 << 20, 1, "empty slab test");
  u32 n = 32768, n_other = 50000;
  uword burst = (uword) n * 1000, empty;
  u8 **objs = 0;

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  test_mem_burst (h, &objs, n, 1000);
  test_mem_burst_free (h, &objs);
  empty = test_mem_empty_slab_bytes (h);
  if (empty == 0 || empty > burst >> 2)
    err = clib_error_return (err, "%U of empty slabs kept after a burst of %U", format_memory_size,
			     empty, format_memory_size, burst);

  for (u32 i = 0; i < 2; i++)
    {
      test_mem_burst (h, &objs, n, 1000);
      test_mem_burst_free (h, &objs);
    }

  empty = test_mem_empty_slab_bytes (h);
  if (empty < burst >> 1)
    err = clib_error_return (err, "%U of empty slabs kept after 3 bursts of %U", format_memory_size,
			     empty, format_memory_size, burst);

  /* free segments which are resident, so the empty slabs are not given
   * back for the lack of memory */
  clib_mem_heap_free (h, clib_mem_heap_alloc (h, 256 << 20));

  test_mem_burst (h, &objs, n_other, 4000);
  empty = test_mem_empty_slab_bytes (h);
  if (empty > burst >> 2)
    err = clib_error_return (err, "%U of empty slabs kept while other memory was allocated",
			     format_memory_size, empty);

  test_mem_burst_free (h, &objs);
  vec_free (objs);
  clib_mem_destroy_heap (h);
  return err;
}

/* a small object uses a free run of a slab segment which can't hold a slab
 * when the heap has nothing else */
static clib_error_t *
test_mem_small_in_run (clib_error_t *err)
{
  clib_mem_heap_t *h = clib_mem_create_heap (0, 16 << 20, 1, "small in run test");
  u8 **objs = 0, *o, *p;
  u32 lowest = 0;

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  while ((o = clib_mem_heap_alloc_aligned_or_null (h, 4 << 10, 4 << 10)))
    vec_add1 (objs, o);

  /* the lowest run is in the first segment, which is for slabs */
  for (u32 i = 1; i < vec_len (objs); i++)
    if (objs[i] < objs[lowest])
      lowest = i;

  if (vec_len (objs))
    {
      clib_mem_heap_free (h, objs[lowest]);
      p = clib_mem_heap_alloc_or_null (h, 1 << 10);
      objs[lowest] = p;

      if (p == 0)
	err = clib_error_return (err, "no object of 1K in a heap with a free run of 4K");
    }
  else
    err = clib_error_return (err, "no runs of 4K in a heap of 16M");

  vec_foreach_pointer (o, objs)
    if (o)
      clib_mem_heap_free (h, o);

  vec_free (objs);
  clib_mem_destroy_heap (h);
  return err;
}

static void *
test_mem_thread_main_fn (void *arg __clib_unused)
{
  return clib_mem_get_heap () ? &clib_mem_thread_main : 0;
}

/* a thread which is gone is not in the list of thread mains any more */
static clib_error_t *
test_mem_thread_list (clib_error_t *err)
{
  pthread_t tid;
  void *tm = 0;

  if (pthread_create (&tid, 0, test_mem_thread_main_fn, 0))
    return clib_error_return_unix (err, "pthread_create");

  pthread_join (tid, &tm);

  if (tm == 0)
    return clib_error_return (err, "thread has no heap");

  for (clib_mem_thread_main_t *t = clib_mem_main.threads; t; t = t->next)
    if (t == tm)
      return clib_error_return (err, "thread main %p of a thread which is gone is listed", tm);

  return err;
}

static uword
test_mem_vm_pages (void)
{
  uword n = 0;
  FILE *f = fopen ("/proc/self/statm", "r");

  if (f == 0)
    return 0;

  if (fscanf (f, "%lu", &n) != 1)
    n = 0;

  fclose (f);
  return n;
}

/* a heap which can't be created leaves no address space reserved, and a
 * heap bigger than the allocator can describe is refused */
static clib_error_t *
test_mem_create_fail (clib_error_t *err)
{
  uword sz = (16ULL << 40) + (16 << 20), n_pages = test_mem_vm_pages ();
  clib_mem_heap_t *h;
  void *base;

  for (u32 i = 0; i < 128; i++)
    if ((h = clib_mem_create_heap (0, 0, 1, "no size")))
      {
	clib_mem_destroy_heap (h);
	return clib_error_return (err, "heap of no size created");
      }

  if (test_mem_vm_pages () > n_pages + 16)
    return clib_error_return (err, "%lu pages left behind by heaps which were not created",
			      test_mem_vm_pages () - n_pages);

  base = mmap (0, sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);

  /* not every machine has that much address space */
  if (base == MAP_FAILED)
    return err;

  h = clib_mem_create_heap (base, sz, 1, "too big");
  if (h)
    {
      err = clib_error_return (err, "heap of 16T created with %U free", format_memory_size,
			       clib_mem_get_heap_free_space (h));
      clib_mem_destroy_heap (h);
    }

  munmap (base, sz);
  return err;
}

#define TEST_N_CREATE_THREADS 8
#define TEST_N_CREATE_HEAPS   32

typedef struct
{
  u32 *start;
  clib_mem_heap_t *heaps[TEST_N_CREATE_HEAPS];
} test_mem_create_thread_t;

static void *
test_mem_create_thread_fn (void *arg)
{
  test_mem_create_thread_t *t = arg;

  while (__atomic_load_n (t->start, __ATOMIC_ACQUIRE) == 0)
    CLIB_PAUSE ();

  for (u32 i = 0; i < TEST_N_CREATE_HEAPS; i++)
    {
      t->heaps[i] = clib_mem_create_heap (0, 1 << 20, 1, "create test");
      if (t->heaps[i] == 0)
	return "cannot create heap";

      clib_mem_heap_free (t->heaps[i], clib_mem_heap_alloc (t->heaps[i], 64));
    }

  /* half of them stay, so the list of heaps keeps growing */
  for (u32 i = 0; i < TEST_N_CREATE_HEAPS; i += 2)
    {
      clib_mem_destroy_heap (t->heaps[i]);
      t->heaps[i] = 0;
    }

  return 0;
}

/* threads create and destroy heaps at once, which all are in one list */
static clib_error_t *
test_mem_create_threads (clib_error_t *err)
{
  test_mem_create_thread_t t[TEST_N_CREATE_THREADS] = {};
  pthread_t tid[TEST_N_CREATE_THREADS];
  u32 start = 0, n_threads = 0;
  void *rv;

  for (; n_threads < TEST_N_CREATE_THREADS; n_threads++)
    {
      t[n_threads].start = &start;
      if (pthread_create (tid + n_threads, 0, test_mem_create_thread_fn, t + n_threads))
	{
	  err = clib_error_return_unix (err, "pthread_create");
	  break;
	}
    }

  __atomic_store_n (&start, 1, __ATOMIC_RELEASE);

  for (u32 i = 0; i < n_threads; i++)
    {
      pthread_join (tid[i], &rv);
      if (rv && err == 0)
	err = clib_error_return (err, "%s", rv);
    }

  for (u32 i = 0; i < n_threads; i++)
    for (u32 j = 0; j < TEST_N_CREATE_HEAPS; j++)
      if (t[i].heaps[j])
	clib_mem_destroy_heap (t[i].heaps[j]);

  return err;
}

typedef struct
{
  clib_mem_heap_t *heap;
  pthread_barrier_t barrier;
  int failed;
} test_mem_destroy_t;

static void *
test_mem_destroy_thread_fn (void *arg)
{
  test_mem_destroy_t *t = arg;
  clib_mem_heap_t *h = t->heap;
  u8 *objs[256];

  for (u32 i = 0; i < ARRAY_LEN (objs); i++)
    objs[i] = clib_mem_heap_alloc (h, 64);

  for (u32 i = 0; i < ARRAY_LEN (objs); i++)
    clib_mem_heap_free (h, objs[i]);

  /* the heap goes away while the cache of this thread holds its objects */
  pthread_barrier_wait (&t->barrier);
  pthread_barrier_wait (&t->barrier);

  if ((h = t->heap) == 0)
    return 0;

  for (u32 i = 0; i < ARRAY_LEN (objs); i++)
    {
      objs[i] = clib_mem_heap_alloc (h, 64);
      clib_memset (objs[i], i, 64);
    }

  for (u32 i = 0; i < ARRAY_LEN (objs); i++)
    {
      if (!test_mem_check_range (objs[i], 64, i))
	t->failed = 1;
      clib_mem_heap_free (h, objs[i]);
    }

  return 0;
}

/* a heap destroyed while a thread has a cache in it: the thread exits, or
 * goes on with a new heap at the same address */
static clib_error_t *
test_mem_destroy_bound (clib_error_t *err, int reuse)
{
  uword size = 32 << 20;
  clib_mem_create_heap_args_t args = {
    .size = size,
    .name = "destroy test",
    .thread_cache = 1,
  };
  test_mem_destroy_t t = {};
  clib_mem_heap_stats_t s = {};
  pthread_t tid;

  if (reuse)
    {
      args.base = clib_mem_vm_map (0, size, CLIB_MEM_PAGE_SZ_DEFAULT, "test");
      if (args.base == CLIB_MEM_VM_MAP_FAILED)
	return clib_error_return (err, "clib_mem_vm_map failed");
    }

  t.heap = clib_mem_create_heap_ex (&args);
  pthread_barrier_init (&t.barrier, 0, 2);

  if (t.heap == 0)
    err = clib_error_return (err, "cannot create heap");
  else if (pthread_create (&tid, 0, test_mem_destroy_thread_fn, &t))
    {
      err = clib_error_return_unix (err, "pthread_create");
      clib_mem_destroy_heap (t.heap);
    }
  else
    {
      pthread_barrier_wait (&t.barrier);
      clib_mem_destroy_heap (t.heap);
      t.heap = reuse ? clib_mem_create_heap_ex (&args) : 0;
      pthread_barrier_wait (&t.barrier);
      pthread_join (tid, 0);

      if (reuse && t.heap == 0)
	err = clib_error_return (err, "cannot create heap again");
      else if (t.failed)
	err = clib_error_return (err, "objects of the new heap corrupted");
      else if (reuse)
	{
	  clib_mem_heap_get_stats (t.heap, &s, 1);

	  for (u32 c = 0; c < s.n_classes && err == 0; c++)
	    if (s.arenas[0].classes[c].n_used || s.arenas[0].classes[c].n_cached)
	      err =
		clib_error_return (err, "objects of the new heap left after the thread is gone");

	  clib_mem_heap_stats_free (&s);
	}

      if (t.heap)
	clib_mem_destroy_heap (t.heap);
    }

  pthread_barrier_destroy (&t.barrier);

  if (reuse)
    clib_mem_vm_unmap (args.base);

  return err;
}

/* a huge object fits 4 segments, also with the redzone it has with address
 * sanitizer */
#define TEST_HUGE_MAX_SZ ((16 << 20) - (4 << 10))

/* huge objects grow and shrink in place inside their last segment and across
 * segments, while large objects take the rest of their last segments.
 *
 * The heap is of this test alone and has no thread caches, so there is
 * always room: 4 huge objects take 16 segments at most, the 4 large ones
 * keep 4 more from being free and the metadata 1, which leaves 43 of 64 in
 * 10 runs at most, so one of them holds the 4 segments an object needs
 * while it is moved. */
static clib_error_t *
test_mem_huge (clib_error_t *err)
{
  test_mem_slot_t huge[4] = {}, large[4] = {};
  clib_mem_usage_t u0, u1;
  u32 seed = 3;
  clib_mem_heap_t *h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = TEST_HEAP_SZ,
    .name = "huge test",
  });

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  clib_mem_get_heap_usage (h, &u0);

  for (u32 i = 0; i < 4000 && err == 0; i++)
    {
      test_mem_slot_t *s = huge + random_u32 (&seed) % ARRAY_LEN (huge);
      test_mem_slot_t *l = large + random_u32 (&seed) % ARRAY_LEN (large);
      uword old = s->p ? s->size : 0, size = (2 << 20) + random_u32 (&seed) % (14 << 20);

      /* small steps stay in the last segment or just cross its end */
      if (old && random_u32 (&seed) % 2)
	size = clib_max (old + random_u32 (&seed) % (2 << 20), 3 << 20) - (1 << 20);

      size = clib_min (size, TEST_HUGE_MAX_SZ);

      if (old && !test_mem_check (s))
	err = clib_error_return (err, "corrupted huge object %p size %lu", s->p, old);
      else if (old && random_u32 (&seed) % 16 == 0)
	{
	  clib_mem_heap_free (h, s->p);
	  s->p = 0;
	}
      else
	{
	  s->p = clib_mem_heap_realloc (h, s->p, size);
	  if (s->p == 0 || clib_mem_size (s->p) < size)
	    err = clib_error_return (err, "realloc from %lu to %lu failed", old, size);
	  else if (old && (!test_mem_check_range (s->p, 64, s->tag) ||
			   (size >= old && !test_mem_check_range (s->p + old - 64, 64, s->tag))))
	    err = clib_error_return (err, "realloc from %lu to %lu lost data", old, size);
	  s->size = size;
	  s->tag++;
	  test_mem_fill (s);
	}

      if (err)
	break;

      if (l->p)
	{
	  if (!test_mem_check (l))
	    err = clib_error_return (err, "corrupted large object %p size %lu", l->p, l->size);
	  clib_mem_heap_free (h, l->p);
	  l->p = 0;
	}
      else
	{
	  l->size = (32 << 10) + random_u32 (&seed) % (512 << 10);
	  l->p = clib_mem_heap_alloc (h, l->size);
	  l->tag = random_u32 (&seed);
	  test_mem_fill (l);
	}
    }

  for (u32 i = 0; i < ARRAY_LEN (huge); i++)
    clib_mem_heap_free (h, huge[i].p);
  for (u32 i = 0; i < ARRAY_LEN (large); i++)
    clib_mem_heap_free (h, large[i].p);

  clib_mem_trim (h);
  clib_mem_get_heap_usage (h, &u1);
  if (err == 0 && u1.bytes_used != u0.bytes_used)
    err = clib_error_return (err, "%lu bytes still used after free\n%U",
			     u1.bytes_used - u0.bytes_used, format_clib_mem_heap, h, 3);

  if (err == 0)
    err = test_mem_check_empty (err, h, "huge");

  clib_mem_destroy_heap (h);
  return err;
}

static clib_error_t *
test_mem_vec (clib_error_t *err, clib_mem_heap_t *h)
{
  clib_mem_heap_t *old = clib_mem_set_heap (h);
  u32 *v = 0;

  for (u32 i = 0; i < 4 << 20; i++)
    vec_add1 (v, i);

  clib_mem_set_heap (old);

  /* active heap differs, size must come from the registry */
  if (clib_mem_size (vec_header (v)) < vec_len (v) * sizeof (u32))
    err = clib_error_return (err, "vec size lookup failed");

  for (u32 i = 0; i < vec_len (v); i++)
    if (v[i] != i)
      {
	err = clib_error_return (err, "vec content mismatch at %u", i);
	break;
      }

  clib_mem_set_heap (h);
  vec_free (v);
  clib_mem_set_heap (old);
  return err;
}

/* a size beyond the heap must fail, also when a cached run has the same
 * low bits of the number of blocks */
static clib_error_t *
test_mem_oversize (clib_error_t *err, clib_mem_heap_t *h)
{
  uword size = 40 << 10;
  void *p = clib_mem_heap_alloc (h, size);

  clib_mem_heap_free (h, p);

  p = clib_mem_heap_alloc_or_null (h, (1ULL << 44) + size);
  if (p)
    err = clib_error_return (err, "allocation of 16T returned an object of %lu bytes",
			     clib_mem_size (p));

  clib_mem_heap_free (h, p);
  return err;
}

/* a small object which shrinks a lot must not keep its memory */
static clib_error_t *
test_mem_shrink (clib_error_t *err, clib_mem_heap_t *h)
{
  clib_mem_heap_stats_t s = {};
  u8 *p = clib_mem_heap_alloc (h, 128 << 10), *q;

  /* a run of blocks which gives blocks back */
  p = clib_mem_heap_realloc (h, p, 64 << 10);
  clib_mem_heap_get_stats (h, &s, 0);

  for (u32 i = 0; i < vec_len (s.arenas); i++)
    if (s.arenas[i].large_bytes > clib_mem_get_heap_size (h))
      err = clib_error_return (err, "%lu bytes in large objects after one was shrunk",
			       s.arenas[i].large_bytes);

  clib_mem_heap_stats_free (&s);
  clib_mem_heap_free (h, p);

  p = clib_mem_heap_alloc (h, 32 << 10);
  p[0] = 0xa5;
  q = p;
  p = clib_mem_heap_realloc (h, p, 20 << 10);
  if (p != q)
    err = clib_error_return (err, "object moved when shrunk to 20K");

  p = clib_mem_heap_realloc (h, p, 100);
  if (clib_mem_size (p) > 200 || p[0] != 0xa5)
    err = clib_error_return (err, "object shrunk to 100 bytes has %lu, first byte %x",
			     clib_mem_size (p), p[0]);

  clib_mem_heap_free (h, p);
  return err;
}

/* objects allocated after clib_mem_set_numa must be on that node */
static clib_error_t *
test_mem_numa (clib_error_t *err, clib_mem_heap_t *h)
{
  clib_mem_heap_t *old_heap = clib_mem_set_heap (h);
  clib_mem_page_sz_t log2_page_sz = clib_mem_get_log2_page_size ();
  uword sizes[] = {
    64,
    64 << 10,
  };
  int numa = -1;

  while ((numa = vlib_mem_get_next_numa_node (numa)) != -1)
    for (u32 i = 0; i < ARRAY_LEN (sizes); i++)
      {
	clib_mem_page_stats_t stats = {};
	u8 old = clib_mem_set_numa (numa);
	u8 *p = clib_mem_alloc (sizes[i]);

	clib_mem_set_numa (old);
	if (old != VEC_NUMA_UNSPECIFIED)
	  err = clib_error_return (err, "unexpected numa %u", old);

	p[0] = 1;
	clib_mem_get_page_stats (p, log2_page_sz, 1, &stats);
	if (stats.per_numa[numa] != 1)
	  err =
	    clib_error_return (err, "%U object not on numa %u", format_memory_size, sizes[i], numa);
	clib_mem_free (p);
      }

  clib_mem_set_heap (old_heap);
  return err;
}

/* objects are found in their heap also when another heap is active */
static clib_error_t *
test_mem_other_heap (clib_error_t *err)
{
  clib_mem_heap_t *a = clib_mem_create_heap (0, 64 << 20, 1, "test a");
  clib_mem_heap_t *b = clib_mem_create_heap (0, 64 << 20, 1, "test b");
  clib_mem_heap_t *old = clib_mem_get_heap ();
  uword sizes[] = {
    64,
    64 << 10,
    8 << 20,
  };
  void *p[ARRAY_LEN (sizes)];

  for (u32 i = 0; i < ARRAY_LEN (sizes); i++)
    p[i] = clib_mem_heap_alloc (a, sizes[i]);

  clib_mem_set_heap (b);

  for (u32 i = 0; i < ARRAY_LEN (sizes); i++)
    {
      if (clib_mem_size (p[i]) < sizes[i])
	err = clib_error_return (err, "size of %U object in other heap is %U", format_memory_size,
				 sizes[i], format_memory_size, clib_mem_size (p[i]));
      p[i] = clib_mem_realloc (p[i], sizes[i] << 1);
      clib_mem_free (p[i]);
    }

  clib_mem_set_heap (old);

  if (err == 0)
    err = test_mem_check_empty (err, a, "other heap");

  clib_mem_destroy_heap (b);
  clib_mem_destroy_heap (a);
  return err;
}

typedef struct
{
  u32 n_events[CLIB_MEM_LOG_LEVEL_DEBUG + 1];
  u8 *last;
} test_mem_log_t;

static test_mem_log_t test_mem_log_data;

/* formats the message, so it allocates like vlib_log */
static void
test_mem_log_fn (clib_mem_heap_t *h, clib_mem_log_level_t level, char *fmt, va_list *va)
{
  test_mem_log_t *l = &test_mem_log_data;

  l->n_events[level]++;
  vec_reset_length (l->last);
  l->last = va_format (l->last, fmt, va);
  vec_add1 (l->last, 0);
}

static clib_error_t *
test_mem_log (clib_error_t *err)
{
  test_mem_log_t *l = &test_mem_log_data;
  clib_mem_heap_t *h;
  void *p;

  clib_mem_set_log_cb (test_mem_log_fn);
  clib_mem_set_log_level (CLIB_MEM_LOG_LEVEL_DEBUG);

  h = clib_mem_create_heap (0, 32 << 20, 1, "log test");
  if (l->n_events[CLIB_MEM_LOG_LEVEL_INFO] != 1 || strstr ((char *) l->last, "created") == 0)
    err = clib_error_return (err, "no info message when the heap was created");

  p = clib_mem_heap_alloc (h, 8 << 20);
  clib_memset (p, 1, 8 << 20);
  clib_mem_heap_free (h, p);
  clib_mem_trim (h);
  if (l->n_events[CLIB_MEM_LOG_LEVEL_DEBUG] == 0 || strstr ((char *) l->last, "returned") == 0)
    err = clib_error_return (err, "no debug message when trim returned pages");

  /* info is above the warn level */
  clib_mem_set_log_level (CLIB_MEM_LOG_LEVEL_WARN);
  clib_mem_destroy_heap (h);
  if (l->n_events[CLIB_MEM_LOG_LEVEL_INFO] != 1)
    err = clib_error_return (err, "info logged above the log level");

  clib_mem_set_log_cb (0);
  clib_mem_set_log_level (CLIB_MEM_LOG_LEVEL_DEBUG);
  h = clib_mem_create_heap (0, 32 << 20, 1, "log test");
  clib_mem_destroy_heap (h);
  if (l->n_events[CLIB_MEM_LOG_LEVEL_INFO] != 1)
    err = clib_error_return (err, "event logged without a callback");

  clib_mem_set_log_level (CLIB_MEM_LOG_LEVEL_WARN);
  vec_free (l->last);
  return err;
}

/* the snapshot counts the objects of a class exactly: used while allocated,
 * then free in slabs or kept by the cache of this thread; the class is the
 * one with the most used objects, with AddressSanitizer objects are bigger */
static clib_error_t *
test_mem_stats (clib_error_t *err)
{
  clib_mem_heap_stats_t s = {};
  clib_mem_class_stats_t *cls;
  u32 n = 1000, c = 0;
  void **objs = 0;
  clib_mem_heap_t *h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = 64 << 20,
    .name = "stats test",
    .thread_cache = 1,
  });

  for (u32 i = 0; i < n; i++)
    vec_add1 (objs, clib_mem_heap_alloc (h, 64));

  clib_mem_heap_get_stats (h, &s, 1);

  for (u32 i = 1; i < s.n_classes; i++)
    if (s.arenas[0].classes[i].n_used > s.arenas[0].classes[c].n_used)
      c = i;

  cls = s.arenas[0].classes + c;
  if (cls->n_used != n || cls->n_used + cls->n_free + cls->n_cached != cls->n_objs)
    err = clib_error_return (err, "class %u: %lu used of %lu, %lu free, %lu cached", cls->size,
			     cls->n_used, cls->n_objs, cls->n_free, cls->n_cached);
  if (vec_len (s.caches) != 1 || s.caches[0].n_objs[c] != cls->n_cached)
    err = clib_error_return (err, "%u caches, expected the one of this thread", vec_len (s.caches));

  vec_foreach_pointer (p, objs)
    clib_mem_heap_free (h, p);

  clib_mem_heap_get_stats (h, &s, 1);
  cls = s.arenas[0].classes + c;
  if (cls->n_used || cls->n_free + cls->n_cached != cls->n_objs)
    err =
      clib_error_return (err, "%lu objects of class %u used after free", cls->n_used, cls->size);

  clib_mem_heap_stats_free (&s);
  vec_free (objs);
  clib_mem_destroy_heap (h);
  return err;
}

/* the collapse keeps the data, and leaves sparse ranges alone, so it
 * doesn't make untouched pages resident; without transparent hugepages
 * the heap turns collapsing off */
static clib_error_t *
test_mem_collapse (clib_error_t *err)
{
  u32 log2_page_sz = clib_mem_get_log2_page_size ();
  uword sz = 8 << 20, n_pages = sz >> log2_page_sz, n_resident = 0;
  clib_mem_heap_stats_t s = {};
  u8 *resident = 0;
  u32 *dense;
  u8 *sparse;
  clib_mem_heap_t *h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = 64 << 20,
    .name = "collapse test",
    .collapse = 1,
  });

  dense = clib_mem_heap_alloc (h, sz);
  for (u32 i = 0; i < sz / sizeof (u32); i++)
    dense[i] = i;

  sparse = clib_mem_heap_alloc (h, sz);
  for (uword i = 0; i < n_pages; i += 64)
    sparse[i << log2_page_sz] = 1;

  for (u32 i = 0; i < 4; i++)
    clib_mem_trim (h);

  for (u32 i = 0; i < sz / sizeof (u32); i++)
    if (dense[i] != i)
      {
	err = clib_error_return (err, "collapse changed data at offset %u", i);
	break;
      }

  vec_validate (resident, n_pages - 1);

  if (mincore (sparse, sz, resident) == 0)
    for (uword i = 0; i < n_pages; i++)
      n_resident += resident[i] & 1;

  if (n_resident > n_pages / 64)
    err = clib_error_return (err, "%lu pages of a sparse object resident, expected %lu", n_resident,
			     n_pages / 64);

  vec_free (resident);
  clib_mem_heap_free (h, dense);
  clib_mem_heap_free (h, sparse);

  /* memory which went back to the kernel is not in hugepages any more */
  clib_mem_trim (h);
  clib_mem_heap_get_stats (h, &s, 0);
  if (err == 0 && s.thp_bytes && s.n_return_failures == 0)
    err = clib_error_return (err, "%lu bytes in hugepages after all was freed, %lu returned",
			     s.thp_bytes, s.usage.bytes_free_reclaimed);

  clib_mem_heap_stats_free (&s);
  clib_mem_destroy_heap (h);
  return err;
}

static uword
test_mem_thp_bytes (clib_mem_heap_t *h)
{
  clib_mem_heap_stats_t s = {};
  uword n;

  clib_mem_heap_get_stats (h, &s, 0);
  n = s.thp_bytes;
  clib_mem_heap_stats_free (&s);
  return n;
}

/* a heap which grows is collapsed by the thread which makes it grow,
 * without a trim; nothing to test where a trim can't collapse either */
static clib_error_t *
test_mem_collapse_on_growth (clib_error_t *err)
{
  clib_mem_create_heap_args_t args = {
    .size = 256 << 20,
    .name = "collapse on growth test",
    .collapse = 1,
  };
  clib_mem_heap_t *h = clib_mem_create_heap_ex (&args);
  uword sz = 1 << 20, n_trim;
  u8 *objs[32];

  for (u32 i = 0; i < ARRAY_LEN (objs); i++)
    {
      objs[i] = clib_mem_heap_alloc (h, sz);
      clib_memset (objs[i], 1, sz);
    }

  if (test_mem_thp_bytes (h) == 0)
    {
      for (u32 i = 0; i < 4; i++)
	clib_mem_trim (h);

      n_trim = test_mem_thp_bytes (h);
      if (n_trim)
	err = clib_error_return (err, "nothing collapsed while the heap grew, %U by a trim",
				 format_memory_size, n_trim);
    }

  for (u32 i = 0; i < ARRAY_LEN (objs); i++)
    clib_mem_heap_free (h, objs[i]);

  clib_mem_destroy_heap (h);
  return err;
}

/* all pages of a populated heap are resident; a kernel which can't populate
 * leaves the heap as it is, without the flag */
static clib_error_t *
test_mem_populate (clib_error_t *err)
{
  u32 log2_page_sz = clib_mem_get_log2_page_size ();
  uword sz = 32 << 20, n_pages = sz >> log2_page_sz, n_resident = 0;
  clib_mem_heap_t *h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = sz,
    .name = "populate test",
    .populate = 1,
  });
  u8 *s, *resident = 0;

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  s = format (0, "%U%c", format_clib_mem_heap, h, 0, 0);
  vec_validate (resident, n_pages - 1);

  if (strstr ((char *) s, ", populated") && mincore (clib_mem_get_heap_base (h), sz, resident) == 0)
    {
      for (uword i = 0; i < n_pages; i++)
	n_resident += resident[i] & 1;

      if (n_resident != n_pages)
	err = clib_error_return (err, "%lu of %lu pages of a populated heap resident", n_resident,
				 n_pages);
    }

  vec_free (resident);
  vec_free (s);
  clib_mem_destroy_heap (h);
  return err;
}

static int
test_mem_in_heap (clib_mem_heap_t *h, u8 *p, uword size)
{
  u8 *base = clib_mem_get_heap_base (h);

  return p >= base && p + size <= base + clib_mem_get_heap_size (h);
}

/* a heap whose last segment is shorter than the others: huge objects must
 * not end beyond it, and nothing of the mapping stays behind */
static clib_error_t *
test_mem_short_seg (clib_error_t *err)
{
  uword size = 17 << 20, sz;
  clib_mem_heap_t *h = clib_mem_create_heap (0, size, 1, "short segment");
  u8 *p, *q, *end, vec;

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  end = (u8 *) clib_mem_get_heap_base (h) + clib_mem_get_heap_size (h);

  /* in the segment before the last one, which is 1M: no room to grow to
   * 5.5M where it is */
  sz = 3 << 20;
  p = clib_mem_heap_alloc_or_null (h, sz);
  if (p == 0 || !test_mem_in_heap (h, p, sz))
    err =
      clib_error_return (err, "%U object at %p, heap ends at %p", format_memory_size, sz, p, end);
  else
    {
      clib_memset (p, 0xa5, sz);
      sz = 11 << 19;
      p = clib_mem_heap_realloc (h, p, sz);

      if (!test_mem_in_heap (h, p, sz))
	err = clib_error_return (err, "object grown to %U at %p, heap ends at %p",
				 format_memory_size, sz, p, end);
      else if (!test_mem_check_range (p, 3 << 20, 0xa5))
	err = clib_error_return (err, "object grown to %U lost data", format_memory_size, sz);
      else
	clib_memset (p, 0xa5, sz);
    }

  clib_mem_heap_free (h, p);

  /* with 2 segments taken, only the last 2 are left, which are 5M: they
   * don't hold 6M, but 4.5M; the first object leaves room for the redzone
   * it has with address sanitizer */
  q = err ? 0 : clib_mem_heap_alloc_or_null (h, (8 << 20) - (4 << 10));
  if (q == 0 && err == 0)
    err = clib_error_return (err, "cannot allocate 2 segments in an empty heap");

  sz = 6 << 20;
  p = err ? 0 : clib_mem_heap_alloc_or_null (h, sz);
  if (p)
    err =
      clib_error_return (err, "%U object at %p, heap ends at %p", format_memory_size, sz, p, end);

  clib_mem_heap_free (h, p);

  sz = 9 << 19;
  p = err ? 0 : clib_mem_heap_alloc_or_null (h, sz);
  if (p && !test_mem_in_heap (h, p, sz))
    err =
      clib_error_return (err, "%U object at %p, heap ends at %p", format_memory_size, sz, p, end);
  else if (p)
    clib_memset (p, 0xa5, sz);
  else if (err == 0)
    err =
      clib_error_return (err, "cannot allocate %U in the last segments", format_memory_size, sz);

  clib_mem_heap_free (h, q);
  clib_mem_heap_free (h, p);
  clib_mem_destroy_heap (h);

  if (err == 0 && (mincore (end, clib_mem_get_page_size (), &vec) == 0 || errno != ENOMEM))
    err = clib_error_return (err, "memory after the heap still mapped when it is destroyed");

  return err;
}

/* objects of no bytes have an address of their own, whatever the alignment */
static clib_error_t *
test_mem_zero_size (clib_error_t *err, clib_mem_heap_t *h)
{
  uword aligns[] = { 8, 64, 4 << 10, 64 << 10, 4 << 20 };
  void *p[ARRAY_LEN (aligns)], *q[ARRAY_LEN (aligns)];

  for (u32 i = 0; i < ARRAY_LEN (aligns); i++)
    {
      p[i] = clib_mem_heap_alloc_aligned (h, 0, aligns[i]);
      q[i] = clib_mem_heap_alloc (h, 4 << 10);
      clib_memset (q[i], i, 4 << 10);
    }

  for (u32 i = 0; i < ARRAY_LEN (aligns) && err == 0; i++)
    {
      if (p[i] == 0 || !pointer_is_aligned (p[i], aligns[i]))
	err = clib_error_return (err, "size 0 align %lu: %p", aligns[i], p[i]);

      for (u32 j = 0; j < ARRAY_LEN (aligns) && err == 0; j++)
	if (p[i] == q[j] || (i != j && p[i] == p[j]))
	  err = clib_error_return (err, "size 0 align %lu: %p is another object", aligns[i], p[i]);

      if (!test_mem_check_range (q[i], 4 << 10, i))
	err = clib_error_return (err, "object after one of size 0 corrupted");
    }

  for (u32 i = 0; i < ARRAY_LEN (aligns); i++)
    {
      clib_mem_heap_free (h, p[i]);
      clib_mem_heap_free (h, q[i]);
    }

  return err;
}

/* an alignment which is not a power of 2 is rounded up to one, the object
 * has the size asked for */
static clib_error_t *
test_mem_odd_align (clib_error_t *err, clib_mem_heap_t *h)
{
  uword aligns[] = { 17, 24, 31, 33, 48, 100, 1000, 3000, 4095, 5000, 12 << 10, 100000 };
  uword sizes[] = { 1, 100, 1000, 5000, 32 << 10, 100 << 10 };

  for (u32 i = 0; i < ARRAY_LEN (aligns) && err == 0; i++)
    for (u32 j = 0; j < ARRAY_LEN (sizes) && err == 0; j++)
      {
	u8 *p = clib_mem_heap_alloc_aligned (h, sizes[j], aligns[i]);
	u8 *q = clib_mem_heap_alloc_aligned (h, sizes[j], aligns[i]);

	if (clib_mem_size (p) < sizes[j] || !pointer_is_aligned (p, max_pow2 (aligns[i])) ||
	    !pointer_is_aligned (q, max_pow2 (aligns[i])))
	  err = clib_error_return (err, "size %lu align %lu: %p has %lu bytes, next one is %p",
				   sizes[j], aligns[i], p, clib_mem_size (p), q);
	else
	  {
	    clib_memset (p, 1, sizes[j]);
	    clib_memset (q, 2, sizes[j]);
	    if (!test_mem_check_range (p, sizes[j], 1))
	      err =
		clib_error_return (err, "size %lu align %lu: objects overlap", sizes[j], aligns[i]);
	  }

	clib_mem_heap_free (h, p);
	clib_mem_heap_free (h, q);
      }

  return err;
}

/* a small heap holds an address with an alignment bigger than the heap */
static clib_error_t *
test_mem_big_align (clib_error_t *err)
{
  uword align = 1 << 20, size = 128 << 10;
  u8 *base = clib_mem_vm_map (0, 3 * align, CLIB_MEM_PAGE_SZ_DEFAULT, "test"), *p;
  clib_mem_heap_t *h;

  if (base == CLIB_MEM_VM_MAP_FAILED)
    return clib_error_return (err, "clib_mem_vm_map failed");

  h = clib_mem_create_heap ((void *) round_pow2 (pointer_to_uword (base) + size, align) - size / 2,
			    size, 1, "big align");
  if (h == 0)
    err = clib_error_return (err, "cannot create heap");
  else
    {
      p = clib_mem_heap_alloc_aligned_or_null (h, 64, align);
      if (p == 0 || !pointer_is_aligned (p, align))
	err = clib_error_return (err, "size 64 align %lu: %p", align, p);
      clib_mem_heap_free (h, p);
      clib_mem_destroy_heap (h);
    }

  clib_mem_vm_unmap (base);
  return err;
}

/* requests which can't be met fail, they don't wrap into small ones */
static clib_error_t *
test_mem_wrap (clib_error_t *err, clib_mem_heap_t *h)
{
  void *p;

  for (u32 i = 0; i < 32 && err == 0; i++)
    {
      p = clib_mem_heap_alloc_or_null (h, ~(uword) 0 - i);
      if (p)
	err = clib_error_return (err, "allocated %p for %lu bytes", p, ~(uword) 0 - i);
      clib_mem_heap_free (h, p);
    }

  for (u32 i = 44; i < 64 && err == 0; i++)
    {
      p = clib_mem_heap_alloc_aligned_or_null (h, 64, 1ULL << i);
      if (p)
	err = clib_error_return (err, "allocated %p aligned to 2^%u", p, i);
      clib_mem_heap_free (h, p);
    }

  /* not a power of 2, rounded up to one which is too big */
  for (u32 i = 42; i < 64 && err == 0; i++)
    {
      p = clib_mem_heap_alloc_aligned_or_null (h, 64, (3ULL << i) - (i & 1));
      if (p)
	err = clib_error_return (err, "allocated %p aligned to 3 * 2^%u", p, i);
      clib_mem_heap_free (h, p);
    }

  return err;
}

#define TEST_N_REGISTRY_HEAPS 1100

static void *
test_mem_registry_thread_fn (void *arg)
{
  test_mem_thread_t *t = arg;

  /* neither the heap of this thread nor the main one, so the registry
   * finds the heap of the object */
  while (__atomic_load_n (&t->mailbox, __ATOMIC_RELAXED) == 0)
    clib_mem_free (clib_mem_heap_alloc (t->heap, 64));

  return 0;
}

/* the registry grows while other threads look heaps up */
static clib_error_t *
test_mem_registry (clib_error_t *err)
{
  clib_mem_heap_t *heaps[TEST_N_REGISTRY_HEAPS] = {};
  test_mem_thread_t t[2] = {};
  pthread_t tid[2];
  void *p;

  t[0].heap = t[1].heap = heaps[0] = clib_mem_create_heap (0, 1 << 20, 1, "registry test");
  if (heaps[0] == 0)
    return clib_error_return (err, "cannot create heap");

  for (u32 i = 0; i < 2; i++)
    if (pthread_create (tid + i, 0, test_mem_registry_thread_fn, t + i))
      {
	err = clib_error_return_unix (err, "pthread_create");
	t[i].heap = 0;
      }

  for (u32 i = 1; i < TEST_N_REGISTRY_HEAPS && err == 0; i++)
    if ((heaps[i] = clib_mem_create_heap (0, 64 << 10, 1, "registry test %u", i)) == 0)
      err = clib_error_return (err, "cannot create heap %u", i);

  /* all of them are found */
  for (u32 i = 1; i < TEST_N_REGISTRY_HEAPS && err == 0; i++)
    {
      p = clib_mem_heap_alloc (heaps[i], 64);
      if (clib_mem_size (p) < 64)
	err = clib_error_return (err, "object of heap %u not found", i);
      clib_mem_free (p);
    }

  for (u32 i = 0; i < 2; i++)
    if (t[i].heap)
      {
	__atomic_store_n (&t[i].mailbox, (void *) 1, __ATOMIC_RELAXED);
	pthread_join (tid[i], 0);
      }

  for (u32 i = 0; i < TEST_N_REGISTRY_HEAPS; i++)
    if (heaps[i])
      clib_mem_destroy_heap (heaps[i]);

  return err;
}

/* an aligned object which fits the only free run just so */
static clib_error_t *
test_mem_align_fit (clib_error_t *err)
{
  uword size = 2 << 20, align = 64 << 10, sz = size - align - 64;
  u8 *base = clib_mem_vm_map (0, size + align, CLIB_MEM_PAGE_SZ_DEFAULT, "test");
  clib_mem_heap_t *h;
  void *p;

  if (base == CLIB_MEM_VM_MAP_FAILED)
    return clib_error_return (err, "clib_mem_vm_map failed");

  /* the heap starts aligned, so the object fits after the first 64K, which
   * hold the metadata, and no run has 15 blocks more than the object,
   * which leaves room for the redzone it has with address sanitizer */
  h = clib_mem_create_heap ((void *) round_pow2 (pointer_to_uword (base), align), size, 1,
			    "align fit");
  if (h == 0)
    err = clib_error_return (err, "cannot create heap");
  else
    {
      p = clib_mem_heap_alloc_aligned_or_null (h, sz, align);
      if (p == 0 || !pointer_is_aligned (p, align))
	err = clib_error_return (err, "size %lu align %lu: %p\n%U", sz, align, p,
				 format_clib_mem_heap, h, 3);
      clib_mem_heap_free (h, p);
      clib_mem_destroy_heap (h);
    }

  clib_mem_vm_unmap (base);
  return err;
}

static void *
test_mem_trim_thread_fn (void *arg)
{
  clib_mem_trim (arg);
  return 0;
}

static u32 test_mem_n_failures_logged;

/* called by several threads at once */
static void
test_mem_log_failure_fn (clib_mem_heap_t *h __clib_unused, clib_mem_log_level_t level,
			 char *fmt __clib_unused, va_list *va __clib_unused)
{
  if (level <= CLIB_MEM_LOG_LEVEL_NOTICE)
    __atomic_fetch_add (&test_mem_n_failures_logged, 1, __ATOMIC_RELAXED);
}

/* the kernel doesn't drop locked pages, the heap must give up returning
 * them, also when two threads find that out at once; a thread which fails
 * logs that */
static clib_error_t *
test_mem_return_fail (clib_error_t *err)
{
  uword size = 32 << 20;
  clib_mem_heap_t *h = clib_mem_create_heap (0, size, 1, "locked pages");
  clib_mem_heap_stats_t st = {};
  pthread_t tid;
  u8 *p, *s;

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  p = clib_mem_heap_alloc (h, 6 << 20);
  clib_memset (p, 1, 6 << 20);
  clib_mem_heap_free (h, p);

  /* nothing to test when the pages can't be locked: not allowed to lock
   * that much, or address sanitizer, which makes mlock do nothing */
  if (mlock (clib_mem_get_heap_base (h), size) == 0)
    {
      test_mem_n_failures_logged = 0;
      clib_mem_set_log_cb (test_mem_log_failure_fn);
      clib_mem_set_log_level (CLIB_MEM_LOG_LEVEL_NOTICE);

      if (pthread_create (&tid, 0, test_mem_trim_thread_fn, h) == 0)
	{
	  clib_mem_trim (h);
	  pthread_join (tid, 0);
	}

      clib_mem_trim (h);
      clib_mem_set_log_cb (0);
      clib_mem_set_log_level (CLIB_MEM_LOG_LEVEL_WARN);
      clib_mem_heap_get_stats (h, &st, 0);

      if (st.n_return_failures && test_mem_n_failures_logged == 0)
	err = clib_error_return (err, "%u page returns failed, none logged", st.n_return_failures);

      s = format (0, "%U%c", format_clib_mem_heap, h, 0, 0);
      if (st.n_return_failures && strstr ((char *) s, ", return-pages"))
	err = clib_error_return (err, "still returning pages which are locked: %s", s);
      vec_free (s);
      clib_mem_heap_stats_free (&st);
    }

  clib_mem_destroy_heap (h);
  return err;
}

/* objects with an alignment above a block which need whole segments */
static clib_error_t *
test_mem_huge_align (clib_error_t *err)
{
  static const struct
  {
    uword size, align;
  } cases[] = {
    { 3 << 20, 64 << 10 },
    { 1 << 20, 2 << 20 },
    { 6 << 20, 4 << 20 },
  };
  clib_mem_heap_t *h = clib_mem_create_heap (0, 64 << 20, 1, "huge align");

  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      void *p = clib_mem_heap_alloc_aligned_or_null (h, cases[i].size, cases[i].align);

      if (p == 0 || !pointer_is_aligned (p, cases[i].align))
	err = clib_error_return (err, "size %lu align %lu: %p", cases[i].size, cases[i].align, p);

      clib_mem_heap_free (h, p);
    }

  clib_mem_destroy_heap (h);
  return err;
}

/* a node must not run out of memory while the heap has free memory in
 * segments of another node, or in too few segments to share */
static clib_error_t *
test_mem_numa_exhaust (clib_error_t *err)
{
  u64 numa_node_bitmap = clib_mem_main.numa_node_bitmap;
  clib_numa_node_index_t numa = os_get_numa_index ();
  uword sz = 64 << 10, n = 0;
  clib_mem_heap_t *h;
  void **objs = 0, *p[5] = {};

  /* nodes which don't exist can't be bound, the arenas don't mind */
  clib_mem_main.numa_node_bitmap = 3;

  h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = 16 << 20,
    .name = "few segments",
    .numa = 1,
  });
  if (h == 0)
    {
      err = clib_error_return (err, "cannot create heap");
      goto done;
    }

  for (u32 i = 0; i < 2; i++)
    {
      os_set_numa_index (i);
      p[2 * i] = clib_mem_heap_alloc_or_null (h, 64);
      p[2 * i + 1] = clib_mem_heap_alloc_or_null (h, sz);
    }

  p[4] = clib_mem_heap_alloc_or_null (h, 3 << 20);
  if (p[4] == 0)
    err = clib_error_return (err, "16M heap: cannot allocate 3M\n%U", format_clib_mem_heap, h, 3);

  for (u32 i = 0; i < ARRAY_LEN (p); i++)
    clib_mem_heap_free (h, p[i]);
  clib_mem_destroy_heap (h);

  if (err)
    goto done;

  h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = TEST_HEAP_SZ,
    .name = "two nodes",
    .numa = 1,
  });
  if (h == 0)
    {
      err = clib_error_return (err, "cannot create heap");
      goto done;
    }

  /* node 0 takes all segments and keeps every other object */
  os_set_numa_index (0);
  vec_validate (objs, TEST_HEAP_SZ / sz);

  while ((objs[n] = clib_mem_heap_alloc_or_null (h, sz)))
    n++;

  for (uword i = 0; i < n; i += 2)
    clib_mem_heap_free (h, objs[i]);

  os_set_numa_index (1);
  p[0] = clib_mem_heap_alloc_or_null (h, 64);
  p[1] = clib_mem_heap_alloc_or_null (h, sz);
  if (p[0] == 0 || p[1] == 0)
    err = clib_error_return (err, "node 1 cannot allocate (%p, %p)\n%U", p[0], p[1],
			     format_clib_mem_heap, h, 1);

  clib_mem_heap_free (h, p[0]);
  clib_mem_heap_free (h, p[1]);
  for (uword i = 1; i < n; i += 2)
    clib_mem_heap_free (h, objs[i]);

  vec_free (objs);
  clib_mem_destroy_heap (h);

done:
  os_set_numa_index (numa);
  clib_mem_main.numa_node_bitmap = numa_node_bitmap;
  return err;
}

/* a small object uses a free run of another node when the heap has nothing
 * else */
static clib_error_t *
test_mem_numa_small_in_run (clib_error_t *err)
{
  u64 numa_node_bitmap = clib_mem_main.numa_node_bitmap;
  clib_numa_node_index_t numa = os_get_numa_index ();
  clib_mem_heap_t *h;
  u8 **objs = 0, *o;
  u32 lowest = 0;

  clib_mem_main.numa_node_bitmap = 3;

  h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = 64 << 20,
    .name = "small in run of other node",
    .numa = 1,
  });
  if (h == 0)
    {
      err = clib_error_return (err, "cannot create heap");
      goto done;
    }

  os_set_numa_index (0);

  while ((o = clib_mem_heap_alloc_aligned_or_null (h, 4 << 10, 4 << 10)))
    vec_add1 (objs, o);

  for (u32 i = 1; i < vec_len (objs); i++)
    if (objs[i] < objs[lowest])
      lowest = i;

  if (vec_len (objs))
    {
      clib_mem_heap_free (h, objs[lowest]);
      os_set_numa_index (1);
      objs[lowest] = clib_mem_heap_alloc_or_null (h, 1 << 10);

      if (objs[lowest] == 0)
	err = clib_error_return (err, "node 1: no object of 1K, node 0 has a free run of 4K");
    }
  else
    err = clib_error_return (err, "no runs of 4K in a heap of 64M");

  vec_foreach_pointer (o, objs)
    if (o)
      clib_mem_heap_free (h, o);

  vec_free (objs);
  clib_mem_destroy_heap (h);

done:
  os_set_numa_index (numa);
  clib_mem_main.numa_node_bitmap = numa_node_bitmap;
  return err;
}

/* a small object uses a free object of a bigger class of another node when
 * the heap has nothing else */
static clib_error_t *
test_mem_numa_small_in_bigger (clib_error_t *err)
{
  u64 numa_node_bitmap = clib_mem_main.numa_node_bitmap;
  clib_numa_node_index_t numa = os_get_numa_index ();
  u8 **big = 0, **small = 0, *o;
  clib_mem_heap_t *h;

  clib_mem_main.numa_node_bitmap = 3;

  h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = 64 << 20,
    .name = "small in bigger class of other node",
    .numa = 1,
  });
  if (h == 0)
    {
      err = clib_error_return (err, "cannot create heap");
      goto done;
    }

  os_set_numa_index (0);

  while ((o = clib_mem_heap_alloc_or_null (h, 2 << 10)))
    vec_add1 (big, o);

  /* takes what is left, also in runs and in bigger classes */
  while ((o = clib_mem_heap_alloc_or_null (h, 1 << 10)))
    vec_add1 (small, o);

  if (vec_len (big))
    {
      clib_mem_heap_free (h, big[0]);
      os_set_numa_index (1);
      big[0] = clib_mem_heap_alloc_or_null (h, 1 << 10);

      if (big[0] == 0)
	err = clib_error_return (err, "node 1: no object of 1K, node 0 has a free object of 2K");
    }
  else
    err = clib_error_return (err, "no objects of 2K in a heap of 64M");

  vec_foreach_pointer (o, big)
    if (o)
      clib_mem_heap_free (h, o);

  vec_foreach_pointer (o, small)
    clib_mem_heap_free (h, o);

  vec_free (big);
  vec_free (small);
  clib_mem_destroy_heap (h);

done:
  os_set_numa_index (numa);
  clib_mem_main.numa_node_bitmap = numa_node_bitmap;
  return err;
}

/* heap creation flags turn features off, flags print as ", name" */
static clib_error_t *
test_mem_create_flags (clib_error_t *err)
{
  struct
  {
    clib_mem_create_heap_args_t args;
    char *present, *absent;
  } cases[] = {
    {
      .args = { .size = 32 << 20, },
      .present = ", return-pages",
      .absent = ", thread-cache",
    },
    {
      .args = { .size = 32 << 20, .thread_cache = 1, },
      .present = ", thread-cache",
    },
    {
      .args = { .size = 32 << 20, .thread_cache = 1, .no_return_pages = 1, },
      .present = ", thread-cache",
      .absent = ", return-pages",
    },
    {
      .args = { .size = 32 << 20, .thread_cache = 1, .unlocked = 1, },
      .absent = ", locked",
    },
    {
      .args = { .size = 8 << 20, .thread_cache = 1, },
      .absent = ", thread-cache",
    },
    {
      .args = { .size = 32 << 20, },
      .absent = ", numa",
    },
  };

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      clib_mem_heap_t *h;
      u8 *s;
      void *p;

      cases[i].args.name = "flags";
      h = clib_mem_create_heap_ex (&cases[i].args);
      if (h == 0)
	return clib_error_return (err, "case %u: cannot create heap", i);

      p = clib_mem_heap_alloc (h, 100);
      clib_mem_heap_free (h, p);
      clib_mem_trim (h);

      s = format (0, "%U%c", format_clib_mem_heap, h, 0, 0);
      if (cases[i].present && strstr ((char *) s, cases[i].present) == 0)
	err = clib_error_return (err, "case %u: no %s in '%s'", i, cases[i].present, s);
      if (cases[i].absent && strstr ((char *) s, cases[i].absent))
	err = clib_error_return (err, "case %u: %s in '%s'", i, cases[i].absent, s);

      vec_free (s);
      clib_mem_destroy_heap (h);
    }

  return err;
}

/* small heaps must not lose much to slabs, segments or thread caches */
static clib_error_t *
test_mem_small_heap (clib_error_t *err, void *base, uword size)
{
  clib_mem_heap_t *h = clib_mem_create_heap (base, size, 1, "small");
  /* less than a block below a number of blocks, which leaves room for the
   * redzone the object has with address sanitizer */
  uword big = size - (size >> 5) - 64, bytes = 0, n = 0, max_objs = size >> 4;
  void **objs = 0, *p;
  u32 seed = 1;

  if (h == 0)
    return clib_error_return (err, "cannot create %luK heap", size >> 10);

  p = clib_mem_heap_alloc_or_null (h, big);
  if (p == 0)
    err = clib_error_return (err, "%luK heap: cannot allocate %luK", size >> 10, big >> 10);
  clib_mem_heap_free (h, p);

  vec_validate (objs, max_objs - 1);

  while (err == 0 && n < max_objs)
    {
      uword sz = 16 + random_u32 (&seed) % 2033;

      if ((objs[n] = clib_mem_heap_alloc_or_null (h, sz)) == 0)
	break;
      bytes += sz;
      n++;
    }

  if (err == 0 && bytes < size >> 1)
    err = clib_error_return (err, "%luK heap: only %luK of mixed objects", size >> 10, bytes >> 10);

  while (n)
    clib_mem_heap_free (h, objs[--n]);

  vec_free (objs);
  clib_mem_destroy_heap (h);
  return err;
}

static clib_error_t *
test_clib_mem_heap (clib_error_t *err)
{
  clib_mem_usage_t usage;
  void *base;
  clib_mem_heap_t *h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t) {
    .size = TEST_HEAP_SZ,
    .name = "test heap",
    .thread_cache = 1,
    .numa = 1,
  });
  if (h == 0)
    return clib_error_return (err, "cannot create heap");

  if ((err = test_mem_stress (err, h, 1, 8 << 20)))
    goto done;
  if ((err = test_mem_check_empty (err, h, "stress")))
    goto done;

  clib_mem_trim (h);
  clib_mem_get_heap_usage (h, &usage);
  if (usage.bytes_free_reclaimed == 0)
    {
      err = clib_error_return (err, "no pages returned to the kernel");
      goto done;
    }

  if ((err = test_mem_threads (err, h)))
    goto done;
  if ((err = test_mem_check_empty (err, h, "threads")))
    goto done;

  if ((err = test_mem_huge (err)))
    goto done;

  if ((err = test_mem_huge_threads (err, h)))
    goto done;
  if ((err = test_mem_check_empty (err, h, "huge threads")))
    goto done;

  if ((err = test_mem_vec (err, h)))
    goto done;
  if ((err = test_mem_check_empty (err, h, "vec")))
    goto done;

  if ((err = test_mem_oversize (err, h)))
    goto done;

  if ((err = test_mem_shrink (err, h)))
    goto done;

  if ((err = test_mem_realloc_align (err, h)))
    goto done;

  if ((err = test_mem_zero_size (err, h)))
    goto done;
  if ((err = test_mem_check_empty (err, h, "zero size")))
    goto done;

  if ((err = test_mem_wrap (err, h)))
    goto done;

  if ((err = test_mem_odd_align (err, h)))
    goto done;
  if ((err = test_mem_check_empty (err, h, "odd align")))
    goto done;

  if ((err = test_mem_numa (err, h)))
    goto done;

done:
  clib_mem_destroy_heap (h);
  if (err)
    return err;

  /* heap on caller provided memory */
  base = clib_mem_vm_map (0, 64 << 20, CLIB_MEM_PAGE_SZ_DEFAULT, "test");
  if (base == CLIB_MEM_VM_MAP_FAILED)
    return clib_error_return (err, "clib_mem_vm_map failed");

  h = clib_mem_create_heap (base, 64 << 20, 1, "test external heap");
  if (h == 0)
    err = clib_error_return (err, "cannot create external heap");
  else
    {
      if ((err = test_mem_stress (err, h, 2, 32 << 10)) == 0)
	err = test_mem_check_empty (err, h, "external");
      clib_mem_destroy_heap (h);
    }

  clib_mem_vm_unmap (base);

  if (err == 0)
    err = test_mem_other_heap (err);

  if (err == 0)
    err = test_mem_big_align (err);

  if (err == 0)
    err = test_mem_short_seg (err);

  if (err == 0)
    err = test_mem_registry (err);

  if (err == 0)
    err = test_mem_thread_exit (err);

  if (err == 0)
    err = test_mem_stats_threads (err);

  if (err == 0)
    err = test_mem_shrink_full (err);

  if (err == 0)
    err = test_mem_create_threads (err);

  if (err == 0)
    err = test_mem_exhaust_fit (err);

  if (err == 0)
    err = test_mem_create_fail (err);

  if (err == 0)
    err = test_mem_small_in_run (err);

  if (err == 0)
    err = test_mem_empty_slab_keep (err);

  if (err == 0)
    err = test_mem_auto_return (err);

  if (err == 0)
    err = test_mem_numa_small_in_run (err);

  if (err == 0)
    err = test_mem_numa_small_in_bigger (err);

  if (err == 0)
    err = test_mem_thread_list (err);

  if (err == 0)
    err = test_mem_destroy_bound (err, 0);

  if (err == 0)
    err = test_mem_destroy_bound (err, 1);

  if (err == 0)
    err = test_mem_align_fit (err);

  if (err == 0)
    err = test_mem_return_fail (err);

  if (err == 0)
    err = test_mem_huge_align (err);

  if (err == 0)
    err = test_mem_numa_exhaust (err);

  if (err == 0)
    err = test_mem_create_flags (err);

  if (err == 0)
    err = test_mem_log (err);

  if (err == 0)
    err = test_mem_collapse (err);

  if (err == 0)
    err = test_mem_collapse_on_growth (err);

  if (err == 0)
    err = test_mem_populate (err);

  if (err == 0)
    err = test_mem_stats (err);

  for (uword sz = 256 << 10; err == 0 && sz <= 8 << 20; sz <<= 2)
    {
      err = test_mem_small_heap (err, 0, sz);

      base = clib_mem_vm_map (0, sz, CLIB_MEM_PAGE_SZ_DEFAULT, "test");
      if (base == CLIB_MEM_VM_MAP_FAILED)
	return clib_error_return (err, "clib_mem_vm_map failed");
      if (err == 0)
	err = test_mem_small_heap (err, base, sz);
      clib_mem_vm_unmap (base);
    }

  return err;
}

REGISTER_TEST (clib_mem_heap) = {
  .name = "clib_mem_heap",
  .fn = test_clib_mem_heap,
};
