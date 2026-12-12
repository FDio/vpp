/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <pthread.h>
#include <vppinfra/format.h>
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

/* huge objects grow and shrink in place inside their last segment and across
 * segments, while large objects take the rest of their last segments */
static clib_error_t *
test_mem_huge (clib_error_t *err, clib_mem_heap_t *h)
{
  test_mem_slot_t huge[4] = {}, large[64] = {};
  clib_mem_usage_t u0, u1;
  u32 seed = 3;

  clib_mem_trim (h);
  clib_mem_get_heap_usage (h, &u0);

  for (u32 i = 0; i < 4000 && err == 0; i++)
    {
      test_mem_slot_t *s = huge + random_u32 (&seed) % ARRAY_LEN (huge);
      test_mem_slot_t *l = large + random_u32 (&seed) % ARRAY_LEN (large);
      uword old = s->p ? s->size : 0, size = (2 << 20) + random_u32 (&seed) % (14 << 20);

      /* small steps stay in the last segment or just cross its end */
      if (old && random_u32 (&seed) % 2)
	size = clib_max (old + random_u32 (&seed) % (2 << 20), 3 << 20) - (1 << 20);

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
  uword sz = 8 << 20, n_pages = sz >> 12, n_resident = 0;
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
    sparse[i << 12] = 1;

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
  clib_mem_destroy_heap (h);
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
  uword big = size - (size >> 5), bytes = 0, n = 0, max_objs = size >> 4;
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

  if ((err = test_mem_huge (err, h)))
    goto done;
  if ((err = test_mem_check_empty (err, h, "huge")))
    goto done;

  if ((err = test_mem_vec (err, h)))
    goto done;
  if ((err = test_mem_check_empty (err, h, "vec")))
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
    err = test_mem_create_flags (err);

  if (err == 0)
    err = test_mem_log (err);

  if (err == 0)
    err = test_mem_collapse (err);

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
