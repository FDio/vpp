/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2019 Cisco and/or its affiliates.
 */

#define _GNU_SOURCE

#include <svm/svm_fifo.h>
#include <vlib/vlib.h>
#include <svm/svm_common.h>
#include <svm/fifo_segment.h>
#include <vnet/session/session.h>
#include <vnet/buffer.h>
#include <pthread.h>
#include <sched.h>

#define SFIFO_TEST_I(_cond, _comment, _args...)			\
({								\
  int _evald = (_cond);						\
  if (!(_evald)) {						\
    fformat(stderr, "FAIL:%d: " _comment "\n",			\
	    __LINE__, ##_args);					\
  } else {							\
    fformat(stderr, "PASS:%d: " _comment "\n",			\
	    __LINE__, ##_args);					\
  }								\
  _evald;							\
})

#define SFIFO_TEST(_cond, _comment, _args...)			\
{								\
    if (!SFIFO_TEST_I(_cond, _comment, ##_args)) {		\
	return 1;                                               \
    }								\
}

typedef struct
{
  u32 offset;
  u32 len;
} test_pattern_t;

test_pattern_t test_pattern[] = {
  {380, 8}, {768, 8}, {1156, 8}, {1544, 8}, {1932, 8}, {2320, 8}, {2708, 8},
  {2992, 8}, {372, 8}, {760, 8}, {1148, 8}, {1536, 8}, {1924, 8}, {2312, 8},
  {2700, 8}, {2984, 8}, {364, 8}, {752, 8}, {1140, 8}, {1528, 8}, {1916, 8},
  {2304, 8}, {2692, 8}, {2976, 8}, {356, 8}, {744, 8}, {1132, 8}, {1520, 8},
  {1908, 8}, {2296, 8}, {2684, 8}, {2968, 8}, {348, 8}, {736, 8}, {1124, 8},
  {1512, 8}, {1900, 8}, {2288, 8}, {2676, 8}, {2960, 8}, {340, 8}, {728, 8},
  {1116, 8}, {1504, 8}, {1892, 8}, {2280, 8}, {2668, 8}, {2952, 8}, {332, 8},
  {720, 8}, {1108, 8}, {1496, 8}, {1884, 8}, {2272, 8}, {2660, 8}, {2944, 8},
  {324, 8}, {712, 8}, {1100, 8}, {1488, 8}, {1876, 8}, {2264, 8}, {2652, 8},
  {2936, 8}, {316, 8}, {704, 8}, {1092, 8}, {1480, 8}, {1868, 8}, {2256, 8},
  {2644, 8}, {2928, 8}, {308, 8}, {696, 8}, {1084, 8}, {1472, 8}, {1860, 8},
  {2248, 8}, {2636, 8}, {2920, 8}, {300, 8}, {688, 8}, {1076, 8}, {1464, 8},
  {1852, 8}, {2240, 8}, {2628, 8}, {2912, 8}, {292, 8}, {680, 8}, {1068, 8},
  {1456, 8}, {1844, 8}, {2232, 8}, {2620, 8}, {2904, 8}, {284, 8}, {672, 8},
  {1060, 8}, {1448, 8}, {1836, 8}, {2224, 8}, {2612, 8}, {2896, 8}, {276, 8},
  {664, 8}, {1052, 8}, {1440, 8}, {1828, 8},  {2216, 8}, {2604, 8}, {2888, 8},
  {268, 8}, {656, 8}, {1044, 8}, {1432, 8}, {1820, 8}, {2208, 8}, {2596, 8},
  {2880, 8}, {260, 8}, {648, 8}, {1036, 8}, {1424, 8}, {1812, 8}, {2200, 8},
  {2588, 8}, {2872, 8}, {252, 8}, {640, 8}, {1028, 8}, {1416, 8}, {1804, 8},
  {2192, 8}, {2580, 8}, {2864, 8}, {244, 8}, {632, 8}, {1020, 8}, {1408, 8},
  {1796, 8}, {2184, 8}, {2572, 8}, {2856, 8}, {236, 8}, {624, 8}, {1012, 8},
  {1400, 8}, {1788, 8}, {2176, 8}, {2564, 8}, {2848, 8}, {228, 8}, {616, 8},
  {1004, 8}, {1392, 8}, {1780, 8}, {2168, 8}, {2556, 8}, {2840, 8}, {220, 8},
  {608, 8}, {996, 8}, {1384, 8}, {1772, 8}, {2160, 8}, {2548, 8}, {2832, 8},
  {212, 8}, {600, 8}, {988, 8}, {1376, 8}, {1764, 8}, {2152, 8}, {2540, 8},
  {2824, 8}, {204, 8}, {592, 8}, {980, 8}, {1368, 8}, {1756, 8}, {2144, 8},
  {2532, 8}, {2816, 8}, {196, 8}, {584, 8}, {972, 8}, {1360, 8}, {1748, 8},
  {2136, 8}, {2524, 8}, {2808, 8}, {188, 8}, {576, 8}, {964, 8}, {1352, 8},
  {1740, 8}, {2128, 8}, {2516, 8}, {2800, 8}, {180, 8}, {568, 8}, {956, 8},
  {1344, 8}, {1732, 8}, {2120, 8}, {2508, 8}, {2792, 8}, {172, 8}, {560, 8},
  {948, 8}, {1336, 8}, {1724, 8}, {2112, 8}, {2500, 8}, {2784, 8}, {164, 8},
  {552, 8}, {940, 8}, {1328, 8}, {1716, 8}, {2104, 8}, {2492, 8}, {2776, 8},
  {156, 8}, {544, 8}, {932, 8}, {1320, 8}, {1708, 8}, {2096, 8}, {2484, 8},
  {2768, 8}, {148, 8}, {536, 8}, {924, 8}, {1312, 8}, {1700, 8}, {2088, 8},
  {2476, 8}, {2760, 8}, {140, 8}, {528, 8}, {916, 8}, {1304, 8}, {1692, 8},
  {2080, 8}, {2468, 8}, {2752, 8}, {132, 8}, {520, 8}, {908, 8}, {1296, 8},
  {1684, 8}, {2072, 8}, {2460, 8}, {2744, 8}, {124, 8}, {512, 8}, {900, 8},
  {1288, 8}, {1676, 8}, {2064, 8}, {2452, 8}, {2736, 8}, {116, 8}, {504, 8},
  {892, 8}, {1280, 8}, {1668, 8}, {2056, 8}, {2444, 8}, {2728, 8}, {108, 8},
  {496, 8}, {884, 8}, {1272, 8}, {1660, 8}, {2048, 8}, {2436, 8}, {2720, 8},
  {100, 8}, {488, 8}, {876, 8}, {1264, 8}, {1652, 8}, {2040, 8}, {2428, 8},
  {2716, 4}, {92, 8}, {480, 8}, {868, 8}, {1256, 8}, {1644, 8}, {2032, 8},
  {2420, 8}, {84, 8}, {472, 8}, {860, 8}, {1248, 8}, {1636, 8}, {2024, 8},
  {2412, 8}, {76, 8}, {464, 8}, {852, 8}, {1240, 8}, {1628, 8}, {2016, 8},
  {2404, 8}, {68, 8}, {456, 8}, {844, 8}, {1232, 8}, {1620, 8}, {2008, 8},
  {2396, 8}, {60, 8}, {448, 8}, {836, 8}, {1224, 8}, {1612, 8}, {2000, 8},
  {2388, 8}, {52, 8}, {440, 8}, {828, 8}, {1216, 8}, {1604, 8}, {1992, 8},
  {2380, 8}, {44, 8}, {432, 8}, {820, 8}, {1208, 8}, {1596, 8}, {1984, 8},
  {2372, 8}, {36, 8}, {424, 8}, {812, 8}, {1200, 8}, {1588, 8}, {1976, 8},
  {2364, 8}, {28, 8}, {416, 8}, {804, 8}, {1192, 8}, {1580, 8}, {1968, 8},
  {2356, 8}, {20, 8}, {408, 8}, {796, 8}, {1184, 8}, {1572, 8}, {1960, 8},
  {2348, 8}, {12, 8}, {400, 8}, {788, 8}, {1176, 8}, {1564, 8}, {1952, 8},
  {2340, 8}, {4, 8}, {392, 8}, {780, 8}, {1168, 8}, {1556, 8}, {1944, 8},
  {2332, 8},
  /* missing from original data set */
  {388, 4}, {776, 4}, {1164, 4}, {1552, 4}, {1940, 4}, {2328, 4},
};

int
pattern_cmp (const void *arg1, const void *arg2)
{
  test_pattern_t *a1 = (test_pattern_t *) arg1;
  test_pattern_t *a2 = (test_pattern_t *) arg2;

  if (a1->offset < a2->offset)
    return -1;
  else if (a1->offset > a2->offset)
    return 1;
  return 0;
}

static u8
fifo_validate_pattern (vlib_main_t * vm, test_pattern_t * pattern,
		       u32 pattern_length)
{
  test_pattern_t *tp = pattern;
  int i;

  /* Go through the pattern and make 100% sure it's sane */
  for (i = 0; i < pattern_length - 1; i++)
    {
      if (tp->offset + tp->len != (tp + 1)->offset)
	{
	  vlib_cli_output (vm, "[%d] missing {%d, %d}", i,
			   (tp->offset + tp->len),
			   (tp + 1)->offset - (tp->offset + tp->len));
	  return 0;
	}
      tp++;
    }
  return 1;
}

static test_pattern_t *
fifo_get_validate_pattern (vlib_main_t * vm, test_pattern_t * test_data,
			   u32 test_data_len)
{
  test_pattern_t *validate_pattern = 0;

  /* Validate, and try segments in order... */
  vec_validate (validate_pattern, test_data_len - 1);
  memcpy (validate_pattern, test_data,
	  test_data_len * sizeof (test_pattern_t));
  qsort ((u8 *) validate_pattern, test_data_len, sizeof (test_pattern_t),
	 pattern_cmp);

  if (fifo_validate_pattern (vm, validate_pattern, test_data_len) == 0)
    return 0;

  return validate_pattern;
}

static fifo_segment_t *
fifo_segment_prepare (fifo_segment_main_t * sm, char *seg_name, u32 seg_size)
{
  fifo_segment_create_args_t _a, *a = &_a;
  fifo_segment_t *fs;

  clib_memset (a, 0, sizeof (*a));
  a->segment_name = seg_name;
  a->segment_size = seg_size ? seg_size : 32 << 20;

  if (fifo_segment_create (sm, a))
    return 0;

  /* Lazy, tests that want first chunks allocate them */
  fs = fifo_segment_get_segment (sm, a->new_segment_indices[0]);
  fifo_segment_flags (fs) |= FIFO_SEGMENT_F_LAZY_FIRST_CHUNK;
  return fs;
}

static void
ft_fifo_segment_free (fifo_segment_main_t * sm, fifo_segment_t * fs)
{
  fifo_segment_delete (sm, fs);
}

typedef struct
{
  svm_fifo_t *f;
  volatile u32 *ready;
  volatile u32 *go;
  int rv;
} sfifo_first_write_args_t;

/* Writes a byte once all writers are ready and told to go */
static void *
sfifo_first_write_thread (void *arg)
{
  sfifo_first_write_args_t *a = arg;
  u8 byte = 0xfa;

  clib_atomic_fetch_add (a->ready, 1);
  while (!clib_atomic_load_acq_n (a->go))
    CLIB_PAUSE ();
  a->rv = svm_fifo_enqueue (a->f, 1, &byte);
  return 0;
}

/* Segment with fifo headers for 32 fifos and about n_left free bytes */
static fifo_segment_t *
fifo_segment_prepare_short (fifo_segment_main_t *sm, char *seg_name, uword n_left)
{
  fifo_segment_t *fs;
  uword n_free;

  fs = fifo_segment_prepare (sm, seg_name, 1 << 20);
  fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
  n_free = fifo_segment_free_bytes (fs);
  fifo_segment_alloc (fs, (n_free - n_left) & ~(uword) 7);
  return fs;
}

/* Fifo with its first chunk, as most tests expect */
static svm_fifo_t *
fifo_segment_alloc_fifo (fifo_segment_t *fs, u32 data_bytes, fifo_segment_ftype_t ftype)
{
  svm_fifo_t *f;

  f = fifo_segment_alloc_fifo_w_slice (fs, 0, data_bytes, ftype);
  if (f && svm_fifo_provision_chunks (f, 0, 0, 1))
    {
      fifo_segment_free_fifo (fs, f);
      return 0;
    }
  /* Consumers find the head chunk lazily, but tests use it directly */
  if (f)
    f->shr->head_chunk = f->shr->start_chunk;
  return f;
}

/* Segment with a slice per thread, like segment managers create, for n_slices threads */
static fifo_segment_t *
fifo_segment_prepare_w_slices (fifo_segment_main_t *sm, char *seg_name, u32 seg_size, u8 n_slices)
{
  fifo_segment_t *fs;

  pool_get_zero (sm->segments, fs);
  fs->ssvm.ssvm_size = seg_size;
  fs->ssvm.is_server = 1;
  fs->ssvm.my_pid = getpid ();
  fs->ssvm.name = format (0, "%s%c", seg_name, 0);
  fs->ssvm.requested_va = sm->next_baseva;
  fs->ssvm.no_heap = 1;

  if (ssvm_server_init (&fs->ssvm, SSVM_SEGMENT_MEMFD))
    {
      vec_free (fs->ssvm.name);
      pool_put (sm->segments, fs);
      return 0;
    }

  fs->n_slices = n_slices;
  fifo_segment_init (fs);
  fifo_segment_flags (fs) |= FIFO_SEGMENT_F_LAZY_FIRST_CHUNK;
  return fs;
}

static svm_fifo_t *
fifo_alloc_no_chunks (fifo_segment_t *fs, u32 data_bytes)
{
  return fifo_segment_alloc_fifo_w_slice (fs, 0, data_bytes, FIFO_SEGMENT_RX_FIFO);
}

static svm_fifo_t *
fifo_prepare (fifo_segment_t *fs, u32 fifo_size)
{
  svm_fifo_t *f;
  svm_fifo_chunk_t *c;

  f = fifo_segment_alloc_fifo (fs, fifo_size, FIFO_SEGMENT_RX_FIFO);

  /* Paint 1st fifo chunk with -1's */
  c = f_head_cptr (f);
  clib_memset (c->data, 0xFF, c->length);

  svm_fifo_init_ooo_lookup (f, 1 /* deq ooo */ );
  return f;
}

static void
ft_fifo_free (fifo_segment_t * fs, svm_fifo_t * f)
{
  fifo_segment_free_fifo (fs, f);
}

static int
compare_data (u8 * data1, u8 * data2, u32 start, u32 len, u32 * index)
{
  int i;

  for (i = start; i < start + len; i++)
    {
      if (data1[i] != data2[i])
	{
	  *index = i;
	  return 1;
	}
    }
  return 0;
}

int
sfifo_test_fifo1 (vlib_main_t * vm, unformat_input_t * input)
{
  u32 fifo_size = 1 << 20, *test_data = 0, offset, data_word, test_data_len;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u8 *data, *s, *data_buf = 0;
  int i, rv, verbose = 0;
  ooo_segment_t *ooo_seg;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  u32 j;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
    }

  test_data_len = fifo_size / sizeof (u32);
  vec_validate (test_data, test_data_len - 1);

  for (i = 0; i < vec_len (test_data); i++)
    test_data[i] = i;

  fs = fifo_segment_prepare (fsm, "fifo-test1", 0);
  f = fifo_prepare (fs, fifo_size);

  /*
   * Enqueue an initial (un-dequeued) chunk
   */
  rv = svm_fifo_enqueue (f, sizeof (u32), (u8 *) test_data);
  SFIFO_TEST ((rv == sizeof (u32)), "enqueued %d", rv);
  SFIFO_TEST ((f->shr->tail == 4), "fifo tail %u", f->shr->tail);

  /*
   * Create 3 chunks in the future. The offsets are relative
   * to the current fifo tail
   */
  for (i = 0; i < 3; i++)
    {
      offset = (2 * i + 1) * sizeof (u32) - f->shr->tail;
      data = (u8 *) (test_data + (2 * i + 1));
      if (i == 0)
	{
	  rv = svm_fifo_enqueue (f, sizeof (u32), data);
	  rv = rv > 0 ? 0 : rv;
	}
      else
	rv = svm_fifo_enqueue_with_offset (f, offset, sizeof (u32), data);
      if (verbose)
	vlib_cli_output (vm, "add [%d] [%d, %wd]", 2 * i + 1, offset, offset + sizeof (u32));
      if (rv)
	{
	  clib_warning ("enqueue returned %d", rv);
	  goto err;
	}
    }

  if (verbose)
    vlib_cli_output (vm, "fifo after odd segs: %U", format_svm_fifo, f, 1);

  SFIFO_TEST ((f->shr->tail == 8), "fifo tail %u", f->shr->tail);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 2),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));

  /*
   * Try adding a completely overlapped segment
   */
  offset = 3 * sizeof (u32) - f->shr->tail;
  data = (u8 *) (test_data + 3);
  rv = svm_fifo_enqueue_with_offset (f, offset, sizeof (u32), data);
  if (rv)
    {
      clib_warning ("enqueue returned %d", rv);
      goto err;
    }

  if (verbose)
    vlib_cli_output (vm, "fifo after overlap seg: %U", format_svm_fifo, f, 1);

  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 2),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));

  /*
   * Make sure format functions are not buggy
   */
  s = format (0, "%U", format_svm_fifo, f, 2);
  vec_free (s);

  /*
   * Paint some of missing data backwards
   */
  for (i = 3; i > 1; i--)
    {
      offset = (2 * i + 0) * sizeof (u32) - f->shr->tail;
      data = (u8 *) (test_data + (2 * i + 0));
      rv = svm_fifo_enqueue_with_offset (f, offset, sizeof (u32), data);
      if (verbose)
	vlib_cli_output (vm, "add [%d] [%d, %wd]", 2 * i, offset, offset + sizeof (u32));
      if (rv)
	{
	  clib_warning ("enqueue returned %d", rv);
	  goto err;
	}
    }

  if (verbose)
    vlib_cli_output (vm, "fifo before missing link: %U", format_svm_fifo, f,
		     1);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 1),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  ooo_seg = svm_fifo_first_ooo_segment (f);
  SFIFO_TEST ((ooo_seg->start == 12),
	      "first ooo seg position %u", ooo_seg->start);
  SFIFO_TEST ((ooo_seg->length == 16),
	      "first ooo seg length %u", ooo_seg->length);

  /*
   * Enqueue the missing u32
   */
  rv = svm_fifo_enqueue (f, sizeof (u32), (u8 *) (test_data + 2));
  if (verbose)
    vlib_cli_output (vm, "fifo after missing link: %U", format_svm_fifo, f,
		     1);
  SFIFO_TEST ((rv == 20), "bytes to be enqueued %u", rv);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 0),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));

  /*
   * Collect results
   */
  for (i = 0; i < 7; i++)
    {
      rv = svm_fifo_dequeue (f, sizeof (u32), (u8 *) & data_word);
      if (rv != sizeof (u32))
	{
	  clib_warning ("bytes dequeues %u", rv);
	  goto err;
	}
      if (data_word != test_data[i])
	{
	  clib_warning ("recovered [%d] %d not %d", i, data_word,
			test_data[i]);
	  goto err;
	}
    }

  /*
   * Test segment overlaps: last ooo segment overlaps all
   */
  ft_fifo_free (fs, f);
  f = fifo_prepare (fs, fifo_size);

  for (i = 0; i < 4; i++)
    {
      offset = (2 * i + 1) * sizeof (u32) - f->shr->tail;
      data = (u8 *) (test_data + (2 * i + 1));
      rv = svm_fifo_enqueue_with_offset (f, offset, sizeof (u32), data);
      if (verbose)
	vlib_cli_output (vm, "add [%d] [%d, %wd]", 2 * i + 1, offset, offset + sizeof (u32));
      if (rv)
	{
	  clib_warning ("enqueue returned %d", rv);
	  goto err;
	}
    }

  rv = svm_fifo_enqueue_with_offset (f, 8 - f->shr->tail, 21, data);
  SFIFO_TEST ((rv == 0), "ooo enqueued %u", rv);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 1),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));

  /* add missing data to be able to dequeue something */
  rv = svm_fifo_enqueue (f, 4, data);
  SFIFO_TEST ((rv == 32), "enqueued %u", rv);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 0),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));

  vec_validate (data_buf, vec_len (test_data));
  svm_fifo_peek (f, 0, 4, data_buf);
  if (compare_data (data_buf, data, 0, 4, &j))
    SFIFO_TEST (0, "[%d] peeked %u expected %u", j, data_buf[j], data[j]);
  svm_fifo_peek (f, 8, 21, data_buf);
  if (compare_data (data_buf, data, 0, 21, &j))
    SFIFO_TEST (0, "[%d] peeked %u expected %u", j, data_buf[j], data[j]);
  vec_reset_length (data_buf);

  /*
   * Test segment overlaps: enqueue and overlap ooo segments
   */
  ft_fifo_free (fs, f);
  f = fifo_prepare (fs, fifo_size);

  for (i = 0; i < 4; i++)
    {
      offset = (2 * i + 1) * sizeof (u32) - f->shr->tail;
      data = (u8 *) (test_data + (2 * i + 1));
      rv = svm_fifo_enqueue_with_offset (f, offset, sizeof (u32), data);
      if (verbose)
	vlib_cli_output (vm, "add [%d] [%d, %wd]", 2 * i + 1, offset, offset + sizeof (u32));
      if (rv)
	{
	  clib_warning ("enqueue returned %d", rv);
	  goto err;
	}
    }

  if (verbose)
    vlib_cli_output (vm, "fifo after enqueue: %U", format_svm_fifo, f, 1);

  rv = svm_fifo_enqueue (f, 29, data);
  if (verbose)
    vlib_cli_output (vm, "fifo after enqueueing 29: %U", format_svm_fifo, f,
		     1);
  SFIFO_TEST ((rv == 32), "ooo enqueued %u", rv);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 0),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));

  vec_validate (data_buf, vec_len (data));
  svm_fifo_peek (f, 0, vec_len (data), data_buf);
  if (compare_data (data_buf, data, 0, vec_len (data), &j))
    {
      SFIFO_TEST (0, "[%d] peeked %u expected %u", j, data_buf[j], data[j]);
    }

  /* Try to peek beyond the data */
  rv = svm_fifo_peek (f, svm_fifo_max_dequeue (f), vec_len (data), data_buf);
  SFIFO_TEST ((rv == 0), "peeked %u expected 0", rv);

  /* Try to peek empty fifo with no f->ooo_deq */
  svm_fifo_dequeue_drop_all (f);
  f->ooo_deq = 0;
  rv = svm_fifo_peek (f, 0, vec_len (data), data_buf);
  SFIFO_TEST ((rv == SVM_FIFO_EEMPTY), "peeked %d expected %d", rv,
	      SVM_FIFO_EEMPTY);

  /* and no ooo_deq_lookup */
  f->ooo_deq = 0;
  rb_tree_free_nodes (&f->ooo_deq_lookup);
  rv = svm_fifo_peek (f, 0, vec_len (data), data_buf);
  SFIFO_TEST ((rv == SVM_FIFO_EEMPTY), "peeked %d expected %d", rv,
	      SVM_FIFO_EEMPTY);

  vec_free (data_buf);
  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  vec_free (test_data);

  return 0;

err:
  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  vec_free (test_data);

  return -1;
}

static int
sfifo_test_fifo2 (vlib_main_t * vm)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  test_pattern_t *tp, *vp, *test_data;
  u32 fifo_size = (1 << 20) + 1;
  int i, rv, test_data_len;
  ooo_segment_t *ooo_seg;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  u64 data64;

  test_data = test_pattern;
  test_data_len = ARRAY_LEN (test_pattern);

  vp = fifo_get_validate_pattern (vm, test_data, test_data_len);

  /* Create a fifo */
  fs = fifo_segment_prepare (fsm, "fifo-test2", 0);
  f = fifo_prepare (fs, fifo_size);

  /*
   * Try with sorted data
   */
  for (i = 0; i < test_data_len; i++)
    {
      tp = vp + i;
      data64 = tp->offset;
      svm_fifo_enqueue_with_offset (f, tp->offset - f->shr->tail, tp->len,
				    (u8 *) &data64);
    }

  /* Expected result: one big fat chunk at offset 4 */
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 1),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  ooo_seg = svm_fifo_first_ooo_segment (f);
  SFIFO_TEST ((ooo_seg->start == 4),
	      "first ooo seg position %u", ooo_seg->start);
  SFIFO_TEST ((ooo_seg->length == 2996),
	      "first ooo seg length %u", ooo_seg->length);

  data64 = 0;
  rv = svm_fifo_enqueue (f, sizeof (u32), (u8 *) & data64);
  SFIFO_TEST ((rv == 3000), "bytes to be enqueued %u", rv);

  ft_fifo_free (fs, f);
  vec_free (vp);

  /*
   * Now try it again w/ unsorted data...
   */

  f = fifo_prepare (fs, fifo_size);

  for (i = 0; i < test_data_len; i++)
    {
      tp = &test_data[i];
      data64 = tp->offset;
      rv = svm_fifo_enqueue_with_offset (f, tp->offset - f->shr->tail, tp->len,
					 (u8 *) &data64);
      if (rv)
	{
	  clib_warning ("enqueue returned %d", rv);
	}
    }

  /* Expecting the same result: one big fat chunk at offset 4 */
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 1),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  ooo_seg = svm_fifo_first_ooo_segment (f);
  SFIFO_TEST ((ooo_seg->start == 4),
	      "first ooo seg position %u", ooo_seg->start);
  SFIFO_TEST ((ooo_seg->length == 2996),
	      "first ooo seg length %u", ooo_seg->length);

  data64 = 0;
  rv = svm_fifo_enqueue (f, sizeof (u32), (u8 *) & data64);

  SFIFO_TEST ((rv == 3000), "bytes to be enqueued %u", rv);

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);

  return 0;
}

static int
sfifo_test_fifo3 (vlib_main_t * vm, unformat_input_t * input)
{
  u32 nsegs = 2, seg_size, length_so_far, current_offset, offset_increment;
  int overlap = 0, verbose = 0, randomize = 1, drop = 0, in_seq_all = 0;
  u32 len_this_chunk, seed = 0xdeaddabe, j, total_size = 2 << 10;
  u32 fifo_size = (4 << 10) + 1, fifo_initial_offset = 0;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u8 *data_pattern __clib_vec_auto_free = 0, *data_buf = 0;
  test_pattern_t *tp, *generate __clib_vec_auto_free = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  int i, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "fifo-size %d", &fifo_size))
	;
      else if (unformat (input, "total-size %d", &total_size))
	;
      else if (unformat (input, "verbose"))
	verbose = 1;
      else if (unformat (input, "overlap"))
	overlap = 1;
      else if (unformat (input, "initial-offset %d", &fifo_initial_offset))
	;
      else if (unformat (input, "seed %d", &seed))
	;
      else if (unformat (input, "nsegs %d", &nsegs))
	;
      else if (unformat (input, "no-randomize"))
	randomize = 0;
      else if (unformat (input, "in-seq-all"))
	in_seq_all = 1;
      else if (unformat (input, "drop"))
	drop = 1;
      else
	{
	  clib_error_t *e = clib_error_return
	    (0, "unknown input `%U'", format_unformat_error, input);
	  clib_error_report (e);
	  return -1;
	}
    }

  if (total_size > fifo_size)
    {
      clib_warning ("total_size %d greater than fifo size %d", total_size,
		    fifo_size);
      return -1;
    }
  if (overlap && randomize == 0)
    {
      clib_warning ("Can't enqueue in-order with overlap");
      return -1;
    }

  /*
   * Generate data
   */
  vec_validate (data_pattern, total_size - 1);
  for (i = 0; i < vec_len (data_pattern); i++)
    data_pattern[i] = i & 0xff;

  /*
   * Generate segments
   */
  seg_size = total_size / nsegs;
  length_so_far = 0;
  current_offset = randomize;
  while (length_so_far < total_size)
    {
      vec_add2 (generate, tp, 1);
      len_this_chunk = clib_min (seg_size, total_size - length_so_far);
      tp->offset = current_offset;
      tp->len = len_this_chunk;

      if (overlap && (len_this_chunk == seg_size))
	do
	  {
	    offset_increment = len_this_chunk
	      % (1 + (random_u32 (&seed) % len_this_chunk));
	  }
	while (offset_increment == 0);
      else
	offset_increment = len_this_chunk;

      current_offset += offset_increment;
      length_so_far = tp->offset + tp->len;
    }

  /*
   * Validate segment list. Only valid for non-overlap cases.
   */
  if (overlap == 0)
    fifo_validate_pattern (vm, generate, vec_len (generate));

  if (verbose)
    {
      vlib_cli_output (vm, "raw data pattern:");
      for (i = 0; i < vec_len (generate); i++)
	{
	  vlib_cli_output (vm, "[%d] offset %u len %u", i,
			   generate[i].offset, generate[i].len);
	}
    }

  /* Randomize data pattern */
  if (randomize)
    {
      for (i = 0; i < vec_len (generate) / 2; i++)
	{
	  u32 src_index, dst_index;
	  test_pattern_t _tmp, *tmp = &_tmp;

	  src_index = random_u32 (&seed) % vec_len (generate);
	  dst_index = random_u32 (&seed) % vec_len (generate);

	  tmp[0] = generate[dst_index];
	  generate[dst_index] = generate[src_index];
	  generate[src_index] = tmp[0];
	}
      if (verbose)
	{
	  vlib_cli_output (vm, "randomized data pattern:");
	  for (i = 0; i < vec_len (generate); i++)
	    {
	      vlib_cli_output (vm, "[%d] offset %u len %u", i,
			       generate[i].offset, generate[i].len);
	    }
	}
    }

  /*
   * Create a fifo and add segments
   */
  fs = fifo_segment_prepare (fsm, "fifo-test3", 0);
  f = fifo_prepare (fs, fifo_size);

  /* manually set head and tail pointers to validate modular arithmetic */
  fifo_initial_offset = fifo_initial_offset % fifo_size;
  svm_fifo_init_pointers (f, fifo_initial_offset, fifo_initial_offset);

  for (i = !randomize; i < vec_len (generate); i++)
    {
      tp = generate + i;
      svm_fifo_enqueue_with_offset (
	f, fifo_initial_offset + tp->offset - f->shr->tail, tp->len,
	(u8 *) data_pattern + tp->offset);
      SFIFO_TEST (svm_fifo_ooo_list_is_sane (f), "ooo list should be sane");
    }

  /* Add the first segment in order for non random data */
  if (!randomize)
    svm_fifo_enqueue (f, generate[0].len, (u8 *) data_pattern);

  /*
   * Expected result: one big fat chunk at offset 1 if randomize == 1
   */

  if (verbose)
    vlib_cli_output (vm, "fifo before missing link: %U",
		     format_svm_fifo, f, 1 /* verbose */ );

  /*
   * Add the missing byte if segments were randomized
   */
  if (randomize)
    {
      u32 bytes_to_enq = 1;
      if (in_seq_all)
	bytes_to_enq = total_size;
      rv = svm_fifo_enqueue (f, bytes_to_enq, data_pattern + 0);

      if (verbose)
	vlib_cli_output (vm, "in-order enqueue returned %d", rv);

      SFIFO_TEST ((rv == total_size), "enqueued %u expected %u", rv,
		  total_size);

    }

  SFIFO_TEST ((svm_fifo_has_ooo_data (f) == 0), "number of ooo segments %u",
	      svm_fifo_n_ooo_segments (f));

  /*
   * Test if peeked data is the same as original data
   */
  vec_validate (data_buf, vec_len (data_pattern));
  svm_fifo_peek (f, 0, vec_len (data_pattern), data_buf);
  if (compare_data (data_buf, data_pattern, 0, vec_len (data_pattern), &j))
    {
      SFIFO_TEST (0, "[%d] peeked %u expected %u", j, data_buf[j],
		  data_pattern[j]);
    }

  /*
   * Dequeue or drop all data
   */
  if (drop)
    {
      svm_fifo_dequeue_drop (f, vec_len (data_pattern));
    }
  else
    {
      memset (data_buf, 0, vec_len (data_pattern));
      svm_fifo_dequeue (f, vec_len (data_pattern), data_buf);
      if (compare_data
	  (data_buf, data_pattern, 0, vec_len (data_pattern), &j))
	{
	  SFIFO_TEST (0, "[%d] dequeued %u expected %u", j, data_buf[j],
		      data_pattern[j]);
	}
    }

  SFIFO_TEST ((svm_fifo_max_dequeue (f) == 0), "fifo has %d bytes",
	      svm_fifo_max_dequeue (f));

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  vec_free (data_buf);

  return 0;
}

static int
sfifo_test_fifo4 (vlib_main_t * vm, unformat_input_t * input)
{
  u32 fifo_size = 6 << 10, fifo_initial_offset = 1e9, test_n_bytes = 5000, j;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u8 *test_data __clib_vec_auto_free = 0, *data_buf = 0;
  int i, rv, verbose = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  clib_error_t *e = clib_error_return
	    (0, "unknown input `%U'", format_unformat_error, input);
	  clib_error_report (e);
	  return -1;
	}
    }

  /*
   * Create a fifo and add segments
   */
  fs = fifo_segment_prepare (fsm, "fifo-test4", 0);
  f = fifo_prepare (fs, fifo_size);

  /* Set head and tail pointers */
  fifo_initial_offset = fifo_initial_offset % fifo_size;
  svm_fifo_init_pointers (f, fifo_initial_offset, fifo_initial_offset);

  vec_validate (test_data, test_n_bytes - 1);
  for (i = 0; i < vec_len (test_data); i++)
    test_data[i] = i;

  for (i = test_n_bytes - 1; i > 0; i--)
    {
      rv = svm_fifo_enqueue_with_offset (
	f, fifo_initial_offset + i - f->shr->tail, sizeof (u8), &test_data[i]);
      if (verbose)
	vlib_cli_output (vm, "add [%d] [%d, %wd]", i, i, i + sizeof (u8));
      if (rv)
	SFIFO_TEST (0, "enqueue returned %d", rv);
    }

  svm_fifo_enqueue (f, sizeof (u8), &test_data[0]);

  vec_validate (data_buf, vec_len (test_data));

  svm_fifo_dequeue (f, vec_len (test_data), data_buf);
  rv = compare_data (data_buf, test_data, 0, vec_len (test_data), &j);
  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", j, data_buf[j],
		     test_data[j]);
  SFIFO_TEST ((rv == 0), "dequeued compared to original returned %d", rv);

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  return 0;
}

static u32
fifo_pos (svm_fifo_t * f, u32 pos)
{
  return pos;
}

/* Avoids exposing svm_fifo.c internal function */
static ooo_segment_t *
ooo_seg_next (svm_fifo_t * f, ooo_segment_t * s)
{
  if (pool_is_free_index (f->ooo_segments, s->next))
    return 0;
  return pool_elt_at_index (f->ooo_segments, s->next);
}

static int
sfifo_test_fifo5 (vlib_main_t * vm, unformat_input_t * input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u32 fifo_size = 401, j = 0, offset = 200;
  u8 *test_data __clib_vec_auto_free = 0, *data_buf = 0;
  int i, rv, verbose = 0;
  ooo_segment_t *ooo_seg;
  svm_fifo_enq_args_t args = {};
  fifo_segment_t *fs;
  svm_fifo_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  clib_error_t *e = clib_error_return (0, "unknown input `%U'",
					       format_unformat_error, input);
	  clib_error_report (e);
	  return -1;
	}
    }

  fs = fifo_segment_prepare (fsm, "fifo-test5", 0);
  f = fifo_prepare (fs, fifo_size);
  svm_fifo_init_pointers (f, offset, offset);

  vec_validate (test_data, 399);
  for (i = 0; i < vec_len (test_data); i++)
    test_data[i] = i % 0xff;

  /*
   * Start with [100, 200] and [300, 400]
   */
  svm_fifo_enqueue_with_offset (f, 100, 100, &test_data[100]);
  args.offset = 300;
  svm_fifo_enqueue2 (f, 100, &test_data[300], &args);

  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 2),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  SFIFO_TEST ((args.seg_offset == 300 && args.seg_len == 100 && !args.dup_len),
	      "data in segment at %u len %u", args.seg_offset, args.seg_len);
  if (verbose)
    vlib_cli_output (vm, "fifo after [100, 200] and [300, 400] : %U",
		     format_svm_fifo, f, 2 /* verbose */ );

  /*
   * Add [225, 275]
   */

  args.offset = 225;
  rv = svm_fifo_enqueue2 (f, 50, &test_data[225], &args);
  if (verbose)
    vlib_cli_output (vm, "fifo after [225, 275] : %U",
		     format_svm_fifo, f, 2 /* verbose */ );
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 3),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  ooo_seg = svm_fifo_first_ooo_segment (f);
  SFIFO_TEST ((ooo_seg->start == fifo_pos (f, 100 + offset)),
	      "first seg start %u expected %u", ooo_seg->start,
	      fifo_pos (f, 100 + offset));
  SFIFO_TEST ((ooo_seg->length == 100), "first seg length %u expected %u",
	      ooo_seg->length, 100);
  ooo_seg = ooo_seg_next (f, ooo_seg);
  SFIFO_TEST ((ooo_seg->start == fifo_pos (f, 225 + offset)),
	      "second seg start %u expected %u",
	      ooo_seg->start, fifo_pos (f, 225 + offset));
  SFIFO_TEST ((ooo_seg->length == 50), "second seg length %u expected %u",
	      ooo_seg->length, 50);
  ooo_seg = ooo_seg_next (f, ooo_seg);
  SFIFO_TEST ((ooo_seg->start == fifo_pos (f, 300 + offset)),
	      "third seg start %u expected %u",
	      ooo_seg->start, fifo_pos (f, 300 + offset));
  SFIFO_TEST ((ooo_seg->length == 100), "third seg length %u expected %u",
	      ooo_seg->length, 100);
  SFIFO_TEST ((args.seg_offset == 225 && args.seg_len == 50 && !args.dup_len),
	      "data in segment at %u len %u", args.seg_offset, args.seg_len);
  /*
   * Add [190, 310]
   */
  args.offset = 190;
  rv = svm_fifo_enqueue2 (f, 120, &test_data[190], &args);
  SFIFO_TEST (
    (args.seg_offset == 100 && args.seg_len == 300 && args.dup_offset == 190 && args.dup_len == 10),
    "data in merged segment, first duplicate at %u len %u", args.dup_offset, args.dup_len);
  if (verbose)
    vlib_cli_output (vm, "fifo after [190, 310] : %U",
		     format_svm_fifo, f, 1 /* verbose */ );
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 1),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  ooo_seg = svm_fifo_first_ooo_segment (f);
  SFIFO_TEST ((ooo_seg->start == fifo_pos (f, offset + 100)),
	      "first seg start %u expected %u",
	      ooo_seg->start, fifo_pos (f, offset + 100));
  SFIFO_TEST ((ooo_seg->length == 300), "first seg length %u expected %u",
	      ooo_seg->length, 300);

  /*
   * Add [0, 150]
   */
  rv = svm_fifo_enqueue (f, 150, test_data);

  if (verbose)
    vlib_cli_output (vm, "fifo after [0 150] : %U", format_svm_fifo, f,
		     2 /* verbose */ );

  SFIFO_TEST ((rv == 400), "managed to enqueue %u expected %u", rv, 400);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 0),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));

  vec_validate (data_buf, 399);
  svm_fifo_peek (f, 0, 400, data_buf);
  if (compare_data (data_buf, test_data, 0, 400, &j))
    {
      SFIFO_TEST (0, "[%d] peeked %u expected %u", j, data_buf[j],
		  test_data[j]);
    }

  /*
   * Add [100 200] and overlap it with [50 250]
   */
  ft_fifo_free (fs, f);
  f = fifo_prepare (fs, fifo_size);

  svm_fifo_enqueue_with_offset (f, 100, 100, &test_data[100]);
  svm_fifo_enqueue_with_offset (f, 50, 200, &test_data[50]);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 1),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  ooo_seg = svm_fifo_first_ooo_segment (f);
  SFIFO_TEST ((ooo_seg->start == 50), "first seg start %u expected %u",
	      ooo_seg->start, 50);
  SFIFO_TEST ((ooo_seg->length == 200), "first seg length %u expected %u",
	      ooo_seg->length, 200);

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  return 0;
}

/*
 * Test ooo head/tail u32 wrapping
 */
static int
sfifo_test_fifo6 (vlib_main_t * vm, unformat_input_t * input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u32 fifo_size = 101, n_test_bytes = 100;
  int i, j, rv, __clib_unused verbose = 0;
  u8 *test_data __clib_vec_auto_free = 0, *data_buf __clib_vec_auto_free = 0;
  ooo_segment_t *ooo_seg;
  fifo_segment_t *fs;
  svm_fifo_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  fs = fifo_segment_prepare (fsm, "fifo-test6", 0);
  f = fifo_prepare (fs, fifo_size);

  vec_validate (test_data, n_test_bytes - 1);
  vec_validate (data_buf, n_test_bytes - 1);
  for (i = 0; i < vec_len (test_data); i++)
    test_data[i] = i % 0xff;

  /*
   * Add ooo with tail and ooo segment start u32 wrap
   */
  svm_fifo_init_pointers (f, ~0 % fifo_size, ~0 % fifo_size);
  svm_fifo_enqueue_with_offset (f, 10, 10, &test_data[10]);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 1),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  ooo_seg = svm_fifo_first_ooo_segment (f);
  rv = ooo_segment_offset_prod (f, ooo_seg);
  SFIFO_TEST (rv == 10, "offset should be %u is %u", 10, rv);

  svm_fifo_enqueue (f, 10, test_data);
  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 0),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  SFIFO_TEST (f->ooos_list_head == OOO_SEGMENT_INVALID_INDEX,
	      "there should be no ooo seg");

  svm_fifo_peek (f, 5, 10, &data_buf[5]);
  if (compare_data (data_buf, test_data, 5, 10, (u32 *) & j))
    SFIFO_TEST (0, "[%d] dequeued %u expected %u", j, data_buf[j],
		test_data[j]);

  svm_fifo_dequeue (f, 20, data_buf);
  if (compare_data (data_buf, test_data, 0, 20, (u32 *) & j))
    SFIFO_TEST (0, "[%d] dequeued %u expected %u", j, data_buf[j],
		test_data[j]);

  /*
   * Force collect with tail u32 wrap and without ooo segment start u32 wrap
   */
  svm_fifo_init_pointers (f, (~0 - 10) % fifo_size, (~0 - 10) % fifo_size);
  svm_fifo_enqueue_with_offset (f, 5, 15, &test_data[5]);
  svm_fifo_enqueue (f, 12, test_data);

  SFIFO_TEST ((svm_fifo_n_ooo_segments (f) == 0),
	      "number of ooo segments %u", svm_fifo_n_ooo_segments (f));
  SFIFO_TEST (f->ooos_list_head == OOO_SEGMENT_INVALID_INDEX,
	      "there should be no ooo seg");

  svm_fifo_dequeue (f, 20, data_buf);
  if (compare_data (data_buf, test_data, 0, 20, (u32 *) & j))
    SFIFO_TEST (0, "[%d] dequeued %u expected %u", j, data_buf[j],
		test_data[j]);

  /*
   * Cleanup
   */
  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  return 0;
}

/*
 * Multiple ooo enqueues and dequeues that force fifo tail/head wrap
 */
static int
sfifo_test_fifo7 (vlib_main_t * vm, unformat_input_t * input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u32 fifo_size = 101, n_iterations = 100;
  int i, j, rv, __clib_unused verbose = 0;
  u8 *test_data __clib_vec_auto_free = 0, *data_buf __clib_vec_auto_free = 0;
  u64 n_test_bytes = 100;
  fifo_segment_t *fs;
  svm_fifo_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  /*
   * Prepare data structures
   */
  fs = fifo_segment_prepare (fsm, "fifo-test7", 0);
  f = fifo_prepare (fs, fifo_size);
  svm_fifo_init_pointers (f, ~0 % fifo_size, ~0 % fifo_size);

  vec_validate (test_data, n_test_bytes - 1);
  vec_validate (data_buf, n_test_bytes - 1);
  for (i = 0; i < vec_len (test_data); i++)
    test_data[i] = i % 0xff;

  /*
   * Run n iterations of test
   */
  for (i = 0; i < n_iterations; i++)
    {
      for (j = n_test_bytes - 1; j > 0; j -= 2)
	{
	  svm_fifo_enqueue_with_offset (f, j, 1, &test_data[j]);
	  rv = svm_fifo_n_ooo_segments (f);
	  if (rv != (n_test_bytes - j) / 2 + 1)
	    SFIFO_TEST (0, "number of ooo segments expected %lu is %u", (n_test_bytes - j) / 2 + 1,
			rv);
	}

      svm_fifo_enqueue_with_offset (f, 1, n_test_bytes - 1, &test_data[1]);
      rv = svm_fifo_n_ooo_segments (f);
      if (rv != 1)
	SFIFO_TEST (0, "number of ooo segments %u", rv);

      svm_fifo_enqueue (f, 1, test_data);
      rv = svm_fifo_n_ooo_segments (f);
      if (rv != 0)
	SFIFO_TEST (0, "number of ooo segments %u", rv);

      svm_fifo_dequeue (f, n_test_bytes, data_buf);
      if (compare_data (data_buf, test_data, 0, n_test_bytes, (u32 *) & j))
	SFIFO_TEST (0, "[%d] dequeued %u expected %u", j, data_buf[j],
		    test_data[j]);
      svm_fifo_init_pointers (f, (~0 - i) % f->shr->size,
			      (~0 - i) % f->shr->size);
    }
  SFIFO_TEST (1, "passed multiple ooo enqueue/dequeue");

  /*
   * Cleanup
   */
  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  return 0;
}

/*
 * Enqueue more than 4GB
 */
static int
sfifo_test_fifo_large (vlib_main_t * vm, unformat_input_t * input)
{
  u32 n_iterations = 100, n_bytes_per_iter, half, fifo_size;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  int i, j, rv, __clib_unused verbose = 0;
  u8 *test_data __clib_vec_auto_free = 0, *data_buf __clib_vec_auto_free = 0;
  u64 n_test_bytes = 100;
  fifo_segment_t *fs;
  svm_fifo_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  n_test_bytes = 5ULL << 30;
  n_iterations = 1 << 10;
  n_bytes_per_iter = n_test_bytes / n_iterations;
  fifo_size = n_bytes_per_iter + 1;

  fs = fifo_segment_prepare (fsm, "fifo-large", 0);
  f = fifo_prepare (fs, fifo_size);
  svm_fifo_init_pointers (f, ~0 % fifo_size, ~0 % fifo_size);

  vec_validate (test_data, n_bytes_per_iter - 1);
  vec_validate (data_buf, n_bytes_per_iter - 1);
  for (i = 0; i < vec_len (test_data); i++)
    test_data[i] = i % 0xff;

  half = n_bytes_per_iter / 2;
  for (i = 0; i < n_iterations; i++)
    {
      svm_fifo_enqueue_with_offset (f, half, half, &test_data[half]);
      svm_fifo_enqueue (f, half, test_data);
      rv = svm_fifo_n_ooo_segments (f);
      if (rv != 0)
	SFIFO_TEST (0, "number of ooo segments %u", rv);
      svm_fifo_dequeue (f, n_bytes_per_iter, data_buf);
      if (compare_data (data_buf, test_data, 0, n_bytes_per_iter,
			(u32 *) & j))
	SFIFO_TEST (0, "[%d][%d] dequeued %u expected %u", i, j, data_buf[j],
		    test_data[j]);
    }
  SFIFO_TEST (1, "passed large transfer");

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);

  return 0;
}

static void
validate_test_and_buf_vecs (u8 ** test_data, u8 ** data_buf, u32 len)
{
  int i, cur_len;

  cur_len = vec_len (*test_data);
  vec_validate (*test_data, len - 1);
  vec_validate (*data_buf, len - 1);

  for (i = cur_len; i < vec_len (*test_data); i++)
    (*test_data)[i] = i;
}

static int
enqueue_ooo (svm_fifo_t * f, u8 * test_data, u32 len, u32 iterations)
{
  u32 offset, enq_now, ooo_chunk;
  int i, rv;

  ooo_chunk = len / iterations;
  for (i = iterations; i > 0; i--)
    {
      offset = i * ooo_chunk;
      enq_now = clib_min (ooo_chunk, len - offset);
      if (!enq_now)
	continue;
      rv = svm_fifo_enqueue_with_offset (f, offset, enq_now,
					 test_data + offset);
      if (rv)
	return rv;
    }

  return 0;
}

/* Grow and shrink tests want 4kB chunks, whatever the fifo size */
static void
ft_fifo_set_size_4k_chunks (svm_fifo_t *f, u32 size)
{
  svm_fifo_set_size (f, size);
  f->shr->min_alloc = 4096;
}

static int
enqueue_ooo_packets (svm_fifo_t * f, u32 len, u32 enq_chunk, u8 * test_data)
{
  u32 offset, enq_now;
  int i, rv;

  for (i = 1; i <= len / enq_chunk; i++)
    {
      offset = i * enq_chunk;
      enq_now = clib_min (enq_chunk, len - offset);
      if (!enq_now)
	continue;
      rv = svm_fifo_enqueue_with_offset (f, offset, enq_now,
					 test_data + offset);
      if (rv)
	return rv;

      if (svm_fifo_size (f) < len - 4096)
	ft_fifo_set_size_4k_chunks (f, svm_fifo_size (f) + enq_now);
      else
	ft_fifo_set_size_4k_chunks (f, len);
    }

  return 0;
}

static int
enqueue_packets_inc (svm_fifo_t * f, u32 len, u32 enq_chunk, u8 * test_data)
{
  u32 enq_now, offset;
  int i, rv;

  for (i = 0; i <= len / enq_chunk; i++)
    {
      offset = i * enq_chunk;
      enq_now = clib_min (enq_chunk, len - offset);
      rv = svm_fifo_enqueue (f, enq_now, test_data + offset);
      if (rv != enq_now)
	return -1;
      if (svm_fifo_size (f) < len - 4096)
	ft_fifo_set_size_4k_chunks (f, svm_fifo_size (f) + enq_now);
      else
	ft_fifo_set_size_4k_chunks (f, len);
    }
  return 0;
}

static int
dequeue_ooo (svm_fifo_t * f, u8 * data_buf, u32 len, u32 iterations)
{
  u32 offset, ooo_chunk, deq_now;
  int i, rv;

  ooo_chunk = len / iterations;
  for (i = iterations; i >= 0; i--)
    {
      offset = i * ooo_chunk;
      deq_now = clib_min (ooo_chunk, len - offset);
      if (deq_now == 0)
	continue;
      rv = svm_fifo_peek (f, offset, deq_now, data_buf + offset);
      if (rv != deq_now)
	return rv;
    }
  return 0;
}

static int
dequeue_ooo_inc (svm_fifo_t * f, u8 * data_buf, u32 len, u32 iterations)
{
  u32 offset, ooo_chunk, deq_now;
  int i, rv;

  ooo_chunk = len / iterations;
  for (i = 0; i <= iterations; i++)
    {
      offset = i * ooo_chunk;
      deq_now = clib_min (ooo_chunk, len - offset);
      if (deq_now == 0)
	continue;
      rv = svm_fifo_peek (f, offset, deq_now, data_buf + offset);
      if (rv != deq_now)
	return rv;
    }
  return 0;
}

static int
dequeue_packets (svm_fifo_t * f, u32 len, u32 deq_chunk, u8 * data_buf)
{
  u32 offset, deq_now;
  int i, rv;

  for (i = 0; i <= len / deq_chunk; i++)
    {
      offset = i * deq_chunk;
      deq_now = clib_min (deq_chunk, len - offset);
      if (deq_now == 0)
	continue;
      rv = svm_fifo_dequeue (f, deq_now, data_buf + offset);
      if (rv != deq_now)
	return rv;
    }
  return 0;
}

static int
sfifo_test_fifo_grow (vlib_main_t * vm, unformat_input_t * input)
{
  int __clib_unused verbose = 0, fifo_size = 4096, fifo_inc = 4096, rv, i;
  u32 enq_chunk, offset, deq_now, last_start_byte;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u8 *test_data = 0, *data_buf = 0;
  svm_fifo_chunk_t *c;
  fifo_segment_t *fs;
  svm_fifo_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  fs = fifo_segment_prepare (fsm, "fifo-grow", 0);
  f = fifo_prepare (fs, fifo_size);

  /*
   * Grow size and alloc chunks by enqueueing in order
   */
  fifo_size += fifo_inc;
  svm_fifo_set_size (f, fifo_size);
  last_start_byte = 4096;
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);

  rv = svm_fifo_enqueue (f, fifo_size, test_data);

  SFIFO_TEST (rv == fifo_size, "enqueue should work");
  SFIFO_TEST (svm_fifo_size (f) == fifo_size, "size expected %u is %u",
	      fifo_size, svm_fifo_size (f));
  SFIFO_TEST (svm_fifo_max_dequeue (f) == fifo_size, "max deq should be %u",
	      fifo_size);
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 2, "should have 2 chunks has %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  c = f_head_cptr (f);
  SFIFO_TEST (c->start_byte == 0, "head start byte should be %u", 0);
  SFIFO_TEST (c->length == 4096, "head chunk length should be %u", 4096);
  SFIFO_TEST (f->shr->tail_chunk == 0, "no tail chunk");
  SFIFO_TEST (f->ooo_enq == 0, "should have no ooo enq chunk");
  SFIFO_TEST (f->ooo_deq == 0, "should have no ooo deq chunk");
  c = f_end_cptr (f);
  SFIFO_TEST (c->start_byte == last_start_byte, "end chunk start byte should"
	      " be %u", last_start_byte);
  SFIFO_TEST (c->length == 4096, "end chunk length should be %u", 4096);

  /*
   * Dequeue and validate data
   */

  rv = svm_fifo_dequeue (f, fifo_size, data_buf);
  SFIFO_TEST (rv == fifo_size, "should dequeue all data");
  last_start_byte += 4096;	/* size of last segment */

  rv = compare_data (data_buf, test_data, 0, vec_len (test_data),
		     (u32 *) & i);

  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", i, data_buf[i],
		     test_data[i]);
  SFIFO_TEST ((rv == 0), "dequeued compared to original returned %d", rv);
  SFIFO_TEST (f->shr->head_chunk == 0, "head chunk should be 0");
  SFIFO_TEST (f->shr->tail_chunk == 0, "tail chunk should be 0");
  SFIFO_TEST (f->ooo_deq == 0, "should have no ooo deq chunk");
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  /*
   * Allocate one new chunk by enqueueing out of order all but first chunk
   *
   */

  enq_chunk = vec_len (test_data) / 10;
  rv = enqueue_ooo (f, test_data, vec_len (test_data), 10);
  SFIFO_TEST (!rv, "enqueue ooo should work");

  SFIFO_TEST (svm_fifo_size (f) == fifo_size, "size expected %u is %u",
	      fifo_size, svm_fifo_size (f));
  SFIFO_TEST (svm_fifo_max_dequeue (f) == 0, "max deq should be %u", 0);
  /* Fifo has 2 chunks because the we didn't allow the first chunk to be
   * freed when all the data was dequeued. Could be optimized in the future */
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 2, "should have %u chunks has %u", 2, rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  SFIFO_TEST (f->shr->head_chunk == 0, "should have no head chunk");
  /* When new fifo chunks are allocated, tail is initialized */
  SFIFO_TEST (f->shr->tail_chunk != 0, "should have no tail chunk");
  SFIFO_TEST (f->ooo_enq != 0, "should have an ooo enq chunk");

  c = f_end_cptr (f);
  SFIFO_TEST (c->start_byte == last_start_byte,
	      "end chunk should start at %u", last_start_byte);
  SFIFO_TEST (c->length == 8192, "end chunk length should be %u", 8192);
  SFIFO_TEST (f->ooo_enq == c, "ooo enq chunk should be end chunk");

  /*
   * Enqueue the first chunk
   */
  rv = svm_fifo_enqueue (f, enq_chunk, test_data);
  SFIFO_TEST (rv == fifo_size, "enq should succeed %u", rv);
  rv = svm_fifo_max_dequeue (f);
  SFIFO_TEST (rv == fifo_size, "max deq should be %u is %u", fifo_size, rv);
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 2, "should have %u chunks has %u", 2, rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  SFIFO_TEST (f->shr->head_chunk == 0, "should have no head chunk");
  /* Fifo is full so tail and ooo_enq should be 0 */
  SFIFO_TEST (f->shr->tail_chunk == 0, "should have no tail chunk");
  SFIFO_TEST (f->ooo_enq == 0, "should have no ooo enq chunk");

  /*
   * Peek and validate data
   */

  memset (data_buf, 0, vec_len (data_buf));

  rv = dequeue_ooo_inc (f, data_buf, fifo_size, 10);
  SFIFO_TEST (!rv, "ooo deq should work %d", rv);

  rv = compare_data (data_buf, test_data, 0, vec_len (test_data),
		     (u32 *) & i);
  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", i, data_buf[i],
		     test_data[i]);
  SFIFO_TEST ((rv == 0), "peeked compared to original returned %d", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  /* Peeked all the data in a full fifo so ooo_deq ends up 0 */
  SFIFO_TEST (f->ooo_deq == 0, "should have no ooo deq chunk");

  /*
   * Peek in reverse order and validate data
   *
   * RB tree should be exercised
   */

  memset (data_buf, 0, vec_len (data_buf));
  for (i = 10; i >= 0; i--)
    {
      offset = i * enq_chunk;
      deq_now = clib_min (enq_chunk, vec_len (test_data) - offset);
      rv = svm_fifo_peek (f, offset, deq_now, data_buf + offset);
      if (rv != deq_now)
	SFIFO_TEST (0, "failed to peek");
    }

  rv = compare_data (data_buf, test_data, 0, vec_len (test_data),
		     (u32 *) & i);

  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", i, data_buf[i],
		     test_data[i]);
  SFIFO_TEST ((rv == 0), "peeked compared to original returned %d", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  /* Last chunk peeked is the first, so ooo_deq should be non zero */
  SFIFO_TEST (f->ooo_deq != 0, "should have ooo deq chunk");

  /*
   * Dequeue drop all bytes
   */
  rv = svm_fifo_dequeue_drop (f, fifo_size);
  SFIFO_TEST ((rv == fifo_size), "all bytes should be dropped %u", rv);
  last_start_byte += 8192;

  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  SFIFO_TEST (f->shr->head_chunk == 0, "should have no head chunk");
  SFIFO_TEST (f->shr->tail_chunk == 0, "should have no tail chunk");

  /* We don't remove the last chunk even when the fifo goes empty */
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 1, "should have %u chunks has %u", 1, rv);

  /*
   * Increase size such that it can't be the sum of multiple chunk lengths
   *
   * A chunk of 16kB should be allocated
   */
  fifo_size += 2 * fifo_inc - 100;
  svm_fifo_set_size (f, fifo_size);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size + fifo_inc);
  enq_chunk = vec_len (test_data) / 10;
  memset (data_buf, 0, vec_len (data_buf));

  /*
   * Enqueue data ooo
   */
  rv = enqueue_ooo (f, test_data, fifo_size, 10);
  SFIFO_TEST (!rv, "enqueue ooo should work");

  SFIFO_TEST (svm_fifo_size (f) == fifo_size, "size expected %u is %u",
	      fifo_size, svm_fifo_size (f));
  SFIFO_TEST (svm_fifo_max_dequeue (f) == 0, "max deq should be %u", 0);
  /* Fifo has 2 chunks because the we didn't allow the first chunk to be
   * freed when all the data was dequeued. Could be optimized in the future */
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 2, "should have %u chunks has %u", 2, rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  SFIFO_TEST (f->shr->head_chunk == 0, "should have no head chunk");
  /* When new fifo chunks are allocated, tail is initialized */
  SFIFO_TEST (f->shr->tail_chunk != 0, "should have no tail chunk");
  SFIFO_TEST (f->ooo_enq != 0, "should have an ooo enq chunk");

  c = f_end_cptr (f);
  SFIFO_TEST (c->start_byte == last_start_byte,
	      "end chunk should start at %u", last_start_byte);
  SFIFO_TEST (c->length == 16384, "end chunk length should be %u", 16384);
  SFIFO_TEST (f->ooo_enq == c, "ooo enq chunk should be end chunk");

  /*
   * Enqueue the first chunk
   */
  rv = svm_fifo_enqueue (f, enq_chunk, test_data);
  SFIFO_TEST (rv == fifo_size, "enq should succeed %u", rv);
  rv = svm_fifo_max_dequeue (f);
  SFIFO_TEST (rv == fifo_size, "max deq should be %u is %u", fifo_size, rv);
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 2, "should have %u chunks has %u", 2, rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  /*
   * Dequeue just a part of data. Because we're tracking ooo data, we can't
   * call dequeue. Therefore, first peek and then dequeue drop
   */
  rv = svm_fifo_peek (f, 0, fifo_inc, data_buf);
  SFIFO_TEST (rv == fifo_inc, "should dequeue all data");
  rv = svm_fifo_dequeue_drop (f, fifo_inc);
  SFIFO_TEST (rv == fifo_inc, "should dequeue all data");
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 1, "should have %u chunks has %u", 1, rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  /*
   * Enqueue ooo as much data as it was dequeued
   */
  rv = enqueue_ooo (f, test_data + fifo_size, fifo_inc, 2);
  SFIFO_TEST (!rv, "ooo enqueue should work %d", rv);

  rv = svm_fifo_enqueue (f, fifo_inc / 2, test_data + fifo_size);
  SFIFO_TEST (rv == fifo_inc, "enqueue should work %d", rv);

  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 2, "should have %u chunks has %u", 2, rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  last_start_byte += 16384;
  c = f_end_cptr (f);
  SFIFO_TEST (c->start_byte == last_start_byte,
	      "end chunk should start at %u", last_start_byte);
  SFIFO_TEST (c->length == 4096, "end chunk length should be %u", 4096);

  /*
   * Dequeue all. Don't call dequeue see above
   */
  rv = svm_fifo_peek (f, 0, fifo_size, data_buf + fifo_inc);
  SFIFO_TEST (rv == fifo_size, "should dequeue all data");
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  rv = compare_data (data_buf, test_data, 0, vec_len (test_data),
		     (u32 *) & i);
  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", i, data_buf[i],
		     test_data[i]);
  SFIFO_TEST ((rv == 0), "dequeued compared to original returned %d", rv);

  rv = svm_fifo_dequeue_drop (f, fifo_size);
  SFIFO_TEST (rv == fifo_size, "should dequeue all data");

  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  /* fifo does not end on chunk boundary because of the - 100 */
  SFIFO_TEST (f->shr->head_chunk != 0, "should have head chunk");
  SFIFO_TEST (f->shr->tail_chunk != 0, "should have tail chunk");

  /*
   * Enqueue and dequeue byte-by-byte ooo
   */

  memset (data_buf, 0, vec_len (data_buf));

  rv = enqueue_ooo (f, test_data, fifo_size, fifo_size);
  SFIFO_TEST (!rv, "ooo enqueue should work %d", rv);

  rv = svm_fifo_enqueue (f, 1, test_data);
  SFIFO_TEST (rv == fifo_size, "enqueue should work %d", rv);

  rv = dequeue_ooo (f, data_buf, fifo_size, fifo_size);
  SFIFO_TEST (!rv, "ooo deq should work %d", rv);

  rv = compare_data (data_buf, test_data, 0, fifo_size, (u32 *) & i);
  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", i, data_buf[i],
		     test_data[i]);
  SFIFO_TEST ((rv == 0), "dequeued compared to original returned %d", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  last_start_byte += 4096;
  c = f_end_cptr (f);
  SFIFO_TEST (c->start_byte == last_start_byte,
	      "end chunk should start at %u", last_start_byte);
  SFIFO_TEST (c->length == 16384, "end chunk length should be %u", 16384);

  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 2, "should have %u chunks has %u", 2, rv);

  /*
   * Dequeue drop all bytes
   */
  rv = svm_fifo_dequeue_drop (f, fifo_size);
  SFIFO_TEST ((rv == fifo_size), "all bytes should be dropped %u", rv);

  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  SFIFO_TEST (f->shr->head_chunk != 0, "should have head chunk");
  SFIFO_TEST (f->shr->tail_chunk != 0, "should have tail chunk");

  /* We don't remove the last chunk even when the fifo goes empty */
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 1, "should have %u chunks has %u", 1, rv);
  SFIFO_TEST (f->ooo_enq == 0, "should have no ooo enq chunk");
  SFIFO_TEST (f->ooo_deq == 0, "should have no ooo deq chunk");

  /*
   * Grow fifo to 4MB and force only 4kB chunk allocations
   */
  fifo_size = 4 << 20;
  svm_fifo_set_size (f, fifo_inc);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);
  enq_chunk = 1500;
  memset (data_buf, 0, vec_len (data_buf));

  rv = enqueue_packets_inc (f, fifo_size, enq_chunk, test_data);
  SFIFO_TEST (!rv, "incremental packet enqueue should work");

  SFIFO_TEST (svm_fifo_max_dequeue (f) == fifo_size, "max deq should be %u",
	      fifo_size);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == (fifo_size / 4096) + 1, "should have %u chunks has %u",
	      (fifo_size / 4096) + 1, rv);


  /*
   * Dequeue all
   */

  /* Because we're tracking ooo data, we can't call dequeue. Therefore,
   * first peek and then dequeue drop */
  rv = svm_fifo_peek (f, 0, fifo_size, data_buf);
  SFIFO_TEST (rv == fifo_size, "should dequeue all data");

  rv = compare_data (data_buf, test_data, 0, vec_len (test_data),
		     (u32 *) & i);
  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", i, data_buf[i],
		     test_data[i]);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  SFIFO_TEST ((rv == 0), "dequeued compared to original returned %d", rv);


  rv = svm_fifo_dequeue_drop (f, fifo_size);
  SFIFO_TEST ((rv == fifo_size), "all bytes should be dropped %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  SFIFO_TEST (f->ooo_deq == 0, "should have no ooo deq chunk");
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 1, "should have %u chunks has %u", 1, rv);

  /*
   * Cleanup
   */

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  vec_free (test_data);
  vec_free (data_buf);
  return 0;
}

static int
sfifo_test_fifo_shrink (vlib_main_t * vm, unformat_input_t * input)
{
  int __clib_unused verbose = 0, fifo_size = 4096, deq_chunk;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u8 *test_data = 0, *data_buf = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  u32 enq_chunk;
  int i, rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  /*
   * Init fifo and enqueue data such that multiple 4096 chunks are allocated
   */
  fs = fifo_segment_prepare (fsm, "fifo-shrink", 0);
  f = fifo_prepare (fs, fifo_size);

  fifo_size = 4 << 20;
  svm_fifo_set_size (f, 4096);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);
  enq_chunk = 1500;
  rv = enqueue_packets_inc (f, fifo_size, enq_chunk, test_data);
  SFIFO_TEST (!rv, "incremental packet enqueue should work");

  rv = svm_fifo_max_enqueue (f);
  SFIFO_TEST (rv == 0, "enqueue space %u", rv);
  SFIFO_TEST (svm_fifo_max_dequeue (f) == fifo_size, "max deq should be %u",
	      fifo_size);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == (fifo_size / 4096), "should have %u chunks has %u",
	      (fifo_size / 4096), rv);

  /*
   * Dequeue enough to collect one chunk
   */
  deq_chunk = 4096;
  rv = svm_fifo_dequeue (f, deq_chunk, data_buf);
  SFIFO_TEST (rv == deq_chunk, "should dequeue all data");

  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == (fifo_size / 4096) - 1, "should have %u chunks has %u",
	      (fifo_size / 4096) - 1, rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  rv = svm_fifo_max_enqueue (f);
  SFIFO_TEST (rv == deq_chunk, "enqueue space %u", rv);

  /*
   * Dequeue ooo byte-by-byte remaining data
   */
  rv = dequeue_ooo (f, data_buf + deq_chunk, fifo_size - deq_chunk,
		    fifo_size - deq_chunk);
  SFIFO_TEST (!rv, "ooo deq should work %d", rv);

  rv = compare_data (data_buf, test_data, 0, fifo_size, (u32 *) & i);
  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", i, data_buf[i],
		     test_data[i]);

  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == (fifo_size / 4096) - 1, "should have %u chunks has %u",
	      (fifo_size / 4096) - 1, rv);

  /*
   * Drop all data
   */
  rv = svm_fifo_dequeue_drop (f, fifo_size - deq_chunk);
  SFIFO_TEST (rv == fifo_size - deq_chunk, "should drop all data");
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == 1, "should have %u chunks has %u", 1, rv);
  rv = svm_fifo_max_enqueue (f);
  SFIFO_TEST (rv == fifo_size, "enqueue space %u", rv);


  /*
   * Reset size and enqueue ooo all data
   */
  svm_fifo_set_size (f, 4096);
  enq_chunk = deq_chunk = 1500;
  rv = enqueue_ooo_packets (f, vec_len (test_data), 1500, test_data);
  SFIFO_TEST (!rv, "enqueue ooo should work");
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  /* 1 additional chunk left from previous test */
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == (fifo_size / 4096) + 1, "should have %u chunks has %u",
	      (fifo_size / 4096) + 1, rv);

  /*
   * Add missing first chunk
   */
  rv = svm_fifo_enqueue (f, enq_chunk, test_data);
  SFIFO_TEST (rv == fifo_size, "enq should succeed %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  rv = svm_fifo_max_dequeue (f);
  SFIFO_TEST (rv == fifo_size, "max deq should be %u is %u", fifo_size, rv);
  rv = svm_fifo_n_chunks (f);
  SFIFO_TEST (rv == (fifo_size / 4096) + 1, "should have %u chunks has %u",
	      (fifo_size / 4096) + 1, rv);

  /*
   * Dequeue as packets
   */
  memset (data_buf, 0, vec_len (data_buf));
  rv = dequeue_packets (f, fifo_size, deq_chunk, data_buf);
  SFIFO_TEST (!rv, "deq pkts should work %d", rv);

  rv = compare_data (data_buf, test_data, 0, fifo_size, (u32 *) & i);
  if (rv)
    vlib_cli_output (vm, "[%d] dequeued %u expected %u", i, data_buf[i],
		     test_data[i]);

  /*
   * Enqueue and dequeue set of packets
   */
  svm_fifo_set_size (f, 4096);
  for (i = 0; i < 1000; i++)
    {
      rv = svm_fifo_enqueue (f, enq_chunk, test_data);
      if (rv != enq_chunk)
	SFIFO_TEST (0, "enq fail");
      rv = svm_fifo_dequeue (f, deq_chunk, data_buf);
      if (rv != deq_chunk)
	SFIFO_TEST (0, "deq fail");
    }

  /*
   * Cleanup
   */

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  vec_free (test_data);
  vec_free (data_buf);

  return 0;
}

static int
sfifo_test_fifo_reservation (vlib_main_t *vm, unformat_input_t *input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  const u32 first_len = 3000, second_len = 6000;
  svm_fifo_seg_t segs[8];
  svm_fifo_seg_t legacy[8];
  u8 *expected __clib_vec_auto_free = 0, *actual __clib_vec_auto_free = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  u32 copied, i, n_chunks, head, tail;
  int n_segs, rv;

  (void) input;

  fs = fifo_segment_prepare (fsm, "fifo-reservation", 0);
  SFIFO_TEST (fs != 0, "fifo segment allocated");

  /* Start with one 4K chunk and let provisioning grow the chunk list. */
  f = fifo_prepare (fs, 4096);
  SFIFO_TEST (f != 0, "fifo allocated");
  svm_fifo_set_size (f, 16 << 10);

  /* Empty ranges must not allocate chunks or publish data. */
  n_chunks = svm_fifo_n_chunks (f);
  head = f->shr->head;
  tail = f->shr->tail;
  rv = svm_fifo_provision_chunks_at_offset (f, 64, segs, ARRAY_LEN (segs), 0);
  SFIFO_TEST (rv == 0, "empty offset reservation returns no segments");
  rv = svm_fifo_provision_chunks_at_offset (f, 16 << 10, segs, ARRAY_LEN (segs), 0);
  SFIFO_TEST (rv == 0, "empty reservation at capacity is accepted");
  rv = svm_fifo_provision_chunks_at_offset (f, (16 << 10) + 1, segs, ARRAY_LEN (segs), 0);
  SFIFO_TEST (rv == SVM_FIFO_EFULL, "empty reservation beyond capacity is rejected");
  rv = svm_fifo_provision_chunks_at_offset (f, ~0u, segs, ARRAY_LEN (segs), 2);
  SFIFO_TEST (rv == SVM_FIFO_EFULL, "overflowing reservation range is rejected");
  rv = svm_fifo_provision_chunks_at_offset (f, 1, segs, ARRAY_LEN (segs), ~0u);
  SFIFO_TEST (rv == SVM_FIFO_EFULL, "overflowing reservation length is rejected");
  SFIFO_TEST (svm_fifo_n_chunks (f) == n_chunks, "empty and invalid ranges do not grow chunks");
  SFIFO_TEST (f->shr->head == head && f->shr->tail == tail,
	      "empty and invalid ranges preserve fifo indices");

  rv = svm_fifo_provision_chunks (f, legacy, ARRAY_LEN (legacy), first_len);
  n_segs = svm_fifo_provision_chunks_at_offset (f, 0, segs, ARRAY_LEN (segs), first_len);
  SFIFO_TEST (rv == n_segs, "offset zero preserves historical segment count");
  for (i = 0; i < n_segs; i++)
    SFIFO_TEST (segs[i].data == legacy[i].data && segs[i].len == legacy[i].len,
		"offset zero preserves historical segment %u", i);

  vec_validate (expected, first_len + second_len - 1);
  vec_validate (actual, first_len + second_len - 1);
  for (i = 0; i < vec_len (expected); i++)
    expected[i] = (i * 17 + 3) & 0xff;

  /* Provision capacity without constructing a prefix vector. */
  rv = svm_fifo_provision_chunks_at_offset (f, first_len, 0, 0, second_len);
  SFIFO_TEST (rv == 0, "capacity-only reservation succeeds without output segments");
  SFIFO_TEST (svm_fifo_n_chunks (f) > n_chunks, "capacity-only reservation grows chunks");
  n_segs = svm_fifo_provision_chunks_at_offset (f, 0, segs, 1, first_len + second_len);
  SFIFO_TEST (n_segs == 1 && segs[0].len < first_len + second_len,
	      "limited output vector maps only the available segment slot");
  n_segs = svm_fifo_provision_chunks_at_offset (f, first_len, segs, 1, second_len);
  SFIFO_TEST (n_segs == 1 && segs[0].len < second_len,
	      "limited offset vector stops before the next chunk");
  n_segs = svm_fifo_provision_chunks_at_offset (f, 4096, segs, 1, 1);
  SFIFO_TEST (n_segs == 1 && segs[0].len == 1, "reservation starts exactly at a chunk boundary");
  segs[0].data = expected;
  segs[0].len = 123;
  rv = svm_fifo_provision_chunks_at_offset (f, first_len, segs, 0, second_len);
  SFIFO_TEST (rv == 0 && segs[0].data == expected && segs[0].len == 123,
	      "zero segment capacity leaves output untouched");

  /* Provision and complete the second asynchronous operation first. */
  n_segs = svm_fifo_provision_chunks_at_offset (f, first_len, segs, ARRAY_LEN (segs), second_len);
  SFIFO_TEST (n_segs > 0, "second reservation provisioned in %d segments", n_segs);
  copied = 0;
  for (i = 0; i < n_segs; i++)
    {
      clib_memcpy_fast (segs[i].data, expected + first_len + copied, segs[i].len);
      copied += segs[i].len;
    }
  SFIFO_TEST (copied == second_len, "second reservation mapped %u bytes", copied);
  SFIFO_TEST (svm_fifo_max_dequeue_cons (f) == 0, "uncommitted reservation is not visible");

  n_segs = svm_fifo_provision_chunks_at_offset (f, 0, segs, ARRAY_LEN (segs), first_len);
  SFIFO_TEST (n_segs > 0, "first reservation provisioned in %d segments", n_segs);
  copied = 0;
  for (i = 0; i < n_segs; i++)
    {
      clib_memcpy_fast (segs[i].data, expected + copied, segs[i].len);
      copied += segs[i].len;
    }
  SFIFO_TEST (copied == first_len, "first reservation mapped %u bytes", copied);

  /* The producer publishes completed reservations in stream order. */
  svm_fifo_enqueue_nocopy (f, first_len);
  SFIFO_TEST (svm_fifo_max_dequeue_cons (f) == first_len, "only first reservation is visible");
  svm_fifo_enqueue_nocopy (f, second_len);
  SFIFO_TEST (svm_fifo_max_dequeue_cons (f) == first_len + second_len,
	      "both reservations are visible");

  rv = svm_fifo_dequeue (f, first_len + second_len, actual);
  SFIFO_TEST (rv == first_len + second_len, "dequeued %d reserved bytes", rv);
  SFIFO_TEST (!memcmp (actual, expected, first_len + second_len),
	      "reserved data preserved across chunk boundaries");

  rv = svm_fifo_provision_chunks_at_offset (f, 16 << 10, segs, ARRAY_LEN (segs), 1);
  SFIFO_TEST (rv == SVM_FIFO_EFULL, "reservation beyond fifo size rejected");

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  return 0;
}

static int
sfifo_test_fifo_indirect (vlib_main_t * vm, unformat_input_t * input)
{
  int __clib_unused verbose = 0, fifo_size = 4096, deq_chunk;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u8 *test_data = 0, *data_buf = 0;
  svm_fifo_chunk_t *c;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  /*
   * Init fifo and enqueue data such that multiple 4096 chunks are allocated
   */
  fs = fifo_segment_prepare (fsm, "fifo-indirect", 0);
  f = fifo_prepare (fs, fifo_size);

  fifo_size = 4 << 20;
  svm_fifo_set_size (f, fifo_size);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);

  c = f_start_cptr (f);
  SFIFO_TEST (c->next == 0, "no next");

  svm_fifo_fill_chunk_list (f);
  SFIFO_TEST (c->next != 0, "new chunk should've been allocated");
  SFIFO_TEST (f_cptr (f, c->next)->length == 4 << 20,
	      "new chunk should be 4MB");

  rv = svm_fifo_max_write_chunk (f);
  SFIFO_TEST (rv == 4096, "max write chunk %u", rv);

  /*
   * Enqueue enough to fill first chunk
   */
  svm_fifo_enqueue_nocopy (f, 4096);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  c = f_tail_cptr (f);
  SFIFO_TEST (c == f_end_cptr (f), "tail is end chunk");

  /* Initialize head chunk */
  rv = svm_fifo_max_read_chunk (f);
  SFIFO_TEST (rv == 4096, "max read chunk %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  /*
   * Move head over last segment
   */
  rv = svm_fifo_dequeue (f, 4096, data_buf);
  SFIFO_TEST (rv == 4096, "dequeue should work");

  c = f_head_cptr (f);
  SFIFO_TEST (c == f_end_cptr (f), "head chunk should be last");

  rv = svm_fifo_max_read_chunk (f);
  SFIFO_TEST (rv == 0, "max read chunk %u", rv);

  rv = svm_fifo_max_write_chunk (f);
  SFIFO_TEST (rv == 4 << 20, "max write chunk %u", rv);

  /*
   * Cleanup
   */

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  vec_free (test_data);
  vec_free (data_buf);

  return 0;
}

svm_fifo_trace_elem_t fifo_trace[] = {};

static int
sfifo_test_fifo_replay (vlib_main_t * vm, unformat_input_t * input)
{
  svm_fifo_t f;
  int verbose = 0;
  u8 no_read = 0, *str = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else if (unformat (input, "no-read"))
	no_read = 1;
      else
	{
	  clib_error_t *e = clib_error_return
	    (0, "unknown input `%U'", format_unformat_error, input);
	  clib_error_report (e);
	  return -1;
	}
    }

#if SVMF_FIFO_TRACE
  f.trace = fifo_trace;
#endif

  str = svm_fifo_replay (str, &f, no_read, verbose);
  vlib_cli_output (vm, "%v", str);
  return 0;
}

static int
sfifo_test_fifo_make_rcv_wnd_zero (vlib_main_t * vm, unformat_input_t * input)
{
  int __clib_unused verbose = 0, fifo_size = 4096, deq_chunk;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u8 *test_data = 0, *data_buf = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  /*
   * Init fifo and enqueue data such that multiple 4096 chunks are allocated
   */
  fs = fifo_segment_prepare (fsm, "fifo-rcv-wnd-zero", 0);
  f = fifo_prepare (fs, fifo_size);

  /* Enqueue 3000 into 4KB chunk, so there'll be 1096 free space */
  svm_fifo_set_size (f, 4096);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);
  rv = svm_fifo_enqueue (f, 3000, test_data);
  SFIFO_TEST (rv == 3000, "enqueued %u", rv);
  rv = svm_fifo_max_enqueue (f);
  SFIFO_TEST (rv == 1096, "svm_fifo_max_enqueue %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  /* Shrink fifo size to the in-use size */
  svm_fifo_set_size (f, 3000);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  /* In TCP, this should result in rcv-wnd = 0 */
  rv = svm_fifo_max_enqueue (f);
  SFIFO_TEST (rv == 0, "svm_fifo_max_enqueue %u", rv);
  rv = svm_fifo_max_enqueue_prod (f);
  SFIFO_TEST (rv == 0, "svm_fifo_max_enqueue_prod %u", rv);

  /* Dequeue and ... */
  rv = svm_fifo_dequeue (f, 3000, data_buf);
  SFIFO_TEST (rv == 3000, "dequeued %u", rv);

  /* Clean up */
  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  vec_free (test_data);
  vec_free (data_buf);

  return 0;
}

/*
 * Clones get the source's data, out-of-order too, at its positions, and its size
 */
static int
sfifo_test_fifo_clone (vlib_main_t *vm, unformat_input_t *input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm, _fsmc = { 0 }, *fsmc = &_fsmc;
  fifo_segment_main_t _fsms = { 0 }, *fsms = &_fsms;
  uword n_left = FS_MIN_CHUNK_SZ + sizeof (svm_fifo_chunk_t) + 1024;
  u8 *test_data = 0, *data_buf = 0;
  fifo_segment_t *fs, *fsc;
  svm_fifo_t *f, *df, *df2;
  int rv;

  fs = fifo_segment_prepare (fsm, "fifo-clone", 0);
  validate_test_and_buf_vecs (&test_data, &data_buf, 512 << 10);

  /* Source with one chunk, at 4kB and larger than a first chunk */
  f = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  svm_fifo_enqueue (f, 4096, test_data);
  svm_fifo_dequeue_drop (f, 4096);
  rv = svm_fifo_enqueue (f, 8192, test_data);
  svm_fifo_dequeue_drop (f, 1);
  SFIFO_TEST (rv == 8192 && svm_fifo_n_chunks (f) == 1 && f_start_cptr (f)->start_byte == 4096,
	      "source chunk at %u", f_start_cptr (f)->start_byte);

  /* Clone's first chunk moves to the source's head, and it grows for the rest */
  df = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  rv = svm_fifo_clone (df, f);
  SFIFO_TEST (rv == 0, "clone %d", rv);
  SFIFO_TEST (svm_fifo_is_sane (df), "clone should be sane");

  /* Clones of clones, which have more chunks, as sessions that move again */
  SFIFO_TEST (svm_fifo_n_chunks (df) == 2, "clone chunks %u", svm_fifo_n_chunks (df));
  df2 = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  rv = svm_fifo_clone (df2, df);
  SFIFO_TEST (rv == 0 && svm_fifo_is_sane (df2), "clone of clone %d", rv);
  rv = svm_fifo_dequeue (df2, 8191, data_buf);
  SFIFO_TEST (rv == 8191 && !memcmp (data_buf, test_data + 1, 8191), "dequeued clone of clone %d",
	      rv);
  fifo_segment_free_fifo (fs, df2);

  rv = svm_fifo_dequeue (df, 8191, data_buf);
  SFIFO_TEST (rv == 8191 && !memcmp (data_buf, test_data + 1, 8191), "dequeued clone %d", rv);
  rv = svm_fifo_enqueue (df, 5000, test_data);
  SFIFO_TEST (rv == 5000 && svm_fifo_is_sane (df), "enqueued in clone %d", rv);
  fifo_segment_free_fifo (fs, df);

  /* Clones that can't grow are left empty at the source's head */
  fsc = fifo_segment_prepare_short (fsmc, "fifo-clone-short", n_left);
  df = fifo_segment_alloc_fifo (fsc, 8192, FIFO_SEGMENT_RX_FIFO);
  rv = df ? svm_fifo_clone (df, f) : 0;
  SFIFO_TEST (rv == SVM_FIFO_EGROW, "clone that can't grow %d", rv);
  SFIFO_TEST (svm_fifo_is_empty (df) && df->shr->tail == 4097 &&
		f_start_cptr (df)->start_byte == 4097,
	      "clone empty at %u", df->shr->tail);
  SFIFO_TEST (svm_fifo_is_sane (df), "clone should be sane");
  rv = svm_fifo_enqueue (df, 100, test_data);
  SFIFO_TEST (rv == 100, "enqueued in clone %d", rv);
  rv = svm_fifo_dequeue (df, 100, data_buf);
  SFIFO_TEST (rv == 100 && !memcmp (data_buf, test_data, 100), "dequeued clone %d", rv);
  fifo_segment_free_fifo (fsc, df);
  ft_fifo_segment_free (fsmc, fsc);
  fifo_segment_free_fifo (fs, f);

  /* Out-of-order data, after a gap, comes in order once the gap is filled */
  f = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  svm_fifo_enqueue (f, 1, test_data);
  svm_fifo_enqueue_with_offset (f, 1, 1, test_data + 2);
  df = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  rv = svm_fifo_clone (df, f);
  SFIFO_TEST (rv == 0 && svm_fifo_n_ooo_segments (df) == 1, "clone with ooo data %d", rv);
  svm_fifo_enqueue (df, 1, test_data + 1);
  rv = svm_fifo_dequeue (df, 3, data_buf);
  SFIFO_TEST (rv == 3 && !memcmp (data_buf, test_data, 3), "dequeued clone with ooo data %d", rv);
  fifo_segment_free_fifo (fs, df);
  fifo_segment_free_fifo (fs, f);

  /* Fifos with only out-of-order data are cloned too */
  f = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  svm_fifo_enqueue_with_offset (f, 1, 10, test_data + 1);
  df = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  rv = svm_fifo_clone (df, f);
  SFIFO_TEST (rv == 0 && svm_fifo_n_ooo_segments (df) == 1, "clone with only ooo data %d", rv);
  svm_fifo_enqueue (df, 1, test_data);
  rv = svm_fifo_dequeue (df, 11, data_buf);
  SFIFO_TEST (rv == 11 && !memcmp (data_buf, test_data, 11), "dequeued clone with only ooo data %d",
	      rv);
  fifo_segment_free_fifo (fs, df);
  fifo_segment_free_fifo (fs, f);

  /* Clones keep the size of sources that grew, and their data in more chunks */
  f = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  svm_fifo_set_size (f, 16384);
  rv = svm_fifo_enqueue (f, 12000, test_data);
  SFIFO_TEST (rv == 12000 && svm_fifo_n_chunks (f) > 1, "source chunks %u", svm_fifo_n_chunks (f));
  df = fifo_segment_alloc_fifo (fs, 8192, FIFO_SEGMENT_RX_FIFO);
  rv = svm_fifo_clone (df, f);
  SFIFO_TEST (rv == 0 && svm_fifo_size (df) == 16384, "clone size %u", svm_fifo_size (df));
  SFIFO_TEST (svm_fifo_max_enqueue (df) == 16384 - 12000, "clone free space %u",
	      svm_fifo_max_enqueue (df));
  rv = svm_fifo_dequeue (df, 12000, data_buf);
  SFIFO_TEST (rv == 12000 && !memcmp (data_buf, test_data, 12000), "dequeued clone %d", rv);
  fifo_segment_free_fifo (fs, df);
  fifo_segment_free_fifo (fs, f);

  /* Clones that can't grow to the source's size fail if the data doesn't fit them */
  f = fifo_segment_alloc_fifo (fs, 512 << 10, FIFO_SEGMENT_RX_FIFO);
  rv = svm_fifo_enqueue (f, 300 << 10, test_data);
  fsc = fifo_segment_prepare (fsms, "fifo-clone-small", 1 << 20);
  df = fifo_segment_alloc_fifo (fsc, 8192, FIFO_SEGMENT_RX_FIFO);
  rv = svm_fifo_clone (df, f);
  SFIFO_TEST (rv == SVM_FIFO_EFULL, "clone larger than its segment allows %d", rv);
  SFIFO_TEST (svm_fifo_is_empty (df) && svm_fifo_is_sane (df), "clone should be empty and sane");
  fifo_segment_free_fifo (fsc, df);
  ft_fifo_segment_free (fsms, fsc);
  fifo_segment_free_fifo (fs, f);

  ft_fifo_segment_free (fsm, fs);
  vec_free (test_data);
  vec_free (data_buf);
  return 0;
}

/* Fifos of lazy segments get their first chunk on first enqueue */
static int
sfifo_test_fifo_first_chunk (vlib_main_t *vm, unformat_input_t *input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u32 fifo_size = 1 << 20, fl_bytes, rv;
  uword rsv;
  u8 *test_data = 0, *data_buf = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f, *f2;
  svm_fifo_chunk_t *c, *c2;
  svm_fifo_seg_t seg;

  fs = fifo_segment_prepare (fsm, "fifo-first-chunk", 0);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);

  /* Fifos of segments that aren't lazy get first chunks and reserve none */
  rsv = fs->h->n_first_rsv_bytes;
  fifo_segment_flags (fs) &= ~FIFO_SEGMENT_F_LAZY_FIRST_CHUNK;
  f = fifo_alloc_no_chunks (fs, fifo_size);
  SFIFO_TEST (f && svm_fifo_n_chunks (f) == 1 && fs->h->n_first_rsv_bytes == rsv,
	      "fifo of segment that's not lazy has a first chunk, no reservation");
  ft_fifo_free (fs, f);
  fifo_segment_flags (fs) |= FIFO_SEGMENT_F_LAZY_FIRST_CHUNK;

  /* Fifo without chunks, the anchor is not counted. A 4kB first chunk is reserved */
  fl_bytes = fifo_segment_fl_chunk_bytes (fs);
  f = fifo_alloc_no_chunks (fs, fifo_size);
  SFIFO_TEST (fifo_segment_fl_chunk_bytes (fs) == fl_bytes, "no chunk taken at alloc");
  SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv + FS_FIRST_CHUNK_RSV, "first chunk reserved %lu",
	      fs->h->n_first_rsv_bytes - rsv);
  SFIFO_TEST (svm_fifo_n_chunks (f) == 0, "no chunks %u", svm_fifo_n_chunks (f));
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  SFIFO_TEST (svm_fifo_max_enqueue (f) == fifo_size, "max enqueue %u", svm_fifo_max_enqueue (f));

  /* Consumer ops on a fifo without chunks */
  rv = svm_fifo_dequeue (f, 10, data_buf);
  SFIFO_TEST (rv == SVM_FIFO_EEMPTY, "dequeue empty %d", rv);
  rv = svm_fifo_peek (f, 0, 10, data_buf);
  SFIFO_TEST (rv == SVM_FIFO_EEMPTY, "peek empty %d", rv);
  SFIFO_TEST (svm_fifo_max_read_chunk (f) == 0, "no read chunk");
  SFIFO_TEST (svm_fifo_max_write_chunk (f) == 0, "no write chunk");
  svm_fifo_dequeue_drop_all (f);
  SFIFO_TEST (svm_fifo_n_chunks (f) == 0, "drop all keeps no chunks");

  /* First enqueue allocates a 4kB first chunk and releases the reservation */
  rv = svm_fifo_enqueue (f, 100, test_data);
  SFIFO_TEST (rv == 100, "enqueued %u", rv);
  SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "reservation released");
  SFIFO_TEST (svm_fifo_n_chunks (f) == 1, "one chunk %u", svm_fifo_n_chunks (f));
  SFIFO_TEST (f_start_cptr (f)->length == 4096, "first chunk len %u", f_start_cptr (f)->length);
  SFIFO_TEST (f_start_cptr (f) == f_end_cptr (f), "anchor not linked");
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  fl_bytes = fifo_segment_fl_chunk_bytes (fs);

  rv = svm_fifo_dequeue (f, 100, data_buf);
  SFIFO_TEST (rv == 100, "dequeued %u", rv);
  SFIFO_TEST (!memcmp (data_buf, test_data, 100), "data should match");

  /* Free returns the chunk */
  ft_fifo_free (fs, f);
  SFIFO_TEST (fifo_segment_fl_chunk_bytes (fs) == fl_bytes + 4096, "chunk returned");

  /* Freeing a fifo that never got a chunk releases its reservation */
  f = fifo_alloc_no_chunks (fs, fifo_size);
  ft_fifo_free (fs, f);
  SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "reservation released at free");

  /* First write larger than the first chunk, at an initial offset */
  f = fifo_alloc_no_chunks (fs, fifo_size);
  svm_fifo_init_pointers (f, ~0 - 1000, ~0 - 1000);
  rv = svm_fifo_enqueue (f, 20000, test_data);
  SFIFO_TEST (rv == 20000, "enqueued %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  /* First chunk sized as at alloc, growth chunks after it */
  SFIFO_TEST (f_start_cptr (f)->length == 4096, "first chunk len %u", f_start_cptr (f)->length);
  SFIFO_TEST (svm_fifo_n_chunks (f) == 2, "two chunks %u", svm_fifo_n_chunks (f));
  rv = svm_fifo_dequeue (f, 20000, data_buf);
  SFIFO_TEST (rv == 20000 && !memcmp (data_buf, test_data, 20000), "dequeued %u", rv);
  ft_fifo_free (fs, f);

  /* Out of order first enqueue and provisioning */
  f = fifo_alloc_no_chunks (fs, fifo_size);
  rv = svm_fifo_enqueue_with_offset (f, 1000, 500, test_data + 1000);
  SFIFO_TEST (rv == 0, "ooo enqueue %d", rv);
  SFIFO_TEST (svm_fifo_n_chunks (f) == 1, "one chunk %u", svm_fifo_n_chunks (f));
  rv = svm_fifo_enqueue (f, 1000, test_data);
  SFIFO_TEST (rv == 1500, "enqueued with ooo %u", rv);
  rv = svm_fifo_dequeue (f, 1500, data_buf);
  SFIFO_TEST (rv == 1500 && !memcmp (data_buf, test_data, 1500), "dequeued %u", rv);
  ft_fifo_free (fs, f);

  f = fifo_alloc_no_chunks (fs, fifo_size);
  rv = svm_fifo_provision_chunks (f, &seg, 1, 2000);
  SFIFO_TEST (rv == 1 && seg.len == 2000, "provisioned %d len %u", rv, seg.len);
  clib_memcpy (seg.data, test_data, 2000);
  svm_fifo_enqueue_nocopy (f, 2000);
  rv = svm_fifo_dequeue (f, 2000, data_buf);
  SFIFO_TEST (rv == 2000 && !memcmp (data_buf, test_data, 2000), "dequeued %u", rv);

  /* Clone into a fifo without chunks */
  rv = svm_fifo_enqueue (f, 300, test_data);
  f2 = fifo_alloc_no_chunks (fs, fifo_size);
  svm_fifo_clone (f2, f);
  SFIFO_TEST (svm_fifo_max_dequeue (f2) == 300, "clone has %u", svm_fifo_max_dequeue (f2));
  SFIFO_TEST (svm_fifo_is_sane (f2), "clone should be sane");
  rv = svm_fifo_dequeue (f2, 300, data_buf);
  SFIFO_TEST (rv == 300 && !memcmp (data_buf, test_data, 300), "dequeued clone %u", rv);
  rv = svm_fifo_enqueue (f2, 5000, test_data);
  SFIFO_TEST (rv == 5000, "enqueued in clone %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f2), "clone should be sane");

  ft_fifo_free (fs, f);
  ft_fifo_free (fs, f2);
  SFIFO_TEST (fifo_segment_fl_chunk_bytes (fs) >= fl_bytes, "chunks returned");

  /* Clone of a chunk that doesn't start at 0 and is larger than a first chunk */
  f = fifo_alloc_no_chunks (fs, 8192);
  rv = svm_fifo_enqueue (f, 4096, test_data);
  svm_fifo_dequeue_drop (f, 4096);
  rv = svm_fifo_enqueue (f, 8192, test_data);
  SFIFO_TEST (rv == 8192, "enqueued %u", rv);
  svm_fifo_dequeue_drop (f, 1);
  SFIFO_TEST (svm_fifo_n_chunks (f) == 1, "one chunk %u", svm_fifo_n_chunks (f));
  SFIFO_TEST (f_start_cptr (f)->start_byte == 4096 && f_start_cptr (f)->length == 8192,
	      "chunk start %u len %u", f_start_cptr (f)->start_byte, f_start_cptr (f)->length);
  f2 = fifo_alloc_no_chunks (fs, 8192);
  rv = svm_fifo_clone (f2, f);
  SFIFO_TEST (rv == 0, "clone %d", rv);
  SFIFO_TEST (svm_fifo_is_sane (f2), "clone should be sane");
  rv = svm_fifo_dequeue (f2, 8191, data_buf);
  SFIFO_TEST (rv == 8191 && !memcmp (data_buf, test_data + 1, 8191), "dequeued clone %u", rv);
  ft_fifo_free (fs, f2);

  /* Clones that can't get all chunks stay empty at the source's head. Only a first chunk fits,
   * which a second clone reuses */
  {
    fifo_segment_main_t _fsmc = { 0 }, *fsmc = &_fsmc, _fsmn = { 0 }, *fsmn = &_fsmn;
    uword n_left = FS_FIRST_CHUNK_RSV + 1024;
    fifo_segment_t *fsc;

    fsc = fifo_segment_prepare_short (fsmc, "fifo-first-chunk-clone-short", n_left);
    f2 = fifo_alloc_no_chunks (fsc, 8192);
    rv = f2 ? svm_fifo_clone (f2, f) : 0;
    SFIFO_TEST (rv == SVM_FIFO_EGROW, "clone without growth chunk %d", rv);
    SFIFO_TEST (svm_fifo_is_empty (f2) && f2->shr->tail == 4097, "clone empty at %u",
		f2->shr->tail);
    SFIFO_TEST (svm_fifo_n_chunks (f2) == 1 && f_start_cptr (f2)->start_byte == 4097,
		"first chunk at the source's head");
    SFIFO_TEST (svm_fifo_is_sane (f2), "clone should be sane");
    rv = svm_fifo_enqueue (f2, 100, test_data);
    SFIFO_TEST (rv == 100, "enqueued in clone %d", rv);
    rv = svm_fifo_dequeue (f2, 100, data_buf);
    SFIFO_TEST (rv == 100 && !memcmp (data_buf, test_data, 100), "dequeued clone %d", rv);
    ft_fifo_free (fsc, f2);

    f2 = fifo_alloc_no_chunks (fsc, 8192);
    SFIFO_TEST (f2 && svm_fifo_n_chunks (f2) == 1, "second clone got the cached chunk");
    rv = f2 ? svm_fifo_clone (f2, f) : 0;
    SFIFO_TEST (rv == SVM_FIFO_EGROW, "second clone without growth chunk %d", rv);
    SFIFO_TEST (svm_fifo_is_empty (f2) && f_start_cptr (f2)->start_byte == 4097,
		"second clone empty at the source's head");
    SFIFO_TEST (svm_fifo_is_sane (f2), "second clone should be sane");
    ft_fifo_free (fsc, f2);
    ft_fifo_segment_free (fsmc, fsc);

    /* No free bytes left even for the first chunk */
    fsc = fifo_segment_prepare_short (fsmn, "fifo-first-chunk-clone-none", n_left);
    f2 = fifo_alloc_no_chunks (fsc, 8192);
    fifo_segment_alloc (fsc, 2048);
    rv = f2 ? svm_fifo_clone (f2, f) : 0;
    SFIFO_TEST (rv == SVM_FIFO_EGROW, "clone without chunks %d", rv);
    SFIFO_TEST (svm_fifo_n_chunks (f2) == 0 && svm_fifo_is_empty (f2) && f2->shr->tail == 4097,
		"clone without chunks empty at %u", f2->shr->tail);
    SFIFO_TEST (svm_fifo_is_sane (f2), "clone should be sane");
    rv = svm_fifo_enqueue (f2, 1, test_data);
    SFIFO_TEST (rv == SVM_FIFO_EGROW, "enqueue in clone without chunks %d", rv);
    ft_fifo_free (fsc, f2);
    ft_fifo_segment_free (fsmn, fsc);
  }

  ft_fifo_free (fs, f);

  /* Empty producer ops on a fifo without chunks */
  f = fifo_alloc_no_chunks (fs, fifo_size);
  rv = svm_fifo_enqueue (f, 0, test_data);
  SFIFO_TEST (rv == 0, "empty enqueue %d", rv);
  seg.data = test_data;
  seg.len = 0;
  rv = svm_fifo_enqueue_segments (f, &seg, 1, 0 /* allow_partial */);
  SFIFO_TEST (rv == 0, "empty segments enqueue %d", rv);
  rv = svm_fifo_provision_chunks (f, &seg, 1, 0);
  SFIFO_TEST (rv == 0, "empty provision %d", rv);
  svm_fifo_enqueue_nocopy (f, 0);
  SFIFO_TEST (svm_fifo_n_chunks (f) == 0, "no chunks %u", svm_fifo_n_chunks (f));
  ft_fifo_free (fs, f);
  SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "reservation released at free");

  /* Producers that link chunks after the anchor */
  f = fifo_alloc_no_chunks (fs, fifo_size);
  c = fsh_alloc_chunk (fs->h, 0, 4096);
  c->start_byte = 0;
  c->enq_rb_index = c->deq_rb_index = RBTREE_TNIL_INDEX;
  f_start_cptr (f)->next = f_csptr (f, c);
  f->shr->end_chunk = f->shr->tail_chunk = f_csptr (f, c);
  clib_memcpy (c->data, test_data, 4096);
  clib_atomic_store_rel_n (&f->shr->tail, 4096);

  /* Clones copy the chunk after the anchor, marked so stale reused chunks can't pass */
  f2 = fifo_alloc_no_chunks (fs, fifo_size);
  clib_memset (c->data, 0x5a, 4096);
  rv = svm_fifo_clone (f2, f);
  SFIFO_TEST (rv == 0, "clone %d", rv);
  rv = svm_fifo_dequeue (f2, 4096, data_buf);
  SFIFO_TEST (rv == 4096 && data_buf[0] == 0x5a && data_buf[4095] == 0x5a, "dequeued clone %u", rv);
  ft_fifo_free (fs, f2);
  clib_memcpy (c->data, test_data, 4096);
  rv = svm_fifo_dequeue (f, 4096, data_buf);
  SFIFO_TEST (rv == 4096 && !memcmp (data_buf, test_data, 4096), "dequeued %u", rv);
  SFIFO_TEST (f_start_cptr (f) == c, "anchor unlinked");
  SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "reservation released at unlink");
  ft_fifo_free (fs, f);
  SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "reservation released once");

  /* Peek lookups skip a linked anchor */
  f = fifo_alloc_no_chunks (fs, fifo_size);
  svm_fifo_init_ooo_lookup (f, 1 /* deq */);
  c = fsh_alloc_chunk (fs->h, 0, 4096);
  c2 = fsh_alloc_chunk (fs->h, 0, 4096);
  c->start_byte = 0;
  c2->start_byte = 4096;
  c->enq_rb_index = c->deq_rb_index = RBTREE_TNIL_INDEX;
  c2->enq_rb_index = c2->deq_rb_index = RBTREE_TNIL_INDEX;
  c->next = f_csptr (f, c2);
  f_start_cptr (f)->next = f_csptr (f, c);
  f->shr->end_chunk = f->shr->tail_chunk = f_csptr (f, c2);
  clib_memcpy (c->data, test_data, 4096);
  clib_memcpy (c2->data, test_data + 4096, 4096);
  clib_atomic_store_rel_n (&f->shr->tail, 6000);

  rv = svm_fifo_peek (f, 5000, 100, data_buf);
  SFIFO_TEST (rv == 100 && !memcmp (data_buf, test_data + 5000, 100), "peeked %d", rv);
  rv = svm_fifo_peek (f, 0, 100, data_buf);
  SFIFO_TEST (rv == 100 && !memcmp (data_buf, test_data, 100), "peeked at head %d", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  rv = svm_fifo_dequeue_drop (f, 5000);
  SFIFO_TEST (rv == 5000 && f_start_cptr (f) == c2, "dropped %d, anchor unlinked", rv);
  SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "reservation released at unlink");
  rv = svm_fifo_peek (f, 0, 1000, data_buf);
  SFIFO_TEST (rv == 1000 && !memcmp (data_buf, test_data + 5000, 1000), "peeked %d", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  ft_fifo_free (fs, f);

  ft_fifo_segment_free (fsm, fs);

  /* Segments admit only fifos whose first chunks and headers fit, at every header batch position */
  for (u32 seg_size = 1 << 20; seg_size < (1 << 20) + 33 * 4120; seg_size += 4120)
    {
      fifo_segment_main_t _fsm2 = { 0 }, *fsm2 = &_fsm2;
      svm_fifo_t **fifos = 0;
      u32 n_failed = 0, n_fifos, i;

      fs = fifo_segment_prepare (fsm2, "fifo-first-chunk-full", seg_size);
      while ((f = fifo_alloc_no_chunks (fs, 4096)))
	vec_add1 (fifos, f);

      /* A first write's carve doesn't cache reserved bytes for later admissions to take */
      n_failed += svm_fifo_enqueue (fifos[0], 1, test_data) != 1;
      while ((f = fifo_alloc_no_chunks (fs, 4096)))
	vec_add1 (fifos, f);
      n_fifos = vec_len (fifos);
      vec_foreach_index (i, fifos)
	if (i)
	  n_failed += svm_fifo_enqueue (fifos[i], 1, test_data) != 1;
      vec_foreach_index (i, fifos)
	ft_fifo_free (fs, fifos[i]);
      vec_free (fifos);
      ft_fifo_segment_free (fsm2, fs);
      SFIFO_TEST (n_fifos > 100, "admitted %u", n_fifos);
      SFIFO_TEST (n_failed == 0, "segment %u first writes failed %u of %u", seg_size, n_failed,
		  n_fifos);
    }

  /* Short of free bytes, fifos need a fitting cached first chunk: 4kB yes, 64kB no */
  {
    fifo_segment_main_t _fsm3 = { 0 }, *fsm3 = &_fsm3;
    svm_fifo_t *f3;
    uword n_free;

    fs = fifo_segment_prepare (fsm3, "fifo-first-chunk-cached", 2 << 20);
    fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
    fifo_segment_prealloc_fifo_chunks (fs, 0, 64 << 10, 1);
    fifo_segment_prealloc_fifo_chunks (fs, 0, 4096, 1);
    n_free = fifo_segment_free_bytes (fs);
    fifo_segment_alloc (fs, (n_free - 1024) & ~(uword) 7);
    rsv = fs->h->n_first_rsv_bytes;
    f = fifo_alloc_no_chunks (fs, 4096);
    f3 = fifo_alloc_no_chunks (fs, 4096);
    rv = f ? svm_fifo_enqueue (f, 1, test_data) : 0;
    SFIFO_TEST (f != 0 && svm_fifo_n_chunks (f) == 1, "fifo admitted with cached chunk");
    SFIFO_TEST (rv == 1, "first write %d", rv);
    SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "no reservation for fifo with chunk");
    SFIFO_TEST (f3 == 0, "fifo without usable cached chunk not admitted");
    if (f)
      ft_fifo_free (fs, f);
    if (f3)
      ft_fifo_free (fs, f3);
    ft_fifo_segment_free (fsm3, fs);
  }

  /* Without free headers, a header batch that only fits unreserved bytes, so cached first chunks */
  {
    fifo_segment_main_t _fsm11 = { 0 }, *fsm11 = &_fsm11;
    svm_fifo_t *f3;
    uword n_free;

    fs = fifo_segment_prepare (fsm11, "fifo-first-chunk-cached-hdrs", 2 << 20);
    fifo_segment_prealloc_fifo_chunks (fs, 0, 4096, 2);
    n_free = fifo_segment_free_bytes (fs);
    fifo_segment_alloc (fs, (n_free - FS_HDR_BYTES (FIFO_SEGMENT_ALLOC_BATCH_SIZE) - 2048) &
			      ~(uword) 7);
    rsv = fs->h->n_first_rsv_bytes;
    f = fifo_alloc_no_chunks (fs, 4096);
    f3 = fifo_alloc_no_chunks (fs, 4096);
    rv = (f && f3) ? svm_fifo_enqueue (f, 1, test_data) + svm_fifo_enqueue (f3, 1, test_data) : 0;
    SFIFO_TEST (f && f3 && svm_fifo_n_chunks (f) == 1 && svm_fifo_n_chunks (f3) == 1 &&
		  fs->h->n_first_rsv_bytes == rsv,
		"fifos without free headers admitted with cached chunks");
    SFIFO_TEST (rv == 2, "first writes %d", rv);
    if (f)
      ft_fifo_free (fs, f);
    if (f3)
      ft_fifo_free (fs, f3);
    ft_fifo_segment_free (fsm11, fs);
  }

  /* Cached chunks of the first chunk's size fit, here 64kB full first chunks */
  {
    fifo_segment_main_t _fsm4 = { 0 }, *fsm4 = &_fsm4;
    svm_fifo_t *f4;
    uword n_free;

    fs = fifo_segment_prepare (fsm4, "fifo-first-chunk-cached-pct", 2 << 20);
    fs->h->pct_first_alloc = 100;
    fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
    fifo_segment_prealloc_fifo_chunks (fs, 0, 64 << 10, 2);
    n_free = fifo_segment_free_bytes (fs);
    fifo_segment_alloc (fs, (n_free - 1024) & ~(uword) 7);
    f = fifo_alloc_no_chunks (fs, 64 << 10);
    f4 = fifo_alloc_no_chunks (fs, 64 << 10);
    rv = (f && f4) ? svm_fifo_enqueue (f, 1, test_data) + svm_fifo_enqueue (f4, 1, test_data) : 0;
    if (f)
      ft_fifo_free (fs, f);
    if (f4)
      ft_fifo_free (fs, f4);
    ft_fifo_segment_free (fsm4, fs);
    SFIFO_TEST (rv == 2, "fifos admitted with cached chunks of their size, first writes %d", rv);
  }

  /* Full first chunks of large fifos need free bytes, even if pct times size overflows 32 bits */
  {
    fifo_segment_main_t _fsm5 = { 0 }, *fsm5 = &_fsm5;
    uword n_free;

    fs = fifo_segment_prepare (fsm5, "fifo-first-chunk-large-pct", 256 << 20);
    fs->h->pct_first_alloc = 100;
    fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
    n_free = fifo_segment_free_bytes (fs);
    fifo_segment_alloc (fs, (n_free - (33 << 20)) & ~(uword) 7);
    f = fifo_alloc_no_chunks (fs, 64 << 20);
    rv = f ? svm_fifo_enqueue (f, 1, test_data) : 0;
    if (f)
      ft_fifo_free (fs, f);
    ft_fifo_segment_free (fsm5, fs);
    SFIFO_TEST (!f || rv == 1, "64MB fifo admitted %u, first write %d", f != 0, rv);
  }

  /* Spares carved with a first chunk stay in the slice's cache, so never from reserved bytes */
  {
    fifo_segment_main_t _fsm6 = { 0 }, *fsm6 = &_fsm6;
    svm_fifo_t *f6;
    uword n_free;

    fs = fifo_segment_prepare_w_slices (fsm6, "fifo-first-chunk-slices", 2 << 20, 2);
    fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
    fifo_segment_prealloc_fifo_hdrs (fs, 1, 32);
    n_free = fifo_segment_free_bytes (fs);
    fifo_segment_alloc (fs, (n_free - FIFO_SEGMENT_ALLOC_BATCH_SIZE * FS_FIRST_CHUNK_RSV - 16) &
			      ~(uword) 7);
    f = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
    f6 = fifo_segment_alloc_fifo_w_slice (fs, 1, 4096, FIFO_SEGMENT_RX_FIFO);
    rv = (f && f6) ? svm_fifo_enqueue (f, 1, test_data) + svm_fifo_enqueue (f6, 1, test_data) : 0;
    if (f)
      ft_fifo_free (fs, f);
    if (f6)
      ft_fifo_free (fs, f6);
    ft_fifo_segment_free (fsm6, fs);
    SFIFO_TEST (rv == 2, "first writes on both slices %d", rv);
  }

  /* Same, with concurrent first writes on two slices, which must leave a third's reservations */
  for (u32 trial = 0; trial < 200; trial++)
    {
      fifo_segment_main_t _fsm8 = { 0 }, *fsm8 = &_fsm8;
      sfifo_first_write_args_t args[2] = {};
      u32 i, n_waiting = 0, n_failed = 0, n_started = 0;
      volatile u32 ready = 0, go = 0;
      int create_rv = 0;
      svm_fifo_t **fifos = 0;
      pthread_t threads[2];
      pthread_attr_t attr;
      cpu_set_t cpus;
      uword n_free;

      fs = fifo_segment_prepare_w_slices (fsm8, "fifo-first-chunk-race", 2 << 20, 3);
      for (i = 0; i < 3; i++)
	fifo_segment_prealloc_fifo_hdrs (fs, i, 32);
      n_free = fifo_segment_free_bytes (fs);
      fifo_segment_alloc (
	fs, (n_free - 2 * FIFO_SEGMENT_ALLOC_BATCH_SIZE * FS_FIRST_CHUNK_RSV - 16) & ~(uword) 7);
      for (i = 0; i < 2; i++)
	{
	  args[i].f = fifo_segment_alloc_fifo_w_slice (fs, i, 4096, FIFO_SEGMENT_RX_FIFO);
	  args[i].ready = &ready;
	  args[i].go = &go;
	}
      while (vec_len (fifos) < 30 &&
	     (f = fifo_segment_alloc_fifo_w_slice (fs, 2, 4096, FIFO_SEGMENT_RX_FIFO)))
	vec_add1 (fifos, f);
      n_waiting = vec_len (fifos);

      /* Writers run on any cpu, not only on main's, so they can overlap */
      if (args[0].f && args[1].f)
	{
	  long n_cpus = sysconf (_SC_NPROCESSORS_ONLN);

	  CPU_ZERO (&cpus);
	  for (i = 0; i < n_cpus && i < CPU_SETSIZE; i++)
	    CPU_SET (i, &cpus);
	  pthread_attr_init (&attr);
	  if (CPU_COUNT (&cpus))
	    pthread_attr_setaffinity_np (&attr, sizeof (cpus), &cpus);
	  for (n_started = 0; n_started < 2; n_started++)
	    if ((create_rv = pthread_create (&threads[n_started], &attr, sfifo_first_write_thread,
					     &args[n_started])))
	      break;
	  pthread_attr_destroy (&attr);

	  /* Writers that started are released and joined even if others didn't */
	  while (n_started == 2 && clib_atomic_load_acq_n (&ready) < 2)
	    CLIB_PAUSE ();
	  clib_atomic_store_rel_n (&go, 1);
	  for (i = 0; i < n_started; i++)
	    pthread_join (threads[i], 0);
	}
      n_failed = (args[0].rv != 1) + (args[1].rv != 1);
      vec_foreach_index (i, fifos)
	n_failed += svm_fifo_enqueue (fifos[i], 1, test_data) != 1;

      for (i = 0; i < 2; i++)
	if (args[i].f)
	  ft_fifo_free (fs, args[i].f);
      vec_foreach_index (i, fifos)
	ft_fifo_free (fs, fifos[i]);
      vec_free (fifos);
      ft_fifo_segment_free (fsm8, fs);
      if (create_rv)
	SFIFO_TEST (0, "trial %u: writer thread not created: %d", trial, create_rv);
      if (n_waiting != 30 || n_failed)
	SFIFO_TEST (0, "trial %u: %u fifos admitted on the third slice, %u first writes failed",
		    trial, n_waiting, n_failed);
    }
  SFIFO_TEST (1, "concurrent first writes on two slices leave first chunks for the third");

  /* Cached plus new chunks carve exactly the missing ones, or none. 12kB with 4kB cached, with free
   * bytes for the 2 missing chunks and a reservation, then for only 2 chunks */
  for (u32 i = 0; i < 2; i++)
    {
      fifo_segment_main_t _fsm9 = { 0 }, *fsm9 = &_fsm9;
      uword n_free, n_left;

      n_left = i ? 2 * FS_FIRST_CHUNK_RSV - 24 : 3 * FS_FIRST_CHUNK_RSV + 16;
      fs = fifo_segment_prepare_w_slices (fsm9, "fifo-first-chunk-spare", 2 << 20, 2);
      fifo_segment_prealloc_fifo_hdrs (fs, 1, 32);
      fifo_segment_prealloc_fifo_chunks (fs, 0, 4096, 1);
      n_free = fifo_segment_free_bytes (fs);
      fifo_segment_alloc (fs, (n_free - n_left) & ~(uword) 7);
      f = fifo_segment_alloc_fifo_w_slice (fs, 1, 4096, FIFO_SEGMENT_RX_FIFO);
      c = f ? fsh_alloc_chunk (fs->h, 0, 12 << 10) : 0;
      rv = f ? svm_fifo_enqueue (f, 1, test_data) : 0;
      if (c)
	fsh_collect_chunks (fs->h, 0, c);
      if (f)
	ft_fifo_free (fs, f);
      ft_fifo_segment_free (fsm9, fs);
      SFIFO_TEST (f && (i ? !c : c != 0) && rv == 1,
		  "12kB of chunks on one slice %s, first write on the other %d",
		  c ? "allocated" : "not allocated", rv);
    }

  /* Fifos moved to slices without free headers get replacements only from unreserved bytes */
  {
    fifo_segment_main_t _fsm10 = { 0 }, *fsm10 = &_fsm10;
    svm_fifo_t *f3, *of;
    uword n_free;

    fs = fifo_segment_prepare_w_slices (fsm10, "fifo-first-chunk-attach", 2 << 20, 2);
    fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
    n_free = fifo_segment_free_bytes (fs);
    fifo_segment_alloc (fs, (n_free - 2 * FS_FIRST_CHUNK_RSV - 16) & ~(uword) 7);
    of = f = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
    f3 = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
    if (f && f3)
      {
	fifo_segment_attach_fifo (fs, &f, 1);
	fifo_segment_detach_fifo (fs, &of);
      }
    rv = (f && f3) ? svm_fifo_enqueue (f, 1, test_data) + svm_fifo_enqueue (f3, 1, test_data) : 0;
    if (f)
      ft_fifo_free (fs, f);
    if (f3)
      ft_fifo_free (fs, f3);
    ft_fifo_segment_free (fsm10, fs);
    SFIFO_TEST (rv == 2, "first writes after a fifo moved to a slice without headers %d", rv);

    /* No free bytes for a header, fifos move without a replacement */
    fs = fifo_segment_prepare_w_slices (fsm10, "fifo-first-chunk-attach-full", 2 << 20, 2);
    fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
    of = f = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
    n_free = fifo_segment_free_bytes (fs);
    fifo_segment_alloc (fs, (n_free - 128) & ~(uword) 7);
    rv = 0;
    if (f)
      {
	fifo_segment_attach_fifo (fs, &f, 1);
	rv = f != of && !svm_fifo_hdr_at_attach (of);
	fifo_segment_detach_fifo (fs, &of);
	ft_fifo_free (fs, f);
      }
    ft_fifo_segment_free (fsm10, fs);
    SFIFO_TEST (rv == 1, "fifo moved to a slice without free bytes for a header");

    /* Replacement chunks only come from the cache or unreserved bytes, which a lazy fifo took */
    fs = fifo_segment_prepare_w_slices (fsm10, "fifo-first-chunk-attach-chunks", 2 << 20, 2);
    fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
    fifo_segment_prealloc_fifo_hdrs (fs, 1, 32);
    of = f = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
    rv = f ? svm_fifo_enqueue (f, 4096, test_data) : 0;
    n_free = fifo_segment_free_bytes (fs);
    fifo_segment_alloc (fs, (n_free - FS_FIRST_CHUNK_RSV - 16) & ~(uword) 7);
    f3 = fifo_segment_alloc_fifo_w_slice (fs, 1, 4096, FIFO_SEGMENT_RX_FIFO);
    if (f && f3 && rv == 4096)
      {
	fifo_segment_attach_fifo (fs, &f, 1);
	rv = !svm_fifo_chunks_at_attach (of);
	fifo_segment_detach_fifo (fs, &of);
	rv += svm_fifo_enqueue (f3, 1, test_data) == 1;
	rv += svm_fifo_dequeue_drop (f, 4096) == 4096;
      }
    if (f)
      ft_fifo_free (fs, f);
    if (f3)
      ft_fifo_free (fs, f3);
    ft_fifo_segment_free (fsm10, fs);
    SFIFO_TEST (rv == 3, "fifo with chunks moved to a slice whose free bytes are reserved %d", rv);
  }

  /* Memory usage counts reserved first chunks */
  {
    fifo_segment_main_t _fsm7 = { 0 }, *fsm7 = &_fsm7;
    svm_fifo_t **fifos = 0;
    u8 usage;
    u32 i;

    fs = fifo_segment_prepare (fsm7, "fifo-first-chunk-usage", 1 << 20);
    for (i = 0; i < 100; i++)
      vec_add1 (fifos, fifo_alloc_no_chunks (fs, 4096));
    usage = fifo_segment_get_mem_usage (fs);
    vec_foreach_index (i, fifos)
      ft_fifo_free (fs, fifos[i]);
    vec_free (fifos);
    ft_fifo_segment_free (fsm7, fs);
    SFIFO_TEST (usage >= 35, "usage with reserved first chunks %u%%", usage);
  }

  vec_free (test_data);
  vec_free (data_buf);
  return 0;
}

/* Fifos grow by chunks that follow their size */
static int
sfifo_test_fifo_min_alloc (vlib_main_t *vm, unformat_input_t *input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u8 *test_data = 0, *data_buf = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  int rv;

  fs = fifo_segment_prepare (fsm, "fifo-min-alloc", 0);
  f = fifo_prepare (fs, 4096);
  validate_test_and_buf_vecs (&test_data, &data_buf, 256 << 10);

  SFIFO_TEST (f->shr->min_alloc == 4096, "min alloc %u", f->shr->min_alloc);
  svm_fifo_set_size (f, 1 << 20);
  SFIFO_TEST (f->shr->min_alloc == 64 << 10, "min alloc at 1MB %u", f->shr->min_alloc);
  svm_fifo_set_size (f, 16 << 10);
  SFIFO_TEST (f->shr->min_alloc == 4096, "min alloc at 16kB %u", f->shr->min_alloc);
  svm_fifo_set_size (f, 256 << 10);
  SFIFO_TEST (f->shr->min_alloc == 32 << 10, "min alloc at 256kB %u", f->shr->min_alloc);

  /* Fill the 4kB first chunk, then the fifo grows by the new min alloc */
  rv = svm_fifo_enqueue (f, 4096 + 100, test_data);
  SFIFO_TEST (rv == 4096 + 100, "enqueued %d", rv);
  SFIFO_TEST (f_end_cptr (f)->length == 32 << 10, "new chunk len %u", f_end_cptr (f)->length);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  rv = svm_fifo_dequeue (f, 4096 + 100, data_buf);
  SFIFO_TEST (rv == 4096 + 100 && !memcmp (data_buf, test_data, rv), "dequeued %d", rv);

  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  vec_free (test_data);
  vec_free (data_buf);
  return 0;
}

static fifo_segment_main_t segment_main;

/*
 * Enqueue segments with offset
 */
static int
sfifo_test_fifo_ooo_segs (vlib_main_t *vm, unformat_input_t *input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u32 fifo_size = 16 << 10, index;
  u8 *test_data = 0, *data_buf = 0;
  svm_fifo_seg_t segs[4];
  svm_fifo_enq_args_t args = {};
  int verbose = 0, rv;
  fifo_segment_t *fs;
  svm_fifo_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
	  return -1;
	}
    }

  fs = fifo_segment_prepare (fsm, "fifo-ooo-segs", 0);
  f = fifo_prepare (fs, 4096);
  svm_fifo_init_ooo_lookup (f, 0 /* enq ooo */);
  svm_fifo_set_size (f, fifo_size);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);

  /* Back to back segments, including an empty one, are added as one
   * out-of-order segment, also across the chunks the enqueue allocates */
  segs[0] = (svm_fifo_seg_t) { test_data + 1000, 3000 };
  segs[1] = (svm_fifo_seg_t) { test_data + 4000, 0 };
  segs[2] = (svm_fifo_seg_t) { test_data + 4000, 2500 };
  segs[3] = (svm_fifo_seg_t) { test_data + 6500, 3000 };
  args.offset = 1000;
  args.allow_partial = 0;
  rv = svm_fifo_enqueue_segments2 (f, segs, 4, &args);
  SFIFO_TEST (rv == 8500, "enqueued %d expected %u", rv, 8500);
  SFIFO_TEST (svm_fifo_n_ooo_segments (f) == 1 && args.seg_offset == 1000 && args.seg_len == 8500 &&
		!args.dup_len,
	      "segments added as one out-of-order segment");
  SFIFO_TEST (svm_fifo_n_chunks (f) > 1, "segments span %u chunks", svm_fifo_n_chunks (f));
  SFIFO_TEST (svm_fifo_max_dequeue (f) == 0, "no data in order");
  if (verbose)
    vlib_cli_output (vm, "fifo after segments at 1000: %U", format_svm_fifo, f, 1);

  /* Segments that only repeat queued data change no segment */
  segs[0] = (svm_fifo_seg_t) { test_data + 2000, 500 };
  segs[1] = (svm_fifo_seg_t) { test_data + 2500, 3000 };
  args.offset = 2000;
  args.allow_partial = 0;
  rv = svm_fifo_enqueue_segments2 (f, segs, 2, &args);
  SFIFO_TEST (rv == 3500 && svm_fifo_n_ooo_segments (f) == 1 && args.seg_offset == 1000 &&
		args.seg_len == 8500 && args.dup_offset == 2000 && args.dup_len == 3500,
	      "repeated data changes no segment, all of it is duplicate");

  /* Segments that do not fit are not enqueued, unless partial enqueues are
   * allowed, in which case the prefix that fits is */
  segs[0] = (svm_fifo_seg_t) { test_data + 9000, 4000 };
  segs[1] = (svm_fifo_seg_t) { test_data + 13000, 4000 };
  args.offset = 9000;
  args.allow_partial = 0;
  rv = svm_fifo_enqueue_segments2 (f, segs, 2, &args);
  SFIFO_TEST (rv == SVM_FIFO_EFULL && svm_fifo_n_ooo_segments (f) == 1,
	      "segments that do not fit are not enqueued");
  args.offset = 9000;
  args.allow_partial = 1;
  rv = svm_fifo_enqueue_segments2 (f, segs, 2, &args);
  SFIFO_TEST (rv == fifo_size - 9000 && args.seg_offset == 1000 &&
		args.seg_len == fifo_size - 1000 && args.dup_offset == 9000 && args.dup_len == 500,
	      "partial enqueue fills the fifo, repeats the end of the segment");
  args.offset = fifo_size;
  args.allow_partial = 1;
  rv = svm_fifo_enqueue_segments2 (f, segs, 1, &args);
  SFIFO_TEST (rv == SVM_FIFO_EFULL, "no partial enqueue past the fifo end");

  /* Filling the hole in order collects all of the data */
  rv = svm_fifo_enqueue (f, 1000, test_data);
  SFIFO_TEST (rv == fifo_size, "enqueued %d expected %u", rv, fifo_size);
  rv = svm_fifo_dequeue (f, fifo_size, data_buf);
  SFIFO_TEST (rv == fifo_size && !compare_data (data_buf, test_data, 0, fifo_size, &index),
	      "data preserved");

  vec_free (test_data);
  vec_free (data_buf);
  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  return 0;
}

static ooo_segment_t *
ooo_list_last (svm_fifo_t *f)
{
  return pool_elt_at_index (f->ooo_segments, svm_fifo_first_ooo_segment (f)->prev);
}

/*
 * Out-of-order list keeps track of its last segment
 */
static int
sfifo_test_fifo_ooo_list (vlib_main_t *vm, unformat_input_t *input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u32 fifo_size = 16 << 10, index;
  u8 *test_data = 0, *data_buf = 0;
  ooo_segment_t *last;
  svm_fifo_enq_args_t args = {};
  int verbose = 0, rv;
  fifo_segment_t *fs;
  svm_fifo_t *f;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
	  return -1;
	}
    }

  fs = fifo_segment_prepare (fsm, "fifo-ooo-list", 0);
  f = fifo_prepare (fs, fifo_size);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);

  /* Only segment is also the last */
  svm_fifo_enqueue_with_offset (f, 1000, 100, test_data + 1000);
  last = ooo_list_last (f);
  SFIFO_TEST (svm_fifo_is_sane (f) && last == svm_fifo_first_ooo_segment (f),
	      "only segment is the last");

  /* New head takes over the last */
  svm_fifo_enqueue_with_offset (f, 500, 100, test_data + 500);
  last = ooo_list_last (f);
  SFIFO_TEST (svm_fifo_is_sane (f) && svm_fifo_n_ooo_segments (f) == 2 &&
		ooo_segment_offset_prod (f, last) == 1000,
	      "last after new head at %u", ooo_segment_offset_prod (f, last));

  /* Segments after the last become the last */
  svm_fifo_enqueue_with_offset (f, 1200, 100, test_data + 1200);
  svm_fifo_enqueue_with_offset (f, 1400, 100, test_data + 1400);
  svm_fifo_enqueue_with_offset (f, 1600, 100, test_data + 1600);
  last = ooo_list_last (f);
  SFIFO_TEST (svm_fifo_is_sane (f) && svm_fifo_n_ooo_segments (f) == 5 &&
		ooo_segment_offset_prod (f, last) == 1600,
	      "last after appends at %u", ooo_segment_offset_prod (f, last));

  /* New head of several segments takes over the last */
  svm_fifo_enqueue_with_offset (f, 200, 100, test_data + 200);
  last = ooo_list_last (f);
  SFIFO_TEST (svm_fifo_is_sane (f) && svm_fifo_n_ooo_segments (f) == 6 &&
		ooo_segment_offset_prod (f, svm_fifo_first_ooo_segment (f)) == 200 &&
		ooo_segment_offset_prod (f, last) == 1600,
	      "last after new head at %u", ooo_segment_offset_prod (f, last));

  /* Data that extends the last segment merges with it */
  args.offset = 1700;
  svm_fifo_enqueue2 (f, 100, test_data + 1700, &args);
  last = ooo_list_last (f);
  SFIFO_TEST (svm_fifo_is_sane (f) && svm_fifo_n_ooo_segments (f) == 6 &&
		ooo_segment_offset_prod (f, last) == args.seg_offset &&
		ooo_segment_length (f, last) == 200 && args.seg_len == 200,
	      "last extended to %u", ooo_segment_length (f, last));

  /* Segment in the middle does not change the last */
  svm_fifo_enqueue_with_offset (f, 1320, 30, test_data + 1320);
  last = ooo_list_last (f);
  SFIFO_TEST (svm_fifo_is_sane (f) && svm_fifo_n_ooo_segments (f) == 7 &&
		ooo_segment_offset_prod (f, last) == 1600,
	      "last after middle insert at %u", ooo_segment_offset_prod (f, last));

  /* Data that covers the last segment removes it, the segment that merged it
   * is the new last */
  svm_fifo_enqueue_with_offset (f, 1390, 510, test_data + 1390);
  last = ooo_list_last (f);
  SFIFO_TEST (svm_fifo_is_sane (f) && svm_fifo_n_ooo_segments (f) == 6 &&
		ooo_segment_offset_prod (f, last) == 1390 && ooo_segment_length (f, last) == 510,
	      "last after merge at %u len %u", ooo_segment_offset_prod (f, last),
	      ooo_segment_length (f, last));

  svm_fifo_enqueue_with_offset (f, 2000, 100, test_data + 2000);
  last = ooo_list_last (f);
  SFIFO_TEST (svm_fifo_is_sane (f) && svm_fifo_n_ooo_segments (f) == 7 &&
		ooo_segment_offset_prod (f, last) == 2000,
	      "last after append at %u", ooo_segment_offset_prod (f, last));
  if (verbose)
    vlib_cli_output (vm, "fifo before in order data: %U", format_svm_fifo, f, 1);

  /* Collecting the first segments passes the last to the new head */
  rv = svm_fifo_enqueue (f, 500, test_data);
  last = ooo_list_last (f);
  SFIFO_TEST (rv == 600 && svm_fifo_is_sane (f) && svm_fifo_n_ooo_segments (f) == 5 &&
		ooo_segment_offset_prod (f, last) == 2000 - 600,
	      "last after collect at %u", ooo_segment_offset_prod (f, last));

  /* Filling all holes collects all segments */
  rv = svm_fifo_enqueue (f, 1500, test_data + 600);
  SFIFO_TEST (rv == 1500 && svm_fifo_is_sane (f) && !svm_fifo_has_ooo_data (f) &&
		svm_fifo_n_ooo_segments (f) == 0,
	      "enqueued %d expected %u", rv, 1500);
  rv = svm_fifo_dequeue (f, 2100, data_buf);
  SFIFO_TEST (rv == 2100 && !compare_data (data_buf, test_data, 0, 2100, &index), "data preserved");

  vec_free (test_data);
  vec_free (data_buf);
  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  return 0;
}

/*
 * Out-of-order enqueues report the segment that holds the data and the first
 * part of it the fifo had
 */
static int
sfifo_test_fifo_ooo_info (vlib_main_t *vm, unformat_input_t *input)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  u32 fifo_size = 16 << 10, index, i;
  u8 *test_data = 0, *data_buf = 0;
  svm_fifo_enq_args_t args = {};
  fifo_segment_t *fs;
  ooo_segment_t *seg;
  svm_fifo_t *f;
  int rv;
  const struct
  {
    const char *name;
    u32 offset, len, seg_offset, seg_len, dup_offset, dup_len;
  } cases[] = {
    { "first segment", 1000, 100, 1000, 100, 0, 0 },
    { "segment after the last", 1400, 100, 1400, 100, 0, 0 },
    { "segment in the middle", 1200, 100, 1200, 100, 0, 0 },
    { "touching a segment end", 1100, 50, 1000, 150, 0, 0 },
    { "touching a segment start", 1350, 50, 1350, 150, 0, 0 },
    { "inside a segment", 1020, 50, 1000, 150, 1020, 50 },
    { "overlapping a segment start", 1180, 40, 1180, 120, 1200, 20 },
    { "overlapping a segment end, covering others", 1100, 400, 1000, 500, 1100, 50 },
    { "segment after the last", 2000, 100, 2000, 100, 0, 0 },
    { "segment after the last", 2200, 100, 2200, 100, 0, 0 },
    { "covering segments", 1900, 500, 1900, 500, 2000, 100 },
    { "segment after the last", 2450, 250, 2450, 250, 0, 0 },
    { "touching a segment, overlapping the next", 2400, 100, 1900, 800, 2450, 50 },
    { "inside the last segment", 2500, 100, 1900, 800, 2500, 100 },
    { "overlapping the last segment end", 2650, 100, 1900, 850, 2650, 50 },
  };
  const struct
  {
    u32 offset, seg_offset;
  } lookups[] = {
    { 0, 0 },	 { 999, 0 },	 { 1000, 1000 }, { 1499, 1000 }, { 1500, 0 },
    { 1899, 0 }, { 1900, 1900 }, { 2749, 1900 }, { 2750, 0 },
  };

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  fs = fifo_segment_prepare (fsm, "fifo-ooo-info", 0);
  f = fifo_prepare (fs, fifo_size);
  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);

  for (i = 0; i < ARRAY_LEN (cases); i++)
    {
      args.offset = cases[i].offset;
      rv = svm_fifo_enqueue2 (f, cases[i].len, test_data + cases[i].offset, &args);
      SFIFO_TEST (rv == cases[i].len && svm_fifo_is_sane (f) &&
		    args.seg_offset == cases[i].seg_offset && args.seg_len == cases[i].seg_len &&
		    args.dup_len == cases[i].dup_len && args.dup_offset == cases[i].dup_offset,
		  "%s: segment at %u len %u, duplicate at %u len %u", cases[i].name,
		  args.seg_offset, args.seg_len, args.dup_offset, args.dup_len);
    }

  /* Segments are now [1000, 1500) and [1900, 2750) */
  seg = svm_fifo_first_ooo_segment (f);
  SFIFO_TEST (seg && ooo_segment_offset_prod (f, seg) == 1000 && seg->length == 500,
	      "first segment at 1000 len 500");
  seg = svm_fifo_next_ooo_segment (f, seg);
  SFIFO_TEST (seg && ooo_segment_offset_prod (f, seg) == 1900 && seg->length == 850,
	      "next segment at 1900 len 850");
  SFIFO_TEST (!svm_fifo_next_ooo_segment (f, seg), "no segment after the last");

  for (i = 0; i < ARRAY_LEN (lookups); i++)
    {
      seg = svm_fifo_find_ooo_segment (f, lookups[i].offset);
      SFIFO_TEST (lookups[i].seg_offset ?
		    seg && ooo_segment_offset_prod (f, seg) == lookups[i].seg_offset :
		    !seg,
		  "byte at %u in segment at %d", lookups[i].offset,
		  seg ? (int) ooo_segment_offset_prod (f, seg) : -1);
    }

  /* In-order data that only touches a segment collects it, repeating nothing */
  args = (svm_fifo_enq_args_t) {};
  rv = svm_fifo_enqueue2 (f, 1000, test_data, &args);
  SFIFO_TEST (rv == 1500 && !args.dup_len && !args.dup_offset,
	      "in-order data touching a segment enqueued %d expected %u, duplicate len %u", rv,
	      1500, args.dup_len);
  /* In-order data that overlaps a segment reports what it repeats */
  args = (svm_fifo_enq_args_t) {};
  rv = svm_fifo_enqueue2 (f, 1200, test_data + 1500, &args);
  SFIFO_TEST (rv == 1250 && args.dup_offset == 400 && args.dup_len == 800 &&
		!svm_fifo_has_ooo_data (f) && !svm_fifo_first_ooo_segment (f),
	      "in-order data enqueued %d expected %u, duplicate at %u len %u, no segments left", rv,
	      1250, args.dup_offset, args.dup_len);
  rv = svm_fifo_dequeue (f, 2750, data_buf);
  SFIFO_TEST (rv == 2750 && !compare_data (data_buf, test_data, 0, 2750, &index), "data preserved");

  vec_free (test_data);
  vec_free (data_buf);
  ft_fifo_free (fs, f);
  ft_fifo_segment_free (fsm, fs);
  return 0;
}

static int
sfifo_test_fifo_segment_hello_world (int verbose)
{
  fifo_segment_create_args_t _a, *a = &_a;
  fifo_segment_main_t *sm = &segment_main;
  u8 *test_data __clib_vec_auto_free = 0, *retrieved_data __clib_vec_auto_free = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  int rv;

  clib_memset (a, 0, sizeof (*a));
  a->segment_name = "fifo-test1";
  a->segment_size = 256 << 10;
  a->segment_type = SSVM_SEGMENT_PRIVATE;

  rv = fifo_segment_create (sm, a);
  SFIFO_TEST (!rv, "svm_fifo_segment_create returned %d", rv);

  fs = fifo_segment_get_segment (sm, a->new_segment_indices[0]);
  f = fifo_segment_alloc_fifo (fs, 4096, FIFO_SEGMENT_RX_FIFO);

  SFIFO_TEST (f != 0, "svm_fifo_segment_alloc_fifo");

  test_data = format (0, "Hello world%c", 0);
  vec_validate (retrieved_data, vec_len (test_data) - 1);

  while (svm_fifo_max_enqueue (f) >= vec_len (test_data))
    svm_fifo_enqueue (f, vec_len (test_data), test_data);

  while (svm_fifo_max_dequeue (f) >= vec_len (test_data))
    svm_fifo_dequeue (f, vec_len (retrieved_data), retrieved_data);

  while (svm_fifo_max_enqueue (f) >= vec_len (test_data))
    svm_fifo_enqueue (f, vec_len (test_data), test_data);

  while (svm_fifo_max_dequeue (f) >= vec_len (test_data))
    svm_fifo_dequeue (f, vec_len (retrieved_data), retrieved_data);

  SFIFO_TEST (!memcmp (retrieved_data, test_data, vec_len (test_data)),
	      "data should be identical");

  vec_free (a->new_segment_indices);
  fifo_segment_free_fifo (fs, f);
  fifo_segment_delete (sm, fs);
  return 0;
}

static int
sfifo_test_fifo_segment_fifo_grow (int verbose)
{
  int rv, fifo_size = 4096, n_chunks, n_batch;
  fifo_segment_main_t *sm = &segment_main;
  fifo_segment_create_args_t _a, *a = &_a;
  u8 *test_data = 0, *data_buf = 0;
  u32 n_free_chunk_bytes, new_size;
  fifo_segment_t *fs;
  svm_fifo_t *f, *tf;

  clib_memset (a, 0, sizeof (*a));
  a->segment_name = "fifo-test1";
  /* size chosen to be able to force multi chunk allocation lower */
  a->segment_size = 256 << 10;
  /* overhead that reduces the amount of space dedicated to fifos */
  a->segment_size += 1 << 14;
  a->segment_type = SSVM_SEGMENT_PRIVATE;

  /* fifo allocation allocates chunks in batch */
  n_batch = FIFO_SEGMENT_ALLOC_BATCH_SIZE;

  rv = fifo_segment_create (sm, a);

  SFIFO_TEST (!rv, "svm_fifo_segment_create returned %d", rv);

  /*
   * Alloc fifo
   */
  fs = fifo_segment_get_segment (sm, a->new_segment_indices[0]);
  fs->h->pct_first_alloc = 100;
  f = fifo_segment_alloc_fifo (fs, fifo_size, FIFO_SEGMENT_RX_FIFO);

  SFIFO_TEST (f != 0, "svm_fifo_segment_alloc_fifo");

  n_chunks = fifo_segment_num_free_chunks (fs, fifo_size);
  SFIFO_TEST (n_chunks == n_batch - 1, "free 2^10B chunks "
	      "should be %u is %u", n_batch - 1, n_chunks);
  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (rv == (n_batch - 1) * fifo_size, "free chunk bytes %u "
	      "expected %u", rv, (n_batch - 1) * fifo_size);

  /*
   * Grow fifo by preallocated fifo_size chunk
   */
  svm_fifo_set_size (f, 2 * fifo_size);
  validate_test_and_buf_vecs (&test_data, &data_buf, 2 * fifo_size);

  rv = svm_fifo_enqueue (f, vec_len (test_data), test_data);
  SFIFO_TEST (rv == vec_len (test_data), "enq should succeed %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  n_chunks = fifo_segment_num_free_chunks (fs, fifo_size);
  SFIFO_TEST (n_chunks == n_batch - 2, "free 2^10B chunks "
	      "should be %u is %u", n_batch - 2, n_chunks);
  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (rv == (n_batch - 2) * fifo_size, "free chunk bytes %u "
	      "expected %u", rv, (n_batch - 2) * fifo_size);

  /* Grow by a size not preallocated but first make sure there's space */
  rv = fifo_segment_free_bytes (fs);
  SFIFO_TEST (rv > 16 * fifo_size, "free bytes %u more than %u", rv,
	      16 * fifo_size);

  /* Force fifo growth */
  svm_fifo_set_size (f, svm_fifo_size (f) + 16 * fifo_size);
  validate_test_and_buf_vecs (&test_data, &data_buf, svm_fifo_size (f));
  rv = svm_fifo_enqueue (f, vec_len (test_data), test_data);

  SFIFO_TEST (svm_fifo_size (f) == 18 * fifo_size, "fifo size should be %u "
	      "is %u", 18 * fifo_size, svm_fifo_size (f));

  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (rv == (n_batch - 2) * fifo_size, "free chunk bytes %u "
	      "expected %u", rv, (n_batch - 2) * fifo_size);

  /*
   * Free and test free list size
   */
  fifo_segment_free_fifo (fs, f);

  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (rv == (16 + n_batch) * fifo_size, "free chunk bytes expected %u"
	      " is %u", (16 + n_batch) * fifo_size, rv);
  n_chunks = fifo_segment_num_free_chunks (fs, fifo_size);
  SFIFO_TEST (n_chunks == n_batch, "free 2^10B chunks "
	      "should be %u is %u", n_batch, n_chunks);
  n_chunks = fifo_segment_num_free_chunks (fs, 16 * fifo_size);
  SFIFO_TEST (n_chunks == 1, "free 2^14B chunks should be %u is %u", 1,
	      n_chunks);
  n_chunks = fifo_segment_num_free_chunks (fs, ~0);
  SFIFO_TEST (n_chunks == 1 + n_batch, "free chunks should be %u is %u",
	      1 + n_batch, n_chunks);

  /*
   * Realloc fifo
   */
  f = fifo_segment_alloc_fifo (fs, fifo_size, FIFO_SEGMENT_RX_FIFO);

  /* Force chunk allocation */
  svm_fifo_set_size (f, svm_fifo_size (f) + fifo_size);
  rv = svm_fifo_enqueue (f, svm_fifo_size (f), test_data);

  SFIFO_TEST (rv == svm_fifo_size (f), "enq should succeed %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  n_chunks = fifo_segment_num_free_chunks (fs, fifo_size);
  SFIFO_TEST (n_chunks == n_batch - 2, "free 2^10B chunks should be %u is %u",
	      n_batch - 2, n_chunks);

  /* Grow and alloc 16 * fifo_size chunk */
  svm_fifo_set_size (f, svm_fifo_size (f) + 16 * fifo_size);
  rv = svm_fifo_enqueue (f, svm_fifo_size (f), test_data);

  n_chunks = fifo_segment_num_free_chunks (fs, 16 * fifo_size);
  SFIFO_TEST (n_chunks == 0, "free 2^14B chunks should be %u is %u", 0,
	      n_chunks);
  n_chunks = fifo_segment_num_free_chunks (fs, ~0);
  SFIFO_TEST (n_chunks == n_batch - 2, "free chunks should be %u is %u",
	      n_batch - 2, n_chunks);

  /*
   * Free again
   */
  fifo_segment_free_fifo (fs, f);
  n_chunks = fifo_segment_num_free_chunks (fs, ~0);
  SFIFO_TEST (n_chunks == 1 + n_batch, "free chunks should be %u is %u",
	      1 + n_batch, n_chunks);

  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (rv == (16 + n_batch) * fifo_size, "free chunk bytes expected %u"
	      " is %u", (16 + n_batch) * fifo_size, rv);

  n_free_chunk_bytes = rv;

  /*
   * Allocate non power of 2 fifo/chunk and check that free chunk bytes
   * is correctly updated
   */

  f = fifo_segment_alloc_fifo (fs, 16 * fifo_size - 1, FIFO_SEGMENT_RX_FIFO);
  rv = fifo_segment_fl_chunk_bytes (fs);

  SFIFO_TEST (n_free_chunk_bytes - 16 * fifo_size == rv, "free chunk bytes "
	      "expected %u is %u", n_free_chunk_bytes - 16 * fifo_size, rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  fifo_segment_free_fifo (fs, f);
  rv = fifo_segment_fl_chunk_bytes (fs);

  SFIFO_TEST (n_free_chunk_bytes == rv, "free chunk bytes expected %u is %u",
	      n_free_chunk_bytes, rv);

  /*
   * Force multi chunk fifo allocation
   */

  /* Check that we can force multi chunk allocation. Note that fifo size
   * rounded up to power of 2, i.e., 17 becomes 32 */
  rv = fifo_segment_free_bytes (fs);
  SFIFO_TEST (rv < 32 * fifo_size, "free bytes %u less than %u", rv,
	      32 * fifo_size);

  f = fifo_segment_alloc_fifo (fs, 17 * fifo_size, FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  rv = fifo_segment_fl_chunk_bytes (fs);

  /* Make sure that the non-power of two chunk freed above is correctly
   * accounted for in the chunk free bytes reduction due to chunk allocation
   * for the fifo, i.e., it's rounded up by 1 */
  SFIFO_TEST (n_free_chunk_bytes - 17 * fifo_size == rv, "free chunk bytes "
	      "expected %u is %u", n_free_chunk_bytes - 17 * fifo_size, rv);

  fifo_segment_free_fifo (fs, f);

  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (n_free_chunk_bytes == rv, "free chunk bytes expected %u is %u",
	      n_free_chunk_bytes, rv);

  /*
   * Allocate fifo that has all chunks. Because we have a chunk size limit of
   * segment_size / 2, allocate 2 fifos.
   */
  tf = fifo_segment_alloc_fifo (fs, n_free_chunk_bytes / 2,
				FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (tf != 0, "allocation should work");
  SFIFO_TEST (svm_fifo_is_sane (tf), "fifo should be sane");

  f = fifo_segment_alloc_fifo (fs, n_free_chunk_bytes / 2,
			       FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (f != 0, "allocation should work");
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  fifo_segment_free_fifo (fs, tf);
  fifo_segment_free_fifo (fs, f);

  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (n_free_chunk_bytes == rv, "free chunk bytes expected %u is %u",
	      n_free_chunk_bytes, rv);

  /*
   * Try to allocate more than space available
   */

  f = fifo_segment_alloc_fifo (fs, n_free_chunk_bytes + fifo_size,
			       FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (f == 0, "allocation should fail");

  /*
   * Allocate fifo and try to grow beyond available space
   */
  f = fifo_segment_alloc_fifo (fs, fifo_segment_free_bytes (fs),
			       FIFO_SEGMENT_RX_FIFO);

  /* Try to force fifo growth */
  new_size = svm_fifo_size (f) + n_free_chunk_bytes + 1;
  svm_fifo_set_size (f, new_size);
  validate_test_and_buf_vecs (&test_data, &data_buf, new_size);
  rv = svm_fifo_enqueue (f, new_size, test_data);

  SFIFO_TEST (rv != new_size, "grow should fail size %u wrote %d",
	      new_size, rv);

  fifo_segment_free_fifo (fs, f);

  /*
   * Cleanup
   */
  fifo_segment_delete (sm, fs);
  vec_free (a->new_segment_indices);
  return 0;
}

static int
sfifo_test_fifo_segment_over_max_chunk (int __clib_unused verbose)
{
  u32 fifo_size = (1 << FS_MAX_LOG2_CHUNK_SZ) + (1 << 20), i;
  fifo_segment_main_t *sm = &segment_main;
  fifo_segment_create_args_t _a, *a = &_a;
  u8 *test_data = 0, *data_buf = 0;
  uword n_free_chunk_bytes, n_bytes;
  svm_fifo_chunk_t *c;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  int rv;

  clib_memset (a, 0, sizeof (*a));
  a->segment_name = "fifo-test-over-max-chunk";
  a->segment_size = 32 << 20;
  a->segment_type = SSVM_SEGMENT_PRIVATE;

  rv = fifo_segment_create (sm, a);
  SFIFO_TEST (!rv, "svm_fifo_segment_create returned %d", rv);

  fs = fifo_segment_get_segment (sm, a->new_segment_indices[0]);
  fs->h->pct_first_alloc = 100;

  f = fifo_segment_alloc_fifo (fs, fifo_size, FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (f != 0, "alloc fifo larger than max chunk");
  SFIFO_TEST (svm_fifo_size (f) == fifo_size, "fifo size should be %u is %u", fifo_size,
	      svm_fifo_size (f));
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  validate_test_and_buf_vecs (&test_data, &data_buf, fifo_size);

  rv = svm_fifo_enqueue (f, fifo_size, test_data);
  SFIFO_TEST (rv == fifo_size, "enq should succeed %u", rv);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  rv = svm_fifo_dequeue (f, fifo_size, data_buf);
  SFIFO_TEST (rv == fifo_size, "deq should succeed %u", rv);
  rv = compare_data (data_buf, test_data, 0, fifo_size, &i);
  if (rv)
    SFIFO_TEST (0, "[%u] dequeued %u expected %u", i, data_buf[i], test_data[i]);
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  fifo_segment_free_fifo (fs, f);
  n_free_chunk_bytes = fifo_segment_fl_chunk_bytes (fs);

  f = fifo_segment_alloc_fifo (fs, fifo_size, FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (f != 0, "alloc fifo larger than max chunk with cached chunks");
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");
  fifo_segment_free_fifo (fs, f);

  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (rv == n_free_chunk_bytes, "free chunk bytes expected %lu is %u", n_free_chunk_bytes,
	      rv);

  fifo_segment_delete (sm, fs);
  vec_free (a->new_segment_indices);

  /* Fifos get all of their first alloc pct even when it overflows 32 bits, here 100% of 64MB */
  a->segment_name = "fifo-test-large-first-alloc";
  a->segment_size = 256 << 20;
  rv = fifo_segment_create (sm, a);
  SFIFO_TEST (!rv, "svm_fifo_segment_create returned %d", rv);
  fs = fifo_segment_get_segment (sm, a->new_segment_indices[0]);
  fs->h->pct_first_alloc = 100;

  f = fifo_segment_alloc_fifo (fs, 64 << 20, FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (f != 0, "alloc 64MB fifo");
  for (n_bytes = 0, c = f_start_cptr (f); c; c = f_cptr (f, c->next))
    n_bytes += c->length;
  SFIFO_TEST (n_bytes == 64 << 20, "first alloc %lu", n_bytes);
  fifo_segment_free_fifo (fs, f);

  /* Pcts above 100 are capped, so first allocs are never larger than fifos */
  fs->h->pct_first_alloc = 200;
  f = fifo_segment_alloc_fifo (fs, 64 << 20, FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (f != 0, "alloc 64MB fifo with pct 200");
  for (n_bytes = 0, c = f_start_cptr (f); c; c = f_cptr (f, c->next))
    n_bytes += c->length;
  SFIFO_TEST (n_bytes == 64 << 20, "first alloc with pct 200 %lu", n_bytes);
  fifo_segment_free_fifo (fs, f);

  vec_free (test_data);
  vec_free (data_buf);
  fifo_segment_delete (sm, fs);
  vec_free (a->new_segment_indices);
  return 0;
}

static int
sfifo_test_fifo_segment_slave (int verbose)
{
  fifo_segment_create_args_t _a, *a = &_a;
  fifo_segment_main_t *sm = &segment_main;
  u8 *test_data, *retrieved_data = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f;
  u32 *result;
  int rv, i;

  sleep (2);

  clib_memset (a, 0, sizeof (*a));
  a->segment_name = "fifo-test1";

  rv = fifo_segment_attach (sm, a);

  SFIFO_TEST (!rv, "svm_fifo_segment_attach returned %d", rv);

  fs = fifo_segment_get_segment (sm, a->new_segment_indices[0]);
  vec_free (a->new_segment_indices);

  /* might wanna wait.. */
  f = fifo_segment_get_slice_fifo_list (fs, 0);

  /* Lazy bastards united */
  test_data = format (0, "Hello world%c", 0);
  vec_validate (retrieved_data, vec_len (test_data) - 1);

  for (i = 0; i < 1000; i++)
    {
      svm_fifo_dequeue (f, vec_len (retrieved_data), retrieved_data);
      if (memcmp (retrieved_data, test_data, vec_len (retrieved_data)))
	{
	  result = (u32 *) f_head_cptr (f)->data;
	  *result = 1;
	  _exit (0);
	}
    }

  result = (u32 *) f_head_cptr (f)->data;
  *result = 0;

  vec_free (test_data);
  vec_free (retrieved_data);
  _exit (0);
}

static int
sfifo_test_fifo_segment_master_slave (int verbose)
{
  fifo_segment_create_args_t _a, *a = &_a;
  fifo_segment_main_t *sm = &segment_main;
  fifo_segment_t *sp;
  svm_fifo_t *f;
  u8 *test_data __clib_vec_auto_free = 0;
  u32 *result;
  int rv, i;
  pid_t pid;

  pid = fork ();
  if (pid < 0)
    SFIFO_TEST (0, "fork failed");

  if (!pid)
    sfifo_test_fifo_segment_slave (verbose);

  clib_memset (a, 0, sizeof (*a));
  a->segment_name = "fifo-test1";
  a->segment_size = 256 << 10;

  rv = fifo_segment_create (sm, a);

  SFIFO_TEST (!rv, "svm_fifo_segment_create returned %d", rv);

  sp = fifo_segment_get_segment (sm, a->new_segment_indices[0]);
  f = fifo_segment_alloc_fifo (sp, 4096, FIFO_SEGMENT_RX_FIFO);

  SFIFO_TEST (f != 0, "svm_fifo_segment_alloc_fifo alloc");

  test_data = format (0, "Hello world%c", 0);

  usleep (200e3);

  for (i = 0; i < 1000; i++)
    svm_fifo_enqueue (f, vec_len (test_data), test_data);

  /* Wait for slave */
  i = 0;
  while (svm_fifo_max_dequeue (f) && i++ < 1e10)
    ;

  usleep (1e3);

  result = (u32 *) f_head_cptr (f)->data;
  SFIFO_TEST (*result == 0, "slave reported no error");

  vec_free (a->new_segment_indices);
  fifo_segment_free_fifo (sp, f);
  fifo_segment_delete (sm, sp);
  return 0;
}

static int
sfifo_test_fifo_segment_mempig (int verbose)
{
  fifo_segment_create_args_t _a, *a = &_a;
  fifo_segment_main_t *sm = &segment_main;
  fifo_segment_t *sp;
  svm_fifo_t *f;
  svm_fifo_t **flist __clib_vec_auto_free = 0;
  int rv;
  int i;

  clib_memset (a, 0, sizeof (*a));

  a->segment_name = "fifo-test1";
  a->segment_size = 256 << 10;
  a->segment_type = SSVM_SEGMENT_PRIVATE;

  rv = fifo_segment_create (sm, a);

  SFIFO_TEST (!rv, "svm_fifo_segment_create returned %d", rv);

  sp = fifo_segment_get_segment (sm, a->new_segment_indices[0]);

  for (i = 0; i < 1000; i++)
    {
      f = fifo_segment_alloc_fifo (sp, 4096, FIFO_SEGMENT_RX_FIFO);
      if (f == 0)
	break;
      vec_add1 (flist, f);
    }

  SFIFO_TEST (vec_len (flist), "created %d fifos", vec_len (flist));

  for (i = 0; i < vec_len (flist); i++)
    {
      f = flist[i];
      fifo_segment_free_fifo (sp, f);
    }

  vec_set_len (flist, 0);

  for (i = 0; i < 1000; i++)
    {
      f = fifo_segment_alloc_fifo (sp, 4096, FIFO_SEGMENT_RX_FIFO);
      if (f == 0)
	break;
      vec_add1 (flist, f);
    }

  SFIFO_TEST (vec_len (flist), "second try created %d fifos",
	      vec_len (flist));
  for (i = 0; i < vec_len (flist); i++)
    {
      f = flist[i];
      fifo_segment_free_fifo (sp, f);
    }

  fifo_segment_delete (sm, sp);
  return 0;
}

static int
approx_leq (uword a, uword b, u32 margin)
{
  if (a - margin <= b && b <= a)
    return 1;
  return 0;
}

static int
sfifo_test_fifo_segment_prealloc (int verbose)
{
  u32 max_pairs, pairs_req, free_space, pair_mem, overhead;
  fifo_segment_create_args_t _a, *a = &_a;
  fifo_segment_main_t *sm = &segment_main;
  svm_fifo_t *f, *tf, *old;
  fifo_segment_t *fs;
  int rv, alloc;

  clib_memset (a, 0, sizeof (*a));

  /* Overhead due to segment internal headers and offsets. The magic 384
   * bytes are the fsh->n_reserved_bytes after seg init */
  overhead = (8 << 10) + 384;
  a->segment_name = "fifo-test-prealloc";
  a->segment_size = (256 << 10) + overhead;
  a->segment_type = SSVM_SEGMENT_PRIVATE;

  rv = fifo_segment_create (sm, a);
  SFIFO_TEST (!rv, "svm_fifo_segment_create returned %d", rv);
  fs = fifo_segment_get_segment (sm, a->new_segment_indices[0]);
  fs->h->pct_first_alloc = 100;

  /*
   * Prealloc chunks and headers
   */
  free_space = fifo_segment_free_bytes (fs);
  SFIFO_TEST (free_space - 4096 <= 256 << 10, "free space expected %u is %u",
	      256 << 10, free_space);
  rv = fifo_segment_prealloc_fifo_chunks (fs, 0, 4096, 50);
  SFIFO_TEST (rv == 0, "chunk prealloc should work");
  rv = fifo_segment_num_free_chunks (fs, 4096);
  SFIFO_TEST (rv == 50, "prealloc chunks expected %u is %u", 50, rv);
  rv = fifo_segment_free_bytes (fs);
  free_space -= (sizeof (svm_fifo_chunk_t) + 4096) * 50;
  /* Memory alloc alignment accounts for the difference */
  SFIFO_TEST (approx_leq (free_space, rv, 16), "free space expected %u is %u",
	      free_space, rv);
  free_space = rv;
  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (rv == 4096 * 50, "chunk free space expected %u is %u",
	      4096 * 50, rv);

  rv = fifo_segment_prealloc_fifo_hdrs (fs, 0, 50);
  SFIFO_TEST (rv == 0, "fifo hdr prealloc should work");
  rv = fifo_segment_num_free_fifos (fs);
  SFIFO_TEST (rv == 50, "prealloc fifo hdrs expected %u is %u", 50, rv);
  rv = fifo_segment_free_bytes (fs);
  free_space -= sizeof (svm_fifo_shared_t) * 50;
  /* Memory alloc alignment accounts for the difference */
  SFIFO_TEST (approx_leq (free_space, rv, 128), "free space expected %u is %u",
	      free_space, rv);
  free_space = rv;

  rv = fifo_segment_free_bytes (fs);
  SFIFO_TEST (clib_abs (rv - (int) free_space) < 512,
	      "free space expected %u is %u", free_space, rv);

  /* Use all free chunk memory */
  f = fifo_segment_alloc_fifo (fs, 100 << 10, FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (f != 0, "fifo allocated");
  SFIFO_TEST (svm_fifo_is_sane (f), "fifo should be sane");

  tf = fifo_segment_alloc_fifo (fs, 100 << 10, FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (tf != 0, "fifo allocated");
  SFIFO_TEST (svm_fifo_is_sane (tf), "fifo should be sane");

  rv = fifo_segment_num_free_chunks (fs, 4096);
  SFIFO_TEST (rv == 0, "prealloc chunks expected %u is %u", 0, rv);
  rv = fifo_segment_fl_chunk_bytes (fs);
  SFIFO_TEST (rv == 0, "chunk free space expected %u is %u", 0, rv);


  /*
   * Multiple preallocs that consume the remaining space
   */
  free_space = fifo_segment_free_bytes (fs);
  pair_mem = 2 * (4096 + sizeof (*f) + sizeof (svm_fifo_chunk_t));
  max_pairs = pairs_req = (free_space / pair_mem) - 1;
  fifo_segment_preallocate_fifo_pairs (fs, 4096, 4096, &pairs_req);
  SFIFO_TEST (pairs_req == 0, "prealloc pairs should work req %u", max_pairs);
  rv = fifo_segment_num_free_chunks (fs, 4096);
  SFIFO_TEST (rv == max_pairs * 2, "prealloc chunks expected %u is %u",
	      max_pairs * 2, rv);

  rv = fifo_segment_free_bytes (fs);
  SFIFO_TEST (rv < 2 * pair_mem, "free bytes %u less than %u", rv,
	      2 * pair_mem);

  /* Preallocate as many more chunks as possible. Heap is almost full
   * so we may not use all the free space*/
  alloc = 0;
  while (!fifo_segment_prealloc_fifo_chunks (fs, 0, 4096, 1))
    alloc++;
  SFIFO_TEST (alloc, "chunk prealloc should work %u", alloc);
  rv = fifo_segment_num_free_chunks (fs, 4096);
  SFIFO_TEST (rv == max_pairs * 2 + alloc, "prealloc chunks expected %u "
	      "is %u", max_pairs * 2 + alloc, rv);

  rv = fifo_segment_free_bytes (fs);
  SFIFO_TEST (rv < pair_mem, "free bytes expected less than %u is %u",
	      pair_mem, rv);

  /*
   * Test negative prealloc cases
   */
  pairs_req = 1;
  fifo_segment_preallocate_fifo_pairs (fs, 4096, 4096, &pairs_req);
  SFIFO_TEST (pairs_req == 1, "prealloc pairs should not work");

  old = f;
  f = fifo_segment_alloc_fifo (fs, 200 << 10, FIFO_SEGMENT_RX_FIFO);
  SFIFO_TEST (f == 0, "fifo alloc should fail");

  rv = fifo_segment_prealloc_fifo_chunks (fs, 0, 4096, 50);
  SFIFO_TEST (rv == -1, "chunk prealloc should fail");

  rv = fifo_segment_prealloc_fifo_hdrs (fs, 0, 50);
  SFIFO_TEST (rv == -1, "fifo hdr prealloc should fail");

  /*
   * Cleanup
   */
  fifo_segment_free_fifo (fs, old);
  fifo_segment_free_fifo (fs, tf);
  fifo_segment_delete (sm, fs);
  return 0;
}

/* Fifos attached to another slice get replacement header and chunks, returned to the old slice at
 * detach. Replacements may be chains of smaller chunks, or missing if the slice has no memory */
static int
sfifo_test_fifo_segment_attach (int verbose)
{
  int enq = 0, deq = 0, n_chunks = 0, cmp = -1, failed = 0;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  uword cached = 0, cached_after = 0, trim;
  u8 *test_data = 0, *data_buf = 0;
  u8 no_hdr = 0, no_chunks = 0;
  fifo_segment_t *fs;
  svm_fifo_t *f, *of;
  u32 i = 0;

  validate_test_and_buf_vecs (&test_data, &data_buf, 16 << 10);

  /* Fifo with two 8kB chunks moved to a slice that only has 4kB chunks cached, so replacements are
   * chains of 4kB chunks */
  fs = fifo_segment_prepare_w_slices (fsm, "fifo-attach-chains", 1 << 20, 2);
  if (fs)
    {
      fs->h->pct_first_alloc = 50;
      fifo_segment_prealloc_fifo_hdrs (fs, 0, 32);
      fifo_segment_prealloc_fifo_hdrs (fs, 1, 32);
      fifo_segment_prealloc_fifo_chunks (fs, 0, 8 << 10, 2);
      fifo_segment_prealloc_fifo_chunks (fs, 1, 4 << 10, 4);
      f = fifo_segment_alloc_fifo_w_slice (fs, 0, 16 << 10, FIFO_SEGMENT_TX_FIFO);
      if (f)
	{
	  enq = svm_fifo_enqueue (f, 16 << 10, test_data);
	  n_chunks = svm_fifo_n_chunks (f);

	  /* Replacements can only come from the 4kB chunks cached by slice 1 */
	  trim = (fifo_segment_free_bytes (fs) - 16) & ~(uword) 7;
	  fifo_segment_alloc (fs, trim);
	  cached = fifo_segment_cached_bytes (fs);

	  of = f;
	  fifo_segment_attach_fifo (fs, &f, 1);
	  fifo_segment_detach_fifo (fs, &of);
	  cached_after = fifo_segment_cached_bytes (fs);

	  deq = svm_fifo_dequeue (f, 16 << 10, data_buf);
	  cmp = compare_data (data_buf, test_data, 0, 16 << 10, &i);
	  fifo_segment_free_fifo (fs, f);
	}
      ft_fifo_segment_free (fsm, fs);
    }

  failed |= !SFIFO_TEST_I (enq == 16 << 10, "enqueue should work %d", enq);
  failed |= !SFIFO_TEST_I (n_chunks == 2, "fifo should have 2 chunks, has %d", n_chunks);
  failed |= !SFIFO_TEST_I (cached && cached_after == cached, "cached bytes should be %lu are %lu",
			   cached, cached_after);
  failed |= !SFIFO_TEST_I (deq == 16 << 10, "dequeue should work %d", deq);
  failed |= !SFIFO_TEST_I (!cmp, "data should match, byte %u", i);

  /* Fifo moved to a slice without free headers or free bytes for replacements */
  enq = deq = 0;
  cmp = -1;
  cached = cached_after = 0;
  fs = fifo_segment_prepare_w_slices (fsm, "fifo-attach-no-mem", 1 << 20, 2);
  if (fs)
    {
      f = fifo_segment_alloc_fifo_w_slice (fs, 0, 4 << 10, FIFO_SEGMENT_TX_FIFO);
      if (f)
	{
	  enq = svm_fifo_enqueue (f, 4 << 10, test_data);
	  trim = (fifo_segment_free_bytes (fs) - 16) & ~(uword) 7;
	  fifo_segment_alloc (fs, trim);
	  cached = fifo_segment_cached_bytes (fs);

	  of = f;
	  fifo_segment_attach_fifo (fs, &f, 1);
	  no_hdr = svm_fifo_hdr_at_attach (of) == 0;
	  no_chunks = svm_fifo_chunks_at_attach (of) == 0;
	  fifo_segment_detach_fifo (fs, &of);
	  cached_after = fifo_segment_cached_bytes (fs);

	  deq = svm_fifo_dequeue (f, 4 << 10, data_buf);
	  cmp = compare_data (data_buf, test_data, 0, 4 << 10, &i);
	  fifo_segment_free_fifo (fs, f);
	}
      ft_fifo_segment_free (fsm, fs);
    }

  failed |= !SFIFO_TEST_I (enq == 4 << 10, "enqueue should work %d", enq);
  failed |= !SFIFO_TEST_I (no_hdr && no_chunks, "no replacements expected, hdr %u chunks %u",
			   !no_hdr, !no_chunks);
  failed |= !SFIFO_TEST_I (cached_after == cached, "cached bytes should be %lu are %lu", cached,
			   cached_after);
  failed |= !SFIFO_TEST_I (deq == 4 << 10, "dequeue should work %d", deq);
  failed |= !SFIFO_TEST_I (!cmp, "data should match, byte %u", i);

  vec_free (test_data);
  vec_free (data_buf);
  pool_free (fsm->segments);
  return failed;
}

static int
sfifo_test_fifo_segment (vlib_main_t * vm, unformat_input_t * input)
{
  int rv, verbose = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else if (unformat (input, "masterslave"))
	{
	  if ((rv = sfifo_test_fifo_segment_master_slave (verbose)))
	    return -1;
	}
      else if (unformat (input, "basic"))
	{
	  if ((rv = sfifo_test_fifo_segment_hello_world (verbose)))
	    return -1;
	}
      else if (unformat (input, "mempig"))
	{
	  if ((rv = sfifo_test_fifo_segment_mempig (verbose)))
	    return -1;
	}
      else if (unformat (input, "grow fifo"))
	{
	  if ((rv = sfifo_test_fifo_segment_fifo_grow (verbose)))
	    return -1;
	}
      else if (unformat (input, "max chunk"))
	{
	  if ((rv = sfifo_test_fifo_segment_over_max_chunk (verbose)))
	    return -1;
	}
      else if (unformat (input, "prealloc"))
	{
	  if ((rv = sfifo_test_fifo_segment_prealloc (verbose)))
	    return -1;
	}
      else if (unformat (input, "attach"))
	{
	  if ((rv = sfifo_test_fifo_segment_attach (verbose)))
	    return -1;
	}
      else if (unformat (input, "all"))
	{
	  if ((rv = sfifo_test_fifo_segment_hello_world (verbose)))
	    return -1;
	  if ((rv = sfifo_test_fifo_segment_mempig (verbose)))
	    return -1;
	  if ((rv = sfifo_test_fifo_segment_fifo_grow (verbose)))
	    return -1;
	  if ((rv = sfifo_test_fifo_segment_over_max_chunk (verbose)))
	    return -1;
	  if ((rv = sfifo_test_fifo_segment_prealloc (verbose)))
	    return -1;
	  if ((rv = sfifo_test_fifo_segment_attach (verbose)))
	    return -1;
	  /* Pretty slow so avoid running it always
	     if ((rv = sfifo_test_fifo_segment_master_slave (verbose)))
	     return -1;
	   */
	}
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }
  return 0;
}

/* Deferred RX fifos are TCP rx fifos, which also use the ooo enq lookup */
static svm_fifo_t *
fifo_prepare_rx (fifo_segment_t *fs, u32 fifo_size)
{
  svm_fifo_t *f = fifo_prepare (fs, fifo_size);

  svm_fifo_init_ooo_lookup (f, 0 /* enq ooo */);
  return f;
}

/* Buffer state is only tracked by debug images */
static u8
sfifo_test_buffers_are_free (vlib_main_t *vm, u32 *buffer_indices, u32 n_buffers)
{
  u32 i;

  if (!CLIB_DEBUG)
    return 1;

  for (i = 0; i < n_buffers; i++)
    if (vlib_buffer_is_known (vm, buffer_indices[i]) != VLIB_BUFFER_KNOWN_FREE)
      return 0;

  return 1;
}

static int
sfifo_test_fifo_async (vlib_main_t *vm)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  session_enable_disable_args_t args = {
    .is_en = 1,
    .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
  };
  fifo_segment_t *fs;
  svm_fifo_t *f;
  svm_fifo_async_seg_t seg, seg2, *acquired;
  svm_fifo_enq_args_t enq_args = {};
  svm_fifo_seg_t ooo_segs[2];
  session_t s = { .thread_index = vlib_get_thread_index () };
  transport_connection_t tc = {
    .thread_index = vlib_get_thread_index (),
    .proto = TRANSPORT_PROTO_TCP,
  };
  session_dio_rx_batch_t batch = { 0 };
  session_worker_t *wrk;
  session_dio_ctx_t *dio_ctx;
  const session_dio_segment_t *pending;
  vlib_buffer_t *b0, *b1;
  u32 buffer_indices[2], n_alloc, n_acquired, n_pending;
  u32 frame_indices[VLIB_FRAME_SIZE];
  u32 initial_n_segs, i, n_chunks, seal;
  u8 data[32], output[32], flags;
  static u8 large_data[(64 << 10) + 1], large_output[(64 << 10) + 1];
  int rv, enqueued;

  for (i = 0; i < ARRAY_LEN (data); i++)
    data[i] = i;

  fs = fifo_segment_prepare (fsm, "fifo-test-async", 0);
  f = fifo_prepare_rx (fs, 65);
  SFIFO_TEST (svm_fifo_prepare_async (f) == 0 && f->async_state, "prepare async fifo bookkeeping");
  seg = (svm_fifo_async_seg_t) {
    .data = data,
    .len = 8,
    .opaque = SVM_FIFO_ASYNC_OPAQUE_INVALID,
  };
  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 8, "append first buffer-backed segment");
  seg2 = seg;
  seg2.data = data + 8;
  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg2) == 8,
	      "append second buffer-backed segment");
  SFIFO_TEST (svm_fifo_max_dequeue (f) == 16 && svm_fifo_max_enqueue_prod (f) == 49,
	      "buffer bytes use ordinary fifo capacity");
  SFIFO_TEST (svm_fifo_acquire_async_segments (f, &acquired, &n_acquired) == 16 &&
		n_acquired == 2 && acquired->data == data && acquired->next->data == data + 8 &&
		svm_fifo_max_dequeue (f) == 0,
	      "acquire the buffer prefix explicitly");
  SFIFO_TEST (f->async_state->needs_rebase && f_start_cptr (f)->start_byte == 0,
	      "acquire leaves the unused normal chunks untouched");
  svm_fifo_seal_async (f);
  SFIFO_TEST (!f->async_state->needs_rebase && f_start_cptr (f)->start_byte == f->shr->tail,
	      "seal prepares chunks after an unsealed acquire");

  seg.data = data;
  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 8, "start a new buffer prefix");
  svm_fifo_seal_async (f);
  SFIFO_TEST (!svm_fifo_enqueue_with_offset (f, 8, 8, data + 16) && f->async_state->sealed &&
		rb_tree_n_nodes (&f->ooo_enq_lookup) > 1 && svm_fifo_is_sane (f),
	      "OOO write uses normal chunks after sealing");
  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == SVM_FIFO_EINVAL,
	      "cannot append a buffer after normal chunks");
  SFIFO_TEST (svm_fifo_enqueue (f, 8, data + 8) == 16 &&
		rb_tree_n_nodes (&f->ooo_enq_lookup) == 1 && svm_fifo_is_sane (f),
	      "normal data collects OOO bytes");
  SFIFO_TEST (svm_fifo_acquire_async_segments (f, &acquired, &n_acquired) == 8 && n_acquired == 1 &&
		acquired->data == data,
	      "acquire prefix after OOO collection");
  SFIFO_TEST (svm_fifo_dequeue (f, 16, output) == 16 && !clib_memcmp (output, data + 8, 16),
	      "normal data and collected OOO bytes remain ordered");

  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 8,
	      "start prefix for OOO materialization");
  svm_fifo_seal_async (f);
  ooo_segs[0] = (svm_fifo_seg_t) { data + 16, 4 };
  ooo_segs[1] = (svm_fifo_seg_t) { data + 20, 4 };
  enq_args.offset = 8;
  SFIFO_TEST (svm_fifo_enqueue_segments2 (f, ooo_segs, 2, &enq_args) == 8 &&
		rb_tree_n_nodes (&f->ooo_enq_lookup) > 1 && svm_fifo_is_sane (f),
	      "place OOO segments in normal chunks after sealing");
  SFIFO_TEST (svm_fifo_commit_async_segments (f, &acquired, &n_acquired) == 8 && n_acquired == 1 &&
		svm_fifo_is_sane (f),
	      "materialize prefix while OOO data is pending");
  SFIFO_TEST (svm_fifo_enqueue (f, 8, data + 8) == 16 &&
		rb_tree_n_nodes (&f->ooo_enq_lookup) == 1 &&
		svm_fifo_dequeue (f, 24, output) == 24 && !clib_memcmp (output, data, 24),
	      "OOO collection after prefix materialization");

  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 8, "start prefix for acquire");
  svm_fifo_seal_async (f);
  SFIFO_TEST (svm_fifo_enqueue (f, 8, data + 8) == 8, "append normal suffix after explicit seal");
  SFIFO_TEST (svm_fifo_acquire_async_segments (f, &acquired, &n_acquired) == 8 && n_acquired == 1 &&
		acquired->data == data,
	      "acquire prefix without consuming normal suffix");
  SFIFO_TEST (svm_fifo_dequeue (f, 8, output) == 8 && !clib_memcmp (output, data + 8, 8),
	      "normal suffix remains readable after acquire");

  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 8, "start prefix for materialization");
  svm_fifo_seal_async (f);
  SFIFO_TEST (svm_fifo_enqueue (f, 8, data + 8) == 8, "append suffix before materialization");
  SFIFO_TEST (svm_fifo_commit_async_segments (f, &acquired, &n_acquired) == 8 && n_acquired == 1 &&
		!svm_fifo_n_async_segments (f),
	      "materialize prefix without advancing tail");
  SFIFO_TEST (svm_fifo_dequeue (f, 16, output) == 16 && !clib_memcmp (output, data, 16),
	      "materialized prefix and suffix match");

  SFIFO_TEST (svm_fifo_enqueue (f, 8, data) == 8 && svm_fifo_peek (f, 0, 8, output) == 8 &&
		svm_fifo_dequeue_drop (f, 8) == 8 && rb_tree_n_nodes (&f->ooo_deq_lookup) > 1,
	      "peek and drain leave a cached chunk lookup");
  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 8, "stage prefix after normal peek");
  svm_fifo_seal_async (f);
  SFIFO_TEST (rb_tree_n_nodes (&f->ooo_deq_lookup) == 1 &&
		f_start_cptr (f)->deq_rb_index == RBTREE_TNIL_INDEX,
	      "sealing removes lookup keys before rebasing chunks");
  SFIFO_TEST (svm_fifo_enqueue (f, 8, data + 8) == 8 &&
		svm_fifo_acquire_async_segments (f, &acquired, &n_acquired) == 8 &&
		svm_fifo_peek (f, 0, 8, output) == 8 && !clib_memcmp (output, data + 8, 8) &&
		svm_fifo_dequeue_drop (f, 8) == 8,
	      "peek normal suffix after rebasing a cached chunk");
  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 8 &&
		svm_fifo_commit_async_segments (f, &acquired, &n_acquired) == 8 &&
		rb_tree_n_nodes (&f->ooo_deq_lookup) == 1,
	      "materialization removes cached chunk lookup keys");
  SFIFO_TEST (svm_fifo_peek (f, 0, 8, output) == 8 && !clib_memcmp (output, data, 8) &&
		svm_fifo_dequeue_drop (f, 8) == 8,
	      "peek and drain materialized prefix");

  for (i = 0; i < 512; i++)
    {
      seg.data = data;
      seg.len = 32;
      SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 32, "buffer append iteration %u", i);
      SFIFO_TEST (svm_fifo_acquire_async_segments (f, &acquired, &n_acquired) == 32 &&
		    n_acquired == 1 && acquired->data == data,
		  "buffer acquire iteration %u", i);
    }
  SFIFO_TEST (f->async_state->needs_rebase && svm_fifo_is_sane (f),
	      "repeated acquisitions leave normal chunks for later rebase");
  s.rx_fifo = f;
  s.flags = SESSION_F_DIO_RX;
  SFIFO_TEST (session_dio_rx_enable_disable (&s, 0) == 0 && !(s.flags & SESSION_F_DIO_RX) &&
		!f->async_state->needs_rebase && f_start_cptr (f)->start_byte == f->shr->tail,
	      "disabling deferred rx restores ordinary chunk offsets");
  ft_fifo_free (fs, f);

  f = fifo_prepare_rx (fs, (64 << 10) + 1);
  for (i = 0; i < ARRAY_LEN (large_data); i++)
    large_data[i] = i;
  {
    fs_sptr_t initial_end = f->shr->end_chunk;
    seg = (svm_fifo_async_seg_t) {
      .data = large_data,
      .len = 64 << 10,
      .opaque = SVM_FIFO_ASYNC_OPAQUE_INVALID,
    };
    SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 64 << 10 &&
		  f->shr->end_chunk == initial_end && svm_fifo_is_sane (f),
		"large buffer prefix allocates no normal chunks");
    svm_fifo_seal_async (f);
    SFIFO_TEST (svm_fifo_enqueue (f, 1, large_data + (64 << 10)) == 1 &&
		  f->shr->end_chunk == initial_end && f_start_cptr (f)->start_byte == 64 << 10 &&
		  svm_fifo_is_sane (f),
		"normal suffix starts after prefix without allocation");
    SFIFO_TEST (svm_fifo_acquire_async_segments (f, &acquired, &n_acquired) == 64 << 10 &&
		  n_acquired == 1 && acquired->data == large_data,
		"acquire large prefix before ordinary dequeue");
    SFIFO_TEST (svm_fifo_dequeue (f, 1, large_output) == 1 &&
		  large_output[0] == large_data[64 << 10],
		"normal suffix remains readable");
    SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 64 << 10, "stage second large prefix");
    svm_fifo_seal_async (f);
    SFIFO_TEST (svm_fifo_enqueue (f, 1, large_data + (64 << 10)) == 1,
		"append suffix before large materialization");
    {
      svm_fifo_chunk_t *old_start = f_start_cptr (f), *c;
      fs_sptr_t old_end = f->shr->end_chunk;
      SFIFO_TEST (svm_fifo_commit_async_segments (f, &acquired, &n_acquired) == 64 << 10 &&
		    n_acquired == 1,
		  "materialize large prefix across chunks");
      for (c = f_start_cptr (f); c && c != old_start; c = f_cptr (f, c->next))
	;
      SFIFO_TEST (c == old_start && f->shr->end_chunk == old_end,
		  "materialization keeps normal suffix chunks in place");
    }
    SFIFO_TEST (svm_fifo_dequeue (f, (64 << 10) + 1, large_output) == (64 << 10) + 1 &&
		  !clib_memcmp (large_output, large_data, (64 << 10) + 1),
		"read materialized large prefix and suffix");
  }
  ft_fifo_free (fs, f);
  /* With no normal bytes after it, a prefix reuses the empty normal chain
   * whether or not it was sealed */
  for (seal = 0; seal < 2; seal++)
    {
      svm_fifo_async_seg_t segments[64];

      f = fifo_prepare_rx (fs, 4096);
      svm_fifo_set_size (f, (64 << 10) + 1);
      for (i = 0; i < 64; i++)
	SFIFO_TEST (svm_fifo_enqueue (f, 1024, large_data + i * 1024) == 1024,
		    "prepare normal chunks for segment %u", i);
      /* Reset the stream but keep the grown chain. svm_fifo_init clears
       * flags, so restore active list tracking for ft_fifo_free */
      flags = f->flags;
      svm_fifo_init (f, (64 << 10) + 1);
      f->flags = flags;
      n_chunks = svm_fifo_n_chunks (f);
      SFIFO_TEST (n_chunks > 1, "retain multiple empty chunks for materialization");
      for (i = 0; i < ARRAY_LEN (segments); i++)
	{
	  segments[i] = (svm_fifo_async_seg_t) { .data = large_data + i * 1024, .len = 1024 };
	  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &segments[i]) == 1024,
		      "stage segment %u across normal chunk boundaries", i);
	}
      if (seal)
	svm_fifo_seal_async (f);
      SFIFO_TEST (svm_fifo_commit_async_segments (f, &acquired, &n_acquired) == 64 << 10 &&
		    n_acquired == ARRAY_LEN (segments) && svm_fifo_n_chunks (f) == n_chunks,
		  "materialize many %s segments into existing chunks",
		  seal ? "sealed" : "unsealed");
      SFIFO_TEST (svm_fifo_dequeue (f, 64 << 10, large_output) == 64 << 10 &&
		    !clib_memcmp (large_output, large_data, 64 << 10),
		  "materialized segments preserve bytes across chunk boundaries");
      ft_fifo_free (fs, f);
    }

  f = fifo_prepare_rx (fs, 8192);
  {
    svm_fifo_async_seg_t *next;
    uword seg_mem;

    SFIFO_TEST (svm_fifo_enqueue_async_copy (f, large_data, 100) == 100 &&
		  svm_fifo_enqueue_async_copy (f, large_data + 100, 5900) == 5900 &&
		  svm_fifo_n_async_segments (f) == 2 &&
		  svm_fifo_async_segment_is_fifo_owned (f->async_state->head) &&
		  svm_fifo_async_segment_is_fifo_owned (f->async_state->tail),
		"copies coalesce, then continue in new fifo-owned storage");
    SFIFO_TEST (svm_fifo_enqueue_async_copy (f, large_data + 6000, 3000) == 8192 - 6000 &&
		  svm_fifo_n_async_segments (f) == 3 &&
		  svm_fifo_enqueue_async_copy (f, large_data, 1) == SVM_FIFO_EFULL,
		"copies write what fits, then report a full fifo");
    SFIFO_TEST (svm_fifo_commit_async_segments (f, &acquired, &n_acquired) == 8192 &&
		  n_acquired == 3,
		"materialize fifo-owned copies");
    seg_mem = fifo_segment_free_bytes (fs) + fifo_segment_fl_chunk_bytes (fs);
    for (; acquired; acquired = next)
      {
	next = acquired->next;
	svm_fifo_async_free_segment (f, acquired);
      }
    SFIFO_TEST (fifo_segment_free_bytes (fs) + fifo_segment_fl_chunk_bytes (fs) ==
		  seg_mem + 3 * FS_MIN_CHUNK_SZ,
		"fifo-owned storage returns to the fifo segment");
    SFIFO_TEST (svm_fifo_dequeue (f, 8192, large_output) == 8192 &&
		  !clib_memcmp (large_output, large_data, 8192),
		"copied bytes survive materialization");
  }
  ft_fifo_free (fs, f);

  SFIFO_TEST (vnet_session_enable_disable (vm, &args) == 0,
	      "enable sessions for chained buffer test");
  wrk = session_main_get_worker (s.thread_index);
  dio_ctx = &wrk->dio;
  initial_n_segs = dio_ctx->n_segs;
  f = fifo_prepare_rx (fs, 65);
  s.rx_fifo = f;
  s.flags = SESSION_F_DIO_RX | SESSION_F_RX_EVT;

  n_alloc = vlib_buffer_alloc (vm, buffer_indices, ARRAY_LEN (buffer_indices));
  SFIFO_TEST (n_alloc == ARRAY_LEN (buffer_indices), "allocate chained deferred buffers");
  b0 = vlib_get_buffer (vm, buffer_indices[0]);
  b1 = vlib_get_buffer (vm, buffer_indices[1]);
  vlib_buffer_reset (b0);
  vlib_buffer_reset (b1);
  b0->current_length = b1->current_length = 8;
  b0->flags |= VLIB_BUFFER_NEXT_PRESENT;
  b0->next_buffer = buffer_indices[1];
  clib_memcpy_fast (vlib_buffer_get_current (b0), data, 8);
  clib_memcpy_fast (vlib_buffer_get_current (b1), data + 8, 8);

  SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, b0, 1, &enqueued) && enqueued == 16 &&
		svm_fifo_max_dequeue (f) == 16,
	      "stage chained buffers as fifo bytes");
  pending = session_dio_rx_get_segments (&s, &n_pending);
  SFIFO_TEST (n_pending == 2 && pending == (void *) vnet_buffer2 (b0)->unused &&
		pending->next == (void *) vnet_buffer2 (b1)->unused && pending->len == 8 &&
		pending->next->len == 8 && !pending->next->next,
	      "application sees linked segments in buffer metadata");
  SFIFO_TEST (wrk->flags & SESSION_WRK_F_DIO_RX_PENDING, "staged buffers mark frame pending");
  session_free_frame_buffers (vm, buffer_indices, 1);
  SFIFO_TEST (!vec_len (dio_ctx->held_buffers) && dio_ctx->n_segs == initial_n_segs + 2 &&
		!(wrk->flags & SESSION_WRK_F_DIO_RX_PENDING),
	      "frame free excludes retained root");

  {
    u32 old_max_segs = dio_ctx->max_segs, ooo_bi;
    uword seg_mem = fifo_segment_free_bytes (fs) + fifo_segment_fl_chunk_bytes (fs);
    vlib_buffer_t *ooo_b;

    dio_ctx->max_segs = dio_ctx->n_segs;
    SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, b1, 1, &enqueued) && enqueued == 8 &&
		  !f->async_state->sealed && svm_fifo_n_async_segments (f) == 3 &&
		  svm_fifo_async_segment_is_fifo_owned (f->async_state->tail) &&
		  dio_ctx->n_segs == initial_n_segs + 2,
		"descriptor limit copies into a fifo-owned segment without sealing");
    SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, b1, 1, &enqueued) && enqueued == 8 &&
		  svm_fifo_n_async_segments (f) == 3 && f->async_state->tail->len == 16,
		"later copies coalesce into the fifo-owned segment");
    dio_ctx->max_segs = old_max_segs;
    n_alloc = vlib_buffer_alloc (vm, &ooo_bi, 1);
    SFIFO_TEST (n_alloc == 1, "allocate out-of-order buffer");
    ooo_b = vlib_get_buffer (vm, ooo_bi);
    vlib_buffer_reset (ooo_b);
    ooo_b->current_length = 8;
    clib_memcpy_fast (vlib_buffer_get_current (ooo_b), data + 24, 8);
    enq_args = (svm_fifo_enq_args_t) { .offset = 8 };
    SFIFO_TEST (session_dio_rx_enqueue_stream (&s, &tc, ooo_b, 0, &enq_args) == 8 &&
		  f->async_state->sealed && svm_fifo_n_ooo_segments (f) == 1,
		"out-of-order data seals the prefix");
    vlib_buffer_free (vm, &ooo_bi, 1);
    SFIFO_TEST (svm_fifo_enqueue (f, 8, data + 16) == 16,
		"normal suffix follows the prefix and collects out-of-order data");
    rv = session_dio_rx_acquire (&s, &batch);
    SFIFO_TEST (rv == 32 && batch.n_segments == 3 && svm_fifo_max_dequeue (f) == 16,
		"session acquire leaves normal suffix");
    for (i = 0, pending = batch.segments; pending; pending = pending->next)
      {
	clib_memcpy_fast (output + i, pending->data, pending->len);
	i += pending->len;
      }
    SFIFO_TEST (i == 32 && !clib_memcmp (output, data, 16) &&
		  !clib_memcmp (output + 16, data + 8, 8) &&
		  !clib_memcmp (output + 24, data + 8, 8),
		"retained and copied segments keep stream order");
    session_dio_rx_release (&batch);
    SFIFO_TEST (dio_ctx->n_segs == initial_n_segs &&
		  fifo_segment_free_bytes (fs) + fifo_segment_fl_chunk_bytes (fs) == seg_mem &&
		  sfifo_test_buffers_are_free (vm, buffer_indices, 2),
		"release frees buffers and fifo-owned storage");
  }
  SFIFO_TEST (svm_fifo_dequeue (f, 16, output) == 16 && !clib_memcmp (output, data + 16, 16),
	      "read suffix after the prefix");

  n_alloc = vlib_buffer_alloc (vm, buffer_indices, ARRAY_LEN (buffer_indices));
  SFIFO_TEST (n_alloc == ARRAY_LEN (buffer_indices), "allocate two deferred packet roots");
  b0 = vlib_get_buffer (vm, buffer_indices[0]);
  b1 = vlib_get_buffer (vm, buffer_indices[1]);
  vlib_buffer_reset (b0);
  vlib_buffer_reset (b1);
  b0->current_length = b1->current_length = 8;
  SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, b0, 1, &enqueued) && enqueued == 8 &&
		session_dio_rx_enqueue_or_seal (&s, &tc, b1, 1, &enqueued) && enqueued == 8,
	      "stage two packet roots without descriptors");
  pending = session_dio_rx_get_segments (&s, &n_pending);
  SFIFO_TEST (n_pending == 2 && pending == (void *) vnet_buffer2 (b0)->unused &&
		pending->next == (void *) vnet_buffer2 (b1)->unused && !pending->next->next,
	      "packet metadata links consecutive roots");
  session_free_frame_buffers (vm, buffer_indices, 2);
  SFIFO_TEST (!vec_len (dio_ctx->held_buffers) && !(wrk->flags & SESSION_WRK_F_DIO_RX_PENDING),
	      "both retained roots are excluded from frame free");
  SFIFO_TEST (session_dio_rx_acquire (&s, &batch) == 16 && batch.n_segments == 2 &&
		batch.segments == pending,
	      "acquire linked packet roots");
  session_dio_rx_release (&batch);
  SFIFO_TEST (dio_ctx->n_segs == initial_n_segs &&
		sfifo_test_buffers_are_free (vm, buffer_indices, 2),
	      "release linked packet roots");

  {
    u32 not_staged[2];

    n_alloc = vlib_buffer_alloc (vm, frame_indices, 4);
    SFIFO_TEST (n_alloc == 4, "allocate a mixed frame");
    for (i = 0; i < 4; i++)
      {
	b0 = vlib_get_buffer (vm, frame_indices[i]);
	vlib_buffer_reset (b0);
	b0->current_length = 8;
      }
    not_staged[0] = frame_indices[1];
    not_staged[1] = frame_indices[3];
    SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, vlib_get_buffer (vm, frame_indices[0]), 1,
						&enqueued) &&
		  session_dio_rx_enqueue_or_seal (&s, &tc, vlib_get_buffer (vm, frame_indices[2]),
						  1, &enqueued),
		"stage alternate buffers of a mixed frame");
    session_free_frame_buffers (vm, frame_indices, 4);
    SFIFO_TEST (frame_indices[0] == not_staged[0] && frame_indices[1] == not_staged[1] &&
		  !vec_len (dio_ctx->held_buffers) && !(wrk->flags & SESSION_WRK_F_DIO_RX_PENDING),
		"mixed frame free skips retained roots and frees the rest in order");
    SFIFO_TEST (session_dio_rx_acquire (&s, &batch) == 16 && batch.n_segments == 2,
		"acquire roots kept from a mixed frame");
    session_dio_rx_release (&batch);
    SFIFO_TEST (dio_ctx->n_segs == initial_n_segs, "release roots kept from a mixed frame");
  }

  ft_fifo_free (fs, f);
  f = fifo_prepare_rx (fs, 4096);
  s.rx_fifo = f;
  s.flags = SESSION_F_DIO_RX | SESSION_F_RX_EVT;
  SFIFO_TEST (dio_ctx->max_segs - dio_ctx->n_segs >= VLIB_FRAME_SIZE,
	      "default deferred limit can retain a full TCP frame");
  n_alloc = vlib_buffer_alloc (vm, frame_indices, VLIB_FRAME_SIZE);
  SFIFO_TEST (n_alloc == VLIB_FRAME_SIZE, "allocate one frame of deferred buffers");
  for (i = 0; i < VLIB_FRAME_SIZE; i++)
    {
      b0 = vlib_get_buffer (vm, frame_indices[i]);
      vlib_buffer_reset (b0);
      b0->current_length = 8;
      clib_memcpy_fast (vlib_buffer_get_current (b0), data, 8);
      SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, b0, 1, &enqueued) && enqueued == 8,
		  "retain frame buffer %u", i);
    }
  session_free_frame_buffers (vm, frame_indices, VLIB_FRAME_SIZE);
  SFIFO_TEST (!vec_len (dio_ctx->held_buffers) && !(wrk->flags & SESSION_WRK_F_DIO_RX_PENDING),
	      "frame free excludes every retained buffer and clears pending state");
  SFIFO_TEST (session_dio_rx_acquire (&s, &batch) == VLIB_FRAME_SIZE * 8 &&
		batch.n_segments == VLIB_FRAME_SIZE,
	      "acquire a full frame without entering copy mode");
  session_dio_rx_release (&batch);
  SFIFO_TEST (dio_ctx->n_segs == initial_n_segs, "release a full frame of deferred buffers");
  SFIFO_TEST (f->async_state->needs_rebase, "frame acquisition defers normal chunk rebase");
  n_alloc = vlib_buffer_alloc (vm, buffer_indices, 1);
  SFIFO_TEST (n_alloc == 1, "allocate copy-mode fallback buffer");
  b0 = vlib_get_buffer (vm, buffer_indices[0]);
  vlib_buffer_reset (b0);
  b0->current_length = 8;
  clib_memcpy_fast (vlib_buffer_get_current (b0), data, 8);
  b0->ref_count = 2;
  SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, b0, 1, &enqueued) && enqueued == 8 &&
		svm_fifo_n_async_segments (f) == 1 && f->async_state->needs_rebase &&
		!vec_len (dio_ctx->held_buffers),
	      "shared buffer after acquisition is copied, not retained");
  SFIFO_TEST (session_dio_rx_acquire (&s, &batch) == 8 && batch.n_segments == 1 &&
		!clib_memcmp (batch.segments->data, data, 8),
	      "acquire copied bytes");
  session_dio_rx_release (&batch);
  svm_fifo_seal_async (f);
  SFIFO_TEST (!f->async_state->needs_rebase && f_start_cptr (f)->start_byte == f->shr->tail,
	      "seal prepares chunks after acquisition");
  SFIFO_TEST (svm_fifo_enqueue (f, 8, data) == 8 && svm_fifo_dequeue (f, 8, output) == 8 &&
		!clib_memcmp (output, data, 8),
	      "normal fifo IO works after deferred fallback");
  b0->ref_count = 1;
  vlib_buffer_free (vm, buffer_indices, 1);
  ft_fifo_free (fs, f);
  f = fifo_prepare_rx (fs, 65);
  s.rx_fifo = f;

  n_alloc = vlib_buffer_alloc (vm, buffer_indices, 1);
  SFIFO_TEST (n_alloc == 1, "allocate shared-root fallback buffer");
  b0 = vlib_get_buffer (vm, buffer_indices[0]);
  vlib_buffer_reset (b0);
  b0->current_length = 8;
  b0->ref_count = 2;
  SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, b0, 1, &enqueued) && enqueued == 8 &&
		svm_fifo_n_async_segments (f) == 1 &&
		svm_fifo_async_segment_is_fifo_owned (f->async_state->head),
	      "shared buffer metadata stays out of the intrusive list");
  SFIFO_TEST (session_dio_rx_discard (&s) == 8 && !svm_fifo_n_async_segments (f),
	      "discard copied bytes");
  b0->ref_count = 1;
  s.flags |= SESSION_F_APP_CLOSED;
  SFIFO_TEST (!session_dio_rx_enqueue_or_seal (&s, &tc, b0, 1, &enqueued) &&
		!svm_fifo_n_async_segments (f) && !vec_len (dio_ctx->held_buffers) &&
		dio_ctx->n_segs == initial_n_segs,
	      "late receive after app close retains no packet buffers");
  SFIFO_TEST (svm_fifo_enqueue (f, 8, data) == 8 && svm_fifo_dequeue (f, 8, output) == 8 &&
		!clib_memcmp (output, data, 8),
	      "late receive after app close uses ordinary fifo chunks");
  s.flags &= ~SESSION_F_APP_CLOSED;
  vlib_buffer_free (vm, buffer_indices, 1);

  n_alloc = vlib_buffer_alloc (vm, buffer_indices, ARRAY_LEN (buffer_indices));
  SFIFO_TEST (n_alloc == ARRAY_LEN (buffer_indices), "allocate shared-chain fallback buffers");
  b0 = vlib_get_buffer (vm, buffer_indices[0]);
  b1 = vlib_get_buffer (vm, buffer_indices[1]);
  vlib_buffer_reset (b0);
  vlib_buffer_reset (b1);
  b0->current_length = b1->current_length = 8;
  b0->flags |= VLIB_BUFFER_NEXT_PRESENT;
  b0->next_buffer = buffer_indices[1];
  clib_memcpy_fast (vlib_buffer_get_current (b0), data, 8);
  clib_memcpy_fast (vlib_buffer_get_current (b1), data + 8, 8);
  b1->ref_count = 2;
  {
    uword seg_mem = fifo_segment_free_bytes (fs) + fifo_segment_fl_chunk_bytes (fs);

    SFIFO_TEST (session_dio_rx_enqueue_or_seal (&s, &tc, b0, 1, &enqueued) && enqueued == 16 &&
		  svm_fifo_n_async_segments (f) == 1 &&
		  svm_fifo_async_segment_is_fifo_owned (f->async_state->head) &&
		  f->async_state->head->len == 16,
		"shared chain is copied into one fifo-owned segment");
    SFIFO_TEST (session_dio_rx_flush (&s) == 16 && !svm_fifo_n_async_segments (f) &&
		  dio_ctx->n_segs == initial_n_segs &&
		  fifo_segment_free_bytes (fs) + fifo_segment_fl_chunk_bytes (fs) == seg_mem,
		"flush materializes copied bytes and frees their storage");
  }
  SFIFO_TEST (svm_fifo_dequeue (f, 16, output) == 16 && !clib_memcmp (output, data, 16),
	      "read flushed copies");
  b1->ref_count = 1;
  vlib_buffer_free (vm, buffer_indices, 1);

  seg = (svm_fifo_async_seg_t) {
    .data = data,
    .len = 8,
    .opaque = SVM_FIFO_ASYNC_OPAQUE_INVALID,
  };
  SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == 8, "stage prefix for session flush");
  dio_ctx->n_segs++;
  {
    fs_sptr_t old_start = f->shr->start_chunk;
    SFIFO_TEST (session_dio_rx_flush (&s) == 8 && dio_ctx->n_segs == initial_n_segs &&
		  f->shr->start_chunk == old_start,
		"session flush reuses empty normal chunks");
  }
  SFIFO_TEST (svm_fifo_dequeue (f, 8, output) == 8 && !clib_memcmp (output, data, 8),
	      "read flushed bytes");

  ft_fifo_free (fs, f);
  f = fifo_prepare_rx (fs, 1 << 20);
  {
    uword max_byte_index = fs->h->max_byte_index;
    u32 fail_len = f_chunk_end (f_end_cptr (f)) + fs->h->n_cached_bytes + 1;
    u8 *failure_data = 0;
    u32 old_head = f->shr->head, old_tail = f->shr->tail;
    fs_sptr_t old_start = f->shr->start_chunk;

    SFIFO_TEST (fail_len + 1 <= (1U << fs->h->max_log2_fifo_size),
		"room for materialization allocation failure test");
    vec_validate (failure_data, fail_len - 1);
    svm_fifo_set_size (f, fail_len + 1);
    seg = (svm_fifo_async_seg_t) {
      .data = failure_data,
      .len = fail_len,
      .opaque = SVM_FIFO_ASYNC_OPAQUE_INVALID,
    };
    SFIFO_TEST (svm_fifo_enqueue_async_segment (f, &seg) == fail_len,
		"stage data before failed materialization");
    fs->h->max_byte_index = clib_atomic_load_relax_n (&fs->h->byte_index) + 1;
    rv = svm_fifo_commit_async_segments (f, &acquired, &n_acquired);
    fs->h->max_byte_index = max_byte_index;
    SFIFO_TEST (rv == SVM_FIFO_EGROW && f->shr->head == old_head &&
		  f->shr->tail == old_tail + fail_len && svm_fifo_n_async_segments (f) == 1 &&
		  !f->async_state->sealed,
		"failed materialization preserves buffer ownership");
    SFIFO_TEST (svm_fifo_commit_async_segments (f, &acquired, &n_acquired) == fail_len &&
		  n_acquired == 1 && f->shr->start_chunk == old_start,
		"retry materialization extends the empty normal chain");
    SFIFO_TEST (svm_fifo_dequeue (f, 8, output) == 8, "materialized data remains readable");
    vec_free (failure_data);
  }
  ft_fifo_free (fs, f);

  /* Head and tail chunks of fifos with only the anchor never point to it, whether async prefixes
   * are acquired or copied */
  {
    uword rsv = fs->h->n_first_rsv_bytes;
    u32 n_bytes = 8192;

    for (i = 0; i < n_bytes; i++)
      large_data[i] = i;
    seg = (svm_fifo_async_seg_t) {
      .data = data,
      .len = 8,
      .opaque = SVM_FIFO_ASYNC_OPAQUE_INVALID,
    };
    seg2 = seg;
    seg2.data = data + 8;

    for (seal = 0; seal < 2; seal++)
      {
	f = fifo_alloc_no_chunks (fs, n_bytes);
	svm_fifo_init_ooo_lookup (f, 1 /* deq ooo */);
	svm_fifo_init_ooo_lookup (f, 0 /* enq ooo */);
	SFIFO_TEST (svm_fifo_n_chunks (f) == 0 &&
		      fs->h->n_first_rsv_bytes == rsv + FS_FIRST_CHUNK_RSV,
		    "fifo without chunks reserves its first, seal %u", seal);
	SFIFO_TEST (svm_fifo_prepare_async (f) == 0 &&
		      svm_fifo_enqueue_async_segment (f, &seg) == 8,
		    "stage prefix of fifo without chunks, seal %u", seal);
	if (seal)
	  svm_fifo_seal_async (f);
	SFIFO_TEST (svm_fifo_acquire_async_segments (f, &acquired, &n_acquired) == 8 &&
		      n_acquired == 1 && acquired->data == data,
		    "acquire prefix of fifo without chunks, seal %u", seal);
	svm_fifo_seal_async (f);
	SFIFO_TEST (!f->shr->head_chunk && !f->shr->tail_chunk && svm_fifo_n_chunks (f) == 0,
		    "fifo still has no chunks after the acquire, seal %u", seal);
	SFIFO_TEST (svm_fifo_enqueue (f, 8, data + 8) == 8 && svm_fifo_n_chunks (f) == 1 &&
		      fs->h->n_first_rsv_bytes == rsv,
		    "normal write allocates the first chunk, seal %u", seal);
	SFIFO_TEST (svm_fifo_dequeue (f, 8, output) == 8 && !clib_memcmp (output, data + 8, 8) &&
		      svm_fifo_is_sane (f),
		    "read normal write after the acquired prefix, seal %u", seal);
	ft_fifo_free (fs, f);
	SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "acquired fifo released its reservation once");

	f = fifo_alloc_no_chunks (fs, n_bytes);
	svm_fifo_init_ooo_lookup (f, 1 /* deq ooo */);
	svm_fifo_init_ooo_lookup (f, 0 /* enq ooo */);
	SFIFO_TEST (svm_fifo_prepare_async (f) == 0 &&
		      svm_fifo_enqueue_async_segment (f, &seg) == 8 &&
		      svm_fifo_enqueue_async_segment (f, &seg2) == 8,
		    "stage prefix to copy into chunks, seal %u", seal);
	if (seal)
	  svm_fifo_seal_async (f);
	SFIFO_TEST (svm_fifo_commit_async_segments (f, &acquired, &n_acquired) == 16 &&
		      n_acquired == 2 && svm_fifo_is_sane (f),
		    "copy prefix of fifo without chunks into chunks, seal %u", seal);
	SFIFO_TEST (f->shr->head_chunk && f_head_cptr (f)->length && f->shr->tail_chunk &&
		      f_tail_cptr (f)->length,
		    "head and tail chunks hold the copied prefix, seal %u", seal);
	SFIFO_TEST (svm_fifo_dequeue (f, 16, output) == 16 && !clib_memcmp (output, data, 16) &&
		      fs->h->n_first_rsv_bytes == rsv && svm_fifo_is_sane (f),
		    "read copied prefix, first read releases the reservation, seal %u", seal);
	SFIFO_TEST (svm_fifo_enqueue (f, n_bytes, large_data) == n_bytes &&
		      svm_fifo_dequeue (f, n_bytes, large_output) == n_bytes &&
		      !clib_memcmp (large_output, large_data, n_bytes) && svm_fifo_is_sane (f),
		    "normal data after the copied prefix, seal %u", seal);
	ft_fifo_free (fs, f);
	SFIFO_TEST (fs->h->n_first_rsv_bytes == rsv, "copied fifo released its reservation once");
      }
  }
  ft_fifo_segment_free (fsm, fs);

  return 0;
}

static clib_error_t *
svm_fifo_test (vlib_main_t * vm, unformat_input_t * input,
	       vlib_cli_command_t * cmd_arg)
{
  int res = 0;
  char *str;

  clib_warning ("high mem %lu", HIGH_SEGMENT_BASEVA);
  fifo_segment_main_init (&segment_main, HIGH_SEGMENT_BASEVA);
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "fifo1"))
	res = sfifo_test_fifo1 (vm, input);
      else if (unformat (input, "fifo2"))
	res = sfifo_test_fifo2 (vm);
      else if (unformat (input, "fifo3"))
	res = sfifo_test_fifo3 (vm, input);
      else if (unformat (input, "fifo4"))
	res = sfifo_test_fifo4 (vm, input);
      else if (unformat (input, "fifo5"))
	res = sfifo_test_fifo5 (vm, input);
      else if (unformat (input, "fifo6"))
	res = sfifo_test_fifo6 (vm, input);
      else if (unformat (input, "fifo7"))
	res = sfifo_test_fifo7 (vm, input);
      else if (unformat (input, "async"))
	res = sfifo_test_fifo_async (vm);
      else if (unformat (input, "large"))
	res = sfifo_test_fifo_large (vm, input);
      else if (unformat (input, "replay"))
	res = sfifo_test_fifo_replay (vm, input);
      else if (unformat (input, "grow"))
	res = sfifo_test_fifo_grow (vm, input);
      else if (unformat (input, "shrink"))
	res = sfifo_test_fifo_shrink (vm, input);
      else if (unformat (input, "reservation"))
	res = sfifo_test_fifo_reservation (vm, input);
      else if (unformat (input, "indirect"))
	res = sfifo_test_fifo_indirect (vm, input);
      else if (unformat (input, "zero"))
	res = sfifo_test_fifo_make_rcv_wnd_zero (vm, input);
      else if (unformat (input, "ooo-segs"))
	res = sfifo_test_fifo_ooo_segs (vm, input);
      else if (unformat (input, "ooo-list"))
	res = sfifo_test_fifo_ooo_list (vm, input);
      else if (unformat (input, "ooo-info"))
	res = sfifo_test_fifo_ooo_info (vm, input);
      else if (unformat (input, "clone"))
	res = sfifo_test_fifo_clone (vm, input);
      else if (unformat (input, "first-chunk"))
	res = sfifo_test_fifo_first_chunk (vm, input);
      else if (unformat (input, "min-alloc"))
	res = sfifo_test_fifo_min_alloc (vm, input);
      else if (unformat (input, "segment"))
	res = sfifo_test_fifo_segment (vm, input);
      else if (unformat (input, "all"))
	{
	  if ((res = sfifo_test_fifo1 (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo2 (vm)))
	    goto done;

	  /*
	   * Run a number of fifo3 configs
	   */
	  str = "nsegs 10 overlap seed 123";
	  unformat_init_cstring (input, str);
	  if ((res = sfifo_test_fifo3 (vm, input)))
	    goto done;
	  unformat_free (input);

	  str = "nsegs 10 overlap seed 123 in-seq-all";
	  unformat_init_cstring (input, str);
	  if ((res = sfifo_test_fifo3 (vm, input)))
	    goto done;
	  unformat_free (input);

	  str = "nsegs 10 overlap seed 123 initial-offset 3917";
	  unformat_init_cstring (input, str);
	  if ((res = sfifo_test_fifo3 (vm, input)))
	    goto done;
	  unformat_free (input);

	  str = "nsegs 10 overlap seed 123 initial-offset 3917 drop";
	  unformat_init_cstring (input, str);
	  if ((res = sfifo_test_fifo3 (vm, input)))
	    goto done;
	  unformat_free (input);

	  str = "nsegs 10 seed 123 initial-offset 3917 drop no-randomize";
	  unformat_init_cstring (input, str);
	  if ((res = sfifo_test_fifo3 (vm, input)))
	    goto done;
	  unformat_free (input);

	  if ((res = sfifo_test_fifo4 (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo5 (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo6 (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo7 (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_async (vm)))
	    goto done;

	  if ((res = sfifo_test_fifo_grow (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_shrink (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_reservation (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_indirect (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_make_rcv_wnd_zero (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_ooo_segs (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_ooo_list (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_ooo_info (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_clone (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_first_chunk (vm, input)))
	    goto done;

	  if ((res = sfifo_test_fifo_min_alloc (vm, input)))
	    goto done;

	  str = "all";
	  unformat_init_cstring (input, str);
	  if ((res = sfifo_test_fifo_segment (vm, input)))
	    goto done;
	}
      else
	{
	  vlib_cli_output (vm, "unknown input `%U'", format_unformat_error,
			   input);
	  res = -1;
	  goto done;
	}

    }

done:
  if (res)
    return clib_error_return (0, "svm fifo unit test failed");

  vlib_cli_output (vm, "SUCCESS");
  return 0;
}

VLIB_CLI_COMMAND (svm_fifo_test_command, static) = {
  .path = "test svm fifo",
  .short_help = "internal svm fifo unit tests",
  .function = svm_fifo_test,
};
