/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#include <vnet/vnet.h>
#include <vnet/interface_funcs.h>
#include <vlib/trace_funcs.h>
#include <vppinfra/mem.h>
#include <pthread.h>

#define PCAP_TEST_HEAP_BYTES  (64 << 10)
#define PCAP_TEST_MAX_FILLERS 4096

typedef enum
{
  PCAP_TEST_DATA,
  PCAP_TEST_PLACEHOLDER,
  PCAP_TEST_LOCK,
  PCAP_TEST_FILENAME,
  PCAP_TEST_N_CASES,
} pcap_allocation_case_t;

static const char *const pcap_allocation_case_names[] = {
  "data",
  "placeholder",
  "lock",
  "filename",
};

/* A failed one-byte allocation proves that larger resources cannot fit.
 * Keep bookkeeping on the stack so exhaustion does not grow another vector. */
static int
pcap_test_fill_heap (void **fillers, uword *n_fillers)
{
  while (*n_fillers < PCAP_TEST_MAX_FILLERS)
    {
      void *p = clib_mem_alloc_aligned_or_null (1, VEC_MIN_ALIGN);
      if (p == 0)
	return 1;
      fillers[(*n_fillers)++] = p;
    }
  return 0;
}

static void
pcap_test_release_fillers (void **fillers, uword *n_fillers)
{
  while (*n_fillers)
    clib_mem_free (fillers[--*n_fillers]);
}

#define PCAP_TEST_CHECK(condition, message)                                                        \
  do                                                                                               \
    {                                                                                              \
      if (!(condition))                                                                            \
	{                                                                                          \
	  failure = message;                                                                       \
	  goto done;                                                                               \
	}                                                                                          \
    }                                                                                              \
  while (0)

/* This helper returns static text, never an allocating clib_error_t.
 * Its caller restores the ordinary heap before formatting any result. */
static const char *
pcap_test_allocation_case (clib_mem_heap_t *heap, pcap_allocation_case_t test_case)
{
  vnet_pcap_t *pp = &vnet_get_main ()->pcap;
  pcap_main_t *pm = &pp->pcap_main;
  vnet_pcap_t before;
  vnet_pcap_dispatch_trace_args_t a = {
    .rx_enable = 1,
    .packets_to_capture = 1,
    .max_bytes_per_pkt = 512,
    .free_data = 1,
    .drop_err = ~0,
  };
  vnet_pcap_dispatch_trace_args_t off = { .free_data = 1 };
  vec_attr_t attr = { .elt_sz = 1 };
  void *fillers[PCAP_TEST_MAX_FILLERS];
  uword n_fillers = 0;
  uword initial_free = clib_mem_get_heap_free_space (heap);
  uword free_before_failure;
  const uword budget = sizeof (pcap_packet_header_t) + 512;
  const char *failure = 0;
  u8 *spare = 0, *probe = 0, *old_placeholder;
  clib_spinlock_t old_lock, recovered_lock;
  int rv;

  /* Disabled retained state makes rollback observable, including ownership.
   * Everything here belongs to the current private heap. */
  clib_memset (pp, 0, sizeof (*pp));
  pp->pcap_sw_if_index = 37;
  pp->max_bytes_per_pkt = 1515;
  pp->filter_classify_table_index = 42;
  pm->n_packets_to_capture = 19;
  pm->n_packets_captured = 2;
  pm->file_descriptor = -1;
  pm->pcap_data = _vec_alloc_internal_or_null (32, &attr);
  PCAP_TEST_CHECK (pm->pcap_data != 0, "fixture data allocation failed");
  clib_memset (pm->pcap_data, 0xa5, 32);
  pm->file_name = _vec_alloc_internal_or_null (16, &attr);
  PCAP_TEST_CHECK (pm->file_name != 0, "fixture filename allocation failed");
  clib_memcpy_fast (pm->file_name, "prior.pcap", sizeof ("prior.pcap"));

  if (test_case != PCAP_TEST_FILENAME)
    {
      a.filename = _vec_alloc_internal_or_null (16, &attr);
      PCAP_TEST_CHECK (a.filename != 0, "argument filename allocation failed");
      clib_memcpy_fast (a.filename, "next.pcap", sizeof ("next.pcap"));
    }
  if (test_case != PCAP_TEST_PLACEHOLDER)
    {
      attr.align = CLIB_CACHE_LINE_BYTES;
      vnet_trace_placeholder = _vec_alloc_internal_or_null (2049, &attr);
      attr.align = 0;
      PCAP_TEST_CHECK (vnet_trace_placeholder != 0, "fixture placeholder allocation failed");
    }
  if (test_case != PCAP_TEST_LOCK)
    {
      pm->lock = clib_mem_alloc_aligned_or_null (CLIB_CACHE_LINE_BYTES, CLIB_CACHE_LINE_BYTES);
      PCAP_TEST_CHECK (pm->lock != 0, "fixture lock allocation failed");
      clib_memset (pm->lock, 0, CLIB_CACHE_LINE_BYTES);
    }

  /* Releasing the same vector layout admits temporary data, but not the
   * larger placeholder. This tests rollback after an allocation succeeds. */
  if (test_case == PCAP_TEST_PLACEHOLDER)
    {
      a.preallocate_data = 1;
      spare = _vec_alloc_internal_or_null (budget, &attr);
      PCAP_TEST_CHECK (spare != 0, "sacrificial vector allocation failed");
    }
  else if (test_case == PCAP_TEST_DATA)
    {
      a.preallocate_data = 1;
      a.packets_to_capture = 1024;
    }

  if (test_case != PCAP_TEST_DATA)
    {
      PCAP_TEST_CHECK (pcap_test_fill_heap (fillers, &n_fillers),
		       "stack filler limit reached before heap exhaustion");
      if (test_case == PCAP_TEST_PLACEHOLDER)
	{
	  vec_free (spare);
	  probe = _vec_alloc_internal_or_null (budget, &attr);
	  PCAP_TEST_CHECK (probe != 0, "temporary data does not fit the released vector");
	  vec_free (probe);
	  attr.align = CLIB_CACHE_LINE_BYTES;
	  probe = _vec_alloc_internal_or_null (2049, &attr);
	  attr.align = 0;
	  PCAP_TEST_CHECK (probe == 0, "placeholder unexpectedly fits exhausted heap");
	}
    }

  old_placeholder = vnet_trace_placeholder;
  old_lock = pm->lock;
  clib_memcpy_fast (&before, pp, sizeof (before));
  free_before_failure = clib_mem_get_heap_free_space (heap);

  /* Repeating the actual configure call detects partial state and leaks.
   * No logging or fatal allocation is allowed while the heap is exhausted. */
  for (int attempt = 0; attempt < 2; attempt++)
    {
      u8 *input_filename = a.filename;
      rv = vnet_pcap_dispatch_trace_configure (&a);
      PCAP_TEST_CHECK (rv == VNET_API_ERROR_LIMIT_EXCEEDED,
		       "configure did not return the allocation error");
      PCAP_TEST_CHECK (memcmp (&before, pp, sizeof (before)) == 0,
		       "failed configure changed capture state");
      PCAP_TEST_CHECK (vnet_trace_placeholder == old_placeholder,
		       "failed configure changed global placeholder");
      PCAP_TEST_CHECK (a.filename == input_filename, "failed configure consumed caller filename");
      PCAP_TEST_CHECK (clib_mem_get_heap_free_space (heap) == free_before_failure,
		       "failed configure leaked temporary allocations");
      for (uword i = 0; i < 32; i++)
	PCAP_TEST_CHECK (pm->pcap_data[i] == 0xa5,
			 "failed configure changed retained packet bytes");
    }

  /* The same process must recover without resetting capture globals.
   * A smaller valid request distinguishes allocator OOM from size rejection. */
  pcap_test_release_fillers (fillers, &n_fillers);
  a.packets_to_capture = 1;
  a.preallocate_data = 1;
  rv = vnet_pcap_dispatch_trace_configure (&a);
  PCAP_TEST_CHECK (rv == 0, "configure did not recover after OOM");
  PCAP_TEST_CHECK (a.filename == 0, "successful configure did not transfer filename");
  PCAP_TEST_CHECK (pp->pcap_rx_enable && !pp->pcap_tx_enable && !pp->pcap_drop_enable &&
		     pm->file_name && pm->lock && pm->pcap_data && vec_len (pm->pcap_data) == 0 &&
		     vec_max_bytes (pm->pcap_data) >= budget,
		   "recovered capture has incomplete resources");
  PCAP_TEST_CHECK (old_lock == 0 || pm->lock == old_lock, "configure replaced an existing lock");
  recovered_lock = pm->lock;

  /* Reusing retained storage must not need another allocation.
   * Exhaustion makes accidental replacement fail instead of going unnoticed. */
  off.free_data = 0;
  u8 *retained_data = pm->pcap_data;
  rv = vnet_pcap_dispatch_trace_configure (&off);
  PCAP_TEST_CHECK (rv == VNET_API_ERROR_NO_SUCH_ENTRY && pm->pcap_data == retained_data &&
		     pm->file_name == 0,
		   "stop discarded storage requested for reuse");
  a.free_data = 0;
  a.filename = _vec_alloc_internal_or_null (16, &attr);
  PCAP_TEST_CHECK (a.filename != 0, "reuse filename allocation failed");
  clib_memcpy_fast (a.filename, "reuse.pcap", sizeof ("reuse.pcap"));
  PCAP_TEST_CHECK (pcap_test_fill_heap (fillers, &n_fillers),
		   "cannot exhaust heap before retained buffer reuse");
  rv = vnet_pcap_dispatch_trace_configure (&a);
  PCAP_TEST_CHECK (rv == 0 && a.filename == 0 && pm->pcap_data == retained_data &&
		     pm->lock == recovered_lock,
		   "retained capture storage could not be reused at OOM");
  pcap_test_release_fillers (fillers, &n_fillers);
  off.free_data = 1;

  /* Empty captures still own filename and optional data allocations.
   * Repeating start/stop also proves that the prepared lock is reused. */
  for (int cycle = 0; cycle < 2; cycle++)
    {
      rv = vnet_pcap_dispatch_trace_configure (&off);
      PCAP_TEST_CHECK (rv == VNET_API_ERROR_NO_SUCH_ENTRY,
		       "empty stop returned an unexpected result");
      PCAP_TEST_CHECK (!pp->pcap_rx_enable && !pp->pcap_tx_enable && !pp->pcap_drop_enable &&
			 pm->file_name == 0 && pm->pcap_data == 0 && pm->lock == recovered_lock,
		       "empty stop did not release its owned resources");
      if (cycle == 0)
	{
	  rv = vnet_pcap_dispatch_trace_configure (&a);
	  PCAP_TEST_CHECK (rv == 0, "restart after empty stop failed");
	  PCAP_TEST_CHECK (pm->lock == recovered_lock, "restart replaced the retained lock");
	}
    }

done:
  /* Default-heap vectors must be freed before restoring the ordinary heap.
   * Clear every borrowed global before the private heap can be destroyed. */
  pcap_test_release_fillers (fillers, &n_fillers);
  vec_free (spare);
  vec_free (probe);
  vec_free (a.filename);
  vec_free (pm->pcap_data);
  vec_free (pm->file_name);
  clib_spinlock_free (&pm->lock);
  vec_free (vnet_trace_placeholder);
  clib_memset (pp, 0, sizeof (*pp));
  if (failure == 0 && clib_mem_get_heap_free_space (heap) != initial_free)
    failure = "test case left allocations in the private heap";
  return failure;
}

#undef PCAP_TEST_CHECK

static clib_error_t *
test_pcap_allocation_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vnet_pcap_t *pp = &vnet_get_main ()->pcap;
  vnet_pcap_t saved;
  u8 *saved_placeholder;
  clib_mem_heap_t *heap, *saved_heap;
  const char *failure = 0;
  pcap_allocation_case_t test_case;

  heap = clib_mem_create_heap (0, PCAP_TEST_HEAP_BYTES, 1, "pcap allocation regression");
  if (heap == 0)
    return clib_error_return (0, "cannot create private pcap test heap");

  /* Workers must never observe the temporary globals or the private heap.
   * The barrier also permits restoring an already active capture unchanged. */
  vlib_worker_thread_barrier_sync (vm);
  clib_memcpy_fast (&saved, pp, sizeof (saved));
  saved_placeholder = vnet_trace_placeholder;
  clib_memset (pp, 0, sizeof (*pp));
  vnet_trace_placeholder = 0;
  saved_heap = clib_mem_set_heap (heap);

  for (test_case = 0; test_case < PCAP_TEST_N_CASES; test_case++)
    {
      failure = pcap_test_allocation_case (heap, test_case);
      if (failure)
	break;
    }

  clib_mem_set_heap (saved_heap);
  clib_memcpy_fast (pp, &saved, sizeof (*pp));
  vnet_trace_placeholder = saved_placeholder;
  clib_mem_destroy_heap (heap);
  vlib_worker_thread_barrier_release (vm);

  if (failure)
    return clib_error_return (0, "pcap allocation %s: %s", pcap_allocation_case_names[test_case],
			      failure);
  vlib_cli_output (vm, "pcap allocation: all 4 OOM stages and recovery passed");
  return 0;
}

VLIB_CLI_COMMAND (test_pcap_allocation_command, static) = {
  .path = "test pcap allocation",
  .short_help = "test pcap allocation",
  .handler = test_pcap_allocation_command_fn,
};

#define PCAP_CAPACITY_THREADS  4
#define PCAP_CAPACITY_ATTEMPTS 1000
#define PCAP_CAPACITY_PACKETS  17
#define PCAP_CAPACITY_PAYLOAD  64

typedef struct
{
  vlib_main_t vm;
  pcap_main_t *pm;
  pthread_barrier_t *barrier;
  int *launch;
  u32 buffer_index;
  int barrier_error;
} pcap_capacity_thread_t;

/* Threads read the immutable buffer and update their own clock.
 * Preallocation keeps allocator operations on the main thread. */
static void *
pcap_capacity_thread_fn (void *arg)
{
  pcap_capacity_thread_t *t = arg;
  int launch, rv;

  /* Do not enter the barrier until all pthread_create calls have succeeded.
   * An aborted launch must leave every created thread joinable. */
  while ((launch = __atomic_load_n (t->launch, __ATOMIC_ACQUIRE)) == 0)
    CLIB_PAUSE ();
  if (launch < 0)
    return 0;

  os_set_thread_index (t->vm.thread_index);
  t->vm.clib_time.last_cpu_time = clib_cpu_time_now ();
  t->vm.clib_time.last_verify_cpu_time = t->vm.clib_time.last_cpu_time;
  for (int i = 0; i < PCAP_CAPACITY_ATTEMPTS; i++)
    {
      /* Synchronize through the final free slot: one fast producer must not
       * fill the capture before the other producers get scheduled. */
      if (i <= PCAP_CAPACITY_PACKETS / PCAP_CAPACITY_THREADS)
	{
	  rv = pthread_barrier_wait (t->barrier);
	  if (rv != 0 && rv != PTHREAD_BARRIER_SERIAL_THREAD)
	    {
	      t->barrier_error = rv;
	      return 0;
	    }
	}
      pcap_add_buffer (t->pm, &t->vm, t->buffer_index, PCAP_CAPACITY_PAYLOAD);
    }
  return 0;
}

/* Parsing actual records checks both serialization and the copy operation.
 * Expected records are independent of thread scheduling and timestamps. */
static int
pcap_capacity_records_valid (pcap_main_t *pm, const u8 *payload)
{
  const uword record_size = sizeof (pcap_packet_header_t) + PCAP_CAPACITY_PAYLOAD;

  if (pm->n_packets_captured != PCAP_CAPACITY_PACKETS ||
      vec_len (pm->pcap_data) != PCAP_CAPACITY_PACKETS * record_size)
    return 0;
  for (uword i = 0; i < PCAP_CAPACITY_PACKETS; i++)
    {
      pcap_packet_header_t *h = (void *) (pm->pcap_data + i * record_size);
      if (h->n_packet_bytes_stored_in_file != PCAP_CAPACITY_PAYLOAD ||
	  h->n_bytes_in_packet != PCAP_CAPACITY_PAYLOAD ||
	  memcmp (h->data, payload, PCAP_CAPACITY_PAYLOAD))
	return 0;
    }
  return 1;
}

#define PCAP_CAPACITY_CHECK(condition, message)                                                    \
  do                                                                                               \
    {                                                                                              \
      if (!(condition))                                                                            \
	{                                                                                          \
	  failure = message;                                                                       \
	  goto done;                                                                               \
	}                                                                                          \
    }                                                                                              \
  while (0)

/* A real allocator failure must preserve records captured before lazy growth.
 * The supplied buffer stays owned by the main thread and is only read here. */
static const char *
pcap_test_packet_oom (vlib_main_t *vm, u32 buffer_index)
{
  const uword record_size = sizeof (pcap_packet_header_t) + PCAP_CAPACITY_PAYLOAD;
  pcap_main_t pm = { .n_packets_to_capture = 2 };
  clib_mem_heap_t *heap, *saved_heap;
  vlib_buffer_t *b = vlib_get_buffer (vm, buffer_index);
  void *fillers[PCAP_TEST_MAX_FILLERS];
  u8 first_record[sizeof (pcap_packet_header_t) + PCAP_CAPACITY_PAYLOAD];
  u8 *original_data = 0;
  uword n_fillers = 0, capacity, free_before_failure, initial_free;
  const char *failure = 0;

  heap = clib_mem_create_heap (0, PCAP_TEST_HEAP_BYTES, 1, "pcap packet OOM regression");
  if (heap == 0)
    return "cannot create private packet-path heap";
  saved_heap = clib_mem_set_heap (heap);
  initial_free = clib_mem_get_heap_free_space (heap);

  pm.lock = clib_mem_alloc_aligned_or_null (CLIB_CACHE_LINE_BYTES, CLIB_CACHE_LINE_BYTES);
  PCAP_CAPACITY_CHECK (pm.lock != 0, "cannot allocate private packet lock");
  clib_memset (pm.lock, 0, CLIB_CACHE_LINE_BYTES);
  PCAP_CAPACITY_CHECK (pcap_data_reserve (&pm, record_size, record_size),
		       "cannot reserve the first private packet record");
  original_data = pm.pcap_data;
  capacity = vec_max_bytes (pm.pcap_data);
  PCAP_CAPACITY_CHECK (capacity < 2 * record_size,
		       "packet OOM fixture already fits the second record");
  pcap_add_buffer (&pm, vm, buffer_index, PCAP_CAPACITY_PAYLOAD);
  PCAP_CAPACITY_CHECK (pm.n_packets_captured == 1 && vec_len (pm.pcap_data) == record_size,
		       "first private packet append failed");
  clib_memcpy_fast (first_record, pm.pcap_data, record_size);

  /* The second append must grow, and even a one-byte allocation now fails.
   * Preserve the complete first header and payload, including its timestamp. */
  PCAP_CAPACITY_CHECK (pcap_test_fill_heap (fillers, &n_fillers),
		       "packet-path heap did not reach actual allocator OOM");
  free_before_failure = clib_mem_get_heap_free_space (heap);
  pcap_add_buffer (&pm, vm, buffer_index, PCAP_CAPACITY_PAYLOAD);
  PCAP_CAPACITY_CHECK (pm.n_packets_captured == 1 && vec_len (pm.pcap_data) == record_size &&
			 pm.pcap_data == original_data &&
			 vec_max_bytes (pm.pcap_data) == capacity &&
			 memcmp (pm.pcap_data, first_record, record_size) == 0,
		       "packet-path OOM changed an existing record");
  PCAP_CAPACITY_CHECK (!CLIB_SPINLOCK_IS_LOCKED (&pm.lock),
		       "packet-path OOM left the capture lock held");
  PCAP_CAPACITY_CHECK (clib_mem_get_heap_free_space (heap) == free_before_failure,
		       "packet-path OOM leaked a temporary allocation");

  /* The same packet must become capturable once memory is available again.
   * No configure/reset call should be needed to resume the lazy capture. */
  pcap_test_release_fillers (fillers, &n_fillers);
  pcap_add_buffer (&pm, vm, buffer_index, PCAP_CAPACITY_PAYLOAD);
  PCAP_CAPACITY_CHECK (pm.n_packets_captured == 2 && vec_len (pm.pcap_data) == 2 * record_size &&
			 memcmp (pm.pcap_data, first_record, record_size) == 0,
		       "packet-path capture did not recover after OOM");
  for (uword i = 0; i < 2; i++)
    {
      pcap_packet_header_t *h = (void *) (pm.pcap_data + i * record_size);
      PCAP_CAPACITY_CHECK (h->n_packet_bytes_stored_in_file == PCAP_CAPACITY_PAYLOAD &&
			     h->n_bytes_in_packet == PCAP_CAPACITY_PAYLOAD &&
			     memcmp (h->data, b->data, PCAP_CAPACITY_PAYLOAD) == 0,
			   "recovered packet-path capture contains an invalid record");
    }

done:
  /* Private default-heap allocations must be freed while it is still current.
   * Only static failure text may escape this scope into the caller's heap. */
  pcap_test_release_fillers (fillers, &n_fillers);
  vec_free (pm.pcap_data);
  clib_spinlock_free (&pm.lock);
  if (failure == 0 && clib_mem_get_heap_free_space (heap) != initial_free)
    failure = "packet-path test left allocations in the private heap";
  clib_mem_set_heap (saved_heap);
  clib_mem_destroy_heap (heap);
  return failure;
}

static clib_error_t *
test_pcap_capacity_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  const uword record_size = sizeof (pcap_packet_header_t) + PCAP_CAPACITY_PAYLOAD;
  const uword limit = PCAP_CAPACITY_PACKETS * record_size;
  pcap_main_t pm = { .n_packets_to_capture = PCAP_CAPACITY_PACKETS };
  pcap_capacity_thread_t *workers = 0;
  pthread_t threads[PCAP_CAPACITY_THREADS];
  pthread_barrier_t barrier;
  int barrier_initialized = 0, launch = 0, n_threads = 0;
  int buffer_allocated = 0, rv;
  u32 buffer_index = 0;
  vlib_buffer_t *b = 0;
  u8 *original_data = 0, *padding;
  uword capacity;
  const char *failure = 0;

  /* Only this private capture and one owned buffer are touched.
   * Existing captures and registered workers keep their original state. */
  vlib_worker_thread_barrier_sync (vm);
  PCAP_CAPACITY_CHECK (vlib_buffer_alloc (vm, &buffer_index, 1) == 1,
		       "cannot allocate test buffer");
  buffer_allocated = 1;
  b = vlib_get_buffer (vm, buffer_index);
  b->flags = 0;
  b->current_data = 0;
  b->current_length = PCAP_CAPACITY_PAYLOAD;
  for (uword i = 0; i < PCAP_CAPACITY_PAYLOAD; i++)
    b->data[i] = i ^ 0x5a;

  pm.lock = clib_mem_alloc_aligned_or_null (CLIB_CACHE_LINE_BYTES, CLIB_CACHE_LINE_BYTES);
  PCAP_CAPACITY_CHECK (pm.lock != 0, "cannot allocate capture lock");
  clib_memset (pm.lock, 0, CLIB_CACHE_LINE_BYTES);
  PCAP_CAPACITY_CHECK (pcap_data_reserve (&pm, limit, limit), "cannot reserve capture storage");
  original_data = pm.pcap_data;
  capacity = vec_max_bytes (pm.pcap_data);
  PCAP_CAPACITY_CHECK (capacity >= limit, "reserve returned short capacity");

  /* Seed bytes near the byte boundary with count still below its limit.
   * The real append must reject this independently of the count guard. */
  vec_add2 (pm.pcap_data, padding, limit - record_size + 1);
  clib_memset (padding, 0xa5, limit - record_size + 1);
  pcap_add_buffer (&pm, vm, buffer_index, PCAP_CAPACITY_PAYLOAD);
  PCAP_CAPACITY_CHECK (pm.n_packets_captured == 0 &&
			 vec_len (pm.pcap_data) == limit - record_size + 1 &&
			 pm.pcap_data == original_data && vec_max_bytes (pm.pcap_data) == capacity,
		       "byte boundary append changed capture state");
  for (uword i = 0; i < vec_len (pm.pcap_data); i++)
    PCAP_CAPACITY_CHECK (pm.pcap_data[i] == 0xa5, "byte boundary append changed retained bytes");
  vec_reset_length (pm.pcap_data);

  /* A live first record must survive rejected reserve requests verbatim.
   * These requests must fail before attempting any large allocation. */
  pcap_add_buffer (&pm, vm, buffer_index, PCAP_CAPACITY_PAYLOAD);
  PCAP_CAPACITY_CHECK (!pcap_data_reserve (&pm, limit + 1, limit),
		       "reserve accepted a request above the byte limit");
  if (sizeof (uword) > sizeof (u32))
    {
      u64 oversized = (u64) ~0U + 1;
      PCAP_CAPACITY_CHECK (!pcap_data_reserve (&pm, (uword) oversized, (uword) ~0),
			   "reserve accepted a length above the u32 vector limit");
    }
  PCAP_CAPACITY_CHECK (pm.pcap_data == original_data && vec_max_bytes (pm.pcap_data) == capacity &&
			 vec_len (pm.pcap_data) == record_size && pm.n_packets_captured == 1,
		       "rejected reserve changed the first record state");
  {
    pcap_packet_header_t *h = (void *) pm.pcap_data;
    PCAP_CAPACITY_CHECK (h->n_packet_bytes_stored_in_file == PCAP_CAPACITY_PAYLOAD &&
			   h->n_bytes_in_packet == PCAP_CAPACITY_PAYLOAD &&
			   memcmp (h->data, b->data, PCAP_CAPACITY_PAYLOAD) == 0,
			 "rejected reserve changed the first record contents");
  }

  /* Serial calls exercise the count boundary and cached vector capacity.
   * Hundreds of later calls must leave the full capture unchanged. */
  for (int i = 0; i < PCAP_CAPACITY_ATTEMPTS; i++)
    pcap_add_buffer (&pm, vm, buffer_index, PCAP_CAPACITY_PAYLOAD);
  PCAP_CAPACITY_CHECK (pcap_capacity_records_valid (&pm, b->data),
		       "serial count boundary produced invalid records");
  PCAP_CAPACITY_CHECK (pm.pcap_data == original_data && vec_max_bytes (pm.pcap_data) == capacity,
		       "serial preallocated capture grew its storage");
  vec_reset_length (pm.pcap_data);
  pm.n_packets_captured = 0;

  failure = pcap_test_packet_oom (vm, buffer_index);
  if (failure)
    goto done;

  /* Each pthread owns its full vm copy, including mutable clib_time.
   * Shared buffer metadata is read-only and the capture already fits. */
  workers = clib_mem_alloc_aligned_or_null (sizeof (*workers) * PCAP_CAPACITY_THREADS,
					    CLIB_CACHE_LINE_BYTES);
  PCAP_CAPACITY_CHECK (workers != 0, "cannot allocate private thread contexts");
  clib_memset (workers, 0, sizeof (*workers) * PCAP_CAPACITY_THREADS);
  rv = pthread_barrier_init (&barrier, 0, PCAP_CAPACITY_THREADS);
  PCAP_CAPACITY_CHECK (rv == 0, "cannot initialize pthread start barrier");
  barrier_initialized = 1;
  for (int i = 0; i < PCAP_CAPACITY_THREADS; i++)
    {
      clib_memcpy_fast (&workers[i].vm, vm, sizeof (*vm));
      workers[i].pm = &pm;
      workers[i].barrier = &barrier;
      workers[i].launch = &launch;
      workers[i].buffer_index = buffer_index;
      rv = pthread_create (&threads[i], 0, pcap_capacity_thread_fn, &workers[i]);
      PCAP_CAPACITY_CHECK (rv == 0, "cannot create capture producer pthread");
      n_threads++;
    }
  __atomic_store_n (&launch, 1, __ATOMIC_RELEASE);
  for (int i = 0; i < n_threads; i++)
    pthread_join (threads[i], 0);
  n_threads = 0;
  for (int i = 0; i < PCAP_CAPACITY_THREADS; i++)
    PCAP_CAPACITY_CHECK (workers[i].barrier_error == 0, "producer pthread barrier failed");
  PCAP_CAPACITY_CHECK (pcap_capacity_records_valid (&pm, b->data),
		       "concurrent count boundary produced invalid records");
  PCAP_CAPACITY_CHECK (pm.pcap_data == original_data && vec_max_bytes (pm.pcap_data) == capacity &&
			 capacity >= vec_len (pm.pcap_data),
		       "concurrent preallocated capture grew its storage");

done:
  /* Partially created groups have not entered the barrier yet.
   * Join every producer before releasing its vm, packet, or capture storage. */
  if (__atomic_load_n (&launch, __ATOMIC_RELAXED) == 0)
    __atomic_store_n (&launch, -1, __ATOMIC_RELEASE);
  for (int i = 0; i < n_threads; i++)
    pthread_join (threads[i], 0);
  if (barrier_initialized)
    pthread_barrier_destroy (&barrier);
  if (workers)
    clib_mem_free (workers);
  vec_free (pm.pcap_data);
  clib_spinlock_free (&pm.lock);
  if (buffer_allocated)
    vlib_buffer_free (vm, &buffer_index, 1);
  vlib_worker_thread_barrier_release (vm);

  if (failure)
    return clib_error_return (0, "pcap capacity: %s", failure);
  vlib_cli_output (vm, "pcap capacity: byte/count limits and 4 producers passed");
  return 0;
}

#undef PCAP_CAPACITY_CHECK

VLIB_CLI_COMMAND (test_pcap_capacity_command, static) = {
  .path = "test pcap capacity",
  .short_help = "test pcap capacity",
  .handler = test_pcap_capacity_command_fn,
};
