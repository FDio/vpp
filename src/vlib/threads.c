/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015-2026 Cisco and/or its affiliates.
 */

#define _GNU_SOURCE

#include <signal.h>
#include <math.h>
#ifdef __FreeBSD__
#include <pthread_np.h>
#endif /* __FreeBSD__ */
#include <vppinfra/format.h>
#include <vppinfra/time_range.h>
#include <vppinfra/interrupt.h>
#include <vppinfra/bitmap.h>
#include <vppinfra/unix.h>
#include <vlib/vlib.h>

#include <vlib/threads.h>
#include <vlib/unix/unix.h>

#include <vlib/stats/stats.h>

u32
vl (void *p)
{
  return vec_len (p);
}

vlib_worker_thread_t *vlib_worker_threads;
vlib_thread_main_t vlib_thread_main;
static f64 barrier_sync_timeout = BARRIER_SYNC_TIMEOUT;

void
vlib_worker_thread_register_one_time_release_fn (vlib_worker_thread_one_time_release_fn_t *fn,
						 uword arg)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_worker_thread_one_time_release_fn_elt_t *elt;

  ASSERT (fn);

  elt = clib_mem_alloc_no_fail (sizeof (*elt));
  elt[0] = (vlib_worker_thread_one_time_release_fn_elt_t){
    .fn = fn,
    .arg = arg,
  };

  elt->next = __atomic_exchange_n (&vgm->worker_thread_one_time_release_fns, elt, __ATOMIC_ACQ_REL);
}

static void
vlib_worker_thread_call_one_time_release_fns (vlib_main_t *vm, vlib_global_main_t *vgm)
{
  vlib_worker_thread_one_time_release_fn_elt_t *rfn, *rfn_next;
  rfn = vgm->worker_thread_one_time_release_fns;
  vgm->worker_thread_one_time_release_fns = 0;
  while (rfn)
    {
      rfn_next = rfn->next;
      rfn->fn (vm, rfn->arg);
      clib_mem_free (rfn);
      rfn = rfn_next;
    }
}

/*
 * Barrier tracing can be enabled on a normal build to collect information
 * on barrier use, including timings and call stacks.  Deliberately not
 * keyed off CLIB_DEBUG, because that can add significant overhead which
 * imapacts observed timings.
 */

static inline void
barrier_trace_sync (f64 t_entry, f64 t_open, f64 t_closed)
{
  if (!vlib_worker_threads->barrier_elog_enabled)
    return;

  vlib_worker_thread_t *w = vlib_worker_threads + vlib_get_thread_index ();

  ELOG_TYPE_DECLARE (e) = {
    .format = "bar-trace-%s-#%d",
    .format_args = "T4i4",
  };

  struct
  {
    u32 caller, count, t_entry, t_open, t_closed;
  } *ed = 0;

  ed = ELOG_TRACK_DATA (vlib_get_elog_main (), e, w->elog_track);
  ed->count = (int) vlib_worker_threads[0].barrier_sync_count;
  ed->caller = elog_string (vlib_get_elog_main (),
			    (char *) vlib_worker_threads[0].barrier_caller);
  ed->t_entry = (int) (1000000.0 * t_entry);
  ed->t_open = (int) (1000000.0 * t_open);
  ed->t_closed = (int) (1000000.0 * t_closed);
}

static inline void
barrier_trace_sync_rec (f64 t_entry)
{
  if (!vlib_worker_threads->barrier_elog_enabled)
    return;

  vlib_worker_thread_t *w = vlib_worker_threads + vlib_get_thread_index ();

  ELOG_TYPE_DECLARE (e) = {
    .format = "bar-syncrec-%s-#%d",
    .format_args = "T4i4",
  };

  struct
  {
    u32 caller, depth;
  } *ed = 0;

  ed = ELOG_TRACK_DATA (vlib_get_elog_main (), e, w->elog_track);
  ed->depth = (int) vlib_worker_threads[0].recursion_level - 1;
  ed->caller = elog_string (vlib_get_elog_main (),
			    (char *) vlib_worker_threads[0].barrier_caller);
}

static inline void
barrier_trace_release_rec (f64 t_entry)
{
  if (!vlib_worker_threads->barrier_elog_enabled)
    return;

  vlib_main_t *vm = vlib_get_main ();
  vlib_worker_thread_t *w = vlib_worker_threads + vm->thread_index;

  ELOG_TYPE_DECLARE (e) = {
    .format = "bar-relrrec-#%d",
    .format_args = "i4",
  };

  struct
  {
    u32 depth;
  } *ed = 0;

  ed = ELOG_TRACK_DATA (vlib_get_elog_main (), e, w->elog_track);
  ed->depth = (int) vlib_worker_threads[0].recursion_level;
}

static inline void
barrier_trace_release (f64 t_entry, f64 t_closed_total, f64 t_update_main)
{
  if (!vlib_worker_threads->barrier_elog_enabled)
    return;

  vlib_worker_thread_t *w = vlib_worker_threads + vlib_get_thread_index ();

  ELOG_TYPE_DECLARE (e) = {
    .format = "bar-rel-#%d-e%d-u%d-t%d",
    .format_args = "i4i4i4i4",
  };

  struct
  {
    u32 count, t_entry, t_update_main, t_closed_total;
  } *ed = 0;

  ed = ELOG_TRACK_DATA (vlib_get_elog_main (), e, w->elog_track);
  ed->t_entry = (int) (1000000.0 * t_entry);
  ed->t_update_main = (int) (1000000.0 * t_update_main);
  ed->t_closed_total = (int) (1000000.0 * t_closed_total);
  ed->count = (int) vlib_worker_threads[0].barrier_sync_count;

  /* Reset context for next trace */
  vlib_worker_threads[0].barrier_context = NULL;
}

uword
os_get_nthreads (void)
{
  return vec_len (vlib_thread_stacks);
}

void
vlib_set_thread_name (char *name)
{
  int pthread_setname_np (pthread_t __target_thread, const char *__name);
  int rv;
  pthread_t thread = pthread_self ();

  if (thread)
    {
      rv = pthread_setname_np (thread, name);
      if (rv)
	clib_warning ("pthread_setname_np returned %d", rv);
    }
}

static int
sort_registrations_by_no_clone (void *a0, void *a1)
{
  vlib_thread_registration_t **tr0 = a0;
  vlib_thread_registration_t **tr1 = a1;

  return ((i32) ((*tr0)->no_data_structure_clone)
	  - ((i32) ((*tr1)->no_data_structure_clone)));
}


/* Called early in the init sequence */

clib_error_t *
vlib_thread_init (vlib_main_t * vm)
{
  vlib_thread_main_t *tm = &vlib_thread_main;
  vlib_worker_thread_t *w;
  vlib_thread_registration_t *tr;
  u32 n_vlib_mains = 1;
  u32 first_index = 1;
  u32 i;
  uword *avail_cpu;
  clib_error_t *error;
  uword n_cpus;
  u32 stats_num_worker_threads_dir_index;

  stats_num_worker_threads_dir_index =
    vlib_stats_add_gauge ("/sys/num_worker_threads");
  ASSERT (stats_num_worker_threads_dir_index != ~0);

  /* get bitmaps of active cpu cores and sockets */
  tm->cpu_socket_bitmap = os_get_online_cpu_node_bitmap ();
  if (!tm->cpu_translate)
    tm->cpu_core_bitmap = os_get_online_cpu_core_bitmap ();
  else
    {
      /* get bitmap of cpu core affinity */
      if ((tm->cpu_core_bitmap = os_get_cpu_affinity_bitmap ()) == 0)
	return clib_error_return (0, "could not fetch cpu affinity bmp");
    }

  avail_cpu = clib_bitmap_dup (tm->cpu_core_bitmap);

  /* skip cores */
  n_cpus = clib_bitmap_count_set_bits (avail_cpu);
  if (tm->skip_cores >= n_cpus)
    {
      error = clib_error_return (0, "skip-core value greater or equal to available cpus");
      goto error;
    }

  for (i = 0; i < tm->skip_cores; i++)
    {
      uword c = clib_bitmap_first_set (avail_cpu);
      if (c == ~0)
	{
	  error = clib_error_return (0, "no available cpus to skip");
	  goto error;
	}

      avail_cpu = clib_bitmap_set (avail_cpu, c, 0);
    }

  /* if main thread affinity is unspecified, set to current running cpu,
     the threads of a YAML config without a cpu of the main thread are not pinned */
  if (tm->main_lcore == ~0 && !vlib_get_global_main ()->startup_config_is_yaml)
    tm->main_lcore = sched_getcpu ();

  /* grab cpu for main thread */
  if (tm->main_lcore != ~0)
    {
      if (clib_bitmap_get (avail_cpu, tm->main_lcore) == 0)
	{
	  if (tm->cpu_translate)
	    error = clib_error_return (0,
				       "cpu %u (relative cpu %u) is not available to be used"
				       " for the main thread in relative mode",
				       tm->main_lcore,
				       os_translate_cpu_from_affinity_bitmap (tm->main_lcore));
	  else
	    error = clib_error_return (0,
				       "cpu %u is not available to be used"
				       " for the main thread",
				       tm->main_lcore);
	  goto error;
	}
      avail_cpu = clib_bitmap_set (avail_cpu, tm->main_lcore, 0);
    }

  /* assume that there is socket 0 only if there is no data from sysfs */
  if (!tm->cpu_socket_bitmap)
    tm->cpu_socket_bitmap = clib_bitmap_set (0, 0, 1);

  /* pin main thread to main_lcore  */
  if (tm->main_lcore != ~0)
    {
      cpu_set_t cpuset;
      CPU_ZERO (&cpuset);
      CPU_SET (tm->main_lcore, &cpuset);
      if (pthread_setaffinity_np (pthread_self (), sizeof (cpu_set_t),
				  &cpuset))
	{
	  error = clib_error_return (0, "could not pin main thread to cpu %u", tm->main_lcore);
	  goto error;
	}
    }

  /* Set up thread 0 */
  vec_validate_aligned (vlib_worker_threads, 0, CLIB_CACHE_LINE_BYTES);
  vec_set_len (vlib_worker_threads, 1);
  w = vlib_worker_threads;
  w->thread_mheap = clib_mem_get_heap ();
  w->thread_stack = vlib_thread_stacks[0];
  w->cpu_id = tm->main_lcore;
#ifdef __FreeBSD__
  w->lwp = pthread_getthreadid_np ();
#else
  w->lwp = syscall (SYS_gettid);
#endif /* __FreeBSD__ */
  w->thread_id = pthread_self ();
  tm->n_vlib_mains = 1;

  if (tm->main_lcore == ~0)
    w->core_id = w->numa_id = -1;
  else
    vlib_get_thread_core_numa (w, w->cpu_id);

  if (tm->sched_policy != ~0)
    {
      struct sched_param sched_param;
      if (!sched_getparam (w->lwp, &sched_param))
	{
	  if (tm->sched_priority != ~0)
	    sched_param.sched_priority = tm->sched_priority;
	  sched_setscheduler (w->lwp, tm->sched_policy, &sched_param);
	}
    }

  /* assign threads to cores and set n_vlib_mains */
  tr = tm->next;

  while (tr)
    {
      vec_add1 (tm->registrations, tr);
      tr = tr->next;
    }

  vec_sort_with_function (tm->registrations, sort_registrations_by_no_clone);

  for (i = 0; i < vec_len (tm->registrations); i++)
    {
      int j;
      tr = tm->registrations[i];
      tr->first_index = first_index;
      first_index += tr->count;
      n_vlib_mains += (tr->no_data_structure_clone == 0) ? tr->count : 0;

      /* construct coremask */
      if (tr->use_pthreads || !tr->count || tm->main_lcore == ~0)
	continue;

      if (tr->coremask)
	{
	  uword c;
          clib_bitmap_foreach (c, tr->coremask)  {
            if (clib_bitmap_get(avail_cpu, c) == 0)
	      {
		if (tm->cpu_translate)
		  error =
		    clib_error_return (0,
				       "cpu %wu (relative cpu %u) is not available to be used"
				       " for the '%s' thread in relative mode",
				       c, os_translate_cpu_from_affinity_bitmap (c), tr->name);
		else
		  error = clib_error_return (0,
					     "cpu %wu is not available to be used"
					     " for the '%s' thread",
					     c, tr->name);
		goto error;
	      }

	    avail_cpu = clib_bitmap_set (avail_cpu, c, 0);
	    }
	}
      else
	{
	  for (j = 0; j < tr->count; j++)
	    {
	      /* Do not use CPU 0 by default - leave it to the host and IRQs */
	      uword avail_c0 = clib_bitmap_get (avail_cpu, 0);
	      avail_cpu = clib_bitmap_set (avail_cpu, 0, 0);

	      uword c = clib_bitmap_first_set (avail_cpu);
	      /* Use CPU 0 as a last resort */
	      if (c == ~0 && avail_c0 && !tm->cpu_translate)
		{
		  c = 0;
		  avail_c0 = 0;
		}

	      if (c == ~0)
		{
		  error = clib_error_return (0,
					     "no available cpus to be used for"
					     " the '%s' thread #%u",
					     tr->name, j);
		  goto error;
		}

	      avail_cpu = clib_bitmap_set (avail_cpu, 0, avail_c0);
	      avail_cpu = clib_bitmap_set (avail_cpu, c, 0);
	      tr->coremask = clib_bitmap_set (tr->coremask, c, 1);
	    }
	}

      /* an order of the cpus is given by the config, or ascending */
      if (tr->cpus == 0)
	{
	  uword c;

	  clib_bitmap_foreach (c, tr->coremask)
	    vec_add1 (tr->cpus, c);
	}
    }

  clib_bitmap_free (avail_cpu);

  tm->n_vlib_mains = n_vlib_mains;
  vlib_stats_set_gauge (stats_num_worker_threads_dir_index, n_vlib_mains - 1);

  /*
   * Allocate the remaining worker threads, and thread stack vector slots
   * from now on, calls to os_get_nthreads() will return the correct
   * answer.
   */
  vec_validate_aligned (vlib_worker_threads, first_index - 1,
			CLIB_CACHE_LINE_BYTES);
  vec_validate (vlib_thread_stacks, vec_len (vlib_worker_threads) - 1);
  return 0;

error:
  clib_bitmap_free (avail_cpu);
  return error;
}

/* To be called by vlib worker threads upon startup */
void
vlib_worker_thread_init (vlib_worker_thread_t * w)
{
  vlib_thread_main_t *tm = vlib_get_thread_main ();
  sigset_t signals;
  int rv;

  /*
   * Note: disabling signals in worker threads as follows
   * prevents the api post-mortem dump scheme from working
   * {
   *    sigset_t s;
   *    sigfillset (&s);
   *    pthread_sigmask (SIG_SETMASK, &s, 0);
   *  }
   * We can still disable signals for SIGINT,SIGHUP and SIGTERM as they don't
   * trigger post-dump handlers anyway.
   */
  sigemptyset (&signals);
  sigaddset (&signals, SIGINT);
  sigaddset (&signals, SIGHUP);
  sigaddset (&signals, SIGTERM);
  rv = pthread_sigmask (SIG_BLOCK, &signals, NULL);

  if (rv)
    clib_warning ("Failed to set the worker signal mask");

  clib_mem_set_heap (w->thread_mheap);

  if (w->registration->name_prefix)
    {
      w->name = format (0, "%v_%d%c", w->registration->name_prefix, w->instance_id, '\0');
      vlib_set_thread_name ((char *) w->name);
    }
  else if (vec_len (tm->thread_prefix) && w->registration->short_name)
    {
      w->name = format (0, "%v_%s_%d%c", tm->thread_prefix,
			w->registration->short_name, w->instance_id, '\0');
      vlib_set_thread_name ((char *) w->name);
    }

  if (!w->registration->use_pthreads)
    {

      /* Initial barrier sync, for both worker and i/o threads */
      clib_atomic_fetch_add (vlib_worker_threads->workers_at_barrier, 1);

      while (*vlib_worker_threads->wait_at_barrier)
	;

      clib_atomic_fetch_add (vlib_worker_threads->workers_at_barrier, -1);
    }
}

void *
vlib_worker_thread_bootstrap_fn (void *arg)
{
  vlib_worker_thread_t *w = arg;

#ifdef __FreeBSD__
  w->lwp = pthread_getthreadid_np ();
#else
  w->lwp = syscall (SYS_gettid);
#endif /* __FreeBSD__ */
  w->thread_id = pthread_self ();

  __os_thread_index = w - vlib_worker_threads;
  clib_mem_thread_init ();

  if (CLIB_DEBUG > 0)
    {
      void *frame_addr = __builtin_frame_address (0);
      if (frame_addr < (void *) w->thread_stack ||
	  frame_addr > (void *) w->thread_stack + VLIB_THREAD_STACK_SIZE)
	{
	  /* heap is not set yet */
	  fprintf (stderr, "thread stack is not set properly\n");
	  exit (1);
	}
    }

  w->thread_function (arg);

  return 0;
}

void
vlib_get_thread_core_numa (vlib_worker_thread_t * w, unsigned cpu_id)
{
  clib_bitmap_t *nbmp = 0, *cbmp = 0;
  int node, core_id = -1, numa_id = -1;

  core_id = os_get_cpu_phys_core_id (cpu_id);
  nbmp = os_get_online_cpu_node_bitmap ();

  clib_bitmap_foreach (node, nbmp)  {
      cbmp = os_get_cpu_on_node_bitmap (node);
      if (clib_bitmap_get (cbmp, cpu_id))
	numa_id = node;
      vec_reset_length (cbmp);
  }

  vec_free (nbmp);
  vec_free (cbmp);

  w->core_id = core_id;
  w->numa_id = numa_id;
}

static clib_error_t *
vlib_launch_thread_int (void *fp, vlib_worker_thread_t * w, unsigned cpu_id)
{
  pthread_t worker;
  pthread_attr_t attr;
  cpu_set_t cpuset;
  void *(*fp_arg) (void *) = fp;

  CPU_ZERO (&cpuset);

  if (cpu_id == ~0)
    {
      /* not pinned, the threads of an unpinned main thread keep its cpus */
      w->cpu_id = w->core_id = w->numa_id = -1;
    }
  else
    {
      w->cpu_id = cpu_id;
      vlib_get_thread_core_numa (w, cpu_id);
      CPU_SET (cpu_id, &cpuset);
    }

      if (pthread_attr_init (&attr))
	return clib_error_return_unix (0, "pthread_attr_init");

      if (pthread_attr_setstack (&attr, w->thread_stack,
				 VLIB_THREAD_STACK_SIZE))
	return clib_error_return_unix (0, "pthread_attr_setstack");

      if (pthread_create (&worker, &attr, fp_arg, (void *) w))
	return clib_error_return_unix (0, "pthread_create");

      if (CPU_COUNT (&cpuset) && pthread_setaffinity_np (worker, sizeof (cpu_set_t), &cpuset))
	return clib_error_return_unix (0, "pthread_setaffinity_np");

      if (pthread_attr_destroy (&attr))
	return clib_error_return_unix (0, "pthread_attr_destroy");

      return 0;
}

static void
worker_next_frame_move (vlib_main_t *wvm, vlib_node_runtime_t *rt, u32 next_index,
			vlib_next_frame_t *nf, vlib_next_frame_t *old)
{
  vlib_node_main_t *wnm = &wvm->node_main;
  vlib_node_thread_data_t *td;
  vlib_node_runtime_t *old_target;

  if (old->node_runtime_index == nf->node_runtime_index)
    {
      u32 no_free = nf->flags & VLIB_FRAME_NO_FREE_AFTER_DISPATCH;

      *nf = *old;
      nf->flags = (nf->flags & ~VLIB_FRAME_NO_FREE_AFTER_DISPATCH) | no_free;
      return;
    }

  /* the arc goes to another node now, its frame and enqueue rights are no longer valid */
  if ((old->flags & VLIB_FRAME_IS_ALLOCATED) && old->frame)
    vlib_frame_free (wvm, old->frame);

  if (old->node_runtime_index == ~0)
    return;

  old_target =
    vec_elt_at_index (wnm->nodes_by_type[VLIB_NODE_TYPE_INTERNAL], old->node_runtime_index);
  td = vlib_node_get_thread_data (wvm, old_target->node_index);
  if (td->owner_node_index == rt->node_index && td->owner_next_index == next_index)
    td->owner_node_index = td->owner_next_index = VLIB_INVALID_NODE_INDEX;
}

/* Bring the node main of a worker in line with the node graph of the main
   thread, called by the main thread while the worker waits at the barrier.
   Nodes and arcs are only ever added, so the runtimes and next frames of the
   worker are extended and keep their state. */
static void
worker_node_main_update (vlib_main_t *vm, vlib_main_t *wvm)
{
  vlib_node_main_t *nm = &vm->node_main, *wnm = &wvm->node_main;
  vlib_error_main_t *em = &vm->error_main, *wem = &wvm->error_main;
  vlib_next_frame_t *old_next_frames = wnm->next_frames, *nf;
  u32 n_nodes = vec_len (nm->nodes), n_old_nodes = vec_len (wnm->nodes);
  u32 n_old_rt[VLIB_N_NODE_TYPE];
  u64 *counters_last_clear = wem->counters_last_clear;
  u64 **counters;

  ASSERT (vec_len (wnm->pending_frames) == 0);

  vec_add (wnm->nodes, nm->nodes + n_old_nodes, n_nodes - n_old_nodes);

  vec_validate (wnm->node_thread_data, n_nodes - 1);
  for (u32 i = n_old_nodes; i < n_nodes; i++)
    wnm->node_thread_data[i].owner_node_index = wnm->node_thread_data[i].owner_next_index =
      VLIB_INVALID_NODE_INDEX;

  wnm->next_frames = vec_dup_aligned (nm->next_frames, CLIB_CACHE_LINE_BYTES);
  vec_foreach (nf, wnm->next_frames)
    {
      u32 node_runtime_index = nf->node_runtime_index;
      u32 flags = nf->flags & VLIB_FRAME_NO_FREE_AFTER_DISPATCH;

      vlib_next_frame_init (nf);
      nf->node_runtime_index = node_runtime_index;
      nf->flags = flags;
    }

  /* arcs are added at the end of the range of their node, so the next frames
     of the existing arcs keep their order */
  foreach_int (nt, VLIB_NODE_TYPE_INTERNAL, VLIB_NODE_TYPE_PRE_INPUT, VLIB_NODE_TYPE_INPUT,
	       VLIB_NODE_TYPE_SCHED)
    {
      n_old_rt[nt] = vec_len (wnm->nodes_by_type[nt]);

      for (u32 i = 0; i < n_old_rt[nt]; i++)
	{
	  vlib_node_runtime_t *rt = wnm->nodes_by_type[nt] + i;
	  vlib_node_runtime_t *mrt = nm->nodes_by_type[nt] + i;

	  ASSERT (rt->n_next_nodes <= mrt->n_next_nodes);
	  for (u32 j = 0; j < rt->n_next_nodes; j++)
	    worker_next_frame_move (wvm, rt, j, wnm->next_frames + mrt->next_frame_index + j,
				    old_next_frames + rt->next_frame_index + j);

	  rt->next_frame_index = mrt->next_frame_index;
	  rt->n_next_nodes = mrt->n_next_nodes;
	  rt->errors = mrt->errors;
	}
    }

  vec_free (old_next_frames);

  foreach_int (nt, VLIB_NODE_TYPE_INTERNAL, VLIB_NODE_TYPE_PRE_INPUT, VLIB_NODE_TYPE_INPUT,
	       VLIB_NODE_TYPE_SCHED)
    {
      u32 n_rt = vec_len (nm->nodes_by_type[nt]);

      vec_add_aligned (wnm->nodes_by_type[nt], nm->nodes_by_type[nt] + n_old_rt[nt],
		       n_rt - n_old_rt[nt], CLIB_CACHE_LINE_BYTES);

      for (u32 i = n_old_rt[nt]; i < n_rt; i++)
	{
	  vlib_node_runtime_t *rt = wnm->nodes_by_type[nt] + i;
	  vlib_node_t *n = vlib_get_node (vm, rt->node_index);

	  rt->calls_since_last_overflow = rt->vectors_since_last_overflow = 0;
	  rt->clocks_since_last_overflow = rt->max_clock = rt->max_clock_n = 0;

	  /* copy initial runtime_data from node */
	  if (n->runtime_data && n->runtime_data_bytes > 0)
	    clib_memcpy (rt->runtime_data, n->runtime_data,
			 clib_min (VLIB_NODE_RUNTIME_DATA_SIZE, n->runtime_data_bytes));

	  if (nt == VLIB_NODE_TYPE_INPUT)
	    wnm->input_node_counts_by_state[rt->state] += 1;
	}

      if (node_type_attrs[nt].may_receive_interrupts)
	clib_interrupt_resize (&wnm->node_interrupts[nt], n_rt);
    }

  vec_free (wnm->processes);
  wnm->processes = vec_dup_aligned (nm->processes, CLIB_CACHE_LINE_BYTES);
  wnm->node_by_error = nm->node_by_error;
  wnm->node_by_name = nm->node_by_name;

  *wem = *em;
  vlib_stats_validate (em->stats_err_entry_index, wvm->thread_index, vec_len (em->counters) - 1);
  counters = vlib_stats_get_entry_data_pointer (em->stats_err_entry_index);
  wem->counters = counters[wvm->thread_index];
  vec_validate_aligned (counters_last_clear, vec_len (em->counters) - 1, CLIB_CACHE_LINE_BYTES);
  wem->counters_last_clear = counters_last_clear;
}

static clib_error_t *
start_workers (vlib_main_t * vm)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  int i, j;
  vlib_worker_thread_t *w;
  vlib_main_t *vm_clone;
  void *oldheap;
  vlib_thread_main_t *tm = &vlib_thread_main;
  vlib_thread_registration_t *tr;
  u32 n_vlib_mains = tm->n_vlib_mains;
  u32 worker_thread_index;
  clib_mem_heap_t *main_heap = clib_mem_get_heap ();
  vlib_stats_register_mem_heap (main_heap);

  vec_reset_length (vlib_worker_threads);

  /* Set up the main thread */
  vec_add2_aligned (vlib_worker_threads, w, 1, CLIB_CACHE_LINE_BYTES);
  w->elog_track.name = "main thread";
  elog_track_register (vlib_get_elog_main (), &w->elog_track);

  if (tm->main_name)
    {
      w->name = format (0, "%v%c", tm->main_name, '\0');
      vlib_set_thread_name ((char *) w->name);
    }
  else if (vec_len (tm->thread_prefix))
    {
      w->name = format (0, "%v_main%c", tm->thread_prefix, '\0');
      vlib_set_thread_name ((char *) w->name);
    }

  vgm->elog_main->lock =
    clib_mem_alloc_aligned (CLIB_CACHE_LINE_BYTES, CLIB_CACHE_LINE_BYTES);
  vgm->elog_main->lock[0] = 0;

  clib_callback_data_init (&vm->vlib_node_runtime_perf_callbacks,
			   &vm->worker_thread_main_loop_callback_lock);

  vec_validate_aligned (vgm->vlib_mains, n_vlib_mains - 1,
			CLIB_CACHE_LINE_BYTES);
  vec_set_len (vgm->vlib_mains, 0);
  vec_add1_aligned (vgm->vlib_mains, vm, CLIB_CACHE_LINE_BYTES);

  if (n_vlib_mains > 1)
    {
      vlib_worker_threads->wait_at_barrier =
	clib_mem_alloc_aligned (sizeof (u32), CLIB_CACHE_LINE_BYTES);
      vlib_worker_threads->workers_at_barrier =
	clib_mem_alloc_aligned (sizeof (u32), CLIB_CACHE_LINE_BYTES);

      /* Ask for an initial barrier sync */
      *vlib_worker_threads->workers_at_barrier = 0;
      *vlib_worker_threads->wait_at_barrier = 1;

      vgm->need_vlib_worker_thread_node_runtime_update = 0;

      /* init timing */
      vm->barrier_epoch = 0;
      vm->barrier_no_close_before = 0;

      worker_thread_index = 1;
      clib_spinlock_init (&vm->worker_thread_main_loop_callback_lock);

      for (i = 0; i < vec_len (tm->registrations); i++)
	{
	  vlib_node_main_t *nm_clone;
	  int k;

	  tr = tm->registrations[i];

	  if (tr->count == 0)
	    continue;

	  for (k = 0; k < tr->count; k++)
	    {
	      vec_add2 (vlib_worker_threads, w, 1);
	      /* Currently unused, may not really work */
	      if (tr->mheap_size)
		w->thread_mheap = clib_mem_create_heap (0, tr->mheap_size,
							/* unlocked */ 0,
							"%s%d heap",
							tr->name, k);
	      else
		w->thread_mheap = main_heap;

	      w->thread_stack =
		vlib_thread_stack_init (w - vlib_worker_threads);
	      w->thread_function = tr->function;
	      w->thread_function_arg = w;
	      w->instance_id = k;
	      w->registration = tr;

	      w->elog_track.name =
		(char *) format (0, "%s %d", tr->name, k + 1);
	      vec_add1 (w->elog_track.name, 0);
	      elog_track_register (vlib_get_elog_main (), &w->elog_track);

	      if (tr->no_data_structure_clone)
		continue;

	      /* Fork vlib_global_main et al. Look for bugs here */
	      oldheap = clib_mem_set_heap (w->thread_mheap);

	      vm_clone = clib_mem_alloc_aligned (sizeof (*vm_clone),
						 CLIB_CACHE_LINE_BYTES);
	      clib_memcpy (vm_clone, vlib_get_first_main (),
			   sizeof (*vm_clone));

	      vm_clone->thread_index = worker_thread_index;
	      clib_memset (&vm_clone->random_buffer, 0,
			   sizeof (vm_clone->random_buffer));
	      vm_clone->trace_main.placeholder = 0;
	      clib_spinlock_init
		(&vm_clone->worker_thread_main_loop_callback_lock);
	      clib_callback_data_init
		(&vm_clone->vlib_node_runtime_perf_callbacks,
		 &vm_clone->worker_thread_main_loop_callback_lock);

	      /* everything per thread in the node main is built by worker_node_main_update */
	      nm_clone = &vm_clone->node_main;
	      nm_clone->nodes = 0;
	      nm_clone->node_thread_data = 0;
	      nm_clone->next_frames = 0;
	      nm_clone->processes = 0;
	      nm_clone->frame_sizes = 0;
	      clib_memset (nm_clone->nodes_by_type, 0, sizeof (nm_clone->nodes_by_type));
	      clib_memset (nm_clone->node_interrupts, 0, sizeof (nm_clone->node_interrupts));
	      clib_memset (nm_clone->input_node_counts_by_state, 0,
			   sizeof (nm_clone->input_node_counts_by_state));
	      vm_clone->error_main.counters_last_clear = 0;

	      /* fork the frame dispatch queue */
	      nm_clone->pending_frames = 0;
	      vec_validate (nm_clone->pending_frames, 10);
	      vec_set_len (nm_clone->pending_frames, 0);

	      clib_mem_set_heap (oldheap);
	      vec_add1_aligned (vgm->vlib_mains, vm_clone,
				CLIB_CACHE_LINE_BYTES);

	      worker_node_main_update (vm, vm_clone);

	      worker_thread_index++;
	    }
	}
    }
  else
    {
      /* only have non-data-structure copy threads to create... */
      for (i = 0; i < vec_len (tm->registrations); i++)
	{
	  tr = tm->registrations[i];

	  for (j = 0; j < tr->count; j++)
	    {
	      vec_add2 (vlib_worker_threads, w, 1);
	      if (tr->mheap_size)
		{
		  w->thread_mheap = clib_mem_create_heap (0, tr->mheap_size,
							  /* locked */ 0,
							  "%s%d heap",
							  tr->name, j);
		}
	      else
		w->thread_mheap = main_heap;
	      w->thread_stack =
		vlib_thread_stack_init (w - vlib_worker_threads);
	      w->thread_function = tr->function;
	      w->thread_function_arg = w;
	      w->instance_id = j;
	      w->elog_track.name =
		(char *) format (0, "%s %d", tr->name, j + 1);
	      w->registration = tr;
	      vec_add1 (w->elog_track.name, 0);
	      elog_track_register (vlib_get_elog_main (), &w->elog_track);
	    }
	}
    }

  worker_thread_index = 1;

  for (i = 0; i < vec_len (tm->registrations); i++)
    {
      clib_error_t *err;
      int j;

      tr = tm->registrations[i];

      if (tr->use_pthreads || tm->use_pthreads)
	{
	  for (j = 0; j < tr->count; j++)
	    {

	      w = vlib_worker_threads + worker_thread_index++;
	      err = vlib_launch_thread_int (vlib_worker_thread_bootstrap_fn, w,
					    tm->main_lcore == ~0 ? ~0 : 0);
	      if (err)
		clib_unix_error ("%U, thread %s init on cpu %d failed",
				 format_clib_error, err, tr->name, 0);
	    }
	}
      else
	{
	  u32 *c;

	  vec_foreach (c, tr->cpus)
	    {
	      w = vlib_worker_threads + worker_thread_index++;
	      err = vlib_launch_thread_int (vlib_worker_thread_bootstrap_fn, w, *c);
	      if (err)
		clib_unix_error ("%U, thread %s init on cpu %d failed", format_clib_error, err,
				 tr->name, *c);
	    }
	}
    }
  vlib_worker_thread_barrier_sync (vm);
  {
    clib_error_t *err;
    err = vlib_call_init_exit_functions (
      vm, &vgm->num_workers_change_function_registrations, 1 /* call_once */,
      1 /* is_global */);
    if (err)
      clib_error_report (err);
  }
  vlib_worker_thread_barrier_release (vm);
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (start_workers);


void
vlib_worker_thread_node_runtime_update (void)
{
  /*
   * Make a note that we need to do a node runtime update
   * prior to releasing the barrier.
   */
  vlib_global_main.need_vlib_worker_thread_node_runtime_update = 1;
}

u32
unformat_sched_policy (unformat_input_t * input, va_list * args)
{
  u32 *r = va_arg (*args, u32 *);

  if (0);
#define _(v,f,s) else if (unformat (input, s)) *r = SCHED_POLICY_##f;
  foreach_sched_policy
#undef _
    else
    return 0;
  return 1;
}

static clib_error_t *
cpu_config (vlib_main_t * vm, unformat_input_t * input)
{
  vlib_thread_registration_t *tr;
  uword *p;
  vlib_thread_main_t *tm = &vlib_thread_main;
  u8 *name = 0;
  clib_error_t *error;
  uword *bitmap;
  u32 count;
  int use_corelist = 0;

  tm->thread_registrations_by_name = hash_create_string (0, sizeof (uword));

  tm->n_thread_stacks = 1;	/* account for main thread */
  tm->sched_policy = ~0;
  tm->sched_priority = ~0;
  tm->main_lcore = ~0;

  tr = tm->next;

  while (tr)
    {
      hash_set_mem (tm->thread_registrations_by_name, tr->name, (uword) tr);
      tr = tr->next;
    }

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "use-pthreads"))
	tm->use_pthreads = 1;
      else if (unformat (input, "thread-prefix %v", &tm->thread_prefix))
	;
      else if (unformat (input, "main-core %u", &tm->main_lcore))
	;
      else if (unformat (input, "barrier-timeout %f", &barrier_sync_timeout))
	;
      else if (unformat (input, "skip-cores %u", &tm->skip_cores))
	;
      else if (unformat (input, "relative"))
	tm->cpu_translate = 1;
      else if (unformat (input, "numa-heap-size %U",
			 unformat_memory_size, &tm->numa_heap_size))
	;
      else if (unformat (input, "coremask-%s %U", &name,
			 unformat_bitmap_mask, &bitmap) ||
	       unformat (input, "corelist-%s %U", &name,
			 unformat_bitmap_list, &bitmap))
	{
	  p = hash_get_mem (tm->thread_registrations_by_name, name);
	  if (p == 0)
	    {
	      error = clib_error_return (0, "no such thread type '%s'", name);
	      goto error;
	    }

	  tr = (vlib_thread_registration_t *) p[0];

	  if (tr->use_pthreads)
	    {
	      error = clib_error_return (0, "corelist cannot be set for '%s' threads", name);
	      goto error;
	    }
	  if (tr->count)
	    {
	      error =
		clib_error_return (0, "core placement of '%s' threads is already configured", name);
	      goto error;
	    }

	  tr->coremask = bitmap;
	  tr->count = clib_bitmap_count_set_bits (tr->coremask);
	  use_corelist = 1;
	  vec_free (name);
	}
      else
	if (unformat
	    (input, "scheduler-policy %U", unformat_sched_policy,
	     &tm->sched_policy))
	;
      else if (unformat (input, "scheduler-priority %u", &tm->sched_priority))
	;
      else if (unformat (input, "%s %u", &name, &count))
	{
	  p = hash_get_mem (tm->thread_registrations_by_name, name);
	  if (p == 0)
	    {
	      error = clib_error_return (0, "no such thread type 3 '%s'", name);
	      goto error;
	    }

	  tr = (vlib_thread_registration_t *) p[0];

	  if (tr->fixed_count)
	    {
	      error = clib_error_return (0, "number of '%s' threads not configurable", name);
	      goto error;
	    }
	  if (tr->count)
	    {
	      error = clib_error_return (0, "number of '%s' threads is already configured", name);
	      goto error;
	    }

	  tr->count = count;
	  vec_free (name);
	}
      else
	break;
    }

  if (use_corelist && tm->main_lcore == ~0)
    return clib_error_return (0, "main-core must be specified when using "
				 "corelist-* or coremask-* attribute");

  if (barrier_sync_timeout <= 0)
    return clib_error_return (0, "barrier-timeout must be greater than zero");

  if (tm->skip_cores != 0 && tm->main_lcore == ~0)
    return clib_error_return (
      0, "main-core must be specified when using skip-cores attribute");

  if (tm->sched_priority != ~0)
    {
      if (tm->sched_policy == SCHED_FIFO || tm->sched_policy == SCHED_RR)
	{
	  u32 prio_max = sched_get_priority_max (tm->sched_policy);
	  u32 prio_min = sched_get_priority_min (tm->sched_policy);
	  if (tm->sched_priority > prio_max)
	    tm->sched_priority = prio_max;
	  if (tm->sched_priority < prio_min)
	    tm->sched_priority = prio_min;
	}
      else
	{
	  return clib_error_return
	    (0,
	     "scheduling priority (%d) is not allowed for `normal` scheduling policy",
	     tm->sched_priority);
	}
    }
  tr = tm->next;

  if (!tm->thread_prefix)
    tm->thread_prefix = format (0, "vpp");

  while (tr)
    {
      tm->n_thread_stacks += tr->count;
      tm->n_pthreads += tr->count * tr->use_pthreads;
      tm->n_threads += tr->count * (tr->use_pthreads == 0);
      tr = tr->next;
    }

  /* for relative mode, update requested main-core and corelists */
  if (tm->cpu_translate)
    {

      if (tm->main_lcore == ~0)
	clib_error ("main-core must be specified in relative mode");
      int cpu_translate_main_core =
	os_translate_cpu_to_affinity_bitmap (tm->main_lcore);
      if (cpu_translate_main_core == -1)
	clib_error ("cpu %u is not available to be used"
		    " for the main thread in relative mode",
		    tm->main_lcore);
      tm->main_lcore = cpu_translate_main_core;

      tr = tm->next;
      uword *translated_cpu_bmp;
      while (tr && tr->coremask)
	{
	  translated_cpu_bmp =
	    os_translate_cpu_bmp_to_affinity_bitmap (tr->coremask);

	  if (!translated_cpu_bmp)
	    clib_error ("could not translate corelist associated to %s",
			tr->name);
	  clib_bitmap_free (tr->coremask);
	  tr->coremask = translated_cpu_bmp;
	  tr = tr->next;
	}
    }

  return 0;

error:
  vec_free (name);
  return error;
}

VLIB_EARLY_CONFIG_FUNCTION (cpu_config, "cpu");

/* the threads section of a YAML config */

typedef struct
{
  u8 *name;
  u32 cpu;
} threads_main_config_t;

typedef struct
{
  u8 *name_prefix;
  u32 count, skip_cpus;
  u32 *cpus;
} threads_workers_config_t;

typedef struct
{
  u32 policy, priority;
} threads_scheduler_config_t;

typedef struct
{
  u8 relative;
  f64 barrier_timeout;
  threads_main_config_t main;
  threads_workers_config_t workers;
  threads_scheduler_config_t scheduler;
} threads_config_t;

static const clib_config_choice_t sched_policy_config_choices[] = {
#define _(v, f, s) { s, SCHED_POLICY_##f },
  foreach_sched_policy
#undef _
  {},
};

static clib_config_field_t threads_main_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("cpu", threads_main_config_t, cpu, clib_config_type_uint, .absent_is_ones = 1,
		     .help = "cpu of the main thread, without it no thread is pinned"),
  CLIB_CONFIG_VALUE ("name", threads_main_config_t, name, clib_config_type_string,
		     .def = "vpp_main", .help = "name of the main thread, 15 characters at most"));

static clib_config_field_t threads_workers_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("count", threads_workers_config_t, count, clib_config_type_uint,
		     .help = "number of workers, placed on the first free cpus"),
  CLIB_CONFIG_VALUE ("skip-cpus", threads_workers_config_t, skip_cpus, clib_config_type_uint,
		     .help = "cpus skipped when placing the workers, only with count"),
  CLIB_CONFIG_VALUE ("cpus", threads_workers_config_t, cpus, clib_config_type_cpu_list,
		     .help = "cpus of the workers in the order given, worker 0 runs on the first, "
			     "e.g. 7,3,5-8, instead of count"),
  CLIB_CONFIG_VALUE ("name-prefix", threads_workers_config_t, name_prefix, clib_config_type_string,
		     .def = "vpp_wk",
		     .help = "prefix of the names of the workers, which end with their number"));

static clib_config_field_t threads_scheduler_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("policy", threads_scheduler_config_t, policy, clib_config_type_enum,
		     .choices = sched_policy_config_choices, .absent_is_ones = 1,
		     .help = "scheduling policy of the threads"),
  CLIB_CONFIG_VALUE ("priority", threads_scheduler_config_t, priority, clib_config_type_uint,
		     .absent_is_ones = 1, .help = "scheduling priority of the threads"));

static clib_config_field_t threads_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_SECTION ("main", threads_config_t, main, threads_main_config_fields,
		       .help = "the main thread"),
  CLIB_CONFIG_SECTION ("workers", threads_config_t, workers, threads_workers_config_fields,
		       .help = "the worker threads"),
  CLIB_CONFIG_VALUE ("relative", threads_config_t, relative, clib_config_type_bool,
		     .help = "cpu numbers count within the cpus the process may use"),
  CLIB_CONFIG_SECTION ("scheduler", threads_config_t, scheduler, threads_scheduler_config_fields,
		       .help = "scheduling of the threads"),
  CLIB_CONFIG_VALUE ("barrier-timeout", threads_config_t, barrier_timeout, clib_config_type_float,
		     .help = "seconds waited for workers at a barrier"));

static clib_error_t *
threads_yaml_config_apply (vlib_main_t *vm, void *data)
{
  vlib_thread_main_t *tm = &vlib_thread_main;
  vlib_thread_registration_t *tr, *workers_tr;
  threads_workers_config_t *w = &((threads_config_t *) data)->workers;
  threads_config_t *c = data;
  uword *p;

  tm->thread_registrations_by_name = hash_create_string (0, sizeof (uword));

  tm->n_thread_stacks = 1; /* account for main thread */
  /* the threads are pinned only with a cpu of the main thread */
  tm->use_pthreads = c->main.cpu == ~0;
  tm->cpu_translate = c->relative;
  tm->main_lcore = c->main.cpu;
  tm->skip_cores = c->workers.skip_cpus;
  tm->sched_policy = c->scheduler.policy;
  tm->sched_priority = c->scheduler.priority;
  tm->main_name = vec_dup (c->main.name);
  /* 0 is the default, other values are checked below */
  if (c->barrier_timeout != 0)
    barrier_sync_timeout = c->barrier_timeout;

  for (tr = tm->next; tr; tr = tr->next)
    hash_set_mem (tm->thread_registrations_by_name, tr->name, (uword) tr);

  p = hash_get_mem (tm->thread_registrations_by_name, "workers");
  if (p == 0)
    return clib_error_return (0, "this VPP has no worker threads");
  tr = workers_tr = (vlib_thread_registration_t *) p[0];
  tr->name_prefix = vec_dup (w->name_prefix);

  if (w->cpus && w->count)
    return clib_error_return (0, "workers: count and cpus are both given");
  if (w->cpus && w->skip_cpus)
    return clib_error_return (0, "workers: skip-cpus cannot be used with cpus");
  if (tr->count)
    return clib_error_return (0, "workers are already configured");

  if (w->cpus)
    {
      if (tm->main_lcore == ~0)
	return clib_error_return (0, "main.cpu must be given when workers.cpus is");
      tr->cpus = vec_dup (w->cpus);
      tr->count = vec_len (tr->cpus);
      for (u32 i = 0; i < tr->count; i++)
	tr->coremask = clib_bitmap_set (tr->coremask, tr->cpus[i], 1);
    }
  else
    {
      if (tr->fixed_count)
	return clib_error_return (0, "number of workers is not configurable");
      tr->count = w->count;
    }

  if (barrier_sync_timeout <= 0)
    return clib_error_return (0, "barrier-timeout must be greater than zero");

  if (tm->skip_cores != 0 && tm->main_lcore == ~0)
    return clib_error_return (0, "main.cpu must be given when workers.skip-cpus is");

  if (tm->sched_priority != ~0)
    {
      if (tm->sched_policy == SCHED_FIFO || tm->sched_policy == SCHED_RR)
	{
	  u32 prio_max = sched_get_priority_max (tm->sched_policy);
	  u32 prio_min = sched_get_priority_min (tm->sched_policy);
	  if (tm->sched_priority > prio_max)
	    tm->sched_priority = prio_max;
	  if (tm->sched_priority < prio_min)
	    tm->sched_priority = prio_min;
	}
      else
	{
	  return clib_error_return (
	    0, "scheduling priority (%d) is not allowed for `normal` scheduling policy",
	    tm->sched_priority);
	}
    }

  for (tr = tm->next; tr; tr = tr->next)
    {
      tm->n_thread_stacks += tr->count;
      tm->n_pthreads += tr->count * tr->use_pthreads;
      tm->n_threads += tr->count * (tr->use_pthreads == 0);
    }

  if (tm->cpu_translate)
    {
      int cpu;

      if (tm->main_lcore == ~0)
	return clib_error_return (0, "main.cpu must be given when relative is set");

      cpu = os_translate_cpu_to_affinity_bitmap (tm->main_lcore);
      if (cpu == -1)
	return clib_error_return (0, "cpu %u of main.cpu is not available in relative mode",
				  tm->main_lcore);
      tm->main_lcore = cpu;

      if (workers_tr->cpus)
	{
	  clib_bitmap_free (workers_tr->coremask);
	  workers_tr->coremask = 0;
	  for (u32 i = 0; i < vec_len (workers_tr->cpus); i++)
	    {
	      cpu = os_translate_cpu_to_affinity_bitmap (workers_tr->cpus[i]);
	      if (cpu == -1)
		return clib_error_return (
		  0, "cpu %u of workers.cpus is not available in relative mode",
		  workers_tr->cpus[i]);
	      workers_tr->cpus[i] = cpu;
	      workers_tr->coremask = clib_bitmap_set (workers_tr->coremask, cpu, 1);
	    }
	}
    }

  return 0;
}

VLIB_YAML_CONFIG (threads_yaml_config, "threads", .is_early = 1, .replaces = "cpu",
		  .fields = threads_config_fields, .data_size = sizeof (threads_config_t),
		  .handler = threads_yaml_config_apply);

/* the main core is needed before the main heap is created, errors in the
   section are reported when it is applied */
void
vlib_threads_config_pre_heap (clib_yaml_doc_t *d, u32 node, u32 *main_core, u8 *relative)
{
  threads_config_t c = {};
  clib_error_t *err;

  *main_core = ~0;
  *relative = 0;
  if ((err = clib_config_decode (threads_config_fields, d, node, &c)))
    clib_error_free (err);
  else
    {
      *main_core = c.main.cpu;
      *relative = c.relative;
    }
  clib_config_free (threads_config_fields, &c);
}

  /*
   * Enforce minimum open time to minimize packet loss due to Rx overflow,
   * based on a test based heuristic that barrier should be open for at least
   * 3 time as long as it is closed (with an upper bound of 1ms because by that
   *  point it is probably too late to make a difference)
   */

#ifndef BARRIER_MINIMUM_OPEN_LIMIT
#define BARRIER_MINIMUM_OPEN_LIMIT 0.001
#endif

#ifndef BARRIER_MINIMUM_OPEN_FACTOR
#define BARRIER_MINIMUM_OPEN_FACTOR 3
#endif

void
vlib_worker_thread_initial_barrier_sync_and_release (vlib_main_t * vm)
{
  f64 deadline;
  f64 now = vlib_time_now (vm);
  u32 count = vlib_get_n_threads () - 1;

  /* No worker threads? */
  if (count == 0)
    return;

  deadline = now + barrier_sync_timeout;
  *vlib_worker_threads->wait_at_barrier = 1;
  while (*vlib_worker_threads->workers_at_barrier != count)
    {
      if ((now = vlib_time_now (vm)) > deadline)
	{
	  fformat (stderr, "%s: worker thread deadlock\n", __func__);
	  os_panic ();
	}
      CLIB_PAUSE ();
    }
  *vlib_worker_threads->wait_at_barrier = 0;
}

/**
 * Return true if the wroker thread barrier is held
 */
u8
vlib_worker_thread_barrier_held (void)
{
  if (vlib_get_n_threads () < 2)
    return (1);

  return (*vlib_worker_threads->wait_at_barrier == 1);
}

void
vlib_worker_thread_barrier_sync_int (vlib_main_t * vm, const char *func_name)
{
  f64 deadline;
  f64 now;
  f64 t_entry;
  f64 t_open;
  f64 t_closed;
  f64 max_vector_rate;
  u32 count;
  int i;

  if (vlib_get_n_threads () < 2)
    return;

  ASSERT (vlib_get_thread_index () == 0);

  vlib_worker_threads[0].barrier_caller = func_name;
  count = vlib_get_n_threads () - 1;

  /* Record entry relative to last close */
  now = vlib_time_now (vm);
  t_entry = now - vm->barrier_epoch;

  /* Tolerate recursive calls */
  if (++vlib_worker_threads[0].recursion_level > 1)
    {
      barrier_trace_sync_rec (t_entry);
      return;
    }

  if (PREDICT_FALSE (vec_len (vm->barrier_perf_callbacks) != 0))
    clib_call_callbacks (vm->barrier_perf_callbacks, vm,
			 vm->clib_time.last_cpu_time, 0 /* enter */ );

  /*
   * Need data to decide if we're working hard enough to honor
   * the barrier hold-down timer.
   */
  max_vector_rate = 0.0;
  for (i = 1; i < vlib_get_n_threads (); i++)
    {
      vlib_main_t *ovm = vlib_get_main_by_index (i);
      max_vector_rate = clib_max (max_vector_rate,
				  (f64) vlib_last_vectors_per_main_loop (ovm));
    }

  vlib_worker_threads[0].barrier_sync_count++;

  /* Enforce minimum barrier open time to minimize packet loss */
  ASSERT (vm->barrier_no_close_before <= (now + BARRIER_MINIMUM_OPEN_LIMIT));

  /*
   * If any worker thread seems busy, which we define
   * as a vector rate above 10, we enforce the barrier hold-down timer
   */
  if (max_vector_rate > 10.0)
    {
      while (1)
	{
	  now = vlib_time_now (vm);
	  /* Barrier hold-down timer expired? */
	  if (now >= vm->barrier_no_close_before)
	    break;
	  if ((vm->barrier_no_close_before - now)
	      > (2.0 * BARRIER_MINIMUM_OPEN_LIMIT))
	    {
	      clib_warning
		("clock change: would have waited for %.4f seconds",
		 (vm->barrier_no_close_before - now));
	      break;
	    }
	}
    }
  /* Record time of closure */
  t_open = now - vm->barrier_epoch;
  vm->barrier_epoch = now;

  deadline = now + barrier_sync_timeout;

  __atomic_store_n (vlib_worker_threads->wait_at_barrier, 1, __ATOMIC_RELEASE);

  for (clib_thread_index_t ti = 1; ti < vlib_get_n_threads (); ti++)
    vlib_thread_wakeup (ti);

  while (*vlib_worker_threads->workers_at_barrier != count)
    {
      if ((now = vlib_time_now (vm)) > deadline)
	{
	  fformat (stderr, "%s: worker thread deadlock\n", __func__);
	  os_panic ();
	}
    }

  t_closed = now - vm->barrier_epoch;

  barrier_trace_sync (t_entry, t_open, t_closed);

}

void
vlib_worker_thread_barrier_release (vlib_main_t * vm)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  f64 deadline;
  f64 now;
  f64 minimum_open;
  f64 t_entry;
  f64 t_closed_total;
  f64 t_update_main = 0.0;

  if (vlib_get_n_threads () < 2)
    {
      vlib_worker_thread_call_one_time_release_fns (vm, vgm);
      return;
    }

  ASSERT (vlib_get_thread_index () == 0);


  now = vlib_time_now (vm);
  t_entry = now - vm->barrier_epoch;

  if (--vlib_worker_threads[0].recursion_level > 0)
    {
      barrier_trace_release_rec (t_entry);
      return;
    }

  /* Update (all) node runtimes before releasing the barrier, if needed */
  if (vgm->need_vlib_worker_thread_node_runtime_update)
    {
      /*
       * Lock stat segment here, so we's safe when
       * rebuilding the stat segment node clones from the
       * stat thread...
       */
      vlib_stats_segment_lock ();

      for (clib_thread_index_t ti = 1; ti < vlib_get_n_threads (); ti++)
	worker_node_main_update (vm, vlib_get_main_by_index (ti));
      vgm->need_vlib_worker_thread_node_runtime_update = 0;

      vlib_stats_segment_unlock ();
      now = vlib_time_now (vm);
      t_update_main = now - vm->barrier_epoch;
    }

  vlib_worker_thread_call_one_time_release_fns (vm, vgm);

  deadline = now + barrier_sync_timeout;

  /*
   * Note when we let go of the barrier.
   * Workers can use this to derive a reasonably accurate
   * time offset. See vlib_time_now(...)
   */
  vm->time_last_barrier_release = vlib_time_now (vm);

  __atomic_store_n (vlib_worker_threads->wait_at_barrier, 0, __ATOMIC_RELEASE);

  while (*vlib_worker_threads->workers_at_barrier > 0)
    {
      if ((now = vlib_time_now (vm)) > deadline)
	{
	  fformat (stderr, "%s: worker thread deadlock\n", __func__);
	  os_panic ();
	}
    }

  t_closed_total = now - vm->barrier_epoch;

  minimum_open = t_closed_total * BARRIER_MINIMUM_OPEN_FACTOR;

  if (minimum_open > BARRIER_MINIMUM_OPEN_LIMIT)
    {
      minimum_open = BARRIER_MINIMUM_OPEN_LIMIT;
    }

  vm->barrier_no_close_before = now + minimum_open;

  /* Record barrier epoch (used to enforce minimum open time) */
  vm->barrier_epoch = now;

  barrier_trace_release (t_entry, t_closed_total, t_update_main);

  if (PREDICT_FALSE (vec_len (vm->barrier_perf_callbacks) != 0))
    clib_call_callbacks (vm->barrier_perf_callbacks, vm,
			 vm->clib_time.last_cpu_time, 1 /* leave */ );
}

static void
vlib_worker_sync_rpc (void *args)
{
  ASSERT (vlib_thread_is_main_w_barrier ());
  vlib_worker_threads->wait_before_barrier = 0;
}

void
vlib_workers_sync (void)
{
  if (PREDICT_FALSE (!vlib_num_workers ()))
    return;

  if (!(*vlib_worker_threads->wait_at_barrier) &&
      !clib_atomic_swap_rel_n (&vlib_worker_threads->wait_before_barrier, 1))
    {
      clib_thread_index_t thread_index = vlib_get_thread_index ();
      vlib_rpc_call_main_thread (vlib_worker_sync_rpc, (u8 *) &thread_index,
				 sizeof (thread_index));
    }

  /* Wait until main thread asks for barrier */
  while (!(*vlib_worker_threads->wait_at_barrier))
    ;

  /* Stop before barrier and make sure all threads are either
   * at worker barrier or the barrier before it */
  clib_atomic_fetch_add (&vlib_worker_threads->workers_before_barrier, 1);
  while (vlib_num_workers () > (*vlib_worker_threads->workers_at_barrier +
				vlib_worker_threads->workers_before_barrier))
    ;
}

void
vlib_workers_continue (void)
{
  if (PREDICT_FALSE (!vlib_num_workers ()))
    return;

  clib_atomic_fetch_add (&vlib_worker_threads->done_work_before_barrier, 1);

  /* Wait until all workers are done with work before barrier */
  while (vlib_worker_threads->done_work_before_barrier <
	 vlib_worker_threads->workers_before_barrier)
    ;

  clib_atomic_fetch_add (&vlib_worker_threads->done_work_before_barrier, -1);
  clib_atomic_fetch_add (&vlib_worker_threads->workers_before_barrier, -1);
}

/**
 * Wait until each of the workers has been once around the track
 */
void
vlib_worker_wait_one_loop (void)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  ASSERT (vlib_get_thread_index () == 0);

  if (vlib_get_n_threads () < 2)
    return;

  if (vlib_worker_thread_barrier_held ())
    return;

  u32 *counts = 0;
  u32 ii;

  vec_validate (counts, vlib_get_n_threads () - 1);

  /* record the current loop counts */
  vec_foreach_index (ii, vgm->vlib_mains)
    counts[ii] = vgm->vlib_mains[ii]->main_loop_count;

  /* spin until each changes, apart from the main thread, or we'd be
   * a while */
  for (ii = 1; ii < vec_len (counts); ii++)
    {
      while (counts[ii] == vgm->vlib_mains[ii]->main_loop_count)
	{
	  /* worker sync requested, vlib_worker_sync_rpc probably pending
	   * so at least one worker cannot make any progress */
	  if (vlib_worker_threads->wait_before_barrier)
	    break;
	  CLIB_PAUSE ();
	}
    }

  vec_free (counts);
  return;
}

void
vlib_process_signal_event_mt_helper (vlib_process_signal_event_mt_args_t *
				     args)
{
  ASSERT (vlib_get_thread_index () == 0);
  vlib_process_signal_event (vlib_get_main (), args->node_index,
			     args->type_opaque, args->data);
}

typedef struct
{
  void (*callback) (void *);
  u32 arg_size;
  u8 data[];
} vlib_main_thread_rpc_t;

static uword *vlib_pending_main_thread_rpcs;
static uword *vlib_processing_main_thread_rpcs;
static clib_spinlock_t vlib_pending_main_thread_rpcs_lock;

static_always_inline void
vlib_rpc_call_main_thread_inline (void *callback, u8 *args, u32 arg_size, u8 force_rpc)
{
  vlib_main_t *vm;
  vlib_main_thread_rpc_t *rpc;
  void (*fp) (void *);

  vm = vlib_get_main ();
  fp = callback;
  if (!fp)
    {
      clib_warning ("rpc NULL function pointer");
      return;
    }

  if (!force_rpc && vlib_get_thread_index () == 0)
    {
      vlib_worker_thread_barrier_sync (vm);
      fp (args);
      vlib_worker_thread_barrier_release (vm);
      return;
    }

  rpc = clib_mem_alloc (sizeof (*rpc) + arg_size);
  rpc->callback = fp;
  rpc->arg_size = arg_size;
  if (arg_size)
    clib_memcpy_fast (rpc->data, args, arg_size);

  clib_spinlock_lock_if_init (&vlib_pending_main_thread_rpcs_lock);
  vec_add1 (vlib_pending_main_thread_rpcs, pointer_to_uword (rpc));
  clib_spinlock_unlock_if_init (&vlib_pending_main_thread_rpcs_lock);
}

void
vlib_rpc_call_main_thread (void *callback, u8 * args, u32 arg_size)
{
  vlib_rpc_call_main_thread_inline (callback, args, arg_size, 0);
}

void
vlib_force_rpc_call_main_thread (void *callback, u8 *args, u32 arg_size)
{
  vlib_rpc_call_main_thread_inline (callback, args, arg_size, 1);
}

void
vlib_rpc_call_main_thread_process (vlib_main_t *vm)
{
  vlib_main_thread_rpc_t *rpc;
  uword *tmp;
  uword i;

  ASSERT (vlib_get_thread_index () == 0);

  clib_spinlock_lock_if_init (&vlib_pending_main_thread_rpcs_lock);
  tmp = vlib_processing_main_thread_rpcs;
  vec_reset_length (tmp);
  vlib_processing_main_thread_rpcs = vlib_pending_main_thread_rpcs;
  vlib_pending_main_thread_rpcs = tmp;
  clib_spinlock_unlock_if_init (&vlib_pending_main_thread_rpcs_lock);

  if (PREDICT_FALSE (vec_len (vlib_processing_main_thread_rpcs)))
    {
      vlib_worker_thread_barrier_sync (vm);
      for (i = 0; i < vec_len (vlib_processing_main_thread_rpcs); i++)
	{
	  rpc = uword_to_pointer (vlib_processing_main_thread_rpcs[i], vlib_main_thread_rpc_t *);
	  rpc->callback (rpc->data);
	  clib_mem_free (rpc);
	}
      vec_reset_length (vlib_processing_main_thread_rpcs);
      vlib_worker_thread_barrier_release (vm);
    }
}

clib_error_t *
threads_init (vlib_main_t * vm)
{
  const vlib_thread_main_t *tm = vlib_get_thread_main ();

  /* the threads of a YAML config without a cpu of the main thread are not pinned */
  if (tm->main_lcore == ~0 && tm->n_vlib_mains > 1 &&
      !vlib_get_global_main ()->startup_config_is_yaml)
    return clib_error_return (0, "Configuration error, a main core must "
				 "be specified when using worker threads");

  clib_spinlock_init (&vlib_pending_main_thread_rpcs_lock);
  vec_validate (vlib_pending_main_thread_rpcs, 0);
  vec_set_len (vlib_pending_main_thread_rpcs, 0);
  vec_validate (vlib_processing_main_thread_rpcs, 0);
  vec_set_len (vlib_processing_main_thread_rpcs, 0);

  return 0;
}

VLIB_INIT_FUNCTION (threads_init);

static clib_error_t *
show_clock_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  int verbose = cli_flag (ctx, "verbose");
  clib_timebase_t _tb, *tb = &_tb;

  clib_timebase_init (tb, 0 /* GMT */ , CLIB_TIMEBASE_DAYLIGHT_NONE,
		      &vm->clib_time);

  vlib_cli_output (vm, "%U, %U GMT", format_clib_time, &vm->clib_time,
		   verbose, format_clib_timebase_time,
		   clib_timebase_now (tb));

  vlib_cli_output (vm, "Time last barrier release %.9f",
		   vm->time_last_barrier_release);

  foreach_vlib_main ()
    {
      vlib_cli_output (vm, "%d: %U", this_vlib_main->thread_index,
		       format_clib_time, &this_vlib_main->clib_time, verbose);

      vlib_cli_output (vm, "Thread %d offset %.9f error %.9f",
		       this_vlib_main->thread_index,
		       this_vlib_main->time_offset,
		       vm->time_last_barrier_release -
			 this_vlib_main->time_last_barrier_release);
    }
  return 0;
}

VLIB_CLI_COMMAND (f_command, static) = {
  .path = "show clock",
  .short_help = "Show the clocks of the threads",
  .args = CLI_ARGS (CLI_FLAG ("verbose", .help = "more details")),
  .handler = show_clock_command_fn,
};

vlib_thread_main_t *
vlib_get_thread_main_not_inline (void)
{
  return vlib_get_thread_main ();
}
