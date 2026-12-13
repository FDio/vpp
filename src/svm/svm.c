/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2009 Cisco and/or its affiliates.
 */

/*
 * svm.c - shared VM allocation, mmap(...MAP_FIXED...)
 * library
 */

#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <string.h>
#include <vppinfra/clib.h>
#include <vppinfra/vec.h>
#include <vppinfra/hash.h>
#include <vppinfra/fifo.h>
#include <vppinfra/time.h>
#include <vppinfra/heap.h>
#include <vppinfra/pool.h>
#include <vppinfra/format.h>

#include "svm.h"

#define MAXLOCK 2
static pthread_mutex_t *mutexes_held[MAXLOCK];
static int nheld;

#define MUTEX_DEBUG

static void
region_lock (svm_region_t * rp, int tag)
{
  pthread_mutex_lock (&rp->mutex);
#ifdef MUTEX_DEBUG
  rp->mutex_owner_pid = getpid ();
  rp->mutex_owner_tag = tag;
#endif
  ASSERT (nheld < MAXLOCK);	//NOSONAR
  /*
   * Keep score of held mutexes so we can try to exit
   * cleanly if the world comes to an end at the worst possible
   * moment
   */
  mutexes_held[nheld++] = &rp->mutex;
}

static void
region_unlock (svm_region_t * rp)
{
  int i, j;
#ifdef MUTEX_DEBUG
  rp->mutex_owner_pid = 0;
  rp->mutex_owner_tag = 0;
#endif

  for (i = nheld - 1; i >= 0; i--)
    {
      if (mutexes_held[i] == &rp->mutex)
	{
	  for (j = i; j < MAXLOCK - 1; j++)
	    mutexes_held[j] = mutexes_held[j + 1];
	  nheld--;
	  goto found;
	}
    }
  ASSERT (0);

found:
  CLIB_MEMORY_BARRIER ();
  pthread_mutex_unlock (&rp->mutex);
}


/*
 * rnd_pagesize
 * Round to a pagesize multiple, presumably 4k works
 */
static u64
rnd_pagesize (u64 size)
{
  u64 rv;

  rv = (size + (MMAP_PAGESIZE - 1)) & ~(MMAP_PAGESIZE - 1);
  return (rv);
}

/*
 * svm_data_region_setup
 */
static void
svm_data_region_create (svm_map_region_args_t *a, svm_region_t *rp)
{
  uword map_size;

  map_size = rp->virtual_size - MMAP_PAGESIZE;

  if (a->flags & SVM_FLAGS_MHEAP)
    {
      rp->data_heap = clib_mem_create_heap (rp->data_base, map_size,
					    1 /* locked */ , "svm data");

      rp->flags |= SVM_FLAGS_MHEAP;
    }
}

void
svm_region_init_mapped_region (svm_map_region_args_t * a, svm_region_t * rp)
{
  pthread_mutexattr_t attr;
  pthread_condattr_t cattr;
  ASSERT (rp);

  clib_memset (rp, 0, sizeof (*rp));

  if (pthread_mutexattr_init (&attr))
    clib_unix_warning ("mutexattr_init");

  if (pthread_mutexattr_setpshared (&attr, PTHREAD_PROCESS_SHARED))
    clib_unix_warning ("mutexattr_setpshared");

  if (pthread_mutex_init (&rp->mutex, &attr))
    clib_unix_warning ("mutex_init");

  if (pthread_mutexattr_destroy (&attr))
    clib_unix_warning ("mutexattr_destroy");

  if (pthread_condattr_init (&cattr))
    clib_unix_warning ("condattr_init");

  if (pthread_condattr_setpshared (&cattr, PTHREAD_PROCESS_SHARED))
    clib_unix_warning ("condattr_setpshared");

  if (pthread_cond_init (&rp->condvar, &cattr))
    clib_unix_warning ("cond_init");

  if (pthread_condattr_destroy (&cattr))
    clib_unix_warning ("condattr_destroy");

  region_lock (rp, 1);

  rp->virtual_base = a->baseva;
  rp->virtual_size = a->size;
  rp->data_base = uword_to_pointer (a->baseva + MMAP_PAGESIZE, void *);

  /*
   * Note: although the POSIX spec guarantees that only one
   * process enters this block, we have to play games
   * to hold off clients until e.g. the mutex is ready
   */
  rp->version = SVM_VERSION;

  /* setup the data portion of the region */

  svm_data_region_create (a, rp);

  region_unlock (rp);
}

/*
 * svm_map_region
 */
void *
svm_map_region (svm_map_region_args_t * a)
{
  int svm_fd;
  svm_region_t *rp;

  ASSERT ((a->size & ~(MMAP_PAGESIZE - 1)) == a->size);
  ASSERT (a->name);

  /* Anonymous segment: nothing is created in /dev/shm */
  svm_fd = clib_mem_vm_create_fd (CLIB_MEM_PAGE_SZ_DEFAULT, "svm-%s", a->name);
  if (svm_fd < 0)
    {
      clib_warning ("memfd create failed for region %s", a->name);
      return 0;
    }
  if (ftruncate (svm_fd, a->size) < 0)
    {
      clib_unix_warning ("ftruncate region size");
      close (svm_fd);
      return 0;
    }
  rp = mmap (uword_to_pointer (a->baseva, void *), a->size, PROT_READ | PROT_WRITE,
	     MAP_SHARED | (a->baseva ? MAP_FIXED : 0), svm_fd, 0);
  close (svm_fd);
  if (rp == (svm_region_t *) MAP_FAILED)
    {
      clib_unix_warning ("mmap create");
      return 0;
    }
  clib_mem_unpoison (rp, a->size);
  a->baseva = pointer_to_uword (rp);
  svm_region_init_mapped_region (a, rp);
  return (void *) rp;
}

static void
svm_mutex_cleanup (void)
{
  int i;
  for (i = 0; i < nheld; i++)
    {
      pthread_mutex_unlock (mutexes_held[i]);	//NOSONAR
    }
}

/*
 * svm_region_create
 *
 * Map a new region at an address picked by the kernel
 */
void *
svm_region_create (svm_map_region_args_t *a)
{
  static int cleanup_registered;

  if (!cleanup_registered)
    {
      atexit (svm_mutex_cleanup);
      cleanup_registered = 1;
    }

  a->size += MMAP_PAGESIZE;
  a->size = rnd_pagesize (a->size);
  a->baseva = 0;

  return svm_map_region (a);
}

/*
 * svm_region_unmap
 *
 * Let go of the indicated region, it is thrown away
 * when the calling process is the last customer.
 */
void
svm_region_unmap (void *rp_arg)
{
  svm_region_t *rp = rp_arg;

  /*
   * If we take a signal while holding one or more shared-memory
   * mutexes, we may end up back here from an otherwise
   * benign exit handler. Bail out to avoid a recursive
   * mutex screw-up.
   */
  if (nheld)
    return;

  ASSERT (rp);

  region_lock (rp, 6);

  uword virtual_base = rp->virtual_base;
  uword virtual_size = rp->virtual_size;

  region_unlock (rp);

  munmap ((void *) virtual_base, virtual_size);
}
