/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco Systems, Inc.
 */

/*
 * Prints the event log which vpp shares when it is configured with
 * event-logger { socket { path <path> } }.
 *
 * The log is mapped read-only and nothing is sent to vpp after the
 * connection is made.
 */

#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <vppinfra/mem.h>
#include <vppinfra/format.h>
#include <vppinfra/socket.h>
#include <vppinfra/elog.h>

enum
{
  ELOG_CLIENT_HEAP_SIZE = 256 << 20,
  ELOG_CLIENT_POLL_INTERVAL_MS = 100,
};

typedef struct
{
  elog_shm_header_t *sh;
  u32 *n_total_events;
  elog_event_t *ring;
  elog_shm_type_t *types;
  elog_shm_track_t *tracks;
  char *names, *strings;

  /* number of the next event to print */
  u32 next_event;

  /* types, tracks and strings of the log, for the format functions */
  elog_main_t em;
} elog_client_t;

static int
elog_client_area_is_valid (elog_shm_header_t *sh, elog_shm_area_t *a, u64 min_size)
{
  return a->size >= min_size && a->offset <= sh->size && a->size <= sh->size - a->offset;
}

static clib_error_t *
elog_client_connect (elog_client_t *c, char *path)
{
  clib_socket_t s = {
    .config = path,
    .flags = CLIB_SOCKET_F_IS_CLIENT | CLIB_SOCKET_F_SEQPACKET | CLIB_SOCKET_F_BLOCKING,
  };
  elog_shm_header_t *sh;
  clib_error_t *err, *close_err;
  struct stat st;
  int fd = -1;
  u32 n;

  err = clib_socket_init (&s);
  if (err)
    return err;

  /* the file descriptor comes with an empty message */
  err = clib_socket_recvmsg (&s, 0, 0, &fd, 1);
  close_err = clib_socket_close (&s);
  clib_error_free (close_err);
  if (err)
    return err;

  if (fd < 0)
    return clib_error_return (0, "no file descriptor received");

  if (fstat (fd, &st) < 0 || st.st_size < sizeof (*sh))
    {
      close (fd);
      return clib_error_return (0, "not an event log");
    }

  sh = mmap (0, st.st_size, PROT_READ, MAP_SHARED, fd, 0);
  close (fd);
  if (sh == MAP_FAILED)
    return clib_error_return_unix (0, "mmap");

  if (sh->magic != ELOG_SHM_MAGIC || sh->size != st.st_size || !is_pow2 (sh->ring_size) ||
      sh->n_total_events_offset > sh->size - sizeof (u32) ||
      !elog_client_area_is_valid (sh, &sh->ring, (u64) sh->ring_size * sizeof (elog_event_t)) ||
      !elog_client_area_is_valid (sh, &sh->types, sizeof (elog_shm_type_t)) ||
      !elog_client_area_is_valid (sh, &sh->tracks, sizeof (elog_shm_track_t)) ||
      !elog_client_area_is_valid (sh, &sh->names, 1) ||
      !elog_client_area_is_valid (sh, &sh->strings, 1))
    return clib_error_return (0, "not an event log");

  if (sh->version != ELOG_SHM_VERSION)
    return clib_error_return (0, "event log version %u is not supported", sh->version);

  c->sh = sh;
  c->n_total_events = (u32 *) ((u8 *) sh + sh->n_total_events_offset);
  c->ring = (elog_event_t *) ((u8 *) sh + sh->ring.offset);
  c->types = (elog_shm_type_t *) ((u8 *) sh + sh->types.offset);
  c->tracks = (elog_shm_track_t *) ((u8 *) sh + sh->tracks.offset);
  c->names = (char *) sh + sh->names.offset;
  c->strings = (char *) sh + sh->strings.offset;

  n = clib_atomic_load_relax_n (c->n_total_events);
  if (n > sh->ring_size)
    c->next_event = n - sh->ring_size;

  return 0;
}

/* A name of a type or of a track, the names area ends with a null byte. */
static char *
elog_client_name (elog_client_t *c, u32 offset)
{
  return c->names + (offset < c->sh->names.size ? offset : 0);
}

/* Adds the types, tracks and strings which were registered since the last
   call. Names stay where they are in the log. */
static void
elog_client_update (elog_client_t *c)
{
  elog_shm_header_t *sh = c->sh;
  elog_main_t *em = &c->em;
  u32 n_types = clib_atomic_load_acq_n (&sh->n_types);
  u32 n_tracks = clib_atomic_load_acq_n (&sh->n_tracks);
  u32 strings_bytes = clib_atomic_load_acq_n (&sh->strings_bytes);

  for (u32 i = vec_len (em->event_types); i < n_types; i++)
    {
      elog_shm_type_t *st = c->types + i;
      elog_event_type_t t = {
	.format = elog_client_name (c, st->format),
	.format_args = elog_client_name (c, st->format_args),
      };
      char *s = elog_client_name (c, st->enum_strings);

      for (u32 j = 0; j < st->n_enum_strings && s < c->names + sh->names.size; j++)
	{
	  vec_add1 (t.enum_strings_vector, s);
	  s += strlen (s) + 1;
	}

      vec_add1 (em->event_types, t);
    }

  for (u32 i = vec_len (em->tracks); i < n_tracks; i++)
    {
      elog_track_t t = {
	.name = elog_client_name (c, c->tracks[i].name),
      };

      vec_add1 (em->tracks, t);
    }

  if (strings_bytes > vec_len (em->string_table) && strings_bytes <= sh->strings.size)
    vec_add (em->string_table, c->strings + vec_len (em->string_table),
	     strings_bytes - vec_len (em->string_table));
}

/* Returns a vector of the events not returned before, oldest first. */
static elog_event_t *
elog_client_poll (elog_client_t *c, u32 *n_missed)
{
  elog_shm_header_t *sh = c->sh;
  u32 ring_size = sh->ring_size, next = c->next_event, n_lost;
  u32 n_total = clib_atomic_load_acq_n (c->n_total_events);
  u32 n_avail = n_total - next;
  elog_event_t *es = 0;

  n_missed[0] = 0;

  /* the log was cleared */
  if ((i32) n_avail < 0)
    {
      next = n_total > ring_size ? n_total - ring_size : 0;
      n_avail = n_total - next;
    }

  if (n_avail > ring_size)
    {
      n_missed[0] = n_avail - ring_size;
      next += n_missed[0];
      n_avail = ring_size;
    }

  elog_client_update (c);

  for (u32 i = 0; i < n_avail; i++)
    {
      elog_event_t e = c->ring[(next + i) & (ring_size - 1)];

      /* the type or track of this event is still being registered, it is
	 returned by a later call */
      if (e.event_type >= vec_len (c->em.event_types) || e.track >= vec_len (c->em.tracks))
	break;

      e.time = (e.time_cycles - sh->init_time_cpu) * sh->seconds_per_clock;
      vec_add1 (es, e);
    }

  c->next_event = next + vec_len (es);

  /* events which were overwritten while they were copied */
  n_lost = clib_atomic_load_acq_n (c->n_total_events) - next;
  n_lost = n_lost > ring_size ? n_lost - ring_size : 0;
  n_lost = clib_min (n_lost, vec_len (es));

  if (n_lost)
    {
      vec_delete (es, n_lost, 0);
      n_missed[0] += n_lost;
    }

  return es;
}

int
main (int argc, char **argv)
{
  elog_client_t _c = {}, *c = &_c;
  clib_error_t *err;
  elog_event_t *es, *e;
  int follow = 0, opt;
  u32 n_missed;

  clib_mem_init (0, ELOG_CLIENT_HEAP_SIZE);

  while ((opt = getopt (argc, argv, "f")) == 'f')
    follow = 1;

  if (opt != -1 || optind + 1 != argc)
    {
      fformat (stderr,
	       "usage: %s [-f] <socket>\n"
	       "  prints the event log of vpp, <socket> is the path given in\n"
	       "  event-logger { socket { path <socket> } }\n"
	       "  -f  keep printing events as they are logged\n",
	       argv[0]);
      return 1;
    }

  err = elog_client_connect (c, argv[optind]);
  if (err)
    {
      clib_error_report (err);
      return 1;
    }

  while (1)
    {
      es = elog_client_poll (c, &n_missed);

      if (n_missed)
	fformat (stdout, "... %u events missed ...\n", n_missed);

      vec_foreach (e, es)
	fformat (stdout, "%18.9f: %-16U %U\n", e->time, format_elog_track_name, &c->em, e,
		 format_elog_event, &c->em, e);

      if (vec_len (es))
	{
	  vec_free (es);
	  continue;
	}

      if (follow == 0)
	break;

      fflush (stdout);
      poll (0, 0, ELOG_CLIENT_POLL_INTERVAL_MS);
    }

  return 0;
}
