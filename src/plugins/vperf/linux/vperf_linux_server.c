/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

/* vperf server over Linux sockets. Serves tcp tests from any vperf client: builtin, VCL or
 * vperf_linux_client. The main thread handles the control session on <port>, workers accept the
 * data sessions on <port> + 1. Uni tests drop the data, bi tests echo it. */

#include <vperf/linux/vperf_linux.h>

typedef struct
{
  int fd;
  uint32_t index;
  uint8_t is_bi;
  uint8_t want_out;
  uint32_t pend_off;
  uint32_t pend_len;
  uint64_t rx_bytes;
  uint8_t *buf;		  /* echo buffer, bi only */
  const uint8_t *pattern; /* test bytes */
} vpls_session_t;

typedef struct
{
  pthread_t thread;
  uint32_t index;
  int cpu;
  int epfd;
  int listen_fd;
  vpls_session_t **sessions;
  uint32_t n_sessions;
  uint32_t max_sessions;
  uint8_t *rxbuf;
  uint64_t rxbuf_size;
  uint32_t cleanup_gen;
  /* Written by the worker, read by main. Timestamps are of the test in rx_gen. */
  uint64_t rx_bytes;
  uint64_t tx_bytes;
  uint64_t rx_calls;
  uint64_t n_resets;
  uint64_t n_check_fail;
  uint64_t first_rx_ns;
  uint64_t last_rx_ns;
  uint32_t rx_gen;
} vpls_worker_t;

typedef struct
{
  uint64_t rx_bytes;
  uint64_t tx_bytes;
  uint64_t rx_calls;
  uint64_t n_resets;
  uint64_t n_check_fail;
} vpls_counters_t;

typedef struct
{
  vperf_cfg_t cfg;
  int family;
  struct sockaddr_storage addr;
  socklen_t addr_len;
  int ctrl_listen_fd;
  int ctrl_fd;
  vpls_worker_t *workers;
  uint32_t n_workers;
  int *cpus;
  uint32_t n_cpus;
  const char *cc;
  int sockbuf;
  uint8_t *pattern;
  uint64_t pattern_len;
  /* Read by workers */
  uint32_t test_gen;
  uint32_t cleanup_gen;
  uint8_t test_bi;
  uint8_t test_bytes;
  uint64_t rxbuf_size;
  /* Test state */
  uint8_t is_done;
  uint64_t start_ns;
  vpl_cpu_t cpu_start;
  vpls_counters_t base;
} vpls_main_t;

static vpls_main_t vpls_main;

static void
vpls_session_close (vpls_worker_t *wrk, vpls_session_t *s)
{
  vpls_session_t *last;

  close (s->fd);
  last = wrk->sessions[--wrk->n_sessions];
  wrk->sessions[s->index] = last;
  last->index = s->index;
  free (s->buf);
  free (s);
}

/* Bi sessions wait for either rx data or tx space, not both */
static void
vpls_session_want_out (vpls_worker_t *wrk, vpls_session_t *s, uint8_t want_out)
{
  struct epoll_event ev = { .events = want_out ? EPOLLOUT : EPOLLIN, .data.ptr = s };

  if (s->want_out == want_out)
    return;
  s->want_out = want_out;
  epoll_ctl (wrk->epfd, EPOLL_CTL_MOD, s->fd, &ev);
}

static void
vpls_rx_stats (vpls_main_t *vsm, vpls_worker_t *wrk, vpls_session_t *s, uint8_t *buf, ssize_t n)
{
  uint32_t gen = vpl_load (&vsm->test_gen);
  uint64_t now = vpl_now_ns ();

  if (gen != wrk->rx_gen)
    {
      vpl_store (&wrk->first_rx_ns, now);
      vpl_store (&wrk->rx_gen, gen);
    }
  vpl_store (&wrk->last_rx_ns, now);
  if (s->pattern && vpl_pattern_check (s->pattern, s->rx_bytes, buf, n))
    vpl_store (&wrk->n_check_fail, wrk->n_check_fail + 1);
  s->rx_bytes += n;
  vpl_store (&wrk->rx_bytes, wrk->rx_bytes + n);
}

/* Returns 1 if the session is gone */
static int
vpls_rx_error (vpls_worker_t *wrk, vpls_session_t *s, ssize_t rv)
{
  if (rv < 0)
    {
      if (errno == EAGAIN || errno == EINTR)
	return 0;
      vpl_store (&wrk->n_resets, wrk->n_resets + 1);
    }
  vpls_session_close (wrk, s);
  return 1;
}

static void
vpls_session_rx (vpls_main_t *vsm, vpls_worker_t *wrk, vpls_session_t *s)
{
  ssize_t rv;
  int i;

  for (i = 0; i < VPL_IO_BUDGET; i++)
    {
      rv = recv (s->fd, wrk->rxbuf, wrk->rxbuf_size, 0);
      vpl_store (&wrk->rx_calls, wrk->rx_calls + 1);
      if (rv <= 0)
	{
	  vpls_rx_error (wrk, s, rv);
	  return;
	}
      vpls_rx_stats (vsm, wrk, s, wrk->rxbuf, rv);
    }
}

/* Echo with backpressure: stop reading while the echo of the last read is pending */
static void
vpls_session_echo (vpls_main_t *vsm, vpls_worker_t *wrk, vpls_session_t *s)
{
  ssize_t rv;
  int i;

  for (i = 0; i < VPL_IO_BUDGET; i++)
    {
      if (s->pend_len)
	{
	  rv = send (s->fd, s->buf + s->pend_off, s->pend_len, MSG_NOSIGNAL);
	  if (rv < 0)
	    {
	      if (errno == EAGAIN || errno == EINTR)
		{
		  vpls_session_want_out (wrk, s, 1);
		  return;
		}
	      vpls_rx_error (wrk, s, rv);
	      return;
	    }
	  vpl_store (&wrk->tx_bytes, wrk->tx_bytes + rv);
	  s->pend_off += rv;
	  s->pend_len -= rv;
	  if (s->pend_len)
	    continue;
	  vpls_session_want_out (wrk, s, 0);
	}
      rv = recv (s->fd, s->buf, wrk->rxbuf_size, 0);
      vpl_store (&wrk->rx_calls, wrk->rx_calls + 1);
      if (rv == 0)
	{
	  vpls_session_close (wrk, s);
	  return;
	}
      if (rv < 0)
	{
	  vpls_rx_error (wrk, s, rv);
	  return;
	}
      vpls_rx_stats (vsm, wrk, s, s->buf, rv);
      s->pend_off = 0;
      s->pend_len = rv;
    }
}

static void
vpls_accept (vpls_main_t *vsm, vpls_worker_t *wrk)
{
  struct epoll_event ev = { .events = EPOLLIN };
  vpls_session_t *s;
  uint64_t rxbuf_size;
  int fd;

  while ((fd = accept4 (wrk->listen_fd, 0, 0, SOCK_NONBLOCK)) >= 0)
    {
      rxbuf_size = vpl_load (&vsm->rxbuf_size);
      if (rxbuf_size > wrk->rxbuf_size)
	{
	  free (wrk->rxbuf);
	  wrk->rxbuf = malloc (rxbuf_size);
	  if (!wrk->rxbuf)
	    vpl_fail ("rxbuf alloc failed");
	  wrk->rxbuf_size = rxbuf_size;
	}
      s = calloc (1, sizeof (*s));
      s->fd = fd;
      s->is_bi = vpl_load (&vsm->test_bi);
      s->pattern = vpl_load (&vsm->test_bytes) ? vsm->pattern : 0;
      if (s->is_bi && !(s->buf = malloc (wrk->rxbuf_size)))
	vpl_fail ("echo buffer alloc failed");
      if (wrk->n_sessions == wrk->max_sessions)
	{
	  wrk->max_sessions = wrk->max_sessions ? 2 * wrk->max_sessions : 64;
	  wrk->sessions = realloc (wrk->sessions, wrk->max_sessions * sizeof (s));
	}
      s->index = wrk->n_sessions;
      wrk->sessions[wrk->n_sessions++] = s;
      ev.data.ptr = s;
      if (epoll_ctl (wrk->epfd, EPOLL_CTL_ADD, fd, &ev))
	{
	  vpl_warn ("epoll_ctl: %s", strerror (errno));
	  vpls_session_close (wrk, s);
	}
    }
  if (errno != EAGAIN && errno != EINTR)
    vpl_warn ("accept: %s", strerror (errno));
}

static void *
vpls_worker_loop (void *arg)
{
  vpls_main_t *vsm = &vpls_main;
  vpls_worker_t *wrk = arg;
  struct epoll_event evts[VPL_MAX_EVENTS];
  vpls_session_t *s;
  uint32_t gen;
  int n, j;

  vpl_pin_self (wrk->cpu);

  while (1)
    {
      n = epoll_wait (wrk->epfd, evts, VPL_MAX_EVENTS, 100);
      gen = vpl_load (&vsm->cleanup_gen);
      if (gen != wrk->cleanup_gen)
	{
	  while (wrk->n_sessions)
	    vpls_session_close (wrk, wrk->sessions[0]);
	  wrk->cleanup_gen = gen;
	  continue;
	}
      for (j = 0; j < n; j++)
	{
	  if (!evts[j].data.ptr)
	    {
	      vpls_accept (vsm, wrk);
	      continue;
	    }
	  s = evts[j].data.ptr;
	  if (s->is_bi)
	    vpls_session_echo (vsm, wrk, s);
	  else
	    vpls_session_rx (vsm, wrk, s);
	}
    }
  return 0;
}

static int
vpls_listen (vpls_main_t *vsm, uint16_t port, int reuseport)
{
  struct sockaddr_storage ss = vsm->addr;
  int fd, one = 1;

  vpl_set_port (&ss, port);
  fd = socket (ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK, 0);
  if (fd < 0)
    vpl_fail ("socket: %s", strerror (errno));
  if (setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one)))
    vpl_fail ("SO_REUSEADDR: %s", strerror (errno));
  if (reuseport && setsockopt (fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof (one)))
    vpl_fail ("SO_REUSEPORT: %s", strerror (errno));
  /* Accepted sessions inherit these */
  if (reuseport && vpl_sock_opts (fd, vsm->cc, vsm->sockbuf))
    exit (1);
  if (bind (fd, (struct sockaddr *) &ss, vsm->addr_len) || listen (fd, 4096))
    vpl_fail ("bind/listen on port %u: %s", port, strerror (errno));
  return fd;
}

static void
vpls_counters_get (vpls_main_t *vsm, vpls_counters_t *c)
{
  vpls_worker_t *wrk;
  uint32_t i;

  memset (c, 0, sizeof (*c));
  for (i = 0; i < vsm->n_workers; i++)
    {
      wrk = &vsm->workers[i];
      c->rx_bytes += vpl_load (&wrk->rx_bytes);
      c->tx_bytes += vpl_load (&wrk->tx_bytes);
      c->rx_calls += vpl_load (&wrk->rx_calls);
      c->n_resets += vpl_load (&wrk->n_resets);
      c->n_check_fail += vpl_load (&wrk->n_check_fail);
    }
}

static void
vpls_test_stop (vpls_main_t *vsm)
{
  uint64_t first = UINT64_MAX, last = 0, ns, n_open = 0;
  vpls_counters_t now;
  vpl_cpu_t cpu_end;
  double usr, sys;
  vpls_worker_t *wrk;
  uint32_t i;

  vpls_counters_get (vsm, &now);
  now.rx_bytes -= vsm->base.rx_bytes;
  now.tx_bytes -= vsm->base.tx_bytes;
  now.rx_calls -= vsm->base.rx_calls;
  now.n_resets -= vsm->base.n_resets;
  now.n_check_fail -= vsm->base.n_check_fail;
  for (i = 0; i < vsm->n_workers; i++)
    {
      wrk = &vsm->workers[i];
      n_open += vpl_load (&wrk->n_sessions);
      if (vpl_load (&wrk->rx_gen) != vsm->test_gen)
	continue;
      first = vpl_min (first, vpl_load (&wrk->first_rx_ns));
      last = vpl_max (last, vpl_load (&wrk->last_rx_ns));
    }
  ns = last > first ? last - first : 0;

  /* The client waits a second after the data before it sends STOP */
  vpl_cpu_sample (&cpu_end);
  cpu_end.wall_ns -= VPL_DELAY_DISCONNECT * 1000000000ULL;
  vpl_cpu_pct (&vsm->cpu_start, &cpu_end, &usr, &sys);

  printf ("\nSERVER RESULTS: %s, %.3f s from first to last byte\n", vsm->test_bi ? "bi" : "uni",
	  vpl_ns_to_s (ns));
  printf ("  rx: %" PRIu64 " bytes, %.3f Gbps, %" PRIu64 " reads\n", now.rx_bytes,
	  vpl_gbps (now.rx_bytes, ns), now.rx_calls);
  if (vsm->test_bi)
    printf ("  tx: %" PRIu64 " bytes, %.3f Gbps\n", now.tx_bytes, vpl_gbps (now.tx_bytes, ns));
  printf ("  cpu: %.1f%% of a core (usr %.1f%% sys %.1f%%)\n", usr + sys, usr, sys);
  if (n_open || now.n_resets || now.n_check_fail)
    printf ("  open sessions %" PRIu64 " resets %" PRIu64 " check failures %" PRIu64 "\n", n_open,
	    now.n_resets, now.n_check_fail);
  printf ("RESULT test=%s secs=%.3f rx_bytes=%" PRIu64 " rx_gbps=%.3f tx_bytes=%" PRIu64
	  " tx_gbps=%.3f cpu=%.1f usr=%.1f sys=%.1f resets=%" PRIu64 " check_fail=%" PRIu64 "\n",
	  vsm->test_bi ? "bi" : "uni", vpl_ns_to_s (ns), now.rx_bytes, vpl_gbps (now.rx_bytes, ns),
	  now.tx_bytes, vpl_gbps (now.tx_bytes, ns), usr + sys, usr, sys, now.n_resets,
	  now.n_check_fail);
  fflush (stdout);

  /* Keep the rx stats for the post test sync */
  vsm->base.rx_bytes = now.rx_bytes;
  vsm->base.rx_calls = now.rx_calls;
  if (n_open)
    vpl_add (&vsm->cleanup_gen, 1);
}

static void
vpls_reply (vpls_main_t *vsm, vperf_cfg_t *cfg)
{
  if (cfg->verbose)
    {
      printf ("Replying to cfg message:\n");
      vperf_cfg_dump (cfg, 0 /* is_client */);
    }
  if (vpl_send_all (vsm->ctrl_fd, cfg, sizeof (*cfg)))
    vpl_warn ("ctrl send failed: %s", strerror (errno));
}

static void
vpls_ctrl_close (vpls_main_t *vsm)
{
  close (vsm->ctrl_fd);
  vsm->ctrl_fd = -1;
  vsm->is_done = 0;
  vpl_add (&vsm->cleanup_gen, 1);
}

/* Returns 1 if the server should exit */
static int
vpls_handle_cfg (vpls_main_t *vsm, vperf_cfg_t *cfg)
{
  if (cfg->verbose)
    {
      printf ("Received cfg message:\n");
      vperf_cfg_dump (cfg, 0 /* is_client */);
    }
  if (cfg->test != VPERF_TEST_TYPE_EXIT &&
      (!vpl_buf_size_valid (cfg->rxbuf_size) || !vpl_buf_size_valid (cfg->txbuf_size)))
    {
      vpl_warn ("invalid buffer sizes, rx %" PRIu64 " tx %" PRIu64, cfg->rxbuf_size,
		cfg->txbuf_size);
      vpls_reply (vsm, &vsm->cfg);
      return 0;
    }

  switch (cfg->test)
    {
    case VPERF_TEST_TYPE_NONE:
    case VPERF_TEST_TYPE_ECHO:
      /* Post test sync, the client reads our rx stats */
      if (vsm->is_done)
	{
	  cfg->total_bytes = vsm->base.rx_bytes;
	  cfg->num_reads = vsm->base.rx_calls;
	  vsm->is_done = 0;
	}
      vpls_reply (vsm, cfg);
      break;

    case VPERF_TEST_TYPE_UNI:
    case VPERF_TEST_TYPE_BI:
      cfg->ctrl_handle = vsm->ctrl_fd;
      vsm->cfg = *cfg;
      if (cfg->cmd == VPERF_CMD_START)
	{
	  vpl_store (&vsm->test_bi, cfg->test == VPERF_TEST_TYPE_BI);
	  vpl_store (&vsm->rxbuf_size, cfg->rxbuf_size);
	  if (cfg->test_bytes && vsm->pattern_len < cfg->rxbuf_size)
	    {
	      vsm->pattern = vpl_pattern_alloc (cfg->rxbuf_size);
	      vsm->pattern_len = cfg->rxbuf_size;
	    }
	  vpl_store (&vsm->test_bytes, cfg->test_bytes);
	  vpls_counters_get (vsm, &vsm->base);
	  vpl_add (&vsm->test_gen, 1);
	  vpl_cpu_sample (&vsm->cpu_start);
	  printf ("Starting %s-directional test, %u sessions\n",
		  cfg->test == VPERF_TEST_TYPE_BI ? "bi" : "uni", cfg->num_test_sessions);
	  fflush (stdout);
	}
      else if (cfg->cmd == VPERF_CMD_STOP)
	{
	  vpls_test_stop (vsm);
	  vsm->is_done = 1;
	}
      vpls_reply (vsm, cfg);
      break;

    case VPERF_TEST_TYPE_EXIT:
      printf ("Client asked the server to exit\n");
      vpls_ctrl_close (vsm);
      return 1;

    default:
      vpl_warn ("unknown test type %u", cfg->test);
      break;
    }
  return 0;
}

static void
vpls_ctrl_loop (vpls_main_t *vsm)
{
  struct pollfd pfd[2];
  uint8_t buf[4096];
  vperf_cfg_t *cfg = (vperf_cfg_t *) buf;
  ssize_t n;
  int fd;

  while (1)
    {
      pfd[0].fd = vsm->ctrl_listen_fd;
      pfd[0].events = POLLIN;
      pfd[1].fd = vsm->ctrl_fd;
      pfd[1].events = POLLIN;
      if (poll (pfd, vsm->ctrl_fd >= 0 ? 2 : 1, -1) < 0)
	{
	  if (errno == EINTR)
	    continue;
	  vpl_fail ("poll: %s", strerror (errno));
	}
      if (pfd[0].revents & POLLIN)
	{
	  while ((fd = accept4 (vsm->ctrl_listen_fd, 0, 0, 0)) >= 0)
	    {
	      if (vsm->ctrl_fd >= 0)
		{
		  vpl_warn ("ctrl session already exists, closing new one");
		  close (fd);
		  continue;
		}
	      vsm->ctrl_fd = fd;
	      vpl_set_nodelay (fd);
	      printf ("Ctrl session connected\n");
	      fflush (stdout);
	    }
	}
      if (vsm->ctrl_fd < 0 || !(pfd[1].revents & (POLLIN | POLLHUP | POLLERR)))
	continue;

      n = recv (vsm->ctrl_fd, buf, sizeof (buf), 0);
      if (n <= 0)
	{
	  printf ("Ctrl session closed\n");
	  fflush (stdout);
	  vpls_ctrl_close (vsm);
	  continue;
	}
      if (n >= (ssize_t) sizeof (cfg->magic) && cfg->magic == VPERF_CFG_CTRL_MAGIC)
	{
	  if (n < (ssize_t) sizeof (*cfg) &&
	      vpl_recv_all (vsm->ctrl_fd, buf + n, sizeof (*cfg) - n))
	    {
	      vpls_ctrl_close (vsm);
	      continue;
	    }
	  if (vpls_handle_cfg (vsm, cfg))
	    return;
	}
      else
	{
	  /* Echo test: send the string back */
	  buf[n < (ssize_t) sizeof (buf) ? n : (ssize_t) sizeof (buf) - 1] = 0;
	  printf ("Echo: %s\n", (char *) buf);
	  vpl_send_all (vsm->ctrl_fd, buf, strlen ((char *) buf) + 1);
	}
    }
}

static void
print_usage_and_exit (void)
{
  fprintf (stderr,
	   "vperf_linux_server [OPTIONS] [port]\n"
	   "  Ctrl session on port (default %u), data on port + 1.\n"
	   "  -h               Print this message and exit.\n"
	   "  -6               Listen on IPv6.\n"
	   "  -B <addr>        Listen on addr.\n"
	   "  -w <N>           Use N worker threads (default 1).\n"
	   "  -p <proto>       Transport, only tcp.\n"
	   "  -a <cpus>        Pin workers to cpus, e.g. 2,4-6. Worker n gets the nth cpu.\n"
	   "  -C <algo>        Congestion control algorithm.\n"
	   "  -W <bytes>       Socket buffer size, disables autotuning.\n",
	   VPL_SERVER_PORT);
  exit (1);
}

int
main (int argc, char **argv)
{
  vpls_main_t *vsm = &vpls_main;
  struct epoll_event ev = { .events = EPOLLIN, .data.ptr = 0 };
  const char *bind_addr = 0;
  uint16_t port = VPL_SERVER_PORT;
  vpls_worker_t *wrk;
  uint64_t v;
  uint32_t i;
  int c;

  vsm->family = AF_INET;
  vsm->n_workers = 1;
  vsm->ctrl_fd = -1;
  vperf_cfg_init (&vsm->cfg);

  opterr = 0;
  while ((c = getopt (argc, argv, "h6B:w:p:a:C:W:")) != -1)
    switch (c)
      {
      case '6':
	vsm->family = AF_INET6;
	break;
      case 'B':
	bind_addr = optarg;
	break;
      case 'w':
	if (vpl_parse_size (optarg, &v) || !v || v > VPL_MAX_CPUS)
	  print_usage_and_exit ();
	vsm->n_workers = v;
	break;
      case 'p':
	if (strcmp (optarg, "tcp"))
	  {
	    vpl_warn ("only tcp is supported");
	    print_usage_and_exit ();
	  }
	break;
      case 'a':
	if (vpl_parse_cpus (optarg, &vsm->cpus, &vsm->n_cpus))
	  {
	    vpl_warn ("invalid cpu list %s", optarg);
	    print_usage_and_exit ();
	  }
	break;
      case 'C':
	vsm->cc = optarg;
	break;
      case 'W':
	if (vpl_parse_size (optarg, &v) || v > INT_MAX)
	  print_usage_and_exit ();
	vsm->sockbuf = v;
	break;
      case '?':
	vpl_warn ("invalid option -%c or missing argument", optopt);
	/* fallthrough */
      case 'h':
      default:
	print_usage_and_exit ();
      }
  if (argc > optind + 1)
    print_usage_and_exit ();
  if (argc == optind + 1)
    port = atoi (argv[optind]);

  if (vpl_resolve (bind_addr, port, bind_addr ? AF_UNSPEC : vsm->family, &vsm->addr,
		   &vsm->addr_len))
    return 1;
  signal (SIGPIPE, SIG_IGN);
  vpl_pin_process (vsm->cpus, vsm->n_cpus);

  vsm->ctrl_listen_fd = vpls_listen (vsm, port, 0);
  vsm->workers = calloc (vsm->n_workers, sizeof (vpls_worker_t));
  for (i = 0; i < vsm->n_workers; i++)
    {
      wrk = &vsm->workers[i];
      wrk->index = i;
      wrk->cpu = vsm->n_cpus ? vsm->cpus[i % vsm->n_cpus] : -1;
      wrk->epfd = epoll_create1 (0);
      wrk->listen_fd = vpls_listen (vsm, port + 1, 1);
      if (wrk->epfd < 0 || epoll_ctl (wrk->epfd, EPOLL_CTL_ADD, wrk->listen_fd, &ev))
	vpl_fail ("worker %u init failed: %s", i, strerror (errno));
      if (pthread_create (&wrk->thread, 0, vpls_worker_loop, wrk))
	vpl_fail ("pthread_create failed");
    }

  printf ("Waiting for client ctrl connection on port %u, data on %u ...\n", port, port + 1);
  fflush (stdout);
  vpls_ctrl_loop (vsm);
  return 0;
}
