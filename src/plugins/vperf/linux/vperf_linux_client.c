/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

/* vperf client over Linux sockets. Runs one uni or bi-directional tcp test against any vperf
 * server: builtin, VCL or vperf_linux_server. A session is done once the server closes it after
 * the client's FIN, so the measured time includes draining the socket buffers. */

#include <vperf/linux/vperf_linux.h>

typedef enum
{
  VPLC_S_CONNECTING,
  VPLC_S_SENDING,
  VPLC_S_DRAINING,
  VPLC_S_DONE,
} vplc_state_t;

typedef struct
{
  int fd;
  vplc_state_t state;
  uint64_t tx_bytes;
  uint64_t rx_bytes;
  uint64_t tx_done_ns;
  uint32_t n_check_fail;
} vplc_session_t;

typedef struct
{
  pthread_t thread;
  uint32_t index;
  int cpu;
  int epfd;
  vplc_session_t *sessions;
  uint32_t n_sessions;
  uint32_t n_active;
  uint32_t n_sending;
  uint8_t *rxbuf;
  uint64_t tx_end_ns; /* last session to stop sending */
  uint64_t stop_ns;   /* last session to close */
  uint64_t max_drain_ns;
  /* Written by the worker, read by main for interval reports */
  uint64_t tx_bytes;
  uint64_t rx_bytes;
  uint64_t tx_calls;
  uint64_t rx_calls;
  uint64_t tx_eagain;
  uint32_t n_resets;
  uint32_t n_errors;
  uint32_t n_unclosed;
  uint32_t n_check_fail;
  int failed;
} vplc_worker_t;

typedef struct
{
  vperf_cfg_t cfg;
  int ctrl_fd;
  int family;
  struct sockaddr_storage data_addr;
  socklen_t data_addr_len;
  vplc_worker_t *workers;
  uint32_t n_workers;
  int *cpus;
  uint32_t n_cpus;
  uint64_t run_ns;   /* timed run if nonzero */
  uint64_t interval; /* report interval, seconds */
  uint64_t start_ns;
  uint64_t deadline_ns;
  uint8_t *txbuf;
  uint8_t *pattern;
  const char *cc;
  int sockbuf;
  uint8_t exit_server;
  uint8_t dump_cfg;
  uint8_t bytes_mode;
  pthread_barrier_t barrier;
  volatile int active_workers;
  volatile int stop_now;
} vplc_main_t;

static vplc_main_t vplc_main;

static int
vplc_cfg_sync (vplc_main_t *vcm, uint8_t verify)
{
  vperf_cfg_t rx_cfg;

  vcm->cfg.seq_num++;
  if (vcm->cfg.verbose)
    {
      printf ("Sending config to server:\n");
      vperf_cfg_dump (&vcm->cfg, 1 /* is_client */);
    }
  if (vpl_send_all (vcm->ctrl_fd, &vcm->cfg, sizeof (vcm->cfg)))
    {
      vpl_warn ("ctrl send failed: %s", strerror (errno));
      return -1;
    }
  if (vpl_recv_all (vcm->ctrl_fd, &rx_cfg, sizeof (rx_cfg)))
    {
      vpl_warn ("ctrl session closed while waiting for %s reply", vperf_cmd_to_str (vcm->cfg.cmd));
      return -1;
    }
  if (rx_cfg.magic != VPERF_CFG_CTRL_MAGIC)
    {
      vpl_warn ("bad server reply cfg magic 0x%x", rx_cfg.magic);
      return -1;
    }
  if (verify && !vperf_cfg_verify (&rx_cfg, &vcm->cfg))
    {
      vpl_warn ("invalid config received from server:");
      vperf_cfg_dump (&rx_cfg, 1 /* is_client */);
      return -1;
    }
  if (vcm->cfg.verbose)
    {
      printf ("Got config back from server:\n");
      vperf_cfg_dump (&rx_cfg, 1 /* is_client */);
    }
  if (vcm->cfg.cmd == VPERF_CMD_SYNC && vcm->cfg.test != VPERF_TEST_TYPE_ECHO)
    vcm->cfg.ctrl_handle = rx_cfg.ctrl_handle;
  /* Post test sync carries the server's rx stats */
  if (!verify)
    vcm->cfg = rx_cfg;
  return 0;
}

static void
vplc_session_done (vplc_worker_t *wrk, vplc_session_t *s, uint64_t now)
{
  if (s->state == VPLC_S_SENDING)
    {
      wrk->n_sending--;
      s->tx_done_ns = now;
    }
  close (s->fd);
  s->fd = -1;
  s->state = VPLC_S_DONE;
  wrk->n_active--;
  wrk->tx_end_ns = vpl_max (wrk->tx_end_ns, s->tx_done_ns);
  wrk->stop_ns = vpl_max (wrk->stop_ns, now);
  wrk->max_drain_ns = vpl_max (wrk->max_drain_ns, now - s->tx_done_ns);
  if (vplc_main.cfg.verbose)
    printf ("worker %u session %ld: tx stop %.6f s, closed %.6f s, %" PRIu64 " bytes\n", wrk->index,
	    (long) (s - wrk->sessions), vpl_ns_to_s (s->tx_done_ns - vplc_main.start_ns),
	    vpl_ns_to_s (now - vplc_main.start_ns), s->tx_bytes);
}

static void
vplc_session_tx_done (vplc_worker_t *wrk, vplc_session_t *s)
{
  struct epoll_event ev = { .events = EPOLLIN, .data.ptr = s };

  shutdown (s->fd, SHUT_WR);
  s->state = VPLC_S_DRAINING;
  wrk->n_sending--;
  s->tx_done_ns = vpl_now_ns ();
  epoll_ctl (wrk->epfd, EPOLL_CTL_MOD, s->fd, &ev);
}

static void
vplc_session_tx (vplc_main_t *vcm, vplc_worker_t *wrk, vplc_session_t *s)
{
  uint64_t txbuf_size = vcm->cfg.txbuf_size, off, len;
  ssize_t rv;
  int i;

  for (i = 0; i < VPL_IO_BUDGET; i++)
    {
      /* Keep the stream offset aligned to the buffer so the stream is a contiguous pattern */
      off = s->tx_bytes % txbuf_size;
      len = txbuf_size - off;
      if (vcm->bytes_mode)
	len = vpl_min (len, vcm->cfg.total_bytes - s->tx_bytes);
      rv = send (s->fd, vcm->txbuf + off, len, MSG_NOSIGNAL);
      wrk->tx_calls++;
      if (rv < 0)
	{
	  if (errno == EAGAIN || errno == EINTR)
	    {
	      wrk->tx_eagain++;
	      return;
	    }
	  if (errno == ECONNRESET || errno == EPIPE)
	    wrk->n_resets++;
	  else
	    wrk->n_errors++;
	  vpl_warn ("session %ld send: %s", (long) (s - wrk->sessions), strerror (errno));
	  vplc_session_done (wrk, s, vpl_now_ns ());
	  return;
	}
      s->tx_bytes += rv;
      vpl_store (&wrk->tx_bytes, wrk->tx_bytes + rv);
      if (vcm->bytes_mode && s->tx_bytes >= vcm->cfg.total_bytes)
	{
	  vplc_session_tx_done (wrk, s);
	  return;
	}
    }
}

/* With -V, describe the first mismatch of a session: where it is and whether the rest of the read
 * is the pattern shifted by a constant, i.e., bytes lost or duplicated, or something else */
static void
vplc_check_fail (vplc_main_t *vcm, vplc_worker_t *wrk, vplc_session_t *s, ssize_t n)
{
  uint8_t *buf = wrk->rxbuf, exp, shift;
  ssize_t i, j, n_shifted = 0;

  wrk->n_check_fail++;
  if (!vcm->cfg.verbose || s->n_check_fail++)
    return;
  for (i = 0; i < n; i++)
    if (buf[i] != ((s->rx_bytes + i) & 0xff))
      break;
  exp = (s->rx_bytes + i) & 0xff;
  shift = buf[i] - exp;
  for (j = i; j < n; j++)
    n_shifted += buf[j] == (uint8_t) ((s->rx_bytes + j + shift) & 0xff);
  printf ("worker %u session %ld: first check failure at stream offset %" PRIu64
	  " (read of %zd at %" PRIu64 ", byte %zd): expected 0x%02x got 0x%02x, %zd of %zd bytes "
	  "after it match a shift of %u\n",
	  wrk->index, (long) (s - wrk->sessions), s->rx_bytes + i, n, s->rx_bytes, i, exp, buf[i],
	  n_shifted, n - i, shift);
}

static void
vplc_session_rx (vplc_main_t *vcm, vplc_worker_t *wrk, vplc_session_t *s)
{
  ssize_t rv;
  int i;

  for (i = 0; i < VPL_IO_BUDGET; i++)
    {
      rv = recv (s->fd, wrk->rxbuf, vcm->cfg.rxbuf_size, 0);
      wrk->rx_calls++;
      if (rv > 0)
	{
	  if (vcm->pattern && vpl_pattern_check (vcm->pattern, s->rx_bytes, wrk->rxbuf, rv))
	    vplc_check_fail (vcm, wrk, s, rv);
	  s->rx_bytes += rv;
	  vpl_store (&wrk->rx_bytes, wrk->rx_bytes + rv);
	  continue;
	}
      if (rv < 0 && (errno == EAGAIN || errno == EINTR))
	return;
      if (rv < 0)
	{
	  if (errno == ECONNRESET)
	    wrk->n_resets++;
	  else
	    wrk->n_errors++;
	  vpl_warn ("session %ld recv: %s", (long) (s - wrk->sessions), strerror (errno));
	}
      else if (s->state == VPLC_S_SENDING)
	{
	  vpl_warn ("session %ld closed by server before the test ended",
		    (long) (s - wrk->sessions));
	  wrk->n_errors++;
	}
      vplc_session_done (wrk, s, vpl_now_ns ());
      return;
    }
}

static int
vplc_worker_connect (vplc_main_t *vcm, vplc_worker_t *wrk)
{
  struct epoll_event ev = { .events = EPOLLOUT }, evts[VPL_MAX_EVENTS];
  uint64_t deadline = vpl_now_ns () + 10 * 1000000000ULL;
  uint32_t i, n_connected = 0;
  vplc_session_t *s;
  int n, j, err;
  socklen_t len;

  for (i = 0; i < wrk->n_sessions; i++)
    {
      s = &wrk->sessions[i];
      s->fd = socket (vcm->data_addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK, 0);
      if (s->fd < 0)
	{
	  vpl_warn ("socket: %s", strerror (errno));
	  return -1;
	}
      if (vpl_sock_opts (s->fd, vcm->cc, vcm->sockbuf))
	return -1;
      if (connect (s->fd, (struct sockaddr *) &vcm->data_addr, vcm->data_addr_len) &&
	  errno != EINPROGRESS)
	{
	  vpl_warn ("connect: %s", strerror (errno));
	  return -1;
	}
      s->state = VPLC_S_CONNECTING;
      ev.data.ptr = s;
      if (epoll_ctl (wrk->epfd, EPOLL_CTL_ADD, s->fd, &ev))
	{
	  vpl_warn ("epoll_ctl: %s", strerror (errno));
	  return -1;
	}
    }

  while (n_connected < wrk->n_sessions)
    {
      if (vpl_now_ns () > deadline || vcm->stop_now)
	{
	  vpl_warn ("worker %u: only %u of %u sessions connected", wrk->index, n_connected,
		    wrk->n_sessions);
	  return -1;
	}
      n = epoll_wait (wrk->epfd, evts, VPL_MAX_EVENTS, 100);
      for (j = 0; j < n; j++)
	{
	  s = evts[j].data.ptr;
	  if (s->state != VPLC_S_CONNECTING)
	    continue;
	  len = sizeof (err);
	  if (getsockopt (s->fd, SOL_SOCKET, SO_ERROR, &err, &len) || err)
	    {
	      vpl_warn ("connect failed: %s", strerror (err));
	      return -1;
	    }
	  s->state = VPLC_S_SENDING;
	  n_connected++;
	}
    }
  return 0;
}

static void *
vplc_worker_loop (void *arg)
{
  vplc_main_t *vcm = &vplc_main;
  vplc_worker_t *wrk = arg;
  struct epoll_event ev, evts[VPL_MAX_EVENTS];
  uint64_t now, drain_deadline = 0;
  vplc_session_t *s;
  uint32_t i;
  int n, j;

  vpl_pin_self (wrk->cpu);
  wrk->epfd = epoll_create1 (0);
  wrk->rxbuf = malloc (vcm->cfg.rxbuf_size);
  if (wrk->epfd < 0 || !wrk->rxbuf)
    vpl_fail ("worker %u init failed", wrk->index);

  wrk->failed = vplc_worker_connect (vcm, wrk);

  /* Wait for all workers to connect, then for main to set the start time */
  pthread_barrier_wait (&vcm->barrier);
  pthread_barrier_wait (&vcm->barrier);
  if (vcm->stop_now)
    goto done;

  for (i = 0; i < wrk->n_sessions; i++)
    {
      s = &wrk->sessions[i];
      ev.events = EPOLLIN | EPOLLOUT;
      ev.data.ptr = s;
      epoll_ctl (wrk->epfd, EPOLL_CTL_MOD, s->fd, &ev);
    }
  wrk->n_active = wrk->n_sending = wrk->n_sessions;

  while (wrk->n_active)
    {
      n = epoll_wait (wrk->epfd, evts, VPL_MAX_EVENTS, 100);
      now = vpl_now_ns ();

      /* Timed runs stop sending at the deadline, bytes mode once all is sent. The server then
       * has some seconds to close the sessions. */
      if (!drain_deadline && (vcm->stop_now || (vcm->run_ns && now >= vcm->deadline_ns)))
	for (i = 0; i < wrk->n_sessions; i++)
	  if (wrk->sessions[i].state == VPLC_S_SENDING)
	    vplc_session_tx_done (wrk, &wrk->sessions[i]);
      if (!drain_deadline && !wrk->n_sending)
	drain_deadline = now + 5 * 1000000000ULL;
      if (drain_deadline && now > drain_deadline)
	break;

      for (j = 0; j < n; j++)
	{
	  s = evts[j].data.ptr;
	  if (s->state == VPLC_S_DONE)
	    continue;
	  if (evts[j].events & (EPOLLIN | EPOLLHUP | EPOLLERR))
	    vplc_session_rx (vcm, wrk, s);
	  if (s->state == VPLC_S_SENDING && (evts[j].events & EPOLLOUT))
	    vplc_session_tx (vcm, wrk, s);
	}
    }

  /* The server did not close these. Count them as done at their last write. */
  for (i = 0; i < wrk->n_sessions; i++)
    {
      s = &wrk->sessions[i];
      if (s->state == VPLC_S_DONE)
	continue;
      wrk->n_unclosed++;
      vplc_session_done (wrk, s, s->tx_done_ns ? s->tx_done_ns : vpl_now_ns ());
    }

done:
  close (wrk->epfd);
  vpl_add (&vcm->active_workers, -1);
  return 0;
}

static void
vplc_print_interval (vplc_main_t *vcm, uint64_t t0, uint64_t t1, uint64_t *last_tx,
		     uint64_t *last_rx)
{
  uint64_t tx = 0, rx = 0;
  uint32_t i;

  for (i = 0; i < vcm->n_workers; i++)
    {
      tx += vpl_load (&vcm->workers[i].tx_bytes);
      rx += vpl_load (&vcm->workers[i].rx_bytes);
    }
  printf ("[%6.2f-%6.2f s] tx %8.3f Gbps", vpl_ns_to_s (t0 - vcm->start_ns),
	  vpl_ns_to_s (t1 - vcm->start_ns), vpl_gbps (tx - *last_tx, t1 - t0));
  if (vcm->cfg.test == VPERF_TEST_TYPE_BI)
    printf ("  rx %8.3f Gbps", vpl_gbps (rx - *last_rx, t1 - t0));
  printf ("\n");
  fflush (stdout);
  *last_tx = tx;
  *last_rx = rx;
}

static int
vplc_run_stream (vplc_main_t *vcm)
{
  uint64_t tx = 0, rx = 0, tx_calls = 0, rx_calls = 0, eagain = 0, stop = 0, tx_end = 0, drain = 0;
  uint64_t t0, t1, t_tx, now;
  uint32_t i, resets = 0, errors = 0, unclosed = 0, check_fail = 0, sess_per_wrk, extra;
  uint64_t last_tx = 0, last_rx = 0;
  vpl_cpu_t cpu0, cpu1;
  double usr, sys, secs;
  uint32_t n_sessions = vcm->cfg.num_test_sessions;
  int failed = 0, is_bi = vcm->cfg.test == VPERF_TEST_TYPE_BI;
  vplc_worker_t *wrk;

  vcm->cfg.cmd = VPERF_CMD_START;
  if (vplc_cfg_sync (vcm, 1 /* verify */))
    return -1;

  vcm->workers = calloc (vcm->n_workers, sizeof (vplc_worker_t));
  sess_per_wrk = vcm->cfg.num_test_sessions / vcm->n_workers;
  extra = vcm->cfg.num_test_sessions % vcm->n_workers;
  for (i = 0; i < vcm->n_workers; i++)
    {
      wrk = &vcm->workers[i];
      wrk->index = i;
      wrk->cpu = vcm->n_cpus ? vcm->cpus[i % vcm->n_cpus] : -1;
      wrk->n_sessions = sess_per_wrk + (i < extra);
      wrk->sessions = calloc (wrk->n_sessions ? wrk->n_sessions : 1, sizeof (vplc_session_t));
    }

  pthread_barrier_init (&vcm->barrier, 0, vcm->n_workers + 1);
  vcm->active_workers = vcm->n_workers;
  for (i = 0; i < vcm->n_workers; i++)
    if (pthread_create (&vcm->workers[i].thread, 0, vplc_worker_loop, &vcm->workers[i]))
      vpl_fail ("pthread_create failed");

  pthread_barrier_wait (&vcm->barrier);
  for (i = 0; i < vcm->n_workers; i++)
    failed |= vcm->workers[i].failed;
  if (failed)
    vcm->stop_now = 1;
  else if (vcm->cfg.num_test_sessions > 1)
    printf ("%u sessions connected\n", vcm->cfg.num_test_sessions);
  vcm->start_ns = vpl_now_ns ();
  vcm->deadline_ns = vcm->start_ns + vcm->run_ns;
  vpl_cpu_sample (&cpu0);
  pthread_barrier_wait (&vcm->barrier);

  /* Interval reports until the workers finish */
  t0 = vcm->start_ns;
  while (vpl_load (&vcm->active_workers) > 0)
    {
      vpl_sleep_ns (10 * 1000000ULL);
      if (!vcm->interval)
	continue;
      now = vpl_now_ns ();
      if (now - t0 >= vcm->interval * 1000000000ULL)
	{
	  vplc_print_interval (vcm, t0, now, &last_tx, &last_rx);
	  t0 = now;
	}
    }

  for (i = 0; i < vcm->n_workers; i++)
    {
      wrk = &vcm->workers[i];
      pthread_join (wrk->thread, 0);
      tx += wrk->tx_bytes;
      rx += wrk->rx_bytes;
      tx_calls += wrk->tx_calls;
      rx_calls += wrk->rx_calls;
      eagain += wrk->tx_eagain;
      resets += wrk->n_resets;
      errors += wrk->n_errors;
      unclosed += wrk->n_unclosed;
      check_fail += wrk->n_check_fail;
      stop = vpl_max (stop, wrk->stop_ns);
      tx_end = vpl_max (tx_end, wrk->tx_end_ns);
      drain = vpl_max (drain, wrk->max_drain_ns);
    }
  vpl_cpu_sample (&cpu1);
  if (stop)
    cpu1.wall_ns = stop;
  vpl_cpu_pct (&cpu0, &cpu1, &usr, &sys);

  /* Let the server see the closes before stopping */
  sleep (VPL_DELAY_DISCONNECT);
  vcm->cfg.cmd = VPERF_CMD_STOP;
  if (vplc_cfg_sync (vcm, 1 /* verify */))
    return -1;
  vcm->cfg.cmd = VPERF_CMD_SYNC;
  vcm->cfg.test = VPERF_TEST_TYPE_ECHO;
  vcm->cfg.total_bytes = 0;
  if (vplc_cfg_sync (vcm, 0 /* verify */))
    return -1;

  if (failed)
    return -1;

  /* tx rate is over the send time, like a sender report. rx and the totals also count the drain,
   * from the end of sending until the server closed the sessions. */
  t1 = stop > vcm->start_ns ? stop - vcm->start_ns : 0;
  t_tx = tx_end > vcm->start_ns ? tx_end - vcm->start_ns : 0;
  secs = vpl_ns_to_s (t_tx);
  printf ("\nCLIENT RESULTS: %u sessions on %u workers, %.3f s sending, %.3f s until closed\n",
	  n_sessions, vcm->n_workers, secs, vpl_ns_to_s (t1));
  printf ("  tx: %" PRIu64 " bytes, %.3f Gbps, %" PRIu64 " sends, %" PRIu64 " eagain\n", tx,
	  vpl_gbps (tx, t_tx), tx_calls, eagain);
  printf ("  rx: %" PRIu64 " bytes, %.3f Gbps, %" PRIu64 " reads\n", rx, vpl_gbps (rx, t1),
	  rx_calls);
  printf ("  server rx: %" PRIu64 " bytes in %" PRIu64 " reads\n", vcm->cfg.total_bytes,
	  vcm->cfg.num_reads);
  printf ("  cpu: %.1f%% of a core (usr %.1f%% sys %.1f%%)\n", usr + sys, usr, sys);
  if (resets || errors || unclosed || check_fail)
    printf ("  resets %u errors %u unclosed %u check failures %u\n", resets, errors, unclosed,
	    check_fail);
  printf ("RESULT test=%s sessions=%u secs=%.3f drain_ms=%.1f tx_bytes=%" PRIu64
	  " tx_gbps=%.3f rx_bytes=%" PRIu64 " rx_gbps=%.3f server_rx_bytes=%" PRIu64
	  " cpu=%.1f usr=%.1f sys=%.1f resets=%u "
	  "errors=%u unclosed=%u check_fail=%u\n",
	  is_bi ? "bi" : "uni", n_sessions, secs, (double) drain * 1e-6, tx, vpl_gbps (tx, t_tx),
	  rx, vpl_gbps (rx, t1), vcm->cfg.total_bytes, usr + sys, usr, sys, resets, errors,
	  unclosed, check_fail);

  for (i = 0; i < vcm->n_workers; i++)
    {
      free (vcm->workers[i].sessions);
      free (vcm->workers[i].rxbuf);
    }
  free (vcm->workers);
  vcm->workers = 0;
  pthread_barrier_destroy (&vcm->barrier);

  return resets || errors || check_fail ? -1 : 0;
}

static void
vplc_sigint (int signum)
{
  vplc_main.stop_now = 1;
}

static void
print_usage_and_exit (void)
{
  fprintf (stderr,
	   "vperf_linux_client [OPTIONS] <server-addr> [port]\n"
	   "  Options are those of the VCL vperf_client where they apply:\n"
	   "  -h               Print this message and exit.\n"
	   "  -6               Prefer IPv6 when resolving <server-addr>.\n"
	   "  -c               Print the test config before the test.\n"
	   "  -X               Ask the server to exit after the test.\n"
	   "  -p <proto>       Transport, only tcp.\n"
	   "  -U               Uni-directional test (default).\n"
	   "  -B               Bi-directional test, the server echoes the data.\n"
	   "  -s <N>, -I <N>   Use N sessions (default 1).\n"
	   "  -w <N>           Use N worker threads (default 1).\n"
	   "  -N <num-writes>  Per session: send num-writes txbufs, then stop.\n"
	   "  -b <bytes>       Per session: send bytes, then stop.\n"
	   "  -T <txbuf-size>  Bytes per send (default 128k).\n"
	   "  -R <rxbuf-size>  Bytes per read, also the server's (default 512k).\n"
	   "  -V               Verbose mode.\n"
	   "  -S               Print stats every second.\n"
	   "  Options of this client only:\n"
	   "  -d <secs>        Timed run (default, 10 s if neither -N nor -b are set).\n"
	   "  -i <secs>        Report interval, 0 to disable (default 1 for timed runs).\n"
	   "  -a <cpus>        Pin workers to cpus, e.g. 2,4-6. Worker n gets the nth cpu.\n"
	   "  -C <algo>        Congestion control algorithm.\n"
	   "  -W <bytes>       Socket buffer size, disables autotuning.\n"
	   "  -Y               Test bytes: ask the server to check the payload, check echoes.\n"
	   "  Sizes take a k, m or g suffix.\n");
  exit (1);
}

static uint64_t
vplc_parse_u64 (int c, const char *str)
{
  uint64_t v;
  if (vpl_parse_size (str, &v))
    {
      vpl_warn ("invalid value %s for option -%c", str, c);
      print_usage_and_exit ();
    }
  return v;
}

static void
vplc_process_opts (vplc_main_t *vcm, int argc, char **argv)
{
  uint64_t num_writes = 0, bytes = 0, v;
  uint16_t port = VPL_SERVER_PORT;
  struct sockaddr_storage ss;
  socklen_t len;
  int c, timed = 0;

  opterr = 0;
  while ((c = getopt (argc, argv, "h6cXp:UBs:I:w:N:b:T:R:VSd:i:a:C:W:Y")) != -1)
    switch (c)
      {
      case '6':
	vcm->family = AF_INET6;
	break;
      case 'c':
	vcm->dump_cfg = 1;
	break;
      case 'X':
	vcm->exit_server = 1;
	break;
      case 'p':
	if (strcmp (optarg, "tcp"))
	  {
	    vpl_warn ("only tcp is supported");
	    print_usage_and_exit ();
	  }
	break;
      case 'U':
	vcm->cfg.test = VPERF_TEST_TYPE_UNI;
	break;
      case 'B':
	vcm->cfg.test = VPERF_TEST_TYPE_BI;
	break;
      case 's':
      case 'I':
	v = vplc_parse_u64 (c, optarg);
	if (!v || v > VPL_MAX_SESSIONS)
	  {
	    vpl_warn ("sessions must be 1 - %u", VPL_MAX_SESSIONS);
	    print_usage_and_exit ();
	  }
	vcm->cfg.num_test_sessions = v;
	break;
      case 'w':
	v = vplc_parse_u64 (c, optarg);
	if (!v || v > VPL_MAX_CPUS)
	  print_usage_and_exit ();
	vcm->n_workers = v;
	break;
      case 'N':
	num_writes = vplc_parse_u64 (c, optarg);
	break;
      case 'b':
	bytes = vplc_parse_u64 (c, optarg);
	break;
      case 'T':
      case 'R':
	v = vplc_parse_u64 (c, optarg);
	if (!vpl_buf_size_valid (v))
	  {
	    vpl_warn ("buffer sizes must be %u - %u", VPL_BUF_SIZE_MIN, VPL_BUF_SIZE_MAX);
	    print_usage_and_exit ();
	  }
	if (c == 'T')
	  vcm->cfg.txbuf_size = v;
	else
	  vcm->cfg.rxbuf_size = v;
	break;
      case 'V':
	vcm->cfg.verbose = 1;
	break;
      case 'S':
	vcm->interval = 1;
	break;
      case 'd':
	vcm->run_ns = (uint64_t) (strtod (optarg, 0) * 1e9);
	if (!vcm->run_ns)
	  print_usage_and_exit ();
	timed = 1;
	break;
      case 'i':
	vcm->interval = vplc_parse_u64 (c, optarg);
	break;
      case 'a':
	if (vpl_parse_cpus (optarg, &vcm->cpus, &vcm->n_cpus))
	  {
	    vpl_warn ("invalid cpu list %s", optarg);
	    print_usage_and_exit ();
	  }
	break;
      case 'C':
	vcm->cc = optarg;
	break;
      case 'W':
	vcm->sockbuf = vplc_parse_u64 (c, optarg);
	break;
      case 'Y':
	vcm->cfg.test_bytes = 1;
	break;
      case '?':
	vpl_warn ("invalid option -%c or missing argument", optopt);
	/* fallthrough */
      case 'h':
      default:
	print_usage_and_exit ();
      }

  if (argc < optind + 1 || argc > optind + 2)
    print_usage_and_exit ();
  if (argc == optind + 2)
    port = atoi (argv[optind + 1]);

  if (timed && (num_writes || bytes))
    {
      vpl_warn ("-d does not go with -N or -b");
      print_usage_and_exit ();
    }
  if (num_writes)
    vcm->cfg.num_writes = num_writes;
  else if (bytes)
    {
      if (bytes % vcm->cfg.txbuf_size)
	{
	  vpl_warn ("bytes must be a multiple of the txbuf size");
	  print_usage_and_exit ();
	}
      vcm->cfg.num_writes = bytes / vcm->cfg.txbuf_size;
    }
  vcm->bytes_mode = num_writes || bytes;
  if (!vcm->bytes_mode)
    {
      if (!vcm->run_ns)
	vcm->run_ns = 10 * 1000000000ULL;
      if (vcm->interval == (uint64_t) ~0)
	vcm->interval = 1;
      /* Servers that count bytes never see the end of a timed run */
      vcm->cfg.num_writes = UINT64_MAX / vcm->cfg.txbuf_size;
    }
  if (vcm->interval == (uint64_t) ~0)
    vcm->interval = 0;
  vcm->cfg.total_bytes = vcm->cfg.num_writes * vcm->cfg.txbuf_size;
  if (vcm->cfg.test_bytes && vcm->cfg.txbuf_size % 256)
    {
      vpl_warn ("test bytes needs a txbuf size that is a multiple of 256");
      print_usage_and_exit ();
    }

  if (vpl_resolve (argv[optind], port, vcm->family, &ss, &len))
    exit (1);
  vcm->data_addr = ss;
  vcm->data_addr_len = len;
  vcm->cfg.address_ip6 = ss.ss_family == AF_INET6;
}

static int
vplc_ctrl_connect (vplc_main_t *vcm)
{
  struct sockaddr_storage ss = vcm->data_addr;
  uint16_t port;

  /* data_addr has the ctrl port until here */
  vcm->ctrl_fd = socket (ss.ss_family, SOCK_STREAM, 0);
  if (vcm->ctrl_fd < 0 || connect (vcm->ctrl_fd, (struct sockaddr *) &ss, vcm->data_addr_len))
    {
      vpl_warn ("ctrl connect failed: %s", strerror (errno));
      return -1;
    }
  if (vpl_set_nodelay (vcm->ctrl_fd))
    {
      vpl_warn ("ctrl TCP_NODELAY: %s", strerror (errno));
      return -1;
    }
  port = ntohs (ss.ss_family == AF_INET6 ? ((struct sockaddr_in6 *) &ss)->sin6_port :
					   ((struct sockaddr_in *) &ss)->sin_port);
  vpl_set_port (&vcm->data_addr, port + 1);
  return 0;
}

int
main (int argc, char **argv)
{
  vplc_main_t *vcm = &vplc_main;
  struct sigaction sa = { .sa_handler = vplc_sigint };
  int rv;

  vperf_cfg_init (&vcm->cfg);
  vcm->cfg.txbuf_size = 128 << 10;
  vcm->n_workers = 1;
  vcm->interval = ~0;
  vcm->ctrl_fd = -1;
  vplc_process_opts (vcm, argc, argv);
  sigaction (SIGINT, &sa, 0);
  signal (SIGPIPE, SIG_IGN);
  vpl_pin_process (vcm->cpus, vcm->n_cpus);

  if (vcm->cfg.test_bytes)
    {
      vcm->pattern = vpl_pattern_alloc (vpl_max (vcm->cfg.rxbuf_size, vcm->cfg.txbuf_size));
      vcm->txbuf = vcm->pattern;
    }
  else
    {
      uint64_t i;
      vcm->txbuf = malloc (vcm->cfg.txbuf_size);
      if (!vcm->txbuf)
	vpl_fail ("txbuf alloc failed");
      for (i = 0; i < vcm->cfg.txbuf_size; i++)
	vcm->txbuf[i] = i & 0xff;
    }

  if (vplc_ctrl_connect (vcm))
    return 1;

  vcm->cfg.cmd = VPERF_CMD_SYNC;
  if (vplc_cfg_sync (vcm, 1 /* verify */))
    return 1;
  if (vcm->dump_cfg)
    vperf_cfg_dump (&vcm->cfg, 1 /* is_client */);

  printf ("%s-directional tcp test, %u sessions, %s\n",
	  vcm->cfg.test == VPERF_TEST_TYPE_BI ? "Bi" : "Uni", vcm->cfg.num_test_sessions,
	  vcm->bytes_mode ? "bytes per session set" : "timed");
  rv = vplc_run_stream (vcm);

  if (vcm->exit_server)
    {
      vcm->cfg.test = VPERF_TEST_TYPE_EXIT;
      vpl_send_all (vcm->ctrl_fd, &vcm->cfg, sizeof (vcm->cfg));
      sleep (1);
    }
  close (vcm->ctrl_fd);
  return rv ? 1 : 0;
}
