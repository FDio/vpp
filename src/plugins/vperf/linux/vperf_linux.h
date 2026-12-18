/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

/* vperf_linux.h: helpers shared by the vperf client and server that use Linux sockets. They speak
 * the vperf control protocol, so they test against the builtin and VCL vperf apps, against each
 * other, and through any TCP stack. Only libc is needed, so they also build outside of VPP:
 *   cc -O2 -I src/plugins -o vperf_linux_client src/plugins/vperf/linux/vperf_linux_client.c
 */

#ifndef __included_vperf_linux_h__
#define __included_vperf_linux_h__

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <vperf/vperf_cfg.h>

#define VPL_SERVER_PORT	     22000
#define VPL_DELAY_DISCONNECT 1 /* seconds the client waits after the data before STOP */
#define VPL_BUF_SIZE_MIN     128
#define VPL_BUF_SIZE_MAX     INT_MAX
#define VPL_MAX_SESSIONS     ((uint32_t) 1e6)
#define VPL_MAX_EVENTS	     64
#define VPL_IO_BUDGET	     16 /* reads or writes per session per wakeup */
#define VPL_MAX_CPUS	     1024

#define vpl_warn(_fmt, _args...) fprintf (stderr, "vperf: " _fmt "\n", ##_args)
#define vpl_fail(_fmt, _args...)                                                                   \
  do                                                                                               \
    {                                                                                              \
      vpl_warn (_fmt, ##_args);                                                                    \
      exit (1);                                                                                    \
    }                                                                                              \
  while (0)

#define vpl_load(_p)	  __atomic_load_n (_p, __ATOMIC_RELAXED)
#define vpl_store(_p, _v) __atomic_store_n (_p, _v, __ATOMIC_RELAXED)
#define vpl_add(_p, _v)	  __atomic_fetch_add (_p, _v, __ATOMIC_RELAXED)
#define vpl_min(_a, _b)	  ((_a) < (_b) ? (_a) : (_b))
#define vpl_max(_a, _b)	  ((_a) > (_b) ? (_a) : (_b))

static inline uint64_t
vpl_now_ns (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t) ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static inline double
vpl_ns_to_s (uint64_t ns)
{
  return (double) ns * 1e-9;
}

static inline double
vpl_gbps (uint64_t bytes, uint64_t ns)
{
  return ns ? (double) bytes * 8 / (double) ns : 0;
}

static inline void
vpl_sleep_ns (uint64_t ns)
{
  struct timespec ts = { .tv_sec = ns / 1000000000ULL, .tv_nsec = ns % 1000000000ULL };
  while (nanosleep (&ts, &ts) && errno == EINTR)
    ;
}

/* Sizes take an optional k, m or g suffix, in powers of 1024 */
static inline int
vpl_parse_size (const char *str, uint64_t *size)
{
  unsigned long long v;
  char *end;

  while (isspace ((unsigned char) *str))
    str++;
  if (*str == '-')
    return -1;
  errno = 0;
  v = strtoull (str, &end, 0);
  if (end == str || errno == ERANGE)
    return -1;
  switch (tolower ((unsigned char) *end))
    {
    case 'g':
      v <<= 10;
      /* fallthrough */
    case 'm':
      v <<= 10;
      /* fallthrough */
    case 'k':
      v <<= 10;
      end++;
      break;
    default:
      break;
    }
  if (*end)
    return -1;
  *size = v;
  return 0;
}

static inline int
vpl_buf_size_valid (uint64_t size)
{
  return size >= VPL_BUF_SIZE_MIN && size <= VPL_BUF_SIZE_MAX;
}

/* Parses a cpu list such as "2,4-6" */
static inline int
vpl_parse_cpus (const char *str, int **cpus, uint32_t *n_cpus)
{
  const char *p = str;
  long a, b;
  char *end;

  *n_cpus = 0;
  while (*p)
    {
      a = strtol (p, &end, 10);
      if (end == p || a < 0 || a >= VPL_MAX_CPUS)
	return -1;
      b = a;
      if (*end == '-')
	{
	  p = end + 1;
	  b = strtol (p, &end, 10);
	  if (end == p || b < a || b >= VPL_MAX_CPUS)
	    return -1;
	}
      for (; a <= b; a++)
	{
	  *cpus = realloc (*cpus, (*n_cpus + 1) * sizeof (int));
	  (*cpus)[(*n_cpus)++] = a;
	}
      if (*end == ',')
	end++;
      else if (*end)
	return -1;
      p = end;
    }
  return *n_cpus ? 0 : -1;
}

static inline void
vpl_pin_self (int cpu)
{
  cpu_set_t set;

  if (cpu < 0)
    return;
  CPU_ZERO (&set);
  CPU_SET (cpu, &set);
  if (pthread_setaffinity_np (pthread_self (), sizeof (set), &set))
    vpl_warn ("failed to pin thread to cpu %d", cpu);
}

static inline void
vpl_pin_process (int *cpus, uint32_t n_cpus)
{
  cpu_set_t set;
  uint32_t i;

  if (!n_cpus)
    return;
  CPU_ZERO (&set);
  for (i = 0; i < n_cpus; i++)
    CPU_SET (cpus[i], &set);
  if (sched_setaffinity (0, sizeof (set), &set))
    vpl_warn ("failed to set process affinity");
}

static inline int
vpl_sock_opts (int fd, const char *cc, int sockbuf)
{
  if (cc && setsockopt (fd, IPPROTO_TCP, TCP_CONGESTION, cc, strlen (cc)))
    {
      vpl_warn ("setting congestion control %s failed: %s", cc, strerror (errno));
      return -1;
    }
  if (sockbuf > 0 && (setsockopt (fd, SOL_SOCKET, SO_SNDBUF, &sockbuf, sizeof (sockbuf)) ||
		      setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &sockbuf, sizeof (sockbuf))))
    {
      vpl_warn ("setting socket buffers to %d failed: %s", sockbuf, strerror (errno));
      return -1;
    }
  return 0;
}

static inline int
vpl_set_nodelay (int fd)
{
  int one = 1;
  return setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof (one));
}

static inline int
vpl_send_all (int fd, const void *buf, size_t len)
{
  const uint8_t *p = buf;
  ssize_t rv;

  while (len)
    {
      rv = send (fd, p, len, MSG_NOSIGNAL);
      if (rv < 0)
	{
	  if (errno == EINTR)
	    continue;
	  return -1;
	}
      p += rv;
      len -= rv;
    }
  return 0;
}

/* Returns 0 on success, -1 on error or if the peer closed before len bytes */
static inline int
vpl_recv_all (int fd, void *buf, size_t len)
{
  uint8_t *p = buf;
  ssize_t rv;

  while (len)
    {
      rv = recv (fd, p, len, 0);
      if (rv <= 0)
	{
	  if (rv < 0 && errno == EINTR)
	    continue;
	  return -1;
	}
      p += rv;
      len -= rv;
    }
  return 0;
}

static inline int
vpl_resolve (const char *host, uint16_t port, int family, struct sockaddr_storage *ss,
	     socklen_t *len)
{
  struct addrinfo hints = { 0 }, *res;
  char port_str[8];
  int rv;

  hints.ai_family = family;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = host ? 0 : AI_PASSIVE;
  snprintf (port_str, sizeof (port_str), "%u", port);
  if ((rv = getaddrinfo (host, port_str, &hints, &res)))
    {
      vpl_warn ("failed to resolve %s: %s", host ? host : "any", gai_strerror (rv));
      return -1;
    }
  memcpy (ss, res->ai_addr, res->ai_addrlen);
  *len = res->ai_addrlen;
  freeaddrinfo (res);
  return 0;
}

static inline void
vpl_set_port (struct sockaddr_storage *ss, uint16_t port)
{
  if (ss->ss_family == AF_INET6)
    ((struct sockaddr_in6 *) ss)->sin6_port = htons (port);
  else
    ((struct sockaddr_in *) ss)->sin_port = htons (port);
}

/* Process cpu time, to report it as a share of one core */
typedef struct
{
  uint64_t wall_ns;
  uint64_t usr_ns;
  uint64_t sys_ns;
} vpl_cpu_t;

static inline void
vpl_cpu_sample (vpl_cpu_t *c)
{
  struct rusage ru;

  getrusage (RUSAGE_SELF, &ru);
  c->wall_ns = vpl_now_ns ();
  c->usr_ns = ru.ru_utime.tv_sec * 1000000000ULL + ru.ru_utime.tv_usec * 1000ULL;
  c->sys_ns = ru.ru_stime.tv_sec * 1000000000ULL + ru.ru_stime.tv_usec * 1000ULL;
}

static inline void
vpl_cpu_pct (vpl_cpu_t *a, vpl_cpu_t *b, double *usr, double *sys)
{
  double wall = (double) (b->wall_ns - a->wall_ns);

  *usr = wall > 0 ? 100.0 * (double) (b->usr_ns - a->usr_ns) / wall : 0;
  *sys = wall > 0 ? 100.0 * (double) (b->sys_ns - a->sys_ns) / wall : 0;
}

/* Test bytes: byte n of a stream is n & 0xff, like the vperf clients send it. Checking compares
 * against a pattern buffer that is at least the read size plus 256. */
static inline uint8_t *
vpl_pattern_alloc (uint64_t len)
{
  uint8_t *p = malloc (len + 256);
  uint64_t i;

  if (!p)
    vpl_fail ("pattern alloc failed");
  for (i = 0; i < len + 256; i++)
    p[i] = i & 0xff;
  return p;
}

static inline int
vpl_pattern_check (const uint8_t *pattern, uint64_t offset, const uint8_t *buf, size_t len)
{
  return memcmp (buf, pattern + (offset & 0xff), len) != 0;
}

#endif /* __included_vperf_linux_h__ */
