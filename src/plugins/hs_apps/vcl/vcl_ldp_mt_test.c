/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

/*
 * Run with LD_PRELOAD=libvcl_ldpreload.so. The main thread blocks in recv
 * before any other thread calls ldp, so it runs without vls locks. A second
 * thread's first call, a write, wakes it up. Main must then still be able to
 * close a session, which takes the session pool write lock.
 *
 * Usage: vcl_ldp_mt_test <port>
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static int port, c1;

static void *
vlmt_writer (void *arg)
{
  /* Let main block in recv first */
  usleep (200000);
  if (write (c1, "x", 1) != 1)
    perror ("write");
  return 0;
}

static int
vlmt_connect (int l, int *srv)
{
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons (port) };
  struct timeval tv = { .tv_sec = 5 };
  int c = socket (AF_INET, SOCK_STREAM, 0);
  fd_set wr;

  /* Nonblocking, since this process also accepts */
  inet_pton (AF_INET, "127.0.0.1", &a.sin_addr);
  fcntl (c, F_SETFL, O_NONBLOCK);
  if (connect (c, (struct sockaddr *) &a, sizeof (a)) && errno != EINPROGRESS)
    {
      perror ("connect");
      exit (1);
    }
  if ((*srv = accept (l, 0, 0)) < 0)
    {
      perror ("accept");
      exit (1);
    }
  FD_ZERO (&wr);
  FD_SET (c, &wr);
  if (select (c + 1, 0, &wr, 0, &tv) != 1)
    {
      fprintf (stderr, "connect did not complete\n");
      exit (1);
    }
  return c;
}

int
main (int argc, char **argv)
{
  struct sockaddr_in a = { .sin_family = AF_INET };
  int l, s1, c2, s2, one = 1, rv;
  pthread_t writer;
  char buf[64];

  if (argc < 2)
    {
      fprintf (stderr, "usage: %s <port>\n", argv[0]);
      return 1;
    }
  /* Show progress even if the test is killed */
  setvbuf (stdout, 0, _IOLBF, 0);
  port = atoi (argv[1]);
  a.sin_port = htons (port);

  l = socket (AF_INET, SOCK_STREAM, 0);
  setsockopt (l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one));
  if (bind (l, (struct sockaddr *) &a, sizeof (a)) || listen (l, 10))
    {
      perror ("bind/listen");
      return 1;
    }
  c1 = vlmt_connect (l, &s1);
  c2 = vlmt_connect (l, &s2);

  pthread_create (&writer, 0, vlmt_writer, 0);
  rv = recv (s1, buf, sizeof (buf), 0);
  printf ("recv returned %d\n", rv);
  pthread_join (writer, 0);

  close (c2);
  close (s2);
  printf ("closed sessions\n");
  return rv == 1 ? 0 : 1;
}
