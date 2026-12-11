/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

/*
 * Run with LD_PRELOAD=libvcl_ldpreload.so. The main thread blocks in recv
 * before any other thread calls ldp, so it runs without vls locks.
 *
 * By default, a second thread creates sessions while main waits, and then wakes
 * main up with a write. Main must then still be able to close a session, which
 * takes the session pool write lock.
 *
 * With close-blocked, a second thread blocks writing to main's session, as the
 * peer never reads, and a third thread wakes main up. Main must not release the
 * session lock the writer holds, so its close waits for the write to fail.
 *
 * Usage: vcl_ldp_mt_test <port> [close-blocked]
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static int port, c1, s1;
static int blocked_wr_rv, blocked_wr_errno;

static void *
vlmt_writer (void *arg)
{
  int i, fds[4];

  /* Let main block in recv first */
  usleep (200000);
  /* New sessions may grow the session pool while main waits */
  for (i = 0; i < 4; i++)
    fds[i] = socket (AF_INET, SOCK_STREAM, 0);
  if (write (c1, "x", 1) != 1)
    perror ("write");
  for (i = 0; i < 4; i++)
    close (fds[i]);
  return 0;
}

static void *
vlmt_blocked_writer (void *arg)
{
  static char buf[1 << 20];
  int rv;

  /* Let main block in recv first */
  usleep (200000);
  /* The peer never reads, so this blocks once the fifo is full */
  while ((rv = write (s1, buf, sizeof (buf))) > 0)
    ;
  blocked_wr_errno = errno;
  blocked_wr_rv = rv;
  return 0;
}

static void *
vlmt_waker (void *arg)
{
  /* Let the writer block first */
  usleep (400000);
  if (write (c1, "x", 1) != 1)
    perror ("write");
  return 0;
}

static int
vlmt_close_blocked (void)
{
  pthread_t writer, waker;
  char buf[64];
  int rv;

  pthread_create (&writer, 0, vlmt_blocked_writer, 0);
  pthread_create (&waker, 0, vlmt_waker, 0);
  rv = recv (s1, buf, sizeof (buf), 0);
  printf ("recv returned %d\n", rv);
  pthread_join (waker, 0);

  /* The writer is still blocked on s1 */
  close (s1);
  pthread_join (writer, 0);
  printf ("blocked write returned %d errno %d\n", blocked_wr_rv, blocked_wr_errno);
  printf ("closed sessions\n");
  return rv == 1 && blocked_wr_rv < 0 ? 0 : 1;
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
  if (c < 0 || fcntl (c, F_SETFL, O_NONBLOCK) < 0)
    {
      perror ("socket");
      exit (1);
    }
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
  int l, c2, s2, one = 1, rv;
  pthread_t writer;
  char buf[64];

  if (argc < 2)
    {
      fprintf (stderr, "usage: %s <port> [close-blocked]\n", argv[0]);
      return 1;
    }
  /* Show progress even if the test is killed */
  setvbuf (stdout, 0, _IOLBF, 0);
  port = atoi (argv[1]);
  a.sin_port = htons (port);

  l = socket (AF_INET, SOCK_STREAM, 0);
  if (l < 0 || setsockopt (l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one)))
    {
      perror ("socket");
      return 1;
    }
  if (bind (l, (struct sockaddr *) &a, sizeof (a)) || listen (l, 10))
    {
      perror ("bind/listen");
      return 1;
    }
  c1 = vlmt_connect (l, &s1);
  if (argc > 2 && !strcmp (argv[2], "close-blocked"))
    return vlmt_close_blocked ();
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
