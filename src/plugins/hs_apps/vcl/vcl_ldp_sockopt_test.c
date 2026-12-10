/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

/*
 * Run with LD_PRELOAD=libvcl_ldpreload.so. Reads the socket buffer sizes of a
 * vcl session into ints and checks that nothing past the ints is written.
 *
 * Usage: vcl_ldp_sockopt_test
 */

#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

#define VLST_GUARD 0x5a5a5a5a

static int
vlst_get_buf_size (int fd, int optname, const char *name)
{
  struct
  {
    int val;
    int guard;
  } opt = { 0, VLST_GUARD };
  socklen_t optlen = sizeof (opt.val);

  if (getsockopt (fd, SOL_SOCKET, optname, &opt.val, &optlen))
    {
      perror (name);
      return -1;
    }
  printf ("%s %d optlen %u\n", name, opt.val, optlen);
  if (opt.guard != VLST_GUARD)
    {
      printf ("%s wrote past the int: 0x%x\n", name, opt.guard);
      return -1;
    }
  return 0;
}

int
main (int argc, char **argv)
{
  int fd, rv = 0;

  fd = socket (AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
    {
      perror ("socket");
      return 1;
    }

  rv |= vlst_get_buf_size (fd, SO_SNDBUF, "SO_SNDBUF");
  rv |= vlst_get_buf_size (fd, SO_RCVBUF, "SO_RCVBUF");
  close (fd);

  if (rv)
    return 1;
  printf ("socket buffer sizes ok\n");
  return 0;
}
