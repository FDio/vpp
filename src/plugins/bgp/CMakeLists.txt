# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

add_vpp_plugin(bgp
  SOURCES
  attr.c
  bfd.c
  bgp.c
  cli.c
  config.c
  evpn.c
  evpn_es.c
  evpn_ip.c
  evpn_route.c
  fib.c
  format.c
  limits.c
  peer.c
  peer_group.c
  policy.c
  redist.c
  rib.c
  session.c
  update.c
)
