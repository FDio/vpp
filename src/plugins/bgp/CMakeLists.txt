# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

add_vpp_plugin(bgp
  SOURCES
  aggregate.c
  api.c
  attr.c
  bfd.c
  bgp.c
  bmp.c
  cli.c
  client.c
  config.c
  damp.c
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
  rpki.c
  running.c
  session.c
  stats.c
  update.c
  vrf_import.c

  API_FILES
  bgp.api
)
