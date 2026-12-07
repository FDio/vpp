# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

add_vpp_plugin(ospf
  SOURCES
  abr.c
  asbr.c
  auth.c
  cli.c
  config.c
  exchange.c
  flood.c
  format.c
  gr.c
  hello.c
  ism.c
  lsdb.c
  node.c
  nsm.c
  originate.c
  ospf.c
  packet.c
  spf.c
)
