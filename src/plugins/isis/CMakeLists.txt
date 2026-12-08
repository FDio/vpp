# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

add_vpp_plugin(isis
  SOURCES
  adj.c
  auth.c
  cli.c
  config.c
  flood.c
  format.c
  gr.c
  isis.c
  lsdb.c
  node.c
  originate.c
  packet.c
  redistribute.c
  spf.c
)
