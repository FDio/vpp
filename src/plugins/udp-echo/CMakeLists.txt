# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Cisco and/or its affiliates.

add_vpp_plugin(udp_echo
  SOURCES
  cli.c
  config.c
  node.c
  format.c
)
