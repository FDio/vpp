# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

add_vpp_plugin(p2p-eth
  SOURCES
  p2p_ethernet.c
  api.c
  input.c
  plugin.c

  MULTIARCH_SOURCES
  input.c

  API_FILES
  p2p_ethernet.api

  INSTALL_HEADERS
  p2p_ethernet.h
)
