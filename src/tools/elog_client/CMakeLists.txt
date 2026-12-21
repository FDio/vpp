# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Cisco Systems, Inc.

add_vpp_executable(elog_client
  SOURCES
  elog_client.c
  LINK_LIBRARIES
  vppinfra
)
