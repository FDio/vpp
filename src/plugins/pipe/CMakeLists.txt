# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

add_vpp_plugin(pipe
  SOURCES
  pipe.c
  pipe_api.c
  config.c
  plugin.c

  API_FILES
  pipe.api

  INSTALL_HEADERS
  pipe.h
)
