# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Jiajun Liang.

# pppox/ lives as a subdirectory so its pure Apache-2.0 native PPP control
# plane compiles directly into pppoeclient_plugin.so.
add_vpp_plugin(pppoeclient
  SOURCES
    node.c
    pppoeclient.c
    pppoeclient_api.c
    pppox/cli.c
    pppox/node.c
    pppox/ppp_auth.c
    pppox/ppp_fsm.c
    pppox/ppp_lcp.c
    pppox/ppp_md5.c
    pppox/ppp_ncp.c
    pppox/pppox.c

  MULTIARCH_SOURCES
    node.c
    pppox/node.c

  API_FILES
    pppoeclient.api

  INSTALL_HEADERS
    pppoeclient.h
    pppoeclient_error.def

  SUPPORTED_OS_LIST Linux
)
