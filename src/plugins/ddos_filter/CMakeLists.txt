# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 FastNetMon (fastnetmon.com)

vpp_find_path(LIBNL3_INCLUDE_DIR NAMES libnl3/netlink/genl/ctrl.h)
if(NOT LIBNL3_INCLUDE_DIR)
  message(WARNING "libnl-3 headers not found - ddos_filter plugin disabled")
  return()
endif()
vpp_plugin_find_library(ddos_filter LIBNL3_LIB libnl-3.so)
vpp_plugin_find_library(ddos_filter LIBNL3_GENL_LIB libnl-genl-3.so)
include_directories(${LIBNL3_INCLUDE_DIR}/libnl3)

add_vpp_plugin(ddos_filter
  SOURCES
  ddos_filter.c
  ddos_filter_api.c
  ddos_filter_cli.c
  ddos_filter_counters.c
  ddos_filter_psample.c
  ddos_filter_format.c
  ddos_filter_rule.c
  ddos_filter_tss.c
  ddos_filter_node.c

  MULTIARCH_SOURCES
  ddos_filter_node.c

  API_FILES
  ddos_filter.api

  INSTALL_HEADERS
  ddos_filter.h
  ddos_filter_format.h
  ddos_filter_types.h
  ddos_filter_tss.h
  ddos_filter_match_inline.h
  ddos_filter_flowspec.h
)

target_link_libraries(ddos_filter_plugin ${LIBNL3_LIB} ${LIBNL3_GENL_LIB})

target_compile_options(ddos_filter_plugin PRIVATE -O2 -fomit-frame-pointer -Werror)
