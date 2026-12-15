# SPDX-License-Identifier: Apache-2.0
# Copyright(c) 2026 Damjan Marion

vpp_find_path(ZSTD_INCLUDE_DIR NAMES zstd.h)
vpp_find_library(ZSTD_LIB NAMES zstd)

if(ZSTD_INCLUDE_DIR AND ZSTD_LIB)
  add_compile_definitions(RGE_HAVE_ZSTD)
  set(RGE_LINK_LIBRARIES ${ZSTD_LIB})
else()
  message(WARNING "zstd not found, rge driver cannot read compressed firmware files")
endif()

add_vpp_driver(rge
  SOURCES
  counters.c
  firmware.c
  format.c
  hw.c
  hwcfg.c
  phy.c
  port.c
  queue.c
  reg.c
  rge.c
  rx_node.c
  tx_node.c

  MULTIARCH_SOURCES
  rx_node.c
  tx_node.c

  LINK_LIBRARIES
  ${RGE_LINK_LIBRARIES}
)
