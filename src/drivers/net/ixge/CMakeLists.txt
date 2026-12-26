# SPDX-License-Identifier: Apache-2.0
# Copyright(c) 2026 Damjan Marion

add_vpp_driver(ixge
  SOURCES
  counters.c
  format.c
  ixge.c
  phy.c
  port.c
  queue.c
  reg.c
  rx_node.c
  sfp.c
  tx_node.c

  MULTIARCH_SOURCES
  rx_node.c
  tx_node.c
)
