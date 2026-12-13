/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#ifndef __ARP_H__
#define __ARP_H__

#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/arp_packet.h>

#define arp_errors(_)                                                                              \
  _ (I, PACKETS, REPLIES_SENT, "ARP replies sent")                                                 \
  _ (E, PACKETS, DISABLED, "ARP Disabled")                                                         \
  _ (E, PACKETS, L2_TYPE_NOT_ETHERNET, "L2 type not ethernet")                                     \
  _ (E, PACKETS, L3_TYPE_NOT_IP4, "L3 type not IP4")                                               \
  _ (E, PACKETS, L3_SRC_ADDRESS_NOT_LOCAL, "IP4 source address not local to subnet")               \
  _ (E, PACKETS, L3_DST_ADDRESS_NOT_LOCAL, "IP4 destination address not local to subnet")          \
  _ (E, PACKETS, L3_DST_ADDRESS_UNSET, "IP4 destination address is unset")                         \
  _ (E, PACKETS, L3_SRC_ADDRESS_IS_LOCAL, "IP4 source address matches local interface")            \
  _ (I, PACKETS, L3_SRC_ADDRESS_LEARNED, "ARP request IP4 source address learned")                 \
  _ (I, PACKETS, REPLIES_RECEIVED, "ARP replies received")                                         \
  _ (E, PACKETS, OPCODE_NOT_REQUEST, "ARP opcode not request")                                     \
  _ (I, PACKETS, PROXY_ARP_REPLIES_SENT, "Proxy ARP replies sent")                                 \
  _ (E, PACKETS, L2_ADDRESS_MISMATCH, "ARP hw addr does not match L2 frame src addr")              \
  _ (E, PACKETS, GRATUITOUS_ARP, "ARP probe or announcement dropped")                              \
  _ (E, PACKETS, INTERFACE_NO_TABLE, "Interface is not mapped to an IP table")                     \
  _ (E, PACKETS, INTERFACE_NOT_IP_ENABLED, "Interface is not IP enabled")                          \
  _ (E, PACKETS, UNNUMBERED_MISMATCH, "RX interface is unnumbered to different subnet")

VLIB_NODE_COUNTERS_ENUM (ARP_ERROR, arp_errors);
extern vlib_node_counters_t arp_error_counters;

extern int arp_proxy_add (u32 fib_index,
			  const ip4_address_t * lo_addr,
			  const ip4_address_t * hi_addr);
extern int arp_proxy_del (u32 fib_index,
			  const ip4_address_t * lo_addr,
			  const ip4_address_t * hi_addr);

extern int arp_proxy_enable (u32 sw_if_index);
extern int arp_proxy_disable (u32 sw_if_index);

/**
 * call back function when walking the DB of proxy ARPs
 * @return 0 to stop the walk !0 to continue
 */
typedef walk_rc_t (proxy_arp_walk_t) (const ip4_address_t * lo_addr,
				      const ip4_address_t * hi_addr,
				      u32 fib_index, void *dat);

extern void proxy_arp_walk (proxy_arp_walk_t cb, void *data);

/**
 * call back function when walking the DB of proxy ARP interface
 * @return 0 to stop the walk !0 to continue
 */
typedef walk_rc_t (proxy_arp_intf_walk_t) (u32 sw_if_index, void *data);

extern void proxy_arp_intfc_walk (proxy_arp_intf_walk_t cb, void *data);

#endif
