/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2009-2014 Cisco and/or its affiliates.
 */
/*
 * IPv4 and IPv6 Fragmentation Nodes
 *
 * A packet sent to those nodes require the following
 * buffer attributes to be set:
 * ip_frag.header_offset :
 *     Where to find the IPv4 (or IPv6) header in the packet. Previous
 *     bytes are left untouched and copied in every fragment. The fragments
 *     are then appended. This option is used for fragmented packets
 *     that are encapsulated.
 * ip_frag.mtu :
 *     Maximum size of IP packets, header included, but ignoring
 *     the 'ip_frag.header_offset' copied bytes.
 * ip_frag.next_index :
 *     One of ip_frag_next_t, indicating to which exit node the fragments
 *     should be sent to.
 *
 */

#ifndef IP_FRAG_H
#define IP_FRAG_H

#include <vnet/vnet.h>

#define IP_FRAG_FLAG_IP4_HEADER 0x01	//Encapsulating IPv4 header
#define IP_FRAG_FLAG_IP6_HEADER 0x02	//Encapsulating IPv6 header

#define IP4_FRAG_NODE_NAME "ip4-frag"
#define IP6_FRAG_NODE_NAME "ip6-frag"

extern vlib_node_registration_t ip4_frag_node;
extern vlib_node_registration_t ip6_frag_node;

typedef enum
{
  IP_FRAG_NEXT_IP_REWRITE,
  IP_FRAG_NEXT_IP_REWRITE_MIDCHAIN,
  IP_FRAG_NEXT_IP4_LOOKUP,
  IP_FRAG_NEXT_IP6_LOOKUP,
  IP_FRAG_NEXT_ICMP_ERROR,
  IP_FRAG_NEXT_DROP,
  IP_FRAG_N_NEXT
} ip_frag_next_t;

#define ip_frag_errors(_)                                                                          \
  _ (I, PACKETS, NONE, "packet fragmented")                                                        \
  _ (E, PACKETS, SMALL_PACKET, "packet smaller than MTU")                                          \
  _ (I, PACKETS, FRAGMENT_SENT, "number of sent fragments")                                        \
  _ (E, PACKETS, CANT_FRAGMENT_HEADER, "can't fragment header")                                    \
  _ (E, PACKETS, DONT_FRAGMENT_SET, "can't fragment this packet")                                  \
  _ (E, PACKETS, MALFORMED, "malformed packet")                                                    \
  _ (E, PACKETS, MEMORY, "could not allocate buffer")                                              \
  _ (E, PACKETS, UNKNOWN, "unknown error")

typedef VLIB_NODE_COUNTERS_ENUM (IP_FRAG_ERROR, ip_frag_errors) ip_frag_error_t;
extern vlib_node_counters_t ip_frag_error_counters;

void ip_frag_set_vnet_buffer (vlib_buffer_t * b, u16 mtu,
			      u8 next_index, u8 flags);

__clib_export extern ip_frag_error_t ip4_frag_do_fragment (vlib_main_t *vm, u32 from_bi, u16 mtu,
							   u16 encapsize, u32 **buffer);
__clib_export extern ip_frag_error_t ip6_frag_do_fragment (vlib_main_t *vm, u32 from_bi, u16 mtu,
							   u16 encapsize, u32 **buffer);

#endif /* ifndef IP_FRAG_H */
