/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#ifndef included_vnet_icmp6_h
#define included_vnet_icmp6_h

#include <vnet/ip/icmp46_packet.h>

#define icmp6_errors(_)                                                                            \
  _ (I, PACKETS, NONE, "valid packets")                                                            \
  _ (E, PACKETS, UNKNOWN_TYPE, "unknown type")                                                     \
  _ (E, PACKETS, INVALID_CODE_FOR_TYPE, "invalid code for type")                                   \
  _ (E, PACKETS, INVALID_HOP_LIMIT_FOR_TYPE, "hop_limit != 255")                                   \
  _ (E, PACKETS, LENGTH_TOO_SMALL_FOR_TYPE, "payload length too small for type")                   \
  _ (E, PACKETS, OPTIONS_WITH_ODD_LENGTH, "total option length not multiple of 8 bytes")           \
  _ (E, PACKETS, OPTION_WITH_ZERO_LENGTH, "option has zero length")                                \
  _ (I, PACKETS, ECHO_REPLIES_SENT, "echo replies sent")                                           \
  _ (E, PACKETS, NEIGHBOR_SOLICITATION_SOURCE_NOT_ON_LINK,                                         \
     "neighbor solicitations from source not on link")                                             \
  _ (E, PACKETS, NEIGHBOR_SOLICITATION_SOURCE_UNKNOWN,                                             \
     "neighbor solicitations for unknown targets")                                                 \
  _ (I, PACKETS, NEIGHBOR_ADVERTISEMENTS_TX, "neighbor advertisements sent")                       \
  _ (I, PACKETS, NEIGHBOR_ADVERTISEMENTS_RX, "neighbor advertisements received")                   \
  _ (E, PACKETS, NEIGHBOR_ADVERTISEMENT_TARGET_LOCAL, "neighbor advertisements for local targets") \
  _ (E, PACKETS, ROUTER_SOLICITATION_SOURCE_NOT_ON_LINK,                                           \
     "router solicitations from source not on link")                                               \
  _ (E, PACKETS, ROUTER_SOLICITATION_UNSUPPORTED_INTF, "neighbor discovery unsupported interface") \
  _ (E, PACKETS, ROUTER_SOLICITATION_RADV_NOT_CONFIG, "neighbor discovery not configured")         \
  _ (E, PACKETS, ROUTER_ADVERTISEMENT_SOURCE_NOT_LINK_LOCAL,                                       \
     "router advertisement source not link local")                                                 \
  _ (I, PACKETS, ROUTER_ADVERTISEMENTS_TX, "router advertisements sent")                           \
  _ (I, PACKETS, ROUTER_ADVERTISEMENTS_RX, "router advertisements received")                       \
  _ (E, PACKETS, DST_LOOKUP_MISS, "icmp6 dst address lookup misses")                               \
  _ (I, PACKETS, DEST_UNREACH_SENT, "destination unreachable response sent")                       \
  _ (I, PACKETS, PACKET_TOO_BIG_SENT, "packet too big response sent")                              \
  _ (I, PACKETS, TTL_EXPIRE_SENT, "hop limit exceeded response sent")                              \
  _ (I, PACKETS, PARAM_PROBLEM_SENT, "parameter problem response sent")                            \
  _ (E, PACKETS, DROP, "error message dropped")                                                    \
  _ (E, PACKETS, ALLOC_FAILURE, "buffer allocation failure")

VLIB_NODE_COUNTERS_ENUM (ICMP6_ERROR, icmp6_errors);

typedef struct
{
  u8 packet_data[64];
} icmp6_input_trace_t;

__clib_export format_function_t format_icmp6_input_trace
  __clib_va_args ("vlib_main_t *, vlib_node_t *, icmp6_input_trace_t *");
__clib_export void icmp6_register_type (vlib_main_t *vm, icmp6_type_t type, u32 node_index);
__clib_export void icmp6_error_set_vnet_buffer (vlib_buffer_t *b, u8 type, u8 code, u32 data);

__clib_export extern vlib_node_registration_t ip6_icmp_input_node;

#endif /* included_vnet_icmp6_h */
