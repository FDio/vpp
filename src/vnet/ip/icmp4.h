/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#ifndef included_vnet_icmp4_h
#define included_vnet_icmp4_h

#define icmp4_errors(_)                                                                            \
  _ (I, PACKETS, NONE, "valid packets")                                                            \
  _ (E, PACKETS, UNKNOWN_TYPE, "unknown type")                                                     \
  _ (E, PACKETS, INVALID_CODE_FOR_TYPE, "invalid code for type")                                   \
  _ (E, PACKETS, INVALID_HOP_LIMIT_FOR_TYPE, "hop_limit != 255")                                   \
  _ (E, PACKETS, LENGTH_TOO_SMALL_FOR_TYPE, "payload length too small for type")                   \
  _ (E, PACKETS, OPTIONS_WITH_ODD_LENGTH, "total option length not multiple of 8 bytes")           \
  _ (E, PACKETS, OPTION_WITH_ZERO_LENGTH, "option has zero length")                                \
  _ (I, PACKETS, ECHO_REPLIES_SENT, "echo replies sent")                                           \
  _ (E, PACKETS, DST_LOOKUP_MISS, "icmp6 dst address lookup misses")                               \
  _ (I, PACKETS, DEST_UNREACH_SENT, "destination unreachable response sent")                       \
  _ (I, PACKETS, TTL_EXPIRE_SENT, "hop limit exceeded response sent")                              \
  _ (I, PACKETS, PARAM_PROBLEM_SENT, "parameter problem response sent")                            \
  _ (E, PACKETS, DROP, "error message dropped")

VLIB_NODE_COUNTERS_ENUM (ICMP4_ERROR, icmp4_errors);

typedef struct
{
  u8 packet_data[64];
} icmp_input_trace_t;

__clib_export void ip4_icmp_register_type (vlib_main_t *vm, icmp4_type_t type, u32 node_index);

static_always_inline void
icmp4_error_set_vnet_buffer (vlib_buffer_t * b, u8 type, u8 code, u32 data)
{
  vnet_buffer (b)->ip.icmp.type = type;
  vnet_buffer (b)->ip.icmp.code = code;
  vnet_buffer (b)->ip.icmp.data = data;
}

__clib_export extern vlib_node_registration_t ip4_icmp_input_node;

#endif /* included_vnet_icmp4_h */
