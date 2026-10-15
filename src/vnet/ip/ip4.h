/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* ip/ip4.h: ip4 main include file */

#ifndef included_ip_ip4_h
#define included_ip_ip4_h

#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip_flow_hash.h>

#include <vnet/ip/lookup.h>
#include <vnet/ip/ip_interface.h>
#include <vnet/buffer.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/icmp46_packet.h>

#define ip4_errors(_)                                                                              \
  /* Must be first. */                                                                             \
  _ (I, PACKETS, NONE, "valid ip4 packets")                                                        \
  /* Errors signalled by ip4-input */                                                              \
  _ (E, PACKETS, TOO_SHORT, "ip4 length < 20 bytes")                                               \
  _ (E, PACKETS, BAD_LENGTH, "ip4 length > l2 length")                                             \
  _ (E, PACKETS, BAD_CHECKSUM, "bad ip4 checksum")                                                 \
  _ (E, PACKETS, VERSION, "ip4 version != 4")                                                      \
  _ (I, PACKETS, OPTIONS, "ip4 options present")                                                   \
  _ (E, PACKETS, FRAGMENT_OFFSET_ONE, "ip4 fragment offset == 1")                                  \
  _ (E, PACKETS, TIME_EXPIRED, "ip4 ttl <= 1")                                                     \
  _ (E, PACKETS, HDR_TOO_SHORT, "ip4 IHL < 5")                                                     \
  /* Errors signalled by ip4-rewrite. */                                                           \
  _ (E, PACKETS, MTU_EXCEEDED, "ip4 MTU exceeded and DF set")                                      \
  _ (E, PACKETS, DST_LOOKUP_MISS, "ip4 destination lookup miss")                                   \
  _ (E, PACKETS, SRC_LOOKUP_MISS, "ip4 source lookup miss")                                        \
  _ (E, PACKETS, DROP, "ip4 drop")                                                                 \
  _ (E, PACKETS, PUNT, "ip4 punt")                                                                 \
  _ (E, PACKETS, SAME_INTERFACE, "ip4 egress interface same as ingress")                           \
  _ (E, PACKETS, NO_SPACE, "ip4 rewrite with insufficient headroom")                               \
  /* errors signalled by ip4-local. */                                                             \
  _ (E, PACKETS, UNKNOWN_PROTOCOL, "unknown ip protocol")                                          \
  _ (E, PACKETS, TCP_CHECKSUM, "bad tcp checksum")                                                 \
  _ (E, PACKETS, UDP_CHECKSUM, "bad udp checksum")                                                 \
  _ (E, PACKETS, UDP_LENGTH, "inconsistent udp/ip lengths")                                        \
  /* spoofed packets in ip4-rewrite-local */                                                       \
  _ (E, PACKETS, SPOOFED_LOCAL_PACKETS, "ip4 spoofed local-address packet drops")                  \
  /* Errors signalled by ip4-inacl */                                                              \
  _ (E, PACKETS, INACL_TABLE_MISS, "input ACL table-miss drops")                                   \
  _ (E, PACKETS, INACL_SESSION_DENY, "input ACL session deny drops")                               \
  /* Errors singalled by ip4-outacl */                                                             \
  _ (E, PACKETS, OUTACL_TABLE_MISS, "output ACL table-miss drops")                                 \
  _ (E, PACKETS, OUTACL_SESSION_DENY, "output ACL session deny drops")                             \
  /* Errors from mfib-forward */                                                                   \
  _ (E, PACKETS, RPF_FAILURE, "Multicast RPF check failed")                                        \
  /* Errors signalled by ip4-reassembly */                                                         \
  _ (E, PACKETS, REASS_DUPLICATE_FRAGMENT, "duplicate/overlapping fragments")                      \
  _ (E, PACKETS, REASS_LIMIT_REACHED, "drops due to concurrent reassemblies limit")                \
  _ (E, PACKETS, REASS_FRAGMENT_CHAIN_TOO_LONG, "fragment chain too long (drop)")                  \
  _ (E, PACKETS, REASS_NO_BUF, "out of buffers (drop)")                                            \
  _ (E, PACKETS, REASS_MALFORMED_PACKET, "malformed packets")                                      \
  _ (E, PACKETS, REASS_INTERNAL_ERROR, "drops due to internal reassembly error")                   \
  _ (E, PACKETS, REASS_TIMEOUT, "fragments dropped due to reassembly timeout")                     \
  _ (E, PACKETS, REASS_TO_CUSTOM_APP, "send to custom drop app")                                   \
  _ (I, PACKETS, REASS_SUCCESS, "successful reassemblies")                                         \
  _ (I, PACKETS, REASS_FRAGMENTS_REASSEMBLED, "fragments reassembled")                             \
  _ (I, PACKETS, REASS_FRAGMENTS_RCVD, "fragments received")                                       \
  _ (E, PACKETS, REASS_UNSUPP_IP_PROT, "unsupported ip protocol")

VLIB_NODE_COUNTERS_ENUM (IP4_ERROR, ip4_errors);
extern vlib_node_counters_t ip4_error_counters;

typedef struct ip4_mfib_t
{
  /* Hash table for each prefix length mapping. */
  uword *fib_entry_by_dst_address[65];

  /* Table ID (hash key) for this FIB. */
  u32 table_id;

  /* Index into FIB vector. */
  u32 index;
} ip4_mfib_t;

struct ip4_main_t;

typedef void (ip4_add_del_interface_address_function_t)
  (struct ip4_main_t * im,
   uword opaque,
   u32 sw_if_index,
   ip4_address_t * address,
   u32 address_length, u32 if_address_index, u32 is_del);

typedef struct
{
  ip4_add_del_interface_address_function_t *function;
  uword function_opaque;
} ip4_add_del_interface_address_callback_t;

typedef void (ip4_enable_disable_interface_function_t)
  (struct ip4_main_t * im, uword opaque, u32 sw_if_index, u32 is_enable);

typedef struct
{
  ip4_enable_disable_interface_function_t *function;
  uword function_opaque;
} ip4_enable_disable_interface_callback_t;

typedef void (ip4_table_bind_function_t)
  (struct ip4_main_t * im,
   uword opaque, u32 sw_if_index, u32 new_fib_index, u32 old_fib_index);

typedef struct
{
  ip4_table_bind_function_t *function;
  uword function_opaque;
} ip4_table_bind_callback_t;

/**
 * @brief IPv4 main type.
 *
 * State of IPv4 VPP processing including:
 * - FIBs
 * - Feature indices used in feature topological sort
 * - Feature node run time references
 */

typedef struct ip4_main_t
{
  ip_lookup_main_t lookup_main;

  /** Vector of FIBs. */
  struct fib_table_t_ *fibs;

  /** Vector of MFIBs. */
  struct mfib_table_t_ *mfibs;

  u32 fib_masks[33];

  /** Table index indexed by software interface. */
  u32 *fib_index_by_sw_if_index;

  /** Table index indexed by software interface. */
  u32 *mfib_index_by_sw_if_index;

  /* IP4 enabled count by software interface */
  u8 *ip_enabled_by_sw_if_index;

  /** Hash table mapping table id to fib index.
     ID space is not necessarily dense; index space is dense. */
  uword *fib_index_by_table_id;

  /** Hash table mapping table id to multicast fib index.
     ID space is not necessarily dense; index space is dense. */
  uword *mfib_index_by_table_id;

  /** Functions to call when interface address changes. */
    ip4_add_del_interface_address_callback_t
    * add_del_interface_address_callbacks;

  /** Functions to call when interface becomes IPv4 enabled/disable. */
    ip4_enable_disable_interface_callback_t
    * enable_disable_interface_callbacks;

  /** Functions to call when interface to table biding changes. */
  ip4_table_bind_callback_t *table_bind_callbacks;

  /** Template used to generate IP4 ARP packets. */
  vlib_packet_template_t ip4_arp_request_packet_template;

  /** Seed for Jenkins hash used to compute ip4 flow hash. */
  u32 flow_hash_seed;

  /** @brief Template information for VPP generated packets */
  struct
  {
    /** TTL to use for host generated packets. */
    u8 ttl;

    /** TOS byte to use for host generated packets. */
    u8 tos;

    u8 pad[2];
  } host_config;

  u16 msg_id_base;
} ip4_main_t;

#define ARP_THROTTLE_BITS	(512)

/** Global ip4 main structure. */
__clib_export extern ip4_main_t ip4_main;

/** Global ip4 input node.  Errors get attached to ip4 input node. */
__clib_export extern vlib_node_registration_t ip4_input_node;
__clib_export extern vlib_node_registration_t ip4_lookup_node;
extern vlib_node_registration_t ip4_local_node;
__clib_export extern vlib_node_registration_t ip4_rewrite_node;
__clib_export extern vlib_node_registration_t ip4_rewrite_mcast_node;
extern vlib_node_registration_t ip4_rewrite_local_node;
extern vlib_node_registration_t ip4_arp_node;
extern vlib_node_registration_t ip4_glean_node;
extern vlib_node_registration_t ip4_midchain_node;
extern vlib_node_registration_t ip4_punt_node;

always_inline uword
ip4_destination_matches_route (const ip4_main_t * im,
			       const ip4_address_t * key,
			       const ip4_address_t * dest, uword dest_length)
{
  return 0 == ((key->data_u32 ^ dest->data_u32) & im->fib_masks[dest_length]);
}

always_inline uword
ip4_destination_matches_interface (ip4_main_t * im,
				   ip4_address_t * key,
				   ip_interface_address_t * ia)
{
  ip4_address_t *a = ip_interface_address_get_address (&im->lookup_main, ia);
  return ip4_destination_matches_route (im, key, a, ia->address_length);
}

/* Find interface address which matches destination. */
always_inline ip4_address_t *
ip4_interface_address_matching_destination (ip4_main_t * im,
					    const ip4_address_t * dst,
					    u32 sw_if_index,
					    ip_interface_address_t **
					    result_ia)
{
  ip_lookup_main_t *lm = &im->lookup_main;
  ip_interface_address_t *ia;
  ip4_address_t *result = 0;

  foreach_ip_interface_address (lm, ia, sw_if_index,
                                1 /* honor unnumbered */,
  ({
    ip4_address_t * a = ip_interface_address_get_address (lm, ia);
    if (ip4_destination_matches_route (im, dst, a, ia->address_length))
      {
	result = a;
	break;
      }
  }));
  if (result_ia)
    *result_ia = result ? ia : 0;
  return result;
}

__clib_export ip4_address_t *ip4_interface_first_address (ip4_main_t *im, u32 sw_if_index,
							  ip_interface_address_t **result_ia);

__clib_export clib_error_t *ip4_add_del_interface_address (vlib_main_t *vm, u32 sw_if_index,
							   ip4_address_t *address,
							   u32 address_length, u32 is_del);

void ip4_directed_broadcast (u32 sw_if_index, u8 enable);

__clib_export void ip4_sw_interface_enable_disable (u32 sw_if_index, u32 is_enable);

static_always_inline int
ip4_address_compare (ip4_address_t *a1, ip4_address_t *a2)
{
  return clib_net_to_host_u32 (a1->data_u32) - clib_net_to_host_u32 (a2->data_u32);
}

uword
ip4_udp_register_listener (vlib_main_t * vm,
			   u16 dst_port, u32 next_node_index);

__clib_export u16 ip4_tcp_udp_compute_checksum (vlib_main_t *vm, vlib_buffer_t *p0,
						ip4_header_t *ip0);

__clib_export void ip4_register_protocol (u32 protocol, u32 node_index);
__clib_export void ip4_unregister_protocol (u32 protocolx);

serialize_function_t serialize_vnet_ip4_main, unserialize_vnet_ip4_main;

int vnet_set_ip4_classify_intfc (vlib_main_t * vm, u32 sw_if_index,
				 u32 table_index);

__clib_export void ip4_punt_redirect_add_paths (u32 rx_sw_if_index, const fib_route_path_t *paths);

__clib_export void ip4_punt_redirect_del (u32 rx_sw_if_index);

void __clib_export ip4_forward_next_trace (vlib_main_t *vm, vlib_node_runtime_t *node,
					   vlib_frame_t *frame, vlib_rx_or_tx_t which_adj_index);

__clib_export u8 *format_ip4_forward_next_trace (u8 *s, va_list *args)
  __clib_va_args ("vlib_main_t *, vlib_node_t *, ip4_forward_next_trace_t *");

__clib_export u32 ip4_tcp_udp_validate_checksum (vlib_main_t *vm, vlib_buffer_t *p0);

always_inline u32
vlib_buffer_get_ip4_fib_index (vlib_buffer_t * b)
{
  u32 fib_index, sw_if_index;
  sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  fib_index = vnet_buffer (b)->sw_if_index[VLIB_TX];
  return (fib_index == (u32) ~ 0) ?
    vec_elt (ip4_main.fib_index_by_sw_if_index, sw_if_index) : fib_index;
}

#endif /* included_ip_ip4_h */
