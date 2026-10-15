/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2016 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* ip/ip6.h: ip6 main include file */

#ifndef included_ip_ip6_h
#define included_ip_ip6_h

#include <stdbool.h>

#include <vlib/buffer.h>

#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/ip46_address.h>
#include <vnet/ip/ip6_hop_by_hop_packet.h>
#include <vnet/ip/lookup.h>
#include <vnet/ip/ip_interface.h>
#include <vnet/ip/ip_flow_hash.h>

#define ip6_errors(_)                                                                              \
  /* Must be first. */                                                                             \
  _ (I, PACKETS, NONE, "valid ip6 packets")                                                        \
  /* Errors signalled by ip6-input */                                                              \
  _ (E, PACKETS, TOO_SHORT, "ip6 length < 40 bytes")                                               \
  _ (E, PACKETS, BAD_LENGTH, "ip6 length > l2 length")                                             \
  _ (E, PACKETS, VERSION, "ip6 version != 6")                                                      \
  _ (E, PACKETS, TIME_EXPIRED, "ip6 ttl <= 1")                                                     \
  /* Errors signalled by ip6-rewrite. */                                                           \
  _ (E, PACKETS, MTU_EXCEEDED, "ip6 MTU exceeded")                                                 \
  _ (E, PACKETS, NO_SPACE, "ip6 rewrite with insufficient headroom")                               \
  _ (E, PACKETS, DST_LOOKUP_MISS, "ip6 destination lookup miss")                                   \
  _ (E, PACKETS, SRC_LOOKUP_MISS, "ip6 source lookup miss")                                        \
  _ (E, PACKETS, DROP, "ip6 drop")                                                                 \
  _ (E, PACKETS, PUNT, "ip6 punt")                                                                 \
  /* errors signalled by ip6-local. */                                                             \
  _ (E, PACKETS, UNKNOWN_PROTOCOL, "unknown ip protocol")                                          \
  _ (E, PACKETS, UDP_CHECKSUM, "bad udp checksum")                                                 \
  _ (E, PACKETS, ICMP_CHECKSUM, "bad icmp checksum")                                               \
  _ (E, PACKETS, UDP_LENGTH, "inconsistent udp/ip lengths")                                        \
  /* Errors signalled by udp6-lookup. */                                                           \
  _ (E, PACKETS, UNKNOWN_UDP_PORT, "no listener for udp port")                                     \
  /* spoofed packets in ip6-rewrite-local */                                                       \
  _ (E, PACKETS, SPOOFED_LOCAL_PACKETS, "ip6 spoofed local-address packet drops")                  \
  /* Errors signalled by ip6-inacl */                                                              \
  _ (E, PACKETS, INACL_TABLE_MISS, "input ACL table-miss drops")                                   \
  _ (E, PACKETS, INACL_SESSION_DENY, "input ACL session deny drops")                               \
  /* Errors singalled by ip6-outacl */                                                             \
  _ (E, PACKETS, OUTACL_TABLE_MISS, "output ACL table-miss drops")                                 \
  _ (E, PACKETS, OUTACL_SESSION_DENY, "output ACL session deny drops")                             \
  /* Errors from mfib-forward */                                                                   \
  _ (E, PACKETS, RPF_FAILURE, "Multicast RPF check failed")                                        \
  /* Errors signalled by ip6-reassembly */                                                         \
  _ (E, PACKETS, REASS_MISSING_UPPER, "missing-upper layer drops")                                 \
  _ (E, PACKETS, REASS_DUPLICATE_FRAGMENT, "duplicate fragments")                                  \
  _ (E, PACKETS, REASS_OVERLAPPING_FRAGMENT, "overlapping fragments")                              \
  _ (E, PACKETS, REASS_LIMIT_REACHED, "drops due to concurrent reassemblies limit")                \
  _ (E, PACKETS, REASS_FRAGMENT_CHAIN_TOO_LONG, "fragment chain too long (drop)")                  \
  _ (E, PACKETS, REASS_NO_BUF, "out of buffers (drop)")                                            \
  _ (E, PACKETS, REASS_TIMEOUT, "fragments dropped due to reassembly timeout")                     \
  _ (E, PACKETS, REASS_INTERNAL_ERROR, "drops due to internal reassembly error")                   \
  _ (E, PACKETS, REASS_INVALID_FRAG_LEN, "invalid fragment length")                                \
  _ (E, PACKETS, REASS_TO_CUSTOM_APP, "send to custom drop app")                                   \
  _ (E, PACKETS, REASS_NO_FRAG_HDR, "no fragmentation header")                                     \
  _ (E, PACKETS, REASS_INVALID_FRAG_SIZE, "drop due to invalid fragment size")                     \
  _ (I, PACKETS, REASS_SUCCESS, "successful reassemblies")                                         \
  _ (I, PACKETS, REASS_FRAGMENTS_REASSEMBLED, "fragments reassembled")                             \
  _ (I, PACKETS, REASS_FRAGMENTS_RCVD, "fragments received")                                       \
  _ (E, PACKETS, REASS_UNSUPP_IP_PROTO, "unsupported ip protocol")

typedef VLIB_NODE_COUNTERS_ENUM (IP6_ERROR, ip6_errors) ip6_error_t;
extern vlib_node_counters_t ip6_error_counters;

typedef struct
{
  ip6_address_t addr;
  u32 dst_address_length;
  u32 vrf_index;
} ip6_fib_key_t;

typedef struct
{
  /* required for pool_get_aligned. */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* Table ID (hash key) for this FIB. */
  u32 table_id;

  /* Index into FIB vector. */
  u32 index;

  /**
   * The hash table DB
   */
  uword *fib_entry_by_dst_address;
} ip6_fib_t;

typedef struct ip6_mfib_t
{
  /* required for pool_get_aligned. */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* Table ID (hash key) for this FIB. */
  u32 table_id;

  /* Index into FIB vector. */
  u32 index;
} ip6_mfib_t;

struct ip6_main_t;

typedef void (ip6_add_del_interface_address_function_t)
  (struct ip6_main_t * im,
   uword opaque,
   u32 sw_if_index,
   ip6_address_t * address,
   u32 address_length, u32 if_address_index, u32 is_del);

typedef struct
{
  ip6_add_del_interface_address_function_t *function;
  uword function_opaque;
} ip6_add_del_interface_address_callback_t;

typedef void (ip6_table_bind_function_t)
  (struct ip6_main_t * im,
   uword opaque, u32 sw_if_index, u32 new_fib_index, u32 old_fib_index);

typedef struct
{
  ip6_table_bind_function_t *function;
  uword function_opaque;
} ip6_table_bind_callback_t;

typedef struct ip6_main_t
{
  ip_lookup_main_t lookup_main;

  /* Pool of FIBs. */
  struct fib_table_t_ *fibs;

  /* Pool of V6 FIBs. */
  ip6_fib_t *v6_fibs;

  /** Vector of MFIBs. */
  struct mfib_table_t_ *mfibs;

  /* Network byte orders subnet mask for each prefix length */
  ip6_address_t fib_masks[129];

  /* Table index indexed by software interface. */
  u32 *fib_index_by_sw_if_index;

  /** Table index indexed by software interface. */
  u32 *mfib_index_by_sw_if_index;

  /* IP6 enabled count by software interface */
  u8 *ip_enabled_by_sw_if_index;

  /* Hash table mapping table id to fib index.
     ID space is not necessarily dense; index space is dense. */
  uword *fib_index_by_table_id;

  /** Hash table mapping table id to multicast fib index.
     ID space is not necessarily dense; index space is dense. */
  uword *mfib_index_by_table_id;

  /* Hash table mapping interface rewrite adjacency index by sw if index. */
  uword *interface_route_adj_index_by_sw_if_index;

  /* Functions to call when interface address changes. */
    ip6_add_del_interface_address_callback_t
    * add_del_interface_address_callbacks;

  /** Functions to call when interface to table biding changes. */
  ip6_table_bind_callback_t *table_bind_callbacks;

  /* Seed for Jenkins hash used to compute ip6 flow hash. */
  u32 flow_hash_seed;

  struct
  {
    /* TTL to use for host generated packets. */
    u8 ttl;

    u8 pad[3];
  } host_config;

  /* HBH processing enabled? */
  u8 hbh_enabled;
} ip6_main_t;

#define ND_THROTTLE_BITS 512

/* Global ip6 main structure. */
__clib_export extern ip6_main_t ip6_main;

/* Global ip6 input node.  Errors get attached to ip6 input node. */
__clib_export extern vlib_node_registration_t ip6_input_node;
extern vlib_node_registration_t ip6_rewrite_node;
__clib_export extern vlib_node_registration_t ip6_rewrite_mcast_node;
extern vlib_node_registration_t ip6_rewrite_local_node;
extern vlib_node_registration_t ip6_discover_neighbor_node;
extern vlib_node_registration_t ip6_glean_node;
extern vlib_node_registration_t ip6_midchain_node;
extern vlib_node_registration_t ip6_punt_node;

extern void ip6_forward_next_trace (vlib_main_t * vm,
				    vlib_node_runtime_t * node,
				    vlib_frame_t * frame,
				    vlib_rx_or_tx_t which_adj_index);

always_inline uword
ip6_destination_matches_route (const ip6_main_t * im,
			       const ip6_address_t * key,
			       const ip6_address_t * dest, uword dest_length)
{
  int i;
  for (i = 0; i < ARRAY_LEN (key->as_uword); i++)
    {
      if ((key->as_uword[i] ^ dest->as_uword[i]) & im->
	  fib_masks[dest_length].as_uword[i])
	return 0;
    }
  return 1;
}

always_inline uword
ip6_destination_matches_interface (ip6_main_t * im,
				   ip6_address_t * key,
				   ip_interface_address_t * ia)
{
  ip6_address_t *a = ip_interface_address_get_address (&im->lookup_main, ia);
  return ip6_destination_matches_route (im, key, a, ia->address_length);
}

/* As above but allows for unaligned destinations (e.g. works right from IP header of packet). */
always_inline uword
ip6_unaligned_destination_matches_route (ip6_main_t * im,
					 ip6_address_t * key,
					 ip6_address_t * dest,
					 uword dest_length)
{
  int i;
  for (i = 0; i < ARRAY_LEN (key->as_uword); i++)
    {
      if ((clib_mem_unaligned (&key->as_uword[i], uword) ^ dest->as_uword[i])
	  & im->fib_masks[dest_length].as_uword[i])
	return 0;
    }
  return 1;
}

/* Find interface address which matches destination. */
always_inline ip6_address_t *
ip6_interface_address_matching_destination (ip6_main_t * im,
					    const ip6_address_t * dst,
					    u32 sw_if_index,
					    ip_interface_address_t **
					    result_ia)
{
  ip_lookup_main_t *lm = &im->lookup_main;
  ip_interface_address_t *ia;
  ip6_address_t *result = 0;

  foreach_ip_interface_address (lm, ia, sw_if_index,
                                1 /* honor unnumbered */,
  ({
    ip6_address_t * a = ip_interface_address_get_address (lm, ia);
    if (ip6_destination_matches_route (im, dst, a, ia->address_length))
      {
	result = a;
	break;
      }
  }));
  if (result_ia)
    *result_ia = result ? ia : 0;
  return result;
}

__clib_export clib_error_t *ip6_add_del_interface_address (vlib_main_t *vm, u32 sw_if_index,
							   ip6_address_t *address,
							   u32 address_length, u32 is_del);
__clib_export void ip6_sw_interface_enable_disable (u32 sw_if_index, u32 is_enable);

/**
 * @brief get first IPv6 interface address
 */
__clib_export ip6_address_t *ip6_interface_first_address (ip6_main_t *im, u32 sw_if_index);

static_always_inline int
ip6_address_compare (ip6_address_t *a1, ip6_address_t *a2)
{
#if defined(CLIB_HAVE_VEC128)
  {
    u16x8 v1 = a1->as_u16x8;
    u16x8 v2 = a2->as_u16x8;
    u32 mask, i;

    mask = u8x16_msb_mask ((u8x16) (v1 != v2));
    if (!mask)
      return 0;

    i = count_trailing_zeros (mask) >> 1;

    return clib_net_to_host_u16 (v1[i]) - clib_net_to_host_u16 (v2[i]);
  }
#else
  for (int i = 0; i < ARRAY_LEN (a1->as_u16); i++)
    {
      int cmp = clib_net_to_host_u16 (a1->as_u16[i]) - clib_net_to_host_u16 (a2->as_u16[i]);
      if (cmp != 0)
	return cmp;
    }
  return 0;
#endif
}

uword
ip6_udp_register_listener (vlib_main_t * vm,
			   u16 dst_port, u32 next_node_index);

__clib_export u16 ip6_tcp_udp_icmp_compute_checksum (vlib_main_t *vm, vlib_buffer_t *p0,
						     ip6_header_t *ip0, int *bogus_lengthp);

__clib_export void ip6_register_protocol (u32 protocol, u32 node_index);
void ip6_unregister_protocol (u32 protocol);
__clib_export void ip6_local_hop_by_hop_register_protocol (u32 protocol, u32 node_index);

serialize_function_t serialize_vnet_ip6_main, unserialize_vnet_ip6_main;

__clib_export u8 *format_ip6_forward_next_trace (u8 *s, va_list *args)
  __clib_va_args ("vlib_main_t *, vlib_node_t *, ip6_forward_next_trace_t *");

__clib_export u32 ip6_tcp_udp_icmp_validate_checksum (vlib_main_t *vm, vlib_buffer_t *p0);

__clib_export void ip6_punt_redirect_add_paths (u32 rx_sw_if_index, const fib_route_path_t *paths);
__clib_export void ip6_punt_redirect_del (u32 rx_sw_if_index);

int vnet_set_ip6_classify_intfc (vlib_main_t * vm, u32 sw_if_index,
				 u32 table_index);
__clib_export extern vlib_node_registration_t ip6_lookup_node;

__clib_export u8 *format_ip6_hop_by_hop_ext_hdr (u8 *s, va_list *args)
  __clib_va_args ("ip6_hop_by_hop_header_t *, int");
/*
 * Hop-by-Hop handling
 */
typedef struct
{
  /* Array of function pointers to HBH option handling routines */
  int (*options[256]) (vlib_buffer_t * b, ip6_header_t * ip,
		       ip6_hop_by_hop_option_t * opt);
  u8 *(*trace[256]) (u8 * s, ip6_hop_by_hop_option_t * opt);
  uword next_override;
} ip6_hop_by_hop_main_t;

extern ip6_hop_by_hop_main_t ip6_hop_by_hop_main;

__clib_export int ip6_hbh_register_option (u8 option,
					   int options (vlib_buffer_t *b, ip6_header_t *ip,
							ip6_hop_by_hop_option_t *opt),
					   u8 *trace (u8 *s, ip6_hop_by_hop_option_t *opt));
__clib_export int ip6_hbh_unregister_option (u8 option);
__clib_export void ip6_hbh_set_next_override (uword next);

always_inline u32
vlib_buffer_get_ip6_fib_index (vlib_buffer_t * b)
{
  u32 fib_index, sw_if_index;
  sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  fib_index = vnet_buffer (b)->sw_if_index[VLIB_TX];
  return (fib_index == (u32) ~ 0) ?
    vec_elt (ip6_main.fib_index_by_sw_if_index, sw_if_index) : fib_index;
}
#endif /* included_ip_ip6_h */
