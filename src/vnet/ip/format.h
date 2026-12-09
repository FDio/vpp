/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* ip/format.h: ip 4 and/or 6 formatting */

#ifndef included_ip_format_h
#define included_ip_format_h

/* IP4 or IP6. */

__clib_export format_function_t format_ip_protocol __clib_va_args ("int");
__clib_export unformat_function_t unformat_ip_protocol __clib_va_args ("u8 *");

format_function_t format_tcp_udp_port __clib_va_args ("int");
unformat_function_t unformat_tcp_udp_port __clib_va_args ("u16 *");

typedef enum format_ip_adjacency_flags_t_
{
  FORMAT_IP_ADJACENCY_NONE,
  FORMAT_IP_ADJACENCY_BRIEF = FORMAT_IP_ADJACENCY_NONE,
  FORMAT_IP_ADJACENCY_DETAIL = (1 << 0),
} format_ip_adjacency_flags_t;

__clib_export
  format_function_t format_ip_adjacency __clib_va_args ("u32, format_ip_adjacency_flags_t");
__clib_export format_function_t format_ip_adjacency_packet_data __clib_va_args ("u8 *, u32");

/* unformat_ip46_address expects arguments (ip46_address_t *, ip46_type_t)
 * The type argument is used to enforce a particular IP version. */
__clib_export
  unformat_function_t unformat_ip46_address __clib_va_args ("ip46_address_t *, ip46_type_t");

/* IP4 */

/* Parse an IP4 address %d.%d.%d.%d. */
__clib_export unformat_function_t unformat_ip4_address __clib_va_args ("u8 *");
/* Parse an IP4 address and mask %d.%d.%d.%d/%d.%d.%d.%d */
unformat_function_t unformat_ip4_address_and_mask __clib_va_args ("ip4_address_and_mask_t *");

/* Format an IP4 address. */
__clib_export format_function_t format_ip4_address __clib_va_args ("u8 *");
format_function_t format_ip4_address_and_length __clib_va_args ("u8 *, u32");
format_function_t format_ip4_address_and_mask __clib_va_args ("ip4_address_and_mask_t *");

/* Parse an IP4 header. */
unformat_function_t unformat_ip4_header __clib_va_args ("u8 **");

/* Format an IP4 header. */
__clib_export format_function_t format_ip4_header __clib_va_args ("ip4_header_t *, u32");

/* Parse an IP packet matching pattern. */
unformat_function_t unformat_ip4_match;

unformat_function_t unformat_pg_ip4_header __clib_va_args ("pg_stream_t *");

/* IP6 */
__clib_export unformat_function_t unformat_ip6_address __clib_va_args ("ip6_address_t *");
unformat_function_t unformat_ip6_address_and_mask __clib_va_args ("ip6_address_and_mask_t *");
__clib_export format_function_t format_ip6_address __clib_va_args ("ip6_address_t *");
__clib_export
  format_function_t format_ip6_address_and_length __clib_va_args ("ip6_address_t *, u32");
format_function_t format_ip6_address_and_mask __clib_va_args ("ip6_address_and_mask_t *");
unformat_function_t unformat_ip6_header __clib_va_args ("u8 **");
__clib_export format_function_t format_ip6_header __clib_va_args ("ip6_header_t *, u32");
format_function_t format_ip6_frag_hdr __clib_va_args ("ip6_frag_hdr_t *, u32");
unformat_function_t unformat_pg_ip6_header __clib_va_args ("pg_stream_t *");

/* Format a TCP/UDP headers. */
__clib_export format_function_t format_tcp_header __clib_va_args ("tcp_header_t *, u32");
__clib_export format_function_t format_udp_header __clib_va_args ("udp_header_t *, u32");

unformat_function_t unformat_pg_tcp_header __clib_va_args ("pg_stream_t *");
unformat_function_t unformat_pg_udp_header __clib_va_args ("pg_stream_t *");

#endif /* included_ip_format_h */
