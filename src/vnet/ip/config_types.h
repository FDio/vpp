/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vppinfra/config_schema.h>
#include <vnet/ip/ip_types.h>

/* ip_address_t, IPv4 or IPv6 */
extern const clib_config_type_t vnet_config_type_ip_address;
/* ip_prefix_t, address of an interface with the prefix length, e.g.
   10.0.0.1/24; the host bits are kept */
extern const clib_config_type_t vnet_config_type_ip4_interface_address;
extern const clib_config_type_t vnet_config_type_ip6_interface_address;
/* ip_prefix_t, IPv4 or IPv6 prefix without host bits, e.g. 10.0.0.0/8 */
extern const clib_config_type_t vnet_config_type_ip_prefix;

typedef struct
{
  ip_address_t start, stop;
} vnet_config_ip_range_t;

/* vnet_config_ip_range_t, e.g. 10.0.0.0-10.0.0.9, an address or a prefix
   which covers all of its addresses */
extern const clib_config_type_t vnet_config_type_ip_range;
