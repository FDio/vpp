/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* static neighbors and the limits of the neighbor tables of a YAML config */

#include <vnet/ip-neighbor/ip_neighbor.h>
#include <vnet/ip/config_types.h>
#include <vnet/ethernet/config_types.h>
#include <vnet/fib/fib_config.h>

typedef struct
{
  ip_address_t ip;
  mac_address_t mac;
  u8 *interface;
  u8 no_fib_entry;
} ip_neighbor_entry_config_t;

static clib_config_field_t ip_neighbor_entry_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("ip", ip_neighbor_entry_config_t, ip, vnet_config_type_ip_address,
		     .required = 1, .help = "IPv4 or IPv6 address of the neighbor"),
  CLIB_CONFIG_VALUE ("mac-address", ip_neighbor_entry_config_t, mac, vnet_config_type_mac_address,
		     .required = 1, .help = "MAC address of the neighbor"),
  CLIB_CONFIG_VALUE ("interface", ip_neighbor_entry_config_t, interface, clib_config_type_string,
		     .required = 1, .help = "interface the neighbor is reached by"),
  CLIB_CONFIG_VALUE ("no-fib-entry", ip_neighbor_entry_config_t, no_fib_entry,
		     clib_config_type_bool, .help = "do not add a route to the neighbor"));

typedef struct
{
  u32 limit, age;
  u8 recycle;
} ip_neighbor_limits_config_t;

static clib_config_field_t ip_neighbor_limits_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("limit", ip_neighbor_limits_config_t, limit, clib_config_type_uint,
		     .absent_is_ones = 1, .help = "maximum number of entries, 50000 by default"),
  CLIB_CONFIG_VALUE ("age", ip_neighbor_limits_config_t, age, clib_config_type_uint,
		     .absent_is_ones = 1,
		     .help = "minutes after which an unused entry is removed, 0 for never"),
  CLIB_CONFIG_VALUE ("recycle", ip_neighbor_limits_config_t, recycle, clib_config_type_bool,
		     .absent_is_ones = 1,
		     .help = "replace the oldest entry when the limit is reached"));

typedef struct
{
  ip_neighbor_limits_config_t ip4, ip6;
  ip_neighbor_entry_config_t *static_entries;
} ip_neighbors_config_t;

static clib_error_t *
ip_neighbor_limits_apply_one (ip_address_family_t af, ip_neighbor_limits_config_t *c)
{
  u32 limit, age;
  bool recycle;

  if (c->limit == ~0 && c->age == ~0 && c->recycle == (u8) ~0)
    return 0;

  ip_neighbor_get_config (af, &limit, &age, &recycle);
  if (c->limit != ~0)
    limit = c->limit;
  if (c->age != ~0)
    age = c->age;
  if (c->recycle != (u8) ~0)
    recycle = c->recycle;
  ip_neighbor_config (af, limit, age, recycle);
  return 0;
}

static clib_config_field_t ip_neighbors_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_SECTION ("ip4", ip_neighbors_config_t, ip4, ip_neighbor_limits_config_fields,
		       .help = "ARP table"),
  CLIB_CONFIG_SECTION ("ip6", ip_neighbors_config_t, ip6, ip_neighbor_limits_config_fields,
		       .help = "IPv6 neighbor table"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("static", ip_neighbors_config_t, static_entries,
				ip_neighbor_entry_config_t, ip_neighbor_entry_config_fields,
				.help = "static ARP and IPv6 neighbor entries"));

static clib_error_t *
ip_neighbors_config_late (vlib_main_t *vm, void *data)
{
  ip_neighbors_config_t *cfg = data;
  vnet_main_t *vnm = vnet_get_main ();
  ip_neighbor_entry_config_t *n;

  vec_foreach (n, cfg->static_entries)
    {
      ip_neighbor_flags_t flags = IP_NEIGHBOR_FLAG_STATIC;
      u32 sw_if_index;
      int rv;

      if (!clib_config_unformat (n->interface, vec_len (n->interface), "%U",
				 unformat_vnet_sw_interface, vnm, &sw_if_index))
	return clib_error_return (0, "%U: interface %v does not exist", format_ip_address, &n->ip,
				  n->interface);
      if (n->no_fib_entry)
	flags |= IP_NEIGHBOR_FLAG_NO_FIB_ENTRY;

      rv = ip_neighbor_add (&n->ip, &n->mac, sw_if_index, flags, 0);
      if (rv)
	return clib_error_return (0, "%U: failed to add the neighbor: %U", format_ip_address,
				  &n->ip, format_vnet_api_errno, rv);
    }
  return 0;
}

static clib_error_t *
ip_neighbors_config_pre (vlib_main_t *vm, void *data)
{
  ip_neighbors_config_t *c = data;

  ip_neighbor_limits_apply_one (AF_IP4, &c->ip4);
  ip_neighbor_limits_apply_one (AF_IP6, &c->ip6);
  return 0;
}

static fib_router_config_ops_t ip_neighbors_config_ops = {
  .pre = ip_neighbors_config_pre,
  .late = ip_neighbors_config_late,
};

FIB_ROUTER_CONFIG_EXTENSION (ip_neighbors_config_extension) = {
  .name = "neighbors",
  .module = "l3",
  .help = "limits of the neighbor tables and static neighbors",
  .fields = ip_neighbors_config_fields,
  .data_size = sizeof (ip_neighbors_config_t),
  .opaque = &ip_neighbors_config_ops,
};
