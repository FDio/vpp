/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* L3 settings of the interfaces and of the tables of a YAML config */

#include <vnet/ip/ip.h>
#include <vnet/ip/ip_flow_hash.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>
#include <vnet/ip/ip_interface_config.h>
#include <vnet/fib/fib_config.h>

typedef struct
{
  u8 *interface;
} ip_unnumbered_config_t;

static clib_config_field_t ip_unnumbered_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE (
  "interface", ip_unnumbered_config_t, interface, clib_config_type_string, .whole = 1));

static clib_error_t *
ip_unnumbered_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ip_unnumbered_config_t *c = data;
  vnet_main_t *vnm = vnet_get_main ();
  u32 use_sw_if_index;
  int rv;

  if (!clib_config_unformat (c->interface, vec_len (c->interface), "%U", unformat_vnet_sw_interface,
			     vnm, &use_sw_if_index))
    return clib_error_return (0, "interface %v does not exist", c->interface);

  rv = vnet_sw_interface_update_unnumbered (sw_if_index, use_sw_if_index, 1);
  if (rv == VNET_API_ERROR_UNEXPECTED_INTF_STATE)
    return clib_error_return (0, "both interfaces must be in the same tables");
  if (rv)
    return clib_error_return (0, "failed to set the interface unnumbered: %U",
			      format_vnet_api_errno, rv);
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (ip_unnumbered_config_extension) = {
  .name = "unnumbered",
  .module = "l3",
  .help = "interface whose IP addresses are used",
  .fields = ip_unnumbered_config_fields,
  .data_size = sizeof (ip_unnumbered_config_t),
  .opaque = ip_unnumbered_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};

typedef struct
{
  u8 enable;
} ip_directed_broadcast_config_t;

static clib_config_field_t ip_directed_broadcast_config_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("enable", ip_directed_broadcast_config_t, enable,
					 clib_config_type_bool, .whole = 1));

static clib_error_t *
ip_directed_broadcast_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ip_directed_broadcast_config_t *c = data;

  vnet_sw_interface_ip_directed_broadcast (vnet_get_main (), sw_if_index, c->enable);
  return 0;
}

IP4_INTERFACE_CONFIG_EXTENSION (ip_directed_broadcast_config_extension) = {
  .name = "directed-broadcast",
  .module = "l3",
  .help = "forward IP directed broadcasts as L2 broadcasts instead of dropping them",
  .fields = ip_directed_broadcast_config_fields,
  .data_size = sizeof (ip_directed_broadcast_config_t),
  .opaque = ip_directed_broadcast_config_apply,
};

typedef struct
{
  u32 *fields;
} ip_flow_hash_config_t;

static clib_config_choice_t ip_flow_hash_choices[] = {
#define _(n, b, c) { #n, c },
  foreach_flow_hash_bit
#undef _
  {},
};

static clib_config_field_t ip4_flow_hash_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST ("fields", ip_flow_hash_config_t, fields, u32, clib_config_type_enum, .whole = 1,
		    .choices = ip_flow_hash_choices,
		    .help = "fields of IPv4 packets which are hashed to select a path"));

static clib_config_field_t ip6_flow_hash_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST ("fields", ip_flow_hash_config_t, fields, u32, clib_config_type_enum, .whole = 1,
		    .choices = ip_flow_hash_choices,
		    .help = "fields of IPv6 packets which are hashed to select a path"));

static clib_error_t *
ip_flow_hash_config_apply (ip_address_family_t af, u32 vrf, void *data)
{
  ip_flow_hash_config_t *c = data;
  flow_hash_config_t config = 0;
  u32 *f;
  int rv;

  vec_foreach (f, c->fields)
    config |= *f;

  rv = ip_flow_hash_set (af, vrf, config);
  if (rv)
    return clib_error_return (0, "failed to set the flow hash: %U", format_vnet_api_errno, rv);
  return 0;
}

static clib_error_t *
ip4_flow_hash_config_apply (vlib_main_t *vm, u32 vrf, void *data)
{
  return ip_flow_hash_config_apply (AF_IP4, vrf, data);
}

static clib_error_t *
ip6_flow_hash_config_apply (vlib_main_t *vm, u32 vrf, void *data)
{
  return ip_flow_hash_config_apply (AF_IP6, vrf, data);
}

static fib_router_af_config_ops_t ip4_flow_hash_ops = {
  .apply = ip4_flow_hash_config_apply,
};

static fib_router_af_config_ops_t ip6_flow_hash_ops = {
  .apply = ip6_flow_hash_config_apply,
};

FIB_ROUTER_IP4_CONFIG_EXTENSION (ip4_flow_hash_config_extension) = {
  .name = "flow-hash",
  .module = "l3",
  .help = "fields of IPv4 packets which are hashed to select a path",
  .fields = ip4_flow_hash_config_fields,
  .data_size = sizeof (ip_flow_hash_config_t),
  .opaque = &ip4_flow_hash_ops,
};

FIB_ROUTER_IP6_CONFIG_EXTENSION (ip6_flow_hash_config_extension) = {
  .name = "flow-hash",
  .module = "l3",
  .help = "fields of IPv6 packets which are hashed to select a path",
  .fields = ip6_flow_hash_config_fields,
  .data_size = sizeof (ip_flow_hash_config_t),
  .opaque = &ip6_flow_hash_ops,
};
