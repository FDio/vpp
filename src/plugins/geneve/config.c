/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <geneve/geneve.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>

typedef struct
{
  ip_address_t local, remote;
  u8 *mcast_interface;
  u32 vni;
  u32 outer_table_id;
  u8 l3;
} geneve_interface_config_t;

static clib_config_field_t geneve_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("local", geneve_interface_config_t, local, vnet_config_type_ip_address,
		     .required = 1, .help = "local VTEP address"),
  CLIB_CONFIG_VALUE ("remote", geneve_interface_config_t, remote, vnet_config_type_ip_address,
		     .required = 1, .help = "remote VTEP address or multicast group"),
  CLIB_CONFIG_VALUE ("mcast-interface", geneve_interface_config_t, mcast_interface,
		     clib_config_type_string,
		     .help = "interface of the multicast group, an interface which exists or is "
			     "given before this one"),
  CLIB_CONFIG_VALUE ("vni", geneve_interface_config_t, vni, clib_config_type_uint, .required = 1,
		     .min = 1, .max = (1 << 24) - 1, .help = "GENEVE network identifier"),
  CLIB_CONFIG_VALUE ("outer-table-id", geneve_interface_config_t, outer_table_id,
		     clib_config_type_uint, .help = "table of the tunnel addresses"),
  CLIB_CONFIG_VALUE ("l3", geneve_interface_config_t, l3, clib_config_type_bool,
		     .help = "the tunnel carries IP packets, not Ethernet frames"));

static clib_error_t *
geneve_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  geneve_interface_config_t *c = data;
  int is_ip6 = ip_addr_version (&c->local) == AF_IP6;
  vnet_geneve_add_del_tunnel_args_t a = {
    .is_add = 1,
    .is_ip6 = is_ip6,
    .mcast_sw_if_index = ~0,
    .decap_next_index = GENEVE_INPUT_NEXT_L2_INPUT,
    .vni = c->vni,
    .l3_mode = c->l3,
  };
  int rv;

  if (ip_addr_version (&c->remote) != ip_addr_version (&c->local))
    return clib_error_return (0, "local and remote are not of the same address family");

  ip_address_to_46 (&c->local, &a.local);
  ip_address_to_46 (&c->remote, &a.remote);
  if (ip46_address_is_equal (&a.local, &a.remote))
    return clib_error_return (0, "local and remote are identical");

  if (ip46_address_is_multicast (&a.remote))
    {
      if (!c->mcast_interface)
	return clib_error_return (0, "mcast-interface is required with a multicast remote");
      if (!clib_config_unformat (c->mcast_interface, vec_len (c->mcast_interface), "%U",
				 unformat_vnet_sw_interface, vnet_get_main (),
				 &a.mcast_sw_if_index))
	return clib_error_return (0, "interface %v does not exist", c->mcast_interface);
    }
  else if (c->mcast_interface)
    return clib_error_return (0, "mcast-interface is for a multicast remote");

  a.encap_fib_index = fib_table_find (fib_ip_proto (is_ip6), c->outer_table_id);
  if (a.encap_fib_index == ~0)
    return clib_error_return (0, "outer-table-id %u does not exist", c->outer_table_id);

  rv = vnet_geneve_add_del_tunnel (&a, sw_if_index);
  if (rv)
    return clib_error_return (0, "failed to create the tunnel: %U", format_vnet_api_errno, rv);
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (geneve_interface_config_type) = {
  .name = "geneve",
  .help = "GENEVE tunnel",
  .fields = geneve_interface_config_fields,
  .data_size = sizeof (geneve_interface_config_t),
  .opaque = geneve_interface_config_create,
};

typedef struct
{
  u8 ip4, ip6;
} geneve_bypass_config_t;

static clib_config_field_t geneve_bypass_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("ip4", geneve_bypass_config_t, ip4, clib_config_type_bool,
		     .help = "IPv4 GENEVE packets to the local VTEPs skip the IP lookup"),
  CLIB_CONFIG_VALUE ("ip6", geneve_bypass_config_t, ip6, clib_config_type_bool,
		     .help = "IPv6 GENEVE packets to the local VTEPs skip the IP lookup"));

static clib_error_t *
geneve_bypass_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  geneve_bypass_config_t *c = data;

  if (c->ip4)
    vnet_int_geneve_bypass_mode (sw_if_index, 0, 1);
  if (c->ip6)
    vnet_int_geneve_bypass_mode (sw_if_index, 1, 1);
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (geneve_bypass_config_extension) = {
  .name = "geneve-bypass",
  .help = "the GENEVE decapsulation of the packets received on the interface skips the IP "
	  "lookup",
  .fields = geneve_bypass_config_fields,
  .data_size = sizeof (geneve_bypass_config_t),
  .opaque = geneve_bypass_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
