/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vxlan/vxlan.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>

typedef struct
{
  ip_address_t src, dst;
  u8 *mcast_interface;
  u32 vni;
  u32 instance;
  u32 outer_table_id;
  u32 src_port, dst_port;
  u8 l3;
} vxlan_interface_config_t;

static clib_config_field_t vxlan_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("src", vxlan_interface_config_t, src, vnet_config_type_ip_address,
		     .required = 1, .help = "local VTEP address"),
  CLIB_CONFIG_VALUE ("dst", vxlan_interface_config_t, dst, vnet_config_type_ip_address,
		     .required = 1, .help = "remote VTEP address or multicast group"),
  CLIB_CONFIG_VALUE ("mcast-interface", vxlan_interface_config_t, mcast_interface,
		     clib_config_type_string,
		     .help = "interface of the multicast group, an interface which exists or is "
			     "given before this one"),
  CLIB_CONFIG_VALUE ("vni", vxlan_interface_config_t, vni, clib_config_type_uint, .required = 1,
		     .min = 1, .max = (1 << 24) - 1, .help = "VXLAN network identifier"),
  CLIB_CONFIG_VALUE ("instance", vxlan_interface_config_t, instance, clib_config_type_uint,
		     .max = CLIB_U32_MAX - 1, .absent_is_ones = 1,
		     .help = "instance of the tunnel, the next free if not given"),
  CLIB_CONFIG_VALUE ("outer-table-id", vxlan_interface_config_t, outer_table_id,
		     clib_config_type_uint, .help = "table of the tunnel addresses"),
  CLIB_CONFIG_VALUE ("src-port", vxlan_interface_config_t, src_port, clib_config_type_uint,
		     .max = CLIB_U16_MAX, .help = "local UDP port, 4789 if not given"),
  CLIB_CONFIG_VALUE ("dst-port", vxlan_interface_config_t, dst_port, clib_config_type_uint,
		     .max = CLIB_U16_MAX, .help = "remote UDP port, 4789 if not given"),
  CLIB_CONFIG_VALUE ("l3", vxlan_interface_config_t, l3, clib_config_type_bool,
		     .help = "the tunnel carries IP packets, not Ethernet frames"));

static clib_error_t *
vxlan_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  vxlan_interface_config_t *c = data;
  int is_ip6 = ip_addr_version (&c->src) == AF_IP6;
  vnet_vxlan_add_del_tunnel_args_t a = {
    .is_add = 1,
    .is_ip6 = is_ip6,
    .is_l3 = c->l3,
    .instance = c->instance,
    .mcast_sw_if_index = ~0,
    .decap_next_index = VXLAN_INPUT_NEXT_L2_INPUT,
    .vni = c->vni,
    .src_port = c->src_port,
    .dst_port = c->dst_port,
  };
  int rv;

  if (ip_addr_version (&c->dst) != ip_addr_version (&c->src))
    return clib_error_return (0, "src and dst are not of the same address family");

  ip_address_to_46 (&c->src, &a.src);
  ip_address_to_46 (&c->dst, &a.dst);
  if (ip46_address_is_equal (&a.src, &a.dst))
    return clib_error_return (0, "src and dst are identical");

  if (ip46_address_is_multicast (&a.dst))
    {
      if (!c->mcast_interface)
	return clib_error_return (0, "mcast-interface is required with a multicast dst");
      if (!clib_config_unformat (c->mcast_interface, vec_len (c->mcast_interface), "%U",
				 unformat_vnet_sw_interface, vnet_get_main (),
				 &a.mcast_sw_if_index))
	return clib_error_return (0, "interface %v does not exist", c->mcast_interface);
    }
  else if (c->mcast_interface)
    return clib_error_return (0, "mcast-interface is for a multicast dst");

  a.encap_fib_index = fib_table_find (fib_ip_proto (is_ip6), c->outer_table_id);
  if (a.encap_fib_index == ~0)
    return clib_error_return (0, "outer-table-id %u does not exist", c->outer_table_id);

  if (c->l3)
    {
      vlib_node_t *node = vlib_get_node_by_name (vm, (u8 *) (is_ip6 ? "ip6-input" : "ip4-input"));
      a.decap_next_index = vlib_node_add_next (
	vm, is_ip6 ? vxlan6_input_node.index : vxlan4_input_node.index, node->index);
    }

  rv = vnet_vxlan_add_del_tunnel (&a, sw_if_index);
  if (rv)
    return clib_error_return (0, "failed to create the tunnel: %U", format_vnet_api_errno, rv);
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (vxlan_interface_config_type) = {
  .name = "vxlan",
  .help = "VXLAN tunnel",
  .fields = vxlan_interface_config_fields,
  .data_size = sizeof (vxlan_interface_config_t),
  .opaque = vxlan_interface_config_create,
};

typedef struct
{
  u8 ip4, ip6;
} vxlan_bypass_config_t;

static clib_config_field_t vxlan_bypass_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("ip4", vxlan_bypass_config_t, ip4, clib_config_type_bool,
		     .help = "IPv4 VXLAN packets to the local VTEPs skip the IP lookup"),
  CLIB_CONFIG_VALUE ("ip6", vxlan_bypass_config_t, ip6, clib_config_type_bool,
		     .help = "IPv6 VXLAN packets to the local VTEPs skip the IP lookup"));

static clib_error_t *
vxlan_bypass_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  vxlan_bypass_config_t *c = data;

  if (c->ip4)
    vnet_int_vxlan_bypass_mode (sw_if_index, 0, 1);
  if (c->ip6)
    vnet_int_vxlan_bypass_mode (sw_if_index, 1, 1);
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (vxlan_bypass_config_extension) = {
  .name = "vxlan-bypass",
  .help = "the VXLAN decapsulation of the packets received on the interface skips the IP lookup",
  .fields = vxlan_bypass_config_fields,
  .data_size = sizeof (vxlan_bypass_config_t),
  .opaque = vxlan_bypass_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
