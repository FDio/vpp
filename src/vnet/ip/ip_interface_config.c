/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/ip/ip.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>
#include <vnet/ip/ip_interface_config.h>

typedef struct
{
  ip_prefix_t address;
  ip_prefix_t *secondary;
  u32 mtu;
  clib_config_variant_value_t *extensions;
} ip_interface_config_t;

#define IP_INTERFACE_CONFIG_FIELDS(v)                                                              \
  CLIB_CONFIG_VALUE ("address", ip_interface_config_t, address,                                    \
		     vnet_config_type_ip##v##_interface_address, .absent_is_ones = 1,              \
		     .help = "primary address with its prefix length"),                            \
    CLIB_CONFIG_LIST ("sec-addrs", ip_interface_config_t, secondary, ip_prefix_t,                  \
		      vnet_config_type_ip##v##_interface_address,                                  \
		      .help = "secondary addresses with their prefix lengths"),                    \
    CLIB_CONFIG_VALUE ("mtu", ip_interface_config_t, mtu, clib_config_type_uint,                   \
		       .absent_is_ones = 1, .min = 64, .max = 65535,                               \
		       .help = "MTU of the protocol, up to the frame size minus the L2 header"),   \
    CLIB_CONFIG_EXTENSIONS ("extensions", ip_interface_config_t, extensions,                       \
			    ip##v##_interface_config_extensions)

__clib_export clib_config_variant_t *ip4_interface_config_extensions;
__clib_export clib_config_variant_t *ip6_interface_config_extensions;

static clib_config_field_t ip4_interface_config_fields[] =
  CLIB_CONFIG_FIELDS (IP_INTERFACE_CONFIG_FIELDS (4));

static clib_config_field_t ip6_interface_config_fields[] =
  CLIB_CONFIG_FIELDS (IP_INTERFACE_CONFIG_FIELDS (6));

/* the keys which modules add, e.g. proxy-arp, are applied after the addresses */
static clib_error_t *
ip_interface_config_apply_extensions (vlib_main_t *vm, u32 sw_if_index, ip_interface_config_t *c)
{
  clib_config_variant_value_t *e;
  clib_error_t *err;

  vec_foreach (e, c->extensions)
    {
      ip_interface_config_extension_fn_t *fn = e->variant->opaque;

      if ((err = fn (vm, sw_if_index, e->data)))
	{
	  clib_error_t *e2 = clib_error_return (0, "%s: %v", e->variant->name, err->what);

	  clib_error_free (err);
	  return e2;
	}
    }
  return 0;
}

/* the primary address is added first */
static clib_error_t *
ip4_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ip_interface_config_t *c = data;
  clib_error_t *err;
  ip_prefix_t *p;

  if (c->mtu != ~0)
    vnet_interface_config_set_protocol_mtu (sw_if_index, VNET_MTU_IP4, c->mtu);

  if (c->address.len != 0xff &&
      (err = ip4_add_del_interface_address (vm, sw_if_index, &ip_addr_v4 (&c->address.addr),
					    c->address.len, 0 /* is_del */)))
    return err;

  vec_foreach (p, c->secondary)
    if ((err = ip4_add_del_interface_address (vm, sw_if_index, &ip_addr_v4 (&p->addr), p->len,
					      0 /* is_del */)))
      return err;
  return ip_interface_config_apply_extensions (vm, sw_if_index, c);
}

static clib_error_t *
ip6_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ip_interface_config_t *c = data;
  clib_error_t *err;
  ip_prefix_t *p;

  if (c->mtu != ~0)
    vnet_interface_config_set_protocol_mtu (sw_if_index, VNET_MTU_IP6, c->mtu);

  if (c->address.len != 0xff &&
      (err = ip6_add_del_interface_address (vm, sw_if_index, &ip_addr_v6 (&c->address.addr),
					    c->address.len, 0 /* is_del */)))
    return err;

  vec_foreach (p, c->secondary)
    if ((err = ip6_add_del_interface_address (vm, sw_if_index, &ip_addr_v6 (&p->addr), p->len,
					      0 /* is_del */)))
      return err;
  return ip_interface_config_apply_extensions (vm, sw_if_index, c);
}

VNET_INTERFACE_CONFIG_EXTENSION (ip4_interface_config_extension) = {
  .name = "ip4",
  .module = "l3",
  .help = "IPv4 of the interface",
  .fields = ip4_interface_config_fields,
  .data_size = sizeof (ip_interface_config_t),
  .opaque = ip4_interface_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};

VNET_INTERFACE_CONFIG_EXTENSION (ip6_interface_config_extension) = {
  .name = "ip6",
  .module = "l3",
  .help = "IPv6 of the interface",
  .fields = ip6_interface_config_fields,
  .data_size = sizeof (ip_interface_config_t),
  .opaque = ip6_interface_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
