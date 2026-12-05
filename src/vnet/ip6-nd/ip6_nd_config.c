/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* IPv6 neighbor discovery proxy of the interfaces of a YAML config */

#include <vnet/ip6-nd/ip6_nd.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>
#include <vnet/ip/ip_interface_config.h>

typedef struct
{
  ip_address_t *addresses;
} ip6_nd_proxy_config_t;

static clib_config_field_t ip6_nd_proxy_config_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST ("addresses", ip6_nd_proxy_config_t, addresses, ip_address_t,
					vnet_config_type_ip_address, .whole = 1));

static clib_error_t *
ip6_nd_proxy_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ip6_nd_proxy_config_t *c = data;
  ip_address_t *a;
  int rv;

  vec_foreach (a, c->addresses)
    {
      if (ip_addr_version (a) != AF_IP6)
	return clib_error_return (0, "%U is not an IPv6 address", format_ip_address, a);

      rv = ip6_nd_proxy_add (sw_if_index, &ip_addr_v6 (a));
      if (rv)
	return clib_error_return (0, "failed to add %U: %U", format_ip_address, a,
				  format_vnet_api_errno, rv);
    }

  ip6_nd_proxy_enable_disable (sw_if_index, 1);
  return 0;
}

IP6_INTERFACE_CONFIG_EXTENSION (ip6_nd_proxy_config_extension) = {
  .name = "nd-proxy",
  .module = "l3",
  .help = "IPv6 addresses for which the interface answers neighbor solicitations",
  .fields = ip6_nd_proxy_config_fields,
  .data_size = sizeof (ip6_nd_proxy_config_t),
  .opaque = ip6_nd_proxy_config_apply,
};
