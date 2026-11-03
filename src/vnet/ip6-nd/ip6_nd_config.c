/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* IPv6 neighbor discovery of the interfaces and of the router section of a YAML config */

#include <vnet/ip6-nd/ip6_nd.h>
#include <vnet/ip6-nd/ip6_ra.h>
#include <vnet/ip6-nd/ip6_dad.h>
#include <vnet/ip6-nd/rd_cp.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/fib/fib_config.h>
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

  ip6_nd_proxy_enable_disable (sw_if_index, 1, IP6_ND_PROXY_IF_FLAG_NONE);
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

typedef struct
{
  ip_address_t address;
} ip6_link_local_config_t;

static clib_config_field_t ip6_link_local_config_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("address", ip6_link_local_config_t, address,
					 vnet_config_type_ip_address, .whole = 1, .required = 1));

static clib_error_t *
ip6_link_local_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ip6_link_local_config_t *c = data;
  int rv;

  if (ip_addr_version (&c->address) != AF_IP6)
    return clib_error_return (0, "%U is not an IPv6 address", format_ip_address, &c->address);

  if (ip6_link_is_enabled (sw_if_index))
    rv = ip6_link_set_local_address (sw_if_index, &ip_addr_v6 (&c->address));
  else
    rv = ip6_link_enable (sw_if_index, &ip_addr_v6 (&c->address));
  if (rv)
    return clib_error_return (0, "failed to set %U: %U", format_ip_address, &c->address,
			      format_vnet_api_errno, rv);
  return 0;
}

IP6_INTERFACE_CONFIG_EXTENSION (ip6_link_local_config_extension) = {
  .name = "link-local",
  .module = "ip6",
  .help = "link-local address of the interface, which is enabled for IPv6 with it, "
	  "an address derived from the MAC address if absent",
  .fields = ip6_link_local_config_fields,
  .data_size = sizeof (ip6_link_local_config_t),
  .opaque = ip6_link_local_config_apply,
};

typedef struct
{
  ip_prefix_t prefix;
  u32 valid_lifetime, preferred_lifetime;
  u8 no_advertise, off_link, no_autoconfig, no_onlink;
} ip6_ra_prefix_config_t;

typedef struct
{
  u8 suppress, managed_config, other_config, suppress_link_layer, send_unicast;
  u32 lifetime, max_interval, min_interval, initial_count, initial_interval;
  ip6_ra_prefix_config_t *prefixes;
} ip6_ra_config_t;

static clib_config_field_t ip6_ra_prefix_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("valid-lifetime", ip6_ra_prefix_config_t, valid_lifetime,
		     clib_config_type_uint, .def = "2592000", .max = CLIB_U32_MAX - 1,
		     .help = "seconds the prefix is valid"),
  CLIB_CONFIG_VALUE ("preferred-lifetime", ip6_ra_prefix_config_t, preferred_lifetime,
		     clib_config_type_uint, .def = "604800", .max = CLIB_U32_MAX - 1,
		     .help = "seconds the addresses of the prefix are preferred"),
  CLIB_CONFIG_VALUE ("no-advertise", ip6_ra_prefix_config_t, no_advertise, clib_config_type_bool,
		     .help = "do not advertise the prefix"),
  CLIB_CONFIG_VALUE ("off-link", ip6_ra_prefix_config_t, off_link, clib_config_type_bool,
		     .help = "the prefix is not on the link, clear the on-link flag"),
  CLIB_CONFIG_VALUE ("no-autoconfig", ip6_ra_prefix_config_t, no_autoconfig, clib_config_type_bool,
		     .help = "hosts do not configure addresses of the prefix, clear the "
			     "autonomous flag"),
  CLIB_CONFIG_VALUE ("no-onlink", ip6_ra_prefix_config_t, no_onlink, clib_config_type_bool,
		     .help = "do not add the prefix as a connected route of the interface"));

static clib_config_field_t ip6_ra_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("suppress", ip6_ra_config_t, suppress, clib_config_type_bool,
		     .help = "do not send router advertisements, the interface answers the "
			     "router solicitations only"),
  CLIB_CONFIG_VALUE ("managed-config", ip6_ra_config_t, managed_config, clib_config_type_bool,
		     .help = "hosts get the addresses from DHCPv6, the managed flag"),
  CLIB_CONFIG_VALUE ("other-config", ip6_ra_config_t, other_config, clib_config_type_bool,
		     .help = "hosts get other settings from DHCPv6, the other flag"),
  CLIB_CONFIG_VALUE ("suppress-link-layer", ip6_ra_config_t, suppress_link_layer,
		     clib_config_type_bool,
		     .help = "do not put the link layer address in the "
			     "advertisements"),
  CLIB_CONFIG_VALUE ("send-unicast", ip6_ra_config_t, send_unicast, clib_config_type_bool,
		     .help = "answer router solicitations with unicast advertisements"),
  CLIB_CONFIG_VALUE ("lifetime", ip6_ra_config_t, lifetime, clib_config_type_uint,
		     .absent_is_ones = 1, .max = 9000,
		     .help = "seconds the router is a default router, 0 is not one"),
  CLIB_CONFIG_VALUE ("max-interval", ip6_ra_config_t, max_interval, clib_config_type_uint,
		     .absent_is_ones = 1, .min = 4, .max = 1800,
		     .help = "seconds between the advertisements, at most"),
  CLIB_CONFIG_VALUE ("min-interval", ip6_ra_config_t, min_interval, clib_config_type_uint,
		     .absent_is_ones = 1, .min = 3,
		     .help = "seconds between the advertisements, at least, 3/4 of max-interval "
			     "or less"),
  CLIB_CONFIG_VALUE ("initial-count", ip6_ra_config_t, initial_count, clib_config_type_uint,
		     .absent_is_ones = 1, .max = 3,
		     .help = "number of the first advertisements which are sent more often"),
  CLIB_CONFIG_VALUE ("initial-interval", ip6_ra_config_t, initial_interval, clib_config_type_uint,
		     .absent_is_ones = 1, .max = 16,
		     .help = "seconds between the first advertisements"),
  CLIB_CONFIG_MAP ("prefixes", ip6_ra_config_t, prefixes, ip6_ra_prefix_config_t, prefix,
		   vnet_config_type_ip_prefix, ip6_ra_prefix_config_fields,
		   .help = "prefixes which are advertised, keyed by the prefixes"));

static clib_error_t *
ip6_ra_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ip6_ra_config_t *c = data;
  ip6_ra_prefix_config_t *p;
  int rv;

  if (!ip6_link_is_enabled (sw_if_index) && (rv = ip6_link_enable (sw_if_index, NULL)))
    return clib_error_return (0, "failed to enable IPv6: %U", format_vnet_api_errno, rv);

  rv = ip6_ra_config (vm, sw_if_index, c->suppress, c->managed_config, c->other_config,
		      c->suppress_link_layer, c->send_unicast, 0 /* cease */, c->lifetime != ~0,
		      c->lifetime == ~0 ? 0 : c->lifetime,
		      c->initial_count == ~0 ? 0 : c->initial_count,
		      c->initial_interval == ~0 ? 0 : c->initial_interval,
		      c->max_interval == ~0 ? 0 : c->max_interval,
		      c->min_interval == ~0 ? 0 : c->min_interval, 0 /* is_no */);
  if (rv)
    return clib_error_return (0,
			      "%U, the lifetime is longer than max-interval, min-interval is up "
			      "to 3/4 of max-interval and at least 3",
			      format_vnet_api_errno, rv);

  vec_foreach (p, c->prefixes)
    {
      ip6_address_t addr = ip_addr_v6 (&p->prefix.addr);

      if (ip_addr_version (&p->prefix.addr) != AF_IP6)
	return clib_error_return (0, "%U is not an IPv6 prefix", format_ip_prefix, &p->prefix);

      rv = ip6_ra_prefix (vm, sw_if_index, &addr, p->prefix.len, 0 /* use_default */,
			  p->valid_lifetime, p->preferred_lifetime, p->no_advertise, p->off_link,
			  p->no_autoconfig, p->no_onlink, 0 /* is_no */);
      if (rv)
	return clib_error_return (0, "prefix %U: %U", format_ip_prefix, &p->prefix,
				  format_vnet_api_errno, rv);
    }
  return 0;
}

IP6_INTERFACE_CONFIG_EXTENSION (ip6_ra_config_extension) = {
  .name = "router-advertisements",
  .module = "ip6",
  .help = "send router advertisements on the interface, VPP is a router for the hosts of its link",
  .fields = ip6_ra_config_fields,
  .data_size = sizeof (ip6_ra_config_t),
  .opaque = ip6_ra_config_apply,
};

typedef struct
{
  u8 default_route;
} ip6_autoconfig_config_t;

static clib_config_field_t ip6_autoconfig_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("default-route", ip6_autoconfig_config_t, default_route, clib_config_type_bool,
		     .help = "add a default route to the routers which advertise themselves"));

static clib_error_t *
ip6_autoconfig_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ip6_autoconfig_config_t *c = data;

  if (rd_cp_set_address_autoconfig (sw_if_index, 1 /* enable */, c->default_route))
    return clib_error_return (0, "failed to enable the address autoconfiguration");
  return 0;
}

IP6_INTERFACE_CONFIG_EXTENSION (ip6_autoconfig_config_extension) = {
  .name = "autoconfig",
  .module = "ip6",
  .help = "get addresses from the router advertisements of the link, VPP is a host",
  .fields = ip6_autoconfig_config_fields,
  .data_size = sizeof (ip6_autoconfig_config_t),
  .opaque = ip6_autoconfig_config_apply,
};

typedef struct
{
  u32 transmits;
  f64 delay;
} ip6_dad_config_t;

static clib_config_field_t ip6_dad_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("transmits", ip6_dad_config_t, transmits, clib_config_type_uint, .def = "1",
		     .min = 1, .max = 10, .help = "neighbor solicitations sent for an address"),
  CLIB_CONFIG_VALUE ("delay", ip6_dad_config_t, delay, clib_config_type_float, .def = "1",
		     .help = "seconds between the solicitations, 0.1 to 10"));

static clib_error_t *
ip6_dad_router_config_pre (vlib_main_t *vm, void *data)
{
  ip6_dad_config_t *c = data;
  clib_error_t *err;

  if ((err = ip6_dad_config (c->transmits, c->delay)))
    return err;
  ip6_dad_enable_disable (true);
  return 0;
}

static fib_router_config_ops_t ip6_dad_router_config_ops = {
  .pre = ip6_dad_router_config_pre,
};

FIB_ROUTER_CONFIG_EXTENSION (ip6_dad_router_config_extension) = {
  .name = "ip6-dad",
  .module = "ip6",
  .help = "duplicate address detection of the IPv6 addresses of the interfaces",
  .fields = ip6_dad_config_fields,
  .data_size = sizeof (ip6_dad_config_t),
  .opaque = &ip6_dad_router_config_ops,
};
