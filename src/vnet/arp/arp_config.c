/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* proxy ARP of a YAML config */

#include <vnet/arp/arp.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>
#include <vnet/ip/ip_interface_config.h>
#include <vnet/fib/fib_config.h>

typedef struct
{
  u8 enable;
} arp_proxy_interface_config_t;

static clib_config_field_t arp_proxy_interface_config_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("enable", arp_proxy_interface_config_t, enable,
					 clib_config_type_bool, .whole = 1));

static clib_error_t *
arp_proxy_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  arp_proxy_interface_config_t *c = data;

  if (c->enable)
    arp_proxy_enable (sw_if_index);
  else
    arp_proxy_disable (sw_if_index);
  return 0;
}

IP4_INTERFACE_CONFIG_EXTENSION (arp_proxy_interface_config_extension) = {
  .name = "proxy-arp",
  .module = "l3",
  .help = "answer ARP requests for the proxy-arp addresses of the table",
  .fields = arp_proxy_interface_config_fields,
  .data_size = sizeof (arp_proxy_interface_config_t),
  .opaque = arp_proxy_interface_config_apply,
};

typedef struct
{
  vnet_config_ip_range_t *ranges;
} arp_proxy_config_t;

static clib_config_field_t arp_proxy_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST (
  "ranges", arp_proxy_config_t, ranges, vnet_config_ip_range_t, vnet_config_type_ip_range,
  .whole = 1, .help = "IPv4 address ranges answered by proxy ARP"));

static clib_error_t *
arp_proxy_config_apply (vlib_main_t *vm, u32 vrf, void *data)
{
  arp_proxy_config_t *c = data;
  vnet_config_ip_range_t *r;
  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, vrf);

  vec_foreach (r, c->ranges)
    {
      if (ip_addr_version (&r->start) != AF_IP4)
	return clib_error_return (0, "proxy ARP needs IPv4 addresses");
      arp_proxy_add (fib_index, &ip_addr_v4 (&r->start), &ip_addr_v4 (&r->stop));
    }
  return 0;
}

static fib_router_af_config_ops_t arp_proxy_config_ops = {
  .apply = arp_proxy_config_apply,
};

FIB_ROUTER_IP4_CONFIG_EXTENSION (arp_proxy_config_extension) = {
  .name = "proxy-arp",
  .module = "l3",
  .help = "IPv4 addresses answered by proxy ARP on the interfaces which enable it",
  .fields = arp_proxy_config_fields,
  .data_size = sizeof (arp_proxy_config_t),
  .opaque = &arp_proxy_config_ops,
};
