/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the lldp section and the lldp key of the interfaces of a YAML config */

#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <vnet/ip/config_types.h>
#include <lldp/lldp.h>
#include <lldp/lldp_node.h>

typedef struct
{
  u8 *system_name;
  u32 tx_hold, tx_interval;
} lldp_config_t;

static clib_config_field_t lldp_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("system-name", lldp_config_t, system_name, clib_config_type_string,
		     .help = "system name sent to the neighbors"),
  CLIB_CONFIG_VALUE ("tx-hold", lldp_config_t, tx_hold, clib_config_type_uint,
		     .min = LLDP_MIN_TX_HOLD, .max = LLDP_MAX_TX_HOLD,
		     .help = "multiplier of tx-interval which gives the time to live"),
  CLIB_CONFIG_VALUE ("tx-interval", lldp_config_t, tx_interval, clib_config_type_uint,
		     .min = LLDP_MIN_TX_INTERVAL, .max = LLDP_MAX_TX_INTERVAL,
		     .help = "seconds between the transmissions"));

static clib_error_t *
lldp_config_apply (vlib_main_t *vm, void *data)
{
  lldp_config_t *c = data;
  u8 *name = vec_dup (c->system_name);

  /* the values which are not given are 0, which keeps the defaults */
  if (lldp_cfg_set (&name, c->tx_hold, c->tx_interval) != lldp_ok)
    {
      vec_free (name);
      return clib_error_return (0, "failed to set the parameters");
    }
  return 0;
}

VLIB_YAML_CONFIG (lldp_config, "lldp", .fields = lldp_config_fields,
		  .data_size = sizeof (lldp_config_t), .handler = lldp_config_apply,
		  .in_main_loop = 1, .apply_before = (const char *[]) { "interfaces", 0 });

typedef struct
{
  u8 *port_desc, *mgmt_oid;
  ip_address_t mgmt_ip4, mgmt_ip6;
} lldp_interface_config_t;

static clib_config_field_t lldp_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("port-desc", lldp_interface_config_t, port_desc, clib_config_type_string,
		     .help = "port description"),
  CLIB_CONFIG_VALUE ("mgmt-ip4", lldp_interface_config_t, mgmt_ip4, vnet_config_type_ip_address,
		     .help = "IPv4 management address"),
  CLIB_CONFIG_VALUE ("mgmt-ip6", lldp_interface_config_t, mgmt_ip6, vnet_config_type_ip_address,
		     .help = "IPv6 management address"),
  CLIB_CONFIG_VALUE ("mgmt-oid", lldp_interface_config_t, mgmt_oid, clib_config_type_string,
		     .help = "object identifier of the management address"));

static clib_error_t *
lldp_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  lldp_interface_config_t *c = data;
  int has_ip4 = !ip_address_is_zero (&c->mgmt_ip4), has_ip6 = !ip_address_is_zero (&c->mgmt_ip6);
  u8 *port_desc = 0, *mgmt_ip4 = 0, *mgmt_ip6 = 0, *mgmt_oid;
  lldp_cfg_err_t rv;

  if (has_ip4 && ip_addr_version (&c->mgmt_ip4) != AF_IP4)
    return clib_error_return (0, "mgmt-ip4 is not an IPv4 address");
  if (has_ip6 && ip_addr_version (&c->mgmt_ip6) != AF_IP6)
    return clib_error_return (0, "mgmt-ip6 is not an IPv6 address");

  if (has_ip4)
    vec_add (mgmt_ip4, (u8 *) &ip_addr_v4 (&c->mgmt_ip4), sizeof (ip4_address_t));
  if (has_ip6)
    vec_add (mgmt_ip6, (u8 *) &ip_addr_v6 (&c->mgmt_ip6), sizeof (ip6_address_t));
  mgmt_oid = vec_dup (c->mgmt_oid);

  /* shown as a C string */
  if (c->port_desc)
    port_desc = format (0, "%v%c", c->port_desc, 0);

  rv = lldp_cfg_intf_set (sw_if_index, &port_desc, &mgmt_ip4, &mgmt_ip6, &mgmt_oid, 1);
  vec_free (port_desc);
  vec_free (mgmt_ip4);
  vec_free (mgmt_ip6);
  vec_free (mgmt_oid);

  if (rv == lldp_not_supported)
    return clib_error_return (0, "LLDP is only supported on ethernet ports");
  if (rv != lldp_ok)
    return clib_error_return (0, "failed to enable LLDP");
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (lldp_interface_config_extension) = {
  .name = "lldp",
  .help = "LLDP on the interface, enabled when the key is given",
  .fields = lldp_interface_config_fields,
  .data_size = sizeof (lldp_interface_config_t),
  .opaque = lldp_interface_config_apply,
};
