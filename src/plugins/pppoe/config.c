/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Jiajun Liang.
 */

/*
 * YAML configuration for the PPPoE plugin.
 *
 * The plugin has no interface type of its own: the client attaches to an
 * existing Ethernet (sub-)interface and the AC punt is enabled on an
 * existing interface.  Both are therefore keys of an interface of the
 * "interfaces" section, which is keyed by the name of the interface:
 *
 * interfaces:
 *   GigabitEthernet0/8/0.100:
 *     pppoe-client:
 *       host-uniq: 0x12345678
 *       username: user@isp
 *       password: secret
 *       service-name: internet
 *   tap0:
 *     pppoe-ac:
 *       control-plane: true
 *
 * An empty service-name or ac-name matches any value which the access
 * concentrator advertises.  Subscriber ports need no configuration: the
 * "pppoe-ac" key only marks the single control-plane interface which
 * receives the punts (the tap facing pppoe-server/pppd), it does not select
 * which interfaces carry subscribers.
 */

#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <pppoe/pppoe.h>
#include <pppoe/pppoe_client.h>

typedef struct
{
  u8 *service_name;
  u8 *ac_name;
  u8 *username;
  u8 *password;
  u32 host_uniq;
  u32 mtu;
  u32 mru;
  u32 timeout;
  u8 use_peer_dns;
  u8 add_default_route4;
  u8 add_default_route6;
} pppoe_client_config_t;

static clib_config_field_t pppoe_client_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("host-uniq", pppoe_client_config_t, host_uniq, clib_config_type_uint,
		     .required = 1, .min = 1, .max = CLIB_U32_MAX,
		     .help = "Host-Uniq tag identifying this client"),
  CLIB_CONFIG_VALUE ("service-name", pppoe_client_config_t, service_name, clib_config_type_string,
		     .help = "service name to request (empty matches any)"),
  CLIB_CONFIG_VALUE ("ac-name", pppoe_client_config_t, ac_name, clib_config_type_string,
		     .help = "access concentrator name to accept (empty matches any)"),
  CLIB_CONFIG_VALUE ("username", pppoe_client_config_t, username, clib_config_type_string,
		     .help = "PAP/CHAP username"),
  CLIB_CONFIG_VALUE ("password", pppoe_client_config_t, password, clib_config_type_string,
		     .help = "PAP/CHAP password"),
  CLIB_CONFIG_VALUE ("mtu", pppoe_client_config_t, mtu, clib_config_type_uint, .def = "1492",
		     .min = 576, .max = CLIB_U16_MAX, .help = "requested PPP MTU"),
  CLIB_CONFIG_VALUE ("mru", pppoe_client_config_t, mru, clib_config_type_uint, .def = "1492",
		     .min = 576, .max = CLIB_U16_MAX, .help = "requested PPP MRU"),
  CLIB_CONFIG_VALUE ("timeout", pppoe_client_config_t, timeout, clib_config_type_uint,
		     .help = "LCP/authentication timeout in seconds"),
  CLIB_CONFIG_VALUE ("use-peer-dns", pppoe_client_config_t, use_peer_dns, clib_config_type_bool,
		     .help = "install the DNS servers negotiated by IPCP"),
  CLIB_CONFIG_VALUE ("add-default-route4", pppoe_client_config_t, add_default_route4,
		     clib_config_type_bool,
		     .help = "install an IPv4 default route via the session"),
  CLIB_CONFIG_VALUE ("add-default-route6", pppoe_client_config_t, add_default_route6,
		     clib_config_type_bool,
		     .help = "install an IPv6 default route via the session"));

static clib_error_t *
pppoe_client_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  pppoe_client_config_t *c = data;
  vnet_pppoeclient_add_del_args_t a = { 0 };
  u32 pppox_sw_if_index = ~0;
  int rv;

  a.is_add = 1;
  a.sw_if_index = sw_if_index;
  a.host_uniq = c->host_uniq;
  a.service_name = c->service_name;
  a.ac_name_filter = c->ac_name;
  a.username = c->username;
  a.password = c->password;
  a.mtu = c->mtu;
  a.mru = c->mru;
  a.timeout = c->timeout;
  a.use_peer_dns = c->use_peer_dns;
  a.add_default_route4 = c->add_default_route4;
  a.add_default_route6 = c->add_default_route6;

  rv = vnet_pppoeclient_add_del (&a, &pppox_sw_if_index);
  if (rv)
    return clib_error_return (0, "failed to create PPPoE client: %U", format_vnet_api_errno, rv);

  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (pppoe_client_config_extension) = {
  .name = "pppoe-client",
  .module = "pppoe",
  .help = "PPPoE client on the interface",
  .fields = pppoe_client_config_fields,
  .data_size = sizeof (pppoe_client_config_t),
  .opaque = pppoe_client_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};

typedef struct
{
  u8 control_plane;
} pppoe_ac_config_t;

static clib_config_field_t pppoe_ac_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE (
  "control-plane", pppoe_ac_config_t, control_plane, clib_config_type_bool, .def = "true",
  .help = "control-plane interface receiving the punted discovery and "
	  "non-IP PPP frames (tap facing pppoe-server/pppd)"));

static clib_error_t *
pppoe_ac_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  pppoe_ac_config_t *c = data;
  int rv;

  if (!c->control_plane)
    return 0;

  rv = pppoe_add_del_cp (sw_if_index, 1 /* is_add */);
  if (rv)
    return clib_error_return (0, "failed to enable PPPoE control-plane punt");

  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (pppoe_ac_config_extension) = {
  .name = "pppoe-ac",
  .module = "pppoe",
  .help = "PPPoE access concentrator on the interface",
  .fields = pppoe_ac_config_fields,
  .data_size = sizeof (pppoe_ac_config_t),
  .opaque = pppoe_ac_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
