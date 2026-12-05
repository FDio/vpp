/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include "ipip.h"
#include <vnet/fib/fib_table.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>

typedef struct
{
  ip_address_t src, dst;
  u32 mode;
  u32 outer_table_id;
  u32 *flags;
  ip_dscp_t dscp;
} ipip_interface_config_t;

static clib_config_choice_t ipip_config_dscp_choices[] = {
#define _(v, n) { #n, IP_DSCP_##n },
  foreach_ip_dscp
#undef _
  {},
};

static clib_config_choice_t ipip_config_flag_choices[] = {
#define _(a, s, v) { s, TUNNEL_ENCAP_DECAP_FLAG_##a },
  foreach_tunnel_encap_decap_flag
#undef _
  {},
};

static clib_config_field_t ipip_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("src", ipip_interface_config_t, src, vnet_config_type_ip_address,
		     .required = 1, .help = "source address of the tunnel"),
  CLIB_CONFIG_VALUE ("dst", ipip_interface_config_t, dst, vnet_config_type_ip_address,
		     .help = "destination address of the tunnel, not given for p2mp"),
  CLIB_CONFIG_VALUE ("mode", ipip_interface_config_t, mode, clib_config_type_enum, .def = "p2p",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "p2p", TUNNEL_MODE_P2P },
			 { "p2mp", TUNNEL_MODE_MP },
			 {},
		       },
		     .help = "point to point or point to multipoint"),
  CLIB_CONFIG_VALUE ("outer-table-id", ipip_interface_config_t, outer_table_id,
		     clib_config_type_uint, .help = "table of the tunnel addresses"),
  CLIB_CONFIG_LIST ("flags", ipip_interface_config_t, flags, u32, clib_config_type_enum,
		    .choices = ipip_config_flag_choices, .help = "encap and decap flags"),
  CLIB_CONFIG_VALUE ("dscp", ipip_interface_config_t, dscp, clib_config_type_enum, .def = "CS0",
		     .choices = ipip_config_dscp_choices,
		     .help = "DSCP of the outer header if it is not copied"));

static clib_error_t *
ipip_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  ipip_interface_config_t *c = data;
  ip46_address_t src = ip46_address_initializer, dst = ip46_address_initializer;
  int is_ip6 = ip_addr_version (&c->src) == AF_IP6, has_dst = !ip_address_is_zero (&c->dst);
  tunnel_encap_decap_flags_t flags = TUNNEL_ENCAP_DECAP_FLAG_NONE;
  u32 fib_index, *f;
  int rv;

  if (c->mode == TUNNEL_MODE_P2P && !has_dst)
    return clib_error_return (0, "dst is required in p2p mode");
  if (has_dst && ip_addr_version (&c->dst) != ip_addr_version (&c->src))
    return clib_error_return (0, "src and dst are not of the same address family");

  ip_address_to_46 (&c->src, &src);
  if (has_dst)
    ip_address_to_46 (&c->dst, &dst);

  vec_foreach (f, c->flags)
    flags |= *f;

  fib_index = fib_table_find (fib_ip_proto (is_ip6), c->outer_table_id);
  if (fib_index == ~0)
    return clib_error_return (0, "outer table %u does not exist", c->outer_table_id);

  rv = ipip_add_tunnel (is_ip6 ? IPIP_TRANSPORT_IP6 : IPIP_TRANSPORT_IP4, ~0, &src, &dst, fib_index,
			flags, c->dscp, c->mode, sw_if_index);
  if (rv)
    return clib_error_return (0, "failed to create the tunnel: %U", format_vnet_api_errno, rv);
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (ipip_interface_config_type) = {
  .name = "ipip",
  .help = "IP in IP tunnel",
  .fields = ipip_interface_config_fields,
  .data_size = sizeof (ipip_interface_config_t),
  .opaque = ipip_interface_config_create,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
