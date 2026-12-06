/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <gre/gre.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>

typedef struct
{
  ip_address_t src, dst;
  u32 type;
  u32 mode;
  u32 outer_table_id;
  u32 session_id;
  u32 key;
  u32 instance;
  u32 *flags;
} gre_interface_config_t;

static clib_config_choice_t gre_config_flag_choices[] = {
#define _(a, s, v) { s, TUNNEL_ENCAP_DECAP_FLAG_##a },
  foreach_tunnel_encap_decap_flag
#undef _
  {},
};

static clib_config_field_t gre_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("src", gre_interface_config_t, src, vnet_config_type_ip_address, .required = 1,
		     .help = "source address of the tunnel"),
  CLIB_CONFIG_VALUE ("dst", gre_interface_config_t, dst, vnet_config_type_ip_address,
		     .help = "destination address of the tunnel, not given for p2mp"),
  CLIB_CONFIG_VALUE ("type", gre_interface_config_t, type, clib_config_type_enum, .def = "l3",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "l3", GRE_TUNNEL_TYPE_L3 },
			 { "teb", GRE_TUNNEL_TYPE_TEB },
			 { "erspan", GRE_TUNNEL_TYPE_ERSPAN },
			 {},
		       },
		     .help = "IP packets, transparent Ethernet bridging, or ERSPAN"),
  CLIB_CONFIG_VALUE ("mode", gre_interface_config_t, mode, clib_config_type_enum, .def = "p2p",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "p2p", TUNNEL_MODE_P2P },
			 { "p2mp", TUNNEL_MODE_MP },
			 {},
		       },
		     .help = "point to point or point to multipoint"),
  CLIB_CONFIG_VALUE ("outer-table-id", gre_interface_config_t, outer_table_id,
		     clib_config_type_uint, .help = "table of the tunnel addresses"),
  CLIB_CONFIG_VALUE ("session-id", gre_interface_config_t, session_id, clib_config_type_uint,
		     .help = "ERSPAN session"),
  CLIB_CONFIG_VALUE ("key", gre_interface_config_t, key, clib_config_type_uint, .help = "GRE key"),
  CLIB_CONFIG_VALUE ("instance", gre_interface_config_t, instance, clib_config_type_uint,
		     .max = CLIB_U32_MAX - 1, .absent_is_ones = 1,
		     .help = "instance of the tunnel, the next free if not given"),
  CLIB_CONFIG_LIST ("flags", gre_interface_config_t, flags, u32, clib_config_type_enum,
		    .choices = gre_config_flag_choices, .help = "encap and decap flags"));

static clib_error_t *
gre_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  gre_interface_config_t *c = data;
  int has_dst = !ip_address_is_zero (&c->dst);
  vnet_gre_tunnel_add_del_args_t a = {
    .is_add = 1,
    .type = c->type,
    .mode = c->mode,
    .is_ipv6 = ip_addr_version (&c->src) == AF_IP6,
    .instance = c->instance,
    .outer_table_id = c->outer_table_id,
    .session_id = c->session_id,
    .gre_key = c->key,
    .flags = TUNNEL_ENCAP_DECAP_FLAG_NONE,
  };
  u32 *f;
  int rv;

  if (c->mode == TUNNEL_MODE_P2P && !has_dst)
    return clib_error_return (0, "dst is required in p2p mode");
  if (has_dst && ip_addr_version (&c->dst) != ip_addr_version (&c->src))
    return clib_error_return (0, "src and dst are not of the same address family");
  if (c->type != GRE_TUNNEL_TYPE_ERSPAN && c->session_id)
    return clib_error_return (0, "session-id is for type erspan");

  ip_address_to_46 (&c->src, &a.src);
  if (has_dst)
    ip_address_to_46 (&c->dst, &a.dst);
  if (ip46_address_is_equal (&a.src, &a.dst))
    return clib_error_return (0, "src and dst are identical");

  vec_foreach (f, c->flags)
    a.flags |= *f;

  rv = vnet_gre_tunnel_add_del (&a, sw_if_index);
  if (rv)
    return clib_error_return (0, "failed to create the tunnel: %U", format_vnet_api_errno, rv);
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (gre_interface_config_type) = {
  .name = "gre",
  .help = "GRE tunnel",
  .fields = gre_interface_config_fields,
  .data_size = sizeof (gre_interface_config_t),
  .opaque = gre_interface_config_create,
};
