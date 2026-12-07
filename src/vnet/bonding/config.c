/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the bond interfaces and the bond-member key of a YAML config */

#include <vnet/vnet.h>
#include <vnet/bonding/node.h>
#include <vnet/interface/config.h>
#include <vnet/interface/cli_types.h>

typedef struct
{
  u32 mode;
  u32 lb;
  u8 numa_only;
  u8 gso;
} bond_interface_config_t;

static clib_config_choice_t bond_config_mode_choices[] = {
#define _(n, b, s) { s, BOND_MODE_##b },
  foreach_bond_mode
#undef _
  {},
};

static clib_config_choice_t bond_config_lb_choices[] = {
#define _(n, b, s, f) { s, BOND_LB_##b },
  foreach_bond_lb
#undef _
  {},
};

static clib_config_field_t bond_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("mode", bond_interface_config_t, mode, clib_config_type_enum, .required = 1,
		     .choices = bond_config_mode_choices,
		     .help = "how the traffic is distributed over the members"),
  CLIB_CONFIG_VALUE ("load-balance", bond_interface_config_t, lb, clib_config_type_enum,
		     .absent_is_ones = 1, .choices = bond_config_lb_choices,
		     .help = "headers which select the member, l2 if absent, for lacp and xor"),
  CLIB_CONFIG_VALUE ("numa-only", bond_interface_config_t, numa_only, clib_config_type_bool,
		     .help = "send on the members of the NUMA node of the thread, for lacp"),
  CLIB_CONFIG_VALUE ("gso", bond_interface_config_t, gso, clib_config_type_bool,
		     .help = "offer GSO, the members have to support it"));

static clib_error_t *
bond_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  bond_interface_config_t *c = data;
  bond_create_if_args_t a = {
    .id = ~0,
    .mode = c->mode,
    .lb = BOND_LB_L2,
    .gso = c->gso,
    .numa_only = c->numa_only,
    .rv = -1,
  };

  if (c->lb != ~0)
    {
      if (c->mode != BOND_MODE_LACP && c->mode != BOND_MODE_XOR)
	return clib_error_return (0, "load-balance is for the modes lacp and xor");
      a.lb = c->lb;
    }
  if (c->numa_only && c->mode != BOND_MODE_LACP)
    return clib_error_return (0, "numa-only is for the mode lacp");

  bond_create_if (vm, &a);
  if (a.error)
    return a.error;
  if (a.rv)
    return clib_error_return (0, "failed to create the bond: %U", format_vnet_api_errno, a.rv);

  *sw_if_index = a.sw_if_index;
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (bond_interface_config_type) = {
  .name = "bond",
  .help = "bond of Ethernet interfaces, lacp is its mode",
  .fields = bond_interface_config_fields,
  .data_size = sizeof (bond_interface_config_t),
  .opaque = bond_interface_config_create,
};

typedef struct
{
  u8 *bond;
  u8 passive, long_timeout;
  u32 weight;
} bond_member_config_t;

static clib_config_field_t bond_member_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("bond", bond_member_config_t, bond, clib_config_type_string, .required = 1,
		     .help = "bond interface which the interface is a member of"),
  CLIB_CONFIG_VALUE ("passive", bond_member_config_t, passive, clib_config_type_bool,
		     .help = "do not start the LACP exchange, for lacp"),
  CLIB_CONFIG_VALUE ("long-timeout", bond_member_config_t, long_timeout, clib_config_type_bool,
		     .help = "use the long LACP timeout, for lacp"),
  CLIB_CONFIG_VALUE ("weight", bond_member_config_t, weight, clib_config_type_uint,
		     .absent_is_ones = 1, .help = "the highest is the primary, for active-backup"));

static clib_error_t *
bond_member_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  bond_member_config_t *c = data;
  bond_add_member_args_t a = {
    .member = sw_if_index,
    .is_passive = c->passive,
    .is_long_timeout = c->long_timeout,
  };
  bond_if_t *bif;

  if (!clib_config_unformat (c->bond, vec_len (c->bond), "%U", unformat_vnet_sw_interface,
			     vnet_get_main (), &a.group))
    return clib_error_return (0, "interface %v does not exist", c->bond);

  bif = bond_get_bond_if_by_sw_if_index (a.group);
  if (!bif)
    return clib_error_return (0, "%v is not a bond", c->bond);
  if ((c->passive || c->long_timeout) && bif->mode != BOND_MODE_LACP)
    return clib_error_return (0, "passive and long-timeout are for the mode lacp");

  bond_add_member (vm, &a);
  if (a.error)
    return a.error;
  if (a.rv)
    return clib_error_return (0, "failed to add the member to %v: %U", c->bond,
			      format_vnet_api_errno, a.rv);

  if (c->weight != ~0)
    {
      bond_set_intf_weight_args_t w = {
	.sw_if_index = sw_if_index,
	.weight = c->weight,
      };

      bond_set_intf_weight (vm, &w);
      if (w.error)
	return w.error;
    }
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (bond_member_config_extension) = {
  .name = "bond-member",
  .help = "the interface is a member of a bond",
  .fields = bond_member_config_fields,
  .data_size = sizeof (bond_member_config_t),
  .opaque = bond_member_config_apply,
  .flags = VNET_INTERFACE_CONFIG_LINK,
};
