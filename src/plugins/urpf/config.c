/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the urpf key of the interfaces of a YAML config */

#include <urpf/urpf.h>
#include <vnet/interface/config.h>

typedef struct
{
  u32 rx, tx;
} urpf_af_config_t;

typedef struct
{
  urpf_af_config_t ip4, ip6;
} urpf_config_t;

static clib_config_choice_t urpf_config_modes[] = {
#define _(a, b) { b, URPF_MODE_##a },
  foreach_urpf_mode
#undef _
  {},
};

static clib_config_field_t urpf_af_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("rx", urpf_af_config_t, rx, clib_config_type_enum, .absent_is_ones = 1,
		     .choices = urpf_config_modes, .help = "check of the packets received"),
  CLIB_CONFIG_VALUE ("tx", urpf_af_config_t, tx, clib_config_type_enum, .absent_is_ones = 1,
		     .choices = urpf_config_modes, .help = "check of the packets sent"));

static clib_config_field_t urpf_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_SECTION ("ip4", urpf_config_t, ip4, urpf_af_config_fields,
		       .help = "unicast reverse path forwarding check of IPv4"),
  CLIB_CONFIG_SECTION ("ip6", urpf_config_t, ip6, urpf_af_config_fields,
		       .help = "unicast reverse path forwarding check of IPv6"));

static clib_error_t *
urpf_config_apply_one (u32 sw_if_index, ip_address_family_t af, urpf_af_config_t *c)
{
  vlib_dir_t dir;

  for (dir = VLIB_RX; dir <= VLIB_TX; dir++)
    {
      u32 mode = dir == VLIB_RX ? c->rx : c->tx;

      if (mode != ~0 && urpf_update (mode, sw_if_index, af, dir, ~0))
	return clib_error_return (0, "failed to set the check");
    }
  return 0;
}

static clib_error_t *
urpf_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  urpf_config_t *c = data;
  clib_error_t *err;

  if ((err = urpf_config_apply_one (sw_if_index, AF_IP4, &c->ip4)))
    return err;
  return urpf_config_apply_one (sw_if_index, AF_IP6, &c->ip6);
}

VNET_INTERFACE_CONFIG_EXTENSION (urpf_config_extension) = {
  .name = "urpf",
  .module = "l3",
  .help = "unicast reverse path forwarding check of the packets",
  .fields = urpf_config_fields,
  .data_size = sizeof (urpf_config_t),
  .opaque = urpf_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
