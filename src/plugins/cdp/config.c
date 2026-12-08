/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the cdp section of a YAML config */

#include <vnet/vnet.h>
#include <cdp/cdp.h>

typedef struct
{
  u8 enable;
} cdp_config_t;

static clib_config_field_t cdp_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("enable", cdp_config_t, enable, clib_config_type_bool,
		     .help = "send and receive CDP on all ethernet interfaces"));

static clib_error_t *
cdp_config_apply (vlib_main_t *vm, void *data)
{
  cdp_config_t *c = data;

  /* not enabled when the section is not given */
  if (c->enable && cdp_enable_disable (&cdp_main, 1))
    return clib_error_return (0, "failed to enable CDP");
  return 0;
}

VLIB_YAML_CONFIG (cdp_config, "cdp", .fields = cdp_config_fields,
		  .data_size = sizeof (cdp_config_t), .handler = cdp_config_apply,
		  .in_main_loop = 1);
