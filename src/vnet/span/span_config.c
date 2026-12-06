/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the span key of the interfaces of a YAML config */

#include <vnet/vnet.h>
#include <vnet/span/span.h>
#include <vnet/interface/config.h>
#include <vnet/interface/cli_types.h>

typedef struct
{
  u8 *destination;
  u32 direction;
  u8 l2;
} span_config_mirror_t;

typedef struct
{
  span_config_mirror_t *mirrors;
} span_config_t;

static clib_config_field_t span_config_mirror_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("destination", span_config_mirror_t, destination, clib_config_type_string,
		     .required = 1, .help = "interface which gets the mirrored traffic"),
  CLIB_CONFIG_VALUE ("direction", span_config_mirror_t, direction, clib_config_type_enum,
		     .def = "both",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "both", SPAN_BOTH },
			 { "rx", SPAN_RX },
			 { "tx", SPAN_TX },
			 {},
		       },
		     .help = "traffic which is mirrored"),
  CLIB_CONFIG_VALUE ("l2", span_config_mirror_t, l2, clib_config_type_bool,
		     .help = "mirror at the L2 layer, for members of a bridge"));

static clib_config_field_t span_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST_OF_SECTIONS (
  "mirrors", span_config_t, mirrors, span_config_mirror_t, span_config_mirror_fields, .whole = 1,
  .help = "interfaces which get a copy of the traffic"));

static clib_error_t *
span_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  span_config_t *c = data;
  span_config_mirror_t *m;

  vec_foreach (m, c->mirrors)
    {
      u32 dst_sw_if_index;
      int rv;

      if (!clib_config_unformat (m->destination, vec_len (m->destination), "%U",
				 unformat_vnet_sw_interface, vnet_get_main (), &dst_sw_if_index))
	return clib_error_return (0, "interface %v does not exist", m->destination);

      rv = span_add_delete_entry (vm, sw_if_index, dst_sw_if_index, m->direction,
				  m->l2 ? SPAN_FEAT_L2 : SPAN_FEAT_DEVICE);
      if (rv == VNET_API_ERROR_INVALID_SW_IF_INDEX_2)
	return clib_error_return (0, "%v can't be a span destination: it has no output node",
				  m->destination);
      if (rv)
	return clib_error_return (0, "failed to mirror to %v: %U", m->destination,
				  format_vnet_api_errno, rv);
    }
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (span_config_extension) = {
  .name = "span",
  .help = "mirrors of the traffic of the interface",
  .fields = span_config_fields,
  .data_size = sizeof (span_config_t),
  .opaque = span_config_apply,
};
