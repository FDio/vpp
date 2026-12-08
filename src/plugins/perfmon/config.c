/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <perfmon/perfmon.h>

typedef struct
{
  u8 *bundle;
  u32 type;
  perfmon_bundle_t *b;
} perfmon_config_t;

static clib_config_field_t perfmon_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("bundle", perfmon_config_t, bundle, clib_config_type_string,
		     .help = "bundle which is started, see 'show perfmon bundle'"),
  CLIB_CONFIG_VALUE ("type", perfmon_config_t, type, clib_config_type_enum,
		     .choices =
		       (clib_config_choice_t[]) {
			 { "node", PERFMON_BUNDLE_TYPE_NODE },
			 { "thread", PERFMON_BUNDLE_TYPE_THREAD },
			 { "system", PERFMON_BUNDLE_TYPE_SYSTEM },
			 {},
		       },
		     .help = "how the events are counted, needed if the bundle has more than one "
			     "type"));

/* checks the section, the bundle is started by perfmon_config_start */
static clib_error_t *
perfmon_config_apply (vlib_main_t *vm, void *data)
{
  perfmon_main_t *pm = &perfmon_main;
  perfmon_config_t *c = data;
  perfmon_bundle_t *b;
  uword *p;

  if (c->bundle == 0)
    {
      if (c->type)
	return clib_error_return (0, "type is given without a bundle");
      return 0;
    }

  vec_add1 (c->bundle, 0);
  p = hash_get_mem (pm->bundle_by_name, c->bundle);
  if (p == 0)
    return clib_error_return (0, "%s is not a bundle of this CPU", c->bundle);
  b = uword_to_pointer (p[0], perfmon_bundle_t *);

  if (c->type && (b->type_flags & 1 << c->type) == 0)
    return clib_error_return (0, "bundle %s has no type %U", b->name, format_perfmon_bundle_type,
			      c->type);
  if (c->type == 0 && count_set_bits (b->type_flags) > 1)
    return clib_error_return (0, "bundle %s has more than one type, please specify one", b->name);

  c->b = b;
  return 0;
}

/* the stats of the nodes are allocated when the bundle starts, so it starts
 * once the other sections created their nodes, e.g. those of the interfaces */
static clib_error_t *
perfmon_config_start (vlib_main_t *vm, void *data)
{
  perfmon_config_t *c = data;

  if (c->b == 0)
    return 0;
  return perfmon_start_bundle (vm, c->b, c->type);
}

VLIB_YAML_CONFIG (perfmon_config, "perfmon", .fields = perfmon_config_fields,
		  .data_size = sizeof (perfmon_config_t), .handler = perfmon_config_apply,
		  .late_handler = perfmon_config_start, .in_main_loop = 1);
