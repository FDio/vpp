/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <snort/snort.h>

typedef struct
{
  u8 *name;
  u32 queue_size, queues_per_thread, empty_buf_queue_size;
  u8 drop_on_disconnect;
} snort_instance_config_t;

typedef struct
{
  snort_instance_config_t *instances;
} snort_config_t;

static clib_config_field_t snort_instance_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("queue-size", snort_instance_config_t, queue_size, clib_config_type_uint,
		     .def = "1024", .min = 1, .help = "size of the queues, a power of 2"),
  CLIB_CONFIG_VALUE ("queues-per-thread", snort_instance_config_t, queues_per_thread,
		     clib_config_type_uint, .def = "1", .min = 1,
		     .help = "number of queue pairs of each thread"),
  CLIB_CONFIG_VALUE ("empty-buf-queue-size", snort_instance_config_t, empty_buf_queue_size,
		     clib_config_type_uint, .def = "64", .min = 1,
		     .help = "size of the queues of empty buffers, a power of 2"),
  CLIB_CONFIG_VALUE ("on-disconnect", snort_instance_config_t, drop_on_disconnect,
		     clib_config_type_enum, .def = "drop",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "drop", 1 },
			 { "pass", 0 },
			 {},
		       },
		     .help = "what happens to packets while no client is connected"));

static clib_config_field_t snort_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_MAP (
  "instances", snort_config_t, instances, snort_instance_config_t, name, clib_config_type_string,
  snort_instance_config_fields, .help = "snort instances, keyed by their names"));

static clib_error_t *
snort_instance_config_create (vlib_main_t *vm, snort_instance_config_t *c)
{
  int rv;

  if (!is_pow2 (c->queue_size) || !is_pow2 (c->empty_buf_queue_size))
    return clib_error_return (0, "the queue sizes must be powers of 2");

  rv = snort_instance_create (
    vm,
    &(snort_instance_create_args_t) {
      .log2_queue_sz = min_log2 (c->queue_size),
      .log2_empty_buf_queue_sz = min_log2 (c->empty_buf_queue_size),
      .drop_on_disconnect = c->drop_on_disconnect,
      .drop_bitmap = 1 << DAQ_VPP_VERDICT_BLOCK | 1 << DAQ_VPP_VERDICT_BLACKLIST,
      .qpairs_per_thread = c->queues_per_thread,
    },
    "%v", c->name);

  if (rv)
    return clib_error_return (0, "failed to create the instance: %U", format_vnet_api_errno, rv);
  return 0;
}

static clib_error_t *
snort_config_apply (vlib_main_t *vm, void *data)
{
  snort_config_t *cfg = data;
  snort_instance_config_t *c;
  clib_error_t *err;

  vec_foreach (c, cfg->instances)
    if ((err = snort_instance_config_create (vm, c)))
      {
	clib_error_t *e = clib_error_return (0, "%v: %v", c->name, err->what);

	clib_error_free (err);
	return e;
      }
  return 0;
}

/* interfaces are attached to instances, so these are created before */
VLIB_YAML_CONFIG (snort_config, "snort", .fields = snort_config_fields,
		  .data_size = sizeof (snort_config_t), .handler = snort_config_apply,
		  .in_main_loop = 1, .apply_before = (const char *[]) { "interfaces", 0 });

typedef enum
{
  SNORT_INTERFACE_CONFIG_INPUT = 1 << 0,
  SNORT_INTERFACE_CONFIG_OUTPUT = 1 << 1,
} snort_interface_config_direction_t;

typedef struct
{
  u8 *instance;
  u32 direction;
} snort_interface_config_t;

static clib_config_field_t snort_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("instance", snort_interface_config_t, instance, clib_config_type_string,
		     .required = 1, .help = "snort instance the interface is attached to"),
  CLIB_CONFIG_VALUE ("direction", snort_interface_config_t, direction, clib_config_type_enum,
		     .def = "inout",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "input", SNORT_INTERFACE_CONFIG_INPUT },
			 { "output", SNORT_INTERFACE_CONFIG_OUTPUT },
			 { "inout", SNORT_INTERFACE_CONFIG_INPUT | SNORT_INTERFACE_CONFIG_OUTPUT },
			 {},
		       },
		     .help = "packets received, sent or both"));

static clib_error_t *
snort_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  snort_interface_config_t *c = data;
  u8 *name = format (0, "%v%c", c->instance, 0);
  int rv;

  rv = snort_interface_enable_disable (vm, (char *) name, sw_if_index, 1 /* is_enable */,
				       c->direction & SNORT_INTERFACE_CONFIG_INPUT,
				       c->direction & SNORT_INTERFACE_CONFIG_OUTPUT);
  vec_free (name);

  if (rv == VNET_API_ERROR_NO_SUCH_ENTRY)
    return clib_error_return (0, "unknown instance '%v'", c->instance);
  if (rv && rv != VNET_API_ERROR_FEATURE_ALREADY_ENABLED)
    return clib_error_return (0, "failed to attach to instance '%v': %U", c->instance,
			      format_vnet_api_errno, rv);
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (snort_interface_config_extension) = {
  .name = "snort",
  .help = "snort instance the interface is attached to",
  .fields = snort_interface_config_fields,
  .data_size = sizeof (snort_interface_config_t),
  .opaque = snort_interface_config_apply,
};
