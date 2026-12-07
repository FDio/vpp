/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the api section of a YAML config */

#include <vlibapi/api.h>
#include <vlibapi/memory_shared.h>
#include <vlib/api/api.h>
#include <vlib/api/internal.h>
#include <vlib/unix/unix.h>

typedef struct
{
  uword size;
} api_memory_size_config_t;

static clib_config_field_t api_memory_size_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("size", api_memory_size_config_t, size, clib_config_type_size, .whole = 1,
		     .help = "size of the memory of the API, 16M if absent"));

static clib_error_t *
api_memory_size_config_apply (vlib_main_t *vm, void *data)
{
  api_memory_size_config_t *c = data;

  if (c->size)
    vl_set_api_memory_size (c->size);
  return 0;
}

VLIB_YAML_CONFIG (api_memory_size_yaml_config, "api.memory-size", .is_early = 1,
		  .replaces = "api-segment", .fields = api_memory_size_config_fields,
		  .data_size = sizeof (api_memory_size_config_t),
		  .handler = api_memory_size_config_apply);

typedef struct
{
  uword size;
} api_private_heap_size_config_t;

static clib_config_field_t api_private_heap_size_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("size", api_private_heap_size_config_t, size, clib_config_type_size,
		     .whole = 1, .help = "size of the private heap of the API, 128K if absent"));

static clib_error_t *
api_private_heap_size_config_apply (vlib_main_t *vm, void *data)
{
  api_private_heap_size_config_t *c = data;

  if (c->size)
    vl_set_api_pvt_heap_size (c->size);
  return 0;
}

VLIB_YAML_CONFIG (api_private_heap_size_yaml_config, "api.private-heap-size", .is_early = 1,
		  .replaces = "api-segment", .fields = api_private_heap_size_config_fields,
		  .data_size = sizeof (api_private_heap_size_config_t),
		  .handler = api_private_heap_size_config_apply);

typedef struct
{
  u8 *name;
} api_socket_config_t;

static clib_config_field_t api_socket_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("name", api_socket_config_t, name, clib_config_type_string, .whole = 1,
		     .help = "path of the API socket or abstract:<name>[,netns_name=<netns>] for "
			     "an abstract one, there is no socket without it"));

static clib_error_t *
api_socket_config_apply (vlib_main_t *vm, void *data)
{
  api_socket_config_t *c = data;
  socket_main_t *sm = &socket_main;

  if (c->name)
    {
      sm->socket_name = format (0, "%v", c->name);
      vec_terminate_c_string (sm->socket_name);
    }
  return 0;
}

VLIB_YAML_CONFIG (api_socket_yaml_config, "api.socket", .replaces = "socksvr",
		  .fields = api_socket_config_fields, .data_size = sizeof (api_socket_config_t),
		  .handler = api_socket_config_apply);

typedef struct
{
  u8 enable;
  u32 size;
  u8 *save_api_table;
} api_trace_config_t;

static clib_config_field_t api_trace_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("enable", api_trace_config_t, enable, clib_config_type_bool,
		     .help = "trace received API messages"),
  CLIB_CONFIG_VALUE ("size", api_trace_config_t, size, clib_config_type_uint, .def = "262144",
		     .min = 1, .help = "number of received messages kept"),
  CLIB_CONFIG_VALUE ("save-api-table", api_trace_config_t, save_api_table, clib_config_type_string,
		     .help = "file in /tmp where the message table is saved"));

static clib_error_t *
api_trace_config_apply (vlib_main_t *vm, void *data)
{
  api_trace_config_t *c = data;
  api_main_t *am = vlibapi_get_main ();

  if (c->enable)
    {
      vl_msg_api_trace_configure (am, VL_API_TRACE_RX, c->size);
      vl_msg_api_trace_onoff (am, VL_API_TRACE_RX, 1 /* on */);
      vl_msg_api_post_mortem_dump_enable_disable (1 /* enable */);
    }
  if (c->save_api_table)
    am->save_msg_table_filename = format (0, "%v%c", c->save_api_table, 0);
  return 0;
}

VLIB_YAML_CONFIG (api_trace_yaml_config, "api.trace", .replaces = "api-trace",
		  .fields = api_trace_config_fields, .data_size = sizeof (api_trace_config_t),
		  .handler = api_trace_config_apply);

typedef struct
{
  u32 length;
} api_queue_config_t;

static clib_config_field_t api_queue_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE (
  "length", api_queue_config_t, length, clib_config_type_uint, .min = 1024, .absent_is_ones = 1,
  .help = "length of the input queue of the main thread, the default if absent"));

static clib_error_t *
api_queue_config_apply (vlib_main_t *vm, void *data)
{
  api_queue_config_t *c = data;

  if (c->length != ~0)
    vlibapi_get_main ()->vlib_input_queue_length = c->length;
  return 0;
}

VLIB_YAML_CONFIG (api_queue_yaml_config, "api.queue", .replaces = "api-queue",
		  .fields = api_queue_config_fields, .data_size = sizeof (api_queue_config_t),
		  .handler = api_queue_config_apply);
