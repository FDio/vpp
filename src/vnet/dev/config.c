/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2023-2026 Cisco Systems, Inc.
 */

#include "vppinfra/error.h"
#include "vppinfra/pool.h"
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/api.h>
#include <vnet/dev/log.h>
#include <vlib/pci/pci.h>
#include <vnet/interface/config.h>

VLIB_REGISTER_LOG_CLASS (dev_log, static) = {
  .class_name = "dev",
  .subclass_name = "config",
};

typedef struct
{
  vnet_dev_api_create_port_if_args_t intf;
  vnet_dev_api_port_set_rss_config_args_t rss_config_args;
} port_config_t;

static clib_error_t *
vnet_dev_config_rss (unformat_input_t *input, vnet_dev_rss_config_t *cfg)
{
  u32 seen = 0, class, fields, function;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "function %U", unformat_vnet_dev_rss_function, &function))
	{
	  cfg->function = function;
	  cfg->set_function = 1;
	}
      else if (unformat (input, "key %U", unformat_vnet_dev_rss_key, cfg))
	;
      else if (unformat (input, "lut %U", unformat_vnet_dev_rss_lut, cfg))
	;
      else if (unformat (input, "%U", unformat_vnet_dev_rss_class, &class))
	{
	  if (seen & (1 << class))
	    return clib_error_return (0, "rss class '%U' given more than once",
				      format_vnet_dev_rss_class, class);
	  if (!unformat (input, "%U", unformat_vnet_dev_rss_fields, &fields))
	    return clib_error_return (0, "invalid fields of rss class '%U': '%U'",
				      format_vnet_dev_rss_class, class, format_unformat_error,
				      input);
	  seen |= 1 << class;
	  vnet_dev_rss_config_set_class (cfg, class, fields);
	}
      else
	return clib_error_return (0, "unknown rss input '%U'", format_unformat_error, input);
    }

  return 0;
}

static clib_error_t *
vnet_dev_config_one_interface (vlib_main_t *vm, unformat_input_t *input,
			       port_config_t *args)
{
  unformat_input_t sub_input;
  clib_error_t *err = 0;

  log_debug (NULL, "port %u %U", args->intf.port_id, format_unformat_input, input);

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      u32 n;

      if (unformat (input, "name %U", unformat_c_string_array, args->intf.intf_name,
		    (u32) sizeof (args->intf.intf_name)))
	;
      else if (unformat (input, "num-rx-queues %u", &n))
	args->intf.num_rx_queues = n;
      else if (unformat (input, "num-tx-queues %u", &n))
	args->intf.num_tx_queues = n;
      else if (unformat (input, "rx-queue-size %u", &n))
	args->intf.rx_queue_size = n;
      else if (unformat (input, "tx-queue-size %u", &n))
	args->intf.tx_queue_size = n;
      else if (unformat (input, "rss %U", unformat_vlib_cli_sub_input, &sub_input))
	{
	  err = vnet_dev_config_rss (&sub_input, &args->rss_config_args.rss_config);
	  unformat_free (&sub_input);
	  if (err)
	    break;
	}
      else if (unformat (input, "rss-key %U", unformat_vnet_dev_rss_key,
			 &args->rss_config_args.rss_config))
	;
      else if (unformat (input, "rss-lut %U", unformat_vnet_dev_rss_lut,
			 &args->rss_config_args.rss_config))
	;
      else if (unformat (input, "rx-queue-assignment %U", unformat_vnet_dev_rx_queue_assignment,
			 &args->intf.rx_queue_assignment))
	;
      else if (unformat (input, "flags %U", unformat_vnet_dev_port_flags,
			 &args->intf.flags))
	;
      else if (unformat (input, "args %U", unformat_single_quoted_string,
			 &args->intf.args))
	;
      else
	{
	  err = clib_error_return (0, "unknown input '%U'",
				   format_unformat_error, input);
	  break;
	}
    }
  return err;
}

static clib_error_t *
vnet_dev_config_driver_args (vlib_main_t *vm, unformat_input_t *input,
			     char *driver_name)
{
  vnet_dev_main_t *dm = &vnet_dev_main;
  clib_error_t *err = 0;
  u8 *args = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "args %U", unformat_single_quoted_string, &args))
	;
      else
	{
	  err = clib_error_return (0, "unknown input '%U'",
				   format_unformat_error, input);
	  break;
	}
    }

  if (err == 0)
    {
      vnet_dev_driver_t *driver;
      vnet_dev_rv_t rv = VNET_DEV_OK;

      vec_foreach (driver, dm->drivers)
	{
	  if (driver_name[0] &&
	      strcmp (driver_name, driver->registration->name))
	    continue;
	  if (driver->registration->driver.args)
	    {
	      clib_args_free (driver->args);
	      driver->args = clib_args_init (driver->registration->driver.args);

	      if (args)
		{
		  clib_error_t *parse_err =
		    clib_args_parse (driver->args, args);
		  if (parse_err)
		    {
		      err = clib_error_return (
			0, "error parsing args for driver '%s': %U",
			driver_name, format_clib_error, parse_err);
		      clib_error_free (parse_err);
		      goto done;
		    }

		  if (driver->ops.config_args)
		    rv = driver->ops.config_args (vm, driver);
		  break;
		}
	    }
	}
    done:
      vec_free (args);

      if (err == 0 && rv != VNET_DEV_OK)
	err = clib_error_return (0, "error: %U for driver '%s'",
				 format_vnet_dev_rv, rv, driver_name);
    }

  return err;
}
static clib_error_t *
vnet_dev_config_one_device (vlib_main_t *vm, unformat_input_t *input,
			    char *device_id)
{
  log_debug (NULL, "device %s %U", device_id, format_unformat_input, input);
  clib_error_t *err = 0;
  vnet_dev_api_attach_args_t args = {};
  port_config_t *ports = 0, *p;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      unformat_input_t sub_input;
      u32 n;

      if (unformat (input, "driver %U", unformat_c_string_array, args.driver_name,
		    (u32) sizeof (args.driver_name)))
	;
      else if (unformat (input, "flags %U", unformat_vnet_dev_flags,
			 &args.flags))
	;
      else if (unformat (input, "args %U", unformat_single_quoted_string,
			 &args.args))
	;
      else if (unformat_user (input, unformat_vnet_dev_crypto_config, &args.crypto))
	;
      else if (unformat (input, "port %u %U", &n, unformat_vlib_cli_sub_input,
			 &sub_input))
	{
	  vec_add2 (ports, p, 1);
	  p->intf.port_id = n;
	  err = vnet_dev_config_one_interface (vm, &sub_input, p);
	  unformat_free (&sub_input);
	  if (err)
	    break;
	}
      else
	{
	  err = clib_error_return (0, "unknown input '%U'",
				   format_unformat_error, input);
	  break;
	}
    }

  if (err == 0)
    {
      vnet_dev_rv_t rv;

      clib_memcpy (args.device_id, device_id, sizeof (args.device_id));
      rv = vnet_dev_api_attach (vm, &args);
      vec_free (args.args);
      vnet_dev_crypto_config_free (&args.crypto);

      if (rv == VNET_DEV_OK)
	{
	  vec_foreach (p, ports)
	    {
	      p->intf.dev_index = args.dev_index;
	      rv = vnet_dev_api_create_port_if (vm, &p->intf);
	      if (rv != VNET_DEV_OK)
		break;
	      if (vnet_dev_rss_config_is_set (&p->rss_config_args.rss_config))
		{
		  vnet_dev_api_port_set_rss_config_args_t *rca = &p->rss_config_args;
		  rca->port_id = p->intf.port_id;
		  rca->dev_index = p->intf.dev_index;
		  rv = vnet_dev_api_port_set_rss_config (vm, rca);
		  if (rv != VNET_DEV_OK)
		    break;
		}
	    }
	}

      if (rv != VNET_DEV_OK)
	err = clib_error_return (0, "error: %U for device '%s'",
				 format_vnet_dev_rv, rv, device_id);
    }

  vec_free (ports);
  return err;
}

uword
dev_config_process_node_fn (vlib_main_t *vm, vlib_node_runtime_t *rt,
			    vlib_frame_t *f)
{
  vnet_dev_main_t *dm = &vnet_dev_main;
  vnet_dev_driver_name_t driver_name;
  unformat_input_t input;
  clib_error_t *err = 0;
  u32 *i;

  if (dm->startup_config == 0)
    goto done;

  unformat_init_vector (&input, dm->startup_config);
  dm->startup_config = 0;

  while (!err && unformat_check_input (&input) != UNFORMAT_END_OF_INPUT)
    {
      unformat_input_t sub_input;
      vnet_dev_device_id_t device_id;
      if (unformat (&input, "dev %U %U", unformat_c_string_array, device_id,
		    (u32) sizeof (device_id), unformat_vlib_cli_sub_input, &sub_input))
	{
	  err = vnet_dev_config_one_device (vm, &sub_input, device_id);
	  unformat_free (&sub_input);
	}
      else if (unformat (&input, "dev %U", unformat_c_string_array, device_id,
			 (u32) sizeof (device_id)))
	{
	  unformat_input_t no_input = {};
	  unformat_init_vector (&no_input, 0);
	  err = vnet_dev_config_one_device (vm, &no_input, device_id);
	  unformat_free (&no_input);
	}
      else if (unformat (&input, "driver %U %U", unformat_c_string_array, driver_name,
			 (u32) sizeof (driver_name), unformat_vlib_cli_sub_input, &sub_input))
	{
	  err = vnet_dev_config_driver_args (vm, &sub_input, driver_name);
	  unformat_free (&sub_input);
	}
      else
	err = clib_error_return (0, "unknown input '%U'",
				 format_unformat_error, &input);
    }

  unformat_free (&input);

  if (err)
    {
      log_err (NULL, "%U", format_clib_error, err);
      clib_error_free (err);
    }

done:
  dm->startup_config_completed = 1;
  vec_foreach (i, dm->process_nodes_waiting_for_startup_conf)
    vlib_process_signal_event (vm, *i, 0, 0);
  vec_free (dm->process_nodes_waiting_for_startup_conf);

  vlib_node_set_state (vm, rt->node_index, VLIB_NODE_STATE_DISABLED);
  vlib_node_rename (vm, rt->node_index, "deleted-%u", rt->node_index);
  vec_add1 (dm->free_process_node_indices, rt->node_index);
  return 0;
}

VLIB_REGISTER_NODE (dev_config_process_node) = {
  .function = dev_config_process_node_fn,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "dev-config",
};

static clib_error_t *
devices_config (vlib_main_t *vm, unformat_input_t *input)
{
  vnet_dev_main_t *dm = &vnet_dev_main;
  uword c;

  while ((c = unformat_get_input (input)) != UNFORMAT_END_OF_INPUT)
    vec_add1 (dm->startup_config, c);

  return 0;
}

VLIB_CONFIG_FUNCTION (devices_config, "devices");

void
vnet_dev_wait_for_startup_config_complete (vlib_main_t *vm)
{
  vnet_dev_main_t *dm = &vnet_dev_main;
  uword *event_data = 0;

  if (dm->startup_config_completed)
    return;

  vec_add1 (dm->process_nodes_waiting_for_startup_conf,
	    vlib_get_current_process_node_index (vm));
  vlib_process_wait_for_event (vm);
  vlib_process_get_events (vm, &event_data);
  vec_free (event_data);
}

static u8 *
vnet_dev_config_parse_rss_fields (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  if (!clib_config_unformat (text, vec_len (text), "%U", unformat_vnet_dev_rss_fields, dst))
    return format (0, "'%v' is not inherit, no-hash, 2-tuple, 4-tuple or a list of fields", text);
  return 0;
}

static u8 *
vnet_dev_config_format_rss_fields (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  u32 fields = *(u32 *) src;

  if (fields & VNET_DEV_RSS_FIELDS_INHERIT)
    return format (s, "inherit");
  return format (s, "%U", format_vnet_dev_rss_fields, fields);
}

static const clib_config_type_t vnet_dev_config_type_rss_fields = {
  .name = "rss-fields",
  .help = "inherit, no-hash, 2-tuple, 4-tuple or fields, e.g. inner,src-ip,dst-ip",
  .parse = vnet_dev_config_parse_rss_fields,
  .format = vnet_dev_config_format_rss_fields,
};

typedef struct
{
  u32 class, fields;
} vnet_dev_rss_class_config_t;

typedef struct
{
  u32 function;
  u8 *key;
  u16 *lut;
  vnet_dev_rss_class_config_t *classes;
} vnet_dev_rss_yaml_config_t;

typedef struct
{
  u32 id;
  u16 size;
  clib_bitmap_t *threads;
} vnet_dev_crypto_queue_yaml_config_t;

typedef struct
{
  u16 num_queues, queue_size;
  vnet_dev_crypto_queue_yaml_config_t *queues;
} vnet_dev_crypto_yaml_config_t;

/* a port of a device, set when the interface of the port is created */
typedef struct
{
  vnet_dev_port_id_t id;
  u8 *args;
  u32 *flags, rx_queue_assignment;
  u16 num_rx_queues, num_tx_queues, rx_queue_size, tx_queue_size;
  vnet_dev_rss_yaml_config_t rss;
  /* an interface of the port was created */
  u8 used;
} vnet_dev_port_config_t;

typedef struct
{
  u8 *id, *driver, *args, *bind;
  u32 *flags;
  vnet_dev_crypto_yaml_config_t crypto;
  vnet_dev_port_config_t *ports;
} vnet_dev_device_config_t;

typedef struct
{
  vnet_dev_device_config_t *devices;
} vnet_dev_devices_config_t;

#define VNET_DEV_CONFIG_PORT_FIRST ((u32) ~0)

static u8 *
vnet_dev_config_parse_port (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  u32 *port = dst;

  if (vec_is_cstr (text, "first"))
    *port = VNET_DEV_CONFIG_PORT_FIRST;
  else if (!clib_config_unformat (text, vec_len (text), "%u", port) ||
	   *port == VNET_DEV_CONFIG_PORT_FIRST)
    return format (0, "'%v' is not a port id or first", text);
  return 0;
}

static u8 *
vnet_dev_config_format_port (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  u32 port = *(u32 *) src;

  if (port == VNET_DEV_CONFIG_PORT_FIRST)
    return format (s, "first");
  return format (s, "%u", port);
}

static const clib_config_type_t vnet_dev_config_type_port = {
  .name = "port",
  .help = "port id or first for the port with the lowest id",
  .json_types = CLIB_CONFIG_JSON_STRING | CLIB_CONFIG_JSON_INTEGER,
  .parse = vnet_dev_config_parse_port,
  .format = vnet_dev_config_format_port,
};

typedef struct
{
  u8 *device;
  u32 port;
} vnet_dev_interface_config_t;

static clib_config_choice_t vnet_dev_config_rss_class_choices[] = {
#define _(n, s, p) { s, VNET_DEV_RSS_CLASS_##n },
  foreach_vnet_dev_rss_class
#undef _
  {},
};

static clib_config_choice_t vnet_dev_config_rss_function_choices[] = {
#define _(n, s) { s, VNET_DEV_RSS_FUNCTION_##n },
  foreach_vnet_dev_rss_function
#undef _
  {},
};

/* the names accepted by unformat_vnet_dev_flags and
   unformat_vnet_dev_port_flags */
static clib_config_choice_t vnet_dev_config_flag_choices[] = {
  { "no-stats", VNET_DEV_F_NO_STATS },
  {},
};

static clib_config_choice_t vnet_dev_config_port_flag_choices[] = {
  { "interrupt-mode", VNET_DEV_PORT_F_INTERRUPT_MODE },
  { "consistent-qp", VNET_DEV_PORT_F_CONSISTENT_QP },
  { "queue-per-thread", VNET_DEV_PORT_F_QUEUE_PER_THREAD },
  {},
};

static clib_config_field_t vnet_dev_rss_class_config_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("fields", vnet_dev_rss_class_config_t, fields,
					 vnet_dev_config_type_rss_fields, .whole = 1));

static clib_config_field_t vnet_dev_rss_yaml_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("function", vnet_dev_rss_yaml_config_t, function, clib_config_type_enum,
		     .choices = vnet_dev_config_rss_function_choices, .absent_is_ones = 1,
		     .help = "hash function, the default of the device if absent"),
  CLIB_CONFIG_VALUE ("key", vnet_dev_rss_yaml_config_t, key, clib_config_type_hex,
		     .help = "hash key"),
  CLIB_CONFIG_LIST ("lut", vnet_dev_rss_yaml_config_t, lut, u16, clib_config_type_uint,
		    .help = "queues of the entries of the indirection table"),
  CLIB_CONFIG_MAP ("classes", vnet_dev_rss_yaml_config_t, classes, vnet_dev_rss_class_config_t,
		   class, clib_config_type_enum, vnet_dev_rss_class_config_fields,
		   .choices = vnet_dev_config_rss_class_choices,
		   .help = "fields hashed of each class of packets, e.g. ipv4-tcp: 4-tuple"));

static clib_config_field_t vnet_dev_crypto_queue_yaml_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("size", vnet_dev_crypto_queue_yaml_config_t, size, clib_config_type_uint,
		     .min = 1, .help = "size of the queue"),
  CLIB_CONFIG_VALUE ("threads", vnet_dev_crypto_queue_yaml_config_t, threads,
		     clib_config_type_bitmap, .help = "threads using the queue"));

static clib_config_field_t vnet_dev_crypto_yaml_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("num-queues", vnet_dev_crypto_yaml_config_t, num_queues, clib_config_type_uint,
		     .min = 1, .help = "number of crypto queues"),
  CLIB_CONFIG_VALUE ("queue-size", vnet_dev_crypto_yaml_config_t, queue_size, clib_config_type_uint,
		     .min = 1, .help = "size of the crypto queues"),
  CLIB_CONFIG_MAP ("queues", vnet_dev_crypto_yaml_config_t, queues,
		   vnet_dev_crypto_queue_yaml_config_t, id, clib_config_type_uint,
		   vnet_dev_crypto_queue_yaml_config_fields, .max = CLIB_U16_MAX - 1,
		   .help = "settings of crypto queues, keyed by the queue id"));

static clib_config_field_t vnet_dev_port_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("args", vnet_dev_port_config_t, args, clib_config_type_string,
		     .help = "arguments of the port"),
  CLIB_CONFIG_LIST ("flags", vnet_dev_port_config_t, flags, u32, clib_config_type_enum,
		    .choices = vnet_dev_config_port_flag_choices, .help = "flags of the port"),
  CLIB_CONFIG_VALUE ("num-rx-queues", vnet_dev_port_config_t, num_rx_queues, clib_config_type_uint,
		     .help = "number of receive queues"),
  CLIB_CONFIG_VALUE ("num-tx-queues", vnet_dev_port_config_t, num_tx_queues, clib_config_type_uint,
		     .help = "number of transmit queues"),
  CLIB_CONFIG_VALUE ("rx-queue-size", vnet_dev_port_config_t, rx_queue_size, clib_config_type_uint,
		     .help = "size of the receive queues"),
  CLIB_CONFIG_VALUE ("tx-queue-size", vnet_dev_port_config_t, tx_queue_size, clib_config_type_uint,
		     .help = "size of the transmit queues"),
  CLIB_CONFIG_VALUE ("rx-queue-assignment", vnet_dev_port_config_t, rx_queue_assignment,
		     clib_config_type_enum, .def = "round-robin",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "round-robin", VNET_DEV_RX_QUEUE_ASSIGNMENT_ROUND_ROBIN },
			 { "queue-per-thread", VNET_DEV_RX_QUEUE_ASSIGNMENT_QUEUE_PER_THREAD },
			 { "main-thread-only", VNET_DEV_RX_QUEUE_ASSIGNMENT_MAIN_THREAD_ONLY },
			 {},
		       },
		     .help = "threads the receive queues are assigned to"),
  CLIB_CONFIG_SECTION ("rss", vnet_dev_port_config_t, rss, vnet_dev_rss_yaml_config_fields,
		       .help = "receive side scaling of the port"));

static clib_config_field_t vnet_dev_device_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("driver", vnet_dev_device_config_t, driver, clib_config_type_string,
		     .help = "driver of the device, found by the device if not given"),
  CLIB_CONFIG_VALUE ("args", vnet_dev_device_config_t, args, clib_config_type_string,
		     .help = "arguments of the device"),
  CLIB_CONFIG_VALUE ("bind", vnet_dev_device_config_t, bind, clib_config_type_string,
		     .help = "kernel driver a PCI device is bound to, e.g. vfio-pci; it is not "
			     "bound if absent"),
  CLIB_CONFIG_LIST ("flags", vnet_dev_device_config_t, flags, u32, clib_config_type_enum,
		    .choices = vnet_dev_config_flag_choices, .help = "flags of the device"),
  CLIB_CONFIG_SECTION ("crypto", vnet_dev_device_config_t, crypto,
		       vnet_dev_crypto_yaml_config_fields, .help = "crypto queues of the device"),
  CLIB_CONFIG_MAP ("ports", vnet_dev_device_config_t, ports, vnet_dev_port_config_t, id,
		   clib_config_type_uint, vnet_dev_port_config_fields, .max = CLIB_U16_MAX,
		   .help = "settings of the ports, keyed by the number of the port; they are "
			   "used by the interface of the port"));

static clib_config_field_t vnet_dev_devices_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("devices", vnet_dev_devices_config_t, devices, vnet_dev_device_config_t, id,
		   clib_config_type_string, vnet_dev_device_config_fields, .whole = 1,
		   .help = "devices keyed by their ids, e.g. pci/0000:01:00.0; a device which "
			   "an interface refers to and is not here is attached with the "
			   "defaults"));

static clib_config_field_t vnet_dev_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("id", vnet_dev_interface_config_t, device, clib_config_type_string,
		     .required = 1, .help = "device, e.g. pci/0000:01:00.0"),
  CLIB_CONFIG_VALUE ("port", vnet_dev_interface_config_t, port, vnet_dev_config_type_port,
		     .def = "first",
		     .help = "port id of the device or first for the port with the lowest id, "
			     "the settings of the port are in devices"));

static clib_error_t *
vnet_dev_interface_config_rss (vnet_dev_rss_yaml_config_t *c, vnet_dev_rss_config_t *rc)
{
  vnet_dev_rss_class_config_t *cc;

  if (c->function != ~0)
    {
      rc->function = c->function;
      rc->set_function = 1;
    }

  if (vec_len (c->key) > sizeof (rc->key))
    return clib_error_return (0, "rss key is longer than %u bytes", (u32) sizeof (rc->key));
  if (c->key)
    {
      clib_memcpy (rc->key, c->key, vec_len (c->key));
      rc->key_len = vec_len (c->key);
      rc->set_key = 1;
    }

  if (vec_len (c->lut) > ARRAY_LEN (rc->lut))
    return clib_error_return (0, "rss lut has more than %u entries", (u32) ARRAY_LEN (rc->lut));
  if (c->lut)
    {
      clib_memcpy (rc->lut, c->lut, vec_bytes (c->lut));
      rc->lut_len = vec_len (c->lut);
      rc->set_lut = 1;
    }

  vec_foreach (cc, c->classes)
    vnet_dev_rss_config_set_class (rc, cc->class, cc->fields);
  return 0;
}

static clib_error_t *
vnet_dev_config_attach (vlib_main_t *vm, u8 *device, u8 *driver, u8 *args, u32 *flags,
			vnet_dev_crypto_yaml_config_t *crypto, u32 *dev_index)
{
  vnet_dev_api_attach_args_t aa = {
    .args = args,
    .crypto = {
      .num_queues = crypto->num_queues,
      .queue_size = crypto->queue_size,
    },
  };
  vnet_dev_crypto_queue_yaml_config_t *q;
  vnet_dev_rv_t rv;
  u32 *f;

  if (vec_len (device) >= sizeof (aa.device_id) || vec_len (driver) >= sizeof (aa.driver_name))
    return clib_error_return (0, "device or driver name is too long");

  memcpy (aa.device_id, device, vec_len (device));
  memcpy (aa.driver_name, driver, vec_len (driver));
  vec_foreach (f, flags)
    aa.flags.n |= *f;
  vec_foreach (q, crypto->queues)
    {
      vec_validate (aa.crypto.queues, q->id);
      aa.crypto.queues[q->id].size = q->size;
      aa.crypto.queues[q->id].threads = clib_bitmap_dup (q->threads);
    }

  rv = vnet_dev_api_attach (vm, &aa);
  vnet_dev_crypto_config_free (&aa.crypto);
  if (rv)
    return clib_error_return (0, "failed to attach device %v: %U", device, format_vnet_dev_rv, rv);

  *dev_index = aa.dev_index;
  return 0;
}

static clib_error_t *
vnet_dev_config_bind (vlib_main_t *vm, u8 *device, u8 *driver)
{
  vlib_pci_addr_t addr;
  clib_error_t *err;
  u8 *name;

  if (!clib_config_unformat (device, vec_len (device), "pci/%U", unformat_vlib_pci_addr, &addr))
    return clib_error_return (0, "%v: bind is for PCI devices", device);

  name = format (0, "%v%c", driver, 0);
  err = vlib_pci_bind_to_uio (vm, &addr, (char *) name, 0);
  vec_free (name);
  return err;
}

/* the devices of the devices section, which the interfaces look for the
   settings of their ports */
static vnet_dev_device_config_t *vnet_dev_devices;

static vnet_dev_port_config_t *
vnet_dev_config_find_port (u8 *device, vnet_dev_port_id_t port)
{
  vnet_dev_device_config_t *d;
  vnet_dev_port_config_t *p;

  vec_foreach (d, vnet_dev_devices)
    {
      if (!vec_is_equal (d->id, device))
	continue;
      vec_foreach (p, d->ports)
	if (p->id == port)
	  return p;
    }
  return 0;
}

/* An interface is the interface of a port of a device. The device is attached
   by the devices section, or here with the defaults, if it is not in it. */
static clib_error_t *
vnet_dev_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  vnet_dev_interface_config_t *c = data;
  vnet_dev_port_config_t defaults = {
    .rx_queue_assignment = VNET_DEV_RX_QUEUE_ASSIGNMENT_ROUND_ROBIN,
    .rss = { .function = ~0 },
  };
  vnet_dev_crypto_yaml_config_t no_crypto = {};
  vnet_dev_port_config_t *pc;
  vnet_dev_api_create_port_if_args_t a = {};
  vnet_dev_api_port_set_rss_config_args_t ra = {};
  vnet_dev_device_id_t device_id = {};
  u32 port_id;
  clib_error_t *err;
  vnet_dev_rv_t rv;
  vnet_dev_t *dev;
  u32 *f;

  if (vec_len (c->device) >= sizeof (device_id) || strlen (name) >= sizeof (a.intf_name))
    return clib_error_return (0, "device or interface name is too long");

  memcpy (device_id, c->device, vec_len (c->device));
  if ((dev = vnet_dev_by_id (device_id)) == 0)
    {
      if ((err = vnet_dev_config_attach (vm, c->device, 0, 0, 0, &no_crypto, &a.dev_index)))
	return err;
      dev = vnet_dev_by_index (a.dev_index);
    }
  a.dev_index = dev->index;

  port_id = c->port;
  if (port_id == VNET_DEV_CONFIG_PORT_FIRST)
    {
      foreach_vnet_dev_port (port, dev)
	if (port_id == VNET_DEV_CONFIG_PORT_FIRST || port->port_id < port_id)
	  port_id = port->port_id;
      if (port_id == VNET_DEV_CONFIG_PORT_FIRST)
	return clib_error_return (0, "device %v has no ports", c->device);
    }

  pc = vnet_dev_config_find_port (c->device, port_id);
  if (pc == 0)
    pc = &defaults;

  if ((err = vnet_dev_interface_config_rss (&pc->rss, &ra.rss_config)))
    return err;

  a = (vnet_dev_api_create_port_if_args_t) {
    .dev_index = dev->index,
    .port_id = port_id,
    .num_rx_queues = pc->num_rx_queues,
    .num_tx_queues = pc->num_tx_queues,
    .rx_queue_size = pc->rx_queue_size,
    .tx_queue_size = pc->tx_queue_size,
    .rx_queue_assignment = pc->rx_queue_assignment,
    .args = pc->args,
  };
  strcpy (a.intf_name, name);
  vec_foreach (f, pc->flags)
    a.flags.n |= *f;

  if ((rv = vnet_dev_api_create_port_if (vm, &a)))
    return clib_error_return (0, "failed to create interface of port %u of %v: %U", port_id,
			      c->device, format_vnet_dev_rv, rv);
  *sw_if_index = a.sw_if_index;
  pc->used = 1;

  if (vnet_dev_rss_config_is_set (&ra.rss_config))
    {
      ra.dev_index = a.dev_index;
      ra.port_id = port_id;
      if ((rv = vnet_dev_api_port_set_rss_config (vm, &ra)))
	return clib_error_return (0, "failed to set rss of port %u of %v: %U", port_id, c->device,
				  format_vnet_dev_rv, rv);
    }
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (vnet_dev_interface_config_type) = {
  .name = "device",
  .module = "dev",
  .help = "port of a device of a native driver",
  .fields = vnet_dev_interface_config_fields,
  .data_size = sizeof (vnet_dev_interface_config_t),
  .opaque = vnet_dev_interface_config_create,
};

/* attaches the devices, the interfaces create the ports with their settings */
static clib_error_t *
vnet_dev_devices_config_apply (vlib_main_t *vm, void *data)
{
  vnet_dev_devices_config_t *cfg = data;
  vnet_dev_device_config_t *d;
  clib_error_t *err;
  u32 dev_index;

  vnet_dev_devices = cfg->devices;

  vec_foreach (d, cfg->devices)
    {
      if (d->bind && (err = vnet_dev_config_bind (vm, d->id, d->bind)))
	return err;
      if ((err = vnet_dev_config_attach (vm, d->id, d->driver, d->args, d->flags, &d->crypto,
					 &dev_index)))
	return err;
    }
  return 0;
}

/* after the interfaces: settings of a port which no interface uses */
static clib_error_t *
vnet_dev_devices_config_late (vlib_main_t *vm, void *data)
{
  vnet_dev_devices_config_t *cfg = data;
  vnet_dev_device_config_t *d;
  vnet_dev_port_config_t *p;

  vec_foreach (d, cfg->devices)
    vec_foreach (p, d->ports)
      if (!p->used)
	return clib_error_return (0, "port %u of device %v has settings, but no interface uses it",
				  p->id, d->id);
  return 0;
}

VLIB_YAML_CONFIG (vnet_dev_devices_config, "devices", .module = "dev", .replaces = "devices",
		  .fields = vnet_dev_devices_config_fields,
		  .data_size = sizeof (vnet_dev_devices_config_t),
		  .handler = vnet_dev_devices_config_apply,
		  .late_handler = vnet_dev_devices_config_late, .in_main_loop = 1,
		  .apply_before = (const char *[]) { "interfaces", 0 });
