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

      if (unformat (input, "name %U", unformat_c_string_array,
		    args->intf.intf_name, sizeof (args->intf.intf_name)))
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

      if (unformat (input, "driver %U", unformat_c_string_array,
		    args.driver_name, sizeof (args.driver_name)))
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
		    sizeof (device_id), unformat_vlib_cli_sub_input,
		    &sub_input))
	{
	  err = vnet_dev_config_one_device (vm, &sub_input, device_id);
	  unformat_free (&sub_input);
	}
      else if (unformat (&input, "dev %U", unformat_c_string_array, device_id,
			 sizeof (device_id)))
	{
	  unformat_input_t no_input = {};
	  unformat_init_vector (&no_input, 0);
	  err = vnet_dev_config_one_device (vm, &no_input, device_id);
	  unformat_free (&no_input);
	}
      else if (unformat (&input, "driver %U %U", unformat_c_string_array,
			 driver_name, sizeof (driver_name),
			 unformat_vlib_cli_sub_input, &sub_input))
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
