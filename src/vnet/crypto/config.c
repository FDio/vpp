/*
 * config.c: crypto engines configuration
 *
 * Copyright (c) 2025 Cisco and/or its affiliates.
 * SPDX-License-Identifier: Apache-2.0
 * https://spdx.org/licenses/Apache-2.0.html
 */

#include <vlib/vlib.h>
#include <vnet/crypto/crypto.h>

static clib_error_t *
config_one_crypto (vlib_main_t *vm, char *name, unformat_input_t *input)
{
  vnet_crypto_main_t *cm = &crypto_main;
  vnet_crypto_config_t *pc;
  clib_error_t *error = 0;
  uword *p;
  int is_enable = 0;
  int is_disable = 0;

  if (cm->config_index_by_name == 0)
    cm->config_index_by_name = hash_create_string (0, sizeof (uword));

  p = hash_get_mem (cm->config_index_by_name, name);
  if (p)
    {
      error = clib_error_return (0, "crypto '%s' already configured", name);
      goto done;
    }

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "enable"))
	is_enable = 1;
      else if (unformat (input, "disable"))
	is_disable = 1;
      else
	{
	  error = clib_error_return (0, "unknown input '%U'",
				     format_unformat_error, input);
	  goto done;
	}
    }

  if (is_enable && is_disable)
    {
      error = clib_error_return (0,
				 "please specify either enable or disable"
				 " for crypto '%s'",
				 name);
      goto done;
    }

  vec_add2 (cm->configs, pc, 1);
  pc->is_enabled = is_enable;
  pc->is_disabled = is_disable;
  pc->name = vec_dup (name);
  hash_set_mem (cm->config_index_by_name, pc->name, pc - cm->configs);

done:
  return error;
}

static clib_error_t *
crypto_engines_config (vlib_main_t *vm, unformat_input_t *input)
{
  vnet_crypto_main_t *cm = &crypto_main;
  clib_error_t *error = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      unformat_input_t sub_input;
      u8 *s = 0;
      if (unformat (input, "default %U", unformat_vlib_cli_sub_input,
		    &sub_input))
	{
	  cm->default_disabled = unformat (&sub_input, "disable") ? 1 : 0;
	  unformat_free (&sub_input);
	}
      else if (unformat (input, "%s %U", &s, unformat_vlib_cli_sub_input,
			 &sub_input))
	{
	  error = config_one_crypto (vm, (char *) s, &sub_input);
	  vec_free (s);
	  unformat_free (&sub_input);
	  if (error)
	    goto done;
	}
      else
	{
	  error = clib_error_return (0, "unknown input '%U'",
				     format_unformat_error, input);
	  {
	    vec_free (s);
	    goto done;
	  }
	}
    }

done:
  return error;
}

VLIB_EARLY_CONFIG_FUNCTION (crypto_engines_config, "crypto-engines");

/* the crypto.engines and crypto.handlers sections of a YAML config */

typedef struct
{
  u8 *name;
  u8 enable;
} crypto_engine_config_t;

typedef struct
{
  u8 default_disable;
  crypto_engine_config_t *engines;
} crypto_engines_config_t;

static clib_config_field_t crypto_engine_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("enable", crypto_engine_config_t, enable, clib_config_type_bool,
		     .absent_is_ones = 1, .help = "use the engine or not, the default if absent"));

static clib_config_field_t crypto_engines_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("default", crypto_engines_config_t, default_disable, clib_config_type_enum,
		     .def = "enable",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "enable", 0 },
			 { "disable", 1 },
			 {},
		       },
		     .help = "engines not listed are used or not"),
  CLIB_CONFIG_MAP ("engine", crypto_engines_config_t, engines, crypto_engine_config_t, name,
		   clib_config_type_string, crypto_engine_config_fields,
		   .help = "settings of engines, keyed by the engine name"));

static clib_error_t *
crypto_engines_yaml_config_apply (vlib_main_t *vm, void *data)
{
  crypto_engines_config_t *c = data;
  vnet_crypto_main_t *cm = &crypto_main;
  crypto_engine_config_t *e;

  if (cm->config_index_by_name == 0)
    cm->config_index_by_name = hash_create_string (0, sizeof (uword));

  cm->default_disabled = c->default_disable;

  vec_foreach (e, c->engines)
    {
      char *name = (char *) format (0, "%v%c", e->name, 0);
      vnet_crypto_config_t *pc;

      if (hash_get_mem (cm->config_index_by_name, name))
	{
	  clib_error_t *err = clib_error_return (0, "crypto '%s' already configured", name);

	  vec_free (name);
	  return err;
	}

      vec_add2 (cm->configs, pc, 1);
      pc->is_enabled = e->enable == 1;
      pc->is_disabled = e->enable == 0;
      pc->name = name;
      hash_set_mem (cm->config_index_by_name, pc->name, pc - cm->configs);
    }
  return 0;
}

VLIB_YAML_CONFIG (crypto_engines_yaml_config, "crypto.engines", .module = "crypto", .is_early = 1,
		  .replaces = "crypto-engines", .fields = crypto_engines_config_fields,
		  .data_size = sizeof (crypto_engines_config_t),
		  .handler = crypto_engines_yaml_config_apply);

typedef struct
{
  u8 *alg;
  u8 *simple, *chained, *async;
} crypto_handler_config_t;

typedef struct
{
  crypto_handler_config_t *handlers;
} crypto_handlers_config_t;

static clib_config_field_t crypto_handler_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("simple", crypto_handler_config_t, simple, clib_config_type_string,
		     .help = "engine which handles simple operations"),
  CLIB_CONFIG_VALUE ("chained", crypto_handler_config_t, chained, clib_config_type_string,
		     .help = "engine which handles chained operations"),
  CLIB_CONFIG_VALUE ("async", crypto_handler_config_t, async, clib_config_type_string,
		     .help = "engine which handles async operations"));

static clib_config_field_t crypto_handlers_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("handlers", crypto_handlers_config_t, handlers, crypto_handler_config_t, alg,
		   clib_config_type_string, crypto_handler_config_fields, .whole = 1,
		   .help = "engines of algorithms, keyed by the algorithm name or all, in the "
			   "order given"));

static clib_error_t *
crypto_handler_set (u8 *alg, u8 *engine, vnet_crypto_set_handlers_args_t ha)
{
  vnet_crypto_main_t *cm = &crypto_main;
  clib_error_t *err = 0;
  int rv = 0;

  ha.engine = (char *) format (0, "%v%c", engine, 0);

  if (!hash_get_mem (cm->engine_index_by_name, ha.engine))
    err = clib_error_return (0, "unknown engine '%v'", engine);
  else if (vec_len (alg) == 3 && !memcmp (alg, "all", 3))
    {
      char *key;
      u8 *value;

      hash_foreach_mem (key, value, cm->alg_index_by_name, ({
			  (void) value;
			  ha.handler_name = key;
			  vnet_crypto_set_handlers (&ha);
			}));
    }
  else
    {
      char *name = (char *) format (0, "%v%c", alg, 0);

      if (!hash_get_mem (cm->alg_index_by_name, name))
	err = clib_error_return (0, "unknown algorithm '%v'", alg);
      else
	{
	  ha.handler_name = name;
	  rv = vnet_crypto_set_handlers (&ha);
	}
      vec_free (name);
    }

  if (rv)
    err = clib_error_return (0, "engine '%v' has no such handler of '%v'", engine, alg);

  vec_free (ha.engine);
  return err;
}

static clib_error_t *
crypto_handler_config_apply (crypto_handler_config_t *c)
{
  clib_error_t *err;

  if (!c->simple && !c->chained && !c->async)
    return clib_error_return (0, "none of simple, chained and async is given");

  if (c->simple && (err = crypto_handler_set (
		      c->alg, c->simple, (vnet_crypto_set_handlers_args_t) { .set_simple = 1 })))
    return err;
  if (c->chained && (err = crypto_handler_set (
		       c->alg, c->chained, (vnet_crypto_set_handlers_args_t) { .set_chained = 1 })))
    return err;
  if (c->async)
    return crypto_handler_set (c->alg, c->async,
			       (vnet_crypto_set_handlers_args_t) { .set_async = 1 });
  return 0;
}

static clib_error_t *
crypto_handlers_config_apply (vlib_main_t *vm, void *data)
{
  crypto_handlers_config_t *cfg = data;
  crypto_handler_config_t *c;
  clib_error_t *err;

  vec_foreach (c, cfg->handlers)
    if ((err = crypto_handler_config_apply (c)))
      {
	clib_error_t *e = clib_error_return (0, "%v: %v", c->alg, err->what);

	clib_error_free (err);
	return e;
      }
  return 0;
}

VLIB_YAML_CONFIG (crypto_handlers_config, "crypto.handlers", .module = "crypto",
		  .fields = crypto_handlers_config_fields,
		  .data_size = sizeof (crypto_handlers_config_t),
		  .handler = crypto_handlers_config_apply, .in_main_loop = 1);
