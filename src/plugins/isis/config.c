/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the isis key of the router section of a YAML config, the instances keyed
 * by the names of their VRFs, applied after the interfaces got their
 * addresses and VRFs */

#include <vnet/fib/fib_config.h>
#include <vnet/fib/fib_table.h>
#include <isis/isis.h>

typedef struct
{
  u32 id, alg;
  u8 *key;
} isis_config_key_t;

typedef struct
{
  u8 *password;
  isis_config_key_t *keys;
} isis_config_auth_t;

typedef struct
{
  u8 *name;
  isis_config_auth_t auth;
  u32 circuit_type, network, metric, priority, hello_interval, hello_multiplier, csnp_interval,
    psnp_interval, rxmt_interval;
  u8 passive;
} isis_config_if_t;

typedef struct
{
  u32 source, metric, levels;
} isis_config_redistribute_t;

typedef struct
{
  u8 helper, planned_only;
} isis_config_gr_t;

typedef struct
{
  u8 *vrf;
  u8 **nets;
  u8 *hostname;
  u32 is_type, lsp_lifetime, lsp_refresh, lsp_mtu;
  u8 overload, multi_topology;
  isis_config_auth_t auth_l1, auth_l2;
  isis_config_gr_t graceful_restart;
  isis_config_if_t *interfaces;
  isis_config_redistribute_t *redistribute;
} isis_config_instance_t;

typedef struct
{
  isis_config_instance_t *instances;
} isis_config_t;

static clib_config_choice_t isis_config_is_types[] = {
#define _(l, n) { n, l },
  foreach_isis_is_type
#undef _
  {},
};

static clib_config_choice_t isis_config_circuit_types[] = {
#define _(l, n) { n, l },
  foreach_isis_circuit_type
#undef _
  {},
};

static clib_config_choice_t isis_config_networks[] = {
#define _(f, s) { s, ISIS_IF_TYPE_##f },
  foreach_isis_if_type
#undef _
  {},
};

static clib_config_choice_t isis_config_redistribute_sources[] = {
#define _(f, s) { s, ISIS_REDISTRIBUTE_##f },
  foreach_isis_redistribute
#undef _
  {},
};

static clib_config_choice_t isis_config_auth_algs[] = {
#define _(f, n, t) { n, ISIS_AUTH_ALG_##f },
  foreach_isis_auth_alg
#undef _
  {},
};

static clib_config_field_t isis_config_key_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("algorithm", isis_config_key_t, alg, clib_config_type_enum,
		     .choices = isis_config_auth_algs, .def = "hmac-sha-256"),
  CLIB_CONFIG_VALUE ("key", isis_config_key_t, key, clib_config_type_string, .required = 1));

static clib_config_field_t isis_config_auth_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("password", isis_config_auth_t, password, clib_config_type_string,
		     .help = "cleartext password, sent as it is"),
  CLIB_CONFIG_MAP ("keys", isis_config_auth_t, keys, isis_config_key_t, id, clib_config_type_uint,
		   isis_config_key_fields, .max = 65535,
		   .help = "HMAC-SHA keys of RFC 5310 keyed by their ids, the last one signs the "
			   "PDUs, all are accepted"));

static clib_config_field_t isis_config_if_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("circuit-type", isis_config_if_t, circuit_type, clib_config_type_enum,
		     .choices = isis_config_circuit_types, .def = "level-1-2",
		     .help = "the levels on the interface"),
  CLIB_CONFIG_VALUE ("network", isis_config_if_t, network, clib_config_type_enum,
		     .absent_is_ones = 1, .choices = isis_config_networks,
		     .help = "network type, the default follows the interface"),
  CLIB_CONFIG_VALUE ("metric", isis_config_if_t, metric, clib_config_type_uint, .min = 1,
		     .max = ISIS_MAX_LINK_METRIC - 1, .def = CLIB_STRINGIFY (ISIS_DEFAULT_METRIC)),
  CLIB_CONFIG_VALUE ("priority", isis_config_if_t, priority, clib_config_type_uint,
		     .max = ISIS_MAX_PRIORITY, .def = CLIB_STRINGIFY (ISIS_DEFAULT_PRIORITY),
		     .help = "priority in the DIS election"),
  CLIB_CONFIG_VALUE ("hello-interval", isis_config_if_t, hello_interval, clib_config_type_uint,
		     .min = 1, .max = 65535, .def = CLIB_STRINGIFY (ISIS_DEFAULT_HELLO_INTERVAL),
		     .help = "seconds"),
  CLIB_CONFIG_VALUE ("hello-multiplier", isis_config_if_t, hello_multiplier, clib_config_type_uint,
		     .min = 2, .max = 100, .def = CLIB_STRINGIFY (ISIS_DEFAULT_HELLO_MULT),
		     .help = "the holding time is this many hello intervals"),
  CLIB_CONFIG_VALUE ("csnp-interval", isis_config_if_t, csnp_interval, clib_config_type_uint,
		     .min = 1, .max = 65535, .def = CLIB_STRINGIFY (ISIS_DEFAULT_CSNP_INTERVAL),
		     .help = "seconds, of the CSNPs of the DIS"),
  CLIB_CONFIG_VALUE ("psnp-interval", isis_config_if_t, psnp_interval, clib_config_type_uint,
		     .min = 1, .max = 65535, .def = CLIB_STRINGIFY (ISIS_DEFAULT_PSNP_INTERVAL),
		     .help = "seconds"),
  CLIB_CONFIG_VALUE ("retransmit-interval", isis_config_if_t, rxmt_interval, clib_config_type_uint,
		     .min = 1, .max = 65535, .def = CLIB_STRINGIFY (ISIS_DEFAULT_RXMT_INTERVAL),
		     .help = "seconds, of the LSPs on point-to-point circuits"),
  CLIB_CONFIG_VALUE ("passive", isis_config_if_t, passive, clib_config_type_bool,
		     .help = "advertise the networks, but send and accept no PDUs"),
  CLIB_CONFIG_SECTION ("authentication", isis_config_if_t, auth, isis_config_auth_fields,
		       .help = "of the hellos"));

static clib_config_field_t isis_config_redistribute_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("metric", isis_config_redistribute_t, metric, clib_config_type_uint,
		     .max = ISIS_MAX_PATH_METRIC,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_REDIST_METRIC)),
  CLIB_CONFIG_VALUE ("level", isis_config_redistribute_t, levels, clib_config_type_enum,
		     .choices = isis_config_circuit_types, .def = "level-2",
		     .help = "the levels whose LSPs describe the routes"));

static clib_config_field_t isis_config_gr_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("helper", isis_config_gr_t, helper, clib_config_type_bool, .def = "true",
		     .help = "the adjacencies of restarting neighbors stay up"),
  CLIB_CONFIG_VALUE ("planned-only", isis_config_gr_t, planned_only, clib_config_type_bool,
		     .help = "only neighbors which announced a planned restart"));

static clib_config_field_t isis_config_instance_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST ("net", isis_config_instance_t, nets, u8 *, clib_config_type_string,
		    .required = 1,
		    .help = "NETs of the router, the area addresses with the same system id and "
			    "the selector 00, e.g. 49.0001.1921.6800.1001.00, up to 3"),
  CLIB_CONFIG_VALUE ("is-type", isis_config_instance_t, is_type, clib_config_type_enum,
		     .choices = isis_config_is_types, .def = "level-1-2",
		     .help = "the levels of the router"),
  CLIB_CONFIG_VALUE ("hostname", isis_config_instance_t, hostname, clib_config_type_string,
		     .help = "the name of the router in its LSPs (RFC 5301)"),
  CLIB_CONFIG_VALUE ("overload", isis_config_instance_t, overload, clib_config_type_bool,
		     .help = "the router carries no transit traffic"),
  CLIB_CONFIG_VALUE ("multi-topology", isis_config_instance_t, multi_topology,
		     clib_config_type_bool, .help = "IPv6 has its own topology (RFC 5120)"),
  CLIB_CONFIG_VALUE ("lsp-lifetime", isis_config_instance_t, lsp_lifetime, clib_config_type_uint,
		     .min = 350, .max = 65535, .def = CLIB_STRINGIFY (ISIS_MAX_AGE),
		     .help = "seconds"),
  CLIB_CONFIG_VALUE ("lsp-refresh-interval", isis_config_instance_t, lsp_refresh,
		     clib_config_type_uint, .min = 1, .max = 65235,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_LSP_REFRESH),
		     .help = "seconds, less than lsp-lifetime"),
  CLIB_CONFIG_VALUE ("lsp-mtu", isis_config_instance_t, lsp_mtu, clib_config_type_uint,
		     .min = ISIS_MIN_LSP_MTU, .max = 9000,
		     .def = CLIB_STRINGIFY (ISIS_DEFAULT_LSP_MTU),
		     .help = "largest LSP, not larger than the MTU of the interfaces"),
  CLIB_CONFIG_SECTION ("level-1-authentication", isis_config_instance_t, auth_l1,
		       isis_config_auth_fields, .help = "of the LSPs and SNPs of level 1"),
  CLIB_CONFIG_SECTION ("level-2-authentication", isis_config_instance_t, auth_l2,
		       isis_config_auth_fields, .help = "of the LSPs and SNPs of level 2"),
  CLIB_CONFIG_SECTION ("graceful-restart", isis_config_instance_t, graceful_restart,
		       isis_config_gr_fields,
		       .help = "graceful restart of RFC 8706, the help of restarting neighbors"),
  CLIB_CONFIG_MAP ("interfaces", isis_config_instance_t, interfaces, isis_config_if_t, name,
		   clib_config_type_string, isis_config_if_fields,
		   .help = "interfaces IS-IS runs on, keyed by their names, they are in the VRF"),
  CLIB_CONFIG_MAP ("redistribute", isis_config_instance_t, redistribute, isis_config_redistribute_t,
		   source, clib_config_type_enum, isis_config_redistribute_fields,
		   .choices = isis_config_redistribute_sources,
		   .help = "sources of routes in the FIB described in the LSPs, connected: "
			   "networks of the interfaces IS-IS does not run on, static: routes from "
			   "the API and the CLI"));

static clib_config_field_t isis_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("instances", isis_config_t, instances, isis_config_instance_t, vrf,
		   clib_config_type_string, isis_config_instance_fields,
		   .help = "IS-IS instances keyed by the names of their VRFs, default or one of "
			   "router.vrfs"));

static clib_error_t *
isis_config_auth_apply (isis_auth_t *a, isis_config_auth_t *c)
{
  isis_config_key_t *k;
  clib_error_t *err;

  if (c->password && vec_len (c->keys))
    return clib_error_return (0, "authentication: one of password or keys is expected");

  if (c->password)
    return isis_auth_password_set (a, c->password);

  vec_foreach (k, c->keys)
    {
      err = isis_auth_key_add (a, k->id, k->alg, k->key);
      if (err)
	return err;
    }

  return 0;
}

/* the error of a part of the config, with the part in front */
static clib_error_t *
isis_config_error_in (u8 *where, clib_error_t *err)
{
  clib_error_t *e = clib_error_return (0, "%v: %v", where, err->what);

  clib_error_free (err);
  vec_free (where);
  return e;
}

static clib_error_t *
isis_config_if_add (u32 table_id, isis_config_if_t *c)
{
  vnet_main_t *vnm = vnet_get_main ();
  isis_if_config_t cfg = {
    .type = c->network,
    .type_set = c->network != ~0,
    .levels = c->circuit_type,
    .passive = c->passive,
    .metric = c->metric,
    .priority = c->priority,
    .hello_interval = c->hello_interval,
    .hello_multiplier = c->hello_multiplier,
    .csnp_interval = c->csnp_interval,
    .psnp_interval = c->psnp_interval,
    .rxmt_interval = c->rxmt_interval,
  };
  clib_error_t *err;
  isis_if_t *iif;
  u32 sw_if_index;

  if (!clib_config_unformat (c->name, vec_len (c->name), "%U", unformat_vnet_sw_interface, vnm,
			     &sw_if_index))
    return clib_error_return (0, "the interface does not exist");

  if (fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw_if_index) !=
      fib_table_find (FIB_PROTOCOL_IP4, table_id))
    return clib_error_return (0, "the interface is in another VRF");

  err = isis_if_enable (sw_if_index, &cfg);
  if (err)
    return err;

  iif = isis_if_get_by_sw_if_index (sw_if_index);
  return isis_config_auth_apply (&iif->auth, &c->auth);
}

static clib_error_t *
isis_config_instance_add (isis_config_instance_t *c)
{
  u32 table_id = fib_router_vrf_table_id (c->vrf);
  isis_gr_helper_config_t gr = {
    .disabled = c->graceful_restart.helper == 0,
    .planned_only = c->graceful_restart.planned_only,
  };
  isis_instance_config_t icfg = {
    .levels = c->is_type,
    .hostname = c->hostname,
    .overload = c->overload,
    .multi_topology = c->multi_topology,
    .lsp_lifetime = c->lsp_lifetime,
    .lsp_refresh = c->lsp_refresh,
    .lsp_mtu = c->lsp_mtu,
  };
  isis_config_redistribute_t *rd;
  isis_instance_t *inst;
  isis_config_if_t *i;
  clib_error_t *err;
  u8 **net;

  if (table_id == ~0)
    return clib_error_return (0, "the VRF is not in router.vrfs");

  vec_foreach (net, c->nets)
    {
      unformat_input_t in;
      u8 *v = 0;

      unformat_init_vector (&in, vec_dup (*net));
      if (unformat (&in, "%U", unformat_isis_net, &v) == 0 ||
	  unformat_check_input (&in) != UNFORMAT_END_OF_INPUT)
	{
	  unformat_free (&in);
	  vec_free (v);
	  return clib_error_return (0, "net: '%v' is not a NET", *net);
	}
      unformat_free (&in);

      err = isis_net_add_del (table_id, v, 1);
      vec_free (v);
      if (err)
	return isis_config_error_in (format (0, "net: %v", *net), err);
    }

  err = isis_instance_config_set (table_id, &icfg);
  if (err)
    return err;

  err = isis_gr_helper_set (table_id, &gr);
  if (err)
    return err;

  inst = isis_instance_get_by_table_id (table_id);
  err = isis_config_auth_apply (&inst->auth[0], &c->auth_l1);
  if (err)
    return isis_config_error_in (format (0, "level-1-authentication"), err);

  err = isis_config_auth_apply (&inst->auth[1], &c->auth_l2);
  if (err)
    return isis_config_error_in (format (0, "level-2-authentication"), err);

  vec_foreach (i, c->interfaces)
    {
      err = isis_config_if_add (table_id, i);
      if (err)
	return isis_config_error_in (format (0, "interfaces: %v", i->name), err);
    }

  vec_foreach (rd, c->redistribute)
    {
      isis_redistribute_config_t cfg = {
	.enabled = 1,
	.metric = rd->metric,
	.levels = rd->levels,
      };

      err = isis_redistribute_set (table_id, rd->source, &cfg);
      if (err)
	return err;
    }

  return 0;
}

static clib_error_t *
isis_config_late (vlib_main_t *vm, void *data)
{
  isis_config_t *c = data;
  isis_config_instance_t *i;
  clib_error_t *err;

  vec_foreach (i, c->instances)
    {
      err = isis_config_instance_add (i);
      if (err)
	return isis_config_error_in (format (0, "instances: %v", i->vrf), err);
    }

  return 0;
}

static fib_router_config_ops_t isis_config_ops = {
  .late = isis_config_late,
};

FIB_ROUTER_CONFIG_EXTENSION (isis_config_extension) = {
  .name = "isis",
  .help = "IS-IS instances",
  .fields = isis_config_fields,
  .data_size = sizeof (isis_config_t),
  .opaque = &isis_config_ops,
};
