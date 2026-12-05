/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* MPLS tables and interfaces of a YAML config */

#include <vnet/mpls/mpls.h>
#include <vnet/interface/config.h>
#include <vnet/fib/fib_config.h>
#include <vnet/fib/mpls_fib.h>

typedef struct
{
  u32 id;
  u8 *name;
} mpls_table_config_t;

static clib_config_field_t mpls_table_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE (
  "name", mpls_table_config_t, name, clib_config_type_string, .help = "name of the table"));

/* the table 0 is created by the first user of it */
static void
mpls_config_table_ensure (u32 id, u8 *name)
{
  u8 *n = name ? format (0, "%v%c", name, 0) : 0;

  if (mpls_fib_index_from_table_id (id) == ~0)
    mpls_table_create (id, 1, n);
  vec_free (n);
}

typedef struct
{
  u8 enable;
  u32 mtu;
} mpls_interface_config_t;

static clib_config_field_t mpls_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("enable", mpls_interface_config_t, enable, clib_config_type_bool,
		     .absent_is_ones = 1, .help = "accept and forward MPLS packets"),
  CLIB_CONFIG_VALUE ("mtu", mpls_interface_config_t, mtu, clib_config_type_uint,
		     .absent_is_ones = 1, .min = 64, .max = 65535,
		     .help = "MTU of MPLS, up to the frame size minus the L2 header"));

static clib_error_t *
mpls_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  mpls_interface_config_t *c = data;

  if (c->mtu != ~0)
    vnet_interface_config_set_protocol_mtu (sw_if_index, VNET_MTU_MPLS, c->mtu);

  if (c->enable != (u8) ~0)
    {
      int rv;

      if (c->enable)
	mpls_config_table_ensure (0, 0);
      rv = mpls_sw_interface_enable_disable (&mpls_main, sw_if_index, c->enable);

      if (rv)
	return clib_error_return (0, "failed to set MPLS: %U", format_vnet_api_errno, rv);
    }
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (mpls_interface_config_extension) = {
  .name = "mpls",
  .module = "l3",
  .help = "MPLS of the interface",
  .fields = mpls_interface_config_fields,
  .data_size = sizeof (mpls_interface_config_t),
  .opaque = mpls_interface_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};

typedef struct
{
  u32 label, table;
  u8 eos;
  fib_path_config_t path;
  fib_path_config_t *paths;
} mpls_route_config_t;

typedef struct
{
  mpls_route_config_t *routes;
} mpls_static_config_t;

typedef struct
{
  mpls_table_config_t *tables;
  mpls_static_config_t static_config;
} mpls_router_config_t;

#define MPLS_ROUTE_PATH_MEMBER(x) path.x

static clib_config_field_t mpls_route_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("table", mpls_route_config_t, table, clib_config_type_uint, .def = "0",
		     .help = "MPLS table of the route"),
  CLIB_CONFIG_VALUE ("eos", mpls_route_config_t, eos, clib_config_type_bool, .def = "true",
		     .help = "the label is the last of the stack of the packets"),
  FIB_CONFIG_PATH_FIELDS (mpls_route_config_t, MPLS_ROUTE_PATH_MEMBER),
  CLIB_CONFIG_LIST_OF_SECTIONS ("paths", mpls_route_config_t, paths, fib_path_config_t,
				fib_path_config_fields,
				.help = "more paths, when the route is not given a single one by "
					"the keys above"));

static clib_config_field_t mpls_static_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("routes", mpls_static_config_t, routes, mpls_route_config_t, label,
		   clib_config_type_uint, mpls_route_config_fields, .whole = 1, .max = 1048575,
		   .help = "routes of incoming MPLS labels, keyed by the labels"));

static clib_config_field_t mpls_router_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("tables", mpls_router_config_t, tables, mpls_table_config_t, id,
		   clib_config_type_uint, mpls_table_config_fields, .max = CLIB_U32_MAX - 1,
		   .help = "MPLS tables keyed by their ids, the table 0 exists when an "
			   "interface needs it"),
  CLIB_CONFIG_SECTION ("static", mpls_router_config_t, static_config, mpls_static_config_fields,
		       .help = "static MPLS routes"));

static clib_error_t *
mpls_route_config_add (mpls_route_config_t *c)
{
  fib_path_config_t *paths = 0, *p;
  dpo_proto_t proto = DPO_PROTO_MPLS;
  clib_error_t *err;
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_MPLS,
    .fp_len = 21,
    .fp_label = c->label,
    .fp_eos = c->eos ? MPLS_EOS : MPLS_NON_EOS,
  };
  u32 fib_index = mpls_fib_index_from_table_id (c->table);

  if (fib_index == ~0)
    return clib_error_return (0, "table %u is not in router.mpls.tables", c->table);

  if (fib_path_config_is_set (&c->path))
    vec_add1 (paths, c->path);
  vec_foreach (p, c->paths)
    vec_add1 (paths, *p);

  /* the payload of an end of stack label is that of the first next hop */
  if (c->eos && vec_len (paths) && !ip_address_is_zero (&paths[0].via))
    proto = fib_proto_to_dpo (ip_address_family_to_fib_proto (ip_addr_version (&paths[0].via)));
  pfx.fp_payload_proto = proto;

  err = fib_config_paths_add (FIB_PROTOCOL_MPLS, fib_index, &pfx, proto, paths);
  vec_free (paths);
  return err;
}

static clib_error_t *
mpls_router_config_pre (vlib_main_t *vm, void *data)
{
  mpls_router_config_t *cfg = data;
  mpls_table_config_t *t;

  vec_foreach (t, cfg->tables)
    mpls_config_table_ensure (t->id, t->name);
  if (vec_len (cfg->static_config.routes))
    mpls_config_table_ensure (0, 0);
  return 0;
}

static clib_error_t *
mpls_router_config_late (vlib_main_t *vm, void *data)
{
  mpls_router_config_t *cfg = data;
  mpls_route_config_t *c;
  clib_error_t *err;

  vec_foreach (c, cfg->static_config.routes)
    if ((err = mpls_route_config_add (c)))
      {
	clib_error_t *e = clib_error_return (0, "static: label %u: %v", c->label, err->what);

	clib_error_free (err);
	return e;
      }
  return 0;
}

static fib_router_config_ops_t mpls_router_config_ops = {
  .pre = mpls_router_config_pre,
  .late = mpls_router_config_late,
};

FIB_ROUTER_CONFIG_EXTENSION (mpls_router_config_extension) = {
  .name = "mpls",
  .module = "l3",
  .help = "MPLS tables and routes",
  .fields = mpls_router_config_fields,
  .data_size = sizeof (mpls_router_config_t),
  .opaque = &mpls_router_config_ops,
};
