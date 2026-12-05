/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/ip_types.h>
#include <vnet/ip/config_types.h>
#include <vnet/fib/fib_config.h>
#include <vnet/interface/config.h>

typedef struct
{
  ip_prefix_t prefix;
  fib_path_config_t path;
  fib_path_config_t *paths;
  u32 local_label;
} fib_route_config_t;

typedef struct
{
  clib_config_variant_value_t *extensions;
} fib_router_af_config_t;

typedef struct
{
  fib_route_config_t *routes;
} fib_static_config_t;

typedef struct
{
  u8 *name;
  u32 table_id;
  fib_router_af_config_t ip4, ip6;
} fib_router_vrf_config_t;

typedef struct
{
  fib_router_af_config_t ip4, ip6;
  fib_router_vrf_config_t *vrfs;
  clib_config_variant_value_t *extensions;
} fib_router_config_t;

/* the router section, for the names of VRFs */
static fib_router_config_t *fib_router_config;

__clib_export u32
fib_router_vrf_table_id (const u8 *name)
{
  fib_router_vrf_config_t *v;

  if (vec_is_cstr (name, "default"))
    return 0;
  if (fib_router_config)
    vec_foreach (v, fib_router_config->vrfs)
      if (vec_is_equal (v->name, name))
	return v->table_id;
  return ~0;
}

clib_config_choice_t fib_path_config_actions[] = {
  { "drop", FIB_ROUTE_PATH_DROP },
  { "unreachable", FIB_ROUTE_PATH_DROP | FIB_ROUTE_PATH_ICMP_UNREACH },
  { "prohibit", FIB_ROUTE_PATH_DROP | FIB_ROUTE_PATH_ICMP_PROHIBIT },
  { "local", FIB_ROUTE_PATH_LOCAL },
  {},
};

clib_config_choice_t fib_path_config_resolves[] = {
  { "host", FIB_ROUTE_PATH_RESOLVE_VIA_HOST },
  { "attached", FIB_ROUTE_PATH_RESOLVE_VIA_ATTACHED },
  {},
};

#define FIB_ROUTE_PATH_MEMBER(x) path.x
#define FIB_PATH_MEMBER(x)	 x

clib_config_field_t fib_path_config_fields[] = CLIB_CONFIG_FIELDS (
  FIB_CONFIG_PATH_FIELDS (fib_path_config_t, FIB_PATH_MEMBER));

static clib_config_field_t fib_route_config_fields[] = CLIB_CONFIG_FIELDS (
  FIB_CONFIG_PATH_FIELDS (fib_route_config_t, FIB_ROUTE_PATH_MEMBER),
  CLIB_CONFIG_LIST_OF_SECTIONS ("paths", fib_route_config_t, paths, fib_path_config_t,
				fib_path_config_fields,
				.help = "more paths, when the route is not given a single one by "
					"the keys above"),
  CLIB_CONFIG_VALUE ("local-label", fib_route_config_t, local_label, clib_config_type_uint,
		     .absent_is_ones = 1, .max = 1048575,
		     .help = "MPLS label which resolves to the route"));

int
fib_path_config_is_set (const fib_path_config_t *c)
{
  return !ip_address_is_zero (&c->via) || c->interface || c->action != ~0 || c->lookup_vrf ||
	 vec_len (c->labels);
}

static clib_error_t *
fib_path_config_to_rpath (fib_protocol_t fib_proto, u32 fib_index, dpo_proto_t payload_proto,
			  fib_path_config_t *c, fib_route_path_t *rp)
{
  vnet_main_t *vnm = vnet_get_main ();
  int has_via = !ip_address_is_zero (&c->via);
  u32 *label;

  *rp = (fib_route_path_t){
    .frp_proto = payload_proto,
    .frp_sw_if_index = ~0,
    .frp_fib_index = ~0,
    .frp_weight = c->weight,
    .frp_preference = c->preference,
    .frp_rpf_id = INDEX_INVALID,
  };

  if (c->action != ~0)
    {
      if (has_via || c->interface || c->lookup_vrf)
	return clib_error_return (0,
				  "an action can not be given with via, interface or lookup-vrf");
      rp->frp_flags = c->action;
      return 0;
    }

  if (c->lookup_vrf)
    {
      fib_protocol_t lookup_proto = dpo_proto_to_fib (payload_proto);
      u32 table_id = fib_router_vrf_table_id (c->lookup_vrf);

      if (has_via || c->interface || vec_len (c->labels))
	return clib_error_return (0, "lookup-vrf can not be given with via, interface or labels");
      if (table_id == ~0)
	return clib_error_return (0, "lookup-vrf %v is not in router.vrfs", c->lookup_vrf);
      rp->frp_fib_index = fib_table_find (lookup_proto, table_id);
      if (rp->frp_fib_index == ~0)
	return clib_error_return (0, "lookup-vrf %v has no %s table", c->lookup_vrf,
				  lookup_proto == FIB_PROTOCOL_IP4 ? "IPv4" : "IPv6");
      rp->frp_flags = FIB_ROUTE_PATH_DEAG;
      return 0;
    }

  if (!has_via && !c->interface)
    return clib_error_return (0, "via, interface or action is required");
  if (!has_via && fib_proto == FIB_PROTOCOL_MPLS)
    return clib_error_return (0, "via or action is required");
  if (has_via && fib_proto != FIB_PROTOCOL_MPLS &&
      ip_address_family_to_fib_proto (ip_addr_version (&c->via)) != fib_proto)
    return clib_error_return (0, "via is not of the address family of the prefix");
  if (c->resolve != ~0)
    {
      if (!has_via)
	return clib_error_return (0, "resolve is for a next hop address, via is required");
      rp->frp_flags |= c->resolve;
    }
  if (c->interface && !clib_config_unformat (c->interface, vec_len (c->interface), "%U",
					     unformat_vnet_sw_interface, vnm, &rp->frp_sw_if_index))
    return clib_error_return (0, "interface %v does not exist", c->interface);

  if (has_via)
    {
      fib_protocol_t via_proto = ip_address_to_46 (&c->via, &rp->frp_addr);

      rp->frp_proto = fib_proto_to_dpo (via_proto);
      /* the next hop of an MPLS route is looked up in the table 0 */
      if (c->via_vrf)
	{
	  u32 table_id = fib_router_vrf_table_id (c->via_vrf);

	  if (table_id == ~0)
	    return clib_error_return (0, "via-vrf %v is not in router.vrfs", c->via_vrf);
	  rp->frp_fib_index = fib_table_find (via_proto, table_id);
	}
      else if (fib_proto == FIB_PROTOCOL_MPLS)
	rp->frp_fib_index = fib_table_find (via_proto, 0);
      else
	rp->frp_fib_index = fib_index;
      if (rp->frp_fib_index == ~0)
	return clib_error_return (0, "via-vrf %v has no %s table", c->via_vrf,
				  via_proto == FIB_PROTOCOL_IP4 ? "IPv4" : "IPv6");
    }

  vec_foreach (label, c->labels)
    {
      fib_mpls_label_t fml = {
	.fml_value = *label,
      };

      vec_add1 (rp->frp_label_stack, fml);
    }
  return 0;
}

clib_error_t *
fib_config_paths_add (fib_protocol_t fib_proto, u32 fib_index, const fib_prefix_t *pfx,
		      dpo_proto_t payload_proto, fib_path_config_t *paths)
{
  fib_route_path_t *rpaths = 0, *rp;
  fib_path_config_t *c;
  clib_error_t *err = 0;

  vec_foreach (c, paths)
    {
      vec_add2 (rpaths, rp, 1);
      if ((err = fib_path_config_to_rpath (fib_proto, fib_index, payload_proto, c, rp)))
	goto done;
    }

  if (vec_len (rpaths) == 0)
    err = clib_error_return (0, "via, interface, action or paths is required");
  else
    fib_table_entry_path_add2 (fib_index, pfx, FIB_SOURCE_CLI, FIB_ENTRY_FLAG_NONE, rpaths);

done:
  /* the label stacks belong to the entry now */
  if (err)
    vec_foreach (rp, rpaths)
      vec_free (rp->frp_label_stack);
  vec_free (rpaths);
  return err;
}

static clib_error_t *
fib_route_config_add (u32 vrf, fib_route_config_t *c)
{
  fib_path_config_t *paths = 0, *p;
  fib_protocol_t proto;
  clib_error_t *err;
  fib_prefix_t pfx;
  u32 fib_index;

  ip_prefix_to_fib_prefix (&c->prefix, &pfx);
  proto = pfx.fp_proto;
  fib_index = fib_table_find (proto, vrf);

  if (fib_path_config_is_set (&c->path))
    vec_add1 (paths, c->path);
  vec_foreach (p, c->paths)
    vec_add1 (paths, *p);

  err = fib_config_paths_add (proto, fib_index, &pfx, fib_proto_to_dpo (proto), paths);
  vec_free (paths);
  if (err == 0 && c->local_label != ~0)
    fib_table_entry_local_label_add (fib_index, &pfx, c->local_label);
  return err;
}

static clib_error_t *
fib_static_config_apply (ip_address_family_t af, u32 vrf, void *data)
{
  fib_static_config_t *c = data;
  fib_route_config_t *r;
  clib_error_t *err;

  vec_foreach (r, c->routes)
    {
      if (ip_prefix_version (&r->prefix) != af)
	err = clib_error_return (0, "not an %s prefix", af == AF_IP4 ? "IPv4" : "IPv6");
      else
	err = fib_route_config_add (vrf, r);
      if (err)
	{
	  clib_error_t *e = clib_error_return (0, "%U: %v", format_ip_prefix, &r->prefix, err->what);

	  clib_error_free (err);
	  return e;
	}
    }
  return 0;
}

static clib_error_t *
fib_static4_config_apply (vlib_main_t *vm, u32 vrf, void *data)
{
  return fib_static_config_apply (AF_IP4, vrf, data);
}

static clib_error_t *
fib_static6_config_apply (vlib_main_t *vm, u32 vrf, void *data)
{
  return fib_static_config_apply (AF_IP6, vrf, data);
}

static clib_config_field_t fib_static4_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("routes", fib_static_config_t, routes, fib_route_config_t, prefix,
		   vnet_config_type_ip_prefix, fib_route_config_fields, .whole = 1,
		   .help = "IPv4 routes keyed by their prefixes"));

static clib_config_field_t fib_static6_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("routes", fib_static_config_t, routes, fib_route_config_t, prefix,
		   vnet_config_type_ip_prefix, fib_route_config_fields, .whole = 1,
		   .help = "IPv6 routes keyed by their prefixes"));

static fib_router_af_config_ops_t fib_static4_ops = {
  .apply = fib_static4_config_apply,
  .is_protocol = 1,
};

static fib_router_af_config_ops_t fib_static6_ops = {
  .apply = fib_static6_config_apply,
  .is_protocol = 1,
};

FIB_ROUTER_IP4_CONFIG_EXTENSION (fib_static4_config_extension) = {
  .name = "static",
  .module = "l3",
  .help = "static routes",
  .fields = fib_static4_fields,
  .data_size = sizeof (fib_static_config_t),
  .opaque = &fib_static4_ops,
};

FIB_ROUTER_IP6_CONFIG_EXTENSION (fib_static6_config_extension) = {
  .name = "static",
  .module = "l3",
  .help = "static routes",
  .fields = fib_static6_fields,
  .data_size = sizeof (fib_static_config_t),
  .opaque = &fib_static6_ops,
};

/* the settings of the table go first, e.g. the flow hash which the routes use */
static clib_error_t *
fib_router_af_apply (vlib_main_t *vm, u32 vrf, fib_router_af_config_t *c)
{
  clib_config_variant_value_t *e;
  clib_error_t *err;

  for (u32 is_protocol = 0; is_protocol < 2; is_protocol++)
    vec_foreach (e, c->extensions)
      {
	fib_router_af_config_ops_t *ops = e->variant->opaque;

	if (ops->is_protocol != is_protocol)
	  continue;
	if ((err = ops->apply (vm, vrf, e->data)))
	  {
	    clib_error_t *e2 = clib_error_return (0, "%s: %v", e->variant->name, err->what);

	    clib_error_free (err);
	    return e2;
	  }
      }
  return 0;
}

static clib_error_t *
fib_router_apply_in (const char *where, clib_error_t *err)
{
  clib_error_t *e;

  if (err == 0)
    return 0;
  e = clib_error_return (0, "%s: %v", where, err->what);
  clib_error_free (err);
  return e;
}

/* the tables are created before the interfaces are bound to them */
static clib_error_t *
fib_router_config_pre (vlib_main_t *vm, void *data)
{
  fib_router_config_t *cfg = data;
  clib_config_variant_value_t *e;
  fib_router_vrf_config_t *v;
  clib_error_t *err;

  vec_foreach (v, cfg->vrfs)
    {
      fib_router_vrf_config_t *o;
      u8 *name;

      if (vec_is_cstr (v->name, "default"))
	return clib_error_return (0, "vrfs: default is the VRF of ip4 and ip6");
      for (o = cfg->vrfs; o < v; o++)
	if (o->table_id == v->table_id)
	  return clib_error_return (0, "vrfs: %v and %v have the table-id %u", o->name, v->name,
				    v->table_id);

      name = format (0, "%v%c", v->name, 0);
      ip_table_create (FIB_PROTOCOL_IP4, v->table_id, 0, 1, name);
      ip_table_create (FIB_PROTOCOL_IP6, v->table_id, 0, 1, name);
      vec_free (name);
    }
  fib_router_config = cfg;

  vec_foreach (e, cfg->extensions)
    {
      fib_router_config_ops_t *ops = e->variant->opaque;

      if (ops->pre && (err = ops->pre (vm, e->data)))
	return fib_router_apply_in (e->variant->name, err);
    }
  return 0;
}

/* routes need the interfaces and the tunnels of the other sections */
static clib_error_t *
fib_router_config_late (vlib_main_t *vm, void *data)
{
  fib_router_config_t *cfg = data;
  clib_config_variant_value_t *e;
  fib_router_vrf_config_t *v;
  clib_error_t *err;

  if ((err = fib_router_af_apply (vm, 0, &cfg->ip4)))
    return fib_router_apply_in ("ip4", err);
  if ((err = fib_router_af_apply (vm, 0, &cfg->ip6)))
    return fib_router_apply_in ("ip6", err);

  vec_foreach (v, cfg->vrfs)
    {
      u8 *where = format (0, "vrfs: %v: ip4%c", v->name, 0);

      err = fib_router_af_apply (vm, v->table_id, &v->ip4);
      if (!err)
	{
	  where[vec_len (where) - 2] = '6';
	  err = fib_router_af_apply (vm, v->table_id, &v->ip6);
	}
      if (err)
	{
	  err = fib_router_apply_in ((char *) where, err);
	  vec_free (where);
	  return err;
	}
      vec_free (where);
    }

  vec_foreach (e, cfg->extensions)
    {
      fib_router_config_ops_t *ops = e->variant->opaque;

      if (ops->late && (err = ops->late (vm, e->data)))
	return fib_router_apply_in (e->variant->name, err);
    }
  return 0;
}

__clib_export clib_config_variant_t *fib_router_config_extensions;
__clib_export clib_config_variant_t *fib_router_ip4_config_extensions;
__clib_export clib_config_variant_t *fib_router_ip6_config_extensions;

static clib_config_field_t fib_router_ip4_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_EXTENSIONS (
  "extensions", fib_router_af_config_t, extensions, fib_router_ip4_config_extensions));

static clib_config_field_t fib_router_ip6_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_EXTENSIONS (
  "extensions", fib_router_af_config_t, extensions, fib_router_ip6_config_extensions));

static clib_config_field_t fib_router_vrf_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("table-id", fib_router_vrf_config_t, table_id, clib_config_type_uint,
		     .required = 1, .min = 1, .max = CLIB_U32_MAX - 1,
		     .help = "id of the IPv4 and IPv6 tables, as shown by the CLI and the API"),
  CLIB_CONFIG_SECTION ("ip4", fib_router_vrf_config_t, ip4, fib_router_ip4_fields,
		       .help = "IPv4 table of the VRF"),
  CLIB_CONFIG_SECTION ("ip6", fib_router_vrf_config_t, ip6, fib_router_ip6_fields,
		       .help = "IPv6 table of the VRF"));

static clib_config_field_t fib_router_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_SECTION ("ip4", fib_router_config_t, ip4, fib_router_ip4_fields,
		       .help = "IPv4 table of the default VRF, 0"),
  CLIB_CONFIG_SECTION ("ip6", fib_router_config_t, ip6, fib_router_ip6_fields,
		       .help = "IPv6 table of the default VRF, 0"),
  CLIB_CONFIG_MAP ("vrfs", fib_router_config_t, vrfs, fib_router_vrf_config_t, name,
		   clib_config_type_string, fib_router_vrf_fields,
		   .help = "VRFs other than the default one, keyed by their names, each has an "
			   "IPv4 and an IPv6 table"),
  CLIB_CONFIG_EXTENSIONS ("extensions", fib_router_config_t, extensions,
			  fib_router_config_extensions));

typedef struct
{
  u8 *name;
} fib_vrf_interface_config_t;

static clib_config_field_t fib_vrf_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("name", fib_vrf_interface_config_t, name, clib_config_type_string, .whole = 1));

static clib_error_t *
fib_vrf_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  fib_vrf_interface_config_t *c = data;
  u32 table_id = fib_router_vrf_table_id (c->name);

  if (table_id == ~0)
    return clib_error_return (0, "%v is not in router.vrfs", c->name);

  for (fib_protocol_t fp = FIB_PROTOCOL_IP4; fp <= FIB_PROTOCOL_IP6; fp++)
    {
      int rv = ip_table_bind (fp, sw_if_index, table_id);

      if (rv)
	return clib_error_return (0, "failed to bind to %v: %U", c->name, format_vnet_api_errno,
				  rv);
    }
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (fib_vrf_interface_config_extension) = {
  .name = "vrf",
  .module = "l3",
  .help = "VRF of the interface, default or one of router.vrfs",
  .fields = fib_vrf_interface_config_fields,
  .data_size = sizeof (fib_vrf_interface_config_t),
  .opaque = fib_vrf_interface_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY | VNET_INTERFACE_CONFIG_BIND,
};

VLIB_YAML_CONFIG (fib_router_config_registration, "router", .module = "l3", .fields = fib_router_fields,
		  .data_size = sizeof (fib_router_config_t), .handler = fib_router_config_pre,
		  .late_handler = fib_router_config_late, .in_main_loop = 1,
		  .apply_before = (const char *[]){ "interfaces", 0 });
