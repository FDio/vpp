/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the multicast key of ip4 and ip6 of the router section of a YAML config */

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/config_types.h>
#include <vnet/fib/fib_config.h>
#include <vnet/mfib/mfib_table.h>

typedef struct
{
  ip_prefix_t group;
  ip_address_t source;
  u32 rpf_id;
  u8 local;
  u8 **accept_from, **forward_to;
} mfib_route_config_t;

typedef struct
{
  mfib_route_config_t *routes;
} mfib_multicast_config_t;

static clib_config_field_t mfib_route_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("group", mfib_route_config_t, group, vnet_config_type_ip_prefix,
		     .required = 1,
		     .help = "group address, or a prefix of groups, e.g. 232.1.1.1/32 or 224.0.0.0/4"),
  CLIB_CONFIG_VALUE ("source", mfib_route_config_t, source, vnet_config_type_ip_address,
		     .help = "source address of an (S,G) route, a (*,G) route if absent, the group "
			     "has to be an address then"),
  CLIB_CONFIG_VALUE ("rpf-id", mfib_route_config_t, rpf_id, clib_config_type_uint,
		     .absent_is_ones = 1, .max = CLIB_U32_MAX - 1,
		     .help = "RPF id, packets of a tunnel with the id are accepted"),
  CLIB_CONFIG_VALUE ("local", mfib_route_config_t, local, clib_config_type_bool,
		     .help = "deliver the packets to VPP also"),
  CLIB_CONFIG_LIST ("accept-from", mfib_route_config_t, accept_from, u8 *, clib_config_type_string,
		    .help = "interfaces which the packets are accepted from, the RPF check"),
  CLIB_CONFIG_LIST ("forward-to", mfib_route_config_t, forward_to, u8 *, clib_config_type_string,
		    .help = "interfaces which the packets are replicated to"));

static clib_config_field_t mfib_multicast_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST_OF_SECTIONS (
  "routes", mfib_multicast_config_t, routes, mfib_route_config_t, mfib_route_config_fields,
  .whole = 1, .help = "multicast routes, a route for each source and group"));

static clib_error_t *
mfib_route_config_add_itfs (fib_route_path_t **rpaths, dpo_proto_t proto, u8 **names,
			    mfib_itf_flags_t flag)
{
  vnet_main_t *vnm = vnet_get_main ();
  u8 **name;

  vec_foreach (name, names)
    {
      fib_route_path_t *rp;
      u32 sw_if_index;

      if (!clib_config_unformat (*name, vec_len (*name), "%U", unformat_vnet_sw_interface, vnm,
				 &sw_if_index))
	return clib_error_return (0, "interface %v does not exist", *name);

      vec_foreach (rp, *rpaths)
	if (rp->frp_sw_if_index == sw_if_index)
	  break;
      if (rp == vec_end (*rpaths))
	{
	  vec_add2 (*rpaths, rp, 1);
	  *rp = (fib_route_path_t){
	    .frp_proto = proto,
	    .frp_sw_if_index = sw_if_index,
	    .frp_fib_index = ~0,
	    .frp_weight = 1,
	    .frp_rpf_id = INDEX_INVALID,
	  };
	}
      rp->frp_mitf_flags |= flag;
    }
  return 0;
}

static clib_error_t *
mfib_route_config_add (u32 vrf, mfib_route_config_t *c)
{
  fib_protocol_t proto = ip_prefix_version (&c->group) == AF_IP4 ? FIB_PROTOCOL_IP4 :
								     FIB_PROTOCOL_IP6;
  u32 host_len = proto == FIB_PROTOCOL_IP4 ? 32 : 128;
  dpo_proto_t dpo_proto = fib_proto_to_dpo (proto);
  fib_route_path_t *rpaths = 0;
  clib_error_t *err = 0;
  mfib_prefix_t pfx = {
    .fp_proto = proto,
    .fp_len = c->group.len,
  };
  u32 fib_index = mfib_table_find (proto, vrf);

  if (fib_index == ~0)
    return clib_error_return (0, "there is no multicast table of the VRF");

  ip_address_to_46 (&c->group.addr, &pfx.fp_grp_addr);
  if (!ip_address_is_zero (&c->source))
    {
      if (c->group.len != host_len)
	return clib_error_return (0, "the group of a route with a source is an address");
      if (ip_addr_version (&c->source) != ip_prefix_version (&c->group))
	return clib_error_return (0, "source and group are not of the same protocol");
      ip_address_to_46 (&c->source, &pfx.fp_src_addr);
      pfx.fp_len = proto == FIB_PROTOCOL_IP4 ? 64 : 256;
    }

  if ((err = mfib_route_config_add_itfs (&rpaths, dpo_proto, c->accept_from,
					 MFIB_ITF_FLAG_ACCEPT)) ||
      (err = mfib_route_config_add_itfs (&rpaths, dpo_proto, c->forward_to,
					 MFIB_ITF_FLAG_FORWARD)))
    goto done;

  if (c->local)
    {
      fib_route_path_t *rp;

      vec_add2 (rpaths, rp, 1);
      *rp = (fib_route_path_t){
	.frp_proto = dpo_proto,
	.frp_sw_if_index = ~0,
	.frp_fib_index = ~0,
	.frp_weight = 1,
	.frp_flags = FIB_ROUTE_PATH_LOCAL,
	.frp_mitf_flags = MFIB_ITF_FLAG_FORWARD,
	.frp_rpf_id = INDEX_INVALID,
      };
    }

  if (vec_len (rpaths))
    mfib_table_entry_paths_update (fib_index, &pfx, MFIB_SOURCE_CLI, MFIB_ENTRY_FLAG_NONE,
				   rpaths);
  /* the paths come first, they do not keep the RPF id of an entry which has none */
  if (c->rpf_id != ~0 || vec_len (rpaths) == 0)
    mfib_table_entry_update (fib_index, &pfx, MFIB_SOURCE_CLI,
			     c->rpf_id == ~0 ? MFIB_RPF_ID_NONE : c->rpf_id,
			     MFIB_ENTRY_FLAG_NONE);
done:
  vec_free (rpaths);
  return err;
}

static clib_error_t *
mfib_multicast_config_apply (ip_address_family_t af, u32 vrf, void *data)
{
  mfib_multicast_config_t *c = data;
  mfib_route_config_t *r;
  clib_error_t *err;

  vec_foreach (r, c->routes)
    {
      if (ip_prefix_version (&r->group) != af)
	err = clib_error_return (0, "not an %s group", af == AF_IP4 ? "IPv4" : "IPv6");
      else
	err = mfib_route_config_add (vrf, r);
      if (err)
	{
	  clib_error_t *e = clib_error_return (0, "%U: %v", format_ip_prefix, &r->group, err->what);

	  clib_error_free (err);
	  return e;
	}
    }
  return 0;
}

static clib_error_t *
mfib_multicast4_config_apply (vlib_main_t *vm, u32 vrf, void *data)
{
  return mfib_multicast_config_apply (AF_IP4, vrf, data);
}

static clib_error_t *
mfib_multicast6_config_apply (vlib_main_t *vm, u32 vrf, void *data)
{
  return mfib_multicast_config_apply (AF_IP6, vrf, data);
}

static fib_router_af_config_ops_t mfib_multicast4_ops = {
  .apply = mfib_multicast4_config_apply,
  .is_protocol = 1,
};

static fib_router_af_config_ops_t mfib_multicast6_ops = {
  .apply = mfib_multicast6_config_apply,
  .is_protocol = 1,
};

FIB_ROUTER_IP4_CONFIG_EXTENSION (mfib_multicast4_config_extension) = {
  .name = "multicast",
  .module = "l3",
  .help = "multicast routes",
  .fields = mfib_multicast_fields,
  .data_size = sizeof (mfib_multicast_config_t),
  .opaque = &mfib_multicast4_ops,
};

FIB_ROUTER_IP6_CONFIG_EXTENSION (mfib_multicast6_config_extension) = {
  .name = "multicast",
  .module = "l3",
  .help = "multicast routes",
  .fields = mfib_multicast_fields,
  .data_size = sizeof (mfib_multicast_config_t),
  .opaque = &mfib_multicast6_ops,
};
