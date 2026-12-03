/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

#include <lb/lb.h>
#include <lb/util.h>
#include <vnet/ip/cli_types.h>
#include <vnet/interface/cli_types.h>

/* The prefix of a VIP as the plugin stores it: an IPv4 prefix is an
 * IPv4-in-IPv6 embedded address, with 96 added to its length. */
static void
lb_cli_prefix (cli_ctx_t *ctx, const char *name, ip46_address_t *prefix, u8 *plen)
{
  cli_value_t *v = cli_get (ctx, name);

  ip46_address_reset (prefix);
  if (v->prefix.is_ip6)
    {
      clib_memcpy (&prefix->ip6, v->prefix.addr, 16);
      *plen = v->prefix.len;
    }
  else
    {
      clib_memcpy (&prefix->ip4, v->prefix.addr, 4);
      *plen = v->prefix.len + 96;
    }
}

static void
lb_cli_address (cli_value_t *v, ip46_address_t *addr)
{
  ip46_address_reset (addr);
  if (v->prefix.is_ip6)
    clib_memcpy (&addr->ip6, v->prefix.addr, 16);
  else
    clib_memcpy (&addr->ip4, v->prefix.addr, 4);
}

/* protocol and port of a per-port VIP. A port of 0 means an all-port VIP,
 * the protocol is then ~0, as the plugin expects. */
static void
lb_cli_protocol_port (cli_ctx_t *ctx, u8 *protocol, u16 *port)
{
  *port = cli_u64 (ctx, "port", 0);
  *protocol = *port ? cli_index (ctx, "protocol") : (u8) ~0;
}

#define LB_CLI_PROTOCOL_PORT_ARGS                                                                  \
  CLI_OPT_KEYWORD ("protocol", cli_type_enum, .requires = "port", .choices = lb_protocol_choices,  \
		   .help = "protocol of a per-port VIP"),                                          \
    CLI_OPT_KEYWORD ("port", cli_type_u32, .max = 0xffff, .requires = "protocol",                  \
		     .help = "port of a per-port VIP")

static const cli_choice_t lb_protocol_choices[] = {
  { "tcp", "TCP", IP_PROTOCOL_TCP },
  { "udp", "UDP", IP_PROTOCOL_UDP },
  {},
};

static const cli_choice_t lb_encap_choices[] = {
  { "gre4", "GRE over IPv4", LB_ENCAP_TYPE_GRE4 },
  { "gre6", "GRE over IPv6", LB_ENCAP_TYPE_GRE6 },
  { "l3dsr", "L3 direct server return, rewrites the DSCP", LB_ENCAP_TYPE_L3DSR },
  { "nat4", "IPv4 NAT", LB_ENCAP_TYPE_NAT4 },
  { "nat6", "IPv6 NAT", LB_ENCAP_TYPE_NAT6 },
  { "nat6-noport", "IPv6 NAT, keeps the destination port", LB_ENCAP_TYPE_NAT6_NOPORT },
  {},
};

static const cli_choice_t lb_srv_type_choices[] = {
  { "clusterip", "kubernetes ClusterIP service", LB_SRV_TYPE_CLUSTERIP },
  { "nodeport", "kubernetes NodePort service", LB_SRV_TYPE_NODEPORT },
  {},
};

static clib_error_t *
lb_vip_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  lb_vip_add_args_t args = {};
  u8 del = cli_flag (ctx, "del");
  u32 encap = cli_index (ctx, "encap");
  cli_value_t *dscp = cli_get (ctx, "dscp");
  u32 index;
  int ret;

  lb_cli_prefix (ctx, "prefix", &args.prefix, &args.plen);
  lb_cli_protocol_port (ctx, &args.protocol, &args.port);
  args.new_length = cli_u64 (ctx, "new_len", 1024);
  args.src_ip_sticky = cli_flag (ctx, "src_ip_sticky");

  if (encap != LB_ENCAP_TYPE_L3DSR && dscp)
    return clib_error_return (0, "lb_vip_add error: "
				 "should not configure dscp for none L3DSR.");

  if (ip46_prefix_is_ip4 (&args.prefix, args.plen))
    {
      if (encap == LB_ENCAP_TYPE_GRE4)
	args.type = LB_VIP_TYPE_IP4_GRE4;
      else if (encap == LB_ENCAP_TYPE_GRE6)
	args.type = LB_VIP_TYPE_IP4_GRE6;
      else if (encap == LB_ENCAP_TYPE_L3DSR)
	args.type = LB_VIP_TYPE_IP4_L3DSR;
      else if (encap == LB_ENCAP_TYPE_NAT4)
	args.type = LB_VIP_TYPE_IP4_NAT4;
      else if (encap == LB_ENCAP_TYPE_NAT6 || encap == LB_ENCAP_TYPE_NAT6_NOPORT)
	return clib_error_return (0, "currently does not support NAT46");
    }
  else
    {
      if (encap == LB_ENCAP_TYPE_GRE4)
	args.type = LB_VIP_TYPE_IP6_GRE4;
      else if (encap == LB_ENCAP_TYPE_GRE6)
	args.type = LB_VIP_TYPE_IP6_GRE6;
      else if (encap == LB_ENCAP_TYPE_NAT6)
	args.type = LB_VIP_TYPE_IP6_NAT6;
      else if (encap == LB_ENCAP_TYPE_NAT6_NOPORT)
	args.type = LB_VIP_TYPE_IP6_NAT6_NOPORT;
      else if (encap == LB_ENCAP_TYPE_NAT4)
	return clib_error_return (0, "currently does not support NAT64");
      else if (encap == LB_ENCAP_TYPE_L3DSR)
	return clib_error_return (0, "L3DSR is only supported for IPv4 VIPs");
    }

  lb_garbage_collection ();

  if (del)
    {
      if ((ret = lb_vip_find_index (&args.prefix, args.plen, args.protocol, args.port, &index)))
	return clib_error_return (0, "lb_vip_find_index error %d", ret);
      if ((ret = lb_vip_del (index)))
	return clib_error_return (0, "lb_vip_del error %d", ret);
      return 0;
    }

  if (encap == LB_ENCAP_TYPE_L3DSR)
    args.encap_args.dscp = dscp ? (u8) dscp->u64 : 0;
  else if (encap == LB_ENCAP_TYPE_NAT4 || encap == LB_ENCAP_TYPE_NAT6)
    {
      args.encap_args.srv_type = (u8) cli_index (ctx, "type");
      args.encap_args.target_port = (u16) cli_u64 (ctx, "target_port", 0);
    }

  if ((ret = lb_vip_add (args, &index)))
    return clib_error_return (0, "lb_vip_add error %d", ret);

  vlib_cli_output (vm, "lb_vip_add ok %d", index);
  return 0;
}

VLIB_CLI_COMMAND (lb_vip_command, static) = {
  .path = "lb vip",
  .short_help = "Add or delete a load balancer VIP",
  .args = CLI_ARGS (
    CLI_VALUE ("prefix", cli_type_ip_prefix, .help = "IPv4 or IPv6 prefix of the VIP"),
    LB_CLI_PROTOCOL_PORT_ARGS,
    CLI_OPT_KEYWORD ("encap", cli_type_enum, .choices = lb_encap_choices, .def = "gre4",
		     .help = "encapsulation towards the application servers, default gre4"),
    CLI_OPT_KEYWORD ("dscp", cli_type_u32, .max = 63, .help = "DSCP value of l3dsr"),
    CLI_OPT_KEYWORD ("type", cli_type_enum, .choices = lb_srv_type_choices, .def = "clusterip",
		     .help = "service type of nat4 and nat6, default clusterip"),
    CLI_OPT_KEYWORD ("target_port", cli_type_u32, .max = 0xffff,
		     .help = "port of the application servers of nat4 and nat6"),
    CLI_OPT_KEYWORD ("new_len", cli_type_u32,
		     .help = "size of the new flow table, power of 2, default 1024"),
    CLI_FLAG ("src_ip_sticky", .help = "only use the source address for the flow hash"),
    CLI_FLAG ("del", .help = "delete the VIP")),
  .handler = lb_vip_command_fn,
};

static clib_error_t *
lb_as_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip46_address_t vip_prefix, *as_array = 0;
  u8 vip_plen, protocol;
  u16 port;
  u32 vip_index;
  u8 del = cli_flag (ctx, "del");
  u8 flush = cli_flag (ctx, "flush");
  cli_value_t *weight = cli_get (ctx, "weight");
  clib_error_t *error = 0;
  cli_value_t *v;
  int ret;

  lb_cli_prefix (ctx, "vip", &vip_prefix, &vip_plen);
  lb_cli_protocol_port (ctx, &protocol, &port);

  if ((ret = lb_vip_find_index (&vip_prefix, vip_plen, protocol, port, &vip_index)))
    return clib_error_return (0, "lb_vip_find_index error %d", ret);

  cli_foreach (v, ctx, "address")
  {
    ip46_address_t *a;

    vec_add2 (as_array, a, 1);
    lb_cli_address (v, a);
  }

  if (!vec_len (as_array))
    return clib_error_return (0, "No AS address provided");

  clib_warning ("vip index is %d", vip_index);

  if (del)
    {
      if ((ret = lb_vip_del_ass (vip_index, as_array, vec_len (as_array), flush)))
	error = clib_error_return (0, "lb_vip_del_ass error %d", ret);
    }
  else if (weight)
    {
      u8 w = (u8) weight->u64;

      /* Try to add as a new AS; if it already exists, update its weight. */
      ret = lb_vip_add_ass (vip_index, as_array, vec_len (as_array), w, flush);
      if (ret == VNET_API_ERROR_VALUE_EXIST)
	{
	  u32 i;

	  vec_foreach_index (i, as_array)
	    if ((ret = lb_vip_set_as_weight (vip_index, &as_array[i], w, flush)))
	      {
		error = clib_error_return (0, "lb_vip_set_as_weight error %d", ret);
		break;
	      }
	}
      else if (ret)
	error = clib_error_return (0, "lb_vip_add_ass error %d", ret);
    }
  else if ((ret = lb_vip_add_ass (vip_index, as_array, vec_len (as_array), 100, flush)))
    error = clib_error_return (0, "lb_vip_add_ass error %d", ret);

  vec_free (as_array);
  return error;
}

VLIB_CLI_COMMAND (lb_as_command, static) = {
  .path = "lb as",
  .short_help = "Add or delete application servers of a VIP",
  .args = CLI_ARGS (
    CLI_VALUE ("vip", cli_type_ip_prefix, .help = "prefix of the VIP"), LB_CLI_PROTOCOL_PORT_ARGS,
    CLI_VALUE ("address", cli_type_ip_address, .flags = CLI_F_OPTIONAL | CLI_F_REPEAT,
	       .help = "address of an application server"),
    CLI_OPT_KEYWORD ("weight", cli_type_u32, .max = 100, .excludes = "del",
		     .help = "weight of the application servers, 0 - 100, default 100"),
    CLI_FLAG ("del", .help = "delete the application servers"),
    CLI_FLAG ("flush", .help = "flush the flows of the application servers")),
  .handler = lb_as_command_fn,
};

static clib_error_t *
lb_conf_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  lb_main_t *lbm = &lb_main;
  ip4_address_t ip4 = lbm->ip4_src_address;
  ip6_address_t ip6 = lbm->ip6_src_address;
  u32 per_cpu_sticky_buckets = cli_u64 (ctx, "buckets", lbm->per_cpu_sticky_buckets);
  u32 flow_timeout = cli_u64 (ctx, "timeout", lbm->flow_timeout);
  cli_value_t *v;
  int ret;

  if (!vec_len (ctx->values))
    return 0;

  if ((v = cli_get (ctx, "ip4-src-address")))
    {
      if (v->prefix.is_ip6)
	return clib_error_return (0, "ip4-src-address needs an IPv4 address");
      clib_memcpy (&ip4, v->prefix.addr, sizeof (ip4));
    }
  if ((v = cli_get (ctx, "ip6-src-address")))
    {
      if (!v->prefix.is_ip6)
	return clib_error_return (0, "ip6-src-address needs an IPv6 address");
      clib_memcpy (&ip6, v->prefix.addr, sizeof (ip6));
    }
  if ((v = cli_get (ctx, "buckets-log2")))
    per_cpu_sticky_buckets = 1 << v->u64;

  lb_garbage_collection ();

  if ((ret = lb_conf (&ip4, &ip6, per_cpu_sticky_buckets, flow_timeout)))
    return clib_error_return (0, "lb_conf error %d", ret);

  return 0;
}

VLIB_CLI_COMMAND (lb_conf_command, static) = {
  .path = "lb conf",
  .short_help = "Set the global load balancer parameters",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("ip4-src-address", cli_type_ip_address,
				     .help = "IPv4 source address of the encapsulated packets"),
		    CLI_OPT_KEYWORD ("ip6-src-address", cli_type_ip_address,
				     .help = "IPv6 source address of the encapsulated packets"),
		    CLI_OPT_KEYWORD ("buckets", cli_type_u32, .excludes = "buckets-log2",
				     .help = "number of sticky buckets per thread"),
		    CLI_OPT_KEYWORD ("buckets-log2", cli_type_u32, .max = 31,
				     .help = "log2 of the number of sticky buckets per thread"),
		    CLI_OPT_KEYWORD ("timeout", cli_type_u32, .help = "flow timeout in seconds")),
  .handler = lb_conf_command_fn,
};

static clib_error_t *
lb_show_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_cli_output (vm, "%U", format_lb_main);
  return NULL;
}

VLIB_CLI_COMMAND (lb_show_command, static) = {
  .path = "show lb",
  .short_help = "Show the global load balancer parameters",
  .handler = lb_show_command_fn,
};

static const cli_column_t lb_vip_columns[] = {
  { "index", "Idx" }, { "type", "Type" }, { "prefix", "Prefix" }, { "protocol", "Protocol" },
  { "port", "Port" }, { "n_as", "#AS" },  { "used", "Used" },	  {},
};

static clib_error_t *
lb_show_vips_json (cli_ctx_t *ctx)
{
  lb_main_t *lbm = &lb_main;
  clib_json_text_t j;
  lb_vip_t *vip;
  u32 *as_index;

  clib_json_init (&j);
  clib_json_add_array (&j, 0);
  pool_foreach (vip, lbm->vips)
    {
      /* Hide placeholder VIP */
      if (vip == lbm->vips)
	continue;

      clib_json_add_object (&j, 0);
      clib_json_add_number (&j, "index", vip - lbm->vips);
      clib_json_add_string (&j, "type", "%U", format_lb_vip_type, vip->type);
      clib_json_add_string (&j, "prefix", "%U", format_ip46_prefix, &vip->prefix, (u32) vip->plen,
			    IP46_TYPE_ANY);
      /* per-port VIP, an all-port VIP has neither */
      if (vip->port)
	{
	  clib_json_add_number (&j, "protocol", vip->protocol);
	  clib_json_add_number (&j, "port", vip->port);
	}
      clib_json_add_number (&j, "new_flow_table_size", vip->new_flow_table_mask + 1);
      clib_json_add_number (&j, "n_as", pool_elts (vip->as_indexes));
      if (vip->flags & LB_VIP_FLAGS_USED)
	clib_json_add_true (&j, "used");
      else
	clib_json_add_false (&j, "used");
      if (lb_vip_is_src_ip_sticky (vip))
	clib_json_add_true (&j, "src_ip_sticky");
      else
	clib_json_add_false (&j, "src_ip_sticky");
      if (vip->type == LB_VIP_TYPE_IP4_L3DSR)
	clib_json_add_number (&j, "dscp", vip->encap_args.dscp);
      else if (vip->type == LB_VIP_TYPE_IP4_NAT4 || vip->type == LB_VIP_TYPE_IP6_NAT6)
	{
	  clib_json_add_string (&j, "srv_type", "%s",
				(vip->encap_args.srv_type == LB_SRV_TYPE_CLUSTERIP) ? "clusterip" :
										      "nodeport");
	  clib_json_add_number (&j, "target_port", ntohs (vip->encap_args.target_port));
	}

      clib_json_add_array (&j, "as");
      pool_foreach (as_index, vip->as_indexes)
	{
	  lb_as_t *as = &lbm->ass[*as_index];

	  clib_json_add_object (&j, 0);
	  clib_json_add_string (&j, "address", "%U", format_ip46_address, &as->address,
				IP46_TYPE_ANY);
	  clib_json_add_number (&j, "weight", as->weight);
	  if (as->flags & LB_AS_FLAGS_USED)
	    clib_json_add_true (&j, "used");
	  else
	    clib_json_add_false (&j, "used");
	  clib_json_parent (&j);
	}
      clib_json_parent (&j);
      clib_json_parent (&j);
    }
  clib_json_parent (&j);

  return cli_emit_table (ctx, &j, lb_vip_columns);
}

static clib_error_t *
lb_show_vips_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  lb_main_t *lbm = &lb_main;
  lb_vip_t *vip;
  u8 verbose = cli_flag (ctx, "verbose");

  if (cli_is_structured (ctx))
    return lb_show_vips_json (ctx);

  /* Hide placeholder VIP */
  pool_foreach (vip, lbm->vips)
    {
      if (vip != lbm->vips)
	vlib_cli_output (vm, "%U\n", verbose ? format_lb_vip_detailed : format_lb_vip, vip);
    }
  return NULL;
}

VLIB_CLI_COMMAND (lb_show_vips_command, static) = {
  .path = "show lb vips",
  .short_help = "Show the load balancer VIPs",
  .args = CLI_ARGS (CLI_FLAG ("verbose", .help = "show the application servers and buckets")),
  .handler = lb_show_vips_command_fn,
};

static clib_error_t *
lb_set_interface_nat_command_fn (cli_ctx_t *ctx, u8 is_nat6)
{
  vnet_main_t *vnm = vnet_get_main ();
  int is_del = cli_flag (ctx, "del");
  cli_value_t *v;

  cli_foreach (v, ctx, "in")
  {
    int rv = is_nat6 ? lb_nat6_interface_add_del (v->index, is_del) :
		       lb_nat4_interface_add_del (v->index, is_del);

    if (rv)
      return clib_error_return (0, "%s %U failed", is_del ? "del" : "add",
				format_vnet_sw_if_index_name, vnm, v->index);
  }

  return 0;
}

static clib_error_t *
lb_set_interface_nat4_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return lb_set_interface_nat_command_fn (ctx, 0);
}

static clib_error_t *
lb_set_interface_nat6_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return lb_set_interface_nat_command_fn (ctx, 1);
}

static const cli_arg_t lb_set_interface_nat_args[] = {
  CLI_KEYWORD ("in", cli_type_sw_interface, .flags = CLI_F_REPEAT, .help = "inside interface"),
  CLI_FLAG ("del", .help = "disable NAT on the interfaces"),
  {},
};

VLIB_CLI_COMMAND (lb_set_interface_nat4_command, static) = {
  .path = "lb set interface nat4",
  .short_help = "Enable or disable the NAT4 of the load balancer on interfaces",
  .args = lb_set_interface_nat_args,
  .handler = lb_set_interface_nat4_command_fn,
};

VLIB_CLI_COMMAND (lb_set_interface_nat6_command, static) = {
  .path = "lb set interface nat6",
  .short_help = "Enable or disable the NAT6 of the load balancer on interfaces",
  .args = lb_set_interface_nat_args,
  .handler = lb_set_interface_nat6_command_fn,
};

static clib_error_t *
lb_flowtable_flush_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  lb_flush_vip_as (~0, 0);

  return NULL;
}

static clib_error_t *
lb_flush_vip_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip46_address_t vip_prefix;
  u8 vip_plen, protocol;
  u16 port;
  u32 vip_index;
  int ret;

  lb_cli_prefix (ctx, "vip", &vip_prefix, &vip_plen);
  lb_cli_protocol_port (ctx, &protocol, &port);

  if ((ret = lb_vip_find_index (&vip_prefix, vip_plen, protocol, port, &vip_index)))
    return clib_error_return (0, "lb_vip_find_index error %d", ret);

  if ((ret = lb_flush_vip_as (vip_index, ~0)))
    return clib_error_return (0, "lb_flush_vip error %d", ret);

  vlib_cli_output (vm, "lb_flush_vip ok %d", vip_index);
  return 0;
}

/*
 * flush lb flowtable as per vip
 */
VLIB_CLI_COMMAND (lb_flush_vip_command, static) = {
  .path = "lb flush vip",
  .short_help = "Flush the flows of a VIP",
  .args = CLI_ARGS (CLI_VALUE ("vip", cli_type_ip_prefix, .help = "prefix of the VIP"),
		    LB_CLI_PROTOCOL_PORT_ARGS),
  .handler = lb_flush_vip_command_fn,
};

/*
 * flush all lb flowtables
 * This is indented for debug and unit-tests purposes only
 */
VLIB_CLI_COMMAND (lb_flowtable_flush_command, static) = {
  .path = "test lb flowtable flush",
  .short_help = "Flush all load balancer flow tables",
  .handler = lb_flowtable_flush_command_fn,
};
