/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the ospf key of the ip4 section of a VRF of the router section of a YAML
 * config, applied after the interfaces got their addresses and VRFs */

#include <vnet/fib/fib_config.h>
#include <ospf/ospf.h>

static u8 *
ospf_config_parse_ip4_address (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  ASSERT (size == sizeof (ip4_address_t));
  if (!clib_config_unformat (text, vec_len (text), "%U", unformat_ip4_address, dst))
    return format (0, "'%v' is not an IPv4 address", text);
  return 0;
}

static u8 *
ospf_config_format_ip4_address (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%U", format_ip4_address, src);
}

static const clib_config_type_t ospf_config_type_ip4_address = {
  .name = "ospf-ipv4-address",
  .help = "IPv4 address, a.b.c.d",
  .parse = ospf_config_parse_ip4_address,
  .format = ospf_config_format_ip4_address,
};

static u8 *
ospf_config_parse_area_id (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  ip4_address_t addr;
  u32 *id = dst;

  ASSERT (size == sizeof (u32));

  if (clib_config_unformat (text, vec_len (text), "%U", unformat_ip4_address, &addr))
    *id = clib_net_to_host_u32 (addr.as_u32);
  else if (!clib_config_unformat (text, vec_len (text), "%u", id))
    return format (0, "'%v' is not an area id, expected a number or a.b.c.d", text);

  return 0;
}

static u8 *
ospf_config_format_area_id (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%U", format_ospf_area_id, *(u32 *) src);
}

static const clib_config_type_t ospf_config_type_area_id = {
  .name = "ospf-area-id",
  .help = "OSPF area id, a number or a.b.c.d",
  .json_types = CLIB_CONFIG_JSON_STRING | CLIB_CONFIG_JSON_INTEGER,
  .parse = ospf_config_parse_area_id,
  .format = ospf_config_format_area_id,
};

typedef struct
{
  u32 id, alg;
  u8 *key;
} ospf_config_key_t;

typedef struct
{
  u8 *password;
  ospf_config_key_t *keys;
} ospf_config_auth_t;

typedef struct
{
  u8 *name;
  ospf_config_auth_t auth;
  u32 area_id, network, cost, priority, hello_interval, dead_interval, rxmt_interval,
    transmit_delay, poll_interval;
  u8 passive;
} ospf_config_if_t;

typedef struct
{
  ip_prefix_t prefix;
  u32 cost;
  u8 not_advertise;
} ospf_config_range_t;

typedef struct
{
  ip4_address_t peer;
  ospf_config_auth_t auth;
  u32 hello_interval, dead_interval, rxmt_interval, transmit_delay;
} ospf_config_vlink_t;

typedef struct
{
  u32 area_id, default_cost, translate;
  u8 stub, nssa, no_summary, default_originate;
  ospf_config_range_t *ranges;
  ospf_config_vlink_t *vlinks;
} ospf_config_area_t;

typedef struct
{
  ip_prefix_t prefix;
  u32 metric, type, tag;
} ospf_config_external_t;

typedef struct
{
  u32 source, metric, type, tag;
} ospf_config_redistribute_t;

typedef struct
{
  ip4_address_t addr;
  u32 priority;
} ospf_config_nbr_t;

typedef struct
{
  u8 helper, strict_lsa_checking, planned_only;
} ospf_config_gr_t;

typedef struct
{
  ip4_address_t router_id;
  ospf_config_gr_t graceful_restart;
  ospf_config_if_t *interfaces;
  ospf_config_nbr_t *neighbors;
  ospf_config_area_t *areas;
  ospf_config_external_t *externals;
  ospf_config_redistribute_t *redistribute;
} ospf_config_t;

static clib_config_choice_t ospf_config_networks[] = {
  { "broadcast", OSPF_IF_TYPE_BROADCAST },
  { "point-to-point", OSPF_IF_TYPE_P2P },
  { "non-broadcast", OSPF_IF_TYPE_NBMA },
  { "point-to-multipoint", OSPF_IF_TYPE_P2MP },
  {},
};

static clib_config_choice_t ospf_config_redistribute_sources[] = {
#define _(f, s) { s, OSPF_REDISTRIBUTE_##f },
  foreach_ospf_redistribute
#undef _
  {},
};

static clib_config_choice_t ospf_config_nssa_translate[] = {
#define _(f, s) { s, OSPF_NSSA_TRANSLATE_##f },
  foreach_ospf_nssa_translate
#undef _
  {},
};

static clib_config_choice_t ospf_config_auth_algs[] = {
#define _(f, n, t) { n, OSPF_AUTH_ALG_##f },
  foreach_ospf_auth_alg
#undef _
  {},
};

static clib_config_field_t ospf_config_key_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("algorithm", ospf_config_key_t, alg, clib_config_type_enum,
		     .choices = ospf_config_auth_algs, .def = "hmac-sha-256"),
  CLIB_CONFIG_VALUE ("key", ospf_config_key_t, key, clib_config_type_string, .required = 1));

static clib_config_field_t ospf_config_auth_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("password", ospf_config_auth_t, password, clib_config_type_string,
		     .help = "simple password of up to 8 characters, sent in clear text"),
  CLIB_CONFIG_MAP ("keys", ospf_config_auth_t, keys, ospf_config_key_t, id, clib_config_type_uint,
		   ospf_config_key_fields, .max = 255,
		   .help = "HMAC-SHA keys of RFC 5709 keyed by their ids, the last one signs the "
			   "packets, all are accepted"));

/* the timers and the authentication of interfaces and virtual links */
#define OSPF_CONFIG_TIMER_FIELDS(S)                                                                \
  CLIB_CONFIG_VALUE ("hello-interval", S, hello_interval, clib_config_type_uint, .min = 1,         \
		     .max = 65535, .def = CLIB_STRINGIFY (OSPF_DEFAULT_HELLO_INTERVAL),            \
		     .help = "seconds"),                                                           \
    CLIB_CONFIG_VALUE ("dead-interval", S, dead_interval, clib_config_type_uint,                   \
		       .absent_is_ones = 1, .min = 2, .max = 65535,                                \
		       .help = "seconds, 4 times the hello-interval if not given"),                \
    CLIB_CONFIG_VALUE ("retransmit-interval", S, rxmt_interval, clib_config_type_uint, .min = 1,   \
		       .max = 65535, .def = CLIB_STRINGIFY (OSPF_DEFAULT_RXMT_INTERVAL),           \
		       .help = "seconds"),                                                         \
    CLIB_CONFIG_VALUE ("transmit-delay", S, transmit_delay, clib_config_type_uint, .min = 1,       \
		       .max = 65535, .def = CLIB_STRINGIFY (OSPF_DEFAULT_TRANSMIT_DELAY),          \
		       .help = "seconds"),                                                         \
    CLIB_CONFIG_SECTION ("authentication", S, auth, ospf_config_auth_fields)

/* the networks outside of OSPF */
#define OSPF_CONFIG_EXTERNAL_FIELDS(S)                                                             \
  CLIB_CONFIG_VALUE ("metric", S, metric, clib_config_type_uint, .max = OSPF_LS_INFINITY - 1,      \
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_EXTERNAL_METRIC)),                        \
    CLIB_CONFIG_VALUE ("type", S, type, clib_config_type_uint, .min = 1, .max = 2, .def = "2",     \
		       .help =                                                                     \
			 "1: the metric adds to the cost of the path to us, 2: it does not"),      \
    CLIB_CONFIG_VALUE ("tag", S, tag, clib_config_type_uint,                                       \
		       .help = "for other AS boundary routers")

static clib_config_field_t ospf_config_if_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("area", ospf_config_if_t, area_id, ospf_config_type_area_id, .required = 1),
  CLIB_CONFIG_VALUE ("network", ospf_config_if_t, network, clib_config_type_enum,
		     .absent_is_ones = 1, .choices = ospf_config_networks,
		     .help = "network type, the default follows the interface"),
  CLIB_CONFIG_VALUE ("cost", ospf_config_if_t, cost, clib_config_type_uint, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_COST)),
  CLIB_CONFIG_VALUE ("priority", ospf_config_if_t, priority, clib_config_type_uint, .max = 255,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_PRIORITY),
		     .help = "priority in the DR election, 0 never becomes DR"),
  OSPF_CONFIG_TIMER_FIELDS (ospf_config_if_t),
  CLIB_CONFIG_VALUE ("poll-interval", ospf_config_if_t, poll_interval, clib_config_type_uint,
		     .min = 1, .max = 65535, .def = CLIB_STRINGIFY (OSPF_DEFAULT_POLL_INTERVAL),
		     .help = "seconds, hellos to the neighbors of an NBMA network which are down"),
  CLIB_CONFIG_VALUE ("passive", ospf_config_if_t, passive, clib_config_type_bool,
		     .help = "advertise the network, but send and accept no packets"));

static clib_config_field_t ospf_config_nbr_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE (
  "priority", ospf_config_nbr_t, priority, clib_config_type_uint, .max = 255,
  .def = CLIB_STRINGIFY (OSPF_DEFAULT_PRIORITY),
  .help = "0 if it can not become DR, it is polled then only by the DR and BDR"));

static clib_config_field_t ospf_config_range_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("not-advertise", ospf_config_range_t, not_advertise, clib_config_type_bool,
		     .help = "the networks of the range go nowhere"),
  CLIB_CONFIG_VALUE ("cost", ospf_config_range_t, cost, clib_config_type_uint,
		     .max = OSPF_LS_INFINITY - 1,
		     .help = "cost of the range, the largest one of its networks if not given"));

static clib_config_field_t ospf_config_vlink_fields[] =
  CLIB_CONFIG_FIELDS (OSPF_CONFIG_TIMER_FIELDS (ospf_config_vlink_t));

static clib_config_field_t ospf_config_area_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("stub", ospf_config_area_t, stub, clib_config_type_bool,
		     .help = "no AS-external-LSAs in the area, area border routers advertise a "
			     "default route into it"),
  CLIB_CONFIG_VALUE ("nssa", ospf_config_area_t, nssa, clib_config_type_bool,
		     .help =
		       "not-so-stubby area of RFC 3101, a stub area which has AS boundary "
		       "routers, their routes go to the rest of the AS through an area border "
		       "router"),
  CLIB_CONFIG_VALUE ("no-summary", ospf_config_area_t, no_summary, clib_config_type_bool,
		     .help = "of a stub area or an NSSA, only the default route from the area "
			     "border routers"),
  CLIB_CONFIG_VALUE ("default-cost", ospf_config_area_t, default_cost, clib_config_type_uint,
		     .min = 1, .max = OSPF_LS_INFINITY - 1,
		     .def = CLIB_STRINGIFY (OSPF_DEFAULT_STUB_COST),
		     .help = "of a stub area or an NSSA, cost of the default route an area border "
			     "router advertises"),
  CLIB_CONFIG_VALUE (
    "default-originate", ospf_config_area_t, default_originate, clib_config_type_bool,
    .help = "of an NSSA, an area border router advertises a default route into it"),
  CLIB_CONFIG_VALUE ("translate", ospf_config_area_t, translate, clib_config_type_enum,
		     .choices = ospf_config_nssa_translate, .def = "candidate",
		     .help = "of an NSSA, how an area border router describes its routes to the "
			     "rest of the AS, candidate: if it is elected"),
  CLIB_CONFIG_MAP ("ranges", ospf_config_area_t, ranges, ospf_config_range_t, prefix,
		   vnet_config_type_ip_prefix, ospf_config_range_fields,
		   .help = "address ranges keyed by their prefixes, the networks of the area in "
			   "one go to the other areas as one"),
  CLIB_CONFIG_MAP ("virtual-links", ospf_config_area_t, vlinks, ospf_config_vlink_t, peer,
		   ospf_config_type_ip4_address, ospf_config_vlink_fields,
		   .help = "virtual links through the area, keyed by the router-id of the area "
			   "border router at the other end"));

static clib_config_field_t ospf_config_external_fields[] =
  CLIB_CONFIG_FIELDS (OSPF_CONFIG_EXTERNAL_FIELDS (ospf_config_external_t));

static clib_config_field_t ospf_config_redistribute_fields[] =
  CLIB_CONFIG_FIELDS (OSPF_CONFIG_EXTERNAL_FIELDS (ospf_config_redistribute_t));

static clib_config_field_t ospf_config_gr_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("helper", ospf_config_gr_t, helper, clib_config_type_bool, .def = "true",
		     .help = "restarting neighbors stay fully adjacent until they are back"),
  CLIB_CONFIG_VALUE ("strict-lsa-checking", ospf_config_gr_t, strict_lsa_checking,
		     clib_config_type_bool, .def = "true",
		     .help = "the help ends when the topology changes"),
  CLIB_CONFIG_VALUE ("planned-only", ospf_config_gr_t, planned_only, clib_config_type_bool,
		     .help = "only neighbors which give the reason of their restart"));

static clib_config_field_t ospf_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("router-id", ospf_config_t, router_id, ospf_config_type_ip4_address,
		     .required = 1),
  CLIB_CONFIG_SECTION ("graceful-restart", ospf_config_t, graceful_restart, ospf_config_gr_fields,
		       .help = "graceful restart of RFC 3623, the help of restarting neighbors"),
  CLIB_CONFIG_MAP ("interfaces", ospf_config_t, interfaces, ospf_config_if_t, name,
		   clib_config_type_string, ospf_config_if_fields,
		   .help = "interfaces OSPF runs on, keyed by their names"),
  CLIB_CONFIG_MAP ("neighbors", ospf_config_t, neighbors, ospf_config_nbr_t, addr,
		   ospf_config_type_ip4_address, ospf_config_nbr_fields,
		   .help = "neighbors of NBMA networks, keyed by their addresses, the interface is "
			   "the one on the network of the address"),
  CLIB_CONFIG_MAP ("areas", ospf_config_t, areas, ospf_config_area_t, area_id,
		   ospf_config_type_area_id, ospf_config_area_fields,
		   .help = "settings of areas, keyed by their ids"),
  CLIB_CONFIG_MAP ("externals", ospf_config_t, externals, ospf_config_external_t, prefix,
		   vnet_config_type_ip_prefix, ospf_config_external_fields,
		   .help = "networks outside of OSPF described in AS-external-LSAs, keyed by "
			   "their prefixes"),
  CLIB_CONFIG_MAP ("redistribute", ospf_config_t, redistribute, ospf_config_redistribute_t, source,
		   clib_config_type_enum, ospf_config_redistribute_fields,
		   .choices = ospf_config_redistribute_sources,
		   .help = "sources of routes in the FIB described in AS-external-LSAs, connected: "
			   "networks of the interfaces OSPF does not run on, static: routes from "
			   "the API and the CLI"));

static clib_error_t *
ospf_config_auth_apply (ospf_if_t *oif, ospf_config_auth_t *c)
{
  ospf_config_key_t *k;
  clib_error_t *err;

  if (c->password && vec_len (c->keys))
    return clib_error_return (0, "authentication: one of password or keys is expected");

  if (c->password)
    return ospf_auth_password_set (oif, c->password);

  vec_foreach (k, c->keys)
    {
      err = ospf_auth_key_add (oif, k->id, k->alg, k->key);
      if (err)
	return err;
    }

  return 0;
}

/* the error of a part of the config, with the part in front */
static clib_error_t *
ospf_config_error_in (u8 *where, clib_error_t *err)
{
  clib_error_t *e = clib_error_return (0, "%v: %v", where, err->what);

  clib_error_free (err);
  vec_free (where);
  return e;
}

static clib_error_t *
ospf_config_if_add (ospf_config_if_t *c)
{
  vnet_main_t *vnm = vnet_get_main ();
  ospf_if_config_t cfg = {
    .area_id = c->area_id,
    .type = c->network,
    .type_set = c->network != ~0,
    .passive = c->passive,
    .cost = c->cost,
    .priority = c->priority,
    .hello_interval = c->hello_interval,
    .dead_interval = c->dead_interval,
    .rxmt_interval = c->rxmt_interval,
    .transmit_delay = c->transmit_delay,
    .poll_interval = c->poll_interval,
  };
  clib_error_t *err;
  u32 sw_if_index;

  if (!clib_config_unformat (c->name, vec_len (c->name), "%U", unformat_vnet_sw_interface, vnm,
			     &sw_if_index))
    return clib_error_return (0, "the interface does not exist");

  if (c->dead_interval == ~0)
    cfg.dead_interval = 4 * c->hello_interval;

  err = ospf_if_enable (sw_if_index, &cfg);
  if (err)
    return err;
  return ospf_config_auth_apply (ospf_if_get_by_sw_if_index (sw_if_index), &c->auth);
}

static clib_error_t *
ospf_config_area_add (u32 table_id, ospf_config_area_t *c)
{
  ospf_config_range_t *r;
  ospf_config_vlink_t *v;
  clib_error_t *err;

  if (c->stub == 0 && c->nssa == 0 && c->no_summary)
    return clib_error_return (0, "no-summary is for stub areas and NSSAs");

  if (c->nssa == 0 && c->default_originate)
    return clib_error_return (0, "default-originate is for NSSAs");

  if (c->stub)
    {
      err = ospf_area_stub_set (table_id, c->area_id, 1, c->no_summary, c->default_cost);
      if (err)
	return err;
    }

  if (c->nssa)
    {
      ospf_nssa_config_t cfg = {
	.no_summary = c->no_summary,
	.default_originate = c->default_originate,
	.translate = c->translate,
	.default_cost = c->default_cost,
      };

      err = ospf_area_nssa_set (table_id, c->area_id, 1, &cfg);
      if (err)
	return err;
    }

  vec_foreach (r, c->ranges)
    {
      if (ip_prefix_version (&r->prefix) != AF_IP4)
	return clib_error_return (0, "range %U is not an IPv4 prefix", format_ip_prefix,
				  &r->prefix);

      err = ospf_area_range_add_del (table_id, c->area_id, ip_prefix_v4 (&r->prefix),
				     ip_prefix_len (&r->prefix), 1, r->not_advertise, r->cost);
      if (err)
	return err;
    }

  vec_foreach (v, c->vlinks)
    {
      ospf_if_config_t cfg = {
	.hello_interval = v->hello_interval,
	.dead_interval = v->dead_interval,
	.rxmt_interval = v->rxmt_interval,
	.transmit_delay = v->transmit_delay,
      };

      if (v->dead_interval == ~0)
	cfg.dead_interval = 4 * v->hello_interval;

      err = ospf_vlink_add_del (table_id, c->area_id, v->peer, 1, &cfg);
      if (err)
	return err;

      err = ospf_config_auth_apply (
	ospf_vlink_find (ospf_instance_get_by_table_id (table_id) - ospf_main.instances, c->area_id,
			 v->peer),
	&v->auth);
      if (err)
	return err;
    }

  return 0;
}

static clib_error_t *
ospf_config_external_add (u32 table_id, ospf_config_external_t *c)
{
  ospf_external_t e = {
    .plen = ip_prefix_len (&c->prefix),
    .type2 = c->type == 2,
    .metric = c->metric,
    .tag = c->tag,
  };

  if (ip_prefix_version (&c->prefix) != AF_IP4)
    return clib_error_return (0, "not an IPv4 prefix");

  e.prefix = ip_prefix_v4 (&c->prefix);
  return ospf_external_add_del (table_id, &e, 1);
}

static clib_error_t *
ospf_config_apply (vlib_main_t *vm, u32 table_id, void *data)
{
  ospf_config_t *c = data;
  ospf_gr_helper_config_t gr = {
    .disabled = c->graceful_restart.helper == 0,
    .no_strict_lsa_checking = c->graceful_restart.strict_lsa_checking == 0,
    .planned_only = c->graceful_restart.planned_only,
  };
  ospf_config_redistribute_t *rd;
  ospf_config_external_t *x;
  ospf_config_nbr_t *n;
  ospf_config_area_t *a;
  ospf_config_if_t *i;
  clib_error_t *err;

  err = ospf_instance_add (table_id, c->router_id);
  if (err)
    return err;

  err = ospf_gr_helper_set (table_id, &gr);
  if (err)
    return err;

  /* the areas get their settings before the interfaces join them, so that
   * the hellos have the options of a stub area from the start */
  vec_foreach (a, c->areas)
    {
      err = ospf_config_area_add (table_id, a);
      if (err)
	return ospf_config_error_in (format (0, "areas: %U", format_ospf_area_id, a->area_id), err);
    }

  /* the neighbors are there when their interfaces come up */
  vec_foreach (n, c->neighbors)
    {
      err = ospf_nbma_nbr_add_del (table_id, n->addr, n->priority, 1);
      if (err)
	return err;
    }

  vec_foreach (i, c->interfaces)
    {
      err = ospf_config_if_add (i);
      if (err)
	return ospf_config_error_in (format (0, "interfaces: %v", i->name), err);
    }

  vec_foreach (x, c->externals)
    {
      err = ospf_config_external_add (table_id, x);
      if (err)
	return ospf_config_error_in (format (0, "externals: %U", format_ip_prefix, &x->prefix),
				     err);
    }

  vec_foreach (rd, c->redistribute)
    {
      ospf_redistribute_config_t cfg = {
	.enabled = 1,
	.type2 = rd->type == 2,
	.metric = rd->metric,
	.tag = rd->tag,
      };

      err = ospf_redistribute_set (table_id, rd->source, &cfg);
      if (err)
	return err;
    }

  return 0;
}

static fib_router_af_config_ops_t ospf_config_ops = {
  .apply = ospf_config_apply,
  .is_protocol = 1,
};

FIB_ROUTER_IP4_CONFIG_EXTENSION (ospf_config_extension) = {
  .name = "ospf",
  .help = "OSPFv2 instance of the VRF",
  .fields = ospf_config_fields,
  .data_size = sizeof (ospf_config_t),
  .opaque = &ospf_config_ops,
};
