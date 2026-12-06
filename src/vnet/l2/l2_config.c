/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/ethernet/config_types.h>
#include <vnet/interface/config.h>
#include <vnet/ip/config_types.h>
#include <vnet/l2/l2_bd.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_vtr.h>

/* the bridges and xconnects sections of a YAML config, the tag-rewrite key of
   interfaces and the interfaces of type bvi */

typedef enum
{
  L2_CONFIG_FDB_FORWARD,
  L2_CONFIG_FDB_DROP,
} l2_config_fdb_action_t;

typedef struct
{
  mac_address_t mac;
  u8 *interface;
  u8 action;
} l2_config_fdb_entry_t;

typedef struct
{
  ip_address_t ip;
  mac_address_t mac;
} l2_config_arp_entry_t;

typedef struct
{
  u8 *interface;
  u32 split_horizon_group;
} l2_config_member_t;

typedef struct
{
  u8 *name;
  u32 id;
  u8 learn, forward, flood, uu_flood, arp_term, arp_ufwd, mac_age;
  u8 *tag;
  l2_config_member_t *members;
  l2_config_fdb_entry_t *fdb;
  l2_config_arp_entry_t *arp;
} l2_config_bridge_t;

typedef struct
{
  l2_config_bridge_t *bridges;
} l2_config_bridges_t;

static l2_config_bridges_t *l2_config_bridges;

static clib_config_field_t l2_config_member_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("interface", l2_config_member_t, interface, clib_config_type_string,
		     .required = 1,
		     .help = "interface with mode l2 which is a member of the bridge"),
  CLIB_CONFIG_VALUE (
    "split-horizon-group", l2_config_member_t, split_horizon_group, clib_config_type_uint,
    .max = 255, .help = "packets are not forwarded between members of the same non zero group"));

static clib_config_field_t l2_config_fdb_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("mac-address", l2_config_fdb_entry_t, mac, vnet_config_type_mac_address,
		     .required = 1, .help = "MAC address"),
  CLIB_CONFIG_VALUE ("interface", l2_config_fdb_entry_t, interface, clib_config_type_string,
		     .help = "interface the address is behind, for forward"),
  CLIB_CONFIG_VALUE ("action", l2_config_fdb_entry_t, action, clib_config_type_enum,
		     .def = "forward",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "forward", L2_CONFIG_FDB_FORWARD },
			 { "drop", L2_CONFIG_FDB_DROP },
			 {},
		       },
		     .help = "forward to the interface, or drop packets from and to the address"));

static clib_config_field_t l2_config_arp_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("ip", l2_config_arp_entry_t, ip, vnet_config_type_ip_address, .required = 1,
		     .help = "IPv4 or IPv6 address"),
  CLIB_CONFIG_VALUE ("mac-address", l2_config_arp_entry_t, mac, vnet_config_type_mac_address,
		     .required = 1, .help = "MAC address of the reply"));

static clib_config_field_t l2_config_bridge_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("id", l2_config_bridge_t, id, clib_config_type_uint, .absent_is_ones = 1,
		     .max = L2_BD_ID_MAX,
		     .help = "bridge domain id, one which is not used is taken if not given"),
  CLIB_CONFIG_VALUE ("learn", l2_config_bridge_t, learn, clib_config_type_bool, .def = "true",
		     .help = "learn the source addresses of packets"),
  CLIB_CONFIG_VALUE ("forward", l2_config_bridge_t, forward, clib_config_type_bool, .def = "true",
		     .help = "forward packets to the interface of their address"),
  CLIB_CONFIG_VALUE ("flood", l2_config_bridge_t, flood, clib_config_type_bool, .def = "true",
		     .help = "flood broadcast and multicast packets"),
  CLIB_CONFIG_VALUE ("uu-flood", l2_config_bridge_t, uu_flood, clib_config_type_bool, .def = "true",
		     .help = "flood unicast packets of unknown addresses"),
  CLIB_CONFIG_VALUE ("arp-term", l2_config_bridge_t, arp_term, clib_config_type_bool,
		     .help = "answer ARP and neighbor requests with the entries of arp"),
  CLIB_CONFIG_VALUE ("arp-ufwd", l2_config_bridge_t, arp_ufwd, clib_config_type_bool,
		     .help = "forward unicast ARP requests"),
  CLIB_CONFIG_VALUE ("mac-age", l2_config_bridge_t, mac_age, clib_config_type_uint, .max = 255,
		     .help = "minutes after which learned addresses expire, 0 for never"),
  CLIB_CONFIG_VALUE ("tag", l2_config_bridge_t, tag, clib_config_type_string,
		     .help = "free text which is shown with the bridge"),
  CLIB_CONFIG_LIST_OF_SECTIONS (
    "members", l2_config_bridge_t, members, l2_config_member_t, l2_config_member_fields,
    .help = "interfaces which forward the Ethernet frames of the bridge"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("fdb", l2_config_bridge_t, fdb, l2_config_fdb_entry_t,
				l2_config_fdb_fields,
				.help = "static entries of the table of addresses, added after "
					"the interfaces"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("arp", l2_config_bridge_t, arp, l2_config_arp_entry_t,
				l2_config_arp_fields,
				.help = "entries which are answered if arp-term is set, added "
					"after the interfaces"));

static clib_config_field_t l2_config_bridges_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_MAP (
  "bridges", l2_config_bridges_t, bridges, l2_config_bridge_t, name, clib_config_type_string,
  l2_config_bridge_fields, .whole = 1, .help = "bridge domains keyed by their names"));

/* the index of the bridge domain of a bridge, ~0 if there is no such bridge */
static u32
l2_config_bridge_bd_index (u8 *name)
{
  l2_config_bridge_t *b;

  if (l2_config_bridges)
    vec_foreach (b, l2_config_bridges->bridges)
      if (vec_is_equal (b->name, name))
	return bd_find_index (&bd_main, b->id);
  return ~0;
}

static clib_error_t *
l2_config_bridges_apply (vlib_main_t *vm, void *data)
{
  l2_config_bridges_t *cfg = data;
  l2_config_bridge_t *b;

  l2_config_bridges = cfg;

  /* ids which are given first, so those taken for the others are free */
  vec_foreach (b, cfg->bridges)
    {
      l2_config_bridge_t *o;

      if (b->id == ~0)
	continue;
      vec_foreach (o, cfg->bridges)
	if (o < b && o->id == b->id)
	  return clib_error_return (0, "%v: bridge domain id %u is used by %v already", b->name,
				    b->id, o->name);
      if (bd_find_index (&bd_main, b->id) != ~0)
	return clib_error_return (0, "%v: bridge domain id %u exists already", b->name, b->id);
    }

  vec_foreach (b, cfg->bridges)
    {
      l2_bridge_domain_add_del_args_t a = {
	.is_add = 1,
	.bd_id = b->id == ~0 ? bd_get_unused_id () : b->id,
	.flood = b->flood,
	.uu_flood = b->uu_flood,
	.forward = b->forward,
	.learn = b->learn,
	.arp_term = b->arp_term,
	.arp_ufwd = b->arp_ufwd,
	.mac_age = b->mac_age,
	.bd_tag = b->tag ? format (0, "%v%c", b->tag, 0) : 0,
      };
      int rv;

      if (a.bd_id == ~0)
	return clib_error_return (0, "%v: no bridge domain id is free", b->name);

      rv = bd_add_del (&a);
      vec_free (a.bd_tag);
      if (rv)
	return clib_error_return (0, "%v: failed to create the bridge domain: %U", b->name,
				  format_vnet_api_errno, rv);
      b->id = a.bd_id;
    }
  return 0;
}

static clib_error_t *
l2_config_sw_if_index (u8 *name, u32 *sw_if_index)
{
  if (!clib_config_unformat (name, vec_len (name), "%U", unformat_vnet_sw_interface,
			     vnet_get_main (), sw_if_index))
    return clib_error_return (0, "interface %v does not exist", name);
  return 0;
}

static clib_error_t *
l2_config_set_mode (vlib_main_t *vm, u32 sw_if_index, u32 mode, u32 bd_index,
		    l2_bd_port_type_t port_type, u32 shg, u32 xc_sw_if_index)
{
  u32 rv = set_int_l2_mode (vm, vnet_get_main (), mode, sw_if_index, bd_index, port_type, shg,
			    xc_sw_if_index);

  switch (rv)
    {
    case 0:
      return 0;
    case MODE_ERROR_ETH:
      return clib_error_return (0, "the interface is not an Ethernet one");
    case MODE_ERROR_BVI_DEF:
      return clib_error_return (0, "the interface is the BVI of a bridge already");
    case MODE_ERROR_NO_OUTPUT:
      return clib_error_return (0, "the interface can not be used in L2 mode");
    case MODE_ERROR_BVI_NO_MAC:
      return clib_error_return (0, "the interface has no MAC address, it can not be a BVI");
    }
  return clib_error_return (0, "failed to change the mode of the interface: %u", rv);
}

/* interfaces of the config which are in L2 mode, with the bridge or xconnect which has them */
static u32 *l2_config_attached;

static int
l2_config_is_l2 (u32 sw_if_index)
{
  return vec_search (vnet_interface_config_l2_interfaces, sw_if_index) != ~0;
}

/* the interface has to have mode l2 and to be in one bridge or xconnect */
static clib_error_t *
l2_config_attach (u8 *name, u32 sw_if_index)
{
  if (!l2_config_is_l2 (sw_if_index))
    return clib_error_return (0, "interface %v does not have mode l2", name);
  if (vec_search (l2_config_attached, sw_if_index) != ~0)
    return clib_error_return (0, "interface %v is in a bridge or an xconnect already", name);
  vec_add1 (l2_config_attached, sw_if_index);
  return 0;
}

/* the tag-rewrite key of interfaces */

typedef struct
{
  u32 pop;
  u32 *push;
  u8 dot1ad;
} l2_config_tag_rewrite_t;

typedef struct
{
  u32 sw_if_index;
  l2_config_tag_rewrite_t rewrite;
} l2_config_vtr_t;

/* applied when the interfaces are in L2 mode */
static l2_config_vtr_t *l2_config_vtrs;

static clib_config_field_t l2_config_tag_rewrite_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("pop", l2_config_tag_rewrite_t, pop, clib_config_type_uint, .max = 2,
		     .help = "tags removed from the packets received"),
  CLIB_CONFIG_LIST ("push", l2_config_tag_rewrite_t, push, u32, clib_config_type_uint, .max = 4095,
		    .help = "vlan ids of the tags added, the outer one first, up to 2"),
  CLIB_CONFIG_VALUE ("dot1ad", l2_config_tag_rewrite_t, dot1ad, clib_config_type_bool,
		     .help = "the outer tag added is an 802.1ad one instead of 802.1Q"));

static clib_error_t *
l2_config_tag_rewrite_add (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  l2_config_tag_rewrite_t *t = data;
  l2_config_vtr_t *v;

  if (vec_len (t->push) > 2)
    return clib_error_return (0, "push has up to 2 vlan ids");

  vec_add2 (l2_config_vtrs, v, 1);
  v->sw_if_index = sw_if_index;
  v->rewrite = *t;
  v->rewrite.push = vec_dup (t->push);
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (l2_tag_rewrite_config_extension) = {
  .name = "tag-rewrite",
  .module = "l2",
  .help = "vlan tags removed and added to the packets received, and the other way round to "
	  "the packets sent",
  .fields = l2_config_tag_rewrite_fields,
  .data_size = sizeof (l2_config_tag_rewrite_t),
  .opaque = l2_config_tag_rewrite_add,
  .flags = VNET_INTERFACE_CONFIG_L2_ONLY,
};

static clib_error_t *
l2_config_tag_rewrite_apply (vlib_main_t *vm, l2_config_vtr_t *v)
{
  static const u8 ops[3][3] = {
    { L2_VTR_DISABLED, L2_VTR_PUSH_1, L2_VTR_PUSH_2 },
    { L2_VTR_POP_1, L2_VTR_TRANSLATE_1_1, L2_VTR_TRANSLATE_1_2 },
    { L2_VTR_POP_2, L2_VTR_TRANSLATE_2_1, L2_VTR_TRANSLATE_2_2 },
  };
  l2_config_tag_rewrite_t *t = &v->rewrite;
  u32 n_push = vec_len (t->push);

  if (t->pop == 0 && n_push == 0)
    return 0;

  if (l2vtr_configure (vm, vnet_get_main (), v->sw_if_index, ops[t->pop][n_push], !t->dot1ad,
		       n_push > 0 ? t->push[0] : 0, n_push > 1 ? t->push[1] : 0))
    return clib_error_return (0, "tag-rewrite is not supported by the interface");
  return 0;
}

/* the xconnects section */

typedef struct
{
  u8 *name;
  u8 **interfaces;
} l2_config_xconnect_t;

typedef struct
{
  l2_config_xconnect_t *xconnects;
} l2_config_xconnects_t;

static l2_config_xconnects_t *l2_config_xconnects;

static clib_config_field_t l2_config_xconnect_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST (
  "interfaces", l2_config_xconnect_t, interfaces, u8 *, clib_config_type_string, .required = 1,
  .help = "the two interfaces with mode l2, the frames received on one are sent out of the other"));

static clib_config_field_t l2_config_xconnects_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("xconnects", l2_config_xconnects_t, xconnects, l2_config_xconnect_t, name,
		   clib_config_type_string, l2_config_xconnect_fields, .whole = 1,
		   .help = "cross-connects of two interfaces, keyed by names"));

static clib_error_t *
l2_config_xconnects_apply (vlib_main_t *vm, void *data)
{
  l2_config_xconnects = data;
  return 0;
}

VLIB_YAML_CONFIG (l2_config_xconnects_registration, "xconnects", .module = "l2",
		  .fields = l2_config_xconnects_fields, .data_size = sizeof (l2_config_xconnects_t),
		  .handler = l2_config_xconnects_apply, .in_main_loop = 1,
		  .apply_before = (const char *[]) { "interfaces", 0 });

/* members of the bridges and the xconnects, then the tag rewrites, which need the interfaces in
   L2 mode, then the static entries of the bridges */
static clib_error_t *
l2_config_bridges_late (vlib_main_t *vm, void *data)
{
  l2_config_bridges_t *cfg = data;
  l2_config_bridge_t *b;
  l2_config_member_t *m;
  l2_config_fdb_entry_t *f;
  l2_config_arp_entry_t *a;
  l2_config_vtr_t *v;
  clib_error_t *err = 0;
  u32 *i;

  vec_reset_length (l2_config_attached);

  vec_foreach (b, cfg->bridges)
    {
      u32 bd_index = bd_find_index (&bd_main, b->id);

      vec_foreach (m, b->members)
	{
	  u32 sw_if_index;

	  if ((err = l2_config_sw_if_index (m->interface, &sw_if_index)) ||
	      (err = l2_config_attach (m->interface, sw_if_index)) ||
	      (err = l2_config_set_mode (vm, sw_if_index, MODE_L2_BRIDGE, bd_index,
					 L2_BD_PORT_TYPE_NORMAL, m->split_horizon_group, ~0)))
	    {
	      err = clib_error_return (0, "%v: members: %v", b->name, err->what);
	      goto done;
	    }
	}
    }

  if (l2_config_xconnects)
    {
      l2_config_xconnect_t *x;

      vec_foreach (x, l2_config_xconnects->xconnects)
	{
	  u32 sw_if_index[2];

	  if (vec_len (x->interfaces) != 2)
	    {
	      err = clib_error_return (0, "%v: interfaces has to have two interfaces", x->name);
	      goto done;
	    }

	  for (int k = 0; k < 2; k++)
	    if ((err = l2_config_sw_if_index (x->interfaces[k], sw_if_index + k)) ||
		(err = l2_config_attach (x->interfaces[k], sw_if_index[k])))
	      {
		err = clib_error_return (0, "%v: interfaces: %v", x->name, err->what);
		goto done;
	      }

	  for (int k = 0; k < 2; k++)
	    if ((err = l2_config_set_mode (vm, sw_if_index[k], MODE_L2_XC, 0,
					   L2_BD_PORT_TYPE_NORMAL, 0, sw_if_index[!k])))
	      {
		err = clib_error_return (0, "%v: interfaces: %v", x->name, err->what);
		goto done;
	      }
	}
    }

  vec_foreach (i, vnet_interface_config_l2_interfaces)
    if (vec_search (l2_config_attached, *i) == ~0)
      {
	err = clib_error_return (0, "%U has mode l2 and is in no bridge or xconnect",
				 format_vnet_sw_if_index_name, vnet_get_main (), *i);
	goto done;
      }

  vec_foreach (v, l2_config_vtrs)
    if ((err = l2_config_tag_rewrite_apply (vm, v)))
      {
	err = clib_error_return (0, "%U: %v", format_vnet_sw_if_index_name, vnet_get_main (),
				 v->sw_if_index, err->what);
	goto done;
      }

  vec_foreach (b, cfg->bridges)
    {
      u32 bd_index = bd_find_index (&bd_main, b->id);

      vec_foreach (f, b->fdb)
	{
	  u32 sw_if_index = ~0;

	  if (f->action == L2_CONFIG_FDB_DROP)
	    {
	      if (f->interface)
		{
		  err = clib_error_return (0, "%v: fdb %U: drop has no interface", b->name,
					   format_mac_address_t, &f->mac);
		  goto done;
		}
	      l2fib_add_filter_entry (f->mac.bytes, bd_index);
	      continue;
	    }

	  if (!f->interface)
	    {
	      err = clib_error_return (0, "%v: fdb %U: forward needs an interface", b->name,
				       format_mac_address_t, &f->mac);
	      goto done;
	    }
	  if ((err = l2_config_sw_if_index (f->interface, &sw_if_index)))
	    {
	      err = clib_error_return (0, "%v: fdb %U: %v", b->name, format_mac_address_t, &f->mac,
				       err->what);
	      goto done;
	    }
	  l2fib_add_entry (f->mac.bytes, bd_index, sw_if_index, L2FIB_ENTRY_RESULT_FLAG_STATIC);
	}

      vec_foreach (a, b->arp)
	{
	  ip46_address_t ip46;
	  fib_protocol_t fproto = ip_address_to_46 (&a->ip, &ip46);
	  u32 rv =
	    bd_add_del_ip_mac (bd_index, fproto == FIB_PROTOCOL_IP4 ? IP46_TYPE_IP4 : IP46_TYPE_IP6,
			       &ip46, &a->mac, 1);

	  if (rv)
	    {
	      err = clib_error_return (0, "%v: arp %U: failed to add the entry: %U", b->name,
				       format_ip_address, &a->ip, format_vnet_api_errno, rv);
	      goto done;
	    }
	}
    }

done:
  vec_foreach (v, l2_config_vtrs)
    vec_free (v->rewrite.push);
  vec_free (l2_config_vtrs);
  vec_free (l2_config_attached);
  return err;
}

VLIB_YAML_CONFIG (l2_config_bridges_registration, "bridges", .module = "l2",
		  .fields = l2_config_bridges_fields, .data_size = sizeof (l2_config_bridges_t),
		  .handler = l2_config_bridges_apply, .late_handler = l2_config_bridges_late,
		  .in_main_loop = 1, .apply_before = (const char *[]) { "interfaces", 0 });

/* the bvi type */

typedef struct
{
  u8 *bridge;
} l2_config_bvi_t;

static clib_config_field_t l2_config_bvi_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("bridge", l2_config_bvi_t, bridge, clib_config_type_string, .required = 1,
		     .help = "name of the bridge in bridges the interface routes for"));

static clib_error_t *
l2_config_bvi_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  l2_config_bvi_t *c = data;
  u32 bd_index = l2_config_bridge_bd_index (c->bridge);
  clib_error_t *err;
  u8 mac[6] = {};

  if (bd_index == ~0)
    return clib_error_return (0, "bridge %v is not in bridges", c->bridge);

  /* a zero address is replaced by a generated one */
  if (vnet_create_loopback_interface (sw_if_index, mac, 0, ~0))
    return clib_error_return (0, "failed to create the interface");

  if ((err = l2_config_set_mode (vm, *sw_if_index, MODE_L2_BRIDGE, bd_index, L2_BD_PORT_TYPE_BVI, 0,
				 ~0)))
    {
      vnet_delete_loopback_interface (*sw_if_index);
      return err;
    }
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (l2_bvi_interface_config_type) = {
  .name = "bvi",
  .help = "bridge virtual interface, the routed port of a bridge",
  .fields = l2_config_bvi_fields,
  .data_size = sizeof (l2_config_bvi_t),
  .opaque = l2_config_bvi_create,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
