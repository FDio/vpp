/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/config_types.h>
#include <vnet/interface/config.h>
#include <vnet/ip/ip.h>

__clib_export clib_config_variant_t *vnet_interface_config_types;
__clib_export clib_config_variant_t *vnet_interface_config_extensions;

typedef enum
{
  VNET_INTERFACE_CONFIG_STATE_DOWN,
  VNET_INTERFACE_CONFIG_STATE_UP,
} vnet_interface_config_state_t;

typedef enum
{
  VNET_INTERFACE_CONFIG_MODE_L3,
  VNET_INTERFACE_CONFIG_MODE_L2,
} vnet_interface_config_mode_t;

typedef struct
{
  u8 *name;
  clib_config_variant_value_t type;
  u8 mode;
  u8 state;
  u32 link_speed;
  u8 *tag;
  clib_config_variant_value_t *extensions;
} vnet_interface_config_t;

/* kbps, written as a number with a unit of K, M, G or T, e.g. 100M, 2.5G */
static u8 *
vnet_config_parse_link_speed (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  uword len = vec_len (text);
  u64 mult = 0, kbps;
  f64 v;

  ASSERT (size == sizeof (u32));
  if (len >= 2)
    {
      switch (text[len - 1] | 0x20)
	{
	case 'k':
	  mult = 1;
	  break;
	case 'm':
	  mult = 1000;
	  break;
	case 'g':
	  mult = 1000000;
	  break;
	case 't':
	  mult = 1000000000;
	  break;
	}
    }

  if (mult == 0 || !clib_config_unformat (text, len - 1, "%f", &v) || v <= 0 ||
      v * mult > CLIB_U32_MAX)
    return format (0, "'%v' is not a link speed, e.g. 100M, 2.5G or 10G", text);

  kbps = v * mult + 0.5;
  if (kbps - v * mult > 0.001 || v * mult - kbps > 0.001)
    return format (0, "'%v' is not a whole number of kbps", text);

  *(u32 *) dst = kbps;
  return 0;
}

static u8 *
vnet_config_format_link_speed (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  u32 kbps = *(u32 *) src;

  if (kbps % 1000000 == 0)
    return format (s, "%uG", kbps / 1000000);
  if (kbps % 1000 == 0)
    return format (s, "%uM", kbps / 1000);
  return format (s, "%uK", kbps);
}

static const clib_config_type_t vnet_config_type_link_speed = {
  .name = "link-speed",
  .help = "speed with a unit of K, M, G or T, e.g. 100M, 2.5G or 10G",
  .parse = vnet_config_parse_link_speed,
  .format = vnet_config_format_link_speed,
};

typedef struct
{
  vnet_interface_config_t *interfaces;
} vnet_interfaces_config_t;

static clib_config_field_t vnet_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VARIANT ("type", vnet_interface_config_t, type, vnet_interface_config_types,
		       .help = "type of the interface which is created, an interface without a "
			       "type has to exist"),
  CLIB_CONFIG_VALUE ("mode", vnet_interface_config_t, mode, clib_config_type_enum, .def = "l3",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "l3", VNET_INTERFACE_CONFIG_MODE_L3 },
			 { "l2", VNET_INTERFACE_CONFIG_MODE_L2 },
			 {},
		       },
		     .help = "l3 for routed interfaces, l2 for the ones which bridges and "
			     "xconnects forward the Ethernet frames of"),
  CLIB_CONFIG_VALUE ("state", vnet_interface_config_t, state, clib_config_type_enum,
		     .absent_is_ones = 1,
		     .choices =
		       (clib_config_choice_t[]) {
			 { "down", VNET_INTERFACE_CONFIG_STATE_DOWN },
			 { "up", VNET_INTERFACE_CONFIG_STATE_UP },
			 {},
		       },
		     .help = "administrative state"),
  CLIB_CONFIG_VALUE ("link-speed", vnet_interface_config_t, link_speed, vnet_config_type_link_speed,
		     .absent_is_ones = 1, .help = "speed of the link, if the driver can set it"),
  CLIB_CONFIG_VALUE ("tag", vnet_interface_config_t, tag, clib_config_type_string,
		     .help = "free text which is shown with the interface"),
  CLIB_CONFIG_EXTENSIONS ("extensions", vnet_interface_config_t, extensions,
			  vnet_interface_config_extensions));

static clib_config_field_t vnet_interfaces_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("interfaces", vnet_interfaces_config_t, interfaces, vnet_interface_config_t,
		   name, clib_config_type_string, vnet_interface_config_fields, .whole = 1,
		   .help = "interfaces, keyed by their names"));

static u32
vnet_interface_config_hw_by_name (u8 *name)
{
  vnet_interface_main_t *im = &vnet_get_main ()->interface_main;
  uword *p = hash_get_mem (im->hw_interface_by_name, name);

  return p ? p[0] : ~0;
}

/* sub-interfaces are named <parent>.<id>, returns 0 if name is not such */
static int
vnet_interface_config_split_sub_name (u8 *name, u8 **parent, u32 *id)
{
  word dot = vec_len (name) - 1;
  u64 v = 0;

  while (dot >= 0 && name[dot] != '.')
    dot--;
  if (dot <= 0 || dot == vec_len (name) - 1)
    return 0;

  for (uword i = dot + 1; i < vec_len (name); i++)
    {
      if (name[i] < '0' || name[i] > '9' || (v = v * 10 + name[i] - '0') > CLIB_U32_MAX)
	return 0;
    }

  *parent = 0;
  vec_add (*parent, name, dot);
  *id = v;
  return 1;
}

static u32
vnet_interface_config_sw_by_name (u8 *name)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 hw_if_index = vnet_interface_config_hw_by_name (name), id;
  u8 *parent;
  uword *p;

  if (hw_if_index != ~0)
    return vnet_get_hw_interface (vnm, hw_if_index)->sw_if_index;

  if (!vnet_interface_config_split_sub_name (name, &parent, &id))
    return ~0;

  hw_if_index = vnet_interface_config_hw_by_name (parent);
  vec_free (parent);
  if (hw_if_index == ~0)
    return ~0;

  p = hash_get (vnet_get_hw_interface (vnm, hw_if_index)->sub_interface_sw_if_index_by_id, id);
  return p ? p[0] : ~0;
}

static clib_error_t *
vnet_interface_config_create (vlib_main_t *vm, vnet_interface_config_t *c, u32 *sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  const clib_config_variant_t *v = c->type.variant;
  vnet_interface_config_create_fn_t *create_fn = v->opaque;
  char *name = (char *) format (0, "%v%c", c->name, 0);
  vnet_hw_interface_t *hi;
  clib_error_t *err;

  if (vnet_interface_config_sw_by_name (c->name) != ~0)
    {
      err = clib_error_return (0, "interface already exists");
      goto done;
    }

  if ((err = create_fn (vm, name, c->type.data, sw_if_index)))
    goto done;

  /* names of sub-interfaces are given by their parent and id */
  if (vnet_get_sw_interface (vnm, *sw_if_index)->type != VNET_SW_INTERFACE_TYPE_HARDWARE)
    goto done;

  hi = vnet_get_sup_hw_interface (vnm, *sw_if_index);
  if (!vec_is_equal (hi->name, c->name))
    err = vnet_rename_interface (vnm, hi->hw_if_index, name);

done:
  vec_free (name);
  return err;
}

extern clib_config_variant_t vnet_sub_interface_config_type;

static int
vnet_interface_config_is_sub (u32 sw_if_index)
{
  return vnet_get_sw_interface (vnet_get_main (), sw_if_index)->type !=
	 VNET_SW_INTERFACE_TYPE_HARDWARE;
}

/* settings of the hardware interface, which a sub-interface does not have */
static clib_error_t *
vnet_interface_config_set_hw (vnet_interface_config_t *c, u32 sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 hw_if_index = vnet_get_sup_hw_interface (vnm, sw_if_index)->hw_if_index;

  if (c->link_speed != ~0)
    return vnet_hw_interface_change_link_speed (vnm, hw_if_index, c->link_speed);
  return 0;
}

/* MTU of one protocol, the MTUs of the others are kept */
__clib_export void
vnet_interface_config_set_protocol_mtu (u32 sw_if_index, vnet_mtu_t proto, u32 mtu)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 mtus[VNET_N_MTU];

  clib_memcpy_fast (mtus, vnet_get_sw_interface (vnm, sw_if_index)->mtu, sizeof (mtus));
  mtus[proto] = mtu;
  vnet_sw_interface_set_protocol_mtu (vnm, sw_if_index, mtus);
}

/* sw_if_index of the interfaces which are in L2 mode in the config */
__clib_export u32 *vnet_interface_config_l2_interfaces;

/* keys for interfaces in L3 mode are not accepted on an interface in L2 mode, and the other way
   round, and only Ethernet interfaces are in L2 mode */
static clib_error_t *
vnet_interface_config_check_mode (vnet_interface_config_t *c, u32 sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hi = vnet_get_sup_hw_interface (vnm, sw_if_index);
  vnet_hw_interface_class_t *hc = vnet_get_hw_interface_class (vnm, hi->hw_class_index);
  int is_l2 = c->mode == VNET_INTERFACE_CONFIG_MODE_L2;
  clib_config_variant_value_t *e;
  u32 flags = 0;
  const char *name = 0;

  if (c->type.variant && (c->type.variant->flags & VNET_INTERFACE_CONFIG_L3_ONLY))
    {
      flags = VNET_INTERFACE_CONFIG_L3_ONLY;
      name = c->type.variant->name;
    }

  vec_foreach (e, c->extensions)
    {
      u32 wrong = is_l2 ? VNET_INTERFACE_CONFIG_L3_ONLY : VNET_INTERFACE_CONFIG_L2_ONLY;

      if (e->variant->flags & wrong)
	{
	  flags = wrong;
	  name = e->variant->name;
	  break;
	}
    }

  if (is_l2 && hc->link_encap != VNET_LINK_ENCAP_ETHERNET)
    return clib_error_return (
      0, "mode l2 is for interfaces with Ethernet link encapsulation, the interface has %U",
      format_vnet_link_encap, hc->link_encap);

  if (is_l2 && (flags & VNET_INTERFACE_CONFIG_L3_ONLY))
    return clib_error_return (0, "%s is for interfaces in L3 mode, the interface has mode l2",
			      name);
  if (!is_l2 && (flags & VNET_INTERFACE_CONFIG_L2_ONLY))
    return clib_error_return (0, "%s is for interfaces in L2 mode, the interface has mode l3",
			      name);
  return 0;
}

static clib_error_t *
vnet_interface_config_set (vlib_main_t *vm, vnet_interface_config_t *c, u32 sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  clib_config_variant_value_t *e;
  clib_error_t *err;

  if ((err = vnet_interface_config_check_mode (c, sw_if_index)))
    return err;
  if (c->mode == VNET_INTERFACE_CONFIG_MODE_L2)
    vec_add1 (vnet_interface_config_l2_interfaces, sw_if_index);

  if (c->link_speed != ~0)
    {
      if (vnet_interface_config_is_sub (sw_if_index))
	return clib_error_return (0, "link-speed is not for sub-interfaces");
      if ((err = vnet_interface_config_set_hw (c, sw_if_index)))
	return err;
    }

  if (c->tag)
    vnet_set_sw_interface_tag (vnm, format (0, "%v%c", c->tag, 0), sw_if_index);

  /* the keys of the link come first, the ones of the layers above it depend on them, the
     ones which bind the interface to tables before the ones which add addresses */
  for (int pass = 0; pass < 3; pass++)
    vec_foreach (e, c->extensions)
      {
	vnet_interface_config_extension_fn_t *fn = e->variant->opaque;
	u32 flags = e->variant->flags;
	int e_pass = 2;

	if (flags & VNET_INTERFACE_CONFIG_LINK)
	  e_pass = 0;
	else if (flags & VNET_INTERFACE_CONFIG_BIND)
	  e_pass = 1;

	if (e_pass != pass)
	  continue;

	if ((err = fn (vm, sw_if_index, e->data)))
	  {
	    clib_error_t *e2 = clib_error_return (0, "%s: %v", e->variant->name, err->what);

	    clib_error_free (err);
	    return e2;
	  }
      }

  if (c->state != (u8) ~0)
    return vnet_sw_interface_set_flags (
      vnm, sw_if_index,
      c->state == VNET_INTERFACE_CONFIG_STATE_UP ? VNET_SW_INTERFACE_FLAG_ADMIN_UP : 0);

  return 0;
}

/* Interfaces are created first, sub-interfaces after the others as their
   parents may be created too, then all are configured, so settings of one
   interface can depend on another. */
static clib_error_t *
vnet_interfaces_config_apply (vlib_main_t *vm, void *data)
{
  vnet_interfaces_config_t *cfg = data;
  vnet_interface_config_t *c;
  clib_error_t *err = 0;
  u32 *sw_if_indices = 0;

  vec_reset_length (vnet_interface_config_l2_interfaces);
  vec_validate_init_empty (sw_if_indices, vec_len (cfg->interfaces), ~0);
  vec_set_len (sw_if_indices, vec_len (cfg->interfaces));

  for (int is_sub = 0; is_sub < 2; is_sub++)
    vec_foreach (c, cfg->interfaces)
      {
	u32 *sw_if_index = sw_if_indices + (c - cfg->interfaces);

	/* the interfaces without a type are looked up after the others are created */
	if ((c->type.variant == &vnet_sub_interface_config_type || !c->type.variant) != is_sub)
	  continue;

	if (c->type.variant)
	  err = vnet_interface_config_create (vm, c, sw_if_index);
	else if ((*sw_if_index = vnet_interface_config_sw_by_name (c->name)) == ~0)
	  err = clib_error_return (0, "interface does not exist and no type is given");

	if (err)
	  goto done;
      }

  /* in the same order, a sub-interface can be up only when its parent is */
  for (int is_sub = 0; is_sub < 2; is_sub++)
    vec_foreach (c, cfg->interfaces)
      {
	u32 sw_if_index = sw_if_indices[c - cfg->interfaces];

	if (vnet_interface_config_is_sub (sw_if_index) != is_sub)
	  continue;
	if ((err = vnet_interface_config_set (vm, c, sw_if_index)))
	  goto done;
      }

done:
  if (err)
    {
      clib_error_t *e = clib_error_return (0, "%v: %v", c->name, err->what);
      clib_error_free (err);
      err = e;
    }
  vec_free (sw_if_indices);
  return err;
}

VLIB_YAML_CONFIG (vnet_interfaces_config, "interfaces", .fields = vnet_interfaces_config_fields,
		  .data_size = sizeof (vnet_interfaces_config_t),
		  .handler = vnet_interfaces_config_apply, .in_main_loop = 1);

static clib_error_t *
vnet_loopback_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  u8 mac[6] = {};

  /* a zero address is replaced by a generated one */
  if (vnet_create_loopback_interface (sw_if_index, mac, 0, ~0))
    return clib_error_return (0, "failed to create a loopback interface");
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (vnet_loopback_interface_config_type) = {
  .name = "loopback",
  .help = "loopback interface",
  .opaque = vnet_loopback_config_create,
};

typedef enum
{
  VNET_SUB_INTERFACE_CONFIG_ENCAP_DOT1Q,
  VNET_SUB_INTERFACE_CONFIG_ENCAP_DOT1AD,
  VNET_SUB_INTERFACE_CONFIG_ENCAP_UNTAGGED,
  VNET_SUB_INTERFACE_CONFIG_ENCAP_DEFAULT,
} vnet_sub_interface_config_encap_t;

typedef struct
{
  u32 encap;
  u32 vlan, inner_vlan;
  u8 exact_match;
} vnet_sub_interface_config_t;

static clib_config_field_t vnet_sub_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("encap", vnet_sub_interface_config_t, encap, clib_config_type_enum,
		     .def = "dot1q",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "dot1q", VNET_SUB_INTERFACE_CONFIG_ENCAP_DOT1Q },
			 { "dot1ad", VNET_SUB_INTERFACE_CONFIG_ENCAP_DOT1AD },
			 { "untagged", VNET_SUB_INTERFACE_CONFIG_ENCAP_UNTAGGED },
			 { "default", VNET_SUB_INTERFACE_CONFIG_ENCAP_DEFAULT },
			 {},
		       },
		     .help = "packets received by the sub-interface"),
  CLIB_CONFIG_VALUE ("vlan", vnet_sub_interface_config_t, vlan, clib_config_type_uint,
		     .absent_is_ones = 1, .max = 4095,
		     .help = "outer vlan id, the id of the sub-interface if not given"),
  CLIB_CONFIG_VALUE ("inner-vlan", vnet_sub_interface_config_t, inner_vlan, clib_config_type_uint,
		     .absent_is_ones = 1, .max = 4095,
		     .help = "inner vlan id of packets with two tags"),
  CLIB_CONFIG_VALUE ("exact-match", vnet_sub_interface_config_t, exact_match, clib_config_type_bool,
		     .def = "true", .help = "only packets with exactly the given tags"));

/* the name is <parent>.<id> */
static clib_error_t *
vnet_sub_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_sub_interface_config_t *c = data;
  u8 *v = format (0, "%s", name), *parent = 0;
  vnet_sub_interface_t sub = {};
  clib_error_t *err = 0;
  u32 hw_if_index, id;
  int rv;

  if (!vnet_interface_config_split_sub_name (v, &parent, &id))
    {
      err = clib_error_return (0, "the name of a sub-interface is <parent>.<id>");
      goto done;
    }

  if ((hw_if_index = vnet_interface_config_hw_by_name (parent)) == ~0)
    {
      err = clib_error_return (0, "parent interface %v does not exist", parent);
      goto done;
    }

  switch (c->encap)
    {
    case VNET_SUB_INTERFACE_CONFIG_ENCAP_DEFAULT:
      sub.eth.flags.default_sub = 1;
      break;
    case VNET_SUB_INTERFACE_CONFIG_ENCAP_UNTAGGED:
      sub.eth.flags.no_tags = 1;
      sub.eth.flags.exact_match = 1;
      break;
    default:
      sub.eth.flags.dot1ad = c->encap == VNET_SUB_INTERFACE_CONFIG_ENCAP_DOT1AD;
      sub.eth.flags.exact_match = c->exact_match;
      sub.eth.outer_vlan_id = c->vlan == ~0 ? id : c->vlan;
      sub.eth.flags.one_tag = c->inner_vlan == ~0;
      sub.eth.flags.two_tags = c->inner_vlan != ~0;
      if (c->inner_vlan != ~0)
	sub.eth.inner_vlan_id = c->inner_vlan;
      break;
    }

  rv = vnet_create_sub_interface (vnet_get_hw_interface (vnm, hw_if_index)->sw_if_index, id,
				  sub.eth.raw_flags, sub.eth.inner_vlan_id, sub.eth.outer_vlan_id,
				  sw_if_index);
  if (rv)
    err =
      clib_error_return (0, "failed to create the sub-interface: %U", format_vnet_api_errno, rv);

done:
  vec_free (v);
  vec_free (parent);
  return err;
}

VNET_INTERFACE_CONFIG_TYPE (vnet_sub_interface_config_type) = {
  .name = "sub",
  .help = "sub-interface, named <parent>.<id>",
  .fields = vnet_sub_interface_config_fields,
  .data_size = sizeof (vnet_sub_interface_config_t),
  .opaque = vnet_sub_interface_config_create,
};
