/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the bfd section of a YAML config */

#include <vnet/vnet.h>
#include <vnet/ip/config_types.h>
#include <vnet/ip/ip.h>
#include <vnet/interface/config.h>
#include <bfd/bfd_api.h>
#include <bfd/bfd_protocol.h>

typedef struct
{
  u32 id;
  u32 type;
  u8 *secret;
} bfd_yaml_key_t;

typedef struct
{
  u32 key, key_id;
} bfd_yaml_auth_t;

typedef struct
{
  ip_address_t local, peer;
  u32 desired_min_tx, required_min_rx, detect_mult;
  u8 admin;
  bfd_yaml_auth_t auth;
} bfd_yaml_session_t;

typedef struct
{
  bfd_yaml_key_t *keys;
  u8 *echo_source;
  bfd_yaml_session_t *multihop;
} bfd_yaml_config_t;

typedef struct
{
  bfd_yaml_session_t *sessions;
} bfd_yaml_interface_config_t;

/* the sessions of the interfaces, created once all interfaces are configured */
typedef struct
{
  u32 sw_if_index;
  bfd_yaml_session_t *session;
} bfd_yaml_pending_t;

static bfd_yaml_pending_t *bfd_yaml_pending;

static clib_config_field_t bfd_yaml_key_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("type", bfd_yaml_key_t, type, clib_config_type_enum, .required = 1,
		     .choices =
		       (clib_config_choice_t[]) {
			 { "keyed-sha1", BFD_AUTH_TYPE_keyed_sha1 },
			 { "meticulous-keyed-sha1", BFD_AUTH_TYPE_meticulous_keyed_sha1 },
			 {},
		       },
		     .help = "authentication algorithm"),
  CLIB_CONFIG_VALUE ("secret", bfd_yaml_key_t, secret, clib_config_type_hex, .required = 1,
		     .help = "the key, as hex digits"));

static clib_config_field_t bfd_yaml_auth_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("key", bfd_yaml_auth_t, key, clib_config_type_uint, .absent_is_ones = 1,
		     .max = CLIB_U32_MAX - 1, .help = "id of the key of the keys section"),
  CLIB_CONFIG_VALUE ("key-id", bfd_yaml_auth_t, key_id, clib_config_type_uint, .absent_is_ones = 1,
		     .min = 1, .max = 255, .help = "key id which is sent in the packets"));

/* the keys of a session, the local address is required if the session has no
   interface to take it from */
#define BFD_YAML_SESSION_FIELDS(local_required, local_help)                                        \
  CLIB_CONFIG_VALUE ("local", bfd_yaml_session_t, local, vnet_config_type_ip_address,              \
		     .required = local_required, .help = local_help),                              \
    CLIB_CONFIG_VALUE ("peer", bfd_yaml_session_t, peer, vnet_config_type_ip_address,              \
		       .required = 1, .help = "address of the peer"),                              \
    CLIB_CONFIG_VALUE ("desired-min-tx", bfd_yaml_session_t, desired_min_tx,                       \
		       clib_config_type_uint, .def = "100000", .min = 1,                           \
		       .help = "shortest interval of sending, in microseconds"),                   \
    CLIB_CONFIG_VALUE ("required-min-rx", bfd_yaml_session_t, required_min_rx,                     \
		       clib_config_type_uint, .def = "100000", .min = 1,                           \
		       .help = "shortest interval of receiving, in microseconds"),                 \
    CLIB_CONFIG_VALUE ("detect-mult", bfd_yaml_session_t, detect_mult, clib_config_type_uint,      \
		       .def = "3", .min = 1, .max = 255,                                           \
		       .help = "packets which may be lost before the session is down"),            \
    CLIB_CONFIG_VALUE ("admin", bfd_yaml_session_t, admin, clib_config_type_enum, .def = "up",     \
		       .choices =                                                                  \
			 (clib_config_choice_t[]) {                                                \
			   { "up", 1 },                                                            \
			   { "down", 0 },                                                          \
			   {},                                                                     \
			 },                                                                        \
		       .help = "administrative state of the session"),                             \
    CLIB_CONFIG_SECTION ("auth", bfd_yaml_session_t, auth, bfd_yaml_auth_fields,                   \
			 .help = "authentication of the session, key and key-id are both "         \
				 "needed")

static clib_config_field_t bfd_yaml_multihop_fields[] =
  CLIB_CONFIG_FIELDS (BFD_YAML_SESSION_FIELDS (1, "local address"));

static clib_config_field_t bfd_yaml_interface_session_fields[] = CLIB_CONFIG_FIELDS (
  BFD_YAML_SESSION_FIELDS (0, "local address, the primary address of the interface if absent"));

static clib_config_field_t bfd_yaml_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("keys", bfd_yaml_config_t, keys, bfd_yaml_key_t, id, clib_config_type_uint,
		   bfd_yaml_key_fields, .max = CLIB_U32_MAX - 1,
		   .help = "authentication keys keyed by their ids"),
  CLIB_CONFIG_VALUE ("echo-source", bfd_yaml_config_t, echo_source, clib_config_type_string,
		     .help = "interface whose address is the source of echo packets"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("multihop", bfd_yaml_config_t, multihop, bfd_yaml_session_t,
				bfd_yaml_multihop_fields,
				.help = "multihop sessions, the ones of an interface are "
					"the bfd key of the interface"));

static clib_config_field_t bfd_yaml_interface_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST_OF_SECTIONS (
    "sessions", bfd_yaml_interface_config_t, sessions, bfd_yaml_session_t,
    bfd_yaml_interface_session_fields, .whole = 1, .help = "BFD sessions over the interface"));

static clib_error_t *
bfd_yaml_interface (u8 *name, u32 *sw_if_index)
{
  if (!clib_config_unformat (name, vec_len (name), "%U", unformat_vnet_sw_interface,
			     vnet_get_main (), sw_if_index))
    return clib_error_return (0, "interface %v does not exist", name);
  return 0;
}

/* the primary address of the interface, of the family of the peer */
static clib_error_t *
bfd_yaml_local_address (u32 sw_if_index, const ip_address_t *peer, ip46_address_t *local)
{
  if (ip_addr_version (peer) == AF_IP4)
    {
      ip4_address_t *a = ip4_interface_first_address (&ip4_main, sw_if_index, 0);

      if (a == 0)
	return clib_error_return (0, "the interface has no IPv4 address, give local");
      ip46_address_set_ip4 (local, a);
    }
  else
    {
      ip6_address_t *a = ip6_interface_first_address (&ip6_main, sw_if_index);

      if (a == 0)
	return clib_error_return (0, "the interface has no IPv6 address, give local");
      ip46_address_set_ip6 (local, a);
    }
  return 0;
}

static clib_error_t *
bfd_yaml_session_add (vlib_main_t *vm, u32 sw_if_index, bfd_yaml_session_t *s)
{
  bool multihop = sw_if_index == ~0;
  ip46_address_t local, peer;
  vnet_api_error_t rv;
  clib_error_t *err;
  u8 auth = s->auth.key != ~0;

  if (auth != (s->auth.key_id != ~0))
    return clib_error_return (0, "auth needs both key and key-id");

  ip_address_to_46 (&s->peer, &peer);
  if (!ip_address_is_zero (&s->local))
    {
      if (ip_address_to_46 (&s->local, &local) != ip_address_to_46 (&s->peer, &peer))
	return clib_error_return (0, "local and peer are not of the same address family");
    }
  else if ((err = bfd_yaml_local_address (sw_if_index, &s->peer, &local)))
    return err;

  rv = bfd_udp_add_session (multihop, sw_if_index, &local, &peer, s->desired_min_tx,
			    s->required_min_rx, s->detect_mult, auth, auth ? s->auth.key : 0,
			    auth ? s->auth.key_id : 0);
  if (rv)
    return clib_error_return (0, "failed to add the session: %U", format_vnet_api_errno, rv);

  rv = bfd_udp_session_set_flags (vm, multihop, sw_if_index, &local, &peer, s->admin);
  if (rv)
    return clib_error_return (0, "failed to set the administrative state: %U",
			      format_vnet_api_errno, rv);
  return 0;
}

/* the sessions of an interface are created later, as they need the
   addresses of all the interfaces and the keys */
static clib_error_t *
bfd_yaml_interface_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  bfd_yaml_interface_config_t *c = data;
  bfd_yaml_session_t *s;

  vec_foreach (s, c->sessions)
    {
      bfd_yaml_pending_t p = {
	.sw_if_index = sw_if_index,
	.session = s,
      };

      vec_add1 (bfd_yaml_pending, p);
    }
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (bfd_yaml_interface_extension) = {
  .name = "bfd",
  .help = "BFD sessions over the interface",
  .fields = bfd_yaml_interface_fields,
  .data_size = sizeof (bfd_yaml_interface_config_t),
  .opaque = bfd_yaml_interface_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};

/* the keys are needed by the sessions of the interfaces */
static clib_error_t *
bfd_yaml_config_apply (vlib_main_t *vm, void *data)
{
  bfd_yaml_config_t *c = data;
  vnet_api_error_t rv;
  bfd_yaml_key_t *k;

  vec_foreach (k, c->keys)
    {
      rv = bfd_auth_set_key (k->id, k->type, vec_len (k->secret), k->secret);
      if (rv)
	return clib_error_return (0, "keys: %u: %U", k->id, format_vnet_api_errno, rv);
    }
  return 0;
}

static clib_error_t *
bfd_yaml_session_error (const char *where, ip_address_t *peer, clib_error_t *err)
{
  clib_error_t *e = clib_error_return (0, "%s: %U: %v", where, format_ip_address, peer, err->what);

  clib_error_free (err);
  return e;
}

static clib_error_t *
bfd_yaml_config_late (vlib_main_t *vm, void *data)
{
  bfd_yaml_config_t *c = data;
  bfd_yaml_pending_t *p;
  bfd_yaml_session_t *s;
  clib_error_t *err;

  if (c->echo_source)
    {
      vnet_api_error_t rv;
      u32 sw_if_index;

      if ((err = bfd_yaml_interface (c->echo_source, &sw_if_index)))
	return clib_error_return (0, "echo-source: %v", err->what);
      rv = bfd_udp_set_echo_source (sw_if_index);
      if (rv)
	return clib_error_return (0, "echo-source: %U", format_vnet_api_errno, rv);
    }

  vec_foreach (p, bfd_yaml_pending)
    if ((err = bfd_yaml_session_add (vm, p->sw_if_index, p->session)))
      return bfd_yaml_session_error ("interface bfd", &p->session->peer, err);
  vec_free (bfd_yaml_pending);

  vec_foreach (s, c->multihop)
    if ((err = bfd_yaml_session_add (vm, ~0, s)))
      return bfd_yaml_session_error ("multihop", &s->peer, err);
  return 0;
}

VLIB_YAML_CONFIG (bfd_yaml_config, "bfd", .fields = bfd_yaml_config_fields,
		  .data_size = sizeof (bfd_yaml_config_t), .handler = bfd_yaml_config_apply,
		  .late_handler = bfd_yaml_config_late, .in_main_loop = 1,
		  .apply_before = (const char *[]) { "interfaces", 0 });
