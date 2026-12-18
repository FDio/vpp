/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <ctype.h>
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <vnet/ip/config_types.h>
#include <vnet/fib/fib_config.h>
#include <ikev2/ikev2.h>
#include <ikev2/ikev2_priv.h>

static clib_config_choice_t ikev2_config_encr_choices[] = {
#define _(v, f, s) { s, IKEV2_TRANSFORM_ENCR_TYPE_##f },
  foreach_ikev2_transform_encr_type
#undef _
  {},
};

static clib_config_choice_t ikev2_config_integ_choices[] = {
#define _(v, f, s) { s, IKEV2_TRANSFORM_INTEG_TYPE_##f },
  foreach_ikev2_transform_integ_type
#undef _
  {},
};

static clib_config_choice_t ikev2_config_dh_choices[] = {
#define _(v, f, s) { s, IKEV2_TRANSFORM_DH_TYPE_##f },
  foreach_ikev2_transform_dh_type
#undef _
  {},
};

static clib_config_choice_t ikev2_config_auth_choices[] = {
#define _(v, f, s) { s, IKEV2_AUTH_METHOD_##f },
  foreach_ikev2_auth_method
#undef _
  {},
};

static clib_config_choice_t ikev2_config_id_type_choices[] = {
#define _(v, f, s) { s, IKEV2_ID_TYPE_##f },
  foreach_ikev2_id_type
#undef _
  {},
};

static clib_config_choice_t ikev2_config_ppk_id_type_choices[] = {
#define _(v, f, s) { s, IKEV2_PPK_ID_TYPE_##f },
  foreach_ikev2_ppk_id_type
#undef _
  {},
};

/* the same names as the CLI takes */
static u8 *
ikev2_config_parse_profile_name (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  for (u32 i = 0; i < vec_len (text); i++)
    if (!(isalnum (text[i]) || text[i] == '_'))
      return format (0, "'%v' is not a profile name, only letters, digits and '_' are allowed",
		     text);

  *(u8 **) dst = vec_dup (text);
  return 0;
}

static u8 *
ikev2_config_format_profile_name (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%v", *(u8 **) src);
}

static void
ikev2_config_free_profile_name (void *dst)
{
  vec_free (*(u8 **) dst);
}

static const clib_config_type_t ikev2_config_type_profile_name = {
  .name = "profile-name",
  .help = "name of a profile, letters, digits and '_'",
  .parse = ikev2_config_parse_profile_name,
  .format = ikev2_config_format_profile_name,
  .free = ikev2_config_free_profile_name,
};

static u8 *
ikev2_config_parse_ppk_id (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  if (vec_len (text) == 0)
    return format (0, "PPK ID cannot be empty");

  *(u8 **) dst = vec_dup (text);
  return 0;
}

static const clib_config_type_t ikev2_config_type_ppk_id = {
  .name = "ppk-id",
  .help = "non-empty PPK_ID as text or bytes as 0x<hex digits>",
  .parse = ikev2_config_parse_ppk_id,
  .format = ikev2_config_format_profile_name,
  .free = ikev2_config_free_profile_name,
};

typedef struct
{
  u32 method;
  u8 *key, *key_hex, *cert_file, *ca_file;
} ikev2_auth_config_t;

typedef struct
{
  u32 id_type;
  u8 *id, *secret, *secret_hex;
  u8 mandatory;
} ikev2_ppk_config_t;

typedef struct
{
  u32 type;
  u8 *data;
} ikev2_id_config_t;

typedef struct
{
  ip_address_t start_addr, end_addr;
  u32 start_port, end_port, protocol;
} ikev2_ts_config_t;

typedef struct
{
  u8 *interface, *hostname;
  ip_address_t address;
} ikev2_responder_config_t;

typedef struct
{
  u32 crypto_alg, key_size, integ_alg, dh;
} ikev2_transforms_config_t;

typedef struct
{
  u64 seconds, max_bytes;
  u32 jitter, handover;
} ikev2_lifetime_config_t;

typedef struct
{
  u8 *name, *vrf;
  ikev2_auth_config_t auth;
  ikev2_ppk_config_t ppk;
  ikev2_id_config_t local_id, remote_id;
  ikev2_ts_config_t local_ts, remote_ts;
  ikev2_responder_config_t responder;
  ikev2_transforms_config_t ike, esp;
  ikev2_lifetime_config_t lifetime, ike_lifetime;
  u32 anti_replay_window, ipsec_over_udp_port;
  u8 udp_encap, nat_traversal, initiate;
} ikev2_profile_config_t;

typedef struct
{
  u8 *local_key, *local_cert;
  u32 liveness_period, liveness_max_retries;
  f64 sleep_interval;
  u8 dpd;
  ikev2_profile_config_t *profiles;
} ikev2_config_t;

static clib_config_field_t ikev2_auth_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("method", ikev2_auth_config_t, method, clib_config_type_enum, .required = 1,
		     .choices = ikev2_config_auth_choices, .help = "authentication method"),
  CLIB_CONFIG_VALUE ("key", ikev2_auth_config_t, key, clib_config_type_string,
		     .help = "pre-shared key of shared-key-mic"),
  CLIB_CONFIG_VALUE ("key-hex", ikev2_auth_config_t, key_hex, clib_config_type_hex,
		     .help = "pre-shared key of shared-key-mic as a hex string"),
  CLIB_CONFIG_VALUE ("cert-file", ikev2_auth_config_t, cert_file, clib_config_type_string,
		     .help = "certificate file of rsa-sig and digital-signature"),
  CLIB_CONFIG_VALUE ("ca-file", ikev2_auth_config_t, ca_file, clib_config_type_string,
		     .help = "file of the CAs which issue the certificate of the peer, "
			     "instead of cert-file"));

static clib_config_field_t ikev2_id_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("type", ikev2_id_config_t, type, clib_config_type_enum, .required = 1,
		     .choices = ikev2_config_id_type_choices, .help = "type of the identity"),
  CLIB_CONFIG_VALUE ("data", ikev2_id_config_t, data, clib_config_type_string, .required = 1,
		     .help = "address of ip4-addr and ip6-addr, text, or bytes as 0x<hex digits>"));

static clib_config_field_t ikev2_ts_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("start-addr", ikev2_ts_config_t, start_addr, vnet_config_type_ip_address,
		     .required = 1, .help = "first address"),
  CLIB_CONFIG_VALUE ("end-addr", ikev2_ts_config_t, end_addr, vnet_config_type_ip_address,
		     .required = 1, .help = "last address"),
  CLIB_CONFIG_VALUE ("start-port", ikev2_ts_config_t, start_port, clib_config_type_uint,
		     .max = 65535, .help = "first port"),
  CLIB_CONFIG_VALUE ("end-port", ikev2_ts_config_t, end_port, clib_config_type_uint, .def = "65535",
		     .max = 65535, .help = "last port"),
  CLIB_CONFIG_VALUE ("protocol", ikev2_ts_config_t, protocol, clib_config_type_uint, .max = 255,
		     .help = "IP protocol number, 0 is any"));

static clib_config_field_t ikev2_responder_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("interface", ikev2_responder_config_t, interface, clib_config_type_string,
		     .required = 1, .help = "interface the responder is reached through"),
  CLIB_CONFIG_VALUE ("address", ikev2_responder_config_t, address, vnet_config_type_ip_address,
		     .help = "address of the responder"),
  CLIB_CONFIG_VALUE ("hostname", ikev2_responder_config_t, hostname, clib_config_type_string,
		     .help = "host name of the responder, instead of the address"));

static clib_config_field_t ikev2_ike_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("crypto-alg", ikev2_transforms_config_t, crypto_alg, clib_config_type_enum,
		     .required = 1, .choices = ikev2_config_encr_choices,
		     .help = "encryption algorithm"),
  CLIB_CONFIG_VALUE ("key-size", ikev2_transforms_config_t, key_size, clib_config_type_uint,
		     .help = "key size in bits"),
  CLIB_CONFIG_VALUE ("integ-alg", ikev2_transforms_config_t, integ_alg, clib_config_type_enum,
		     .def = "none", .choices = ikev2_config_integ_choices,
		     .help = "integrity algorithm"),
  CLIB_CONFIG_VALUE ("dh", ikev2_transforms_config_t, dh, clib_config_type_enum, .required = 1,
		     .choices = ikev2_config_dh_choices, .help = "Diffie-Hellman group"));

static clib_config_field_t ikev2_esp_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("crypto-alg", ikev2_transforms_config_t, crypto_alg, clib_config_type_enum,
		     .required = 1, .choices = ikev2_config_encr_choices,
		     .help = "encryption algorithm"),
  CLIB_CONFIG_VALUE ("key-size", ikev2_transforms_config_t, key_size, clib_config_type_uint,
		     .help = "key size in bits"),
  CLIB_CONFIG_VALUE ("integ-alg", ikev2_transforms_config_t, integ_alg, clib_config_type_enum,
		     .def = "none", .choices = ikev2_config_integ_choices,
		     .help = "integrity algorithm"));

static clib_config_field_t ikev2_lifetime_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("seconds", ikev2_lifetime_config_t, seconds, clib_config_type_uint,
		     .required = 1, .help = "lifetime of the child SAs"),
  CLIB_CONFIG_VALUE ("jitter", ikev2_lifetime_config_t, jitter, clib_config_type_uint,
		     .help = "random seconds added to the lifetime"),
  CLIB_CONFIG_VALUE ("handover", ikev2_lifetime_config_t, handover, clib_config_type_uint,
		     .help = "seconds the old SA is kept after a rekey"),
  CLIB_CONFIG_VALUE ("max-bytes", ikev2_lifetime_config_t, max_bytes, clib_config_type_uint,
		     .help = "bytes after which the SA is rekeyed, 0 is no limit"));

static clib_config_field_t ikev2_ike_lifetime_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("seconds", ikev2_lifetime_config_t, seconds, clib_config_type_uint,
		     .required = 1, .help = "lifetime of the IKE SAs"),
  CLIB_CONFIG_VALUE ("jitter", ikev2_lifetime_config_t, jitter, clib_config_type_uint,
		     .help = "random seconds added to the lifetime"));

static clib_config_field_t ikev2_ppk_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("id-type", ikev2_ppk_config_t, id_type, clib_config_type_enum, .def = "fixed",
		     .choices = ikev2_config_ppk_id_type_choices,
		     .help = "PPK_ID type (fixed or opaque)"),
  CLIB_CONFIG_VALUE ("id", ikev2_ppk_config_t, id, ikev2_config_type_ppk_id, .required = 1,
		     .help = "PPK_ID as text or bytes as 0x<hex digits>"),
  CLIB_CONFIG_VALUE ("secret", ikev2_ppk_config_t, secret, clib_config_type_string,
		     .help = "PPK secret as text"),
  CLIB_CONFIG_VALUE ("secret-hex", ikev2_ppk_config_t, secret_hex, clib_config_type_hex,
		     .help = "PPK secret as a hex string"),
  CLIB_CONFIG_VALUE ("mandatory", ikev2_ppk_config_t, mandatory, clib_config_type_bool,
		     .help = "require PPK (disallow non-PPK fallback)"));

static clib_config_field_t ikev2_profile_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_SECTION ("auth", ikev2_profile_config_t, auth, ikev2_auth_config_fields,
		       .help = "authentication method and credentials"),
  CLIB_CONFIG_SECTION ("ppk", ikev2_profile_config_t, ppk, ikev2_ppk_config_fields,
		       .help = "RFC 8784 post-quantum pre-shared key"),
  CLIB_CONFIG_SECTION ("local-id", ikev2_profile_config_t, local_id, ikev2_id_config_fields,
		       .help = "local identity"),
  CLIB_CONFIG_SECTION ("remote-id", ikev2_profile_config_t, remote_id, ikev2_id_config_fields,
		       .help = "remote identity"),
  CLIB_CONFIG_SECTION ("local-ts", ikev2_profile_config_t, local_ts, ikev2_ts_config_fields,
		       .help = "local traffic selector"),
  CLIB_CONFIG_SECTION ("remote-ts", ikev2_profile_config_t, remote_ts, ikev2_ts_config_fields,
		       .help = "remote traffic selector"),
  CLIB_CONFIG_SECTION ("responder", ikev2_profile_config_t, responder,
		       ikev2_responder_config_fields,
		       .help = "responder of the SAs which are initiated"),
  CLIB_CONFIG_SECTION ("ike", ikev2_profile_config_t, ike, ikev2_ike_config_fields,
		       .help = "transforms of the IKE SA"),
  CLIB_CONFIG_SECTION ("esp", ikev2_profile_config_t, esp, ikev2_esp_config_fields,
		       .help = "transforms of the child SAs"),
  CLIB_CONFIG_SECTION ("lifetime", ikev2_profile_config_t, lifetime, ikev2_lifetime_config_fields,
		       .help = "lifetime of the child SAs"),
  CLIB_CONFIG_SECTION ("ike-lifetime", ikev2_profile_config_t, ike_lifetime,
		       ikev2_ike_lifetime_config_fields,
		       .help = "lifetime of the IKE SAs, rekeyed after it"),
  CLIB_CONFIG_VALUE ("anti-replay-window", ikev2_profile_config_t, anti_replay_window,
		     clib_config_type_uint, .help = "64..4096, a power of two, 0 is the default"),
  CLIB_CONFIG_VALUE ("vrf", ikev2_profile_config_t, vrf, clib_config_type_string,
		     .help = "VRF of the peers which take the profile, default or one of "
			     "router.vrfs, any VRF if absent"),
  CLIB_CONFIG_VALUE ("udp-encap", ikev2_profile_config_t, udp_encap, clib_config_type_bool,
		     .help = "UDP encapsulation of the ESP"),
  CLIB_CONFIG_VALUE ("ipsec-over-udp-port", ikev2_profile_config_t, ipsec_over_udp_port,
		     clib_config_type_uint, .absent_is_ones = 1, .max = 65535,
		     .help = "UDP port of the ESP"),
  CLIB_CONFIG_VALUE ("nat-traversal", ikev2_profile_config_t, nat_traversal, clib_config_type_bool,
		     .def = "true", .help = "NAT traversal"),
  CLIB_CONFIG_VALUE ("initiate", ikev2_profile_config_t, initiate, clib_config_type_bool,
		     .help = "initiate the IKE SA with the responder once set up"));

static clib_config_field_t ikev2_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("local-key", ikev2_config_t, local_key, clib_config_type_string,
		     .help = "file of the local private key"),
  CLIB_CONFIG_VALUE ("local-cert", ikev2_config_t, local_cert, clib_config_type_string,
		     .help = "file of the local certificate, sent with signatures"),
  CLIB_CONFIG_VALUE ("liveness-period", ikev2_config_t, liveness_period, clib_config_type_uint,
		     .def = "30", .min = 1, .help = "seconds between liveness checks"),
  CLIB_CONFIG_VALUE ("liveness-max-retries", ikev2_config_t, liveness_max_retries,
		     clib_config_type_uint, .def = "3", .min = 1,
		     .help = "liveness checks before a peer is dead"),
  CLIB_CONFIG_VALUE ("sleep-interval", ikev2_config_t, sleep_interval, clib_config_type_float,
		     .def = "2", .help = "seconds between runs of the IKEv2 manager"),
  CLIB_CONFIG_VALUE ("dpd", ikev2_config_t, dpd, clib_config_type_bool, .def = "true",
		     .help = "dead peer detection"),
  CLIB_CONFIG_MAP ("profiles", ikev2_config_t, profiles, ikev2_profile_config_t, name,
		   ikev2_config_type_profile_name, ikev2_profile_config_fields,
		   .help = "profiles keyed by their names"));

/* interfaces which a profile protects, from the ikev2 key of the interfaces */
typedef struct
{
  u32 sw_if_index;
  u8 *profile;
  u8 used;
} ikev2_config_tunnel_t;

static ikev2_config_tunnel_t *ikev2_config_tunnels;

typedef struct
{
  u8 *profile;
} ikev2_interface_config_t;

static clib_config_field_t ikev2_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("profile", ikev2_interface_config_t, profile, ikev2_config_type_profile_name,
		     .required = 1, .help = "profile of ikev2 whose SAs protect the interface"));

static clib_error_t *
ikev2_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ikev2_interface_config_t *c = data;
  ikev2_config_tunnel_t *t;

  vec_foreach (t, ikev2_config_tunnels)
    if (t->sw_if_index == sw_if_index)
      return clib_error_return (0, "the interface is protected by profile %v already", t->profile);

  vec_add2 (ikev2_config_tunnels, t, 1);
  t->sw_if_index = sw_if_index;
  t->profile = vec_dup (c->profile);
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (ikev2_interface_config_extension) = {
  .name = "ikev2",
  .help = "profile of ikev2 whose SAs protect the interface",
  .fields = ikev2_interface_config_fields,
  .data_size = sizeof (ikev2_interface_config_t),
  .opaque = ikev2_interface_config_apply,
};

static clib_error_t *
ikev2_config_sw_if_index (u8 *name, u32 *sw_if_index)
{
  if (!clib_config_unformat (name, vec_len (name), "%U", unformat_vnet_sw_interface,
			     vnet_get_main (), sw_if_index))
    return clib_error_return (0, "interface %v does not exist", name);
  return 0;
}

static clib_error_t *
ikev2_id_config_set (vlib_main_t *vm, u8 *name, ikev2_id_config_t *c, int is_local)
{
  u8 *data = 0, *d = c->data;
  u32 n = vec_len (d);
  clib_error_t *err;

  if (c->type == IKEV2_ID_TYPE_ID_IPV4_ADDR || c->type == IKEV2_ID_TYPE_ID_IPV6_ADDR)
    {
      ip_address_t ip;

      if (!clib_config_unformat (d, n, "%U", unformat_ip_address, &ip) ||
	  (ip_addr_version (&ip) == AF_IP6) != (c->type == IKEV2_ID_TYPE_ID_IPV6_ADDR))
	return clib_error_return (0, "'%v' is not an address of the identity type", d);
      vec_add (data, ip_addr_bytes (&ip), ip_address_size (&ip));
    }
  else if (n > 2 && d[0] == '0' && d[1] == 'x')
    {
      u8 *hex = 0;

      /* with an odd number of digits the first byte has one digit */
      if (n & 1)
	vec_add1 (hex, '0');
      vec_add (hex, d + 2, n - 2);
      if (!clib_config_unformat (hex, vec_len (hex), "%U", unformat_hex_string, &data))
	{
	  vec_free (hex);
	  return clib_error_return (0, "'%v' is not 0x followed by hex digits", d);
	}
      vec_free (hex);
    }
  else
    data = vec_dup (d);

  err = ikev2_set_profile_id (vm, name, c->type, data, is_local);
  vec_free (data);
  return err;
}

static clib_error_t *
ikev2_ts_config_set (vlib_main_t *vm, u8 *name, ikev2_ts_config_t *c, int is_local)
{
  if (ip_addr_version (&c->start_addr) != ip_addr_version (&c->end_addr))
    return clib_error_return (0, "start-addr and end-addr are not of the same address family");
  return ikev2_set_profile_ts (vm, name, c->protocol, c->start_port, c->end_port, c->start_addr,
			       c->end_addr, is_local);
}

static clib_error_t *
ikev2_auth_config_set (vlib_main_t *vm, u8 *name, ikev2_auth_config_t *c)
{
  u8 *cert = c->cert_file;

  if (c->method != IKEV2_AUTH_METHOD_SHARED_KEY_MIC)
    {
      clib_error_t *err;

      if (c->ca_file)
	{
	  u8 *ca = format (0, "%v%c", c->ca_file, 0);

	  if (cert)
	    err = clib_error_return (0, "cert-file and ca-file exclude each other");
	  else
	    err = ikev2_set_profile_auth_ca (vm, name, c->method, ca);
	  vec_free (ca);
	  return err;
	}
      if (!cert)
	return clib_error_return (0, "cert-file or ca-file is required by the method");
      cert = format (0, "%v%c", cert, 0);
      err = ikev2_set_profile_auth (vm, name, c->method, cert, 0);
      vec_free (cert);
      return err;
    }

  if (!c->key == !c->key_hex)
    return clib_error_return (0, "key or key-hex is required by the method");
  if (c->key)
    return ikev2_set_profile_auth (vm, name, c->method, c->key, 0);
  return ikev2_set_profile_auth (vm, name, c->method, c->key_hex, 1);
}

static clib_error_t *
ikev2_ppk_config_set (vlib_main_t *vm, u8 *name, ikev2_ppk_config_t *c)
{
  u8 *id = 0, *d = c->id;
  u32 n = vec_len (d);
  clib_error_t *err;

  if (!c->secret == !c->secret_hex)
    return clib_error_return (0, "secret or secret-hex is required");

  if (n > 2 && d[0] == '0' && d[1] == 'x')
    {
      u8 *hex = 0;

      if (n & 1)
	vec_add1 (hex, '0');
      vec_add (hex, d + 2, n - 2);
      if (!clib_config_unformat (hex, vec_len (hex), "%U", unformat_hex_string, &id))
	{
	  vec_free (hex);
	  return clib_error_return (0, "'%v' is not 0x followed by hex digits", d);
	}
      vec_free (hex);
    }
  else
    id = vec_dup (d);

  if (c->secret)
    err = ikev2_set_profile_ppk (vm, name, 1, c->id_type, id, c->secret, 0, c->mandatory);
  else
    err = ikev2_set_profile_ppk (vm, name, 1, c->id_type, id, c->secret_hex, 1, c->mandatory);

  vec_free (id);
  return err;
}

static clib_error_t *
ikev2_config_error_prefix (char *prefix, clib_error_t *err)
{
  clib_error_t *e = clib_error_return (0, "%s: %v", prefix, err->what);

  clib_error_free (err);
  return e;
}

static clib_error_t *
ikev2_profile_config_add (vlib_main_t *vm, ikev2_profile_config_t *c)
{
  u8 *name = c->name;
  clib_error_t *err;
  ikev2_config_tunnel_t *t;
  u32 sw_if_index;
  int rv;

  if ((err = ikev2_add_del_profile (vm, name, 1)))
    return err;

  if (c->auth.method && (err = ikev2_auth_config_set (vm, name, &c->auth)))
    return err;
  if (c->ppk.id && (err = ikev2_ppk_config_set (vm, name, &c->ppk)))
    return ikev2_config_error_prefix ("ppk", err);
  if (c->local_id.type && (err = ikev2_id_config_set (vm, name, &c->local_id, 1)))
    return ikev2_config_error_prefix ("local-id", err);
  if (c->remote_id.type && (err = ikev2_id_config_set (vm, name, &c->remote_id, 0)))
    return ikev2_config_error_prefix ("remote-id", err);
  if (!ip_address_is_zero (&c->local_ts.end_addr) &&
      (err = ikev2_ts_config_set (vm, name, &c->local_ts, 1)))
    return ikev2_config_error_prefix ("local-ts", err);
  if (!ip_address_is_zero (&c->remote_ts.end_addr) &&
      (err = ikev2_ts_config_set (vm, name, &c->remote_ts, 0)))
    return ikev2_config_error_prefix ("remote-ts", err);

  if (c->responder.interface)
    {
      if ((err = ikev2_config_sw_if_index (c->responder.interface, &sw_if_index)))
	return err;
      if (c->responder.hostname)
	err = ikev2_set_profile_responder_hostname (vm, name, c->responder.hostname, sw_if_index);
      else
	err = ikev2_set_profile_responder (vm, name, sw_if_index, c->responder.address);
      if (err)
	return err;
    }

  vec_foreach (t, ikev2_config_tunnels)
    {
      if (!vec_is_equal (t->profile, name))
	continue;
      if (t->used)
	return clib_error_return (0, "the profile protects more than one interface");
      t->used = 1;
      if ((err = ikev2_set_profile_tunnel_interface (vm, name, t->sw_if_index)))
	return err;
    }

  if (c->ike.crypto_alg &&
      (err = ikev2_set_profile_ike_transforms (vm, name, c->ike.crypto_alg, c->ike.integ_alg,
					       IKEV2_TRANSFORM_PRF_TYPE_PRF_HMAC_SHA2_256,
					       c->ike.dh, c->ike.key_size)))
    return err;
  if (c->esp.crypto_alg && (err = ikev2_set_profile_esp_transforms (
			      vm, name, c->esp.crypto_alg, c->esp.integ_alg, c->esp.key_size)))
    return err;
  if (c->lifetime.seconds &&
      (err = ikev2_set_profile_sa_lifetime (vm, name, c->lifetime.seconds, c->lifetime.jitter,
					    c->lifetime.handover, c->lifetime.max_bytes)))
    return err;
  if (c->ike_lifetime.seconds && (err = ikev2_set_profile_ike_lifetime (
				    name, c->ike_lifetime.seconds, c->ike_lifetime.jitter)))
    return err;
  if (c->anti_replay_window &&
      (err = ikev2_set_profile_anti_replay_window (name, c->anti_replay_window)))
    return err;
  if (c->udp_encap && (err = ikev2_set_profile_udp_encap (vm, name)))
    return err;
  if (c->vrf)
    {
      u32 table_id = fib_router_vrf_table_id (c->vrf);

      if (table_id == ~0)
	return clib_error_return (0, "%v is not in router.vrfs", c->vrf);
      if ((err = ikev2_set_profile_table (vm, name, table_id)))
	return err;
    }

  if (c->ipsec_over_udp_port != ~0)
    {
      rv = ikev2_set_profile_ipsec_udp_port (vm, name, c->ipsec_over_udp_port, 1);
      if (rv)
	return clib_error_return (0, "failed to set the ipsec-over-udp-port: %U",
				  format_vnet_api_errno, rv);
    }

  if (!c->nat_traversal && (err = ikev2_profile_natt_disable (name)))
    return err;

  if (c->initiate)
    {
      if (!c->responder.interface)
	return clib_error_return (0, "responder is required to initiate");
      return ikev2_initiate_sa_init (vm, name);
    }
  return 0;
}

static clib_error_t *
ikev2_config_apply (vlib_main_t *vm, void *data)
{
  ikev2_config_t *cfg = data;
  ikev2_profile_config_t *c;
  ikev2_config_tunnel_t *t;
  clib_error_t *err;

  if (cfg->local_key)
    {
      u8 *file = format (0, "%v%c", cfg->local_key, 0);

      err = ikev2_set_local_key (vm, file);
      vec_free (file);
      if (err)
	return err;
    }

  if (cfg->local_cert)
    {
      u8 *file = format (0, "%v%c", cfg->local_cert, 0);

      err = ikev2_set_local_cert (vm, file);
      vec_free (file);
      if (err)
	return err;
    }

  if ((err = ikev2_set_liveness_params (cfg->liveness_period, cfg->liveness_max_retries)) ||
      (err = ikev2_set_sleep_interval (cfg->sleep_interval)))
    return err;

  if (!cfg->dpd)
    ikev2_disable_dpd ();

  vec_foreach (c, cfg->profiles)
    if ((err = ikev2_profile_config_add (vm, c)))
      {
	clib_error_t *e = clib_error_return (0, "%v: %v", c->name, err->what);

	clib_error_free (err);
	return e;
      }

  vec_foreach (t, ikev2_config_tunnels)
    if (!t->used)
      return clib_error_return (0, "interface %U is protected by profile %v which does not exist",
				format_vnet_sw_if_index_name, vnet_get_main (), t->sw_if_index,
				t->profile);
  return 0;
}

/* profiles refer to interfaces, so these are created before */
VLIB_YAML_CONFIG (ikev2_config, "ikev2", .fields = ikev2_config_fields,
		  .data_size = sizeof (ikev2_config_t), .handler = ikev2_config_apply,
		  .in_main_loop = 1, .apply_after = (const char *[]) { "interfaces", 0 });
