/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>
#include <wireguard/wireguard.h>
#include <wireguard/wireguard_key.h>
#include <wireguard/wireguard_peer.h>
#include <wireguard/wireguard_if.h>

static u8 *
wg_config_parse_key (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  u8 *s = format (0, "%v%c", text, 0);
  u8 key[NOISE_PUBLIC_KEY_LEN + 1];
  int ok;

  ASSERT (size == NOISE_PUBLIC_KEY_LEN);
  ok = vec_len (text) == NOISE_KEY_LEN_BASE64 - 1 && key_from_base64 (s, vec_len (s), key);
  vec_free (s);

  if (!ok)
    return format (0, "'%v' is not a base64 key of %u bytes", text, NOISE_PUBLIC_KEY_LEN);
  clib_memcpy (dst, key, NOISE_PUBLIC_KEY_LEN);
  return 0;
}

static u8 *
wg_config_format_key (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  u8 key[NOISE_KEY_LEN_BASE64];

  key_to_base64 (src, NOISE_PUBLIC_KEY_LEN, key);
  return format (s, "%s", key);
}

static const clib_config_type_t wg_config_type_key = {
  .name = "wireguard-key",
  .help = "base64 key of 32 bytes",
  .parse = wg_config_parse_key,
  .format = wg_config_format_key,
};

typedef struct
{
  u8 public_key[NOISE_PUBLIC_KEY_LEN];
  u8 preshared_key[NOISE_SYMMETRIC_KEY_LEN];
  ip_address_t endpoint;
  u32 port, persistent_keepalive, table_id;
  ip_prefix_t *allowed_ips;
} wg_peer_config_t;

typedef struct
{
  u8 private_key[NOISE_PUBLIC_KEY_LEN];
  u8 generate_key;
  u32 port;
  ip_address_t src;
  wg_peer_config_t *peers;
} wg_if_config_t;

static clib_config_field_t wg_peer_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("endpoint", wg_peer_config_t, endpoint, vnet_config_type_ip_address,
		     .help = "address of the peer, learned if absent"),
  CLIB_CONFIG_VALUE ("port", wg_peer_config_t, port, clib_config_type_uint, .max = 65535,
		     .help = "UDP port of the peer"),
  CLIB_CONFIG_LIST ("allowed-ips", wg_peer_config_t, allowed_ips, ip_prefix_t,
		    vnet_config_type_ip_prefix, .required = 1,
		    .help = "prefixes routed to and accepted from the peer"),
  CLIB_CONFIG_VALUE ("preshared-key", wg_peer_config_t, preshared_key, wg_config_type_key,
		     .help = "symmetric key shared with the peer"),
  CLIB_CONFIG_VALUE ("persistent-keepalive", wg_peer_config_t, persistent_keepalive,
		     clib_config_type_uint, .max = 65535,
		     .help = "interval of keepalives in seconds, 0 is off"),
  CLIB_CONFIG_VALUE ("table-id", wg_peer_config_t, table_id, clib_config_type_uint,
		     .help = "table of the endpoint"));

static clib_config_field_t wg_if_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("private-key", wg_if_config_t, private_key, wg_config_type_key,
		     .help = "private key of the interface"),
  CLIB_CONFIG_VALUE ("generate-key", wg_if_config_t, generate_key, clib_config_type_bool,
		     .help = "generate the private key"),
  CLIB_CONFIG_VALUE ("listen-port", wg_if_config_t, port, clib_config_type_uint, .required = 1,
		     .max = 65535, .help = "UDP port of the interface"),
  CLIB_CONFIG_VALUE ("src", wg_if_config_t, src, vnet_config_type_ip_address, .required = 1,
		     .help = "source address of the tunnel"),
  CLIB_CONFIG_MAP ("peers", wg_if_config_t, peers, wg_peer_config_t, public_key, wg_config_type_key,
		   wg_peer_config_fields, .help = "peers keyed by their public keys"));

static clib_error_t *
wg_peer_config_add (u32 sw_if_index, wg_peer_config_t *c)
{
  u8 zero_key[NOISE_SYMMETRIC_KEY_LEN] = {};
  fib_prefix_t *allowed_ips = 0, *fp;
  ip_prefix_t *p;
  index_t peer_index;
  int rv;

  vec_foreach (p, c->allowed_ips)
    {
      vec_add2 (allowed_ips, fp, 1);
      ip_prefix_to_fib_prefix (p, fp);
    }

  rv = wg_peer_add (sw_if_index, c->preshared_key,
		    memcmp (c->preshared_key, zero_key, sizeof (zero_key)) != 0, c->public_key,
		    c->table_id, &ip_addr_46 (&c->endpoint), allowed_ips, c->port,
		    c->persistent_keepalive, &peer_index);
  vec_free (allowed_ips);

  if (rv)
    {
      u8 key[NOISE_KEY_LEN_BASE64];

      key_to_base64 (c->public_key, NOISE_PUBLIC_KEY_LEN, key);
      return clib_error_return (0, "failed to add the peer %s: %U", key, format_vnet_api_errno, rv);
    }
  return 0;
}

static clib_error_t *
wg_if_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  wg_if_config_t *c = data;
  u8 private_key[NOISE_PUBLIC_KEY_LEN] = {};
  wg_peer_config_t *peer;
  clib_error_t *err;
  int rv;

  if (c->generate_key)
    curve25519_gen_secret (private_key);
  else if (!memcmp (c->private_key, private_key, sizeof (private_key)))
    return clib_error_return (0, "private-key or generate-key is required");
  else
    clib_memcpy (private_key, c->private_key, sizeof (private_key));

  wg_feature_init (&wg_main);

  rv = wg_if_create (~0, private_key, c->port, &c->src, sw_if_index);
  if (rv)
    return clib_error_return (0, "failed to create the interface: %U", format_vnet_api_errno, rv);

  vec_foreach (peer, c->peers)
    if ((err = wg_peer_config_add (*sw_if_index, peer)))
      return err;
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (wg_if_config_type) = {
  .name = "wireguard",
  .help = "wireguard tunnel",
  .fields = wg_if_config_fields,
  .data_size = sizeof (wg_if_config_t),
  .opaque = wg_if_config_create,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};

typedef struct
{
  u8 async;
} wg_config_t;

static clib_config_field_t wg_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("async", wg_config_t, async, clib_config_type_bool,
		     .help = "encrypt and decrypt with the asynchronous crypto engines, "
			     "e.g. QAT, instead of the synchronous handlers"));

static clib_error_t *
wg_config_apply (vlib_main_t *vm, void *data)
{
  wg_config_t *c = data;

  wg_set_async_mode (c->async);
  return 0;
}

VLIB_YAML_CONFIG (wg_yaml_config, "wireguard", .fields = wg_config_fields,
		  .data_size = sizeof (wg_config_t), .handler = wg_config_apply);
