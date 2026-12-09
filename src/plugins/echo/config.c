/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <echo/echo.h>
#include <vnet/ip/config_types.h>

typedef struct
{
  u16 port;
  u8 n_clones;
  u8 linearize;
  u8 regen_udp_cksum;
  u8 regen_ip_cksum;
} udp_echo_config_t;

static clib_config_field_t udp_echo_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("port", udp_echo_config_t, port, clib_config_type_uint, .min = 1,
		     .help = "UDP destination port of the packets which are echoed"),
  CLIB_CONFIG_VALUE ("clone", udp_echo_config_t, n_clones, clib_config_type_uint, .max = 4,
		     .help = "number of extra copies of each packet"),
  CLIB_CONFIG_VALUE ("linearize", udp_echo_config_t, linearize, clib_config_type_bool,
		     .help = "linearize chained buffers"),
  CLIB_CONFIG_VALUE ("regen-udp-cksum", udp_echo_config_t, regen_udp_cksum, clib_config_type_bool,
		     .help = "regenerate the UDP checksum"),
  CLIB_CONFIG_VALUE ("regen-ip-cksum", udp_echo_config_t, regen_ip_cksum, clib_config_type_bool,
		     .help = "regenerate the IP checksum"));

typedef struct
{
  ip_prefix_t peer;
  u32 send_id, recv_id, alg;
  u8 *secret, *secret_hex;
  u8 exclude_options;
} tcp_echo_config_ao_key_t;

typedef struct
{
  u32 fifo_size;
  u16 port;
  tcp_echo_config_ao_key_t *ao_keys;
} tcp_echo_config_t;

static clib_config_field_t tcp_echo_config_ao_key_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("peer", tcp_echo_config_ao_key_t, peer, vnet_config_type_ip_prefix,
		     .help = "the key is for the peers of the prefix, all if absent"),
  CLIB_CONFIG_VALUE ("send-id", tcp_echo_config_ao_key_t, send_id, clib_config_type_uint,
		     .required = 1, .max = 255, .help = "KeyID of the segments which are sent"),
  CLIB_CONFIG_VALUE ("recv-id", tcp_echo_config_ao_key_t, recv_id, clib_config_type_uint,
		     .required = 1, .max = 255, .help = "KeyID of the segments which are received"),
  CLIB_CONFIG_VALUE ("algorithm", tcp_echo_config_ao_key_t, alg, clib_config_type_enum,
		     .required = 1,
		     .choices =
		       (clib_config_choice_t[]) {
			 { "hmac-sha-1-96", TRANSPORT_AO_ALG_HMAC_SHA1_96 },
			 { "aes-128-cmac-96", TRANSPORT_AO_ALG_AES_128_CMAC_96 },
			 {},
		       },
		     .help = "MAC algorithm, RFC 5926"),
  CLIB_CONFIG_VALUE ("secret", tcp_echo_config_ao_key_t, secret, clib_config_type_string,
		     .help = "the key, secret or secret-hex is needed"),
  CLIB_CONFIG_VALUE ("secret-hex", tcp_echo_config_ao_key_t, secret_hex, clib_config_type_hex,
		     .help = "the key, as hex digits"),
  CLIB_CONFIG_VALUE ("exclude-options", tcp_echo_config_ao_key_t, exclude_options,
		     clib_config_type_bool,
		     .help = "the MAC does not cover the TCP options other than TCP-AO"));

static clib_config_field_t tcp_echo_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("port", tcp_echo_config_t, port, clib_config_type_uint, .min = 1,
		     .help = "TCP port to listen on"),
  CLIB_CONFIG_VALUE ("fifo-size", tcp_echo_config_t, fifo_size, clib_config_type_size, .def = "64K",
		     .min = 4 << 10, .max = 1 << 30,
		     .help = "size of the rx and tx fifo of each session"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("ao-keys", tcp_echo_config_t, ao_keys, tcp_echo_config_ao_key_t,
				tcp_echo_config_ao_key_fields,
				.help = "TCP-AO keys of the sessions, RFC 5925"));

typedef struct
{
  udp_echo_config_t udp;
  tcp_echo_config_t tcp;
} echo_config_t;

static clib_config_field_t echo_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_SECTION ("udp", echo_config_t, udp, udp_echo_config_fields,
		       .help = "UDP echo, swaps the addresses and ports of received packets"),
  CLIB_CONFIG_SECTION ("tcp", echo_config_t, tcp, tcp_echo_config_fields,
		       .help = "TCP echo server, sends back the bytestream of each session"));

static clib_error_t *
tcp_echo_config_enable (vlib_main_t *vm, tcp_echo_config_t *c)
{
  transport_ao_key_t *ao_keys = 0, *key;
  tcp_echo_config_ao_key_t *k;
  clib_error_t *err = 0;

  vec_foreach (k, c->ao_keys)
    {
      u8 *secret = k->secret ? k->secret : k->secret_hex;
      u32 i = k - c->ao_keys;

      if ((k->secret == 0) == (k->secret_hex == 0))
	{
	  err = clib_error_return (0, "TCP-AO key %u: one of secret and secret-hex is needed", i);
	  goto done;
	}

      vec_add2 (ao_keys, key, 1);
      /* an absent peer is a prefix of length 0, it has all peers */
      err = tcp_echo_ao_key_init (key, &k->peer, k->send_id, k->recv_id, k->alg, secret,
				  k->exclude_options);
      if (err)
	goto done;
    }

  err = tcp_echo_enable (vm, c->port, c->fifo_size, ao_keys);

done:
  vec_zero (ao_keys);
  vec_free (ao_keys);
  return err;
}

static clib_error_t *
echo_config_apply (vlib_main_t *vm, void *data)
{
  echo_config_t *c = data;
  clib_error_t *err;

  /* each one is not enabled when its section is not given */
  if (c->udp.port)
    {
      err = udp_echo_enable (vm, c->udp.port, c->udp.n_clones, c->udp.linearize,
			     c->udp.regen_udp_cksum, c->udp.regen_ip_cksum);
      if (err)
	return err;
    }

  if (c->tcp.port)
    return tcp_echo_config_enable (vm, &c->tcp);

  return 0;
}

VLIB_YAML_CONFIG (echo_config, "echo", .fields = echo_config_fields,
		  .data_size = sizeof (echo_config_t), .handler = echo_config_apply,
		  .in_main_loop = 1);
