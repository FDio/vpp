/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <echo/echo.h>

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
  u32 fifo_size;
  u16 port;
} tcp_echo_config_t;

static clib_config_field_t tcp_echo_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("port", tcp_echo_config_t, port, clib_config_type_uint, .min = 1,
		     .help = "TCP port to listen on"),
  CLIB_CONFIG_VALUE ("fifo-size", tcp_echo_config_t, fifo_size, clib_config_type_size, .def = "64K",
		     .min = 4 << 10, .max = 1 << 30,
		     .help = "size of the rx and tx fifo of each session"));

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
    return tcp_echo_enable (vm, c->tcp.port, c->tcp.fifo_size);

  return 0;
}

VLIB_YAML_CONFIG (echo_config, "echo", .fields = echo_config_fields,
		  .data_size = sizeof (echo_config_t), .handler = echo_config_apply,
		  .in_main_loop = 1);
