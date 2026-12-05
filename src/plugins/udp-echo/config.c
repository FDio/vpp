/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <udp-echo/udp_echo.h>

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

static clib_error_t *
udp_echo_config_apply (vlib_main_t *vm, void *data)
{
  udp_echo_config_t *c = data;

  /* not enabled when the section is not given */
  if (c->port == 0)
    return 0;
  return udp_echo_enable (vm, c->port, c->n_clones, c->linearize, c->regen_udp_cksum,
			  c->regen_ip_cksum);
}

VLIB_YAML_CONFIG (udp_echo_config, "udp-echo", .fields = udp_echo_config_fields,
		  .data_size = sizeof (udp_echo_config_t), .handler = udp_echo_config_apply,
		  .in_main_loop = 1);
