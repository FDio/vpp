/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#pragma once

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/udp/udp_local.h>
#include <vlib/vlib.h>

typedef struct
{
  ip4_address_t src;
  ip4_address_t dst;
  u16 src_port;
  u16 dst_port;
} udp_echo_trace_t;

format_function_t format_udp_echo_trace;

typedef struct
{
  /* Registered port */
  u16 port;
  u8 enabled;
  u8 n_clones;
  u8 linearize;
  u8 regen_udp_cksum;
  u8 regen_ip_cksum;
} udp_echo_main_t;

extern udp_echo_main_t udp_echo_main;

extern vlib_node_registration_t udp_echo_node;

/* echoes UDP packets to port, also when it is enabled on another port */
clib_error_t *udp_echo_enable (vlib_main_t *vm, u16 port, u8 n_clones, u8 linearize,
			       u8 regen_udp_cksum, u8 regen_ip_cksum);

#define TCP_ECHO_DEFAULT_FIFO_SIZE (64 << 10)

typedef struct
{
  u32 app_index;
  u64 listener_handle;
  u32 fifo_size;
  u16 port;
  u8 enabled;
} tcp_echo_main_t;

extern tcp_echo_main_t tcp_echo_main;

/* listens on port and echoes back the received bytestream, also when it
 * already listens on another port */
clib_error_t *tcp_echo_enable (vlib_main_t *vm, u16 port, u32 fifo_size);
void tcp_echo_disable (void);
