/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#include <echo/echo.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vnet/tcp/tcp.h>
#include <vnet/ip/cli_types.h>
#include <vppinfra/format_table.h>
#include <vpp/app/version.h>
#include <vnet/plugin/plugin.h>

udp_echo_main_t udp_echo_main;

clib_error_t *
udp_echo_enable (vlib_main_t *vm, u16 port, u8 n_clones, u8 linearize, u8 regen_udp_cksum,
		 u8 regen_ip_cksum)
{
  udp_echo_main_t *uem = &udp_echo_main;

  if (!uem->enabled || uem->port != port)
    {
      if (udp_is_valid_dst_port (port, 1 /* is_ip4 */))
	return clib_error_return (0, "Port %d is already in use", port);

      /* Port changed, unregister old one */
      if (uem->enabled)
	udp_unregister_dst_port (vm, uem->port, 1 /* is_ip4 */);

      udp_register_dst_port (vm, port, udp_echo_node.index, 1 /* is_ip4 */);
      uem->port = port;
      uem->enabled = 1;
    }

  uem->n_clones = n_clones;
  uem->linearize = linearize;
  uem->regen_udp_cksum = regen_udp_cksum;
  uem->regen_ip_cksum = regen_ip_cksum;
  return 0;
}

static clib_error_t *
udp_echo_enable_disable_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  udp_echo_main_t *uem = &udp_echo_main;
  u32 port = cli_u64 (ctx, "port", 0);

  if (cli_flag (ctx, "disable"))
    {
      if (uem->enabled)
	{
	  udp_unregister_dst_port (vm, uem->port, 1 /* is_ip4 */);
	  uem->enabled = 0;
	}
      return 0;
    }

  if (port == 0)
    return clib_error_return (0, "Please specify a port...");

  return udp_echo_enable (vm, port, cli_u64 (ctx, "clone", uem->n_clones),
			  uem->linearize || cli_flag (ctx, "linearize"),
			  uem->regen_udp_cksum || cli_flag (ctx, "regen-udp-cksum"),
			  uem->regen_ip_cksum || cli_flag (ctx, "regen-ip-cksum"));
}

VLIB_CLI_COMMAND (udp_echo_enable_disable_command, static) = {
  .path = "echo udp",
  .short_help = "Enable or disable the UDP echo node on a destination port",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("port", cli_type_u32, .min = 1, .max = 65535, .excludes = "disable",
		     .help = "UDP destination port, required to enable"),
    CLI_OPT_KEYWORD ("clone", cli_type_u32, .max = 4, .excludes = "disable",
		     .help = "number of extra copies of each packet"),
    CLI_FLAG ("linearize", .excludes = "disable", .help = "linearize chained buffers"),
    CLI_FLAG ("regen-udp-cksum", .excludes = "disable", .help = "regenerate the UDP checksum"),
    CLI_FLAG ("regen-ip-cksum", .excludes = "disable", .help = "regenerate the IP checksum"),
    CLI_FLAG ("disable", .help = "stop echoing")),
  .handler = udp_echo_enable_disable_command_fn,
};

static const cli_choice_t tcp_echo_ao_alg_choices[] = {
  { "hmac-sha-1-96", "HMAC-SHA-1-96, RFC 5926", TRANSPORT_AO_ALG_HMAC_SHA1_96 },
  { "aes-128-cmac-96", "AES-128-CMAC-96, RFC 5926", TRANSPORT_AO_ALG_AES_128_CMAC_96 },
  {},
};

static clib_error_t *
tcp_echo_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u32 port = cli_u64 (ctx, "port", 0);
  transport_ao_key_t *ao_keys = 0, *key;
  cli_value_t *peer, *secret;
  ip_prefix_t prefix = {};
  clib_error_t *err;

  if (cli_flag (ctx, "disable"))
    {
      tcp_echo_disable ();
      return 0;
    }

  if (port == 0)
    return clib_error_return (0, "Please specify a port...");

  if (cli_flag (ctx, "ao-key"))
    {
      peer = cli_get (ctx, "peer");
      secret = cli_get (ctx, "secret");
      if (secret == 0)
	secret = cli_get (ctx, "secret-hex");
      if (secret == 0)
	return clib_error_return (0, "the TCP-AO key needs secret or secret-hex");
      if (peer)
	{
	  ip_address_set (&prefix.addr, peer->prefix.addr, peer->prefix.is_ip6 ? AF_IP6 : AF_IP4);
	  prefix.len = peer->prefix.len;
	}

      vec_add2 (ao_keys, key, 1);
      err = tcp_echo_ao_key_init (key, peer ? &prefix : 0, cli_u64 (ctx, "send-id", 0),
				  cli_u64 (ctx, "recv-id", 0), cli_index (ctx, "algorithm"),
				  secret->str, cli_flag (ctx, "exclude-options"));
      if (err)
	goto done;
    }

  err = tcp_echo_enable (vm, port, cli_u64 (ctx, "fifo-size", TCP_ECHO_DEFAULT_FIFO_SIZE), ao_keys);

done:
  vec_zero (ao_keys);
  vec_free (ao_keys);
  return err;
}

VLIB_CLI_COMMAND (tcp_echo_command, static) = {
  .path = "echo tcp",
  .short_help = "Enable or disable the TCP echo server on a port",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("port", cli_type_u32, .min = 1, .max = 65535, .excludes = "disable",
		     .help = "TCP port to listen on, required to enable"),
    CLI_OPT_KEYWORD ("fifo-size", cli_type_size, .min = 4 << 10, .max = 1 << 30,
		     .excludes = "disable", .help = "size of the rx and tx fifo of each session"),
    CLI_GROUP_REQUIRES (
      "ao-key", "TCP-AO key of the sessions, RFC 5925", "send-id,recv-id,algorithm",
      CLI_OPT_KEYWORD ("peer", cli_type_ip_prefix,
		       .help = "the key is for the peers of the prefix, all if absent"),
      CLI_KEYWORD ("send-id", cli_type_u32, .max = 255,
		   .help = "KeyID of the segments which are sent"),
      CLI_KEYWORD ("recv-id", cli_type_u32, .max = 255,
		   .help = "KeyID of the segments which are received"),
      CLI_KEYWORD ("algorithm", cli_type_enum, .choices = tcp_echo_ao_alg_choices),
      CLI_OPT_KEYWORD ("secret", cli_type_string, .excludes = "secret-hex",
		       .help = "the key, secret or secret-hex is needed"),
      CLI_OPT_KEYWORD ("secret-hex", cli_type_hex, .help = "the key in hex"),
      CLI_FLAG ("exclude-options",
		.help = "the MAC does not cover the TCP options other than TCP-AO")),
    CLI_FLAG ("disable", .help = "stop listening and close all sessions")),
  .handler = tcp_echo_command_fn,
};

static clib_error_t *
show_echo_tcp_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  tcp_echo_main_t *tem = &tcp_echo_main;
  styled_text_t st = {
    .output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN,
    .width = ctx->terminal_width,
  };
  table_t table = {}, *t = &table;
  session_t *s, **sessions = 0;
  session_worker_t *wrk;
  app_worker_t *app_wrk;
  transport_connection_t *tc;
  u32 row = 0;

  if (!tem->enabled)
    {
      vlib_cli_output (vm, "TCP echo is disabled");
      return 0;
    }

  styled_text_add_role (&st, ST_R_HEADING, "TCP echo\n");
  styled_text_add_marked (&st, ST_R_VALUE, "  port %{%u%} fifo-size %{%U%} tcp-ao-keys %{%u%}\n",
			  tem->port, format_memory_size, (uword) tem->fifo_size,
			  vec_len (tem->ao_keys));

  vec_foreach (wrk, session_main.wrk)
    pool_foreach (s, wrk->sessions)
      {
	if (s->session_state == SESSION_STATE_LISTENING ||
	    s->session_state >= SESSION_STATE_TRANSPORT_DELETED)
	  continue;

	app_wrk = app_worker_get_if_valid (s->app_wrk_index);
	if (!app_wrk || app_wrk->app_index != tem->app_index)
	  continue;

	vec_add1 (sessions, s);
      }

  if (vec_len (sessions) == 0)
    {
      styled_text_add (&st, "  no active sessions\n");
      goto done;
    }

  table_add_hdr_row (t, 6, "thread", "local", "remote", "state", "rx-fifo", "tx-fifo");

  vec_foreach_pointer (s, sessions)
    {
      tc = session_get_transport (s);
      table_format_cell (t, row, 0, "%u", s->thread_index);
      table_format_cell (t, row, 1, "%U:%u", format_ip46_address, &tc->lcl_ip, IP46_TYPE_ANY,
			 clib_net_to_host_u16 (tc->lcl_port));
      table_format_cell (t, row, 2, "%U:%u", format_ip46_address, &tc->rmt_ip, IP46_TYPE_ANY,
			 clib_net_to_host_u16 (tc->rmt_port));
      table_format_cell (t, row, 3, "%U", format_tcp_state,
			 tcp_get_connection_from_transport (tc)->state);
      table_format_cell (t, row, 4, "%u", svm_fifo_max_dequeue (s->rx_fifo));
      table_format_cell (t, row, 5, "%u", svm_fifo_max_dequeue (s->tx_fifo));
      for (int col = 1; col < 4; col++)
	table_set_cell_align (t, row, col, TTAA_LEFT);
      row++;
    }

  styled_text_add (&st, "%T\n", format_styled_table, t);

  if (cli_flag (ctx, "verbose"))
    vec_foreach_pointer (s, sessions)
      {
	styled_text_add_role (&st, ST_R_HEADING, "\n[%u:%u]\n", s->thread_index, s->session_index);
	styled_text_add (&st, "%U\n", format_session, s, 2);
      }

done:
  vlib_cli_output (vm, "%U", format_styled_text, &st);
  styled_text_free (&st);
  table_free (t);
  vec_free (sessions);
  return 0;
}

VLIB_CLI_COMMAND (show_echo_tcp_command, static) = {
  .path = "show echo tcp",
  .short_help = "Show the TCP echo server and its active sessions",
  .args = CLI_ARGS (CLI_FLAG ("verbose", .help = "show the transport details of each session")),
  .handler = show_echo_tcp_command_fn,
};

static clib_error_t *
udp_echo_init (vlib_main_t *vm)
{
  udp_echo_main.n_clones = 0;
  return 0;
}

VLIB_INIT_FUNCTION (udp_echo_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "UDP and TCP Echo Plugin",
};
