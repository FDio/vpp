/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Unit test of the DSCP of the segments of a connection */

#include <vnet/tcp/tcp.h>
#include <vnet/tcp/tcp_inlines.h>
#include <unittest/session/test_session_helpers.h>
#include <unittest/tcp/tcp_e2e_helpers.h>
#include <unittest/tcp/tcp_tamper.h>
#include <unittest/tcp/tcp_dscp_test.h>

#define TCP_DSCP_TEST(_cond, _comment, _args...)                                                   \
  ({                                                                                               \
    int _ok = (_cond);                                                                             \
    if (!_ok)                                                                                      \
      fformat (stderr, "FAIL:%d: dscp: " _comment "\n", __LINE__, ##_args);                        \
    _ok;                                                                                           \
  })

static int
tcp_dscp_test_rx_callback (session_t *s __clib_unused)
{
  return 0;
}

int
tcp_test_dscp (vlib_main_t *vm, unformat_input_t *input)
{
  tcp_e2e_params_t params = {
    .name = "dscp",
    .client_addr = 0x3e3e3e01,
    .server_addr = 0x3f3f3f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2420,
    .secret = 2420,
    .client_dscp = IP_DSCP_CS6,
    .server_dscp = IP_DSCP_AF41,
  };
  tcp_tamper_rule_t *client_rule, *server_rule;
  tcp_connection_t *server_tc = 0;
  session_handle_t client_sh, server_sh;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  application_t *app;
  session_t *s;
  int rv = 1;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  tcp_tamper_reset ();

  if (!TCP_DSCP_TEST (tcp_e2e_setup (vm, ctx, &params) == 0, "connection"))
    goto done;

  app = application_get (ctx->client_index);
  app->cb_fns.builtin_app_rx_callback = tcp_dscp_test_rx_callback;
  app = application_get (ctx->server_index);
  app->cb_fns.builtin_app_rx_callback = tcp_dscp_test_rx_callback;
  client_sh = session_handle (ctx->client_s);
  server_sh = session_make_handle (accepted_session_index, accepted_session_thread);

  s = session_get_from_handle (server_sh);
  server_tc = tcp_connection_get (s->connection_index, s->thread_index);
  if (!TCP_DSCP_TEST (ctx->client_tc->c_dscp == IP_DSCP_CS6 && server_tc->c_dscp == IP_DSCP_AF41,
		      "client DSCP %u, server takes the one of the listener %u",
		      ctx->client_tc->c_dscp, server_tc->c_dscp))
    goto done;

  /* the data and the acks of both sides */
  tcp_tamper_watch (ctx->client_tc);
  tcp_tamper_watch (server_tc);
  tcp_tamper_enable (ctx->client_tc);
  tcp_tamper_enable (server_tc);
  if (!TCP_DSCP_TEST (
	tcp_e2e_send (vm, client_sh) == 0 && tcp_e2e_wait_rx (vm, server_sh, 100) == 0 &&
	  tcp_e2e_send (vm, server_sh) == 0 && tcp_e2e_wait_rx (vm, client_sh, 100) == 0,
	"data in both directions"))
    goto done;

  /* the vector of the rules moves when one is added */
  client_rule = tcp_tamper_main.rules;
  server_rule = tcp_tamper_main.rules + 1;
  if (!TCP_DSCP_TEST (client_rule->n_matched > 0 && client_rule->dscps == 1ULL << IP_DSCP_CS6,
		      "client sends %u segments, DSCPs 0x%llx", client_rule->n_matched,
		      client_rule->dscps))
    goto done;
  if (!TCP_DSCP_TEST (server_rule->n_matched > 0 && server_rule->dscps == 1ULL << IP_DSCP_AF41,
		      "server sends %u segments, DSCPs 0x%llx", server_rule->n_matched,
		      server_rule->dscps))
    goto done;

  rv = 0;

done:
  if (ctx->client_tc)
    tcp_tamper_disable (ctx->client_tc);
  if (server_tc)
    tcp_tamper_disable (server_tc);
  tcp_tamper_reset ();
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}
