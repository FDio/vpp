/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Unit test of the minimum TTL of the received segments, GTSM, RFC 5082 */

#include <vnet/tcp/tcp.h>
#include <vnet/tcp/tcp_inlines.h>
#include <unittest/session/test_session_helpers.h>
#include <unittest/tcp/tcp_e2e_helpers.h>
#include <unittest/tcp/tcp_tamper.h>
#include <unittest/tcp/tcp_gtsm_test.h>

#define TCP_GTSM_TEST(_cond, _comment, _args...)                                                   \
  ({                                                                                               \
    int _ok = (_cond);                                                                             \
    if (!_ok)                                                                                      \
      fformat (stderr, "FAIL:%d: gtsm: " _comment "\n", __LINE__, ##_args);                        \
    _ok;                                                                                           \
  })

static int
tcp_gtsm_test_rx_callback (session_t *s __clib_unused)
{
  return 0;
}

static u8
tcp_gtsm_test_min_ttl (tcp_connection_t *tc)
{
  return tc->cfg_flags & TCP_CFG_F_PROTECTED ? tcp_protect_get (tc)->min_ttl : 0;
}

/* the segments of all threads which are dropped for their TTL */
static u64
tcp_gtsm_test_drops (vlib_main_t *vm)
{
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "tcp4-input");
  u64 sum = 0;

  for (u32 i = 0; i < vlib_get_n_threads (); i++)
    sum += vlib_get_main_by_index (i)->error_main.counters[n->error_heap_index + TCP_ERROR_MIN_TTL];
  return sum;
}

/* A TCP-AO cfg with only a minimum TTL protects, one with neither a minimum TTL nor keys, or too
   short for the minimum TTL, is an error */
static int
tcp_gtsm_test_cfgs (void)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  transport_endpoint_cfg_t *tep = (transport_endpoint_cfg_t *) &sep;
  transport_endpt_ext_cfg_t *ext_cfg;
  tcp_protect_t p;
  int ok;

  ext_cfg = session_endpoint_add_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_TCP_AO,
					  sizeof (transport_endpt_tcp_ao_cfg_t));
  ext_cfg->tcp_ao.min_ttl = 255;
  ok = tcp_protect_init (&p, tep, 0 /* is_listen */) == 0 && p.min_ttl == 255 && p.keys == 0;

  ext_cfg->tcp_ao.min_ttl = 0;
  ok = ok && tcp_protect_init (&p, tep, 0 /* is_listen */) == SESSION_E_INVALID;

  ext_cfg->len = 0;
  ok = ok && tcp_protect_init (&p, tep, 0 /* is_listen */) == SESSION_E_INVALID;

  session_endpoint_free_ext_cfgs (&sep);
  return ok;
}

/* A listen of the app with a TCP-AO cfg with neither a minimum TTL nor keys fails, and leaves no
   listener */
static int
tcp_gtsm_test_listen_invalid (u32 app_index, u16 port)
{
  u32 n_conns = pool_elts (tcp_get_worker (0)->connections);
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  vnet_listen_args_t args = {};
  int rv;

  sep.is_ip4 = 1;
  sep.port = port;
  session_endpoint_add_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_TCP_AO,
				sizeof (transport_endpt_tcp_ao_cfg_t));
  args.sep_ext = sep;
  args.app_index = app_index;
  rv = vnet_listen (&args);
  session_endpoint_free_ext_cfgs (&sep);
  return rv == SESSION_E_INVALID && pool_elts (tcp_get_worker (0)->connections) == n_conns;
}

int
tcp_test_gtsm (vlib_main_t *vm, unformat_input_t *input)
{
  tcp_e2e_params_t params = {
    .name = "gtsm",
    .client_addr = 0x3c3c3c01,
    .server_addr = 0x3d3d3d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2410,
    .secret = 2410,
    .client_min_ttl = 255,
    .server_min_ttl = 255,
  };
  session_handle_t client_sh, server_sh;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *server_tc;
  application_t *app;
  session_t *s;
  u64 n_drops;
  int rv = 1;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  if (!TCP_GTSM_TEST (tcp_gtsm_test_cfgs (), "TCP-AO cfgs with and without a minimum TTL"))
    return 1;

  tcp_tamper_reset ();

  /* VPP sends with TTL 255, the minimum lets the handshake through */
  if (!TCP_GTSM_TEST (tcp_e2e_setup (vm, ctx, &params) == 0, "connection with minimum 255"))
    goto done;

  app = application_get (ctx->client_index);
  app->cb_fns.builtin_app_rx_callback = tcp_gtsm_test_rx_callback;
  app = application_get (ctx->server_index);
  app->cb_fns.builtin_app_rx_callback = tcp_gtsm_test_rx_callback;
  client_sh = session_handle (ctx->client_s);
  server_sh = session_make_handle (accepted_session_index, accepted_session_thread);

  if (!TCP_GTSM_TEST (tcp_gtsm_test_listen_invalid (ctx->server_index, params.server_port + 1),
		      "listen with neither a minimum TTL nor keys"))
    goto done;

  s = session_get_from_handle (server_sh);
  server_tc = tcp_connection_get (s->connection_index, s->thread_index);
  if (!TCP_GTSM_TEST (tcp_gtsm_test_min_ttl (ctx->client_tc) == 255 &&
			tcp_gtsm_test_min_ttl (server_tc) == 255,
		      "client minimum %u, server takes the one of the listener %u",
		      tcp_gtsm_test_min_ttl (ctx->client_tc), tcp_gtsm_test_min_ttl (server_tc)))
    goto done;

  if (!TCP_GTSM_TEST (tcp_e2e_send (vm, client_sh) == 0 &&
			tcp_e2e_wait_rx (vm, server_sh, 100) == 0,
		      "data with TTL 255"))
    goto done;

  /* the segments of the client arrive with TTL 254, the server drops them */
  n_drops = tcp_gtsm_test_drops (vm);
  tcp_tamper_set_ttl (ctx->client_tc, 254);
  tcp_tamper_enable (ctx->client_tc);
  if (!TCP_GTSM_TEST (tcp_e2e_send (vm, client_sh) == 0 && tcp_e2e_wait_rx (vm, server_sh, 50) != 0,
		      "no data with TTL 254"))
    goto done;
  if (!TCP_GTSM_TEST (tcp_gtsm_test_drops (vm) > n_drops, "server drops the segments"))
    goto done;

  /* with TTL 255 again, a retransmission arrives */
  tcp_tamper_reset ();
  if (!TCP_GTSM_TEST (
	tcp_e2e_wait_rx (vm, server_sh, tcp_e2e_rxt_wait_iters (ctx->client_tc, 10e-3)) == 0,
	"data after the TTL is 255 again"))
    goto done;

  rv = 0;

done:
  if (ctx->client_tc)
    tcp_tamper_disable (ctx->client_tc);
  tcp_tamper_reset ();
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}
