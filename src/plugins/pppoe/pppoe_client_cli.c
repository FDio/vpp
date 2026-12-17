/* SPDX-License-Identifier: Apache-2.0 */
/*
 *------------------------------------------------------------------
 * Copyright (c) 2017 RaydoNetworks.
 *
 * Copyright (c) 2026 Jiajun Liang.
 *------------------------------------------------------------------
 */
/*
 * Modified 2026: consolidated into src/plugins/pppoe and adapted to the
 * in-tree VPP plugin; see PROVENANCE.md.
 */
#include <stdint.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <inttypes.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#ifdef __linux__
#include <net/if_arp.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#endif

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vlib/log.h>
#include <vlib/handoff.h>
#include <vlib/unix/unix.h>
#include <vlib/unix/plugin.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/ip/ip_interface.h>
#include <vnet/interface/cli_types.h>
#include <vnet/ethernet/cli_types.h>
#include <dhcp/dhcp6_ia_na_client_dp.h>
#include <dhcp/dhcp6_pd_client_dp.h>
#include <ppp/packet.h>
#include <pppoe/pppox/ppp_proto.h>
#include <pppoe/pppox/pppox.h>
#include <pppoe/pppoe_client.h>

#include <vppinfra/hash.h>
#include <vppinfra/random.h>
#include <vppinfra/time.h>

#include "pppoe_client_internal.h"

/* Declarative CLI type: a PPPoE client given by pool index or by the name
 * of its access or pppox interface. */
static u8 *
parse_pppoe_client (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  vnet_main_t *vnm = pem->vnet_main;
  unformat_input_t in;
  pppoeclient_t *c;
  u32 sw_if_index, index;
  int ok;

  unformat_init_vector (&in, vec_dup (tok));
  ok = unformat (&in, "%u", &index) && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);
  if (ok && !pool_is_free_index (pem->clients, index))
    {
      v->index = index;
      return 0;
    }

  unformat_init_vector (&in, vec_dup (tok));
  ok = unformat (&in, "%U", unformat_vnet_sw_interface, vnm, &sw_if_index) &&
       unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);
  if (ok)
    {
      pool_foreach (c, pem->clients)
	{
	  if (c->pppox_sw_if_index == sw_if_index || c->sw_if_index == sw_if_index)
	    {
	      v->index = c - pem->clients;
	      return 0;
	    }
	}
      return format (0, "interface '%v' has no PPPoE client", tok);
    }

  return format (0, "unknown PPPoE client '%v'", tok);
}

static void
complete_pppoe_client (const cli_arg_t *a, u8 *prefix, cli_candidate_t **out)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;

  pool_foreach (c, pem->clients)
    {
      u8 *text = format (0, "%u", (u32) (c - pem->clients));

      if (cli_prefix_match ((char *) text, prefix))
	cli_candidate_add (out, (char *) text, "PPPoE client index");
      vec_free (text);
    }
}

CLIB_CLI_TYPE (cli_type_pppoe_client) = {
  .name = "client",
  .help = "PPPoE client index or interface name",
  .parse = parse_pppoe_client,
  .complete = complete_pppoe_client,
};

static const cli_choice_t pppoe_code_choices[] = {
  { "pado", "PADO", PPPOE_PADO },
  { "pads", "PADS", PPPOE_PADS },
  { "padt", "PADT", PPPOE_PADT },
  { 0 },
};

static const cli_choice_t pppoe_disposition_choices[] = {
  { "accepted", "accepted control frame", PPPOECLIENT_CONTROL_DISPOSITION_ACCEPTED },
  { "ignored", "ignored control frame", PPPOECLIENT_CONTROL_DISPOSITION_IGNORED },
  { "error", "control frame with an error", PPPOECLIENT_CONTROL_DISPOSITION_ERROR },
  { "orphan", "control frame without a matching client", PPPOECLIENT_CONTROL_DISPOSITION_ORPHAN },
  { "none", "no disposition", PPPOECLIENT_CONTROL_DISPOSITION_NONE },
  { 0 },
};

static const cli_choice_t pppoe_match_reason_choices[] = {
  { "host-uniq", "matched on Host-Uniq", PPPOECLIENT_CONTROL_MATCH_HOST_UNIQ },
  { "ac-name", "matched on AC-Name", PPPOECLIENT_CONTROL_MATCH_AC_NAME },
  { "service-name", "matched on Service-Name", PPPOECLIENT_CONTROL_MATCH_SERVICE_NAME },
  { "ac-mac", "matched on AC MAC", PPPOECLIENT_CONTROL_MATCH_AC_MAC },
  { "ac+service", "matched on AC-Name and Service-Name", PPPOECLIENT_CONTROL_MATCH_AC_AND_SERVICE },
  { "ac-mac+service", "matched on AC MAC and Service-Name",
    PPPOECLIENT_CONTROL_MATCH_AC_MAC_AND_SERVICE },
  { "cookie", "matched on AC-Cookie", PPPOECLIENT_CONTROL_MATCH_COOKIE },
  { "cookie+service", "matched on AC-Cookie and Service-Name",
    PPPOECLIENT_CONTROL_MATCH_COOKIE_AND_SERVICE },
  { "unique", "only one candidate client", PPPOECLIENT_CONTROL_MATCH_UNIQUE },
  { "session", "matched on session id", PPPOECLIENT_CONTROL_MATCH_SESSION },
  { "any", "no specific match", PPPOECLIENT_CONTROL_MATCH_ANY },
  { "none", "no match", PPPOECLIENT_CONTROL_MATCH_NONE },
  { 0 },
};

static cli_value_t *
pppoeclient_cli_dup_string (cli_ctx_t *ctx, const char *name)
{
  cli_value_t *v = cli_get (ctx, name);
  cli_value_t *d = 0;

  if (!v)
    return 0;
  d = clib_mem_alloc (sizeof (*d));
  clib_memset (d, 0, sizeof (*d));
  d->arg = v->arg;
  d->str = vec_dup (v->str);
  return d;
}

static clib_error_t *
pppoeclient_add_del_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vnet_pppoeclient_add_del_args_t _a, *a = &_a;
  cli_value_t *v;
  cli_value_t *custom_ifname = 0, *ac_name = 0, *service_name = 0;
  cli_value_t *username = 0, *password = 0;
  u32 sw_if_index = cli_index (ctx, "interface");
  u32 host_uniq = cli_u64 (ctx, "host-uniq", 0);
  u32 mtu = cli_u64 (ctx, "mtu", 0);
  u32 mru = cli_u64 (ctx, "mru", 0);
  u32 timeout = cli_u64 (ctx, "timeout", 0);
  u32 pppox_sw_if_index = ~0;
  int rv;
  clib_error_t *error = 0;

  if ((v = cli_get (ctx, "sw-if-index")))
    sw_if_index = v->u64;
  if (sw_if_index == ~0)
    return clib_error_return (0, "sw if index not specified");

  custom_ifname = pppoeclient_cli_dup_string (ctx, "name");
  ac_name = pppoeclient_cli_dup_string (ctx, "ac-name");
  service_name = pppoeclient_cli_dup_string (ctx, "service-name");
  username = pppoeclient_cli_dup_string (ctx, "username");
  password = pppoeclient_cli_dup_string (ctx, "password");

  if (custom_ifname)
    pppoeclient_cli_trim_c_string (&custom_ifname->str);
  if (ac_name)
    pppoeclient_cli_trim_c_string (&ac_name->str);
  if (service_name)
    pppoeclient_cli_trim_c_string (&service_name->str);
  if (username)
    pppoeclient_cli_trim_c_string (&username->str);
  if (password)
    pppoeclient_cli_trim_c_string (&password->str);

  if ((username && vec_len (username->str) > 255) || (password && vec_len (password->str) > 255))
    {
      error = clib_error_return (0, "username and password must be <= 255 bytes");
      goto done;
    }

  clib_memset (a, 0, sizeof (*a));

  a->is_add = !cli_flag (ctx, "del");
  a->sw_if_index = sw_if_index;
  a->host_uniq = host_uniq;
  a->custom_ifname = custom_ifname ? custom_ifname->str : 0;
  if (custom_ifname)
    custom_ifname->str = 0;
  a->ac_name_filter = ac_name ? ac_name->str : 0;
  if (ac_name)
    ac_name->str = 0;
  a->service_name = service_name ? service_name->str : 0;
  if (service_name)
    service_name->str = 0;
  a->username = username ? username->str : 0;
  if (username)
    username->str = 0;
  a->password = password ? password->str : 0;
  if (password)
    password->str = 0;
  a->mtu = mtu;
  a->mru = mru;
  a->timeout = timeout;
  a->use_peer_dns = cli_flag (ctx, "use-peer-dns");
  a->add_default_route4 =
    cli_flag (ctx, "add-default-route4") || cli_flag (ctx, "add-default-route");
  a->add_default_route6 =
    cli_flag (ctx, "add-default-route6") || cli_flag (ctx, "add-default-route");

  rv = vnet_pppoeclient_add_del (a, &pppox_sw_if_index);

  switch (rv)
    {
    case 0:
      break;

    case VNET_API_ERROR_TUNNEL_EXIST:
      error = clib_error_return (0, "client already exists...");
      goto done;

    case VNET_API_ERROR_NO_SUCH_ENTRY:
      error = clib_error_return (0, "client does not exist...");
      goto done;

    default:
      error = clib_error_return (0, "vnet_pppoeclient_add_del returned %d", rv);
      goto done;
    }

done:
  if (custom_ifname)
    {
      vec_free (custom_ifname->str);
      clib_mem_free (custom_ifname);
    }
  if (ac_name)
    {
      vec_free (ac_name->str);
      clib_mem_free (ac_name);
    }
  if (service_name)
    {
      vec_free (service_name->str);
      clib_mem_free (service_name);
    }
  if (username)
    {
      if (username->str)
	pppoeclient_mem_zero_explicit (username->str, vec_len (username->str));
      vec_free (username->str);
      clib_mem_free (username);
    }
  if (password)
    {
      if (password->str)
	pppoeclient_mem_zero_explicit (password->str, vec_len (password->str));
      vec_free (password->str);
      clib_mem_free (password);
    }

  return error;
}

/*?
 * Add or delete a PPPoE client.
 *
 * @cliexpar
 * Example of how to create a PPPoE client:
 * @cliexcmd{create pppoe client GigabitEthernet0/0/0 host-uniq 1234}
 * Example of how to delete a PPPoE client:
 * @cliexcmd{create pppoe client sw-if-index 0 host-uniq 1234 del}
 ?*/
VLIB_CLI_COMMAND (create_pppoeclient_command, static) = {
  .path = "create pppoe client",
  .short_help = "create pppoe client <interface>|sw-if-index <nn> host-uniq <nn> "
		"[name <ifname>] [ac-name <name>] [service-name <name>] "
		"[username <user>] [password <pass>] [mtu <n>] [mru <n>] [timeout <n>] "
		"[use-peer-dns] [add-default-route4] [add-default-route6] [del]",
  .args = CLI_ARGS (
    CLI_VALUE ("interface", cli_type_sw_interface, .flags = CLI_F_OPTIONAL,
	       .help = "access interface"),
    CLI_KEYWORD ("host-uniq", cli_type_u32, .help = "host-unique tag identifying the client"),
    CLI_OPT_KEYWORD ("sw-if-index", cli_type_u32, .help = "access interface index"),
    CLI_OPT_KEYWORD ("name", cli_type_string, .help = "name of the created pppox interface"),
    CLI_OPT_KEYWORD ("ac-name", cli_type_string, .help = "access concentrator name filter"),
    CLI_OPT_KEYWORD ("service-name", cli_type_string, .help = "service name to request"),
    CLI_OPT_KEYWORD ("username", cli_type_string, .help = "PAP/CHAP username"),
    CLI_OPT_KEYWORD ("password", cli_type_string, .help = "PAP/CHAP password"),
    CLI_OPT_KEYWORD ("mtu", cli_type_u32, .min = 576, .max = CLIB_U16_MAX, .help = "PPP MTU"),
    CLI_OPT_KEYWORD ("mru", cli_type_u32, .min = 576, .max = CLIB_U16_MAX, .help = "PPP MRU"),
    CLI_OPT_KEYWORD ("timeout", cli_type_u32, .min = 1, .max = 86400,
		     .help = "LCP/authentication timeout in seconds"),
    CLI_FLAG ("use-peer-dns", .help = "install the DNS servers negotiated by IPCP"),
    CLI_FLAG ("add-default-route4", .help = "install an IPv4 default route"),
    CLI_FLAG ("add-default-route6", .help = "install an IPv6 default route"),
    CLI_FLAG ("add-default-route", .help = "install IPv4 and IPv6 default routes"),
    CLI_FLAG ("del", .help = "delete the client")),
  .handler = pppoeclient_add_del_command_fn,
};
static clib_error_t *
pppoeclient_restart_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 client_index = cli_index (ctx, "client");

  if (pool_is_free_index (pem->clients, client_index))
    return clib_error_return (0, "invalid client index %u", client_index);

  pppoeclient_restart_session (client_index);
  vlib_cli_output (vm, "PPPoE client %u restarted", client_index);
  return 0;
}

/*?
 * Restart a PPPoE client session (sends PADT, then re-enters discovery).
 *
 * @cliexpar
 * @cliexcmd{pppoe client restart 0}
 ?*/
VLIB_CLI_COMMAND (pppoeclient_restart_command, static) = {
  .path = "pppoe client restart",
  .short_help = "pppoe client restart <client-index>|<interface>",
  .args = CLI_ARGS (CLI_VALUE ("client", cli_type_pppoe_client,
			       .help = "client index or interface")),
  .handler = pppoeclient_restart_command_fn,
};
static clib_error_t *
pppoeclient_stop_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 client_index = cli_index (ctx, "client");

  if (pool_is_free_index (pem->clients, client_index))
    return clib_error_return (0, "invalid client index %u", client_index);

  pppoeclient_stop_session (client_index);
  vlib_cli_output (vm, "PPPoE client %u stopped", client_index);
  return 0;
}

/*?
 * Stop a PPPoE client session (sends PADT, returns to discovery idle).
 *
 * @cliexpar
 * @cliexcmd{pppoe client stop 0}
 ?*/
VLIB_CLI_COMMAND (pppoeclient_stop_command, static) = {
  .path = "pppoe client stop",
  .short_help = "pppoe client stop <client-index>|<interface>",
  .args = CLI_ARGS (CLI_VALUE ("client", cli_type_pppoe_client,
			       .help = "client index or interface")),
  .handler = pppoeclient_stop_command_fn,
};
static clib_error_t *
pppoeclient_inject_auth_fail_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  u32 client_index = cli_index (ctx, "client");

  if (pool_is_free_index (pem->clients, client_index))
    return clib_error_return (0, "invalid client index %u", client_index);

  /* Testing hook — bypass the race short-circuit so successive CLI invocations
   * step through the backoff ladder without waiting for the cooldown between
   * each injection. This is not the real path a BAS-driven auth failure takes. */
  c = pool_elt_at_index (pem->clients, client_index);
  if (c->state == PPPOE_CLIENT_SESSION)
    pppoeclient_lower_ppp (c);
  c->next_transmit = 0;
  pppoeclient_restart_session_with_reason (client_index, PPPOECLIENT_DISCONNECT_AUTH_FAIL);
  vlib_cli_output (vm, "PPPoE client %u restarted as auth-fail", client_index);
  return 0;
}

/*?
 * Inject a synthetic auth-failure teardown so operators and regressions can
 * exercise the exponential backoff without needing a BAS to reject the link.
 *
 * @cliexpar
 * @cliexcmd{test pppoe client 0 inject-auth-fail}
 ?*/
VLIB_CLI_COMMAND (pppoeclient_inject_auth_fail_command, static) = {
  .path = "test pppoe client inject-auth-fail",
  .short_help = "test pppoe client inject-auth-fail <client-index>|<interface>",
  .args = CLI_ARGS (CLI_VALUE ("client", cli_type_pppoe_client,
			       .help = "client index or interface")),
  .handler = pppoeclient_inject_auth_fail_command_fn,
};
static clib_error_t *
pppoeclient_show_backoff_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  (void) ctx;
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  f64 now = vlib_time_now (vm);
  u32 jitter_permille = (u32) (pem->auth_backoff_jitter_fraction * 1000.0 + 0.5);

  vlib_cli_output (vm, "auth-backoff base %us cap %us jitter-permille %u",
		   (u32) PPPOECLIENT_AUTH_BACKOFF_BASE_SEC, (u32) PPPOECLIENT_AUTH_BACKOFF_CAP_SEC,
		   jitter_permille);

  if (pool_elts (pem->clients) == 0)
    {
      vlib_cli_output (vm, "(no clients)");
      return 0;
    }

  pool_foreach (c, pem->clients)
    {
      f64 scheduled = c->next_transmit;
      /* PPPOECLIENT_NEXT_TRANSMIT_PARKED is the "park in SESSION" sentinel. */
      if (PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED (scheduled))
	vlib_cli_output (vm,
			 "  client %u state %U auth-failures %u reconnects %u "
			 "last-reason %u next-retry parked",
			 (u32) (c - pem->clients), format_pppoe_client_state, c->state,
			 c->consecutive_auth_failures, c->total_reconnects,
			 c->last_disconnect_reason);
      else
	vlib_cli_output (vm,
			 "  client %u state %U auth-failures %u reconnects %u "
			 "last-reason %u next-retry in %.1fs",
			 (u32) (c - pem->clients), format_pppoe_client_state, c->state,
			 c->consecutive_auth_failures, c->total_reconnects,
			 c->last_disconnect_reason, clib_max (0.0, scheduled - now));
    }

  return 0;
}

/*?
 * Dump the exponential-backoff state for each PPPoE client: consecutive
 * auth failures, total reconnects, last disconnect reason, and the time
 * remaining until the next scheduled retransmit.
 *
 * @cliexpar
 * @cliexcmd{show pppoe client backoff}
 ?*/
VLIB_CLI_COMMAND (show_pppoeclient_backoff_command, static) = {
  .path = "show pppoe client backoff",
  .short_help = "show pppoe client backoff",
  .handler = pppoeclient_show_backoff_command_fn,
};
/* Shared helper for the F7 convenience show CLIs.  Returns 1 iff the
 * pppox plugin symbol resolved and the client's LCP runtime could be read
 * into *rt; 0 means the caller should skip this client. */
static u8
pppoeclient_cli_get_ppp_runtime (pppoeclient_t *c, pppox_ppp_debug_runtime_t *rt)
{
  clib_memset (rt, 0, sizeof (*rt));
  if (c->pppox_sw_if_index == ~0)
    return 0;
  return pppox_get_ppp_debug_runtime (c->pppox_sw_if_index, rt);
}

static clib_error_t *
pppoeclient_show_mtu_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  (void) ctx;
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;

  if (pool_elts (pem->clients) == 0)
    {
      vlib_cli_output (vm, "(no clients)");
      return 0;
    }

  pool_foreach (c, pem->clients)
    {
      pppox_ppp_debug_runtime_t rt;
      u8 have_rt = pppoeclient_cli_get_ppp_runtime (c, &rt);
      if (have_rt && (rt.negotiated_mtu || rt.negotiated_mru))
	vlib_cli_output (vm, "  client %u %U configured mtu %u mru %u negotiated tx %u rx %u",
			 (u32) (c - pem->clients), format_pppoe_client_state, c->state, c->mtu,
			 c->mru, rt.negotiated_mtu, rt.negotiated_mru);
      else
	vlib_cli_output (vm, "  client %u %U configured mtu %u mru %u negotiated <pending>",
			 (u32) (c - pem->clients), format_pppoe_client_state, c->state, c->mtu,
			 c->mru);
    }
  return 0;
}

/*?
 * Print one line per client with configured and LCP-negotiated MTU/MRU.
 * Useful to spot BAS peers that clamp MTU below the operator-requested
 * value without trawling through @c show pppoe client detail.
 *
 * @cliexpar
 * @cliexcmd{show pppoe client mtu}
 ?*/
VLIB_CLI_COMMAND (show_pppoeclient_mtu_command, static) = {
  .path = "show pppoe client mtu",
  .short_help = "show pppoe client mtu",
  .handler = pppoeclient_show_mtu_command_fn,
};
static clib_error_t *
pppoeclient_show_dns_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  (void) ctx;
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;

  if (pool_elts (pem->clients) == 0)
    {
      vlib_cli_output (vm, "(no clients)");
      return 0;
    }

  pool_foreach (c, pem->clients)
    {
      pppox_ppp_debug_runtime_t rt;
      u8 have_rt = pppoeclient_cli_get_ppp_runtime (c, &rt);
      if (have_rt && (rt.negotiated_dns1 || rt.negotiated_dns2))
	vlib_cli_output (vm, "  client %u %U dns1 %U dns2 %U", (u32) (c - pem->clients),
			 format_pppoe_client_state, c->state, format_ip4_address,
			 &rt.negotiated_dns1, format_ip4_address, &rt.negotiated_dns2);
      else
	vlib_cli_output (vm, "  client %u %U dns <pending>", (u32) (c - pem->clients),
			 format_pppoe_client_state, c->state);
    }
  return 0;
}

/*?
 * Print one line per client with the IPCP-negotiated DNS servers.
 * Returns <pending> when the client has not reached an OPENED IPCP yet.
 *
 * @cliexpar
 * @cliexcmd{show pppoe client dns}
 ?*/
VLIB_CLI_COMMAND (show_pppoeclient_dns_command, static) = {
  .path = "show pppoe client dns",
  .short_help = "show pppoe client dns",
  .handler = pppoeclient_show_dns_command_fn,
};
static clib_error_t *
pppoeclient_show_session_time_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  (void) ctx;
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  f64 now = vlib_time_now (vm);

  if (pool_elts (pem->clients) == 0)
    {
      vlib_cli_output (vm, "(no clients)");
      return 0;
    }

  pool_foreach (c, pem->clients)
    {
      u64 total = c->total_session_seconds;
      u32 last = c->last_session_duration_seconds;
      if (c->state == PPPOE_CLIENT_SESSION && c->session_start_time > 0)
	{
	  u32 secs = (u32) (now - c->session_start_time);
	  vlib_cli_output (
	    vm, "  client %u %U current %uh %um %us last %us total %llus reconnects %u",
	    (u32) (c - pem->clients), format_pppoe_client_state, c->state, secs / 3600,
	    (secs % 3600) / 60, secs % 60, last, total, c->total_reconnects);
	}
      else
	vlib_cli_output (
	  vm, "  client %u %U current <not-in-session> last %us total %llus reconnects %u",
	  (u32) (c - pem->clients), format_pppoe_client_state, c->state, last, total,
	  c->total_reconnects);
    }
  return 0;
}

/*?
 * Print one line per client with the current session uptime.  Clients
 * not in the SESSION state report <not-in-session>.
 *
 * @cliexpar
 * @cliexcmd{show pppoe client session-time}
 ?*/
VLIB_CLI_COMMAND (show_pppoeclient_session_time_command, static) = {
  .path = "show pppoe client session-time",
  .short_help = "show pppoe client session-time",
  .handler = pppoeclient_show_session_time_command_fn,
};
static clib_error_t *
pppoeclient_clear_backoff_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  u32 client_index = cli_index (ctx, "client");
  u8 all = cli_flag (ctx, "all");
  u8 immediate = cli_flag (ctx, "immediate");
  f64 now;

  if (!all && client_index == ~0)
    return clib_error_return (0, "please specify client index or 'all'");

  now = vlib_time_now (vm);

  if (all)
    {
      u32 cleared = 0, rescheduled = 0;
      pool_foreach (c, pem->clients)
	{
	  if (c->consecutive_auth_failures != 0)
	    {
	      c->consecutive_auth_failures = 0;
	      cleared++;
	    }
	  if (immediate && c->state == PPPOE_CLIENT_DISCOVERY && c->next_transmit > now &&
	      !PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED (c->next_transmit))
	    {
	      pppoeclient_schedule_discovery (c, now);
	      rescheduled++;
	    }
	}
      if (immediate)
	vlib_cli_output (vm, "cleared backoff on %u client(s), rescheduled %u", cleared,
			 rescheduled);
      else
	vlib_cli_output (vm, "cleared backoff on %u client(s)", cleared);
      return 0;
    }

  if (pool_is_free_index (pem->clients, client_index))
    return clib_error_return (0, "invalid client index %u", client_index);

  c = pool_elt_at_index (pem->clients, client_index);
  c->consecutive_auth_failures = 0;

  if (immediate && c->state == PPPOE_CLIENT_DISCOVERY && c->next_transmit > now &&
      !PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED (c->next_transmit))
    {
      pppoeclient_schedule_discovery (c, now);
      vlib_cli_output (vm, "client %u backoff cleared and discovery rescheduled", client_index);
    }
  else
    {
      vlib_cli_output (vm, "client %u backoff cleared", client_index);
    }
  return 0;
}

/*?
 * Reset the consecutive-auth-failure counter for one client or every
 * client. Useful after flipping a BAS-side configuration so the next
 * reconnect doesn't wait out the previously-accumulated backoff.
 *
 * With @c immediate, clients currently waiting in DISCOVERY backoff also
 * have their next transmit brought forward to now so the dialer retries
 * right away instead of serving out the remaining cooldown.  Parked
 * clients (admin-disabled, host_uniq-unbound) are not disturbed.
 *
 * @cliexpar
 * @cliexcmd{clear pppoe client backoff 0}
 * @cliexcmd{clear pppoe client backoff all}
 * @cliexcmd{clear pppoe client backoff 0 immediate}
 ?*/
VLIB_CLI_COMMAND (clear_pppoeclient_backoff_command, static) = {
  .path = "clear pppoe client backoff",
  .short_help = "clear pppoe client backoff {<client-index>|<interface>|all} [immediate]",
  .args = CLI_ARGS (CLI_VALUE ("client", cli_type_pppoe_client, .flags = CLI_F_OPTIONAL,
			       .help = "client index or interface"),
		    CLI_FLAG ("all", .help = "clear every client"),
		    CLI_FLAG ("immediate",
			      .help = "also bring the next discovery transmit forward")),
  .handler = pppoeclient_clear_backoff_command_fn,
};
static clib_error_t *
pppoeclient_set_backoff_jitter_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  cli_value_t *v = cli_get (ctx, "fraction");
  f64 fraction = v ? v->f64 : -1.0;

  if (fraction < 0.0 || fraction > 0.5)
    return clib_error_return (0, "fraction must be in [0, 0.5]");

  pem->auth_backoff_jitter_fraction = fraction;
  vlib_cli_output (vm, "auth-backoff jitter-permille set to %u", (u32) (fraction * 1000.0 + 0.5));
  return 0;
}

/*?
 * Set the +/- jitter fraction applied to each auth-fail backoff cooldown.
 * 0 (the default) keeps the schedule deterministic, 0.1 spreads each
 * cooldown by +/- 10 percent so a fleet of clients kicked by the same BAS
 * doesn't retry in lockstep.
 *
 * @cliexpar
 * @cliexcmd{set pppoe client backoff-jitter 0.1}
 ?*/
VLIB_CLI_COMMAND (set_pppoeclient_backoff_jitter_command, static) = {
  .path = "set pppoe client backoff-jitter",
  .short_help = "set pppoe client backoff-jitter <fraction 0..0.5>",
  .args = CLI_ARGS (CLI_VALUE ("fraction", cli_type_f64,
			       .help = "jitter fraction between 0 and 0.5")),
  .handler = pppoeclient_set_backoff_jitter_command_fn,
};

static clib_error_t *
show_pppoeclient_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  (void) ctx;
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *t;

  if (pool_elts (pem->clients) == 0)
    vlib_cli_output (vm, "No pppoe clients configured...");

  pool_foreach (t, pem->clients)
    {
      vlib_cli_output (vm, "%U", format_pppoe_client, t);
    };

  return 0;
}
/*?
 * Display detailed PPPoE client entries.
 *
 * @cliexpar
 * Example of how to display detailed PPPoE client entries:
 * @cliexstart{show pppoe client}
 * [0] host_uniq sw-if-index 0 status ???
 * @cliexend
 ?*/
VLIB_CLI_COMMAND (show_pppoeclient_command, static) = {
  .path = "show pppoe client",
  .short_help = "show pppoe client",
  .handler = show_pppoeclient_command_fn,
};
static clib_error_t *
show_pppoeclient_detail_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  (void) ctx;
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *t;

  if (pool_elts (pem->clients) == 0)
    {
      vlib_cli_output (vm, "No pppoe clients configured...");
      return 0;
    }

  pool_foreach (t, pem->clients)
    {
      show_pppoeclient_detail_one (vm, t);
    }

  return 0;
}

/*?
 * Display detailed client-side PPPoE session state.
 *
 * @cliexpar
 * Example of how to display PPPoE client-side session details:
 * @cliexstart{show pppoe client detail}
 * [0] sw-if-index 1 (TenGigabitEthernet...) host-uniq 1234
 *     client-state PPPOE_CLIENT_SESSION session-id 4660 ac-mac aa:bb:cc:dd:ee:ff
 *     pppox-sw-if-index 2 (pppox0) pppox-unit 0 session-allocated 1
 * @cliexend
 ?*/
VLIB_CLI_COMMAND (show_pppoeclient_detail_command, static) = {
  .path = "show pppoe client detail",
  .short_help = "show pppoe client detail",
  .handler = show_pppoeclient_detail_command_fn,
};
static clib_error_t *
show_pppoeclient_debug_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *t;
  pppoeclient_history_cli_filter_t filter = { 0 };
  u32 client_index = cli_index (ctx, "client");
  u8 show_orphan_only = cli_flag (ctx, "orphan");
  cli_value_t *v;

  if ((v = cli_get (ctx, "max-events")))
    filter.max_events = v->u64;
  if ((v = cli_get (ctx, "code")))
    {
      filter.code = v->u64;
      filter.filter_code = 1;
    }
  filter.parse_errors_only = cli_flag (ctx, "parse-errors-only");
  if ((v = cli_get (ctx, "disposition")))
    {
      filter.disposition = v->u64;
      filter.filter_disposition = 1;
    }
  if ((v = cli_get (ctx, "match-reason")))
    {
      filter.match_reason = v->u64;
      filter.filter_match_reason = 1;
    }

  if (show_orphan_only && client_index != ~0)
    return clib_error_return (0, "please specify either a client index or `orphan`, not both");

  if (pool_elts (pem->clients) == 0)
    {
      if (!show_orphan_only && pem->orphan_control_history_count == 0)
	{
	  vlib_cli_output (vm, "No pppoe clients configured...");
	  return 0;
	}
    }

  if (show_orphan_only)
    {
      show_pppoeclient_orphan_control_history_filtered (vm, &filter);
      return 0;
    }

  if (client_index != ~0)
    {
      if (pool_is_free_index (pem->clients, client_index))
	return clib_error_return (0, "invalid client index");
      if (pppoeclient_history_cli_filter_active (&filter))
	show_pppoeclient_debug_one (vm, pool_elt_at_index (pem->clients, client_index), &filter);
      else
	show_pppoeclient_debug_one (vm, pool_elt_at_index (pem->clients, client_index), 0);
      return 0;
    }

  pool_foreach (t, pem->clients)
    {
      if (pppoeclient_history_cli_filter_active (&filter))
	show_pppoeclient_debug_one (vm, t, &filter);
      else
	show_pppoeclient_debug_one (vm, t, 0);
    }

  if (pem->orphan_control_history_count)
    {
      if (pppoeclient_history_cli_filter_active (&filter))
	show_pppoeclient_orphan_control_history_filtered (vm, &filter);
      else
	show_pppoeclient_orphan_control_history (vm);
    }

  return 0;
}

VLIB_CLI_COMMAND (show_pppoeclient_debug_command, static) = {
  .path = "show pppoe client debug",
  .short_help = "show pppoe client debug [<client-index>|<interface>|orphan] [code pado|pads|padt] "
		"[parse-errors-only] [disposition <d>] [match-reason <r>]",
  .args = CLI_ARGS (
    CLI_VALUE ("client", cli_type_pppoe_client, .flags = CLI_F_OPTIONAL,
	       .help = "client index or interface"),
    CLI_FLAG ("orphan", .help = "show control frames without a matching client"),
    CLI_OPT_KEYWORD ("max-events", cli_type_u32, .max = 256, .help = "number of events to show"),
    CLI_OPT_KEYWORD ("code", cli_type_enum, .choices = pppoe_code_choices,
		     .help = "filter on the PPPoE code"),
    CLI_FLAG ("parse-errors-only", .help = "only show parse errors"),
    CLI_OPT_KEYWORD ("disposition", cli_type_enum, .choices = pppoe_disposition_choices,
		     .help = "filter on the disposition"),
    CLI_OPT_KEYWORD ("match-reason", cli_type_enum, .choices = pppoe_match_reason_choices,
		     .help = "filter on the match reason")),
  .handler = show_pppoeclient_debug_command_fn,
};
static clib_error_t *
show_pppoeclient_summary_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *t;
  pppoeclient_history_cli_filter_t filter = { 0 };
  u32 client_index = cli_index (ctx, "client");
  u8 show_orphan_only = cli_flag (ctx, "orphan");
  cli_value_t *v;

  if ((v = cli_get (ctx, "max-events")))
    filter.max_events = v->u64;
  if ((v = cli_get (ctx, "code")))
    {
      filter.code = v->u64;
      filter.filter_code = 1;
    }
  filter.parse_errors_only = cli_flag (ctx, "parse-errors-only");
  if ((v = cli_get (ctx, "disposition")))
    {
      filter.disposition = v->u64;
      filter.filter_disposition = 1;
    }
  if ((v = cli_get (ctx, "match-reason")))
    {
      filter.match_reason = v->u64;
      filter.filter_match_reason = 1;
    }

  if (show_orphan_only && client_index != ~0)
    return clib_error_return (0, "please specify either a client index or `orphan`, not both");

  if (show_orphan_only)
    {
      show_pppoeclient_orphan_control_summary_filtered (vm, &filter);
      return 0;
    }

  if (client_index != ~0)
    {
      if (pool_is_free_index (pem->clients, client_index))
	return clib_error_return (0, "invalid client index");
      show_pppoeclient_summary_filtered_one (vm, pool_elt_at_index (pem->clients, client_index),
					     &filter);
      return 0;
    }

  if (pool_elts (pem->clients) == 0)
    vlib_cli_output (vm, "No pppoe clients configured...");

  pool_foreach (t, pem->clients)
    {
      show_pppoeclient_summary_filtered_one (vm, t, &filter);
    }

  if (pem->orphan_control_history_count)
    show_pppoeclient_orphan_control_summary_filtered (vm, &filter);

  return 0;
}

VLIB_CLI_COMMAND (show_pppoeclient_summary_command, static) = {
  .path = "show pppoe client summary",
  .short_help = "show pppoe client summary [<client-index>|<interface>|orphan] [max-events <n>] "
		"[code pado|pads|padt] [parse-errors-only] [disposition <d>] [match-reason <r>]",
  .args = CLI_ARGS (
    CLI_VALUE ("client", cli_type_pppoe_client, .flags = CLI_F_OPTIONAL,
	       .help = "client index or interface"),
    CLI_FLAG ("orphan", .help = "show control frames without a matching client"),
    CLI_OPT_KEYWORD ("max-events", cli_type_u32, .max = 256, .help = "number of events to show"),
    CLI_OPT_KEYWORD ("code", cli_type_enum, .choices = pppoe_code_choices,
		     .help = "filter on the PPPoE code"),
    CLI_FLAG ("parse-errors-only", .help = "only show parse errors"),
    CLI_OPT_KEYWORD ("disposition", cli_type_enum, .choices = pppoe_disposition_choices,
		     .help = "filter on the disposition"),
    CLI_OPT_KEYWORD ("match-reason", cli_type_enum, .choices = pppoe_match_reason_choices,
		     .help = "filter on the match reason")),
  .handler = show_pppoeclient_summary_command_fn,
};
static clib_error_t *
show_pppoeclient_history_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *t;
  pppoeclient_history_cli_filter_t filter = { 0 };
  u32 client_index = cli_index (ctx, "client");
  u8 show_orphan_only = cli_flag (ctx, "orphan");
  cli_value_t *v;

  if ((v = cli_get (ctx, "max-events")))
    filter.max_events = v->u64;
  if ((v = cli_get (ctx, "code")))
    {
      filter.code = v->u64;
      filter.filter_code = 1;
    }
  filter.parse_errors_only = cli_flag (ctx, "parse-errors-only");
  if ((v = cli_get (ctx, "disposition")))
    {
      filter.disposition = v->u64;
      filter.filter_disposition = 1;
    }
  if ((v = cli_get (ctx, "match-reason")))
    {
      filter.match_reason = v->u64;
      filter.filter_match_reason = 1;
    }

  if (show_orphan_only && client_index != ~0)
    return clib_error_return (0, "please specify either a client index or `orphan`, not both");

  if (show_orphan_only)
    {
      show_pppoeclient_orphan_control_history_filtered (vm, &filter);
      return 0;
    }

  if (client_index != ~0)
    {
      if (pool_is_free_index (pem->clients, client_index))
	return clib_error_return (0, "invalid client index");
      show_pppoeclient_history_filtered_one (vm, pool_elt_at_index (pem->clients, client_index),
					     &filter);
      return 0;
    }

  if (pool_elts (pem->clients) == 0)
    vlib_cli_output (vm, "No pppoe clients configured...");

  pool_foreach (t, pem->clients)
    {
      show_pppoeclient_history_filtered_one (vm, t, &filter);
    }

  if (pem->orphan_control_history_count)
    show_pppoeclient_orphan_control_history_filtered (vm, &filter);

  return 0;
}

VLIB_CLI_COMMAND (show_pppoeclient_history_command, static) = {
  .path = "show pppoe client history",
  .short_help = "show pppoe client history [<client-index>|<interface>|orphan] [max-events <n>] "
		"[code pado|pads|padt] [parse-errors-only] [disposition <d>] [match-reason <r>]",
  .args = CLI_ARGS (
    CLI_VALUE ("client", cli_type_pppoe_client, .flags = CLI_F_OPTIONAL,
	       .help = "client index or interface"),
    CLI_FLAG ("orphan", .help = "show control frames without a matching client"),
    CLI_OPT_KEYWORD ("max-events", cli_type_u32, .max = 256, .help = "number of events to show"),
    CLI_OPT_KEYWORD ("code", cli_type_enum, .choices = pppoe_code_choices,
		     .help = "filter on the PPPoE code"),
    CLI_FLAG ("parse-errors-only", .help = "only show parse errors"),
    CLI_OPT_KEYWORD ("disposition", cli_type_enum, .choices = pppoe_disposition_choices,
		     .help = "filter on the disposition"),
    CLI_OPT_KEYWORD ("match-reason", cli_type_enum, .choices = pppoe_match_reason_choices,
		     .help = "filter on the match reason")),
  .handler = show_pppoeclient_history_command_fn,
};
static clib_error_t *
clear_pppoeclient_history_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  u32 client_index = cli_index (ctx, "client");
  u8 clear_orphan = cli_flag (ctx, "orphan");
  u8 clear_all = cli_flag (ctx, "all");
  u32 cleared_clients = 0;
  pppoeclient_t *c;

  if ((clear_orphan + clear_all + (client_index != ~0)) != 1)
    return clib_error_return (0, "please specify exactly one of: <client-index>, orphan, all");

  if (clear_all)
    {
      pool_foreach (c, pem->clients)
	{
	  pppoeclient_clear_control_history (c->control_history, &c->control_history_count,
					     &c->control_history_next);
	  cleared_clients++;
	}
      pppoeclient_clear_control_history (pem->orphan_control_history,
					 &pem->orphan_control_history_count,
					 &pem->orphan_control_history_next);
      vlib_cli_output (vm, "Cleared PPPoE control history for %u clients and orphan history",
		       cleared_clients);
      return 0;
    }

  if (clear_orphan)
    {
      pppoeclient_clear_control_history (pem->orphan_control_history,
					 &pem->orphan_control_history_count,
					 &pem->orphan_control_history_next);
      vlib_cli_output (vm, "Cleared PPPoE orphan control history");
      return 0;
    }

  if (pool_is_free_index (pem->clients, client_index))
    return clib_error_return (0, "invalid client index");

  c = pool_elt_at_index (pem->clients, client_index);
  pppoeclient_clear_control_history (c->control_history, &c->control_history_count,
				     &c->control_history_next);
  vlib_cli_output (vm, "Cleared PPPoE control history for client %u", client_index);
  return 0;
}

VLIB_CLI_COMMAND (clear_pppoeclient_history_command, static) = {
  .path = "clear pppoe client history",
  .short_help = "clear pppoe client history <client-index>|<interface>|orphan|all",
  .args = CLI_ARGS (CLI_VALUE ("client", cli_type_pppoe_client, .flags = CLI_F_OPTIONAL,
			       .help = "client index or interface"),
		    CLI_FLAG ("orphan", .help = "clear the orphan control history"),
		    CLI_FLAG ("all",
			      .help = "clear the history of every client and the orphan one")),
  .handler = clear_pppoeclient_history_command_fn,
};
static clib_error_t *
set_pppoeclient_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c = 0;
  cli_value_t *ac_name = 0, *service_name = 0, *username = 0, *password = 0;
  u32 client_index = cli_index (ctx, "client");
  u32 mtu = cli_u64 (ctx, "mtu", 0);
  u32 mru = cli_u64 (ctx, "mru", 0);
  u32 timeout = cli_u64 (ctx, "timeout", 0);
  u32 cooldown = cli_u64 (ctx, "cooldown", 0);
  u8 use_peer_dns = cli_flag (ctx, "use-peer-dns");
  u8 no_use_peer_dns = cli_flag (ctx, "no-use-peer-dns");
  u8 add_default_route4 = cli_flag (ctx, "add-default-route4") ||
			  cli_flag (ctx, "add-default-route") || cli_flag (ctx, "use-peer-route");
  u8 no_add_default_route4 =
    cli_flag (ctx, "no-add-default-route4") || cli_flag (ctx, "no-add-default-route");
  u8 add_default_route6 = cli_flag (ctx, "add-default-route6") ||
			  cli_flag (ctx, "add-default-route") || cli_flag (ctx, "use-peer-route");
  u8 no_add_default_route6 =
    cli_flag (ctx, "no-add-default-route6") || cli_flag (ctx, "no-add-default-route");
  u8 clear_ac_name = 0, clear_service_name = 0;
  u8 sync_live_auth = 0, route_or_dns_changed = 0;
  int rv;
  clib_error_t *error = 0;

  ac_name = pppoeclient_cli_dup_string (ctx, "ac-name");
  service_name = pppoeclient_cli_dup_string (ctx, "service-name");
  username = pppoeclient_cli_dup_string (ctx, "username");
  password = pppoeclient_cli_dup_string (ctx, "password");

  if (ac_name)
    {
      pppoeclient_cli_trim_c_string (&ac_name->str);
      if (vec_len (ac_name->str) == 3 && memcmp (ac_name->str, "any", 3) == 0)
	{
	  clear_ac_name = 1;
	  vec_free (ac_name->str);
	  ac_name->str = 0;
	}
    }
  if (service_name)
    {
      pppoeclient_cli_trim_c_string (&service_name->str);
      if (vec_len (service_name->str) == 3 && memcmp (service_name->str, "any", 3) == 0)
	{
	  clear_service_name = 1;
	  vec_free (service_name->str);
	  service_name->str = 0;
	}
    }
  if (username)
    pppoeclient_cli_trim_c_string (&username->str);
  if (password)
    pppoeclient_cli_trim_c_string (&password->str);

  if ((username && vec_len (username->str) > 255) || (password && vec_len (password->str) > 255))
    {
      error = clib_error_return (0, "username and password must be <= 255 bytes");
      goto done;
    }

  if ((use_peer_dns && no_use_peer_dns) || (add_default_route4 && no_add_default_route4) ||
      (add_default_route6 && no_add_default_route6))
    {
      error = clib_error_return (0, "conflicting positive and negative route/dns options");
      goto done;
    }

  if (pool_is_free_index (pem->clients, client_index))
    {
      error = clib_error_return (0, "invalid client index");
      goto done;
    }

  c = pool_elt_at_index (pem->clients, client_index);

  if (username)
    {
      if (c->username)
	pppoeclient_mem_zero_explicit (c->username, vec_len (c->username));
      vec_free (c->username);
      c->username = username->str;
      username->str = 0;
      sync_live_auth = 1;
    }
  if (password)
    {
      if (c->password)
	pppoeclient_mem_zero_explicit (c->password, vec_len (c->password));
      vec_free (c->password);
      c->password = password->str;
      password->str = 0;
      sync_live_auth = 1;
    }
  if (service_name && service_name->str)
    {
      vec_free (c->service_name);
      c->service_name = service_name->str;
      service_name->str = 0;
    }
  else if (clear_service_name)
    {
      vec_free (c->service_name);
      c->service_name = 0;
    }
  if (ac_name && ac_name->str)
    {
      vec_free (c->ac_name_filter);
      c->ac_name_filter = ac_name->str;
      ac_name->str = 0;
    }
  else if (clear_ac_name)
    {
      vec_free (c->ac_name_filter);
      c->ac_name_filter = 0;
    }
  if (mtu > 0)
    {
      c->mtu = mtu;
      if (c->pppox_sw_if_index != ~0)
	pppox_set_configured_mtu (c->pppox_sw_if_index, mtu);
    }
  if (mru > 0)
    {
      c->mru = mru;
      /* Propagate to pppox so LCP negotiation requests this MRU. */
      if (c->pppox_sw_if_index != ~0)
	pppox_set_configured_mru (c->pppox_sw_if_index, (u16) mru);
    }
  if (timeout > 0)
    c->timeout = timeout;
  if (cooldown > 0)
    c->rediscovery_cooldown = cooldown;
  if (use_peer_dns)
    {
      c->use_peer_dns = 1;
      route_or_dns_changed = 1;
    }
  else if (no_use_peer_dns)
    {
      c->use_peer_dns = 0;
      route_or_dns_changed = 1;
    }
  if (add_default_route4)
    {
      c->use_peer_route4 = 1;
      route_or_dns_changed = 1;
    }
  else if (no_add_default_route4)
    {
      c->use_peer_route4 = 0;
      route_or_dns_changed = 1;
    }
  if (add_default_route6)
    {
      c->use_peer_route6 = 1;
      route_or_dns_changed = 1;
    }
  else if (no_add_default_route6)
    {
      c->use_peer_route6 = 0;
      route_or_dns_changed = 1;
    }

  rv = sync_pppoe_client_live_default_route4 (c);
  if (rv)
    {
      error =
	clib_error_return (0, "failed to sync live add-default-route4 on pppox sw-if-index %u: %d",
			   c->pppox_sw_if_index, rv);
      goto done;
    }

  rv = sync_pppoe_client_live_default_route6 (c);
  if (rv)
    {
      error =
	clib_error_return (0, "failed to sync live add-default-route6 on pppox sw-if-index %u: %d",
			   c->pppox_sw_if_index, rv);
      goto done;
    }

  rv = sync_pppoe_client_live_use_peer_dns (c);
  if (rv)
    {
      error = clib_error_return (0, "failed to sync live use-peer-dns on pppox sw-if-index %u: %d",
				 c->pppox_sw_if_index, rv);
      goto done;
    }

  if (sync_live_auth)
    {
      rv = sync_pppoe_client_live_auth (c);
      if (rv)
	{
	  error = clib_error_return (0, "failed to sync live auth on pppox sw-if-index %u: %d",
				     c->pppox_sw_if_index, rv);
	  goto done;
	}
    }

  if (route_or_dns_changed)
    vlib_cli_output (vm,
		     "PPPoE client %u updated (route/DNS state synced; active session may need "
		     "reconnect for full effect)",
		     client_index);
  else
    vlib_cli_output (vm, "PPPoE client %u updated", client_index);

done:
  if (ac_name)
    {
      vec_free (ac_name->str);
      clib_mem_free (ac_name);
    }
  if (service_name)
    {
      vec_free (service_name->str);
      clib_mem_free (service_name);
    }
  if (username)
    {
      if (username->str)
	pppoeclient_mem_zero_explicit (username->str, vec_len (username->str));
      vec_free (username->str);
      clib_mem_free (username);
    }
  if (password)
    {
      if (password->str)
	pppoeclient_mem_zero_explicit (password->str, vec_len (password->str));
      vec_free (password->str);
      clib_mem_free (password);
    }
  return error;
}
VLIB_CLI_COMMAND (set_pppoeclient_command, static) = {
  .path = "set pppoe client",
  .short_help = "set pppoe client <client-index>|<interface> "
		"[ac-name <name>|ac-name any] [service-name <name>|service-name any] "
		"[username <user>] [password <pass>] [mtu <n>] [mru <n>] [timeout <n>] "
		"[cooldown <1..300>] "
		"[use-peer-dns | no-use-peer-dns] "
		"[add-default-route | add-default-route4 | add-default-route6 | "
		"no-add-default-route | no-add-default-route4 | no-add-default-route6]",
  .args = CLI_ARGS (
    CLI_VALUE ("client", cli_type_pppoe_client, .help = "client index or interface"),
    CLI_OPT_KEYWORD ("ac-name", cli_type_string,
		     .help = "access concentrator name filter, or 'any'"),
    CLI_OPT_KEYWORD ("service-name", cli_type_string, .help = "service name, or 'any'"),
    CLI_OPT_KEYWORD ("username", cli_type_string, .help = "PAP/CHAP username"),
    CLI_OPT_KEYWORD ("password", cli_type_string, .help = "PAP/CHAP password"),
    CLI_OPT_KEYWORD ("mtu", cli_type_u32, .min = 576, .max = CLIB_U16_MAX, .help = "PPP MTU"),
    CLI_OPT_KEYWORD ("mru", cli_type_u32, .min = 576, .max = CLIB_U16_MAX, .help = "PPP MRU"),
    CLI_OPT_KEYWORD ("timeout", cli_type_u32, .min = 1, .max = 86400,
		     .help = "LCP/authentication timeout in seconds"),
    CLI_OPT_KEYWORD ("cooldown", cli_type_u32, .min = 1, .max = 300,
		     .help = "rediscovery cooldown in seconds"),
    CLI_FLAG ("use-peer-dns", .excludes = "no-use-peer-dns"),
    CLI_FLAG ("no-use-peer-dns", .excludes = "use-peer-dns"),
    CLI_FLAG ("add-default-route", .excludes = "no-add-default-route"),
    CLI_FLAG ("no-add-default-route", .excludes = "add-default-route"),
    CLI_FLAG ("add-default-route4", .excludes = "no-add-default-route4"),
    CLI_FLAG ("no-add-default-route4", .excludes = "add-default-route4"),
    CLI_FLAG ("add-default-route6", .excludes = "no-add-default-route6"),
    CLI_FLAG ("no-add-default-route6", .excludes = "add-default-route6"),
    CLI_FLAG ("use-peer-route")),
  .handler = set_pppoeclient_command_fn,
};
