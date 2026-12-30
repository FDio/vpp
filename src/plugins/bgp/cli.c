/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/ip/cli_types.h>
#include <vnet/interface/cli_types.h>
#include <vppinfra/format_table.h>
#include <math.h>
#include <bgp/evpn.h>
#include <bgp/show.h>

void
bgp_cli_address (cli_value_t *v, ip_address_t *a)
{
  /* the rest of an IPv4 address is copied and compared as well */
  *a = (ip_address_t) {};
  ip_address_set (a, v->prefix.addr, v->prefix.is_ip6 ? AF_IP6 : AF_IP4);
}

static clib_error_t *
bgp_cli_router_id (cli_ctx_t *ctx, ip4_address_t *id)
{
  cli_value_t *v = cli_get (ctx, "router-id");

  if (v->prefix.is_ip6)
    return clib_error_return (0, "the router ID is an IPv4 address");
  clib_memcpy (id, v->prefix.addr, sizeof (*id));
  return 0;
}

static clib_error_t *
set_bgp_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *vrf = cli_get (ctx, "vrf");
  bgp_speaker_config_t cfg = {
    .asn = cli_u64 (ctx, "asn", 0),
    .maximum_paths = cli_u64 (ctx, "maximum-paths", 1),
    .multipath_any_as = cli_flag (ctx, "multipath-any-as"),
    .restart_time = cli_u64 (ctx, "restart-time", BGP_DEFAULT_RESTART_TIME),
    .stale_time = cli_u64 (ctx, "stale-time", BGP_DEFAULT_STALE_TIME),
    .confed_id = cli_u64 (ctx, "confederation-id", 0),
  };
  cli_value_t *cluster_id = cli_get (ctx, "cluster-id"), *v;
  clib_error_t *err;

  cli_foreach (v, ctx, "confederation-peer")
  {
    if (cfg.n_confed_peers == BGP_MAX_CONFED_PEERS)
      return clib_error_return (0, "more than %u confederation peers", BGP_MAX_CONFED_PEERS);
    cfg.confed_peers[cfg.n_confed_peers++] = v->u64;
  }

  err = bgp_cli_router_id (ctx, &cfg.router_id);
  if (err)
    return err;

  if (cluster_id)
    {
      if (cluster_id->prefix.is_ip6)
	return clib_error_return (0, "the cluster ID is an IPv4 address");
      clib_memcpy (&cfg.cluster_id, cluster_id->prefix.addr, sizeof (cfg.cluster_id));
    }

  if (vrf)
    return bgp_vrf_set (vrf->u64, &cfg);
  return bgp_enable (&cfg);
}

VLIB_CLI_COMMAND (set_bgp_command, static) = {
  .path = "set bgp",
  .short_help = "Enable BGP, or set the ASN, router ID and settings of a VRF",
  .args = CLI_ARGS (
    CLI_KEYWORD ("asn", cli_type_u32, .min = 1),
    CLI_KEYWORD ("router-id", cli_type_ip_address, .help = "IPv4 address"),
    CLI_OPT_KEYWORD ("maximum-paths", cli_type_u32, .min = 1, .max = 64,
		     .help = "paths of a route in the FIB, ECMP, 1 if not given"),
    CLI_FLAG ("multipath-any-as",
	      .help = "the eBGP paths which are used together may come from different ASes"),
    CLI_OPT_KEYWORD ("cluster-id", cli_type_ip_address,
		     .help = "IPv4 address, of route reflection, the router ID if "
			     "not given"),
    CLI_OPT_KEYWORD ("restart-time", cli_type_u32, .min = 1, .max = BGP_GR_MAX_RESTART_TIME,
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_RESTART_TIME),
		     .help = "seconds of graceful restart in which the peers keep "
			     "the routes when the session fails"),
    CLI_OPT_KEYWORD ("stale-time", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_STALE_TIME),
		     .help = "seconds in which a peer which restarted sends its "
			     "routes again, its old ones are used until then"),
    CLI_OPT_KEYWORD ("confederation-id", cli_type_u32, .min = 1,
		     .help = "the AS of the confederation, which its outside peers see, "
			     "asn is the member AS, RFC 5065"),
    CLI_OPT_KEYWORD_F ("confederation-peer", cli_type_u32, CLI_F_REPEAT, .min = 1,
		       .requires = "confederation-id",
		       .help = "another member AS of the confederation, repeated for each"),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id of a VRF with its own settings")),
  .handler = set_bgp_command_fn,
};

static clib_error_t *
set_bgp_limits_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_limits_t cfg = {
    .max_routes = {
#define _(f, s, a, sa) [BGP_AF_##f] = cli_u64 (ctx, s, 0),
      foreach_bgp_af
#undef _
    },
    .max_routes_per_vni = cli_u64 (ctx, "routes-per-vni", 0),
    .max_tunnels = cli_u64 (ctx, "tunnels", 0),
    .min_free_memory = cli_u64 (ctx, "min-free-memory", ~0ULL),
  };

  if (cfg.min_free_memory == ~0ULL)
    cfg.min_free_memory = bgp_limits_default_min_free ();
  else
    cfg.min_free_memory <<= 20;
  return bgp_limits_set (&cfg);
}

VLIB_CLI_COMMAND (set_bgp_limits_command, static) = {
  .path = "set bgp limits",
  .short_help = "Limit the routes of all peers, new ones are refused above it. A limit which is "
		"not given has its default, 0 is no limit",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("ipv4-unicast", cli_type_u32, .def = "0", .help = "maximum of IPv4 routes"),
    CLI_OPT_KEYWORD ("ipv6-unicast", cli_type_u32, .def = "0", .help = "maximum of IPv6 routes"),
    CLI_OPT_KEYWORD ("l2vpn-evpn", cli_type_u32,
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_MAX_EVPN_ROUTES),
		     .help = "maximum of EVPN routes"),
    CLI_OPT_KEYWORD ("routes-per-vni", cli_type_u32,
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_MAX_VNI_ROUTES),
		     .help = "maximum of EVPN routes with the same VNI"),
    CLI_OPT_KEYWORD ("tunnels", cli_type_u32, .def = CLIB_STRINGIFY (BGP_DEFAULT_MAX_TUNNELS),
		     .help = "maximum of VXLAN tunnels of EVPN"),
    CLI_OPT_KEYWORD ("min-free-memory", cli_type_u32,
		     .help = "MB of the main heap which stay free, 64 or an eighth of a small "
			     "heap if not given")),
  .handler = set_bgp_limits_command_fn,
};

static clib_error_t *
delete_bgp_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *vrf = cli_get (ctx, "vrf");

  if (vrf)
    return bgp_vrf_del (vrf->u64);
  bgp_disable ();
  return 0;
}

VLIB_CLI_COMMAND (delete_bgp_command, static) = {
  .path = "delete bgp",
  .short_help = "Disable BGP, or remove the own ASN and router ID of a VRF",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id")),
  .handler = delete_bgp_command_fn,
};

static const cli_choice_t bgp_cli_afs[] = {
#define _(f, s, afi, safi) { s, 0, BGP_AF_##f },
  foreach_bgp_af
#undef _
  {},
};

static const cli_choice_t bgp_cli_graceful_restart[] = {
  { "enable", "advertise graceful restart, keep the routes when the session fails", 0 },
  { "disable", "the routes go away with the session", 1 },
  {},
};

static const cli_choice_t bgp_cli_add_path[] = {
  { "receive", "the peer may send more paths of a network", BGP_ADD_PATH_RECEIVE },
  { "send", "all the usable paths of a network go to the peer", BGP_ADD_PATH_SEND },
  { "both", "both directions", BGP_ADD_PATH_RECEIVE | BGP_ADD_PATH_SEND },
  {},
};

static const cli_choice_t bgp_cli_first_as_check[] = {
  { "enable", "the path has to begin with the AS of the peer", 0 },
  { "disable", "it does not have to, e.g. of a route server", 1 },
  {},
};

static const cli_choice_t bgp_cli_remove_private_as[] = {
  { "only-private", "those of a path which has no others", BGP_REMOVE_PRIVATE_AS_ONLY },
  { "all", "those of every path", BGP_REMOVE_PRIVATE_AS_ALL },
  {},
};

static const cli_choice_t bgp_cli_key_algs[] = {
  { "hmac-sha-1-96", "TCP-AO HMAC-SHA-1-96, RFC 5926", TRANSPORT_AO_ALG_HMAC_SHA1_96 },
  { "aes-128-cmac-96", "TCP-AO AES-128-CMAC-96, RFC 5926", TRANSPORT_AO_ALG_AES_128_CMAC_96 },
  { "tcp-md5", "TCP MD5 signature, RFC 2385", TRANSPORT_AO_ALG_TCP_MD5 },
  {},
};

/* the value of the keyword name of the key group, 0 if it is not given.
   The values of a group have its index + 1 as their group. */
static cli_value_t *
bgp_cli_key_get (cli_ctx_t *ctx, cli_value_t *key, const char *name)
{
  cli_value_t *v;

  vec_foreach (v, ctx->values)
    if (v->group == key - ctx->values + 1 && strcmp (v->arg->name, name) == 0)
      return v;
  return 0;
}

/* adds the key of the key group key to keys */
static clib_error_t *
bgp_cli_key (cli_ctx_t *ctx, cli_value_t *key, transport_ao_key_t **keys)
{
  cli_value_t *secret = bgp_cli_key_get (ctx, key, "secret");
  cli_value_t *send_id = bgp_cli_key_get (ctx, key, "send-id");
  cli_value_t *recv_id = bgp_cli_key_get (ctx, key, "recv-id");
  transport_ao_key_t *k;

  if (secret == 0)
    secret = bgp_cli_key_get (ctx, key, "secret-hex");
  if (secret == 0)
    return clib_error_return (0, "the key needs secret or secret-hex");

  vec_add2 (*keys, k, 1);
  /* coverity[null_returns] - the algorithm keyword of a key is required */
  return bgp_key_init (k, bgp_cli_key_get (ctx, key, "algorithm")->index,
		       send_id ? send_id->u64 : 0, recv_id ? recv_id->u64 : 0, secret->str,
		       bgp_cli_key_get (ctx, key, "exclude-options") != 0);
}

/* the settings of a peer and of a peer group */
#define BGP_CLI_PEER_OPTIONS                                                                       \
  CLI_OPT_KEYWORD ("local-address", cli_type_ip_address,                                           \
		   .help = "source of the connections, chosen by the route to the peer if not "    \
			   "given"),                                                               \
    CLI_OPT_KEYWORD ("description", cli_type_string),                                              \
    CLI_OPT_KEYWORD ("hold-time", cli_type_u32, .min = 3, .max = 65535,                            \
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_HOLD_TIME), .help = "seconds"),            \
    CLI_OPT_KEYWORD ("keepalive", cli_type_u32, .min = 1, .max = 65535,                            \
		     .help = "seconds, a third of the hold time if not given"),                    \
    CLI_OPT_KEYWORD ("connect-retry", cli_type_u32, .min = 1, .max = 65535,                        \
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_CONNECT_RETRY), .help = "seconds"),        \
    CLI_OPT_KEYWORD ("ttl-security", cli_type_u32, .min = 1, .max = 254,                           \
		     .help = "hops to the peer, segments with a lower TTL are dropped, RFC 5082"), \
    CLI_OPT_KEYWORD ("maximum-prefix", cli_type_u32, .min = 1,                                     \
		     .help = "accepted routes of a family, the session closes when the peer "      \
			     "sends more, RFC 4486"),                                              \
    CLI_OPT_KEYWORD ("maximum-prefix-restart", cli_type_u32, .min = 1,                             \
		     .requires = "maximum-prefix",                                                 \
		     .help = "seconds after which the session starts again, only a clear or a "    \
			     "change of the peer start it if not given"),                          \
    CLI_FLAG ("passive", .help = "wait for the peer to connect"),                                  \
    CLI_FLAG ("shutdown", .help = "no session with the peer"),                                     \
    CLI_OPT_KEYWORD ("shutdown-message", cli_type_string,                                          \
		     .help =                                                                       \
		       "text to the peer when it is shut down, 255 octets at most, RFC 9003"),     \
    CLI_FLAG ("route-reflector-client",                                                            \
	      .help = "the iBGP peer is a client of the speaker as a route reflector"),            \
    CLI_OPT_KEYWORD ("graceful-restart", cli_type_enum, .choices = bgp_cli_graceful_restart,       \
		     .help = "graceful restart of RFC 4724, enabled if not given"),                \
    CLI_OPT_KEYWORD ("add-path", cli_type_enum, .choices = bgp_cli_add_path,                       \
		     .help = "more paths of a network with their identifiers, RFC 7911"),          \
    CLI_FLAG ("bfd", .help = "the session closes when BFD finds the peer down, RFC 9384"),         \
    CLI_OPT_KEYWORD ("bfd-interval", cli_type_u32, .min = 1, .max = 65535, .requires = "bfd",      \
		     .help = "milliseconds between the BFD packets, 300 if not given"),            \
    CLI_OPT_KEYWORD ("bfd-multiplier", cli_type_u32, .min = 1, .max = 255, .requires = "bfd",      \
		     .help = "BFD packets which may be lost, 3 if not given"),                     \
    CLI_OPT_KEYWORD_F ("address-family", cli_type_enum, CLI_F_REPEAT, .choices = bgp_cli_afs,      \
		       .help = "the unicast family of the address if not given"),                  \
    CLI_FLAG ("next-hop-self",                                                                     \
	      .help = "the speaker is the next hop of all the IPv4 and IPv6 routes to the peer"),  \
    CLI_OPT_KEYWORD ("local-as", cli_type_u32, .min = 1,                                           \
		     .help =                                                                       \
		       "the AS of the speaker which the peer sees, in place of the one of the "    \
		       "VRF"),                                                                     \
    CLI_FLAG ("dual-as", .requires = "local-as",                                                   \
	      .help = "the AS of the VRF comes after it in the paths to the peer"),                \
    CLI_FLAG ("prepend-inbound", .requires = "local-as",                                           \
	      .help = "it is put in front of the received paths"),                                 \
    CLI_OPT_KEYWORD ("allowas-in", cli_type_u32, .min = 1, .max = BGP_MAX_ALLOWAS_IN,              \
		     .help = "times the AS of the speaker may be in a received path, 0 if not "    \
			     "given"),                                                             \
    CLI_FLAG ("allowas-out", .help = "send the peer the routes whose path has its AS as well"),    \
    CLI_OPT_KEYWORD ("first-as-check", cli_type_enum, .choices = bgp_cli_first_as_check,           \
		     .help = "of the paths of an eBGP peer, enabled if not given"),                \
    CLI_OPT_KEYWORD ("remove-private-as", cli_type_enum, .choices = bgp_cli_remove_private_as,     \
		     .help = "private ASNs are not sent to an eBGP peer"),                         \
    CLI_OPT_KEYWORD ("advertisement-interval", cli_type_u32, .max = 600,                           \
		     .help =                                                                       \
		       "seconds between the advertisements of a network, withdrawals do not "      \
		       "wait, 0 if not given"),                                                    \
    CLI_OPT_KEYWORD ("import-policy", cli_type_string,                                             \
		     .help = "policy of the received routes, an eBGP peer needs one"),             \
    CLI_OPT_KEYWORD ("export-policy", cli_type_string,                                             \
		     .help = "policy of the advertised routes, an eBGP peer needs one"),           \
    CLI_GROUP_REPEAT (                                                                             \
      "key", "TCP-AO key of RFC 5925, the first one is the preferred one, or one TCP-MD5 key",     \
      CLI_KEYWORD ("algorithm", cli_type_enum, .choices = bgp_cli_key_algs),                       \
      CLI_OPT_KEYWORD ("send-id", cli_type_u32, .max = 255,                                        \
		       .help = "TCP-AO KeyID of the segments which are sent"),                     \
      CLI_OPT_KEYWORD ("recv-id", cli_type_u32, .max = 255,                                        \
		       .help = "TCP-AO KeyID of the segments which are received"),                 \
      CLI_OPT_KEYWORD ("secret", cli_type_string, .excludes = "secret-hex"),                       \
      CLI_OPT_KEYWORD ("secret-hex", cli_type_hex, .help = "the secret as hex digits"),            \
      CLI_FLAG ("exclude-options",                                                                 \
		.help = "the TCP-AO MAC does not cover the TCP options other than TCP-AO"))

/* the value of the keyword, 0 if it is not given, which leaves it to the peer
   group and to the default */
static u64
bgp_cli_u64_given (cli_ctx_t *ctx, const char *name)
{
  cli_value_t *v = cli_get (ctx, name);

  return v && !v->is_default ? v->u64 : 0;
}

/* the settings of BGP_CLI_PEER_OPTIONS, cfg has keys to free, also after an
   error, the strings are those of ctx */
static clib_error_t *
bgp_cli_peer_config (cli_ctx_t *ctx, bgp_peer_config_t *cfg)
{
  cli_value_t *description = cli_get (ctx, "description"), *v;
  cli_value_t *message = cli_get (ctx, "shutdown-message");
  cli_value_t *local = cli_get (ctx, "local-address");
  cli_value_t *import = cli_get (ctx, "import-policy"), *export = cli_get (ctx, "export-policy");
  clib_error_t *err = 0;

  /* coverity[integer_overflow] - the value is one of the choices */
  *cfg = (bgp_peer_config_t) {
    .sw_if_index = ~0,
    .remote_as = cli_u64 (ctx, "remote-as", 0),
    .hold_time = bgp_cli_u64_given (ctx, "hold-time"),
    .keepalive = cli_u64 (ctx, "keepalive", 0),
    .connect_retry = bgp_cli_u64_given (ctx, "connect-retry"),
    .ttl_security = cli_u64 (ctx, "ttl-security", 0),
    .maximum_prefix = cli_u64 (ctx, "maximum-prefix", 0),
    .maximum_prefix_restart = cli_u64 (ctx, "maximum-prefix-restart", 0),
    .passive = cli_flag (ctx, "passive"),
    .shutdown = cli_flag (ctx, "shutdown"),
    .route_reflector_client = cli_flag (ctx, "route-reflector-client"),
    .no_graceful_restart = cli_index (ctx, "graceful-restart") == 1,
    .add_path = cli_get (ctx, "add-path") ? cli_index (ctx, "add-path") : 0,
    .bfd = cli_flag (ctx, "bfd"),
    .bfd_interval = cli_u64 (ctx, "bfd-interval", 0),
    .bfd_multiplier = cli_u64 (ctx, "bfd-multiplier", 0),
    .next_hop_self = cli_flag (ctx, "next-hop-self"),
    .local_as = cli_u64 (ctx, "local-as", 0),
    .local_as_dual = cli_flag (ctx, "dual-as"),
    .local_as_prepend_in = cli_flag (ctx, "prepend-inbound"),
    .allowas_in = cli_u64 (ctx, "allowas-in", 0),
    .allowas_out = cli_flag (ctx, "allowas-out"),
    .no_first_as_check = cli_index (ctx, "first-as-check") == 1,
    .remove_private_as =
      cli_get (ctx, "remove-private-as") ? cli_index (ctx, "remove-private-as") : 0,
    .advertisement_interval = cli_u64 (ctx, "advertisement-interval", 0),
    .description = description ? description->str : 0,
    .shutdown_message = message ? message->str : 0,
    .import_policy = import ? import->str : 0,
    .export_policy = export ? export->str : 0,
  };

  if (local)
    bgp_cli_address (local, &cfg->local_addr);

  cli_foreach (v, ctx, "address-family") cfg->afs |= 1 << v->index;

  for (v = cli_get (ctx, "key"); v && err == 0; v = cli_get_next (ctx, v))
    err = bgp_cli_key (ctx, v, &cfg->keys);
  return err;
}

static clib_error_t *
set_bgp_neighbor_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *group = cli_get (ctx, "peer-group");
  bgp_peer_config_t cfg;
  clib_error_t *err;

  err = bgp_cli_peer_config (ctx, &cfg);
  bgp_cli_address (cli_get (ctx, "address"), &cfg.addr);
  cfg.table_id = cli_u64 (ctx, "vrf", 0);
  cfg.sw_if_index = cli_index (ctx, "interface");
  cfg.peer_group = group ? group->str : 0;
  if (err == 0)
    err = bgp_peer_add (&cfg);

  vec_zero (cfg.keys);
  vec_free (cfg.keys);
  return err;
}

VLIB_CLI_COMMAND (set_bgp_neighbor_command, static) = {
  .path = "set bgp neighbor",
  .short_help = "Add a peer, or change it, which restarts its session unless only its "
		"description, policies, TCP-AO keys or what is advertised to it change",
  .args = CLI_ARGS (
    CLI_VALUE ("address", cli_type_ip_address),
    CLI_OPT_KEYWORD ("remote-as", cli_type_u32, .min = 1,
		     .help = "it is needed unless the peer group has it"),
    CLI_OPT_KEYWORD ("peer-group", cli_type_string,
		     .help = "the peer has the settings of the group which are not given here"),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),
    CLI_OPT_KEYWORD ("interface", cli_type_sw_interface,
		     .help = "the link of a peer on an IPv6 link-local address"),
    BGP_CLI_PEER_OPTIONS),
  .handler = set_bgp_neighbor_command_fn,
};

static clib_error_t *
set_bgp_peer_group_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_peer_config_t cfg;
  clib_error_t *err;

  err = bgp_cli_peer_config (ctx, &cfg);
  if (err == 0)
    err = bgp_peer_group_set (cli_get (ctx, "name")->str, &cfg);

  vec_zero (cfg.keys);
  vec_free (cfg.keys);
  return err;
}

VLIB_CLI_COMMAND (set_bgp_peer_group_command, static) = {
  .path = "set bgp peer-group",
  .short_help = "Add a peer group, or replace its settings, its members change with it",
  .args = CLI_ARGS (CLI_VALUE ("name", cli_type_string),
		    CLI_OPT_KEYWORD ("remote-as", cli_type_u32, .min = 1), BGP_CLI_PEER_OPTIONS),
  .handler = set_bgp_peer_group_command_fn,
};

static clib_error_t *
delete_bgp_peer_group_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_peer_group_del (cli_get (ctx, "name")->str);
}

VLIB_CLI_COMMAND (delete_bgp_peer_group_command, static) = {
  .path = "delete bgp peer-group",
  .short_help = "Delete a peer group without members and listen ranges",
  .args = CLI_ARGS (CLI_VALUE ("name", cli_type_string)),
  .handler = delete_bgp_peer_group_command_fn,
};

static void
bgp_cli_prefix (cli_value_t *v, ip_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  pfx->len = v->prefix.len;
  ip_address_set (&pfx->addr, v->prefix.addr, v->prefix.is_ip6 ? AF_IP6 : AF_IP4);
}

static clib_error_t *
set_bgp_listen_range_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip_prefix_t pfx;

  bgp_cli_prefix (cli_get (ctx, "prefix"), &pfx);
  return bgp_listen_range_set (cli_u64 (ctx, "vrf", 0), &pfx, cli_get (ctx, "peer-group")->str,
			       cli_u64 (ctx, "limit", 0));
}

VLIB_CLI_COMMAND (set_bgp_listen_range_command, static) = {
  .path = "set bgp listen-range",
  .short_help = "Accept connections from a prefix, a peer of the group exists while it has a "
		"session",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_KEYWORD ("peer-group", cli_type_string),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),
		    CLI_OPT_KEYWORD ("limit", cli_type_u32, .min = 1,
				     .def = CLIB_STRINGIFY (BGP_DEFAULT_LISTEN_LIMIT),
				     .help = "maximum of peers")),
  .handler = set_bgp_listen_range_command_fn,
};

static clib_error_t *
delete_bgp_listen_range_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip_prefix_t pfx;

  bgp_cli_prefix (cli_get (ctx, "prefix"), &pfx);
  return bgp_listen_range_del (cli_u64 (ctx, "vrf", 0), &pfx);
}

VLIB_CLI_COMMAND (delete_bgp_listen_range_command, static) = {
  .path = "delete bgp listen-range",
  .short_help = "Delete a listen range and its peers",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = delete_bgp_listen_range_command_fn,
};

static clib_error_t *
delete_bgp_neighbor_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip_address_t addr = {};

  bgp_cli_address (cli_get (ctx, "address"), &addr);
  return bgp_peer_del (&addr, cli_u64 (ctx, "vrf", 0), cli_index (ctx, "interface"));
}

VLIB_CLI_COMMAND (delete_bgp_neighbor_command, static) = {
  .path = "delete bgp neighbor",
  .short_help = "Delete a peer",
  .args = CLI_ARGS (CLI_VALUE ("address", cli_type_ip_address),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),
		    CLI_OPT_KEYWORD ("interface", cli_type_sw_interface,
				     .help = "of a peer on a link-local address")),
  .handler = delete_bgp_neighbor_command_fn,
};

static clib_error_t *
clear_bgp_neighbor_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *message = cli_get (ctx, "message");
  ip_address_t addr = {};

  bgp_cli_address (cli_get (ctx, "address"), &addr);
  return bgp_peer_clear (&addr, cli_u64 (ctx, "vrf", 0), cli_index (ctx, "interface"),
			 message ? message->str : 0);
}

VLIB_CLI_COMMAND (clear_bgp_neighbor_command, static) = {
  .path = "clear bgp neighbor",
  .short_help = "Restart the session with a peer",
  .args = CLI_ARGS (CLI_VALUE ("address", cli_type_ip_address),
		    CLI_OPT_KEYWORD ("message", cli_type_string,
				     .help = "text to the peer, 255 octets at most, RFC 9003"),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),
		    CLI_OPT_KEYWORD ("interface", cli_type_sw_interface,
				     .help = "of a peer on a link-local address")),
  .handler = clear_bgp_neighbor_command_fn,
};

static clib_error_t *
bgp_network_command (cli_ctx_t *ctx, int is_add)
{
  cli_value_t *v = cli_get (ctx, "prefix");
  u32 table_id = cli_u64 (ctx, "vrf", 0);
  ip_prefix_t pfx = { .len = v->prefix.len };

  ip_address_set (&pfx.addr, v->prefix.addr, v->prefix.is_ip6 ? AF_IP6 : AF_IP4);
  if (!is_add)
    return bgp_network_del (table_id, &pfx);
  bgp_network_add (table_id, &pfx);
  return 0;
}

static clib_error_t *
set_bgp_network_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_network_command (ctx, 1);
}

VLIB_CLI_COMMAND (set_bgp_network_command, static) = {
  .path = "set bgp network",
  .short_help = "Originate a route of the network",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = set_bgp_network_command_fn,
};

static clib_error_t *
delete_bgp_network_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_network_command (ctx, 0);
}

VLIB_CLI_COMMAND (delete_bgp_network_command, static) = {
  .path = "delete bgp network",
  .short_help = "Stop originating the route of the network",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = delete_bgp_network_command_fn,
};

static const cli_choice_t bgp_cli_redistribute[] = {
#define _(f, s) { s, 0, BGP_REDISTRIBUTE_##f },
  foreach_bgp_redistribute
#undef _
  {},
};

static clib_error_t *
bgp_redistribute_command (cli_ctx_t *ctx, int is_add)
{
  cli_value_t *med = cli_get (ctx, "med");

  return bgp_redistribute_set (cli_u64 (ctx, "vrf", 0), cli_index (ctx, "address-family"),
			       cli_index (ctx, "source"), is_add, med != 0, med ? med->u64 : 0);
}

static clib_error_t *
set_bgp_redistribute_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_redistribute_command (ctx, 1);
}

VLIB_CLI_COMMAND (set_bgp_redistribute_command, static) = {
  .path = "set bgp redistribute",
  .short_help = "Originate the routes of a source in the FIB, connected: the networks of the "
		"interfaces, static: routes from the API and the CLI, ospf and isis: routes of "
		"the OSPF and IS-IS plugins",
  .args = CLI_ARGS (CLI_VALUE ("source", cli_type_enum, .choices = bgp_cli_redistribute),
		    CLI_OPT_KEYWORD ("address-family", cli_type_enum, .choices = bgp_cli_afs,
				     .def = "ipv4-unicast"),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),
		    CLI_OPT_KEYWORD ("med", cli_type_u32)),
  .handler = set_bgp_redistribute_command_fn,
};

static clib_error_t *
delete_bgp_redistribute_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_redistribute_command (ctx, 0);
}

VLIB_CLI_COMMAND (delete_bgp_redistribute_command, static) = {
  .path = "delete bgp redistribute",
  .short_help = "Stop originating the routes of a source",
  .args = CLI_ARGS (CLI_VALUE ("source", cli_type_enum, .choices = bgp_cli_redistribute),
		    CLI_OPT_KEYWORD ("address-family", cli_type_enum, .choices = bgp_cli_afs,
				     .def = "ipv4-unicast"),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = delete_bgp_redistribute_command_fn,
};

static const cli_choice_t bgp_cli_rpki_states[] = {
#define _(f, s) { s, 0, BGP_RPKI_##f },
  foreach_bgp_rpki_state
#undef _
  {},
};

static clib_error_t *
set_bgp_policy_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *community = cli_get (ctx, "community"), *v;
  bgp_policy_term_t t = {
    .seq = cli_u64 (ctx, "term", 0),
    .ge = cli_u64 (ctx, "ge", 0),
    .le = cli_u64 (ctx, "le", 0),
    .reject = cli_flag (ctx, "reject"),
    .as_path_contains = cli_u64 (ctx, "as-path-contains", 0),
    .prepend = cli_u64 (ctx, "prepend", 0),
  };
  clib_error_t *err = 0;

  cli_foreach (v, ctx, "prefix")
  {
    ip_prefix_t *pfx;

    vec_add2 (t.prefixes, pfx, 1);
    pfx->len = v->prefix.len;
    ip_address_set (&pfx->addr, v->prefix.addr, v->prefix.is_ip6 ? AF_IP6 : AF_IP4);
  }

  if ((v = cli_get (ctx, "local-pref")))
    {
      t.has_local_pref = 1;
      t.local_pref = v->u64;
    }

  if ((v = cli_get (ctx, "med")))
    {
      t.has_med = 1;
      t.med = v->u64;
    }

  if (community)
    {
      t.has_community = 1;
      err = bgp_community_parse (community->str, &t.community);
    }

  cli_foreach (v, ctx, "add-community")
  {
    u32 c;

    if (err == 0 && (err = bgp_community_parse (v->str, &c)) == 0)
      vec_add1 (t.add_communities, c);
  }

  if (err == 0 && (v = cli_get (ctx, "ext-community")))
    {
      t.has_ext_community = 1;
      err = bgp_ext_community_parse (v->str, &t.ext_community);
    }

  if (err == 0 && (v = cli_get (ctx, "large-community")))
    {
      t.has_large_community = 1;
      err = bgp_large_community_parse (v->str, &t.large_community);
    }

  cli_foreach (v, ctx, "add-ext-community")
  {
    u64 c;

    if (err == 0 && (err = bgp_ext_community_parse (v->str, &c)) == 0)
      vec_add1 (t.add_ext_communities, c);
  }

  cli_foreach (v, ctx, "add-large-community")
  {
    bgp_large_community_t c;

    if (err == 0 && (err = bgp_large_community_parse (v->str, &c)) == 0)
      vec_add1 (t.add_large_communities, c);
  }

  t.delete_all_communities = cli_flag (ctx, "delete-communities");
  cli_foreach (v, ctx, "delete-community")
  {
    u32 c;

    if (err == 0 && (err = bgp_community_parse (v->str, &c)) == 0)
      vec_add1 (t.delete_communities, c);
  }

  cli_foreach (v, ctx, "delete-ext-community")
  {
    u64 c;

    if (err == 0 && (err = bgp_ext_community_parse (v->str, &c)) == 0)
      vec_add1 (t.delete_ext_communities, c);
  }

  cli_foreach (v, ctx, "delete-large-community")
  {
    bgp_large_community_t c;

    if (err == 0 && (err = bgp_large_community_parse (v->str, &c)) == 0)
      vec_add1 (t.delete_large_communities, c);
  }

  if (err == 0 && (v = cli_get (ctx, "next-hop")))
    err = bgp_policy_next_hop_parse (v->str, &t);
  if ((v = cli_get (ctx, "as-path-regex")))
    t.as_path_regex = vec_dup (v->str);
  if ((v = cli_get (ctx, "rpki")))
    {
      t.has_rpki = 1;
      t.rpki = v->index;
    }

  if (err)
    {
      bgp_policy_term_free (&t);
      return err;
    }

  return bgp_policy_term_set (cli_get (ctx, "name")->str, &t);
}

VLIB_CLI_COMMAND (set_bgp_policy_command, static) = {
  .path = "set bgp policy",
  .short_help = "Add a term to a policy, or replace it, the first term which matches a route "
		"decides, a route which matches none is rejected",
  .args = CLI_ARGS (
    CLI_VALUE ("name", cli_type_string), CLI_KEYWORD ("term", cli_type_u32, .help = "order"),
    CLI_OPT_KEYWORD_F ("prefix", cli_type_ip_prefix, CLI_F_REPEAT,
		       .help = "the route is in one of the prefixes"),
    CLI_OPT_KEYWORD ("ge", cli_type_u32, .max = 128,
		     .help = "shortest length of the route, the length of the prefix if neither "
			     "ge nor le is given"),
    CLI_OPT_KEYWORD ("le", cli_type_u32, .max = 128, .help = "longest length of the route"),
    CLI_OPT_KEYWORD ("community", cli_type_string,
		     .help = "the route has the community, ASN:value or a well-known one"),
    CLI_OPT_KEYWORD ("ext-community", cli_type_string,
		     .help = "the route has the extended community, rt:<asn|ipv4>:<n>, "
			     "soo:<asn|ipv4>:<n> or 0x<16 hex digits>"),
    CLI_OPT_KEYWORD ("large-community", cli_type_string,
		     .help = "the route has the large community, <asn>:<n>:<n>"),
    CLI_OPT_KEYWORD ("as-path-contains", cli_type_u32, .min = 1,
		     .help = "the AS path of the route has the ASN"),
    CLI_OPT_KEYWORD ("as-path-regex", cli_type_string,
		     .help = "POSIX extended regular expression which the AS path matches, as "
			     "\"65001 65002\", _ is the begin or the end of an ASN"),
    CLI_OPT_KEYWORD ("rpki", cli_type_enum, .choices = bgp_cli_rpki_states,
		     .help = "RPKI state of the route, RFC 6811"),
    CLI_FLAG ("reject", .help = "the route is rejected, accepted if not given"),
    CLI_OPT_KEYWORD ("local-pref", cli_type_u32), CLI_OPT_KEYWORD ("med", cli_type_u32),
    CLI_OPT_KEYWORD ("prepend", cli_type_u32, .max = 16,
		     .help = "times the local AS is prepended to the AS path"),
    CLI_OPT_KEYWORD_F ("add-community", cli_type_string, CLI_F_REPEAT),
    CLI_OPT_KEYWORD_F ("add-ext-community", cli_type_string, CLI_F_REPEAT),
    CLI_OPT_KEYWORD_F ("add-large-community", cli_type_string, CLI_F_REPEAT),
    CLI_FLAG ("delete-communities", .help = "all of the route, before others are added"),
    CLI_OPT_KEYWORD_F ("delete-community", cli_type_string, CLI_F_REPEAT),
    CLI_OPT_KEYWORD_F ("delete-ext-community", cli_type_string, CLI_F_REPEAT),
    CLI_OPT_KEYWORD_F ("delete-large-community", cli_type_string, CLI_F_REPEAT),
    CLI_OPT_KEYWORD ("next-hop", cli_type_string,
		     .help = "of an IPv4 or IPv6 route: an address, peer-address of a received "
			     "route, self or unchanged of an advertised one")),
  .handler = set_bgp_policy_command_fn,
};

static clib_error_t *
delete_bgp_policy_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_policy_del (cli_get (ctx, "name")->str, cli_u64 (ctx, "term", ~0));
}

VLIB_CLI_COMMAND (delete_bgp_policy_command, static) = {
  .path = "delete bgp policy",
  .short_help = "Delete a term of a policy, or the policy, which then rejects all routes",
  .args = CLI_ARGS (CLI_VALUE ("name", cli_type_string), CLI_OPT_KEYWORD ("term", cli_type_u32)),
  .handler = delete_bgp_policy_command_fn,
};

static clib_error_t *
set_bgp_aggregate_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip_prefix_t pfx;

  bgp_cli_prefix (cli_get (ctx, "prefix"), &pfx);
  return bgp_aggregate_set (cli_u64 (ctx, "vrf", 0), &pfx, cli_flag (ctx, "summary-only"));
}

VLIB_CLI_COMMAND (set_bgp_aggregate_command, static) = {
  .path = "set bgp aggregate",
  .short_help = "Originate a route of the network while there is a route in it",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),
		    CLI_FLAG ("summary-only", .help = "the routes in it are not advertised")),
  .handler = set_bgp_aggregate_command_fn,
};

static clib_error_t *
delete_bgp_aggregate_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip_prefix_t pfx;

  bgp_cli_prefix (cli_get (ctx, "prefix"), &pfx);
  return bgp_aggregate_del (cli_u64 (ctx, "vrf", 0), &pfx);
}

VLIB_CLI_COMMAND (delete_bgp_aggregate_command, static) = {
  .path = "delete bgp aggregate",
  .short_help = "Stop originating the aggregate",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = delete_bgp_aggregate_command_fn,
};

static clib_error_t *
set_bgp_route_targets_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u64 *import_rts = 0, *export_rts = 0;
  clib_error_t *err = 0;
  cli_value_t *v;

  cli_foreach (v, ctx, "import")
  {
    if (err == 0)
      err = bgp_evpn_rt_parse (v->str, &import_rts, 1);
  }
  cli_foreach (v, ctx, "export")
  {
    if (err == 0)
      err = bgp_evpn_rt_parse (v->str, &export_rts, 0);
  }
  if (err == 0)
    err = bgp_vrf_rts_set (cli_u64 (ctx, "vrf", 0), import_rts, export_rts);
  vec_free (import_rts);
  vec_free (export_rts);
  return err;
}

VLIB_CLI_COMMAND (set_bgp_route_targets_command, static) = {
  .path = "set bgp route-targets",
  .short_help = "The VRF has the IPv4 and IPv6 routes of the other VRFs with one of its import "
		"route targets, its own ones have the export ones there",
  .args = CLI_ARGS (CLI_KEYWORD ("vrf", cli_type_u32, .help = "table id"),
		    CLI_OPT_KEYWORD_F ("import", cli_type_string, CLI_F_REPEAT,
				       .help = "rt:<asn|ipv4>:<n>, or rt:*:<n> of any AS"),
		    CLI_OPT_KEYWORD_F ("export", cli_type_string, CLI_F_REPEAT,
				       .help = "rt:<asn|ipv4>:<n>, not of the default VRF, whose "
					       "routes have the ones they were received with")),
  .handler = set_bgp_route_targets_command_fn,
};

static clib_error_t *
delete_bgp_route_targets_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_vrf_rts_del (cli_u64 (ctx, "vrf", 0));
}

VLIB_CLI_COMMAND (delete_bgp_route_targets_command, static) = {
  .path = "delete bgp route-targets",
  .short_help = "The VRF has no routes of the other VRFs any more, nor they of it",
  .args = CLI_ARGS (CLI_KEYWORD ("vrf", cli_type_u32, .help = "table id")),
  .handler = delete_bgp_route_targets_command_fn,
};

static clib_error_t *
set_bgp_dampening_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_damp_config_t cfg = {
    .is_enabled = 1,
    .half_life = cli_u64 (ctx, "half-life", 0),
    .reuse = cli_u64 (ctx, "reuse", 0),
    .suppress = cli_u64 (ctx, "suppress", 0),
    .max_suppress = cli_u64 (ctx, "max-suppress", 0),
  };

  return bgp_damp_set (&cfg);
}

VLIB_CLI_COMMAND (set_bgp_dampening_command, static) = {
  .path = "set bgp dampening",
  .short_help = "Do not use the IPv4 and IPv6 routes of eBGP peers while they flap, RFC 2439. A "
		"withdrawal adds 1000 to the penalty of a route, a change of its attributes 500",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("half-life", cli_type_u32, .min = 1, .max = 86400,
		     .def = CLIB_STRINGIFY (BGP_DAMP_HALF_LIFE), .help = "of the penalty, seconds"),
    CLI_OPT_KEYWORD ("reuse", cli_type_u32, .min = 1, .max = 1000000,
		     .def = CLIB_STRINGIFY (BGP_DAMP_REUSE),
		     .help = "penalty below which a route is used again"),
    CLI_OPT_KEYWORD ("suppress", cli_type_u32, .min = 1, .max = 1000000,
		     .def = CLIB_STRINGIFY (BGP_DAMP_SUPPRESS),
		     .help = "penalty from which on a route is not used"),
    CLI_OPT_KEYWORD ("max-suppress", cli_type_u32, .min = 1, .max = 864000,
		     .help = "seconds a route is not used at most, four half-lives if not given")),
  .handler = set_bgp_dampening_command_fn,
};

static clib_error_t *
delete_bgp_dampening_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_damp_set (&(bgp_damp_config_t) {});
}

VLIB_CLI_COMMAND (delete_bgp_dampening_command, static) = {
  .path = "delete bgp dampening",
  .short_help = "Use the routes which flap",
  .handler = delete_bgp_dampening_command_fn,
};

static clib_error_t *
clear_bgp_dampening_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_damp_clear ();
  return 0;
}

VLIB_CLI_COMMAND (clear_bgp_dampening_command, static) = {
  .path = "clear bgp dampening",
  .short_help = "Forget the penalties, the suppressed routes are used again",
  .handler = clear_bgp_dampening_command_fn,
};

static clib_error_t *
set_bgp_rpki_cache_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *local = cli_get (ctx, "local-address");
  ip_address_t addr, local_addr = {};

  bgp_cli_address (cli_get (ctx, "address"), &addr);
  if (local)
    bgp_cli_address (local, &local_addr);
  return bgp_rpki_cache_set (cli_u64 (ctx, "vrf", 0), &addr, cli_u64 (ctx, "port", 0), &local_addr,
			     cli_u64 (ctx, "refresh", 0), cli_u64 (ctx, "retry", 0),
			     cli_u64 (ctx, "expire", 0));
}

VLIB_CLI_COMMAND (set_bgp_rpki_cache_command, static) = {
  .path = "set bgp rpki cache",
  .short_help = "Add an RTR cache with the VRPs of RPKI, RFC 8210. The times are used until the "
		"cache sends its own",
  .args = CLI_ARGS (
    CLI_VALUE ("address", cli_type_ip_address),
    CLI_OPT_KEYWORD ("port", cli_type_u32, .min = 1, .max = 65535,
		     .def = CLIB_STRINGIFY (BGP_RPKI_PORT)),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),
    CLI_OPT_KEYWORD ("local-address", cli_type_ip_address,
		     .help = "source of the connection, chosen by the route if not given"),
    CLI_OPT_KEYWORD ("refresh", cli_type_u32, .min = 1, .max = 86400,
		     .def = CLIB_STRINGIFY (BGP_RPKI_REFRESH), .help = "seconds between queries"),
    CLI_OPT_KEYWORD ("retry", cli_type_u32, .min = 1, .max = 7200,
		     .def = CLIB_STRINGIFY (BGP_RPKI_RETRY), .help = "seconds after a failed one"),
    CLI_OPT_KEYWORD ("expire", cli_type_u32, .min = 600, .max = 172800,
		     .def = CLIB_STRINGIFY (BGP_RPKI_EXPIRE),
		     .help = "seconds the VRPs are used without an answer")),
  .handler = set_bgp_rpki_cache_command_fn,
};

static clib_error_t *
delete_bgp_rpki_cache_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip_address_t addr;

  bgp_cli_address (cli_get (ctx, "address"), &addr);
  return bgp_rpki_cache_del (cli_u64 (ctx, "vrf", 0), &addr, cli_u64 (ctx, "port", 0));
}

VLIB_CLI_COMMAND (delete_bgp_rpki_cache_command, static) = {
  .path = "delete bgp rpki cache",
  .short_help = "Delete an RTR cache and its VRPs",
  .args = CLI_ARGS (CLI_VALUE ("address", cli_type_ip_address),
		    CLI_OPT_KEYWORD ("port", cli_type_u32, .min = 1, .max = 65535,
				     .def = CLIB_STRINGIFY (BGP_RPKI_PORT)),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = delete_bgp_rpki_cache_command_fn,
};

static clib_error_t *
bgp_rpki_roa_command (cli_ctx_t *ctx, int is_add)
{
  ip_prefix_t pfx;

  bgp_cli_prefix (cli_get (ctx, "prefix"), &pfx);
  return bgp_rpki_roa_set (&pfx, cli_u64 (ctx, "max-length", 0), cli_u64 (ctx, "origin-as", 0),
			   is_add);
}

static clib_error_t *
set_bgp_rpki_roa_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_rpki_roa_command (ctx, 1);
}

VLIB_CLI_COMMAND (set_bgp_rpki_roa_command, static) = {
  .path = "set bgp rpki roa",
  .short_help = "Add a VRP to those of the caches",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_KEYWORD ("origin-as", cli_type_u32, .help = "0 for no AS"),
		    CLI_OPT_KEYWORD ("max-length", cli_type_u32, .max = 128,
				     .help = "the length of the prefix if not given")),
  .handler = set_bgp_rpki_roa_command_fn,
};

static clib_error_t *
delete_bgp_rpki_roa_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_rpki_roa_command (ctx, 0);
}

VLIB_CLI_COMMAND (delete_bgp_rpki_roa_command, static) = {
  .path = "delete bgp rpki roa",
  .short_help = "Delete a VRP which is not of a cache",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_KEYWORD ("origin-as", cli_type_u32),
		    CLI_OPT_KEYWORD ("max-length", cli_type_u32, .max = 128)),
  .handler = delete_bgp_rpki_roa_command_fn,
};

static clib_error_t *
set_bgp_rpki_reject_invalid_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_rpki_reject_invalid_set (1);
}

VLIB_CLI_COMMAND (set_bgp_rpki_reject_invalid_command, static) = {
  .path = "set bgp rpki reject-invalid",
  .short_help = "Do not use the routes of the peers which are invalid, whatever their policies are",
  .handler = set_bgp_rpki_reject_invalid_command_fn,
};

static clib_error_t *
delete_bgp_rpki_reject_invalid_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_rpki_reject_invalid_set (0);
}

VLIB_CLI_COMMAND (delete_bgp_rpki_reject_invalid_command, static) = {
  .path = "delete bgp rpki reject-invalid",
  .short_help = "Only the policies decide about invalid routes",
  .handler = delete_bgp_rpki_reject_invalid_command_fn,
};

static clib_error_t *
bgp_bmp_command (cli_ctx_t *ctx, int is_add)
{
  cli_value_t *local = cli_get (ctx, "local-address");
  ip_address_t addr, local_addr = {};
  u32 table_id = cli_u64 (ctx, "vrf", 0), port = cli_u64 (ctx, "port", 0);

  bgp_cli_address (cli_get (ctx, "address"), &addr);
  if (local)
    bgp_cli_address (local, &local_addr);
  if (!is_add)
    return bgp_bmp_station_del (table_id, &addr, port);
  return bgp_bmp_station_set (table_id, &addr, port, &local_addr, cli_u64 (ctx, "retry", 0));
}

static clib_error_t *
set_bgp_bmp_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_bmp_command (ctx, 1);
}

VLIB_CLI_COMMAND (set_bgp_bmp_command, static) = {
  .path = "set bgp bmp",
  .short_help = "Send the sessions and the received routes to a BMP station, RFC 7854",
  .args = CLI_ARGS (
    CLI_VALUE ("address", cli_type_ip_address),
    CLI_KEYWORD ("port", cli_type_u32, .min = 1, .max = 65535),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),
    CLI_OPT_KEYWORD ("local-address", cli_type_ip_address,
		     .help = "source of the connection, chosen by the route if not given"),
    CLI_OPT_KEYWORD ("retry", cli_type_u32, .min = 1, .max = 3600,
		     .def = CLIB_STRINGIFY (BGP_BMP_RETRY),
		     .help = "seconds until it connects again")),
  .handler = set_bgp_bmp_command_fn,
};

static clib_error_t *
delete_bgp_bmp_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_bmp_command (ctx, 0);
}

VLIB_CLI_COMMAND (delete_bgp_bmp_command, static) = {
  .path = "delete bgp bmp",
  .short_help = "Delete a BMP station",
  .args = CLI_ARGS (CLI_VALUE ("address", cli_type_ip_address),
		    CLI_KEYWORD ("port", cli_type_u32, .min = 1, .max = 65535),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = delete_bgp_bmp_command_fn,
};

static const cli_choice_t bgp_cli_evpn_df_algs[] = {
#define _(f, s) { s, 0, BGP_EVPN_DF_##f },
  foreach_bgp_evpn_df_alg
#undef _
  {},
};

static clib_error_t *
set_bgp_evpn_vni_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *local = cli_get (ctx, "local-address"), *rd = cli_get (ctx, "rd"), *v;
  bgp_evpn_vni_config_t cfg = {
    .vni = cli_u64 (ctx, "vni", 0),
    .bd_id = cli_u64 (ctx, "bridge-domain", 0),
    .table_id = cli_u64 (ctx, "vrf", 0),
    .is_l3 = cli_flag (ctx, "l3"),
    .arp_suppress = cli_flag (ctx, "arp-suppress"),
  };
  clib_error_t *err = 0;

  if (local)
    bgp_cli_address (local, &cfg.local_addr);
  if (rd)
    {
      cfg.has_rd = 1;
      err = bgp_evpn_rd_parse (rd->str, cfg.rd);
    }

  cli_foreach (v, ctx, "import-rt")
  {
    if (err == 0)
      err = bgp_evpn_rt_parse (v->str, &cfg.import_rts, 1);
  }
  cli_foreach (v, ctx, "export-rt")
  {
    if (err == 0)
      err = bgp_evpn_rt_parse (v->str, &cfg.export_rts, 0);
  }
  cli_foreach (v, ctx, "rt-set")
  {
    u8 *name = vec_dup (v->str);

    vec_add1 (cfg.rt_sets, name);
  }
  cli_foreach (v, ctx, "redistribute") cfg.redistribute |= 1 << v->index;
  cli_foreach (v, ctx, "network")
  {
    ip_prefix_t *pfx;

    vec_add2 (cfg.networks, pfx, 1);
    pfx->len = v->prefix.len;
    ip_address_set (&pfx->addr, v->prefix.addr, v->prefix.is_ip6 ? AF_IP6 : AF_IP4);
  }

  if (err == 0)
    err = bgp_evpn_vni_set (&cfg);
  bgp_evpn_vni_config_free (&cfg);
  return err;
}

VLIB_CLI_COMMAND (set_bgp_evpn_vni_command, static) = {
  .path = "set bgp evpn vni",
  .short_help = "Add a VXLAN VNI whose MAC addresses are in EVPN, or change it, RFC 8365",
  .args = CLI_ARGS (
    CLI_VALUE ("vni", cli_type_u32, .min = 1, .max = BGP_EVPN_MAX_VNI),
    CLI_KEYWORD ("bridge-domain", cli_type_u32, .min = 1,
		 .help = "id of the bridge domain, the VNI is used when it exists"),
    CLI_OPT_KEYWORD ("vrf", cli_type_u32,
		     .help = "table id of the peers and of the VXLAN packets, 0 if not given"),
    CLI_OPT_KEYWORD ("local-address", cli_type_ip_address,
		     .help = "local end of the VXLAN tunnels, the router ID if not given"),
    CLI_OPT_KEYWORD ("rd", cli_type_string,
		     .help = "route distinguisher, <asn|ipv4>:<n>, of the router ID and the VNI if "
			     "not given"),
    CLI_OPT_KEYWORD_F ("import-rt", cli_type_string, CLI_F_REPEAT,
		       .help =
			 "route target of the imported routes, rt:<asn|ipv4>:<n>, or rt:*:<n> "
			 "of any AS, rt:<asn>:<vni> if not given"),
    CLI_OPT_KEYWORD_F ("export-rt", cli_type_string, CLI_F_REPEAT,
		       .help = "route target of the originated routes, rt:<asn>:<vni> if not "
			       "given"),
    CLI_OPT_KEYWORD_F ("rt-set", cli_type_string, CLI_F_REPEAT,
		       .help = "name of a set of route targets which it has as well"),
    CLI_FLAG ("arp-suppress", .help = "answer the ARP requests and neighbor solicitations of the "
				      "hosts for the addresses in the routes of the peers"),
    CLI_FLAG ("l3", .help = "of IP routing between the VTEPs, the BVI of the bridge domain is in "
			    "the VRF whose routes are exchanged, RFC 9136"),
    CLI_OPT_KEYWORD_F ("redistribute", cli_type_enum, CLI_F_REPEAT, .choices = bgp_cli_redistribute,
		       .help = "source of routes in the FIB of that VRF which are originated"),
    CLI_OPT_KEYWORD_F ("network", cli_type_ip_prefix, CLI_F_REPEAT,
		       .help = "network of that VRF which is originated")),
  .handler = set_bgp_evpn_vni_command_fn,
};

static clib_error_t *
delete_bgp_evpn_vni_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_evpn_vni_del (cli_u64 (ctx, "vrf", 0), cli_u64 (ctx, "vni", 0));
}

VLIB_CLI_COMMAND (delete_bgp_evpn_vni_command, static) = {
  .path = "delete bgp evpn vni",
  .short_help = "Withdraw the EVPN routes of a VNI and delete its tunnels",
  .args = CLI_ARGS (CLI_VALUE ("vni", cli_type_u32, .min = 1, .max = BGP_EVPN_MAX_VNI),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = delete_bgp_evpn_vni_command_fn,
};

static clib_error_t *
set_bgp_evpn_segment_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  clib_error_t *err;
  u8 esi[10];

  err = bgp_evpn_esi_parse (cli_get (ctx, "esi")->str, esi);
  if (err)
    return err;
  return bgp_evpn_es_set (esi, cli_index (ctx, "interface"), cli_flag (ctx, "single-active"),
			  cli_index (ctx, "df-algorithm"), cli_u64 (ctx, "df-preference", 0));
}

VLIB_CLI_COMMAND (set_bgp_evpn_segment_command, static) = {
  .path = "set bgp evpn segment",
  .short_help = "The interface is on an Ethernet segment, which other PEs are connected to as "
		"well, RFC 7432 section 5. The other settings are those of all interfaces of the "
		"segment",
  .args = CLI_ARGS (
    CLI_VALUE ("esi", cli_type_string, .help = "identifier, 10 octets, 00:11:..:99"),
    CLI_KEYWORD ("interface", cli_type_sw_interface, .help = "in the bridge domain of a VNI"),
    CLI_FLAG ("single-active", .help = "the host uses one of the PEs at a time"),
    CLI_OPT_KEYWORD ("df-algorithm", cli_type_enum, .choices = bgp_cli_evpn_df_algs,
		     .def = "modulo",
		     .help = "of the election of the designated forwarder, modulo is used "
			     "if the PEs do not have the same one"),
    CLI_OPT_KEYWORD ("df-preference", cli_type_u32, .max = 65535,
		     .def = CLIB_STRINGIFY (BGP_EVPN_DF_DEFAULT_PREF),
		     .help = "of this PE, for the algorithms with a preference")),
  .handler = set_bgp_evpn_segment_command_fn,
};

static clib_error_t *
delete_bgp_evpn_segment_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_evpn_es_del (cli_index (ctx, "interface"));
}

VLIB_CLI_COMMAND (delete_bgp_evpn_segment_command, static) = {
  .path = "delete bgp evpn segment",
  .short_help = "The interface is not on an Ethernet segment any more",
  .args = CLI_ARGS (CLI_KEYWORD ("interface", cli_type_sw_interface)),
  .handler = delete_bgp_evpn_segment_command_fn,
};

void
bgp_show_init (bgp_show_t *s, cli_ctx_t *ctx, const cli_column_t *cols)
{
  *s = (bgp_show_t) {
    .ctx = ctx,
    .cols = cols,
    .structured = cli_is_structured (ctx),
    .row = -1,
  };

  if (s->structured)
    {
      clib_json_init (&s->j);
      clib_json_add_array (&s->j, 0);
      return;
    }

  table_add_hdr_row (&s->t, 0);

  for (int c = 0; cols[c].key; c++)
    {
      table_format_cell (&s->t, -1, c, "%s", cols[c].header);
      table_set_cell_align (&s->t, -1, c, TTAA_LEFT);
    }
}

void
bgp_show_row (bgp_show_t *s)
{
  s->row++;
  if (s->structured)
    clib_json_add_object (&s->j, 0);
}

void
bgp_show_row_end (bgp_show_t *s)
{
  if (s->structured)
    clib_json_parent (&s->j);
}

static int
bgp_show_col (bgp_show_t *s, char *key)
{
  int c = 0;

  while (strcmp (s->cols[c].key, key))
    c++;
  return c;
}

void
bgp_show_str (bgp_show_t *s, char *key, char *fmt, ...)
{
  va_list va;
  int c;
  u8 *v;

  va_start (va, fmt);
  v = va_format (0, fmt, &va);
  va_end (va);

  if (s->structured)
    clib_json_add_string (&s->j, key, "%v", v);
  else
    {
      c = bgp_show_col (s, key);
      table_format_cell (&s->t, s->row, c, "%v", v);
      table_set_cell_align (&s->t, s->row, c, TTAA_LEFT);
    }

  vec_free (v);
}

/* numbers are aligned to the right, so is the heading of their column */
void
bgp_show_num (bgp_show_t *s, char *key, u64 n)
{
  int c;

  if (s->structured)
    {
      clib_json_add_number (&s->j, key, n);
      return;
    }

  c = bgp_show_col (s, key);
  table_format_cell (&s->t, s->row, c, "%lu", n);
  table_set_cell_align (&s->t, s->row, c, TTAA_RIGHT);
  table_set_cell_align (&s->t, -1, c, TTAA_RIGHT);
}

clib_error_t *
bgp_show_emit (vlib_main_t *vm, bgp_show_t *s)
{
  styled_text_t st = { .output = s->ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN };

  if (s->structured)
    {
      clib_json_parent (&s->j);
      return cli_emit_table (s->ctx, &s->j, s->cols);
    }

  styled_text_add (&st, "%T", format_styled_table, &s->t);
  table_free (&s->t);
  if (vec_len (st.string))
    vlib_cli_output (vm, "%U", format_styled_text, &st);
  styled_text_free (&st);
  return 0;
}

static const cli_column_t bgp_columns[] = {
  { "vrf", "VRF" },
  { "asn", "AS" },
  { "router_id", "Router ID" },
  { "maximum_paths", "Max Paths" },
  { "cluster_id", "Cluster ID" },
  { "restart_time", "Restart Time" },
  { "stale_time", "Stale Time" },
  { "confed_id", "Confederation" },
  { "confed_peers", "Confed Peers" },
  { "peers", "Peers" },
  { "established", "Established" },
  {},
};

static void
bgp_show_vrf (bgp_show_t *show, u32 table_id, bgp_speaker_config_t *cfg)
{
  u32 n_peers = 0, n_established = 0;
  ip4_address_t cluster_id = bgp_cluster_id (cfg);
  bgp_peer_t *p;

  pool_foreach (p, bgp_main.peers)
    if (p->cfg.table_id == table_id)
      {
	n_peers++;
	n_established += bgp_peer_state (p) == BGP_STATE_ESTABLISHED;
      }

  bgp_show_row (show);
  bgp_show_num (show, "vrf", table_id);
  bgp_show_num (show, "asn", cfg->asn);
  bgp_show_str (show, "router_id", "%U", format_ip4_address, &cfg->router_id);
  bgp_show_num (show, "maximum_paths", clib_max (cfg->maximum_paths, 1));
  bgp_show_str (show, "cluster_id", "%U", format_ip4_address, &cluster_id);
  bgp_show_num (show, "restart_time",
		cfg->restart_time ? cfg->restart_time : BGP_DEFAULT_RESTART_TIME);
  bgp_show_num (show, "stale_time", cfg->stale_time ? cfg->stale_time : BGP_DEFAULT_STALE_TIME);
  if (cfg->confed_id)
    {
      u8 *s = 0;

      for (int i = 0; i < cfg->n_confed_peers; i++)
	s = format (s, "%s%u", i ? "," : "", cfg->confed_peers[i]);
      bgp_show_num (show, "confed_id", cfg->confed_id);
      bgp_show_str (show, "confed_peers", "%v", s ? s : (u8 *) "-");
      vec_free (s);
    }
  else
    {
      bgp_show_str (show, "confed_id", "-");
      bgp_show_str (show, "confed_peers", "-");
    }
  bgp_show_num (show, "peers", n_peers);
  bgp_show_num (show, "established", n_established);
  bgp_show_row_end (show);
}

static clib_error_t *
show_bgp_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_main_t *bm = &bgp_main;
  bgp_show_t show;
  bgp_vrf_t *v;

  bgp_show_init (&show, ctx, bgp_columns);

  if (bm->is_enabled)
    {
      bgp_show_vrf (&show, 0, bgp_speaker_config (0));
      vec_foreach (v, bm->vrfs)
	if (v->table_id)
	  bgp_show_vrf (&show, v->table_id, &v->cfg);
    }

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_command, static) = {
  .path = "show bgp",
  .short_help = "Show the ASN and router ID of the VRFs which have their own and of VRF 0",
  .handler = show_bgp_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_limit_columns[] = {
  { "limit", "Limit" },	    { "vrf", "VRF" },
  { "vni", "VNI" },	    { "current", "Current" },
  { "maximum", "Maximum" }, { "refused", "Refused" },
  { "state", "State" },	    {},
};

static void
bgp_show_limit (bgp_show_t *show, u32 n, u32 max)
{
  bgp_show_num (show, "current", n);
  if (max)
    bgp_show_num (show, "maximum", max);
  else
    bgp_show_str (show, "maximum", "none");
  bgp_show_str (show, "state", max && n >= max ? "full" : "ok");
}

static clib_error_t *
show_bgp_limits_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_limits_main_t *lm = &bgp_main.limits;
  bgp_vni_count_t *c;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_limit_columns);

  for (int af = 0; af < BGP_N_AFS; af++)
    {
      bgp_show_row (&show);
      bgp_show_str (&show, "limit", "%U", format_bgp_afs, 1 << af);
      bgp_show_limit (&show, lm->n_routes[af], lm->cfg.max_routes[af]);
      bgp_show_num (&show, "refused", lm->n_refused[af]);
      bgp_show_row_end (&show);
    }

  pool_foreach (c, lm->vnis)
    {
      bgp_show_row (&show);
      bgp_show_str (&show, "limit", "routes-per-vni");
      bgp_show_num (&show, "vrf", c->table_id);
      bgp_show_num (&show, "vni", c->vni);
      bgp_show_limit (&show, c->n_routes, lm->cfg.max_routes_per_vni);
      bgp_show_num (&show, "refused", c->n_refused);
      bgp_show_row_end (&show);
    }

  bgp_show_row (&show);
  bgp_show_str (&show, "limit", "tunnels");
  bgp_show_limit (&show, clib_bitmap_count_set_bits (bgp_evpn_main.tunnel_sw_if_indices),
		  lm->cfg.max_tunnels);
  bgp_show_row_end (&show);

  /* MB */
  bgp_show_row (&show);
  bgp_show_str (&show, "limit", "min-free-memory");
  bgp_show_num (&show, "current", lm->mem_free >> 20);
  bgp_show_num (&show, "maximum", lm->cfg.min_free_memory >> 20);
  bgp_show_str (&show, "state", lm->mem_low ? "low" : "ok");
  bgp_show_row_end (&show);

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_limits_command, static) = {
  .path = "show bgp limits",
  .short_help = "Show the limits of the routes and tunnels, and the free memory in MB",
  .handler = show_bgp_limits_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_neighbor_columns[] = {
  { "vrf", "VRF" },
  { "address", "Neighbor" },
  { "remote_as", "AS" },
  { "type", "Type" },
  { "state", "State" },
  { "uptime", "Up/Down" },
  { "msgs_in", "MsgRcvd" },
  { "msgs_out", "MsgSent" },
  { "received", "PfxRcd" },
  { "prefixes", "PfxAcc" },
  { "refused", "PfxRef" },
  { "bfd", "BFD" },
  { "afs", "Families" },
  { "ext_nh", "Ext NH" },
  { "peer_group", "Peer Group" },
  { "dynamic", "Dynamic" },
  { "local_as", "Local AS" },
  { "capabilities", "Capabilities" },
  { "last_error", "Last Error" },
  { "last_message", "Last Message" },
  { "description", "Description" },
  {},
};

u8 *
format_bgp_duration (u8 *s, va_list *args)
{
  u64 secs = va_arg (*args, f64);

  if (secs >= 86400)
    s = format (s, "%lud", secs / 86400);
  return format (s, "%02lu:%02lu:%02lu", secs / 3600 % 24, secs / 60 % 60, secs % 60);
}

static u8 *
format_bgp_peer_caps (u8 *s, va_list *args)
{
  u32 caps = va_arg (*args, u32);
  char *sep = "";

  if (caps == 0)
    return format (s, "-");
#define _(f, n)                                                                                    \
  if (caps & BGP_PEER_CAP_##f)                                                                     \
    {                                                                                              \
      s = format (s, "%s%s", sep, n);                                                              \
      sep = " ";                                                                                   \
    }
  foreach_bgp_peer_cap
#undef _
    return s;
}

static clib_error_t *
show_bgp_neighbors_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_main_t *bm = &bgp_main;
  f64 now = vlib_time_now (vm);
  bgp_show_t show;
  bgp_peer_t *p;

  bgp_show_init (&show, ctx, bgp_neighbor_columns);

  pool_foreach (p, bm->peers)
    {
      bgp_state_t state = bgp_peer_state (p);
      u32 n_in = 0, n_out = 0, afs = 0, n_accepted = 0, n_received = 0, ext_nh = 0, caps = 0;

      for (int i = 0; i < BGP_N_MSG_TYPES; i++)
	{
	  n_in += p->n_msgs_in[i];
	  n_out += p->n_msgs_out[i];
	}
      for (int af = 0; af < BGP_N_AFS; af++)
	{
	  n_accepted += p->n_accepted[af];
	  n_received += p->n_received[af];
	}

      for (int i = 0; i < 2; i++)
	if (p->conn_by_dir[i] != ~0 && bgp_conn_get (p->conn_by_dir[i])->state == state)
	  {
	    afs = bgp_conn_get (p->conn_by_dir[i])->afs;
	    ext_nh = bgp_conn_get (p->conn_by_dir[i])->ext_nh;
	    caps = bgp_conn_get (p->conn_by_dir[i])->caps;
	  }

      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", p->cfg.table_id);
      if (p->cfg.sw_if_index != ~0)
	bgp_show_str (&show, "address", "%U%%%U", format_ip_address, &p->cfg.addr,
		      format_vnet_sw_if_index_name, vnet_get_main (), p->cfg.sw_if_index);
      else
	bgp_show_str (&show, "address", "%U", format_ip_address, &p->cfg.addr);
      bgp_show_num (&show, "remote_as", p->cfg.remote_as);
      /* confed of a peer in another member AS of the confederation */
      bgp_show_str (&show, "type",
		    bgp_peer_is_ibgp (p) ? "ibgp" : (p->is_confed ? "confed" : "ebgp"));
      bgp_show_str (&show, "state", "%U", format_bgp_state, state);

      if (state == BGP_STATE_ESTABLISHED)
	bgp_show_str (&show, "uptime", "%U", format_bgp_duration, now - p->established_at);
      else
	bgp_show_str (&show, "uptime", p->n_established ? "-" : "never");

      bgp_show_num (&show, "msgs_in", n_in);
      bgp_show_num (&show, "msgs_out", n_out);
      bgp_show_num (&show, "received", n_received);
      bgp_show_num (&show, "prefixes", n_accepted);
      bgp_show_num (&show, "refused", p->n_refused);
      if (!p->bfd_active)
	bgp_show_str (&show, "bfd", "-");
      else
	bgp_show_str (&show, "bfd", p->bfd_up ? "up" : "down");
      bgp_show_str (&show, "afs", "%U", format_bgp_afs, state == BGP_STATE_ESTABLISHED ? afs : 0);
      /* IPv4 unicast with IPv6 next hops, RFC 8950 */
      bgp_show_str (&show, "ext_nh", state == BGP_STATE_ESTABLISHED && ext_nh ? "yes" : "no");

      bgp_show_str (&show, "peer_group", "%v", p->own.peer_group);
      bgp_show_str (&show, "dynamic", p->is_dynamic ? "yes" : "no");
      bgp_show_num (&show, "local_as", bgp_peer_open_as (p));
      bgp_show_str (&show, "capabilities", "%U", format_bgp_peer_caps, caps);

      if (p->last_error)
	bgp_show_str (&show, "last_error", "%s %U", p->last_error_sent ? "sent" : "received",
		      format_bgp_error, p->last_error);
      else
	bgp_show_str (&show, "last_error", "-");

      bgp_show_str (&show, "last_message", "%v", p->last_message);
      bgp_show_str (&show, "description", "%v", p->cfg.description);
      bgp_show_row_end (&show);
    }

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_neighbors_command, static) = {
  .path = "show bgp neighbors",
  .short_help = "Show the peers and the state of their sessions",
  .handler = show_bgp_neighbors_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_peer_group_columns[] = {
  { "peer_group", "Peer Group" },
  { "remote_as", "AS" },
  { "members", "Members" },
  { "dynamic", "Dynamic" },
  { "import_policy", "Import Policy" },
  { "export_policy", "Export Policy" },
  { "description", "Description" },
  {},
};

static clib_error_t *
show_bgp_peer_groups_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_peer_group_t *g;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_peer_group_columns);
  vec_foreach (g, bgp_main.peer_groups)
    {
      bgp_show_row (&show);
      bgp_show_str (&show, "peer_group", "%v", g->name);
      if (g->cfg.remote_as)
	bgp_show_num (&show, "remote_as", g->cfg.remote_as);
      else
	bgp_show_str (&show, "remote_as", "-");
      bgp_show_num (&show, "members", bgp_peer_group_members (g->name, 0));
      bgp_show_num (&show, "dynamic", bgp_peer_group_members (g->name, 1));
      bgp_show_str (&show, "import_policy", "%v", g->cfg.import_policy);
      bgp_show_str (&show, "export_policy", "%v", g->cfg.export_policy);
      bgp_show_str (&show, "description", "%v", g->cfg.description);
      bgp_show_row_end (&show);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_peer_groups_command, static) = {
  .path = "show bgp peer-groups",
  .short_help = "Show the peer groups and the number of their members",
  .handler = show_bgp_peer_groups_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_listen_range_columns[] = {
  { "vrf", "VRF" },
  { "prefix", "Prefix" },
  { "peer_group", "Peer Group" },
  { "peers", "Peers" },
  { "limit", "Limit" },
  { "refused", "Refused" },
  {},
};

static clib_error_t *
show_bgp_listen_ranges_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_listen_range_t *r;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_listen_range_columns);
  vec_foreach (r, bgp_main.listen_ranges)
    {
      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", r->table_id);
      bgp_show_str (&show, "prefix", "%U", format_ip_prefix, &r->pfx);
      bgp_show_str (&show, "peer_group", "%v", r->peer_group);
      bgp_show_num (&show, "peers", bgp_listen_range_peers (r));
      bgp_show_num (&show, "limit", r->limit);
      bgp_show_num (&show, "refused", r->n_refused);
      bgp_show_row_end (&show);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_listen_ranges_command, static) = {
  .path = "show bgp listen-ranges",
  .short_help = "Show the prefixes whose connections are accepted, with their peers and the "
		"connections which were refused",
  .handler = show_bgp_listen_ranges_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_group_columns[] = {
  { "vrf", "VRF" },
  { "group", "Group" },
  { "type", "Type" },
  { "export_policy", "Export Policy" },
  { "routes", "Routes" },
  { "neighbors", "Neighbors" },
  {},
};

static clib_error_t *
show_bgp_update_groups_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_main_t *bm = &bgp_main;
  bgp_show_t show;
  bgp_group_t *g;

  bgp_show_init (&show, ctx, bgp_group_columns);

  pool_foreach (g, bm->groups)
    {
      u32 n_routes = 0, *ci;
      u8 *nbrs = 0;

      for (int af = 0; af < BGP_N_AFS; af++)
	n_routes += hash_elts (g->adj_out[af]);
      vec_foreach (ci, g->conns)
	nbrs = format (nbrs, "%s%U", ci == g->conns ? "" : " ", format_ip_address,
		       &bgp_peer_get (bgp_conn_get (*ci)->peer_index)->cfg.addr);

      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", g->table_id);
      bgp_show_num (&show, "group", g - bm->groups);
      if (g->is_ibgp)
	bgp_show_str (&show, "type", g->route_reflector_client ? "ibgp rr-client" : "ibgp");
      else
	bgp_show_str (&show, "type", "ebgp AS %u", g->peer_as);
      bgp_show_str (&show, "export_policy", "%v", g->export_policy);
      bgp_show_num (&show, "routes", n_routes);
      bgp_show_str (&show, "neighbors", "%v", nbrs);
      bgp_show_row_end (&show);
      vec_free (nbrs);
    }

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_update_groups_command, static) = {
  .path = "show bgp update-groups",
  .short_help = "Show the update groups, the peers which share their Adj-RIB-Out",
  .handler = show_bgp_update_groups_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_route_columns[] = {
  { "vrf", "VRF" },
  { "prefix", "Network" },
  { "best", "Best" },
  { "stale", "Stale" },
  { "from", "From" },
  { "path_id", "PathId" },
  { "next_hop", "Next Hop" },
  { "vni", "VNI" },
  { "local_pref", "LocPrf" },
  { "med", "MED" },
  { "as_path", "AS Path" },
  { "origin", "Origin" },
  { "communities", "Communities" },
  { "ext_communities", "Ext Communities" },
  { "large_communities", "Large Communities" },
  { "rpki", "RPKI" },
  { "from_vrf", "From VRF" },
  { "originator_id", "Originator" },
  { "cluster_list", "Cluster List" },
  {},
};

static u8 *
format_bgp_communities (u8 *s, va_list *args)
{
  u32 *communities = va_arg (*args, u32 *), *c;

  vec_foreach (c, communities)
    s = format (s, "%s%U", c > communities ? " " : "", format_bgp_community, *c);
  return s;
}

u8 *
format_bgp_ext_communities (u8 *s, va_list *args)
{
  u64 *communities = va_arg (*args, u64 *), *c;

  vec_foreach (c, communities)
    s = format (s, "%s%U", c > communities ? " " : "", format_bgp_ext_community, *c);
  return s;
}

static u8 *
format_bgp_large_communities (u8 *s, va_list *args)
{
  bgp_large_community_t *communities = va_arg (*args, bgp_large_community_t *), *c;

  vec_foreach (c, communities)
    s = format (s, "%s%U", c > communities ? " " : "", format_bgp_large_community, c);
  return s;
}

static u8 *
format_bgp_cluster_list (u8 *s, va_list *args)
{
  u32 *cluster_list = va_arg (*args, u32 *), *c;

  vec_foreach (c, cluster_list)
    s = format (s, "%s%U", c > cluster_list ? " " : "", format_ip4_address, c);
  return s;
}

/* the path with the attributes, which are those of the path itself, those which
   were received, or, if is_advertised, those which were sent */
static void
bgp_show_route (bgp_show_t *show, bgp_dest_t *d, bgp_path_t *path, u32 attr_index,
		int is_advertised)
{
  bgp_main_t *bm = &bgp_main;
  bgp_attr_t *a = bgp_attr_get (attr_index);
  char *best = path - d->paths == d->best ? "*" : "";

  if (path->rejected)
    best = "rejected";
  else if (path->damped)
    best = "damped";
  else if (!bgp_nh_is_reachable (path->nh_index))
    best = "unreachable";

  bgp_show_row (show);
  bgp_show_num (show, "vrf", d->pfx.table_id);
  bgp_show_str (show, "prefix", "%U", format_bgp_prefix, &d->pfx);
  bgp_show_str (show, "best", best);
  if (path->stale)
    bgp_show_str (show, "stale", "stale");

  if (path->peer_index == ~0 && !is_advertised)
    {
      bgp_show_str (show, "from", "local");
      bgp_show_str (show, "path_id", "-");
      bgp_show_str (show, "next_hop", "-");
    }
  else
    {
      bgp_peer_t *p = path->peer_index == ~0 ? 0 : bgp_peer_get (path->peer_index);
      bgp_conn_t *c = 0;

      if (p && p->established_conn != ~0)
	c = bgp_conn_get (p->established_conn);

      if (p)
	bgp_show_str (show, "from", "%U", format_ip_address, &p->cfg.addr);
      else
	bgp_show_str (show, "from", "local");
      /* 0 is a valid identifier when the peer sends them */
      if (path->path_id || (p && c && c->add_path_rx & 1 << d->pfx.af))
	bgp_show_num (show, "path_id", path->path_id);
      else
	bgp_show_str (show, "path_id", "-");
      if (ip6_address_is_zero (&a->next_hop_ll))
	bgp_show_str (show, "next_hop", "%U", format_ip46_address, &a->next_hop, IP46_TYPE_ANY);
      else
	bgp_show_str (show, "next_hop", "%U %U", format_ip46_address, &a->next_hop, IP46_TYPE_IP6,
		      format_ip6_address, &a->next_hop_ll);
    }

  /* the label of a MAC/IP route, of an inclusive multicast route it is
     in the PMSI tunnel attribute */
  if (a->evpn && a->evpn->n_labels)
    bgp_show_num (show, "vni", a->evpn->labels[0]);
  else if (vec_len (a->pmsi) >= 5)
    bgp_show_num (show, "vni", a->pmsi[2] << 16 | a->pmsi[3] << 8 | a->pmsi[4]);

  bgp_show_num (show, "local_pref", a->has_local_pref ? a->local_pref : BGP_DEFAULT_LOCAL_PREF);
  if (a->has_med)
    bgp_show_num (show, "med", a->med);
  else
    bgp_show_str (show, "med", "-");
  bgp_show_str (show, "as_path", "%U", format_bgp_as_path, a->as_path);
  bgp_show_str (show, "origin", "%U", format_bgp_origin, a->origin);
  bgp_show_str (show, "communities", "%U", format_bgp_communities, a->communities);
  bgp_show_str (show, "ext_communities", "%U", format_bgp_ext_communities, a->ext_communities);
  bgp_show_str (show, "large_communities", "%U", format_bgp_large_communities,
		a->large_communities);
  if (d->pfx.af != BGP_AF_L2VPN_EVPN && vec_len (bm->rpki.vrps))
    bgp_show_str (show, "rpki", "%U", format_bgp_rpki_state,
		  bgp_rpki_route_state (&d->pfx, bgp_attr_get (path->attr_in)));
  if (path->from_table != ~0)
    bgp_show_num (show, "from_vrf", path->from_table);
  if (a->originator_id.as_u32)
    bgp_show_str (show, "originator_id", "%U", format_ip4_address, &a->originator_id);
  if (vec_len (a->cluster_list))
    bgp_show_str (show, "cluster_list", "%U", format_bgp_cluster_list, a->cluster_list);
  bgp_show_row_end (show);
}

static clib_error_t *
show_bgp_routes_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_path_t *path;
  bgp_show_t show;
  bgp_dest_t *d;

  bgp_show_init (&show, ctx, bgp_route_columns);
  pool_foreach (d, bgp_main.dests)
    vec_foreach (path, d->paths)
      bgp_show_route (&show, d, path, path->attr_index, 0);
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_routes_command, static) = {
  .path = "show bgp routes",
  .short_help = "Show the paths of the destinations, * marks the best one",
  .handler = show_bgp_routes_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_evpn_vni_columns[] = {
  { "vrf", "VRF" },
  { "vni", "VNI" },
  { "bridge_domain", "BD" },
  { "type", "Type" },
  { "state", "State" },
  { "local_address", "Local Address" },
  { "rd", "RD" },
  { "import_rts", "Import RTs" },
  { "export_rts", "Export RTs" },
  { "local_macs", "Local MACs" },
  { "remote_macs", "Remote MACs" },
  { "tunnels", "Tunnels" },
  {},
};

static clib_error_t *
show_bgp_evpn_vnis_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_vni_t *v;
  bgp_evpn_mac_t *m;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_evpn_vni_columns);

  pool_foreach (v, bgp_evpn_main.vnis)
    {
      u32 n_local = 0, n_remote = 0;

      pool_foreach (m, v->macs)
	{
	  n_local += m->local_sw_if_index != ~0;
	  n_remote += m->tunnel != ~0 || m->es_sw_if_index != ~0;
	}

      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", v->cfg.table_id);
      bgp_show_num (&show, "vni", v->cfg.vni);
      bgp_show_num (&show, "bridge_domain", v->cfg.bd_id);
      bgp_show_str (&show, "type", v->cfg.is_l3 ? "l3" : "l2");
      if (v->bd_index == ~0)
	bgp_show_str (&show, "state", "no bridge domain");
      else
	{
	  bgp_show_str (&show, "state", v->cfg.is_l3 && v->bvi_sw_if_index == ~0 ? "no BVI" : "up");
	  bgp_show_str (&show, "local_address", "%U", format_ip46_address, &v->local,
			IP46_TYPE_ANY);
	  bgp_show_str (&show, "rd", "%U", format_bgp_evpn_rd, v->rd);
	  bgp_show_str (&show, "import_rts", "%U", format_bgp_ext_communities, v->import_rts);
	  bgp_show_str (&show, "export_rts", "%U", format_bgp_ext_communities, v->export_rts);
	}
      bgp_show_num (&show, "local_macs", n_local);
      bgp_show_num (&show, "remote_macs", n_remote);
      bgp_show_num (&show, "tunnels", pool_elts (v->tunnels));
      bgp_show_row_end (&show);
    }

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_evpn_vnis_command, static) = {
  .path = "show bgp evpn vnis",
  .short_help = "Show the VNIs of EVPN",
  .handler = show_bgp_evpn_vnis_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_evpn_mac_columns[] = {
  { "vrf", "VRF" },
  { "vni", "VNI" },
  { "mac", "MAC Address" },
  { "type", "Type" },
  { "static", "Static" },
  { "sequence", "Seq" },
  { "interface", "Interface" },
  { "vtep", "VTEP" },
  { "segment", "Segment" },
  { "moves", "Moves" },
  { "duplicate", "Duplicate" },
  { "ips", "Answered" },
  {},
};

static u8 *
format_bgp_evpn_ip_keys (u8 *s, va_list *args)
{
  bgp_evpn_ip_key_t *ips = va_arg (*args, bgp_evpn_ip_key_t *), *k;

  vec_foreach (k, ips)
    s = format (s, "%s%U", k > ips ? " " : "", format_ip46_address, &k->addr,
		k->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4);
  return s;
}

static clib_error_t *
show_bgp_evpn_macs_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_vni_t *v;
  bgp_evpn_mac_t *m;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_evpn_mac_columns);

  pool_foreach (v, bgp_evpn_main.vnis)
    pool_foreach (m, v->macs)
      {
	int is_local = m->local_sw_if_index != ~0;
	u32 sw_if_index = m->local_sw_if_index, seq = m->local_seq;
	bgp_evpn_tunnel_t *t = 0;
	u8 is_static = m->local_static, *esi = m->local_esi;

	if (m->frozen_at)
	  {
	    seq = m->last_seq;
	    esi = 0;
	  }
	else if (!is_local)
	  {
	    bgp_attr_t *best = bgp_evpn_mac_best (m);

	    if (best == 0 || (m->tunnel == ~0 && m->es_sw_if_index == ~0))
	      continue;
	    sw_if_index = m->es_sw_if_index;
	    if (m->tunnel != ~0)
	      {
		t = pool_elt_at_index (v->tunnels, m->tunnel);
		sw_if_index = t->sw_if_index;
	      }
	    seq = bgp_evpn_mac_mobility (best, &is_static);
	    esi = best->evpn->esi;
	  }

	bgp_show_row (&show);
	bgp_show_num (&show, "vrf", v->cfg.table_id);
	bgp_show_num (&show, "vni", v->cfg.vni);
	bgp_show_str (&show, "mac", "%U", format_ethernet_address, m->mac);
	bgp_show_str (&show, "type", m->frozen_at ? "duplicate" : is_local ? "local" : "remote");
	bgp_show_str (&show, "static", is_static ? "yes" : "no");
	bgp_show_num (&show, "sequence", seq);
	if (sw_if_index == ~0)
	  bgp_show_str (&show, "interface", "-");
	else
	  bgp_show_str (&show, "interface", "%U", format_vnet_sw_if_index_name, vnet_get_main (),
			sw_if_index);
	if (t)
	  bgp_show_str (&show, "vtep", "%U", format_ip46_address, &t->addr, IP46_TYPE_ANY);
	else
	  bgp_show_str (&show, "vtep", "-");
	if (esi == 0 || bgp_evpn_esi_is_zero (esi))
	  bgp_show_str (&show, "segment", "-");
	else
	  bgp_show_str (&show, "segment", "%U", format_bgp_esi, esi);
	bgp_show_num (&show, "moves", m->n_moves);
	if (m->frozen_at)
	  bgp_show_str (&show, "duplicate", "%U", format_bgp_duration,
			vlib_time_now (vm) - m->frozen_at);
	else
	  bgp_show_str (&show, "duplicate", "-");
	bgp_show_str (&show, "ips", "%U", format_bgp_evpn_ip_keys, m->ips);
	bgp_show_row_end (&show);
      }

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_evpn_macs_command, static) = {
  .path = "show bgp evpn macs",
  .short_help = "Show the MAC addresses of the VNIs of EVPN, local ones and those of the peers",
  .handler = show_bgp_evpn_macs_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_evpn_tunnel_columns[] = {
  { "vrf", "VRF" },
  { "vni", "VNI" },
  { "vtep", "VTEP" },
  { "interface", "Interface" },
  { "macs", "MACs" },
  { "prefixes", "Prefixes" },
  { "router_mac", "Router MAC" },
  { "flood", "Flood" },
  {},
};

static clib_error_t *
show_bgp_evpn_tunnels_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_tunnel_t *t;
  bgp_evpn_vni_t *v;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_evpn_tunnel_columns);

  pool_foreach (v, bgp_evpn_main.vnis)
    pool_foreach (t, v->tunnels)
      {
	bgp_show_row (&show);
	bgp_show_num (&show, "vrf", v->cfg.table_id);
	bgp_show_num (&show, "vni", v->cfg.vni);
	bgp_show_str (&show, "vtep", "%U", format_ip46_address, &t->addr, IP46_TYPE_ANY);
	if (t->sw_if_index == ~0)
	  bgp_show_str (&show, "interface", "failed");
	else
	  bgp_show_str (&show, "interface", "%U", format_vnet_sw_if_index_name, vnet_get_main (),
			t->sw_if_index);
	bgp_show_num (&show, "macs", t->n_macs);
	bgp_show_num (&show, "prefixes", t->n_prefixes);
	if (t->n_prefixes)
	  bgp_show_str (&show, "router_mac", "%U", format_ethernet_address, t->rmac);
	else
	  bgp_show_str (&show, "router_mac", "-");
	bgp_show_str (&show, "flood", t->n_floods ? "yes" : "no");
	bgp_show_row_end (&show);
      }

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_evpn_tunnels_command, static) = {
  .path = "show bgp evpn tunnels",
  .short_help = "Show the VXLAN tunnels to the peers of EVPN",
  .handler = show_bgp_evpn_tunnels_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_evpn_prefix_columns[] = {
  { "vrf", "VRF" },
  { "vni", "VNI" },
  { "prefix", "Prefix" },
  { "table", "Table" },
  { "next_hops", "Next Hops" },
  {},
};

static clib_error_t *
show_bgp_evpn_prefixes_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_ip_nh_t *nh;
  bgp_evpn_vni_t *v;
  bgp_evpn_ip_t *p;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_evpn_prefix_columns);

  pool_foreach (v, bgp_evpn_main.vnis)
    pool_foreach (p, v->ips)
      {
	u8 *s = 0;

	vec_foreach (nh, p->nhs)
	  s = format (s, "%s%U", nh > p->nhs ? " " : "", format_ip46_address, &nh->addr,
		      IP46_TYPE_ANY);

	bgp_show_row (&show);
	bgp_show_num (&show, "vrf", v->cfg.table_id);
	bgp_show_num (&show, "vni", v->cfg.vni);
	bgp_show_str (&show, "prefix", "%U/%u", format_ip46_address, &p->key.addr,
		      p->key.is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, p->key.len);
	if (v->bvi_sw_if_index == ~0)
	  bgp_show_str (&show, "table", "-");
	else
	  bgp_show_num (&show, "table",
			fib_table_get_table_id (v->fib_index[p->key.is_ip6], p->key.is_ip6));
	bgp_show_str (&show, "next_hops", "%v", s);
	bgp_show_row_end (&show);
	vec_free (s);
      }

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_evpn_prefixes_command, static) = {
  .path = "show bgp evpn prefixes",
  .short_help = "Show the IP prefixes of the peers of EVPN",
  .handler = show_bgp_evpn_prefixes_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_evpn_segment_columns[] = {
  { "vrf", "VRF" },
  { "segment", "Segment" },
  { "interface", "Interface" },
  { "vni", "VNI" },
  { "mode", "Mode" },
  { "forwarder", "Designated Forwarder" },
  { "algorithm", "Algorithm" },
  { "pes", "PEs" },
  {},
};

static u8 *
format_bgp_addresses (u8 *s, va_list *args)
{
  ip46_address_t *addrs = va_arg (*args, ip46_address_t *), *a;

  vec_foreach (a, addrs)
    s = format (s, "%s%U", a > addrs ? " " : "", format_ip46_address, a, IP46_TYPE_ANY);
  return s;
}

/* the ports first, then the segments of the peers which have none here */
static clib_error_t *
show_bgp_evpn_segments_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_segment_t *s;
  bgp_evpn_es_t *es;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_evpn_segment_columns);

  pool_foreach (es, em->es)
    {
      bgp_show_row (&show);
      if (es->vni_index != ~0)
	{
	  bgp_evpn_vni_t *v = pool_elt_at_index (em->vnis, es->vni_index);

	  bgp_show_num (&show, "vrf", v->cfg.table_id);
	  bgp_show_num (&show, "vni", v->cfg.vni);
	}
      bgp_show_str (&show, "segment", "%U", format_bgp_esi, es->esi);
      bgp_show_str (&show, "interface", "%U", format_vnet_sw_if_index_name, vnet_get_main (),
		    es->sw_if_index);
      bgp_show_str (&show, "mode", es->single_active ? "single-active" : "all-active");
      bgp_show_str (&show, "forwarder",
		    es->vni_index == ~0 ? "-" :
		    es->df_at		? "waiting" :
		    es->is_df		? "yes" :
					  "no");
      bgp_show_str (&show, "algorithm", "%U", format_bgp_evpn_df_alg, (u32) es->df_alg);
      bgp_show_str (&show, "pes", "%U", format_bgp_addresses, es->members);
      bgp_show_row_end (&show);
    }

  pool_foreach (s, em->segments)
    {
      ip46_address_t *pes;
      u8 single_active;

      pool_foreach (es, em->es)
	if (es->vni_index != ~0 && em->vnis[es->vni_index].cfg.table_id == s->key.table_id &&
	    memcmp (es->esi, s->key.esi, sizeof (es->esi)) == 0)
	  goto next;

      pes = bgp_evpn_es_pes (0, s->key.table_id, s->key.esi, &single_active);
      if (vec_len (pes))
	{
	  bgp_show_row (&show);
	  bgp_show_num (&show, "vrf", s->key.table_id);
	  bgp_show_str (&show, "segment", "%U", format_bgp_esi, s->key.esi);
	  bgp_show_str (&show, "interface", "-");
	  bgp_show_str (&show, "mode", single_active ? "single-active" : "all-active");
	  bgp_show_str (&show, "pes", "%U", format_bgp_addresses, pes);
	  bgp_show_row_end (&show);
	}
      vec_free (pes);
    next:;
    }

  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_evpn_segments_command, static) = {
  .path = "show bgp evpn segments",
  .short_help = "Show the Ethernet segments of EVPN, those of the interfaces and of the peers",
  .handler = show_bgp_evpn_segments_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_aggregate_columns[] = {
  { "vrf", "VRF" },
  { "prefix", "Aggregate" },
  { "routes", "Routes" },
  { "summary_only", "Summary Only" },
  { "originated", "Originated" },
  {},
};

static clib_error_t *
show_bgp_aggregates_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_aggregate_t *g;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_aggregate_columns);
  vec_foreach (g, bgp_main.aggregates)
    {
      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", g->pfx.table_id);
      bgp_show_str (&show, "prefix", "%U", format_bgp_prefix, &g->pfx);
      bgp_show_num (&show, "routes", g->n_routes);
      bgp_show_str (&show, "summary_only", g->summary_only ? "yes" : "no");
      bgp_show_str (&show, "originated", g->is_originated ? "yes" : "no");
      bgp_show_row_end (&show);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_aggregates_command, static) = {
  .path = "show bgp aggregates",
  .short_help = "Show the aggregates and the number of the routes in them",
  .handler = show_bgp_aggregates_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_route_target_columns[] = {
  { "vrf", "VRF" },
  { "import_rts", "Import RTs" },
  { "export_rts", "Export RTs" },
  { "imported", "Imported" },
  {},
};

static clib_error_t *
show_bgp_route_targets_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_vrf_rts_t *r;
  bgp_path_t *path;
  bgp_show_t show;
  bgp_dest_t *d;

  bgp_show_init (&show, ctx, bgp_route_target_columns);
  vec_foreach (r, bgp_main.vrf_rts)
    {
      u32 n = 0;

      pool_foreach (d, bgp_main.dests)
	if (d->pfx.table_id == r->table_id)
	  vec_foreach (path, d->paths)
	    n += path->from_table != ~0;
      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", r->table_id);
      bgp_show_str (&show, "import_rts", "%U", format_bgp_ext_communities, r->import_rts);
      bgp_show_str (&show, "export_rts", "%U", format_bgp_ext_communities, r->export_rts);
      bgp_show_num (&show, "imported", n);
      bgp_show_row_end (&show);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_route_targets_command, static) = {
  .path = "show bgp route-targets",
  .short_help = "Show the route targets of the VRFs and the number of the imported paths",
  .handler = show_bgp_route_targets_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_damp_columns[] = {
  { "vrf", "VRF" },	{ "prefix", "Network" }, { "from", "From" },	  { "penalty", "Penalty" },
  { "flaps", "Flaps" }, { "state", "State" },	 { "reuse", "Reuse In" }, {},
};

static clib_error_t *
show_bgp_dampening_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_damp_main_t *dm = &bgp_main.damp;
  f64 now = vlib_time_now (vm);
  bgp_show_t show;
  bgp_damp_t *r;

  bgp_show_init (&show, ctx, bgp_damp_columns);
  pool_foreach (r, dm->routes)
    {
      f64 penalty = bgp_damp_penalty (r, now);

      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", r->key.pfx.table_id);
      bgp_show_str (&show, "prefix", "%U", format_bgp_prefix, &r->key.pfx);
      bgp_show_str (&show, "from", "%U", format_ip_address,
		    &bgp_peer_get (r->key.peer_index)->cfg.addr);
      bgp_show_num (&show, "penalty", penalty);
      bgp_show_num (&show, "flaps", r->n_flaps);
      bgp_show_str (&show, "state", r->is_suppressed ? "suppressed" : "used");
      if (r->is_suppressed && penalty > dm->cfg.reuse)
	bgp_show_str (&show, "reuse", "%U", format_bgp_duration,
		      dm->cfg.half_life * log2 (penalty / dm->cfg.reuse));
      else
	bgp_show_str (&show, "reuse", "-");
      bgp_show_row_end (&show);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_dampening_command, static) = {
  .path = "show bgp dampening",
  .short_help = "Show the routes which flapped and their penalties",
  .handler = show_bgp_dampening_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_rpki_cache_columns[] = {
  { "vrf", "VRF" },
  { "address", "Cache" },
  { "port", "Port" },
  { "state", "State" },
  { "uptime", "Up" },
  { "version", "Version" },
  { "serial", "Serial" },
  { "vrps", "VRPs" },
  { "updated", "Updated" },
  { "refresh", "Refresh" },
  { "retry", "Retry" },
  { "expire", "Expire" },
  { "last_error", "Last Error" },
  {},
};

static clib_error_t *
show_bgp_rpki_caches_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  f64 now = vlib_time_now (vm);
  bgp_client_t *cl;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_rpki_cache_columns);
  pool_foreach (cl, bgp_main.clients)
    {
      bgp_rpki_cache_t *r = &cl->rpki;

      if (cl->type != BGP_CLIENT_RPKI)
	continue;
      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", cl->table_id);
      bgp_show_str (&show, "address", "%U", format_ip_address, &cl->addr);
      bgp_show_num (&show, "port", cl->port);
      bgp_show_str (&show, "state", cl->is_up ? "up" : "down");
      if (cl->is_up)
	bgp_show_str (&show, "uptime", "%U", format_bgp_duration, now - cl->up_at);
      else
	bgp_show_str (&show, "uptime", "-");
      bgp_show_num (&show, "version", r->version);
      if (r->has_data)
	{
	  bgp_show_num (&show, "serial", r->serial);
	  bgp_show_str (&show, "updated", "%U", format_bgp_duration, now - r->data_at);
	}
      else
	{
	  bgp_show_str (&show, "serial", "-");
	  bgp_show_str (&show, "updated", "-");
	}
      bgp_show_num (&show, "vrps", vec_len (r->vrps));
      bgp_show_num (&show, "refresh", r->refresh);
      bgp_show_num (&show, "retry", r->retry);
      bgp_show_num (&show, "expire", r->expire);
      bgp_show_str (&show, "last_error", "%v", cl->last_error);
      bgp_show_row_end (&show);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_rpki_caches_command, static) = {
  .path = "show bgp rpki caches",
  .short_help = "Show the RTR caches",
  .handler = show_bgp_rpki_caches_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_rpki_roa_columns[] = {
  { "prefix", "Prefix" },
  { "max_length", "Max Length" },
  { "origin_as", "Origin AS" },
  {},
};

static clib_error_t *
show_bgp_rpki_roas_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_show_t show;
  bgp_vrp_t *v;

  bgp_show_init (&show, ctx, bgp_rpki_roa_columns);
  vec_foreach (v, bgp_main.rpki.vrps)
    {
      bgp_show_row (&show);
      bgp_show_str (&show, "prefix", "%U/%u", format_ip46_address, &v->addr,
		    v->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, v->len);
      bgp_show_num (&show, "max_length", v->max_len);
      bgp_show_num (&show, "origin_as", v->asn);
      bgp_show_row_end (&show);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_rpki_roas_command, static) = {
  .path = "show bgp rpki roas",
  .short_help = "Show the VRPs of the caches and the static ones",
  .handler = show_bgp_rpki_roas_command_fn,
  .is_structured = 1,
};

static clib_error_t *
show_bgp_rpki_validate_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  ip46_address_t addr;
  ip_prefix_t pfx;

  bgp_cli_prefix (cli_get (ctx, "prefix"), &pfx);
  ip_prefix_normalize (&pfx);
  ip_address_to_46 (&pfx.addr, &addr);
  vlib_cli_output (vm, "%U", format_bgp_rpki_state,
		   bgp_rpki_validate (&addr, ip_prefix_version (&pfx) == AF_IP6, pfx.len,
				      cli_u64 (ctx, "origin-as", 0)));
  return 0;
}

VLIB_CLI_COMMAND (show_bgp_rpki_validate_command, static) = {
  .path = "show bgp rpki validate",
  .short_help = "Show the state of a route: valid, invalid or not-found",
  .args = CLI_ARGS (CLI_VALUE ("prefix", cli_type_ip_prefix),
		    CLI_KEYWORD ("origin-as", cli_type_u32)),
  .handler = show_bgp_rpki_validate_command_fn,
};

#define BGP_CLI_SHOW_PEER_ARGS                                                                     \
  CLI_ARGS (CLI_VALUE ("address", cli_type_ip_address),                                            \
	    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given"),             \
	    CLI_OPT_KEYWORD ("interface", cli_type_sw_interface,                                   \
			     .help = "of a peer on a link-local address"))

static bgp_peer_t *
bgp_cli_peer (cli_ctx_t *ctx)
{
  ip_address_t addr;

  bgp_cli_address (cli_get (ctx, "address"), &addr);
  return bgp_peer_find_by_config (&addr, cli_u64 (ctx, "vrf", 0), cli_index (ctx, "interface"));
}

static clib_error_t *
show_bgp_received_routes_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_peer_t *p = bgp_cli_peer (ctx);
  bgp_path_t *path;
  bgp_show_t show;
  bgp_dest_t *d;

  if (p == 0)
    return clib_error_return (0, "there is no such peer");

  bgp_show_init (&show, ctx, bgp_route_columns);
  pool_foreach (d, bgp_main.dests)
    vec_foreach (path, d->paths)
      if (path->peer_index == p - bgp_main.peers && path->from_table == ~0)
	bgp_show_route (&show, d, path, path->attr_in, 0);
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_received_routes_command, static) = {
  .path = "show bgp received-routes",
  .short_help = "Show the routes of a peer as it sent them, before the import policy",
  .args = BGP_CLI_SHOW_PEER_ARGS,
  .handler = show_bgp_received_routes_command_fn,
  .is_structured = 1,
};

static clib_error_t *
show_bgp_advertised_routes_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_peer_t *p = bgp_cli_peer (ctx);
  bgp_conn_t *c = 0;
  bgp_path_t *path;
  bgp_show_t show;
  bgp_group_t *g;
  u32 attr_index;
  u64 key;

  if (p == 0)
    return clib_error_return (0, "there is no such peer");

  bgp_show_init (&show, ctx, bgp_route_columns);
  if (p->established_conn != ~0)
    c = bgp_conn_get (p->established_conn);
  if (c && c->group_index != ~0)
    {
      g = pool_elt_at_index (bgp_main.groups, c->group_index);
      for (int af = 0; af < BGP_N_AFS; af++)
	hash_foreach (key, attr_index, g->adj_out[af], ({
			bgp_dest_t *d = bgp_dest_get (bgp_adj_out_key_dest (key));
			u32 id = bgp_adj_out_key_id (key);
			bgp_path_t none = { .peer_index = ~0, .from_table = ~0 }, *sent = &none;

			/* the path may have changed since */
			if (id == 0 && d->best != ~0)
			  sent = d->paths + d->best;
			vec_foreach (path, d->paths)
			  if (id && path->local_id == id)
			    sent = path;
			bgp_show_route (&show, d, sent, attr_index, 1);
		      }));
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_advertised_routes_command, static) = {
  .path = "show bgp advertised-routes",
  .short_help = "Show the routes which a peer has from VPP, with the attributes it got",
  .args = BGP_CLI_SHOW_PEER_ARGS,
  .handler = show_bgp_advertised_routes_command_fn,
  .is_structured = 1,
};

static const cli_column_t bgp_bmp_columns[] = {
  { "vrf", "VRF" },
  { "address", "Station" },
  { "port", "Port" },
  { "state", "State" },
  { "uptime", "Up" },
#define _(f, s) { s, s },
  foreach_bgp_bmp_msg
#undef _
  { "last_error", "Last Error" },
  {},
};

static clib_error_t *
show_bgp_bmp_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  static char *names[] = {
#define _(f, s) [BGP_BMP_##f] = s,
    foreach_bgp_bmp_msg
#undef _
  };
  f64 now = vlib_time_now (vm);
  bgp_client_t *cl;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_bmp_columns);
  pool_foreach (cl, bgp_main.clients)
    {
      if (cl->type != BGP_CLIENT_BMP)
	continue;
      bgp_show_row (&show);
      bgp_show_num (&show, "vrf", cl->table_id);
      bgp_show_str (&show, "address", "%U", format_ip_address, &cl->addr);
      bgp_show_num (&show, "port", cl->port);
      bgp_show_str (&show, "state", cl->is_up ? "up" : "down");
      if (cl->is_up)
	bgp_show_str (&show, "uptime", "%U", format_bgp_duration, now - cl->up_at);
      else
	bgp_show_str (&show, "uptime", "-");
      for (int i = 0; i < BGP_BMP_N_MSGS; i++)
	bgp_show_num (&show, names[i], cl->bmp.n_msgs[i]);
      bgp_show_str (&show, "last_error", "%v", cl->last_error);
      bgp_show_row_end (&show);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_bmp_command, static) = {
  .path = "show bgp bmp",
  .short_help = "Show the BMP stations and the number of the messages to them",
  .handler = show_bgp_bmp_command_fn,
  .is_structured = 1,
};
