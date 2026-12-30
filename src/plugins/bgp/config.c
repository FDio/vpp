/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/ethernet/config_types.h>
#include <vnet/fib/fib_config.h>
#include <bgp/evpn.h>

typedef struct
{
  u32 alg, send_id, recv_id;
  u8 *secret, *secret_hex;
  u8 exclude_options;
} bgp_config_key_t;

/* a neighbor, or a peer group with its name */
typedef struct
{
  u8 *name, *peer_group;
  ip_address_t address, local_address;
  u8 *interface, *vrf, *description, *import_policy, *export_policy, *shutdown_message;
  u32 remote_as, *afs;
  u16 hold_time, keepalive, connect_retry;
  u32 maximum_prefix, maximum_prefix_restart, add_path, bfd_interval, bfd_multiplier;
  u8 bfd, ttl_security, passive, shutdown, route_reflector_client, graceful_restart;
  u32 local_as, allowas_in, remove_private_as, advertisement_interval;
  u8 next_hop_self, dual_as, prepend_inbound, allowas_out, first_as_check;
  bgp_config_key_t *keys;
} bgp_config_neighbor_t;

typedef struct
{
  ip_prefix_t prefix;
  u8 *peer_group, *vrf;
  u32 limit;
} bgp_config_listen_range_t;

typedef struct
{
  u8 *name;
  u32 asn, maximum_paths, restart_time, stale_time, confed_id;
  u8 multipath_any_as;
  ip_address_t router_id, cluster_id;
  u32 *confed_peers;
} bgp_config_vrf_t;

typedef struct
{
  ip_prefix_t *prefixes;
  u32 ge, le, as_path_contains, action, local_pref, med, prepend;
  u8 *community, **add_communities;
  u8 *ext_community, **add_ext_communities;
  u8 *large_community, **add_large_communities;
  u8 **delete_communities, **delete_ext_communities, **delete_large_communities;
  u8 delete_all_communities;
  u8 *as_path_regex, *next_hop;
  u32 rpki;
} bgp_config_term_t;

typedef struct
{
  u8 *name;
  bgp_config_term_t *terms;
} bgp_config_policy_t;

typedef struct
{
  u32 vni, bridge_domain;
  u8 *vrf, *rd, **import_rts, **export_rts, **rt_sets;
  ip_address_t local_address;
  u8 l3, arp_suppress;
  u32 *redistribute;
  ip_prefix_t *networks;
} bgp_config_evpn_vni_t;

typedef struct
{
  u8 *esi, *interface;
  u8 single_active;
  u32 df_algorithm, df_preference;
} bgp_config_evpn_segment_t;

typedef struct
{
  u8 *name;
  u8 **import_rts, **export_rts;
} bgp_config_evpn_rt_set_t;

typedef struct
{
  u32 vni;
  u8 *vrf;
  mac_address_t mac;
  ip_address_t ip;
  u8 is_static;
} bgp_config_evpn_route_t;

typedef struct
{
  u32 max_moves, time;
  u8 disable;
} bgp_config_evpn_dup_t;

typedef struct
{
  u32 ip4, ip6, evpn, per_vni, tunnels, min_free_memory;
} bgp_config_limits_t;

typedef struct
{
  u8 *vrf;
  u8 **import_rts, **export_rts;
} bgp_config_route_targets_t;

typedef struct
{
  u8 enable;
  u32 half_life, reuse, suppress, max_suppress;
} bgp_config_dampening_t;

typedef struct
{
  ip_address_t address, local_address;
  u8 *vrf;
  u32 port, refresh, retry, expire;
} bgp_config_rpki_cache_t;

typedef struct
{
  ip_prefix_t prefix;
  u32 origin_as, max_length;
} bgp_config_rpki_roa_t;

typedef struct
{
  ip_address_t address, local_address;
  u8 *vrf;
  u32 port, retry;
} bgp_config_bmp_station_t;

typedef struct
{
  bgp_config_rpki_cache_t *caches;
  bgp_config_rpki_roa_t *roas;
  u8 reject_invalid;
} bgp_config_rpki_t;

typedef struct
{
  u32 asn, maximum_paths, restart_time, stale_time, confed_id;
  u8 multipath_any_as;
  ip_address_t router_id, cluster_id;
  u32 *confed_peers;
  bgp_config_limits_t limits;
  bgp_config_route_targets_t *route_targets;
  bgp_config_dampening_t dampening;
  bgp_config_rpki_t rpki;
  bgp_config_bmp_station_t *bmp_stations;
  bgp_config_evpn_vni_t *evpn_vnis;
  bgp_config_evpn_segment_t *evpn_segments;
  bgp_config_evpn_rt_set_t *evpn_rt_sets;
  bgp_config_evpn_route_t *evpn_routes;
  bgp_config_evpn_dup_t evpn_duplicate_macs;
  bgp_config_vrf_t *vrfs;
  bgp_config_policy_t *policies;
  bgp_config_neighbor_t *peer_groups, *neighbors;
  bgp_config_listen_range_t *listen_ranges;
} bgp_config_t;

static clib_config_choice_t bgp_config_key_algs[] = {
  { "hmac-sha-1-96", TRANSPORT_AO_ALG_HMAC_SHA1_96 },
  { "aes-128-cmac-96", TRANSPORT_AO_ALG_AES_128_CMAC_96 },
  { "tcp-md5", TRANSPORT_AO_ALG_TCP_MD5 },
  {},
};

static clib_config_choice_t bgp_config_add_path[] = {
  { "receive", BGP_ADD_PATH_RECEIVE },
  { "send", BGP_ADD_PATH_SEND },
  { "both", BGP_ADD_PATH_RECEIVE | BGP_ADD_PATH_SEND },
  {},
};

static clib_config_choice_t bgp_config_remove_private_as[] = {
  { "only-private", BGP_REMOVE_PRIVATE_AS_ONLY },
  { "all", BGP_REMOVE_PRIVATE_AS_ALL },
  {},
};

static clib_config_choice_t bgp_config_afs[] = {
#define _(f, s, afi, safi) { s, BGP_AF_##f },
  foreach_bgp_af
#undef _
  {},
};

static clib_config_field_t bgp_config_key_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("algorithm", bgp_config_key_t, alg, clib_config_type_enum, .required = 1,
		     .choices = bgp_config_key_algs,
		     .help =
		       "TCP-AO MAC algorithm of RFC 5926, or the TCP MD5 signature of RFC 2385"),
  CLIB_CONFIG_VALUE ("send-id", bgp_config_key_t, send_id, clib_config_type_uint, .max = 255,
		     .help = "TCP-AO KeyID of the segments which are sent"),
  CLIB_CONFIG_VALUE ("recv-id", bgp_config_key_t, recv_id, clib_config_type_uint, .max = 255,
		     .help = "TCP-AO KeyID of the segments which are received"),
  CLIB_CONFIG_VALUE ("secret", bgp_config_key_t, secret, clib_config_type_string,
		     .help = "the key, secret or secret-hex is needed"),
  CLIB_CONFIG_VALUE ("secret-hex", bgp_config_key_t, secret_hex, clib_config_type_hex,
		     .help = "the key, as hex digits"),
  CLIB_CONFIG_VALUE ("exclude-options", bgp_config_key_t, exclude_options, clib_config_type_bool,
		     .help = "the TCP-AO MAC does not cover the TCP options other than TCP-AO"));

/* the settings of a neighbor and of a peer group */
#define BGP_CONFIG_PEER_OPTIONS                                                                    \
  CLIB_CONFIG_VALUE ("local-address", bgp_config_neighbor_t, local_address,                        \
		     vnet_config_type_ip_address,                                                  \
		     .help = "source of the connections to the peer, chosen by the route to the "  \
			     "peer if absent"),                                                    \
    CLIB_CONFIG_VALUE ("description", bgp_config_neighbor_t, description,                          \
		       clib_config_type_string),                                                   \
    CLIB_CONFIG_VALUE ("hold-time", bgp_config_neighbor_t, hold_time, clib_config_type_uint,       \
		       .min = 3,                                                                   \
		       .help = "seconds, " CLIB_STRINGIFY (BGP_DEFAULT_HOLD_TIME) " if absent"),   \
    CLIB_CONFIG_VALUE ("keepalive", bgp_config_neighbor_t, keepalive, clib_config_type_uint,       \
		       .min = 1, .help = "seconds, a third of the hold time if absent"),           \
    CLIB_CONFIG_VALUE ("connect-retry", bgp_config_neighbor_t, connect_retry,                      \
		       clib_config_type_uint, .min = 1,                                            \
		       .help = "seconds between the attempts to connect, " CLIB_STRINGIFY (        \
			 BGP_DEFAULT_CONNECT_RETRY) " if absent"),                                 \
    CLIB_CONFIG_VALUE (                                                                            \
      "ttl-security", bgp_config_neighbor_t, ttl_security, clib_config_type_uint, .min = 1,        \
      .max = 254, .help = "hops to the peer, segments with a lower TTL are dropped, RFC 5082"),    \
    CLIB_CONFIG_VALUE ("passive", bgp_config_neighbor_t, passive, clib_config_type_bool,           \
		       .help = "wait for the peer to connect"),                                    \
    CLIB_CONFIG_VALUE ("shutdown", bgp_config_neighbor_t, shutdown, clib_config_type_bool,         \
		       .help = "no session with the peer"),                                        \
    CLIB_CONFIG_VALUE ("shutdown-message", bgp_config_neighbor_t, shutdown_message,                \
		       clib_config_type_string,                                                    \
		       .help = "text to the peer when it is shut down, 255 octets at most, "       \
			       "RFC 9003"),                                                        \
    CLIB_CONFIG_VALUE (                                                                            \
      "maximum-prefix", bgp_config_neighbor_t, maximum_prefix, clib_config_type_uint,              \
      .help = "accepted routes of a family, the session closes when the peer sends "               \
	      "more, RFC 4486"),                                                                   \
    CLIB_CONFIG_VALUE ("maximum-prefix-restart", bgp_config_neighbor_t, maximum_prefix_restart,    \
		       clib_config_type_uint,                                                      \
		       .help = "seconds after which the session starts again, never if absent"),   \
    CLIB_CONFIG_VALUE ("route-reflector-client", bgp_config_neighbor_t, route_reflector_client,    \
		       clib_config_type_bool,                                                      \
		       .help = "the iBGP peer is a client of the speaker as a route reflector"),   \
    CLIB_CONFIG_VALUE ("graceful-restart", bgp_config_neighbor_t, graceful_restart,                \
		       clib_config_type_bool, .def = "true",                                       \
		       .help = "graceful restart of RFC 4724, the routes stay when the session "   \
			       "fails"),                                                           \
    CLIB_CONFIG_VALUE ("add-path", bgp_config_neighbor_t, add_path, clib_config_type_enum,         \
		       .choices = bgp_config_add_path,                                             \
		       .help =                                                                     \
			 "more paths of a network with their identifiers, RFC 7911: receive, "     \
			 "send or both"),                                                          \
    CLIB_CONFIG_VALUE ("bfd", bgp_config_neighbor_t, bfd, clib_config_type_bool,                   \
		       .help = "the session closes when BFD finds the peer down, RFC 9384"),       \
    CLIB_CONFIG_VALUE ("bfd-interval", bgp_config_neighbor_t, bfd_interval, clib_config_type_uint, \
		       .help = "milliseconds between the BFD packets, 300 if absent"),             \
    CLIB_CONFIG_VALUE ("bfd-multiplier", bgp_config_neighbor_t, bfd_multiplier,                    \
		       clib_config_type_uint,                                                      \
		       .help = "BFD packets which may be lost, 3 if absent"),                      \
    CLIB_CONFIG_LIST ("address-families", bgp_config_neighbor_t, afs, u32, clib_config_type_enum,  \
		      .choices = bgp_config_afs,                                                   \
		      .help = "the unicast family of the address of the peer if absent"),          \
    CLIB_CONFIG_LIST_OF_SECTIONS (                                                                 \
      "keys", bgp_config_neighbor_t, keys, bgp_config_key_t, bgp_config_key_fields,                \
      .help = "TCP-AO keys of RFC 5925, the first one is the preferred one, or one TCP-MD5 key"),  \
    CLIB_CONFIG_VALUE (                                                                            \
      "next-hop-self", bgp_config_neighbor_t, next_hop_self, clib_config_type_bool,                \
      .help = "the speaker is the next hop of all the IPv4 and IPv6 routes to the "                \
	      "peer"),                                                                             \
    CLIB_CONFIG_VALUE (                                                                            \
      "local-as", bgp_config_neighbor_t, local_as, clib_config_type_uint, .min = 1,                \
      .help = "the AS of the speaker which the peer sees, in place of the one of "                 \
	      "the VRF"),                                                                          \
    CLIB_CONFIG_VALUE ("dual-as", bgp_config_neighbor_t, dual_as, clib_config_type_bool,           \
		       .help = "the AS of the VRF comes after local-as in the paths to the peer"), \
    CLIB_CONFIG_VALUE ("prepend-inbound", bgp_config_neighbor_t, prepend_inbound,                  \
		       clib_config_type_bool,                                                      \
		       .help = "local-as is put in front of the received paths"),                  \
    CLIB_CONFIG_VALUE ("allowas-in", bgp_config_neighbor_t, allowas_in, clib_config_type_uint,     \
		       .max = BGP_MAX_ALLOWAS_IN,                                                  \
		       .help = "times the AS of the speaker may be in a received path"),           \
    CLIB_CONFIG_VALUE ("allowas-out", bgp_config_neighbor_t, allowas_out, clib_config_type_bool,   \
		       .help = "send the peer the routes whose path has its AS as well"),          \
    CLIB_CONFIG_VALUE ("first-as-check", bgp_config_neighbor_t, first_as_check,                    \
		       clib_config_type_bool, .def = "true",                                       \
		       .help = "the paths of an eBGP peer have to begin with its AS"),             \
    CLIB_CONFIG_VALUE ("remove-private-as", bgp_config_neighbor_t, remove_private_as,              \
		       clib_config_type_enum, .choices = bgp_config_remove_private_as,             \
		       .help =                                                                     \
			 "private ASNs are not sent to an eBGP peer, only-private: those of a "    \
			 "path which has no others, all: those of every path"),                    \
    CLIB_CONFIG_VALUE ("advertisement-interval", bgp_config_neighbor_t, advertisement_interval,    \
		       clib_config_type_uint, .max = 600,                                          \
		       .help =                                                                     \
			 "seconds between the advertisements of a network, withdrawals do not "    \
			 "wait"),                                                                  \
    CLIB_CONFIG_VALUE ("import-policy", bgp_config_neighbor_t, import_policy,                      \
		       clib_config_type_string,                                                    \
		       .help = "policy of the received routes, an eBGP peer needs one"),           \
    CLIB_CONFIG_VALUE ("export-policy", bgp_config_neighbor_t, export_policy,                      \
		       clib_config_type_string,                                                    \
		       .help = "policy of the advertised routes, an eBGP peer needs one")

static clib_config_field_t bgp_config_neighbor_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("address", bgp_config_neighbor_t, address, vnet_config_type_ip_address,
		     .required = 1),
  CLIB_CONFIG_VALUE ("vrf", bgp_config_neighbor_t, vrf, clib_config_type_string,
		     .help = "name of the VRF of the router section, the default VRF if absent"),
  CLIB_CONFIG_VALUE ("remote-as", bgp_config_neighbor_t, remote_as, clib_config_type_uint, .min = 1,
		     .help = "it is needed unless the peer group has it"),
  CLIB_CONFIG_VALUE ("peer-group", bgp_config_neighbor_t, peer_group, clib_config_type_string,
		     .help = "name in peer-groups, the peer has the settings of the group which it "
			     "does not have itself"),
  CLIB_CONFIG_VALUE ("interface", bgp_config_neighbor_t, interface, clib_config_type_string,
		     .help = "the link of a peer on an IPv6 link-local address"),
  BGP_CONFIG_PEER_OPTIONS);

static clib_config_field_t bgp_config_peer_group_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE ("remote-as", bgp_config_neighbor_t, remote_as,
					 clib_config_type_uint, .min = 1),
		      BGP_CONFIG_PEER_OPTIONS);

static clib_config_field_t bgp_config_listen_range_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("prefix", bgp_config_listen_range_t, prefix, vnet_config_type_ip_prefix,
		     .required = 1),
  CLIB_CONFIG_VALUE ("peer-group", bgp_config_listen_range_t, peer_group, clib_config_type_string,
		     .required = 1, .help = "name in peer-groups"),
  CLIB_CONFIG_VALUE ("vrf", bgp_config_listen_range_t, vrf, clib_config_type_string,
		     .help = "name of the VRF of the router section, the default VRF if absent"),
  CLIB_CONFIG_VALUE ("limit", bgp_config_listen_range_t, limit, clib_config_type_uint, .min = 1,
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_LISTEN_LIMIT), .help = "maximum of peers"));

static clib_config_choice_t bgp_config_rpki_states[] = {
#define _(f, s) { s, BGP_RPKI_##f },
  foreach_bgp_rpki_state
#undef _
  {},
};

static clib_config_choice_t bgp_config_actions[] = {
  { "accept", 0 },
  { "reject", 1 },
  {},
};

static clib_config_field_t bgp_config_term_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST ("prefixes", bgp_config_term_t, prefixes, ip_prefix_t,
		    vnet_config_type_ip_prefix, .help = "the route is in one of them"),
  CLIB_CONFIG_VALUE ("ge", bgp_config_term_t, ge, clib_config_type_uint, .max = 128,
		     .help = "shortest length of the route, the length of the prefix if neither "
			     "ge nor le is given"),
  CLIB_CONFIG_VALUE ("le", bgp_config_term_t, le, clib_config_type_uint, .max = 128,
		     .help = "longest length of the route"),
  CLIB_CONFIG_VALUE ("community", bgp_config_term_t, community, clib_config_type_string,
		     .help = "the route has the community, ASN:value or a well-known one"),
  CLIB_CONFIG_VALUE ("as-path-contains", bgp_config_term_t, as_path_contains, clib_config_type_uint,
		     .min = 1, .help = "the AS path of the route has the ASN"),
  CLIB_CONFIG_VALUE ("as-path-regex", bgp_config_term_t, as_path_regex, clib_config_type_string,
		     .help = "POSIX extended regular expression which the AS path matches, as "
			     "\"65001 65002\", _ is the begin or the end of an ASN"),
  CLIB_CONFIG_VALUE ("rpki", bgp_config_term_t, rpki, clib_config_type_enum,
		     .choices = bgp_config_rpki_states, .absent_is_ones = 1,
		     .help = "RPKI state of the route, RFC 6811"),
  CLIB_CONFIG_VALUE ("action", bgp_config_term_t, action, clib_config_type_enum,
		     .choices = bgp_config_actions, .def = "accept"),
  CLIB_CONFIG_VALUE ("local-pref", bgp_config_term_t, local_pref, clib_config_type_uint,
		     .absent_is_ones = 1),
  CLIB_CONFIG_VALUE ("med", bgp_config_term_t, med, clib_config_type_uint, .absent_is_ones = 1),
  CLIB_CONFIG_VALUE ("prepend", bgp_config_term_t, prepend, clib_config_type_uint, .max = 16,
		     .help = "times the local AS is prepended to the AS path"),
  CLIB_CONFIG_LIST ("add-communities", bgp_config_term_t, add_communities, u8 *,
		    clib_config_type_string),
  CLIB_CONFIG_VALUE ("ext-community", bgp_config_term_t, ext_community, clib_config_type_string,
		     .help = "the route has the extended community, rt:<asn|ipv4>:<n>, "
			     "soo:<asn|ipv4>:<n> or 0x<16 hex digits>"),
  CLIB_CONFIG_LIST ("add-ext-communities", bgp_config_term_t, add_ext_communities, u8 *,
		    clib_config_type_string),
  CLIB_CONFIG_VALUE ("large-community", bgp_config_term_t, large_community, clib_config_type_string,
		     .help = "the route has the large community, <asn>:<n>:<n>"),
  CLIB_CONFIG_LIST ("add-large-communities", bgp_config_term_t, add_large_communities, u8 *,
		    clib_config_type_string),
  CLIB_CONFIG_VALUE ("delete-all-communities", bgp_config_term_t, delete_all_communities,
		     clib_config_type_bool, .help = "before others are added"),
  CLIB_CONFIG_LIST ("delete-communities", bgp_config_term_t, delete_communities, u8 *,
		    clib_config_type_string),
  CLIB_CONFIG_LIST ("delete-ext-communities", bgp_config_term_t, delete_ext_communities, u8 *,
		    clib_config_type_string),
  CLIB_CONFIG_LIST ("delete-large-communities", bgp_config_term_t, delete_large_communities, u8 *,
		    clib_config_type_string),
  CLIB_CONFIG_VALUE ("next-hop", bgp_config_term_t, next_hop, clib_config_type_string,
		     .help = "of an IPv4 or IPv6 route: an address, peer-address of a received "
			     "route, self or unchanged of an advertised one"));

static clib_config_field_t bgp_config_policy_fields[] =
  CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST_OF_SECTIONS (
    "terms", bgp_config_policy_t, terms, bgp_config_term_t, bgp_config_term_fields,
    .help = "the first one which matches a route decides, a route which "
	    "matches none is rejected"));

/* the times of graceful restart of the speaker and of a VRF */
#define BGP_CONFIG_GR_TIMES(t)                                                                     \
  CLIB_CONFIG_VALUE (                                                                              \
    "restart-time", t, restart_time, clib_config_type_uint, .min = 1,                              \
    .max = BGP_GR_MAX_RESTART_TIME, .def = CLIB_STRINGIFY (BGP_DEFAULT_RESTART_TIME),              \
    .help = "seconds of graceful restart in which the peers keep the routes when "                 \
	    "the session fails"),                                                                  \
    CLIB_CONFIG_VALUE ("stale-time", t, stale_time, clib_config_type_uint, .min = 1, .max = 65535, \
		       .def = CLIB_STRINGIFY (BGP_DEFAULT_STALE_TIME),                             \
		       .help = "seconds in which a peer which restarted sends its routes again")

#define BGP_CONFIG_CONFED(t)                                                                       \
  CLIB_CONFIG_VALUE ("confederation-id", t, confed_id, clib_config_type_uint, .min = 1,            \
		     .help = "the AS of the confederation, which its outside peers see, asn is "   \
			     "the member AS, RFC 5065"),                                           \
    CLIB_CONFIG_LIST ("confederation-peers", t, confed_peers, u32, clib_config_type_uint,          \
		      .min = 1, .help = "the other member ASes of the confederation")

static clib_config_field_t bgp_config_vrf_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("asn", bgp_config_vrf_t, asn, clib_config_type_uint, .required = 1, .min = 1),
  CLIB_CONFIG_VALUE ("router-id", bgp_config_vrf_t, router_id, vnet_config_type_ip_address,
		     .required = 1, .help = "IPv4 address"),
  CLIB_CONFIG_VALUE ("maximum-paths", bgp_config_vrf_t, maximum_paths, clib_config_type_uint,
		     .min = 1, .max = 64, .def = "1", .help = "paths of a route in the FIB, ECMP"),
  CLIB_CONFIG_VALUE ("multipath-any-as", bgp_config_vrf_t, multipath_any_as, clib_config_type_bool,
		     .help = "the eBGP paths which are used together may come from different ASes"),
  CLIB_CONFIG_VALUE ("cluster-id", bgp_config_vrf_t, cluster_id, vnet_config_type_ip_address,
		     .help = "IPv4 address, of route reflection, the router ID if absent"),
  BGP_CONFIG_GR_TIMES (bgp_config_vrf_t), BGP_CONFIG_CONFED (bgp_config_vrf_t));

static clib_config_choice_t bgp_config_redistribute_sources[] = {
#define _(f, s) { s, BGP_REDISTRIBUTE_##f },
  foreach_bgp_redistribute
#undef _
  {},
};

static clib_config_choice_t bgp_config_evpn_df_algs[] = {
#define _(f, s) { s, BGP_EVPN_DF_##f },
  foreach_bgp_evpn_df_alg
#undef _
  {},
};

static clib_config_field_t bgp_config_evpn_vni_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("vni", bgp_config_evpn_vni_t, vni, clib_config_type_uint, .required = 1,
		     .min = 1, .max = BGP_EVPN_MAX_VNI),
  CLIB_CONFIG_VALUE ("bridge-domain", bgp_config_evpn_vni_t, bridge_domain, clib_config_type_uint,
		     .required = 1, .min = 1,
		     .help = "id of the bridge domain, the VNI is used when it exists"),
  CLIB_CONFIG_VALUE ("vrf", bgp_config_evpn_vni_t, vrf, clib_config_type_string,
		     .help = "name of the VRF of the peers and of the VXLAN packets, the default "
			     "VRF if absent"),
  CLIB_CONFIG_VALUE ("local-address", bgp_config_evpn_vni_t, local_address,
		     vnet_config_type_ip_address,
		     .help = "local end of the VXLAN tunnels, the router ID if absent"),
  CLIB_CONFIG_VALUE ("rd", bgp_config_evpn_vni_t, rd, clib_config_type_string,
		     .help = "route distinguisher, <asn|ipv4>:<n>, of the router ID and the VNI if "
			     "absent"),
  CLIB_CONFIG_LIST ("import-rts", bgp_config_evpn_vni_t, import_rts, u8 *, clib_config_type_string,
		    .help =
		      "route targets of the imported routes, rt:<asn|ipv4>:<n>, or rt:*:<n> of "
		      "any AS, rt:<asn>:<vni> if absent"),
  CLIB_CONFIG_LIST ("export-rts", bgp_config_evpn_vni_t, export_rts, u8 *, clib_config_type_string,
		    .help = "route targets of the originated routes, rt:<asn>:<vni> if absent"),
  CLIB_CONFIG_LIST ("rt-sets", bgp_config_evpn_vni_t, rt_sets, u8 *, clib_config_type_string,
		    .help = "names of sets of evpn-rt-sets whose route targets it has as well"),
  CLIB_CONFIG_VALUE ("arp-suppress", bgp_config_evpn_vni_t, arp_suppress, clib_config_type_bool,
		     .help = "answer the ARP requests and neighbor solicitations of the hosts for "
			     "the addresses in the routes of the peers"),
  CLIB_CONFIG_VALUE ("l3", bgp_config_evpn_vni_t, l3, clib_config_type_bool,
		     .help = "of IP routing between the VTEPs, the BVI of the bridge domain is in "
			     "the VRF whose routes are exchanged, RFC 9136"),
  CLIB_CONFIG_LIST ("redistribute", bgp_config_evpn_vni_t, redistribute, u32, clib_config_type_enum,
		    .choices = bgp_config_redistribute_sources,
		    .help = "sources of routes in the FIB of that VRF which are originated"),
  CLIB_CONFIG_LIST ("networks", bgp_config_evpn_vni_t, networks, ip_prefix_t,
		    vnet_config_type_ip_prefix,
		    .help = "networks of that VRF which are originated"));

static clib_config_field_t bgp_config_evpn_segment_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("esi", bgp_config_evpn_segment_t, esi, clib_config_type_string, .required = 1,
		     .help = "identifier of the segment, 10 octets, 00:11:..:99"),
  CLIB_CONFIG_VALUE ("interface", bgp_config_evpn_segment_t, interface, clib_config_type_string,
		     .required = 1, .help = "in the bridge domain of a VNI"),
  CLIB_CONFIG_VALUE ("single-active", bgp_config_evpn_segment_t, single_active,
		     clib_config_type_bool, .help = "the host uses one of the PEs at a time"),
  CLIB_CONFIG_VALUE ("df-algorithm", bgp_config_evpn_segment_t, df_algorithm, clib_config_type_enum,
		     .choices = bgp_config_evpn_df_algs, .def = "modulo",
		     .help = "of the election of the designated forwarder, modulo is used if the "
			     "PEs do not have the same one"),
  CLIB_CONFIG_VALUE ("df-preference", bgp_config_evpn_segment_t, df_preference,
		     clib_config_type_uint, .max = 65535,
		     .def = CLIB_STRINGIFY (BGP_EVPN_DF_DEFAULT_PREF),
		     .help = "of this PE, for the algorithms with a preference"));

static clib_config_field_t bgp_config_evpn_rt_set_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST ("import-rts", bgp_config_evpn_rt_set_t, import_rts, u8 *,
		    clib_config_type_string, .help = "rt:<asn|ipv4>:<n>, or rt:*:<n> of any AS"),
  CLIB_CONFIG_LIST ("export-rts", bgp_config_evpn_rt_set_t, export_rts, u8 *,
		    clib_config_type_string, .help = "rt:<asn|ipv4>:<n>"));

static clib_config_field_t bgp_config_evpn_route_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("vni", bgp_config_evpn_route_t, vni, clib_config_type_uint, .required = 1,
		     .min = 1, .max = BGP_EVPN_MAX_VNI),
  CLIB_CONFIG_VALUE ("vrf", bgp_config_evpn_route_t, vrf, clib_config_type_string,
		     .help = "name of the VRF of the VNI, the default VRF if absent"),
  CLIB_CONFIG_VALUE ("mac", bgp_config_evpn_route_t, mac, vnet_config_type_mac_address,
		     .required = 1),
  CLIB_CONFIG_VALUE ("ip", bgp_config_evpn_route_t, ip, vnet_config_type_ip_address,
		     .help = "address of the host"),
  CLIB_CONFIG_VALUE ("static", bgp_config_evpn_route_t, is_static, clib_config_type_bool,
		     .help = "the address does not move, RFC 7432 section 15.2"));

static clib_config_field_t bgp_config_evpn_dup_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("max-moves", bgp_config_evpn_dup_t, max_moves, clib_config_type_uint, .min = 1,
		     .max = 1000, .def = CLIB_STRINGIFY (BGP_EVPN_DUP_MOVES),
		     .help = "moves which are not too many"),
  CLIB_CONFIG_VALUE ("time", bgp_config_evpn_dup_t, time, clib_config_type_uint, .min = 2,
		     .max = 86400, .def = CLIB_STRINGIFY (BGP_EVPN_DUP_TIME),
		     .help = "seconds in which they are counted"),
  CLIB_CONFIG_VALUE ("disable", bgp_config_evpn_dup_t, disable, clib_config_type_bool,
		     .help = "the moves are not limited"));

static clib_config_field_t bgp_config_limits_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("ipv4-unicast", bgp_config_limits_t, ip4, clib_config_type_uint, .def = "0"),
  CLIB_CONFIG_VALUE ("ipv6-unicast", bgp_config_limits_t, ip6, clib_config_type_uint, .def = "0"),
  CLIB_CONFIG_VALUE ("l2vpn-evpn", bgp_config_limits_t, evpn, clib_config_type_uint,
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_MAX_EVPN_ROUTES)),
  CLIB_CONFIG_VALUE ("routes-per-vni", bgp_config_limits_t, per_vni, clib_config_type_uint,
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_MAX_VNI_ROUTES),
		     .help = "EVPN routes with the same VNI"),
  CLIB_CONFIG_VALUE ("tunnels", bgp_config_limits_t, tunnels, clib_config_type_uint,
		     .def = CLIB_STRINGIFY (BGP_DEFAULT_MAX_TUNNELS),
		     .help = "VXLAN tunnels of EVPN"),
  CLIB_CONFIG_VALUE ("min-free-memory", bgp_config_limits_t, min_free_memory, clib_config_type_uint,
		     .absent_is_ones = 1,
		     .help = "MB of the main heap which stay free, 64 or an eighth of a small heap "
			     "if absent"));

static clib_config_field_t bgp_config_route_targets_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("vrf", bgp_config_route_targets_t, vrf, clib_config_type_string,
		     .help = "name of the VRF of the router section, the default VRF if absent"),
  CLIB_CONFIG_LIST ("import", bgp_config_route_targets_t, import_rts, u8 *, clib_config_type_string,
		    .help = "of the routes of the other VRFs which the VRF has as well, "
			    "rt:<asn|ipv4>:<n>, or rt:*:<n> of any AS"),
  CLIB_CONFIG_LIST ("export", bgp_config_route_targets_t, export_rts, u8 *, clib_config_type_string,
		    .help = "of the routes of the VRF for the others, not of the default VRF, "
			    "whose routes have the ones they were received with"));

static clib_config_field_t bgp_config_dampening_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("enable", bgp_config_dampening_t, enable, clib_config_type_bool),
  CLIB_CONFIG_VALUE ("half-life", bgp_config_dampening_t, half_life, clib_config_type_uint,
		     .min = 1, .max = 86400, .def = CLIB_STRINGIFY (BGP_DAMP_HALF_LIFE),
		     .help = "of the penalty, seconds"),
  CLIB_CONFIG_VALUE ("reuse", bgp_config_dampening_t, reuse, clib_config_type_uint, .min = 1,
		     .max = 1000000, .def = CLIB_STRINGIFY (BGP_DAMP_REUSE),
		     .help = "penalty below which a route is used again"),
  CLIB_CONFIG_VALUE ("suppress", bgp_config_dampening_t, suppress, clib_config_type_uint, .min = 1,
		     .max = 1000000, .def = CLIB_STRINGIFY (BGP_DAMP_SUPPRESS),
		     .help = "penalty from which on a route is not used"),
  CLIB_CONFIG_VALUE ("max-suppress", bgp_config_dampening_t, max_suppress, clib_config_type_uint,
		     .min = 1, .max = 864000,
		     .help = "seconds a route is not used at most, four half-lives if absent"));

static clib_config_field_t bgp_config_rpki_cache_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("address", bgp_config_rpki_cache_t, address, vnet_config_type_ip_address,
		     .required = 1),
  CLIB_CONFIG_VALUE ("port", bgp_config_rpki_cache_t, port, clib_config_type_uint, .min = 1,
		     .max = 65535, .def = CLIB_STRINGIFY (BGP_RPKI_PORT)),
  CLIB_CONFIG_VALUE ("vrf", bgp_config_rpki_cache_t, vrf, clib_config_type_string,
		     .help = "name of the VRF of the router section, the default VRF if absent"),
  CLIB_CONFIG_VALUE ("local-address", bgp_config_rpki_cache_t, local_address,
		     vnet_config_type_ip_address,
		     .help = "source of the connection, chosen by the route if absent"),
  CLIB_CONFIG_VALUE ("refresh", bgp_config_rpki_cache_t, refresh, clib_config_type_uint, .min = 1,
		     .max = 86400, .def = CLIB_STRINGIFY (BGP_RPKI_REFRESH),
		     .help = "seconds between queries, until the cache sends its own"),
  CLIB_CONFIG_VALUE ("retry", bgp_config_rpki_cache_t, retry, clib_config_type_uint, .min = 1,
		     .max = 7200, .def = CLIB_STRINGIFY (BGP_RPKI_RETRY)),
  CLIB_CONFIG_VALUE ("expire", bgp_config_rpki_cache_t, expire, clib_config_type_uint, .min = 600,
		     .max = 172800, .def = CLIB_STRINGIFY (BGP_RPKI_EXPIRE),
		     .help = "seconds the VRPs are used without an answer"));

static clib_config_field_t bgp_config_rpki_roa_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("prefix", bgp_config_rpki_roa_t, prefix, vnet_config_type_ip_prefix,
		     .required = 1),
  CLIB_CONFIG_VALUE ("origin-as", bgp_config_rpki_roa_t, origin_as, clib_config_type_uint,
		     .required = 1),
  CLIB_CONFIG_VALUE ("max-length", bgp_config_rpki_roa_t, max_length, clib_config_type_uint,
		     .max = 128, .help = "the length of the prefix if absent"));

static clib_config_field_t bgp_config_rpki_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST_OF_SECTIONS ("caches", bgp_config_rpki_t, caches, bgp_config_rpki_cache_t,
				bgp_config_rpki_cache_fields, .help = "RTR caches, RFC 8210"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("roas", bgp_config_rpki_t, roas, bgp_config_rpki_roa_t,
				bgp_config_rpki_roa_fields,
				.help = "VRPs besides those of the caches"),
  CLIB_CONFIG_VALUE ("reject-invalid", bgp_config_rpki_t, reject_invalid, clib_config_type_bool,
		     .help = "do not use invalid routes, whatever the policies are"));

static clib_config_field_t bgp_config_bmp_station_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("address", bgp_config_bmp_station_t, address, vnet_config_type_ip_address,
		     .required = 1),
  CLIB_CONFIG_VALUE ("port", bgp_config_bmp_station_t, port, clib_config_type_uint, .required = 1,
		     .min = 1, .max = 65535),
  CLIB_CONFIG_VALUE ("vrf", bgp_config_bmp_station_t, vrf, clib_config_type_string,
		     .help = "name of the VRF of the router section, the default VRF if absent"),
  CLIB_CONFIG_VALUE ("local-address", bgp_config_bmp_station_t, local_address,
		     vnet_config_type_ip_address,
		     .help = "source of the connection, chosen by the route if absent"),
  CLIB_CONFIG_VALUE ("retry", bgp_config_bmp_station_t, retry, clib_config_type_uint, .min = 1,
		     .max = 3600, .def = CLIB_STRINGIFY (BGP_BMP_RETRY),
		     .help = "seconds until it connects again"));

static clib_config_field_t bgp_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("asn", bgp_config_t, asn, clib_config_type_uint, .required = 1, .min = 1,
		     .help = "autonomous system number, 4 octets"),
  CLIB_CONFIG_VALUE ("router-id", bgp_config_t, router_id, vnet_config_type_ip_address,
		     .required = 1, .help = "BGP identifier, an IPv4 address"),
  CLIB_CONFIG_VALUE ("maximum-paths", bgp_config_t, maximum_paths, clib_config_type_uint, .min = 1,
		     .max = 64, .def = "1", .help = "paths of a route in the FIB, ECMP"),
  CLIB_CONFIG_VALUE ("multipath-any-as", bgp_config_t, multipath_any_as, clib_config_type_bool,
		     .help = "the eBGP paths which are used together may come from different ASes"),
  CLIB_CONFIG_VALUE ("cluster-id", bgp_config_t, cluster_id, vnet_config_type_ip_address,
		     .help = "IPv4 address, of route reflection, the router ID if absent"),
  BGP_CONFIG_GR_TIMES (bgp_config_t), BGP_CONFIG_CONFED (bgp_config_t),
  CLIB_CONFIG_MAP ("vrfs", bgp_config_t, vrfs, bgp_config_vrf_t, name, clib_config_type_string,
		   bgp_config_vrf_fields,
		   .help = "VRFs of the router section with their own settings"),
  CLIB_CONFIG_SECTION ("limits", bgp_config_t, limits, bgp_config_limits_fields,
		       .help = "of the routes of all peers, new ones are refused above them, 0 "
			       "for no limit"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("route-targets", bgp_config_t, route_targets,
				bgp_config_route_targets_t, bgp_config_route_targets_fields,
				.help = "VRFs which have IPv4 and IPv6 routes of others"),
  CLIB_CONFIG_SECTION ("dampening", bgp_config_t, dampening, bgp_config_dampening_fields,
		       .help = "of the routes of eBGP peers which flap, RFC 2439"),
  CLIB_CONFIG_SECTION ("rpki", bgp_config_t, rpki, bgp_config_rpki_fields,
		       .help = "origin validation, RFC 6811"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("bmp-stations", bgp_config_t, bmp_stations,
				bgp_config_bmp_station_t, bgp_config_bmp_station_fields,
				.help = "which get the sessions and the received routes, RFC 7854"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("evpn-vnis", bgp_config_t, evpn_vnis, bgp_config_evpn_vni_t,
				bgp_config_evpn_vni_fields,
				.help = "VXLAN VNIs whose MAC addresses are in EVPN, RFC 8365"),
  CLIB_CONFIG_MAP ("evpn-rt-sets", bgp_config_t, evpn_rt_sets, bgp_config_evpn_rt_set_t, name,
		   clib_config_type_string, bgp_config_evpn_rt_set_fields,
		   .help = "route targets which several VNIs have, by name"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("evpn-routes", bgp_config_t, evpn_routes, bgp_config_evpn_route_t,
				bgp_config_evpn_route_fields,
				.help = "MAC/IP routes whose addresses do not have to be learned"),
  CLIB_CONFIG_SECTION ("evpn-duplicate-macs", bgp_config_t, evpn_duplicate_macs,
		       bgp_config_evpn_dup_fields,
		       .help = "when a MAC address which moves is a duplicate, RFC 7432 section "
			       "15.1"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("evpn-segments", bgp_config_t, evpn_segments,
				bgp_config_evpn_segment_t, bgp_config_evpn_segment_fields,
				.help = "interfaces on Ethernet segments, which other PEs are "
					"connected to as well, RFC 7432 section 5"),
  CLIB_CONFIG_MAP ("policies", bgp_config_t, policies, bgp_config_policy_t, name,
		   clib_config_type_string, bgp_config_policy_fields,
		   .help = "policies of the routes of the neighbors, by name"),
  CLIB_CONFIG_MAP ("peer-groups", bgp_config_t, peer_groups, bgp_config_neighbor_t, name,
		   clib_config_type_string, bgp_config_peer_group_fields,
		   .help = "settings which several neighbors have, by name"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("neighbors", bgp_config_t, neighbors, bgp_config_neighbor_t,
				bgp_config_neighbor_fields, .help = "the peers"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("listen-ranges", bgp_config_t, listen_ranges,
				bgp_config_listen_range_t, bgp_config_listen_range_fields,
				.help = "prefixes whose connections are accepted, from peers which "
					"are not in neighbors"));

static clib_error_t *
bgp_config_router_id (ip_address_t *a, ip4_address_t *id)
{
  if (ip_addr_version (a) != AF_IP4)
    return clib_error_return (0, "the router ID %U is not an IPv4 address", format_ip_address, a);
  *id = ip_addr_v4 (a);
  return 0;
}

/* an absent one is 0 */
static clib_error_t *
bgp_config_cluster_id (ip_address_t *a, ip4_address_t *id)
{
  if (ip_address_is_zero (a))
    return 0;
  if (ip_addr_version (a) != AF_IP4)
    return clib_error_return (0, "the cluster ID %U is not an IPv4 address", format_ip_address, a);
  *id = ip_addr_v4 (a);
  return 0;
}

static clib_error_t *
bgp_config_confed (bgp_speaker_config_t *sc, u32 confed_id, u32 *peers)
{
  if (vec_len (peers) > BGP_MAX_CONFED_PEERS)
    return clib_error_return (0, "more than %u confederation peers", BGP_MAX_CONFED_PEERS);
  sc->confed_id = confed_id;
  sc->n_confed_peers = vec_len (peers);
  for (u32 i = 0; i < vec_len (peers); i++)
    sc->confed_peers[i] = peers[i];
  return 0;
}

static u32
bgp_config_table_id (u8 *vrf)
{
  return vrf ? fib_router_vrf_table_id (vrf) : 0;
}

static clib_error_t *
bgp_config_neighbor_add (bgp_config_neighbor_t *n, int is_group)
{
  bgp_peer_config_t cfg = {
    .addr = n->address,
    .sw_if_index = ~0,
    .local_addr = n->local_address,
    .table_id = bgp_config_table_id (n->vrf),
    .remote_as = n->remote_as,
    .hold_time = n->hold_time,
    .keepalive = n->keepalive,
    .connect_retry = n->connect_retry,
    .ttl_security = n->ttl_security,
    .maximum_prefix = n->maximum_prefix,
    .maximum_prefix_restart = n->maximum_prefix_restart,
    .passive = n->passive,
    .shutdown = n->shutdown,
    .route_reflector_client = n->route_reflector_client,
    .no_graceful_restart = !n->graceful_restart,
    .add_path = n->add_path,
    .bfd = n->bfd,
    .bfd_interval = n->bfd_interval,
    .bfd_multiplier = n->bfd_multiplier,
    .description = n->description,
    .shutdown_message = n->shutdown_message,
    .next_hop_self = n->next_hop_self,
    .local_as = n->local_as,
    .local_as_dual = n->dual_as,
    .local_as_prepend_in = n->prepend_inbound,
    .allowas_in = n->allowas_in,
    .allowas_out = n->allowas_out,
    .no_first_as_check = !n->first_as_check,
    .remove_private_as = n->remove_private_as,
    .advertisement_interval = n->advertisement_interval,
    .peer_group = n->peer_group,
    .import_policy = n->import_policy,
    .export_policy = n->export_policy,
  };
  bgp_config_key_t *k;
  clib_error_t *err = 0;
  u32 *af;

  if (cfg.table_id == ~0)
    return clib_error_return (0, "VRF %v is not in the router section", n->vrf);

  if (n->interface &&
      !clib_config_unformat (n->interface, vec_len (n->interface), "%U", unformat_vnet_sw_interface,
			     vnet_get_main (), &cfg.sw_if_index))
    return clib_error_return (0, "interface %v does not exist", n->interface);

  vec_foreach (af, n->afs)
    cfg.afs |= 1 << *af;

  vec_foreach (k, n->keys)
    {
      transport_ao_key_t *key;

      if ((k->secret == 0) == (k->secret_hex == 0))
	{
	  err = clib_error_return (0, "key %u: one of secret and secret-hex is needed",
				   (u32) (k - n->keys));
	  goto done;
	}

      vec_add2 (cfg.keys, key, 1);
      err = bgp_key_init (key, k->alg, k->send_id, k->recv_id,
			  k->secret ? k->secret : k->secret_hex, k->exclude_options);
      if (err)
	goto done;
    }

  err = is_group ? bgp_peer_group_set (n->name, &cfg) : bgp_peer_add (&cfg);

done:
  vec_zero (cfg.keys);
  vec_free (cfg.keys);
  return err;
}

static clib_error_t *
bgp_config_evpn_vni_add (bgp_config_evpn_vni_t *v)
{
  bgp_evpn_vni_config_t cfg = {
    .vni = v->vni,
    .bd_id = v->bridge_domain,
    .table_id = bgp_config_table_id (v->vrf),
    .local_addr = v->local_address,
    .is_l3 = v->l3,
    .arp_suppress = v->arp_suppress,
    .rt_sets = v->rt_sets,
    .networks = v->networks,
  };
  clib_error_t *err = 0;
  u32 *r;
  u8 **s;

  if (cfg.table_id == ~0)
    return clib_error_return (0, "VRF %v is not in the router section", v->vrf);

  if (v->rd)
    {
      cfg.has_rd = 1;
      err = bgp_evpn_rd_parse (v->rd, cfg.rd);
    }
  vec_foreach (s, v->import_rts)
    if (err == 0)
      err = bgp_evpn_rt_parse (*s, &cfg.import_rts, 1);
  vec_foreach (s, v->export_rts)
    if (err == 0)
      err = bgp_evpn_rt_parse (*s, &cfg.export_rts, 0);
  vec_foreach (r, v->redistribute)
    cfg.redistribute |= 1 << *r;

  if (err == 0)
    err = bgp_evpn_vni_set (&cfg);
  vec_free (cfg.import_rts);
  vec_free (cfg.export_rts);
  return err;
}

static clib_error_t *
bgp_config_evpn_rt_set_add (bgp_config_evpn_rt_set_t *set)
{
  u64 *import_rts = 0, *export_rts = 0;
  clib_error_t *err = 0;
  u8 **s;

  vec_foreach (s, set->import_rts)
    if (err == 0)
      err = bgp_evpn_rt_parse (*s, &import_rts, 1);
  vec_foreach (s, set->export_rts)
    if (err == 0)
      err = bgp_evpn_rt_parse (*s, &export_rts, 0);
  if (err == 0)
    err = bgp_evpn_rt_set_add (set->name, import_rts, export_rts);
  vec_free (import_rts);
  vec_free (export_rts);
  return err;
}

static clib_error_t *
bgp_config_evpn_route_add (bgp_config_evpn_route_t *c)
{
  bgp_evpn_route_t r = {
    .table_id = bgp_config_table_id (c->vrf),
    .vni = c->vni,
    .is_static = c->is_static,
  };

  if (r.table_id == ~0)
    return clib_error_return (0, "VRF %v is not in the router section", c->vrf);
  clib_memcpy (r.mac, c->mac.bytes, sizeof (r.mac));
  if (!ip_address_is_zero (&c->ip))
    {
      ip_address_to_46 (&c->ip, &r.addr);
      r.len = ip_addr_version (&c->ip) == AF_IP4 ? 32 : 128;
    }
  return bgp_evpn_route_add (&r);
}

static clib_error_t *
bgp_config_evpn_segment_add (bgp_config_evpn_segment_t *s)
{
  clib_error_t *err;
  u32 sw_if_index;
  u8 esi[10];

  if (!clib_config_unformat (s->interface, vec_len (s->interface), "%U", unformat_vnet_sw_interface,
			     vnet_get_main (), &sw_if_index))
    return clib_error_return (0, "interface %v does not exist", s->interface);
  err = bgp_evpn_esi_parse (s->esi, esi);
  if (err)
    return err;
  return bgp_evpn_es_set (esi, sw_if_index, s->single_active, s->df_algorithm, s->df_preference);
}

static clib_error_t *
bgp_config_policy_add (bgp_config_policy_t *p)
{
  bgp_config_term_t *ct;
  clib_error_t *err;
  u8 **s;

  vec_foreach (ct, p->terms)
    {
      bgp_policy_term_t t = {
	.seq = (ct - p->terms + 1) * 10,
	.prefixes = vec_dup (ct->prefixes),
	.ge = ct->ge,
	.le = ct->le,
	.reject = ct->action,
	.has_local_pref = ct->local_pref != ~0,
	.local_pref = ct->local_pref,
	.has_med = ct->med != ~0,
	.med = ct->med,
	.as_path_contains = ct->as_path_contains,
	.prepend = ct->prepend,
      };

      err = 0;
      if (ct->community)
	{
	  t.has_community = 1;
	  err = bgp_community_parse (ct->community, &t.community);
	}

      vec_foreach (s, ct->add_communities)
	{
	  u32 c;

	  if (err == 0 && (err = bgp_community_parse (*s, &c)) == 0)
	    vec_add1 (t.add_communities, c);
	}

      if (err == 0 && ct->ext_community)
	{
	  t.has_ext_community = 1;
	  err = bgp_ext_community_parse (ct->ext_community, &t.ext_community);
	}

      if (err == 0 && ct->large_community)
	{
	  t.has_large_community = 1;
	  err = bgp_large_community_parse (ct->large_community, &t.large_community);
	}

      vec_foreach (s, ct->add_ext_communities)
	{
	  u64 c;

	  if (err == 0 && (err = bgp_ext_community_parse (*s, &c)) == 0)
	    vec_add1 (t.add_ext_communities, c);
	}

      vec_foreach (s, ct->add_large_communities)
	{
	  bgp_large_community_t c;

	  if (err == 0 && (err = bgp_large_community_parse (*s, &c)) == 0)
	    vec_add1 (t.add_large_communities, c);
	}

      t.delete_all_communities = ct->delete_all_communities;
      vec_foreach (s, ct->delete_communities)
	{
	  u32 c;

	  if (err == 0 && (err = bgp_community_parse (*s, &c)) == 0)
	    vec_add1 (t.delete_communities, c);
	}

      vec_foreach (s, ct->delete_ext_communities)
	{
	  u64 c;

	  if (err == 0 && (err = bgp_ext_community_parse (*s, &c)) == 0)
	    vec_add1 (t.delete_ext_communities, c);
	}

      vec_foreach (s, ct->delete_large_communities)
	{
	  bgp_large_community_t c;

	  if (err == 0 && (err = bgp_large_community_parse (*s, &c)) == 0)
	    vec_add1 (t.delete_large_communities, c);
	}

      if (err == 0 && ct->next_hop)
	err = bgp_policy_next_hop_parse (ct->next_hop, &t);
      t.as_path_regex = vec_dup (ct->as_path_regex);
      if (ct->rpki != ~0)
	{
	  t.has_rpki = 1;
	  t.rpki = ct->rpki;
	}

      if (err)
	bgp_policy_term_free (&t);
      else
	err = bgp_policy_term_set (p->name, &t);

      if (err)
	{
	  clib_error_t *e = clib_error_return (0, "policy %v term %u: %v", p->name,
					       (u32) (ct - p->terms), err->what);

	  clib_error_free (err);
	  return e;
	}
    }

  return 0;
}

static clib_error_t *
bgp_config_limits_set (bgp_config_limits_t *l)
{
  bgp_limits_t cfg = {
    .max_routes[BGP_AF_IP4_UNICAST] = l->ip4,
    .max_routes[BGP_AF_IP6_UNICAST] = l->ip6,
    .max_routes[BGP_AF_L2VPN_EVPN] = l->evpn,
    .max_routes_per_vni = l->per_vni,
    .max_tunnels = l->tunnels,
    .min_free_memory =
      l->min_free_memory == ~0 ? bgp_limits_default_min_free () : (u64) l->min_free_memory << 20,
  };

  return bgp_limits_set (&cfg);
}

static clib_error_t *
bgp_config_route_targets_set (bgp_config_route_targets_t *t)
{
  u32 table_id = bgp_config_table_id (t->vrf);
  u64 *import_rts = 0, *export_rts = 0;
  clib_error_t *err = 0;
  u8 **s;

  if (table_id == ~0)
    return clib_error_return (0, "VRF %v is not in the router section", t->vrf);
  vec_foreach (s, t->import_rts)
    if (err == 0)
      err = bgp_evpn_rt_parse (*s, &import_rts, 1);
  vec_foreach (s, t->export_rts)
    if (err == 0)
      err = bgp_evpn_rt_parse (*s, &export_rts, 0);
  if (err == 0)
    err = bgp_vrf_rts_set (table_id, import_rts, export_rts);
  vec_free (import_rts);
  vec_free (export_rts);
  return err;
}

static clib_error_t *
bgp_config_bmp_set (bgp_config_bmp_station_t *stations)
{
  bgp_config_bmp_station_t *s;
  clib_error_t *err;
  u32 table_id;

  vec_foreach (s, stations)
    {
      table_id = bgp_config_table_id (s->vrf);
      if (table_id == ~0)
	return clib_error_return (0, "VRF %v is not in the router section", s->vrf);
      err = bgp_bmp_station_set (table_id, &s->address, s->port, &s->local_address, s->retry);
      if (err)
	return err;
    }
  return 0;
}

static clib_error_t *
bgp_config_rpki_set (bgp_config_rpki_t *r)
{
  bgp_config_rpki_cache_t *c;
  bgp_config_rpki_roa_t *roa;
  clib_error_t *err;

  vec_foreach (c, r->caches)
    {
      u32 table_id = bgp_config_table_id (c->vrf);

      if (table_id == ~0)
	return clib_error_return (0, "VRF %v is not in the router section", c->vrf);
      err = bgp_rpki_cache_set (table_id, &c->address, c->port, &c->local_address, c->refresh,
				c->retry, c->expire);
      if (err)
	return err;
    }
  vec_foreach (roa, r->roas)
    if ((err = bgp_rpki_roa_set (&roa->prefix, roa->max_length, roa->origin_as, 1)))
      return err;
  return bgp_rpki_reject_invalid_set (r->reject_invalid);
}

static clib_error_t *
bgp_config_late (vlib_main_t *vm, void *data)
{
  bgp_config_t *c = data;
  bgp_config_policy_t *p;
  bgp_config_neighbor_t *n;
  bgp_config_listen_range_t *lr;
  bgp_config_route_targets_t *rt;
  bgp_config_evpn_vni_t *ev;
  bgp_config_evpn_segment_t *es;
  bgp_config_evpn_rt_set_t *rs;
  bgp_config_evpn_route_t *er;
  bgp_config_vrf_t *v;
  bgp_speaker_config_t sc = {
    .asn = c->asn,
    .maximum_paths = c->maximum_paths,
    .multipath_any_as = c->multipath_any_as,
    .restart_time = c->restart_time,
    .stale_time = c->stale_time,
  };
  clib_error_t *err;

  err = bgp_config_router_id (&c->router_id, &sc.router_id);
  if (err == 0)
    err = bgp_config_cluster_id (&c->cluster_id, &sc.cluster_id);
  if (err == 0)
    err = bgp_config_confed (&sc, c->confed_id, c->confed_peers);
  if (err)
    return err;

  err = bgp_enable (&sc);
  if (err)
    return err;

  vec_foreach (v, c->vrfs)
    {
      u32 table_id = fib_router_vrf_table_id (v->name);

      if (table_id == ~0)
	return clib_error_return (0, "VRF %v is not in the router section", v->name);

      sc = (bgp_speaker_config_t) {
	.asn = v->asn,
	.maximum_paths = v->maximum_paths,
	.multipath_any_as = v->multipath_any_as,
	.restart_time = v->restart_time,
	.stale_time = v->stale_time,
      };
      err = bgp_config_router_id (&v->router_id, &sc.router_id);
      if (err == 0)
	err = bgp_config_cluster_id (&v->cluster_id, &sc.cluster_id);
      if (err == 0)
	err = bgp_config_confed (&sc, v->confed_id, v->confed_peers);
      if (err == 0)
	err = bgp_vrf_set (table_id, &sc);
      if (err)
	return err;
    }

  err = bgp_config_limits_set (&c->limits);
  if (err)
    return err;

  err = bgp_damp_set (&(bgp_damp_config_t) {
    .is_enabled = c->dampening.enable,
    .half_life = c->dampening.half_life,
    .reuse = c->dampening.reuse,
    .suppress = c->dampening.suppress,
    .max_suppress = c->dampening.max_suppress,
  });
  if (err == 0)
    err = bgp_config_rpki_set (&c->rpki);
  if (err == 0)
    err = bgp_config_bmp_set (c->bmp_stations);
  vec_foreach (rt, c->route_targets)
    if (err == 0)
      err = bgp_config_route_targets_set (rt);
  if (err)
    return err;

  err = bgp_evpn_dup_set (&(bgp_evpn_dup_config_t) {
    .is_disabled = c->evpn_duplicate_macs.disable,
    .max_moves = c->evpn_duplicate_macs.max_moves,
    .time = c->evpn_duplicate_macs.time,
  });
  if (err)
    return err;

  vec_foreach (rs, c->evpn_rt_sets)
    {
      err = bgp_config_evpn_rt_set_add (rs);
      if (err)
	{
	  clib_error_t *e =
	    clib_error_return (0, "EVPN route target set %v: %v", rs->name, err->what);

	  clib_error_free (err);
	  return e;
	}
    }

  vec_foreach (ev, c->evpn_vnis)
    {
      err = bgp_config_evpn_vni_add (ev);
      if (err)
	{
	  clib_error_t *e = clib_error_return (0, "EVPN VNI %u: %v", ev->vni, err->what);

	  clib_error_free (err);
	  return e;
	}
    }

  vec_foreach (er, c->evpn_routes)
    {
      err = bgp_config_evpn_route_add (er);
      if (err)
	{
	  clib_error_t *e = clib_error_return (0, "EVPN route of VNI %u: %v", er->vni, err->what);

	  clib_error_free (err);
	  return e;
	}
    }

  vec_foreach (es, c->evpn_segments)
    {
      err = bgp_config_evpn_segment_add (es);
      if (err)
	{
	  clib_error_t *e = clib_error_return (0, "EVPN segment %v: %v", es->esi, err->what);

	  clib_error_free (err);
	  return e;
	}
    }

  vec_foreach (p, c->policies)
    {
      err = bgp_config_policy_add (p);
      if (err)
	return err;
    }

  vec_foreach (n, c->peer_groups)
    {
      err = bgp_config_neighbor_add (n, 1 /* is_group */);
      if (err)
	{
	  clib_error_t *e = clib_error_return (0, "peer group %v: %v", n->name, err->what);

	  clib_error_free (err);
	  return e;
	}
    }

  vec_foreach (lr, c->listen_ranges)
    {
      u32 table_id = bgp_config_table_id (lr->vrf);

      if (table_id == ~0)
	return clib_error_return (0, "VRF %v is not in the router section", lr->vrf);
      err = bgp_listen_range_set (table_id, &lr->prefix, lr->peer_group, lr->limit);
      if (err)
	{
	  clib_error_t *e =
	    clib_error_return (0, "listen range %U: %v", format_ip_prefix, &lr->prefix, err->what);

	  clib_error_free (err);
	  return e;
	}
    }

  vec_foreach (n, c->neighbors)
    {
      err = bgp_config_neighbor_add (n, 0 /* is_group */);
      if (err)
	{
	  clib_error_t *e =
	    clib_error_return (0, "neighbor %U: %v", format_ip_address, &n->address, err->what);

	  clib_error_free (err);
	  return e;
	}
    }

  return 0;
}

typedef struct
{
  u32 source;
  u32 med;
} bgp_config_redistribute_t;

typedef struct
{
  ip_prefix_t prefix;
  u8 summary_only;
} bgp_config_aggregate_t;

typedef struct
{
  ip_prefix_t *networks;
  bgp_config_aggregate_t *aggregates;
  bgp_config_redistribute_t *redistribute;
} bgp_config_af_t;

static clib_config_field_t bgp_config_aggregate_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("prefix", bgp_config_aggregate_t, prefix, vnet_config_type_ip_prefix,
		     .required = 1),
  CLIB_CONFIG_VALUE ("summary-only", bgp_config_aggregate_t, summary_only, clib_config_type_bool,
		     .help = "the routes in it are not advertised"));

static clib_config_field_t bgp_config_redistribute_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("med", bgp_config_redistribute_t, med, clib_config_type_uint,
		     .absent_is_ones = 1, .help = "MED of the routes, none if absent"));

static clib_config_field_t bgp_config_af_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST ("networks", bgp_config_af_t, networks, ip_prefix_t, vnet_config_type_ip_prefix,
		    .help = "networks whose routes are originated"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("aggregates", bgp_config_af_t, aggregates, bgp_config_aggregate_t,
				bgp_config_aggregate_fields,
				.help = "networks which are originated while there is a route in "
					"them"),
  CLIB_CONFIG_MAP ("redistribute", bgp_config_af_t, redistribute, bgp_config_redistribute_t, source,
		   clib_config_type_enum, bgp_config_redistribute_fields,
		   .choices = bgp_config_redistribute_sources,
		   .help = "sources of routes in the FIB which are originated, connected: the "
			   "networks of the interfaces, static: routes from the API and the CLI"));

static clib_error_t *
bgp_config_af_apply (vlib_main_t *vm, u32 table_id, void *data, ip_address_family_t af)
{
  bgp_config_af_t *c = data;
  bgp_config_redistribute_t *r;
  bgp_config_aggregate_t *g;
  clib_error_t *err;
  ip_prefix_t *p;

  vec_foreach (p, c->networks)
    if (ip_prefix_version (p) != af)
      return clib_error_return (0, "network %U is not of the family", format_ip_prefix, p);

  vec_foreach (p, c->networks)
    bgp_network_add (table_id, p);

  vec_foreach (g, c->aggregates)
    {
      if (ip_prefix_version (&g->prefix) != af)
	return clib_error_return (0, "aggregate %U is not of the family", format_ip_prefix,
				  &g->prefix);
      if ((err = bgp_aggregate_set (table_id, &g->prefix, g->summary_only)))
	return err;
    }

  vec_foreach (r, c->redistribute)
    {
      err = bgp_redistribute_set (table_id, af == AF_IP4 ? BGP_AF_IP4_UNICAST : BGP_AF_IP6_UNICAST,
				  r->source, 1, r->med != ~0, r->med);
      if (err)
	return err;
    }

  return 0;
}

static clib_error_t *
bgp_config_ip4_apply (vlib_main_t *vm, u32 table_id, void *data)
{
  return bgp_config_af_apply (vm, table_id, data, AF_IP4);
}

static clib_error_t *
bgp_config_ip6_apply (vlib_main_t *vm, u32 table_id, void *data)
{
  return bgp_config_af_apply (vm, table_id, data, AF_IP6);
}

static fib_router_af_config_ops_t bgp_config_ip4_ops = {
  .apply = bgp_config_ip4_apply,
  .is_protocol = 1,
};

static fib_router_af_config_ops_t bgp_config_ip6_ops = {
  .apply = bgp_config_ip6_apply,
  .is_protocol = 1,
};

/* the routes of the family of the VRF which BGP originates, the speaker is
   enabled by the bgp key of the router section */
FIB_ROUTER_IP4_CONFIG_EXTENSION (bgp_config_ip4_extension) = {
  .name = "bgp",
  .help = "BGP routes of the VRF",
  .fields = bgp_config_af_fields,
  .data_size = sizeof (bgp_config_af_t),
  .opaque = &bgp_config_ip4_ops,
};

FIB_ROUTER_IP6_CONFIG_EXTENSION (bgp_config_ip6_extension) = {
  .name = "bgp",
  .help = "BGP routes of the VRF",
  .fields = bgp_config_af_fields,
  .data_size = sizeof (bgp_config_af_t),
  .opaque = &bgp_config_ip6_ops,
};

static fib_router_config_ops_t bgp_config_ops = {
  .late = bgp_config_late,
};

FIB_ROUTER_CONFIG_EXTENSION (bgp_router_config_extension) = {
  .name = "bgp",
  .help = "BGP-4 speaker, RFC 4271",
  .fields = bgp_config_fields,
  .data_size = sizeof (bgp_config_t),
  .opaque = &bgp_config_ops,
};
