/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/session/session.h>
#include <vnet/session/application.h>
#include <vppinfra/bihash_48_8.h>
#include <vnet/fib/fib_node.h>
#include <vnet/fib/fib_source.h>
#include <bfd/export.h>
#include <bgp/protocol.h>

#define BGP_DEFAULT_HOLD_TIME	  90
#define BGP_DEFAULT_CONNECT_RETRY 30

/* of graceful restart, RFC 4724: the time a peer has to come back, and the
   time its routes may stay stale after it did */
#define BGP_DEFAULT_RESTART_TIME 120
#define BGP_DEFAULT_STALE_TIME	 360
/* member ASes of a confederation besides the own one */
#define BGP_MAX_CONFED_PEERS 16
/* of BFD, in ms */
#define BGP_DEFAULT_BFD_INTERVAL   300
#define BGP_DEFAULT_BFD_MULTIPLIER 3
/* times the local AS may be in the AS path of a route of a peer */
#define BGP_MAX_ALLOWAS_IN 10
/* octets of the text of a shutdown, RFC 9003 */
#define BGP_MAX_SHUTDOWN_MESSAGE 255
/* dynamic neighbors of a listen range */
#define BGP_DEFAULT_LISTEN_LIMIT 100

/* hold time while a connection waits for the OPEN, RFC 4271 section 8 */
#define BGP_OPEN_HOLD_TIME 240

/* seconds before a peer connects again after an established session went
   down, a failed connect waits for the connect retry time */
#define BGP_IDLE_HOLD_TIME 5

/* size of the rx and tx fifo of a session */
#define BGP_FIFO_SIZE (256 << 10)

/* What waits for a peer which reads too slowly, its session closes when it is
   more. A full table and its changes fit well. */
#define BGP_TX_MAX (64 << 20)

/* the limits which are not 0 by default */
#define BGP_DEFAULT_MAX_EVPN_ROUTES 262144
#define BGP_DEFAULT_MAX_VNI_ROUTES  32768
#define BGP_DEFAULT_MAX_TUNNELS	    8192

/* bytes read from a session before the others get their turn */
#define BGP_RX_BUDGET (64 << 10)

/* destinations whose best path is chosen, or which are flushed to an update
   group, in a run of the RIB before the other processes get their turn */
#define BGP_RIB_BUDGET 1024

extern vlib_log_class_registration_t bgp_log;

#define bgp_log_debug(f, ...)  vlib_log_debug (bgp_log.class, f, ##__VA_ARGS__)
#define bgp_log_info(f, ...)   vlib_log_info (bgp_log.class, f, ##__VA_ARGS__)
#define bgp_log_notice(f, ...) vlib_log_notice (bgp_log.class, f, ##__VA_ARGS__)
#define bgp_log_warn(f, ...)   vlib_log_warn (bgp_log.class, f, ##__VA_ARGS__)

#define foreach_bgp_state                                                                          \
  _ (IDLE, "idle")                                                                                 \
  _ (CONNECT, "connect")                                                                           \
  _ (ACTIVE, "active")                                                                             \
  _ (OPENSENT, "open-sent")                                                                        \
  _ (OPENCONFIRM, "open-confirm")                                                                  \
  _ (ESTABLISHED, "established")

typedef enum
{
#define _(f, s) BGP_STATE_##f,
  foreach_bgp_state
#undef _
    BGP_N_STATES,
} __clib_packed bgp_state_t;

/* address families, with their AFI and SAFI */
#define foreach_bgp_af                                                                             \
  _ (IP4_UNICAST, "ipv4-unicast", BGP_AFI_IP4, BGP_SAFI_UNICAST)                                   \
  _ (IP6_UNICAST, "ipv6-unicast", BGP_AFI_IP6, BGP_SAFI_UNICAST)                                   \
  _ (L2VPN_EVPN, "l2vpn-evpn", BGP_AFI_L2VPN, BGP_SAFI_EVPN)

typedef enum
{
#define _(f, s, afi, safi) BGP_AF_##f,
  foreach_bgp_af
#undef _
    BGP_N_AFS,
} bgp_af_t;

static_always_inline u16
bgp_af_afi (bgp_af_t af)
{
  static const u16 afi[] = {
#define _(f, s, a, sa) [BGP_AF_##f] = a,
    foreach_bgp_af
#undef _
  };

  return afi[af];
}

static_always_inline u8
bgp_af_safi (bgp_af_t af)
{
  static const u8 safi[] = {
#define _(f, s, a, sa) [BGP_AF_##f] = sa,
    foreach_bgp_af
#undef _
  };

  return safi[af];
}

/* BGP_N_AFS if the AFI and SAFI are not known */
static_always_inline bgp_af_t
bgp_af_from_afi_safi (u16 afi, u8 safi)
{
  for (bgp_af_t af = 0; af < BGP_N_AFS; af++)
    if (bgp_af_afi (af) == afi && bgp_af_safi (af) == safi)
      return af;
  return BGP_N_AFS;
}

/* capabilities which the peer sent in its OPEN */
typedef enum
{
  BGP_PEER_CAP_ROUTE_REFRESH = 1 << 0,
  BGP_PEER_CAP_AS4 = 1 << 1,
  BGP_PEER_CAP_MP = 1 << 2,
  BGP_PEER_CAP_GRACEFUL_RESTART = 1 << 3,
  BGP_PEER_CAP_EXTENDED_MESSAGE = 1 << 4,
  BGP_PEER_CAP_ENHANCED_ROUTE_REFRESH = 1 << 5,
  BGP_PEER_CAP_LLGR = 1 << 6,
} __clib_packed bgp_peer_caps_t;

#define foreach_bgp_peer_cap                                                                       \
  _ (ROUTE_REFRESH, "route-refresh")                                                               \
  _ (AS4, "as4")                                                                                   \
  _ (MP, "multiprotocol")                                                                          \
  _ (GRACEFUL_RESTART, "graceful-restart")                                                         \
  _ (EXTENDED_MESSAGE, "extended-message")                                                         \
  _ (ENHANCED_ROUTE_REFRESH, "enhanced-route-refresh")                                             \
  _ (LLGR, "long-lived-graceful-restart")

/* a large community, RFC 8092 */
typedef struct
{
  u32 global, local1, local2;
} bgp_large_community_t;

/* what a route of EVPN with labels has besides its key, RFC 7432 section 7.2:
   the Ethernet segment, the labels, which are VNIs with VXLAN, RFC 8365, and
   the gateway of an IP prefix route, RFC 9136, 0 if none */
typedef struct
{
  u8 esi[10];
  u8 n_labels;
  u8 pad;
  u32 labels[2];
  ip46_address_t gw;
} bgp_evpn_attr_t;

STATIC_ASSERT_SIZEOF (bgp_evpn_attr_t, 36);

/* A set of path attributes, the paths which have the same share it */
typedef struct
{
  u32 refcount;
  u8 origin;
  u8 has_med : 1;
  u8 has_local_pref : 1;
  u8 atomic_aggregate : 1;
  /* it has the community LLGR_STALE, RFC 9494, set by bgp_attr_intern */
  u8 llgr_stale : 1;
  u32 med, local_pref;
  ip46_address_t next_hop;
  /* the link-local next hop of IPv6, RFC 2545, 0 if none */
  ip6_address_t next_hop_ll;
  /* segments of type, number of ASNs and ASNs of 4 octets in network
     order, as in AS_PATH of a speaker with 4-octet ASNs */
  u8 *as_path;
  u32 aggregator_as;
  ip4_address_t aggregator_addr;
  u32 *communities;
  /* the type is in the high octet of an extended community */
  u64 *ext_communities;
  bgp_large_community_t *large_communities;
  /* of route reflection, RFC 4456, the ORIGINATOR_ID is 0 if there is
     none, the cluster IDs are in network order */
  ip4_address_t originator_id;
  u32 *cluster_list;
  /* the value of PMSI_TUNNEL, RFC 6514 */
  u8 *pmsi;
  /* one of a route of EVPN with labels, none of the other routes */
  bgp_evpn_attr_t *evpn;
  /* the optional transitive attributes which are not known, they are passed
     on with the partial flag */
  u8 *unknown;
  /* the attributes encoded, the key of the set in the hash */
  u8 *key;
} bgp_attr_t;

typedef struct
{
  /* ~0 for a network of the speaker */
  u32 peer_index;
  /* the attributes as received and after the import policy */
  u32 attr_in, attr_index;
  /* the tracked next hop, ~0 for a network of the speaker */
  u32 nh_index;
  /* by the import policy, a path from an eBGP peer without one, RFC 8212.
     It is kept for a change of the policy. */
  u8 rejected;
  /* the session of the peer restarts, RFC 4724, the path goes away unless
     the peer sends it again */
  u8 stale;
  /* it is not used because it flapped, RFC 2439 */
  u8 damped;
  /* the VRF whose path it is, which this one imported, ~0 if it is its own */
  u32 from_table;
  /* the identifier which the peer sent with the path, RFC 7911, 0 without
     one, and the one which VPP sends, unique among the paths of the
     destination */
  u32 path_id, local_id;
} bgp_path_t;

/* a next hop of a destination in the FIB, a link-local one has the
   interface of its peer, the others are resolved recursively with ~0 */
typedef struct
{
  ip46_address_t addr;
  u32 sw_if_index;
  /* the VRF it is in, ~0 for the one of the route. The address is 0 if the
     packets are looked up there. */
  u32 table_id;
} bgp_fib_nh_t;

STATIC_ASSERT_SIZEOF (bgp_fib_nh_t, 24);

/* the key of a destination in the RIB */
typedef struct
{
  /* of EVPN the IP address of a MAC/IP route, 0 with the length 0 if it has
     none, the originating router of an inclusive multicast route or of an
     Ethernet segment route, or the prefix of an IP prefix route */
  ip46_address_t addr;
  u32 table_id;
  u8 len;
  u8 af;
  /* of EVPN only, 0 in the other families: the route type, the family of an
     IP prefix route, the route distinguisher in network order, the Ethernet
     tag and the MAC address or the Ethernet segment */
  u8 route_type;
  u8 is_ip6;
  u8 rd[8];
  u32 eth_tag;
  union
  {
    /* the first one, so that an initializer clears all of it */
    u8 pad[12];
    u8 mac[6];
    u8 esi[10];
  };
} bgp_prefix_t;

STATIC_ASSERT_SIZEOF (bgp_prefix_t, 48);

/* A prefix of a VRF with the paths which the peers and the speaker have for
   it */
typedef struct
{
  bgp_prefix_t pfx;
  bgp_path_t *paths;
  /* index of the best path in paths, ~0 if there is none */
  u32 best;
  /* peer and attributes of the best path when it was chosen last */
  u32 best_peer, best_attr;
  /* number of update groups which advertised it, or which have it pending,
     and of the connections which may need its withdrawal */
  u32 n_adj_out, n_pending;
  u8 in_queue;
  /* the highest local_id of the paths so far */
  u32 max_local_id;
  /* the best path is in the FIB, from an eBGP peer if fib_ebgp */
  u8 in_fib : 1;
  u8 fib_ebgp : 1;
  /* it is counted in the aggregates of its prefix */
  u8 in_aggregates : 1;
  /* sorted next hops of the paths in the FIB, the best one and those
     which are equal to it, 0 if only the best one is used */
  bgp_fib_nh_t *multipath;
  /* of an EVPN route, ~0 if none: the VNI and the VNI of IP routing which
     imported the best path, and the Ethernet segment it is about */
  u32 evpn_vni, evpn_l3vni, evpn_segment;
} bgp_dest_t;

/* A next hop of the paths of a VRF, which the FIB tracks. The paths with
   an unreachable one are not used, RFC 4271 section 9.1.2.1. */
typedef struct
{
  fib_node_t node;
  u32 table_id;
  u8 is_ip4;
  u8 reachable;
  u8 in_queue;
  ip46_address_t addr;
  /* ~0 if the VRF has no table of the family */
  u32 fib_index;
  fib_node_index_t fei;
  u32 sibling;
  /* number of paths of each destination which have it */
  uword *dests;
  u32 refcount;
} bgp_nh_t;

/* sources of the routes in the FIB which the speaker originates */
#define foreach_bgp_redistribute                                                                   \
  _ (CONNECTED, "connected")                                                                       \
  _ (STATIC, "static")                                                                             \
  _ (OSPF, "ospf")                                                                                 \
  _ (ISIS, "isis")

typedef enum
{
#define _(f, s) BGP_REDISTRIBUTE_##f,
  foreach_bgp_redistribute
#undef _
    BGP_N_REDISTRIBUTE,
} bgp_redistribute_t;

typedef struct
{
  u32 table_id;
  u8 af;
  u8 source;
  u8 has_med;
  u32 med;
} bgp_redist_t;

/* a network which the speaker originates */
typedef struct
{
  u32 table_id;
  bgp_prefix_t pfx;
} bgp_network_t;

/* the path_id of the paths of the speaker for IPv4 and IPv6 */
#define BGP_LOCAL_PATH_NETWORK	 0
#define BGP_LOCAL_PATH_AGGREGATE 1

/* a network which the speaker originates while it has a route in it */
typedef struct
{
  bgp_prefix_t pfx;
  /* the routes in it are not advertised */
  u8 summary_only;
  u8 is_originated;
  /* destinations in it with a best path */
  u32 n_routes;
} bgp_aggregate_t;

/* The route targets of a VRF, RFC 4364 section 4.3. A route of the default VRF
   goes into the VRFs which import one of its route targets, a route of another
   VRF gets the export ones of its VRF in place of its own. */
typedef struct
{
  u32 table_id;
  u64 *import_rts, *export_rts;
} bgp_vrf_rts_t;

/* of route flap damping, RFC 2439, the times in seconds */
#define BGP_DAMP_HALF_LIFE 900
#define BGP_DAMP_REUSE	   750
#define BGP_DAMP_SUPPRESS  2000

typedef struct
{
  u8 is_enabled;
  u32 half_life, reuse, suppress, max_suppress;
} bgp_damp_config_t;

typedef struct
{
  bgp_prefix_t pfx;
  u32 peer_index, path_id;
} bgp_damp_key_t;

/* the route of a peer which flapped */
typedef struct
{
  bgp_damp_key_t key;
  /* at updated */
  f64 penalty, updated;
  u32 n_flaps;
  u8 is_suppressed;
} bgp_damp_t;

typedef struct
{
  bgp_damp_config_t cfg;
  bgp_damp_t *routes;
  uword *by_key;
  u32 n_suppressed;
  f64 run_at;
} bgp_damp_main_t;

/* A TCP connection with a peer. Two exist while the connections of both
   sides collide, RFC 4271 section 6.8. */
typedef struct
{
  /* the session lives on a worker, the process of the main thread reads and
     writes its fifos until it asks the worker to close it */
  session_handle_t sh;
  svm_fifo_t *rx_fifo, *tx_fifo;
  /* the half-open session while TCP connects, which is aborted when the
     connection is dropped */
  session_handle_t ho_sh;
  /* the api_context of the connect while TCP connects, 0 otherwise */
  u32 connect_id;
  u32 peer_index;
  /* of a connection to a server of RPKI or BMP, not to a peer, ~0 otherwise */
  u32 client_index;
  /* CONNECT while TCP connects, then OPENSENT, OPENCONFIRM and ESTABLISHED */
  bgp_state_t state;
  u8 is_outgoing;
  u8 in_rx_queue;
  u8 in_tx_queue;
  /* the bytes of an incomplete message, and the ones which did not fit into
     the tx fifo */
  u8 *rx, *tx;
  /* more waited than BGP_TX_MAX, nothing is written any more */
  u8 tx_overflow;

  /* from the OPEN of the peer */
  u32 remote_as;
  ip4_address_t remote_id;
  bgp_peer_caps_t caps;
  /* negotiated, 0 if there are no keepalives */
  u16 hold_time, keepalive;
  /* bitmap of bgp_af_t of both sides */
  u8 afs;

  /* 0 if the timer does not run */
  f64 hold_expires, keepalive_at;

  /* the local address of the session */
  ip46_address_t lcl_ip;
  /* the update group, ~0 if it is not established */
  u32 group_index;
  /* bitmap of bgp_af_t whose Adj-RIB-Out of the group is sent to the
     connection, as it is new in the group, and the keys which it had from
     its old group, which are withdrawn unless the new one has them */
  u8 replay_afs;
  u64 *old_keys[BGP_N_AFS];
  /* bitmaps of bgp_af_t whose NLRI carry the path identifiers of RFC 7911,
     those which VPP receives and those which it sends */
  u8 add_path_rx, add_path_tx;
  /* IPv4 unicast with IPv6 next hops in both directions, RFC 8950 */
  u8 ext_nh;
  /* of the graceful restart capability of the peer: its restart time, and
     bitmaps of bgp_af_t, the families in it and those whose forwarding
     state the peer preserved */
  u16 gr_restart_time;
  u8 gr_afs, gr_forwarding_afs;
  /* of its long-lived graceful restart capability, RFC 9494, with the seconds
     its paths stay after the restart time */
  u8 llgr_afs, llgr_forwarding_afs;
  u32 llgr_time[BGP_N_AFS];
  /* bitmap of bgp_af_t whose paths stay as stale ones when the connection
     goes away, the peer restarts gracefully */
  u8 stale_afs;
  /* bitmap of bgp_af_t whose End-of-RIB is sent after the pending
     destinations, RFC 4724 */
  u8 eor_pending;
  /* bitmaps of bgp_af_t of enhanced route refresh, RFC 7313: those whose
     replay is between BoRR and EoRR, and those which the peer sends again,
     its paths which are stale at the EoRR, or at refresh_expires, go away */
  u8 refresh_tx_afs, refresh_rx_afs;
  f64 refresh_expires;
  /* for the BMP stations: the OPENs, and the NOTIFICATION which closes it */
  u8 *open_tx, *open_rx, *notification;
  u8 notification_sent;
} bgp_conn_t;

/* Established connections whose routes are the same, they share the
   Adj-RIB-Out, and its UPDATEs are encoded once for all of them. The
   fields up to conns are all which the routes depend on. */
typedef struct
{
  u32 table_id;
  u32 local_as;
  /* of an eBGP group, a route whose AS path has it is not sent */
  u32 peer_as;
  ip4_address_t cluster_id;
  /* the next hop of the routes the speaker is the next hop of */
  ip46_address_t lcl_ip;
  /* of peers on IPv6 link-local addresses */
  u32 sw_if_index;
  u8 is_ibgp;
  /* of peers in another member AS of the confederation */
  u8 is_confed;
  u8 route_reflector_client;
  u8 as4;
  u8 afs;
  u8 add_path_tx;
  u8 ext_nh;
  /* the peers take extended messages, RFC 8654, and routes with LLGR_STALE */
  u8 ext_msg;
  u8 llgr;
  /* of bgp_peer_config_t */
  u8 next_hop_self;
  u8 remove_private_as;
  u8 allowas_out;
  /* the AS of the speaker after the one for the peer, 0 if there is none */
  u32 dual_as;
  u16 advertisement_interval;
  u8 *export_policy;

  u32 *conns;
  /* Adj-RIB-Out, the attributes which were sent by bgp_adj_out_key, and
     the destinations whose advertisement may change */
  uword *adj_out[BGP_N_AFS];
  uword *pending[BGP_N_AFS];
  /* the pending destinations which are flushed, in batches from flush_next,
     those which change meanwhile are pending again */
  u32 *flushing[BGP_N_AFS];
  u32 flush_next[BGP_N_AFS];
  u8 in_out_queue;
  /* with an advertisement interval: when the destinations were advertised
     last, in ms, those whose change waits for the interval, and when the next
     one of them is due, 0 if there is none */
  uword *sent_at[BGP_N_AFS];
  uword *held[BGP_N_AFS];
  f64 held_at;
} bgp_group_t;

/* the key of a route in the Adj-RIB-Out of a group, the index of the
   destination, with the local ID of the path if it sends path identifiers */
static_always_inline u64
bgp_adj_out_key (u32 dest_index, u32 local_id)
{
  return (u64) local_id << 32 | dest_index;
}

static_always_inline u32
bgp_adj_out_key_dest (u64 key)
{
  return key;
}

static_always_inline u32
bgp_adj_out_key_id (u64 key)
{
  return key >> 32;
}

/* the longest message for the peers of the group */
static_always_inline u32
bgp_group_max_msg_len (bgp_group_t *g)
{
  return g->ext_msg ? BGP_MAX_EXT_MSG_LEN : BGP_MAX_MSG_LEN;
}

/* the settings of the speaker, the global ones or those of a VRF */
typedef struct
{
  u32 asn;
  ip4_address_t router_id;
  /* paths of a destination in the FIB, ECMP, 0 for 1 */
  u8 maximum_paths;
  /* ECMP over eBGP paths from different neighbor ASes */
  u8 multipath_any_as;
  /* of route reflection, the router ID if 0 */
  ip4_address_t cluster_id;
  /* of graceful restart, seconds, the defaults if 0 */
  u16 restart_time, stale_time;
  /* of a confederation, RFC 5065: the AS which the peers outside it see, 0
     if there is none, and the other member ASes */
  u32 confed_id;
  u8 n_confed_peers;
  u32 confed_peers[BGP_MAX_CONFED_PEERS];
} bgp_speaker_config_t;

/* a VRF which does not use the global settings of the speaker */
typedef struct
{
  u32 table_id;
  bgp_speaker_config_t cfg;
} bgp_vrf_t;

/* the settings which a peer has from its group unless it has its own, all of
   them are 0 if they are not set, first the numbers and then the vectors */
#define foreach_bgp_peer_option                                                                    \
  _ (remote_as)                                                                                    \
  _ (hold_time)                                                                                    \
  _ (keepalive)                                                                                    \
  _ (connect_retry)                                                                                \
  _ (ttl_security)                                                                                 \
  _ (maximum_prefix)                                                                               \
  _ (maximum_prefix_restart)                                                                       \
  _ (afs)                                                                                          \
  _ (passive)                                                                                      \
  _ (shutdown)                                                                                     \
  _ (route_reflector_client)                                                                       \
  _ (no_graceful_restart)                                                                          \
  _ (add_path)                                                                                     \
  _ (bfd)                                                                                          \
  _ (bfd_multiplier)                                                                               \
  _ (bfd_interval)                                                                                 \
  _ (next_hop_self)                                                                                \
  _ (allowas_in)                                                                                   \
  _ (allowas_out)                                                                                  \
  _ (no_first_as_check)                                                                            \
  _ (remove_private_as)                                                                            \
  _ (advertisement_interval)

#define foreach_bgp_peer_vec_option                                                                \
  _ (description)                                                                                  \
  _ (shutdown_message)                                                                             \
  _ (keys)                                                                                         \
  _ (import_policy)                                                                                \
  _ (export_policy)

typedef enum
{
  BGP_REMOVE_PRIVATE_AS_NONE = 0,
  /* the private ASNs of a path which has no others */
  BGP_REMOVE_PRIVATE_AS_ONLY,
  /* those of every path */
  BGP_REMOVE_PRIVATE_AS_ALL,
} __clib_packed bgp_remove_private_as_t;

typedef struct
{
  ip_address_t addr;
  /* the interface of a peer on an IPv6 link-local address, ~0 for others */
  u32 sw_if_index;
  /* source of the connections, chosen by the route to the peer if 0 */
  ip_address_t local_addr;
  u32 table_id;
  u32 remote_as;
  /* 0 for the default */
  u16 hold_time, keepalive, connect_retry;
  /* hops of GTSM, RFC 5082, 0 if it is not used */
  u8 ttl_security;
  /* accepted routes of a family, 0 for no limit, and the seconds after
     which the session starts again once there were more, 0 for never */
  u32 maximum_prefix, maximum_prefix_restart;
  /* bitmap of bgp_af_t, 0 for the unicast one of the address */
  u8 afs;
  u8 passive;
  u8 shutdown;
  /* the peer is a client of the speaker as a route reflector, RFC 4456 */
  u8 route_reflector_client;
  /* the speaker does not advertise graceful restart, RFC 4724, nor keep
     the routes of the peer when its session fails */
  u8 no_graceful_restart;
  /* BGP_ADD_PATH_RECEIVE and BGP_ADD_PATH_SEND for all the families */
  u8 add_path;
  /* a BFD session follows the peer, RFC 5882, with the interval in ms and
     the detection multiplier, the defaults if 0 */
  u8 bfd;
  u8 bfd_multiplier;
  u16 bfd_interval;
  /* the speaker is the next hop of all the IPv4 and IPv6 routes to the peer */
  u8 next_hop_self;
  /* the AS of the speaker for this peer, 0 for the one of the VRF. The one of
     the VRF comes after it in the paths to the peer if local_as_dual, it is
     put in front of the received paths if local_as_prepend_in. */
  u32 local_as;
  u8 local_as_dual, local_as_prepend_in;
  /* times the AS of the speaker may be in a received path */
  u8 allowas_in;
  /* routes whose path has the AS of the peer are sent to it */
  u8 allowas_out;
  /* the first AS of the paths does not have to be the AS of the peer */
  u8 no_first_as_check;
  bgp_remove_private_as_t remove_private_as;
  /* seconds between the advertisements of a network, 0 for no limit */
  u16 advertisement_interval;
  /* name of the group which has the settings the peer does not have */
  u8 *peer_group;
  u8 *description;
  /* sent to the peer with the shutdown, RFC 9003 */
  u8 *shutdown_message;
  /* TCP-MD5 or TCP-AO keys, for the address of the peer */
  transport_ao_key_t *keys;
  /* names of the policies, routes of an eBGP peer without one are not
     exchanged, RFC 8212 */
  u8 *import_policy, *export_policy;
} bgp_peer_config_t;

/* the settings of its members, there is no address in them */
typedef struct
{
  u8 *name;
  bgp_peer_config_t cfg;
} bgp_peer_group_t;

/* the peers whose connections are accepted from a prefix without their own
   settings, they have those of the group while their session exists */
typedef struct
{
  ip_prefix_t pfx;
  u32 table_id;
  u32 limit;
  u8 *peer_group;
  u64 n_refused;
} bgp_listen_range_t;

typedef enum
{
  /* as without a policy */
  BGP_POLICY_NEXT_HOP_NONE = 0,
  BGP_POLICY_NEXT_HOP_ADDRESS,
  /* of advertised routes: the speaker, or the one of the route */
  BGP_POLICY_NEXT_HOP_SELF,
  BGP_POLICY_NEXT_HOP_UNCHANGED,
  /* of received routes: the peer */
  BGP_POLICY_NEXT_HOP_PEER,
} __clib_packed bgp_policy_next_hop_t;

/* of RPKI origin validation, RFC 6811 */
#define foreach_bgp_rpki_state                                                                     \
  _ (NOT_FOUND, "not-found")                                                                       \
  _ (VALID, "valid")                                                                               \
  _ (INVALID, "invalid")

typedef enum
{
#define _(f, s) BGP_RPKI_##f,
  foreach_bgp_rpki_state
#undef _
} __clib_packed bgp_rpki_state_t;

/* A term of a policy, a route matches it if it matches all of its
   conditions. The first term which matches decides, a route which matches
   none is rejected. */
typedef struct
{
  u32 seq;
  /* any of them, with a length from ge to le, the length of the prefix if
     both are 0 */
  ip_prefix_t *prefixes;
  u8 ge, le;
  u8 has_community : 1;
  u8 reject : 1;
  u8 has_local_pref : 1;
  u8 has_med : 1;
  u32 community;
  u8 has_ext_community : 1;
  u8 has_large_community : 1;
  u64 ext_community;
  bgp_large_community_t large_community;
  /* 0 if it is not matched */
  u32 as_path_contains;
  /* a regular expression and what regcomp made of it, 0 if there is none */
  u8 *as_path_regex;
  void *as_path_re;
  u8 has_rpki;
  bgp_rpki_state_t rpki;
  u32 local_pref, med;
  /* times the local AS is prepended */
  u8 prepend;
  u32 *add_communities;
  u64 *add_ext_communities;
  bgp_large_community_t *add_large_communities;
  /* all the communities of the route go away, or these, before the others are
     added */
  u8 delete_all_communities;
  u32 *delete_communities;
  u64 *delete_ext_communities;
  bgp_large_community_t *delete_large_communities;
  /* of an IPv4 or IPv6 route */
  bgp_policy_next_hop_t next_hop_type;
  ip46_address_t next_hop;
} bgp_policy_term_t;

typedef struct
{
  u8 *name;
  /* by seq */
  bgp_policy_term_t *terms;
} bgp_policy_t;

typedef struct
{
  /* what is used, with the settings of the group, and the own settings */
  bgp_peer_config_t cfg, own;
  /* it was added when it connected, by the listen range range_pfx */
  u8 is_dynamic;
  ip_prefix_t range_pfx;
  u32 fib_index;
  /* of the VRF when the peer started, with the confederation and if the
     peer is in another member AS of it */
  u32 local_as;
  ip4_address_t local_id, cluster_id;
  u32 confed_id;
  u8 is_confed;
  /* the AS of the speaker which others see, if the peer has its own local AS,
     0 if it has none */
  u32 speaker_as;
  /* IDLE, CONNECT or ACTIVE, a connection has the states after these */
  bgp_state_t state;
  /* the connection it accepted [0] and the one it initiated [1], ~0 if none */
  u32 conn_by_dir[2];
  /* 0 if the timer does not run */
  f64 connect_retry_at;
  f64 established_at;
  u32 n_established;
  /* the established connection, ~0 if none */
  u32 established_conn;
  ip4_address_t remote_id;
  u32 n_msgs_in[BGP_N_MSG_TYPES], n_msgs_out[BGP_N_MSG_TYPES];
  /* the error of the last NOTIFICATION, 0 if none */
  bgp_error_t last_error;
  u8 last_error_sent;
  /* the text which came with it, RFC 9003 */
  u8 *last_message;
  /* the peer restarts gracefully, RFC 4724: bitmap of bgp_af_t with stale
     paths, which go away when restart_expires passes without a new session,
     or stale_expires without its End-of-RIB, 0 if they do not run */
  u8 stale_afs;
  f64 restart_expires, stale_expires;
  /* long-lived graceful restart, RFC 9494: the families whose paths stay
     longer than the restart time, those of them which do now until
     llgr_expires, and those which begin to when the session is gone */
  u8 llgr_afs, llgr_active_afs, llgr_start_afs;
  u32 llgr_time[BGP_N_AFS];
  f64 llgr_expires[BGP_N_AFS];
  /* the paths of each family which the import policy accepted */
  u32 n_accepted[BGP_N_AFS];
  /* all of its paths */
  u32 n_received[BGP_N_AFS];
  /* the routes which bgp_limits_t refused */
  u64 n_refused;
  /* bitmap of bgp_af_t whose number of paths is near the limit */
  u8 prefix_warned;
  /* indices of its entries in the stats segment, see stats.c */
  u32 *stats;
  /* the peer sent more routes than it may, it stays down until
     prefix_restart_at, if it is not 0 */
  u8 over_prefix_limit;
  f64 prefix_restart_at;
  /* the BFD session of the established session, which VPP added if
     bfd_own, by the interface and the local address. It was up if bfd_up,
     and went down after it if bfd_failed. */
  u8 bfd_active, bfd_own, bfd_up, bfd_failed;
  u32 bfd_sw_if_index;
  ip46_address_t bfd_local;
} bgp_peer_t;

/* port 179 in a VRF for an IP version */
typedef struct
{
  u32 fib_index;
  u8 is_ip4;
  u8 min_ttl;
  session_handle_t handle;
  transport_ao_key_t *keys;
} bgp_listener_t;

/* where a connection goes to */
typedef struct
{
  ip_address_t addr, local_addr;
  u32 sw_if_index;
  u32 fib_index;
  u16 port;
  u8 ttl_security;
  transport_ao_key_t *keys;
} bgp_endpoint_t;

/* a validated ROA payload, RFC 6811, the fields up to pad are the key of the
   prefix */
typedef struct
{
  ip46_address_t addr;
  u8 is_ip6;
  u8 len;
  u8 pad[2];
  u32 asn;
  u8 max_len;
  u8 pad2[3];
} bgp_vrp_t;

STATIC_ASSERT_SIZEOF (bgp_vrp_t, 28);
#define BGP_VRP_KEY_LEN STRUCT_OFFSET_OF (bgp_vrp_t, asn)

#define BGP_RPKI_PORT	 323
#define BGP_RPKI_REFRESH 3600
#define BGP_RPKI_RETRY	 600
#define BGP_RPKI_EXPIRE	 7200

/* the sorted VRPs of a cache, and what its response in progress changes */
typedef struct
{
  bgp_vrp_t vrp;
  u32 seq;
  u8 is_add;
} bgp_vrp_change_t;

typedef struct
{
  /* of the configuration, a cache with version 1 sends its own */
  u32 refresh, retry, expire;
  u32 cfg_refresh, cfg_retry, cfg_expire;
  u8 version, version_seen;
  u8 has_data;
  /* the next query asks for all, not for the changes */
  u8 need_all;
  /* a query waits for its response, a response is not complete */
  u8 is_waiting, in_response;
  /* the response has all the VRPs */
  u8 is_all;
  u16 session_id;
  u32 serial;
  f64 query_at, next_query_at, data_at;
  bgp_vrp_t *vrps;
  bgp_vrp_change_t *changes;
  u32 n_queries, n_updates;
} bgp_rpki_cache_t;

#define BGP_BMP_RETRY 30

/* the types of the messages, RFC 7854 section 4.1 */
#define foreach_bgp_bmp_msg                                                                        \
  _ (ROUTE_MONITORING, "route-monitoring")                                                         \
  _ (STATISTICS, "statistics")                                                                     \
  _ (PEER_DOWN, "peer-down")                                                                       \
  _ (PEER_UP, "peer-up")                                                                           \
  _ (INITIATION, "initiation")                                                                     \
  _ (TERMINATION, "termination")

typedef enum
{
#define _(f, s) BGP_BMP_##f,
  foreach_bgp_bmp_msg
#undef _
    BGP_BMP_N_MSGS,
} bgp_bmp_msg_t;

/* a BMP station, RFC 7854 */
typedef struct
{
  /* the peers whose routes are sent, from the destination dump_next on, those
     which came up later send theirs */
  u32 *dump_peers;
  u32 dump_next;
  f64 stats_at;
  u64 n_msgs[BGP_BMP_N_MSGS];
} bgp_bmp_station_t;

typedef enum
{
  BGP_CLIENT_RPKI,
  BGP_CLIENT_BMP,
  BGP_N_CLIENT_TYPES,
} __clib_packed bgp_client_type_t;

/* a TCP server which VPP connects to again whenever the connection is gone */
typedef struct
{
  bgp_client_type_t type;
  ip_address_t addr, local_addr;
  u32 table_id;
  u16 port;
  u32 retry;
  /* ~0 if there is none, TCP is connected if is_up */
  u32 conn_index;
  u8 is_up;
  f64 connect_at, up_at;
  u32 n_up;
  u8 *last_error;
  bgp_rpki_cache_t rpki;
  bgp_bmp_station_t bmp;
} bgp_client_t;

typedef struct
{
  void (*up) (bgp_client_t *cl);
  void (*down) (bgp_client_t *cl);
  /* takes what it needs of c->rx, it may drop the connection */
  void (*input) (bgp_client_t *cl, bgp_conn_t *c);
  /* returns when it runs next, 0 for not at all */
  f64 (*timer) (bgp_client_t *cl, f64 now);
  void (*free) (bgp_client_t *cl);
} bgp_client_vft_t;

typedef struct
{
  /* sorted, of all caches and the static ones */
  bgp_vrp_t *vrps;
  bgp_vrp_t *static_vrps;
  /* the first one of a prefix in vrps, by the key of the prefix */
  uword *by_prefix;
  /* bitmaps of the lengths of the prefixes, by is_ip6 */
  u64 lens[2][3];
  u8 reject_invalid;
} bgp_rpki_main_t;

/* what the callbacks of the sessions, which run on the workers, pass to the
   main thread */
typedef enum
{
  BGP_SESSION_EVT_ACCEPTED,
  /* the connect started, with the half-open session */
  BGP_SESSION_EVT_CONNECTING,
  BGP_SESSION_EVT_CONNECTED,
  BGP_SESSION_EVT_CONNECT_FAILED,
  BGP_SESSION_EVT_CLOSED,
} bgp_session_evt_type_t;

typedef struct
{
  bgp_session_evt_type_t type;
  /* of CONNECTING, CONNECTED and CONNECT_FAILED */
  u32 connect_id;
  u32 fib_index;
  session_handle_t sh;
  svm_fifo_t *rx_fifo, *tx_fifo;
  ip46_address_t rmt_ip, lcl_ip;
  /* of an accepted connection */
  u32 sw_if_index;
  u8 is_ip4;
} bgp_session_evt_t;

/* of the routes of all peers, 0 for no limit */
typedef struct
{
  u32 max_routes[BGP_N_AFS];
  /* of the EVPN routes with a VNI */
  u32 max_routes_per_vni;
  u32 max_tunnels;
  /* bytes of the main heap */
  u64 min_free_memory;
} bgp_limits_t;

/* the EVPN routes of the peers of a VRF with a VNI, while there are any */
typedef struct
{
  u32 table_id, vni;
  u32 n_routes;
  u64 n_refused;
  /* some were refused since the peers were asked for them */
  u8 is_refused;
} bgp_vni_count_t;

typedef struct
{
  bgp_limits_t cfg;
  /* the paths of the peers, and the ones which were refused */
  u32 n_routes[BGP_N_AFS];
  u64 n_refused[BGP_N_AFS];
  bgp_vni_count_t *vnis;
  /* by table_id << 32 | vni */
  uword *vni_by_key;
  /* the heap when it was looked at last, the new paths since, and after how
     many it is looked at again */
  u64 mem_free;
  u8 mem_low;
  /* a VRF did not import a route because of it */
  u8 import_refused;
  u32 n_new, sample_routes;
  /* bitmaps of bgp_af_t with refused routes, and of those for which the peers
     are asked at refresh_at */
  u8 refused_afs, refresh_afs;
  f64 sample_at, refresh_at, refresh_interval, log_at;
} bgp_limits_main_t;

typedef struct
{
  u8 is_enabled;
  bgp_speaker_config_t cfg;
  bgp_vrf_t *vrfs;

  bgp_peer_t *peers;
  bgp_peer_group_t *peer_groups;
  bgp_listen_range_t *listen_ranges;
  bgp_conn_t *conns;
  bgp_listener_t *listeners;
  /* connections with a session, by its handle */
  uword *conn_by_handle;
  /* the connections which TCP connects, by the id of the connect, which is
     not reused, so the result of the connect of a dropped one is not taken
     for that of another */
  uword *conn_by_connect_id;
  u32 last_connect_id;

  u32 app_index;
  u32 process_node_index;
  bgp_session_evt_t *session_events;
  /* connections which have data to read or to write */
  u32 *rx_queue, *tx_queue;
  /* the message which is built */
  u8 *msg;

  bgp_attr_t *attrs;
  uword *attr_by_key;
  bgp_dest_t *dests;
  clib_bihash_48_8_t dest_by_prefix;
  /* destinations whose best path is chosen again, from dest_queue_next */
  u32 *dest_queue;
  u32 dest_queue_next;
  /* the candidates for ECMP of a destination */
  bgp_path_t *multipath_paths;
  bgp_group_t *groups;
  /* update groups with pending destinations, or new connections, from
     out_queue_next */
  u32 *out_queue;
  u32 out_queue_next;
  bgp_network_t *networks;
  bgp_aggregate_t *aggregates;
  /* bgp_aggregates_run has something to do */
  u8 aggregates_changed;
  bgp_vrf_rts_t *vrf_rts;
  bgp_damp_main_t damp;
  bgp_client_t *clients;
  bgp_rpki_main_t rpki;
  /* the BMP stations which are up */
  u32 n_bmp_up;
  /* takes the UPDATEs which are encoded in place of the peers */
  void (*msg_tap) (void);
  /* of the stats segment, and when they are set next */
  u32 *stats;
  f64 stats_at;
  /* why the last API message was refused, and the clients which get the events,
     with their pids */
  u8 *api_error;
  uword *api_event_clients;

  bgp_nh_t *nhs;
  uword *nh_by_key;
  /* next hops whose reachability is checked again */
  u32 *nh_queue;
  fib_node_type_t fib_node_type;
  fib_source_t fib_source_ebgp, fib_source_ibgp, fib_source_evpn;
  /* tables with routes of BGP, by fib_proto << 32 | table_id */
  uword *fib_tables;

  bgp_policy_t *policies;
  uword *policy_by_name;

  bgp_limits_main_t limits;

  bgp_redist_t *redists;
  /* the redistributed routes which are originated, sorted */
  bgp_prefix_t *redist_prefixes;
  /* when the FIB is walked for them next */
  f64 redist_at;

  /* of the bfd plugin, 0 until a peer has BFD */
  bfd_export_session_add_fn_t *bfd_session_add;
  bfd_export_session_del_fn_t *bfd_session_del;
  bfd_export_listener_unregister_fn_t *bfd_listener_unregister;
} bgp_main_t;

extern bgp_main_t bgp_main;

static_always_inline bgp_peer_t *
bgp_peer_get (u32 index)
{
  return pool_elt_at_index (bgp_main.peers, index);
}

static_always_inline bgp_conn_t *
bgp_conn_get (u32 index)
{
  return pool_elt_at_index (bgp_main.conns, index);
}

static_always_inline bgp_attr_t *
bgp_attr_get (u32 index)
{
  return pool_elt_at_index (bgp_main.attrs, index);
}

static_always_inline bgp_dest_t *
bgp_dest_get (u32 index)
{
  return pool_elt_at_index (bgp_main.dests, index);
}

static_always_inline u8
bgp_peer_is_ibgp (bgp_peer_t *p)
{
  return p->cfg.remote_as == p->local_as;
}

/* iBGP or a peer in another member AS of the confederation, which get the
   attributes of iBGP, RFC 5065 section 5.3 */
static_always_inline u8
bgp_peer_is_internal (bgp_peer_t *p)
{
  return bgp_peer_is_ibgp (p) || p->is_confed;
}

/* the AS of the OPEN to the peer, the confederation is one AS outside */
static_always_inline u32
bgp_peer_open_as (bgp_peer_t *p)
{
  return p->confed_id && !bgp_peer_is_internal (p) ? p->confed_id : p->local_as;
}

/* bgp.c */
void bgp_kick (void);
clib_error_t *bgp_enable (bgp_speaker_config_t *cfg);
void bgp_disable (void);
clib_error_t *bgp_vrf_set (u32 table_id, bgp_speaker_config_t *cfg);
clib_error_t *bgp_vrf_del (u32 table_id);
bgp_speaker_config_t *bgp_speaker_config (u32 table_id);
ip4_address_t bgp_cluster_id (bgp_speaker_config_t *cfg);

/* the time of the first of two timers, 0 if it does not run */
static_always_inline f64
bgp_timer_min (f64 a, f64 b)
{
  if (a <= 0 || b <= 0)
    return a > 0 ? a : clib_max (b, 0);
  return clib_min (a, b);
}

/* peer.c */
clib_error_t *bgp_peer_add (bgp_peer_config_t *cfg);
clib_error_t *bgp_peer_set (bgp_peer_config_t *own, bgp_listen_range_t *range);
clib_error_t *bgp_peer_config_check (bgp_peer_config_t *cfg, int is_group);
void bgp_peer_config_free (bgp_peer_config_t *cfg);
void bgp_peer_config_copy (bgp_peer_config_t *dst, bgp_peer_config_t *src);
void bgp_peer_free (bgp_peer_t *p);
u8 bgp_peer_afs (bgp_peer_t *p);
void bgp_peer_borr_input (bgp_conn_t *c, bgp_af_t af);
void bgp_peer_eorr_input (bgp_conn_t *c, bgp_af_t af);
clib_error_t *bgp_peer_del (ip_address_t *addr, u32 table_id, u32 sw_if_index);
clib_error_t *bgp_peer_clear (ip_address_t *addr, u32 table_id, u32 sw_if_index, u8 *message);
bgp_peer_t *bgp_peer_find_by_config (ip_address_t *addr, u32 table_id, u32 sw_if_index);
bgp_peer_t *bgp_peer_find (ip46_address_t *addr, u8 is_ip4, u32 fib_index, u32 sw_if_index);
clib_error_t *bgp_key_init (transport_ao_key_t *key, transport_ao_alg_t alg, u8 send_id, u8 recv_id,
			    u8 *secret, u8 exclude_options);
void bgp_peers_update_local (void);
void bgp_peer_eor_input (bgp_peer_t *p, bgp_af_t af);
void bgp_peer_prefix_check (bgp_peer_t *p);
void bgp_peers_del_all (void);
bgp_state_t bgp_peer_state (bgp_peer_t *p);
void bgp_conn_accepted (bgp_conn_t *c);
void bgp_conn_connected (bgp_conn_t *c);
void bgp_conn_connect_failed (bgp_conn_t *c);
void bgp_conn_closed (bgp_conn_t *c);
int bgp_conn_input (bgp_conn_t *c);
f64 bgp_timers_run (f64 now);
void bgp_msg_start (bgp_msg_type_t type);
u8 *bgp_msg_put (u32 n);
void bgp_msg_send (bgp_conn_t *c);
void bgp_conn_error (bgp_conn_t *c, bgp_error_t err, u8 *data, u32 data_len);

/* peer_group.c */
bgp_peer_group_t *bgp_peer_group_find (u8 *name);
clib_error_t *bgp_peer_group_set (u8 *name, bgp_peer_config_t *cfg);
clib_error_t *bgp_peer_group_del (u8 *name);
clib_error_t *bgp_peer_group_merge (bgp_peer_config_t *cfg, bgp_peer_config_t *own);
u32 bgp_peer_group_members (u8 *name, int dynamic_only);
clib_error_t *bgp_listen_range_set (u32 table_id, ip_prefix_t *pfx, u8 *group, u32 limit);
clib_error_t *bgp_listen_range_del (u32 table_id, ip_prefix_t *pfx);
u32 bgp_listen_range_peers (bgp_listen_range_t *r);
bgp_peer_t *bgp_peer_dynamic_add (ip46_address_t *addr, u8 is_ip4, u32 fib_index, u32 sw_if_index);
void bgp_peers_dynamic_run (void);
void bgp_peer_groups_del_all (void);

/* session.c */
clib_error_t *bgp_session_attach (void);
void bgp_session_detach (void);
void bgp_listeners_update (void);
void bgp_session_connect (bgp_conn_t *c, bgp_endpoint_t *ep);
void bgp_session_connect_abort (bgp_conn_t *c);
void bgp_session_close (bgp_conn_t *c);
void bgp_session_set_min_ttl (bgp_conn_t *c, u8 min_ttl);
void bgp_session_set_keys (bgp_conn_t *c, transport_ao_key_t *add, transport_ao_key_t *del);
u32 bgp_session_read (bgp_conn_t *c, u32 max);
void bgp_session_write (bgp_conn_t *c, u8 *data, u32 len);
void bgp_session_events_run (void);

/* attr.c */
u32 bgp_attr_intern (bgp_attr_t *a);
void bgp_attr_lock (u32 index);
void bgp_attr_unlock (u32 index);
void bgp_attr_free (bgp_attr_t *a);
u32 bgp_as_path_len (u8 *as_path);
u32 bgp_as_path_first (u8 *as_path);
u32 bgp_as_path_first_confed (u8 *as_path);
u32 bgp_as_path_origin (u8 *as_path);
int bgp_as_path_contains (u8 *as_path, u32 asn);
u32 bgp_as_path_count (u8 *as_path, u32 asn);
int bgp_as_path_is_private (u8 *as_path);
void bgp_as_path_remove_private (u8 **as_path);
bgp_attr_t bgp_attr_dup (bgp_attr_t *a);
u32 bgp_as_path_count_in (u8 *as_path, u32 asn, int confed);
int bgp_as_path_has_confed (u8 *as_path);
void bgp_as_path_strip_confed (u8 **as_path);
void bgp_as_path_prepend (u8 **as_path, u32 asn);
void bgp_as_path_prepend_confed (u8 **as_path, u32 asn);
int bgp_attr_has_community (bgp_attr_t *a, u32 community);
clib_error_t *bgp_community_parse (u8 *s, u32 *community);
format_function_t format_bgp_community __clib_va_args ("u32");
int bgp_attr_has_ext_community (bgp_attr_t *a, u64 community);
clib_error_t *bgp_ext_community_parse (u8 *s, u64 *community);
format_function_t format_bgp_ext_community __clib_va_args ("u64");
int bgp_attr_has_large_community (bgp_attr_t *a, bgp_large_community_t *community);
clib_error_t *bgp_large_community_parse (u8 *s, bgp_large_community_t *community);
format_function_t format_bgp_large_community __clib_va_args ("bgp_large_community_t *");
format_function_t format_bgp_as_path __clib_va_args ("u8 *");
format_function_t format_bgp_origin __clib_va_args ("int");
format_function_t format_bgp_prefix __clib_va_args ("bgp_prefix_t *");

/* bfd.c */
clib_error_t *bgp_bfd_enable (void);
void bgp_bfd_disable (void);
void bgp_peer_bfd_start (bgp_peer_t *p, bgp_conn_t *c);
void bgp_peer_bfd_stop (bgp_peer_t *p);

/* rib.c */
void bgp_rib_path_add (bgp_prefix_t *pfx, u32 peer_index, u32 path_id, u32 attr_index);
void bgp_rib_peer_reimport (u32 peer_index);
void bgp_rib_peer_reexport (u32 peer_index);
void bgp_rib_path_del (bgp_prefix_t *pfx, u32 peer_index, u32 path_id);
void bgp_rib_conn_up (bgp_conn_t *c);
void bgp_rib_conn_down (bgp_conn_t *c);
void bgp_rib_peer_flush_stale (u32 peer_index, u8 afs);
void bgp_rib_peer_mark_stale (u32 peer_index, u8 afs);
void bgp_rib_peer_llgr (u32 peer_index, u8 afs);
f64 bgp_rib_held_run (f64 now);
void bgp_rib_refresh (bgp_conn_t *c, bgp_af_t af);
int bgp_rib_run (void);
void bgp_rib_enable (void);
void bgp_rib_disable (void);
void bgp_dest_queue (bgp_dest_t *d);
void bgp_path_fib_nh (bgp_path_t *path, bgp_fib_nh_t *nh);
void bgp_rib_queue_all (void);
int bgp_path_cmp_multipath (bgp_path_t *pa, bgp_path_t *pb);
char *bgp_path_why (bgp_dest_t *d, bgp_path_t *path);
bgp_network_t *bgp_network_find (bgp_prefix_t *pfx);

void bgp_rib_readvertise (bgp_prefix_t *in);
void bgp_rib_reimport_all (void);
void bgp_rib_reexport_all (void);
bgp_dest_t *bgp_dest_find (bgp_prefix_t *pfx);
bgp_path_t *bgp_dest_path (bgp_dest_t *d, u32 peer_index, u32 path_id, u32 from_table);
void bgp_dest_path_del (bgp_dest_t *d, bgp_path_t *path);
int bgp_path_is_usable (bgp_path_t *path);
void bgp_rib_path_import (bgp_prefix_t *pfx, bgp_path_t *src, u32 from_table, u32 attr_index);
void bgp_network_prefix (u32 table_id, ip_prefix_t *ip, bgp_prefix_t *pfx);

/* aggregate.c */
clib_error_t *bgp_aggregate_set (u32 table_id, ip_prefix_t *ip, u8 summary_only);
clib_error_t *bgp_aggregate_del (u32 table_id, ip_prefix_t *ip);
void bgp_aggregates_dest_update (bgp_dest_t *d);
int bgp_aggregates_suppress (bgp_prefix_t *pfx);
void bgp_aggregates_update (void);
void bgp_aggregates_run (void);
void bgp_aggregates_del_all (void);
int bgp_prefix_covers (bgp_prefix_t *a, bgp_prefix_t *b);

/* vrf_import.c */
clib_error_t *bgp_vrf_rts_set (u32 table_id, u64 *import_rts, u64 *export_rts);
clib_error_t *bgp_vrf_rts_del (u32 table_id);
void bgp_vrf_rts_del_all (void);
void bgp_vrf_import_run (u32 dest_index);
void bgp_vrf_import_path_del (bgp_prefix_t *pfx, u32 peer_index, u32 path_id);

/* client.c */
bgp_client_t *bgp_client_find (bgp_client_type_t type, u32 table_id, ip_address_t *addr, u16 port);
bgp_client_t *bgp_client_add (bgp_client_type_t type, u32 table_id, ip_address_t *addr, u16 port,
			      ip_address_t *local_addr, u32 retry);
void bgp_client_del (bgp_client_t *cl);
void bgp_client_conn_free (bgp_client_t *cl);
void bgp_client_drop (bgp_client_t *cl, char *reason);
void bgp_client_send (bgp_client_t *cl, u8 *data, u32 len);
void bgp_client_connected (bgp_conn_t *c);
void bgp_client_closed (bgp_conn_t *c, char *reason);
int bgp_client_input (bgp_conn_t *c);
f64 bgp_clients_run (f64 now);
void bgp_clients_del_all (void);

/* rpki.c */
extern const bgp_client_vft_t bgp_rpki_client_vft;
clib_error_t *bgp_rpki_cache_set (u32 table_id, ip_address_t *addr, u16 port,
				  ip_address_t *local_addr, u32 refresh, u32 retry, u32 expire);
clib_error_t *bgp_rpki_cache_del (u32 table_id, ip_address_t *addr, u16 port);
clib_error_t *bgp_rpki_roa_set (ip_prefix_t *pfx, u32 max_len, u32 asn, int is_add);
clib_error_t *bgp_rpki_reject_invalid_set (u8 reject_invalid);
bgp_rpki_state_t bgp_rpki_validate (ip46_address_t *addr, u8 is_ip6, u8 len, u32 asn);
bgp_rpki_state_t bgp_rpki_route_state (bgp_prefix_t *pfx, bgp_attr_t *a);
void bgp_rpki_del_all (void);
format_function_t format_bgp_rpki_state __clib_va_args ("int");

/* bmp.c */
extern const bgp_client_vft_t bgp_bmp_client_vft;
clib_error_t *bgp_bmp_station_set (u32 table_id, ip_address_t *addr, u16 port,
				   ip_address_t *local_addr, u32 retry);
clib_error_t *bgp_bmp_station_del (u32 table_id, ip_address_t *addr, u16 port);
void bgp_bmp_peer_up (bgp_conn_t *c);
void bgp_bmp_peer_down (bgp_conn_t *c);
void bgp_bmp_update (bgp_conn_t *c, u8 *msg, u32 len);

/* stats.c */
f64 bgp_stats_run (f64 now);
void bgp_stats_peer_del (bgp_peer_t *p);
void bgp_stats_disable (void);

/* api.c */
void bgp_api_neighbor_event (bgp_conn_t *c, int is_up);
void bgp_api_route_refused_event (bgp_peer_t *p, bgp_prefix_t *pfx, char *reason);

/* running.c */
u8 **bgp_config_commands (void);

/* damp.c */
clib_error_t *bgp_damp_set (bgp_damp_config_t *cfg);
void bgp_damp_clear (void);
int bgp_damp_applies (bgp_prefix_t *pfx, u32 peer_index);
int bgp_damp_is_suppressed (bgp_prefix_t *pfx, u32 peer_index, u32 path_id);
void bgp_damp_withdrawn (bgp_prefix_t *pfx, u32 peer_index, u32 path_id);
int bgp_damp_changed (bgp_prefix_t *pfx, u32 peer_index, u32 path_id);
f64 bgp_damp_penalty (bgp_damp_t *r, f64 now);
void bgp_damp_peer_del (u32 peer_index);
f64 bgp_damp_run (f64 now);

/* redist.c */
clib_error_t *bgp_redistribute_set (u32 table_id, bgp_af_t af, bgp_redistribute_t source,
				    int is_add, u8 has_med, u32 med);
void bgp_redist_schedule (void);
f64 bgp_redist_run (f64 now);
void bgp_redist_disable (void);
void bgp_redist_prefixes (u32 table_id, bgp_af_t af, bgp_redistribute_t source,
			  bgp_prefix_t **prefixes);
void bgp_network_add (u32 table_id, ip_prefix_t *pfx);
clib_error_t *bgp_network_del (u32 table_id, ip_prefix_t *pfx);

/* fib.c */
u32 bgp_nh_lock (u32 table_id, ip46_address_t *addr, u8 is_ip4, u32 dest_index);
void bgp_nh_unlock (u32 nh_index, u32 dest_index);
void bgp_nh_run (void);
void bgp_fib_update (bgp_dest_t *d);
void bgp_fib_disable (void);
void bgp_fib_init (void);

static_always_inline int
bgp_nh_is_reachable (u32 nh_index)
{
  return nh_index == ~0 || pool_elt_at_index (bgp_main.nhs, nh_index)->reachable;
}

/* evpn.c */
struct bgp_evpn_vni_config_t_;
clib_error_t *bgp_evpn_vni_set (struct bgp_evpn_vni_config_t_ *cfg);
clib_error_t *bgp_evpn_vni_del (u32 table_id, u32 vni);
void bgp_evpn_restart (void);
void bgp_evpn_disable (void);
f64 bgp_evpn_run (f64 now);
void bgp_evpn_dest_update (bgp_dest_t *d);
u32 bgp_evpn_route_vni (bgp_prefix_t *pfx, bgp_attr_t *a);
u32 bgp_evpn_mac_mobility (bgp_attr_t *a, u8 *is_static);
int bgp_evpn_nlri_parse (u8 *p, u32 len, u32 table_id, int add_path, bgp_prefix_t **prefixes,
			 u32 **path_ids, bgp_evpn_attr_t **attrs);
u32 bgp_evpn_nlri_len (bgp_prefix_t *pfx, bgp_attr_t *a);
void bgp_evpn_nlri_put (bgp_prefix_t *pfx, bgp_attr_t *a, u8 *p);
format_function_t format_bgp_evpn_rd __clib_va_args ("u8 *");
format_function_t format_bgp_evpn_prefix __clib_va_args ("bgp_prefix_t *");

/* limits.c */
u64 bgp_limits_default_min_free (void);
int bgp_limits_admit (bgp_prefix_t *pfx, u32 peer_index, bgp_attr_t *a);
void bgp_limits_count (bgp_prefix_t *pfx, bgp_attr_t *a, int n);
int bgp_limits_tunnel_admit (u32 n_tunnels, char **reason);
f64 bgp_limits_run (f64 now);
clib_error_t *bgp_limits_set (bgp_limits_t *cfg);
void bgp_limits_enable (void);
void bgp_limits_disable (void);

/* policy.c */
void bgp_policy_term_free (bgp_policy_term_t *t);
clib_error_t *bgp_policy_term_set (u8 *name, bgp_policy_term_t *t);
clib_error_t *bgp_policy_del (u8 *name, u32 seq);
void bgp_policies_del_all (void);
bgp_policy_term_t *bgp_policy_eval (u8 *name, bgp_prefix_t *pfx, bgp_attr_t *a);
int bgp_policy_term_modifies (bgp_policy_term_t *t);
clib_error_t *bgp_policy_next_hop_parse (u8 *s, bgp_policy_term_t *t);
void bgp_policy_term_apply (bgp_policy_term_t *t, bgp_attr_t *a, u32 local_as, u8 confed);

/* update.c */
void bgp_update_input (bgp_conn_t *c, u8 *msg, u32 len);
void bgp_route_refresh_input (bgp_conn_t *c, u8 *msg, u32 len);
void bgp_route_refresh_send (bgp_conn_t *c, bgp_af_t af, u8 subtype);
int bgp_update_fits (bgp_group_t *g, bgp_prefix_t *pfx, bgp_attr_t *a);
void bgp_update_send (bgp_group_t *g, u32 *conns, bgp_af_t af, u32 attr_index, u64 *keys);
void bgp_withdraw_send (bgp_group_t *g, u32 *conns, bgp_af_t af, u64 *keys);
void bgp_eor_send (bgp_conn_t *c, bgp_af_t af);

/* format.c */
format_function_t format_bgp_state __clib_va_args ("int");
format_function_t format_bgp_afs __clib_va_args ("int");
format_function_t format_bgp_error __clib_va_args ("int");
format_function_t format_bgp_peer __clib_va_args ("bgp_peer_t *");
