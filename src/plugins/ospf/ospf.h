/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/adj/adj.h>
#include <vnet/fib/fib_source.h>
#include <vppinfra/mhash.h>
#include <vppinfra/styled_text.h>
#include <vppinfra/crypto/sha2.h>
#include <vppinfra/tw_timer_1t_3w_1024sl_ov.h>
#include <ospf/protocol.h>

#define OSPF_TIMER_TICK		    0.01
#define OSPF_DEFAULT_HELLO_INTERVAL 10
#define OSPF_DEFAULT_DEAD_INTERVAL  40
#define OSPF_DEFAULT_RXMT_INTERVAL  5
#define OSPF_DEFAULT_TRANSMIT_DELAY 1
#define OSPF_DEFAULT_PRIORITY	    1
#define OSPF_DEFAULT_COST	    10
#define OSPF_DEFAULT_STUB_COST	    1
#define OSPF_DEFAULT_POLL_INTERVAL  120

/* delay of the acknowledgements which are sent to all routers */
#define OSPF_DELAYED_ACK_INTERVAL 1

/* delay of the SPF calculation after a change, changes which come together
 * are calculated once */
#define OSPF_SPF_DELAY 0.1

/* the FIB is walked this often while a source is redistributed */
#define OSPF_EXTERNAL_INTERVAL 5

/* metric and type of the networks outside of OSPF if not configured */
#define OSPF_DEFAULT_EXTERNAL_METRIC 20

/* TTL of the packets of virtual links, they cross the transit area */
#define OSPF_VLINK_TTL 64

/* LSAs of the AS scope have this bit set in the scope of their key, the
 * ones of the link scope the other one */
#define OSPF_SCOPE_AS	(1U << 31)
#define OSPF_SCOPE_LINK (1U << 30)

/* TranslatorStabilityInterval of RFC 3101 section 3.1 */
#define OSPF_NSSA_TRANSLATOR_STABILITY 40

/* routes from the static configuration, the API and the CLI, win */
#define OSPF_FIB_SOURCE_PRIORITY 0x8a

#define foreach_ospf_if_type                                                                       \
  _ (BROADCAST, "broadcast")                                                                       \
  _ (P2P, "point-to-point")                                                                        \
  _ (NBMA, "non-broadcast")                                                                        \
  _ (P2MP, "point-to-multipoint")                                                                  \
  _ (VIRTUAL, "virtual")

typedef enum
{
#define _(f, s) OSPF_IF_TYPE_##f,
  foreach_ospf_if_type
#undef _
    OSPF_IF_N_TYPES,
} ospf_if_type_t;

#define foreach_ospf_ism_state                                                                     \
  _ (DOWN, "down")                                                                                 \
  _ (LOOPBACK, "loopback")                                                                         \
  _ (WAITING, "waiting")                                                                           \
  _ (P2P, "point-to-point")                                                                        \
  _ (DROTHER, "dr-other")                                                                          \
  _ (BACKUP, "backup")                                                                             \
  _ (DR, "dr")

typedef enum
{
#define _(f, s) OSPF_ISM_##f,
  foreach_ospf_ism_state
#undef _
    OSPF_ISM_N_STATES,
} ospf_ism_state_t;

#define foreach_ospf_ism_event                                                                     \
  _ (INTERFACE_UP, "interface-up")                                                                 \
  _ (WAIT_TIMER, "wait-timer")                                                                     \
  _ (BACKUP_SEEN, "backup-seen")                                                                   \
  _ (NEIGHBOR_CHANGE, "neighbor-change")                                                           \
  _ (INTERFACE_DOWN, "interface-down")

typedef enum
{
#define _(f, s) OSPF_ISM_EV_##f,
  foreach_ospf_ism_event
#undef _
    OSPF_ISM_N_EVENTS,
} ospf_ism_event_t;

#define foreach_ospf_nsm_state                                                                     \
  _ (DOWN, "down")                                                                                 \
  _ (ATTEMPT, "attempt")                                                                           \
  _ (INIT, "init")                                                                                 \
  _ (TWO_WAY, "2-way")                                                                             \
  _ (EXSTART, "exstart")                                                                           \
  _ (EXCHANGE, "exchange")                                                                         \
  _ (LOADING, "loading")                                                                           \
  _ (FULL, "full")

typedef enum
{
#define _(f, s) OSPF_NSM_##f,
  foreach_ospf_nsm_state
#undef _
    OSPF_NSM_N_STATES,
} ospf_nsm_state_t;

#define foreach_ospf_nsm_event                                                                     \
  _ (HELLO_RECEIVED, "hello-received")                                                             \
  _ (TWO_WAY_RECEIVED, "2-way-received")                                                           \
  _ (ONE_WAY, "1-way")                                                                             \
  _ (ADJ_OK, "adj-ok")                                                                             \
  _ (KILL_NBR, "kill-nbr")                                                                         \
  _ (NEGOTIATION_DONE, "negotiation-done")                                                         \
  _ (EXCHANGE_DONE, "exchange-done")                                                               \
  _ (BAD_LS_REQ, "bad-ls-req")                                                                     \
  _ (LOADING_DONE, "loading-done")                                                                 \
  _ (START, "start")                                                                               \
  _ (SEQ_NUMBER_MISMATCH, "seq-number-mismatch")                                                   \
  _ (INACTIVITY_TIMER, "inactivity-timer")                                                         \
  _ (LL_DOWN, "ll-down")

typedef enum
{
#define _(f, s) OSPF_NSM_EV_##f,
  foreach_ospf_nsm_event
#undef _
    OSPF_NSM_N_EVENTS,
} ospf_nsm_event_t;

/* Timers are kept in one wheel, the user handle of a timer is its kind in
 * the upper bits and the index of the object in the lower ones. */
#define OSPF_TIMER_INDEX_BITS 24

/* handle of a timer which expired and did not run yet */
#define OSPF_TIMER_EXPIRED (~0U - 1)

typedef enum
{
  OSPF_TIMER_IF_HELLO,
  OSPF_TIMER_IF_WAIT,
  OSPF_TIMER_IF_ACK,
  OSPF_TIMER_IF_NETWORK_LSA,
  OSPF_TIMER_NBR_INACTIVITY,
  OSPF_TIMER_NBR_RXMT,
  OSPF_TIMER_NBR_GRACE,
  OSPF_TIMER_AREA_ROUTER_LSA,
  OSPF_TIMER_AGER,
  OSPF_TIMER_INSTANCE_SPF,
  OSPF_TIMER_INSTANCE_EXTERNAL,
  OSPF_TIMER_N_KINDS,
} ospf_timer_kind_t;

typedef enum
{
  OSPF_IF_TIMER_HELLO,
  OSPF_IF_TIMER_WAIT,
  OSPF_IF_TIMER_ACK,
  OSPF_IF_TIMER_NETWORK_LSA,
  OSPF_IF_N_TIMERS,
} ospf_if_timer_t;

typedef enum
{
  OSPF_NBR_TIMER_INACTIVITY,
  OSPF_NBR_TIMER_RXMT,
  OSPF_NBR_TIMER_GRACE,
  OSPF_NBR_N_TIMERS,
} ospf_nbr_timer_t;

/* the address is 0 on a network the router is attached to */
typedef struct
{
  ip4_address_t addr;
  u32 sw_if_index;
} ospf_nexthop_t;

/* in the order of preference, section 11 */
#define foreach_ospf_path_type                                                                     \
  _ (INTRA_AREA, "intra-area")                                                                     \
  _ (INTER_AREA, "inter-area")                                                                     \
  _ (EXTERNAL_1, "external-1")                                                                     \
  _ (EXTERNAL_2, "external-2")

typedef enum
{
#define _(f, s) OSPF_PATH_##f,
  foreach_ospf_path_type
#undef _
} ospf_path_type_t;

typedef struct
{
  ip4_address_t prefix;
  u8 plen;
  /* ospf_path_type_t */
  u8 path_type;
  /* a network of the router itself, not installed in the FIB */
  u8 connected;
  u32 cost;
  /* of type 2 external routes, the cost to the AS boundary router */
  u32 asbr_cost;
  /* of external routes, RFC 3101 section 2.5 step 6e, the lower wins */
  u8 external_pref;
  u32 area_id;
  /* of external routes, the LSA the route comes from */
  u32 lsa_index;
  ospf_nexthop_t *nexthops;
} ospf_route_t;

/* the path to an AS boundary router, section 16.4 */
typedef struct
{
  ip4_address_t router_id;
  u8 path_type;
  u32 cost;
  u32 area_id;
  ospf_nexthop_t *nexthops;
} ospf_asbr_route_t;

#define foreach_ospf_redistribute                                                                  \
  _ (CONNECTED, "connected")                                                                       \
  _ (STATIC, "static")

typedef enum
{
#define _(f, s) OSPF_REDISTRIBUTE_##f,
  foreach_ospf_redistribute
#undef _
    OSPF_N_REDISTRIBUTE,
} ospf_redistribute_t;

/* how a network outside of OSPF is described in its AS-external-LSA */
typedef struct
{
  ip4_address_t prefix;
  u8 plen;
  u8 type2;
  u32 metric;
  u32 tag;
  /* of the NSSA-LSAs which are translated, RFC 3101 section 3.2 */
  ip4_address_t forwarding_address;
} ospf_external_t;

/* the routes of a source taken from the FIB */
typedef struct
{
  u8 enabled;
  u8 type2;
  u32 metric;
  u32 tag;
} ospf_redistribute_config_t;

/* helper of restarting neighbors, RFC 3623 section 3 */
typedef struct
{
  u8 disabled;
  /* the help ends with a change of the topology, section 3.2 */
  u8 no_strict_lsa_checking;
  /* only planned restarts, the reason is not unknown */
  u8 planned_only;
} ospf_gr_helper_config_t;

/* a configured neighbor of an NBMA network, the interface is the one on
 * the network of the address */
typedef struct
{
  ip4_address_t addr;
  u8 priority;
} ospf_nbma_nbr_config_t;

typedef struct
{
  u32 table_id;
  u32 fib_index;
  ip4_address_t router_id;
  u32 *area_indices;
  /* LSAs of the AS scope */
  u32 *lsa_indices;
  u32 spf_timer;
  /* attached to more than one area */
  u8 is_abr;
  ospf_route_t *routes;
  uword *route_by_prefix;
  ospf_asbr_route_t *asbrs;

  /* AS boundary router, the configured networks and the sources taken
   * from the FIB */
  u8 is_asbr;
  ospf_external_t *externals;
  ospf_redistribute_config_t redistribute[OSPF_N_REDISTRIBUTE];
  u32 external_timer;

  /* neighbors on NBMA networks, section C.6 */
  ospf_nbma_nbr_config_t *nbma_nbrs;

  /* the NSSA-LSAs this router translates into AS-external-LSAs, from the
   * last routing table calculation */
  ospf_external_t *nssa_translated;

  ospf_gr_helper_config_t gr_helper;
} ospf_instance_t;

/* address range of an area, section 3.5 */
typedef struct
{
  ip4_address_t prefix;
  u8 plen;
  u8 not_advertise;
  /* 0 is the largest cost of the networks in the range */
  u32 cost;

  /* from the last routing table calculation */
  u8 active;
  u32 max_cost;
} ospf_area_range_t;

typedef struct
{
  u32 area_id;
  u32 instance_index;
  u32 *if_indices;
  u32 *lsa_indices;
  u32 router_lsa_timer;
  f64 router_lsa_time;

  /* configuration */
  u8 stub;
  u8 nssa;
  u8 no_summary;
  u32 default_cost;
  ospf_area_range_t *ranges;

  /* NSSA, RFC 3101, the NSSA border router originates a default route
   * into it, ospf_nssa_translate_t */
  u8 nssa_default_originate;
  u8 nssa_translate;

  /* the router translates the NSSA-LSAs of the area, since the election
   * was lost it does it TranslatorStabilityInterval longer */
  u8 nssa_translating;
  f64 nssa_translator_lost_time;
} ospf_area_t;

#define foreach_ospf_nssa_translate                                                                \
  _ (CANDIDATE, "candidate")                                                                       \
  _ (ALWAYS, "always")                                                                             \
  _ (NEVER, "never")

typedef enum
{
#define _(f, s) OSPF_NSSA_TRANSLATE_##f,
  foreach_ospf_nssa_translate
#undef _
    OSPF_NSSA_N_TRANSLATE,
} ospf_nssa_translate_t;

typedef struct
{
  u32 scope;
  u8 type;
  u8 pad[3];
  u32 ls_id;
  u32 adv_router;
} ospf_lsa_key_t;

STATIC_ASSERT_SIZEOF (ospf_lsa_key_t, 16);

typedef struct
{
  /* the LSA as it is sent, its age is the one at install_time */
  u8 *data;
  f64 install_time;
  /* when the LSA was received by flooding, when it was last sent back to a
   * neighbor which had an older one, see MinLSArrival */
  f64 rx_time;
  f64 tx_back_time;
  u32 instance_index;
  u32 area_index;
  /* the interface of an LSA of the link scope */
  u32 if_index;
  u32 scope_pos;
  /* number of retransmission lists the LSA is on */
  u32 n_rxmt;
  u8 is_self;
  u8 maxage_flooded;
  /* the content differs from the one of the instance it replaced, not a
   * refresh, RFC 3623 section 3.2 */
  u8 changed;
} ospf_lsa_t;

#define foreach_ospf_auth_alg                                                                      \
  _ (SHA256, "hmac-sha-256", CLIB_SHA2_256)                                                        \
  _ (SHA384, "hmac-sha-384", CLIB_SHA2_384)                                                        \
  _ (SHA512, "hmac-sha-512", CLIB_SHA2_512)

typedef enum
{
#define _(f, s, t) OSPF_AUTH_ALG_##f,
  foreach_ospf_auth_alg
#undef _
    OSPF_AUTH_N_ALGS,
} ospf_auth_alg_t;

/* a key of cryptographic authentication, RFC 5709 */
typedef struct
{
  u8 id;
  ospf_auth_alg_t alg;
  clib_sha2_hmac_key_data_t key_data;
} ospf_auth_key_t;

/* appendix D, the newest key signs the packets, all are accepted */
typedef struct
{
  u8 type;
  u8 password[OSPF_AUTH_DATA_LEN];
  ospf_auth_key_t *keys;
  u32 seq;
} ospf_auth_t;

typedef struct
{
  u64 rx[OSPF_N_PACKET_TYPES];
  u64 tx[OSPF_N_PACKET_TYPES];
  u64 rx_errors;
} ospf_if_counters_t;

typedef struct
{
  u32 instance_index;
  u32 area_index;
  u32 sw_if_index;
  ospf_if_type_t type;
  ospf_ism_state_t state;
  u8 passive;

  /* configuration */
  u16 cost;
  u8 priority;
  u16 hello_interval;
  u32 dead_interval;
  u16 rxmt_interval;
  u16 transmit_delay;
  u16 poll_interval;

  /* primary address of the interface while it is up */
  ip4_address_t addr;
  u8 plen;

  /* interface addresses of the DR and the BDR */
  ip4_address_t dr, bdr;

  u32 *nbr_indices;
  u32 timers[OSPF_IF_N_TIMERS];
  u32 mfib_index;
  u8 joined_all_spf, joined_all_dr;
  u32 mtu;
  ospf_lsa_header_t *delayed_acks;

  /* virtual link, section 15, the router at the other end and the area
   * the link goes through */
  ip4_address_t vlink_peer;
  u32 transit_area_id;
  /* while it is up, from the routing table calculation of the transit
   * area, the cost is in cost */
  ip4_address_t vlink_peer_addr;
  ospf_nexthop_t *vlink_nexthops;
  f64 network_lsa_time;
  /* LSAs of the link scope */
  u32 *lsa_indices;
  ospf_auth_t auth;
  ospf_if_counters_t counters;
} ospf_if_t;

typedef struct
{
  u32 if_index;
  ospf_nsm_state_t state;
  ip4_address_t router_id;
  ip4_address_t addr;
  u8 priority;
  ospf_options_t options;
  /* DR and BDR as the neighbor declares them in its hellos */
  ip4_address_t dr, bdr;
  u32 timers[OSPF_NBR_N_TIMERS];
  f64 state_change_time;
  f64 last_hello_time;

  /* a neighbor of an NBMA network from the configuration, it stays in the
   * state down when it goes away, and is polled then */
  u8 configured;
  f64 last_poll_time;

  /* the neighbor restarts, RFC 3623, it stays fully adjacent until it is
   * back, the grace period ends or the topology changes */
  u8 gr_helper;
  ospf_grace_reason_t gr_reason;

  /* the cryptographic sequence number of its last packet, appendix D.3 */
  u8 have_crypto_seq;
  u32 crypto_seq;

  /* database exchange, section 10.8 */
  u8 is_master;
  u32 dd_seq;
  u8 have_rx_dd;
  ospf_dd_flags_t last_rx_dd_flags;
  ospf_options_t last_rx_dd_options;
  u32 last_rx_dd_seq;
  u8 *last_tx_dd;
  u8 last_tx_dd_more;
  f64 last_tx_dd_time;

  ospf_lsa_header_t *summary;
  ospf_lsa_header_t *requests;
  u32 *rxmt;
} ospf_nbr_t;

/* packet received by ospf4-input, queued for the main thread */
typedef struct
{
  u32 sw_if_index;
  ip4_address_t src, dst;
  u8 ttl;
  u16 len;
  u8 data[];
} ospf_rx_packet_t;

typedef enum
{
  OSPF_EVENT_KICK = 1,
  OSPF_EVENT_RX,
  OSPF_EVENT_IF_CHANGE,
} ospf_event_t;

typedef struct
{
  ospf_instance_t *instances;
  u32 *instance_by_fib_index;
  ospf_area_t *areas;
  ospf_if_t *interfaces;
  u32 *if_by_sw_if_index;
  ospf_nbr_t *neighbors;
  ospf_lsa_t *lsas;
  mhash_t lsa_by_key;
  u32 ager_timer;

  TWT (tw_timer_wheel) timer_wheel;
  u32 process_node_index;

  u32 handoff_queue_index;
  ospf_rx_packet_t **rx_queue;

  /* multicast adjacency per sw_if_index, kept until the interface is
   * deleted, packets waiting in a frame refer to it */
  adj_index_t *mcast_adj_by_sw_if_index;

  /* number of interfaces joined to the groups, per mfib index */
  u32 *n_joined[2];

  fib_source_t fib_source;
} ospf_main_t;

extern ospf_main_t ospf_main;
extern vlib_node_registration_t ospf4_input_node;
extern vlib_node_registration_t ospf_process_node;

/* each file registers its subclass of the ospf log class as ospf_log */
#define log_debug(f, ...)  vlib_log_debug (ospf_log.class, f, ##__VA_ARGS__)
#define log_info(f, ...)   vlib_log_info (ospf_log.class, f, ##__VA_ARGS__)
#define log_notice(f, ...) vlib_log_notice (ospf_log.class, f, ##__VA_ARGS__)
#define log_warn(f, ...)   vlib_log_warn (ospf_log.class, f, ##__VA_ARGS__)
#define log_err(f, ...)	   vlib_log_err (ospf_log.class, f, ##__VA_ARGS__)

static_always_inline ospf_instance_t *
ospf_instance_get (u32 index)
{
  return pool_elt_at_index (ospf_main.instances, index);
}

static_always_inline ospf_area_t *
ospf_area_get (u32 index)
{
  return pool_elt_at_index (ospf_main.areas, index);
}

static_always_inline ospf_if_t *
ospf_if_get (u32 index)
{
  return pool_elt_at_index (ospf_main.interfaces, index);
}

static_always_inline ospf_nbr_t *
ospf_nbr_get (u32 index)
{
  return pool_elt_at_index (ospf_main.neighbors, index);
}

static_always_inline u32
ospf_if_index (ospf_if_t *oif)
{
  return oif - ospf_main.interfaces;
}

static_always_inline u32
ospf_nbr_index (ospf_nbr_t *nbr)
{
  return nbr - ospf_main.neighbors;
}

static_always_inline ospf_if_t *
ospf_if_get_by_sw_if_index (u32 sw_if_index)
{
  ospf_main_t *om = &ospf_main;

  if (sw_if_index >= vec_len (om->if_by_sw_if_index) || om->if_by_sw_if_index[sw_if_index] == ~0)
    return 0;
  return ospf_if_get (om->if_by_sw_if_index[sw_if_index]);
}

static_always_inline ospf_instance_t *
ospf_if_instance (ospf_if_t *oif)
{
  return ospf_instance_get (oif->instance_index);
}

static_always_inline ospf_area_t *
ospf_if_area (ospf_if_t *oif)
{
  return ospf_area_get (oif->area_index);
}

/* the neighbor is known by its router id, section 8.2 */
static_always_inline int
ospf_if_is_p2p (ospf_if_t *oif)
{
  return oif->type == OSPF_IF_TYPE_P2P || oif->type == OSPF_IF_TYPE_VIRTUAL;
}

/* a network with a DR, section 9.4 */
static_always_inline int
ospf_if_elects_dr (ospf_if_t *oif)
{
  return oif->type == OSPF_IF_TYPE_BROADCAST || oif->type == OSPF_IF_TYPE_NBMA;
}

/* the packets to all routers of the network go to a multicast group */
static_always_inline int
ospf_if_is_multicast (ospf_if_t *oif)
{
  return oif->type != OSPF_IF_TYPE_NBMA && oif->type != OSPF_IF_TYPE_VIRTUAL;
}

/* the E option, AS-external-LSAs are flooded into the area */
static_always_inline int
ospf_area_is_external (ospf_area_t *area)
{
  return area->stub == 0 && area->nssa == 0;
}

/* section 13.3, AS-external-LSAs are not flooded into stub areas nor over
 * virtual links */
static_always_inline int
ospf_if_floods_as_scope (ospf_if_t *oif)
{
  return oif->type != OSPF_IF_TYPE_VIRTUAL && ospf_area_is_external (ospf_if_area (oif));
}

static_always_inline ospf_if_t *
ospf_nbr_if (ospf_nbr_t *nbr)
{
  return ospf_if_get (nbr->if_index);
}

static_always_inline ospf_lsa_t *
ospf_lsa_get (u32 index)
{
  return pool_elt_at_index (ospf_main.lsas, index);
}

static_always_inline u32
ospf_lsa_index (ospf_lsa_t *lsa)
{
  return lsa - ospf_main.lsas;
}

static_always_inline ospf_lsa_header_t *
ospf_lsa_hdr (ospf_lsa_t *lsa)
{
  return (ospf_lsa_header_t *) lsa->data;
}

typedef enum
{
  OSPF_LSA_SCOPE_LINK,
  OSPF_LSA_SCOPE_AREA,
  OSPF_LSA_SCOPE_AS,
} ospf_lsa_scope_t;

/* RFC 5250 section 3 */
static_always_inline ospf_lsa_scope_t
ospf_lsa_type_scope (u8 type)
{
  if (type == OSPF_LSA_EXTERNAL || type == OSPF_LSA_OPAQUE_AS)
    return OSPF_LSA_SCOPE_AS;
  if (type == OSPF_LSA_OPAQUE_LINK)
    return OSPF_LSA_SCOPE_LINK;
  return OSPF_LSA_SCOPE_AREA;
}

static_always_inline int
ospf_lsa_type_is_opaque (u8 type)
{
  return type == OSPF_LSA_OPAQUE_LINK || type == OSPF_LSA_OPAQUE_AREA || type == OSPF_LSA_OPAQUE_AS;
}

static_always_inline int
ospf_lsa_is_grace (ospf_lsa_header_t *h)
{
  return h->type == OSPF_LSA_OPAQUE_LINK &&
	 clib_net_to_host_u32 (h->ls_id.as_u32) >> OSPF_OPAQUE_TYPE_SHIFT == OSPF_OPAQUE_TYPE_GRACE;
}

/* listed in the router-LSA and the network-LSA, a restarting neighbor is
 * while it is helped, RFC 3623 section 3.1 */
static_always_inline int
ospf_nbr_is_full (ospf_nbr_t *nbr)
{
  return nbr->state == OSPF_NSM_FULL || nbr->gr_helper;
}

static_always_inline u32
ospf_plen_to_mask (u8 plen)
{
  return plen ? clib_host_to_net_u32 (~0U << (32 - plen)) : 0;
}

/* appends n zeroed bytes to a packet which is being built */
static_always_inline void *
ospf_pkt_add (u8 **pkt, u32 n)
{
  u8 *p;

  vec_add2 (*pkt, p, n);
  clib_memset (p, 0, n);
  return p;
}

/* ospf.c */
void ospf_timer_start (u32 *handle, ospf_timer_kind_t kind, u32 index, f64 interval);
void ospf_timer_stop (u32 *handle);
void ospf_signal (ospf_event_t event, uword data);
clib_error_t *ospf_instance_add (u32 table_id, ip4_address_t router_id);
clib_error_t *ospf_instance_del (u32 table_id);
ospf_instance_t *ospf_instance_get_by_table_id (u32 table_id);

typedef struct
{
  u32 area_id;
  ospf_if_type_t type;
  u8 type_set;
  u8 passive;
  u16 cost;
  u8 priority;
  u16 hello_interval;
  u32 dead_interval;
  u16 rxmt_interval;
  u16 transmit_delay;
  u16 poll_interval;
} ospf_if_config_t;

clib_error_t *ospf_if_enable (u32 sw_if_index, ospf_if_config_t *cfg);
clib_error_t *ospf_if_disable (u32 sw_if_index);
ospf_area_t *ospf_area_find (ospf_instance_t *inst, u32 area_id);
ospf_if_t *ospf_vlink_find (u32 instance_index, u32 transit_area_id, ip4_address_t peer);
clib_error_t *ospf_vlink_add_del (u32 table_id, u32 transit_area_id, ip4_address_t peer, int is_add,
				  ospf_if_config_t *cfg);
clib_error_t *ospf_area_stub_set (u32 table_id, u32 area_id, int is_add, u8 no_summary,
				  u32 default_cost);
typedef struct
{
  u8 no_summary;
  u8 default_originate;
  ospf_nssa_translate_t translate;
  u32 default_cost;
} ospf_nssa_config_t;

clib_error_t *ospf_area_nssa_set (u32 table_id, u32 area_id, int is_add, ospf_nssa_config_t *cfg);
clib_error_t *ospf_area_range_add_del (u32 table_id, u32 area_id, ip4_address_t prefix, u8 plen,
				       int is_add, u8 not_advertise, u32 cost);
clib_error_t *ospf_nbma_nbr_add_del (u32 table_id, ip4_address_t addr, u8 priority, int is_add);

/* ism.c */
void ospf_ism_event (ospf_if_t *oif, ospf_ism_event_t event);
void ospf_if_update (ospf_if_t *oif);
int ospf_if_is_dr_or_bdr (ospf_if_t *oif);
int ospf_if_is_dr (ospf_if_t *oif);

/* nsm.c */
ospf_nbr_t *ospf_nbr_create (ospf_if_t *oif, ip4_address_t router_id, ip4_address_t addr);
void ospf_nbma_nbrs_create (ospf_if_t *oif);
void ospf_nbr_delete (ospf_nbr_t *nbr);
void ospf_nsm_event (ospf_nbr_t *nbr, ospf_nsm_event_t event);
void ospf_nbr_rxmt_timer (ospf_nbr_t *nbr);

/* hello.c */
void ospf_hello_send (ospf_if_t *oif);
void ospf_hello_send_to (ospf_if_t *oif, ip4_address_t dst);
void ospf_hello_input (ospf_if_t *oif, ospf_rx_packet_t *rp);

/* exchange.c */
void ospf_dd_start (ospf_nbr_t *nbr);
void ospf_dd_send (ospf_nbr_t *nbr);
void ospf_dd_input (ospf_nbr_t *nbr, ospf_rx_packet_t *rp);
void ospf_summary_build (ospf_nbr_t *nbr);
void ospf_lsr_send (ospf_nbr_t *nbr);
void ospf_lsr_input (ospf_nbr_t *nbr, ospf_rx_packet_t *rp);
int ospf_request_remove (ospf_nbr_t *nbr, ospf_lsa_header_t *h, int *cmp);

/* lsdb.c */
ospf_lsa_t *ospf_lsa_lookup (u32 instance_index, u32 area_index, u8 type, u32 ls_id,
			     u32 adv_router);
ospf_lsa_t *ospf_lsa_lookup_if (ospf_if_t *oif, u8 type, u32 ls_id, u32 adv_router);
ospf_lsa_t *ospf_lsa_lookup_hdr (ospf_if_t *oif, ospf_lsa_header_t *h);
int ospf_if_lsa_type_ok (ospf_if_t *oif, u8 type);
int ospf_nbr_lsa_type_ok (ospf_nbr_t *nbr, u8 type);
u16 ospf_lsa_age (ospf_lsa_t *lsa, f64 now);
int ospf_lsa_is_maxage (ospf_lsa_t *lsa);
int ospf_lsa_cmp_hdr (ospf_lsa_header_t *a, u16 age_a, ospf_lsa_header_t *b, u16 age_b);
int ospf_lsa_cmp (ospf_lsa_header_t *h, ospf_lsa_t *lsa);
u16 ospf_lsa_checksum (u8 *data, u32 len);
int ospf_lsa_checksum_ok (u8 *data, u32 len);
ospf_lsa_t *ospf_lsa_install (u32 instance_index, u32 area_index, u32 if_index, u8 *data);
void ospf_lsa_delete (ospf_lsa_t *lsa);
void ospf_lsa_header_copy (ospf_lsa_t *lsa, ospf_lsa_header_t *h, f64 now);
int ospf_lsa_is_self (u32 instance_index, ospf_lsa_header_t *h);
void ospf_ager (void);
void ospf_rxmt_add (ospf_nbr_t *nbr, ospf_lsa_t *lsa);
int ospf_rxmt_remove (ospf_nbr_t *nbr, ospf_lsa_t *lsa);
void ospf_rxmt_remove_all (ospf_lsa_t *lsa);
void ospf_rxmt_clear (ospf_nbr_t *nbr);
int ospf_any_nbr_exchanging (u32 instance_index, u32 area_index);

/* flood.c */
int ospf_flood (ospf_lsa_t *lsa, ospf_if_t *rx_oif, ospf_nbr_t *from);
void ospf_lsu_input (ospf_nbr_t *nbr, ospf_rx_packet_t *rp);
void ospf_lsack_input (ospf_nbr_t *nbr, ospf_rx_packet_t *rp);
void ospf_lsu_send_rxmt (ospf_nbr_t *nbr);
void ospf_delayed_ack_send (ospf_if_t *oif);
void ospf_lsa_flush (ospf_lsa_t *lsa);

/* originate.c */
void ospf_router_lsa_schedule (ospf_area_t *area);
void ospf_router_lsa_originate (ospf_area_t *area);
void ospf_network_lsa_schedule (ospf_if_t *oif);
void ospf_network_lsa_originate (ospf_if_t *oif);
void ospf_lsa_refresh (ospf_lsa_t *lsa);
void ospf_self_lsa_received (ospf_lsa_t *lsa);
f64 ospf_summary_lsa_originate (ospf_area_t *area, u8 type, ip4_address_t ls_id, u32 mask,
				u32 cost);
f64 ospf_external_lsa_originate (u32 instance_index, u32 area_index, ip4_address_t ls_id, u32 mask,
				 ospf_external_t *e);

/* abr.c */
int ospf_area_is_attached (ospf_area_t *area);
int ospf_area_is_transit (ospf_area_t *area);
void ospf_abr_update (ospf_instance_t *inst);
ospf_area_range_t *ospf_area_range_find (ospf_area_t *area, ip4_address_t prefix, u8 plen);
void ospf_area_ranges_update (ospf_instance_t *inst, ospf_route_t *routes);
f64 ospf_abr_originate (ospf_instance_t *inst);

/* spf.c */
void ospf_spf_run (u32 instance_index);
void ospf_spf_schedule (u32 instance_index);
void ospf_spf_instance_delete (ospf_instance_t *inst);

/* asbr.c */
void ospf_external_update (u32 instance_index);
void ospf_external_schedule (u32 instance_index);
void ospf_asbr_instance_delete (ospf_instance_t *inst);
clib_error_t *ospf_external_add_del (u32 table_id, ospf_external_t *e, int is_add);
clib_error_t *ospf_redistribute_set (u32 table_id, ospf_redistribute_t src,
				     ospf_redistribute_config_t *cfg);

/* gr.c */
void ospf_gr_helper_grace_lsa (ospf_if_t *oif, ospf_lsa_t *lsa);
void ospf_gr_helper_exit (ospf_nbr_t *nbr, char *reason);
void ospf_gr_helper_topology_change (ospf_nbr_t *nbr);
clib_error_t *ospf_gr_helper_set (u32 table_id, ospf_gr_helper_config_t *cfg);

/* auth.c */
u32 ospf_auth_trailer_len (ospf_if_t *oif);
u8 *ospf_auth_sign (ospf_if_t *oif, u8 *pkt);
char *ospf_auth_check (ospf_if_t *oif, ospf_rx_packet_t *rp, u32 len, u32 *seq);
void ospf_auth_free (ospf_auth_t *auth);
clib_error_t *ospf_auth_password_set (ospf_if_t *oif, u8 *password);
clib_error_t *ospf_auth_key_add (ospf_if_t *oif, u8 id, ospf_auth_alg_t alg, u8 *key);
clib_error_t *ospf_auth_key_del (ospf_if_t *oif, u8 id);
void ospf_auth_clear (ospf_if_t *oif);
format_function_t format_ospf_auth;

/* packet.c */
void ospf_packet_send (ospf_if_t *oif, ip4_address_t dst, u8 *pkt);
void ospf_packet_send_to_nbr (ospf_nbr_t *nbr, u8 *pkt);
void ospf_packet_send_to_all (ospf_if_t *oif, u8 *pkt);
u8 *ospf_packet_header (ospf_if_t *oif, ospf_packet_type_t type);
u32 ospf_packet_max_len (ospf_if_t *oif);
int ospf_packet_input (ospf_rx_packet_t *rp);

/* format.c */
format_function_t format_ospf_if_type;
format_function_t format_ospf_if_name;
format_function_t format_ospf_ism_state;
format_function_t format_ospf_ism_event;
format_function_t format_ospf_nsm_state;
format_function_t format_ospf_nsm_event;
format_function_t format_ospf_area_id;
format_function_t format_ospf_packet_type;
format_function_t format_ospf_options;
format_function_t format_ospf_header;
format_function_t format_ospf_lsa_type;
format_function_t format_ospf_lsa_header;
format_function_t format_ospf_lsa_body;
styled_format_fn_t format_styled_ospf_lsa;
format_function_t format_ospf_path_type;
format_function_t format_ospf_grace_reason;
format_function_t format_ospf_nssa_translate;
