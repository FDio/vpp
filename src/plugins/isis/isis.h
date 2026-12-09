/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/fib/fib_source.h>
#include <vppinfra/mhash.h>
#include <vppinfra/crypto/sha2.h>
#include <vppinfra/tw_timer_1t_3w_1024sl_ov.h>
#include <isis/protocol.h>

#define ISIS_TIMER_TICK		    0.01
#define ISIS_DEFAULT_HELLO_INTERVAL 10
#define ISIS_DEFAULT_HELLO_MULT	    3
#define ISIS_DEFAULT_CSNP_INTERVAL  10
#define ISIS_DEFAULT_PSNP_INTERVAL  2
#define ISIS_DEFAULT_RXMT_INTERVAL  5
#define ISIS_DEFAULT_PRIORITY	    64
#define ISIS_DEFAULT_METRIC	    10
#define ISIS_DEFAULT_LSP_REFRESH    900
#define ISIS_DEFAULT_REDIST_METRIC  0
#define ISIS_MAX_PRIORITY	    127

/* the DIS sends its hellos three times as often, section 8.4.1 */
#define ISIS_DIS_HELLO_DIVISOR 3

/* minimumLSPGenerationInterval, own LSPs which change come together */
#define ISIS_LSP_GEN_INTERVAL 1

/* minimumLSPTransmissionInterval, the LSPs flagged for a circuit go out
 * together */
#define ISIS_LSP_TX_INTERVAL 0.03

/* delay of the SPF calculation after a change */
#define ISIS_SPF_DELAY 0.1

/* the FIB is walked this often while a source is redistributed */
#define ISIS_REDIST_INTERVAL 5

/* routes from the static configuration, the API and the CLI, win */
#define ISIS_FIB_SOURCE_PRIORITY 0x8b

/* levels are indexed from 0, their bit in a mask of levels is 1 << index,
 * which is also the number of level 1 and the circuit type of level 2 */
#define ISIS_N_LEVELS	       2
#define foreach_isis_level(li) for (u32 li = 0; li < ISIS_N_LEVELS; li++)

#define foreach_isis_if_type                                                                       \
  _ (BROADCAST, "broadcast")                                                                       \
  _ (P2P, "point-to-point")

typedef enum
{
#define _(f, s) ISIS_IF_TYPE_##f,
  foreach_isis_if_type
#undef _
} isis_if_type_t;

#define foreach_isis_adj_state                                                                     \
  _ (DOWN, "down")                                                                                 \
  _ (INIT, "initializing")                                                                         \
  _ (UP, "up")

typedef enum
{
#define _(f, s) ISIS_ADJ_##f,
  foreach_isis_adj_state
#undef _
} isis_adj_state_t;

/* is-type of the router */
#define foreach_isis_is_type                                                                       \
  _ (ISIS_LEVEL_1, "level-1")                                                                      \
  _ (ISIS_LEVEL_1_2, "level-1-2")                                                                  \
  _ (ISIS_LEVEL_2, "level-2-only")

/* circuit type of an interface */
#define foreach_isis_circuit_type                                                                  \
  _ (ISIS_LEVEL_1, "level-1")                                                                      \
  _ (ISIS_LEVEL_1_2, "level-1-2")                                                                  \
  _ (ISIS_LEVEL_2, "level-2")

/* Timers are kept in one wheel, the user handle of a timer is its kind in
 * the upper bits and the index of the object in the lower ones. The timers
 * of an interface come first, their kind is their slot. */
#define ISIS_TIMER_INDEX_BITS 24

/* handle of a timer which expired and did not run yet */
#define ISIS_TIMER_EXPIRED (~0U - 1)

typedef enum
{
  ISIS_TIMER_IF_HELLO,
  ISIS_TIMER_IF_HELLO_L2,
  ISIS_TIMER_IF_CSNP,
  ISIS_TIMER_IF_CSNP_L2,
  ISIS_TIMER_IF_PSNP,
  ISIS_TIMER_IF_PSNP_L2,
  ISIS_TIMER_IF_FLOOD,
  ISIS_TIMER_IF_RXMT,
  ISIS_IF_N_TIMERS,
  ISIS_TIMER_ADJ_HOLD = ISIS_IF_N_TIMERS,
  ISIS_TIMER_INSTANCE_LSP,
  ISIS_TIMER_INSTANCE_LSP_L2,
  ISIS_TIMER_INSTANCE_SPF,
  ISIS_TIMER_INSTANCE_REDIST,
  ISIS_TIMER_AGER,
  ISIS_TIMER_N_KINDS,
} isis_timer_kind_t;

typedef struct
{
  u8 len;
  u8 addr[ISIS_AREA_ADDR_MAX_LEN];
} isis_area_addr_t;

/* the key of a route, the pad is zero */
typedef struct
{
  ip46_address_t addr;
  u8 plen;
  u8 is_ip6;
  u8 pad[2];
} isis_prefix_t;

STATIC_ASSERT_SIZEOF (isis_prefix_t, 20);

typedef struct
{
  ip46_address_t addr;
  u32 sw_if_index;
} isis_nexthop_t;

typedef struct
{
  isis_prefix_t prefix;
  /* level number of the route, a default route to the nearest attached
   * level 1-2 router is a level 1 route */
  u8 level;
  /* a network of the router itself, not installed in the FIB */
  u8 connected;
  /* it came down from level 2, RFC 5302, it is not advertised up again */
  u8 down;
  u32 metric;
  isis_nexthop_t *nexthops;
} isis_route_t;

#define foreach_isis_redistribute                                                                  \
  _ (CONNECTED, "connected")                                                                       \
  _ (STATIC, "static")

typedef enum
{
#define _(f, s) ISIS_REDISTRIBUTE_##f,
  foreach_isis_redistribute
#undef _
    ISIS_N_REDISTRIBUTE,
} isis_redistribute_t;

typedef struct
{
  u8 enabled;
  u8 levels;
  u32 metric;
} isis_redistribute_config_t;

/* a prefix of the router, of its interfaces or from the FIB, compared
 * with memcmp, the pad is zero */
typedef struct
{
  isis_prefix_t prefix;
  u32 metric;
  u8 levels;
  u8 pad[3];
} isis_external_t;

STATIC_ASSERT_SIZEOF (isis_external_t, 28);

/* helper of restarting neighbors, RFC 8706 */
typedef struct
{
  u8 disabled;
  /* only neighbors which announced a planned restart */
  u8 planned_only;
} isis_gr_helper_config_t;

#define foreach_isis_auth_alg                                                                      \
  _ (SHA256, "hmac-sha-256", CLIB_SHA2_256)                                                        \
  _ (SHA384, "hmac-sha-384", CLIB_SHA2_384)                                                        \
  _ (SHA512, "hmac-sha-512", CLIB_SHA2_512)

typedef enum
{
#define _(f, s, t) ISIS_AUTH_ALG_##f,
  foreach_isis_auth_alg
#undef _
    ISIS_AUTH_N_ALGS,
} isis_auth_alg_t;

/* a key of the generic cryptographic authentication of RFC 5310 */
typedef struct
{
  u16 id;
  isis_auth_alg_t alg;
  clib_sha2_hmac_key_data_t key_data;
} isis_auth_key_t;

/* the newest key signs the PDUs, all are accepted */
typedef struct
{
  u8 type;
  u8 *password;
  isis_auth_key_t *keys;
} isis_auth_t;

typedef struct
{
  u32 table_id;
  /* of the IPv4 and the IPv6 table, by fib_protocol_t */
  u32 fib_index[2];
  u8 system_id[ISIS_SYSTEM_ID_LEN];
  isis_area_addr_t *areas;
  /* is-type, the levels the router runs */
  u8 levels;
  u8 *hostname;
  u8 overload;
  /* IPv6 has its own topology, RFC 5120 */
  u8 multi_topology;
  u16 lsp_lifetime;
  u16 lsp_refresh;
  u16 lsp_mtu;
  isis_gr_helper_config_t gr_helper;
  /* of the LSPs and the SNPs of each level */
  isis_auth_t auth[ISIS_N_LEVELS];
  isis_redistribute_config_t redistribute[ISIS_N_REDISTRIBUTE];

  u32 *if_indices;
  u32 *lsp_indices[ISIS_N_LEVELS];
  u32 lsp_timer[ISIS_N_LEVELS];
  f64 lsp_gen_time[ISIS_N_LEVELS];
  u32 spf_timer;
  u32 redist_timer;
  /* local circuit ids of the LAN interfaces in use */
  uword *circuit_ids;

  /* from the FIB, the last walk */
  isis_external_t *redistributed;
  /* the routes of level 1 a level 1-2 router advertises in level 2 */
  isis_external_t *l1_leaks;
  /* a level 1-2 router which reaches other areas sets the attached bit,
   * per topology */
  u8 attached;
  u8 attached_mt;

  isis_route_t *routes;
  mhash_t route_by_prefix;
  u32 n_spf_runs;
} isis_instance_t;

#define foreach_isis_if_counter                                                                    \
  _ (rx_iih, "rx-hello")                                                                           \
  _ (tx_iih, "tx-hello")                                                                           \
  _ (rx_lsp, "rx-lsp")                                                                             \
  _ (tx_lsp, "tx-lsp")                                                                             \
  _ (rx_csnp, "rx-csnp")                                                                           \
  _ (tx_csnp, "tx-csnp")                                                                           \
  _ (rx_psnp, "rx-psnp")                                                                           \
  _ (tx_psnp, "tx-psnp")                                                                           \
  _ (rx_errors, "rx-errors")

typedef struct
{
#define _(f, s) u64 f;
  foreach_isis_if_counter
#undef _
} isis_if_counters_t;

typedef struct
{
  u32 instance_index;
  u32 sw_if_index;
  isis_if_type_t type;
  /* circuit type, the levels configured on the interface */
  u8 levels;
  u8 passive;

  /* configuration */
  u32 metric;
  u8 priority;
  u16 hello_interval;
  u8 hello_multiplier;
  u16 csnp_interval;
  u16 psnp_interval;
  u16 rxmt_interval;

  /* the interface is up and IS-IS runs on it */
  u8 up;
  u8 circuit_id;
  /* the largest PDU which fits in a frame */
  u32 mtu;
  u8 mac[6];
  /* the networks of the interface */
  isis_prefix_t *prefixes;
  ip4_address_t *ip4_addrs;
  /* the global ones */
  ip6_address_t *ip6_addrs;
  ip6_address_t ip6_ll;
  u8 has_ip6_ll;

  u32 *adj_indices;
  /* the designated IS of each level of a LAN, and the LAN id */
  u8 is_dis[ISIS_N_LEVELS];
  u8 lan_id[ISIS_N_LEVELS][ISIS_NODE_ID_LEN];
  /* the LSPs the next PSNP asks for, which the router does not have */
  isis_lsp_entry_t *requests[ISIS_N_LEVELS];

  u32 timers[ISIS_IF_N_TIMERS];
  /* of the hellos */
  isis_auth_t auth;
  isis_if_counters_t counters;
} isis_if_t;

typedef struct
{
  u32 if_index;
  /* one level on a LAN, the common ones on a point-to-point circuit */
  u8 levels;
  isis_adj_state_t state;
  u8 system_id[ISIS_SYSTEM_ID_LEN];
  u8 mac[6];
  u8 circuit_type;
  u8 priority;
  u8 lan_id[ISIS_NODE_ID_LEN];
  /* extended local circuit id of a point-to-point neighbor */
  u32 circuit_id;
  u16 holding_time;
  u32 hold_timer;
  f64 last_hello_time;
  f64 state_change_time;
  isis_area_addr_t *areas;
  ip4_address_t *ip4_addrs;
  ip6_address_t ip6_ll;
  u8 has_ip6_ll;
  /* the neighbor is in the IPv6 topology of RFC 5120 */
  u8 mt_ip6;

  /* RFC 8706, the neighbor restarts and is helped, announced a planned
   * restart, or asked not to be advertised yet */
  u8 gr_restarting;
  u8 gr_planned;
  u8 suppressed;
} isis_adj_t;

/* LSPs are kept in one pool, the key gives the instance and the level */
typedef struct
{
  u32 instance_index;
  u8 level;
  u8 pad[3];
  isis_lsp_id_t lsp_id;
} isis_lsp_key_t;

STATIC_ASSERT_SIZEOF (isis_lsp_key_t, 16);

typedef struct
{
  /* the PDU as it is sent, its lifetime is the one at install_time */
  u8 *data;
  /* of an own LSP, its content without the header and the authentication,
   * to see whether it changes */
  u8 *body;
  f64 install_time;
  u32 instance_index;
  /* level index */
  u8 level;
  u8 is_self;
  /* the lifetime ran out, it is deleted ZeroAgeLifetime later */
  u8 expired;
  f64 expire_time;
  /* flags per interface, section 7.3.15: send it, send it in a PSNP, it
   * was sent on a point-to-point circuit and is not acknowledged yet */
  uword *srm, *ssn, *rxmt;
} isis_lsp_t;

/* PDU received by isis-input, queued for the main thread */
typedef struct
{
  u32 sw_if_index;
  u8 src_mac[6];
  u8 dst_mac[6];
  u16 len;
  u8 data[];
} isis_rx_packet_t;

typedef enum
{
  ISIS_EVENT_KICK = 1,
  ISIS_EVENT_RX,
  ISIS_EVENT_IF_CHANGE,
} isis_event_t;

/* the multicast addresses an interface receives */
typedef enum
{
  ISIS_MAC_ALL_L1,
  ISIS_MAC_ALL_L2,
  ISIS_MAC_ALL,
  ISIS_N_MACS,
} isis_mac_t;

typedef struct
{
  isis_instance_t *instances;
  u32 *instance_by_fib_index;
  isis_if_t *interfaces;
  u32 *if_by_sw_if_index;
  isis_adj_t *adjs;
  isis_lsp_t *lsps;
  mhash_t lsp_by_key;
  u32 ager_timer;

  TWT (tw_timer_wheel) timer_wheel;
  u32 process_node_index;

  u32 handoff_queue_index;
  isis_rx_packet_t **rx_queue;

  /* number of interfaces which receive each multicast address, per
   * hw_if_index */
  u32 *n_mac_users[ISIS_N_MACS];

  fib_source_t fib_source;
} isis_main_t;

extern isis_main_t isis_main;
extern vlib_node_registration_t isis_input_node;
extern vlib_node_registration_t isis_process_node;
extern const u8 isis_macs[ISIS_N_MACS][6];

/* each file registers its subclass of the isis log class as isis_log */
#define log_debug(f, ...)  vlib_log_debug (isis_log.class, f, ##__VA_ARGS__)
#define log_info(f, ...)   vlib_log_info (isis_log.class, f, ##__VA_ARGS__)
#define log_notice(f, ...) vlib_log_notice (isis_log.class, f, ##__VA_ARGS__)
#define log_warn(f, ...)   vlib_log_warn (isis_log.class, f, ##__VA_ARGS__)
#define log_err(f, ...)	   vlib_log_err (isis_log.class, f, ##__VA_ARGS__)

static_always_inline isis_instance_t *
isis_instance_get (u32 index)
{
  return pool_elt_at_index (isis_main.instances, index);
}

static_always_inline isis_if_t *
isis_if_get (u32 index)
{
  return pool_elt_at_index (isis_main.interfaces, index);
}

static_always_inline isis_adj_t *
isis_adj_get (u32 index)
{
  return pool_elt_at_index (isis_main.adjs, index);
}

static_always_inline isis_lsp_t *
isis_lsp_get (u32 index)
{
  return pool_elt_at_index (isis_main.lsps, index);
}

static_always_inline u32
isis_if_index (isis_if_t *iif)
{
  return iif - isis_main.interfaces;
}

static_always_inline u32
isis_adj_index (isis_adj_t *adj)
{
  return adj - isis_main.adjs;
}

static_always_inline u32
isis_lsp_index (isis_lsp_t *lsp)
{
  return lsp - isis_main.lsps;
}

static_always_inline isis_if_t *
isis_if_get_by_sw_if_index (u32 sw_if_index)
{
  isis_main_t *im = &isis_main;

  if (sw_if_index >= vec_len (im->if_by_sw_if_index) || im->if_by_sw_if_index[sw_if_index] == ~0)
    return 0;
  return isis_if_get (im->if_by_sw_if_index[sw_if_index]);
}

static_always_inline isis_instance_t *
isis_if_instance (isis_if_t *iif)
{
  return isis_instance_get (iif->instance_index);
}

static_always_inline isis_if_t *
isis_adj_if (isis_adj_t *adj)
{
  return isis_if_get (adj->if_index);
}

/* the levels IS-IS runs on the interface */
static_always_inline u8
isis_if_levels (isis_if_t *iif)
{
  return iif->levels & isis_if_instance (iif)->levels;
}

static_always_inline int
isis_if_is_lan (isis_if_t *iif)
{
  return iif->type == ISIS_IF_TYPE_BROADCAST;
}

/* the interface sends and receives PDUs */
static_always_inline int
isis_if_is_active (isis_if_t *iif)
{
  return iif->up && iif->passive == 0;
}

static_always_inline isis_lsp_header_t *
isis_lsp_hdr (isis_lsp_t *lsp)
{
  return (isis_lsp_header_t *) lsp->data;
}

static_always_inline u32
isis_lsp_len (isis_lsp_t *lsp)
{
  return clib_net_to_host_u16 (isis_lsp_hdr (lsp)->pdu_len);
}

static_always_inline int
isis_node_id_is_zero (u8 *id)
{
  u8 zero[ISIS_NODE_ID_LEN] = {};

  return memcmp (id, zero, ISIS_NODE_ID_LEN) == 0;
}

static_always_inline u32
isis_get_metric24 (u8 *m)
{
  return m[0] << 16 | m[1] << 8 | m[2];
}

static_always_inline void
isis_put_metric24 (u8 *m, u32 v)
{
  m[0] = v >> 16;
  m[1] = v >> 8;
  m[2] = v;
}

/* appends n zeroed bytes to a PDU which is being built */
static_always_inline void *
isis_pdu_add (u8 **pdu, u32 n)
{
  u8 *p;

  vec_add2 (*pdu, p, n);
  clib_memset (p, 0, n);
  return p;
}

/* appends a TLV with room for len bytes of value */
static_always_inline u8 *
isis_tlv_add (u8 **pdu, u8 type, u32 len)
{
  isis_tlv_t *t = isis_pdu_add (pdu, sizeof (isis_tlv_t) + len);

  ASSERT (len <= ISIS_TLV_MAX_LEN);
  t->type = type;
  t->len = len;
  return t->value;
}

/* the TLVs of a PDU, from the first one after the header, the loop stops at
 * one which does not fit */
#define foreach_isis_tlv_in(t, start, end)                                                         \
  for (isis_tlv_t *t = (isis_tlv_t *) (start);                                                     \
       (u8 *) t + sizeof (isis_tlv_t) <= (end) && t->value + t->len <= (end);                      \
       t = (isis_tlv_t *) (t->value + t->len))

/* isis.c */
void isis_timer_start (u32 *handle, isis_timer_kind_t kind, u32 index, f64 interval);
void isis_timer_stop (u32 *handle);
void isis_signal (isis_event_t event, uword data);
isis_instance_t *isis_instance_get_by_table_id (u32 table_id);
clib_error_t *isis_net_add_del (u32 table_id, u8 *net, int is_add);
clib_error_t *isis_instance_del (u32 table_id);

typedef struct
{
  u8 levels;
  u8 *hostname;
  u8 overload;
  u8 multi_topology;
  u16 lsp_lifetime;
  u16 lsp_refresh;
  u16 lsp_mtu;
} isis_instance_config_t;

void isis_instance_config_get (isis_instance_t *inst, isis_instance_config_t *cfg);
clib_error_t *isis_instance_config_set (u32 table_id, isis_instance_config_t *cfg);

typedef struct
{
  isis_if_type_t type;
  u8 type_set;
  u8 levels;
  u8 passive;
  u32 metric;
  u8 priority;
  u16 hello_interval;
  u8 hello_multiplier;
  u16 csnp_interval;
  u16 psnp_interval;
  u16 rxmt_interval;
} isis_if_config_t;

clib_error_t *isis_if_enable (u32 sw_if_index, isis_if_config_t *cfg);
clib_error_t *isis_if_disable (u32 sw_if_index);
void isis_if_update (isis_if_t *iif);
void isis_if_addrs_check (isis_if_t *iif);
u16 isis_if_holding_time (isis_if_t *iif, u32 li);
int isis_system_id_is_self (isis_instance_t *inst, u8 *system_id);
int isis_areas_match (isis_instance_t *inst, isis_area_addr_t *areas);

/* adj.c */
void isis_iih_send (isis_if_t *iif, u32 li);
void isis_iih_input (isis_if_t *iif, isis_rx_packet_t *rp);
void isis_adj_hold_expired (isis_adj_t *adj);
void isis_adj_delete (isis_adj_t *adj);
void isis_if_adjs_delete (isis_if_t *iif);
void isis_dis_elect (isis_if_t *iif, u32 li);
isis_adj_t *isis_adj_find_up (isis_if_t *iif, u32 li, u8 *system_id);
int isis_adj_is_advertised (isis_adj_t *adj);

/* lsdb.c */
isis_lsp_t *isis_lsp_lookup (u32 instance_index, u32 li, isis_lsp_id_t *id);
u16 isis_lsp_lifetime (isis_lsp_t *lsp, f64 now);
int isis_lsp_cmp_entry (isis_lsp_t *lsp, u32 seq, u16 lifetime);
void isis_lsp_checksum (u8 *pdu);
int isis_lsp_checksum_ok (u8 *pdu, u32 len);
isis_lsp_t *isis_lsp_install (u32 instance_index, u32 li, u8 *data, int is_self);
void isis_lsp_delete (isis_lsp_t *lsp);
void isis_lsp_entry_get (isis_lsp_t *lsp, isis_lsp_entry_t *e, f64 now);
void isis_lsp_purge (isis_lsp_t *lsp);
void isis_ager (void);
u32 *isis_lsps_sorted (u32 instance_index, u32 li);
int isis_lsp_id_cmp (isis_lsp_id_t *a, isis_lsp_id_t *b);

/* flood.c */
void isis_lsp_flood (isis_lsp_t *lsp, isis_if_t *except);
void isis_srm_set (isis_lsp_t *lsp, isis_if_t *iif);
void isis_if_flood (isis_if_t *iif);
void isis_if_rxmt (isis_if_t *iif);
void isis_lsp_input (isis_if_t *iif, isis_rx_packet_t *rp);
void isis_csnp_send (isis_if_t *iif, u32 li);
void isis_psnp_send (isis_if_t *iif, u32 li);
void isis_snp_input (isis_if_t *iif, isis_rx_packet_t *rp);
void isis_if_lsp_flags_clear (isis_if_t *iif);

/* originate.c */
void isis_lsp_schedule (isis_instance_t *inst, u32 li);
void isis_lsp_originate (u32 instance_index, u32 li);
void isis_lsp_refresh (isis_lsp_t *lsp);
void isis_lsp_auth_changed (isis_instance_t *inst, u32 li);
void isis_self_lsp_received (isis_instance_t *inst, u32 li, isis_lsp_header_t *h);
void isis_lsp_sign (isis_instance_t *inst, u32 li, u8 *pdu);

/* spf.c */
void isis_spf_run (u32 instance_index);
void isis_spf_schedule (isis_instance_t *inst);
void isis_spf_instance_delete (isis_instance_t *inst);

/* redistribute.c */
void isis_redistribute_update (u32 instance_index);
void isis_redistribute_schedule (isis_instance_t *inst);
clib_error_t *isis_redistribute_set (u32 table_id, isis_redistribute_t src,
				     isis_redistribute_config_t *cfg);

/* gr.c */
void isis_gr_iih_restart (isis_adj_t *adj, isis_restart_tlv_t *rt, int is_new);
void isis_gr_iih_tlv_add (isis_if_t *iif, u32 li, u8 **pdu);
void isis_gr_helper_exit (isis_adj_t *adj, char *reason);
clib_error_t *isis_gr_helper_set (u32 table_id, isis_gr_helper_config_t *cfg);

/* auth.c */
u32 isis_auth_tlv_len (isis_auth_t *a);
void isis_auth_tlv_add (isis_auth_t *a, u8 **pdu);
void isis_auth_sign (isis_auth_t *a, u8 *pdu);
char *isis_auth_check (isis_auth_t *a, u8 *pdu, u32 len);
void isis_auth_free (isis_auth_t *a);
clib_error_t *isis_auth_password_set (isis_auth_t *a, u8 *password);
clib_error_t *isis_auth_key_add (isis_auth_t *a, u16 id, isis_auth_alg_t alg, u8 *key);
clib_error_t *isis_auth_key_del (isis_auth_t *a, u16 id);
format_function_t format_isis_auth;

/* packet.c */
u8 *isis_pdu_header (u8 type, u32 hdr_len);
void isis_pdu_set_len (u8 *pdu);
void isis_pdu_send (isis_if_t *iif, const u8 *dst, u8 *pdu);
const u8 *isis_if_dst_mac (isis_if_t *iif, u32 li);
int isis_pdu_input (isis_rx_packet_t *rp);
int isis_pdu_drop (isis_if_t *iif, isis_rx_packet_t *rp, char *reason);

/* format.c */
format_function_t format_isis_system_id;
format_function_t format_isis_node_id;
format_function_t format_isis_lsp_id;
format_function_t format_isis_area_addr;
format_function_t format_isis_levels;
format_function_t format_isis_is_type;
format_function_t format_isis_if_type;
format_function_t format_isis_adj_state;
format_function_t format_isis_pdu_type;
format_function_t format_isis_header;
format_function_t format_isis_lsp;
format_function_t format_isis_prefix;
format_function_t format_isis_hostname;
unformat_function_t unformat_isis_net;
u8 *isis_hostname_lookup (u32 instance_index, u8 *system_id);
