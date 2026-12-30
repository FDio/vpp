/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* The VNIs of EVPN over VXLAN, RFC 7432 and RFC 8365, with IP prefix routes,
   RFC 9136, and Ethernet segments */

#pragma once

#include <vppinfra/mhash.h>
#include <bgp/bgp.h>

#define BGP_EVPN_MAX_VNI ((1 << 24) - 1)

/* seconds between the walks of the L2 FIB for the local MAC addresses */
#define BGP_EVPN_SCAN_INTERVAL 1.0
/* and between those of the FIB for the prefixes which are originated */
#define BGP_EVPN_PREFIX_INTERVAL 5.0
/* until the designated forwarder is elected, RFC 7432 section 8.5 */
#define BGP_EVPN_DF_WAIT 3.0
/* the moves of a MAC address in the seconds before it is a duplicate, RFC 7432
   section 15.1 */
#define BGP_EVPN_DUP_MOVES 5
#define BGP_EVPN_DUP_TIME  180
/* in place of the type of a route target which is imported from any AS */
#define BGP_EVPN_RT_ANY_AS 0xff

typedef struct bgp_evpn_vni_config_t_
{
  u32 vni;
  /* the VRF of the peers and of the VXLAN packets */
  u32 table_id;
  u32 bd_id;
  /* the end of the tunnels, the router ID if 0 */
  ip_address_t local_addr;
  /* <router ID>:<number> if not given */
  u8 has_rd;
  u8 rd[8];
  /* <asn>:<vni> if empty */
  u64 *import_rts, *export_rts;
  /* names of the sets whose route targets it has as well */
  u8 **rt_sets;
  /* VPP answers the ARP requests and neighbor solicitations of the hosts for
     the addresses in the routes of the peers, RFC 7432 section 10 */
  u8 arp_suppress;
  /* A VNI of IP routing between the VTEPs, RFC 9135 and RFC 9136: the BVI of
     the bridge domain is in the VRF whose routes are exchanged. The routes of
     the FIB which it originates are a bitmap of bgp_redistribute_t, networks
     are originated always. */
  u8 is_l3;
  u8 redistribute;
  ip_prefix_t *networks;
} bgp_evpn_vni_config_t;

/* route targets which several VNIs have */
typedef struct
{
  u8 *name;
  u64 *import_rts, *export_rts;
} bgp_evpn_rt_set_t;

/* a MAC/IP route which the configuration gives, len is 0 without an address */
typedef struct
{
  u32 table_id, vni;
  u8 mac[6];
  u8 len;
  u8 is_static;
  ip46_address_t addr;
} bgp_evpn_route_t;

/* the detection of duplicate MAC addresses */
typedef struct
{
  u8 is_disabled;
  u32 max_moves, time;
} bgp_evpn_dup_config_t;

/* a VXLAN tunnel to a remote VTEP, a member of the bridge domain */
typedef struct
{
  ip46_address_t addr;
  /* ~0 while it could not be created, it is tried again */
  u32 sw_if_index;
  /* the MAC addresses behind it, and the inclusive multicast routes */
  u32 n_macs, n_floods;
  /* the next hops of IP prefixes, and the MAC address of the router there,
     which is in the L2 FIB and a neighbor on the BVI while there are some */
  u32 n_prefixes;
  u8 rmac[6];
  u8 warned;
} bgp_evpn_tunnel_t;

typedef struct
{
  ip46_address_t addr;
  u8 len;
  u8 is_ip6;
  u8 pad[6];
} bgp_evpn_ip_key_t;

STATIC_ASSERT_SIZEOF (bgp_evpn_ip_key_t, 24);

typedef struct
{
  u8 mac[6];
  /* destinations of the RIB whose best path is a route of a peer for it */
  u32 *dests;
  /* where it is in the L2 FIB if it is not local: behind the tunnel, or the
     port which has its Ethernet segment here too. ~0 if not. */
  u32 tunnel, es_sw_if_index;
  u8 remote_static;
  /* the local port it is behind, ~0 if it is not local, the sequence number
     of its route and the last walk of the L2 FIB which found it */
  u32 local_sw_if_index;
  u32 local_seq;
  u8 local_static;
  /* the Ethernet segment in its route, 0 if none */
  u8 local_esi[10];
  u32 epoch;
  /* its addresses for which the bridge domain answers */
  bgp_evpn_ip_key_t *ips;
  /* The highest sequence number so far, and how often it went up since
     moves_at. A duplicate stays where it is and is not originated from
     frozen_at on, 0 if it is none. */
  u32 last_seq, n_moves;
  f64 moves_at, frozen_at;
} bgp_evpn_mac_t;

/* an inclusive multicast route of a peer */
typedef struct
{
  u32 dest, tunnel;
} bgp_evpn_flood_t;

/* a next hop of an IP prefix: the VTEP behind the tunnel with the router MAC
   address, or a gateway in the VRF, with the tunnel ~0 */
typedef struct
{
  ip46_address_t addr;
  u32 tunnel;
  u8 rmac[6];
  u8 pad[2];
} bgp_evpn_ip_nh_t;

STATIC_ASSERT_SIZEOF (bgp_evpn_ip_nh_t, 28);

/* an IP prefix, or the address of a host, of the peers */
typedef struct
{
  bgp_evpn_ip_key_t key;
  /* destinations of the RIB whose best path is a route of a peer for it */
  u32 *dests;
  /* the ones in the FIB */
  bgp_evpn_ip_nh_t *nhs;
} bgp_evpn_ip_t;

typedef struct
{
  bgp_evpn_vni_config_t cfg;
  /* ~0 while the bridge domain does not exist, the VNI is not used then */
  u32 bd_index;
  /* what the configuration and the speaker give */
  u8 rd[8];
  ip46_address_t local;
  u64 *import_rts, *export_rts;

  bgp_evpn_tunnel_t *tunnels;
  bgp_evpn_mac_t *macs;
  uword *mac_by_addr;
  bgp_evpn_flood_t *floods;
  /* ARP termination of the bridge domain was off before the VNI set it */
  u8 arp_term_set;

  /* of a VNI of IP routing: the BVI of the bridge domain with its MAC address,
     ~0 if it has none, and its FIBs by fib_protocol_t */
  u32 bvi_sw_if_index;
  u8 bvi_mac[6];
  u32 fib_index[2];
  /* the maximum-paths of the next hops */
  u32 maximum_paths;
  bgp_evpn_ip_t *ips;
  mhash_t ip_by_key;
  /* the originated prefixes, sorted, and when they are looked at next */
  bgp_prefix_t *originated;
  f64 originate_at;
} bgp_evpn_vni_t;

/* the election of the designated forwarder, RFC 8584 and RFC 9785 */
#define foreach_bgp_evpn_df_alg                                                                    \
  _ (MODULO, "modulo")                                                                             \
  _ (HRW, "hrw")                                                                                   \
  _ (HIGHEST_PREF, "highest-preference")                                                           \
  _ (LOWEST_PREF, "lowest-preference")

typedef enum
{
#define _(f, s) BGP_EVPN_DF_##f,
  foreach_bgp_evpn_df_alg
#undef _
    BGP_EVPN_N_DF_ALGS,
} bgp_evpn_df_alg_t;

#define BGP_EVPN_DF_DEFAULT_PREF 32767

typedef struct
{
  u8 alg;
  /* 1 if it does not give way to a better one, 1 if it uses the state of the
     attachment circuits */
  u8 dont_preempt, ac_df;
  u16 pref;
} bgp_evpn_df_t;

typedef struct
{
  ip46_address_t addr;
  bgp_evpn_df_t df;
} bgp_evpn_es_member_t;

/* A port of an Ethernet segment, which other PEs have too, RFC 7432 section
   5. It is used while it is up and in the bridge domain of a VNI. */
typedef struct
{
  u8 esi[10];
  u8 single_active;
  bgp_evpn_df_t df;
  u32 sw_if_index;
  /* ~0 while it is not used */
  u32 vni_index;
  /* the designated forwarder, elected at df_at if that is not 0 */
  u8 is_df, df_alg;
  f64 df_at;
  /* the PEs of the segment, sorted, with this one */
  ip46_address_t *members;
  /* bitmap of the interfaces of the tunnels to them */
  uword *peer_tunnels;
} bgp_evpn_es_t;

/* the Ethernet A-D routes and the Ethernet segment routes of the peers for a
   segment */
typedef struct
{
  u32 table_id;
  u8 esi[10];
  u8 pad[2];
} bgp_evpn_segment_key_t;

STATIC_ASSERT_SIZEOF (bgp_evpn_segment_key_t, 16);

typedef struct
{
  bgp_evpn_segment_key_t key;
  u32 *dests;
  /* the MAC addresses of the segment are looked at again */
  u8 is_dirty;
} bgp_evpn_segment_t;

typedef struct
{
  bgp_evpn_vni_t *vnis;
  /* by table_id << 32 | vni */
  uword *vni_by_key;
  /* by the index of the bridge domain, ~0 if none */
  u32 *vni_by_bd_index;
  /* bitmap of the interfaces of the tunnels */
  uword *tunnel_sw_if_indices;
  u32 epoch;
  f64 scan_at;
  bgp_evpn_rt_set_t *rt_sets;
  bgp_evpn_route_t *routes;
  bgp_evpn_dup_config_t dup;
  /* of the vxlan plugin, 0 until there is a VNI */
  void *vxlan_add_del;

  bgp_evpn_es_t *es;
  /* ~0 if the interface is not a port of a segment. The filter of the flooded
     packets reads it and what it points to. */
  u32 *es_by_sw_if_index;
  bgp_evpn_segment_t *segments;
  mhash_t segment_by_key;
  u8 segments_dirty;
  /* the routes of the segments which are originated, sorted */
  bgp_prefix_t *es_prefixes;
} bgp_evpn_main_t;

extern bgp_evpn_main_t bgp_evpn_main;

void bgp_evpn_vni_config_free (bgp_evpn_vni_config_t *cfg);
clib_error_t *bgp_evpn_rd_parse (u8 *s, u8 *rd);
clib_error_t *bgp_evpn_rt_parse (u8 *s, u64 **rts, int is_import);
bgp_attr_t *bgp_evpn_mac_best (bgp_evpn_mac_t *m);
void bgp_evpn_mac_update (bgp_evpn_vni_t *v, bgp_evpn_mac_t *m);
bgp_evpn_vni_t *bgp_evpn_vni_find (u32 table_id, u32 vni);
int bgp_evpn_has_import_rt (bgp_evpn_vni_t *v, bgp_attr_t *a);
int bgp_evpn_vtep_is_usable (bgp_evpn_vni_t *v, ip46_address_t *vtep);
void bgp_evpn_attr_init (bgp_evpn_vni_t *v, u64 *rts, bgp_attr_t *a);
u32 bgp_evpn_tunnel_get (bgp_evpn_vni_t *v, ip46_address_t *addr);
void bgp_evpn_tunnel_put (bgp_evpn_vni_t *v, u32 index);
int bgp_evpn_prefix_cmp (void *a, void *b);
int bgp_evpn_rt_match (u64 rt, bgp_attr_t *a);
bgp_evpn_mac_t *bgp_evpn_mac_find (bgp_evpn_vni_t *v, u8 *mac);
void bgp_evpn_vni_restart (bgp_evpn_vni_t *v);
u32 bgp_evpn_import (bgp_dest_t *d, char **why);
clib_error_t *bgp_evpn_dup_set (bgp_evpn_dup_config_t *cfg);
u32 bgp_evpn_dup_clear (u32 table_id, u32 vni, u8 *mac);

/* evpn_route.c */
bgp_evpn_rt_set_t *bgp_evpn_rt_set_find (u8 *name);
clib_error_t *bgp_evpn_rt_set_add (u8 *name, u64 *import_rts, u64 *export_rts);
clib_error_t *bgp_evpn_rt_set_del (u8 *name);
clib_error_t *bgp_evpn_route_add (bgp_evpn_route_t *r);
clib_error_t *bgp_evpn_route_del (bgp_evpn_route_t *r);
void bgp_evpn_routes_update (bgp_evpn_vni_t *v, int is_add);
void bgp_evpn_routes_disable (void);

static_always_inline int
bgp_evpn_esi_is_zero (u8 *esi)
{
  static const u8 zero[10];

  return memcmp (esi, zero, sizeof (zero)) == 0;
}

/* evpn_ip.c */
void bgp_evpn_ip_dest_update (bgp_dest_t *d);
u32 bgp_evpn_ip_import (bgp_dest_t *d, char **why);
void bgp_evpn_ip_start (bgp_evpn_vni_t *v);
void bgp_evpn_ip_stop (bgp_evpn_vni_t *v);
void bgp_evpn_ip_run (bgp_evpn_vni_t *v, f64 now);
void bgp_evpn_ip_detach (bgp_evpn_vni_t *v);
void bgp_evpn_tunnel_rmac_install (bgp_evpn_vni_t *v, bgp_evpn_tunnel_t *t);

/* evpn_es.c */
clib_error_t *bgp_evpn_es_set (u8 *esi, u32 sw_if_index, u8 single_active, u8 df_alg, u16 df_pref);
clib_error_t *bgp_evpn_es_del (u32 sw_if_index);
void bgp_evpn_es_dest_update (bgp_dest_t *d);
u32 bgp_evpn_es_port (bgp_evpn_vni_t *v, u8 *esi);
u8 *bgp_evpn_es_port_esi (u32 sw_if_index);
void bgp_evpn_es_vtep (bgp_evpn_vni_t *v, bgp_attr_t *a, u8 *mac, ip46_address_t *vtep);
ip46_address_t *bgp_evpn_es_pes (bgp_evpn_vni_t *v, u32 table_id, u8 *esi, u8 *single_active);
void bgp_evpn_es_vni_stop (bgp_evpn_vni_t *v);
void bgp_evpn_es_tunnel_delete (u32 sw_if_index);
void bgp_evpn_es_interface_delete (u32 sw_if_index);
void bgp_evpn_es_run (f64 now);
void bgp_evpn_es_disable (void);
clib_error_t *bgp_evpn_esi_parse (u8 *s, u8 *esi);
format_function_t format_bgp_esi __clib_va_args ("u8 *");
format_function_t format_bgp_evpn_df_alg __clib_va_args ("u32");
