/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The messages of BGP-4, RFC 4271 */

#pragma once

#include <vppinfra/error_bootstrap.h>

#define BGP_PORT	   179
#define BGP_VERSION	   4
#define BGP_HDR_LEN	   19
#define BGP_MAX_MSG_LEN	   4096
/* with a peer which takes extended messages, RFC 8654 */
#define BGP_MAX_EXT_MSG_LEN 65535
#define BGP_OPEN_MIN_LEN   29
#define BGP_NOTIF_MIN_LEN  21
#define BGP_RR_LEN	   23
#define BGP_UPDATE_MIN_LEN 23

/* the AS of the OPEN of a speaker with a 4-octet AS, RFC 6793 */
#define BGP_AS_TRANS 23456

#define foreach_bgp_msg_type                                                                       \
  _ (1, OPEN, "open")                                                                              \
  _ (2, UPDATE, "update")                                                                          \
  _ (3, NOTIFICATION, "notification")                                                              \
  _ (4, KEEPALIVE, "keepalive")                                                                    \
  _ (5, ROUTE_REFRESH, "route-refresh")

typedef enum
{
#define _(n, f, s) BGP_MSG_##f = n,
  foreach_bgp_msg_type
#undef _
    BGP_N_MSG_TYPES,
} bgp_msg_type_t;

typedef struct
{
  u8 marker[16];
  u16 length;
  u8 type;
} __clib_packed bgp_header_t;

STATIC_ASSERT_SIZEOF (bgp_header_t, BGP_HDR_LEN);

typedef struct
{
  bgp_header_t hdr;
  u8 version;
  u16 my_as;
  u16 hold_time;
  u32 bgp_id;
  u8 opt_params_len;
  u8 opt_params[0];
} __clib_packed bgp_open_t;

STATIC_ASSERT_SIZEOF (bgp_open_t, BGP_OPEN_MIN_LEN);

/* the optional parameters are in the extended format of RFC 9072 if the
   length and the type of the first one are this */
#define BGP_OPEN_EXT_PARAMS 255

#define BGP_OPEN_PARAM_CAPABILITIES 2

#define foreach_bgp_capability                                                                     \
  _ (1, MP, "multiprotocol")                                                                       \
  _ (2, ROUTE_REFRESH, "route-refresh")                                                            \
  _ (5, EXTENDED_NEXTHOP, "extended-nexthop")                                                      \
  _ (6, EXTENDED_MESSAGE, "extended-message")                                                      \
  _ (64, GRACEFUL_RESTART, "graceful-restart")                                                     \
  _ (65, AS4, "4-octet-as")                                                                        \
  _ (69, ADD_PATH, "add-path")                                                                     \
  _ (70, ENHANCED_ROUTE_REFRESH, "enhanced-route-refresh")                                         \
  _ (71, LLGR, "long-lived-graceful-restart")

typedef enum
{
#define _(n, f, s) BGP_CAP_##f = n,
  foreach_bgp_capability
#undef _
} bgp_capability_t;

/* the directions of a family in the add-path capability, RFC 7911 */
#define BGP_ADD_PATH_RECEIVE 1
#define BGP_ADD_PATH_SEND    2

/* the forwarding state of a family of the graceful restart capability is
   preserved, RFC 4724 section 3 */
#define BGP_GR_AF_F_FORWARDING 0x80
/* the largest restart time of the capability, 12 bits */
#define BGP_GR_MAX_RESTART_TIME 4095
/* of a family of the long-lived graceful restart capability, RFC 9494 */
#define BGP_LLGR_AF_F_FORWARDING 0x80

/* the subtypes of ROUTE-REFRESH, RFC 7313 section 3.2 */
#define BGP_RR_REQUEST 0
#define BGP_RR_BORR    1
#define BGP_RR_EORR    2

/* the high octet of the type of an extended community, RFC 4360 section
   2: the types of RFC 4360 and RFC 5668, and the bit of the ones which do
   not leave the AS */
#define BGP_EXT_COMMUNITY_AS2		 0x00
#define BGP_EXT_COMMUNITY_IP4		 0x01
#define BGP_EXT_COMMUNITY_AS4		 0x02
#define BGP_EXT_COMMUNITY_OPAQUE	 0x03
#define BGP_EXT_COMMUNITY_EVPN		 0x06
#define BGP_EXT_COMMUNITY_NON_TRANSITIVE 0x40
#define BGP_EXT_COMMUNITY_ROUTE_TARGET	 0x02
#define BGP_EXT_COMMUNITY_ROUTE_ORIGIN	 0x03
/* of the opaque type, RFC 9012 section 4.1, with the tunnel type VXLAN */
#define BGP_EXT_COMMUNITY_ENCAP	      0x0c
#define BGP_EXT_COMMUNITY_ENCAP_VXLAN 8
/* of the EVPN type, RFC 7432 section 7.7 */
#define BGP_EXT_COMMUNITY_MAC_MOBILITY 0x00
#define BGP_EXT_COMMUNITY_ESI_LABEL    0x01
#define BGP_EXT_COMMUNITY_ES_IMPORT    0x02
/* RFC 9135 section 8.1 and RFC 8584 section 2.2 */
#define BGP_EXT_COMMUNITY_ROUTER_MAC  0x03
#define BGP_EXT_COMMUNITY_DF_ELECTION 0x06

#define BGP_AFI_IP4	 1
#define BGP_AFI_IP6	 2
#define BGP_AFI_L2VPN	 25
#define BGP_SAFI_UNICAST 1
#define BGP_SAFI_EVPN	 70

/* the route types of EVPN, RFC 7432 section 7 and RFC 9136 */
#define BGP_EVPN_ROUTE_AD	 1
#define BGP_EVPN_ROUTE_MAC_IP	 2
#define BGP_EVPN_ROUTE_IMET	 3
#define BGP_EVPN_ROUTE_ES	 4
#define BGP_EVPN_ROUTE_IP_PREFIX 5
/* the Ethernet tag of an Ethernet A-D route per segment */
#define BGP_EVPN_MAX_ET 0xffffffff

/* the tunnel type of PMSI_TUNNEL, RFC 6514 section 5 */
#define BGP_PMSI_INGRESS_REPLICATION 6

typedef struct
{
  bgp_header_t hdr;
  u8 code;
  u8 subcode;
  u8 data[0];
} __clib_packed bgp_notification_t;

STATIC_ASSERT_SIZEOF (bgp_notification_t, BGP_NOTIF_MIN_LEN);

/* code, subcode and name of the errors of a NOTIFICATION, RFC 4271 section
   4.5, RFC 4486 and RFC 6608. A subcode of 0 is the code. */
#define foreach_bgp_error                                                                          \
  _ (1, 0, HDR, "message header error")                                                            \
  _ (1, 1, HDR_SYNC, "connection not synchronized")                                                \
  _ (1, 2, HDR_LENGTH, "bad message length")                                                       \
  _ (1, 3, HDR_TYPE, "bad message type")                                                           \
  _ (2, 0, OPEN, "open message error")                                                             \
  _ (2, 1, OPEN_VERSION, "unsupported version number")                                             \
  _ (2, 2, OPEN_PEER_AS, "bad peer AS")                                                            \
  _ (2, 3, OPEN_BGP_ID, "bad BGP identifier")                                                      \
  _ (2, 4, OPEN_PARAM, "unsupported optional parameter")                                           \
  _ (2, 6, OPEN_HOLD_TIME, "unacceptable hold time")                                               \
  _ (3, 0, UPDATE, "update message error")                                                         \
  _ (3, 1, UPDATE_ATTR_LIST, "malformed attribute list")                                           \
  _ (3, 2, UPDATE_WELL_KNOWN, "unrecognized well-known attribute")                                 \
  _ (3, 4, UPDATE_ATTR_FLAGS, "attribute flags error")                                             \
  _ (3, 5, UPDATE_ATTR_LEN, "attribute length error")                                              \
  _ (3, 9, UPDATE_OPT_ATTR, "optional attribute error")                                            \
  _ (3, 10, UPDATE_NETWORK, "invalid network field")                                               \
  _ (4, 0, HOLD_TIMER, "hold timer expired")                                                       \
  _ (5, 0, FSM, "finite state machine error")                                                      \
  _ (5, 1, FSM_OPENSENT, "unexpected message in OpenSent")                                         \
  _ (5, 2, FSM_OPENCONFIRM, "unexpected message in OpenConfirm")                                   \
  _ (5, 3, FSM_ESTABLISHED, "unexpected message in Established")                                   \
  _ (6, 0, CEASE, "cease")                                                                         \
  _ (6, 1, CEASE_MAX_PREFIXES, "maximum number of prefixes reached")                               \
  _ (6, 2, CEASE_SHUTDOWN, "administrative shutdown")                                              \
  _ (6, 3, CEASE_DECONFIGURED, "peer de-configured")                                               \
  _ (6, 4, CEASE_RESET, "administrative reset")                                                    \
  _ (6, 5, CEASE_REJECTED, "connection rejected")                                                  \
  _ (6, 6, CEASE_CONFIG_CHANGE, "other configuration change")                                      \
  _ (6, 7, CEASE_COLLISION, "connection collision resolution")                                     \
  _ (6, 8, CEASE_RESOURCES, "out of resources")                                                    \
  _ (6, 10, CEASE_BFD_DOWN, "BFD down")                                                            \
  _ (7, 0, ROUTE_REFRESH, "route refresh message error")                                           \
  _ (7, 1, ROUTE_REFRESH_LEN, "invalid route refresh message length")

typedef enum
{
#define _(c, s, f, n) BGP_ERR_##f = (c) << 8 | (s),
  foreach_bgp_error
#undef _
} bgp_error_t;

/* the path attributes of UPDATE, RFC 4271, RFC 1997, RFC 4360, RFC 4456,
   RFC 4760, RFC 6514, RFC 6793 and RFC 8092 */
#define foreach_bgp_attr                                                                           \
  _ (1, ORIGIN, "origin")                                                                          \
  _ (2, AS_PATH, "as-path")                                                                        \
  _ (3, NEXT_HOP, "next-hop")                                                                      \
  _ (4, MED, "med")                                                                                \
  _ (5, LOCAL_PREF, "local-pref")                                                                  \
  _ (6, ATOMIC_AGGREGATE, "atomic-aggregate")                                                      \
  _ (7, AGGREGATOR, "aggregator")                                                                  \
  _ (8, COMMUNITIES, "communities")                                                                \
  _ (9, ORIGINATOR_ID, "originator-id")                                                            \
  _ (10, CLUSTER_LIST, "cluster-list")                                                             \
  _ (14, MP_REACH_NLRI, "mp-reach-nlri")                                                           \
  _ (15, MP_UNREACH_NLRI, "mp-unreach-nlri")                                                       \
  _ (16, EXTENDED_COMMUNITIES, "extended-communities")                                             \
  _ (17, AS4_PATH, "as4-path")                                                                     \
  _ (18, AS4_AGGREGATOR, "as4-aggregator")                                                         \
  _ (22, PMSI_TUNNEL, "pmsi-tunnel")                                                               \
  _ (32, LARGE_COMMUNITY, "large-community")

typedef enum
{
#define _(n, f, s) BGP_ATTR_##f = n,
  foreach_bgp_attr
#undef _
} bgp_attr_type_t;

#define BGP_ATTR_F_OPTIONAL   0x80
#define BGP_ATTR_F_TRANSITIVE 0x40
#define BGP_ATTR_F_PARTIAL    0x20
#define BGP_ATTR_F_EXT_LEN    0x10

#define BGP_ORIGIN_IGP	      0
#define BGP_ORIGIN_EGP	      1
#define BGP_ORIGIN_INCOMPLETE 2

#define BGP_AS_SET	1
#define BGP_AS_SEQUENCE 2
/* the segments of the member ASes of a confederation, RFC 5065 */
#define BGP_AS_CONFED_SEQUENCE 3
#define BGP_AS_CONFED_SET      4

/* well-known communities, RFC 1997, and of long-lived graceful restart, RFC
   9494 */
#define BGP_COMMUNITY_LLGR_STALE	  0xffff0006
#define BGP_COMMUNITY_NO_LLGR		  0xffff0007
#define BGP_COMMUNITY_NO_EXPORT		  0xffffff01
#define BGP_COMMUNITY_NO_ADVERTISE	  0xffffff02
#define BGP_COMMUNITY_NO_EXPORT_SUBCONFED 0xffffff03

#define BGP_DEFAULT_LOCAL_PREF 100

#define bgp_error_code(e)    ((e) >> 8)
#define bgp_error_subcode(e) ((e) & 0xff)
