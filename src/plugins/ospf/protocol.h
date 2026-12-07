/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* OSPFv2 protocol definitions, the packet formats of RFC 2328 appendix A
 * and the architectural constants of appendix B. All fields are in network
 * byte order. */

#pragma once

#include <vnet/ip/ip4_packet.h>

#define OSPF_VERSION	     2
#define OSPF_ALL_SPF_ROUTERS 0xe0000005 /* 224.0.0.5 */
#define OSPF_ALL_D_ROUTERS   0xe0000006 /* 224.0.0.6 */
#define OSPF_IP_TOS	     0xc0
#define OSPF_AUTH_DATA_LEN   8

/* authentication types, appendix D, the cryptographic one with the HMAC-SHA
 * algorithms of RFC 5709 */
#define OSPF_AUTH_NULL	 0
#define OSPF_AUTH_SIMPLE 1
#define OSPF_AUTH_CRYPTO 2

/* RFC 5709 section 3.3, the digest is computed with this in its place */
#define OSPF_HMAC_APAD 0x878fe1f3

/* architectural constants, RFC 2328 appendix B */
#define OSPF_LS_REFRESH_TIME 1800
#define OSPF_MIN_LS_INTERVAL 5
#define OSPF_MIN_LS_ARRIVAL  1
#define OSPF_MAX_AGE	     3600
#define OSPF_MAX_AGE_DIFF    900
#define OSPF_INITIAL_SEQ     0x80000001
#define OSPF_MAX_SEQ	     0x7fffffff

#define foreach_ospf_packet_type                                                                   \
  _ (1, HELLO, "hello")                                                                            \
  _ (2, DD, "database-description")                                                                \
  _ (3, LSR, "link-state-request")                                                                 \
  _ (4, LSU, "link-state-update")                                                                  \
  _ (5, LSACK, "link-state-ack")

typedef enum
{
#define _(n, f, s) OSPF_PACKET_##f = n,
  foreach_ospf_packet_type
#undef _
    OSPF_N_PACKET_TYPES,
} ospf_packet_type_t;

typedef union
{
  struct
  {
    u8 mt : 1;
    u8 e : 1;
    u8 mc : 1;
    u8 np : 1;
    u8 ea : 1;
    u8 dc : 1;
    u8 o : 1;
    u8 dn : 1;
  };
  u8 as_u8;
} ospf_options_t;

typedef struct
{
  u8 version;
  u8 type;
  u16 length;
  ip4_address_t router_id;
  u32 area_id;
  u16 checksum;
  u16 auth_type;
  u8 auth_data[OSPF_AUTH_DATA_LEN];
} __clib_packed ospf_header_t;

STATIC_ASSERT_SIZEOF (ospf_header_t, 24);

/* the authentication field of cryptographic authentication, appendix D.3,
 * the digest of auth_len bytes follows the packet */
typedef struct
{
  u16 zero;
  u8 key_id;
  u8 auth_len;
  u32 seq;
} __clib_packed ospf_auth_crypto_t;

STATIC_ASSERT_SIZEOF (ospf_auth_crypto_t, OSPF_AUTH_DATA_LEN);

typedef struct
{
  ip4_address_t netmask;
  u16 hello_interval;
  ospf_options_t options;
  u8 priority;
  u32 dead_interval;
  ip4_address_t dr;
  ip4_address_t bdr;
  ip4_address_t neighbors[];
} __clib_packed ospf_hello_t;

STATIC_ASSERT_SIZEOF (ospf_hello_t, 20);

typedef union
{
  struct
  {
    u8 ms : 1;
    u8 m : 1;
    u8 i : 1;
    u8 unused : 5;
  };
  u8 as_u8;
} ospf_dd_flags_t;

typedef struct
{
  u16 age;
  ospf_options_t options;
  u8 type;
  ip4_address_t ls_id;
  ip4_address_t adv_router;
  u32 seq;
  u16 checksum;
  u16 length;
} __clib_packed ospf_lsa_header_t;

STATIC_ASSERT_SIZEOF (ospf_lsa_header_t, 20);

typedef struct
{
  u16 mtu;
  ospf_options_t options;
  ospf_dd_flags_t flags;
  u32 seq;
  ospf_lsa_header_t lsas[];
} __clib_packed ospf_dd_t;

STATIC_ASSERT_SIZEOF (ospf_dd_t, 8);

typedef struct
{
  u32 type;
  ip4_address_t ls_id;
  ip4_address_t adv_router;
} __clib_packed ospf_lsr_entry_t;

STATIC_ASSERT_SIZEOF (ospf_lsr_entry_t, 12);

typedef struct
{
  u32 n_lsas;
  u8 lsas[];
} __clib_packed ospf_lsu_t;

#define foreach_ospf_lsa_type                                                                      \
  _ (1, ROUTER, "router")                                                                          \
  _ (2, NETWORK, "network")                                                                        \
  _ (3, SUMMARY, "summary")                                                                        \
  _ (4, ASBR_SUMMARY, "asbr-summary")                                                              \
  _ (5, EXTERNAL, "external")                                                                      \
  _ (7, NSSA, "nssa-external")                                                                     \
  _ (9, OPAQUE_LINK, "opaque-link")                                                                \
  _ (10, OPAQUE_AREA, "opaque-area")                                                               \
  _ (11, OPAQUE_AS, "opaque-as")

typedef enum
{
#define _(n, f, s) OSPF_LSA_##f = n,
  foreach_ospf_lsa_type
#undef _
    OSPF_LSA_N_TYPES,
} ospf_lsa_type_t;

typedef union
{
  struct
  {
    u8 b : 1;
    u8 e : 1;
    u8 v : 1;
    u8 w : 1;
    /* RFC 3101 section 1.3, an NSSA border router which always translates */
    u8 nt : 1;
    u8 unused : 3;
  };
  u8 as_u8;
} ospf_router_lsa_flags_t;

#define foreach_ospf_link_type                                                                     \
  _ (1, P2P, "point-to-point")                                                                     \
  _ (2, TRANSIT, "transit")                                                                        \
  _ (3, STUB, "stub")                                                                              \
  _ (4, VIRTUAL, "virtual")

typedef enum
{
#define _(n, f, s) OSPF_LINK_##f = n,
  foreach_ospf_link_type
#undef _
} ospf_link_type_t;

typedef struct
{
  ip4_address_t link_id;
  ip4_address_t link_data;
  u8 type;
  u8 n_tos;
  u16 metric;
} __clib_packed ospf_router_link_t;

STATIC_ASSERT_SIZEOF (ospf_router_link_t, 12);

/* a link is followed by n_tos of these */
typedef struct
{
  u8 tos;
  u8 zero;
  u16 metric;
} __clib_packed ospf_tos_metric_t;

typedef struct
{
  ospf_lsa_header_t header;
  ospf_router_lsa_flags_t flags;
  u8 zero;
  u16 n_links;
  ospf_router_link_t links[];
} __clib_packed ospf_router_lsa_t;

STATIC_ASSERT_SIZEOF (ospf_router_lsa_t, 24);

typedef struct
{
  ospf_lsa_header_t header;
  ip4_address_t mask;
  ip4_address_t routers[];
} __clib_packed ospf_network_lsa_t;

STATIC_ASSERT_SIZEOF (ospf_network_lsa_t, 24);

/* metric of an unreachable destination, section B */
#define OSPF_LS_INFINITY 0xffffff

/* summary-LSA and ASBR-summary-LSA, section A.4.4, the metric is the
 * lower 24 bits, the TOS above it is 0 */
typedef struct
{
  ospf_lsa_header_t header;
  ip4_address_t mask;
  u32 metric;
} __clib_packed ospf_summary_lsa_t;

STATIC_ASSERT_SIZEOF (ospf_summary_lsa_t, 28);

/* AS-external-LSA, section A.4.5, without TOS metrics, the E bit is the
 * top bit of the metric, set for type 2 metrics */
#define OSPF_EXTERNAL_E_BIT (1U << 31)

typedef struct
{
  ospf_lsa_header_t header;
  ip4_address_t mask;
  u32 metric;
  ip4_address_t forwarding_address;
  u32 tag;
} __clib_packed ospf_external_lsa_t;

STATIC_ASSERT_SIZEOF (ospf_external_lsa_t, 36);

/* the link state id of an opaque LSA, RFC 5250 section 3 */
#define OSPF_OPAQUE_TYPE_SHIFT 24

/* the grace-LSA of RFC 3623 appendix A, an opaque LSA of the link scope,
 * its TLVs follow the header */
#define OSPF_OPAQUE_TYPE_GRACE 3

#define foreach_ospf_grace_tlv                                                                     \
  _ (1, PERIOD)                                                                                    \
  _ (2, REASON)                                                                                    \
  _ (3, IF_ADDR)

typedef enum
{
#define _(n, f) OSPF_GRACE_TLV_##f = n,
  foreach_ospf_grace_tlv
#undef _
} ospf_grace_tlv_type_t;

#define foreach_ospf_grace_reason                                                                  \
  _ (0, UNKNOWN, "unknown")                                                                        \
  _ (1, RESTART, "software-restart")                                                               \
  _ (2, RELOAD, "software-reload")                                                                 \
  _ (3, SWITCHOVER, "switch-to-redundant-control-processor")

typedef enum
{
#define _(n, f, s) OSPF_GRACE_REASON_##f = n,
  foreach_ospf_grace_reason
#undef _
    OSPF_GRACE_N_REASONS,
} ospf_grace_reason_t;

/* the value is padded to 4 bytes */
typedef struct
{
  u16 type;
  u16 length;
  u8 value[];
} __clib_packed ospf_tlv_t;

STATIC_ASSERT_SIZEOF (ospf_tlv_t, 4);
