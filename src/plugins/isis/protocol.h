/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* IS-IS protocol definitions, the PDUs of ISO 10589 section 9 and the
 * TLVs of RFC 1195, 5120, 5303, 5305, 5308, 5310, 5301 and 8706. All
 * fields are in network byte order. */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/error_bootstrap.h>

/* intradomain routeing protocol discriminator */
#define ISIS_IRPD	       0x83
#define ISIS_VERSION	       1
#define ISIS_SYSTEM_ID_LEN     6
#define ISIS_NODE_ID_LEN       7
#define ISIS_LSP_ID_LEN	       8
#define ISIS_MAX_AREA_ADDRS    3
#define ISIS_AREA_ADDR_MAX_LEN 13

/* the multicast addresses of the PDUs on a LAN, AllISs for point-to-point
 * circuits over a LAN, RFC 5309 */
#define ISIS_ALL_L1_ISS { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x14 }
#define ISIS_ALL_L2_ISS { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x15 }
#define ISIS_ALL_ISS	{ 0x09, 0x00, 0x2b, 0x00, 0x00, 0x05 }

/* LLC of the frames, the SAP of OSI network layer, unnumbered information */
#define ISIS_LLC_SAP	 0xfe
#define ISIS_LLC_CONTROL 0x03
#define ISIS_LLC_LEN	 3

/* architectural constants of section 7.3.21 and the defaults of the
 * parameters of section 7.2 */
#define ISIS_MAX_AGE		 1200
#define ISIS_ZERO_AGE_LIFETIME	 60
#define ISIS_MAX_SEQ		 0xffffffff
#define ISIS_MAX_LINK_METRIC	 0xffffff
#define ISIS_MAX_PATH_METRIC	 0xfe000000
#define ISIS_DEFAULT_LSP_MTU	 1492
#define ISIS_MIN_LSP_MTU	 512
#define ISIS_MAX_LSP_FRAGMENTS	 256
#define ISIS_LSP_ENTRY_LIFETIME0 0

#define foreach_isis_pdu_type                                                                      \
  _ (15, L1_LAN_IIH, "l1-lan-hello")                                                               \
  _ (16, L2_LAN_IIH, "l2-lan-hello")                                                               \
  _ (17, P2P_IIH, "p2p-hello")                                                                     \
  _ (18, L1_LSP, "l1-lsp")                                                                         \
  _ (20, L2_LSP, "l2-lsp")                                                                         \
  _ (24, L1_CSNP, "l1-csnp")                                                                       \
  _ (25, L2_CSNP, "l2-csnp")                                                                       \
  _ (26, L1_PSNP, "l1-psnp")                                                                       \
  _ (27, L2_PSNP, "l2-psnp")

typedef enum
{
#define _(n, f, s) ISIS_PDU_##f = n,
  foreach_isis_pdu_type
#undef _
} isis_pdu_type_t;

#define ISIS_N_PDU_TYPES 32

/* circuit type of the hellos and IS type of the LSPs */
#define ISIS_LEVEL_1   1
#define ISIS_LEVEL_2   2
#define ISIS_LEVEL_1_2 3

#define foreach_isis_tlv                                                                           \
  _ (1, AREA_ADDRS, "area-addresses")                                                              \
  _ (6, IS_NEIGHBORS, "is-neighbors")                                                              \
  _ (8, PADDING, "padding")                                                                        \
  _ (9, LSP_ENTRIES, "lsp-entries")                                                                \
  _ (10, AUTH, "authentication")                                                                   \
  _ (22, EXT_IS_REACH, "extended-is-reachability")                                                 \
  _ (129, PROTOCOLS, "protocols-supported")                                                        \
  _ (132, IP4_ADDRS, "ipv4-interface-addresses")                                                   \
  _ (135, EXT_IP4_REACH, "extended-ipv4-reachability")                                             \
  _ (137, HOSTNAME, "hostname")                                                                    \
  _ (211, RESTART, "restart")                                                                      \
  _ (222, MT_IS_REACH, "mt-is-reachability")                                                       \
  _ (229, MT, "multi-topology")                                                                    \
  _ (232, IP6_ADDRS, "ipv6-interface-addresses")                                                   \
  _ (235, MT_IP4_REACH, "mt-ipv4-reachability")                                                    \
  _ (236, IP6_REACH, "ipv6-reachability")                                                          \
  _ (237, MT_IP6_REACH, "mt-ipv6-reachability")                                                    \
  _ (240, P2P_ADJ_STATE, "p2p-adjacency-state")

typedef enum
{
#define _(n, f, s) ISIS_TLV_##f = n,
  foreach_isis_tlv
#undef _
} isis_tlv_type_t;

#define ISIS_TLV_MAX_LEN 255

/* network layer protocol ids of the protocols supported TLV */
#define ISIS_NLPID_IP4 0xcc
#define ISIS_NLPID_IP6 0x8e

/* topologies of RFC 5120 section 7.5 */
#define ISIS_MT_STANDARD 0
#define ISIS_MT_IP6	 2
#define ISIS_MT_ID_MASK	 0x0fff
#define ISIS_MT_OVERLOAD 0x8000
#define ISIS_MT_ATTACHED 0x4000

/* authentication types, cleartext of ISO 10589 and the generic
 * cryptographic one of RFC 5310 */
#define ISIS_AUTH_NONE	    0
#define ISIS_AUTH_CLEARTEXT 1
#define ISIS_AUTH_CRYPTO    3

/* three-way states of the point-to-point adjacency TLV, RFC 5303 */
#define ISIS_P2P_STATE_UP   0
#define ISIS_P2P_STATE_INIT 1
#define ISIS_P2P_STATE_DOWN 2

/* the up/down bit of a prefix of RFC 5302 section 4, it was leaked down
 * from level 2 */
#define ISIS_IP4_REACH_DOWN   0x80
#define ISIS_IP4_REACH_SUBTLV 0x40
#define ISIS_IP4_REACH_PLEN   0x3f
#define ISIS_IP6_REACH_DOWN   0x80
#define ISIS_IP6_REACH_EXT    0x40
#define ISIS_IP6_REACH_SUBTLV 0x20

typedef struct
{
  u8 irpd;
  u8 hdr_len;
  u8 version;
  /* 0 is the default of 6 octets */
  u8 id_len;
  u8 type;
  u8 version2;
  u8 reserved;
  /* 0 is the default of 3 */
  u8 max_area_addrs;
} __clib_packed isis_header_t;

STATIC_ASSERT_SIZEOF (isis_header_t, 8);

typedef struct
{
  isis_header_t h;
  u8 circuit_type;
  u8 source_id[ISIS_SYSTEM_ID_LEN];
  u16 holding_time;
  u16 pdu_len;
  u8 priority;
  u8 lan_id[ISIS_NODE_ID_LEN];
} __clib_packed isis_lan_iih_t;

STATIC_ASSERT_SIZEOF (isis_lan_iih_t, 27);

typedef struct
{
  isis_header_t h;
  u8 circuit_type;
  u8 source_id[ISIS_SYSTEM_ID_LEN];
  u16 holding_time;
  u16 pdu_len;
  u8 local_circuit_id;
} __clib_packed isis_p2p_iih_t;

STATIC_ASSERT_SIZEOF (isis_p2p_iih_t, 20);

typedef union
{
  struct
  {
    u8 system_id[ISIS_SYSTEM_ID_LEN];
    u8 pseudonode;
    u8 fragment;
  };
  u8 as_u8[ISIS_LSP_ID_LEN];
} __clib_packed isis_lsp_id_t;

STATIC_ASSERT_SIZEOF (isis_lsp_id_t, 8);

typedef union
{
  struct
  {
    u8 is_type : 2;
    u8 overload : 1;
    /* the default metric bit of the attached bits, the others are unused */
    u8 att : 4;
    u8 partition : 1;
  };
  u8 as_u8;
} isis_lsp_flags_t;

typedef struct
{
  isis_header_t h;
  u16 pdu_len;
  u16 lifetime;
  isis_lsp_id_t lsp_id;
  u32 seq;
  u16 checksum;
  isis_lsp_flags_t flags;
} __clib_packed isis_lsp_header_t;

STATIC_ASSERT_SIZEOF (isis_lsp_header_t, 27);

typedef struct
{
  isis_header_t h;
  u16 pdu_len;
  u8 source_id[ISIS_NODE_ID_LEN];
  isis_lsp_id_t start, end;
} __clib_packed isis_csnp_t;

STATIC_ASSERT_SIZEOF (isis_csnp_t, 33);

typedef struct
{
  isis_header_t h;
  u16 pdu_len;
  u8 source_id[ISIS_NODE_ID_LEN];
} __clib_packed isis_psnp_t;

STATIC_ASSERT_SIZEOF (isis_psnp_t, 17);

typedef struct
{
  u8 type;
  u8 len;
  u8 value[];
} __clib_packed isis_tlv_t;

/* an entry of the LSP entries TLV of the SNPs */
typedef struct
{
  u16 lifetime;
  isis_lsp_id_t lsp_id;
  u32 seq;
  u16 checksum;
} __clib_packed isis_lsp_entry_t;

STATIC_ASSERT_SIZEOF (isis_lsp_entry_t, 16);

/* a neighbor of the extended IS reachability TLV, RFC 5305 section 3 */
typedef struct
{
  u8 node_id[ISIS_NODE_ID_LEN];
  u8 metric[3];
  u8 subtlv_len;
} __clib_packed isis_ext_is_reach_t;

STATIC_ASSERT_SIZEOF (isis_ext_is_reach_t, 11);

/* RFC 8706 section 3.1 */
typedef union
{
  struct
  {
    u8 rr : 1;
    u8 ra : 1;
    u8 sa : 1;
    u8 pr : 1;
    u8 pa : 1;
    u8 reserved : 3;
  };
  u8 as_u8;
} isis_restart_flags_t;

typedef struct
{
  isis_restart_flags_t flags;
  u16 remaining_time;
  u8 neighbor_id[ISIS_SYSTEM_ID_LEN];
} __clib_packed isis_restart_tlv_t;

STATIC_ASSERT_SIZEOF (isis_restart_tlv_t, 9);

/* RFC 5303 section 3.1, the neighbor fields are optional */
typedef struct
{
  u8 state;
  u32 local_circuit_id;
  u8 neighbor_id[ISIS_SYSTEM_ID_LEN];
  u32 neighbor_circuit_id;
} __clib_packed isis_p2p_adj_tlv_t;

STATIC_ASSERT_SIZEOF (isis_p2p_adj_tlv_t, 15);
