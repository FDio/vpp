/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#ifndef included_pppox_ppp_proto_h
#define included_pppox_ppp_proto_h

#include <vppinfra/clib.h>
#include <vppinfra/types.h>
#include <vppinfra/byte_order.h>

/* RFC 1661 / 1334 / 1994 / 1332 / 5072 protocol numbers */
#define PPP_PROTO_IP4	 0x0021
#define PPP_PROTO_IP6	 0x0057
#define PPP_PROTO_IPCP	 0x8021
#define PPP_PROTO_IPV6CP 0x8057
#define PPP_PROTO_LCP	 0xc021
#define PPP_PROTO_PAP	 0xc023
#define PPP_PROTO_CHAP	 0xc223
#define PPP_PROTO_EAP	 0xc227

/* LCP options (RFC 1661) */
#define PPP_LCP_OPT_MRU		  1
#define PPP_LCP_OPT_ASYNCMAP	  2
#define PPP_LCP_OPT_AUTHTYPE	  3
#define PPP_LCP_OPT_QUALTYPE	  4
#define PPP_LCP_OPT_MAGICNUMBER	  5
#define PPP_LCP_OPT_PCOMPRESSION  7
#define PPP_LCP_OPT_ACCOMPRESSION 8

/* IPCP options (RFC 1332 / 1877) */
#define PPP_IPCP_OPT_ADDRS	  1
#define PPP_IPCP_OPT_COMPRESSTYPE 2
#define PPP_IPCP_OPT_ADDR	  3
#define PPP_IPCP_OPT_MS_DNS1	  129
#define PPP_IPCP_OPT_MS_DNS2	  131

/* IPv6CP options (RFC 5072) */
#define PPP_IPV6CP_OPT_IFACEID	    1
#define PPP_IPV6CP_OPT_COMPRESSTYPE 2

/* PPP link phase matching format_ppp_phase_name() numeric order */
typedef enum
{
  PPP_PHASE_DEAD = 0,
  PPP_PHASE_INITIALIZE = 1,
  PPP_PHASE_ESTABLISH = 4,
  PPP_PHASE_AUTHENTICATE = 5,
  PPP_PHASE_NETWORK = 7,
  PPP_PHASE_TERMINATE = 9,
} ppp_phase_t;

/* Timer kinds encoded in the upper 4 bits of tw_timer user_id */
typedef enum
{
  PPPOE_TW_KIND_DISCOVERY = 0,
  PPPOE_TW_KIND_LCP_FSM = 1,
  PPPOE_TW_KIND_LCP_ECHO = 2,
  PPPOE_TW_KIND_AUTH = 3,
  PPPOE_TW_KIND_IPCP_FSM = 4,
  PPPOE_TW_KIND_IPV6CP_FSM = 5,
} pppoe_tw_timer_kind_t;

#define PPPOE_TW_USER_ID(kind, idx) ((((u32) (kind) & 0xfU) << 28) | ((u32) (idx) & 0x0fffffffU))
#define PPPOE_TW_GET_KIND(uid)	    (((uid) >> 28) & 0xfU)
#define PPPOE_TW_GET_IDX(uid)	    ((uid) & 0x0fffffffU)

/* Control packet framing */
#define PPP_CTRL_HDR_LEN  4
#define PPP_OPT_HDR_LEN	  2
#define PPP_DEF_MRU	  1500 /* RFC 1661 generic PPP default MRU */
#define PPP_PPPOE_DEF_MRU 1492 /* RFC 2516 Section 7 standard PPPoE MRU/MTU */
#define PPP_MIN_MRU	  128
#define PPP_MAX_CTRL_LEN  1500

/* RFC 1661 LCP/NCP control codes */
#define PPP_CODE_CONF_REQ    1
#define PPP_CODE_CONF_ACK    2
#define PPP_CODE_CONF_NAK    3
#define PPP_CODE_CONF_REJ    4
#define PPP_CODE_TERM_REQ    5
#define PPP_CODE_TERM_ACK    6
#define PPP_CODE_CODE_REJ    7
#define PPP_CODE_PROT_REJ    8
#define PPP_CODE_ECHO_REQ    9
#define PPP_CODE_ECHO_REPLY  10
#define PPP_CODE_DISCARD_REQ 11

/* RFC 1334 PAP codes */
#define PPP_PAP_AUTH_REQ 1
#define PPP_PAP_AUTH_ACK 2
#define PPP_PAP_AUTH_NAK 3

/* RFC 1994 CHAP codes and algorithms */
#define PPP_CHAP_CHALLENGE 1
#define PPP_CHAP_RESPONSE  2
#define PPP_CHAP_SUCCESS   3
#define PPP_CHAP_FAILURE   4
#define PPP_CHAP_ALG_MD5   5

/* Explicit memory scrub resistant to dead-store elimination */
static_always_inline void
pppoeclient_mem_zero_explicit (void *ptr, uword len)
{
  volatile u8 *p = (volatile u8 *) ptr;

  if (ptr == 0 || len == 0)
    return;

  while (len--)
    *p++ = 0;

  __asm__ volatile ("" : : "r"(ptr) : "memory");
}

static_always_inline u16
ppp_get_u16_be (const u8 *p)
{
  return ((u16) p[0] << 8) | (u16) p[1];
}

static_always_inline void
ppp_put_u16_be (u8 *p, u16 v)
{
  p[0] = (u8) (v >> 8);
  p[1] = (u8) (v & 0xff);
}

static_always_inline u32
ppp_get_u32_be (const u8 *p)
{
  return ((u32) p[0] << 24) | ((u32) p[1] << 16) | ((u32) p[2] << 8) | (u32) p[3];
}

static_always_inline void
ppp_put_u32_be (u8 *p, u32 v)
{
  p[0] = (u8) (v >> 24);
  p[1] = (u8) ((v >> 16) & 0xff);
  p[2] = (u8) ((v >> 8) & 0xff);
  p[3] = (u8) (v & 0xff);
}

#endif /* included_pppox_ppp_proto_h */
