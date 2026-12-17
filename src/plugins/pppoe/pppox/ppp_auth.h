/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#ifndef included_pppox_ppp_auth_h
#define included_pppox_ppp_auth_h

#include <vlib/vlib.h>
#include <pppoe/pppox/ppp_lcp.h>

#define PPP_PAP_STATE_IDLE    0
#define PPP_PAP_STATE_AUTHREQ 1
#define PPP_PAP_STATE_OPEN    2
#define PPP_PAP_STATE_BADAUTH 3

#define PPP_CHAP_FLAG_LOWERUP (1 << 0)
#define PPP_CHAP_FLAG_STARTED (1 << 1)
#define PPP_CHAP_FLAG_DONE    (1 << 2)
#define PPP_CHAP_FLAG_FAILED  (1 << 3)

#define PPP_CHAP_STATE_IDLE		  0
#define PPP_CHAP_STATE_WAIT_CHALLENGE	  1
#define PPP_CHAP_STATE_WAIT_RESULT	  2
#define PPP_CHAP_STATE_OPEN		  3
#define PPP_CHAP_STATE_REAUTH_WAIT_RESULT 4
#define PPP_CHAP_STATE_FAILED		  5

void ppp_auth_init (ppp_ctx_t *ctx);
void ppp_auth_set_credentials (ppp_ctx_t *ctx, const u8 *user, u32 user_len, const u8 *pass,
			       u32 pass_len);
void ppp_auth_clear_credentials (ppp_ctx_t *ctx);
void ppp_auth_start (ppp_ctx_t *ctx);
void ppp_auth_stop (ppp_ctx_t *ctx);
void ppp_auth_timeout (ppp_ctx_t *ctx);
void ppp_auth_input (vlib_main_t *vm, ppp_ctx_t *ctx, u16 protocol, const u8 *pkt, u32 len);

#endif /* included_pppox_ppp_auth_h */
