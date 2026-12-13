/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#ifndef included_pppox_ppp_ncp_h
#define included_pppox_ppp_ncp_h

#include <pppoeclient/pppox/ppp_lcp.h>

void ppp_ipcp_init (ppp_ctx_t *ctx);
void ppp_ipcp_open (ppp_ctx_t *ctx);
void ppp_ipcp_close (ppp_ctx_t *ctx, const char *reason);
void ppp_ipcp_lower_up (ppp_ctx_t *ctx);
void ppp_ipcp_lower_down (ppp_ctx_t *ctx);

void ppp_ipv6cp_init (ppp_ctx_t *ctx);
void ppp_ipv6cp_open (ppp_ctx_t *ctx);
void ppp_ipv6cp_close (ppp_ctx_t *ctx, const char *reason);
void ppp_ipv6cp_lower_up (ppp_ctx_t *ctx);
void ppp_ipv6cp_lower_down (ppp_ctx_t *ctx);

#endif /* included_pppox_ppp_ncp_h */
