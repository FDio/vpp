/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#ifndef included_pppox_ppp_md5_h
#define included_pppox_ppp_md5_h

#include <vppinfra/types.h>

#define PPP_MD5_DIGEST_LEN 16

typedef struct
{
  u32 state[4];
  u64 byte_count;
  u8 buffer[64];
} ppp_md5_ctx_t;

void ppp_md5_init (ppp_md5_ctx_t *ctx);
void ppp_md5_update (ppp_md5_ctx_t *ctx, const u8 *data, uword len);
void ppp_md5_final (ppp_md5_ctx_t *ctx, u8 digest[PPP_MD5_DIGEST_LEN]);

void ppp_md5_chap_response (u8 id, const u8 *secret, uword secret_len, const u8 *challenge,
			    uword challenge_len, u8 digest[PPP_MD5_DIGEST_LEN]);

#endif /* included_pppox_ppp_md5_h */
