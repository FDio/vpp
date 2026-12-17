/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#include <vppinfra/string.h>
#include <pppoe/pppox/ppp_md5.h>
#include <pppoe/pppox/ppp_proto.h>

static_always_inline u32
ppp_md5_rotl32 (u32 x, u32 n)
{
  return (x << n) | (x >> (32U - n));
}

static_always_inline u32
ppp_md5_load_le32 (const u8 *p)
{
  return ((u32) p[0]) | ((u32) p[1] << 8) | ((u32) p[2] << 16) | ((u32) p[3] << 24);
}

static_always_inline void
ppp_md5_store_le32 (u8 *p, u32 v)
{
  p[0] = (u8) (v & 0xffU);
  p[1] = (u8) ((v >> 8) & 0xffU);
  p[2] = (u8) ((v >> 16) & 0xffU);
  p[3] = (u8) ((v >> 24) & 0xffU);
}

static void
ppp_md5_transform (u32 state[4], const u8 block[64])
{
  static const u32 k[64] = {
    0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU, 0xf57c0fafU, 0x4787c62aU, 0xa8304613U,
    0xfd469501U, 0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU, 0x6b901122U, 0xfd987193U,
    0xa679438eU, 0x49b40821U, 0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU, 0xd62f105dU,
    0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U, 0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU,
    0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU, 0xfffa3942U, 0x8771f681U, 0x6d9d6122U,
    0xfde5380cU, 0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U, 0x289b7ec6U, 0xeaa127faU,
    0xd4ef3085U, 0x04881d05U, 0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U, 0xf4292244U,
    0x432aff97U, 0xab9423a7U, 0xfc93a039U, 0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
    0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U, 0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU,
    0xeb86d391U,
  };
  static const u8 s[64] = {
    7,	12, 17, 22, 7,	12, 17, 22, 7,	12, 17, 22, 7,	12, 17, 22, 5,	9,  14, 20, 5,	9,
    14, 20, 5,	9,  14, 20, 5,	9,  14, 20, 4,	11, 16, 23, 4,	11, 16, 23, 4,	11, 16, 23,
    4,	11, 16, 23, 6,	10, 15, 21, 6,	10, 15, 21, 6,	10, 15, 21, 6,	10, 15, 21,
  };
  u32 w[16];
  u32 a = state[0];
  u32 b = state[1];
  u32 c = state[2];
  u32 d = state[3];
  u32 i;

  for (i = 0; i < 16; i++)
    w[i] = ppp_md5_load_le32 (block + i * 4);

  for (i = 0; i < 64; i++)
    {
      u32 f, g, temp;

      if (i < 16)
	{
	  f = (b & c) | ((~b) & d);
	  g = i;
	}
      else if (i < 32)
	{
	  f = (d & b) | ((~d) & c);
	  g = (5U * i + 1U) & 15U;
	}
      else if (i < 48)
	{
	  f = b ^ c ^ d;
	  g = (3U * i + 5U) & 15U;
	}
      else
	{
	  f = c ^ (b | (~d));
	  g = (7U * i) & 15U;
	}

      temp = d;
      d = c;
      c = b;
      b = b + ppp_md5_rotl32 (a + f + k[i] + w[g], s[i]);
      a = temp;
    }

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;

  pppoeclient_mem_zero_explicit (w, sizeof (w));
}

void
ppp_md5_init (ppp_md5_ctx_t *ctx)
{
  ctx->state[0] = 0x67452301U;
  ctx->state[1] = 0xefcdab89U;
  ctx->state[2] = 0x98badcfeU;
  ctx->state[3] = 0x10325476U;
  ctx->byte_count = 0;
  clib_memset (ctx->buffer, 0, sizeof (ctx->buffer));
}

void
ppp_md5_update (ppp_md5_ctx_t *ctx, const u8 *data, uword len)
{
  uword idx;
  uword part_len;
  uword i = 0;

  if (len == 0 || data == 0)
    return;

  idx = (uword) (ctx->byte_count & 63U);
  ctx->byte_count += len;
  part_len = 64U - idx;

  if (len >= part_len)
    {
      if (idx > 0)
	{
	  clib_memcpy (ctx->buffer + idx, data, part_len);
	  ppp_md5_transform (ctx->state, ctx->buffer);
	  i = part_len;
	}

      while (i + 64U <= len)
	{
	  ppp_md5_transform (ctx->state, data + i);
	  i += 64U;
	}

      idx = 0;
    }

  if (i < len)
    clib_memcpy (ctx->buffer + idx, data + i, len - i);
}

void
ppp_md5_final (ppp_md5_ctx_t *ctx, u8 digest[PPP_MD5_DIGEST_LEN])
{
  /* RFC 1321 Section 3.1/3.2 padding: a single 0x80 byte, zero fill up to
   * 56 bytes modulo 64, then the message length in bits as a 64-bit
   * little-endian integer.  The state is wiped after the digest is written
   * so a reused stack context cannot leak secret material. */
  u64 total_bits = ctx->byte_count * 8ULL;
  u8 pad[64];
  u8 len_le[8];
  uword idx = (uword) (ctx->byte_count & 63U);
  uword pad_len = (idx < 56U) ? (56U - idx) : (120U - idx);

  clib_memset (pad, 0, sizeof (pad));
  pad[0] = 0x80;

  ppp_md5_store_le32 (len_le, (u32) (total_bits & 0xffffffffULL));
  ppp_md5_store_le32 (len_le + 4, (u32) (total_bits >> 32));

  ppp_md5_update (ctx, pad, pad_len);
  ppp_md5_update (ctx, len_le, sizeof (len_le));

  ppp_md5_store_le32 (digest + 0, ctx->state[0]);
  ppp_md5_store_le32 (digest + 4, ctx->state[1]);
  ppp_md5_store_le32 (digest + 8, ctx->state[2]);
  ppp_md5_store_le32 (digest + 12, ctx->state[3]);

  pppoeclient_mem_zero_explicit (ctx, sizeof (*ctx));
}

/* CHAP-MD5 response, RFC 1994 Section 4.1: the digest is
 *
 *   MD5(Identifier || secret || challenge)
 *
 * with the identifier first, no length prefixes and no padding between the
 * three fields.  Only the primitive itself is RFC 1321; the caller passes
 * the whole challenge value as received. */
void
ppp_md5_chap_response (u8 id, const u8 *secret, uword secret_len, const u8 *challenge,
		       uword challenge_len, u8 digest[PPP_MD5_DIGEST_LEN])
{
  ppp_md5_ctx_t ctx;

  ppp_md5_init (&ctx);
  ppp_md5_update (&ctx, &id, 1);
  if (secret && secret_len > 0)
    ppp_md5_update (&ctx, secret, secret_len);
  if (challenge && challenge_len > 0)
    ppp_md5_update (&ctx, challenge, challenge_len);
  ppp_md5_final (&ctx, digest);
}
