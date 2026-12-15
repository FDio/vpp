/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* AES-CMAC, RFC 4493 */

#include <vlib/vlib.h>
#include <vnet/plugin/plugin.h>
#include <vnet/crypto/crypto.h>
#include <vppinfra/crypto/aes.h>
#include <native/crypto_native.h>

typedef struct
{
  u8x16 rk[AES_KEY_ROUNDS (AES_KEY_128) + 1];
  u8x16 k1, k2;
} aes_cmac_key_data_t;

typedef struct
{
  u8x16 x;
  u8 pending[16];
  u32 n_pending;
} aes_cmac_ctx_t;

/* multiplication by x in GF(2^128), the subkey derivation of RFC 4493 */
static u8x16
aes_cmac_dbl (u8x16 v)
{
  u8 *b = (u8 *) &v, carry = b[0] >> 7;

  for (int i = 0; i < 15; i++)
    b[i] = (b[i] << 1) | (b[i + 1] >> 7);
  b[15] <<= 1;
  if (carry)
    b[15] ^= 0x87;
  return v;
}

static_always_inline void
aes_cmac_update (aes_cmac_ctx_t *c, const aes_cmac_key_data_t *kd, const u8 *data, u32 len)
{
  while (len)
    {
      u32 n;

      /* the last block is kept, the final step xors it with a subkey */
      if (c->n_pending == 16)
	{
	  c->x = aes_encrypt_block (c->x ^ *(u8x16u *) c->pending, kd->rk, AES_KEY_128);
	  c->n_pending = 0;
	}

      while (c->n_pending == 0 && len > 16)
	{
	  c->x = aes_encrypt_block (c->x ^ *(u8x16u *) data, kd->rk, AES_KEY_128);
	  data += 16;
	  len -= 16;
	}

      n = clib_min (16 - c->n_pending, len);
      clib_memcpy_fast (c->pending + c->n_pending, data, n);
      c->n_pending += n;
      data += n;
      len -= n;
    }
}

static_always_inline u8x16
aes_cmac_final (aes_cmac_ctx_t *c, const aes_cmac_key_data_t *kd)
{
  u8x16 last;

  CLIB_ASSUME (c->n_pending <= 16); /* help older gcc's */
  if (c->n_pending == 16)
    last = *(u8x16u *) c->pending ^ kd->k1;
  else
    {
      c->pending[c->n_pending] = 0x80;
      clib_memset_u8 (c->pending + c->n_pending + 1, 0, 15 - c->n_pending);
      last = *(u8x16u *) c->pending ^ kd->k2;
    }

  return aes_encrypt_block (c->x ^ last, kd->rk, AES_KEY_128);
}

static_always_inline u32
aes_ops_cmac (vnet_crypto_op_t *ops[], u32 n_ops, vnet_crypto_op_chunk_t *chunks)
{
  u32 n_fail = 0;

  for (u32 i = 0; i < n_ops; i++)
    {
      vnet_crypto_op_t *op = ops[i];
      aes_cmac_key_data_t *kd = (aes_cmac_key_data_t *) vnet_crypto_get_simple_key_data (op->ctx);
      aes_cmac_ctx_t c = {};
      u32 sz = op->auth_len ? op->auth_len : 16;
      u8x16 t;

      if (op->flags & VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS)
	{
	  vnet_crypto_op_chunk_t *chp = chunks + op->auth_chunk_index;

	  for (u32 j = 0; j < op->auth_n_chunks; j++, chp++)
	    aes_cmac_update (&c, kd, chp->src, chp->len);
	}
      else
	aes_cmac_update (&c, kd, op->auth_src, op->auth_src_len);

      t = aes_cmac_final (&c, kd);

      if (op->flags & VNET_CRYPTO_OP_FLAG_HMAC_CHECK)
	{
	  if (memcmp (op->auth, &t, sz) != 0)
	    {
	      n_fail++;
	      op->status = VNET_CRYPTO_OP_STATUS_FAIL_BAD_HMAC;
	      continue;
	    }
	}
      else
	clib_memcpy_fast (op->auth, &t, sz);

      op->status = VNET_CRYPTO_OP_STATUS_COMPLETED;
    }

  return n_ops - n_fail;
}

static u32
crypto_native_ops_aes_128_cmac (vnet_crypto_op_t *ops[],
				vnet_crypto_op_chunk_t *chunks __clib_unused, u32 n_ops,
				clib_thread_index_t thread_index __clib_unused)
{
  return aes_ops_cmac (ops, n_ops, 0);
}

static u32
crypto_native_ops_chained_aes_128_cmac (vnet_crypto_op_t *ops[], vnet_crypto_op_chunk_t *chunks,
					u32 n_ops, clib_thread_index_t thread_index __clib_unused)
{
  return aes_ops_cmac (ops, n_ops, chunks);
}

static void
aes_cmac_key_change (vnet_crypto_ctx_t *ctx, vnet_crypto_key_change_args_t *args)
{
  aes_cmac_key_data_t *kd = (aes_cmac_key_data_t *) args->key_data;

  if (args->action != VNET_CRYPTO_KEY_DATA_ADD)
    return;

  aes_key_expand (kd->rk, vnet_crypto_get_auth_key (ctx), AES_KEY_128);
  kd->k1 = aes_cmac_dbl (aes_encrypt_block (u8x16_splat (0), kd->rk, AES_KEY_128));
  kd->k2 = aes_cmac_dbl (kd->k1);
}

/* each variant checks the CPU for the instructions it is built with,
   else all have the same priority and the first one is used */
static int
aes_cmac_probe ()
{
#if defined(__VAES__) && defined(__AVX512F__)
  if (clib_cpu_supports_vaes () && clib_cpu_supports_avx512f ())
    return 50;
#elif defined(__VAES__)
  if (clib_cpu_supports_vaes ())
    return 40;
#elif defined(__AVX512F__)
  if (clib_cpu_supports_avx512f ())
    return 30;
#elif defined(__AVX2__)
  if (clib_cpu_supports_avx2 ())
    return 20;
#elif defined(__AES__)
  if (clib_cpu_supports_aes ())
    return 10;
#elif defined(__aarch64__)
  if (clib_cpu_supports_aarch64_aes ())
    return 10;
#endif
  return -1;
}

VNET_CRYPTO_REGISTER_ALG_GROUP (native_cmac_group) = {
  .probe_fn = aes_cmac_probe,
  .max_key_data_sz = sizeof (aes_cmac_key_data_t),
  .key_change_fn = aes_cmac_key_change,
};

VNET_CRYPTO_REGISTER_ALG (native_aes_128_cmac) = {
  .group = &native_cmac_group,
  .alg_id = VNET_CRYPTO_ALG_AES_128_CMAC,
  .simple = { .hmac_fn = crypto_native_ops_aes_128_cmac, },
  .chained = { .hmac_fn = crypto_native_ops_chained_aes_128_cmac, },
};
