/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2019-2026 Cisco and/or its affiliates.
 */

#ifndef included_vnet_crypto_crypto_h
#define included_vnet_crypto_crypto_h

#include <vlib/vlib.h>
#include <vnet/buffer.h>

typedef struct
{
  u32 cipher_data_len;
  u32 auth_data_len;
  i16 cipher_data_start_off;
  i16 auth_data_start_off;
  i16 iv_off;
  i16 icv_off;
  i16 aad_off;
  u8 aad_len;
  u8 icv_len;
  u8 is_hmac_check : 1;
  u8 is_chained_buffers : 1;
  u8 status; /* vnet_crypto_op_status_t, valid only in frames with failures */
} vnet_crypto_buffer_metadata_t;

STATIC_ASSERT_SIZEOF (vnet_crypto_buffer_metadata_t, 6 * sizeof (u32));

static_always_inline vnet_crypto_buffer_metadata_t *
vnet_crypto_buffer_get_metadata (vlib_buffer_t *b)
{
  return (void *) vnet_buffer2 (b)->unused;
}

static_always_inline u8 *
vnet_crypto_buffer_metadata_get_ptr (vlib_main_t *vm, vlib_buffer_t *b, i16 off)
{
  i16 current_length = b->current_length;

  if (PREDICT_TRUE (off < current_length))
    return vlib_buffer_get_current (b) + off;

  off -= current_length;
  while (b->flags & VLIB_BUFFER_NEXT_PRESENT)
    {
      b = vlib_get_buffer (vm, b->next_buffer);
      current_length = b->current_length;
      if (off < current_length)
	return vlib_buffer_get_current (b) + off;
      off -= current_length;
    }

  ASSERT (off == 0);
  return vlib_buffer_get_tail (b);
}

static_always_inline i16
vnet_crypto_buffer_metadata_pre_data_off (vlib_buffer_t *b)
{
  return -b->current_data - VLIB_BUFFER_PRE_DATA_SIZE;
}

#ifdef VNET_CRYPTO_LOG_MACROS
#define log_debug(f, ...)  vlib_log (VLIB_LOG_LEVEL_DEBUG, crypto_log.class, f, ##__VA_ARGS__)
#define log_notice(f, ...) vlib_log (VLIB_LOG_LEVEL_NOTICE, crypto_log.class, f, ##__VA_ARGS__)
#define log_err(f, ...)	   vlib_log (VLIB_LOG_LEVEL_ERR, crypto_log.class, f, ##__VA_ARGS__)
#endif

/* CRYPTO_ID, PRETTY_NAME, FAMILY, KEY_LEN, BLOCK_LEN */
#define foreach_crypto_cipher_alg_non_ctr                                                          \
  _ (DES_CBC, "des-cbc", DES_CBC, 7, 8)                                                            \
  _ (3DES_CBC, "3des-cbc", TDES_CBC, 24, 8)                                                        \
  _ (AES_128_CBC, "aes-128-cbc", AES_CBC, 16, 16)                                                  \
  _ (AES_192_CBC, "aes-192-cbc", AES_CBC, 24, 16)                                                  \
  _ (AES_256_CBC, "aes-256-cbc", AES_CBC, 32, 16)

#define foreach_crypto_cipher_alg_ctr                                                              \
  _ (AES_128_CTR, "aes-128-ctr", AES_CTR, 16, 16)                                                  \
  _ (AES_192_CTR, "aes-192-ctr", AES_CTR, 24, 16)                                                  \
  _ (AES_256_CTR, "aes-256-ctr", AES_CTR, 32, 16)

/* CRYPTO_ID, PRETTY_NAME, FAMILY, KEY_LEN, BLOCK_LEN */
#define foreach_crypto_aead_alg                                                                    \
  _ (AES_128_GCM, "aes-128-gcm", AES_GCM, 16, 16)                                                  \
  _ (AES_192_GCM, "aes-192-gcm", AES_GCM, 24, 16)                                                  \
  _ (AES_256_GCM, "aes-256-gcm", AES_GCM, 32, 16)                                                  \
  _ (AES_128_NULL_GMAC, "aes-128-null-gmac", AES_NULL_GMAC, 16, 16)                                \
  _ (AES_192_NULL_GMAC, "aes-192-null-gmac", AES_NULL_GMAC, 24, 16)                                \
  _ (AES_256_NULL_GMAC, "aes-256-null-gmac", AES_NULL_GMAC, 32, 16)                                \
  _ (CHACHA20_POLY1305, "chacha20-poly1305", CHACHA20_POLY1305, 32, 64)

#define foreach_crypto_hash_alg                                                                    \
  _ (MD5, "md5", NONE, MD5, 16, 64)                                                                \
  _ (SHA1_160, "sha1-160", NONE, SHA1, 20, 64)                                                     \
  _ (SHA2_224, "sha2-224", NONE, SHA2, 28, 64)                                                     \
  _ (SHA2_256, "sha2-256", NONE, SHA2, 32, 64)                                                     \
  _ (SHA2_384, "sha2-384", NONE, SHA2, 48, 128)                                                    \
  _ (SHA2_512, "sha2-512", NONE, SHA2, 64, 128)

/* CRYPTO_ID, PRETTY_NAME, CIPHER_FAMILY, AUTH_FAMILY, ICV_LEN, BLOCK_LEN */
#define foreach_crypto_hash_fixed_alg                                                              \
  _ (MD5_ICV12, "md5-icv12", NONE, MD5, 12, 64)                                                    \
  _ (SHA1_160_ICV12, "sha1-160-icv12", NONE, SHA1, 12, 64)                                         \
  _ (SHA2_256_ICV12, "sha2-256-icv12", NONE, SHA2, 12, 64)                                         \
  _ (SHA2_256_ICV16, "sha2-256-icv16", NONE, SHA2, 16, 64)                                         \
  _ (SHA2_384_ICV24, "sha2-384-icv24", NONE, SHA2, 24, 128)                                        \
  _ (SHA2_512_ICV32, "sha2-512-icv32", NONE, SHA2, 32, 128)

/* CRYPTO_ID, PRETTY_NAME, AUTH_FAMILY, KEY_LEN, ICV_LEN, BLOCK_LEN */
#define foreach_crypto_cmac_alg _ (AES_128_CMAC, "aes-128-cmac", AES_CMAC, 16, 16, 16)

#define foreach_crypto_op_type                                                                     \
  _ (ENCRYPT, "encrypt")                                                                           \
  _ (DECRYPT, "decrypt")                                                                           \
  _ (HMAC, "hmac")

typedef enum
{
#define _(n, s) VNET_CRYPTO_OP_TYPE_##n,
  foreach_crypto_op_type
#undef _
    VNET_CRYPTO_OP_N_TYPES,
} __clib_packed vnet_crypto_op_type_t;

#define foreach_crypto_op_status                                                                   \
  _ (0, UNPROCESSED, "unprocessed")                                                                \
  _ (1, PENDING, "pending")                                                                        \
  _ (2, WORK_IN_PROGRESS, "work-in-progress")                                                      \
  _ (3, COMPLETED, "completed")                                                                    \
  _ (4, FAIL_NO_HANDLER, "no-handler")                                                             \
  _ (5, FAIL_BAD_HMAC, "bad-hmac")                                                                 \
  _ (6, FAIL_ENGINE_ERR, "engine-error")                                                           \
  _ (7, FAIL_QUEUE_FULL, "queue-full")                                                             \
  _ (8, FAIL_NO_QUEUE, "no-queue")

/** async crypto **/

/*
 * AES_192_GCM aad20, aad28 variants added only because native crypto
 * engine internal macros require symmetry.
 */
/* CRYPTO_ID, PRETTY_NAME, FAMILY, KEY_LEN, ICV_LEN, AAD_LEN, BLOCK_LEN */
#define foreach_crypto_aead_async_alg                                                              \
  _ (AES_128_GCM, "aes-128-gcm-icv16-aad8", AES_GCM, 16, 16, 8, 16)                                \
  _ (AES_128_GCM, "aes-128-gcm-icv16-aad12", AES_GCM, 16, 16, 12, 16)                              \
  _ (AES_128_GCM, "aes-128-gcm-icv16-aad20", AES_GCM, 16, 16, 20, 16)                              \
  _ (AES_128_GCM, "aes-128-gcm-icv16-aad28", AES_GCM, 16, 16, 28, 16)                              \
  _ (AES_192_GCM, "aes-192-gcm-icv16-aad8", AES_GCM, 24, 16, 8, 16)                                \
  _ (AES_192_GCM, "aes-192-gcm-icv16-aad12", AES_GCM, 24, 16, 12, 16)                              \
  _ (AES_192_GCM, "aes-192-gcm-icv16-aad20", AES_GCM, 24, 16, 20, 16)                              \
  _ (AES_192_GCM, "aes-192-gcm-icv16-aad28", AES_GCM, 24, 16, 28, 16)                              \
  _ (AES_256_GCM, "aes-256-gcm-icv16-aad8", AES_GCM, 32, 16, 8, 16)                                \
  _ (AES_256_GCM, "aes-256-gcm-icv16-aad12", AES_GCM, 32, 16, 12, 16)                              \
  _ (AES_256_GCM, "aes-256-gcm-icv16-aad20", AES_GCM, 32, 16, 20, 16)                              \
  _ (AES_256_GCM, "aes-256-gcm-icv16-aad28", AES_GCM, 32, 16, 28, 16)                              \
  _ (AES_128_NULL_GMAC, "aes-128-null-gmac-icv16-aad8", AES_NULL_GMAC, 16, 16, 8, 16)              \
  _ (AES_128_NULL_GMAC, "aes-128-null-gmac-icv16-aad12", AES_NULL_GMAC, 16, 16, 12, 16)            \
  _ (AES_192_NULL_GMAC, "aes-192-null-gmac-icv16-aad8", AES_NULL_GMAC, 24, 16, 8, 16)              \
  _ (AES_192_NULL_GMAC, "aes-192-null-gmac-icv16-aad12", AES_NULL_GMAC, 24, 16, 12, 16)            \
  _ (AES_256_NULL_GMAC, "aes-256-null-gmac-icv16-aad8", AES_NULL_GMAC, 32, 16, 8, 16)              \
  _ (AES_256_NULL_GMAC, "aes-256-null-gmac-icv16-aad12", AES_NULL_GMAC, 32, 16, 12, 16)            \
  _ (CHACHA20_POLY1305, "chacha20-poly1305-icv16-aad8", CHACHA20_POLY1305, 32, 16, 8, 64)          \
  _ (CHACHA20_POLY1305, "chacha20-poly1305-icv16-aad12", CHACHA20_POLY1305, 32, 16, 12, 64)        \
  _ (CHACHA20_POLY1305, "chacha20-poly1305-icv16-aad0", CHACHA20_POLY1305, 32, 16, 0, 64)

/* CRYPTO_ID, AUTH_ID, PRETTY_NAME, CIPHER_FAMILY, AUTH_FAMILY, KEY_LEN, AUTH_LEN, AUTH_KEY_LEN,
   BLOCK_LEN */
#define foreach_crypto_combined_alg_non_ctr                                                        \
  _ (3DES_CBC, MD5, "3des-cbc-md5", TDES_CBC, MD5, 24, 16, 64, 8)                                  \
  _ (AES_128_CBC, MD5, "aes-128-cbc-md5", AES_CBC, MD5, 16, 16, 64, 16)                            \
  _ (AES_192_CBC, MD5, "aes-192-cbc-md5", AES_CBC, MD5, 24, 16, 64, 16)                            \
  _ (AES_256_CBC, MD5, "aes-256-cbc-md5", AES_CBC, MD5, 32, 16, 64, 16)                            \
  _ (3DES_CBC, SHA1_160, "3des-cbc-sha1-160", TDES_CBC, SHA1, 24, 20, 64, 8)                       \
  _ (AES_128_CBC, SHA1_160, "aes-128-cbc-sha1-160", AES_CBC, SHA1, 16, 20, 64, 16)                 \
  _ (AES_192_CBC, SHA1_160, "aes-192-cbc-sha1-160", AES_CBC, SHA1, 24, 20, 64, 16)                 \
  _ (AES_256_CBC, SHA1_160, "aes-256-cbc-sha1-160", AES_CBC, SHA1, 32, 20, 64, 16)                 \
  _ (3DES_CBC, SHA2_224, "3des-cbc-sha2-224", TDES_CBC, SHA2, 24, 28, 64, 8)                       \
  _ (AES_128_CBC, SHA2_224, "aes-128-cbc-sha2-224", AES_CBC, SHA2, 16, 28, 64, 16)                 \
  _ (AES_192_CBC, SHA2_224, "aes-192-cbc-sha2-224", AES_CBC, SHA2, 24, 28, 64, 16)                 \
  _ (AES_256_CBC, SHA2_224, "aes-256-cbc-sha2-224", AES_CBC, SHA2, 32, 28, 64, 16)                 \
  _ (3DES_CBC, SHA2_256, "3des-cbc-sha2-256", TDES_CBC, SHA2, 24, 32, 64, 8)                       \
  _ (AES_128_CBC, SHA2_256, "aes-128-cbc-sha2-256", AES_CBC, SHA2, 16, 32, 64, 16)                 \
  _ (AES_192_CBC, SHA2_256, "aes-192-cbc-sha2-256", AES_CBC, SHA2, 24, 32, 64, 16)                 \
  _ (AES_256_CBC, SHA2_256, "aes-256-cbc-sha2-256", AES_CBC, SHA2, 32, 32, 64, 16)                 \
  _ (3DES_CBC, SHA2_384, "3des-cbc-sha2-384", TDES_CBC, SHA2, 24, 48, 128, 8)                      \
  _ (AES_128_CBC, SHA2_384, "aes-128-cbc-sha2-384", AES_CBC, SHA2, 16, 48, 128, 16)                \
  _ (AES_192_CBC, SHA2_384, "aes-192-cbc-sha2-384", AES_CBC, SHA2, 24, 48, 128, 16)                \
  _ (AES_256_CBC, SHA2_384, "aes-256-cbc-sha2-384", AES_CBC, SHA2, 32, 48, 128, 16)                \
  _ (3DES_CBC, SHA2_512, "3des-cbc-sha2-512", TDES_CBC, SHA2, 24, 64, 128, 8)                      \
  _ (AES_128_CBC, SHA2_512, "aes-128-cbc-sha2-512", AES_CBC, SHA2, 16, 64, 128, 16)                \
  _ (AES_192_CBC, SHA2_512, "aes-192-cbc-sha2-512", AES_CBC, SHA2, 24, 64, 128, 16)                \
  _ (AES_256_CBC, SHA2_512, "aes-256-cbc-sha2-512", AES_CBC, SHA2, 32, 64, 128, 16)

#define foreach_crypto_combined_alg_ctr                                                            \
  _ (AES_128_CTR, SHA1_160, "aes-128-ctr-sha1-160", AES_CTR, SHA1, 16, 20, 64, 16)                 \
  _ (AES_192_CTR, SHA1_160, "aes-192-ctr-sha1-160", AES_CTR, SHA1, 24, 20, 64, 16)                 \
  _ (AES_256_CTR, SHA1_160, "aes-256-ctr-sha1-160", AES_CTR, SHA1, 32, 20, 64, 16)                 \
  _ (AES_128_CTR, SHA2_256, "aes-128-ctr-sha2-256", AES_CTR, SHA2, 16, 32, 64, 16)                 \
  _ (AES_192_CTR, SHA2_256, "aes-192-ctr-sha2-256", AES_CTR, SHA2, 24, 32, 64, 16)                 \
  _ (AES_256_CTR, SHA2_256, "aes-256-ctr-sha2-256", AES_CTR, SHA2, 32, 32, 64, 16)                 \
  _ (AES_128_CTR, SHA2_384, "aes-128-ctr-sha2-384", AES_CTR, SHA2, 16, 48, 128, 16)                \
  _ (AES_192_CTR, SHA2_384, "aes-192-ctr-sha2-384", AES_CTR, SHA2, 24, 48, 128, 16)                \
  _ (AES_256_CTR, SHA2_384, "aes-256-ctr-sha2-384", AES_CTR, SHA2, 32, 48, 128, 16)                \
  _ (AES_128_CTR, SHA2_512, "aes-128-ctr-sha2-512", AES_CTR, SHA2, 16, 64, 128, 16)                \
  _ (AES_192_CTR, SHA2_512, "aes-192-ctr-sha2-512", AES_CTR, SHA2, 24, 64, 128, 16)                \
  _ (AES_256_CTR, SHA2_512, "aes-256-ctr-sha2-512", AES_CTR, SHA2, 32, 64, 128, 16)

#define foreach_crypto_combined_alg                                                                \
  foreach_crypto_combined_alg_non_ctr foreach_crypto_combined_alg_ctr

/* CRYPTO_ID, AUTH_ID, PRETTY_NAME, CIPHER_FAMILY, AUTH_FAMILY, KEY_LEN, AUTH_LEN, AUTH_KEY_LEN,
   BLOCK_LEN */
#define foreach_crypto_combined_fixed_alg_non_ctr                                                  \
  _ (3DES_CBC, MD5, "3des-cbc-md5-icv12", TDES_CBC, MD5, 24, 12, 64, 8)                            \
  _ (AES_128_CBC, MD5, "aes-128-cbc-md5-icv12", AES_CBC, MD5, 16, 12, 64, 16)                      \
  _ (AES_192_CBC, MD5, "aes-192-cbc-md5-icv12", AES_CBC, MD5, 24, 12, 64, 16)                      \
  _ (AES_256_CBC, MD5, "aes-256-cbc-md5-icv12", AES_CBC, MD5, 32, 12, 64, 16)                      \
  _ (3DES_CBC, SHA1_160, "3des-cbc-sha1-160-icv12", TDES_CBC, SHA1, 24, 12, 64, 8)                 \
  _ (AES_128_CBC, SHA1_160, "aes-128-cbc-sha1-160-icv12", AES_CBC, SHA1, 16, 12, 64, 16)           \
  _ (AES_192_CBC, SHA1_160, "aes-192-cbc-sha1-160-icv12", AES_CBC, SHA1, 24, 12, 64, 16)           \
  _ (AES_256_CBC, SHA1_160, "aes-256-cbc-sha1-160-icv12", AES_CBC, SHA1, 32, 12, 64, 16)           \
  _ (3DES_CBC, SHA2_224, "3des-cbc-sha2-224-icv14", TDES_CBC, SHA2, 24, 14, 64, 8)                 \
  _ (AES_128_CBC, SHA2_224, "aes-128-cbc-sha2-224-icv14", AES_CBC, SHA2, 16, 14, 64, 16)           \
  _ (AES_192_CBC, SHA2_224, "aes-192-cbc-sha2-224-icv14", AES_CBC, SHA2, 24, 14, 64, 16)           \
  _ (AES_256_CBC, SHA2_224, "aes-256-cbc-sha2-224-icv14", AES_CBC, SHA2, 32, 14, 64, 16)           \
  _ (3DES_CBC, SHA2_256, "3des-cbc-sha2-256-icv12", TDES_CBC, SHA2, 24, 12, 64, 8)                 \
  _ (AES_128_CBC, SHA2_256, "aes-128-cbc-sha2-256-icv12", AES_CBC, SHA2, 16, 12, 64, 16)           \
  _ (AES_192_CBC, SHA2_256, "aes-192-cbc-sha2-256-icv12", AES_CBC, SHA2, 24, 12, 64, 16)           \
  _ (AES_256_CBC, SHA2_256, "aes-256-cbc-sha2-256-icv12", AES_CBC, SHA2, 32, 12, 64, 16)           \
  _ (3DES_CBC, SHA2_256, "3des-cbc-sha2-256-icv16", TDES_CBC, SHA2, 24, 16, 64, 8)                 \
  _ (AES_128_CBC, SHA2_256, "aes-128-cbc-sha2-256-icv16", AES_CBC, SHA2, 16, 16, 64, 16)           \
  _ (AES_192_CBC, SHA2_256, "aes-192-cbc-sha2-256-icv16", AES_CBC, SHA2, 24, 16, 64, 16)           \
  _ (AES_256_CBC, SHA2_256, "aes-256-cbc-sha2-256-icv16", AES_CBC, SHA2, 32, 16, 64, 16)           \
  _ (3DES_CBC, SHA2_384, "3des-cbc-sha2-384-icv24", TDES_CBC, SHA2, 24, 24, 128, 8)                \
  _ (AES_128_CBC, SHA2_384, "aes-128-cbc-sha2-384-icv24", AES_CBC, SHA2, 16, 24, 128, 16)          \
  _ (AES_192_CBC, SHA2_384, "aes-192-cbc-sha2-384-icv24", AES_CBC, SHA2, 24, 24, 128, 16)          \
  _ (AES_256_CBC, SHA2_384, "aes-256-cbc-sha2-384-icv24", AES_CBC, SHA2, 32, 24, 128, 16)          \
  _ (3DES_CBC, SHA2_512, "3des-cbc-sha2-512-icv32", TDES_CBC, SHA2, 24, 32, 128, 8)                \
  _ (AES_128_CBC, SHA2_512, "aes-128-cbc-sha2-512-icv32", AES_CBC, SHA2, 16, 32, 128, 16)          \
  _ (AES_192_CBC, SHA2_512, "aes-192-cbc-sha2-512-icv32", AES_CBC, SHA2, 24, 32, 128, 16)          \
  _ (AES_256_CBC, SHA2_512, "aes-256-cbc-sha2-512-icv32", AES_CBC, SHA2, 32, 32, 128, 16)

#define foreach_crypto_combined_fixed_alg_ctr                                                      \
  _ (AES_128_CTR, SHA1_160, "aes-128-ctr-sha1-160-icv12", AES_CTR, SHA1, 16, 12, 64, 16)           \
  _ (AES_192_CTR, SHA1_160, "aes-192-ctr-sha1-160-icv12", AES_CTR, SHA1, 24, 12, 64, 16)           \
  _ (AES_256_CTR, SHA1_160, "aes-256-ctr-sha1-160-icv12", AES_CTR, SHA1, 32, 12, 64, 16)           \
  _ (AES_128_CTR, SHA2_256, "aes-128-ctr-sha2-256-icv12", AES_CTR, SHA2, 16, 12, 64, 16)           \
  _ (AES_192_CTR, SHA2_256, "aes-192-ctr-sha2-256-icv12", AES_CTR, SHA2, 24, 12, 64, 16)           \
  _ (AES_256_CTR, SHA2_256, "aes-256-ctr-sha2-256-icv12", AES_CTR, SHA2, 32, 12, 64, 16)           \
  _ (AES_128_CTR, SHA2_256, "aes-128-ctr-sha2-256-icv16", AES_CTR, SHA2, 16, 16, 64, 16)           \
  _ (AES_192_CTR, SHA2_256, "aes-192-ctr-sha2-256-icv16", AES_CTR, SHA2, 24, 16, 64, 16)           \
  _ (AES_256_CTR, SHA2_256, "aes-256-ctr-sha2-256-icv16", AES_CTR, SHA2, 32, 16, 64, 16)           \
  _ (AES_128_CTR, SHA2_384, "aes-128-ctr-sha2-384-icv24", AES_CTR, SHA2, 16, 24, 128, 16)          \
  _ (AES_192_CTR, SHA2_384, "aes-192-ctr-sha2-384-icv24", AES_CTR, SHA2, 24, 24, 128, 16)          \
  _ (AES_256_CTR, SHA2_384, "aes-256-ctr-sha2-384-icv24", AES_CTR, SHA2, 32, 24, 128, 16)          \
  _ (AES_128_CTR, SHA2_512, "aes-128-ctr-sha2-512-icv32", AES_CTR, SHA2, 16, 32, 128, 16)          \
  _ (AES_192_CTR, SHA2_512, "aes-192-ctr-sha2-512-icv32", AES_CTR, SHA2, 24, 32, 128, 16)          \
  _ (AES_256_CTR, SHA2_512, "aes-256-ctr-sha2-512-icv32", AES_CTR, SHA2, 32, 32, 128, 16)

#define foreach_crypto_combined_fixed_alg                                                          \
  foreach_crypto_combined_fixed_alg_non_ctr foreach_crypto_combined_fixed_alg_ctr

#define foreach_crypto_alg_family                                                                  \
  _ (DES_CBC, "des-cbc")                                                                           \
  _ (TDES_CBC, "3des-cbc")                                                                         \
  _ (AES_CBC, "aes-cbc")                                                                           \
  _ (AES_CTR, "aes-ctr")                                                                           \
  _ (AES_GCM, "aes-gcm")                                                                           \
  _ (AES_NULL_GMAC, "aes-null-gmac")                                                               \
  _ (CHACHA20_POLY1305, "chacha20-poly1305")                                                       \
  _ (AES_CMAC, "aes-cmac")                                                                         \
  _ (MD5, "md5")                                                                                   \
  _ (SHA1, "sha-1")                                                                                \
  _ (SHA2, "sha-2")

typedef enum
{
#define _(v, n, s) VNET_CRYPTO_OP_STATUS_##n = (v),
  foreach_crypto_op_status
#undef _
    VNET_CRYPTO_OP_N_STATUS,
} __clib_packed vnet_crypto_op_status_t;

#define foreach_crypto_handler_type                                                                \
  _ (SIMPLE, "simple")                                                                             \
  _ (CHAINED, "chained")                                                                           \
  _ (ASYNC, "async")

typedef enum
{
#define _(n, s) VNET_CRYPTO_HANDLER_TYPE_##n,
  foreach_crypto_handler_type
#undef _
    VNET_CRYPTO_HANDLER_N_TYPES

} __clib_packed vnet_crypto_handler_type_t;

typedef enum
{
  VNET_CRYPTO_ALG_NONE = 0,
#define _(n, s, f, k, b) VNET_CRYPTO_ALG_##n,
  foreach_crypto_cipher_alg_non_ctr foreach_crypto_cipher_alg_ctr
#undef _
#define _(n, s, f, k, b) VNET_CRYPTO_ALG_##n,
    foreach_crypto_aead_alg
#undef _
#define _(n, s, cf, inf, d, b) VNET_CRYPTO_ALG_##n,
      foreach_crypto_hash_alg
#undef _
#define _(n, s, cf, inf, d, b) VNET_CRYPTO_ALG_##n,
	foreach_crypto_hash_fixed_alg
#undef _
#define _(n, s, f, k, d, b) VNET_CRYPTO_ALG_##n,
	  foreach_crypto_cmac_alg
#undef _
#define _(n, s, f, k, t, a, b) VNET_CRYPTO_ALG_##n##_ICV##t##_AAD##a,
	    foreach_crypto_aead_async_alg
#undef _
#define _(c, h, s, cf, inf, k, d, ak, b) VNET_CRYPTO_ALG_##c##_##h,
	      foreach_crypto_combined_alg
#undef _
#define _(c, h, s, cf, inf, k, d, ak, b) VNET_CRYPTO_ALG_##c##_##h##_ICV##d,
		foreach_crypto_combined_fixed_alg
#undef _
		  VNET_CRYPTO_N_ALGS,
} __clib_packed vnet_crypto_alg_t;

/* scalar data of frames to crypto-enq */
typedef struct
{
  u16 next_node_index;
  vnet_crypto_op_type_t op_type;
} vnet_crypto_enq_scalar_data_t;

/* scalar data of frames to engine enqueue nodes and to consumer nodes */
typedef struct
{
  u16 next_node_index;
  vnet_crypto_op_type_t op_type;
  vnet_crypto_alg_t alg;
  u32 unused;
  vlib_frame_bitmap_t failed_bitmap; /* failed elements, their status is in the buffer metadata */
} vnet_crypto_frame_scalar_data_t;
STATIC_ASSERT_SIZEOF (vnet_crypto_frame_scalar_data_t, 8 + sizeof (vlib_frame_bitmap_t));

static_always_inline u32
vnet_crypto_frame_n_failures (vnet_crypto_frame_scalar_data_t *sd)
{
  return vlib_frame_bitmap_count_set_bits (sd->failed_bitmap);
}

/* producers hand buffers and their ctxs over to crypto-enq */
static_always_inline void
vnet_crypto_enqueue_to_crypto_enq (vlib_main_t *vm, vlib_node_runtime_t *node, u32 *buffers,
				   u64 *ctxs, u16 next_index, u32 count,
				   vnet_crypto_enq_scalar_data_t *scalar_data)
{
  vlib_buffer_enqueue_to_single_next_with_aux64_and_scalar_size (
    vm, node, buffers, ctxs, scalar_data, sizeof (*scalar_data), next_index, count);
}

static_always_inline void
vlib_buffer_enqueue_to_single_next_with_aux64_and_scalar (
  vlib_main_t *vm, vlib_node_runtime_t *node, u32 *buffers, u64 *aux_data, u16 next_index,
  u32 count, vnet_crypto_frame_scalar_data_t *scalar_data)
{
  vlib_buffer_enqueue_to_single_next_with_aux64_and_scalar_size (
    vm, node, buffers, aux_data, scalar_data, sizeof (*scalar_data), next_index, count);
}

static_always_inline void
vnet_crypto_buffers_set_status (vlib_main_t *vm, u32 *bi, u32 n, vnet_crypto_op_status_t status)
{
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;

  vlib_get_buffers (vm, bi, bufs, n);

  for (; n >= 16; n -= 8, b += 8)
    {
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[8]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[9]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[10]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[11]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[12]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[13]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[14]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[15]));

      vnet_crypto_buffer_get_metadata (b[0])->status = status;
      vnet_crypto_buffer_get_metadata (b[1])->status = status;
      vnet_crypto_buffer_get_metadata (b[2])->status = status;
      vnet_crypto_buffer_get_metadata (b[3])->status = status;
      vnet_crypto_buffer_get_metadata (b[4])->status = status;
      vnet_crypto_buffer_get_metadata (b[5])->status = status;
      vnet_crypto_buffer_get_metadata (b[6])->status = status;
      vnet_crypto_buffer_get_metadata (b[7])->status = status;
    }

  for (u32 i = 0; i < n; i++)
    vnet_crypto_buffer_get_metadata (b[i])->status = status;
}

/* status of each buffer from the status vector */
static_always_inline void
vnet_crypto_buffers_set_statuses (vlib_main_t *vm, u32 *bi, u32 n, vnet_crypto_op_status_t *sv)
{
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;

  vlib_get_buffers (vm, bi, bufs, n);

  for (; n >= 16; n -= 8, b += 8, sv += 8)
    {
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[8]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[9]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[10]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[11]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[12]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[13]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[14]));
      clib_prefetch_store (vnet_crypto_buffer_get_metadata (b[15]));

      vnet_crypto_buffer_get_metadata (b[0])->status = sv[0];
      vnet_crypto_buffer_get_metadata (b[1])->status = sv[1];
      vnet_crypto_buffer_get_metadata (b[2])->status = sv[2];
      vnet_crypto_buffer_get_metadata (b[3])->status = sv[3];
      vnet_crypto_buffer_get_metadata (b[4])->status = sv[4];
      vnet_crypto_buffer_get_metadata (b[5])->status = sv[5];
      vnet_crypto_buffer_get_metadata (b[6])->status = sv[6];
      vnet_crypto_buffer_get_metadata (b[7])->status = sv[7];
    }

  for (u32 i = 0; i < n; i++)
    vnet_crypto_buffer_get_metadata (b[i])->status = sv[i];
}

/* sets the status of each element of a completed frame and marks the failed ones */
static_always_inline void
vnet_crypto_frame_set_statuses (vlib_main_t *vm, vlib_frame_t *f, vnet_crypto_op_status_t *sv)
{
  vnet_crypto_frame_scalar_data_t *sd = vlib_frame_scalar_args (f);

  vnet_crypto_buffers_set_statuses (vm, vlib_frame_vector_args (f), f->n_vectors, sv);
  for (u32 i = 0; i < f->n_vectors; i++)
    if (sv[i] != VNET_CRYPTO_OP_STATUS_COMPLETED)
      vlib_frame_bitmap_set_bit_at_index (sd->failed_bitmap, i);
}

/* hands a frame owned by a sibling of crypto-async over to its consumer node, status is
 * VNET_CRYPTO_OP_STATUS_COMPLETED for good frames, otherwise it is set in every buffer, returns
 * the number of buffers */
static_always_inline u32
vnet_crypto_frame_to_consumer (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *f,
			       vnet_crypto_op_status_t status)
{
  vnet_crypto_frame_scalar_data_t *sd = vlib_frame_scalar_args (f);
  u32 *bi = vlib_frame_vector_args (f), n = f->n_vectors;

  if (PREDICT_FALSE (status != VNET_CRYPTO_OP_STATUS_COMPLETED))
    {
      vnet_crypto_buffers_set_status (vm, bi, n, status);
      vlib_frame_bitmap_init (sd->failed_bitmap, n);
    }

  if (PREDICT_FALSE (vm->trace_main.trace_enable))
    for (u32 i = 0; i < n; i++)
      if (vlib_get_buffer (vm, bi[i])->flags & VLIB_BUFFER_IS_TRACED)
	{
	  f->frame_flags |= VLIB_FRAME_TRACE;
	  break;
	}

  f->frame_flags |= VLIB_FRAME_FREE_AFTER_DISPATCH;
  vlib_put_frame_to_node (vm, vlib_get_node (vm, node->node_index)->next_nodes[sd->next_node_index],
			  f);
  return n;
}

typedef enum
{
  VNET_CRYPTO_ALG_FAMILY_NONE = 0,
#define _(n, s) VNET_CRYPTO_ALG_FAMILY_##n,
  foreach_crypto_alg_family
#undef _
    VNET_CRYPTO_N_ALG_FAMILIES,
} __clib_packed vnet_crypto_alg_family_t;

typedef u8 vnet_crypto_engine_id_t;

#define VNET_CRYPTO_ENGINE_ID_NONE    ((vnet_crypto_engine_id_t) 0)
#define VNET_CRYPTO_ENGINE_ID_INVALID ((vnet_crypto_engine_id_t) ~0)

typedef struct
{
  u32 index;
  u16 cipher_key_sz;
  u16 auth_key_sz;
  u16 auth_key_offset;
  u16 cipher_key_offset;
  u16 key_data_offset[VNET_CRYPTO_HANDLER_N_TYPES];
  u16 key_data_stride[VNET_CRYPTO_HANDLER_N_TYPES];
  u16 total_data_sz;
  vnet_crypto_engine_id_t engine_index[VNET_CRYPTO_HANDLER_N_TYPES];
  void *handlers[VNET_CRYPTO_OP_N_TYPES][VNET_CRYPTO_HANDLER_N_TYPES];
  vnet_crypto_alg_t alg : 8;
  u8 indirect_auth_key : 1;
  u8 pending_destroy : 1;
  u8 _data[] __clib_aligned (64);
} __clib_aligned (64)
vnet_crypto_ctx_t;

typedef struct
{
  u16 cipher_key_len;
  u16 auth_key_len;
  u16 key_data_offset[VNET_CRYPTO_HANDLER_N_TYPES];
  u16 key_data_size[VNET_CRYPTO_HANDLER_N_TYPES];
  u16 total_key_data_size;
} vnet_crypto_ctx_layout_t;

static_always_inline const u8 *
vnet_crypto_get_cipher_key (const vnet_crypto_ctx_t *ctx)
{
  return ctx->_data + ctx->cipher_key_offset;
}

static_always_inline const u8 *
vnet_crypto_get_auth_key (const vnet_crypto_ctx_t *ctx)
{
  if (ctx->indirect_auth_key)
    return *(u8 *const *) (ctx->_data + ctx->auth_key_offset);
  return ctx->_data + ctx->auth_key_offset;
}

typedef struct vnet_crypto_alg_data_t_ vnet_crypto_alg_data_t;
typedef enum
{
  VNET_CRYPTO_ALG_T_NONE = 0,
  VNET_CRYPTO_ALG_T_AEAD,
  VNET_CRYPTO_ALG_T_AUTH,
  VNET_CRYPTO_ALG_T_CIPHER,
  VNET_CRYPTO_ALG_T_COMBINED,
} __clib_packed vnet_crypto_alg_type_t;

typedef struct
{
  u8 *src;
  u8 *dst;
  u32 len;
} vnet_crypto_op_chunk_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 user_data;
  union
  {
    u32 len;

    /* valid if VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS is set */
    u16 n_chunks;
  };
  union
  {
    struct
    {
      u8 *src;
      u8 *dst;
    };

    /* valid if VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS is set */
    struct
    {
      u32 chunk_index;
      u32 auth_chunk_index;
    };
  };

  vnet_crypto_ctx_t *ctx;
  u8 *iv;

  union
  {
    u8 *auth_src;
    u8 *aad;
  };

  u8 *auth;
  union
  {
    u16 auth_src_len;
    u16 auth_n_chunks;
    u16 aad_len;
  };

  vnet_crypto_op_type_t type;
  u8 status : 4;
  u8 flags : 4;
#define VNET_CRYPTO_OP_FLAG_HMAC_CHECK	    (1 << 0)
#define VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS (1 << 1)

  u8 auth_len;
} vnet_crypto_op_t;

STATIC_ASSERT_SIZEOF (vnet_crypto_op_t, CLIB_CACHE_LINE_BYTES);

static_always_inline vnet_crypto_engine_id_t
vnet_crypto_ctx_get_engine (vnet_crypto_ctx_t *ctx, vnet_crypto_handler_type_t t)
{
  return ctx->engine_index[t];
}

typedef u32 (vnet_crypto_sync_op_fn_t) (vnet_crypto_op_t *ops[], vnet_crypto_op_chunk_t *chunks,
					u32 n_ops, clib_thread_index_t thread_index);
typedef u8 *vnet_crypto_key_data_t __clib_aligned (64);
typedef u8 *vnet_crypto_thread_key_data_t __clib_aligned (16);

typedef enum
{
  VNET_CRYPTO_KEY_UNKNOWN_ACTION = 0,
  VNET_CRYPTO_KEY_DATA_ADD,
  VNET_CRYPTO_KEY_DATA_REMOVE,
  VNET_CRYPTO_THREAD_KEY_DATA_ADD,
  VNET_CRYPTO_THREAD_KEY_DATA_REMOVE,
} __clib_packed vnet_crypto_key_action_t;

typedef struct
{
  vnet_crypto_handler_type_t handler_type;
  vnet_crypto_key_action_t action;
  clib_thread_index_t thread_index;
  union
  {
    vnet_crypto_key_data_t key_data;
    vnet_crypto_thread_key_data_t thread_key_data;
  };
} vnet_crypto_key_change_args_t;

typedef void (vnet_crypto_key_change_fn_t) (vnet_crypto_ctx_t *ctx,
					    vnet_crypto_key_change_args_t *args);

typedef struct vnet_crypto_alg_data_t_
{
  char *name;
  u16 cipher_key_len;
  u16 auth_key_len;
  u8 block_len;
  u8 op_type_mask;
  vnet_crypto_alg_type_t alg_type;
  vnet_crypto_alg_family_t cipher_family;
  vnet_crypto_alg_family_t auth_family;
  u8 aad_len;
  u8 auth_len;
  u8 variable_aad_len : 1;
  u8 variable_auth_key_len : 1;
  vnet_crypto_key_change_fn_t *key_change_fn[VNET_CRYPTO_HANDLER_N_TYPES];
  u16 key_data_sz[VNET_CRYPTO_HANDLER_N_TYPES];
  vnet_crypto_engine_id_t key_fn_engine[VNET_CRYPTO_HANDLER_N_TYPES];
} vnet_crypto_alg_data_t;

#include <vnet/crypto/hash.h>

__clib_export vnet_crypto_engine_id_t vnet_crypto_register_engine (vlib_main_t *vm, char *name,
								   int prio, char *desc);
__clib_export vnet_crypto_engine_id_t vnet_crypto_get_engine_index_by_name (const char *fmt, ...)
  __clib_format_fn (1);

__clib_export int
vnet_crypto_register_key_change_handler (vlib_main_t *vm, vnet_crypto_engine_id_t engine,
					 vnet_crypto_key_change_fn_t *key_change_fn,
					 u16 key_data_sz);

/* reserve async key data for engines registered after the ctx layout is set */
__clib_export int vnet_crypto_reserve_async_key_data (u16 key_data_sz);

/* crypto-enq and engine enqueue and dequeue nodes are its siblings, consumers are its next nodes */
extern vlib_node_registration_t crypto_async_node;

/** async crypto register functions */
__clib_export u32 vnet_crypto_register_post_node (vlib_main_t *vm, char *post_node_name);

/* async engines take frames in per algorithm enqueue nodes and complete them in one dequeue node */
__clib_export void vnet_crypto_register_engine_deq_node (vlib_main_t *vm,
							 vnet_crypto_engine_id_t engine,
							 u32 deq_node_index);
__clib_export void vnet_crypto_register_async_alg (vlib_main_t *vm, vnet_crypto_engine_id_t engine,
						   vnet_crypto_alg_t alg,
						   vnet_crypto_op_type_t type, u32 enq_node_index);
__clib_export void vnet_crypto_unregister_async_alg (vlib_main_t *vm,
						     vnet_crypto_engine_id_t engine,
						     vnet_crypto_alg_t alg,
						     vnet_crypto_op_type_t type);

typedef struct
{
  void *handlers[VNET_CRYPTO_HANDLER_N_TYPES];
  u32 enq_node_index; /* async */
  u16 enq_next_index; /* crypto-enq next index of enq_node_index */
} vnet_crypto_engine_op_t;

typedef struct
{
  void *handlers[2];
} vnet_crypto_engine_hash_op_t;

struct vnet_crypto_engine_registration;
typedef struct vnet_crypto_engine_registration vnet_crypto_engine_registration_t;

typedef struct
{
  char *name;
  char *desc;
  int priority;
  vnet_crypto_engine_op_t ops[VNET_CRYPTO_N_ALGS][VNET_CRYPTO_OP_N_TYPES];
  vnet_crypto_engine_hash_op_t hash_ops[VNET_CRYPTO_N_HASH_ALGS];
  vnet_crypto_key_change_fn_t *key_change_fn[VNET_CRYPTO_HANDLER_N_TYPES][VNET_CRYPTO_N_ALGS];
  u16 key_data_sz[VNET_CRYPTO_HANDLER_N_TYPES][VNET_CRYPTO_N_ALGS];
  u8 key_data_per_thread[VNET_CRYPTO_HANDLER_N_TYPES][VNET_CRYPTO_N_ALGS];
  vnet_crypto_key_change_fn_t *async_key_change_fn;
  u16 async_key_data_sz;
  u32 deq_node_index;
} vnet_crypto_engine_t;


typedef struct
{
  char *name;
  u8 is_disabled;
  u8 is_enabled;
} vnet_crypto_config_t;

typedef struct
{
  vnet_crypto_ctx_t **ctxs;
  u8 ctx_pool_lock;
  vnet_crypto_engine_t *engines;
  /* configs and hash by name */
  vnet_crypto_config_t *configs;
  uword *config_index_by_name;
  uword *engine_index_by_name;
  uword *alg_index_by_name;
  vnet_crypto_engine_registration_t *engine_registrations;
  u8 *engine_supports_alg[VNET_CRYPTO_N_ALGS][VNET_CRYPTO_HANDLER_N_TYPES];
  u8 *hash_engine_supports_alg[VNET_CRYPTO_N_HASH_ALGS][2];
  vnet_crypto_engine_id_t active_engine_index[VNET_CRYPTO_N_ALGS][VNET_CRYPTO_HANDLER_N_TYPES];
  vnet_crypto_ctx_layout_t ctx_layout[VNET_CRYPTO_N_ALGS];
  u8 layout_initialized;
  u16 async_key_data_reserved;
  vnet_crypto_alg_data_t algs[VNET_CRYPTO_N_ALGS];
  vnet_crypto_hash_alg_data_t hash_algs[VNET_CRYPTO_N_HASH_ALGS];
  vnet_crypto_engine_id_t active_op_engine_index[VNET_CRYPTO_N_ALGS][VNET_CRYPTO_OP_N_TYPES]
						[VNET_CRYPTO_HANDLER_N_TYPES];
  vnet_crypto_engine_id_t active_hash_engine_index[VNET_CRYPTO_N_HASH_ALGS][2];
  vnet_crypto_engine_id_t async_selected_engine_index[VNET_CRYPTO_N_ALGS];
  u8 default_disabled;
} vnet_crypto_main_t;

__clib_export extern vnet_crypto_main_t crypto_main;

void vnet_crypto_register_key_handler_for_alg (vnet_crypto_engine_id_t engine,
					       vnet_crypto_alg_t alg, vnet_crypto_handler_type_t t,
					       vnet_crypto_key_change_fn_t *key_change_fn,
					       u16 key_data_sz, u8 key_data_per_thread);
void vnet_crypto_async_engine_update (vnet_crypto_alg_t alg);

__clib_export u32 vnet_crypto_process_ops (vlib_main_t *vm, vnet_crypto_op_t ops[],
					   vnet_crypto_op_chunk_t *chunks, u32 n_ops);
typedef struct
{
  char *handler_name;
  char *engine;
  u8 set_simple : 1;
  u8 set_chained : 1;
  u8 set_async : 1;
} vnet_crypto_set_handlers_args_t;

int vnet_crypto_set_handlers (vnet_crypto_set_handlers_args_t *);

__clib_export vnet_crypto_ctx_t *vnet_crypto_ctx_create (vnet_crypto_alg_t alg);
__clib_export int vnet_crypto_ctx_set_cipher_key (vnet_crypto_ctx_t *ctx, const u8 *cipher_key,
						  u16 cipher_key_len);
__clib_export int vnet_crypto_ctx_set_auth_key (vnet_crypto_ctx_t *ctx, const u8 *auth_key,
						u16 auth_key_len);
__clib_export void vnet_crypto_ctx_destroy (vlib_main_t *vm, vnet_crypto_ctx_t *ctx);
__clib_export void vnet_crypto_ctx_set_engine (vnet_crypto_ctx_t *ctx, vnet_crypto_handler_type_t t,
					       vnet_crypto_engine_id_t engine);
void vnet_crypto_ctx_set_default_engine (vnet_crypto_ctx_t *ctx, vnet_crypto_handler_type_t t);

__clib_export format_function_t format_vnet_crypto_alg __clib_va_args ("int");
__clib_export format_function_t format_vnet_crypto_engine __clib_va_args ("int");
__clib_export format_function_t format_crypto_op_type_short __clib_va_args ("int");
__clib_export format_function_t format_vnet_crypto_op_type __clib_va_args ("int");
__clib_export format_function_t format_vnet_crypto_op_status __clib_va_args ("int");
__clib_export unformat_function_t unformat_vnet_crypto_alg __clib_va_args ("vnet_crypto_alg_t *");
__clib_export
  unformat_function_t unformat_vnet_crypto_engine __clib_va_args ("vnet_crypto_engine_id_t *");

static_always_inline int
vnet_crypto_alg_has_op_type (vnet_crypto_alg_t alg, vnet_crypto_op_type_t type)
{
  ASSERT (alg < VNET_CRYPTO_N_ALGS);
  ASSERT (type < VNET_CRYPTO_OP_N_TYPES);

  return crypto_main.algs[alg].op_type_mask & (1 << type);
}

static_always_inline void
vnet_crypto_op_init (vnet_crypto_ctx_t *ctx, vnet_crypto_op_t *op)
{
  if (CLIB_DEBUG > 0)
    clib_memset (op, 0xfe, sizeof (*op));
  op->status = VNET_CRYPTO_OP_STATUS_UNPROCESSED;
  op->flags = 0;
  op->ctx = ctx;
  op->n_chunks = 0;
}

static_always_inline vnet_crypto_key_data_t
vnet_crypto_get_key_data (vnet_crypto_ctx_t *ctx, vnet_crypto_handler_type_t t,
			  uword per_thread_offset)
{
  u16 key_data_offset = ctx->key_data_offset[t];
  vnet_crypto_key_data_t key_data;

  key_data = ctx->_data + key_data_offset + per_thread_offset;
  if (per_thread_offset == 0)
    ASSERT ((pointer_to_uword (key_data) & (__alignof__ (vnet_crypto_key_data_t) - 1)) == 0);
  return key_data;
}

static_always_inline vnet_crypto_key_data_t
vnet_crypto_get_simple_key_data (vnet_crypto_ctx_t *ctx)
{
  return vnet_crypto_get_key_data (ctx, VNET_CRYPTO_HANDLER_TYPE_SIMPLE, 0);
}

static_always_inline vnet_crypto_key_data_t
vnet_crypto_get_chained_key_data (vnet_crypto_ctx_t *ctx)
{
  return vnet_crypto_get_key_data (ctx, VNET_CRYPTO_HANDLER_TYPE_CHAINED, 0);
}

static_always_inline vnet_crypto_thread_key_data_t
vnet_crypto_get_key_data_for_thread (vnet_crypto_ctx_t *ctx, vnet_crypto_handler_type_t t,
				     clib_thread_index_t thread_index)
{
  uword key_data_offset;
  vnet_crypto_thread_key_data_t key_data;

  ASSERT (ctx->key_data_stride[t] != 0);
  key_data_offset = (uword) thread_index * ctx->key_data_stride[t];
  key_data = vnet_crypto_get_key_data (ctx, t, key_data_offset);

  ASSERT ((pointer_to_uword (key_data) & (__alignof__ (vnet_crypto_thread_key_data_t) - 1)) == 0);
  return key_data;
}

static_always_inline vnet_crypto_thread_key_data_t
vnet_crypto_get_simple_key_data_for_thread (vnet_crypto_ctx_t *ctx,
					    clib_thread_index_t thread_index)
{
  return vnet_crypto_get_key_data_for_thread (ctx, VNET_CRYPTO_HANDLER_TYPE_SIMPLE, thread_index);
}

static_always_inline vnet_crypto_thread_key_data_t
vnet_crypto_get_chained_key_data_for_thread (vnet_crypto_ctx_t *ctx,
					     clib_thread_index_t thread_index)
{
  return vnet_crypto_get_key_data_for_thread (ctx, VNET_CRYPTO_HANDLER_TYPE_CHAINED, thread_index);
}

static_always_inline vnet_crypto_thread_key_data_t
vnet_crypto_get_async_key_data_for_thread (vnet_crypto_ctx_t *ctx, clib_thread_index_t thread_index)
{
  return vnet_crypto_get_key_data_for_thread (ctx, VNET_CRYPTO_HANDLER_TYPE_ASYNC, thread_index);
}

static_always_inline vnet_crypto_key_data_t
vnet_crypto_get_async_key_data (vnet_crypto_ctx_t *ctx)
{
  ASSERT (ctx->key_data_stride[VNET_CRYPTO_HANDLER_TYPE_ASYNC] == 0);
  return vnet_crypto_get_key_data (ctx, VNET_CRYPTO_HANDLER_TYPE_ASYNC, 0);
}

/** async crypto inline functions **/

static_always_inline u8 *
vnet_crypto_async_get_data_ptr (vlib_main_t *vm, vlib_buffer_t *b, i16 offset)
{
  i32 first_len;
  i32 space_left;

  if (offset == 0)
    return 0;

  first_len = b->current_data + b->current_length;
  if (offset < first_len)
    return b->data + offset;

  if (!(b->flags & VLIB_BUFFER_NEXT_PRESENT))
    {
      space_left = vlib_buffer_space_left_at_end (vm, b);
      if (offset <= first_len + space_left)
	return b->data + offset;
    }

  offset -= first_len;

  while (b->flags & VLIB_BUFFER_NEXT_PRESENT)
    {
      b = vlib_get_buffer (vm, b->next_buffer);
      if (offset < b->current_length)
	return vlib_buffer_get_current (b) + offset;

      if (!(b->flags & VLIB_BUFFER_NEXT_PRESENT))
	{
	  space_left = vlib_buffer_space_left_at_end (vm, b);
	  if (offset <= b->current_length + space_left)
	    return vlib_buffer_get_current (b) + offset;
	}

      offset -= b->current_length;
    }

  return 0;
}

#endif /* included_vnet_crypto_crypto_h */
