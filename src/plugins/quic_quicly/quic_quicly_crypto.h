/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#ifndef __included_quic_quicly_crypto_h__
#define __included_quic_quicly_crypto_h__

#include <quic/quic.h>
#include <quicly.h>
#include <vnet/crypto/crypto.h>
#include <picotls/openssl.h>
#include <vppinfra/bihash_40_8.h>
#include <quic_quicly/quic_quicly.h>
#include <vnet/session/session.h>

#define QUIC_CID_KEY_LEN 16

struct aead_crypto_context_t
{
  ptls_aead_context_t super;
  EVP_CIPHER_CTX *evp_ctx;
  uint8_t static_iv[PTLS_MAX_IV_SIZE];
  vnet_crypto_op_t op;
  vnet_crypto_ctx_t *vnet_ctx;
  void (*orig_dispose_crypto) (struct st_ptls_aead_context_t *ctx);

  vnet_crypto_op_type_t type;
  uint8_t iv[PTLS_MAX_IV_SIZE];
};

struct cipher_context_t
{
  ptls_cipher_context_t super;
  vnet_crypto_op_t op;
  vnet_crypto_op_type_t type;
  vnet_crypto_ctx_t *vnet_ctx;
  void (*orig_do_dispose) (struct st_ptls_cipher_context_t *ctx);
};

typedef struct quic_quicly_on_client_hello_
{
  ptls_on_client_hello_t super;
  union
  {
    u8 alpn_protos[4];
    u32 alpn_protos_as_u32;
  };
} quic_quicly_on_client_hello_t;

/* Custom verify certificate callback that stores the peer certificate */
typedef struct st_quic_quicly_verify_certificate_t
{
  ptls_openssl_verify_certificate_t super;
  int (*orig_cb) (ptls_verify_certificate_t *, ptls_t *, const char *,
		  int (**) (void *, uint16_t, ptls_iovec_t, ptls_iovec_t), void **, ptls_iovec_t *,
		  size_t);
} quic_quicly_verify_certificate_t;

typedef struct quic_quicly_crypto_ctx_
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  quic_crypto_context_t ctx; /* first */
  quicly_context_t quicly_ctx;
  char cid_key[QUIC_CID_KEY_LEN];
  ptls_context_t ptls_ctx;
  quic_quicly_ptls_cert_list_t *cert_chain; /* retained reference */
  ptls_openssl_sign_certificate_t sc;
  quic_quicly_verify_certificate_t verify_cert;
  quic_quicly_on_client_hello_t client_hello_ctx;
  /* Client ALPN list retained for HelloRetryRequest handling. */
  ptls_iovec_t alpn_list[4];
  u32 alpn_count;
  /* Profile-filtered arrays (NULL if no profile applied, freed on context free) */
  ptls_cipher_suite_t **filtered_cipher_suites;
  ptls_key_exchange_algorithm_t **filtered_key_exchanges;
} quic_quicly_crypto_ctx_t;

typedef struct quic_quicly_crypto_main_
{
  quic_quicly_main_t *qqm;
  ptls_cipher_suite_t ***quic_ciphers;
  quic_quicly_crypto_ctx_t **crypto_ctx_pool;
  clib_bihash_40_8_t crypto_ctx_hash;
  uword *available_crypto_engines; /**< Bitmap for registered engines */
  u8 vnet_crypto_enabled;
  quicly_cid_encryptor_t *(*new_cid_encryptor) (ptls_iovec_t key);
  void (*free_cid_encryptor) (quicly_cid_encryptor_t *self);
} quic_quicly_crypto_main_t;

extern quic_quicly_crypto_main_t quic_quicly_crypto_main;

static_always_inline quic_quicly_crypto_ctx_t *
quic_quicly_crypto_context_get (u32 cr_index)
{
  quic_quicly_crypto_ctx_t **ctx;
  ctx = pool_elt_at_index (quic_quicly_crypto_main.crypto_ctx_pool,
			   QUIC_CRCTX_CTX_INDEX_DECODE_INDEX (cr_index));
  return *ctx;
}

static_always_inline void
quic_quicly_crypto_context_reserve_data (quic_quicly_crypto_ctx_t *crctx)
{
  clib_atomic_add_fetch (&crctx->ctx.n_subscribers, 1);
}

#define quic_quicly_crypto_engine_is_vpp()                                                         \
  (quic_quicly_crypto_main.vnet_crypto_enabled &&                                                  \
   quic_quicly_crypto_main.qqm->qm->default_crypto_engine == CRYPTO_ENGINE_VPP)

extern quicly_crypto_engine_t quic_quicly_crypto_engine;
extern ptls_cipher_suite_t *quic_quicly_crypto_cipher_suites[];
void quic_quicly_crypto_init (quic_quicly_main_t *qqm);
void quic_quicly_set_initial_cwnd_packets (u32 packets);
void quic_quicly_crypto_context_list (vlib_main_t *vm);
quic_quicly_crypto_ctx_t *quic_quicly_crypto_context_get_or_alloc (quic_ctx_t *ctx);
void quic_quicly_crypto_context_free (u32 crypto_context_index);
/* On success, decrypted references the caller's QUIC_MAX_PACKET_SIZE buffer. */
u8 quic_quicly_crypto_decrypt_packet (quic_ctx_t *qctx, const quicly_decoded_packet_t *packet,
				      quicly_decoded_packet_t *decrypted, u8 *plaintext);
extern X509 *quic_quicly_crypto_get_peer_cert (quic_ctx_t *ctx);

#endif /* __included_quic_quicly_crypto_h__ */
