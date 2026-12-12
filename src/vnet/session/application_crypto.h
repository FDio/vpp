/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025 Cisco Systems, Inc.
 */

#ifndef SRC_VNET_SESSION_APPLICATION_CRYPTO_H_
#define SRC_VNET_SESSION_APPLICATION_CRYPTO_H_

#include <vppinfra/types.h>
#include <vppinfra/format.h>
#include <vnet/tls/tls_test.h>
#include <vnet/session/transport_types.h>

struct app_certkey_int_;

typedef void (*app_certkey_cleanup_it_ctx_fn) (struct app_certkey_int_ *cki);

typedef struct app_certkey_int_
{
  void *cert;	    /**< cert of cert chain, possible format X509 */
  void *key;	    /**< key, possible format EVP_PKEY */
  void *chain;	    /**< certs that follow cert, possible format STACK_OF (X509) */
  u32 ckpair_index; /**< parent certkey */
  app_certkey_cleanup_it_ctx_fn cleanup_cb; /**< cleanup callback */
  clib_thread_index_t thread_index;
} app_certkey_int_ctx_t;

typedef struct certificate_
{
  u32 cert_key_index; /**< index in cert & key pool */
  u8 *key;	      /**< PEM encoded key */
  u8 *cert;	      /**< PEM encoded cert */
  app_certkey_int_ctx_t **cki; /**< per-thread and engine internal cert/key */
} app_cert_key_pair_t;

struct app_crypto_ca_trust_int_ctx_;
struct app_crypto_ca_trust_;

typedef enum app_crypto_ca_trust_update_type_
{
  APP_CA_TRUST_UPDATE_TYPE_DEL, /**< context is being destroyed */
  APP_CA_TRUST_UPDATE_TYPE_CRL, /**< CRL was updated */
} app_crypto_ca_trust_update_type_t;

typedef void (*app_crypto_ca_update_it_ctx_fn) (struct app_crypto_ca_trust_int_ctx_ *cti,
						struct app_crypto_ca_trust_ *ct,
						app_crypto_ca_trust_update_type_t type);

typedef struct app_crypto_ca_trust_int_ctx_
{
  void *ca_store; /**< trusted ca, possible format X509_STORE */
  app_crypto_ca_update_it_ctx_fn update_cb; /**< update/delete callback */
  clib_thread_index_t thread_index;	    /**< owning thread */
} app_crypto_ca_trust_int_ctx_t;

typedef struct app_crypto_ca_trust_
{
  u8 *ca_chain;			      /**< PEM encoded CA chain */
  u8 *crl;			      /**< PEM encoded CRL */
  u32 ca_trust_index;		      /**< index in the CA trust pool */
  u32 app_index;		      /**< owning application index */
  app_crypto_ca_trust_int_ctx_t *cti; /**< per-thread internal ca trust */
} app_crypto_ca_trust_t;

typedef enum app_tls_version_
{
  APP_TLS_VERSION_SSL3 = 0x0300,
  APP_TLS_VERSION_1_0 = 0x0301,
  APP_TLS_VERSION_1_1 = 0x0302,
  APP_TLS_VERSION_1_2 = 0x0303,
  APP_TLS_VERSION_1_3 = 0x0304,
} app_tls_version_t;

typedef struct app_tls_profile_
{
  u8 *cipher_list;   /**< OpenSSL cipher list, e.g., "HIGH:!aNULL" */
  u8 *ciphersuites;  /**< TLS 1.3 ciphersuites, e.g., "TLS_AES_128_GCM_SHA256" */
  u8 *groups;	     /**< supported groups, e.g., "X25519:P-256" */
  u16 min_version;   /**< minimum TLS version, e.g., TLS1_2_VERSION */
  u16 max_version;   /**< maximum TLS version, e.g., TLS1_3_VERSION */
  u32 profile_index; /**< index in profile pool */
} app_tls_profile_t;

typedef struct app_tls_profile_add_args_
{
  u8 *cipher_list;
  u8 *ciphersuites;
  u8 *groups;
  u16 min_version;
  u16 max_version;
  u32 index; /**< OUT: allocated profile index */
} app_tls_profile_add_args_t;

typedef enum crypto_engine_type_
{
  CRYPTO_ENGINE_NONE,
  CRYPTO_ENGINE_OPENSSL,
  CRYPTO_ENGINE_PICOTLS,
  CRYPTO_ENGINE_VPP,
  CRYPTO_ENGINE_MBEDTLS,
  CRYPTO_ENGINE_LAST = CRYPTO_ENGINE_MBEDTLS,
} __clib_packed crypto_engine_type_t;

typedef struct _vnet_app_add_cert_key_pair_args_
{
  u8 *cert;
  u8 *key;
  u32 cert_len;
  u32 key_len;
  u32 index;
} vnet_app_add_cert_key_pair_args_t;

typedef struct app_ca_trust_add_args_
{
  u8 *ca_chain;
  u8 *crl;
  u32 index;
} app_ca_trust_add_args_t;

typedef struct app_ca_trust_update_crl_args_
{
  u32 ca_trust_index; /**< index of the CA trust store to update */
  u8 *crl;	      /**< new PEM encoded CRL (ownership transferred) */
} app_ca_trust_update_crl_args_t;

typedef union
{
  struct
  {
    u32 app_index;
    u32 req_index;
  };
  u64 as_u64;
} app_crypto_async_req_ticket_t;

#define APP_CRYPTO_ASYNC_INVALID_TICKET                                       \
  ((app_crypto_async_req_ticket_t){ { .app_index = ~0, .req_index = ~0 } })

typedef union
{
  struct
  {
    u32 opaque;			      /**< opaque metadata */
    clib_thread_index_t thread_index; /**< thread on which req was made */
  };
  u64 handle;
} app_crypto_async_req_handle_t;

struct app_crypto_async_reply_;

typedef void (*app_crypto_async_req_cb) (
  struct app_crypto_async_reply_ *reply);

#define foreach_app_crypto_async_req_type _ (CERT, "async-cert")

typedef enum app_crypto_req_type_
{
#define _(a, b) APP_CRYPTO_ASYNC_REQ_TYPE_##a,
  foreach_app_crypto_async_req_type
#undef _
} app_crypto_async_req_type_t;

typedef struct app_crypto_async_req_
{
  app_crypto_async_req_type_t req_type; /**< request type */
  app_crypto_async_req_handle_t handle; /**< async request handle */
  app_crypto_async_req_cb cb; /**< callback to invoke on completion */
  u32 app_wrk_index;	      /**< application worker index */
  u32 req_index;	      /**< index in crypto worker's request pool */
  u8 cancelled;		      /**< flag to indicate if cancelled */
  union
  {
    struct
    {
      const u8 *servername; /**< server name for SNI */
    } async_cert;	    /**< async cert request data */
  };
} app_crypto_async_req_t;

typedef struct app_crypto_async_reply_
{
  u32 app_index; /**< app that resolved the request */
  u32 req_index; /**< request index in app crypto pool */
  app_crypto_async_req_handle_t handle; /**< request handle */
  app_crypto_async_req_type_t req_type; /**< request type */
  union
  {
    struct
    {
      u32 ckpair_index; /**< certificate key-pair index */
    } async_cert;	/**< async cert reply data */
  };
} app_crypto_async_reply_t;

typedef struct app_crypto_wrk_
{
  app_crypto_async_req_t *reqs;
} app_crypto_wrk_t;

typedef struct app_crypto_ctx_
{
  app_crypto_wrk_t *wrk;
  app_crypto_ca_trust_t *ca_trust_stores;
  app_tls_profile_t *tls_profiles;
  /** TCP-AO keys, which connects and listens of the app use by index */
  transport_ao_key_t *tcp_ao_keys;
  /** Preferred tls engine */
  u8 tls_engine;
  /** quic cid encryptor key */
  char quic_cid_key[16];
  u8 quic_cid_key_set;
} app_crypto_ctx_t;

void app_crypto_ctx_init (app_crypto_ctx_t *crypto_ctx);
void app_crypto_ctx_free (app_crypto_ctx_t *crypto_ctx);

/*
 * Certificate key-pair management
 */

app_cert_key_pair_t *app_cert_key_pair_get (u32 index);
__clib_export app_cert_key_pair_t *app_cert_key_pair_get_if_valid (u32 index);
__clib_export app_cert_key_pair_t *app_cert_key_pair_get_default ();

__clib_export int app_crypto_add_ca_trust (u32 app_index, app_ca_trust_add_args_t *args);
__clib_export int app_crypto_update_ca_trust_crl (u32 app_index,
						  app_ca_trust_update_crl_args_t *args);
__clib_export app_crypto_ca_trust_t *app_crypto_get_wrk_ca_trust (u32 app_wrk_index,
								  u32 ca_trust_index);
__clib_export app_crypto_ca_trust_int_ctx_t *
app_crypto_alloc_int_ca_trust (app_crypto_ca_trust_t *ct, clib_thread_index_t thread_index);
__clib_export app_crypto_ca_trust_int_ctx_t *
app_crypto_get_int_ca_trust (app_crypto_ca_trust_t *ct, clib_thread_index_t thread_index);

__clib_export int vnet_app_add_cert_key_pair (vnet_app_add_cert_key_pair_args_t *a);
__clib_export int vnet_app_del_cert_key_pair (u32 index);

/*
 * TCP-AO key management
 */

/* Adds a TCP-AO or MD5 key the app can then use for its connects and listens, by the index */
__clib_export int app_crypto_add_tcp_ao_key (u32 app_index, transport_ao_key_t *key,
					     u32 *key_index);
/* The connections which use the key keep using it */
__clib_export int app_crypto_del_tcp_ao_key (u32 app_index, u32 key_index);
/* The key of the app of the worker with the index, 0 if there is none */
__clib_export transport_ao_key_t *app_crypto_get_tcp_ao_key (u32 app_wrk_index, u32 key_index);

/*
 * TLS profile management
 */

__clib_export int app_crypto_add_tls_profile (u32 app_index, app_tls_profile_add_args_t *args);
__clib_export void app_crypto_del_tls_profile (u32 app_index, u32 profile_index);
__clib_export app_tls_profile_t *app_crypto_get_tls_profile (u32 app_wrk_index, u32 profile_index);
__clib_export app_tls_profile_t *app_crypto_get_tls_profile_if_valid (u32 app_wrk_index,
								      u32 profile_index);

static inline app_certkey_int_ctx_t *
app_certkey_get_int_ctx (app_cert_key_pair_t *ck,
			 clib_thread_index_t thread_index,
			 crypto_engine_type_t engine)
{
  if (vec_len (ck->cki) <= thread_index ||
      vec_len (ck->cki[thread_index]) < engine)
    return 0;
  return vec_elt_at_index (ck->cki[thread_index], engine);
}

static inline app_certkey_int_ctx_t *
app_certkey_alloc_int_ctx (app_cert_key_pair_t *ck,
			   clib_thread_index_t thread_index,
			   crypto_engine_type_t engine)
{
  app_certkey_int_ctx_t *cki;

  cki = vec_elt_at_index (ck->cki[thread_index], engine);
  cki->thread_index = thread_index;
  cki->ckpair_index = ck->cert_key_index;

  return cki;
}

app_crypto_async_req_ticket_t __clib_export app_crypto_async_req (app_crypto_async_req_t *req);
__clib_export void app_crypto_async_cancel_req (app_crypto_async_req_ticket_t ticket);
__clib_export void app_crypto_async_reply (app_crypto_async_reply_t *reply);

/*
 * Crypto engine management
 */
__clib_export crypto_engine_type_t app_crypto_engine_type_add (void);
u8 app_crypto_engine_n_types (void);
__clib_export u8 *format_crypto_engine (u8 *s, va_list *args) __clib_va_args ("u32");
uword unformat_crypto_engine (unformat_input_t *input, va_list *args) __clib_va_args ("u8 *");
__clib_export u8 *format_app_tls_version (u8 *s, va_list *args) __clib_va_args ("u32");

void application_crypto_init ();

#endif /* SRC_VNET_SESSION_APPLICATION_CRYPTO_H_ */
