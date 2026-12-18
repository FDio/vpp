/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#ifndef __included_ikev2_priv_h__
#define __included_ikev2_priv_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>

#include <plugins/ikev2/ikev2.h>

#include <vppinfra/hash.h>
#include <vppinfra/error.h>

#include <plugins/ipip/ipip_types.h>

#include <openssl/rand.h>
#include <openssl/dh.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#define IKEV2_LOG_SENSITIVE_DATA 0

#define log_err(...)   vlib_log (VLIB_LOG_LEVEL_ERR, ikev2_main.log_class, __VA_ARGS__)
#define log_warn(...)  vlib_log (VLIB_LOG_LEVEL_WARNING, ikev2_main.log_class, __VA_ARGS__)
#define log_debug(...) vlib_log (VLIB_LOG_LEVEL_DEBUG, ikev2_main.log_class, __VA_ARGS__)
#if IKEV2_LOG_SENSITIVE_DATA
#define log_sensitive(...) log_debug (__VA_ARGS__)
#else
#define log_sensitive(...)                                                                         \
  do                                                                                               \
    {                                                                                              \
    }                                                                                              \
  while (0)
#endif

#define foreach_ikev2_state                                                   \
  _ (0, UNKNOWN, "UNKNOWN")                                                   \
  _ (1, SA_INIT, "SA_INIT")                                                   \
  _ (2, DELETED, "DELETED")                                                   \
  _ (3, AUTH_FAILED, "AUTH_FAILED")                                           \
  _ (4, AUTHENTICATED, "AUTHENTICATED")                                       \
  _ (5, NOTIFY_AND_DELETE, "NOTIFY_AND_DELETE")                               \
  _ (6, TS_UNACCEPTABLE, "TS_UNACCEPTABLE")                                   \
  _ (7, NO_PROPOSAL_CHOSEN, "NO_PROPOSAL_CHOSEN")

typedef enum
{
#define _(v, f, s) IKEV2_STATE_##f = v,
  foreach_ikev2_state
#undef _
} ikev2_state_t;

typedef struct
{
  ikev2_auth_method_t method:8;
  u8 *data;
  u8 hex;			/* hex encoding of the shared secret */
  EVP_PKEY *key;
} ikev2_auth_t;

typedef enum
{
  IKEV2_DH_GROUP_MODP = 0,
  IKEV2_DH_GROUP_ECP = 1,
  IKEV2_DH_GROUP_CURVE = 2,
} ikev2_dh_group_t;

typedef struct
{
  ikev2_transform_type_t type;
  union
  {
    u16 transform_id;
    ikev2_transform_encr_type_t encr_type:16;
    ikev2_transform_prf_type_t prf_type:16;
    ikev2_transform_integ_type_t integ_type:16;
    ikev2_transform_dh_type_t dh_type:16;
    ikev2_transform_esn_type_t esn_type:16;
  };
  u8 *attrs;
  u16 key_len;
  u16 key_trunc;
  u16 block_size;
  u8 dh_group;
  int nid;
  const char *dh_p;
  const char *dh_g;
  const void *md;
  const void *cipher;
} ikev2_sa_transform_t;

typedef struct
{
  u8 proposal_num;
  ikev2_protocol_id_t protocol_id:8;
  u64 spi;
  ikev2_sa_transform_t *transforms;
} ikev2_sa_proposal_t;

typedef struct
{
  ikev2_traffic_selector_type_t ts_type;
  u8 protocol_id;
  u16 selector_len;
  u16 start_port;
  u16 end_port;
  ip_address_t start_addr;
  ip_address_t end_addr;
} ikev2_ts_t;

typedef struct
{
  u32 sw_if_index;
  ip_address_t addr;
  u8 *hostname;
  u8 is_resolved;
} ikev2_responder_t;

typedef struct
{
  ikev2_transform_encr_type_t crypto_alg;
  ikev2_transform_integ_type_t integ_alg;
  ikev2_transform_prf_type_t prf_alg;
  ikev2_transform_dh_type_t dh_type;
  u32 crypto_key_size;
} ikev2_transforms_set;


typedef struct
{
  ikev2_id_type_t type:8;
  u8 *data;
} ikev2_id_t;

typedef struct
{
  /* sa proposals vectors */
  ikev2_sa_proposal_t *i_proposals;
  ikev2_sa_proposal_t *r_proposals;

  /* Traffic Selectors */
  ikev2_ts_t *tsi;
  ikev2_ts_t *tsr;

  /* keys */
  u8 *sk_ai;
  u8 *sk_ar;
  u8 *sk_ei;
  u8 *sk_er;
  u32 salt_ei;
  u32 salt_er;

  /* installed data */
  u32 local_sa_id;
  u32 remote_sa_id;

  /* lifetime data */
  f64 time_to_expiration;
  u8 is_expired;
  i8 rekey_retries;

  /* N(USE_TRANSPORT_MODE) received in IKE_AUTH: in the request on the
     responder, in the response on the initiator */
  u8 use_transport_mode;

  f64 timestamp;
} ikev2_child_sa_t;

typedef struct
{
  u8 protocol_id;
  u32 spi;			/*for ESP and AH SPI size is 4, for IKE size is 0 */
} ikev2_delete_t;

typedef struct
{
  /* ID of the request that opened a locally initiated rekey; its response is
     matched to it */
  u32 msg_id;
  u16 notify_type;
  u8 kex;
  /* N(USE_TRANSPORT_MODE) received in CREATE_CHILD_SA: in the request on the
     responder, in the response on the initiator */
  u8 use_transport_mode;
  u8 protocol_id;
  u32 spi;
  u32 ispi;
  ikev2_sa_proposal_t *i_proposal;
  ikev2_sa_proposal_t *r_proposal;
  ikev2_ts_t *tsi;
  ikev2_ts_t *tsr;
} ikev2_rekey_t;

typedef struct
{
  u16 notify_type;
  u16 dh_group;
  u64 ispi;
  u64 rspi;
  u8 *i_nonce;
  u8 *r_nonce;
  u8 *dh_shared_key;
  u8 *dh_private_key;
  u8 *i_dh_data;
  u8 *r_dh_data;
  ikev2_sa_proposal_t *i_proposals;
  ikev2_sa_proposal_t *r_proposals;
} ikev2_sa_rekey_t;

typedef struct
{
  u16 msg_type;
  u8 protocol_id;
  u32 spi;
  u8 *data;
} ikev2_notify_t;

typedef struct
{
  u8 enabled;
  u8 mandatory;
  ikev2_ppk_id_type_t id_type : 8;
  u8 hex; /* hex encoding of the PPK secret */
  u8 *id;
  u8 *secret;
} ikev2_ppk_t;

typedef struct
{
  u8 *name;

  ikev2_auth_t auth;
  ikev2_ppk_t ppk;
  /* the peer certificate is verified against these CAs instead of being
     the configured one */
  X509_STORE *ca_store;
  ikev2_id_t loc_id;
  ikev2_id_t rem_id;
  ikev2_ts_t loc_ts;
  ikev2_ts_t rem_ts;
  ikev2_responder_t responder;
  ikev2_transforms_set ike_ts;
  ikev2_transforms_set esp_ts;
  u64 lifetime;
  u64 lifetime_maxdata;
  u32 lifetime_jitter;
  u32 handover;
  /* the IKE SAs set up from the profile are rekeyed after this, 0 never */
  u64 ike_lifetime;
  u32 ike_lifetime_jitter;
  u16 ipsec_over_udp_port;
  u32 anti_replay_window_size;

  u32 tun_itf;
  u8 udp_encap;
  u8 natt_disabled;
  /* the IP table of the peers of the profile, ~0 for any */
  u32 table_id;
} ikev2_profile_t;

typedef enum
{
  /* SA will switch to port 4500 when NAT is detected.
   * This is the default. */
  IKEV2_NATT_ENABLED,

  /* Do nothing when NAT is detected */
  IKEV2_NATT_DISABLED,

  /* NAT was detected and port switched to 4500 */
  IKEV2_NATT_ACTIVE,
} ikev2_natt_state_t;

#define ikev2_natt_active(_sa) ((_sa)->natt_state == IKEV2_NATT_ACTIVE)

typedef struct
{
  u16 n_keepalives;
  u16 n_rekey_req;
  u16 n_sa_auth_req;
  u16 n_sa_init_req;
  u16 n_init_retransmit;
  u16 n_retransmit;
} ikev2_stats_t;

typedef struct
{
  ikev2_state_t state;
  u8 unsupported_cp;
  u8 delete_failed;
  u8 initial_contact;
  ip_address_t iaddr;
  ip_address_t raddr;
  u64 ispi;
  u64 rspi;
  u8 *i_nonce;
  u8 *r_nonce;

  /* DH data */
  u16 dh_group;
  u8 *dh_shared_key;
  u8 *dh_private_key;
  u8 *i_dh_data;
  u8 *r_dh_data;

  /* sa proposals vectors */
  ikev2_sa_proposal_t *i_proposals;
  ikev2_sa_proposal_t *r_proposals;

  /* keys */
  u8 *sk_d;
  u8 *sk_ai;
  u8 *sk_ar;
  u8 *sk_ei;
  u8 *sk_er;
  u8 *sk_pi;
  u8 *sk_pr;

  /* auth */
  ikev2_auth_t i_auth;
  ikev2_auth_t r_auth;

  /* ID */
  ikev2_id_t i_id;
  ikev2_id_t r_id;

  /* pending deletes */
  ikev2_delete_t *del;

  /* pending rekeyings */
  ikev2_rekey_t *rekey;

  ikev2_rekey_t *new_child;

  /* pending sa rekeyings */
  ikev2_sa_rekey_t *sa_rekey;

  /* packet data */
  u8 *last_sa_init_req_packet_data;
  u8 *last_sa_init_res_packet_data;

  /* retransmit */
  /* message id expected in the request from the other peer */
  u32 last_msg_id;
  u8 *last_res_packet_data;

  u8 is_initiator;
  /* this side set the SA up from profile_index, whose lifetimes, tunnel and
     re-initiation apply to it, also once a rekey by the peer made this side
     the responder (RFC 7296 section 2.18) */
  u8 profile_initiated;
  /* SIGNATURE_HASH_ALGORITHMS (RFC 7427): IKEV2_SIG_HASH_NOTIFY when the peer
   * sent the notify, plus one bit per hash identifier this plugin supports */
  u8 peer_sig_hashes;
  /* this side sent the notify */
  u8 sig_hashes_sent;
  /* DER of the X.509 CERT payloads of the peer, end entity first, kept
     until the AUTH is verified */
  u8 **peer_certs;
  /* last message id that was used for an initiated request */
  u32 last_init_msg_id;
  u32 profile_index;
  u8 is_tun_itf_set;
  u32 tun_itf;
  u8 udp_encap;
  u16 ipsec_over_udp_port;

  f64 old_id_expiration;
  u32 current_remote_id_mask;
  u32 old_remote_id;
  u8 old_remote_id_present;
  u8 init_response_received;

  ikev2_child_sa_t *childs;

  /* the request of this side which waits for its response, as sent, for its
     retransmission (RFC 7296 section 2.1); a new request waits until it is
     answered */
  u8 *req_packet_data;
  f64 req_retransmit_time;
  u8 req_n_sent;

  /* the Delete of the Child SA replaced by our rekey waits for its response;
     the old inbound SA is kept until then */
  u8 old_child_delete_pending;

  /* the rekey of this IKE SA started by this side, and when it is due */
  ikev2_sa_rekey_t *local_sa_rekey;
  f64 ike_rekey_time;

  f64 liveness_period_check;

  u16 dst_port;
  u32 sw_if_index;

  /* is NAT traversal mode */
  ikev2_natt_state_t natt_state;
  u8 keys_generated;

  ikev2_stats_t stats;

  f64 auth_timestamp;

  /* PPK (RFC 8784) */
  u8 use_ppk;
  u8 ppk_used;
  u8 ppk_mandatory;
  u8 ppk_id_received;
  u8 ppk_id_type;
  u8 peer_auth_failed;
  u8 *ppk_id;
  u8 *ppk_secret;
  u8 *no_ppk_auth;
  u8 *sk_d_no_ppk;
  u8 *sk_pi_no_ppk;
  u8 *sk_pr_no_ppk;
} ikev2_sa_t;

typedef struct
{
  /* pool of IKEv2 profiles */
  ikev2_profile_t *profiles;

  /* vector of supported transform types */
  ikev2_sa_transform_t *supported_transforms;

  /* hash */
  mhash_t profile_index_by_name;

  /* local private key */
  EVP_PKEY *pkey;
  /* DER of the local certificate, sent with signatures */
  u8 *local_cert;

  /* pool of IKEv2 Security Associations created in initiator mode */
  ikev2_sa_t *sais;
  /* hash */
  uword *sa_by_ispi;

  /* pool of IKEv2 Security Associations */
  ikev2_sa_t *sas;
  /* SAs by the SPI which this side chose, so the two ends of an IKE SA
     can be in one instance */
  uword *sa_by_local_spi;

  EVP_CIPHER_CTX *evp_ctx;
  HMAC_CTX *hmac_ctx;
#if OPENSSL_VERSION_NUMBER < 0x10100000L
  HMAC_CTX _hmac_ctx;
  EVP_CIPHER_CTX _evp_ctx;
#endif

  /* interface indices managed by IKE */
  uword *sw_if_indices;

  /* API message ID base */
  u16 msg_id_base;

  /* log class used for main thread */
  vlib_log_class_t log_class;

  /* sleep interval for ikev2_manager_process node, in seconds */
  f64 sleep_interval;

  /* the manager process, and the profiles whose IKE SA the peer deleted, to
     be initiated again by it */
  u32 mngr_node_index;
  u32 *reinit_profiles;

  /* the message processed by the node, a linear copy of the packet, on the
     main thread only */
  u8 *msg;

  /* how often a liveness check will be performed */
  u32 liveness_period;

  /* max number of retries before considering peer dead */
  u32 liveness_max_retries;

  /* dead peer detection */
  u8 dpd_disabled;

  /* pointer to name resolver function in dns plugin */
  void *dns_resolve_name_ptr;

  /* pointer to add tunnel function in ipip plugin */
  __typeof__ (ipip_add_tunnel) *ipip_add_tunnel_fn_ptr;

  /* pointer to delete tunnel function in ipip plugin */
  __typeof__ (ipip_del_tunnel) *ipip_del_tunnel_fn_ptr;

  /* pointer to find tunnel by ipip tunnel key function in ipip plugin */
  __typeof__ (ipip_tunnel_db_find_sw_if_index) *ipip_tunnel_db_find_sw_if_index_fn_ptr;

  /* pointer to ipip interface check function in ipip plugin */
  __typeof__ (ipip_sw_if_index_is_tunnel) *ipip_sw_if_index_is_tunnel_fn_ptr;

  /* flag indicating whether lazy init is done or not */
  int lazy_init_done;

  /* refcount for IKEv2 udp ports and IPsec NATT punt registration */
  int bind_refcount;

  /* punt handle for IPsec NATT IPSEC_PUNT_IP4_SPI_UDP_0 reason */
  vlib_punt_hdl_t punt_hdl;

  u32 handoff_ip4_fq_index;
  u32 handoff_ip4_natt_fq_index;
  u32 handoff_ip6_fq_index;

} ikev2_main_t;

extern __clib_export ikev2_main_t ikev2_main;

void ikev2_sa_free_proposal_vector (ikev2_sa_proposal_t ** v);
ikev2_sa_transform_t *ikev2_sa_get_td_for_type (ikev2_sa_proposal_t * p,
						ikev2_transform_type_t type);

/* ikev2_crypto.c */
v8 *ikev2_calc_prf (ikev2_sa_transform_t * tr, v8 * key, v8 * data);
u8 *ikev2_calc_prfplus (ikev2_sa_transform_t * tr, u8 * key, u8 * seed,
			int len);
v8 *ikev2_calc_integr (ikev2_sa_transform_t * tr, v8 * key, u8 * data,
		       int len);
int ikev2_decrypt_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_encr, u8 *data, int len,
			u32 *out_len);
int ikev2_encrypt_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_encr, v8 *src, u8 *dst);
int ikev2_encrypt_aead_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_encr, v8 *src, u8 *dst,
			     u8 *aad, u32 aad_len, u8 *tag);
int ikev2_decrypt_aead_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_encr, u8 *data, int data_len,
			     u8 *aad, u32 aad_len, u8 *tag, u32 *out_len);
int ikev2_generate_dh (ikev2_sa_t *sa, ikev2_sa_transform_t *t);
int ikev2_complete_dh (ikev2_sa_t *sa, ikev2_sa_transform_t *t);
int ikev2_verify_sign (EVP_PKEY * pkey, u8 * sigbuf, u8 * data);
#define IKEV2_SIG_HASH_NOTIFY  1
#define IKEV2_SIG_HASH_BIT(id) (1 << (id))
int ikev2_parse_sig_hashes (u8 *data, u8 *hashes);
u8 *ikev2_sig_hashes_notify_data (void);
int ikev2_verify_digital_sign (EVP_PKEY *pkey, u8 *auth_data, u8 *data);
u8 *ikev2_calc_digital_sign (EVP_PKEY *pkey, u8 peer_hashes, int pss, u8 *data);
u8 *ikev2_calc_sign (EVP_PKEY * pkey, u8 * data);
EVP_PKEY *ikev2_load_cert_file (u8 * file);
EVP_PKEY *ikev2_load_key_file (u8 * file);
u8 *ikev2_load_cert_der (u8 *file);
X509_STORE *ikev2_load_ca_file (u8 *file);
EVP_PKEY *ikev2_verify_peer_cert (X509_STORE *store, u8 **certs, ikev2_id_t *id);
void ikev2_crypto_init (ikev2_main_t * km);

/* ikev2_payload.c */
typedef struct
{
  u8 first_payload_type;
  u16 last_hdr_off;
  u8 *data;
} ikev2_payload_chain_t;

#define ikev2_payload_new_chain(V) vec_validate (V, 0)
#define ikev2_payload_destroy_chain(V) do { \
  vec_free((V)->data);                 \
  vec_free(V);                         \
} while (0)

void ikev2_payload_add_notify (ikev2_payload_chain_t * c, u16 msg_type,
			       u8 * data);
void ikev2_payload_add_notify_2 (ikev2_payload_chain_t * c, u16 msg_type,
				 u8 * data, ikev2_notify_t * notify);
void ikev2_payload_add_sa (ikev2_payload_chain_t *c,
			   ikev2_sa_proposal_t *proposals, u8 force_spi);
void ikev2_payload_add_ke (ikev2_payload_chain_t * c, u16 dh_group,
			   u8 * dh_data);
void ikev2_payload_add_nonce (ikev2_payload_chain_t * c, u8 * nonce);
void ikev2_payload_add_id (ikev2_payload_chain_t * c, ikev2_id_t * id,
			   u8 type);
void ikev2_payload_add_auth (ikev2_payload_chain_t * c, ikev2_auth_t * auth);
void ikev2_payload_add_cert (ikev2_payload_chain_t *c, u8 *cert);
void ikev2_payload_add_ts (ikev2_payload_chain_t * c, ikev2_ts_t * ts,
			   u8 type);
void ikev2_payload_add_delete (ikev2_payload_chain_t * c, ikev2_delete_t * d);
void ikev2_payload_chain_add_padding (ikev2_payload_chain_t * c, int bs);
void ikev2_parse_vendor_payload (ike_payload_header_t * ikep);
ikev2_sa_proposal_t *ikev2_parse_sa_payload (ike_payload_header_t * ikep,
					     u32 rlen);
ikev2_ts_t *ikev2_parse_ts_payload (ike_payload_header_t * ikep, u32 rlen);
ikev2_delete_t *ikev2_parse_delete_payload (ike_payload_header_t * ikep,
					    u32 rlen);
ikev2_notify_t *ikev2_parse_notify_payload (ike_payload_header_t *ikep, u32 rlen);

static_always_inline void
ikev2_notify_free (ikev2_notify_t **n)
{
  if (*n)
    vec_free (n[0]->data);
  vec_free (*n);
}
/* the SPI of the SA which this side chose */
static_always_inline u64
ikev2_sa_local_spi (ikev2_sa_t *sa)
{
  return sa->is_initiator ? sa->ispi : sa->rspi;
}

/* the SPI of the receiver of the message, RFC 7296 section 2.6: the I flag
   is set by the original initiator, so its peer chose the responder SPI */
static_always_inline u64
ikev2_hdr_local_spi (ike_header_t *ike)
{
  return clib_net_to_host_u64 (ike_hdr_is_initiator (ike) ? ike->rspi : ike->ispi);
}

u8 *ikev2_find_ike_notify_payload (ike_header_t * ike, u32 msg_type);
void ikev2_disable_dpd (void);
clib_error_t *ikev2_profile_natt_disable (u8 * name);

#endif /* __included_ikev2_priv_h__ */
