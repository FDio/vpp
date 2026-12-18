/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

/*
 * ipsec_api.c - ipsec api
 */

#include <vnet/vnet.h>
#include <vlib/api/api.h>
#include <vnet/api_errno.h>
#include <vpp/app/version.h>
#include <vnet/ip/ip_types_api.h>
#include <ikev2/ikev2.h>
#include <ikev2/ikev2_priv.h>

/* define message IDs */
#include <plugins/ikev2/ikev2.api_enum.h>
#include <plugins/ikev2/ikev2.api_types.h>

extern ikev2_main_t ikev2_main;

#define IKEV2_PLUGIN_VERSION_MAJOR 1
#define IKEV2_PLUGIN_VERSION_MINOR 0
#define REPLY_MSG_ID_BASE ikev2_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

#define IKEV2_MAX_DATA_LEN (1 << 10)

static void
cp_ike_transforms (vl_api_ikev2_ike_transforms_t * vl_api_ts,
		   ikev2_transforms_set * ts)
{
  vl_api_ts->crypto_alg = ts->crypto_alg;
  vl_api_ts->integ_alg = ts->integ_alg;
  vl_api_ts->prf_alg = ts->prf_alg;
  vl_api_ts->dh_group = ts->dh_type;
  vl_api_ts->crypto_key_size = ts->crypto_key_size;
}

static void
cp_esp_transforms (vl_api_ikev2_esp_transforms_t * vl_api_ts,
		   ikev2_transforms_set * ts)
{
  vl_api_ts->crypto_alg = ts->crypto_alg;
  vl_api_ts->integ_alg = ts->integ_alg;
  vl_api_ts->crypto_key_size = ts->crypto_key_size;
}

static void
cp_id (vl_api_ikev2_id_t * vl_api_id, ikev2_id_t * id)
{
  if (!id->data)
    return;

  int size_data = 0;
  vl_api_id->type = id->type;
  size_data = sizeof (vl_api_id->data) - 1;	// size without zero ending character
  if (vec_len (id->data) < size_data)
    size_data = vec_len (id->data);

  vl_api_id->data_len = size_data;
  clib_memcpy (vl_api_id->data, id->data, size_data);
}

static void
cp_ts (vl_api_ikev2_ts_t * vl_api_ts, ikev2_ts_t * ts, u8 is_local)
{
  vl_api_ts->is_local = is_local;
  vl_api_ts->protocol_id = ts->protocol_id;
  vl_api_ts->start_port = ts->start_port;
  vl_api_ts->end_port = ts->end_port;
  ip_address_encode2 (&ts->start_addr, &vl_api_ts->start_addr);
  ip_address_encode2 (&ts->end_addr, &vl_api_ts->end_addr);
}

/* the key arrays of the API types have a fixed size */
static void
cp_key (u8 *dst, u8 *copied_len, u8 max_size, const u8 *src)
{
  *copied_len = clib_min (vec_len (src), max_size);
  clib_memcpy (dst, src, *copied_len);
}

#define CP_KEY(dst_keys, name, src_sa)                                                             \
  cp_key ((dst_keys)->name, &(dst_keys)->name##_len, sizeof ((dst_keys)->name), (src_sa)->name)

static void
cp_sa_keys (vl_api_ikev2_keys_t *k, const ikev2_sa_t *sa)
{
  CP_KEY (k, sk_d, sa);
  CP_KEY (k, sk_ai, sa);
  CP_KEY (k, sk_ar, sa);
  CP_KEY (k, sk_ei, sa);
  CP_KEY (k, sk_er, sa);
  CP_KEY (k, sk_pi, sa);
  CP_KEY (k, sk_pr, sa);
}

static void
cp_child_sa_keys (vl_api_ikev2_keys_t *k, const ikev2_child_sa_t *child)
{
  CP_KEY (k, sk_ei, child);
  CP_KEY (k, sk_er, child);
  if (vec_len (child->sk_ai))
    {
      CP_KEY (k, sk_ai, child);
      CP_KEY (k, sk_ar, child);
    }
}

static void
cp_auth (vl_api_ikev2_auth_t * vl_api_auth, ikev2_auth_t * auth)
{
  vl_api_auth->method = auth->method;
  vl_api_auth->data_len = vec_len (auth->data);
  vl_api_auth->hex = auth->hex;
  clib_memcpy (&vl_api_auth->data, auth->data, vec_len (auth->data));
}

static void
cp_responder (vl_api_ikev2_responder_t * vl_api_responder,
	      ikev2_responder_t * responder)
{
  vl_api_responder->sw_if_index = responder->sw_if_index;
  ip_address_encode2 (&responder->addr, &vl_api_responder->addr);
}

void
cp_sa_transform (vl_api_ikev2_sa_transform_t * vl_tr,
		 ikev2_sa_transform_t * tr)
{
  vl_tr->transform_type = tr->type;
  vl_tr->key_len = tr->key_len;
  vl_tr->key_trunc = tr->key_trunc;
  vl_tr->block_size = tr->block_size;
  vl_tr->dh_group = tr->dh_group;
  vl_tr->transform_id = tr->encr_type;
}

static void
send_profile (ikev2_profile_t * profile, vl_api_registration_t * reg,
	      u32 context)
{
  vl_api_ikev2_profile_details_t *rmp = 0;

  rmp = vl_msg_api_alloc (sizeof (*rmp) + vec_len (profile->auth.data));
  clib_memset (rmp, 0, sizeof (*rmp) + vec_len (profile->auth.data));
  ikev2_main_t *im = &ikev2_main;
  rmp->_vl_msg_id = VL_API_IKEV2_PROFILE_DETAILS + im->msg_id_base;
  rmp->context = context;

  int size_data = sizeof (rmp->profile.name) - 1;
  if (vec_len (profile->name) < size_data)
    size_data = vec_len (profile->name);
  clib_memcpy (rmp->profile.name, profile->name, size_data);

  cp_ike_transforms (&rmp->profile.ike_ts, &profile->ike_ts);
  cp_esp_transforms (&rmp->profile.esp_ts, &profile->esp_ts);

  cp_id (&rmp->profile.loc_id, &profile->loc_id);
  cp_id (&rmp->profile.rem_id, &profile->rem_id);

  cp_ts (&rmp->profile.rem_ts, &profile->rem_ts, 0 /* is_local */ );
  cp_ts (&rmp->profile.loc_ts, &profile->loc_ts, 1 /* is_local */ );

  cp_auth (&rmp->profile.auth, &profile->auth);

  cp_responder (&rmp->profile.responder, &profile->responder);

  rmp->profile.udp_encap = profile->udp_encap;
  rmp->profile.tun_itf = profile->tun_itf;
  rmp->profile.natt_disabled = profile->natt_disabled;
  rmp->profile.ipsec_over_udp_port = profile->ipsec_over_udp_port;

  rmp->profile.lifetime = profile->lifetime;
  rmp->profile.lifetime_maxdata = profile->lifetime_maxdata;
  rmp->profile.lifetime_jitter = profile->lifetime_jitter;
  rmp->profile.handover = profile->handover;

  vl_api_msg_endian (vlibapi_get_main (), rmp->_vl_msg_id, rmp, 1 /* to network */);
  vl_api_send_msg (reg, (u8 *) rmp);
}

static void
vl_api_ikev2_profile_dump_t_handler (vl_api_ikev2_profile_dump_t * mp)
{
  ikev2_main_t *im = &ikev2_main;
  ikev2_profile_t *profile;
  vl_api_registration_t *reg;
  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  pool_foreach (profile, im->profiles)
   {
    send_profile (profile, reg, mp->context);
  }
}

static void
ikev2_copy_stats (vl_api_ikev2_sa_stats_t *dst, const ikev2_stats_t *src)
{
  dst->n_rekey_req = src->n_rekey_req;
  dst->n_keepalives = src->n_keepalives;
  dst->n_retransmit = src->n_retransmit;
  dst->n_init_sa_retransmit = src->n_init_retransmit;
  dst->n_sa_init_req = src->n_sa_init_req;
  dst->n_sa_auth_req = src->n_sa_auth_req;
}

static vl_api_ikev2_state_t
ikev2_state_encode (ikev2_state_t state)
{
  switch (state)
    {
    case IKEV2_STATE_UNKNOWN:
      return UNKNOWN;
    case IKEV2_STATE_SA_INIT:
      return SA_INIT;
    case IKEV2_STATE_DELETED:
      return DELETED;
    case IKEV2_STATE_AUTH_FAILED:
      return AUTH_FAILED;
    case IKEV2_STATE_AUTHENTICATED:
      return AUTHENTICATED;
    case IKEV2_STATE_NOTIFY_AND_DELETE:
      return NOTIFY_AND_DELETE;
    case IKEV2_STATE_TS_UNACCEPTABLE:
      return TS_UNACCEPTABLE;
    case IKEV2_STATE_NO_PROPOSAL_CHOSEN:
      return NO_PROPOSAL_CHOSEN;
    }

  return UNKNOWN;
}

/*
 * Shared across send_sa / send_sa_v2 / send_sa_v3: the four
 * negotiated transforms, the derived keys and the per-SA stats
 * live at identical offsets in vl_api_ikev2_sa / _v2 / _v3 (see
 * ikev2_types.api). Pass pointers to the common fields.
 */
static void
cp_sa_proposals_keys_stats (ikev2_sa_t *sa, vl_api_ikev2_sa_transform_t *encr,
			    vl_api_ikev2_sa_transform_t *prf, vl_api_ikev2_sa_transform_t *integ,
			    vl_api_ikev2_sa_transform_t *dh, vl_api_ikev2_keys_t *keys,
			    vl_api_ikev2_sa_stats_t *stats)
{
  ikev2_sa_transform_t *tr;

  tr = ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_ENCR);
  if (tr)
    cp_sa_transform (encr, tr);

  tr = ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);
  if (tr)
    cp_sa_transform (prf, tr);

  tr = ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_INTEG);
  if (tr)
    cp_sa_transform (integ, tr);

  tr = ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_DH);
  if (tr)
    cp_sa_transform (dh, tr);

  cp_sa_keys (keys, sa);
  ikev2_copy_stats (stats, &sa->stats);
}

/*
 * Shared across send_sa / send_sa_v2 / send_sa_v3: the addresses and the
 * two IKEv2 IDs. The SPIs stay at the call sites: they are integer members
 * of packed API messages and must not be written through a pointer.
 */
static void
cp_sa_endpoints (vl_api_address_t *iaddr, vl_api_address_t *raddr, vl_api_ikev2_id_t *i_id,
		 vl_api_ikev2_id_t *r_id, ikev2_sa_t *sa)
{
  ip_address_encode2 (&sa->iaddr, iaddr);
  ip_address_encode2 (&sa->raddr, raddr);
  cp_id (i_id, &sa->i_id);
  cp_id (r_id, &sa->r_id);
}

/* Shared across send_sa_v2 / send_sa_v3: bounded copy of the profile name */
static void
cp_sa_profile_name (u8 *dst, int dst_size, ikev2_profile_t *p)
{
  int size_data = dst_size - 1;
  if (vec_len (p->name) < size_data)
    size_data = vec_len (p->name);
  clib_memcpy (dst, p->name, size_data);
}

/*
 * Shared across send_child_sa / send_child_sa_v2: ENCR/INTEG/ESN
 * transforms are copied from child->r_proposals.
 */
static void
cp_child_sa_transforms (vl_api_ikev2_sa_transform_t *encr, vl_api_ikev2_sa_transform_t *integ,
			vl_api_ikev2_sa_transform_t *esn, ikev2_child_sa_t *child)
{
  ikev2_sa_transform_t *tr;

  tr = ikev2_sa_get_td_for_type (child->r_proposals, IKEV2_TRANSFORM_TYPE_ENCR);
  if (tr)
    cp_sa_transform (encr, tr);

  tr = ikev2_sa_get_td_for_type (child->r_proposals, IKEV2_TRANSFORM_TYPE_INTEG);
  if (tr)
    cp_sa_transform (integ, tr);

  tr = ikev2_sa_get_td_for_type (child->r_proposals, IKEV2_TRANSFORM_TYPE_ESN);
  if (tr)
    cp_sa_transform (esn, tr);
}

static void
send_sa (ikev2_sa_t *sa, vl_api_ikev2_sa_dump_t *mp, u32 api_sa_index)
{
  vl_api_ikev2_sa_details_t *rmp = 0;
  int rv = 0;

  REPLY_MACRO2_ZERO_END (VL_API_IKEV2_SA_DETAILS, {
    vl_api_ikev2_sa_t *rsa = &rmp->sa;
    rsa->sa_index = api_sa_index;

    rsa->ispi = sa->ispi;
    rsa->rspi = sa->rspi;
    cp_sa_endpoints (&rsa->iaddr, &rsa->raddr, &rsa->i_id, &rsa->r_id, sa);

    cp_sa_proposals_keys_stats (sa, &rsa->encryption, &rsa->prf, &rsa->integrity, &rsa->dh,
				&rsa->keys, &rsa->stats);
  });
}

static void
vl_api_ikev2_sa_dump_t_handler (vl_api_ikev2_sa_dump_t * mp)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *sa;

  pool_foreach (sa, km->sas)
    {
      u32 api_sa_index = sa - km->sas;
      send_sa (sa, mp, api_sa_index);
    }
}

static void
send_sa_v2 (ikev2_sa_t *sa, vl_api_ikev2_sa_v2_dump_t *mp, u32 api_sa_index)
{
  ikev2_main_t *km = &ikev2_main;
  vl_api_ikev2_sa_v2_details_t *rmp = 0;
  int rv = 0;
  ikev2_profile_t *p;
  p = pool_elt_at_index (km->profiles, sa->profile_index);

  REPLY_MACRO2_ZERO_END (VL_API_IKEV2_SA_V2_DETAILS, {
    vl_api_ikev2_sa_v2_t *rsa = &rmp->sa;

    cp_sa_profile_name (rsa->profile_name, sizeof (rsa->profile_name), p);
    rsa->state = ikev2_state_encode (sa->state);

    rsa->sa_index = api_sa_index;

    rsa->ispi = sa->ispi;
    rsa->rspi = sa->rspi;
    cp_sa_endpoints (&rsa->iaddr, &rsa->raddr, &rsa->i_id, &rsa->r_id, sa);

    cp_sa_proposals_keys_stats (sa, &rsa->encryption, &rsa->prf, &rsa->integrity, &rsa->dh,
				&rsa->keys, &rsa->stats);
  });
}

static void
vl_api_ikev2_sa_v2_dump_t_handler (vl_api_ikev2_sa_v2_dump_t *mp)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *sa;

  pool_foreach (sa, km->sas)
    {
      u32 api_sa_index = sa - km->sas;
      send_sa_v2 (sa, mp, api_sa_index);
    }
}

static void
send_sa_v3 (ikev2_sa_t *sa, vl_api_ikev2_sa_v3_dump_t *mp, u32 api_sa_index)
{
  ikev2_main_t *km = &ikev2_main;
  vl_api_ikev2_sa_v3_details_t *rmp = 0;
  int rv = 0;
  ikev2_profile_t *p;
  p = pool_elt_at_index (km->profiles, sa->profile_index);
  vlib_main_t *vm = vlib_get_main ();

  REPLY_MACRO2_ZERO_END (VL_API_IKEV2_SA_V3_DETAILS, {
    vl_api_ikev2_sa_v3_t *rsa = &rmp->sa;

    cp_sa_profile_name (rsa->profile_name, sizeof (rsa->profile_name), p);
    rsa->state = ikev2_state_encode (sa->state);

    rsa->uptime = vlib_time_now (vm) - sa->auth_timestamp;

    rsa->sa_index = api_sa_index;

    rsa->ispi = sa->ispi;
    rsa->rspi = sa->rspi;
    cp_sa_endpoints (&rsa->iaddr, &rsa->raddr, &rsa->i_id, &rsa->r_id, sa);

    cp_sa_proposals_keys_stats (sa, &rsa->encryption, &rsa->prf, &rsa->integrity, &rsa->dh,
				&rsa->keys, &rsa->stats);
  });
}

static void
vl_api_ikev2_sa_v3_dump_t_handler (vl_api_ikev2_sa_v3_dump_t *mp)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *sa;

  pool_foreach (sa, km->sas)
    {
      u32 api_sa_index = sa - km->sas;
      send_sa_v3 (sa, mp, api_sa_index);
    }
}

static void
send_child_sa (ikev2_child_sa_t * child,
	       vl_api_ikev2_child_sa_dump_t * mp, u32 child_sa_index,
	       u32 sa_index)
{
  vl_api_ikev2_child_sa_details_t *rmp = 0;
  int rv = 0;

  REPLY_MACRO2_ZERO_END (VL_API_IKEV2_CHILD_SA_DETAILS, {
    vl_api_ikev2_keys_t *k = &rmp->child_sa.keys;
    rmp->child_sa.child_sa_index = child_sa_index;
    rmp->child_sa.sa_index = sa_index;
    rmp->child_sa.i_spi =
      child->i_proposals ? child->i_proposals[0].spi : 0;
    rmp->child_sa.r_spi =
      child->r_proposals ? child->r_proposals[0].spi : 0;

    cp_child_sa_transforms (&rmp->child_sa.encryption, &rmp->child_sa.integrity, &rmp->child_sa.esn,
			    child);

    cp_child_sa_keys (k, child);
  });
}

static void
vl_api_ikev2_child_sa_dump_t_handler (vl_api_ikev2_child_sa_dump_t * mp)
{
  ikev2_main_t *im = &ikev2_main;
  ikev2_sa_t *sa;
  ikev2_child_sa_t *child;
  u32 sai = mp->sa_index;

  if (pool_len (im->sas) <= sai || pool_is_free_index (im->sas, sai))
    return;

  sa = pool_elt_at_index (im->sas, sai);

  vec_foreach (child, sa->childs)
  {
      u32 child_sa_index = child - sa->childs;
      send_child_sa (child, mp, child_sa_index, sai);
  }
}

static void
send_child_sa_v2 (ikev2_child_sa_t *child, vl_api_ikev2_child_sa_v2_dump_t *mp,
		  u32 child_sa_index, u32 sa_index)
{
  vl_api_ikev2_child_sa_v2_details_t *rmp = 0;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();

  REPLY_MACRO2_ZERO_END (VL_API_IKEV2_CHILD_SA_V2_DETAILS, {
    vl_api_ikev2_keys_t *k = &rmp->child_sa.keys;
    rmp->child_sa.child_sa_index = child_sa_index;
    rmp->child_sa.uptime = vlib_time_now (vm) - child->timestamp;
    rmp->child_sa.sa_index = sa_index;
    rmp->child_sa.i_spi = child->i_proposals ? child->i_proposals[0].spi : 0;
    rmp->child_sa.r_spi = child->r_proposals ? child->r_proposals[0].spi : 0;

    cp_child_sa_transforms (&rmp->child_sa.encryption, &rmp->child_sa.integrity, &rmp->child_sa.esn,
			    child);

    cp_child_sa_keys (k, child);
  });
}

static void
vl_api_ikev2_child_sa_v2_dump_t_handler (vl_api_ikev2_child_sa_v2_dump_t *mp)
{
  ikev2_main_t *im = &ikev2_main;
  ikev2_sa_t *sa;
  ikev2_child_sa_t *child;
  u32 sai = mp->sa_index;

  if (pool_len (im->sas) <= sai || pool_is_free_index (im->sas, sai))
  return;

  sa = pool_elt_at_index (im->sas, sai);

  vec_foreach (child, sa->childs)
    {
      u32 child_sa_index = child - sa->childs;
      send_child_sa_v2 (child, mp, child_sa_index, sai);
    }
}

static void
  vl_api_ikev2_traffic_selector_dump_t_handler
  (vl_api_ikev2_traffic_selector_dump_t * mp)
{
  ikev2_main_t *im = &ikev2_main;
  ikev2_sa_t *sa;
  ikev2_child_sa_t *child;
  ikev2_ts_t *ts;
  u32 api_sa_index = mp->sa_index;
  u32 child_sa_index = mp->child_sa_index;
  u32 sai = api_sa_index;

  if (pool_len (im->sas) <= sai || pool_is_free_index (im->sas, sai))
    return;

  sa = pool_elt_at_index (im->sas, sai);

  if (vec_len (sa->childs) <= child_sa_index)
    return;

  child = vec_elt_at_index (sa->childs, child_sa_index);

  vec_foreach (ts, mp->is_initiator ? child->tsi : child->tsr)
  {
    vl_api_ikev2_traffic_selector_details_t *rmp = 0;
    int rv = 0;

    REPLY_MACRO2_ZERO_END (VL_API_IKEV2_TRAFFIC_SELECTOR_DETAILS, {
      rmp->ts.sa_index = api_sa_index;
      rmp->ts.child_sa_index = child_sa_index;
      cp_ts (&rmp->ts, ts, mp->is_initiator);
    });
  }
}

static void
vl_api_ikev2_nonce_get_t_handler (vl_api_ikev2_nonce_get_t * mp)
{
  ikev2_main_t *im = &ikev2_main;
  ikev2_sa_t *sa;
  u32 sai = mp->sa_index;
  vl_api_ikev2_nonce_get_reply_t *rmp = 0;
  u8 *nonce = 0;
  int rv = 0;

  if (pool_len (im->sas) <= sai || pool_is_free_index (im->sas, sai))
    rv = VNET_API_ERROR_NO_SUCH_ENTRY;
  else
    {
      sa = pool_elt_at_index (im->sas, sai);
      nonce = mp->is_initiator ? sa->i_nonce : sa->r_nonce;
    }

  int data_len = vec_len (nonce);

  REPLY_MACRO3_ZERO_END (VL_API_IKEV2_NONCE_GET_REPLY, data_len, {
    rmp->data_len = data_len;
    clib_memcpy (rmp->nonce, nonce, data_len);
  });
}

static void
vl_api_ikev2_plugin_get_version_t_handler (vl_api_ikev2_plugin_get_version_t *
					   mp)
{
  ikev2_main_t *im = &ikev2_main;
  vl_api_ikev2_plugin_get_version_reply_t *rmp;
  int msg_size = sizeof (*rmp);
  vl_api_registration_t *reg;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  rmp = vl_msg_api_alloc (msg_size);
  clib_memset (rmp, 0, msg_size);
  rmp->_vl_msg_id = VL_API_IKEV2_PLUGIN_GET_VERSION_REPLY + im->msg_id_base;
  rmp->context = mp->context;
  rmp->major = IKEV2_PLUGIN_VERSION_MAJOR;
  rmp->minor = IKEV2_PLUGIN_VERSION_MINOR;

  vl_api_send_msg_end (reg, rmp);
}

static void
  vl_api_ikev2_profile_set_liveness_t_handler
  (vl_api_ikev2_profile_set_liveness_t * mp)
{
  vl_api_ikev2_profile_set_liveness_reply_t *rmp;
  int rv = 0;
  clib_error_t *error;
  error = ikev2_set_liveness_params (mp->period, mp->max_retries);
  if (error)
    {
    log_err ("%U", format_clib_error, error);
    clib_error_free (error);
    rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_SET_LIVENESS_REPLY);
}

static void
vl_api_ikev2_plugin_set_sleep_interval_t_handler (
  vl_api_ikev2_plugin_set_sleep_interval_t *mp)
{
  vl_api_ikev2_plugin_set_sleep_interval_reply_t *rmp;
  int rv = 0;
  clib_error_t *error;
  error = ikev2_set_sleep_interval (clib_net_to_host_f64 (mp->timeout));

  if (error)
    {
    log_err ("%U", format_clib_error, error);
    clib_error_free (error);
    rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_PLUGIN_SET_SLEEP_INTERVAL_REPLY);
}

static void
vl_api_ikev2_get_sleep_interval_t_handler (
  vl_api_ikev2_get_sleep_interval_t *mp)
{
  vl_api_ikev2_get_sleep_interval_reply_t *rmp;
  int rv = 0;

  f64 sleep_interval = ikev2_get_sleep_interval ();

  REPLY_MACRO2_END (VL_API_IKEV2_GET_SLEEP_INTERVAL_REPLY,
		    ({ rmp->sleep_interval = clib_host_to_net_f64 (sleep_interval); }));
}

static void
vl_api_ikev2_profile_add_del_t_handler (vl_api_ikev2_profile_add_del_t * mp)
{
  vl_api_ikev2_profile_add_del_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;
  u8 *tmp = format (0, "%s", mp->name);
  error = ikev2_add_del_profile (vm, tmp, mp->is_add);
  vec_free (tmp);
  if (error)
    {
    log_err ("%U", format_clib_error, error);
    clib_error_free (error);
    rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_ADD_DEL_REPLY);
}

static void
  vl_api_ikev2_profile_set_auth_t_handler
  (vl_api_ikev2_profile_set_auth_t * mp)
{
  vl_api_ikev2_profile_set_auth_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;
  int data_len = mp->data_len;
  if (data_len > 0 && data_len <= IKEV2_MAX_DATA_LEN)
    {
      u8 *tmp = format (0, "%s", mp->name);
      u8 *data = vec_new (u8, data_len);
      clib_memcpy (data, mp->data, data_len);
      error =
	ikev2_set_profile_auth (vm, tmp, mp->auth_method, data, mp->is_hex);
      vec_free (tmp);
      vec_free (data);
      if (error)
	{
	  log_err ("%U", format_clib_error, error);
	  clib_error_free (error);
	  rv = VNET_API_ERROR_UNSPECIFIED;
	}
    }
  else
    rv = VNET_API_ERROR_INVALID_VALUE;
  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_SET_AUTH_REPLY);
}

static void
vl_api_ikev2_profile_set_ppk_t_handler (vl_api_ikev2_profile_set_ppk_t *mp)
{
  vl_api_ikev2_profile_set_ppk_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error = 0;
  size_t name_len = strnlen ((const char *) mp->name, sizeof (mp->name));
  u8 *tmp = format (0, "%.*s", (int) name_len, mp->name);

  if (!mp->is_set)
    {
      error = ikev2_set_profile_ppk (vm, tmp, 0, 0, 0, 0, 0, 0);
    }
  else
    {
      u16 id_len = mp->id_len;
      u32 secret_len = mp->secret_len;

      if ((mp->id_type == IKEV2_PPK_ID_TYPE_OPAQUE || mp->id_type == IKEV2_PPK_ID_TYPE_FIXED) &&
	  id_len > 0 && id_len <= sizeof (mp->id) && secret_len > 0 &&
	  secret_len <= IKEV2_MAX_DATA_LEN)
	{
	  u8 *id = 0;
	  u8 *secret = 0;

	  vec_add (id, mp->id, id_len);
	  vec_add (secret, mp->secret, secret_len);
	  error =
	    ikev2_set_profile_ppk (vm, tmp, 1, mp->id_type, id, secret, mp->is_hex, mp->mandatory);
	  vec_free (id);
	  clib_memset (secret, 0, vec_len (secret));
	  vec_free (secret);
	}
      else
	rv = VNET_API_ERROR_INVALID_VALUE;
    }

  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }

  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_SET_PPK_REPLY);
}

static void
vl_api_ikev2_profile_set_id_t_handler (vl_api_ikev2_profile_set_id_t * mp)
{
  vl_api_ikev2_profile_set_id_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;
  u8 *tmp __clib_vec_auto_free = format (0, "%s", mp->name);
  int data_len = mp->data_len;
  if (data_len > 0 && data_len <= IKEV2_MAX_DATA_LEN)
    {
      u8 *data = vec_new (u8, data_len);
      clib_memcpy (data, mp->data, data_len);
      error = ikev2_set_profile_id (vm, tmp, mp->id_type, data, mp->is_local);
      vec_free (data);
      if (error)
	{
	  log_err ("%U", format_clib_error, error);
	  clib_error_free (error);
	  rv = VNET_API_ERROR_UNSPECIFIED;
	}
    }
  else
    rv = VNET_API_ERROR_INVALID_VALUE;

  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_SET_ID_REPLY);
}

static void
  vl_api_ikev2_profile_set_udp_encap_t_handler
  (vl_api_ikev2_profile_set_udp_encap_t * mp)
{
  vl_api_ikev2_profile_set_udp_encap_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;
  u8 *tmp = format (0, "%s", mp->name);
  error = ikev2_set_profile_udp_encap (vm, tmp);
  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_SET_UDP_ENCAP_REPLY);
}

static void
vl_api_ikev2_profile_set_ts_t_handler (vl_api_ikev2_profile_set_ts_t * mp)
{
  vl_api_ikev2_profile_set_ts_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;
  u8 *tmp = format (0, "%s", mp->name);
  ip_address_t start_addr, end_addr;
  ip_address_decode2 (&mp->ts.start_addr, &start_addr);
  ip_address_decode2 (&mp->ts.end_addr, &end_addr);
  error = ikev2_set_profile_ts (vm, tmp, mp->ts.protocol_id, mp->ts.start_port, mp->ts.end_port,
				start_addr, end_addr, mp->ts.is_local);
  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_SET_TS_REPLY);
}

static void
vl_api_ikev2_set_local_key_t_handler (vl_api_ikev2_set_local_key_t * mp)
{
  vl_api_ikev2_set_local_key_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  error = ikev2_set_local_key (vm, mp->key_file);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_SET_LOCAL_KEY_REPLY);
}

static void
vl_api_ikev2_profile_set_auth_ca_t_handler (vl_api_ikev2_profile_set_auth_ca_t *mp)
{
  vl_api_ikev2_profile_set_auth_ca_reply_t *rmp;
  u8 *name = format (0, "%s", mp->name);
  u8 *file = format (0, "%s%c", mp->ca_file, 0);
  clib_error_t *error = ikev2_set_profile_auth_ca (vlib_get_main (), name, mp->auth_method, file);
  int rv = 0;

  vec_free (name);
  vec_free (file);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_SET_AUTH_CA_REPLY);
}

static void
vl_api_ikev2_set_local_cert_t_handler (vl_api_ikev2_set_local_cert_t *mp)
{
  vl_api_ikev2_set_local_cert_reply_t *rmp;
  u8 *file = format (0, "%s%c", mp->cert_file, 0);
  clib_error_t *error = ikev2_set_local_cert (vlib_get_main (), file);
  int rv = 0;

  vec_free (file);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_SET_LOCAL_CERT_REPLY);
}

static void
vl_api_ikev2_set_responder_hostname_t_handler (
  vl_api_ikev2_set_responder_hostname_t *mp)
{
  vl_api_ikev2_set_responder_hostname_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  u8 *tmp = format (0, "%s", mp->name);
  u8 *hn = format (0, "%s", mp->hostname);
  u32 sw_if_index = mp->sw_if_index;

  error = ikev2_set_profile_responder_hostname (vm, tmp, hn, sw_if_index);
  vec_free (tmp);
  vec_free (hn);

  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_SET_RESPONDER_HOSTNAME_REPLY);
}

static void
vl_api_ikev2_set_responder_t_handler (vl_api_ikev2_set_responder_t * mp)
{
  vl_api_ikev2_set_responder_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  u8 *tmp = format (0, "%s", mp->name);
  ip_address_t ip;
  ip_address_decode2 (&mp->responder.addr, &ip);
  u32 sw_if_index = mp->responder.sw_if_index;

  error = ikev2_set_profile_responder (vm, tmp, sw_if_index, ip);
  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_SET_RESPONDER_REPLY);
}

static void
vl_api_ikev2_set_ike_transforms_t_handler (vl_api_ikev2_set_ike_transforms_t *
					   mp)
{
  vl_api_ikev2_set_ike_transforms_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  u8 *tmp = format (0, "%s", mp->name);

  error =
    ikev2_set_profile_ike_transforms (vm, tmp, mp->tr.crypto_alg, mp->tr.integ_alg, mp->tr.prf_alg,
				      mp->tr.dh_group, mp->tr.crypto_key_size);
  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_SET_IKE_TRANSFORMS_REPLY);
}

static void
vl_api_ikev2_set_esp_transforms_t_handler (vl_api_ikev2_set_esp_transforms_t *
					   mp)
{
  vl_api_ikev2_set_esp_transforms_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  u8 *tmp = format (0, "%s", mp->name);

  error = ikev2_set_profile_esp_transforms (vm, tmp, mp->tr.crypto_alg, mp->tr.integ_alg,
					    mp->tr.crypto_key_size);
  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_SET_ESP_TRANSFORMS_REPLY);
}

static void
vl_api_ikev2_set_sa_lifetime_t_handler (vl_api_ikev2_set_sa_lifetime_t * mp)
{
  vl_api_ikev2_set_sa_lifetime_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  u8 *tmp = format (0, "%s", mp->name);

  error = ikev2_set_profile_sa_lifetime (vm, tmp, mp->lifetime, mp->lifetime_jitter, mp->handover,
					 mp->lifetime_maxdata);
  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_SET_SA_LIFETIME_REPLY);
}

static void
  vl_api_ikev2_profile_set_ipsec_udp_port_t_handler
  (vl_api_ikev2_profile_set_ipsec_udp_port_t * mp)
{
  vl_api_ikev2_profile_set_ipsec_udp_port_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();

  u8 *tmp = format (0, "%s", mp->name);

  rv = ikev2_set_profile_ipsec_udp_port (vm, tmp, mp->port, mp->is_set);
  vec_free (tmp);
  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_SET_IPSEC_UDP_PORT_REPLY);
}

static void
  vl_api_ikev2_set_tunnel_interface_t_handler
  (vl_api_ikev2_set_tunnel_interface_t * mp)
{
  vl_api_ikev2_set_tunnel_interface_reply_t *rmp;
  int rv = 0;

  VALIDATE_SW_IF_INDEX_END (mp);

  u8 *tmp = format (0, "%s", mp->name);
  clib_error_t *error;

  error = ikev2_set_profile_tunnel_interface (vlib_get_main (), tmp, mp->sw_if_index);

  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  vec_free (tmp);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO_END (VL_API_IKEV2_SET_TUNNEL_INTERFACE_REPLY);
}

static void
vl_api_ikev2_initiate_sa_init_t_handler (vl_api_ikev2_initiate_sa_init_t * mp)
{
  vl_api_ikev2_initiate_sa_init_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  u8 *tmp = format (0, "%s", mp->name);

  error = ikev2_initiate_sa_init (vm, tmp);
  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_INITIATE_SA_INIT_REPLY);
}

static void
vl_api_ikev2_initiate_del_ike_sa_t_handler (vl_api_ikev2_initiate_del_ike_sa_t
					    * mp)
{
  vl_api_ikev2_initiate_del_ike_sa_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  /* the wire has host byte order here */
  error = ikev2_initiate_delete_ike_sa (vm, clib_host_to_net_u64 (mp->ispi));
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_INITIATE_DEL_IKE_SA_REPLY);
}

static void
  vl_api_ikev2_initiate_del_child_sa_t_handler
  (vl_api_ikev2_initiate_del_child_sa_t * mp)
{
  vl_api_ikev2_initiate_del_child_sa_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  /* the wire has host byte order here */
  error = ikev2_initiate_delete_child_sa (vm, clib_host_to_net_u32 (mp->ispi));
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_INITIATE_DEL_CHILD_SA_REPLY);
}

static void
  vl_api_ikev2_profile_disable_natt_t_handler
  (vl_api_ikev2_profile_disable_natt_t * mp)
{
  vl_api_ikev2_profile_disable_natt_reply_t *rmp;
  int rv = 0;
  clib_error_t *error;

  u8 *tmp = format (0, "%s", mp->name);
  error = ikev2_profile_natt_disable (tmp);
  vec_free (tmp);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_PROFILE_DISABLE_NATT_REPLY);
}

static void
  vl_api_ikev2_initiate_rekey_child_sa_t_handler
  (vl_api_ikev2_initiate_rekey_child_sa_t * mp)
{
  vl_api_ikev2_initiate_rekey_child_sa_reply_t *rmp;
  int rv = 0;
  vlib_main_t *vm = vlib_get_main ();
  clib_error_t *error;

  /* the wire has host byte order here */
  error = ikev2_initiate_rekey_child_sa (vm, clib_host_to_net_u32 (mp->ispi));
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_INITIATE_REKEY_CHILD_SA_REPLY);
}

static void
vl_api_ikev2_set_ike_sa_lifetime_t_handler (vl_api_ikev2_set_ike_sa_lifetime_t *mp)
{
  vl_api_ikev2_set_ike_sa_lifetime_reply_t *rmp;
  u8 *name = format (0, "%s", mp->name);
  clib_error_t *error = ikev2_set_profile_ike_lifetime (name, mp->lifetime, mp->lifetime_jitter);
  int rv = 0;

  vec_free (name);
  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_SET_IKE_SA_LIFETIME_REPLY);
}

static void
vl_api_ikev2_initiate_rekey_ike_sa_t_handler (vl_api_ikev2_initiate_rekey_ike_sa_t *mp)
{
  vl_api_ikev2_initiate_rekey_ike_sa_reply_t *rmp;
  /* the wire has host byte order here */
  clib_error_t *error =
    ikev2_initiate_rekey_ike_sa (vlib_get_main (), clib_host_to_net_u64 (mp->ispi));
  int rv = 0;

  if (error)
    {
      log_err ("%U", format_clib_error, error);
      clib_error_free (error);
      rv = VNET_API_ERROR_UNSPECIFIED;
    }
  REPLY_MACRO_END (VL_API_IKEV2_INITIATE_REKEY_IKE_SA_REPLY);
}

#include <ikev2/ikev2.api.c>
static clib_error_t *
ikev2_api_init (vlib_main_t * vm)
{
  ikev2_main_t *im = &ikev2_main;

  /* Ask for a correctly-sized block of API message decode slots */
  im->msg_id_base = setup_message_id_table ();

  return 0;
}

VLIB_INIT_FUNCTION (ikev2_api_init);
