/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#include <vppinfra/clib.h>
#include <vppinfra/string.h>
#include <vppinfra/vec.h>
#include <vnet/crypto/crypto.h>
#include <pppoe/pppox/ppp_auth.h>
#include <pppoe/pppox/pppox.h>

#define PPP_PAP_RETRY_SEC	 3.0
#define PPP_PAP_DEF_MAX_TX	 10
#define PPP_CHAP_TIMEOUT_SEC	 15.0
#define PPP_DISCONNECT_AUTH_FAIL 5
#define PPP_CHAP_MD5_DIGEST_LEN	 16

/* CHAP-MD5 response, RFC 1994 Section 4.1: the digest is
 *
 *   MD5(Identifier || secret || challenge)
 *
 * with the identifier first, no length prefixes and no padding between the
 * three fields.  The vnet crypto hash API computes the MD5 digest over the
 * three chunk buffers; the caller passes the whole challenge value as
 * received. */
static int
ppp_auth_chap_md5_response (vlib_main_t *vm, u8 id, const u8 *secret, u32 secret_len,
			    const u8 *challenge, u32 challenge_len,
			    u8 digest[PPP_CHAP_MD5_DIGEST_LEN])
{
  vnet_crypto_op_chunk_t chunks[3] = {};
  vnet_crypto_hash_ctx_t *ctx;
  vnet_crypto_hash_op_t op = {};
  u16 n_chunks = 0;

  chunks[n_chunks].src = &id;
  chunks[n_chunks].len = 1;
  n_chunks++;
  if (secret_len > 0 && secret != 0)
    {
      chunks[n_chunks].src = (u8 *) secret;
      chunks[n_chunks].len = secret_len;
      n_chunks++;
    }
  if (challenge_len > 0 && challenge != 0)
    {
      chunks[n_chunks].src = (u8 *) challenge;
      chunks[n_chunks].len = challenge_len;
      n_chunks++;
    }

  ctx = vnet_crypto_hash_ctx_create (VNET_CRYPTO_HASH_ALG_MD5);
  if (ctx == 0)
    return -1;

  vnet_crypto_hash_op_init (&op);
  op.ctx = ctx;
  op.flags = VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS;
  op.chunk_index = 0;
  op.n_chunks = n_chunks;
  op.digest = digest;
  vnet_crypto_process_hash_ops (vm, &op, chunks, 1);
  vnet_crypto_hash_ctx_destroy (ctx);

  return op.status == VNET_CRYPTO_OP_STATUS_COMPLETED ? 0 : -1;
}

static void
ppp_auth_disarm (ppp_ctx_t *ctx)
{
  pppoeclient_tw_stop (&ctx->auth.auth_timer_handle);
}

static void
ppp_auth_arm_pap (ppp_ctx_t *ctx)
{
  pppoeclient_tw_start (&ctx->auth.auth_timer_handle, PPPOE_TW_KIND_AUTH, ctx->vif_index,
			PPP_PAP_RETRY_SEC);
}

static void
ppp_auth_arm_chap (ppp_ctx_t *ctx)
{
  pppoeclient_tw_start (&ctx->auth.auth_timer_handle, PPPOE_TW_KIND_AUTH, ctx->vif_index,
			PPP_CHAP_TIMEOUT_SEC);
}

static void
ppp_auth_fail (ppp_ctx_t *ctx, const char *reason)
{
  ppp_auth_disarm (ctx);
  if (ctx->auth.auth_failed_reported)
    return;
  ctx->auth.auth_failed_reported = 1;
  ctx->pending_disconnect_reason = PPP_DISCONNECT_AUTH_FAIL;
  if (ctx->hooks && ctx->hooks->on_note_disconnect_reason)
    ctx->hooks->on_note_disconnect_reason (ctx, PPP_DISCONNECT_AUTH_FAIL);
  ppp_lcp_close (ctx, reason);
}

static void
ppp_auth_send_pap_req (ppp_ctx_t *ctx)
{
  u8 buf[2 + PPP_MAX_CTRL_LEN];
  u32 ulen = clib_min ((u32) vec_len (ctx->auth.username), 255U);
  u32 plen = clib_min ((u32) vec_len (ctx->auth.password), 255U);
  u32 pkt_len = PPP_CTRL_HDR_LEN + 1U + ulen + 1U + plen;
  u32 pos;

  if (ctx->sw_if_index == ~0U || 2U + pkt_len > sizeof (buf))
    return;

  ctx->auth.pap_id++;
  ctx->auth.pap_tx_count++;

  ppp_put_u16_be (buf, PPP_PROTO_PAP);
  buf[2] = PPP_PAP_AUTH_REQ;
  buf[3] = ctx->auth.pap_id;
  ppp_put_u16_be (buf + 4, (u16) pkt_len);
  pos = 6;

  buf[pos++] = (u8) ulen;
  if (ulen > 0 && ctx->auth.username != 0)
    {
      clib_memcpy (buf + pos, ctx->auth.username, ulen);
      pos += ulen;
    }

  buf[pos++] = (u8) plen;
  if (plen > 0 && ctx->auth.password != 0)
    {
      clib_memcpy (buf + pos, ctx->auth.password, plen);
      pos += plen;
    }

  (void) pppoeclient_output_ctrl_pkt (ctx->sw_if_index, buf, (int) pos);
  pppoeclient_mem_zero_explicit (buf, pos);
  ppp_auth_arm_pap (ctx);
}

static void
ppp_auth_handle_pap (ppp_ctx_t *ctx, u8 code, u8 id, const u8 *data, u32 data_len)
{
  (void) data;
  (void) data_len;

  if (ctx->phase != PPP_PHASE_AUTHENTICATE || ctx->auth.negotiated_method != PPP_PROTO_PAP)
    return;

  if (ctx->auth.pap_state != PPP_PAP_STATE_AUTHREQ || id != ctx->auth.pap_id)
    return;

  if (code == PPP_PAP_AUTH_ACK)
    {
      ppp_auth_disarm (ctx);
      ctx->auth.pap_state = PPP_PAP_STATE_OPEN;
      ppp_lcp_set_phase (ctx, PPP_PHASE_NETWORK);
      if (ctx->hooks && ctx->hooks->on_network_start)
	ctx->hooks->on_network_start (ctx);
    }
  else if (code == PPP_PAP_AUTH_NAK)
    {
      ctx->auth.pap_state = PPP_PAP_STATE_BADAUTH;
      ppp_auth_fail (ctx, "PAP authentication failed");
    }
}

static void
ppp_auth_handle_chap (vlib_main_t *vm, ppp_ctx_t *ctx, u8 code, u8 id, const u8 *data, u32 data_len)
{
  if (ctx->phase < PPP_PHASE_AUTHENTICATE || !ctx->lcp.allow_chap_md5 ||
      ctx->auth.negotiated_method != PPP_PROTO_CHAP)
    return;

  if (code == PPP_CHAP_CHALLENGE)
    {
      u8 digest[PPP_CHAP_MD5_DIGEST_LEN] = {};
      u8 resp[2 + PPP_MAX_CTRL_LEN];
      u32 ulen = clib_min ((u32) vec_len (ctx->auth.username), 255U);
      u32 plen = vec_len (ctx->auth.password);
      u8 clen;
      u32 pkt_len;

      if (ctx->auth.chap_state == PPP_CHAP_STATE_IDLE ||
	  ctx->auth.chap_state == PPP_CHAP_STATE_FAILED)
	return;
      if (data_len < 1)
	return;
      clen = data[0];
      if ((u32) clen > data_len - 1)
	return;

      pkt_len = PPP_CTRL_HDR_LEN + 1U + PPP_CHAP_MD5_DIGEST_LEN + ulen;
      if (ctx->sw_if_index == ~0U || 2U + pkt_len > sizeof (resp))
	return;

      if (ppp_auth_chap_md5_response (vm, id, ctx->auth.password, plen, data + 1, clen, digest) !=
	  0)
	{
	  pppoeclient_mem_zero_explicit (digest, sizeof (digest));
	  ppp_auth_fail (ctx, "CHAP-MD5 unavailable");
	  return;
	}

      ppp_put_u16_be (resp, PPP_PROTO_CHAP);
      resp[2] = PPP_CHAP_RESPONSE;
      resp[3] = id;
      ppp_put_u16_be (resp + 4, (u16) pkt_len);
      resp[6] = PPP_CHAP_MD5_DIGEST_LEN;
      clib_memcpy (resp + 7, digest, PPP_CHAP_MD5_DIGEST_LEN);
      if (ulen > 0 && ctx->auth.username != 0)
	clib_memcpy (resp + 7 + PPP_CHAP_MD5_DIGEST_LEN, ctx->auth.username, ulen);

      (void) pppoeclient_output_ctrl_pkt (ctx->sw_if_index, resp, (int) (2U + pkt_len));

      pppoeclient_mem_zero_explicit (digest, sizeof (digest));
      pppoeclient_mem_zero_explicit (resp, 2U + pkt_len);

      ctx->auth.chap_id = id;
      ctx->auth.chap_state = (ctx->phase == PPP_PHASE_AUTHENTICATE) ?
			       PPP_CHAP_STATE_WAIT_RESULT :
			       PPP_CHAP_STATE_REAUTH_WAIT_RESULT;
      ppp_auth_arm_chap (ctx);
    }
  else if (code == PPP_CHAP_SUCCESS)
    {
      if ((ctx->auth.chap_state != PPP_CHAP_STATE_WAIT_RESULT &&
	   ctx->auth.chap_state != PPP_CHAP_STATE_REAUTH_WAIT_RESULT) ||
	  id != ctx->auth.chap_id)
	return;
      ppp_auth_disarm (ctx);
      ctx->auth.chap_flags |= PPP_CHAP_FLAG_DONE;
      ctx->auth.chap_state = PPP_CHAP_STATE_OPEN;
      if (ctx->phase == PPP_PHASE_AUTHENTICATE)
	{
	  ppp_lcp_set_phase (ctx, PPP_PHASE_NETWORK);
	  if (ctx->hooks && ctx->hooks->on_network_start)
	    ctx->hooks->on_network_start (ctx);
	}
    }
  else if (code == PPP_CHAP_FAILURE)
    {
      if ((ctx->auth.chap_state != PPP_CHAP_STATE_WAIT_RESULT &&
	   ctx->auth.chap_state != PPP_CHAP_STATE_REAUTH_WAIT_RESULT) ||
	  id != ctx->auth.chap_id)
	return;
      ctx->auth.chap_flags |= PPP_CHAP_FLAG_FAILED;
      ctx->auth.chap_state = PPP_CHAP_STATE_FAILED;
      ppp_auth_fail (ctx, "CHAP authentication failed");
    }
}

void
ppp_auth_init (ppp_ctx_t *ctx)
{
  ppp_auth_disarm (ctx);
  ctx->auth.negotiated_method = 0;
  ctx->auth.pap_state = PPP_PAP_STATE_IDLE;
  ctx->auth.pap_id = 0;
  ctx->auth.pap_tx_count = 0;
  if (ctx->auth.pap_max_tx == 0)
    ctx->auth.pap_max_tx = PPP_PAP_DEF_MAX_TX;
  ctx->auth.chap_flags = 0;
  ctx->auth.chap_state = PPP_CHAP_STATE_IDLE;
  ctx->auth.chap_id = 0;
  ctx->auth.auth_timer_handle = ~0U;
  ctx->auth.auth_failed_reported = 0;
}

void
ppp_auth_set_credentials (ppp_ctx_t *ctx, const u8 *user, u32 user_len, const u8 *pass,
			  u32 pass_len)
{
  if (ctx->auth.username)
    pppoeclient_mem_zero_explicit (ctx->auth.username, vec_len (ctx->auth.username));
  vec_free (ctx->auth.username);
  if (user && user_len > 0)
    {
      vec_validate (ctx->auth.username, user_len - 1);
      clib_memcpy (ctx->auth.username, user, user_len);
    }

  if (ctx->auth.password)
    pppoeclient_mem_zero_explicit (ctx->auth.password, vec_len (ctx->auth.password));
  vec_free (ctx->auth.password);
  if (pass && pass_len > 0)
    {
      vec_validate (ctx->auth.password, pass_len - 1);
      clib_memcpy (ctx->auth.password, pass, pass_len);
    }
}

void
ppp_auth_clear_credentials (ppp_ctx_t *ctx)
{
  ppp_auth_set_credentials (ctx, 0, 0, 0, 0);
}

void
ppp_auth_start (ppp_ctx_t *ctx)
{
  ppp_auth_disarm (ctx);
  ctx->auth.auth_failed_reported = 0;
  ctx->auth.negotiated_method = ctx->lcp.auth_proto;

  if (ctx->lcp.auth_proto == PPP_PROTO_PAP)
    {
      ctx->auth.pap_state = PPP_PAP_STATE_AUTHREQ;
      ctx->auth.pap_tx_count = 0;
      ctx->auth.pap_id = 0;
      if (ctx->auth.pap_max_tx == 0)
	ctx->auth.pap_max_tx = PPP_PAP_DEF_MAX_TX;
      ppp_auth_send_pap_req (ctx);
    }
  else if (ctx->lcp.auth_proto == PPP_PROTO_CHAP)
    {
      ctx->auth.chap_flags = PPP_CHAP_FLAG_LOWERUP | PPP_CHAP_FLAG_STARTED;
      ctx->auth.chap_state = PPP_CHAP_STATE_WAIT_CHALLENGE;
      ctx->auth.chap_id = 0;
      ppp_auth_arm_chap (ctx);
    }
}

void
ppp_auth_stop (ppp_ctx_t *ctx)
{
  ppp_auth_disarm (ctx);
  ctx->auth.negotiated_method = 0;
  ctx->auth.pap_state = PPP_PAP_STATE_IDLE;
  ctx->auth.chap_flags = 0;
  ctx->auth.chap_state = PPP_CHAP_STATE_IDLE;
  ctx->auth.chap_id = 0;
}

void
ppp_auth_timeout (ppp_ctx_t *ctx)
{
  if (ctx->auth.negotiated_method == PPP_PROTO_PAP)
    {
      if (ctx->phase != PPP_PHASE_AUTHENTICATE || ctx->auth.pap_state != PPP_PAP_STATE_AUTHREQ)
	return;

      if (ctx->auth.pap_tx_count >= ctx->auth.pap_max_tx)
	{
	  ctx->auth.pap_state = PPP_PAP_STATE_BADAUTH;
	  ppp_auth_fail (ctx, "PAP authentication timeout");
	  return;
	}

      ppp_auth_send_pap_req (ctx);
      return;
    }

  if (ctx->auth.negotiated_method == PPP_PROTO_CHAP)
    {
      u8 initial_pending = (ctx->phase == PPP_PHASE_AUTHENTICATE &&
			    (ctx->auth.chap_state == PPP_CHAP_STATE_WAIT_CHALLENGE ||
			     ctx->auth.chap_state == PPP_CHAP_STATE_WAIT_RESULT));
      u8 reauth_pending = (ctx->phase == PPP_PHASE_NETWORK &&
			   ctx->auth.chap_state == PPP_CHAP_STATE_REAUTH_WAIT_RESULT);

      if (!initial_pending && !reauth_pending)
	return;

      ctx->auth.chap_flags |= PPP_CHAP_FLAG_FAILED;
      ctx->auth.chap_state = PPP_CHAP_STATE_FAILED;
      ppp_auth_fail (ctx, "CHAP authentication timeout");
    }
}

void
ppp_auth_input (vlib_main_t *vm, ppp_ctx_t *ctx, u16 protocol, const u8 *pkt, u32 len)
{
  u8 code, id;
  u16 decl_len;
  const u8 *data;
  u32 data_len;

  if (pkt == 0 || len < PPP_CTRL_HDR_LEN)
    return;

  code = pkt[0];
  id = pkt[1];
  decl_len = ppp_get_u16_be (pkt + 2);
  if (decl_len < PPP_CTRL_HDR_LEN || decl_len > len)
    return;

  data = pkt + PPP_CTRL_HDR_LEN;
  data_len = (u32) decl_len - PPP_CTRL_HDR_LEN;

  if (protocol == PPP_PROTO_PAP)
    ppp_auth_handle_pap (ctx, code, id, data, data_len);
  else if (protocol == PPP_PROTO_CHAP)
    ppp_auth_handle_chap (vm, ctx, code, id, data, data_len);
}
