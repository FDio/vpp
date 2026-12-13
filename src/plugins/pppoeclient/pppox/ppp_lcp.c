/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#include <vppinfra/clib.h>
#include <vppinfra/random.h>
#include <vppinfra/string.h>
#include <pppoeclient/pppox/ppp_lcp.h>
#include <pppoeclient/pppox/pppox.h>

#define PPP_LCP_DEF_ECHO_INTERVAL 10
#define PPP_LCP_DEF_ECHO_FAILS	  5
#define PPP_LCP_DEF_LOOPBACK_FAIL 10
#define PPP_LCP_PROTREJ_WIN_SEC	  0.1
#define PPP_LCP_PROTREJ_BURST_MAX 10
#define PPP_DISCONNECT_ECHO_TO	  2
#define PPP_DISCONNECT_AUTH_FAIL  5

static u32
ppp_lcp_next_magic (ppp_ctx_t *ctx, u32 avoid1, u32 avoid2)
{
  u32 val = 0;
  u32 tries;

  for (tries = 0; tries < 16; tries++)
    {
      if (ctx->rng_seed)
	val = random_u32 (ctx->rng_seed);
      else
	val ^= (u32) clib_cpu_time_now () ^ 0x9e3779b9U;
      if (val != 0 && val != avoid1 && val != avoid2)
	return val;
    }
  val = 0x4c435031U;
  while (val == avoid1 || val == avoid2 || val == 0)
    val++;
  return val;
}

static void
ppp_lcp_disarm_echo (ppp_ctx_t *ctx)
{
  pppoeclient_tw_stop (&ctx->lcp.echo_timer_handle);
}

static void
ppp_lcp_arm_echo (ppp_ctx_t *ctx)
{
  if (ctx->lcp.lcp_echo_interval == 0)
    return;

  pppoeclient_tw_start (&ctx->lcp.echo_timer_handle, PPPOE_TW_KIND_LCP_ECHO, ctx->vif_index,
			(f64) ctx->lcp.lcp_echo_interval);
}

void
ppp_lcp_set_phase (ppp_ctx_t *ctx, ppp_phase_t phase)
{
  ctx->phase = phase;
  if (ctx->hooks && ctx->hooks->on_phase_change)
    ctx->hooks->on_phase_change (ctx, phase);
}

static int
ppp_lcp_append_tlv (u8 *buf, u32 *pos, u32 max_len, const u8 *tlv, u32 tlv_len)
{
  if (*pos + tlv_len > max_len)
    return -1;
  clib_memcpy (buf + *pos, tlv, tlv_len);
  *pos += tlv_len;
  return 0;
}

static_always_inline u16
ppp_lcp_carrier_cap (const ppp_ctx_t *ctx)
{
  return (ctx && ctx->lcp.max_payload >= PPP_MIN_MRU) ? ctx->lcp.max_payload : PPP_PPPOE_DEF_MRU;
}

static void
ppp_lcp_reset_ci (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);
  u16 carrier_cap;
  u16 want_mru;

  if (ctx == 0)
    return;

  carrier_cap = ppp_lcp_carrier_cap (ctx);
  want_mru =
    ctx->lcp.configured_mru ? clib_min (ctx->lcp.configured_mru, carrier_cap) : carrier_cap;
  if (want_mru < PPP_MIN_MRU)
    want_mru = PPP_MIN_MRU;

  ctx->lcp.want_mru = want_mru;
  ctx->lcp.got_mru = want_mru;
  ctx->lcp.got_mru_neg = 1;

  ctx->lcp.got_magic_neg = ctx->lcp.want_magic_neg;
  if (ctx->lcp.got_magic_neg)
    {
      ctx->lcp.want_magic = ppp_lcp_next_magic (ctx, 0, 0);
      ctx->lcp.got_magic = ctx->lcp.want_magic;
    }
  else
    {
      ctx->lcp.want_magic = 0;
      ctx->lcp.got_magic = 0;
    }

  ctx->lcp.loopback_count = 0;
  ctx->lcp.peer_mru_neg = 0;
  ctx->lcp.peer_mru = clib_min ((u16) PPP_DEF_MRU, carrier_cap);
  ctx->lcp.peer_magic_neg = 0;
  ctx->lcp.peer_magic = 0;
  ctx->lcp.peer_auth_neg = 0;
  ctx->lcp.auth_proto = 0;
  ctx->lcp.auth_mdtype = 0;
}

static u32
ppp_lcp_add_ci (ppp_fsm_t *f, u8 *buf, u32 max_len)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);
  u32 pos = 0;

  if (ctx == 0)
    return 0;

  if (ctx->lcp.got_mru_neg && pos + 4 <= max_len)
    {
      buf[pos++] = PPP_LCP_OPT_MRU;
      buf[pos++] = 4;
      ppp_put_u16_be (buf + pos, ctx->lcp.got_mru);
      pos += 2;
    }

  if (ctx->lcp.got_magic_neg && pos + 6 <= max_len)
    {
      buf[pos++] = PPP_LCP_OPT_MAGICNUMBER;
      buf[pos++] = 6;
      ppp_put_u32_be (buf + pos, ctx->lcp.got_magic);
      pos += 4;
    }

  return pos;
}

static int
ppp_lcp_ack_ci (ppp_fsm_t *f, const u8 *buf, u32 len)
{
  u8 expected[16];
  u32 expected_len;

  if (ppp_fsm_get_ctx (f) == 0)
    return -1;

  expected_len = ppp_lcp_add_ci (f, expected, sizeof (expected));

  if (len != expected_len)
    return -1;
  if (expected_len > 0 && clib_memcmp (buf, expected, expected_len) != 0)
    return -1;

  return 0;
}

static int
ppp_lcp_nak_ci (ppp_fsm_t *f, const u8 *buf, u32 len, u8 treat_as_reject)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);
  u32 pos = 0;
  u16 carrier_cap;
  u16 mru_cap;
  u16 orig_got_mru;
  u8 orig_got_mru_neg;
  u32 orig_got_magic;
  u8 orig_got_magic_neg;
  u16 cand_got_mru;
  u8 cand_got_mru_neg;
  u32 cand_got_magic;
  u8 cand_got_magic_neg;
  u8 need_new_magic = 0;
  u32 avoid_magic = 0;
  u8 progressed;

  if (ctx == 0 || len == 0)
    return -1;

  carrier_cap = ppp_lcp_carrier_cap (ctx);
  mru_cap = carrier_cap;
  if (ctx->lcp.configured_mru > 0 && ctx->lcp.configured_mru < mru_cap)
    mru_cap = ctx->lcp.configured_mru;
  if (mru_cap < PPP_MIN_MRU)
    mru_cap = PPP_MIN_MRU;

  orig_got_mru = ctx->lcp.got_mru;
  orig_got_mru_neg = ctx->lcp.got_mru_neg;
  orig_got_magic = ctx->lcp.got_magic;
  orig_got_magic_neg = ctx->lcp.got_magic_neg;

  cand_got_mru = orig_got_mru;
  cand_got_mru_neg = orig_got_mru_neg;
  cand_got_magic = orig_got_magic;
  cand_got_magic_neg = orig_got_magic_neg;

  while (pos < len)
    {
      u8 opt_type, opt_len;

      if (len - pos < PPP_OPT_HDR_LEN)
	return -1;
      opt_type = buf[pos];
      opt_len = buf[pos + 1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > len)
	return -1;

      if (opt_type == PPP_LCP_OPT_MRU)
	{
	  if (opt_len != 4)
	    return -1;
	  if (treat_as_reject)
	    {
	      if (cand_got_mru_neg)
		{
		  cand_got_mru_neg = 0;
		  cand_got_mru = clib_min ((u16) PPP_DEF_MRU, carrier_cap);
		}
	    }
	  else if (cand_got_mru_neg)
	    {
	      u16 suggested = ppp_get_u16_be (buf + pos + 2);
	      cand_got_mru = clib_min (clib_max (suggested, (u16) PPP_MIN_MRU), mru_cap);
	    }
	}
      else if (opt_type == PPP_LCP_OPT_MAGICNUMBER)
	{
	  if (opt_len != 6)
	    return -1;
	  if (treat_as_reject)
	    {
	      if (cand_got_magic_neg)
		{
		  cand_got_magic_neg = 0;
		  cand_got_magic = 0;
		  need_new_magic = 0;
		}
	    }
	  else if (cand_got_magic_neg)
	    {
	      avoid_magic = ppp_get_u32_be (buf + pos + 2);
	      need_new_magic = 1;
	    }
	}

      pos += opt_len;
    }

  if (need_new_magic && cand_got_magic_neg)
    cand_got_magic = ppp_lcp_next_magic (ctx, orig_got_magic, avoid_magic);

  /* Require net configuration progress across the full Nak packet so
   * duplicate contradicting options (e.g. MRU A->B->A) cannot fake progress. */
  progressed = (cand_got_mru_neg != orig_got_mru_neg) ||
	       (cand_got_mru_neg && cand_got_mru != orig_got_mru) ||
	       (cand_got_magic_neg != orig_got_magic_neg) ||
	       (cand_got_magic_neg && cand_got_magic != orig_got_magic);
  if (!progressed)
    return -1;

  ctx->lcp.got_mru = cand_got_mru;
  ctx->lcp.got_mru_neg = cand_got_mru_neg;
  ctx->lcp.got_magic_neg = cand_got_magic_neg;
  ctx->lcp.got_magic = cand_got_magic;

  return 0;
}

static int
ppp_lcp_rej_ci (ppp_fsm_t *f, const u8 *buf, u32 len)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);
  u32 pos = 0;
  u16 carrier_cap;
  u16 cand_got_mru;
  u8 cand_got_mru_neg;
  u32 cand_got_magic;
  u8 cand_got_magic_neg;
  u8 progressed = 0;

  if (ctx == 0 || len == 0)
    return -1;

  carrier_cap = ppp_lcp_carrier_cap (ctx);
  cand_got_mru = ctx->lcp.got_mru;
  cand_got_mru_neg = ctx->lcp.got_mru_neg;
  cand_got_magic = ctx->lcp.got_magic;
  cand_got_magic_neg = ctx->lcp.got_magic_neg;

  while (pos < len)
    {
      u8 opt_type, opt_len;

      if (len - pos < PPP_OPT_HDR_LEN)
	return -1;
      opt_type = buf[pos];
      opt_len = buf[pos + 1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > len)
	return -1;

      if (opt_type == PPP_LCP_OPT_MRU)
	{
	  if (opt_len != 4 || !cand_got_mru_neg)
	    return -1;
	  cand_got_mru_neg = 0;
	  cand_got_mru = clib_min ((u16) PPP_DEF_MRU, carrier_cap);
	  progressed = 1;
	}
      else if (opt_type == PPP_LCP_OPT_MAGICNUMBER)
	{
	  if (opt_len != 6 || !cand_got_magic_neg)
	    return -1;
	  cand_got_magic_neg = 0;
	  cand_got_magic = 0;
	  progressed = 1;
	}
      else
	{
	  return -1;
	}

      pos += opt_len;
    }

  if (!progressed)
    return -1;

  ctx->lcp.got_mru = cand_got_mru;
  ctx->lcp.got_mru_neg = cand_got_mru_neg;
  ctx->lcp.got_magic_neg = cand_got_magic_neg;
  ctx->lcp.got_magic = cand_got_magic;

  return 0;
}

static int
ppp_lcp_suggest_auth (ppp_ctx_t *ctx, u8 *nak_buf, u32 *nak_len, u32 max_len)
{
  if (ctx->lcp.allow_chap_md5)
    {
      u8 opt[5] = { PPP_LCP_OPT_AUTHTYPE, 5, 0, 0, PPP_CHAP_ALG_MD5 };
      ppp_put_u16_be (opt + 2, PPP_PROTO_CHAP);
      return ppp_lcp_append_tlv (nak_buf, nak_len, max_len, opt, sizeof (opt));
    }
  else if (ctx->lcp.allow_pap)
    {
      u8 opt[4] = { PPP_LCP_OPT_AUTHTYPE, 4, 0, 0 };
      ppp_put_u16_be (opt + 2, PPP_PROTO_PAP);
      return ppp_lcp_append_tlv (nak_buf, nak_len, max_len, opt, sizeof (opt));
    }
  return 0;
}

static u8
ppp_lcp_req_ci (ppp_fsm_t *f, const u8 *in, u32 in_len, u8 *reply_buf, u32 *reply_len,
		u32 max_reply_len, u8 reject_if_disagree)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);
  u8 nak_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u8 rej_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u32 nak_len = 0;
  u32 rej_len = 0;
  u32 cap = clib_min (max_reply_len, (u32) sizeof (rej_buf));
  u32 pos = 0;
  u16 carrier_cap;
  u16 cand_mru;
  u8 cand_mru_neg = 0;
  u32 cand_magic = 0;
  u8 cand_magic_neg = 0;
  u16 cand_auth = 0;
  u8 cand_mdtype = 0;
  u8 cand_auth_neg = 0;
  u8 seen_auth_opt = 0;
  u8 loopback_detected = 0;
  u8 force_rej = 0;
  u8 overflow = 0;

  if (ctx == 0 || in_len > cap)
    {
      *reply_len = 0;
      return 0;
    }

  carrier_cap = ppp_lcp_carrier_cap (ctx);
  cand_mru = clib_min ((u16) PPP_DEF_MRU, carrier_cap);

  while (pos < in_len)
    {
      u8 opt_type, opt_len;
      const u8 *opt = in + pos;

      if (in_len - pos < PPP_OPT_HDR_LEN)
	{
	  force_rej = 1;
	  break;
	}
      opt_type = opt[0];
      opt_len = opt[1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > in_len)
	{
	  force_rej = 1;
	  break;
	}

      switch (opt_type)
	{
	case PPP_LCP_OPT_MRU:
	  if (opt_len != 4)
	    overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
	  else
	    {
	      u16 mru = ppp_get_u16_be (opt + 2);
	      if (mru < PPP_MIN_MRU)
		{
		  if (reject_if_disagree)
		    overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
		  else
		    {
		      u8 sug[4] = { PPP_LCP_OPT_MRU, 4, 0, 0 };
		      ppp_put_u16_be (sug + 2, PPP_MIN_MRU);
		      overflow |=
			(ppp_lcp_append_tlv (nak_buf, &nak_len, cap, sug, sizeof (sug)) != 0);
		    }
		}
	      else
		{
		  cand_mru_neg = 1;
		  cand_mru = mru;
		}
	    }
	  break;

	case PPP_LCP_OPT_MAGICNUMBER:
	  if (opt_len != 6)
	    overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
	  else
	    {
	      u32 magic = ppp_get_u32_be (opt + 2);
	      if (magic == 0)
		{
		  if (reject_if_disagree)
		    overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
		  else
		    {
		      u8 sug[6] = { PPP_LCP_OPT_MAGICNUMBER, 6, 0, 0, 0, 0 };
		      u32 new_magic = ppp_lcp_next_magic (
			ctx, ctx->lcp.got_magic_neg ? ctx->lcp.got_magic : 0, 0);
		      ppp_put_u32_be (sug + 2, new_magic);
		      overflow |=
			(ppp_lcp_append_tlv (nak_buf, &nak_len, cap, sug, sizeof (sug)) != 0);
		    }
		}
	      else if (ctx->lcp.got_magic_neg && magic == ctx->lcp.got_magic)
		{
		  loopback_detected = 1;
		  if (reject_if_disagree)
		    overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
		  else
		    {
		      u8 sug[6] = { PPP_LCP_OPT_MAGICNUMBER, 6, 0, 0, 0, 0 };
		      u32 new_magic = ppp_lcp_next_magic (ctx, ctx->lcp.got_magic, magic);
		      ppp_put_u32_be (sug + 2, new_magic);
		      overflow |=
			(ppp_lcp_append_tlv (nak_buf, &nak_len, cap, sug, sizeof (sug)) != 0);
		    }
		}
	      else
		{
		  cand_magic_neg = 1;
		  cand_magic = magic;
		}
	    }
	  break;

	case PPP_LCP_OPT_AUTHTYPE:
	  if (opt_len < 4)
	    {
	      overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
	      break;
	    }
	  if (seen_auth_opt)
	    {
	      /* Bound repeated CI_AUTHTYPE floods (e.g. 100x EAP) cleanly */
	      if (cand_auth_neg || (!ctx->lcp.allow_chap_md5 && !ctx->lcp.allow_pap))
		overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
	      break;
	    }
	  seen_auth_opt = 1;
	  {
	    u16 aproto = ppp_get_u16_be (opt + 2);
	    if (aproto == PPP_PROTO_CHAP)
	      {
		if (opt_len == 5 && opt[4] == PPP_CHAP_ALG_MD5 && ctx->lcp.allow_chap_md5)
		  {
		    cand_auth_neg = 1;
		    cand_auth = PPP_PROTO_CHAP;
		    cand_mdtype = PPP_CHAP_ALG_MD5;
		  }
		else if ((!ctx->lcp.allow_chap_md5 && !ctx->lcp.allow_pap) || reject_if_disagree)
		  overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
		else
		  overflow |= (ppp_lcp_suggest_auth (ctx, nak_buf, &nak_len, cap) != 0);
	      }
	    else if (aproto == PPP_PROTO_PAP)
	      {
		if (opt_len == 4 && ctx->lcp.allow_pap)
		  {
		    cand_auth_neg = 1;
		    cand_auth = PPP_PROTO_PAP;
		    cand_mdtype = 0;
		  }
		else if ((!ctx->lcp.allow_chap_md5 && !ctx->lcp.allow_pap) || reject_if_disagree)
		  overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
		else
		  overflow |= (ppp_lcp_suggest_auth (ctx, nak_buf, &nak_len, cap) != 0);
	      }
	    else
	      {
		if ((!ctx->lcp.allow_chap_md5 && !ctx->lcp.allow_pap) || reject_if_disagree)
		  overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
		else
		  overflow |= (ppp_lcp_suggest_auth (ctx, nak_buf, &nak_len, cap) != 0);
	      }
	  }
	  break;

	default:
	  overflow |= (ppp_lcp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len) != 0);
	  break;
	}

      pos += opt_len;
    }

  if (overflow)
    {
      *reply_len = 0;
      return 0;
    }

  if (loopback_detected)
    {
      ctx->lcp.loopback_count++;
      if (ctx->lcp.loopback_count >= PPP_LCP_DEF_LOOPBACK_FAIL)
	{
	  ppp_lcp_close (ctx, "Loopback detected");
	  *reply_len = 0;
	  return 0;
	}
    }
  else if (cand_magic_neg)
    {
      ctx->lcp.loopback_count = 0;
    }

  if (rej_len > 0 || force_rej)
    {
      if (rej_len > 0)
	clib_memcpy (reply_buf, rej_buf, rej_len);
      *reply_len = rej_len;
      return PPP_CODE_CONF_REJ;
    }

  if (nak_len > 0)
    {
      clib_memcpy (reply_buf, nak_buf, nak_len);
      *reply_len = nak_len;
      return PPP_CODE_CONF_NAK;
    }

  ctx->lcp.peer_mru_neg = cand_mru_neg;
  ctx->lcp.peer_mru = cand_mru_neg ? cand_mru : clib_min ((u16) PPP_DEF_MRU, carrier_cap);
  ctx->lcp.peer_magic_neg = cand_magic_neg;
  ctx->lcp.peer_magic = cand_magic;
  ctx->lcp.peer_auth_neg = cand_auth_neg;
  ctx->lcp.auth_proto = cand_auth;
  ctx->lcp.auth_mdtype = cand_mdtype;

  *reply_len = in_len;
  if (in_len > 0)
    clib_memcpy (reply_buf, in, in_len);

  return PPP_CODE_CONF_ACK;
}

static void
ppp_lcp_starting (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);

  if (ctx == 0)
    return;
  ppp_lcp_set_phase (ctx, PPP_PHASE_ESTABLISH);
}

static void
ppp_lcp_up (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);
  u32 carrier_cap;
  u32 peer_mru;
  u32 tx_mtu;

  if (ctx == 0)
    return;

  carrier_cap = ppp_lcp_carrier_cap (ctx);
  peer_mru = ctx->lcp.peer_mru_neg ? ctx->lcp.peer_mru : PPP_DEF_MRU;
  tx_mtu = clib_min (peer_mru, carrier_cap);

  if (ctx->hooks && ctx->hooks->on_mtu_change)
    ctx->hooks->on_mtu_change (ctx, tx_mtu);

  ctx->lcp.echo_pending = 0;
  ctx->lcp.echo_seq = 0;
  ppp_lcp_arm_echo (ctx);

  ppp_lcp_set_phase (ctx, PPP_PHASE_AUTHENTICATE);
  if (ctx->lcp.peer_auth_neg && ctx->lcp.auth_proto != 0)
    {
      if (ctx->hooks && ctx->hooks->on_auth_start)
	ctx->hooks->on_auth_start (ctx);
    }
  else
    {
      ppp_lcp_set_phase (ctx, PPP_PHASE_NETWORK);
      if (ctx->hooks && ctx->hooks->on_network_start)
	ctx->hooks->on_network_start (ctx);
    }
}

static void
ppp_lcp_down (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);

  if (ctx == 0)
    return;

  ppp_lcp_disarm_echo (ctx);
  if (ctx->hooks && ctx->hooks->on_network_stop)
    ctx->hooks->on_network_stop (ctx);
  if (ctx->hooks && ctx->hooks->on_auth_stop)
    ctx->hooks->on_auth_stop (ctx);
  ppp_lcp_set_phase (ctx, PPP_PHASE_ESTABLISH);
}

static void
ppp_lcp_finished (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);
  u8 reason;

  if (ctx == 0)
    return;

  reason = ctx->pending_disconnect_reason;
  ctx->pending_disconnect_reason = 0;
  ppp_lcp_disarm_echo (ctx);
  if (ctx->hooks && ctx->hooks->on_network_stop)
    ctx->hooks->on_network_stop (ctx);
  if (ctx->hooks && ctx->hooks->on_auth_stop)
    ctx->hooks->on_auth_stop (ctx);
  ppp_lcp_set_phase (ctx, PPP_PHASE_DEAD);
  if (ctx->hooks && ctx->hooks->on_link_down)
    ctx->hooks->on_link_down (ctx, reason);
}

static int
ppp_lcp_ext_code (ppp_fsm_t *f, u8 code, u8 id, const u8 *data, u32 len)
{
  ppp_ctx_t *ctx = ppp_fsm_get_ctx (f);

  if (ctx == 0)
    return 1;

  switch (code)
    {
    case PPP_CODE_PROT_REJ:
      if (f->state != PPP_FSM_OPENED || len < 2)
	return 1;
      {
	u16 rej_proto = ppp_get_u16_be (data);
	if (rej_proto == PPP_PROTO_LCP)
	  ppp_fsm_protrej (f);
	else if (rej_proto == PPP_PROTO_IPCP)
	  ppp_fsm_protrej (&ctx->ipcp_fsm);
	else if (rej_proto == PPP_PROTO_IPV6CP)
	  ppp_fsm_protrej (&ctx->ipv6cp_fsm);
	else if ((rej_proto == PPP_PROTO_PAP || rej_proto == PPP_PROTO_CHAP) &&
		 ctx->phase == PPP_PHASE_AUTHENTICATE)
	  {
	    ctx->pending_disconnect_reason = PPP_DISCONNECT_AUTH_FAIL;
	    if (ctx->hooks && ctx->hooks->on_note_disconnect_reason)
	      ctx->hooks->on_note_disconnect_reason (ctx, PPP_DISCONNECT_AUTH_FAIL);
	    ppp_lcp_close (ctx, "Auth protocol rejected");
	  }
      }
      return 1;

    case PPP_CODE_ECHO_REQ:
      if (f->state != PPP_FSM_OPENED || len < 4 ||
	  len > ppp_fsm_max_ctrl_len (f) - PPP_CTRL_HDR_LEN)
	return 1;
      {
	u32 peer_magic = ppp_get_u32_be (data);
	u8 reply[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];

	if (ctx->lcp.got_magic_neg && peer_magic != 0 && peer_magic == ctx->lcp.got_magic)
	  return 1;

	clib_memcpy (reply, data, len);
	ppp_put_u32_be (reply, ctx->lcp.got_magic_neg ? ctx->lcp.got_magic : 0);
	ppp_fsm_send (f, PPP_CODE_ECHO_REPLY, id, reply, len);
      }
      return 1;

    case PPP_CODE_ECHO_REPLY:
      if (f->state != PPP_FSM_OPENED || len < 4)
	return 1;
      {
	u32 peer_magic = ppp_get_u32_be (data);
	if (ctx->lcp.got_magic_neg && peer_magic != 0 && peer_magic == ctx->lcp.got_magic)
	  return 1;
	if (ctx->lcp.echo_pending == 0 || (u8) (ctx->lcp.echo_seq - id) >= ctx->lcp.echo_pending)
	  return 1;
	ctx->lcp.echo_pending = 0;
      }
      return 1;

    case PPP_CODE_DISCARD_REQ:
      return 1;

    default:
      return 0;
    }
}

static const ppp_fsm_ops_t ppp_lcp_fsm_ops = {
  .name = "LCP",
  .reset_ci = ppp_lcp_reset_ci,
  .add_ci = ppp_lcp_add_ci,
  .ack_ci = ppp_lcp_ack_ci,
  .nak_ci = ppp_lcp_nak_ci,
  .rej_ci = ppp_lcp_rej_ci,
  .req_ci = ppp_lcp_req_ci,
  .up = ppp_lcp_up,
  .down = ppp_lcp_down,
  .starting = ppp_lcp_starting,
  .finished = ppp_lcp_finished,
  .ext_code = ppp_lcp_ext_code,
};

void
ppp_lcp_init (ppp_ctx_t *ctx)
{
  u16 carrier_cap;
  u16 want_mru;

  ppp_lcp_disarm_echo (ctx);

  ctx->lcp_fsm.ops = &ppp_lcp_fsm_ops;
  ctx->lcp_fsm.vif_index = ctx->vif_index;
  ctx->lcp_fsm.sw_if_index = ctx->sw_if_index;
  ctx->lcp_fsm.protocol = PPP_PROTO_LCP;
  ctx->lcp_fsm.timer_kind = PPPOE_TW_KIND_LCP_FSM;
  ctx->lcp_fsm.timeout_sec = 3;
  ctx->lcp_fsm.max_conf_tx = 10;
  ctx->lcp_fsm.max_term_tx = 2;
  ctx->lcp_fsm.max_nak_loops = 5;
  ppp_fsm_init (&ctx->lcp_fsm);

  ctx->lcp.allow_pap = 1;
  ctx->lcp.allow_chap_md5 = 1;
  ctx->lcp.want_magic_neg = 1;
  ctx->lcp.lcp_echo_interval = PPP_LCP_DEF_ECHO_INTERVAL;
  ctx->lcp.lcp_echo_fails = PPP_LCP_DEF_ECHO_FAILS;
  ctx->lcp.echo_pending = 0;
  ctx->lcp.echo_seq = 0;
  ctx->lcp.echo_timer_handle = ~0U;
  ctx->lcp.loopback_count = 0;

  carrier_cap = ppp_lcp_carrier_cap (ctx);
  want_mru =
    ctx->lcp.configured_mru ? clib_min (ctx->lcp.configured_mru, carrier_cap) : carrier_cap;
  if (want_mru < PPP_MIN_MRU)
    want_mru = PPP_MIN_MRU;
  ctx->lcp.want_mru = want_mru;
  ctx->lcp.got_mru = want_mru;
  ctx->lcp.got_mru_neg = 1;
  ctx->lcp.peer_mru = clib_min ((u16) PPP_DEF_MRU, carrier_cap);
}

void
ppp_lcp_open (ppp_ctx_t *ctx)
{
  ppp_fsm_open (&ctx->lcp_fsm);
}

void
ppp_lcp_close (ppp_ctx_t *ctx, const char *reason)
{
  ppp_lcp_disarm_echo (ctx);
  ppp_fsm_close (&ctx->lcp_fsm, reason);
}

void
ppp_lcp_lower_up (ppp_ctx_t *ctx)
{
  ppp_fsm_lower_up (&ctx->lcp_fsm);
}

void
ppp_lcp_lower_down (ppp_ctx_t *ctx)
{
  ppp_lcp_disarm_echo (ctx);
  ppp_fsm_lower_down (&ctx->lcp_fsm);
}

void
ppp_lcp_echo_timeout (ppp_ctx_t *ctx)
{
  u8 body[4];

  if (ctx->lcp_fsm.state != PPP_FSM_OPENED)
    return;

  if (ctx->lcp.lcp_echo_fails > 0 && ctx->lcp.echo_pending >= ctx->lcp.lcp_echo_fails)
    {
      ctx->pending_disconnect_reason = PPP_DISCONNECT_ECHO_TO;
      if (ctx->hooks && ctx->hooks->on_note_disconnect_reason)
	ctx->hooks->on_note_disconnect_reason (ctx, PPP_DISCONNECT_ECHO_TO);
      ppp_lcp_close (ctx, "Peer not responding");
      return;
    }

  ppp_put_u32_be (body, ctx->lcp.got_magic_neg ? ctx->lcp.got_magic : 0);
  ppp_fsm_send (&ctx->lcp_fsm, PPP_CODE_ECHO_REQ, ++ctx->lcp.echo_seq, body, sizeof (body));
  ctx->lcp.echo_pending++;
  ppp_lcp_arm_echo (ctx);
}

void
ppp_lcp_send_protrej (ppp_ctx_t *ctx, u16 protocol, const u8 *info, u32 info_len, f64 now)
{
  u8 body[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u32 peer_mtu;
  u32 max_info;
  u32 copy_len;

  if (ctx->lcp_fsm.state != PPP_FSM_OPENED)
    return;

  if (now < ctx->last_protrej_sec || (now - ctx->last_protrej_sec) >= PPP_LCP_PROTREJ_WIN_SEC)
    {
      ctx->last_protrej_sec = now;
      ctx->protrej_burst = 0;
    }
  if (ctx->protrej_burst >= PPP_LCP_PROTREJ_BURST_MAX)
    return;
  ctx->protrej_burst++;

  peer_mtu = ctx->lcp.peer_mru_neg ? ctx->lcp.peer_mru : PPP_DEF_MRU;
  peer_mtu = clib_min (peer_mtu, (u32) ppp_lcp_carrier_cap (ctx));
  peer_mtu = clib_min (peer_mtu, (u32) PPP_MAX_CTRL_LEN);
  if (peer_mtu < PPP_CTRL_HDR_LEN + 2)
    peer_mtu = PPP_CTRL_HDR_LEN + 2;

  max_info = peer_mtu - PPP_CTRL_HDR_LEN - 2;
  copy_len = clib_min (info_len, max_info);

  ppp_put_u16_be (body, protocol);
  if (copy_len > 0 && info != 0)
    clib_memcpy (body + 2, info, copy_len);

  ppp_fsm_send (&ctx->lcp_fsm, PPP_CODE_PROT_REJ, ++ctx->lcp_fsm.id, body, 2 + copy_len);
}
