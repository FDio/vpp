/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#include <vppinfra/clib.h>
#include <vppinfra/random.h>
#include <vppinfra/string.h>
#include <vppinfra/time.h>
#include <pppoeclient/pppox/ppp_ncp.h>

#define PPP_NCP_TIMEOUT_SEC   3
#define PPP_NCP_MAX_CONF_TX   10
#define PPP_IPCP_MAX_NAK_LOOP 100
#define PPP_IPV6_MAX_NAK_LOOP 5

static void
ppp_ncp_append_tlv (u8 *buf, u32 *pos, u32 max_len, const u8 *tlv, u32 tlv_len)
{
  if (*pos + tlv_len <= max_len)
    {
      clib_memcpy (buf + *pos, tlv, tlv_len);
      *pos += tlv_len;
    }
}

static u8
ppp_iid_is_zero (const u8 iid[8])
{
  u32 i;

  for (i = 0; i < 8; i++)
    {
      if (iid[i] != 0)
	return 0;
    }
  return 1;
}

static void
ppp_iid_generate (ppp_ctx_t *ctx, u8 out_iid[8], const u8 avoid_iid[8], u8 prefer_eui64)
{
  u32 tries;

  if (prefer_eui64 && ctx->has_mac)
    {
      u8 mac_nonzero = 0;
      u32 i;

      for (i = 0; i < 6; i++)
	mac_nonzero |= ctx->hw_mac[i];

      if (mac_nonzero != 0)
	{
	  out_iid[0] = (u8) (ctx->hw_mac[0] ^ 0x02U);
	  out_iid[1] = ctx->hw_mac[1];
	  out_iid[2] = ctx->hw_mac[2];
	  out_iid[3] = 0xffU;
	  out_iid[4] = 0xfeU;
	  out_iid[5] = ctx->hw_mac[3];
	  out_iid[6] = ctx->hw_mac[4];
	  out_iid[7] = ctx->hw_mac[5];
	  if (!ppp_iid_is_zero (out_iid) &&
	      (avoid_iid == 0 || clib_memcmp (out_iid, avoid_iid, 8) != 0))
	    return;
	}
    }

  for (tries = 0; tries < 16; tries++)
    {
      u32 hi =
	ctx->rng_seed ? random_u32 (ctx->rng_seed) : (u32) (clib_cpu_time_now () ^ 0x517cc1b7U);
      u32 lo = ctx->rng_seed ? random_u32 (ctx->rng_seed) :
			       (u32) ((clib_cpu_time_now () >> 17) ^ 0x9e3779b9U);

      out_iid[0] = (u8) (hi >> 24);
      out_iid[1] = (u8) (hi >> 16);
      out_iid[2] = (u8) (hi >> 8);
      out_iid[3] = (u8) hi;
      out_iid[4] = (u8) (lo >> 24);
      out_iid[5] = (u8) (lo >> 16);
      out_iid[6] = (u8) (lo >> 8);
      out_iid[7] = (u8) lo;
      out_iid[0] &= (u8) ~0x01U;
      out_iid[0] |= 0x02U;
      if (!ppp_iid_is_zero (out_iid) &&
	  (avoid_iid == 0 || clib_memcmp (out_iid, avoid_iid, 8) != 0))
	return;
    }

  clib_memset (out_iid, 0, 8);
  out_iid[0] = 0x02U;
  out_iid[7] = (avoid_iid != 0 && avoid_iid[7] == 1) ? 2U : 1U;
}

/*
 * RFC 1332 / 1877 IPCP
 */

static void
ppp_ipcp_reset_ci (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = f->ctx;

  ctx->ipcp.neg_addr = 1;
  ctx->ipcp.got_addr = ctx->ipcp.want_addr;
  ctx->ipcp.req_dns1 = ctx->ipcp.use_peer_dns ? 1 : 0;
  ctx->ipcp.req_dns2 = ctx->ipcp.use_peer_dns ? 1 : 0;
  ctx->ipcp.neg_dns1 = ctx->ipcp.req_dns1;
  ctx->ipcp.neg_dns2 = ctx->ipcp.req_dns2;
  ctx->ipcp.dns1 = 0;
  ctx->ipcp.dns2 = 0;
}

static u32
ppp_ipcp_add_ci (ppp_fsm_t *f, u8 *buf, u32 max_len)
{
  ppp_ctx_t *ctx = f->ctx;
  u32 pos = 0;

  if (ctx->ipcp.neg_addr && pos + 6 <= max_len)
    {
      buf[pos++] = PPP_IPCP_OPT_ADDR;
      buf[pos++] = 6;
      clib_memcpy (buf + pos, &ctx->ipcp.got_addr, 4);
      pos += 4;
    }

  if (ctx->ipcp.neg_dns1 && pos + 6 <= max_len)
    {
      buf[pos++] = PPP_IPCP_OPT_MS_DNS1;
      buf[pos++] = 6;
      clib_memcpy (buf + pos, &ctx->ipcp.dns1, 4);
      pos += 4;
    }

  if (ctx->ipcp.neg_dns2 && pos + 6 <= max_len)
    {
      buf[pos++] = PPP_IPCP_OPT_MS_DNS2;
      buf[pos++] = 6;
      clib_memcpy (buf + pos, &ctx->ipcp.dns2, 4);
      pos += 4;
    }

  return pos;
}

static int
ppp_ipcp_ack_ci (ppp_fsm_t *f, const u8 *buf, u32 len)
{
  u8 expected[24];
  u32 expected_len = ppp_ipcp_add_ci (f, expected, sizeof (expected));

  if (len != expected_len)
    return -1;
  if (expected_len > 0 && clib_memcmp (buf, expected, expected_len) != 0)
    return -1;

  return 0;
}

static int
ppp_ipcp_nak_ci (ppp_fsm_t *f, const u8 *buf, u32 len, u8 treat_as_reject)
{
  ppp_ctx_t *ctx = f->ctx;
  u32 pos = 0;

  while (pos < len)
    {
      u8 opt_type, opt_len;

      if (len - pos < PPP_OPT_HDR_LEN)
	return -1;
      opt_type = buf[pos];
      opt_len = buf[pos + 1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > len)
	return -1;

      if (opt_type == PPP_IPCP_OPT_ADDR && opt_len == 6)
	{
	  if (treat_as_reject)
	    ctx->ipcp.neg_addr = 0;
	  else if (ctx->ipcp.neg_addr)
	    clib_memcpy (&ctx->ipcp.got_addr, buf + pos + 2, 4);
	}
      else if (opt_type == PPP_IPCP_OPT_MS_DNS1 && opt_len == 6)
	{
	  if (treat_as_reject)
	    {
	      ctx->ipcp.neg_dns1 = 0;
	      ctx->ipcp.dns1 = 0;
	    }
	  else if (ctx->ipcp.req_dns1)
	    {
	      ctx->ipcp.neg_dns1 = 1;
	      clib_memcpy (&ctx->ipcp.dns1, buf + pos + 2, 4);
	    }
	}
      else if (opt_type == PPP_IPCP_OPT_MS_DNS2 && opt_len == 6)
	{
	  if (treat_as_reject)
	    {
	      ctx->ipcp.neg_dns2 = 0;
	      ctx->ipcp.dns2 = 0;
	    }
	  else if (ctx->ipcp.req_dns2)
	    {
	      ctx->ipcp.neg_dns2 = 1;
	      clib_memcpy (&ctx->ipcp.dns2, buf + pos + 2, 4);
	    }
	}

      pos += opt_len;
    }

  return 0;
}

static int
ppp_ipcp_rej_ci (ppp_fsm_t *f, const u8 *buf, u32 len)
{
  ppp_ctx_t *ctx = f->ctx;
  u32 pos = 0;

  while (pos < len)
    {
      u8 opt_type, opt_len;

      if (len - pos < PPP_OPT_HDR_LEN)
	return -1;
      opt_type = buf[pos];
      opt_len = buf[pos + 1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > len)
	return -1;

      if (opt_type == PPP_IPCP_OPT_ADDR && opt_len == 6)
	ctx->ipcp.neg_addr = 0;
      else if (opt_type == PPP_IPCP_OPT_MS_DNS1 && opt_len == 6)
	{
	  ctx->ipcp.neg_dns1 = 0;
	  ctx->ipcp.dns1 = 0;
	}
      else if (opt_type == PPP_IPCP_OPT_MS_DNS2 && opt_len == 6)
	{
	  ctx->ipcp.neg_dns2 = 0;
	  ctx->ipcp.dns2 = 0;
	}

      pos += opt_len;
    }

  return 0;
}

static u8
ppp_ipcp_req_ci (ppp_fsm_t *f, const u8 *in, u32 in_len, u8 *reply_buf, u32 *reply_len,
		 u32 max_reply_len, u8 reject_if_disagree)
{
  ppp_ctx_t *ctx = f->ctx;
  u8 rej_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u8 nak_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u32 cap = clib_min (max_reply_len, (u32) sizeof (rej_buf));
  u32 rej_len = 0;
  u32 nak_len = 0;
  u32 pos = 0;
  u32 cand_peer_addr = ctx->ipcp.peer_addr;

  while (pos < in_len)
    {
      const u8 *opt = in + pos;
      u8 opt_type;
      u8 opt_len;

      if (in_len - pos < PPP_OPT_HDR_LEN)
	{
	  ppp_ncp_append_tlv (rej_buf, &rej_len, cap, opt, in_len - pos);
	  break;
	}

      opt_type = opt[0];
      opt_len = opt[1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > in_len)
	{
	  ppp_ncp_append_tlv (rej_buf, &rej_len, cap, opt, in_len - pos);
	  break;
	}

      if (opt_type == PPP_IPCP_OPT_ADDR && opt_len == 6)
	{
	  u32 peer_addr = 0;

	  clib_memcpy (&peer_addr, opt + 2, 4);
	  if (peer_addr == 0)
	    {
	      if (!reject_if_disagree && ctx->ipcp.peer_addr != 0)
		{
		  u8 sug[6] = { PPP_IPCP_OPT_ADDR, 6, 0, 0, 0, 0 };
		  clib_memcpy (sug + 2, &ctx->ipcp.peer_addr, 4);
		  ppp_ncp_append_tlv (nak_buf, &nak_len, cap, sug, sizeof (sug));
		}
	      else
		{
		  ppp_ncp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len);
		}
	    }
	  else
	    {
	      cand_peer_addr = peer_addr;
	    }
	}
      else
	{
	  /* Reject VJ compression (COMPRESSTYPE=2), deprecated ADDRS=1, and any
	   * unsupported options. */
	  ppp_ncp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len);
	}

      pos += opt_len;
    }

  if (rej_len > 0)
    {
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

  ctx->ipcp.peer_addr = cand_peer_addr;
  *reply_len = clib_min (in_len, cap);
  if (*reply_len > 0)
    clib_memcpy (reply_buf, in, *reply_len);

  return PPP_CODE_CONF_ACK;
}

static void
ppp_ipcp_up (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = f->ctx;

  if (ctx->ipcp.got_addr == 0 && ctx->ipcp.peer_addr == 0)
    {
      ppp_ipcp_close (ctx, "No IPv4 address negotiated");
      return;
    }

  ctx->ipcp.is_open = 1;
  if (ctx->hooks && ctx->hooks->on_ipcp_up)
    ctx->hooks->on_ipcp_up (ctx);
}

static void
ppp_ipcp_down (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = f->ctx;

  ctx->ipcp.is_open = 0;
  if (ctx->hooks && ctx->hooks->on_ipcp_down)
    ctx->hooks->on_ipcp_down (ctx);
}

static const ppp_fsm_ops_t ppp_ipcp_fsm_ops = {
  .name = "IPCP",
  .reset_ci = ppp_ipcp_reset_ci,
  .add_ci = ppp_ipcp_add_ci,
  .ack_ci = ppp_ipcp_ack_ci,
  .nak_ci = ppp_ipcp_nak_ci,
  .rej_ci = ppp_ipcp_rej_ci,
  .req_ci = ppp_ipcp_req_ci,
  .up = ppp_ipcp_up,
  .down = ppp_ipcp_down,
};

void
ppp_ipcp_init (ppp_ctx_t *ctx)
{
  ctx->ipcp_fsm.ctx = ctx;
  ctx->ipcp_fsm.ops = &ppp_ipcp_fsm_ops;
  ctx->ipcp_fsm.vif_index = ctx->vif_index;
  ctx->ipcp_fsm.sw_if_index = ctx->sw_if_index;
  ctx->ipcp_fsm.protocol = PPP_PROTO_IPCP;
  ctx->ipcp_fsm.timer_kind = PPPOE_TW_KIND_IPCP_FSM;
  ctx->ipcp_fsm.timeout_sec = PPP_NCP_TIMEOUT_SEC;
  ctx->ipcp_fsm.max_conf_tx = PPP_NCP_MAX_CONF_TX;
  ctx->ipcp_fsm.max_term_tx = 0;
  ctx->ipcp_fsm.max_nak_loops = PPP_IPCP_MAX_NAK_LOOP;
  ppp_fsm_init (&ctx->ipcp_fsm);

  ctx->ipcp.is_open = 0;
  ctx->ipcp.want_addr = 0;
  ctx->ipcp.got_addr = 0;
  ctx->ipcp.peer_addr = 0;
  ctx->ipcp.dns1 = 0;
  ctx->ipcp.dns2 = 0;
  ctx->ipcp.neg_addr = 1;
  ctx->ipcp.req_dns1 = ctx->ipcp.use_peer_dns ? 1 : 0;
  ctx->ipcp.req_dns2 = ctx->ipcp.use_peer_dns ? 1 : 0;
  ctx->ipcp.neg_dns1 = ctx->ipcp.req_dns1;
  ctx->ipcp.neg_dns2 = ctx->ipcp.req_dns2;
}

void
ppp_ipcp_open (ppp_ctx_t *ctx)
{
  ppp_fsm_open (&ctx->ipcp_fsm);
}

void
ppp_ipcp_close (ppp_ctx_t *ctx, const char *reason)
{
  ppp_fsm_close (&ctx->ipcp_fsm, reason);
}

void
ppp_ipcp_lower_up (ppp_ctx_t *ctx)
{
  ppp_fsm_lower_up (&ctx->ipcp_fsm);
}

void
ppp_ipcp_lower_down (ppp_ctx_t *ctx)
{
  ppp_fsm_lower_down (&ctx->ipcp_fsm);
}

/*
 * RFC 5072 IPv6CP
 */

static void
ppp_ipv6cp_reset_ci (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = f->ctx;

  ctx->ipv6cp.neg_iid = 1;
  if (!ctx->ipv6cp.iid_set || ppp_iid_is_zero (ctx->ipv6cp.want_iid))
    {
      ppp_iid_generate (ctx, ctx->ipv6cp.want_iid, 0, 1);
      ctx->ipv6cp.iid_set = 1;
    }
  clib_memcpy (ctx->ipv6cp.got_iid, ctx->ipv6cp.want_iid, 8);
}

static u32
ppp_ipv6cp_add_ci (ppp_fsm_t *f, u8 *buf, u32 max_len)
{
  ppp_ctx_t *ctx = f->ctx;
  u32 pos = 0;

  if (ctx->ipv6cp.neg_iid && pos + 10 <= max_len)
    {
      buf[pos++] = PPP_IPV6CP_OPT_IFACEID;
      buf[pos++] = 10;
      clib_memcpy (buf + pos, ctx->ipv6cp.got_iid, 8);
      pos += 8;
    }

  return pos;
}

static int
ppp_ipv6cp_ack_ci (ppp_fsm_t *f, const u8 *buf, u32 len)
{
  u8 expected[16];
  u32 expected_len = ppp_ipv6cp_add_ci (f, expected, sizeof (expected));

  if (len != expected_len)
    return -1;
  if (expected_len > 0 && clib_memcmp (buf, expected, expected_len) != 0)
    return -1;

  return 0;
}

static int
ppp_ipv6cp_nak_ci (ppp_fsm_t *f, const u8 *buf, u32 len, u8 treat_as_reject)
{
  ppp_ctx_t *ctx = f->ctx;
  u32 pos = 0;

  while (pos < len)
    {
      u8 opt_type, opt_len;

      if (len - pos < PPP_OPT_HDR_LEN)
	return -1;
      opt_type = buf[pos];
      opt_len = buf[pos + 1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > len)
	return -1;

      if (opt_type == PPP_IPV6CP_OPT_IFACEID && opt_len == 10)
	{
	  if (treat_as_reject)
	    {
	      ctx->ipv6cp.neg_iid = 0;
	    }
	  else if (ctx->ipv6cp.neg_iid)
	    {
	      if (!ppp_iid_is_zero (buf + pos + 2))
		{
		  clib_memcpy (ctx->ipv6cp.got_iid, buf + pos + 2, 8);
		}
	      else
		{
		  u8 prev[8];
		  clib_memcpy (prev, ctx->ipv6cp.got_iid, 8);
		  ppp_iid_generate (ctx, ctx->ipv6cp.got_iid, prev, 0);
		}
	    }
	}

      pos += opt_len;
    }

  return 0;
}

static int
ppp_ipv6cp_rej_ci (ppp_fsm_t *f, const u8 *buf, u32 len)
{
  ppp_ctx_t *ctx = f->ctx;
  u32 pos = 0;

  while (pos < len)
    {
      u8 opt_type, opt_len;

      if (len - pos < PPP_OPT_HDR_LEN)
	return -1;
      opt_type = buf[pos];
      opt_len = buf[pos + 1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > len)
	return -1;

      if (opt_type == PPP_IPV6CP_OPT_IFACEID && opt_len == 10)
	ctx->ipv6cp.neg_iid = 0;

      pos += opt_len;
    }

  return 0;
}

static u8
ppp_ipv6cp_req_ci (ppp_fsm_t *f, const u8 *in, u32 in_len, u8 *reply_buf, u32 *reply_len,
		   u32 max_reply_len, u8 reject_if_disagree)
{
  ppp_ctx_t *ctx = f->ctx;
  u8 rej_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u8 nak_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u32 cap = clib_min (max_reply_len, (u32) sizeof (rej_buf));
  u32 rej_len = 0;
  u32 nak_len = 0;
  u32 pos = 0;
  u8 cand_peer_iid[8];
  u8 have_peer_iid = 0;

  clib_memset (cand_peer_iid, 0, sizeof (cand_peer_iid));

  while (pos < in_len)
    {
      const u8 *opt = in + pos;
      u8 opt_type;
      u8 opt_len;

      if (in_len - pos < PPP_OPT_HDR_LEN)
	{
	  ppp_ncp_append_tlv (rej_buf, &rej_len, cap, opt, in_len - pos);
	  break;
	}

      opt_type = opt[0];
      opt_len = opt[1];
      if (opt_len < PPP_OPT_HDR_LEN || pos + opt_len > in_len)
	{
	  ppp_ncp_append_tlv (rej_buf, &rej_len, cap, opt, in_len - pos);
	  break;
	}

      if (opt_type == PPP_IPV6CP_OPT_IFACEID && opt_len == 10)
	{
	  const u8 *piid = opt + 2;

	  if (ppp_iid_is_zero (piid) ||
	      (ctx->ipv6cp.neg_iid && clib_memcmp (piid, ctx->ipv6cp.got_iid, 8) == 0))
	    {
	      if (reject_if_disagree)
		{
		  ppp_ncp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len);
		}
	      else
		{
		  u8 sug[10] = { PPP_IPV6CP_OPT_IFACEID, 10 };
		  ppp_iid_generate (ctx, sug + 2, ctx->ipv6cp.got_iid, 0);
		  ppp_ncp_append_tlv (nak_buf, &nak_len, cap, sug, sizeof (sug));
		}
	    }
	  else
	    {
	      clib_memcpy (cand_peer_iid, piid, 8);
	      have_peer_iid = 1;
	    }
	}
      else
	{
	  ppp_ncp_append_tlv (rej_buf, &rej_len, cap, opt, opt_len);
	}

      pos += opt_len;
    }

  if (rej_len > 0)
    {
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

  if (have_peer_iid)
    clib_memcpy (ctx->ipv6cp.peer_iid, cand_peer_iid, 8);

  *reply_len = clib_min (in_len, cap);
  if (*reply_len > 0)
    clib_memcpy (reply_buf, in, *reply_len);

  return PPP_CODE_CONF_ACK;
}

static void
ppp_ipv6cp_up (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = f->ctx;

  if (!ctx->ipv6cp.neg_iid || ppp_iid_is_zero (ctx->ipv6cp.got_iid) ||
      ppp_iid_is_zero (ctx->ipv6cp.peer_iid))
    {
      ppp_ipv6cp_close (ctx, "No IPv6 interface identifier negotiated");
      return;
    }

  ctx->ipv6cp.is_open = 1;
  if (ctx->hooks && ctx->hooks->on_ipv6cp_up)
    ctx->hooks->on_ipv6cp_up (ctx);
}

static void
ppp_ipv6cp_down (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = f->ctx;

  ctx->ipv6cp.is_open = 0;
  if (ctx->hooks && ctx->hooks->on_ipv6cp_down)
    ctx->hooks->on_ipv6cp_down (ctx);
}

static void
ppp_ipv6cp_starting (ppp_fsm_t *f)
{
  clib_memset (f->ctx->ipv6cp.peer_iid, 0, 8);
}

static const ppp_fsm_ops_t ppp_ipv6cp_fsm_ops = {
  .name = "IPV6CP",
  .reset_ci = ppp_ipv6cp_reset_ci,
  .add_ci = ppp_ipv6cp_add_ci,
  .ack_ci = ppp_ipv6cp_ack_ci,
  .nak_ci = ppp_ipv6cp_nak_ci,
  .rej_ci = ppp_ipv6cp_rej_ci,
  .req_ci = ppp_ipv6cp_req_ci,
  .up = ppp_ipv6cp_up,
  .down = ppp_ipv6cp_down,
  .starting = ppp_ipv6cp_starting,
};

void
ppp_ipv6cp_init (ppp_ctx_t *ctx)
{
  ctx->ipv6cp_fsm.ctx = ctx;
  ctx->ipv6cp_fsm.ops = &ppp_ipv6cp_fsm_ops;
  ctx->ipv6cp_fsm.vif_index = ctx->vif_index;
  ctx->ipv6cp_fsm.sw_if_index = ctx->sw_if_index;
  ctx->ipv6cp_fsm.protocol = PPP_PROTO_IPV6CP;
  ctx->ipv6cp_fsm.timer_kind = PPPOE_TW_KIND_IPV6CP_FSM;
  ctx->ipv6cp_fsm.timeout_sec = PPP_NCP_TIMEOUT_SEC;
  ctx->ipv6cp_fsm.max_conf_tx = PPP_NCP_MAX_CONF_TX;
  ctx->ipv6cp_fsm.max_term_tx = 0;
  ctx->ipv6cp_fsm.max_nak_loops = PPP_IPV6_MAX_NAK_LOOP;
  ppp_fsm_init (&ctx->ipv6cp_fsm);

  /* Always clear sticky per-session flags across reopen/admin restart. */
  ctx->ipv6cp.is_open = 0;
  ctx->ipv6cp.iid_set = 0;
  ctx->ipv6cp.neg_iid = 1;
  clib_memset (ctx->ipv6cp.want_iid, 0, sizeof (ctx->ipv6cp.want_iid));
  clib_memset (ctx->ipv6cp.got_iid, 0, sizeof (ctx->ipv6cp.got_iid));
  clib_memset (ctx->ipv6cp.peer_iid, 0, sizeof (ctx->ipv6cp.peer_iid));
}

void
ppp_ipv6cp_open (ppp_ctx_t *ctx)
{
  ppp_fsm_open (&ctx->ipv6cp_fsm);
}

void
ppp_ipv6cp_close (ppp_ctx_t *ctx, const char *reason)
{
  ppp_fsm_close (&ctx->ipv6cp_fsm, reason);
}

void
ppp_ipv6cp_lower_up (ppp_ctx_t *ctx)
{
  ppp_fsm_lower_up (&ctx->ipv6cp_fsm);
}

void
ppp_ipv6cp_lower_down (ppp_ctx_t *ctx)
{
  ppp_fsm_lower_down (&ctx->ipv6cp_fsm);
}
