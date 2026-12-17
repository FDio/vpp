/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#include <vppinfra/clib.h>
#include <vppinfra/string.h>
#include <pppoe/pppox/ppp_fsm.h>
#include <pppoe/pppox/pppox.h>

#define PPP_FSM_DEF_TIMEOUT	  3
#define PPP_FSM_DEF_MAX_CONF_TX	  10
#define PPP_FSM_DEF_MAX_TERM_TX	  0
#define PPP_FSM_DEF_MAX_NAK_LOOPS 5

/* RFC 1661 Section 4.1 actions.  The short names are the ones used by the
 * state table in the RFC ("tls", "irc", "scr", ...); the long names are the
 * spelled-out actions from the same section:
 *
 *   tls   This-Layer-Started          tlf   This-Layer-Finished
 *   irc   Initialize-Restart-Count    irc-t Initialize-Restart-Count(0)
 *   zrc   Zero-Restart-Count          scr   Send-Configure-Request
 *   sca   Send-Configure-Ack          scn   Send-Configure-Nak/Rej
 *   str   Send-Terminate-Request      sta   Send-Terminate-Ack
 *   scj   Send-Code-Reject            ser   Send-Echo-Reply
 *   tld   This-Layer-Down             tlu   This-Layer-Up
 *
 * ACT_RESET_CI and ACT_STOP_TMR are local helpers: the former drops the
 * cached Configure-Request options, the latter cancels the restart timer
 * before a transition that no longer needs it.
 */
typedef enum
{
  ACT_NONE = 0,
  ACT_RESET_CI = 1 << 0,
  ACT_IRC = 1 << 1,
  ACT_IRC_T = 1 << 2,
  ACT_ZRC = 1 << 3,
  ACT_SCR = 1 << 4,
  ACT_SCA = 1 << 5,
  ACT_SCN = 1 << 6,
  ACT_STR = 1 << 7,
  ACT_STA = 1 << 8,
  ACT_SCJ = 1 << 9,
  ACT_SER = 1 << 10,
  ACT_TLS = 1 << 11,
  ACT_TLF = 1 << 12,
  ACT_TLU = 1 << 13,
  ACT_TLD = 1 << 14,
  ACT_STOP_TMR = 1 << 15,
} ppp_fsm_act_t;

typedef struct
{
  ppp_fsm_state_t next_state;
  u16 actions;
  u8 valid;
} ppp_fsm_cell_t;

#define C(ns, act) { .next_state = (ns), .actions = (act), .valid = 1 }
#define INV	   { .next_state = PPP_FSM_INITIAL, .actions = 0, .valid = 0 }

/* RFC 1661 Section 4.1 state transition matrix (10 states x 16 events).
 * Each non-INV cell reads as "next state / actions"; INV marks the events
 * the RFC leaves undefined for that state (the packet is silently ignored
 * or rejected by the caller, never applied to the FSM). */
static const ppp_fsm_cell_t ppp_fsm_table[10][PPP_FSM_N_EVENTS] = {
  /* Initial: lower layer down, no Open requested yet.  Open runs This-Layer-
   * Started (tls) and enters Starting; the initial Configure-Request and
   * restart count are sent on Up from Starting (RFC 1661 §4.1). */
  [PPP_FSM_INITIAL] = {
    [PPP_FSM_EV_UP] = C (PPP_FSM_CLOSED, ACT_NONE),
    [PPP_FSM_EV_DOWN] = INV,
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_STARTING, ACT_TLS),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_INITIAL, ACT_NONE),
    [PPP_FSM_EV_TO_PLUS] = INV,
    [PPP_FSM_EV_TO_MINUS] = INV,
    [PPP_FSM_EV_RCR_PLUS] = INV,
    [PPP_FSM_EV_RCR_MINUS] = INV,
    [PPP_FSM_EV_RCA] = INV,
    [PPP_FSM_EV_RCN] = INV,
    [PPP_FSM_EV_RTR] = INV,
    [PPP_FSM_EV_RTA] = INV,
    [PPP_FSM_EV_RUC] = INV,
    [PPP_FSM_EV_RXJ_PLUS] = INV,
    [PPP_FSM_EV_RXJ_MINUS] = INV,
    [PPP_FSM_EV_RXR] = INV,
  },
  /* Starting: Open has been requested, waiting for the lower layer to come
   * up.  Up initializes the restart count and sends the initial
   * Configure-Request, moving to Req-Sent. */
  [PPP_FSM_STARTING] = {
    [PPP_FSM_EV_UP] = C (PPP_FSM_REQSENT, ACT_RESET_CI | ACT_IRC | ACT_SCR),
    [PPP_FSM_EV_DOWN] = INV,
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_STARTING, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_INITIAL, ACT_TLF),
    [PPP_FSM_EV_TO_PLUS] = INV,
    [PPP_FSM_EV_TO_MINUS] = INV,
    [PPP_FSM_EV_RCR_PLUS] = INV,
    [PPP_FSM_EV_RCR_MINUS] = INV,
    [PPP_FSM_EV_RCA] = INV,
    [PPP_FSM_EV_RCN] = INV,
    [PPP_FSM_EV_RTR] = INV,
    [PPP_FSM_EV_RTA] = INV,
    [PPP_FSM_EV_RUC] = INV,
    [PPP_FSM_EV_RXJ_PLUS] = INV,
    [PPP_FSM_EV_RXJ_MINUS] = INV,
    [PPP_FSM_EV_RXR] = INV,
  },
  /* Closed: layer administratively unavailable.  Incoming packets are still
   * answered (Terminate-Ack / Code-Reject) so a confused peer can resync. */
  [PPP_FSM_CLOSED] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_INITIAL, ACT_NONE),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_REQSENT, ACT_RESET_CI | ACT_IRC | ACT_SCR),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSED, ACT_NONE),
    [PPP_FSM_EV_TO_PLUS] = INV,
    [PPP_FSM_EV_TO_MINUS] = INV,
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_CLOSED, ACT_STA),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_CLOSED, ACT_STA),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_CLOSED, ACT_STA),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_CLOSED, ACT_STA),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_CLOSED, ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_CLOSED, ACT_NONE),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_CLOSED, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_CLOSED, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_CLOSED, ACT_TLF),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_CLOSED, ACT_NONE),
  },
  /* Stopped: lower layer is up but the layer is still administratively
   * closed.  Open stays here (passive); a peer Configure-Request starts
   * negotiation with Ack-Sent, and Down runs tls back to Starting. */
  [PPP_FSM_STOPPED] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_STARTING, ACT_TLS),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_STOPPED, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSED, ACT_NONE),
    [PPP_FSM_EV_TO_PLUS] = INV,
    [PPP_FSM_EV_TO_MINUS] = INV,
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_ACKSENT, ACT_IRC | ACT_SCR | ACT_SCA),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_REQSENT, ACT_IRC | ACT_SCR | ACT_SCN),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_STOPPED, ACT_STA),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_STOPPED, ACT_STA),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_STOPPED, ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_STOPPED, ACT_NONE),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_STOPPED, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_STOPPED, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_STOPPED, ACT_TLF),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_STOPPED, ACT_NONE),
  },
  /* Closing: terminating after a Close request.  Keep retransmitting
   * Terminate-Request until the restart timer expires (TO-). */
  [PPP_FSM_CLOSING] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_INITIAL, ACT_STOP_TMR),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_STOPPING, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSING, ACT_NONE),
    [PPP_FSM_EV_TO_PLUS] = C (PPP_FSM_CLOSING, ACT_STR),
    [PPP_FSM_EV_TO_MINUS] = C (PPP_FSM_CLOSED, ACT_TLF),
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_CLOSING, ACT_NONE),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_CLOSING, ACT_NONE),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_CLOSING, ACT_NONE),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_CLOSING, ACT_NONE),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_CLOSING, ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_CLOSED, ACT_STOP_TMR | ACT_TLF),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_CLOSING, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_CLOSING, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_CLOSED, ACT_STOP_TMR | ACT_TLF),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_CLOSING, ACT_NONE),
  },
  /* Stopping: terminating after a peer Terminate-Request or catastrophic
   * reject (also entered by Open from Closing).  Retransmits Terminate-
   * Request until echoed or the restart timer expires; lower-layer Down
   * transitions directly to Starting instead. */
  [PPP_FSM_STOPPING] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_STARTING, ACT_STOP_TMR),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_STOPPING, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSING, ACT_NONE),
    [PPP_FSM_EV_TO_PLUS] = C (PPP_FSM_STOPPING, ACT_STR),
    [PPP_FSM_EV_TO_MINUS] = C (PPP_FSM_STOPPED, ACT_TLF),
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_STOPPING, ACT_NONE),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_STOPPING, ACT_NONE),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_STOPPING, ACT_NONE),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_STOPPING, ACT_NONE),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_STOPPING, ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_STOPPED, ACT_STOP_TMR | ACT_TLF),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_STOPPING, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_STOPPING, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_STOPPED, ACT_STOP_TMR | ACT_TLF),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_STOPPING, ACT_NONE),
  },
  /* Req-Sent: our Configure-Request is outstanding; wait for the peer's
   * Configure-Ack/Nak/Reject or for its own Configure-Request. */
  [PPP_FSM_REQSENT] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_STARTING, ACT_STOP_TMR),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_REQSENT, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSING, ACT_IRC_T | ACT_STR),
    [PPP_FSM_EV_TO_PLUS] = C (PPP_FSM_REQSENT, ACT_SCR),
    [PPP_FSM_EV_TO_MINUS] = C (PPP_FSM_STOPPED, ACT_TLF),
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_ACKSENT, ACT_SCA),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_REQSENT, ACT_SCN),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_ACKRCVD, ACT_IRC),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_REQSENT, ACT_IRC | ACT_SCR),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_REQSENT, ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_REQSENT, ACT_NONE),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_REQSENT, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_REQSENT, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_STOPPING, ACT_IRC_T | ACT_STR),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_REQSENT, ACT_NONE),
  },
  /* Ack-Rcvd: our Configure-Request was acknowledged but the peer has not
   * sent its own Configure-Request yet. */
  [PPP_FSM_ACKRCVD] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_STARTING, ACT_STOP_TMR),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_ACKRCVD, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSING, ACT_IRC_T | ACT_STR),
    [PPP_FSM_EV_TO_PLUS] = C (PPP_FSM_REQSENT, ACT_SCR),
    [PPP_FSM_EV_TO_MINUS] = C (PPP_FSM_STOPPED, ACT_TLF),
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_OPENED, ACT_STOP_TMR | ACT_SCA | ACT_TLU),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_ACKRCVD, ACT_SCN),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_REQSENT, ACT_SCR),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_REQSENT, ACT_SCR),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_REQSENT, ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_REQSENT, ACT_NONE),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_ACKRCVD, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_REQSENT, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_STOPPING, ACT_IRC_T | ACT_STR),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_ACKRCVD, ACT_NONE),
  },
  /* Ack-Sent: both Configure-Requests are exchanged; only the peer's Ack of
   * ours is missing before the layer opens. */
  [PPP_FSM_ACKSENT] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_STARTING, ACT_STOP_TMR),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_ACKSENT, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSING, ACT_IRC_T | ACT_STR),
    [PPP_FSM_EV_TO_PLUS] = C (PPP_FSM_ACKSENT, ACT_SCR),
    [PPP_FSM_EV_TO_MINUS] = C (PPP_FSM_STOPPED, ACT_TLF),
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_ACKSENT, ACT_SCA),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_REQSENT, ACT_SCN),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_OPENED, ACT_STOP_TMR | ACT_IRC | ACT_TLU),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_ACKSENT, ACT_IRC | ACT_SCR),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_REQSENT, ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_ACKSENT, ACT_NONE),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_ACKSENT, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_ACKSENT, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_STOPPING, ACT_IRC_T | ACT_STR),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_ACKSENT, ACT_NONE),
  },
  /* Opened: normal data transfer.  Any new Configure event tears the layer
   * down, restarts negotiation and reports This-Layer-Down/Up. */
  [PPP_FSM_OPENED] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_STARTING, ACT_TLD),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_OPENED, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSING, ACT_TLD | ACT_IRC_T | ACT_STR),
    [PPP_FSM_EV_TO_PLUS] = INV,
    [PPP_FSM_EV_TO_MINUS] = INV,
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_ACKSENT, ACT_TLD | ACT_IRC | ACT_SCR | ACT_SCA),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_REQSENT, ACT_TLD | ACT_IRC | ACT_SCR | ACT_SCN),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_REQSENT, ACT_TLD | ACT_IRC | ACT_SCR),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_REQSENT, ACT_TLD | ACT_IRC | ACT_SCR),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_STOPPING, ACT_TLD | ACT_ZRC | ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_REQSENT, ACT_TLD | ACT_IRC | ACT_SCR),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_OPENED, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_OPENED, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_STOPPING, ACT_TLD | ACT_IRC_T | ACT_STR),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_OPENED, ACT_SER),
  },
};

#undef C
#undef INV

static void
ppp_fsm_arm_timer (ppp_fsm_t *f)
{
  f64 sec = (f->timeout_sec > 0) ? (f64) f->timeout_sec : (f64) PPP_FSM_DEF_TIMEOUT;
  pppoeclient_tw_start (&f->timer_handle, f->timer_kind, f->vif_index, sec);
}

static void
ppp_fsm_disarm_timer (ppp_fsm_t *f)
{
  pppoeclient_tw_stop (&f->timer_handle);
}

u32
ppp_fsm_max_ctrl_len (ppp_fsm_t *f)
{
  ppp_ctx_t *ctx = f ? ppp_fsm_get_ctx (f) : 0;
  u32 max_len = PPP_PPPOE_DEF_MRU;

  if (ctx != 0)
    {
      if (ctx->lcp.max_payload >= PPP_MIN_MRU)
	max_len = ctx->lcp.max_payload;
      if (ctx->lcp_fsm.state == PPP_FSM_OPENED && ctx->lcp.peer_mru >= PPP_MIN_MRU &&
	  ctx->lcp.peer_mru < max_len)
	max_len = ctx->lcp.peer_mru;
    }

  if (max_len > PPP_MAX_CTRL_LEN)
    max_len = PPP_MAX_CTRL_LEN;
  if (max_len < PPP_MIN_MRU)
    max_len = PPP_MIN_MRU;
  return max_len;
}

int
ppp_fsm_send (ppp_fsm_t *f, u8 code, u8 id, const u8 *data, u32 len)
{
  u8 buf[2 + PPP_MAX_CTRL_LEN];
  u32 max_body = ppp_fsm_max_ctrl_len (f) - PPP_CTRL_HDR_LEN;
  u16 pkt_len;

  if (f->sw_if_index == ~0U || len > max_body)
    return -1;

  pkt_len = (u16) (PPP_CTRL_HDR_LEN + len);

  ppp_put_u16_be (buf, f->protocol);
  buf[2] = code;
  buf[3] = id;
  ppp_put_u16_be (buf + 4, pkt_len);
  if (len > 0 && data != 0)
    clib_memcpy (buf + 6, data, len);

  return pppoeclient_output_ctrl_pkt (f->sw_if_index, buf, (int) (2 + pkt_len));
}

static void
ppp_fsm_send_confreq (ppp_fsm_t *f, u8 is_retransmit)
{
  u8 body[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u32 max_body = ppp_fsm_max_ctrl_len (f) - PPP_CTRL_HDR_LEN;
  u32 body_len = 0;
  u8 ci_changed;
  u8 need_new_id;
  u8 send_id;

  if (is_retransmit && f->ops && f->ops->retransmit)
    f->ops->retransmit (f);

  if (f->ops && f->ops->add_ci)
    body_len = f->ops->add_ci (f, body, max_body);

  if (body_len > max_body)
    {
      f->retransmits = (f->retransmits > 0) ? (f->retransmits - 1) : 0;
      ppp_fsm_arm_timer (f);
      return;
    }

  ci_changed = (!f->last_req_ci_valid || body_len != f->last_req_ci_len ||
		(body_len > 0 && clib_memcmp (body, f->last_req_ci, body_len) != 0));

  /* Allocate a fresh request identifier on initial sends, option changes, or
   * whenever no pending request is active / a prior ACK was already seen so
   * stale or replayed ACKs cannot refresh the retry budget. */
  need_new_id =
    (!is_retransmit || f->seen_ack || !f->req_pending || ci_changed || !f->last_req_ci_valid);
  send_id = need_new_id ? (u8) (f->id + 1) : f->reqid;

  if (ppp_fsm_send (f, PPP_CODE_CONF_REQ, send_id, body, body_len) != 0)
    {
      /* Local TX drop/alloc failure: keep last committed reqid, snapshot,
       * and pending flag intact, but consume retry budget so persistent
       * local TX failures terminate deterministically via EV_TO_MINUS. */
      f->retransmits = (f->retransmits > 0) ? (f->retransmits - 1) : 0;
      ppp_fsm_arm_timer (f);
      return;
    }

  if (need_new_id)
    {
      f->id = send_id;
      f->reqid = send_id;
      f->seen_ack = 0;
    }

  if (body_len <= sizeof (f->last_req_ci))
    {
      if (body_len > 0)
	clib_memcpy (f->last_req_ci, body, body_len);
      f->last_req_ci_len = (u16) body_len;
      f->last_req_ci_valid = 1;
    }
  else
    {
      f->last_req_ci_len = 0;
      f->last_req_ci_valid = 0;
    }

  f->req_pending = 1;
  f->retransmits = (f->retransmits > 0) ? (f->retransmits - 1) : 0;
  ppp_fsm_arm_timer (f);
}

static void
ppp_fsm_send_termreq (ppp_fsm_t *f)
{
  f->reqid = ++f->id;
  ppp_fsm_send (f, PPP_CODE_TERM_REQ, f->reqid, f->term_reason_len ? f->term_reason : 0,
		f->term_reason_len);
  if (f->retransmits > 0)
    {
      f->retransmits--;
      ppp_fsm_arm_timer (f);
    }
}

static void
ppp_fsm_step (ppp_fsm_t *f, ppp_fsm_event_t ev, u8 peer_id, const u8 *reply_buf, u32 reply_len,
	      u8 reply_code, const u8 *raw_pkt, u32 raw_len)
{
  ppp_fsm_cell_t cell;
  ppp_fsm_state_t old_state = f->state;
  u16 act;

  if ((u32) old_state >= 10 || (u32) ev >= PPP_FSM_N_EVENTS)
    return;

  cell = ppp_fsm_table[old_state][ev];
  if (!cell.valid)
    return;

  act = cell.actions;

  /* For pure Configure-Ack transitions (REQSENT/ACKRCVD/ACKSENT + RCR+),
   * emit Configure-Ack BEFORE committing state or disarming timers so a local
   * TX drop never falsely enters/stays in ACKSENT or OPENED. */
  if ((act & (ACT_TLD | ACT_SCR)) == 0 && (act & ACT_SCA) && reply_code != 0)
    {
      if (ppp_fsm_send (f, reply_code, peer_id, reply_buf, reply_len) != 0)
	{
	  if (old_state == PPP_FSM_ACKSENT)
	    f->state = PPP_FSM_REQSENT;
	  return;
	}
      f->rnak_loops = 0;
      act &= (u16) ~ACT_SCA;
    }

  /* Commit state transition and stop timers before invoking callbacks */
  f->state = cell.next_state;
  if (act & ACT_STOP_TMR)
    ppp_fsm_disarm_timer (f);

  if (ev == PPP_FSM_EV_DOWN || cell.next_state <= PPP_FSM_STOPPED)
    {
      f->nak_loops = 0;
      f->rnak_loops = 0;
      f->seen_ack = 0;
      f->req_pending = 0;
      f->last_req_ci_len = 0;
      f->last_req_ci_valid = 0;
    }
  else if (ev == PPP_FSM_EV_RCA || ev == PPP_FSM_EV_RCN || cell.next_state <= PPP_FSM_STOPPING ||
	   cell.next_state == PPP_FSM_OPENED)
    {
      f->req_pending = 0;
    }

  if (act & ACT_TLD)
    {
      if (old_state == PPP_FSM_OPENED && f->ops && f->ops->down)
	f->ops->down (f);
      if (f->state != cell.next_state)
	return;
    }

  if (act & ACT_IRC)
    {
      /* Once Conf-Nak has reached max_nak_loops (treat_as_reject phase), do
       * not refresh the retransmit counter indefinitely on subsequent RCNs. */
      if (!(ev == PPP_FSM_EV_RCN && f->nak_loops > f->max_nak_loops))
	f->retransmits = f->max_conf_tx;
      if (ev == PPP_FSM_EV_RCA &&
	  (cell.next_state == PPP_FSM_ACKRCVD || cell.next_state == PPP_FSM_OPENED))
	f->seen_ack = 1;
    }

  if (ev == PPP_FSM_EV_RCA &&
      (cell.next_state == PPP_FSM_ACKRCVD || cell.next_state == PPP_FSM_OPENED))
    f->nak_loops = 0;

  if (act & ACT_IRC_T)
    f->retransmits = f->max_term_tx;

  if (act & ACT_RESET_CI)
    {
      f->nak_loops = 0;
      f->rnak_loops = 0;
      f->seen_ack = 0;
      f->req_pending = 0;
      f->last_req_ci_len = 0;
      f->last_req_ci_valid = 0;
      if (f->ops && f->ops->reset_ci)
	f->ops->reset_ci (f);
    }

  if (act & ACT_ZRC)
    {
      f->retransmits = 0;
      ppp_fsm_arm_timer (f);
    }

  if (act & ACT_SCR)
    ppp_fsm_send_confreq (f, (ev == PPP_FSM_EV_TO_PLUS));

  if ((act & (ACT_SCA | ACT_SCN)) && reply_code != 0)
    {
      if (ppp_fsm_send (f, reply_code, peer_id, reply_buf, reply_len) == 0)
	{
	  if (reply_code == PPP_CODE_CONF_ACK)
	    f->rnak_loops = 0;
	  else if (reply_code == PPP_CODE_CONF_NAK && f->rnak_loops < 255)
	    f->rnak_loops++;
	}
      else if ((act & ACT_SCA) && f->state == PPP_FSM_ACKSENT)
	{
	  /* Never remain in ACKSENT if Configure-Ack failed locally, or a
	   * peer Configure-Ack for our request would falsely enter OPENED. */
	  f->state = PPP_FSM_REQSENT;
	}
    }

  if (act & ACT_STA)
    ppp_fsm_send (f, PPP_CODE_TERM_ACK, peer_id, 0, 0);

  if (act & ACT_STR)
    {
      if (f->max_term_tx == 0 && (act & ACT_IRC_T))
	{
	  ppp_fsm_disarm_timer (f);
	  f->reqid = ++f->id;
	  ppp_fsm_send (f, PPP_CODE_TERM_REQ, f->reqid, f->term_reason_len ? f->term_reason : 0,
			f->term_reason_len);
	  f->state = (cell.next_state == PPP_FSM_CLOSING) ? PPP_FSM_CLOSED : PPP_FSM_STOPPED;
	  act |= ACT_TLF;
	}
      else
	{
	  if ((act & ACT_IRC_T) && f->retransmits == 0)
	    f->retransmits = 1;
	  ppp_fsm_send_termreq (f);
	}
    }

  if (act & ACT_SCJ)
    {
      u32 max_rej = ppp_fsm_max_ctrl_len (f) - PPP_CTRL_HDR_LEN;
      u32 rej_len = clib_min (raw_len, max_rej);
      ppp_fsm_send (f, PPP_CODE_CODE_REJ, ++f->id, raw_pkt, rej_len);
    }

  if (act & ACT_TLS)
    {
      if (f->ops && f->ops->starting)
	f->ops->starting (f);
    }

  if (act & ACT_TLF)
    {
      if (f->ops && f->ops->finished)
	f->ops->finished (f);
    }

  if (act & ACT_TLU)
    {
      f->nak_loops = 0;
      f->rnak_loops = 0;
      if (f->ops && f->ops->up)
	f->ops->up (f);
    }
}

void
ppp_fsm_init (ppp_fsm_t *f)
{
  pppoeclient_tw_stop (&f->timer_handle);
  f->state = PPP_FSM_INITIAL;
  f->id = 0;
  f->reqid = 0;
  f->seen_ack = 0;
  f->req_pending = 0;
  f->retransmits = 0;
  f->nak_loops = 0;
  f->rnak_loops = 0;
  f->restart_pending = 0;
  f->term_reason_len = 0;
  f->last_req_ci_len = 0;
  f->last_req_ci_valid = 0;
  if (f->timeout_sec == 0)
    f->timeout_sec = PPP_FSM_DEF_TIMEOUT;
  if (f->max_conf_tx == 0)
    f->max_conf_tx = PPP_FSM_DEF_MAX_CONF_TX;
  if (f->max_nak_loops == 0)
    f->max_nak_loops = PPP_FSM_DEF_MAX_NAK_LOOPS;
}

void
ppp_fsm_lower_up (ppp_fsm_t *f)
{
  if (f->state == PPP_FSM_STARTING && f->silent)
    {
      f->state = PPP_FSM_STOPPED;
      return;
    }
  ppp_fsm_step (f, PPP_FSM_EV_UP, 0, 0, 0, 0, 0, 0);
}

void
ppp_fsm_lower_down (ppp_fsm_t *f)
{
  ppp_fsm_disarm_timer (f);
  ppp_fsm_step (f, PPP_FSM_EV_DOWN, 0, 0, 0, 0, 0, 0);
}

void
ppp_fsm_open (ppp_fsm_t *f)
{
  if (f->state == PPP_FSM_STOPPED && f->restart_pending)
    {
      f->restart_pending = 0;
      f->state = PPP_FSM_CLOSED;
    }
  else if (f->state == PPP_FSM_OPENED && f->restart_pending)
    {
      f->restart_pending = 0;
      ppp_fsm_step (f, PPP_FSM_EV_DOWN, 0, 0, 0, 0, 0, 0);
      ppp_fsm_step (f, PPP_FSM_EV_UP, 0, 0, 0, 0, 0, 0);
      return;
    }
  ppp_fsm_step (f, PPP_FSM_EV_OPEN, 0, 0, 0, 0, 0, 0);
}

void
ppp_fsm_close (ppp_fsm_t *f, const char *reason)
{
  u32 rlen = 0;

  f->term_reason_len = 0;
  if (reason)
    {
      rlen = clib_strnlen (reason, sizeof (f->term_reason));
      if (rlen > 0)
	{
	  clib_memcpy (f->term_reason, reason, rlen);
	  f->term_reason_len = (u8) rlen;
	}
    }

  /* If closed while still STOPPING, cancel the prior timer before moving to
   * CLOSING so a stale handle cannot linger across slot reuse. */
  if (f->state == PPP_FSM_STOPPING)
    {
      ppp_fsm_disarm_timer (f);
      f->state = PPP_FSM_CLOSING;
      if (f->retransmits == 0)
	{
	  f->state = PPP_FSM_CLOSED;
	  if (f->ops && f->ops->finished)
	    f->ops->finished (f);
	}
      else
	{
	  ppp_fsm_arm_timer (f);
	}
      return;
    }

  ppp_fsm_step (f, PPP_FSM_EV_CLOSE, 0, 0, 0, 0, 0, 0);
}

void
ppp_fsm_timeout (ppp_fsm_t *f)
{
  if (f->state < PPP_FSM_CLOSING || f->state > PPP_FSM_ACKSENT)
    return;

  if (f->retransmits > 0)
    ppp_fsm_step (f, PPP_FSM_EV_TO_PLUS, 0, 0, 0, 0, 0, 0);
  else
    ppp_fsm_step (f, PPP_FSM_EV_TO_MINUS, 0, 0, 0, 0, 0, 0);
}

void
ppp_fsm_protrej (ppp_fsm_t *f)
{
  ppp_fsm_step (f, PPP_FSM_EV_RXJ_MINUS, 0, 0, 0, 0, 0, 0);
}

static u8
ppp_fsm_rej_is_ordered_subset (const u8 *sent, u32 sent_len, const u8 *rej, u32 rej_len)
{
  u32 spos = 0;
  u32 rpos = 0;

  /* RFC 1661 Section 5.4: Conf-Rej must be a non-empty, ordered, verbatim
   * subset of the Configuration Options from our last Configure-Request. */
  if (rej_len == 0)
    return 0;

  while (rpos < rej_len)
    {
      u8 ropt_len;
      u8 matched = 0;

      if (rej_len - rpos < PPP_OPT_HDR_LEN)
	return 0;
      ropt_len = rej[rpos + 1];
      if (ropt_len < PPP_OPT_HDR_LEN || rpos + ropt_len > rej_len)
	return 0;

      while (spos < sent_len)
	{
	  u8 sopt_len;

	  if (sent_len - spos < PPP_OPT_HDR_LEN)
	    return 0;
	  sopt_len = sent[spos + 1];
	  if (sopt_len < PPP_OPT_HDR_LEN || spos + sopt_len > sent_len)
	    return 0;

	  if (sopt_len == ropt_len && clib_memcmp (sent + spos, rej + rpos, ropt_len) == 0)
	    {
	      spos += sopt_len;
	      matched = 1;
	      break;
	    }
	  spos += sopt_len;
	}

      if (!matched)
	return 0;
      rpos += ropt_len;
    }

  return 1;
}

static void
ppp_fsm_rx_confreq (ppp_fsm_t *f, u8 id, const u8 *data, u32 len)
{
  u8 reply_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u32 max_reply = ppp_fsm_max_ctrl_len (f) - PPP_CTRL_HDR_LEN;
  u32 reply_len = 0;
  u8 code = PPP_CODE_CONF_ACK;
  u8 reject_if_disagree;

  if (f->state < PPP_FSM_CLOSED)
    return;

  if (f->state == PPP_FSM_CLOSED || f->state == PPP_FSM_CLOSING || f->state == PPP_FSM_STOPPING)
    {
      ppp_fsm_step (f, PPP_FSM_EV_RCR_PLUS, id, 0, 0, 0, 0, 0);
      return;
    }

  /* Refuse peer Configure-Requests that exceed our current effective control
   * TX payload cap instead of emitting a truncated or oversized reply. */
  if (len > max_reply)
    return;

  /* When woken from STOPPED by a peer Configure-Request, reset local CI and
   * loop counters BEFORE parsing the peer's first Configure-Request so the
   * parsed peer options and rnak_loops are not overwritten afterwards. */
  if (f->state == PPP_FSM_STOPPED)
    {
      f->nak_loops = 0;
      f->rnak_loops = 0;
      f->seen_ack = 0;
      f->req_pending = 0;
      f->last_req_ci_len = 0;
      f->last_req_ci_valid = 0;
      if (f->ops && f->ops->reset_ci)
	f->ops->reset_ci (f);
    }

  reject_if_disagree = (f->rnak_loops >= f->max_nak_loops);
  if (f->ops && f->ops->req_ci)
    code = f->ops->req_ci (f, data, len, reply_buf, &reply_len, max_reply, reject_if_disagree);
  else if (len > 0)
    {
      clib_memcpy (reply_buf, data, len);
      reply_len = len;
      code = PPP_CODE_CONF_REJ;
    }

  if (code == 0)
    return;

  ppp_fsm_step (f, (code == PPP_CODE_CONF_ACK) ? PPP_FSM_EV_RCR_PLUS : PPP_FSM_EV_RCR_MINUS, id,
		reply_buf, reply_len, code, 0, 0);
}

static void
ppp_fsm_rx_confack (ppp_fsm_t *f, u8 id, const u8 *data, u32 len)
{
  if (f->state < PPP_FSM_CLOSED)
    return;

  if (f->state == PPP_FSM_CLOSED || f->state == PPP_FSM_STOPPED)
    {
      ppp_fsm_step (f, PPP_FSM_EV_RCA, id, 0, 0, 0, 0, 0);
      return;
    }

  if (f->state < PPP_FSM_REQSENT)
    return;

  /* Ignore already-consumed or stale responses (including in OPENED or after
   * a Term-Ack fallback from ACKRCVD -> REQSENT before a fresh Conf-Req). */
  if (!f->req_pending || id != f->reqid)
    return;

  /* Compare against the exact wire snapshot of our last transmitted
   * Configure-Request so mid-flight option toggles cannot cause spurious
   * mismatches. */
  if (f->last_req_ci_valid)
    {
      if (len != f->last_req_ci_len || (len > 0 && clib_memcmp (data, f->last_req_ci, len) != 0))
	return;
    }
  else if (f->ops && f->ops->ack_ci && f->ops->ack_ci (f, data, len) != 0)
    {
      return;
    }

  ppp_fsm_step (f, PPP_FSM_EV_RCA, id, 0, 0, 0, 0, 0);
}

static void
ppp_fsm_rx_confnak_rej (ppp_fsm_t *f, u8 code, u8 id, const u8 *data, u32 len)
{
  int ok = 1;

  if (f->state < PPP_FSM_CLOSED)
    return;

  if (f->state == PPP_FSM_CLOSED || f->state == PPP_FSM_STOPPED)
    {
      ppp_fsm_step (f, PPP_FSM_EV_RCN, id, 0, 0, 0, 0, 0);
      return;
    }

  if (f->state < PPP_FSM_REQSENT)
    return;

  if (!f->req_pending || id != f->reqid)
    return;

  if (code == PPP_CODE_CONF_NAK)
    {
      u8 treat_as_reject = (f->nak_loops >= f->max_nak_loops);
      if (len == 0)
	return;
      if (f->ops && f->ops->nak_ci)
	ok = (f->ops->nak_ci (f, data, len, treat_as_reject) == 0);
      else
	ok = 0;
      if (!ok)
	return;
      if (f->nak_loops < 255)
	f->nak_loops++;
    }
  else
    {
      if (f->last_req_ci_valid)
	{
	  if (!ppp_fsm_rej_is_ordered_subset (f->last_req_ci, f->last_req_ci_len, data, len))
	    return;
	}
      else
	{
	  u8 sent_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
	  u32 sent_len = 0;

	  if (f->ops && f->ops->add_ci)
	    sent_len = f->ops->add_ci (f, sent_buf, sizeof (sent_buf));
	  if (sent_len > sizeof (sent_buf) ||
	      !ppp_fsm_rej_is_ordered_subset (sent_buf, sent_len, data, len))
	    return;
	}

      if (f->ops && f->ops->rej_ci)
	ok = (f->ops->rej_ci (f, data, len) == 0);
      else
	ok = 0;
      if (!ok)
	return;
    }

  ppp_fsm_step (f, PPP_FSM_EV_RCN, id, 0, 0, 0, 0, 0);
}

void
ppp_fsm_input (ppp_fsm_t *f, const u8 *pkt, u32 len)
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

  if (f->state <= PPP_FSM_STARTING)
    return;

  switch (code)
    {
    case PPP_CODE_CONF_REQ:
      ppp_fsm_rx_confreq (f, id, data, data_len);
      break;
    case PPP_CODE_CONF_ACK:
      ppp_fsm_rx_confack (f, id, data, data_len);
      break;
    case PPP_CODE_CONF_NAK:
    case PPP_CODE_CONF_REJ:
      ppp_fsm_rx_confnak_rej (f, code, id, data, data_len);
      break;
    case PPP_CODE_TERM_REQ:
      ppp_fsm_step (f, PPP_FSM_EV_RTR, id, 0, 0, 0, 0, 0);
      break;
    case PPP_CODE_TERM_ACK:
      ppp_fsm_step (f, PPP_FSM_EV_RTA, id, 0, 0, 0, 0, 0);
      break;
    case PPP_CODE_CODE_REJ:
      if (data_len >= PPP_CTRL_HDR_LEN && data[0] >= PPP_CODE_CONF_REQ &&
	  data[0] <= PPP_CODE_TERM_ACK)
	ppp_fsm_step (f, PPP_FSM_EV_RXJ_MINUS, id, 0, 0, 0, 0, 0);
      else
	ppp_fsm_step (f, PPP_FSM_EV_RXJ_PLUS, id, 0, 0, 0, 0, 0);
      break;
    default:
      if (f->ops && f->ops->ext_code && f->ops->ext_code (f, code, id, data, data_len))
	break;
      ppp_fsm_step (f, PPP_FSM_EV_RUC, id, 0, 0, 0, pkt, decl_len);
      break;
    }
}
