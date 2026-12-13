/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#include <vppinfra/clib.h>
#include <vppinfra/string.h>
#include <pppoeclient/pppox/ppp_fsm.h>
#include <pppoeclient/pppox/pppox.h>

#define PPP_FSM_DEF_TIMEOUT	  3
#define PPP_FSM_DEF_MAX_CONF_TX	  10
#define PPP_FSM_DEF_MAX_TERM_TX	  0
#define PPP_FSM_DEF_MAX_NAK_LOOPS 5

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

/* RFC 1661 Section 4.1 state transition matrix (10 states x 16 events) */
static const ppp_fsm_cell_t ppp_fsm_table[10][PPP_FSM_N_EVENTS] = {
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
  [PPP_FSM_STOPPED] = {
    [PPP_FSM_EV_UP] = INV,
    [PPP_FSM_EV_DOWN] = C (PPP_FSM_STARTING, ACT_TLS),
    [PPP_FSM_EV_OPEN] = C (PPP_FSM_STOPPED, ACT_NONE),
    [PPP_FSM_EV_CLOSE] = C (PPP_FSM_CLOSED, ACT_NONE),
    [PPP_FSM_EV_TO_PLUS] = INV,
    [PPP_FSM_EV_TO_MINUS] = INV,
    [PPP_FSM_EV_RCR_PLUS] = C (PPP_FSM_ACKSENT, ACT_RESET_CI | ACT_IRC | ACT_SCR | ACT_SCA),
    [PPP_FSM_EV_RCR_MINUS] = C (PPP_FSM_REQSENT, ACT_RESET_CI | ACT_IRC | ACT_SCR | ACT_SCN),
    [PPP_FSM_EV_RCA] = C (PPP_FSM_STOPPED, ACT_STA),
    [PPP_FSM_EV_RCN] = C (PPP_FSM_STOPPED, ACT_STA),
    [PPP_FSM_EV_RTR] = C (PPP_FSM_STOPPED, ACT_STA),
    [PPP_FSM_EV_RTA] = C (PPP_FSM_STOPPED, ACT_NONE),
    [PPP_FSM_EV_RUC] = C (PPP_FSM_STOPPED, ACT_SCJ),
    [PPP_FSM_EV_RXJ_PLUS] = C (PPP_FSM_STOPPED, ACT_NONE),
    [PPP_FSM_EV_RXJ_MINUS] = C (PPP_FSM_STOPPED, ACT_TLF),
    [PPP_FSM_EV_RXR] = C (PPP_FSM_STOPPED, ACT_NONE),
  },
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

void
ppp_fsm_send (ppp_fsm_t *f, u8 code, u8 id, const u8 *data, u32 len)
{
  u8 buf[2 + PPP_MAX_CTRL_LEN];
  u32 max_body = PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN;
  u32 copy_len = clib_min (len, max_body);
  u16 pkt_len = (u16) (PPP_CTRL_HDR_LEN + copy_len);

  if (f->sw_if_index == ~0U)
    return;

  ppp_put_u16_be (buf, f->protocol);
  buf[2] = code;
  buf[3] = id;
  ppp_put_u16_be (buf + 4, pkt_len);
  if (copy_len > 0 && data != 0)
    clib_memcpy (buf + 6, data, copy_len);

  pppoeclient_output_ctrl_pkt (f->sw_if_index, buf, (int) (2 + pkt_len));
}

static void
ppp_fsm_send_confreq (ppp_fsm_t *f, u8 is_retransmit)
{
  u8 body[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
  u32 body_len = 0;

  if (is_retransmit && f->ops && f->ops->retransmit)
    f->ops->retransmit (f);
  else if (!is_retransmit)
    f->seen_ack = 0;

  if (f->ops && f->ops->add_ci)
    body_len = f->ops->add_ci (f, body, sizeof (body));

  if (body_len > sizeof (body))
    body_len = sizeof (body);

  if (!is_retransmit || f->reqid == 0)
    f->reqid = ++f->id;

  ppp_fsm_send (f, PPP_CODE_CONF_REQ, f->reqid, body, body_len);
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

  /* Commit state transition and stop timers before invoking callbacks */
  f->state = cell.next_state;
  if (act & ACT_STOP_TMR)
    ppp_fsm_disarm_timer (f);

  if (act & ACT_TLD)
    {
      if (old_state == PPP_FSM_OPENED && f->ops && f->ops->down)
	f->ops->down (f);
      if (f->state != cell.next_state)
	return;
    }

  if (act & ACT_IRC)
    {
      f->retransmits = f->max_conf_tx;
      f->nak_loops = 0;
      f->rnak_loops = 0;
      if (old_state == PPP_FSM_REQSENT && ev == PPP_FSM_EV_RCA)
	f->seen_ack = 1;
    }

  if (act & ACT_IRC_T)
    f->retransmits = f->max_term_tx;

  if (act & ACT_RESET_CI)
    {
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
    ppp_fsm_send (f, reply_code, peer_id, reply_buf, reply_len);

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
    ppp_fsm_send (f, PPP_CODE_CODE_REJ, ++f->id, raw_pkt, raw_len);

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
  f->retransmits = 0;
  f->nak_loops = 0;
  f->rnak_loops = 0;
  f->restart_pending = 0;
  f->term_reason_len = 0;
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

static void
ppp_fsm_rx_confreq (ppp_fsm_t *f, u8 id, const u8 *data, u32 len)
{
  u8 reply_buf[PPP_MAX_CTRL_LEN - PPP_CTRL_HDR_LEN];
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

  reject_if_disagree = (f->rnak_loops >= f->max_nak_loops);
  if (f->ops && f->ops->req_ci)
    code =
      f->ops->req_ci (f, data, len, reply_buf, &reply_len, sizeof (reply_buf), reject_if_disagree);
  else if (len > 0)
    {
      reply_len = clib_min (len, (u32) sizeof (reply_buf));
      clib_memcpy (reply_buf, data, reply_len);
      code = PPP_CODE_CONF_REJ;
    }

  if (code == PPP_CODE_CONF_NAK)
    f->rnak_loops++;
  else if (code == PPP_CODE_CONF_ACK)
    f->rnak_loops = 0;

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

  if (id != f->reqid)
    return;

  if (f->ops && f->ops->ack_ci && f->ops->ack_ci (f, data, len) != 0)
    return;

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

  if (id != f->reqid)
    return;

  if (code == PPP_CODE_CONF_NAK)
    {
      f->nak_loops++;
      if (f->ops && f->ops->nak_ci)
	ok = (f->ops->nak_ci (f, data, len, (f->nak_loops >= f->max_nak_loops)) == 0);
    }
  else
    {
      if (f->ops && f->ops->rej_ci)
	ok = (f->ops->rej_ci (f, data, len) == 0);
    }

  if (!ok)
    return;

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
