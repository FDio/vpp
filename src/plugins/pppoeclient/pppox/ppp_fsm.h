/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Jiajun Liang.
 */

#ifndef included_pppox_ppp_fsm_h
#define included_pppox_ppp_fsm_h

#include <vppinfra/types.h>
#include <pppoeclient/pppox/ppp_proto.h>

typedef enum
{
  PPP_FSM_INITIAL = 0,
  PPP_FSM_STARTING = 1,
  PPP_FSM_CLOSED = 2,
  PPP_FSM_STOPPED = 3,
  PPP_FSM_CLOSING = 4,
  PPP_FSM_STOPPING = 5,
  PPP_FSM_REQSENT = 6,
  PPP_FSM_ACKRCVD = 7,
  PPP_FSM_ACKSENT = 8,
  PPP_FSM_OPENED = 9,
} ppp_fsm_state_t;

typedef enum
{
  PPP_FSM_EV_UP = 0,
  PPP_FSM_EV_DOWN = 1,
  PPP_FSM_EV_OPEN = 2,
  PPP_FSM_EV_CLOSE = 3,
  PPP_FSM_EV_TO_PLUS = 4,
  PPP_FSM_EV_TO_MINUS = 5,
  PPP_FSM_EV_RCR_PLUS = 6,
  PPP_FSM_EV_RCR_MINUS = 7,
  PPP_FSM_EV_RCA = 8,
  PPP_FSM_EV_RCN = 9,
  PPP_FSM_EV_RTR = 10,
  PPP_FSM_EV_RTA = 11,
  PPP_FSM_EV_RUC = 12,
  PPP_FSM_EV_RXJ_PLUS = 13,
  PPP_FSM_EV_RXJ_MINUS = 14,
  PPP_FSM_EV_RXR = 15,
  PPP_FSM_N_EVENTS = 16,
} ppp_fsm_event_t;

typedef struct ppp_fsm_s ppp_fsm_t;

typedef struct
{
  const char *name;
  void (*reset_ci) (ppp_fsm_t *f);
  u32 (*add_ci) (ppp_fsm_t *f, u8 *buf, u32 max_len);
  int (*ack_ci) (ppp_fsm_t *f, const u8 *buf, u32 len);
  int (*nak_ci) (ppp_fsm_t *f, const u8 *buf, u32 len, u8 treat_as_reject);
  int (*rej_ci) (ppp_fsm_t *f, const u8 *buf, u32 len);
  u8 (*req_ci) (ppp_fsm_t *f, const u8 *in, u32 in_len, u8 *reply_buf, u32 *reply_len,
		u32 max_reply_len, u8 reject_if_disagree);
  void (*up) (ppp_fsm_t *f);
  void (*down) (ppp_fsm_t *f);
  void (*starting) (ppp_fsm_t *f);
  void (*finished) (ppp_fsm_t *f);
  void (*retransmit) (ppp_fsm_t *f);
  int (*ext_code) (ppp_fsm_t *f, u8 code, u8 id, const u8 *data, u32 len);
} ppp_fsm_ops_t;

#define PPP_FSM_MAX_REQ_CI_LEN 64

struct ppp_fsm_s
{
  const ppp_fsm_ops_t *ops;
  u32 vif_index;
  u32 sw_if_index;
  u16 protocol;
  u8 timer_kind;
  ppp_fsm_state_t state;
  u8 id;
  u8 reqid;
  u8 seen_ack;
  u8 req_pending;
  u8 passive;
  u8 silent;
  u8 restart_pending;
  u8 max_conf_tx;
  u8 max_term_tx;
  u8 max_nak_loops;
  u8 retransmits;
  u8 nak_loops;
  u8 rnak_loops;
  u32 timeout_sec;
  u32 timer_handle;
  u8 term_reason[64];
  u8 term_reason_len;
  u8 last_req_ci[PPP_FSM_MAX_REQ_CI_LEN];
  u16 last_req_ci_len;
  u8 last_req_ci_valid;
};

void ppp_fsm_init (ppp_fsm_t *f);
void ppp_fsm_lower_up (ppp_fsm_t *f);
void ppp_fsm_lower_down (ppp_fsm_t *f);
void ppp_fsm_open (ppp_fsm_t *f);
void ppp_fsm_close (ppp_fsm_t *f, const char *reason);
void ppp_fsm_timeout (ppp_fsm_t *f);
void ppp_fsm_input (ppp_fsm_t *f, const u8 *pkt, u32 len);
void ppp_fsm_protrej (ppp_fsm_t *f);
u32 ppp_fsm_max_ctrl_len (ppp_fsm_t *f);
int ppp_fsm_send (ppp_fsm_t *f, u8 code, u8 id, const u8 *data, u32 len);

#endif /* included_pppox_ppp_fsm_h */
