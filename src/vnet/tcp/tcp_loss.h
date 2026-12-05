/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco Systems, Inc.
 */

#ifndef SRC_VNET_TCP_TCP_LOSS_H_
#define SRC_VNET_TCP_TCP_LOSS_H_

#include <vnet/tcp/tcp_types.h>

__clib_export void tcp_loss_on_ack (tcp_connection_t *tc, tcp_ack_ctx_t *ac);
__clib_export u8 tcp_loss_old_ack_needs_full_feedback (tcp_connection_t *tc);
/* Apply timeout loss recovery and return the head retransmission length. */
__clib_export u32 tcp_loss_on_rto (tcp_connection_t *tc);
__clib_export void tcp_loss_enter_recovery (tcp_connection_t *tc);
void tcp_loss_enter_recovery_on_ack (tcp_connection_t *tc, tcp_ack_ctx_t *ac);
__clib_export void tcp_loss_exit_recovery (tcp_connection_t *tc, tcp_ack_ctx_t *ac);
__clib_export void tcp_loss_dsack_undo (tcp_connection_t *tc);
__clib_export void tcp_loss_tlp_recovery (tcp_connection_t *tc, tcp_ack_ctx_t *ac);
void tcp_loss_recovery_state_sync (tcp_connection_t *tc);
u8 tcp_loss_recovery_state_is_sane (tcp_connection_t *tc);
u8 tcp_loss_retransmit_timer_expired (tcp_connection_t *tc);
void tcp_loss_rto_retransmit_failed (tcp_connection_t *tc);
/* Give up on the data sent and not acked, e.g., to send a FIN without waiting for it. Rewind
 * snd_nxt to snd_una and drop the recovery, loss and retransmit state of that data, so only what
 * is sent next is in flight */
__clib_export void tcp_loss_abandon_flight (tcp_connection_t *tc);
u8 tcp_loss_check_lost_rxt_slow (tcp_connection_t *tc);

/* Retransmits can be lost too. Data at or above snd_nxt as of the last
 * retransmit was sent after all the copies in flight. Once the peer sacks more
 * of it than the reordering estimate allows, as for loss of any segment, the
 * copies still in flight are presumed lost. Retire them and retransmit the
 * lost holes again, within the same recovery. Without new data sent after the
 * last retransmit, e.g., with the receive window full, the rto still recovers.
 * Most acks in recovery show nothing, so the cheap tests are inline. Returns 1 if the copies
 * were found lost */
static inline u8
tcp_loss_check_lost_rxt (tcp_connection_t *tc)
{
  sack_scoreboard_t *sb = &tc->sack_sb;

  /* Only with the scoreboard. The byte tracker, which rack uses, has its own */
  if (!tcp_in_fastrecovery (tc) || (tc->cfg_flags & (TCP_CFG_F_BYTE_TRACKER | TCP_CFG_F_RACK)))
    return 0;

  /* The head was retransmitted this round and copies are still in flight */
  if (!seq_gt (sb->high_rxt, tc->snd_una) || tc->snd_rxt_bytes == tc->rxt_delivered)
    return 0;

  /* The highest sack bounds the sacked bytes */
  if (!seq_gt (sb->high_sacked, tc->rxt_snd_nxt + (sb->reorder - 1) * tc->snd_mss))
    return 0;

  return tcp_loss_check_lost_rxt_slow (tc);
}

/* Eifel spurious-retransmit detection (RFC 3522 Sec. 3.2): an advancing ACK echoes a timestamp
 * older than the first retransmit. Conservatively require snd_una below snd_congestion and no
 * retransmissions accounted in flight. A full-flight ACK remains ambiguous and requires D-SACK
 * evidence. */
static inline u8
tcp_loss_is_eifel_spurious (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  ASSERT (tcp_in_cong_recovery (tc) && ac->bytes_acked);
  return (tc->snd_rxt_ts && seq_lt (tc->snd_una, tc->snd_congestion) &&
	  tc->rxt_delivered >= tc->snd_rxt_bytes && tcp_opts_tstamp (&tc->rcv_opts) &&
	  timestamp_lt (tc->rcv_opts.tsecr, tc->snd_rxt_ts));
}

/* Undo rto recovery only on acks that advance snd_una. A budget discharged by a duplicate ack is
 * kept until then. */
static_always_inline u8
tcp_loss_dsack_undo_ready (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  if (!tcp_in_recovery (tc))
    return (ac->ack_flags & TCP_ACK_F_DSACK_SPURIOUS) != 0;

  if (ac->bytes_acked && tcp_dsack_undo_discharged (tc))
    {
      ac->ack_flags |= TCP_ACK_F_DSACK_SPURIOUS;
      return 1;
    }

  ac->ack_flags &= ~TCP_ACK_F_DSACK_SPURIOUS;
  return 0;
}

/* With sack, a dupack is an ack that sacks new data (RFC 6675). Others, e.g.,
 * ones that only report a dsack, do not signal loss. Without sack, it is a
 * repeated ack while data is outstanding (RFC 5681). */
static_always_inline u8
tcp_loss_is_dupack (tcp_connection_t *tc, tcp_ack_ctx_t *ac, u8 repeated)
{
  if (ac->last_sacked_bytes)
    return 1;
  return repeated && !tcp_opts_sack_permitted (&tc->rcv_opts) && seq_gt (tc->snd_nxt, tc->snd_una);
}

static_always_inline u8
tcp_loss_default_should_enter_recovery (tcp_connection_t *tc, tcp_ack_ctx_t *ac, u8 has_sack)
{
  if (!has_sack && seq_leq (tc->snd_una, tc->snd_congestion) &&
      ((!(tc->cwnd > tc->snd_mss && ac->bytes_acked <= 4 * tc->snd_mss)) ||
       (tc->rcv_opts.tsecr != tc->tsecr_last_ack)))
    {
      /* RFC 6582 heuristic: this duplicate ACK probably followed an RTO. */
      tc->rcv_dupacks = 0;
      return 0;
    }

  return tc->sack_sb.lost_bytes || tc->rcv_dupacks >= tc->sack_sb.reorder;
}

static_always_inline u8
tcp_loss_should_enter_recovery (tcp_connection_t *tc, tcp_ack_ctx_t *ac, u8 has_sack)
{
  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_RACK))
    return ac->last_lost != 0;

  if (PREDICT_FALSE (!(ac->ack_flags & TCP_ACK_F_DUPACK)))
    return 0;

  return tcp_loss_default_should_enter_recovery (tc, ac, has_sack);
}

static_always_inline u8
tcp_loss_should_reenter_recovery (tcp_connection_t *tc, tcp_ack_ctx_t *ac, u8 has_sack)
{
  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_RACK))
    return tc->sack_sb.lost_bytes != 0;

  return tcp_loss_default_should_enter_recovery (tc, ac, has_sack);
}

#endif /* SRC_VNET_TCP_TCP_LOSS_H_ */
