/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco Systems, Inc.
 */

#include <vnet/tcp/tcp.h>
#include <vnet/tcp/tcp_rack.h>
#include <vnet/tcp/tcp_tlp.h>
#include <vnet/tcp/tcp_inlines.h>

static void
tcp_loss_recovery_state_init (tcp_connection_t *tc)
{
  if (tcp_opts_sack_permitted (&tc->rcv_opts))
    {
      if (tcp_rack_enabled (tc))
	tcp_rack_recovery_init (tc);
      else
	{
	  tc->snd_rxt_bytes = 0;
	  tcp_sack_init_rxt (tc, tc->snd_una);
	}
    }
  else
    {
      tc->snd_rxt_bytes = 0;
      tcp_fastrecovery_first_on (tc);
    }
}

static void
tcp_loss_recovery_state_exit (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  tcp_ack_flag_t spurious_flags = ac->ack_flags & TCP_ACK_F_SPURIOUS;
  sack_scoreboard_hole_t *hole;

  if (!tcp_opts_sack_permitted (&tc->rcv_opts))
    return;

  if (tcp_rack_enabled (tc))
    tcp_rack_recovery_exit (tc, ac);
  else if (spurious_flags)
    tcp_sack_recompute_loss (tc);

  if (!(tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER))
    {
      hole = scoreboard_first_hole (&tc->sack_sb);
      if (hole && seq_leq (tc->sack_sb.high_sacked, hole->end) && !tc->sack_sb.lost_bytes)
	scoreboard_clear (&tc->sack_sb);
    }

  /* Keep late undo accounting after a normal exit only if it can still undo.
   * Consume it after an undo. */
  if (spurious_flags || (tc->sack_sb.flags & (TCP_DSACK_UNDO_DISABLED | TCP_DSACK_INELIGIBLE)) ||
      !tcp_dsack_has_undo (tc))
    tcp_dsack_recovery_clear (tc);

  ASSERT (tcp_sack_is_sane_post_recovery (tc));
}

void
tcp_loss_recovery_state_sync (tcp_connection_t *tc)
{
  if (tcp_rack_enabled (tc) && tcp_in_cong_recovery (tc))
    tcp_rack_recovery_sync (tc);
}

u8
tcp_loss_recovery_state_is_sane (tcp_connection_t *tc)
{
  return !tcp_rack_enabled (tc) || tcp_rack_recovery_account_is_sane (tc);
}

u8
tcp_loss_retransmit_timer_expired (tcp_connection_t *tc)
{
  if (!tcp_rack_enabled (tc))
    return 0;
  if (tcp_rack_timer_is_probe (tc))
    return tcp_tlp_retransmit_timer_expired (tc);
  return tcp_rack_retransmit_timer_expired (tc);
}

void
tcp_loss_on_ack (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  ASSERT (ac->ack_flags & TCP_ACK_F_DETECT_LOSS);
  ASSERT (tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER);

  if (PREDICT_FALSE (tcp_rack_enabled (tc)))
    tcp_rack_loss_on_ack (tc, ac);
  else
    tcp_bt_loss_on_ack (tc, ac);
}

u8
tcp_loss_old_ack_needs_full_feedback (tcp_connection_t *tc)
{
  return tcp_rack_enabled (tc) && tcp_opts_sack (&tc->rcv_opts);
}

void
tcp_loss_enter_recovery (tcp_connection_t *tc)
{
  ASSERT (!tcp_in_cong_recovery (tc));

  tcp_fastrecovery_on (tc);
  tcp_dsack_recovery_init (tc);
  tc->snd_congestion = tc->snd_nxt;
  tc->cwnd_acc_bytes = 0;
  tc->rxt_delivered = 0;
  tc->prr_delivered = 0;
  tc->prev_prr_delivered = 0;
  tc->prr_cwnd = 0;
  tc->prr_safe_acks = 0;
  tc->prev_ssthresh = tc->ssthresh;
  tc->prev_cwnd = tc->cwnd;
  tc->snd_rxt_ts = tcp_tstamp (tc);

  tcp_loss_recovery_state_init (tc);
  tcp_cc_congestion (tc);

  tc->fr_occurences += 1;
  TCP_EVT (TCP_EVT_CC_EVT, tc, 4);

  tcp_connection_tx_pacer_reset (tc, tc->cwnd, 0 /* start bucket */);
  tcp_program_retransmit (tc);
}

/* RFC 9937 runs PRR on the ack that starts recovery too, so credit what it delivered. If it
 * sacked all of the flight, nothing else clocks recovery and the fast retransmit alone, if lost,
 * waits for the rto */
void
tcp_loss_enter_recovery_on_ack (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  tcp_loss_enter_recovery (tc);
  if (tcp_opts_sack_permitted (&tc->rcv_opts))
    tc->prr_delivered = ac->acked_and_sacked;
  else if (ac->ack_flags & TCP_ACK_F_DUPACK)
    tc->prr_delivered = clib_min (tc->snd_mss, tc->snd_nxt - tc->snd_una);
  else
    tc->prr_delivered = ac->bytes_acked;
}

/* Tear down the current recovery episode and notify the cc algorithm. */
void
tcp_loss_exit_recovery (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  tcp_ack_flag_t spurious_flags = ac->ack_flags & TCP_ACK_F_SPURIOUS;

  ASSERT (tcp_in_cong_recovery (tc));

  tcp_loss_recovery_state_exit (tc, ac);

  if (spurious_flags)
    tcp_cc_congestion_undo (tc);
  else
    tcp_cc_recovered (tc);

  tcp_connection_tx_pacer_reset (tc, tc->cwnd, 0 /* start bucket */);
  tc->rcv_dupacks = 0;
  tc->rxt_delivered = 0;
  tc->snd_rxt_bytes = 0;
  tc->snd_rxt_ts = 0;
  tc->prr_delivered = 0;
  tc->prev_prr_delivered = 0;
  tc->prr_cwnd = 0;
  tc->prr_safe_acks = 0;
  tc->rtt_ts = 0;
  tc->flags &=
    ~(TCP_CONN_RECOVERY | TCP_CONN_FAST_RECOVERY | TCP_CONN_FRXT_FIRST | TCP_CONN_RXT_PENDING);

  /* Out of recovery, keep only the loss marks detection would set now */
  if (spurious_flags && tcp_rack_enabled (tc))
    tcp_rack_recheck_losses (tc, ac);

  TCP_EVT (TCP_EVT_CC_EVT, tc, 3);

  ASSERT (tc->rto_boff == 0);
  ASSERT (!tcp_in_cong_recovery (tc));
}

void
tcp_loss_dsack_undo (tcp_connection_t *tc)
{
  ASSERT (!tcp_in_cong_recovery (tc));
  tcp_cc_congestion_undo (tc);
  tcp_connection_tx_pacer_reset (tc, tc->cwnd, 0 /* start bucket */);
  tcp_dsack_recovery_clear (tc);
}

void
tcp_loss_tlp_recovery (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  ASSERT (!tcp_in_cong_recovery (tc));

  /* The ACK that proves TLP recovery is cumulative. Keep the normal ACK
   * bookkeeping even though congestion control is handled specially. */
  tc->rcv_dupacks = 0;
  tc->tsecr_last_ack = tc->rcv_opts.tsecr;

  /* If this ACK also exposed another loss, enter ordinary recovery once.
   * It performs the congestion response and schedules that retransmission. */
  if (ac->last_lost)
    {
      tcp_loss_enter_recovery_on_ack (tc, ac);
      return;
    }

  /* TLP replaces the saved reduction, so earlier feedback cannot undo it. */
  tcp_dsack_recovery_clear (tc);
  tc->prev_ssthresh = tc->ssthresh;
  tc->prev_cwnd = tc->cwnd;
  tc->cwnd_acc_bytes = 0;
  tcp_cc_congestion (tc);
  tcp_cc_recovered (tc);
  tcp_cc_rcv_cong_ack (tc, TCP_CC_TLP_RECOVERY, ac);
  tc->fr_occurences += 1;
  TCP_EVT (TCP_EVT_CC_EVT, tc, 4);
  tcp_connection_tx_pacer_reset (tc, tc->cwnd, 0 /* start bucket */);
}

static u32
tcp_loss_prepare_rto (tcp_connection_t *tc, u8 *sack_reneged)
{
  u32 n_bytes = clib_min (tc->snd_mss, tc->snd_nxt - tc->snd_una);

  *sack_reneged = 0;
  if (!tcp_opts_sack_permitted (&tc->rcv_opts))
    return n_bytes;

  if (tcp_rack_enabled (tc))
    {
      tcp_rack_prepare_rto (tc, sack_reneged);
      return tcp_sack_rxt_head_bytes (tc, n_bytes);
    }

  *sack_reneged = tcp_sack_handle_reneging (tc);
  tcp_sack_rxt_mark_lost (tc);

  /* Every unsacked byte is now lost, so no earlier copy is still in flight.
   * Copies of a fast recovery are presumed lost, not delivered, so Eifel can
   * no longer show that recovery spurious */
  ASSERT (tc->rxt_delivered <= tc->snd_rxt_bytes);
  if (tcp_in_fastrecovery (tc) && tc->rxt_delivered < tc->snd_rxt_bytes)
    tc->snd_rxt_ts = 0;
  tc->rxt_delivered = tc->snd_rxt_bytes;

  /* The rto copy of the head stops at the first sacked byte */
  return tcp_sack_rxt_head_bytes (tc, n_bytes);
}

/* The highest sack passed the bound, see tcp_loss_check_lost_rxt. Count the
 * sacked bytes, and if they show the copies lost, retire and resend them */
u8
tcp_loss_check_lost_rxt_slow (tcp_connection_t *tc)
{
  if (tcp_sack_bytes_above (tc, tc->rxt_snd_nxt) <= (tc->sack_sb.reorder - 1) * tc->snd_mss)
    return 0;

  /* The copies are presumed lost, not delivered, so Eifel can no longer show
   * the recovery spurious */
  tc->rxt_delivered = tc->snd_rxt_bytes;
  tc->snd_rxt_ts = 0;
  tcp_sack_rxt_rewind (tc);
  tcp_worker_stats_inc (tcp_get_worker (tc->c_thread_index), lost_rxt_events, 1);
  return 1;
}

void
tcp_loss_rto_retransmit_failed (tcp_connection_t *tc)
{
  if (tcp_opts_sack_permitted (&tc->rcv_opts) && !tcp_rack_enabled (tc))
    tcp_sack_init_rxt (tc, tc->snd_una);
}

void
tcp_loss_abandon_flight (tcp_connection_t *tc)
{
  sack_scoreboard_t *sb = &tc->sack_sb;

  tcp_cong_recovery_off (tc);
  tc->snd_nxt = tc->snd_una;
  tc->snd_rxt_bytes = 0;
  tc->rxt_delivered = 0;
  tc->dsack_undo.start = tc->dsack_undo.end = 0;

  /* What the scoreboard and the byte tracker know is about data no longer in flight */
  scoreboard_clear (sb);
  sb->high_sacked = tc->snd_una;
  if (tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER)
    tcp_bt_flush_samples (tc);
  else
    tcp_dsack_recovery_clear (tc);
  tcp_sack_init_rxt (tc, tc->snd_una);

  if (tcp_rack_enabled (tc))
    {
      tcp_rack_get_state (tc)->rxt_in_flight = 0;
      tcp_tlp_recovery_init (tc);
    }
}

u32
tcp_loss_on_rto (tcp_connection_t *tc)
{
  u8 sack_reneged, new_event = !tcp_in_cong_recovery (tc);
  u32 n_bytes;

  TCP_EVT (TCP_EVT_CC_EVT, tc, 6);

  /* State snapshotted once per congestion event, when the event starts. If we
   * are already in congestion recovery it was taken on entry and must not be
   * overwritten. Reduce before the flight is marked lost, as cc can size
   * ssthresh from it */
  if (new_event)
    {
      tc->prev_ssthresh = tc->ssthresh;
      tc->prev_cwnd = tc->cwnd;
      tcp_cc_congestion (tc);
    }

  n_bytes = tcp_loss_prepare_rto (tc, &sack_reneged);

  /* Advance the recovery point to snd_nxt on every rto (RFC 6675) */
  tc->snd_congestion = tc->snd_nxt;

  /* An RTO exits the RFC 7661 non-validated phase */
  tc->cwnd_limited_seq = tc->snd_nxt;

  if (new_event)
    {
      tcp_dsack_recovery_init (tc);
      /* Record timestamp. Eifel detection algorithm RFC3522 */
      tc->snd_rxt_ts = tcp_tstamp (tc);
    }

  if (sack_reneged)
    tc->sack_sb.flags |= TCP_DSACK_INELIGIBLE;

  /* Without sack, fast recovery keeps the dupacks for data above snd_una. Timeout recovery counts
   * them anew, from the timeout */
  if (!tcp_opts_sack_permitted (&tc->rcv_opts))
    tc->rcv_dupacks = 0;

  tcp_recovery_on (tc);

  /* Fresh timeout after progress. rto_boff can be cleared mid-recovery by
   * acks that make some progress (tcp_update_rtt), so this is not necessarily
   * the first timeout of the congestion event. */
  if (!tc->rto_boff)
    {
      tc->rtt_ts = 0;
      tc->cwnd_acc_bytes = 0;
      tc->tr_occurences += 1;
      tc->sack_sb.reorder = TCP_DUPACK_THRESHOLD;
    }

  tcp_cc_loss (tc);
  return n_bytes;
}
