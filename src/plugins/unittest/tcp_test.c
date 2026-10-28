/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017-2019 Cisco and/or its affiliates.
 */

#include <vnet/tcp/tcp.h>
#include <vnet/tcp/tcp_bbr.h>
#include <vnet/tcp/tcp_inlines.h>
#include <vnet/tcp/tcp_rack.h>
#include <vnet/tcp/tcp_timer.h>
#include <vnet/tcp/tcp_tlp.h>
#include <vnet/fib/ip4_fib.h>
#include <svm/fifo_segment.h>
#include <unittest/session/test_session_helpers.h>
#include <unittest/tcp/tcp_tamper.h>
#include <unittest/tcp/tcp_e2e_helpers.h>
#include <unittest/tcp/tcp_ao_test.h>
#include <unittest/tcp/tcp_gtsm_test.h>
#include <unittest/tcp/tcp_dscp_test.h>

#define TCP_TEST_I(_cond, _comment, _args...)			\
({								\
  int _evald = (_cond);						\
  if (!(_evald)) {						\
    fformat(stderr, "FAIL:%d: " _comment "\n",			\
	    __LINE__, ##_args);					\
  } else {							\
    fformat(stderr, "PASS:%d: " _comment "\n",			\
	    __LINE__, ##_args);					\
  }								\
  _evald;							\
})

#define TCP_TEST(_cond, _comment, _args...)			\
{								\
    if (!TCP_TEST_I(_cond, _comment, ##_args)) {		\
	return 1;                                               \
    }								\
}

static_always_inline void
tcp_test_ack_handle_feedback (tcp_connection_t *tc, u32 ack, tcp_ack_ctx_t *ac)
{
  tcp_ack_handle_feedback (tc, ack, ac);
  if (tcp_rack_enabled (tc) && ac->bytes_acked)
    {
      tc->flags |= TCP_CONN_DEQ_PENDING;
      tc->burst_acked += ac->bytes_acked;
    }
  if (ac->ack_flags & TCP_ACK_F_DETECT_LOSS)
    tcp_loss_on_ack (tc, ac);
}

/* Record the common retransmission hook and lifetime retransmit statistics.
 * Tests that set recovery flags directly still need the undo snapshot that
 * entering recovery takes. */
static void
tcp_test_track_rxt (tcp_connection_t *tc, u32 start, u32 end)
{
  if (tcp_opts_sack_permitted (&tc->rcv_opts) && tcp_in_cong_recovery (tc) &&
      !(tc->sack_sb.flags & (TCP_DSACK_UNDO_ACTIVE | TCP_DSACK_UNDO_DISABLED)))
    tcp_dsack_recovery_init (tc);
  tcp_track_rxt (tc, start, end);
  tc->bytes_retrans += end - start;
  tc->segs_retrans++;
}

/* Production creates a fresh ACK context per ACK. Keep direct scoreboard
 * tests faithful to that ownership model when they reuse a local context. */
static_always_inline void
tcp_test_rcv_sacks (tcp_connection_t *tc, u32 ack, tcp_ack_ctx_t *ac)
{
  clib_memset (ac, 0, sizeof (*ac));
  tcp_test_ack_handle_feedback (tc, ack, ac);
}

/* RACK loss detection runs after production commits the cumulative ACK. */
static_always_inline void
tcp_test_rack_rcv_ack (tcp_connection_t *tc, u32 ack, tcp_ack_ctx_t *ac)
{
  clib_memset (ac, 0, sizeof (*ac));
  tcp_ack_handle_feedback (tc, ack, ac);
  tc->snd_una = seq_max (ack, tc->snd_una);
  if (ac->bytes_acked)
    {
      tc->flags |= TCP_CONN_DEQ_PENDING;
      tc->burst_acked += ac->bytes_acked;
    }
  if (ac->ack_flags & TCP_ACK_F_DETECT_LOSS)
    tcp_loss_on_ack (tc, ac);
}

typedef enum
{
  TCP_TEST_SACK_BACKEND_SCOREBOARD,
  TCP_TEST_SACK_BACKEND_BT,
  TCP_TEST_N_SACK_BACKENDS,
} tcp_test_sack_backend_t;

static const char *tcp_test_sack_backend_names[] = {
  [TCP_TEST_SACK_BACKEND_SCOREBOARD] = "scoreboard",
  [TCP_TEST_SACK_BACKEND_BT] = "byte tracker",
};

static void
tcp_test_sack_backend_init (tcp_connection_t *tc, tcp_test_sack_backend_t backend)
{
  u32 snd_nxt = tc->snd_nxt;

  scoreboard_init (&tc->sack_sb);
  if (backend != TCP_TEST_SACK_BACKEND_BT)
    return;

  tcp_bt_init (tc);
  tc->snd_nxt = tc->snd_una;
  if (seq_gt (snd_nxt, tc->snd_una))
    tcp_bt_track_tx (tc, snd_nxt - tc->snd_una);
  tc->snd_nxt = snd_nxt;
}

static void
tcp_test_sack_backend_cleanup (tcp_connection_t *tc, tcp_test_sack_backend_t backend)
{
  scoreboard_clear (&tc->sack_sb);
  pool_free (tc->sack_sb.holes);
  vec_free (tc->rcv_opts.sacks);
  if (backend == TCP_TEST_SACK_BACKEND_BT)
    tcp_bt_cleanup (tc);
}

static_always_inline void
tcp_test_sack_backend_track_rxt (tcp_connection_t *tc, tcp_test_sack_backend_t backend, u32 start,
				 u32 end)
{
  tcp_test_track_rxt (tc, start, end);
}

scoreboard_trace_elt_t sb_trace[] = {};

static int
tcp_test_scoreboard_replay (vlib_main_t * vm, unformat_input_t * input)
{
  int verbose = 0;
  tcp_connection_t _tc, *tc = &_tc;
  u8 *s = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "detail"))
	verbose = 1;
      else
	{
	  clib_error_t *e = clib_error_return
	    (0, "unknown input `%U'", format_unformat_error, input);
	  clib_error_report (e);
	  return -1;
	}
    }

#if TCP_SCOREBOARD_TRACE
  tc->sack_sb.trace = sb_trace;
#endif
  s = tcp_scoreboard_replay (s, tc, verbose);
  vlib_cli_output (vm, "%v", s);
  return 0;
}

typedef enum
{
  TCP_TEST_REORDER_OOO,
  TCP_TEST_REORDER_RECOVERY,
  TCP_TEST_REORDER_RXT,
  TCP_TEST_REORDER_RESCUE,
} tcp_test_reorder_mode_t;

typedef struct
{
  const char *name;
  tcp_test_reorder_mode_t mode;
  u16 snd_mss;
  u32 snd_nxt;
  u32 frontier_start;
  u32 delayed_start;
  u32 delayed_end;
  u32 initial_reorder;
  u32 expected_reorder;
} tcp_test_reorder_case_t;

static const tcp_test_reorder_case_t tcp_test_reorder_cases[] = {
  { "round fractional mss up", TCP_TEST_REORDER_OOO, 150, 3000, 2850, 2549, 2699,
    TCP_DUPACK_THRESHOLD, 4 },
  { "keep exact mss distance exact", TCP_TEST_REORDER_OOO, 150, 3000, 2850, 2400, 2550,
    TCP_DUPACK_THRESHOLD, 4 },
  { "clamp to maximum", TCP_TEST_REORDER_OOO, 150, 60000, 59850, 1, 151, TCP_DUPACK_THRESHOLD,
    TCP_MAX_SACK_REORDER },
  { "preserve a larger learned estimate", TCP_TEST_REORDER_OOO, 150, 3000, 2850, 2400, 2550, 20,
    20 },
  { "learn unretransmitted data in recovery", TCP_TEST_REORDER_RECOVERY, 150, 3000, 2400, 300, 450,
    TCP_DUPACK_THRESHOLD, 18 },
  { "ignore retransmitted data", TCP_TEST_REORDER_RXT, 150, 3000, 2400, 300, 450,
    TCP_DUPACK_THRESHOLD, TCP_DUPACK_THRESHOLD },
  { "ignore rescue retransmits", TCP_TEST_REORDER_RESCUE, 150, 3000, 2400, 300, 450,
    TCP_DUPACK_THRESHOLD, TCP_DUPACK_THRESHOLD },
};

static int
tcp_test_sack_reordering (tcp_test_sack_backend_t backend)
{
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_scoreboard_t *sb = &tc->sack_sb;
  sack_block_t block;
  u32 i;

  for (i = 0; i < ARRAY_LEN (tcp_test_reorder_cases); i++)
    {
      const tcp_test_reorder_case_t *t = &tcp_test_reorder_cases[i];
      int ok;

      clib_memset (tc, 0, sizeof (*tc));
      tc->snd_nxt = t->snd_nxt;
      tc->snd_mss = t->snd_mss;
      tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
      tcp_test_sack_backend_init (tc, backend);
      sb->reorder = t->initial_reorder;
      sb->rescue_rxt = tc->snd_una - 1;

      if (t->mode != TCP_TEST_REORDER_OOO)
	tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
      if (t->mode == TCP_TEST_REORDER_RECOVERY)
	sb->high_rxt = t->delayed_start;
      else if (t->mode == TCP_TEST_REORDER_RXT)
	{
	  sb->high_rxt = t->delayed_end;
	  tcp_test_sack_backend_track_rxt (tc, backend, t->delayed_start, t->delayed_end);
	}
      else if (t->mode == TCP_TEST_REORDER_RESCUE)
	{
	  tc->snd_congestion = tc->snd_nxt;
	  sb->rescue_rxt = tc->snd_congestion;
	  tcp_test_sack_backend_track_rxt (tc, backend, t->delayed_start, t->delayed_end);
	}

      block.start = t->frontier_start;
      block.end = tc->snd_nxt;
      vec_add1 (tc->rcv_opts.sacks, block);
      tc->rcv_opts.n_sack_blocks = 1;
      tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
      ok = TCP_TEST_I (
	(sb->reorder == t->initial_reorder), "%s sack reorder %s: frontier keeps %u, got %u",
	tcp_test_sack_backend_names[backend], t->name, t->initial_reorder, sb->reorder);

      if (ok)
	{
	  vec_reset_length (tc->rcv_opts.sacks);
	  block.start = t->delayed_start;
	  block.end = t->delayed_end;
	  vec_add1 (tc->rcv_opts.sacks, block);
	  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
	  ok = TCP_TEST_I (
	    (sb->reorder == t->expected_reorder), "%s sack reorder %s: expected %u, got %u",
	    tcp_test_sack_backend_names[backend], t->name, t->expected_reorder, sb->reorder);
	}

      tcp_test_sack_backend_cleanup (tc, backend);
      if (!ok)
	return 1;
    }

  return 0;
}

/* Drive one out-of-order reorder observation and return the learned estimate.
 * Establishes the sack frontier at snd_nxt, then sacks a single delayed mss
 * whose start is 'distance' bytes below the frontier. */
static u32
tcp_test_reorder_observe (tcp_connection_t *tc, tcp_test_sack_backend_t backend, u16 mss,
			  u32 snd_nxt, u32 distance, u32 initial_reorder)
{
  tcp_ack_ctx_t ac = {};
  sack_scoreboard_t *sb = &tc->sack_sb;
  sack_block_t block;
  u32 reorder;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_nxt = snd_nxt;
  tc->snd_mss = mss;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tcp_test_sack_backend_init (tc, backend);
  sb->reorder = initial_reorder;
  sb->rescue_rxt = tc->snd_una - 1;

  /* Establish the frontier at snd_nxt. */
  block.start = snd_nxt - mss;
  block.end = snd_nxt;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);

  /* Sack a delayed segment 'distance' bytes below the frontier. */
  vec_reset_length (tc->rcv_opts.sacks);
  block.start = snd_nxt - distance;
  block.end = block.start + mss;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);

  reorder = sb->reorder;

  tcp_test_sack_backend_cleanup (tc, backend);
  return reorder;
}

/* The rto copy of the head stops at the first sacked byte, so it does not
 * resend data the peer already has. */
static int
tcp_test_sack_rxt_head (tcp_test_sack_backend_t backend)
{
  const char *name = tcp_test_sack_backend_names[backend];
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  int rv = 1;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tcp_test_sack_backend_init (tc, backend);

  /* The rto marks loss before it sizes the head copy */
  tcp_sack_rxt_mark_lost (tc);
  if (!TCP_TEST_I (tcp_sack_rxt_head_bytes (tc, 100) == 100,
		   "%s: without sacks the head copy is a full mss", name))
    goto done;

  block = (sack_block_t) { 1050, 1200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  if (!TCP_TEST_I (tcp_sack_rxt_head_bytes (tc, 100) == 50 &&
		     tcp_sack_rxt_head_bytes (tc, 30) == 30,
		   "%s: the head copy stops at the first sacked byte", name))
    goto done;
  tcp_sack_rxt_mark_lost (tc);
  if (!TCP_TEST_I (tcp_sack_rxt_head_bytes (tc, 100) == 50,
		   "%s: rto loss marking keeps the sacked island", name))
    goto done;

  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 1350, 1400 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rack_rcv_ack (tc, 1200, &ac);
  if (!TCP_TEST_I (tcp_sack_rxt_head_bytes (tc, 100) == 100,
		   "%s: a first hole longer than an mss does not limit the copy", name))
    goto done;

  /* An ack at the start of the first sacked block leaves it at the head */
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 1500, 1600 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 1650, 1700 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 2;
  tcp_test_rack_rcv_ack (tc, 1200, &ac);
  tcp_test_rack_rcv_ack (tc, 1500, &ac);
  /* The rto handles reneging before it sizes the head copy */
  tcp_sack_handle_reneging (tc);
  if (!TCP_TEST_I (tcp_sack_rxt_head_bytes (tc, 200) == 200,
		   "%s: a sacked head left by reneging does not limit the copy", name))
    goto done;

  /* Only the scoreboard keeps holes. An rto with nothing sacked leaves a tail
   * hole that ends at the old snd_nxt. Data sent after it is not sacked
   * either. */
  if (backend == TCP_TEST_SACK_BACKEND_SCOREBOARD)
    {
      tcp_test_sack_backend_cleanup (tc, backend);
      clib_memset (tc, 0, sizeof (*tc));
      tc->snd_una = 1000;
      tc->snd_nxt = 1050;
      tc->snd_mss = 100;
      tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
      tcp_test_sack_backend_init (tc, backend);
      tcp_sack_rxt_mark_lost (tc);
      tc->snd_nxt += 1000;
      if (!TCP_TEST_I (tcp_sack_rxt_head_bytes (tc, 100) == 100,
		       "%s: a tail hole does not limit the copy", name))
	goto done;
    }
  rv = 0;

done:
  tcp_test_sack_backend_cleanup (tc, backend);
  return rv;
}

static u8
tcp_test_sack_next_rxt (tcp_connection_t *tc, tcp_test_sack_backend_t backend, u8 have_unsent,
			tcp_rxt_range_t *range, u8 *can_rescue)
{
  sack_scoreboard_hole_t *hole;
  u8 snd_limited = 0;

  *can_rescue = 0;
  if (backend == TCP_TEST_SACK_BACKEND_BT)
    return tcp_bt_next_rxt_range (tc, have_unsent, can_rescue, &snd_limited, range);

  hole = scoreboard_get_hole (&tc->sack_sb, tc->sack_sb.cur_rxt_hole);
  hole = scoreboard_next_rxt_hole (&tc->sack_sb, hole, have_unsent, can_rescue, &snd_limited);
  if (!hole)
    return 0;
  *range = hole->range;
  range->start = seq_max (range->start, tc->sack_sb.high_rxt);
  return 1;
}

/* An rto marks every unsacked byte lost, including data above the highest
 * sack and data sent after the last ack, and retires every earlier copy. That
 * data is retransmitted before new data, and data sent after the rto is not
 * lost. Retired copies of a fast recovery end its Eifel check, copies an
 * earlier rto sent do not. */
static int
tcp_test_sack_rto_loss (tcp_test_sack_backend_t backend)
{
  const char *name = tcp_test_sack_backend_names[backend];
  tcp_connection_t _tc, *tc = &_tc;
  tcp_rxt_range_t range;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  u8 have_range, can_rescue;
  u32 n_bytes;
  int rv = 1;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_CUBIC);
  tc->cc_algo->init (tc);
  tcp_test_sack_backend_init (tc, backend);

  /* Too little is sacked for any hole to be lost */
  block = (sack_block_t) { 1100, 1200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 1400, 1500 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 2;
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  if (!TCP_TEST_I (tc->sack_sb.sacked_bytes == 200 && tc->sack_sb.lost_bytes == 0,
		   "%s: sacks mark nothing lost (%u sacked, %u lost)", name,
		   tc->sack_sb.sacked_bytes, tc->sack_sb.lost_bytes))
    goto done;

  /* Data sent after the last ack */
  if (backend == TCP_TEST_SACK_BACKEND_BT)
    tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  /* Fast recovery resent both holes below the highest sack */
  tc->flags = TCP_CONN_FAST_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_test_track_rxt (tc, 1000, 1100);
  tcp_test_track_rxt (tc, 1200, 1400);
  tc->snd_rxt_bytes = 300;
  tc->sack_sb.high_rxt = 1400;
  tc->snd_rxt_ts = 1;

  n_bytes = tcp_loss_on_rto (tc);
  if (!TCP_TEST_I (n_bytes == 100 && tc->sack_sb.lost_bytes == 900 &&
		     tc->rxt_delivered == tc->snd_rxt_bytes && tcp_flight_size (tc) == 0,
		   "%s: rto marks all unsacked data lost and retires all copies (head %u, "
		   "%u lost, %u of %u copies, %u in flight)",
		   name, n_bytes, tc->sack_sb.lost_bytes, tc->snd_rxt_bytes - tc->rxt_delivered,
		   tc->snd_rxt_bytes, tcp_flight_size (tc)))
    goto done;
  if (!TCP_TEST_I (!tc->snd_rxt_ts, "%s: retired fast recovery copies end the Eifel check", name))
    goto done;

  /* With the holes below the highest sack retransmitted, the data above it
   * goes before new data */
  tcp_sack_init_rxt (tc, tc->snd_una);
  tc->sack_sb.high_rxt = 1500;
  have_range = tcp_test_sack_next_rxt (tc, backend, 1 /* have_unsent */, &range, &can_rescue);
  if (!TCP_TEST_I (have_range && range.start == 1500 && range.end == 2100 && !can_rescue,
		   "%s: rto loss above the highest sack is retransmitted [%u, %u)", name,
		   range.start, range.end))
    goto done;

  /* New data sent after the rto. An ack that sacks part of the lost tail
   * leaves the new data out of the loss */
  tc->sack_sb.high_rxt = 2100;
  if (backend == TCP_TEST_SACK_BACKEND_BT)
    tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 1500, 1600 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  if (!TCP_TEST_I (tc->sack_sb.lost_bytes == 800 && tcp_flight_size (tc) == 100,
		   "%s: data sent after the rto is not lost (%u lost, %u in flight)", name,
		   tc->sack_sb.lost_bytes, tcp_flight_size (tc)))
    goto done;

  have_range = tcp_test_sack_next_rxt (tc, backend, 0 /* have_unsent */, &range, &can_rescue);
  if (!TCP_TEST_I (!have_range && can_rescue,
		   "%s: data sent after the rto is left to a rescue retransmit", name))
    goto done;

  /* Back to back rtos, only the copy the first sent is in flight. Eifel can
   * still show the first spurious */
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_rxt_ts = 1;
  tc->snd_rxt_bytes += 100;
  tc->rto_boff = 1;
  tcp_loss_on_rto (tc);
  if (!TCP_TEST_I (tc->snd_rxt_ts == 1 && tc->rxt_delivered == tc->snd_rxt_bytes,
		   "%s: retired copies of an earlier rto keep the Eifel check", name))
    goto done;

  rv = 0;

done:
  tcp_test_sack_backend_cleanup (tc, backend);
  return rv;
}

/* An rto reduces ssthresh from the flight before marking it lost. NewReno
 * sizes ssthresh from the flight, which is empty once everything is lost */
static int
tcp_test_sack_rto_ssthresh (tcp_test_sack_backend_t backend)
{
  const char *name = tcp_test_sack_backend_names[backend];
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  int rv = 1;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->cc_algo->init (tc);
  tcp_test_sack_backend_init (tc, backend);

  /* 800 bytes in flight, the rest sacked */
  block = (sack_block_t) { 1100, 1200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 1400, 1500 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 2;
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  tc->cwnd = 1000;

  tcp_loss_on_rto (tc);
  if (!TCP_TEST_I (tc->ssthresh == 400 && tc->cwnd == tcp_loss_wnd (tc) && tc->prev_cwnd == 1000,
		   "%s: rto halves the flight before marking it lost (ssthresh %u, cwnd %u)", name,
		   tc->ssthresh, tc->cwnd))
    goto done;

  rv = 0;

done:
  tcp_test_sack_backend_cleanup (tc, backend);
  return rv;
}

/* The close-wait timer sends the FIN without the data not yet acked. Once that data is given up,
 * neither the scoreboard nor the byte tracker keeps anything of it. Here a sack and an rto left
 * sacked and lost bytes. The FIN's ack must find none of them, as only the FIN is in flight */
static int
tcp_test_sack_abandon_flight (tcp_test_sack_backend_t backend)
{
  const char *name = tcp_test_sack_backend_names[backend];
  tcp_connection_t _tc, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  int rv = 1;

  clib_memset (tc, 0, sizeof (*tc));
  tc->state = TCP_STATE_CLOSE_WAIT;
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->cc_algo->init (tc);
  tcp_test_sack_backend_init (tc, backend);

  block = (sack_block_t) { 1400, 1500 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  tcp_loss_on_rto (tc);
  tcp_test_track_rxt (tc, 1000, 1100);
  tc->snd_rxt_bytes += 100;
  if (!TCP_TEST_I (tcp_in_recovery (tc) && sb->sacked_bytes == 100 && sb->lost_bytes == 900,
		   "%s: a sack and an rto leave sacked and lost bytes (%u sacked, %u lost)", name,
		   sb->sacked_bytes, sb->lost_bytes))
    goto done;

  tcp_loss_abandon_flight (tc);
  if (!TCP_TEST_I (!tcp_in_cong_recovery (tc) && tc->snd_nxt == tc->snd_una && !sb->sacked_bytes &&
		     !sb->lost_bytes && sb->head == TCP_INVALID_SACK_HOLE_INDEX &&
		     sb->high_rxt == tc->snd_una && !tc->snd_rxt_bytes && !tc->rxt_delivered,
		   "%s: giving up the flight drops its loss state (%u sacked, %u lost, rxt %u)",
		   name, sb->sacked_bytes, sb->lost_bytes, tc->snd_rxt_bytes))
    goto done;
  if (backend == TCP_TEST_SACK_BACKEND_BT &&
      !TCP_TEST_I (!pool_elts (tc->bt->samples) && tcp_bt_is_sane_post_recovery (tc),
		   "%s: giving up the flight drops its samples", name))
    goto done;

  /* Account for the FIN as tcp_send_fin does. Its ack carries no sacks */
  tc->snd_nxt += 1;
  tc->flags |= TCP_CONN_FINSNT;
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.n_sack_blocks = 0;
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tcp_test_rcv_sacks (tc, tc->snd_nxt, &ac);
  if (!TCP_TEST_I (ac.bytes_acked == 1 && !ac.last_lost && !sb->sacked_bytes && !sb->lost_bytes,
		   "%s: the FIN's ack finds only the FIN in flight (acked %u, %u lost)", name,
		   ac.bytes_acked, sb->lost_bytes))
    goto done;

  rv = 0;

done:
  tcp_test_sack_backend_cleanup (tc, backend);
  return rv;
}

static void
tcp_test_sack_tail_init (tcp_connection_t *tc, u32 flags)
{
  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->snd_mss = 100;
  tc->flags = flags;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&tc->sack_sb);
}

/* Ack with one sack block, or none if the block is empty */
static void
tcp_test_sack_tail_ack (tcp_connection_t *tc, u32 ack, u32 start, u32 end, tcp_ack_ctx_t *ac)
{
  sack_block_t block = { start, end };

  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  if (start != end)
    {
      vec_add1 (tc->rcv_opts.sacks, block);
      tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
      tc->rcv_opts.n_sack_blocks = 1;
    }
  tcp_test_rcv_sacks (tc, ack, ac);
  tc->snd_una = seq_max (tc->snd_una, ack);
}

/* Out of recovery, an ack that covers all sacked data drops the tail hole
 * left with nothing sacked above it. The hole stays if the ack sacks new
 * data, if sacked data remains, if it is lost, or in recovery. */
static int
tcp_test_sack_empty_tail (void)
{
  tcp_connection_t _tc, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  sack_scoreboard_hole_t *first, *last;
  u8 can_rescue = 0, snd_limited = 0;
  tcp_ack_ctx_t ac = {};
  int rv = 1;

  tcp_test_sack_tail_init (tc, 0);
  tcp_test_sack_tail_ack (tc, 1000, 1100, 1300, &ac);

  /* An ack at the frontier that sacks new data keeps the tail for the block */
  tc->snd_nxt = 2200;
  tcp_test_sack_tail_ack (tc, 1300, 1500, 1600, &ac);
  first = scoreboard_first_hole (sb);
  last = scoreboard_last_hole (sb);
  if (!TCP_TEST_I (pool_elts (sb->holes) == 2 && first->start == 1300 && first->end == 1500 &&
		     last->start == 1600 && last->end == 2200 && sb->sacked_bytes == 100,
		   "empty tail: an ack at the frontier that sacks new data keeps the holes "
		   "(holes %wu, sacked %u)",
		   pool_elts (sb->holes), sb->sacked_bytes))
    goto done;

  /* An ack below the frontier keeps the holes */
  tcp_test_sack_tail_ack (tc, 1400, 0, 0, &ac);
  first = scoreboard_first_hole (sb);
  if (!TCP_TEST_I (pool_elts (sb->holes) == 2 && first->start == 1400 && sb->sacked_bytes == 100,
		   "empty tail: an ack below the frontier keeps the holes (holes %wu, sacked %u)",
		   pool_elts (sb->holes), sb->sacked_bytes))
    goto done;

  /* An ack at the frontier drops the tail */
  tcp_test_sack_tail_ack (tc, 1600, 0, 0, &ac);
  if (!TCP_TEST_I (
	pool_elts (sb->holes) == 0 && sb->head == TCP_INVALID_SACK_HOLE_INDEX && !sb->sacked_bytes,
	"empty tail: an ack at the frontier drops the tail (holes %wu)", pool_elts (sb->holes)))
    goto done;

  /* In recovery the tail stays, so rule 4 can still rescue it */
  tcp_test_sack_backend_cleanup (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  tcp_test_sack_tail_init (tc, TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY);
  tc->snd_congestion = tc->snd_nxt;
  tcp_test_sack_tail_ack (tc, 1000, 1100, 1300, &ac);
  tcp_sack_init_rxt (tc, tc->snd_una);
  tcp_test_sack_tail_ack (tc, 1300, 0, 0, &ac);
  first = scoreboard_first_hole (sb);
  if (!TCP_TEST_I (pool_elts (sb->holes) == 1 && first->start == 1300 && first->end == 2000,
		   "empty tail: recovery keeps the tail (holes %wu)", pool_elts (sb->holes)))
    goto done;
  if (!TCP_TEST_I (
	!scoreboard_next_rxt_hole (sb, 0, 0 /* have_unsent */, &can_rescue, &snd_limited) &&
	  can_rescue,
	"empty tail: recovery can still rescue the tail"))
    goto done;

  /* A lost hole keeps its loss state out of recovery */
  tcp_test_sack_backend_cleanup (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  tcp_test_sack_tail_init (tc, TCP_CONN_RECOVERY);
  tcp_sack_rxt_mark_lost (tc);
  tc->flags = 0;
  tcp_test_sack_tail_ack (tc, 1500, 0, 0, &ac);
  first = scoreboard_first_hole (sb);
  if (!TCP_TEST_I (pool_elts (sb->holes) == 1 && first->start == 1500 && first->is_lost &&
		     sb->lost_bytes == 500,
		   "empty tail: a lost hole is kept (holes %wu, lost %u)", pool_elts (sb->holes),
		   sb->lost_bytes))
    goto done;

  rv = 0;

done:
  tcp_test_sack_backend_cleanup (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  return rv;
}

/* An rto with nothing sacked marks everything outstanding lost. Data sent
 * during recovery is not lost and must not inherit the mark, or recovery
 * exit sees loss above the recovery point and enters recovery again. */
static int
tcp_test_sack_rto_new_data (vlib_main_t *vm, int verbose)
{
  tcp_connection_t _tc, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  sack_scoreboard_hole_t *hole;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  int rv = 0;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->cwnd = tc->ssthresh = 10 * tc->snd_mss;
  tc->mrtt_us = 0.1;
  tc->srtt = 0.1 / TCP_TICK;
  scoreboard_init (sb);

  /* rto retransmits the head of [1000, 2000] */
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_rxt_mark_lost (tc);
  tcp_sack_init_rxt (tc, tc->snd_una + tc->snd_mss);
  rv |= !TCP_TEST_I (sb->lost_bytes == 1000, "rto new data: rto marks [1000, 2000] lost (lost %u)",
		     sb->lost_bytes);

  /* New data [2000, 2200] is sent. The ack for the head carries no sacks */
  tc->snd_nxt = 2200;
  tcp_test_rcv_sacks (tc, 1100, &ac);
  tc->snd_una = 1100;
  hole = scoreboard_last_hole (sb);
  if (verbose)
    vlib_cli_output (vm, "\nrto new data, ack 1100 no sacks:\n%U", format_tcp_scoreboard, sb, tc);
  rv |= !TCP_TEST_I (sb->lost_bytes == 900,
		     "rto new data: data sent after the rto is not lost (lost %u, last hole "
		     "[%u, %u] is_lost %u)",
		     sb->lost_bytes, hole->start, hole->end, hole->is_lost);

  /* More new data [2200, 2400]. The peer sacks [2000, 2100] */
  tc->snd_nxt = 2400;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  block = (sack_block_t) { 2000, 2100 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 1100, &ac);
  hole = scoreboard_last_hole (sb);
  if (verbose)
    vlib_cli_output (vm, "\nrto new data, sack [2000, 2100]:\n%U", format_tcp_scoreboard, sb, tc);
  rv |= !TCP_TEST_I (sb->lost_bytes == 900 && !hole->is_lost,
		     "rto new data: hole above the sacked block is not lost (lost %u, last hole "
		     "[%u, %u] is_lost %u)",
		     sb->lost_bytes, hole->start, hole->end, hole->is_lost);

  /* [1100, 2000] is retransmitted and the peer acks up to the sacked block */
  sb->high_rxt = sb->rxt_frontier = 2000;
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, 2100, &ac);
  tc->snd_una = 2100;
  if (verbose)
    vlib_cli_output (vm, "\nrto new data, ack 2100:\n%U", format_tcp_scoreboard, sb, tc);
  rv |= !TCP_TEST_I (sb->lost_bytes == 0,
		     "rto new data: nothing lost at the recovery point (lost %u)", sb->lost_bytes);

  tcp_loss_exit_recovery (tc, &ac);
  rv |=
    !TCP_TEST_I (!tcp_loss_should_reenter_recovery (tc, &ac, 1),
		 "rto new data: recovery exit does not enter recovery again (lost %u, holes %wu)",
		 sb->lost_bytes, pool_elts (sb->holes));

  /* A second rto with nothing sacked also marks the data sent after the first */
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_rxt_mark_lost (tc);
  tcp_sack_init_rxt (tc, tc->snd_una + tc->snd_mss);
  tc->snd_nxt = 2200;
  tcp_test_rcv_sacks (tc, 1100, &ac);
  tc->snd_una = 1100;
  tc->snd_nxt = 2300;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_rxt_mark_lost (tc);
  hole = scoreboard_first_hole (sb);
  if (verbose)
    vlib_cli_output (vm, "\nrto new data, second rto:\n%U", format_tcp_scoreboard, sb, tc);
  rv |= !TCP_TEST_I (pool_elts (sb->holes) == 1 && hole->start == 1100 && hole->end == 2300 &&
		       hole->is_lost && sb->lost_bytes == 1200,
		     "rto new data: second rto marks [1100, 2300] lost (holes %wu, lost %u)",
		     pool_elts (sb->holes), sb->lost_bytes);

  /* After an rto, data sent and sacked above the lost hole. A spurious exit
   * clears the loss marks, which leaves the two holes as one */
  scoreboard_clear (sb);
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tc->prev_cwnd = tc->cwnd;
  tc->prev_ssthresh = tc->ssthresh;
  tcp_sack_rxt_mark_lost (tc);
  tcp_sack_init_rxt (tc, tc->snd_una + tc->snd_mss);
  tc->snd_nxt = 2200;
  tcp_test_sack_tail_ack (tc, 1100, 0, 0, &ac);
  tc->snd_nxt = 2500;
  tcp_test_sack_tail_ack (tc, 1100, 2300, 2400, &ac);
  rv |= !TCP_TEST_I (pool_elts (sb->holes) == 3,
		     "rto new data: lost hole, hole after it and tail (holes %wu)",
		     pool_elts (sb->holes));
  ac.ack_flags = TCP_ACK_F_EIFEL_SPURIOUS;
  tcp_loss_exit_recovery (tc, &ac);
  hole = scoreboard_first_hole (sb);
  rv |= !TCP_TEST_I (
    pool_elts (sb->holes) == 2 && hole->start == 1100 && hole->end == 2300 && !hole->is_lost,
    "rto new data: spurious exit merges the holes (holes %wu)", pool_elts (sb->holes));

  /* A second rto copies the head across the hole for data sent after the
   * first one, up to the first sacked byte */
  scoreboard_clear (sb);
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_rxt_mark_lost (tc);
  tcp_sack_init_rxt (tc, tc->snd_una + tc->snd_mss);
  tc->snd_nxt = 2300;
  tcp_test_sack_tail_ack (tc, 1950, 0, 0, &ac);
  tc->snd_nxt = 2600;
  tcp_test_sack_tail_ack (tc, 1950, 2400, 2500, &ac);
  tcp_sack_rxt_mark_lost (tc);
  rv |= !TCP_TEST_I (tcp_sack_rxt_head_bytes (tc, tc->snd_mss) == tc->snd_mss,
		     "rto new data: head copy spans the hole after the lost one (bytes %u)",
		     tcp_sack_rxt_head_bytes (tc, tc->snd_mss));

  scoreboard_clear (sb);
  pool_free (sb->holes);
  vec_free (tc->rcv_opts.sacks);
  return rv;
}

/* The reorder estimate must equal ceil(reordering_distance / mss) exactly,
 * neither under- nor over-estimating, and must track the maximum observed
 * distance rather than summing successive observations. */
static int
tcp_test_sack_reorder_accuracy (tcp_test_sack_backend_t backend)
{
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_scoreboard_t *sb = &tc->sack_sb;
  sack_block_t block;
  const u16 mss = 150;
  const u32 snd_nxt = 60000;
  u32 dist_mss;
  int ok = 1;

  /* Accuracy sweep: for each whole-segment distance, test an exact multiple,
   * one byte over (must round the partial segment up) and one byte under (must
   * not round an almost-full extra segment up). Start above the floor
   * (TCP_DUPACK_THRESHOLD) so every point exercises the ceil rounding rather
   * than the clamp, and keep every distance >= mss so the delayed segment is a
   * valid block below the frontier (end <= snd_nxt). */
  for (dist_mss = TCP_DUPACK_THRESHOLD + 1; dist_mss <= 40 && ok; dist_mss++)
    {
      u32 s;
      const int offs[] = { 0, 1, -1 };

      for (s = 0; s < ARRAY_LEN (offs) && ok; s++)
	{
	  u32 distance = dist_mss * mss + offs[s];
	  u32 expected = (distance + mss - 1) / mss;
	  u32 got =
	    tcp_test_reorder_observe (tc, backend, mss, snd_nxt, distance, TCP_DUPACK_THRESHOLD);

	  ok = TCP_TEST_I ((got == expected),
			   "%s reorder accuracy: distance %u (mss %u) expected %u, got %u",
			   tcp_test_sack_backend_names[backend], distance, mss, expected, got);
	}
    }
  if (!ok)
    return 1;

  /* Floor: a reordering shorter than the dupack threshold must clamp to
   * TCP_DUPACK_THRESHOLD, not report the (smaller) measured distance. Distances
   * stay >= mss so the block is still a valid observation below the frontier. */
  {
    u32 floor_dists[] = { mss + 1, 2 * mss };

    for (dist_mss = 0; dist_mss < ARRAY_LEN (floor_dists) && ok; dist_mss++)
      {
	u32 distance = floor_dists[dist_mss];
	u32 got =
	  tcp_test_reorder_observe (tc, backend, mss, snd_nxt, distance, TCP_DUPACK_THRESHOLD);

	ok = TCP_TEST_I ((got == TCP_DUPACK_THRESHOLD),
			 "%s reorder floor: distance %u clamps to %u, got %u",
			 tcp_test_sack_backend_names[backend], distance, TCP_DUPACK_THRESHOLD, got);
      }
  }
  if (!ok)
    return 1;

  /* Max-semantics: a larger observation raises the estimate; a subsequent
   * smaller one neither lowers it (under-estimate) nor adds to it
   * (over-estimate). */
  {
    u32 big = 10, small = 4, got;

    clib_memset (tc, 0, sizeof (*tc));
    tc->snd_nxt = snd_nxt;
    tc->snd_mss = mss;
    tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
    tcp_test_sack_backend_init (tc, backend);
    sb->rescue_rxt = tc->snd_una - 1;

    block.start = snd_nxt - mss;
    block.end = snd_nxt;
    vec_add1 (tc->rcv_opts.sacks, block);
    tc->rcv_opts.n_sack_blocks = 1;
    tcp_test_rcv_sacks (tc, tc->snd_una, &ac);

    /* Large reorder first. */
    vec_reset_length (tc->rcv_opts.sacks);
    block.start = snd_nxt - big * mss;
    block.end = block.start + mss;
    vec_add1 (tc->rcv_opts.sacks, block);
    tc->rcv_opts.n_sack_blocks = 1;
    tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
    ok = TCP_TEST_I ((sb->reorder == big), "%s reorder max: large observation sets %u, got %u",
		     tcp_test_sack_backend_names[backend], big, sb->reorder);

    /* Smaller reorder after: must stay at big, not drop to small, not sum. */
    if (ok)
      {
	vec_reset_length (tc->rcv_opts.sacks);
	block.start = snd_nxt - small * mss;
	block.end = block.start + mss;
	vec_add1 (tc->rcv_opts.sacks, block);
	tc->rcv_opts.n_sack_blocks = 1;
	tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
	ok =
	  TCP_TEST_I ((sb->reorder == big), "%s reorder max: smaller observation keeps %u, got %u",
		      tcp_test_sack_backend_names[backend], big, sb->reorder);
      }

    tcp_test_sack_backend_cleanup (tc, backend);
    if (!ok)
      return 1;

    /* Reverse order grows the estimate to the larger observation. */
    got = tcp_test_reorder_observe (tc, backend, mss, snd_nxt, big * mss, small);
    ok =
      TCP_TEST_I ((got == big), "%s reorder max: grows past a smaller prior estimate to %u, got %u",
		  tcp_test_sack_backend_names[backend], big, got);
    if (!ok)
      return 1;
  }

  return 0;
}

static int
tcp_test_sack_rx (vlib_main_t * vm, unformat_input_t * input)
{
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_scoreboard_t *sb = &tc->sack_sb;
  sack_block_t *sacks __clib_vec_auto_free = 0, block;
  sack_scoreboard_hole_t *hole;
  int i, verbose = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else if (unformat (input, "replay"))
	return tcp_test_scoreboard_replay (vm, input);
    }

  if (tcp_test_sack_reordering (TCP_TEST_SACK_BACKEND_SCOREBOARD) ||
      tcp_test_sack_reordering (TCP_TEST_SACK_BACKEND_BT))
    return 1;

  if (tcp_test_sack_reorder_accuracy (TCP_TEST_SACK_BACKEND_SCOREBOARD) ||
      tcp_test_sack_reorder_accuracy (TCP_TEST_SACK_BACKEND_BT))
    return 1;

  if (tcp_test_sack_rxt_head (TCP_TEST_SACK_BACKEND_SCOREBOARD) ||
      tcp_test_sack_rxt_head (TCP_TEST_SACK_BACKEND_BT))
    return 1;

  if (tcp_test_sack_empty_tail ())
    return 1;

  if (tcp_test_sack_rto_new_data (vm, verbose))
    return 1;

  if (tcp_test_sack_rto_loss (TCP_TEST_SACK_BACKEND_SCOREBOARD) ||
      tcp_test_sack_rto_loss (TCP_TEST_SACK_BACKEND_BT))
    return 1;

  if (tcp_test_sack_rto_ssthresh (TCP_TEST_SACK_BACKEND_SCOREBOARD) ||
      tcp_test_sack_rto_ssthresh (TCP_TEST_SACK_BACKEND_BT))
    return 1;

  if (tcp_test_sack_abandon_flight (TCP_TEST_SACK_BACKEND_SCOREBOARD) ||
      tcp_test_sack_abandon_flight (TCP_TEST_SACK_BACKEND_BT))
    return 1;

  clib_memset (tc, 0, sizeof (*tc));

  tc->flags |= TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_una = 0;
  tc->snd_nxt = 1000;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tc->snd_mss = 150;
  scoreboard_init (&tc->sack_sb);
  /* Copies of all data in flight, so sacks don't move the reordering estimate */
  sb->rxt_frontier = tc->snd_nxt;

  for (i = 0; i < 1000 / 100; i++)
    {
      block.start = i * 100;
      block.end = (i + 1) * 100;
      vec_add1 (sacks, block);
    }

  /*
   * Inject even blocks
   */

  for (i = 0; i < 1000 / 200; i++)
    {
      vec_add1 (tc->rcv_opts.sacks, sacks[i * 2]);
    }
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);

  if (verbose)
    vlib_cli_output (vm, "sb after even blocks (mss %u):\n%U",
		     tc->snd_mss, format_tcp_scoreboard, sb, tc);

  TCP_TEST ((pool_elts (sb->holes) == 5), "scoreboard has %wd elements", pool_elts (sb->holes));

  /* First SACK block should be rejected */
  hole = scoreboard_first_hole (sb);
  TCP_TEST ((hole->start == 0 && hole->end == 200), "first hole start %u end %u", hole->start,
	    hole->end);
  hole = scoreboard_last_hole (sb);
  TCP_TEST ((hole->start == 900 && hole->end == 1000), "last hole start %u end %u", hole->start,
	    hole->end);
  TCP_TEST ((sb->sacked_bytes == 400), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");
  TCP_TEST ((ac.last_sacked_bytes == 400), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((sb->high_sacked == 900), "high sacked %u", sb->high_sacked);
  TCP_TEST ((sb->lost_bytes == 300), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((ac.last_lost == 300), "last lost bytes %u", ac.last_lost);

  /*
   * Inject odd blocks except the last
   *
   */

  vec_reset_length (tc->rcv_opts.sacks);
  for (i = 0; i < 800 / 200; i++)
    {
      vec_add1 (tc->rcv_opts.sacks, sacks[i * 2 + 1]);
    }
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);

  if (verbose)
    vlib_cli_output (vm, "\nsb after odd blocks:\n%U", format_tcp_scoreboard,
		     sb, tc);

  hole = scoreboard_first_hole (sb);
  TCP_TEST ((pool_elts (sb->holes) == 2), "scoreboard has %wd holes", pool_elts (sb->holes));
  TCP_TEST ((hole->start == 0 && hole->end == 100), "first hole start %u end %u", hole->start,
	    hole->end);
  TCP_TEST ((sb->sacked_bytes == 800), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");
  TCP_TEST ((sb->high_sacked == 900), "high sacked %u", sb->high_sacked);
  TCP_TEST ((ac.last_sacked_bytes == 400), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 100), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((ac.last_lost == 0), "last lost bytes %u", ac.last_lost);

  /*
   *  Ack until byte 100 - this is reneging because we should ack until 900
   */
  tcp_test_rcv_sacks (tc, 100, &ac);
  if (verbose)
    vlib_cli_output (vm, "\nack until byte 100:\n%U", format_tcp_scoreboard,
		     sb, tc);

  TCP_TEST ((pool_elts (sb->holes) == 1), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");

  /*
   * Make sure we accept duplicate acks while reneging.
   */
  tc->snd_una = 100;
  sb->high_rxt = sb->rxt_frontier = 950;

  block.start = 900;
  block.end = 950;
  vec_add1 (tc->rcv_opts.sacks, block);

  tcp_test_rcv_sacks (tc, 100, &ac);
  TCP_TEST ((pool_elts (sb->holes) == 1), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");
  TCP_TEST ((ac.last_sacked_bytes == 50), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.rxt_sacked == 50), "last rxt sacked bytes %d", ac.rxt_sacked);

  /*
   * Sack all up to 950
   */
  tcp_test_rcv_sacks (tc, 950, &ac);
  TCP_TEST ((sb->high_sacked == 950), "max sacked byte %u", sb->high_sacked);
  TCP_TEST ((sb->sacked_bytes == 0), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 0), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 0), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");

  /*
   * Sack [960 970] [980 990]
   */
  sb->high_rxt = sb->rxt_frontier = 985;

  tc->snd_una = 950;
  vec_reset_length (tc->rcv_opts.sacks);
  block.start = 960;
  block.end = 970;
  vec_add1 (tc->rcv_opts.sacks, block);

  block.start = 980;
  block.end = 990;
  vec_add1 (tc->rcv_opts.sacks, block);

  tcp_test_rcv_sacks (tc, 950, &ac);
  TCP_TEST ((sb->high_sacked == 990), "max sacked byte %u", sb->high_sacked);
  TCP_TEST ((sb->sacked_bytes == 20), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 20), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 0), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");
  TCP_TEST ((ac.rxt_sacked == 15), "last rxt sacked bytes %d", ac.rxt_sacked);

  /*
   * Ack up to 960 (reneging) + [961 971]
   */
  tc->rcv_opts.sacks[0].start = 961;
  tc->rcv_opts.sacks[0].end = 971;

  tcp_test_rcv_sacks (tc, 960, &ac);

  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");
  TCP_TEST ((sb->sacked_bytes == 21), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 1), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.rxt_sacked == 11), "last rxt sacked bytes %d", ac.rxt_sacked);
  TCP_TEST ((ac.last_bytes_delivered == 0), "last bytes delivered %d", ac.last_bytes_delivered);

  /*
   * Ack up to 960 (reneging) + [961 990]
   */
  tc->snd_una = 960;
  tc->rcv_opts.sacks[0].start = 961;
  tc->rcv_opts.sacks[0].end = 990;

  tcp_test_rcv_sacks (tc, 960, &ac);

  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");
  TCP_TEST ((sb->sacked_bytes == 30), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 9), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.rxt_sacked == 9), "last rxt sacked bytes %d", ac.rxt_sacked);

  /*
   * Sack remaining bytes [990 1000]
   */
  tc->rcv_opts.sacks[0].start = 990;
  tc->rcv_opts.sacks[0].end = 1000;

  tcp_test_rcv_sacks (tc, 960, &ac);

  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");
  TCP_TEST ((sb->sacked_bytes == 40), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 10), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.rxt_sacked == 0), "last rxt sacked bytes %d", ac.rxt_sacked);
  TCP_TEST (pool_elts (sb->holes) == 0, "no holes left");

  /*
   * Ack up to 970 no sack blocks
   */
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tcp_test_rcv_sacks (tc, 970, &ac);

  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");
  TCP_TEST ((sb->sacked_bytes == 30), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 0), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.rxt_sacked == 0), "last rxt sacked bytes %d", ac.rxt_sacked);

  /*
   * Ack all up to 1000
   */
  tc->snd_una = 970;
  tcp_test_rcv_sacks (tc, 1000, &ac);
  TCP_TEST ((sb->high_sacked == 1000), "max sacked byte %u", sb->high_sacked);
  TCP_TEST ((sb->sacked_bytes == 0), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST (ac.last_bytes_delivered == 30, "last bytes delivered %d", ac.last_bytes_delivered);
  TCP_TEST ((ac.last_sacked_bytes == 0), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 0), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");

  /*
   * Add new block
   */
  tc->flags = 0;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  vec_reset_length (tc->rcv_opts.sacks);

  block.start = 1200;
  block.end = 1300;
  vec_add1 (tc->rcv_opts.sacks, block);

  tc->snd_una = 1000;
  tc->snd_nxt = 1500;
  tcp_test_rcv_sacks (tc, 1000, &ac);

  if (verbose)
    vlib_cli_output (vm, "\nadd [1200, 1300] snd_una_max 1500, snd_una 1000:"
		     " \n%U", format_tcp_scoreboard, sb, tc);

  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");
  TCP_TEST ((pool_elts (sb->holes) == 2), "scoreboard has %wd holes", pool_elts (sb->holes));
  hole = scoreboard_first_hole (sb);
  TCP_TEST ((hole->start == 1000 && hole->end == 1200), "first hole start %u end %u", hole->start,
	    hole->end);
  TCP_TEST ((sb->high_sacked == 1300), "max sacked byte %u", sb->high_sacked);
  hole = scoreboard_last_hole (sb);
  TCP_TEST ((hole->start == 1300 && hole->end == 1500), "last hole start %u end %u", hole->start,
	    hole->end);
  TCP_TEST ((sb->sacked_bytes == 100), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 0), "lost bytes %u", sb->lost_bytes);

  /*
   * Ack first hole
   */

  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  /* Ack up to 1300 to avoid reneging */
  tcp_test_rcv_sacks (tc, 1300, &ac);

  if (verbose)
    vlib_cli_output (vm, "\nsb ack up to byte 1300:\n%U", format_tcp_scoreboard, sb, tc);

  TCP_TEST (vec_len (tc->rcv_opts.sacks) == 0, "cumulative ack does not add a sack block");
  TCP_TEST ((sb->sacked_bytes == 0), "sacked bytes %d", sb->sacked_bytes);
  /* Out of recovery, the tail hole left with nothing sacked is dropped */
  TCP_TEST ((pool_elts (sb->holes) == 0), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((ac.last_bytes_delivered == 100), "last bytes delivered %d", ac.last_bytes_delivered);
  TCP_TEST ((sb->lost_bytes == 0), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((sb->head == TCP_INVALID_SACK_HOLE_INDEX), "head %u", sb->head);
  TCP_TEST ((sb->tail == TCP_INVALID_SACK_HOLE_INDEX), "tail %u", sb->tail);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");

  /*
   * Add some more blocks and then remove all
   */
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->snd_una = 1300;
  tc->snd_nxt = 1900;
  for (i = 0; i < 5; i++)
    {
      block.start = i * 100 + 1200;
      block.end = (i + 1) * 100 + 1200;
      vec_add1 (tc->rcv_opts.sacks, block);
    }
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 1900, &ac);

  scoreboard_clear (sb);
  if (verbose)
    vlib_cli_output (vm, "\nsb cleared all:\n%U", format_tcp_scoreboard, sb,
		     tc);

  TCP_TEST ((pool_elts (sb->holes) == 0), "number of holes %wd", pool_elts (sb->holes));
  TCP_TEST ((sb->head == TCP_INVALID_SACK_HOLE_INDEX), "head %u", sb->head);
  TCP_TEST ((sb->tail == TCP_INVALID_SACK_HOLE_INDEX), "tail %u", sb->tail);

  /*
   * Re-inject odd blocks and ack them all
   */

  tc->snd_una = 0;
  tc->snd_nxt = 1000;
  vec_reset_length (tc->rcv_opts.sacks);
  for (i = 0; i < 5; i++)
    {
      vec_add1 (tc->rcv_opts.sacks, sacks[i * 2 + 1]);
    }
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);
  if (verbose)
    vlib_cli_output (vm, "\nsb added odd blocks snd_una 0 snd_una_max 1000:"
		     "\n%U", format_tcp_scoreboard, sb, tc);
  TCP_TEST ((pool_elts (sb->holes) == 5), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((sb->lost_bytes == 300), "lost bytes %u", sb->lost_bytes);
  hole = scoreboard_last_hole (sb);
  TCP_TEST ((hole->end == 900), "last hole end %u", hole->end);
  TCP_TEST ((sb->high_sacked == 1000), "high sacked %u", sb->high_sacked);

  /*
   * Renege bytes from 950 to 1000
   */
  tcp_test_rcv_sacks (tc, 950, &ac);

  if (verbose)
    vlib_cli_output (vm, "\nack [0, 950]:\n%U", format_tcp_scoreboard, sb,
		     tc);

  TCP_TEST ((pool_elts (sb->holes) == 0), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");
  TCP_TEST ((sb->sacked_bytes == 50), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 0), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 0), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((sb->high_sacked == 1000), "high sacked %u", sb->high_sacked);

  scoreboard_clear (sb);

  /*
   * Inject one block, ack it and overlap hole
   */

  tc->snd_una = 0;
  tc->snd_nxt = 1000;

  block.start = 100;
  block.end = 500;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);

  tcp_test_rcv_sacks (tc, 0, &ac);

  if (verbose)
    vlib_cli_output (vm, "\nsb added [100, 500] snd_una 0 snd_una_max 1000:"
		     "\n%U", format_tcp_scoreboard, sb, tc);

  tcp_test_rcv_sacks (tc, 800, &ac);

  if (verbose)
    vlib_cli_output (vm, "\nsb ack [0, 800]:\n%U", format_tcp_scoreboard, sb,
		     tc);

  TCP_TEST ((pool_elts (sb->holes) == 0), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");
  TCP_TEST ((sb->sacked_bytes == 0), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 0), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.last_bytes_delivered == 400), "last bytes delivered %d", ac.last_bytes_delivered);
  TCP_TEST ((sb->lost_bytes == 0), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((sb->head == TCP_INVALID_SACK_HOLE_INDEX), "head %u", sb->head);
  TCP_TEST ((sb->tail == TCP_INVALID_SACK_HOLE_INDEX), "tail %u", sb->tail);

  /*
   * One hole close to head, patch head, split in two and start acking
   * the lowest part
   */
  scoreboard_clear (sb);
  /* scoreboard_clear does not floor reorder (path property) */
  sb->reorder = TCP_DUPACK_THRESHOLD;
  tc->snd_una = 0;
  tc->snd_nxt = 1000;

  block.start = 500;
  block.end = 1000;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);

  tcp_test_rcv_sacks (tc, 0, &ac);
  if (verbose)
    vlib_cli_output (vm, "\nsb added [500, 1000]:\n%U",
		     format_tcp_scoreboard, sb, tc);
  TCP_TEST ((sb->sacked_bytes == 500), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 500), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 500), "lost bytes %u", sb->lost_bytes);

  vec_reset_length (tc->rcv_opts.sacks);
  block.start = 300;
  block.end = 400;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 100, &ac);
  if (verbose)
    vlib_cli_output (vm, "\nsb added [0, 100] [300, 400]:\n%U",
		     format_tcp_scoreboard, sb, tc);
  TCP_TEST ((pool_elts (sb->holes) == 2), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((sb->sacked_bytes == 600), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 100), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.last_bytes_delivered == 0), "last bytes delivered %d", ac.last_bytes_delivered);
  /* Hole should be split in 2 lost holes that add up to 300 */
  TCP_TEST ((sb->lost_bytes == 300), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((sb->reorder == 7), "reorder %u", sb->reorder);

  /*
   * Ack [100 300] in two steps
   *
   * Step 1. Ack [100 200] which delivers 100 of the bytes lost
   */
  tc->snd_una = 100;
  tcp_test_rcv_sacks (tc, 200, &ac);
  TCP_TEST ((sb->sacked_bytes == 600), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_bytes_delivered == 0), "last bytes delivered %d", ac.last_bytes_delivered);
  TCP_TEST ((sb->lost_bytes == 200), "lost bytes %u", sb->lost_bytes);

  /*
   * Step 2. Ack up to 300, although 300 400 is sacked, so this is interpreted
   * as reneging.
   */
  tc->snd_una = 200;
  tcp_test_rcv_sacks (tc, 300, &ac);
  if (verbose)
    vlib_cli_output (vm, "\nacked [100, 300] in two steps:\n%U",
		     format_tcp_scoreboard, sb, tc);
  TCP_TEST ((sb->sacked_bytes == 600), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 100), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((ac.last_bytes_delivered == 0), "last bytes delivered %d", ac.last_bytes_delivered);
  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");

  /*
   * Ack [300 500]. Delivers reneged segment [300 400] and reneges bytes
   * above 500
   */
  tc->snd_una = 300;
  tcp_test_rcv_sacks (tc, 500, &ac);
  if (verbose)
    vlib_cli_output (vm, "\nacked [400, 500]:\n%U", format_tcp_scoreboard, sb,
		     tc);
  TCP_TEST ((pool_elts (sb->holes) == 0), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((sb->sacked_bytes == 500), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 0), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.last_bytes_delivered == 100), "last bytes delivered %d", ac.last_bytes_delivered);
  TCP_TEST ((tcp_scoreboard_is_reneging (sb)), "is reneging");
  TCP_TEST ((sb->head == TCP_INVALID_SACK_HOLE_INDEX), "head %u", sb->head);
  TCP_TEST ((sb->tail == TCP_INVALID_SACK_HOLE_INDEX), "tail %u", sb->tail);

  /*
   * Ack up to 1000 to deliver all bytes
   */
  tc->snd_una = 500;
  tcp_test_rcv_sacks (tc, 1000, &ac);
  if (verbose)
    vlib_cli_output (vm, "\nAck high sacked:\n%U", format_tcp_scoreboard, sb,
		     tc);
  TCP_TEST ((ac.last_sacked_bytes == 0), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.last_bytes_delivered == 500), "last bytes delivered %d", ac.last_bytes_delivered);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");

  /*
   * Add [1200, 1500] and test that [1000, 1200] is lost (bytes condition)
   * snd_una = 1000 and snd_una_max = 1600
   */
  tc->snd_una = 1000;
  tc->snd_nxt = 1600;
  vec_reset_length (tc->rcv_opts.sacks);
  block.start = 1200;
  block.end = 1500;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 1000, &ac);
  if (verbose)
    vlib_cli_output (vm, "\nacked [1200, 1500] test first hole is lost:\n%U",
		     format_tcp_scoreboard, sb, tc);
  TCP_TEST ((pool_elts (sb->holes) == 2), "scoreboard has %wd elements", pool_elts (sb->holes));
  TCP_TEST ((sb->sacked_bytes == 300), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 300), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((ac.last_bytes_delivered == 0), "last bytes delivered %d", ac.last_bytes_delivered);
  /* No bytes lost because of reorder */
  TCP_TEST ((sb->lost_bytes == 0), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((sb->reorder == 7), "reorder %u", sb->reorder);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");

  /*
   * Restart
   */
  scoreboard_clear (sb);
  vec_reset_length (tc->rcv_opts.sacks);

  /*
   * Inject [100 500]
   */

  tc->flags |= TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_una = 0;
  tc->snd_nxt = 1000;
  sb->high_rxt = sb->rxt_frontier = 0;

  block.start = 100;
  block.end = 500;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);

  tcp_test_rcv_sacks (tc, 0, &ac);

  TCP_TEST ((sb->sacked_bytes == 400), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 400), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");

  /*
   * Renege, sack all of the remaining bytes and cover some rxt bytes
   */
  sb->high_rxt = sb->rxt_frontier = 700;
  tc->rcv_opts.sacks[0].start = 500;
  tc->rcv_opts.sacks[0].end = 1000;

  tcp_test_rcv_sacks (tc, 100, &ac);

  TCP_TEST ((sb->sacked_bytes == 900), "sacked bytes %d", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 500), "last sacked bytes %d", ac.last_sacked_bytes);
  TCP_TEST (tcp_scoreboard_is_reneging (sb), "is reneging");
  TCP_TEST ((ac.rxt_sacked == 300), "last rxt sacked bytes %d", ac.rxt_sacked);

  /*
   * Reorder estimate must keep learning during congestion recovery. A segment
   * that was never retransmitted (start at/above high_rxt) but arrives out of
   * order below the sack frontier is unambiguous reordering, so it should grow
   * sb->reorder even though has_rxt (in recovery) is set. Without this the
   * estimate stays pinned at the dupack floor and the connection re-enters
   * spurious fast recoveries on a reordering path.
   */
  scoreboard_clear (sb);
  sb->reorder = TCP_DUPACK_THRESHOLD;
  vec_reset_length (tc->rcv_opts.sacks);
  tc->flags |= TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_una = 0;
  tc->snd_nxt = 3000;
  sb->high_rxt = sb->rxt_frontier = 0;
  /* No rescue retransmit fired this episode */
  sb->rescue_rxt = tc->snd_una - 1;
  TCP_TEST ((sb->reorder == TCP_DUPACK_THRESHOLD), "reorder at floor %u", sb->reorder);

  /* Establish a high sack frontier first (extends it, does not grow reorder) */
  block.start = 2400;
  block.end = 3000;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST ((sb->high_sacked == 3000), "high sacked %u", sb->high_sacked);
  TCP_TEST ((sb->reorder == TCP_DUPACK_THRESHOLD), "reorder still floor %u", sb->reorder);

  /* A never-retransmitted low block arrives out of order below the frontier:
   * reord = ceil((3000 - 300) / 150) = 18 */
  vec_reset_length (tc->rcv_opts.sacks);
  block.start = 300;
  block.end = 450;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST ((sb->reorder == 18), "reorder grew in recovery %u", sb->reorder);

  /*
   * A sack below high_rxt during recovery is ambiguous (it could be a
   * retransmit arriving rather than the original delayed segment) and must not
   * grow the reorder estimate.
   */
  scoreboard_clear (sb);
  sb->reorder = TCP_DUPACK_THRESHOLD;
  vec_reset_length (tc->rcv_opts.sacks);
  tc->flags |= TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_una = 0;
  tc->snd_nxt = 3000;
  sb->high_rxt = sb->rxt_frontier = 0;
  sb->rescue_rxt = tc->snd_una - 1;

  block.start = 2400;
  block.end = 3000;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST ((sb->reorder == TCP_DUPACK_THRESHOLD), "reorder floor %u", sb->reorder);

  /* Everything below the frontier has now been retransmitted */
  sb->high_rxt = sb->rxt_frontier = 2400;
  vec_reset_length (tc->rcv_opts.sacks);
  block.start = 300;
  block.end = 450;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST ((sb->reorder == TCP_DUPACK_THRESHOLD), "reorder unchanged below high_rxt %u",
	    sb->reorder);

  /*
   * After a rescue retransmit (RFC 6675) the re-sent segment sits at/above
   * high_rxt but is NOT reordering. The copy raises rxt_frontier, so a later
   * out-of-order sack at/above high_rxt must NOT grow reorder (else a delayed
   * rescue + advancing frontier would inflate it toward 300 and strand real
   * loss until rto).
   */
  scoreboard_clear (sb);
  sb->reorder = TCP_DUPACK_THRESHOLD;
  vec_reset_length (tc->rcv_opts.sacks);
  tc->flags |= TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_una = 0;
  tc->snd_nxt = 3000;
  tc->snd_congestion = 3000;
  sb->high_rxt = sb->rxt_frontier = 0;
  /* A rescue fired: rescue_rxt was set to snd_congestion (>= snd_una) and the
   * copy of [300, 450) raised the frontier */
  sb->rescue_rxt = tc->snd_congestion;
  sb->rxt_frontier = 450;

  block.start = 2400;
  block.end = 3000;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST ((sb->high_sacked == 3000), "high sacked %u", sb->high_sacked);

  vec_reset_length (tc->rcv_opts.sacks);
  block.start = 300;
  block.end = 450;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST ((sb->reorder == TCP_DUPACK_THRESHOLD), "reorder unchanged after rescue rxt %u",
	    sb->reorder);

  /*
   * Restart
   */
  scoreboard_clear (sb);
  vec_reset_length (tc->rcv_opts.sacks);
  tc->snd_congestion = 0;

  /*
   * Broken sacks:
   * block.start > snd_nxt
   * && block.start < blk.end
   * && block.end <= snd_nxt
   */
  tc->flags = 0;
  block.start = 2147483647;
  block.end = 4294967295;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->snd_una = tc->snd_nxt = 1969067947;

  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);

  /*
   * Exercise nested received SACK blocks:
   * snd_una=100
   *   |----- lost hole -----|
   *                         35300                 102700
   *                         |<------ outer sack ------>|
   *                           35700            36700
   *                           |---- inner sack ----|
   *
   * The scoreboard starts with:
   * - one lost hole [100, 35300]
   * - stale high_sacked = 36700
   * - pre-existing sacked_bytes = 67000
   */
  scoreboard_clear (sb);
  vec_reset_length (tc->rcv_opts.sacks);

  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_FINPNDG;
  tc->snd_una = 100;
  tc->snd_nxt = 102700;
  sb->reorder = 3;
  sb->high_sacked = 36700;
  block.start = 35300;
  block.end = 102700;
  vec_add1 (tc->rcv_opts.sacks, block);
  block.start = 35700;
  block.end = 36700;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  pool_get (sb->holes, hole);
  clib_memset (hole, 0, sizeof (*hole));
  hole->start = tc->snd_una;
  hole->end = 35300;
  hole->next = TCP_INVALID_SACK_HOLE_INDEX;
  hole->prev = TCP_INVALID_SACK_HOLE_INDEX;
  hole->is_lost = 1;
  sb->head = sb->tail = scoreboard_hole_index (sb, hole);
  sb->lost_bytes = scoreboard_hole_bytes (hole);
  sb->cur_rxt_hole = sb->head;
  sb->high_rxt = sb->rxt_frontier = 35300;
  sb->rescue_rxt = tc->snd_nxt;
  sb->sacked_bytes = 67000;

  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);

  TCP_TEST ((sb->high_sacked == 102700), "high sacked %u", sb->high_sacked);
  TCP_TEST ((sb->sacked_bytes == 67400), "sacked bytes %u", sb->sacked_bytes);
  TCP_TEST ((ac.last_sacked_bytes == 400), "last sacked bytes %u", ac.last_sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 35200), "lost bytes %u", sb->lost_bytes);
  TCP_TEST ((!tcp_scoreboard_is_reneging (sb)), "is not reneging");

  /*
   * Reclassify an rto-forced loss using only SACK evidence. With no SACKed
   * data, the rto mark must be removed without discarding the hole.
   */
  scoreboard_clear (sb);
  vec_reset_length (tc->rcv_opts.sacks);
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_una = 0;
  tc->snd_nxt = 1000;
  tc->snd_mss = 100;
  tcp_sack_rxt_mark_lost (tc);
  TCP_TEST ((sb->lost_bytes == 1000), "rto marks bytes lost %u", sb->lost_bytes);

  tcp_sack_recompute_loss (tc);
  hole = scoreboard_first_hole (sb);
  TCP_TEST ((sb->lost_bytes == 0), "rto-only loss removed %u", sb->lost_bytes);
  TCP_TEST ((hole && !hole->is_lost), "rto-only hole is no longer lost");

  /* SACK-derived loss must survive the same reclassification. */
  scoreboard_clear (sb);
  vec_reset_length (tc->rcv_opts.sacks);
  tc->flags = TCP_CONN_FAST_RECOVERY;
  block.start = 300;
  block.end = 600;
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST ((sb->lost_bytes == 300), "SACK marks bytes lost %u", sb->lost_bytes);

  tcp_sack_recompute_loss (tc);
  TCP_TEST ((sb->lost_bytes == 300), "SACK-derived loss preserved %u", sb->lost_bytes);

  /* A clean scoreboard does not track cumulative ACK progress. Recovery undo
   * may reclassify loss after snd_una advances, so a stale high_sacked below
   * the ACK must still describe zero SACKed bytes. */
  scoreboard_clear (sb);
  sb->high_sacked = tc->snd_una;
  tc->snd_una += tc->snd_mss;
  tcp_sack_recompute_loss (tc);
  TCP_TEST ((sb->sacked_bytes == 0), "empty scoreboard has no sacked bytes %u", sb->sacked_bytes);
  TCP_TEST ((sb->lost_bytes == 0), "empty scoreboard has no lost bytes %u", sb->lost_bytes);

  /* Nor may a stale high_sacked that reads above the ACK, e.g., one never set
   * on a connection whose snd_una is more than half the sequence space away */
  sb->high_sacked = 0;
  tc->snd_una = 3U << 30;
  tcp_sack_recompute_loss (tc);
  TCP_TEST ((sb->sacked_bytes == 0), "stale high_sacked above the ack is not sacked %u",
	    sb->sacked_bytes);

  sb->flags |= TCP_DSACK_RXT_SEEN;
  tcp_scoreboard_set_reneging (sb, 1, 0);
  scoreboard_clear (sb);
  TCP_TEST ((sb->flags & (TCP_DSACK_RXT_SEEN | TCP_DSACK_INELIGIBLE)) ==
		(TCP_DSACK_RXT_SEEN | TCP_DSACK_INELIGIBLE) &&
	      !tcp_scoreboard_is_reneging (sb),
	    "scoreboard clear preserves D-SACK state while clearing reneging");
  sb->flags &= ~(TCP_DSACK_RXT_SEEN | TCP_DSACK_INELIGIBLE);

  /*
   * Clear
   */
  scoreboard_clear (sb);
  vec_reset_length (tc->rcv_opts.sacks);

  return 0;
}

static int
tcp_test_dsack_rx (vlib_main_t *vm)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  int rv = 0;

#define DSACK_CHECK(cond, msg)                                                                     \
  do                                                                                               \
    {                                                                                              \
      if (!TCP_TEST_I ((cond), msg))                                                               \
	{                                                                                          \
	  rv = 1;                                                                                  \
	  goto cleanup;                                                                            \
	}                                                                                          \
    }                                                                                              \
  while (0)
#define DSACK_RESET()                                                                              \
  do                                                                                               \
    {                                                                                              \
      scoreboard_clear (&tc->sack_sb);                                                             \
      pool_free (tc->sack_sb.holes);                                                               \
      vec_free (tc->rcv_opts.sacks);                                                               \
      *tc = (tcp_connection_t) {};                                                                 \
      tc->snd_mss = 100;                                                                           \
      tc->snd_una = 1000;                                                                          \
      tc->snd_nxt = 2000;                                                                          \
      tc->snd_wnd_max = 1000;                                                                      \
      tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;                      \
      scoreboard_init (&tc->sack_sb);                                                              \
    }                                                                                              \
  while (0)

  scoreboard_init (&tc->sack_sb);
  DSACK_RESET ();
  block = (sack_block_t) { 800, 900 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 700, &ac);
  DSACK_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK),
	       "D-SACK classification uses packet ACK instead of snd_una");

  DSACK_RESET ();
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 1000, &ac);
  DSACK_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK) && !(ac.ack_flags & TCP_ACK_F_DSACK_VALID),
	       "unattributed D-SACK is recognized without accepting sender evidence");
  DSACK_CHECK (!tc->dsack_undo.lifetime_unreported && !tcp_dsack_has_undo (tc) &&
		 !(tc->sack_sb.flags & TCP_DSACK_UNDO_DISABLED),
	       "unattributed D-SACK leaves congestion undo unarmed");
  DSACK_CHECK (!vec_len (tc->rcv_opts.sacks), "below-ACK D-SACK is removed from normal SACKs");

  DSACK_RESET ();
  block = (sack_block_t) { 1200, 1300 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 1100, 1500 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 2;
  tcp_test_rcv_sacks (tc, 1000, &ac);
  DSACK_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK) && vec_len (tc->rcv_opts.sacks) == 1,
	       "contained above-ACK D-SACK leaves the ordinary SACK block");

  DSACK_RESET ();
  block = (sack_block_t) { 1200, 1300 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 1350, 1500 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 2;
  tcp_test_rcv_sacks (tc, 1000, &ac);
  DSACK_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK), "uncontained above-ACK block is not D-SACK");

  for (u32 i = 0; i < 3; i++)
    {
      DSACK_RESET ();
      if (i == 0)
	{
	  tc->snd_wnd_max = 100;
	  block = (sack_block_t) { 800, 1000 };
	}
      else if (i == 1)
	block = (sack_block_t) { 1900, 2100 };
      else
	block = (sack_block_t) { tc->snd_nxt + 0x7ffffff0, tc->snd_nxt + 0x80000054 };
      vec_add1 (tc->rcv_opts.sacks, block);
      if (i == 1)
	{
	  block = (sack_block_t) { 1800, 2200 };
	  vec_add1 (tc->rcv_opts.sacks, block);
	}
      tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
      tcp_test_rcv_sacks (tc, 1000, &ac);
      DSACK_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK) &&
		     !(tc->sack_sb.flags & TCP_DSACK_UNDO_DISABLED),
		   "oversized, future and wrap-ambiguous reports supply no undo evidence");
    }

  DSACK_RESET ();
  tc->flags = TCP_CONN_RECOVERY;
  tcp_test_track_rxt (tc, 1100, 1200);
  block = (sack_block_t) { 950, 1050 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 900, 1100 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 2;
  tcp_test_rcv_sacks (tc, 900, &ac);
  DSACK_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK) && tcp_dsack_pending_bytes (tc) == 100,
	       "snd_una-straddling old report leaves the undo budget intact");

  DSACK_RESET ();
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_una = 900;
  tcp_test_track_rxt (tc, 950, 1100);
  tc->snd_una = 1000;
  block = (sack_block_t) { 950, 1100 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 1200, &ac);
  DSACK_CHECK (ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS,
	       "advancing packet ACK accepts D-SACK across prior snd_una");

  DSACK_RESET ();
  tc->flags = TCP_CONN_RECOVERY;
  tcp_test_track_rxt (tc, 1000, 1100);
  block = (sack_block_t) { 1000, 1100 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 1200, &ac);
  DSACK_CHECK (ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS,
	       "undo uses the byte budget without RFC 3708 whole-ACK-loss exclusion");

  /* Reneging discovered later in this ACK must revoke provisional undo. */
  DSACK_RESET ();
  tc->flags = TCP_CONN_RECOVERY;
  tcp_test_track_rxt (tc, 1000, 1100);
  block = (sack_block_t) { 1100, 1200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 1000, &ac);
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 1000, 1100 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 1100, &ac);
  DSACK_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK) && !(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) &&
		 tcp_scoreboard_is_reneging (&tc->sack_sb) && !tcp_dsack_pending_bytes (tc),
	       "same-ACK reneging revokes provisional undo");
  tcp_dsack_recovery_clear (tc);
  DSACK_CHECK (tcp_scoreboard_is_reneging (&tc->sack_sb),
	       "undo reset preserves scoreboard reneging");

  if (vm)
    vlib_cli_output (vm, "D-SACK receive/undo tests passed");
cleanup:
  scoreboard_clear (&tc->sack_sb);
  pool_free (tc->sack_sb.holes);
  vec_free (tc->rcv_opts.sacks);
#undef DSACK_RESET
#undef DSACK_CHECK
  return rv;
}

static int tcp_test_sack_tx_e2e (vlib_main_t *vm, u8 verbose);

static int
tcp_test_sack_tx (vlib_main_t *vm, unformat_input_t *input)
{
  sack_block_t blks[TCP_OPTS_MAX_SACK_BLOCKS];
  tcp_connection_t _tc, *tc = &_tc;
  int verbose = 0;
  u32 n;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
	  return -1;
	}
    }

  /*
   * D-SACK reports (RFC 2883) without out-of-order data
   */
  clib_memset (tc, 0, sizeof (*tc));
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->rcv_nxt = 1000;
  vec_validate (tc->snd_sacks, TCP_SND_SACKS_LEN - 1);

  tcp_dsack_report (tc, 800, 900);
  n = tcp_dsack_make_sacks (tc, blks);
  TCP_TEST ((n == 1 && blks[0].start == 800 && blks[0].end == 900 && !tcp_dsack_is_pending (tc)),
	    "old duplicate is reported once, as the only block");

  /* Duplicates that do not touch are each acked, see sack_tx_e2e */
  tcp_dsack_report (tc, 100, 200);
  tcp_dsack_report (tc, 200, 300);
  tcp_dsack_report (tc, 150, 250);
  TCP_TEST ((tcp_dsack_is_pending (tc) && tcp_snd_dsack (tc)->start == 100 &&
	     tcp_snd_dsack (tc)->end == 300),
	    "touching duplicates merge");
  n = tcp_dsack_make_sacks (tc, blks);
  TCP_TEST ((n == 1 && blks[0].start == 100 && blks[0].end == 300 && !tcp_dsack_is_pending (tc)),
	    "merged duplicate is reported once");

  tc->sack_sb.flags |= TCP_DSACK_UNDO_DISABLED;
  tcp_dsack_report (tc, 800, 900);
  TCP_TEST ((!tcp_dsack_is_pending (tc)), "no reports with dsack disabled");
  tc->sack_sb.flags = 0;
  tc->rcv_opts.flags = 0;
  tcp_dsack_report (tc, 800, 900);
  TCP_TEST ((!tcp_dsack_is_pending (tc)), "no reports without sack");
  vec_free (tc->snd_sacks);

  return tcp_test_sack_tx_e2e (vm, verbose);
}

static int
tcp_test_snd_wnd_max (void)
{
  tcp_connection_t _tc, *tc = &_tc;

  clib_memset (tc, 0, sizeof (*tc));

  tc->snd_wnd_max = 1000;
  tc->snd_una = 1000;
  tc->snd_nxt = 1500;
  tc->bytes_out = 800;
  tc->bytes_retrans = 100;
  TCP_TEST (tcp_old_ack_wnd (tc) == 200, "bound old ACK history by cumulatively acknowledged data");

  tc->bytes_out = (1ULL << 32) + 2000;
  TCP_TEST (tcp_old_ack_wnd (tc) == tc->snd_wnd_max,
	    "retain maximum send-window bound across sequence wrap");

  return 0;
}

static int
tcp_test_dupack (void)
{
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = {};

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_una = 1000;
  tc->snd_nxt = 2000;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  TCP_TEST (!tcp_loss_is_dupack (tc, &ac, 1 /* repeated */),
	    "with sack, a repeated ack that sacks no new data is not a dupack");
  ac.last_sacked_bytes = 100;
  TCP_TEST (tcp_loss_is_dupack (tc, &ac, 0 /* repeated */),
	    "with sack, an ack that sacks new data is a dupack");
  ac.last_sacked_bytes = 0;
  tc->rcv_opts.flags = 0;
  TCP_TEST (tcp_loss_is_dupack (tc, &ac, 1 /* repeated */),
	    "without sack, a repeated ack is a dupack");
  tc->snd_nxt = tc->snd_una;
  TCP_TEST (!tcp_loss_is_dupack (tc, &ac, 1 /* repeated */),
	    "without outstanding data, a repeated ack is not a dupack");
  return 0;
}

/* PRR sizes its allowance when data is delivered and keeps it as a cwnd, as RFC 9937. Sends spend
 * it until the next delivery and losses marked meanwhile free room for their retransmits. The
 * slow start reduction bound adds a segment for each safe ack since the last sizing, which ack
 * accounting counts */
static int
tcp_test_prr_cwnd (void)
{
  tcp_connection_t _tc, *tc = &_tc;
  int space;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_mss = 100;
  tc->snd_una = 1000;
  tc->snd_nxt = tc->snd_congestion = 2000;
  tc->ssthresh = 1000;
  tc->prev_cwnd = 1400;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  /* In flight 600, below ssthresh, so a reduction bound applies */
  tc->sack_sb.sacked_bytes = 300;
  tc->sack_sb.lost_bytes = 100;

  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 100, "recovery entry allows the fast retransmit (space %d)", space);
  tc->snd_rxt_bytes += 100;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 0, "the retransmit spends it, a rerun adds no mss (space %d)", space);

  /* Two segments delivered by a safe ack: max (200 - 100, 200) + 100, as in flight is 500 */
  tc->sack_sb.sacked_bytes += 200;
  tc->prr_delivered += 200;
  tc->prr_safe_acks = 1;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 300, "a safe ack sizes it with the slow start bound (space %d)", space);
  tc->snd_nxt += 100;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 200, "a short send leaves the rest for the next (space %d)", space);
  tc->snd_nxt += 200;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 0, "sending the rest spends it (space %d)", space);

  /* A segment marked lost, e.g., on a rack reorder timeout, leaves the pipe */
  tc->sack_sb.lost_bytes += 100;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 100, "a loss marked between acks frees room to resend (space %d)", space);
  tc->snd_rxt_bytes += 100;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 0, "and resending it spends that (space %d)", space);

  /* One more delivered, only sacked: max (300 - 500, 100), as in flight is 700 */
  tc->sack_sb.sacked_bytes += 100;
  tc->prr_delivered += 100;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 100, "without a safe ack, only what was delivered (space %d)", space);

  /* And one by a safe ack: max (400 - 500, 100) + 100, as in flight is 600 */
  tc->sack_sb.sacked_bytes += 100;
  tc->prr_delivered += 100;
  tc->prr_safe_acks = 1;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 200, "a safe ack adds the mss again (space %d)", space);

  /* Two safe acks before the next send add a segment each: max (600 - 500, 200) + 200, as in
   * flight is 400 */
  tc->sack_sb.sacked_bytes += 200;
  tc->prr_delivered += 200;
  tc->prr_safe_acks = 2;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 400 && !tc->prr_safe_acks,
	    "two safe acks add two segments, and sizing consumes them (space %d)", space);

  /* An unsafe ack sacks a 50 byte tail sent after the recovery point and shows the rest lost, so
   * nothing is in flight and nothing was owed: max (550 - 550, 50). Nothing else would bring an
   * ack, so a segment is still allowed */
  tc->snd_nxt = tc->snd_congestion + 50;
  tc->snd_rxt_bytes = tc->rxt_delivered = 500;
  tc->sack_sb.sacked_bytes = 550;
  tc->sack_sb.lost_bytes = tc->snd_nxt - tc->snd_una - 550;
  tc->prr_delivered = 550;
  tc->prev_prr_delivered = 500;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 100, "with nothing in flight, an unsafe ack still allows a segment (space %d)",
	    space);

  /* Of a 75 byte tail, an unsafe ack sacks 25 and leaves 50 in flight: max (525 - 575, 25) */
  tc->snd_nxt = tc->snd_congestion + 75;
  tc->sack_sb.sacked_bytes = 525;
  tc->sack_sb.lost_bytes = tc->snd_nxt - tc->snd_una - 525 - 50;
  tc->prr_delivered = 525;
  tc->prev_prr_delivered = 500;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 25, "less than an mss delivered, some still in flight (space %d)", space);

  /* Rack's reorder timer marks those 50 bytes lost before the next ack. Nothing is in flight, so
   * the room kept until then still allows a segment */
  tc->sack_sb.lost_bytes += 50;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 100, "a loss that empties the pipe between acks allows a segment (space %d)",
	    space);

  return 0;
}

/* Above ssthresh, a delivery's share, ssthresh / RecoverFS of what was delivered less what was
 * sent, is kept the same way until the next delivery */
static int
tcp_test_prr_cwnd_proportional (void)
{
  tcp_connection_t _tc, *tc = &_tc;
  int space;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_mss = 100;
  tc->snd_una = 1000;
  tc->snd_nxt = tc->snd_congestion = 3000;
  tc->ssthresh = 1000;
  tc->prev_cwnd = 2000;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  /* In flight 1700, above ssthresh */
  tc->sack_sb.sacked_bytes = 200;
  tc->sack_sb.lost_bytes = 100;

  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 100, "recovery entry allows the fast retransmit (space %d)", space);
  tc->snd_rxt_bytes += 100;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 0, "the retransmit spends it (space %d)", space);

  /* 400 delivered: 400 * 1000 / 2000 - 100, as in flight is 1400 */
  tc->sack_sb.sacked_bytes += 400;
  tc->prr_delivered += 400;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 100, "a delivery sizes its share (space %d)", space);
  tc->snd_nxt += 100;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 0, "a send spends it (space %d)", space);

  /* Two segments marked lost between acks leave the pipe, in flight 1300 */
  tc->sack_sb.lost_bytes += 200;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 200, "a loss marked between acks frees room to resend (space %d)", space);

  /* Reneging takes the pipe, 1600, above the 1500 kept */
  tc->sack_sb.sacked_bytes -= 300;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 0, "a pipe above the allowance leaves no room (space %d)", space);

  /* 200 more delivered: 600 * 1000 / 2000 - 200, as in flight is 1400 */
  tc->sack_sb.sacked_bytes += 200;
  tc->prr_delivered += 200;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 100, "the next delivery sizes it again (space %d)", space);

  /* Send it, and resend two segments marked lost, so 500 is sent against 600 delivered */
  tc->snd_nxt += 100;
  tc->sack_sb.lost_bytes += 200;
  tc->snd_rxt_bytes += 200;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 0, "the sends spend it (space %d)", space);

  /* 100 more delivered: 700 * 1000 / 2000 - 500 is debt, as in flight is 1400 */
  tc->sack_sb.sacked_bytes += 100;
  tc->prr_delivered += 100;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 0, "a share below what was sent leaves debt (space %d)", space);

  /* Two segments marked lost between acks first pay the 150 debt, in flight 1200 */
  tc->sack_sb.lost_bytes += 200;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 50, "a loss marked while in debt pays it first (space %d)", space);

  /* A share that doesn't divide evenly is rounded up, as RFC 9937: 201 * 1000 / 2000 - 100, as in
   * flight is 1799 */
  tc->snd_nxt = tc->snd_congestion = 3000;
  tc->snd_rxt_bytes = 100;
  tc->sack_sb.sacked_bytes = 201;
  tc->sack_sb.lost_bytes = 100;
  tc->prr_delivered = 201;
  tc->prev_prr_delivered = 0;
  space = tcp_fastrecovery_prr_snd_space (tc);
  TCP_TEST (space == 1, "a share that doesn't divide evenly is rounded up (space %d)", space);

  return 0;
}

static int
tcp_test_sack (vlib_main_t * vm, unformat_input_t * input)
{
  int res = 0;

  /* Run all tests */
  if (unformat_check_input (input) == UNFORMAT_END_OF_INPUT)
    {
      if (tcp_test_sack_tx (vm, input))
	{
	  return -1;
	}

      if (tcp_test_sack_rx (vm, input))
	{
	  return -1;
	}

      if (tcp_test_dsack_rx (vm))
	{
	  return -1;
	}

      if (tcp_test_snd_wnd_max ())
	{
	  return -1;
	}

      if (tcp_test_dupack ())
	{
	  return -1;
	}

      if (tcp_test_prr_cwnd ())
	{
	  return -1;
	}

      if (tcp_test_prr_cwnd_proportional ())
	{
	  return -1;
	}
    }
  else
    {
      if (unformat (input, "tx"))
	{
	  res = tcp_test_sack_tx (vm, input);
	}
      else if (unformat (input, "rx"))
	{
	  res = tcp_test_sack_rx (vm, input);
	  if (!res)
	    res = tcp_test_dsack_rx (vm);
	}
    }

  return res;
}

static int
tcp_test_lookup (vlib_main_t * vm, unformat_input_t * input)
{
  session_main_t *smm = &session_main;
  transport_connection_t _tc1, *tc1 = &_tc1, _tc2, *tc2 = &_tc2, *tconn;
  tcp_connection_t *tc;
  session_t *s, *s1;
  u8 cmp = 0, is_filtered = 0;
  u32 sidx;

  /*
   * Allocate fake session and connection 1
   */
  pool_get (smm->wrk[0].sessions, s);
  clib_memset (s, 0, sizeof (*s));
  s->session_index = sidx = s - smm->wrk[0].sessions;

  tc = tcp_connection_alloc (0);
  tc->connection.s_index = s->session_index;
  s->connection_index = tc->connection.c_index;

  tc->connection.lcl_ip.ip4.as_u32 = clib_host_to_net_u32 (0x06000101);
  tc->connection.rmt_ip.ip4.as_u32 = clib_host_to_net_u32 (0x06000103);
  tc->connection.lcl_port = 35051;
  tc->connection.rmt_port = 53764;
  tc->connection.proto = TRANSPORT_PROTO_TCP;
  tc->connection.is_ip4 = 1;
  clib_memcpy_fast (tc1, &tc->connection, sizeof (*tc1));

  /*
   * Allocate fake session and connection 2
   */
  pool_get (smm->wrk[0].sessions, s);
  clib_memset (s, 0, sizeof (*s));
  s->session_index = s - smm->wrk[0].sessions;

  tc = tcp_connection_alloc (0);
  tc->connection.s_index = s->session_index;
  s->connection_index = tc->connection.c_index;

  tc->connection.lcl_ip.ip4.as_u32 = clib_host_to_net_u32 (0x06000101);
  tc->connection.rmt_ip.ip4.as_u32 = clib_host_to_net_u32 (0x06000102);
  tc->connection.lcl_port = 38225;
  tc->connection.rmt_port = 53764;
  tc->connection.proto = TRANSPORT_PROTO_TCP;
  tc->connection.is_ip4 = 1;
  clib_memcpy_fast (tc2, &tc->connection, sizeof (*tc2));

  /*
   * Confirm that connection lookup works
   */

  s1 = pool_elt_at_index (smm->wrk[0].sessions, sidx);
  session_lookup_add_connection (tc1, session_handle (s1));
  tconn = session_lookup_connection_wt4 (0, &tc1->lcl_ip.ip4,
					 &tc1->rmt_ip.ip4,
					 tc1->lcl_port, tc1->rmt_port,
					 tc1->proto, 0, &is_filtered);

  TCP_TEST ((tconn != 0), "connection exists");
  cmp = (memcmp (&tconn->rmt_ip, &tc1->rmt_ip, sizeof (tc1->rmt_ip)) == 0);
  TCP_TEST ((cmp), "rmt ip is identical %d", cmp);
  TCP_TEST ((tconn->lcl_port == tc1->lcl_port),
	    "rmt port is identical %d", tconn->lcl_port == tc1->lcl_port);

  /*
   * Non-existing connection lookup should not work
   */

  tconn = session_lookup_connection_wt4 (0, &tc2->lcl_ip.ip4,
					 &tc2->rmt_ip.ip4,
					 tc2->lcl_port, tc2->rmt_port,
					 tc2->proto, 0, &is_filtered);
  TCP_TEST ((tconn == 0), "lookup result should be null");

  /*
   * Delete and lookup again
   */
  session_lookup_del_connection (tc1);
  tconn = session_lookup_connection_wt4 (0, &tc1->lcl_ip.ip4,
					 &tc1->rmt_ip.ip4,
					 tc1->lcl_port, tc1->rmt_port,
					 tc1->proto, 0, &is_filtered);
  TCP_TEST ((tconn == 0), "lookup result should be null");
  tconn = session_lookup_connection_wt4 (0, &tc2->lcl_ip.ip4,
					 &tc2->rmt_ip.ip4,
					 tc2->lcl_port, tc2->rmt_port,
					 tc2->proto, 0, &is_filtered);
  TCP_TEST ((tconn == 0), "lookup result should be null");

  /*
   * Re-add and lookup tc2
   */
  session_lookup_add_connection (tc1, tc1->s_index);
  tconn = session_lookup_connection_wt4 (0, &tc2->lcl_ip.ip4,
					 &tc2->rmt_ip.ip4,
					 tc2->lcl_port, tc2->rmt_port,
					 tc2->proto, 0, &is_filtered);
  TCP_TEST ((tconn == 0), "lookup result should be null");

  return 0;
}

/* The connection "test tcp session" added, which del closes */
static u32 tcp_test_session_conn_index = ~0;

static int
tcp_test_session (vlib_main_t *vm, unformat_input_t *input)
{
  int rv = 0;
  tcp_connection_t *tc0;
  ip4_address_t local, remote;
  u16 local_port, remote_port;
  session_t *listener;
  int is_add = 1;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "add"))
	is_add = 1;
      else
	break;
    }

  if (is_add)
    {
      /* The connection is accepted by session 0 of the main thread */
      listener = session_get_if_valid (0, 0);
      if (!listener || listener->session_state != SESSION_STATE_LISTENING)
	{
	  vlib_cli_output (vm, "session 0 of thread 0 is not a listener");
	  return -1;
	}

      local.as_u32 = clib_host_to_net_u32 (0x06000101);
      remote.as_u32 = clib_host_to_net_u32 (0x06000102);
      local_port = clib_host_to_net_u16 (1234);
      remote_port = clib_host_to_net_u16 (11234);

      tc0 = tcp_connection_alloc (0);
      tcp_test_session_conn_index = tc0->c_c_index;

      tc0->state = TCP_STATE_ESTABLISHED;
      tc0->rcv_las = 1;
      tc0->c_lcl_port = local_port;
      tc0->c_rmt_port = remote_port;
      tc0->c_is_ip4 = 1;
      tc0->c_thread_index = 0;
      tc0->c_lcl_ip4.as_u32 = local.as_u32;
      tc0->c_rmt_ip4.as_u32 = remote.as_u32;
      tc0->rcv_opts.mss = 1450;
      tc0->cc_algo = tcp_cc_algo_get (tcp_cfg.cc_algo);
      tcp_connection_init_vars (tc0);

      TCP_EVT (TCP_EVT_OPEN, tc0);

      if (session_stream_accept (&tc0->connection, 0 /* listener index */ ,
				 0 /* thread index */ , 0 /* notify */ ))
	clib_warning ("stream_session_accept failed");

      session_stream_accept_notify (&tc0->connection);
    }
  else
    {
      tc0 = tcp_connection_get_if_valid (tcp_test_session_conn_index, 0 /* thread */);
      if (!tc0)
	{
	  vlib_cli_output (vm, "no connection added");
	  return -1;
	}
      tcp_test_session_conn_index = ~0;
      tc0->state = TCP_STATE_CLOSED;
      session_transport_closing_notify (&tc0->connection);
    }

  return rv;
}

static inline int
tbt_seq_lt (u32 a, u32 b)
{
  return seq_lt (a, b);
}

static void
tcp_test_set_time (clib_thread_index_t thread_index, f64 val)
{
  session_main.wrk[thread_index].last_vlib_time = val;
  tcp_set_time_now (&tcp_main.wrk[thread_index], val);
}

static void
tcp_test_bbr_init (tcp_connection_t *tc, clib_thread_index_t thread_index, u32 snd_mss, f64 srtt)
{
  clib_memset (tc, 0, sizeof (*tc));
  tc->c_thread_index = thread_index;
  tc->snd_mss = snd_mss;
  tc->snd_wnd = 1 << 30;
  tc->tx_fifo_size = 1 << 30;
  tc->mrtt_us = srtt;
  tc->srtt = srtt / TCP_TICK;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_BBR);
  tc->cc_algo->init (tc);
}

static void
tcp_test_bbr_cleanup (tcp_connection_t *tc)
{
  tc->cc_algo->cleanup (tc);
  tcp_bt_cleanup (tc);
}

/* Helpers and callbacks off the common path: the max filter when its two best
 * samples expire, byte conversions that saturate, init over a tracker without
 * rack, the first rtt arriving on an ack and start events that do not restart
 * an idle flow. */
static int
tcp_test_bbr_edges (clib_thread_index_t thread_index)
{
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  bbr_minmax_t m;
  u64 rate, expected_rate;
  u32 cwnd;

  /* Samples 100, 80 and 60 at rounds 0, 3 and 6 in a 10 round window. At
   * round 14 the two best are too old, so the third is the max */
  bbr_minmax_reset (&m, 0, 100);
  bbr_minmax_running_max (&m, 10, 3, 80);
  bbr_minmax_running_max (&m, 10, 6, 60);
  TCP_TEST (bbr_minmax_running_max (&m, 10, 14, 50) == 60 && m.s[0].t == 6 && m.s[2].v == 50,
	    "bbr max filter ages out its two best samples (max %u at %u)", m.s[0].v, m.s[0].t);

  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  TCP_TEST (bbr_u32_bytes (1e12) == BBR_INFLIGHT_INFINITY &&
	      bbr_packet_aligned (tc, 1e12) == BBR_INFLIGHT_INFINITY &&
	      bbr_packet_aligned (tc, (f64) (BBR_INFLIGHT_INFINITY - 100)) ==
		BBR_INFLIGHT_INFINITY &&
	      bbr_packet_aligned (tc, 1500.0) == 2000,
	    "bbr byte conversions saturate at infinity and round up to packets");
  tcp_test_bbr_cleanup (tc);

  /* A connection that samples rates has a tracker without rack. Bbr replaces
   * it with rack's */
  clib_memset (tc, 0, sizeof (*tc));
  tc->c_thread_index = thread_index;
  tc->snd_mss = 1000;
  tc->snd_wnd = tc->tx_fifo_size = 1 << 30;
  tc->mrtt_us = 0.1;
  tc->srtt = 0.1 / TCP_TICK;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED;
  tcp_bt_init (tc);
  TCP_TEST (tc->bt && !tcp_rack_enabled (tc), "rate sampling tracks bytes without rack");
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_BBR);
  TCP_TEST (!tc->cc_algo->init (tc) && tc->bt && tcp_rack_enabled (tc),
	    "bbr replaces a plain byte tracker with rack's");
  tcp_test_bbr_cleanup (tc);

  /* No handshake rtt. The first ack after it is measured sets the initial
   * pacing rate, even without a rate sample */
  clib_memset (tc, 0, sizeof (*tc));
  tc->c_thread_index = thread_index;
  tc->snd_mss = 1000;
  tc->snd_wnd = tc->tx_fifo_size = 1 << 30;
  tc->mrtt_us = (u32) ~0;
  tc->srtt = 0.1 / TCP_TICK;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_BBR);
  tc->cc_algo->init (tc);
  cwnd = tc->cwnd;
  tc->mrtt_us = 0.1;
  ac.bytes_acked = ac.acked_and_sacked = 1000;
  tc->cc_algo->rcv_ack (tc, &ac);
  expected_rate = (u64) (2.77 * cwnd / 0.1);
  rate = tc->cc_algo->get_pacing_rate (tc);
  TCP_TEST (rate == expected_rate, "bbr sets the initial pacing rate on the first rtt (%llu)",
	    rate);

  /* A start with data in flight, or one that is not app limited, is not an
   * idle restart and leaves the pacer alone. An idle restart updates it */
  tc->snd_nxt = tc->snd_una + 1000;
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  tc->snd_nxt = tc->snd_una;
  tc->app_limited = 0;
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  TCP_TEST (!tc->connection.pacer.bytes_per_sec, "bbr ignores starts that are not idle restarts");
  tc->app_limited = 1;
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  TCP_TEST (tc->connection.pacer.bytes_per_sec == rate,
	    "bbr updates the pacer on an idle restart (%llu)", tc->connection.pacer.bytes_per_sec);
  tcp_test_bbr_cleanup (tc);
  return 0;
}

/* A bottleneck of bw bytes/s and a base rtt, fed by a cwnd limited sender.
 * Each ack is one mss delivered a flight after it was sent, so a round is a
 * flight of acks and every rate sample measures bw. */
typedef struct
{
  tcp_connection_t *tc;
  f64 now;
  f64 bw;
  f64 rtt;
} tcp_test_bbr_pipe_t;

typedef struct
{
  u32 mode;
  u32 phase;
  u32 full_bw_count;
  u32 inflight_hi;
  f64 bw;
  f64 pace;
} tcp_test_bbr_state_t;

static void
tcp_test_bbr_pipe_ack (tcp_test_bbr_pipe_t *p, u32 lost, tcp_bts_flags_t flags, u8 is_tlp)
{
  tcp_connection_t *tc = p->tc;
  u32 flight = tc->cwnd, mss = tc->snd_mss;
  tcp_ack_ctx_t ac = {};

  p->now += mss / p->bw;
  tcp_test_set_time (tc->c_thread_index, p->now);
  ac.bytes_acked = ac.acked_and_sacked = mss;
  ac.prior_delivered = tc->delivered > flight ? tc->delivered - flight : 0;
  ac.delivered = flight;
  ac.interval_time = flight / p->bw;
  ac.rtt_time = clib_max (p->rtt, flight / p->bw);
  ac.tx_in_flight = flight;
  ac.lost = lost;
  ac.flags = flags;
  tc->lost += lost;
  tc->delivered += mss;
  tc->snd_una += mss;
  tc->snd_nxt = tc->snd_una + flight;
  tc->cwnd_limited_seq = tc->snd_nxt;
  if (is_tlp)
    tc->cc_algo->rcv_cong_ack (tc, TCP_CC_TLP_RECOVERY, &ac);
  else
    tc->cc_algo->rcv_ack (tc, &ac);
}

/* The model state is private to bbr, read it from its format. If any of it does not parse, all
 * of it reads as ~0 and the rates as nan, which match no state the tests expect */
static void
tcp_test_bbr_get_state (tcp_connection_t *tc, tcp_test_bbr_state_t *st)
{
  u8 *s = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  char *c;
  int n;

  clib_memset (st, 0, sizeof (*st));
  n = sscanf ((char *) s, "state %u/%u", &st->mode, &st->phase);
  if ((c = strstr ((char *) s, "full_bw_count ")))
    n += sscanf (c, "full_bw_count %u", &st->full_bw_count);
  if ((c = strstr ((char *) s, "\n")))
    n += sscanf (c, " bw %lf", &st->bw);
  if ((c = strstr ((char *) s, " pace ")))
    n += sscanf (c, " pace %lf", &st->pace);
  if ((c = strstr ((char *) s, "inflight hi/lo ")))
    n += sscanf (c, "inflight hi/lo %u", &st->inflight_hi);
  if (n != 6)
    clib_memset (st, 0xff, sizeof (*st));
  vec_free (s);
}

/* Ack until bbr is in mode and, unless ~0, phase. Returns 0 if it got there
 * within max_acks */
static int
tcp_test_bbr_pipe_until (tcp_test_bbr_pipe_t *p, u32 mode, u32 phase, u32 max_acks,
			 tcp_bts_flags_t flags)
{
  tcp_test_bbr_state_t st;
  u32 i;

  for (i = 0; i <= max_acks; i++)
    {
      tcp_test_bbr_get_state (p->tc, &st);
      if (st.mode == mode && (phase == ~0 || st.phase == phase))
	return 0;
      tcp_test_bbr_pipe_ack (p, 0, flags, 0);
    }
  return -1;
}

/* Probe bw cycles against the pipe. Loss in a probe bounds inflight, the next
 * probe stops at that bound as a precaution and refills, the one after grows
 * the bound. Loss samples and tlp recovery end probes that find too much
 * loss, and undoing that loss refills. */
static int
tcp_test_bbr_probe_cycles (clib_thread_index_t thread_index)
{
  tcp_connection_t _tc, *tc = &_tc;
  tcp_test_bbr_pipe_t p = { .tc = tc, .now = 100.0, .bw = 1.25e6, .rtt = 0.01 };
  tcp_cc_loss_sample_t sample = {};
  tcp_test_bbr_state_t st;
  u32 hi, i, n_acks;

  tcp_test_set_time (thread_index, p.now);
  tcp_test_bbr_init (tc, thread_index, 1000, p.rtt);
  tc->app_limited = 0;

  /* The flight stays above the bdp, so the first down phase never cruises
   * and refills when it is time to probe */
  TCP_TEST (!tcp_test_bbr_pipe_until (&p, BBR_PROBE_BW, BBR_BW_DOWN, 5000, 0),
	    "bbr reaches probe bw");
  for (i = 0; i < 5000; i++)
    {
      tcp_test_bbr_get_state (tc, &st);
      if (st.phase != BBR_BW_DOWN)
	break;
      tcp_test_bbr_pipe_ack (&p, 0, 0, 0);
    }
  TCP_TEST (st.mode == BBR_PROBE_BW && st.phase == BBR_BW_REFILL,
	    "bbr refills from down when the flight stays above the bdp (phase %u)", st.phase);

  TCP_TEST (!tcp_test_bbr_pipe_until (&p, BBR_PROBE_BW, BBR_BW_UP, 500, 0), "bbr probes up");
  tcp_test_bbr_pipe_ack (&p, tc->cwnd / 10, 0, 0);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.phase == BBR_BW_DOWN && st.inflight_hi != BBR_INFLIGHT_INFINITY,
	    "bbr loss in a probe bounds inflight (%u)", st.inflight_hi);

  TCP_TEST (!tcp_test_bbr_pipe_until (&p, BBR_PROBE_BW, BBR_BW_UP, 5000, 0), "bbr probes up again");
  tcp_test_bbr_pipe_ack (&p, 0, 0, 0);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.phase == BBR_BW_DOWN, "bbr precautionary probe stops at the inflight bound");
  TCP_TEST (!tcp_test_bbr_pipe_until (&p, BBR_PROBE_BW, BBR_BW_REFILL, 100, 0),
	    "bbr precautionary probe refills at the next round");

  TCP_TEST (!tcp_test_bbr_pipe_until (&p, BBR_PROBE_BW, BBR_BW_UP, 100, 0),
	    "bbr probes up a third time");
  tcp_test_bbr_get_state (tc, &st);
  hi = st.inflight_hi;
  for (i = 0; i < 200 && st.phase == BBR_BW_UP && st.inflight_hi <= hi; i++)
    {
      tcp_test_bbr_pipe_ack (&p, 0, 0, 0);
      tcp_test_bbr_get_state (tc, &st);
    }
  TCP_TEST (st.phase == BBR_BW_UP && st.inflight_hi > hi,
	    "bbr probe at the bound grows it (%u to %u after %u acks)", hi, st.inflight_hi, i);

  /* Every round of the probe doubles how fast the bound grows */
  n_acks = i;
  hi = st.inflight_hi;
  for (i = 0; i < 200 && st.phase == BBR_BW_UP && st.inflight_hi <= hi; i++)
    {
      tcp_test_bbr_pipe_ack (&p, 0, 0, 0);
      tcp_test_bbr_get_state (tc, &st);
    }
  TCP_TEST (st.phase == BBR_BW_UP && st.inflight_hi > hi && i < n_acks,
	    "bbr grows the bound again sooner (%u to %u after %u acks)", hi, st.inflight_hi, i);

  /* Once the bound is above what the probe's cwnd uses, it stops growing */
  for (i = 0; i < 200 && st.phase == BBR_BW_UP && tc->cwnd >= st.inflight_hi; i++)
    {
      tcp_test_bbr_pipe_ack (&p, 0, 0, 0);
      tcp_test_bbr_get_state (tc, &st);
    }
  hi = st.inflight_hi;
  for (i = 0; i < 10; i++)
    tcp_test_bbr_pipe_ack (&p, 0, 0, 0);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.phase == BBR_BW_UP && tc->cwnd < hi && st.inflight_hi == hi,
	    "bbr stops growing the bound above cwnd (bound %u, cwnd %u)", hi, tc->cwnd);

  /* Four of the probe's mss lost since one was sent */
  sample.tx_in_flight = tc->cwnd;
  sample.tx_lost = tc->lost;
  sample.bytes = tc->snd_mss;
  tc->lost += 4 * tc->snd_mss;
  tc->cc_algo->lost_sample (tc, &sample);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.phase == BBR_BW_DOWN && st.inflight_hi == sample.tx_in_flight - tc->snd_mss,
	    "bbr loss sample ends the probe at the inflight before the loss (%u)", st.inflight_hi);

  TCP_TEST (!tcp_test_bbr_pipe_until (&p, BBR_PROBE_BW, BBR_BW_UP, 5000, 0),
	    "bbr probes up a fourth time");
  tcp_test_bbr_pipe_ack (&p, 0, 0, 1 /* is_tlp */);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.phase == BBR_BW_DOWN, "bbr tlp recovery ends the probe");

  /* An idle restart in probe bw paces at the bandwidth estimate */
  tc->snd_nxt = tc->snd_una;
  tc->app_limited = 1;
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.pace - BBR_PACING_MARGIN * st.bw < 0.002 &&
	      BBR_PACING_MARGIN * st.bw - st.pace < 0.002,
	    "bbr idle restart paces at the estimate (pace %.3f bw %.3f)", st.pace, st.bw);

  /* The tlp recovery was spurious. Undoing it refills */
  tc->cc_algo->undo_recovery (tc);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.mode == BBR_PROBE_BW && st.phase == BBR_BW_REFILL,
	    "bbr undo of a probe that found too much loss refills (phase %u)", st.phase);

  tcp_test_bbr_cleanup (tc);
  return 0;
}

/* Too much loss in six events of a startup round in recovery ends startup
 * before bandwidth stops growing. Undoing that loss returns to startup. */
static int
tcp_test_bbr_startup_loss (clib_thread_index_t thread_index)
{
  tcp_connection_t _tc, *tc = &_tc;
  tcp_test_bbr_pipe_t p = { .tc = tc, .now = 200.0, .bw = 1.25e6, .rtt = 0.01 };
  tcp_test_bbr_state_t st;
  u32 i;

  tcp_test_set_time (thread_index, p.now);
  tcp_test_bbr_init (tc, thread_index, 1000, p.rtt);
  tc->app_limited = 0;
  tc->flags |= TCP_CONN_FAST_RECOVERY;
  for (i = 0; i < 200; i++)
    {
      tcp_test_bbr_get_state (tc, &st);
      if (st.mode != BBR_STARTUP)
	break;
      tcp_test_bbr_pipe_ack (&p, tc->snd_mss, 0, 0);
    }
  TCP_TEST (st.mode == BBR_DRAIN && st.full_bw_count < BBR_FULL_BW_CNT,
	    "bbr high loss ends startup (mode %u, full bw count %u)", st.mode, st.full_bw_count);

  tc->flags &= ~TCP_CONN_FAST_RECOVERY;
  tc->cc_algo->undo_recovery (tc);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.mode == BBR_STARTUP, "bbr undo of the startup loss returns to startup");

  tcp_test_bbr_cleanup (tc);
  return 0;
}

/* App limited samples never fill the pipe. After the probe rtt interval bbr
 * probes rtt from startup, and as bandwidth was not filled, an idle restart
 * after the probe returns to startup. */
static int
tcp_test_bbr_probe_rtt_startup (clib_thread_index_t thread_index)
{
  tcp_connection_t _tc, *tc = &_tc;
  tcp_test_bbr_pipe_t p = { .tc = tc, .now = 300.0, .bw = 1.25e6, .rtt = 0.01 };
  tcp_test_bbr_state_t st;
  u32 i;

  tcp_test_set_time (thread_index, p.now);
  tcp_test_bbr_init (tc, thread_index, 1000, p.rtt);
  TCP_TEST (!tcp_test_bbr_pipe_until (&p, BBR_PROBE_RTT, ~0, 10000, TCP_BTS_IS_APP_LIMITED),
	    "bbr probes rtt from an app limited startup");

  /* A round at the probe rtt cwnd, then idle past the probe duration */
  for (i = 0; i < 50; i++)
    tcp_test_bbr_pipe_ack (&p, 0, TCP_BTS_IS_APP_LIMITED, 0);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.mode == BBR_PROBE_RTT, "bbr probe rtt lasts its duration");
  p.now += 2 * BBR_PROBE_RTT_DURATION;
  tcp_test_set_time (thread_index, p.now);
  tc->snd_nxt = tc->snd_una;
  tc->app_limited = 1;
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  tcp_test_bbr_get_state (tc, &st);
  TCP_TEST (st.mode == BBR_STARTUP, "bbr idle restart ends probe rtt in startup (mode %u)",
	    st.mode);

  tcp_test_bbr_cleanup (tc);
  return 0;
}

static int
tcp_test_bbr (vlib_main_t *vm, unformat_input_t *input)
{
  const clib_thread_index_t thread_index = 0;
  tcp_connection_t _tc, *tc = &_tc;
  tcp_connection_t *switch_tc;
  tcp_connection_t *conns __clib_vec_auto_free = 0;
  transport_endpt_attr_t attr = {
    .type = TRANSPORT_ENDPT_ATTR_CC_ALGO,
    .cc_algo = TCP_CC_BBR,
  };
  tcp_ack_ctx_t ac = {};
  bbr_data_t bd = {};
  u64 expected_rate;
  int switch_rv;
  u32 i;
  u16 multiplier;
  u8 *state __clib_vec_auto_free = 0, switch_rejected, no_sack_rejected, bbr_selected,
	    bbr_min_burst;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  tcp_test_set_time (thread_index, 1);
  if (tcp_test_bbr_edges (thread_index))
    return 1;
  if (tcp_test_bbr_probe_cycles (thread_index) || tcp_test_bbr_startup_loss (thread_index) ||
      tcp_test_bbr_probe_rtt_startup (thread_index))
    return 1;

  /* The model quantum is independent of the transport pacer's burst size. */
  tcp_test_set_time (thread_index, 1);
  tcp_test_bbr_init (tc, thread_index, 536, 0.1);
  TCP_TEST (tcp_rack_enabled (tc) && tc->bt && transport_connection_is_tx_paced (&tc->connection),
	    "bbr enables rack and byte tracking and requests pacing");
  expected_rate = (u64) (2.77 * tc->cwnd / 0.1);
  TCP_TEST (tc->cc_algo->get_pacing_rate (tc) == expected_rate,
	    "bbr initial pacing rate does not apply steady-state margin (%llu)", expected_rate);
  TCP_TEST (bbr_send_quantum (tc, expected_rate) == 2 * tc->snd_mss,
	    "bbr send quantum respects small MSS (%u)", bbr_send_quantum (tc, expected_rate));
  tcp_test_bbr_cleanup (tc);

  /* Refresh the cached quantum when the effective MSS changes without a
   * pacing-rate change. Start from a 4 segment initial window. */
  multiplier = tcp_cfg.initial_cwnd_multiplier;
  tcp_cfg.initial_cwnd_multiplier = 4;
  tcp_test_bbr_init (tc, thread_index, 1000, 10.0);
  tcp_cfg.initial_cwnd_multiplier = multiplier;
  tc->snd_mss = 2000;
  ac.acked_and_sacked = 2000;
  tc->cc_algo->rcv_ack (tc, &ac);
  tc->cc_algo->rcv_ack (tc, &ac);
  tc->cc_algo->rcv_ack (tc, &ac);
  TCP_TEST (tc->cwnd == 6 * tc->snd_mss, "bbr refreshes quantum after mss change (%u)", tc->cwnd);
  clib_memset (&ac, 0, sizeof (ac));
  tcp_test_bbr_cleanup (tc);

  /* A repaired tail loss must reach BBR even though it bypasses the normal
   * ACK callback. */
  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  tcp_loss_tlp_recovery (tc, &ac);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (strstr ((char *) state, "loss 0/1") != 0, "bbr records tlp recovery: %s", state);
  vec_free (state);
  tcp_test_bbr_cleanup (tc);

  /* Keep the baseline allowance at low rates, grow it with the paced byte
   * rate, and bound the high-rate allowance. */
  TCP_TEST (bbr_offload_budget (BBR_SEND_QUANTUM_MAX, 1250000000.0) == 3 * BBR_SEND_QUANTUM_MAX,
	    "bbr low-rate offload budget uses three quanta");
  TCP_TEST (bbr_offload_budget (BBR_SEND_QUANTUM_MAX, 5000000000.0) == 10 * BBR_SEND_QUANTUM_MAX,
	    "bbr offload budget grows with pacing rate");
  TCP_TEST (bbr_offload_budget (BBR_SEND_QUANTUM_MAX, 12500000000.0) == 16 * BBR_SEND_QUANTUM_MAX,
	    "bbr high-rate offload budget is bounded");

  bd.bw_hi[0] = 1000.0;
  bbr_advance_max_bw_filter (&bd);
  TCP_TEST (bd.bw_hi[0] == 1000.0, "bbr retains max bw across an empty filter window");

  /* VPP initializes CC before measuring the handshake RTT. Once that sample
   * arrives, replace BBR's nominal 1 ms rate with the real smoothed RTT. */
  clib_memset (tc, 0, sizeof (*tc));
  tc->c_thread_index = thread_index;
  tc->snd_mss = 1000;
  tc->snd_wnd = tc->tx_fifo_size = 1 << 30;
  tc->mrtt_us = (u32) ~0;
  tc->srtt = 0.1 / TCP_TICK;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_BBR);
  tc->cc_algo->init (tc);
  tc->mrtt_us = 0.1;
  expected_rate = (u64) (2.77 * tc->cwnd / 0.1);
  TCP_TEST (tc->cc_algo->get_pacing_rate (tc) == expected_rate,
	    "bbr refreshes initial pacing rate from handshake SRTT (%llu)", expected_rate);
  tcp_test_bbr_cleanup (tc);

  /* BBR's propagation-delay filter consumes the raw delivery-rate sample,
   * not TCP's independently smoothed RTT estimate. */
  tcp_test_set_time (thread_index, 2);
  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  ac.bytes_acked = ac.acked_and_sacked = ac.delivered = 1000;
  ac.interval_time = ac.rtt_time = 0.01;
  tc->delivered = 1000;
  tc->cc_algo->rcv_ack (tc, &ac);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (strstr ((char *) state, "min_rtt 10.000ms") != 0, "bbr min_rtt uses raw RTT sample: %s",
	    state);
  vec_free (state);
  tcp_test_bbr_cleanup (tc);

  /* A later valid ACK can show growth after a slow round-start ACK. */
  tcp_test_set_time (thread_index, 20);
  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  scoreboard_init (&tc->sack_sb);
  tc->cwnd = 100000;
  tc->app_limited = 0;
  tcp_bt_track_tx (tc, 10000);
  tc->snd_nxt += 10000;
  tcp_test_set_time (thread_index, 20.010);
  tcp_bt_track_tx (tc, 5000);
  tc->snd_nxt += 5000;
  tcp_test_set_time (thread_index, 20.100);
  clib_memset (&ac, 0, sizeof (ac));
  tcp_ack_handle_feedback (tc, tc->snd_una + 10000, &ac);
  tc->snd_una += 10000;
  tc->cc_algo->rcv_ack (tc, &ac);

  tcp_test_set_time (thread_index, 20.105);
  tcp_bt_track_tx (tc, 1000);
  tc->snd_nxt += 1000;
  tcp_test_set_time (thread_index, 20.106);
  tcp_bt_track_tx (tc, 20000);
  tc->snd_nxt += 20000;
  tcp_test_set_time (thread_index, 20.110);
  clib_memset (&ac, 0, sizeof (ac));
  tcp_ack_handle_feedback (tc, tc->snd_una + 5000, &ac);
  tc->snd_una += 5000;
  tc->cc_algo->rcv_ack (tc, &ac);

  tcp_test_set_time (thread_index, 20.210);
  clib_memset (&ac, 0, sizeof (ac));
  tcp_ack_handle_feedback (tc, tc->snd_una + 1000, &ac);
  tc->snd_una += 1000;
  tc->cc_algo->rcv_ack (tc, &ac);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (ac.interval_time >= 0.1 && strstr ((char *) state, "full_bw_count 1") != 0,
	    "bbr counts a slow round-start ACK: %s", state);
  vec_free (state);

  tcp_test_set_time (thread_index, 20.220);
  clib_memset (&ac, 0, sizeof (ac));
  tcp_ack_handle_feedback (tc, tc->snd_una + 20000, &ac);
  tc->snd_una += 20000;
  tc->cc_algo->rcv_ack (tc, &ac);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (ac.delivered == 26000 && ac.interval_time >= 0.1 &&
	      !(ac.flags & TCP_BTS_IS_APP_LIMITED) && strstr ((char *) state, "state 0/") != 0 &&
	      strstr ((char *) state, "full_bw_count 0") != 0,
	    "bbr accepts later byte-tracker growth: %s", state);
  vec_free (state);
  tcp_test_bbr_cleanup (tc);

  /* Three round-start ACKs without growth still end STARTUP. */
  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  for (i = 0; i < 4; i++)
    {
      clib_memset (&ac, 0, sizeof (ac));
      ac.acked_and_sacked = ac.delivered = 10000;
      ac.interval_time = ac.rtt_time = 0.1;
      ac.prior_delivered = tc->delivered;
      tc->delivered += ac.delivered;
      tc->cc_algo->rcv_ack (tc, &ac);
    }
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (strstr ((char *) state, "state 0/") == 0 &&
	      strstr ((char *) state, "full_bw_count 3") != 0,
	    "bbr exits startup after three plateau rounds: %s", state);
  vec_free (state);
  tcp_test_bbr_cleanup (tc);

  /* Restarting an idle ProbeRTT flow must not start its dwell timer. The next
   * ACK starts the timer after the pipe is drained, so ProbeRTT remains active. */
  tcp_test_set_time (thread_index, 3);
  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  tc->snd_nxt = 20000;
  clib_memset (&ac, 0, sizeof (ac));
  ac.bytes_acked = ac.acked_and_sacked = ac.delivered = 1000;
  ac.interval_time = ac.rtt_time = 0.01;
  tc->delivered = 1000;
  tcp_test_set_time (thread_index, 9);
  tc->cc_algo->rcv_ack (tc, &ac);
  tc->snd_una = tc->snd_nxt;
  tc->app_limited = 1;
  tcp_test_set_time (thread_index, 9.1);
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  ac.prior_delivered = 1000;
  tc->delivered = 2000;
  tcp_test_set_time (thread_index, 9.4);
  tc->cc_algo->rcv_ack (tc, &ac);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (strstr ((char *) state, "state 3/") != 0,
	    "bbr idle restart does not start ProbeRTT dwell: %s", state);
  vec_free (state);
  tcp_test_bbr_cleanup (tc);

  /* The first loss snapshots state before ACK-side model adaptation. Recovery
   * entry after that ACK must not replace it with an already-reduced cwnd. */
  tcp_test_set_time (thread_index, 10);
  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  tc->cwnd = 20000;
  tc->lost = 1000;
  tc->cc_algo->rcv_cong_ack (tc, TCP_CC_DUPACK, &(tcp_ack_ctx_t) {});
  tc->cwnd = 5000;
  tcp_fastrecovery_on (tc);
  tc->cc_algo->congestion (tc);
  tc->cwnd = 1000;
  tc->cc_algo->undo_recovery (tc);
  TCP_TEST (tc->cwnd == 20000, "bbr recovery retains pre-loss cwnd (%u)", tc->cwnd);
  tcp_test_bbr_cleanup (tc);

  /* Count a loss-marking ACK as one event regardless of how many byte-tracker
   * samples or bytes were marked lost while processing it. */
  tcp_test_set_time (thread_index, 11);
  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  for (i = 0; i < 64; i++)
    {
      tcp_cc_loss_sample_t loss_sample = {
	.tx_in_flight = 64000,
	.tx_lost = tc->lost,
	.bytes = 1000,
      };

      tc->lost += loss_sample.bytes;
      tc->cc_algo->lost_sample (tc, &loss_sample);
    }
  clib_memset (&ac, 0, sizeof (ac));
  ac.last_lost = 64000;
  tc->cc_algo->rcv_ack (tc, &ac);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (strstr ((char *) state, "loss 1/1") != 0, "bbr counts one loss event per ACK: %s",
	    state);
  vec_free (state);

  clib_memset (&ac, 0, sizeof (ac));
  tc->cc_algo->rcv_ack (tc, &ac);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (strstr ((char *) state, "loss 1/1") != 0,
	    "bbr does not recount loss on a later ACK: %s", state);
  vec_free (state);

  tc->lost += 1000;
  ac.last_lost = 1000;
  tc->cc_algo->rcv_ack (tc, &ac);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (strstr ((char *) state, "loss 2/1") != 0,
	    "bbr counts loss on a separate ACK as another event: %s", state);
  vec_free (state);
  tcp_test_bbr_cleanup (tc);

  /* A cumulative ACK can enter recovery without an ACK callback to CC. The
   * recovery callback must consume the pending event without counting each
   * byte-tracker loss sample separately. */
  tcp_test_bbr_init (tc, thread_index, 1000, 0.1);
  for (i = 0; i < 8; i++)
    {
      tcp_cc_loss_sample_t loss_sample = {
	.tx_in_flight = 8000,
	.tx_lost = tc->lost,
	.bytes = 1000,
      };

      tc->lost += loss_sample.bytes;
      tc->cc_algo->lost_sample (tc, &loss_sample);
    }
  tcp_fastrecovery_on (tc);
  tc->cc_algo->congestion (tc);
  state = format (0, "%U%c", tc->cc_algo->format, tc, 0);
  TCP_TEST (strstr ((char *) state, "loss 1/1") != 0,
	    "bbr counts one pending loss event on recovery entry: %s", state);
  vec_free (state);
  tcp_test_bbr_cleanup (tc);

  /* Grow the worker-local state pool and verify that an early connection's
   * index remains valid across pool relocation. */
  vec_validate (conns, 127);
  for (i = 0; i < vec_len (conns); i++)
    tcp_test_bbr_init (&conns[i], thread_index, 1000, 0.1);
  expected_rate = (u64) (2.77 * conns[0].cwnd / 0.1);
  TCP_TEST (conns[0].cc_algo->get_pacing_rate (&conns[0]) == expected_rate,
	    "bbr pooled state survives growth (%llu)", expected_rate);
  for (i = 0; i < vec_len (conns); i++)
    tcp_test_bbr_cleanup (&conns[i]);

  switch_tc = tcp_connection_alloc (thread_index);
  switch_tc->snd_mss = 1000;
  /* Larger than snd_mss, as when options shrink the send mss */
  switch_tc->mss = switch_tc->rcv_opts.mss = 1460;
  switch_tc->snd_wnd = switch_tc->tx_fifo_size = 1 << 30;
  switch_tc->mrtt_us = 0.1;
  switch_tc->srtt = 0.1 / TCP_TICK;
  switch_tc->snd_una = 1;
  switch_tc->snd_nxt = 2;
  switch_tc->cc_algo = tcp_cc_algo_get (TCP_CC_CUBIC);
  switch_tc->cc_algo->init (switch_tc);

  switch_rv = transport_connection_attribute (TRANSPORT_PROTO_TCP, switch_tc->c_c_index,
					      thread_index, 0, &attr);
  switch_rejected =
    switch_rv != 0 && switch_tc->cc_algo == tcp_cc_algo_get (TCP_CC_CUBIC) && !switch_tc->bt;

  switch_tc->snd_nxt = switch_tc->snd_una;
  switch_rv = transport_connection_attribute (TRANSPORT_PROTO_TCP, switch_tc->c_c_index,
					      thread_index, 0, &attr);
  no_sack_rejected = switch_rv != 0 && switch_tc->cc_algo == tcp_cc_algo_get (TCP_CC_CUBIC) &&
		     !switch_tc->bt && !tcp_rack_enabled (switch_tc) &&
		     !transport_connection_is_tx_paced (&switch_tc->connection);

  switch_tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED;
  switch_rv = transport_connection_attribute (TRANSPORT_PROTO_TCP, switch_tc->c_c_index,
					      thread_index, 0, &attr);
  /* Enabling pacing on the switch keeps bbr's minimum burst of two of the largest segments.
   * Check before calling the rate getter below, which also sets it */
  bbr_min_burst = switch_tc->connection.pacer.min_burst == 2 * 1460;
  bbr_selected =
    switch_rv == 0 && switch_tc->cc_algo == tcp_cc_algo_get (TCP_CC_BBR) &&
    tcp_rack_enabled (switch_tc) && switch_tc->bt &&
    transport_connection_is_tx_paced (&switch_tc->connection) &&
    switch_tc->connection.pacer.bytes_per_sec == switch_tc->cc_algo->get_pacing_rate (switch_tc);

  if (switch_tc->cc_algo->cleanup)
    switch_tc->cc_algo->cleanup (switch_tc);
  if (switch_tc->bt)
    tcp_bt_cleanup (switch_tc);
  tcp_connection_free (switch_tc);

  TCP_TEST (switch_rejected, "cc switch rejects outstanding data");
  TCP_TEST (no_sack_rejected, "bbr rejects connections without sack");
  TCP_TEST (bbr_selected, "bbr enables connection prerequisites");
  TCP_TEST (bbr_min_burst, "bbr pacer minimum is two of the largest segments");

  return 0;
}

/* Build a deterministic CUBIC avoidance epoch through the registered
 * callbacks.  This deliberately avoids depending on cubic_data_t's private
 * layout. */
static void
tcp_test_cubic_init_epoch (tcp_connection_t *tc, clib_thread_index_t thread_index, u32 snd_mss,
			   u32 w_max_segs)
{
  clib_memset (tc, 0, sizeof (*tc));
  tc->c_thread_index = thread_index;
  tc->snd_mss = snd_mss;
  tc->tx_fifo_size = 1 << 30;
  tc->mrtt_us = 0.1;
  tc->srtt = 0.1 / TCP_TICK;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_CUBIC);
  tc->cc_algo->init (tc);

  tc->cwnd = w_max_segs * snd_mss;
  tc->ssthresh = tc->cwnd;
  tc->cc_algo->congestion (tc);
  tc->cc_algo->recovered (tc);
}

/* Compare the congestion-window and accumulator trajectories of two CUBIC
 * avoidance epochs. */
static int
tcp_test_cubic_compare_growth (tcp_connection_t *tc, tcp_connection_t *ref, u32 n_acks)
{
  tcp_ack_ctx_t ac = { .bytes_acked = tc->snd_mss, .acked_and_sacked = tc->snd_mss };
  u32 i;

  for (i = 0; i < n_acks; i++)
    {
      tc->snd_una += ac.bytes_acked;
      ref->snd_una += ac.bytes_acked;
      tc->cwnd_limited_seq = tc->snd_una;
      ref->cwnd_limited_seq = ref->snd_una;
      tc->cc_algo->rcv_ack (tc, &ac);
      ref->cc_algo->rcv_ack (ref, &ac);
      if (tc->cwnd != ref->cwnd || tc->cwnd_acc_bytes != ref->cwnd_acc_bytes)
	{
	  fformat (stderr,
		   "FAIL:%d: cubic growth diverged at ack %u: cwnd %u expected %u, "
		   "accumulator %u expected %u\n",
		   __LINE__, i, tc->cwnd, ref->cwnd, tc->cwnd_acc_bytes, ref->cwnd_acc_bytes);
	  return 1;
	}
    }
  return 0;
}

static int
tcp_test_cwnd_limited_marking (void)
{
  const u32 snd_mss = 1000, cwnd = 10 * snd_mss;
  tcp_connection_t _tc, *tc = &_tc;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_mss = snd_mss;
  tc->snd_una = 100 * snd_mss;
  tc->cwnd = cwnd;
  tc->ssthresh = 2 * cwnd;
  tc->cwnd_limited_seq = tc->snd_una;

  /* A smaller receive window, not cwnd, limits this flight even when slow
   * start's half-window usage threshold is exceeded. */
  tc->snd_wnd = 3 * cwnd / 4;
  tc->snd_nxt = tc->snd_una + tc->snd_wnd;
  tcp_cc_update_cwnd_limited (tc, tc->snd_wnd);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "rwnd-limited flight is not marked cwnd-limited");

  /* A full congestion window is positive evidence of cwnd limitation. */
  tc->snd_wnd = cwnd;
  tc->snd_nxt = tc->snd_una + cwnd;
  tcp_cc_update_cwnd_limited (tc, cwnd);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_nxt), "full flight is marked cwnd-limited");

  /* Exactly half of cwnd does not satisfy the strict slow-start usage
   * threshold. */
  tc->cwnd_limited_seq = tc->snd_una;
  tc->snd_nxt = tc->snd_una + cwnd / 2;
  tcp_cc_update_cwnd_limited (tc, cwnd / 2);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "half-window slow-start flight is not eligible for growth");

  /* More than half of cwnd validates standard slow-start growth. */
  tc->snd_nxt++;
  tcp_cc_update_cwnd_limited (tc, cwnd / 2 + 1);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_nxt),
	    "over-half-window slow-start flight is eligible for growth");

  /* The half-window heuristic applies only during slow start. */
  tc->ssthresh = cwnd / 2;

  /* Headroom with no unsent data is application limited. */
  tc->cwnd_limited_seq = tc->snd_una;
  tc->snd_nxt = tc->snd_una + cwnd - 2 * snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd - 2 * snd_mss);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "application-limited flight is not marked cwnd-limited");

  /* More queued data, but not enough to fill cwnd, is still application
   * limited. */
  tcp_cc_update_cwnd_limited (tc, cwnd - snd_mss);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "short queued flight is not marked cwnd-limited");

  /* Enough data to fill cwnd does not make a short flight cwnd-limited: the
   * cpu or output scheduling, not cwnd, ended the burst. A sender that cannot
   * keep up with cwnd does not grow it */
  tcp_cc_update_cwnd_limited (tc, cwnd);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "backlogged flight short of cwnd is not marked cwnd-limited");
  tc->snd_nxt = tc->snd_una + cwnd / 4;
  tcp_cc_update_cwnd_limited (tc, 40 * cwnd);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "sender with a full fifo and a short flight is not marked cwnd-limited");

  /* Nor if the pacer holds the data back */
  tc->connection.flags |= TRANSPORT_CONNECTION_F_IS_TX_PACED;
  tcp_cc_update_cwnd_limited (tc, 40 * cwnd);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "paced flight short of cwnd is not marked cwnd-limited");
  tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  tc->snd_nxt = tc->snd_una + cwnd - 2 * snd_mss;

  /* Sub-MSS headroom cannot be used for another full segment. If the receive
   * window has no room for one either, it limits the sender as much as cwnd */
  tc->cwnd_limited_seq = tc->snd_una;
  tc->snd_nxt = tc->snd_una + cwnd - snd_mss / 2;
  tcp_cc_update_cwnd_limited (tc, cwnd - snd_mss / 2 + 1);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "queued flight with sub-mss headroom in cwnd and the receive window is not marked "
	    "cwnd-limited");
  tc->snd_wnd = cwnd + snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd - snd_mss / 2 + 1);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_nxt),
	    "queued flight with sub-mss headroom is marked cwnd-limited");
  tc->snd_wnd = cwnd;

  /* With sack, the flight is the pipe. Sacked bytes do not use cwnd, so a
   * flight that spans cwnd, partly sacked, is application limited if nothing
   * is left to send */
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->cwnd_limited_seq = tc->snd_una;
  tc->snd_nxt = tc->snd_una + cwnd;
  tc->sack_sb.sacked_bytes = 4 * snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "partly sacked flight with nothing left to send is not marked cwnd-limited");

  /* Sacked bytes still use the receive window, so data queued past it cannot
   * refill the pipe */
  tcp_cc_update_cwnd_limited (tc, cwnd + 4 * snd_mss);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "partly sacked flight with the receive window full is not marked cwnd-limited");

  /* With room in the receive window, data to refill the pipe is not enough,
   * the refill must be sent */
  tc->snd_wnd = cwnd + 4 * snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd + 4 * snd_mss);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "partly sacked flight with data to refill the pipe is not marked cwnd-limited");
  tc->snd_nxt += 4 * snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd + 4 * snd_mss);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_nxt),
	    "partly sacked flight refilled to cwnd is marked cwnd-limited");
  tc->snd_nxt -= 4 * snd_mss;

  /* Sub-MSS cwnd headroom and less queued than it, with less than a segment
   * of receive window room left: the window, not cwnd, stops the next segment */
  tc->cwnd_limited_seq = tc->snd_una;
  tc->snd_nxt = tc->snd_una + cwnd + snd_mss / 2;
  tc->snd_wnd = cwnd + 7 * snd_mss / 10;
  tc->sack_sb.sacked_bytes = snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd + 8 * snd_mss / 10);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "sub-mss headroom with a sub-mss receive window room is not marked cwnd-limited");
  tc->snd_wnd = cwnd + 2 * snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd + 8 * snd_mss / 10);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_nxt),
	    "sub-mss headroom with receive window room for a segment is marked cwnd-limited");
  tc->snd_nxt = tc->snd_una + cwnd;
  tc->snd_wnd = cwnd;

  /* Lost bytes do not use cwnd either, their retransmissions do */
  tc->cwnd_limited_seq = tc->snd_una;
  tc->sack_sb.sacked_bytes = 0;
  tc->sack_sb.lost_bytes = 2 * snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
	    "flight with lost bytes not resent is not marked cwnd-limited");
  tc->snd_rxt_bytes = 2 * snd_mss;
  tcp_cc_update_cwnd_limited (tc, cwnd);
  TCP_TEST ((tc->cwnd_limited_seq == tc->snd_nxt),
	    "flight whose retransmissions fill the pipe is marked cwnd-limited");
  clib_memset (&tc->sack_sb, 0, sizeof (tc->sack_sb));
  tc->snd_rxt_bytes = 0;
  tc->rcv_opts.flags = 0;

  /* An ACK that starts before the marker covers data from a cwnd-limited
   * flight even if it cumulatively acknowledges data beyond the marker. */
  {
    tcp_ack_ctx_t ac = { .bytes_acked = 3 * snd_mss };

    tc->snd_una = 200 * snd_mss;
    tc->cwnd_limited_seq = tc->snd_una - 2 * snd_mss;
    TCP_TEST (tcp_cc_is_cwnd_limited (tc, &ac), "cumulative ACK crossing marker is cwnd-limited");

    ac.bytes_acked = snd_mss;
    TCP_TEST (!tcp_cc_is_cwnd_limited (tc, &ac),
	      "cumulative ACK starting past marker is not cwnd-limited");
  }

  return 0;
}

static int
tcp_test_cwnd_limited_growth (void)
{
  const tcp_cc_algorithm_type_e cc_types[] = { TCP_CC_NEWRENO, TCP_CC_CUBIC };
  const char *cc_names[] = { "newreno", "cubic" };
  const u32 snd_mss = 1000, initial_cwnd = 10 * snd_mss, n_app_limited_acks = 128;
  tcp_ack_ctx_t ac = { .bytes_acked = snd_mss, .acked_and_sacked = snd_mss };
  tcp_connection_t _tc, *tc = &_tc;
  u32 i, j;

  for (i = 0; i < ARRAY_LEN (cc_types); i++)
    {
      clib_memset (tc, 0, sizeof (*tc));
      tc->cc_algo = tcp_cc_algo_get (cc_types[i]);
      tc->snd_mss = snd_mss;
      tc->snd_una = 2 * snd_mss;
      tc->cwnd = initial_cwnd;
      tc->ssthresh = 1 << 30;
      tc->tx_fifo_size = 1 << 30;

      /* None of these ACKs cover data from a cwnd-limited flight. */
      tc->cwnd_limited_seq = tc->snd_una - ac.bytes_acked;
      for (j = 0; j < n_app_limited_acks; j++)
	{
	  tc->cc_algo->rcv_ack (tc, &ac);
	  tc->snd_una += ac.bytes_acked;
	}
      TCP_TEST ((tc->cwnd == initial_cwnd), "%s does not grow over %u app-limited ACKs",
		cc_names[i], n_app_limited_acks);

      /* Extending the marker through the ACK permits normal slow-start
       * growth. */
      tc->cwnd_limited_seq = tc->snd_una;
      tc->cc_algo->rcv_ack (tc, &ac);
      TCP_TEST ((tc->cwnd == initial_cwnd + snd_mss), "%s grows when cwnd-limited", cc_names[i]);

      /* Once cumulative ACKs pass the marker, growth stops again. */
      tc->snd_una += ac.bytes_acked;
      tc->cc_algo->rcv_ack (tc, &ac);
      TCP_TEST ((tc->cwnd == initial_cwnd + snd_mss), "%s expires cwnd-limited marker",
		cc_names[i]);

      /* The next send-side update ages the expired marker. */
      tc->snd_wnd = 0;
      tc->snd_nxt = tc->snd_una;
      tcp_cc_update_cwnd_limited (tc, 0);
      TCP_TEST ((tc->cwnd_limited_seq == tc->snd_una),
		"%s ages expired cwnd-limited marker on send", cc_names[i]);
    }

  return 0;
}

static void
tcp_test_cubic_hystart_init (tcp_connection_t *tc, clib_thread_index_t thread_index, u32 snd_mss)
{
  clib_memset (tc, 0, sizeof (*tc));
  tc->c_thread_index = thread_index;
  tc->snd_mss = snd_mss;
  tc->snd_una = snd_mss;
  tc->snd_nxt = 11 * snd_mss;
  tc->tx_fifo_size = 1 << 30;
  tc->mrtt_us = 0.01;
  tc->srtt = 0.01 / TCP_TICK;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_CUBIC);
  tc->cc_algo->init (tc);
}

static void
tcp_test_cubic_hystart_ack (tcp_connection_t *tc, u32 ack, u32 snd_nxt, u32 bytes_acked,
			    f64 rtt_time)
{
  tcp_ack_ctx_t ac = {
    .bytes_acked = bytes_acked,
    .acked_and_sacked = bytes_acked,
    .rtt_time = rtt_time,
  };

  tc->snd_una = ack;
  tc->snd_nxt = snd_nxt;
  tc->cwnd_limited_seq = ack;
  tc->cc_algo->rcv_ack (tc, &ac);
}

/* 10 ms baseline round, then eight 20 ms samples */
static u32
tcp_test_cubic_hystart_enter_css (tcp_connection_t *tc, u32 snd_mss)
{
  u32 ack = tc->snd_una;
  u32 first_round_end = tc->snd_nxt;
  u32 next_round_end = first_round_end + 29 * snd_mss;
  u32 i;

  /* Baseline samples before the round boundary */
  for (i = 0; i < 9; i++)
    {
      ack += snd_mss;
      tcp_test_cubic_hystart_ack (tc, ack, first_round_end, snd_mss, 0.010);
    }

  /* Boundary ack is the new round's first sample */
  ack += snd_mss;
  tcp_test_cubic_hystart_ack (tc, ack, next_round_end, snd_mss, 0.020);
  for (i = 1; i < 8; i++)
    {
      ack += snd_mss;
      tcp_test_cubic_hystart_ack (tc, ack, next_round_end, snd_mss, 0.020);
    }

  return ack;
}

/* Drain and refill counts as one CSS round */
static int
tcp_test_cubic_hystart_drained_rounds (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000;
  const struct
  {
    u32 seq_offset;
    u8 ack_each_segment;
    const char *name;
  } cases[] = {
    { 0, 1, "per-segment ACKs" },
    { 0, 0, "one cumulative ACK" },
    { ~0U - 29999, 1, "sequence wrap" },
  };
  tcp_connection_t _tc, *tc = &_tc;
  u32 ack, round_end, bytes_acked, i, round;

  tcp_test_set_time (thread_index, 1);
  for (i = 0; i < ARRAY_LEN (cases); i++)
    {
      tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
      if (cases[i].seq_offset)
	{
	  tc->snd_una += cases[i].seq_offset;
	  tc->snd_nxt += cases[i].seq_offset;
	  tc->cc_algo->init (tc);
	}
      tc->connection.flags |= TRANSPORT_CONNECTION_F_IS_TX_PACED;
      ack = tcp_test_cubic_hystart_enter_css (tc, snd_mss);
      round_end = tc->snd_nxt;

      for (round = 1; round <= 5; round++)
	{
	  while (seq_lt (ack, round_end))
	    {
	      bytes_acked = cases[i].ack_each_segment ? snd_mss : round_end - ack;
	      ack += bytes_acked;
	      tcp_test_cubic_hystart_ack (tc, ack, round_end, bytes_acked, 0.020);
	    }
	  if (round < 5)
	    {
	      TCP_TEST ((tcp_in_slowstart (tc)), "CSS remains after drained round %u (%s)", round,
			cases[i].name);
	      round_end += (tc->cwnd / snd_mss) * snd_mss;
	    }
	  else
	    TCP_TEST ((tc->ssthresh == tc->cwnd), "CSS exits after five drained rounds (%s)",
		      cases[i].name);
	}
    }

  return 0;
}

static void
tcp_test_cubic_config (char *cfg)
{
  unformat_input_t input;

  unformat_init_string (&input, cfg, strlen (cfg));
  tcp_cc_algo_get (TCP_CC_CUBIC)->unformat_cfg (&input);
  unformat_free (&input);
}

static int
tcp_test_cubic_hystart (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000;
  tcp_connection_t _tc, *tc = &_tc;
  u32 ack, before, initial_cwnd, initial_ssthresh, i;
  u64 pacing_rate;

  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  TCP_TEST ((tcp_cc_get_pacing_rate (tc) == (u64) (2.0 * tc->cwnd / 0.010)),
	    "HyStart++ standard slow start paces at 2x");
  ack = tcp_test_cubic_hystart_enter_css (tc, snd_mss);
  TCP_TEST ((tcp_cc_get_pacing_rate (tc) == (u64) (1.25 * tc->cwnd / 0.010)),
	    "CSS paces at 1.25x despite the high ssthresh");
  initial_ssthresh = tc->ssthresh;
  tc->ssthresh = tc->cwnd;
  pacing_rate = tcp_cc_get_pacing_rate (tc);
  tc->ssthresh = initial_ssthresh;
  TCP_TEST ((pacing_rate == (u64) (TCP_PACING_GAIN * tc->cwnd / 0.010)),
	    "CSS uses the avoidance pacing gain once cwnd reaches ssthresh");

  /* CSS grows at a quarter of the slow start rate */
  before = tc->cwnd;
  ack += snd_mss;
  tcp_test_cubic_hystart_ack (tc, ack, 40 * snd_mss, snd_mss, 0.020);
  TCP_TEST ((tc->cwnd == before + snd_mss / 4), "HyStart++ enters conservative slow start");

  /* Lower rtt in the next round resumes slow start */
  ack = 40 * snd_mss;
  tcp_test_cubic_hystart_ack (tc, ack, 80 * snd_mss, snd_mss, 0.010);
  for (i = 1; i < 8; i++)
    {
      ack += snd_mss;
      tcp_test_cubic_hystart_ack (tc, ack, 80 * snd_mss, snd_mss, 0.010);
    }
  before = tc->cwnd;
  ack += snd_mss;
  tcp_test_cubic_hystart_ack (tc, ack, 80 * snd_mss, snd_mss, 0.010);
  TCP_TEST ((tc->cwnd == before + snd_mss), "HyStart++ resumes standard slow start");
  TCP_TEST ((tcp_cc_get_pacing_rate (tc) == (u64) (2.0 * tc->cwnd / 0.010)),
	    "HyStart++ restores 2x pacing after a transient delay increase");

  /* Five inflated CSS rounds exit to avoidance, cwnd is rounded */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  ack = tcp_test_cubic_hystart_enter_css (tc, snd_mss);
  tcp_test_cubic_hystart_ack (tc, ack + snd_mss, 40 * snd_mss, snd_mss, 0.020);
  for (i = 0; i < 5; i++)
    {
      ack = (40 + i * 40) * snd_mss;
      tcp_test_cubic_hystart_ack (tc, ack, ack + 40 * snd_mss, snd_mss, 0.020);
    }
  TCP_TEST ((tc->ssthresh == tc->cwnd), "HyStart++ exits CSS after five rounds");
  TCP_TEST ((tc->cwnd % snd_mss == 0), "lossless HyStart++ exit rounds cwnd to segments");
  TCP_TEST ((tcp_cc_get_pacing_rate (tc) == (u64) (TCP_PACING_GAIN * tc->cwnd / 0.010)),
	    "HyStart++ exit restores the avoidance pacing gain");

  /* NewReno paces at the same gain */
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  TCP_TEST ((tcp_cc_get_pacing_rate (tc) == (u64) (TCP_PACING_GAIN * tc->cwnd / 0.010)),
	    "newreno paces at the avoidance pacing gain");
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_CUBIC);

  /* Unpaced growth capped at 8 mss per ack */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  before = tc->cwnd;
  tcp_test_cubic_hystart_ack (tc, 2 * snd_mss, 40 * snd_mss, 16 * snd_mss, 0.010);
  TCP_TEST ((tc->cwnd == before + 8 * snd_mss), "HyStart++ caps unpaced ACK growth");

  /* Paced growth is not capped */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  tc->connection.flags |= TRANSPORT_CONNECTION_F_IS_TX_PACED;
  before = tc->cwnd;
  tcp_test_cubic_hystart_ack (tc, 2 * snd_mss, 40 * snd_mss, 16 * snd_mss, 0.010);
  TCP_TEST ((tc->cwnd == before + 16 * snd_mss), "HyStart++ preserves paced ACK growth");

  /* FIFO limited acks do not grow cwnd but are sampled */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  before = tc->cwnd;
  tc->tx_fifo_size = before;
  ack = tcp_test_cubic_hystart_enter_css (tc, snd_mss);
  TCP_TEST ((tc->cwnd == before), "HyStart++ respects FIFO ceiling in standard slow start");
  tcp_test_cubic_hystart_ack (tc, ack + snd_mss, 40 * snd_mss, snd_mss, 0.020);
  TCP_TEST ((tc->cwnd == before), "HyStart++ respects FIFO ceiling in conservative slow start");
  tc->tx_fifo_size *= 2;
  tcp_test_cubic_hystart_ack (tc, ack + 2 * snd_mss, 40 * snd_mss, snd_mss, 0.020);
  TCP_TEST ((tc->cwnd == before + snd_mss / 4), "FIFO-limited RTT samples still trigger CSS");

  /* Undo restores HyStart++, only it caps unpaced growth */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  initial_cwnd = tc->cwnd;
  initial_ssthresh = tc->ssthresh;
  tc->cc_algo->congestion (tc);
  tc->cwnd = initial_cwnd;
  tc->ssthresh = initial_ssthresh;
  tc->cc_algo->undo_recovery (tc);
  tcp_test_cubic_hystart_ack (tc, 2 * snd_mss, 40 * snd_mss, 16 * snd_mss, 0.010);
  TCP_TEST ((tc->cwnd == initial_cwnd + 8 * snd_mss), "spurious loss restores HyStart++");

  /* Undo restores CSS, which can still resume slow start */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  ack = tcp_test_cubic_hystart_enter_css (tc, snd_mss);
  initial_cwnd = tc->cwnd;
  initial_ssthresh = tc->ssthresh;
  tc->cc_algo->congestion (tc);
  tc->cwnd = initial_cwnd;
  tc->ssthresh = initial_ssthresh;
  tc->cc_algo->undo_recovery (tc);
  ack += snd_mss;
  tcp_test_cubic_hystart_ack (tc, ack, 40 * snd_mss, snd_mss, 0.010);
  TCP_TEST ((tc->cwnd == initial_cwnd + snd_mss / 4), "spurious loss in CSS restores CSS");
  for (i = 1; i < 8; i++)
    {
      ack += snd_mss;
      tcp_test_cubic_hystart_ack (tc, ack, 40 * snd_mss, snd_mss, 0.010);
    }
  before = tc->cwnd;
  ack += snd_mss;
  tcp_test_cubic_hystart_ack (tc, ack, 40 * snd_mss, snd_mss, 0.010);
  TCP_TEST ((tc->cwnd == before + snd_mss), "restored CSS resumes slow start on lower RTT");

  /* CSS rounds before undo still count */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  tcp_test_cubic_hystart_enter_css (tc, snd_mss);
  for (i = 0; i < 3; i++)
    {
      ack = (40 + i * 40) * snd_mss;
      tcp_test_cubic_hystart_ack (tc, ack, ack + 40 * snd_mss, snd_mss, 0.020);
    }
  initial_cwnd = tc->cwnd;
  initial_ssthresh = tc->ssthresh;
  tc->cc_algo->congestion (tc);
  tc->cwnd = initial_cwnd;
  tc->ssthresh = initial_ssthresh;
  tc->cc_algo->undo_recovery (tc);
  for (i = 3; i < 5; i++)
    {
      ack = (40 + i * 40) * snd_mss;
      tcp_test_cubic_hystart_ack (tc, ack, ack + 40 * snd_mss, snd_mss, 0.020);
    }
  TCP_TEST ((tc->ssthresh == tc->cwnd), "CSS rounds before a spurious loss still count");

  /* Under N_RTT_SAMPLE samples per round, e.g., no timestamps, no CSS */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  tcp_test_cubic_hystart_ack (tc, 2 * snd_mss, 11 * snd_mss, snd_mss, 0.010);
  tcp_test_cubic_hystart_ack (tc, 11 * snd_mss, 40 * snd_mss, snd_mss, 0.020);
  before = tc->cwnd;
  tcp_test_cubic_hystart_ack (tc, 12 * snd_mss, 40 * snd_mss, snd_mss, 0.020);
  TCP_TEST ((tc->cwnd == before + snd_mss), "HyStart++ needs N_RTT_SAMPLE samples per round");

  /* Without CSS, a delay increase exits slow start */
  tcp_test_cubic_config ("no-hystart-css");
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  ack = tcp_test_cubic_hystart_enter_css (tc, snd_mss);
  /* Restore before asserts can return */
  tcp_test_cubic_config ("hystart-css");
  TCP_TEST ((tc->ssthresh == tc->cwnd), "HyStart++ without CSS exits slow start");
  before = tc->cwnd;
  ack += snd_mss;
  tcp_test_cubic_hystart_ack (tc, ack, 40 * snd_mss, snd_mss, 0.020);
  TCP_TEST ((tc->cwnd < before + snd_mss / 4), "HyStart++ without CSS skips CSS growth");

  /* Empty acks after a drain do not end CSS rounds */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  ack = tcp_test_cubic_hystart_enter_css (tc, snd_mss);
  tcp_test_cubic_hystart_ack (tc, 40 * snd_mss, 40 * snd_mss, 40 * snd_mss - ack, 0.020);
  for (i = 0; i < 5; i++)
    tcp_test_cubic_hystart_ack (tc, 40 * snd_mss, 40 * snd_mss, 0, 0);
  TCP_TEST ((tcp_in_slowstart (tc)), "HyStart++ ignores empty ACKs for CSS rounds");

  /* ssthresh exit rounds cwnd, Reno-friendly growth follows */
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  tc->ssthresh = 28 * snd_mss;
  tc->cwnd = tc->ssthresh + snd_mss / 2;
  before = tc->ssthresh;
  ack = tc->snd_una;
  for (u32 rtt = 1; rtt <= 10; rtt++)
    {
      tcp_test_set_time (thread_index, 1 + rtt * 0.010);
      for (i = 0; i < 28; i++)
	{
	  ack += snd_mss;
	  tcp_test_cubic_hystart_ack (tc, ack, ack + tc->cwnd, snd_mss, 0.010);
	}
    }
  TCP_TEST ((tc->cwnd % snd_mss == 0), "ssthresh exit rounds cwnd to segments");
  TCP_TEST ((tc->cwnd > before), "ssthresh exit grows the Reno-friendly window");
  tcp_test_set_time (thread_index, 1);

  return 0;
}

/* RFC 9438 excludes continuously application-limited time from the CUBIC
 * epoch even when the flight never drains and START_TX is not generated. */
static int
tcp_test_cubic_app_limited (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000;
  tcp_ack_ctx_t ac = { .bytes_acked = snd_mss, .acked_and_sacked = snd_mss };
  tcp_connection_t _tc, *tc = &_tc, _ref, *ref = &_ref;
  u32 initial_cwnd;

  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 100);
  initial_cwnd = tc->cwnd;

  /* The ACK at time 2 belongs to a flight that did not exhaust cwnd. */
  tcp_test_set_time (thread_index, 2);
  tc->snd_una = 2 * snd_mss;
  tc->cwnd_limited_seq = tc->snd_una - ac.bytes_acked;
  tc->cc_algo->rcv_ack (tc, &ac);
  TCP_TEST ((tc->cwnd == initial_cwnd), "cubic pauses on an app-limited ACK");

  /* At time 10 the sender becomes cwnd-limited without first draining the
   * flight.  Its frozen one-second epoch must match an epoch started at 9. */
  tcp_test_set_time (thread_index, 9);
  tcp_test_cubic_init_epoch (ref, thread_index, snd_mss, 100);
  tcp_test_set_time (thread_index, 10);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 1) == 0),
	    "cubic excludes a continuous app-limited interval");
  tcp_test_set_time (thread_index, 11);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 64) == 0),
	    "cubic preserves its curve after continuous app limitation");

  /* A paused epoch stays frozen across restarted app-limited flights.  If
   * START_TX resumed it, every short flight would add roughly one RTT. */
  tcp_test_set_time (thread_index, 20);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 100);
  tcp_test_set_time (thread_index, 21);
  tc->snd_una = 2 * snd_mss;
  tc->cwnd_limited_seq = tc->snd_una - ac.bytes_acked;
  tc->cc_algo->rcv_ack (tc, &ac);
  tc->delivered_time = tcp_time_now_us (thread_index);

  tcp_test_set_time (thread_index, 30);
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  tcp_test_set_time (thread_index, 31);
  tc->snd_una += ac.bytes_acked;
  tc->cwnd_limited_seq = tc->snd_una - ac.bytes_acked;
  tc->cc_algo->rcv_ack (tc, &ac);
  tc->delivered_time = tcp_time_now_us (thread_index);

  tcp_test_set_time (thread_index, 40);
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  tcp_test_set_time (thread_index, 41);
  tc->snd_una += ac.bytes_acked;
  tc->cwnd_limited_seq = tc->snd_una - ac.bytes_acked;
  tc->cc_algo->rcv_ack (tc, &ac);
  tc->delivered_time = tcp_time_now_us (thread_index);

  /* When bulk transmission resumes, the first cwnd-limited ACK resumes the
   * original one-second epoch. */
  tcp_test_set_time (thread_index, 50);
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  tcp_test_cubic_init_epoch (ref, thread_index, snd_mss, 100);
  tcp_test_set_time (thread_index, 51);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 1) == 0),
	    "cubic excludes repeated app-limited flights");
  tcp_test_set_time (thread_index, 52);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 64) == 0),
	    "cubic preserves its curve after repeated app limitation");

  return 0;
}

static int
tcp_test_cubic_undo (vlib_main_t *vm)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000, restored_cwnd = 60 * snd_mss;
  const u32 restored_ssthresh = 50 * snd_mss;
  tcp_connection_t _tc, *tc = &_tc, _ref, *ref = &_ref;
  tcp_cc_algorithm_t *cubic = tcp_cc_algo_get (TCP_CC_CUBIC);
  u32 i;

  TCP_TEST ((cubic->undo_recovery != 0), "cubic has undo recovery callback");

  /* Undo after fast recovery reconstructs an avoidance epoch at the restored
   * window and pre-event w_max. */
  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 100);
  clib_memcpy_fast (ref, tc, sizeof (*ref));
  tc->cwnd = restored_cwnd;
  tc->ssthresh = restored_ssthresh;
  tc->cc_algo->congestion (tc);
  tc->cwnd = restored_cwnd;
  tc->ssthresh = restored_ssthresh;

  tcp_test_set_time (thread_index, 2);
  tc->cc_algo->undo_recovery (tc);
  TCP_TEST ((tc->cwnd == restored_cwnd && tc->ssthresh == restored_ssthresh),
	    "cubic fast undo leaves restored generic state unchanged");
  ref->ssthresh = restored_cwnd;
  ref->cc_algo->recovered (ref);
  ref->ssthresh = restored_ssthresh;

  tcp_test_set_time (thread_index, 3);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 96) == 0),
	    "cubic fast recovery undo restores coherent growth");
  TCP_TEST ((tc->cwnd > restored_cwnd), "cubic fast recovery undo resumes growth (%u > %u)",
	    tc->cwnd, restored_cwnd);

  /* Repeated loss notifications in one RTO recovery event retain the entry
   * state needed to reconstruct the epoch on undo. */
  tcp_test_set_time (thread_index, 10);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 100);
  clib_memcpy_fast (ref, tc, sizeof (*ref));
  tc->cwnd = restored_cwnd;
  tc->ssthresh = restored_ssthresh;
  tc->cc_algo->congestion (tc);
  for (i = 0; i < 3; i++)
    tc->cc_algo->loss (tc);
  tc->cwnd = restored_cwnd;
  tc->ssthresh = restored_ssthresh;

  tcp_test_set_time (thread_index, 11);
  tc->cc_algo->undo_recovery (tc);
  TCP_TEST ((tc->cwnd == restored_cwnd && tc->ssthresh == restored_ssthresh),
	    "cubic rto undo leaves restored generic state unchanged");
  ref->ssthresh = restored_cwnd;
  ref->cc_algo->recovered (ref);
  ref->ssthresh = restored_ssthresh;

  tcp_test_set_time (thread_index, 12);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 96) == 0),
	    "cubic rto undo restores coherent growth after repeated loss callbacks");
  TCP_TEST ((tc->cwnd > restored_cwnd), "cubic rto undo resumes growth (%u > %u)", tc->cwnd,
	    restored_cwnd);

  /* A restored window at or above w_max starts a convex epoch with K = 0. */
  tcp_test_set_time (thread_index, 20);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 50);
  clib_memcpy_fast (ref, tc, sizeof (*ref));
  tc->cwnd = restored_cwnd;
  tc->ssthresh = restored_ssthresh;
  tc->cc_algo->congestion (tc);
  tc->cwnd = restored_cwnd;
  tc->ssthresh = restored_ssthresh;

  tcp_test_set_time (thread_index, 21);
  tc->cc_algo->undo_recovery (tc);
  TCP_TEST ((tc->cwnd == restored_cwnd && tc->ssthresh == restored_ssthresh),
	    "cubic K=0 undo leaves restored generic state unchanged");
  ref->ssthresh = restored_ssthresh;
  ref->cc_algo->loss (ref);
  ref->cwnd = restored_cwnd;
  ref->ssthresh = restored_ssthresh;

  tcp_test_set_time (thread_index, 22);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 32) == 0),
	    "cubic undo handles restored window at or above w_max");
  TCP_TEST ((tc->cwnd <= restored_cwnd + snd_mss), "cubic K=0 epoch does not jump cwnd (%u)",
	    tc->cwnd);

  return 0;
}

/* CUBIC shifts its epoch by the local sender's idle interval, recorded when
 * the flight drains.  Receive-side PAWS state advances independently and must
 * not affect that interval. */
static int
tcp_test_cubic_idle (vlib_main_t *vm)
{
  const clib_thread_index_t thread_index = 0;
  tcp_connection_t _tc, *tc = &_tc, _ref, *ref = &_ref;

  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_init_epoch (tc, thread_index, 1000, 100);

  /* The flight drains at time 2 and starts the local sender's idle interval. */
  tcp_test_set_time (thread_index, 2);
  tc->delivered_time = tcp_time_now_us (thread_index);
  tc->tsval_recent_age = tcp_time_tstamp (thread_index);

  /* Receive-side PAWS state may advance while the local sender remains idle.
   * The expected epoch starts at time 9: the original time 1 epoch shifted by
   * the eight time units since the flight drained. */
  tcp_test_set_time (thread_index, 9);
  tc->tsval_recent_age = tcp_time_tstamp (thread_index);
  tcp_test_cubic_init_epoch (ref, thread_index, 1000, 100);

  tcp_test_set_time (thread_index, 10);
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  /* Byte tracking starts a new delivery-rate interval after congestion
   * control consumes the drain time.  That reset must not affect CUBIC. */
  tc->delivered_time = tcp_time_now_us (thread_index);

  tcp_test_set_time (thread_index, 11);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 64) == 0),
	    "cubic sender idle shifts the epoch by the local idle time");

  /* Before the first delivered flight there is no delivery-rate baseline.
   * Starting transmission must begin a fresh epoch at the current time. */
  tcp_test_set_time (thread_index, 20);
  tcp_test_cubic_init_epoch (tc, thread_index, 1000, 100);
  tcp_test_set_time (thread_index, 30);
  tc->cc_algo->event (tc, TCP_CC_EVT_START_TX);
  tcp_test_cubic_init_epoch (ref, thread_index, 1000, 100);
  tcp_test_set_time (thread_index, 31);
  TCP_TEST ((tcp_test_cubic_compare_growth (tc, ref, 32) == 0),
	    "cubic first transmission starts a fresh epoch");
  return 0;
}

/* The Reno-friendly estimate starts from cwnd_epoch (RFC 9438 Sec. 4.3 and 4.8) */
static int
tcp_test_cubic_reno_friendly (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000;
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = { .bytes_acked = snd_mss, .acked_and_sacked = snd_mss };
  u32 before, i, rtt, n_acks;

  /* A cut from 39 segments leaves 27.3. Starting from that unrounded window, the
   * estimate reaches 28 segments within 1.4 RTTs and 28 ACKs grow cwnd. */
  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 39);
  tc->mrtt_us = 0.01;
  tc->srtt = 0.01 / TCP_TICK;
  before = tc->cwnd;
  tcp_test_set_time (thread_index, 1.014);
  for (i = 0; i < 28; i++)
    {
      tc->snd_una += snd_mss;
      tc->snd_nxt = tc->snd_una + tc->cwnd;
      tc->cwnd_limited_seq = tc->snd_una;
      tc->cc_algo->rcv_ack (tc, &ac);
    }
  TCP_TEST ((tc->cwnd > before), "cubic Reno-friendly estimate keeps the unrounded cut window");

  /* After an RTO, the estimate starts from the window at which congestion
   * avoidance resumes, so cwnd grows within a few RTTs. */
  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 40);
  tc->mrtt_us = 0.01;
  tc->srtt = 0.01 / TCP_TICK;
  tc->cc_algo->congestion (tc);
  tc->cc_algo->loss (tc);

  /* Skip the slow start back to ssthresh */
  tc->cwnd = tc->ssthresh;
  before = tc->cwnd;
  for (rtt = 1; rtt <= 10; rtt++)
    {
      tcp_test_set_time (thread_index, 1 + rtt * 0.010);
      n_acks = tc->cwnd / snd_mss;
      for (i = 0; i < n_acks; i++)
	{
	  tc->snd_una += snd_mss;
	  tc->snd_nxt = tc->snd_una + tc->cwnd;
	  tc->cwnd_limited_seq = tc->snd_una;
	  tc->cc_algo->rcv_ack (tc, &ac);
	}
    }
  TCP_TEST ((tc->cwnd > before), "cubic grows the Reno-friendly window after an RTO");
  tcp_test_set_time (thread_index, 1);

  return 0;
}

/* Far into the convex region the curve's target exceeds 1.5 * cwnd, so one
 * round of acks grows cwnd by at most half (RFC 9438 Sec. 4.2), also for
 * windows where snd_mss * cwnd exceeds 32 bits */
static int
tcp_test_cubic_target_clamp (void)
{
  const clib_thread_index_t thread_index = 0;
  const struct
  {
    u32 snd_mss;
    u32 w_max;
  } cases[] = { { 1000, 100 }, { 1460, 4000 } };
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  u32 before, i, j, n_acks;

  for (j = 0; j < ARRAY_LEN (cases); j++)
    {
      tcp_test_set_time (thread_index, 1);
      tcp_test_cubic_init_epoch (tc, thread_index, cases[j].snd_mss, cases[j].w_max);
      ac.bytes_acked = ac.acked_and_sacked = tc->snd_mss;

      /* 1000 rtts in, well past K */
      tcp_test_set_time (thread_index, 101);
      before = tc->cwnd;
      n_acks = tc->cwnd / tc->snd_mss;
      for (i = 0; i < n_acks; i++)
	{
	  tc->snd_una += tc->snd_mss;
	  tc->snd_nxt = tc->snd_una + tc->cwnd;
	  tc->cwnd_limited_seq = tc->snd_una;
	  tc->cc_algo->rcv_ack (tc, &ac);
	}
      TCP_TEST ((tc->cwnd > before && tc->cwnd <= before * 3 / 2 + tc->snd_mss),
		"cubic grows at most 1.5x per round from %u segments of %u (cwnd %u -> %u)",
		cases[j].w_max, cases[j].snd_mss, before, tc->cwnd);
    }
  tcp_test_set_time (thread_index, 1);

  return 0;
}

/* After an rto, the cubic epoch starts when slow start ends, not at the rto,
 * so time spent in slow start does not inflate the first avoidance stage
 * (RFC 9438 Sec. 4.8) */
static int
tcp_test_cubic_rto_epoch (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000;
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = { .bytes_acked = snd_mss, .acked_and_sacked = snd_mss };
  u32 before, i, n_acks;

  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 100);
  tc->cc_algo->congestion (tc);
  tc->cc_algo->loss (tc);

  /* Slow start back to ssthresh takes long, e.g., on a long rtt path */
  tcp_test_set_time (thread_index, 11);
  for (i = 0; i < 100 && tcp_in_slowstart (tc); i++)
    {
      tc->snd_una += snd_mss;
      tc->snd_nxt = tc->snd_una + tc->cwnd;
      tc->cwnd_limited_seq = tc->snd_una;
      tc->cc_algo->rcv_ack (tc, &ac);
    }
  TCP_TEST ((!tcp_in_slowstart (tc)), "cubic slow start after an rto reaches ssthresh");

  /* The first avoidance round starts at the inflection point */
  tcp_test_set_time (thread_index, 11.1);
  before = tc->cwnd;
  n_acks = tc->cwnd / snd_mss;
  for (i = 0; i < n_acks; i++)
    {
      tc->snd_una += snd_mss;
      tc->snd_nxt = tc->snd_una + tc->cwnd;
      tc->cwnd_limited_seq = tc->snd_una;
      tc->cc_algo->rcv_ack (tc, &ac);
    }
  TCP_TEST ((tc->cwnd <= before + 2 * snd_mss),
	    "cubic starts the epoch when avoidance starts after an rto (cwnd %u -> %u)", before,
	    tc->cwnd);
  tcp_test_set_time (thread_index, 1);

  return 0;
}

/* In the Reno-friendly region cubic grows by alpha_cubic per round until cwnd
 * reaches cwnd_prior, the window before the reduction, then by a segment per
 * round (RFC 9438 Sec. 4.3). A short rtt keeps cubic in that region */
static int
tcp_test_cubic_reno_alpha (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000;
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = { .bytes_acked = snd_mss, .acked_and_sacked = snd_mss };
  u32 before, i, round, n_acks, below_prior;

  for (below_prior = 0; below_prior < 2; below_prior++)
    {
      tcp_test_set_time (thread_index, 1);
      tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 100);
      tc->mrtt_us = 0.001;
      tc->srtt = 0.001 / TCP_TICK;
      /* The window before the cut, as loss recovery saves it, or one at or
       * below cwnd, e.g., after a lossless slow start exit */
      tc->prev_cwnd = below_prior ? 100 * snd_mss : tc->cwnd;
      before = tc->cwnd;
      for (round = 1; round <= 10; round++)
	{
	  tcp_test_set_time (thread_index, 1 + round * 0.001);
	  n_acks = tc->cwnd / snd_mss;
	  for (i = 0; i < n_acks; i++)
	    {
	      tc->snd_una += snd_mss;
	      tc->snd_nxt = tc->snd_una + tc->cwnd;
	      tc->cwnd_limited_seq = tc->snd_una;
	      tc->cc_algo->rcv_ack (tc, &ac);
	    }
	}
      if (below_prior)
	{
	  TCP_TEST ((tc->cwnd >= before + 4 * snd_mss && tc->cwnd <= before + 7 * snd_mss),
		    "cubic grows by alpha_cubic per round below cwnd_prior (cwnd %u -> %u)", before,
		    tc->cwnd);
	}
      else
	{
	  TCP_TEST ((tc->cwnd >= before + 9 * snd_mss && tc->cwnd <= before + 11 * snd_mss),
		    "cubic grows by a segment per round above cwnd_prior (cwnd %u -> %u)", before,
		    tc->cwnd);
	}
    }
  tcp_test_set_time (thread_index, 1);

  return 0;
}

/* A spurious congestion undo keeps cwnd_prior, approximated by the restored
 * w_max (RFC 9438 Sec. 4.9.2), init sets it to cwnd and a lossless HyStart++
 * exit to the window reached (Sec. 4.10) */
static int
tcp_test_cubic_cwnd_prior (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000;
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = { .bytes_acked = snd_mss, .acked_and_sacked = snd_mss };
  u32 before, i, round, n_acks;

  /* cwnd regrows from 70 segments after a loss at 100 */
  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 100);
  tc->mrtt_us = 0.001;
  tc->srtt = 0.001 / TCP_TICK;
  tc->prev_cwnd = 100 * snd_mss;

  /* A spurious congestion event, saved and undone as loss recovery does */
  tc->prev_ssthresh = tc->ssthresh;
  tc->prev_cwnd = tc->cwnd;
  tc->cc_algo->congestion (tc);
  tcp_cc_congestion_undo (tc);
  TCP_TEST ((tc->cwnd == 70 * snd_mss && tc->prev_cwnd == 100 * snd_mss),
	    "cubic undo restores cwnd %u and cwnd_prior %u", tc->cwnd, tc->prev_cwnd);

  before = tc->cwnd;
  for (round = 1; round <= 10; round++)
    {
      tcp_test_set_time (thread_index, 1 + round * 0.001);
      n_acks = tc->cwnd / snd_mss;
      for (i = 0; i < n_acks; i++)
	{
	  tc->snd_una += snd_mss;
	  tc->snd_nxt = tc->snd_una + tc->cwnd;
	  tc->cwnd_limited_seq = tc->snd_una;
	  tc->cc_algo->rcv_ack (tc, &ac);
	}
    }
  TCP_TEST ((tc->cwnd >= before + 4 * snd_mss && tc->cwnd <= before + 7 * snd_mss),
	    "cubic grows by alpha_cubic below cwnd_prior after undo (cwnd %u -> %u)", before,
	    tc->cwnd);

  /* Init, e.g., a switch from another cc, starts without a reduction */
  tc->prev_cwnd = 80 * snd_mss;
  tc->cc_algo->init (tc);
  TCP_TEST ((tc->prev_cwnd == tc->cwnd), "cubic init sets cwnd_prior to cwnd (%u, cwnd %u)",
	    tc->prev_cwnd, tc->cwnd);

  /* Lossless exit below a cwnd_prior left by another cc */
  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  tc->prev_cwnd = 1000 * snd_mss;
  tc->ssthresh = tc->cwnd;
  tc->snd_una += snd_mss;
  tc->snd_nxt = tc->snd_una + tc->cwnd;
  tc->cwnd_limited_seq = tc->snd_una;
  tc->cc_algo->rcv_ack (tc, &ac);
  TCP_TEST ((tc->prev_cwnd == tc->ssthresh),
	    "lossless HyStart++ exit sets cwnd_prior to the window reached (%u, ssthresh %u)",
	    tc->prev_cwnd, tc->ssthresh);
  tcp_test_set_time (thread_index, 1);

  return 0;
}

/* The Reno-friendly region is chosen by comparing W_est with the curve at t,
 * not one rtt ahead, so a long rtt flow does not switch to the cubic region
 * early and delay its growth (RFC 9438 Sec. 4.3) */
static int
tcp_test_cubic_region_time (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000;
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = { .bytes_acked = snd_mss, .acked_and_sacked = snd_mss };
  u32 i, round, n_acks;

  /* Cut from 40 to 28 segments, 50 ms rtt. Compared one rtt ahead, the
   * curve passes the estimate early and round 10 does not grow */
  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_init_epoch (tc, thread_index, snd_mss, 40);
  tc->mrtt_us = 0.05;
  tc->srtt = 0.05 / TCP_TICK;
  tc->prev_cwnd = 40 * snd_mss;
  for (round = 1; round <= 10; round++)
    {
      tcp_test_set_time (thread_index, 1 + round * 0.05);
      n_acks = tc->cwnd / snd_mss;
      for (i = 0; i < n_acks; i++)
	{
	  tc->snd_una += snd_mss;
	  tc->snd_nxt = tc->snd_una + tc->cwnd;
	  tc->cwnd_limited_seq = tc->snd_una;
	  tc->cc_algo->rcv_ack (tc, &ac);
	}
    }
  TCP_TEST ((tc->cwnd >= 34 * snd_mss),
	    "cubic stays Reno-friendly until the curve now reaches the estimate (cwnd %u)",
	    tc->cwnd);
  tcp_test_set_time (thread_index, 1);

  return 0;
}

/* Where cubic cannot grow, the growth threshold is 50 * cwnd. Above ~86 MB
 * that exceeds a u32 and must saturate, not wrap to a small threshold */
static int
tcp_test_cubic_max_thresh (void)
{
  const clib_thread_index_t thread_index = 0;
  const u32 snd_mss = 1000, cwnd = 85900 * snd_mss;
  tcp_connection_t _tc, *tc = &_tc;
  tcp_ack_ctx_t ac = { .bytes_acked = snd_mss, .acked_and_sacked = snd_mss };
  u32 i;

  /* 50 * cwnd wraps to 32704 bytes. A lossless exit at cwnd keeps the curve
   * and the estimate at cwnd, so no growth is due */
  ASSERT ((u32) (50 * cwnd) < 33 * snd_mss);
  tcp_test_set_time (thread_index, 1);
  tcp_test_cubic_hystart_init (tc, thread_index, snd_mss);
  tc->cwnd = tc->ssthresh = cwnd;
  for (i = 0; i < 1000; i++)
    {
      tc->snd_una += snd_mss;
      tc->snd_nxt = tc->snd_una + tc->cwnd;
      tc->cwnd_limited_seq = tc->snd_una;
      tc->cc_algo->rcv_ack (tc, &ac);
    }
  TCP_TEST ((tc->cwnd == cwnd), "cubic does not grow when 50 * cwnd exceeds a u32 (cwnd %u -> %u)",
	    cwnd, tc->cwnd);

  /* Credit just below the saturated threshold must not wrap a u32, the next
   * ack crosses it and grows cwnd by a segment */
  tc->cwnd_acc_bytes = ~0U - snd_mss / 2;
  tc->snd_una += snd_mss;
  tc->snd_nxt = tc->snd_una + tc->cwnd;
  tc->cwnd_limited_seq = tc->snd_una;
  tc->cc_algo->rcv_ack (tc, &ac);
  TCP_TEST ((tc->cwnd == cwnd + snd_mss && tc->cwnd_acc_bytes == snd_mss / 2),
	    "cubic credit at the saturated threshold grows cwnd (cwnd %u acc %u)", tc->cwnd,
	    tc->cwnd_acc_bytes);
  tcp_test_set_time (thread_index, 1);

  return 0;
}

static int
tcp_test_cubic (vlib_main_t *vm, unformat_input_t *input)
{
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  if ((rv = tcp_test_cwnd_limited_marking ()))
    return rv;

  if ((rv = tcp_test_cwnd_limited_growth ()))
    return rv;

  if ((rv = tcp_test_cubic_hystart ()))
    return rv;

  if ((rv = tcp_test_cubic_hystart_drained_rounds ()))
    return rv;

  if ((rv = tcp_test_cubic_app_limited ()))
    return rv;

  if ((rv = tcp_test_cubic_target_clamp ()))
    return rv;

  if ((rv = tcp_test_cubic_rto_epoch ()))
    return rv;

  if ((rv = tcp_test_cubic_reno_alpha ()))
    return rv;

  if ((rv = tcp_test_cubic_cwnd_prior ()))
    return rv;

  if ((rv = tcp_test_cubic_region_time ()))
    return rv;

  if ((rv = tcp_test_cubic_max_thresh ()))
    return rv;

  if ((rv = tcp_test_cubic_reno_friendly ()))
    return rv;

  if ((rv = tcp_test_cubic_undo (vm)))
    return rv;

  return tcp_test_cubic_idle (vm);
}

static int
tcp_test_persist_e2e (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t client_sep = SESSION_ENDPOINT_CFG_NULL;
  session_endpoint_cfg_t server_sep = SESSION_ENDPOINT_CFG_NULL;
  session_handle_t listen_handle = SESSION_INVALID_HANDLE;
  u64 options[APP_OPTIONS_N_OPTIONS], placeholder_secret = 2234;
  u32 client_index = ~0, server_index = ~0, sw_if_index[2] = { ~0, ~0 };
  u32 client_vrf = 0, server_vrf = 2, server_bytes_drained = 0, tries = 0;
  u32 total_bytes = 16 << 10, server_fifo_size = 4 << 10;
  u32 client_fifo_size = 32 << 10, i;
  u16 placeholder_server_port = 2235, placeholder_client_port = 6679;
  ip4_address_t intf_addr[2];
  session_t *client_s = 0, *server_s = 0;
  session_worker_t *swrk;
  tcp_connection_t *client_tc = 0;
  tcp_worker_ctx_t *client_wrk;
  tcp_header_t *th;
  transport_connection_t *tc;
  vlib_buffer_t *b;
  u8 *appns_id = 0, *data = 0;
  u32 bi = ~0, old_rto, old_snd_nxt;
  u32 pending_bufs_len, pending_nexts_len;
  int error, rv = 0, routes_added = 0, ns_added = 0, sessions_cleaned;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  session_test_reset_placeholder_state ();

  intf_addr[0].as_u32 = clib_host_to_net_u32 (0x03030301);
  if (session_create_lookpback (client_vrf, &sw_if_index[0], &intf_addr[0]))
    return 1;

  intf_addr[1].as_u32 = clib_host_to_net_u32 (0x04040401);
  if (session_create_lookpback (server_vrf, &sw_if_index[1], &intf_addr[1]))
    {
      rv = 1;
      goto cleanup;
    }

  session_add_del_route_via_lookup_in_table (client_vrf, server_vrf, &intf_addr[1], 32,
					     1 /* is_add */);
  session_add_del_route_via_lookup_in_table (server_vrf, client_vrf, &intf_addr[0], 32,
					     1 /* is_add */);
  routes_added = 1;

  appns_id = format (0, "appns_persist_server");
  vnet_app_namespace_add_del_args_t ns_args = {
    .ns_id = appns_id,
    .secret = placeholder_secret,
    .sw_if_index = sw_if_index[1],
    .is_add = 1,
  };
  error = vnet_app_namespace_add_del (&ns_args);
  if (!TCP_TEST_I ((error == 0), "app ns insertion should succeed: %d", error))
    {
      rv = 1;
      goto cleanup;
    }
  ns_added = 1;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  options[APP_OPTIONS_TX_FIFO_SIZE] = client_fifo_size;

  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "tcp_test_persist_client"),
  };

  error = vnet_application_attach (&attach_args);
  if (!TCP_TEST_I ((error == 0), "client app attached"))
    {
      vec_free (attach_args.name);
      rv = 1;
      goto cleanup;
    }
  client_index = attach_args.app_index;
  vec_free (attach_args.name);

  options[APP_OPTIONS_RX_FIFO_SIZE] = server_fifo_size;
  options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 10;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 32 << 20;

  attach_args.name = format (0, "tcp_test_persist_server");
  attach_args.namespace_id = appns_id;
  attach_args.options[APP_OPTIONS_NAMESPACE_SECRET] = placeholder_secret;
  error = vnet_application_attach (&attach_args);
  if (!TCP_TEST_I ((error == 0), "server app attached"))
    {
      vec_free (attach_args.name);
      rv = 1;
      goto cleanup;
    }
  server_index = attach_args.app_index;
  vec_free (attach_args.name);

  server_sep.is_ip4 = 1;
  server_sep.port = placeholder_server_port;
  vnet_listen_args_t bind_args = {
    .sep_ext = server_sep,
    .app_index = server_index,
  };
  error = vnet_listen (&bind_args);
  if (!TCP_TEST_I ((error == 0), "server bind should work"))
    {
      rv = 1;
      goto cleanup;
    }
  listen_handle = bind_args.handle;

  client_sep.is_ip4 = 1;
  client_sep.ip.ip4.as_u32 = intf_addr[1].as_u32;
  client_sep.port = placeholder_server_port;
  client_sep.peer.is_ip4 = 1;
  client_sep.peer.ip.ip4.as_u32 = intf_addr[0].as_u32;
  client_sep.peer.port = placeholder_client_port;
  client_sep.transport_proto = TRANSPORT_PROTO_TCP;

  vnet_connect_args_t connect_args = {
    .sep_ext = client_sep,
    .app_index = client_index,
  };
  error = tcp_e2e_connect (vm, &connect_args);
  if (!TCP_TEST_I ((error == 0), "connect should work"))
    {
      rv = 1;
      goto cleanup;
    }

  tries = 0;
  while (connected_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  while (accepted_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  tcp_e2e_wait_pools (vm);

  if (!TCP_TEST_I ((connected_session_index != ~0), "client session should exist"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((accepted_session_index != ~0), "server session should exist"))
    {
      rv = 1;
      goto cleanup;
    }

  client_s = session_get (connected_session_index, connected_session_thread);
  server_s = session_get (accepted_session_index, accepted_session_thread);
  tc = session_get_transport (client_s);
  if (!TCP_TEST_I ((tc != 0), "client transport should exist"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = (tcp_connection_t *) tc;
  swrk = session_main_get_worker (client_tc->c_thread_index);
  client_wrk = tcp_get_worker (client_tc->c_thread_index);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < total_bytes; i++)
    data[i] = i & 0xff;

  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }

  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  /* A window smaller than an mss is filled when the persist timer expires, then it is zero */
  tries = 0;
  while ((!tcp_timer_is_active (client_tc, TCP_TIMER_PERSIST) || client_tc->snd_wnd ||
	  svm_fifo_max_dequeue_cons (server_s->rx_fifo) == 0) &&
	 ++tries < 200)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }

  if (!TCP_TEST_I (tcp_timer_is_active (client_tc, TCP_TIMER_PERSIST), "client entered persist"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((!client_tc->snd_wnd), "client send window is zero (%u)", client_tc->snd_wnd))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((svm_fifo_max_dequeue_cons (server_s->rx_fifo) > 0),
		   "server rx fifo has unread data"))
    {
      rv = 1;
      goto cleanup;
    }

  for (i = 0; i < 2; i++)
    {
      pending_bufs_len = vec_len (swrk->pending_tx_buffers);
      pending_nexts_len = vec_len (swrk->pending_tx_nexts);
      old_snd_nxt = client_tc->snd_nxt;
      old_rto = client_tc->rto;

      tcp_timer_reset (&client_wrk->timer_wheel, client_tc, TCP_TIMER_PERSIST);
      tcp_timer_persist_handler (client_tc);

      if (!TCP_TEST_I ((vec_len (swrk->pending_tx_buffers) == pending_bufs_len + 1),
		       "persist pop %u queues one probe", i + 1))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I ((vec_len (swrk->pending_tx_nexts) == pending_nexts_len + 1),
		       "persist pop %u queues one next index", i + 1))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I ((client_tc->snd_nxt == old_snd_nxt),
		       "persist pop %u does not advance snd_nxt", i + 1))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I ((client_tc->rto_boff == i + 1), "persist pop %u backs off rto", i + 1))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I ((client_tc->rto == clib_min (old_rto << 1, TCP_RTO_MAX)),
		       "persist pop %u doubles rto", i + 1))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I (tcp_timer_is_active (client_tc, TCP_TIMER_PERSIST),
		       "persist rearmed after pop %u", i + 1))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I (!tcp_timer_is_active (client_tc, TCP_TIMER_RETRANSMIT),
		       "persist pop %u does not arm retransmit", i + 1))
	{
	  rv = 1;
	  goto cleanup;
	}

      if (i != 0)
	continue;

      bi = swrk->pending_tx_buffers[pending_bufs_len];
      b = vlib_get_buffer (vm, bi);
      th = vlib_buffer_get_current (b);

      if (!TCP_TEST_I ((b->current_length == (tcp_doff (th) << 2)),
		       "first persist probe carries no payload"))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I ((th->flags == TCP_FLAG_ACK), "first persist probe is an ack"))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I ((clib_net_to_host_u32 (th->seq_number) == client_tc->snd_una - 1),
		       "first persist probe seq is snd_una - 1"))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I ((clib_net_to_host_u32 (th->ack_number) == client_tc->rcv_nxt),
		       "first persist probe ack is rcv_nxt"))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I (
	    (clib_net_to_host_u16 (th->window) == (client_tc->rcv_wnd >> client_tc->rcv_wscale)),
	    "first persist probe advertises current receive window"))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I ((vnet_buffer (b)->tcp.connection_index == client_tc->c_c_index),
		       "first persist probe carries connection index"))
	{
	  rv = 1;
	  goto cleanup;
	}
    }

  /* The empty-flight transition records the local delivery baseline even
   * when delivery-rate sampling is disabled. */
  client_tc->cfg_flags &= ~TCP_CFG_F_BYTE_TRACKER;
  client_tc->delivered_time = 0;
  server_bytes_drained += session_test_drain_rx_fifo (server_s);

  tries = 0;
  while (++tries < 200)
    {
      server_bytes_drained += session_test_drain_rx_fifo (server_s);

      if (!tcp_timer_is_active (client_tc, TCP_TIMER_PERSIST) &&
	  client_tc->snd_una == client_tc->snd_nxt && server_bytes_drained == total_bytes)
	break;

      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }

  if (!TCP_TEST_I (!tcp_timer_is_active (client_tc, TCP_TIMER_PERSIST),
		   "window open turns off persist"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->rto_boff == 0), "window open clears persist backoff"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->snd_una == client_tc->snd_nxt),
		   "client drained all outstanding data"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->delivered_time > 0), "flight drain records delivery time"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((server_bytes_drained == total_bytes), "server received all queued bytes"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc->snd_wnd = client_tc->snd_mss - 1;
  tcp_retransmit_timer_update (&client_wrk->timer_wheel, client_tc);
  if (!TCP_TEST_I (!tcp_timer_is_active (client_tc, TCP_TIMER_PERSIST),
		   "sub-mss window does not arm persist"))
    {
      rv = 1;
      goto cleanup;
    }
  tcp_timer_persist_handler (client_tc);
  if (!TCP_TEST_I (!tcp_timer_is_active (client_tc, TCP_TIMER_PERSIST),
		   "sub-mss window keeps persist off"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((app_session_error == 0), "no app session errors"))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  sessions_cleaned = tcp_e2e_cleanup_sessions (vm);
  if (!sessions_cleaned)
    {
      rv = 1;
      goto done;
    }

  if (listen_handle != SESSION_INVALID_HANDLE)
    {
      vnet_unlisten_args_t unbind_args = {
	.handle = listen_handle,
	.app_index = server_index,
      };
      (void) vnet_unlisten (&unbind_args);
    }

  if (server_index != ~0)
    {
      vnet_app_detach_args_t detach_args = {
	.app_index = server_index,
	.api_client_index = ~0,
      };
      vnet_application_detach (&detach_args);
    }
  if (client_index != ~0)
    {
      vnet_app_detach_args_t detach_args = {
	.app_index = client_index,
	.api_client_index = ~0,
      };
      vnet_application_detach (&detach_args);
    }

  if (ns_added)
    {
      ns_args.is_add = 0;
      (void) vnet_app_namespace_add_del (&ns_args);
    }

  vlib_process_suspend (vm, 10e-3);

  if (routes_added)
    {
      session_add_del_route_via_lookup_in_table (client_vrf, server_vrf, &intf_addr[1], 32,
						 0 /* is_add */);
      session_add_del_route_via_lookup_in_table (server_vrf, client_vrf, &intf_addr[0], 32,
						 0 /* is_add */);
    }

  /* Stop the loopbacks and drain referencing graph frames before deletion. */
  for (int j = 0; j < 2; j++)
    {
      if (sw_if_index[j] == ~0)
	continue;
      (void) ip4_add_del_interface_address (vm, sw_if_index[j], &intf_addr[j], 24, 1 /* is_del */);
      vnet_error_report (vnet_sw_interface_set_flags (vnet_get_main (), sw_if_index[j], 0));
    }
  if (sessions_cleaned && tcp_e2e_drain_graph_frames (vm))
    {
      for (int j = 0; j < 2; j++)
	if (sw_if_index[j] != ~0)
	  (void) vnet_delete_loopback_interface (sw_if_index[j]);
    }
  else
    {
      clib_warning ("graph frames did not quiesce; preserving test loopbacks");
      rv = 1;
    }

done:
  vec_free (data);
  vec_free (appns_id);

  return rv;
}

static int
tcp_test_limited_transmit (vlib_main_t *vm, unformat_input_t *input)
{
  tcp_connection_t _tc, *tc = &_tc;
  u32 mss = 1448, una = 100000;

  clib_memset (tc, 0, sizeof (*tc));
  tcp_connection_timers_init (tc);
  tc->state = TCP_STATE_ESTABLISHED;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->snd_mss = mss;
  tc->cwnd = 100 * mss;
  tc->snd_wnd = 1000 * mss;
  tc->snd_una = una;
  tc->snd_nxt = una + 10 * mss;
  tc->sack_sb.reorder = TCP_DUPACK_THRESHOLD;

  TCP_TEST ((tcp_snd_space (tc) == 90 * mss), "without dupacks or sacks cwnd decides");

  /* With sack, each sacked segment left the network and makes room for a
   * new one (RFC 6675) */
  tc->sack_sb.sacked_bytes = mss;
  TCP_TEST ((tcp_snd_space (tc) == 91 * mss), "a sacked segment makes room for one more");
  tc->snd_nxt = una + 100 * mss;
  TCP_TEST ((tcp_snd_space (tc) == mss), "with cwnd used, one new segment per sacked one");
  tc->snd_nxt += mss;
  TCP_TEST ((tcp_snd_space (tc) == 0), "nothing once it is sent");
  tc->sack_sb.sacked_bytes = 51 * mss;
  TCP_TEST ((tcp_snd_space (tc) == 50 * mss), "more sacked segments, more room");
  tc->snd_wnd = 121 * mss;
  TCP_TEST ((tcp_snd_space (tc) == 20 * mss), "but only within the peer's window");
  tc->snd_wnd = 100 * mss;
  TCP_TEST ((tcp_snd_space (tc) == 0), "and nothing if it shrank below what is outstanding");
  tc->snd_wnd = 1000 * mss;

  /* Sacked bytes with cwnd room left, which used to stall the sender */
  tc->cwnd = 700 * mss;
  tc->snd_nxt = una + 400 * mss;
  tc->sack_sb.sacked_bytes = 50 * mss;
  TCP_TEST ((tcp_snd_space (tc) == 350 * mss), "cwnd room and sacked segments are both used");

  /* Without sack, one new segment per dupack (RFC 3042) */
  tc->rcv_opts.flags = 0;
  tc->sack_sb.sacked_bytes = 0;
  tc->cwnd = 100 * mss;
  tc->snd_nxt = una + 100 * mss;
  tc->rcv_dupacks = 1;
  TCP_TEST ((tcp_snd_space (tc) == mss), "without sack, one segment for the first dupack");
  tc->snd_nxt += mss;
  tc->rcv_dupacks = 2;
  TCP_TEST ((tcp_snd_space (tc) == mss), "and one for the second");
  tc->snd_nxt += mss;
  TCP_TEST ((tcp_snd_space (tc) == 0), "nothing more until the next dupack");

  /* Sender SWS avoidance. With nothing in flight, a window smaller than an mss is filled if it is
   * at least half of the max window offered, e.g., the peer's buffer is that small. Smaller windows
   * also depend on the data queued, see the snd-small-wnd e2e test */
  tc->rcv_dupacks = 0;
  tc->snd_nxt = una;
  tc->snd_wnd = tc->snd_wnd_max = 1000;
  TCP_TEST ((tcp_snd_space (tc) == 1000), "window smaller than an mss filled if it is the max");
  tc->snd_wnd_max = 2000;
  TCP_TEST ((tcp_snd_space (tc) == 1000), "and if it is half of the max");
  tc->snd_nxt = una + 1;
  TCP_TEST ((tcp_snd_space (tc) == 0), "but not with something in flight");

  return 0;
}

static int
tcp_test_persist (vlib_main_t *vm, unformat_input_t *input)
{
  return tcp_test_persist_e2e (vm, input);
}

/* Run the RTO sequence on the connection owner and record its outcomes. */
typedef struct
{
  tcp_connection_t *tc;
  session_t *s;
  u8 *data;
  u32 total_bytes;
  /* Recorded outcomes. */
  u8 first_in_recovery;
  u8 first_cwnd_growth_enabled;
  u32 first_tr_occurences;
  u32 first_rto_boff;
  u32 cwnd_after_first;
  u32 flight_after_first;
  u32 cc_space_after_first;
  u32 snd_rxt_after_first;
  u32 rxt_delivered_after_first;
  u32 prev_cwnd_after_first;
  u32 ssthresh_after_first;
  u8 dsack_undo_after_first;
  u8 dsack_ineligible_after_first;
  u8 second_still_in_recovery;
  u32 cwnd_after_second;
  u32 flight_after_second;
  u32 cc_space_after_second;
  u32 snd_rxt_after_second;
  u32 rxt_delivered_after_second;
  u32 rxt_flight_after_reneging;
  u32 snd_rxt_after_reneging;
  u32 rxt_delivered_after_reneging;
  u32 second_ssthresh;
  u32 second_prev_cwnd;
  u8 dsack_ineligible_after_second;
  u32 mss;
  u8 fr_in_fastrecovery;
  u32 fr_prev_cwnd_sentinel;
  u32 fr_prev_cwnd_after;
  u32 fr_cwnd_sentinel;
  u32 fr_cwnd_after;
  volatile u8 done;
  volatile u8 in_flight; /**< set while a callback is queued/running */
} tcp_test_rto_rpc_args_t;

static tcp_test_rto_rpc_args_t tcp_test_rto_rpc_args;

static void
tcp_test_rto_rpc (void *argp)
{
  tcp_test_rto_rpc_args_t *a = argp;
  tcp_connection_t *tc = a->tc;
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);

  /* First rto: starts the congestion event, enters rto recovery. */
  tcp_timer_reset (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT);
  scoreboard_clear (&tc->sack_sb);
  tcp_sack_init_rxt (tc, tc->snd_una);
  tc->snd_rxt_bytes = 0;
  tc->rxt_delivered = 0;
  tc->tr_occurences = 0;
  tc->rto_boff = 0;
  /* Model a flight that did not exhaust the pre-timeout cwnd. */
  tc->cwnd_limited_seq = tc->snd_una;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED;
  a->mss = tc->snd_mss;
  tcp_timer_retransmit_handler (tc);

  a->first_in_recovery = tcp_in_recovery (tc);
  a->first_cwnd_growth_enabled = tc->cwnd_limited_seq == tc->snd_nxt;
  a->first_tr_occurences = tc->tr_occurences;
  a->first_rto_boff = tc->rto_boff;
  a->cwnd_after_first = tc->cwnd;
  a->flight_after_first = tcp_flight_size (tc);
  a->cc_space_after_first = tcp_available_cc_snd_space (tc);
  a->snd_rxt_after_first = tc->snd_rxt_bytes;
  a->rxt_delivered_after_first = tc->rxt_delivered;
  a->prev_cwnd_after_first = tc->prev_cwnd;
  a->ssthresh_after_first = tc->ssthresh;
  a->dsack_undo_after_first = tcp_dsack_has_undo (tc);
  a->dsack_ineligible_after_first = (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE) != 0;

  /* Emulate ACK progress without ending recovery, then fire a second RTO. */
  tc->rto_boff = 0;
  a->second_still_in_recovery = tcp_in_recovery (tc);

  tcp_timer_reset (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT);
  tcp_timer_retransmit_handler (tc);
  a->cwnd_after_second = tc->cwnd;
  a->flight_after_second = tcp_flight_size (tc);
  a->cc_space_after_second = tcp_available_cc_snd_space (tc);
  a->snd_rxt_after_second = tc->snd_rxt_bytes;
  a->rxt_delivered_after_second = tc->rxt_delivered;
  a->second_ssthresh = tc->ssthresh;
  a->second_prev_cwnd = tc->prev_cwnd;
  a->dsack_ineligible_after_second = (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE) != 0;

  /* A retransmitted range may be counted delivered and later reneged. In
   * that case high_rxt still covers the head but no retransmitted bytes are
   * left to retire before sending its replacement. */
  tc->rxt_delivered = tc->snd_rxt_bytes;
  tcp_scoreboard_set_reneging (&tc->sack_sb, 1, 0);
  tcp_timer_reset (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT);
  tcp_timer_retransmit_handler (tc);
  a->rxt_flight_after_reneging = tc->snd_rxt_bytes - tc->rxt_delivered;
  a->snd_rxt_after_reneging = tc->snd_rxt_bytes;
  a->rxt_delivered_after_reneging = tc->rxt_delivered;

  /* Fire an RTO during fast recovery and preserve its entry snapshot. */
  tcp_recovery_off (tc);
  tcp_fastrecovery_off (tc);
  tc->rto_boff = 0;
  tc->snd_una = tc->snd_nxt;
  (void) svm_fifo_enqueue (a->s->tx_fifo, a->total_bytes, a->data);
  tc->snd_wnd = a->total_bytes;
  tc->snd_nxt = tc->snd_una + a->total_bytes;
  tc->snd_congestion = tc->snd_nxt;
  tc->rcv_dupacks = 0;

  tcp_fastrecovery_on (tc);
  a->fr_in_fastrecovery = tcp_in_fastrecovery (tc) && !tcp_in_recovery (tc);

  /* Use sentinels to verify snapshot preservation and loss-window reduction. */
  a->fr_prev_cwnd_sentinel = tc->cwnd + 12345;
  tc->prev_cwnd = a->fr_prev_cwnd_sentinel;
  a->fr_cwnd_sentinel = 0x40000000;
  tc->cwnd = a->fr_cwnd_sentinel;

  tcp_timer_reset (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT);
  tc->rto_boff = 0;
  tcp_timer_retransmit_handler (tc);
  a->fr_prev_cwnd_after = tc->prev_cwnd;
  a->fr_cwnd_after = tc->cwnd;

  a->done = 1;
  a->in_flight = 0;
}

/* Set up SACK head-retry state and schedule TX on the connection owner. */
typedef struct
{
  tcp_connection_t *tc;
  session_t *s;
  u8 *data;
  u32 mss;
  transport_connection_flags_t saved_flags;
  u8 budget_ok; /**< tcp_available_cc_snd_space == mss after setup */
  u64 old_bytes_retrans;
  volatile u8 done;
  volatile u8 in_flight; /**< set while a callback is queued/running */
} tcp_test_headrtx_rpc_args_t;

static tcp_test_headrtx_rpc_args_t tcp_test_headrtx_rpc_args;

static void
tcp_test_headrtx_setup_rpc (void *argp)
{
  tcp_test_headrtx_rpc_args_t *a = argp;
  tcp_connection_t *tc = a->tc;
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  sack_scoreboard_t *sb = &tc->sack_sb;
  sack_scoreboard_hole_t *hole;
  u32 mss = a->mss;

  a->saved_flags = tc->connection.flags;

  tcp_timer_reset (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT);
  scoreboard_clear (sb);

  /* Build an isolated four-MSS flight with no pending custom TX work. */
  svm_fifo_dequeue_drop_all (a->s->tx_fifo);
  tc->flags &= ~TCP_CONN_RXT_PENDING;
  a->s->flags &= ~SESSION_F_CUSTOM_TX;
  (void) svm_fifo_enqueue (a->s->tx_fifo, 4 * mss, a->data);

  tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  tc->flags |= TCP_CONN_RECOVERY | TCP_CONN_FRXT_FIRST | TCP_CONN_RXT_PENDING;
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->snd_nxt = tc->snd_una + 4 * mss;
  tc->snd_congestion = tc->snd_nxt - mss;
  tc->snd_rxt_bytes = 0;
  tc->rxt_delivered = 0;
  tc->prr_delivered = 0;

  pool_get (sb->holes, hole);
  clib_memset (hole, 0, sizeof (*hole));
  hole->start = tc->snd_una;
  hole->end = tc->snd_una + 2 * mss;
  hole->next = TCP_INVALID_SACK_HOLE_INDEX;
  hole->prev = TCP_INVALID_SACK_HOLE_INDEX;
  hole->is_lost = 1;
  sb->head = sb->tail = scoreboard_hole_index (sb, hole);
  sb->cur_rxt_hole = TCP_INVALID_SACK_HOLE_INDEX;
  sb->high_rxt = tc->snd_una;
  sb->high_sacked = tc->snd_nxt;
  sb->rescue_rxt = tc->snd_una - 1;
  sb->lost_bytes = scoreboard_hole_bytes (hole);

  /* Leave exactly one MSS of congestion-control send space. */
  tc->cwnd = tcp_flight_size (tc) + mss;
  tc->snd_wnd = tc->cwnd;
  a->budget_ok = (tcp_available_cc_snd_space (tc) == mss);

  a->old_bytes_retrans = tc->bytes_retrans;
  a->s->flags |= SESSION_F_CUSTOM_TX;
  (void) session_program_tx_io_evt (a->s->handle, SESSION_IO_EVT_TX);

  a->done = 1;
  a->in_flight = 0;
}

/*
 * Regression test for "reduce loss window once per rto congestion event".
 *
 * On each rto tcp_loss_on_rto re-sets the loss cwnd, but the once-per-event
 * reduction (ssthresh via tcp_cc_congestion, the prev_cwnd/prev_ssthresh undo
 * snapshot, and the snd_rxt_ts Eifel reference) must run only for the rto that
 * starts the event. It must NOT re-run for a subsequent rto of the same,
 * still-unrecovered event even though rto_boff can be cleared to 0
 * mid-recovery by tcp_update_rtt on an ack that makes progress.
 */
static int
tcp_test_rto_reduce_once_e2e (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t client_sep = SESSION_ENDPOINT_CFG_NULL;
  session_endpoint_cfg_t server_sep = SESSION_ENDPOINT_CFG_NULL;
  session_handle_t listen_handle = SESSION_INVALID_HANDLE;
  u64 options[APP_OPTIONS_N_OPTIONS], placeholder_secret = 2236;
  u32 client_index = ~0, server_index = ~0, sw_if_index[2] = { ~0, ~0 };
  u32 client_vrf = 0, server_vrf = 2, tries = 0;
  u32 total_bytes = 16 << 10;
  u32 client_fifo_size = 32 << 10, i;
  /* Use an ephemeral client port. */
  u16 placeholder_server_port = 2237, placeholder_client_port = 0;
  ip4_address_t intf_addr[2];
  session_t *client_s = 0;
  tcp_connection_t *client_tc = 0;
  transport_connection_t *tc;
  u8 *appns_id = 0, *data = 0;
  int error, rv = 0, routes_added = 0, ns_added = 0, sessions_cleaned;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  session_test_reset_placeholder_state ();

  intf_addr[0].as_u32 = clib_host_to_net_u32 (0x08080801);
  if (session_create_lookpback (client_vrf, &sw_if_index[0], &intf_addr[0]))
    return 1;

  intf_addr[1].as_u32 = clib_host_to_net_u32 (0x09090901);
  if (session_create_lookpback (server_vrf, &sw_if_index[1], &intf_addr[1]))
    {
      rv = 1;
      goto cleanup;
    }

  session_add_del_route_via_lookup_in_table (client_vrf, server_vrf, &intf_addr[1], 32,
					     1 /* is_add */);
  session_add_del_route_via_lookup_in_table (server_vrf, client_vrf, &intf_addr[0], 32,
					     1 /* is_add */);
  routes_added = 1;

  appns_id = format (0, "appns_rto_once_server");
  vnet_app_namespace_add_del_args_t ns_args = {
    .ns_id = appns_id,
    .secret = placeholder_secret,
    .sw_if_index = sw_if_index[1],
    .is_add = 1,
  };
  error = vnet_app_namespace_add_del (&ns_args);
  if (!TCP_TEST_I ((error == 0), "app ns insertion should succeed: %d", error))
    {
      rv = 1;
      goto cleanup;
    }
  ns_added = 1;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  options[APP_OPTIONS_TX_FIFO_SIZE] = client_fifo_size;

  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "tcp_test_rto_once_client"),
  };

  error = vnet_application_attach (&attach_args);
  if (!TCP_TEST_I ((error == 0), "client app attached"))
    {
      vec_free (attach_args.name);
      rv = 1;
      goto cleanup;
    }
  client_index = attach_args.app_index;
  vec_free (attach_args.name);

  options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 10;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 32 << 20;

  attach_args.name = format (0, "tcp_test_rto_once_server");
  attach_args.namespace_id = appns_id;
  attach_args.options[APP_OPTIONS_NAMESPACE_SECRET] = placeholder_secret;
  error = vnet_application_attach (&attach_args);
  if (!TCP_TEST_I ((error == 0), "server app attached"))
    {
      vec_free (attach_args.name);
      rv = 1;
      goto cleanup;
    }
  server_index = attach_args.app_index;
  vec_free (attach_args.name);

  server_sep.is_ip4 = 1;
  server_sep.port = placeholder_server_port;
  vnet_listen_args_t bind_args = {
    .sep_ext = server_sep,
    .app_index = server_index,
  };
  error = vnet_listen (&bind_args);
  if (!TCP_TEST_I ((error == 0), "server bind should work"))
    {
      rv = 1;
      goto cleanup;
    }
  listen_handle = bind_args.handle;

  client_sep.is_ip4 = 1;
  client_sep.ip.ip4.as_u32 = intf_addr[1].as_u32;
  client_sep.port = placeholder_server_port;
  client_sep.peer.is_ip4 = 1;
  client_sep.peer.ip.ip4.as_u32 = intf_addr[0].as_u32;
  client_sep.peer.port = placeholder_client_port;
  client_sep.transport_proto = TRANSPORT_PROTO_TCP;

  vnet_connect_args_t connect_args = {
    .sep_ext = client_sep,
    .app_index = client_index,
  };
  error = tcp_e2e_connect (vm, &connect_args);
  if (!TCP_TEST_I ((error == 0), "connect should work"))
    {
      rv = 1;
      goto cleanup;
    }

  tries = 0;
  while (connected_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  while (accepted_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  tcp_e2e_wait_pools (vm);

  if (!TCP_TEST_I ((connected_session_index != ~0), "client session should exist"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((accepted_session_index != ~0), "server session should exist"))
    {
      rv = 1;
      goto cleanup;
    }

  client_s = session_get (connected_session_index, connected_session_thread);
  tc = session_get_transport (client_s);
  if (!TCP_TEST_I ((tc != 0), "client transport should exist"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = (tcp_connection_t *) tc;

  /*
   * Build a deterministic flight of unacked data to time out on, without
   * depending on peer ack timing (over loopback the peer would ack instantly).
   * Queue data in the tx fifo and mark it as sent-but-unacked by advancing
   * snd_nxt past snd_una; snd_congestion is the recovery point. The rto handler
   * retransmits from the fifo at snd_una.
   */
  vec_validate (data, total_bytes - 1);
  for (i = 0; i < total_bytes; i++)
    data[i] = i & 0xff;

  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }

  /* Freeze the peer window wide and mark the queued data as in flight. */
  client_tc->snd_wnd = total_bytes;
  client_tc->snd_nxt = client_tc->snd_una + total_bytes;
  client_tc->snd_congestion = client_tc->snd_nxt;
  client_tc->rcv_dupacks = 0;

  if (!TCP_TEST_I ((client_tc->snd_nxt != client_tc->snd_una), "client has data in flight"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Run connection mutations on the owning thread. Static arguments keep the
   * RPC state valid until completion. */
  {
    tcp_test_rto_rpc_args_t *a = &tcp_test_rto_rpc_args;

    /* Allow only one RPC to reference the static arguments. */
    if (!TCP_TEST_I ((a->in_flight == 0), "rto rpc slot available"))
      return 1;

    clib_memset (a, 0, sizeof (*a));
    a->tc = client_tc;
    a->s = client_s;
    a->data = data;
    a->total_bytes = total_bytes;
    a->in_flight = 1;

    session_send_rpc_evt_to_thread (client_tc->c_thread_index, tcp_test_rto_rpc, a);

    /* Wait for the owning thread to finish mutating the connection. */
    tries = 0;
    while (!a->done && ++tries < 2000)
      tcp_e2e_pump (vm, 1e-3);
    if (!TCP_TEST_I ((a->done != 0), "rto sequence ran on the connection thread"))
      {
	rv = 1;
	/* Keep referenced state alive until the callback completes. */
	for (tries = 0; a->in_flight && tries < 2000; tries++)
	  tcp_e2e_pump (vm, 1e-3);
	if (a->in_flight)
	  return 1;
	goto cleanup;
      }

    /* First rto: enters recovery, counts once, backs off. */
    if (!TCP_TEST_I ((a->first_in_recovery != 0), "first rto enters recovery"))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->first_cwnd_growth_enabled != 0),
		     "first rto restores standard cwnd growth for an app-limited flight"))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->first_tr_occurences == 1),
		     "first rto counts as one timeout (tr_occurences %u)", a->first_tr_occurences))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->first_rto_boff >= 1), "first rto backed off"))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->cwnd_after_first == a->mss && a->flight_after_first == a->mss &&
		      a->cc_space_after_first == 0),
		     "first rto leaves one mss in flight with no send space "
		     "(cwnd %u flight %u space %u mss %u)",
		     a->cwnd_after_first, a->flight_after_first, a->cc_space_after_first, a->mss))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->snd_rxt_after_first == a->mss && a->rxt_delivered_after_first == 0),
		     "first rto accounts one live retransmission (sent %u delivered %u)",
		     a->snd_rxt_after_first, a->rxt_delivered_after_first))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->dsack_undo_after_first && !a->dsack_ineligible_after_first),
		     "first rto starts an eligible D-SACK undo budget"))
      {
	rv = 1;
	goto cleanup;
      }

    /* A repeated RTO in one recovery event preserves ssthresh and prev_cwnd. */
    if (!TCP_TEST_I ((a->second_still_in_recovery != 0), "still in recovery before second rto"))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->second_ssthresh == a->ssthresh_after_first),
		     "second rto does not re-reduce ssthresh (%u -> %u)", a->ssthresh_after_first,
		     a->second_ssthresh))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->second_prev_cwnd == a->prev_cwnd_after_first),
		     "second rto does not re-snapshot prev_cwnd (%u -> %u)",
		     a->prev_cwnd_after_first, a->second_prev_cwnd))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->cwnd_after_second == a->mss && a->flight_after_second == a->mss &&
		      a->cc_space_after_second == 0),
		     "second rto replaces the timed-out copy without opening send space "
		     "(cwnd %u flight %u space %u mss %u)",
		     a->cwnd_after_second, a->flight_after_second, a->cc_space_after_second,
		     a->mss))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I (
	  (a->snd_rxt_after_second == 2 * a->mss && a->rxt_delivered_after_second == a->mss),
	  "second rto retires the prior retransmission (sent %u delivered %u)",
	  a->snd_rxt_after_second, a->rxt_delivered_after_second))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I (!a->dsack_ineligible_after_second,
		     "second rto preserves D-SACK undo eligibility"))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->snd_rxt_after_reneging == 3 * a->mss &&
		      a->rxt_delivered_after_reneging == 2 * a->mss &&
		      a->rxt_flight_after_reneging == a->mss),
		     "rto after reneging leaves its replacement in flight "
		     "(sent %u delivered %u rxt flight %u mss %u)",
		     a->snd_rxt_after_reneging, a->rxt_delivered_after_reneging,
		     a->rxt_flight_after_reneging, a->mss))
      {
	rv = 1;
	goto cleanup;
      }

    /* An RTO during fast recovery reduces cwnd and preserves prev_cwnd. */
    if (!TCP_TEST_I ((a->fr_in_fastrecovery != 0), "in fast recovery, not rto recovery"))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->fr_prev_cwnd_after == a->fr_prev_cwnd_sentinel),
		     "rto during fast recovery preserves the entry undo snapshot "
		     "(prev_cwnd %u, expected %u)",
		     a->fr_prev_cwnd_after, a->fr_prev_cwnd_sentinel))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((a->fr_cwnd_after < a->fr_cwnd_sentinel),
		     "rto during fast recovery sets loss cwnd (%u, was sentinel %u)",
		     a->fr_cwnd_after, a->fr_cwnd_sentinel))
      {
	rv = 1;
	goto cleanup;
      }
  }

  /*
   * Spurious-retransmit detection predicate (RFC 3522 Sec. 3.2 Eifel),
   * tcp_loss_is_eifel_spurious: on a cumulative ack in recovery, decides
   * whether the window reduction was spurious (reordered/delayed data, not real
   * loss) and should be undone. Base state below is spurious; each case flips
   * one term. Spurious requires: retransmit stamped, part of the flight still
   * outstanding (snd_una < snd_congestion), no retransmission in flight,
   * timestamp option present, and tsecr older than the first retransmit. Other
   * outstanding loss is handled as a separate recovery event.
   */
  {
    tcp_connection_t _stc, *stc = &_stc;
    tcp_ack_ctx_t _ac, *ac = &_ac;
    u32 mss = 1460;

#define ARM_SPURIOUS()                                                                             \
  do                                                                                               \
    {                                                                                              \
      clib_memset (stc, 0, sizeof (*stc));                                                         \
      clib_memset (ac, 0, sizeof (*ac));                                                           \
      stc->snd_mss = mss;                                                                          \
      stc->flags |= TCP_CONN_FAST_RECOVERY;                                                        \
      ac->bytes_acked = 2 * mss;                                                                   \
      stc->snd_una = 10000;                                                                        \
      stc->snd_congestion = stc->snd_una + 10 * mss;                                               \
      stc->snd_rxt_ts = 1000;                                                                      \
      stc->snd_rxt_bytes = mss;                                                                    \
      stc->rxt_delivered = mss;                                                                    \
      stc->sack_sb.lost_bytes = 0;                                                                 \
      stc->rcv_opts.flags = TCP_OPTS_FLAG_TSTAMP;                                                  \
      stc->rcv_opts.tsecr = stc->snd_rxt_ts - 1;                                                   \
    }                                                                                              \
  while (0)

    /* Base: all conditions met -> spurious. */
    ARM_SPURIOUS ();
    if (!TCP_TEST_I ((tcp_loss_is_eifel_spurious (stc, ac)),
		     "eifel: spurious on partial cumulative ack, tsecr < snd_rxt_ts, "
		     "no loss"))
      {
	rv = 1;
	goto cleanup;
      }

    /* Also valid for rto recovery (TCP_CONN_RECOVERY), not just fast recovery. */
    ARM_SPURIOUS ();
    stc->flags = TCP_CONN_RECOVERY;
    if (!TCP_TEST_I ((tcp_loss_is_eifel_spurious (stc, ac)), "eifel: also fires for rto recovery"))
      {
	rv = 1;
	goto cleanup;
      }

    /* Detection is independent of other outstanding loss. Rto recovery may
     * carry speculative loss marks. */
    ARM_SPURIOUS ();
    stc->flags = TCP_CONN_RECOVERY;
    stc->sack_sb.lost_bytes = mss;
    if (!TCP_TEST_I ((tcp_loss_is_eifel_spurious (stc, ac)),
		     "eifel: rto retransmit spurious despite outstanding loss"))
      {
	rv = 1;
	goto cleanup;
      }

    /* Negative: no retransmit stamped (snd_rxt_ts == 0), nothing to undo. */
    ARM_SPURIOUS ();
    stc->snd_rxt_ts = 0;
    if (!TCP_TEST_I ((!tcp_loss_is_eifel_spurious (stc, ac)),
		     "eifel: not spurious without a retransmit timestamp"))
      {
	rv = 1;
	goto cleanup;
      }

    /* The initiating fast retransmit can be spurious while another SACK-derived
     * loss remains outstanding. The response handles that as a fresh event. */
    ARM_SPURIOUS ();
    stc->sack_sb.lost_bytes = mss;
    if (!TCP_TEST_I ((tcp_loss_is_eifel_spurious (stc, ac)),
		     "eifel: fast retransmit spurious despite other outstanding loss"))
      {
	rv = 1;
	goto cleanup;
      }

    /* Negative: another retransmission is still in flight. It may repair real
     * loss, which the old timestamp of the acked data cannot rule out. */
    ARM_SPURIOUS ();
    stc->snd_rxt_bytes = 2 * mss;
    if (!TCP_TEST_I ((!tcp_loss_is_eifel_spurious (stc, ac)),
		     "eifel: not spurious with a retransmission in flight"))
      {
	rv = 1;
	goto cleanup;
      }

    /* Negative: full-flight ack (snd_una reached snd_congestion). Ambiguous per
     * RFC 3522 Sec. 3.2 (e.g. rto from losing all acks) -> keep the reduction. */
    ARM_SPURIOUS ();
    stc->snd_una = stc->snd_congestion;
    if (!TCP_TEST_I ((!tcp_loss_is_eifel_spurious (stc, ac)),
		     "eifel: not spurious on a full-flight ack"))
      {
	rv = 1;
	goto cleanup;
      }

    /* Negative: echoed tsecr not older than snd_rxt_ts (ack post-dates the
     * retransmit -> the retransmit was needed). */
    ARM_SPURIOUS ();
    stc->rcv_opts.tsecr = stc->snd_rxt_ts;
    if (!TCP_TEST_I ((!tcp_loss_is_eifel_spurious (stc, ac)),
		     "eifel: not spurious when tsecr >= snd_rxt_ts"))
      {
	rv = 1;
	goto cleanup;
      }

    /* Negative: no timestamp option -> Eifel not applicable. */
    ARM_SPURIOUS ();
    stc->rcv_opts.flags = 0;
    if (!TCP_TEST_I ((!tcp_loss_is_eifel_spurious (stc, ac)),
		     "eifel: not spurious without the timestamp option"))
      {
	rv = 1;
	goto cleanup;
      }
#undef ARM_SPURIOUS
  }

  /*
   * When SACK advances beyond the recovery point, retransmitting snd_una
   * consumes the same congestion-control send budget as every other
   * retransmission. Leave one MSS of send space and a two-MSS lost hole; only
   * the head segment may be emitted.
   */
  {
    tcp_test_headrtx_rpc_args_t *h = &tcp_test_headrtx_rpc_args;
    u32 rxt_tries;

    /* Allow only one RPC to reference the static arguments. */
    if (!TCP_TEST_I ((h->in_flight == 0), "head-retry rpc slot available"))
      return 1;

    clib_memset (h, 0, sizeof (*h));
    h->tc = client_tc;
    h->s = client_s;
    h->data = data;
    h->mss = client_tc->snd_mss;
    h->in_flight = 1;

    session_send_rpc_evt_to_thread (client_tc->c_thread_index, tcp_test_headrtx_setup_rpc, h);
    /* Wait for the owning thread to complete setup. */
    tries = 0;
    while (!h->done && ++tries < 2000)
      tcp_e2e_pump (vm, 1e-3);
    if (!TCP_TEST_I ((h->done != 0), "sack head retry setup ran on the connection thread"))
      {
	rv = 1;
	for (tries = 0; h->in_flight && tries < 2000; tries++)
	  tcp_e2e_pump (vm, 1e-3);
	if (h->in_flight)
	  return 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((h->budget_ok != 0), "sack head retry starts with one mss send budget"))
      {
	rv = 1;
	goto cleanup;
      }

    /* Wait for the worker to dispatch the programmed tx event. */
    for (rxt_tries = 0; (client_tc->flags & TCP_CONN_RXT_PENDING) && rxt_tries < 100; rxt_tries++)
      tcp_e2e_pump (vm, 1e-3);

    client_tc->connection.flags = h->saved_flags;
    if (!TCP_TEST_I (!(client_tc->flags & TCP_CONN_RXT_PENDING),
		     "sack head retry tx event dispatched"))
      {
	rv = 1;
	goto cleanup;
      }
    if (!TCP_TEST_I ((client_tc->bytes_retrans == h->old_bytes_retrans + h->mss),
		     "sack head retry consumes one mss, retransmitted %llu bytes",
		     client_tc->bytes_retrans - h->old_bytes_retrans))
      {
	rv = 1;
	goto cleanup;
      }
  }

cleanup:
  sessions_cleaned = tcp_e2e_cleanup_sessions (vm);
  if (!sessions_cleaned)
    {
      rv = 1;
      goto done;
    }

  if (listen_handle != SESSION_INVALID_HANDLE)
    {
      vnet_unlisten_args_t unbind_args = {
	.handle = listen_handle,
	.app_index = server_index,
      };
      (void) vnet_unlisten (&unbind_args);
    }

  if (server_index != ~0)
    {
      vnet_app_detach_args_t detach_args = {
	.app_index = server_index,
	.api_client_index = ~0,
      };
      vnet_application_detach (&detach_args);
    }
  if (client_index != ~0)
    {
      vnet_app_detach_args_t detach_args = {
	.app_index = client_index,
	.api_client_index = ~0,
      };
      vnet_application_detach (&detach_args);
    }

  if (ns_added)
    {
      ns_args.is_add = 0;
      (void) vnet_app_namespace_add_del (&ns_args);
    }

  vlib_process_suspend (vm, 10e-3);

  if (routes_added)
    {
      session_add_del_route_via_lookup_in_table (client_vrf, server_vrf, &intf_addr[1], 32,
						 0 /* is_add */);
      session_add_del_route_via_lookup_in_table (server_vrf, client_vrf, &intf_addr[0], 32,
						 0 /* is_add */);
    }

  /* Stop the loopbacks and drain referencing graph frames before deletion. */
  for (int j = 0; j < 2; j++)
    {
      if (sw_if_index[j] == ~0)
	continue;
      (void) ip4_add_del_interface_address (vm, sw_if_index[j], &intf_addr[j], 24, 1 /* is_del */);
      vnet_error_report (vnet_sw_interface_set_flags (vnet_get_main (), sw_if_index[j], 0));
    }
  if (sessions_cleaned && tcp_e2e_drain_graph_frames (vm))
    {
      for (int j = 0; j < 2; j++)
	if (sw_if_index[j] != ~0)
	  (void) vnet_delete_loopback_interface (sw_if_index[j]);
    }
  else
    {
      clib_warning ("graph frames did not quiesce; preserving test loopbacks");
      rv = 1;
    }

done:
  vec_free (data);
  vec_free (appns_id);

  return rv;
}

static int
tcp_test_rto (vlib_main_t *vm, unformat_input_t *input)
{
  return tcp_test_rto_reduce_once_e2e (vm, input);
}

/* Two RSTs for one half-open connection can be processed by the same graph
 * dispatch. A failed connect must deliver one refusal and one half-open
 * cleanup, regardless of how many copies of the RST arrive in that dispatch.
 */
typedef struct
{
  u32 buffer_indices[2];
  volatile u32 n_connected;
  volatile u32 n_refused;
  volatile u32 n_cleanup;
  volatile u8 done;
  volatile u8 in_flight;
} tcp_test_rst_burst_ctx_t;

static tcp_test_rst_burst_ctx_t tcp_test_rst_burst_ctx;

static int
tcp_test_rst_connected_callback (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  tcp_test_rst_burst_ctx.n_connected++;
  if (err == SESSION_E_REFUSED)
    tcp_test_rst_burst_ctx.n_refused++;
  return placeholder_session_connected_callback (app_index, api_context, s, err);
}

static void
tcp_test_rst_cleanup_callback (session_t *s)
{
  tcp_test_rst_burst_ctx.n_cleanup++;
}

static void
tcp_test_rst_burst_rpc (void *arg)
{
  tcp_test_rst_burst_ctx_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  vlib_frame_t *frame = vlib_get_frame_to_node (vm, tcp4_syn_sent_node.index);
  vlib_node_runtime_t *node = vlib_node_get_runtime (vm, tcp4_syn_sent_node.index);
  u32 *to = vlib_frame_vector_args (frame);

  to[0] = a->buffer_indices[0];
  to[1] = a->buffer_indices[1];
  frame->n_vectors = 2;
  tcp4_syn_sent_node.function (vm, node, frame);
  vlib_frame_free (vm, frame);
  a->done = 1;
}

static int
tcp_test_rst_burst (vlib_main_t *vm, unformat_input_t *input)
{
  tcp_e2e_params_t params = {
    .name = "rst_burst",
    .client_addr = 0x14141401,
    .server_addr = 0x15151501,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2249,
    .client_port = 0,
    .secret = 2248,
    .client_only = 1,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_test_rst_burst_ctx_t *a = &tcp_test_rst_burst_ctx;
  tcp_connection_t *tc;
  application_t *app;
  u32 buffer_indices[2] = { VLIB_BUFFER_INVALID_INDEX, VLIB_BUFFER_INVALID_INDEX };
  clib_thread_index_t thread_index;
  u32 n_buffers, tries, i;
  u8 buffers_enqueued = 0;
  int rv = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  if (!TCP_TEST_I ((!a->in_flight), "rst_burst: previous test completed"))
    return 1;
  clib_memset (a, 0, sizeof (*a));
  a->in_flight = 1;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "rst_burst: half-open setup"))
    {
      rv = 1;
      goto cleanup;
    }

  tc = ctx->client_tc;
  thread_index = tc->c_thread_index;
  app = application_get (ctx->client_index);
  app->cb_fns.session_connected_callback = tcp_test_rst_connected_callback;
  app->cb_fns.half_open_cleanup_callback = tcp_test_rst_cleanup_callback;

  /* The client-only setup adds no routes, so the real handshake cannot
   * complete before the RSTs. Cleanup notifications may arrive on the control
   * thread. */
  if (!TCP_TEST_I ((tc->state == TCP_STATE_SYN_SENT), "rst_burst: connection starts in SYN_SENT"))
    {
      rv = 1;
      goto cleanup;
    }

  n_buffers = vlib_buffer_alloc (vm, buffer_indices, 2);
  if (!TCP_TEST_I ((n_buffers == 2), "rst_burst: allocate RST buffers"))
    {
      if (n_buffers)
	/* coverity[overrun-buffer-val] - n_buffers is at most the 2 buffers requested */
	vlib_buffer_free (vm, buffer_indices, n_buffers);
      buffer_indices[0] = VLIB_BUFFER_INVALID_INDEX;
      rv = 1;
      goto cleanup;
    }

  for (i = 0; i < 2; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, buffer_indices[i]);
      tcp_header_t *tcp;

      vlib_buffer_reset (b);
      b->current_length = sizeof (*tcp);
      vnet_buffer (b)->tcp.hdr_offset = 0;
      vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
      vnet_buffer (b)->tcp.seq_number = tc->rcv_nxt;
      vnet_buffer (b)->tcp.seq_end = tc->rcv_nxt;
      vnet_buffer (b)->tcp.ack_number = tc->snd_nxt;

      tcp = vlib_buffer_get_current (b);
      clib_memset (tcp, 0, sizeof (*tcp));
      tcp->src_port = tc->c_rmt_port;
      tcp->dst_port = tc->c_lcl_port;
      tcp->ack_number = clib_host_to_net_u32 (tc->snd_nxt);
      tcp->data_offset_and_reserved = 5 << 4;
      tcp->flags = TCP_FLAG_ACK | TCP_FLAG_RST;
    }

  clib_memcpy (a->buffer_indices, buffer_indices, sizeof (buffer_indices));
  buffers_enqueued = 1;
  session_send_rpc_evt_to_thread (thread_index, tcp_test_rst_burst_rpc, a);
  for (tries = 0; (!a->done || !a->n_connected || !a->n_cleanup) && tries < 1000; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((a->done && a->n_connected && a->n_cleanup),
		   "rst_burst: RST dispatch and notifications completed"))
    /* Keep the RPC arguments, apps and loopbacks alive until cleanup finishes. */
    return 1;

  if (!TCP_TEST_I ((a->n_refused == 1), "rst_burst: one refused notification (got %u)",
		   a->n_refused))
    rv = 1;
  if (!TCP_TEST_I ((a->n_cleanup == 1), "rst_burst: one cleanup notification (got %u)",
		   a->n_cleanup))
    rv = 1;
  if (!TCP_TEST_I ((a->n_connected == 1), "rst_burst: one connect notification (got %u)",
		   a->n_connected))
    rv = 1;

cleanup:
  if (!buffers_enqueued && buffer_indices[0] != VLIB_BUFFER_INVALID_INDEX)
    vlib_buffer_free (vm, buffer_indices, 2);
  if (ctx->routes_added)
    {
      session_add_del_route_via_lookup_in_table (ctx->client_vrf, ctx->server_vrf,
						 &ctx->intf_addr[1], 32, 0 /* is_add */);
      session_add_del_route_via_lookup_in_table (ctx->server_vrf, ctx->client_vrf,
						 &ctx->intf_addr[0], 32, 0 /* is_add */);
      ctx->routes_added = 0;
    }
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  else
    a->in_flight = 0;
  return rv;
}

/* Data on a SYN-ACK follows the SYN in sequence space. It must be delivered to
 * the app, not dropped as old after rcv_nxt already moved past it, as that
 * acks data that is lost. Data on a SYN, in a simultaneous open, is not read,
 * so it must not be acked either */
#define TCP_TEST_SYN_DATA_LEN 100

typedef struct
{
  tcp_e2e_ctx_t *ctx;
  u32 irs;
  u8 is_ack;
} tcp_test_syn_data_args_t;

static volatile u32 tcp_test_syn_data_n_rx;

static int
tcp_test_syn_data_rx_callback (session_t *s)
{
  tcp_test_syn_data_n_rx++;
  return 0;
}

/* Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_syn_data_steps (void *arg)
{
  tcp_test_syn_data_args_t *a = arg;
  tcp_connection_t *tc = a->ctx->client_tc;
  vlib_main_t *vm = vlib_get_main ();
  vlib_node_runtime_t *node;
  vlib_frame_t *frame;
  tcp_header_t *tcp;
  vlib_buffer_t *b;
  u32 bi, i, *to;
  u8 *data;

  if (!TCP_TEST_I ((vlib_buffer_alloc (vm, &bi, 1) == 1), "syn_data: allocate buffer"))
    return 1;

  b = vlib_get_buffer (vm, bi);
  vlib_buffer_reset (b);
  b->current_length = sizeof (*tcp) + TCP_TEST_SYN_DATA_LEN;
  vnet_buffer (b)->tcp.hdr_offset = 0;
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
  vnet_buffer (b)->tcp.seq_number = a->irs;
  /* As tcp_input_lookup_buffer sets it, without the SYN */
  vnet_buffer (b)->tcp.seq_end = a->irs + TCP_TEST_SYN_DATA_LEN;
  vnet_buffer (b)->tcp.ack_number = tc->snd_nxt;
  vnet_buffer (b)->tcp.data_offset = sizeof (*tcp);
  vnet_buffer (b)->tcp.data_len = TCP_TEST_SYN_DATA_LEN;

  tcp = vlib_buffer_get_current (b);
  clib_memset (tcp, 0, sizeof (*tcp));
  tcp->src_port = tc->c_rmt_port;
  tcp->dst_port = tc->c_lcl_port;
  tcp->seq_number = clib_host_to_net_u32 (a->irs);
  tcp->ack_number = a->is_ack ? clib_host_to_net_u32 (tc->snd_nxt) : 0;
  tcp->data_offset_and_reserved = 5 << 4;
  tcp->flags = TCP_FLAG_SYN | (a->is_ack ? TCP_FLAG_ACK : 0);
  tcp->window = clib_host_to_net_u16 (65535);
  data = (u8 *) (tcp + 1);
  for (i = 0; i < TCP_TEST_SYN_DATA_LEN; i++)
    data[i] = i;

  frame = vlib_get_frame_to_node (vm, tcp4_syn_sent_node.index);
  node = vlib_node_get_runtime (vm, tcp4_syn_sent_node.index);
  to = vlib_frame_vector_args (frame);
  to[0] = bi;
  frame->n_vectors = 1;
  /* Frees the buffer */
  tcp4_syn_sent_node.function (vm, node, frame);
  vlib_frame_free (vm, frame);
  return 0;
}

static int
tcp_test_syn_data_one (vlib_main_t *vm, u8 is_ack)
{
  tcp_e2e_params_t params = {
    .name = "syn_data",
    .client_addr = 0x36363601,
    .server_addr = 0x37373701,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2289,
    .client_port = 0,
    .secret = 2288,
    .client_only = 1,
  };
  const char *what = is_ack ? "syn-ack" : "syn";
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_test_syn_data_args_t args = { .ctx = ctx, .irs = 1 << 20, .is_ack = is_ack };
  u8 rx[TCP_TEST_SYN_DATA_LEN], want[TCP_TEST_SYN_DATA_LEN];
  tcp_connection_t *tc;
  application_t *app;
  u32 n_data, tries, i;
  session_t *s;
  int rv = 0;

  tcp_test_syn_data_n_rx = 0;
  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "syn_data %s: half-open setup", what))
    {
      rv = 1;
      goto done;
    }

  /* No routes, so only the injected segment can move the half-open on */
  if (!TCP_TEST_I ((ctx->client_tc->state == TCP_STATE_SYN_SENT),
		   "syn_data %s: connection starts in SYN_SENT", what))
    {
      rv = 1;
      goto done;
    }
  app = application_get (ctx->client_index);
  app->cb_fns.builtin_app_rx_callback = tcp_test_syn_data_rx_callback;

  if (tcp_e2e_call_on_thread (vm, ctx->client_tc->c_thread_index, tcp_test_syn_data_steps, &args))
    {
      rv = 1;
      goto done;
    }

  for (tries = 0; connected_session_index == ~0 && tries < 100; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((connected_session_index != ~0), "syn_data %s: app notified of connect", what))
    {
      rv = 1;
      goto done;
    }
  /* Let the rx notification, if any, reach the app */
  for (tries = 0; is_ack && !tcp_test_syn_data_n_rx && tries < 100; tries++)
    tcp_e2e_pump (vm, 1e-3);

  tcp_e2e_wait_pools (vm);
  s = session_get (connected_session_index, connected_session_thread);
  tc = (tcp_connection_t *) session_get_transport (s);
  n_data = svm_fifo_max_dequeue (s->rx_fifo);

  if (!TCP_TEST_I ((tc->state == (is_ack ? TCP_STATE_ESTABLISHED : TCP_STATE_SYN_RCVD)),
		   "syn_data %s: state %U", what, format_tcp_state, tc->state))
    rv = 1;
  if (!TCP_TEST_I ((tc->irs == args.irs), "syn_data %s: irs %u expected %u", what, tc->irs,
		   args.irs))
    rv = 1;

  if (!is_ack)
    {
      /* Only the SYN is acked, the peer retransmits the data */
      if (!TCP_TEST_I ((tc->rcv_nxt == args.irs + 1), "syn_data %s: rcv_nxt %u expected %u", what,
		       tc->rcv_nxt, args.irs + 1))
	rv = 1;
      if (!TCP_TEST_I ((n_data == 0), "syn_data %s: rx fifo has %u bytes expected 0", what, n_data))
	rv = 1;
      goto done;
    }

  /* The data, after the SYN, is received and in the app's fifo */
  if (!TCP_TEST_I ((tc->rcv_nxt == args.irs + 1 + TCP_TEST_SYN_DATA_LEN),
		   "syn_data %s: rcv_nxt %u expected %u", what, tc->rcv_nxt,
		   args.irs + 1 + TCP_TEST_SYN_DATA_LEN))
    rv = 1;
  if (!TCP_TEST_I ((n_data == TCP_TEST_SYN_DATA_LEN),
		   "syn_data %s: rx fifo has %u bytes expected %u", what, n_data,
		   TCP_TEST_SYN_DATA_LEN))
    {
      rv = 1;
      goto done;
    }
  for (i = 0; i < TCP_TEST_SYN_DATA_LEN; i++)
    want[i] = i;
  svm_fifo_peek (s->rx_fifo, 0, TCP_TEST_SYN_DATA_LEN, rx);
  if (!TCP_TEST_I ((!memcmp (rx, want, sizeof (rx))), "syn_data %s: rx data matches", what))
    rv = 1;
  if (!TCP_TEST_I ((tcp_test_syn_data_n_rx > 0), "syn_data %s: app notified of rx data", what))
    rv = 1;

done:
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_syn_data (vlib_main_t *vm, unformat_input_t *input)
{
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  rv = tcp_test_syn_data_one (vm, 1 /* is_ack */);
  rv |= tcp_test_syn_data_one (vm, 0 /* is_ack */);
  return rv;
}

/* A FIN queues a closing notification. If an RST for the same connection is
 * processed later in the same dispatch, it moves the connection to CLOSED
 * while the disconnect remains queued. The queued notification must then be
 * delivered as a transport-closed notification. */
/* Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_fin_rst_burst_steps (void *arg)
{
  tcp_e2e_ctx_t *ctx = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc;
  app_worker_t *app_wrk;
  session_event_t *events;
  u32 buffer_indices[2] = { VLIB_BUFFER_INVALID_INDEX, VLIB_BUFFER_INVALID_INDEX };
  u32 initial_rcv_nxt;
  clib_thread_index_t thread_index;
  uword n_events_before, n_events, n_disconnected = 0;
  uword n_transport_closed = 0, n_reset = 0, i;
  u32 n_buffers;
  u8 buffers_enqueued = 0;
  int rv = 0;

  tc = ctx->client_tc;
  thread_index = tc->c_thread_index;
  app_wrk = application_get_default_worker (application_get (ctx->client_index));
  events = app_wrk->wrk_evts[thread_index];
  n_events_before = clib_fifo_elts (events);
  initial_rcv_nxt = tc->rcv_nxt;

  if (!TCP_TEST_I ((tc->state == TCP_STATE_ESTABLISHED),
		   "fin_rst_burst: connection starts in ESTABLISHED"))
    {
      rv = 1;
      goto cleanup;
    }

  n_buffers = vlib_buffer_alloc (vm, buffer_indices, 2);
  if (!TCP_TEST_I ((n_buffers == 2), "fin_rst_burst: allocate FIN/RST buffers"))
    {
      if (n_buffers)
	/* coverity[overrun-buffer-val] - n_buffers is at most the 2 buffers requested */
	vlib_buffer_free (vm, buffer_indices, n_buffers);
      buffer_indices[0] = VLIB_BUFFER_INVALID_INDEX;
      rv = 1;
      goto cleanup;
    }

  for (i = 0; i < 2; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, buffer_indices[i]);
      tcp_header_t *tcp;
      u32 seq = initial_rcv_nxt + (i != 0);

      vlib_buffer_reset (b);
      b->current_length = sizeof (*tcp);
      vnet_buffer (b)->tcp.hdr_offset = 0;
      vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
      vnet_buffer (b)->tcp.seq_number = seq;
      /* tcp_input_lookup_buffer leaves FIN out of seq_end; the FIN handler
       * accounts for it when it advances rcv_nxt. */
      vnet_buffer (b)->tcp.seq_end = seq;
      vnet_buffer (b)->tcp.ack_number = tc->snd_nxt;

      tcp = vlib_buffer_get_current (b);
      clib_memset (tcp, 0, sizeof (*tcp));
      tcp->src_port = tc->c_rmt_port;
      tcp->dst_port = tc->c_lcl_port;
      tcp->seq_number = clib_host_to_net_u32 (seq);
      tcp->ack_number = clib_host_to_net_u32 (tc->snd_nxt);
      tcp->data_offset_and_reserved = 5 << 4;
      tcp->flags = TCP_FLAG_ACK | (i == 0 ? TCP_FLAG_FIN : TCP_FLAG_RST);
    }

  {
    vlib_frame_t *frame = vlib_get_frame_to_node (vm, tcp4_established_node.index);
    vlib_node_runtime_t *node = vlib_node_get_runtime (vm, tcp4_established_node.index);
    u32 *to = vlib_frame_vector_args (frame);
    to[0] = buffer_indices[0];
    to[1] = buffer_indices[1];
    frame->n_vectors = 2;
    buffers_enqueued = 1;
    tcp4_established_node.function (vm, node, frame);
    vlib_frame_free (vm, frame);
  }

  if (!TCP_TEST_I ((tc->state == TCP_STATE_CLOSED),
		   "fin_rst_burst: RST closes connection after FIN"))
    rv = 1;

  n_events = clib_fifo_elts (events);
  for (i = n_events_before; i < n_events; i++)
    {
      session_event_t *event = events + clib_fifo_elt_index (events, i);
      if (event->event_type == SESSION_CTRL_EVT_DISCONNECTED)
	n_disconnected++;
      else if (event->event_type == SESSION_CTRL_EVT_TRANSPORT_CLOSED)
	n_transport_closed++;
      else if (event->event_type == SESSION_CTRL_EVT_RESET)
	n_reset++;
    }

  if (!TCP_TEST_I ((n_events - n_events_before == 2),
		   "fin_rst_burst: two close events queued (got %lu)", n_events - n_events_before))
    rv = 1;
  if (!TCP_TEST_I ((n_disconnected == 1), "fin_rst_burst: one disconnect notification (got %lu)",
		   n_disconnected))
    rv = 1;
  if (!TCP_TEST_I ((n_transport_closed == 1),
		   "fin_rst_burst: one transport-closed notification (got %lu)",
		   n_transport_closed))
    rv = 1;
  if (!TCP_TEST_I ((n_reset == 0),
		   "fin_rst_burst: no reset notification for a FIN/RST close (got %lu)", n_reset))
    rv = 1;

cleanup:
  if (!buffers_enqueued && buffer_indices[0] != VLIB_BUFFER_INVALID_INDEX)
    vlib_buffer_free (vm, buffer_indices, 2);
  return rv;
}

static int
tcp_test_fin_rst_burst (vlib_main_t *vm, unformat_input_t *input)
{
  tcp_e2e_params_t params = {
    .name = "fin_rst_burst",
    .client_addr = 0x18181801,
    .server_addr = 0x19191901,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2253,
    .client_port = 0,
    .secret = 2252,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  int rv = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "fin_rst_burst: e2e setup"))
    rv = 1;
  else
    rv = tcp_e2e_call_on_thread (vm, ctx->client_tc->c_thread_index, tcp_test_fin_rst_burst_steps,
				 ctx);

  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* The fin-wait-2 and close-wait timers re-arm at expiry if the peer made progress since they were
 * armed, and close the connection otherwise. The tests arm them for longer than they run and make
 * them expire once the traffic they wait for is in, so the outcome doesn't depend on how fast the
 * test runs */
#define TCP_TEST_WAITCLOSE_TIME	     (60 / TCP_TIMER_TICK)
#define TCP_TEST_WAITCLOSE_N_ROUNDS  3
#define TCP_TEST_WAITCLOSE_MAX_FIRES 10
#define TCP_TEST_WAITCLOSE_TRIES     1000

typedef struct
{
  u32 c_index;
  clib_thread_index_t thread_index;
  /* As of the last expiry: what the timer saw when it was armed, and whether the peer made
   * progress since */
  u32 snapshot;
  u8 progress;
} tcp_test_waitclose_args_t;

/* What the timer tracks: data received in FIN_WAIT_2, data acked in CLOSE_WAIT */
static u32
tcp_test_waitclose_seq (tcp_connection_t *tc)
{
  return tc->state == TCP_STATE_FIN_WAIT_2 ? tc->rcv_nxt : tc->snd_una;
}

static u32
tcp_test_waitclose_snapshot (tcp_connection_t *tc)
{
  return tc->state == TCP_STATE_FIN_WAIT_2 ? tc->finwait2_rcv_nxt : tc->closewait_snd_una;
}

/* Runs on the connection's thread, see tcp_e2e_call_on_thread. Makes the waitclose timer expire on
 * the next tick */
static int
tcp_test_waitclose_expire (void *arg)
{
  tcp_test_waitclose_args_t *a = arg;
  tcp_connection_t *tc;

  tc = tcp_connection_get_if_valid (a->c_index, a->thread_index);
  if (!tc || tc->timers[TCP_TIMER_WAITCLOSE] == TCP_TIMER_HANDLE_INVALID)
    return -1;
  a->snapshot = tcp_test_waitclose_snapshot (tc);
  a->progress = tcp_test_waitclose_seq (tc) != a->snapshot;
  tcp_timer_update (&tcp_get_worker (a->thread_index)->timer_wheel, tc, TCP_TIMER_WAITCLOSE, 1);
  return 0;
}

/* Expires the waitclose timer of a connection in state and pumps until the timer either re-armed,
 * which takes a new snapshot, or moved the connection out of state */
static int
tcp_test_waitclose_fire (vlib_main_t *vm, tcp_test_waitclose_args_t *a, tcp_state_t state)
{
  tcp_connection_t *tc;
  u32 tries;

  if (tcp_e2e_call_on_thread (vm, a->thread_index, tcp_test_waitclose_expire, a))
    return -1;
  for (tries = 0; tries < TCP_TEST_WAITCLOSE_TRIES; tries++)
    {
      tcp_e2e_pump (vm, 1e-3);
      tc = tcp_connection_get_if_valid (a->c_index, a->thread_index);
      if (!tc || tc->state != state || tcp_test_waitclose_snapshot (tc) != a->snapshot)
	return 0;
    }
  return -1;
}

/* Expires the timer until it finds no progress, which must move the connection out of state. Data
 * the peer was sent before it went idle may still be acked */
static int
tcp_test_waitclose_fire_idle (vlib_main_t *vm, tcp_test_waitclose_args_t *a, tcp_state_t state)
{
  tcp_connection_t *tc;
  u32 i;

  for (i = 0; i < TCP_TEST_WAITCLOSE_MAX_FIRES; i++)
    {
      if (tcp_test_waitclose_fire (vm, a, state))
	return -1;
      tc = tcp_connection_get_if_valid (a->c_index, a->thread_index);
      if (!tc || tc->state != state)
	return a->progress ? -1 : 0;
    }
  return -1;
}

/* Pumps until the peer made progress since the timer was armed */
static int
tcp_test_waitclose_wait_progress (vlib_main_t *vm, tcp_test_waitclose_args_t *a)
{
  tcp_connection_t *tc;
  u32 tries;

  for (tries = 0; tries < TCP_TEST_WAITCLOSE_TRIES; tries++)
    {
      if (!(tc = tcp_connection_get_if_valid (a->c_index, a->thread_index)))
	return -1;
      if (tcp_test_waitclose_seq (tc) != tcp_test_waitclose_snapshot (tc))
	return 0;
      tcp_e2e_pump (vm, 1e-3);
    }
  return -1;
}

/* An app that only shut down its tx side keeps reading. While the peer keeps sending, the
 * fin-wait-2 timer must not close the connection. Once the peer goes idle, or once the app fully
 * closes, it must. */
#define TCP_TEST_HALF_CLOSE_SEND_LEN 100

static u32 tcp_test_half_close_n_rx;

static int
tcp_test_half_close_rx_callback (session_t *s)
{
  tcp_test_half_close_n_rx += svm_fifo_max_dequeue_cons (s->rx_fifo);
  svm_fifo_dequeue_drop_all (s->rx_fifo);
  return 0;
}

/* The server keeps sending after the client's FIN */
static void
tcp_test_half_close_disconnect_callback (session_t *s)
{
}

static void
tcp_test_half_close_reset_callback (session_t *s)
{
  vnet_disconnect_args_t da = {
    .handle = session_handle (s),
    .app_index = app_worker_get (s->app_wrk_index)->app_index,
  };
  vnet_disconnect_session (&da);
}

static u64
tcp_test_finwait2_timeouts (void)
{
  tcp_main_t *tm = vnet_get_tcp_main ();
  u64 total = 0;
  u32 i;

  for (i = 0; i < vec_len (tm->wrk); i++)
    total += tcp_get_worker (i)->stats.to_finwait2;
  return total;
}

typedef struct
{
  session_handle_t sh;
  u32 app_index;
  u8 is_close;
} tcp_test_half_close_app_args_t;

/* Runs on the session's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_half_close_app_close (void *arg)
{
  tcp_test_half_close_app_args_t *a = arg;

  if (a->is_close)
    {
      vnet_disconnect_args_t da = { .handle = a->sh, .app_index = a->app_index };
      return vnet_disconnect_session (&da);
    }

  vnet_shutdown_args_t sa = { .handle = a->sh, .app_index = a->app_index };
  return vnet_shutdown_session (&sa);
}

/* Runs on the session's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_half_close_send (void *arg)
{
  session_handle_t *sh = arg;
  u8 data[TCP_TEST_HALF_CLOSE_SEND_LEN] = {};
  session_t *s;

  if (!(s = session_get_from_handle_if_valid (*sh)))
    return -1;
  if (svm_fifo_enqueue (s->tx_fifo, sizeof (data), data) != sizeof (data))
    return -1;
  if (svm_fifo_set_event (s->tx_fifo))
    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
  return 0;
}

/* Sends from the server and pumps until the client received it */
static int
tcp_test_half_close_send_wait (vlib_main_t *vm, session_handle_t server_sh,
			       clib_thread_index_t server_thread, tcp_test_waitclose_args_t *a)
{
  if (tcp_e2e_call_on_thread (vm, server_thread, tcp_test_half_close_send, &server_sh))
    return -1;
  return tcp_test_waitclose_wait_progress (vm, a);
}

static int
tcp_test_half_close_one (vlib_main_t *vm, u8 app_closes)
{
  tcp_e2e_params_t params = {
    .name = "half_close",
    .client_addr = 0x3c3c3c01,
    .server_addr = 0x3d3d3d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2297,
    .client_port = 0,
    .secret = 2296,
  };
  const char *what = app_closes ? "app closes" : "app reads";
  u32 client_c_index, finwait2_time, closewait_time, tries, i;
  tcp_test_half_close_app_args_t args;
  tcp_test_waitclose_args_t wa;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  clib_thread_index_t client_thread, server_thread;
  session_handle_t client_sh, server_sh;
  u64 n_timeouts;
  tcp_connection_t *tc;
  application_t *app;
  int rv = 0;

  finwait2_time = tcp_cfg.finwait2_time;
  closewait_time = tcp_cfg.closewait_time;
  tcp_cfg.finwait2_time = TCP_TEST_WAITCLOSE_TIME;
  /* The server stays in CLOSE_WAIT for the whole test */
  tcp_cfg.closewait_time = TCP_TEST_WAITCLOSE_TIME;
  tcp_test_half_close_n_rx = 0;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "half_close %s: e2e setup", what))
    {
      rv = 1;
      goto done;
    }

  app = application_get (ctx->client_index);
  app->cb_fns.builtin_app_rx_callback = tcp_test_half_close_rx_callback;
  app = application_get (ctx->server_index);
  app->cb_fns.session_disconnect_callback = tcp_test_half_close_disconnect_callback;
  app->cb_fns.session_reset_callback = tcp_test_half_close_reset_callback;

  client_sh = session_handle (ctx->client_s);
  client_c_index = ctx->client_tc->c_c_index;
  client_thread = ctx->client_tc->c_thread_index;
  server_sh = session_make_handle (accepted_session_index, accepted_session_thread);
  server_thread = accepted_session_thread;
  n_timeouts = tcp_test_finwait2_timeouts ();

  args = (tcp_test_half_close_app_args_t) { .sh = client_sh, .app_index = ctx->client_index };
  if (!TCP_TEST_I (
	(tcp_e2e_call_on_thread (vm, client_thread, tcp_test_half_close_app_close, &args) == 0),
	"half_close %s: client shuts down tx", what))
    {
      rv = 1;
      goto done;
    }

  for (tries = 0; tries < 100; tries++)
    {
      tc = tcp_connection_get_if_valid (client_c_index, client_thread);
      if (!tc || tc->state == TCP_STATE_FIN_WAIT_2)
	break;
      tcp_e2e_pump (vm, 1e-3);
    }
  if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_FIN_WAIT_2), "half_close %s: client in FIN_WAIT_2",
		   what))
    {
      rv = 1;
      goto done;
    }

  /* The peer keeps sending, so every expiry finds new data */
  wa = (tcp_test_waitclose_args_t) { .c_index = client_c_index, .thread_index = client_thread };
  for (i = 0; i < TCP_TEST_WAITCLOSE_N_ROUNDS; i++)
    {
      if (!TCP_TEST_I ((tcp_test_half_close_send_wait (vm, server_sh, server_thread, &wa) == 0),
		       "half_close %s: round %u data arrives", what, i) ||
	  !TCP_TEST_I ((tcp_test_waitclose_fire (vm, &wa, TCP_STATE_FIN_WAIT_2) == 0),
		       "half_close %s: round %u fin-wait-2 timer expires", what, i))
	{
	  rv = 1;
	  goto done;
	}
      tc = tcp_connection_get_if_valid (client_c_index, client_thread);
      if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_FIN_WAIT_2),
		       "half_close %s: round %u client still in FIN_WAIT_2 while data arrives "
		       "(state %U)",
		       what, i, format_tcp_state, tc ? tc->state : TCP_STATE_CLOSED))
	{
	  rv = 1;
	  goto done;
	}
    }
  if (!TCP_TEST_I ((tcp_test_finwait2_timeouts () == n_timeouts),
		   "half_close %s: no fin-wait-2 timeout while data arrives", what))
    rv = 1;
  if (!TCP_TEST_I (
	(tcp_test_half_close_n_rx == TCP_TEST_WAITCLOSE_N_ROUNDS * TCP_TEST_HALF_CLOSE_SEND_LEN),
	"half_close %s: client read %u bytes", what, tcp_test_half_close_n_rx))
    rv = 1;

  if (app_closes)
    {
      /* Data that arrives after the app closed doesn't keep the connection */
      args.is_close = 1;
      if (!TCP_TEST_I (
	    (tcp_e2e_call_on_thread (vm, client_thread, tcp_test_half_close_app_close, &args) == 0),
	    "half_close %s: client closes", what) ||
	  !TCP_TEST_I ((tcp_test_half_close_send_wait (vm, server_sh, server_thread, &wa) == 0),
		       "half_close %s: data arrives after the close", what) ||
	  !TCP_TEST_I ((tcp_test_waitclose_fire (vm, &wa, TCP_STATE_FIN_WAIT_2) == 0),
		       "half_close %s: fin-wait-2 timer expires", what))
	{
	  rv = 1;
	  goto done;
	}
    }
  else if (!TCP_TEST_I ((tcp_test_waitclose_fire_idle (vm, &wa, TCP_STATE_FIN_WAIT_2) == 0),
			"half_close %s: fin-wait-2 timer expires with the peer idle", what))
    {
      rv = 1;
      goto done;
    }

  tc = tcp_connection_get_if_valid (client_c_index, client_thread);
  if (!TCP_TEST_I ((!tc || tc->state == TCP_STATE_CLOSED),
		   "half_close %s: client closed (state %U)", what, format_tcp_state,
		   tc ? tc->state : TCP_STATE_CLOSED))
    rv = 1;
  if (!TCP_TEST_I ((tcp_test_finwait2_timeouts () == n_timeouts + 1),
		   "half_close %s: one fin-wait-2 timeout (got %lu)", what,
		   tcp_test_finwait2_timeouts () - n_timeouts))
    rv = 1;

done:
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  tcp_cfg.finwait2_time = finwait2_time;
  tcp_cfg.closewait_time = closewait_time;
  return rv;
}

static int
tcp_test_half_close (vlib_main_t *vm, unformat_input_t *input)
{
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  rv = tcp_test_half_close_one (vm, 0 /* app_closes */);
  rv |= tcp_test_half_close_one (vm, 1 /* app_closes */);
  return rv;
}

/* After the peer's FIN, the app may still send, e.g., the reply to a request the FIN ended. While
 * the peer acks that data, the close-wait timer must not close the connection, also once the app
 * closes with data still queued. Once acks stop, it must. */
#define TCP_TEST_CLOSE_WAIT_READ (2 << 10)

static u8 tcp_test_close_wait_rx_paused;

static int
tcp_test_close_wait_rx_callback (session_t *s)
{
  if (!tcp_test_close_wait_rx_paused)
    svm_fifo_dequeue_drop_all (s->rx_fifo);
  return 0;
}

/* Runs on the session's thread, see tcp_e2e_call_on_thread. Reads a chunk and lets tcp open its
 * window */
static int
tcp_test_close_wait_read (void *arg)
{
  session_handle_t *sh = arg;
  session_t *s;
  u32 n;

  if (!(s = session_get_from_handle_if_valid (*sh)))
    return -1;
  n = clib_min (svm_fifo_max_dequeue_cons (s->rx_fifo), TCP_TEST_CLOSE_WAIT_READ);
  svm_fifo_dequeue_drop (s->rx_fifo, n);
  if (svm_fifo_needs_deq_ntf (s->rx_fifo, n))
    {
      svm_fifo_clear_deq_ntf (s->rx_fifo);
      session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX);
    }
  return 0;
}

/* Runs on the session's thread, see tcp_e2e_call_on_thread. Fills the tx fifo */
static int
tcp_test_close_wait_fill (void *arg)
{
  session_handle_t *sh = arg;
  static u8 data[4 << 10];
  session_t *s;
  u32 n;

  if (!(s = session_get_from_handle_if_valid (*sh)))
    return -1;
  while ((n = clib_min (svm_fifo_max_enqueue_prod (s->tx_fifo), sizeof (data))))
    if (svm_fifo_enqueue (s->tx_fifo, n, data) != n)
      return -1;
  if (svm_fifo_set_event (s->tx_fifo))
    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
  return 0;
}

static u64
tcp_test_close_wait_timeouts (u8 with_data)
{
  tcp_main_t *tm = vnet_get_tcp_main ();
  u64 total = 0;
  u32 i;

  for (i = 0; i < vec_len (tm->wrk); i++)
    {
      tcp_worker_ctx_t *wrk = tcp_get_worker (i);
      total += with_data ? wrk->stats.to_closewait2 : wrk->stats.to_closewait;
    }
  return total;
}

static int
tcp_test_close_wait_one (vlib_main_t *vm, u8 app_closes)
{
  tcp_e2e_params_t params = {
    .name = "close_wait",
    .client_addr = 0x3e3e3e01,
    .server_addr = 0x3f3f3f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2299,
    .client_port = 0,
    .secret = 2298,
    /* The client's window is smaller than what the server can queue */
    .rx_fifo_size = 4 << 10,
    .tx_fifo_size = 32 << 10,
  };
  const char *what = app_closes ? "app closes" : "app sends";
  u32 server_c_index, finwait2_time, closewait_time, tries, i;
  tcp_test_half_close_app_args_t args;
  tcp_test_waitclose_args_t wa;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  clib_thread_index_t client_thread, server_thread;
  session_handle_t client_sh, server_sh;
  tcp_connection_t *tc = 0;
  application_t *app;
  u64 n_timeouts;
  int rv = 0, rpc_rv;

  finwait2_time = tcp_cfg.finwait2_time;
  closewait_time = tcp_cfg.closewait_time;
  tcp_cfg.closewait_time = TCP_TEST_WAITCLOSE_TIME;
  /* The client stays in FIN_WAIT_2 for the whole test */
  tcp_cfg.finwait2_time = TCP_TEST_WAITCLOSE_TIME;
  tcp_test_close_wait_rx_paused = 0;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "close_wait %s: e2e setup", what))
    {
      rv = 1;
      goto done;
    }

  app = application_get (ctx->client_index);
  app->cb_fns.builtin_app_rx_callback = tcp_test_close_wait_rx_callback;
  app = application_get (ctx->server_index);
  app->cb_fns.session_disconnect_callback = tcp_test_half_close_disconnect_callback;
  app->cb_fns.session_reset_callback = tcp_test_half_close_reset_callback;

  client_sh = session_handle (ctx->client_s);
  client_thread = ctx->client_tc->c_thread_index;
  server_sh = session_make_handle (accepted_session_index, accepted_session_thread);
  server_thread = accepted_session_thread;
  server_c_index = session_get_from_handle (server_sh)->connection_index;
  n_timeouts = tcp_test_close_wait_timeouts (app_closes);

  args.sh = client_sh;
  args.app_index = ctx->client_index;
  args.is_close = 0;
  if (!TCP_TEST_I (
	(tcp_e2e_call_on_thread (vm, client_thread, tcp_test_half_close_app_close, &args) == 0),
	"close_wait %s: client shuts down tx", what))
    {
      rv = 1;
      goto done;
    }

  for (tries = 0; tries < 100; tries++)
    {
      tc = tcp_connection_get_if_valid (server_c_index, server_thread);
      if (!tc || tc->state == TCP_STATE_CLOSE_WAIT)
	break;
      tcp_e2e_pump (vm, 1e-3);
    }
  if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_CLOSE_WAIT), "close_wait %s: server in CLOSE_WAIT",
		   what))
    {
      rv = 1;
      goto done;
    }

  if (app_closes)
    {
      /* Queue more than the client's window, then close with the rest still queued */
      tcp_test_close_wait_rx_paused = 1;
      if (!TCP_TEST_I (
	    (tcp_e2e_call_on_thread (vm, server_thread, tcp_test_close_wait_fill, &server_sh) == 0),
	    "close_wait %s: server queues data", what))
	{
	  rv = 1;
	  goto done;
	}
      args.sh = server_sh;
      args.app_index = ctx->server_index;
      args.is_close = 1;
      if (!TCP_TEST_I (
	    (tcp_e2e_call_on_thread (vm, server_thread, tcp_test_half_close_app_close, &args) == 0),
	    "close_wait %s: server closes", what))
	{
	  rv = 1;
	  goto done;
	}
    }

  /* The client keeps acking new data, so every expiry finds progress. If the app closed, the
   * client reads a chunk each round, which opens its window for more of the queued data */
  wa = (tcp_test_waitclose_args_t) { .c_index = server_c_index, .thread_index = server_thread };
  for (i = 0; i < TCP_TEST_WAITCLOSE_N_ROUNDS; i++)
    {
      if (app_closes)
	rpc_rv = tcp_e2e_call_on_thread (vm, client_thread, tcp_test_close_wait_read, &client_sh);
      else
	rpc_rv = tcp_e2e_call_on_thread (vm, server_thread, tcp_test_half_close_send, &server_sh);
      if (!TCP_TEST_I ((rpc_rv == 0 && tcp_test_waitclose_wait_progress (vm, &wa) == 0),
		       "close_wait %s: round %u data is acked", what, i) ||
	  !TCP_TEST_I ((tcp_test_waitclose_fire (vm, &wa, TCP_STATE_CLOSE_WAIT) == 0),
		       "close_wait %s: round %u close-wait timer expires", what, i))
	{
	  rv = 1;
	  goto done;
	}
      tc = tcp_connection_get_if_valid (server_c_index, server_thread);
      if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_CLOSE_WAIT),
		       "close_wait %s: round %u server still in CLOSE_WAIT while data is acked "
		       "(state %U)",
		       what, i, format_tcp_state, tc ? tc->state : TCP_STATE_CLOSED))
	{
	  rv = 1;
	  goto done;
	}
    }
  if (!TCP_TEST_I ((tcp_test_close_wait_timeouts (app_closes) == n_timeouts),
		   "close_wait %s: no close-wait timeout while data is acked", what))
    rv = 1;
  if (app_closes &&
      !TCP_TEST_I ((tc->flags & TCP_CONN_FINPNDG), "close_wait %s: data still queued", what))
    rv = 1;

  /* Once the peer acks nothing new, the timer closes the connection */
  if (!TCP_TEST_I ((tcp_test_waitclose_fire_idle (vm, &wa, TCP_STATE_CLOSE_WAIT) == 0),
		   "close_wait %s: close-wait timer expires with the peer idle", what))
    rv = 1;
  if (!TCP_TEST_I ((tcp_test_close_wait_timeouts (app_closes) == n_timeouts + 1),
		   "close_wait %s: one close-wait timeout (got %lu)", what,
		   tcp_test_close_wait_timeouts (app_closes) - n_timeouts))
    rv = 1;

done:
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  tcp_cfg.finwait2_time = finwait2_time;
  tcp_cfg.closewait_time = closewait_time;
  tcp_test_close_wait_rx_paused = 0;
  return rv;
}

static int
tcp_test_close_wait (vlib_main_t *vm, unformat_input_t *input)
{
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  rv = tcp_test_close_wait_one (vm, 0 /* app_closes */);
  rv |= tcp_test_close_wait_one (vm, 1 /* app_closes */);
  return rv;
}

static u32 tcp_test_reset_seq_n_resets;

static void
tcp_test_reset_seq_reset_callback (session_t *s)
{
  tcp_test_reset_seq_n_resets++;
  tcp_test_half_close_reset_callback (s);
}

typedef struct
{
  session_handle_t sh;
  u32 wnd;	  /**< window the peer shrank to */
  u32 over;	  /**< what was sent past that window */
  u8 wscale;	  /**< local window scale, if not 0 */
  u8 peer_wscale; /**< window scale of the peer, if not 0 */
} tcp_test_reset_seq_args_t;

/* Runs on the server's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_reset_seq_shrink (void *arg)
{
  tcp_test_reset_seq_args_t *a = arg;
  tcp_connection_t *tc;
  session_t *s;

  if (!(s = session_get_from_handle_if_valid (a->sh)))
    return -1;
  tc = (tcp_connection_t *) session_get_transport (s);
  tc->rcv_wnd = a->wnd;
  return 0;
}

/* Runs on the client's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_reset_seq_reset (void *arg)
{
  tcp_test_reset_seq_args_t *a = arg;
  tcp_connection_t *tc;
  session_t *s;

  if (!(s = session_get_from_handle_if_valid (a->sh)))
    return -1;
  /* The peer dropped what was sent and advertised the shrunk window */
  tc = (tcp_connection_t *) session_get_transport (s);
  tc->snd_nxt = tc->snd_una + a->wnd + a->over;
  tc->snd_wnd = a->wnd;
  if (a->wscale)
    tc->rcv_wscale = a->wscale;
  if (a->peer_wscale)
    tc->snd_wscale = a->peer_wscale;
  session_reset (s);
  return 0;
}

typedef enum
{
  TCP_TEST_RESET_SEQ_FAR,	  /**< sent far past the window */
  TCP_TEST_RESET_SEQ_IN_ROUNDING, /**< sent past it by less than the peer's window scale */
  TCP_TEST_RESET_SEQ_PEER_SCALE,  /**< by less than the local scale, not the peer's */
} tcp_test_reset_seq_mode_t;

/* Scales of the rounding cases, whatever was negotiated */
#define TCP_TEST_RESET_SEQ_WSCALE      10
#define TCP_TEST_RESET_SEQ_PEER_WSCALE 4

/* A reset sent after the peer shrank its window must be in that window. If what was sent past it
 * is within the rounding of the peer's scaled window, that window may still include snd_nxt */
static int
tcp_test_reset_seq_one (vlib_main_t *vm, u32 wnd, tcp_test_reset_seq_mode_t mode)
{
  tcp_e2e_params_t params = {
    .name = "reset_seq",
    .client_addr = 0x50505001,
    .server_addr = 0x51515101,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2321,
    .client_port = 0,
    .secret = 2320,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_test_reset_seq_args_t args;
  tcp_tamper_rule_t *rst_rule;
  u32 tries, over, server_wnd;
  u8 in_rounding, wscale = 0, peer_wscale = 0;
  tcp_connection_t *tc;
  application_t *app;
  session_t *s;
  int rv = 0;

  tcp_test_reset_seq_n_resets = 0;
  tcp_tamper_reset ();
  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "reset_seq wnd %u: e2e setup", wnd))
    {
      rv = 1;
      goto done;
    }

  app = application_get (ctx->server_index);
  app->cb_fns.session_disconnect_callback = tcp_test_half_close_disconnect_callback;
  app->cb_fns.session_reset_callback = tcp_test_reset_seq_reset_callback;

  /* Within the rounding, the peer's window really is that much larger */
  tc = ctx->client_tc;
  in_rounding = mode == TCP_TEST_RESET_SEQ_IN_ROUNDING;
  over = 64 << 10;
  if (mode != TCP_TEST_RESET_SEQ_FAR)
    {
      wscale = TCP_TEST_RESET_SEQ_WSCALE;
      peer_wscale = in_rounding ? TCP_TEST_RESET_SEQ_WSCALE : TCP_TEST_RESET_SEQ_PEER_WSCALE;
      over = (1 << TCP_TEST_RESET_SEQ_WSCALE) - 1;
    }
  server_wnd = in_rounding ? wnd + over : wnd;

  /* Count the client's resets at the edge of the window, or at snd_nxt within the rounding */
  rst_rule = tcp_tamper_add_rule ();
  rst_rule->flags_mask = TCP_FLAG_RST;
  rst_rule->flags_match = TCP_FLAG_RST;
  rst_rule->seq = tc->snd_una + wnd + (in_rounding ? over : 0);
  rst_rule->conn_index = tc->c_c_index;
  rst_rule->thread_index = tc->c_thread_index;
  tcp_tamper_enable (tc);

  args = (tcp_test_reset_seq_args_t) {
    .sh = session_make_handle (accepted_session_index, accepted_session_thread),
    .wnd = server_wnd,
  };
  if (!TCP_TEST_I ((tcp_e2e_call_on_thread (vm, accepted_session_thread, tcp_test_reset_seq_shrink,
					    &args) == 0),
		   "reset_seq wnd %u: server shrinks its window", wnd))
    {
      rv = 1;
      goto done;
    }
  args = (tcp_test_reset_seq_args_t) {
    .sh = session_handle (ctx->client_s),
    .wnd = wnd,
    .over = over,
    .wscale = wscale,
    .peer_wscale = peer_wscale,
  };
  if (!TCP_TEST_I (
	(tcp_e2e_call_on_thread (vm, tc->c_thread_index, tcp_test_reset_seq_reset, &args) == 0),
	"reset_seq wnd %u: client resets", wnd))
    {
      rv = 1;
      goto done;
    }

  for (tries = 0; tries < 1000 && !tcp_test_reset_seq_n_resets; tries++)
    tcp_e2e_pump (vm, 1e-3);

  if (!TCP_TEST_I ((rst_rule->n_matched == 1), "reset_seq wnd %u over %u: reset at %s (matched %u)",
		   wnd, over, in_rounding ? "snd_nxt" : "window edge", rst_rule->n_matched))
    rv = 1;
  s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  tc = s ? (tcp_connection_t *) session_get_transport (s) : 0;
  if (!TCP_TEST_I ((tcp_test_reset_seq_n_resets == 1),
		   "reset_seq wnd %u over %u: server reset (server state %U)", wnd, over,
		   format_tcp_state, tc ? tc->state : TCP_STATE_CLOSED))
    rv = 1;

done:
  tcp_tamper_reset ();
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_reset_seq (vlib_main_t *vm, unformat_input_t *input)
{
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  rv = tcp_test_reset_seq_one (vm, 0, TCP_TEST_RESET_SEQ_FAR);
  rv |= tcp_test_reset_seq_one (vm, 2 << 10, TCP_TEST_RESET_SEQ_FAR);
  rv |= tcp_test_reset_seq_one (vm, 2 << 10, TCP_TEST_RESET_SEQ_IN_ROUNDING);
  rv |= tcp_test_reset_seq_one (vm, 2 << 10, TCP_TEST_RESET_SEQ_PEER_SCALE);
  return rv;
}

/* Two SYNs can be resolved to the same TIME_WAIT connection before the
 * listen node processes either one. The first SYN replaces the lookup entry
 * and postpones transport cleanup. The second must not free that transport
 * before its queued cleanup callback runs. */
/* Runs on the server connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_timewait_syn_burst_steps (void *arg)
{
  tcp_e2e_ctx_t *ctx = arg;
  vlib_main_t *vm = vlib_get_main ();
  u32 buffer_indices[2] = { VLIB_BUFFER_INVALID_INDEX, VLIB_BUFFER_INVALID_INDEX };
  tcp_connection_t *old_tc = 0, *child = 0;
  transport_connection_t *tconn;
  session_event_t *events;
  app_worker_t *app_wrk;
  session_t *server_s;
  ip4_address_t lcl_ip, rmt_ip;
  u16 lcl_port = 0, rmt_port = 0;
  u32 old_ci = ~0, old_si = ~0, fib_index = ~0, sw_if_index = ~0;
  clib_thread_index_t thread_index = 0;
  uword n_transport_cleanup = 0, n_session_cleanup = 0, i;
  session_event_t *transport_cleanup_evt = 0;
  u8 buffers_consumed = 0, result = 0, old_alive;
  u32 n_buffers;
  int rv = 0;

  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "timewait_syn_burst: server session exists"))
    {
      rv = 1;
      goto cleanup;
    }

  old_tc = (tcp_connection_t *) session_get_transport (server_s);
  if (!TCP_TEST_I ((old_tc != 0), "timewait_syn_burst: server transport exists"))
    {
      rv = 1;
      goto cleanup;
    }

  old_ci = old_tc->c_c_index;
  old_si = old_tc->c_s_index;
  thread_index = old_tc->c_thread_index;
  fib_index = old_tc->c_fib_index;
  sw_if_index = old_tc->sw_if_index;
  lcl_ip = old_tc->c_lcl_ip4;
  rmt_ip = old_tc->c_rmt_ip4;
  lcl_port = old_tc->c_lcl_port;
  rmt_port = old_tc->c_rmt_port;

  tcp_connection_timers_reset (old_tc);
  old_tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_TSTAMP;
  tcp_connection_set_state (old_tc, TCP_STATE_TIME_WAIT);
  server_s->flags |= SESSION_F_APP_CLOSED;
  session_set_state (server_s, SESSION_STATE_CLOSED);

  app_wrk = application_get_default_worker (application_get (ctx->server_index));
  n_buffers = vlib_buffer_alloc (vm, buffer_indices, 2);
  if (!TCP_TEST_I ((n_buffers == 2), "timewait_syn_burst: allocate SYN buffers"))
    {
      if (n_buffers)
	/* coverity[overrun-buffer-val] - n_buffers is at most the 2 buffers requested */
	vlib_buffer_free (vm, buffer_indices, n_buffers);
      buffer_indices[0] = VLIB_BUFFER_INVALID_INDEX;
      rv = 1;
      goto cleanup;
    }

  /* Perform both lookups before invoking the listen node, matching the
   * batching in tcp46_input_inline. */
  for (i = 0; i < 2; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, buffer_indices[i]);
      tcp_connection_t *lookup_tc;
      tcp_header_t *tcp;
      ip4_header_t *ip4;
      u32 error = TCP_ERROR_NO_LISTENER;

      vlib_buffer_reset (b);
      b->current_length = sizeof (*ip4) + sizeof (*tcp);
      ip4 = vlib_buffer_get_current (b);
      clib_memset (ip4, 0, b->current_length);
      ip4->ip_version_and_header_length = 0x45;
      ip4->length = clib_host_to_net_u16 (b->current_length);
      ip4->ttl = 64;
      ip4->protocol = IP_PROTOCOL_TCP;
      ip4->src_address = rmt_ip;
      ip4->dst_address = lcl_ip;

      tcp = ip4_next_header (ip4);
      tcp->src_port = rmt_port;
      tcp->dst_port = lcl_port;
      tcp->seq_number = clib_host_to_net_u32 (old_tc->rcv_nxt);
      tcp->data_offset_and_reserved = 5 << 4;
      tcp->flags = TCP_FLAG_SYN;
      tcp->window = clib_host_to_net_u16 (65535);

      vnet_buffer (b)->ip.fib_index = fib_index;
      vnet_buffer (b)->ip.rx_sw_if_index = sw_if_index;
      lookup_tc =
	tcp_input_lookup_buffer (b, thread_index, &error, 1 /* is_ip4 */, 0 /* is_nolookup */);
      if (!TCP_TEST_I ((lookup_tc && lookup_tc->c_c_index == old_ci),
		       "timewait_syn_burst: SYN %lu resolves to old transport", i))
	{
	  rv = 1;
	  goto cleanup;
	}
      vnet_buffer (b)->tcp.connection_index = lookup_tc->c_c_index;
      vnet_buffer (b)->tcp.flags = lookup_tc->state;
    }

  {
    vlib_frame_t *frame = vlib_get_frame_to_node (vm, tcp4_listen_node.index);
    vlib_node_runtime_t *node = vlib_node_get_runtime (vm, tcp4_listen_node.index);
    u32 *to = vlib_frame_vector_args (frame);
    to[0] = buffer_indices[0];
    to[1] = buffer_indices[1];
    frame->n_vectors = 2;
    buffers_consumed = 1;
    tcp4_listen_node.function (vm, node, frame);
    vlib_frame_free (vm, frame);
  }

  old_alive = tcp_connection_get_if_valid (old_ci, thread_index) != 0;
  if (!TCP_TEST_I ((old_alive), "timewait_syn_burst: old transport waits for deferred cleanup"))
    rv = 1;

  events = app_wrk->wrk_evts[thread_index];
  for (i = 0; i < clib_fifo_elts (events); i++)
    {
      session_event_t *event = events + clib_fifo_elt_index (events, i);
      if (event->event_type != SESSION_CTRL_EVT_CLEANUP || (u32) event->as_u64[0] != old_si)
	continue;
      if ((event->as_u64[0] >> 32) == SESSION_CLEANUP_TRANSPORT)
	{
	  n_transport_cleanup++;
	  transport_cleanup_evt = event;
	}
      else if ((event->as_u64[0] >> 32) == SESSION_CLEANUP_SESSION)
	n_session_cleanup++;
    }
  if (!TCP_TEST_I ((n_transport_cleanup == 1 && n_session_cleanup == 1),
		   "timewait_syn_burst: one deferred cleanup pair (transport %lu session %lu)",
		   n_transport_cleanup, n_session_cleanup))
    rv = 1;

  tconn = session_lookup_connection_wt4 (fib_index, &lcl_ip, &rmt_ip, lcl_port, rmt_port,
					 TRANSPORT_PROTO_TCP, thread_index, &result);
  child = tcp_get_connection_from_transport (tconn);
  if (!TCP_TEST_I ((child && child->state == TCP_STATE_SYN_RCVD && child->c_c_index != old_ci),
		   "timewait_syn_burst: one replacement child remains in lookup"))
    {
      rv = 1;
      child = 0;
    }

  /* The replacement has not been accepted yet, so its cleanup is synchronous
   * and does not interfere with the deferred cleanup under test. */
  if (child && child->state == TCP_STATE_SYN_RCVD)
    {
      tcp_connection_cleanup_and_notify (child);
      child = 0;
    }

  /* On an unfixed build the second SYN has already freed old_tc. Disable the
   * stale callback so the test reports the failed invariant instead of
   * reproducing the production SIGSEGV during its own cleanup. */
  if (!old_alive && transport_cleanup_evt)
    transport_cleanup_evt->as_u64[1] = 0;
  app_wrk_flush_wrk_events (app_wrk, thread_index);

  if (!TCP_TEST_I ((tcp_connection_get_if_valid (old_ci, thread_index) == 0),
		   "timewait_syn_burst: deferred callback frees old transport once"))
    rv = 1;
  if (!TCP_TEST_I ((session_get_if_valid (old_si, thread_index) == 0),
		   "timewait_syn_burst: old session cleanup completes"))
    rv = 1;

cleanup:
  if (!buffers_consumed && buffer_indices[0] != VLIB_BUFFER_INVALID_INDEX)
    vlib_buffer_free (vm, buffer_indices, 2);
  return rv;
}

static int
tcp_test_timewait_syn_burst (vlib_main_t *vm, unformat_input_t *input)
{
  tcp_e2e_params_t params = {
    .name = "timewait_syn_burst",
    .client_addr = 0x16161601,
    .server_addr = 0x17171701,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2251,
    .client_port = 3251,
    .secret = 2250,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  int rv = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "timewait_syn_burst: e2e setup"))
    rv = 1;
  else
    rv =
      tcp_e2e_call_on_thread (vm, accepted_session_thread, tcp_test_timewait_syn_burst_steps, ctx);

  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* A retransmitted SYN, one at rcv_nxt - 1, must keep the options the first SYN negotiated. The
 * first SYN only carries an mss, the retransmit also permits sack and has window scale and
 * timestamps. Had the retransmit enabled sack, the out-of-order byte that follows would be added
 * as a sack block to snd_sacks, which is not allocated without sack */

#define TCP_TEST_SYN_RXT_RMT_PORT 4311
#define TCP_TEST_SYN_RXT_MSS	  1024
#define TCP_TEST_SYN_RXT_LATE_OPTS                                                                 \
  (TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_WSCALE | TCP_OPTS_FLAG_TSTAMP)

typedef struct
{
  tcp_e2e_ctx_t *ctx;
  const char *when;
  u32 fib_index;
  u16 lcl_port;	      /**< Network order */
  u8 rxt_in_syn_rcvd; /**< Retransmit the SYN before the handshake completes */
  u32 irs;
  u32 c_index; /**< The connection the SYN creates */
} tcp_test_syn_rxt_args_t;

/* Connection the peer's segments match, the listener until the SYN creates one */
static tcp_connection_t *
tcp_test_syn_rxt_lookup (tcp_test_syn_rxt_args_t *a)
{
  transport_connection_t *tconn;
  u8 result = 0;

  tconn =
    session_lookup_connection_wt4 (a->fib_index, &a->ctx->intf_addr[1], &a->ctx->intf_addr[0],
				   a->lcl_port, clib_host_to_net_u16 (TCP_TEST_SYN_RXT_RMT_PORT),
				   TRANSPORT_PROTO_TCP, vlib_get_thread_index (), &result);
  return tcp_get_connection_from_transport (tconn);
}

/* Run a segment from the peer through the node tcp4-input dispatches it to */
static int
tcp_test_syn_rxt_inject (tcp_test_syn_rxt_args_t *a, u8 flags, u32 seq, u32 ack,
			 tcp_options_t *opts, u16 data_len)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 bi, error = TCP_ERROR_NONE, opts_len = 0;
  vlib_node_runtime_t *rt;
  tcp_connection_t *tc;
  vlib_frame_t *frame;
  const char *name;
  vlib_node_t *n;
  tcp_header_t *tcp;
  ip4_header_t *ip4;
  vlib_buffer_t *b;

  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return -1;

  b = vlib_get_buffer (vm, bi);
  vlib_buffer_reset (b);
  ip4 = vlib_buffer_get_current (b);
  clib_memset (ip4, 0, sizeof (*ip4) + sizeof (*tcp) + TCP_MAX_OPTION_SPACE + data_len);
  ip4->ip_version_and_header_length = 0x45;
  ip4->ttl = 64;
  ip4->protocol = IP_PROTOCOL_TCP;
  ip4->src_address = a->ctx->intf_addr[0];
  ip4->dst_address = a->ctx->intf_addr[1];

  tcp = ip4_next_header (ip4);
  if (opts)
    opts_len = tcp_options_write ((u8 *) (tcp + 1), opts);
  tcp->src_port = clib_host_to_net_u16 (TCP_TEST_SYN_RXT_RMT_PORT);
  tcp->dst_port = a->lcl_port;
  tcp->seq_number = clib_host_to_net_u32 (seq);
  tcp->ack_number = clib_host_to_net_u32 (ack);
  tcp->data_offset_and_reserved = ((sizeof (*tcp) + opts_len) >> 2) << 4;
  tcp->flags = flags;
  tcp->window = clib_host_to_net_u16 (65535);

  b->current_length = sizeof (*ip4) + sizeof (*tcp) + opts_len + data_len;
  ip4->length = clib_host_to_net_u16 (b->current_length);
  vnet_buffer (b)->ip.fib_index = a->fib_index;
  vnet_buffer (b)->ip.rx_sw_if_index = a->ctx->sw_if_index[1];

  tc = tcp_input_lookup_buffer (b, vm->thread_index, &error, 1 /* is_ip4 */, 0 /* is_nolookup */);
  switch (tc ? tc->state : TCP_N_STATES)
    {
    case TCP_STATE_LISTEN:
      name = "tcp4-listen";
      break;
    case TCP_STATE_SYN_RCVD:
      name = "tcp4-rcv-process";
      break;
    case TCP_STATE_ESTABLISHED:
      name = "tcp4-established";
      break;
    default:
      vlib_buffer_free (vm, &bi, 1);
      return -1;
    }
  /* As tcp-input sets them */
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
  vnet_buffer (b)->tcp.flags = tc->state;

  /* By name, as not all tcp nodes are exported */
  n = vlib_get_node_by_name (vm, (u8 *) name);
  rt = vlib_node_get_runtime (vm, n->index);
  frame = vlib_get_frame_to_node (vm, n->index);
  ((u32 *) vlib_frame_vector_args (frame))[0] = bi;
  frame->n_vectors = 1;
  /* Frees the buffer */
  rt->function (vm, rt, frame);
  vlib_frame_free (vm, frame);
  return 0;
}

/* Retransmit the SYN with the options the first SYN did not carry and another mss */
static int
tcp_test_syn_rxt_send_rxt (tcp_test_syn_rxt_args_t *a)
{
  tcp_options_t opts = {
    .flags = TCP_OPTS_FLAG_MSS | TCP_TEST_SYN_RXT_LATE_OPTS,
    .mss = 1460,
    .wscale = 7,
    .tsval = 1,
  };

  return !TCP_TEST_I (!tcp_test_syn_rxt_inject (a, TCP_FLAG_SYN, a->irs, 0, &opts, 0),
		      "syn_rxt %s: inject syn retransmit", a->when);
}

/* Runs on the thread that gets the connection, see tcp_e2e_call_on_thread */
static int
tcp_test_syn_rxt_handshake (void *arg)
{
  tcp_options_t opts = { .flags = TCP_OPTS_FLAG_MSS, .mss = TCP_TEST_SYN_RXT_MSS };
  tcp_test_syn_rxt_args_t *a = arg;
  tcp_connection_t *tc;
  u32 iss;

  if (!TCP_TEST_I (!tcp_test_syn_rxt_inject (a, TCP_FLAG_SYN, a->irs, 0, &opts, 0),
		   "syn_rxt %s: inject syn", a->when))
    return 1;

  tc = tcp_test_syn_rxt_lookup (a);
  if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_SYN_RCVD), "syn_rxt %s: syn creates connection",
		   a->when))
    return 1;
  a->c_index = tc->c_c_index;
  iss = tc->iss;
  if (!TCP_TEST_I ((!tcp_opts_sack_permitted (&tc->rcv_opts) && !tc->snd_sacks),
		   "syn_rxt %s: sack not negotiated", a->when))
    return 1;

  if (a->rxt_in_syn_rcvd && tcp_test_syn_rxt_send_rxt (a))
    return 1;

  /* Ack the SYN-ACK */
  if (!TCP_TEST_I (!tcp_test_syn_rxt_inject (a, TCP_FLAG_ACK, a->irs + 1, iss + 1, 0, 0),
		   "syn_rxt %s: inject ack", a->when))
    return 1;

  tc = tcp_connection_get_if_valid (a->c_index, vlib_get_thread_index ());
  return !TCP_TEST_I ((tc && tc->state == TCP_STATE_ESTABLISHED),
		      "syn_rxt %s: ack establishes connection", a->when);
}

/* Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_syn_rxt_ooo (void *arg)
{
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  tcp_test_syn_rxt_args_t *a = arg;
  tcp_connection_t *tc;
  session_t *s;
  int rv = 0;
  u32 n_ooo;

  if (!a->rxt_in_syn_rcvd && tcp_test_syn_rxt_send_rxt (a))
    return 1;

  tc = tcp_connection_get_if_valid (a->c_index, thread_index);
  if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_ESTABLISHED), "syn_rxt %s: connection established",
		   a->when))
    return 1;
  /* Otherwise the out-of-order byte would be added to the snd_sacks never allocated */
  if (!TCP_TEST_I ((!(tc->rcv_opts.flags & TCP_TEST_SYN_RXT_LATE_OPTS) && !tc->snd_wscale &&
		    tc->rcv_opts.mss == TCP_TEST_SYN_RXT_MSS),
		   "syn_rxt %s: options of first syn kept, flags 0x%x wscale %u mss %u", a->when,
		   tc->rcv_opts.flags, tc->snd_wscale, tc->rcv_opts.mss))
    return 1;

  /* One byte after a gap */
  if (!TCP_TEST_I (!tcp_test_syn_rxt_inject (a, TCP_FLAG_ACK, a->irs + 12, tc->iss + 1, 0, 1),
		   "syn_rxt %s: inject out-of-order byte", a->when))
    return 1;

  tc = tcp_connection_get_if_valid (a->c_index, thread_index);
  if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_ESTABLISHED && tc->rcv_nxt == a->irs + 1),
		   "syn_rxt %s: connection still established", a->when))
    return 1;
  s = session_get (tc->c_s_index, thread_index);
  n_ooo = svm_fifo_n_ooo_segments (s->rx_fifo);
  if (!TCP_TEST_I ((n_ooo == 1 && !svm_fifo_max_dequeue (s->rx_fifo)),
		   "syn_rxt %s: byte enqueued out of order", a->when))
    rv = 1;
  if (!TCP_TEST_I ((tc->n_snd_sacks == 0), "syn_rxt %s: no sack blocks kept", a->when))
    rv = 1;
  return rv;
}

static int
tcp_test_syn_rxt_one (vlib_main_t *vm, u8 rxt_in_syn_rcvd)
{
  tcp_e2e_params_t params = {
    .name = "syn_rxt",
    .client_addr = 0x46464601,
    .server_addr = 0x47474701,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2311,
    .client_port = 0,
    .secret = 2311,
    /* The peer is the test, without routes the connection's segments go nowhere */
    .client_only = 1,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_test_syn_rxt_args_t args = {
    .ctx = ctx,
    .when = rxt_in_syn_rcvd ? "syn-rcvd" : "established",
    /* The e2e helpers hand the port to the session layer as is */
    .lcl_port = params.server_port,
    .rxt_in_syn_rcvd = rxt_in_syn_rcvd,
    .irs = 1 << 20,
    .c_index = ~0,
  };
  clib_thread_index_t thread_index;
  u32 tries;
  int rv = 0;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "syn_rxt %s: setup", args.when))
    {
      rv = 1;
      goto done;
    }
  args.fib_index = ip4_fib_table_get_index_for_sw_if_index (ctx->sw_if_index[1]);

  /* Any worker can get the connection, use the one that runs connects */
  thread_index = ctx->client_tc->c_thread_index;
  if (tcp_e2e_call_on_thread (vm, thread_index, tcp_test_syn_rxt_handshake, &args))
    {
      rv = 1;
      goto done;
    }

  /* Let the app accept the connection before the out-of-order byte arrives */
  for (tries = 0; accepted_session_index == ~0 && tries < 100; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((accepted_session_index != ~0), "syn_rxt %s: app accepts connection", args.when))
    {
      rv = 1;
      goto done;
    }

  rv = tcp_e2e_call_on_thread (vm, thread_index, tcp_test_syn_rxt_ooo, &args);

done:
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_syn_rxt (vlib_main_t *vm, unformat_input_t *input)
{
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  rv = tcp_test_syn_rxt_one (vm, 1 /* rxt_in_syn_rcvd */);
  rv |= tcp_test_syn_rxt_one (vm, 0 /* rxt_in_syn_rcvd */);
  return rv;
}

/* The first rtt estimate, when the handshake completes, as per RFC 6298. A SYN-ACK sent again for a
 * retransmitted SYN is not timed, the ack may answer an earlier one, so only timestamps can measure
 * the rtt. Without them, the estimate is the rtt that gives the rto of 1s, or 3s if the SYN-ACK
 * timed out, and measurements, here of data, refine it */

#define TCP_TEST_SYNACK_RTT_TS_MS   1500
#define TCP_TEST_SYNACK_RTT_DATA_MS 50

typedef enum
{
  TCP_TEST_SYNACK_RTT_DUP,     /**< SYN sent again, no timestamps */
  TCP_TEST_SYNACK_RTT_DUP_TS,  /**< SYN sent again, timestamps */
  TCP_TEST_SYNACK_RTT_TIMEOUT, /**< SYN-ACK timed out, no timestamps */
  TCP_TEST_SYNACK_RTT_N_MODES,
} tcp_test_synack_rtt_mode_t;

static const char *tcp_test_synack_rtt_modes[] = { "dup syn", "dup syn tstamp", "syn-ack timeout" };

typedef struct
{
  tcp_test_syn_rxt_args_t rxt;
  tcp_test_synack_rtt_mode_t mode;
  session_handle_t sh; /**< The accepted session */
} tcp_test_synack_rtt_args_t;

/* Runs on the thread that gets the connection, see tcp_e2e_call_on_thread */
static int
tcp_test_synack_rtt_handshake (void *arg)
{
  tcp_test_synack_rtt_args_t *ra = arg;
  tcp_test_syn_rxt_args_t *a = &ra->rxt;
  tcp_options_t opts = { .flags = TCP_OPTS_FLAG_MSS, .mss = TCP_TEST_SYN_RXT_MSS, .tsval = 1 };
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  u8 tstamp = ra->mode == TCP_TEST_SYNACK_RTT_DUP_TS;
  u32 iss, srtt_ms, rto_ms, expect_ms;
  tcp_options_t *ack_opts;
  tcp_connection_t *tc;
  int rv = 0;

  if (tstamp)
    opts.flags |= TCP_OPTS_FLAG_TSTAMP;

  if (!TCP_TEST_I (!tcp_test_syn_rxt_inject (a, TCP_FLAG_SYN, a->irs, 0, &opts, 0),
		   "synack_rtt %s: inject syn", a->when))
    return 1;
  tc = tcp_test_syn_rxt_lookup (a);
  if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_SYN_RCVD && tc->rtt_ts),
		   "synack_rtt %s: syn creates connection, syn-ack timed", a->when))
    return 1;
  a->c_index = tc->c_c_index;
  iss = tc->iss;

  if (ra->mode == TCP_TEST_SYNACK_RTT_TIMEOUT)
    {
      /* As if the retransmit timer fired */
      tcp_timer_reset (&tcp_get_worker (thread_index)->timer_wheel, tc, TCP_TIMER_RETRANSMIT);
      tcp_timer_retransmit_handler (tc);
    }
  else
    {
      /* The first SYN-ACK went out 500ms before the retransmit */
      tc->rtt_ts -= 0.5;
      opts.tsval += 1;
      if (!TCP_TEST_I (!tcp_test_syn_rxt_inject (a, TCP_FLAG_SYN, a->irs, 0, &opts, 0),
		       "synack_rtt %s: inject syn retransmit", a->when))
	return 1;
    }
  tc = tcp_connection_get_if_valid (a->c_index, thread_index);
  if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_SYN_RCVD),
		   "synack_rtt %s: connection still in SYN_RCVD", a->when))
    return 1;
  /* Not fatal, so the estimate is reported */
  if (!TCP_TEST_I ((!tc->rtt_ts), "synack_rtt %s: syn-ack sent again is not timed", a->when))
    rv = 1;

  /* With timestamps, the ack echoes a SYN-ACK sent TCP_TEST_SYNACK_RTT_TS_MS ago */
  opts.flags &= ~TCP_OPTS_FLAG_MSS;
  opts.tsval += 1;
  opts.tsecr = tcp_tstamp (tc) - TCP_TEST_SYNACK_RTT_TS_MS;
  ack_opts = tstamp ? &opts : 0;
  if (!TCP_TEST_I (!tcp_test_syn_rxt_inject (a, TCP_FLAG_ACK, a->irs + 1, iss + 1, ack_opts, 0),
		   "synack_rtt %s: inject ack", a->when))
    return 1;

  tc = tcp_connection_get_if_valid (a->c_index, thread_index);
  if (!TCP_TEST_I ((tc && tc->state == TCP_STATE_ESTABLISHED),
		   "synack_rtt %s: ack establishes connection", a->when))
    return 1;
  srtt_ms = tc->srtt / (THZ / 1000);
  rto_ms = tc->rto / (THZ / 1000);
  if (tstamp)
    {
      if (!TCP_TEST_I ((srtt_ms >= TCP_TEST_SYNACK_RTT_TS_MS &&
			srtt_ms <= TCP_TEST_SYNACK_RTT_TS_MS + 10 && tc->rttvar == tc->srtt >> 1),
		       "synack_rtt %s: timestamps measure srtt %ums expected %ums", a->when,
		       srtt_ms, TCP_TEST_SYNACK_RTT_TS_MS))
	rv = 1;
      return rv;
    }
  /* As if the rtt were a third of the rto */
  expect_ms = ra->mode == TCP_TEST_SYNACK_RTT_TIMEOUT ? 3000 : 1000;
  if (!TCP_TEST_I ((srtt_ms == expect_ms / 3 && rto_ms + 1 >= expect_ms && rto_ms <= expect_ms),
		   "synack_rtt %s: not measured, srtt %ums rto %ums expected %ums %ums", a->when,
		   srtt_ms, rto_ms, expect_ms / 3, expect_ms))
    rv = 1;
  return rv;
}

/* Runs on the connection's thread. Acks the data the app sent, the first rtt measurement */
static int
tcp_test_synack_rtt_ack_data (void *arg)
{
  tcp_test_synack_rtt_args_t *ra = arg;
  tcp_test_syn_rxt_args_t *a = &ra->rxt;
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  u32 srtt, srtt_ms, rto_ms, snd_nxt;
  tcp_connection_t *tc;

  tc = tcp_connection_get_if_valid (a->c_index, thread_index);
  if (!TCP_TEST_I ((tc && tc->rtt_ts && seq_gt (tc->snd_nxt, tc->snd_una)),
		   "synack_rtt %s: data sent and timed", a->when))
    return 1;
  srtt = tc->srtt;
  /* The data went out at least TCP_TEST_SYNACK_RTT_DATA_MS ago */
  tc->rtt_ts -= TCP_TEST_SYNACK_RTT_DATA_MS / 1000.0;
  snd_nxt = tc->snd_nxt;
  if (!TCP_TEST_I (!tcp_test_syn_rxt_inject (a, TCP_FLAG_ACK, a->irs + 1, snd_nxt, 0, 0),
		   "synack_rtt %s: inject data ack", a->when))
    return 1;

  tc = tcp_connection_get_if_valid (a->c_index, thread_index);
  if (!tc)
    return 1;
  /* Averaged with the assumed rtt, which is larger, and the rto stays above the measurement */
  srtt_ms = tc->srtt / (THZ / 1000);
  rto_ms = tc->rto / (THZ / 1000);
  return !TCP_TEST_I (
    (tc->srtt < srtt && tc->srtt > srtt - srtt / 8 && rto_ms > TCP_TEST_SYNACK_RTT_DATA_MS),
    "synack_rtt %s: measurement refines srtt %ums from %ums, rto %ums", a->when, srtt_ms,
    srtt / (THZ / 1000), rto_ms);
}

/* Runs on the connection's thread. Frees the connection if a failed step left it in SYN_RCVD, as
 * teardown only resets what the app accepted */
static int
tcp_test_syn_rxt_cleanup (void *arg)
{
  tcp_test_syn_rxt_args_t *a = arg;
  tcp_connection_t *tc;

  tc = tcp_connection_get_if_valid (a->c_index, vlib_get_thread_index ());
  if (tc && tc->state == TCP_STATE_SYN_RCVD)
    tcp_connection_cleanup_and_notify (tc);
  return 0;
}

static int
tcp_test_synack_rtt_one (vlib_main_t *vm, tcp_test_synack_rtt_mode_t mode)
{
  tcp_e2e_params_t params = {
    .name = "synack_rtt",
    .client_addr = 0x48484801,
    .server_addr = 0x49494901,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2312,
    .client_port = 0,
    .secret = 2312,
    /* The peer is the test, without routes the connection's segments go nowhere */
    .client_only = 1,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_test_synack_rtt_args_t args = {
    .rxt = {
      .ctx = ctx,
      .when = tcp_test_synack_rtt_modes[mode],
      /* The e2e helpers hand the port to the session layer as is */
      .lcl_port = params.server_port,
      .irs = 1 << 20,
      .c_index = ~0,
    },
    .mode = mode,
  };
  clib_thread_index_t thread_index;
  u32 tries;
  int rv = 0;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "synack_rtt %s: setup", args.rxt.when))
    {
      rv = 1;
      goto done;
    }
  args.rxt.fib_index = ip4_fib_table_get_index_for_sw_if_index (ctx->sw_if_index[1]);

  thread_index = ctx->client_tc->c_thread_index;
  rv = tcp_e2e_call_on_thread (vm, thread_index, tcp_test_synack_rtt_handshake, &args);

  /* Let the app accept the connection, so teardown resets it */
  for (tries = 0; args.rxt.c_index != ~0 && accepted_session_index == ~0 && tries < 100; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (args.rxt.c_index != ~0 && accepted_session_index == ~0)
    {
      tcp_e2e_call_on_thread (vm, thread_index, tcp_test_syn_rxt_cleanup, &args.rxt);
      goto done;
    }
  if (rv || mode != TCP_TEST_SYNACK_RTT_DUP)
    goto done;

  /* The app sends and the ack of that data is the first measurement */
  args.sh = session_make_handle (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I (
	(tcp_e2e_call_on_thread (vm, thread_index, tcp_test_close_wait_fill, &args.sh) == 0),
	"synack_rtt %s: app sends", args.rxt.when))
    {
      rv = 1;
      goto done;
    }
  for (tries = 0; tries < 10; tries++)
    tcp_e2e_pump (vm, 1e-3);
  rv = tcp_e2e_call_on_thread (vm, thread_index, tcp_test_synack_rtt_ack_data, &args);

done:
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_synack_rtt (vlib_main_t *vm, unformat_input_t *input)
{
  tcp_test_synack_rtt_mode_t mode;
  int rv = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  for (mode = 0; mode < TCP_TEST_SYNACK_RTT_N_MODES; mode++)
    rv |= tcp_test_synack_rtt_one (vm, mode);
  return rv;
}

/*
 * Tampering-based end-to-end cases. Each drives a real connection through the
 * test tampering node and asserts the connection tolerates a specific dropped
 * segment. Sub-cases are selected with "test tcp tamper <name>"; no argument
 * (or "all") runs them all.
 */

/* Drop the client's first FIN and confirm TLP retransmits it without entering
 * RTO recovery. A one-segment PTO may be capped at the RTO deadline. The FIN
 * must then be acknowledged (snd_una reaches snd_nxt). */
static int
tcp_test_tamper_lost_fin (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "lost_fin",
    .client_addr = 0x0a0a0a01,
    .server_addr = 0x0b0b0b01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2239,
    .client_port = 0, /* ephemeral */
    .secret = 2238,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *fin_rule;
  u64 to_before;
  u32 tr_before, tries;
  u8 rack_enabled_before;
  int rv = 0;

  tcp_tamper_reset ();
  rack_enabled_before = tcp_cfg.enable_rack;
  tcp_cfg.enable_rack = 1;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "lost_fin: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;

  if (!TCP_TEST_I ((client_tc->state == TCP_STATE_ESTABLISHED),
		   "lost_fin: client established before close (state %U)", format_tcp_state,
		   client_tc->state))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (tcp_rack_enabled (client_tc), "lost_fin: RACK/TLP enabled on client"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Arm the drop, route the client's egress through the tamper node, close. */
  to_before = tcp_e2e_teardown_timeouts ();
  tr_before = client_tc->tr_occurences;
  fin_rule = tcp_tamper_drop_fin (client_tc, 1);
  tcp_tamper_enable (client_tc);
  session_close (ctx->client_s);

  tries = 0;
  while (fin_rule->n_dropped == 0 && ++tries < 100)
    tcp_e2e_pump (vm, 10e-3);
  if (!TCP_TEST_I ((fin_rule->n_dropped == 1),
		   "lost_fin: tamper node dropped the first FIN (dropped %u, matched %u)",
		   fin_rule->n_dropped, fin_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }

  /* Wait for the FIN retransmission using an RTO-derived deadline. */
  {
    u32 max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
    tries = 0;
    while (connected_session_index != ~0 && fin_rule->n_matched < 2 && ++tries < max_iters)
      tcp_e2e_pump (vm, 10e-3);
  }
  if (!TCP_TEST_I ((fin_rule->n_matched >= 2),
		   "lost_fin: FIN retransmitted after the drop (matched %u)", fin_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->tr_occurences == tr_before),
		   "lost_fin: FIN retransmitted by PTO without RTO recovery (tr delta %u)",
		   client_tc->tr_occurences - tr_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((fin_rule->n_dropped == 1),
		   "lost_fin: only the first FIN was dropped (dropped %u of %u)",
		   fin_rule->n_dropped, fin_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }

  /* Wait for FIN acknowledgment, reacquiring the transport each iteration. */
  {
    u32 csi = connected_session_index, cst = connected_session_thread;
    u32 max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
    u8 advanced = 0;

    for (tries = 0; tries < max_iters; tries++)
      {
	session_t *s = session_get_if_valid (csi, cst);
	tcp_connection_t *cur;

	if (connected_session_index == ~0 || !s)
	  {
	    advanced = 1; /* fully closed and cleaned up */
	    break;
	  }
	cur = (tcp_connection_t *) session_get_transport (s);
	/* FIN acknowledgment advances snd_una to snd_nxt. */
	if (!cur || cur->snd_una == cur->snd_nxt)
	  {
	    advanced = 1; /* retransmitted FIN acknowledged */
	    break;
	  }
	tcp_e2e_pump (vm, 10e-3);
      }
    if (!TCP_TEST_I ((advanced != 0),
		     "lost_fin: retransmitted FIN acknowledged (snd_una reached snd_nxt)"))
      {
	rv = 1;
	goto cleanup;
      }
  }

  /* Require protocol-driven teardown. */
  if (!TCP_TEST_I ((tcp_e2e_teardown_timeouts () == to_before),
		   "lost_fin: teardown was protocol-driven, no waitclose timeout"))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  tcp_cfg.enable_rack = rack_enabled_before;
  return rv;
}

/* Drop the client's ACK of the server's FIN and confirm the teardown still
 * completes: the server stays in LAST_ACK, retransmits its FIN, the client
 * (in TIME_WAIT) re-acks it, and the server leaves LAST_ACK. */
static int
tcp_test_tamper_lost_final_ack (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "lost_ack",
    .client_addr = 0x0c0c0c01,
    .server_addr = 0x0d0d0d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2241,
    .client_port = 0, /* ephemeral */
    .secret = 2240,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  tcp_tamper_rule_t *ack_rule;
  session_t *server_s;
  u64 to_before;
  u32 tries, server_si, server_st;
  u8 advanced = 0;
  int rv = 0;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "lost_ack: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;

  server_si = accepted_session_index;
  server_st = accepted_session_thread;
  server_s = session_get_if_valid (server_si, server_st);
  if (!TCP_TEST_I ((server_s != 0), "lost_ack: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);

  /* Drop the client's ACK of the server's FIN. */
  to_before = tcp_e2e_teardown_timeouts ();
  ack_rule = tcp_tamper_drop_pure_ack (client_tc, 1);
  tcp_tamper_enable (client_tc);
  session_close (ctx->client_s);

  tries = 0;
  while (ack_rule->n_dropped == 0 && ++tries < 200)
    tcp_e2e_pump (vm, 10e-3);
  if (!TCP_TEST_I ((ack_rule->n_dropped == 1),
		   "lost_ack: tamper node dropped the client's final ack (dropped %u)",
		   ack_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }

  /* Confirm the server waits in LAST_ACK. */
  if (!TCP_TEST_I ((server_tc->state == TCP_STATE_LAST_ACK),
		   "lost_ack: server is in LAST_ACK after its ack was dropped (state %U)",
		   format_tcp_state, server_tc->state))
    {
      rv = 1;
      goto cleanup;
    }

  /* Wait for the client to re-ACK the FIN and the server to leave LAST_ACK. */
  {
    u32 max_iters = tcp_e2e_rxt_wait_iters (server_tc, 10e-3);
    for (tries = 0; tries < max_iters; tries++)
      {
	session_t *s = session_get_if_valid (server_si, server_st);
	tcp_connection_t *cur;

	if (accepted_session_index == ~0 || !s)
	  {
	    advanced = 1; /* server closed and cleaned up */
	    break;
	  }
	cur = (tcp_connection_t *) session_get_transport (s);
	if ((!cur || cur->state != TCP_STATE_LAST_ACK) && ack_rule->n_matched >= 2)
	  {
	    advanced = 1; /* left LAST_ACK after the client re-acked */
	    break;
	  }
	tcp_e2e_pump (vm, 10e-3);
      }
  }
  if (!TCP_TEST_I ((ack_rule->n_matched >= 2),
		   "lost_ack: client re-acked the retransmitted FIN (matched %u)",
		   ack_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((advanced != 0),
		   "lost_ack: server leaves LAST_ACK after retransmitting its FIN"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((ack_rule->n_dropped == 1),
		   "lost_ack: only the first ack was dropped (dropped %u of %u)",
		   ack_rule->n_dropped, ack_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }
  /* Require protocol-driven recovery from the lost ACK. */
  if (!TCP_TEST_I ((tcp_e2e_teardown_timeouts () == to_before),
		   "lost_ack: teardown was protocol-driven, no waitclose timeout"))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Drop the server's first FIN and verify retransmission and acknowledgment. */
static int
tcp_test_tamper_peer_fin_first (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "peer_fin",
    .client_addr = 0x0e0e0e01,
    .server_addr = 0x0f0f0f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2243,
    .client_port = 0, /* ephemeral */
    .secret = 2242,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  tcp_tamper_rule_t *fin_rule;
  session_t *server_s;
  u64 to_before;
  u32 tries, server_si, server_st;
  u8 advanced = 0;
  int rv = 0;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "peer_fin: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;

  server_si = accepted_session_index;
  server_st = accepted_session_thread;
  server_s = session_get_if_valid (server_si, server_st);
  if (!TCP_TEST_I ((server_s != 0), "peer_fin: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);

  /* Drop the server's first FIN while it closes first. */
  to_before = tcp_e2e_teardown_timeouts ();
  fin_rule = tcp_tamper_drop_fin (server_tc, 1);
  tcp_tamper_enable (server_tc);
  session_close (server_s);

  tries = 0;
  while (fin_rule->n_dropped == 0 && ++tries < 200)
    tcp_e2e_pump (vm, 10e-3);
  if (!TCP_TEST_I ((fin_rule->n_dropped == 1),
		   "peer_fin: tamper node dropped the server's first FIN (dropped %u)",
		   fin_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }

  /* Wait for the client to leave ESTABLISHED and acknowledge the server's FIN. */
  {
    u32 max_iters = tcp_e2e_rxt_wait_iters (server_tc, 10e-3);
    u8 client_done = 0, server_done = 0;

    for (tries = 0; tries < max_iters; tries++)
      {
	session_t *cs = session_get_if_valid (connected_session_index, connected_session_thread);
	session_t *ss = session_get_if_valid (server_si, server_st);
	tcp_connection_t *cc, *sc;

	if (connected_session_index == ~0 || !cs)
	  client_done = 1;
	else
	  {
	    cc = (tcp_connection_t *) session_get_transport (cs);
	    if (!cc || cc->state != TCP_STATE_ESTABLISHED)
	      client_done = 1;
	  }

	/* FIN acknowledgment advances snd_una to snd_nxt. */
	if (accepted_session_index == ~0 || !ss)
	  server_done = 1;
	else
	  {
	    sc = (tcp_connection_t *) session_get_transport (ss);
	    if (!sc || sc->snd_una == sc->snd_nxt)
	      server_done = 1;
	  }

	if (client_done && server_done && fin_rule->n_matched >= 2)
	  {
	    advanced = 1;
	    break;
	  }
	tcp_e2e_pump (vm, 10e-3);
      }
  }
  if (!TCP_TEST_I ((fin_rule->n_matched >= 2),
		   "peer_fin: server retransmitted its FIN (matched %u)", fin_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((advanced != 0),
		   "peer_fin: client left ESTABLISHED and server FIN acknowledged after "
		   "the retransmitted FIN"))
    {
      rv = 1;
      goto cleanup;
    }
  /* Require protocol-driven teardown. */
  if (!TCP_TEST_I ((tcp_e2e_teardown_timeouts () == to_before),
		   "peer_fin: teardown was protocol-driven, no waitclose timeout"))
    {
      rv = 1;
      goto cleanup;
    }
  (void) client_tc;

cleanup:
  tcp_tamper_reset ();
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Drop a mid-stream segment and verify retransmission and delivery. */
static int
tcp_test_tamper_chained_rxt (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "chain_rxt",
    .client_addr = 0x10101001,
    .server_addr = 0x11111101,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2245,
    .client_port = 0, /* ephemeral */
    .secret = 2244,
    .rx_fifo_size = 128 << 10,
    .tx_fifo_size = 128 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *seg_rule;
  session_t *client_s, *server_s;
  u32 tries, drop_seq, total_bytes = 32 << 10, drained = 0;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "chain_rxt: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "chain_rxt: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Target a segment a few MSS into the stream so it is genuinely mid-stream
   * (not the first or last segment). snd_una is the initial send sequence. */
  drop_seq = client_tc->snd_una + 3 * client_tc->snd_mss;
  seg_rule = tcp_tamper_drop_seq (client_tc, drop_seq, 1);
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;

  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "chain_rxt: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "chain_rxt: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Drain the server while the transfer progresses. */
  for (tries = 0; drained < total_bytes && tries < 600; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 10e-3);
    }

  if (!TCP_TEST_I ((seg_rule->n_dropped == 1),
		   "chain_rxt: tamper node dropped the target segment (dropped %u)",
		   seg_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((seg_rule->n_matched >= 2),
		   "chain_rxt: dropped segment was retransmitted (matched %u)",
		   seg_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes),
		   "chain_rxt: all %u bytes delivered despite the drop (got %u)", total_bytes,
		   drained))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* The server app closes its session at the peer's FIN, and on a slow host the session can go away
 * before the test reads the data still in its rx fifo. So the queued FIN tests read that data
 * before the app closes, look the session up for every read and count what they read here */
static u32 tcp_test_queued_rx_bytes;

static void
tcp_test_queued_disconnect_callback (session_t *s)
{
  tcp_test_queued_rx_bytes += session_test_drain_rx_fifo (s);
  placeholder_session_disconnect_callback (s);
}

static void
tcp_test_queued_read_at_fin (tcp_e2e_ctx_t *ctx)
{
  application_t *app = application_get (ctx->server_index);

  tcp_test_queued_rx_bytes = 0;
  app->cb_fns.session_disconnect_callback = tcp_test_queued_disconnect_callback;
}

/* Read what the server session has, if it's still there, and return all read so far */
static u32
tcp_test_queued_read_server (void)
{
  session_t *s = session_get_if_valid (accepted_session_index, accepted_session_thread);

  if (s)
    tcp_test_queued_rx_bytes += session_test_drain_rx_fifo (s);
  return tcp_test_queued_rx_bytes;
}

/* Drop a FIN deferred behind queued data and verify clean delivery and close. */
static int
tcp_test_tamper_queued_fin (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "queued_fin",
    .client_addr = 0x12121201,
    .server_addr = 0x13131301,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2247,
    .client_port = 0, /* ephemeral */
    .secret = 2246,
    /* Bound the peer window to keep the FIN pending during transfer. */
    .rx_fifo_size = 4 << 10,
    .tx_fifo_size = 128 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *fin_rule;
  session_t *client_s, *server_s;
  u64 to_before;
  u32 tries, total_bytes = 32 << 10, drained = 0;
  u8 *data = 0, saw_finpndg = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "queued_fin: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "queued_fin: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  tcp_test_queued_read_at_fin (ctx);

  /* Drop the client's first FIN, route egress through the tamper node. */
  to_before = tcp_e2e_teardown_timeouts ();
  fin_rule = tcp_tamper_drop_fin (client_tc, 1);
  tcp_tamper_enable (client_tc);

  /* Queue data before closing to defer the FIN. */
  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "queued_fin: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }

  /* Close before starting TX so the FIN remains pending behind the data. */
  session_close (client_s);
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "queued_fin: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Drain the server and observe the pending FIN. */
  for (tries = 0; drained < total_bytes && tries < 600; tries++)
    {
      if (client_tc->flags & TCP_CONN_FINPNDG)
	saw_finpndg = 1;
      drained = tcp_test_queued_read_server ();
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 10e-3);
    }
  if (!TCP_TEST_I ((saw_finpndg != 0), "queued_fin: FIN is pending behind queued data (FINPNDG)"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes),
		   "queued_fin: all %u bytes delivered before the FIN (got %u)", total_bytes,
		   drained))
    {
      rv = 1;
      goto cleanup;
    }

  /* Wait for the deferred FIN retransmission and acknowledgment. */
  {
    u32 max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
    u8 done = 0;

    for (tries = 0; tries < max_iters; tries++)
      {
	session_t *s = session_get_if_valid (connected_session_index, connected_session_thread);
	tcp_connection_t *cur;

	if (connected_session_index == ~0 || !s)
	  {
	    done = 1;
	    break;
	  }
	cur = (tcp_connection_t *) session_get_transport (s);
	/* Require the deferred FIN to be sent and acknowledged. */
	if (fin_rule->n_matched >= 2 && cur && !(cur->flags & TCP_CONN_FINPNDG) &&
	    cur->snd_una == cur->snd_nxt)
	  {
	    done = 1;
	    break;
	  }
	tcp_e2e_pump (vm, 10e-3);
      }
    if (!TCP_TEST_I ((done != 0),
		     "queued_fin: deferred FIN acknowledged (snd_una reached snd_nxt)"))
      {
	rv = 1;
	goto cleanup;
      }
  }
  if (!TCP_TEST_I ((fin_rule->n_dropped == 1),
		   "queued_fin: tamper node dropped the deferred FIN (dropped %u)",
		   fin_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((fin_rule->n_matched >= 2),
		   "queued_fin: deferred FIN was retransmitted (matched %u)", fin_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }
  /* Require protocol-driven teardown. */
  if (!TCP_TEST_I ((tcp_e2e_teardown_timeouts () == to_before),
		   "queued_fin: teardown was protocol-driven, no waitclose timeout"))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Drop data while a FIN is pending, then verify delivery and clean close. */
static int
tcp_test_tamper_queued_data_loss_mode (vlib_main_t *vm, u8 bt_mode)
{
  tcp_e2e_params_t params = {
    .name = bt_mode ? "queued_dl_bt" : "queued_dl",
    .client_addr = 0x16161601,
    .server_addr = 0x17171701,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = bt_mode ? 2261 : 2251,
    .client_port = 0, /* ephemeral */
    .secret = bt_mode ? 2260 : 2250,
    /* Bound the peer window to keep the FIN pending during recovery. */
    .rx_fifo_size = 4 << 10,
    .tx_fifo_size = 128 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *seg_rule;
  session_t *client_s, *server_s;
  transport_endpt_attr_t attr = {
    .type = TRANSPORT_ENDPT_ATTR_FLAGS,
  };
  u64 to_before;
  u32 tries, mss, drop_seq, total_bytes = 32 << 10, drained = 0;
  u8 *data = 0, saw_finpndg = 0, no_csum_offload;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "queued_dl: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "queued_dl: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  tcp_test_queued_read_at_fin (ctx);
  mss = client_tc->snd_mss;

  if (bt_mode)
    {
      no_csum_offload = client_tc->cfg_flags & TCP_CFG_F_NO_CSUM_OFFLOAD;
      error = session_transport_attribute (client_s, 1 /* is_get */, &attr);
      attr.flags |= TRANSPORT_ENDPT_ATTR_F_RATE_SAMPLING;
      error |= session_transport_attribute (client_s, 0 /* is_get */, &attr);
      if (!TCP_TEST_I (error == 0 && client_tc->bt != 0,
		       "queued_dl_bt: byte tracker enabled on an empty flight"))
	{
	  rv = 1;
	  goto cleanup;
	}

      /* the flags read back don't change the csum offload */
      if (!TCP_TEST_I ((client_tc->cfg_flags & TCP_CFG_F_NO_CSUM_OFFLOAD) == no_csum_offload,
		       "queued_dl_bt: csum offload kept"))
	{
	  rv = 1;
	  goto cleanup;
	}
    }

  /* Drop a mid-stream data segment. */
  to_before = tcp_e2e_teardown_timeouts ();
  /* Segments may not start at mss multiples if the peer offers windows smaller than an mss */
  drop_seq = client_tc->snd_una + 3 * mss;
  seg_rule = tcp_tamper_drop_first_from_seq (client_tc, drop_seq);
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "queued_dl: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }

  /* Close with data queued so the FIN is deferred, then start the transfer. */
  session_close (client_s);
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "queued_dl: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Drain the server and observe the pending FIN. */
  for (tries = 0; drained < total_bytes && tries < 800; tries++)
    {
      if (client_tc->flags & TCP_CONN_FINPNDG)
	saw_finpndg = 1;
      drained = tcp_test_queued_read_server ();
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 10e-3);
    }

  if (!TCP_TEST_I ((saw_finpndg != 0), "queued_dl: FIN was pending behind queued data (FINPNDG)"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (
	(seg_rule->n_dropped == 1 && seg_rule->n_matched >= 2),
	"queued_dl: data segment dropped once and retransmitted (dropped %u, matched %u)",
	seg_rule->n_dropped, seg_rule->n_matched))
    {
      rv = 1;
      goto cleanup;
    }
  if (bt_mode && !TCP_TEST_I (client_tc->bt != 0 && pool_elts (client_tc->sack_sb.holes) == 0,
			      "queued_dl_bt: loss recovery used no scoreboard holes"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes),
		   "queued_dl: all %u bytes delivered despite the data loss (got %u)", total_bytes,
		   drained))
    {
      rv = 1;
      goto cleanup;
    }

  /* Wait for the deferred FIN to be sent and acknowledged. */
  {
    u32 max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
    u8 done = 0;

    for (tries = 0; tries < max_iters; tries++)
      {
	session_t *s = session_get_if_valid (connected_session_index, connected_session_thread);
	tcp_connection_t *cur;

	if (connected_session_index == ~0 || !s)
	  {
	    done = 1;
	    break;
	  }
	cur = (tcp_connection_t *) session_get_transport (s);
	if (cur && !(cur->flags & TCP_CONN_FINPNDG) && cur->snd_una == cur->snd_nxt)
	  {
	    done = 1;
	    break;
	  }
	tcp_e2e_pump (vm, 10e-3);
      }
    if (!TCP_TEST_I ((done != 0), "queued_dl: deferred FIN acknowledged (snd_una reached snd_nxt)"))
      {
	rv = 1;
	goto cleanup;
      }
  }
  if (!TCP_TEST_I ((tcp_e2e_teardown_timeouts () == to_before),
		   "queued_dl: teardown was protocol-driven, no waitclose timeout"))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_tamper_queued_data_loss (vlib_main_t *vm)
{
  return tcp_test_tamper_queued_data_loss_mode (vm, 0 /* bt_mode */);
}

static int
tcp_test_tamper_queued_data_loss_bt (vlib_main_t *vm)
{
  return tcp_test_tamper_queued_data_loss_mode (vm, 1 /* bt_mode */);
}

/* The ack that starts recovery can sack the whole flight but the hole. Only what it delivered can
 * then pay for new data after the fast retransmit. Without new data, losing that retransmit leaves
 * nothing in flight to clock recovery, so the hole waits for the rto */
static int
tcp_test_tamper_entry_credit (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "entry_credit",
    .client_addr = 0x38383801,
    .server_addr = 0x39393901,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2291,
    .client_port = 0, /* ephemeral */
    .secret = 2290,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *r;
  session_t *client_s, *server_s;
  u32 tries, mss, seq, multiplier, total_bytes = 64 << 10, drained = 0, fr_before;
  u64 tr_before;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();
  /* A small first flight, sent unpaced, so the server gets it at once and sacks all of it */
  multiplier = tcp_cfg.initial_cwnd_multiplier;
  tcp_cfg.initial_cwnd_multiplier = 8;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "entry_credit: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "entry_credit: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  mss = client_tc->snd_mss;
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;

  /* Lose the second segment and its fast retransmit */
  seq = client_tc->snd_una + mss;
  tcp_tamper_drop_seq (client_tc, seq, 2);
  r = &tcp_tamper_main.rules[0];
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "entry_credit: client queued %u bytes",
		   total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "entry_credit: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  for (tries = 0; drained < total_bytes && tries < 2000; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 5e-3);
    }

  if (!TCP_TEST_I ((r->n_dropped == 2),
		   "entry_credit: segment and its fast retransmit dropped (%u)", r->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "entry_credit: all %u bytes delivered (got %u)",
		   total_bytes, drained))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (
	((client_tc->fr_occurences - fr_before) >= 1 && client_tc->tr_occurences == tr_before),
	"entry_credit: fast recovery repairs the lost retransmit without an rto (fr "
	"delta %u, tr delta %llu)",
	client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_cfg.initial_cwnd_multiplier = multiplier;
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Lose data above the recovery point and verify recovery exit and re-entry. */
static int
tcp_test_tamper_recovery_point (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "recov_pt",
    .client_addr = 0x14141401,
    .server_addr = 0x15151501,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2249,
    .client_port = 0, /* ephemeral */
    .secret = 2248,
    /* Keep a wide flight outstanding during recovery. */
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  tcp_tamper_rule_t *r1, *r2;
  session_t *client_s, *server_s;
  u32 tries, mss, seq1, total_bytes = 256 << 10, drained = 0;
  u32 fr_before;
  u64 tr_before;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "recov_pt: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "recov_pt: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);
  mss = client_tc->snd_mss;
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;

  /* Drop an early segment and its first retransmission, then drop new data sent above the
   * recovery point during the same recovery episode. Recovery sends new data only once it has
   * delivered more than the fast retransmit uses. If every ack sacks one more segment, the ack
   * that starts recovery delivers just one, so new data waits for the sacks of segments still in
   * flight then, and how many are depends on how the pacer spreads the flight. So the sender sees
   * no sack until one covers 4 segments above the loss, and recovery starts with them delivered */
  seq1 = client_tc->snd_una + 4 * mss;
  tcp_tamper_drop_seq (client_tc, seq1, 2);
  tcp_tamper_drop_above_rp (client_tc, 1);
  tcp_tamper_drop_sacks_below (server_tc, seq1 + 5 * mss);
  r1 = &tcp_tamper_main.rules[0];
  r2 = &tcp_tamper_main.rules[1];
  r2->data_only = 1;
  tcp_tamper_enable (client_tc);
  tcp_tamper_enable (server_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "recov_pt: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "recov_pt: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  for (tries = 0; drained < total_bytes && tries < 2000; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 5e-3);
    }

  if (!TCP_TEST_I ((r1->n_dropped == 2 && r2->n_dropped == 1),
		   "recov_pt: early segment + its retransmit dropped (%u) and one segment "
		   "above the recovery point dropped (%u)",
		   r1->n_dropped, r2->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  /* Confirm the second loss occurred before the first recovery point. */
  if (!TCP_TEST_I ((r2->drop_in_recovery && seq_lt (r2->drop_snd_una, r2->drop_snd_congestion)),
		   "recov_pt: second loss dropped during the first recovery "
		   "(snd_una %u < recovery point %u)",
		   r2->drop_snd_una - client_tc->iss, r2->drop_snd_congestion - client_tc->iss))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes),
		   "recov_pt: all %u bytes delivered despite two losses (got %u)", total_bytes,
		   drained))
    {
      rv = 1;
      goto cleanup;
    }
  /* The first loss enters fast recovery. The early segment whose retransmit was also dropped is
   * a lost retransmit, which lost retransmit detection or the rto repairs. Which, and whether the
   * loss above the recovery point gets its own episode, depends on timing, so only progress is
   * asserted, at least one episode, and, with all data delivered, that both losses are repaired.
   * See recov-reentry for re-entry */
  if (!TCP_TEST_I (((client_tc->fr_occurences - fr_before) >= 1),
		   "recov_pt: recovery entered for the losses (fr delta %u, tr delta %llu)",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Read the server rx fifo and check bytes against the i & 0xff pattern. */
static u32
tcp_test_drain_check_pattern (session_t *s, u32 offset, u8 *ok)
{
  svm_fifo_t *f = s->rx_fifo;
  u32 n, i, total = 0;
  u8 buf[4096];

  while ((n = svm_fifo_max_dequeue_cons (f)))
    {
      n = clib_min (n, sizeof (buf));
      svm_fifo_dequeue (f, n, buf);
      for (i = 0; i < n; i++)
	if (buf[i] != ((offset + total + i) & 0xff))
	  *ok = 0;
      total += n;
    }

  if (total && svm_fifo_needs_deq_ntf (f, total))
    {
      svm_fifo_clear_deq_ntf (f);
      session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX);
    }

  return total;
}

/* Send from a deferred tx stream, half retained buffers and half copied bytes,
 * through the same losses as the recovery point test. Retransmits read the
 * stream at older offsets and acks release its buffers and copies. If forced,
 * set the flag but write normally, so deferred tx paths fall back to chunks. */
static int
tcp_test_tamper_deferred_tx_inline (vlib_main_t *vm, u8 forced)
{
  tcp_e2e_params_t params = {
    .name = forced ? "dio_tx_forced" : "dio_tx",
    .client_addr = 0x16161601,
    .server_addr = 0x17171701,
    .client_vrf = 0,
    .server_vrf = 3,
    .server_port = forced ? 2253 : 2251,
    .client_port = 0, /* ephemeral */
    .secret = 2250,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  u32 tries, mss, seq1, total_bytes = 256 << 10, n_buf_bytes = 128 << 10, drained = 0;
  u32 bi, initial_n_segs, fr_before, off, n_lead = 100;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *r1, *r2;
  session_t *client_s, *server_s;
  session_dio_ctx_t *dio;
  vlib_buffer_t *b;
  u8 *data = 0, ok = 1;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "dio_tx: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "dio_tx: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!forced && !TCP_TEST_I ((svm_fifo_enqueue (client_s->tx_fifo, 8, (u8 *) "pending!") == 8 &&
			       session_dio_tx_enable_disable (client_s, 1) == SVM_FIFO_EINVAL &&
			       !(client_s->flags & SESSION_F_DIO_TX) &&
			       svm_fifo_dequeue_drop (client_s->tx_fifo, 8) == 8),
			      "dio_tx: enable refused while normal bytes are queued"))
    {
      rv = 1;
      goto cleanup;
    }
  if (forced)
    client_s->flags |= SESSION_F_DIO_TX;
  else if (!TCP_TEST_I ((session_dio_tx_enable_disable (client_s, 1) == 0 &&
			 (client_s->flags & SESSION_F_DIO_TX)),
			"dio_tx: deferred tx enabled"))
    {
      rv = 1;
      goto cleanup;
    }
  dio = &session_main_get_worker (client_s->thread_index)->dio;
  initial_n_segs = dio->n_tx_segs;
  mss = client_tc->snd_mss;
  fr_before = client_tc->fr_occurences;

  /* The fifth segment. With deferred tx, the first one is the lead copy. */
  seq1 = client_tc->snd_una + (forced ? 4 * mss : n_lead + 3 * mss);
  tcp_tamper_drop_seq (client_tc, seq1, 2);
  tcp_tamper_drop_above_rp (client_tc, 1);
  r1 = &tcp_tamper_main.rules[0];
  r2 = &tcp_tamper_main.rules[1];
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;

  if (forced)
    {
      error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
      if (!TCP_TEST_I ((error == (int) total_bytes), "dio_tx: forced client queued %u bytes",
		       total_bytes))
	{
	  rv = 1;
	  goto cleanup;
	}
      goto send;
    }

  /* A short copy, retained buffers of one segment each and copied bytes. The
   * first segment stops where the buffers start, so they go without copies. */
  error = session_dio_tx_enqueue (client_s, data, n_lead);
  for (off = n_lead; off < n_lead + n_buf_bytes; off += b->current_length)
    {
      if (vlib_buffer_alloc (vm, &bi, 1) != 1)
	break;
      b = vlib_get_buffer (vm, bi);
      b->current_length = clib_min (mss, n_lead + n_buf_bytes - off);
      clib_memcpy_fast (vlib_buffer_get_current (b), data + off, b->current_length);
      if (session_dio_tx_enqueue_buffers (client_s, &bi, 1) != 1)
	{
	  vlib_buffer_free (vm, &bi, 1);
	  break;
	}
    }
  if (!TCP_TEST_I ((error == (int) n_lead && off == n_lead + n_buf_bytes &&
		    session_dio_tx_enqueue (client_s, data + off, total_bytes - off) ==
		      (int) (total_bytes - off) &&
		    dio->n_tx_segs > initial_n_segs),
		   "dio_tx: client queued %u copied, %u buffer and %u copied bytes", n_lead,
		   n_buf_bytes, total_bytes - off))
    {
      rv = 1;
      goto cleanup;
    }
send:
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "dio_tx: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  for (tries = 0; tries < 2000; tries++)
    {
      drained += tcp_test_drain_check_pattern (server_s, drained, &ok);
      if (drained >= total_bytes && !svm_fifo_max_dequeue (client_s->tx_fifo))
	break;
      tcp_e2e_pump (vm, 5e-3);
    }

  if (!TCP_TEST_I ((r1->n_dropped == 2 && r2->n_dropped == 1),
		   "dio_tx: early segment, its retransmit (%u) and one segment above the "
		   "recovery point (%u) dropped",
		   r1->n_dropped, r2->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes && ok),
		   "dio_tx: all %u bytes delivered intact despite losses (got %u, intact %u)",
		   total_bytes, drained, ok))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((forced ? !tcp_tamper_main.n_shared : tcp_tamper_main.n_shared > 0),
		   "dio_tx: %u segments sent retained buffers without copies",
		   tcp_tamper_main.n_shared))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (((client_tc->fr_occurences - fr_before) >= 1),
		   "dio_tx: recovery retransmitted from the deferred stream (fr delta %u)",
		   client_tc->fr_occurences - fr_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((!svm_fifo_max_dequeue (client_s->tx_fifo) &&
		    !svm_fifo_n_async_segments (client_s->tx_fifo) &&
		    dio->n_tx_segs == initial_n_segs),
		   "dio_tx: acks released every buffer and copy (segs %u initial %u)",
		   dio->n_tx_segs, initial_n_segs))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (
	(session_dio_tx_enable_disable (client_s, 0) == 0 && !(client_s->flags & SESSION_F_DIO_TX)),
	"dio_tx: deferred tx disabled"))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_tamper_deferred_tx (vlib_main_t *vm)
{
  return tcp_test_tamper_deferred_tx_inline (vm, 0);
}

static int
tcp_test_tamper_deferred_tx_forced (vlib_main_t *vm)
{
  return tcp_test_tamper_deferred_tx_inline (vm, 1);
}

/* Suppress ACKs until the sender spuriously retransmits the first segment,
 * while genuinely losing a later segment. The retransmission reaches a
 * receiver that already has the first segment. Add that duplicate range to the
 * receiver's next ACK (VPP does not yet generate D-SACKs) alongside its real
 * SACK evidence above the hole. Verify that the ACK exits timeout recovery
 * before its recovery point and immediately enters a fresh fast-recovery
 * episode for the residual loss. */
typedef struct
{
  tcp_connection_t *tc;
  tcp_tamper_rule_t *ack_rule;
  sack_block_t dsack;
  u32 ack_matches_before;
  volatile u8 done;
  volatile u8 in_flight;
} tcp_test_dsack_ack_rpc_args_t;

static tcp_test_dsack_ack_rpc_args_t tcp_test_dsack_ack_rpc_args;

static void
tcp_test_dsack_ack_rpc (void *arg)
{
  tcp_test_dsack_ack_rpc_args_t *a = arg;

  *tcp_snd_dsack (a->tc) = a->dsack;
  *tcp_snd_dsack_blk (a->tc) = (sack_block_t) {};
  a->ack_matches_before = a->ack_rule->n_matched;
  /* Keep ACKs suppressed until the D-SACK is ready on the receiver's owner. */
  a->ack_rule->n_drop = 0;
  /* Only dupacks carry dsacks */
  a->tc->pending_dupacks += 1;
  tcp_program_ack (a->tc);
  a->done = 1;
  a->in_flight = 0;
}

static int
tcp_test_tamper_dsack_early_undo (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "dsack_early",
    .client_addr = 0x1a1a1a01,
    .server_addr = 0x1b1b1b01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2255,
    .client_port = 0, /* ephemeral */
    .secret = 2254,
    .rx_fifo_size = 128 << 10,
    .tx_fifo_size = 128 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_test_dsack_ack_rpc_args_t *a = &tcp_test_dsack_ack_rpc_args;
  tcp_connection_t *client_tc, *server_tc;
  tcp_tamper_rule_t *ack_rule, *loss_rule, *release_rule;
  tcp_ack_ctx_t seed_ac = { 0 };
  sack_block_t seed_sack;
  session_t *client_s, *server_s;
  const u32 n_segments = 8;
  u32 tries, max_iters, mss, spurious_seq, loss_seq;
  u32 total_bytes, drained = 0, fr_before, tr_before;
  u32 fresh_snd_una = 0, fresh_snd_nxt = 0, fresh_snd_congestion = 0;
  u32 fresh_cwnd = 0, fresh_prev_cwnd = 0, fresh_lost = 0;
  u8 *data __clib_vec_auto_free = 0;
  u8 saw_reentry = 0;
  int error, rv = 0, i;

  if (!TCP_TEST_I ((!a->in_flight), "dsack_early: ACK rpc slot available"))
    return 1;
  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "dsack_early: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "dsack_early: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);

  client_tc->cfg_flags |= TCP_CFG_F_NO_TSO;
  client_tc->cfg_flags &= ~TCP_CFG_F_TSO;
  /* Keep staged writes independent of pacer scheduling. */
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;

  mss = client_tc->snd_mss;
  spurious_seq = client_tc->snd_una;
  loss_seq = spurious_seq + mss;
  total_bytes = n_segments * mss;
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;
  client_tc->rto = TCP_RTO_MIN;
  client_tc->cwnd = clib_max (client_tc->cwnd, total_bytes);
  client_tc->snd_wnd = clib_max (client_tc->snd_wnd, total_bytes);

  /* Drop all receiver ACKs until the original head is retransmitted. Drop a
   * later segment and its first retransmission so the fresh recovery remains
   * observable after the D-SACK ACK is processed. */
  tcp_tamper_drop_pure_ack (server_tc, ~0u);
  tcp_tamper_drop_seq (client_tc, loss_seq, 2);
  tcp_tamper_drop_seq (client_tc, spurious_seq, 0);
  ack_rule = &tcp_tamper_main.rules[0];
  loss_rule = &tcp_tamper_main.rules[1];
  release_rule = &tcp_tamper_main.rules[2];
  loss_rule->data_only = 1;
  release_rule->data_only = 1;
  tcp_tamper_enable (client_tc);
  tcp_tamper_enable (server_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  for (i = 0; i < (int) n_segments; i++)
    {
      error = svm_fifo_enqueue (client_s->tx_fifo, mss, data + i * mss);
      if (!TCP_TEST_I ((error == (int) mss), "dsack_early: client queued segment %u", i))
	{
	  rv = 1;
	  goto cleanup;
	}
      error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
      if (!TCP_TEST_I ((error == 0), "dsack_early: segment %u tx event programmed", i))
	{
	  rv = 1;
	  goto cleanup;
	}
      tcp_e2e_pump (vm, 1e-3);
    }

  if (!TCP_TEST_I ((server_tc->rcv_nxt == loss_seq),
		   "dsack_early: receiver stopped at residual loss "
		   "(rcv_nxt %u, expected %u)",
		   server_tc->rcv_nxt - client_tc->iss, loss_seq - client_tc->iss))
    {
      rv = 1;
      goto cleanup;
    }

  /* Model the SACK history that precedes a spurious retransmission caused by
   * reordering: the sender has seen one block above two apparent holes, but
   * the receiver already has the head segment. The real loopback ACKs remain
   * suppressed so the timeout, D-SACK reception, recovery exit, and immediate
   * residual-loss re-entry all run through the normal input/CC path. */
  seed_sack.start = loss_seq + mss;
  seed_sack.end = seed_sack.start + mss;
  vec_add1 (client_tc->rcv_opts.sacks, seed_sack);
  client_tc->rcv_opts.n_sack_blocks = 1;
  client_tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tcp_test_ack_handle_feedback (client_tc, spurious_seq, &seed_ac);
  if (!TCP_TEST_I ((client_tc->sack_sb.sacked_bytes != 0),
		   "dsack_early: prior SACK history seeded "
		   "(una %u, nxt %u, block %u-%u, sacked %u, last %u)",
		   client_tc->snd_una - client_tc->iss, client_tc->snd_nxt - client_tc->iss,
		   seed_sack.start - client_tc->iss, seed_sack.end - client_tc->iss,
		   client_tc->sack_sb.sacked_bytes, seed_ac.last_sacked_bytes))
    {
      rv = 1;
      goto cleanup;
    }

  /* Let the spurious timeout retransmission reach the receiver while its ACK
   * is still suppressed. Then explicitly make the receiver's next ACK a
   * D-SACK ACK. This preserves the full sender input and CC path while keeping
   * sender-side D-SACK generation outside this receiver-only feature. */
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 2e-3);
  for (tries = 0; tries < max_iters; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (release_rule->n_matched >= 2)
	break;
      tcp_e2e_pump (vm, 2e-3);
    }

  if (!TCP_TEST_I ((release_rule->n_matched >= 2 && ack_rule->n_dropped > 0),
		   "dsack_early: head retransmitted (%u matches) after %u suppressed ACKs",
		   release_rule->n_matched, ack_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc->snd_rxt_ts = 0;
  clib_memset (a, 0, sizeof (*a));
  a->tc = server_tc;
  a->ack_rule = ack_rule;
  a->dsack.start = spurious_seq;
  a->dsack.end = spurious_seq + mss;
  a->in_flight = 1;
  session_send_rpc_evt_to_thread (server_tc->c_thread_index, tcp_test_dsack_ack_rpc, a);
  for (tries = 0; !a->done && tries < 1000; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((a->done), "dsack_early: D-SACK ACK programmed on receiver thread"))
    /* A pending RPC still owns the connection and tamper rule. */
    return 1;

  for (tries = 0; tries < 50 && client_tc->snd_una == spurious_seq; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((seq_gt (client_tc->snd_una, spurious_seq)),
		   "dsack_early: synthetic D-SACK ACK reached sender "
		   "(ack matches %u->%u, server ooo segments %u, tr %u, fr %u, flags 0x%x, "
		   "dsack flags 0x%x, pending bytes %u)",
		   a->ack_matches_before, ack_rule->n_matched,
		   svm_fifo_n_ooo_segments (server_s->rx_fifo),
		   client_tc->tr_occurences - tr_before, client_tc->fr_occurences - fr_before,
		   client_tc->flags, client_tc->sack_sb.flags, tcp_dsack_pending_bytes (client_tc)))
    {
      rv = 1;
      goto cleanup;
    }

  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 2e-3);
  for (tries = 0; tries < max_iters; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (client_tc->tr_occurences - tr_before == 1 && client_tc->fr_occurences - fr_before == 1 &&
	  tcp_in_fastrecovery (client_tc) && !tcp_in_recovery (client_tc) &&
	  client_tc->sack_sb.lost_bytes && loss_rule->n_dropped == 2)
	{
	  fresh_snd_una = client_tc->snd_una;
	  fresh_snd_nxt = client_tc->snd_nxt;
	  fresh_snd_congestion = client_tc->snd_congestion;
	  fresh_cwnd = client_tc->cwnd;
	  fresh_prev_cwnd = client_tc->prev_cwnd;
	  fresh_lost = client_tc->sack_sb.lost_bytes;
	  saw_reentry = 1;
	  break;
	}
      tcp_e2e_pump (vm, 2e-3);
    }
  if (!TCP_TEST_I ((saw_reentry),
		   "dsack_early: D-SACK exited timeout recovery and re-entered fast recovery "
		   "(tr delta %u, fr delta %u, flags 0x%x, lost %u, "
		   "loss matches %u drops %u, una %u, nxt %u, dsack flags 0x%x, "
		   "pending bytes %u)",
		   client_tc->tr_occurences - tr_before, client_tc->fr_occurences - fr_before,
		   client_tc->flags, client_tc->sack_sb.lost_bytes, loss_rule->n_matched,
		   loss_rule->n_dropped, client_tc->snd_una - client_tc->iss,
		   client_tc->snd_nxt - client_tc->iss, client_tc->sack_sb.flags,
		   tcp_dsack_pending_bytes (client_tc)))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (
	(seq_lt (fresh_snd_una, fresh_snd_congestion) && fresh_snd_congestion == fresh_snd_nxt),
	"dsack_early: fresh recovery point reset before old point was ACKed "
	"(una %u, congestion %u, nxt %u)",
	fresh_snd_una - client_tc->iss, fresh_snd_congestion - client_tc->iss,
	fresh_snd_nxt - client_tc->iss))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((fresh_lost > 0 && fresh_cwnd < fresh_prev_cwnd),
		   "dsack_early: residual loss received a fresh reduction "
		   "(lost %u, cwnd %u, previous %u)",
		   fresh_lost, fresh_cwnd, fresh_prev_cwnd))
    {
      rv = 1;
      goto cleanup;
    }

  /* The residual retransmission rule is exhausted. Let its RTO complete the
   * transfer so the case also verifies that recovery remains live. */
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; drained < total_bytes && tries < max_iters; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 10e-3);
    }
  if (!TCP_TEST_I ((drained == total_bytes),
		   "dsack_early: all %u bytes delivered after residual loss (got %u)", total_bytes,
		   drained))
    rv = 1;

cleanup:
  tcp_tamper_reset ();
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Stranded lost retransmit. Build one large lost run below high_rxt: drop a run
 * of consecutive original segments (so they become one contiguous hole) and
 * also drop the coalesced retransmit of that run, which advances high_rxt past
 * the whole hole. NextSeg (RFC6675) then skips it (end <= high_rxt), so the main
 * retransmit loop cannot resend it -- a lost retransmit that only the rto can
 * recover. This is the regression anchor for the removal of the "lost head
 * retransmit" heuristic (which used to dribble the head 1 seg/RTT and starve the
 * rto): with the heuristic gone the run is recovered by the rto and the transfer
 * still completes. Assert the drops landed and all data is delivered. */
static int
tcp_test_tamper_stranded_head (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "strand_head",
    .client_addr = 0x16161601,
    .server_addr = 0x17171701,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2251,
    .client_port = 0, /* ephemeral */
    .secret = 2250,
    /* Wide flight so the frontier can run far ahead of the stuck run. */
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  session_t *client_s, *server_s;
  const u32 n_holes = 8;
  tcp_tamper_rule_t *orig_rule, *rxt_rule;
  u32 tries, mss, seq0, total_bytes = 256 << 10, drained = 0;
  u64 tr_before;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "strand_head: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "strand_head: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  mss = client_tc->snd_mss;
  tr_before = client_tc->tr_occurences;

  /* Build one large stranded hole, then keep it stranded:
   *  - drop the n_holes ORIGINAL mss segments at/above seq0 (they are mss-
   *    aligned, so exact seqs match) -> one contiguous lost run [seq0, seq0+N).
   *  - drop the COALESCED retransmit of that run, which the main loop sends as
   *    one segment starting at high_rxt == seq0. That send advances high_rxt
   *    past the whole run, so NextSeg now skips it (end <= high_rxt) -- the run
   *    is stranded and recovered only by the rto. */
  seq0 = client_tc->snd_una + 4 * mss;
  tcp_tamper_drop_from_seq (client_tc, seq0, n_holes);
  tcp_tamper_drop_seq (client_tc, seq0, 1);
  /* Reference by index: tcp_tamper_add_rule may realloc the rule vector, so
   * pointers returned by the constructors above can be stale after the 2nd add. */
  orig_rule = &tcp_tamper_main.rules[0];
  rxt_rule = &tcp_tamper_main.rules[1];
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "strand_head: client queued %u bytes",
		   total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "strand_head: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  for (tries = 0; drained < total_bytes && tries < 8000; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 5e-3);
    }

  if (!TCP_TEST_I ((orig_rule->n_dropped == n_holes && rxt_rule->n_dropped == 1),
		   "strand_head: %u originals dropped (%u) and coalesced retransmit dropped (%u)",
		   n_holes, orig_rule->n_dropped, rxt_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  /* Surface how the stranded run drained. With the head-retry heuristic removed
   * the run is drained by the rto, so tr rises. Informational. */
  vlib_cli_output (vm, "strand_head: tr delta %llu (rto drains) over %u stranded segs",
		   client_tc->tr_occurences - tr_before, n_holes);
  if (!TCP_TEST_I ((drained == total_bytes),
		   "strand_head: all %u bytes delivered despite the stranded run (got %u)",
		   total_bytes, drained))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Full window in sack recovery. Drop the first segment and its first
 * retransmit. The first flight fills the peer's window, so everything but the
 * head is sacked, no more acks arrive and no data goes out after the head's
 * retransmit. With unsent data but no window, NextSeg Rule (2) does not apply
 * (RFC 6675), so the retransmit path must not keep rescheduling itself. The
 * rto then recovers the head. */
static int
tcp_test_tamper_full_window (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "full_wnd",
    .client_addr = 0x26262601,
    .server_addr = 0x27272701,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2273,
    .client_port = 0, /* ephemeral */
    .secret = 2272,
    /* Much less window than data, so new data runs out of window */
    .rx_fifo_size = 64 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *head_rule;
  session_t *client_s, *server_s;
  u32 tries, una, outstanding, nxt = 0, idle = 0, fr_before, srtt, total_bytes = 256 << 10;
  u32 drained = 0;
  u64 tr_before;
  u8 *data = 0, stalled = 0, rxt_pending = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "full_wnd: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "full_wnd: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (
	(tcp_opts_sack_permitted (&client_tc->rcv_opts) && !tcp_rack_enabled (client_tc)),
	"full_wnd: sack negotiated, default loss detection"))
    {
      rv = 1;
      goto cleanup;
    }

  /* The pacer may legitimately defer retransmits, keep it out. Let the first
   * flight fill the window */
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  client_tc->cwnd = clib_max (client_tc->cwnd, 2 * params.rx_fifo_size);
  /* The rto recovers the head, but only after the checks of recovery that stops sending, which a
   * host stall as long as the rto would otherwise cut short. No ack advances snd_una until then,
   * so none measures the rtt and the rto follows this srtt */
  srtt = client_tc->srtt;
  client_tc->srtt = 5 * THZ;
  tcp_update_rto (client_tc);
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;
  una = client_tc->snd_una;
  head_rule = tcp_tamper_drop_seq (client_tc, una, 2);
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "full_wnd: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "full_wnd: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Wait until recovery stops sending while the head is missing and unsent
   * data remains */
  for (tries = 0; tries < 500 && !stalled; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      tcp_e2e_pump (vm, 1e-3);
      idle = client_tc->snd_nxt == nxt ? idle + 1 : 0;
      nxt = client_tc->snd_nxt;
      outstanding = client_tc->snd_nxt - client_tc->snd_una;
      stalled = tcp_in_fastrecovery (client_tc) && client_tc->snd_una == una && idle >= 3 &&
		svm_fifo_max_dequeue (client_s->tx_fifo) > outstanding;
    }
  if (!TCP_TEST_I ((stalled && head_rule->n_dropped == 2),
		   "full_wnd: recovery stopped with the head and its retransmit dropped (%u of 2)",
		   head_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  /* No acks arrive, so nothing should keep the retransmit path scheduled */
  for (tries = 0; tries < 5; tries++)
    {
      tcp_e2e_pump (vm, 1e-3);
      rxt_pending |= !!(client_tc->flags & TCP_CONN_RXT_PENDING);
    }
  if (!TCP_TEST_I ((!rxt_pending && tcp_in_fastrecovery (client_tc)),
		   "full_wnd: retransmit not rescheduled with no window for new data (rxt "
		   "pending %u, %s fast recovery, rto delta %llu, longest pump %.1f ms)",
		   rxt_pending, tcp_in_fastrecovery (client_tc) ? "in" : "not in",
		   client_tc->tr_occurences - tr_before, tcp_e2e_pump_max * 1e3))
    {
      rv = 1;
      goto cleanup;
    }

  if (!TCP_TEST_I ((client_tc->snd_wnd - outstanding < client_tc->snd_mss),
		   "full_wnd: new data filled the window (%u of %u bytes free)",
		   client_tc->snd_wnd - outstanding, client_tc->snd_wnd))
    {
      rv = 1;
      goto cleanup;
    }

  /* Now the rto, back to what the handshake measured, recovers the head */
  client_tc->srtt = srtt;
  tcp_update_rto (client_tc);
  tcp_retransmit_timer_update (&tcp_get_worker (client_tc->c_thread_index)->timer_wheel, client_tc);

  for (tries = 0; drained < total_bytes && tries < 8000; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 5e-3);
    }
  if (!TCP_TEST_I ((client_tc->fr_occurences > fr_before && drained == total_bytes),
		   "full_wnd: all %u bytes delivered (got %u, fr %u)", total_bytes, drained,
		   client_tc->fr_occurences - fr_before))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* A hole found lost late in a recovery is retransmitted after new data. Drop
 * the first segment and the last of the initial window, once each. The last
 * one is found lost only after the peer sacks new data sent in recovery, so its
 * retransmit follows that data, and sacks of data sent before it say nothing
 * about it. Expect no lost retransmit events and one retransmit per hole. */
static int
tcp_test_tamper_lost_rxt_late (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "lost_rxt_late",
    .client_addr = 0x2e2e2e01,
    .server_addr = 0x2f2f2f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2281,
    .client_port = 0, /* ephemeral */
    .secret = 2280,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *rules;
  tcp_worker_ctx_t *wrk;
  session_t *client_s, *server_s;
  u32 tries, una, mss, iw, fr_before, lost_rxt_before, total_bytes = 128 << 10, drained = 0;
  u64 tr_before, rxt_before;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "lost_rxt_late: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "lost_rxt_late: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((tcp_opts_sack_permitted (&client_tc->rcv_opts) &&
		    !tcp_rack_enabled (client_tc) &&
		    !(client_tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER)),
		   "lost_rxt_late: sack negotiated, default loss detection"))
    {
      rv = 1;
      goto cleanup;
    }

  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  wrk = tcp_get_worker (client_tc->c_thread_index);
  lost_rxt_before = wrk->stats.lost_rxt_events;
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;
  rxt_before = client_tc->segs_retrans;
  mss = client_tc->snd_mss;
  una = client_tc->snd_una;
  iw = client_tc->cwnd / mss;
  if (!TCP_TEST_I ((iw >= 4), "lost_rxt_late: initial window of %u segments", iw))
    {
      rv = 1;
      goto cleanup;
    }
  tcp_tamper_drop_seq (client_tc, una, 1);
  tcp_tamper_drop_seq (client_tc, una + (iw - 1) * mss, 1);
  /* Reference by index: tcp_tamper_add_rule may realloc the rule vector. */
  rules = tcp_tamper_main.rules;
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "lost_rxt_late: client queued %u bytes",
		   total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "lost_rxt_late: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  for (tries = 0; drained < total_bytes && tries < 8000; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 1e-3);
    }

  rules = tcp_tamper_main.rules;
  if (!TCP_TEST_I ((rules[0].n_dropped == 1 && rules[1].n_dropped == 1),
		   "lost_rxt_late: both segments dropped once (%u, %u of 1)", rules[0].n_dropped,
		   rules[1].n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->fr_occurences > fr_before && client_tc->tr_occurences == tr_before),
		   "lost_rxt_late: recovered in fast recovery, without an rto (fr %u, rto %llu)",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (
	(wrk->stats.lost_rxt_events == lost_rxt_before &&
	 client_tc->segs_retrans - rxt_before == 2),
	"lost_rxt_late: retransmits not presumed lost, one per hole (lost rxt events %u, "
	"retransmits %llu)",
	wrk->stats.lost_rxt_events - lost_rxt_before, client_tc->segs_retrans - rxt_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "lost_rxt_late: all %u bytes delivered (got %u)",
		   total_bytes, drained))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Lost retransmits in sack recovery. Drop the first and the sixth segment,
 * and the first retransmit of each. Fast recovery sends new data after the
 * retransmits, and once the peer sacks enough of it, the retransmits are
 * presumed lost and resent within the same recovery, without an rto. */
static int
tcp_test_tamper_lost_rxt (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "lost_rxt",
    .client_addr = 0x2c2c2c01,
    .server_addr = 0x2d2d2d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2279,
    .client_port = 0, /* ephemeral */
    .secret = 2278,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *rules;
  tcp_worker_ctx_t *wrk;
  session_t *client_s, *server_s;
  u32 tries, una, mss, fr_before, lost_rxt_before, total_bytes = 128 << 10, drained = 0;
  u64 tr_before;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "lost_rxt: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "lost_rxt: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((tcp_opts_sack_permitted (&client_tc->rcv_opts) &&
		    !tcp_rack_enabled (client_tc) &&
		    !(client_tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER)),
		   "lost_rxt: sack negotiated, default loss detection"))
    {
      rv = 1;
      goto cleanup;
    }

  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  wrk = tcp_get_worker (client_tc->c_thread_index);
  lost_rxt_before = wrk->stats.lost_rxt_events;
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;
  mss = client_tc->snd_mss;
  una = client_tc->snd_una;
  tcp_tamper_drop_seq (client_tc, una, 2);
  tcp_tamper_drop_seq (client_tc, una + 5 * mss, 2);
  /* Reference by index: tcp_tamper_add_rule may realloc the rule vector. */
  rules = tcp_tamper_main.rules;
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "lost_rxt: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "lost_rxt: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  for (tries = 0; drained < total_bytes && tries < 8000; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 1e-3);
    }

  rules = tcp_tamper_main.rules;
  if (!TCP_TEST_I ((rules[0].n_dropped == 2 && rules[1].n_dropped == 2),
		   "lost_rxt: both segments and their first retransmits dropped (%u, %u of 2)",
		   rules[0].n_dropped, rules[1].n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->fr_occurences > fr_before && client_tc->tr_occurences == tr_before &&
		    wrk->stats.lost_rxt_events > lost_rxt_before),
		   "lost_rxt: lost retransmits resent in fast recovery, without an rto "
		   "(fr %u, rto %llu, lost rxt events %u)",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before,
		   wrk->stats.lost_rxt_events - lost_rxt_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "lost_rxt: all %u bytes delivered (got %u)",
		   total_bytes, drained))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Drop the only in-flight segment and verify recovery through one RTO. */
static int
tcp_test_tamper_rto (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "rto",
    .client_addr = 0x18181801,
    .server_addr = 0x19191901,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2253,
    .client_port = 0, /* ephemeral */
    .secret = 2252,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *seg_rule;
  session_t *client_s, *server_s;
  u32 tries, tr_before, drained = 0, total_bytes;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "rto: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "rto: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Drop the only in-flight segment so recovery requires an RTO. */
  total_bytes = client_tc->snd_mss;
  tr_before = client_tc->tr_occurences;
  client_tc->cwnd = clib_max (client_tc->cwnd, 4 * client_tc->snd_mss);
  client_tc->snd_wnd = clib_max (client_tc->snd_wnd, client_tc->cwnd);
  client_tc->cwnd_limited_seq = client_tc->snd_una;
  seg_rule = tcp_tamper_drop_seq (client_tc, client_tc->snd_una, 1);
  tcp_tamper_enable (client_tc);
  client_tc->rto = TCP_RTO_MIN;

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "rto: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "rto: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Wait for delivery with an RTO-derived deadline. */
  {
    u32 max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
    for (tries = 0; drained < total_bytes && tries < max_iters; tries++)
      {
	drained += session_test_drain_rx_fifo (server_s);
	if (drained >= total_bytes)
	  break;
	tcp_e2e_pump (vm, 10e-3);
      }
  }

  /* Delivery reaches the peer before its ACK necessarily reaches the sender.
   * Wait for timer recovery to finish before checking the loss window. */
  {
    u32 max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
    for (tries = 0; (tcp_in_recovery (client_tc) || client_tc->snd_una != client_tc->snd_nxt) &&
		    tries < max_iters;
	 tries++)
      tcp_e2e_pump (vm, 10e-3);
  }

  if (!TCP_TEST_I ((seg_rule->n_dropped == 1), "rto: the lone segment was dropped (dropped %u)",
		   seg_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (((client_tc->tr_occurences - tr_before) == 1),
		   "rto: recovered via a single retransmit timeout (tr delta %u)",
		   client_tc->tr_occurences - tr_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "rto: data delivered after the timeout (got %u of %u)",
		   drained, total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((!tcp_in_recovery (client_tc) && client_tc->snd_una == client_tc->snd_nxt),
		   "rto: retransmitted app-limited flight was acknowledged"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->cwnd > client_tc->snd_mss),
		   "rto: ACK resumes standard cwnd growth (cwnd %u, mss %u)", client_tc->cwnd,
		   client_tc->snd_mss))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* The rto copy of the head stops at the first sacked byte. Send a short
 * segment followed by one the peer sacks, and drop the short one until a
 * retransmit timeout resends it. A timeout retires earlier copies, so with the
 * peer's acks held only the last copy is in flight. */
static int
tcp_test_tamper_rto_head (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "rto_head",
    .client_addr = 0x1e1e1e01,
    .server_addr = 0x1f1f1f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2265,
    .client_port = 0, /* ephemeral */
    .secret = 2264,
  };
  const u32 head_len = 100, island_len = 200, total_bytes = head_len + island_len;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  tcp_tamper_rule_t *seg_rule, *ack_rule;
  session_t *client_s, *server_s;
  u32 tries, max_iters, tr_before, rxt_bytes_before, rxt_segs_before, drained = 0;
  u32 rxt_bytes, rxt_segs, rxt_in_flight;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "rto_head: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "rto_head: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);
  if (!TCP_TEST_I ((total_bytes < client_tc->snd_mss),
		   "rto_head: one mss covers both segments (mss %u)", client_tc->snd_mss))
    {
      rv = 1;
      goto cleanup;
    }

  /* Keep the two writes in separate segments. */
  client_tc->cfg_flags |= TCP_CFG_F_NO_TSO;
  client_tc->cfg_flags &= ~TCP_CFG_F_TSO;
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  client_tc->cwnd = clib_max (client_tc->cwnd, 4 * client_tc->snd_mss);
  client_tc->snd_wnd = clib_max (client_tc->snd_wnd, client_tc->cwnd);
  client_tc->cwnd_limited_seq = client_tc->snd_una;
  tr_before = client_tc->tr_occurences;
  rxt_bytes_before = client_tc->bytes_retrans;
  rxt_segs_before = client_tc->segs_retrans;

  /* Drop the short segment and its first retransmission. Whether loss
   * detection or a timeout sends that copy, a later timeout sends the next.
   * The peer's acks pass until held. */
  tcp_tamper_drop_seq (client_tc, client_tc->snd_una, 2);
  tcp_tamper_drop_pure_ack (server_tc, 0);
  seg_rule = &tcp_tamper_main.rules[0];
  ack_rule = &tcp_tamper_main.rules[1];
  seg_rule->data_only = 1;
  tcp_tamper_enable (client_tc);
  tcp_tamper_enable (server_tc);
  client_tc->rto = TCP_RTO_MIN;

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  for (i = 0; i < 2; i++)
    {
      u32 len = i ? island_len : head_len;
      error = svm_fifo_enqueue (client_s->tx_fifo, len, data + (i ? head_len : 0));
      if (!TCP_TEST_I ((error == (int) len), "rto_head: client queued segment %u", i))
	{
	  rv = 1;
	  goto cleanup;
	}
      error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
      if (!TCP_TEST_I ((error == 0), "rto_head: segment %u tx event programmed", i))
	{
	  rv = 1;
	  goto cleanup;
	}
      tcp_e2e_pump (vm, 1e-3);
    }

  /* Nothing reaches the peer after the first copy is dropped. Hold its acks
   * of the copy the next timeout sends. */
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; seg_rule->n_dropped < 2 && tries < max_iters; tries++)
    tcp_e2e_pump (vm, 10e-3);
  ack_rule->n_drop = ~0;

  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; (seg_rule->n_matched < 3 || !ack_rule->n_dropped) && tries < max_iters; tries++)
    tcp_e2e_pump (vm, 10e-3);
  rxt_in_flight = client_tc->snd_rxt_bytes - client_tc->rxt_delivered;
  ack_rule->n_drop = 0;

  if (!TCP_TEST_I ((ack_rule->n_dropped && rxt_in_flight == head_len),
		   "rto_head: only the last copy is in flight (%u bytes)", rxt_in_flight))
    {
      rv = 1;
      goto cleanup;
    }

  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; drained < total_bytes && tries < max_iters; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 10e-3);
    }
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; (tcp_in_recovery (client_tc) || client_tc->snd_una != client_tc->snd_nxt) &&
		  tries < max_iters;
       tries++)
    tcp_e2e_pump (vm, 10e-3);

  rxt_bytes = client_tc->bytes_retrans - rxt_bytes_before;
  rxt_segs = client_tc->segs_retrans - rxt_segs_before;
  if (!TCP_TEST_I ((seg_rule->n_dropped == 2),
		   "rto_head: the short segment and one copy were dropped (dropped %u)",
		   seg_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->tr_occurences != tr_before),
		   "rto_head: a retransmit timeout resent the head"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((rxt_segs && rxt_bytes == rxt_segs * head_len),
		   "rto_head: every copy stops at the sacked segment (%u bytes in %u copies)",
		   rxt_bytes, rxt_segs))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes && client_tc->snd_una == client_tc->snd_nxt),
		   "rto_head: all data delivered and acknowledged (got %u of %u)", drained,
		   total_bytes))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Only acks that sack new data extend the run of dupacks that can start fast
 * recovery. Acks that sack nothing new leave a pending run as is, cumulative
 * progress resets it, and an ack that does both resets it before counting.
 * The receiver's own acks are dropped and each crafted ack carries a single
 * sack block that grows by less than an mss, so neither lost bytes nor sack
 * blocks can start recovery before the third dupack of a run. Cumulative
 * progress grows cwnd, whether or not the ack also sacks new data, while
 * dupacks leave it unchanged. With loss, a single ack makes progress and
 * sacks enough to expose a loss, so recovery must reduce cwnd as it was
 * before the ack. */
typedef struct
{
  u32 ack;	/**< cumulative ack, relative to the first byte sent */
  u32 sack_len; /**< length of the sack block above the first hole */
  u32 dupacks;	/**< run length expected after the ack */
  u8 grows;	/**< cwnd grows after the ack */
  const char *what;
} tcp_test_dupack_run_step_t;

typedef struct
{
  tcp_connection_t *tc;
  const tcp_test_dupack_run_step_t *steps;
  u32 n_steps;
  u32 n_done;
  u32 base;
  u32 sack_start;
  u32 dupacks[16];
  u32 fr[16];
  u32 sacked[16];
  u32 cwnd[16];
  volatile u8 done;
  volatile u8 in_flight;
} tcp_test_dupack_run_args_t;

static tcp_test_dupack_run_args_t tcp_test_dupack_run_args;

static void
tcp_test_dupack_run_rpc (void *arg)
{
  tcp_test_dupack_run_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  vlib_node_runtime_t *node = vlib_node_get_runtime (vm, tcp4_established_node.index);
  tcp_connection_t *tc = a->tc;
  u16 wnd = tc->snd_wnd >> tc->snd_wscale;
  u32 i;

  for (i = 0; i < a->n_steps; i++)
    {
      u32 ack = a->base + a->steps[i].ack, bi, *to;
      vlib_frame_t *frame;
      vlib_buffer_t *b;
      tcp_header_t *th;
      u8 *opts;

      if (vlib_buffer_alloc (vm, &bi, 1) != 1)
	break;
      b = vlib_get_buffer (vm, bi);
      vlib_buffer_reset (b);
      /* nop, nop and one sack block */
      b->current_length = sizeof (*th) + 12;
      vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
      vnet_buffer (b)->tcp.seq_number = tc->rcv_nxt;
      vnet_buffer (b)->tcp.seq_end = tc->rcv_nxt;
      vnet_buffer (b)->tcp.ack_number = ack;
      vnet_buffer (b)->tcp.hdr_offset = 0;
      vnet_buffer (b)->tcp.data_offset = b->current_length;
      vnet_buffer (b)->tcp.data_len = 0;

      th = vlib_buffer_get_current (b);
      clib_memset (th, 0, b->current_length);
      th->src_port = tc->c_rmt_port;
      th->dst_port = tc->c_lcl_port;
      th->seq_number = clib_host_to_net_u32 (tc->rcv_nxt);
      th->ack_number = clib_host_to_net_u32 (ack);
      th->data_offset_and_reserved = (b->current_length / 4) << 4;
      th->flags = TCP_FLAG_ACK;
      th->window = clib_host_to_net_u16 (wnd);

      opts = (u8 *) (th + 1);
      opts[0] = TCP_OPTION_NOOP;
      opts[1] = TCP_OPTION_NOOP;
      opts[2] = TCP_OPTION_SACK_BLOCK;
      opts[3] = 2 + TCP_OPTION_LEN_SACK_BLOCK;
      *(u32 *) (opts + 4) = clib_host_to_net_u32 (a->sack_start);
      *(u32 *) (opts + 8) = clib_host_to_net_u32 (a->sack_start + a->steps[i].sack_len);

      frame = vlib_get_frame_to_node (vm, tcp4_established_node.index);
      to = vlib_frame_vector_args (frame);
      to[0] = bi;
      frame->n_vectors = 1;
      tcp4_established_node.function (vm, node, frame);
      vlib_frame_free (vm, frame);

      a->dupacks[i] = tc->rcv_dupacks;
      a->fr[i] = tc->fr_occurences;
      a->sacked[i] = tc->sack_sb.sacked_bytes;
      a->cwnd[i] = tc->cwnd;
    }
  a->n_done = i;
  a->done = 1;
  a->in_flight = 0;
}

static int
tcp_test_tamper_dupack_mode (vlib_main_t *vm, u8 loss)
{
  tcp_e2e_params_t params = {
    .name = loss ? "dupack_loss" : "dupack_run",
    .client_addr = 0x20202001,
    .server_addr = 0x21212101,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2267,
    .client_port = 0, /* ephemeral */
    .secret = 2266,
    .rx_fifo_size = 128 << 10,
    .tx_fifo_size = 128 << 10,
  };
  static const tcp_test_dupack_run_step_t steps[] = {
    { 0, 100, 1, 0, "new sack data starts a run" },
    { 0, 200, 2, 0, "more new sack data extends the run" },
    { 0, 200, 2, 0, "an ack with no new sack data leaves the run" },
    { 100, 200, 0, 1, "cumulative progress without new sack data resets the run" },
    { 100, 300, 1, 0, "new sack data starts another run" },
    { 100, 400, 2, 0, "more new sack data extends the run" },
    { 200, 500, 1, 1, "cumulative progress resets the run before counting new sack data" },
    { 200, 600, 2, 0, "more new sack data extends the run" },
    { 200, 700, 3, 0, "the third dupack of the run starts fast recovery" },
  };
  /* Sacking more than 2 mss above the hole marks it lost */
  static const tcp_test_dupack_run_step_t loss_steps[] = {
    { 100, 5000, 1, 0, "cumulative progress that exposes a loss starts fast recovery" },
  };
  const tcp_test_dupack_run_step_t *st = loss ? loss_steps : steps;
  u32 n_steps = loss ? ARRAY_LEN (loss_steps) : ARRAY_LEN (steps);
  tcp_test_dupack_run_args_t *a = &tcp_test_dupack_run_args;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  session_t *client_s, *server_s;
  u32 tries, total_bytes, fr_before, fr_expected, cwnd_before, prev_cwnd, i;
  u8 *data = 0, ok;
  int error, rv = 0;

  STATIC_ASSERT (ARRAY_LEN (steps) <= ARRAY_LEN (a->dupacks), "too many steps");
  if (!TCP_TEST_I ((!a->in_flight), "dupack_run: ACK rpc slot available"))
    return 1;
  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "dupack_run: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "dupack_run: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);

  client_tc->cfg_flags |= TCP_CFG_F_NO_TSO;
  client_tc->cfg_flags &= ~TCP_CFG_F_TSO;
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  total_bytes = (loss ? 6 : 3) * client_tc->snd_mss;
  /* The burst fills cwnd, so acks for it may grow cwnd (RFC 7661) */
  client_tc->cwnd = total_bytes;
  client_tc->snd_wnd = clib_max (client_tc->snd_wnd, total_bytes);

  /* Only the crafted acks reach the sender */
  tcp_tamper_drop_pure_ack (server_tc, ~0u);
  tcp_tamper_enable (server_tc);

  a->base = client_tc->snd_una;
  vec_validate (data, total_bytes - 1);
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "dupack_run: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "dupack_run: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }
  for (tries = 0; client_tc->snd_nxt != a->base + total_bytes && tries < 100; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((client_tc->snd_nxt == a->base + total_bytes && client_tc->snd_una == a->base &&
		    !tcp_in_cong_recovery (client_tc)),
		   "dupack_run: burst sent and unacked (sent %u of %u)",
		   client_tc->snd_nxt - a->base, total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((tcp_opts_sack_permitted (&client_tc->rcv_opts)), "dupack_run: sack negotiated"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->sack_sb.reorder == TCP_DUPACK_THRESHOLD),
		   "dupack_run: recovery starts at %u dupacks (reorder %u)", TCP_DUPACK_THRESHOLD,
		   client_tc->sack_sb.reorder))
    {
      rv = 1;
      goto cleanup;
    }

  fr_before = client_tc->fr_occurences;
  cwnd_before = client_tc->cwnd;
  a->tc = client_tc;
  a->steps = st;
  a->n_steps = n_steps;
  a->n_done = 0;
  a->sack_start = a->base + 2 * client_tc->snd_mss;
  a->done = 0;
  a->in_flight = 1;
  session_send_rpc_evt_to_thread (client_tc->c_thread_index, tcp_test_dupack_run_rpc, a);
  for (tries = 0; !a->done && tries < 1000; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((a->done && a->n_done == a->n_steps),
		   "dupack_run: crafted acks processed (%u of %u)", a->n_done, a->n_steps))
    {
      rv = 1;
      goto cleanup;
    }

  for (i = 0; i < a->n_steps; i++)
    {
      fr_expected = fr_before + (i == a->n_steps - 1);
      if (!TCP_TEST_I ((a->dupacks[i] == st[i].dupacks && a->fr[i] == fr_expected),
		       "%s: ack %u: %s (dupacks %u, expected %u, fr %u, expected %u, "
		       "sacked %u)",
		       params.name, i + 1, st[i].what, a->dupacks[i], st[i].dupacks,
		       a->fr[i] - fr_before, fr_expected - fr_before, a->sacked[i]))
	{
	  rv = 1;
	  goto cleanup;
	}
      /* Recovery entry must reduce cwnd as it was before the ack */
      prev_cwnd = i ? a->cwnd[i - 1] : cwnd_before;
      if (a->fr[i] != fr_before)
	ok = a->cwnd[i] < prev_cwnd;
      else
	ok = st[i].grows ? a->cwnd[i] > prev_cwnd : a->cwnd[i] == prev_cwnd;
      if (!TCP_TEST_I (ok, "%s: ack %u: cwnd %s (%u, was %u)", params.name, i + 1,
		       a->fr[i] != fr_before ? "reduced" :
		       st[i].grows	     ? "grows" :
					       "unchanged",
		       a->cwnd[i], prev_cwnd))
	{
	  rv = 1;
	  goto cleanup;
	}
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_tamper_dupack_run (vlib_main_t *vm)
{
  return tcp_test_tamper_dupack_mode (vm, 0 /* loss */);
}

static int
tcp_test_tamper_dupack_loss (vlib_main_t *vm)
{
  return tcp_test_tamper_dupack_mode (vm, 1 /* loss */);
}

/* Drop the server's acks for a flight, so a timeout resends the head. The
 * server reports the copy with a D-SACK, which undoes the timeout. With
 * partial, the first of two short segments is also lost, so the timeout copy
 * spans both and only the second is a duplicate, which the server already
 * holds out of order. */
static int
tcp_test_tamper_dsack_mode (vlib_main_t *vm, u8 partial)
{
  tcp_e2e_params_t params = {
    .name = partial ? "dsack_partial" : "dsack_rto",
    .client_addr = partial ? 0x22222201 : 0x20202001,
    .server_addr = partial ? 0x23232301 : 0x21212101,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = partial ? 2269 : 2267,
    .client_port = 0, /* ephemeral */
    .secret = partial ? 2268 : 2266,
  };
  const u32 head_len = 100, island_len = 200;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  tcp_tamper_rule_t *ack_rule, *seg_rule;
  session_t *client_s, *server_s;
  u32 tries, max_iters, tr_before, cwnd_before, total_bytes, start, drained, unreported;
  u8 *data = 0, arrived;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "dsack_rto: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "dsack_rto: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);

  client_tc->cfg_flags |= TCP_CFG_F_NO_TSO;
  client_tc->cfg_flags &= ~TCP_CFG_F_TSO;
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  client_tc->rto = TCP_RTO_MIN;
  total_bytes = partial ? head_len + island_len : 2 * client_tc->snd_mss;
  start = client_tc->snd_una;
  tr_before = client_tc->tr_occurences;

  ack_rule = tcp_tamper_drop_pure_ack (server_tc, ~0);
  tcp_tamper_enable (server_tc);
  if (partial)
    {
      seg_rule = tcp_tamper_drop_seq (client_tc, start, 1);
      seg_rule->data_only = 1;
      tcp_tamper_enable (client_tc);
      /* Adding a rule can move the rule vector */
      ack_rule = &tcp_tamper_main.rules[0];
    }

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  /* In partial mode, keep the two writes in separate segments */
  for (i = 0; i < (partial ? 2 : 1); i++)
    {
      u32 len = !partial ? total_bytes : i ? island_len : head_len;
      error = svm_fifo_enqueue (client_s->tx_fifo, len, data + (i ? head_len : 0));
      if (!TCP_TEST_I ((error == (int) len), "%s: client queued %u bytes", params.name, len))
	{
	  rv = 1;
	  goto cleanup;
	}
      error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
      if (!TCP_TEST_I ((error == 0), "%s: client tx event programmed", params.name))
	{
	  rv = 1;
	  goto cleanup;
	}
      tcp_e2e_pump (vm, 1e-3);
    }

  /* Wait for the flight to arrive while its acks are dropped. In partial
   * mode, the second segment is held out of order. */
  for (tries = 0, arrived = 0; !arrived && tries < 200; tries++)
    {
      arrived = partial ? (server_tc->rcv_nxt == start &&
			   svm_fifo_n_ooo_segments (server_s->rx_fifo) == 1) :
			  server_tc->rcv_nxt - start == total_bytes;
      arrived = arrived && ack_rule->n_dropped;
      if (!arrived)
	tcp_e2e_pump (vm, 1e-3);
    }
  if (!TCP_TEST_I ((arrived && ack_rule->n_dropped && client_tc->snd_una == start &&
		    client_tc->tr_occurences == tr_before),
		   "%s: flight arrived, its acks were dropped (dropped %u)", params.name,
		   ack_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }

  /* Let the ack that reports the duplicate through. Drain the server only
   * afterwards, as a window update would ack the flight first. */
  cwnd_before = client_tc->cwnd;
  ack_rule->n_drop = 0;
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; (tcp_in_cong_recovery (client_tc) || client_tc->snd_una != client_tc->snd_nxt) &&
		  tries < max_iters;
       tries++)
    tcp_e2e_pump (vm, 10e-3);
  drained = session_test_drain_rx_fifo (server_s);

  if (!TCP_TEST_I (
	(client_tc->tr_occurences != tr_before && client_tc->snd_una == client_tc->snd_nxt),
	"%s: a timeout resent the head and all data was acked (timeouts %u, "
	"acked %u of %u)",
	params.name, client_tc->tr_occurences - tr_before, client_tc->snd_una - start,
	client_tc->snd_nxt - start))
    {
      rv = 1;
      goto cleanup;
    }
  /* Only the copy of the second segment is a duplicate in partial mode */
  unreported = client_tc->dsack_undo.lifetime_unreported;
  if (!TCP_TEST_I ((unreported == (partial ? head_len : 0)),
		   "%s: the server reported the duplicate with a D-SACK (unreported %u)",
		   params.name, unreported))
    {
      rv = 1;
      goto cleanup;
    }
  if (!partial && !TCP_TEST_I ((client_tc->cwnd >= cwnd_before),
			       "%s: the D-SACK undid the timeout (cwnd %u before %u)", params.name,
			       client_tc->cwnd, cwnd_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (partial && !TCP_TEST_I ((client_tc->cwnd < cwnd_before),
			      "%s: the lost head keeps the timeout's reduction (cwnd %u before %u)",
			      params.name, client_tc->cwnd, cwnd_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "%s: all data delivered (got %u of %u)", params.name,
		   drained, total_bytes))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_tamper_dsack_rto (vlib_main_t *vm)
{
  return tcp_test_tamper_dsack_mode (vm, 0 /* partial */);
}

static int
tcp_test_tamper_dsack_partial (vlib_main_t *vm)
{
  return tcp_test_tamper_dsack_mode (vm, 1 /* partial */);
}

static int
tcp_test_dsack_rx_inject (vlib_main_t *vm, tcp_connection_t *tc, u32 seq, u16 len, u8 chained)
{
  u32 bis[2], n_buffers = chained ? 2 : 1;
  u32 n_alloc = vlib_buffer_alloc (vm, bis, n_buffers);
  vlib_buffer_t *b;
  tcp_header_t *th;
  vlib_frame_t *frame;
  u16 first_len = chained ? len / 2 : len;

  if (n_alloc != n_buffers)
    {
      vlib_buffer_free (vm, bis, n_alloc);
      return -1;
    }
  b = vlib_get_buffer (vm, bis[0]);
  vlib_buffer_reset (b);
  b->current_length = sizeof (*th) + first_len;
  vnet_buffer (b)->tcp.hdr_offset = 0;
  vnet_buffer (b)->tcp.data_offset = sizeof (*th);
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
  vnet_buffer (b)->tcp.seq_number = seq;
  vnet_buffer (b)->tcp.seq_end = seq + len;
  vnet_buffer (b)->tcp.ack_number = tc->snd_nxt;
  vnet_buffer (b)->tcp.data_len = len;
  th = vlib_buffer_get_current (b);
  clib_memset (th, 0, b->current_length);
  th->src_port = tc->c_rmt_port;
  th->dst_port = tc->c_lcl_port;
  th->seq_number = clib_host_to_net_u32 (seq);
  th->ack_number = clib_host_to_net_u32 (tc->snd_nxt);
  th->window = clib_host_to_net_u16 (tc->snd_wnd >> tc->snd_wscale);
  th->data_offset_and_reserved = 5 << 4;
  th->flags = TCP_FLAG_ACK;
  if (chained)
    {
      vlib_buffer_t *tail = vlib_get_buffer (vm, bis[1]);
      vlib_buffer_reset (tail);
      tail->current_length = len - first_len;
      clib_memset (vlib_buffer_get_current (tail), 0, tail->current_length);
      b->next_buffer = bis[1];
      b->total_length_not_including_first_buffer = tail->current_length;
      b->flags |= VLIB_BUFFER_NEXT_PRESENT | VLIB_BUFFER_TOTAL_LENGTH_VALID;
    }
  frame = vlib_get_frame_to_node (vm, tcp4_established_node.index);
  ((u32 *) vlib_frame_vector_args (frame))[0] = bis[0];
  frame->n_vectors = 1;
  tcp4_established_node.function (vm, vlib_node_get_runtime (vm, tcp4_established_node.index),
				  frame);
  vlib_frame_free (vm, frame);
  return 0;
}

/* Check that the n blocks in blks are the n_exp ones in exp, as offsets
 * from base */
static int
tcp_test_sack_blocks (const char *what, sack_block_t *blks, u32 n, u32 base, const u32 exp[][2],
		      u32 n_exp)
{
  u8 *str = 0;
  int ok;
  u32 i;

  ok = n == n_exp;
  for (i = 0; ok && i < n; i++)
    ok = blks[i].start == base + exp[i][0] && blks[i].end == base + exp[i][1];
  for (i = 0; i < n; i++)
    str = format (str, " [%u, %u)", blks[i].start - base, blks[i].end - base);
  ok = TCP_TEST_I (ok, "sack_tx: %s:%v", what, str);
  vec_free (str);
  return ok;
}

/* Send the acks tcp has programmed, with a transmit budget of max_burst, drop them before they
 * reach the graph and return how many were sent and, in blks, the sack blocks they carried */
static u32
tcp_test_sack_tx_acks_n (vlib_main_t *vm, tcp_connection_t *tc, sack_block_t **blks, u32 max_burst)
{
  session_worker_t *swrk = session_main_get_worker (vm->thread_index);
  transport_send_params_t sp = { .max_burst_size = max_burst, .flags = TRANSPORT_SND_F_CTRL_ONLY };
  tcp_options_t opts = {};
  vlib_buffer_t *b;
  u32 i, n_acks;

  transport_custom_tx (TRANSPORT_PROTO_TCP, tc, &sp);
  n_acks = vec_len (swrk->pending_tx_buffers);
  for (i = 0; i < n_acks; i++)
    {
      b = vlib_get_buffer (vm, swrk->pending_tx_buffers[i]);
      opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
      tcp_options_parse (vlib_buffer_get_current (b), &opts, 0);
      if (blks && tcp_opts_sack (&opts))
	vec_append (*blks, opts.sacks);
    }
  vlib_buffer_free (vm, swrk->pending_tx_buffers, n_acks);
  vec_reset_length (swrk->pending_tx_buffers);
  vec_reset_length (swrk->pending_tx_nexts);
  vec_free (opts.sacks);
  return n_acks;
}

static u32
tcp_test_sack_tx_acks (vlib_main_t *vm, tcp_connection_t *tc, sack_block_t **blks)
{
  return tcp_test_sack_tx_acks_n (vm, tc, blks, 256);
}

typedef struct
{
  tcp_e2e_ctx_t *ctx;
  u8 verbose;
} tcp_test_e2e_steps_args_t;

/* Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_sack_tx_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  sack_block_t blks[TCP_OPTS_MAX_SACK_BLOCKS], *sent = 0;
  u32 base, n, i, bis[256], *hoard = 0;
  session_worker_t *swrk = session_main_get_worker (vlib_get_thread_index ());
  tcp_worker_ctx_t *wrk = tcp_get_worker (vlib_get_thread_index ());
  u16 pa_free, pai = TCP_INVALID_POSTPONED_ACK;
  u32 k;
  vlib_main_t *vm = vlib_get_main ();
  tcp_e2e_ctx_t *ctx = a->ctx;
  tcp_connection_t *tc;
  int rv = 1, ok;

#define SACK_INJECT(_start, _end)                                                                  \
  do                                                                                               \
    {                                                                                              \
      if (tcp_test_dsack_rx_inject (vm, tc, base + (_start), (_end) - (_start), 0))                \
	goto cleanup;                                                                              \
    }                                                                                              \
  while (0)
#define SACK_CHECK(_what, _n, ...)                                                                 \
  do                                                                                               \
    {                                                                                              \
      const u32 _exp[][2] = { __VA_ARGS__ };                                                       \
      if (a->verbose)                                                                              \
	fformat (stderr, "%U\n", format_svm_fifo, ctx->client_s->rx_fifo, 2);                      \
      if (!tcp_test_sack_blocks (_what, blks, _n, base, _exp, ARRAY_LEN (_exp)))                   \
	goto cleanup;                                                                              \
    }                                                                                              \
  while (0)
/* The blocks of a dupack, which reports the oldest pending dsack first */
#define SACK_DUPACK()                                                                              \
  do                                                                                               \
    {                                                                                              \
      n = tcp_dsack_is_pending (tc) ? tcp_dsack_make_sacks (tc, blks) : tcp_make_sacks (tc, blks); \
    }                                                                                              \
  while (0)
/* Deliver all, empty the fifo so the acks open the window, drop the duplicates it repeats */
#define SACK_RESET(_top)                                                                           \
  do                                                                                               \
    {                                                                                              \
      u32 _o;                                                                                      \
      for (_o = 0; _o < (_top); _o += 1000)                                                        \
	SACK_INJECT (_o, clib_min (_o + 1000, (_top)));                                            \
      svm_fifo_dequeue_drop_all (ctx->client_s->rx_fifo);                                          \
      tcp_dsack_clear (tc);                                                                        \
      tcp_test_sack_tx_acks (vm, tc, 0);                                                           \
      base = tc->rcv_nxt;                                                                          \
    }                                                                                              \
  while (0)

  tc = ctx->client_tc;
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_TSTAMP;
  base = tc->rcv_nxt;

  /* Acks report the newest block first, then the most recent ones. Only the
   * blocks that fit in an ack are kept */
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  SACK_INJECT (700, 800);
  SACK_INJECT (900, 1000);
  n = tcp_make_sacks (tc, blks);
  SACK_CHECK ("newest block, then the most recent", n, { 900, 1000 }, { 700, 800 }, { 500, 600 });
  if (!TCP_TEST_I (tc->n_snd_sacks == TCP_OPTS_MAX_SACK_BLOCKS,
		   "sack_tx: only the blocks that fit in an ack are kept"))
    goto cleanup;

  /* A block that joins others is the newest, and replaces those it joined */
  SACK_INJECT (600, 700);
  n = tcp_make_sacks (tc, blks);
  SACK_CHECK ("joined block is newest, then the most recent", n, { 500, 800 }, { 900, 1000 });

  /* New blocks push out the oldest, so each is repeated by the next two acks */
  SACK_INJECT (1100, 1200);
  n = tcp_make_sacks (tc, blks);
  SACK_CHECK ("new block pushes out the oldest", n, { 1100, 1200 }, { 500, 800 }, { 900, 1000 });
  SACK_INJECT (1300, 1400);
  SACK_INJECT (1500, 1600);
  n = tcp_make_sacks (tc, blks);
  SACK_CHECK ("new block repeated twice", n, { 1500, 1600 }, { 1300, 1400 }, { 1100, 1200 });

  /* Out-of-order duplicates are followed by the block that holds them */
  SACK_INJECT (320, 380);
  SACK_DUPACK ();
  SACK_CHECK ("duplicate, its block, the most recent", n, { 320, 380 }, { 300, 400 },
	      { 1500, 1600 });
  SACK_INJECT (1650, 1750);
  SACK_INJECT (1700, 1800);
  SACK_DUPACK ();
  SACK_CHECK ("partial duplicate, the block it grew, the most recent", n, { 1700, 1750 },
	      { 1650, 1800 }, { 300, 400 });

  /* In-order data delivers blocks, repeating some */
  SACK_INJECT (0, 100);
  n = tcp_make_sacks (tc, blks);
  SACK_CHECK ("delivering an older block keeps the most recent", n, { 1650, 1800 }, { 300, 400 },
	      { 1500, 1600 });
  SACK_INJECT (200, 450);
  n = tcp_make_sacks (tc, blks);
  SACK_CHECK ("delivered block is dropped", n, { 1650, 1800 }, { 1500, 1600 });
  SACK_DUPACK ();
  SACK_CHECK ("in-order duplicate has no block", n, { 300, 400 }, { 1650, 1800 }, { 1500, 1600 });

  /* A duplicate that does not touch the pending one is reported once an ack reports that */
  SACK_INJECT (450, 850);
  SACK_INJECT (850, 1250);
  SACK_INJECT (1250, 1650);
  ok = tcp_dsack_is_pending (tc) && tcp_snd_dsack (tc)->start == base + 1300 &&
       tcp_snd_dsack (tc)->end == base + 1400;
  vec_reset_length (sent);
  tcp_test_sack_tx_acks (vm, tc, &sent);
  for (i = 0; ok && i < 3; i++)
    {
      static const u32 dup[3][2] = { { 500, 800 }, { 900, 1000 }, { 1300, 1400 } };
      u32 k, found = 0;
      for (k = 0; k < vec_len (sent); k++)
	found |= sent[k].start == base + dup[i][0] && sent[k].end == base + dup[i][1];
      ok = found;
    }
  if (!TCP_TEST_I (ok, "sack_tx: in-order data reports the first block it repeats, each in an ack"))
    goto cleanup;
  if (!TCP_TEST_I (!tcp_sack_has_blocks (tc) && tc->rcv_nxt == base + 1800,
		   "sack_tx: no blocks once all is delivered"))
    goto cleanup;

  /* In-order data that repeats out-of-order data the kept blocks no longer
   * have is reported too */
  base = tc->rcv_nxt;
  SACK_INJECT (900, 1000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  SACK_INJECT (0, 650);
  tcp_dsack_clear (tc);
  if (!TCP_TEST_I (!tcp_sack_has_blocks (tc) && tc->rcv_nxt == base + 650,
		   "sack_tx: kept blocks delivered, the one pushed out is left"))
    goto cleanup;
  SACK_INJECT (650, 950);
  if (!TCP_TEST_I (tcp_dsack_is_pending (tc) && tcp_snd_dsack (tc)->start == base + 900 &&
		     tcp_snd_dsack (tc)->end == base + 950 && tc->rcv_nxt == base + 1000,
		   "sack_tx: in-order data repeating a pushed out block reports it"))
    goto cleanup;
  /* The app reads nothing, keep the window open for what follows */
  svm_fifo_dequeue_drop_all (ctx->client_s->rx_fifo);

  /* The first 3 arrivals since rcv_nxt moved are acked at once, later ones by the pending dupack.
   * A new block acks as of now first, so the pending dupack does not miss blocks. All are
   * postponed until the connection is scheduled, oldest first */
  tcp_dsack_clear (tc);
  tcp_test_sack_tx_acks (vm, tc, 0);
  base = tc->rcv_nxt;
  for (i = 0; i < 8; i++)
    SACK_INJECT (200 * i + 100, 200 * i + 200);
  if (!TCP_TEST_I (tc->n_postponed_acks == 7, "sack_tx: 8 arrivals postpone 7 acks (%u)",
		   tc->n_postponed_acks))
    goto cleanup;
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  ok = n == 8 && !tc->n_postponed_acks;
  for (i = 0; ok && i < 8; i++)
    {
      u32 k, found = 0;
      for (k = 0; k < vec_len (sent); k++)
	found |= sent[k].start == base + 200 * i + 100 && sent[k].end == base + 200 * i + 200;
      ok = found;
    }
  if (!TCP_TEST_I (ok,
		   "sack_tx: 8 arrivals, 7 postponed acks and the pending dupack report all blocks "
		   "(%u sent)",
		   n))
    goto cleanup;
  /* Each ack reports the blocks as of an arrival, so a block is reported as the newest, then
   * the second and the third: 3 times, but the last two so far */
  for (ok = 1, i = 0; ok && i < 8; i++)
    {
      u32 n_rep = 0;
      for (k = 0; k < vec_len (sent); k++)
	n_rep += sent[k].start == base + 200 * i + 100 && sent[k].end == base + 200 * i + 200;
      ok = n_rep == (i < 6 ? 3 : 8 - i);
    }
  if (!TCP_TEST_I (ok, "sack_tx: 8 new blocks, each reported by 3 acks, the last two so far"))
    goto cleanup;

  /* Dupacks that find no buffer consume no dsacks */
  SACK_INJECT (320, 380);
  do
    {
      n = vlib_buffer_alloc (vm, bis, ARRAY_LEN (bis));
      vec_add (hoard, bis, n);
    }
  while (n == ARRAY_LEN (bis));
  n = tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I (n == 0 && tcp_dsack_is_pending (tc),
		   "sack_tx: no buffer, no ack and the dsack is kept");
  vlib_buffer_free (vm, hoard, vec_len (hoard));
  vec_reset_length (hoard);
  if (!ok)
    goto cleanup;
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  if (!TCP_TEST_I (n && vec_len (sent) >= 2 && sent[0].start == base + 320 &&
		     sent[0].end == base + 380 && sent[1].start == base + 300 &&
		     sent[1].end == base + 400 && !tcp_dsack_is_pending (tc),
		   "sack_tx: the dsack and its block are sent once there are buffers"))
    goto cleanup;

  /* Many distinct arrivals keep only the most recent blocks */
  for (i = 0; i < 100; i++)
    SACK_INJECT (1700 + 2 * i, 1701 + 2 * i);
  n = tcp_make_sacks (tc, blks);
  SACK_CHECK ("100 new blocks, the 3 most recent", n, { 1898, 1899 }, { 1896, 1897 },
	      { 1894, 1895 });
  if (!TCP_TEST_I (tc->n_snd_sacks == TCP_OPTS_MAX_SACK_BLOCKS,
		   "sack_tx: kept blocks stay bounded"))
    goto cleanup;

  /* A duplicate is acked with the block that holds it (RFC 2883) before
   * later arrivals push that block out */
  tcp_test_sack_tx_acks (vm, tc, 0);
  SACK_INJECT (520, 580);
  SACK_INJECT (1950, 1951);
  SACK_INJECT (1960, 1961);
  SACK_INJECT (1970, 1971);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  ok = 0;
  for (i = 0; i + 1 < vec_len (sent); i++)
    ok |= sent[i].start == base + 520 && sent[i].end == base + 580 &&
	  sent[i + 1].start == base + 500 && sent[i + 1].end == base + 600;
  if (!TCP_TEST_I (ok && !tcp_dsack_is_pending (tc),
		   "sack_tx: duplicate acked with its block before it is pushed out (%u acks)", n))
    goto cleanup;

  /* Two duplicates in blocks that later arrivals push out are each acked with
   * their block */
  tcp_test_sack_tx_acks (vm, tc, 0);
  SACK_INJECT (540, 560);
  SACK_INJECT (720, 740);
  SACK_INJECT (1980, 1981);
  SACK_INJECT (1990, 1991);
  SACK_INJECT (2000, 2001);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  u8 ok1 = 0, ok2 = 0;
  for (i = 0; i + 1 < vec_len (sent); i++)
    {
      ok1 |= sent[i].start == base + 540 && sent[i].end == base + 560 &&
	     sent[i + 1].start == base + 500 && sent[i + 1].end == base + 600;
      ok2 |= sent[i].start == base + 720 && sent[i].end == base + 740 &&
	     sent[i + 1].start == base + 700 && sent[i + 1].end == base + 800;
    }
  if (!TCP_TEST_I (ok1 && ok2 && !tcp_dsack_is_pending (tc),
		   "sack_tx: two duplicates whose blocks are pushed out, each acked with its "
		   "block (%u acks, %u %u)",
		   n, ok1, ok2))
    goto cleanup;

  /* Acks with dsacks hold two other blocks. If the changed blocks do not fit,
   * a normal ack follows them */
  tcp_test_sack_tx_acks (vm, tc, 0);
  SACK_INJECT (2100, 2200);
  SACK_INJECT (2300, 2400);
  SACK_INJECT (2500, 2800);
  SACK_INJECT (2520, 2540);
  SACK_INJECT (2600, 2620);
  SACK_INJECT (2700, 2720);
  ok = tc->n_postponed_acks == 4;
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  for (i = 0, k = 0; i < vec_len (sent); i++)
    k |= sent[i].start == base + 2100 && sent[i].end == base + 2200;
  ok &= k;
  if (!TCP_TEST_I (ok && n == 5 && !tcp_dsack_is_pending (tc) && !tc->snd_sack_changes,
		   "sack_tx: 3 new blocks and 3 dsacks in the newest, 4 postponed, then the "
		   "pending dupack (%u acks)",
		   n))
    goto cleanup;

  /* No normal ack if the dsack ack holds the blocks that changed */
  SACK_INJECT (2560, 2580);
  n = tcp_test_sack_tx_acks (vm, tc, 0);
  if (!TCP_TEST_I (n == 1 && !tcp_dsack_is_pending (tc) && !tc->snd_sack_changes,
		   "sack_tx: a dsack in the only changed block needs one ack (%u acks)", n))
    goto cleanup;

  /* Postponed acks leave out the blocks in-order data delivered meanwhile */
  SACK_RESET (3000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  SACK_INJECT (700, 800);
  if (!TCP_TEST_I (tc->n_postponed_acks == 3,
		   "sack_tx: 4 new blocks postpone the 3 acks sent at once (%u)",
		   tc->n_postponed_acks))
    goto cleanup;
  SACK_INJECT (0, 100);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  ok = !tc->n_postponed_acks && tc->rcv_nxt == base + 200;
  for (i = 0; i < vec_len (sent); i++)
    ok &= seq_gt (sent[i].start, tc->rcv_nxt);
  for (i = 1; ok && i < 4; i++)
    {
      u32 k, found = 0;
      for (k = 0; k < vec_len (sent); k++)
	found |= sent[k].start == base + 200 * i + 100 && sent[k].end == base + 200 * i + 200;
      ok = found;
    }
  if (!TCP_TEST_I (ok, "sack_tx: postponed ack leaves out the delivered block (%u acks)", n))
    goto cleanup;

  /* A connection postpones at most max_postponed_acks. At the limit its oldest postponed ack
   * leaves at once to make room, so acks keep their order. The first 3 arrivals and each one
   * after the fourth ack as of then */
  SACK_RESET (1000);
  for (i = 0; i < tcp_cfg.max_postponed_acks + 2; i++)
    SACK_INJECT (200 * i + 100, 200 * i + 200);
  ok = tc->n_postponed_acks == tcp_cfg.max_postponed_acks &&
       vec_len (swrk->pending_tx_buffers) == 1 && tc->pending_dupacks;
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  /* Oldest first, then the pending dupack */
  ok = ok && n == tcp_cfg.max_postponed_acks + 2 && vec_len (sent) && sent[0].start == base + 100 &&
       sent[0].end == base + 200;
  for (i = 0; ok && i < tcp_cfg.max_postponed_acks + 2; i++)
    {
      u32 k, found = 0;
      for (k = 0; k < vec_len (sent); k++)
	found |= sent[k].start == base + 200 * i + 100 && sent[k].end == base + 200 * i + 200;
      ok = found;
    }
  if (!TCP_TEST_I (
	ok && !tc->n_postponed_acks,
	"sack_tx: at the limit, the oldest postponed ack leaves at once, and all blocks are "
	"reported (%u acks)",
	n))
    goto cleanup;

  /* Without free postponed acks in the worker, and none of its own to send first, a connection
   * sends from input the acks it would postpone. Later arrivals wait for the pending dupack */
  SACK_RESET (3300);
  pa_free = wrk->postponed_acks_free;
  wrk->postponed_acks_free = TCP_INVALID_POSTPONED_ACK;
  for (i = 0; i < 4; i++)
    SACK_INJECT (200 * i + 100, 200 * i + 200);
  ok = !tc->n_postponed_acks && vec_len (swrk->pending_tx_buffers) == 3 && tc->pending_dupacks;
  wrk->postponed_acks_free = pa_free;
  if (!TCP_TEST_I (ok, "sack_tx: no free postponed acks, the first 3 acks leave at once, later "
		       "arrivals wait for the pending dupack"))
    goto cleanup;

  /* Cleanup returns the postponed acks to the worker */
  SACK_RESET (1000);
  for (i = 0; i < 4; i++)
    SACK_INJECT (200 * i + 100, 200 * i + 200);
  /* The free list starts with the first postponed ack, which the last links to */
  pai = wrk->postponed_acks[tc->postponed_acks_tail].next;
  tcp_postponed_acks_free (tc);
  if (!TCP_TEST_I (tc->postponed_acks_tail != TCP_INVALID_POSTPONED_ACK && !tc->n_postponed_acks &&
		     wrk->postponed_acks_free == pai,
		   "sack_tx: cleanup frees postponed acks"))
    goto cleanup;

  /* A constrained transmit budget splits the acks over calls, but sends the same ones */
  SACK_RESET (1000);
  for (i = 0; i < 8; i++)
    SACK_INJECT (200 * i + 100, 200 * i + 200);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks_n (vm, tc, &sent, 1);
  n += tcp_test_sack_tx_acks_n (vm, tc, &sent, 1);
  n += tcp_test_sack_tx_acks_n (vm, tc, &sent, 256);
  ok = n == 8 && !tc->n_postponed_acks;
  for (i = 0; ok && i < 8; i++)
    {
      for (k = 0; k < vec_len (sent); k++)
	if (sent[k].start == base + 200 * i + 100 && sent[k].end == base + 200 * i + 200)
	  break;
      ok = k < vec_len (sent);
    }
  if (!TCP_TEST_I (ok, "sack_tx: budgets of 1, 1 and 256 send the same 8 acks (%u acks)", n))
    goto cleanup;

  /* Once 3 dupacks signaled the hole at rcv_nxt, later bursts for it send one, which reports the
   * blocks. Once rcv_nxt moves, a new hole gets 3 again */
  SACK_RESET (1000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  n = tcp_test_sack_tx_acks (vm, tc, 0);
  if (!TCP_TEST_I (n == 3, "sack_tx: the first burst for a hole sends 3 dupacks (%u acks)", n))
    goto cleanup;

  SACK_INJECT (600, 700);
  SACK_INJECT (700, 800);
  SACK_INJECT (800, 900);
  n = tcp_test_sack_tx_acks (vm, tc, 0);
  if (!TCP_TEST_I (n == 1, "sack_tx: later bursts for the hole send one dupack (%u acks)", n))
    goto cleanup;

  /* In order data moves rcv_nxt past the first block */
  SACK_INJECT (0, 100);
  tcp_test_sack_tx_acks (vm, tc, 0);
  SACK_INJECT (1000, 1100);
  SACK_INJECT (1200, 1300);
  SACK_INJECT (1400, 1500);
  n = tcp_test_sack_tx_acks (vm, tc, 0);
  if (!TCP_TEST_I (n == 3, "sack_tx: a new hole gets 3 dupacks again (%u acks)", n))
    goto cleanup;

  /* In-order data short of the out-of-order data shrinks the hole, but it is the same one, so
   * later arrivals share the pending dupack, and are acked as of then before new blocks */
  SACK_INJECT (200, 250);
  tcp_test_sack_tx_acks (vm, tc, 0);
  SACK_INJECT (1600, 1700);
  SACK_INJECT (1800, 1900);
  SACK_INJECT (2000, 2100);
  ok = tc->n_postponed_acks == 2 && tc->pending_dupacks;
  n = tcp_test_sack_tx_acks (vm, tc, 0);
  if (!TCP_TEST_I (ok && n == 3,
		   "sack_tx: in-order data that only shrinks the hole keeps its count (%u acks)",
		   n))
    goto cleanup;

  /* A constrained budget sends the owed dupacks over several calls, not more */
  SACK_RESET (2000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  for (n = 0, i = 0; i < 6; i++)
    n += tcp_test_sack_tx_acks_n (vm, tc, 0, 1);
  if (!TCP_TEST_I (n == 3 && !tc->pending_dupacks,
		   "sack_tx: budget-one calls send only the owed dupacks (%u acks)", n))
    goto cleanup;

  /* The acks sent at once count toward the 3, whichever path sends them: postponed acks of
   * constrained calls, */
  SACK_RESET (2000);
  for (i = 0; i < 8; i++)
    SACK_INJECT (200 * i + 100, 200 * i + 200);
  n = tcp_test_sack_tx_acks_n (vm, tc, 0, 1);
  n += tcp_test_sack_tx_acks_n (vm, tc, 0, 1);
  n += tcp_test_sack_tx_acks_n (vm, tc, 0, 256);
  SACK_INJECT (1600, 1700);
  SACK_INJECT (1700, 1800);
  SACK_INJECT (1800, 1900);
  k = tcp_test_sack_tx_acks (vm, tc, 0);
  if (!TCP_TEST_I (n == 8 && k == 1,
		   "sack_tx: postponed acks of constrained calls count (%u then %u acks)", n, k))
    goto cleanup;

  /* Without free postponed acks, the acks that would be postponed leave at once, then the
   * pending dupack */
  SACK_RESET (2000);
  pa_free = wrk->postponed_acks_free;
  wrk->postponed_acks_free = TCP_INVALID_POSTPONED_ACK;
  for (i = 0; i < 4; i++)
    SACK_INJECT (200 * i + 100, 200 * i + 200);
  wrk->postponed_acks_free = pa_free;
  n = tcp_test_sack_tx_acks (vm, tc, 0);
  if (!TCP_TEST_I (n == 4,
		   "sack_tx: without room, 3 acks leave at once, then the pending dupack (%u "
		   "acks)",
		   n))
    goto cleanup;

  /* and each arrival of a burst one is acked at once */
  SACK_RESET (2000);
  pa_free = wrk->postponed_acks_free;
  wrk->postponed_acks_free = TCP_INVALID_POSTPONED_ACK;
  for (ok = 1, i = 0; ok && i < 3; i++)
    {
      SACK_INJECT (200 * i + 100, 200 * i + 200);
      n = tcp_test_sack_tx_acks (vm, tc, 0);
      ok = n == 1;
    }
  wrk->postponed_acks_free = pa_free;
  if (!TCP_TEST_I (ok,
		   "sack_tx: without room, each arrival of a burst one is acked at once (%u acks "
		   "at arrival %u)",
		   n, i))
    goto cleanup;

  /* Without room, a dsack that a new duplicate replaces is sent first, not lost */
  SACK_RESET (2000);
  pa_free = wrk->postponed_acks_free;
  wrk->postponed_acks_free = TCP_INVALID_POSTPONED_ACK;
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  SACK_INJECT (120, 140);
  SACK_INJECT (160, 180);
  wrk->postponed_acks_free = pa_free;
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  ok = 0;
  k = 0;
  for (i = 0; i < vec_len (sent); i++)
    {
      ok |= sent[i].start == base + 120 && sent[i].end == base + 140;
      k |= sent[i].start == base + 160 && sent[i].end == base + 180;
    }
  if (!TCP_TEST_I (ok && k && !tcp_dsack_is_pending (tc),
		   "sack_tx: without room, a replaced dsack is sent, not lost (%u acks)", n))
    goto cleanup;

  /* The first acks for a hole signal loss, so none is folded into another, also when the
   * arrivals grow one block */
  SACK_RESET (2000);
  SACK_INJECT (100, 200);
  SACK_INJECT (200, 300);
  SACK_INJECT (300, 400);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  ok = n == 3 && vec_len (sent) == 3;
  for (i = 0; ok && i < vec_len (sent); i++)
    ok = sent[i].start == base + 100 && sent[i].end == base + 400;
  if (!TCP_TEST_I (ok,
		   "sack_tx: the first acks for a hole are not folded when one block grows (%u "
		   "acks)",
		   n))
    goto cleanup;

  /* Without room, the ack sent at once also is the one programmed earlier */
  SACK_RESET (2000);
  pa_free = wrk->postponed_acks_free;
  wrk->postponed_acks_free = TCP_INVALID_POSTPONED_ACK;
  SACK_INJECT (0, 50);
  SACK_INJECT (100, 200);
  wrk->postponed_acks_free = pa_free;
  n = tcp_test_sack_tx_acks (vm, tc, 0);
  if (!TCP_TEST_I (n == 1,
		   "sack_tx: without room, the ack sent at once replaces the one programmed "
		   "earlier (%u acks)",
		   n))
    goto cleanup;

  /* At the limit, the oldest postponed ack that leaves to make room reports what the arrival
   * merged into its block */
  SACK_RESET (2000);
  for (i = 0; i < tcp_cfg.max_postponed_acks + 1; i++)
    SACK_INJECT (200 * i + 100, 200 * i + 200);
  ok = tc->n_postponed_acks == tcp_cfg.max_postponed_acks && !vec_len (swrk->pending_tx_buffers);
  SACK_INJECT (200, 250);
  ok = ok && vec_len (swrk->pending_tx_buffers) == 1;
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  ok = ok && vec_len (sent) && sent[0].start == base + 100 && sent[0].end == base + 250;
  if (!TCP_TEST_I (ok,
		   "sack_tx: at the limit, the oldest ack reports the arrival merged into its "
		   "block (%u acks)",
		   n))
    goto cleanup;
  /* Deliver it all, the next steps start below it */
  SACK_RESET (200 * tcp_cfg.max_postponed_acks + 1000);

  /* Blocks that merged after an ack was postponed are reported, once, as the kept block that
   * holds them */
  SACK_RESET (2000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  SACK_INJECT (700, 800);
  SACK_INJECT (200, 300);
  SACK_INJECT (400, 500);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  for (ok = n > 0, k = 0; ok && k < vec_len (sent); k++)
    ok = (sent[k].start == base + 100 && sent[k].end == base + 600) ||
	 (sent[k].start == base + 700 && sent[k].end == base + 800);
  if (!TCP_TEST_I (ok, "sack_tx: postponed acks report merged blocks as the kept one (%u acks)", n))
    goto cleanup;

  /* A segment that repeats data below rcv_nxt and queued data reports only the first */
  SACK_RESET (2000);
  SACK_INJECT (100, 200);
  SACK_INJECT (-20, 150);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  for (ok = 0, k = 0; k < vec_len (sent); k++)
    {
      if (sent[k].start == base + 100 && sent[k].end == base + 150)
	{
	  ok = 0;
	  break;
	}
      ok |= sent[k].start == base - 20 && sent[k].end == base;
    }
  if (!TCP_TEST_I (ok, "sack_tx: a segment reports only its first duplicate (%u acks)", n))
    goto cleanup;

  /* Blocks that merged and left the kept ones before the postponed ack is sent are reported as
   * merged too */
  SACK_RESET (2000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  SACK_INJECT (700, 800);
  SACK_INJECT (200, 300);
  SACK_INJECT (400, 500);
  SACK_INJECT (900, 1000);
  SACK_INJECT (1100, 1200);
  SACK_INJECT (1300, 1400);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  for (ok = n > 0, k = 0; ok && k < vec_len (sent); k++)
    ok = sent[k].end != base + 200 && sent[k].end != base + 400 && sent[k].start != base + 500;
  if (!TCP_TEST_I (ok, "sack_tx: postponed acks report blocks merged then pushed out (%u acks)", n))
    goto cleanup;

  /* An ack with a dsack that takes the last of the budget leaves no changed block unreported */
  SACK_RESET (2000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  tcp_test_sack_tx_acks (vm, tc, 0);
  SACK_INJECT (700, 800);
  SACK_INJECT (900, 1000);
  SACK_INJECT (1100, 1200);
  SACK_INJECT (1120, 1140);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks_n (vm, tc, &sent, 1);
  n += tcp_test_sack_tx_acks (vm, tc, &sent);
  for (ok = 0, k = 0; k < vec_len (sent); k++)
    ok |= sent[k].start == base + 700 && sent[k].end == base + 800;
  if (!TCP_TEST_I (ok, "sack_tx: a dsack ack at the budget leaves no change unreported (%u acks)",
		   n))
    goto cleanup;

  /* The block recorded with a pending dsack is reported as merged, also once pushed out */
  SACK_RESET (2000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (120, 140);
  SACK_INJECT (200, 300);
  SACK_INJECT (500, 600);
  SACK_INJECT (700, 800);
  SACK_INJECT (900, 1000);
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  for (ok = 0, k = 0; k + 1 < vec_len (sent); k++)
    if (sent[k].start == base + 120 && sent[k].end == base + 140)
      ok = sent[k + 1].start == base + 100 && sent[k + 1].end == base + 400;
  if (!TCP_TEST_I (ok, "sack_tx: a dsack reports the merged block that holds it (%u acks)", n))
    goto cleanup;

  /* An ack for later arrivals that would report what the newest postponed one does, which
   * follows the blocks as they grow, is not added. The first acks for the hole are */
  SACK_RESET (2000);
  SACK_INJECT (100, 200);
  SACK_INJECT (300, 400);
  SACK_INJECT (500, 600);
  SACK_INJECT (200, 250);
  SACK_INJECT (400, 450);
  k = tc->n_postponed_acks;
  ok = k == 3 && tc->pending_dupacks;
  vec_reset_length (sent);
  n = tcp_test_sack_tx_acks (vm, tc, &sent);
  if (!TCP_TEST_I (ok && n == 4,
		   "sack_tx: an ack like the newest postponed one is not added (%u postponed, %u "
		   "acks)",
		   k, n))
    goto cleanup;
  rv = 0;

cleanup:
#undef SACK_INJECT
#undef SACK_CHECK
#undef SACK_DUPACK
#undef SACK_RESET
  vlib_buffer_free (vm, hoard, vec_len (hoard));
  vec_free (hoard);
  vec_free (sent);
  return rv;
}

static int
tcp_test_sack_tx_e2e (vlib_main_t *vm, u8 verbose)
{
  tcp_e2e_params_t params = {
    .name = "sack_tx",
    .client_addr = 0x26262601,
    .server_addr = 0x27272701,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2273,
    .secret = 2272,
  };
  tcp_test_e2e_steps_args_t args;
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "sack_tx: e2e setup"))
    {
      args = (tcp_test_e2e_steps_args_t) { .ctx = &ctx, .verbose = verbose };
      rv =
	tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_sack_tx_steps, &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* Ack base + ack and sack [base + start, base + end), or no block if the range is empty, through
 * the established node. With timestamps on, the ack echoes tsecr */
static int
tcp_test_lost_rxt_inject (vlib_main_t *vm, tcp_connection_t *tc, u32 base, u32 ack, u32 start,
			  u32 end, u32 tsecr)
{
  vlib_node_runtime_t *node = vlib_node_get_runtime (vm, tcp4_established_node.index);
  vlib_frame_t *frame;
  vlib_buffer_t *b;
  tcp_header_t *th;
  u32 bi, *to;
  u8 *opts;

  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return -1;
  b = vlib_get_buffer (vm, bi);
  vlib_buffer_reset (b);
  /* nop, nop and one sack block, after nop, nop and a timestamp if on */
  b->current_length =
    sizeof (*th) + (start != end ? 12 : 0) + (tcp_opts_tstamp (&tc->rcv_opts) ? 12 : 0);
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
  vnet_buffer (b)->tcp.seq_number = tc->rcv_nxt;
  vnet_buffer (b)->tcp.seq_end = tc->rcv_nxt;
  vnet_buffer (b)->tcp.ack_number = base + ack;
  vnet_buffer (b)->tcp.hdr_offset = 0;
  vnet_buffer (b)->tcp.data_offset = b->current_length;
  vnet_buffer (b)->tcp.data_len = 0;

  th = vlib_buffer_get_current (b);
  clib_memset (th, 0, b->current_length);
  th->src_port = tc->c_rmt_port;
  th->dst_port = tc->c_lcl_port;
  th->seq_number = clib_host_to_net_u32 (tc->rcv_nxt);
  th->ack_number = clib_host_to_net_u32 (base + ack);
  th->data_offset_and_reserved = (b->current_length / 4) << 4;
  th->flags = TCP_FLAG_ACK;
  th->window = clib_host_to_net_u16 (tc->snd_wnd >> tc->snd_wscale);

  opts = (u8 *) (th + 1);
  if (tcp_opts_tstamp (&tc->rcv_opts))
    {
      opts[0] = TCP_OPTION_NOOP;
      opts[1] = TCP_OPTION_NOOP;
      opts[2] = TCP_OPTION_TIMESTAMP;
      opts[3] = TCP_OPTION_LEN_TIMESTAMP;
      *(u32 *) (opts + 4) = clib_host_to_net_u32 (tc->tsval_recent);
      *(u32 *) (opts + 8) = clib_host_to_net_u32 (tsecr);
      opts += 12;
    }
  if (start != end)
    {
      opts[0] = TCP_OPTION_NOOP;
      opts[1] = TCP_OPTION_NOOP;
      opts[2] = TCP_OPTION_SACK_BLOCK;
      opts[3] = 2 + TCP_OPTION_LEN_SACK_BLOCK;
      *(u32 *) (opts + 4) = clib_host_to_net_u32 (base + start);
      *(u32 *) (opts + 8) = clib_host_to_net_u32 (base + end);
    }

  /* Packets reach the established node through tcp-input, which updates the worker's time. Do
   * the same, else after a stall the ack is processed at a stale time */
  tcp_set_time_now (tcp_get_worker (tc->c_thread_index), vlib_time_now (vm));
  frame = vlib_get_frame_to_node (vm, tcp4_established_node.index);
  to = vlib_frame_vector_args (frame);
  to[0] = bi;
  frame->n_vectors = 1;
  tcp4_established_node.function (vm, node, frame);
  vlib_frame_free (vm, frame);
  return 0;
}

/* Sacks of data sent after the last retransmit show the copy in flight lost
 * only once more than reorder - 1 segments of it are sacked, as for loss of
 * any segment. A single segment far above is not enough. After the copies are
 * resent, which one acks it is ambiguous, so a late ack of a resent segment
 * leaves the reordering estimate, unlike one of data never resent. Presumed loss
 * is not delivery, so an ack that also echoes a timestamp from before the first
 * retransmit must not undo the recovery (Eifel). Runs on the connection's
 * thread, see tcp_e2e_call_on_thread */
static int
tcp_test_lost_rxt_evidence_steps (void *arg)
{
  /* Acks and sacks above the copies' marker at 1000, relative to the first byte */
  static const struct
  {
    const char *what;
    u32 ack, start, end;
    u8 lost;
    u8 eifel; /**< the ack echoes a timestamp from before the first retransmit */
  } cases[] = {
    { "one segment far above the copies does not show them lost", 0, 1200, 1300, 0, 0 },
    { "more than reorder - 1 segments above the copies show them lost", 0, 1000, 1300, 1, 0 },
    { "an ack that shows a copy lost and echoes a timestamp from before the first retransmit "
      "does not undo the recovery",
      500, 1000, 1300, 1, 1 },
  };
  tcp_test_e2e_steps_args_t *a = arg;
  tcp_worker_ctx_t *wrk = tcp_get_worker (vlib_get_thread_index ());
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  sack_scoreboard_t *sb = &tc->sack_sb;
  u32 i, base, events, reorder, fr;
  u8 payload[2000] = {};
  tcp_ack_ctx_t ac;
  int ok = 1;

  /* Each case leaves the connection as it found it */
  if (!TCP_TEST_I ((!sb->holes && !tc->rcv_opts.sacks), "lost_rxt_evidence: fresh connection"))
    return 1;

  for (i = 0; ok && i < ARRAY_LEN (cases); i++)
    {
      base = tc->snd_una;
      ok = svm_fifo_enqueue (tx_fifo, sizeof (payload), payload) == (int) sizeof (payload);

      /* 10 segments out. The peer sacks all but the first and the sixth, lost,
       * and the ninth, too little sacked above it to be lost */
      tc->snd_nxt = base + 1000;
      tc->bytes_out += 1000;
      tc->snd_mss = 100;
      tc->snd_wnd = tc->snd_wnd_max = 4000;
      tc->cwnd = 1000;
      tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
      tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
      if (cases[i].eifel)
	tc->rcv_opts.flags |= TCP_OPTS_FLAG_TSTAMP;
      scoreboard_init (sb);
      vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 100, base + 500 }));
      vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 600, base + 800 }));
      vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 900, base + 1000 }));
      tc->rcv_opts.n_sack_blocks = 3;
      tcp_test_rcv_sacks (tc, base, &ac);
      tcp_loss_enter_recovery (tc);

      /* Retransmit both, with room and credit as if data was delivered, then
       * send new data after them */
      tc->ssthresh = 4 * tc->snd_mss;
      tc->prr_delivered = 2 * tc->snd_mss;
      tcp_test_sack_tx_acks_n (vm, tc, 0, 2);
      ok = ok && sb->high_rxt == base + 600 && tc->snd_rxt_bytes == 200 &&
	   tc->rxt_snd_nxt == base + 1000 && tc->snd_rxt_ts;
      tc->snd_nxt = base + 2000;
      tc->bytes_out += 1000;

      /* None ends the recovery, an undo would restart it */
      events = wrk->stats.lost_rxt_events;
      fr = tc->fr_occurences;
      ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, cases[i].ack, cases[i].start,
					    cases[i].end, tc->snd_rxt_ts - 1);
      events = wrk->stats.lost_rxt_events - events;
      ok = ok && events == cases[i].lost && tcp_in_fastrecovery (tc) && tc->fr_occurences == fr &&
	   (cases[i].lost ? tc->rxt_delivered == tc->snd_rxt_bytes : sb->high_rxt == base + 600);
      ok = TCP_TEST_I (ok, "lost_rxt_evidence: %s (events %u, recoveries %u, rxt %u/%u)",
		       cases[i].what, events, tc->fr_occurences - fr, tc->rxt_delivered,
		       tc->snd_rxt_bytes);

      /* The first arrives late, and its copy was resent: the ack says nothing
       * about reordering. The ninth, never resent, arrives late too: its sack
       * does, (1300 - 800) / 100 segments */
      if (ok && cases[i].lost && !cases[i].ack)
	{
	  reorder = sb->reorder;
	  ok = !tcp_test_lost_rxt_inject (vm, tc, base, 100, 100, 800, 0);
	  ok = TCP_TEST_I ((ok && sb->reorder == reorder),
			   "lost_rxt_evidence: once the copy is presumed lost, a late ack of "
			   "it leaves the reordering estimate (%u, was %u)",
			   sb->reorder, reorder);
	  ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 100, 800, 900, 0);
	  ok = TCP_TEST_I ((ok && sb->reorder == 5),
			   "lost_rxt_evidence: a late sack of data never resent grows the "
			   "reordering estimate (%u)",
			   sb->reorder);
	}

      tcp_connection_timers_reset (tc);
      scoreboard_clear (sb);
      pool_free (sb->holes);
      vec_free (tc->rcv_opts.sacks);
      svm_fifo_dequeue_drop_all (tx_fifo);
      *tc = saved;
    }
  return !ok;
}

static int
tcp_test_tamper_lost_rxt_evidence (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "lost_rxt_evidence",
    .client_addr = 0x30303001,
    .server_addr = 0x31313101,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2283,
    .secret = 2282,
  };
  tcp_test_e2e_steps_args_t args;
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "lost_rxt_evidence: e2e setup"))
    {
      args = (tcp_test_e2e_steps_args_t) { .ctx = &ctx };
      rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index,
				   tcp_test_lost_rxt_evidence_steps, &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* RFC 6675 (4.3): no rescue retransmit before an ack passes the first
 * retransmit of the recovery. All data is sent and the tail is not sacked, so
 * once the lost head is resent only a rescue could send more. It waits while
 * the head's copy is in flight, even if more data is sacked, and goes out once
 * the head is acked. If the head's copy is lost instead, the rto recovers the
 * tail: it presumes all unsacked data lost, so the tail goes out as soon as the
 * rto copy is acked, without waiting for more timeouts. Runs on the
 * connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_rescue_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_test_sack_backend_t backend;
  const char *name;
  u8 payload[1000] = {};
  tcp_ack_ctx_t ac;
  u32 base, i;
  u8 head_lost;
  int ok = 1;

  if (!TCP_TEST_I ((!sb->holes && !tc->rcv_opts.sacks && !tc->bt), "rescue: fresh connection"))
    return 1;

  for (i = 0; ok && i < 2 * TCP_TEST_N_SACK_BACKENDS; i++)
    {
      backend = i % TCP_TEST_N_SACK_BACKENDS;
      head_lost = i >= TCP_TEST_N_SACK_BACKENDS;
      name = tcp_test_sack_backend_names[backend];
      base = tc->snd_una;
      ok = svm_fifo_enqueue (tx_fifo, sizeof (payload), payload) == (int) sizeof (payload);

      /* 10 segments out, nothing left to send. The peer sacks the second to
       * the fifth, so the first is lost and the tail is not */
      tc->snd_nxt = base + 1000;
      tc->bytes_out += 1000;
      tc->snd_mss = 100;
      tc->snd_wnd = tc->snd_wnd_max = 4000;
      tc->cwnd = 1000;
      tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
      tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
      tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
      tcp_test_sack_backend_init (tc, backend);
      vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 100, base + 500 }));
      tc->rcv_opts.n_sack_blocks = 1;
      tcp_test_rcv_sacks (tc, base, &ac);
      ok = ok && sb->lost_bytes == 100;
      tcp_loss_enter_recovery (tc);

      /* Room for two segments, as if data was delivered */
      tc->ssthresh = 8 * tc->snd_mss;
      tc->prr_delivered = 2 * tc->snd_mss;
      tcp_test_sack_tx_acks (vm, tc, 0);
      ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == 100 && sb->rescue_rxt == base + 100),
		       "rescue: %s: only the head is resent at recovery entry (rxt %u, rescue "
		       "rxt %u)",
		       name, tc->snd_rxt_bytes, sb->rescue_rxt - base);

      if (head_lost)
	{
	  /* The head's copy is lost too and the rto fires */
	  tcp_timer_retransmit_handler (tc);
	  tcp_test_sack_tx_acks (vm, tc, 0);
	  ok = TCP_TEST_I ((ok && sb->lost_bytes == 600 && tc->snd_rxt_bytes == 200 &&
			    tcp_flight_size (tc) == 100),
			   "rescue: %s: the rto presumes the tail lost and resends the head (lost "
			   "%u, rxt %u, in flight %u)",
			   name, sb->lost_bytes, tc->snd_rxt_bytes, tcp_flight_size (tc));

	  /* The rto copy of the head is acked */
	  ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 500, 0, 0, 0);
	  if (ok)
	    tcp_test_sack_tx_acks (vm, tc, 0);
	  ok = TCP_TEST_I ((ok && tcp_in_recovery (tc) && tc->snd_rxt_bytes > 200),
			   "rescue: %s: the tail is resent once the rto copy is acked (rxt %u, in "
			   "flight %u, cwnd %u)",
			   name, tc->snd_rxt_bytes, tcp_flight_size (tc), tc->cwnd);
	}
      else
	{
	  /* The peer sacks the sixth while the head's copy is in flight */
	  ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 0, 100, 600, 0);
	  if (ok)
	    tcp_test_sack_tx_acks (vm, tc, 0);
	  ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == 100 && sb->rescue_rxt == base + 100),
			   "rescue: %s: no rescue while the head's copy is unacked (rxt %u, rescue "
			   "rxt %u)",
			   name, tc->snd_rxt_bytes, sb->rescue_rxt - base);

	  /* The head's copy is acked with the sixth, and the seventh is sacked */
	  ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 600, 600, 700, 0);
	  if (ok)
	    tcp_test_sack_tx_acks (vm, tc, 0);
	  ok = TCP_TEST_I ((ok && tcp_in_fastrecovery (tc) && tc->snd_rxt_bytes == 200 &&
			    sb->rescue_rxt == tc->snd_congestion),
			   "rescue: %s: the rescue goes out once an ack passes the head's "
			   "copy (rxt %u, rescue rxt %u)",
			   name, tc->snd_rxt_bytes, sb->rescue_rxt - base);
	}

      tcp_connection_timers_reset (tc);
      tcp_test_sack_backend_cleanup (tc, backend);
      svm_fifo_dequeue_drop_all (tx_fifo);
      *tc = saved;
    }
  return !ok;
}

/* A run that starts with at least an mss of room clamps the rescue to the room its retransmits
 * leave, so an ack still comes if theirs is lost. Runs on the connection's thread, see
 * tcp_e2e_call_on_thread */
static int
tcp_test_rescue_clamp_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_test_sack_backend_t backend;
  const char *name;
  u8 payload[1000] = {};
  tcp_ack_ctx_t ac;
  u32 base;
  int ok = 1;

  if (!TCP_TEST_I ((!sb->holes && !tc->rcv_opts.sacks && !tc->bt),
		   "rescue: clamp: fresh connection"))
    return 1;

  for (backend = 0; ok && backend < TCP_TEST_N_SACK_BACKENDS; backend++)
    {
      name = tcp_test_sack_backend_names[backend];
      base = tc->snd_una;
      ok = svm_fifo_enqueue (tx_fifo, sizeof (payload), payload) == (int) sizeof (payload);

      /* 10 segments out, nothing left to send. The peer sacks the second to the fifth, so the
       * first is lost */
      tc->snd_nxt = base + 1000;
      tc->bytes_out += 1000;
      tc->snd_mss = 100;
      tc->snd_wnd = tc->snd_wnd_max = 4000;
      tc->cwnd = 1000;
      tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
      tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
      tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
      tcp_test_sack_backend_init (tc, backend);
      vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 100, base + 500 }));
      tc->rcv_opts.n_sack_blocks = 1;
      tcp_test_rcv_sacks (tc, base, &ac);
      tcp_loss_enter_recovery (tc);

      /* Room for the head, which is resent */
      tc->ssthresh = 2 * tc->snd_mss + tc->snd_mss / 2;
      tc->prr_delivered = 2 * tc->snd_mss;
      tcp_test_sack_tx_acks (vm, tc, 0);
      ok = TCP_TEST_I ((ok && sb->lost_bytes == 100 && tc->snd_rxt_bytes == 100),
		       "rescue: %s: clamp: the head is resent (lost %u, rxt %u)", name,
		       sb->lost_bytes, tc->snd_rxt_bytes);

      /* The head's copy is acked and the seventh to ninth are sacked, so the sixth is lost. With
       * 1.5 segments of room, the sixth is resent and the rescue, clamped to the half left */
      ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 500, 600, 900, 0);
      if (ok)
	tcp_test_sack_tx_acks (vm, tc, 0);
      ok = TCP_TEST_I ((ok && tcp_in_fastrecovery (tc) && tc->snd_rxt_bytes == 250 &&
			sb->rescue_rxt == tc->snd_congestion),
		       "rescue: %s: clamp: a lost hole is resent and the rescue fills the room "
		       "left (rxt %u, rescue rxt %u)",
		       name, tc->snd_rxt_bytes, sb->rescue_rxt - base);

      tcp_connection_timers_reset (tc);
      tcp_test_sack_backend_cleanup (tc, backend);
      svm_fifo_dequeue_drop_all (tx_fifo);
      *tc = saved;
    }
  return !ok;
}

static int
tcp_test_tamper_rescue (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "rescue",
    .client_addr = 0x32323201,
    .server_addr = 0x33333301,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2285,
    .secret = 2284,
  };
  tcp_test_e2e_steps_args_t args;
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "rescue: e2e setup"))
    {
      args = (tcp_test_e2e_steps_args_t) { .ctx = &ctx };
      rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_rescue_steps, &args);
      if (!rv)
	rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_rescue_clamp_steps,
				     &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* As per RFC 9937, an ack that delivers data is safe if it makes cumulative progress and shows no
 * new loss, lost retransmits included. Ack accounting counts those that leave the pipe at or
 * below ssthresh, and the slow start reduction bound adds a segment for each. Recovery entry and
 * exit clear the count. Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_prr_safe_ack_steps (void *arg)
{
  /* Acks and sack blocks, relative to the first byte, and ssthresh in segments */
  static const struct
  {
    const char *what;
    u32 ack, start, end;
    u8 safe, ssthresh;
  } steps[] = {
    /* In flight 700 after it, so the share applies */
    { "cumulative progress with no new loss above ssthresh is not counted", 500, 0, 0, 0, 6 },
    { "an ack that only sacks is not safe", 500, 700, 800, 0, 8 },
    { "cumulative progress that shows a new loss is not", 600, 900, 1200, 0, 8 },
    { "cumulative progress up to a known loss is safe", 800, 900, 1200, 1, 8 },
  };
  tcp_test_e2e_steps_args_t *a = arg;
  tcp_worker_ctx_t *wrk = tcp_get_worker (vlib_get_thread_index ());
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_test_sack_backend_t backend;
  u32 base, i, j, events, safe_acks;
  const char *name;
  u8 payload[2000] = {};
  tcp_ack_ctx_t ac;
  int ok = 1;

  if (!TCP_TEST_I ((!sb->holes && !tc->rcv_opts.sacks && !tc->bt),
		   "prr_safe_ack: fresh connection"))
    return 1;

  for (i = 0; ok && i < TCP_TEST_N_SACK_BACKENDS; i++)
    {
      backend = i;
      name = tcp_test_sack_backend_names[backend];
      base = tc->snd_una;
      ok = svm_fifo_enqueue (tx_fifo, 1200, payload) == 1200;

      /* 12 segments out, nothing left to send. The peer sacks the second to the fifth, so the
       * first is lost */
      tc->snd_nxt = base + 1200;
      tc->bytes_out += 1200;
      tc->snd_mss = 100;
      tc->snd_wnd = tc->snd_wnd_max = 4000;
      tc->cwnd = 1000;
      tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
      tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
      tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
      tcp_test_sack_backend_init (tc, backend);
      vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 100, base + 500 }));
      tc->rcv_opts.n_sack_blocks = 1;
      tcp_test_rcv_sacks (tc, base, &ac);
      tc->prr_safe_acks = 1;
      tcp_loss_enter_recovery (tc);
      ok = TCP_TEST_I ((ok && sb->lost_bytes == 100 && !tc->prr_safe_acks),
		       "prr_safe_ack: %s: recovery starts with no safe ack", name);

      /* Resend the head */
      tc->ssthresh = 8 * tc->snd_mss;
      tc->prr_delivered = 2 * tc->snd_mss;
      tcp_test_sack_tx_acks (vm, tc, 0);

      for (j = 0; ok && j < ARRAY_LEN (steps); j++)
	{
	  /* Nothing is sent between the acks, so the count keeps growing */
	  safe_acks = tc->prr_safe_acks;
	  tc->ssthresh = steps[j].ssthresh * tc->snd_mss;
	  ok =
	    !tcp_test_lost_rxt_inject (vm, tc, base, steps[j].ack, steps[j].start, steps[j].end, 0);
	  ok = TCP_TEST_I (
	    (ok && tcp_in_fastrecovery (tc) && tc->prr_safe_acks == safe_acks + steps[j].safe),
	    "prr_safe_ack: %s: %s (lost %u, delivered %u)", name, steps[j].what, sb->lost_bytes,
	    tc->prr_delivered);
	}

      ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 1200, 0, 0, 0);
      ok = TCP_TEST_I ((ok && !tcp_in_cong_recovery (tc) && !tc->prr_safe_acks),
		       "prr_safe_ack: %s: recovery exit clears it", name);

      tcp_connection_timers_reset (tc);
      tcp_test_sack_backend_cleanup (tc, backend);
      svm_fifo_dequeue_drop_all (tx_fifo);
      *tc = saved;

      /* Only the scoreboard checks the copies, see tcp_loss_check_lost_rxt */
      if (!ok || backend != TCP_TEST_SACK_BACKEND_SCOREBOARD)
	continue;

      /* 10 segments out. The peer sacks all but the first and the sixth, both lost and resent,
       * then new data follows the copies */
      base = tc->snd_una;
      ok = svm_fifo_enqueue (tx_fifo, sizeof (payload), payload) == (int) sizeof (payload);
      tc->snd_nxt = base + 1000;
      tc->bytes_out += 1000;
      tc->snd_mss = 100;
      tc->snd_wnd = tc->snd_wnd_max = 4000;
      tc->cwnd = 1000;
      tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
      tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
      tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
      tcp_test_sack_backend_init (tc, backend);
      vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 100, base + 500 }));
      vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 600, base + 1000 }));
      tc->rcv_opts.n_sack_blocks = 2;
      tcp_test_rcv_sacks (tc, base, &ac);
      tcp_loss_enter_recovery (tc);
      tc->ssthresh = 4 * tc->snd_mss;
      tc->prr_delivered = 2 * tc->snd_mss;
      tcp_test_sack_tx_acks_n (vm, tc, 0, 2);
      ok =
	ok && sb->lost_bytes == 200 && tc->snd_rxt_bytes == 200 && tc->rxt_snd_nxt == base + 1000;
      tc->snd_nxt = base + 2000;
      tc->bytes_out += 1000;

      /* The first copy is acked, and the ack sacks more than reorder - 1 segments of the new
       * data. No new segment is lost, but the second copy is presumed lost */
      events = wrk->stats.lost_rxt_events;
      safe_acks = tc->prr_safe_acks;
      ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 500, 1000, 1300, 0);
      events = wrk->stats.lost_rxt_events - events;
      ok = TCP_TEST_I ((ok && tcp_in_fastrecovery (tc) && tc->snd_una == base + 500 &&
			sb->lost_bytes == 100 && events == 1 && tc->prr_safe_acks == safe_acks),
		       "prr_safe_ack: %s: cumulative progress that shows a copy lost is not "
		       "(lost %u, events %u)",
		       name, sb->lost_bytes, events);

      tcp_connection_timers_reset (tc);
      tcp_test_sack_backend_cleanup (tc, backend);
      svm_fifo_dequeue_drop_all (tx_fifo);
      *tc = saved;
    }
  return !ok;
}

static int
tcp_test_tamper_prr_safe_ack (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "prr_safe_ack",
    .client_addr = 0x3c3c3c01,
    .server_addr = 0x3d3d3d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2297,
    .secret = 2296,
  };
  tcp_test_e2e_steps_args_t args;
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "prr_safe_ack: e2e setup"))
    {
      args = (tcp_test_e2e_steps_args_t) { .ctx = &ctx };
      rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_prr_safe_ack_steps,
				   &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* Without sack, recovery sends new data shorter than an mss, e.g., the tail of a write, if it
 * fits, also in less than an mss of room, but not while the first unacked segment waits to be
 * resent. Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_nosack_tail_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  u8 payload[1050] = {};
  u32 base = tc->snd_una;
  int ok;

  ok = svm_fifo_enqueue (tx_fifo, sizeof (payload), payload) == (int) sizeof (payload);

  /* 10 segments out and 50 bytes left, three dupacks without sack */
  tc->snd_nxt = base + 1000;
  tc->bytes_out += 1000;
  tc->snd_mss = 100;
  tc->snd_wnd = tc->snd_wnd_max = 4000;
  tc->cwnd = 1000;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->rcv_opts.flags = 0;
  tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  tc->rcv_dupacks = 3;
  tcp_loss_enter_recovery (tc);

  /* In flight 700, so 75 bytes of room up to ssthresh. As nothing was sent, recovery allows an
   * mss, which resends the first segment, and the tail waits */
  tc->ssthresh = 775;
  tc->prr_delivered = 2 * tc->snd_mss;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == 100 && tc->snd_nxt == base + 1000),
		   "nosack_tail: the first segment is resent (rxt %u, sent %u)", tc->snd_rxt_bytes,
		   tc->snd_nxt - base - 1000);

  /* A dupack delivers a segment, so in flight 700 again and 75 bytes of room. The 50 byte tail
   * fits */
  tc->rcv_dupacks += 1;
  tc->prr_delivered += tc->snd_mss;
  tc->flags |= TCP_CONN_RXT_PENDING;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I ((ok && tcp_in_fastrecovery (tc) && tc->snd_nxt == base + 1050),
		   "nosack_tail: the 50 byte tail goes out in 75 bytes of room (sent %u)",
		   tc->snd_nxt - base - 1000);

  /* As if a partial ack asked to resend the first unacked segment, which doesn't fit the 25 bytes
   * left. A 20 byte write would fit, but waits for it */
  ok = ok && svm_fifo_enqueue (tx_fifo, 20, payload) == 20;
  tcp_fastrecovery_first_on (tc);
  tc->flags |= TCP_CONN_RXT_PENDING;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == 100 && tc->snd_nxt == base + 1050),
		   "nosack_tail: a write waits for the first segment's resend (rxt %u, sent %u)",
		   tc->snd_rxt_bytes, tc->snd_nxt - base - 1050);

  /* A dupack delivers a segment, so in flight 650 and 125 bytes of room. The first segment is
   * resent and the write goes in the 25 bytes left, though the next old segment wouldn't fit */
  tc->rcv_dupacks += 1;
  tc->prr_delivered += tc->snd_mss;
  tc->flags |= TCP_CONN_RXT_PENDING;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok =
    TCP_TEST_I ((ok && tc->snd_rxt_bytes == 200 && tc->snd_nxt == base + 1070),
		"nosack_tail: after the first segment's resend, the write fits (rxt %u, sent %u)",
		tc->snd_rxt_bytes, tc->snd_nxt - base - 1050);

  tcp_connection_timers_reset (tc);
  svm_fifo_dequeue_drop_all (tx_fifo);
  *tc = saved;
  return !ok;
}

static int
tcp_test_tamper_nosack_tail (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "nosack_tail",
    .client_addr = 0x3e3e3e01,
    .server_addr = 0x3f3f3f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2299,
    .secret = 2298,
  };
  tcp_test_e2e_steps_args_t args;
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "nosack_tail: e2e setup"))
    {
      args = (tcp_test_e2e_steps_args_t) { .ctx = &ctx };
      rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_nosack_tail_steps,
				   &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* Without sack, each dupack delivers a segment until the dupacks add up to what is outstanding,
 * as the pipe counts them, see tcp_bytes_out. Extra dupacks deliver nothing and aren't counted, so
 * data sent later is in flight (RFC 9937), nor do any once the count is full. Runs on the
 * connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_nosack_dupacks_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  u8 payload[1000] = {};
  u32 base = tc->snd_una, i, delivered;
  int ok;

  ok = svm_fifo_enqueue (tx_fifo, sizeof (payload), payload) == (int) sizeof (payload);

  /* 10 segments out and recovery entered on the third dupack without sack. The ack encodes the
   * window exactly, so the dupacks don't change it */
  tc->snd_nxt = base + 1000;
  tc->bytes_out += 1000;
  tc->snd_mss = 100;
  tc->snd_wnd = tc->snd_wnd_max = 4096 << tc->snd_wscale;
  tc->cwnd = 1000;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->rcv_opts.flags = 0;
  tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  tc->rcv_dupacks = 3;
  tcp_loss_enter_recovery (tc);

  /* Seven more dupacks count the rest of the flight, a segment each, and two extra deliver
   * nothing and aren't counted */
  for (i = 0; ok && i < 9; i++)
    ok = !tcp_test_lost_rxt_inject (vm, tc, base, 0, 0, 0, 0);
  ok = TCP_TEST_I ((ok && tcp_in_fastrecovery (tc) && tc->rcv_dupacks == 10 &&
		    tc->prr_delivered == 700 && !tcp_flight_size (tc)),
		   "nosack_dupacks: dupacks deliver up to what is outstanding (dupacks %u, "
		   "delivered %u, in flight %u)",
		   tc->rcv_dupacks, tc->prr_delivered, tcp_flight_size (tc));

  /* As if two new segments went out. The extra dupacks don't make them look delivered */
  tc->snd_nxt += 200;
  tc->bytes_out += 200;
  ok = TCP_TEST_I ((ok && tcp_flight_size (tc) == 200),
		   "nosack_dupacks: data sent after extra dupacks is in flight (%u)",
		   tcp_flight_size (tc));

  /* As if the flight was larger than the count can hold. Once full, dupacks deliver no more */
  tc->snd_nxt = tc->snd_una + (CLIB_U16_MAX + 1) * tc->snd_mss;
  tc->rcv_dupacks = CLIB_U16_MAX - 1;
  delivered = tc->prr_delivered;
  for (i = 0; ok && i < 5; i++)
    ok = !tcp_test_lost_rxt_inject (vm, tc, base, 0, 0, 0, 0);
  ok = TCP_TEST_I (
    (ok && tc->rcv_dupacks == CLIB_U16_MAX && tc->prr_delivered == delivered + tc->snd_mss),
    "nosack_dupacks: a full count delivers no more (dupacks %u, delivered +%u)", tc->rcv_dupacks,
    tc->prr_delivered - delivered);

  tcp_connection_timers_reset (tc);
  svm_fifo_dequeue_drop_all (tx_fifo);
  *tc = saved;
  return !ok;
}

static int
tcp_test_tamper_nosack_dupacks (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "nosack_dupacks",
    .client_addr = 0x4a4a4a01,
    .server_addr = 0x4b4b4b01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2315,
    .secret = 2314,
  };
  tcp_test_e2e_steps_args_t args;
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "nosack_dupacks: e2e setup"))
    {
      args = (tcp_test_e2e_steps_args_t) { .ctx = &ctx };
      rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_nosack_dupacks_steps,
				   &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* Without sack, a partial ack shows the next segment lost. The dupacks for segments above it
 * still count those out of the pipe, else it holds data known delivered and, with nothing else in
 * flight, the prr share leaves the segment for the rto. With newreno, five segments, three dupacks
 * and a partial ack for two, and with cubic, ten. With newreno and ten, the pipe stays above
 * ssthresh and the segment goes out despite the share. Dupacks that follow, e.g., for data sent
 * before the copy, don't resend it. After an rto, three dupacks counted from the timeout do. Runs
 * on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_nosack_partial_steps (void *arg)
{
  static const struct
  {
    char *name;
    tcp_cc_algorithm_type_e cc;
    u32 flight;
  } cases[] = {
    { "newreno", TCP_CC_NEWRENO, 500 },
    { "cubic", TCP_CC_CUBIC, 1000 },
    { "newreno, ten segments", TCP_CC_NEWRENO, 1000 },
  };
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  u8 payload[1000] = {};
  u32 i, j, base;
  int ok = 1;

  if (!TCP_TEST_I ((!tc->sack_sb.holes && !tc->rcv_opts.sacks), "nosack_partial: fresh connection"))
    return 1;

  for (i = 0; ok && i < ARRAY_LEN (cases); i++)
    {
      base = tc->snd_una;
      ok = svm_fifo_enqueue (tx_fifo, cases[i].flight, payload) == (int) cases[i].flight;
      tc->snd_nxt = base + cases[i].flight;
      tc->bytes_out += cases[i].flight;
      tc->snd_mss = 100;
      /* A multiple of the window scale, so the acks repeat it and count as dupacks */
      tc->snd_wnd = tc->snd_wnd_max = 4096;
      tc->cwnd = cases[i].flight;
      tc->cc_algo = tcp_cc_algo_get (cases[i].cc);
      tc->rcv_opts.flags = 0;
      tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
      /* Below snd_una, so the dupacks don't look like they followed an rto (RFC 6582) */
      tc->snd_congestion = base - 1;

      for (j = 0; ok && j < TCP_DUPACK_THRESHOLD; j++)
	ok = !tcp_test_lost_rxt_inject (vm, tc, base, 0, 0, 0, 0);
      ok = ok && tcp_in_fastrecovery (tc) && tcp_test_sack_tx_acks_n (vm, tc, 0, 1) == 1;
      ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == 100),
		       "nosack_partial: %s: three dupacks resend the first segment (rxt %u)",
		       cases[i].name, tc->snd_rxt_bytes);

      ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 200, 0, 0, 0) && tcp_in_fastrecovery (tc);
      ok = ok && tcp_test_sack_tx_acks (vm, tc, 0) >= 1;
      ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == 200),
		       "nosack_partial: %s: a partial ack resends the next segment (rxt %u, "
		       "dupacks %u, in flight %u)",
		       cases[i].name, tc->snd_rxt_bytes, tc->rcv_dupacks, tcp_flight_size (tc));

      for (j = 0; ok && j < TCP_DUPACK_THRESHOLD; j++)
	ok = !tcp_test_lost_rxt_inject (vm, tc, base, 200, 0, 0, 0);
      tcp_test_sack_tx_acks (vm, tc, 0);
      ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == 200),
		       "nosack_partial: %s: three more dupacks don't resend it (rxt %u)",
		       cases[i].name, tc->snd_rxt_bytes);

      /* As if the copy was lost and the rto fired. The dupacks kept for fast recovery don't
       * count towards the three that resend it */
      tcp_loss_on_rto (tc);
      for (j = 0; ok && j < TCP_DUPACK_THRESHOLD; j++)
	ok = !tcp_test_lost_rxt_inject (vm, tc, base, 200, 0, 0, 0) &&
	     (tcp_fastrecovery_first (tc) != 0) == (j == TCP_DUPACK_THRESHOLD - 1);
      ok = TCP_TEST_I ((ok && tcp_in_recovery (tc) && tc->rcv_dupacks == TCP_DUPACK_THRESHOLD),
		       "nosack_partial: %s: after an rto, the third dupack resends it (dupacks %u)",
		       cases[i].name, tc->rcv_dupacks);

      /* Once resent, a fourth dupack doesn't resend it again, though the dupacks cover what is
       * outstanding */
      tcp_test_sack_tx_acks (vm, tc, 0);
      ok = ok && !tcp_fastrecovery_first (tc);
      ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 200, 0, 0, 0);
      ok = TCP_TEST_I ((ok && !tcp_fastrecovery_first (tc)),
		       "nosack_partial: %s: after an rto, a fourth dupack doesn't (dupacks %u)",
		       cases[i].name, tc->rcv_dupacks);

      tcp_connection_timers_reset (tc);
      vec_free (tc->rcv_opts.sacks);
      svm_fifo_dequeue_drop_all (tx_fifo);
      *tc = saved;
    }

  return !ok;
}

static int
tcp_test_tamper_nosack_partial (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "nosack_partial",
    .client_addr = 0x4c4c4c01,
    .server_addr = 0x4d4d4d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2317,
    .secret = 2316,
  };
  tcp_test_e2e_steps_args_t args = {};
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "nosack_partial: e2e setup"))
    {
      args.ctx = &ctx;
      rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_nosack_partial_steps,
				   &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* The ack that reaches the recovery point ends recovery, and if it shows data above that point
 * lost, starts a new one, with a new recovery point and reduction, without an rto. A sack of
 * [100, 400) starts recovery for ten segments, five more go out during it, and the ack for 1000
 * sacks [1100, 1500). Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_recov_reentry_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  sack_scoreboard_t *sb = &tc->sack_sb;
  u32 base = tc->snd_una, fr, tr, ssthresh;
  u8 payload[1500] = {};
  int ok;

  if (!TCP_TEST_I ((!sb->holes && !tc->rcv_opts.sacks), "recov_reentry: fresh connection"))
    return 1;

  ok = svm_fifo_enqueue (tx_fifo, sizeof (payload), payload) == (int) sizeof (payload);
  tc->snd_nxt = base + 1000;
  tc->bytes_out += 1000;
  tc->snd_mss = 100;
  tc->snd_wnd = tc->snd_wnd_max = 4096;
  tc->cwnd = 1000;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  scoreboard_init (sb);
  fr = tc->fr_occurences;
  tr = tc->tr_occurences;

  ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 0, 100, 400, 0);
  ok = ok && tcp_in_fastrecovery (tc) && tc->snd_congestion == base + 1000;
  ok = ok && tcp_test_sack_tx_acks_n (vm, tc, 0, 1) == 1 && tc->snd_rxt_bytes == 100;
  ok = TCP_TEST_I (ok, "recov_reentry: a loss starts recovery and the first segment is resent");

  /* As if recovery sent five new segments above the recovery point */
  tc->snd_nxt = base + 1500;
  tc->bytes_out += 500;
  ssthresh = tc->ssthresh;

  ok = ok && !tcp_test_lost_rxt_inject (vm, tc, base, 1000, 1100, 1500, 0);
  ok = ok && tcp_in_fastrecovery (tc) && tc->fr_occurences == fr + 2 && tc->tr_occurences == tr;
  ok = ok && tc->snd_congestion == base + 1500 && sb->lost_bytes == 100 && tc->ssthresh < ssthresh;
  ok = TCP_TEST_I (ok,
		   "recov_reentry: the ack for the recovery point starts a new recovery (episodes "
		   "%u, rtos %u, recovery point %u, ssthresh %u was %u)",
		   tc->fr_occurences - fr, tc->tr_occurences - tr, tc->snd_congestion - base,
		   tc->ssthresh, ssthresh);

  ok = ok && tcp_test_sack_tx_acks_n (vm, tc, 0, 1) == 1;
  ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == 100 && sb->high_rxt == base + 1100),
		   "recov_reentry: the new recovery resends the lost segment (rxt %u)",
		   tc->snd_rxt_bytes);

  tcp_connection_timers_reset (tc);
  scoreboard_clear (sb);
  pool_free (sb->holes);
  vec_free (tc->rcv_opts.sacks);
  svm_fifo_dequeue_drop_all (tx_fifo);
  *tc = saved;
  return !ok;
}

static int
tcp_test_tamper_recov_reentry (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "recov_reentry",
    .client_addr = 0x4e4e4e01,
    .server_addr = 0x4f4f4f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2319,
    .secret = 2318,
  };
  tcp_test_e2e_steps_args_t args = {};
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "recov_reentry: e2e setup"))
    {
      args.ctx = &ctx;
      rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_recov_reentry_steps,
				   &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* Custom tx as for app writes, with the session worker's send params. Frees what it sent */
static u32
tcp_test_custom_tx (vlib_main_t *vm, tcp_connection_t *tc)
{
  session_worker_t *swrk = session_main_get_worker (vm->thread_index);
  transport_send_params_t *sp = &swrk->ctx.sp;
  u32 n_bufs;

  swrk->ctx.s = session_get (tc->c_s_index, tc->c_thread_index);
  clib_memset (sp, 0, sizeof (*sp));
  sp->max_burst_size = 256;
  transport_custom_tx (TRANSPORT_PROTO_TCP, tc, sp);
  n_bufs = vec_len (swrk->pending_tx_buffers);
  vlib_buffer_free (vm, swrk->pending_tx_buffers, n_bufs);
  vec_reset_length (swrk->pending_tx_buffers);
  vec_reset_length (swrk->pending_tx_nexts);
  return sp->flags;
}

/* In recovery, custom tx sends app writes that fit the room, also less than an mss, and doesn't
 * deschedule while one would fit. An ack may never come, e.g., after a lost retransmit with all
 * above it sacked. Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_recovery_app_data_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  u32 base = tc->snd_una, mss = tc->snd_mss, flags;
  u8 *data = 0;
  tcp_ack_ctx_t ac;
  int ok;

  if (!TCP_TEST_I ((!tc->sack_sb.holes && !tc->rcv_opts.sacks),
		   "recovery_app_data: fresh connection"))
    return 1;

  vec_validate (data, 12 * mss - 1);
  ok = svm_fifo_enqueue (tx_fifo, 10 * mss, data) == (int) (10 * mss);

  /* 10 segments out, nothing left to send. The peer sacks all but the first */
  tc->snd_nxt = base + 10 * mss;
  tc->bytes_out += 10 * mss;
  tc->snd_wnd = tc->snd_wnd_max = 100 * mss;
  tc->cwnd = 10 * mss;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  tcp_test_sack_backend_init (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + mss, base + 10 * mss }));
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, base, &ac);
  tcp_loss_enter_recovery (tc);

  /* Resend the head, with 2.5 segments delivered */
  tc->ssthresh = 8 * mss;
  tc->prr_delivered = 2 * mss + mss / 2;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == mss && tc->snd_nxt == base + 10 * mss),
		   "recovery_app_data: the head is resent (rxt %u)", tc->snd_rxt_bytes);

  /* Room for a segment, nothing to send. Custom tx doesn't deschedule */
  flags = tcp_test_custom_tx (vm, tc);
  ok = TCP_TEST_I (
    (ok && tc->snd_mss == mss && !(flags & TRANSPORT_SND_F_DESCHED) && !tcp_is_descheduled (tc)),
    "recovery_app_data: with room, custom tx doesn't deschedule (flags 0x%x)", flags);

  /* The app writes a segment, which goes out without an ack */
  ok = ok && svm_fifo_enqueue (tx_fifo, mss, data) == (int) mss;
  flags = tcp_test_custom_tx (vm, tc);
  ok = TCP_TEST_I ((ok && tcp_in_fastrecovery (tc) && tc->snd_nxt == base + 11 * mss),
		   "recovery_app_data: an app write in recovery is sent (sent %u)",
		   tc->snd_nxt - base - 10 * mss);

  /* Half a segment of room fits a short write, so no deschedule */
  ok = TCP_TEST_I ((ok && !(flags & TRANSPORT_SND_F_DESCHED) && !tcp_is_descheduled (tc)),
		   "recovery_app_data: with less than an mss of room, custom tx doesn't deschedule "
		   "(flags 0x%x)",
		   flags);

  /* A quarter segment write goes out without an ack */
  ok = ok && svm_fifo_enqueue (tx_fifo, mss / 4, data) == (int) (mss / 4);
  flags = tcp_test_custom_tx (vm, tc);
  ok = TCP_TEST_I ((ok && tcp_in_fastrecovery (tc) && tc->snd_nxt == base + 11 * mss + mss / 4),
		   "recovery_app_data: a short app write in less than an mss of room is sent "
		   "(sent %u)",
		   tc->snd_nxt - base - 11 * mss);

  /* A half segment write doesn't fit the quarter left, so custom tx deschedules */
  ok = ok && svm_fifo_enqueue (tx_fifo, mss / 2, data) == (int) (mss / 2);
  flags = tcp_test_custom_tx (vm, tc);
  ok = TCP_TEST_I (
    (ok && (flags & TRANSPORT_SND_F_DESCHED) && tc->snd_nxt == base + 11 * mss + mss / 4),
    "recovery_app_data: out of room for the next segment, custom tx deschedules "
    "(flags 0x%x)",
    flags);

  /* A retransmit run in that room sends nothing and programs no other */
  tc->flags |= TCP_CONN_RXT_PENDING;
  flags = tcp_test_custom_tx (vm, tc);
  ok = TCP_TEST_I ((ok && tc->snd_nxt == base + 11 * mss + mss / 4 &&
		    !(tc->flags & TCP_CONN_RXT_PENDING) && !(flags & TRANSPORT_SND_F_POSTPONE)),
		   "recovery_app_data: a run in less room than the next segment waits for an ack "
		   "(flags 0x%x)",
		   flags);

  /* The app writes 1.5 segments and a delivery brings 1.75 of room. New data fills it and, with
   * the rest not fitting, programs no other run */
  ok = ok && svm_fifo_enqueue (tx_fifo, mss + mss / 2, data) == (int) (mss + mss / 2);
  tc->prr_delivered += mss + mss / 2;
  tc->flags |= TCP_CONN_RXT_PENDING;
  flags = tcp_test_custom_tx (vm, tc);
  ok =
    TCP_TEST_I ((ok && tc->snd_nxt == base + 12 * mss + mss / 4 &&
		 !(tc->flags & TCP_CONN_RXT_PENDING) && !(flags & TRANSPORT_SND_F_POSTPONE)),
		"recovery_app_data: new data that fills the room programs no other run (sent %u, "
		"flags 0x%x)",
		tc->snd_nxt - base - 11 * mss - mss / 4, flags);

  tcp_connection_timers_reset (tc);
  tcp_test_sack_backend_cleanup (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  svm_fifo_dequeue_drop_all (tx_fifo);
  if (tcp_is_descheduled (tc))
    transport_connection_tx_reactivate (&tc->connection);
  *tc = saved;
  vec_free (data);
  return !ok;
}

/* In less than an mss of room, recovery resends a hole that fits whole, even with more new data
 * queued than fits, else waits for an ack and programs no run. Runs on the connection's thread,
 * see tcp_e2e_call_on_thread */
static int
tcp_test_recovery_short_room_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  svm_fifo_t *tx_fifo = a->ctx->client_s->tx_fifo;
  sack_scoreboard_t *sb = &tc->sack_sb;
  u32 base = tc->snd_una, mss = tc->snd_mss;
  u8 *data = 0;
  tcp_ack_ctx_t ac;
  int ok;

  if (!TCP_TEST_I ((!sb->holes && !tc->rcv_opts.sacks),
		   "recovery_app_data: short room: fresh connection"))
    return 1;

  vec_validate (data, 12 * mss - 1);
  ok = svm_fifo_enqueue (tx_fifo, 10 * mss + mss + mss / 2, data) == (int) (11 * mss + mss / 2);

  /* 10 segments out, 1.5 unsent. The peer sacks all but the first segment, the last quarter of
   * the second and the fourth, all lost */
  tc->snd_nxt = base + 10 * mss;
  tc->bytes_out += 10 * mss;
  tc->snd_wnd = tc->snd_wnd_max = 100 * mss;
  tc->cwnd = 10 * mss;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  tcp_test_sack_backend_init (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + mss, base + 2 * mss - mss / 4 }));
  vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 2 * mss, base + 3 * mss }));
  vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + 4 * mss, base + 10 * mss }));
  tc->rcv_opts.n_sack_blocks = 3;
  tcp_test_rcv_sacks (tc, base, &ac);
  tcp_loss_enter_recovery (tc);

  /* A segment of room resends the first hole and, with none left, programs nothing */
  tc->ssthresh = 8 * mss;
  tc->prr_delivered = mss;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I ((ok && sb->lost_bytes == 2 * mss + mss / 4 && tc->snd_rxt_bytes == mss &&
		    !(tc->flags & TCP_CONN_RXT_PENDING)),
		   "recovery_app_data: short room: the first hole is resent (lost %u, rxt %u)",
		   sb->lost_bytes, tc->snd_rxt_bytes);

  /* Half a segment of room resends the short second hole, despite more unsent data. The third,
   * full, waits */
  tc->prr_delivered += mss / 2;
  tc->flags |= TCP_CONN_RXT_PENDING;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == mss + mss / 4 && tc->snd_nxt == base + 10 * mss &&
		    !(tc->flags & TCP_CONN_RXT_PENDING)),
		   "recovery_app_data: short room: a short hole that fits is resent, a full one "
		   "waits (rxt %u)",
		   tc->snd_rxt_bytes);

  /* Another run in the quarter segment left sends nothing and programs nothing */
  tc->flags |= TCP_CONN_RXT_PENDING;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == mss + mss / 4 && tc->snd_nxt == base + 10 * mss &&
		    !(tc->flags & TCP_CONN_RXT_PENDING)),
		   "recovery_app_data: short room: a run in less room than the hole waits for an "
		   "ack (rxt %u)",
		   tc->snd_rxt_bytes);

  tcp_connection_timers_reset (tc);
  tcp_test_sack_backend_cleanup (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  svm_fifo_dequeue_drop_all (tx_fifo);
  *tc = saved;
  vec_free (data);
  return !ok;
}

/* Dispatches a tx event of the session as the session queue node does and frees what tcp sent.
 * Returns the packets sent and, in requeued, if the session layer queued the event again */
static int
tcp_test_session_tx_evt (vlib_main_t *vm, session_t *s, u8 *requeued)
{
  session_worker_t *swrk = session_main_get_worker (vm->thread_index);
  session_evt_elt_t *elt;
  int n_tx_packets = 0;
  u32 ei;

  clib_llist_get (swrk->event_elts, elt);
  elt->evt_list.next = elt->evt_list.prev = CLIB_LLIST_INVALID_INDEX;
  ei = clib_llist_entry_index (swrk->event_elts, elt);
  elt->evt.event_type = SESSION_IO_EVT_TX;
  elt->evt.session_index = s->session_index;
  swrk->ctx.s = s;
  session_tx_event_dispatch (swrk, 0, elt, &n_tx_packets);
  elt = clib_llist_elt (swrk->event_elts, ei);
  *requeued = clib_llist_elt_is_linked (elt, evt_list);
  if (*requeued)
    clib_llist_remove (swrk->event_elts, evt_list, elt);
  clib_llist_put (swrk->event_elts, elt);
  vlib_buffer_free (vm, swrk->pending_tx_buffers, vec_len (swrk->pending_tx_buffers));
  vec_reset_length (swrk->pending_tx_buffers);
  vec_reset_length (swrk->pending_tx_nexts);
  return n_tx_packets;
}

/* As recovery_app_data, through the session layer. With room in recovery and nothing to send, it
 * clears the tx fifo event, so the next app write raises one and goes out without an ack. Runs on
 * the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_recovery_app_event_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  vlib_main_t *vm = vlib_get_main ();
  tcp_connection_t *tc = a->ctx->client_tc, saved = *tc;
  session_t *s = a->ctx->client_s;
  svm_fifo_t *tx_fifo = s->tx_fifo;
  u32 base = tc->snd_una, mss = tc->snd_mss;
  u8 *data = 0, requeued;
  tcp_ack_ctx_t ac;
  int ok, n_tx;

  if (!TCP_TEST_I ((!tc->sack_sb.holes && !tc->rcv_opts.sacks && !tc->bt),
		   "recovery_app_data: event: fresh connection"))
    return 1;

  vec_validate (data, 10 * mss - 1);
  ok = svm_fifo_enqueue (tx_fifo, 10 * mss, data) == (int) (10 * mss);

  /* 10 segments out, nothing left to send. The peer sacks all but the first, which is resent */
  tc->snd_nxt = base + 10 * mss;
  tc->bytes_out += 10 * mss;
  tc->snd_wnd = tc->snd_wnd_max = 100 * mss;
  tc->cwnd = 10 * mss;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  tcp_test_sack_backend_init (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  vec_add1 (tc->rcv_opts.sacks, ((sack_block_t) { base + mss, base + 10 * mss }));
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, base, &ac);
  tcp_loss_enter_recovery (tc);
  tc->ssthresh = 8 * mss;
  tc->prr_delivered = 2 * mss + mss / 2;
  tcp_test_sack_tx_acks (vm, tc, 0);
  ok = TCP_TEST_I ((ok && tc->snd_rxt_bytes == mss && svm_fifo_has_event (tx_fifo)),
		   "recovery_app_data: event: the head is resent (rxt %u)", tc->snd_rxt_bytes);

  /* Room left and nothing to send. The session layer clears the event */
  n_tx = tcp_test_session_tx_evt (vm, s, &requeued);
  ok =
    TCP_TEST_I ((ok && !n_tx && !requeued && !svm_fifo_has_event (tx_fifo)),
		"recovery_app_data: event: with room, the tx event is cleared (sent %d, requeued "
		"%u, event %u)",
		n_tx, requeued, svm_fifo_has_event (tx_fifo));

  /* The app writes a segment, which raises an event and goes out without an ack */
  ok = ok && svm_fifo_enqueue (tx_fifo, mss, data) == (int) mss;
  ok = TCP_TEST_I ((ok && svm_fifo_set_event (tx_fifo)),
		   "recovery_app_data: event: an app write raises a tx event");
  n_tx = tcp_test_session_tx_evt (vm, s, &requeued);
  ok = TCP_TEST_I ((ok && n_tx == 1 && tc->snd_nxt == base + 11 * mss && tcp_in_fastrecovery (tc)),
		   "recovery_app_data: event: the app write is sent (sent %d, new %u)", n_tx,
		   tc->snd_nxt - base - 10 * mss);

  tcp_connection_timers_reset (tc);
  tcp_test_sack_backend_cleanup (tc, TCP_TEST_SACK_BACKEND_SCOREBOARD);
  svm_fifo_dequeue_drop_all (tx_fifo);
  svm_fifo_unset_event (tx_fifo);
  if (tcp_is_descheduled (tc))
    transport_connection_tx_reactivate (&tc->connection);
  *tc = saved;
  vec_free (data);
  return !ok;
}

/* Half-opens never send. A tx event that reaches one is dropped, while it connects and after its
 * app closes it. Tcp would otherwise send on a connection with no mss and no fifos */
static int
tcp_test_half_open_tx (vlib_main_t *vm, unformat_input_t *input)
{
  clib_thread_index_t thread_index = vm->thread_index;
  tcp_connection_t *tc;
  u8 requeued;
  session_t *s;
  int ok, n_tx;

  /* The SYN is out, the SYN-ACK brings the peer's mss */
  tc = tcp_connection_alloc (thread_index);
  tc->state = TCP_STATE_SYN_SENT;
  s = session_alloc (thread_index);
  s->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_TCP, 1 /* is_ip4 */);
  s->session_state = SESSION_STATE_CONNECTING;
  s->flags |= SESSION_F_HALF_OPEN;
  s->connection_index = tc->c_c_index;
  tc->c_s_index = s->session_index;

  n_tx = tcp_test_session_tx_evt (vm, s, &requeued);
  ok = TCP_TEST_I ((!n_tx && !requeued),
		   "half-open tx: connecting, the event is dropped (sent %d, requeued %u)", n_tx,
		   requeued);

  /* The app closes the half-open before it connects */
  if (ok)
    {
      s->flags |= SESSION_F_APP_CLOSED;
      s->session_state = SESSION_STATE_CLOSING;
      n_tx = tcp_test_session_tx_evt (vm, s, &requeued);
      ok = TCP_TEST_I ((!n_tx && !requeued),
		       "half-open tx: closing, the event is dropped (sent %d, requeued %u)", n_tx,
		       requeued);
    }

  session_free (s);
  tcp_connection_free (tc);
  return !ok;
}

static int
tcp_test_tamper_recovery_app_data (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "recovery_app_data",
    .client_addr = 0x40404001,
    .server_addr = 0x41414101,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2301,
    .secret = 2300,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_test_e2e_steps_args_t args;
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "recovery_app_data: e2e setup"))
    {
      args = (tcp_test_e2e_steps_args_t) { .ctx = &ctx };
      rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index,
				   tcp_test_recovery_app_data_steps, &args);
      if (!rv)
	rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index,
				     tcp_test_recovery_short_room_steps, &args);
      if (!rv)
	rv = tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index,
				     tcp_test_recovery_app_event_steps, &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* The dsack the connection reports next: the pending one, else the newest postponed ack's, see
 * tcp_ack_sacks */
static sack_block_t *
tcp_test_reported_dsack (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  tcp_postponed_ack_t *pa;

  if (tcp_dsack_is_pending (tc))
    return tcp_snd_dsack (tc);
  if (!tc->n_postponed_acks)
    return 0;
  pa = &wrk->postponed_acks[tc->postponed_acks_tail];
  return pa->is_dsack ? &pa->blks[0] : 0;
}

/* Runs on the connection's thread, see tcp_e2e_call_on_thread */
static int
tcp_test_dsack_rx_steps (void *arg)
{
  tcp_test_e2e_steps_args_t *a = arg;
  const struct
  {
    const char *name;
    u16 start, len, dup_start, dup_end;
    u8 chained;
  } cases[] = {
    { "contained", 200, 400, 200, 600, 0 },
    { "partial right", 700, 400, 700, 800, 0 },
    { "partial left", 50, 200, 100, 250, 0 },
    { "adjacent", 800, 400, 0, 0, 0 },
    { "chained contained", 200, 400, 200, 600, 1 },
    { "chained partial right", 700, 400, 700, 800, 1 },
    /* Only the first buffer adds data */
    { "chained partial left", 10, 400, 100, 410, 1 },
    { "chained adjacent", 800, 400, 0, 0, 1 },
  };
  vlib_main_t *vm = vlib_get_main ();
  tcp_e2e_ctx_t *ctx = a->ctx;
  sack_block_t *dsack;
  tcp_connection_t *tc;
  u32 i, base, cap;
  int rv = 0;

  tc = ctx->client_tc;
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_TSTAMP;
  for (i = 0; i < ARRAY_LEN (cases); i++)
    {
      base = tc->rcv_nxt;
      if (tcp_test_dsack_rx_inject (vm, tc, base + 100, 700, 0) ||
	  tcp_test_dsack_rx_inject (vm, tc, base + cases[i].start, cases[i].len, cases[i].chained))
	{
	  rv = 1;
	  goto cleanup;
	}
      dsack = tcp_test_reported_dsack (tc);
      if (!TCP_TEST_I ((dsack != 0) == (cases[i].dup_end != 0),
		       "dsack_rx: %s reports only duplicate data", cases[i].name))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (cases[i].dup_end &&
	  !TCP_TEST_I (dsack->start == base + cases[i].dup_start &&
			 dsack->end == base + cases[i].dup_end,
		       "dsack_rx: %s reports the original segment's overlap", cases[i].name))
	{
	  rv = 1;
	  goto cleanup;
	}
      if (!TCP_TEST_I (
	    tcp_sack_has_blocks (tc) &&
	      seq_leq (tcp_snd_kept_sacks (tc)->start, base + cases[i].start) &&
	      seq_geq (tcp_snd_kept_sacks (tc)->end, base + cases[i].start + cases[i].len),
	    "dsack_rx: %s first sack block covers the segment", cases[i].name))
	{
	  rv = 1;
	  goto cleanup;
	}
      /* Fill the hole and drain before the next case. Keep the graph paused
       * so the ACK burst cannot consume reports before they are checked. */
      if (tcp_test_dsack_rx_inject (vm, tc, base, 1200, 0))
	{
	  rv = 1;
	  goto cleanup;
	}
      session_test_drain_rx_fifo (ctx->client_s);
      tcp_dsack_clear (tc);
      tcp_postponed_acks_free (tc);
    }

  /* A chain that overflows the fifo is not enqueued, so neither its
   * duplicate prefix nor its tail is reported */
  base = tc->rcv_nxt;
  cap = svm_fifo_max_enqueue_prod (ctx->client_s->rx_fifo);
  if (tcp_test_dsack_rx_inject (vm, tc, base + cap - 600, 400, 0) ||
      tcp_test_dsack_rx_inject (vm, tc, base + cap - 600, 800, 1))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (!tcp_test_reported_dsack (tc) &&
		     svm_fifo_n_ooo_segments (ctx->client_s->rx_fifo) == 1 &&
		     tcp_snd_kept_sacks (tc)->start == base + cap - 600 &&
		     tcp_snd_kept_sacks (tc)->end == base + cap - 200,
		   "dsack_rx: chain that overflows the fifo reports only queued data"))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  return rv;
}

static int
tcp_test_dsack_rx_e2e (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "dsack_rx",
    .client_addr = 0x24242401,
    .server_addr = 0x25252501,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2271,
    .secret = 2270,
  };
  tcp_test_e2e_steps_args_t args;
  tcp_e2e_ctx_t ctx;
  int rv = 1;

  if (TCP_TEST_I (!tcp_e2e_setup (vm, &ctx, &params), "dsack_rx: e2e setup"))
    {
      args = (tcp_test_e2e_steps_args_t) { .ctx = &ctx };
      rv =
	tcp_e2e_call_on_thread (vm, ctx.client_tc->c_thread_index, tcp_test_dsack_rx_steps, &args);
    }

  if (!tcp_e2e_teardown (vm, &ctx))
    rv = 1;
  return rv;
}

/* Test congestion control. Forwards to the connection's algorithm and records
 * how duplicate acks change cwnd. */
typedef struct
{
  tcp_cc_algorithm_t base; /**< connection's algorithm */
  tcp_cc_algorithm_t vft;  /**< base with the test callbacks */
  u32 open_dupacks;	   /**< dupacks received outside congestion recovery */
  i32 open_dupack_growth;  /**< cwnd change across those dupacks */
  u32 dupack_cwnd;	   /**< cwnd at the first dupack of the current run */
  u8 dupack_run;	   /**< dupack_cwnd is valid */
  u32 fr_acks;		   /**< congestion acks in fast recovery, without an rto */
  u32 fr_cwnd_moved;	   /**< those acks that left cwnd away from ssthresh */
  i32 fr_cwnd_delta;	   /**< cwnd - ssthresh after the last such ack */
  u32 rto_sack_dupacks;	   /**< dupacks that sacked data in timer recovery */
  i32 rto_sack_growth;	   /**< cwnd change across those dupacks */
  u32 open_sack_acks;	   /**< dupacks outside recovery that grew cwnd with sacked data */
  i32 open_sack_growth;	   /**< cwnd change across those dupacks */
  /* Breadcrumbs for timing dependent failures */
  u32 open_sack_bytes;	    /**< acked and sacked bytes of the open_sack_acks */
  u32 open_sack_unlimited;  /**< of those, acks for data cwnd did not limit, which cc ignores */
  i32 open_sack_limited_to; /**< cwnd_limited_seq - snd_una at the first of them */
  u32 open_sack_flight;	    /**< flight size at the first of them */
  u32 open_sack_sent;	    /**< snd_nxt - snd_una at the first of them */
  u32 open_sack_snd_wnd;    /**< snd_wnd at the first of them */
  u64 open_sack_pace_rate;  /**< pacer rate, in bytes/s, at the first of them */
  u32 n_congestion;	    /**< fast recovery and rto entries */
  u32 cong_point[2];	    /**< snd_congestion at the first two */
  u32 cong_flight[2];	    /**< flight size at the first two */
  u64 cong_pace_rate;	    /**< pacer rate, in bytes/s, at the first */
  u32 n_loss;		    /**< rto recovery entries */
  u32 loss_una;		    /**< snd_una at the first rto */
  u32 loss_rto;		    /**< rto at the first rto */
  f64 loss_time;	    /**< time of the first rto */
} tcp_test_cc_t;

static tcp_test_cc_t tcp_test_cc;

/* Record the cwnd change since the run's first dupack. Called before cc
 * handles the ack or recovery entry that ends the run. */
static void
tcp_test_cc_end_dupack_run (tcp_test_cc_t *cc, tcp_connection_t *tc)
{
  if (!cc->dupack_run)
    return;
  cc->open_dupack_growth += (i32) (tc->cwnd - cc->dupack_cwnd);
  cc->dupack_run = 0;
}

static void
tcp_test_cc_rcv_ack (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  tcp_test_cc_t *cc = &tcp_test_cc;
  u32 cwnd = tc->cwnd;

  /* Once reordering was seen, dupacks outside recovery grow cwnd with the data they sack */
  if (!ac->bytes_acked && (ac->ack_flags & TCP_ACK_F_DUPACK) && !tcp_in_cong_recovery (tc))
    {
      if (!cc->open_sack_acks)
	{
	  cc->open_sack_limited_to = (i32) (tc->cwnd_limited_seq - tc->snd_una);
	  cc->open_sack_flight = tcp_flight_size (tc);
	  cc->open_sack_sent = tc->snd_nxt - tc->snd_una;
	  cc->open_sack_snd_wnd = tc->snd_wnd;
	  cc->open_sack_pace_rate = tc->connection.pacer.bytes_per_sec;
	}
      cc->open_sack_bytes += ac->acked_and_sacked;
      cc->open_sack_unlimited += !tcp_cc_is_cwnd_limited (tc, ac);
      cc->base.rcv_ack (tc, ac);
      cc->open_sack_acks++;
      cc->open_sack_growth += (i32) (tc->cwnd - cwnd);
      return;
    }

  /* A cumulative ack ends the dupack run */
  if (!tcp_in_cong_recovery (tc))
    tcp_test_cc_end_dupack_run (cc, tc);
  cc->base.rcv_ack (tc, ac);
}

static void
tcp_test_cc_rcv_cong_ack (tcp_connection_t *tc, tcp_cc_ack_t ack_type, tcp_ack_ctx_t *ac)
{
  tcp_test_cc_t *cc = &tcp_test_cc;
  u32 cwnd = tc->cwnd;

  if (ack_type == TCP_CC_DUPACK && !tcp_in_cong_recovery (tc))
    {
      cc->open_dupacks++;
      if (!cc->dupack_run)
	{
	  cc->dupack_cwnd = tc->cwnd;
	  cc->dupack_run = 1;
	}
    }
  if (cc->base.rcv_cong_ack)
    cc->base.rcv_cong_ack (tc, ack_type, ac);
  if (ack_type == TCP_CC_DUPACK && tcp_in_recovery (tc) && ac->acked_and_sacked)
    {
      cc->rto_sack_dupacks++;
      cc->rto_sack_growth += (i32) (tc->cwnd - cwnd);
    }
  if (tcp_in_fastrecovery (tc) && !tcp_in_recovery (tc))
    {
      cc->fr_acks++;
      if (tc->cwnd != tc->ssthresh)
	{
	  cc->fr_cwnd_moved++;
	  cc->fr_cwnd_delta = (i32) (tc->cwnd - tc->ssthresh);
	}
    }
}

static void
tcp_test_cc_congestion (tcp_connection_t *tc)
{
  tcp_test_cc_t *cc = &tcp_test_cc;

  /* So does fast recovery or rto entry */
  tcp_test_cc_end_dupack_run (cc, tc);
  if (cc->n_congestion < ARRAY_LEN (cc->cong_point))
    {
      cc->cong_point[cc->n_congestion] = tc->snd_congestion;
      cc->cong_flight[cc->n_congestion] = tcp_flight_size (tc);
    }
  if (!cc->n_congestion)
    cc->cong_pace_rate = tc->connection.pacer.bytes_per_sec;
  cc->n_congestion++;
  cc->base.congestion (tc);
}

static void
tcp_test_cc_loss (tcp_connection_t *tc)
{
  tcp_test_cc_t *cc = &tcp_test_cc;

  if (!cc->n_loss++)
    {
      cc->loss_una = tc->snd_una;
      cc->loss_rto = tc->rto;
      cc->loss_time = vlib_time_now (vlib_get_main ());
    }
  cc->base.loss (tc);
}

/* Swap the connection's cc algorithm for the test one and return the original */
static tcp_cc_algorithm_t *
tcp_test_cc_install (tcp_connection_t *tc)
{
  tcp_test_cc_t *cc = &tcp_test_cc;
  tcp_cc_algorithm_t *cc_algo = tc->cc_algo;

  clib_memset (cc, 0, sizeof (*cc));
  cc->base = *cc_algo;
  cc->vft = *cc_algo;
  cc->vft.rcv_ack = tcp_test_cc_rcv_ack;
  cc->vft.rcv_cong_ack = tcp_test_cc_rcv_cong_ack;
  cc->vft.congestion = tcp_test_cc_congestion;
  cc->vft.loss = tcp_test_cc_loss;
  tc->cc_algo = &cc->vft;

  return cc_algo;
}

/* With sacks and no reordering seen, dupacks must leave cwnd unchanged both
 * outside recovery (RFC 5681 Sec. 3.2) and during timer recovery, where only cumulative acks
 * grow it (RFC 5681 Sec. 3.1). After a first segment opens the server's
 * window, losing the first three of the next four segments yields a single
 * dupack, too few for fast recovery, so an rto starts timer recovery from the
 * open state. The ack for the timeout retransmit releases the other two lost
 * segments and dropping the first of them makes the second arrive above a
 * hole. */
static int
tcp_test_tamper_dupack_cwnd (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "dupack_cwnd",
    .client_addr = 0x1c1c1c01,
    .server_addr = 0x1d1d1d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2257,
    .client_port = 0, /* ephemeral */
    .secret = 2256,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_test_cc_t *cc = &tcp_test_cc;
  tcp_cc_algorithm_t *cc_algo = 0;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc = 0;
  tcp_tamper_rule_t *rules;
  session_t *client_s, *server_s;
  u32 tries, max_iters, mss, seq, fr_before, drained = 0, total_bytes;
  u64 tr_before;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "dupack_cwnd: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "dupack_cwnd: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (
	(tcp_opts_sack_permitted (&client_tc->rcv_opts) && !tcp_rack_enabled (client_tc)),
	"dupack_cwnd: sack negotiated, default loss detection"))
    {
      rv = 1;
      goto cleanup;
    }

  mss = client_tc->snd_mss;
  total_bytes = 5 * mss;
  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;

  /* The server advertises its full window only once it acks data. Deliver
   * one segment first so that the lossy flight fits in that window. */
  error = svm_fifo_enqueue (client_s->tx_fifo, mss, data);
  if (!TCP_TEST_I ((error == (int) mss), "dupack_cwnd: client queued %u bytes", mss))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "dupack_cwnd: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 5e-3);
  for (tries = 0; (drained < mss || client_tc->snd_una != client_tc->snd_nxt) && tries < max_iters;
       tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      tcp_e2e_pump (vm, 5e-3);
    }
  if (!TCP_TEST_I ((drained == mss && client_tc->snd_una == client_tc->snd_nxt),
		   "dupack_cwnd: first segment delivered and acked"))
    {
      rv = 1;
      goto cleanup;
    }

  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;

  /* Send the next four segments in one flight */
  client_tc->cwnd = clib_max (client_tc->cwnd, 4 * mss);
  client_tc->rto = TCP_RTO_MIN;

  cc_algo = tcp_test_cc_install (client_tc);

  /* Drop the first three segments and the first retransmit of the second */
  seq = client_tc->snd_una;
  tcp_tamper_drop_seq (client_tc, seq, 1);
  tcp_tamper_drop_seq (client_tc, seq + mss, 2);
  tcp_tamper_drop_seq (client_tc, seq + 2 * mss, 1);
  /* Reference by index: tcp_tamper_add_rule may realloc the rule vector. */
  rules = tcp_tamper_main.rules;
  tcp_tamper_enable (client_tc);

  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes - mss, data + mss);
  if (!TCP_TEST_I ((error == (int) (total_bytes - mss)), "dupack_cwnd: client queued %u bytes",
		   total_bytes - mss))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "dupack_cwnd: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  max_iters = 2 * tcp_e2e_rxt_wait_iters (client_tc, 5e-3);
  for (tries = 0; drained < total_bytes && tries < max_iters; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 5e-3);
    }

  vlib_cli_output (vm,
		   "dupack_cwnd: fr delta %u, tr delta %llu, %u open dupacks (cwnd %+d), "
		   "%u rto sack dupacks (cwnd %+d)",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before,
		   cc->open_dupacks, cc->open_dupack_growth, cc->rto_sack_dupacks,
		   cc->rto_sack_growth);

  if (!TCP_TEST_I ((rules[0].n_dropped == 1 && rules[1].n_dropped == 2 && rules[2].n_dropped == 1),
		   "dupack_cwnd: segment sends dropped %u of 1, %u of 2 and %u of 1",
		   rules[0].n_dropped, rules[1].n_dropped, rules[2].n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->fr_occurences == fr_before && client_tc->tr_occurences > tr_before),
		   "dupack_cwnd: timer recovery started without fast recovery (fr %u, rto %llu)",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((cc->open_dupacks > 0 && cc->open_dupack_growth == 0 && !cc->open_sack_acks),
		   "dupack_cwnd: %u dupacks outside recovery changed cwnd by %d, %u grew it",
		   cc->open_dupacks, cc->open_dupack_growth, cc->open_sack_acks))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((cc->rto_sack_dupacks > 0 && cc->rto_sack_growth == 0),
		   "dupack_cwnd: %u sack dupacks in timer recovery changed cwnd by %d",
		   cc->rto_sack_dupacks, cc->rto_sack_growth))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "dupack_cwnd: all %u bytes delivered (got %u)",
		   total_bytes, drained))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  if (client_tc && cc_algo)
    client_tc->cc_algo = cc_algo;
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Once reordering beyond the dupack threshold was seen, sacked data was likely
 * delayed, not lost, so dupacks outside recovery grow cwnd with the bytes they
 * sack. The tamper rules cannot delay segments, so the reorder estimate is set
 * as if reordering was seen. After a first segment opens the server's window,
 * losing the first of the next four segments yields dupacks that sack the
 * other three, too few for fast recovery with that estimate, and they must
 * grow cwnd. */
static int
tcp_test_tamper_reorder_cwnd (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "reorder_cwnd",
    .client_addr = 0x2e2e2e01,
    .server_addr = 0x2f2f2f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2281,
    .client_port = 0, /* ephemeral */
    .secret = 2280,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_test_cc_t *cc = &tcp_test_cc;
  tcp_cc_algorithm_t *cc_algo = 0;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc = 0, *server_tc;
  tcp_tamper_rule_t *rules;
  session_t *client_s, *server_s;
  u32 tries, max_iters, mss, fr_before, drained = 0, total_bytes;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "reorder_cwnd: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "reorder_cwnd: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);
  if (!TCP_TEST_I (
	(tcp_opts_sack_permitted (&client_tc->rcv_opts) && !tcp_rack_enabled (client_tc)),
	"reorder_cwnd: sack negotiated, default loss detection"))
    {
      rv = 1;
      goto cleanup;
    }

  mss = client_tc->snd_mss;
  total_bytes = 5 * mss;
  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;

  /* The server advertises its full window only once it acks data. Deliver
   * one segment first so that the lossy flight fits in that window. */
  error = svm_fifo_enqueue (client_s->tx_fifo, mss, data);
  if (!TCP_TEST_I ((error == (int) mss), "reorder_cwnd: client queued %u bytes", mss))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "reorder_cwnd: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 5e-3);
  for (tries = 0; (drained < mss || client_tc->snd_una != client_tc->snd_nxt) && tries < max_iters;
       tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      tcp_e2e_pump (vm, 5e-3);
    }
  if (!TCP_TEST_I ((drained == mss && client_tc->snd_una == client_tc->snd_nxt),
		   "reorder_cwnd: first segment delivered and acked"))
    {
      rv = 1;
      goto cleanup;
    }

  fr_before = client_tc->fr_occurences;

  /* Send the next four segments in one flight that fills cwnd, after reordering
   * of more segments than the flight's dupacks was seen */
  client_tc->cwnd = 4 * mss;
  client_tc->rto = TCP_RTO_MIN;
  client_tc->sack_sb.reorder = 2 * TCP_DUPACK_THRESHOLD + 2;

  cc_algo = tcp_test_cc_install (client_tc);

  /* Drop the first segment once. Cwnd grows only for a flight that filled it, but the pacer
   * may spread the flight, and sacks of its first segments then empty the pipe before the rest
   * is sent. So the sender sees no sack until one covers the whole flight */
  tcp_tamper_drop_seq (client_tc, client_tc->snd_una, 1);
  tcp_tamper_drop_sacks_below (server_tc, client_tc->snd_una + 4 * mss);
  rules = tcp_tamper_main.rules;
  tcp_tamper_enable (client_tc);
  tcp_tamper_enable (server_tc);

  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes - mss, data + mss);
  if (!TCP_TEST_I ((error == (int) (total_bytes - mss)), "reorder_cwnd: client queued %u bytes",
		   total_bytes - mss))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "reorder_cwnd: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  max_iters = 2 * tcp_e2e_rxt_wait_iters (client_tc, 5e-3);
  for (tries = 0; drained < total_bytes && tries < max_iters; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 5e-3);
    }

  vlib_cli_output (vm,
		   "reorder_cwnd: fr delta %u, %u dupacks grew cwnd by %d, %u left it (cwnd %+d)",
		   client_tc->fr_occurences - fr_before, cc->open_sack_acks, cc->open_sack_growth,
		   cc->open_dupacks, cc->open_dupack_growth);

  if (!TCP_TEST_I ((rules[0].n_dropped == 1), "reorder_cwnd: dropped %u of 1 segment sends",
		   rules[0].n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->fr_occurences == fr_before),
		   "reorder_cwnd: no fast recovery (fr %u)", client_tc->fr_occurences - fr_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((cc->open_sack_acks && cc->open_sack_growth > 0 && !cc->open_dupacks),
		   "reorder_cwnd: %u dupacks grew cwnd by %d, %u did not grow it (they sacked %u "
		   "bytes, %u for data cwnd did not limit; at the first, cwnd limited %d bytes "
		   "past snd_una, sent %u, flight %u, snd_wnd %u, pacer %.3f Mbps; srtt %.1f ms, "
		   "%u rtos, longest pump %.1f ms)",
		   cc->open_sack_acks, cc->open_sack_growth, cc->open_dupacks, cc->open_sack_bytes,
		   cc->open_sack_unlimited, cc->open_sack_limited_to, cc->open_sack_sent,
		   cc->open_sack_flight, cc->open_sack_snd_wnd, cc->open_sack_pace_rate * 8 / 1e6,
		   (f64) client_tc->srtt * TCP_TICK * 1e3, cc->n_loss, tcp_e2e_pump_max * 1e3))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "reorder_cwnd: all %u bytes delivered (got %u)",
		   total_bytes, drained))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  if (client_tc && cc_algo)
    client_tc->cc_algo = cc_algo;
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Without sacks, prr still controls fast recovery, using one mss of delivered
 * data per dupack (RFC 9937 Sec. 6.2), so cwnd is neither inflated nor
 * deflated (RFC 6582): dupacks leave it unchanged before recovery and it stays
 * at ssthresh during recovery, including at partial acks. Two lost segments
 * must be repaired by one fast recovery, without an rto. */
static int
tcp_test_tamper_nosack_cwnd (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "nosack_cwnd",
    .client_addr = 0x1e1e1e01,
    .server_addr = 0x1f1f1f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2259,
    .client_port = 0, /* ephemeral */
    .secret = 2258,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_test_cc_t *cc = &tcp_test_cc;
  tcp_cc_algorithm_t *cc_algo = 0;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc = 0, *server_tc;
  tcp_tamper_rule_t *first_rule, *second_rule;
  session_t *client_s, *server_s;
  u32 tries, max_iters, mss, seq0, fr_before, drained = 0, total_bytes = 192 << 10;
  u64 tr_before, rxt_before;
  u32 dupacks_out, dupacks_in;
  f64 start;
  u8 *data = 0, *crumbs;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "nosack_cwnd: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "nosack_cwnd: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);
  if (!TCP_TEST_I ((!tcp_rack_enabled (client_tc)), "nosack_cwnd: default loss detection"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Act as if neither peer offered sacks */
  client_tc->rcv_opts.flags &= ~(TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK);
  server_tc->rcv_opts.flags &= ~(TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK);

  cc_algo = tcp_test_cc_install (client_tc);

  mss = client_tc->snd_mss;
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;
  rxt_before = client_tc->segs_retrans;

  /* Without sacks, out-of-order segments that arrive together produce one
   * dupack, so drop once the flight is large enough for limited transmit to
   * clock out the rest. The second hole turns the ack for the fast retransmit
   * into a partial ack, which resends only the next segment. A pacer slower than the ack clock
   * keeps the flight below cwnd, which then does not grow, so recovery can start with only the
   * segments that sent the dupacks out. The second hole is among them */
  seq0 = client_tc->snd_una + 32 * mss;
  tcp_tamper_drop_seq (client_tc, seq0, 1);
  tcp_tamper_drop_seq (client_tc, seq0 + 2 * mss, 1);
  /* Reference by index: tcp_tamper_add_rule may realloc the rule vector. */
  first_rule = &tcp_tamper_main.rules[0];
  second_rule = &tcp_tamper_main.rules[1];
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  start = vlib_time_now (vm);
  dupacks_out = server_tc->dupacks_out;
  dupacks_in = client_tc->dupacks_in;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "nosack_cwnd: client queued %u bytes",
		   total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "nosack_cwnd: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  /* The server reads only once all data is in, which its fifo fits. Without sacks, acks are
   * dupacks only if they also repeat the window (RFC 5681 Sec. 2). Reads while the client waits at
   * a hole open the window and can leave it without the dupacks fast recovery needs */
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 5e-3);
  for (tries = 0; svm_fifo_max_dequeue (server_s->rx_fifo) < total_bytes && tries < max_iters;
       tries++)
    tcp_e2e_pump (vm, 5e-3);
  drained = session_test_drain_rx_fifo (server_s);

  vlib_cli_output (vm,
		   "nosack_cwnd: fr delta %u, tr delta %llu, rxt segs %llu, "
		   "%u open dupacks (cwnd %+d), %u fr acks (%u moved cwnd, last to ssthresh %+d)",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before,
		   client_tc->segs_retrans - rxt_before, cc->open_dupacks, cc->open_dupack_growth,
		   cc->fr_acks, cc->fr_cwnd_moved, cc->fr_cwnd_delta);
  /* Whether dupacks were sent and seen, where recoveries started, in segments from the first loss,
   * the second is at 2, and when an rto fired */
  crumbs = format (0, "nosack_cwnd: server sent %u dupacks, client saw %u; %u congestion events",
		   server_tc->dupacks_out - dupacks_out, client_tc->dupacks_in - dupacks_in,
		   cc->n_congestion);
  for (i = 0; i < (int) clib_min (cc->n_congestion, ARRAY_LEN (cc->cong_point)); i++)
    crumbs = format (crumbs, ", recovery point %d with flight %u",
		     (i32) (cc->cong_point[i] - seq0) / (i32) mss, cc->cong_flight[i] / mss);
  if (cc->n_congestion)
    crumbs = format (crumbs, ", pacer %.3f Mbps at the first", cc->cong_pace_rate * 8 / 1e6);
  if (cc->n_loss)
    crumbs = format (crumbs, "; %u rtos, the first at %d after %.0f ms, rto %.0f ms", cc->n_loss,
		     (i32) (cc->loss_una - seq0) / (i32) mss, (cc->loss_time - start) * 1e3,
		     cc->loss_rto * 1e3 / THZ);
  vlib_cli_output (vm, "%v; srtt %.1f ms, longest pump %.1f ms", crumbs,
		   (f64) client_tc->srtt * TCP_TICK * 1e3, tcp_e2e_pump_max * 1e3);
  vec_free (crumbs);

  if (!TCP_TEST_I ((first_rule->n_dropped == 1 && second_rule->n_dropped == 1),
		   "nosack_cwnd: dropped %u and %u of 1", first_rule->n_dropped,
		   second_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->fr_occurences - fr_before == 1 &&
		    client_tc->tr_occurences == tr_before &&
		    client_tc->segs_retrans - rxt_before == 2),
		   "nosack_cwnd: fast recovery resent only the lost segments (fr %u, rto %llu, "
		   "rxt segs %llu)",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before,
		   client_tc->segs_retrans - rxt_before))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((cc->open_dupacks >= TCP_DUPACK_THRESHOLD && cc->open_dupack_growth == 0),
		   "nosack_cwnd: %u dupacks before recovery changed cwnd by %d", cc->open_dupacks,
		   cc->open_dupack_growth))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((cc->fr_acks > 0 && cc->fr_cwnd_moved == 0),
		   "nosack_cwnd: %u of %u acks in fast recovery moved cwnd from ssthresh (%+d)",
		   cc->fr_cwnd_moved, cc->fr_acks, cc->fr_cwnd_delta))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "nosack_cwnd: all %u bytes delivered (got %u)",
		   total_bytes, drained))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  if (client_tc && cc_algo)
    client_tc->cc_algo = cc_algo;
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Data that cwnd holds does not carry acks. The client's data is lost, so its cwnd stays used
 * while more data waits, and server data must still be acked right away */
static int
tcp_test_tamper_ack_cwnd (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "ack_cwnd",
    .client_addr = 0x2e2e2e01,
    .server_addr = 0x2f2f2f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2281,
    .client_port = 0, /* ephemeral */
    .secret = 2280,
    .rx_fifo_size = 64 << 10,
    .tx_fifo_size = 64 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  tcp_tamper_rule_t *seg_rule;
  session_t *client_s, *server_s;
  u32 total, srv_nxt, tries, max_iters, drained = 0;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "ack_cwnd: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "ack_cwnd: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = tcp_connection_get (server_s->connection_index, server_s->thread_index);

  /* Keep the pacer from splitting the client's burst */
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  total = client_tc->cwnd + 4 * client_tc->snd_mss;
  vec_validate (data, total - 1);
  for (i = 0; i < (int) total; i++)
    data[i] = i & 0xff;

  /* Lose the client's data, not its acks */
  seg_rule = tcp_tamper_drop_from_seq (client_tc, client_tc->snd_una, ~0);
  seg_rule->data_only = 1;
  tcp_tamper_enable (client_tc);

  error = svm_fifo_enqueue (client_s->tx_fifo, total, data);
  if (!TCP_TEST_I ((error == (int) total), "ack_cwnd: client queued %u bytes", total))
    {
      rv = 1;
      goto cleanup;
    }
  session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 100 && tcp_snd_space (client_tc); tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((!tcp_snd_space (client_tc) && tcp_unsent_bytes (client_tc) &&
		    client_tc->snd_wnd >= client_tc->snd_mss && seg_rule->n_dropped &&
		    !client_tc->rto_boff),
		   "ack_cwnd: cwnd used (%u in flight, %u dropped), %u bytes wait, window %u",
		   client_tc->snd_nxt - client_tc->snd_una, seg_rule->n_dropped,
		   tcp_unsent_bytes (client_tc), client_tc->snd_wnd))
    {
      rv = 1;
      goto cleanup;
    }

  /* Server data is acked well before the client's rto */
  srv_nxt = server_tc->snd_nxt;
  svm_fifo_enqueue (server_s->tx_fifo, 10, data);
  session_program_tx_io_evt (server_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 10 && server_tc->snd_una != srv_nxt + 10; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I (
	(server_tc->snd_una == srv_nxt + 10 && !client_tc->rto_boff && !tcp_snd_space (client_tc)),
	"ack_cwnd: server data acked while cwnd holds client data (acked %u of 10)",
	server_tc->snd_una - srv_nxt))
    {
      rv = 1;
      goto cleanup;
    }

  /* Stop losing client data, it is all delivered after the rto */
  tcp_tamper_reset ();
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; tries < max_iters && drained < total; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      tcp_e2e_pump (vm, 10e-3);
    }
  if (!TCP_TEST_I ((drained == total), "ack_cwnd: all %u bytes delivered (got %u)", total, drained))
    rv = 1;

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* With window scaling, the receiver may advertise a window that ends before a right edge it already
 * advertised. Fill the server's rx fifo so that, after the client's next segment, the free space
 * rounds down below an mss, and drop the client's segment after that. The client's acks for server
 * data carry its snd_nxt, which was in window for an earlier ack, so the server must accept them,
 * as per RFC7323 sec. 2.4. */
static int
tcp_test_tamper_rcv_wnd_retract (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "rcv_wnd",
    .client_addr = 0x28282801,
    .server_addr = 0x29292901,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2275,
    .client_port = 0, /* ephemeral */
    .secret = 2274,
    .rx_fifo_size = 64 << 10,
    .tx_fifo_size = 64 << 10,
  };
  const u32 srv_bytes = 100;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  tcp_tamper_rule_t *seg_rule;
  session_t *client_s, *server_s;
  u32 g, mss, smss, wnd, promised, lo, hi, fill, last_len, una, srv_una, total, tries, max_iters;
  u32 drained = 0;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "rcv_wnd: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "rcv_wnd: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = tcp_connection_get (server_s->connection_index, server_s->thread_index);

  /* Free space in [mss, 2 * g) rounds down to g < mss and is not offered */
  g = 1 << server_tc->rcv_wscale;
  mss = server_tc->rcv_opts.mss;
  smss = client_tc->snd_mss;
  if (!TCP_TEST_I ((g < mss && mss < 2 * g), "rcv_wnd: wscale %u granularity fits mss %u",
		   server_tc->rcv_wscale, mss))
    {
      rv = 1;
      goto cleanup;
    }

  /* Leave enough space for the server to advertise wnd and, after the client's full segment, to
   * have mss + (2 * g - mss) / 2 bytes free */
  fill = params.rx_fifo_size - (mss + (2 * g - mss) / 2 + smss);
  wnd = round_down_pow2 (params.rx_fifo_size - fill, g);
  /* What's left of wnd after the full segment, if the server keeps its edge, advertised rounded
   * down. Size the last segment to end past that, within what's left of wnd and what the client
   * sends in one burst */
  promised = wnd - smss;
  lo = round_down_pow2 (promised, g);
  hi = clib_min (promised, wnd - wnd % smss - smss);
  if (!TCP_TEST_I ((lo < hi), "rcv_wnd: rounding leaves a gap (%u, %u]", lo, hi))
    {
      rv = 1;
      goto cleanup;
    }
  last_len = lo + (hi - lo) / 2;
  total = fill + smss + last_len;

  /* Keep the pacer from splitting the client's bursts */
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;

  vec_validate (data, total - 1);
  for (i = 0; i < (int) total; i++)
    data[i] = i & 0xff;

  /* The server does not read, so its window shrinks to wnd */
  error = svm_fifo_enqueue (client_s->tx_fifo, fill, data);
  if (!TCP_TEST_I ((error == (int) fill), "rcv_wnd: client queued %u bytes", fill))
    {
      rv = 1;
      goto cleanup;
    }
  session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 1000; tries++)
    {
      tcp_e2e_pump (vm, 1e-3);
      if (client_tc->snd_una - client_tc->iss - 1 == fill && client_tc->snd_wnd == wnd)
	break;
    }
  if (!TCP_TEST_I ((client_tc->snd_una - client_tc->iss - 1 == fill && client_tc->snd_wnd == wnd),
		   "rcv_wnd: %u bytes acked, server offers %u (offers %u)", fill, wnd,
		   client_tc->snd_wnd))
    {
      rv = 1;
      goto cleanup;
    }

  /* Send a full segment and a short one, and drop the short one */
  una = client_tc->snd_una;
  seg_rule = tcp_tamper_drop_seq (client_tc, una + smss, 1);
  tcp_tamper_enable (client_tc);
  error = svm_fifo_enqueue (client_s->tx_fifo, smss + last_len, data + fill);
  if (!TCP_TEST_I ((error == (int) (smss + last_len)), "rcv_wnd: client queued %u bytes",
		   smss + last_len))
    {
      rv = 1;
      goto cleanup;
    }
  session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 100; tries++)
    {
      tcp_e2e_pump (vm, 1e-3);
      if (client_tc->snd_una == una + smss && client_tc->snd_nxt == una + smss + last_len)
	break;
    }
  if (!TCP_TEST_I ((seg_rule->n_dropped == 1 && client_tc->snd_una == una + smss &&
		    client_tc->snd_nxt == una + smss + last_len),
		   "rcv_wnd: full segment acked, short one dropped (dropped %u)",
		   seg_rule->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }

  /* One server segment, so the client acks it once. Its seq is the client's snd_nxt, past the
   * server's rcv_nxt by more than the server now offers */
  srv_una = server_tc->snd_una;
  error = svm_fifo_enqueue (server_s->tx_fifo, srv_bytes, data);
  if (!TCP_TEST_I ((error == (int) srv_bytes), "rcv_wnd: server queued %u bytes", srv_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  session_program_tx_io_evt (server_s->handle, SESSION_IO_EVT_TX);
  /* Well before the client's retransmit timer resends the short segment */
  for (tries = 0; tries < 20; tries++)
    {
      tcp_e2e_pump (vm, 1e-3);
      if (server_tc->snd_una == srv_una + srv_bytes)
	break;
    }
  if (!TCP_TEST_I (
	(server_tc->snd_una == srv_una + srv_bytes && client_tc->snd_nxt == una + smss + last_len),
	"rcv_wnd: client ack within an earlier window accepted (acked %u of %u)",
	server_tc->snd_una - srv_una, srv_bytes))
    rv = 1;

  /* Let the client resend the short segment and deliver everything */
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; drained < total && tries < max_iters; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total)
	break;
      tcp_e2e_pump (vm, 10e-3);
    }
  if (!TCP_TEST_I ((drained == total), "rcv_wnd: all %u bytes delivered (got %u)", total, drained))
    rv = 1;

cleanup:
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Sender SWS avoidance, as per RFC9293 sec. 3.8.6.2.1. The server does not read, so after two full
 * segments it holds a window smaller than an mss. The client does not fill it while more data is
 * queued, sends what fits when the persist timer expires, even if server data keeps advertising
 * the window, and sends a write that fits right away */
static int
tcp_test_tamper_snd_small_wnd (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "snd_small_wnd",
    .client_addr = 0x2a2a2a01,
    .server_addr = 0x2b2b2b01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2277,
    .client_port = 0, /* ephemeral */
    .secret = 2276,
    .rx_fifo_size = 4 << 10,
    .tx_fifo_size = 64 << 10,
  };
  const u32 small_write = 100;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  session_t *client_s, *server_s;
  u32 smss, fill, extra, wnd, una, total, tries, max_iters, srv_nxt, rcv_nxt, drained = 0;
  u32 n_writes = 0;
  f64 hold_start, rto, elapsed, now, last_write = 0, max_gap = 0;
  u64 segs_out;
  u8 *data = 0;
  int error, rv = 0, i;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "snd_small_wnd: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "snd_small_wnd: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Keep the pacer from splitting the client's bursts */
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  smss = client_tc->snd_mss;
  fill = 2 * smss;
  extra = 2 * smss;
  total = 2 * fill + extra + small_write;
  vec_validate (data, total - 1);
  for (i = 0; i < (int) total; i++)
    data[i] = i & 0xff;

  /* Two full segments fill the window but for less than an mss, and more data waits */
  una = client_tc->snd_una;
  error = svm_fifo_enqueue (client_s->tx_fifo, fill + extra, data);
  if (!TCP_TEST_I ((error == (int) (fill + extra)), "snd_small_wnd: client queued %u bytes",
		   fill + extra))
    {
      rv = 1;
      goto cleanup;
    }
  session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 100 && seq_lt (client_tc->snd_una, una + fill); tries++)
    tcp_e2e_pump (vm, 1e-3);
  /* The hold and the persist timer start with the ack. Without the hold, the window is filled
   * right away */
  hold_start = vlib_time_now (vm);
  tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((client_tc->snd_una == una + fill && client_tc->snd_nxt == una + fill),
		   "snd_small_wnd: %u bytes acked, then window not filled (sent %u more)", fill,
		   client_tc->snd_nxt - una - fill))
    {
      rv = 1;
      goto cleanup;
    }
  wnd = client_tc->snd_wnd;
  if (!TCP_TEST_I ((wnd && wnd < smss && wnd < client_tc->snd_wnd_max / 2 &&
		    tcp_timer_is_active (client_tc, TCP_TIMER_PERSIST)),
		   "snd_small_wnd: server offers %u of max %u, persist timer set", wnd,
		   client_tc->snd_wnd_max))
    {
      rv = 1;
      goto cleanup;
    }

  /* No data carries acks for server data while holding, so acks must be sent */
  server_tc = tcp_connection_get (server_s->connection_index, server_s->thread_index);
  srv_nxt = server_tc->snd_nxt;
  svm_fifo_enqueue (server_s->tx_fifo, 10, data);
  session_program_tx_io_evt (server_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 10 && server_tc->snd_una != srv_nxt + 10; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((server_tc->snd_una == srv_nxt + 10 && client_tc->snd_nxt == una + fill),
		   "snd_small_wnd: server data acked while holding (acked %u of 10, client sent "
		   "%u, after %.0f ms, rto %.0f ms, boff %u, longest pump %.1f ms)",
		   server_tc->snd_una - srv_nxt, client_tc->snd_nxt - una - fill,
		   (vlib_time_now (vm) - hold_start) * 1e3, (f64) client_tc->rto * 1e3 / THZ,
		   client_tc->rto_boff, tcp_e2e_pump_max * 1e3))
    {
      rv = 1;
      goto cleanup;
    }

  /* Server data every 10 ms advertises the same small window and must not postpone the persist
   * timer */
  srv_nxt = server_tc->snd_nxt;
  rto = (f64) client_tc->rto / THZ;
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 1e-3);
  for (tries = 0; tries < max_iters && client_tc->snd_nxt == una + fill; tries++)
    {
      if (!(tries % 10))
	{
	  /* Gaps between writes longer than the rto let the timer expire even if writes postpone
	   * it, so failures report them */
	  now = vlib_time_now (vm);
	  if (n_writes++)
	    max_gap = clib_max (max_gap, now - last_write);
	  last_write = now;
	  svm_fifo_enqueue (server_s->tx_fifo, 10, data);
	  session_program_tx_io_evt (server_s->handle, SESSION_IO_EVT_TX);
	}
      tcp_e2e_pump (vm, 1e-3);
    }
  now = vlib_time_now (vm);
  elapsed = now - hold_start;
  if (!TCP_TEST_I (
	(client_tc->snd_nxt == una + fill + wnd && server_tc->snd_nxt != srv_nxt &&
	 elapsed < 4 * rto),
	"snd_small_wnd: persist timer sent what fits despite server data (sent %u of %u, "
	"server sent %u, after %.0f ms, rto %.0f ms; %u writes, longest gap %.0f ms, last "
	"%.0f ms before; boff %u, longest pump %.1f ms)",
	client_tc->snd_nxt - una - fill, wnd, server_tc->snd_nxt - srv_nxt, elapsed * 1e3,
	rto * 1e3, n_writes, max_gap * 1e3, n_writes ? (now - last_write) * 1e3 : 0.0,
	client_tc->rto_boff, tcp_e2e_pump_max * 1e3))
    {
      rv = 1;
      goto cleanup;
    }

  /* Server reads, opens the window and gets the rest */
  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; tries < max_iters; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained == fill + extra && client_tc->snd_una == client_tc->snd_nxt)
	break;
      tcp_e2e_pump (vm, 10e-3);
    }
  if (!TCP_TEST_I ((drained == fill + extra), "snd_small_wnd: %u bytes delivered (got %u)",
		   fill + extra, drained))
    {
      rv = 1;
      goto cleanup;
    }

  /* Hold a small window again, then a write that fits is sent right away */
  una = client_tc->snd_una;
  error = svm_fifo_enqueue (client_s->tx_fifo, fill, data + fill + extra);
  session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 100; tries++)
    {
      tcp_e2e_pump (vm, 1e-3);
      if (client_tc->snd_una == una + fill && client_tc->snd_wnd < smss)
	break;
    }
  if (!TCP_TEST_I ((error == (int) fill && client_tc->snd_una == una + fill &&
		    client_tc->snd_wnd >= small_write && client_tc->snd_wnd < smss &&
		    client_tc->snd_wnd < client_tc->snd_wnd_max / 2),
		   "snd_small_wnd: %u bytes acked, server offers %u again", fill,
		   client_tc->snd_wnd))
    {
      rv = 1;
      goto cleanup;
    }
  /* With an ack for server data pending and a write that fits queued, the write carries the ack */
  error = svm_fifo_enqueue (client_s->tx_fifo, small_write, data + 2 * fill + extra);
  srv_nxt = server_tc->snd_nxt;
  rcv_nxt = client_tc->rcv_nxt;
  segs_out = client_tc->segs_out;
  svm_fifo_enqueue (server_s->tx_fifo, 10, data);
  session_program_tx_io_evt (server_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 10 && client_tc->rcv_nxt == rcv_nxt; tries++)
    tcp_e2e_pump (vm, 1e-3);
  session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 10 && client_tc->snd_nxt == una + fill; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((error == (int) small_write && client_tc->snd_nxt == una + fill + small_write),
		   "snd_small_wnd: write that fits sent right away (sent %u of %u)",
		   client_tc->snd_nxt - una - fill, small_write))
    rv = 1;
  for (tries = 0; tries < 10 && server_tc->snd_una != srv_nxt + 10; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((server_tc->snd_una == srv_nxt + 10 && client_tc->segs_out == segs_out + 1),
		   "snd_small_wnd: write carries the ack for server data (%u segments sent)",
		   (u32) (client_tc->segs_out - segs_out)))
    rv = 1;

  for (tries = 0; tries < max_iters && drained < total; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      tcp_e2e_pump (vm, 10e-3);
    }
  if (!TCP_TEST_I ((drained == total), "snd_small_wnd: all %u bytes delivered (got %u)", total,
		   drained))
    rv = 1;

cleanup:
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* Read part of a server rx fifo and notify tcp, like an app would */
static u32
tcp_test_read_rx_fifo (session_t *s, u32 n_bytes)
{
  int rv = svm_fifo_dequeue_drop (s->rx_fifo, n_bytes);

  if (rv > 0 && svm_fifo_needs_deq_ntf (s->rx_fifo, rv))
    {
      svm_fifo_clear_deq_ntf (s->rx_fifo);
      session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX);
    }
  return rv > 0 ? rv : 0;
}

/* The server does not read, so after two full segments it offers a window smaller than an mss and
 * the client holds its data. Once the server reads half of its fifo, it sends a window update and
 * the client sends again, without waiting for its persist timer. Fifos this small used to send an
 * update only once empty */
static int
tcp_test_tamper_rcv_wnd_update (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "rcv_wnd_update",
    .client_addr = 0x2c2c2c01,
    .server_addr = 0x2d2d2d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2279,
    .client_port = 0, /* ephemeral */
    .secret = 2278,
    .rx_fifo_size = 4 << 10,
    .tx_fifo_size = 64 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  session_t *client_s, *server_s;
  u32 smss, fill, total, una, tries, max_iters, read, drained = 0;
  u8 *data = 0;
  int error, rv = 0, i;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "rcv_wnd_update: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "rcv_wnd_update: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Keep the pacer from splitting the client's bursts */
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  smss = client_tc->snd_mss;
  fill = 2 * smss;
  total = 4 * smss;
  vec_validate (data, total - 1);
  for (i = 0; i < (int) total; i++)
    data[i] = i & 0xff;

  una = client_tc->snd_una;
  error = svm_fifo_enqueue (client_s->tx_fifo, total, data);
  session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  for (tries = 0; tries < 100 && seq_lt (client_tc->snd_una, una + fill); tries++)
    tcp_e2e_pump (vm, 1e-3);
  tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((error == (int) total && client_tc->snd_una == una + fill &&
		    client_tc->snd_nxt == una + fill && client_tc->snd_wnd < smss),
		   "rcv_wnd_update: %u bytes acked, client holds with window %u", fill,
		   client_tc->snd_wnd))
    {
      rv = 1;
      goto cleanup;
    }

  /* Well before the client's persist timer expires */
  read = tcp_test_read_rx_fifo (server_s, params.rx_fifo_size / 2);
  drained += read;
  for (tries = 0; tries < 20 && client_tc->snd_nxt == una + fill; tries++)
    tcp_e2e_pump (vm, 1e-3);
  /* At least a full segment, so not what fits sent by the persist timer */
  if (!TCP_TEST_I ((read == params.rx_fifo_size / 2 && client_tc->snd_nxt - (una + fill) >= smss),
		   "rcv_wnd_update: server read %u and updated its window, client sent %u more",
		   read, client_tc->snd_nxt - una - fill))
    rv = 1;

  max_iters = tcp_e2e_rxt_wait_iters (client_tc, 10e-3);
  for (tries = 0; tries < max_iters && drained < total; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      tcp_e2e_pump (vm, 10e-3);
    }
  if (!TCP_TEST_I ((drained == total), "rcv_wnd_update: all %u bytes delivered (got %u)", total,
		   drained))
    rv = 1;

cleanup:
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* One ack can sack all of a flight but the hole. Limited transmit must send new data on it, else
 * with rack waiting for its reorder timer, the pipe drains and recovery starts with nothing in
 * flight to clock it */
static int
tcp_test_tamper_limited_tx (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "limited_tx",
    .client_addr = 0x3a3a3a01,
    .server_addr = 0x3b3b3b01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2293,
    .client_port = 0, /* ephemeral */
    .secret = 2292,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc;
  tcp_tamper_rule_t *r;
  session_t *client_s, *server_s;
  u32 tries, mss, start, multiplier, total_bytes = 64 << 10, drained = 0, fr_before;
  u64 tr_before;
  u8 enable_rack = tcp_cfg.enable_rack;
  u8 *data = 0;
  int error, rv = 0, i;

  tcp_tamper_reset ();
  tcp_cfg.enable_rack = 1;
  /* A small first flight, sent unpaced, so the server gets it at once and sacks all of it */
  multiplier = tcp_cfg.initial_cwnd_multiplier;
  tcp_cfg.initial_cwnd_multiplier = 8;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "limited_tx: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "limited_tx: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (tcp_rack_enabled (client_tc), "limited_tx: rack enabled"))
    {
      rv = 1;
      goto cleanup;
    }
  /* A path that reordered before, with a reorder window long enough for limited transmit to send
   * most of the data before the timer marks the hole lost. The window scales with the min rtt,
   * which limited transmit can outlast on a loaded host, so only the outcome is checked here and
   * old_ack_tx checks limited transmit on an ack that only sacks */
  tcp_rack_get_state (client_tc)->flags |= TCP_RACK_F_REORDERED;
  tcp_rack_get_state (client_tc)->reo_wnd_mult = 128;
  client_tc->srtt = 100000;
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  mss = client_tc->snd_mss;
  start = client_tc->snd_nxt;
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;

  /* Lose the second segment once */
  tcp_tamper_drop_seq (client_tc, start + mss, 1);
  r = &tcp_tamper_main.rules[0];
  tcp_tamper_enable (client_tc);

  vec_validate (data, total_bytes - 1);
  for (i = 0; i < (int) total_bytes; i++)
    data[i] = i & 0xff;
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "limited_tx: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "limited_tx: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }

  for (tries = 0; drained < total_bytes && tries < 2000; tries++)
    {
      drained += session_test_drain_rx_fifo (server_s);
      if (drained >= total_bytes)
	break;
      tcp_e2e_pump (vm, 5e-3);
    }

  if (!TCP_TEST_I ((r->n_dropped == 1), "limited_tx: segment dropped (%u)", r->n_dropped))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((drained == total_bytes), "limited_tx: all %u bytes delivered (got %u)",
		   total_bytes, drained))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (
	((client_tc->fr_occurences - fr_before) == 1 && client_tc->tr_occurences == tr_before),
	"limited_tx: one fast recovery, no rto (fr delta %u, tr delta %llu)",
	client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_cfg.enable_rack = enable_rack;
  tcp_cfg.initial_cwnd_multiplier = multiplier;
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

typedef struct
{
  tcp_connection_t *tc;
  u32 base, ack, start, end;
} tcp_test_old_ack_tx_args_t;

static int
tcp_test_old_ack_tx_inject (void *arg)
{
  tcp_test_old_ack_tx_args_t *a = arg;

  return tcp_test_lost_rxt_inject (vlib_get_main (), a->tc, a->base, a->ack, a->start, a->end, 0);
}

/* With rack, old acks are not only checked for dsacks, their sacks count too. One that sacks new
 * data while the sender waits for cwnd must let limited transmit send. Only the crafted acks
 * reach the sender */
static int
tcp_test_tamper_old_ack_tx (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "old_ack_tx",
    .client_addr = 0x3a3a3a01,
    .server_addr = 0x3b3b3b01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2295,
    .client_port = 0, /* ephemeral */
    .secret = 2294,
    .rx_fifo_size = 256 << 10,
    .tx_fifo_size = 256 << 10,
  };
  tcp_test_old_ack_tx_args_t args;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  tcp_connection_t *client_tc, *server_tc;
  session_t *client_s, *server_s;
  u32 tries, mss, base, snd_nxt, total_bytes, fr_before;
  u8 enable_rack = tcp_cfg.enable_rack;
  u64 tr_before;
  f64 start;
  u8 *data = 0;
  int error, rv = 0;

  tcp_tamper_reset ();
  tcp_cfg.enable_rack = 1;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "old_ack_tx: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }
  client_tc = ctx->client_tc;
  client_s = ctx->client_s;
  server_s = session_get_if_valid (accepted_session_index, accepted_session_thread);
  if (!TCP_TEST_I ((server_s != 0), "old_ack_tx: server session resolvable"))
    {
      rv = 1;
      goto cleanup;
    }
  server_tc = (tcp_connection_t *) session_get_transport (server_s);
  if (!TCP_TEST_I ((tcp_rack_enabled (client_tc) && tcp_opts_sack_permitted (&client_tc->rcv_opts)),
		   "old_ack_tx: rack and sack on"))
    {
      rv = 1;
      goto cleanup;
    }
  /* A reorder window long enough that nothing is marked lost below, even if the host stalls. It
   * is reo_wnd_mult * min_rtt / 4, capped by srtt, so both must be long, and the rto follows
   * srtt. Min rtt is set after the first injected ack, whose rtt sample would cut it to about a
   * pump */
  tcp_rack_get_state (client_tc)->flags |= TCP_RACK_F_REORDERED;
  tcp_rack_get_state (client_tc)->reo_wnd_mult = 128;
  client_tc->srtt = THZ;
  tcp_update_rto (client_tc);
  client_tc->cfg_flags |= TCP_CFG_F_NO_TSO;
  client_tc->cfg_flags &= ~TCP_CFG_F_TSO;
  client_tc->connection.flags &= ~TRANSPORT_CONNECTION_F_IS_TX_PACED;
  mss = client_tc->snd_mss;
  client_tc->cwnd = 4 * mss;
  total_bytes = 32 * mss;
  base = client_tc->snd_una;
  fr_before = client_tc->fr_occurences;
  tr_before = client_tc->tr_occurences;
  start = vlib_time_now (vm);

  tcp_tamper_drop_pure_ack (server_tc, ~0u);
  tcp_tamper_enable (server_tc);

  vec_validate (data, total_bytes - 1);
  error = svm_fifo_enqueue (client_s->tx_fifo, total_bytes, data);
  if (!TCP_TEST_I ((error == (int) total_bytes), "old_ack_tx: client queued %u bytes", total_bytes))
    {
      rv = 1;
      goto cleanup;
    }
  error = session_program_tx_io_evt (client_s->handle, SESSION_IO_EVT_TX);
  if (!TCP_TEST_I ((error == 0), "old_ack_tx: client tx event programmed"))
    {
      rv = 1;
      goto cleanup;
    }
  /* The connection can still be descheduled from before the tx event, so wait for the send too */
  for (tries = 0; (!tcp_is_descheduled (client_tc) || client_tc->snd_nxt == base) && tries < 100;
       tries++)
    tcp_e2e_pump (vm, 1e-3);

  /* Ack two segments, so an ack below snd_una is old, not out of the window */
  args = (tcp_test_old_ack_tx_args_t) { .tc = client_tc, .base = base, .ack = 2 * mss };
  if (!TCP_TEST_I (
	!tcp_e2e_call_on_thread (vm, client_tc->c_thread_index, tcp_test_old_ack_tx_inject, &args),
	"old_ack_tx: ack injected"))
    {
      rv = 1;
      goto cleanup;
    }
  /* Later samples are of segments sent at least 5 pumps before they are sacked */
  tcp_rack_get_state (client_tc)->min_rtt = 1.0;
  for (tries = 0; tries < 5 || (!tcp_is_descheduled (client_tc) && tries < 100); tries++)
    tcp_e2e_pump (vm, 1e-3);
  snd_nxt = client_tc->snd_nxt;
  if (!TCP_TEST_I ((client_tc->snd_una == base + 2 * mss && tcp_is_descheduled (client_tc) &&
		    !tcp_in_cong_recovery (client_tc)),
		   "old_ack_tx: sender waits for cwnd (una %u, nxt %u, cwnd %u)",
		   client_tc->snd_una - base, snd_nxt - base, client_tc->cwnd))
    {
      rv = 1;
      goto cleanup;
    }

  /* An old ack that sacks the segment above snd_una */
  args = (tcp_test_old_ack_tx_args_t) {
    .tc = client_tc, .base = base, .ack = mss, .start = 3 * mss, .end = 4 * mss
  };
  if (!TCP_TEST_I (
	!tcp_e2e_call_on_thread (vm, client_tc->c_thread_index, tcp_test_old_ack_tx_inject, &args),
	"old_ack_tx: old ack injected"))
    {
      rv = 1;
      goto cleanup;
    }
  for (tries = 0; tries < 5; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((client_tc->sack_sb.sacked_bytes == mss && !tcp_in_cong_recovery (client_tc) &&
		    client_tc->fr_occurences == fr_before),
		   "old_ack_tx: the old ack sacked a segment and started no recovery (sacked %u; "
		   "%s, fr %u, rto %llu, after %.0f ms, rto %.0f ms, longest pump %.1f ms)",
		   client_tc->sack_sb.sacked_bytes,
		   tcp_in_cong_recovery (client_tc) ? "in recovery" : "no recovery",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before,
		   (vlib_time_now (vm) - start) * 1e3, (f64) client_tc->rto * 1e3 / THZ,
		   tcp_e2e_pump_max * 1e3))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I ((client_tc->snd_nxt == snd_nxt + mss),
		   "old_ack_tx: limited transmit sent a segment for it (sent %u, expected %u)",
		   client_tc->snd_nxt - snd_nxt, mss))
    {
      rv = 1;
      goto cleanup;
    }

  /* A duplicate ack that sacks one more segment acks no data, so it must recheck the send space
   * too. Else, with nothing else arriving, the pipe drains before rack's reorder timer */
  for (tries = 0; !tcp_is_descheduled (client_tc) && tries < 100; tries++)
    tcp_e2e_pump (vm, 1e-3);
  snd_nxt = client_tc->snd_nxt;
  args = (tcp_test_old_ack_tx_args_t) {
    .tc = client_tc, .base = base, .ack = 2 * mss, .start = 3 * mss, .end = 5 * mss
  };
  if (!TCP_TEST_I (
	!tcp_e2e_call_on_thread (vm, client_tc->c_thread_index, tcp_test_old_ack_tx_inject, &args),
	"old_ack_tx: duplicate ack injected"))
    {
      rv = 1;
      goto cleanup;
    }
  for (tries = 0; tries < 5; tries++)
    tcp_e2e_pump (vm, 1e-3);
  if (!TCP_TEST_I ((client_tc->sack_sb.sacked_bytes == 2 * mss &&
		    !tcp_in_cong_recovery (client_tc) && client_tc->snd_nxt == snd_nxt + mss),
		   "old_ack_tx: a duplicate ack that only sacks lets limited transmit send (sacked "
		   "%u, sent %u, expected %u; %s, fr %u, rto %llu, %s, after %.0f ms, rto %.0f ms, "
		   "longest pump %.1f ms)",
		   client_tc->sack_sb.sacked_bytes, client_tc->snd_nxt - snd_nxt, mss,
		   tcp_in_cong_recovery (client_tc) ? "in recovery" : "no recovery",
		   client_tc->fr_occurences - fr_before, client_tc->tr_occurences - tr_before,
		   tcp_is_descheduled (client_tc) ? "descheduled" : "scheduled",
		   (vlib_time_now (vm) - start) * 1e3, (f64) client_tc->rto * 1e3 / THZ,
		   tcp_e2e_pump_max * 1e3))
    {
      rv = 1;
      goto cleanup;
    }

cleanup:
  tcp_cfg.enable_rack = enable_rack;
  tcp_tamper_reset ();
  vec_free (data);
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

static int
tcp_test_tamper (vlib_main_t *vm, unformat_input_t *input)
{
  struct
  {
    const char *name;
    int (*fn) (vlib_main_t *);
  } cases[] = {
    { "fin", tcp_test_tamper_lost_fin },
    { "lost-ack", tcp_test_tamper_lost_final_ack },
    { "peer-fin", tcp_test_tamper_peer_fin_first },
    { "chain-rxt", tcp_test_tamper_chained_rxt },
    { "queued-fin", tcp_test_tamper_queued_fin },
    { "queued-data-loss", tcp_test_tamper_queued_data_loss },
    { "queued-data-loss-bt", tcp_test_tamper_queued_data_loss_bt },
    { "recov-pt", tcp_test_tamper_recovery_point },
    { "dio-tx", tcp_test_tamper_deferred_tx },
    { "dio-tx-forced", tcp_test_tamper_deferred_tx_forced },
    { "recov-reentry", tcp_test_tamper_recov_reentry },
    { "entry-credit", tcp_test_tamper_entry_credit },
    { "dsack-early", tcp_test_tamper_dsack_early_undo },
    { "strand-head", tcp_test_tamper_stranded_head },
    { "full-wnd", tcp_test_tamper_full_window },
    { "lost-rxt", tcp_test_tamper_lost_rxt },
    { "lost-rxt-late", tcp_test_tamper_lost_rxt_late },
    { "lost-rxt-evidence", tcp_test_tamper_lost_rxt_evidence },
    { "rescue", tcp_test_tamper_rescue },
    { "prr-safe-ack", tcp_test_tamper_prr_safe_ack },
    { "nosack-tail", tcp_test_tamper_nosack_tail },
    { "nosack-dupacks", tcp_test_tamper_nosack_dupacks },
    { "nosack-partial", tcp_test_tamper_nosack_partial },
    { "recovery-app-data", tcp_test_tamper_recovery_app_data },
    { "rto", tcp_test_tamper_rto },
    { "rto-head", tcp_test_tamper_rto_head },
    { "dupack-run", tcp_test_tamper_dupack_run },
    { "dupack-loss", tcp_test_tamper_dupack_loss },
    { "dsack-rto", tcp_test_tamper_dsack_rto },
    { "dsack-partial", tcp_test_tamper_dsack_partial },
    { "dupack-cwnd", tcp_test_tamper_dupack_cwnd },
    { "reorder-cwnd", tcp_test_tamper_reorder_cwnd },
    { "nosack-cwnd", tcp_test_tamper_nosack_cwnd },
    { "ack-cwnd", tcp_test_tamper_ack_cwnd },
    { "rcv-wnd-retract", tcp_test_tamper_rcv_wnd_retract },
    { "snd-small-wnd", tcp_test_tamper_snd_small_wnd },
    { "rcv-wnd-update", tcp_test_tamper_rcv_wnd_update },
    { "limited-tx", tcp_test_tamper_limited_tx },
    { "old-ack-tx", tcp_test_tamper_old_ack_tx },
  };
  int res = 0, i;

  /* No argument: run every case. */
  if (unformat_check_input (input) == UNFORMAT_END_OF_INPUT)
    {
      for (i = 0; i < ARRAY_LEN (cases); i++)
	if ((res = cases[i].fn (vm)))
	  return res;
      return 0;
    }

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      u8 *name = 0;

      /* Match whole names, so a case cannot shadow longer names it prefixes */
      if (!unformat (input, "%s", &name))
	{
	  vlib_cli_output (vm, "unknown tamper case: '%U'", format_unformat_error, input);
	  return -1;
	}
      if (!strcmp ((char *) name, "all"))
	{
	  vec_free (name);
	  for (i = 0; i < ARRAY_LEN (cases); i++)
	    if ((res = cases[i].fn (vm)))
	      return res;
	  continue;
	}
      for (i = 0; i < ARRAY_LEN (cases); i++)
	if (!strcmp ((char *) name, cases[i].name))
	  break;
      if (i == ARRAY_LEN (cases))
	{
	  vlib_cli_output (vm, "unknown tamper case: '%s'", name);
	  vec_free (name);
	  return -1;
	}
      vec_free (name);
      if ((res = cases[i].fn (vm)))
	return res;
    }
  return res;
}

static int
tcp_test_delivery (vlib_main_t * vm, unformat_input_t * input)
{
  clib_thread_index_t thread_index = 0, snd_una, *min_seqs __clib_vec_auto_free = 0;
  tcp_ack_ctx_t _ac = { 0 }, *ac = &_ac;
  tcp_connection_t _tc, *tc = &_tc;
  int __clib_unused verbose = 0, i;
  u64 rate = 1000, burst = 100;
  sack_block_t block;
  tcp_byte_tracker_t *bt;
  rb_node_t *root, *rbn;
  tcp_bt_sample_t *bts;
  u32 ack;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
	  return -1;
	}
    }

  /* Init data structures */
  memset (tc, 0, sizeof (*tc));
  tc->snd_mss = burst;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&tc->sack_sb);
  tcp_test_set_time (thread_index, 1);
  transport_connection_tx_pacer_update (&tc->connection, rate, 1e6);

  tcp_bt_init (tc);
  bt = tc->bt;

  TCP_TEST (bt->last_ooo == TCP_BTS_INVALID_INDEX,
	    "last out-of-order sample should be invalid after init");
  TCP_TEST (tc->app_limited == 1, "tracker should start app limited");
  /* Sample bursts from a sender that is not app limited. */
  tc->app_limited = 0;

  /*
   * Track simple bursts without rxt
   */

  /* 1) track first burst a time 1 */
  tcp_bt_track_tx (tc, burst);

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 1, "should have 1 sample");
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (bts->min_seq == tc->snd_una, "min seq should be snd_una");
  TCP_TEST (bts->next == TCP_BTS_INVALID_INDEX, "next should be invalid");
  TCP_TEST (bts->prev == TCP_BTS_INVALID_INDEX, "prev should be invalid");
  TCP_TEST (bts->delivered_time == 1, "delivered time should be 1");
  TCP_TEST (bts->delivered == 0, "delivered should be 0");
  TCP_TEST (bts->tx_in_flight == burst, "tx flight should include first burst: %llu",
	    bts->tx_in_flight);
  TCP_TEST (!(bts->flags & TCP_BTS_IS_RXT), "not retransmitted");
  TCP_TEST (!(bts->flags & TCP_BTS_IS_APP_LIMITED), "not app limited");

  /* 2) check delivery rate at time 2 */
  tcp_test_set_time (thread_index, 2);
  tc->snd_nxt = burst;
  clib_memset (ac, 0, sizeof (*ac));
  tcp_test_ack_handle_feedback (tc, burst, ac);
  tc->snd_una = burst;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 0, "sample should've been consumed");
  TCP_TEST (tc->delivered_time == 2, "delivered time should be 2");
  TCP_TEST (tc->delivered == burst, "delivered should be 100");
  TCP_TEST (ac->interval_time == 1, "ack time should be 1");
  TCP_TEST (ac->delivered == burst, "delivered should be 100");
  TCP_TEST (ac->prior_delivered == 0, "sample delivered should be 0");
  TCP_TEST (ac->tx_in_flight == burst, "ack should report post-tx flight: %llu", ac->tx_in_flight);
  TCP_TEST (!(ac->flags & TCP_BTS_IS_RXT), "not retransmitted");
  TCP_TEST (tc->first_tx_time == 1, "first_tx_time %f", tc->first_tx_time);

  /* 3) track second burst at time 2 */
  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;

  /* 4) track second burst at time 3 */
  tcp_test_set_time (thread_index, 3);
  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;

  TCP_TEST (pool_elts (bt->samples) == 2, "should have 2 samples");

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (bts->min_seq == tc->snd_una, "min seq should be snd_una");
  TCP_TEST (bts->next == bt->tail, "next should tail");

  bts = pool_elt_at_index (bt->samples, bt->tail);
  TCP_TEST (bts->min_seq == tc->snd_nxt - burst,
	    "min seq should be snd_nxt prior to burst");
  TCP_TEST (bts->prev == bt->head, "prev should be head");

  /* 5) check delivery rate at time 4 */
  tcp_test_set_time (thread_index, 4);
  ack = tc->snd_nxt;
  clib_memset (ac, 0, sizeof (*ac));
  tcp_test_ack_handle_feedback (tc, ack, ac);
  tc->snd_una = ack;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 0, "sample should've been consumed");
  TCP_TEST (tc->delivered_time == 4, "delivered time should be 4");
  TCP_TEST (tc->delivered == 3 * burst, "delivered should be 300 is %lu", tc->delivered);
  TCP_TEST (ac->interval_time == 2, "ack time should be 2");
  TCP_TEST (ac->delivered == 2 * burst, "delivered should be 200");
  TCP_TEST (ac->prior_delivered == burst, "delivered should be 100");
  TCP_TEST (!(ac->flags & TCP_BTS_IS_RXT), "not retransmitted");
  TCP_TEST (tc->first_tx_time == 3, "first_tx_time %f", tc->first_tx_time);

  /*
   * Track retransmissions
   *
   * snd_una should be 300 at this point
   */

  snd_una = tc->snd_una;

  /* 1) track first burst at time 4 */
  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;

  /* 2) track second burst at time 5 */
  tcp_test_set_time (thread_index, 5);
  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;

  /* 3) track third burst at time 6 */
  tcp_test_set_time (thread_index, 6);
  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;

  /* 4) track fourth burst at time 7 */
  tcp_test_set_time (thread_index, 7);
  /* Limited until last burst is acked */
  tc->app_limited = snd_una + 4 * burst - 1;
  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;

  /* 5) check delivery rate at time 8
   *
   * tc->snd_una = snd_una + 10
   * sacks:
   * [snd_una + burst, snd_una + burst + 10]
   * [snd_una + 2 * burst + 10, snd_una + 2 * burst + 20]
   */
  tcp_test_set_time (thread_index, 8);
  ack = snd_una + 10;

  TCP_TEST (pool_elts (bt->samples) == 4, "there should be 4 samples");

  block = (sack_block_t) { .start = snd_una + burst, .end = snd_una + burst + 10 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { .start = snd_una + 2 * burst + 10, .end = snd_una + 2 * burst + 20 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, ack, ac);
  tc->snd_una = ack;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 7, "there should be 7 samples %wu", pool_elts (bt->samples));
  TCP_TEST (tc->delivered_time == 8, "delivered time should be 8");
  TCP_TEST (tc->delivered == 3 * burst + 30, "delivered should be %lu is %lu", 3 * burst + 30,
	    tc->delivered);
  /* All 3 samples have the same delivered snapshot, so use the latest
   * transmission as the reference. */
  TCP_TEST (ac->interval_time == 4, "ack time should be 4 is %.2f", ac->interval_time);
  TCP_TEST (ac->rtt_time == 2, "sample rtt should be 2 is %.2f", ac->rtt_time);
  TCP_TEST (ac->delivered == 30, "delivered should be 30");
  TCP_TEST (ac->prior_delivered == 3 * burst, "sample delivered should be %lu", 3 * burst);
  TCP_TEST (!(ac->flags & TCP_BTS_IS_RXT), "not retransmitted");
  TCP_TEST (!(ac->flags & TCP_BTS_IS_APP_LIMITED), "not app limited");
  TCP_TEST (tc->first_tx_time == 6, "first_tx_time %f", tc->first_tx_time);

  /* 6) Retransmit and track at time 9
   *
   * delivered = 3 * burst + 30
   * delivered_time = 8 (last ack)
   *
   * segments:
   * [snd_una + 10, snd_una + burst]
   * [snd_una + burst + 10, snd_una + 2 * burst + 10]
   * [snd_una + 2 * burst + 20, snd_una + 4 * burst]
   */
  tcp_test_set_time (thread_index, 9);

  tcp_test_track_rxt (tc, snd_una + 10, snd_una + burst);
  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  /* The retransmit covers everything left from first burst */
  TCP_TEST (pool_elts (bt->samples) == 7, "there should be 7 samples %wu", pool_elts (bt->samples));

  tcp_test_track_rxt (tc, snd_una + burst + 10, snd_una + 2 * burst + 10);
  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 6, "there should be 6 samples %wu", pool_elts (bt->samples));

  /* Retransmit covers last sample entirely so it should be removed */
  tcp_test_track_rxt (tc, snd_una + 2 * burst + 20, snd_una + 4 * burst);
  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 5, "there should be 5 samples %wu", pool_elts (bt->samples));
  TCP_TEST (bt->last_ooo != TCP_BTS_INVALID_INDEX, "last retransmit sample should be cached");

  vec_validate (min_seqs, 4);
  min_seqs[0] = snd_una + 10;
  min_seqs[1] = snd_una + burst;
  min_seqs[2] = snd_una + burst + 10;
  min_seqs[3] = snd_una + 2 * burst + 10;
  min_seqs[4] = snd_una + 2 * burst + 20;

  root = bt->sample_lookup.nodes + rb_tree_root (&bt->sample_lookup);
  bts = bt->samples + bt->head;
  for (i = 0; i < vec_len (min_seqs); i++)
    {
      if (bts->min_seq != min_seqs[i])
	TCP_TEST (0, "should be %u is %u", min_seqs[i], bts->min_seq);
      rbn = rb_tree_search_subtree_custom (&bt->sample_lookup, root,
					   bts->min_seq, tbt_seq_lt);
      if (rbn->opaque != bts - bt->samples)
	TCP_TEST (0, "lookup should work");
      bts = bt->samples + bts->next;
    }

  /* 7) check delivery rate at time 10
   *
   * tc->snd_una = snd_una + 2 * burst
   * sacks:
   * [snd_una + 2 * burst + 20, snd_una + 2 * burst + 30]
   * [snd_una + 2 * burst + 50, snd_una + 2 * burst + 60]
   */
  tcp_test_set_time (thread_index, 10);
  ack = snd_una + 2 * burst;
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = snd_una + 2 * burst + 20, .end = snd_una + 2 * burst + 30 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { .start = snd_una + 2 * burst + 50, .end = snd_una + 2 * burst + 60 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, ack, ac);
  tc->snd_una = ack;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 6, "num samples should be 6 is %wu",
	    pool_elts (bt->samples));
  TCP_TEST (tc->delivered_time == 10, "delivered time should be 10");
  TCP_TEST (tc->delivered == 5 * burst + 30, "delivered should be %lu is %lu", 5 * burst + 30,
	    tc->delivered);
  /* ACK time is 2, while send time is 9 - 6 = 3. */
  TCP_TEST (ac->interval_time == 3, "ack time should be 3 is %.2f", ac->interval_time);
  /* delivered_now - delivered_rxt ~ 5 * burst + 30 - 3 * burst - 30 */
  TCP_TEST (ac->delivered == 2 * burst, "delivered should be 200 is %u", ac->delivered);
  TCP_TEST (ac->prior_delivered == 3 * burst + 30, "sample delivered should be %lu",
	    3 * burst + 30);
  TCP_TEST (ac->flags & TCP_BTS_IS_RXT, "is retransmitted");
  TCP_TEST (ac->rtt_time == 0, "BT does not export an ambiguous retransmit RTT");
  /* Sample is app limited because of the retransmits */
  TCP_TEST (ac->flags & TCP_BTS_IS_APP_LIMITED, "is app limited");
  TCP_TEST (tc->app_limited, "app limited should be set");
  TCP_TEST (tc->first_tx_time == 9, "first_tx_time %f", tc->first_tx_time);

  /*
   * 8) check delivery rate at time 11
   */
  tcp_test_set_time (thread_index, 11);
  ack = tc->snd_nxt;
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, ack, ac);
  tc->snd_una = ack;
  TCP_TEST (ac->last_bytes_delivered == 30,
	    "cumulative ACK recognizes 30 previously delivered bytes is %u",
	    ac->last_bytes_delivered);

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 0, "num samples should be 0 is %wu",
	    pool_elts (bt->samples));
  TCP_TEST (bt->head == TCP_BTS_INVALID_INDEX && bt->tail == TCP_BTS_INVALID_INDEX &&
	      bt->last_ooo == TCP_BTS_INVALID_INDEX,
	    "sample indices should be invalid after freeing cached sample");
  TCP_TEST (tc->delivered_time == 11, "delivered time should be 11");
  TCP_TEST (tc->delivered == 7 * burst, "delivered should be %lu is %lu", 7 * burst, tc->delivered);
  /* ACK and send intervals are both 3. */
  TCP_TEST (ac->interval_time == 3, "ack time should be 3 is %.2f", ac->interval_time);
  /* delivered_now - delivered_rxt ~ 7 * burst - 3 * burst - 30.
   * That's because we didn't retransmit any new segment. */
  TCP_TEST (ac->delivered == 4 * burst - 30, "delivered should be 370 is %u", ac->delivered);
  TCP_TEST (ac->prior_delivered == 3 * burst + 30, "sample delivered should be %lu",
	    3 * burst + 30);
  TCP_TEST (ac->flags & TCP_BTS_IS_RXT, "is retransmitted");
  TCP_TEST (ac->flags & TCP_BTS_IS_APP_LIMITED, "is app limited");
  TCP_TEST (tc->app_limited == 0, "app limited should be cleared");
  TCP_TEST (tc->first_tx_time == 9, "first_tx_time %f", tc->first_tx_time);

  /*
   * 9) test flush
   */

  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;

  tcp_test_set_time (thread_index, 12);
  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;

  tcp_bt_flush_samples (tc);

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane after flush");
  TCP_TEST (pool_elts (bt->samples) == 0, "flush should free all samples");
  TCP_TEST (bt->head == TCP_BTS_INVALID_INDEX && bt->tail == TCP_BTS_INVALID_INDEX &&
	      bt->last_ooo == TCP_BTS_INVALID_INDEX,
	    "sample indices should be invalid after flush");

  /* An interval below the minimum RTT cannot produce a reliable rate. */
  tc->snd_una = tc->snd_nxt;
  bt->min_rtt = 1.0;
  tcp_test_set_time (thread_index, 13);
  tcp_bt_track_tx (tc, burst);
  tc->snd_nxt += burst;
  bts = pool_elt_at_index (bt->samples, bt->head);
  bts->flags |= TCP_BTS_IS_RXT;
  tcp_test_set_time (thread_index, 13.5);
  clib_memset (ac, 0, sizeof (*ac));
  tcp_test_ack_handle_feedback (tc, tc->snd_nxt, ac);
  tc->snd_una = tc->snd_nxt;
  TCP_TEST (ac->delivered == burst && ac->interval_time == 0.0,
	    "sub-min-rtt rate sample should be invalid");

  /*
   * Cleanup
   */
  scoreboard_clear (&tc->sack_sb);
  pool_free (tc->sack_sb.holes);
  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

typedef struct
{
  u32 sacked_bytes;
  u32 lost_bytes;
  u32 high_sacked;
  u32 reorder;
  u32 last_sacked_bytes;
  u32 last_bytes_delivered;
  u32 rxt_sacked;
  u32 last_lost;
  u8 is_reneging;
} tcp_test_sack_snapshot_t;

static int
tcp_test_sack_backend_trace (tcp_test_sack_backend_t backend, tcp_test_sack_snapshot_t *snapshots)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac;
  sack_block_t blocks[3];
  u32 acks[] = { 0, 100, 100, 450 };
  u32 n_blocks[] = { 3, 3, 1, 2 };
  u32 i, j;

  tc->snd_mss = 100;
  tc->snd_nxt = 1000;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tcp_test_sack_backend_init (tc, backend);

  for (i = 0; i < ARRAY_LEN (acks); i++)
    {
      vec_reset_length (tc->rcv_opts.sacks);

      if (i < 2)
	{
	  blocks[0] = (sack_block_t) { .start = 300, .end = 400 };
	  blocks[1] = (sack_block_t) { .start = 500, .end = 600 };
	  blocks[2] = (sack_block_t) { .start = 700, .end = 800 };
	}
      else if (i == 2)
	blocks[0] = (sack_block_t) { .start = 200, .end = 300 };
      else
	{
	  blocks[0] = (sack_block_t) { .start = 500, .end = 600 };
	  blocks[1] = (sack_block_t) { .start = 700, .end = 800 };
	}

      for (j = 0; j < n_blocks[i]; j++)
	vec_add1 (tc->rcv_opts.sacks, blocks[j]);
      tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);

      tcp_test_rcv_sacks (tc, acks[i], &ac);
      TCP_TEST (vec_len (tc->rcv_opts.sacks) == n_blocks[i],
		"%s keeps only received sack blocks at step %u",
		tcp_test_sack_backend_names[backend], i);
      snapshots[i] = (tcp_test_sack_snapshot_t) {
	.sacked_bytes = tc->sack_sb.sacked_bytes,
	.lost_bytes = tc->sack_sb.lost_bytes,
	.high_sacked = tc->sack_sb.high_sacked,
	.reorder = tc->sack_sb.reorder,
	.last_sacked_bytes = ac.last_sacked_bytes,
	.last_bytes_delivered = ac.last_bytes_delivered,
	.rxt_sacked = ac.rxt_sacked,
	.last_lost = ac.last_lost,
	.is_reneging = tcp_scoreboard_is_reneging (&tc->sack_sb),
      };

      if (backend == TCP_TEST_SACK_BACKEND_BT)
	{
	  TCP_TEST (tcp_bt_is_sane (tc->bt), "BT range store sane at step %u", i);
	  TCP_TEST (tc->sack_sb.head == TCP_INVALID_SACK_HOLE_INDEX &&
		      pool_elts (tc->sack_sb.holes) == 0,
		    "BT mode does not allocate scoreboard holes at step %u", i);
	}

      tc->snd_una = acks[i];
    }

  tcp_test_sack_backend_cleanup (tc, backend);
  return 0;
}

static int
tcp_test_sack_backends (void)
{
  tcp_test_sack_snapshot_t snapshots[TCP_TEST_N_SACK_BACKENDS][4];
  tcp_test_sack_snapshot_t *sb, *bt;
  u32 i;

  if (tcp_test_sack_backend_trace (TCP_TEST_SACK_BACKEND_SCOREBOARD,
				   snapshots[TCP_TEST_SACK_BACKEND_SCOREBOARD]) ||
      tcp_test_sack_backend_trace (TCP_TEST_SACK_BACKEND_BT, snapshots[TCP_TEST_SACK_BACKEND_BT]))
    return 1;

  for (i = 0; i < ARRAY_LEN (snapshots[0]); i++)
    {
      sb = &snapshots[TCP_TEST_SACK_BACKEND_SCOREBOARD][i];
      bt = &snapshots[TCP_TEST_SACK_BACKEND_BT][i];
      TCP_TEST (sb->sacked_bytes == bt->sacked_bytes,
		"BT sacked bytes match default at step %u: %u", i, bt->sacked_bytes);
      TCP_TEST (sb->lost_bytes == bt->lost_bytes, "BT lost bytes match default at step %u: %u", i,
		bt->lost_bytes);
      TCP_TEST (sb->high_sacked == bt->high_sacked, "BT high_sacked matches default at step %u: %u",
		i, bt->high_sacked);
      TCP_TEST (sb->reorder == bt->reorder, "BT reorder matches default at step %u: %u", i,
		bt->reorder);
      TCP_TEST (sb->last_sacked_bytes == bt->last_sacked_bytes,
		"BT newly sacked bytes match default at step %u: %u", i, bt->last_sacked_bytes);
      TCP_TEST (sb->last_bytes_delivered == bt->last_bytes_delivered,
		"BT cumulatively delivered SACK bytes match at step %u: %u", i,
		bt->last_bytes_delivered);
      TCP_TEST (sb->rxt_sacked == bt->rxt_sacked,
		"BT retransmitted SACK bytes match default at step %u: %u", i, bt->rxt_sacked);
      TCP_TEST (sb->last_lost == bt->last_lost, "BT newly lost bytes match default at step %u: %u",
		i, bt->last_lost);
      TCP_TEST (sb->is_reneging == bt->is_reneging, "BT reneging matches default at step %u: %u", i,
		bt->is_reneging);
    }

  return 0;
}

typedef enum
{
  TCP_TEST_BT_SB_OPEN,
  TCP_TEST_BT_SB_RECOVERY,
  TCP_TEST_BT_SB_RESCUE,
} tcp_test_bt_sb_mode_t;

static_always_inline void
tcp_test_bt_track_output_rxt (tcp_connection_t *tc, u32 start, u32 end)
{
  ASSERT (seq_lt (start, end));
  tc->snd_rxt_bytes += end - start;
  tcp_test_track_rxt (tc, start, end);
}

static_always_inline void
tcp_test_bt_account_rxt_delivery (tcp_connection_t *tc, tcp_ack_ctx_t *ac)
{
  ASSERT (tc->rxt_delivered <= tc->snd_rxt_bytes);
  ASSERT (ac->rxt_sacked <= tc->snd_rxt_bytes - tc->rxt_delivered);
  tc->rxt_delivered += ac->rxt_sacked;
}

static u8
tcp_test_bt_tx_order_is_sane (tcp_connection_t *tc)
{
  tcp_bt_tx_order_t *order = tcp_bt_tx_order (tc);
  tcp_byte_tracker_t *bt = tc->bt;
  tcp_bt_tx_link_t *link;
  tcp_bt_sample_t *bts, *prev = 0;
  u32 index, n_eligible = 0, n_samples = 0, n_seen = 0;
  u32 order_tail, prev_index = TCP_BTS_INVALID_INDEX;
  u8 linked;

  if (!order->links)
    {
      if (order->head != TCP_BTS_INVALID_INDEX || order->tail != TCP_BTS_INVALID_INDEX)
	return 0;

      index = bt->head;
      while (index != TCP_BTS_INVALID_INDEX)
	{
	  if (index >= pool_len (bt->samples) || pool_is_free_index (bt->samples, index))
	    return 0;
	  bts = pool_elt_at_index (bt->samples, index);
	  if (bts->prev != prev_index)
	    return 0;
	  if (prev &&
	      tcp_bt_tx_sent_after (prev->tx_time, prev->max_seq, bts->tx_time, bts->max_seq))
	    return 0;
	  prev = bts;
	  prev_index = index;
	  index = bts->next;
	  if (++n_seen > pool_elts (bt->samples))
	    return 0;
	}
      return prev_index == bt->tail && n_seen == pool_elts (bt->samples);
    }

  index = order->head;
  while (index != TCP_BTS_INVALID_INDEX)
    {
      if (index >= vec_len (order->links) || pool_is_free_index (bt->samples, index) ||
	  order->links[index].prev != prev_index)
	return 0;
      bts = pool_elt_at_index (bt->samples, index);
      if ((bts->flags & (TCP_BTS_TX_LOST | TCP_BTS_IS_SACKED)) ||
	  (prev && tcp_bt_tx_sent_after (prev->tx_time, prev->max_seq, bts->tx_time, bts->max_seq)))
	return 0;
      prev = bts;
      prev_index = index;
      index = order->links[index].next;
      if (++n_seen > pool_elts (bt->samples))
	return 0;
    }

  order_tail = prev_index;
  prev_index = TCP_BTS_INVALID_INDEX;
  index = bt->head;
  while (index != TCP_BTS_INVALID_INDEX)
    {
      if (index >= pool_len (bt->samples) || pool_is_free_index (bt->samples, index) ||
	  index >= vec_len (order->links))
	return 0;
      bts = pool_elt_at_index (bt->samples, index);
      if (bts->prev != prev_index)
	return 0;
      link = &order->links[index];
      linked = order->head == index || link->prev != TCP_BTS_INVALID_INDEX ||
	       link->next != TCP_BTS_INVALID_INDEX;
      if (bts->flags & (TCP_BTS_TX_LOST | TCP_BTS_IS_SACKED))
	{
	  if (linked)
	    return 0;
	}
      else
	{
	  if (!linked)
	    return 0;
	  n_eligible++;
	}
      prev_index = index;
      index = bts->next;
      if (++n_samples > pool_elts (bt->samples))
	return 0;
    }
  return order_tail == order->tail && n_seen == n_eligible && prev_index == bt->tail &&
	 n_samples == pool_elts (bt->samples);
}

static int
tcp_test_bt_scoreboard_random (u32 base, u32 seed, tcp_test_bt_sb_mode_t mode)
{
  tcp_connection_t _default_tc = {}, _bt_tc = {};
  tcp_connection_t *default_tc = &_default_tc, *bt_tc = &_bt_tc;
  tcp_ack_ctx_t default_ac, bt_ac;
  sack_block_t block;
  u32 ack, end, flight = 8192, high_rxt, i, j, n_blocks, offset, span;
  u8 rescue_active = 0, same;

  default_tc->snd_mss = bt_tc->snd_mss = 128;
  default_tc->snd_una = bt_tc->snd_una = base;
  default_tc->snd_nxt = base + flight;
  default_tc->rcv_opts.flags = bt_tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&default_tc->sack_sb);
  scoreboard_init (&bt_tc->sack_sb);
  tcp_bt_init (bt_tc);
  bt_tc->snd_nxt = base;
  tcp_bt_track_tx (bt_tc, flight);
  bt_tc->snd_nxt = base + flight;

  if (mode != TCP_TEST_BT_SB_OPEN)
    {
      default_tc->flags = bt_tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
      default_tc->snd_congestion = bt_tc->snd_congestion = base + flight;
      tcp_sack_init_rxt (default_tc, base);
      tcp_sack_init_rxt (bt_tc, base);

      /* HighRxt and rxt_frontier only identify the retransmitted data for
       * the scoreboard. BT must additionally mark the retransmitted samples.
       * Mark the full flight so random SACK blocks cannot straddle HighRxt;
       * BT intentionally accounts such mixed blocks more precisely than the
       * hole scoreboard, so they are not strict equivalence cases. */
      high_rxt = base + flight;
      /* Build the index without presenting the equivalence trace as a
	 RACK connection to ACK and loss handling. */
      tcp_bt_tx_order_build (bt_tc->bt);
      tcp_test_bt_track_output_rxt (bt_tc, base, high_rxt);
      default_tc->sack_sb.high_rxt = bt_tc->sack_sb.high_rxt = high_rxt;
      default_tc->sack_sb.rxt_frontier = high_rxt;
    }

  for (i = 0; i < 96 && default_tc->snd_una != default_tc->snd_nxt; i++)
    {
      seed = 1664525 * seed + 1013904223;
      span = default_tc->snd_nxt - default_tc->snd_una;
      ack = default_tc->snd_una + clib_min (seed % 97, span);
      n_blocks = (seed >> 16) & 3;

      /* Retransmit the head from time to time. Once sacked samples are shorter
       * than mss this covers bytes the peer already sacked, which must not
       * disturb either aggregate. Both backends still agree because neither
       * reclassifies sacked bytes. */
      if (mode != TCP_TEST_BT_SB_OPEN && (seed & 0x300) &&
	  seq_lt (default_tc->snd_una, default_tc->snd_nxt))
	{
	  u32 rxt_end = default_tc->snd_una + clib_min (default_tc->snd_mss, span);
	  tcp_test_bt_track_output_rxt (bt_tc, bt_tc->snd_una, rxt_end);
	  TCP_TEST (tcp_bt_is_sane (bt_tc->bt) && tcp_bt_is_sane_post_recovery (bt_tc),
		    "random BT head retransmit keeps aggregates in step at step %u "
		    "(base 0x%x mode %u, sacked %u lost %u)",
		    i, base, mode, bt_tc->sack_sb.sacked_bytes, bt_tc->sack_sb.lost_bytes);
	}

      vec_reset_length (default_tc->rcv_opts.sacks);
      vec_reset_length (bt_tc->rcv_opts.sacks);

      for (j = 0; j < n_blocks && seq_lt (ack + 1, default_tc->snd_nxt); j++)
	{
	  seed = 1664525 * seed + 1013904223;
	  span = default_tc->snd_nxt - ack - 1;
	  offset = seed % span;
	  block.start = ack + 1 + offset;
	  seed = 1664525 * seed + 1013904223;
	  end = block.start + 1 + seed % (default_tc->snd_nxt - block.start);
	  block.end = end;
	  vec_add1 (default_tc->rcv_opts.sacks, block);
	  vec_add1 (bt_tc->rcv_opts.sacks, block);
	}

      default_tc->rcv_opts.n_sack_blocks = vec_len (default_tc->rcv_opts.sacks);
      bt_tc->rcv_opts.n_sack_blocks = vec_len (bt_tc->rcv_opts.sacks);
      if (vec_len (default_tc->rcv_opts.sacks))
	{
	  default_tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
	  bt_tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
	}
      else
	{
	  default_tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
	  bt_tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
	}

      clib_memset (&default_ac, 0, sizeof (default_ac));
      clib_memset (&bt_ac, 0, sizeof (bt_ac));
      tcp_test_ack_handle_feedback (default_tc, ack, &default_ac);
      tcp_test_ack_handle_feedback (bt_tc, ack, &bt_ac);

      /* Both range backends consumed and finalized the same ACK feedback. */
      default_tc->snd_una = bt_tc->snd_una = ack;
      tcp_test_bt_account_rxt_delivery (bt_tc, &bt_ac);

      same = default_tc->sack_sb.sacked_bytes == bt_tc->sack_sb.sacked_bytes &&
	     default_tc->sack_sb.lost_bytes == bt_tc->sack_sb.lost_bytes &&
	     default_tc->sack_sb.high_sacked == bt_tc->sack_sb.high_sacked &&
	     default_tc->sack_sb.reorder == bt_tc->sack_sb.reorder &&
	     tcp_scoreboard_is_reneging (&default_tc->sack_sb) ==
	       tcp_scoreboard_is_reneging (&bt_tc->sack_sb) &&
	     default_ac.last_sacked_bytes == bt_ac.last_sacked_bytes &&
	     default_ac.last_bytes_delivered == bt_ac.last_bytes_delivered &&
	     default_ac.rxt_sacked == bt_ac.rxt_sacked && default_ac.last_lost == bt_ac.last_lost &&
	     tcp_bt_is_sane (bt_tc->bt) && tcp_test_bt_tx_order_is_sane (bt_tc) &&
	     bt_tc->sack_sb.head == TCP_INVALID_SACK_HOLE_INDEX;
      TCP_TEST (same,
		"random BT scoreboard trace matches default at step %u "
		"(base 0x%x mode %u, sacked %u/%u lost %u/%u "
		"high %u/%u reorder %u/%u rxt %u/%u newly-lost %u/%u)",
		i, base, mode, default_tc->sack_sb.sacked_bytes, bt_tc->sack_sb.sacked_bytes,
		default_tc->sack_sb.lost_bytes, bt_tc->sack_sb.lost_bytes,
		default_tc->sack_sb.high_sacked, bt_tc->sack_sb.high_sacked,
		default_tc->sack_sb.reorder, bt_tc->sack_sb.reorder, default_ac.rxt_sacked,
		bt_ac.rxt_sacked, default_ac.last_lost, bt_ac.last_lost);

      /* Rescue is only valid after SACK processing has established an
       * outstanding range from which the rescue retransmit was selected. */
      if (mode == TCP_TEST_BT_SB_RESCUE && !rescue_active && default_tc->sack_sb.sacked_bytes)
	{
	  default_tc->sack_sb.rescue_rxt = bt_tc->sack_sb.rescue_rxt = default_tc->snd_congestion;
	  rescue_active = 1;
	}
    }

  TCP_TEST (mode != TCP_TEST_BT_SB_RESCUE || rescue_active,
	    "random BT scoreboard trace activated rescue mode");

  scoreboard_clear (&default_tc->sack_sb);
  pool_free (default_tc->sack_sb.holes);
  vec_free (default_tc->rcv_opts.sacks);
  vec_free (bt_tc->rcv_opts.sacks);
  tcp_bt_cleanup (bt_tc);
  return 0;
}

static int
tcp_test_bt_reorder (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 3000);
  tc->snd_nxt = tc->snd_congestion = 3000;
  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;

  /* A retransmission from an earlier recovery remains RTT/reorder ambiguous
   * after the current recovery resets HighRxt below it. */
  tcp_test_track_rxt (tc, 300, 400);
  tcp_dsack_recovery_clear (tc);
  tc->sack_sb.high_rxt = 0;
  tc->sack_sb.rescue_rxt = tc->snd_una - 1;

  block = (sack_block_t) { .start = 2400, .end = 3000 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);

  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = 300, .end = 400 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (tc->sack_sb.reorder == TCP_DUPACK_THRESHOLD,
	    "BT old retransmit does not grow reorder above floor: %u", tc->sack_sb.reorder);
  TCP_TEST (tcp_bt_is_sane (tc->bt), "BT remains sane after old retransmit sack");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  clib_memset (tc, 0, sizeof (*tc));

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 3000);
  tc->snd_nxt = tc->snd_congestion = 3000;
  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;

  block = (sack_block_t) { .start = 2400, .end = 3000 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);

  /* Rescue retransmits the highest outstanding range without advancing
   * HighRxt. It must not suppress learning from unrelated original data. */
  tcp_test_track_rxt (tc, 2300, 2400);
  tc->sack_sb.rescue_rxt = tc->snd_congestion;
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = 300, .end = 400 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (tc->sack_sb.reorder == 27, "BT original data grows reorder after rescue: %u",
	    tc->sack_sb.reorder);

  /* The rescued range itself remains ambiguous. Reset the learned value so a
   * mistaken update from this range is observable. */
  tc->sack_sb.reorder = TCP_DUPACK_THRESHOLD;
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = 2300, .end = 2400 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (tc->sack_sb.reorder == TCP_DUPACK_THRESHOLD,
	    "BT rescue retransmit does not grow reorder above floor: %u", tc->sack_sb.reorder);
  TCP_TEST (tcp_bt_is_sane (tc->bt), "BT remains sane after rescue reorder checks");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

static int
tcp_test_bt_retransmit_ranges (void)
{
  tcp_connection_t _default_tc = {}, _bt_tc = {};
  tcp_connection_t *default_tc = &_default_tc, *bt_tc = &_bt_tc;
  tcp_ack_ctx_t default_ac = {}, bt_ac = {};
  sack_scoreboard_hole_t *hole;
  tcp_rxt_range_t range;
  sack_block_t blocks[] = {
    { .start = 300, .end = 400 },
    { .start = 500, .end = 600 },
    { .start = 700, .end = 800 },
  };
  u8 default_rescue, bt_rescue, default_limited, bt_limited;
  u32 i, n_bytes;

  default_tc->snd_mss = bt_tc->snd_mss = 100;
  default_tc->snd_nxt = 1000;
  default_tc->rcv_opts.flags = bt_tc->rcv_opts.flags =
    TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&default_tc->sack_sb);
  scoreboard_init (&bt_tc->sack_sb);
  tcp_bt_init (bt_tc);
  tcp_bt_track_tx (bt_tc, 1000);
  bt_tc->snd_nxt = 1000;

  for (i = 0; i < ARRAY_LEN (blocks); i++)
    {
      vec_add1 (default_tc->rcv_opts.sacks, blocks[i]);
      vec_add1 (bt_tc->rcv_opts.sacks, blocks[i]);
    }
  default_tc->rcv_opts.n_sack_blocks = ARRAY_LEN (blocks);
  bt_tc->rcv_opts.n_sack_blocks = ARRAY_LEN (blocks);
  tcp_test_ack_handle_feedback (default_tc, 0, &default_ac);
  tcp_test_ack_handle_feedback (bt_tc, 0, &bt_ac);
  tcp_sack_init_rxt (default_tc, 0);
  tcp_sack_init_rxt (bt_tc, 0);
  hole = scoreboard_get_hole (&default_tc->sack_sb, default_tc->sack_sb.cur_rxt_hole);

  for (i = 0; i < 16; i++)
    {
      default_rescue = bt_rescue = 0;
      default_limited = bt_limited = 0;
      hole = scoreboard_next_rxt_hole (&default_tc->sack_sb, hole, 0 /* have_unsent */,
				       &default_rescue, &default_limited);
      u8 have_range =
	tcp_bt_next_rxt_range (bt_tc, 0 /* have_unsent */, &bt_rescue, &bt_limited, &range);

      TCP_TEST (!!hole == have_range, "BT retransmit selection matches default at step %u", i);
      TCP_TEST (default_rescue == bt_rescue, "BT rescue decision matches default at step %u", i);
      TCP_TEST (default_limited == bt_limited, "BT send-limit decision matches default at step %u",
		i);

      if (!hole)
	break;

      TCP_TEST (range.start == default_tc->sack_sb.high_rxt && range.end == hole->end,
		"BT retransmit range matches default at step %u: [%u,%u)", i, range.start,
		range.end);
      n_bytes = clib_min (100, range.end - range.start);
      default_tc->sack_sb.high_rxt += n_bytes;
      bt_tc->sack_sb.high_rxt += n_bytes;
    }

  TCP_TEST (i < 16, "BT retransmit walk terminates");

  default_tc->flags = bt_tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  default_tc->snd_congestion = bt_tc->snd_congestion = 1000;
  default_tc->sack_sb.high_rxt = bt_tc->sack_sb.high_rxt = 500;
  default_tc->sack_sb.rxt_frontier = 500;
  tcp_dsack_recovery_clear (bt_tc);
  tcp_test_track_rxt (bt_tc, 0, 300);
  tcp_test_track_rxt (bt_tc, 400, 500);
  vec_reset_length (default_tc->rcv_opts.sacks);
  vec_reset_length (bt_tc->rcv_opts.sacks);
  blocks[0] = (sack_block_t) { .start = 400, .end = 500 };
  vec_add1 (default_tc->rcv_opts.sacks, blocks[0]);
  vec_add1 (bt_tc->rcv_opts.sacks, blocks[0]);
  default_tc->rcv_opts.n_sack_blocks = 1;
  bt_tc->rcv_opts.n_sack_blocks = 1;
  clib_memset (&default_ac, 0, sizeof (default_ac));
  clib_memset (&bt_ac, 0, sizeof (bt_ac));
  tcp_test_ack_handle_feedback (default_tc, 100, &default_ac);
  tcp_test_ack_handle_feedback (bt_tc, 100, &bt_ac);
  TCP_TEST (default_ac.rxt_sacked == bt_ac.rxt_sacked && bt_ac.rxt_sacked == 200,
	    "BT retransmission delivery accounting matches default: %u", bt_ac.rxt_sacked);
  TCP_TEST (default_tc->sack_sb.sacked_bytes == bt_tc->sack_sb.sacked_bytes &&
	      default_tc->sack_sb.lost_bytes == bt_tc->sack_sb.lost_bytes,
	    "BT recovery ACK/SACK aggregates match default");
  TCP_TEST (tcp_bt_is_sane (bt_tc->bt), "BT range store sane after recovery ACK/SACK");

  scoreboard_clear (&default_tc->sack_sb);
  pool_free (default_tc->sack_sb.holes);
  vec_free (default_tc->rcv_opts.sacks);
  vec_free (bt_tc->rcv_opts.sacks);
  tcp_bt_cleanup (bt_tc);
  return 0;
}

/* A cumulative-only ACK on a SACK-enabled byte tracker still owns the recovery
 * scoreboard accounting. */
static int
tcp_test_bt_cumulative_ack (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  tcp_bt_sample_t *head;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;

  /* A clean cumulative ACK retires its tracker prefix and finalizes delivery
   * in the same feedback pass. */
  tcp_test_rcv_sacks (tc, 100, &ac);
  head = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (pool_elts (tc->bt->samples) == 1 && head->min_seq == 100,
	    "feedback pass retires the clean cumulative ACK once");
  TCP_TEST (tc->delivered == 100, "feedback pass finalizes cumulative delivery");
  tc->snd_una = 100;

  head = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (head->min_seq == 100 && tc->delivered == 100,
	    "committing snd_una does not revisit a clean cumulative ACK");
  TCP_TEST (tc->sack_sb.high_sacked == 100 && tc->bt->sack_loss_high == 100,
	    "clean cumulative ACK advances BT scoreboard boundaries");

  /* With SACK negotiated, the byte tracker is also the recovery scoreboard.
   * A cumulative ACK without a SACK option must therefore retire loss and
   * retransmission state, not just generate a delivery-rate sample. */
  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_rxt_mark_lost (tc);
  tcp_test_track_rxt (tc, 100, 200);
  tc->sack_sb.high_rxt = 200;

  tcp_test_rcv_sacks (tc, 200, &ac);
  TCP_TEST (tc->sack_sb.lost_bytes == 100 && ac.rxt_sacked == 100,
	    "feedback pass accounts the recovery cumulative ACK once");
  tc->snd_una = 200;

  TCP_TEST (tc->sack_sb.lost_bytes == 100,
	    "BT cumulative ACK retires lost bytes during recovery: %u", tc->sack_sb.lost_bytes);
  TCP_TEST (ac.rxt_sacked == 100, "BT cumulative ACK accounts retransmitted delivery: %u",
	    ac.rxt_sacked);
  TCP_TEST (tc->sack_sb.high_sacked == 200 && tc->bt->sack_loss_high == 200,
	    "recovery cumulative ACK advances BT scoreboard boundaries");
  TCP_TEST (tcp_bt_is_sane (tc->bt) && tcp_bt_is_sane_post_recovery (tc),
	    "BT remains sane after cumulative-only recovery ACK");

  tcp_bt_cleanup (tc);
  return 0;
}

/* A range reported as delivered by SACK remains delivered if the receiver
 * later reneges. Its cumulative ACK must retire the sample without crediting
 * the same bytes to the delivery-rate estimator a second time. */
static int
tcp_test_bt_reneging_delivery (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  tcp_bt_sample_t *bts;
  sack_block_t block;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;

  block = (sack_block_t) { .start = 100, .end = 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (ac.last_sacked_bytes == 100, "BT SACK feedback is finalized once");
  TCP_TEST (tc->delivered == 100, "BT credits the initial SACK once: %lu", tc->delivered);

  /* Cumulative ACK of the prefix leaves the formerly SACKed range at the
   * tracker head, which is the reneging signal consumed on RTO. */
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, 100, &ac);
  TCP_TEST (tcp_scoreboard_is_reneging (&tc->sack_sb),
	    "BT cumulative ACK resolves reneging before delivery finalization");
  tc->snd_una = 100;
  TCP_TEST (tcp_scoreboard_is_reneging (&tc->sack_sb),
	    "BT detects SACK reneging at the tracker head");
  TCP_TEST (tc->delivered == 200, "BT credits only the new cumulative ACK: %lu", tc->delivered);

  TCP_TEST (tcp_sack_handle_reneging (tc), "BT handles the pending SACK reneging");
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST ((bts->flags & (TCP_BTS_IS_DELIVERED | TCP_BTS_IS_LOST)) ==
		(TCP_BTS_IS_DELIVERED | TCP_BTS_IS_LOST) &&
	      !(bts->flags & TCP_BTS_IS_SACKED),
	    "reneged sample remains delivered but is no longer SACKed");

  tcp_test_track_rxt (tc, 100, 200);
  tc->sack_sb.high_rxt = 200;
  tcp_test_rcv_sacks (tc, 200, &ac);
  tc->snd_una = 200;

  TCP_TEST (ac.last_bytes_delivered == 100,
	    "reneged range is recognized as previously delivered: %u", ac.last_bytes_delivered);
  TCP_TEST (tc->delivered == 200 && ac.acked_and_sacked == 0,
	    "reneged range is not credited twice: delivered %lu acked-and-sacked %u", tc->delivered,
	    ac.acked_and_sacked);
  TCP_TEST (ac.prior_delivered == 0 && tcp_bt_is_sane (tc->bt),
	    "reneged range does not create an unanchored rate sample");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  clib_memset (tc, 0, sizeof (*tc));

  /* Re-SACKing data whose delivery was recorded before reneging restores
   * current SACK state, but must not credit the delivery estimator again. */
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;

  block = (sack_block_t) { .start = 100, .end = 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);

  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, 100, &ac);
  tc->snd_una = 100;
  TCP_TEST (tcp_sack_handle_reneging (tc), "BT handles reneging before re-SACK");

  block = (sack_block_t) { .start = 150, .end = 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 100, &ac);

  TCP_TEST (ac.last_sacked_bytes == 50 && ac.last_bytes_delivered == 50,
	    "re-SACK identifies 50 previously delivered bytes: %u/%u", ac.last_sacked_bytes,
	    ac.last_bytes_delivered);
  TCP_TEST (tc->delivered == 200 && ac.acked_and_sacked == 0,
	    "re-SACK does not credit delivery twice: delivered %lu acked-and-sacked %u",
	    tc->delivered, ac.acked_and_sacked);
  TCP_TEST (tc->sack_sb.sacked_bytes == 50 && tcp_bt_is_sane_post_recovery (tc),
	    "re-SACK restores current SACK state without aggregate drift");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* Repeated SACK blocks can begin inside a range that is already fully SACKed.
 * They must not fragment that range or change any per-ACK accounting. */
static int
tcp_test_bt_repeat_sack (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  u32 i, n_samples;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 1000);
  tc->snd_nxt = 1000;

  block = (sack_block_t) { .start = 100, .end = 900 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);

  n_samples = pool_elts (tc->bt->samples);
  TCP_TEST (ac.last_sacked_bytes == 800 && tc->sack_sb.sacked_bytes == 800,
	    "initial SACK accounts 800 bytes: %u/%u", ac.last_sacked_bytes,
	    tc->sack_sb.sacked_bytes);
  TCP_TEST (n_samples == 3, "initial SACK creates three ranges: %u", n_samples);

  for (i = 2; i < 9; i++)
    {
      tc->rcv_opts.sacks[0].start = i * 100;
      tcp_test_rcv_sacks (tc, 0, &ac);

      TCP_TEST (ac.last_sacked_bytes == 0 && ac.last_lost == 0,
		"repeat SACK has no accounting delta at step %u: %u/%u", i, ac.last_sacked_bytes,
		ac.last_lost);
      TCP_TEST (pool_elts (tc->bt->samples) == n_samples,
		"repeat SACK does not fragment samples at step %u: %wu", i,
		pool_elts (tc->bt->samples));
    }

  /* Skipping the already SACKed prefix must still find new coverage after it. */
  tc->rcv_opts.sacks[0] = (sack_block_t) { .start = 200, .end = 950 };
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (ac.last_sacked_bytes == 50 && tc->sack_sb.sacked_bytes == 850,
	    "overlap accounts only its new suffix: %u/%u", ac.last_sacked_bytes,
	    tc->sack_sb.sacked_bytes);
  TCP_TEST (pool_elts (tc->bt->samples) == n_samples && tcp_bt_is_sane (tc->bt) &&
	      tcp_bt_is_sane_post_recovery (tc),
	    "overlap preserves compact, sane BT state");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* Filling the gap between two compatible SACKed samples must coalesce the
 * complete range. Exercise it together with cumulative ACK advancement so
 * the synthetic cumulative block is ignored after its prefix was retired. */
static int
tcp_test_bt_sack_bridge (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  tcp_bt_sample_t *bts;
  sack_block_t block;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 400);
  tc->snd_nxt = 400;

  block = (sack_block_t) { .start = 100, .end = 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);

  tc->rcv_opts.sacks[0] = (sack_block_t) { .start = 300, .end = 400 };
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (pool_elts (tc->bt->samples) == 4,
	    "separate SACK islands retain the intervening sample: %wu",
	    pool_elts (tc->bt->samples));

  tc->rcv_opts.sacks[0] = (sack_block_t) { .start = 200, .end = 300 };
  tcp_test_rcv_sacks (tc, 50, &ac);

  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 100 && bts->max_seq == 400 && (bts->flags & TCP_BTS_IS_SACKED),
	    "bridging SACK coalesces both neighboring islands: [%u,%u)", bts->min_seq,
	    bts->max_seq);
  TCP_TEST (pool_elts (tc->bt->samples) == 2 && tcp_bt_is_sane (tc->bt) &&
	      tcp_bt_is_sane_post_recovery (tc),
	    "bridging SACK leaves compact, sane BT state: %wu", pool_elts (tc->bt->samples));

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* New SACK evidence advances a monotonic loss boundary. Cumulative ACKs
 * retire exact aggregate state and move the boundary past the retired prefix;
 * they do not require loss to be rediscovered over the remaining samples. */
static int
tcp_test_bt_incremental_sack_loss (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  u32 i;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  for (i = 0; i < 10; i++)
    {
      tcp_test_set_time (tc->c_thread_index, i + 1);
      tcp_bt_track_tx (tc, 100);
      tc->snd_nxt += 100;
    }

  block = (sack_block_t) { .start = 700, .end = 800 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (tc->sack_sb.lost_bytes == 0 && tc->bt->sack_loss_high == 0,
	    "one SACK block does not advance loss boundary: %u/%u", tc->sack_sb.lost_bytes,
	    tc->bt->sack_loss_high);

  tc->rcv_opts.sacks[0] = (sack_block_t) { .start = 500, .end = 600 };
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (tc->sack_sb.lost_bytes == 0 && tc->bt->sack_loss_high == 0,
	    "two SACK blocks do not advance loss boundary: %u/%u", tc->sack_sb.lost_bytes,
	    tc->bt->sack_loss_high);

  tc->rcv_opts.sacks[0] = (sack_block_t) { .start = 900, .end = 1000 };
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (ac.last_lost == 500 && ac.lost == 500 && tc->lost == 500 &&
	      tc->sack_sb.lost_bytes == 500 && tc->bt->sack_loss_high == 500,
	    "third SACK block marks initial loss prefix: %u/%u/%u/%u", ac.last_lost, ac.lost,
	    tc->sack_sb.lost_bytes, tc->bt->sack_loss_high);

  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = 800, .end = 900 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (ac.last_lost == 100 && ac.lost == 600 && tc->lost == 600 &&
	      tc->sack_sb.lost_bytes == 600 && tc->bt->sack_loss_high == 700,
	    "new SACK marks only newly exposed loss interval: lost %u/%u high %u "
	    "sacked %u/%u scoreboard-high %u reorder %u",
	    ac.last_lost, tc->sack_sb.lost_bytes, tc->bt->sack_loss_high, ac.last_sacked_bytes,
	    tc->sack_sb.sacked_bytes, tc->sack_sb.high_sacked, tc->sack_sb.reorder);

  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, 800, &ac);
  tc->snd_una = 800;
  TCP_TEST (tc->sack_sb.lost_bytes == 0 && tc->sack_sb.sacked_bytes == 200 &&
	      tc->bt->sack_loss_high == 800,
	    "cumulative ACK retires aggregates and advances loss boundary: %u/%u/%u",
	    tc->sack_sb.lost_bytes, tc->sack_sb.sacked_bytes, tc->bt->sack_loss_high);

  TCP_TEST (tcp_bt_is_sane (tc->bt) && tcp_bt_is_sane_post_recovery (tc),
	    "incremental loss update keeps BT aggregates exact");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);

  /* RTO loss is deliberately outside the SACK boundary. A full recompute
   * removes it, then rebuilds the same boundary once enough SACK evidence is
   * present. */
  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 1000);
  tc->snd_nxt = 1000;

  block = (sack_block_t) { .start = 300, .end = 400 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);
  tcp_bt_rxt_mark_lost (tc);
  TCP_TEST (tc->sack_sb.lost_bytes == 900 && tc->bt->sack_loss_high == 0,
	    "RTO marks all unsacked data lost without advancing SACK boundary: %u/%u",
	    tc->sack_sb.lost_bytes, tc->bt->sack_loss_high);

  tcp_bt_recompute_sack_loss (tc);
  TCP_TEST (tc->sack_sb.lost_bytes == 0 && tc->bt->sack_loss_high == 0,
	    "full recompute removes RTO-only loss: %u/%u", tc->sack_sb.lost_bytes,
	    tc->bt->sack_loss_high);

  tc->rcv_opts.sacks[0] = (sack_block_t) { .start = 400, .end = 600 };
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (tc->sack_sb.lost_bytes == 300 && tc->bt->sack_loss_high == 300,
	    "new evidence establishes SACK loss boundary: %u/%u", tc->sack_sb.lost_bytes,
	    tc->bt->sack_loss_high);
  tcp_bt_recompute_sack_loss (tc);
  TCP_TEST (tc->sack_sb.lost_bytes == 300 && tc->bt->sack_loss_high == 300 &&
	      tcp_bt_is_sane_post_recovery (tc),
	    "full recompute preserves SACK-derived boundary: %u/%u", tc->sack_sb.lost_bytes,
	    tc->bt->sack_loss_high);

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* Retransmit selection caches the end of a fragmented logical range. A clean
 * cumulative ACK must preserve it, while a new SACK must invalidate it before
 * splitting that range. */
static int
tcp_test_bt_retransmit_range_cache (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  tcp_rxt_range_t range;
  sack_block_t block;
  u8 can_rescue = 0, snd_limited = 0;
  u32 i;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);

  for (i = 0; i < 4; i++)
    {
      tcp_test_set_time (tc->c_thread_index, i + 1);
      tcp_bt_track_tx (tc, 100);
      tc->snd_nxt += 100;
    }

  tcp_bt_rxt_mark_lost (tc);
  tc->sack_sb.high_sacked = tc->snd_nxt;
  tcp_bt_init_rxt (tc, tc->snd_una);
  TCP_TEST (tcp_bt_next_rxt_range (tc, 0, &can_rescue, &snd_limited, &range),
	    "BT finds the fragmented retransmit range");
  TCP_TEST (range.start == 0 && range.end == 400 && tc->bt->cur_rxt_end == 400,
	    "BT caches the fragmented range end: [%u,%u)", range.start, range.end);

  /* Model one partial retransmission and an ACK below HighRxt. There is no SACK
   * state to recompute, so the ACK-only fast path keeps the range-end cache. */
  tc->sack_sb.high_rxt = 50;
  tcp_test_rcv_sacks (tc, 25, &ac);
  tc->snd_una = 25;
  TCP_TEST (tc->bt->cur_rxt != TCP_BTS_INVALID_INDEX && tc->bt->cur_rxt_end == 400,
	    "clean ACK preserves the active retransmit range cache");
  TCP_TEST (tc->sack_sb.lost_bytes == 375 && tcp_bt_is_sane_post_recovery (tc),
	    "clean ACK updates only the cumulatively acknowledged loss: %u",
	    tc->sack_sb.lost_bytes);

  /* A new SACK in the cached range must invalidate the old end. The next
   * selection stops at the new SACKed island instead of using the stale 400. */
  block = (sack_block_t) { .start = 200, .end = 300 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 25, &ac);
  TCP_TEST (tc->bt->cur_rxt_end == tc->sack_sb.high_rxt,
	    "new SACK invalidates the retransmit range cache");

  can_rescue = snd_limited = 0;
  TCP_TEST (tcp_bt_next_rxt_range (tc, 0, &can_rescue, &snd_limited, &range),
	    "BT rebuilds the retransmit range after SACK");
  TCP_TEST (range.start == 50 && range.end == 200,
	    "rebuilt retransmit range stops at SACKed island: [%u,%u)", range.start, range.end);
  TCP_TEST (tcp_bt_is_sane (tc->bt) && tcp_bt_is_sane_post_recovery (tc),
	    "BT remains sane after retransmit cache invalidation");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* Range discovery may skip a SACKed island before finding the next lost
 * range. Cache the range's first sample, not the island, so a partial send
 * still selects the remaining lost bytes ahead of unsent data. */
static int
tcp_test_bt_retransmit_range_cache_skip_sacked (void)
{
  tcp_connection_t _default_tc = {}, _bt_tc = {};
  tcp_connection_t *default_tc = &_default_tc, *bt_tc = &_bt_tc;
  tcp_ack_ctx_t default_ac = {}, bt_ac = {};
  sack_scoreboard_hole_t *hole;
  tcp_rxt_range_t range;
  sack_block_t blocks[] = {
    { .start = 100, .end = 200 },
    { .start = 500, .end = 800 },
  };
  u8 default_rescue, bt_rescue, default_limited, bt_limited, have_range;
  u32 i;

  default_tc->snd_mss = bt_tc->snd_mss = 100;
  default_tc->snd_nxt = 1000;
  default_tc->rcv_opts.flags = bt_tc->rcv_opts.flags =
    TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&default_tc->sack_sb);
  scoreboard_init (&bt_tc->sack_sb);
  tcp_bt_init (bt_tc);
  tcp_bt_track_tx (bt_tc, 1000);
  bt_tc->snd_nxt = 1000;

  for (i = 0; i < ARRAY_LEN (blocks); i++)
    {
      vec_add1 (default_tc->rcv_opts.sacks, blocks[i]);
      vec_add1 (bt_tc->rcv_opts.sacks, blocks[i]);
    }
  default_tc->rcv_opts.n_sack_blocks = bt_tc->rcv_opts.n_sack_blocks = ARRAY_LEN (blocks);
  tcp_test_ack_handle_feedback (default_tc, 0, &default_ac);
  tcp_test_ack_handle_feedback (bt_tc, 0, &bt_ac);

  default_tc->flags = bt_tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  default_tc->snd_congestion = bt_tc->snd_congestion = 1000;
  tcp_sack_init_rxt (default_tc, 0);
  tcp_sack_init_rxt (bt_tc, 0);
  hole = scoreboard_get_hole (&default_tc->sack_sb, default_tc->sack_sb.cur_rxt_hole);

  /* Consume the first lost range, [0,100). The next lookup must skip the
   * SACKed [100,200) island to reach the multi-MSS lost [200,500) range. */
  default_rescue = bt_rescue = default_limited = bt_limited = 0;
  hole = scoreboard_next_rxt_hole (&default_tc->sack_sb, hole, 1 /* have_unsent */, &default_rescue,
				   &default_limited);
  have_range = tcp_bt_next_rxt_range (bt_tc, 1 /* have_unsent */, &bt_rescue, &bt_limited, &range);
  TCP_TEST (hole && have_range && range.start == 0 && range.end == 100,
	    "BT and scoreboard select the first lost range: [%u,%u)", range.start, range.end);

  tcp_test_track_rxt (bt_tc, 0, 100);
  default_tc->sack_sb.high_rxt = bt_tc->sack_sb.high_rxt = 100;
  default_tc->sack_sb.rxt_frontier = 100;

  default_rescue = bt_rescue = default_limited = bt_limited = 0;
  hole = scoreboard_next_rxt_hole (&default_tc->sack_sb, hole, 1 /* have_unsent */, &default_rescue,
				   &default_limited);
  have_range = tcp_bt_next_rxt_range (bt_tc, 1 /* have_unsent */, &bt_rescue, &bt_limited, &range);
  TCP_TEST (hole && have_range && range.start == 200 && range.end == 500,
	    "BT skips the SACKed island and selects lost range: [%u,%u)", range.start, range.end);

  /* Model one MSS sent from the selected range. With unsent data available,
   * the cached classification must still make RFC 6675 Rule 1 win. */
  tcp_test_track_rxt (bt_tc, 200, 300);
  default_tc->sack_sb.high_rxt = bt_tc->sack_sb.high_rxt = 300;
  default_tc->sack_sb.rxt_frontier = 300;

  default_rescue = bt_rescue = default_limited = bt_limited = 0;
  hole = scoreboard_next_rxt_hole (&default_tc->sack_sb, hole, 1 /* have_unsent */, &default_rescue,
				   &default_limited);
  have_range = tcp_bt_next_rxt_range (bt_tc, 1 /* have_unsent */, &bt_rescue, &bt_limited, &range);
  TCP_TEST (hole && have_range && range.start == 300 && range.end == 500,
	    "BT continues the partially retransmitted lost range: [%u,%u)", range.start, range.end);
  TCP_TEST (default_rescue == bt_rescue && default_limited == bt_limited,
	    "BT cached range retains scoreboard rescue and limiting decisions");
  TCP_TEST (tcp_bt_is_sane (bt_tc->bt) && tcp_bt_is_sane_post_recovery (bt_tc),
	    "BT remains sane after cached lost-range selection");

  scoreboard_clear (&default_tc->sack_sb);
  pool_free (default_tc->sack_sb.holes);
  vec_free (default_tc->rcv_opts.sacks);
  vec_free (bt_tc->rcv_opts.sacks);
  tcp_bt_cleanup (bt_tc);
  return 0;
}

static int
tcp_test_bt_rescue_range (void)
{
  tcp_connection_t _default_tc = {}, _bt_tc = {};
  tcp_connection_t *default_tc = &_default_tc, *bt_tc = &_bt_tc;
  sack_scoreboard_hole_t *hole;
  tcp_rxt_range_t range;
  u8 default_rescue = 0, bt_rescue = 0, default_limited = 0, bt_limited = 0;
  u32 n_bytes, offset;

  default_tc->snd_mss = bt_tc->snd_mss = 100;
  default_tc->snd_una = bt_tc->snd_una = 100;
  default_tc->snd_nxt = 1000;
  default_tc->sack_sb.high_sacked = bt_tc->sack_sb.high_sacked = 100;
  scoreboard_init (&default_tc->sack_sb);
  scoreboard_init (&bt_tc->sack_sb);
  tcp_bt_init (bt_tc);
  bt_tc->snd_nxt = 100;
  tcp_bt_track_tx (bt_tc, 900);
  bt_tc->snd_nxt = 1000;

  tcp_sack_rxt_mark_lost (default_tc);
  tcp_sack_rxt_mark_lost (bt_tc);
  tcp_sack_init_rxt (default_tc, 100);
  tcp_sack_init_rxt (bt_tc, 100);

  /* Rto loss above HighACK is retransmitted before new data */
  hole = scoreboard_get_hole (&default_tc->sack_sb, default_tc->sack_sb.cur_rxt_hole);
  hole = scoreboard_next_rxt_hole (&default_tc->sack_sb, hole, 1 /* have_unsent */, &default_rescue,
				   &default_limited);
  u8 have_range =
    tcp_bt_next_rxt_range (bt_tc, 1 /* have_unsent */, &bt_rescue, &bt_limited, &range);
  TCP_TEST (hole && have_range && hole->start == 100 && hole->end == 1000 && range.start == 100 &&
	      range.end == 1000,
	    "BT and scoreboard retransmit rto loss above HighACK: [%u,%u)", range.start, range.end);
  TCP_TEST (!default_rescue && !bt_rescue && !default_limited && !bt_limited,
	    "BT and scoreboard rto loss retransmit is not a rescue");

  /* Once the rto loss is discarded, the range is left to a rescue retransmit */
  tcp_sack_recompute_loss (default_tc);
  tcp_sack_recompute_loss (bt_tc);
  tcp_sack_init_rxt (default_tc, 100);
  tcp_sack_init_rxt (bt_tc, 100);

  hole = scoreboard_get_hole (&default_tc->sack_sb, default_tc->sack_sb.cur_rxt_hole);
  hole = scoreboard_next_rxt_hole (&default_tc->sack_sb, hole, 0 /* have_unsent */, &default_rescue,
				   &default_limited);
  have_range = tcp_bt_next_rxt_range (bt_tc, 0 /* have_unsent */, &bt_rescue, &bt_limited, &range);
  TCP_TEST (!hole && !have_range, "ordinary BT and scoreboard retransmit ranges are exhausted");
  TCP_TEST (default_rescue && bt_rescue, "BT and scoreboard request a rescue retransmit");
  TCP_TEST (default_limited && bt_limited, "BT and scoreboard report rescue send limiting");

  hole = scoreboard_last_hole (&default_tc->sack_sb);
  have_range = tcp_bt_last_rxt_range (bt_tc, &range);
  TCP_TEST (hole && have_range, "BT and scoreboard retain a rescue retransmit range");
  TCP_TEST (range.start == hole->start && range.end == hole->end && range.is_lost == hole->is_lost,
	    "BT rescue range matches default: [%u,%u)", range.start, range.end);

  n_bytes = clib_min (bt_tc->snd_mss, range.end - range.start);
  TCP_TEST (seq_geq (range.end, bt_tc->snd_una + n_bytes),
	    "BT rescue range produces a valid retransmit offset");
  offset = range.end - bt_tc->snd_una - n_bytes;
  TCP_TEST (offset == 800, "BT rescue retransmit offset is %u", offset);

  scoreboard_clear (&default_tc->sack_sb);
  pool_free (default_tc->sack_sb.holes);
  tcp_bt_cleanup (bt_tc);
  return 0;
}

/* Before the first SACK, HighACK must follow snd_una instead of retaining the
 * zeroed scoreboard value. Otherwise serial arithmetic can select Rule 3 for
 * upper-half initial sequence numbers instead of requesting Rule 4 rescue. */
static int
tcp_test_bt_initial_high_sacked (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_rxt_range_t range;
  const u32 base = 0x80001000;
  u8 can_rescue = 0, snd_limited = 0;

  tc->snd_mss = 100;
  tc->snd_una = tc->snd_nxt = base;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  TCP_TEST (tc->sack_sb.high_sacked == base, "BT initializes HighACK to snd_una: 0x%x",
	    tc->sack_sb.high_sacked);

  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_bt_init_rxt (tc, tc->snd_una);
  TCP_TEST (!tcp_bt_next_rxt_range (tc, 0, &can_rescue, &snd_limited, &range) && can_rescue &&
	      snd_limited,
	    "BT applies Rule 4 before SACK state at upper-half sequence base");

  tcp_bt_cleanup (tc);
  return 0;
}

/* Send len bytes of new data as one transmission at time t */
static void
tcp_test_sack_backend_send (tcp_connection_t *tc, tcp_test_sack_backend_t backend, f64 t, u32 len)
{
  tcp_test_set_time (tc->c_thread_index, t);
  if (backend == TCP_TEST_SACK_BACKEND_BT)
    tcp_bt_track_tx (tc, len);
  tc->snd_nxt += len;
}

static u8
tcp_test_sack_last_rxt (tcp_connection_t *tc, tcp_test_sack_backend_t backend,
			tcp_rxt_range_t *range)
{
  sack_scoreboard_hole_t *hole;

  if (backend == TCP_TEST_SACK_BACKEND_BT)
    return tcp_bt_last_rxt_range (tc, range);

  hole = scoreboard_last_hole (&tc->sack_sb);
  if (!hole)
    return 0;
  *range = hole->range;
  return 1;
}

/* NextSeg returns nothing once every lost range is retransmitted, whether the
 * rest is sacked or an rto marked everything lost, and with nothing
 * outstanding. Ranges that are not lost wait for unsent data (RFC 6675,
 * Rule 2). The byte tracker must select what the scoreboard selects. */
static int
tcp_test_bt_next_rxt_none (tcp_test_sack_backend_t backend)
{
  const char *name = tcp_test_sack_backend_names[backend];
  tcp_connection_t _tc, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_rxt_range_t range;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  u8 have_range, can_rescue;
  u32 seq;
  int rv = 1;

  /* All but the first segment is sacked, so the first is lost */
  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_nxt = 1000;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tcp_test_sack_backend_init (tc, backend);
  block = (sack_block_t) { 100, 1000 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);
  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_init_rxt (tc, tc->snd_una);
  have_range = tcp_test_sack_next_rxt (tc, backend, 0 /* have_unsent */, &range, &can_rescue);
  if (!TCP_TEST_I (have_range && range.start == 0 && range.end == 100 && range.is_lost,
		   "%s: the lost head is selected [%u, %u)", name, range.start, range.end))
    goto done;

  tcp_test_track_rxt (tc, 0, 100);
  sb->high_rxt = 100;
  have_range = tcp_test_sack_next_rxt (tc, backend, 0 /* have_unsent */, &range, &can_rescue);
  if (!TCP_TEST_I (!have_range && !can_rescue,
		   "%s: with the lost head resent and the rest sacked nothing is left", name))
    goto done;

  /* An rto marks everything lost and it is resent one segment at a time */
  tcp_test_sack_backend_cleanup (tc, backend);
  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_nxt = 300;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  tcp_test_sack_backend_init (tc, backend);
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_rxt_mark_lost (tc);
  tcp_sack_init_rxt (tc, tc->snd_una);
  for (seq = 0; seq < 300; seq += 100)
    {
      have_range = tcp_test_sack_next_rxt (tc, backend, 0 /* have_unsent */, &range, &can_rescue);
      if (!TCP_TEST_I (have_range && range.start == seq && range.end == 300 && range.is_lost,
		       "%s: rto loss resumes at %u [%u, %u)", name, seq, range.start, range.end))
	goto done;
      tcp_test_track_rxt (tc, seq, seq + 100);
      sb->high_rxt = seq + 100;
    }
  have_range = tcp_test_sack_next_rxt (tc, backend, 0 /* have_unsent */, &range, &can_rescue);
  if (!TCP_TEST_I (!have_range && !can_rescue, "%s: nothing is left once all rto loss is resent",
		   name))
    goto done;

  /* A sack too small to mark the hole below it lost */
  tcp_test_sack_backend_cleanup (tc, backend);
  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_nxt = 1000;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tcp_test_sack_backend_init (tc, backend);
  block = (sack_block_t) { 500, 600 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);
  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_init_rxt (tc, tc->snd_una);
  have_range = tcp_test_sack_next_rxt (tc, backend, 1 /* have_unsent */, &range, &can_rescue);
  if (!TCP_TEST_I (!have_range && !can_rescue,
		   "%s: unsent data goes before a hole that is not lost", name))
    goto done;
  have_range = tcp_test_sack_next_rxt (tc, backend, 0 /* have_unsent */, &range, &can_rescue);
  if (!TCP_TEST_I (have_range && range.start == 0 && range.end == 500 && !range.is_lost,
		   "%s: without unsent data the hole below the sack is resent [%u, %u)", name,
		   range.start, range.end))
    goto done;

  /* Only a fin is outstanding. There is nothing to retransmit or rescue */
  tcp_test_sack_backend_cleanup (tc, backend);
  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_una = tc->snd_nxt = 1000;
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  tcp_test_sack_backend_init (tc, backend);
  tc->snd_nxt += 1;
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_init_rxt (tc, tc->snd_una);
  if (!TCP_TEST_I (sb->high_rxt == 1000 && sb->rescue_rxt == 1000,
		   "%s: with only a fin outstanding HighRxt starts at snd_una (%u, rescue %u)",
		   name, sb->high_rxt, sb->rescue_rxt))
    goto done;
  if (backend == TCP_TEST_SACK_BACKEND_BT &&
      !TCP_TEST_I (tc->bt->cur_rxt == TCP_BTS_INVALID_INDEX,
		   "%s: with only a fin outstanding there is no retransmit cursor", name))
    goto done;
  have_range = tcp_test_sack_next_rxt (tc, backend, 0 /* have_unsent */, &range, &can_rescue);
  if (!TCP_TEST_I (!have_range && !can_rescue && !tcp_test_sack_last_rxt (tc, backend, &range),
		   "%s: with only a fin outstanding there is no range to resend", name))
    goto done;

  rv = 0;

done:
  tcp_test_sack_backend_cleanup (tc, backend);
  return rv;
}

/* The rescue range is the last unsacked range. It ends below a sacked tail
 * and starts where the unsacked bytes do, across all the transmissions that
 * sent them. */
static int
tcp_test_bt_last_rxt_range (tcp_test_sack_backend_t backend)
{
  const char *name = tcp_test_sack_backend_names[backend];
  tcp_connection_t _tc, *tc = &_tc;
  tcp_rxt_range_t range;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  u8 have_range;
  int rv = 1;

  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tcp_test_sack_backend_init (tc, backend);
  tcp_test_sack_backend_send (tc, backend, 1, 200);
  tcp_test_sack_backend_send (tc, backend, 2, 200);
  tcp_test_sack_backend_send (tc, backend, 3, 100);
  if (backend == TCP_TEST_SACK_BACKEND_BT &&
      !TCP_TEST_I (pool_elts (tc->bt->samples) == 3, "%s: three transmissions are tracked", name))
    goto done;

  block = (sack_block_t) { 400, 500 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);
  have_range = tcp_test_sack_last_rxt (tc, backend, &range);
  if (!TCP_TEST_I (have_range && range.start == 0 && range.end == 400 && !range.is_lost,
		   "%s: the rescue range ends below the sacked tail [%u, %u)", name, range.start,
		   range.end))
    goto done;

  /* Everything acked, so there is no rescue range */
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, 500, &ac);
  tc->snd_una = 500;
  if (!TCP_TEST_I (!tcp_test_sack_last_rxt (tc, backend, &range),
		   "%s: with everything acked there is no rescue range", name))
    goto done;

  rv = 0;

done:
  tcp_test_sack_backend_cleanup (tc, backend);
  return rv;
}

/* Until reneging is handled, a sacked head stays sacked. The retransmit
 * cursor and HighRxt start after it, at the first byte that is not sacked. */
static int
tcp_test_bt_init_rxt_sacked_head (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_ack_ctx_t ac = {};
  tcp_bt_sample_t *bts;
  sack_block_t block;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 1000);
  tc->snd_nxt = 1000;

  block = (sack_block_t) { 500, 600 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);

  /* The ack stops at the sacked block */
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, 500, &ac);
  tc->snd_una = 500;
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST ((bts->flags & TCP_BTS_IS_SACKED) && tcp_scoreboard_is_reneging (sb),
	    "BT keeps the sacked head and flags reneging");

  tcp_bt_init_rxt (tc, tc->snd_una);
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->cur_rxt);
  TCP_TEST (bts->min_seq == 600 && sb->high_rxt == 600 && sb->rescue_rxt == 600 &&
	      tc->bt->cur_rxt_end == 600,
	    "BT starts retransmits after the sacked head (cursor %u, HighRxt %u)", bts->min_seq,
	    sb->high_rxt);

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* An rto head retransmit always covers a full mss, so it spans bytes the peer
 * already sacked as soon as the first outstanding sample is shorter than mss.
 * Those bytes must keep their sacked classification and both aggregates must
 * stay in step with the samples, exactly as the hole scoreboard keeps them:
 * there sacked ranges are the gaps between holes, so a retransmit can never
 * rewrite them. */
static int
tcp_test_bt_rxt_over_sacked (void)
{
  tcp_connection_t _default_tc = {}, _bt_tc = {};
  tcp_connection_t *default_tc = &_default_tc, *bt_tc = &_bt_tc;
  tcp_ack_ctx_t default_ac, bt_ac;
  sack_block_t block;

  default_tc->snd_mss = bt_tc->snd_mss = 100;
  default_tc->snd_nxt = 1000;
  default_tc->rcv_opts.flags = bt_tc->rcv_opts.flags =
    TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&default_tc->sack_sb);
  scoreboard_init (&bt_tc->sack_sb);
  tcp_bt_init (bt_tc);
  tcp_bt_track_tx (bt_tc, 1000);
  bt_tc->snd_nxt = 1000;

  /*
   * Sack a block that starts mid-segment so the head sample is under mss
   */
  block = (sack_block_t) { .start = 50, .end = 200 };
  vec_add1 (default_tc->rcv_opts.sacks, block);
  vec_add1 (bt_tc->rcv_opts.sacks, block);
  default_tc->rcv_opts.n_sack_blocks = bt_tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (default_tc, 0, &default_ac);
  tcp_test_rcv_sacks (bt_tc, 0, &bt_ac);

  TCP_TEST (bt_tc->sack_sb.sacked_bytes == default_tc->sack_sb.sacked_bytes &&
	      bt_tc->sack_sb.sacked_bytes == 150,
	    "BT sacked bytes match default before rto: %u", bt_tc->sack_sb.sacked_bytes);

  /*
   * Rto marks all unsacked data lost and rewinds the retransmit frontier
   */
  default_tc->flags = bt_tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  default_tc->snd_congestion = bt_tc->snd_congestion = 1000;
  tcp_sack_rxt_mark_lost (default_tc);
  tcp_sack_rxt_mark_lost (bt_tc);
  tcp_sack_init_rxt (default_tc, 0);
  tcp_sack_init_rxt (bt_tc, 0);

  TCP_TEST (bt_tc->sack_sb.lost_bytes == default_tc->sack_sb.lost_bytes &&
	      bt_tc->sack_sb.lost_bytes == 850,
	    "BT lost bytes match default after rto: %u", bt_tc->sack_sb.lost_bytes);

  /*
   * Head retransmit of one mss. It spans the sacked block, so BT may only
   * relabel the 50 bytes below it.
   */
  tcp_test_track_rxt (bt_tc, 0, 100);
  default_tc->sack_sb.high_rxt = bt_tc->sack_sb.high_rxt = 100;
  default_tc->sack_sb.rxt_frontier = 100;

  TCP_TEST (bt_tc->sack_sb.sacked_bytes == default_tc->sack_sb.sacked_bytes &&
	      bt_tc->sack_sb.sacked_bytes == 150,
	    "BT retains sacked bytes a head retransmit spans: %u", bt_tc->sack_sb.sacked_bytes);
  TCP_TEST (bt_tc->sack_sb.lost_bytes == default_tc->sack_sb.lost_bytes &&
	      bt_tc->sack_sb.lost_bytes == 850,
	    "BT lost bytes match default after head retransmit: %u", bt_tc->sack_sb.lost_bytes);
  TCP_TEST (tcp_bt_is_sane (bt_tc->bt), "BT range store sane after head retransmit");
  TCP_TEST (tcp_bt_is_sane_post_recovery (bt_tc),
	    "BT aggregates match samples after head retransmit");

  /*
   * Next ack. Drift in either aggregate shows up here as a mismatch against
   * the samples the byte tracker walks.
   */
  vec_reset_length (default_tc->rcv_opts.sacks);
  vec_reset_length (bt_tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = 300, .end = 400 };
  vec_add1 (default_tc->rcv_opts.sacks, block);
  vec_add1 (bt_tc->rcv_opts.sacks, block);
  default_tc->rcv_opts.n_sack_blocks = bt_tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (default_tc, 0, &default_ac);
  tcp_test_rcv_sacks (bt_tc, 0, &bt_ac);

  TCP_TEST (bt_tc->sack_sb.sacked_bytes == default_tc->sack_sb.sacked_bytes &&
	      bt_tc->sack_sb.sacked_bytes == 250,
	    "BT sacked bytes match default on next ack: %u", bt_tc->sack_sb.sacked_bytes);
  TCP_TEST (bt_tc->sack_sb.lost_bytes == default_tc->sack_sb.lost_bytes &&
	      bt_tc->sack_sb.lost_bytes == 750,
	    "BT lost bytes match default on next ack: %u", bt_tc->sack_sb.lost_bytes);
  TCP_TEST (bt_ac.last_sacked_bytes == default_ac.last_sacked_bytes &&
	      bt_ac.last_lost == default_ac.last_lost,
	    "BT per-ack deltas match default on next ack");
  TCP_TEST (tcp_bt_is_sane_post_recovery (bt_tc), "BT aggregates match samples on next ack");

  scoreboard_clear (&default_tc->sack_sb);
  pool_free (default_tc->sack_sb.holes);
  vec_free (default_tc->rcv_opts.sacks);
  vec_free (bt_tc->rcv_opts.sacks);
  tcp_bt_cleanup (bt_tc);
  return 0;
}

/* Same invariant on the path that extends the previous retransmit sample
 * instead of allocating a new one. */
static int
tcp_test_bt_rxt_merge_over_sacked (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac;
  sack_block_t block;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 1000);
  tc->snd_nxt = 1000;

  block = (sack_block_t) { .start = 200, .end = 300 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (tc->sack_sb.sacked_bytes == 100, "sacked bytes are %u", tc->sack_sb.sacked_bytes);

  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->snd_congestion = 1000;
  tcp_sack_rxt_mark_lost (tc);
  tcp_sack_init_rxt (tc, 0);
  TCP_TEST (tc->sack_sb.lost_bytes == 900, "lost bytes are %u", tc->sack_sb.lost_bytes);

  /* Retransmit the head, then a contiguous range that runs into the sacked
   * block. The second call extends the sample the first one allocated. */
  tcp_test_track_rxt (tc, 0, 50);
  tcp_test_track_rxt (tc, 50, 250);

  TCP_TEST (tc->sack_sb.sacked_bytes == 100,
	    "BT retains sacked bytes a merged retransmit spans: %u", tc->sack_sb.sacked_bytes);
  TCP_TEST (tc->sack_sb.lost_bytes == 900, "BT lost bytes survive a merged retransmit: %u",
	    tc->sack_sb.lost_bytes);
  TCP_TEST (tcp_bt_is_sane (tc->bt), "BT range store sane after merged retransmit");
  TCP_TEST (tcp_bt_is_sane_post_recovery (tc),
	    "BT aggregates match samples after merged retransmit");

  /* Retransmitting only sacked bytes must be a no-op for the aggregates */
  tcp_test_track_rxt (tc, 200, 300);
  TCP_TEST (tc->sack_sb.sacked_bytes == 100 && tc->sack_sb.lost_bytes == 900,
	    "BT aggregates unchanged by a fully sacked retransmit: %u/%u", tc->sack_sb.sacked_bytes,
	    tc->sack_sb.lost_bytes);
  TCP_TEST (tcp_bt_is_sane (tc->bt), "BT range store sane after fully sacked retransmit");
  TCP_TEST (tcp_bt_is_sane_post_recovery (tc),
	    "BT aggregates match samples after fully sacked retransmit");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* Contiguous retransmits may coalesce within a loss class, but must preserve a
 * boundary between lost and not-lost source samples. */
static int
tcp_test_bt_rxt_merge_loss_boundary (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_bt_sample_t *bts, *next;
  u32 i, now;

  for (i = 0; i < 2; i++)
    {
      clib_memset (tc, 0, sizeof (*tc));
      tc->snd_mss = 100;
      scoreboard_init (&tc->sack_sb);
      tcp_bt_init (tc);

      now = 1 + 3 * i;
      tcp_test_set_time (tc->c_thread_index, now);
      tcp_bt_track_tx (tc, 50);
      tc->snd_nxt = 50;
      tcp_test_set_time (tc->c_thread_index, now + 1);
      tcp_bt_track_tx (tc, 50);
      tc->snd_nxt = 100;

      bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
      if (i)
	bts = pool_elt_at_index (tc->bt->samples, bts->next);
      bts->flags |= TCP_BTS_IS_LOST;
      tc->sack_sb.lost_bytes = 50;

      tcp_test_set_time (tc->c_thread_index, now + 2);
      tcp_test_track_rxt (tc, 0, 25);
      tcp_test_track_rxt (tc, 25, 100);

      bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
      next = pool_elt_at_index (tc->bt->samples, bts->next);
      TCP_TEST (bts->min_seq == 0 && bts->max_seq == 50 && (bts->flags & TCP_BTS_IS_RXT) &&
		  !!(bts->flags & TCP_BTS_IS_LOST) == !i,
		"BT preserves first loss class across merged retransmits");
      TCP_TEST (next->min_seq == 50 && next->max_seq == 100 && (next->flags & TCP_BTS_IS_RXT) &&
		  !!(next->flags & TCP_BTS_IS_LOST) == !!i,
		"BT preserves second loss class across merged retransmits");
      TCP_TEST (tc->sack_sb.lost_bytes == 50 && pool_elts (tc->bt->samples) == 2,
		"BT preserves the loss boundary and aggregate: %u", tc->sack_sb.lost_bytes);
      TCP_TEST (tcp_bt_is_sane (tc->bt) && tcp_bt_is_sane_post_recovery (tc),
		"BT aggregates match retransmit samples across a loss boundary");

      tcp_bt_cleanup (tc);
    }
  return 0;
}

/* A retransmit crossing a SACKed island must also relabel the unsacked suffix
 * that went on the wire. Otherwise its delivery is not counted as a
 * retransmission and its original RTT sample remains eligible. */
static int
tcp_test_bt_rxt_across_sacked_island (void)
{
  tcp_connection_t _default_tc = {}, _bt_tc = {};
  tcp_connection_t *default_tc = &_default_tc, *bt_tc = &_bt_tc;
  tcp_ack_ctx_t default_ac, bt_ac;
  tcp_bt_sample_t *bts;
  sack_block_t block;

  default_tc->snd_mss = bt_tc->snd_mss = 100;
  default_tc->snd_nxt = 200;
  default_tc->rcv_opts.flags = bt_tc->rcv_opts.flags =
    TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&default_tc->sack_sb);
  scoreboard_init (&bt_tc->sack_sb);
  tcp_bt_init (bt_tc);
  tcp_bt_track_tx (bt_tc, 200);
  bt_tc->snd_nxt = 200;

  block = (sack_block_t) { .start = 40, .end = 60 };
  vec_add1 (default_tc->rcv_opts.sacks, block);
  vec_add1 (bt_tc->rcv_opts.sacks, block);
  default_tc->rcv_opts.n_sack_blocks = bt_tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (default_tc, 0, &default_ac);
  tcp_test_rcv_sacks (bt_tc, 0, &bt_ac);

  default_tc->flags = bt_tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  default_tc->snd_congestion = bt_tc->snd_congestion = 200;
  tcp_sack_rxt_mark_lost (default_tc);
  tcp_sack_rxt_mark_lost (bt_tc);
  tcp_sack_init_rxt (default_tc, 0);
  tcp_sack_init_rxt (bt_tc, 0);

  /* The RTO segment covers unsacked bytes on both sides of the SACKed island. */
  tcp_test_track_rxt (bt_tc, 0, 100);
  default_tc->sack_sb.high_rxt = bt_tc->sack_sb.high_rxt = 100;
  default_tc->sack_sb.rxt_frontier = 100;

  bts = pool_elt_at_index (bt_tc->bt->samples, bt_tc->bt->head);
  TCP_TEST (bts->min_seq == 0 && bts->max_seq == 40 && (bts->flags & TCP_BTS_IS_RXT),
	    "BT tracks retransmitted prefix [0,40)");
  bts = pool_elt_at_index (bt_tc->bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 40 && bts->max_seq == 60 && (bts->flags & TCP_BTS_IS_SACKED),
	    "BT preserves SACKed island [40,60)");
  bts = pool_elt_at_index (bt_tc->bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 60 && bts->max_seq == 100 && (bts->flags & TCP_BTS_IS_RXT),
	    "BT tracks retransmitted suffix [60,100)");

  vec_reset_length (default_tc->rcv_opts.sacks);
  vec_reset_length (bt_tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = 60, .end = 100 };
  vec_add1 (default_tc->rcv_opts.sacks, block);
  vec_add1 (bt_tc->rcv_opts.sacks, block);
  default_tc->rcv_opts.n_sack_blocks = bt_tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (default_tc, 0, &default_ac);
  tcp_test_rcv_sacks (bt_tc, 0, &bt_ac);

  TCP_TEST (bt_ac.rxt_sacked == default_ac.rxt_sacked && bt_ac.rxt_sacked == 40,
	    "BT counts retransmitted suffix delivery: %u", bt_ac.rxt_sacked);
  TCP_TEST (bt_ac.flags & TCP_BTS_IS_RXT, "BT marks the suffix rate sample as RTT-ambiguous");
  TCP_TEST (tcp_bt_is_sane (bt_tc->bt) && tcp_bt_is_sane_post_recovery (bt_tc),
	    "BT remains sane after SACKing retransmitted suffix");

  scoreboard_clear (&default_tc->sack_sb);
  pool_free (default_tc->sack_sb.holes);
  vec_free (default_tc->rcv_opts.sacks);
  vec_free (bt_tc->rcv_opts.sacks);
  tcp_bt_cleanup (bt_tc);
  return 0;
}

static int
tcp_test_bt_rxt_merge_flags (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_bt_sample_t *bts;

  tcp_bt_init (tc);
  tc->app_limited = 0;
  tcp_test_set_time (tc->c_thread_index, 1);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 100;

  /* Contiguous retransmits at the same timestamp may only be coalesced when
   * the resulting samples carry identical delivery-rate metadata. */
  tcp_test_set_time (tc->c_thread_index, 2);
  tcp_test_track_rxt (tc, 0, 50);
  tc->app_limited = 1;
  tcp_test_track_rxt (tc, 50, 100);

  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->min_seq == 0 && bts->max_seq == 50 && (bts->flags & TCP_BTS_IS_RXT) &&
	      !(bts->flags & TCP_BTS_IS_APP_LIMITED),
	    "BT retains non-app-limited retransmit [0:50]");
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 50 && bts->max_seq == 100 &&
	      (bts->flags & (TCP_BTS_IS_RXT | TCP_BTS_IS_APP_LIMITED)) ==
		(TCP_BTS_IS_RXT | TCP_BTS_IS_APP_LIMITED),
	    "BT retains app-limited retransmit [50:100]");
  TCP_TEST (pool_elts (tc->bt->samples) == 2 && tcp_bt_is_sane (tc->bt),
	    "BT keeps incompatible retransmit samples separate");

  tcp_bt_cleanup (tc);
  return 0;
}

/* A retransmit strictly inside an original transmission splits it in three.
 * The piece above the retransmit keeps the original send state and the next
 * transmission now follows that piece. */
static int
tcp_test_bt_rxt_inside_sample (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_bt_sample_t *bts, *next;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_test_set_time (tc->c_thread_index, 1);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;
  tcp_test_set_time (tc->c_thread_index, 2);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 400;

  tcp_test_set_time (tc->c_thread_index, 3);
  tcp_test_track_rxt (tc, 100, 200);
  TCP_TEST (pool_elts (tc->bt->samples) == 4 && tcp_bt_is_sane (tc->bt),
	    "BT splits the transmission around the retransmit");
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->min_seq == 0 && bts->max_seq == 100 && !(bts->flags & TCP_BTS_IS_RXT) &&
	      bts->tx_time == 1,
	    "BT keeps the original prefix [%u, %u)", bts->min_seq, bts->max_seq);
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 100 && bts->max_seq == 200 && (bts->flags & TCP_BTS_IS_RXT) &&
	      bts->tx_time == 3,
	    "BT tracks the retransmit [%u, %u)", bts->min_seq, bts->max_seq);
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 200 && bts->max_seq == 300 && !(bts->flags & TCP_BTS_IS_RXT) &&
	      bts->tx_time == 1,
	    "BT keeps the original suffix [%u, %u)", bts->min_seq, bts->max_seq);
  next = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (next->min_seq == 300 && next->prev == bts - tc->bt->samples &&
	      tc->bt->tail == next - tc->bt->samples,
	    "BT links the next transmission after the suffix");

  tcp_bt_cleanup (tc);
  return 0;
}

/* Acks in closing states move snd_una without the tracker, see
 * tcp_rcv_ack_no_cc, so a later retransmit can find the head sample still
 * starting below snd_una. The acked bytes leave the tracker and the loss
 * count. */
static int
tcp_test_bt_rxt_stale_head (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_ack_ctx_t ac = {};
  tcp_bt_sample_t *bts;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (sb);
  tcp_bt_init (tc);
  tcp_test_set_time (tc->c_thread_index, 1);
  tcp_bt_track_tx (tc, 400);
  tc->snd_nxt = 400;

  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_sack_rxt_mark_lost (tc);
  TCP_TEST (sb->lost_bytes == 400, "BT rto marks everything lost (%u)", sb->lost_bytes);

  tc->snd_una = 100;
  tcp_test_set_time (tc->c_thread_index, 2);
  tcp_test_track_rxt (tc, 100, 200);
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->min_seq == 100 && bts->max_seq == 200 && (bts->flags & TCP_BTS_IS_RXT),
	    "BT drops the acked bytes before the retransmit [%u, %u)", bts->min_seq, bts->max_seq);
  TCP_TEST (sb->lost_bytes == 300 && tcp_bt_is_sane (tc->bt) && tcp_bt_is_sane_post_recovery (tc),
	    "BT no longer counts the acked bytes lost (%u)", sb->lost_bytes);

  /* An ack through the tracker keeps the counts in step */
  tcp_test_rcv_sacks (tc, 300, &ac);
  tc->snd_una = 300;
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->min_seq == 300 && sb->lost_bytes == 100 && tcp_bt_is_sane (tc->bt) &&
	      tcp_bt_is_sane_post_recovery (tc),
	    "BT keeps the loss count after the next ack (%u)", sb->lost_bytes);

  tcp_bt_cleanup (tc);
  return 0;
}

/* Only a sequence number strictly inside a sample splits it. Anything else,
 * including a connection without a tracker, is a no-op. */
static int
tcp_test_bt_split_at (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_bt_sample_t *bts, *next;
  u32 seqs[] = { 900, 1000, 1100, 1200 }, i;

  tc->snd_una = tc->snd_nxt = 1000;
  tcp_bt_split_at (tc, 1050);
  TCP_TEST (!tc->bt, "BT split without a tracker is a no-op");

  tcp_bt_init (tc);
  tcp_bt_split_at (tc, 1050);
  TCP_TEST (pool_elts (tc->bt->samples) == 0 && tcp_bt_is_sane (tc->bt),
	    "BT split of an empty tracker is a no-op");

  tcp_test_set_time (tc->c_thread_index, 1);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 1100;
  for (i = 0; i < ARRAY_LEN (seqs); i++)
    tcp_bt_split_at (tc, seqs[i]);
  TCP_TEST (pool_elts (tc->bt->samples) == 1 && tcp_bt_is_sane (tc->bt),
	    "BT does not split at the edges of a sample or outside it");

  tcp_bt_split_at (tc, 1050);
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  next = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (pool_elts (tc->bt->samples) == 2 && bts->min_seq == 1000 && bts->max_seq == 1050 &&
	      next->min_seq == 1050 && next->max_seq == 1100 && next->tx_time == bts->tx_time &&
	      tcp_bt_is_sane (tc->bt),
	    "BT splits a sample at an interior sequence number");

  tcp_bt_cleanup (tc);
  return 0;
}

static int
tcp_test_bt_dsack (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_bt_sample_t *bts;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;

  tc->snd_mss = 100;
  tc->snd_una = tc->snd_nxt = 1000;
  tc->snd_wnd_max = 1000;
  tc->snd_congestion = 1600;
  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 600);
  tc->snd_nxt = 1600;

  tc->flags = 0;
  tcp_test_track_rxt (tc, 1100, 1200);
  TCP_TEST (!tcp_dsack_has_undo (tc),
	    "BT does not account retransmission outside congestion recovery");
  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tcp_dsack_recovery_init (tc);
  TCP_TEST (tcp_dsack_pending_bytes (tc) == 100 && tc->dsack_undo.start == 1000 &&
	      (tc->sack_sb.flags & TCP_DSACK_RXT_SEEN),
	    "BT seeds D-SACK accounting from an active retransmission");

  block = (sack_block_t) { .start = 950, .end = 1050 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { .start = 900, .end = 1100 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 2;
  tcp_test_ack_handle_feedback (tc, 900, &ac);
  TCP_TEST (!(ac.ack_flags & TCP_ACK_F_DSACK) && tcp_dsack_pending_bytes (tc) == 100 &&
	      !(tc->sack_sb.flags & TCP_DSACK_UNDO_DISABLED) && tcp_bt_is_sane (tc->bt),
	    "BT ignores snd_una-straddling D-SACK without changing the undo budget");
  vec_reset_length (tc->rcv_opts.sacks);

  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  clib_memset (&ac, 0, sizeof (ac));
  tcp_test_ack_handle_feedback (tc, 1300, &ac);
  tc->snd_una = 1300;
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->min_seq == tc->snd_una && tcp_dsack_pending_bytes (tc) == 100,
	    "BT frees ACKed samples and keeps the aggregate D-SACK undo budget");
  TCP_TEST (tcp_bt_is_sane (tc->bt), "BT range store sane after ACKed samples are freed");

  tc->snd_congestion = 1200;
  tcp_cong_recovery_off (tc);
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  clib_memset (&ac, 0, sizeof (ac));
  tcp_test_ack_handle_feedback (tc, 1400, &ac);
  tc->snd_una = 1400;
  TCP_TEST (tcp_dsack_has_undo (tc) && tcp_dsack_pending_bytes (tc) == 100,
	    "BT retains the D-SACK budget across ordinary post-recovery ACKs");

  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = 1100, .end = 1200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  clib_memset (&ac, 0, sizeof (ac));
  tcp_rcv_dsack (tc, 1200, &ac);
  TCP_TEST (ac.ack_flags & TCP_ACK_F_DSACK, "BT recognizes D-SACK for cumulatively ACKed bytes");
  TCP_TEST (!tcp_dsack_pending_bytes (tc), "BT accounts D-SACK evidence for ACKed samples");
  TCP_TEST (!(tc->sack_sb.flags & (TCP_DSACK_INELIGIBLE | TCP_DSACK_UNDO_DISABLED)),
	    "BT D-SACK budget remains undo eligible: 0x%x", tc->sack_sb.flags);
  TCP_TEST ((ac.ack_flags & (TCP_ACK_F_DSACK | TCP_ACK_F_DSACK_SPURIOUS)) ==
	      (TCP_ACK_F_DSACK | TCP_ACK_F_DSACK_SPURIOUS),
	    "BT aggregate duplicate feedback discharges the undo budget");

  /* A D-SACK can provisionally prove the retransmission spurious before the
   * BT ACK walk exposes reneging. The final ACK result must reflect both. */
  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  clib_memset (tc, 0, sizeof (*tc));
  tc->snd_mss = 100;
  tc->snd_una = 1000;
  tc->snd_nxt = 1600;
  tc->snd_wnd_max = 1000;
  tc->snd_congestion = 1600;
  tc->flags = TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tc->snd_nxt = tc->snd_una;
  tcp_bt_track_tx (tc, 600);
  tc->snd_nxt = 1600;
  tcp_test_track_rxt (tc, 1000, 1100);

  block = (sack_block_t) { .start = 1100, .end = 1200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST (tc->sack_sb.sacked_bytes == 100, "BT retains adjacent SACK history before D-SACK");

  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { .start = 1000, .end = 1100 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 1100, &ac);
  TCP_TEST ((ac.ack_flags & TCP_ACK_F_DSACK) && !(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) &&
	      tcp_scoreboard_is_reneging (&tc->sack_sb) &&
	      (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE) && !tcp_dsack_pending_bytes (tc) &&
	      tcp_bt_is_sane (tc->bt),
	    "same-ACK BT reneging revokes provisional D-SACK undo");

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* After reneging the peer can sack any part of what it still holds. A sack
 * of the front of a reneged range splits it, and as those bytes were
 * delivered before reneging they are not credited again. */
static int
tcp_test_bt_reneging_partial_resack (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_ack_ctx_t ac = {};
  tcp_bt_sample_t *bts, *next;
  sack_block_t block;

  tc->snd_mss = 100;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (sb);
  tcp_bt_init (tc);
  tcp_bt_track_tx (tc, 400);
  tc->snd_nxt = 400;

  block = (sack_block_t) { 100, 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 250, 350 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 2;
  tcp_test_rcv_sacks (tc, 0, &ac);
  TCP_TEST (tc->delivered == 200, "BT credits the sacked bytes (%lu)", tc->delivered);

  /* The ack stops at the first sacked block, so the peer reneged */
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, 100, &ac);
  tc->snd_una = 100;
  TCP_TEST (tcp_sack_handle_reneging (tc) && sb->sacked_bytes == 0 && sb->lost_bytes == 300 &&
	      tc->delivered == 300,
	    "BT marks everything lost on reneging (lost %u, delivered %lu)", sb->lost_bytes,
	    tc->delivered);

  block = (sack_block_t) { 250, 300 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 100, &ac);
  TCP_TEST (ac.last_sacked_bytes == 50 && ac.last_bytes_delivered == 50 &&
	      ac.acked_and_sacked == 0 && tc->delivered == 300,
	    "BT does not credit the re-sacked front again (sacked %u, already delivered %u, "
	    "delivered %lu)",
	    ac.last_sacked_bytes, ac.last_bytes_delivered, tc->delivered);

  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  while (bts->min_seq != 250 && bts->next != TCP_BTS_INVALID_INDEX)
    bts = pool_elt_at_index (tc->bt->samples, bts->next);
  next = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 250 && bts->max_seq == 300 && (bts->flags & TCP_BTS_IS_SACKED) &&
	      next->min_seq == 300 && next->max_seq == 350 &&
	      (next->flags & (TCP_BTS_IS_SACKED | TCP_BTS_IS_DELIVERED | TCP_BTS_IS_LOST)) ==
		(TCP_BTS_IS_DELIVERED | TCP_BTS_IS_LOST),
	    "BT splits the reneged range at the end of the re-sack");
  TCP_TEST (sb->sacked_bytes == 50 && sb->lost_bytes == 250 && tcp_bt_is_sane (tc->bt) &&
	      tcp_bt_is_sane_post_recovery (tc),
	    "BT counts the re-sacked front sacked, not lost (sacked %u, lost %u)", sb->sacked_bytes,
	    sb->lost_bytes);

  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  return 0;
}

/* A D-SACK earns credit only for bytes the tracker knows were retransmitted
 * or sacked. A range that runs past the tracked data is rejected whole. */
static int
tcp_test_bt_dsack_untracked (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  u32 rxt_bytes;

  tc->snd_mss = 100;
  tc->snd_una = tc->snd_nxt = 1000;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_test_set_time (tc->c_thread_index, 1);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 1300;
  tcp_test_set_time (tc->c_thread_index, 2);
  tcp_test_track_rxt (tc, 1100, 1300);

  TCP_TEST (tcp_bt_dsack_matches (tc, 1100, 1300, &rxt_bytes) && rxt_bytes == 200,
	    "BT credits a retransmitted range (%u)", rxt_bytes);
  TCP_TEST (!tcp_bt_dsack_matches (tc, 1000, 1200, &rxt_bytes),
	    "BT rejects a range with bytes neither retransmitted nor sacked");
  TCP_TEST (!tcp_bt_dsack_matches (tc, 1100, 1400, &rxt_bytes),
	    "BT rejects a range that ends past the tracked data");
  TCP_TEST (!tcp_bt_dsack_matches (tc, 1300, 1400, &rxt_bytes),
	    "BT rejects a range above the tracked data");

  tcp_bt_cleanup (tc);
  return 0;
}

/* The tests rely on the sanity checks, so they must reject a corrupted
 * tracker. Break one invariant at a time and restore it. */
static int
tcp_test_bt_sanity_checks (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_bt_sample_t *a, *b, *c;
  tcp_byte_tracker_t *bt;
  u32 ai, bi, ci, free_index, i;
  u8 sane;

  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  bt = tc->bt;
  for (i = 0; i < 3; i++)
    {
      tcp_test_set_time (tc->c_thread_index, i + 1);
      tcp_bt_track_tx (tc, 100);
      tc->snd_nxt += 100;
    }
  TCP_TEST (pool_elts (bt->samples) == 3 && tcp_bt_is_sane (bt) &&
	      tcp_bt_is_sane_post_recovery (tc),
	    "BT tracks three sane samples");

  pool_get (bt->samples, a);
  free_index = a - bt->samples;
  sane = tcp_bt_is_sane (bt);
  pool_put_index (bt->samples, free_index);
  TCP_TEST (!sane, "BT sanity catches a sample missing from the lookup tree");

  ai = bt->head;
  a = pool_elt_at_index (bt->samples, ai);
  bi = a->next;
  b = pool_elt_at_index (bt->samples, bi);
  ci = b->next;
  c = pool_elt_at_index (bt->samples, ci);

  bt->head = TCP_BTS_INVALID_INDEX;
  sane = tcp_bt_is_sane (bt);
  bt->head = ai;
  TCP_TEST (!sane, "BT sanity catches a tail without a head");
  bt->head = bt->tail = TCP_BTS_INVALID_INDEX;
  sane = tcp_bt_is_sane (bt);
  bt->head = ai;
  bt->tail = ci;
  TCP_TEST (!sane, "BT sanity catches samples without a head");
  bt->tail = free_index;
  sane = tcp_bt_is_sane (bt);
  bt->tail = ci;
  TCP_TEST (!sane, "BT sanity catches a tail that is not a sample");
  a->prev = ci;
  sane = tcp_bt_is_sane (bt);
  a->prev = TCP_BTS_INVALID_INDEX;
  TCP_TEST (!sane, "BT sanity catches a head with a previous sample");
  b->min_seq = 250;
  sane = tcp_bt_is_sane (bt);
  b->min_seq = 100;
  TCP_TEST (!sane, "BT sanity catches a sample the lookup tree does not find");
  c->prev = ai;
  sane = tcp_bt_is_sane (bt);
  c->prev = bi;
  TCP_TEST (!sane, "BT sanity catches a broken previous link");
  b->min_seq = 0;
  sane = tcp_bt_is_sane (bt);
  b->min_seq = 100;
  TCP_TEST (!sane, "BT sanity catches samples out of sequence order");
  bt->tail = bi;
  sane = tcp_bt_is_sane (bt);
  bt->tail = ci;
  TCP_TEST (!sane, "BT sanity catches a tail that is not the last sample");
  c->next = free_index;
  sane = tcp_bt_is_sane (bt);
  c->next = TCP_BTS_INVALID_INDEX;
  TCP_TEST (!sane, "BT sanity catches a last sample with a next link");
  TCP_TEST (tcp_bt_is_sane (bt), "BT sanity accepts the restored tracker");

  tc->snd_una = 50;
  sane = tcp_bt_is_sane_post_recovery (tc);
  tc->snd_una = 0;
  TCP_TEST (!sane, "BT post recovery sanity catches samples below snd_una");
  tc->snd_nxt = 250;
  sane = tcp_bt_is_sane_post_recovery (tc);
  tc->snd_nxt = 300;
  TCP_TEST (!sane, "BT post recovery sanity catches samples above snd_nxt");
  bt->sack_loss_high = 150;
  sane = tcp_bt_is_sane_post_recovery (tc);
  bt->sack_loss_high = 0;
  TCP_TEST (!sane, "BT post recovery sanity catches unmarked samples below the loss boundary");
  tc->sack_sb.lost_bytes = 100;
  sane = tcp_bt_is_sane_post_recovery (tc);
  tc->sack_sb.lost_bytes = 0;
  TCP_TEST (!sane, "BT post recovery sanity catches a loss count the samples do not match");
  TCP_TEST (tcp_bt_is_sane_post_recovery (tc),
	    "BT post recovery sanity accepts the restored state");

  tcp_bt_cleanup (tc);
  return 0;
}

static int
tcp_test_bt_toggle (void)
{
  tcp_connection_t _tc = {}, *tc = &_tc;

  tc->snd_una = 100;
  tc->snd_nxt = 200;
  TCP_TEST (tcp_bt_enable (tc, 0) == 0 && tc->bt == 0,
	    "disabled byte tracker is a no-op with data in flight");
  TCP_TEST (tcp_bt_enable (tc, 1) == -1 && tc->bt == 0,
	    "cannot enable byte tracker with data in flight");

  tc->snd_nxt = tc->snd_una;
  TCP_TEST (tcp_bt_enable (tc, 1) == 0 && tc->bt != 0 && !tcp_rack_enabled (tc),
	    "can enable byte tracker with an empty flight");

  tc->cfg_flags |= TCP_CFG_F_RACK;
  TCP_TEST (tcp_bt_enable (tc, 0) == -1 && tc->bt != 0,
	    "cannot disable byte tracker while RACK requires it");
  tc->cfg_flags &= ~TCP_CFG_F_RACK;

  tc->snd_nxt = 200;
  TCP_TEST (tcp_bt_enable (tc, 1) == 0 && tc->bt != 0,
	    "enabled byte tracker is a no-op with data in flight");
  TCP_TEST (tcp_bt_enable (tc, 0) == -1 && tc->bt != 0,
	    "cannot disable byte tracker with data in flight");

  tc->snd_una = tc->snd_nxt;
  TCP_TEST (tcp_bt_enable (tc, 0) == 0 && tc->bt == 0,
	    "can disable byte tracker with an empty flight");
  return 0;
}

static int
tcp_test_bt (vlib_main_t * vm, unformat_input_t * input)
{
  clib_thread_index_t thread_index = 0;
  tcp_ack_ctx_t _ac = { 0 }, *ac = &_ac;
  tcp_connection_t _tc, *tc = &_tc;
  fifo_segment_create_args_t _a, *a = &_a;
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  int __clib_unused verbose = 0, i, rv;
  fifo_segment_t *fs;
  tcp_byte_tracker_t *bt;
  session_t *s;
  tcp_bt_sample_t *bts;
  sack_block_t block;
  u32 head;
  u8 *bt_fmt __clib_vec_auto_free = 0;

  if (tcp_test_bt_sanity_checks ())
    return 1;
  if (tcp_test_bt_toggle ())
    return 1;
  if (tcp_test_sack_backends ())
    return 1;
  if (tcp_test_bt_scoreboard_random (0, 0x12345678, TCP_TEST_BT_SB_OPEN) ||
      tcp_test_bt_scoreboard_random (0xfffff000, 0x87654321, TCP_TEST_BT_SB_OPEN) ||
      tcp_test_bt_scoreboard_random (0, 0x31415926, TCP_TEST_BT_SB_RECOVERY) ||
      tcp_test_bt_scoreboard_random (0xfffff000, 0x27182818, TCP_TEST_BT_SB_RECOVERY) ||
      tcp_test_bt_scoreboard_random (0, 0x31415926, TCP_TEST_BT_SB_RESCUE))
    return 1;
  if (tcp_test_bt_retransmit_ranges ())
    return 1;
  if (tcp_test_bt_cumulative_ack () || tcp_test_bt_reneging_delivery () ||
      tcp_test_bt_repeat_sack () || tcp_test_bt_sack_bridge () ||
      tcp_test_bt_incremental_sack_loss () || tcp_test_bt_retransmit_range_cache () ||
      tcp_test_bt_retransmit_range_cache_skip_sacked ())
    return 1;
  if (tcp_test_bt_reorder ())
    return 1;
  if (tcp_test_bt_rescue_range () || tcp_test_bt_initial_high_sacked ())
    return 1;
  if (tcp_test_bt_next_rxt_none (TCP_TEST_SACK_BACKEND_SCOREBOARD) ||
      tcp_test_bt_next_rxt_none (TCP_TEST_SACK_BACKEND_BT) ||
      tcp_test_bt_last_rxt_range (TCP_TEST_SACK_BACKEND_SCOREBOARD) ||
      tcp_test_bt_last_rxt_range (TCP_TEST_SACK_BACKEND_BT) || tcp_test_bt_init_rxt_sacked_head ())
    return 1;
  if (tcp_test_bt_rxt_over_sacked () || tcp_test_bt_rxt_merge_over_sacked () ||
      tcp_test_bt_rxt_merge_loss_boundary () || tcp_test_bt_rxt_across_sacked_island ())
    return 1;
  if (tcp_test_bt_rxt_merge_flags ())
    return 1;
  if (tcp_test_bt_rxt_inside_sample () || tcp_test_bt_rxt_stale_head () || tcp_test_bt_split_at ())
    return 1;
  if (tcp_test_bt_dsack ())
    return 1;
  if (tcp_test_bt_reneging_partial_resack () || tcp_test_bt_dsack_untracked ())
    return 1;

  /* Init data structures */
  memset (tc, 0, sizeof (*tc));
  tcp_bt_init (tc);
  bt = tc->bt;

  /* 1) track first burst at time 1 */
  /* [] --> [0:100] */
  tcp_test_set_time (thread_index, 1);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 1, "should have 1 sample");
  bts = pool_elt_at_index (bt->samples, bt->head);
  head = bt->head;
  TCP_TEST (bts->min_seq == tc->snd_una, "min seq should be snd_una");
  TCP_TEST (bts->next == TCP_BTS_INVALID_INDEX, "next should be invalid");
  TCP_TEST (bts->prev == TCP_BTS_INVALID_INDEX, "prev should be invalid");
  TCP_TEST (bts->tx_time == 1, "tx time should be 1");
  TCP_TEST (!(bts->flags & TCP_BTS_IS_RXT), "not retransmitted");
  TCP_TEST (!(bts->flags & TCP_BTS_IS_SACKED), "not sacked");

  /* 2) track second butst at time 2 */
  /* --> [0:100][100:200] */
  tcp_test_set_time (thread_index, 2);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 2, "should have 2 samples");
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (head == bt->head, "head is not updated");
  TCP_TEST (bts->min_seq == tc->snd_una, "min seq should be snd_una");
  TCP_TEST (bts->tx_time == 1, "tx time of head should be 1");

  /* 3) acked partially at time 3 */
  /* ACK:150 */
  /* --> [150:200] */
  tcp_test_set_time (thread_index, 3);
  memset (ac, 0, sizeof (*ac));
  tcp_test_ack_handle_feedback (tc, 150, ac);
  tc->snd_una = 150;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 1, "should have 1 sample");
  TCP_TEST (head != bt->head, "head is updated");
  head = bt->head;
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (bts->min_seq == tc->snd_una, "min seq should be snd_una");
  TCP_TEST (bts->tx_time == 2, "tx time should be 2");

  /* 4) track another burst at time 4 */
  /* --> [150:200][200:300] */
  tcp_test_set_time (thread_index, 4);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 2, "should have 2 samples");
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (head == bt->head, "head is not updated");
  TCP_TEST (bts->min_seq == tc->snd_una, "min seq should be snd_una");
  TCP_TEST (bts->tx_time == 2, "tx time of head should be 2");

  /* 5) track another burst at time 5 */
  /* --> [150:200][200:300][300:400] */
  tcp_test_set_time (thread_index, 5);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane");
  TCP_TEST (pool_elts (bt->samples) == 3, "should have 3 samples");
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (head == bt->head, "head is not updated");
  TCP_TEST (bts->min_seq == tc->snd_una, "min seq should be snd_una");
  TCP_TEST (bts->tx_time == 2, "tx time of head should be 2");

  /*
   * 6) same timestamp tx coalesces with tail
   */
  tcp_bt_cleanup (tc);
  memset (tc, 0, sizeof (*tc));
  tcp_bt_init (tc);
  bt = tc->bt;
  tc->app_limited = 0;

  tcp_test_set_time (thread_index, 11);
  tcp_bt_track_tx (tc, 50);
  tc->snd_nxt += 50;
  tcp_bt_track_tx (tc, 75);
  tc->snd_nxt += 75;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane after tx merge");
  TCP_TEST (pool_elts (bt->samples) == 1, "same time tx should coalesce");
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (bts->min_seq == 0 && bts->max_seq == 125, "coalesced sample should cover [0:125]");
  TCP_TEST (bts->tx_in_flight == 125, "coalesced sample should include full tx flight: %llu",
	    bts->tx_in_flight);

  tc->app_limited = 1;
  tcp_bt_track_tx (tc, 25);
  tc->snd_nxt += 25;

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane after app-limited transition");
  TCP_TEST (pool_elts (bt->samples) == 2,
	    "samples with different app-limited state should not coalesce");
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (!(bts->flags & TCP_BTS_IS_APP_LIMITED) && bts->min_seq == 0 && bts->max_seq == 125,
	    "first sample should remain non-app-limited [0:125]");
  bts = pool_elt_at_index (bt->samples, bt->tail);
  TCP_TEST ((bts->flags & TCP_BTS_IS_APP_LIMITED) && bts->min_seq == 125 && bts->max_seq == 150,
	    "second sample should be app-limited [125:150]");
  TCP_TEST (bts->tx_in_flight == 150, "new sample should include its tx flight: %llu",
	    bts->tx_in_flight);

  bt_fmt = format (0, "%U", format_tcp_bt, tc);
  TCP_TEST (vec_len (bt_fmt) > 0, "bt format should produce output");

  /*
   * 7) contiguous retransmits extend last out-of-order sample and split tail
   */
  tcp_bt_cleanup (tc);
  memset (tc, 0, sizeof (*tc));
  tcp_bt_init (tc);
  bt = tc->bt;
  memset (ac, 0, sizeof (*ac));

  for (i = 0; i < 3; i++)
    {
      tcp_test_set_time (thread_index, 20 + i);
      tcp_bt_track_tx (tc, 100);
      tc->snd_nxt += 100;
    }

  tcp_test_set_time (thread_index, 30);
  tc->snd_rxt_bytes += 100;
  tcp_test_track_rxt (tc, 0, 100);
  tc->snd_rxt_bytes += 100;
  tcp_test_track_rxt (tc, 100, 200);

  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane after rxt merge");
  TCP_TEST (pool_elts (bt->samples) == 2, "contiguous rxt should merge");
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (bts->min_seq == 0 && bts->max_seq == 200, "merged rxt should cover [0:200]");
  TCP_TEST ((bts->flags & TCP_BTS_IS_RXT), "merged rxt should be marked");
  TCP_TEST (bts->tx_in_flight == 500, "merged rxt should include full post-rxt flight: %llu",
	    bts->tx_in_flight);

  tc->snd_rxt_bytes += 25;
  tcp_test_track_rxt (tc, 250, 275);
  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane after rxt split");
  TCP_TEST (pool_elts (bt->samples) == 4, "rxt in middle should split sample");
  bts = pool_elt_at_index (bt->samples, bt->head);
  bts = pool_elt_at_index (bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 200 && bts->max_seq == 250, "split head should cover [200:250]");
  bts = pool_elt_at_index (bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 250 && bts->max_seq == 275, "split rxt should cover [250:275]");
  TCP_TEST ((bts->flags & TCP_BTS_IS_RXT), "split rxt should be marked");

  tc->snd_rxt_bytes += 25;
  tcp_test_track_rxt (tc, 275, 300);
  TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane after tail rxt merge");
  TCP_TEST (pool_elts (bt->samples) == 3, "tail rxt should merge with previous");
  bts = pool_elt_at_index (bt->samples, bt->tail);
  TCP_TEST (bts->min_seq == 250 && bts->max_seq == 300, "tail rxt merge should cover [250:300]");
  TCP_TEST ((bts->flags & TCP_BTS_IS_RXT), "tail rxt should be marked");
  TCP_TEST (bts->tx_in_flight == 550, "tail rxt merge should refresh post-rxt flight: %llu",
	    bts->tx_in_flight);

  /*
   * 8) a mid-sample retransmit preserves the original tx metadata on the
   * unretransmitted remainder, and re-retransmitting a retransmit marks it
   * as a lost retransmit.
   */
  vec_free (tc->rcv_opts.sacks);
  tcp_bt_cleanup (tc);
  memset (tc, 0, sizeof (*tc));
  tcp_bt_init (tc);
  bt = tc->bt;
  memset (ac, 0, sizeof (*ac));

  /* One 300-byte burst at time 40, delivered baseline set by the tx. */
  tcp_test_set_time (thread_index, 40);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt += 300;
  {
    tcp_bt_sample_t *rem, *mid;

    /* Retransmit the middle [100:200] at time 41, splitting into three. */
    tcp_test_set_time (thread_index, 41);
    tcp_test_track_rxt (tc, 100, 200);
    TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane after mid rxt");
    TCP_TEST (pool_elts (bt->samples) == 3, "mid rxt should split into 3 is %wu",
	      pool_elts (bt->samples));

    /* head [0:100] keeps the original tx time */
    bts = pool_elt_at_index (bt->samples, bt->head);
    TCP_TEST (bts->min_seq == 0 && bts->max_seq == 100, "split head [0:100]");
    TCP_TEST (bts->tx_time == 40 && !(bts->flags & TCP_BTS_IS_RXT),
	      "split head keeps original tx time and is not rxt");

    /* middle [100:200] is the retransmit at time 41 */
    mid = pool_elt_at_index (bt->samples, bts->next);
    TCP_TEST (mid->min_seq == 100 && mid->max_seq == 200, "split middle [100:200]");
    TCP_TEST (mid->tx_time == 41 && (mid->flags & TCP_BTS_IS_RXT),
	      "split middle carries the rxt time and rxt flag");
    TCP_TEST (!(mid->flags & TCP_BTS_IS_RXT_LOST), "first rxt of the middle is not yet a lost rxt");

    /* remainder [200:300] must keep the ORIGINAL tx metadata, not the rxt's */
    rem = pool_elt_at_index (bt->samples, mid->next);
    TCP_TEST (rem->min_seq == 200 && rem->max_seq == 300, "split remainder [200:300]");
    TCP_TEST (rem->tx_time == 40 && rem->first_tx_time == mid->first_tx_time,
	      "remainder preserves original tx time %.0f is %.0f", 40.0, rem->tx_time);
    TCP_TEST (!(rem->flags & TCP_BTS_IS_RXT), "remainder is not a retransmit");

    /* Retransmit the middle again at time 42: an already-rxt sample being
     * retransmitted must be flagged as a lost retransmit. */
    tcp_test_set_time (thread_index, 42);
    tcp_test_track_rxt (tc, 100, 200);
    TCP_TEST (tcp_bt_is_sane (bt), "tracker should be sane after re-rxt");
    bts = pool_elt_at_index (bt->samples, bt->head);
    mid = pool_elt_at_index (bt->samples, bts->next);
    TCP_TEST (mid->min_seq == 100 && mid->max_seq == 200, "re-rxt middle still [100:200]");
    TCP_TEST (mid->tx_time == 42 && (mid->flags & TCP_BTS_IS_RXT),
	      "re-rxt carries the newer rxt time");
    TCP_TEST ((mid->flags & TCP_BTS_IS_RXT_LOST),
	      "re-retransmitted sample is marked as a lost retransmit");
  }

  /*
   * 9) app-limited detection uses the session tx fifo and in-flight data
   */
  clib_memset (a, 0, sizeof (*a));
  a->segment_name = "tcp-bt-app-limited";
  a->segment_size = 256 << 10;
  a->segment_type = SSVM_SEGMENT_PRIVATE;
  rv = fifo_segment_create (fsm, a);
  TCP_TEST (!rv, "fifo segment create returned %d", rv);
  fs = fifo_segment_get_segment (fsm, a->new_segment_indices[0]);
  TCP_TEST (fs != 0, "fifo segment should be allocated");

  s = session_alloc (thread_index);
  s->tx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  TCP_TEST (s->tx_fifo != 0, "tx fifo should be allocated");
  tc->connection.s_index = s->session_index;
  tc->connection.thread_index = thread_index;
  tc->snd_una = 1000;
  tc->snd_nxt = 1200;
  tc->snd_mss = 100;
  tc->cwnd = 1000;
  tc->delivered = 300;
  tc->snd_rxt_bytes = 0;
  tc->sack_sb.lost_bytes = 0;
  tc->app_limited = 0;

  tcp_bt_check_app_limited (tc, tc->snd_mss);
  TCP_TEST (!tc->app_limited, "one unsent segment should not be app limited");

  tcp_bt_check_app_limited (tc, tc->snd_mss - 1);
  TCP_TEST (tc->app_limited == 500, "app limited should include delivered and flight bytes");

  tc->app_limited = 0;
  tc->snd_nxt = tc->snd_una + tc->cwnd;
  tcp_bt_check_app_limited (tc, 0);
  TCP_TEST (!tc->app_limited, "cwnd-limited sender should not be app limited");

  tc->snd_nxt = tc->snd_una + 200;
  tc->sack_sb.lost_bytes = tc->snd_mss;
  tcp_bt_check_app_limited (tc, 0);
  TCP_TEST (!tc->app_limited, "unretransmitted loss should not be app limited");

  tc->snd_rxt_bytes = tc->snd_mss;
  tcp_bt_check_app_limited (tc, 0);
  TCP_TEST (tc->app_limited == tc->delivered + tcp_flight_size (tc),
	    "retransmitted loss permits app-limited marking");

  /* Sub-MSS cwnd headroom cannot carry another segment. */
  tc->app_limited = 0;
  tc->sack_sb.lost_bytes = tc->snd_rxt_bytes = 0;
  tc->snd_nxt = tc->snd_una + tc->cwnd - tc->snd_mss / 2;
  tcp_bt_check_app_limited (tc, 0);
  TCP_TEST (!tc->app_limited, "sub-mss cwnd headroom should not be app limited");

  tc->snd_nxt = tc->snd_una + tc->cwnd - tc->snd_mss;
  tcp_bt_check_app_limited (tc, 0);
  TCP_TEST (tc->app_limited == tc->delivered + tc->cwnd - tc->snd_mss,
	    "one mss of cwnd headroom permits app-limited marking");

  /* A write larger than one MSS, sent behind a 300-byte flight, empties the
   * fifo. */
  tc->app_limited = 0;
  tc->snd_wnd = tc->cwnd;
  tc->snd_nxt = tc->snd_una + 500;
  tcp_cc_check_limited (tc, 500);
  TCP_TEST (tc->app_limited == tc->delivered + 500, "burst that empties the fifo is app limited");

  tc->app_limited = 0;
  tcp_cc_check_limited (tc, 500 + tc->snd_mss);
  TCP_TEST (!tc->app_limited, "burst that leaves a segment unsent is not app limited");

  /* Sub-MSS headroom, not the application, stopped this burst even though
   * less than a segment remains queued. The receive window has room for one */
  tc->cwnd_limited_seq = tc->snd_una;
  tc->snd_wnd = tc->cwnd + tc->snd_mss;
  tc->snd_nxt = tc->snd_una + tc->cwnd - tc->snd_mss / 2;
  tcp_cc_check_limited (tc, tc->cwnd);
  TCP_TEST (!tc->app_limited && tc->cwnd_limited_seq == tc->snd_nxt,
	    "burst stopped by cwnd is cwnd limited, not app limited");

  fifo_segment_free_fifo (fs, s->tx_fifo);
  session_free (s);
  vec_free (a->new_segment_indices);
  fifo_segment_delete (fsm, fs);
  tcp_bt_cleanup (tc);

  /* The send-path marker survives a full-cwnd restart until new delivery. */
  memset (tc, 0, sizeof (*tc));
  memset (ac, 0, sizeof (*ac));
  tcp_bt_init (tc);
  tc->cwnd = 1000;
  tc->snd_mss = 100;
  tc->delivered = 300;
  tcp_bt_check_app_limited (tc, 0);
  TCP_TEST (tc->app_limited == tc->delivered, "send-path check sets app-limited marker");
  tcp_bt_check_app_limited (tc, tc->cwnd);
  TCP_TEST (tc->app_limited == tc->delivered, "full-cwnd write retains app-limited marker");
  tcp_test_set_time (thread_index, 50);
  tcp_bt_track_tx (tc, tc->cwnd);
  tc->snd_nxt = tc->cwnd;
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->flags & TCP_BTS_IS_APP_LIMITED, "restart sample retains app-limited flag");
  tcp_test_set_time (thread_index, 51);
  tcp_test_ack_handle_feedback (tc, tc->cwnd, ac);
  TCP_TEST (tc->delivered == 1300 && !tc->app_limited, "new delivery clears app-limited marker");
  tcp_bt_cleanup (tc);

  /* Delivery sampling continues after FIN and excludes the FIN sequence. */
  memset (tc, 0, sizeof (*tc));
  memset (ac, 0, sizeof (*ac));
  tcp_bt_init (tc);
  tcp_test_set_time (thread_index, 50);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 101;
  tc->flags |= TCP_CONN_FINSNT;
  tcp_test_set_time (thread_index, 51);
  tcp_test_ack_handle_feedback (tc, 100, ac);
  tc->snd_una = 100;
  TCP_TEST (tc->delivered == 100 && ac->acked_and_sacked == 100,
	    "data delivery remains sampled after FIN is sent");
  memset (ac, 0, sizeof (*ac));
  tcp_test_ack_handle_feedback (tc, 101, ac);
  tc->snd_una = 101;
  TCP_TEST (tc->delivered == 100 && ac->acked_and_sacked == 0,
	    "FIN acknowledgment is excluded from delivered bytes");
  tcp_bt_cleanup (tc);

  /* Optional transmit ordering stays dormant until sequence order diverges,
   * then follows middle splits, SACK removal and merging, cumulative ACKs,
   * reneging, append, flush, and pool-index reuse. */
  memset (tc, 0, sizeof (*tc));
  memset (ac, 0, sizeof (*ac));
  tc->snd_mss = 50;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  scoreboard_init (&tc->sack_sb);
  tcp_bt_init (tc);
  tcp_test_set_time (thread_index, 60);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;
  TCP_TEST (!tcp_bt_tx_order (tc)->links, "transmit-order index stays lazy before retransmission");

  /* A middle retransmission invokes the transmit-order split helper for both
   * original-data remainders. */
  tcp_test_set_time (thread_index, 61);
  tcp_bt_tx_order_build (tc->bt);
  tcp_test_track_rxt (tc, 100, 200);
  TCP_TEST (pool_elts (tc->bt->samples) == 3 && tcp_test_bt_tx_order_is_sane (tc),
	    "transmit-order index follows a middle retransmission split");

  /* Original data sent in the same timestamp sorts after the retransmission
   * by ending sequence. */
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 400;
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "transmit-order index orders equal-time original data");

  /* Partially SACK the retransmission and then bridge both adjacent pieces.
   * This exercises index removal and both SACK merge directions. */
  block = (sack_block_t) { .start = 125, .end = 175 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, 0, ac);
  TCP_TEST (pool_elts (tc->bt->samples) == 6 && tcp_test_bt_tx_order_is_sane (tc),
	    "transmit-order index follows a partial SACK split");

  tc->rcv_opts.sacks[0] = (sack_block_t) { .start = 100, .end = 125 };
  tcp_test_rcv_sacks (tc, 0, ac);
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc), "transmit-order index follows a left SACK merge");

  tc->rcv_opts.sacks[0] = (sack_block_t) { .start = 175, .end = 200 };
  tcp_test_rcv_sacks (tc, 0, ac);
  TCP_TEST (pool_elts (tc->bt->samples) == 4 && tcp_test_bt_tx_order_is_sane (tc),
	    "transmit-order index follows a right SACK merge");

  /* Retire the original prefix without repeating the SACK. The SACKed
   * retransmission becomes the tracker head and signals reneging. */
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, 100, ac);
  tc->snd_una = 100;
  TCP_TEST (tcp_scoreboard_is_reneging (&tc->sack_sb) && tcp_test_bt_tx_order_is_sane (tc),
	    "cumulative ACK retirement preserves transmit order before reneging");
  TCP_TEST (tcp_sack_handle_reneging (tc) && tcp_test_bt_tx_order_is_sane (tc),
	    "reneged SACK ranges return to transmit order");

  tcp_test_rcv_sacks (tc, 150, ac);
  tc->snd_una = 150;
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc), "partial cumulative ACK preserves transmit order");

  tcp_bt_recompute_sack_loss (tc);
  tcp_bt_flush_samples (tc);
  tc->snd_una = tc->snd_nxt;
  tcp_test_set_time (thread_index, 62);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "transmit-order index handles reused sample indices");

  /* A consumer can remove a sample without freeing it. Retirement must
   * tolerate the unlinked sample and leave its pool index reusable. */
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  tcp_bt_tx_order_remove (tc->bt, bts);
  TCP_TEST (tcp_bt_tx_order (tc)->head == TCP_BTS_INVALID_INDEX &&
	      tcp_bt_tx_order (tc)->tail == TCP_BTS_INVALID_INDEX,
	    "explicit transmit-order removal empties the index");
  tcp_test_rcv_sacks (tc, tc->snd_nxt, ac);
  tc->snd_una = tc->snd_nxt;
  tcp_test_set_time (thread_index, 63);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "transmit-order index reuses an explicitly removed sample index");

  /* A time-based loss consumer immediately classifies all reneged samples
   * and can therefore leave their former SACK exclusions unlinked. */
  head = tc->snd_una + 1;
  block = (sack_block_t) { .start = head, .end = tc->snd_nxt };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_rcv_sacks (tc, tc->snd_una, ac);
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rcv_sacks (tc, head, ac);
  tc->snd_una = head;
  TCP_TEST (tcp_scoreboard_is_reneging (&tc->sack_sb),
	    "missing SACK feedback detects reneging before loss classification");
  TCP_TEST (tcp_bt_handle_sack_reneging (tc, 0 /* restore_tx_order */) &&
	      tcp_bt_tx_order (tc)->head == TCP_BTS_INVALID_INDEX &&
	      tcp_bt_tx_order (tc)->tail == TCP_BTS_INVALID_INDEX,
	    "consumer-owned reneging handling avoids rebuilding transmit order");

  vec_free (tc->rcv_opts.sacks);
  tc->cfg_flags |= TCP_CFG_F_RACK;
  tcp_bt_cleanup (tc);
  TCP_TEST (!(tc->cfg_flags & (TCP_CFG_F_BYTE_TRACKER | TCP_CFG_F_RACK)),
	    "byte-tracker cleanup clears dependent configuration");

  /* Recovery consumers can align a scan boundary and rewind retransmission
   * selection without knowing byte-tracker internals. */
  memset (tc, 0, sizeof (*tc));
  tcp_bt_init (tc);
  tcp_test_set_time (thread_index, 70);
  tcp_bt_track_tx (tc, 200);
  tc->snd_nxt = 200;
  tcp_bt_split_at (tc, 100);
  bt = tc->bt;
  bts = pool_elt_at_index (bt->samples, bt->head);
  TCP_TEST (bts->min_seq == 0 && bts->max_seq == 100 &&
	      pool_elt_at_index (bt->samples, bts->next)->min_seq == 100,
	    "recovery boundary splits byte-tracker sample");
  tc->sack_sb.high_rxt = 180;
  tcp_bt_rxt_rewind (tc, 100);
  bts = pool_elt_at_index (bt->samples, bt->cur_rxt);
  TCP_TEST (bts->min_seq == 100 && tc->sack_sb.high_rxt == 100,
	    "retransmission selection rewinds to requested sample");
  tcp_bt_cleanup (tc);

  return 0;
}

static void
tcp_test_rack_cleanup (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);

  if (tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT))
    tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);
  vec_free (tc->rcv_opts.sacks);
  scoreboard_clear (&tc->sack_sb);
  pool_free (tc->sack_sb.holes);
  tcp_bt_cleanup (tc);
}

typedef struct
{
  tcp_cc_loss_sample_t sample;
  u64 total_lost;
  u32 calls;
} tcp_test_loss_sample_ctx_t;

static tcp_test_loss_sample_ctx_t tcp_test_loss_sample_ctx;

static void
tcp_test_lost_sample (tcp_connection_t *tc, const tcp_cc_loss_sample_t *sample)
{
  tcp_test_loss_sample_ctx.sample = *sample;
  tcp_test_loss_sample_ctx.total_lost = tc->lost;
  tcp_test_loss_sample_ctx.calls++;
}

static void
tcp_test_rack_init (tcp_connection_t *tc, clib_thread_index_t thread_index)
{
  clib_memset (tc, 0, sizeof (*tc));
  tc->c_thread_index = thread_index;
  tc->cfg_flags = TCP_CFG_F_BYTE_TRACKER | TCP_CFG_F_RACK;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED | TCP_OPTS_FLAG_SACK;
  tc->snd_mss = 100;
  tc->snd_wnd_max = TCP_WND_MAX;
  tc->srtt = 0.1 * THZ;
  tc->rto = TCP_RTO_INIT;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  scoreboard_init (&tc->sack_sb);
  tcp_connection_timers_init (tc);
  tc->sack_sb.high_sacked = tc->snd_una;
  tcp_rack_init (tc);
}

/* RACK rto and loss detection with nothing to evaluate: a probe copy sent
 * outside recovery, a flight shorter than an mss, no sack evidence and an ack
 * that empties the flight. */
static int
tcp_test_rack_rto_edges (clib_thread_index_t thread_index)
{
  tcp_connection_t _tc, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_rack_state_t *rack;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  f64 next_to;
  u32 lost;

  /* A tlp probe copy is the only retransmission when the rto fires. The rto
   * counts it as a recovery retransmit and retires it with the rest */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  rack->rtt = 0.05;
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;
  tcp_test_set_time (thread_index, 0.2);
  tcp_test_track_rxt (tc, 200, 300);
  TCP_TEST (rack->rxt_in_flight == 100 && !tcp_in_cong_recovery (tc),
	    "RACK tracks the probe copy outside recovery");
  tcp_test_set_time (thread_index, 0.5);
  tcp_loss_on_rto (tc);
  TCP_TEST (tc->snd_rxt_bytes == 100 && tc->rxt_delivered == 100 && !rack->rxt_in_flight &&
	      tcp_rack_recovery_account_is_sane (tc) && sb->lost_bytes == 300,
	    "RACK rto retires the probe copy (rxt %u, retired %u, lost %u)", tc->snd_rxt_bytes,
	    tc->rxt_delivered, sb->lost_bytes);
  tcp_test_rack_cleanup (tc);

  /* An rto of less than an mss marks the whole flight lost */
  tcp_test_rack_init (tc, thread_index);
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 50);
  tc->snd_nxt = 50;
  tcp_test_set_time (thread_index, 0.2);
  lost = tcp_rack_mark_losses_on_rto (tc);
  TCP_TEST (lost == 50 && sb->lost_bytes == 50 && pool_elts (tc->bt->samples) == 1,
	    "RACK rto marks a flight shorter than an mss lost (%u)", lost);
  tcp_test_rack_cleanup (tc);

  /* Without sacks above snd_una and with new data as RACK.segment, nothing
   * is evaluated, however old the flight */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  rack->rtt = 0.05;
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 200);
  tc->snd_nxt = 200;
  tcp_test_set_time (thread_index, 1.0);
  next_to = 1.0;
  lost = tcp_rack_detect_loss (tc, &next_to);
  TCP_TEST (!lost && next_to == 0.0 && !sb->lost_bytes,
	    "RACK marks no loss without sack evidence or a retransmitted RACK.segment");
  tcp_test_rack_cleanup (tc);

  /* The ack that empties the flight d-sacks a spurious retransmission. Loss
   * detection finds nothing and leaves the rto to the postponed dequeue */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  rack->min_rtt = 0.01;
  tc->state = TCP_STATE_ESTABLISHED;
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 200);
  tc->snd_nxt = 200;
  tcp_test_set_time (thread_index, 0.3);
  tcp_test_track_rxt (tc, 0, 100);
  block = (sack_block_t) { 0, 100 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_set_time (thread_index, 0.35);
  tcp_test_rack_rcv_ack (tc, 200, &ac);
  TCP_TEST ((ac.ack_flags & TCP_ACK_F_DSACK_VALID) && (rack->flags & TCP_RACK_F_SEG_IS_RXT) &&
	      tc->snd_una == tc->snd_nxt && !ac.last_lost,
	    "RACK finds no loss on the ack that empties the flight");
  TCP_TEST (rack->timer_type == TCP_RACK_TIMER_RTO && !rack->rto_deadline && !rack->reo_deadline,
	    "RACK leaves no deadline for the postponed dequeue to program");
  tcp_test_rack_cleanup (tc);
  return 0;
}

/* The shared retransmit timer when the flight empties, when new data finds
 * no deadline, finds the rto running, or finds a reordering deadline chosen
 * by a deferred ack. A tlp probe stays pending until an ack covers it. */
static int
tcp_test_rack_timer_edges (clib_thread_index_t thread_index)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (thread_index);
  tcp_connection_t _tc, *tc = &_tc;
  tcp_rack_state_t *rack;
  tcp_ack_ctx_t ac = {};
  f64 deadline;

  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tc->state = TCP_STATE_ESTABLISHED;
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 100;
  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
  tcp_rack_arm_reorder_timer (tc, 0.01, 0 /* timer_update_deferred */);
  TCP_TEST (rack->timer_type == TCP_RACK_TIMER_REO, "RACK arms the reordering timer");

  /* The flight is acked before the reordering timer fires */
  tcp_test_rack_rcv_ack (tc, 100, &ac);
  tc->flags &= ~TCP_CONN_DEQ_PENDING;
  tc->burst_acked = 0;
  tcp_rack_restore_rto (tc);
  TCP_TEST (!tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) && !rack->rto_deadline &&
	      rack->timer_type == TCP_RACK_TIMER_RTO,
	    "RACK restores no rto for an empty flight");

  /* New data after that gets a fresh rto */
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_rack_restore_rto (tc);
  deadline = tcp_time_now_us (thread_index) +
	     clib_max ((u32) tc->rto * TCP_TO_TIMER_TICK, 1) * TCP_TIMER_TICK;
  TCP_TEST (tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) && rack->rto_deadline == deadline,
	    "RACK restores a fresh rto for new data without a deadline");
  tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);

  /* Without a tlp rtt there is no probe, so new data arms a full rto */
  TCP_TEST (!tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) && !rack->rto_deadline &&
	      !tcp_tlp_pto_ticks (tc),
	    "RACK has no timer, deadline or probe");
  tcp_rack_timer_update_on_new_data (tc);
  TCP_TEST (tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->timer_type == TCP_RACK_TIMER_RTO && rack->rto_deadline == deadline,
	    "RACK new data arms a full rto");

  /* More data does not restart the running rto */
  tcp_test_set_time (thread_index, 0.15);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_rack_timer_update_on_new_data (tc);
  TCP_TEST (tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) && rack->rto_deadline == deadline,
	    "RACK new data keeps the running rto");
  tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);

  /* A deferred ack chose a reordering deadline that is not programmed yet.
   * New data programs it */
  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
  tcp_timer_reset (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT);
  tc->flags |= TCP_CONN_DEQ_PENDING;
  tc->burst_acked = 1;
  tcp_rack_arm_reorder_timer (tc, 0.01, 1 /* timer_update_deferred */);
  TCP_TEST (rack->timer_type == TCP_RACK_TIMER_REO && rack->reo_deadline &&
	      !tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT),
	    "RACK deferred ack selects an unprogrammed reordering deadline");
  tc->flags &= ~TCP_CONN_DEQ_PENDING;
  tc->burst_acked = 0;
  tcp_rack_timer_update_on_new_data (tc);
  TCP_TEST (tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->timer_type == TCP_RACK_TIMER_REO,
	    "RACK new data programs the reordering deadline");
  tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);

  /* An ack below the end of a tlp probe does not resolve it */
  tc->flags |= TCP_CONN_TLP_PENDING;
  rack->tlp_end_seq = tc->snd_nxt;
  clib_memset (&ac, 0, sizeof (ac));
  tcp_tlp_process_ack (tc, tc->snd_nxt - 50, &ac);
  TCP_TEST (tcp_tlp_is_pending (tc) && !ac.ack_flags,
	    "TLP stays pending on an ack below the probe");
  tcp_tlp_recovery_init (tc);

  tcp_test_rack_cleanup (tc);
  return 0;
}

/* The close-wait timer sends the FIN without the data not yet acked. Once that data is given up,
 * no loss state is left for it. Here an rto marked it all lost, so the FIN's loss timer, which
 * can pick a probe, otherwise found more bytes lost than in flight */
static int
tcp_test_rack_abandon_flight (clib_thread_index_t thread_index)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (thread_index);
  tcp_connection_t _tc, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_rack_state_t *rack;

  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  rack->rtt = 0.05;
  tc->state = TCP_STATE_CLOSE_WAIT;
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;
  tcp_test_set_time (thread_index, 0.5);
  tcp_loss_on_rto (tc);
  tcp_test_track_rxt (tc, 0, 100);
  /* An rtt sample since the last probe, so a probe can be armed */
  rack->flags |= TCP_RACK_F_TLP_RTT;
  TCP_TEST (tcp_in_recovery (tc) && sb->lost_bytes == 300 && !sb->sacked_bytes &&
	      rack->rxt_in_flight == 100,
	    "rto marks the flight lost and retransmits its head (lost %u, rxt %u)", sb->lost_bytes,
	    rack->rxt_in_flight);

  tcp_loss_abandon_flight (tc);
  TCP_TEST (!tcp_in_cong_recovery (tc) && tc->snd_nxt == tc->snd_una && !sb->lost_bytes &&
	      !sb->sacked_bytes && !tc->snd_rxt_bytes && !tc->rxt_delivered &&
	      !rack->rxt_in_flight && !pool_elts (tc->bt->samples),
	    "giving up the flight drops its loss state (lost %u, rxt %u, samples %wu)",
	    sb->lost_bytes, tc->snd_rxt_bytes, pool_elts (tc->bt->samples));
  TCP_TEST (tcp_bt_is_sane (tc->bt) && tcp_bt_is_sane_post_recovery (tc) &&
	      tcp_rack_recovery_account_is_sane (tc),
	    "tracker and recovery accounting are sane after giving up the flight");

  /* Account for the FIN and arm its loss timer as tcp_send_fin does */
  tc->snd_nxt += 1;
  tcp_retransmit_timer_update (&wrk->timer_wheel, tc);
  TCP_TEST (tcp_flight_size (tc) == 1 && tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->timer_type == TCP_RACK_TIMER_PTO,
	    "only the FIN is in flight and its loss timer is a probe (flight %u, timer %u)",
	    tcp_flight_size (tc), rack->timer_type);

  tcp_test_rack_cleanup (tc);
  return 0;
}

/* A RACK lost range that is not sent, for instance for lack of send space, is
 * selected again from the cached range end. Original data RACK marked lost is
 * outside the transmit order, and a late sack that splits it must not link
 * the pieces back. */
static int
tcp_test_bt_rack_lost_ranges (clib_thread_index_t thread_index)
{
  tcp_connection_t _tc, *tc = &_tc;
  sack_scoreboard_t *sb = &tc->sack_sb;
  tcp_rack_state_t *rack;
  tcp_rxt_range_t range;
  tcp_ack_ctx_t ac = {};
  sack_block_t block;
  u8 have_range;
  u32 cur_rxt;

  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  rack->rtt = 0.05;
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;
  tcp_test_set_time (thread_index, 0.2);
  TCP_TEST (tcp_rack_mark_losses_on_rto (tc) == 300 && sb->lost_bytes == 300,
	    "RACK rto marks [0, 300) lost");
  tc->flags = TCP_CONN_RECOVERY;
  tc->snd_congestion = tc->snd_nxt;
  tcp_rack_recovery_init (tc);

  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 0 && range.end == 300,
	    "RACK selects the lost range [%u, %u)", range.start, range.end);
  cur_rxt = tc->bt->cur_rxt;
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 0 && range.end == 300 && tc->bt->cur_rxt == cur_rxt &&
	      sb->high_rxt == 0,
	    "RACK selects the unsent lost range again [%u, %u)", range.start, range.end);

  /* One segment is resent, the rest of the range is selected next */
  tcp_test_set_time (thread_index, 0.3);
  tcp_test_track_rxt (tc, 0, 100);
  sb->high_rxt = 100;
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 100 && range.end == 300,
	    "RACK resumes the lost range after a partial resend [%u, %u)", range.start, range.end);
  cur_rxt = tc->bt->cur_rxt;
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 100 && range.end == 300 && tc->bt->cur_rxt == cur_rxt &&
	      sb->high_rxt == 100,
	    "RACK selects the rest of the range again [%u, %u)", range.start, range.end);
  TCP_TEST (rack->rxt_in_flight == 100 && tcp_test_bt_tx_order_is_sane (tc),
	    "RACK transmit order holds only the resent segment");

  /* The original [150, 250) arrives after all */
  block = (sack_block_t) { 150, 250 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  tcp_test_set_time (thread_index, 0.35);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST (sb->sacked_bytes == 100 && sb->lost_bytes == 200 && tcp_bt_is_sane (tc->bt) &&
	      tcp_test_bt_tx_order_is_sane (tc),
	    "late sack splits lost data outside the transmit order (sacked %u, lost %u)",
	    sb->sacked_bytes, sb->lost_bytes);
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 100 && range.end == 150,
	    "RACK lost range stops at the late sack [%u, %u)", range.start, range.end);

  tcp_test_rack_cleanup (tc);
  return 0;
}

static int
tcp_test_tlp_probe_output (vlib_main_t *vm, tcp_connection_t *tc, clib_thread_index_t thread_index,
			   u8 expect_retransmit)
{
  fifo_segment_create_args_t seg_args = {
    .segment_name = "tcp-tlp-probe-output",
    .segment_size = 256 << 10,
    .segment_type = SSVM_SEGMENT_PRIVATE,
  };
  fifo_segment_main_t fsm = { 0 };
  session_worker_t *swrk = session_main_get_worker (thread_index);
  const char *probe_kind = expect_retransmit ? "tail retransmit" : "new-data";
  u32 pending_bufs_len = vec_len (swrk->pending_tx_buffers);
  u32 pending_nexts_len = vec_len (swrk->pending_tx_nexts);
  tcp_rack_state_t *rack;
  tcp_bt_sample_t *tail;
  fifo_segment_t *fs = 0;
  tcp_header_t *th;
  session_t *s = 0;
  vlib_buffer_t *b;
  u32 initial_seq = 1000, mss = 100, data_len, bi, i;
  u8 data[200], rack_initialized = 0;
  int rv = 0;

  for (i = 0; i < ARRAY_LEN (data); i++)
    data[i] = i;

  if (!TCP_TEST_I (fifo_segment_create (&fsm, &seg_args) == 0, "TLP output fifo segment created"))
    {
      rv = 1;
      goto cleanup;
    }
  fs = fifo_segment_get_segment (&fsm, seg_args.new_segment_indices[0]);
  if (!TCP_TEST_I (fs != 0, "TLP output fifo segment available"))
    {
      rv = 1;
      goto cleanup;
    }

  s = session_alloc (thread_index);
  s->tx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  s->rx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  if (!TCP_TEST_I (s->tx_fifo != 0 && s->rx_fifo != 0, "TLP output session fifos allocated"))
    {
      rv = 1;
      goto cleanup;
    }
  data_len = expect_retransmit ? mss : sizeof (data);
  if (!TCP_TEST_I (svm_fifo_enqueue (s->tx_fifo, data_len, data) == data_len,
		   "TLP output queued test data"))
    {
      rv = 1;
      goto cleanup;
    }

  tcp_test_rack_init (tc, thread_index);
  rack_initialized = 1;
  rack = tcp_rack_get_state (tc);
  tc->connection.s_index = s->session_index;
  tc->state = TCP_STATE_ESTABLISHED;
  tc->c_is_ip4 = 1;
  tc->snd_una = initial_seq;
  tc->snd_nxt = initial_seq;
  tc->snd_wnd = 4 * mss;
  tc->cwnd = mss;
  tc->rcv_nxt = 5000;
  tc->rcv_wnd = TCP_WND_MAX;

  tcp_test_set_time (thread_index, 1.0);
  tcp_bt_track_tx (tc, mss);
  tc->snd_nxt += mss;
  tcp_test_set_time (thread_index, 2.0);
  rack->flags |= TCP_RACK_F_TLP_RTT;
  rack->timer_type = TCP_RACK_TIMER_PTO;

  tcp_tlp_send_probe (tc);

  if (!TCP_TEST_I (vec_len (swrk->pending_tx_buffers) == pending_bufs_len + 1 &&
		     vec_len (swrk->pending_tx_nexts) == pending_nexts_len + 1,
		   "TLP output queued exactly one %s probe", probe_kind))
    {
      rv = 1;
      goto cleanup;
    }

  bi = swrk->pending_tx_buffers[pending_bufs_len];
  b = vlib_get_buffer (vm, bi);
  th = vlib_buffer_get_current (b);
  if (!TCP_TEST_I (b->current_length == (tcp_doff (th) << 2) + mss, "TLP %s probe carries one MSS",
		   probe_kind))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (clib_net_to_host_u32 (th->seq_number) ==
		     initial_seq + (expect_retransmit ? 0 : mss),
		   "TLP %s probe uses the expected sequence", probe_kind))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (clib_memcmp ((u8 *) th + (tcp_doff (th) << 2),
				data + (expect_retransmit ? 0 : mss), mss) == 0,
		   "TLP %s probe reads the expected fifo range", probe_kind))
    {
      rv = 1;
      goto cleanup;
    }

  if (!TCP_TEST_I (tc->snd_nxt == initial_seq + (expect_retransmit ? mss : 2 * mss),
		   "TLP %s probe updates snd_nxt correctly", probe_kind))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (tcp_tlp_is_pending (tc) &&
		     !!(rack->flags & TCP_RACK_F_TLP_IS_RXT) == expect_retransmit &&
		     rack->tlp_end_seq == tc->snd_nxt,
		   "TLP %s probe records type and end sequence", probe_kind))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (tc->snd_rxt_bytes == (expect_retransmit ? mss : 0) &&
		     tc->bytes_retrans == (expect_retransmit ? mss : 0) &&
		     tc->segs_retrans == expect_retransmit,
		   "TLP %s probe has correct retransmit accounting", probe_kind))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (tc->bt->tail != TCP_BTS_INVALID_INDEX,
		   "TLP %s probe creates byte-tracker history", probe_kind))
    {
      rv = 1;
      goto cleanup;
    }
  tail = pool_elt_at_index (tc->bt->samples, tc->bt->tail);
  if (!TCP_TEST_I (tail->min_seq == initial_seq + (expect_retransmit ? 0 : mss) &&
		     tail->max_seq == tc->snd_nxt &&
		     !!(tail->flags & TCP_BTS_IS_RXT) == expect_retransmit,
		   "TLP %s probe records the expected byte-tracker range", probe_kind))
    {
      rv = 1;
      goto cleanup;
    }
  if (!TCP_TEST_I (!(rack->flags & TCP_RACK_F_TLP_RTT) &&
		     tcp_rack_timer_type (tc) == TCP_RACK_TIMER_RTO &&
		     tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT),
		   "TLP %s probe consumes freshness and rearms RTO", probe_kind))
    rv = 1;

cleanup:
  for (i = pending_bufs_len; i < vec_len (swrk->pending_tx_buffers); i++)
    vlib_buffer_free_one (vm, swrk->pending_tx_buffers[i]);
  vec_set_len (swrk->pending_tx_buffers, pending_bufs_len);
  vec_set_len (swrk->pending_tx_nexts, pending_nexts_len);
  if (rack_initialized)
    tcp_test_rack_cleanup (tc);
  if (s && s->tx_fifo)
    fifo_segment_free_fifo (fs, s->tx_fifo);
  if (s && s->rx_fifo)
    fifo_segment_free_fifo (fs, s->rx_fifo);
  if (s)
    session_free (s);
  vec_free (seg_args.new_segment_indices);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  return rv;
}

static int
tcp_test_rack (vlib_main_t *vm, unformat_input_t *input)
{
  clib_thread_index_t thread_index = vm->thread_index;
  tcp_worker_ctx_t *wrk = tcp_get_worker (thread_index);
  tcp_connection_t _tc, *tc = &_tc;
  tcp_rack_state_t *rack;
  tcp_bt_sample_t *bts;
  tcp_ack_ctx_t ac;
  tcp_rxt_range_t range;
  sack_block_t block;
  f64 next_to, base_reo, reo_deadline, rto_deadline;
  u32 fack, lost, max_ack_delay_ticks, pto_delta, pto_ticks, tx_tsval;
  u8 have_range, reo_wnd_updated, sack_reneged;
  tcp_cc_algorithm_t test_cc;

  if (tcp_test_tlp_probe_output (vm, tc, thread_index, 0 /* expect_retransmit */) ||
      tcp_test_tlp_probe_output (vm, tc, thread_index, 1 /* expect_retransmit */))
    return 1;
  if (tcp_test_rack_rto_edges (thread_index) || tcp_test_rack_timer_edges (thread_index) ||
      tcp_test_rack_abandon_flight (thread_index))
    return 1;
  if (tcp_test_bt_rack_lost_ranges (thread_index))
    return 1;

  /* Report each RACK loss after lifetime accounting, preserving the state
   * recorded when that transmission was sent. */
  tcp_test_rack_init (tc, thread_index);
  test_cc = *tc->cc_algo;
  test_cc.lost_sample = tcp_test_lost_sample;
  tc->cc_algo = &test_cc;
  tc->lost = 25;
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 100;
  clib_memset (&tcp_test_loss_sample_ctx, 0, sizeof (tcp_test_loss_sample_ctx));
  tcp_test_set_time (thread_index, 0.2);
  lost = tcp_rack_mark_losses_on_rto (tc);
  TCP_TEST (lost == 100 && tcp_test_loss_sample_ctx.calls == 1 &&
	      tcp_test_loss_sample_ctx.total_lost == 125,
	    "RACK reports newly marked loss after lifetime accounting");
  TCP_TEST (tcp_test_loss_sample_ctx.sample.bytes == 100 &&
	      tcp_test_loss_sample_ctx.sample.tx_in_flight == 100 &&
	      tcp_test_loss_sample_ctx.sample.tx_lost == 25,
	    "RACK loss report preserves transmit-time sample state");
  tcp_test_rack_cleanup (tc);

  /* RACK borrows the retransmit timer while preserving the RTO deadline. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tc->state = TCP_STATE_ESTABLISHED;
  tc->snd_nxt = 100;
  rto_deadline = tcp_time_now_us (thread_index) +
		 clib_max ((u32) tc->rto * TCP_TO_TIMER_TICK, 1) * TCP_TIMER_TICK;
  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
  TCP_TEST (rack->rto_deadline == rto_deadline, "RACK records the RTO deadline in transport time");
  tcp_rack_arm_reorder_timer (tc, 0.01, 0 /* timer_update_deferred */);
  TCP_TEST (tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->timer_type == TCP_RACK_TIMER_REO,
	    "RACK reuses the retransmit timer for an earlier reordering deadline");
  tcp_rack_restore_rto (tc);

  /* Cumulative progress selects an earlier REO deadline, but postponed
   * dequeue commits the final REO/RTO selection once for the input burst. */
  tc->flags |= TCP_CONN_DEQ_PENDING;
  tc->burst_acked = 1;
  tcp_rack_arm_reorder_timer (tc, 0.01, 1 /* timer_update_deferred */);
  reo_deadline = rack->reo_deadline;
  rto_deadline = rack->rto_deadline;
  TCP_TEST (rack->timer_type == TCP_RACK_TIMER_REO && reo_deadline < rto_deadline,
	    "deferred cumulative ACK selects the earlier reordering deadline");
  tcp_rack_arm_reorder_timer (tc, 0.02, 1 /* timer_update_deferred */);
  TCP_TEST (rack->reo_deadline > reo_deadline && rack->reo_deadline < rto_deadline,
	    "later ACK replaces the pending reordering deadline");
  reo_deadline = rack->reo_deadline;
  tcp_retransmit_timer_update (&wrk->timer_wheel, tc);
  TCP_TEST (rack->timer_type == TCP_RACK_TIMER_REO && rack->reo_deadline == reo_deadline &&
	      rack->rto_deadline == rto_deadline,
	    "postponed timer update commits the selected reordering deadline");
  tcp_rack_restore_rto (tc);

  tc->rto = TCP_RTO_MIN;
  tc->burst_acked = 1;
  rto_deadline = rack->rto_deadline;
  tcp_rack_arm_reorder_timer (tc, 0.0, 1 /* timer_update_deferred */);
  TCP_TEST (rack->timer_type != TCP_RACK_TIMER_REO && rack->rto_deadline != rto_deadline,
	    "deferred timer programming preserves the refreshed logical RTO deadline");
  tcp_retransmit_timer_update (&wrk->timer_wheel, tc);
  tcp_rack_arm_reorder_timer (tc, 0.3, 1 /* timer_update_deferred */);
  TCP_TEST (rack->timer_type != TCP_RACK_TIMER_REO,
	    "refreshed RTO takes precedence over a later reordering deadline");
  tcp_retransmit_timer_update (&wrk->timer_wheel, tc);
  tc->rto = TCP_RTO_INIT;
  tcp_rack_arm_reorder_timer (tc, 0.01, 0 /* timer_update_deferred */);
  TCP_TEST (rack->timer_type == TCP_RACK_TIMER_REO,
	    "an earlier reordering deadline borrows the retransmit timer");
  tcp_retransmit_timer_update (&wrk->timer_wheel, tc);
  TCP_TEST (rack->timer_type == TCP_RACK_TIMER_REO,
	    "restarting a later RTO preserves the earlier reordering deadline");
  tcp_rack_arm_reorder_timer (tc, 0.3, 0 /* timer_update_deferred */);
  tc->rto = TCP_RTO_MIN;
  tcp_retransmit_timer_update (&wrk->timer_wheel, tc);
  TCP_TEST (rack->timer_type != TCP_RACK_TIMER_REO,
	    "restarting an earlier RTO preempts the reordering deadline");
  tcp_rack_restore_rto (tc);
  TCP_TEST (tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->timer_type != TCP_RACK_TIMER_REO,
	    "restoring RTO keeps the shared timer active");
  tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);
  tcp_test_rack_cleanup (tc);

  /* REO, PTO, and RTO compete for one timer. A PTO capped at the RTO
   * deadline remains a probe and gives way to a fresh RTO after it fires. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tc->state = TCP_STATE_ESTABLISHED;
  tc->snd_nxt = 200;
  tc->rto = TCP_RTO_MIN;
  tc->srtt = 0.1 * THZ;
  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
  TCP_TEST (!tcp_rack_timer_is_probe (tc) && tcp_tlp_pto_ticks (tc) == 0,
	    "PTO is not armed without a fresh RTT sample");
  tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);
  tcp_rack_note_rtt_sample (rack, (f64) tc->srtt * TCP_TICK, tcp_time_now_us (thread_index));
  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
  rto_deadline = rack->rto_deadline;
  tcp_rack_timer_update_on_new_data (tc);
  TCP_TEST (tcp_rack_timer_is_probe (tc) && tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->rto_deadline == rto_deadline,
	    "PTO capped at the RTO deadline reuses the active timer as a probe");

  tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);
  tc->snd_nxt = tc->snd_mss;
  tc->srtt = 0.01 * THZ;
  pto_ticks = tcp_tlp_pto_ticks (tc);
  tc->snd_nxt = 2 * tc->snd_mss;
  pto_delta = pto_ticks - tcp_tlp_pto_ticks (tc);
  max_ack_delay_ticks = (u32) (TCP_RTO_MIN * TCP_TO_TIMER_TICK);
  TCP_TEST (pto_delta >= max_ack_delay_ticks - 1 && pto_delta <= max_ack_delay_ticks + 1,
	    "single-segment PTO includes the minimum RTO delayed-ACK budget");
  tc->snd_nxt = tc->snd_mss;
  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
  rto_deadline = rack->rto_deadline;
  tcp_rack_timer_update_on_new_data (tc);
  TCP_TEST (tcp_rack_timer_is_probe (tc) && tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->rto_deadline == rto_deadline,
	    "single-segment PTO capped at minimum RTO reuses the timer as a probe");

  tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);
  tc->snd_nxt = 2 * tc->snd_mss;
  tc->srtt = 0.01 * THZ;
  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
  rto_deadline = rack->rto_deadline;
  tcp_rack_timer_update_on_new_data (tc);
  TCP_TEST (tcp_rack_timer_is_probe (tc) && tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->rto_deadline == rto_deadline,
	    "an earlier PTO borrows the retransmit timer");
  tc->snd_nxt += tc->snd_mss;
  tcp_rack_timer_update_on_new_data (tc);
  TCP_TEST (tcp_rack_timer_is_probe (tc) && rack->rto_deadline == rto_deadline,
	    "new data keeps PTO armed without postponing RTO");

  tcp_retransmit_timer_reset (&wrk->timer_wheel, tc);
  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
  tcp_rack_arm_reorder_timer (tc, 0.05, 0 /* rto_update_deferred */);
  TCP_TEST (tcp_rack_timer_is_reordering (tc),
	    "an earlier REO deadline initially borrows the retransmit timer");
  rto_deadline = rack->rto_deadline;
  tcp_rack_timer_update_on_new_data (tc);
  TCP_TEST (tcp_rack_timer_is_probe (tc) && tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT) &&
	      rack->reo_deadline == 0.0 && rack->rto_deadline == rto_deadline,
	    "an earlier PTO preempts the REO deadline");

  tcp_test_rack_cleanup (tc);

  /* TLP recovery detection retains an exactly ACKed retransmission until
   * duplicate feedback resolves the retransmission ambiguity. New-data
   * probes and ACKs beyond the retransmitted probe are unambiguous. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  clib_memset (&ac, 0, sizeof (ac));
  tc->rtt_ts = 1.0;
  tc->rtt_seq = 100;
  tcp_tlp_retransmit_disarm_rtt (tc, 100, 200);
  TCP_TEST (tc->rtt_ts == 1.0, "TLP retransmission preserves an earlier RTT sample");
  tc->rtt_seq = 200;
  tcp_tlp_retransmit_disarm_rtt (tc, 100, 200);
  TCP_TEST (tc->rtt_ts == 0.0, "TLP retransmission disarms an ambiguous RTT sample");

  tc->flags |= TCP_CONN_TLP_PENDING;
  rack->tlp_end_seq = 100;
  tcp_tlp_process_ack (tc, 100, &ac);
  TCP_TEST (!tcp_tlp_is_pending (tc), "exact ACK retires a new-data TLP");

  tc->flags |= TCP_CONN_TLP_PENDING;
  rack->flags |= TCP_RACK_F_TLP_IS_RXT;
  rack->tlp_end_seq = 100;
  tc->snd_rxt_bytes = 100;
  tcp_tlp_process_ack (tc, 100, &ac);
  TCP_TEST (tcp_tlp_is_pending (tc) && tc->snd_rxt_bytes == 0,
	    "exact ACK retains retransmitted TLP ambiguity without retaining flight");
  ac.ack_flags = TCP_ACK_F_REPEATED;
  tcp_tlp_process_ack (tc, 100, &ac);
  TCP_TEST (!tcp_tlp_is_pending (tc), "repeated pure ACK resolves a spurious TLP");

  tc->flags |= TCP_CONN_TLP_PENDING;
  rack->flags |= TCP_RACK_F_TLP_IS_RXT;
  rack->tlp_end_seq = 100;
  block = (sack_block_t) { .start = 0, .end = 100 };
  TCP_TEST (tcp_tlp_dsack_matches (tc, &block), "one-MSS D-SACK matches the TLP retransmission");
  /* The probe's copy was added to the plausibility budget when it was sent */
  tc->snd_nxt = 200;
  tc->dsack_undo.lifetime_unreported = 100;
  vec_reset_length (tc->rcv_opts.sacks);
  vec_add1 (tc->rcv_opts.sacks, block);
  tc->rcv_opts.n_sack_blocks = 1;
  clib_memset (&ac, 0, sizeof (ac));
  tcp_rcv_dsack (tc, 100, &ac);
  TCP_TEST ((ac.ack_flags & TCP_ACK_F_TLP_DSACK) && !tc->dsack_undo.lifetime_unreported,
	    "a D-SACK for the TLP probe consumes the probe's budget");
  ac.ack_flags = TCP_ACK_F_DSACK | TCP_ACK_F_TLP_DSACK;
  tc->snd_una = 200;
  tcp_tlp_process_ack (tc, 100, &ac);
  TCP_TEST (!tcp_tlp_is_pending (tc), "matching D-SACK on an old ACK resolves a spurious TLP");

  tc->flags |= TCP_CONN_TLP_PENDING;
  rack->flags |= TCP_RACK_F_TLP_IS_RXT;
  rack->tlp_end_seq = 200;
  block = (sack_block_t) { .start = 99, .end = 200 };
  TCP_TEST (!tcp_tlp_dsack_matches (tc, &block),
	    "D-SACK larger than one MSS does not match the TLP retransmission");
  ac.ack_flags = TCP_ACK_F_DSACK;
  tcp_tlp_process_ack (tc, 200, &ac);
  TCP_TEST (tcp_tlp_is_pending (tc), "non-matching D-SACK does not resolve TLP ambiguity");
  tcp_tlp_recovery_init (tc);

  tc->flags |= TCP_CONN_TLP_PENDING;
  rack->flags |= TCP_RACK_F_TLP_IS_RXT;
  rack->tlp_end_seq = 100;
  tc->snd_nxt = 200;
  clib_memset (&ac, 0, sizeof (ac));
  tcp_tlp_process_ack (tc, 200, &ac);
  TCP_TEST (
    !tcp_tlp_is_pending (tc) && (ac.ack_flags & TCP_ACK_F_TLP_RECOVERY),
    "later data makes ACK beyond retransmitted TLP reachable and reports a congestion event");

  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->snd_una = 0;
  tc->snd_nxt = 10 * tc->snd_mss;
  tc->cwnd = 20 * tc->snd_mss;
  tc->ssthresh = tc->cwnd;
  tc->cwnd_acc_bytes = tc->cwnd - 1;
  tc->mrtt_us = 0.1;
  tc->rcv_dupacks = 2;
  tc->rcv_opts.tsecr = 1234;
  clib_memset (&ac, 0, sizeof (ac));
  tcp_loss_tlp_recovery (tc, &ac);
  TCP_TEST (!tc->cwnd_acc_bytes && tc->fr_occurences == 1 && !tc->rcv_dupacks &&
	      tc->tsecr_last_ack == tc->rcv_opts.tsecr,
	    "TLP congestion response resets cumulative ACK state and records recovery");
  tcp_test_rack_cleanup (tc);

  /* A TLP ACK can expose another RACK loss. Enter ordinary recovery once so
   * the marked range is retransmitted instead of waiting for RTO. */
  tcp_test_rack_init (tc, thread_index);
  tc->state = TCP_STATE_ESTABLISHED;
  tcp_test_set_time (thread_index, 0.1);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 100;
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  tcp_rack_mark_sample_lost (tc, bts);
  tc->sack_sb.lost_bytes = 100;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->cwnd = 20 * tc->snd_mss;
  tc->ssthresh = tc->cwnd;
  tc->mrtt_us = 0.1;
  tc->flags |= TCP_CONN_RXT_PENDING;
  tc->rcv_dupacks = 2;
  clib_memset (&ac, 0, sizeof (ac));
  ac.ack_flags = TCP_ACK_F_TLP_RECOVERY | TCP_ACK_F_DUPACK;
  ac.last_lost = 100;
  tcp_loss_tlp_recovery (tc, &ac);
  TCP_TEST (tcp_in_fastrecovery (tc) && tc->fr_occurences == 1 && tc->snd_congestion == 100 &&
	      !tc->rcv_dupacks,
	    "cumulative TLP ACK with a newly marked RACK loss enters recovery once");
  tcp_test_rack_cleanup (tc);

  /* A pure duplicate ACK does not advance RACK state. The reordering timer
   * armed by the ACK that did advance it owns any later time-based check. */
  tcp_test_rack_init (tc, thread_index);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  TCP_TEST (!tcp_loss_old_ack_needs_full_feedback (tc),
	    "old pure ACK without delivery evidence skips full RACK feedback");
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  TCP_TEST (tcp_loss_old_ack_needs_full_feedback (tc),
	    "old ACK with SACK evidence enters full RACK feedback");
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  clib_memset (&ac, 0, sizeof (ac));
  tcp_test_ack_handle_feedback (tc, tc->snd_una, &ac);
  TCP_TEST (!(ac.ack_flags & TCP_ACK_F_DETECT_LOSS),
	    "pure duplicate ACK does not request a redundant RACK loss scan");
  tcp_test_rack_cleanup (tc);

  /* A cumulative ACK without SACK progress leaves no RACK loss candidate,
   * so clear the REO deadline without requesting a loss scan. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 0.10);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 100;
  rack->reo_deadline = 1;
  tcp_test_set_time (thread_index, 0.20);
  clib_memset (&ac, 0, sizeof (ac));
  tcp_ack_handle_feedback (tc, 100, &ac);
  TCP_TEST (ac.bytes_acked == 100 && !(ac.ack_flags & TCP_ACK_F_DETECT_LOSS) &&
	      rack->reo_deadline == 0,
	    "clean cumulative ACK defers timer refresh without a loss scan");
  tcp_test_rack_cleanup (tc);

  /* Replacement accounting is collected by the retransmit mutation walk,
   * without a separate scan over the same BT ranges. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 0.10);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 100;
  TCP_TEST (!tcp_bt_tx_order (tc)->links, "loss-free RACK does not allocate a second sample index");
  tcp_test_set_time (thread_index, 0.20);
  tcp_test_track_rxt (tc, 0, 100);
  TCP_TEST (rack->rxt_in_flight == 100 && tcp_test_bt_tx_order_is_sane (tc),
	    "first retransmission builds transmit ordering and adds one active copy");
  tcp_fastrecovery_on (tc);
  tc->snd_rxt_bytes = 200;
  tcp_test_set_time (thread_index, 0.25);
  tcp_test_track_rxt (tc, 0, 100);
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (rack->rxt_in_flight == 100 && tcp_test_bt_tx_order_is_sane (tc),
	    "new retransmission replaces the prior active copy without corrupting transmit order");
  TCP_TEST (bts->tx_in_flight == tcp_flight_size (tc),
	    "replacement sample records final logical flight");
  TCP_TEST (tc->rxt_delivered == 100 && tc->prr_delivered == 0,
	    "replacement retires the prior copy without creating delivery credit");
  tcp_test_rack_cleanup (tc);

  /* A retransmit can replace adjacent source samples with the same inherited
   * flags even if only some transmission copies remain active. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 0.10);
  tcp_bt_track_tx (tc, 200);
  tc->snd_nxt = 200;
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  tcp_rack_mark_sample_lost (tc, bts);
  tcp_test_set_time (thread_index, 0.20);
  tcp_test_track_rxt (tc, 0, 200);
  tcp_bt_split_at (tc, 100);
  tcp_fastrecovery_on (tc);
  tcp_rack_recovery_init (tc);
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  tcp_rack_mark_sample_lost (tc, bts);
  tc->snd_rxt_bytes += 200;
  tcp_test_set_time (thread_index, 0.30);
  tcp_test_track_rxt (tc, 0, 200);
  TCP_TEST (rack->rxt_in_flight == 200 && tc->rxt_delivered == 200 &&
	      tcp_rack_recovery_account_is_sane (tc) && tcp_test_bt_tx_order_is_sane (tc),
	    "replacement accounts mixed active retransmission copies per sample");
  tcp_test_rack_cleanup (tc);

  /* Free BT pool slots that are absent when transmit ordering is first
   * built, then reuse them for a retransmission and new data. Their side
   * links must be initialized before either insertion. */
  tcp_test_rack_init (tc, thread_index);
  tcp_test_set_time (thread_index, 0.10);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 0.20);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 0.30);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 0.40);
  tcp_test_rack_rcv_ack (tc, 200, &ac);
  tcp_test_track_rxt (tc, 200, 300);
  tcp_test_set_time (thread_index, 0.50);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "reused BT pool indices get initialized transmit-order links");
  tcp_test_rack_cleanup (tc);

  /* A burst can assign the same transmit timestamp to original and
   * retransmitted samples. Splitting and extending must preserve the
   * end-sequence tie-breaker used by RACK's transmit ordering. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 0.30);
  tcp_bt_track_tx (tc, 200);
  tc->snd_nxt = 200;
  tcp_test_track_rxt (tc, 0, 100);
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "partial retransmission preserves equal-timestamp transmit order");
  tcp_test_track_rxt (tc, 100, 200);
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "retransmission extension preserves equal-timestamp transmit order");
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "new original data appends after equal-timestamp retransmissions");
  tcp_test_rack_cleanup (tc);

  /* Selective delivery removes samples from the loss-candidate order while
   * retaining their BT history until the cumulative ACK catches up. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 0.30);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;
  tcp_test_set_time (thread_index, 0.40);
  tcp_test_track_rxt (tc, 0, 100);
  block = (sack_block_t) { 100, 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 0.50);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "partial SACK unlinks only its delivered prefix from transmit order");
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 200, 300 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 0.60);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST (tcp_test_bt_tx_order_is_sane (tc),
	    "complete SACK unlinks the delivered sample from transmit order");
  clib_memset (&ac, 0, sizeof (ac));
  tcp_scoreboard_set_reneging (&tc->sack_sb, 1, &ac);
  tcp_fastrecovery_on (tc);
  tcp_rack_recovery_init (tc);
  tc->prr_delivered = 17;
  tcp_rack_prepare_rto (tc, &sack_reneged);
  TCP_TEST (sack_reneged && tcp_test_bt_tx_order_is_sane (tc) && tc->prr_delivered == 17 &&
	      tc->sack_sb.lost_bytes == 300 && tc->lost == 300,
	    "SACK reneging accounts scoreboard and lifetime loss without PRR delivery credit");
  tcp_fastrecovery_off (tc);
  tc->prr_delivered = 0;
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 0 && range.end == 300,
	    "SACK reneging makes the full discarded range retransmission eligible");
  tcp_test_set_time (thread_index, 0.70);
  tcp_test_track_rxt (tc, 100, 300);
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 100, 300 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 0.95);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST ((rack->flags & TCP_RACK_F_SEG_IS_RXT) && rack->end_seq == 300,
	    "retransmitted reneged data advances RACK.segment");
  TCP_TEST (ac.acked_and_sacked == 0,
	    "retransmitted reneged data is not credited to delivery twice");
  tcp_test_rack_cleanup (tc);

  /* Delivery of a low-sequence retransmission can prove that original
   * transmissions at higher sequence numbers were lost. Production commits
   * snd_una before running loss detection, so high_sacked cannot bound this
   * scan. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  rack->min_rtt = 0.1;
  tcp_test_set_time (thread_index, 0.30);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt = 300;
  tcp_test_set_time (thread_index, 0.40);
  tcp_test_track_rxt (tc, 0, 100);
  tcp_test_set_time (thread_index, 0.60);
  tcp_test_rack_rcv_ack (tc, 100, &ac);
  TCP_TEST ((rack->flags & TCP_RACK_F_SEG_IS_RXT) && tc->sack_sb.high_sacked == tc->snd_una,
	    "cumulative ACK installs the retransmission as RACK.segment");
  TCP_TEST (ac.last_lost == 200 && tc->sack_sb.lost_bytes == 200,
	    "retransmission delivery finds higher-sequence original losses");
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 100 && range.end == 300,
	    "RACK selects losses at or above HighACK: [%u,%u)", range.start, range.end);
  tcp_test_rack_cleanup (tc);

  /* A reordered delivery updates RACK.rtt without moving RACK.segment
   * backwards in transmission order. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  fack = tc->sack_sb.high_sacked;
  tcp_test_set_time (thread_index, 0.70);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 0.80);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->tail);
  tcp_test_set_time (thread_index, 0.90);
  tcp_rack_sample_acked (tc, rack, bts, bts->max_seq, &fack, tcp_time_now_us (thread_index));
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  tcp_test_set_time (thread_index, 1.20);
  tcp_rack_sample_acked (tc, rack, bts, bts->max_seq, &fack, tcp_time_now_us (thread_index));
  TCP_TEST (rack->rtt > 0.49 && rack->xmit_ts > 0.79 && rack->xmit_ts < 0.81,
	    "late delivery refreshes RTT without moving RACK.xmit_ts backwards");
  tcp_test_rack_cleanup (tc);

  /* RACK replaces RFC 6675's packet-threshold loss classifier. Use enough
   * newly SACKed bytes to trigger the latter while the RACK reordering window
   * still defers the leading sample. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 0.20);
  tcp_bt_track_tx (tc, 301);
  tc->snd_nxt = 301;
  block = (sack_block_t) { 100, 301 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 0.21);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  lost = tcp_rack_detect_loss (tc, &next_to);
  TCP_TEST (ac.last_lost == 0 && lost == 0 && tc->sack_sb.lost_bytes == 0,
	    "RACK ignores the legacy SACK packet-threshold classifier");
  TCP_TEST (next_to > 0.002 && next_to < 0.003, "RACK retains its time-based reordering window");
  tcp_test_rack_cleanup (tc);

  /* RACK learns the packet-distance reordering degree for its DupThresh
   * fallback just like the legacy SACK path. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  rack->min_rtt = 0.1;
  tcp_test_set_time (thread_index, 0.30);
  for (u32 i = 0; i < 6; i++)
    {
      tcp_bt_track_tx (tc, 100);
      tc->snd_nxt += 100;
    }
  block = (sack_block_t) { 500, 600 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 0.40);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 500, 600 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 100, 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 0.50);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST (tc->sack_sb.reorder == 5 && tcp_rack_reordered (tc),
	    "RACK learns packet-distance reordering from original SACKed data: %u",
	    tc->sack_sb.reorder);
  rack->flags &= ~TCP_RACK_F_REORDERED;
  tc->sack_sb.sacked_bytes = 4 * tc->snd_mss;
  TCP_TEST (tcp_rack_reo_wnd (tc) > 0.0,
	    "RACK uses learned reordering degree for DupThresh fallback");
  tcp_test_rack_cleanup (tc);

  /* An undo keeps a RACK loss mark only if loss detection would set it now:
   * the head is sent before RACK.segment and, out of recovery, its deadline is
   * 1.00 + rtt 0.10 + reo_wnd 0.025. Before that, the mark is cleared and the
   * reorder timer covers it. */
  for (u32 i = 0; i < 2; i++)
    {
      f64 exit_time = i ? 1.20 : 1.12;

      tcp_test_rack_init (tc, thread_index);
      rack = tcp_rack_get_state (tc);
      tcp_test_set_time (thread_index, 1.00);
      tcp_bt_track_tx (tc, 100);
      tc->snd_nxt = 100;
      tcp_test_set_time (thread_index, 1.01);
      tcp_bt_track_tx (tc, 100);
      tc->snd_nxt = 200;
      block = (sack_block_t) { 100, 200 };
      vec_add1 (tc->rcv_opts.sacks, block);
      tcp_test_set_time (thread_index, 1.11);
      tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
      bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
      tcp_rack_mark_sample_lost (tc, bts);
      tc->sack_sb.lost_bytes = 100;
      clib_memset (&ac, 0, sizeof (ac));
      ac.ack_flags = TCP_ACK_F_DSACK_SPURIOUS;
      tc->cwnd = tc->prev_cwnd = 2000;
      tc->ssthresh = tc->prev_ssthresh = 1500;
      tc->mrtt_us = 0.1;
      tcp_test_set_time (thread_index, exit_time);
      tcp_fastrecovery_on (tc);
      tcp_loss_exit_recovery (tc, &ac);
      if (i)
	{
	  TCP_TEST ((bts->flags & (TCP_BTS_IS_LOST | TCP_BTS_TX_LOST)) ==
			(TCP_BTS_IS_LOST | TCP_BTS_TX_LOST) &&
		      tc->sack_sb.lost_bytes == 100 &&
		      tcp_loss_should_reenter_recovery (tc, &ac, 1),
		    "undo keeps a RACK loss past the reordering window");
	}
      else
	{
	  TCP_TEST (!(bts->flags & (TCP_BTS_IS_LOST | TCP_BTS_TX_LOST)) &&
		      tc->sack_sb.lost_bytes == 0 &&
		      !tcp_loss_should_reenter_recovery (tc, &ac, 1) &&
		      rack->timer_type == TCP_RACK_TIMER_REO && tcp_test_bt_tx_order_is_sane (tc),
		    "undo clears a RACK loss inside the reordering window and arms its timer");
	}
      tcp_test_rack_cleanup (tc);
    }

  /* A spurious rto marks data sent after RACK.segment. The ack of the
   * original head echoes a timestamp older than its retransmission, so RACK
   * does not advance and the undo clears the remaining mark. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_TSTAMP;
  tcp_test_set_time (thread_index, 0.90);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 100;
  tcp_test_set_time (thread_index, 1.00);
  tcp_test_rack_rcv_ack (tc, 100, &ac);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 200;
  tcp_test_set_time (thread_index, 1.01);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt = 300;
  tcp_test_set_time (thread_index, 1.50);
  lost = tcp_rack_mark_losses_on_rto (tc);
  tcp_recovery_on (tc);
  tcp_test_track_rxt (tc, 100, 200);
  TCP_TEST (lost == 200 && tc->sack_sb.lost_bytes == 200, "rto marks both outstanding samples");
  tc->rcv_opts.tsecr = (u32) (1.00 * TCP_TSTP_HZ);
  tcp_test_set_time (thread_index, 1.60);
  tcp_test_rack_rcv_ack (tc, 200, &ac);
  TCP_TEST (rack->end_seq == 100 && tc->sack_sb.lost_bytes == 100,
	    "original head ack leaves RACK.segment before the rto");
  ac.ack_flags |= TCP_ACK_F_EIFEL_SPURIOUS;
  tc->cwnd = tc->prev_cwnd = 2000;
  tc->ssthresh = tc->prev_ssthresh = 1500;
  tc->mrtt_us = 0.1;
  tcp_loss_exit_recovery (tc, &ac);
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->min_seq == 200 && !(bts->flags & (TCP_BTS_IS_LOST | TCP_BTS_TX_LOST)) &&
	      tc->sack_sb.lost_bytes == 0 && !tcp_loss_should_reenter_recovery (tc, &ac, 1) &&
	      tcp_test_bt_tx_order_is_sane (tc),
	    "spurious rto undo clears rto loss marks after RACK.segment");
  tcp_test_rack_cleanup (tc);

  /* A syntactically valid D-SACK without prior retransmissions
   * must not change RACK's reordering state. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tc->snd_una = tc->snd_nxt = 1000;
  tc->sack_sb.high_sacked = tc->snd_una;

  tcp_test_set_time (thread_index, 1.0);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 1.01);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 900, 1000 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 1100, 1200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 1.10);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST (ac.ack_flags & TCP_ACK_F_DSACK,
	    "SACK processing reports a block below the cumulative ACK as a DSACK");
  TCP_TEST (!(ac.ack_flags & TCP_ACK_F_DSACK_VALID) && rack->reo_wnd_mult == 1 &&
	      !tcp_rack_reordered (tc),
	    "unattributed DSACK does not influence RACK reordering state");
  tcp_test_rack_cleanup (tc);

  /* A plausible D-SACK grows reo_wnd once
   * per round so persistent reordering does not repeatedly trigger the same
   * spurious RACK loss. Exercise D-SACK parsing, byte-tracker delivery, and
   * loss detection together. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tc->snd_una = tc->snd_nxt = 900;
  tc->sack_sb.high_sacked = tc->snd_una;

  tcp_test_set_time (thread_index, 0.8);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tc->flags |= TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY;
  tcp_test_set_time (thread_index, 0.9);
  tcp_test_track_rxt (tc, 900, 1000);
  tcp_test_set_time (thread_index, 1.0);
  tcp_test_rack_rcv_ack (tc, 1000, &ac);

  tcp_test_set_time (thread_index, 1.0);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 1.01);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 900, 1000 };
  vec_add1 (tc->rcv_opts.sacks, block);
  block = (sack_block_t) { 1100, 1200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 1.10);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST ((ac.ack_flags & (TCP_ACK_F_DSACK | TCP_ACK_F_DSACK_VALID)) ==
		(TCP_ACK_F_DSACK | TCP_ACK_F_DSACK_VALID) &&
	      !tcp_dsack_pending_bytes (tc),
	    "RACK accepts a plausible DSACK credited to the undo budget");
  base_reo = rack->min_rtt / 4.0;
  TCP_TEST (rack->reo_wnd_mult == 2 && rack->reo_wnd_persist == 16,
	    "first DSACK doubles reo_wnd for 16 recoveries");
  TCP_TEST (tcp_rack_reordered (tc), "DSACK makes the connection reordering state sticky");
  TCP_TEST (tcp_rack_reo_wnd (tc) == 2.0 * base_reo, "adaptive reo_wnd uses the DSACK multiplier");

  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 900, 1000 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST ((ac.ack_flags & TCP_ACK_F_DSACK) &&
	      !(ac.ack_flags & (TCP_ACK_F_DSACK_VALID | TCP_ACK_F_DETECT_LOSS)) &&
	      rack->reo_wnd_mult == 2,
	    "repeated DSACK beyond the lifetime retransmit bound does not inflate reo_wnd");

  tcp_fastrecovery_on (tc);
  TCP_TEST (tcp_rack_reo_wnd (tc) == 2.0 * base_reo,
	    "DSACK-inflated reo_wnd remains active during recovery");
  tcp_fastrecovery_off (tc);

  tcp_test_set_time (thread_index, 1.12);
  TCP_TEST (1.0 + rack->rtt + base_reo < 1.12, "fixed reo_wnd would repeat the spurious loss");
  lost = tcp_rack_detect_loss (tc, &next_to);
  TCP_TEST (lost == 0 && next_to > 0.014 && next_to < 0.016,
	    "adaptive reo_wnd defers the repeatedly reordered sample");

  /* More DSACKs in the same round must not inflate the window. */
  tcp_rack_update_reo_wnd (tc, 1 /* is_dsack */);
  TCP_TEST (rack->reo_wnd_mult == 2, "multiple DSACKs in one round grow reo_wnd only once");

  /* Cumulative progress through the saved SND.NXT starts a new round. */
  tc->snd_una = tc->snd_nxt;
  tc->snd_nxt += 100;
  reo_wnd_updated = tcp_rack_update_reo_wnd (tc, 1 /* is_dsack */);
  TCP_TEST (rack->reo_wnd_mult == 3 && rack->reo_wnd_persist == 16,
	    "DSACK in a later round grows reo_wnd again");
  ac.ack_flags = reo_wnd_updated ? TCP_ACK_F_REO_WND_UPDATED : 0;
  tcp_rack_recovery_exit (tc, &ac);
  TCP_TEST (rack->reo_wnd_persist == 16,
	    "DSACK adjustment wins over recovery exit on the same ACK");

  ac.ack_flags = 0;
  for (u32 i = 0; i < TCP_RACK_REO_WND_PERSIST - 1; i++)
    {
      tcp_rack_recovery_exit (tc, &ac);
    }
  TCP_TEST (rack->reo_wnd_mult == 3 && rack->reo_wnd_persist == 1,
	    "adaptive reo_wnd persists through 15 later recoveries");
  tcp_rack_recovery_exit (tc, &ac);
  TCP_TEST (rack->reo_wnd_mult == 1 && rack->reo_wnd_persist == 0,
	    "adaptive reo_wnd resets after 16 later recoveries");
  tcp_test_rack_cleanup (tc);

  /* Coalesce all candidates older than RACK.segment on one timer. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 1.0);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 1.08);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 1.09);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 1.10);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  block = (sack_block_t) { 300, 400 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 1.20);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);

  lost = tcp_rack_detect_loss (tc, &next_to);
  TCP_TEST (ac.last_lost == 100 && lost == 0,
	    "ACK processing marks only the expired RACK sample, lost %u", ac.last_lost);
  TCP_TEST (next_to > 0.014 && next_to < 0.016,
	    "one RACK timer covers all remaining candidates, %.6f", next_to);
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->min_seq == 0 && bts->max_seq == 100 && (bts->flags & TCP_BTS_IS_LOST),
	    "first byte-tracker sample is marked lost");
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (bts->min_seq == 100 && bts->max_seq == 200 && !(bts->flags & TCP_BTS_IS_LOST),
	    "unexpired byte-tracker sample remains outstanding");
  TCP_TEST (pool_elts (tc->sack_sb.holes) == 0,
	    "RACK does not allocate scoreboard holes in BT mode");
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 0 && range.end == 100,
	    "RACK retransmit selection returns the expired range only");
  tcp_test_track_rxt (tc, range.start, range.end);
  tc->sack_sb.high_rxt = range.end;
  TCP_TEST (!tcp_bt_next_rack_rxt_range (tc, &range),
	    "RACK retransmit selection skips fresh retransmissions and unexpired ranges");

  tcp_test_set_time (thread_index, 1.216);
  lost = tcp_rack_detect_loss (tc, &next_to);
  TCP_TEST (lost == 200 && tc->sack_sb.lost_bytes == 300,
	    "coalesced timeout expires all remaining candidates");
  tcp_test_rack_cleanup (tc);

  /* Verify that a lost retransmission is counted and rewinds high_rxt. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 2.0);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 2.10);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  block = (sack_block_t) { 100, 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 2.20);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  lost = tcp_rack_detect_loss (tc, &next_to);
  TCP_TEST (ac.last_lost == 100 && lost == 0, "original transmission declared lost");

  tcp_test_set_time (thread_index, 2.21);
  tcp_test_track_rxt (tc, 0, 100);
  tc->sack_sb.high_rxt = 100;
  tcp_test_set_time (thread_index, 2.22);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  vec_reset_length (tc->rcv_opts.sacks);
  block = (sack_block_t) { 200, 300 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_set_time (thread_index, 2.32);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);

  tcp_test_set_time (thread_index, 2.334);
  lost = tcp_rack_detect_loss (tc, &next_to);
  TCP_TEST (lost == 0 && next_to > 0.0, "retransmission is retained until RTT+reo deadline");
  tcp_fastrecovery_on (tc);
  tc->snd_rxt_bytes = rack->rxt_in_flight;
  tc->rxt_delivered = 0;
  tc->prr_delivered = 0;
  tcp_test_set_time (thread_index, 2.336);
  lost = tcp_rack_detect_loss (tc, &next_to);
  TCP_TEST (lost == 100, "lost retransmission counted as a new loss");
  TCP_TEST (tc->sack_sb.lost_bytes == 100,
	    "lost retransmission does not duplicate scoreboard loss");
  TCP_TEST (tc->sack_sb.high_rxt == 0, "lost retransmission rewinds high_rxt");
  TCP_TEST (tc->rxt_delivered == 100 && tc->prr_delivered == 0,
	    "RACK loss retires the retransmission without creating delivery credit");
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 0 && range.end == 100,
	    "RACK selects a retransmission only after that copy is declared lost");
  tcp_test_rack_cleanup (tc);

  /* Byte-tracker mutations can leave an eligible RACK range behind HighRxt.
   * RACK selection follows the active transmission's loss state rather than
   * RFC 6675's monotonically increasing retransmit order. */
  tcp_test_rack_init (tc, thread_index);
  tcp_test_set_time (thread_index, 2.0);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 2.1);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;

  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  bts->flags |= TCP_BTS_IS_LOST | TCP_BTS_TX_LOST;
  tc->sack_sb.lost_bytes = 100;
  tcp_bt_init_rxt (tc, 0);
  tc->sack_sb.high_rxt = 200;
  tc->bt->cur_rxt_end = tc->sack_sb.high_rxt;
  have_range = tcp_bt_next_rack_rxt_range (tc, &range);
  TCP_TEST (have_range && range.start == 0 && range.end == 100,
	    "RACK selects an eligible range behind HighRxt");
  TCP_TEST (tc->sack_sb.high_rxt == range.start,
	    "RACK moves its retransmit cursor to the selected range");
  tcp_test_rack_cleanup (tc);

  /* Verify that RTO marks one segment before RACK has an RTT sample. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 3.0);
  tcp_bt_track_tx (tc, 200);
  tc->snd_nxt += 200;
  tcp_bt_split_at (tc, 40);
  tcp_bt_split_at (tc, 70);
  tcp_test_set_time (thread_index, 3.20);
  lost = tcp_rack_mark_losses_on_rto (tc);
  TCP_TEST (lost == 100 && tc->sack_sb.lost_bytes == 100,
	    "RTO marks first sample only without a RACK RTT");
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST ((bts->flags & TCP_BTS_IS_LOST) && bts->min_seq == 0 && bts->max_seq == 40,
	    "RTO marks the first fragment of the initial segment");
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST ((bts->flags & TCP_BTS_IS_LOST) && bts->min_seq == 40 && bts->max_seq == 70,
	    "RTO marks the middle fragment of the initial segment");
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST ((bts->flags & TCP_BTS_IS_LOST) && bts->min_seq == 70 && bts->max_seq == 100,
	    "RTO marks the final fragment of the initial segment");
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (!(bts->flags & TCP_BTS_IS_LOST) && bts->min_seq == 100 && bts->max_seq == 200,
	    "RTO leaves later sample outstanding");
  tcp_test_rack_cleanup (tc);

  /* A fresh RTO enters recovery after preparing the byte tracker. Suppress
   * reo_wnd explicitly so an old-enough later sample is not delayed merely
   * because the generic recovery flag has not been set yet. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 3.30);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 3.40);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  rack->rtt = 0.10;
  rack->min_rtt = 0.10;
  tcp_test_set_time (thread_index, 3.505);
  lost = tcp_rack_mark_losses_on_rto (tc);
  TCP_TEST (lost == 200 && tc->sack_sb.lost_bytes == 200,
	    "fresh RTO does not apply reo_wnd without reordering");
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (bts->flags & TCP_BTS_IS_LOST, "fresh RTO marks the forced head sample");
  bts = pool_elt_at_index (tc->bt->samples, bts->next);
  TCP_TEST (bts->flags & TCP_BTS_IS_LOST, "fresh RTO marks a later sample older than the RACK RTT");
  tcp_test_rack_cleanup (tc);

  /* Verify that timestamp echoes disambiguate retransmission ACKs. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  fack = tc->sack_sb.high_sacked;
  tcp_test_set_time (thread_index, 4.0);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 4.01);
  tcp_test_track_rxt (tc, 0, 100);
  tx_tsval = tcp_tstamp (tc);
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  tcp_test_set_time (thread_index, 4.10);
  TCP_TEST (
    !tcp_rack_sample_acked (tc, rack, bts, bts->max_seq, &fack, tcp_time_now_us (thread_index)) &&
      rack->rtt == 0.0,
    "retransmission ACK without timestamps or MinRTT remains ambiguous");
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_TSTAMP;
  tc->rcv_opts.tsecr = tx_tsval - 1;
  TCP_TEST (
    !tcp_rack_sample_acked (tc, rack, bts, bts->max_seq, &fack, tcp_time_now_us (thread_index)) &&
      rack->rtt == 0.0,
    "ambiguous retransmission ACK does not advance RACK");
  tc->rcv_opts.tsecr = tx_tsval + 1;
  tc->mrtt_us = 0.05;
  TCP_TEST (
    tcp_rack_sample_acked (tc, rack, bts, bts->max_seq, &fack, tcp_time_now_us (thread_index)) &&
      rack->rtt > rack->min_rtt,
    "the handshake RTT bootstraps a timestamp-identified retransmission");
  tc->rcv_opts.tsecr = tx_tsval;
  rack->rtt = 0.0;
  rack->min_rtt = 0.2;
  TCP_TEST (
    !tcp_rack_sample_acked (tc, rack, bts, bts->max_seq, &fack, tcp_time_now_us (thread_index)) &&
      rack->rtt == 0.0,
    "matching timestamp echo does not accept RTT below MinRTT");
  tcp_test_rack_cleanup (tc);

  /* A cumulative ACK spanning multiple samples must start from the previous
   * FACK while byte-tracker feedback advances the cumulative frontier. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  tcp_test_set_time (thread_index, 4.20);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 4.21);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tcp_test_set_time (thread_index, 4.30);
  tcp_test_rcv_sacks (tc, 200, &ac);
  tc->snd_una = 200;
  TCP_TEST (tc->sack_sb.high_sacked == 200, "BT feedback advances FACK to cumulative ACK");
  TCP_TEST (!tcp_rack_reordered (tc), "clean multi-sample ACK does not indicate reordering");
  tcp_test_rack_cleanup (tc);

  /* Verify that ACK-local FACK detects reordered original data. */
  tcp_test_rack_init (tc, thread_index);
  rack = tcp_rack_get_state (tc);
  fack = tc->sack_sb.high_sacked;
  tcp_test_set_time (thread_index, 5.0);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  tcp_test_set_time (thread_index, 5.01);
  tcp_bt_track_tx (tc, 100);
  tc->snd_nxt += 100;
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->tail);
  tcp_test_set_time (thread_index, 5.10);
  tcp_rack_sample_acked (tc, rack, bts, bts->max_seq, &fack, tcp_time_now_us (thread_index));
  TCP_TEST (!tcp_rack_reordered (tc), "forward-most delivery is not reordered");
  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  tcp_rack_sample_acked (tc, rack, bts, bts->max_seq, &fack, tcp_time_now_us (thread_index));
  TCP_TEST (tcp_rack_reordered (tc), "original data below FACK is reordered");
  tcp_test_rack_cleanup (tc);

  /* Carry outstanding retransmission state into recovery. */
  tcp_test_rack_init (tc, thread_index);
  tcp_test_set_time (thread_index, 6.0);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt += 300;
  tcp_test_set_time (thread_index, 6.1);
  tcp_test_track_rxt (tc, 0, 100);
  tcp_test_set_time (thread_index, 6.2);
  tcp_test_track_rxt (tc, 100, 200);

  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->cwnd = 2000;
  tc->ssthresh = 1500;
  tc->mrtt_us = 0.1;
  tc->sack_sb.high_rxt = 200;
  tc->flags |= TCP_CONN_RXT_PENDING;
  tcp_loss_enter_recovery (tc);
  TCP_TEST (tc->snd_rxt_bytes == 200, "RACK carries retransmission flight into the new recovery");
  TCP_TEST (tc->sack_sb.high_rxt == 200, "RACK preserves the carried retransmission frontier");
  TCP_TEST (tcp_fastrecovery_prr_snd_space (tc) == 0,
	    "carried retransmissions initially constrain PRR");

  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  tcp_rack_mark_sample_lost (tc, bts);
  block = (sack_block_t) { 100, 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  rack = tcp_rack_get_state (tc);
  TCP_TEST (rack->rxt_in_flight == 0, "RACK excludes SACKed retransmissions from flight");
  tcp_cong_recovery_off (tc);
  tcp_loss_enter_recovery (tc);
  TCP_TEST (tc->snd_rxt_bytes == 0, "RACK excludes lost and SACKed retransmissions on re-entry");
  tcp_test_rack_cleanup (tc);

  /* Derive retransmission delivery from active byte-tracker copies. */
  tcp_test_rack_init (tc, thread_index);
  tcp_test_set_time (thread_index, 7.0);
  tcp_bt_track_tx (tc, 300);
  tc->snd_nxt += 300;
  tcp_test_set_time (thread_index, 7.1);
  tcp_test_track_rxt (tc, 0, 100);
  tcp_test_set_time (thread_index, 7.2);
  tcp_test_track_rxt (tc, 100, 200);

  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->cwnd = 2000;
  tc->ssthresh = 1500;
  tc->mrtt_us = 0.1;
  tc->flags |= TCP_CONN_RXT_PENDING;
  tcp_loss_enter_recovery (tc);
  rack = tcp_rack_get_state (tc);
  TCP_TEST (rack->rxt_in_flight == 200 && tc->snd_rxt_bytes == 200 && tc->rxt_delivered == 0,
	    "recovery starts from active retransmission copies");

  block = (sack_block_t) { 100, 200 };
  vec_add1 (tc->rcv_opts.sacks, block);
  tcp_test_rcv_sacks (tc, tc->snd_una, &ac);
  TCP_TEST (rack->rxt_in_flight == 100 && ac.rxt_sacked == 100,
	    "byte tracker reports the SACKed retransmission copy exactly");

  bts = pool_elt_at_index (tc->bt->samples, tc->bt->head);
  TCP_TEST (tcp_rack_mark_sample_lost (tc, bts) == 100,
	    "RACK loss retires the other retransmission copy");
  TCP_TEST (rack->rxt_in_flight == 0 && tc->rxt_delivered == 100,
	    "RACK loss does not consume pending ACK feedback");

  tc->rxt_delivered += ac.rxt_sacked;
  TCP_TEST (tc->rxt_delivered == tc->snd_rxt_bytes,
	    "ACK and RACK loss feedback retire each copy once");

  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tcp_test_rcv_sacks (tc, 200, &ac);
  tc->snd_una = 200;
  TCP_TEST (rack->rxt_in_flight == 0 && ac.rxt_sacked == 0 &&
	      tc->rxt_delivered == tc->snd_rxt_bytes,
	    "cumulative ACK does not credit the SACKed copy twice");

  vec_reset_length (tc->rcv_opts.sacks);
  tcp_test_rcv_sacks (tc, 300, &ac);
  tc->snd_una = 300;
  TCP_TEST (rack->rxt_in_flight == 0 && tc->rxt_delivered == tc->snd_rxt_bytes,
	    "original delivery does not change retransmission flight");
  tcp_test_rack_cleanup (tc);

  return 0;
}

/* In SYN_RCVD the rx fifo exists, so the SYN-ACK advertises its size, up to
 * the unscaled maximum, instead of the smallest fifo size. */
static int
tcp_test_synack_wnd (vlib_main_t *vm, u32 fifo_size, u32 expected_wnd)
{
  tcp_e2e_params_t params = {
    .name = "synack_wnd",
    .client_addr = 0x1c1c1c01,
    .server_addr = 0x1d1d1d01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2263,
    .client_port = 0,
    .secret = 2262,
    .rx_fifo_size = fifo_size,
    .tx_fifo_size = 64 << 10,
  };
  tcp_e2e_ctx_t _ctx = {}, *ctx = &_ctx;
  int rv = 0;

  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "synack_wnd: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }

  /* Until the server sends anything else, the client's window is the SYN-ACK's */
  if (!TCP_TEST_I ((ctx->client_tc->snd_wnd == expected_wnd),
		   "syn-ack advertises rx fifo size %u (wnd %u, expected %u)", fifo_size,
		   ctx->client_tc->snd_wnd, expected_wnd))
    rv = 1;

cleanup:
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* The handshake rtt does not depend on how long the half-open's thread was
 * idle. Connects may run on main while the half-open belongs to another
 * thread, whose cached clock is stale while it is idle */
static int
tcp_test_syn_rtt (vlib_main_t *vm)
{
  tcp_e2e_params_t params = {
    .name = "syn_rtt",
    .client_addr = 0x34343401,
    .server_addr = 0x35353501,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = 2287,
    .client_port = 0,
    .secret = 2286,
  };
  tcp_e2e_ctx_t _ctx = {}, *ctx = &_ctx;
  f64 idle = 0.5, srtt;
  int rv = 0;

  /* As if the half-open's thread had been idle */
  tcp_set_time_now (tcp_get_worker (transport_cl_thread ()), vlib_time_now (vm) - idle);
  if (!TCP_TEST_I ((tcp_e2e_setup (vm, ctx, &params) == 0), "syn_rtt: e2e setup"))
    {
      rv = 1;
      goto cleanup;
    }

  srtt = ctx->client_tc->srtt * TCP_TICK;
  if (!TCP_TEST_I ((srtt < idle / 2 && ctx->client_tc->mrtt_us < idle / 2),
		   "handshake rtt ignores the idle time of the half-open's thread (srtt %.1f ms, "
		   "mrtt %.1f ms)",
		   srtt * 1e3, ctx->client_tc->mrtt_us * 1e3))
    rv = 1;

cleanup:
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  return rv;
}

/* RFC 6928 initial window, min (10 * MSS, max (2 * MSS, 14600)), unless the
 * multiplier is configured */
static int
tcp_test_initial_cwnd (void)
{
  u16 multiplier = tcp_cfg.initial_cwnd_multiplier;
  tcp_connection_t _tc = {}, *tc = &_tc;
  u32 iw[5];

  tcp_cfg.initial_cwnd_multiplier = 0;
  tc->snd_mss = 536;
  iw[0] = tcp_initial_cwnd (tc);
  tc->snd_mss = 1448;
  iw[1] = tcp_initial_cwnd (tc);
  tc->snd_mss = 1500;
  iw[2] = tcp_initial_cwnd (tc);
  tc->snd_mss = 8948;
  iw[3] = tcp_initial_cwnd (tc);
  tcp_cfg.initial_cwnd_multiplier = 4;
  iw[4] = tcp_initial_cwnd (tc);
  tcp_cfg.initial_cwnd_multiplier = multiplier;

  TCP_TEST ((iw[0] == 10 * 536), "initial window is 10 segments for mss 536");
  TCP_TEST ((iw[1] == 10 * 1448), "initial window is 10 segments for mss 1448");
  TCP_TEST ((iw[2] == 14600), "initial window is 14600 bytes for mss 1500");
  TCP_TEST ((iw[3] == 2 * 8948), "initial window is 2 segments for mss 8948");
  TCP_TEST ((iw[4] == 4 * 8948), "configured multiplier overrides the initial window");

  return 0;
}

/* CUBIC paces at 2x in early slow start and at the avoidance gain from
 * ssthresh / 2. NewReno paces at the avoidance gain. That gain is above the
 * window rate, cwnd / rtt, so the window, not the pacer, limits the flight */
static int
tcp_test_cc_pacing (void)
{
  const tcp_cc_algorithm_type_e cc_types[] = { TCP_CC_CUBIC, TCP_CC_NEWRENO };
  const struct
  {
    u32 ssthresh;
    u8 early_slow_start;
    const char *phase;
  } cases[] = {
    { 0x7FFFFFFFU, 1, "initial slow start" },
    { 200002, 1, "below ssthresh / 2" },
    { 200000, 0, "at ssthresh / 2" },
    { 199998, 0, "above ssthresh / 2" },
    { 100000, 0, "at ssthresh" },
    { 99998, 0, "above ssthresh" },
  };
  tcp_connection_t _tc = {}, *tc = &_tc;
  u64 rate, expected_rate;
  u32 i, j;

  tc->srtt = 0.01 / TCP_TICK;
  tc->mrtt_us = 0.01;
  tc->cwnd = 100000;

  TCP_TEST ((tcp_cc_window_pacing_rate (tc, TCP_PACING_GAIN) > 10000000),
	    "avoidance pacing is above the window rate");

  for (i = 0; i < ARRAY_LEN (cc_types); i++)
    {
      tc->cc_algo = tcp_cc_algo_get (cc_types[i]);
      for (j = 0; j < ARRAY_LEN (cases); j++)
	{
	  tc->ssthresh = cases[j].ssthresh;
	  if (cc_types[i] == TCP_CC_CUBIC && cases[j].early_slow_start)
	    expected_rate = 20000000;
	  else
	    expected_rate = tcp_cc_window_pacing_rate (tc, TCP_PACING_GAIN);
	  rate = tcp_cc_get_pacing_rate (tc);
	  TCP_TEST ((rate == expected_rate), "%s pacing in %s: %llu bytes/s (expected %llu)",
		    tc->cc_algo->name, cases[j].phase, rate, expected_rate);
	}
    }

  return 0;
}

static int
tcp_test_startup (vlib_main_t *vm, unformat_input_t *input)
{
  const struct
  {
    u32 fifo_size;
    u32 expected_wnd;
  } cases[] = {
    { 4 << 10, 4 << 10 },
    { 32 << 10, 32 << 10 },
    { 64 << 10, TCP_WND_MAX },
  };
  u32 i;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  for (i = 0; i < ARRAY_LEN (cases); i++)
    if ((rv = tcp_test_synack_wnd (vm, cases[i].fifo_size, cases[i].expected_wnd)))
      return rv;

  if ((rv = tcp_test_syn_rtt (vm)))
    return rv;

  if ((rv = tcp_test_initial_cwnd ()))
    return rv;

  if ((rv = tcp_test_cc_pacing ()))
    return rv;

  return 0;
}

/* Exercise undo on all backends, with and without sequence wrap. */
typedef enum
{
  TCP_TEST_UNDO_LATE,
  TCP_TEST_UNDO_OVERLAP,
  TCP_TEST_UNDO_MIXED_OLD,
  TCP_TEST_UNDO_REPEAT_COPY,
  TCP_TEST_UNDO_FRAGMENTED,
  TCP_TEST_UNDO_EIFEL_LATE,
  TCP_TEST_UNDO_RETIRED_GAP,
  TCP_TEST_UNDO_ACTIVE_GAP,
  TCP_TEST_UNDO_ACTIVE_PARTIAL,
  TCP_TEST_UNDO_BUDGET_LIMIT,
  TCP_TEST_UNDO_REENTRY,
  TCP_TEST_UNDO_TLP,
  TCP_TEST_UNDO_AGE,
  TCP_TEST_UNDO_BT_TOGGLE,
  TCP_TEST_UNDO_EARLY_UNDO,
  TCP_TEST_UNDO_AGE_RECOVERY,
  TCP_TEST_UNDO_UNRETRANSMITTED_TAIL,
  TCP_TEST_UNDO_FEEDBACK_NO_RECOVERY,
  TCP_TEST_UNDO_FEEDBACK_DISABLED,
  TCP_TEST_UNDO_DUP_ACK,
  TCP_TEST_UNDO_REENTRY_AFTER_ACK,
  TCP_TEST_UNDO_RETRY_ACTIVE,
  TCP_TEST_UNDO_LIFETIME_BOUND,
  TCP_TEST_UNDO_RTO_DUP_ACK,
  TCP_TEST_UNDO_RTO_REARM,
  TCP_TEST_UNDO_EARLY_UNDO_TLP,
  TCP_TEST_UNDO_RTO_HEAD,
  TCP_TEST_UNDO_ISLAND_DUP,
  TCP_TEST_UNDO_THIRD_EPISODE,
  TCP_TEST_UNDO_LATE_PERSIST,
  TCP_TEST_UNDO_N_CASES,
} tcp_test_undo_case_t;

static void
tcp_test_dsack_report (tcp_connection_t *tc, u32 start, u32 end, u32 ack, tcp_ack_ctx_t *ac)
{
  sack_block_t block = { start, end };

  vec_reset_length (tc->rcv_opts.sacks);
  vec_add1 (tc->rcv_opts.sacks, block);
  if (seq_gt (start, ack))
    {
      block.end = seq_min (tc->snd_nxt, (u32) ((u64) end + 100));
      vec_add1 (tc->rcv_opts.sacks, block);
    }
  tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = vec_len (tc->rcv_opts.sacks);
  tcp_test_rack_rcv_ack (tc, ack, ac);
}

static void
tcp_test_dsack_ack (tcp_connection_t *tc, u32 ack, tcp_ack_ctx_t *ac)
{
  vec_reset_length (tc->rcv_opts.sacks);
  tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
  tc->rcv_opts.n_sack_blocks = 0;
  tcp_test_rack_rcv_ack (tc, ack, ac);
}

static int
tcp_test_dsack_undo_case (u32 backend, tcp_test_undo_case_t kind, u32 wrap)
{
  tcp_connection_t _tc = {}, *tc = &_tc;
  tcp_ack_ctx_t ac = {};
  /* Compute offsets in 64 bits and truncate to the 32-bit TCP sequence space
   * at call/assignment boundaries and when comparing expected sequences. */
  u64 base = wrap ? 0xffffff00 : 1000;
  int rv = 0;

#define UNDO_CHECK(cond, msg)                                                                      \
  do                                                                                               \
    {                                                                                              \
      if (!TCP_TEST_I ((cond), "backend %u case %u wrap %u: " msg, backend, kind, wrap))           \
	{                                                                                          \
	  rv = 1;                                                                                  \
	  goto cleanup;                                                                            \
	}                                                                                          \
    }                                                                                              \
  while (0)

  if (backend == 2)
    tcp_test_rack_init (tc, 0);
  else
    {
      scoreboard_init (&tc->sack_sb);
      tcp_connection_timers_init (tc);
    }
  tc->snd_mss = 100;
  tc->snd_una = tc->snd_nxt = tc->sack_sb.high_sacked = base;
  tc->snd_wnd = tc->snd_wnd_max = 4000;
  tc->rcv_opts.flags = TCP_OPTS_FLAG_SACK_PERMITTED;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_NEWRENO);
  tc->cwnd = 2000;
  tc->ssthresh = 1500;
  tc->srtt = .05 * THZ;
  tc->mrtt_us = .05;
  tc->rto = TCP_RTO_MIN;
  tcp_test_set_time (0, 1);
  if (backend == 1)
    tcp_bt_init (tc);
  if (backend)
    {
      tc->bt->cur_rxt_end = tc->bt->sack_loss_high = base;
      tcp_bt_track_tx (tc, 1000);
    }
  tc->snd_nxt = (u32) (base + 1000);
  tc->bytes_out = 1000;
  tc->flags |= TCP_CONN_RXT_PENDING;

  if (kind == TCP_TEST_UNDO_FEEDBACK_DISABLED)
    tc->sack_sb.flags |= TCP_DSACK_UNDO_DISABLED;
  if (kind != TCP_TEST_UNDO_FEEDBACK_NO_RECOVERY)
    tcp_loss_enter_recovery (tc);

  if (kind == TCP_TEST_UNDO_FEEDBACK_NO_RECOVERY || kind == TCP_TEST_UNDO_FEEDBACK_DISABLED)
    {
      u32 cwnd = tc->cwnd;
      tcp_test_bt_track_output_rxt (tc, base + 100, base + 200);
      UNDO_CHECK (!tcp_dsack_pending_bytes (tc) && !tcp_dsack_has_undo (tc),
		  "retransmit outside undo tracking charges no undo budget");
      tcp_test_dsack_report (tc, base + 100, base + 200, base + 500, &ac);
      UNDO_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK_VALID) &&
		    !(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) && tc->cwnd == cwnd,
		  "plausible duplicate feedback is independent of congestion undo");
      if (backend == 2)
	UNDO_CHECK (tcp_rack_get_state (tc)->reo_wnd_mult == 2,
		    "RACK adapts before recovery and with undo disabled");
      goto cleanup;
    }

  UNDO_CHECK (!tcp_dsack_has_undo (tc) && !tcp_dsack_pending_bytes (tc) &&
		tc->dsack_undo.start == base && tc->dsack_undo.end == base,
	      "empty recovery has no retransmitted sequence scope");

  if (kind == TCP_TEST_UNDO_BUDGET_LIMIT)
    {
      tcp_test_dsack_report (tc, base - 100, base, base, &ac);
      UNDO_CHECK (!(ac.ack_flags & (TCP_ACK_F_DSACK_VALID | TCP_ACK_F_DSACK_SPURIOUS)) &&
		    !(tc->sack_sb.flags & TCP_DSACK_UNDO_DISABLED),
		  "no retransmission cannot become an undo from a duplicate report");
      tcp_test_bt_track_output_rxt (tc, base + 100, base + 200);
      tc->dsack_undo.pending_bytes = (u32) ~0 - 50;
      tcp_test_bt_track_output_rxt (tc, base + 300, base + 400);
      UNDO_CHECK (tcp_dsack_pending_bytes (tc) == (u32) ~0 - 50 &&
		    (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE) &&
		    tc->dsack_undo.end == (u32) (base + 400),
		  "retransmit budget overflow fails this episode without wrapping");
      tcp_test_dsack_ack (tc, base + 200, &ac);
      ac.ack_flags = TCP_ACK_F_EIFEL_SPURIOUS;
      tcp_loss_exit_recovery (tc, &ac);
      tc->flags |= TCP_CONN_RXT_PENDING;
      tcp_loss_enter_recovery (tc);
      UNDO_CHECK (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE,
		  "budget overflow retains outstanding-copy bounds across a new reduction");
      goto cleanup;
    }

  if (kind == TCP_TEST_UNDO_FRAGMENTED)
    {
      tcp_test_bt_track_output_rxt (tc, base, base + 1000);
      for (u32 i = 0; i < 128; i++)
	tcp_test_dsack_report (tc, base + 100 + 2 * i, base + 101 + 2 * i, base + 50, &ac);
      UNDO_CHECK (tcp_dsack_pending_bytes (tc) == (backend ? 872 : 1000) &&
		    !(tc->sack_sb.flags & (TCP_DSACK_INELIGIBLE | TCP_DSACK_UNDO_DISABLED)),
		  "fragmented reports credit only retransmitted bytes and keep undo eligible");
      goto cleanup;
    }

  if (kind == TCP_TEST_UNDO_MIXED_OLD || kind == TCP_TEST_UNDO_EIFEL_LATE)
    {
      tcp_test_bt_track_output_rxt (tc, base, base + 100);
      tcp_test_dsack_ack (tc, tc->snd_nxt, &ac);
      if (kind == TCP_TEST_UNDO_EIFEL_LATE)
	ac.ack_flags = TCP_ACK_F_EIFEL_SPURIOUS;
      tcp_loss_exit_recovery (tc, &ac);
      if (kind == TCP_TEST_UNDO_EIFEL_LATE)
	{
	  tcp_test_dsack_report (tc, base, base + 100, tc->snd_una, &ac);
	  UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) &&
			!(tc->sack_sb.flags & TCP_DSACK_UNDO_DISABLED),
		      "late feedback after Eifel cannot consume the snapshot twice");
	}
      if (backend)
	tcp_bt_track_tx (tc, 1000);
      tc->snd_nxt = (u32) ((u64) tc->snd_nxt + 1000);
      tc->bytes_out += 1000;
      tc->flags |= TCP_CONN_RXT_PENDING;
      tcp_loss_enter_recovery (tc);
      base = tc->snd_una;
      tcp_test_bt_track_output_rxt (tc, base, base + 100);
      tcp_test_bt_track_output_rxt (tc, base + 200, base + 300);
      tcp_test_dsack_report (tc, base - (kind == TCP_TEST_UNDO_MIXED_OLD ? 100 : 0), base + 100,
			     base + 500, &ac);
      UNDO_CHECK (tcp_dsack_pending_bytes (tc) == 100 && !(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS),
		  "only the current episode portion discharges its budget");
      tcp_test_dsack_report (tc, base + 200, base + 300, tc->snd_una, &ac);
      UNDO_CHECK (ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS,
		  "current feedback completes the new recovery budget");
      goto cleanup;
    }

  if (kind == TCP_TEST_UNDO_THIRD_EPISODE)
    {
      /* The first episode's copy stays outstanding through two early undos */
      tcp_test_bt_track_output_rxt (tc, base + 600, base + 700);
      ac.ack_flags = TCP_ACK_F_EIFEL_SPURIOUS;
      tcp_loss_exit_recovery (tc, &ac);
      tc->flags |= TCP_CONN_RXT_PENDING;
      tcp_loss_enter_recovery (tc);
      tcp_test_bt_track_output_rxt (tc, base, base + 100);
      tcp_test_dsack_ack (tc, base + 100, &ac);
      ac.ack_flags = TCP_ACK_F_EIFEL_SPURIOUS;
      tcp_loss_exit_recovery (tc, &ac);
      tc->flags |= TCP_CONN_RXT_PENDING;
      tcp_loss_enter_recovery (tc);
      UNDO_CHECK (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE,
		  "a third snapshot still sees the first episode's outstanding copy");
      tcp_test_bt_track_output_rxt (tc, base + 600, base + 700);
      tcp_test_dsack_report (tc, base + 600, base + 700, base + 800, &ac);
      UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS),
		  "a late report for the first episode's copy cannot undo the third");
      goto cleanup;
    }

  if (kind == TCP_TEST_UNDO_REENTRY_AFTER_ACK)
    {
      tcp_test_bt_track_output_rxt (tc, base + 100, base + 200);
      tcp_test_dsack_ack (tc, base + 200, &ac);
      ac.ack_flags = TCP_ACK_F_EIFEL_SPURIOUS;
      tcp_loss_exit_recovery (tc, &ac);
      tc->flags |= TCP_CONN_RXT_PENDING;
      tcp_loss_enter_recovery (tc);
      UNDO_CHECK (!(tc->sack_sb.flags & TCP_DSACK_INELIGIBLE) && !tcp_dsack_pending_bytes (tc) &&
		    tc->dsack_undo.end == (u32) (base + 200),
		  "unretransmitted old flight cannot make a new reduction ambiguous");
      tcp_test_bt_track_output_rxt (tc, base + 500, base + 600);
      tcp_test_dsack_report (tc, base + 500, base + 600, base + 700, &ac);
      UNDO_CHECK (ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS,
		  "new recovery can undo after the old retransmitted bytes are ACKed");
      goto undo;
    }

  if (kind == TCP_TEST_UNDO_RTO_DUP_ACK || kind == TCP_TEST_UNDO_RTO_REARM)
    {
      tcp_test_bt_track_output_rxt (tc, base + 100, base + 200);
      tcp_test_bt_track_output_rxt (tc, base + 300, base + 400);
      tc->flags = (tc->flags & ~TCP_CONN_FAST_RECOVERY) | TCP_CONN_RECOVERY;
      tcp_test_dsack_report (tc, base + 100, base + 200, base + 500, &ac);
      UNDO_CHECK (!tcp_loss_dsack_undo_ready (tc, &ac) && tcp_dsack_pending_bytes (tc) == 100,
		  "partial budget cannot undo rto recovery");
      tcp_test_dsack_report (tc, base + 300, base + 400, tc->snd_una, &ac);
      UNDO_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) && tcp_dsack_undo_discharged (tc),
		  "a duplicate ack report discharges the budget");
      UNDO_CHECK (!tcp_loss_dsack_undo_ready (tc, &ac) &&
		    !(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) && tcp_dsack_undo_discharged (tc),
		  "rto recovery defers undo on an ack that does not advance snd_una");
      if (kind == TCP_TEST_UNDO_RTO_REARM)
	{
	  tcp_test_bt_track_output_rxt (tc, base + 600, base + 700);
	  tcp_test_dsack_ack (tc, base + 600, &ac);
	  UNDO_CHECK (!tcp_dsack_undo_discharged (tc) && !tcp_loss_dsack_undo_ready (tc, &ac),
		      "a copy sent after the discharge rearms the budget");
	  tcp_test_dsack_report (tc, base + 600, base + 700, base + 700, &ac);
	}
      else
	tcp_test_dsack_ack (tc, base + 600, &ac);
      UNDO_CHECK (tcp_loss_dsack_undo_ready (tc, &ac) && (ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS),
		  "next ack advancing snd_una completes the deferred undo");
      goto undo;
    }

  if (kind == TCP_TEST_UNDO_RTO_HEAD || kind == TCP_TEST_UNDO_ISLAND_DUP)
    {
      sack_block_t islands[] = { { base + 50, base + 100 }, { base + 300, base + 400 } };
      u32 head;

      /* The first hole is shorter than an mss, so the rto head copy stops at
       * the first sacked island */
      vec_reset_length (tc->rcv_opts.sacks);
      vec_add (tc->rcv_opts.sacks, islands, ARRAY_LEN (islands));
      tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
      tc->rcv_opts.n_sack_blocks = ARRAY_LEN (islands);
      tcp_test_rack_rcv_ack (tc, base, &ac);
      head = tcp_sack_rxt_head_bytes (tc, tc->snd_mss);
      tcp_test_bt_track_output_rxt (tc, base, base + head);
      tcp_test_bt_track_output_rxt (tc, base + 500, base + 600);
      UNDO_CHECK (head == 50 && tcp_dsack_pending_bytes (tc) == 150 &&
		    tc->dsack_undo.end == (u32) (base + 600),
		  "the rto head copy is charged up to the sacked island");
      if (kind == TCP_TEST_UNDO_ISLAND_DUP)
	{
	  /* No copy resends sacked data, so these are network duplicates */
	  tcp_test_dsack_report (tc, base + 300, base + 400, tc->snd_una, &ac);
	  UNDO_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK_VALID) && tcp_dsack_pending_bytes (tc) == 150,
		      "an unacked sacked island earns no credit");
	  /* Only the byte tracker can tell a duplicate island the reporting ack
	   * cumulatively acks from a retransmitted copy */
	  tcp_test_dsack_report (tc, base + 50, base + 100, base + 100, &ac);
	  UNDO_CHECK (
	    !(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) &&
	      tcp_dsack_pending_bytes (tc) == (backend ? 150 : 100),
	    "a duplicate island acked by the same ack earns credit only on the scoreboard");
	  goto cleanup;
	}
      /* The original head arrived late, so the whole copy is a duplicate */
      tcp_test_dsack_report (tc, base, base + head, base + 100, &ac);
      UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) && tcp_dsack_pending_bytes (tc) == 100,
		  "a spurious head copy's report credits exactly that copy");
      tcp_test_dsack_report (tc, base + 500, base + 600, base + 600, &ac);
      UNDO_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) && !tcp_dsack_pending_bytes (tc),
		  "reports for all copies discharge the budget");
      goto undo;
    }

  tcp_test_bt_track_output_rxt (tc, base + 100, base + 200);
  tcp_test_bt_track_output_rxt (
    tc,
    base + (kind == TCP_TEST_UNDO_REPEAT_COPY ? 100 :
	    kind == TCP_TEST_UNDO_OVERLAP     ? 140 :
						300),
    base + (kind == TCP_TEST_UNDO_REPEAT_COPY || kind == TCP_TEST_UNDO_OVERLAP ? 200 : 400));
  UNDO_CHECK (
    tcp_dsack_pending_bytes (tc) == (kind == TCP_TEST_UNDO_OVERLAP ? 160 : 200) &&
      tc->dsack_undo.end ==
	(u32) (base +
	       (kind == TCP_TEST_UNDO_REPEAT_COPY || kind == TCP_TEST_UNDO_OVERLAP ? 200 : 400)),
    "each copy is charged and extends only the retransmitted scope");

  if (kind == TCP_TEST_UNDO_RETIRED_GAP || kind == TCP_TEST_UNDO_ACTIVE_GAP ||
      kind == TCP_TEST_UNDO_ACTIVE_PARTIAL || kind == TCP_TEST_UNDO_RETRY_ACTIVE)
    {
      u64 start = base + (kind == TCP_TEST_UNDO_ACTIVE_PARTIAL ? 150 : 200);
      u64 end = base + (kind == TCP_TEST_UNDO_ACTIVE_PARTIAL ? 350 : 300);
      if (kind == TCP_TEST_UNDO_RETIRED_GAP)
	tcp_test_dsack_ack (tc, base + 500, &ac);
      tcp_test_dsack_report (tc, start, end, tc->snd_una, &ac);
      UNDO_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK_VALID) &&
		    tcp_dsack_pending_bytes (tc) ==
		      (kind == TCP_TEST_UNDO_RETIRED_GAP ? 200 - (end - start) : 200),
		  "ACKed bytes use aggregate bounds while unacked reports need BT coverage");
      if (backend == 2)
	UNDO_CHECK (tcp_rack_get_state (tc)->reo_wnd_mult == 2,
		    "plausible reordering feedback need not prove congestion undo");
      if (kind == TCP_TEST_UNDO_RETRY_ACTIVE)
	{
	  tcp_test_dsack_ack (tc, base + 500, &ac);
	  tcp_test_dsack_report (tc, base + 200, base + 300, tc->snd_una, &ac);
	  UNDO_CHECK (tcp_dsack_pending_bytes (tc) == 100,
		      "rejected active feedback does not cache away a later acceptable report");
	}
      goto cleanup;
    }

  if (kind == TCP_TEST_UNDO_UNRETRANSMITTED_TAIL || kind == TCP_TEST_UNDO_LIFETIME_BOUND)
    {
      u64 start = kind == TCP_TEST_UNDO_UNRETRANSMITTED_TAIL ? base + 700 : base - 100;
      for (u32 i = 0; i < 2; i++)
	{
	  tcp_test_dsack_report (tc, start, start + 100, tc->snd_una, &ac);
	  UNDO_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK_VALID) && tcp_dsack_pending_bytes (tc) == 200,
		      "feedback outside the retransmitted scope cannot discharge the budget");
	  if (kind == TCP_TEST_UNDO_UNRETRANSMITTED_TAIL)
	    tcp_test_dsack_ack (tc, base + 900, &ac);
	}
      if (kind == TCP_TEST_UNDO_LIFETIME_BOUND)
	{
	  tcp_test_dsack_report (tc, base + 100, base + 200, base + 500, &ac);
	  UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_VALID) &&
			tcp_dsack_pending_bytes (tc) == 200 &&
			!(tc->sack_sb.flags & TCP_DSACK_UNDO_DISABLED),
		      "lifetime duplicate bound rejects excess feedback without disabling undo");
	  tcp_test_bt_track_output_rxt (tc, base + 500, base + 600);
	  tcp_test_dsack_report (tc, base + 500, base + 600, base + 600, &ac);
	  UNDO_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK_VALID) && tcp_dsack_pending_bytes (tc) == 200,
		      "a new copy makes room for its own report after excess feedback");
	  tcp_test_bt_track_output_rxt (tc, base + 700, base + 750);
	  tcp_test_dsack_report (tc, base + 700, base + 800, base + 800, &ac);
	  UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_VALID),
		      "a report larger than the budget is rejected");
	  tcp_test_dsack_report (tc, base + 700, base + 750, base + 800, &ac);
	  UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_VALID),
		      "a rejected report consumes the rest of the budget");
	}
      goto cleanup;
    }

  if (kind == TCP_TEST_UNDO_REENTRY || kind == TCP_TEST_UNDO_EARLY_UNDO ||
      kind == TCP_TEST_UNDO_EARLY_UNDO_TLP)
    {
      u32 pending;
      if (kind != TCP_TEST_UNDO_REENTRY)
	{
	  ac.ack_flags = TCP_ACK_F_EIFEL_SPURIOUS;
	  tcp_loss_exit_recovery (tc, &ac);
	  /* Clearing the undo state again must keep outstanding copy bounds */
	  if (kind == TCP_TEST_UNDO_EARLY_UNDO_TLP)
	    tcp_loss_tlp_recovery (tc, &ac);
	  tc->flags |= TCP_CONN_RXT_PENDING;
	  tcp_loss_enter_recovery (tc);
	}
      else
	tcp_dsack_recovery_init (tc);
      UNDO_CHECK (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE,
		  "distinct congestion snapshots cannot attribute outstanding old copies");
      pending = tcp_dsack_pending_bytes (tc);
      tcp_test_dsack_report (tc, base + 100, base + 200, tc->snd_una, &ac);
      UNDO_CHECK ((ac.ack_flags & TCP_ACK_F_DSACK_VALID) &&
		    !(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) &&
		    tcp_dsack_pending_bytes (tc) == pending,
		  "ineligible undo skips budget matching without suppressing plausible feedback");
      if (backend == 2)
	UNDO_CHECK (tcp_rack_get_state (tc)->reo_wnd_mult == 2,
		    "RACK adapts even when outstanding copies make congestion undo ineligible");
      goto cleanup;
    }

  if (kind == TCP_TEST_UNDO_AGE_RECOVERY)
    {
      tcp_test_dsack_ack (tc, base + 500, &ac);
      tc->bytes_out = tc->dsack_undo.snapshot_bytes_out + TCP_SEQ_HALF_SPACE;
      tcp_test_dsack_report (tc, base + 100, base + 200, tc->snd_una, &ac);
      UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) &&
		    (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE),
		  "sequence ambiguity expires an ongoing recovery's undo eligibility");
      tcp_test_bt_track_output_rxt (tc, base + 500, base + 600);
      tcp_test_dsack_report (tc, base + 500, base + 600, base + 700, &ac);
      UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) &&
		    (tc->sack_sb.flags & TCP_DSACK_INELIGIBLE),
		  "another retransmission cannot rearm the expired congestion snapshot");
      goto cleanup;
    }

  if (kind == TCP_TEST_UNDO_TLP || kind == TCP_TEST_UNDO_AGE || kind == TCP_TEST_UNDO_BT_TOGGLE ||
      kind == TCP_TEST_UNDO_LATE || kind == TCP_TEST_UNDO_LATE_PERSIST ||
      kind == TCP_TEST_UNDO_REPEAT_COPY || kind == TCP_TEST_UNDO_DUP_ACK)
    {
      tcp_test_dsack_ack (tc, tc->snd_nxt, &ac);
      tcp_loss_exit_recovery (tc, &ac);
      UNDO_CHECK (tcp_dsack_pending_bytes (tc) == 200 && tcp_dsack_has_undo (tc),
		  "ordinary ACK and recovery exit retain late undo accounting");
    }
  if (kind == TCP_TEST_UNDO_TLP)
    {
      u32 cwnd;
      tcp_loss_tlp_recovery (tc, &ac);
      cwnd = tc->cwnd;
      tcp_test_dsack_report (tc, base + 100, base + 200, tc->snd_una, &ac);
      UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) && !tcp_dsack_has_undo (tc) &&
		    tc->cwnd == cwnd,
		  "TLP reduction consumes the older saved congestion snapshot");
      goto cleanup;
    }
  if (kind == TCP_TEST_UNDO_AGE)
    {
      tc->bytes_out = tc->dsack_undo.snapshot_bytes_out + TCP_SEQ_HALF_SPACE - 1;
      tcp_test_dsack_report (tc, base + 100, base + 200, tc->snd_una, &ac);
      UNDO_CHECK (tcp_dsack_pending_bytes (tc) == 100 && tcp_dsack_has_undo (tc),
		  "unambiguous late snapshot still accepts duplicate feedback");
      tc->bytes_out++;
      tcp_test_dsack_report (tc, base + 300, base + 400, tc->snd_una, &ac);
      UNDO_CHECK (!(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS) && !tcp_dsack_has_undo (tc) &&
		    !(tc->sack_sb.flags & TCP_DSACK_UNDO_DISABLED),
		  "half-sequence-space age expires undo before aliasing can restore stale cwnd");
      goto cleanup;
    }
  if (kind == TCP_TEST_UNDO_BT_TOGGLE)
    {
      if (backend == 2)
	UNDO_CHECK (tcp_bt_enable (tc, 0) == -1 && tcp_dsack_pending_bytes (tc) == 200,
		    "RACK retains its tracker and independent undo budget");
      else
	UNDO_CHECK (!tcp_bt_enable (tc, !backend) && !tcp_bt_enable (tc, backend) &&
		      tcp_dsack_pending_bytes (tc) == 200 && tcp_dsack_has_undo (tc),
		    "idle byte-tracker toggles preserve late undo accounting");
    }

  /* The scoreboard credits only ACKed bytes */
  if (kind == TCP_TEST_UNDO_OVERLAP && !backend)
    tcp_test_dsack_ack (tc, base + 500, &ac);
  tcp_test_dsack_report (tc, base + 100, base + 200, tc->snd_una, &ac);
  UNDO_CHECK (tcp_dsack_pending_bytes (tc) == (kind == TCP_TEST_UNDO_OVERLAP ? 60 : 100) &&
		!(ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS),
	      "one report cannot discharge a two-copy retransmission budget");
  tcp_test_dsack_report (
    tc,
    base + (kind == TCP_TEST_UNDO_REPEAT_COPY || kind == TCP_TEST_UNDO_DUP_ACK ? 100 :
	    kind == TCP_TEST_UNDO_OVERLAP				       ? 140 :
										 300),
    base + (kind == TCP_TEST_UNDO_REPEAT_COPY || kind == TCP_TEST_UNDO_DUP_ACK ||
		kind == TCP_TEST_UNDO_OVERLAP ?
	      200 :
	      400),
    tc->snd_una, &ac);
  UNDO_CHECK (!tcp_dsack_pending_bytes (tc) && (ac.ack_flags & TCP_ACK_F_DSACK_SPURIOUS),
	      "each plausible report discharges a copy, including repeated sequence coverage");
  if (kind == TCP_TEST_UNDO_DUP_ACK)
    UNDO_CHECK (ac.ack_flags & TCP_ACK_F_DSACK_VALID,
		"aggregate counting accepts duplicated-ACK ambiguity within its lifetime bound");

undo:
  /* After the recovery, the peer closed its window and the persist timer
   * backed off probing it */
  if (kind == TCP_TEST_UNDO_LATE_PERSIST)
    {
      tc->snd_wnd = 0;
      tc->rto_boff = 1;
      tc->rto = 2 * TCP_RTO_MIN;
    }
  if (tcp_in_cong_recovery (tc))
    tcp_loss_exit_recovery (tc, &ac);
  else
    tcp_loss_dsack_undo (tc);
  UNDO_CHECK (tc->cwnd == 2000 && !tcp_dsack_has_undo (tc),
	      "congestion state is restored and the saved snapshot is consumed");
  if (kind == TCP_TEST_UNDO_LATE_PERSIST)
    UNDO_CHECK (tc->rto_boff == 1 && tc->rto == 2 * TCP_RTO_MIN,
		"late undo leaves the persist backoff to the window probes");

cleanup:
  if (backend == 2)
    tcp_test_rack_cleanup (tc);
  else
    {
      tcp_connection_timers_reset (tc);
      scoreboard_clear (&tc->sack_sb);
      pool_free (tc->sack_sb.holes);
      vec_free (tc->rcv_opts.sacks);
      if (backend)
	tcp_bt_cleanup (tc);
    }
#undef UNDO_CHECK
  return rv;
}

static int
tcp_test_dsack_undo (void)
{
  int rv;
  for (u32 backend = 0; backend < 3; backend++)
    for (u32 kind = 0; kind < TCP_TEST_UNDO_N_CASES; kind++)
      for (u32 wrap = 0; wrap < 2; wrap++)
	if ((rv = tcp_test_dsack_undo_case (backend, kind, wrap)))
	  return rv;
  return 0;
}

static clib_error_t *
tcp_test (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd_arg)
{
  int res = 0;
  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_RULE_TABLE };

  clib_error_t *error = vnet_session_enable_disable (vm, &args);
  if (error)
    return error;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "sack"))
	{
	  res = tcp_test_sack (vm, input);
	}
      else if (unformat (input, "session"))
	{
	  res = tcp_test_session (vm, input);
	}
      else if (unformat (input, "lookup"))
	{
	  res = tcp_test_lookup (vm, input);
	}
      else if (unformat (input, "delivery"))
	{
	  res = tcp_test_delivery (vm, input);
	}
      else if (unformat (input, "persist"))
	{
	  res = tcp_test_persist (vm, input);
	}
      else if (unformat (input, "limited-transmit"))
	{
	  res = tcp_test_limited_transmit (vm, input);
	}
      else if (unformat (input, "rto"))
	{
	  res = tcp_test_rto (vm, input);
	}
      else if (unformat (input, "half-open-tx"))
	{
	  res = tcp_test_half_open_tx (vm, input);
	}
      else if (unformat (input, "rst"))
	{
	  res = tcp_test_rst_burst (vm, input);
	}
      else if (unformat (input, "fin-rst"))
	{
	  res = tcp_test_fin_rst_burst (vm, input);
	}
      else if (unformat (input, "syn-data"))
	{
	  res = tcp_test_syn_data (vm, input);
	}
      else if (unformat (input, "timewait"))
	{
	  res = tcp_test_timewait_syn_burst (vm, input);
	}
      else if (unformat (input, "half-close"))
	res = tcp_test_half_close (vm, input);
      else if (unformat (input, "close-wait"))
	res = tcp_test_close_wait (vm, input);
      else if (unformat (input, "reset-seq"))
	res = tcp_test_reset_seq (vm, input);
      else if (unformat (input, "syn-rxt"))
	{
	  res = tcp_test_syn_rxt (vm, input);
	}
      else if (unformat (input, "synack-rtt"))
	{
	  res = tcp_test_synack_rtt (vm, input);
	}
      else if (unformat (input, "cubic"))
	{
	  res = tcp_test_cubic (vm, input);
	}
      else if (unformat (input, "bbr"))
	{
	  res = tcp_test_bbr (vm, input);
	}
      else if (unformat (input, "bt"))
	{
	  res = tcp_test_bt (vm, input);
	}
      else if (unformat (input, "rack"))
	{
	  res = tcp_test_rack (vm, input);
	}
      else if (unformat (input, "tamper"))
	{
	  res = tcp_test_tamper (vm, input);
	}
      else if (unformat (input, "startup"))
	{
	  res = tcp_test_startup (vm, input);
	}
      else if (unformat (input, "dsack-undo"))
	res = tcp_test_dsack_undo ();
      else if (unformat (input, "dsack-rx"))
	res = tcp_test_dsack_rx_e2e (vm);
      else if (unformat (input, "ao"))
	res = tcp_test_ao (vm, input);
      else if (unformat (input, "gtsm"))
	res = tcp_test_gtsm (vm, input);
      else if (unformat (input, "dscp"))
	res = tcp_test_dscp (vm, input);
      else if (unformat (input, "all"))
	{
	  if ((res = tcp_test_sack (vm, input)))
	    goto done;
	  if ((res = tcp_test_lookup (vm, input)))
	    goto done;
	  if ((res = tcp_test_delivery (vm, input)))
	    goto done;
	  if ((res = tcp_test_persist (vm, input)))
	    goto done;
	  if ((res = tcp_test_limited_transmit (vm, input)))
	    goto done;
	  if ((res = tcp_test_rto (vm, input)))
	    goto done;
	  if ((res = tcp_test_half_open_tx (vm, input)))
	    goto done;
	  if ((res = tcp_test_rst_burst (vm, input)))
	    goto done;
	  if ((res = tcp_test_fin_rst_burst (vm, input)))
	    goto done;
	  if ((res = tcp_test_syn_data (vm, input)))
	    goto done;
	  if ((res = tcp_test_timewait_syn_burst (vm, input)))
	    goto done;
	  if ((res = tcp_test_half_close (vm, input)))
	    goto done;
	  if ((res = tcp_test_close_wait (vm, input)))
	    goto done;
	  if ((res = tcp_test_reset_seq (vm, input)))
	    goto done;
	  if ((res = tcp_test_syn_rxt (vm, input)))
	    goto done;
	  if ((res = tcp_test_synack_rtt (vm, input)))
	    goto done;
	  if ((res = tcp_test_cubic (vm, input)))
	    goto done;
	  if ((res = tcp_test_bbr (vm, input)))
	    goto done;
	  if ((res = tcp_test_bt (vm, input)))
	    goto done;
	  if ((res = tcp_test_rack (vm, input)))
	    goto done;
	  if ((res = tcp_test_tamper (vm, input)))
	    goto done;
	  if ((res = tcp_test_startup (vm, input)))
	    goto done;
	  if ((res = tcp_test_dsack_undo ()))
	    goto done;
	  if ((res = tcp_test_dsack_rx_e2e (vm)))
	    goto done;
	  if ((res = tcp_test_ao (vm, input)))
	    goto done;
	  if ((res = tcp_test_gtsm (vm, input)))
	    goto done;
	  if ((res = tcp_test_dscp (vm, input)))
	    goto done;
	}
      else
	break;
    }

done:
  if (res)
    return clib_error_return (0, "TCP unit test failed");

  vlib_cli_output (vm, "SUCCESS");
  return 0;
}

VLIB_CLI_COMMAND (tcp_test_command, static) = {
  .path = "test tcp",
  .short_help = "internal tcp unit tests",
  .function = tcp_test,
};
