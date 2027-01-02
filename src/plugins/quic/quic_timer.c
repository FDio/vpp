/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#include <math.h>
#include <quic/quic_timer.h>
#include <vppinfra/tw_timer_template.c>

void
quic_timer_initialize_wheel (quic_timer_wheel_t *tw, void (*expired_timer_cb) (u32 *), f64 now)
{
  ASSERT (tw->timers == 0);
  tw_timer_wheel_init_quic_twslov (tw, expired_timer_cb, QUIC_TIMER_INTERVAL, ~0);
  tw->last_run_time = now;
}

__clib_export void
quic_conn_accept_timer_stop (quic_worker_ctx_t *wc, quic_ctx_t *ctx)
{
  quic_timer_wheel_t *tw = &wc->timer_wheel;
  quic_conn_timer_stop (tw, ctx, QUIC_TIMER_ACCEPT);
}

__clib_export void
quic_conn_tx_timer_stop (quic_worker_ctx_t *wc, quic_ctx_t *ctx)
{
  quic_timer_wheel_t *tw = &wc->timer_wheel;
  quic_conn_timer_stop (tw, ctx, QUIC_TIMER_TX);
}

__clib_export void
quic_conn_tx_timer_update (quic_worker_ctx_t *wc, quic_ctx_t *ctx, f64 next_timeout,
			   u8 from_conn_tx)
{
  quic_timer_wheel_t *tw = &wc->timer_wheel;
  f64 next_interval;
  session_t *quic_session;
  int rv;

  ASSERT (!quic_ctx_is_stream (ctx));
  /* The deadline and worker clock are both in milliseconds. */
  next_interval = next_timeout - wc->time_now;
  if (next_timeout == 0 || next_interval <= 0)
    {
      if (ctx->c_s_index == QUIC_SESSION_INVALID || ctx->flags & QUIC_F_NO_APP_SESSION ||
	  ctx->conn_state == QUIC_CONN_STATE_HANDSHAKE)
	{
	  next_interval = 1.0;
	}
      else
	{
	  quic_session = session_get (ctx->c_s_index, ctx->c_thread_index);
	  if (from_conn_tx)
	    {
	      ASSERT (ctx->c_thread_index == vlib_get_thread_index ());
	      /* fifo event is still set, requeue the current tx dispatch */
	      quic_session->flags |= SESSION_F_CUSTOM_TX;
	      return;
	    }
	  if (svm_fifo_set_event (quic_session->tx_fifo))
	    {
	      rv = session_program_tx_io_evt (quic_session->handle, SESSION_IO_EVT_TX);
	      if (PREDICT_FALSE (rv))
		{
		  quic_stat_add (&quic_main, QUIC_STAT_TX_EVENT_FAILED, 1);
		  QUIC_ERR ("Failed to enqueue builtin_tx %d", rv);
		}
	    }
	  return;
	}
    }

  ASSERT (vlib_get_thread_index () == ctx->c_thread_index || vlib_get_thread_index () == 0);

  /* quicly_get_first_timeout uses INT64_MAX to indicate no deadline. */
  if (next_timeout == (f64) INT64_MAX)
    {
      quic_conn_timer_stop (tw, ctx, QUIC_TIMER_TX);
      return;
    }

  /* Round up to the next whole millisecond for the timer wheel. */
  u64 ticks = (u64) ceil (next_interval);
  QUIC_DBG (4, "Timer set to %.3f ms (%lu ticks) for ctx %u", next_timeout, ticks, ctx->c_c_index);

  if (ctx->timers[QUIC_TIMER_TX] == QUIC_TIMER_HANDLE_INVALID)
    quic_conn_timer_start (tw, ctx, QUIC_TIMER_TX, ticks);
  else
    tw_timer_update_quic_twslov (tw, ctx->timers[QUIC_TIMER_TX], ticks);
}
