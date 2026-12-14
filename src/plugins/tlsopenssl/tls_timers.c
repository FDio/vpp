/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#include <tlsopenssl/tls_openssl.h>

extern openssl_main_t openssl_main;

static void openssl_timers_update_time (f64 now, u8 thread_index);

void
openssl_timer_stop (openssl_ctx_t *oc)
{
  if (oc->timer_handle == TLSO_TIMER_INVALID)
    return;

  openssl_timers_t *ot = &openssl_main.timers[oc->ctx.c_thread_index];
  tw_timer_stop_2t_1w_2048sl (&ot->wheel, oc->timer_handle);
  oc->timer_handle = TLSO_TIMER_INVALID;
  ot->n_timers--;
}

static void
openssl_timer_start (openssl_ctx_t *oc, u64 ticks)
{
  clib_thread_index_t thread_index = oc->ctx.c_thread_index;
  openssl_timers_t *ot = &openssl_main.timers[thread_index];

  ASSERT (oc->timer_handle == TLSO_TIMER_INVALID);

  /* Wheel is idle until the first timer, so no ticks to catch up on */
  if (!ot->registered)
    {
      if (!ot->wheel.timers)
	tw_timer_wheel_init_2t_1w_2048sl (&ot->wheel, 0 /* no callback */, TLSO_TIMER_TICK, ~0);
      ot->wheel.last_run_time = vlib_time_now (vlib_get_main ());
      session_register_update_time_fn_w_thread (openssl_timers_update_time, 1, thread_index);
      ot->registered = 1;
    }

  ticks = clib_min (ticks, TLSO_TIMER_MAX_TICKS);
  oc->timer_handle = tw_timer_start_2t_1w_2048sl (&ot->wheel, oc->openssl_ctx_index, 0, ticks);
  ot->n_timers++;
}

/* Openssl retransmits lost handshake flights only if asked to once their timeouts expire */
void
openssl_dtls_timer_update (openssl_ctx_t *oc)
{
  struct timeval tv;
  u64 timeout_us;

  openssl_timer_stop (oc);
  if (!DTLSv1_get_timeout (oc->ssl, &tv))
    {
      /* Nothing to resend, e.g., after a first datagram that was not a ClientHello or while the
       * app looks up the cert, so nothing would end a handshake whose peer or app never answers */
      if (SSL_in_init (oc->ssl))
	openssl_timer_start (oc, TLSO_DTLS_HS_IDLE_TICKS);
      return;
    }

  /* Round up and add a tick, as the current tick is partly done, to not expire early */
  timeout_us = (u64) tv.tv_sec * 1000000 + tv.tv_usec;
  openssl_timer_start (oc, (timeout_us + TLSO_TIMER_TICK_US - 1) / TLSO_TIMER_TICK_US + 1);
}

static void
openssl_dtls_timer_expired (openssl_ctx_t *oc)
{
  struct timeval tv;

  /* Nothing to resend, so the timer bounded the wait for the peer or the app */
  if (!DTLSv1_get_timeout (oc->ssl, &tv))
    {
      if (!SSL_in_init (oc->ssl))
	return;
      /* An async job still uses the ctx, check again later */
      if (openssl_main.async && vpp_openssl_is_inflight (&oc->ctx))
	{
	  openssl_timer_start (oc, TLSO_DTLS_HS_IDLE_TICKS);
	  return;
	}
      openssl_handle_handshake_failure (&oc->ctx);
      return;
    }
  /* Retransmits the last flight with a doubled timeout. Too many timeouts fail the handshake */
  if (DTLSv1_handle_timeout (oc->ssl) < 0)
    {
      /* Stale errors would fail later calls on other connections */
      ERR_clear_error ();
      openssl_handle_handshake_failure (&oc->ctx);
      return;
    }
  openssl_dtls_timer_update (oc);
}

static void
openssl_timers_update_time (f64 now, u8 thread_index)
{
  openssl_timers_t *ot = &openssl_main.timers[thread_index];
  u32 *expired, i;

  if (!ot->n_timers)
    {
      session_register_update_time_fn_w_thread (openssl_timers_update_time, 0, thread_index);
      ot->registered = 0;
      return;
    }

  expired = tw_timer_expire_timers_2t_1w_2048sl (&ot->wheel, now);
  if (PREDICT_TRUE (!vec_len (expired)))
    return;

  /* The wheel freed the expired timers, so invalidate all before handling any, which can stop
   * timers or free ctxs. Ctx pool can grow meanwhile */
  for (i = 0; i < vec_len (expired); i++)
    openssl_main.ctx_pool[thread_index][expired[i]]->timer_handle = TLSO_TIMER_INVALID;
  ot->n_timers -= vec_len (expired);

  for (i = 0; i < vec_len (expired); i++)
    if (!pool_is_free_index (openssl_main.ctx_pool[thread_index], expired[i]))
      openssl_dtls_timer_expired (openssl_main.ctx_pool[thread_index][expired[i]]);
}
