/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2023 Cisco Systems, Inc.
 */

#include <vnet/session/session.h>
#include <vnet/session/application.h>
#include <vnet/session/application_local.h>

static inline int
mq_try_lock (svm_msg_q_t *mq)
{
  int rv, n_try = 0;

  while (n_try < 100)
    {
      rv = svm_msg_q_try_lock (mq);
      if (!rv)
	return 0;
      n_try += 1;
      usleep (1);
    }

  return -1;
}

always_inline u8
mq_event_ring_index (session_evt_type_t et)
{
  return (et >= SESSION_CTRL_EVT_RPC ? SESSION_MQ_CTRL_EVT_RING :
					     SESSION_MQ_IO_EVT_RING);
}

void
app_worker_del_all_events (app_worker_t *app_wrk)
{
  session_worker_t *wrk;
  session_event_t *evt;
  clib_thread_index_t thread_index;
  session_t *s;

again:
  for (thread_index = 0; thread_index < vec_len (app_wrk->wrk_evts);
       thread_index++)
    {
      while (clib_fifo_elts (app_wrk->wrk_evts[thread_index]))
	{
	  clib_fifo_sub2 (app_wrk->wrk_evts[thread_index], evt);
	  switch (evt->event_type)
	    {
	    case SESSION_CTRL_EVT_MIGRATED:
	      s = session_get (evt->session_index, thread_index);
	      transport_cleanup (session_get_transport_proto (s),
				 s->connection_index, s->thread_index);
	      session_free (s);
	      break;
	    case SESSION_CTRL_EVT_CLEANUP:
	      s = session_get (evt->as_u64[0] & 0xffffffff, thread_index);
	      if (evt->as_u64[0] >> 32 == SESSION_CLEANUP_TRANSPORT)
		{
		  if (evt->as_u64[1])
		    transport_cleanup_cb ((void *) evt->as_u64[1],
					  session_get_transport (s));
		  break;
		}
	      uword_to_pointer (evt->as_u64[1], void (*) (session_t * s)) (s);
	      break;
	    case SESSION_CTRL_EVT_HALF_CLEANUP:
	      s = ho_session_get (evt->session_index);
	      /* postponed transport cleanup requested */
	      if (evt->as_u64[1])
		transport_cleanup_cb ((void *) evt->as_u64[1], session_get_transport (s));
	      pool_put_index (app_wrk->half_open_table, s->ho_index);
	      session_free (s);
	      break;
	    default:
	      break;
	    }
	}
      wrk = session_main_get_worker (thread_index);
      clib_bitmap_set (wrk->app_wrks_pending_ntf, app_wrk->wrk_index, 0);
    }

  /* Cleanups can queue events on threads already drained, e.g., a session's cleanup that deletes
   * its segment queues the del on main. Drain them too, or their pending bits outlive the worker */
  for (thread_index = 0; thread_index < vec_len (app_wrk->wrk_evts); thread_index++)
    if (clib_fifo_elts (app_wrk->wrk_evts[thread_index]))
      goto again;
}

static void
app_worker_send_worker_update_reply (app_worker_t *app_wrk, session_handle_t sh, u8 failed)
{
  session_worker_update_reply_msg_t m = { .handle = sh };
  session_t *s;

  /* Session went away after the update */
  if (!(s = session_get_from_handle_if_valid (sh)))
    return;

  /* Sessions that couldn't move keep their owner's fifos, so point at none, in no segment, which
   * apps can't attach */
  if (failed)
    {
      m.segment_handle = SESSION_INVALID_HANDLE;
      goto send;
    }

  if (s->rx_fifo)
    m.rx_fifo = fifo_segment_fifo_offset (s->rx_fifo);
  if (s->tx_fifo)
    m.tx_fifo = fifo_segment_fifo_offset (s->tx_fifo);
  m.segment_handle = session_segment_handle (s);

send:
  app_wrk_send_ctrl_evt (app_wrk, SESSION_CTRL_EVT_WORKER_UPDATE_REPLY, &m, sizeof (m));
}

/* Sends the app worker's queued segment adds, popped only under the mq lock. Returns 0 if all are
 * sent, 1 if the ctrl ring is full and -1 if sending fails */
static int
app_worker_send_seg_adds (app_worker_t *app_wrk, application_t *app, svm_msg_q_t *mq)
{
  u64 segment_handle;

  while (clib_atomic_load_relax_n (&app_wrk->n_seg_adds))
    {
      clib_spinlock_lock (&app_wrk->seg_adds_lock);
      segment_handle = *clib_fifo_head (app_wrk->seg_adds);
      /* Canceled adds (invalid handles) are only discarded, so they need no room */
      if (segment_handle != SESSION_INVALID_HANDLE &&
	  svm_msg_q_or_ring_is_full (mq, SESSION_MQ_CTRL_EVT_RING))
	{
	  clib_spinlock_unlock (&app_wrk->seg_adds_lock);
	  return 1;
	}
      clib_fifo_advance_head (app_wrk->seg_adds, 1);
      clib_atomic_fetch_sub_relax (&app_wrk->n_seg_adds, 1);
      clib_spinlock_unlock (&app_wrk->seg_adds_lock);
      if (segment_handle == SESSION_INVALID_HANDLE)
	continue;
      if (app->cb_fns.add_segment_callback (app_wrk->wrk_index, segment_handle))
	return -1;
    }
  return 0;
}

/*
 * Failed ctrl evt delivery is fatal, so force detach the app. Unlock the mq first, as the app is
 * freed with it locked otherwise, and a locked robust mutex that's freed corrupts the thread's
 * robust list
 */
static void
app_worker_flush_force_detach (application_t *app, svm_msg_q_t *mq, u8 is_builtin)
{
  if (!is_builtin)
    svm_msg_q_unlock (mq);
  application_force_detach (app);
}

always_inline int
app_worker_flush_events_inline (app_worker_t *app_wrk,
				clib_thread_index_t thread_index,
				u8 is_builtin)
{
  application_t *app = application_get (app_wrk->app_index);
  svm_msg_q_t *mq = app_wrk->event_queue;
  u8 ring_index, mq_is_cong;
  session_state_t old_state;
  session_event_t _evt, *evt = &_evt;
  u32 n_evts, i;
  session_t *s;
  int rv;

  n_evts = clib_min (session_main.max_app_events, clib_fifo_elts (app_wrk->wrk_evts[thread_index]));

  if (!is_builtin)
    {
      mq_is_cong = app_worker_mq_is_congested (app_wrk);
      if (mq_try_lock (mq))
	{
	  app_worker_set_mq_wrk_congested (app_wrk, thread_index);
	  return 0;
	}

      /* Segment adds first, since this worker's notifications may refer to their segments. The
       * callbacks below don't add segments, so adds queued meanwhile can wait for the next flush */
      if (PREDICT_FALSE (clib_atomic_load_relax_n (&app_wrk->n_seg_adds)))
	{
	  rv = app_worker_send_seg_adds (app_wrk, app, mq);
	  if (PREDICT_FALSE (rv < 0))
	    {
	      app_worker_flush_force_detach (app, mq, is_builtin);
	      return 0;
	    }
	  if (rv)
	    {
	      /* Ctrl ring full, so this worker's notifications wait for the adds. Mark the mq
	       * congested only if there are any, as their flush retries and unsets it */
	      if (n_evts)
		app_worker_set_mq_wrk_congested (app_wrk, thread_index);
	      svm_msg_q_unlock (mq);
	      return 0;
	    }
	}
    }

  for (i = 0; i < n_evts; i++)
    {
      /* Copy: callbacks can add events and grow the fifo, and some cases reread evt after them */
      *evt = *clib_fifo_head (app_wrk->wrk_evts[thread_index]);
      if (!is_builtin)
	{
	  ring_index = mq_event_ring_index (evt->event_type);
	  if (svm_msg_q_or_ring_is_full (mq, ring_index))
	    {
	      app_worker_set_mq_wrk_congested (app_wrk, thread_index);
	      break;
	    }
	}

      switch (evt->event_type)
	{
	case SESSION_IO_EVT_RX:
	  s = session_get (evt->session_index, thread_index);
	  s->flags &= ~SESSION_F_RX_EVT;
	  /* App is unaware of the session or closing notification provided */
	  if (PREDICT_FALSE (!(s->flags & SESSION_F_RX_READY)))
	    break;
	  app->cb_fns.builtin_app_rx_callback (s);
	  break;
	/* Handle sessions that might not be on current thread */
	case SESSION_IO_EVT_BUILTIN_RX:
	  s = session_get_from_handle_if_valid (evt->session_handle);
	  if (!s)
	    break;
	  s->flags &= ~SESSION_F_RX_EVT;
	  if (PREDICT_FALSE (!(s->flags & SESSION_F_RX_READY)))
	    break;
	  app->cb_fns.builtin_app_rx_callback (s);
	  break;
	case SESSION_IO_EVT_TX:
	  s = session_get (evt->session_index, thread_index);
	  app->cb_fns.builtin_app_tx_callback (s);
	  break;
	case SESSION_IO_EVT_TX_MAIN:
	  s = session_get_from_handle_if_valid (evt->session_handle);
	  /* Notification enqueued before the app closed its cl session */
	  if (PREDICT_FALSE (!s || s->app_wrk_index == APP_INVALID_INDEX))
	    break;
	  app->cb_fns.builtin_app_tx_callback (s);
	  break;
	case SESSION_CTRL_EVT_BOUND:
	  /* No app cb function currently */
	  if (is_builtin)
	    break;
	  app->cb_fns.session_listened_callback (
	    app_wrk->wrk_index, evt->as_u64[1] >> 32, evt->session_handle,
	    evt->as_u64[1] & 0xffffffff);
	  break;
	case SESSION_CTRL_EVT_ACCEPTED:
	  s = session_get (evt->session_index, thread_index);
	  old_state = s->session_state;
	  if (PREDICT_FALSE (!session_accept_listener_is_valid (s)))
	    {
	      session_detach_app (s);
	      break;
	    }
	  /* Done with the listener's generation, apps with mqs check it again on reply */
	  if (is_builtin)
	    s->al_index = APP_INVALID_INDEX;
	  if (app->cb_fns.session_accept_callback (s))
	    {
	      session_detach_app (s);
	      break;
	    }
	  if (is_builtin)
	    {
	      if (old_state >= SESSION_STATE_TRANSPORT_CLOSING)
		{
		  /* Avoid validation session as the transport may have been deleted and the
		   * application may have wrongfully updated the state to a valid state */
		  s = session_get_from_handle (
		    session_make_handle (evt->session_index, thread_index));
		  session_set_state (s, clib_max (old_state, s->session_state));
		  s->flags &= ~SESSION_F_RX_READY;
		  if (!(s->flags & SESSION_F_APP_CLOSED))
		    s->flags |= SESSION_F_TPT_INIT_CLOSE;
		  if (s->session_state >= SESSION_STATE_TRANSPORT_CLOSED)
		    {
		      if (s->session_state < SESSION_STATE_TRANSPORT_DELETED &&
			  (session_get_transport (s)->flags & TRANSPORT_CONNECTION_F_ERROR))
			{
			  if (!(s->flags & SESSION_F_APP_CLOSED))
			    app->cb_fns.session_reset_callback (s);
			  break;
			}
		    }
		  if (svm_fifo_max_dequeue (s->rx_fifo))
		    app->cb_fns.builtin_app_rx_callback (s);
		  if (!(s->flags & SESSION_F_APP_CLOSED))
		    app->cb_fns.session_disconnect_callback (s);
		}
	      else
		{
		  /* regrab session as application might've grown the pool */
		  s = session_get (evt->session_index, thread_index);
		  s->flags |= SESSION_F_RX_READY;
		  if (!session_has_transport (s))
		    {
		      /* Special handling for cut-through sessions for builtin
		       * apps similar to session_mq_accepted_reply_handler */
		      session_set_state (s, SESSION_STATE_READY);
		      ct_session_connect_notify (s, SESSION_E_NONE);
		    }
		}
	    }
	  break;
	case SESSION_CTRL_EVT_CONNECTED:
	  if (!(evt->as_u64[1] & 0xffffffff))
	    {
	      s = session_get (evt->session_index, thread_index);
	      old_state = s->session_state;
	    }
	  else
	    s = 0;
	  rv = app->cb_fns.session_connected_callback (
	    app_wrk->wrk_index, evt->as_u64[1] >> 32, s,
	    evt->as_u64[1] & 0xffffffff);
	  if (!s)
	    break;
	  /* regrab session as application might have grown the pool */
	  s = session_get (evt->session_index, thread_index);
	  if (rv)
	    {
	      session_detach_app (s);
	      break;
	    }
	  if (old_state >= SESSION_STATE_TRANSPORT_CLOSING)
	    {
	      session_set_state (s, clib_max (old_state, s->session_state));
	      if (svm_fifo_max_dequeue (s->rx_fifo))
		app->cb_fns.builtin_app_rx_callback (s);
	      if (!(s->flags & SESSION_F_APP_CLOSED))
		{
		  s->flags |= SESSION_F_TPT_INIT_CLOSE;
		  app->cb_fns.session_disconnect_callback (s);
		}
	    }
	  else
	    {
	      s->flags |= SESSION_F_RX_READY;
	    }
	  break;
	case SESSION_CTRL_EVT_DISCONNECTED:
	  s = session_get (evt->session_index, thread_index);
	  s->flags &= ~SESSION_F_RX_READY;
	  if (s->flags & SESSION_F_APP_CLOSED)
	    break;
	  s->flags |= SESSION_F_TPT_INIT_CLOSE;
	  app->cb_fns.session_disconnect_callback (s);
	  break;
	case SESSION_CTRL_EVT_RESET:
	  s = session_get (evt->session_index, thread_index);
	  s->flags &= ~SESSION_F_RX_READY;
	  if (s->flags & SESSION_F_APP_CLOSED)
	    break;
	  s->flags |= SESSION_F_TPT_INIT_CLOSE;
	  app->cb_fns.session_reset_callback (s);
	  break;
	case SESSION_CTRL_EVT_UNLISTEN_REPLY:
	  if (is_builtin)
	    break;
	  app->cb_fns.session_unlistened_callback (
	    app_wrk->wrk_index, evt->session_handle, evt->as_u64[1] >> 32,
	    evt->as_u64[1] & 0xffffffff);
	  break;
	case SESSION_CTRL_EVT_MIGRATED:
	  s = session_get (evt->session_index, thread_index);
	  app->cb_fns.session_migrate_callback (s, evt->as_u64[1]);
	  transport_cleanup (session_get_transport_proto (s),
			     s->connection_index, s->thread_index);
	  session_free (s);
	  /* External apps accept after migrated evt has been queued. */
	  if (!is_builtin)
	    {
	      s = session_get_from_handle (evt->as_u64[1]);
	      session_migrate_accept (s);
	    }
	  break;
	case SESSION_CTRL_EVT_TRANSPORT_CLOSED:
	  s = session_get (evt->session_index, thread_index);
	  /* Notification enqueued before session was refused by app */
	  if (PREDICT_FALSE (s->app_wrk_index == APP_INVALID_INDEX))
	    break;
	  if (app->cb_fns.session_transport_closed_callback)
	    app->cb_fns.session_transport_closed_callback (s);
	  break;
	case SESSION_CTRL_EVT_CLEANUP:
	  s = session_get (evt->as_u64[0] & 0xffffffff, thread_index);
	  /* Notification enqueued before session was refused by app */
	  if (PREDICT_TRUE (s->app_wrk_index != APP_INVALID_INDEX))
	    {
	      if (app->cb_fns.session_cleanup_callback)
		app->cb_fns.session_cleanup_callback (s, evt->as_u64[0] >> 32);
	    }
	  if (evt->as_u64[0] >> 32 == SESSION_CLEANUP_TRANSPORT)
	    {
	      if (app->cb_fns.app_evt_callback)
		app->cb_fns.app_evt_callback (s);
	      /* postponed cleanup requested */
	      if (evt->as_u64[1])
		transport_cleanup_cb ((void *) evt->as_u64[1],
				      session_get_transport (s));
	      break;
	    }
	  uword_to_pointer (evt->as_u64[1], void (*) (session_t * s)) (s);
	  break;
	case SESSION_CTRL_EVT_HALF_CLEANUP:
	  s = ho_session_get (evt->session_index);
	  ASSERT (session_vlib_thread_is_cl_thread ());
	  if (app->cb_fns.half_open_cleanup_callback)
	    app->cb_fns.half_open_cleanup_callback (s);
	  /* postponed cleanup requested */
	  if (evt->as_u64[1])
	    {
	      if (app->cb_fns.app_evt_callback)
		app->cb_fns.app_evt_callback (s);
	      transport_cleanup_cb ((void *) evt->as_u64[1], session_get_transport (s));
	    }
	  pool_put_index (app_wrk->half_open_table, s->ho_index);
	  session_free (s);
	  break;
	case SESSION_CTRL_EVT_APP_ADD_SEGMENT:
	  rv = app->cb_fns.add_segment_callback (app_wrk->wrk_index, evt->as_u64[1]);
	  if (PREDICT_FALSE (rv))
	    {
	      app_worker_flush_force_detach (app, mq, is_builtin);
	      return 0;
	    }
	  break;
	case SESSION_CTRL_EVT_APP_DEL_SEGMENT:
	  rv = app->cb_fns.del_segment_callback (app_wrk->wrk_index, evt->as_u64[1]);
	  if (PREDICT_FALSE (rv))
	    {
	      app_worker_flush_force_detach (app, mq, is_builtin);
	      return 0;
	    }
	  break;
	case SESSION_CTRL_EVT_RPC:
	  ((void (*) (session_t * s)) (evt->rpc_args.fp)) (evt->rpc_args.arg);
	  break;
	case SESSION_CTRL_EVT_WORKER_UPDATE_REPLY:
	  /* Only apps with an mq update workers */
	  if (!is_builtin)
	    app_worker_send_worker_update_reply (app_wrk, evt->session_handle, evt->as_u64[1] != 0);
	  break;
	default:
	  clib_warning ("unexpected event: %u", evt->event_type);
	  ASSERT (0);
	  break;
	}
      clib_fifo_advance_head (app_wrk->wrk_evts[thread_index], 1);
    }

  if (!is_builtin)
    {
      svm_msg_q_unlock (mq);
      if (mq_is_cong && i == n_evts)
	app_worker_unset_wrk_mq_congested (app_wrk, thread_index);
    }

  return 0;
}

int
app_wrk_flush_wrk_events (app_worker_t *app_wrk,
			  clib_thread_index_t thread_index)
{
  if (app_worker_application_is_builtin (app_wrk))
    return app_worker_flush_events_inline (app_wrk, thread_index,
					   1 /* is_builtin */);
  else
    return app_worker_flush_events_inline (app_wrk, thread_index,
					   0 /* is_builtin */);
}

static inline int
session_wrk_flush_events (session_worker_t *wrk)
{
  app_worker_t *app_wrk;
  uword app_wrk_index;
  clib_thread_index_t thread_index;

  thread_index = wrk->vm->thread_index;
  app_wrk_index = clib_bitmap_first_set (wrk->app_wrks_pending_ntf);

  while (app_wrk_index != ~0)
    {
      app_wrk = app_worker_get_if_valid (app_wrk_index);
      /* app_wrk events are flushed on free, so should be valid here */
      ASSERT (app_wrk != 0);
      app_wrk_flush_wrk_events (app_wrk, thread_index);

      if (!clib_fifo_elts (app_wrk->wrk_evts[thread_index]))
	clib_bitmap_set (wrk->app_wrks_pending_ntf, app_wrk->wrk_index, 0);

      app_wrk_index =
	clib_bitmap_next_set (wrk->app_wrks_pending_ntf, app_wrk_index + 1);
    }

  if (!clib_bitmap_is_zero (wrk->app_wrks_pending_ntf))
    vlib_node_set_interrupt_pending (wrk->vm, session_input_node.index);

  return 0;
}

VLIB_NODE_FN (session_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  clib_thread_index_t thread_index = vm->thread_index;
  session_worker_t *wrk;

  wrk = session_main_get_worker (thread_index);
  session_wrk_flush_events (wrk);

  return 0;
}

VLIB_REGISTER_NODE (session_input_node) = {
  .name = "session-input",
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
};
