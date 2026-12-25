/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2019 Cisco and/or its affiliates.
 */

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/session.h>

VLIB_REGISTER_LOG_CLASS (app_worker_log, static) = {
  .class_name = "session",
  .subclass_name = "app-worker",
};

/**
 * Pool of workers associated to apps
 */
static app_worker_t *app_workers;

app_worker_t *
app_worker_alloc (application_t * app)
{
  app_worker_t *app_wrk;

  pool_get (app_workers, app_wrk);
  clib_memset (app_wrk, 0, sizeof (*app_wrk));
  app_wrk->wrk_index = app_wrk - app_workers;
  app_wrk->app_index = app->app_index;
  app_wrk->wrk_map_index = ~0;
  app_wrk->connects_seg_manager = APP_INVALID_SEGMENT_MANAGER_INDEX;
  clib_spinlock_init (&app_wrk->detached_seg_managers_lock);
  clib_spinlock_init (&app_wrk->seg_adds_lock);
  vec_validate (app_wrk->wrk_evts, vlib_num_workers ());
  vec_validate (app_wrk->wrk_mq_congested, vlib_num_workers ());
  APP_DBG ("New app %v worker %u", app->name, app_wrk->wrk_index);
  return app_wrk;
}

app_worker_t *
app_worker_get (u32 wrk_index)
{
  return pool_elt_at_index (app_workers, wrk_index);
}

app_worker_t *
app_worker_get_if_valid (u32 wrk_index)
{
  if (pool_is_free_index (app_workers, wrk_index))
    return 0;
  return pool_elt_at_index (app_workers, wrk_index);
}

void
app_worker_free (app_worker_t * app_wrk)
{
  application_t *app = application_get (app_wrk->app_index);
  session_handle_t handle, *handles = 0, *sh;
  vnet_unlisten_args_t _a, *a = &_a;
  segment_manager_t *sm;
  u64 *sm_indices = 0;
  session_t *ls;
  u32 sm_index;
  int i;

  /*
   * Cleanup vpp wrk events
   */
  app_worker_del_all_events (app_wrk);
  for (i = 0; i < vec_len (app_wrk->wrk_evts); i++)
    clib_fifo_free (app_wrk->wrk_evts[i]);

  vec_free (app_wrk->wrk_evts);
  vec_free (app_wrk->wrk_mq_congested);

  /*
   *  Listener cleanup
   */

  hash_foreach (handle, sm_index, app_wrk->listeners_table, ({
    ls = listen_session_get_from_handle (handle);
    vec_add1 (handles, app_listen_session_handle (ls));
    vec_add1 (sm_indices, sm_index);
    sm = segment_manager_get (sm_index);
  }));

  for (i = 0; i < vec_len (handles); i++)
    {
      /* Cleanup listener */
      a->app_index = app->app_index;
      a->wrk_map_index = app_wrk->wrk_map_index;
      a->handle = handles[i];
      (void) vnet_unlisten (a);

      sm = segment_manager_get_if_valid (sm_indices[i]);
      if (sm && !segment_manager_app_detached (sm))
	{
	  sm->first_is_protected = 0;
	  segment_manager_init_free (sm);
	}
    }
  vec_free (handles);
  vec_free (sm_indices);
  hash_free (app_wrk->listeners_table);

  /*
   * Connects segment manager cleanup
   */

  if (app_wrk->connects_seg_manager != APP_INVALID_SEGMENT_MANAGER_INDEX)
    {
      sm = segment_manager_get (app_wrk->connects_seg_manager);
      sm->app_wrk_index = SEGMENT_MANAGER_INVALID_APP_INDEX;
      sm->first_is_protected = 0;
      segment_manager_init_free (sm);
    }

  /*
   * Half-open cleanup
   */

  pool_foreach (sh, app_wrk->half_open_table)
    session_cleanup_half_open (*sh);

  pool_free (app_wrk->half_open_table);

  /*
   * Detached listener segment managers cleanup. Freeing one removes it from the vector, so pop
   */
  while (vec_len (app_wrk->detached_seg_managers))
    {
      sm = segment_manager_get (vec_pop (app_wrk->detached_seg_managers));
      segment_manager_init_free (sm);
    }
  vec_free (app_wrk->detached_seg_managers);
  clib_spinlock_free (&app_wrk->detached_seg_managers_lock);
  clib_fifo_free (app_wrk->seg_adds);
  clib_spinlock_free (&app_wrk->seg_adds_lock);

  if (CLIB_DEBUG)
    clib_memset (app_wrk, 0xfe, sizeof (*app_wrk));
  pool_put (app_workers, app_wrk);
}

application_t *
app_worker_get_app (u32 wrk_index)
{
  app_worker_t *app_wrk;
  app_wrk = app_worker_get_if_valid (wrk_index);
  if (!app_wrk)
    return 0;
  return application_get_if_valid (app_wrk->app_index);
}

static segment_manager_t *
app_worker_alloc_listener_segment_manager (app_worker_t *app_wrk)
{
  segment_manager_t *sm;

  sm = segment_manager_alloc ();
  sm->app_wrk_index = app_wrk->wrk_index;
  sm->app_index = app_wrk->app_index;
  segment_manager_init (sm);

  /* Once the first segment is mapped, don't remove it until unlisten */
  sm->first_is_protected = 1;
  sm->flags |= SEG_MANAGER_F_LISTENER;
  return sm;
}

static int
app_worker_alloc_session_fifos (segment_manager_t * sm, session_t * s)
{
  svm_fifo_t *rx_fifo = 0, *tx_fifo = 0;
  int rv;

  if ((rv = segment_manager_alloc_session_fifos (sm, s->thread_index,
						 &rx_fifo, &tx_fifo)))
    return rv;

  rx_fifo->vpp_sh = s->handle;
  tx_fifo->vpp_sh = s->handle;

  s->rx_fifo = rx_fifo;
  s->tx_fifo = tx_fifo;
  return 0;
}

int
app_worker_alloc_wrk_cl_session (app_worker_t *app_wrk, session_t *ls)
{
  svm_fifo_t *rx_fifo = 0, *tx_fifo = 0;
  segment_manager_t *sm;
  session_handle_t lsh;
  app_listener_t *al;
  session_t *s;
  int rv;

  al = app_listener_get (ls->al_index);
  sm = app_worker_get_listen_segment_manager (app_wrk, ls);
  lsh = session_handle (ls);

  s = session_alloc (0 /* listener on main worker */);
  session_set_state (s, SESSION_STATE_LISTENING);
  s->flags |= SESSION_F_IS_CLESS | SESSION_F_RX_READY;
  s->app_wrk_index = app_wrk->wrk_index;
  ls = session_get_from_handle (lsh);
  s->session_type = ls->session_type;
  s->connection_index = ls->connection_index;

  if ((rv = segment_manager_alloc_session_fifos (sm, s->thread_index, &rx_fifo, &tx_fifo)))
    {
      session_free (s);
      return rv;
    }

  rx_fifo->vpp_sh = s->handle;
  tx_fifo->vpp_sh = s->handle;

  s->rx_fifo = rx_fifo;
  s->tx_fifo = tx_fifo;

  vec_validate (al->cl_listeners, app_wrk->wrk_map_index);
  al->cl_listeners[app_wrk->wrk_map_index] = s->session_index;

  return 0;
}

void
app_worker_free_wrk_cl_session (app_worker_t *app_wrk, session_t *ls)
{
  app_listener_t *al;
  session_t *s;

  al = app_listener_get (ls->al_index);

  s = app_listener_get_wrk_cl_session (al, app_wrk->wrk_map_index);
  segment_manager_dealloc_fifos (s->rx_fifo, s->tx_fifo);
  session_free (s);

  al->cl_listeners[app_wrk->wrk_map_index] = SESSION_INVALID_INDEX;
}

/* A cl session the app worker stops listening on is freed once it sent what the app queued */
static void
app_worker_close_wrk_cl_session (app_worker_t *app_wrk, session_t *ls)
{
  app_listener_t *al = app_listener_get (ls->al_index);

  session_cl_close (app_listener_get_wrk_cl_session (al, app_wrk->wrk_map_index));
  al->cl_listeners[app_wrk->wrk_map_index] = SESSION_INVALID_INDEX;
}

static session_error_t
app_worker_listen_sep (app_listener_t **app_listener, session_endpoint_cfg_t *sep)
{
  app_listener_t *al = *app_listener;
  application_t *app = application_get (al->app_index);
  transport_connection_t *tc;
  u32 al_index, table_index;
  session_handle_t lh;
  session_type_t st;
  session_t *ls = 0;
  int rv;

  al_index = al->al_index;
  st = session_type_from_proto_and_ip (sep->transport_proto, sep->is_ip4);

  /*
   * Add session endpoint to local session table. Only binds to "inaddr_any"
   * (i.e., zero address) are added to local scope table.
   */
  if (application_has_local_scope (app) && session_endpoint_is_local ((session_endpoint_t *) sep))
    {
      session_type_t local_st;

      local_st = session_type_from_proto_and_ip (TRANSPORT_PROTO_CT, sep->is_ip4);
      ls = listen_session_alloc (0, local_st);
      ls->app_wrk_index = sep->app_wrk_index;
      lh = session_handle (ls);

      if ((rv = session_listen (ls, sep)))
	{
	  ls = session_get_from_handle (lh);
	  session_free (ls);
	  return rv;
	}

      ls = session_get_from_handle (lh);
      *app_listener = al = app_listener_get (al_index);
      al->local_index = ls->session_index;
      al->ls_handle = lh;
      ls->al_index = al_index;

      table_index = application_local_session_table (app);
      session_lookup_add_session_endpoint (table_index, (session_endpoint_t *) sep, lh);
    }

  if (application_has_global_scope (app))
    {
      /*
       * Start listening on local endpoint for requested transport and scope.
       * Creates a stream session with state LISTENING to be used in session
       * lookups, prior to establishing connection. Requests transport to
       * build it's own specific listening connection.
       */
      ls = listen_session_alloc (0, st);
      ls->app_wrk_index = sep->app_wrk_index;

      /* Listen pool can be reallocated if the transport is
       * recursive (tls) */
      lh = listen_session_get_handle (ls);

      if ((rv = session_listen (ls, sep)))
	{
	  ls = listen_session_get_from_handle (lh);
	  *app_listener = app_listener_get (al_index);
	  session_free (ls);
	  return rv;
	}
      ls = listen_session_get_from_handle (lh);
      *app_listener = al = app_listener_get (al_index);
      al->session_index = ls->session_index;
      al->ls_handle = lh;
      ls->al_index = al_index;

      /* Add to the global lookup table after transport was initialized.
       * Lookup table needs to be populated only now because sessions
       * with cut-through transport are are added to app local tables that
       * are not related to network fibs, i.e., cannot be added as
       * connections */
      tc = session_get_transport (ls);
      if (!(tc->flags & TRANSPORT_CONNECTION_F_NO_LOOKUP))
	{
	  fib_protocol_t fib_proto;
	  fib_proto = session_endpoint_fib_proto ((session_endpoint_t *) sep);
	  /* Assume namespace vetted previously so make sure table exists */
	  table_index = session_lookup_get_or_alloc_index_for_fib (fib_proto, sep->fib_index);
	  session_lookup_add_session_endpoint (table_index, (session_endpoint_t *) sep, lh);
	}
    }

  if (!ls)
    return SESSION_E_ALLOC;

  return 0;
}

int
app_worker_init_listener (app_worker_t *app_wrk, session_t *ls, segment_manager_t *sm)
{
  /* Allocating the cl session can grow main's session pool, so ls may not be valid afterwards */
  session_handle_t lsh = listen_session_get_handle (ls);
  int rv;

  /* Keep track of the segment manager for the listener or this worker */
  hash_set (app_wrk->listeners_table, lsh, segment_manager_index (sm));

  if ((ls->flags & SESSION_F_IS_CLESS) && (rv = app_worker_alloc_wrk_cl_session (app_wrk, ls)))
    {
      hash_unset (app_wrk->listeners_table, lsh);
      return rv;
    }

  return 0;
}

/* Undo app_worker_init_listener, if it succeeded */
static void
app_worker_deinit_listener (app_worker_t *app_wrk, session_t *ls)
{
  session_handle_t lsh = listen_session_get_handle (ls);

  if (!hash_get (app_wrk->listeners_table, lsh))
    return;
  if (ls->flags & SESSION_F_IS_CLESS)
    app_worker_free_wrk_cl_session (app_wrk, ls);
  hash_unset (app_wrk->listeners_table, lsh);
}

session_error_t
app_worker_start_listen (app_worker_t *app_wrk, app_listener_t **app_listener,
			 session_endpoint_cfg_t *sep_ext)
{
  app_listener_t *al = *app_listener;
  session_t *ls;
  int rv;
  segment_manager_t *sm;

  if (clib_bitmap_get (al->workers, app_wrk->wrk_map_index))
    return SESSION_E_ALREADY_LISTENING;

  /* First app worker to use app listener, initialize sessions */
  if (clib_bitmap_is_zero (al->workers))
    {
      if (!sep_ext)
	return SESSION_E_INVALID;
      if ((rv = app_worker_listen_sep (app_listener, sep_ext)))
	return rv;
      al = *app_listener;
    }

  /* Allocate segment manager. All sessions derived out of a listen session,
   * local and global scopes, have fifos allocated by the same segment manager.
   * TODO(fcoras): limit memory consumption by cless listeners */
  sm = app_worker_alloc_listener_segment_manager (app_wrk);
  if (sm == 0)
    return SESSION_E_SEG_CREATE;

  if (al->session_index != SESSION_INVALID_INDEX)
    {
      ls = session_get (al->session_index, 0);
      if ((rv = app_worker_init_listener (app_wrk, ls, sm)))
	goto error;
    }

  if (al->local_index != SESSION_INVALID_INDEX)
    {
      ls = session_get (al->local_index, 0);
      if ((rv = app_worker_init_listener (app_wrk, ls, sm)))
	goto error;
    }

  al->workers = clib_bitmap_set (al->workers, app_wrk->wrk_map_index, 1);

  return 0;

error:
  /* Undo the listeners initialized for this worker, and free their segment manager */
  if (al->session_index != SESSION_INVALID_INDEX)
    app_worker_deinit_listener (app_wrk, listen_session_get (al->session_index));
  if (al->local_index != SESSION_INVALID_INDEX)
    app_worker_deinit_listener (app_wrk, listen_session_get (al->local_index));
  segment_manager_init_free (sm);
  return rv;
}

static void
app_worker_add_detached_sm (app_worker_t * app_wrk, u32 sm_index)
{
  u32 i;

  for (i = 0; i < vec_len (app_wrk->detached_seg_managers); i++)
    {
      /* The same sm may be added to the queue multiple times. One from global
       * scope, and one from local scope. Check the queue to not add duplicate
       * sm in the queue. */
      if (app_wrk->detached_seg_managers[i] == sm_index)
	return;
    }
  vec_add1 (app_wrk->detached_seg_managers, sm_index);
}

void
app_worker_del_detached_sm (app_worker_t * app_wrk, u32 sm_index)
{
  u32 i;

  clib_spinlock_lock (&app_wrk->detached_seg_managers_lock);
  for (i = 0; i < vec_len (app_wrk->detached_seg_managers); i++)
    {
      if (app_wrk->detached_seg_managers[i] == sm_index)
	{
	  vec_del1 (app_wrk->detached_seg_managers, i);
	  break;
	}
    }
  clib_spinlock_unlock (&app_wrk->detached_seg_managers_lock);
}

static void
app_worker_stop_listen_session (app_worker_t * app_wrk, session_t * ls)
{
  session_handle_t handle;
  segment_manager_t *sm;
  uword *sm_indexp;
  session_state_t *states = 0;

  handle = listen_session_get_handle (ls);
  sm_indexp = hash_get (app_wrk->listeners_table, handle);
  if (PREDICT_FALSE (!sm_indexp))
    return;

  if (ls->flags & SESSION_F_IS_CLESS)
    app_worker_close_wrk_cl_session (app_wrk, ls);

  /* Try to cleanup segment manager.
   * sm may not be valid because the same sm is used for both local and global
   * scope listeners. When this routine is called by the second scope, the first
   * scope might have already freed it. */
  sm = segment_manager_get_if_valid (*sm_indexp);
  if (sm)
    {
      sm->first_is_protected = 0;
      segment_manager_app_detach (sm);
      if (!segment_manager_has_fifos (sm))
	{
	  /* Empty segment manager, cleanup it up */
	  segment_manager_free (sm);
	}
      else
	{
	  /* Delete sessions in CREATED state */
	  vec_add1 (states, SESSION_STATE_CREATED);
	  segment_manager_del_sessions_filter (sm, states);
	  vec_free (states);

	  /* Track segment manager in case app detaches and all the
	   * outstanding sessions need to be closed */
	  app_worker_add_detached_sm (app_wrk, *sm_indexp);
	  sm->flags |= SEG_MANAGER_F_DETACHED_LISTENER;
	}
    }

  hash_unset (app_wrk->listeners_table, handle);
}

int
app_worker_stop_listen (app_worker_t * app_wrk, app_listener_t * al)
{
  session_t *ls;

  if (!clib_bitmap_get (al->workers, app_wrk->wrk_map_index))
    return 0;

  if (al->session_index != SESSION_INVALID_INDEX)
    {
      ls = listen_session_get (al->session_index);
      app_worker_stop_listen_session (app_wrk, ls);
    }

  if (al->local_index != SESSION_INVALID_INDEX)
    {
      ls = listen_session_get (al->local_index);
      app_worker_stop_listen_session (app_wrk, ls);
    }

  clib_bitmap_set_no_check (al->workers, app_wrk->wrk_map_index, 0);
  if (clib_bitmap_is_zero (al->workers))
    app_listener_cleanup (al);

  return 0;
}

int
app_worker_init_accepted (session_t * s)
{
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  session_t *listener;
  application_t *app;
  int rv;

  listener = listen_session_get_from_handle (s->listener_handle);
  app_wrk = application_listener_select_worker (listener);
  if (PREDICT_FALSE (app_worker_mq_is_congested (app_wrk)))
    return SESSION_E_REFUSED;

  s->app_wrk_index = app_wrk->wrk_index;
  /* Until the accept is delivered, to check the listener is still the same */
  s->al_index = listener->listener_gen;
  app = application_get (app_wrk->app_index);
  if (app->cb_fns.fifo_tuning_callback)
    s->flags |= SESSION_F_CUSTOM_FIFO_TUNING;

  sm = app_worker_get_listen_segment_manager (app_wrk, listener);
  if ((rv = app_worker_alloc_session_fifos (sm, s)))
    return rv;

  if (application_is_builtin_proxy (app))
    return app->cb_fns.proxy_write_early_data (s);

  return 0;
}

static int
app_worker_alloc_session_fifos_ct (segment_manager_t *sm, session_t *s)
{
  svm_fifo_t *rx_fifo = 0, *tx_fifo = 0;
  int rv;

  if ((rv = segment_manager_alloc_session_fifos_ct (s, sm, s->thread_index,
						    &rx_fifo, &tx_fifo)))
    return rv;

  rx_fifo->vpp_sh = s->handle;
  tx_fifo->vpp_sh = s->handle;

  s->rx_fifo = rx_fifo;
  s->tx_fifo = tx_fifo;
  return 0;
}

int
app_worker_init_accepted_ct (session_t *s)
{
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  session_t *listener;
  application_t *app;
  int rv;

  listener = listen_session_get_from_handle (s->listener_handle);
  app_wrk = application_listener_select_worker (listener);
  if (PREDICT_FALSE (app_worker_mq_is_congested (app_wrk)))
    return SESSION_E_REFUSED;

  s->app_wrk_index = app_wrk->wrk_index;
  /* Until the accept is delivered, to check the listener is still the same */
  s->al_index = listener->listener_gen;
  app = application_get (app_wrk->app_index);
  if (app->cb_fns.fifo_tuning_callback)
    s->flags |= SESSION_F_CUSTOM_FIFO_TUNING;

  sm = app_worker_get_listen_segment_manager (app_wrk, listener);
  if ((rv = app_worker_alloc_session_fifos_ct (sm, s)))
    return rv;

  if (application_is_builtin_proxy (app))
    return app->cb_fns.proxy_write_early_data (s);

  return 0;
}

int
app_worker_listened_notify (app_worker_t *app_wrk, session_handle_t alsh,
			    u32 opaque, session_error_t err)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_BOUND,
			  .as_u64[0] = alsh,
			  .as_u64[1] = (u64) opaque << 32 | (u32) err };

  app_worker_add_event_custom (app_wrk, 0 /* thread index */, &evt);

  return 0;
}

int
app_worker_unlisten_reply (app_worker_t *app_wrk, session_handle_t sh,
			   u32 opaque, session_error_t err)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_UNLISTEN_REPLY,
			  .as_u64[0] = sh,
			  .as_u64[1] = (u64) opaque << 32 | (u32) err };

  app_worker_add_event_custom (app_wrk, 0 /* thread index */, &evt);
  return 0;
}

int
app_worker_accept_notify (app_worker_t * app_wrk, session_t * s)
{
  app_worker_add_event (app_wrk, s, SESSION_CTRL_EVT_ACCEPTED);
  return 0;
}

int
app_worker_init_connected (app_worker_t * app_wrk, session_t * s)
{
  application_t *app = application_get (app_wrk->app_index);
  segment_manager_t *sm;

  if (app->cb_fns.fifo_tuning_callback)
    s->flags |= SESSION_F_CUSTOM_FIFO_TUNING;

  /* Allocate fifos for session, unless the app is a builtin proxy */
  if (application_is_builtin_proxy (app))
    {
      s->flags |= SESSION_F_PROXY;
      return app->cb_fns.proxy_alloc_session_fifos (s);
    }

  sm = app_worker_get_connect_segment_manager (app_wrk);
  return app_worker_alloc_session_fifos (sm, s);
}

int
app_worker_connect_notify (app_worker_t * app_wrk, session_t * s,
			   session_error_t err, u32 opaque)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_CONNECTED,
			  .as_u64[0] = s ? s->session_index : ~0,
			  .as_u64[1] = (u64) opaque << 32 | (u32) err };
  clib_thread_index_t thread_index =
    s ? s->thread_index : vlib_get_thread_index ();

  app_worker_add_event_custom (app_wrk, thread_index, &evt);
  return 0;
}

int
app_worker_add_half_open (app_worker_t *app_wrk, session_handle_t sh)
{
  session_handle_t *shp;

  ASSERT (session_vlib_thread_is_cl_thread ());
  pool_get (app_wrk->half_open_table, shp);
  *shp = sh;

  return (shp - app_wrk->half_open_table);
}

int
app_worker_cleanup_ho_notify (app_worker_t *app_wrk, session_t *s,
			      transport_cleanup_cb_fn cleanup_cb)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_HALF_CLEANUP,
			  .as_u64[0] = s->session_index,
			  .as_u64[1] = pointer_to_uword (cleanup_cb) };

  app_worker_add_event_custom (app_wrk, s->thread_index, &evt);

  return 0;
}

int
app_worker_close_notify (app_worker_t * app_wrk, session_t * s)
{
  app_worker_add_event (app_wrk, s, SESSION_CTRL_EVT_DISCONNECTED);
  return 0;
}

int
app_worker_transport_closed_notify (app_worker_t * app_wrk, session_t * s)
{
  app_worker_add_event (app_wrk, s, SESSION_CTRL_EVT_TRANSPORT_CLOSED);
  return 0;
}

int
app_worker_reset_notify (app_worker_t * app_wrk, session_t * s)
{
  app_worker_add_event (app_wrk, s, SESSION_CTRL_EVT_RESET);
  return 0;
}

int
app_worker_cleanup_notify (app_worker_t * app_wrk, session_t * s,
			   session_cleanup_ntf_t ntf)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_CLEANUP,
			  .as_u64[0] = (u64) ntf << 32 | s->session_index,
			  .as_u64[1] = ntf == SESSION_CLEANUP_SESSION ?
					 pointer_to_uword (session_cleanup) :
					 0 };

  app_worker_add_event_custom (app_wrk, s->thread_index, &evt);

  return 0;
}

int
app_worker_cleanup_notify_custom (app_worker_t *app_wrk, session_t *s,
				  session_cleanup_ntf_t ntf,
				  void (*cleanup_cb) (session_t *s))
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_CLEANUP,
			  .as_u64[0] = (u64) ntf << 32 | s->session_index,
			  .as_u64[1] = pointer_to_uword (cleanup_cb) };

  app_worker_add_event_custom (app_wrk, s->thread_index, &evt);

  return 0;
}

int
app_worker_rx_notify (app_worker_t *app_wrk, session_t *s)
{
  app_worker_add_event (app_wrk, s, SESSION_IO_EVT_RX);
  return 0;
}

int
app_worker_migrate_notify (app_worker_t * app_wrk, session_t * s,
			   session_handle_t new_sh)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_MIGRATED,
			  .as_u64[0] = s->session_index,
			  .as_u64[1] = new_sh };

  app_worker_add_event_custom (app_wrk, s->thread_index, &evt);
  return 0;
}

int
app_worker_own_session (app_worker_t * app_wrk, session_t * s)
{
  segment_manager_t *sm;
  svm_fifo_t *rxf, *txf;
  int rv;

  if (s->session_state == SESSION_STATE_LISTENING)
    return application_change_listener_owner (s, app_wrk);

  rxf = s->rx_fifo;
  txf = s->tx_fifo;

  if (!rxf || !txf)
    {
      s->app_wrk_index = app_wrk->wrk_index;
      return 0;
    }

  s->rx_fifo = 0;
  s->tx_fifo = 0;

  sm = app_worker_get_connect_segment_manager (app_wrk);
  if ((rv = app_worker_alloc_session_fifos (sm, s)))
    goto failed;

  /* Clones keep the data, out-of-order too, and sizes, but may not get chunks for them */
  if (svm_fifo_clone (s->rx_fifo, rxf) || svm_fifo_clone (s->tx_fifo, txf))
    {
      segment_manager_dealloc_fifos (s->rx_fifo, s->tx_fifo);
      rv = SESSION_E_SEG_NO_SPACE;
      goto failed;
    }

  s->app_wrk_index = app_wrk->wrk_index;
  segment_manager_dealloc_fifos (rxf, txf);

  return 0;

failed:

  /* Session keeps its owner and the fifos with its data */
  s->rx_fifo = rxf;
  s->tx_fifo = txf;

  return rv;
}

/**
 * Queue the reply to a worker update, so it reaches the app after the notifications queued while
 * the session moved, e.g., the add for the segment its new fifos are in. If the update failed, the
 * session keeps its owner and fifos, so the reply points at no fifos, which tells the worker that
 * asked it can't use the session
 */
void
app_worker_worker_update_notify (app_worker_t *app_wrk, session_handle_t sh, u8 failed)
{
  session_event_t evt = {};

  evt.event_type = SESSION_CTRL_EVT_WORKER_UPDATE_REPLY;
  evt.session_handle = sh;
  /* Word after the handle marks updates that failed */
  evt.as_u64[1] = failed;

  app_worker_add_event_custom (app_wrk, vlib_get_thread_index (), &evt);
}

int
app_worker_connect_session (app_worker_t *app_wrk, session_endpoint_cfg_t *sep,
			    session_handle_t *rsh)
{
  if (PREDICT_FALSE (app_worker_mq_is_congested (app_wrk)))
    return SESSION_E_REFUSED;

  sep->app_wrk_index = app_wrk->wrk_index;

  return session_open (sep, rsh);
}

int
app_worker_connect_stream (app_worker_t *app_wrk, session_endpoint_cfg_t *sep,
			   session_handle_t *rsh)
{
  if (PREDICT_FALSE (app_worker_mq_is_congested (app_wrk)))
    return SESSION_E_REFUSED;

  sep->app_wrk_index = app_wrk->wrk_index;

  return session_open_stream (sep, rsh);
}

int
app_worker_session_fifo_tuning (app_worker_t * app_wrk, session_t * s,
				svm_fifo_t * f,
				session_ft_action_t act, u32 len)
{
  application_t *app = application_get (app_wrk->app_index);
  return app->cb_fns.fifo_tuning_callback (s, f, act, len);
}

segment_manager_t *
app_worker_get_connect_segment_manager (app_worker_t * app)
{
  ASSERT (app->connects_seg_manager != (u32) ~ 0);
  return segment_manager_get (app->connects_seg_manager);
}

segment_manager_t *
app_worker_get_listen_segment_manager (app_worker_t * app,
				       session_t * listener)
{
  uword *smp;
  smp = hash_get (app->listeners_table, listen_session_get_handle (listener));
  ALWAYS_ASSERT (smp != 0);
  return segment_manager_get (*smp);
}

session_t *
app_worker_first_listener (app_worker_t * app_wrk, u8 fib_proto,
			   u8 transport_proto)
{
  session_t *listener;
  u64 handle;
  u32 sm_index;
  u8 sst;

  sst = session_type_from_proto_and_ip (transport_proto,
					fib_proto == FIB_PROTOCOL_IP4);

   hash_foreach (handle, sm_index, app_wrk->listeners_table, ({
     listener = listen_session_get_from_handle (handle);
     if (listener->session_type == sst
	 && !(listener->flags & SESSION_F_PROXY))
       return listener;
   }));

  return 0;
}

session_t *
app_worker_proxy_listener (app_worker_t * app_wrk, u8 fib_proto,
			   u8 transport_proto)
{
  session_t *listener;
  u64 handle;
  u32 sm_index;
  u8 sst;

  sst = session_type_from_proto_and_ip (transport_proto,
					fib_proto == FIB_PROTOCOL_IP4);

   hash_foreach (handle, sm_index, app_wrk->listeners_table, ({
     listener = listen_session_get_from_handle (handle);
     if (listener->session_type == sst && (listener->flags & SESSION_F_PROXY))
       return listener;
   }));

  return 0;
}

/*
 * Queue the segment notification. Delivery happens later from session_input,
 * where callback failures can be retried without dropping event ordering.
 */
void
app_worker_add_segment_notify (app_worker_t *app_wrk, u64 segment_handle)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_APP_ADD_SEGMENT,
			  .as_u64[1] = segment_handle };

  /* Builtin apps have no mq, so no order to keep with other notifications */
  if (app_worker_application_is_builtin (app_wrk))
    {
      app_worker_add_event_custom (app_wrk, vlib_get_thread_index (), &evt);
      return;
    }

  /* Any vpp worker can use the segment once it's visible, and each flushes its own notifications.
   * Queue the add for all of them, as flushes send adds first. So this must be called before the
   * segment's lock, segment manager or custom segments, is released. No need to schedule a flush,
   * the first worker that refers to the segment flushes the add */
  clib_spinlock_lock (&app_wrk->seg_adds_lock);
  clib_fifo_add1 (app_wrk->seg_adds, segment_handle);
  clib_atomic_fetch_add_relax (&app_wrk->n_seg_adds, 1);
  clib_spinlock_unlock (&app_wrk->seg_adds_lock);
}

/* Cancels a segment's queued add, if not sent yet, by invalidating its handle */
static int
app_worker_cancel_segment_add (app_worker_t *app_wrk, u64 segment_handle)
{
  u64 *handle;
  int canceled = 0;

  clib_spinlock_lock (&app_wrk->seg_adds_lock);
  clib_fifo_foreach (handle, app_wrk->seg_adds, ({
		       if (*handle == segment_handle)
			 {
			   *handle = SESSION_INVALID_HANDLE;
			   canceled = 1;
			 }
		     }));
  clib_spinlock_unlock (&app_wrk->seg_adds_lock);

  return canceled;
}

void
app_worker_del_segment_notify (app_worker_t *app_wrk, u64 segment_handle)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_APP_DEL_SEGMENT,
			  .as_u64[1] = segment_handle };

  /* App was not told about the segment yet, so it needs neither the add nor the del */
  if (clib_atomic_load_relax_n (&app_wrk->n_seg_adds) &&
      app_worker_cancel_segment_add (app_wrk, segment_handle))
    return;

  app_worker_add_event_custom (app_wrk, vlib_get_thread_index (), &evt);
}

static int
app_wrk_send_fd (app_worker_t *app_wrk, int fd)
{
  if (!appns_sapi_enabled ())
    {
      vl_api_registration_t *reg;
      clib_error_t *error;

      reg = vl_api_mem_client_index_to_registration (app_wrk->api_client_index);
      if (!reg)
	{
	  clib_warning ("no api registration for client: %u",
			app_wrk->api_client_index);
	  return -1;
	}

      if (vl_api_registration_file_index (reg) == VL_API_INVALID_FI)
	return -1;

      error = vl_api_send_fd_msg (reg, &fd, 1);
      if (error)
	{
	  clib_error_report (error);
	  return -1;
	}

      return 0;
    }

  app_sapi_msg_t smsg = { 0 };
  app_namespace_t *app_ns;
  clib_error_t *error;
  application_t *app;
  clib_socket_t *cs;
  u32 cs_index;

  app = application_get (app_wrk->app_index);
  app_ns = app_namespace_get (app->ns_index);
  cs_index = appns_sapi_handle_sock_index (app_wrk->api_client_index);
  cs = appns_sapi_get_socket (app_ns, cs_index);
  if (PREDICT_FALSE (!cs))
    return -1;

  /* There's no payload for the message only the type */
  smsg.type = APP_SAPI_MSG_TYPE_SEND_FDS;
  error = clib_socket_sendmsg (cs, &smsg, sizeof (smsg), &fd, 1);
  if (error)
    {
      clib_error_report (error);
      return -1;
    }

  return 0;
}

void
app_worker_add_event (app_worker_t *app_wrk, session_t *s,
		      session_evt_type_t evt_type)
{
  session_event_t *evt;

  ASSERT (s->thread_index == vlib_get_thread_index ());
  clib_fifo_add2 (app_wrk->wrk_evts[s->thread_index], evt);
  evt->session_index = s->session_index;
  evt->event_type = evt_type;
  evt->postponed = 0;

  /* First event for this app_wrk. Schedule it for handling in session input */
  if (clib_fifo_elts (app_wrk->wrk_evts[s->thread_index]) == 1)
    {
      session_worker_t *wrk = session_main_get_worker (s->thread_index);
      session_wrk_program_app_wrk_evts (wrk, app_wrk->wrk_index);
    }
}

void
app_worker_add_event_custom (app_worker_t *app_wrk,
			     clib_thread_index_t thread_index,
			     session_event_t *evt)
{
  clib_fifo_add1 (app_wrk->wrk_evts[thread_index], *evt);

  /* First event for this app_wrk. Schedule it for handling in session input */
  if (clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 1)
    {
      session_worker_t *wrk = session_main_get_worker (thread_index);
      session_wrk_program_app_wrk_evts (wrk, app_wrk->wrk_index);
    }
}

always_inline int
app_wrk_send_ctrl_evt_inline (app_worker_t *app_wrk, u8 evt_type, void *msg, u32 msg_len, int fd)
{
  svm_msg_q_msg_t _mq_msg, *mq_msg = &_mq_msg;
  svm_msg_q_t *mq = app_wrk->event_queue;
  session_event_t *evt;

  if (fd != -1 && app_wrk_send_fd (app_wrk, fd))
    return -1;

  ASSERT (!svm_msg_q_or_ring_is_full (mq, SESSION_MQ_CTRL_EVT_RING));
  *mq_msg = svm_msg_q_alloc_msg_w_ring (mq, SESSION_MQ_CTRL_EVT_RING);

  evt = svm_msg_q_msg_data (mq, mq_msg);
  clib_memset (evt, 0, sizeof (*evt));
  evt->event_type = evt_type;
  clib_memcpy_fast (evt->data, msg, msg_len);

  svm_msg_q_add_raw (mq, mq_msg);
  return 0;
}

int
app_wrk_send_ctrl_evt_fd (app_worker_t *app_wrk, u8 evt_type, void *msg, u32 msg_len, int fd)
{
  return app_wrk_send_ctrl_evt_inline (app_wrk, evt_type, msg, msg_len, fd);
}

int
app_wrk_send_ctrl_evt (app_worker_t *app_wrk, u8 evt_type, void *msg, u32 msg_len)
{
  return app_wrk_send_ctrl_evt_inline (app_wrk, evt_type, msg, msg_len, -1);
}

u8
app_worker_mq_wrk_is_congested (app_worker_t *app_wrk,
				clib_thread_index_t thread_index)
{
  return app_wrk->wrk_mq_congested[thread_index] > 0;
}

void
app_worker_set_mq_wrk_congested (app_worker_t *app_wrk,
				 clib_thread_index_t thread_index)
{
  ASSERT (thread_index == vlib_get_thread_index ());
  if (!app_wrk->wrk_mq_congested[thread_index])
    {
      /* The mq's fill level tells a full ring from a busy lock */
      vlib_log_warn (app_worker_log.class, "app %v wrk %u mq congested on thread %u:%U",
		     application_get (app_wrk->app_index)->name, app_wrk->wrk_index, thread_index,
		     format_svm_msg_q, app_wrk->event_queue);
      clib_atomic_fetch_add_relax (&app_wrk->mq_congested, 1);
      app_wrk->wrk_mq_congested[thread_index] = 1;
    }
}

void
app_worker_unset_wrk_mq_congested (app_worker_t *app_wrk,
				   clib_thread_index_t thread_index)
{
  ASSERT (thread_index == vlib_get_thread_index ());
  /* Only workers that set it count, others may flush while the mq is congested */
  if (!app_wrk->wrk_mq_congested[thread_index])
    return;
  app_wrk->wrk_mq_congested[thread_index] = 0;
  clib_atomic_fetch_sub_relax (&app_wrk->mq_congested, 1);
}

u8 *
format_app_worker_listener (u8 * s, va_list * args)
{
  app_worker_t *app_wrk = va_arg (*args, app_worker_t *);
  session_handle_t handle = va_arg (*args, u64);
  u32 sm_index = va_arg (*args, u32);
  int verbose = va_arg (*args, int);
  session_t *listener;
  const u8 *app_name;
  u8 *str;

  if (!app_wrk)
    {
      if (verbose)
	s = format (s, "%-" SESSION_CLI_ID_LEN "s%-25s%-10s%-10s",
		    "Connection", "App", "Wrk", "SegMngr");
      else
	s = format (s, "%-" SESSION_CLI_ID_LEN "s%-25s%-10s", "Connection",
		    "App", "Wrk");

      return s;
    }

  app_name = application_name_from_index (app_wrk->app_index);
  listener = listen_session_get_from_handle (handle);
  str = format (0, "%U", format_session, listener, verbose);

  if (verbose)
    {
      u8 *buf;
      buf = format (0, "%u(%u)", app_wrk->wrk_map_index, app_wrk->wrk_index);
      s = format (s, "%-" SESSION_CLI_ID_LEN "v%-25v%-10v%-10u", str, app_name,
		  buf, sm_index);
      vec_free (buf);
    }
  else
    s = format (s, "%-" SESSION_CLI_ID_LEN "v%-25v%-10u", str, app_name,
		app_wrk->wrk_map_index);

  vec_free (str);

  return s;
}

u8 *
format_app_worker (u8 * s, va_list * args)
{
  app_worker_t *app_wrk = va_arg (*args, app_worker_t *);
  u32 verbose = va_arg (*args, u32);
  u32 sm_index, indent = format_get_indent (s);
  segment_manager_t *sm;
  u64 handle;

  s = format (s,
	      "wrk-index %u app-index %u map-index %u "
	      "api-client-index %d mq-cong %u\n",
	      app_wrk->wrk_index, app_wrk->app_index, app_wrk->wrk_map_index,
	      app_wrk->api_client_index, app_wrk->mq_congested);

  if (verbose > 1)
    {
      sm = segment_manager_get (app_wrk->connects_seg_manager);
      s = format (s, "%Usegment managers:\n%U%U", format_white_space, indent,
		  format_white_space, indent, format_segment_manager, sm,
		  1 /* verbose */);
      hash_foreach (handle, sm_index, app_wrk->listeners_table, ({
		      sm = segment_manager_get (sm_index);
		      s = format (s, "%U%U\n", format_white_space, indent,
				  format_segment_manager, sm, 1 /* verbose */);
		    }));
    }
  return s;
}

void
app_worker_format_connects (app_worker_t * app_wrk, int verbose)
{
  segment_manager_t *sm;

  /* Header */
  if (!app_wrk)
    {
      segment_manager_format_sessions (0, verbose);
      return;
    }

  if (app_wrk->connects_seg_manager == (u32) ~ 0)
    return;

  sm = segment_manager_get (app_wrk->connects_seg_manager);
  segment_manager_format_sessions (sm, verbose);
}
