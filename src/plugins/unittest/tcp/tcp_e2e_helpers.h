/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

/*
 * Shared setup/teardown for in-process TCP end-to-end unit tests.
 *
 * Builds a client and server application in two loopback-backed VRFs, connects
 * them, and resolves the client's session and transport. Because the session
 * callbacks and the connected/accepted index globals in test_session_helpers.h
 * are translation-unit static, this helper is header-only and must be included
 * from the same file as those helpers (after test_session_helpers.h).
 */

#ifndef SRC_PLUGINS_UNITTEST_TCP_TCP_E2E_HELPERS_H_
#define SRC_PLUGINS_UNITTEST_TCP_TCP_E2E_HELPERS_H_

#include <vnet/tcp/tcp.h>
#include <unittest/session/test_session_helpers.h>

typedef struct
{
  const char *name; /**< base name for the apps and namespace */
  u32 client_addr;  /**< host-order client loopback address */
  u32 server_addr;  /**< host-order server loopback address */
  u32 client_vrf;
  u32 server_vrf;
  u16 server_port;
  u16 client_port; /**< 0 -> ephemeral; use 0 to rerun in one process */
  u64 secret;
  u32 rx_fifo_size; /**< 0 -> 4 KB */
  u32 tx_fifo_size; /**< 0 -> 4 KB */
  u8 client_only;   /**< Return after creating the client half-open, no routes */
  u8 no_wait;	    /**< Return after the connect, the caller waits for the outcome */
  transport_endpt_ext_cfgs_t client_ext_cfgs; /**< of the connect, owned by the caller */
  transport_endpt_ext_cfgs_t server_ext_cfgs; /**< of the listen, owned by the caller */
  u8 client_min_ttl;			      /**< of the connect, 0 for any */
  u8 server_min_ttl;			      /**< of the listen, 0 for any */
  u8 client_dscp;			      /**< of the connect */
  u8 server_dscp;			      /**< of the listen */
  /** TCP-AO keys of the connect and the listen, added to the app crypto of the apps */
  transport_ao_key_t *client_ao_keys;
  transport_ao_key_t *server_ao_keys;
  u32 n_client_ao_keys;
  u32 n_server_ao_keys;
} tcp_e2e_params_t;

typedef struct
{
  u32 client_index;
  u32 server_index;
  u32 sw_if_index[2];
  ip4_address_t intf_addr[2];
  u32 client_vrf;
  u32 server_vrf;
  u64 secret;
  session_handle_t listen_handle;
  u8 *appns_id;
  u8 ns_added;
  u8 routes_added;
  /* Resolved after a successful connect. */
  session_t *client_s;
  tcp_connection_t *client_tc;
} tcp_e2e_ctx_t;

/* Longest pump since the last e2e setup. On loaded hosts a pump can take many times what it
 * asks for, which timers see as time passed. Failures that depend on timing report it */
static f64 tcp_e2e_pump_max;

/* One barrier-synced scheduler step so datapath/timers make progress. */
static inline void
tcp_e2e_pump (vlib_main_t *vm, f64 secs)
{
  f64 start = vlib_time_now (vm);

  vlib_worker_thread_barrier_release (vm);
  vlib_process_suspend (vm, secs);
  vlib_worker_thread_barrier_sync (vm);
  tcp_e2e_pump_max = clib_max (tcp_e2e_pump_max, vlib_time_now (vm) - start);
}

typedef struct
{
  int (*fn) (void *arg);
  void *arg;
  int rv;
  volatile u8 done;
} tcp_e2e_call_t;

static inline void
tcp_e2e_call_rpc (void *arg)
{
  tcp_e2e_call_t *c = arg;

  c->rv = c->fn (c->arg);
  c->done = 1;
}

/* Run fn on the thread that owns the connections it uses, so it can inject
 * into and send from the datapath there. fn runs to completion, so nothing
 * else the thread does, like sending programmed acks, interleaves with it */
static inline int
tcp_e2e_call_on_thread (vlib_main_t *vm, clib_thread_index_t thread_index, int (*fn) (void *),
			void *arg)
{
  tcp_e2e_call_t c = { .fn = fn, .arg = arg };

  if (thread_index == vm->thread_index)
    return fn (arg);

  session_send_rpc_evt_to_thread (thread_index, tcp_e2e_call_rpc, &c);
  /* c and arg are on the stack, so wait for fn however long it takes */
  while (!c.done)
    tcp_e2e_pump (vm, 1e-3);
  return c.rv;
}

/* Workers grow their session and connection pools by having main reallocate
 * them, which moves the elements */
#define TCP_E2E_DATA_LEN 2000

/* Runs on the session's thread, see tcp_e2e_call_on_thread */
static inline int
tcp_e2e_send_rpc (void *arg)
{
  session_handle_t *sh = arg;
  u8 data[TCP_E2E_DATA_LEN];
  session_t *s;

  for (u32 i = 0; i < sizeof (data); i++)
    data[i] = i;
  if (!(s = session_get_from_handle_if_valid (*sh)))
    return -1;
  if (svm_fifo_enqueue (s->tx_fifo, sizeof (data), data) != sizeof (data))
    return -1;
  if (svm_fifo_set_event (s->tx_fifo))
    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
  return 0;
}

/* Sends TCP_E2E_DATA_LEN bytes on the session */
static inline int
tcp_e2e_send (vlib_main_t *vm, session_handle_t sh)
{
  return tcp_e2e_call_on_thread (vm, session_thread_from_handle (sh), tcp_e2e_send_rpc, &sh);
}

/* Returns 0 once the session has received TCP_E2E_DATA_LEN bytes, which are
   dropped, -1 if they have not arrived after n_iters steps of 10 ms */
static inline int
tcp_e2e_wait_rx (vlib_main_t *vm, session_handle_t sh, u32 n_iters)
{
  session_t *s;

  for (u32 i = 0; i < n_iters; i++)
    {
      s = session_get_from_handle_if_valid (sh);
      if (s && svm_fifo_max_dequeue (s->rx_fifo) == TCP_E2E_DATA_LEN)
	{
	  svm_fifo_dequeue_drop_all (s->rx_fifo);
	  return 0;
	}
      tcp_e2e_pump (vm, 10e-3);
    }
  return -1;
}

static inline int
tcp_e2e_pools_realloc_pending (void)
{
  session_main_t *smm = &session_main;
  tcp_main_t *tm = &tcp_main;
  u32 i;

  for (i = 0; i < vec_len (tm->wrk); i++)
    if (tm->wrk[i].connections && pool_realloc_flag (tm->wrk[i].connections))
      return 1;
  for (i = 0; i < vec_len (smm->wrk); i++)
    if (smm->wrk[i].sessions && pool_realloc_flag (smm->wrk[i].sessions))
      return 1;
  return 0;
}

/* Let pending pool reallocations finish, so pointers into the pools stay valid
 * until the next allocation */
static inline void
tcp_e2e_wait_pools (vlib_main_t *vm)
{
  u32 tries = 0;

  while (tcp_e2e_pools_realloc_pending () && ++tries < 100)
    tcp_e2e_pump (vm, 1e-3);
}

static inline int
tcp_e2e_connect_rpc (void *arg)
{
  return vnet_connect (arg);
}

/* Connect on the first worker, where connects run, and wait for the result */
static inline int
tcp_e2e_connect (vlib_main_t *vm, vnet_connect_args_t *a)
{
  return tcp_e2e_call_on_thread (vm, transport_cl_thread (), tcp_e2e_connect_rpc, a);
}

#define foreach_tcp_e2e_reset_action                                                               \
  _ (NONE, "none, session gone")                                                                   \
  _ (CLOSE, "session close")                                                                       \
  _ (TRANSPORT_RESET, "transport reset")                                                           \
  _ (SESSION_RESET, "session reset")                                                               \
  _ (BOTH_RESET, "session and transport reset")

typedef enum
{
#define _(sym, str) TCP_E2E_RESET_##sym,
  foreach_tcp_e2e_reset_action
#undef _
} tcp_e2e_reset_action_t;

typedef struct
{
  session_handle_t handle;
  /* What the reset found and did, reported if the cleanup does not complete */
  u32 session_flags;
  session_state_t session_state;
  u8 tcp_state; /**< TCP_N_STATES without a transport */
  u8 action;
  volatile u8 done;
} tcp_e2e_cleanup_req_t;

static inline void
tcp_e2e_session_reset_rpc (void *arg)
{
  tcp_e2e_cleanup_req_t *req = arg;
  session_t *s = session_get_from_handle_if_valid (req->handle);
  tcp_connection_t *tc;

  req->action = TCP_E2E_RESET_NONE;
  req->tcp_state = TCP_N_STATES;
  if (s)
    {
      tc = s->session_state < SESSION_STATE_TRANSPORT_DELETED ?
	     (tcp_connection_t *) session_get_transport (s) :
	     0;
      req->session_state = s->session_state;
      req->session_flags = s->flags;
      if (tc)
	req->tcp_state = tc->state;
      /* A closed or deleted transport already has cleanup queued. Acknowledge
       * the app close without scheduling a second transport cleanup. */
      if (!tc || tc->state == TCP_STATE_CLOSED)
	{
	  req->action = TCP_E2E_RESET_CLOSE;
	  session_close (s);
	}
      else if (s->flags & SESSION_F_APP_CLOSED)
	{
	  /* Abort transports still closing, including TIME_WAIT. */
	  req->action = TCP_E2E_RESET_TRANSPORT_RESET;
	  transport_reset (TRANSPORT_PROTO_TCP, s->connection_index, s->thread_index);
	}
      else if (s->session_state == SESSION_STATE_TRANSPORT_CLOSED)
	{
	  /* The transport closed before the app, e.g., to TIME_WAIT after the app shut down and
	   * the peer's fin arrived. A session reset only acknowledges that, so abort it too */
	  req->action = TCP_E2E_RESET_BOTH_RESET;
	  session_reset (s);
	  transport_reset (TRANSPORT_PROTO_TCP, s->connection_index, s->thread_index);
	}
      else
	{
	  req->action = TCP_E2E_RESET_SESSION_RESET;
	  session_reset (s);
	}
    }
  req->done = 1;
}

static inline u8 *
format_tcp_e2e_session_state (u8 *s, va_list *args)
{
  u32 state = va_arg (*args, u32);
  static const char *strs[] = {
#define _(sym, str) str,
    foreach_session_state
#undef _
  };

  if (state < ARRAY_LEN (strs))
    return format (s, "%s", strs[state]);
  return format (s, "unknown (%u)", state);
}

static inline u8 *
format_tcp_e2e_tcp_state (u8 *s, va_list *args)
{
  u32 state = va_arg (*args, u32);

  if (state < TCP_N_STATES)
    return format (s, "%U", format_tcp_state, state);
  return format (s, "none");
}

/* The connection state a stuck close depends on. Libvnet exports no verbose connection format */
static inline u8 *
format_tcp_e2e_connection (u8 *s, va_list *args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  static const char *timers[] = {
#define _(sym, str) str,
    foreach_tcp_timer
#undef _
  };
  u32 i;

  s = format (s, "%U flags 0x%x timers", format_tcp_state, tc->state, tc->flags);
  for (i = 0; i < TCP_N_TIMERS; i++)
    if (tc->timers[i] != TCP_TIMER_HANDLE_INVALID)
      s = format (s, " %s", timers[i]);
  s = format (s, " una %u nxt %u rcv_nxt %u snd_wnd %u rcv_wnd %u rto %u boff %u",
	      tc->snd_una - tc->iss, tc->snd_nxt - tc->iss, tc->rcv_nxt - tc->irs, tc->snd_wnd,
	      tc->rcv_wnd, tc->rto, tc->rto_boff);
  return s;
}

/* Reports a session that the cleanup waits for: what the reset found and did, and where the
 * session and its transport are now, including the events and cleanups queued for them */
static inline void
tcp_e2e_cleanup_dump (tcp_e2e_cleanup_req_t *req)
{
  static const char *actions[] = {
#define _(sym, str) str,
    foreach_tcp_e2e_reset_action
#undef _
  };
  clib_thread_index_t thread_index = session_thread_from_handle (req->handle);
  tcp_worker_ctx_t *wrk = tcp_get_worker (thread_index);
  tcp_connection_t *tc = 0;
  app_worker_t *app_wrk;
  tcp_cleanup_req_t *creq;
  u32 n_cleanups = 0, n_evts = 0;
  f64 next_free = 0;
  session_t *s;

  if (!req->done)
    {
      clib_warning ("session %u:%u: reset rpc did not run", thread_index,
		    session_index_from_handle (req->handle));
      return;
    }
  clib_warning ("session %u:%u: reset found session %U flags 0x%x tcp %U, did %s", thread_index,
		session_index_from_handle (req->handle), format_tcp_e2e_session_state,
		req->session_state, req->session_flags, format_tcp_e2e_tcp_state, req->tcp_state,
		actions[req->action]);

  if (!(s = session_get_from_handle_if_valid (req->handle)))
    {
      clib_warning ("session %u:%u: freed since", thread_index,
		    session_index_from_handle (req->handle));
      return;
    }
  app_wrk = app_worker_get_if_valid (s->app_wrk_index);
  if (app_wrk && thread_index < vec_len (app_wrk->wrk_evts))
    n_evts = (u32) clib_fifo_elts (app_wrk->wrk_evts[thread_index]);
  if (s->session_state < SESSION_STATE_TRANSPORT_DELETED)
    tc = tcp_connection_get_if_valid (s->connection_index, thread_index);
  clib_fifo_foreach (creq, wrk->pending_cleanups, ({
		       if (tc && creq->connection_index == tc->c_c_index)
			 {
			   n_cleanups++;
			   next_free = creq->free_time;
			 }
		     }));
  clib_warning ("session %u:%u: now %U flags 0x%x app wrk %d with %u events, %u of %u tcp "
		"cleanups queued for it (due in %.3f s)",
		thread_index, s->session_index, format_tcp_e2e_session_state, s->session_state,
		s->flags, app_wrk ? (int) app_wrk->wrk_index : -1, n_evts, n_cleanups,
		(u32) clib_fifo_elts (wrk->pending_cleanups),
		n_cleanups ? next_free - tcp_time_now_us (thread_index) : 0.0);
  if (tc)
    clib_warning ("session %u:%u: tcp %U", thread_index, s->session_index,
		  format_tcp_e2e_connection, tc);
}

/* Unit-test teardown must not leave closing transports that can emit packets
 * after their loopback interfaces are deleted. Reset both endpoints on their
 * owner threads and wait for normal transport and session cleanup. Freeing a
 * connection directly can leave queued cleanup referencing its reused slot. */
static inline int
tcp_e2e_cleanup_sessions (vlib_main_t *vm)
{
  tcp_e2e_cleanup_req_t *reqs;
  session_handle_t handles[2];
  u32 i, n_reqs = 0, n_done;

  if (connected_session_index != ~0)
    handles[n_reqs++] = session_make_handle (connected_session_index, connected_session_thread);
  if (accepted_session_index != ~0)
    handles[n_reqs++] = session_make_handle (accepted_session_index, accepted_session_thread);
  if (!n_reqs)
    return 1;

  reqs = clib_mem_alloc (n_reqs * sizeof (*reqs));
  clib_memset (reqs, 0, n_reqs * sizeof (*reqs));
  for (i = 0; i < n_reqs; i++)
    {
      reqs[i].handle = handles[i];
      session_send_rpc_evt_to_thread (session_thread_from_handle (handles[i]),
				      tcp_e2e_session_reset_rpc, &reqs[i]);
    }

  for (i = 0; i < 1000; i++)
    {
      for (n_done = 0; n_done < n_reqs && reqs[n_done].done &&
		       !session_get_from_handle_if_valid (reqs[n_done].handle);
	   n_done++)
	;
      if (n_done == n_reqs)
	{
	  clib_mem_free (reqs);
	  return 1;
	}
      tcp_e2e_pump (vm, 1e-3);
    }

  clib_warning ("session cleanup did not complete (longest pump %.1f ms)", tcp_e2e_pump_max * 1e3);
  for (i = 0; i < n_reqs; i++)
    tcp_e2e_cleanup_dump (&reqs[i]);

  /* An outstanding RPC retains its argument until it completes. */
  for (n_done = 0; n_done < n_reqs && reqs[n_done].done; n_done++)
    ;
  if (n_done == n_reqs)
    clib_mem_free (reqs);
  return 0;
}

/* Drain graph frames before deleting test interfaces. A fixed number of
 * scheduler steps is not sufficient: the process can resume with a newly
 * produced interface-output frame still pending. Require two consecutive idle
 * observations while the worker barrier is held. */
static inline int
tcp_e2e_drain_graph_frames (vlib_main_t *vm)
{
  u32 idle = 0, i, thread_index;

  for (i = 0; i < 1000 && idle < 2; i++)
    {
      tcp_e2e_pump (vm, 1e-3);

      for (thread_index = 0; thread_index < vlib_get_n_threads (); thread_index++)
	if (vec_len (vlib_get_main_by_index (thread_index)->node_main.pending_frames))
	  break;

      idle = thread_index == vlib_get_n_threads () ? idle + 1 : 0;
    }

  return idle == 2;
}

/* Return wait iterations covering at least eight RTOs, with a two-second
 * minimum. The connection RTO is expressed in TCP_TICK units. */
static inline u32
tcp_e2e_rxt_wait_iters (tcp_connection_t *tc, f64 step)
{
  f64 rto_secs = (f64) tc->rto / (f64) THZ;
  f64 budget = clib_max (8.0 * rto_secs, 2.0);
  return (u32) (budget / step) + 1;
}

/* Sum waitclose timeout counters across all TCP workers. TIME_WAIT expiration
 * is excluded because it is part of a normal active close. */
static inline u64
tcp_e2e_teardown_timeouts (void)
{
  tcp_main_t *tm = vnet_get_tcp_main ();
  u64 total = 0;
  u32 i;

  for (i = 0; i < vec_len (tm->wrk); i++)
    {
      tcp_worker_ctx_t *wrk = tcp_get_worker (i);
      total += wrk->stats.to_closewait + wrk->stats.to_closewait2 + wrk->stats.to_finwait1 +
	       wrk->stats.to_finwait2 + wrk->stats.to_lastack + wrk->stats.to_closing;
    }
  return total;
}

/* Returns non-zero after both session cleanup and graph draining complete. */
static inline int tcp_e2e_teardown (vlib_main_t *vm, tcp_e2e_ctx_t *ctx);

/* Adds the TCP-AO keys to the app crypto of the app, and a TCP-AO cfg with the minimum TTL and
 * their indices to the ext configs of sep, which has none of the caller */
static inline int
tcp_e2e_add_ao_cfg (u32 app_index, transport_ao_key_t *keys, u32 n_keys, u8 min_ttl,
		    session_endpoint_cfg_t *sep)
{
  u16 len = sizeof (transport_endpt_tcp_ao_cfg_t) + n_keys * sizeof (u32);
  transport_endpt_ext_cfg_t *ext_cfg;
  u32 key_index;

  ext_cfg = session_endpoint_add_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_TCP_AO, len);
  ext_cfg->tcp_ao.min_ttl = min_ttl;
  for (u32 i = 0; i < n_keys; i++)
    {
      if (app_crypto_add_tcp_ao_key (app_index, keys + i, &key_index))
	return -1;
      clib_memcpy (ext_cfg->tcp_ao.key_indices + i, &key_index, sizeof (u32));
    }
  return 0;
}

/* Bring up client+server apps over loopbacks and connect them. Fills ctx
 * incrementally so a failure can be unwound by tcp_e2e_teardown. Returns 0 on
 * success; on failure logs the failing step and returns non-zero (the caller
 * should still call tcp_e2e_teardown). */
static inline int
tcp_e2e_setup (vlib_main_t *vm, tcp_e2e_ctx_t *ctx, tcp_e2e_params_t *p)
{
  u64 options[APP_OPTIONS_N_OPTIONS];
  u32 rx_fifo = p->rx_fifo_size ? p->rx_fifo_size : (4 << 10);
  u32 tx_fifo = p->tx_fifo_size ? p->tx_fifo_size : (4 << 10);
  transport_connection_t *tc;
  u8 server_protect, client_protect;
  u32 tries;
  int error;

  tcp_e2e_pump_max = 0;
  clib_memset (ctx, 0, sizeof (*ctx));
  ctx->client_index = ctx->server_index = ~0;
  ctx->sw_if_index[0] = ctx->sw_if_index[1] = ~0;
  ctx->listen_handle = SESSION_INVALID_HANDLE;
  ctx->client_vrf = p->client_vrf;
  ctx->server_vrf = p->server_vrf;
  ctx->secret = p->secret;

  session_test_reset_placeholder_state ();

  ctx->intf_addr[0].as_u32 = clib_host_to_net_u32 (p->client_addr);
  if (session_create_lookpback (p->client_vrf, &ctx->sw_if_index[0], &ctx->intf_addr[0]))
    return -1;

  ctx->intf_addr[1].as_u32 = clib_host_to_net_u32 (p->server_addr);
  if (session_create_lookpback (p->server_vrf, &ctx->sw_if_index[1], &ctx->intf_addr[1]))
    return -1;

  /* Without routes, a client-only half-open's syn goes nowhere, so it stays in
   * SYN_SENT while the connecting worker runs */
  if (!p->client_only)
    {
      session_add_del_route_via_lookup_in_table (p->client_vrf, p->server_vrf, &ctx->intf_addr[1],
						 32, 1 /* is_add */);
      session_add_del_route_via_lookup_in_table (p->server_vrf, p->client_vrf, &ctx->intf_addr[0],
						 32, 1 /* is_add */);
      ctx->routes_added = 1;
    }

  ctx->appns_id = format (0, "appns_%s_server", p->name);
  vnet_app_namespace_add_del_args_t ns_args = {
    .ns_id = ctx->appns_id,
    .secret = p->secret,
    .sw_if_index = ctx->sw_if_index[1],
    .is_add = 1,
  };
  error = vnet_app_namespace_add_del (&ns_args);
  if (error)
    {
      clib_warning ("app ns insertion failed: %d", error);
      return -1;
    }
  ctx->ns_added = 1;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_RX_FIFO_SIZE] = rx_fifo;
  options[APP_OPTIONS_TX_FIFO_SIZE] = tx_fifo;

  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "tcp_e2e_%s_client", p->name),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  if (error)
    {
      clib_warning ("client attach failed: %d", error);
      return -1;
    }
  ctx->client_index = attach_args.app_index;

  options[APP_OPTIONS_RX_FIFO_SIZE] = rx_fifo;
  options[APP_OPTIONS_TX_FIFO_SIZE] = tx_fifo;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 32 << 20;

  attach_args.name = format (0, "tcp_e2e_%s_server", p->name);
  attach_args.namespace_id = ctx->appns_id;
  attach_args.options[APP_OPTIONS_NAMESPACE_SECRET] = p->secret;
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  if (error)
    {
      clib_warning ("server attach failed: %d", error);
      return -1;
    }
  ctx->server_index = attach_args.app_index;

  session_endpoint_cfg_t server_sep = SESSION_ENDPOINT_CFG_NULL;
  server_sep.is_ip4 = 1;
  server_sep.port = p->server_port;
  server_sep.ext_cfgs = p->server_ext_cfgs;
  server_sep.dscp = p->server_dscp;
  server_protect = p->n_server_ao_keys || p->server_min_ttl;
  ASSERT (!server_protect || !p->server_ext_cfgs.len);
  if (server_protect && tcp_e2e_add_ao_cfg (ctx->server_index, p->server_ao_keys,
					    p->n_server_ao_keys, p->server_min_ttl, &server_sep))
    {
      session_endpoint_free_ext_cfgs (&server_sep);
      return -1;
    }
  vnet_listen_args_t bind_args = {
    .sep_ext = server_sep,
    .app_index = ctx->server_index,
  };
  error = vnet_listen (&bind_args);
  /* the transport has copies of the keys */
  if (server_protect)
    session_endpoint_free_ext_cfgs (&server_sep);
  if (error)
    {
      clib_warning ("server bind failed: %d", error);
      return -1;
    }
  ctx->listen_handle = bind_args.handle;

  session_endpoint_cfg_t client_sep = SESSION_ENDPOINT_CFG_NULL;
  client_sep.is_ip4 = 1;
  client_sep.ip.ip4.as_u32 = ctx->intf_addr[1].as_u32;
  client_sep.port = p->server_port;
  client_sep.peer.is_ip4 = 1;
  client_sep.peer.ip.ip4.as_u32 = ctx->intf_addr[0].as_u32;
  client_sep.peer.port = p->client_port;
  client_sep.transport_proto = TRANSPORT_PROTO_TCP;
  client_sep.ext_cfgs = p->client_ext_cfgs;
  client_sep.dscp = p->client_dscp;
  client_protect = p->n_client_ao_keys || p->client_min_ttl;
  ASSERT (!client_protect || !p->client_ext_cfgs.len);
  if (client_protect && tcp_e2e_add_ao_cfg (ctx->client_index, p->client_ao_keys,
					    p->n_client_ao_keys, p->client_min_ttl, &client_sep))
    {
      session_endpoint_free_ext_cfgs (&client_sep);
      return -1;
    }

  vnet_connect_args_t connect_args = {
    .sep_ext = client_sep,
    .app_index = ctx->client_index,
  };
  error = tcp_e2e_connect (vm, &connect_args);
  /* the connect ran, the transport has copies of the keys */
  if (client_protect)
    session_endpoint_free_ext_cfgs (&client_sep);
  if (error)
    {
      clib_warning ("connect failed: %d", error);
      return -1;
    }

  if (p->no_wait)
    return 0;

  if (p->client_only)
    {
      session_t *ho;

      tcp_e2e_wait_pools (vm);
      ho = session_get_from_handle (connect_args.sh);
      ctx->client_s = ho;
      ctx->client_tc =
	(tcp_connection_t *) transport_get_half_open (TRANSPORT_PROTO_TCP, ho->connection_index);
      return ctx->client_tc ? 0 : -1;
    }

  tries = 0;
  while (connected_session_index == ~0 && ++tries < 100)
    tcp_e2e_pump (vm, 10e-3);
  while (accepted_session_index == ~0 && ++tries < 100)
    tcp_e2e_pump (vm, 10e-3);

  if (connected_session_index == ~0 || accepted_session_index == ~0)
    {
      clib_warning ("client/server session did not come up");
      return -1;
    }

  tcp_e2e_wait_pools (vm);
  ctx->client_s = session_get (connected_session_index, connected_session_thread);
  tc = session_get_transport (ctx->client_s);
  if (!tc)
    {
      clib_warning ("client transport missing");
      return -1;
    }
  ctx->client_tc = (tcp_connection_t *) tc;
  return 0;
}

static inline int
tcp_e2e_teardown (vlib_main_t *vm, tcp_e2e_ctx_t *ctx)
{
  int success = 0;

  if (!tcp_e2e_cleanup_sessions (vm))
    {
      clib_warning ("preserving test apps and loopbacks with pending cleanup");
      goto done;
    }

  if (ctx->listen_handle != SESSION_INVALID_HANDLE)
    {
      vnet_unlisten_args_t ua = {
	.handle = ctx->listen_handle,
	.app_index = ctx->server_index,
      };
      (void) vnet_unlisten (&ua);
    }

  if (ctx->server_index != ~0)
    {
      vnet_app_detach_args_t da = { .app_index = ctx->server_index, .api_client_index = ~0 };
      vnet_application_detach (&da);
    }
  if (ctx->client_index != ~0)
    {
      vnet_app_detach_args_t da = { .app_index = ctx->client_index, .api_client_index = ~0 };
      vnet_application_detach (&da);
    }

  if (ctx->ns_added)
    {
      vnet_app_namespace_add_del_args_t ns_args = {
	.ns_id = ctx->appns_id,
	.secret = ctx->secret,
	.sw_if_index = ctx->sw_if_index[1],
	.is_add = 0,
      };
      (void) vnet_app_namespace_add_del (&ns_args);
    }

  vlib_process_suspend (vm, 10e-3);

  if (ctx->routes_added)
    {
      session_add_del_route_via_lookup_in_table (ctx->client_vrf, ctx->server_vrf,
						 &ctx->intf_addr[1], 32, 0 /* is_add */);
      session_add_del_route_via_lookup_in_table (ctx->server_vrf, ctx->client_vrf,
						 &ctx->intf_addr[0], 32, 0 /* is_add */);
    }

  /* Remove interface addresses and stop the loopbacks before draining. */
  for (int i = 0; i < 2; i++)
    {
      if (ctx->sw_if_index[i] == ~0)
	continue;
      (void) ip4_add_del_interface_address (vm, ctx->sw_if_index[i], &ctx->intf_addr[i], 24,
					    1 /* is_del */);
      vnet_error_report (vnet_sw_interface_set_flags (vnet_get_main (), ctx->sw_if_index[i], 0));
    }

  if (!tcp_e2e_drain_graph_frames (vm))
    {
      clib_warning ("graph frames did not quiesce; preserving test loopbacks");
      goto done;
    }

  for (int i = 0; i < 2; i++)
    {
      if (ctx->sw_if_index[i] == ~0)
	continue;
      (void) vnet_delete_loopback_interface (ctx->sw_if_index[i]);
    }
  success = 1;

done:
  vec_free (ctx->appns_id);
  return success;
}

#endif /* SRC_PLUGINS_UNITTEST_TCP_TCP_E2E_HELPERS_H_ */
