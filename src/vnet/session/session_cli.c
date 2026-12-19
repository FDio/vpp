/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017-2019 Cisco and/or its affiliates.
 */

#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vnet/plugin/plugin.h>

u8 *
format_session_fifos (u8 *s, va_list *args)
{
  session_t *ss = va_arg (*args, session_t *);
  int verbose = va_arg (*args, int);
  session_event_t _e, *e = &_e;
  u32 sm_index, seg_index;
  u8 found;

  if (!ss->rx_fifo || !ss->tx_fifo)
    return s;

  s = format (s, " Rx fifo: %U", format_svm_fifo, ss->rx_fifo, verbose);
  if (verbose > 2 && ss->rx_fifo->signals->has_event)
    {
      found = session_node_lookup_fifo_event (ss->rx_fifo, e);
      s =
	format (s, " session node event: %s\n", found ? "found" : "not found");
    }
  s = format (s, " Tx fifo: %U", format_svm_fifo, ss->tx_fifo, verbose);
  if (verbose > 2 && ss->tx_fifo->signals->has_event)
    {
      found = session_node_lookup_fifo_event (ss->tx_fifo, e);
      s =
	format (s, " session node event: %s\n", found ? "found" : "not found");
    }
  /* Both fifos come from the same segment */
  segment_manager_parse_segment_handle (ss->rx_fifo->segment_handle, &sm_index, &seg_index);
  s = format (s, " fifo segment: sm-index: %u segment-index: %u\n", sm_index, seg_index);
  return s;
}

const char *session_state_str[] = {
#define _(sym, str) str,
  foreach_session_state
#undef _
};

u8 *
format_session_state (u8 *s, va_list *args)
{
  session_t *ss = va_arg (*args, session_t *);

  if (ss->session_state < SESSION_N_STATES)
    s = format (s, "%s", session_state_str[ss->session_state]);
  else
    s = format (s, "UNKNOWN STATE (%d)", ss->session_state);

  return s;
}

const char *session_flags_str[] = {
#define _(sym, str) str,
  foreach_session_flag
#undef _
};

u8 *
format_session_flags (u8 *s, va_list *args)
{
  session_t *ss = va_arg (*args, session_t *);
  int i, last = -1;

  for (i = 0; i < SESSION_N_FLAGS; i++)
    if (ss->flags & (1 << i))
      last = i;

  for (i = 0; i < last; i++)
    {
      if (ss->flags & (1 << i))
	s = format (s, "%s, ", session_flags_str[i]);
    }
  if (last >= 0)
    s = format (s, "%s", session_flags_str[last]);

  return s;
}

/* Whether an event queued for an app worker on the session's thread is for the session */
static u8
session_app_evt_is_for_session (session_event_t *evt, session_t *ss)
{
  switch (evt->event_type)
    {
    case SESSION_IO_EVT_RX:
    case SESSION_IO_EVT_TX:
    case SESSION_CTRL_EVT_ACCEPTED:
    case SESSION_CTRL_EVT_DISCONNECTED:
    case SESSION_CTRL_EVT_RESET:
    case SESSION_CTRL_EVT_MIGRATED:
    case SESSION_CTRL_EVT_TRANSPORT_CLOSED:
    case SESSION_CTRL_EVT_CLEANUP:
    case SESSION_CTRL_EVT_HALF_CLEANUP:
      return evt->session_index == ss->session_index;
    case SESSION_CTRL_EVT_CONNECTED:
      /* Failed connects have no session */
      return !(evt->as_u64[1] & 0xffffffff) && evt->session_index == ss->session_index;
    case SESSION_IO_EVT_BUILTIN_RX:
    case SESSION_IO_EVT_TX_MAIN:
    case SESSION_CTRL_EVT_BOUND:
    case SESSION_CTRL_EVT_UNLISTEN_REPLY:
      return evt->session_handle == ss->handle;
    default:
      return 0;
    }
}

static u8 *
format_session_app_wrk_evts (u8 *s, va_list *args)
{
  session_t *ss = va_arg (*args, session_t *);
  app_worker_t *app_wrk = va_arg (*args, app_worker_t *);
  u32 n_evts = 0, n_session_evts = 0;
  session_event_t *evt;

  clib_fifo_foreach (evt, app_wrk->wrk_evts[ss->thread_index], ({
		       n_evts += 1;
		       n_session_evts += session_app_evt_is_for_session (evt, ss);
		     }));

  s = format (
    s, " app-wrk: pending-evts: %u session-evts: %u mq-congested: %u wrk-mq-congested: %u", n_evts,
    n_session_evts, app_wrk->mq_congested, app_wrk->wrk_mq_congested[ss->thread_index]);
  if (app_wrk->event_queue)
    s = format (s, " mq:%U", format_svm_msg_q, app_wrk->event_queue);

  return format (s, "\n");
}

static u8 *
format_session_meta (u8 *s, va_list *args)
{
  session_t *ss = va_arg (*args, session_t *);
  int level = va_arg (*args, int);
  u32 thread_index, session_index;
  app_worker_t *app_wrk;
  application_t *app;

  s = format (s, " session: state: %U opaque: 0x%x flags: %U\n", format_session_state, ss,
	      ss->opaque, format_session_flags, ss);

  app_wrk = app_worker_get_if_valid (ss->app_wrk_index);
  app = app_wrk ? application_get_if_valid (app_wrk->app_index) : 0;
  if (app)
    s = format (s, " app: %v app-index: %u wrk: %u wrk-index: %u", app->name, app->app_index,
		app_wrk->wrk_map_index, app_wrk->wrk_index);
  else
    s = format (s, " app: none wrk-index: %d", ss->app_wrk_index);

  /* listener_handle shares its storage with ho_index and listener_gen */
  if (ss->session_state == SESSION_STATE_LISTENING)
    {
      if (ss->al_index != APP_INVALID_INDEX)
	s = format (s, " app-listener: %u", ss->al_index);
    }
  else if (ss->flags & SESSION_F_HALF_OPEN)
    s = format (s, " ho-index: %u", ss->ho_index);
  else if (ss->listener_handle != SESSION_INVALID_HANDLE)
    {
      /* Streams, e.g., quic or http/3, are accepted on their parent connection's session */
      session_parse_handle (ss->listener_handle, &session_index, &thread_index);
      s = format (s, " %s: [%u:%u]", (ss->flags & SESSION_F_STREAM) ? "parent" : "listener",
		  thread_index, session_index);
    }
  s = format (s, "\n");

  /* Events not yet delivered to the app, e.g., because its mq is congested */
  if (level > 2 && app)
    s = format (s, "%U", format_session_app_wrk_evts, ss, app_wrk);

  return s;
}

static session_fmt_req_t
session_fmt_req_normalize (session_fmt_req_t fmt)
{
  if (!(fmt.as_u32 & SESSION_FMT_REQ_F_MASK))
    {
      fmt.conn_id = 1;
      if (fmt.level >= 1)
	fmt.transport_state = 1;
      if (fmt.level == 1)
	fmt.rx_tx = 1;
      if (fmt.level >= 2)
	{
	  fmt.transport_detail = 1;
	  fmt.session_detail = 1;
	}
    }

  if (fmt.transport_detail)
    {
      fmt.conn_id = 1;
      fmt.transport_state = 1;
    }

  return fmt;
}

static u8 *
format_session_io (u8 *s, session_t *ss)
{
  u32 rxf, txf;

  rxf = ss->rx_fifo ? svm_fifo_max_dequeue (ss->rx_fifo) : 0;
  txf = ss->tx_fifo ? svm_fifo_max_dequeue (ss->tx_fifo) : 0;

  return format (s, "%-10u%-10u", rxf, txf);
}

static u8 *
format_session_transport (u8 *s, session_t *ss, u32 tp, session_fmt_req_t fmt,
			  format_function_t *transport_formatter)
{
  u32 conn_id_indent = fmt.conn_id_indent * 2;
  u32 conn_id_width;
  uword wants_state, wants_io, use_cols;

  if (fmt.transport_detail && !fmt.rx_tx)
    return format (s, "%U", transport_formatter, tp, ss->connection_index, ss->thread_index,
		   TRANSPORT_FMT_REQ_F_CONN_ID | TRANSPORT_FMT_REQ_F_STATE |
		     TRANSPORT_FMT_REQ_F_DETAIL);

  wants_state = fmt.transport_state;
  wants_io = fmt.rx_tx;
  use_cols = wants_state || wants_io;
  conn_id_width =
    (conn_id_indent < SESSION_CLI_ID_WIDTH) ? SESSION_CLI_ID_WIDTH - conn_id_indent : 0;

  if (fmt.conn_id)
    {
      if (conn_id_indent)
	s = format (s, "%U", format_white_space, conn_id_indent);

      if (use_cols)
	s = format (s, "%-*U", (int) conn_id_width, transport_formatter, tp, ss->connection_index,
		    ss->thread_index, TRANSPORT_FMT_REQ_F_CONN_ID);
      else
	s = format (s, "%U", transport_formatter, tp, ss->connection_index, ss->thread_index,
		    TRANSPORT_FMT_REQ_F_CONN_ID);
    }

  if (wants_state)
    {
      s = format (s, "%-" SESSION_CLI_STATE_LEN "U", transport_formatter, tp, ss->connection_index,
		  ss->thread_index, TRANSPORT_FMT_REQ_F_STATE);
    }

  if (wants_io)
    s = format_session_io (s, ss);

  if (fmt.transport_detail)
    s = format (s, "%U", transport_formatter, tp, ss->connection_index, ss->thread_index,
		TRANSPORT_FMT_REQ_F_DETAIL);

  return s;
}

/*
 * Format a session according to the session format request.
 */
u8 *
format_session (u8 *s, va_list *args)
{
  session_t *ss = va_arg (*args, session_t *);
  session_fmt_req_t fmt = { .as_u32 = va_arg (*args, int) };
  u32 tp = session_get_transport_proto (ss);
  format_function_t *transport_formatter = 0;
  u8 print_fifos = 0, print_session_meta = 0;

  fmt = session_fmt_req_normalize (fmt);

  /* Transport is gone, but the session waits for its app to close it */
  if (ss->session_state >= SESSION_STATE_TRANSPORT_DELETED)
    {
      s = format (s, "[%u:%u] %U", ss->thread_index, ss->session_index, format_session_state, ss);
      if (fmt.session_detail)
	s = format (s, "\n%U%U", format_session_fifos, ss, fmt.level, format_session_meta, ss,
		    fmt.level);
      return s;
    }

  if (PREDICT_TRUE (ss->session_state >= SESSION_STATE_ACCEPTING ||
		    ss->session_state == SESSION_STATE_CREATED))
    {
      transport_formatter = format_transport_connection;
      print_fifos = fmt.session_detail && ss->rx_fifo && ss->tx_fifo;
      print_session_meta = fmt.session_detail;
    }
  else if (ss->session_state == SESSION_STATE_LISTENING)
    {
      transport_formatter = format_transport_listen_connection;
      print_fifos = fmt.session_detail && ss->rx_fifo && ss->tx_fifo;
      print_session_meta = fmt.session_detail;
    }
  else if (ss->session_state == SESSION_STATE_CONNECTING)
    {
      /* Transports for migrating ho sessions might've been cleaned up already */
      if ((ss->flags & SESSION_F_IS_MIGRATING) && (ss->flags & SESSION_F_HALF_OPEN))
	return s;
      transport_formatter =
	((ss->flags & SESSION_F_HALF_OPEN) ? format_transport_half_open_connection :
					     format_transport_connection);
      print_fifos = fmt.session_detail && ss->rx_fifo && ss->tx_fifo;
      print_session_meta = fmt.session_detail;
    }
  else
    clib_warning ("Session in state: %d!", ss->session_state);

  if (!transport_formatter)
    return s;

  s = format_session_transport (s, ss, tp, fmt, transport_formatter);

  if (print_fifos)
    s = format (s, fmt.transport_detail ? "%U" : "\n%U", format_session_fifos, ss, fmt.level);
  if (print_session_meta)
    s = format (s, "%U", format_session_meta, ss, fmt.level);

  return s;
}

uword
unformat_stream_session_id (unformat_input_t *input, va_list *args)
{
  u8 *proto = va_arg (*args, u8 *);
  u32 *fib_index = va_arg (*args, u32 *);
  ip46_address_t *lcl = va_arg (*args, ip46_address_t *);
  ip46_address_t *rmt = va_arg (*args, ip46_address_t *);
  u32 *lcl_port = va_arg (*args, u32 *);
  u32 *rmt_port = va_arg (*args, u32 *);
  u8 *is_ip4 = va_arg (*args, u8 *);
  u8 tuple_is_set = 0;
  u32 vrf = ~0;

  clib_memset (lcl, 0, sizeof (*lcl));
  clib_memset (rmt, 0, sizeof (*rmt));

  if (unformat (input, "tcp"))
    {
      *proto = TRANSPORT_PROTO_TCP;
    }
  else if (unformat (input, "udp"))
    {
      *proto = TRANSPORT_PROTO_UDP;
    }
  else
    return 0;

  if (unformat (input, "vrf %u", &vrf))
    ;

  if (unformat (input, "%U:%d->%U:%d", unformat_ip4_address, &lcl->ip4,
		lcl_port, unformat_ip4_address, &rmt->ip4, rmt_port))
    {
      *is_ip4 = 1;
      tuple_is_set = 1;
    }
  else if (unformat (input, "%U:%d->%U:%d", unformat_ip6_address, &lcl->ip6,
		     lcl_port, unformat_ip6_address, &rmt->ip6, rmt_port))
    {
      *is_ip4 = 0;
      tuple_is_set = 1;
    }

  if (vrf != ~0)
    {
      fib_protocol_t fib_proto;
      fib_proto = *is_ip4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;
      *fib_index = fib_table_find (fib_proto, vrf);
    }

  return tuple_is_set;
}

uword
unformat_session_state (unformat_input_t *input, va_list *args)
{
  session_state_t *state = va_arg (*args, session_state_t *);
  int rv = 0;

#define _(sym, str)                                                           \
  if (unformat (input, str))                                                  \
    {                                                                         \
      *state = SESSION_STATE_##sym;                                           \
      rv = 1;                                                                 \
      goto done;                                                              \
    }
  foreach_session_state
#undef _
    done:;

  return rv;
}

static uword
unformat_ip_port (unformat_input_t *input, va_list *args)
{
  ip46_address_t *ip = va_arg (*args, ip46_address_t *);
  u16 *port = va_arg (*args, u16 *);
  u32 p;

  if (unformat (input, "%U:%d", unformat_ip46_address, ip, IP46_TYPE_ANY, &p))
    *port = p;
  else if (unformat (input, "%U", unformat_ip46_address, ip, IP46_TYPE_ANY))
    {
      *port = 0;
    }
  else
    {
      return 0;
    }

  return 1;
}

uword
unformat_session (unformat_input_t *input, va_list *args)
{
  session_t **result = va_arg (*args, session_t **);
  u32 lcl_port = 0, rmt_port = 0, fib_index = 0;
  ip46_address_t lcl, rmt;
  session_t *s;
  u8 proto = ~0;
  u8 is_ip4 = 0;

  if (!unformat (input, "%U", unformat_stream_session_id, &proto, &fib_index,
		 &lcl, &rmt, &lcl_port, &rmt_port, &is_ip4))
    return 0;

  if (is_ip4)
    s = session_lookup_safe4 (fib_index, &lcl.ip4, &rmt.ip4, clib_host_to_net_u16 (lcl_port),
			      clib_host_to_net_u16 (rmt_port), proto, NULL);
  else
    s = session_lookup_safe6 (fib_index, &lcl.ip6, &rmt.ip6, clib_host_to_net_u16 (lcl_port),
			      clib_host_to_net_u16 (rmt_port), proto, NULL);
  if (s)
    {
      *result = s;
      return 1;
    }
  return 0;
}

uword
unformat_transport_connection (unformat_input_t *input, va_list *args)
{
  transport_connection_t **result = va_arg (*args, transport_connection_t **);
  u32 suggested_proto = va_arg (*args, u32);
  transport_connection_t *tc;
  u8 proto = ~0;
  ip46_address_t lcl, rmt;
  u32 lcl_port = 0, rmt_port = 0, fib_index = 0;
  u8 is_ip4 = 0;

  if (!unformat (input, "%U", unformat_stream_session_id, &proto, &fib_index, &lcl, &rmt, &lcl_port,
		 &rmt_port, &is_ip4))
    return 0;

  proto = (proto == (u8) ~0) ? suggested_proto : proto;
  if (proto == (u8) ~0)
    return 0;
  if (is_ip4)
    tc = session_lookup_connection4 (fib_index, &lcl.ip4, &rmt.ip4,
				     clib_host_to_net_u16 (lcl_port),
				     clib_host_to_net_u16 (rmt_port), proto);
  else
    tc = session_lookup_connection6 (fib_index, &lcl.ip6, &rmt.ip6,
				     clib_host_to_net_u16 (lcl_port),
				     clib_host_to_net_u16 (rmt_port), proto);

  if (tc)
    {
      *result = tc;
      return 1;
    }
  return 0;
}

static void
session_cli_show_all_sessions (vlib_main_t *vm, int verbose)
{
  session_main_t *smm = &session_main;
  u32 n_closed, thread_index;
  session_t *pool, *s;

  for (thread_index = 0; thread_index < vec_len (smm->wrk); thread_index++)
    {
      pool = smm->wrk[thread_index].sessions;

      if (!pool_elts (pool))
	{
	  vlib_cli_output (vm, "Thread %d: no sessions", thread_index);
	  continue;
	}

      if (!verbose)
	{
	  vlib_cli_output (vm, "Thread %d: %wd sessions", thread_index, pool_elts (pool));
	  continue;
	}

      if (pool_elts (pool) > 50)
	{
	  vlib_cli_output (vm,
			   "Thread %u: %wd sessions. Verbose output "
			   "suppressed. For more details use filters.",
			   thread_index, pool_elts (pool));
	  continue;
	}

      if (verbose == 1)
	vlib_cli_output (
	  vm,
	  "%s%-" SESSION_CLI_ID_LEN "s%-" SESSION_CLI_STATE_LEN "s%-10s%-10s",
	  thread_index ? "\n" : "", "Connection", "State", "Rx-f", "Tx-f");

      n_closed = 0;

      pool_foreach (s, pool)
	{
	  if (s->session_state >= SESSION_STATE_TRANSPORT_DELETED)
	    {
	      n_closed += 1;
	      continue;
	    }
	  vlib_cli_output (vm, "%U", format_session, s, verbose);
	}

      if (!n_closed)
	vlib_cli_output (vm, "Thread %d: active sessions %wu", thread_index,
			 pool_elts (pool) - n_closed);
      else
	vlib_cli_output (vm, "Thread %d: active sessions %wu closed %u", thread_index,
			 pool_elts (pool) - n_closed, n_closed);
    }
}

typedef enum
{
  SESSION_CLI_FILTER_FORCE_PRINT = 1 << 0,
} session_cli_filter_flags_t;

typedef enum
{
  SESSION_CLI_FILTER_ENDPT_LOCAL = 1 << 0,
  SESSION_CLI_FILTER_ENDPT_REMOTE = 1 << 1,
} session_cli_endpt_flags_t;

typedef struct session_cli_filter_
{
  session_cli_filter_flags_t flags;
  struct
  {
    u32 start;
    u32 end;
  } range;
  transport_endpoint_t endpt;
  session_cli_endpt_flags_t endpt_flags;
  session_state_t *states;
  transport_proto_t transport_proto;
  clib_thread_index_t thread_index;
  u32 verbose;
} session_cli_filter_t;

static int
session_cli_filter_check (session_t *s, session_cli_filter_t *sf)
{
  transport_connection_t *tc;

  if (sf->states)
    {
      session_state_t *state;
      vec_foreach (state, sf->states)
	if (s->session_state == *state)
	  goto check_transport;
      return 0;
    }

check_transport:

  if (sf->transport_proto != TRANSPORT_PROTO_INVALID &&
      session_get_transport_proto (s) != sf->transport_proto)
    return 0;

  /* No explicit ip:port match requested */
  if (!sf->endpt_flags)
    return 1;

  if (s->session_state >= SESSION_STATE_TRANSPORT_DELETED)
    return 0;

  tc = session_get_transport (s);
  if (sf->endpt_flags & SESSION_CLI_FILTER_ENDPT_LOCAL)
    {
      if (!ip46_address_cmp (&sf->endpt.ip, &tc->lcl_ip) &&
	  (sf->endpt.port == 0 ||
	   sf->endpt.port == clib_net_to_host_u16 (tc->lcl_port)))
	return 1;
    }
  if (sf->endpt_flags & SESSION_CLI_FILTER_ENDPT_REMOTE)
    {
      if (!ip46_address_cmp (&sf->endpt.ip, &tc->rmt_ip) &&
	  (sf->endpt.port == 0 ||
	   sf->endpt.port == clib_net_to_host_u16 (tc->rmt_port)))
	return 1;
    }
  return 0;
}

typedef struct session_tree_node_
{
  u32 session_index;
  u32 *children;
  u32 depth;
} session_tree_node_t;

typedef struct session_tree_
{
  session_tree_node_t *nodes;
  u32 *roots;
  uword *session_index_to_node;
} session_tree_t;

static void
session_tree_insert_node (session_tree_t *st, u32 parent_index,
			  u32 session_index)
{
  session_tree_node_t *node, *parent;
  u32 node_index;

  if (hash_get (st->session_index_to_node, session_index))
    return;

  pool_get_zero (st->nodes, node);
  node->session_index = session_index;
  node_index = node - st->nodes;
  hash_set (st->session_index_to_node, session_index, node_index);

  if (parent_index == SESSION_INVALID_INDEX)
    vec_add1 (st->roots, node_index);
  else
    {
      uword *pip = hash_get (st->session_index_to_node, parent_index);
      if (!pip)
	return;

      parent = pool_elt_at_index (st->nodes, *pip);
      node->depth = parent->depth + 1;
      vec_add1 (parent->children, node_index);
    }
}

static void
session_tree_insert_session (session_tree_t *st, session_t *s)
{
  transport_endpt_attr_t attr = { .type =
				    TRANSPORT_ENDPT_ATTR_NEXT_TRANSPORT };
  session_handle_t parent_sh = SESSION_INVALID_HANDLE;
  u32 parent_index;

  if (!session_transport_attribute (s, 1 /* is_get */, &attr))
    parent_sh = attr.next_transport;

  parent_index = session_index_from_handle (parent_sh);

  /* parent not yet part of tree */
  if (parent_sh != SESSION_INVALID_HANDLE && !(hash_get (st->session_index_to_node, parent_index)))
    {
      session_t *parent_s = session_get_from_handle_if_valid (parent_sh);
      if (!parent_s)
	{
	  /* add as root session */
	  session_tree_insert_node (st, SESSION_INVALID_INDEX, s->session_index);
	  return;
	}
      session_tree_insert_session (st, parent_s);
    }

  session_tree_insert_node (st, parent_index, s->session_index);
}

static void
session_tree_reset (session_tree_t *st)
{
  session_tree_node_t *node;

  pool_foreach (node, st->nodes)
    vec_free (node->children);

  pool_free (st->nodes);
  vec_free (st->roots);
  hash_free (st->session_index_to_node);
}

static void
session_cli_show_session_tree (vlib_main_t *vm, u8 force_print)
{
  session_main_t *smm = &session_main;
  const u32 tree_print_limit = 50;
  session_worker_t *wrk;
  session_t *s;
  u32 thread_index, *node_index;
  session_tree_t _st = {}, *st = &_st;

  for (thread_index = 0; thread_index < vec_len (smm->wrk); thread_index++)
    {
      wrk = session_main_get_worker (thread_index);

      vlib_cli_output (vm, "Thread %d: %wu sessions", thread_index, pool_elts (wrk->sessions));

      if (pool_elts (wrk->sessions) > tree_print_limit && !force_print)
	{
	  vlib_cli_output (vm, "output suppressed due to number of sessions");
	  continue;
	}

      /*
       * build bottom up session tree/forest, i.e., network towards
       * applications
       */
      pool_foreach (s, wrk->sessions)
	{
	  if (s->session_state >= SESSION_STATE_TRANSPORT_DELETED ||
	      s->session_state <= SESSION_STATE_CREATED)
	    continue;
	  session_tree_insert_session (st, s);
	}

      u32 *node_stack = 0;

      /* DFT print of tree */
      vec_foreach (node_index, st->roots)
	{
	  vec_add1 (node_stack, *node_index);

	  while (vec_len (node_stack))
	    {
	      session_tree_node_t *node =
		pool_elt_at_index (st->nodes, vec_pop (node_stack));
	      session_t *s = session_get (node->session_index, thread_index);
	      u32 *child_index;
	      session_fmt_req_t fmt = { .level = 1 };

	      fmt.conn_id_indent = clib_min (node->depth, SESSION_FMT_REQ_CONN_ID_INDENT_MAX);
	      vlib_cli_output (vm, "%U", format_session, s, fmt.as_u32);

	      vec_foreach (child_index, node->children)
		vec_add1 (node_stack, *child_index);
	    }
	}
      session_tree_reset (st);
    }
}

static void
session_cli_show_session_filter (vlib_main_t *vm, session_cli_filter_t *sf)
{
  u8 output_suppressed = 0;
  session_worker_t *wrk;
  session_t *pool, *s;
  u32 count = 0, max_index;
  int i;

  if (sf->range.end < sf->range.start)
    {
      vlib_cli_output (vm, "invalid range start: %u end: %u", sf->range.start,
		       sf->range.end);
      return;
    }

  wrk = session_main_get_worker_if_valid (sf->thread_index);
  if (!wrk)
    {
      vlib_cli_output (vm, "invalid thread index %u", sf->thread_index);
      return;
    }

  pool = wrk->sessions;

  if (sf->transport_proto == TRANSPORT_PROTO_INVALID && sf->states == 0 &&
      !sf->verbose && (sf->range.start == 0 && sf->range.end == ~0))
    {
      vlib_cli_output (vm, "Thread %d: %wu sessions", sf->thread_index, pool_elts (pool));
      return;
    }

  max_index = pool_len (pool) ? pool_len (pool) - 1 : 0;
  for (i = sf->range.start; i <= clib_min (sf->range.end, max_index); i++)
    {
      if (pool_is_free_index (pool, i))
	continue;

      s = pool_elt_at_index (pool, i);

      if (!session_cli_filter_check (s, sf))
	continue;

      count += 1;
      if (sf->verbose)
	{
	  if (!(sf->flags & SESSION_CLI_FILTER_FORCE_PRINT) &&
	      (count > 50 || (sf->verbose > 1 && count > 10)))
	    {
	      output_suppressed = 1;
	      continue;
	    }
	  /* supress printing of transport deleted sessions, unless their state was asked for */
	  if (s->session_state >= SESSION_STATE_TRANSPORT_DELETED && !sf->states)
	    continue;
	  vlib_cli_output (vm, "%U", format_session, s, sf->verbose);
	}
    }

  if (!output_suppressed)
    vlib_cli_output (vm, "Thread %d: %u sessions matched filter",
		     sf->thread_index, count);
  else
    vlib_cli_output (vm,
		     "Thread %d: %u sessions matched filter. Not all"
		     " shown. Use finer grained filter.",
		     sf->thread_index, count);
}

void
session_cli_show_events_thread (vlib_main_t *vm,
				clib_thread_index_t thread_index)
{
  session_worker_t *wrk;

  wrk = session_main_get_worker_if_valid (thread_index);
  if (!wrk)
    {
      vlib_cli_output (vm, "invalid thread index %u", thread_index);
      return;
    }

  vlib_cli_output (vm, "Thread %d:\n", thread_index);
  vlib_cli_output (vm, " evt elements alloc: %wu", clib_llist_elts (wrk->event_elts));
  vlib_cli_output (vm, " ctrl evt elt data alloc: %wd", clib_llist_elts (wrk->ctrl_evts_data));
}

static void
session_cli_show_events (vlib_main_t *vm, clib_thread_index_t thread_index)
{
  session_main_t *smm = &session_main;
  if (!thread_index)
    {
      session_cli_show_events_thread (vm, thread_index);
      return;
    }

  for (thread_index = 0; thread_index < vec_len (smm->wrk); thread_index++)
    session_cli_show_events_thread (vm, thread_index);
}

static void
session_cli_print_session_states (vlib_main_t *vm)
{
#define _(sym, str) vlib_cli_output (vm, str);
  foreach_session_state
#undef _
}

static u8 *
format_rt_backend (u8 *s, va_list *args)
{
  u32 i = va_arg (*args, u32);
  u8 *t = 0;

  switch (i)
    {
#define _(v, s)                                                               \
  case RT_BACKEND_ENGINE_##v:                                                 \
    t = (u8 *) s;                                                             \
    break;
      foreach_rt_engine
#undef _
	default : return format (s, "unknown");
    }
  return format (s, "%s", t);
}

static clib_error_t *
show_session_command_fn (vlib_main_t *vm, unformat_input_t *input,
			 vlib_cli_command_t *cmd)
{
  u8 one_session = 0, do_listeners = 0, do_elog = 0, do_filter = 0;
  u32 track_index, thread_index = 0, session_index, filter_thread;
  transport_proto_t transport_proto = TRANSPORT_PROTO_INVALID;
  session_state_t state = SESSION_N_STATES;
  session_main_t *smm = &session_main;
  u8 do_tree = 0, do_events = 0;
  clib_error_t *error = 0;
  app_worker_t *app_wrk;
  u32 transport_index;
  const u8 *app_name;
  int verbose = 0;
  session_t *s;
  session_cli_filter_t sf = {
    .transport_proto = TRANSPORT_PROTO_INVALID,
    .range = { 0, ~0 },
  };

  session_cli_return_if_not_enabled ();

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      /*
       * helpers
       */
      if (unformat (input, "protos"))
	{
	  vlib_cli_output (vm, "%U", format_transport_protos);
	  goto done;
	}
      else if (unformat (input, "transport"))
	{
	  vlib_cli_output (vm, "%U", format_transport_state);
	  goto done;
	}
      else if (unformat (input, "rt-backend"))
	{
	  vlib_cli_output (vm, "%U", format_rt_backend, smm->rt_engine_type);
	  goto done;
	}
      else if (unformat (input, "states"))
	{
	  session_cli_print_session_states (vm);
	  goto done;
	}
      else if (unformat (input, "verbose %d", &verbose))
	;
      else if (unformat (input, "verbose"))
	verbose = 1;
      /*
       * session tree
       */
      else if (unformat (input, "tree"))
	{
	  do_tree = 1;
	}
      /*
       * listeners
       */
      else if (unformat (input, "listeners %U", unformat_transport_proto,
			 &transport_proto))
	do_listeners = 1;
      /*
       * session events
       */
      else if (unformat (input, "events"))
	do_events = 1;
      /*
       * single session filter
       */
      else if (unformat (input, "%U", unformat_session, &s))
	{
	  one_session = 1;
	}
      else if (unformat (input, "thread %u index %u", &thread_index,
			 &session_index))
	{
	  s = session_get_if_valid (session_index, thread_index);
	  if (!s)
	    {
	      vlib_cli_output (vm, "session is not allocated");
	      goto done;
	    }
	  one_session = 1;
	}
      else if (unformat (input, "thread %u proto %U index %u", &thread_index,
			 unformat_transport_proto, &transport_proto,
			 &transport_index))
	{
	  transport_connection_t *tc;
	  tc = transport_get_connection (transport_proto, transport_index,
					 thread_index);
	  if (!tc)
	    {
	      vlib_cli_output (vm,
			       "transport connection %u thread %u is not"
			       " allocated",
			       transport_index, thread_index);
	      goto done;
	    }
	  s = session_get_if_valid (tc->s_index, thread_index);
	  if (!s)
	    {
	      vlib_cli_output (vm,
			       "session for transport connection %u "
			       "thread %u does not exist",
			       transport_index, thread_index);
	      goto done;
	    }
	  one_session = 1;
	}
      else if (unformat (input, "elog"))
	do_elog = 1;
      /*
       * session filter
       */
      else if (unformat (input, "thread %u", &filter_thread))
	{
	  sf.thread_index = filter_thread;
	  do_filter = 1;
	}
      else if (unformat (input, "state %U", unformat_session_state, &state))
	{
	  vec_add1 (sf.states, state);
	  do_filter = 1;
	}
      else if (unformat (input, "proto %U", unformat_transport_proto,
			 &sf.transport_proto))
	do_filter = 1;
      else if (unformat (input, "range %u %u", &sf.range.start, &sf.range.end))
	do_filter = 1;
      else if (unformat (input, "range %u", &sf.range.start))
	{
	  sf.range.end = sf.range.start + 50;
	  do_filter = 1;
	}
      else if (unformat (input, "lcl %U", unformat_ip_port, &sf.endpt.ip,
			 &sf.endpt.port))
	{
	  sf.endpt_flags |= SESSION_CLI_FILTER_ENDPT_LOCAL;
	  do_filter = 1;
	}
      else if (unformat (input, "rmt %U", unformat_ip_port, &sf.endpt.ip,
			 &sf.endpt.port))
	{
	  sf.endpt_flags |= SESSION_CLI_FILTER_ENDPT_REMOTE;
	  do_filter = 1;
	}
      else if (unformat (input, "ep %U", unformat_ip_port, &sf.endpt.ip,
			 &sf.endpt.port))
	{
	  sf.endpt_flags |=
	    SESSION_CLI_FILTER_ENDPT_REMOTE | SESSION_CLI_FILTER_ENDPT_LOCAL;
	  do_filter = 1;
	}
      else if (unformat (input, "force-print"))
	{
	  sf.flags |= SESSION_CLI_FILTER_FORCE_PRINT;
	  do_filter = 1;
	}
      else
	{
	  error = clib_error_return (0, "unknown input `%U'",
				     format_unformat_error, input);
	  goto done;
	}
    }

  if (one_session)
    {
      u8 *str = format (0, "%U", format_session, s, 3);
      if (do_elog && s->session_state != SESSION_STATE_LISTENING)
	{
	  elog_main_t *em = vlib_get_elog_main ();
	  transport_connection_t *tc;
	  f64 dt;

	  tc = session_get_transport (s);
	  track_index = transport_elog_track_index (tc);
	  dt = (em->init_time.cpu - vm->clib_time.init_cpu_time) *
	       vm->clib_time.seconds_per_clock;
	  if (track_index != ~0)
	    str = format (str, " session elog:\n%U", format_elog_track, em, dt,
			  track_index);
	}
      vlib_cli_output (vm, "%v", str);
      vec_free (str);
      goto done;
    }

  if (do_listeners)
    {
      u8 sst4 = session_type_from_proto_and_ip (transport_proto, 1);
      u8 sst6 = session_type_from_proto_and_ip (transport_proto, 0);
      vlib_cli_output (vm, "%-" SESSION_CLI_ID_LEN "s%-24s", "Listener",
		       "App");

      pool_foreach (s, smm->wrk[0].sessions)
	{
	  if (s->session_state != SESSION_STATE_LISTENING ||
	      (s->session_type != sst4 && s->session_type != sst6))
	    continue;
	  /* Closed cl sessions still sending have no app */
	  if (!(app_wrk = app_worker_get_if_valid (s->app_wrk_index)))
	    continue;
	  app_name = application_name_from_index (app_wrk->app_index);
	  vlib_cli_output (vm, "%-" SESSION_CLI_ID_LEN "U%-25v%", format_session, s, 0, app_name);
	}
      goto done;
    }

  if (do_events)
    {
      session_cli_show_events (vm, thread_index);
      goto done;
    }

  if (do_tree)
    {
      session_cli_show_session_tree (vm, sf.flags & SESSION_CLI_FILTER_FORCE_PRINT);
      goto done;
    }

  if (do_filter)
    {
      sf.verbose = verbose;
      session_cli_show_session_filter (vm, &sf);
      goto done;
    }

  session_cli_show_all_sessions (vm, verbose);

done:
  vec_free (sf.states);
  return error;
}

VLIB_CLI_COMMAND (vlib_cli_show_session_command) = {
  .path = "show session",
  .short_help =
    "show session [protos][states][rt-backend][verbose [n]] "
    "[transport][events][listeners <proto>] "
    "[<session-id>][thread <n> [[proto <p>] index <n>]][elog] "
    "[thread <n>][proto <proto>][state <state>][range <min> [<max>]] "
    "[lcl|rmt|ep <ip>[:<port>]][tree][force-print]",
  .function = show_session_command_fn,
};

static int
clear_session (session_t *s)
{
  app_worker_t *server_wrk = app_worker_get_if_valid (s->app_wrk_index);

  /* Sessions with no app, e.g., detached or closed cl ones, are already closing */
  if (!server_wrk)
    return 0;
  app_worker_close_notify (server_wrk, s);
  return 0;
}

static clib_error_t *
clear_session_command_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  session_main_t *smm = &session_main;
  clib_thread_index_t thread_index = 0, clear_all = 0;
  session_worker_t *wrk;
  u32 session_index = ~0, thread = 0;
  session_t *session;

  if (!smm->is_enabled)
    {
      return clib_error_return (0, "session layer is not enabled");
    }

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "thread %d", &thread))
	{
	  thread_index = thread;
	}
      else if (unformat (input, "session %d", &session_index))
	;
      else if (unformat (input, "all"))
	clear_all = 1;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (!clear_all && session_index == ~0)
    return clib_error_return (0, "session <nn> required, but not set.");

  if (session_index != ~0)
    {
      session = session_get_if_valid (session_index, thread_index);
      if (!session)
	return clib_error_return (0, "no session %d on thread %d",
				  session_index, thread_index);
      clear_session (session);
    }

  if (clear_all)
    {
      vec_foreach (wrk, smm->wrk)
	{
	  pool_foreach (session, wrk->sessions)
	    {
	      clear_session (session);
	    }
	};
    }

  return 0;
}

VLIB_CLI_COMMAND (clear_session_command, static) = {
  .path = "clear session",
  .short_help = "clear session thread <thread> session <index>",
  .function = clear_session_command_fn,
};

static clib_error_t *
show_session_fifo_trace_command_fn (vlib_main_t *vm, unformat_input_t *input,
				    vlib_cli_command_t *cmd)
{
  session_t *s = 0;
  u8 is_rx = 0, *str = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_session, &s))
	;
      else if (unformat (input, "rx"))
	is_rx = 1;
      else if (unformat (input, "tx"))
	is_rx = 0;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (!SVM_FIFO_TRACE)
    {
      vlib_cli_output (vm, "fifo tracing not enabled");
      return 0;
    }

  if (!s)
    {
      vlib_cli_output (vm, "could not find session");
      return 0;
    }

  str = is_rx ? svm_fifo_dump_trace (str, s->rx_fifo) :
		svm_fifo_dump_trace (str, s->tx_fifo);

  vlib_cli_output (vm, "%v", str);
  return 0;
}

VLIB_CLI_COMMAND (show_session_fifo_trace_command, static) = {
  .path = "show session fifo trace",
  .short_help = "show session fifo trace <session>",
  .function = show_session_fifo_trace_command_fn,
};

static clib_error_t *
session_replay_fifo_command_fn (vlib_main_t *vm, unformat_input_t *input,
				vlib_cli_command_t *cmd)
{
  session_t *s = 0;
  u8 is_rx = 0, *str = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_session, &s))
	;
      else if (unformat (input, "rx"))
	is_rx = 1;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (!SVM_FIFO_TRACE)
    {
      vlib_cli_output (vm, "fifo tracing not enabled");
      return 0;
    }

  if (!s)
    {
      vlib_cli_output (vm, "could not find session");
      return 0;
    }

  str = is_rx ? svm_fifo_replay (str, s->rx_fifo, 0, 1) :
		svm_fifo_replay (str, s->tx_fifo, 0, 1);

  vlib_cli_output (vm, "%v", str);
  return 0;
}

VLIB_CLI_COMMAND (session_replay_fifo_trace_command, static) = {
  .path = "session replay fifo",
  .short_help = "session replay fifo <session>",
  .function = session_replay_fifo_command_fn,
};

static clib_error_t *
session_enable_disable_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  session_enable_disable_args_t args = {};
  session_main_t *smm = &session_main;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "enable"))
	{
	  args.is_en = 1;
	  if (unformat (input, "rt-backend"))
	    if (unformat (input, "sdl"))
	      args.rt_engine_type = RT_BACKEND_ENGINE_SDL;
	    else if (unformat (input, "rule-table"))
	      args.rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE;
	    else
	      return clib_error_return (0, "unknown input `%U'",
					format_unformat_error, input);
	  else
	    args.rt_engine_type = RT_BACKEND_ENGINE_NONE;
	}
      else if (unformat (input, "disable"))
	{
	  args.rt_engine_type = RT_BACKEND_ENGINE_DISABLE;
	  args.is_en = 0;
	}
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (smm->is_enabled && args.is_en)
    if (args.rt_engine_type != smm->rt_engine_type)
      return clib_error_return (
	0, "session is already enable. Must disable first");

  if ((smm->is_enabled == 0) && (args.is_en == 0))
    return clib_error_return (0, "session is already disabled");

  return vnet_session_enable_disable (vm, &args);
}

VLIB_CLI_COMMAND (session_enable_disable_command, static) = {
  .path = "session",
  .short_help =
    "session { enable [ rt-backend sdl | rule-table ] } | { disable }",
  .function = session_enable_disable_fn,
};

static clib_error_t *
show_session_stats_fn (vlib_main_t *vm, unformat_input_t *input,
		       vlib_cli_command_t *cmd)
{
  session_main_t *smm = &session_main;
  session_worker_t *wrk;
  unsigned int *e;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);

  vec_foreach (wrk, smm->wrk)
    {
      vlib_cli_output (vm, "Thread %lu:\n", wrk - smm->wrk);
      e = wrk->stats.errors;
#define _(name, str)                                                                               \
  if (e[SESSION_EP_##name])                                                                        \
    vlib_cli_output (vm, " %u %s", e[SESSION_EP_##name], str);
      foreach_session_error
#undef _
    }
  return 0;
}

VLIB_CLI_COMMAND (show_session_stats_command, static) = {
  .path = "show session stats",
  .short_help = "show session stats",
  .function = show_session_stats_fn,
};

static clib_error_t *
clear_session_stats_fn (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  session_main_t *smm = &session_main;
  session_worker_t *wrk;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);

  vec_foreach (wrk, smm->wrk)
    {
      clib_memset (&wrk->stats, 0, sizeof (wrk->stats));
    }
  transport_clear_stats ();

  return 0;
}

VLIB_CLI_COMMAND (clear_session_stats_command, static) = {
  .path = "clear session stats",
  .short_help = "clear session stats",
  .function = clear_session_stats_fn,
};

static clib_error_t *
session_config_fn (vlib_main_t *vm, unformat_input_t *input)
{
  session_main_t *smm = &session_main;
  u32 nitems;
  uword tmp;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "wrk-mq-length %d", &nitems))
	{
	  if (nitems >= 2048)
	    smm->configured_wrk_mq_length = nitems;
	  else
	    clib_warning ("event queue length %d too small, ignored", nitems);
	}
      else if (unformat (input, "wrk-mqs-segment-size %U", unformat_memory_size,
			 &smm->wrk_mqs_segment_size))
	;
      else if (unformat (input, "max-app-events %u", &nitems))
	{
	  if (!nitems)
	    return clib_error_return (0, "max-app-events must be greater than zero");
	  smm->max_app_events = nitems;
	}
      else if (unformat (input, "preallocated-sessions %d", &smm->preallocated_sessions))
	;
      else if (unformat (input, "lazy-fifo-chunks"))
	smm->lazy_fifo_chunks = 1;
      else if (unformat (input, "rx-fifo-autotune"))
	smm->rx_fifo_autotune = 1;
      else if (unformat (input, "tx-fifo-autotune"))
	smm->tx_fifo_autotune = 1;
      else if (unformat (input, "initial-sessions-per-worker %u",
			 &smm->initial_sessions_per_worker))
	;
      else if (unformat (input, "deferred-rx-max-segs %u", &nitems))
	{
	  if (!nitems)
	    return clib_error_return (0, "deferred-rx-max-segs must be at least 1");

	  smm->dio_rx_max_segs = nitems;
	}
      else if (unformat (input, "v4-session-table-buckets %d",
			 &smm->configured_v4_session_table_buckets))
	;
      else if (unformat (input, "v4-halfopen-table-buckets %d",
			 &smm->configured_v4_halfopen_table_buckets))
	;
      else if (unformat (input, "v6-session-table-buckets %d",
			 &smm->configured_v6_session_table_buckets))
	;
      else if (unformat (input, "v6-halfopen-table-buckets %d",
			 &smm->configured_v6_halfopen_table_buckets))
	;
      else if (unformat (input, "v4-session-table-memory %U", unformat_memory_size, &tmp))
	{
	  if (tmp >= 0x100000000)
	    return clib_error_return (0, "memory size %llx (%lld) too large", tmp, tmp);
	  smm->configured_v4_session_table_memory = tmp;
	}
      else if (unformat (input, "v4-halfopen-table-memory %U", unformat_memory_size, &tmp))
	{
	  if (tmp >= 0x100000000)
	    return clib_error_return (0, "memory size %llx (%lld) too large", tmp, tmp);
	  smm->configured_v4_halfopen_table_memory = tmp;
	}
      else if (unformat (input, "v6-session-table-memory %U", unformat_memory_size, &tmp))
	{
	  if (tmp >= 0x100000000)
	    return clib_error_return (0, "memory size %llx (%lld) too large", tmp, tmp);
	  smm->configured_v6_session_table_memory = tmp;
	}
      else if (unformat (input, "v6-halfopen-table-memory %U", unformat_memory_size, &tmp))
	{
	  if (tmp >= 0x100000000)
	    return clib_error_return (0, "memory size %llx (%lld) too large", tmp, tmp);
	  smm->configured_v6_halfopen_table_memory = tmp;
	}
      else if (unformat (input, "local-endpoints-table-memory %U", unformat_memory_size, &tmp))
	{
	  if (tmp >= 0x100000000)
	    return clib_error_return (0, "memory size %llx (%lld) too large", tmp, tmp);
	  smm->local_endpoints_table_memory = tmp;
	}
      else if (unformat (input, "local-endpoints-table-buckets %d",
			 &smm->local_endpoints_table_buckets))
	;
      else if (unformat (input, "initial-local-endpoints %u", &smm->initial_local_endpoints))
	;
      else if (unformat (input, "min-src-port %wu", &tmp))
	smm->port_allocator_min_src_port = tmp;
      else if (unformat (input, "max-src-port %wu", &tmp))
	smm->port_allocator_max_src_port = tmp;
      else if (unformat (input, "enable rt-backend rule-table"))
	{
	  smm->rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE;
	  smm->session_enable_asap = 1;
	}
      else if (unformat (input, "enable rt-backend sdl"))
	{
	  smm->rt_engine_type = RT_BACKEND_ENGINE_SDL;
	  smm->session_enable_asap = 1;
	}
      else if (unformat (input, "enable"))
	{
	  /* enable session without rt-backend */
	  smm->rt_engine_type = RT_BACKEND_ENGINE_NONE;
	  smm->session_enable_asap = 1;
	}
      else if (unformat (input, "poll-main"))
	smm->poll_main = 1;
      else if (unformat (input, "use-private-rx-mqs"))
	smm->use_private_rx_mqs = 1;
      else if (unformat (input, "no-adaptive"))
	smm->no_adaptive = 1;
      else if (unformat (input, "use-dma"))
	smm->dma_enabled = 1;
      else if (unformat (input, "nat44-original-dst-enable"))
	{
	  smm->original_dst_lookup =
	    vlib_get_plugin_symbol ("nat_plugin.so", "nat44_original_dst_lookup");
	}
      else if (unformat (input, "no-dump-segments"))
	smm->no_dump_segments = 1;
      /*
       * Deprecated but maintained for compatibility
       */
      else if (unformat (input, "use-app-socket-api"))
	;
      else if (unformat (input, "use-bapi-socket-api"))
	{
	  clib_warning ("App attachment using binary-api is deprecated in favor "
			"of socket api. Support for bapi may be removed in the future.");
	  (void) appns_sapi_enable_disable (0 /* is_enable */);
	}
      else if (unformat (input, "evt_qs_memfd_seg"))
	;
      else if (unformat (input, "segment-baseva 0x%lx", &tmp))
	;
      else if (unformat (input, "evt_qs_seg_size %U", unformat_memory_size,
			 &smm->wrk_mqs_segment_size))
	;
      else if (unformat (input, "event-queue-length %d", &nitems))
	{
	  if (nitems >= 2048)
	    smm->configured_wrk_mq_length = nitems;
	  else
	    clib_warning ("event queue length %d too small, ignored", nitems);
	}
      else
	return clib_error_return (0, "unknown input `%U'", format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (session_config_fn, "session");
