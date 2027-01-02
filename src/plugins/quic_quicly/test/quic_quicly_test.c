/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Cisco Systems, Inc.
 */

#include <quic_quicly/quic_quicly.h>
#include <quic_quicly/quic_quicly_crypto.h>
#include <quic/quic_timer.h>
#include <quicly/frame.h>
#include <vnet/session/application.h>
#include <vnet/session/session_lookup.h>
#include <vnet/udp/udp.h>
#include <vpp/app/version.h>

#define QUICLY_TEST(cond, text)                                                                    \
  do                                                                                               \
    {                                                                                              \
      int test_ok = !!(cond);                                                                      \
      vlib_cli_output (vm, "%s:%d: %s", test_ok ? "PASS" : "FAIL", __LINE__, text);                \
      if (!test_ok)                                                                                \
	{                                                                                          \
	  res = 1;                                                                                 \
	  goto done;                                                                               \
	}                                                                                          \
    }                                                                                              \
  while (0)

static int
quicly_test_certificates (vlib_main_t *vm)
{
  static const char pem[] = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
			    "-----BEGIN CERTIFICATE-----\nBAUGBw==\n-----END CERTIFICATE-----\n";
  static const u8 payload[] = { 4, 5, 6, 7 };
  static const char invalid[] = "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n";
  typeof (ptls_load_certificate_chain) *load_chain;
  typeof (ptls_assign_certificate_chain) *assign_chain;
  typeof (ptls_free_certificate_chain) *free_chain;
  quic_quicly_ptls_cert_list_t *cached = NULL;
  quic_quicly_ptls_cert_list_t *first_chain = NULL, *second_chain = NULL;
  ptls_context_t first = {}, second = {};
  u8 *malformed = NULL;
  int res = 0;

  load_chain = vlib_get_plugin_symbol ("quic_quicly_plugin.so", "ptls_load_certificate_chain");
  assign_chain = vlib_get_plugin_symbol ("quic_quicly_plugin.so", "ptls_assign_certificate_chain");
  free_chain = vlib_get_plugin_symbol ("quic_quicly_plugin.so", "ptls_free_certificate_chain");
  QUICLY_TEST (load_chain && assign_chain && free_chain, "certificate fixture symbols loaded");
  cached = load_chain (pem, sizeof (pem) - 1);
  QUICLY_TEST (cached && cached->count == 2 && cached->ref_count == 1,
	       "cache owns one reference to both certificates");
  assign_chain (&second, cached);
  second_chain = cached;
  QUICLY_TEST (cached->ref_count == 2, "overlapping context retains the chain");
  for (u32 i = 0; i < 8; i++)
    {
      assign_chain (&first, cached);
      first_chain = cached;
      QUICLY_TEST (cached->ref_count == 3, "reconnect retains the chain");
      QUICLY_TEST (first.certificates.count == cached->count &&
		     second.certificates.count == cached->count &&
		     first.certificates.list == cached->certs &&
		     first.certificates.list == second.certificates.list,
		   "contexts share the cached iovec array");
      for (size_t j = 0; j < cached->count; j++)
	{
	  QUICLY_TEST (first.certificates.list[j].len == cached->certs[j].len &&
			 !memcmp (first.certificates.list[j].base, cached->certs[j].base,
				  cached->certs[j].len),
		       "reconnect certificate bytes match the cache");
	  QUICLY_TEST (first.certificates.list[j].base == cached->certs[j].base &&
			 first.certificates.list[j].base == second.certificates.list[j].base,
		       "contexts share the cached DER payloads");
	}
      free_chain (first_chain);
      first_chain = NULL;
      QUICLY_TEST (cached->ref_count == 2, "context teardown releases one reference");
      QUICLY_TEST (second.certificates.list[1].len == sizeof (payload) &&
		     !memcmp (second.certificates.list[1].base, payload, sizeof (payload)),
		   "overlapping context survives reconnect teardown");
    }
  free_chain (cached);
  cached = NULL;
  QUICLY_TEST (second_chain->ref_count == 1 &&
		 second.certificates.list[1].len == sizeof (payload) &&
		 !memcmp (second.certificates.list[1].base, payload, sizeof (payload)),
	       "active context survives cache removal");
  assign_chain (&first, second_chain);
  first_chain = second_chain;
  QUICLY_TEST (first_chain->ref_count == 2, "surviving context can share the chain");
  free_chain (second_chain);
  second_chain = NULL;
  QUICLY_TEST (first_chain->ref_count == 1 &&
		 !memcmp (first.certificates.list[1].base, payload, sizeof (payload)),
	       "final context retains the payloads until its release");
  free_chain (first_chain);
  first_chain = NULL;

  /* A parse failure after valid certificates must release those payloads too. */
  malformed = format (0, "%s%s", pem, invalid);
  cached = load_chain ((char *) malformed, vec_len (malformed));
  QUICLY_TEST (!cached, "malformed chain after valid certificates is rejected");

done:
  if (free_chain)
    {
      free_chain (first_chain);
      free_chain (second_chain);
      free_chain (cached);
    }
  vec_free (malformed);
  return res;
}

static u32
quicly_test_parent_alloc (quic_main_t *qm, u32 thread_index, struct _st_quicly_conn_public_t *conn)
{
  u32 parent_index = quic_ctx_alloc (qm, thread_index);
  quic_ctx_t *parent = pool_elt_at_index (qm->wrk_ctx[thread_index].ctx_pool, parent_index);
  parent->conn_state = QUIC_CONN_STATE_READY;
  conn->data = (void *) ((u64) thread_index << 32 | parent_index);
  return parent_index;
}

static int
quicly_test_stream_close (vlib_main_t *vm, quic_quicly_main_t *qqm,
			  const quicly_stream_callbacks_t *callbacks,
			  const quic_engine_vft_t *engine, u32 thread_index, u64 stream_id,
			  u32 order)
{
  quic_main_t *qm = qqm->qm;
  quic_worker_ctx_t *worker = &qm->wrk_ctx[thread_index];
  struct _st_quicly_conn_public_t conn = {};
  svm_fifo_shared_t shared = { .size = 4096 };
  svm_fifo_t fifo = { .shr = &shared };
  quicly_stream_t stream = { .conn = (quicly_conn_t *) &conn, .stream_id = stream_id };
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_STREAM_ID, .stream_id = UINT64_MAX };
  session_t *session = session_alloc (thread_index);
  u32 parent_index = quicly_test_parent_alloc (qm, thread_index, &conn);
  quic_stream_data_t *data;
  quic_ctx_t *ctx;
  u32 ctx_index;
  int res = 0;

  ctx_index = quic_ctx_alloc (qm, thread_index);
  ctx = pool_elt_at_index (worker->ctx_pool, ctx_index);
  ctx->c_c_index = ctx_index;
  ctx->c_s_index = session->session_index;
  ctx->c_proto = TRANSPORT_PROTO_QUIC;
  ctx->flags = QUIC_F_IS_STREAM;
  ctx->stream = &stream;
  ctx->stream_id = stream.stream_id;
  ctx->udp_session_handle = 42;
  session->connection_index = ctx_index;
  session->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  session->tx_fifo = &fifo;
  session->app_wrk_index = APP_INVALID_INDEX;
  /* Suppress application notifications already delivered in these fixtures.
   * The engine-first case starts before accept acknowledgment instead. */
  session->session_state = order == 1 ? SESSION_STATE_ACCEPTING : SESSION_STATE_TRANSPORT_DELETED;
  data = clib_mem_alloc (sizeof (*data));
  clib_memset (data, 0, sizeof (*data));
  data->ctx_id = ctx_index;
  data->thread_index = thread_index;
  stream.data = data;
  worker->stats.n_streams = 1;

  vlib_cli_output (vm, "thread %u stream-id %lu close order %u", thread_index, stream_id, order);
  QUICLY_TEST (transport_connection_attribute (TRANSPORT_PROTO_QUIC, parent_index, thread_index,
					       1 /* is_get */, &attr) < 0,
	       "connection does not have a stream ID");
  QUICLY_TEST (transport_connection_attribute (TRANSPORT_PROTO_QUIC, ctx_index, thread_index,
					       0 /* is_get */, &attr) < 0,
	       "stream ID is read-only");
  QUICLY_TEST (!session_transport_attribute (session, 1 /* is_get */, &attr) &&
		 attr.stream_id == stream_id,
	       "session attribute returns the wire stream ID");
  if (order == 0)
    {
      /* The synthetic send state is already shut down. App close records its
       * acknowledgment without calling quicly's packet scheduler. */
      engine->proto_on_close (ctx_index, thread_index);
      QUICLY_TEST (ctx->flags & QUIC_F_APP_CLOSED, "application close is recorded");
      QUICLY_TEST (!pool_is_free_index (worker->ctx_pool, ctx_index),
		   "context survives until engine destruction");
    }
  else if (order == 2)
    shared.tail = 1; /* STOP_SENDING can destroy a stream with pending TX data. */

  callbacks->on_destroy (&stream, 0);
  stream.data = 0;
  QUICLY_TEST (worker->stats.n_streams == 0, "engine stream is counted closed once");
  if (order == 1)
    {
      QUICLY_TEST (!pool_is_free_index (worker->ctx_pool, ctx_index),
		   "engine destruction waits for application close");
      ctx = pool_elt_at_index (worker->ctx_pool, ctx_index);
      QUICLY_TEST (ctx->stream == 0, "destroyed engine stream is detached");
      attr.stream_id = UINT64_MAX;
      QUICLY_TEST (!session_transport_attribute (session, 1 /* is_get */, &attr) &&
		     attr.stream_id == stream_id,
		   "detached stream retains its wire stream ID");
      QUICLY_TEST (ctx->udp_session_handle == SESSION_INVALID_HANDLE, "UDP handle is detached");
      QUICLY_TEST (ctx->flags & QUIC_F_STREAM_TX_CLOSED, "stream TX is marked closed");
      QUICLY_TEST (session->session_state == SESSION_STATE_TRANSPORT_CLOSING,
		   "session waits for application acknowledgment");
      /* App can shut down either direction before it acks the close */
      engine->proto_on_half_close (ctx_index, thread_index, 0 /* is_rx */);
      engine->proto_on_half_close (ctx_index, thread_index, 1 /* is_rx */);
      QUICLY_TEST (!pool_is_free_index (worker->ctx_pool, ctx_index) &&
		     !(ctx->flags & (QUIC_F_APP_CLOSED_TX | QUIC_F_APP_CLOSED_RX)),
		   "half-close after engine destruction is ignored");
      /* Session-layer notification ordering is covered by HST. Mark its
       * acknowledgment delivered before exercising transport ownership. */
      session->session_state = SESSION_STATE_TRANSPORT_DELETED;
      engine->proto_on_close (ctx_index, thread_index);
    }
  QUICLY_TEST (pool_is_free_index (worker->ctx_pool, ctx_index), "stream context is released");
  engine->proto_on_close (ctx_index, thread_index);
  QUICLY_TEST (pool_is_free_index (worker->ctx_pool, ctx_index),
	       "late close acknowledgment is harmless");
  QUICLY_TEST (worker->stats.n_streams == 0, "late close does not decrement engine count");

done:
  if (stream.data)
    clib_mem_free (stream.data);
  quic_ctx_free (qm, pool_elt_at_index (worker->ctx_pool, parent_index));
  session_free (session);
  return res;
}

static int
quicly_test_stream_reset (vlib_main_t *vm, quic_quicly_main_t *qqm,
			  const quicly_stream_callbacks_t *callbacks,
			  const quic_engine_vft_t *engine)
{
  static const struct
  {
    const char *name;
    u64 stream_id;
    u8 reset_rx;
    u8 after_fin;
    u8 no_reset;
    u8 tx_shutdown;
    u8 pending_tx;
    enum
    {
      PARENT_OPEN,
      PARENT_DRAINING,
      PARENT_DELETING,
      PARENT_AFTER_STREAM,
    } parent_close;
  } tests[] = {
    { "bidi RESET_STREAM", 0, 1, 0 },
    { "bidi STOP_SENDING", 0, 0, 0 },
    { "bidi STOP_SENDING after FIN", 0, 0, 1 },
    { "bidi RESET_STREAM after TX shutdown", 0, 1, 0, 0, 1, 0 },
    { "bidi RESET_STREAM with TX awaiting acknowledgment", 0, 1, 0, 0, 1, 1 },
    { "uni RESET_STREAM", 3, 1, 0 },
    { "uni STOP_SENDING", 2, 0, 0 },
    { "destroy before app close", 0, 0, 0, 1 },
    { "destroy before app reset", 0, 1, 0, 1 },
    { .name = "parent close after FIN with empty TX",
      .after_fin = 1,
      .no_reset = 1,
      .parent_close = PARENT_DRAINING },
    { .name = "direct parent deletion after FIN with empty TX",
      .after_fin = 1,
      .no_reset = 1,
      .parent_close = PARENT_DELETING },
    { .name = "parent deletion after stream destruction",
      .after_fin = 1,
      .no_reset = 1,
      .tx_shutdown = 1,
      .parent_close = PARENT_AFTER_STREAM },
  };
  quic_main_t *qm = qqm->qm;
  app_worker_t *app_wrk = application_get_default_worker (application_get (qm->app_index));
  u32 thread_index = vlib_get_thread_index ();
  quic_worker_ctx_t *worker = &qm->wrk_ctx[thread_index];
  session_event_t *saved_events = app_wrk->wrk_evts[thread_index];
  u8 saved_builtin = app_wrk->app_is_builtin;
  i64 saved_streams = worker->stats.n_streams;
  struct _st_quicly_conn_public_t conn = {};
  u32 parent_index = quicly_test_parent_alloc (qm, thread_index, &conn);
  session_t *udp = session_alloc (thread_index);
  session_handle_t udp_handle = session_handle (udp);
  svm_fifo_shared_t shared = { .size = 4096 };
  svm_fifo_t fifo = { .shr = &shared };
  quicly_stream_t stream = {};
  session_t *session = 0;
  quic_ctx_t *ctx;
  u32 ctx_index = ~0;
  session_event_t event;
  transport_endpt_attr_t attr;
  int res = 0;

  /* As in rx-fin, the CLI barrier isolates this worker's notifications. Drain
   * them here so no real application callback sees the synthetic sessions. */
  app_wrk->wrk_evts[thread_index] = 0;
  session_main.wrk[thread_index].vm = vm;
  udp->app_wrk_index = app_wrk->wrk_index;
  udp->flags = SESSION_F_APP_CLOSED;
  for (u32 builtin = 0; builtin < 2; builtin++)
    for (u32 i = 0; i < ARRAY_LEN (tests); i++)
      {
	u8 auto_delete = builtin && (!tests[i].no_reset || tests[i].parent_close != PARENT_OPEN);
	u64 error_code = tests[i].no_reset ? 0 : 0xface;
	vlib_cli_output (vm, "%s app: %s", builtin ? "builtin" : "external", tests[i].name);
	conn.state = QUICLY_STATE_CONNECTED;
	app_wrk->app_is_builtin = builtin;
	session = session_alloc (thread_index);
	ctx_index = quic_ctx_alloc (qm, thread_index);
	quic_ctx_t *parent = pool_elt_at_index (worker->ctx_pool, parent_index);
	parent->conn_state = QUIC_CONN_STATE_READY;
	parent->opaque = QUIC_QUICLY_RX_STATE_READY;
	ctx = pool_elt_at_index (worker->ctx_pool, ctx_index);
	ctx->c_c_index = ctx_index;
	ctx->c_s_index = session->session_index;
	ctx->c_proto = TRANSPORT_PROTO_QUIC;
	ctx->c_flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
	ctx->flags = QUIC_F_IS_STREAM;
	if (tests[i].tx_shutdown)
	  ctx->flags |= QUIC_F_APP_CLOSED_TX;
	shared.head = 0;
	shared.tail = tests[i].pending_tx ? 4 : 0;
	ctx->udp_session_handle = 42;
	stream =
	  (quicly_stream_t) { .conn = (quicly_conn_t *) &conn, .stream_id = tests[i].stream_id };
	stream.data = clib_mem_alloc (sizeof (quic_stream_data_t));
	clib_memset (stream.data, 0, sizeof (quic_stream_data_t));
	((quic_stream_data_t *) stream.data)->ctx_id = ctx_index;
	((quic_stream_data_t *) stream.data)->thread_index = thread_index;
	ctx->stream = &stream;
	session->connection_index = ctx_index;
	session->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
	session->session_state = SESSION_STATE_READY;
	session->app_wrk_index = app_wrk->wrk_index;
	session->tx_fifo = &fifo;
	worker->stats.n_streams = 1;
	if (tests[i].after_fin)
	  {
	    /* No ranges and eos == 0 represent a completed receive side. */
	    callbacks->on_receive (&stream, 0, 0, 0);
	    QUICLY_TEST (clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 1,
			 "FIN queues receive EOF before the reset");
	    clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	    QUICLY_TEST (event.event_type == SESSION_CTRL_EVT_DISCONNECTED,
			 "FIN reports half-close");
	  }
	if (!tests[i].no_reset)
	  {
	    if (tests[i].reset_rx)
	      callbacks->on_receive_reset (&stream,
					   QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (error_code));
	    else
	      callbacks->on_send_stop (&stream,
				       QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (error_code));
	  }
	QUICLY_TEST (!!(ctx->c_flags & TRANSPORT_CONNECTION_F_ERROR) == !tests[i].no_reset &&
		       ctx->app_err_code == error_code,
		     "only a peer reset records a terminal error, including after receive EOF");
	if (tests[i].parent_close == PARENT_DRAINING)
	  conn.state = QUICLY_STATE_DRAINING;
	else if (tests[i].parent_close == PARENT_DELETING)
	  /* Model the VPP state at the point quicly_free invokes on_destroy. */
	  parent->conn_state = QUIC_CONN_STATE_CLOSED;
	callbacks->on_destroy (&stream, 0);
	stream.data = 0;
	QUICLY_TEST (!pool_is_free_index (worker->ctx_pool, ctx_index),
		     "stream context survives destruction until application notifications finish");
	QUICLY_TEST (!ctx->stream && ctx->udp_session_handle == SESSION_INVALID_HANDLE &&
		       (ctx->flags & QUIC_F_STREAM_TX_CLOSED),
		     "destroyed engine stream is detached from the retained context");
	QUICLY_TEST (worker->stats.n_streams == 0,
		     "stream destruction decrements the engine count once");
	if (tests[i].parent_close == PARENT_AFTER_STREAM)
	  {
	    QUICLY_TEST (
	      session->session_state == SESSION_STATE_TRANSPORT_CLOSING &&
		clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 0,
	      "normal stream destruction preserves the half-close while the parent is open");
	    /* The synthetic stream is gone. Drive parent deletion without another
	     * Quicly stream callback. */
	    parent->udp_session_handle = udp_handle;
	    parent->c_s_index = QUIC_SESSION_INVALID;
	    parent->flags = QUIC_F_NO_APP_SESSION;
	    parent->conn_state = QUIC_CONN_STATE_TRANSPORT_CLOSED;
	    engine->transport_closed (parent);
	    QUICLY_TEST (parent->conn_state == QUIC_CONN_STATE_CLOSED,
			 "underlay closure deletes the parent");
	  }
	QUICLY_TEST (session->session_state == (auto_delete ? SESSION_STATE_TRANSPORT_DELETED :
							      SESSION_STATE_TRANSPORT_CLOSING),
		     "builtin reset or parent close reports full closure");
	if (!tests[i].after_fin)
	  {
	    QUICLY_TEST (clib_fifo_elts (app_wrk->wrk_evts[thread_index]) != 0,
			 "stream close or reset notification is queued");
	    clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	    QUICLY_TEST (event.event_type == (tests[i].no_reset ? SESSION_CTRL_EVT_DISCONNECTED :
								  SESSION_CTRL_EVT_RESET),
			 "close or reset precedes full closure and cleanup");
	  }
	if (auto_delete)
	  {
	    QUICLY_TEST (clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 2,
			 "builtin gets full closure and deferred transport cleanup");
	    clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	    QUICLY_TEST (event.event_type == SESSION_CTRL_EVT_TRANSPORT_CLOSED,
			 "full closure is delivered before transport cleanup");
	  }
	else
	  QUICLY_TEST (clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 0,
		       "notification delivery can wait for application confirmation");
	attr = (transport_endpt_attr_t) { .type = TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE };
	QUICLY_TEST (!session_transport_attribute (session, 1 /* is_get */, &attr) &&
		       attr.app_proto_err_code == error_code,
		     "application can query the peer error after notification delivery");
	attr = (transport_endpt_attr_t) { .type = TRANSPORT_ENDPT_ATTR_PEER_APP_PROTO_ERR_CODE };
	if (tests[i].reset_rx && !tests[i].no_reset)
	  QUICLY_TEST (!session_transport_attribute (session, 1 /* is_get */, &attr) &&
			 attr.peer_app_proto_err_code == error_code,
		       "the peer RESET_STREAM code survives stream destruction");
	else
	  QUICLY_TEST (session_transport_attribute (session, 1 /* is_get */, &attr) < 0,
		       "STOP_SENDING and FIN do not supply a peer RESET_STREAM code");
	if (!auto_delete)
	  {
	    /* Model session-node handing the application's close confirmation to
	     * the transport, after all error queries have completed. */
	    session->session_state = SESSION_STATE_APP_CLOSED;
	    if (tests[i].reset_rx)
	      engine->proto_on_reset (ctx_index, thread_index);
	    else
	      engine->proto_on_close (ctx_index, thread_index);
	    QUICLY_TEST (!pool_is_free_index (worker->ctx_pool, ctx_index),
			 "close confirmation retains context for queued callbacks");
	    QUICLY_TEST (
	      clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 3,
	      "confirmation queues full closure, transport cleanup, and session cleanup");
	    clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	    QUICLY_TEST (event.event_type == SESSION_CTRL_EVT_TRANSPORT_CLOSED,
			 "full-close callback precedes cleanup after confirmation");
	  }
	QUICLY_TEST (!clib_llist_elt_is_linked (parent, retained_streams) ||
		       clib_llist_is_empty (worker->ctx_pool, retained_streams, parent),
		     "parent teardown or app confirmation unlinks the retained stream");
	u32 pending_events = clib_fifo_elts (app_wrk->wrk_evts[thread_index]);
	engine->proto_on_close (ctx_index, thread_index);
	engine->proto_on_reset (ctx_index, thread_index);
	QUICLY_TEST (!pool_is_free_index (worker->ctx_pool, ctx_index) &&
		       clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == pending_events,
		     "repeated close/reset does not free context or queue duplicate cleanup");
	attr = (transport_endpt_attr_t) { .type = TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE };
	QUICLY_TEST (!session_transport_attribute (session, 1 /* is_get */, &attr) &&
		       attr.app_proto_err_code == error_code,
		     "queued full-close callback can still read the application error");
	clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	QUICLY_TEST (event.event_type == SESSION_CTRL_EVT_CLEANUP &&
		       event.as_u64[0] >> 32 == SESSION_CLEANUP_TRANSPORT && event.as_u64[1],
		     "transport cleanup carries the deferred context destructor");
	transport_cleanup_cb ((void *) event.as_u64[1], session_get_transport (session));
	QUICLY_TEST (pool_is_free_index (worker->ctx_pool, ctx_index),
		     "transport cleanup releases the context after all earlier notifications");
	if (!auto_delete)
	  {
	    clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	    QUICLY_TEST (event.event_type == SESSION_CTRL_EVT_CLEANUP &&
			   event.as_u64[0] >> 32 == SESSION_CLEANUP_SESSION,
			 "session cleanup follows transport cleanup");
	  }
	engine->proto_on_close (ctx_index, thread_index);
	engine->proto_on_reset (ctx_index, thread_index);
	QUICLY_TEST (pool_is_free_index (worker->ctx_pool, ctx_index) &&
		       clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 0 &&
		       worker->stats.n_streams == 0,
		     "late confirmations do not free again, notify again, or change stream counts");
	ctx_index = ~0;
	session_free (session);
	session = 0;
	clib_fifo_free (app_wrk->wrk_evts[thread_index]);
      }

done:
  if (stream.data)
    clib_mem_free (stream.data);
  if (ctx_index != ~0 && !pool_is_free_index (worker->ctx_pool, ctx_index))
    quic_ctx_free (qm, pool_elt_at_index (worker->ctx_pool, ctx_index));
  quic_ctx_free (qm, pool_elt_at_index (worker->ctx_pool, parent_index));
  if (session)
    session_free (session);
  session_free (session_get_from_handle (udp_handle));
  clib_fifo_free (app_wrk->wrk_evts[thread_index]);
  app_wrk->wrk_evts[thread_index] = saved_events;
  app_wrk->app_is_builtin = saved_builtin;
  worker->stats.n_streams = saved_streams;
  return res;
}

typedef struct
{
  quicly_update_open_count_t super;
  i64 count;
} quicly_test_conn_count_t;

typedef struct
{
  quicly_stream_open_t super;
  quic_stream_data_t data;
} quicly_test_credit_stream_t;

static void
quicly_test_credit_destroy (quicly_stream_t *stream, quicly_error_t error)
{
}

static quicly_error_t
quicly_test_credit_open (quicly_stream_open_t *self, quicly_stream_t *stream)
{
  static const quicly_stream_callbacks_t callbacks = { .on_destroy = quicly_test_credit_destroy };
  stream->data = &((quicly_test_credit_stream_t *) self)->data;
  stream->callbacks = &callbacks;
  return 0;
}

static void
quicly_test_conn_count (quicly_update_open_count_t *self, ssize_t delta)
{
  ((quicly_test_conn_count_t *) self)->count += delta;
}

typedef struct
{
  quicly_now_t super;
  int64_t now;
} quicly_test_clock_t;

static void
quicly_test_now (quicly_now_t *self, double *now)
{
  *now = ((quicly_test_clock_t *) self)->now;
}

static int
quicly_test_connection_close (vlib_main_t *vm, const quic_engine_vft_t *engine)
{
  quicly_context_t *spec, context;
  ptls_context_t tls = {};
  ptls_get_time_t *get_time;
  typeof (quicly_connect) *connect;
  typeof (quicly_close) *close_conn;
  typeof (quicly_send) *send;
  typeof (quicly_get_first_timeout) *first_timeout;
  typeof (quicly_free) *free_conn;
  typeof (quicly_amend_ptls_context) *amend;
  quicly_test_conn_count_t count = { .super = { quicly_test_conn_count } };
  quicly_test_credit_stream_t opened = { .super = { quicly_test_credit_open } };
  quicly_test_clock_t clock = { .super = { quicly_test_now }, .now = 1000 };
  quicly_cid_plaintext_t cid = {};
  struct sockaddr_in peer = { .sin_family = AF_INET,
			      .sin_port = 1234,
			      .sin_addr.s_addr = clib_host_to_net_u32 (0x7f000001) };
  quicly_conn_t *conn = NULL;
  quicly_stream_t *stream = NULL;
  quic_stream_data_t *data = NULL;
  quicly_address_t dest, src;
  struct iovec packets[10];
  u8 buf[10 * QUIC_MAX_PACKET_SIZE];
  size_t num_packets;
  int res = 0;

#define CLOSE_SYMBOL(symbol) vlib_get_plugin_symbol ("quic_quicly_plugin.so", #symbol)
  spec = CLOSE_SYMBOL (quicly_spec_context);
  connect = CLOSE_SYMBOL (quicly_connect);
  close_conn = CLOSE_SYMBOL (quicly_close);
  send = CLOSE_SYMBOL (quicly_send);
  first_timeout = CLOSE_SYMBOL (quicly_get_first_timeout);
  free_conn = CLOSE_SYMBOL (quicly_free);
  amend = CLOSE_SYMBOL (quicly_amend_ptls_context);
  tls.random_bytes = CLOSE_SYMBOL (ptls_openssl_random_bytes);
  tls.key_exchanges = CLOSE_SYMBOL (ptls_openssl_key_exchanges);
  tls.cipher_suites = CLOSE_SYMBOL (ptls_openssl_cipher_suites);
  get_time = CLOSE_SYMBOL (ptls_get_time);
#undef CLOSE_SYMBOL
  QUICLY_TEST (spec && connect && close_conn && send && first_timeout && free_conn && amend &&
		 tls.random_bytes && tls.key_exchanges && tls.cipher_suites && get_time,
	       "connection close fixture symbols loaded");
  tls.get_time = get_time;
  amend (&tls);
  context = *spec;
  context.tls = &tls;
  context.now = &clock.super;
  context.update_open_count = &count.super;
  context.stream_open = &opened.super;

  for (u8 is_unidir = 0; is_unidir < 2; is_unidir++)
    {
      QUICLY_TEST (connect (&conn, &context, "localhost", (void *) &peer, NULL, &cid,
			    ptls_iovec_init (NULL, 0), NULL, NULL, NULL) == 0,
		   "real connection created before close");
      QUICLY_TEST (engine->connect_stream (conn, (void **) &stream, &data, is_unidir) == 0 &&
		     stream && data == &opened.data && quicly_num_streams (conn) == 1,
		   "live connection permits stream creation");
      QUICLY_TEST (close_conn (conn, 0, "connection close test") == 0, "connection enters closing");
      for (u32 sent_close = 0; sent_close < 2; sent_close++)
	{
	  /* Model the deferred HTTP/3 accept both before and after the first
	   * close send. It must never resurrect a stream on this connection. */
	  stream = NULL;
	  data = NULL;
	  QUICLY_TEST (engine->connect_stream (conn, (void **) &stream, &data, is_unidir) ==
			   SESSION_E_NOSESSION &&
			 !stream && !data,
		       "deferred accept cannot open a stream on a closing connection");
	  QUICLY_TEST (quicly_num_streams (conn) == 1 - sent_close,
		       "rejected stream open preserves the engine stream count");
	  num_packets = ARRAY_LEN (packets);
	  if (!sent_close)
	    {
	      QUICLY_TEST (send (conn, &dest, &src, packets, &num_packets, buf, sizeof (buf)) ==
			       0 &&
			     num_packets > 0 && quicly_num_streams (conn) == 0,
			   "first close send destroys the existing stream");
	      clock.now = first_timeout (conn);
	      QUICLY_TEST (clock.now != INT64_MAX, "closing expiry is scheduled");
	    }
	  else
	    QUICLY_TEST (send (conn, &dest, &src, packets, &num_packets, buf, sizeof (buf)) ==
			     QUICLY_ERROR_FREE_CONNECTION &&
			   num_packets == 0,
			 "closing timer expires without live streams or an abort");
	}
      free_conn (conn);
      conn = NULL;
      QUICLY_TEST (count.count == 0, "closed engine connection is released once");
    }

done:
  if (conn && free_conn)
    free_conn (conn);
  return res;
}

static void
quicly_test_free_timer_wheel (quic_timer_wheel_t *wheel)
{
  /* These fixtures own all the wheel's backing allocations. */
  pool_free (wheel->timers);
  vec_free (wheel->expired_timer_handles);
  clib_bitmap_free (wheel->fast_slot_bitmap);
}

static int
quicly_test_rx_credit (vlib_main_t *vm, quic_quicly_main_t *qqm,
		       const quicly_stream_callbacks_t *callbacks, const quic_engine_vft_t *engine)
{
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = { .segment_type = SSVM_SEGMENT_PRIVATE,
				      .segment_size = 1 << 20,
				      .segment_name = "quicly-rx-credit" };
  fifo_segment_t *fs = NULL;
  svm_fifo_t *txf = NULL;
  quicly_context_t *spec, context;
  ptls_context_t tls = {};
  ptls_get_time_t *get_time;
  typeof (quicly_connect) *connect;
  typeof (quicly_open_stream) *open_stream;
  typeof (quicly_recvstate_update) *receive;
  typeof (quicly_free) *free_conn;
  typeof (quicly_amend_ptls_context) *amend;
  typeof (tw_timer_wheel_init_quic_twslov) *wheel_init;
  typeof (quic_conn_tx_timer_stop) *stop_timer;
  quicly_test_credit_stream_t opened = { .super = { quicly_test_credit_open } };
  quicly_cid_plaintext_t cid = {};
  struct sockaddr_in peer = { .sin_family = AF_INET,
			      .sin_port = 1234,
			      .sin_addr.s_addr = clib_host_to_net_u32 (0x7f000001) };
  quicly_conn_t *conn = NULL;
  quicly_stream_t *stream;
  session_t *session = NULL;
  svm_fifo_shared_t shared = { .size = 4096 };
  svm_fifo_t fifo = { .shr = &shared };
  u8 emitted[4];
  u32 thread = vlib_get_thread_index (), parent_index = ~0, stream_index = ~0;
  quic_worker_ctx_t *wc = &qqm->qm->wrk_ctx[thread];
  quic_ctx_t *parent, *child;
  int res = 0;

#define CREDIT_SYMBOL(symbol) vlib_get_plugin_symbol ("quic_quicly_plugin.so", #symbol)
  spec = CREDIT_SYMBOL (quicly_spec_context);
  connect = CREDIT_SYMBOL (quicly_connect);
  open_stream = CREDIT_SYMBOL (quicly_open_stream);
  receive = CREDIT_SYMBOL (quicly_recvstate_update);
  free_conn = CREDIT_SYMBOL (quicly_free);
  amend = CREDIT_SYMBOL (quicly_amend_ptls_context);
  tls.random_bytes = CREDIT_SYMBOL (ptls_openssl_random_bytes);
  tls.key_exchanges = CREDIT_SYMBOL (ptls_openssl_key_exchanges);
  tls.cipher_suites = CREDIT_SYMBOL (ptls_openssl_cipher_suites);
  get_time = CREDIT_SYMBOL (ptls_get_time);
#undef CREDIT_SYMBOL
  wheel_init = vlib_get_plugin_symbol ("quic_plugin.so", "tw_timer_wheel_init_quic_twslov");
  stop_timer = vlib_get_plugin_symbol ("quic_plugin.so", "quic_conn_tx_timer_stop");
  QUICLY_TEST (spec && connect && open_stream && receive && free_conn && amend &&
		 tls.random_bytes && tls.key_exchanges && tls.cipher_suites && get_time &&
		 wheel_init && stop_timer,
	       "RX credit fixture symbols loaded");
  tls.get_time = get_time;
  amend (&tls);
  context = *spec;
  context.tls = &tls;
  context.stream_open = &opened.super;
  context.transport_params.max_stream_data.bidi_local = shared.size;
  QUICLY_TEST (connect (&conn, &context, "localhost", (void *) &peer, NULL, &cid,
			ptls_iovec_init (NULL, 0), NULL, NULL, NULL) == 0,
	       "RX credit engine connection created");
  QUICLY_TEST (open_stream (conn, &stream, 0) == 0, "RX credit stream created");
  fifo_segment_main_init (&fsm, 0);
  QUICLY_TEST (fifo_segment_create (&fsm, &args) == 0, "RX credit FIFO segment created");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  txf = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  QUICLY_TEST (txf != NULL, "RX credit TX FIFO allocated");
  parent_index = quic_ctx_alloc (qqm->qm, thread);
  stream_index = quic_ctx_alloc (qqm->qm, thread);
  parent = pool_elt_at_index (wc->ctx_pool, parent_index);
  child = pool_elt_at_index (wc->ctx_pool, stream_index);
  parent->conn = conn;
  parent->conn_state = QUIC_CONN_STATE_HANDSHAKE;
  parent->c_s_index = QUIC_SESSION_INVALID;
  child->stream = stream;
  child->quic_connection_ctx_id = parent_index;
  session = session_alloc (thread);
  session->connection_index = stream_index;
  session->rx_fifo = &fifo;
  session->tx_fifo = txf;
  child->c_s_index = session->session_index;
  child->flags = QUIC_F_IS_STREAM | QUIC_F_STREAM_TX_DRAINED;
  opened.data.ctx_id = stream_index;
  opened.data.thread_index = thread;
  wheel_init (&wc->timer_wheel, NULL, QUIC_TIMER_INTERVAL, ~0);
  wc->time_now = tls.get_time->cb (tls.get_time);
  for (u32 i = 0; i < 4; i++)
    {
      size_t length = shared.size;
      if (i == 1)
	{
	  QUICLY_TEST (svm_fifo_enqueue (txf, 4, (u8 *) "data") == 4, "first TX data queued");
	  QUICLY_TEST (engine->stream_tx (child, session) == 1 &&
			 !(child->flags & QUIC_F_STREAM_TX_DRAINED),
		       "first write leaves the drained state");
	  stop_timer (wc, parent);
	}
      else if (i == 2)
	{
	  size_t emitted_len = sizeof (emitted);
	  int wrote_all = 0;
	  callbacks->on_send_emit (stream, 0, emitted, &emitted_len, &wrote_all);
	  QUICLY_TEST (emitted_len == 4 && wrote_all && !memcmp (emitted, "data", 4) &&
			 (child->flags & QUIC_F_STREAM_TX_DRAINED),
		       "emitting all TX data restores the drained state");
	  callbacks->on_send_shift (stream, emitted_len);
	}
      else if (i == 3)
	{
	  engine->proto_on_half_close (stream_index, thread, 0 /* is_rx */);
	  QUICLY_TEST ((child->flags & QUIC_F_APP_CLOSED_TX) &&
			 (child->flags & QUIC_F_STREAM_TX_DRAINED),
		       "TX shutdown preserves the drained state");
	  stop_timer (wc, parent);
	}
      uint64_t offset = stream->recvstate.data_off;
      QUICLY_TEST (receive (&stream->recvstate, &offset, &length, 0, offset + 32) == 0,
		   "RX credit data received");
      opened.data.app_rx_data_len = length; /* The application drained the FIFO. */
      engine->ack_rx_data (session);
      QUICLY_TEST (stream->recvstate.data_off == (i + 1) * shared.size,
		   "application consumption advances the receive window");
      if (i == 1)
	QUICLY_TEST (parent->timers[QUIC_TIMER_TX] == QUIC_TIMER_HANDLE_INVALID,
		     "active TX avoids an RX credit timer update");
      else
	QUICLY_TEST (parent->timers[QUIC_TIMER_TX] != QUIC_TIMER_HANDLE_INVALID,
		     "idle RX credit rearms TX before first write, after drain and after shutdown");
      stop_timer (wc, parent);
    }
done:
  if (conn)
    free_conn (conn);
  if (session)
    session_free (session);
  if (stream_index != ~0)
    quic_ctx_free (qqm->qm, pool_elt_at_index (wc->ctx_pool, stream_index));
  if (parent_index != ~0)
    {
      parent = pool_elt_at_index (wc->ctx_pool, parent_index);
      stop_timer (wc, parent);
      quic_ctx_free (qqm->qm, parent);
    }
  quicly_test_free_timer_wheel (&wc->timer_wheel);
  if (txf)
    fifo_segment_free_fifo (fs, txf);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return res;
}

static int
quicly_test_reset_rx_lookup (vlib_main_t *vm, const quic_engine_vft_t *engine,
			     session_t *udp_session, quic_ctx_t *ctx,
			     const quicly_cid_t *retired_cid)
{
  transport_connection_t *tc = session_get_transport (udp_session);
  transport_connection_t listener_tc;
  session_t *listener = NULL, *replacement = NULL;
  session_worker_t *sw = session_main_get_worker (udp_session->thread_index);
  session_evt_elt_t *head, *evt;
  u8 late_packet[64] = { QUICLY_QUIC_BIT };
  session_dgram_hdr_t hdr = { .data_length = sizeof (late_packet) };
  bool listener_lookup = false, connection_lookup = false;
  int res = 0;

  tc->lcl_ip.ip4.as_u32 = clib_host_to_net_u32 (0xc0000201);
  tc->lcl_port = clib_host_to_net_u16 (4433);
  tc->s_index = udp_session->session_index;
  QUICLY_TEST (!session_lookup_safe4 (tc->fib_index, &tc->lcl_ip.ip4, &tc->rmt_ip.ip4, tc->lcl_port,
				      tc->rmt_port, TRANSPORT_PROTO_UDP, NULL),
	       "test UDP tuple is unused");

  listener = listen_session_alloc (0, udp_session->session_type);
  listener_tc = *tc;
  ip46_address_reset (&listener_tc.rmt_ip);
  listener_tc.rmt_port = 0;
  QUICLY_TEST (!session_lookup_add_connection (&listener_tc, session_handle (listener)),
	       "UDP listener is registered");
  listener_lookup = true;
  QUICLY_TEST (!session_lookup_add_connection (tc, session_handle (udp_session)),
	       "temporary UDP session owns the tuple");
  connection_lookup = true;

  udp_session->session_state = SESSION_STATE_READY;
  udp_session->flags &= ~SESSION_F_APP_CLOSED;
  ctx->conn_state = QUIC_CONN_STATE_OPENED;
  ctx->opaque = QUIC_QUICLY_RX_STATE_ACCEPT;
  clib_memcpy_fast (late_packet + 1, retired_cid->cid, retired_cid->len);
  QUICLY_TEST (svm_fifo_enqueue (udp_session->rx_fifo, sizeof (hdr), (u8 *) &hdr) == sizeof (hdr) &&
		 svm_fifo_enqueue (udp_session->rx_fifo, sizeof (late_packet), late_packet) ==
		   sizeof (late_packet),
	       "late datagram for the retired connection is queued");
  /* Keep the reset queued while checking where a fresh Initial is routed. */
  /* coverity[check_return] - test only needs the event flag set */
  svm_fifo_set_event (udp_session->tx_fifo);
  QUICLY_TEST (engine->udp_session_rx_packets (udp_session) == -1 &&
		 udp_session->session_state == SESSION_STATE_CLOSING &&
		 svm_fifo_max_dequeue (udp_session->tx_fifo) > sizeof (hdr),
	       "temporary UDP session closes with a reset still queued");
  QUICLY_TEST (session_lookup_safe4 (tc->fib_index, &tc->lcl_ip.ip4, &tc->rmt_ip.ip4, tc->lcl_port,
				     tc->rmt_port, TRANSPORT_PROTO_UDP, NULL) == listener,
	       "same-tuple datagrams reach the listener while the reset drains");

  replacement = session_alloc (udp_session->thread_index);
  QUICLY_TEST (!session_lookup_add_connection (tc, session_handle (replacement)) &&
		 !session_lookup_del_session (udp_session) &&
		 session_lookup_safe4 (tc->fib_index, &tc->lcl_ip.ip4, &tc->rmt_ip.ip4,
				       tc->lcl_port, tc->rmt_port, TRANSPORT_PROTO_UDP,
				       NULL) == replacement,
	       "old UDP cleanup preserves the replacement session lookup");

done:
  /* Discard this fixture's close event from the shared test worker queue. */
  head = clib_llist_elt (sw->event_elts, sw->ctrl_head);
  evt = clib_llist_prev (sw->event_elts, evt_list, head);
  if (evt != head && evt->evt.event_type == SESSION_CTRL_EVT_CLOSE &&
      evt->evt.session_handle == session_handle (udp_session))
    {
      clib_llist_remove (sw->event_elts, evt_list, evt);
      clib_llist_put (sw->event_elts, evt);
    }
  if (connection_lookup)
    session_lookup_del_connection (tc);
  if (listener_lookup)
    session_lookup_del_connection (&listener_tc);
  if (replacement)
    session_free (replacement);
  if (listener)
    listen_session_free (listener);
  return res;
}

static int
quicly_test_retired_rx (vlib_main_t *vm, quic_quicly_main_t *qqm, const quic_engine_vft_t *engine)
{
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = { .segment_type = SSVM_SEGMENT_PRIVATE,
				      .segment_size = 1 << 20,
				      .segment_name = "quicly-retired-rx" };
  fifo_segment_t *fs = NULL;
  svm_fifo_t *fifo = NULL, *tx_fifo = NULL;
  quicly_context_t *spec, quicly_ctx;
  ptls_context_t tls = {};
  ptls_get_time_t *get_time;
  typeof (quicly_connect) *connect;
  typeof (quicly_close) *close_conn;
  typeof (quicly_free) *free_conn;
  typeof (quicly_accept) *accept;
  typeof (quicly_send) *send;
  typeof (quicly_receive) *receive;
  typeof (quicly_get_close_reason) *get_close_reason;
  typeof (quicly_get_next_expected_packet_number) *next_packet_number;
  typeof (quicly_encode_close_frame) *encode_close;
  typeof (quicly_get_first_timeout) *first_timeout;
  typeof (quicly_amend_ptls_context) *amend;
  typeof (quicly_decode_packet) *decode;
  typeof (tw_timer_wheel_init_quic_twslov) *wheel_init;
  quicly_test_conn_count_t count = { .super = { quicly_test_conn_count } };
  quicly_cid_plaintext_t cid = {};
  struct sockaddr_in peer = { .sin_family = AF_INET,
			      .sin_port = 1234,
			      .sin_addr.s_addr = clib_host_to_net_u32 (0x7f000001) };
  application_t *app;
  session_t *us = NULL, *app_session = NULL;
  udp_connection_t *udp_conn = NULL;
  session_dgram_hdr_t hdr = { .data_length = 1200 };
  u8 initial[1200] = { 0xc0, 0, 0, 0, 1, 8, [16] = 0x44, [17] = 0x9e };
  u8 reset[5 + QUICLY_STATELESS_RESET_TOKEN_LEN] = { QUICLY_QUIC_BIT };
  session_dgram_hdr_t reset_hdr = { .data_length = sizeof (reset) };
  quicly_decoded_packet_t packet;
  size_t offset = 0;
  quic_ctx_t *ctx;
  quicly_conn_t *conn = NULL, *server = NULL;
  u32 ctx_index = ~0, thread_index = vlib_get_thread_index ();
  u32 crypto_context_index = ~0;
  quic_worker_ctx_t *wc = &qqm->qm->wrk_ctx[thread_index];
  quic_quicly_rx_packet_ctx_t *saved_packets = qqm->rx_packets[thread_index];
  int res = 0;

  qqm->rx_packets[thread_index] = 0;

#define RX_SYMBOL(symbol) vlib_get_plugin_symbol ("quic_quicly_plugin.so", #symbol)
  spec = RX_SYMBOL (quicly_spec_context);
  connect = RX_SYMBOL (quicly_connect);
  close_conn = RX_SYMBOL (quicly_close);
  free_conn = RX_SYMBOL (quicly_free);
  accept = RX_SYMBOL (quicly_accept);
  send = RX_SYMBOL (quicly_send);
  receive = RX_SYMBOL (quicly_receive);
  get_close_reason = RX_SYMBOL (quicly_get_close_reason);
  next_packet_number = RX_SYMBOL (quicly_get_next_expected_packet_number);
  encode_close = RX_SYMBOL (quicly_encode_close_frame);
  first_timeout = RX_SYMBOL (quicly_get_first_timeout);
  amend = RX_SYMBOL (quicly_amend_ptls_context);
  decode = RX_SYMBOL (quicly_decode_packet);
  tls.random_bytes = RX_SYMBOL (ptls_openssl_random_bytes);
  tls.key_exchanges = RX_SYMBOL (ptls_openssl_key_exchanges);
  tls.cipher_suites = RX_SYMBOL (ptls_openssl_cipher_suites);
  get_time = RX_SYMBOL (ptls_get_time);
#undef RX_SYMBOL
  wheel_init = vlib_get_plugin_symbol ("quic_plugin.so", "tw_timer_wheel_init_quic_twslov");
  QUICLY_TEST (spec && connect && close_conn && free_conn && accept && send && receive &&
		 get_close_reason && next_packet_number && encode_close && first_timeout && amend &&
		 decode && tls.random_bytes && tls.key_exchanges && tls.cipher_suites && get_time &&
		 wheel_init,
	       "real engine fixture symbols loaded");
  tls.get_time = get_time;
  amend (&tls);
  quicly_ctx = *spec;
  quicly_ctx.tls = &tls;
  quicly_ctx.update_open_count = &count.super;
  QUICLY_TEST (decode (&quicly_ctx, &packet, initial, sizeof (initial), &offset) != SIZE_MAX &&
		 offset == sizeof (initial) && packet.cid.dest.might_be_client_generated,
	       "late Initial passes packet decoding and pre-accept CID checks");
  QUICLY_TEST (fifo_segment_create (&fsm, &args) == 0, "late packet FIFO segment created");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  QUICLY_TEST (fifo != NULL, "late packet FIFO allocated");
  us = session_alloc (thread_index);
  us->rx_fifo = fifo;
  app = application_get (qqm->qm->app_index);
  us->app_wrk_index = application_get_default_worker (app)->wrk_index;
  /* The UDP close has already been acknowledged. Suppress asynchronous close
   * events into the real session worker while these private pools are in use. */
  us->flags = SESSION_F_APP_CLOSED;
  ctx_index = quic_ctx_alloc (qqm->qm, thread_index);
  us->opaque = ctx_index;
  ctx = pool_elt_at_index (wc->ctx_pool, ctx_index);
  ctx->c_c_index = ctx_index;
  ctx->c_s_index = QUIC_SESSION_INVALID;
  ctx->udp_session_handle = session_handle (us);
  ctx->conn_state = QUIC_CONN_STATE_OPENED;
  ctx->opaque = QUIC_QUICLY_RX_STATE_ACCEPT;
  app->cb_fns.session_disconnect_callback (us);
  QUICLY_TEST (ctx->conn_state == QUIC_CONN_STATE_CLOSED &&
		 ctx->opaque == QUIC_QUICLY_RX_STATE_CLOSED,
	       "UDP disconnect before QUIC acceptance retires the context");

  for (u32 state = QUIC_QUICLY_RX_STATE_ACCEPT; state < QUIC_QUICLY_RX_STATE_DRAINING; state++)
    {
      ctx = pool_elt_at_index (wc->ctx_pool, ctx_index);
      ctx->c_c_index = ctx_index;
      ctx->c_s_index = QUIC_SESSION_INVALID;
      ctx->flags = QUIC_F_NO_APP_SESSION;
      ctx->crypto_context_index = ~0; /* Retired RX must not look up crypto. */
      ctx->udp_session_handle = session_handle (us);
      ctx->opaque = state;
      if (state == QUIC_QUICLY_RX_STATE_ACCEPT)
	{
	  /* State left by quic_accept_timer_expired before UDP cleanup. */
	  ctx->conn_state = QUIC_CONN_STATE_CLOSED;
	}
      else
	{
	  QUICLY_TEST (connect (&conn, &quicly_ctx, "localhost", (void *) &peer, NULL, &cid,
				ptls_iovec_init (NULL, 0), NULL, NULL, NULL) == 0,
		       "real engine connection created");
	  ctx->conn = conn;
	  conn = NULL;
	  QUICLY_TEST (count.count == 1, "engine owns one connection before deletion");
	  ctx->conn_state = QUIC_CONN_STATE_TRANSPORT_CLOSED;
	  engine->transport_closed (ctx);
	  ctx = pool_elt_at_index (wc->ctx_pool, ctx_index);
	  QUICLY_TEST (!ctx->conn && ctx->opaque == QUIC_QUICLY_RX_STATE_CLOSED,
		       "deletion retires RX before UDP context cleanup");
	  QUICLY_TEST (count.count == 0, "deletion releases the real engine connection");
	  engine->transport_closed (ctx);
	  QUICLY_TEST (count.count == 0,
		       "duplicate transport close does not delete the engine twice");
	}

      /* A UDP dequeue event can still dispatch TX before UDP cleanup. */
      engine->send_packets (ctx, 0);
      QUICLY_TEST (!ctx->conn && count.count == 0 &&
		     ctx->timers[QUIC_TIMER_TX] == QUIC_TIMER_HANDLE_INVALID,
		   "late TX without an engine connection does not send or reschedule");

      for (u32 i = 0; i < 2; i++)
	{
	  QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (hdr), (void *) &hdr) == sizeof (hdr),
		       "late datagram header queued");
	  QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (initial), initial) == sizeof (initial),
		       "late long-header datagram queued");
	}
      /* Match session-node builtin RX event consumption before the callback. */
      svm_fifo_set_event (fifo);
      svm_fifo_unset_event (fifo);
      QUICLY_TEST (engine->udp_session_rx_packets (us) == -1, "retired RX is rejected");
      QUICLY_TEST (svm_fifo_max_dequeue (fifo) == 0 && !svm_fifo_has_event (fifo),
		   "all queued datagrams are consumed without a busy RX event");
      QUICLY_TEST (engine->udp_session_rx_packets (us) == -1, "duplicate RX event is harmless");
      QUICLY_TEST (count.count == 0 && pool_elts (wc->ctx_pool) == 1,
		   "late RX creates no engine object and leaves context owned by UDP");
      if (state == QUIC_QUICLY_RX_STATE_ACCEPT)
	QUICLY_TEST (ctx->opaque == QUIC_QUICLY_RX_STATE_ACCEPT && !ctx->conn &&
		       ctx->conn_state == QUIC_CONN_STATE_CLOSED,
		     "late RX does not accept a connection after timeout");
    }

  tx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  QUICLY_TEST (tx_fifo != NULL, "draining TX FIFO allocated");
  us->tx_fifo = tx_fifo;
  udp_conn = udp_connection_alloc (thread_index);
  udp_conn->c_is_ip4 = 1;
  udp_conn->c_rmt_ip4.as_u32 = peer.sin_addr.s_addr;
  udp_conn->c_rmt_port = peer.sin_port;
  us->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_UDP, 1);
  us->connection_index = udp_conn->c_c_index;
  ctx->parent_app_id = qqm->qm->app_index;
  ctx->crypto_owner_app_wrk_id = us->app_wrk_index;
  ctx->ckpair_index = SESSION_INVALID_INDEX;
  ctx->crypto_engine = CRYPTO_ENGINE_PICOTLS;
  u8 key_was_set = app->crypto_ctx.quic_cid_key_set;
  int rv = engine->crypto_context_acquire_connect (ctx);
  if (!key_was_set)
    {
      clib_memset (app->crypto_ctx.quic_cid_key, 0, sizeof (app->crypto_ctx.quic_cid_key));
      app->crypto_ctx.quic_cid_key_set = 0;
    }
  QUICLY_TEST (rv == 0, "crypto context acquired for UDP RX decoding");
  crypto_context_index = ctx->crypto_context_index;
  quic_quicly_crypto_ctx_t *crctx = (quic_quicly_crypto_ctx_t *) engine->crypto_context_get (ctx);
  quicly_ctx.now = crctx->quicly_ctx.now;
  quicly_ctx.closed = crctx->quicly_ctx.closed;
  wheel_init (&wc->timer_wheel, NULL, QUIC_TIMER_INTERVAL, ~0);
  wc->time_now = 1000.25;
  f64 now;
  quicly_ctx.now->cb (quicly_ctx.now, &now);
  QUICLY_TEST (now == 1000.25, "Quicly receives fractional milliseconds from the worker clock");

  u8 invalid_initial[] = { QUICLY_PACKET_TYPE_INITIAL, QUICLY_FRAME_TYPE_MAX_DATA, 0 };
  u8 invalid_handshake[] = {
    QUICLY_PACKET_TYPE_INITIAL,
    QUICLY_FRAME_TYPE_CRYPTO,
    0,
    4, /* CRYPTO frame with four bytes at offset zero. */
    PTLS_HANDSHAKE_TYPE_FINISHED,
    0,
    0,
    0,
  };
  const struct
  {
    ptls_iovec_t packet;
    quicly_error_t error;
    u64 frame_type;
    bool is_transport_error;
  } close_cases[] = {
    { ptls_iovec_init (invalid_initial, sizeof (invalid_initial)),
      QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION, QUICLY_FRAME_TYPE_MAX_DATA, true },
    { ptls_iovec_init (invalid_handshake, sizeof (invalid_handshake)),
      PTLS_ALERT_UNEXPECTED_MESSAGE, QUICLY_FRAME_TYPE_CRYPTO, true },
    { {}, QUICLY_ERROR_STATE_EXHAUSTION, QUICLY_FRAME_TYPE_PADDING, true },
    { {}, PTLS_ERROR_NO_MEMORY, QUICLY_FRAME_TYPE_PADDING, true },
    { {}, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (0x123), UINT64_MAX, false },
  };
  u64 local_errors = wc->stats.counters[QUIC_STAT_LOCAL_TRANSPORT_CLOSE];
  for (u32 i = 0; i < ARRAY_LEN (close_cases); i++)
    {
      QUICLY_TEST (connect (&conn, &quicly_ctx, "localhost", (void *) &peer, NULL, &cid,
			    ptls_iovec_init (NULL, 0), NULL, NULL, NULL) == 0,
		   "connection created for local close telemetry");
      if (close_cases[i].packet.len)
	{
	  /* Feed decrypted test frames to Quicly's regular receive path. */
	  quicly_decoded_packet_t input = {
	    .octets = close_cases[i].packet,
	    .cid.src = ptls_iovec_init (close_cases[i].packet.base, 1),
	    .version = QUICLY_PROTOCOL_VERSION_1,
	    .encrypted_off = 1,
	    .decrypted.pn = 0,
	    ._is_stateless_reset_cached = QUICLY__DECODED_PACKET_CACHED_NOT_STATELESS_RESET,
	  };
	  QUICLY_TEST (receive (conn, NULL, (void *) &peer, &input) == 0,
		       "invalid transport input initiates a local close");
	}
      else
	QUICLY_TEST (close_conn (conn, close_cases[i].error, "test close") == 0,
		     "caller initiates a local close");

      const char *reason;
      int is_remote;
      uint64_t frame_type;
      QUICLY_TEST (quicly_get_state (conn) == QUICLY_STATE_CLOSING,
		   "connection enters the closing state");
      quicly_error_t close_error = get_close_reason (conn, &frame_type, &reason, &is_remote);
      QUICLY_TEST (!is_remote && close_error == close_cases[i].error &&
		     frame_type == close_cases[i].frame_type,
		   "local close reports the expected error and frame type");
      QUICLY_TEST (reason && !strcmp (reason, close_cases[i].packet.len ? "" : "test close"),
		   "local close reports the reason as a NUL-terminated string");
      local_errors += close_cases[i].is_transport_error;
      QUICLY_TEST (wc->stats.counters[QUIC_STAT_LOCAL_TRANSPORT_CLOSE] == local_errors,
		   "local transport errors count once, and application closes are excluded");
      free_conn (conn);
      conn = NULL;
    }

  QUICLY_TEST (connect (&conn, &quicly_ctx, "localhost", (void *) &peer, NULL, &cid,
			ptls_iovec_init (NULL, 0), NULL, NULL, NULL) == 0,
	       "real engine connection created for draining");
  ctx->conn = conn;
  conn = NULL;
  ctx->conn_state = QUIC_CONN_STATE_HANDSHAKE;
  ctx->opaque = QUIC_QUICLY_RX_STATE_HANDSHAKE;

  /* Leave the Initial datagram in the FIFO behind a pending TX event. */
  svm_fifo_set_event (tx_fifo);
  engine->send_packets (ctx, 0);
  QUICLY_TEST (ctx->conn && svm_fifo_max_dequeue (tx_fifo) > 0, "Initial datagram is queued");
  session_dgram_hdr_t empty_hdr = {};
  QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (empty_hdr), (void *) &empty_hdr) ==
		   sizeof (empty_hdr) &&
		 engine->udp_session_rx_packets (us) == 0 && svm_fifo_max_dequeue (fifo) == 0,
	       "header-only datagram is consumed");
  QUICLY_TEST (wc->stats.counters[QUIC_STAT_RX_DGRAMS] == 1 &&
		 wc->stats.counters[QUIC_STAT_RX_DGRAM_EMPTY] == 1 &&
		 wc->stats.counters[QUIC_STAT_RX_BYTES] == 0 &&
		 wc->stats.counters[QUIC_STAT_RX_PACKETS] == 0,
	       "empty RX datagram counts without payload bytes or decoded packets");

  /* The complete header has an unsupported version and a DCID that Quicly cannot decrypt. */
  u8 unknown_version[] = { QUICLY_PACKET_TYPE_HANDSHAKE, 0xfa, 0xfa, 0xfa, 0xfa, 1, 0x11, 1, 0x22 };
  u64 decode_failures = wc->stats.counters[QUIC_STAT_RX_DECODE_FAILED];
  u64 unsupported_versions = wc->stats.counters[QUIC_STAT_RX_UNSUPPORTED_VERSION];
  for (u32 len = 5; len <= sizeof (unknown_version); len++)
    {
      session_dgram_hdr_t version_hdr = { .data_length = len };
      QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (version_hdr), (void *) &version_hdr) ==
		       sizeof (version_hdr) &&
		     svm_fifo_enqueue (fifo, len, unknown_version) == len &&
		     engine->udp_session_rx_packets (us) == 0 && svm_fifo_max_dequeue (fifo) == 0,
		   "unknown-version datagram is consumed");
      if (len < sizeof (unknown_version))
	decode_failures++;
      else
	unsupported_versions++;
      QUICLY_TEST (wc->stats.counters[QUIC_STAT_RX_DECODE_FAILED] == decode_failures &&
		     wc->stats.counters[QUIC_STAT_RX_UNSUPPORTED_VERSION] == unsupported_versions,
		   "unknown version is counted only with a complete invariant header");
    }

  /* Build a routable Initial with a payload too short for header protection. */
  const struct _st_quicly_conn_public_t *handshake_conn = ctx->conn;
  const quicly_cid_t *dcid = quicly_get_original_dcid (ctx->conn);
  u8 short_initial[5 + 2 * (1 + sizeof (dcid->cid)) + 3] = { 0xc0, 0, 0, 0, 1 };
  u8 *p = short_initial + 5;
  QUICLY_TEST (dcid->len <= sizeof (dcid->cid), "Initial connection ID fits the fixture");
  *p++ = dcid->len;
  clib_memcpy_fast (p, dcid->cid, dcid->len);
  p += dcid->len;
  /* Use the peer's current CID as the source CID to keep it unchanged. */
  *p++ = dcid->len;
  clib_memcpy_fast (p, dcid->cid, dcid->len);
  p += dcid->len;
  *p++ = 0; /* token length */
  *p++ = 1; /* protected payload length */
  *p++ = 0; /* protected payload */

  u32 initial_len = p - short_initial;
  session_dgram_hdr_t coalesced_hdr = { .data_length = 2 * initial_len };
  svm_fifo_seg_t segs[] = { { (u8 *) &coalesced_hdr, sizeof (coalesced_hdr) },
			    { short_initial, initial_len },
			    { short_initial, initial_len } };
  QUICLY_TEST (svm_fifo_enqueue_segments (fifo, segs, ARRAY_LEN (segs), 0) ==
		 sizeof (coalesced_hdr) + coalesced_hdr.data_length,
	       "two Initial packets queued in one datagram");
  /* The first packet fills the only slot and the second forces growth. */
  vec_validate (qqm->rx_packets[thread_index], 0);
  u64 failed = handshake_conn->stats.num_packets.decryption_failed;
  QUICLY_TEST (engine->udp_session_rx_packets (us) == 0 && svm_fifo_max_dequeue (fifo) == 0 &&
		 vec_len (qqm->rx_packets[thread_index]) == 2,
	       "RX batch grows to hold both coalesced Initial packets");
  QUICLY_TEST (ctx->conn == handshake_conn &&
		 handshake_conn->stats.num_packets.decryption_failed == failed + 2,
	       "Quicly processes both coalesced Initial packets");

  ctx->conn_state = QUIC_CONN_STATE_ACTIVE_CLOSING;
  QUICLY_TEST (close_conn (ctx->conn, 0, "local close") == 0 &&
		 first_timeout (ctx->conn) <= wc->time_now,
	       "Quicly enters local closing with a pending close frame");
  QUICLY_TEST (wc->stats.counters[QUIC_STAT_LOCAL_TRANSPORT_CLOSE] == local_errors,
	       "closing without an error leaves transport error telemetry unchanged");
  app_session = session_alloc (thread_index);
  app_session->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  app_session->connection_index = ctx_index;
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_PEER_APP_PROTO_ERR_CODE };
  QUICLY_TEST (session_transport_attribute (app_session, 1 /* is_get */, &attr) < 0,
	       "local closing has no peer cause");

  const struct _st_quicly_conn_public_t *closing_conn = ctx->conn;
  const quicly_remote_cid_t *peer_cid = &closing_conn->remote.cid_set.cids[0];
  clib_memcpy_fast (reset + 5, peer_cid->stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN);
  QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (reset_hdr), (void *) &reset_hdr) ==
		   sizeof (reset_hdr) &&
		 svm_fifo_enqueue (fifo, sizeof (reset), reset) == sizeof (reset),
	       "peer stateless reset queued");
  u64 resets = wc->stats.counters[QUIC_STAT_RX_STATELESS_RESET];
  QUICLY_TEST (engine->udp_session_rx_packets (us) == -1 &&
		 ctx->opaque == QUIC_QUICLY_RX_STATE_DRAINING && svm_fifo_max_dequeue (fifo) == 0,
	       "receiving a peer reset enters draining");
  resets++;
  QUICLY_TEST (wc->stats.counters[QUIC_STAT_RX_STATELESS_RESET] == resets,
	       "reset during local closing is counted once");
  QUICLY_TEST (!session_transport_attribute (app_session, 1 /* is_get */, &attr) &&
		 attr.peer_app_proto_err_code ==
		   ((u64) TRANSPORT_PEER_CLOSE_STATELESS_RESET << TRANSPORT_PEER_CLOSE_TYPE_SHIFT),
	       "reset during local closing supplies the peer cause");
  QUICLY_TEST (svm_fifo_max_dequeue (tx_fifo) == 0,
	       "receiving a peer reset purges queued TX and suppresses close output");

  int64_t deadline = first_timeout (ctx->conn);
  QUICLY_TEST (deadline > wc->time_now && deadline < INT64_MAX,
	       "a finite closing deadline remains");
  wc->time_now = deadline - 0.25;
  svm_fifo_unset_event (tx_fifo);
  engine->send_packets (ctx, 0);
  QUICLY_TEST (ctx->conn && count.count == 1 && svm_fifo_max_dequeue (tx_fifo) == 0 &&
		 !svm_fifo_has_event (tx_fifo) &&
		 ctx->timers[QUIC_TIMER_TX] != QUIC_TIMER_HANDLE_INVALID &&
		 first_timeout (ctx->conn) == deadline,
	       "VPP suppresses close output and keeps the sub-millisecond drain timer armed");
  QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (hdr), (void *) &hdr) == sizeof (hdr) &&
		 svm_fifo_enqueue (fifo, sizeof (initial), initial) == sizeof (initial) &&
		 engine->udp_session_rx_packets (us) == -1 && svm_fifo_max_dequeue (fifo) == 0,
	       "VPP discards incoming datagrams while draining");
  wc->time_now = deadline + 0.25;
  engine->send_packets (ctx, 0);
  QUICLY_TEST (!ctx->conn && count.count == 0 && svm_fifo_max_dequeue (tx_fifo) == 0 &&
		 ctx->timers[QUIC_TIMER_TX] == QUIC_TIMER_HANDLE_INVALID,
	       "closing expiry retires VPP's draining connection without output");

  quicly_ctx.cid_encryptor = crctx->quicly_ctx.cid_encryptor;

  const u64 app_error_code = 0x123;
  const size_t reset_lengths[] = { sizeof (reset), QUICLY_STATELESS_RESET_PACKET_MIN_LEN };
  quicly_cid_t retired_cid = {};
  void *conn_data = (void *) (((u64) thread_index << 32) | ctx_index);
  for (u32 i = 0; i < ARRAY_LEN (reset_lengths); i++)
    {
      QUICLY_TEST (connect (&conn, &quicly_ctx, "localhost", (void *) &peer, NULL, &cid,
			    ptls_iovec_init (NULL, 0), NULL, NULL, conn_data) == 0,
		   "real engine connection created for a reset before local close");
      ctx->conn = conn;
      conn = NULL;
      ctx->conn_state = QUIC_CONN_STATE_HANDSHAKE;
      ctx->opaque = QUIC_QUICLY_RX_STATE_HANDSHAKE;
      svm_fifo_set_event (tx_fifo);
      engine->send_packets (ctx, 0);
      QUICLY_TEST (ctx->conn && svm_fifo_max_dequeue (tx_fifo) > 0,
		   "UDP TX is queued before the established connection receives a reset");

      /* Model the post-handshake state with a peer-issued token. */
      struct _st_quicly_conn_public_t *ready_conn = ctx->conn;
      ready_conn->state = QUICLY_STATE_CONNECTED;
      ctx->conn_state = QUIC_CONN_STATE_READY;
      ctx->opaque = QUIC_QUICLY_RX_STATE_READY;
      /* Defer the app close event while accept is pending. */
      app_session->session_state = SESSION_STATE_ACCEPTING;
      ctx->c_s_index = app_session->session_index;
      ctx->app_err_code = app_error_code;
      ctx->peer_close = (quic_peer_close_t) {};
      u8 *peer_token = ready_conn->remote.cid_set.cids[0].stateless_reset_token;
      clib_memset (peer_token, 0x5a, QUICLY_STATELESS_RESET_TOKEN_LEN);

      u8 ready_reset[QUICLY_STATELESS_RESET_PACKET_MIN_LEN] = { QUICLY_QUIC_BIT };
      size_t reset_len = reset_lengths[i];
      size_t token_offset = reset_len - QUICLY_STATELESS_RESET_TOKEN_LEN;
      clib_memcpy_fast (ready_reset + token_offset, peer_token, QUICLY_STATELESS_RESET_TOKEN_LEN);
      if (reset_len == sizeof (ready_reset))
	{
	  const quicly_cid_t *local_cid = &ready_conn->local.cid_set.cids[0].cid;
	  QUICLY_TEST (local_cid->len && local_cid->len < token_offset,
		       "issued local CID fits before the reset token");
	  retired_cid = *local_cid;
	  clib_memcpy_fast (ready_reset + 1, local_cid->cid, local_cid->len);
	  const quicly_cid_plaintext_t *master_id = quicly_get_master_id (ctx->conn);
	  offset = 0;
	  QUICLY_TEST (decode (&crctx->quicly_ctx, &packet, ready_reset, reset_len, &offset) ==
			   reset_len &&
			 packet.cid.dest.plaintext.master_id == master_id->master_id &&
			 packet.cid.dest.plaintext.thread_id == master_id->thread_id,
		       "reset decodes to the local connection ID");
	}

      reset_hdr.data_length = reset_len;
      QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (reset_hdr), (void *) &reset_hdr) ==
		       sizeof (reset_hdr) &&
		     svm_fifo_enqueue (fifo, reset_len, ready_reset) == reset_len,
		   "peer stateless reset queued before local close");
      rv = engine->udp_session_rx_packets (us);
      resets++;
      QUICLY_TEST (wc->stats.counters[QUIC_STAT_RX_STATELESS_RESET] == resets,
		   "reset before local closing is counted once");
      QUICLY_TEST (ctx->conn == ready_conn && ready_conn->state == QUICLY_STATE_DRAINING,
		   "Quicly enters draining on a reset before local close");
      QUICLY_TEST (svm_fifo_max_dequeue (tx_fifo) == 0,
		   "a reset before local close purges queued UDP TX");
      QUICLY_TEST (rv == -1 && ctx->opaque == QUIC_QUICLY_RX_STATE_DRAINING &&
		     svm_fifo_max_dequeue (fifo) == 0,
		   "VPP stops processing UDP RX on the reset connection");
      QUICLY_TEST (app_session->session_state == SESSION_STATE_TRANSPORT_CLOSING,
		   "stateless reset notifies the session of transport closure");
      transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE };
      QUICLY_TEST (!session_transport_attribute (app_session, 1 /* is_get */, &attr) &&
		     attr.app_proto_err_code == app_error_code,
		   "stateless reset preserves the configured application error code");
      attr.type = TRANSPORT_ENDPT_ATTR_PEER_APP_PROTO_ERR_CODE;
      QUICLY_TEST (!session_transport_attribute (app_session, 1 /* is_get */, &attr) &&
		     attr.peer_app_proto_err_code == (u64) TRANSPORT_PEER_CLOSE_STATELESS_RESET
						       << TRANSPORT_PEER_CLOSE_TYPE_SHIFT,
		   "the peer close attribute reports a stateless reset with a zero code");

      ctx->c_s_index = QUIC_SESSION_INVALID;
      ctx->conn_state = QUIC_CONN_STATE_TRANSPORT_CLOSED;
      engine->transport_closed (ctx);
      QUICLY_TEST (!ctx->conn && count.count == 0, "draining connection is released");
    }
  QUICLY_TEST (wc->stats.counters[QUIC_STAT_LOCAL_TRANSPORT_CLOSE] == local_errors,
	       "peer stateless resets leave local transport error telemetry unchanged");

  quicly_ctx.transport_params.max_idle_timeout = 10000;
  QUICLY_TEST (connect (&conn, &quicly_ctx, "localhost", (void *) &peer, NULL, &cid,
			ptls_iovec_init (NULL, 0), NULL, NULL, conn_data) == 0,
	       "real Quicly connection created for idle expiry");
  struct _st_quicly_conn_public_t *idle_conn = (void *) conn;
  ctx->conn = conn;
  conn = NULL;
  ctx->conn_state = QUIC_CONN_STATE_READY;
  ctx->opaque = QUIC_QUICLY_RX_STATE_READY;
  ctx->flags = 0;
  ctx->c_s_index = app_session->session_index;
  app_session->session_state = SESSION_STATE_ACCEPTING;
  svm_fifo_set_event (tx_fifo);
  engine->send_packets (ctx, 0);
  QUICLY_TEST (ctx->conn == idle_conn && svm_fifo_max_dequeue (tx_fifo) > 0,
	       "sending arms the real Quicly idle timeout");
  svm_fifo_dequeue_drop_all (tx_fifo);
  wc->time_now += quicly_ctx.transport_params.max_idle_timeout + 1;
  idle_conn->state = QUICLY_STATE_CONNECTED;
  engine->send_packets (ctx, 0);
  const char *idle_reason;
  QUICLY_TEST (ctx->conn == idle_conn && idle_conn->state == QUICLY_STATE_DRAINING &&
		 idle_conn->stats.num_handshake_timeouts == 0 &&
		 ctx->conn_state == QUIC_CONN_STATE_PASSIVE_CLOSING_QUIC_CLOSED &&
		 app_session->session_state == SESSION_STATE_TRANSPORT_CLOSING,
	       "idle expiry leaves the connection waiting for the app to close");
  get_close_reason (ctx->conn, NULL, &idle_reason, NULL);
  QUICLY_TEST (!idle_reason, "Quicly does not store a close reason on idle expiry");

  u64 no_memory = wc->stats.counters[QUIC_STAT_ENGINE_NO_MEMORY];
  engine->send_packets (ctx, 0);
  QUICLY_TEST (ctx->conn == idle_conn && svm_fifo_max_dequeue (tx_fifo) == 0 &&
		 wc->stats.counters[QUIC_STAT_ENGINE_NO_MEMORY] == no_memory,
	       "late TX preserves the idle connection without recording an allocation failure");
  QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (hdr), (void *) &hdr) == sizeof (hdr) &&
		 svm_fifo_enqueue (fifo, sizeof (initial), initial) == sizeof (initial) &&
		 engine->udp_session_rx_packets (us) == -1 && svm_fifo_max_dequeue (fifo) == 0 &&
		 ctx->conn == idle_conn &&
		 wc->stats.counters[QUIC_STAT_ENGINE_NO_MEMORY] == no_memory,
	       "late RX is discarded while the idle connection awaits app close");
  ctx->c_s_index = QUIC_SESSION_INVALID;
  engine->proto_on_close (ctx_index, thread_index);
  QUICLY_TEST (!ctx->conn && count.count == 0, "app close releases the idle connection");

  /* Deliver a server handshake flight so the client can receive 1-RTT closes. */
  tls.pre_shared_key.identity = ptls_iovec_init ("vpp", 3);
  tls.pre_shared_key.secret = ptls_iovec_init ("quic close test", 15);
  tls.pre_shared_key.hash = tls.cipher_suites[0]->hash;
  quicly_cid_plaintext_t server_cid = cid;
  server_cid.master_id++;
  const struct
  {
    bool application;
    u64 error_code;
  } peer_close_cases[] = {
    { false, 0 },
    { false, CLIB_U64_MAX >> 2 },
    { true, 0 },
    { true, CLIB_U64_MAX >> 2 },
  };
  for (u32 i = 0; i < ARRAY_LEN (peer_close_cases); i++)
    {
      QUICLY_TEST (connect (&conn, &quicly_ctx, "localhost", (void *) &peer, NULL, &cid,
			    ptls_iovec_init (NULL, 0), NULL, NULL, conn_data) == 0,
		   "engine connection created for peer close");
      ctx->conn = conn;
      conn = NULL;
      ctx->conn_state = QUIC_CONN_STATE_READY;
      ctx->c_s_index = app_session->session_index;
      ctx->opaque = QUIC_QUICLY_RX_STATE_READY;
      ctx->flags = 0;
      ctx->peer_close = (quic_peer_close_t) {};
      app_session->session_state = SESSION_STATE_ACCEPTING;
      transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_PEER_APP_PROTO_ERR_CODE };
      QUICLY_TEST (session_transport_attribute (app_session, 1 /* is_get */, &attr) < 0,
		   "an open connection has no peer close");

      quicly_address_t dest, src;
      struct iovec datagrams[4];
      u8 buf[ARRAY_LEN (datagrams) * QUIC_MAX_PACKET_SIZE];
      size_t num_datagrams = ARRAY_LEN (datagrams);
      QUICLY_TEST (send (ctx->conn, &dest, &src, datagrams, &num_datagrams, buf, sizeof (buf)) ==
		       0 &&
		     num_datagrams == 1,
		   "client sends an Initial for the peer close test");
      offset = 0;
      QUICLY_TEST (decode (&quicly_ctx, &packet, datagrams[0].iov_base, datagrams[0].iov_len,
			   &offset) != SIZE_MAX &&
		     accept (&server, &quicly_ctx, NULL, (void *) &peer, &packet, NULL, &server_cid,
			     NULL, NULL) == 0,
		   "server accepts the client Initial");
      wc->time_now += 1.0;
      num_datagrams = ARRAY_LEN (datagrams);
      QUICLY_TEST (send (server, &dest, &src, datagrams, &num_datagrams, buf, sizeof (buf)) == 0 &&
		     num_datagrams > 0,
		   "server sends its handshake flight");
      for (size_t d = 0; d < num_datagrams; d++)
	for (offset = 0; offset < datagrams[d].iov_len;)
	  QUICLY_TEST (decode (&quicly_ctx, &packet, datagrams[d].iov_base, datagrams[d].iov_len,
			       &offset) != SIZE_MAX &&
			 receive (ctx->conn, NULL, (void *) &peer, &packet) == 0,
		       "client receives a server handshake packet");
      free_conn (server);
      server = NULL;

      u64 error_code = peer_close_cases[i].error_code;
      u8 close_packet[1 + 1 + 8 + 1 + 1] = { QUICLY_QUIC_BIT };
      u64 frame_type = peer_close_cases[i].application ? UINT64_MAX : QUICLY_FRAME_TYPE_PADDING;
      u8 *end = encode_close (close_packet + 1, error_code, frame_type, "");
      uint64_t pn = next_packet_number (ctx->conn);
      QUICLY_TEST (pn != UINT64_MAX, "client has application packet number space");
      quicly_decoded_packet_t input = {
	.octets = ptls_iovec_init (close_packet, end - close_packet),
	.encrypted_off = 1,
	.decrypted.pn = pn,
	._is_stateless_reset_cached = QUICLY__DECODED_PACKET_CACHED_NOT_STATELESS_RESET,
      };
      QUICLY_TEST (receive (ctx->conn, NULL, (void *) &peer, &input) == 0 &&
		     quicly_get_state (ctx->conn) == QUICLY_STATE_DRAINING,
		   "Quicly receives the decrypted peer close frame");
      QUICLY_TEST (app_session->session_state == SESSION_STATE_TRANSPORT_CLOSING,
		   "peer close notifies the app session");
      transport_peer_close_type_t type = peer_close_cases[i].application ?
					   TRANSPORT_PEER_CLOSE_APPLICATION :
					   TRANSPORT_PEER_CLOSE_TRANSPORT;
      QUICLY_TEST (!session_transport_attribute (app_session, 1 /* is_get */, &attr) &&
		     (attr.peer_app_proto_err_code >> TRANSPORT_PEER_CLOSE_TYPE_SHIFT) == type &&
		     (attr.peer_app_proto_err_code & TRANSPORT_PEER_CLOSE_CODE_MASK) == error_code,
		   "the peer close attribute preserves the close type and full code");
      ctx->c_s_index = QUIC_SESSION_INVALID;
      ctx->conn_state = QUIC_CONN_STATE_TRANSPORT_CLOSED;
      engine->transport_closed (ctx);
      QUICLY_TEST (!ctx->conn && count.count == 0, "peer-closed connection is released");
    }
  tls.pre_shared_key = (typeof (tls.pre_shared_key)) {};
  QUICLY_TEST (wc->stats.counters[QUIC_STAT_LOCAL_TRANSPORT_CLOSE] == local_errors,
	       "peer close frames leave local transport error telemetry unchanged");

  /* Exercise accept failures before a QUIC connection is created. */
  u8 early_data[] = { QUICLY_PACKET_TYPE_0RTT, 0, 0, 0, 1, 0, 0, 1, 0 };
  u8 version_negotiation[] = { QUICLY_PACKET_TYPE_INITIAL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
  u8 undersized_initial[] = { QUICLY_PACKET_TYPE_INITIAL, 0, 0, 0, 1, 0, 0, 0, 1, 0 };
  const struct
  {
    svm_fifo_seg_t packet;
    u8 initial_reject;
  } reject_cases[] = {
    { { early_data, sizeof (early_data) }, 0 },
    { { version_negotiation, sizeof (version_negotiation) }, 0 },
    { { undersized_initial, sizeof (undersized_initial) }, 1 },
  };
  u64 initial_rejects = wc->stats.counters[QUIC_STAT_RX_INITIAL_REJECTED];
  for (u32 i = 0; i < ARRAY_LEN (reject_cases); i++)
    {
      hdr.data_length = reject_cases[i].packet.len;
      ctx->conn_state = QUIC_CONN_STATE_OPENED;
      ctx->opaque = QUIC_QUICLY_RX_STATE_ACCEPT;
      QUICLY_TEST (svm_fifo_enqueue (fifo, sizeof (hdr), (void *) &hdr) == sizeof (hdr) &&
		     svm_fifo_enqueue (fifo, hdr.data_length, reject_cases[i].packet.data) ==
		       hdr.data_length,
		   "datagram queued before connection acceptance");
      QUICLY_TEST (engine->udp_session_rx_packets (us) == -1 && svm_fifo_max_dequeue (fifo) == 0,
		   "accept path rejects and consumes the datagram");
      initial_rejects += reject_cases[i].initial_reject;
      QUICLY_TEST (wc->stats.counters[QUIC_STAT_RX_INITIAL_REJECTED] == initial_rejects,
		   "only the supported-version Initial counts as an Initial reject");
    }

  res = quicly_test_reset_rx_lookup (vm, engine, us, ctx, &retired_cid);

done:
  vec_free (qqm->rx_packets[thread_index]);
  qqm->rx_packets[thread_index] = saved_packets;
  if (server)
    free_conn (server);
  if (conn)
    free_conn (conn);
  if (ctx_index != ~0)
    {
      ctx = pool_elt_at_index (wc->ctx_pool, ctx_index);
      if (ctx->conn)
	{
	  ctx->c_s_index = QUIC_SESSION_INVALID;
	  ctx->conn_state = QUIC_CONN_STATE_TRANSPORT_CLOSED;
	  engine->transport_closed (ctx);
	  ctx = pool_elt_at_index (wc->ctx_pool, ctx_index);
	}
      quic_ctx_free (qqm->qm, ctx);
    }
  if (crypto_context_index != ~0)
    engine->crypto_context_release (crypto_context_index, thread_index);
  quicly_test_free_timer_wheel (&wc->timer_wheel);
  if (udp_conn)
    udp_connection_free (udp_conn);
  if (app_session)
    session_free (app_session);
  if (us)
    session_free (us);
  if (tx_fifo)
    fifo_segment_free_fifo (fs, tx_fifo);
  if (fifo)
    fifo_segment_free_fifo (fs, fifo);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  pool_free (fsm.segments);
  vec_free (args.new_segment_indices);
  return res;
}

static clib_error_t *
quicly_test_cancel_rx_complete (vlib_main_t *vm, quic_quicly_main_t *qqm,
				const quicly_stream_callbacks_t *callbacks,
				const quic_engine_vft_t *engine, u32 thread_index)
{
  quic_main_t *qm = qqm->qm;
  session_worker_t *sw = &session_main.wrk[thread_index];
  session_event_t half_close_evts[3], close_evt;
  session_evt_elt_t *head, *elt;
  struct _st_quicly_conn_public_t conn = {};
  quicly_stream_t stream = { .conn = (quicly_conn_t *) &conn };
  quic_stream_data_t data = { .thread_index = thread_index };
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE_RX,
				  .app_proto_err_code_rx = 0x100 };
  session_t *session = session_alloc (thread_index);
  u32 ctx_index = quic_ctx_alloc (qm, thread_index);
  quic_ctx_t *ctx = pool_elt_at_index (qm->wrk_ctx[thread_index].ctx_pool, ctx_index);
  int res = 0;

  ctx->c_c_index = ctx_index;
  ctx->c_s_index = session->session_index;
  ctx->c_proto = TRANSPORT_PROTO_QUIC;
  ctx->flags = QUIC_F_IS_STREAM;
  ctx->stream = &stream;
  ctx->app_err_code = 0x999;
  session->connection_index = ctx_index;
  session->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  session->session_state = SESSION_STATE_READY;
  session->flags |= SESSION_F_RX_READY;
  data.ctx_id = ctx_index;
  stream.data = &data;
  stream.sendstate.final_size = UINT64_MAX;
  QUICLY_TEST (!session_transport_attribute (session, 0, &attr) && ctx->app_err_code_rx == 0x100,
	       "RX error code can be configured");
  QUICLY_TEST (ctx->flags == QUIC_F_IS_STREAM && ctx->app_err_code == 0x999,
	       "setting RX error code does not close RX or change the other error code");
  attr.app_proto_err_code_rx = 1ULL << 62;
  QUICLY_TEST (session_transport_attribute (session, 0, &attr) < 0 && ctx->app_err_code_rx == 0x100,
	       "invalid RX error code leaves the configured value intact");
  session_half_close (session, 1 /* is_rx */);
  session_half_close (session, 0 /* is_rx */);
  session_half_close (session, 1 /* is_rx */);
  QUICLY_TEST (session->flags == SESSION_F_RX_READY,
	       "queuing half-closes leaves session flags unchanged");
  for (u32 i = 0; i < ARRAY_LEN (half_close_evts); i++)
    {
      head = clib_llist_elt (sw->event_elts, sw->ctrl_head);
      elt = clib_llist_next (sw->event_elts, evt_list, head);
      QUICLY_TEST (elt != head, "half-close event is queued");
      half_close_evts[i] = elt->evt;
      clib_llist_remove (sw->event_elts, evt_list, elt);
      clib_llist_put (sw->event_elts, elt);
      QUICLY_TEST (half_close_evts[i].event_type == SESSION_CTRL_EVT_HALF_CLOSE &&
		     half_close_evts[i].session_handle == session_handle (session) &&
		     half_close_evts[i].as_u64[1] == (i != 1),
		   "queued RX/TX/RX half-closes retain their own direction");
    }
  session_close (session);
  elt = clib_llist_next (sw->event_elts, evt_list, head);
  close_evt = elt->evt;
  clib_llist_remove (sw->event_elts, evt_list, elt);
  clib_llist_put (sw->event_elts, elt);
  QUICLY_TEST (close_evt.event_type == SESSION_CTRL_EVT_CLOSE &&
		 close_evt.session_handle == session_handle (session),
	       "full close remains available after RX half-close");
  QUICLY_TEST (ctx->flags == QUIC_F_IS_STREAM, "queuing half-close defers the transport operation");
  attr.type = TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE;
  attr.app_proto_err_code = 0x777;
  QUICLY_TEST (!session_transport_attribute (session, 0, &attr) && ctx->app_err_code_rx == 0x100,
	       "a later reset error code does not overwrite the pending RX error code");
  /* No receive ranges and eos == 0 model a request already received through FIN. */
  engine->proto_on_half_close (ctx_index, thread_index, half_close_evts[0].as_u64[1]);
  tp_vfts[TRANSPORT_PROTO_QUIC].half_close (ctx_index, thread_index, 1 /* is_rx */);
  QUICLY_TEST (ctx->flags == (QUIC_F_IS_STREAM | QUIC_F_APP_CLOSED_RX),
	       "receive cancellation preserves TX and session ownership");
  QUICLY_TEST (!quicly_stop_requested (&stream),
	       "completed receive side does not need STOP_SENDING");
  session->session_state = SESSION_STATE_ACCEPTING;
  callbacks->on_receive (&stream, 0, 0, 0);
  callbacks->on_receive_reset (&stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (0));
  QUICLY_TEST (session->session_state == SESSION_STATE_ACCEPTING,
	       "late FIN/reset after cancellation does not notify the application");
  QUICLY_TEST (ctx->app_err_code == 0x777 && stream.sendstate.final_size == UINT64_MAX,
	       "receive cancellation leaves the send state and error code intact");
  callbacks->on_send_stop (&stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (0x999));
  attr = (transport_endpt_attr_t) { .type = TRANSPORT_ENDPT_ATTR_PEER_APP_PROTO_ERR_CODE,
				    .peer_app_proto_err_code = 0x999 };
  QUICLY_TEST (!session_transport_attribute (session, 1 /* is_get */, &attr) &&
		 attr.peer_app_proto_err_code == 0 && ctx->app_err_code == 0x999,
	       "STOP_SENDING preserves a peer RESET_STREAM code of zero after RX cancellation");

done:
  quic_ctx_free (qm, ctx);
  session_free (session);
  return res ? clib_error_return (0, "receive cancellation test failed") : 0;
}

static int
quicly_test_rx_overlap (vlib_main_t *vm, quic_quicly_main_t *qqm,
			const quicly_stream_callbacks_t *callbacks)
{
  static const u8 payload[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  const u32 fifo_size = 4096, prefix_len = 4, overlap_offset = 2;
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = { .segment_type = SSVM_SEGMENT_PRIVATE,
				      .segment_size = 1 << 20,
				      .segment_name = "quicly-rx-overlap" };
  u32 thread_index = vlib_get_thread_index ();
  quic_main_t *qm = qqm->qm;
  quic_stream_data_t data = { .thread_index = thread_index };
  quicly_stream_t stream = { .data = &data,
			     .recvstate = { .eos = UINT64_MAX, .app_error_code = UINT64_MAX },
			     ._recv_aux = { .window = fifo_size } };
  fifo_segment_t *fs = 0;
  svm_fifo_t *fifo = 0;
  session_t *session = 0;
  quic_ctx_t *ctx = 0;
  u8 received[sizeof (payload)];
  int res = 0;

  fifo_segment_main_init (&fsm, 0);
  QUICLY_TEST (!fifo_segment_create (&fsm, &args), "RX overlap FIFO segment created");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, fifo_size, FIFO_SEGMENT_RX_FIFO);
  QUICLY_TEST (fifo != 0, "RX overlap FIFO allocated");
  session = session_alloc (thread_index);
  session->rx_fifo = fifo;
  /* Model a pending RX event without dispatching app callbacks. */
  session->flags = SESSION_F_RX_READY | SESSION_F_RX_EVT;
  data.ctx_id = quic_ctx_alloc (qm, thread_index);
  ctx = pool_elt_at_index (qm->wrk_ctx[thread_index].ctx_pool, data.ctx_id);
  ctx->c_s_index = session->session_index;

  quicly_bplus_ranges_init (&stream.recvstate.received);
  stream.recvstate.received.first.ranges[0].end = prefix_len;
  callbacks->on_receive (&stream, 0, payload, prefix_len);
  callbacks->on_receive (&stream, overlap_offset, payload + overlap_offset,
			 prefix_len - overlap_offset);
  QUICLY_TEST (svm_fifo_max_dequeue_cons (fifo) == prefix_len,
	       "a fully overlapping receive adds no bytes");
  stream.recvstate.received.first.ranges[0].end = sizeof (payload);
  callbacks->on_receive (&stream, overlap_offset, payload + overlap_offset,
			 sizeof (payload) - overlap_offset);
  QUICLY_TEST (svm_fifo_max_dequeue_cons (fifo) == sizeof (payload) &&
		 svm_fifo_dequeue (fifo, sizeof (received), received) == sizeof (received) &&
		 !memcmp (payload, received, sizeof (payload)),
	       "a partially overlapping receive preserves the exact stream bytes");

done:
  if (ctx)
    quic_ctx_free (qm, ctx);
  if (session)
    session_free (session);
  if (fifo)
    fifo_segment_free_fifo (fs, fifo);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  pool_free (fsm.segments);
  vec_free (args.new_segment_indices);
  return res;
}

static int
quicly_test_rx_fin (vlib_main_t *vm, quic_quicly_main_t *qqm,
		    const quicly_stream_callbacks_t *callbacks, const quic_engine_vft_t *engine)
{
  static const struct
  {
    const char *name;
    u32 body_len;
    u8 tx_shutdown;
    u8 pending_tx;
    u8 fin_with_data;
    u8 cancel_rx;
    u8 stop_sending;
  } tests[] = {
    { "empty FIN with TX open", 0, 0, 0, 0, 0, 0 },
    { "empty FIN after TX shutdown", 0, 1, 0, 0, 0, 0 },
    { "DATA and FIN after TX shutdown", 4, 1, 0, 1, 0, 0 },
    { "FIN with a full RX FIFO", 4096, 1, 0, 0, 0, 0 },
    { "empty FIN with TX awaiting acknowledgment", 0, 1, 1, 0, 0, 0 },
    { "DATA and FIN with TX awaiting acknowledgment", 4, 1, 1, 1, 0, 0 },
    { "FIN after RX cancellation and TX shutdown", 0, 1, 0, 0, 1, 0 },
    { "STOP_SENDING after TX shutdown before empty FIN", 0, 1, 0, 0, 0, 1 },
    { "STOP_SENDING with TX awaiting acknowledgment before empty FIN", 0, 1, 1, 0, 0, 1 },
    { "STOP_SENDING with TX awaiting acknowledgment before DATA and FIN", 4, 1, 1, 1, 0, 1 },
  };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = { .segment_type = SSVM_SEGMENT_PRIVATE,
				      .segment_size = 1 << 20,
				      .segment_name = "quicly-rx-fin" };
  quic_main_t *qm = qqm->qm;
  app_worker_t *app_wrk = application_get_default_worker (application_get (qm->app_index));
  u32 thread_index = vlib_get_thread_index ();
  quic_worker_ctx_t *worker = quic_wrk_ctx_get (qm, thread_index);
  i64 saved_streams = worker->stats.n_streams;
  session_event_t *saved_events = app_wrk->wrk_evts[thread_index];
  session_event_t event;
  struct _st_quicly_conn_public_t conn = {};
  u32 parent_index = quicly_test_parent_alloc (qm, thread_index, &conn);
  quicly_stream_t stream = { .conn = (quicly_conn_t *) &conn };
  quic_stream_data_t *data = 0;
  fifo_segment_t *fs = 0;
  svm_fifo_t *rxf = 0, *txf = 0;
  session_t *session = 0;
  quic_ctx_t *ctx = 0;
  u32 ctx_index, n_events;
  u8 body[4096], received[4096];
  int res = 0;

  /* The CLI barrier protects the real app worker while its event FIFO and the
   * session/context pools are replaced. Inspect notifications without dispatching
   * callbacks into the application's real sessions. */
  app_wrk->wrk_evts[thread_index] = 0;
  session_main.wrk[thread_index].vm = vm;
  fifo_segment_main_init (&fsm, 0);
  QUICLY_TEST (!fifo_segment_create (&fsm, &args), "FIN test FIFO segment created");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  rxf = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  txf = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  QUICLY_TEST (rxf && txf, "FIN test FIFOs allocated");
  session = session_alloc (thread_index);
  session->rx_fifo = rxf;
  session->tx_fifo = txf;
  session->app_wrk_index = app_wrk->wrk_index;
  session->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  for (u32 i = 0; i < sizeof (body); i++)
    body[i] = (i * 17 + 3) & 0xff;

  for (u32 i = 0; i < ARRAY_LEN (tests); i++)
    {
      vlib_cli_output (vm, "%s", tests[i].name);
      ctx_index = quic_ctx_alloc (qm, thread_index);
      ctx = pool_elt_at_index (worker->ctx_pool, ctx_index);
      ctx->c_c_index = ctx_index;
      ctx->c_s_index = session->session_index;
      ctx->c_proto = TRANSPORT_PROTO_QUIC;
      ctx->c_flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
      session->connection_index = ctx_index;
      stream = (quicly_stream_t) { .conn = (quicly_conn_t *) &conn };
      data = clib_mem_alloc (sizeof (*data));
      clib_memset (data, 0, sizeof (*data));
      data->ctx_id = ctx_index;
      data->thread_index = thread_index;
      stream.data = data;
      stream._recv_aux.window = 4096;
      quicly_bplus_ranges_init (&stream.recvstate.received);
      stream.recvstate.eos = UINT64_MAX;
      stream.recvstate.app_error_code = UINT64_MAX;
      stream.sendstate.app_error_code = UINT64_MAX;
      stream.sendstate.final_size = tests[i].tx_shutdown ? 0 : UINT64_MAX;
      ctx->flags = QUIC_F_IS_STREAM;
      ctx->stream = &stream;
      ctx->bytes_written = 0;
      session->session_state = SESSION_STATE_READY;
      session->flags = SESSION_F_RX_READY;
      worker->stats.n_streams = 1;
      if (tests[i].tx_shutdown)
	ctx->flags |= QUIC_F_APP_CLOSED_TX;
      if (tests[i].pending_tx)
	{
	  QUICLY_TEST (svm_fifo_enqueue (txf, 4, body) == 4, "unacknowledged TX bytes queued");
	  data->app_tx_data_len = 4;
	  stream.sendstate.final_size = UINT64_MAX;
	  ctx->flags &= ~QUIC_F_APP_CLOSED_TX;
	  ctx->flags |= QUIC_F_STREAM_TX_DRAINED;
	  engine->proto_on_half_close (ctx_index, thread_index, 0 /* is_rx */);
	  QUICLY_TEST ((ctx->flags & QUIC_F_APP_CLOSED_TX) &&
			 stream.sendstate.final_size == UINT64_MAX,
		       "TX half-close waits for acknowledgment before sending FIN");
	}
      if (tests[i].cancel_rx)
	ctx->flags |= QUIC_F_APP_CLOSED_RX;

      if (tests[i].stop_sending)
	{
	  ctx->app_err_code = 0x999;
	  callbacks->on_send_stop (&stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE (0x100));
	  QUICLY_TEST (session->session_state == SESSION_STATE_READY &&
			 clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 0 &&
			 !(ctx->c_flags & TRANSPORT_CONNECTION_F_ERROR) &&
			 ctx->app_err_code == 0x999,
		       "STOP_SENDING after TX shutdown preserves response RX and its error code");
	}

      callbacks->on_receive (&stream, 0, 0, 0);
      QUICLY_TEST (session->session_state == SESSION_STATE_READY &&
		     clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 0,
		   "no EOF notification before receive transfer completes");
      if (tests[i].body_len && !tests[i].fin_with_data)
	{
	  stream.recvstate.received.first.ranges[0].end = tests[i].body_len;
	  callbacks->on_receive (&stream, 0, body, tests[i].body_len);
	  QUICLY_TEST (session->session_state == SESSION_STATE_READY &&
			 svm_fifo_max_enqueue_prod (rxf) == 0,
		       "received body fills RX FIFO without completing the message");
	}
      stream.recvstate.received.first.ranges[0].end = tests[i].body_len;
      stream.recvstate.eos = tests[i].body_len;
      callbacks->on_receive (&stream, 0, tests[i].fin_with_data ? body : 0,
			     tests[i].fin_with_data ? tests[i].body_len : 0);
      n_events = tests[i].cancel_rx ? 0 : 1 + !!tests[i].body_len;
      QUICLY_TEST (session->session_state ==
		     (tests[i].cancel_rx ? SESSION_STATE_READY : SESSION_STATE_TRANSPORT_CLOSING),
		   "FIN notifies receive EOF independently of TX shutdown");
      QUICLY_TEST (clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == n_events,
		   "FIN queues exactly one disconnect event unless RX was cancelled");
      if (n_events)
	{
	  if (tests[i].body_len)
	    {
	      clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	      QUICLY_TEST (event.event_type == SESSION_IO_EVT_RX,
			   "body data event precedes disconnect");
	    }
	  clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	  QUICLY_TEST (event.event_type == SESSION_CTRL_EVT_DISCONNECTED,
		       "disconnect follows any RX data event");
	}
      QUICLY_TEST (ctx->stream == &stream && !(ctx->flags & QUIC_F_APP_CLOSED) &&
		     svm_fifo_max_dequeue_cons (txf) == (tests[i].pending_tx ? 4 : 0),
		   "receive EOF preserves the engine stream and pending TX bytes");
      callbacks->on_receive (&stream, 0, 0, 0);
      QUICLY_TEST (clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 0,
		   "repeated FIN does not duplicate disconnect");
      if ((!tests[i].pending_tx && !tests[i].cancel_rx) || tests[i].stop_sending)
	{
	  callbacks->on_destroy (&stream, 0);
	  data = 0;
	  stream.data = 0;
	  ctx = pool_is_free_index (worker->ctx_pool, ctx_index) ?
		  0 :
		  pool_elt_at_index (worker->ctx_pool, ctx_index);
	  QUICLY_TEST (ctx != 0,
		       "stream destruction preserves application ownership until RX is read");
	  QUICLY_TEST (clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 0,
		       "later stream destruction does not duplicate disconnect");
	}
      if (tests[i].body_len)
	QUICLY_TEST (svm_fifo_dequeue (rxf, tests[i].body_len, received) == tests[i].body_len &&
		       !memcmp (body, received, tests[i].body_len),
		     "all body bytes remain readable after EOF");
      if (!data)
	{
	  /* Reading the preserved response must still allow the application to
	   * confirm close and retire the detached stream through queued cleanup. */
	  session->session_state = SESSION_STATE_APP_CLOSED;
	  engine->proto_on_close (ctx_index, thread_index);
	  QUICLY_TEST (!pool_is_free_index (worker->ctx_pool, ctx_index) &&
			 clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 3,
		       "half-closed app confirmation retains context for queued cleanup");
	  clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	  QUICLY_TEST (event.event_type == SESSION_CTRL_EVT_TRANSPORT_CLOSED,
		       "half-closed app confirmation reports full closure before cleanup");
	  clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	  QUICLY_TEST (event.event_type == SESSION_CTRL_EVT_CLEANUP &&
			 event.as_u64[0] >> 32 == SESSION_CLEANUP_TRANSPORT && event.as_u64[1],
		       "half-closed stream queues its transport destructor");
	  transport_cleanup_cb ((void *) event.as_u64[1], session_get_transport (session));
	  ctx = 0;
	  clib_fifo_sub1 (app_wrk->wrk_evts[thread_index], event);
	  QUICLY_TEST (pool_is_free_index (worker->ctx_pool, ctx_index) &&
			 event.event_type == SESSION_CTRL_EVT_CLEANUP &&
			 event.as_u64[0] >> 32 == SESSION_CLEANUP_SESSION &&
			 !clib_fifo_elts (app_wrk->wrk_evts[thread_index]),
		       "half-closed stream releases transport before application session cleanup");
	}
      svm_fifo_dequeue_drop_all (txf);
      clib_fifo_free (app_wrk->wrk_evts[thread_index]);
      if (data)
	{
	  clib_mem_free (data);
	  data = 0;
	  quic_ctx_free (qm, ctx);
	  ctx = 0;
	}
    }

done:
  worker->stats.n_streams = saved_streams;
  clib_fifo_free (app_wrk->wrk_evts[thread_index]);
  app_wrk->wrk_evts[thread_index] = saved_events;
  if (data)
    clib_mem_free (data);
  if (ctx)
    quic_ctx_free (qm, ctx);
  quic_ctx_free (qm, pool_elt_at_index (worker->ctx_pool, parent_index));
  if (session)
    session_free (session);
  if (rxf)
    fifo_segment_free_fifo (fs, rxf);
  if (txf)
    fifo_segment_free_fifo (fs, txf);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  pool_free (fsm.segments);
  vec_free (args.new_segment_indices);
  return res;
}

static clib_error_t *
quicly_test (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  quic_main_t *qm, *saved_qm;
  quic_quicly_main_t *qqm;
  quic_engine_vft_t **engines;
  const quicly_stream_callbacks_t *callbacks;
  quic_worker_ctx_t *workers = 0, *saved_workers;
  session_worker_t *sessions = 0, *saved_sessions;
  clib_error_t *cancel_error = 0;
  const u64 stream_ids[] = { 0, 2, (1ULL << 32) | 3 }; /* bidi, sending uni, receiving uni */
  int res = 0;
  enum
  {
    TEST_NONE,
    TEST_STREAM_CLOSE,
    TEST_STREAM_RESET,
    TEST_CONNECTION_CLOSE,
    TEST_RX,
    TEST_CANCEL_RX,
    TEST_RX_FIN,
    TEST_RX_CREDIT,
    TEST_RX_OVERLAP,
    TEST_CERTIFICATES,
    TEST_ALL,
  } test = TEST_NONE;

  if (unformat (input, "stream-close"))
    test = TEST_STREAM_CLOSE;
  else if (unformat (input, "stream-reset"))
    test = TEST_STREAM_RESET;
  else if (unformat (input, "connection-close"))
    test = TEST_CONNECTION_CLOSE;
  else if (unformat (input, "rx-fin"))
    test = TEST_RX_FIN;
  else if (unformat (input, "rx-credit"))
    test = TEST_RX_CREDIT;
  else if (unformat (input, "rx-overlap"))
    test = TEST_RX_OVERLAP;
  else if (unformat (input, "rx"))
    test = TEST_RX;
  else if (unformat (input, "cancel-rx"))
    test = TEST_CANCEL_RX;
  else if (unformat (input, "certificates"))
    test = TEST_CERTIFICATES;
  else if (unformat (input, "all"))
    test = TEST_ALL;
  if (test == TEST_NONE || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected exactly one of stream-close, stream-reset, "
				 "connection-close, rx, cancel-rx, rx-fin, "
				 "rx-credit, rx-overlap, certificates or all");
  if (test == TEST_CERTIFICATES || test == TEST_ALL)
    {
      if (quicly_test_certificates (vm))
	return clib_error_return (0, "quicly certificate unit test failed");
      if (test == TEST_CERTIFICATES)
	{
	  vlib_cli_output (vm, "SUCCESS");
	  return 0;
	}
    }
  QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO ("quic_plugin.so", quic_main, qm);
  QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO ("quic_plugin.so", quic_engine_vfts, engines);
  QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO ("quic_quicly_plugin.so", quic_quicly_main, qqm);
  QUIC_LOAD_SYMBOL_FROM_PLUGIN_TO ("quic_quicly_plugin.so", quic_quicly_stream_callbacks,
				   callbacks);
  if ((test == TEST_RX || test == TEST_RX_FIN || test == TEST_RX_CREDIT ||
       test == TEST_RX_OVERLAP || test == TEST_STREAM_RESET || test == TEST_ALL) &&
      (qm->app_index == APP_INVALID_INDEX || !qm->engine_is_initialized[QUIC_ENGINE_QUICLY]))
    return clib_error_return (0, "QUIC RX tests require an enabled quicly engine (session enable)");
  if (vec_len (*engines) <= QUIC_ENGINE_QUICLY)
    return clib_error_return (0, "QUIC engine is not registered");
  saved_workers = qm->wrk_ctx;
  saved_sessions = session_main.wrk;
  saved_qm = qqm->qm;
  vec_validate_aligned (workers, 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (sessions, 1, CLIB_CACHE_LINE_BYTES);
  for (u32 i = 0; i < 2; i++)
    {
      pool_alloc_aligned (workers[i].ctx_pool, 2 * POOL_REALLOC_SAFE_ELT_THRESH,
			  CLIB_CACHE_LINE_BYTES);
      pool_alloc_aligned (sessions[i].sessions, 2 * POOL_REALLOC_SAFE_ELT_THRESH,
			  CLIB_CACHE_LINE_BYTES);
      sessions[i].ctrl_head = clib_llist_make_head (sessions[i].event_elts, evt_list);
    }
  /* CLI worker barrier protects the temporary session/context pools. */
  qm->wrk_ctx = workers;
  session_main.wrk = sessions;
  qqm->qm = qm;
  if (test == TEST_CONNECTION_CLOSE || test == TEST_ALL)
    res = quicly_test_connection_close (vm, &(*engines)[QUIC_ENGINE_QUICLY]);
  if (!res && (test == TEST_STREAM_CLOSE || test == TEST_ALL))
    for (u32 thread_index = 0; thread_index < 2 && !res; thread_index++)
      for (u32 i = 0; i < ARRAY_LEN (stream_ids) && !res; i++)
	for (u32 order = 0; order < 3 && !res; order++)
	  res = quicly_test_stream_close (vm, qqm, callbacks, &(*engines)[QUIC_ENGINE_QUICLY],
					  thread_index, stream_ids[i], order);
  if (!res && (test == TEST_RX || test == TEST_ALL))
    res = quicly_test_retired_rx (vm, qqm, &(*engines)[QUIC_ENGINE_QUICLY]);
  if (!res && (test == TEST_STREAM_RESET || test == TEST_ALL))
    res = quicly_test_stream_reset (vm, qqm, callbacks, &(*engines)[QUIC_ENGINE_QUICLY]);
  if (test == TEST_CANCEL_RX || test == TEST_ALL)
    for (u32 thread_index = 0; thread_index < 2 && !res; thread_index++)
      {
	cancel_error = quicly_test_cancel_rx_complete (
	  vm, qqm, callbacks, &(*engines)[QUIC_ENGINE_QUICLY], thread_index);
	res = cancel_error != 0;
      }
  if (!res && (test == TEST_RX_FIN || test == TEST_ALL))
    res = quicly_test_rx_fin (vm, qqm, callbacks, &(*engines)[QUIC_ENGINE_QUICLY]);
  if (!res && (test == TEST_RX_CREDIT || test == TEST_ALL))
    res = quicly_test_rx_credit (vm, qqm, callbacks, &(*engines)[QUIC_ENGINE_QUICLY]);
  if (!res && (test == TEST_RX_OVERLAP || test == TEST_ALL))
    res = quicly_test_rx_overlap (vm, qqm, callbacks);
  qm->wrk_ctx = saved_workers;
  session_main.wrk = saved_sessions;
  qqm->qm = saved_qm;
  for (u32 i = 0; i < 2; i++)
    {
      pool_free (workers[i].ctx_pool);
      pool_free (sessions[i].sessions);
      clib_llist_free (sessions[i].event_elts);
      clib_bitmap_free (sessions[i].app_wrks_pending_ntf);
    }
  vec_free (workers);
  vec_free (sessions);
  if (cancel_error)
    return cancel_error;
  if (res)
    return clib_error_return (0, "quicly unit test failed");
  vlib_cli_output (vm, "SUCCESS");
  return 0;
}

VLIB_CLI_COMMAND (quicly_test_command, static) = {
  .path = "test quicly",
  .short_help =
    "test quicly "
    "[stream-close|stream-reset|connection-close|rx|cancel-rx|rx-fin|rx-credit|rx-overlap|"
    "certificates|all]",
  .function = quicly_test,
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Quicly - Unit Test",
  .load_after = "quic_quicly_plugin.so",
  .default_disabled = 1,
};
