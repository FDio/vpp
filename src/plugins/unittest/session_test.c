/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Cisco and/or its affiliates.
 */

#include <arpa/inet.h>
#include <vnet/session/application.h>
#include <vnet/session/application_crypto.h>
#include <vnet/session/application_local.h>
#include <vnet/session/session.h>
#include <vnet/session/session_sdl.h>
#include <vnet/session/transport.h>
#include <vnet/tcp/tcp_inlines.h>
#include <vnet/udp/udp.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <vnet/session/session_rules_table.h>
#include <unittest/session/test_session_helpers.h>

#define SESSION_TEST_I(_cond, _comment, _args...)		\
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

#define SESSION_TEST(_cond, _comment, _args...)                               \
  do                                                                          \
    {                                                                         \
      if (!SESSION_TEST_I (_cond, _comment, ##_args))                         \
	{                                                                     \
	  return 1;                                                           \
	}                                                                     \
    }                                                                         \
  while (0)

#define ST_DBG(_comment, _args...) fformat (stderr, _comment "\n", ##_args);

static void
session_test_cli_input (vlib_main_t *vm, char *cmd)
{
  unformat_input_t input;

  unformat_init_string (&input, cmd, strlen (cmd));
  vlib_cli_input (vm, &input, 0, 0);
  unformat_free (&input);
}

static u32
session_test_rx_chain_prepare (vlib_main_t *vm, u32 *buffers, const u16 *lengths, u32 n_buffers,
			       u8 *data)
{
  vlib_buffer_t *b, *head;
  u32 offset = 0, i;

  for (i = 0; i < n_buffers; i++)
    {
      b = vlib_get_buffer (vm, buffers[i]);
      vlib_buffer_chain_init (b);
      b->current_data = 0;
      b->current_length = lengths[i];
      clib_memcpy_fast (b->data, data + offset, lengths[i]);
      offset += lengths[i];
      if (i + 1 < n_buffers)
	{
	  b->flags |= VLIB_BUFFER_NEXT_PRESENT;
	  b->next_buffer = buffers[i + 1];
	}
    }

  head = vlib_get_buffer (vm, buffers[0]);
  head->total_length_not_including_first_buffer = offset - head->current_length;
  return offset;
}

#define SESSION_TEST_RX_CHAIN_MAX_BUF_LEN 2048

static int
session_test_rx_chain_run (vlib_main_t *vm, transport_connection_t *tc, svm_fifo_t *f, u32 *buffers,
			   u8 *expected, u8 *actual)
{
  const u16 lengths[][4] = { { 0, 0, 1450, 1450 },
			     { SESSION_TEST_RX_CHAIN_MAX_BUF_LEN, SESSION_TEST_RX_CHAIN_MAX_BUF_LEN,
			       0, 1024 },
			     { 128 } };
  const u32 n_buffers[] = { 4, 4, 1 };
  const u16 partial_lengths[] = { 128, 0, 64, 0 };
  const u16 ooo_lengths[] = { 32, 0, 64, 0 };
  const u16 empty_ooo_lengths[] = { 0, 0, 32, 64 };
  const u16 *ooo_cases[] = { ooo_lengths, empty_ooo_lengths, lengths[2] };
  const u32 ooo_n_buffers[] = { 4, 4, 1 };
  svm_fifo_enq_args_t args = {};
  u32 i, len;
  int rv;

  /* Consume the last allocated chunk, leaving no chunk at the producer tail. */
  rv = svm_fifo_enqueue (f, 4096, expected);
  SESSION_TEST (rv == 4096, "filled initial fifo chunk");
  rv = svm_fifo_dequeue_drop (f, 4096);
  SESSION_TEST (rv == 4096 && !f_tail_cptr (f), "empty fifo has no tail chunk");

  for (i = 0; i < ARRAY_LEN (lengths); i++)
    {
      len = session_test_rx_chain_prepare (vm, buffers, lengths[i], n_buffers[i], expected);
      rv = session_enqueue_stream_connection (tc, vlib_get_buffer (vm, buffers[0]), 0, &args);
      SESSION_TEST (rv == len, "rx case %u enqueued %d bytes", i, rv);
      rv = svm_fifo_dequeue (f, len, actual);
      SESSION_TEST (rv == len && !memcmp (actual, expected, len), "rx case %u preserves payload",
		    i);
    }

  /* Partial writes and a full fifo must preserve the successfully copied prefix. */
  svm_fifo_set_size (f, 4096);
  rv = svm_fifo_enqueue (f, 4096 - 64, expected);
  SESSION_TEST (rv == 4096 - 64, "left 64 bytes free in fifo");
  session_test_rx_chain_prepare (vm, buffers, partial_lengths, 4, expected);
  rv = session_enqueue_stream_connection (tc, vlib_get_buffer (vm, buffers[0]), 0, &args);
  SESSION_TEST (rv == 64, "rx chain partially enqueues when fifo fills");
  rv = session_enqueue_stream_connection (tc, vlib_get_buffer (vm, buffers[0]), 0, &args);
  SESSION_TEST (rv == SVM_FIFO_EFULL, "rx chain reports a full fifo");
  rv = svm_fifo_dequeue_drop (f, 4096 - 64);
  SESSION_TEST (rv == 4096 - 64, "dropped original fifo contents");
  rv = svm_fifo_dequeue (f, 64, actual);
  SESSION_TEST (rv == 64 && !memcmp (actual, expected, 64), "partial rx payload preserved");

  /* Filling a gap collects OOO bytes beyond the end of the incoming chain. */
  svm_fifo_set_size (f, 16 << 10);
  rv = svm_fifo_enqueue_with_offset (f, 32, 128, expected + 32);
  SESSION_TEST (rv == 0, "buffered out-of-order data");
  session_test_rx_chain_prepare (vm, buffers, ooo_lengths, 4, expected);
  rv = session_enqueue_stream_connection (tc, vlib_get_buffer (vm, buffers[0]), 0, &args);
  SESSION_TEST (rv == 160 && args.dup_offset == 32 && args.dup_len == 64,
		"rx chain collects out-of-order data, the fifo had %u bytes at %u", args.dup_len,
		args.dup_offset);
  rv = svm_fifo_dequeue (f, 160, actual);
  SESSION_TEST (rv == 160 && !memcmp (actual, expected, 160), "collected rx payload preserved");

  /* Out-of-order input may have empty leading buffers or use a single buffer. */
  for (i = 0; i < ARRAY_LEN (ooo_cases); i++)
    {
      len =
	session_test_rx_chain_prepare (vm, buffers, ooo_cases[i], ooo_n_buffers[i], expected + 32);
      args.offset = 32;
      rv = session_enqueue_stream_connection (tc, vlib_get_buffer (vm, buffers[0]), 0, &args);
      SESSION_TEST (rv == len && svm_fifo_max_dequeue_cons (f) == 0,
		    "out-of-order rx case %u remains unpublished", i);
      rv = svm_fifo_enqueue (f, 32, expected);
      SESSION_TEST (rv == 32 + len, "filled gap before out-of-order rx case %u", i);
      rv = svm_fifo_dequeue (f, 32 + len, actual);
      SESSION_TEST (rv == 32 + len && !memcmp (actual, expected, 32 + len),
		    "out-of-order rx case %u preserves payload", i);
    }

  /* Like a single buffer, an OOO chain is enqueued entirely or not at all. */
  svm_fifo_set_size (f, 4096);
  for (i = 0; i < 2; i++)
    {
      len = session_test_rx_chain_prepare (vm, buffers, ooo_cases[i], 4, expected + 4000);
      args.offset = 4032;
      rv = session_enqueue_stream_connection (tc, vlib_get_buffer (vm, buffers[0]), 0, &args);
      SESSION_TEST (rv == SVM_FIFO_EFULL && !svm_fifo_has_ooo_data (f),
		    "out-of-order rx case %u that does not fit is not enqueued", i);
      args.offset = 4000;
      rv = session_enqueue_stream_connection (tc, vlib_get_buffer (vm, buffers[0]), 0, &args);
      SESSION_TEST (rv == len, "out-of-order rx case %u that fits is enqueued", i);
      SESSION_TEST (args.seg_offset == 4000 && args.seg_len == len && !args.dup_len,
		    "out-of-order rx case %u is one new segment", i);
      rv = svm_fifo_enqueue (f, 4000, expected);
      SESSION_TEST (rv == 4000 + len, "filled gap before out-of-order rx case %u", i);
      rv = svm_fifo_dequeue (f, 4000 + len, actual);
      SESSION_TEST (rv == 4000 + len && !memcmp (actual, expected, 4000 + len),
		    "out-of-order rx case %u fills the fifo and preserves payload", i);
    }

  /* An OOO chain that only repeats queued data changes no segment. */
  rv = svm_fifo_enqueue_with_offset (f, 32, 96, expected + 32);
  SESSION_TEST (rv == 0, "buffered out-of-order data");
  len = session_test_rx_chain_prepare (vm, buffers, ooo_cases[0], 4, expected + 32);
  args.offset = 32;
  rv = session_enqueue_stream_connection (tc, vlib_get_buffer (vm, buffers[0]), 0, &args);
  SESSION_TEST (rv == len && svm_fifo_n_ooo_segments (f) == 1 && args.seg_offset == 32 &&
		  args.seg_len == 96 && args.dup_offset == 32 && args.dup_len == len,
		"out-of-order rx chain that repeats queued data changes no segment");
  rv = svm_fifo_enqueue (f, 32, expected);
  SESSION_TEST (rv == 128, "filled gap before repeated out-of-order data");
  rv = svm_fifo_dequeue (f, 128, actual);
  SESSION_TEST (rv == 128 && !memcmp (actual, expected, 128),
		"repeated out-of-order rx chain preserves payload");
  SESSION_TEST (vec_len (session_main_get_worker (tc->thread_index)->rx_segs) == 0,
		"rx segment vector reset");

  return 0;
}

static int
session_test_rx_chain (vlib_main_t *vm, unformat_input_t *input)
{
  fifo_segment_main_t fsm = { 0 };
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "session-rx-chain",
  };
  transport_connection_t tc = { .thread_index = vlib_get_thread_index () };
  u8 *expected = 0, *actual = 0;
  u32 buffers[4], n_buffers = 0, i;
  fifo_segment_t *fs = 0;
  svm_fifo_t *f = 0;
  session_t *s = 0;
  int rv = 1;

  if (vlib_buffer_get_default_data_size (vm) < SESSION_TEST_RX_CHAIN_MAX_BUF_LEN)
    {
      vlib_cli_output (vm, "rx chain test requires %u byte buffers, skipping",
		       SESSION_TEST_RX_CHAIN_MAX_BUF_LEN);
      return 0;
    }

  if (!SESSION_TEST_I (fifo_segment_create (&fsm, &args) == 0, "rx chain fifo segment allocated"))
    goto done;
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  vec_free (args.new_segment_indices);
  f = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  if (!SESSION_TEST_I (f != 0, "rx chain fifo allocated"))
    goto done;
  svm_fifo_set_size (f, 16 << 10);

  s = session_alloc (tc.thread_index);
  s->rx_fifo = f;
  tc.s_index = s->session_index;
  n_buffers = vlib_buffer_alloc (vm, buffers, ARRAY_LEN (buffers));
  if (!SESSION_TEST_I (n_buffers == ARRAY_LEN (buffers), "rx chain buffers allocated"))
    goto done;

  vec_validate (expected, 8191);
  vec_validate (actual, 8191);
  for (i = 0; i < vec_len (expected); i++)
    expected[i] = (i * 17 + 3) & 0xff;

  rv = session_test_rx_chain_run (vm, &tc, f, buffers, expected, actual);

done:
  if (n_buffers)
    vlib_buffer_free_no_next (vm, buffers, n_buffers);
  if (s)
    session_free (s);
  if (f)
    fifo_segment_free_fifo (fs, f);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  pool_free (fsm.segments);
  vec_free (args.new_segment_indices);
  vec_free (expected);
  vec_free (actual);
  return rv;
}

static u32 session_test_ca_update_count;
static app_crypto_ca_trust_update_type_t session_test_ca_update_type;

static void
session_test_ca_update_cb (app_crypto_ca_trust_int_ctx_t *cti, app_crypto_ca_trust_t *ct,
			   app_crypto_ca_trust_update_type_t type)
{
  session_test_ca_update_count++;
  session_test_ca_update_type = type;
}

static u32 session_test_crypto_async_count;
static u32 session_test_crypto_async_reply_count;
static app_crypto_async_req_t *session_test_crypto_async_last_req;
static app_crypto_async_req_handle_t session_test_crypto_async_reply_handle;

static int
session_test_pacer (vlib_main_t *vm, unformat_input_t *input)
{
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  clib_time_type_t saved_seconds_per_loop = vm->seconds_per_loop;
  clib_us_time_t saved_time = transport_us_time_now (thread_index);
  transport_connection_t tc = { .thread_index = thread_index };
  u64 rate = 2e9;
  u64 old_rate = 7500000000, new_rate = 7514600000;
  u32 catchup_burst, early_catchup_burst, hard_cap_burst, i;
  u32 immediate_burst, loop_max_burst, next_catchup_burst, overflow_burst;
  u32 rtt_max_burst;
  f64 aged_debt, fractional_credit, rate_change_credit, rate_decrease_credit;
  f64 restart_credit, restart_debt;

  vm->seconds_per_loop = 1.25e-6;
  transport_connection_tx_pacer_init (&tc, rate, 0, TRANSPORT_PACER_MIN_BURST);
  transport_connection_tx_pacer_update (&tc, rate, 1 /* 1us rtt */);
  loop_max_burst = tc.pacer.max_burst;

  vm->seconds_per_loop = 1e-6;
  transport_connection_tx_pacer_update (&tc, rate, 25 /* 25us rtt */);
  rtt_max_burst = tc.pacer.max_burst;

  /* Model one MSS of cwnd growth at 100us RTT. */
  session_main.wrk[thread_index].last_vlib_us_time = saved_time;
  transport_connection_tx_pacer_reset (&tc, old_rate, 0, 100 /* 100us rtt */);
  session_main.wrk[thread_index].last_vlib_us_time = saved_time + 1;
  transport_connection_tx_pacer_update (&tc, new_rate, 100 /* 100us rtt */);
  transport_connection_tx_pacer_burst (&tc);
  rate_change_credit = tc.pacer.catchup_credit;

  transport_connection_tx_pacer_reset (&tc, 2e9, 0, 100 /* 100us rtt */);
  session_main.wrk[thread_index].last_vlib_us_time = saved_time + 6;
  transport_connection_tx_pacer_update (&tc, 1e9, 100 /* 100us rtt */);
  rate_decrease_credit = tc.pacer.catchup_credit;

  transport_connection_tx_pacer_reset (&tc, 6250000, 0, 100 /* 100us rtt */);
  for (i = 1; i <= 100; i++)
    {
      session_main.wrk[thread_index].last_vlib_us_time = saved_time + 6 + 2 * i;
      transport_connection_tx_pacer_burst (&tc);
    }
  fractional_credit = tc.pacer.catchup_credit;

  transport_connection_tx_pacer_reset (&tc, 1e9, 0, 1 /* 1us rtt */);
  transport_connection_tx_pacer_update_bytes (&tc, transport_connection_tx_pacer_burst (&tc));
  session_main.wrk[thread_index].last_vlib_us_time = tc.pacer.last_update + 20;
  catchup_burst = transport_connection_tx_pacer_burst (&tc);
  transport_connection_tx_pacer_update_bytes (&tc, catchup_burst);

  transport_connection_tx_pacer_set_burst_limits (&tc, 4 * TRANSPORT_PACER_MIN_BURST,
						  4 * TRANSPORT_PACER_MIN_BURST);
  transport_connection_tx_pacer_reset (&tc, 1e9, 0, 1 /* 1us rtt */);
  transport_connection_tx_pacer_update_bytes (&tc, transport_connection_tx_pacer_burst (&tc));
  session_main.wrk[thread_index].last_vlib_us_time = tc.pacer.last_update + 20;
  hard_cap_burst = transport_connection_tx_pacer_burst (&tc);
  transport_connection_tx_pacer_update_bytes (&tc, hard_cap_burst);
  immediate_burst = transport_connection_tx_pacer_burst (&tc);
  session_main.wrk[thread_index].last_vlib_us_time = tc.pacer.last_update + 4;
  early_catchup_burst = transport_connection_tx_pacer_burst (&tc);
  session_main.wrk[thread_index].last_vlib_us_time = tc.pacer.last_update + 1;
  next_catchup_burst = transport_connection_tx_pacer_burst (&tc);
  transport_connection_tx_pacer_reset (&tc, 1e9, (u32) ~0, 1 /* 1us rtt */);
  overflow_burst = transport_connection_tx_pacer_burst (&tc);

  tc.flags |= TRANSPORT_CONNECTION_F_DESCHED;
  tc.pacer.bucket = -TRANSPORT_PACER_MIN_BURST;
  transport_connection_tx_reactivate (&tc);
  restart_debt = tc.pacer.bucket;

  tc.flags |= TRANSPORT_CONNECTION_F_DESCHED;
  tc.pacer.catchup_credit = TRANSPORT_PACER_MIN_BURST;
  transport_connection_tx_reactivate (&tc);
  restart_credit = tc.pacer.catchup_credit;

  tc.flags |= TRANSPORT_CONNECTION_F_DESCHED;
  tc.pacer.bucket = -TRANSPORT_PACER_MIN_BURST;
  session_main.wrk[thread_index].last_vlib_us_time = tc.pacer.last_update + 1000;
  transport_connection_tx_reactivate (&tc);
  aged_debt = tc.pacer.bucket;

  session_main.wrk[thread_index].last_vlib_us_time = saved_time;
  vm->seconds_per_loop = saved_seconds_per_loop;

  SESSION_TEST (loop_max_burst == 2500, "fractional loop interval sets max burst (%u)",
		loop_max_burst);
  SESSION_TEST (rtt_max_burst == 2500, "fractional rtt interval sets max burst (%u)",
		rtt_max_burst);
  SESSION_TEST (rate_change_credit == 7500, "rate change preserves old-rate credit (%.1f)",
		rate_change_credit);
  SESSION_TEST (rate_decrease_credit == 10000, "rate decrease preserves credit (%.1f)",
		rate_decrease_credit);
  SESSION_TEST (fractional_credit == 1250, "fractional credit is retained (%.1f)",
		fractional_credit);
  SESSION_TEST (catchup_burst == 20000, "late dispatch catches up (%u)", catchup_burst);
  SESSION_TEST (hard_cap_burst == 4 * TRANSPORT_PACER_MIN_BURST,
		"configured burst cap is enforced (%u)", hard_cap_burst);
  SESSION_TEST (immediate_burst == 0, "catch-up burst incurs pacing debt (%u)", immediate_burst);
  SESSION_TEST (early_catchup_burst == 0, "catch-up rate is bounded (%u)", early_catchup_burst);
  SESSION_TEST (next_catchup_burst == 4 * TRANSPORT_PACER_MIN_BURST,
		"catch-up resumes at 1.25x rate (%u)", next_catchup_burst);
  SESSION_TEST (overflow_burst == 4 * TRANSPORT_PACER_MIN_BURST,
		"large initial credit is capped (%u)", overflow_burst);
  SESSION_TEST (!transport_connection_is_descheduled (&tc), "descheduled flag is cleared");
  SESSION_TEST (restart_debt == -TRANSPORT_PACER_MIN_BURST,
		"reactivation preserves pacer debt (%.1f)", restart_debt);
  SESSION_TEST (restart_credit == 0, "reactivation discards pacer credit (%.1f)", restart_credit);
  SESSION_TEST (aged_debt == 0, "elapsed credit does not survive descheduled state (%.1f)",
		aged_debt);
  return 0;
}

static int
session_test_crypto_async_cb (app_crypto_async_req_t *req)
{
  session_test_crypto_async_count++;
  session_test_crypto_async_last_req = req;
  return 0;
}

static void
session_test_crypto_async_reply_cb (app_crypto_async_reply_t *reply)
{
  session_test_crypto_async_reply_count++;
  session_test_crypto_async_reply_handle = reply->handle;
}

static void
session_test_sdl_walk_cb (u32 fei, ip46_address_t *rmt_ip, u16 fp_len, u32 action_index,
			  u32 fp_proto, u8 *tag, void *args)
{
  u32 *n_rules = args;
  *n_rules += 1;
}

static int
session_test_basic (vlib_main_t * vm, unformat_input_t * input)
{
  session_endpoint_cfg_t server_sep = SESSION_ENDPOINT_CFG_NULL;
  u64 options[APP_OPTIONS_N_OPTIONS], bind4_handle, bind6_handle;
  u32 server_index;
  int error = 0;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "session_test"),
  };

  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "app attached");
  server_index = attach_args.app_index;
  vec_free (attach_args.name);

  server_sep.is_ip4 = 1;
  vnet_listen_args_t bind_args = {
    .sep_ext = server_sep,
    .app_index = 0,
    .wrk_map_index = 0,
  };

  bind_args.app_index = server_index;
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server bind4 should work");
  bind4_handle = bind_args.handle;

  error = vnet_listen (&bind_args);
  SESSION_TEST ((error != 0), "double server bind4 should not work");

  bind_args.sep.is_ip4 = 0;
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server bind6 should work");
  bind6_handle = bind_args.handle;

  error = vnet_listen (&bind_args);
  SESSION_TEST ((error != 0), "double server bind6 should not work");

  vnet_unlisten_args_t unbind_args = {
    .handle = bind4_handle,
    .app_index = server_index,
  };
  error = vnet_unlisten (&unbind_args);
  SESSION_TEST ((error == 0), "unbind4 should work");

  unbind_args.handle = bind6_handle;
  error = vnet_unlisten (&unbind_args);
  SESSION_TEST ((error == 0), "unbind6 should work");

  vnet_app_detach_args_t detach_args = {
    .app_index = server_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);

  /* A refused attach must not keep its application. The detach above freed
   * a pool slot; the next successful attach reuses it only if the refused
   * attach in between gave its slot back. */
  options[APP_OPTIONS_PREALLOC_FIFO_PAIRS] = 1;
  options[APP_OPTIONS_PREALLOC_FIFO_HDRS] = 1;
  attach_args.name = format (0, "session_test");
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error != 0), "attach with fifo pairs and hdrs should not work");
  options[APP_OPTIONS_PREALLOC_FIFO_PAIRS] = 0;
  options[APP_OPTIONS_PREALLOC_FIFO_HDRS] = 0;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "app attached");
  SESSION_TEST ((attach_args.app_index == server_index),
		"refused attach should not leak an app, index %u expected %u",
		attach_args.app_index, server_index);
  vec_free (attach_args.name);
  detach_args.app_index = attach_args.app_index;
  vnet_application_detach (&detach_args);
  return 0;
}

static int
session_test_app_name (vlib_main_t *vm, unformat_input_t *input)
{
  u64 options[APP_OPTIONS_N_OPTIONS];
  u8 *name __clib_vec_auto_free = format (0, "session_test_name");
  application_t *app;
  u32 first, second;
  int error = 0;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = name,
  };

  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "first app attached");
  first = attach_args.app_index;

  /* A second app with the same name, looked up by api client, as api apps are, so not refused */
  attach_args.api_client_index = 0xfeed;
  attach_args.use_sock_api = 1;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "second app with the same name attached");
  second = attach_args.app_index;
  SESSION_TEST ((second != first), "second app is another app");

  app = application_lookup_name (name);
  SESSION_TEST ((app && app->app_index == first), "the name resolves to the first app, got %d",
		app ? (int) app->app_index : -1);

  vnet_app_detach_args_t detach_args = {
    .app_index = second,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  app = application_lookup_name (name);
  SESSION_TEST ((app && app->app_index == first),
		"freeing the second app keeps the first one's name, got %d",
		app ? (int) app->app_index : -1);

  detach_args.app_index = first;
  vnet_application_detach (&detach_args);
  app = application_lookup_name (name);
  SESSION_TEST ((app == 0), "freeing the first app removes its name");
  return 0;
}

static int
session_test_endpoint_cfg (vlib_main_t * vm, unformat_input_t * input)
{
  session_endpoint_cfg_t client_sep = SESSION_ENDPOINT_CFG_NULL;
  u32 server_index, client_index, sw_if_index[2], tries = 0;
  u64 options[APP_OPTIONS_N_OPTIONS], placeholder_secret = 1234;
  u16 placeholder_server_port = 1234, placeholder_client_port = 5678;
  session_endpoint_cfg_t server_sep = SESSION_ENDPOINT_CFG_NULL;
  u32 client_vrf = 0, server_vrf = 1;
  ip4_address_t intf_addr[3];
  transport_connection_t *tc;
  session_t *s;
  u8 *appns_id;
  int error;

  /*
   * Create the loopbacks
   */
  intf_addr[0].as_u32 = clib_host_to_net_u32 (0x01010101);
  session_create_lookpback (client_vrf, &sw_if_index[0], &intf_addr[0]);

  intf_addr[1].as_u32 = clib_host_to_net_u32 (0x02020202);
  session_create_lookpback (server_vrf, &sw_if_index[1], &intf_addr[1]);

  session_add_del_route_via_lookup_in_table (
    client_vrf, server_vrf, &intf_addr[1], 32, 1 /* is_add */);
  session_add_del_route_via_lookup_in_table (
    server_vrf, client_vrf, &intf_addr[0], 32, 1 /* is_add */);

  /*
   * Insert namespace
   */
  appns_id = format (0, "appns_server");
  vnet_app_namespace_add_del_args_t ns_args = {
    .ns_id = appns_id,
    .secret = placeholder_secret,
    .sw_if_index = sw_if_index[1], /* server interface*/
    .ip4_fib_id = 0,		   /* sw_if_index takes precedence */
    .is_add = 1
  };
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns insertion should succeed: %d", error);

  /*
   * Attach client/server
   */
  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;

  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "session_test_client"),
  };

  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "client app attached");
  client_index = attach_args.app_index;
  vec_free (attach_args.name);

  attach_args.name = format (0, "session_test_server");
  attach_args.namespace_id = appns_id;
  /* Allow server to allocate another segment for listens. Needed
   * because by default we do not allow segment additions */
  attach_args.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 32 << 20;
  attach_args.options[APP_OPTIONS_NAMESPACE_SECRET] = placeholder_secret;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server app attached: %U", format_session_error, error);
  vec_free (attach_args.name);
  server_index = attach_args.app_index;

  server_sep.is_ip4 = 1;
  server_sep.port = placeholder_server_port;
  vnet_listen_args_t bind_args = {
    .sep_ext = server_sep,
    .app_index = server_index,
  };
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server bind should work");

  /*
   * Connect and force lcl ip
   */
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

  connected_session_index = connected_session_thread = ~0;
  accepted_session_index = accepted_session_thread = ~0;
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "connect should work");

  /* wait for stuff to happen */
  while (connected_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  while (accepted_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }

  clib_warning ("waited %.1f seconds for connections", tries / 10.0);
  SESSION_TEST ((connected_session_index != ~0), "session should exist");
  SESSION_TEST ((connected_session_thread != ~0), "thread should exist");
  SESSION_TEST ((accepted_session_index != ~0), "session should exist");
  SESSION_TEST ((accepted_session_thread != ~0), "thread should exist");
  s = session_get (connected_session_index, connected_session_thread);
  tc = session_get_transport (s);
  SESSION_TEST ((tc != 0), "transport should exist");
  SESSION_TEST ((memcmp (&tc->lcl_ip, &client_sep.peer.ip,
			 sizeof (tc->lcl_ip)) == 0), "ips should be equal");
  SESSION_TEST ((tc->lcl_port == placeholder_client_port),
		"ports should be equal");

  /* Disconnect server session, should lead to faster port cleanup on client */
  vnet_disconnect_args_t disconnect_args = {
    .handle =
      session_make_handle (accepted_session_index, accepted_session_thread),
    .app_index = server_index,
  };

  error = vnet_disconnect_session (&disconnect_args);
  SESSION_TEST ((error == 0), "disconnect should work");

  /* wait for stuff to happen */
  tries = 0;
  while (connected_session_index != ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }

  /* Active closes take longer to cleanup, don't wait */

  clib_warning ("waited %.1f seconds for disconnect", tries / 10.0);
  SESSION_TEST ((connected_session_index == ~0), "session should not exist");
  SESSION_TEST ((connected_session_thread == ~0), "thread should not exist");
  SESSION_TEST ((app_session_error == 0), "no app session errors");

  vnet_unlisten_args_t unbind_args = {
    .handle = bind_args.handle,
    .app_index = server_index,
  };
  error = vnet_unlisten (&unbind_args);

  /* Listen session consumes local port, so unbind before checking port usage */
  SESSION_TEST ((error == 0), "server unbind should work: %U", format_session_error, error);
  SESSION_TEST (transport_port_local_in_use () == 0, "port should be cleaned up");

  /* Start cleanup by detaching apps */
  vnet_app_detach_args_t detach_args = {
    .app_index = server_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  detach_args.app_index = client_index;
  vnet_application_detach (&detach_args);

  ns_args.is_add = 0;
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns delete should succeed: %d", error);

  /* Allow the disconnects to finish before removing the routes. */
  vlib_process_suspend (vm, 10e-3);

  session_add_del_route_via_lookup_in_table (
    client_vrf, server_vrf, &intf_addr[1], 32, 0 /* is_add */);
  session_add_del_route_via_lookup_in_table (
    server_vrf, client_vrf, &intf_addr[0], 32, 0 /* is_add */);

  session_delete_loopback (sw_if_index[0]);
  session_delete_loopback (sw_if_index[1]);

  /*
   * Redo the test but with client in the non-default namespace
   */

  /* Create the loopbacks */
  client_vrf = 1;
  server_vrf = 0;
  session_create_lookpback (client_vrf, &sw_if_index[0], &intf_addr[0]);
  session_create_lookpback (server_vrf, &sw_if_index[1], &intf_addr[1]);

  session_add_del_route_via_lookup_in_table (
    client_vrf, server_vrf, &intf_addr[1], 32, 1 /* is_add */);
  session_add_del_route_via_lookup_in_table (
    server_vrf, client_vrf, &intf_addr[0], 32, 1 /* is_add */);

  /* Insert new client namespace */
  vec_free (appns_id);
  appns_id = format (0, "appns_client");
  ns_args.ns_id = appns_id;
  ns_args.sw_if_index = sw_if_index[0]; /* client interface*/
  ns_args.is_add = 1;

  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns insertion should succeed: %U",
		format_session_error, error);

  /* Attach client */
  attach_args.name = format (0, "session_test_client");
  attach_args.namespace_id = appns_id;
  attach_args.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 0;
  attach_args.options[APP_OPTIONS_NAMESPACE_SECRET] = placeholder_secret;
  attach_args.api_client_index = ~0;

  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "client app attached: %U", format_session_error,
		error);
  client_index = attach_args.app_index;
  vec_free (attach_args.name);

  /* Attach server */
  attach_args.name = format (0, "session_test_server");
  attach_args.namespace_id = 0;
  attach_args.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 32 << 20;
  attach_args.options[APP_OPTIONS_NAMESPACE_SECRET] = 0;
  attach_args.api_client_index = ~0;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server app attached: %U", format_session_error,
		error);
  vec_free (attach_args.name);
  server_index = attach_args.app_index;

  /* Bind server */
  clib_memset (&server_sep, 0, sizeof (server_sep));
  server_sep.is_ip4 = 1;
  server_sep.port = placeholder_server_port;
  bind_args.sep_ext = server_sep;
  bind_args.app_index = server_index;
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server bind should work: %U",
		format_session_error, error);

  /* Connect client */
  connected_session_index = connected_session_thread = ~0;
  accepted_session_index = accepted_session_thread = ~0;
  clib_memset (&client_sep, 0, sizeof (client_sep));
  client_sep.is_ip4 = 1;
  client_sep.ip.ip4.as_u32 = intf_addr[1].as_u32;
  client_sep.port = placeholder_server_port;
  client_sep.peer.is_ip4 = 1;
  client_sep.peer.ip.ip4.as_u32 = intf_addr[0].as_u32;
  client_sep.peer.port = placeholder_client_port;
  client_sep.transport_proto = TRANSPORT_PROTO_TCP;

  connect_args.sep_ext = client_sep;
  connect_args.app_index = client_index;
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "connect should work");

  /* wait for stuff to happen */
  while (connected_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  while (accepted_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }

  clib_warning ("waited %.1f seconds for connections", tries / 10.0);
  SESSION_TEST ((connected_session_index != ~0), "session should exist");
  SESSION_TEST ((connected_session_thread != ~0), "thread should exist");
  SESSION_TEST ((accepted_session_index != ~0), "session should exist");
  SESSION_TEST ((accepted_session_thread != ~0), "thread should exist");
  s = session_get (connected_session_index, connected_session_thread);
  tc = session_get_transport (s);
  SESSION_TEST ((tc != 0), "transport should exist");
  SESSION_TEST (
    (memcmp (&tc->lcl_ip, &client_sep.peer.ip, sizeof (tc->lcl_ip)) == 0),
    "ips should be equal");
  SESSION_TEST ((tc->lcl_port == placeholder_client_port),
		"ports should be equal");

  /* Disconnect server session, for faster port cleanup on client */
  disconnect_args.app_index = server_index;
  disconnect_args.handle =
    session_make_handle (accepted_session_index, accepted_session_thread);

  error = vnet_disconnect_session (&disconnect_args);
  SESSION_TEST ((error == 0), "disconnect should work");

  /* wait for stuff to happen */
  tries = 0;
  while (connected_session_index != ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }

  /* Active closes take longer to cleanup, don't wait */

  clib_warning ("waited %.1f seconds for disconnect", tries / 10.0);
  SESSION_TEST ((connected_session_index == ~0), "session should not exist");
  SESSION_TEST ((connected_session_thread == ~0), "thread should not exist");
  SESSION_TEST ((app_session_error == 0), "no app session errors");
  SESSION_TEST (transport_port_local_in_use () == 0,
		"port should be cleaned up");

  /* Start cleanup by detaching apps */
  detach_args.app_index = server_index;
  vnet_application_detach (&detach_args);
  detach_args.app_index = client_index;
  vnet_application_detach (&detach_args);

  ns_args.is_add = 0;
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns delete should succeed: %d", error);

  /* Allow the disconnects to finish before removing the routes. */
  vlib_process_suspend (vm, 10e-3);

  session_add_del_route_via_lookup_in_table (
    client_vrf, server_vrf, &intf_addr[1], 32, 0 /* is_add */);
  session_add_del_route_via_lookup_in_table (
    server_vrf, client_vrf, &intf_addr[0], 32, 0 /* is_add */);

  session_delete_loopback (sw_if_index[0]);
  session_delete_loopback (sw_if_index[1]);

  return 0;
}

static int
session_test_namespace (vlib_main_t * vm, unformat_input_t * input)
{
  u64 options[APP_OPTIONS_N_OPTIONS], placeholder_secret = 1234, tries;
  u32 server_index, server_st_index, server_local_st_index;
  u32 placeholder_port = 1234, client_index, server_wrk_index;
  u32 placeholder_api_context = 4321, placeholder_client_api_index = ~0;
  u32 placeholder_server_api_index = ~0, sw_if_index = 0;
  session_endpoint_t server_sep = SESSION_ENDPOINT_NULL;
  session_endpoint_t client_sep = SESSION_ENDPOINT_NULL;
  session_endpoint_t intf_sep = SESSION_ENDPOINT_NULL;
  u8 *ns_id, *server_name, *client_name __clib_vec_auto_free = 0;
  app_namespace_t *app_ns;
  application_t *server;
  session_t *s;
  u64 handle;
  int error = 0;

  /* Make sure segment count and accept are reset before starting test
   * in case tests are ran multiple times */
  placeholder_segment_count = 0;
  placeholder_accept = 0;

  ns_id = format (0, "appns1");
  server_name = format (0, "session_test");
  client_name = format (0, "session_test_client");

  server_sep.is_ip4 = 1;
  server_sep.port = placeholder_port;
  client_sep.is_ip4 = 1;
  client_sep.port = placeholder_port;
  clib_memset (options, 0, sizeof (options));

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = server_name,
  };

  /* sep only initializes the head of the sep_ext union, the rest would be stack garbage */
  vnet_listen_args_t bind_args = {
    .sep_ext = SESSION_ENDPOINT_CFG_NULL,
    .app_index = 0,
  };
  bind_args.sep = server_sep;

  vnet_connect_args_t connect_args = {
    .app_index = 0,
    .api_context = 0,
  };
  clib_memcpy (&connect_args.sep, &client_sep, sizeof (client_sep));

  vnet_unlisten_args_t unbind_args = {
    .handle = bind_args.handle,
    .app_index = 0,
  };

  vnet_app_detach_args_t detach_args = {
    .app_index = 0,
    .api_client_index = ~0,
  };

  ip4_address_t intf_addr = {
    .as_u32 = clib_host_to_net_u32 (0x07000105),
  };

  intf_sep.ip.ip4 = intf_addr;
  intf_sep.is_ip4 = 1;
  intf_sep.port = placeholder_port;

  /*
   * Insert namespace and lookup
   */

  vnet_app_namespace_add_del_args_t ns_args = {
    .ns_id = ns_id,
    .secret = placeholder_secret,
    .sw_if_index = APP_NAMESPACE_INVALID_INDEX,
    .is_add = 1
  };
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns insertion should succeed: %d", error);

  app_ns = app_namespace_get_from_id (ns_id);
  SESSION_TEST ((app_ns != 0), "should find ns %v status", ns_id);
  SESSION_TEST ((app_ns->ns_secret == placeholder_secret), "secret should be %ld",
		placeholder_secret);
  SESSION_TEST ((app_ns->sw_if_index == APP_NAMESPACE_INVALID_INDEX),
		"sw_if_index should be invalid");

  /*
   * Try application attach with wrong secret
   */

  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  options[APP_OPTIONS_NAMESPACE_SECRET] = placeholder_secret - 1;
  attach_args.namespace_id = ns_id;
  attach_args.api_client_index = placeholder_server_api_index;

  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error != 0), "app attachment should fail");
  SESSION_TEST ((error == SESSION_E_WRONG_NS_SECRET),
		"code should be wrong ns secret: %d", error);

  /*
   * Attach server with global default scope
   */
  options[APP_OPTIONS_FLAGS] &= ~APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] &= ~APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  options[APP_OPTIONS_NAMESPACE_SECRET] = 0;
  attach_args.namespace_id = 0;
  attach_args.api_client_index = placeholder_server_api_index;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server attachment should work");
  server_index = attach_args.app_index;
  server = application_get (server_index);
  server_wrk_index = application_get_default_worker (server)->wrk_index;
  SESSION_TEST ((server->ns_index == 0),
		"server should be in the default ns");

  bind_args.app_index = server_index;
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server bind should work");

  server_st_index = application_session_table (server, FIB_PROTOCOL_IP4);
  s = session_lookup_listener (server_st_index, &server_sep);
  SESSION_TEST ((s != 0), "listener should exist in global table");
  SESSION_TEST ((s->app_wrk_index == server_wrk_index), "app_index should be"
		" that of the server");
  server_local_st_index = application_local_session_table (server);
  SESSION_TEST ((server_local_st_index == APP_INVALID_INDEX),
		"server shouldn't have access to local table");

  unbind_args.app_index = server_index;
  unbind_args.handle = bind_args.handle;
  error = vnet_unlisten (&unbind_args);
  SESSION_TEST ((error == 0), "unbind should work");

  s = session_lookup_listener (server_st_index, &server_sep);
  SESSION_TEST ((s == 0), "listener should not exist in global table");

  detach_args.app_index = server_index;
  vnet_application_detach (&detach_args);

  /*
   * Attach server with local and global scope
   */
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  options[APP_OPTIONS_NAMESPACE_SECRET] = placeholder_secret;
  attach_args.namespace_id = ns_id;
  attach_args.api_client_index = placeholder_server_api_index;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server attachment should work");
  server_index = attach_args.app_index;
  server = application_get (server_index);
  server_wrk_index = application_get_default_worker (server)->wrk_index;
  SESSION_TEST ((server->ns_index == app_namespace_index (app_ns)),
		"server should be in the right ns");

  bind_args.app_index = server_index;
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "bind should work");
  server_st_index = application_session_table (server, FIB_PROTOCOL_IP4);
  s = session_lookup_listener (server_st_index, &server_sep);
  SESSION_TEST ((s != 0), "listener should exist in global table");
  SESSION_TEST ((s->app_wrk_index == server_wrk_index), "app_index should be"
		" that of the server");
  server_local_st_index = application_local_session_table (server);
  handle = session_lookup_local_endpoint (server_local_st_index, &server_sep);
  SESSION_TEST ((handle != SESSION_INVALID_HANDLE),
		"listener should exist in local table");

  /*
   * Try client connect with 1) local scope 2) global scope
   */
  options[APP_OPTIONS_FLAGS] &= ~APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  attach_args.name = client_name;
  attach_args.api_client_index = placeholder_client_api_index;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "client attachment should work");
  client_index = attach_args.app_index;
  connect_args.api_context = placeholder_api_context;
  connect_args.app_index = client_index;
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error != 0), "client connect should return error code");
  SESSION_TEST ((error == SESSION_E_INVALID_RMT_IP),
		"error code should be invalid value (zero ip)");
  SESSION_TEST ((placeholder_segment_count == 0),
		"shouldn't have received request to map new segment");
  connect_args.sep.ip.ip4.as_u8[0] = 127;
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "client connect should not return error code");

  /* wait for accept */
  tries = 0;
  while (!placeholder_accept && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }

  SESSION_TEST ((placeholder_segment_count == 1),
		"should've received request to map new segment");
  SESSION_TEST ((placeholder_accept == 1),
		"should've received accept request");
  detach_args.app_index = client_index;
  vnet_application_detach (&detach_args);

  options[APP_OPTIONS_FLAGS] &= ~APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  attach_args.api_client_index = placeholder_client_api_index;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "client attachment should work");
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error != 0), "client connect should return error code");
  SESSION_TEST ((error == SESSION_E_NOINTF),
		"error code should be connect (nothing in local scope)");
  detach_args.app_index = client_index;
  vnet_application_detach (&detach_args);

  /*
   * Unbind and detach server and then re-attach with local scope only
   */
  unbind_args.handle = bind_args.handle;
  unbind_args.app_index = server_index;
  error = vnet_unlisten (&unbind_args);
  SESSION_TEST ((error == 0), "unbind should work");

  s = session_lookup_listener (server_st_index, &server_sep);
  SESSION_TEST ((s == 0), "listener should not exist in global table");
  handle = session_lookup_local_endpoint (server_local_st_index, &server_sep);
  SESSION_TEST ((handle == SESSION_INVALID_HANDLE),
		"listener should not exist in local table");

  detach_args.app_index = server_index;
  vnet_application_detach (&detach_args);

  options[APP_OPTIONS_FLAGS] &= ~APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  attach_args.api_client_index = placeholder_server_api_index;
  attach_args.name = server_name;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "app attachment should work");
  server_index = attach_args.app_index;
  server = application_get (server_index);
  SESSION_TEST ((server->ns_index == app_namespace_index (app_ns)),
		"app should be in the right ns");

  bind_args.app_index = server_index;
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "bind should work");

  server_st_index = application_session_table (server, FIB_PROTOCOL_IP4);
  s = session_lookup_listener (server_st_index, &server_sep);
  SESSION_TEST ((s == 0), "listener should not exist in global table");
  server_local_st_index = application_local_session_table (server);
  handle = session_lookup_local_endpoint (server_local_st_index, &server_sep);
  SESSION_TEST ((handle != SESSION_INVALID_HANDLE),
		"listener should exist in local table");

  unbind_args.handle = bind_args.handle;
  error = vnet_unlisten (&unbind_args);
  SESSION_TEST ((error == 0), "unbind should work");

  handle = session_lookup_local_endpoint (server_local_st_index, &server_sep);
  SESSION_TEST ((handle == SESSION_INVALID_HANDLE),
		"listener should not exist in local table");

  /*
   * Client attach + connect in default ns with local scope
   */
  options[APP_OPTIONS_FLAGS] &= ~APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  attach_args.namespace_id = 0;
  attach_args.api_client_index = placeholder_client_api_index;
  attach_args.name = client_name;
  vnet_application_attach (&attach_args);
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error != 0), "client connect should return error code");
  SESSION_TEST ((error == SESSION_E_REFUSED),
		"error code should be refused (no listener for local endpoint)");
  detach_args.app_index = client_index;
  vnet_application_detach (&detach_args);

  /*
   * Detach server
   */
  detach_args.app_index = server_index;
  vnet_application_detach (&detach_args);

  /*
   * Create loopback interface
   */
  session_create_lookpback (0, &sw_if_index, &intf_addr);

  /*
   * Update namespace with interface
   */
  ns_args.sw_if_index = sw_if_index;
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns insertion should succeed: %d", error);

  /*
   * Attach server with local and global scope
   */
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  options[APP_OPTIONS_NAMESPACE_SECRET] = placeholder_secret;
  attach_args.namespace_id = ns_id;
  attach_args.api_client_index = placeholder_server_api_index;
  attach_args.name = server_name;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server attachment should work");
  server_index = attach_args.app_index;
  server = application_get (server_index);
  server_wrk_index = application_get_default_worker (server)->wrk_index;

  bind_args.app_index = server_index;
  error = vnet_listen (&bind_args);
  server_st_index = application_session_table (server, FIB_PROTOCOL_IP4);
  s = session_lookup_listener (server_st_index, &server_sep);
  SESSION_TEST ((s == 0), "zero listener should not exist in global table");

  s = session_lookup_listener (server_st_index, &intf_sep);
  SESSION_TEST ((s != 0), "intf listener should exist in global table");
  SESSION_TEST ((s->app_wrk_index == server_wrk_index), "app_index should be "
		"that of the server");
  server_local_st_index = application_local_session_table (server);
  handle = session_lookup_local_endpoint (server_local_st_index, &server_sep);
  SESSION_TEST ((handle != SESSION_INVALID_HANDLE),
		"zero listener should exist in local table");
  detach_args.app_index = server_index;
  vnet_application_detach (&detach_args);

  ns_args.is_add = 0;
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns delete should succeed: %d", error);

  /*
   * Cleanup
   */
  vec_free (server_name);
  vec_free (ns_id);
  session_delete_loopback (sw_if_index);
  return 0;
}

static void
session_test_disable_rt_backend_engine (vlib_main_t *vm)
{
  session_enable_disable_args_t args = { .is_en = 0,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_DISABLE };
  vnet_error_report (vnet_session_enable_disable (vm, &args));
}

static void
session_test_enable_rule_table_engine (vlib_main_t *vm)
{
  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_RULE_TABLE };
  vnet_error_report (vnet_session_enable_disable (vm, &args));
}

static void
session_test_enable_sdl_engine (vlib_main_t *vm)
{
  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_SDL };
  vnet_error_report (vnet_session_enable_disable (vm, &args));
}

static int
session_test_rule_table (vlib_main_t * vm, unformat_input_t * input)
{
  session_table_t *st = session_table_alloc ();
  u16 lcl_port = 1234, rmt_port = 4321;
  u32 action_index = 1, res;
  ip4_address_t lcl_lkup, rmt_lkup;
  int verbose = 0, error;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  session_test_disable_rt_backend_engine (vm);
  session_test_enable_rule_table_engine (vm);

  session_table_init (st, FIB_PROTOCOL_MAX);
  vec_add1 (st->appns_index,
	    app_namespace_index (app_namespace_get_default ()));
  session_rules_table_init (st, FIB_PROTOCOL_MAX);

  ip4_address_t lcl_ip = {
    .as_u32 = clib_host_to_net_u32 (0x01020304),
  };
  ip4_address_t rmt_ip = {
    .as_u32 = clib_host_to_net_u32 (0x05060708),
  };
  ip4_address_t lcl_ip2 = {
    .as_u32 = clib_host_to_net_u32 (0x02020202),
  };
  ip4_address_t rmt_ip2 = {
    .as_u32 = clib_host_to_net_u32 (0x06060606),
  };
  ip4_address_t lcl_ip3 = {
    .as_u32 = clib_host_to_net_u32 (0x03030303),
  };
  ip4_address_t rmt_ip3 = {
    .as_u32 = clib_host_to_net_u32 (0x07070707),
  };
  fib_prefix_t lcl_pref = {
    .fp_addr.ip4.as_u32 = lcl_ip.as_u32,
    .fp_len = 16,
    .fp_proto = FIB_PROTOCOL_IP4,
  };
  fib_prefix_t rmt_pref = {
    .fp_addr.ip4.as_u32 = rmt_ip.as_u32,
    .fp_len = 16,
    .fp_proto = FIB_PROTOCOL_IP4,
  };

  session_rule_table_add_del_args_t args = {
    .lcl = lcl_pref,
    .rmt = rmt_pref,
    .lcl_port = lcl_port,
    .rmt_port = rmt_port,
    .action_index = action_index++,
    .is_add = 1,
  };
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/16 1234 5.6.7.8/16 4321 action %d",
		action_index - 1);

  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == 1),
		"Lookup 1.2.3.4 1234 5.6.7.8 4321, action should " "be 1: %d",
		res);

  /*
   * Add 1.2.3.4/24 1234 5.6.7.8/16 4321 and 1.2.3.4/24 1234 5.6.7.8/24 4321
   */
  args.lcl.fp_addr.ip4 = lcl_ip;
  args.lcl.fp_len = 24;
  args.action_index = action_index++;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/24 1234 5.6.7.8/16 4321 action %d",
		action_index - 1);
  args.rmt.fp_addr.ip4 = rmt_ip;
  args.rmt.fp_len = 24;
  args.action_index = action_index++;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/24 1234 5.6.7.8/24 4321 action %d",
		action_index - 1);

  /*
   * Add 2.2.2.2/24 1234 6.6.6.6/16 4321 and 3.3.3.3/24 1234 7.7.7.7/16 4321
   */
  args.lcl.fp_addr.ip4 = lcl_ip2;
  args.lcl.fp_len = 24;
  args.rmt.fp_addr.ip4 = rmt_ip2;
  args.rmt.fp_len = 16;
  args.action_index = action_index++;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add 2.2.2.2/24 1234 6.6.6.6/16 4321 action %d",
		action_index - 1);
  args.lcl.fp_addr.ip4 = lcl_ip3;
  args.rmt.fp_addr.ip4 = rmt_ip3;
  args.action_index = action_index++;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add 3.3.3.3/24 1234 7.7.7.7/16 4321 action %d",
		action_index - 1);

  /*
   * Add again 3.3.3.3/24 1234 7.7.7.7/16 4321
   */
  args.lcl.fp_addr.ip4 = lcl_ip3;
  args.rmt.fp_addr.ip4 = rmt_ip3;
  args.action_index = action_index++;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "overwrite 3.3.3.3/24 1234 7.7.7.7/16 4321 "
		"action %d", action_index - 1);

  /*
   * Lookup 1.2.3.4/32 1234 5.6.7.8/32 4321, 1.2.2.4/32 1234 5.6.7.9/32 4321
   * and  3.3.3.3 1234 7.7.7.7 4321
   */
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == 3),
		"Lookup 1.2.3.4 1234 5.6.7.8 4321 action " "should be 3: %d",
		res);

  lcl_lkup.as_u32 = clib_host_to_net_u32 (0x01020204);
  rmt_lkup.as_u32 = clib_host_to_net_u32 (0x05060709);
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_lkup, &rmt_lkup, lcl_port, rmt_port);
  SESSION_TEST ((res == 1),
		"Lookup 1.2.2.4 1234 5.6.7.9 4321, action " "should be 1: %d",
		res);

  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip3, &rmt_ip3, lcl_port, rmt_port);
  SESSION_TEST ((res == 6),
		"Lookup 3.3.3.3 1234 7.7.7.7 4321, action "
		"should be 6 (updated): %d", res);

  /*
   * Add 1.2.3.4/24 * 5.6.7.8/24 *
   * Lookup 1.2.3.4 1234 5.6.7.8 4321 and 1.2.3.4 1235 5.6.7.8 4321
   */
  args.lcl.fp_addr.ip4 = lcl_ip;
  args.rmt.fp_addr.ip4 = rmt_ip;
  args.lcl.fp_len = 24;
  args.rmt.fp_len = 24;
  args.lcl_port = 0;
  args.rmt_port = 0;
  args.action_index = action_index++;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/24 * 5.6.7.8/24 * action %d",
		action_index - 1);
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == 7),
		"Lookup 1.2.3.4 1234 5.6.7.8 4321, action should"
		" be 7 (lpm dst): %d", res);
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port + 1, rmt_port);
  SESSION_TEST ((res == 7),
		"Lookup 1.2.3.4 1235 5.6.7.8 4321, action should " "be 7: %d",
		res);

  /*
   * Del 1.2.3.4/24 * 5.6.7.8/24 *
   * Add 1.2.3.4/16 * 5.6.7.8/16 * and 1.2.3.4/24 1235 5.6.7.8/24 4321
   * Lookup 1.2.3.4 1234 5.6.7.8 4321, 1.2.3.4 1235 5.6.7.8 4321 and
   * 1.2.3.4 1235 5.6.7.8 4322
   */
  args.is_add = 0;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Del 1.2.3.4/24 * 5.6.7.8/24 *");

  args.lcl.fp_addr.ip4 = lcl_ip;
  args.rmt.fp_addr.ip4 = rmt_ip;
  args.lcl.fp_len = 16;
  args.rmt.fp_len = 16;
  args.lcl_port = 0;
  args.rmt_port = 0;
  args.action_index = action_index++;
  args.is_add = 1;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/16 * 5.6.7.8/16 * action %d",
		action_index - 1);

  args.lcl.fp_addr.ip4 = lcl_ip;
  args.rmt.fp_addr.ip4 = rmt_ip;
  args.lcl.fp_len = 24;
  args.rmt.fp_len = 24;
  args.lcl_port = lcl_port + 1;
  args.rmt_port = rmt_port;
  args.action_index = action_index++;
  args.is_add = 1;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/24 1235 5.6.7.8/24 4321 action %d",
		action_index - 1);

  if (verbose)
    session_rules_table_cli_dump (vm, st->srtg_handle, TRANSPORT_PROTO_TCP,
				  FIB_PROTOCOL_IP4);

  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == 3),
		"Lookup 1.2.3.4 1234 5.6.7.8 4321, action should " "be 3: %d",
		res);
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port + 1, rmt_port);
  SESSION_TEST ((res == 9),
		"Lookup 1.2.3.4 1235 5.6.7.8 4321, action should " "be 9: %d",
		res);
  res =
    session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP, &lcl_ip,
				 &rmt_ip, lcl_port + 1, rmt_port + 1);
  SESSION_TEST ((res == 8),
		"Lookup 1.2.3.4 1235 5.6.7.8 4322, action should " "be 8: %d",
		res);

  /*
   * Delete 1.2.0.0/16 1234 5.6.0.0/16 4321 and 1.2.0.0/16 * 5.6.0.0/16 *
   * Lookup 1.2.3.4 1234 5.6.7.8 4321
   */
  args.lcl_port = 1234;
  args.rmt_port = 4321;
  args.lcl.fp_len = 16;
  args.rmt.fp_len = 16;
  args.is_add = 0;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Del 1.2.0.0/16 1234 5.6.0.0/16 4321");
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == 3),
		"Lookup 1.2.3.4 1234 5.6.7.8 4321, action should " "be 3: %d",
		res);

  args.lcl_port = 0;
  args.rmt_port = 0;
  args.is_add = 0;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Del 1.2.0.0/16 * 5.6.0.0/16 *");
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == 3),
		"Lookup 1.2.3.4 1234 5.6.7.8 4321, action should " "be 3: %d",
		res);

  /*
   * Delete 1.2.3.4/24 1234 5.6.7.5/24
   */
  args.lcl.fp_addr.ip4 = lcl_ip;
  args.rmt.fp_addr.ip4 = rmt_ip;
  args.lcl.fp_len = 24;
  args.rmt.fp_len = 24;
  args.lcl_port = 1234;
  args.rmt_port = 4321;
  args.is_add = 0;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Del 1.2.3.4/24 1234 5.6.7.5/24");
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == 2), "Action should be 2: %d", res);

  session_table_free (st, FIB_PROTOCOL_MAX);

  return 0;
}

static int
session_test_rules (vlib_main_t * vm, unformat_input_t * input)
{
  session_endpoint_t server_sep = SESSION_ENDPOINT_NULL;
  u64 options[APP_OPTIONS_N_OPTIONS];
  u16 lcl_port = 1234, rmt_port = 4321;
  u32 server_index, server_index2;
  u32 placeholder_server_api_index = ~0;
  transport_connection_t *tc;
  u32 placeholder_port = 1111;
  u8 is_filtered = 0, *ns_id __clib_vec_auto_free = format (0, "appns1");
  session_t *listener, *s;
  app_namespace_t *default_ns = app_namespace_get_default ();
  u32 local_ns_index = default_ns->local_table_index;
  int verbose = 0;
  app_namespace_t *app_ns;
  app_listener_t *al;
  int error = 0;
  u64 handle;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  session_test_disable_rt_backend_engine (vm);
  session_test_enable_rule_table_engine (vm);

  server_sep.is_ip4 = 1;
  server_sep.port = placeholder_port;
  clib_memset (options, 0, sizeof (options));

  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "session_test"),
  };

  /* sep only initializes the head of the sep_ext union, the rest would be stack garbage */
  vnet_listen_args_t bind_args = {
    .sep_ext = SESSION_ENDPOINT_CFG_NULL,
    .app_index = 0,
  };
  bind_args.sep = server_sep;

  /*
   * Attach server with global and local default scope
   */
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  attach_args.namespace_id = 0;
  attach_args.api_client_index = placeholder_server_api_index;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server attached");
  server_index = attach_args.app_index;

  bind_args.app_index = server_index;
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server bound to %U/%d", format_ip46_address,
		&server_sep.ip, 1, server_sep.port);
  al = app_listener_get_w_handle (bind_args.handle);
  listener = app_listener_get_session (al);
  ip4_address_t lcl_ip = {
    .as_u32 = clib_host_to_net_u32 (0x01020304),
  };
  ip4_address_t rmt_ip = {
    .as_u32 = clib_host_to_net_u32 (0x05060708),
  };
  fib_prefix_t lcl_pref = {
    .fp_addr.ip4.as_u32 = lcl_ip.as_u32,
    .fp_len = 16,
    .fp_proto = FIB_PROTOCOL_IP4,
  };
  fib_prefix_t rmt_pref = {
    .fp_addr.ip4.as_u32 = rmt_ip.as_u32,
    .fp_len = 16,
    .fp_proto = FIB_PROTOCOL_IP4,
  };

  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc == 0), "optimized lookup should not work (port)");

  /*
   * Add 1.2.3.4/16 1234 5.6.7.8/16 4321 action server_index
   */
  session_rule_add_del_args_t args = {
    .table_args.lcl = lcl_pref,
    .table_args.rmt = rmt_pref,
    .table_args.lcl_port = lcl_port,
    .table_args.rmt_port = rmt_port,
    .table_args.action_index = server_index,
    .table_args.is_add = 1,
    .appns_index = 0,
  };
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/16 1234 5.6.7.8/16 4321 action %d",
		args.table_args.action_index);

  tc = session_lookup_connection4 (0, &lcl_pref.fp_addr.ip4,
				   &rmt_pref.fp_addr.ip4, lcl_port, rmt_port,
				   TRANSPORT_PROTO_TCP);
  SESSION_TEST ((tc->c_index == listener->connection_index),
		"optimized lookup should return the listener");
  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc->c_index == listener->connection_index),
		"lookup should return the listener");
  s = session_lookup_safe4 (0, &lcl_pref.fp_addr.ip4, &rmt_pref.fp_addr.ip4, lcl_port, rmt_port,
			    TRANSPORT_PROTO_TCP, NULL);
  SESSION_TEST ((s->connection_index == listener->connection_index),
		"safe lookup should return the listener");
  session_endpoint_t sep = {
    .ip = rmt_pref.fp_addr,
    .is_ip4 = 1,
    .port = rmt_port,
    .transport_proto = TRANSPORT_PROTO_TCP,
  };
  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle != server_index), "local session endpoint lookup "
		"should not work (global scope)");

  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port + 1,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc == 0),
		"optimized lookup for wrong lcl port + 1 should not work");

  /*
   * Add 1.2.3.4/16 * 5.6.7.8/16 4321
   */
  args.table_args.lcl_port = 0;
  args.scope = SESSION_RULE_SCOPE_LOCAL | SESSION_RULE_SCOPE_GLOBAL;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/16 * 5.6.7.8/16 4321 action %d",
		args.table_args.action_index);
  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port + 1,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc->c_index == listener->connection_index),
		"optimized lookup for lcl port + 1 should work");
  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle == server_index), "local session endpoint lookup "
		"should work (lcl ip was zeroed)");

  /*
   * Add deny rule 1.2.3.4/32 1234 5.6.7.8/32 4321 action -2 (drop)
   */
  args.table_args.lcl_port = 1234;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 30;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 30;
  args.table_args.action_index = SESSION_RULES_TABLE_ACTION_DROP;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/30 1234 5.6.7.8/30 4321 action %d",
		args.table_args.action_index);

  if (verbose)
    {
      session_lookup_dump_rules_table (0, FIB_PROTOCOL_IP4,
				       TRANSPORT_PROTO_TCP);
      session_lookup_dump_local_rules_table (local_ns_index, FIB_PROTOCOL_IP4,
					     TRANSPORT_PROTO_TCP);
    }

  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc == 0), "lookup for 1.2.3.4/32 1234 5.6.7.8/16 4321 "
		"should fail (deny rule)");
  SESSION_TEST ((is_filtered == SESSION_LOOKUP_RESULT_FILTERED),
		"lookup should be filtered (deny)");

  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle == SESSION_DROP_HANDLE), "lookup for 1.2.3.4/32 1234 "
		"5.6.7.8/16 4321 in local table should return deny");

  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port + 1,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc->c_index == listener->connection_index),
		"lookup 1.2.3.4/32 123*5* 5.6.7.8/16 4321 should work");

  /*
   * "Mask" deny rule with more specific allow:
   * Add allow rule 1.2.3.4/32 1234 5.6.7.8/32 4321 action -3 (allow)
   */
  args.table_args.is_add = 1;
  args.table_args.lcl_port = 1234;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 32;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 32;
  args.table_args.action_index = SESSION_RULES_TABLE_ACTION_ALLOW;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Add masking rule 1.2.3.4/30 1234 5.6.7.8/32 "
		"4321 action %d", args.table_args.action_index);

  is_filtered = 0;
  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc == 0), "lookup for 1.2.3.4/32 1234 5.6.7.8/16 4321 "
		"should fail (allow without app)");
  SESSION_TEST ((is_filtered == 0), "lookup should NOT be filtered");

  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle == SESSION_INVALID_HANDLE), "lookup for 1.2.3.4/32 "
		"1234 5.6.7.8/32 4321 in local table should return invalid");

  if (verbose)
    {
      vlib_cli_output (vm, "Local rules");
      session_lookup_dump_local_rules_table (local_ns_index, FIB_PROTOCOL_IP4,
					     TRANSPORT_PROTO_TCP);
    }

  sep.ip.ip4.as_u32 += 1 << 24;
  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle == SESSION_DROP_HANDLE), "lookup for 1.2.3.4/32 1234"
		" 5.6.7.9/32 4321 in local table should return deny");

  vnet_connect_args_t connect_args = {
    .app_index = attach_args.app_index,
    .api_context = 0,
  };
  clib_memcpy (&connect_args.sep, &sep, sizeof (sep));

  /* Try connecting */
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error != 0), "connect should fail");
  SESSION_TEST ((error == SESSION_E_FILTERED), "connect should be filtered");

  sep.ip.ip4.as_u32 -= 1 << 24;

  /*
   * Delete masking rule: 1.2.3.4/32 1234 5.6.7.8/32 4321 allow
   */
  args.table_args.is_add = 0;
  args.table_args.lcl_port = 1234;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 32;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 32;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Del 1.2.3.4/32 1234 5.6.7.8/32 4321 allow");


  /*
   * Add local scope rule for 0/0 * 5.6.7.8/16 4321 action server_index
   */
  args.table_args.is_add = 1;
  args.table_args.lcl_port = 0;
  args.table_args.lcl.fp_len = 0;
  args.table_args.rmt.fp_len = 16;
  args.table_args.action_index = -1;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Add * * 5.6.7.8/16 4321 action %d",
		args.table_args.action_index);

  if (verbose)
    {
      session_lookup_dump_rules_table (0, FIB_PROTOCOL_IP4,
				       TRANSPORT_PROTO_TCP);
      session_lookup_dump_local_rules_table (local_ns_index, FIB_PROTOCOL_IP4,
					     TRANSPORT_PROTO_TCP);
    }

  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle == SESSION_DROP_HANDLE),
		"local session endpoint lookup should return deny");

  /*
   * Delete 1.2.3.4/32 1234 5.6.7.8/32 4321 deny
   */
  args.table_args.is_add = 0;
  args.table_args.lcl_port = 1234;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 30;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 30;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Del 1.2.3.4/32 1234 5.6.7.8/32 4321 deny");

  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle == SESSION_INVALID_HANDLE),
		"local session endpoint lookup should return invalid");

  /*
   * Delete 0/0 * 5.6.7.8/16 4321, 1.2.3.4/16 * 5.6.7.8/16 4321 and
   * 1.2.3.4/16 1234 5.6.7.8/16 4321
   */
  args.table_args.is_add = 0;
  args.table_args.lcl_port = 0;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 0;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 16;
  args.table_args.rmt_port = 4321;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Del 0/0 * 5.6.7.8/16 4321");
  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle != server_index), "local session endpoint lookup "
		"should not work (removed)");

  args.table_args.is_add = 0;
  args.table_args.lcl = lcl_pref;

  args.table_args.is_add = 0;
  args.table_args.lcl_port = 0;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 16;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 16;
  args.table_args.rmt_port = 4321;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Del 1.2.3.4/16 * 5.6.7.8/16 4321");
  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port + 1,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc == 0),
		"lookup 1.2.3.4/32 123*5* 5.6.7.8/16 4321 should not "
		"work (del)");

  args.table_args.is_add = 0;
  args.table_args.lcl_port = 1234;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 16;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 16;
  args.table_args.rmt_port = 4321;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Del 1.2.3.4/16 1234 5.6.7.8/16 4321");
  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc == 0), "lookup 1.2.3.4/32 1234 5.6.7.8/16 4321 should "
		"not work (del + deny)");

  SESSION_TEST ((error == 0), "Del 1.2.3.4/32 1234 5.6.7.8/32 4321 deny");
  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc == 0), "lookup 1.2.3.4/32 1234 5.6.7.8/16 4321 should"
		" not work (no-rule)");

  /*
   * Test tags. Add/overwrite/del rule with tag
   */
  args.table_args.is_add = 1;
  args.table_args.lcl_port = 1234;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 16;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 16;
  args.table_args.rmt_port = 4321;
  args.table_args.tag = format (0, "test_rule");
  args.table_args.action_index = server_index;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/16 1234 5.6.7.8/16 4321 deny "
		"tag test_rule");
  if (verbose)
    {
      session_lookup_dump_rules_table (0, FIB_PROTOCOL_IP4,
				       TRANSPORT_PROTO_TCP);
      session_lookup_dump_local_rules_table (local_ns_index, FIB_PROTOCOL_IP4,
					     TRANSPORT_PROTO_TCP);
    }
  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc->c_index == listener->connection_index),
		"lookup 1.2.3.4/32 1234 5.6.7.8/16 4321 should work");

  vec_free (args.table_args.tag);
  args.table_args.lcl_port = 1234;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 16;
  args.table_args.tag = format (0, "test_rule_overwrite");
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0),
		"Overwrite 1.2.3.4/16 1234 5.6.7.8/16 4321 deny tag test_rule"
		" should work");
  if (verbose)
    {
      session_lookup_dump_rules_table (0, FIB_PROTOCOL_IP4,
				       TRANSPORT_PROTO_TCP);
      session_lookup_dump_local_rules_table (local_ns_index, FIB_PROTOCOL_IP4,
					     TRANSPORT_PROTO_TCP);
    }

  args.table_args.is_add = 0;
  args.table_args.lcl_port += 1;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Del 1.2.3.4/32 1234 5.6.7.8/32 4321 deny "
		"tag %v", args.table_args.tag);
  if (verbose)
    {
      session_lookup_dump_rules_table (0, FIB_PROTOCOL_IP4,
				       TRANSPORT_PROTO_TCP);
      session_lookup_dump_local_rules_table (local_ns_index, FIB_PROTOCOL_IP4,
					     TRANSPORT_PROTO_TCP);
    }
  tc = session_lookup_connection_wt4 (0, &lcl_pref.fp_addr.ip4,
				      &rmt_pref.fp_addr.ip4, lcl_port,
				      rmt_port, TRANSPORT_PROTO_TCP, 0,
				      &is_filtered);
  SESSION_TEST ((tc == 0), "lookup 1.2.3.4/32 1234 5.6.7.8/32 4321 should not"
		" work (del)");


  /*
   * Test local rules with multiple namespaces
   */

  /*
   * Add deny rule 1.2.3.4/32 1234 5.6.7.8/32 0 action -2 (drop)
   */
  args.table_args.is_add = 1;
  args.table_args.lcl_port = 1234;
  args.table_args.rmt_port = 0;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 32;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 32;
  args.table_args.action_index = SESSION_RULES_TABLE_ACTION_DROP;
  args.table_args.tag = 0;
  args.scope = SESSION_RULE_SCOPE_LOCAL;
  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/32 1234 5.6.7.8/32 4321 action %d",
		args.table_args.action_index);
  /*
   * Add 'white' rule 1.2.3.4/32 1234 5.6.7.8/32 4321 action -2 (drop)
   */
  args.table_args.is_add = 1;
  args.table_args.lcl_port = 1234;
  args.table_args.rmt_port = 4321;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 32;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 32;
  args.table_args.action_index = SESSION_RULES_TABLE_ACTION_ALLOW;
  error = vnet_session_rule_add_del (&args);

  if (verbose)
    {
      session_lookup_dump_local_rules_table (local_ns_index, FIB_PROTOCOL_IP4,
					     TRANSPORT_PROTO_TCP);
    }

  vnet_app_namespace_add_del_args_t ns_args = {
    .ns_id = ns_id,
    .secret = 0,
    .sw_if_index = APP_NAMESPACE_INVALID_INDEX,
    .is_add = 1
  };
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns insertion should succeed: %d", error);
  app_ns = app_namespace_get_from_id (ns_id);

  attach_args.namespace_id = ns_id;
  attach_args.api_client_index = placeholder_server_api_index;
  vec_free (attach_args.name);
  attach_args.name = format (0, "server_test2");
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server2 attached");
  server_index2 = attach_args.app_index;

  /*
   * Add deny rule 1.2.3.4/32 1234 5.6.7.8/32 0 action -2 (drop)
   */
  args.table_args.lcl_port = 1234;
  args.table_args.rmt_port = 0;
  args.table_args.lcl.fp_addr.ip4 = lcl_ip;
  args.table_args.lcl.fp_len = 32;
  args.table_args.rmt.fp_addr.ip4 = rmt_ip;
  args.table_args.rmt.fp_len = 32;
  args.table_args.action_index = SESSION_RULES_TABLE_ACTION_DROP;
  args.appns_index = app_namespace_index (app_ns);

  error = vnet_session_rule_add_del (&args);
  SESSION_TEST ((error == 0), "Add 1.2.3.4/32 1234 5.6.7.8/32 4321 action %d "
		"in test namespace", args.table_args.action_index);
  /*
   * Lookup default namespace
   */
  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle == SESSION_INVALID_HANDLE),
		"lookup for 1.2.3.4/32 1234 5.6.7.8/32 4321 in local table "
		"should return allow (invalid)");

  sep.port += 1;
  handle = session_lookup_local_endpoint (local_ns_index, &sep);
  SESSION_TEST ((handle == SESSION_DROP_HANDLE), "lookup for 1.2.3.4/32 1234 "
		"5.6.7.8/16 432*2* in local table should return deny");


  connect_args.app_index = server_index;
  clib_memcpy (&connect_args.sep, &sep, sizeof (sep));

  error = vnet_connect (&connect_args);
  SESSION_TEST ((error != 0), "connect should fail");
  SESSION_TEST ((error == SESSION_E_FILTERED), "connect should be filtered");

  /*
   * Lookup test namespace
   */
  handle = session_lookup_local_endpoint (app_ns->local_table_index, &sep);
  SESSION_TEST ((handle == SESSION_DROP_HANDLE), "lookup for 1.2.3.4/32 1234 "
		"5.6.7.8/16 4321 in local table should return deny");

  connect_args.app_index = server_index;
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error != 0), "connect should fail");
  SESSION_TEST ((error == SESSION_E_FILTERED), "connect should be filtered");

  args.table_args.is_add = 0;
  vnet_session_rule_add_del (&args);

  args.appns_index = 0;
  args.table_args.is_add = 0;
  vnet_session_rule_add_del (&args);

  args.table_args.rmt_port = 4321;
  vnet_session_rule_add_del (&args);
  /*
   * Final Cleanup
   */
  vec_free (args.table_args.tag);
  vnet_app_detach_args_t detach_args = {
    .app_index = server_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);

  detach_args.app_index = server_index2;
  vnet_application_detach (&detach_args);

  ns_args.is_add = 0;
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns delete should succeed: %d", error);

  vec_free (attach_args.name);
  return 0;
}

static int
session_test_proxy (vlib_main_t * vm, unformat_input_t * input)
{
  u64 options[APP_OPTIONS_N_OPTIONS];
  char *show_listeners = "sh session listeners tcp verbose";
  char *show_local_listeners = "sh app ns table default";
  unformat_input_t tmp_input;
  u32 server_index, app_index;
  u32 placeholder_server_api_index = ~0, sw_if_index = 0;
  u8 is_filtered = 0;
  session_t *s;
  transport_connection_t *tc;
  u16 lcl_port = 1234, rmt_port = 4321;
  app_namespace_t *app_ns;
  int verbose = 0, error = 0;
  app_listener_t *al;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  ip4_address_t lcl_ip = {
    .as_u32 = clib_host_to_net_u32 (0x01020304),
  };
  ip4_address_t rmt_ip = {
    .as_u32 = clib_host_to_net_u32 (0x05060708),
  };
  fib_prefix_t rmt_pref = {
    .fp_addr.ip4.as_u32 = rmt_ip.as_u32,
    .fp_len = 16,
    .fp_proto = FIB_PROTOCOL_IP4,
  };
  session_endpoint_t sep = {
    .ip = rmt_pref.fp_addr,
    .is_ip4 = 1,
    .port = rmt_port,
    .transport_proto = TRANSPORT_PROTO_TCP,
  };

  /*
   * Create loopback interface
   */
  session_create_lookpback (0, &sw_if_index, &lcl_ip);

  app_ns = app_namespace_get_default ();
  app_ns->sw_if_index = sw_if_index;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_ACCEPT_REDIRECT;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_IS_PROXY;
  options[APP_OPTIONS_PROXY_TRANSPORT] = 1 << TRANSPORT_PROTO_TCP;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "session_test"),
  };

  attach_args.api_client_index = placeholder_server_api_index;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server attachment should work");
  server_index = attach_args.app_index;

  if (verbose)
    {
      unformat_init_string (&tmp_input, show_listeners,
			    strlen (show_listeners));
      vlib_cli_input (vm, &tmp_input, 0, 0);
      unformat_init_string (&tmp_input, show_local_listeners,
			    strlen (show_local_listeners));
      vlib_cli_input (vm, &tmp_input, 0, 0);
    }

  tc = session_lookup_connection_wt4 (0, &lcl_ip, &rmt_ip, lcl_port, rmt_port,
				      TRANSPORT_PROTO_TCP, 0, &is_filtered);
  SESSION_TEST ((tc != 0), "lookup 1.2.3.4 1234 5.6.7.8 4321 should be "
		"successful");
  s = listen_session_get (tc->s_index);
  al = app_listener_get (s->al_index);
  SESSION_TEST ((al->app_index == server_index), "lookup should return"
						 " the server");

  tc = session_lookup_connection_wt4 (0, &rmt_ip, &rmt_ip, lcl_port, rmt_port,
				      TRANSPORT_PROTO_TCP, 0, &is_filtered);
  SESSION_TEST ((tc == 0), "lookup 5.6.7.8 1234 5.6.7.8 4321 should"
		" not work");

  app_index = session_lookup_local_endpoint (app_ns->local_table_index, &sep);
  SESSION_TEST ((app_index == server_index), "local session endpoint lookup"
		" should work");

  vnet_app_detach_args_t detach_args = {
    .app_index = server_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);

  if (verbose)
    {
      unformat_init_string (&tmp_input, show_listeners,
			    strlen (show_listeners));
      vlib_cli_input (vm, &tmp_input, 0, 0);
      unformat_init_string (&tmp_input, show_local_listeners,
			    strlen (show_local_listeners));
      vlib_cli_input (vm, &tmp_input, 0, 0);
    }

  app_index = session_lookup_local_endpoint (app_ns->local_table_index, &sep);
  SESSION_TEST ((app_index == SESSION_RULES_TABLE_INVALID_INDEX),
		"local session endpoint lookup should not work after detach");
  if (verbose)
    unformat_free (&tmp_input);
  vec_free (attach_args.name);
  session_delete_loopback (sw_if_index);

  /* Revert default appns sw_if_index */
  app_ns = app_namespace_get_default ();
  app_ns->sw_if_index = ~0;

  return 0;
}

static inline void
wait_for_event (svm_msg_q_t * mq, int fd, int epfd, u8 use_eventfd)
{
  if (!use_eventfd)
    {
      svm_msg_q_wait (mq, SVM_MQ_WAIT_EMPTY);
    }
  else
    {
      int __clib_unused n_read, rv;
      struct epoll_event ep_evt;
      u64 buf;

      while (1)
	{
	  rv = epoll_wait (epfd, &ep_evt, 1, -1);
	  if (rv < 0)
	    {
	      ST_DBG ("epoll error");
	      exit (1);
	    }
	  else if (rv > 0 && (ep_evt.events & EPOLLIN))
	    {
	      n_read = read (fd, &buf, sizeof (buf));
	    }
	  else
	    continue;

	  if (!svm_msg_q_is_empty (mq))
	    break;
	}
    }
}

/* Used to be part of application_worker.c prior to adding support for
 * async rx
 */
static int
test_mq_try_lock_and_alloc_msg (svm_msg_q_t *mq, session_mq_rings_e ring,
				svm_msg_q_msg_t *msg)
{
  int rv, n_try = 0;

  while (n_try < 75)
    {
      rv = svm_msg_q_lock_and_alloc_msg_w_ring (mq, ring, SVM_Q_NOWAIT, msg);
      if (!rv)
	return 0;
      /*
       * Break the loop if mq is full, usually this is because the
       * app has crashed or is hanging on somewhere.
       */
      if (rv != -1)
	break;
      n_try += 1;
      usleep (1);
    }

  return -1;
}

/* Used to be part of application_worker.c prior to adding support for
 * async rx and was used for delivering io events over mq
 * NB: removed handling of mq congestion
 */
static inline int
test_app_send_io_evt_rx (app_worker_t *app_wrk, session_t *s)
{
  svm_msg_q_msg_t _mq_msg = { 0 }, *mq_msg = &_mq_msg;
  session_event_t *evt;
  svm_msg_q_t *mq;
  u32 app_session;
  int rv;

  if (app_worker_application_is_builtin (app_wrk))
    return app_worker_rx_notify (app_wrk, s);

  if (svm_fifo_has_event (s->rx_fifo))
    return 0;

  app_session = s->rx_fifo->app_session_index;
  mq = app_wrk->event_queue;

  rv = test_mq_try_lock_and_alloc_msg (mq, SESSION_MQ_IO_EVT_RING, mq_msg);

  if (PREDICT_FALSE (rv))
    {
      clib_warning ("failed to alloc mq message");
      return -1;
    }

  evt = svm_msg_q_msg_data (mq, mq_msg);
  evt->event_type = SESSION_IO_EVT_RX;
  evt->session_index = app_session;

  (void) svm_fifo_set_event (s->rx_fifo);

  svm_msg_q_add_and_unlock (mq, mq_msg);

  return 0;
}

/* Fds that come with app socket api messages */
static u32
session_test_sapi_n_fds (app_sapi_msg_t *msg)
{
  switch (msg->type)
    {
    case APP_SAPI_MSG_TYPE_ATTACH_REPLY:
      return msg->attach_reply.n_fds;
    case APP_SAPI_MSG_TYPE_ADD_DEL_WORKER_REPLY:
      return msg->worker_add_del_reply.n_fds;
    case APP_SAPI_MSG_TYPE_SEND_FDS:
      return 1;
    default:
      return 0;
    }
}

static int
session_test_sapi_connect (clib_socket_t *cs)
{
  clib_error_t *err;

  clib_memset (cs, 0, sizeof (*cs));
  cs->config = (char *) app_namespace_get (0)->sock_name;
  cs->flags = CLIB_SOCKET_F_IS_CLIENT | CLIB_SOCKET_F_SEQPACKET;
  if ((err = clib_socket_init (cs)))
    {
      clib_error_report (err);
      return -1;
    }
  return 0;
}

/* Minimal app socket api client, like vcl's. Main handles the requests, so the barrier is released
 * until the reply comes. The test does not need the fds that come with messages, so close them */
static int
session_test_sapi_request (vlib_main_t *vm, clib_socket_t *cs, app_sapi_msg_t *msg,
			   app_sapi_msg_type_e reply_type)
{
  clib_error_t *err;
  int fds[16], i;
  u32 n_fds;
  u8 c;

  if ((err = clib_socket_sendmsg (cs, msg, sizeof (*msg), 0, 0)))
    goto error;

  for (i = 0; i < 100; i++)
    {
      if (recv (cs->fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) <= 0)
	{
	  vlib_worker_thread_barrier_release (vm);
	  vlib_process_suspend (vm, 10e-3);
	  vlib_worker_thread_barrier_sync (vm);
	  continue;
	}
      if ((err = clib_socket_recvmsg (cs, msg, sizeof (*msg), fds, ARRAY_LEN (fds))))
	goto error;
      n_fds = clib_min (session_test_sapi_n_fds (msg), ARRAY_LEN (fds));
      for (u32 j = 0; j < n_fds; j++)
	close (fds[j]);
      if (msg->type == reply_type)
	return 0;
    }
  return -1;

error:
  clib_error_report (err);
  return -1;
}

static int
session_test_listener_worker_update (vlib_main_t *vm, unformat_input_t *input)
{
  vnet_listen_args_t listen = { .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  clib_socket_t _app_cs, *app_cs = &_app_cs, _wrk_cs, *wrk_cs = &_wrk_cs;
  u8 *name __clib_vec_auto_free = format (0, "session_test_lwu"), added = 0, replied = 0,
	   reply_after_add = 0;
  u32 app_index, wrk_index, wrk_handle, i;
  session_worker_update_reply_msg_t *rmp;
  session_worker_update_msg_t *mp;
  app_sapi_msg_t msg = {};
  app_session_evt_t app_evt;
  svm_msg_q_msg_t mq_msg;
  app_worker_t *new_wrk;
  session_event_t *evt;
  session_t *ls;
  int rv;

  if (!vlib_num_workers () || !app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "listener worker update test needs a vpp worker and app socket api");
      return 1;
    }

  /* App with two workers, each with its own socket, like vcl apps */
  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  msg.attach.options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 10;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;

  SESSION_TEST (!session_test_sapi_connect (wrk_cs), "app worker socket connected");
  clib_memset (&msg, 0, sizeof (msg));
  msg.type = APP_SAPI_MSG_TYPE_ADD_DEL_WORKER;
  msg.worker_add_del.app_index = app_index;
  msg.worker_add_del.is_add = 1;
  rv = session_test_sapi_request (vm, wrk_cs, &msg, APP_SAPI_MSG_TYPE_ADD_DEL_WORKER_REPLY);
  SESSION_TEST (!rv && !msg.worker_add_del_reply.retval, "app worker added: %d",
		msg.worker_add_del_reply.retval);
  wrk_index = msg.worker_add_del_reply.wrk_index;
  wrk_handle = msg.worker_add_del_reply.api_client_handle;

  /* Connectionless listeners have per worker sessions and fifos allocated on main */
  listen.app_index = app_index;
  listen.wrk_map_index = 0;
  listen.sep_ext.is_ip4 = 1;
  listen.sep_ext.port = clib_host_to_net_u16 (12360);
  listen.sep_ext.transport_proto = TRANSPORT_PROTO_UDP;
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "app listening: %d", rv);
  ls = listen_session_get_from_handle (listen.handle);
  SESSION_TEST (ls->flags & SESSION_F_IS_CLESS, "listener is connectionless");

  /* New owner asks a vpp worker to move the listener, like vcl does */
  app_alloc_ctrl_evt_to_vpp (session_main_get_vpp_event_queue (1), &app_evt,
			     SESSION_CTRL_EVT_WORKER_UPDATE);
  mp = (session_worker_update_msg_t *) app_evt.evt->data;
  mp->client_index = wrk_handle;
  mp->wrk_index = wrk_index;
  mp->req_wrk_index = wrk_index;
  mp->handle = listen.handle;
  app_send_ctrl_evt_to_vpp (session_main_get_vpp_event_queue (1), &app_evt);

  for (i = 0; i < 100 && !replied; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
      new_wrk = application_get_worker (application_get (app_index), wrk_index);
      while (!svm_msg_q_sub (new_wrk->event_queue, &mq_msg, SVM_Q_NOWAIT, 0))
	{
	  evt = svm_msg_q_msg_data (new_wrk->event_queue, &mq_msg);
	  rmp = (session_worker_update_reply_msg_t *) evt->data;
	  if (evt->event_type == SESSION_CTRL_EVT_APP_ADD_SEGMENT)
	    added = 1;
	  if (evt->event_type == SESSION_CTRL_EVT_WORKER_UPDATE_REPLY &&
	      rmp->handle == listen.handle)
	    {
	      replied = 1;
	      reply_after_add = added;
	    }
	  svm_msg_q_free_msg (new_wrk->event_queue, &mq_msg);
	}
    }
  SESSION_TEST (replied, "worker update reply received");
  SESSION_TEST (added, "app told about the segment of the listener's new fifos");
  SESSION_TEST (reply_after_add, "reply received after the add for the new fifos' segment");
  ls = listen_session_get_from_handle (listen.handle);
  SESSION_TEST (ls->app_wrk_index == new_wrk->wrk_index, "listener moved to new worker");

  /* Closing the sockets removes the workers and, with the last, the app */
  vnet_error_report (clib_socket_close (wrk_cs));
  vnet_error_report (clib_socket_close (app_cs));
  for (i = 0; i < 100 && application_lookup_name (name); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name), "app detached");
  return 0;
}

static int
session_test_cl_listen_no_fifos (vlib_main_t *vm, unformat_input_t *input)
{
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  vnet_listen_args_t listen = { .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  vnet_app_detach_args_t detach = { .api_client_index = ~0 };
  app_worker_t *app_wrk;
  int rv;

  /* Without an add segment size, listener segment managers have no segments for cl fifos */
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &placeholder_session_cbs,
				    .name = format (0, "session_test_cl_listen") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "app attached: %d", rv);

  listen.app_index = attach.app_index;
  listen.sep_ext.is_ip4 = 1;
  listen.sep_ext.port = clib_host_to_net_u16 (12361);
  listen.sep_ext.transport_proto = TRANSPORT_PROTO_UDP;
  rv = vnet_listen (&listen);
  SESSION_TEST (rv == SESSION_E_SEG_NO_SPACE, "cl listen without fifos fails: %d", rv);
  app_wrk = application_get_default_worker (application_get (attach.app_index));
  SESSION_TEST (hash_elts (app_wrk->listeners_table) == 0, "failed listen leaves no listener");

  /* Nothing of the failed listen is left, so a retry fails the same way */
  rv = vnet_listen (&listen);
  SESSION_TEST (rv == SESSION_E_SEG_NO_SPACE, "cl listen retry fails the same way: %d", rv);

  detach.app_index = attach.app_index;
  rv = vnet_application_detach (&detach);
  SESSION_TEST (!rv, "app detached: %d", rv);
  return 0;
}

static int
session_test_mq_speed (vlib_main_t * vm, unformat_input_t * input)
{
  int error, __clib_unused verbose, use_eventfd = 0;
  u64 i, n_test_msgs = 1 << 10, *counter;
  u64 options[APP_OPTIONS_N_OPTIONS];
  int epfd = -1, rv, prod_fd = -1;
  svm_fifo_t *rx_fifo, *tx_fifo;
  vl_api_registration_t *reg;
  struct epoll_event ep_evt;
  u32 app_index, api_index;
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  svm_msg_q_msg_t msg;
  application_t *app;
  svm_msg_q_t *mq;
  f64 start, diff;
  svm_queue_t *q;
  session_t s;
  pid_t pid;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else if (unformat (input, "%lu", &n_test_msgs))
	;
      else if (unformat (input, "use-eventfd"))
	use_eventfd = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  q = clib_mem_alloc (sizeof (*q));
  api_index = vl_api_memclnt_create_internal ("session_mq_test_api", q);

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  options[APP_OPTIONS_EVT_QUEUE_SIZE] = 2048;

  reg = vl_api_client_index_to_registration (api_index);
  /* Shut up coverity */
  if (reg == 0)
    abort ();

  vnet_app_attach_args_t attach_args = {
    .api_client_index = api_index,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "session_mq_test"),
  };
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server attachment should work");

  app_index = attach_args.app_index;

  app = application_get (app_index);
  app_wrk = application_get_worker (app, 0);
  mq = app_wrk->event_queue;
  if (use_eventfd)
    {
      svm_msg_q_alloc_eventfd (mq);
      prod_fd = svm_msg_q_get_eventfd (mq);
      SESSION_TEST (prod_fd != -1, "mq producer eventd valid %u", prod_fd);
    }

  sm = app_worker_get_connect_segment_manager (app_wrk);
  segment_manager_alloc_session_fifos (sm, 0, &rx_fifo, &tx_fifo);
  s.rx_fifo = rx_fifo;
  s.tx_fifo = tx_fifo;
  s.session_state = SESSION_STATE_READY;
  /* Fifos may have no chunks, allocate one for the counter */
  svm_fifo_provision_chunks (rx_fifo, 0, 0, sizeof (*counter));
  counter = (u64 *) f_start_cptr (rx_fifo)->data;
  start = vlib_time_now (vm);

  pid = fork ();
  if (pid < 0)
    SESSION_TEST (0, "fork failed");

  if (pid == 0)
    {
      if (use_eventfd)
	{
	  epfd = epoll_create1 (0);
	  SESSION_TEST (epfd != -1, "epfd created");
	  ep_evt.events = EPOLLIN;
	  ep_evt.data.u64 = prod_fd;
	  rv = epoll_ctl (epfd, EPOLL_CTL_ADD, prod_fd, &ep_evt);
	  SESSION_TEST (rv == 0, "epoll returned %d", rv);
	}

      for (i = 0; i < n_test_msgs; i++)
	{
	  wait_for_event (mq, prod_fd, epfd, use_eventfd);
	  svm_msg_q_sub_raw (mq, &msg);
	  svm_msg_q_free_msg (mq, &msg);
	  svm_msg_q_unlock (mq);
	  *counter = *counter + 1;
	  svm_fifo_unset_event (rx_fifo);
	}
      exit (0);
    }
  else
    {
      ST_DBG ("client pid %u", pid);
      for (i = 0; i < n_test_msgs; i++)
	{
	  while (svm_fifo_has_event (rx_fifo))
	    ;
	  test_app_send_io_evt_rx (app_wrk, &s);
	}
    }

  diff = vlib_time_now (vm) - start;
  ST_DBG ("done %lu events in %.2f sec: %f evts/s", *counter, diff, *counter / diff);

  vnet_app_detach_args_t detach_args = {
    .app_index = app_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  return 0;
}

static int
session_test_mq_basic (vlib_main_t * vm, unformat_input_t * input)
{
  svm_msg_q_cfg_t _cfg, *cfg = &_cfg;
  svm_msg_q_msg_t msg1, msg2, msg[12];
  int __clib_unused verbose, i, rv;
  svm_msg_q_shared_t *smq;
  svm_msg_q_ring_t *ring;
  svm_msg_q_t _mq = { 0 }, *mq = &_mq;
  u8 *rings_ptr;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  svm_msg_q_ring_cfg_t rc[2] = { {8, 8, 0}
  , {8, 16, 0}
  };
  cfg->consumer_pid = ~0;
  cfg->n_rings = 2;
  cfg->q_nitems = 16;
  cfg->ring_cfgs = rc;

  smq = svm_msg_q_alloc (cfg);
  svm_msg_q_attach (mq, smq);
  SESSION_TEST (smq != 0, "svm_msg_q_alloc");
  SESSION_TEST (vec_len (mq->rings) == 2, "ring allocation");
  rings_ptr = (u8 *) mq->rings[0].shr->data;
  vec_foreach (ring, mq->rings)
  {
    SESSION_TEST (ring->shr->data == rings_ptr, "ring data");
    rings_ptr += (uword) ring->nitems * ring->elsize;
    rings_ptr += sizeof (svm_msg_q_ring_shared_t);
  }

  msg1 = svm_msg_q_alloc_msg (mq, 8);
  rv = (mq->rings[0].shr->cursize != 1 || msg1.ring_index != 0 ||
	msg1.elt_index != 0);
  SESSION_TEST (rv == 0, "msg alloc1");

  msg2 = svm_msg_q_alloc_msg (mq, 15);
  rv = (mq->rings[1].shr->cursize != 1 || msg2.ring_index != 1 ||
	msg2.elt_index != 0);
  SESSION_TEST (rv == 0, "msg alloc2");

  svm_msg_q_free_msg (mq, &msg1);
  SESSION_TEST (mq->rings[0].shr->cursize == 0, "free msg");

  for (i = 0; i < 12; i++)
    {
      msg[i] = svm_msg_q_alloc_msg (mq, 7);
      *(u32 *) svm_msg_q_msg_data (mq, &msg[i]) = i;
    }

  rv = (mq->rings[0].shr->cursize != 8 || mq->rings[1].shr->cursize != 5);
  SESSION_TEST (rv == 0, "msg alloc3");

  *(u32 *) svm_msg_q_msg_data (mq, &msg2) = 123;
  svm_msg_q_add (mq, &msg2, SVM_Q_NOWAIT);
  for (i = 0; i < 12; i++)
    svm_msg_q_add (mq, &msg[i], SVM_Q_NOWAIT);

  rv = svm_msg_q_sub (mq, &msg2, SVM_Q_NOWAIT, 0);
  SESSION_TEST (rv == 0, "dequeue1");

  SESSION_TEST (msg2.ring_index == 1 && msg2.elt_index == 0,
		"dequeue1 result");
  rv = (*(u32 *) svm_msg_q_msg_data (mq, &msg2) == 123);
  SESSION_TEST (rv, "dequeue 1 data");

  svm_msg_q_free_msg (mq, &msg2);

  for (i = 0; i < 12; i++)
    {
      if (svm_msg_q_sub (mq, &msg[i], SVM_Q_NOWAIT, 0))
	SESSION_TEST (0, "dequeue2");
      if (i < 8)
	{
	  if (msg[i].ring_index != 0 || msg[i].elt_index != (i + 1) % 8)
	    SESSION_TEST (0, "dequeue2 result2");
	}
      else
	{
	  if (msg[i].ring_index != 1 || msg[i].elt_index != (i - 8) + 1)
	    SESSION_TEST (0, "dequeue2 result3");
	}
      if (*(u32 *) svm_msg_q_msg_data (mq, &msg[i]) != i)
	SESSION_TEST (0, "dequeue2 wrong data");
      svm_msg_q_free_msg (mq, &msg[i]);
    }
  rv = (mq->rings[0].shr->cursize == 0 && mq->rings[1].shr->cursize == 0);
  SESSION_TEST (rv, "post dequeue");

  return 0;
}

static f32
session_get_memory_usage (void)
{
  clib_mem_heap_t *heap = clib_mem_get_heap ();
  u8 *s = 0;
  char *ss;
  f32 used = 0.0;

  s = format (s, "%U\n", format_clib_mem_heap, heap, 0);
  ss = strstr ((char *) s, "used:");
  if (ss)
    {
      if (sscanf (ss, "used: %f", &used) != 1)
	clib_warning ("invalid 'used' value");
    }
  else
    clib_warning ("substring 'used:' not found from show memory");
  vec_free (s);
  return (used);
}

static int
session_test_enable_disable (vlib_main_t *vm, unformat_input_t *input)
{
  u32 iteration = 100, i, n_sessions = 0;
  uword was_enabled;
  f32 was_using, now_using;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "repeat %d", &iteration))
	;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  for (int thread_index = 0; thread_index <= vlib_num_workers ();
       thread_index++)
    n_sessions += pool_elts (session_main.wrk[thread_index].sessions);

  was_enabled = clib_mem_trace_enable_disable (0);
  /* warm up */
  for (i = 0; i < 10; i++)
    {
      session_test_disable_rt_backend_engine (vm);
      session_test_enable_sdl_engine (vm);
      session_test_disable_rt_backend_engine (vm);
      session_test_enable_rule_table_engine (vm);
    }
  was_using = session_get_memory_usage ();

  for (i = 0; i < iteration; i++)
    {
      session_test_disable_rt_backend_engine (vm);
      session_test_enable_sdl_engine (vm);
      session_test_disable_rt_backend_engine (vm);
      session_test_enable_rule_table_engine (vm);
    }
  now_using = session_get_memory_usage ();

  clib_mem_trace_enable_disable (was_enabled);
  if (n_sessions)
    SESSION_TEST ((now_using < was_using + (1 << 15)),
		  "was using %.2fM, now using %.2fM", was_using, now_using);
  else
    SESSION_TEST ((was_using == now_using), "was using %.2fM, now using %.2fM",
		  was_using, now_using);

  return 0;
}

static int
session_test_sdl (vlib_main_t *vm, unformat_input_t *input)
{
  session_table_t *st = session_table_alloc ();
  u16 lcl_port = 0, rmt_port = 0;
  u32 action_index = 1, res;
  int verbose = 0, error;
  ip4_address_t rmt_ip;
  const char ip_str_1234[] = "1.2.3.4";
  inet_pton (AF_INET, ip_str_1234, &rmt_ip);
  ip4_address_t lcl_ip = {
    .as_u32 = clib_host_to_net_u32 (0x0),
  };
  ip6_address_t lcl_ip6 = {
    .as_u64 = { 0, 0 },
  };
  fib_prefix_t rmt_pref = {
    .fp_addr.ip4.as_u32 = rmt_ip.as_u32,
    .fp_len = 16,
    .fp_proto = FIB_PROTOCOL_IP4,
  };
  fib_prefix_t lcl_pref = {
    .fp_addr.ip4.as_u32 = lcl_ip.as_u32,
    .fp_len = 0,
    .fp_proto = 0,
  };
  session_rule_table_add_del_args_t args = {
    .lcl = lcl_pref,
    .rmt = rmt_pref,
    .lcl_port = lcl_port,
    .rmt_port = rmt_port,
    .action_index = action_index++,
    .is_add = 1,
  };
  const char ip_str_1200[] = "1.2.0.0";
  const char ip_str_1230[] = "1.2.3.0";
  const char ip_str_1111[] = "1.1.1.1";
  const char ip6_str[] = "2501:0db8:85a3:0000:0000:8a2e:0371:1";
  const char ip6_str2[] = "2501:0db8:85a3:0000:0000:8a2e:0372:1";
  u32 walk_count;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "verbose"))
	verbose = 1;
      else
	{
	  vlib_cli_output (vm, "parse error: '%U'", format_unformat_error,
			   input);
	  return -1;
	}
    }

  session_test_disable_rt_backend_engine (vm);
  session_test_enable_sdl_engine (vm);

  session_table_init (st, FIB_PROTOCOL_MAX);
  vec_add1 (st->appns_index,
	    app_namespace_index (app_namespace_get_default ()));
  session_rules_table_init (st, FIB_PROTOCOL_MAX);

  /* Add 1.2.0.0/16 */
  args.rmt.fp_len = 16;
  inet_pton (AF_INET, ip_str_1200, &args.rmt.fp_addr.ip4.as_u32);
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add %s/%d action %d", ip_str_1200,
		args.rmt.fp_len, action_index - 1);

  /* Lookup 1.2.3.4 */
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == action_index - 1),
		"Lookup %s, action should "
		"be 1: %d",
		ip_str_1234, action_index - 1);

  /*
   * Add 1.2.3.0/24
   */
  args.rmt.fp_len = 24;
  inet_pton (AF_INET, ip_str_1230, &args.rmt.fp_addr.ip4.as_u32);
  args.action_index = action_index++;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add %s/%d action %d", ip_str_1230,
		args.rmt.fp_len, action_index - 1);

  /* Lookup 1.2.3.4 */
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == action_index - 1),
		"Lookup %s, action should "
		"be 2: %d",
		ip_str_1234, action_index - 1);

  /* look up 1.1.1.1, should be -1 (invalid index) */
  inet_pton (AF_INET, ip_str_1111, &rmt_ip);
  res = session_rules_table_lookup4 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip, &rmt_ip, lcl_port, rmt_port);
  SESSION_TEST ((res == SESSION_TABLE_INVALID_INDEX),
		"Lookup %s, action should "
		"be -1: %d",
		ip_str_1111, res);

  /* Add again 1.2.0.0/16, should be rejected */
  args.rmt.fp_len = 16;
  inet_pton (AF_INET, ip_str_1200, &args.rmt.fp_addr.ip4.as_u32);
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == SESSION_E_IPINUSE), "Add %s/%d action %d",
		ip_str_1200, args.rmt.fp_len, error);
  /*
   * Add 0.0.0.0/0, should get an error
   */
  args.rmt.fp_len = 0;
  args.rmt.fp_addr.ip4.as_u32 = 0;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == SESSION_E_IPINUSE), "Add 0.0.0.0/%d action %d",
		args.rmt.fp_len, error);

  /* delete 0.0.0.0 should be rejected */
  args.is_add = 0;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == SESSION_E_NOROUTE), "Del 0.0.0.0/%d action %d",
		args.rmt.fp_len, error);

  /*
   * Add an exact tagged rule and exercise SDL dump, show-one, walk and
   * duplicate-tag rejection paths.
   */
  args.is_add = 1;
  args.rmt.fp_len = 32;
  args.rmt.fp_proto = FIB_PROTOCOL_IP4;
  inet_pton (AF_INET, ip_str_1234, &args.rmt.fp_addr.ip4.as_u32);
  args.action_index = action_index++;
  args.tag = format (0, "sdl-exact-ip4");
  error = session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add %s/%d tag %v", ip_str_1234, args.rmt.fp_len, args.tag);

  walk_count = 0;
  session_sdl_table_walk4 (st->srtg_handle, session_test_sdl_walk_cb, &walk_count);
  SESSION_TEST ((walk_count >= 3), "SDL ip4 walk should find rules: %u", walk_count);

  ip46_address_t show_ip = { .ip4 = args.rmt.fp_addr.ip4 };
  session_rules_table_show_rule (vm, st->srtg_handle, TRANSPORT_PROTO_TCP, 0, 0, &show_ip, 0, 1);
  session_rules_table_cli_dump (vm, st->srtg_handle, TRANSPORT_PROTO_TCP, FIB_PROTOCOL_IP4);

  error = session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == SESSION_E_INVALID), "Add duplicate SDL tag should fail");

  args.is_add = 0;
  args.rmt.fp_len = 0;
  args.rmt.fp_addr.ip4.as_u32 = 0;
  error = session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Del SDL rule by tag %v", args.tag);
  vec_free (args.tag);
  args.tag = 0;
  if (verbose)
    session_rules_table_cli_dump (vm, st->srtg_handle, TRANSPORT_PROTO_TCP,
				  FIB_PROTOCOL_IP4);

  /*
   * Clean up
   * Delete 1.2.0.0/16
   * Delete 1.2.3.0/24
   */
  inet_pton (AF_INET, ip_str_1200, &args.rmt.fp_addr.ip4.as_u32);
  args.rmt.fp_len = 16;
  args.is_add = 0;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Del %s/%d should 0: %d", ip_str_1200,
		args.rmt.fp_len, error);

  inet_pton (AF_INET, ip_str_1230, &args.rmt.fp_addr.ip4.as_u32);
  args.rmt.fp_len = 24;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Del %s/%d, should be 0: %d", ip_str_1230,
		args.rmt.fp_len, error);
  if (verbose)
    session_rules_table_cli_dump (vm, st->srtg_handle, TRANSPORT_PROTO_TCP,
				  FIB_PROTOCOL_IP4);

  /* ip6 tests */

  /*
   * Add ip6 2001:0db8:85a3:0000:0000:8a2e:0371:1/124
   */
  ip6_address_t lcl_lkup;
  inet_pton (AF_INET6, ip6_str, &args.rmt.fp_addr.ip6);
  args.rmt.fp_len = 124;
  args.rmt.fp_proto = FIB_PROTOCOL_IP6;
  args.action_index = action_index++;
  args.is_add = 1;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "Add %s/%d action %d", ip6_str, args.rmt.fp_len,
		action_index - 1);
  if (verbose)
    session_rules_table_cli_dump (vm, st->srtg_handle, TRANSPORT_PROTO_TCP,
				  FIB_PROTOCOL_IP6);

  /* Lookup 2001:0db8:85a3:0000:0000:8a2e:0371:1 */
  res = session_rules_table_lookup6 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip6, &args.rmt.fp_addr.ip6, lcl_port,
				     rmt_port);
  SESSION_TEST ((res == action_index - 1),
		"Lookup %s action should "
		"be 3: %d",
		ip6_str, action_index - 1);

  walk_count = 0;
  session_sdl_table_walk6 (st->srtg_handle, session_test_sdl_walk_cb, &walk_count);
  SESSION_TEST ((walk_count >= 1), "SDL ip6 walk should find rules: %u", walk_count);

  show_ip.ip6 = args.rmt.fp_addr.ip6;
  session_rules_table_show_rule (vm, st->srtg_handle, TRANSPORT_PROTO_TCP, 0, 0, &show_ip, 0, 0);
  session_rules_table_cli_dump (vm, st->srtg_handle, TRANSPORT_PROTO_TCP, FIB_PROTOCOL_IP6);

  /* Lookup 2001:0db8:85a3:0000:0000:8a2e:0372:1 */
  inet_pton (AF_INET6, ip6_str2, &lcl_lkup);
  res = session_rules_table_lookup6 (st->srtg_handle, TRANSPORT_PROTO_TCP,
				     &lcl_ip6, &lcl_lkup, lcl_port, rmt_port);
  SESSION_TEST ((res == SESSION_TABLE_INVALID_INDEX),
		"Lookup %s action should "
		"be -1: %d",
		ip6_str2, res);

  /*
   * del ip6 2001:0db8:85a3:0000:0000:8a2e:0371:1/124
   */
  args.is_add = 0;
  args.rmt.fp_len = 124;
  error =
    session_rules_table_add_del (st->srtg_handle, TRANSPORT_PROTO_TCP, &args);
  SESSION_TEST ((error == 0), "del %s/%d, should be 0: %d", ip6_str,
		args.rmt.fp_len, error);
  if (verbose)
    session_rules_table_cli_dump (vm, st->srtg_handle, TRANSPORT_PROTO_TCP,
				  FIB_PROTOCOL_IP6);

  session_table_free (st, FIB_PROTOCOL_MAX);

  return 0;
}

static int
session_test_ext_cfg (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  transport_endpt_ext_cfg_t *ext_cfg;

  ext_cfg = session_endpoint_add_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_HTTP,
					  sizeof (ext_cfg->opaque));
  ext_cfg->opaque = 60;

  ext_cfg =
    session_endpoint_add_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_CRYPTO,
				  sizeof (transport_endpt_crypto_cfg_t));
  ext_cfg->crypto.ckpair_index = 1;

  ext_cfg = session_endpoint_add_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_NONE,
					  sizeof (ext_cfg->opaque));
  ext_cfg->opaque = 345;

  ext_cfg = session_endpoint_get_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_HTTP);
  SESSION_TEST ((ext_cfg != 0),
		"TRANSPORT_ENDPT_EXT_CFG_HTTP should be present");
  SESSION_TEST ((ext_cfg->opaque == 60),
		"TRANSPORT_ENDPT_EXT_CFG_HTTP opaque value should be 60: %u",
		ext_cfg->opaque);
  ext_cfg =
    session_endpoint_get_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_CRYPTO);
  SESSION_TEST ((ext_cfg != 0),
		"TRANSPORT_ENDPT_EXT_CFG_CRYPTO should be present");
  SESSION_TEST (
    (ext_cfg->crypto.ckpair_index == 1),
    "TRANSPORT_ENDPT_EXT_CFG_HTTP ckpair_index value should be 1: %u",
    ext_cfg->crypto.ckpair_index);
  ext_cfg = session_endpoint_get_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_NONE);
  SESSION_TEST ((ext_cfg != 0),
		"TRANSPORT_ENDPT_EXT_CFG_NONE should be present");
  SESSION_TEST ((ext_cfg->opaque == 345),
		"TRANSPORT_ENDPT_EXT_CFG_HTTP opaque value should be 345: %u",
		ext_cfg->opaque);
  session_endpoint_free_ext_cfgs (&sep);

  return 0;
}

/* An evt-collector enabled without sizes gets the default fifo and segment sizes */
static int
session_test_evt_collector_cfg (vlib_main_t *vm, unformat_input_t *input)
{
  segment_manager_props_t *props;
  u8 *name = format (0, "app-evt-collector");
  application_t *app;

  /* Enable only once, as nothing can disable the collector */
  if (!(app = application_lookup_name (name)))
    {
      session_test_cli_input (vm, "app evt-collector enable");
      app = application_lookup_name (name);
    }
  vec_free (name);
  SESSION_TEST (app != 0, "evt-collector app should be attached");

  props = application_segment_manager_properties (app);
  SESSION_TEST (props->rx_fifo_size == 4 << 20, "rx fifo size should be 4m: %u",
		props->rx_fifo_size);
  SESSION_TEST (props->tx_fifo_size == 4 << 20, "tx fifo size should be 4m: %u",
		props->tx_fifo_size);
  SESSION_TEST (props->segment_size == 32 << 20, "segment size should be 32m: %lu",
		props->segment_size);

  return 0;
}

static int
session_test_app_crypto (vlib_main_t *vm, unformat_input_t *input)
{
  app_crypto_async_req_ticket_t ticket;
  app_crypto_ca_trust_int_ctx_t *cti;
  app_crypto_ca_trust_t *ca_trust;
  app_tls_profile_t *tls_profile;
  u64 options[APP_OPTIONS_N_OPTIONS];
  app_worker_t *app_wrk;
  application_t *app;
  u32 app_index, ck0, ck1;
  u8 cert0[] = "cert0";
  u8 cert1[] = "cert1";
  u8 key0[] = "key0";
  u8 key1[] = "key1";
  u8 *cmd;
  int error;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;

  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "session_test_app_crypto"),
  };

  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "app crypto test app attached: %U", format_session_error, error);
  app_index = attach_args.app_index;
  vec_free (attach_args.name);

  app = application_get (app_index);
  app_wrk = application_get_worker (app, 0);
  SESSION_TEST ((app_wrk != 0), "app crypto test worker exists");

  session_test_cli_input (vm, "show session states");
  session_test_cli_input (vm, "show session protos");
  session_test_cli_input (vm, "show session transport");
  session_test_cli_input (vm, "show session rt-backend");
  session_test_cli_input (vm, "show session lookup");
  session_test_cli_input (vm, "show session lookup table 0");

  vnet_app_add_cert_key_pair_args_t ck_args = {
    .cert = cert0,
    .key = key0,
    .cert_len = sizeof (cert0),
    .key_len = sizeof (key0),
  };
  error = vnet_app_add_cert_key_pair (&ck_args);
  SESSION_TEST ((error == 0), "add cert/key pair 0");
  ck0 = ck_args.index;
  SESSION_TEST ((app_cert_key_pair_get_default () != 0), "default cert/key pair exists");

  ck_args.cert = cert1;
  ck_args.key = key1;
  ck_args.cert_len = sizeof (cert1);
  ck_args.key_len = sizeof (key1);
  error = vnet_app_add_cert_key_pair (&ck_args);
  SESSION_TEST ((error == 0), "add cert/key pair 1");
  ck1 = ck_args.index;

  session_test_cli_input (vm, "show app certificate");

  error = vnet_app_del_cert_key_pair (ck1);
  SESSION_TEST ((error == 0), "delete cert/key pair 1");
  SESSION_TEST ((app_cert_key_pair_get_if_valid (ck1) == 0), "deleted cert/key pair is invalid");
  error = vnet_app_del_cert_key_pair (ck1);
  SESSION_TEST ((error == SESSION_E_INVALID), "delete invalid cert/key pair should fail");
  if (ck0 != 0)
    {
      error = vnet_app_del_cert_key_pair (ck0);
      SESSION_TEST ((error == 0), "delete non-default cert/key pair 0");
    }

  app_ca_trust_add_args_t ca_args = {
    .ca_chain = format (0, "test-ca-chain"),
    .crl = format (0, "old-crl"),
  };
  error = app_crypto_add_ca_trust (app_index, &ca_args);
  SESSION_TEST ((error == 0), "add ca trust store");
  ca_trust = app_crypto_get_wrk_ca_trust (app_wrk->wrk_index, ca_args.index);
  SESSION_TEST ((ca_trust != 0), "get worker ca trust store");
  SESSION_TEST ((app_crypto_get_int_ca_trust (ca_trust, vlib_num_workers () + 1) == 0),
		"out-of-range ca trust internal context should be invalid");

  session_test_ca_update_count = 0;
  cti = app_crypto_alloc_int_ca_trust (ca_trust, vlib_get_thread_index ());
  cti->update_cb = session_test_ca_update_cb;

  app_ca_trust_update_crl_args_t crl_args = {
    .ca_trust_index = ca_args.index,
    .crl = format (0, "new-crl"),
  };
  error = app_crypto_update_ca_trust_crl (app_index, &crl_args);
  SESSION_TEST ((error == 0), "update ca trust crl");
  SESSION_TEST ((session_test_ca_update_count == 1 &&
		 session_test_ca_update_type == APP_CA_TRUST_UPDATE_TYPE_CRL),
		"ca trust crl update callback should run");

  crl_args.crl = format (0, "invalid-app-crl");
  error = app_crypto_update_ca_trust_crl (APP_INVALID_INDEX, &crl_args);
  SESSION_TEST ((error == SESSION_E_INVALID), "ca trust crl update with invalid app should fail");
  vec_free (crl_args.crl);

  crl_args.ca_trust_index = ~0;
  crl_args.crl = format (0, "invalid-index-crl");
  error = app_crypto_update_ca_trust_crl (app_index, &crl_args);
  SESSION_TEST ((error == SESSION_E_INVALID),
		"ca trust crl update with invalid trust index should fail");
  vec_free (crl_args.crl);

  app_tls_profile_add_args_t profile_args = {
    .cipher_list = format (0, "AES128-SHA"),
    .ciphersuites = format (0, "TLS_AES_128_GCM_SHA256"),
    .groups = format (0, "X25519"),
    .min_version = APP_TLS_VERSION_SSL3,
    .max_version = APP_TLS_VERSION_1_3,
  };
  error = app_crypto_add_tls_profile (app_index, &profile_args);
  SESSION_TEST ((error == 0), "add tls profile");
  tls_profile = app_crypto_get_tls_profile (app_wrk->wrk_index, profile_args.index);
  SESSION_TEST ((tls_profile != 0 && tls_profile->profile_index == profile_args.index),
		"get tls profile");
  app_crypto_del_tls_profile (app_index, profile_args.index + 1);

  cmd = format (0, "show app tls-profile app %u%c", app_index, 0);
  session_test_cli_input (vm, (char *) cmd);
  vec_free (cmd);

  cmd = format (0,
		"app crypto add tls-profile app %u min-version ssl3 "
		"max-version 1.1%c",
		app_index, 0);
  session_test_cli_input (vm, (char *) cmd);
  vec_free (cmd);

  cmd = format (0, "show app tls-profile app %u%c", app_index, 0);
  session_test_cli_input (vm, (char *) cmd);
  vec_free (cmd);

  session_test_crypto_async_count = 0;
  session_test_crypto_async_reply_count = 0;
  session_test_crypto_async_last_req = 0;
  app_crypto_async_req_t async_req = {
    .req_type = APP_CRYPTO_ASYNC_REQ_TYPE_CERT,
    .handle = { .opaque = 0xfeedface, .thread_index = vlib_get_thread_index () },
    .cb = session_test_crypto_async_reply_cb,
    .app_wrk_index = app_wrk->wrk_index,
  };

  ticket = app_crypto_async_req (&async_req);
  SESSION_TEST ((ticket.as_u64 == APP_CRYPTO_ASYNC_INVALID_TICKET.as_u64),
		"async crypto request without callback should fail");

  app->cb_fns.app_crypto_async = session_test_crypto_async_cb;
  ticket = app_crypto_async_req (&async_req);
  SESSION_TEST ((ticket.as_u64 != APP_CRYPTO_ASYNC_INVALID_TICKET.as_u64),
		"async crypto request should allocate ticket");
  SESSION_TEST ((session_test_crypto_async_count == 1 && session_test_crypto_async_last_req != 0),
		"async crypto callback should receive request");

  app_crypto_async_reply_t reply = {
    .app_index = app_index,
    .req_index = ticket.req_index,
    .handle = { .thread_index = vlib_get_thread_index () },
    .req_type = APP_CRYPTO_ASYNC_REQ_TYPE_CERT,
  };
  app_crypto_async_reply (&reply);
  SESSION_TEST ((session_test_crypto_async_reply_count == 1 &&
		 session_test_crypto_async_reply_handle.opaque == 0xfeedface),
		"async crypto reply callback should run");

  async_req.handle.opaque = 0xbaadf00d;
  ticket = app_crypto_async_req (&async_req);
  SESSION_TEST ((ticket.as_u64 != APP_CRYPTO_ASYNC_INVALID_TICKET.as_u64),
		"async crypto request to cancel should allocate ticket");
  app_crypto_async_cancel_req (ticket);
  reply.req_index = ticket.req_index;
  app_crypto_async_reply (&reply);
  SESSION_TEST ((session_test_crypto_async_reply_count == 1),
		"cancelled async crypto request should not call reply callback");
  app_crypto_async_cancel_req (ticket);

  vnet_app_detach_args_t detach_args = {
    .app_index = app_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  SESSION_TEST ((session_test_ca_update_count == 2 &&
		 session_test_ca_update_type == APP_CA_TRUST_UPDATE_TYPE_DEL),
		"ca trust delete callback should run on detach");

  return 0;
}

static int
session_test_reconn_while_closed (vlib_main_t *vm, unformat_input_t *input)
{
  u64 options[APP_OPTIONS_N_OPTIONS], placeholder_secret = 1234;
  u32 server_index, client_index, sw_if_index[2], tries = 0;
  u16 placeholder_server_port = 1234, placeholder_client_port = 5678;
  session_endpoint_cfg_t server_sep = SESSION_ENDPOINT_CFG_NULL;
  session_endpoint_cfg_t client_sep = SESSION_ENDPOINT_CFG_NULL;
  u32 client_vrf = 0, server_vrf = 1;
  ip4_address_t intf_addr[2];
  u8 *appns_id;
  int error;

  ST_DBG ("session_test_reconn_while_closed");

  /* Reset global state */
  connected_session_index = connected_session_thread = ~0;
  accepted_session_index = accepted_session_thread = ~0;
  placeholder_accept = 0;
  app_session_error = 0;

  /* Create the loopbacks */
  intf_addr[0].as_u32 = clib_host_to_net_u32 (0x03030303);
  session_create_lookpback (client_vrf, &sw_if_index[0], &intf_addr[0]);
  intf_addr[1].as_u32 = clib_host_to_net_u32 (0x04040404);
  session_create_lookpback (server_vrf, &sw_if_index[1], &intf_addr[1]);
  session_add_del_route_via_lookup_in_table (
    client_vrf, server_vrf, &intf_addr[1], 32, 1 /* is_add */);
  session_add_del_route_via_lookup_in_table (
    server_vrf, client_vrf, &intf_addr[0], 32, 1 /* is_add */);

  /* Insert namespace */
  appns_id = format (0, "appns_server");
  vnet_app_namespace_add_del_args_t ns_args = { .ns_id = appns_id,
						.secret = placeholder_secret,
						.sw_if_index = sw_if_index[1],
						.ip4_fib_id = 0,
						.is_add = 1 };
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns insertion should succeed: %d", error);

  /* Attach client/server */
  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;

  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "session_test_client"),
  };

  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "client app attached: %U", format_session_error,
		error);
  client_index = attach_args.app_index;
  vec_free (attach_args.name);

  attach_args.name = format (0, "session_test_server");
  attach_args.namespace_id = appns_id;
  attach_args.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 32 << 20;
  attach_args.options[APP_OPTIONS_NAMESPACE_SECRET] = placeholder_secret;
  error = vnet_application_attach (&attach_args);
  SESSION_TEST ((error == 0), "server app attached: %U", format_session_error,
		error);
  vec_free (attach_args.name);
  server_index = attach_args.app_index;

  /* Listen on server */
  server_sep.is_ip4 = 1;
  server_sep.port = placeholder_server_port;
  vnet_listen_args_t bind_args = {
    .sep_ext = server_sep,
    .app_index = server_index,
  };
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server is listening");

  /* First connection: Connect with fixed 5-tuple */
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

  connected_session_index = connected_session_thread = ~0;
  accepted_session_index = accepted_session_thread = ~0;
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "connecting first session");

  /* Wait for connection establishment */
  tries = 0;
  while (placeholder_accept == 0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((accepted_session_index != ~0),
		"first session is accepted: %u", accepted_session_index);
  while (connected_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((connected_session_index != ~0),
		"first session is connected: %u", connected_session_index);

  /* Acquire server side connections prior to disconnect for later use */
  transport_connection_t *tc = session_get_transport (
    session_get (accepted_session_index, accepted_session_thread));

  /* Close the first connection from server side */
  vnet_disconnect_args_t disconnect_args = {
    .handle =
      session_make_handle (accepted_session_index, accepted_session_thread),
    .app_index = server_index,
  };
  error = vnet_disconnect_session (&disconnect_args);
  SESSION_TEST ((error == 0), "first session is being disconnected by server");

  /* Wait for disconnection of client */
  tries = 0;
  while (connected_session_index != ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 100e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((connected_session_index == ~0),
		"the client connection is disconnected");

  /* force server side to get CLOSED state */
  transport_reset (tc->proto, tc->c_index, tc->thread_index);
  tcp_connection_t *tcp = tcp_connection_get_if_valid (tc->c_index, tc->thread_index);
  SESSION_TEST ((tcp && tcp->state == TCP_STATE_CLOSED),
		"the server connection is in CLOSED");

  /* Second connection: attempt to reconnect with same 5-tuple */
  ST_DBG ("Trying to reconnect to CLOSED Server session");
  placeholder_accept = 0;

  /* Use identical 5-tuple */
  error = vnet_connect (&connect_args);
  SESSION_TEST (error == 0, "immediate second connect should not fail: %U",
		format_session_error, error);
  /* If connect succeeds, wait a bit to see if connection actually establishes
   */
  tries = 0;
  while (connected_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (connected_session_index != ~0,
		"immediate second connection should establish");

  /* Clean up the second connection */
  if (connected_session_index != ~0)
    {
      disconnect_args.handle = session_make_handle (connected_session_index,
						    connected_session_thread);
      disconnect_args.app_index = client_index;
      error = vnet_disconnect_session (&disconnect_args);
      SESSION_TEST ((error == 0), "second disconnect should work");
    }

  /* Cleanup */
  vnet_app_detach_args_t detach_args = {
    .app_index = server_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  detach_args.app_index = client_index;
  vnet_application_detach (&detach_args);

  ns_args.is_add = 0;
  error = vnet_app_namespace_add_del (&ns_args);
  SESSION_TEST ((error == 0), "app ns delete should succeed: %d", error);

  /* Allow cleanup to finish */
  vlib_process_suspend (vm, 100e-3);

  session_add_del_route_via_lookup_in_table (
    client_vrf, server_vrf, &intf_addr[1], 32, 0 /* is_add */);
  session_add_del_route_via_lookup_in_table (
    server_vrf, client_vrf, &intf_addr[0], 32, 0 /* is_add */);

  session_delete_loopback (sw_if_index[0]);
  session_delete_loopback (sw_if_index[1]);

  vec_free (appns_id);

  return 0;
}

static int
session_test_port_exhaust (vlib_main_t *vm, unformat_input_t *input)
{
  session_main_t *smm = vnet_get_session_main ();
  session_cb_vft_t cbs = placeholder_session_cbs;
  u16 port = clib_host_to_net_u16 (smm->port_allocator_min_src_port);
  u64 options[APP_OPTIONS_N_OPTIONS];
  transport_connection_t *tc;
  ip4_address_t intf_addr;
  u32 sw_if_index, app_index;
  int error;

  /* Allocation is random, so use a range with a single port */
  if (smm->port_allocator_max_src_port - smm->port_allocator_min_src_port != 1)
    {
      vlib_cli_output (vm, "port-exhaust needs one source port, e.g., "
			   "session { min-src-port 10000 max-src-port 10001 }");
      return 1;
    }

  intf_addr.as_u32 = clib_host_to_net_u32 (0x07070707);
  if (session_create_lookpback (0, &sw_if_index, &intf_addr))
    return 1;

  /* UDP sessions are added to the lookup table on connect */
  cbs.session_cleanup_callback = 0;
  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &cbs,
    .name = format (0, "session_test_port_exhaust"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "app attached: %U", format_session_error, error);
  app_index = attach_args.app_index;

  vnet_connect_args_t connect_args = {
    .sep_ext = {
      .is_ip4 = 1,
      .ip.ip4.as_u32 = clib_host_to_net_u32 (0x07070708),
      .port = clib_host_to_net_u16 (1234),
      .transport_proto = TRANSPORT_PROTO_UDP,
      .peer.sw_if_index = ENDPOINT_INVALID_INDEX,
    },
    .app_index = app_index,
  };

  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "first connect should work: %U", format_session_error, error);
  tc = session_get_transport (session_get_from_handle (connect_args.sh));
  SESSION_TEST ((tc->lcl_port == port), "first connect uses port %u",
		clib_net_to_host_u16 (tc->lcl_port));

  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == SESSION_E_NOPORT),
		"second connect to same remote should fail with no port: %U", format_session_error,
		error);

  connect_args.sep_ext.port = clib_host_to_net_u16 (1235);
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "connect to another remote port should work: %U",
		format_session_error, error);
  tc = session_get_transport (session_get_from_handle (connect_args.sh));
  SESSION_TEST ((tc->lcl_port == port), "other remote shares port %u",
		clib_net_to_host_u16 (tc->lcl_port));

  vnet_app_detach_args_t detach_args = {
    .app_index = app_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  session_delete_loopback (sw_if_index);

  return 0;
}

/* A zero length dgram alone in a udp session's tx fifo is dropped and the session is not
 * rescheduled for it */
static int
session_test_zero_len_dgram (vlib_main_t *vm, unformat_input_t *input)
{
  u64 options[APP_OPTIONS_N_OPTIONS];
  app_session_transport_t at = {};
  u32 sw_if_index, app_index, tries;
  ip4_address_t intf_addr;
  u8 data = 0;
  session_t *s;
  int error, rv;

  intf_addr.as_u32 = clib_host_to_net_u32 (0x09090909);
  if (session_create_lookpback (0, &sw_if_index, &intf_addr))
    return 1;

  session_test_reset_placeholder_state ();
  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &placeholder_session_cbs,
    .name = format (0, "session_test_zero_len_dgram"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "app attached: %U", format_session_error, error);
  app_index = attach_args.app_index;

  vnet_connect_args_t connect_args = {
    .sep_ext = {
      .is_ip4 = 1,
      .ip.ip4.as_u32 = clib_host_to_net_u32 (0x0909090a),
      .port = clib_host_to_net_u16 (1234),
      .transport_proto = TRANSPORT_PROTO_UDP,
      .peer.sw_if_index = ENDPOINT_INVALID_INDEX,
    },
    .app_index = app_index,
  };
  error = vnet_connect2 (&connect_args);
  SESSION_TEST ((error == 0), "udp connect should start: %U", format_session_error, error);

  tries = 0;
  while (connected_session_index == ~0 && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((connected_session_index != ~0), "app should be notified of the connect");

  /* Only a dgram header, with data length 0 */
  s = session_get (connected_session_index, connected_session_thread);
  at.is_ip4 = 1;
  rv = app_send_dgram_raw (s->tx_fifo, &at, 0, &data, 0, SESSION_IO_EVT_TX, 0 /* do_evt */,
			   0 /* noblock */);
  SESSION_TEST ((rv == 0), "zero length dgram should be enqueued");
  SESSION_TEST ((svm_fifo_max_dequeue (s->tx_fifo) == sizeof (session_dgram_hdr_t)),
		"tx fifo should hold the dgram header");
  if (svm_fifo_set_event (s->tx_fifo))
    session_send_io_evt_to_thread (s->tx_fifo, SESSION_IO_EVT_TX);

  tries = 0;
  while (svm_fifo_max_dequeue (s->tx_fifo) && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
      s = session_get (connected_session_index, connected_session_thread);
    }

  SESSION_TEST ((svm_fifo_max_dequeue (s->tx_fifo) == 0),
		"zero length dgram should be dropped, tx fifo has %u bytes",
		svm_fifo_max_dequeue (s->tx_fifo));
  SESSION_TEST ((!svm_fifo_has_event (s->tx_fifo)), "session should not be rescheduled");

  vnet_app_detach_args_t detach_args = {
    .app_index = app_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  vnet_error_report (
    ip4_add_del_interface_address (vm, sw_if_index, &intf_addr, 24, 1 /* is_del */));
  session_delete_loopback (sw_if_index);

  return 0;
}

static volatile int ct_accept_error_connected;
static volatile session_error_t ct_accept_error_err;

static int
ct_accept_error_connected_cb (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  ct_accept_error_connected = 1;
  ct_accept_error_err = err;
  return 0;
}

/* Attach a cut-through server with the given fifo sizes and a client, then connect and wait for the
 * client's connect reply */
static int
ct_accept_error_connect (vlib_main_t *vm, u32 rx_fifo_size, u32 tx_fifo_size, u32 *server_index,
			 u32 *client_index, u32 *sm_index)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS];
  app_worker_t *server_wrk;
  u32 tries = 0;
  uword key, val;
  int error;

  ct_accept_error_connected = 0;
  ct_accept_error_err = SESSION_E_NONE;
  cbs.session_connected_callback = ct_accept_error_connected_cb;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  options[APP_OPTIONS_RX_FIFO_SIZE] = rx_fifo_size;
  options[APP_OPTIONS_TX_FIFO_SIZE] = tx_fifo_size;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &cbs,
    .name = format (0, "session_test_ct_server"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "server attached: %U", format_session_error, error);
  *server_index = attach_args.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1234);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t bind_args = {
    .sep_ext = sep,
    .app_index = *server_index,
  };
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server listening: %U", format_session_error, error);
  server_wrk = application_get_default_worker (application_get (*server_index));
  hash_foreach (key, val, server_wrk->listeners_table, ({ *sm_index = val; }));

  options[APP_OPTIONS_RX_FIFO_SIZE] = 0;
  options[APP_OPTIONS_TX_FIFO_SIZE] = 0;
  attach_args.name = format (0, "session_test_ct_client");
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "client attached: %U", format_session_error, error);
  *client_index = attach_args.app_index;

  vnet_connect_args_t connect_args = {
    .sep_ext = sep,
    .app_index = *client_index,
  };
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "connect should start: %U", format_session_error, error);

  while (!ct_accept_error_connected && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((ct_accept_error_connected), "client should get connect reply");

  return 0;
}

static void
ct_accept_error_detach (u32 server_index, u32 client_index)
{
  vnet_app_detach_args_t detach_args = {
    .app_index = client_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  detach_args.app_index = server_index;
  vnet_application_detach (&detach_args);
}

static u32
ct_accept_error_wrk_index (u32 app_index)
{
  return application_get_default_worker (application_get (app_index))->wrk_index;
}

/* The session with fifos of the first app worker of a cl listener */
static session_t *
session_test_cl_wrk_session (session_handle_t lh)
{
  return session_get (app_listener_get_w_handle (lh)->cl_listeners[0], 0);
}

static u32 session_test_cl_snd_n_io_cbs;

static int
session_test_cl_snd_io_callback (session_t *s)
{
  session_test_cl_snd_n_io_cbs++;
  return 0;
}

/* An app worker's session of a cl listener still sends the dgrams its app queued, and their tx
 * event, if the app unlistens or detaches before the session node runs. A zero length dgram last,
 * which tx drops, does not hold it. The app gets none of the notifications it had pending. The
 * transport listener stops once the dgrams are sent */
static int
session_test_cl_close_drain (vlib_main_t *vm, unformat_input_t *input)
{
  u32 sw_if_index, rcv_app, snd_app, s_index, tc_index, tries, i, round, rcv_bytes, dgram_bytes;
  vnet_app_detach_args_t detach = { .api_client_index = ~0 };
  session_cb_vft_t snd_cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  app_session_transport_t at = {};
  session_event_t evt = {};
  ip4_address_t intf_addr;
  session_handle_t rcv_lh;
  app_worker_t *app_wrk;
  u8 data[64] = {};
  session_t *s, *rs;
  int rv;

  intf_addr.as_u32 = clib_host_to_net_u32 (0x0c0c0c0c);
  if (session_create_lookpback (0, &sw_if_index, &intf_addr))
    return 1;

  /* Builtin apps with segments for the fifos of cl listener sessions */
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  options[APP_OPTIONS_RX_FIFO_SIZE] = 16 << 10;
  options[APP_OPTIONS_TX_FIFO_SIZE] = 16 << 10;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &placeholder_session_cbs,
				    .name = format (0, "session_test_cl_rcv") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "receiver attached: %d", rv);
  rcv_app = attach.app_index;

  vnet_listen_args_t listen = { .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  listen.app_index = rcv_app;
  listen.sep_ext.is_ip4 = 1;
  listen.sep_ext.ip.ip4 = intf_addr;
  listen.sep_ext.port = clib_host_to_net_u16 (12370);
  listen.sep_ext.transport_proto = TRANSPORT_PROTO_UDP;
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "receiver listening: %d", rv);
  rcv_lh = listen.handle;
  dgram_bytes = sizeof (session_dgram_hdr_t) + sizeof (data);

  /* The sender counts the rx and tx notifications it gets */
  snd_cbs.builtin_app_rx_callback = session_test_cl_snd_io_callback;
  snd_cbs.builtin_app_tx_callback = session_test_cl_snd_io_callback;
  attach.session_cb_vft = &snd_cbs;
  session_test_cl_snd_n_io_cbs = 0;

  /* The sender unlistens in the first round and detaches in the second */
  for (round = 0; round < 2; round++)
    {
      attach.name = format (0, "session_test_cl_snd%u", round);
      rv = vnet_application_attach (&attach);
      vec_free (attach.name);
      SESSION_TEST (!rv, "sender attached: %d", rv);
      snd_app = attach.app_index;

      listen.app_index = snd_app;
      listen.sep_ext.port = clib_host_to_net_u16 (12371);
      rv = vnet_listen (&listen);
      SESSION_TEST (!rv, "sender listening: %d", rv);
      s = session_test_cl_wrk_session (listen.handle);
      s_index = s->session_index;
      tc_index = s->connection_index;

      /* From an address of the loopback's subnet, not a local one ip4-local drops as spoofed */
      at.is_ip4 = 1;
      at.lcl_ip.ip4.as_u32 = clib_host_to_net_u32 (0x0c0c0c0d);
      at.rmt_ip.ip4 = intf_addr;
      at.lcl_port = listen.sep_ext.port;
      at.rmt_port = clib_host_to_net_u16 (12370);
      for (i = 0; i < 4; i++)
	{
	  rv = app_send_dgram_raw (s->tx_fifo, &at, 0, data, sizeof (data), SESSION_IO_EVT_TX,
				   0 /* do_evt */, 0 /* noblock */);
	  SESSION_TEST (rv == sizeof (data), "dgram %u queued: %d", i, rv);
	}
      rv = app_send_dgram_raw (s->tx_fifo, &at, 0, data, 0, SESSION_IO_EVT_TX, 0 /* do_evt */,
			       0 /* noblock */);
      SESSION_TEST (rv == 0, "zero length dgram queued: %d", rv);
      /* As vcl does, to the cl thread's queue, a worker's if there are any */
      if (svm_fifo_set_event (s->tx_fifo))
	app_send_io_evt_to_vpp (session_main_get_vpp_event_queue (transport_cl_thread ()), s_index,
				SESSION_IO_EVT_TX_MAIN, SVM_Q_WAIT);

      rs = session_test_cl_wrk_session (rcv_lh);
      rcv_bytes = svm_fifo_max_dequeue (rs->rx_fifo);

      if (round == 0)
	{
	  /* Notifications rx and tx queued for the app, not flushed before it unlistens */
	  app_wrk = application_get_default_worker (application_get (snd_app));
	  evt.session_handle = session_handle (s);
	  evt.event_type = SESSION_IO_EVT_BUILTIN_RX;
	  app_worker_add_event_custom (app_wrk, 0 /* thread index */, &evt);
	  evt.event_type = SESSION_IO_EVT_TX_MAIN;
	  app_worker_add_event_custom (app_wrk, 0 /* thread index */, &evt);

	  vnet_unlisten_args_t unlisten = { .app_index = snd_app, .handle = listen.handle };
	  rv = vnet_unlisten (&unlisten);
	  SESSION_TEST (!rv, "sender unlistened: %d", rv);
	}
      else
	{
	  detach.app_index = snd_app;
	  rv = vnet_application_detach (&detach);
	  SESSION_TEST (!rv, "sender detached: %d", rv);
	}

      s = session_get_if_valid (s_index, 0);
      SESSION_TEST (s && (s->flags & SESSION_F_APP_CLOSED),
		    "round %u: closed session waits for its dgrams to be sent", round);
      SESSION_TEST (udp_listener_get (tc_index) != 0,
		    "round %u: transport listener outlives the close", round);

      for (tries = 0; session_get_if_valid (s_index, 0) && tries < 100; tries++)
	{
	  vlib_worker_thread_barrier_release (vm);
	  vlib_process_suspend (vm, 10e-3);
	  vlib_worker_thread_barrier_sync (vm);
	}
      SESSION_TEST (!session_get_if_valid (s_index, 0),
		    "round %u: session freed once its dgrams are sent", round);
      SESSION_TEST (!udp_listener_get (tc_index), "round %u: transport listener stopped with it",
		    round);
      SESSION_TEST (!session_test_cl_snd_n_io_cbs,
		    "round %u: closed session's app not notified (%u notifications)", round,
		    session_test_cl_snd_n_io_cbs);
      rs = session_test_cl_wrk_session (rcv_lh);
      SESSION_TEST (svm_fifo_max_dequeue (rs->rx_fifo) - rcv_bytes == 4 * dgram_bytes,
		    "round %u: receiver got the 4 dgrams (%u bytes, expected %u)", round,
		    svm_fifo_max_dequeue (rs->rx_fifo) - rcv_bytes, 4 * dgram_bytes);

      if (round == 0)
	{
	  detach.app_index = snd_app;
	  rv = vnet_application_detach (&detach);
	  SESSION_TEST (!rv, "sender detached: %d", rv);
	}
    }

  detach.app_index = rcv_app;
  rv = vnet_application_detach (&detach);
  SESSION_TEST (!rv, "receiver detached: %d", rv);
  vnet_error_report (
    ip4_add_del_interface_address (vm, sw_if_index, &intf_addr, 24, 1 /* is_del */));
  session_delete_loopback (sw_if_index);
  return 0;
}

static int
session_test_ct_accept_error (vlib_main_t *vm, unformat_input_t *input)
{
  /* Server rx and tx fifo sizes that can't fit a cut-through segment, so no segment is added, and
   * ones that fit it although the rx fifo is larger than the largest fifo the segment holds */
  u32 fifo_sizes[][2] = { { 256 << 20, 256 << 20 }, { 100 << 20, 4 << 10 } };
  u32 server_index, client_index, sm_index, i;
  u32 old_sm_index = ~0, old_server_wrk = ~0, old_client_wrk = ~0;
  segment_manager_t *sm;

  session_test_reset_placeholder_state ();

  for (i = 0; i < ARRAY_LEN (fifo_sizes); i++)
    {
      if (ct_accept_error_connect (vm, fifo_sizes[i][0], fifo_sizes[i][1], &server_index,
				   &client_index, &sm_index))
	return 1;
      SESSION_TEST ((ct_accept_error_err == SESSION_E_SEG_NO_SPACE),
		    "connect to server with %u MB rx fifo should fail with server fifo error: %U",
		    fifo_sizes[i][0] >> 20, format_session_error, ct_accept_error_err);
      SESSION_TEST ((placeholder_accept == 0), "server should not accept");
      sm = segment_manager_get (sm_index);
      SESSION_TEST ((pool_elts (sm->segments) == 0), "failed accept should leave no segment: %wu",
		    pool_elts (sm->segments));
      old_sm_index = sm_index;
      old_server_wrk = ct_accept_error_wrk_index (server_index);
      old_client_wrk = ct_accept_error_wrk_index (client_index);
      ct_accept_error_detach (server_index, client_index);
    }

  /* New apps usually reuse the freed segment manager and worker indices, so their connect must not
   * find anything the failed accepts left behind */
  if (ct_accept_error_connect (vm, 0, 0 /* default fifo sizes */, &server_index, &client_index,
			       &sm_index))
    return 1;
  if (sm_index != old_sm_index || ct_accept_error_wrk_index (server_index) != old_server_wrk ||
      ct_accept_error_wrk_index (client_index) != old_client_wrk)
    vlib_cli_output (vm, "new apps did not reuse the segment manager and worker indices");
  SESSION_TEST ((ct_accept_error_err == SESSION_E_NONE), "new connect should work: %U",
		format_session_error, ct_accept_error_err);
  ct_accept_error_detach (server_index, client_index);

  return 0;
}

/* Sessions tcp accepted for a listener, with accepts queued for the app: one, one whose transport
 * started closing after its accept was queued and one accepted on the first, e.g., a stream on
 * its connection, queued after it */
#define SL_TEST_N_CHILDREN 3
#define SL_TEST_STREAM	   2

static u32 sl_test_n_accepts;

static int
sl_test_accept_cb (session_t *s)
{
  sl_test_n_accepts++;
  s->session_state = SESSION_STATE_READY;
  return 0;
}

static int
sl_test_child (session_handle_t lh, u32 i, u32 *tc_index, session_handle_t *sh,
	       session_handle_t parent)
{
  tcp_connection_t *tc;
  session_t *ls, *s;

  ls = listen_session_get_from_handle (lh);
  tc = tcp_connection_alloc (0);
  tc->state = TCP_STATE_ESTABLISHED;
  tc->c_proto = TRANSPORT_PROTO_TCP;
  tc->c_is_ip4 = 1;
  tc->c_lcl_ip4.as_u32 = clib_host_to_net_u32 (0x06000101);
  tc->c_rmt_ip4.as_u32 = clib_host_to_net_u32 (0x06000102);
  tc->c_lcl_port = clib_host_to_net_u16 (1237);
  tc->c_rmt_port = clib_host_to_net_u16 (21000 + i);
  tc->cfg_flags |= TCP_CFG_F_NO_ENDPOINT;
  tc->rcv_opts.mss = 1450;
  tc->cc_algo = tcp_cc_algo_get (TCP_CC_CUBIC);
  tcp_connection_init_vars (tc);
  *tc_index = tc->c_c_index;
  if (session_stream_accept (&tc->connection, ls->session_index, ls->thread_index, 0 /* notify */))
    return -1;
  s = session_get (tc->c_s_index, 0);
  if (parent != SESSION_INVALID_HANDLE)
    {
      s->listener_handle = parent;
      s->flags |= SESSION_F_STREAM;
    }
  *sh = session_handle (s);
  if (session_stream_accept_notify (&tc->connection))
    return -1;
  if (i == 1)
    session_transport_closing_notify (&tc->connection);
  return 0;
}

/* Free a session, unless rejecting its accept already cleaned it up, and its connection */
static void
sl_test_child_free (u32 tc_index, session_handle_t sh)
{
  session_t *s = session_get_from_handle_if_valid (sh);

  if (s)
    {
      session_lookup_del_session (s);
      segment_manager_dealloc_fifos (s->rx_fifo, s->tx_fifo);
      session_free (s);
    }
  tcp_connection_cleanup (tcp_connection_get (tc_index, 0));
}

/* Accepts still queued when their listener stops are rejected when delivered, also if a new
 * listener reused the stopped listener's index */
static int
session_test_stopped_listener_accepts (vlib_main_t *vm, unformat_input_t *input)
{
  vnet_app_detach_args_t detach_args = { .api_client_index = ~0 };
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  session_handle_t shs[SL_TEST_N_CHILDREN], lh;
  u32 tc_indices[SL_TEST_N_CHILDREN], app_index, i;
  u64 options[APP_OPTIONS_N_OPTIONS];
  session_t *s;
  int error;

  sl_test_n_accepts = 0;
  cbs.session_accept_callback = sl_test_accept_cb;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_SEGMENT_SIZE] = 1 << 20;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 1 << 20;
  options[APP_OPTIONS_RX_FIFO_SIZE] = 16 << 10;
  options[APP_OPTIONS_TX_FIFO_SIZE] = 16 << 10;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .session_cb_vft = &cbs,
    .name = format (0, "session_test_stopped_listener"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "app attached: %U", format_session_error, error);
  app_index = attach_args.app_index;

  sep.is_ip4 = 1;
  sep.port = clib_host_to_net_u16 (1237);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t bind_args = {
    .sep_ext = sep,
    .app_index = app_index,
  };
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "app listening: %U", format_session_error, error);
  lh = bind_args.handle;

  for (i = 0; i < SL_TEST_N_CHILDREN; i++)
    {
      error = sl_test_child (lh, i, &tc_indices[i], &shs[i],
			     i == SL_TEST_STREAM ? shs[0] : SESSION_INVALID_HANDLE);
      SESSION_TEST ((error == 0), "session %u accepted: %d", i, error);
      SESSION_TEST ((session_accept_listener_is_valid (session_get_from_handle (shs[i]))),
		    "session %u accepted on a valid listener", i);
    }

  /* Listener stops with the accepts queued and a new listener reuses its index */
  vnet_unlisten_args_t unlisten_args = {
    .app_index = app_index,
    .handle = lh,
  };
  error = vnet_unlisten (&unlisten_args);
  SESSION_TEST ((error == 0 && !session_get_from_handle_if_valid (lh)), "app unlisten: %U",
		format_session_error, error);
  bind_args.sep_ext.port = clib_host_to_net_u16 (1238);
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0 && bind_args.handle == lh),
		"new listener reuses the stopped listener's index: %U", format_session_error,
		error);

  /* Accepts are rejected when delivered, so the app sees none of them, and the stream accepted
   * on a rejected session is rejected too */
  for (i = 0; i < 5; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((sl_test_n_accepts == 0), "accepts of stopped listener not delivered: %u",
		sl_test_n_accepts);
  for (i = 0; i < SL_TEST_N_CHILDREN; i++)
    {
      s = session_get_from_handle_if_valid (shs[i]);
      SESSION_TEST (
	(!s || ((s->flags & SESSION_F_APP_CLOSED) && s->app_wrk_index == APP_INVALID_INDEX)),
	"session %u rejected", i);
    }

  for (i = 0; i < SL_TEST_N_CHILDREN; i++)
    sl_test_child_free (tc_indices[i], shs[i]);
  detach_args.app_index = app_index;
  vnet_application_detach (&detach_args);

  return 0;
}

static session_handle_t ct_tl_server_sh;
static volatile int ct_tl_connected;

static int
ct_tl_accept_cb (session_t *s)
{
  ct_tl_server_sh = session_handle (s);
  return 0;
}

static int
ct_tl_connected_cb (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  ct_tl_connected = 1;
  return 0;
}

/* Cut-through segments are mapped by clients and owned by the server's worker, so transports that
 * listen for apps, e.g., tls or http, keep them in their own segment managers */
static int
session_test_ct_transport_listener (vlib_main_t *vm, unformat_input_t *input)
{
  vnet_app_detach_args_t detach_args = { .api_client_index = ~0 };
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u32 app_index, tp_index, client_index, tries = 0;
  u64 options[APP_OPTIONS_N_OPTIONS];
  app_worker_t *tp_wrk;
  segment_manager_t *sm;
  session_t *s;
  int error;

  ct_tl_server_sh = SESSION_INVALID_HANDLE;
  ct_tl_connected = 0;
  cbs.session_accept_callback = ct_tl_accept_cb;
  cbs.session_connected_callback = ct_tl_connected_cb;

  /* App the transport listens for, the transport and a client, all builtin with local scope */
  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .session_cb_vft = &cbs,
    .name = format (0, "session_test_ct_tl_app"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "app attached: %U", format_session_error, error);
  app_index = attach_args.app_index;

  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_IS_TRANSPORT_APP;
  attach_args.name = format (0, "session_test_ct_tl_transport");
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "transport attached: %U", format_session_error, error);
  tp_index = attach_args.app_index;

  options[APP_OPTIONS_FLAGS] &= ~APP_OPTIONS_FLAGS_IS_TRANSPORT_APP;
  attach_args.name = format (0, "session_test_ct_tl_client");
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "client attached: %U", format_session_error, error);
  client_index = attach_args.app_index;

  /* Transport listens for the app */
  tp_wrk = application_get_default_worker (application_get (tp_index));
  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1236);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t bind_args = {
    .sep_ext = sep,
    .app_index = tp_index,
  };
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "transport listening: %U", format_session_error, error);

  vnet_connect_args_t connect_args = {
    .sep_ext = sep,
    .app_index = client_index,
  };
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "connect should start: %U", format_session_error, error);
  while (!ct_tl_connected && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((ct_tl_connected && ct_tl_server_sh != SESSION_INVALID_HANDLE),
		"transport should accept cut-through session");

  s = session_get_from_handle (ct_tl_server_sh);
  sm = segment_manager_get (segment_manager_handle_sm_index (s->rx_fifo->segment_handle));
  SESSION_TEST ((sm->app_wrk_index == tp_wrk->wrk_index),
		"cut-through fifos in a segment manager of the transport");

  detach_args.app_index = client_index;
  vnet_application_detach (&detach_args);
  detach_args.app_index = tp_index;
  vnet_application_detach (&detach_args);
  detach_args.app_index = app_index;
  vnet_application_detach (&detach_args);

  return 0;
}

static u32 sl_test_n_resets;

static int
sl_test_ext_accept_cb (session_t *s)
{
  sl_test_n_accepts++;
  return 0;
}

static void
sl_test_reset_cb (session_t *s)
{
  sl_test_n_resets++;
}

static void
sl_test_disconnect_cb (session_t *s)
{
}

static void
sl_test_cleanup_cb (session_t *s, session_cleanup_ntf_t ntf)
{
}

/* Reply to an accept, like apps with mqs, e.g., over vcl, do. Main handles its mq on an interrupt
 * or when its session queue process times out */
static void
sl_test_accept_reply (vlib_main_t *vm, session_handle_t sh, u32 app_index)
{
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "session-queue");
  svm_msg_q_t *mq = session_main_get_vpp_event_queue (session_thread_from_handle (sh));
  session_accepted_reply_msg_t *mp;
  app_session_evt_t app_evt;

  app_alloc_ctrl_evt_to_vpp (mq, &app_evt, SESSION_CTRL_EVT_ACCEPTED_REPLY);
  mp = (session_accepted_reply_msg_t *) app_evt.evt->data;
  clib_memset (mp, 0, sizeof (*mp));
  mp->context = app_index;
  mp->handle = sh;
  app_send_ctrl_evt_to_vpp (mq, &app_evt);
  if (session_thread_from_handle (sh) == 0)
    vlib_node_set_interrupt_pending (vm, n->index);
}

static void
sl_test_flush (vlib_main_t *vm, u32 n)
{
  while (n--)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
}

/* Apps that reply to accepts, e.g., over vcl, can take an accept still with them when its listener
 * stopped for an accept of a new listener that reused the stopped listener's index. Their replies
 * reset such sessions, which they learn about like about other resets */
static int
session_test_stopped_listener_accept_reply (vlib_main_t *vm, unformat_input_t *input)
{
  vnet_app_detach_args_t detach_args = { .api_client_index = ~0 };
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u32 app_index, tc_index0, tc_index1, i;
  u64 options[APP_OPTIONS_N_OPTIONS];
  session_handle_t lh, sh0, sh1, qh;
  session_type_t st;
  app_worker_t *app_wrk;
  session_t *s;
  int error;

  sl_test_n_accepts = sl_test_n_resets = 0;
  cbs.session_accept_callback = sl_test_ext_accept_cb;
  cbs.session_reset_callback = sl_test_reset_cb;
  cbs.session_disconnect_callback = sl_test_disconnect_cb;
  cbs.session_cleanup_callback = sl_test_cleanup_cb;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_MEMFD_FOR_BUILTIN |
			       APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_SEGMENT_SIZE] = 1 << 20;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 1 << 20;
  options[APP_OPTIONS_RX_FIFO_SIZE] = 16 << 10;
  options[APP_OPTIONS_TX_FIFO_SIZE] = 16 << 10;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .session_cb_vft = &cbs,
    .name = format (0, "session_test_stopped_listener_reply"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "app attached: %U", format_session_error, error);
  app_index = attach_args.app_index;
  /* Make it look like an app with an mq, which replies to accepts */
  app_wrk = application_get_default_worker (application_get (app_index));
  app_wrk->app_is_builtin = 0;

  sep.is_ip4 = 1;
  sep.port = clib_host_to_net_u16 (1239);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t bind_args = {
    .sep_ext = sep,
    .app_index = app_index,
  };
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "app listening: %U", format_session_error, error);
  lh = bind_args.handle;

  /* Accept delivered, the app has yet to reply */
  error = sl_test_child (lh, 0, &tc_index0, &sh0, SESSION_INVALID_HANDLE);
  SESSION_TEST ((error == 0), "session accepted: %d", error);
  sl_test_flush (vm, 5);
  s = session_get_from_handle (sh0);
  SESSION_TEST (
    (sl_test_n_accepts == 1 && s->al_index == listen_session_get_from_handle (lh)->listener_gen),
    "accept delivered, listener generation kept for the reply: %u", sl_test_n_accepts);
  /* Streams can be accepted on a quic connection with its accept pending. Their accepts name it by
   * its own handle, not by an app listener's */
  st = s->session_type;
  s->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  qh = app_listen_session_handle (s);
  s->session_type = st;
  SESSION_TEST (
    (qh == sh0 && app_listen_session_handle (listen_session_get_from_handle (lh)) == lh),
    "a connection with its accept pending names itself to its streams");

  /* Listener stops and a new listener reuses its index. A session accepted on the new one */
  vnet_unlisten_args_t unlisten_args = {
    .app_index = app_index,
    .handle = lh,
  };
  error = vnet_unlisten (&unlisten_args);
  SESSION_TEST ((error == 0), "app unlisten: %U", format_session_error, error);
  bind_args.sep_ext.port = clib_host_to_net_u16 (1240);
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0 && bind_args.handle == lh),
		"new listener reuses the stopped listener's index: %U", format_session_error,
		error);
  error = sl_test_child (lh, 3, &tc_index1, &sh1, SESSION_INVALID_HANDLE);
  SESSION_TEST ((error == 0), "session accepted on new listener: %d", error);
  sl_test_flush (vm, 5);
  SESSION_TEST ((sl_test_n_accepts == 2), "accept on new listener delivered: %u",
		sl_test_n_accepts);

  /* App replies to both. Only the session accepted on the stopped listener is reset */
  sl_test_accept_reply (vm, sh0, app_index);
  sl_test_accept_reply (vm, sh1, app_index);
  for (i = 0; i < 300 && (!sl_test_n_resets ||
			  session_get_from_handle (sh1)->session_state != SESSION_STATE_READY);
       i++)
    sl_test_flush (vm, 1);
  SESSION_TEST ((sl_test_n_resets == 1), "app told of one reset: %u", sl_test_n_resets);
  s = session_get_from_handle (sh0);
  SESSION_TEST ((s->session_state >= SESSION_STATE_APP_CLOSED),
		"session of stopped listener reset");
  s = session_get_from_handle (sh1);
  SESSION_TEST ((s->session_state == SESSION_STATE_READY && !(s->flags & SESSION_F_APP_CLOSED) &&
		 s->al_index == APP_INVALID_INDEX),
		"session of new listener accepted");

  /* App closes the reset session, like vcl when it replies to resets, and the session and its
   * connection are cleaned up */
  vnet_disconnect_args_t disconnect_args = {
    .handle = sh0,
    .app_index = app_index,
  };
  error = vnet_disconnect_session (&disconnect_args);
  SESSION_TEST ((error == 0), "app closes reset session: %U", format_session_error, error);
  for (i = 0; i < 300 && (tcp_connection_get_if_valid (tc_index0, 0) ||
			  session_get_from_handle_if_valid (sh0));
       i++)
    sl_test_flush (vm, 1);
  SESSION_TEST (
    (!tcp_connection_get_if_valid (tc_index0, 0) && !session_get_from_handle_if_valid (sh0)),
    "reset session cleaned up");

  sl_test_child_free (tc_index1, sh1);
  detach_args.app_index = app_index;
  vnet_application_detach (&detach_args);

  return 0;
}

static u64 *session_test_ct_seg_handles;

static int
session_test_ct_add_segment_cb (u32 app_wrk_index, u64 segment_handle)
{
  vec_add1 (session_test_ct_seg_handles, segment_handle);
  return 0;
}

/*
 * Cut-through clients map the server's segments too, so when an app worker connects to its own
 * listener it learns about each segment twice. The two handles must differ
 */
static int
session_test_ct_self_connect (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS], *handles;
  u32 app_index, tries = 0;
  int error;

  session_test_reset_placeholder_state ();
  ct_accept_error_connected = 0;
  ct_accept_error_err = SESSION_E_NONE;
  vec_reset_length (session_test_ct_seg_handles);
  cbs.session_connected_callback = ct_accept_error_connected_cb;
  cbs.add_segment_callback = session_test_ct_add_segment_cb;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .session_cb_vft = &cbs,
    .name = format (0, "session_test_ct_self"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "app attached: %U", format_session_error, error);
  app_index = attach_args.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1236);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t bind_args = {
    .sep_ext = sep,
    .app_index = app_index,
  };
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "app listening: %U", format_session_error, error);

  vnet_connect_args_t connect_args = {
    .sep_ext = sep,
    .app_index = app_index,
  };
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "connect to own listener started: %U", format_session_error, error);

  while (!ct_accept_error_connected && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((ct_accept_error_connected && !ct_accept_error_err), "connected: %U",
		format_session_error, ct_accept_error_err);

  /* Server is told about the segment first, then the client */
  handles = session_test_ct_seg_handles;
  SESSION_TEST ((vec_len (handles) == 2), "server and client told about the segment: %u",
		vec_len (handles));
  SESSION_TEST ((handles[1] == (handles[0] | SEGMENT_HANDLE_CT_CLIENT) && handles[0] != handles[1]),
		"client handle differs from the server's only in the ct client bit");

  vnet_app_detach_args_t detach_args = {
    .app_index = app_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  vec_free (session_test_ct_seg_handles);

  return 0;
}

/* Next segment add or del in an app's mq, and its handle. Other events are skipped. 0 if none */
static u8
session_test_mq_next_segment_evt (svm_msg_q_t *mq, u64 *segment_handle)
{
  svm_msg_q_msg_t msg;
  session_event_t *evt;
  u8 evt_type = 0;

  while (!evt_type && !svm_msg_q_sub (mq, &msg, SVM_Q_NOWAIT, 0))
    {
      evt = svm_msg_q_msg_data (mq, &msg);
      if (evt->event_type == SESSION_CTRL_EVT_APP_ADD_SEGMENT)
	{
	  *segment_handle = ((session_app_add_segment_msg_t *) evt->data)->segment_handle;
	  evt_type = evt->event_type;
	}
      else if (evt->event_type == SESSION_CTRL_EVT_APP_DEL_SEGMENT)
	{
	  *segment_handle = ((session_app_del_segment_msg_t *) evt->data)->segment_handle;
	  evt_type = evt->event_type;
	}
      svm_msg_q_free_msg (mq, &msg);
    }
  return evt_type;
}

/* Grows the segment manager on this thread, with its segments hidden. The add stays queued */
static int
session_test_add_segment_w_fifos (segment_manager_t *sm, svm_fifo_t **rx, svm_fifo_t **tx)
{
  u32 *hidden = 0, *index;
  fifo_segment_t *fs;
  int rv;

  pool_foreach (fs, sm->segments)
    {
      if (!(fs->flags & FIFO_SEGMENT_F_CUSTOM_USE))
	{
	  fs->flags |= FIFO_SEGMENT_F_CUSTOM_USE;
	  vec_add1 (hidden, fs - sm->segments);
	}
    }
  rv = segment_manager_alloc_session_fifos (sm, vlib_get_thread_index (), rx, tx);
  vec_foreach (index, hidden)
    segment_manager_get_segment (sm, *index)->flags &= ~FIFO_SEGMENT_F_CUSTOM_USE;
  vec_free (hidden);
  return rv;
}

/*
 * Segment notifications are queued, so a segment can be deleted, and its slot reused, before its
 * add reaches the app. The stale add must neither crash nor advertise the slot's new segment, and
 * the new segment's handle must differ from the old one's, so the old del can't remove it
 */
static int
session_test_segment_handles (vlib_main_t *vm, unformat_input_t *input)
{
  clib_socket_t _app_cs, *app_cs = &_app_cs;
  u8 *name __clib_vec_auto_free = format (0, "session_test_seg_handles");
  u64 del_handle = 0, add_handle = 0, handle = 0;
  svm_fifo_t *rx = 0, *tx = 0, *rx2 = 0, *tx2 = 0;
  u32 app_index, seg_index, seg_index2, thread_index, i;
  app_sapi_msg_t msg = {};
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  svm_msg_q_t *mq;
  int rv;

  if (!app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "segment handles test needs the app socket api, skipping");
      vec_free (name);
      return 0;
    }

  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  msg.attach.options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 10;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  sm = app_worker_get_connect_segment_manager (app_wrk);
  mq = app_wrk->event_queue;
  thread_index = vlib_get_thread_index ();

  /* Segment deleted, and its slot reused, before its add is flushed */
  rv = session_test_add_segment_w_fifos (sm, &rx, &tx);
  SESSION_TEST (!rv, "segment added: %d", rv);
  seg_index = segment_manager_handle_segment_index (rx->segment_handle);
  del_handle = rx->segment_handle;
  segment_manager_dealloc_fifos (rx, tx);
  SESSION_TEST (pool_is_free_index (sm->segments, seg_index), "empty segment deleted");
  rv = session_test_add_segment_w_fifos (sm, &rx, &tx);
  SESSION_TEST (!rv && segment_manager_handle_segment_index (rx->segment_handle) == seg_index,
		"new segment reuses the slot: %d", rv);

  /* The app is told about neither the add nor the del of the deleted segment */
  app_wrk_flush_wrk_events (app_wrk, thread_index);
  rv = session_test_mq_next_segment_evt (mq, &add_handle);
  SESSION_TEST (rv == SESSION_CTRL_EVT_APP_ADD_SEGMENT, "new segment added");
  SESSION_TEST (add_handle == rx->segment_handle, "with the new segment's handle");
  SESSION_TEST (add_handle != del_handle, "new segment's handle differs from the deleted one's");
  SESSION_TEST (!session_test_mq_next_segment_evt (mq, &handle), "no other segment notification");

  /* Segment deleted before its add is flushed, with its slot still free */
  rv = session_test_add_segment_w_fifos (sm, &rx2, &tx2);
  SESSION_TEST (!rv, "another segment added: %d", rv);
  seg_index2 = segment_manager_handle_segment_index (rx2->segment_handle);
  segment_manager_dealloc_fifos (rx2, tx2);
  SESSION_TEST (pool_is_free_index (sm->segments, seg_index2), "empty segment deleted");

  app_wrk_flush_wrk_events (app_wrk, thread_index);
  SESSION_TEST (!session_test_mq_next_segment_evt (mq, &handle), "no add or del for it");

  /* An add for a segment that's gone, e.g., deleted while its add was being sent, is dropped */
  rv = application_get (app_index)->cb_fns.add_segment_callback (app_wrk->wrk_index, del_handle);
  SESSION_TEST (!rv, "stale add dropped: %d", rv);
  SESSION_TEST (!session_test_mq_next_segment_evt (mq, &handle), "nothing sent for it");
  SESSION_TEST (application_lookup_name (name) != 0, "stale adds don't detach the app");

  /* Closing the socket detaches the app */
  segment_manager_dealloc_fifos (rx, tx);
  app_wrk_flush_wrk_events (app_wrk, thread_index);
  vnet_error_report (clib_socket_close (app_cs));
  for (i = 0; i < 100 && application_lookup_name (name); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name), "app detached");
  return 0;
}

static int
session_test_wrk_update_add_segment_cb (u32 app_wrk_index, u64 segment_handle)
{
  session_app_add_segment_msg_t msg = { .segment_handle = segment_handle };

  return app_wrk_send_ctrl_evt (app_worker_get (app_wrk_index), SESSION_CTRL_EVT_APP_ADD_SEGMENT,
				&msg, sizeof (msg));
}

/* Next event in the app's mq, or ~0 if none */
static u8
session_test_mq_next_evt (svm_msg_q_t *mq, u8 *data, u32 len)
{
  svm_msg_q_msg_t msg;
  session_event_t *evt;
  u8 evt_type;

  if (svm_msg_q_sub (mq, &msg, SVM_Q_NOWAIT, 0))
    return (u8) ~0;
  evt = svm_msg_q_msg_data (mq, &msg);
  evt_type = evt->event_type;
  clib_memcpy (data, evt->data, len);
  svm_msg_q_free_msg (mq, &msg);
  return evt_type;
}

static volatile int session_test_sao_done;
static session_handle_t session_test_sao_sh;
static u32 session_test_sao_seg_index;

/* Worker side of segment-add-order: use the new segment for a session and tell the app about it */
static void
session_test_sao_rpc (void *arg)
{
  app_worker_t *app_wrk = app_worker_get (pointer_to_uword (arg));
  segment_manager_t *sm = app_worker_get_connect_segment_manager (app_wrk);
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  svm_fifo_t *rx = 0, *tx = 0;
  session_t *s;

  if (segment_manager_alloc_session_fifos (sm, thread_index, &rx, &tx))
    {
      session_test_sao_done = -1;
      return;
    }
  s = session_alloc (thread_index);
  s->rx_fifo = rx;
  s->tx_fifo = tx;
  session_test_sao_sh = session_handle (s);
  session_test_sao_seg_index = segment_manager_handle_segment_index (rx->segment_handle);

  app_worker_worker_update_notify (app_wrk, session_test_sao_sh, 0 /* failed */);
  app_wrk_flush_wrk_events (app_wrk, thread_index);
  session_test_sao_done = 1;
}

/*
 * A segment added on one vpp worker can be used right away by others, which flush notifications on
 * their own. The app must still get the segment's add before any notification that refers to it.
 * Main doesn't flush its notifications if there are workers, so a segment added on main is the
 * worst case
 */
static int
session_test_segment_add_order (vlib_main_t *vm, unformat_input_t *input)
{
  clib_socket_t _app_cs, *app_cs = &_app_cs;
  u8 *name __clib_vec_auto_free = format (0, "session_test_seg_add_order");
  session_worker_update_reply_msg_t reply;
  session_app_add_segment_msg_t add;
  svm_fifo_t *rx = 0, *tx = 0;
  u32 app_index, seg_index, i;
  app_sapi_msg_t msg = {};
  u64 handle;
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  fifo_segment_t *fs;
  svm_msg_q_t *mq;
  session_t *s;
  int rv;

  if (!vlib_num_workers () || !app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "segment add order test needs a vpp worker and app socket api");
      vec_free (name);
      return 1;
    }

  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  msg.attach.options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 10;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  sm = app_worker_get_connect_segment_manager (app_wrk);
  mq = app_wrk->event_queue;

  /* Main adds a segment, and doesn't flush */
  rv = session_test_add_segment_w_fifos (sm, &rx, &tx);
  SESSION_TEST (!rv, "segment added on main: %d", rv);
  seg_index = segment_manager_handle_segment_index (rx->segment_handle);
  SESSION_TEST (!session_test_mq_next_segment_evt (mq, &handle), "app not told yet");

  /* Worker 1 uses the segment, the only one visible, and sends the app a worker update reply */
  pool_foreach (fs, sm->segments)
    if (fs - sm->segments != seg_index)
      fs->flags |= FIFO_SEGMENT_F_CUSTOM_USE;
  session_test_sao_done = 0;
  session_send_rpc_evt_to_thread (1, session_test_sao_rpc,
				  uword_to_pointer (app_wrk->wrk_index, void *));
  for (i = 0; i < 100 && !session_test_sao_done; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  pool_foreach (fs, sm->segments)
    if (fs - sm->segments != seg_index)
      fs->flags &= ~FIFO_SEGMENT_F_CUSTOM_USE;
  SESSION_TEST ((session_test_sao_done == 1 && session_test_sao_seg_index == seg_index),
		"worker used the segment: %d", session_test_sao_done);

  rv = session_test_mq_next_evt (mq, (u8 *) &add, sizeof (add));
  SESSION_TEST ((rv == SESSION_CTRL_EVT_APP_ADD_SEGMENT), "app gets the segment's add first: %d",
		rv);
  rv = session_test_mq_next_evt (mq, (u8 *) &reply, sizeof (reply));
  SESSION_TEST ((rv == SESSION_CTRL_EVT_WORKER_UPDATE_REPLY), "then the worker's reply: %d", rv);
  SESSION_TEST ((reply.segment_handle == add.segment_handle &&
		 (add.segment_handle & SEGMENT_HANDLE_SEG_INDEX_MASK) == seg_index),
		"both refer to the segment");

  /* Closing the socket detaches the app */
  s = session_get_from_handle (session_test_sao_sh);
  segment_manager_dealloc_fifos (s->rx_fifo, s->tx_fifo);
  session_free (s);
  segment_manager_dealloc_fifos (rx, tx);
  app_wrk_flush_wrk_events (app_wrk, vlib_get_thread_index ());
  vnet_error_report (clib_socket_close (app_cs));
  for (i = 0; i < 100 && application_lookup_name (name); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name), "app detached");
  return 0;
}

/*
 * Queued segment adds wait for room in the app's ctrl ring, without losing any, and hold back the
 * flushing worker's notifications until they are out. An app worker can be freed with adds queued
 */
static int
session_test_segment_adds_mq_full (vlib_main_t *vm, unformat_input_t *input)
{
  clib_socket_t _app_cs, *app_cs = &_app_cs;
  u8 *name __clib_vec_auto_free = format (0, "session_test_seg_adds_mq_full");
  session_app_add_segment_msg_t add1, add2, dummy = {};
  svm_fifo_t *rx1 = 0, *tx1 = 0, *rx2 = 0, *tx2 = 0;
  session_worker_update_reply_msg_t reply;
  u32 app_index, thread_index, n_dummies, i;
  app_sapi_msg_t msg = {};
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  svm_msg_q_t *mq;
  session_t *s;
  int rv;

  if (!app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "segment adds mq full test needs the app socket api, skipping");
      vec_free (name);
      return 0;
    }

  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  msg.attach.options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 10;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  sm = app_worker_get_connect_segment_manager (app_wrk);
  mq = app_wrk->event_queue;
  thread_index = vlib_get_thread_index ();

  /* Two new segments, and a session in the second one the app is told about */
  rv = session_test_add_segment_w_fifos (sm, &rx1, &tx1);
  SESSION_TEST (!rv, "first segment added: %d", rv);
  rv = session_test_add_segment_w_fifos (sm, &rx2, &tx2);
  SESSION_TEST (!rv && rx2->segment_handle != rx1->segment_handle, "second segment added: %d", rv);
  s = session_alloc (thread_index);
  s->rx_fifo = rx2;
  s->tx_fifo = tx2;
  app_worker_worker_update_notify (app_wrk, session_handle (s), 0 /* failed */);

  /* App doesn't read its ctrl ring */
  for (n_dummies = 0; !svm_msg_q_or_ring_is_full (mq, SESSION_MQ_CTRL_EVT_RING); n_dummies++)
    app_wrk_send_ctrl_evt (app_wrk, SESSION_CTRL_EVT_APP_ADD_SEGMENT, &dummy, sizeof (dummy));

  app_wrk_flush_wrk_events (app_wrk, thread_index);
  SESSION_TEST ((app_wrk->n_seg_adds == 2 && clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 1),
		"adds and reply wait for room");
  SESSION_TEST (app_worker_mq_is_congested (app_wrk), "app worker congested");

  /* Room for one add */
  rv = session_test_mq_next_evt (mq, (u8 *) &add1, sizeof (add1));
  app_wrk_flush_wrk_events (app_wrk, thread_index);
  SESSION_TEST ((app_wrk->n_seg_adds == 1 && clib_fifo_elts (app_wrk->wrk_evts[thread_index]) == 1),
		"first add sent, second add and reply wait");

  /* App reads everything */
  for (i = 1; i < n_dummies; i++)
    session_test_mq_next_evt (mq, (u8 *) &add1, sizeof (add1));
  app_wrk_flush_wrk_events (app_wrk, thread_index);
  SESSION_TEST (!app_worker_mq_is_congested (app_wrk), "app worker not congested");
  rv = session_test_mq_next_evt (mq, (u8 *) &add1, sizeof (add1));
  SESSION_TEST (
    (rv == SESSION_CTRL_EVT_APP_ADD_SEGMENT && add1.segment_handle == rx1->segment_handle),
    "first segment's add");
  rv = session_test_mq_next_evt (mq, (u8 *) &add2, sizeof (add2));
  SESSION_TEST (
    (rv == SESSION_CTRL_EVT_APP_ADD_SEGMENT && add2.segment_handle == rx2->segment_handle),
    "then the second segment's add");
  rv = session_test_mq_next_evt (mq, (u8 *) &reply, sizeof (reply));
  SESSION_TEST ((rv == SESSION_CTRL_EVT_WORKER_UPDATE_REPLY), "then the reply: %d", rv);
  SESSION_TEST ((reply.segment_handle == add2.segment_handle), "reply refers to the second one");
  SESSION_TEST (session_test_mq_next_evt (mq, (u8 *) &reply, 0) == (u8) ~0, "nothing else");

  session_free (s);
  segment_manager_dealloc_fifos (rx1, tx1);
  segment_manager_dealloc_fifos (rx2, tx2);
  app_wrk_flush_wrk_events (app_wrk, thread_index);

  /* A flush with no notifications of its own leaves the adds queued, without congestion. Adds
   * dropped, as their segments were deleted before they were sent, need no room in the ring */
  rv = session_test_add_segment_w_fifos (sm, &rx1, &tx1);
  SESSION_TEST ((!rv && app_wrk->n_seg_adds == 1), "segment added, add queued: %d", rv);
  rv = segment_manager_add_segment (sm, 0, 1 /* notify_app */);
  SESSION_TEST ((rv >= 0 && app_wrk->n_seg_adds == 2), "another segment added: %d", rv);
  while (!svm_msg_q_or_ring_is_full (mq, SESSION_MQ_CTRL_EVT_RING))
    app_wrk_send_ctrl_evt (app_wrk, SESSION_CTRL_EVT_APP_ADD_SEGMENT, &dummy, sizeof (dummy));
  segment_manager_dealloc_fifos (rx1, tx1);
  SESSION_TEST (!clib_fifo_elts (app_wrk->wrk_evts[thread_index]),
		"first segment deleted, no del and no notifications to flush");
  app_wrk_flush_wrk_events (app_wrk, thread_index);
  SESSION_TEST ((app_wrk->n_seg_adds == 1 && !app_worker_mq_is_congested (app_wrk)),
		"dropped add consumed, second add waits, app worker not congested");

  /* Closing the socket detaches the app, with the add still queued */
  vnet_error_report (clib_socket_close (app_cs));
  for (i = 0; i < 100 && application_lookup_name (name); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name), "app detached");
  return 0;
}

/*
 * A worker update moves a session's fifos to the new app worker. If they land in a new segment, its
 * add notification is queued on the thread, so the reply, which points at the new fifos, must not
 * reach the app before it
 */
static int
session_test_worker_update (vlib_main_t *vm, unformat_input_t *input)
{
  u64 options[APP_OPTIONS_N_OPTIONS];
  session_cb_vft_t cbs = placeholder_session_cbs;
  session_worker_update_reply_msg_t reply;
  session_app_add_segment_msg_t add;
  segment_manager_props_t *props;
  svm_fifo_t *rx = 0, *tx = 0;
  u8 data[100] = {}, add_segment;
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  fifo_segment_t *fs;
  session_handle_t sh;
  svm_msg_q_msg_t msg;
  svm_msg_q_t *mq;
  u32 app_index;
  session_t *s;
  int rv;

  cbs.add_segment_callback = session_test_wrk_update_add_segment_cb;
  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_MEMFD_FOR_BUILTIN;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .session_cb_vft = &cbs,
    .name = format (0, "session_test_worker_update"),
  };
  rv = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((rv == 0), "app attached: %U", format_session_error, rv);
  app_index = attach_args.app_index;

  app_wrk = application_get_default_worker (application_get (app_index));
  sm = app_worker_get_connect_segment_manager (app_wrk);
  mq = app_wrk->event_queue;
  /* Make it look like an app with an mq */
  app_wrk->app_is_builtin = 0;

  /* Session with fifos in the app worker's first segment. It has no transport, so it looks like
   * one whose transport was deleted to session lookups */
  s = session_alloc (0);
  s->app_wrk_index = app_wrk->wrk_index;
  session_set_state (s, SESSION_STATE_TRANSPORT_DELETED);
  rv = segment_manager_alloc_session_fifos (sm, 0, &rx, &tx);
  SESSION_TEST ((rv == 0), "session fifos allocated");
  s->rx_fifo = rx;
  s->tx_fifo = tx;
  sh = session_handle (s);

  /* Hide the first segment, so the new fifos need a new segment */
  fs = segment_manager_get_segment (sm, 0);
  fifo_segment_flags (fs) |= FIFO_SEGMENT_F_CUSTOM_USE;
  rv = app_worker_own_session (app_wrk, s);
  fifo_segment_flags (segment_manager_get_segment (sm, 0)) &= ~FIFO_SEGMENT_F_CUSTOM_USE;
  s = session_get_from_handle (sh);
  SESSION_TEST ((rv == 0 && segment_manager_handle_segment_index (s->rx_fifo->segment_handle) != 0),
		"fifos moved to a new segment");

  app_worker_worker_update_notify (app_wrk, sh, 0 /* failed */);
  app_wrk_flush_wrk_events (app_wrk, 0);

  SESSION_TEST (
    (session_test_mq_next_evt (mq, (u8 *) &add, sizeof (add)) == SESSION_CTRL_EVT_APP_ADD_SEGMENT),
    "app gets the segment add first");
  SESSION_TEST ((add.segment_handle == s->rx_fifo->segment_handle), "add is for the new segment");
  SESSION_TEST ((session_test_mq_next_evt (mq, (u8 *) &reply, sizeof (reply)) ==
		 SESSION_CTRL_EVT_WORKER_UPDATE_REPLY),
		"app gets the worker update reply after the add");
  SESSION_TEST ((reply.handle == sh && reply.segment_handle == add.segment_handle &&
		 reply.rx_fifo == fifo_segment_fifo_offset (s->rx_fifo)),
		"reply points at the new fifos");

  while (!svm_msg_q_sub (mq, &msg, SVM_Q_NOWAIT, 0))
    svm_msg_q_free_msg (mq, &msg);

  /* Sessions whose fifos can't move keep them, with their data */
  props = application_get_segment_manager_properties (app_index);
  add_segment = props->add_segment;
  props->add_segment = 0;
  pool_foreach (fs, sm->segments)
    fifo_segment_flags (fs) |= FIFO_SEGMENT_F_CUSTOM_USE;
  rx = s->rx_fifo;
  tx = s->tx_fifo;
  svm_fifo_enqueue (rx, sizeof (data), data);
  rv = app_worker_own_session (app_wrk, s);
  pool_foreach (fs, sm->segments)
    fifo_segment_flags (fs) &= ~FIFO_SEGMENT_F_CUSTOM_USE;
  props->add_segment = add_segment;
  s = session_get_from_handle (sh);
  SESSION_TEST (
    (rv != 0 && s->rx_fifo == rx && s->tx_fifo == tx && svm_fifo_max_dequeue (rx) == sizeof (data)),
    "session keeps its fifos and data if they can't move: %U", format_session_error, rv);

  /* The worker that asked is told, with a reply that points at no fifos */
  app_worker_worker_update_notify (app_wrk, sh, 1 /* failed */);
  app_wrk_flush_wrk_events (app_wrk, 0);
  SESSION_TEST ((session_test_mq_next_evt (mq, (u8 *) &reply, sizeof (reply)) ==
		 SESSION_CTRL_EVT_WORKER_UPDATE_REPLY),
		"app gets the failed worker update reply");
  SESSION_TEST ((reply.handle == sh && !reply.rx_fifo && !reply.tx_fifo &&
		 reply.segment_handle == SESSION_INVALID_HANDLE),
		"failed worker update reply points at no fifos");

  segment_manager_dealloc_fifos (s->rx_fifo, s->tx_fifo);
  session_free (s);
  app_wrk_flush_wrk_events (app_wrk, 0);
  while (!svm_msg_q_sub (mq, &msg, SVM_Q_NOWAIT, 0))
    svm_msg_q_free_msg (mq, &msg);
  app_wrk->app_is_builtin = 1;

  vnet_app_detach_args_t detach_args = {
    .app_index = app_index,
    .api_client_index = ~0,
  };
  rv = vnet_application_detach (&detach_args);
  SESSION_TEST ((rv == 0), "app detached");

  return 0;
}

static volatile int session_test_mqc_flushed;

static void
session_test_mqc_noop (void *arg)
{
}

/* Worker side of mq-congested: queue a notification for the app worker and flush it */
static void
session_test_mqc_rpc (void *arg)
{
  app_worker_t *app_wrk = app_worker_get (pointer_to_uword (arg));
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_RPC,
			  .rpc_args = { .fp = session_test_mqc_noop } };

  app_worker_add_event_custom (app_wrk, thread_index, &evt);
  app_wrk_flush_wrk_events (app_wrk, thread_index);
  session_test_mqc_flushed = 1;
}

/*
 * Workers that were not congested, and flush all their notifications while another one is, must
 * not unset the other one's congestion
 */
static int
session_test_mq_congested (vlib_main_t *vm, unformat_input_t *input)
{
  clib_socket_t _app_cs, *app_cs = &_app_cs;
  u8 *name __clib_vec_auto_free = format (0, "session_test_mqc"), dummy[8] = {};
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_RPC,
			  .rpc_args = { .fp = session_test_mqc_noop } };
  app_sapi_msg_t msg = {};
  app_worker_t *app_wrk;
  svm_msg_q_t *mq;
  u32 app_index, i;
  int rv;

  if (!vlib_num_workers () || !app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "mq congested test needs a vpp worker and app socket api");
      return 1;
    }

  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  mq = app_wrk->event_queue;

  /* App doesn't read its ctrl ring, so main's notification waits and main is congested */
  while (!svm_msg_q_or_ring_is_full (mq, SESSION_MQ_CTRL_EVT_RING))
    app_wrk_send_ctrl_evt (app_wrk, SESSION_CTRL_EVT_APP_ADD_SEGMENT, dummy, sizeof (dummy));
  app_worker_add_event_custom (app_wrk, 0, &evt);
  app_wrk_flush_wrk_events (app_wrk, 0);
  SESSION_TEST ((app_wrk->mq_congested == 1 && clib_fifo_elts (app_wrk->wrk_evts[0]) == 1),
		"main congested, its notification waits: %u", app_wrk->mq_congested);

  /* App reads its mq, then worker 1 flushes all its notifications. It was not congested */
  while (session_test_mq_next_evt (mq, dummy, 0) != (u8) ~0)
    ;
  session_test_mqc_flushed = 0;
  session_send_rpc_evt_to_thread (1, session_test_mqc_rpc,
				  uword_to_pointer (app_wrk->wrk_index, void *));
  for (i = 0; i < 100 && !session_test_mqc_flushed; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (session_test_mqc_flushed, "worker 1 flushed its notification");
  SESSION_TEST ((app_wrk->mq_congested == 1 && app_worker_mq_is_congested (app_wrk)),
		"main still congested: %u", app_wrk->mq_congested);

  /* Main's retry delivers its notification and unsets its congestion */
  app_wrk_flush_wrk_events (app_wrk, 0);
  SESSION_TEST ((app_wrk->mq_congested == 0 && !clib_fifo_elts (app_wrk->wrk_evts[0])),
		"main's flush unsets the congestion: %u", app_wrk->mq_congested);

  /* Closing the socket detaches the app */
  vnet_error_report (clib_socket_close (app_cs));
  for (i = 0; i < 100 && application_lookup_name (name); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name), "app detached");
  return 0;
}

static void
session_test_flush_detach_noop (void *arg)
{
}

/* Whether this thread holds robust mutexes, e.g., mq locks */
static int
session_test_holds_robust_mutex (void)
{
  struct robust_list_head *head;
  size_t len;

  if (syscall (SYS_get_robust_list, 0, &head, &len))
    return -1;
  return head->list.next != &head->list;
}

/*
 * An add that can't be sent, as the app stopped reading its socket, force detaches the app while
 * session input flushes the app worker's notifications. Without workers, that frees it in place
 */
static int
session_test_flush_detach (vlib_main_t *vm, unformat_input_t *input)
{
  clib_socket_t _app_cs, *app_cs = &_app_cs, _app_cs2, *app_cs2 = &_app_cs2;
  u8 *name __clib_vec_auto_free = format (0, "session_test_flush_detach");
  u8 *name2 __clib_vec_auto_free = format (0, "session_test_flush_detach2");
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_RPC,
			  .rpc_args = { .fp = session_test_flush_detach_noop } };
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  app_sapi_msg_t msg = {};
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  u32 app_index, i;
  int rv;

  if (vlib_num_workers () || !app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "flush detach test needs no vpp workers and the app socket api, "
			   "skipping");
      vec_free (name);
      vec_free (name2);
      return 0;
    }

  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  sm = app_worker_get_connect_segment_manager (app_wrk);

  /* App stops reading its socket, so sending it a new segment's fd fails, but vpp sees no close */
  SESSION_TEST (!shutdown (app_cs->fd, SHUT_RD), "app socket read side shut down");
  rv = segment_manager_add_segment (sm, 0, 1 /* notify_app */);
  SESSION_TEST (rv >= 0, "segment added, its add queued: %d", rv);

  /* A notification, so session input flushes the app worker's events, starting with the add */
  app_worker_add_event_custom (app_wrk, thread_index, &evt);
  for (i = 0; i < 100 && application_lookup_name (name); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name), "failed add force detached the app");
  SESSION_TEST (!session_test_holds_robust_mutex (), "detached app's mq left unlocked");

  /* Second app, likely with the detached app's worker index */
  SESSION_TEST (!session_test_sapi_connect (app_cs2), "second app socket connected");
  clib_memset (&msg, 0, sizeof (msg));
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name2, vec_len (name2));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  rv = session_test_sapi_request (vm, app_cs2, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "second app attached: %d",
		msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;

  /* The detached app's socket was closed with it, so its close doesn't detach the second app */
  vnet_error_report (clib_socket_close (app_cs));
  for (i = 0; i < 10; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (application_lookup_name (name2) != 0, "second app still attached");

  /* The detached app's mq was unlocked, so this thread can lock another app's mq */
  app_wrk = application_get_default_worker (application_get (app_index));
  app_worker_add_event_custom (app_wrk, thread_index, &evt);
  app_wrk_flush_wrk_events (app_wrk, thread_index);
  SESSION_TEST (!clib_fifo_elts (app_wrk->wrk_evts[thread_index]),
		"second app's notification flushed");

  /* Closing the socket detaches the second app */
  vnet_error_report (clib_socket_close (app_cs2));
  for (i = 0; i < 100 && application_lookup_name (name2); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name2), "second app detached");
  return 0;
}

/*
 * A force detach is postponed, so the app may be detached, and its index reused, before it runs.
 * The postponed detach must then leave the new app alone
 */
static int
session_test_force_detach_reuse (vlib_main_t *vm, unformat_input_t *input)
{
  clib_socket_t _app_cs, *app_cs = &_app_cs;
  u8 *name __clib_vec_auto_free = format (0, "session_test_fd_reuse");
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  vnet_app_detach_args_t detach = { .api_client_index = ~0 };
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_RPC,
			  .rpc_args = { .fp = session_test_flush_detach_noop } };
  app_sapi_msg_t msg = {};
  app_worker_t *app_wrk;
  u32 app_index, i;
  int rv;

  if (vlib_num_workers () || !app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "force detach reuse test needs no vpp workers and the app socket api, "
			   "skipping");
      vec_free (name);
      return 0;
    }

  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));

  /* Sending the new segment's add fails, so the flush postpones a force detach */
  SESSION_TEST (!shutdown (app_cs->fd, SHUT_RD), "app socket read side shut down");
  rv = segment_manager_add_segment (app_worker_get_connect_segment_manager (app_wrk), 0,
				    1 /* notify_app */);
  SESSION_TEST (rv >= 0, "segment added, its add queued: %d", rv);
  app_worker_add_event_custom (app_wrk, vlib_get_thread_index (), &evt);
  app_wrk_flush_wrk_events (app_wrk, vlib_get_thread_index ());
  SESSION_TEST (application_lookup_name (name) != 0, "force detach postponed");

  /* App detached before the force detach runs, and a new app likely gets its index */
  detach.app_index = app_index;
  rv = vnet_application_detach (&detach);
  SESSION_TEST (!rv, "app detached: %d", rv);
  vnet_error_report (clib_socket_close (app_cs));
  vec_reset_length (name);
  name = format (name, "session_test_fd_reuse2");
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &placeholder_session_cbs,
				    .name = name };
  rv = vnet_application_attach (&attach);
  SESSION_TEST (!rv, "new app attached: %d", rv);
  if (attach.app_index != app_index)
    vlib_cli_output (vm, "new app did not reuse the detached app's index");

  /* The postponed force detach runs, and leaves the new app alone */
  for (i = 0; i < 10; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (application_lookup_name (name) != 0, "new app still attached");

  detach.app_index = attach.app_index;
  rv = vnet_application_detach (&detach);
  SESSION_TEST (!rv, "new app detached: %d", rv);
  return 0;
}

static volatile int session_test_dsm_done;
static session_handle_t session_test_dsm_sessions[2];

/* Worker side of detached-sms: free the sessions, so their detached segment managers are empty and
 * their frees are queued to main */
static void
session_test_dsm_rpc (void *arg)
{
  session_t *s;
  int i;

  for (i = 0; i < 2; i++)
    {
      s = session_get_from_handle (session_test_dsm_sessions[i]);
      segment_manager_dealloc_fifos (s->rx_fifo, s->tx_fifo);
      session_free (s);
    }
  session_test_dsm_done = 1;
}

/*
 * Freeing an app worker frees its detached listener segment managers. Empty ones are freed right
 * away, which removes them from the app worker's vector while it is walked
 */
static int
session_test_detached_sms (vlib_main_t *vm, unformat_input_t *input)
{
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  vnet_app_detach_args_t detach = { .api_client_index = ~0 };
  vnet_unlisten_args_t unlisten = {};
  svm_fifo_t *rx, *tx;
  u32 sm_indices[2], i;
  app_worker_t *app_wrk;
  uword *sm_indexp;
  session_t *s;
  f64 timeout;
  int rv;

  if (!vlib_num_workers ())
    {
      vlib_cli_output (vm, "detached sms test needs a vpp worker");
      return 1;
    }

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &placeholder_session_cbs,
				    .name = format (0, "session_test_detached_sms") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "app attached: %d", rv);
  app_wrk = application_get_default_worker (application_get (attach.app_index));

  /* Two listeners, each with a session on worker 1 that has fifos in its segment manager, so
   * unlistening detaches the segment managers */
  for (i = 0; i < 2; i++)
    {
      vnet_listen_args_t listen = { .sep_ext = SESSION_ENDPOINT_CFG_NULL };
      listen.app_index = attach.app_index;
      listen.sep_ext.is_ip4 = 1;
      listen.sep_ext.port = clib_host_to_net_u16 (12370 + i);
      listen.sep_ext.transport_proto = TRANSPORT_PROTO_TCP;
      rv = vnet_listen (&listen);
      SESSION_TEST (!rv, "app listening: %d", rv);
      sm_indexp = hash_get (app_wrk->listeners_table, listen.handle);
      SESSION_TEST (sm_indexp != 0, "listener has a segment manager");
      sm_indices[i] = *sm_indexp;

      /* No transport, so it looks like one whose transport was deleted to session lookups */
      s = session_alloc (1);
      session_set_state (s, SESSION_STATE_TRANSPORT_DELETED);
      rv = segment_manager_alloc_session_fifos (segment_manager_get (sm_indices[i]), 1, &rx, &tx);
      SESSION_TEST (!rv, "session fifos allocated: %d", rv);
      rx->vpp_session_index = tx->vpp_session_index = s->session_index;
      rx->master_thread_index = tx->master_thread_index = 1;
      s->rx_fifo = rx;
      s->tx_fifo = tx;
      session_test_dsm_sessions[i] = session_handle (s);

      unlisten.app_index = attach.app_index;
      unlisten.handle = listen.handle;
      rv = vnet_unlisten (&unlisten);
      SESSION_TEST (!rv, "app unlistened: %d", rv);
    }
  SESSION_TEST (vec_len (app_wrk->detached_seg_managers) == 2, "segment managers detached");

  /* Worker 1 frees the sessions. Main doesn't run its loop meanwhile, so the frees of the empty
   * segment managers stay queued */
  session_test_dsm_done = 0;
  session_send_rpc_evt_to_thread (1, session_test_dsm_rpc, 0);
  vlib_worker_thread_barrier_release (vm);
  timeout = vlib_time_now (vm) + 1;
  while (!session_test_dsm_done && vlib_time_now (vm) < timeout)
    CLIB_PAUSE ();
  vlib_worker_thread_barrier_sync (vm);
  SESSION_TEST (session_test_dsm_done, "worker freed the sessions");

  /* Detaching frees the app worker and both empty segment managers */
  detach.app_index = attach.app_index;
  rv = vnet_application_detach (&detach);
  SESSION_TEST (!rv, "app detached: %d", rv);
  SESSION_TEST (!segment_manager_get_if_valid (sm_indices[0]) &&
		  !segment_manager_get_if_valid (sm_indices[1]),
		"both detached segment managers freed");

  return 0;
}

static volatile int session_test_wfe_done;
static session_handle_t session_test_wfe_sh;

/* Worker side of wrk-free-evts: the session's transport is gone, so its cleanup is queued for the
 * app worker. The app's ctrl ring is full, so the cleanup waits */
static void
session_test_wfe_rpc (void *arg)
{
  session_program_cleanup (session_get_from_handle (session_test_wfe_sh));
  session_test_wfe_done = 1;
}

/*
 * Freeing an app worker drops its notifications thread by thread, and the cleanups run meanwhile
 * can queue more on threads already drained. A session cleaned up from worker 1's notifications
 * deletes the segment of its fifos, and that queues the segment's del on main. Its pending bit must
 * not outlive the app worker, or main's session input flushes the freed app worker
 */
static int
session_test_wrk_free_evts (vlib_main_t *vm, unformat_input_t *input)
{
  clib_socket_t _app_cs, *app_cs = &_app_cs;
  u8 *name __clib_vec_auto_free = format (0, "session_test_wrk_free_evts");
  session_app_add_segment_msg_t dummy = {};
  svm_fifo_t *rx = 0, *tx = 0;
  u32 app_index, wrk_index, i;
  app_sapi_msg_t msg = {};
  app_worker_t *app_wrk;
  segment_manager_t *sm;
  svm_msg_q_t *mq;
  session_t *s;
  int rv;

  if (!vlib_num_workers () || !app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "wrk free evts test needs a vpp worker and app socket api");
      return 1;
    }

  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  msg.attach.options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 10;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  wrk_index = app_wrk->wrk_index;
  sm = app_worker_get_connect_segment_manager (app_wrk);
  mq = app_wrk->event_queue;

  /* Session on worker 1 with the only fifos of a new segment, which the app was told about */
  rv = session_test_add_segment_w_fifos (sm, &rx, &tx);
  SESSION_TEST (!rv, "segment added: %d", rv);
  app_wrk_flush_wrk_events (app_wrk, 0);
  SESSION_TEST (!app_wrk->n_seg_adds, "segment's add sent");
  s = session_alloc (1);
  session_set_state (s, SESSION_STATE_TRANSPORT_DELETED);
  s->app_wrk_index = wrk_index;
  rx->vpp_session_index = tx->vpp_session_index = s->session_index;
  rx->master_thread_index = tx->master_thread_index = 1;
  s->rx_fifo = rx;
  s->tx_fifo = tx;
  session_test_wfe_sh = session_handle (s);

  /* App doesn't read its ctrl ring, so the session's cleanup waits on worker 1 */
  while (!svm_msg_q_or_ring_is_full (mq, SESSION_MQ_CTRL_EVT_RING))
    app_wrk_send_ctrl_evt (app_wrk, SESSION_CTRL_EVT_APP_ADD_SEGMENT, &dummy, sizeof (dummy));
  session_test_wfe_done = 0;
  session_send_rpc_evt_to_thread (1, session_test_wfe_rpc, 0);
  for (i = 0; i < 100 && !session_test_wfe_done; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((session_test_wfe_done && clib_fifo_elts (app_wrk->wrk_evts[1]) == 1),
		"session's cleanup waits on worker 1");

  /* Closing the socket frees the app worker, and the session's cleanup deletes its segment */
  vnet_error_report (clib_socket_close (app_cs));
  for (i = 0; i < 100 && application_lookup_name (name); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name), "app detached");
  SESSION_TEST (!session_get_from_handle_if_valid (session_test_wfe_sh), "session cleaned up");
  for (i = 0; i < vlib_get_n_threads (); i++)
    SESSION_TEST (!clib_bitmap_get (session_main_get_worker (i)->app_wrks_pending_ntf, wrk_index),
		  "no notifications pending on thread %u for the freed app worker", i);
  return 0;
}

/* A failed tcp connect leaves the free of its half-open to the session layer's half-open cleanup.
 * If the app worker is freed while that cleanup is still queued, the drain must still free it */
static int
session_test_drain_ho_cleanup (vlib_main_t *vm, unformat_input_t *input)
{
  clib_socket_t _app_cs, *app_cs = &_app_cs;
  u8 *name __clib_vec_auto_free = format (0, "session_test_drain_ho_cleanup");
  u32 app_index, wrk_index, sw_if_index[2], n_conns, cl_thread, peer_vrf = 21, i;
  session_app_add_segment_msg_t dummy = {};
  ip4_address_t intf_addr[2];
  app_sapi_msg_t msg = {};
  app_worker_t *app_wrk;
  svm_msg_q_t *mq;
  int rv;

  if (!app_namespace_get (0)->sock_name)
    {
      vlib_cli_output (vm, "drain ho cleanup test needs app socket api");
      return 1;
    }

  /* The peer is in another vrf, as packets from a local address to a local address are dropped */
  intf_addr[0].as_u32 = clib_host_to_net_u32 (0x0a0a0a0a);
  intf_addr[1].as_u32 = clib_host_to_net_u32 (0x0a0a140a);
  if (session_create_lookpback (0, &sw_if_index[0], &intf_addr[0]) ||
      session_create_lookpback (peer_vrf, &sw_if_index[1], &intf_addr[1]))
    return 1;
  session_add_del_route_via_lookup_in_table (0, peer_vrf, &intf_addr[1], 32, 1 /* is_add */);
  session_add_del_route_via_lookup_in_table (peer_vrf, 0, &intf_addr[0], 32, 1 /* is_add */);

  SESSION_TEST (!session_test_sapi_connect (app_cs), "app socket connected");
  msg.type = APP_SAPI_MSG_TYPE_ATTACH;
  clib_memcpy (msg.attach.name, name, vec_len (name));
  msg.attach.options[APP_OPTIONS_EVT_QUEUE_SIZE] = 128;
  msg.attach.options[APP_OPTIONS_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 2 << 20;
  msg.attach.options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 10;
  msg.attach.options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 10;
  rv = session_test_sapi_request (vm, app_cs, &msg, APP_SAPI_MSG_TYPE_ATTACH_REPLY);
  SESSION_TEST (!rv && !msg.attach_reply.retval, "app attached: %d", msg.attach_reply.retval);
  app_index = msg.attach_reply.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  wrk_index = app_wrk->wrk_index;
  mq = app_wrk->event_queue;

  /* App doesn't read its ctrl ring, so the failed connect's notifications stay queued */
  while (!svm_msg_q_or_ring_is_full (mq, SESSION_MQ_CTRL_EVT_RING))
    app_wrk_send_ctrl_evt (app_wrk, SESSION_CTRL_EVT_APP_ADD_SEGMENT, &dummy, sizeof (dummy));

  /* Nothing listens on the peer's port, so the connect is reset */
  cl_thread = transport_cl_thread ();
  n_conns = pool_elts (tcp_get_worker (cl_thread)->connections);
  vnet_connect_args_t connect_args = {
    .sep_ext = {
      .is_ip4 = 1,
      .ip.ip4 = intf_addr[1],
      .port = clib_host_to_net_u16 (1234),
      .transport_proto = TRANSPORT_PROTO_TCP,
      .peer.is_ip4 = 1,
      .peer.ip.ip4 = intf_addr[0],
      .peer.sw_if_index = ENDPOINT_INVALID_INDEX,
    },
    .app_index = app_index,
  };
  rv = vnet_connect2 (&connect_args);
  SESSION_TEST (!rv, "connect should start: %U", format_session_error, rv);

  for (i = 0; i < 100 && clib_fifo_elts (app_worker_get (wrk_index)->wrk_evts[cl_thread]) < 2; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((clib_fifo_elts (app_worker_get (wrk_index)->wrk_evts[cl_thread]) == 2),
		"connect reply and half-open cleanup should wait");
  SESSION_TEST ((pool_elts (tcp_get_worker (cl_thread)->connections) == n_conns + 1),
		"tcp half-open should wait for its cleanup");

  /* Closing the socket frees the app worker, which drains its notifications */
  vnet_error_report (clib_socket_close (app_cs));
  for (i = 0; i < 100 && application_lookup_name (name); i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST (!application_lookup_name (name), "app detached");
  SESSION_TEST ((pool_elts (tcp_get_worker (cl_thread)->connections) == n_conns),
		"tcp half-open should be freed, %wu connections left of %u",
		pool_elts (tcp_get_worker (cl_thread)->connections), n_conns);

  session_add_del_route_via_lookup_in_table (0, peer_vrf, &intf_addr[1], 32, 0 /* is_add */);
  session_add_del_route_via_lookup_in_table (peer_vrf, 0, &intf_addr[0], 32, 0 /* is_add */);
  for (i = 0; i < 2; i++)
    {
      vnet_error_report (
	ip4_add_del_interface_address (vm, sw_if_index[i], &intf_addr[i], 24, 1 /* is_del */));
      session_delete_loopback (sw_if_index[i]);
    }

  return 0;
}

static volatile session_handle_t ct_deq_ntf_client_sh = SESSION_INVALID_HANDLE;
static volatile u32 ct_deq_ntf_n_tx;

static int
ct_deq_ntf_connected_cb (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  if (s)
    ct_deq_ntf_client_sh = session_handle (s);
  return 0;
}

static int
ct_deq_ntf_tx_cb (session_t *s)
{
  ct_deq_ntf_n_tx += 1;
  return 0;
}

static int
ct_deq_ntf_rx_cb (session_t *s)
{
  return 0;
}

static int
session_test_ct_deq_ntf (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  transport_send_params_t sp = {};
  u64 options[APP_OPTIONS_N_OPTIONS];
  u32 server_index, client_index, tries = 0, size;
  ct_connection_t *cct;
  svm_fifo_t *df;
  session_t *cs;
  u8 *data __clib_vec_auto_free = 0;
  int error;

  /* The test calls into the ct transport from main, so its sessions must be on main too */
  if (vlib_num_workers ())
    {
      vlib_cli_output (vm, "ct deq ntf test needs no workers, skipping");
      return 0;
    }

  session_test_reset_placeholder_state ();
  ct_deq_ntf_client_sh = SESSION_INVALID_HANDLE;
  ct_deq_ntf_n_tx = 0;
  cbs.session_connected_callback = ct_deq_ntf_connected_cb;
  cbs.builtin_app_tx_callback = ct_deq_ntf_tx_cb;
  cbs.builtin_app_rx_callback = ct_deq_ntf_rx_cb;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &cbs,
    .name = format (0, "session_test_ct_server"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "server attached: %U", format_session_error, error);
  server_index = attach_args.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1235);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t bind_args = {
    .sep_ext = sep,
    .app_index = server_index,
  };
  error = vnet_listen (&bind_args);
  SESSION_TEST ((error == 0), "server listening: %U", format_session_error, error);

  attach_args.name = format (0, "session_test_ct_client");
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  SESSION_TEST ((error == 0), "client attached: %U", format_session_error, error);
  client_index = attach_args.app_index;

  vnet_connect_args_t connect_args = {
    .sep_ext = sep,
    .app_index = client_index,
  };
  error = vnet_connect (&connect_args);
  SESSION_TEST ((error == 0), "connect should work: %U", format_session_error, error);
  while (ct_deq_ntf_client_sh == SESSION_INVALID_HANDLE && ++tries < 100)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((ct_deq_ntf_client_sh != SESSION_INVALID_HANDLE), "client connected");

  /* The client writes into the server's rx fifo, but its notification requests are in its own tx
   * fifo. Tx events copy them to the server's fifo */
  cs = session_get_from_handle (ct_deq_ntf_client_sh);
  cct = (ct_connection_t *) session_get_transport (cs);
  df = cct->client_tx_fifo;
  size = svm_fifo_size (df);
  vec_validate (data, size - 1);

  /* The writer asks to be notified when the fifo fills, e.g., for EPOLLOUT, and when it empties,
   * and the server drained the fifo before the requests reached it */
  svm_fifo_add_want_deq_ntf (cs->tx_fifo,
			     SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL | SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY);
  transport_custom_tx (TRANSPORT_PROTO_CT, cs, &sp);
  tries = 0;
  while (ct_deq_ntf_n_tx < 1 && ++tries < 10)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  SESSION_TEST ((ct_deq_ntf_n_tx == 1), "empty fifo should notify: %u", ct_deq_ntf_n_tx);
  SESSION_TEST ((svm_fifo_get_want_deq_ntf (df) & SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL),
		"server fifo should keep the deq ntf if full request");
  SESSION_TEST (!(svm_fifo_get_want_deq_ntf (df) & SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY),
		"server fifo should drop the served deq ntf if empty request");

  /* The writer stops asking, e.g., EPOLLOUT is removed. No tx event tells the server, so the
   * request must still fire the next time the fifo fills */
  cs = session_get_from_handle (ct_deq_ntf_client_sh);
  svm_fifo_del_want_deq_ntf (cs->tx_fifo,
			     SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL | SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY);
  SESSION_TEST ((svm_fifo_enqueue (df, size, data) == size), "fifo filled");
  svm_fifo_dequeue_drop (df, size / 2);
  SESSION_TEST (svm_fifo_needs_deq_ntf (df, size / 2),
		"server dequeue from a full fifo should notify the writer");

  svm_fifo_dequeue_drop (df, svm_fifo_max_dequeue (df));

  vnet_app_detach_args_t detach_args = {
    .app_index = client_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  detach_args.app_index = server_index;
  vnet_application_detach (&detach_args);

  return 0;
}

static session_handle_t ct_sp_client_sh, ct_sp_server_sh, ct_sp_closed_sh;

static int
ct_sp_connected_cb (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  if (s)
    ct_sp_client_sh = session_handle (s);
  return 0;
}

static int
ct_sp_accept_cb (session_t *s)
{
  ct_sp_server_sh = session_handle (s);
  return 0;
}

static void
ct_sp_disconnect_cb (session_t *s)
{
  ct_sp_closed_sh = session_handle (s);
}

static void
ct_sp_cleanup_cb (session_t *s, session_cleanup_ntf_t ntf)
{
}

static int
ct_sp_rx_cb (session_t *s)
{
  return 0;
}

static void
ct_sp_run (vlib_main_t *vm)
{
  vlib_worker_thread_barrier_release (vm);
  vlib_process_suspend (vm, 10e-3);
  vlib_worker_thread_barrier_sync (vm);
}

static int
ct_sp_connect (vlib_main_t *vm, vnet_connect_args_t *a)
{
  u32 tries = 0;
  int rv;

  ct_sp_client_sh = ct_sp_server_sh = SESSION_INVALID_HANDLE;
  if ((rv = vnet_connect (a)))
    return rv;
  while (ct_sp_client_sh == SESSION_INVALID_HANDLE && ++tries < 100)
    ct_sp_run (vm);
  return ct_sp_client_sh == SESSION_INVALID_HANDLE ? SESSION_E_UNKNOWN : 0;
}

/*
 * A ct close drops the peer's link to the closed connection, but keeps its own link to the peer,
 * as its postponed cleanup notifies the peer. If the peer closes too and is freed first, e.g.,
 * while the first closer's cleanup waits for an rx notification, a new connection can reuse the
 * peer's index. The postponed cleanup must not notify that connection
 */
static int
session_test_ct_stale_peer (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  session_handle_t cs_handle, ss_handle;
  u32 server_index, client_index, sct_index, tries = 0;
  ct_connection_t *cct, *sct;
  session_t *cs, *ss;
  int rv;

  /* The test calls into ct sessions from main, so they must be on main too */
  if (vlib_num_workers ())
    {
      vlib_cli_output (vm, "ct stale peer test needs no workers, skipping");
      return 0;
    }

  cbs.session_connected_callback = ct_sp_connected_cb;
  cbs.session_accept_callback = ct_sp_accept_cb;
  cbs.session_disconnect_callback = ct_sp_disconnect_cb;
  cbs.session_reset_callback = ct_sp_disconnect_cb;
  cbs.session_cleanup_callback = ct_sp_cleanup_cb;
  cbs.builtin_app_rx_callback = ct_sp_rx_cb;

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ct_sp_server") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "server attached: %d", rv);
  server_index = attach.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1236);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t listen = { .sep_ext = sep, .app_index = server_index };
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "server listening: %d", rv);

  attach.name = format (0, "session_test_ct_sp_client");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "client attached: %d", rv);
  client_index = attach.app_index;

  vnet_connect_args_t connect = { .sep_ext = sep, .app_index = client_index };
  rv = ct_sp_connect (vm, &connect);
  SESSION_TEST (!rv, "first connect: %U", format_session_error, rv);
  cs_handle = ct_sp_client_sh;
  ss_handle = ct_sp_server_sh;
  cs = session_get_from_handle (cs_handle);
  cct = (ct_connection_t *) session_get_transport (cs);
  sct_index = cct->peer_index;

  /* A notification of the server's data is not delivered yet, e.g., as the client's mq is
   * congested, so the client's cleanup is postponed. The client closes first, then the server */
  cs->flags |= SESSION_F_RX_EVT;
  vnet_disconnect_args_t disconnect = { .handle = cs_handle, .app_index = client_index };
  rv = vnet_disconnect_session (&disconnect);
  SESSION_TEST (!rv, "client closed: %d", rv);
  disconnect = (vnet_disconnect_args_t) { .handle = ss_handle, .app_index = server_index };
  rv = vnet_disconnect_session (&disconnect);
  SESSION_TEST (!rv, "server closed: %d", rv);
  while (session_get_from_handle_if_valid (ss_handle) && ++tries < 100)
    ct_sp_run (vm);
  SESSION_TEST (!session_get_from_handle_if_valid (ss_handle), "server session freed");
  SESSION_TEST (session_get_from_handle_if_valid (cs_handle) != 0, "client cleanup postponed");

  /* A new connection reuses the freed server connection's index */
  rv = ct_sp_connect (vm, &connect);
  SESSION_TEST (!rv, "second connect: %U", format_session_error, rv);
  cs = session_get_from_handle (ct_sp_client_sh);
  ss = session_get_from_handle (ct_sp_server_sh);
  cct = (ct_connection_t *) session_get_transport (cs);
  sct = (ct_connection_t *) session_get_transport (ss);
  if (cct->c_c_index != sct_index && sct->c_c_index != sct_index)
    vlib_cli_output (vm, "new connection did not reuse the freed connection's index");

  /* The notification is delivered and the client's cleanup runs */
  ct_sp_closed_sh = SESSION_INVALID_HANDLE;
  cs = session_get_from_handle (cs_handle);
  cs->flags &= ~SESSION_F_RX_EVT;
  tries = 0;
  while (session_get_from_handle_if_valid (cs_handle) && ++tries < 100)
    ct_sp_run (vm);
  SESSION_TEST (!session_get_from_handle_if_valid (cs_handle), "client session freed");
  cs = session_get_from_handle (ct_sp_client_sh);
  ss = session_get_from_handle (ct_sp_server_sh);
  SESSION_TEST (cs->session_state == SESSION_STATE_READY &&
		  ss->session_state == SESSION_STATE_READY,
		"new connection should stay open: client state %u server state %u",
		cs->session_state, ss->session_state);
  SESSION_TEST (ct_sp_closed_sh == SESSION_INVALID_HANDLE,
		"new connection's apps should not be notified: 0x%lx", ct_sp_closed_sh);

  ct_accept_error_detach (server_index, client_index);
  return 0;
}

/*
 * A client can detach while its ct connect is still queued to a worker, which frees the connect's
 * half-open. The worker must then drop the connect, also when the client connection it allocates
 * reuses the freed half-open's index, as it can on the half-opens' thread
 */
static int
session_test_ct_connect_detach (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  u32 server_index, client_index, i;
  int rv;

  /* The test connects from main, so it must be the connects' thread */
  if (vlib_num_workers ())
    {
      vlib_cli_output (vm, "ct connect detach test needs no workers, skipping");
      return 0;
    }

  cbs.session_connected_callback = ct_sp_connected_cb;
  cbs.session_accept_callback = ct_sp_accept_cb;
  cbs.session_disconnect_callback = ct_sp_disconnect_cb;
  cbs.session_reset_callback = ct_sp_disconnect_cb;
  cbs.session_cleanup_callback = ct_sp_cleanup_cb;
  cbs.builtin_app_rx_callback = ct_sp_rx_cb;

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ct_cd_server") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "server attached: %d", rv);
  server_index = attach.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1238);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t listen = { .sep_ext = sep, .app_index = server_index };
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "server listening: %d", rv);

  attach.name = format (0, "session_test_ct_cd_client");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "client attached: %d", rv);
  client_index = attach.app_index;

  ct_sp_client_sh = ct_sp_server_sh = SESSION_INVALID_HANDLE;
  vnet_connect_args_t connect = { .sep_ext = sep, .app_index = client_index };
  rv = vnet_connect (&connect);
  SESSION_TEST (!rv, "connect should start: %U", format_session_error, rv);

  /* Client detaches before its connect reaches the worker */
  vnet_app_detach_args_t detach = { .app_index = client_index, .api_client_index = ~0 };
  vnet_application_detach (&detach);
  for (i = 0; i < 10; i++)
    ct_sp_run (vm);
  SESSION_TEST (ct_sp_server_sh == SESSION_INVALID_HANDLE, "server should not accept");

  detach.app_index = server_index;
  vnet_application_detach (&detach);
  return 0;
}

/*
 * App transports clean up the half-opens of their transport sessions, e.g., tls when its app
 * detaches while tcp connects. The cleanup must drop the half-open from the app transport's app
 * worker, or the app worker's free later finds the freed half-open
 */
static int
session_test_ho_transport_cleanup (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  session_handle_t ho_handle = SESSION_INVALID_HANDLE, *shp;
  u32 server_index, client_index, i;
  app_worker_t *client_wrk;
  int rv;

  /* The test connects and cleans up the half-open from main, so it must be the connects' thread */
  if (vlib_num_workers ())
    {
      vlib_cli_output (vm, "ho transport cleanup test needs no workers, skipping");
      return 0;
    }

  cbs.session_connected_callback = ct_sp_connected_cb;
  cbs.session_accept_callback = ct_sp_accept_cb;
  cbs.session_disconnect_callback = ct_sp_disconnect_cb;
  cbs.session_reset_callback = ct_sp_disconnect_cb;
  cbs.session_cleanup_callback = ct_sp_cleanup_cb;
  cbs.builtin_app_rx_callback = ct_sp_rx_cb;

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ho_tc_server") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "server attached: %d", rv);
  server_index = attach.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1239);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t listen = { .sep_ext = sep, .app_index = server_index };
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "server listening: %d", rv);

  attach.name = format (0, "session_test_ho_tc_client");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "client attached: %d", rv);
  client_index = attach.app_index;

  ct_sp_client_sh = ct_sp_server_sh = SESSION_INVALID_HANDLE;
  vnet_connect_args_t connect = { .sep_ext = sep, .app_index = client_index };
  rv = vnet_connect (&connect);
  SESSION_TEST (!rv, "connect should start: %U", format_session_error, rv);
  client_wrk = application_get_default_worker (application_get (client_index));
  SESSION_TEST (pool_elts (client_wrk->half_open_table) == 1, "connect should add a half-open");
  pool_foreach (shp, client_wrk->half_open_table)
    ho_handle = *shp;

  /* Client cleans up its half-open, as an app transport does when its own app detaches */
  session_cleanup_half_open (ho_handle);
  SESSION_TEST (!pool_elts (client_wrk->half_open_table),
		"half-open should be dropped from its app worker");
  for (i = 0; i < 10; i++)
    ct_sp_run (vm);
  SESSION_TEST (ct_sp_server_sh == SESSION_INVALID_HANDLE, "server should not accept");

  /* Client's app worker free finds no half-open to clean up */
  vnet_app_detach_args_t detach = { .app_index = client_index, .api_client_index = ~0 };
  vnet_application_detach (&detach);
  detach.app_index = server_index;
  vnet_application_detach (&detach);
  return 0;
}

static u32 ct_ad_client_index;

static int
ct_ad_accept_cb (session_t *s)
{
  vnet_app_detach_args_t detach = { .app_index = ct_ad_client_index, .api_client_index = ~0 };

  ct_sp_server_sh = session_handle (s);
  /* Client detaches before the server's accept reaches it */
  vnet_application_detach (&detach);
  return 0;
}

/*
 * A ct client can detach after its connect reaches the server, but before the server accepts it.
 * The accept must then only close the server session
 */
static int
session_test_ct_accept_detach (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  u32 server_index, tries = 0;
  int rv;

  /* The client detaches from the server's accept callback, so they must be on main */
  if (vlib_num_workers ())
    {
      vlib_cli_output (vm, "ct accept detach test needs no workers, skipping");
      return 0;
    }

  cbs.session_connected_callback = ct_sp_connected_cb;
  cbs.session_accept_callback = ct_ad_accept_cb;
  cbs.session_disconnect_callback = ct_sp_disconnect_cb;
  cbs.session_reset_callback = ct_sp_disconnect_cb;
  cbs.session_cleanup_callback = ct_sp_cleanup_cb;
  cbs.builtin_app_rx_callback = ct_sp_rx_cb;

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ct_ad_server") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "server attached: %d", rv);
  server_index = attach.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1240);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t listen = { .sep_ext = sep, .app_index = server_index };
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "server listening: %d", rv);

  attach.name = format (0, "session_test_ct_ad_client");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "client attached: %d", rv);
  ct_ad_client_index = attach.app_index;

  ct_sp_client_sh = ct_sp_server_sh = ct_sp_closed_sh = SESSION_INVALID_HANDLE;
  vnet_connect_args_t connect = { .sep_ext = sep, .app_index = ct_ad_client_index };
  rv = vnet_connect (&connect);
  SESSION_TEST (!rv, "connect should start: %U", format_session_error, rv);
  while (ct_sp_closed_sh == SESSION_INVALID_HANDLE && ++tries < 100)
    ct_sp_run (vm);
  SESSION_TEST (ct_sp_server_sh != SESSION_INVALID_HANDLE, "server should accept");
  SESSION_TEST (ct_sp_client_sh == SESSION_INVALID_HANDLE, "client should not be connected");
  SESSION_TEST (ct_sp_closed_sh == ct_sp_server_sh, "server session should be closed");

  vnet_app_detach_args_t detach = { .app_index = server_index, .api_client_index = ~0 };
  vnet_application_detach (&detach);
  return 0;
}

/* Half-open of a connect by the app worker. Tests make ones that transports leave in states a real
 * connect can't be held in */
static session_t *
session_test_ho_alloc (app_worker_t *app_wrk)
{
  session_handle_t *shp;
  session_t *ho;

  ho = session_alloc (transport_cl_thread ());
  ho->session_state = SESSION_STATE_CONNECTING;
  ho->flags |= SESSION_F_HALF_OPEN;
  ho->app_wrk_index = app_wrk->wrk_index;
  pool_get (app_wrk->half_open_table, shp);
  *shp = session_handle (ho);
  ho->ho_index = shp - app_wrk->half_open_table;
  return ho;
}

/*
 * A transport that deletes a half-open off the ctrl thread notifies the app with an rpc, e.g., ct
 * when the server accepts on a worker, after the half-open migrated to the established connection.
 * If the client's app worker is freed before the rpc runs, its half-open cleanup must leave the
 * half-open to the rpc, and the connection to the client session
 */
static int
session_test_ho_delete_rpc (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  u32 server_index, client_index, cl_thread, ho_index, cct_index, cct_thread, tries = 0;
  transport_connection_t tc = {}, *cct;
  session_handle_t cs_handle;
  app_worker_t *client_wrk;
  session_t *cs, *ho;
  int rv;

  /* The test calls into ct sessions from main, so they must be on main too */
  if (vlib_num_workers ())
    {
      vlib_cli_output (vm, "ho delete rpc test needs no workers, skipping");
      return 0;
    }

  cbs.session_connected_callback = ct_sp_connected_cb;
  cbs.session_accept_callback = ct_sp_accept_cb;
  cbs.session_disconnect_callback = ct_sp_disconnect_cb;
  cbs.session_reset_callback = ct_sp_disconnect_cb;
  cbs.session_cleanup_callback = ct_sp_cleanup_cb;
  cbs.builtin_app_rx_callback = ct_sp_rx_cb;

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ho_dr_server") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "server attached: %d", rv);
  server_index = attach.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1237);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t listen = { .sep_ext = sep, .app_index = server_index };
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "server listening: %d", rv);

  attach.name = format (0, "session_test_ho_dr_client");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "client attached: %d", rv);
  client_index = attach.app_index;

  vnet_connect_args_t connect = { .sep_ext = sep, .app_index = client_index };
  rv = ct_sp_connect (vm, &connect);
  SESSION_TEST (!rv, "connect: %U", format_session_error, rv);
  cs_handle = ct_sp_client_sh;
  cs = session_get_from_handle (cs_handle);
  cct = session_get_transport (cs);
  cct_index = cct->c_index;
  cct_thread = cct->thread_index;

  /* The connect's half-open is gone, so make one as ct leaves it when the server accepts on a
   * worker: migrated to the established connection and deleted, with the rpc still pending */
  cl_thread = transport_cl_thread ();
  client_wrk = application_get_default_worker (application_get (client_index));
  ho = session_test_ho_alloc (client_wrk);
  ho->session_type = cs->session_type;
  ho->flags |= SESSION_F_IS_MIGRATING;
  ho->connection_index = cct_index;
  ho->al_index = cct_thread;
  ho_index = ho->session_index;
  tc.s_index = ho_index;
  tc.thread_index = cl_thread + 1;
  tc.flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
  session_half_open_delete_notify (&tc);
  SESSION_TEST (ho->session_state == SESSION_STATE_TRANSPORT_DELETED, "half-open deleted");

  /* Client detaches before the rpc runs */
  ct_sp_closed_sh = SESSION_INVALID_HANDLE;
  vnet_app_detach_args_t detach = { .app_index = client_index, .api_client_index = ~0 };
  vnet_application_detach (&detach);
  ho = session_get_if_valid (ho_index, cl_thread);
  SESSION_TEST (ho && ho->app_wrk_index == APP_INVALID_INDEX,
		"half-open should be left to the rpc, without app worker");
  SESSION_TEST (transport_get_connection (TRANSPORT_PROTO_CT, cct_index, cct_thread) != 0,
		"connection should be left to the client session");

  /* The rpc frees the half-open, and the client session's close the connection */
  while (session_get_if_valid (ho_index, cl_thread) && ++tries < 100)
    ct_sp_run (vm);
  SESSION_TEST (!session_get_if_valid (ho_index, cl_thread), "rpc should free the half-open");
  tries = 0;
  while (session_get_from_handle_if_valid (cs_handle) && ++tries < 100)
    ct_sp_run (vm);
  SESSION_TEST (!session_get_from_handle_if_valid (cs_handle), "client session should be freed");
  SESSION_TEST (ct_sp_closed_sh == ct_sp_server_sh, "server should be told of the close");

  detach.app_index = server_index;
  vnet_application_detach (&detach);
  return 0;
}

static u32 ho_mc_n_cleanups;

static void
ho_mc_cleanup_cb (session_t *s)
{
  ho_mc_n_cleanups += 1;
}

/*
 * A half-open cleaned up while its transport migrates it is only closed, and the end of the
 * migration deletes it. If the app worker is freed meanwhile and a new app reuses its index, the
 * delete notification must not reach the new app
 */
static int
session_test_ho_migrating_cleanup (vlib_main_t *vm, unformat_input_t *input)
{
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  u32 app_index, wrk_index, cl_thread, ho_index, tries = 0;
  transport_connection_t tc = {};
  app_worker_t *app_wrk;
  session_t *ho;
  int rv;

  ho_mc_n_cleanups = 0;
  cbs.half_open_cleanup_callback = ho_mc_cleanup_cb;
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ho_mc_app") };
  rv = vnet_application_attach (&attach);
  SESSION_TEST (!rv, "app attached: %d", rv);
  app_index = attach.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  wrk_index = app_wrk->wrk_index;

  /* Half-open of a connect whose transport started to migrate it to another thread */
  cl_thread = transport_cl_thread ();
  ho = session_test_ho_alloc (app_wrk);
  ho_index = ho->session_index;
  tc.s_index = ho_index;
  tc.thread_index = cl_thread + 1;
  tc.flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
  session_half_open_migrate_notify (&tc);

  /* App detaches and a new one reuses its app worker index */
  vnet_app_detach_args_t detach = { .app_index = app_index, .api_client_index = ~0 };
  vnet_application_detach (&detach);
  ho = session_get (ho_index, cl_thread);
  SESSION_TEST (ho->session_state == SESSION_STATE_CLOSED, "half-open should be closed");
  SESSION_TEST (ho->app_wrk_index == APP_INVALID_INDEX,
		"half-open should be detached from the app worker");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "new app attached: %d", rv);
  app_index = attach.app_index;
  app_wrk = application_get_default_worker (application_get (app_index));
  if (app_wrk->wrk_index != wrk_index)
    vlib_cli_output (vm, "new app did not reuse the app worker index");

  /* Migration ends, finds the half-open closed and deletes it */
  rv = session_half_open_migrated_notify (&tc);
  SESSION_TEST (rv, "migration should delete the half-open");
  while (session_get_if_valid (ho_index, cl_thread) && ++tries < 100)
    ct_sp_run (vm);
  SESSION_TEST (!session_get_if_valid (ho_index, cl_thread), "half-open should be freed");
  SESSION_TEST (!ho_mc_n_cleanups, "new app should not be told of the half-open's cleanup");
  app_wrk = application_get_default_worker (application_get (app_index));
  SESSION_TEST (!pool_elts (app_wrk->half_open_table), "new app's half-open table should be empty");

  detach.app_index = app_index;
  vnet_application_detach (&detach);
  return 0;
}

static volatile u32 ct_hc_srv_rx, ct_hc_srv_rx_at_close, ct_hc_srv_tx, ct_hc_cli_rx,
  ct_hc_cli_rx_at_close;

static int
ct_hc_rx_cb (session_t *s)
{
  if (session_handle (s) == ct_sp_server_sh)
    ct_hc_srv_rx += 1;
  else
    ct_hc_cli_rx += 1;
  return 0;
}

static int
ct_hc_tx_cb (session_t *s)
{
  if (session_handle (s) == ct_sp_server_sh)
    ct_hc_srv_tx += 1;
  return 0;
}

static void
ct_hc_disconnect_cb (session_t *s)
{
  if (session_handle (s) == ct_sp_server_sh)
    ct_hc_srv_rx_at_close = ct_hc_srv_rx;
  else
    ct_hc_cli_rx_at_close = ct_hc_cli_rx;
  ct_sp_disconnect_cb (s);
}

/*
 * A ct peer that shuts down its tx leaves this side transport closing, as a tcp FIN does. This
 * side must be told of the data written before the shutdown first. It must still be able to
 * send, so the peer is notified of its data, and learn when the peer frees fifo space. Once it
 * writes its last data and shuts down too, the peer must be told of that data first as well
 */
static int
session_test_ct_half_close (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  u32 server_index, client_index, tries = 0, size;
  session_handle_t cs_handle, ss_handle;
  u8 *data __clib_vec_auto_free = 0;
  transport_send_params_t sp = {};
  u8 req[64] = {};
  ct_connection_t *cct;
  session_t *cs, *ss;
  int rv;

  /* The test calls into ct sessions from main, so they must be on main too */
  if (vlib_num_workers ())
    {
      vlib_cli_output (vm, "ct half close test needs no workers, skipping");
      return 0;
    }

  ct_hc_srv_rx = ct_hc_srv_rx_at_close = ct_hc_srv_tx = ct_hc_cli_rx = ct_hc_cli_rx_at_close = 0;
  cbs.session_connected_callback = ct_sp_connected_cb;
  cbs.session_accept_callback = ct_sp_accept_cb;
  cbs.session_disconnect_callback = ct_hc_disconnect_cb;
  cbs.session_reset_callback = ct_sp_disconnect_cb;
  cbs.session_cleanup_callback = ct_sp_cleanup_cb;
  cbs.builtin_app_rx_callback = ct_hc_rx_cb;
  cbs.builtin_app_tx_callback = ct_hc_tx_cb;

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ct_hc_server") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "server attached: %d", rv);
  server_index = attach.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1237);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t listen = { .sep_ext = sep, .app_index = server_index };
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "server listening: %d", rv);

  attach.name = format (0, "session_test_ct_hc_client");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "client attached: %d", rv);
  client_index = attach.app_index;

  vnet_connect_args_t connect = { .sep_ext = sep, .app_index = client_index };
  rv = ct_sp_connect (vm, &connect);
  SESSION_TEST (!rv, "connect: %U", format_session_error, rv);
  cs_handle = ct_sp_client_sh;
  ss_handle = ct_sp_server_sh;

  /* The client writes a request, shuts down its tx right after, and the server is told as if it
   * got a FIN. The shutdown is handled before the tx event, but must reach the server after it */
  cs = session_get_from_handle (cs_handle);
  cct = (ct_connection_t *) session_get_transport (cs);
  SESSION_TEST ((svm_fifo_enqueue (cct->client_tx_fifo, sizeof (req), req) == sizeof (req)),
		"client request written");
  if (svm_fifo_set_event (cs->tx_fifo))
    session_program_tx_io_evt (cs_handle, SESSION_IO_EVT_TX);
  ct_sp_closed_sh = SESSION_INVALID_HANDLE;
  vnet_shutdown_args_t shutdown = { .handle = cs_handle, .app_index = client_index };
  rv = vnet_shutdown_session (&shutdown);
  SESSION_TEST (!rv, "client shut down: %d", rv);
  while (ct_sp_closed_sh != ss_handle && ++tries < 100)
    ct_sp_run (vm);
  ss = session_get_from_handle (ss_handle);
  SESSION_TEST (ct_sp_closed_sh == ss_handle &&
		  ss->session_state == SESSION_STATE_TRANSPORT_CLOSING,
		"server should be told of the shutdown: state %u", ss->session_state);
  SESSION_TEST ((ct_hc_srv_rx_at_close == 1),
		"server should be told of the request before the shutdown: %u",
		ct_hc_srv_rx_at_close);
  svm_fifo_dequeue_drop (ss->rx_fifo, sizeof (req));

  /* The server replies with a fifo full of data and asks to be told of space, e.g., for EPOLLOUT */
  size = svm_fifo_size (ss->tx_fifo);
  vec_validate (data, size - 1);
  SESSION_TEST ((svm_fifo_enqueue (ss->tx_fifo, size, data) == size), "server fifo filled");
  svm_fifo_add_want_deq_ntf (ss->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL);
  transport_custom_tx (TRANSPORT_PROTO_CT, ss, &sp);
  tries = 0;
  while (!ct_hc_cli_rx && ++tries < 10)
    ct_sp_run (vm);
  SESSION_TEST ((ct_hc_cli_rx == 1), "client should be told of the server's data: %u",
		ct_hc_cli_rx);

  /* The client reads the data and its dequeue from the full fifo tells the server */
  cs = session_get_from_handle (cs_handle);
  cct = (ct_connection_t *) session_get_transport (cs);
  svm_fifo_dequeue_drop (cct->client_rx_fifo, size);
  transport_app_rx_evt (TRANSPORT_PROTO_CT, cs->connection_index, cs->thread_index);
  tries = 0;
  while (!ct_hc_srv_tx && ++tries < 10)
    ct_sp_run (vm);
  SESSION_TEST ((ct_hc_srv_tx == 1), "server should be told of the freed space: %u", ct_hc_srv_tx);

  /* The server writes its last data and shuts down right after. The client must be told of the
   * data before the shutdown */
  ss = session_get_from_handle (ss_handle);
  SESSION_TEST ((svm_fifo_enqueue (ss->tx_fifo, sizeof (req), req) == sizeof (req)),
		"server's last data written");
  if (svm_fifo_set_event (ss->tx_fifo))
    session_program_tx_io_evt (ss_handle, SESSION_IO_EVT_TX);
  ct_sp_closed_sh = SESSION_INVALID_HANDLE;
  shutdown.handle = ss_handle;
  shutdown.app_index = server_index;
  rv = vnet_shutdown_session (&shutdown);
  SESSION_TEST (!rv, "server shut down: %d", rv);
  tries = 0;
  while (ct_sp_closed_sh != cs_handle && ++tries < 100)
    ct_sp_run (vm);
  cs = session_get_from_handle (cs_handle);
  SESSION_TEST (ct_sp_closed_sh == cs_handle &&
		  cs->session_state == SESSION_STATE_TRANSPORT_CLOSING,
		"client should be told of the shutdown: state %u", cs->session_state);
  SESSION_TEST ((ct_hc_cli_rx_at_close == 2),
		"client should be told of the server's last data before the shutdown: %u",
		ct_hc_cli_rx_at_close);

  ct_accept_error_detach (server_index, client_index);
  return 0;
}

static volatile int session_test_ctr_connected;
static volatile session_error_t session_test_ctr_err;
static vnet_connect_args_t session_test_ctr_connect;

static int
session_test_ctr_connected_cb (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  session_test_ctr_err = err;
  session_test_ctr_connected = 1;
  return 0;
}

/* Connects must run on the connects thread */
static void
session_test_ctr_connect_rpc (void *arg)
{
  int rv = vnet_connect (&session_test_ctr_connect);
  if (rv)
    {
      session_test_ctr_err = rv;
      session_test_ctr_connected = 1;
    }
}

static int
session_test_ctr_connect_and_wait (vlib_main_t *vm)
{
  u32 i;

  session_test_ctr_connected = 0;
  session_test_ctr_err = SESSION_E_NONE;
  session_send_rpc_evt_to_thread (transport_cl_thread (), session_test_ctr_connect_rpc, 0);
  for (i = 0; i < 100 && !session_test_ctr_connected; i++)
    {
      vlib_worker_thread_barrier_release (vm);
      vlib_process_suspend (vm, 10e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  return session_test_ctr_connected ? session_test_ctr_err : SESSION_E_UNKNOWN;
}

/*
 * Cut-through segment lookups count memory cached by every thread's slice as free, but threads
 * can only use their own. An accept that can't allocate in the segment it finds gets a new one
 */
static int
session_test_ct_alloc_retry (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = { 0 };
  u32 server_index, client_index, sm_index = ~0, n_ct_segs = 0;
  fifo_segment_t *fs, *ct_fs = 0;
  svm_fifo_t **fifos __clib_vec_auto_free = 0, *f, **fp;
  app_worker_t *server_wrk;
  segment_manager_t *sm;
  uword key, val;
  int rv;

  if (!vlib_num_workers ())
    {
      vlib_cli_output (vm, "ct alloc retry test needs a vpp worker");
      return 1;
    }

  cbs.session_connected_callback = session_test_ctr_connected_cb;
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  options[APP_OPTIONS_RX_FIFO_SIZE] = 4 << 20;
  options[APP_OPTIONS_TX_FIFO_SIZE] = 4 << 20;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ctr_server") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "server attached: %d", rv);
  server_index = attach.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1235);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t listen = { .sep_ext = sep, .app_index = server_index };
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "server listening: %d", rv);
  server_wrk = application_get_default_worker (application_get (server_index));
  hash_foreach (key, val, server_wrk->listeners_table, ({ sm_index = val; }));

  options[APP_OPTIONS_RX_FIFO_SIZE] = 0;
  options[APP_OPTIONS_TX_FIFO_SIZE] = 0;
  attach.name = format (0, "session_test_ctr_client");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "client attached: %d", rv);
  client_index = attach.app_index;

  session_test_ctr_connect = (vnet_connect_args_t) { .sep_ext = sep, .app_index = client_index };
  rv = session_test_ctr_connect_and_wait (vm);
  SESSION_TEST (!rv, "first connect: %U", format_session_error, rv);

  /* Main allocates the rest of the cut-through segment and frees it, so its free memory is cached
   * by main's slice, which the workers that accept can't use */
  sm = segment_manager_get (sm_index);
  pool_foreach (fs, sm->segments)
    if (fifo_segment_flags (fs) & FIFO_SEGMENT_F_CUSTOM_USE)
      ct_fs = fs;
  SESSION_TEST (ct_fs != 0, "cut-through segment added");
  while ((f = fifo_segment_alloc_fifo_w_slice (ct_fs, 0, 4 << 20, FIFO_SEGMENT_RX_FIFO)))
    {
      /* Provision chunks of lazy fifos, so main's slice caches them */
      svm_fifo_provision_chunks (f, 0, 0, 4 << 20);
      vec_add1 (fifos, f);
    }
  SESSION_TEST (vec_len (fifos) > 0, "segment filled from main's slice: %u", vec_len (fifos));
  vec_foreach (fp, fifos)
    fifo_segment_free_fifo (ct_fs, *fp);

  /* The lookup finds the segment, its accept can't allocate there and gets a new segment */
  rv = session_test_ctr_connect_and_wait (vm);
  SESSION_TEST (!rv, "second connect: %U", format_session_error, rv);
  sm = segment_manager_get (sm_index);
  pool_foreach (fs, sm->segments)
    if (fifo_segment_flags (fs) & FIFO_SEGMENT_F_CUSTOM_USE)
      n_ct_segs++;
  SESSION_TEST (n_ct_segs == 2, "second connect got a new segment: %u", n_ct_segs);

  ct_accept_error_detach (server_index, client_index);
  return 0;
}

static u32 ct_refuse_server_index, ct_refuse_client_index;
static session_handle_t ct_refuse_server_sh, ct_refuse_client_sh;
static volatile session_state_t ct_refuse_state;
static volatile int ct_refuse_connected;
static u32 ct_refuse_ct_index;
static u8 ct_refuse_shutdown;

static void
ct_refuse_noop_rpc (void *arg)
{
}

static void
ct_refuse_close_rpc (void *arg)
{
  vnet_shutdown_args_t sa = { .handle = ct_refuse_server_sh, .app_index = ct_refuse_server_index };
  vnet_disconnect_args_t da = { .handle = ct_refuse_server_sh,
				.app_index = ct_refuse_server_index };

  if (ct_refuse_shutdown)
    vnet_shutdown_session (&sa);
  else
    vnet_disconnect_session (&da);
}

static void
ct_refuse_add_rpc (app_worker_t *app_wrk, void *fp)
{
  session_event_t evt = { .event_type = SESSION_CTRL_EVT_RPC, .rpc_args = { fp, 0 } };
  app_worker_add_event_custom (app_wrk, vlib_get_thread_index (), &evt);
}

static int
ct_refuse_accept_cb (session_t *s)
{
  app_worker_t *client_wrk;
  int i;

  placeholder_session_accept_callback (s);
  ct_refuse_server_sh = session_handle (s);

  /* Server closes, or shuts down, right after it accepts. The client has other work queued, so it
   * gets to the connect only after the close reached its session */
  ct_refuse_add_rpc (app_worker_get (s->app_wrk_index), ct_refuse_close_rpc);
  client_wrk = application_get_default_worker (application_get (ct_refuse_client_index));
  for (i = 0; i < 8; i++)
    ct_refuse_add_rpc (client_wrk, ct_refuse_noop_rpc);
  return 0;
}

static int
ct_refuse_connected_cb (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  ct_refuse_connected = 1;
  if (!s)
    return 0;
  ct_refuse_state = s->session_state;
  ct_refuse_client_sh = session_handle (s);
  ct_refuse_ct_index = s->connection_index;
  return -1;
}

/* Server that only shut down its session is reset when the client goes away */
static void
ct_refuse_reset_cb (session_t *s)
{
  vnet_disconnect_args_t a = { .handle = session_handle (s),
			       .app_index = app_worker_get (s->app_wrk_index)->app_index };
  vnet_disconnect_session (&a);
}

/*
 * A client that refuses a cut-through connect after the server closed, or shut down, detaches from
 * a session whose transport is closing. The transport's cleanup must not need the session
 */
static int
session_test_ct_refuse_closed (vlib_main_t *vm, unformat_input_t *input)
{
  u32 max_app_events = session_main.max_app_events, tries;
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  session_cb_vft_t cbs = placeholder_session_cbs;
  u64 options[APP_OPTIONS_N_OPTIONS] = {};
  int rv;

  /* The test relies on main handling the sessions' events */
  if (vlib_num_workers ())
    {
      vlib_cli_output (vm, "ct refuse closed test needs no workers, skipping");
      return 0;
    }

  cbs.session_accept_callback = ct_refuse_accept_cb;
  cbs.session_connected_callback = ct_refuse_connected_cb;
  cbs.session_reset_callback = ct_refuse_reset_cb;

  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach = { .api_client_index = ~0,
				    .options = options,
				    .session_cb_vft = &cbs,
				    .name = format (0, "session_test_ct_refuse_server") };
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "server attached: %U", format_session_error, rv);
  ct_refuse_server_index = attach.app_index;

  sep.is_ip4 = 1;
  sep.ip.ip4.as_u32 = clib_host_to_net_u32 (0x7f000001);
  sep.port = clib_host_to_net_u16 (1237);
  sep.transport_proto = TRANSPORT_PROTO_TCP;
  vnet_listen_args_t listen = { .sep_ext = sep, .app_index = ct_refuse_server_index };
  rv = vnet_listen (&listen);
  SESSION_TEST (!rv, "server listening: %U", format_session_error, rv);

  attach.name = format (0, "session_test_ct_refuse_client");
  rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  SESSION_TEST (!rv, "client attached: %U", format_session_error, rv);
  ct_refuse_client_index = attach.app_index;

  for (ct_refuse_shutdown = 0; ct_refuse_shutdown < 2; ct_refuse_shutdown++)
    {
      session_test_reset_placeholder_state ();
      ct_refuse_connected = 0;
      ct_refuse_state = SESSION_STATE_CREATED;
      ct_refuse_client_sh = SESSION_INVALID_HANDLE;

      /* One event per app per dispatch, so the close gets ahead of the client's connect */
      session_main.max_app_events = 1;
      vnet_connect_args_t connect = { .sep_ext = sep, .app_index = ct_refuse_client_index };
      rv = vnet_connect (&connect);
      SESSION_TEST (!rv, "connect started: %U", format_session_error, rv);

      tries = 0;
      while (++tries < 100 && (!ct_refuse_connected || accepted_session_index != ~0 ||
			       session_get_from_handle_if_valid (ct_refuse_client_sh)))
	{
	  vlib_worker_thread_barrier_release (vm);
	  vlib_process_suspend (vm, 10e-3);
	  vlib_worker_thread_barrier_sync (vm);
	}
      session_main.max_app_events = max_app_events;

      SESSION_TEST (ct_refuse_connected, "client got connect reply");
      SESSION_TEST ((ct_refuse_state >= SESSION_STATE_TRANSPORT_CLOSING),
		    "client got the connect after the server %s: state %u",
		    ct_refuse_shutdown ? "shut down" : "closed", ct_refuse_state);
      SESSION_TEST ((accepted_session_index == ~0 && !app_session_error),
		    "server session cleaned up");
      SESSION_TEST (!session_get_from_handle_if_valid (ct_refuse_client_sh),
		    "client session cleaned up");
      SESSION_TEST (!transport_get_connection (TRANSPORT_PROTO_CT, ct_refuse_ct_index, 0),
		    "client ct connection freed");
    }

  ct_accept_error_detach (ct_refuse_server_index, ct_refuse_client_index);
  return 0;
}

static clib_error_t *
session_test (vlib_main_t * vm,
	      unformat_input_t * input, vlib_cli_command_t * cmd_arg)
{
  int res = 0;

  session_test_enable_rule_table_engine (vm);

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "basic"))
	res = session_test_basic (vm, input);
      else if (unformat (input, "app-name"))
	res = session_test_app_name (vm, input);
      else if (unformat (input, "namespace"))
	res = session_test_namespace (vm, input);
      else if (unformat (input, "rules-table"))
	res = session_test_rule_table (vm, input);
      else if (unformat (input, "rules"))
	res = session_test_rules (vm, input);
      else if (unformat (input, "proxy"))
	res = session_test_proxy (vm, input);
      else if (unformat (input, "endpt-cfg"))
	res = session_test_endpoint_cfg (vm, input);
      else if (unformat (input, "cl-listen-no-fifos"))
	res = session_test_cl_listen_no_fifos (vm, input);
      else if (unformat (input, "mq-speed"))
	res = session_test_mq_speed (vm, input);
      else if (unformat (input, "mq-basic"))
	res = session_test_mq_basic (vm, input);
      else if (unformat (input, "enable-disable"))
	res = session_test_enable_disable (vm, input);
      else if (unformat (input, "sdl"))
	res = session_test_sdl (vm, input);
      else if (unformat (input, "ext-cfg"))
	res = session_test_ext_cfg (vm, input);
      else if (unformat (input, "app-crypto"))
	res = session_test_app_crypto (vm, input);
      else if (unformat (input, "rx-chain"))
	res = session_test_rx_chain (vm, input);
      else if (unformat (input, "pacer"))
	res = session_test_pacer (vm, input);
      else if (unformat (input, "reconn-while-closed"))
	res = session_test_reconn_while_closed (vm, input);
      else if (unformat (input, "port-exhaust"))
	res = session_test_port_exhaust (vm, input);
      else if (unformat (input, "zero-len-dgram"))
	res = session_test_zero_len_dgram (vm, input);
      else if (unformat (input, "cl-close-drain"))
	res = session_test_cl_close_drain (vm, input);
      else if (unformat (input, "ct-accept-error"))
	res = session_test_ct_accept_error (vm, input);
      else if (unformat (input, "ct-deq-ntf"))
	res = session_test_ct_deq_ntf (vm, input);
      else if (unformat (input, "ct-self-connect"))
	res = session_test_ct_self_connect (vm, input);
      else if (unformat (input, "segment-handles"))
	res = session_test_segment_handles (vm, input);
      else if (unformat (input, "segment-add-order"))
	res = session_test_segment_add_order (vm, input);
      else if (unformat (input, "flush-detach"))
	res = session_test_flush_detach (vm, input);
      else if (unformat (input, "force-detach-reuse"))
	res = session_test_force_detach_reuse (vm, input);
      else if (unformat (input, "segment-adds-mq-full"))
	res = session_test_segment_adds_mq_full (vm, input);
      else if (unformat (input, "listener-worker-update"))
	res = session_test_listener_worker_update (vm, input);
      else if (unformat (input, "mq-congested"))
	res = session_test_mq_congested (vm, input);
      else if (unformat (input, "ct-alloc-retry"))
	res = session_test_ct_alloc_retry (vm, input);
      else if (unformat (input, "ct-stale-peer"))
	res = session_test_ct_stale_peer (vm, input);
      else if (unformat (input, "ct-half-close"))
	res = session_test_ct_half_close (vm, input);
      else if (unformat (input, "ct-refuse-closed"))
	res = session_test_ct_refuse_closed (vm, input);
      else if (unformat (input, "detached-sms"))
	res = session_test_detached_sms (vm, input);
      else if (unformat (input, "wrk-free-evts"))
	res = session_test_wrk_free_evts (vm, input);
      else if (unformat (input, "drain-ho-cleanup"))
	res = session_test_drain_ho_cleanup (vm, input);
      else if (unformat (input, "ct-connect-detach"))
	res = session_test_ct_connect_detach (vm, input);
      else if (unformat (input, "ho-transport-cleanup"))
	res = session_test_ho_transport_cleanup (vm, input);
      else if (unformat (input, "ct-accept-detach"))
	res = session_test_ct_accept_detach (vm, input);
      else if (unformat (input, "ct-transport-listener"))
	res = session_test_ct_transport_listener (vm, input);
      else if (unformat (input, "stopped-listener-accepts"))
	res = session_test_stopped_listener_accepts (vm, input);
      else if (unformat (input, "stopped-listener-accept-reply"))
	res = session_test_stopped_listener_accept_reply (vm, input);
      else if (unformat (input, "ho-delete-rpc"))
	res = session_test_ho_delete_rpc (vm, input);
      else if (unformat (input, "ho-migrating-cleanup"))
	res = session_test_ho_migrating_cleanup (vm, input);
      else if (unformat (input, "worker-update"))
	res = session_test_worker_update (vm, input);
      else if (unformat (input, "evt-collector-cfg"))
	res = session_test_evt_collector_cfg (vm, input);
      else if (unformat (input, "all"))
	{
	  if ((res = session_test_basic (vm, input)))
	    goto done;
	  if ((res = session_test_app_name (vm, input)))
	    goto done;
	  if ((res = session_test_namespace (vm, input)))
	    goto done;
	  if ((res = session_test_rule_table (vm, input)))
	    goto done;
	  if ((res = session_test_rules (vm, input)))
	    goto done;
	  if ((res = session_test_proxy (vm, input)))
	    goto done;
	  if ((res = session_test_endpoint_cfg (vm, input)))
	    goto done;
	  if ((res = session_test_cl_listen_no_fifos (vm, input)))
	    goto done;
	  if ((res = session_test_mq_speed (vm, input)))
	    goto done;
	  if ((res = session_test_mq_basic (vm, input)))
	    goto done;
	  if ((res = session_test_sdl (vm, input)))
	    goto done;
	  if ((res = session_test_ext_cfg (vm, input)))
	    goto done;
	  if ((res = session_test_app_crypto (vm, input)))
	    goto done;
	  if ((res = session_test_rx_chain (vm, input)))
	    goto done;
	  if ((res = session_test_pacer (vm, input)))
	    goto done;
	  if ((res = session_test_zero_len_dgram (vm, input)))
	    goto done;
	  if ((res = session_test_cl_close_drain (vm, input)))
	    goto done;
	  if ((res = session_test_ct_accept_error (vm, input)))
	    goto done;
	  if ((res = session_test_ct_deq_ntf (vm, input)))
	    goto done;
	  if ((res = session_test_ct_stale_peer (vm, input)))
	    goto done;
	  if ((res = session_test_ct_half_close (vm, input)))
	    goto done;
	  if ((res = session_test_ct_self_connect (vm, input)))
	    goto done;
	  if ((res = session_test_ct_refuse_closed (vm, input)))
	    goto done;
	  if ((res = session_test_ct_connect_detach (vm, input)))
	    goto done;
	  if ((res = session_test_ho_transport_cleanup (vm, input)))
	    goto done;
	  if ((res = session_test_ct_accept_detach (vm, input)))
	    goto done;
	  if ((res = session_test_ct_transport_listener (vm, input)))
	    goto done;
	  if ((res = session_test_stopped_listener_accepts (vm, input)))
	    goto done;
	  if ((res = session_test_stopped_listener_accept_reply (vm, input)))
	    goto done;
	  if ((res = session_test_ho_delete_rpc (vm, input)))
	    goto done;
	  if ((res = session_test_ho_migrating_cleanup (vm, input)))
	    goto done;
	  if ((res = session_test_segment_handles (vm, input)))
	    goto done;
	  if ((res = session_test_segment_adds_mq_full (vm, input)))
	    goto done;
	  if ((res = session_test_flush_detach (vm, input)))
	    goto done;
	  if ((res = session_test_force_detach_reuse (vm, input)))
	    goto done;
	  if ((res = session_test_worker_update (vm, input)))
	    goto done;
	  if ((res = session_test_evt_collector_cfg (vm, input)))
	    goto done;
	  if ((res = session_test_enable_disable (vm, input)))
	    goto done;
	}
      else
	break;
    }

done:
  if (res)
    return clib_error_return (0, "Session unit test failed");

  vlib_cli_output (vm, "SUCCESS");
  return 0;
}

VLIB_CLI_COMMAND (session_test_command, static) = {
  .path = "test session",
  .short_help = "internal session unit tests",
  .function = session_test,
};
