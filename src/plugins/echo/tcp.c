/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <echo/echo.h>

VLIB_REGISTER_LOG_CLASS (tcp_echo_log, static) = {
  .class_name = "echo",
  .subclass_name = "tcp",
};

#define log_debug(f, ...) vlib_log_debug (tcp_echo_log.class, f, ##__VA_ARGS__)
#define log_info(f, ...)  vlib_log_info (tcp_echo_log.class, f, ##__VA_ARGS__)

tcp_echo_main_t tcp_echo_main = {
  .app_index = APP_INVALID_INDEX,
  .listener_handle = SESSION_INVALID_HANDLE,
};

static void
tcp_echo_disconnect (session_t *s)
{
  vnet_disconnect_args_t a = {
    .handle = session_handle (s),
    .app_index = tcp_echo_main.app_index,
  };

  vnet_disconnect_session (&a);
}

static int
tcp_echo_rx_callback (session_t *s)
{
  svm_fifo_t *rx = s->rx_fifo, *tx = s->tx_fifo;
  svm_fifo_seg_t segs[16];
  u32 n_segs = ARRAY_LEN (segs), n_free = svm_fifo_max_enqueue_prod (tx);
  int n = 0;

  if (n_free)
    n = svm_fifo_segments (rx, 0, segs, &n_segs, n_free);

  if (n > 0)
    {
      n = svm_fifo_enqueue_segments (tx, segs, n_segs, 0 /* allow_partial */);
      if (n > 0)
	{
	  svm_fifo_dequeue_drop (rx, n);
	  if (svm_fifo_set_event (tx))
	    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);

	  if (svm_fifo_needs_deq_ntf (rx, n))
	    {
	      svm_fifo_clear_deq_ntf (rx);
	      session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX);
	    }
	}
    }

  /* resume when the peer has read some of the echoed data */
  if (!svm_fifo_is_empty_cons (rx))
    svm_fifo_add_want_deq_ntf (tx, SVM_FIFO_WANT_DEQ_NOTIF);
  else if (s->session_state >= SESSION_STATE_TRANSPORT_CLOSING)
    tcp_echo_disconnect (s);

  return 0;
}

static int
tcp_echo_tx_callback (session_t *s)
{
  svm_fifo_clear_deq_ntf (s->tx_fifo);
  return tcp_echo_rx_callback (s);
}

static int
tcp_echo_accept_callback (session_t *s)
{
  transport_connection_t *tc = session_get_transport (s);

  log_debug ("[%u:%u] accepted from %U:%u", s->thread_index, s->session_index, format_ip46_address,
	     &tc->rmt_ip, IP46_TYPE_ANY, clib_net_to_host_u16 (tc->rmt_port));
  s->session_state = SESSION_STATE_READY;
  return 0;
}

static int
tcp_echo_connected_callback (__clib_unused u32 app_index, __clib_unused u32 api_context,
			     __clib_unused session_t *s, __clib_unused session_error_t err)
{
  return -1;
}

/* echo what is still buffered, the session is closed once it is sent */
static void
tcp_echo_disconnect_callback (session_t *s)
{
  log_debug ("[%u:%u] closed by peer", s->thread_index, s->session_index);
  tcp_echo_rx_callback (s);
}

static void
tcp_echo_reset_callback (session_t *s)
{
  log_debug ("[%u:%u] reset by peer", s->thread_index, s->session_index);
  tcp_echo_disconnect (s);
}

static void
tcp_echo_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  /* the transport can go away while the echo waits for tx space */
  if (ntf == SESSION_CLEANUP_TRANSPORT && !(s->flags & SESSION_F_APP_CLOSED))
    {
      log_debug ("[%u:%u] transport cleaned up", s->thread_index, s->session_index);
      tcp_echo_disconnect (s);
    }
}

static int
tcp_echo_segment_callback (__clib_unused u32 client_index, __clib_unused u64 segment_handle)
{
  return 0;
}

static session_cb_vft_t tcp_echo_cb_vft = {
  .session_accept_callback = tcp_echo_accept_callback,
  .session_disconnect_callback = tcp_echo_disconnect_callback,
  .session_connected_callback = tcp_echo_connected_callback,
  .add_segment_callback = tcp_echo_segment_callback,
  .del_segment_callback = tcp_echo_segment_callback,
  .builtin_app_rx_callback = tcp_echo_rx_callback,
  .builtin_app_tx_callback = tcp_echo_tx_callback,
  .session_reset_callback = tcp_echo_reset_callback,
  .session_cleanup_callback = tcp_echo_cleanup_callback,
};

static clib_error_t *
tcp_echo_attach (u32 fifo_size)
{
  tcp_echo_main_t *tem = &tcp_echo_main;
  u64 options[APP_OPTIONS_N_OPTIONS] = {
    [APP_OPTIONS_SEGMENT_SIZE] = 128 << 20,
    [APP_OPTIONS_ADD_SEGMENT_SIZE] = 128 << 20,
    [APP_OPTIONS_RX_FIFO_SIZE] = fifo_size,
    [APP_OPTIONS_TX_FIFO_SIZE] = fifo_size,
    [APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN,
  };
  vnet_app_attach_args_t a = {
    .api_client_index = ~0,
    .name = format (0, "tcp-echo"),
    .session_cb_vft = &tcp_echo_cb_vft,
    .options = options,
  };
  int rv;

  rv = vnet_application_attach (&a);
  vec_free (a.name);
  if (rv)
    return clib_error_return (0, "attach failed: %U", format_session_error, rv);

  tem->app_index = a.app_index;
  tem->fifo_size = fifo_size;
  return 0;
}

static void
tcp_echo_detach (void)
{
  tcp_echo_main_t *tem = &tcp_echo_main;
  vnet_app_detach_args_t a = {
    .app_index = tem->app_index,
    .api_client_index = ~0,
  };

  vnet_application_detach (&a);
  tem->app_index = APP_INVALID_INDEX;
}

static clib_error_t *
tcp_echo_listen (u16 port)
{
  tcp_echo_main_t *tem = &tcp_echo_main;
  vnet_listen_args_t a = {
    .sep_ext = SESSION_ENDPOINT_CFG_NULL,
    .app_index = tem->app_index,
  };
  int rv;

  a.sep_ext.is_ip4 = 1;
  a.sep_ext.transport_proto = TRANSPORT_PROTO_TCP;
  a.sep_ext.port = clib_host_to_net_u16 (port);

  rv = vnet_listen (&a);
  if (rv)
    return clib_error_return (0, "listen on port %u failed: %U", port, format_session_error, rv);

  tem->listener_handle = a.handle;
  tem->port = port;
  return 0;
}

static void
tcp_echo_unlisten (session_handle_t handle)
{
  vnet_unlisten_args_t a = {
    .handle = handle,
    .app_index = tcp_echo_main.app_index,
  };

  vnet_unlisten (&a);
}

void
tcp_echo_disable (void)
{
  tcp_echo_main_t *tem = &tcp_echo_main;

  if (!tem->enabled)
    return;

  tcp_echo_unlisten (tem->listener_handle);
  tcp_echo_detach ();
  tem->listener_handle = SESSION_INVALID_HANDLE;
  tem->enabled = 0;
  log_info ("stopped listening on port %u", tem->port);
}

clib_error_t *
tcp_echo_enable (vlib_main_t *vm, u16 port, u32 fifo_size)
{
  tcp_echo_main_t *tem = &tcp_echo_main;
  session_enable_disable_args_t sa = {
    .is_en = 1,
    .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
  };
  session_handle_t old_handle = tem->listener_handle;
  clib_error_t *err;

  if (tem->enabled && tem->fifo_size == fifo_size)
    {
      if (tem->port == port)
	return 0;

      /* keep the old listener when the new port cannot be used */
      err = tcp_echo_listen (port);
      if (err)
	return err;

      tcp_echo_unlisten (old_handle);
      log_info ("listening on port %u", port);
      return 0;
    }

  /* the fifo size is an attach option, so a new size needs a new app */
  tcp_echo_disable ();

  err = vnet_session_enable_disable (vm, &sa);
  if (err)
    return err;

  err = tcp_echo_attach (fifo_size);
  if (err)
    return err;

  err = tcp_echo_listen (port);
  if (err)
    {
      tcp_echo_detach ();
      return err;
    }

  tem->enabled = 1;
  log_info ("listening on port %u, fifo-size %U", port, format_memory_size, (uword) fifo_size);
  return 0;
}
