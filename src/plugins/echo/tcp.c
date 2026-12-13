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

static transport_ao_info_t
tcp_echo_ao_info (session_t *s)
{
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_AO_INFO };

  if (session_transport_attribute (s, 1 /* is_get */, &attr))
    return (transport_ao_info_t) {};
  return attr.ao_info;
}

static u8 *
format_tcp_echo_ao (u8 *s, va_list *args)
{
  transport_ao_info_t *info = va_arg (*args, transport_ao_info_t *);

  if (!info->is_enabled)
    return format (s, "without TCP-AO");
  return format (s, "TCP-AO send-id %u rnext-id %u good %u bad-mac %u no-key %u missing %u",
		 info->current_send_id, info->rnext_id, info->n_good, info->n_bad, info->n_no_key,
		 info->n_missing);
}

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
  transport_ao_info_t info = tcp_echo_ao_info (s);

  log_debug ("[%u:%u] accepted from %U:%u, %U", s->thread_index, s->session_index,
	     format_ip46_address, &tc->rmt_ip, IP46_TYPE_ANY, clib_net_to_host_u16 (tc->rmt_port),
	     format_tcp_echo_ao, &info);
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
  transport_ao_info_t info = tcp_echo_ao_info (s);

  log_debug ("[%u:%u] closed by peer, %U", s->thread_index, s->session_index, format_tcp_echo_ao,
	     &info);
  tcp_echo_rx_callback (s);
}

static void
tcp_echo_reset_callback (session_t *s)
{
  transport_ao_info_t info = tcp_echo_ao_info (s);

  log_debug ("[%u:%u] reset by peer, %U", s->thread_index, s->session_index, format_tcp_echo_ao,
	     &info);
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
  u32 n_keys = vec_len (tem->ao_keys), *indices = 0, *i;
  int rv = 0;

  a.sep_ext.is_ip4 = 1;
  a.sep_ext.transport_proto = TRANSPORT_PROTO_TCP;
  a.sep_ext.port = clib_host_to_net_u16 (port);

  /* TCP copies the keys from the app crypto of the app, by their indices */
  for (u32 k = 0; k < n_keys; k++)
    {
      u32 index;

      rv = app_crypto_add_tcp_ao_key (tem->app_index, tem->ao_keys + k, &index);
      if (rv)
	break;
      vec_add1 (indices, index);
    }

  if (rv == 0 && n_keys)
    {
      u32 len = n_keys * sizeof (indices[0]);
      transport_endpt_ext_cfg_t *ext_cfg;

      /* the chunk is larger than the configs it holds */
      session_endpoint_init_ext_cfgs (&a.sep_ext, len + TRANSPORT_ENDPT_EXT_CFG_HEADER_SIZE + 1);
      ext_cfg = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_TCP_AO, len);
      clib_memcpy (ext_cfg->data, indices, len);
    }

  if (rv == 0)
    rv = vnet_listen (&a);
  session_endpoint_free_ext_cfgs (&a.sep_ext);
  vec_foreach (i, indices)
    app_crypto_del_tcp_ao_key (tem->app_index, *i);
  vec_free (indices);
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

static void
tcp_echo_ao_keys_free (void)
{
  tcp_echo_main_t *tem = &tcp_echo_main;

  vec_zero (tem->ao_keys);
  vec_free (tem->ao_keys);
}

clib_error_t *
tcp_echo_ao_key_init (transport_ao_key_t *key, ip_prefix_t *peer, u8 send_id, u8 recv_id,
		      transport_ao_alg_t alg, u8 *secret, u8 exclude_options)
{
  if (vec_len (secret) == 0 || vec_len (secret) > TRANSPORT_AO_MAX_KEY_LEN)
    return clib_error_return (0, "the TCP-AO secret has to have 1 to %u bytes",
			      TRANSPORT_AO_MAX_KEY_LEN);

  *key = (transport_ao_key_t) {
    .send_id = send_id,
    .recv_id = recv_id,
    .alg = alg,
    .flags = exclude_options ? TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS : 0,
    .key_len = vec_len (secret),
  };
  clib_memcpy (key->key, secret, key->key_len);

  if (peer)
    {
      key->peer_len = peer->len;
      key->is_ip4 = ip_prefix_version (peer) == AF_IP4;
      ip_address_to_46 (&peer->addr, &key->peer);
    }
  return 0;
}

/* 1 if the keys are the ones the listener has */
static int
tcp_echo_ao_keys_equal (transport_ao_key_t *ao_keys)
{
  tcp_echo_main_t *tem = &tcp_echo_main;

  return vec_len (ao_keys) == vec_len (tem->ao_keys) &&
	 (vec_len (ao_keys) == 0 ||
	  memcmp (ao_keys, tem->ao_keys, vec_len (ao_keys) * sizeof (ao_keys[0])) == 0);
}

void
tcp_echo_disable (void)
{
  tcp_echo_main_t *tem = &tcp_echo_main;

  if (!tem->enabled)
    return;

  tcp_echo_unlisten (tem->listener_handle);
  tcp_echo_detach ();
  tcp_echo_ao_keys_free ();
  tem->listener_handle = SESSION_INVALID_HANDLE;
  tem->enabled = 0;
  log_info ("stopped listening on port %u", tem->port);
}

clib_error_t *
tcp_echo_enable (vlib_main_t *vm, u16 port, u32 fifo_size, transport_ao_key_t *ao_keys)
{
  tcp_echo_main_t *tem = &tcp_echo_main;
  session_enable_disable_args_t sa = {
    .is_en = 1,
    .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
  };
  session_handle_t old_handle = tem->listener_handle;
  transport_ao_key_t *key;
  clib_error_t *err;

  if (tem->enabled && tem->fifo_size == fifo_size && tcp_echo_ao_keys_equal (ao_keys))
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

  /* the fifo size is an attach option, so a new size needs a new app, and
     the keys are those of the listener */
  tcp_echo_disable ();

  err = vnet_session_enable_disable (vm, &sa);
  if (err)
    return err;

  err = tcp_echo_attach (fifo_size);
  if (err)
    return err;

  tem->ao_keys = vec_dup (ao_keys);
  err = tcp_echo_listen (port);
  if (err)
    {
      tcp_echo_ao_keys_free ();
      tcp_echo_detach ();
      return err;
    }

  tem->enabled = 1;
  log_info ("listening on port %u, fifo-size %U", port, format_memory_size, (uword) fifo_size);
  vec_foreach (key, tem->ao_keys)
    log_info ("TCP-AO key for %U/%u send-id %u recv-id %u %s%s", format_ip46_address, &key->peer,
	      key->is_ip4 ? IP46_TYPE_IP4 : IP46_TYPE_IP6, key->peer_len, key->send_id,
	      key->recv_id,
	      key->alg == TRANSPORT_AO_ALG_HMAC_SHA1_96 ? "hmac-sha-1-96" : "aes-128-cmac-96",
	      key->flags & TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS ? " exclude-options" : "");
  return 0;
}
