/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The TCP sessions of BGP. Their callbacks run on the threads of the
 * sessions and only pass events to the process of the main thread, which
 * reads and writes the fifos until it asks the thread of a session to close
 * it. */

#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/tcp/tcp_types.h>
#include <bgp/bgp.h>

static void
bgp_session_evt_add (bgp_session_evt_t *e)
{
  vec_add1 (bgp_main.session_events, *e);
  bgp_kick ();
}

/* the events which create or delete a connection go through the RPCs of the
   main thread, which do not get lost when a queue is full */
static void
bgp_session_evt_post (bgp_session_evt_t *e)
{
  if (vlib_get_thread_index () == 0)
    bgp_session_evt_add (e);
  else
    vlib_rpc_call_main_thread (bgp_session_evt_add, (u8 *) e, sizeof (*e));
}

static void
bgp_session_io_rpc (void *arg, u32 is_tx)
{
  bgp_main_t *bm = &bgp_main;
  uword *p = hash_get (bm->conn_by_handle, pointer_to_uword (arg));
  bgp_conn_t *c;

  /* the connection is gone, or the main thread does not know it yet and
     reads it when it does */
  if (p == 0)
    return;

  c = bgp_conn_get (p[0]);
  if (is_tx)
    {
      if (!c->in_tx_queue)
	vec_add1 (bm->tx_queue, p[0]);
      c->in_tx_queue = 1;
    }
  else
    {
      if (!c->in_rx_queue)
	vec_add1 (bm->rx_queue, p[0]);
      c->in_rx_queue = 1;
    }

  bgp_kick ();
}

static void
bgp_session_rx_rpc (void *arg)
{
  bgp_session_io_rpc (arg, 0);
}

static void
bgp_session_tx_rpc (void *arg)
{
  bgp_session_io_rpc (arg, 1);
}

static int
bgp_session_rx_callback (session_t *s)
{
  session_send_rpc_evt_to_thread (0, bgp_session_rx_rpc, uword_to_pointer (s->handle, void *));
  return 0;
}

static int
bgp_session_tx_callback (session_t *s)
{
  session_send_rpc_evt_to_thread (0, bgp_session_tx_rpc, uword_to_pointer (s->handle, void *));
  return 0;
}

static int
bgp_session_accept_callback (session_t *s)
{
  transport_connection_t *tc = session_get_transport (s);
  bgp_session_evt_t e = {
    .type = BGP_SESSION_EVT_ACCEPTED,
    .sh = session_handle (s),
    .rx_fifo = s->rx_fifo,
    .tx_fifo = s->tx_fifo,
    .rmt_ip = tc->rmt_ip,
    .lcl_ip = tc->lcl_ip,
    .is_ip4 = tc->is_ip4,
    .fib_index = tc->fib_index,
    /* the interface the SYN came in on, BGP runs over TCP only */
    .sw_if_index = tcp_get_connection_from_transport (tc)->sw_if_index,
  };

  s->session_state = SESSION_STATE_READY;
  bgp_session_evt_post (&e);
  return 0;
}

static int
bgp_session_connected_callback (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  bgp_session_evt_t e = {
    .type = BGP_SESSION_EVT_CONNECT_FAILED,
    .connect_id = api_context,
  };

  if (err == 0 && s)
    {
      transport_connection_t *tc = session_get_transport (s);

      s->session_state = SESSION_STATE_READY;
      e.lcl_ip = tc->lcl_ip;
      e.type = BGP_SESSION_EVT_CONNECTED;
      e.sh = session_handle (s);
      e.rx_fifo = s->rx_fifo;
      e.tx_fifo = s->tx_fifo;
    }

  bgp_session_evt_post (&e);
  return 0;
}

static void
bgp_session_closed (session_t *s)
{
  bgp_session_evt_t e = {
    .type = BGP_SESSION_EVT_CLOSED,
    .sh = session_handle (s),
  };

  bgp_session_evt_post (&e);
}

static void
bgp_session_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  /* the transport can go away without a disconnect or a reset */
  if (ntf == SESSION_CLEANUP_TRANSPORT && !(s->flags & SESSION_F_APP_CLOSED))
    bgp_session_closed (s);
}

static int
bgp_session_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static session_cb_vft_t bgp_session_cb_vft = {
  .session_accept_callback = bgp_session_accept_callback,
  .session_disconnect_callback = bgp_session_closed,
  .session_connected_callback = bgp_session_connected_callback,
  .add_segment_callback = bgp_session_segment_callback,
  .del_segment_callback = bgp_session_segment_callback,
  .builtin_app_rx_callback = bgp_session_rx_callback,
  .builtin_app_tx_callback = bgp_session_tx_callback,
  .session_reset_callback = bgp_session_closed,
  .session_cleanup_callback = bgp_session_cleanup_callback,
};

clib_error_t *
bgp_session_attach (void)
{
  bgp_main_t *bm = &bgp_main;
  session_enable_disable_args_t sa = {
    .is_en = 1,
    .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
  };
  u64 options[APP_OPTIONS_N_OPTIONS] = {
    [APP_OPTIONS_SEGMENT_SIZE] = 32 << 20,
    [APP_OPTIONS_ADD_SEGMENT_SIZE] = 32 << 20,
    [APP_OPTIONS_RX_FIFO_SIZE] = BGP_FIFO_SIZE,
    [APP_OPTIONS_TX_FIFO_SIZE] = BGP_FIFO_SIZE,
    [APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN,
  };
  vnet_app_attach_args_t a = {
    .api_client_index = ~0,
    .name = format (0, "bgp"),
    .session_cb_vft = &bgp_session_cb_vft,
    .options = options,
  };
  clib_error_t *err;
  int rv;

  err = vnet_session_enable_disable (vlib_get_main (), &sa);
  if (err)
    {
      vec_free (a.name);
      return err;
    }

  rv = vnet_application_attach (&a);
  vec_free (a.name);
  if (rv)
    return clib_error_return (0, "attach failed: %U", format_session_error, rv);

  bm->app_index = a.app_index;
  return 0;
}

static void
bgp_listener_free (bgp_listener_t *l)
{
  vnet_unlisten_args_t a = {
    .handle = l->handle,
    .app_index = bgp_main.app_index,
  };

  vnet_unlisten (&a);
  vec_zero (l->keys);
  vec_free (l->keys);
}

void
bgp_session_detach (void)
{
  bgp_main_t *bm = &bgp_main;
  vnet_app_detach_args_t a = {
    .app_index = bm->app_index,
    .api_client_index = ~0,
  };
  bgp_listener_t *l;

  vec_foreach (l, bm->listeners)
    bgp_listener_free (l);
  vec_free (bm->listeners);

  vnet_application_detach (&a);
  bm->app_index = APP_INVALID_INDEX;
}

/* TCP takes the keys by their indices in the app crypto of BGP and copies
   them, so they are only there for a connect, listen or key change. The
   session layer reads the pool of the app crypto on the threads of the
   connects and the connections, it changes on the main thread under the
   barrier. */
static void
bgp_session_keys_del (u32 *indices)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 *i;

  if (vec_len (indices) == 0)
    return;

  vlib_worker_thread_barrier_sync (vm);
  vec_foreach (i, indices)
    app_crypto_del_tcp_ao_key (bgp_main.app_index, *i);
  vlib_worker_thread_barrier_release (vm);
  vec_free (indices);
}

static void
bgp_session_keys_del_rpc (void *arg)
{
  bgp_session_keys_del (*(u32 **) arg);
}

/* from the thread of an rpc */
static void
bgp_session_keys_del_on_main (u32 *indices)
{
  if (vec_len (indices))
    vlib_rpc_call_main_thread (bgp_session_keys_del_rpc, (u8 *) &indices, sizeof (indices));
}

static int
bgp_session_keys_add (transport_ao_key_t *keys, u32 **indices)
{
  vlib_main_t *vm = vlib_get_main ();
  int rv = 0;
  u32 i;

  *indices = 0;
  if (vec_len (keys) == 0)
    return 0;

  vec_validate (*indices, vec_len (keys) - 1);
  vlib_worker_thread_barrier_sync (vm);
  for (i = 0; i < vec_len (keys) && rv == 0; i++)
    rv = app_crypto_add_tcp_ao_key (bgp_main.app_index, keys + i, *indices + i);
  vlib_worker_thread_barrier_release (vm);

  if (rv)
    {
      vec_set_len (*indices, i - 1);
      bgp_session_keys_del (*indices);
      *indices = 0;
    }
  return rv;
}

/* the minimum TTL of GTSM and the TCP-AO keys */
static void
bgp_session_add_tcp_ao_cfg (session_endpoint_cfg_t *sep, u8 min_ttl, u32 *indices)
{
  u32 len = sizeof (transport_endpt_tcp_ao_cfg_t) + vec_len (indices) * sizeof (indices[0]);
  transport_endpt_ext_cfg_t *ext_cfg;

  if (min_ttl == 0 && vec_len (indices) == 0)
    return;

  /* the chunk is larger than the configs it holds */
  session_endpoint_init_ext_cfgs (sep, len + TRANSPORT_ENDPT_EXT_CFG_HEADER_SIZE + 1);
  ext_cfg = session_endpoint_add_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_TCP_AO, len);
  ext_cfg->tcp_ao.min_ttl = min_ttl;
  clib_memcpy (ext_cfg->tcp_ao.key_indices, indices, vec_len (indices) * sizeof (indices[0]));
}

static void
bgp_session_free_keys (session_endpoint_cfg_t *sep)
{
  if (sep->ext_cfgs.len)
    clib_memset (sep->ext_cfgs.data, 0, sep->ext_cfgs.len);
  session_endpoint_free_ext_cfgs (sep);
}

static int
bgp_listener_equal (bgp_listener_t *l, u8 min_ttl, transport_ao_key_t *keys)
{
  return l->min_ttl == min_ttl && vec_len (keys) == vec_len (l->keys) &&
	 (vec_len (keys) == 0 || memcmp (keys, l->keys, vec_len (keys) * sizeof (keys[0])) == 0);
}

static clib_error_t *
bgp_listen (bgp_listener_t *l)
{
  vnet_listen_args_t a = {
    .sep_ext = SESSION_ENDPOINT_CFG_NULL,
    .app_index = bgp_main.app_index,
  };
  u32 *indices;
  int rv;

  a.sep_ext.is_ip4 = l->is_ip4;
  a.sep_ext.fib_index = l->fib_index;
  a.sep_ext.transport_proto = TRANSPORT_PROTO_TCP;
  a.sep_ext.port = clib_host_to_net_u16 (BGP_PORT);
  a.sep_ext.dscp = IP_DSCP_CS6;

  rv = bgp_session_keys_add (l->keys, &indices);
  if (rv == 0)
    {
      bgp_session_add_tcp_ao_cfg (&a.sep_ext, l->min_ttl, indices);
      rv = vnet_listen (&a);
      bgp_session_free_keys (&a.sep_ext);
      bgp_session_keys_del (indices);
    }
  if (rv)
    return clib_error_return (0, "listen on port %u failed: %U", BGP_PORT, format_session_error,
			      rv);

  l->handle = a.handle;
  return 0;
}

/* the listener of listeners, which is added if there is none */
static bgp_listener_t *
bgp_listener_find (bgp_listener_t **listeners, u32 fib_index, u8 is_ip4)
{
  bgp_listener_t *l;

  vec_foreach (l, *listeners)
    if (l->fib_index == fib_index && l->is_ip4 == is_ip4)
      return l;

  vec_add2 (*listeners, l, 1);
  l->fib_index = fib_index;
  l->is_ip4 = is_ip4;
  l->handle = SESSION_INVALID_HANDLE;
  l->min_ttl = 255;
  return l;
}

/* a listener for each VRF and IP version with peers, it has their keys and,
   if all of them use GTSM, the lowest of their minimum TTLs. An accepted
   connection gets the minimum TTL of its peer. */
void
bgp_listeners_update (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_listener_t *new = 0, *old, *l;
  bgp_listen_range_t *r;
  transport_ao_key_t *k;
  bgp_peer_group_t *g;
  clib_error_t *err;
  bgp_peer_t *p;

  /* a dynamic neighbor has the keys of its range */
  pool_foreach (p, bm->peers)
    if (!p->is_dynamic)
      {
	l = bgp_listener_find (&new, p->fib_index, ip_addr_version (&p->cfg.addr) == AF_IP4);
	l->min_ttl = clib_min (l->min_ttl, p->cfg.ttl_security ? 256 - p->cfg.ttl_security : 0);
	vec_append (l->keys, p->cfg.keys);
      }

  vec_foreach (r, bm->listen_ranges)
    {
      ip_address_family_t af = ip_prefix_version (&r->pfx);
      u32 fib_index = fib_table_find (ip_address_family_to_fib_proto (af), r->table_id);

      g = bgp_peer_group_find (r->peer_group);
      if (g == 0 || fib_index == ~0)
	continue;
      l = bgp_listener_find (&new, fib_index, af == AF_IP4);
      l->min_ttl = clib_min (l->min_ttl, g->cfg.ttl_security ? 256 - g->cfg.ttl_security : 0);
      vec_foreach (k, g->cfg.keys)
	{
	  transport_ao_key_t key = *k;

	  key.is_ip4 = af == AF_IP4;
	  key.peer_len = r->pfx.len;
	  ip_address_to_46 (&r->pfx.addr, &key.peer);
	  vec_add1 (l->keys, key);
	}
    }

  /* keep the listeners which do not change */
  vec_foreach (old, bm->listeners)
    {
      vec_foreach (l, new)
	if (l->fib_index == old->fib_index && l->is_ip4 == old->is_ip4 &&
	    bgp_listener_equal (old, l->min_ttl, l->keys))
	  {
	    l->handle = old->handle;
	    old->handle = SESSION_INVALID_HANDLE;
	  }

      if (old->handle != SESSION_INVALID_HANDLE)
	bgp_listener_free (old);
      else
	{
	  vec_zero (old->keys);
	  vec_free (old->keys);
	}
    }

  vec_free (bm->listeners);

  vec_foreach (l, new)
    {
      if (l->handle != SESSION_INVALID_HANDLE)
	continue;

      err = bgp_listen (l);
      if (err)
	{
	  bgp_log_warn ("%s VRF fib-index %u: %U", l->is_ip4 ? "IPv4" : "IPv6", l->fib_index,
			format_clib_error, err);
	  clib_error_free (err);
	}
    }

  bm->listeners = new;
}

typedef struct
{
  vnet_connect_args_t a;
  u32 *key_indices;
} bgp_session_connect_args_t;

static void
bgp_session_connect_rpc (void *arg)
{
  bgp_session_connect_args_t *ca = arg;
  vnet_connect_args_t *a = &ca->a;
  bgp_session_evt_t e = {
    .type = BGP_SESSION_EVT_CONNECT_FAILED,
    .connect_id = a->api_context,
  };

  if (vnet_connect (a) == 0)
    {
      e.type = BGP_SESSION_EVT_CONNECTING;
      e.sh = a->sh;
    }
  bgp_session_evt_post (&e);

  bgp_session_free_keys (&a->sep_ext);
  bgp_session_keys_del_on_main (ca->key_indices);
  clib_mem_free (ca);
}

/* connects run on the thread of the connects of the session layer */
void
bgp_session_connect (bgp_conn_t *c, bgp_endpoint_t *ep)
{
  bgp_main_t *bm = &bgp_main;
  bgp_session_connect_args_t *ca;
  vnet_connect_args_t *a;
  u32 *indices;

  /* 0 is no connect */
  if (++bm->last_connect_id == 0)
    bm->last_connect_id = 1;
  c->connect_id = bm->last_connect_id;
  hash_set (bm->conn_by_connect_id, c->connect_id, c - bm->conns);

  if (bgp_session_keys_add (ep->keys, &indices))
    {
      bgp_session_evt_t e = {
	.type = BGP_SESSION_EVT_CONNECT_FAILED,
	.connect_id = c->connect_id,
      };

      bgp_session_evt_add (&e);
      return;
    }

  ca = clib_mem_alloc (sizeof (*ca));
  a = &ca->a;
  ca->key_indices = indices;
  *a = (vnet_connect_args_t) {
    .sep_ext = SESSION_ENDPOINT_CFG_NULL,
    .app_index = bm->app_index,
    .api_context = c->connect_id,
  };

  a->sep_ext.is_ip4 = ip_addr_version (&ep->addr) == AF_IP4;
  ip_address_to_46 (&ep->addr, &a->sep_ext.ip);
  if (!ip_address_is_zero (&ep->local_addr))
    {
      a->sep_ext.peer.is_ip4 = a->sep_ext.is_ip4;
      ip_address_to_46 (&ep->local_addr, &a->sep_ext.peer.ip);
    }
  /* to a link-local peer from the link-local address of its interface */
  else if (ep->sw_if_index != ~0 && ip6_get_link_local_address (ep->sw_if_index))
    a->sep_ext.peer.ip.ip6 = *ip6_get_link_local_address (ep->sw_if_index);
  if (ep->sw_if_index != ~0)
    a->sep_ext.peer.sw_if_index = ep->sw_if_index;
  a->sep_ext.fib_index = ep->fib_index;
  a->sep_ext.transport_proto = TRANSPORT_PROTO_TCP;
  a->sep_ext.port = clib_host_to_net_u16 (ep->port);
  /* network control, as the other implementations send BGP */
  a->sep_ext.dscp = IP_DSCP_CS6;
  bgp_session_add_tcp_ao_cfg (&a->sep_ext, ep->ttl_security ? 256 - ep->ttl_security : 0, indices);

  session_send_rpc_evt_to_thread (transport_cl_thread (), bgp_session_connect_rpc, ca);
}

/* the half-open session of a connect, the index of which tells that the
   session was not freed and reused since */
static void
bgp_session_connect_abort_rpc (void *arg)
{
  uword data = pointer_to_uword (arg);
  session_t *s = session_get_if_valid (data & 0xffffffff, transport_cl_thread ());

  if (s == 0 || (s->flags & SESSION_F_HALF_OPEN) == 0 || s->opaque != data >> 32 ||
      app_worker_get_if_valid (s->app_wrk_index) == 0)
    return;

  session_close (s);
}

static void
bgp_session_connect_abort_handle (u32 connect_id, session_handle_t ho_sh)
{
  uword data = (u64) connect_id << 32 | session_index_from_handle (ho_sh);

  session_send_rpc_evt_to_thread (transport_cl_thread (), bgp_session_connect_abort_rpc,
				  uword_to_pointer (data, void *));
}

/* the connect is over, or nobody waits for it any more */
static void
bgp_session_connect_done (bgp_conn_t *c)
{
  hash_unset (bgp_main.conn_by_connect_id, c->connect_id);
  c->connect_id = 0;
  c->ho_sh = SESSION_INVALID_HANDLE;
}

/* the connect of a connection which is dropped is aborted unless TCP
   connected already, or once it started */
void
bgp_session_connect_abort (bgp_conn_t *c)
{
  if (c->connect_id == 0)
    return;

  if (c->ho_sh != SESSION_INVALID_HANDLE)
    bgp_session_connect_abort_handle (c->connect_id, c->ho_sh);
  bgp_session_connect_done (c);
}

static void
bgp_session_close_rpc (void *arg)
{
  session_handle_t sh = pointer_to_uword (arg);
  vnet_disconnect_args_t a = {
    .handle = sh,
    .app_index = bgp_main.app_index,
  };
  session_t *s = session_get_from_handle_if_valid (sh);

  /* a detach while the RPC waited has closed the sessions of BGP */
  if (s && app_worker_get_if_valid (s->app_wrk_index))
    vnet_disconnect_session (&a);
}

static void
bgp_session_close_handle (session_handle_t sh)
{
  session_send_rpc_evt_to_thread (session_thread_from_handle (sh), bgp_session_close_rpc,
				  uword_to_pointer (sh, void *));
}

/* the fifos are not used after this, what was written is still sent */
void
bgp_session_close (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;

  if (c->sh == SESSION_INVALID_HANDLE)
    return;

  hash_unset (bm->conn_by_handle, c->sh);
  bgp_session_close_handle (c->sh);
  c->sh = SESSION_INVALID_HANDLE;
  c->rx_fifo = c->tx_fifo = 0;
}

typedef struct
{
  session_handle_t sh;
  u8 min_ttl;
} bgp_session_min_ttl_args_t;

static void
bgp_session_min_ttl_rpc (void *arg)
{
  bgp_session_min_ttl_args_t *a = arg;
  transport_endpt_attr_t attr = {
    .type = TRANSPORT_ENDPT_ATTR_MIN_TTL,
    .min_ttl = a->min_ttl,
  };
  session_t *s = session_get_from_handle_if_valid (a->sh);

  if (s)
    session_transport_attribute (s, 0 /* is_get */, &attr);
  clib_mem_free (a);
}

typedef struct
{
  session_handle_t sh;
  u32 *add; /* indices of the keys in the app crypto */
  transport_ao_key_id_t *del;
} bgp_session_keys_args_t;

/* the connection did not take the keys, it restarts with them */
static void
bgp_session_keys_failed (void *arg)
{
  bgp_main_t *bm = &bgp_main;
  uword *p = hash_get (bm->conn_by_handle, *(session_handle_t *) arg);

  if (p)
    bgp_conn_error (pool_elt_at_index (bm->conns, p[0]), BGP_ERR_CEASE_CONFIG_CHANGE, 0, 0);
}

static void
bgp_session_keys_rpc (void *arg)
{
  bgp_session_keys_args_t *a = arg;
  session_t *s = session_get_from_handle_if_valid (a->sh);
  transport_endpt_attr_t attr;
  transport_ao_key_id_t *id;
  int rv = 0;
  u32 *i;

  if (s)
    {
      /* the new keys first, the old ones may be deleted once they are not
	 in use, TCP refuses it otherwise */
      vec_foreach (i, a->add)
	{
	  attr = (transport_endpt_attr_t) {
	    .type = TRANSPORT_ENDPT_ATTR_AO_KEY_ADD,
	    .ao_key_add.index = *i,
	  };
	  rv |= session_transport_attribute (s, 0 /* is_get */, &attr);
	}
      vec_foreach (id, a->del)
	{
	  attr = (transport_endpt_attr_t) {
	    .type = TRANSPORT_ENDPT_ATTR_AO_KEY_DEL,
	    .ao_key_del = *id,
	  };
	  rv |= session_transport_attribute (s, 0 /* is_get */, &attr);
	}
      if (rv)
	vlib_rpc_call_main_thread (bgp_session_keys_failed, (u8 *) &a->sh, sizeof (a->sh));
    }

  bgp_session_keys_del_on_main (a->add);
  vec_free (a->del);
  clib_mem_free (a);
}

/* The TCP-AO keys add of the connection are added, the ones of del are
   deleted, the vectors are freed */
void
bgp_session_set_keys (bgp_conn_t *c, transport_ao_key_t *add, transport_ao_key_t *del)
{
  bgp_session_keys_args_t *a;
  transport_ao_key_t *k;
  u32 *indices;
  int rv;

  rv = bgp_session_keys_add (add, &indices);
  vec_zero (add);
  vec_free (add);
  if (rv)
    {
      vec_zero (del);
      vec_free (del);
      bgp_session_keys_failed (&c->sh);
      return;
    }

  a = clib_mem_alloc (sizeof (*a));
  *a = (bgp_session_keys_args_t) {
    .sh = c->sh,
    .add = indices,
  };
  vec_foreach (k, del)
    vec_add1 (a->del, ((transport_ao_key_id_t) { .send_id = k->send_id, .recv_id = k->recv_id }));
  vec_zero (del);
  vec_free (del);
  session_send_rpc_evt_to_thread (session_thread_from_handle (c->sh), bgp_session_keys_rpc, a);
}

/* the minimum TTL of an accepted connection is the one of its peer */
void
bgp_session_set_min_ttl (bgp_conn_t *c, u8 min_ttl)
{
  bgp_session_min_ttl_args_t *a = clib_mem_alloc (sizeof (*a));

  *a = (bgp_session_min_ttl_args_t) {
    .sh = c->sh,
    .min_ttl = min_ttl,
  };
  session_send_rpc_evt_to_thread (session_thread_from_handle (c->sh), bgp_session_min_ttl_rpc, a);
}

static void
bgp_session_tx_evt (bgp_conn_t *c)
{
  if (svm_fifo_set_event (c->tx_fifo))
    session_program_tx_io_evt (c->sh, SESSION_IO_EVT_TX);
}

/* the bytes which do not fit into the fifo wait until the peer reads */
void
bgp_session_write (bgp_conn_t *c, u8 *data, u32 len)
{
  int n = 0;

  if (c->sh == SESSION_INVALID_HANDLE || c->tx_overflow)
    return;

  if (vec_len (c->tx) == 0)
    n = clib_max (svm_fifo_enqueue (c->tx_fifo, len, data), 0);

  if (n < len)
    {
      vec_add (c->tx, data + n, len - n);
      /* the callers go through the connections, it closes in the process */
      if (vec_len (c->tx) > BGP_TX_MAX)
	{
	  vec_free (c->tx);
	  c->tx_overflow = 1;
	  bgp_kick ();
	  return;
	}
      svm_fifo_add_want_deq_ntf (c->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
    }

  if (n)
    bgp_session_tx_evt (c);
}

static void
bgp_session_flush (bgp_conn_t *c)
{
  int n;

  if (c->sh == SESSION_INVALID_HANDLE || vec_len (c->tx) == 0)
    return;

  n = clib_max (svm_fifo_enqueue (c->tx_fifo, vec_len (c->tx), c->tx), 0);
  vec_delete (c->tx, n, 0);

  if (vec_len (c->tx))
    svm_fifo_add_want_deq_ntf (c->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);

  if (n)
    bgp_session_tx_evt (c);
}

/* appends to the rx buffer of the connection, returns the number of bytes */
u32
bgp_session_read (bgp_conn_t *c, u32 max)
{
  u32 n;
  u8 *p;

  if (c->sh == SESSION_INVALID_HANDLE)
    return 0;

  n = clib_min (svm_fifo_max_dequeue_cons (c->rx_fifo), max);
  if (n == 0)
    return 0;

  vec_add2 (c->rx, p, n);
  svm_fifo_dequeue (c->rx_fifo, n, p);

  /* TCP opens the window once the fifo has space again */
  if (svm_fifo_needs_deq_ntf (c->rx_fifo, n))
    {
      svm_fifo_clear_deq_ntf (c->rx_fifo);
      session_program_transport_io_evt (c->sh, SESSION_IO_EVT_RX);
    }

  return n;
}

static bgp_conn_t *
bgp_session_conn_add (bgp_session_evt_t *e, bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;

  c->sh = e->sh;
  c->rx_fifo = e->rx_fifo;
  c->tx_fifo = e->tx_fifo;
  c->lcl_ip = e->lcl_ip;
  hash_set (bm->conn_by_handle, c->sh, c - bm->conns);

  /* the data which arrived before the main thread knew the session */
  c->in_rx_queue = 1;
  vec_add1 (bm->rx_queue, c - bm->conns);
  return c;
}

/* the connection which waits for the result of the connect of the event */
static bgp_conn_t *
bgp_session_evt_conn (bgp_session_evt_t *e)
{
  uword *p = hash_get (bgp_main.conn_by_connect_id, e->connect_id);

  return p ? bgp_conn_get (p[0]) : 0;
}

static void
bgp_session_evt_run (bgp_session_evt_t *e)
{
  bgp_main_t *bm = &bgp_main;
  bgp_conn_t *c;
  bgp_peer_t *p;
  uword *h;

  switch (e->type)
    {
    case BGP_SESSION_EVT_ACCEPTED:
      p = bgp_peer_find (&e->rmt_ip, e->is_ip4, e->fib_index, e->sw_if_index);
      if (bm->is_enabled && p == 0)
	p = bgp_peer_dynamic_add (&e->rmt_ip, e->is_ip4, e->fib_index, e->sw_if_index);
      if (bm->is_enabled == 0 || p == 0)
	{
	  bgp_log_debug ("connection from %U refused, it is not a peer", format_ip46_address,
			 &e->rmt_ip, IP46_TYPE_ANY);
	  bgp_session_close_handle (e->sh);
	  break;
	}

      pool_get_zero (bm->conns, c);
      c->peer_index = p - bm->peers;
      c->client_index = ~0;
      c->sh = SESSION_INVALID_HANDLE;
      c->group_index = ~0;
      bgp_session_conn_add (e, c);
      bgp_conn_accepted (c);
      break;

    case BGP_SESSION_EVT_CONNECTING:
      c = bgp_session_evt_conn (e);
      /* dropped before the connect started */
      if (c == 0)
	bgp_session_connect_abort_handle (e->connect_id, e->sh);
      else
	c->ho_sh = e->sh;
      break;

    case BGP_SESSION_EVT_CONNECTED:
      c = bgp_session_evt_conn (e);
      /* dropped, or BGP disabled, while TCP connected */
      if (c == 0)
	{
	  bgp_session_close_handle (e->sh);
	  break;
	}
      bgp_session_connect_done (c);
      bgp_session_conn_add (e, c);
      if (c->client_index != ~0)
	bgp_client_connected (c);
      else
	bgp_conn_connected (c);
      break;

    case BGP_SESSION_EVT_CONNECT_FAILED:
      c = bgp_session_evt_conn (e);
      if (c)
	{
	  bgp_session_connect_done (c);
	  if (c->client_index != ~0)
	    bgp_client_closed (c, "it does not take the connection");
	  else
	    bgp_conn_connect_failed (c);
	}
      break;

    case BGP_SESSION_EVT_CLOSED:
      h = hash_get (bm->conn_by_handle, e->sh);
      c = h ? bgp_conn_get (h[0]) : 0;
      if (c && c->client_index != ~0)
	bgp_client_closed (c, "it closed the connection");
      else if (c)
	bgp_conn_closed (c);
      break;
    }
}

void
bgp_session_events_run (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_session_evt_t *events = bm->session_events, *e;
  u32 *q, *ci;

  bm->session_events = 0;
  vec_foreach (e, events)
    bgp_session_evt_run (e);
  vec_free (events);

  q = bm->tx_queue;
  bm->tx_queue = 0;
  vec_foreach (ci, q)
    {
      bgp_conn_t *c;

      if (pool_is_free_index (bm->conns, *ci))
	continue;
      c = bgp_conn_get (*ci);
      if (c->in_tx_queue == 0)
	continue;
      c->in_tx_queue = 0;
      bgp_session_flush (c);
    }
  vec_free (q);

  /* a connection which has more to read goes to the end of the queue */
  q = bm->rx_queue;
  bm->rx_queue = 0;
  vec_foreach (ci, q)
    {
      bgp_conn_t *c;

      if (pool_is_free_index (bm->conns, *ci))
	continue;
      c = bgp_conn_get (*ci);
      if (c->in_rx_queue == 0)
	continue;
      c->in_rx_queue = 0;
      if (c->client_index != ~0)
	bgp_client_input (c);
      else
	bgp_conn_input (c);
    }
  vec_free (q);
}
