/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* The TCP connections to servers which are not BGP peers. They use the sessions
   of BGP, a connection is one of bgp_conn_t without a peer. */

#include <vnet/fib/fib_table.h>
#include <bgp/bgp.h>

static const bgp_client_vft_t *bgp_client_vfts[BGP_N_CLIENT_TYPES] = {
  [BGP_CLIENT_RPKI] = &bgp_rpki_client_vft,
  [BGP_CLIENT_BMP] = &bgp_bmp_client_vft,
};

bgp_client_t *
bgp_client_find (bgp_client_type_t type, u32 table_id, ip_address_t *addr, u16 port)
{
  bgp_client_t *cl;

  pool_foreach (cl, bgp_main.clients)
    if (cl->type == type && cl->table_id == table_id && cl->port == port &&
	ip_address_cmp (&cl->addr, addr) == 0)
      return cl;
  return 0;
}

bgp_client_t *
bgp_client_add (bgp_client_type_t type, u32 table_id, ip_address_t *addr, u16 port,
		ip_address_t *local_addr, u32 retry)
{
  bgp_client_t *cl;

  pool_get_zero (bgp_main.clients, cl);
  cl->type = type;
  cl->table_id = table_id;
  cl->addr = *addr;
  cl->local_addr = *local_addr;
  cl->port = port;
  cl->retry = retry;
  cl->conn_index = ~0;
  cl->connect_at = vlib_time_now (vlib_get_main ());
  bgp_kick ();
  return cl;
}

/* the connection goes away, and is tried again after the retry time */
void
bgp_client_conn_free (bgp_client_t *cl)
{
  bgp_main_t *bm = &bgp_main;
  bgp_conn_t *c;

  if (cl->conn_index == ~0)
    return;

  c = bgp_conn_get (cl->conn_index);
  bgp_session_connect_abort (c);
  bgp_session_close (c);
  vec_free (c->rx);
  vec_free (c->tx);
  pool_put (bm->conns, c);
  cl->conn_index = ~0;
  cl->connect_at = vlib_time_now (vlib_get_main ()) + cl->retry;
  if (cl->is_up)
    {
      cl->is_up = 0;
      bgp_client_vfts[cl->type]->down (cl);
    }
}

void
bgp_client_drop (bgp_client_t *cl, char *reason)
{
  if (reason)
    {
      vec_free (cl->last_error);
      cl->last_error = format (0, "%s", reason);
    }
  bgp_log_notice ("server %U port %u: %v", format_ip_address, &cl->addr, cl->port, cl->last_error);
  bgp_client_conn_free (cl);
}

void
bgp_client_del (bgp_client_t *cl)
{
  bgp_client_conn_free (cl);
  bgp_client_vfts[cl->type]->free (cl);
  vec_free (cl->last_error);
  pool_put (bgp_main.clients, cl);
}

static void
bgp_client_connect (bgp_client_t *cl, f64 now)
{
  bgp_main_t *bm = &bgp_main;
  ip_address_family_t af = ip_addr_version (&cl->addr);
  bgp_endpoint_t ep = {
    .addr = cl->addr,
    .local_addr = cl->local_addr,
    .sw_if_index = ~0,
    .fib_index = fib_table_find (ip_address_family_to_fib_proto (af), cl->table_id),
    .port = cl->port,
  };
  bgp_conn_t *c;

  cl->connect_at = 0;
  if (ep.fib_index == ~0)
    {
      vec_free (cl->last_error);
      cl->last_error = format (0, "no table %u", cl->table_id);
      cl->connect_at = now + cl->retry;
      return;
    }

  pool_get_zero (bm->conns, c);
  c->peer_index = ~0;
  c->client_index = cl - bm->clients;
  c->sh = c->ho_sh = SESSION_INVALID_HANDLE;
  c->group_index = ~0;
  c->is_outgoing = 1;
  c->state = BGP_STATE_CONNECT;
  cl->conn_index = c - bm->conns;
  bgp_session_connect (c, &ep);
}

void
bgp_client_connected (bgp_conn_t *c)
{
  bgp_client_t *cl = pool_elt_at_index (bgp_main.clients, c->client_index);

  c->state = BGP_STATE_OPENSENT;
  cl->is_up = 1;
  cl->n_up++;
  cl->up_at = vlib_time_now (vlib_get_main ());
  vec_free (cl->last_error);
  bgp_log_notice ("server %U port %u: connected", format_ip_address, &cl->addr, cl->port);
  bgp_client_vfts[cl->type]->up (cl);
}

/* returns 0 if the connection is gone */
int
bgp_client_input (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  bgp_client_t *cl = pool_elt_at_index (bm->clients, c->client_index);
  u32 ci = c - bm->conns;

  if (bgp_session_read (c, BGP_RX_BUDGET) == 0)
    return 1;
  bgp_client_vfts[cl->type]->input (cl, c);
  if (cl->conn_index != ci)
    return 0;

  if (svm_fifo_max_dequeue_cons (c->rx_fifo) && c->in_rx_queue == 0)
    {
      c->in_rx_queue = 1;
      vec_add1 (bm->rx_queue, ci);
    }
  return 1;
}

/* the server closed the connection, or it failed */
void
bgp_client_closed (bgp_conn_t *c, char *reason)
{
  bgp_client_t *cl = pool_elt_at_index (bgp_main.clients, c->client_index);

  while (c->rx_fifo && svm_fifo_max_dequeue_cons (c->rx_fifo))
    if (bgp_client_input (c) == 0)
      return;
  /* the last error of the server says more */
  bgp_client_drop (cl, cl->last_error ? 0 : reason);
}

void
bgp_client_send (bgp_client_t *cl, u8 *data, u32 len)
{
  if (cl->is_up)
    bgp_session_write (bgp_conn_get (cl->conn_index), data, len);
}

/* returns when it runs next, 0 if there are no servers */
f64
bgp_clients_run (f64 now)
{
  bgp_main_t *bm = &bgp_main;
  bgp_client_t *cl;
  f64 next = 0;

  pool_foreach (cl, bm->clients)
    {
      if (cl->conn_index == ~0 && now >= cl->connect_at)
	bgp_client_connect (cl, now);
      else if (cl->is_up && bgp_conn_get (cl->conn_index)->tx_overflow)
	bgp_client_drop (cl, "it does not read what VPP sends");
      next = bgp_timer_min (next, cl->connect_at);
      if (bgp_client_vfts[cl->type]->timer)
	next = bgp_timer_min (next, bgp_client_vfts[cl->type]->timer (cl, now));
    }
  return next;
}

void
bgp_clients_del_all (void)
{
  bgp_main_t *bm = &bgp_main;
  u32 *indices = 0, *i;
  bgp_client_t *cl;

  pool_foreach (cl, bm->clients)
    vec_add1 (indices, cl - bm->clients);
  vec_foreach (i, indices)
    bgp_client_del (pool_elt_at_index (bm->clients, *i));
  vec_free (indices);
}
