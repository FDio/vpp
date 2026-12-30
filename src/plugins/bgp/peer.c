/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The peers, their connections and the finite state machine, RFC 4271
 * section 8. The connections of a peer have the states from OpenSent on, the
 * peer itself is Idle, Connect or Active. */

#include <vnet/fib/fib_table.h>
#include <bgp/bgp.h>

static f64
bgp_now (void)
{
  return vlib_time_now (vlib_get_main ());
}

static u16
bgp_peer_hold_time (bgp_peer_t *p)
{
  return p->cfg.hold_time ? p->cfg.hold_time : BGP_DEFAULT_HOLD_TIME;
}

static u16
bgp_peer_connect_retry (bgp_peer_t *p)
{
  return p->cfg.connect_retry ? p->cfg.connect_retry : BGP_DEFAULT_CONNECT_RETRY;
}

/* the families of the settings */
u8
bgp_peer_afs (bgp_peer_t *p)
{
  if (p->cfg.afs)
    return p->cfg.afs;
  if (ip_addr_version (&p->cfg.addr) == AF_IP4)
    return 1 << BGP_AF_IP4_UNICAST;
  return 1 << BGP_AF_IP6_UNICAST;
}

/* IPv4 unicast with IPv6 next hops over a session on IPv6, RFC 8950 */
static int
bgp_peer_ext_nh (bgp_peer_t *p)
{
  return ip_addr_version (&p->cfg.addr) == AF_IP6 && (bgp_peer_afs (p) & 1 << BGP_AF_IP4_UNICAST);
}

bgp_peer_t *
bgp_peer_find (ip46_address_t *addr, u8 is_ip4, u32 fib_index, u32 sw_if_index)
{
  bgp_peer_t *p;

  pool_foreach (p, bgp_main.peers)
    {
      ip46_address_t a;

      if (p->fib_index != fib_index || (ip_addr_version (&p->cfg.addr) == AF_IP4) != is_ip4 ||
	  (p->cfg.sw_if_index != ~0 && p->cfg.sw_if_index != sw_if_index))
	continue;
      ip_address_to_46 (&p->cfg.addr, &a);
      if (ip46_address_cmp (&a, addr) == 0)
	return p;
    }

  return 0;
}

bgp_peer_t *
bgp_peer_find_by_config (ip_address_t *addr, u32 table_id, u32 sw_if_index)
{
  bgp_peer_t *p;

  pool_foreach (p, bgp_main.peers)
    if (p->cfg.table_id == table_id && p->cfg.sw_if_index == sw_if_index &&
	ip_address_cmp (&p->cfg.addr, addr) == 0)
      return p;

  return 0;
}

bgp_state_t
bgp_peer_state (bgp_peer_t *p)
{
  bgp_state_t state = p->state;

  for (int i = 0; i < 2; i++)
    if (p->conn_by_dir[i] != ~0)
      state = clib_max (state, bgp_conn_get (p->conn_by_dir[i])->state);

  return state;
}

u8 *
bgp_msg_put (u32 n)
{
  bgp_main_t *bm = &bgp_main;
  u8 *p;

  vec_add2 (bm->msg, p, n);
  return p;
}

void
bgp_msg_start (bgp_msg_type_t type)
{
  bgp_header_t *h;

  vec_reset_length (bgp_main.msg);
  h = (bgp_header_t *) bgp_msg_put (sizeof (*h));
  clib_memset (h->marker, 0xff, sizeof (h->marker));
  h->type = type;
}

void
bgp_msg_send (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  bgp_header_t *h = (bgp_header_t *) bm->msg;

  h->length = clib_host_to_net_u16 (vec_len (bm->msg));
  bgp_session_write (c, bm->msg, vec_len (bm->msg));
  bgp_peer_get (c->peer_index)->n_msgs_out[h->type]++;
}

static void
bgp_send_open (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  u8 afs = bgp_peer_afs (p), *cap;
  u32 params, caps;
  bgp_open_t *o;

  bgp_msg_start (BGP_MSG_OPEN);
  bgp_msg_put (sizeof (*o) - sizeof (o->hdr));

  params = vec_len (bm->msg);
  bgp_msg_put (2)[0] = BGP_OPEN_PARAM_CAPABILITIES;
  caps = vec_len (bm->msg);

  for (int af = 0; af < BGP_N_AFS; af++)
    {
      if ((afs & 1 << af) == 0)
	continue;
      cap = bgp_msg_put (6);
      cap[0] = BGP_CAP_MP;
      cap[1] = 4;
      *(u16u *) (cap + 2) = clib_host_to_net_u16 (bgp_af_afi (af));
      cap[4] = 0;
      cap[5] = bgp_af_safi (af);
    }

  cap = bgp_msg_put (2);
  cap[0] = BGP_CAP_ROUTE_REFRESH;
  cap[1] = 0;

  /* RFC 7313 and RFC 8654 */
  cap = bgp_msg_put (4);
  cap[0] = BGP_CAP_ENHANCED_ROUTE_REFRESH;
  cap[1] = 0;
  cap[2] = BGP_CAP_EXTENDED_MESSAGE;
  cap[3] = 0;

  if (bgp_peer_ext_nh (p))
    {
      cap = bgp_msg_put (8);
      cap[0] = BGP_CAP_EXTENDED_NEXTHOP;
      cap[1] = 6;
      *(u16u *) (cap + 2) = clib_host_to_net_u16 (bgp_af_afi (BGP_AF_IP4_UNICAST));
      *(u16u *) (cap + 4) = clib_host_to_net_u16 (bgp_af_safi (BGP_AF_IP4_UNICAST));
      *(u16u *) (cap + 6) = clib_host_to_net_u16 (bgp_af_afi (BGP_AF_IP6_UNICAST));
    }

  cap = bgp_msg_put (6);
  cap[0] = BGP_CAP_AS4;
  cap[1] = 4;
  *(u32u *) (cap + 2) = clib_host_to_net_u32 (bgp_peer_open_as (p));

  /* the families with the directions of the path identifiers, RFC 7911 */
  if (p->cfg.add_path)
    {
      u32 n_afs = 0, i = 2;

      for (int af = 0; af < BGP_N_AFS; af++)
	n_afs += (afs & 1 << af) != 0;

      cap = bgp_msg_put (2 + 4 * n_afs);
      cap[0] = BGP_CAP_ADD_PATH;
      cap[1] = 4 * n_afs;
      for (int af = 0; af < BGP_N_AFS; af++)
	if (afs & 1 << af)
	  {
	    *(u16u *) (cap + i) = clib_host_to_net_u16 (bgp_af_afi (af));
	    cap[i + 2] = bgp_af_safi (af);
	    cap[i + 3] = p->cfg.add_path;
	    i += 4;
	  }
    }

  /* the forwarding state is preserved if VPP had a session with the peer
     before, only the session restarted then, RFC 4724 section 3 */
  if (!p->cfg.no_graceful_restart)
    {
      bgp_speaker_config_t *sc = bgp_speaker_config (p->cfg.table_id);
      u16 restart_time = sc->restart_time ? sc->restart_time : BGP_DEFAULT_RESTART_TIME;
      u32 n_afs = 0, i = 4;

      for (int af = 0; af < BGP_N_AFS; af++)
	n_afs += (afs & 1 << af) != 0;

      cap = bgp_msg_put (4 + 4 * n_afs);
      cap[0] = BGP_CAP_GRACEFUL_RESTART;
      cap[1] = 2 + 4 * n_afs;
      *(u16u *) (cap + 2) = clib_host_to_net_u16 (restart_time);
      for (int af = 0; af < BGP_N_AFS; af++)
	if (afs & 1 << af)
	  {
	    *(u16u *) (cap + i) = clib_host_to_net_u16 (bgp_af_afi (af));
	    cap[i + 2] = bgp_af_safi (af);
	    cap[i + 3] = p->n_established ? BGP_GR_AF_F_FORWARDING : 0;
	    i += 4;
	  }

      /* without families, VPP keeps the paths of a peer longer than its
	 restart time, but does not ask the peer to do so, RFC 9494 */
      cap = bgp_msg_put (2);
      cap[0] = BGP_CAP_LLGR;
      cap[1] = 0;
    }

  bm->msg[params + 1] = vec_len (bm->msg) - caps;

  o = (bgp_open_t *) bm->msg;
  o->version = BGP_VERSION;
  o->my_as =
    clib_host_to_net_u16 (bgp_peer_open_as (p) > 0xffff ? BGP_AS_TRANS : bgp_peer_open_as (p));
  o->hold_time = clib_host_to_net_u16 (bgp_peer_hold_time (p));
  o->bgp_id = p->local_id.as_u32;
  o->opt_params_len = vec_len (bm->msg) - params;
  bgp_msg_send (c);
  vec_free (c->open_tx);
  c->open_tx = vec_dup (bm->msg);
}

static void
bgp_send_keepalive (bgp_conn_t *c)
{
  bgp_msg_start (BGP_MSG_KEEPALIVE);
  bgp_msg_send (c);
}

static void
bgp_send_notification (bgp_conn_t *c, bgp_error_t err, u8 *data, u32 data_len)
{
  u8 *m;

  bgp_msg_start (BGP_MSG_NOTIFICATION);
  m = bgp_msg_put (2 + data_len);
  m[0] = bgp_error_code (err);
  m[1] = bgp_error_subcode (err);
  clib_memcpy (m + 2, data, data_len);
  bgp_msg_send (c);
  vec_free (c->notification);
  c->notification = vec_dup (bgp_main.msg);
  c->notification_sent = 1;
}

static void
bgp_conn_free (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  u32 ci = c - bm->conns;

  bgp_session_connect_abort (c);
  bgp_session_close (c);
  vec_free (c->rx);
  vec_free (c->tx);

  if (c->state == BGP_STATE_ESTABLISHED)
    {
      bgp_bmp_peer_down (c);
      bgp_api_neighbor_event (c, 0);
      bgp_rib_conn_down (c);
    }
  vec_free (c->open_tx);
  vec_free (c->open_rx);
  vec_free (c->notification);

  if (p->conn_by_dir[c->is_outgoing] == ci)
    p->conn_by_dir[c->is_outgoing] = ~0;
  if (p->established_conn == ci)
    {
      p->established_conn = ~0;
      bgp_peer_bfd_stop (p);
    }

  pool_put (bm->conns, c);
}

static bgp_conn_t *
bgp_peer_conn (bgp_peer_t *p, u32 dir)
{
  return p->conn_by_dir[dir] == ~0 ? 0 : bgp_conn_get (p->conn_by_dir[dir]);
}

/* the peer waits for a new connection once it has none, unless it sent
   more routes than it may */
static void
bgp_peer_down (bgp_peer_t *p, u32 delay)
{
  if (p->conn_by_dir[0] != ~0 || p->conn_by_dir[1] != ~0)
    return;

  p->connect_retry_at = 0;
  if (p->cfg.shutdown || p->over_prefix_limit)
    {
      p->state = BGP_STATE_IDLE;
      if (p->over_prefix_limit && p->cfg.maximum_prefix_restart)
	{
	  p->prefix_restart_at = bgp_now () + p->cfg.maximum_prefix_restart;
	  bgp_kick ();
	}
      return;
    }

  p->state = BGP_STATE_ACTIVE;
  if (p->cfg.passive == 0)
    {
      p->connect_retry_at = bgp_now () + delay;
      bgp_kick ();
    }
  /* it goes away */
  else if (p->is_dynamic)
    bgp_kick ();
}

static void
bgp_conn_down (bgp_conn_t *c)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  u8 was_established = c->state == BGP_STATE_ESTABLISHED;

  bgp_conn_free (c);

  if (was_established)
    bgp_log_notice ("peer %U is down", format_bgp_peer, p);

  bgp_peer_down (p, was_established ? BGP_IDLE_HOLD_TIME : bgp_peer_connect_retry (p));
}

/* sends a NOTIFICATION and closes the connection */
void
bgp_conn_error (bgp_conn_t *c, bgp_error_t err, u8 *data, u32 data_len)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);

  bgp_log_info ("peer %U: %U sent", format_bgp_peer, p, format_bgp_error, err);
  bgp_send_notification (c, err, data, data_len);
  p->last_error = err;
  p->last_error_sent = 1;
  bgp_conn_down (c);
}

/* closes a connection which lost the collision, the connect of one which
   TCP still connects is aborted, its SYNs may carry the old keys of a peer
   whose keys changed */
static void
bgp_conn_drop (bgp_conn_t *c, bgp_error_t err)
{
  if (c->state != BGP_STATE_CONNECT)
    bgp_conn_error (c, err, 0, 0);
  else
    bgp_conn_free (c);
}

static void
bgp_conn_fsm_error (bgp_conn_t *c)
{
  static const bgp_error_t err[] = {
    [BGP_STATE_OPENSENT] = BGP_ERR_FSM_OPENSENT,
    [BGP_STATE_OPENCONFIRM] = BGP_ERR_FSM_OPENCONFIRM,
    [BGP_STATE_ESTABLISHED] = BGP_ERR_FSM_ESTABLISHED,
  };

  bgp_conn_error (c, err[c->state], 0, 0);
}

static void
bgp_conn_set_hold_timer (bgp_conn_t *c, u32 hold_time)
{
  c->hold_expires = hold_time ? bgp_now () + hold_time : 0;
}

void
bgp_conn_accepted (bgp_conn_t *c)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_conn_t *old = bgp_peer_conn (p, 0), *out = bgp_peer_conn (p, 1);

  /* a peer which opens a new connection does not use its old one */
  if (old)
    {
      bgp_log_debug ("peer %U: connection replaced", format_bgp_peer, p);
      if (old->state == BGP_STATE_ESTABLISHED)
	{
	  bgp_conn_free (c);
	  return;
	}
      bgp_conn_free (old);
    }

  if (p->cfg.shutdown || p->over_prefix_limit || (out && out->state == BGP_STATE_ESTABLISHED))
    {
      bgp_conn_free (c);
      return;
    }

  bgp_log_debug ("peer %U: connection accepted", format_bgp_peer, p);
  p->conn_by_dir[0] = c - bgp_main.conns;
  c->state = BGP_STATE_OPENSENT;
  if (p->cfg.ttl_security)
    bgp_session_set_min_ttl (c, 256 - p->cfg.ttl_security);
  bgp_send_open (c);
  bgp_conn_set_hold_timer (c, BGP_OPEN_HOLD_TIME);
}

void
bgp_conn_connected (bgp_conn_t *c)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_conn_t *in = bgp_peer_conn (p, 0);

  if (in && in->state == BGP_STATE_ESTABLISHED)
    {
      bgp_conn_free (c);
      return;
    }

  bgp_log_debug ("peer %U: connected", format_bgp_peer, p);
  c->state = BGP_STATE_OPENSENT;
  bgp_send_open (c);
  bgp_conn_set_hold_timer (c, BGP_OPEN_HOLD_TIME);
}

void
bgp_conn_connect_failed (bgp_conn_t *c)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);

  bgp_conn_free (c);
  bgp_log_debug ("peer %U: connect failed", format_bgp_peer, p);
  bgp_peer_down (p, bgp_peer_connect_retry (p));
}

/* The established session failed without a NOTIFICATION, so the peer
   restarts: the paths of the families of its graceful restart capability
   stay as stale ones until it is back, RFC 4724 section 4.2 */
static void
bgp_conn_restart (bgp_conn_t *c)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);

  if (c->state != BGP_STATE_ESTABLISHED || p->cfg.no_graceful_restart ||
      (c->caps & BGP_PEER_CAP_GRACEFUL_RESTART) == 0)
    return;

  /* the restart time of a family which is only in the capability of RFC 9494
     is 0, section 4.2 */
  c->stale_afs = (c->gr_afs | c->llgr_afs) & c->afs;
  if (c->stale_afs == 0)
    return;

  p->stale_afs = c->stale_afs;
  p->llgr_afs = c->llgr_afs & c->afs;
  p->llgr_active_afs = 0;
  p->llgr_start_afs = p->llgr_afs & ~c->gr_afs;
  clib_memcpy (p->llgr_time, c->llgr_time, sizeof (p->llgr_time));
  p->restart_expires = c->gr_afs & c->afs ? bgp_now () + c->gr_restart_time : 0;
  p->stale_expires = 0;
  bgp_log_notice ("peer %U restarts, its routes stay for %u seconds", format_bgp_peer, p,
		  c->gr_restart_time);
  bgp_kick ();
}

/* the stale paths of the peer in the families go away */
static void
bgp_peer_flush_stale (bgp_peer_t *p, u8 afs)
{
  afs &= p->stale_afs;
  if (afs == 0)
    return;

  bgp_rib_peer_flush_stale (p - bgp_main.peers, afs);
  p->stale_afs &= ~afs;
  p->llgr_active_afs &= ~afs;
  p->llgr_start_afs &= ~afs;
  if (p->stale_afs == 0)
    p->restart_expires = p->stale_expires = 0;
}

/* The restart time of the families is over: the stale paths of those with a
   long-lived stale time are the last choice from now on, RFC 9494 section 4.2,
   the others go away */
static void
bgp_peer_llgr_start (bgp_peer_t *p, u8 afs)
{
  bgp_peer_flush_stale (p, afs & ~p->llgr_afs);
  afs &= p->llgr_afs & p->stale_afs;
  if (afs == 0)
    return;

  bgp_log_notice ("peer %U: its restart time is over, its routes of %U stay as a last resort",
		  format_bgp_peer, p, format_bgp_afs, afs);
  p->llgr_active_afs |= afs;
  for (int af = 0; af < BGP_N_AFS; af++)
    if (afs & 1 << af)
      p->llgr_expires[af] = bgp_now () + p->llgr_time[af];
  bgp_rib_peer_llgr (p - bgp_main.peers, afs);
}

/* the peer sends all its routes of the family from now on, those which it
   does not send until the EoRR go away, RFC 7313 section 4 */
void
bgp_peer_borr_input (bgp_conn_t *c, bgp_af_t af)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_speaker_config_t *sc = bgp_speaker_config (p->cfg.table_id);

  /* the End-of-RIB does this after a restart */
  if (p->stale_afs & 1 << af)
    return;

  bgp_rib_peer_mark_stale (c->peer_index, 1 << af);
  c->refresh_rx_afs |= 1 << af;
  c->refresh_expires = bgp_now () + (sc->stale_time ? sc->stale_time : BGP_DEFAULT_STALE_TIME);
}

void
bgp_peer_eorr_input (bgp_conn_t *c, bgp_af_t af)
{
  if ((c->refresh_rx_afs & 1 << af) == 0)
    return;

  bgp_rib_peer_flush_stale (c->peer_index, 1 << af);
  c->refresh_rx_afs &= ~(1 << af);
  if (c->refresh_rx_afs == 0)
    c->refresh_expires = 0;
}

/* The session closes when the peer has more accepted routes in a family
   than it may, RFC 4486. A warning is logged at 90 % of them. */
void
bgp_peer_prefix_check (bgp_peer_t *p)
{
  u32 max = p->cfg.maximum_prefix;

  if (max == 0 || p->established_conn == ~0)
    return;

  for (int af = 0; af < BGP_N_AFS; af++)
    {
      u32 n = p->n_accepted[af];
      u8 data[7];

      if (n > max)
	{
	  *(u16u *) data = clib_host_to_net_u16 (bgp_af_afi (af));
	  data[2] = bgp_af_safi (af);
	  *(u32u *) (data + 3) = clib_host_to_net_u32 (max);
	  bgp_log_notice ("peer %U: %u routes of %U, more than %u", format_bgp_peer, p, n,
			  format_bgp_afs, 1 << af, max);
	  p->over_prefix_limit = 1;
	  bgp_conn_error (bgp_conn_get (p->established_conn), BGP_ERR_CEASE_MAX_PREFIXES, data,
			  sizeof (data));
	  return;
	}

      if ((u64) n * 10 < (u64) max * 9)
	p->prefix_warned &= ~(1 << af);
      else if ((p->prefix_warned & 1 << af) == 0)
	{
	  p->prefix_warned |= 1 << af;
	  bgp_log_warn ("peer %U: %u routes of %U, the maximum is %u", format_bgp_peer, p, n,
			format_bgp_afs, 1 << af, max);
	}
    }
}

/* the End-of-RIB of the family ends the restart of the peer in it */
void
bgp_peer_eor_input (bgp_peer_t *p, bgp_af_t af)
{
  bgp_peer_flush_stale (p, 1 << af);
}

void
bgp_conn_closed (bgp_conn_t *c)
{
  u32 ci = c - bgp_main.conns;

  /* the close can arrive before the notification of the data which the
     peer sent before it, e.g. a NOTIFICATION */
  while (svm_fifo_max_dequeue_cons (c->rx_fifo))
    {
      if (bgp_conn_input (c) == 0)
	return;
      c = bgp_conn_get (ci);
    }

  bgp_log_debug ("peer %U: connection closed by the peer", format_bgp_peer,
		 bgp_peer_get (c->peer_index));
  bgp_conn_restart (c);
  bgp_conn_down (c);
}

static void
bgp_peer_connect (bgp_peer_t *p)
{
  bgp_main_t *bm = &bgp_main;
  bgp_conn_t *in = bgp_peer_conn (p, 0), *c;
  bgp_endpoint_t ep = {
    .addr = p->cfg.addr,
    .local_addr = p->cfg.local_addr,
    .sw_if_index = p->cfg.sw_if_index,
    .fib_index = p->fib_index,
    .port = BGP_PORT,
    .ttl_security = p->cfg.ttl_security,
    .keys = p->cfg.keys,
  };

  p->connect_retry_at = bgp_now () + bgp_peer_connect_retry (p);

  if (p->conn_by_dir[1] != ~0 || (in && in->state == BGP_STATE_ESTABLISHED))
    return;

  pool_get_zero (bm->conns, c);
  c->peer_index = p - bm->peers;
  c->client_index = ~0;
  c->sh = c->ho_sh = SESSION_INVALID_HANDLE;
  c->group_index = ~0;
  c->is_outgoing = 1;
  c->state = BGP_STATE_CONNECT;
  p->conn_by_dir[1] = c - bm->conns;
  if (in == 0)
    p->state = BGP_STATE_CONNECT;
  bgp_session_connect (c, &ep);
}

/* the connection with the lower BGP identifier is closed, RFC 4271 section
   6.8, c has received the OPEN, returns 0 if it is closed */
static int
bgp_conn_collision (bgp_conn_t *c)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_conn_t *other = bgp_peer_conn (p, !c->is_outgoing), *loser;
  u8 keep_outgoing;

  if (other == 0 || other->state < BGP_STATE_OPENSENT)
    return 1;

  keep_outgoing =
    clib_net_to_host_u32 (p->local_id.as_u32) > clib_net_to_host_u32 (c->remote_id.as_u32);
  if (other->state == BGP_STATE_ESTABLISHED)
    loser = c;
  else
    loser = c->is_outgoing == keep_outgoing ? other : c;

  bgp_conn_error (loser, BGP_ERR_CEASE_COLLISION, 0, 0);
  return loser != c;
}

static void
bgp_open_input (bgp_conn_t *c, u8 *msg, u32 len)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_open_t *o = (bgp_open_t *) msg;
  u32 n_params = o->opt_params_len, hdr_len = 2, remote_as, as4 = 0;
  u8 *param = o->opt_params, peer_afs = 0, ext = 0, gr_afs = 0, gr_forwarding_afs = 0;
  u8 add_path_send = 0, add_path_receive = 0, ext_nh = 0, llgr_afs = 0, llgr_forwarding_afs = 0;
  u32 llgr_time[BGP_N_AFS] = {};
  u16 hold_time = clib_net_to_host_u16 (o->hold_time), gr_restart_time = 0;
  bgp_peer_caps_t caps = 0;

  if (c->state != BGP_STATE_OPENSENT)
    {
      bgp_conn_fsm_error (c);
      return;
    }

  if (o->version != BGP_VERSION)
    {
      u8 version[2] = { 0, BGP_VERSION };

      bgp_conn_error (c, BGP_ERR_OPEN_VERSION, version, sizeof (version));
      return;
    }

  /* the extended optional parameters of RFC 9072 */
  if (n_params == BGP_OPEN_EXT_PARAMS && len >= sizeof (*o) + 3 && param[0] == BGP_OPEN_EXT_PARAMS)
    {
      n_params = clib_net_to_host_u16 (*(u16u *) (param + 1));
      param += 3;
      hdr_len = 3;
      ext = 1;
    }

  if (param + n_params != msg + len)
    {
      bgp_conn_error (c, BGP_ERR_OPEN, 0, 0);
      return;
    }

  while (n_params)
    {
      u32 param_len, n;
      u8 *cap;

      if (n_params < hdr_len)
	goto bad_open;
      param_len = ext ? clib_net_to_host_u16 (*(u16u *) (param + 1)) : param[1];
      if (hdr_len + param_len > n_params)
	goto bad_open;

      if (param[0] != BGP_OPEN_PARAM_CAPABILITIES)
	{
	  bgp_conn_error (c, BGP_ERR_OPEN_PARAM, 0, 0);
	  return;
	}

      for (cap = param + hdr_len, n = param_len; n; n -= 2 + cap[1], cap += 2 + cap[1])
	{
	  if (n < 2 || n < 2 + cap[1])
	    goto bad_open;

	  if (cap[0] == BGP_CAP_MP && cap[1] == 4)
	    {
	      bgp_af_t af =
		bgp_af_from_afi_safi (clib_net_to_host_u16 (*(u16u *) (cap + 2)), cap[5]);

	      caps |= BGP_PEER_CAP_MP;
	      if (af < BGP_N_AFS)
		peer_afs |= 1 << af;
	    }
	  else if (cap[0] == BGP_CAP_ROUTE_REFRESH)
	    caps |= BGP_PEER_CAP_ROUTE_REFRESH;
	  else if (cap[0] == BGP_CAP_EXTENDED_NEXTHOP)
	    for (u32 i = 2; i + 6 <= 2 + cap[1]; i += 6)
	      {
		u16 afi = clib_net_to_host_u16 (*(u16u *) (cap + i));
		u16 safi = clib_net_to_host_u16 (*(u16u *) (cap + i + 2));
		u16 nh_afi = clib_net_to_host_u16 (*(u16u *) (cap + i + 4));

		if (safi <= 255 && bgp_af_from_afi_safi (afi, safi) == BGP_AF_IP4_UNICAST &&
		    nh_afi == bgp_af_afi (BGP_AF_IP6_UNICAST))
		  ext_nh = 1;
	      }
	  else if (cap[0] == BGP_CAP_AS4 && cap[1] == 4)
	    {
	      caps |= BGP_PEER_CAP_AS4;
	      as4 = clib_net_to_host_u32 (*(u32u *) (cap + 2));
	    }
	  else if (cap[0] == BGP_CAP_GRACEFUL_RESTART && cap[1] >= 2)
	    {
	      caps |= BGP_PEER_CAP_GRACEFUL_RESTART;
	      gr_restart_time =
		clib_net_to_host_u16 (*(u16u *) (cap + 2)) & BGP_GR_MAX_RESTART_TIME;
	      for (u32 i = 4; i + 4 <= 2 + cap[1]; i += 4)
		{
		  bgp_af_t af =
		    bgp_af_from_afi_safi (clib_net_to_host_u16 (*(u16u *) (cap + i)), cap[i + 2]);

		  if (af >= BGP_N_AFS)
		    continue;
		  gr_afs |= 1 << af;
		  if (cap[i + 3] & BGP_GR_AF_F_FORWARDING)
		    gr_forwarding_afs |= 1 << af;
		}
	    }
	  else if (cap[0] == BGP_CAP_EXTENDED_MESSAGE)
	    caps |= BGP_PEER_CAP_EXTENDED_MESSAGE;
	  else if (cap[0] == BGP_CAP_ENHANCED_ROUTE_REFRESH)
	    caps |= BGP_PEER_CAP_ENHANCED_ROUTE_REFRESH;
	  else if (cap[0] == BGP_CAP_LLGR)
	    {
	      caps |= BGP_PEER_CAP_LLGR;
	      for (u32 i = 2; i + 7 <= 2 + cap[1]; i += 7)
		{
		  bgp_af_t af =
		    bgp_af_from_afi_safi (clib_net_to_host_u16 (*(u16u *) (cap + i)), cap[i + 2]);
		  u32 secs = cap[i + 4] << 16 | cap[i + 5] << 8 | cap[i + 6];

		  if (af >= BGP_N_AFS || secs == 0)
		    continue;
		  llgr_afs |= 1 << af;
		  llgr_time[af] = secs;
		  if (cap[i + 3] & BGP_LLGR_AF_F_FORWARDING)
		    llgr_forwarding_afs |= 1 << af;
		}
	    }
	  else if (cap[0] == BGP_CAP_ADD_PATH)
	    for (u32 i = 2; i + 4 <= 2 + cap[1]; i += 4)
	      {
		bgp_af_t af =
		  bgp_af_from_afi_safi (clib_net_to_host_u16 (*(u16u *) (cap + i)), cap[i + 2]);

		if (af >= BGP_N_AFS)
		  continue;
		if (cap[i + 3] & BGP_ADD_PATH_SEND)
		  add_path_send |= 1 << af;
		if (cap[i + 3] & BGP_ADD_PATH_RECEIVE)
		  add_path_receive |= 1 << af;
	      }
	}

      param += hdr_len + param_len;
      n_params -= hdr_len + param_len;
    }

  remote_as = caps & BGP_PEER_CAP_AS4 ? as4 : clib_net_to_host_u16 (o->my_as);
  if (remote_as != p->cfg.remote_as)
    {
      bgp_log_info ("peer %U: AS %u, expected %u", format_bgp_peer, p, remote_as, p->cfg.remote_as);
      bgp_conn_error (c, BGP_ERR_OPEN_PEER_AS, 0, 0);
      return;
    }

  if (hold_time == 1 || hold_time == 2)
    {
      bgp_conn_error (c, BGP_ERR_OPEN_HOLD_TIME, 0, 0);
      return;
    }

  /* the identifiers of the speakers of an AS differ, RFC 6286 */
  if (o->bgp_id == 0 || (bgp_peer_is_ibgp (p) && o->bgp_id == p->local_id.as_u32))
    {
      bgp_conn_error (c, BGP_ERR_OPEN_BGP_ID, 0, 0);
      return;
    }

  /* a speaker without multiprotocol extensions has IPv4 unicast, RFC 4760 */
  if ((caps & BGP_PEER_CAP_MP) == 0)
    peer_afs = 1 << BGP_AF_IP4_UNICAST;

  vec_free (c->open_rx);
  vec_add (c->open_rx, msg, len);
  c->remote_as = remote_as;
  c->remote_id.as_u32 = o->bgp_id;
  c->caps = caps;
  c->afs = bgp_peer_afs (p) & peer_afs;
  /* the path identifiers go where one side sends and the other receives
     them, RFC 7911 section 4 */
  if (p->cfg.add_path & BGP_ADD_PATH_RECEIVE)
    c->add_path_rx = c->afs & add_path_send;
  if (p->cfg.add_path & BGP_ADD_PATH_SEND)
    c->add_path_tx = c->afs & add_path_receive;
  c->ext_nh = ext_nh && bgp_peer_ext_nh (p) && (c->afs & 1 << BGP_AF_IP4_UNICAST);
  c->gr_restart_time = gr_restart_time;
  c->gr_afs = gr_afs;
  c->gr_forwarding_afs = gr_forwarding_afs;
  /* it is ignored without graceful restart, RFC 9494 section 4.1 */
  if ((caps & BGP_PEER_CAP_GRACEFUL_RESTART) == 0 || p->cfg.no_graceful_restart)
    c->caps &= ~BGP_PEER_CAP_LLGR;
  if (c->caps & BGP_PEER_CAP_LLGR)
    {
      c->llgr_afs = llgr_afs;
      c->llgr_forwarding_afs = llgr_forwarding_afs;
      clib_memcpy (c->llgr_time, llgr_time, sizeof (llgr_time));
    }
  c->hold_time = clib_min (hold_time, bgp_peer_hold_time (p));
  c->keepalive = c->hold_time / 3;
  if (p->cfg.keepalive)
    c->keepalive = clib_min (c->keepalive, p->cfg.keepalive);
  if (c->hold_time)
    c->keepalive = clib_max (c->keepalive, 1);

  if (bgp_conn_collision (c) == 0)
    return;

  bgp_send_keepalive (c);
  c->state = BGP_STATE_OPENCONFIRM;
  bgp_conn_set_hold_timer (c, c->hold_time);
  c->keepalive_at = c->keepalive ? bgp_now () + c->keepalive : 0;
  return;

bad_open:
  bgp_conn_error (c, BGP_ERR_OPEN, 0, 0);
}

static void
bgp_conn_established (bgp_conn_t *c)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_conn_t *other = bgp_peer_conn (p, !c->is_outgoing);

  if (other)
    bgp_conn_drop (other, BGP_ERR_CEASE_COLLISION);

  c->state = BGP_STATE_ESTABLISHED;
  p->connect_retry_at = 0;
  p->established_at = bgp_now ();
  p->n_established++;
  p->established_conn = c - bgp_main.conns;
  p->remote_id = c->remote_id;

  /* the stale paths stay until the End-of-RIB of their family, if the peer
     preserved its forwarding state, RFC 4724 section 4.2 */
  if (p->stale_afs)
    {
      bgp_speaker_config_t *sc = bgp_speaker_config (p->cfg.table_id);
      u8 keep = c->afs & (c->caps & BGP_PEER_CAP_GRACEFUL_RESTART ? c->gr_forwarding_afs : 0);

      /* after the restart time the capability of RFC 9494 tells it */
      keep &= ~p->llgr_active_afs;
      keep |= p->llgr_active_afs & c->afs & c->llgr_forwarding_afs;
      bgp_peer_flush_stale (p, ~keep);
      p->llgr_active_afs = p->llgr_start_afs = 0;
      p->restart_expires = 0;
      if (p->stale_afs)
	p->stale_expires = bgp_now () + (sc->stale_time ? sc->stale_time : BGP_DEFAULT_STALE_TIME);
    }

  bgp_log_notice ("peer %U is up, AS %u router ID %U %U", format_bgp_peer, p, c->remote_as,
		  format_ip4_address, &c->remote_id, format_bgp_afs, c->afs);
  bgp_bmp_peer_up (c);
  bgp_api_neighbor_event (c, 1);
  bgp_peer_bfd_start (p, c);
  bgp_rib_conn_up (c);
}

/* the text of a shutdown or a reset, RFC 9003, what is not UTF-8 or can not be
   printed is a dot */
static u8 *
bgp_shutdown_message_parse (u8 *data, u32 len)
{
  u8 *s = 0;

  if (len == 0 || data[0] == 0 || data[0] > len - 1)
    return 0;
  len = data[0];
  data++;
  for (u32 i = 0, n; i < len; i += n)
    {
      u8 c = data[i];

      n = c < 0x80 ? 1 : c >= 0xc2 && c < 0xe0 ? 2 : c >= 0xe0 && c < 0xf0 ? 3 : 4;
      if (i + n > len || c > 0xf4 || (c >= 0x80 && c < 0xc2))
	n = 0;
      for (u32 j = 1; j < n; j++)
	if ((data[i + j] & 0xc0) != 0x80)
	  n = 0;
      /* neither the long forms nor the surrogates and what is above U+10FFFF */
      if ((n == 3 && ((c == 0xe0 && data[i + 1] < 0xa0) || (c == 0xed && data[i + 1] >= 0xa0))) ||
	  (n == 4 && ((c == 0xf0 && data[i + 1] < 0x90) || (c == 0xf4 && data[i + 1] >= 0x90))) ||
	  (n == 2 && c == 0xc2 && data[i + 1] < 0xa0) || c < ' ' || c == 0x7f)
	n = 0;
      if (n)
	vec_add (s, data + i, n);
      else
	vec_add1 (s, '.');
      n = clib_max (n, 1);
    }
  return s;
}

static void
bgp_notification_input (bgp_conn_t *c, u8 *msg, u32 len)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_notification_t *n = (bgp_notification_t *) msg;

  p->last_error = n->code << 8 | n->subcode;
  p->last_error_sent = 0;
  vec_free (p->last_message);
  if (p->last_error == BGP_ERR_CEASE_SHUTDOWN || p->last_error == BGP_ERR_CEASE_RESET)
    p->last_message = bgp_shutdown_message_parse (msg + sizeof (*n), len - sizeof (*n));
  bgp_log_info ("peer %U: %U received%s%v", format_bgp_peer, p, format_bgp_error, p->last_error,
		p->last_message ? ": " : "", p->last_message);
  vec_free (c->notification);
  vec_add (c->notification, msg, len);
  c->notification_sent = 0;
  bgp_conn_down (c);
}

/* returns 0 if the header is bad, the connection is closed then */
static int
bgp_header_check (bgp_conn_t *c, bgp_header_t *h)
{
  static const u16 min_len[BGP_N_MSG_TYPES] = {
    [BGP_MSG_OPEN] = BGP_OPEN_MIN_LEN,		[BGP_MSG_UPDATE] = BGP_UPDATE_MIN_LEN,
    [BGP_MSG_NOTIFICATION] = BGP_NOTIF_MIN_LEN, [BGP_MSG_KEEPALIVE] = BGP_HDR_LEN,
    [BGP_MSG_ROUTE_REFRESH] = BGP_RR_LEN,
  };
  u16 len = clib_net_to_host_u16 (h->length);
  /* RFC 8654 section 4 */
  u32 max_len = c->caps & BGP_PEER_CAP_EXTENDED_MESSAGE && h->type != BGP_MSG_OPEN &&
		    h->type != BGP_MSG_KEEPALIVE ?
		  BGP_MAX_EXT_MSG_LEN :
		  BGP_MAX_MSG_LEN;

  for (int i = 0; i < sizeof (h->marker); i++)
    if (h->marker[i] != 0xff)
      {
	bgp_conn_error (c, BGP_ERR_HDR_SYNC, 0, 0);
	return 0;
      }

  if (h->type == 0 || h->type >= BGP_N_MSG_TYPES)
    {
      bgp_conn_error (c, BGP_ERR_HDR_TYPE, &h->type, 1);
      return 0;
    }

  /* a ROUTE-REFRESH which is too long has its own error with RFC 7313 */
  if (len < min_len[h->type] || len > max_len ||
      (h->type == BGP_MSG_KEEPALIVE && len != BGP_HDR_LEN) ||
      (h->type == BGP_MSG_ROUTE_REFRESH && len != BGP_RR_LEN &&
       (c->caps & BGP_PEER_CAP_ENHANCED_ROUTE_REFRESH) == 0))
    {
      bgp_conn_error (c, BGP_ERR_HDR_LENGTH, (u8 *) &h->length, sizeof (h->length));
      return 0;
    }

  return 1;
}

/* returns 0 if the connection is closed */
static int
bgp_msg_input (bgp_conn_t *c, u8 *msg, u32 len)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  u32 ci = c - bm->conns;
  u8 type = ((bgp_header_t *) msg)->type;

  p->n_msgs_in[type]++;

  /* KEEPALIVE and UPDATE restart the hold timer, RFC 4271 section 4.4 */
  if (c->state >= BGP_STATE_OPENCONFIRM)
    bgp_conn_set_hold_timer (c, c->hold_time);

  switch (type)
    {
    case BGP_MSG_OPEN:
      bgp_open_input (c, msg, len);
      break;

    case BGP_MSG_KEEPALIVE:
      if (c->state == BGP_STATE_OPENSENT)
	bgp_conn_fsm_error (c);
      else if (c->state == BGP_STATE_OPENCONFIRM)
	bgp_conn_established (c);
      break;

    case BGP_MSG_NOTIFICATION:
      bgp_notification_input (c, msg, len);
      break;

    case BGP_MSG_UPDATE:
      if (c->state != BGP_STATE_ESTABLISHED)
	bgp_conn_fsm_error (c);
      else
	bgp_update_input (c, msg, len);
      break;

    case BGP_MSG_ROUTE_REFRESH:
      if (c->state != BGP_STATE_ESTABLISHED)
	bgp_conn_fsm_error (c);
      else
	bgp_route_refresh_input (c, msg, len);
      break;
    }

  return pool_is_free_index (bm->conns, ci) == 0 && bgp_conn_get (ci)->sh != SESSION_INVALID_HANDLE;
}

/* returns 0 if the connection is closed */
int
bgp_conn_input (bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  u32 ci = c - bm->conns, off = 0;

  bgp_session_read (c, BGP_RX_BUDGET);

  while (vec_len (c->rx) - off >= BGP_HDR_LEN)
    {
      bgp_header_t *h = (bgp_header_t *) (c->rx + off);
      u16 len = clib_net_to_host_u16 (h->length);

      if (bgp_header_check (c, h) == 0)
	return 0;
      if (vec_len (c->rx) - off < len)
	break;
      if (bgp_msg_input (c, c->rx + off, len) == 0)
	return 0;

      c = bgp_conn_get (ci);
      off += len;
    }

  vec_delete (c->rx, off, 0);

  if (svm_fifo_max_dequeue_cons (c->rx_fifo) && c->in_rx_queue == 0)
    {
      c->in_rx_queue = 1;
      vec_add1 (bm->rx_queue, ci);
    }

  return 1;
}

f64
bgp_timers_run (f64 now)
{
  bgp_main_t *bm = &bgp_main;
  u32 *expired = 0, *full = 0, *i;
  f64 next = 0;
  bgp_conn_t *c;
  bgp_peer_t *p;

  pool_foreach (c, bm->conns)
    {
      if (c->tx_overflow && c->client_index == ~0)
	vec_add1 (full, c - bm->conns);
      else if (c->hold_expires && now >= c->hold_expires)
	vec_add1 (expired, c - bm->conns);
      else if (c->keepalive_at && now >= c->keepalive_at)
	{
	  bgp_send_keepalive (c);
	  c->keepalive_at = now + c->keepalive;
	}
      if (c->refresh_expires && now >= c->refresh_expires)
	{
	  bgp_log_info ("peer %U: route refresh timed out", format_bgp_peer,
			bgp_peer_get (c->peer_index));
	  bgp_rib_peer_flush_stale (c->peer_index, c->refresh_rx_afs);
	  c->refresh_rx_afs = 0;
	  c->refresh_expires = 0;
	}
    }

  vec_foreach (i, expired)
    {
      c = bgp_conn_get (*i);
      bgp_log_info ("peer %U: hold timer expired", format_bgp_peer, bgp_peer_get (c->peer_index));
      bgp_conn_error (c, BGP_ERR_HOLD_TIMER, 0, 0);
    }
  vec_free (expired);

  vec_foreach (i, full)
    {
      c = bgp_conn_get (*i);
      bgp_log_warn ("peer %U: it does not read what VPP sends, %U wait", format_bgp_peer,
		    bgp_peer_get (c->peer_index), format_memory_size, (uword) BGP_TX_MAX);
      bgp_conn_error (c, BGP_ERR_CEASE_RESOURCES, 0, 0);
    }
  vec_free (full);

  pool_foreach (p, bm->peers)
    if (p->connect_retry_at && now >= p->connect_retry_at)
      bgp_peer_connect (p);

  /* the session closes when BFD found the peer down, RFC 9384 */
  pool_foreach (p, bm->peers)
    if (p->bfd_failed)
      {
	p->bfd_failed = 0;
	bgp_log_notice ("peer %U: BFD is down", format_bgp_peer, p);
	if (p->established_conn != ~0)
	  bgp_conn_error (bgp_conn_get (p->established_conn), BGP_ERR_CEASE_BFD_DOWN, 0, 0);
      }

  pool_foreach (p, bm->peers)
    if (p->prefix_restart_at && now >= p->prefix_restart_at)
      {
	bgp_log_info ("peer %U: starts again after too many routes", format_bgp_peer, p);
	p->over_prefix_limit = 0;
	p->prefix_restart_at = 0;
	bgp_peer_down (p, 0);
      }

  pool_foreach (p, bm->peers)
    {
      u8 afs = p->llgr_start_afs;

      if (p->stale_expires && now >= p->stale_expires)
	{
	  bgp_log_info ("peer %U: graceful restart timed out", format_bgp_peer, p);
	  bgp_peer_flush_stale (p, p->stale_afs);
	}
      if (p->restart_expires && now >= p->restart_expires)
	{
	  bgp_log_info ("peer %U: graceful restart timed out", format_bgp_peer, p);
	  p->restart_expires = 0;
	  afs = p->stale_afs & ~p->llgr_active_afs;
	}
      if (afs)
	{
	  p->llgr_start_afs = 0;
	  bgp_peer_llgr_start (p, afs);
	}
      for (int af = 0; af < BGP_N_AFS; af++)
	if (p->llgr_active_afs & 1 << af && now >= p->llgr_expires[af])
	  {
	    bgp_log_info ("peer %U: its long-lived routes of %U timed out", format_bgp_peer, p,
			  format_bgp_afs, 1 << af);
	    bgp_peer_flush_stale (p, 1 << af);
	  }
    }

#define _(t)                                                                                       \
  if ((t) && (next == 0 || (t) < next))                                                            \
    next = (t);
  pool_foreach (c, bm->conns)
    {
      _ (c->hold_expires)
      _ (c->keepalive_at)
      _ (c->refresh_expires)
    }
  pool_foreach (p, bm->peers)
    {
      _ (p->connect_retry_at)
      _ (p->restart_expires)
      _ (p->stale_expires)
      _ (p->prefix_restart_at)
      for (int af = 0; af < BGP_N_AFS; af++)
	_ (p->llgr_active_afs & 1 << af ? p->llgr_expires[af] : 0)
    }
#undef _

  return next;
}

/* the peer is in another member AS of the confederation of the speaker */
static u8
bgp_peer_confed (bgp_peer_t *p, bgp_speaker_config_t *sc)
{
  if (sc->confed_id == 0 || p->cfg.remote_as == sc->asn)
    return 0;
  for (int i = 0; i < sc->n_confed_peers; i++)
    if (sc->confed_peers[i] == p->cfg.remote_as)
      return 1;
  return 0;
}

/* what the peer has from the speaker. A peer with its own local AS sees only
   that one, the confederation as well. */
static void
bgp_peer_set_local (bgp_peer_t *p)
{
  bgp_speaker_config_t *sc = bgp_speaker_config (p->cfg.table_id);

  p->local_id = sc->router_id;
  p->cluster_id = bgp_cluster_id (sc);
  if (p->cfg.local_as)
    {
      p->local_as = p->cfg.local_as;
      p->speaker_as = sc->confed_id ? sc->confed_id : sc->asn;
      p->confed_id = 0;
      p->is_confed = 0;
      return;
    }
  p->local_as = sc->asn;
  p->speaker_as = 0;
  p->confed_id = sc->confed_id;
  p->is_confed = bgp_peer_confed (p, sc);
}

static void
bgp_peer_start (bgp_peer_t *p)
{
  bgp_peer_set_local (p);
  p->state = BGP_STATE_IDLE;
  p->connect_retry_at = 0;
  p->over_prefix_limit = 0;
  p->prefix_restart_at = 0;
  p->prefix_warned = 0;
  if (p->cfg.shutdown)
    return;

  /* the process connects */
  p->state = BGP_STATE_ACTIVE;
  if (p->cfg.passive == 0)
    {
      p->connect_retry_at = bgp_now ();
      bgp_kick ();
    }
}

/* the message is one of RFC 9003 to the peer, 0 if there is none */
static void
bgp_peer_stop (bgp_peer_t *p, bgp_error_t err, u8 *message)
{
  u8 *data = 0;

  if (vec_len (message))
    {
      vec_add1 (data, vec_len (message));
      vec_append (data, message);
    }

  for (int i = 0; i < 2; i++)
    {
      bgp_conn_t *c = bgp_peer_conn (p, i);

      if (c == 0)
	continue;

      if (c->state == BGP_STATE_ESTABLISHED)
	bgp_log_notice ("peer %U is down", format_bgp_peer, p);
      if (c->state != BGP_STATE_CONNECT)
	{
	  bgp_send_notification (c, err, data, vec_len (data));
	  p->last_error = err;
	  p->last_error_sent = 1;
	  bgp_conn_free (c);
	}
      else
	bgp_conn_drop (c, err);
    }
  vec_free (data);

  bgp_peer_flush_stale (p, p->stale_afs);
  p->state = BGP_STATE_IDLE;
  p->connect_retry_at = 0;
}

void
bgp_peer_config_free (bgp_peer_config_t *cfg)
{
  vec_free (cfg->peer_group);
  vec_free (cfg->description);
  vec_free (cfg->shutdown_message);
  vec_free (cfg->import_policy);
  vec_free (cfg->export_policy);
  vec_zero (cfg->keys);
  vec_free (cfg->keys);
}

/* the address of the peer is set when the peer is added */
clib_error_t *
bgp_key_init (transport_ao_key_t *key, transport_ao_alg_t alg, u8 send_id, u8 recv_id, u8 *secret,
	      u8 exclude_options)
{
  if (vec_len (secret) == 0 || vec_len (secret) > TRANSPORT_AO_MAX_KEY_LEN)
    return clib_error_return (0, "the secret has to have 1 to %u bytes", TRANSPORT_AO_MAX_KEY_LEN);

  *key = (transport_ao_key_t) {
    .send_id = send_id,
    .recv_id = recv_id,
    .alg = alg,
    .flags = exclude_options ? TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS : 0,
    .key_len = vec_len (secret),
  };
  clib_memcpy (key->key, secret, key->key_len);
  return 0;
}

/* a group does not need a remote AS, its members may have their own */
clib_error_t *
bgp_peer_config_check (bgp_peer_config_t *cfg, int is_group)
{
  u32 asn = bgp_speaker_config (cfg->table_id)->asn;
  u32 local_as = cfg->local_as ? cfg->local_as : asn;
  transport_ao_key_t *k;

  if (cfg->remote_as == 0 && cfg->peer_group)
    return clib_error_return (0, "neither the peer nor its group has a remote AS");
  if ((cfg->remote_as == 0 && !is_group) || cfg->remote_as == BGP_AS_TRANS)
    return clib_error_return (0, "remote AS %u can not be used", cfg->remote_as);
  if (cfg->hold_time && cfg->hold_time < 3)
    return clib_error_return (0, "the hold time is 0 or at least 3 seconds");
  if (cfg->keepalive && cfg->hold_time && cfg->keepalive >= cfg->hold_time)
    return clib_error_return (0, "the keepalive time has to be lower than the hold time");
  if (cfg->ttl_security > 254)
    return clib_error_return (0, "ttl-security has 1 to 254 hops");
  if (cfg->afs >> BGP_N_AFS)
    return clib_error_return (0, "unknown address family");
  if (vec_len (cfg->shutdown_message) > BGP_MAX_SHUTDOWN_MESSAGE)
    return clib_error_return (0, "the shutdown message has more than %u octets",
			      BGP_MAX_SHUTDOWN_MESSAGE);
  if (cfg->allowas_in > BGP_MAX_ALLOWAS_IN)
    return clib_error_return (0, "allowas-in is at most %u", BGP_MAX_ALLOWAS_IN);
  if (cfg->local_as == 0 && (cfg->local_as_dual || cfg->local_as_prepend_in))
    return clib_error_return (0, "dual-as and prepend-inbound need a local AS of the peer");
  if (cfg->local_as == BGP_AS_TRANS)
    return clib_error_return (0, "local AS %u can not be used", cfg->local_as);

  /* the rest depends on the VRF, which a group does not have */
  if (!is_group)
    {
      if (cfg->local_as && cfg->remote_as == asn && cfg->local_as != asn)
	return clib_error_return (0, "a peer in the AS of the speaker has no other local AS");
      if (cfg->route_reflector_client && cfg->remote_as != local_as)
	return clib_error_return (0, "a route reflector client is an iBGP peer");
      if (cfg->remove_private_as && cfg->remote_as == local_as)
	return clib_error_return (0, "the private ASNs are removed only for an eBGP peer");
    }

  vec_foreach (k, cfg->keys)
    if (k->alg == TRANSPORT_AO_ALG_TCP_MD5 && vec_len (cfg->keys) > 1)
      return clib_error_return (0, "a peer with a TCP-MD5 key has no other keys");

  if (cfg->bfd)
    return bgp_bfd_enable ();
  return 0;
}

void
bgp_peer_config_copy (bgp_peer_config_t *dst, bgp_peer_config_t *src)
{
  transport_ao_key_t *k;

  *dst = *src;
  dst->peer_group = vec_dup (src->peer_group);
  dst->description = vec_dup (src->description);
  dst->shutdown_message = vec_dup (src->shutdown_message);
  dst->import_policy = vec_dup (src->import_policy);
  dst->export_policy = vec_dup (src->export_policy);
  dst->keys = vec_dup (src->keys);

  /* the keys are for the address of the peer */
  vec_foreach (k, dst->keys)
    {
      k->is_ip4 = ip_addr_version (&dst->addr) == AF_IP4;
      k->peer_len = k->is_ip4 ? 32 : 128;
      ip_address_to_46 (&dst->addr, &k->peer);
    }
}

/* 1 if the connections of the peer do not change, but for their keys if
   ignore_keys is set */
static int
bgp_peer_config_equal (bgp_peer_config_t *a, bgp_peer_config_t *b, int ignore_keys)
{
  return a->remote_as == b->remote_as && ip_address_cmp (&a->local_addr, &b->local_addr) == 0 &&
	 a->hold_time == b->hold_time && a->keepalive == b->keepalive &&
	 a->connect_retry == b->connect_retry && a->ttl_security == b->ttl_security &&
	 a->afs == b->afs && a->passive == b->passive && a->shutdown == b->shutdown &&
	 a->route_reflector_client == b->route_reflector_client &&
	 a->no_graceful_restart == b->no_graceful_restart && a->add_path == b->add_path &&
	 a->local_as == b->local_as && a->local_as_dual == b->local_as_dual &&
	 a->local_as_prepend_in == b->local_as_prepend_in &&
	 (ignore_keys ||
	  (vec_len (a->keys) == vec_len (b->keys) &&
	   (vec_len (a->keys) == 0 ||
	    memcmp (a->keys, b->keys, vec_len (a->keys) * sizeof (a->keys[0])) == 0)));
}

/* the key of keys with the KeyIDs of k, 0 if there is none */
static transport_ao_key_t *
bgp_key_find (transport_ao_key_t *keys, transport_ao_key_t *k)
{
  transport_ao_key_t *i;

  vec_foreach (i, keys)
    if (i->send_id == k->send_id && i->recv_id == k->recv_id)
      return i;
  return 0;
}

/* The TCP-AO keys of the peer change on its established connection
   without a restart, RFC 5925 section 7.5.2, if nothing else of the
   connections changes and the peer has no other. Returns 1 if they do. */
static int
bgp_peer_keys_change (bgp_peer_t *p, bgp_peer_config_t *new)
{
  transport_ao_key_t *k, *o, *add = 0, *del = 0;
  u8 flags = TRANSPORT_AO_KEY_F_CURRENT | TRANSPORT_AO_KEY_F_RNEXT;

  if (!bgp_peer_config_equal (&p->cfg, new, 1 /* ignore_keys */) || p->established_conn == ~0 ||
      (p->conn_by_dir[0] != ~0 && p->conn_by_dir[1] != ~0) || vec_len (p->cfg.keys) == 0 ||
      vec_len (new->keys) == 0)
    return 0;

  /* an MD5 key does not change on a connection */
  vec_foreach (k, p->cfg.keys)
    if (k->alg == TRANSPORT_AO_ALG_TCP_MD5)
      return 0;
  vec_foreach (k, new->keys)
    if (k->alg == TRANSPORT_AO_ALG_TCP_MD5)
      return 0;

  /* a key with the KeyIDs of an old one only changes its flags */
  vec_foreach (k, new->keys)
    {
      o = bgp_key_find (p->cfg.keys, k);
      if (o && (o->alg != k->alg || (o->flags & ~flags) != (k->flags & ~flags) ||
		o->key_len != k->key_len || memcmp (o->key, k->key, k->key_len)))
	{
	  vec_zero (add);
	  vec_free (add);
	  return 0;
	}
      vec_add1 (add, *k);
    }
  vec_foreach (k, p->cfg.keys)
    if (bgp_key_find (new->keys, k) == 0)
      vec_add1 (del, *k);

  /* the first key is the preferred one, a new connection starts with it.
     The peer is asked to send with it, RNextKeyID, and the connection sends
     with the key the peer asks for. */
  if (bgp_key_find (p->cfg.keys, add) != p->cfg.keys)
    add[0].flags |= TRANSPORT_AO_KEY_F_RNEXT;

  bgp_log_info ("peer %U: %u keys added or updated, %u deleted", format_bgp_peer, p, vec_len (add),
		vec_len (del));
  bgp_session_set_keys (bgp_conn_get (p->established_conn), add, del);
  return 1;
}

/* The checks of the received routes change without a restart if the peer sends
   its routes again when it is asked, returns 0 if it does not */
static int
bgp_peer_recheck (bgp_peer_t *p, bgp_peer_config_t *new)
{
  bgp_conn_t *c;

  if (p->established_conn == ~0 ||
      (p->cfg.allowas_in == new->allowas_in && p->cfg.no_first_as_check == new->no_first_as_check))
    return 1;

  c = bgp_conn_get (p->established_conn);
  if ((c->caps & BGP_PEER_CAP_ROUTE_REFRESH) == 0)
    return 0;
  for (int af = 0; af < BGP_N_AFS; af++)
    if (c->afs & 1 << af)
      bgp_route_refresh_send (c, af, BGP_RR_REQUEST);
  return 1;
}

/* own has what the peer has itself, the rest is from its group. The peer is a
   dynamic neighbor if it is added for a listen range. */
clib_error_t *
bgp_peer_set (bgp_peer_config_t *own, bgp_listen_range_t *range)
{
  bgp_peer_config_t merged = *own, *cfg = &merged, new_own;
  bgp_main_t *bm = &bgp_main;
  fib_protocol_t proto = ip_address_family_to_fib_proto (ip_addr_version (&cfg->addr));
  u32 fib_index = fib_table_find (proto, cfg->table_id);
  bgp_peer_config_t new;
  clib_error_t *err;
  bgp_peer_t *p;

  if (bm->is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");
  err = bgp_peer_group_merge (cfg, own);
  if (err)
    return err;
  if (fib_index == ~0)
    return clib_error_return (0, "the %U table %u does not exist", format_fib_protocol, proto,
			      cfg->table_id);
  if (ip_address_is_zero (&cfg->addr))
    return clib_error_return (0, "the address of the peer can not be 0");
  if (!ip_address_is_zero (&cfg->local_addr) &&
      ip_addr_version (&cfg->local_addr) != ip_addr_version (&cfg->addr))
    return clib_error_return (0, "the local address is not of the family of the peer");

  /* a link-local address is on a link, RFC 4291 */
  if (ip_addr_version (&cfg->addr) == AF_IP6 &&
      ip6_address_is_link_local_unicast (&ip_addr_v6 (&cfg->addr)))
    {
      if (cfg->sw_if_index == ~0)
	return clib_error_return (0, "a peer on a link-local address needs its interface");
      if (fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP6, cfg->sw_if_index) != fib_index)
	return clib_error_return (0, "the interface is not in the table %u", cfg->table_id);
    }
  else if (cfg->sw_if_index != ~0)
    return clib_error_return (0, "only a peer on a link-local address has an interface");

  err = bgp_peer_config_check (cfg, 0 /* is_group */);
  if (err)
    return err;

  /* own may be that of the peer */
  bgp_peer_config_copy (&new, cfg);
  bgp_peer_config_copy (&new_own, own);
  p = bgp_peer_find_by_config (&cfg->addr, cfg->table_id, cfg->sw_if_index);

  if (p == 0)
    {
      pool_get_zero (bm->peers, p);
      p->conn_by_dir[0] = p->conn_by_dir[1] = p->established_conn = ~0;
      p->fib_index = fib_index;
      p->cfg = new;
      p->own = new_own;
      if (range)
	{
	  p->is_dynamic = 1;
	  p->range_pfx = range->pfx;
	}
      bgp_log_info ("peer %U added, AS %u", format_bgp_peer, p, new.remote_as);
      bgp_listeners_update ();
      bgp_peer_start (p);
      return 0;
    }

  bgp_peer_config_free (&p->own);
  p->own = new_own;

  /* the description, the policies, what else changes the advertised routes,
     the maximum number of prefixes, BFD and the TCP-AO keys change without a
     restart, a peer which was over the limit starts again */
  /* coverity[tainted_scalar] - the keys are set by the administrator */
  if ((bgp_peer_config_equal (&p->cfg, &new, 0 /* ignore_keys */) ||
       bgp_peer_keys_change (p, &new)) &&
      bgp_peer_recheck (p, &new))
    {
      int import_changed = !vec_is_equal (p->cfg.import_policy, new.import_policy);
      int export_changed = !vec_is_equal (p->cfg.export_policy, new.export_policy) ||
			   p->cfg.next_hop_self != new.next_hop_self ||
			   p->cfg.remove_private_as != new.remove_private_as ||
			   p->cfg.allowas_out != new.allowas_out ||
			   p->cfg.advertisement_interval != new.advertisement_interval;
      int keys_changed = !bgp_peer_config_equal (&p->cfg, &new, 0 /* ignore_keys */);
      int bfd_changed = p->cfg.bfd != new.bfd || p->cfg.bfd_interval != new.bfd_interval ||
			p->cfg.bfd_multiplier != new.bfd_multiplier;

      bgp_peer_config_free (&p->cfg);
      p->cfg = new;
      /* the connections which are accepted from now on take the new keys */
      if (keys_changed)
	bgp_listeners_update ();
      if (import_changed)
	bgp_rib_peer_reimport (p - bm->peers);
      if (export_changed)
	bgp_rib_peer_reexport (p - bm->peers);
      if (p->over_prefix_limit)
	bgp_peer_start (p);
      else
	bgp_peer_prefix_check (p);
      if (bfd_changed && p->established_conn != ~0)
	{
	  bgp_peer_bfd_stop (p);
	  bgp_peer_bfd_start (p, bgp_conn_get (p->established_conn));
	}
      bgp_kick ();
      return 0;
    }

  if (new.shutdown && !p->cfg.shutdown)
    bgp_peer_stop (p, BGP_ERR_CEASE_SHUTDOWN, new.shutdown_message);
  else
    bgp_peer_stop (p, BGP_ERR_CEASE_CONFIG_CHANGE, 0);
  bgp_peer_config_free (&p->cfg);
  p->cfg = new;
  bgp_listeners_update ();
  bgp_peer_start (p);
  return 0;
}

clib_error_t *
bgp_peer_add (bgp_peer_config_t *own)
{
  clib_error_t *err = bgp_peer_set (own, 0);
  bgp_peer_t *p;

  if (err)
    return err;

  /* a dynamic neighbor stays from now on */
  p = bgp_peer_find_by_config (&own->addr, own->table_id, own->sw_if_index);
  if (p && p->is_dynamic)
    {
      p->is_dynamic = 0;
      bgp_listeners_update ();
    }
  return 0;
}

void
bgp_peer_free (bgp_peer_t *p)
{
  bgp_peer_stop (p, BGP_ERR_CEASE_DECONFIGURED, 0);
  bgp_damp_peer_del (p - bgp_main.peers);
  bgp_log_info ("peer %U deleted", format_bgp_peer, p);
  bgp_peer_config_free (&p->cfg);
  bgp_peer_config_free (&p->own);
  bgp_stats_peer_del (p);
  vec_free (p->last_message);
  pool_put (bgp_main.peers, p);
}

clib_error_t *
bgp_peer_del (ip_address_t *addr, u32 table_id, u32 sw_if_index)
{
  bgp_peer_t *p = bgp_peer_find_by_config (addr, table_id, sw_if_index);

  if (p == 0)
    return clib_error_return (0, "peer %U in table %u not found", format_ip_address, addr,
			      table_id);

  bgp_peer_free (p);
  bgp_listeners_update ();
  return 0;
}

clib_error_t *
bgp_peer_clear (ip_address_t *addr, u32 table_id, u32 sw_if_index, u8 *message)
{
  bgp_peer_t *p = bgp_peer_find_by_config (addr, table_id, sw_if_index);

  if (p == 0)
    return clib_error_return (0, "peer %U in table %u not found", format_ip_address, addr,
			      table_id);
  if (vec_len (message) > BGP_MAX_SHUTDOWN_MESSAGE)
    return clib_error_return (0, "the message has more than %u octets", BGP_MAX_SHUTDOWN_MESSAGE);

  bgp_peer_stop (p, BGP_ERR_CEASE_RESET, message);
  bgp_peer_start (p);
  return 0;
}

/* restarts the peers whose ASN or router ID changed */
void
bgp_peers_update_local (void)
{
  bgp_peer_t *p;

  pool_foreach (p, bgp_main.peers)
    {
      bgp_peer_t upd = *p;

      bgp_peer_set_local (&upd);
      if (upd.local_as == p->local_as && upd.speaker_as == p->speaker_as &&
	  upd.local_id.as_u32 == p->local_id.as_u32 &&
	  upd.cluster_id.as_u32 == p->cluster_id.as_u32 && upd.confed_id == p->confed_id &&
	  upd.is_confed == p->is_confed)
	continue;

      bgp_peer_stop (p, BGP_ERR_CEASE_CONFIG_CHANGE, 0);
      bgp_peer_start (p);
    }
}

void
bgp_peers_del_all (void)
{
  bgp_main_t *bm = &bgp_main;
  u32 *indices = 0, *i;
  bgp_peer_t *p;

  pool_foreach (p, bm->peers)
    vec_add1 (indices, p - bm->peers);
  vec_foreach (i, indices)
    bgp_peer_free (bgp_peer_get (*i));

  ASSERT (pool_elts (bm->conns) == 0);
  vec_free (indices);
}
