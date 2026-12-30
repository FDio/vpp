/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* The BGP Monitoring Protocol, RFC 7854. A station gets the sessions which come
   up and go down, the UPDATEs of the peers as they are received, first those
   which VPP has when the station connects, and the number of the routes. What
   the station sends is ignored. */

#include <vpp/app/version.h>
#include <bgp/bgp.h>

#define BGP_BMP_VERSION	 3
#define BGP_BMP_HDR_LEN	 6
#define BGP_BMP_PEER_LEN 42

/* the peer is in a VRF, whose table is the distinguisher */
#define BGP_BMP_PEER_TYPE_RD 1
/* flags of a peer: an IPv6 address, and AS_PATH with 2-octet ASNs */
#define BGP_BMP_PEER_F_IP6 0x80
#define BGP_BMP_PEER_F_AS2 0x20

/* reasons why a peer is down: the NOTIFICATION of VPP or of the peer, neither */
#define BGP_BMP_DOWN_SENT     1
#define BGP_BMP_DOWN_RECEIVED 3
#define BGP_BMP_DOWN_CLOSED   4

#define BGP_BMP_STAT_ROUTES    7
#define BGP_BMP_STAT_AF_ROUTES 9

/* seconds between the statistics */
#define BGP_BMP_STATS_INTERVAL 60
/* what waits for the station until the dump goes on, and the destinations
   which are looked at before the others get their turn */
#define BGP_BMP_DUMP_BACKLOG (1 << 20)
#define BGP_BMP_DUMP_BUDGET  1024

/* of the UPDATEs which the dump encodes */
static u32 bgp_bmp_dump_client, bgp_bmp_dump_conn;

static void
bgp_bmp_put16 (u8 **m, u16 v)
{
  v = clib_host_to_net_u16 (v);
  vec_add (*m, (u8 *) &v, 2);
}

static void
bgp_bmp_put32 (u8 **m, u32 v)
{
  v = clib_host_to_net_u32 (v);
  vec_add (*m, (u8 *) &v, 4);
}

static void
bgp_bmp_put64 (u8 **m, u64 v)
{
  v = clib_host_to_net_u64 (v);
  vec_add (*m, (u8 *) &v, 8);
}

static u8 *
bgp_bmp_start (bgp_bmp_msg_t type)
{
  u8 *m = 0;

  vec_validate (m, BGP_BMP_HDR_LEN - 1);
  m[0] = BGP_BMP_VERSION;
  m[5] = type;
  return m;
}

/* the per-peer header, RFC 7854 section 4.2 */
static void
bgp_bmp_put_peer (u8 **m, bgp_conn_t *c, u8 as2)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  f64 now = unix_time_now ();
  ip46_address_t addr;
  u8 *h;

  vec_add2 (*m, h, BGP_BMP_PEER_LEN);
  clib_memset (h, 0, BGP_BMP_PEER_LEN);
  if (p->cfg.table_id)
    {
      h[0] = BGP_BMP_PEER_TYPE_RD;
      *(u32u *) (h + 6) = clib_host_to_net_u32 (p->cfg.table_id);
    }
  h[1] = (ip_addr_version (&p->cfg.addr) == AF_IP6 ? BGP_BMP_PEER_F_IP6 : 0) |
	 (as2 ? BGP_BMP_PEER_F_AS2 : 0);
  /* an IPv4 address is in the last octets */
  ip_address_to_46 (&p->cfg.addr, &addr);
  clib_memcpy (h + 10, &addr, 16);
  *(u32u *) (h + 26) = clib_host_to_net_u32 (c->remote_as);
  *(u32u *) (h + 30) = c->remote_id.as_u32;
  *(u32u *) (h + 34) = clib_host_to_net_u32 ((u32) now);
  *(u32u *) (h + 38) = clib_host_to_net_u32 ((u32) ((now - (u32) now) * 1e6));
}

/* the message goes to the station, or to all with 0, and is freed */
static void
bgp_bmp_send (bgp_client_t *to, u8 *m)
{
  bgp_client_t *cl;

  *(u32u *) (m + 1) = clib_host_to_net_u32 (vec_len (m));
  pool_foreach (cl, bgp_main.clients)
    if (cl->type == BGP_CLIENT_BMP && cl->is_up && (to == 0 || cl == to))
      {
	bgp_client_send (cl, m, vec_len (m));
	cl->bmp.n_msgs[m[5]]++;
      }
  vec_free (m);
}

static void
bgp_bmp_send_peer_up (bgp_client_t *to, bgp_conn_t *c)
{
  u8 *m = bgp_bmp_start (BGP_BMP_PEER_UP);
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  u16 lcl_port = BGP_PORT, rmt_port = BGP_PORT;

  bgp_bmp_put_peer (&m, c, 0);
  vec_add (m, (u8 *) &c->lcl_ip, 16);
  /* the other port is not kept, 0 says that it is not known */
  if (c->is_outgoing)
    lcl_port = 0;
  else
    rmt_port = 0;
  bgp_bmp_put16 (&m, lcl_port);
  bgp_bmp_put16 (&m, rmt_port);
  vec_append (m, c->open_tx);
  vec_append (m, c->open_rx);
  /* the name of the VRF, RFC 9069 section 5.2.1, is its table */
  if (p->cfg.table_id)
    {
      u8 *name = format (0, "%u", p->cfg.table_id);

      bgp_bmp_put16 (&m, 3);
      bgp_bmp_put16 (&m, vec_len (name));
      vec_append (m, name);
      vec_free (name);
    }
  bgp_bmp_send (to, m);
}

/* the session is established */
void
bgp_bmp_peer_up (bgp_conn_t *c)
{
  if (bgp_main.n_bmp_up)
    bgp_bmp_send_peer_up (0, c);
}

/* the established session goes away */
void
bgp_bmp_peer_down (bgp_conn_t *c)
{
  bgp_client_t *cl;
  u8 *m, reason = BGP_BMP_DOWN_CLOSED;
  u32 i;

  if (bgp_main.n_bmp_up == 0)
    return;

  /* the routes of its next session are sent when they come */
  pool_foreach (cl, bgp_main.clients)
    if ((i = vec_search (cl->bmp.dump_peers, c->peer_index)) != ~0)
      vec_del1 (cl->bmp.dump_peers, i);

  if (c->notification)
    reason = c->notification_sent ? BGP_BMP_DOWN_SENT : BGP_BMP_DOWN_RECEIVED;
  m = bgp_bmp_start (BGP_BMP_PEER_DOWN);
  bgp_bmp_put_peer (&m, c, 0);
  vec_add1 (m, reason);
  vec_append (m, c->notification);
  bgp_bmp_send (0, m);
}

/* the peer sent the UPDATE */
void
bgp_bmp_update (bgp_conn_t *c, u8 *msg, u32 len)
{
  u8 *m;

  if (bgp_main.n_bmp_up == 0)
    return;
  m = bgp_bmp_start (BGP_BMP_ROUTE_MONITORING);
  bgp_bmp_put_peer (&m, c, (c->caps & BGP_PEER_CAP_AS4) == 0);
  vec_add (m, msg, len);
  bgp_bmp_send (0, m);
}

static void
bgp_bmp_dump_msg (void)
{
  bgp_main_t *bm = &bgp_main;
  u8 *m = bgp_bmp_start (BGP_BMP_ROUTE_MONITORING);

  bgp_bmp_put_peer (&m, bgp_conn_get (bgp_bmp_dump_conn), 0);
  vec_append (m, bm->msg);
  bgp_bmp_send (pool_elt_at_index (bm->clients, bgp_bmp_dump_client), m);
}

/* the paths of the destination as they were received, with 4-octet ASNs */
static void
bgp_bmp_dump_dest (bgp_client_t *cl, bgp_dest_t *d)
{
  bgp_path_t *path;
  u64 *keys = 0;

  vec_foreach (path, d->paths)
    {
      bgp_group_t g = { .as4 = 1, .ext_msg = 1 };
      bgp_conn_t *c;

      /* the peer sends a stale one again, or it goes away */
      if (path->from_table != ~0 || path->stale ||
	  vec_search (cl->bmp.dump_peers, path->peer_index) == ~0)
	continue;
      bgp_bmp_dump_conn = bgp_peer_get (path->peer_index)->established_conn;
      c = bgp_conn_get (bgp_bmp_dump_conn);
      g.add_path_tx = c->add_path_rx;
      vec_reset_length (keys);
      vec_add1 (keys, bgp_adj_out_key (d - bgp_main.dests, path->path_id));
      bgp_update_send (&g, 0, d->pfx.af, path->attr_in, keys);
    }
  vec_free (keys);
}

/* a part of the routes of the peers which were there before the station, a
   route which changes meanwhile is sent at once as well. Returns 1 if there is
   more to send now. */
static int
bgp_bmp_dump (bgp_client_t *cl)
{
  bgp_main_t *bm = &bgp_main;
  bgp_conn_t *c = bgp_conn_get (cl->conn_index);
  u32 budget = BGP_BMP_DUMP_BUDGET, *pi;

  if (vec_len (cl->bmp.dump_peers) == 0)
    return 0;

  bgp_bmp_dump_client = cl - bm->clients;
  bm->msg_tap = bgp_bmp_dump_msg;
  while (budget && cl->bmp.dump_next < pool_len (bm->dests) &&
	 vec_len (c->tx) < BGP_BMP_DUMP_BACKLOG)
    {
      if (!pool_is_free_index (bm->dests, cl->bmp.dump_next))
	bgp_bmp_dump_dest (cl, bgp_dest_get (cl->bmp.dump_next));
      cl->bmp.dump_next++;
      budget--;
    }

  if (cl->bmp.dump_next >= pool_len (bm->dests))
    {
      vec_foreach (pi, cl->bmp.dump_peers)
	{
	  bgp_bmp_dump_conn = bgp_peer_get (*pi)->established_conn;
	  c = bgp_conn_get (bgp_bmp_dump_conn);
	  for (int af = 0; af < BGP_N_AFS; af++)
	    if (c->afs & 1 << af)
	      bgp_eor_send (c, af);
	}
      vec_free (cl->bmp.dump_peers);
    }
  bm->msg_tap = 0;

  return cl->bmp.dump_peers && vec_len (bgp_conn_get (cl->conn_index)->tx) < BGP_BMP_DUMP_BACKLOG;
}

static void
bgp_bmp_send_stats (bgp_client_t *cl, bgp_peer_t *p)
{
  bgp_conn_t *c = bgp_conn_get (p->established_conn);
  u8 *m = bgp_bmp_start (BGP_BMP_STATISTICS);
  u32 n_afs = 0;
  u64 n = 0;

  for (int af = 0; af < BGP_N_AFS; af++)
    {
      n += p->n_received[af];
      n_afs += (c->afs & 1 << af) != 0;
    }

  bgp_bmp_put_peer (&m, c, 0);
  bgp_bmp_put32 (&m, 1 + n_afs);
  bgp_bmp_put16 (&m, BGP_BMP_STAT_ROUTES);
  bgp_bmp_put16 (&m, 8);
  bgp_bmp_put64 (&m, n);
  for (int af = 0; af < BGP_N_AFS; af++)
    if (c->afs & 1 << af)
      {
	bgp_bmp_put16 (&m, BGP_BMP_STAT_AF_ROUTES);
	bgp_bmp_put16 (&m, 11);
	bgp_bmp_put16 (&m, bgp_af_afi (af));
	vec_add1 (m, bgp_af_safi (af));
	bgp_bmp_put64 (&m, p->n_received[af]);
      }
  bgp_bmp_send (cl, m);
}

/* the station is connected */
static void
bgp_bmp_up (bgp_client_t *cl)
{
  bgp_main_t *bm = &bgp_main;
  u8 *m = bgp_bmp_start (BGP_BMP_INITIATION), *s;
  bgp_peer_t *p;

  bm->n_bmp_up++;

  /* sysDescr and sysName */
  s = format (0, "VPP %s BGP AS %u", VPP_BUILD_VER, bm->cfg.asn);
  bgp_bmp_put16 (&m, 1);
  bgp_bmp_put16 (&m, vec_len (s));
  vec_append (m, s);
  vec_free (s);
  s = format (0, "%U", format_ip4_address, &bm->cfg.router_id);
  bgp_bmp_put16 (&m, 2);
  bgp_bmp_put16 (&m, vec_len (s));
  vec_append (m, s);
  vec_free (s);
  bgp_bmp_send (cl, m);

  vec_free (cl->bmp.dump_peers);
  cl->bmp.dump_next = 0;
  cl->bmp.stats_at = vlib_time_now (vlib_get_main ()) + BGP_BMP_STATS_INTERVAL;
  pool_foreach (p, bm->peers)
    if (p->established_conn != ~0)
      {
	bgp_bmp_send_peer_up (cl, bgp_conn_get (p->established_conn));
	vec_add1 (cl->bmp.dump_peers, p - bm->peers);
      }
}

static void
bgp_bmp_down (bgp_client_t *cl)
{
  bgp_main.n_bmp_up--;
  vec_free (cl->bmp.dump_peers);
}

static void
bgp_bmp_input (bgp_client_t *cl, bgp_conn_t *c)
{
  vec_reset_length (c->rx);
}

static f64
bgp_bmp_timer (bgp_client_t *cl, f64 now)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p;

  if (!cl->is_up)
    return 0;

  if (now >= cl->bmp.stats_at)
    {
      cl->bmp.stats_at = now + BGP_BMP_STATS_INTERVAL;
      pool_foreach (p, bm->peers)
	if (p->established_conn != ~0)
	  bgp_bmp_send_stats (cl, p);
    }

  /* it goes on when the station has read enough, which wakes the process */
  if (bgp_bmp_dump (cl))
    bgp_kick ();
  return cl->bmp.stats_at;
}

static void
bgp_bmp_free (bgp_client_t *cl)
{
  vec_free (cl->bmp.dump_peers);
}

const bgp_client_vft_t bgp_bmp_client_vft = {
  .up = bgp_bmp_up,
  .down = bgp_bmp_down,
  .input = bgp_bmp_input,
  .timer = bgp_bmp_timer,
  .free = bgp_bmp_free,
};

/* retry 0 is the default */
clib_error_t *
bgp_bmp_station_set (u32 table_id, ip_address_t *addr, u16 port, ip_address_t *local_addr,
		     u32 retry)
{
  bgp_client_t *cl;

  if (bgp_main.is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");

  retry = retry ? retry : BGP_BMP_RETRY;
  cl = bgp_client_find (BGP_CLIENT_BMP, table_id, addr, port);
  if (cl == 0)
    {
      bgp_client_add (BGP_CLIENT_BMP, table_id, addr, port, local_addr, retry);
      return 0;
    }
  cl->retry = retry;
  if (ip_address_cmp (&cl->local_addr, local_addr))
    {
      cl->local_addr = *local_addr;
      bgp_client_conn_free (cl);
      cl->connect_at = 0;
    }
  bgp_kick ();
  return 0;
}

clib_error_t *
bgp_bmp_station_del (u32 table_id, ip_address_t *addr, u16 port)
{
  bgp_client_t *cl = bgp_client_find (BGP_CLIENT_BMP, table_id, addr, port);
  u8 *m;

  if (cl == 0)
    return clib_error_return (0, "BMP station %U port %u not found", format_ip_address, addr, port);

  /* the reason is that it is closed administratively */
  m = bgp_bmp_start (BGP_BMP_TERMINATION);
  bgp_bmp_put16 (&m, 1);
  bgp_bmp_put16 (&m, 2);
  bgp_bmp_put16 (&m, 0);
  bgp_bmp_send (cl, m);
  bgp_client_del (cl);
  return 0;
}
