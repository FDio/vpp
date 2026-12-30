/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* The counters in the stats segment, /bgp/... and /bgp/neighbors/<table>/
   <address>/... for each peer. The process sets them. */

#include <vlib/vlib.h>
#include <vlib/stats/stats.h>
#include <bgp/evpn.h>

/* seconds between the updates */
#define BGP_STATS_INTERVAL 5

#define foreach_bgp_stat                                                                           \
  _ (PEERS, "neighbors-configured")                                                                \
  _ (ESTABLISHED, "neighbors-established")                                                         \
  _ (NETWORKS, "destinations")                                                                     \
  _ (ATTRS, "attributes")                                                                          \
  _ (IP4_ROUTES, "ipv4-unicast/routes")                                                            \
  _ (IP4_REFUSED, "ipv4-unicast/refused")                                                          \
  _ (IP6_ROUTES, "ipv6-unicast/routes")                                                            \
  _ (IP6_REFUSED, "ipv6-unicast/refused")                                                          \
  _ (EVPN_ROUTES, "l2vpn-evpn/routes")                                                             \
  _ (EVPN_REFUSED, "l2vpn-evpn/refused")                                                           \
  _ (EVPN_TUNNELS, "l2vpn-evpn/tunnels")                                                           \
  _ (EVPN_MACS, "l2vpn-evpn/macs")                                                                 \
  _ (DAMPED, "damped-routes")                                                                      \
  _ (VRPS, "rpki-vrps")                                                                            \
  _ (FREE_MEMORY, "free-memory")                                                                   \
  _ (LOW_MEMORY, "low-memory")

#define foreach_bgp_peer_stat                                                                      \
  _ (UP, "established")                                                                            \
  _ (N_UP, "established-count")                                                                    \
  _ (MSGS_IN, "messages-received")                                                                 \
  _ (MSGS_OUT, "messages-sent")                                                                    \
  _ (UPDATES_IN, "updates-received")                                                               \
  _ (UPDATES_OUT, "updates-sent")                                                                  \
  _ (RECEIVED, "routes-received")                                                                  \
  _ (ACCEPTED, "routes-accepted")                                                                  \
  _ (REFUSED, "routes-refused")

enum
{
#define _(f, s) BGP_STAT_##f,
  foreach_bgp_stat
#undef _
    BGP_N_STATS,
};

enum
{
#define _(f, s) BGP_PEER_STAT_##f,
  foreach_bgp_peer_stat
#undef _
    BGP_N_PEER_STATS,
};

static const char *bgp_stat_names[] = {
#define _(f, s) [BGP_STAT_##f] = s,
  foreach_bgp_stat
#undef _
};

static const char *bgp_peer_stat_names[] = {
#define _(f, s) [BGP_PEER_STAT_##f] = s,
  foreach_bgp_peer_stat
#undef _
};

static void
bgp_stats_set (u32 *stats, u64 *values)
{
  u32 *i;

  vec_foreach (i, stats)
    if (*i != ~0)
      vlib_stats_set_gauge (*i, values[i - stats]);
}

static void
bgp_stats_peer_run (bgp_peer_t *p)
{
  u64 v[BGP_N_PEER_STATS] = {
    [BGP_PEER_STAT_UP] = p->established_conn != ~0,
    [BGP_PEER_STAT_N_UP] = p->n_established,
    [BGP_PEER_STAT_UPDATES_IN] = p->n_msgs_in[BGP_MSG_UPDATE],
    [BGP_PEER_STAT_UPDATES_OUT] = p->n_msgs_out[BGP_MSG_UPDATE],
    [BGP_PEER_STAT_REFUSED] = p->n_refused,
  };

  for (int i = 0; i < BGP_N_MSG_TYPES; i++)
    {
      v[BGP_PEER_STAT_MSGS_IN] += p->n_msgs_in[i];
      v[BGP_PEER_STAT_MSGS_OUT] += p->n_msgs_out[i];
    }
  for (int af = 0; af < BGP_N_AFS; af++)
    {
      v[BGP_PEER_STAT_RECEIVED] += p->n_received[af];
      v[BGP_PEER_STAT_ACCEPTED] += p->n_accepted[af];
    }

  if (p->stats == 0)
    for (int i = 0; i < BGP_N_PEER_STATS; i++)
      {
	u32 index;

	/* a link-local address may be there on more than one link */
	if (p->cfg.sw_if_index == ~0)
	  index = vlib_stats_add_gauge ("/bgp/neighbors/%u/%U/%s", p->cfg.table_id,
					format_ip_address, &p->cfg.addr, bgp_peer_stat_names[i]);
	else
	  index =
	    vlib_stats_add_gauge ("/bgp/neighbors/%u/%U%%%u/%s", p->cfg.table_id, format_ip_address,
				  &p->cfg.addr, p->cfg.sw_if_index, bgp_peer_stat_names[i]);
	vec_add1 (p->stats, index);
      }
  bgp_stats_set (p->stats, v);
}

static void
bgp_stats_free (u32 **stats)
{
  u32 *i;

  vec_foreach (i, *stats)
    if (*i != ~0)
      vlib_stats_remove_entry (*i);
  vec_free (*stats);
}

void
bgp_stats_peer_del (bgp_peer_t *p)
{
  bgp_stats_free (&p->stats);
}

/* before BGP is disabled */
void
bgp_stats_disable (void)
{
  bgp_stats_free (&bgp_main.stats);
  bgp_main.stats_at = 0;
}

/* returns when it runs next */
f64
bgp_stats_run (f64 now)
{
  bgp_main_t *bm = &bgp_main;
  bgp_limits_main_t *lm = &bm->limits;
  bgp_evpn_vni_t *vni;
  bgp_peer_t *p;

  if (bm->is_enabled == 0)
    return 0;
  if (now < bm->stats_at)
    return bm->stats_at;

  u64 v[BGP_N_STATS] = {
    [BGP_STAT_PEERS] = pool_elts (bm->peers),
    [BGP_STAT_NETWORKS] = pool_elts (bm->dests),
    [BGP_STAT_ATTRS] = pool_elts (bm->attrs),
    [BGP_STAT_IP4_ROUTES] = lm->n_routes[BGP_AF_IP4_UNICAST],
    [BGP_STAT_IP4_REFUSED] = lm->n_refused[BGP_AF_IP4_UNICAST],
    [BGP_STAT_IP6_ROUTES] = lm->n_routes[BGP_AF_IP6_UNICAST],
    [BGP_STAT_IP6_REFUSED] = lm->n_refused[BGP_AF_IP6_UNICAST],
    [BGP_STAT_EVPN_ROUTES] = lm->n_routes[BGP_AF_L2VPN_EVPN],
    [BGP_STAT_EVPN_REFUSED] = lm->n_refused[BGP_AF_L2VPN_EVPN],
    [BGP_STAT_DAMPED] = bm->damp.n_suppressed,
    [BGP_STAT_VRPS] = vec_len (bm->rpki.vrps),
    [BGP_STAT_FREE_MEMORY] = lm->mem_free,
    [BGP_STAT_LOW_MEMORY] = lm->mem_low,
  };

  pool_foreach (p, bm->peers)
    {
      v[BGP_STAT_ESTABLISHED] += p->established_conn != ~0;
      bgp_stats_peer_run (p);
    }
  pool_foreach (vni, bgp_evpn_main.vnis)
    {
      v[BGP_STAT_EVPN_TUNNELS] += pool_elts (vni->tunnels);
      v[BGP_STAT_EVPN_MACS] += pool_elts (vni->macs);
    }

  if (bm->stats == 0)
    for (int i = 0; i < BGP_N_STATS; i++)
      vec_add1 (bm->stats, vlib_stats_add_gauge ("/bgp/%s", bgp_stat_names[i]));
  bgp_stats_set (bm->stats, v);

  bm->stats_at = now + BGP_STATS_INTERVAL;
  return bm->stats_at;
}
