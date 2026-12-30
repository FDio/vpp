/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* The configuration as the commands which make it again. A command with a secret,
   or with a text which a command can not have, is a comment. */

#include <vnet/vnet.h>
#include <vnet/interface_funcs.h>
#include <bgp/evpn.h>
#include <bgp/show.h>

typedef struct
{
  u8 **lines;
  u8 *s;
  /* the line can not be used as it is */
  u8 is_comment;
} bgp_running_t;

static void
bgp_run_end (bgp_running_t *r)
{
  if (r->is_comment)
    {
      u8 *s = format (0, "# %v", r->s);

      vec_free (r->s);
      r->s = s;
    }
  vec_add1 (r->lines, r->s);
  r->s = 0;
  r->is_comment = 0;
}

#define bgp_run(r, f, ...) (r)->s = format ((r)->s, f, ##__VA_ARGS__)

static void
bgp_run_str (bgp_running_t *r, char *name, u8 *v)
{
  u8 *c;

  if (vec_len (v) == 0)
    return;
  vec_foreach (c, v)
    if (*c == '"' || *c == '#' || *c < ' ')
      r->is_comment = 1;
  bgp_run (r, "%s%s\"%v\"", name, name[0] ? " " : "", v);
}

static void
bgp_run_num (bgp_running_t *r, char *name, u64 v, u64 def)
{
  if (v != def)
    bgp_run (r, " %s %lu", name, v);
}

static void
bgp_run_flag (bgp_running_t *r, char *name, int v)
{
  if (v)
    bgp_run (r, " %s", name);
}

static void
bgp_run_addr (bgp_running_t *r, char *name, ip_address_t *a)
{
  if (!ip_address_is_zero (a))
    bgp_run (r, " %s %U", name, format_ip_address, a);
}

static void
bgp_run_rts (bgp_running_t *r, char *name, u64 *rts)
{
  u64 *rt;

  vec_foreach (rt, rts)
    bgp_run (r, " %s %U", name, format_bgp_ext_community, *rt);
}

static void
bgp_run_speaker (bgp_running_t *r, bgp_speaker_config_t *c, u32 table_id)
{
  bgp_run (r, "set bgp asn %u router-id %U", c->asn, format_ip4_address, &c->router_id);
  bgp_run_num (r, "maximum-paths", clib_max (c->maximum_paths, 1), 1);
  bgp_run_flag (r, "multipath-any-as", c->multipath_any_as);
  if (c->cluster_id.as_u32)
    bgp_run (r, " cluster-id %U", format_ip4_address, &c->cluster_id);
  if (c->restart_time)
    bgp_run_num (r, "restart-time", c->restart_time, BGP_DEFAULT_RESTART_TIME);
  if (c->stale_time)
    bgp_run_num (r, "stale-time", c->stale_time, BGP_DEFAULT_STALE_TIME);
  bgp_run_num (r, "confederation-id", c->confed_id, 0);
  for (int i = 0; i < c->n_confed_peers; i++)
    bgp_run (r, " confederation-peer %u", c->confed_peers[i]);
  bgp_run_num (r, "vrf", table_id, 0);
  bgp_run_end (r);
}

static const char *bgp_run_afs[] = {
#define _(f, s, a, sa) [BGP_AF_##f] = s,
  foreach_bgp_af
#undef _
};

static const char *bgp_run_redistribute[] = {
#define _(f, s) [BGP_REDISTRIBUTE_##f] = s,
  foreach_bgp_redistribute
#undef _
};

static void
bgp_run_limits (bgp_running_t *r)
{
  bgp_limits_t *c = &bgp_main.limits.cfg;

  if (c->max_routes[BGP_AF_IP4_UNICAST] == 0 && c->max_routes[BGP_AF_IP6_UNICAST] == 0 &&
      c->max_routes[BGP_AF_L2VPN_EVPN] == BGP_DEFAULT_MAX_EVPN_ROUTES &&
      c->max_routes_per_vni == BGP_DEFAULT_MAX_VNI_ROUTES &&
      c->max_tunnels == BGP_DEFAULT_MAX_TUNNELS &&
      c->min_free_memory == bgp_limits_default_min_free ())
    return;

  bgp_run (r, "set bgp limits");
  for (int af = 0; af < BGP_N_AFS; af++)
    bgp_run (r, " %s %u", bgp_run_afs[af], c->max_routes[af]);
  bgp_run (r, " routes-per-vni %u tunnels %u", c->max_routes_per_vni, c->max_tunnels);
  if (c->min_free_memory != bgp_limits_default_min_free ())
    bgp_run (r, " min-free-memory %lu", c->min_free_memory >> 20);
  bgp_run_end (r);
}

static void
bgp_run_clients (bgp_running_t *r)
{
  bgp_main_t *bm = &bgp_main;
  bgp_client_t *cl;
  bgp_vrp_t *v;

  pool_foreach (cl, bm->clients)
    {
      int is_rpki = cl->type == BGP_CLIENT_RPKI;

      bgp_run (r, "set bgp %s %U", is_rpki ? "rpki cache" : "bmp", format_ip_address, &cl->addr);
      bgp_run (r, " port %u", cl->port);
      bgp_run_num (r, "vrf", cl->table_id, 0);
      bgp_run_addr (r, "local-address", &cl->local_addr);
      if (is_rpki)
	{
	  bgp_run_num (r, "refresh", cl->rpki.cfg_refresh, BGP_RPKI_REFRESH);
	  bgp_run_num (r, "retry", cl->rpki.cfg_retry, BGP_RPKI_RETRY);
	  bgp_run_num (r, "expire", cl->rpki.cfg_expire, BGP_RPKI_EXPIRE);
	}
      else
	bgp_run_num (r, "retry", cl->retry, BGP_BMP_RETRY);
      bgp_run_end (r);
    }

  vec_foreach (v, bm->rpki.static_vrps)
    {
      bgp_run (r, "set bgp rpki roa %U/%u origin-as %u", format_ip46_address, &v->addr,
	       v->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, v->len, v->asn);
      bgp_run_num (r, "max-length", v->max_len, v->len);
      bgp_run_end (r);
    }
  if (bm->rpki.reject_invalid)
    {
      bgp_run (r, "set bgp rpki reject-invalid");
      bgp_run_end (r);
    }
}

static void
bgp_run_term (bgp_running_t *r, u8 *name, bgp_policy_term_t *t)
{
  bgp_large_community_t *lc;
  ip_prefix_t *pfx;
  u64 *ec;
  u32 *c;

  bgp_run_str (r, "set bgp policy", name);
  bgp_run (r, " term %u", t->seq);
  vec_foreach (pfx, t->prefixes)
    bgp_run (r, " prefix %U", format_ip_prefix, pfx);
  bgp_run_num (r, "ge", t->ge, 0);
  bgp_run_num (r, "le", t->le, 0);
  if (t->has_community)
    bgp_run (r, " community %U", format_bgp_community, t->community);
  if (t->has_ext_community)
    bgp_run (r, " ext-community %U", format_bgp_ext_community, t->ext_community);
  if (t->has_large_community)
    bgp_run (r, " large-community %U", format_bgp_large_community, &t->large_community);
  bgp_run_num (r, "as-path-contains", t->as_path_contains, 0);
  bgp_run_str (r, " as-path-regex", t->as_path_regex);
  if (t->has_rpki)
    bgp_run (r, " rpki %U", format_bgp_rpki_state, t->rpki);
  bgp_run_flag (r, "reject", t->reject);
  if (t->has_local_pref)
    bgp_run (r, " local-pref %u", t->local_pref);
  if (t->has_med)
    bgp_run (r, " med %u", t->med);
  bgp_run_num (r, "prepend", t->prepend, 0);
  vec_foreach (c, t->add_communities)
    bgp_run (r, " add-community %U", format_bgp_community, *c);
  bgp_run_rts (r, "add-ext-community", t->add_ext_communities);
  vec_foreach (lc, t->add_large_communities)
    bgp_run (r, " add-large-community %U", format_bgp_large_community, lc);
  bgp_run_flag (r, "delete-communities", t->delete_all_communities);
  vec_foreach (c, t->delete_communities)
    bgp_run (r, " delete-community %U", format_bgp_community, *c);
  vec_foreach (ec, t->delete_ext_communities)
    bgp_run (r, " delete-ext-community %U", format_bgp_ext_community, *ec);
  vec_foreach (lc, t->delete_large_communities)
    bgp_run (r, " delete-large-community %U", format_bgp_large_community, lc);
  switch (t->next_hop_type)
    {
    case BGP_POLICY_NEXT_HOP_ADDRESS:
      bgp_run (r, " next-hop %U", format_ip46_address, &t->next_hop, IP46_TYPE_ANY);
      break;
    case BGP_POLICY_NEXT_HOP_SELF:
      bgp_run (r, " next-hop self");
      break;
    case BGP_POLICY_NEXT_HOP_UNCHANGED:
      bgp_run (r, " next-hop unchanged");
      break;
    case BGP_POLICY_NEXT_HOP_PEER:
      bgp_run (r, " next-hop peer-address");
      break;
    case BGP_POLICY_NEXT_HOP_NONE:
      break;
    }
  bgp_run_end (r);
}

/* the options of a peer or of a peer group, which are given */
static void
bgp_run_peer_options (bgp_running_t *r, bgp_peer_config_t *c)
{
  static const char *add_path[] = { 0, "receive", "send", "both" };
  static const char *algs[] = {
    [TRANSPORT_AO_ALG_HMAC_SHA1_96] = "hmac-sha-1-96",
    [TRANSPORT_AO_ALG_AES_128_CMAC_96] = "aes-128-cmac-96",
    [TRANSPORT_AO_ALG_TCP_MD5] = "tcp-md5",
  };
  transport_ao_key_t *k;

  bgp_run_addr (r, "local-address", &c->local_addr);
  bgp_run_str (r, " description", c->description);
  bgp_run_num (r, "hold-time", c->hold_time, 0);
  bgp_run_num (r, "keepalive", c->keepalive, 0);
  bgp_run_num (r, "connect-retry", c->connect_retry, 0);
  bgp_run_num (r, "ttl-security", c->ttl_security, 0);
  bgp_run_num (r, "maximum-prefix", c->maximum_prefix, 0);
  bgp_run_num (r, "maximum-prefix-restart", c->maximum_prefix_restart, 0);
  bgp_run_flag (r, "passive", c->passive);
  bgp_run_flag (r, "shutdown", c->shutdown);
  bgp_run_str (r, " shutdown-message", c->shutdown_message);
  bgp_run_flag (r, "route-reflector-client", c->route_reflector_client);
  bgp_run_flag (r, "graceful-restart disable", c->no_graceful_restart);
  if (c->add_path)
    bgp_run (r, " add-path %s", add_path[c->add_path & 3]);
  bgp_run_flag (r, "bfd", c->bfd);
  bgp_run_num (r, "bfd-interval", c->bfd_interval, 0);
  bgp_run_num (r, "bfd-multiplier", c->bfd_multiplier, 0);
  for (int af = 0; af < BGP_N_AFS; af++)
    if (c->afs & 1 << af)
      bgp_run (r, " address-family %s", bgp_run_afs[af]);
  bgp_run_flag (r, "next-hop-self", c->next_hop_self);
  bgp_run_num (r, "local-as", c->local_as, 0);
  bgp_run_flag (r, "dual-as", c->local_as_dual);
  bgp_run_flag (r, "prepend-inbound", c->local_as_prepend_in);
  bgp_run_num (r, "allowas-in", c->allowas_in, 0);
  bgp_run_flag (r, "allowas-out", c->allowas_out);
  bgp_run_flag (r, "first-as-check disable", c->no_first_as_check);
  if (c->remove_private_as)
    bgp_run (r, " remove-private-as %s",
	     c->remove_private_as == BGP_REMOVE_PRIVATE_AS_ALL ? "all" : "only-private");
  bgp_run_num (r, "advertisement-interval", c->advertisement_interval, 0);
  bgp_run_str (r, " import-policy", c->import_policy);
  bgp_run_str (r, " export-policy", c->export_policy);
  vec_foreach (k, c->keys)
    {
      bgp_run (r, " key algorithm %s", algs[k->alg]);
      if (k->alg != TRANSPORT_AO_ALG_TCP_MD5)
	bgp_run (r, " send-id %u recv-id %u", k->send_id, k->recv_id);
      bgp_run (r, " secret <hidden>");
      bgp_run_flag (r, "exclude-options", k->flags & TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS);
      r->is_comment = 1;
    }
}

static void
bgp_run_peer (bgp_running_t *r, bgp_peer_config_t *c)
{
  bgp_run (r, "set bgp neighbor %U", format_ip_address, &c->addr);
  bgp_run_num (r, "remote-as", c->remote_as, 0);
  bgp_run_str (r, " peer-group", c->peer_group);
  bgp_run_num (r, "vrf", c->table_id, 0);
  if (c->sw_if_index != ~0)
    bgp_run (r, " interface %U", format_vnet_sw_if_index_name, vnet_get_main (), c->sw_if_index);
  bgp_run_peer_options (r, c);
  bgp_run_end (r);
}

static void
bgp_run_originated (bgp_running_t *r)
{
  bgp_main_t *bm = &bgp_main;
  bgp_aggregate_t *g;
  bgp_network_t *n;
  bgp_vrf_rts_t *v;
  bgp_redist_t *rd;

  vec_foreach (n, bm->networks)
    {
      bgp_run (r, "set bgp network %U", format_bgp_prefix, &n->pfx);
      bgp_run_num (r, "vrf", n->pfx.table_id, 0);
      bgp_run_end (r);
    }
  vec_foreach (g, bm->aggregates)
    {
      bgp_run (r, "set bgp aggregate %U", format_bgp_prefix, &g->pfx);
      bgp_run_num (r, "vrf", g->pfx.table_id, 0);
      bgp_run_flag (r, "summary-only", g->summary_only);
      bgp_run_end (r);
    }
  vec_foreach (rd, bm->redists)
    {
      bgp_run (r, "set bgp redistribute %s address-family %s", bgp_run_redistribute[rd->source],
	       bgp_run_afs[rd->af]);
      bgp_run_num (r, "vrf", rd->table_id, 0);
      if (rd->has_med)
	bgp_run (r, " med %u", rd->med);
      bgp_run_end (r);
    }
  vec_foreach (v, bm->vrf_rts)
    {
      bgp_run (r, "set bgp route-targets vrf %u", v->table_id);
      bgp_run_rts (r, "import", v->import_rts);
      bgp_run_rts (r, "export", v->export_rts);
      bgp_run_end (r);
    }
}

static void
bgp_run_evpn (bgp_running_t *r)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_rt_set_t *rs;
  bgp_evpn_route_t *er;
  bgp_evpn_vni_t *v;
  bgp_evpn_es_t *es;
  ip_prefix_t *pfx;
  u8 **name;

  if (em->dup.is_disabled || (em->dup.max_moves && em->dup.max_moves != BGP_EVPN_DUP_MOVES) ||
      (em->dup.time && em->dup.time != BGP_EVPN_DUP_TIME))
    {
      bgp_run (r, "set bgp evpn duplicate-macs");
      if (em->dup.max_moves)
	bgp_run_num (r, "max-moves", em->dup.max_moves, BGP_EVPN_DUP_MOVES);
      if (em->dup.time)
	bgp_run_num (r, "time", em->dup.time, BGP_EVPN_DUP_TIME);
      bgp_run_flag (r, "disable", em->dup.is_disabled);
      bgp_run_end (r);
    }

  vec_foreach (rs, em->rt_sets)
    {
      bgp_run_str (r, "set bgp evpn rt-set", rs->name);
      bgp_run_rts (r, "import-rt", rs->import_rts);
      bgp_run_rts (r, "export-rt", rs->export_rts);
      bgp_run_end (r);
    }

  pool_foreach (v, em->vnis)
    {
      bgp_run (r, "set bgp evpn vni %u bridge-domain %u", v->cfg.vni, v->cfg.bd_id);
      bgp_run_num (r, "vrf", v->cfg.table_id, 0);
      bgp_run_addr (r, "local-address", &v->cfg.local_addr);
      if (v->cfg.has_rd)
	bgp_run (r, " rd %U", format_bgp_evpn_rd, v->cfg.rd);
      bgp_run_rts (r, "import-rt", v->cfg.import_rts);
      bgp_run_rts (r, "export-rt", v->cfg.export_rts);
      vec_foreach (name, v->cfg.rt_sets)
	bgp_run_str (r, " rt-set", *name);
      bgp_run_flag (r, "arp-suppress", v->cfg.arp_suppress);
      bgp_run_flag (r, "l3", v->cfg.is_l3);
      for (int i = 0; i < BGP_N_REDISTRIBUTE; i++)
	if (v->cfg.redistribute & 1 << i)
	  bgp_run (r, " redistribute %s", bgp_run_redistribute[i]);
      vec_foreach (pfx, v->cfg.networks)
	bgp_run (r, " network %U", format_ip_prefix, pfx);
      bgp_run_end (r);
    }

  pool_foreach (es, em->es)
    {
      bgp_run (r, "set bgp evpn segment %U interface %U", format_bgp_esi, es->esi,
	       format_vnet_sw_if_index_name, vnet_get_main (), es->sw_if_index);
      bgp_run_flag (r, "single-active", es->single_active);
      if (es->df.alg)
	bgp_run (r, " df-algorithm %U", format_bgp_evpn_df_alg, es->df.alg);
      bgp_run_num (r, "df-preference", es->df.pref, BGP_EVPN_DF_DEFAULT_PREF);
      bgp_run_end (r);
    }

  vec_foreach (er, em->routes)
    {
      bgp_run (r, "set bgp evpn route vni %u mac %U", er->vni, format_ethernet_address, er->mac);
      if (er->len)
	bgp_run (r, " ip %U", format_ip46_address, &er->addr, IP46_TYPE_ANY);
      bgp_run_flag (r, "static", er->is_static);
      bgp_run_num (r, "vrf", er->table_id, 0);
      bgp_run_end (r);
    }
}

/* a vector of vectors, a policy is there before the peers which have it */
u8 **
bgp_config_commands (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_running_t r = {};
  bgp_listen_range_t *lr;
  bgp_policy_term_t *t;
  bgp_peer_group_t *pg;
  bgp_policy_t *pol;
  bgp_peer_t *p;
  bgp_vrf_t *v;

  if (bm->is_enabled == 0)
    return 0;

  bgp_run_speaker (&r, &bm->cfg, 0);
  vec_foreach (v, bm->vrfs)
    bgp_run_speaker (&r, &v->cfg, v->table_id);
  bgp_run_limits (&r);
  if (bm->damp.cfg.is_enabled)
    {
      bgp_damp_config_t *c = &bm->damp.cfg;

      bgp_run (&r, "set bgp dampening half-life %u reuse %u suppress %u max-suppress %u",
	       c->half_life, c->reuse, c->suppress, c->max_suppress);
      bgp_run_end (&r);
    }
  bgp_run_clients (&r);
  pool_foreach (pol, bm->policies)
    vec_foreach (t, pol->terms)
      bgp_run_term (&r, pol->name, t);
  vec_foreach (pg, bm->peer_groups)
    {
      bgp_run_str (&r, "set bgp peer-group", pg->name);
      bgp_run_num (&r, "remote-as", pg->cfg.remote_as, 0);
      bgp_run_peer_options (&r, &pg->cfg);
      bgp_run_end (&r);
    }
  vec_foreach (lr, bm->listen_ranges)
    {
      bgp_run (&r, "set bgp listen-range %U", format_ip_prefix, &lr->pfx);
      bgp_run_str (&r, " peer-group", lr->peer_group);
      bgp_run_num (&r, "vrf", lr->table_id, 0);
      bgp_run_num (&r, "limit", lr->limit, BGP_DEFAULT_LISTEN_LIMIT);
      bgp_run_end (&r);
    }
  bgp_run_originated (&r);
  bgp_run_evpn (&r);
  pool_foreach (p, bm->peers)
    if (!p->is_dynamic)
      bgp_run_peer (&r, &p->own);
  return r.lines;
}

static clib_error_t *
show_bgp_config_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u8 **lines = bgp_config_commands (), **l;

  vec_foreach (l, lines)
    {
      vlib_cli_output (vm, "%v", *l);
      vec_free (*l);
    }
  vec_free (lines);
  return 0;
}

VLIB_CLI_COMMAND (show_bgp_config_command, static) = {
  .path = "show bgp config",
  .short_help = "Show the configuration as commands. Those with a key are comments, the secret "
		"is not shown",
  .handler = show_bgp_config_command_fn,
};
