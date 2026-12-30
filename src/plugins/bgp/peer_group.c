/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* Peer groups and dynamic neighbors. A group has settings for its members, a
 * member uses those which it does not have itself, and changes with its
 * group. A connection from the prefix of a listen range, which is not from a
 * configured peer, adds a member of the group of the range, which goes away
 * with its session. */

#include <vnet/fib/fib_table.h>
#include <bgp/bgp.h>

bgp_peer_group_t *
bgp_peer_group_find (u8 *name)
{
  bgp_peer_group_t *g;

  vec_foreach (g, bgp_main.peer_groups)
    if (vec_is_equal (g->name, name))
      return g;
  return 0;
}

static int
bgp_peer_is_member (bgp_peer_t *p, u8 *name)
{
  return p->own.peer_group && vec_is_equal (p->own.peer_group, name);
}

u32
bgp_peer_group_members (u8 *name, int dynamic_only)
{
  bgp_peer_t *p;
  u32 n = 0;

  pool_foreach (p, bgp_main.peers)
    n += bgp_peer_is_member (p, name) && (p->is_dynamic || !dynamic_only);
  return n;
}

/* cfg, a copy of own, gets the settings of the group which own does not have,
   its vectors stay those of own and of the group */
clib_error_t *
bgp_peer_group_merge (bgp_peer_config_t *cfg, bgp_peer_config_t *own)
{
  bgp_peer_group_t *g;

  if (own->peer_group == 0)
    return 0;
  g = bgp_peer_group_find (own->peer_group);
  if (g == 0)
    return clib_error_return (0, "peer group %v not found", own->peer_group);

#define _(f)                                                                                       \
  if (cfg->f == 0)                                                                                 \
    cfg->f = g->cfg.f;
  foreach_bgp_peer_option foreach_bgp_peer_vec_option
#undef _

    /* the local AS with its options */
    if (cfg->local_as == 0 && !cfg->local_as_dual && !cfg->local_as_prepend_in)
  {
    cfg->local_as = g->cfg.local_as;
    cfg->local_as_dual = g->cfg.local_as_dual;
    cfg->local_as_prepend_in = g->cfg.local_as_prepend_in;
  }

  /* the members may be of both families */
  if (ip_address_is_zero (&cfg->local_addr) && !ip_address_is_zero (&g->cfg.local_addr) &&
      ip_addr_version (&cfg->addr) == ip_addr_version (&g->cfg.local_addr))
    cfg->local_addr = g->cfg.local_addr;
  return 0;
}

/* the first error of the members with the settings of the group */
static clib_error_t *
bgp_peer_group_check_members (u8 *name)
{
  bgp_peer_t *p;

  pool_foreach (p, bgp_main.peers)
    {
      bgp_peer_config_t cfg = p->own;
      clib_error_t *err, *e;

      if (!bgp_peer_is_member (p, name))
	continue;
      err = bgp_peer_group_merge (&cfg, &p->own);
      if (err == 0)
	err = bgp_peer_config_check (&cfg, 0 /* is_group */);
      if (err == 0)
	continue;
      e = clib_error_return (0, "member %U: %v", format_bgp_peer, p, err->what);
      clib_error_free (err);
      return e;
    }

  return 0;
}

/* adds the group, or replaces its settings and changes its members, nothing
   changes if one of them does not take the settings */
clib_error_t *
bgp_peer_group_set (u8 *name, bgp_peer_config_t *cfg)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_group_t *g = bgp_peer_group_find (name);
  bgp_peer_config_t new, old = {};
  u32 *members = 0, *i;
  clib_error_t *err;
  bgp_peer_t *p;

  if (bm->is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");
  err = bgp_peer_config_check (cfg, 1 /* is_group */);
  if (err)
    return err;

  bgp_peer_config_copy (&new, cfg);
  if (g == 0)
    {
      vec_add2 (bm->peer_groups, g, 1);
      g->name = vec_dup (name);
      g->cfg = new;
      return 0;
    }

  old = g->cfg;
  g->cfg = new;
  err = bgp_peer_group_check_members (g->name);
  if (err)
    {
      g->cfg = old;
      bgp_peer_config_free (&new);
      return err;
    }
  bgp_peer_config_free (&old);

  pool_foreach (p, bm->peers)
    if (bgp_peer_is_member (p, g->name))
      vec_add1 (members, p - bm->peers);
  vec_foreach (i, members)
    {
      clib_error_t *e = bgp_peer_set (&bgp_peer_get (*i)->own, 0);

      if (err == 0)
	err = e;
      else
	clib_error_free (e);
    }
  vec_free (members);

  /* the ranges have the keys of their group */
  bgp_listeners_update ();
  return err;
}

clib_error_t *
bgp_peer_group_del (u8 *name)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_group_t *g = bgp_peer_group_find (name);
  bgp_listen_range_t *r;

  if (g == 0)
    return clib_error_return (0, "peer group %v not found", name);
  if (bgp_peer_group_members (name, 0))
    return clib_error_return (0, "peer group %v has members", name);
  vec_foreach (r, bm->listen_ranges)
    if (vec_is_equal (r->peer_group, name))
      return clib_error_return (0, "the listen range %U uses the peer group %v", format_ip_prefix,
				&r->pfx, name);

  vec_free (g->name);
  bgp_peer_config_free (&g->cfg);
  vec_del1 (bm->peer_groups, g - bm->peer_groups);
  return 0;
}

static bgp_listen_range_t *
bgp_listen_range_find (u32 table_id, ip_prefix_t *pfx)
{
  bgp_listen_range_t *r;

  vec_foreach (r, bgp_main.listen_ranges)
    if (r->table_id == table_id && ip_prefix_cmp (&r->pfx, pfx) == 0)
      return r;
  return 0;
}

static int
bgp_peer_is_of_range (bgp_peer_t *p, bgp_listen_range_t *r)
{
  return p->is_dynamic && p->cfg.table_id == r->table_id &&
	 ip_prefix_cmp (&p->range_pfx, &r->pfx) == 0;
}

u32
bgp_listen_range_peers (bgp_listen_range_t *r)
{
  bgp_peer_t *p;
  u32 n = 0;

  pool_foreach (p, bgp_main.peers)
    n += bgp_peer_is_of_range (p, r);
  return n;
}

clib_error_t *
bgp_listen_range_set (u32 table_id, ip_prefix_t *prefix, u8 *group, u32 limit)
{
  bgp_main_t *bm = &bgp_main;
  fib_protocol_t proto = ip_address_family_to_fib_proto (ip_prefix_version (prefix));
  ip_prefix_t pfx = *prefix;
  bgp_listen_range_t *r;

  if (bm->is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");
  if (fib_table_find (proto, table_id) == ~0)
    return clib_error_return (0, "the %U table %u does not exist", format_fib_protocol, proto,
			      table_id);
  if (bgp_peer_group_find (group) == 0)
    return clib_error_return (0, "peer group %v not found", group);

  ip_prefix_normalize (&pfx);
  r = bgp_listen_range_find (table_id, &pfx);
  if (r && !vec_is_equal (r->peer_group, group) && bgp_listen_range_peers (r))
    return clib_error_return (0, "the listen range has neighbors of the peer group %v",
			      r->peer_group);
  if (r == 0)
    {
      vec_add2 (bm->listen_ranges, r, 1);
      r->table_id = table_id;
      r->pfx = pfx;
    }
  vec_free (r->peer_group);
  r->peer_group = vec_dup (group);
  r->limit = limit ? limit : BGP_DEFAULT_LISTEN_LIMIT;
  bgp_listeners_update ();
  return 0;
}

/* its neighbors go away */
clib_error_t *
bgp_listen_range_del (u32 table_id, ip_prefix_t *prefix)
{
  bgp_main_t *bm = &bgp_main;
  ip_prefix_t pfx = *prefix;
  bgp_listen_range_t *r;
  u32 *indices = 0, *i;
  bgp_peer_t *p;

  ip_prefix_normalize (&pfx);
  r = bgp_listen_range_find (table_id, &pfx);
  if (r == 0)
    return clib_error_return (0, "listen range %U in table %u not found", format_ip_prefix, &pfx,
			      table_id);

  pool_foreach (p, bm->peers)
    if (bgp_peer_is_of_range (p, r))
      vec_add1 (indices, p - bm->peers);
  vec_foreach (i, indices)
    bgp_peer_free (bgp_peer_get (*i));
  vec_free (indices);

  vec_free (r->peer_group);
  vec_del1 (bm->listen_ranges, r - bm->listen_ranges);
  bgp_listeners_update ();
  bgp_kick ();
  return 0;
}

/* a peer for the connection from an address which is in a listen range, of
   the most specific one, 0 if there is none or it has too many peers */
bgp_peer_t *
bgp_peer_dynamic_add (ip46_address_t *addr, u8 is_ip4, u32 fib_index, u32 sw_if_index)
{
  bgp_main_t *bm = &bgp_main;
  ip_address_family_t af = is_ip4 ? AF_IP4 : AF_IP6;
  bgp_listen_range_t *r, *best = 0;
  bgp_peer_config_t cfg = { .sw_if_index = ~0, .passive = 1 };
  clib_error_t *err;

  ip_address_set (&cfg.addr, is_ip4 ? (void *) &addr->ip4 : (void *) &addr->ip6, af);
  vec_foreach (r, bm->listen_ranges)
    {
      ip_prefix_t pfx = { .addr = cfg.addr, .len = r->pfx.len };

      if (ip_prefix_version (&r->pfx) != af || (best && best->pfx.len >= r->pfx.len) ||
	  fib_table_find (ip_address_family_to_fib_proto (af), r->table_id) != fib_index)
	continue;
      ip_prefix_normalize (&pfx);
      if (ip_prefix_cmp (&pfx, &r->pfx) == 0)
	best = r;
    }

  if (best == 0)
    return 0;
  if (bgp_listen_range_peers (best) >= best->limit)
    {
      if (best->n_refused++ == 0)
	bgp_log_warn ("connection from %U refused, the listen range %U has %u neighbors",
		      format_ip_address, &cfg.addr, format_ip_prefix, &best->pfx, best->limit);
      return 0;
    }

  cfg.table_id = best->table_id;
  cfg.peer_group = best->peer_group;
  if (af == AF_IP6 && ip6_address_is_link_local_unicast (&addr->ip6))
    cfg.sw_if_index = sw_if_index;
  err = bgp_peer_set (&cfg, best);
  if (err)
    {
      best->n_refused++;
      bgp_log_warn ("connection from %U refused: %U", format_ip_address, &cfg.addr,
		    format_clib_error, err);
      clib_error_free (err);
      return 0;
    }
  return bgp_peer_find (addr, is_ip4, fib_index, sw_if_index);
}

/* The dynamic neighbors without a session go away, after the restart time if
   they restart gracefully. One which sent too many routes stays, so that it
   can not come back at once. */
void
bgp_peers_dynamic_run (void)
{
  bgp_main_t *bm = &bgp_main;
  u32 *indices = 0, *i;
  bgp_peer_t *p;

  if (vec_len (bm->listen_ranges) == 0)
    return;

  pool_foreach (p, bm->peers)
    if (p->is_dynamic && p->conn_by_dir[0] == ~0 && p->conn_by_dir[1] == ~0 && p->stale_afs == 0 &&
	!p->over_prefix_limit)
      vec_add1 (indices, p - bm->peers);
  vec_foreach (i, indices)
    bgp_peer_free (bgp_peer_get (*i));
  vec_free (indices);
}

/* after the peers are gone */
void
bgp_peer_groups_del_all (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_listen_range_t *r;
  bgp_peer_group_t *g;

  vec_foreach (r, bm->listen_ranges)
    vec_free (r->peer_group);
  vec_free (bm->listen_ranges);
  vec_foreach (g, bm->peer_groups)
    {
      vec_free (g->name);
      bgp_peer_config_free (&g->cfg);
    }
  vec_free (bm->peer_groups);
}
