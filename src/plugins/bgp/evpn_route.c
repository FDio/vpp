/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* The sets of route targets, the MAC/IP routes of the configuration, and why
   an EVPN route is used or not */

#include <vnet/ethernet/cli_types.h>
#include <vnet/ip/cli_types.h>
#include <bgp/bgp.h>
#include <bgp/evpn.h>
#include <bgp/show.h>

/* the sets of route targets */

bgp_evpn_rt_set_t *
bgp_evpn_rt_set_find (u8 *name)
{
  bgp_evpn_rt_set_t *s;

  vec_foreach (s, bgp_evpn_main.rt_sets)
    if (vec_is_equal (s->name, name))
      return s;
  return 0;
}

static int
bgp_evpn_rt_set_is_used (bgp_evpn_vni_t *v, u8 *name)
{
  u8 **s;

  vec_foreach (s, v->cfg.rt_sets)
    if (vec_is_equal (*s, name))
      return 1;
  return 0;
}

/* The set is added, or gets other route targets, for which the VNIs with it
   withdraw their routes and originate them again. */
clib_error_t *
bgp_evpn_rt_set_add (u8 *name, u64 *import_rts, u64 *export_rts)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_rt_set_t *s;
  bgp_evpn_vni_t *v;

  if (!bgp_main.is_enabled)
    return clib_error_return (0, "BGP is not enabled");
  if (vec_len (import_rts) == 0 && vec_len (export_rts) == 0)
    return clib_error_return (0, "a set needs a route target");

  s = bgp_evpn_rt_set_find (name);
  if (s && vec_is_equal (s->import_rts, import_rts) && vec_is_equal (s->export_rts, export_rts))
    return 0;
  if (s == 0)
    {
      vec_add2 (em->rt_sets, s, 1);
      *s = (bgp_evpn_rt_set_t) { .name = vec_dup (name) };
    }
  vec_free (s->import_rts);
  vec_free (s->export_rts);
  s->import_rts = vec_dup (import_rts);
  s->export_rts = vec_dup (export_rts);

  pool_foreach (v, em->vnis)
    if (bgp_evpn_rt_set_is_used (v, name))
      bgp_evpn_vni_restart (v);
  bgp_kick ();
  return 0;
}

clib_error_t *
bgp_evpn_rt_set_del (u8 *name)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_rt_set_t *s = bgp_evpn_rt_set_find (name);
  bgp_evpn_vni_t *v;

  if (s == 0)
    return clib_error_return (0, "route target set %v not found", name);
  pool_foreach (v, em->vnis)
    if (bgp_evpn_rt_set_is_used (v, name))
      return clib_error_return (0, "VNI %u uses route target set %v", v->cfg.vni, name);

  vec_free (s->name);
  vec_free (s->import_rts);
  vec_free (s->export_rts);
  vec_del1 (em->rt_sets, s - em->rt_sets);
  return 0;
}

/* the MAC/IP routes of the configuration */

/* the path identifier of their paths, that of the learned addresses is 0 */
#define BGP_EVPN_ROUTE_PATH_ID 1

static void
bgp_evpn_route_originate (bgp_evpn_vni_t *v, bgp_evpn_route_t *r, int is_add)
{
  bgp_evpn_attr_t evpn = {
    .n_labels = 1,
    .labels = { v->cfg.vni },
  };
  bgp_prefix_t pfx = {
    .addr = r->addr,
    .len = r->len,
    .table_id = v->cfg.table_id,
    .af = BGP_AF_L2VPN_EVPN,
    .route_type = BGP_EVPN_ROUTE_MAC_IP,
  };
  bgp_attr_t a;

  clib_memcpy (pfx.rd, v->rd, sizeof (pfx.rd));
  clib_memcpy (pfx.mac, r->mac, sizeof (pfx.mac));
  if (!is_add)
    {
      bgp_rib_path_del (&pfx, ~0, BGP_EVPN_ROUTE_PATH_ID);
      return;
    }

  bgp_evpn_attr_init (v, v->export_rts, &a);
  vec_add1 (a.evpn, evpn);
  if (r->is_static)
    vec_add1 (a.ext_communities, (u64) BGP_EXT_COMMUNITY_EVPN << 56 |
				   (u64) BGP_EXT_COMMUNITY_MAC_MOBILITY << 48 | 1ULL << 40);
  bgp_rib_path_add (&pfx, ~0, BGP_EVPN_ROUTE_PATH_ID, bgp_attr_intern (&a));
}

/* the VNI came up, or goes down */
void
bgp_evpn_routes_update (bgp_evpn_vni_t *v, int is_add)
{
  bgp_evpn_route_t *r;

  if (v->cfg.is_l3)
    return;
  vec_foreach (r, bgp_evpn_main.routes)
    if (r->table_id == v->cfg.table_id && r->vni == v->cfg.vni)
      bgp_evpn_route_originate (v, r, is_add);
}

static bgp_evpn_route_t *
bgp_evpn_route_find (bgp_evpn_route_t *key)
{
  bgp_evpn_route_t *r;

  vec_foreach (r, bgp_evpn_main.routes)
    if (r->table_id == key->table_id && r->vni == key->vni && r->len == key->len &&
	memcmp (r->mac, key->mac, sizeof (r->mac)) == 0 &&
	ip46_address_is_equal (&r->addr, &key->addr))
      return r;
  return 0;
}

/* the VNI may come later */
clib_error_t *
bgp_evpn_route_add (bgp_evpn_route_t *key)
{
  bgp_evpn_route_t *r;
  bgp_evpn_vni_t *v;

  if (!bgp_main.is_enabled)
    return clib_error_return (0, "BGP is not enabled");
  if (key->mac[0] & 1)
    return clib_error_return (0, "%U is not the address of a host", format_ethernet_address,
			      key->mac);
  v = bgp_evpn_vni_find (key->table_id, key->vni);
  if (v && v->cfg.is_l3)
    return clib_error_return (0, "VNI %u is one of IP routing, it has no MAC addresses", key->vni);

  r = bgp_evpn_route_find (key);
  if (r)
    *r = *key;
  else
    vec_add1 (bgp_evpn_main.routes, *key);
  if (v && v->bd_index != ~0)
    bgp_evpn_route_originate (v, key, 1);
  bgp_kick ();
  return 0;
}

clib_error_t *
bgp_evpn_route_del (bgp_evpn_route_t *key)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_route_t *r = bgp_evpn_route_find (key);
  bgp_evpn_vni_t *v;

  if (r == 0)
    return clib_error_return (0, "route not found");
  v = bgp_evpn_vni_find (key->table_id, key->vni);
  if (v && v->bd_index != ~0 && !v->cfg.is_l3)
    bgp_evpn_route_originate (v, key, 0);
  vec_delete (em->routes, 1, r - em->routes);
  bgp_kick ();
  return 0;
}

/* after the VNIs are gone */
void
bgp_evpn_routes_disable (void)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_rt_set_t *s;

  vec_foreach (s, em->rt_sets)
    {
      vec_free (s->name);
      vec_free (s->import_rts);
      vec_free (s->export_rts);
    }
  vec_free (em->rt_sets);
  vec_free (em->routes);
}

/* why a route is used or not */

/* what the VNI does with the MAC/IP or the inclusive multicast route, returns
   1 if it is used */
static int
bgp_evpn_l2_why (bgp_dest_t *d, char **why)
{
  bgp_attr_t *a = bgp_attr_get (d->best_attr), *best;
  bgp_evpn_vni_t *v;
  bgp_evpn_mac_t *m;
  u32 vi;

  vi = bgp_evpn_import (d, why);
  if (vi == ~0)
    return 0;
  v = pool_elt_at_index (bgp_evpn_main.vnis, vi);
  if (d->pfx.route_type == BGP_EVPN_ROUTE_IMET)
    {
      *why = "the VNI floods to the VTEP";
      return 1;
    }

  m = bgp_evpn_mac_find (v, d->pfx.mac);
  *why = "the VNI has not taken it yet";
  if (m == 0)
    return 0;
  best = bgp_evpn_mac_best (m);
  if (m->frozen_at)
    *why = "its MAC address is a duplicate";
  else if (m->local_sw_if_index != ~0)
    *why = "its MAC address is on a port of this VPP";
  else if (m->tunnel == ~0 && m->es_sw_if_index == ~0)
    *why = "there is no tunnel to its VTEP";
  else if (best && best != a && !ip46_address_is_equal (&best->next_hop, &a->next_hop) &&
	   (bgp_evpn_esi_is_zero (a->evpn->esi) ||
	    memcmp (a->evpn->esi, best->evpn->esi, sizeof (a->evpn->esi))))
    *why = "another route of its MAC address is newer, or has the lower VTEP";
  else
    {
      *why = "its MAC address is behind a tunnel";
      if (m->es_sw_if_index != ~0)
	*why = "its MAC address is on the port of its segment";
      return 1;
    }
  return 0;
}

/* the same of the VNI of IP routing */
static int
bgp_evpn_l3_why (bgp_dest_t *d, char **why)
{
  bgp_attr_t *a = bgp_attr_get (d->best_attr);
  ip46_address_t *addr = &a->next_hop;
  bgp_evpn_ip_key_t key = {
    .addr = d->pfx.addr,
    .len = d->pfx.len,
    .is_ip6 = d->pfx.is_ip6 || d->pfx.len == 128,
  };
  bgp_evpn_ip_nh_t *nh;
  bgp_evpn_vni_t *v;
  u32 vi;
  uword *u;

  vi = bgp_evpn_ip_import (d, why);
  if (vi == ~0)
    return 0;
  v = pool_elt_at_index (bgp_evpn_main.vnis, vi);
  *why = "the bridge domain of its VNI has no BVI";
  if (v->bvi_sw_if_index == ~0)
    return 0;

  if (d->pfx.route_type == BGP_EVPN_ROUTE_IP_PREFIX && !ip46_address_is_zero (&a->evpn->gw))
    addr = &a->evpn->gw;
  *why = "other routes of the prefix are used, or it has the router MAC address of this VPP";
  u = mhash_get (&v->ip_by_key, &key);
  if (u)
    vec_foreach (nh, pool_elt_at_index (v->ips, u[0])->nhs)
      if (ip46_address_is_equal (&nh->addr, addr))
	{
	  *why = "the prefix is in the VRF of the BVI";
	  return 1;
	}
  return 0;
}

/* why the path is used or not, for the operator, returns 1 if it is */
static int
bgp_evpn_path_why (bgp_dest_t *d, bgp_path_t *path, u8 **s)
{
  char *why = bgp_path_why (d, path), *l3 = 0;
  int l2_used, l3_used;

  if (why)
    {
      if (path->rejected || !bgp_nh_is_reachable (path->nh_index) || d->best == ~0 || d->in_queue)
	*s = format (*s, "%s", why);
      else
	*s = format (*s, "another path is better: %s", why);
      return 0;
    }
  if (path->peer_index == ~0)
    {
      *s = format (*s, "originated by this VPP");
      return 1;
    }

  switch (d->pfx.route_type)
    {
    case BGP_EVPN_ROUTE_AD:
    case BGP_EVPN_ROUTE_ES:
      *s = format (*s, "it describes a segment");
      return 1;

    case BGP_EVPN_ROUTE_IP_PREFIX:
      l3_used = bgp_evpn_l3_why (d, &l3);
      *s = format (*s, "%s", l3);
      return l3_used;

    default:
      l2_used = bgp_evpn_l2_why (d, &why);
      l3_used = bgp_evpn_l3_why (d, &l3);
      *s = format (*s, "%s", why);
      /* with a second label it is also a host route */
      if (l3_used || (l3[0] && bgp_attr_get (d->best_attr)->evpn->n_labels == 2))
	*s = format (*s, ", for IP routing: %s", l3);
      return l2_used || l3_used;
    }
}

static u32
bgp_evpn_attr_vni (bgp_attr_t *a)
{
  if (a->evpn && a->evpn->n_labels)
    return a->evpn->labels[0];
  /* of an inclusive multicast route it is in the PMSI tunnel attribute */
  if (vec_len (a->pmsi) >= 5)
    return a->pmsi[2] << 16 | a->pmsi[3] << 8 | a->pmsi[4];
  return 0;
}

static const cli_column_t bgp_evpn_route_columns[] = {
  { "vrf", "VRF" },
  { "prefix", "Prefix" },
  { "vni", "VNI" },
  { "from", "From" },
  { "next_hop", "Next Hop" },
  { "used", "Used" },
  { "reason", "Reason" },
  { "ext_communities", "Extended Communities" },
  {},
};

static clib_error_t *
show_bgp_evpn_routes_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *mac = cli_get (ctx, "mac"), *ip = cli_get (ctx, "ip"),
	      *prefix = cli_get (ctx, "prefix"), *neighbor = cli_get (ctx, "neighbor"),
	      *rd = cli_get (ctx, "rd"), *rt = cli_get (ctx, "rt");
  u32 vni = cli_u64 (ctx, "vni", 0), vni2 = 0, type = cli_u64 (ctx, "type", 0),
      table_id = cli_u64 (ctx, "vrf", ~0), bd_id = cli_u64 (ctx, "bridge-domain", 0);
  ip46_address_t ip46 = {}, prefix46 = {};
  ip_address_t addr, neighbor_addr;
  clib_error_t *err = 0;
  bgp_evpn_vni_t *v;
  bgp_path_t *path;
  bgp_show_t show;
  bgp_dest_t *d;
  u64 *rts = 0;
  u8 rd_id[8];

  if (bd_id)
    {
      pool_foreach (v, bgp_evpn_main.vnis)
	if (v->cfg.bd_id == bd_id)
	  {
	    vni2 = v->cfg.vni;
	    table_id = v->cfg.table_id;
	  }
      if (vni2 == 0)
	return clib_error_return (0, "bridge domain %u has no VNI", bd_id);
    }
  if (rd && (err = bgp_evpn_rd_parse (rd->str, rd_id)))
    return err;
  if (rt && (err = bgp_evpn_rt_parse (rt->str, &rts, 1)))
    return err;
  if (neighbor)
    bgp_cli_address (neighbor, &neighbor_addr);
  if (ip)
    {
      bgp_cli_address (ip, &addr);
      ip_address_to_46 (&addr, &ip46);
    }
  if (prefix)
    {
      ip_prefix_t pfx = { .len = prefix->prefix.len };

      ip_address_set (&pfx.addr, prefix->prefix.addr, prefix->prefix.is_ip6 ? AF_IP6 : AF_IP4);
      ip_prefix_normalize (&pfx);
      ip_address_to_46 (&pfx.addr, &prefix46);
    }

  bgp_show_init (&show, ctx, bgp_evpn_route_columns);
  pool_foreach (d, bgp_main.dests)
    {
      if (d->pfx.af != BGP_AF_L2VPN_EVPN || (table_id != ~0 && d->pfx.table_id != table_id) ||
	  (type && d->pfx.route_type != type) ||
	  (mac && (d->pfx.route_type != BGP_EVPN_ROUTE_MAC_IP ||
		   memcmp (d->pfx.mac, mac->prefix.addr, 6))) ||
	  (ip && (d->pfx.route_type != BGP_EVPN_ROUTE_MAC_IP || d->pfx.len == 0 ||
		  !ip46_address_is_equal (&d->pfx.addr, &ip46))) ||
	  (prefix && (d->pfx.route_type != BGP_EVPN_ROUTE_IP_PREFIX ||
		      d->pfx.len != prefix->prefix.len || d->pfx.is_ip6 != prefix->prefix.is_ip6 ||
		      !ip46_address_is_equal (&d->pfx.addr, &prefix46))) ||
	  (rd && memcmp (d->pfx.rd, rd_id, sizeof (rd_id))))
	continue;

      vec_foreach (path, d->paths)
	{
	  bgp_attr_t *a = bgp_attr_get (path->attr_index);
	  bgp_peer_t *p = path->peer_index == ~0 ? 0 : bgp_peer_get (path->peer_index);
	  u32 path_vni = bgp_evpn_attr_vni (a);
	  u8 *why = 0;
	  int used;

	  if ((vni && path_vni != vni) || (vni2 && path_vni != vni2) ||
	      (rt && !bgp_evpn_rt_match (rts[0], a)) ||
	      (neighbor && (p == 0 || ip_address_cmp (&p->cfg.addr, &neighbor_addr))))
	    continue;

	  used = bgp_evpn_path_why (d, path, &why);
	  bgp_show_row (&show);
	  bgp_show_num (&show, "vrf", d->pfx.table_id);
	  bgp_show_str (&show, "prefix", "%U", format_bgp_prefix, &d->pfx);
	  bgp_show_num (&show, "vni", path_vni);
	  if (p)
	    bgp_show_str (&show, "from", "%U", format_ip_address, &p->cfg.addr);
	  else
	    bgp_show_str (&show, "from", "local");
	  bgp_show_str (&show, "next_hop", "%U", format_ip46_address, &a->next_hop, IP46_TYPE_ANY);
	  bgp_show_str (&show, "used", used ? "yes" : "no");
	  bgp_show_str (&show, "reason", "%v", why);
	  bgp_show_str (&show, "ext_communities", "%U", format_bgp_ext_communities,
			a->ext_communities);
	  bgp_show_row_end (&show);
	  vec_free (why);
	}
    }
  vec_free (rts);
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_evpn_routes_command, static) = {
  .path = "show bgp evpn routes",
  .short_help = "Show the EVPN routes, and why each one is used or not",
  .args = CLI_ARGS (
    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id of the peers"),
    CLI_OPT_KEYWORD ("vni", cli_type_u32, .min = 1, .max = BGP_EVPN_MAX_VNI),
    CLI_OPT_KEYWORD ("bridge-domain", cli_type_u32, .min = 1, .help = "id, of its VNI"),
    CLI_OPT_KEYWORD ("type", cli_type_u32, .min = 1, .max = 5,
		     .help = "1 Ethernet A-D, 2 MAC/IP, 3 inclusive multicast, 4 Ethernet segment, "
			     "5 IP prefix"),
    CLI_OPT_KEYWORD ("mac", cli_type_mac_address),
    CLI_OPT_KEYWORD ("ip", cli_type_ip_address, .help = "of a MAC/IP route"),
    CLI_OPT_KEYWORD ("prefix", cli_type_ip_prefix, .help = "of an IP prefix route"),
    CLI_OPT_KEYWORD ("rd", cli_type_string, .help = "route distinguisher, <asn|ipv4>:<n>"),
    CLI_OPT_KEYWORD ("rt", cli_type_string, .help = "route target, rt:<asn|ipv4|*>:<n>"),
    CLI_OPT_KEYWORD ("neighbor", cli_type_ip_address, .help = "the peer which sent them")),
  .handler = show_bgp_evpn_routes_command_fn,
  .is_structured = 1,
};

/* the commands of the configuration */

static clib_error_t *
set_bgp_evpn_rt_set_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  u64 *import_rts = 0, *export_rts = 0;
  clib_error_t *err = 0;
  cli_value_t *v;

  cli_foreach (v, ctx, "import-rt")
  {
    if (err == 0)
      err = bgp_evpn_rt_parse (v->str, &import_rts, 1);
  }
  cli_foreach (v, ctx, "export-rt")
  {
    if (err == 0)
      err = bgp_evpn_rt_parse (v->str, &export_rts, 0);
  }
  if (err == 0)
    err = bgp_evpn_rt_set_add (cli_get (ctx, "name")->str, import_rts, export_rts);
  vec_free (import_rts);
  vec_free (export_rts);
  return err;
}

VLIB_CLI_COMMAND (set_bgp_evpn_rt_set_command, static) = {
  .path = "set bgp evpn rt-set",
  .short_help = "Add route targets which several VNIs have, or change them",
  .args = CLI_ARGS (CLI_VALUE ("name", cli_type_string),
		    CLI_OPT_KEYWORD_F ("import-rt", cli_type_string, CLI_F_REPEAT,
				       .help = "rt:<asn|ipv4>:<n>, or rt:*:<n> of any AS"),
		    CLI_OPT_KEYWORD_F ("export-rt", cli_type_string, CLI_F_REPEAT,
				       .help = "rt:<asn|ipv4>:<n>")),
  .handler = set_bgp_evpn_rt_set_command_fn,
};

static clib_error_t *
delete_bgp_evpn_rt_set_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return bgp_evpn_rt_set_del (cli_get (ctx, "name")->str);
}

VLIB_CLI_COMMAND (delete_bgp_evpn_rt_set_command, static) = {
  .path = "delete bgp evpn rt-set",
  .short_help = "Delete a set of route targets which no VNI uses",
  .args = CLI_ARGS (CLI_VALUE ("name", cli_type_string)),
  .handler = delete_bgp_evpn_rt_set_command_fn,
};

static const cli_column_t bgp_evpn_rt_set_columns[] = {
  { "name", "Name" },
  { "import_rts", "Import RTs" },
  { "export_rts", "Export RTs" },
  { "vnis", "VNIs" },
  {},
};

static clib_error_t *
show_bgp_evpn_rt_sets_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_rt_set_t *s;
  bgp_evpn_vni_t *v;
  bgp_show_t show;

  bgp_show_init (&show, ctx, bgp_evpn_rt_set_columns);
  vec_foreach (s, bgp_evpn_main.rt_sets)
    {
      u8 *vnis = 0;

      pool_foreach (v, bgp_evpn_main.vnis)
	if (bgp_evpn_rt_set_is_used (v, s->name))
	  vnis = format (vnis, "%s%u", vnis ? " " : "", v->cfg.vni);
      bgp_show_row (&show);
      bgp_show_str (&show, "name", "%v", s->name);
      bgp_show_str (&show, "import_rts", "%U", format_bgp_ext_communities, s->import_rts);
      bgp_show_str (&show, "export_rts", "%U", format_bgp_ext_communities, s->export_rts);
      bgp_show_str (&show, "vnis", "%v", vnis);
      bgp_show_row_end (&show);
      vec_free (vnis);
    }
  return bgp_show_emit (vm, &show);
}

VLIB_CLI_COMMAND (show_bgp_evpn_rt_sets_command, static) = {
  .path = "show bgp evpn rt-sets",
  .short_help = "Show the sets of route targets",
  .handler = show_bgp_evpn_rt_sets_command_fn,
  .is_structured = 1,
};

static void
bgp_evpn_route_from_cli (cli_ctx_t *ctx, bgp_evpn_route_t *r)
{
  cli_value_t *ip = cli_get (ctx, "ip");
  ip_address_t addr;

  *r = (bgp_evpn_route_t) {
    .table_id = cli_u64 (ctx, "vrf", 0),
    .vni = cli_u64 (ctx, "vni", 0),
    .is_static = cli_flag (ctx, "static"),
  };
  clib_memcpy (r->mac, cli_get (ctx, "mac")->prefix.addr, sizeof (r->mac));
  if (ip)
    {
      bgp_cli_address (ip, &addr);
      ip_address_to_46 (&addr, &r->addr);
      r->len = ip_addr_version (&addr) == AF_IP4 ? 32 : 128;
    }
}

static clib_error_t *
set_bgp_evpn_route_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_route_t r;

  bgp_evpn_route_from_cli (ctx, &r);
  return bgp_evpn_route_add (&r);
}

VLIB_CLI_COMMAND (set_bgp_evpn_route_command, static) = {
  .path = "set bgp evpn route",
  .short_help = "Originate a MAC/IP route of a VNI whose address does not have to be learned",
  .args = CLI_ARGS (CLI_KEYWORD ("vni", cli_type_u32, .min = 1, .max = BGP_EVPN_MAX_VNI),
		    CLI_KEYWORD ("mac", cli_type_mac_address),
		    CLI_OPT_KEYWORD ("ip", cli_type_ip_address, .help = "address of the host"),
		    CLI_FLAG ("static", .help = "the address does not move, RFC 7432 section 15.2"),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = set_bgp_evpn_route_command_fn,
};

static clib_error_t *
delete_bgp_evpn_route_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_route_t r;

  bgp_evpn_route_from_cli (ctx, &r);
  return bgp_evpn_route_del (&r);
}

VLIB_CLI_COMMAND (delete_bgp_evpn_route_command, static) = {
  .path = "delete bgp evpn route",
  .short_help = "Withdraw a MAC/IP route of the configuration",
  .args = CLI_ARGS (CLI_KEYWORD ("vni", cli_type_u32, .min = 1, .max = BGP_EVPN_MAX_VNI),
		    CLI_KEYWORD ("mac", cli_type_mac_address),
		    CLI_OPT_KEYWORD ("ip", cli_type_ip_address),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id, 0 if not given")),
  .handler = delete_bgp_evpn_route_command_fn,
};

static clib_error_t *
set_bgp_evpn_duplicate_macs_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bgp_evpn_dup_config_t cfg = {
    .is_disabled = cli_flag (ctx, "disable"),
    .max_moves = cli_u64 (ctx, "max-moves", 0),
    .time = cli_u64 (ctx, "time", 0),
  };

  return bgp_evpn_dup_set (&cfg);
}

VLIB_CLI_COMMAND (set_bgp_evpn_duplicate_macs_command, static) = {
  .path = "set bgp evpn duplicate-macs",
  .short_help = "Set when a MAC address which moves is a duplicate, RFC 7432 section 15.1, a "
		"parameter which is not given gets its default",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("max-moves", cli_type_u32, .min = 1, .max = 1000,
				     .def = CLIB_STRINGIFY (BGP_EVPN_DUP_MOVES),
				     .help = "moves which are not too many"),
		    CLI_OPT_KEYWORD ("time", cli_type_u32, .min = 2, .max = 86400,
				     .def = CLIB_STRINGIFY (BGP_EVPN_DUP_TIME),
				     .help = "seconds in which they are counted"),
		    CLI_FLAG ("disable", .help = "the moves are not limited")),
  .handler = set_bgp_evpn_duplicate_macs_command_fn,
};

static clib_error_t *
clear_bgp_evpn_duplicate_macs_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  cli_value_t *mac = cli_get (ctx, "mac");
  u32 n = bgp_evpn_dup_clear (cli_u64 (ctx, "vrf", ~0), cli_u64 (ctx, "vni", 0),
			      mac ? mac->prefix.addr : 0);

  vlib_cli_output (vm, "%u duplicate addresses cleared", n);
  return 0;
}

VLIB_CLI_COMMAND (clear_bgp_evpn_duplicate_macs_command, static) = {
  .path = "clear bgp evpn duplicate-macs",
  .short_help = "Use and originate the duplicate MAC addresses again",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("vni", cli_type_u32, .min = 1, .max = BGP_EVPN_MAX_VNI),
		    CLI_OPT_KEYWORD ("mac", cli_type_mac_address),
		    CLI_OPT_KEYWORD ("vrf", cli_type_u32, .help = "table id of the peers")),
  .handler = clear_bgp_evpn_duplicate_macs_command_fn,
};
