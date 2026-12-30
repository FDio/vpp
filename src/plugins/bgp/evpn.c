/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* EVPN over VXLAN, RFC 7432 and RFC 8365. The routes are in the RIB as those
 * of the other families. A VNI imports the best paths with its route targets
 * into its bridge domain: an inclusive multicast route adds a tunnel, a MAC/IP
 * route an entry of the L2 FIB. The MAC addresses which the bridge domain
 * learns on its other ports are originated. The routes of IP prefixes are in
 * evpn_ip.c, those of Ethernet segments in evpn_es.c.
 *
 * Paths are looked at by best_peer and best_attr of their destination, which
 * holds a reference. The index of the best path is not valid between a change
 * of the paths and the next choice of the best one. */

#include <vnet/plugin/plugin.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_bd.h>
#include <vnet/l2/l2_fib.h>
#include <vxlan/vxlan.h>
#include <bgp/evpn.h>

/* the tunnels are in one split horizon group, what comes from a VTEP does not
   go to another one */
#define BGP_EVPN_SHG 1

bgp_evpn_main_t bgp_evpn_main;

typedef int (bgp_evpn_vxlan_add_del_fn_t) (vnet_vxlan_add_del_tunnel_args_t *a, u32 *sw_if_index);

/* a MAC address of the L2 FIB on a local port */
typedef struct
{
  u32 vni_index, sw_if_index;
  u8 mac[6];
  u8 is_static, is_age_not;
} bgp_evpn_local_t;

static u64
bgp_evpn_vni_key (u32 table_id, u32 vni)
{
  return (u64) table_id << 32 | vni;
}

bgp_evpn_vni_t *
bgp_evpn_vni_find (u32 table_id, u32 vni)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  uword *p = hash_get (em->vni_by_key, bgp_evpn_vni_key (table_id, vni));

  return p ? pool_elt_at_index (em->vnis, p[0]) : 0;
}

void
bgp_evpn_vni_config_free (bgp_evpn_vni_config_t *cfg)
{
  u8 **s;

  vec_free (cfg->import_rts);
  vec_free (cfg->export_rts);
  vec_free (cfg->networks);
  vec_foreach (s, cfg->rt_sets)
    vec_free (*s);
  vec_free (cfg->rt_sets);
}

static u64
bgp_evpn_mac_key (u8 *mac)
{
  u64 key = 0;

  clib_memcpy (&key, mac, 6);
  return key;
}

/* the sequence number of the MAC Mobility community, 0 without one, RFC 7432
   section 7.7 */
u32
bgp_evpn_mac_mobility (bgp_attr_t *a, u8 *is_static)
{
  u64 *c;

  *is_static = 0;
  vec_foreach (c, a->ext_communities)
    if (*c >> 48 == (BGP_EXT_COMMUNITY_EVPN << 8 | BGP_EXT_COMMUNITY_MAC_MOBILITY))
      {
	*is_static = *c >> 40 & 1;
	return *c;
      }
  return 0;
}

/* the NLRI, RFC 7432 section 7 */

static u32
bgp_evpn_get_label (u8 *p)
{
  return p[0] << 16 | p[1] << 8 | p[2];
}

static void
bgp_evpn_put_label (u8 *p, u32 label)
{
  p[0] = label >> 16;
  p[1] = label >> 8;
  p[2] = label;
}

/* the address of len bits, 0 if it is not one */
static int
bgp_evpn_get_ip (u8 *p, u8 len, ip46_address_t *a)
{
  if (len == 32)
    {
      ip4_address_t ip4;

      clib_memcpy (&ip4, p, 4);
      ip46_address_set_ip4 (a, &ip4);
      return 1;
    }
  if (len == 128)
    {
      clib_memcpy (&a->ip6, p, 16);
      return 1;
    }
  return 0;
}

static void
bgp_evpn_put_ip (u8 *p, u8 len, ip46_address_t *a)
{
  if (len == 32)
    clib_memcpy (p, &a->ip4, 4);
  else if (len == 128)
    clib_memcpy (p, &a->ip6, 16);
}

/* 0 if they are malformed. The routes of the types which are not supported
   are skipped, attrs gets one element for each of the others, without labels
   for an inclusive multicast route. */
int
bgp_evpn_nlri_parse (u8 *p, u32 len, u32 table_id, int add_path, bgp_prefix_t **prefixes,
		     u32 **path_ids, bgp_evpn_attr_t **attrs)
{
  while (len)
    {
      bgp_prefix_t pfx = {
	.table_id = table_id,
	.af = BGP_AF_L2VPN_EVPN,
      };
      bgp_evpn_attr_t attr = {};
      u32 path_id = 0, n;
      u8 *v;

      if (add_path)
	{
	  if (len < 4)
	    return 0;
	  path_id = clib_net_to_host_u32 (*(u32u *) p);
	  p += 4;
	  len -= 4;
	}

      if (len < 2 || (n = p[1]) > len - 2)
	return 0;
      pfx.route_type = p[0];
      v = p + 2;
      p += 2 + n;
      len -= 2 + n;

      if (pfx.route_type == BGP_EVPN_ROUTE_MAC_IP)
	{
	  /* RD, ESI, Ethernet tag, MAC length and address, IP length and
	     address, one label or two */
	  u32 ip_bytes;

	  if (n < 33 || v[22] != 48)
	    return 0;
	  pfx.len = v[29];
	  ip_bytes = pfx.len / 8;
	  if ((pfx.len != 0 && pfx.len != 32 && pfx.len != 128) ||
	      (n != 33 + ip_bytes && n != 36 + ip_bytes))
	    return 0;
	  clib_memcpy (attr.esi, v + 8, sizeof (attr.esi));
	  pfx.eth_tag = clib_net_to_host_u32 (*(u32u *) (v + 18));
	  clib_memcpy (pfx.mac, v + 23, sizeof (pfx.mac));
	  bgp_evpn_get_ip (v + 30, pfx.len, &pfx.addr);
	  attr.n_labels = (n - 30 - ip_bytes) / 3;
	  for (int i = 0; i < attr.n_labels; i++)
	    attr.labels[i] = bgp_evpn_get_label (v + 30 + ip_bytes + 3 * i);
	}
      else if (pfx.route_type == BGP_EVPN_ROUTE_IMET)
	{
	  /* RD, Ethernet tag, IP length and address */
	  if (n < 13 || n != 13 + v[12] / 8 || !bgp_evpn_get_ip (v + 13, v[12], &pfx.addr))
	    return 0;
	  pfx.len = v[12];
	  pfx.eth_tag = clib_net_to_host_u32 (*(u32u *) (v + 8));
	}
      else if (pfx.route_type == BGP_EVPN_ROUTE_AD)
	{
	  /* RD, ESI, Ethernet tag, label */
	  if (n != 25)
	    return 0;
	  clib_memcpy (pfx.esi, v + 8, sizeof (pfx.esi));
	  pfx.eth_tag = clib_net_to_host_u32 (*(u32u *) (v + 18));
	  attr.n_labels = 1;
	  attr.labels[0] = bgp_evpn_get_label (v + 22);
	}
      else if (pfx.route_type == BGP_EVPN_ROUTE_ES)
	{
	  /* RD, ESI, IP length and address */
	  if (n < 19 || n != 19 + v[18] / 8 || !bgp_evpn_get_ip (v + 19, v[18], &pfx.addr))
	    return 0;
	  clib_memcpy (pfx.esi, v + 8, sizeof (pfx.esi));
	  pfx.len = v[18];
	}
      else if (pfx.route_type == BGP_EVPN_ROUTE_IP_PREFIX)
	{
	  /* RD, ESI, Ethernet tag, length of the prefix, the prefix and the
	     gateway of the same family, label */
	  u32 ip_bytes = n == 34 ? 4 : 16;

	  if ((n != 34 && n != 58) || v[22] > 8 * ip_bytes)
	    return 0;
	  clib_memcpy (attr.esi, v + 8, sizeof (attr.esi));
	  pfx.eth_tag = clib_net_to_host_u32 (*(u32u *) (v + 18));
	  pfx.len = v[22];
	  pfx.is_ip6 = ip_bytes == 16;
	  bgp_evpn_get_ip (v + 23, 8 * ip_bytes, &pfx.addr);
	  if (pfx.is_ip6)
	    ip6_address_normalize (&pfx.addr.ip6, pfx.len);
	  else
	    ip4_address_normalize (&pfx.addr.ip4, pfx.len);
	  bgp_evpn_get_ip (v + 23 + ip_bytes, 8 * ip_bytes, &attr.gw);
	  attr.n_labels = 1;
	  attr.labels[0] = bgp_evpn_get_label (v + 23 + 2 * ip_bytes);
	}
      else
	continue;

      clib_memcpy (pfx.rd, v, sizeof (pfx.rd));
      vec_add1 (*prefixes, pfx);
      vec_add1 (*path_ids, path_id);
      if (attrs)
	vec_add1 (*attrs, attr);
    }

  return 1;
}

/* a is 0 for a withdrawn route, which has one label */
u32
bgp_evpn_nlri_len (bgp_prefix_t *pfx, bgp_attr_t *a)
{
  switch (pfx->route_type)
    {
    case BGP_EVPN_ROUTE_AD:
      return 2 + 25;
    case BGP_EVPN_ROUTE_IMET:
      return 2 + 13 + pfx->len / 8;
    case BGP_EVPN_ROUTE_ES:
      return 2 + 19 + pfx->len / 8;
    case BGP_EVPN_ROUTE_IP_PREFIX:
      return 2 + (pfx->is_ip6 ? 58 : 34);
    }
  return 2 + 30 + pfx->len / 8 + 3 * (a && a->evpn ? a->evpn->n_labels : 1);
}

void
bgp_evpn_nlri_put (bgp_prefix_t *pfx, bgp_attr_t *a, u8 *p)
{
  u32 n = bgp_evpn_nlri_len (pfx, a);

  clib_memset (p, 0, n);
  p[0] = pfx->route_type;
  p[1] = n - 2;
  p += 2;
  clib_memcpy (p, pfx->rd, sizeof (pfx->rd));

  if (pfx->route_type == BGP_EVPN_ROUTE_IMET)
    {
      *(u32u *) (p + 8) = clib_host_to_net_u32 (pfx->eth_tag);
      p[12] = pfx->len;
      bgp_evpn_put_ip (p + 13, pfx->len, &pfx->addr);
      return;
    }

  if (pfx->route_type == BGP_EVPN_ROUTE_ES)
    {
      clib_memcpy (p + 8, pfx->esi, sizeof (pfx->esi));
      p[18] = pfx->len;
      bgp_evpn_put_ip (p + 19, pfx->len, &pfx->addr);
      return;
    }

  if (pfx->route_type == BGP_EVPN_ROUTE_AD)
    {
      clib_memcpy (p + 8, pfx->esi, sizeof (pfx->esi));
      *(u32u *) (p + 18) = clib_host_to_net_u32 (pfx->eth_tag);
      if (a && a->evpn)
	bgp_evpn_put_label (p + 22, a->evpn->labels[0]);
      return;
    }

  if (pfx->route_type == BGP_EVPN_ROUTE_IP_PREFIX)
    {
      u32 ip_bytes = pfx->is_ip6 ? 16 : 4;

      *(u32u *) (p + 18) = clib_host_to_net_u32 (pfx->eth_tag);
      p[22] = pfx->len;
      bgp_evpn_put_ip (p + 23, 8 * ip_bytes, &pfx->addr);
      if (a && a->evpn)
	{
	  clib_memcpy (p + 8, a->evpn->esi, sizeof (a->evpn->esi));
	  bgp_evpn_put_ip (p + 23 + ip_bytes, 8 * ip_bytes, &a->evpn->gw);
	  bgp_evpn_put_label (p + 23 + 2 * ip_bytes, a->evpn->labels[0]);
	}
      return;
    }

  *(u32u *) (p + 18) = clib_host_to_net_u32 (pfx->eth_tag);
  p[22] = 48;
  clib_memcpy (p + 23, pfx->mac, sizeof (pfx->mac));
  p[29] = pfx->len;
  bgp_evpn_put_ip (p + 30, pfx->len, &pfx->addr);
  if (a && a->evpn)
    {
      clib_memcpy (p + 8, a->evpn->esi, sizeof (a->evpn->esi));
      for (int i = 0; i < a->evpn->n_labels; i++)
	bgp_evpn_put_label (p + 30 + pfx->len / 8 + 3 * i, a->evpn->labels[i]);
    }
}

/* <asn>:<n> or <ipv4>:<n>, RFC 4364 section 4.2 */
clib_error_t *
bgp_evpn_rd_parse (u8 *s, u8 *rd)
{
  unformat_input_t in;
  ip4_address_t ip;
  u32 asn, n;
  int ok = 0;

  clib_memset (rd, 0, 8);
  unformat_init_string (&in, (char *) s, vec_len (s));
  if (unformat (&in, "%U:%u", unformat_ip4_address, &ip, &n))
    {
      ok = n <= 0xffff;
      rd[1] = 1;
      clib_memcpy (rd + 2, &ip, 4);
      *(u16u *) (rd + 6) = clib_host_to_net_u16 (n);
    }
  else if (unformat (&in, "%u:%u", &asn, &n))
    {
      ok = asn <= 0xffff || n <= 0xffff;
      if (asn <= 0xffff)
	{
	  *(u16u *) (rd + 2) = clib_host_to_net_u16 (asn);
	  *(u32u *) (rd + 4) = clib_host_to_net_u32 (n);
	}
      else
	{
	  rd[1] = 2;
	  *(u32u *) (rd + 2) = clib_host_to_net_u32 (asn);
	  *(u16u *) (rd + 6) = clib_host_to_net_u16 (n);
	}
    }
  ok = ok && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);

  if (!ok)
    return clib_error_return (0, "route distinguisher %v is not <asn>:<n> or <ipv4>:<n>", s);
  return 0;
}

/* adds the route target to rts, rt:*:<n> of any AS only if it is imported */
clib_error_t *
bgp_evpn_rt_parse (u8 *s, u64 **rts, int is_import)
{
  unformat_input_t in;
  clib_error_t *err;
  u32 n;
  u64 rt;
  int ok;

  unformat_init_string (&in, (char *) s, vec_len (s));
  ok = unformat (&in, "rt:*:%u", &n) && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);
  if (ok)
    {
      if (!is_import)
	return clib_error_return (0, "%v is only a route target of imported routes", s);
      vec_add1 (*rts,
		(u64) BGP_EVPN_RT_ANY_AS << 56 | (u64) BGP_EXT_COMMUNITY_ROUTE_TARGET << 48 | n);
      return 0;
    }

  err = bgp_ext_community_parse (s, &rt);
  if (err)
    return err;
  if ((rt >> 48 & 0xff) != BGP_EXT_COMMUNITY_ROUTE_TARGET || rt >> 56 > BGP_EXT_COMMUNITY_AS4)
    return clib_error_return (0, "%v is not a route target, rt:<asn>:<n> or rt:<ipv4>:<n>", s);
  vec_add1 (*rts, rt);
  return 0;
}

/* one of any AS has the number, which has 32 bits after an AS of 2 octets and
   16 after another one */
int
bgp_evpn_rt_match (u64 rt, bgp_attr_t *a)
{
  u32 n = rt;
  u64 *c;

  if (rt >> 56 != BGP_EVPN_RT_ANY_AS)
    return bgp_attr_has_ext_community (a, rt);

  vec_foreach (c, a->ext_communities)
    {
      if ((*c >> 48 & 0xff) != BGP_EXT_COMMUNITY_ROUTE_TARGET)
	continue;
      if ((*c >> 56 == BGP_EXT_COMMUNITY_AS2 && (u32) *c == n) ||
	  ((*c >> 56 == BGP_EXT_COMMUNITY_AS4 || *c >> 56 == BGP_EXT_COMMUNITY_IP4) &&
	   (*c & 0xffff) == n))
	return 1;
    }
  return 0;
}

u8 *
format_bgp_evpn_rd (u8 *s, va_list *args)
{
  u8 *rd = va_arg (*args, u8 *);
  u16 type = clib_net_to_host_u16 (*(u16u *) rd);

  switch (type)
    {
    case 0:
      return format (s, "%u:%u", clib_net_to_host_u16 (*(u16u *) (rd + 2)),
		     clib_net_to_host_u32 (*(u32u *) (rd + 4)));
    case 1:
      return format (s, "%U:%u", format_ip4_address, rd + 2,
		     clib_net_to_host_u16 (*(u16u *) (rd + 6)));
    case 2:
      return format (s, "%u:%u", clib_net_to_host_u32 (*(u32u *) (rd + 2)),
		     clib_net_to_host_u16 (*(u16u *) (rd + 6)));
    }
  return format (s, "0x%016lx", clib_net_to_host_u64 (*(u64u *) rd));
}

/* [1]:[<rd>]:[<tag>]:[<esi>], [2]:[<rd>]:[<tag>]:[<mac>] with :[<ip>] if it has
   one, [3]:[<rd>]:[<tag>]:[<ip>], [4]:[<rd>]:[<esi>]:[<ip>] and
   [5]:[<rd>]:[<tag>]:[<prefix>] */
u8 *
format_bgp_evpn_prefix (u8 *s, va_list *args)
{
  bgp_prefix_t *pfx = va_arg (*args, bgp_prefix_t *);

  s = format (s, "[%u]:[%U]", pfx->route_type, format_bgp_evpn_rd, pfx->rd);
  if (pfx->route_type != BGP_EVPN_ROUTE_ES)
    s = format (s, ":[%u]", pfx->eth_tag);
  if (pfx->route_type == BGP_EVPN_ROUTE_IP_PREFIX)
    return format (s, ":[%U/%u]", format_ip46_address, &pfx->addr,
		   pfx->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, pfx->len);
  if (pfx->route_type == BGP_EVPN_ROUTE_AD || pfx->route_type == BGP_EVPN_ROUTE_ES)
    s = format (s, ":[%U]", format_bgp_esi, pfx->esi);
  if (pfx->route_type == BGP_EVPN_ROUTE_MAC_IP)
    s = format (s, ":[%U]", format_ethernet_address, pfx->mac);
  if (pfx->len)
    s = format (s, ":[%U]", format_ip46_address, &pfx->addr,
		pfx->len == 32 ? IP46_TYPE_IP4 : IP46_TYPE_IP6);
  return s;
}

/* the L2 FIB */

/* 1 if the bridge domain has an entry for the address */
static int
bgp_evpn_l2fib_get (u8 *mac, u32 bd_index, l2fib_entry_result_t *r)
{
  clib_bihash_kv_8_8_t kv;

  if (!l2fib_main.mac_table_initialized)
    return 0;
  kv.key = l2fib_make_key (mac, bd_index);
  if (clib_bihash_search_8_8 (&l2fib_main.mac_table, &kv, &kv))
    return 0;
  r->raw = kv.value;
  return 1;
}

/* A remote address does not age, but moves to a local port when it is learned
   there, unless its route says that it is static, RFC 7432 section 15.2. An
   entry of the operator or of the BVI is not replaced. */
static void
bgp_evpn_mac_install (bgp_evpn_vni_t *v, bgp_evpn_mac_t *m)
{
  l2fib_entry_result_flags_t flags = L2FIB_ENTRY_RESULT_FLAG_AGE_NOT;
  u32 sw_if_index = m->es_sw_if_index;
  l2fib_entry_result_t r;

  if (m->tunnel != ~0)
    sw_if_index = pool_elt_at_index (v->tunnels, m->tunnel)->sw_if_index;
  if (sw_if_index == ~0)
    return;
  if (bgp_evpn_l2fib_get (m->mac, v->bd_index, &r) &&
      !clib_bitmap_get (bgp_evpn_main.tunnel_sw_if_indices, r.fields.sw_if_index) &&
      (l2fib_entry_result_is_set_STATIC (&r) || l2fib_entry_result_is_set_BVI (&r) ||
       l2fib_entry_result_is_set_FILTER (&r)))
    return;

  if (m->remote_static)
    flags |= L2FIB_ENTRY_RESULT_FLAG_STATIC;
  l2fib_add_entry (m->mac, v->bd_index, sw_if_index, flags);
}

/* the VNI in the route, 0 if it has none */
u32
bgp_evpn_route_vni (bgp_prefix_t *pfx, bgp_attr_t *a)
{
  if (pfx->af != BGP_AF_L2VPN_EVPN)
    return 0;
  if (pfx->route_type == BGP_EVPN_ROUTE_IMET)
    return vec_len (a->pmsi) >= 5 ? bgp_evpn_get_label (a->pmsi + 2) : 0;
  return a->evpn && a->evpn->n_labels ? a->evpn->labels[0] : 0;
}

/* the tunnels */

static void
bgp_evpn_tunnel_args (bgp_evpn_vni_t *v, bgp_evpn_tunnel_t *t, u32 fib_index, u8 is_add,
		      vnet_vxlan_add_del_tunnel_args_t *a)
{
  *a = (vnet_vxlan_add_del_tunnel_args_t) {
    .is_add = is_add,
    .is_ip6 = !ip46_address_is_ip4 (&t->addr),
    .instance = ~0,
    .src = v->local,
    .dst = t->addr,
    .mcast_sw_if_index = ~0,
    .encap_fib_index = fib_index,
    .decap_next_index = ~0,
    .vni = v->cfg.vni,
  };
}

static u32
bgp_evpn_encap_fib_index (bgp_evpn_vni_t *v, bgp_evpn_tunnel_t *t)
{
  return fib_table_find (ip46_address_is_ip4 (&t->addr) ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6,
			 v->cfg.table_id);
}

/* creates the interface, with the addresses which wait for it */
static void
bgp_evpn_tunnel_create (bgp_evpn_vni_t *v, bgp_evpn_tunnel_t *t)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_vxlan_add_del_fn_t *add_del = em->vxlan_add_del;
  vlib_main_t *vm = vlib_get_main ();
  u32 fib_index = bgp_evpn_encap_fib_index (v, t), sw_if_index = ~0;
  vnet_vxlan_add_del_tunnel_args_t a;
  bgp_evpn_mac_t *m;
  int rv = VNET_API_ERROR_NO_SUCH_FIB;
  char *reason;

  if (!bgp_limits_tunnel_admit (clib_bitmap_count_set_bits (em->tunnel_sw_if_indices), &reason))
    {
      if (!t->warned)
	bgp_log_warn ("VNI %u: no tunnel to %U, %s", v->cfg.vni, format_ip46_address, &t->addr,
		      IP46_TYPE_ANY, reason);
      t->warned = 1;
      return;
    }

  if (fib_index != ~0)
    {
      bgp_evpn_tunnel_args (v, t, fib_index, 1, &a);
      vlib_worker_thread_barrier_sync (vm);
      rv = add_del (&a, &sw_if_index);
      if (rv == 0)
	{
	  set_int_l2_mode (vm, vnet_get_main (), MODE_L2_BRIDGE, sw_if_index, v->bd_index,
			   L2_BD_PORT_TYPE_NORMAL, BGP_EVPN_SHG, 0);
	  /* the remote addresses come from BGP only */
	  l2input_intf_bitmap_enable (sw_if_index, L2INPUT_FEAT_LEARN, 0);
	  em->tunnel_sw_if_indices = clib_bitmap_set (em->tunnel_sw_if_indices, sw_if_index, 1);
	}
      vlib_worker_thread_barrier_release (vm);
    }

  if (rv)
    {
      if (!t->warned)
	bgp_log_warn ("VNI %u: no tunnel to %U: %U", v->cfg.vni, format_ip46_address, &t->addr,
		      IP46_TYPE_ANY, format_vnet_api_errno, rv);
      t->warned = 1;
      return;
    }

  t->warned = 0;
  t->sw_if_index = sw_if_index;
  pool_foreach (m, v->macs)
    if (m->tunnel == t - v->tunnels)
      bgp_evpn_mac_install (v, m);
  bgp_evpn_tunnel_rmac_install (v, t);

  /* it may go to a PE of a segment */
  if (pool_elts (em->es))
    {
      em->segments_dirty = 1;
      bgp_kick ();
    }
}

static void
bgp_evpn_tunnel_delete (bgp_evpn_vni_t *v, bgp_evpn_tunnel_t *t)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_vxlan_add_del_fn_t *add_del = em->vxlan_add_del;
  u32 sw_if_index = t->sw_if_index, fib_index = bgp_evpn_encap_fib_index (v, t);
  vlib_main_t *vm = vlib_get_main ();
  vnet_vxlan_add_del_tunnel_args_t a;
  int rv;

  if (sw_if_index != ~0)
    {
      bgp_evpn_tunnel_args (v, t, fib_index, 0, &a);
      vlib_worker_thread_barrier_sync (vm);
      /* before the callback of the deletion of the interface */
      t->sw_if_index = ~0;
      em->tunnel_sw_if_indices = clib_bitmap_set (em->tunnel_sw_if_indices, sw_if_index, 0);
      bgp_evpn_es_tunnel_delete (sw_if_index);
      set_int_l2_mode (vm, vnet_get_main (), MODE_L3, sw_if_index, 0, L2_BD_PORT_TYPE_NORMAL, 0, 0);
      rv = add_del (&a, 0);
      vlib_worker_thread_barrier_release (vm);
      if (rv)
	bgp_log_warn ("VNI %u: tunnel to %U not deleted: %U", v->cfg.vni, format_ip46_address,
		      &t->addr, IP46_TYPE_ANY, format_vnet_api_errno, rv);
    }

  pool_put (v->tunnels, t);
}

u32
bgp_evpn_tunnel_get (bgp_evpn_vni_t *v, ip46_address_t *addr)
{
  bgp_evpn_tunnel_t *t;

  pool_foreach (t, v->tunnels)
    if (ip46_address_is_equal (&t->addr, addr))
      return t - v->tunnels;

  pool_get_zero (v->tunnels, t);
  t->addr = *addr;
  t->sw_if_index = ~0;
  bgp_evpn_tunnel_create (v, t);
  return t - v->tunnels;
}

void
bgp_evpn_tunnel_put (bgp_evpn_vni_t *v, u32 index)
{
  bgp_evpn_tunnel_t *t = pool_elt_at_index (v->tunnels, index);

  if (t->n_macs == 0 && t->n_floods == 0 && t->n_prefixes == 0)
    bgp_evpn_tunnel_delete (v, t);
}

/* somebody else deletes the interface of a tunnel, the next walk creates it
   again if it is still needed */
static clib_error_t *
bgp_evpn_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_tunnel_t *t;
  vlib_main_t *vm = vlib_get_main ();
  bgp_evpn_vni_t *v;

  if (is_add)
    return 0;

  pool_foreach (v, em->vnis)
    if (v->cfg.is_l3 && v->bvi_sw_if_index == sw_if_index)
      bgp_evpn_ip_detach (v);
  bgp_evpn_es_interface_delete (sw_if_index);

  if (!clib_bitmap_get (em->tunnel_sw_if_indices, sw_if_index))
    return 0;

  vlib_worker_thread_barrier_sync (vm);
  em->tunnel_sw_if_indices = clib_bitmap_set (em->tunnel_sw_if_indices, sw_if_index, 0);
  bgp_evpn_es_tunnel_delete (sw_if_index);
  vlib_worker_thread_barrier_release (vm);
  pool_foreach (v, em->vnis)
    pool_foreach (t, v->tunnels)
      if (t->sw_if_index == sw_if_index)
	t->sw_if_index = ~0;
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (bgp_evpn_sw_interface_add_del);

/* the routes which the VNI originates */

static void
bgp_evpn_mac_prefix (bgp_evpn_vni_t *v, u8 *mac, bgp_prefix_t *pfx)
{
  *pfx = (bgp_prefix_t) {
    .table_id = v->cfg.table_id,
    .af = BGP_AF_L2VPN_EVPN,
    .route_type = BGP_EVPN_ROUTE_MAC_IP,
  };
  clib_memcpy (pfx->rd, v->rd, sizeof (pfx->rd));
  clib_memcpy (pfx->mac, mac, sizeof (pfx->mac));
}

static void
bgp_evpn_imet_prefix (bgp_evpn_vni_t *v, bgp_prefix_t *pfx)
{
  *pfx = (bgp_prefix_t) {
    .addr = v->local,
    .table_id = v->cfg.table_id,
    .len = ip46_address_is_ip4 (&v->local) ? 32 : 128,
    .af = BGP_AF_L2VPN_EVPN,
    .route_type = BGP_EVPN_ROUTE_IMET,
  };
  clib_memcpy (pfx->rd, v->rd, sizeof (pfx->rd));
}

/* the next hop, the route targets and the encapsulation */
void
bgp_evpn_attr_init (bgp_evpn_vni_t *v, u64 *rts, bgp_attr_t *a)
{
  *a = (bgp_attr_t) {
    .origin = BGP_ORIGIN_IGP,
    .next_hop = v->local,
    .ext_communities = vec_dup (rts),
  };
  vec_add1 (a->ext_communities, (u64) BGP_EXT_COMMUNITY_OPAQUE << 56 |
				  (u64) BGP_EXT_COMMUNITY_ENCAP << 48 |
				  BGP_EXT_COMMUNITY_ENCAP_VXLAN);
}

static void
bgp_evpn_mac_originate (bgp_evpn_vni_t *v, bgp_evpn_mac_t *m)
{
  bgp_evpn_attr_t evpn = {
    .n_labels = 1,
    .labels = { v->cfg.vni },
  };
  bgp_prefix_t pfx;
  bgp_attr_t a;

  clib_memcpy (evpn.esi, m->local_esi, sizeof (evpn.esi));
  bgp_evpn_attr_init (v, v->export_rts, &a);
  vec_add1 (a.evpn, evpn);
  if (m->local_seq || m->local_static)
    vec_add1 (a.ext_communities, (u64) BGP_EXT_COMMUNITY_EVPN << 56 |
				   (u64) BGP_EXT_COMMUNITY_MAC_MOBILITY << 48 |
				   (u64) m->local_static << 40 | m->local_seq);
  bgp_evpn_mac_prefix (v, m->mac, &pfx);
  bgp_rib_path_add (&pfx, ~0, 0, bgp_attr_intern (&a));
}

static void
bgp_evpn_mac_withdraw (bgp_evpn_vni_t *v, bgp_evpn_mac_t *m)
{
  bgp_prefix_t pfx;

  bgp_evpn_mac_prefix (v, m->mac, &pfx);
  bgp_rib_path_del (&pfx, ~0, 0);
  m->local_sw_if_index = ~0;
  m->local_static = 0;
}

static void
bgp_evpn_imet_originate (bgp_evpn_vni_t *v)
{
  bgp_prefix_t pfx;
  bgp_attr_t a;
  u8 *p;

  bgp_evpn_imet_prefix (v, &pfx);
  bgp_evpn_attr_init (v, v->export_rts, &a);
  vec_validate (a.pmsi, 4 + pfx.len / 8);
  p = a.pmsi;
  p[1] = BGP_PMSI_INGRESS_REPLICATION;
  bgp_evpn_put_label (p + 2, v->cfg.vni);
  bgp_evpn_put_ip (p + 5, pfx.len, &v->local);
  bgp_rib_path_add (&pfx, ~0, 0, bgp_attr_intern (&a));
}

/* the MAC addresses */

bgp_evpn_mac_t *
bgp_evpn_mac_find (bgp_evpn_vni_t *v, u8 *mac)
{
  uword *p = hash_get (v->mac_by_addr, bgp_evpn_mac_key (mac));

  return p ? pool_elt_at_index (v->macs, p[0]) : 0;
}

static bgp_evpn_mac_t *
bgp_evpn_mac_find_or_create (bgp_evpn_vni_t *v, u8 *mac)
{
  bgp_evpn_mac_t *m = bgp_evpn_mac_find (v, mac);

  if (m)
    return m;

  pool_get_zero (v->macs, m);
  clib_memcpy (m->mac, mac, sizeof (m->mac));
  m->tunnel = m->es_sw_if_index = m->local_sw_if_index = ~0;
  hash_set (v->mac_by_addr, bgp_evpn_mac_key (mac), m - v->macs);
  return m;
}

/* The attributes of the best route of the peers, 0 if there is none: a static
   one, the highest sequence number, the lowest VTEP, RFC 7432 section 15.
   The PEs have route distinguishers of their own, so the routes of an address
   which moved are different destinations. */
bgp_attr_t *
bgp_evpn_mac_best (bgp_evpn_mac_t *m)
{
  bgp_attr_t *best = 0;
  u32 best_seq = 0, *di;
  u8 best_static = 0;

  vec_foreach (di, m->dests)
    {
      bgp_attr_t *a = bgp_attr_get (bgp_dest_get (*di)->best_attr);
      u8 is_static;
      u32 seq = bgp_evpn_mac_mobility (a, &is_static);

      if (best == 0 || is_static > best_static ||
	  (is_static == best_static &&
	   (seq > best_seq ||
	    (seq == best_seq && ip46_address_cmp (&a->next_hop, &best->next_hop) < 0))))
	{
	  best = a;
	  best_seq = seq;
	  best_static = is_static;
	}
    }

  return best;
}

/* 1 if the address is where the route says and not on the local port. A
   static entry of the operator stays. */
static int
bgp_evpn_mac_is_remote (bgp_evpn_vni_t *v, bgp_evpn_mac_t *m, bgp_attr_t *a)
{
  u8 is_static;
  u32 seq;

  if (m->local_sw_if_index == ~0)
    return 1;
  if (m->local_static)
    return 0;
  /* on a segment which the peer has too it is at both, RFC 7432 section 15 */
  if (!bgp_evpn_esi_is_zero (m->local_esi) &&
      memcmp (m->local_esi, a->evpn->esi, sizeof (m->local_esi)) == 0)
    return 0;
  seq = bgp_evpn_mac_mobility (a, &is_static);
  if (is_static || seq != m->local_seq)
    return is_static || seq > m->local_seq;
  return ip46_address_cmp (&a->next_hop, &v->local) < 0;
}

/* 0 if the bridge domain was deleted, its tables are gone then */
static int
bgp_evpn_bd_exists (bgp_evpn_vni_t *v)
{
  return v->bd_index != ~0 && bd_find_index (&bd_main, v->cfg.bd_id) == v->bd_index;
}

/* The bridge domain answers for the IP addresses in the MAC/IP routes of the
   VTEP, or of the segment, which the address is behind, RFC 7432 section 10.
   best is 0 if it is not behind a tunnel. The workers read its table. */
static void
bgp_evpn_mac_ips_update (bgp_evpn_vni_t *v, bgp_evpn_mac_t *m, bgp_attr_t *best)
{
  vlib_main_t *vm = vlib_get_main ();
  bgp_evpn_ip_key_t *want = 0, *k, *o;
  mac_address_t mac;
  u32 *di;

  if (v->cfg.arp_suppress && best)
    vec_foreach (di, m->dests)
      {
	bgp_dest_t *d = bgp_dest_get (*di);
	bgp_attr_t *a = bgp_attr_get (d->best_attr);
	bgp_evpn_ip_key_t key = {
	  .addr = d->pfx.addr,
	  .len = d->pfx.len,
	  .is_ip6 = d->pfx.len == 128,
	};

	if (d->pfx.len == 0 || (!ip46_address_is_equal (&a->next_hop, &best->next_hop) &&
				(bgp_evpn_esi_is_zero (best->evpn->esi) ||
				 memcmp (a->evpn->esi, best->evpn->esi, sizeof (best->evpn->esi)))))
	  continue;
	vec_foreach (k, want)
	  if (memcmp (k, &key, sizeof (key)) == 0)
	    break;
	if (k == vec_end (want))
	  vec_add1 (want, key);
      }

  if (want == 0 && m->ips == 0)
    return;

  mac_address_from_bytes (&mac, m->mac);
#define _(from, other, is_add)                                                                     \
  vec_foreach (k, from)                                                                            \
    {                                                                                              \
      vec_foreach (o, other)                                                                       \
	if (memcmp (k, o, sizeof (*k)) == 0)                                                       \
	  break;                                                                                   \
      if (o == vec_end (other))                                                                    \
	bd_add_del_ip_mac (v->bd_index, k->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, &k->addr, &mac, \
			   is_add);                                                                \
    }
  if (bgp_evpn_bd_exists (v))
    {
      vlib_worker_thread_barrier_sync (vm);
      _ (m->ips, want, 0);
      _ (want, m->ips, 1);
      vlib_worker_thread_barrier_release (vm);
    }
#undef _
  vec_free (m->ips);
  m->ips = want;
}

/* ARP termination of the bridge domain, if the operator did not turn it on */
static void
bgp_evpn_arp_term_set (bgp_evpn_vni_t *v, int enable)
{
  if (bgp_evpn_bd_exists (v))
    bd_set_flags (vlib_get_main (), v->bd_index, L2_ARP_TERM, enable);
  v->arp_term_set = enable;
}

/* The sequence number of an address goes up when it moves, here or at a peer.
   One which moves too often is on two hosts, or the network has a loop: its
   route is withdrawn and those of the peers are not followed any more, until
   the operator clears it, RFC 7432 section 15.1. Returns 1 for such an address. */
static int
bgp_evpn_mac_is_duplicate (bgp_evpn_vni_t *v, bgp_evpn_mac_t *m, bgp_attr_t *best)
{
  bgp_evpn_dup_config_t *cfg = &bgp_evpn_main.dup;
  u32 max_moves = cfg->max_moves ? cfg->max_moves : BGP_EVPN_DUP_MOVES;
  u32 time = cfg->time ? cfg->time : BGP_EVPN_DUP_TIME, seq;
  f64 now = vlib_time_now (vlib_get_main ());
  u8 is_static;

  if (m->frozen_at)
    return 1;

  seq = best ? bgp_evpn_mac_mobility (best, &is_static) : 0;
  if (m->local_sw_if_index != ~0)
    seq = clib_max (seq, m->local_seq);
  if (seq <= m->last_seq)
    return 0;
  m->last_seq = seq;
  if (cfg->is_disabled)
    return 0;

  if (m->n_moves == 0 || now - m->moves_at > time)
    {
      m->n_moves = 0;
      m->moves_at = now;
    }
  if (++m->n_moves <= max_moves)
    return 0;

  m->frozen_at = now;
  bgp_log_warn ("VNI %u: %U moved %u times in %u seconds, it is a duplicate, its routes are not "
		"used and not originated until it is cleared",
		v->cfg.vni, format_ethernet_address, m->mac, m->n_moves, (u32) (now - m->moves_at));
  if (m->local_sw_if_index != ~0)
    bgp_evpn_mac_withdraw (v, m);
  return 1;
}

/* The routes or the local port of the address changed. It is freed if there
   is nothing left of it. */
void
bgp_evpn_mac_update (bgp_evpn_vni_t *v, bgp_evpn_mac_t *m)
{
  bgp_attr_t *best = bgp_evpn_mac_best (m);
  u32 tunnel = ~0, es_port = ~0, old = m->tunnel, old_port = m->es_sw_if_index;
  u32 mi = m - v->macs;
  u8 is_static = 0;

  if (bgp_evpn_mac_is_duplicate (v, m, best))
    return;

  if (best && bgp_evpn_mac_is_remote (v, m, best))
    {
      if (m->local_sw_if_index != ~0)
	{
	  /* else the next walk takes it for a move back while there is no
	     interface for its new entry */
	  l2fib_del_entry (m->mac, v->bd_index, m->local_sw_if_index);
	  bgp_evpn_mac_withdraw (v, m);
	}
      bgp_evpn_mac_mobility (best, &is_static);
      es_port = bgp_evpn_es_port (v, best->evpn->esi);
      if (es_port == ~0)
	{
	  ip46_address_t vtep;

	  bgp_evpn_es_vtep (v, best, m->mac, &vtep);
	  tunnel = bgp_evpn_tunnel_get (v, &vtep);
	}
    }

  if (tunnel != old || es_port != old_port || is_static != m->remote_static)
    {
      /* a static one would not be replaced */
      if (old_port != ~0 && es_port != old_port)
	l2fib_del_entry (m->mac, v->bd_index, old_port);
      if (tunnel != ~0)
	pool_elt_at_index (v->tunnels, tunnel)->n_macs++;
      m->tunnel = tunnel;
      m->es_sw_if_index = es_port;
      m->remote_static = is_static;
      bgp_evpn_mac_install (v, m);

      if (old != ~0)
	{
	  bgp_evpn_tunnel_t *t = pool_elt_at_index (v->tunnels, old);

	  /* nothing if the entry is on another interface by now */
	  if (tunnel == ~0 && t->sw_if_index != ~0)
	    l2fib_del_entry (m->mac, v->bd_index, t->sw_if_index);
	  t->n_macs--;
	  bgp_evpn_tunnel_put (v, old);
	}
    }

  bgp_evpn_mac_ips_update (v, m, tunnel == ~0 ? 0 : best);

  if (tunnel == ~0 && es_port == ~0 && m->local_sw_if_index == ~0 && vec_len (m->dests) == 0 &&
      m->n_moves == 0)
    {
      hash_unset (v->mac_by_addr, bgp_evpn_mac_key (m->mac));
      vec_free (m->dests);
      pool_put_index (v->macs, mi);
    }
}

/* the import of the routes of the peers */

int
bgp_evpn_has_import_rt (bgp_evpn_vni_t *v, bgp_attr_t *a)
{
  u64 *rt;

  vec_foreach (rt, v->import_rts)
    if (bgp_evpn_rt_match (*rt, a))
      return 1;
  return 0;
}

/* 0 for a route of the speaker which came back, or a tunnel over the other
   version of IP */
int
bgp_evpn_vtep_is_usable (bgp_evpn_vni_t *v, ip46_address_t *vtep)
{
  return !ip46_address_is_equal (vtep, &v->local) &&
	 ip46_address_is_ip4 (vtep) == ip46_address_is_ip4 (&v->local) &&
	 !ip46_address_is_multicast (vtep);
}

/* the VTEP which gets the flooded packets of the route, 0 if it does not use
   ingress replication */
static int
bgp_evpn_imet_vtep (bgp_attr_t *a, ip46_address_t *addr)
{
  u32 n = vec_len (a->pmsi);

  clib_memset (addr, 0, sizeof (*addr));
  return n > 5 && a->pmsi[1] == BGP_PMSI_INGRESS_REPLICATION &&
	 bgp_evpn_get_ip (a->pmsi + 5, clib_min (8 * (n - 5), 255), addr);
}

/* the index of the VNI which imports the best path, ~0 and the reason if none
   does */
u32
bgp_evpn_import (bgp_dest_t *d, char **why)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  ip46_address_t vtep;
  bgp_evpn_vni_t *v;
  bgp_attr_t *a;
  u32 vni;

  *why = "";
  if (d->best_attr == ~0 || d->best_peer == ~0 ||
      (d->pfx.route_type != BGP_EVPN_ROUTE_MAC_IP && d->pfx.route_type != BGP_EVPN_ROUTE_IMET))
    return ~0;

  a = bgp_attr_get (d->best_attr);
  if (d->pfx.route_type == BGP_EVPN_ROUTE_MAC_IP)
    {
      *why = "it has no VNI";
      if (a->evpn == 0)
	return ~0;
      vni = a->evpn->labels[0];
      vtep = a->next_hop;
    }
  else
    {
      *why = "it does not use ingress replication";
      if (!bgp_evpn_imet_vtep (a, &vtep))
	return ~0;
      vni = bgp_evpn_get_label (a->pmsi + 2);
    }

  v = bgp_evpn_vni_find (d->pfx.table_id, vni);
  if (v == 0)
    *why = "its VNI is not configured";
  else if (v->bd_index == ~0)
    *why = "the bridge domain of its VNI does not exist";
  else if (v->cfg.is_l3)
    *why = "its VNI is one of IP routing";
  else if (!bgp_evpn_has_import_rt (v, a))
    *why = "none of its route targets is imported";
  else if (!bgp_evpn_vtep_is_usable (v, &vtep))
    *why = "its VTEP is this one, or of the other version of IP";
  else
    return v - em->vnis;
  return ~0;
}

/* the tunnel of the flooded packets, ~0 removes the route */
static void
bgp_evpn_flood_set (bgp_evpn_vni_t *v, u32 dest, u32 tunnel)
{
  bgp_evpn_flood_t *f;
  u32 old = ~0;

  vec_foreach (f, v->floods)
    if (f->dest == dest)
      break;

  if (f < vec_end (v->floods))
    old = f->tunnel;
  if (tunnel == old)
    return;

  if (tunnel != ~0)
    pool_elt_at_index (v->tunnels, tunnel)->n_floods++;

  if (old == ~0)
    {
      bgp_evpn_flood_t n = { .dest = dest, .tunnel = tunnel };

      vec_add1 (v->floods, n);
      return;
    }

  if (tunnel == ~0)
    vec_del1 (v->floods, f - v->floods);
  else
    f->tunnel = tunnel;
  pool_elt_at_index (v->tunnels, old)->n_floods--;
  bgp_evpn_tunnel_put (v, old);
}

/* the best path of the destination changed */
void
bgp_evpn_dest_update (bgp_dest_t *d)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  char *why;
  u32 old = d->evpn_vni, new = bgp_evpn_import (d, &why), di = d - bgp_main.dests, i;
  ip46_address_t vtep;
  bgp_evpn_mac_t *m;
  bgp_evpn_vni_t *v;

  bgp_evpn_ip_dest_update (d);
  bgp_evpn_es_dest_update (d);
  d->evpn_vni = new;

  if (old != ~0 && old != new)
    {
      v = pool_elt_at_index (em->vnis, old);
      if (d->pfx.route_type == BGP_EVPN_ROUTE_IMET)
	bgp_evpn_flood_set (v, di, ~0);
      else if ((m = bgp_evpn_mac_find (v, d->pfx.mac)))
	{
	  i = vec_search (m->dests, di);
	  if (i != ~0)
	    vec_del1 (m->dests, i);
	  bgp_evpn_mac_update (v, m);
	}
    }

  if (new == ~0)
    return;

  v = pool_elt_at_index (em->vnis, new);
  if (d->pfx.route_type == BGP_EVPN_ROUTE_IMET)
    {
      bgp_evpn_imet_vtep (bgp_attr_get (d->best_attr), &vtep);
      bgp_evpn_flood_set (v, di, bgp_evpn_tunnel_get (v, &vtep));
      return;
    }

  m = bgp_evpn_mac_find_or_create (v, d->pfx.mac);
  if (vec_search (m->dests, di) == ~0)
    vec_add1 (m->dests, di);
  bgp_evpn_mac_update (v, m);
}

/* the VNIs */

/* The number of the route distinguisher has 16 bits, a VNI has 24. The VNI if
   it fits, else its low bits or the next number which no other VNI has with
   the router ID, which is in v->rd already. */
static u16
bgp_evpn_rd_number (bgp_evpn_vni_t *v)
{
  bgp_evpn_vni_t *o;
  u16 n = v->cfg.vni;
  int used;

  do
    {
      used = 0;
      pool_foreach (o, bgp_evpn_main.vnis)
	if (o != v && o->bd_index != ~0 && memcmp (o->rd, v->rd, 6) == 0 &&
	    clib_net_to_host_u16 (*(u16u *) (o->rd + 6)) == n)
	  used = 1;
      if (used)
	n++;
    }
  while (used && n != (u16) v->cfg.vni);

  return n;
}

/* the bridge domain is there, the routes are imported and originated */
static void
bgp_evpn_vni_start (bgp_evpn_vni_t *v, u32 bd_index)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_speaker_config_t *sc = bgp_speaker_config (v->cfg.table_id);
  /* an ASN of 4 octets with its low 2, the VNI needs the other 4 */
  u64 rt = (u64) BGP_EXT_COMMUNITY_ROUTE_TARGET << 48 | (u64) (sc->asn & 0xffff) << 32 | v->cfg.vni;
  bgp_evpn_rt_set_t *set;
  bgp_dest_t *d;
  u8 **name;

  v->bd_index = bd_index;
  if (v->cfg.is_l3)
    bgp_evpn_ip_start (v);
  vec_validate_init_empty (em->vni_by_bd_index, bd_index, ~0);
  em->vni_by_bd_index[bd_index] = v - em->vnis;

  if (ip_address_is_zero (&v->cfg.local_addr))
    ip46_address_set_ip4 (&v->local, &sc->router_id);
  else
    ip_address_to_46 (&v->cfg.local_addr, &v->local);

  if (v->cfg.has_rd)
    clib_memcpy (v->rd, v->cfg.rd, sizeof (v->rd));
  else
    {
      clib_memset (v->rd, 0, sizeof (v->rd));
      v->rd[1] = 1;
      clib_memcpy (v->rd + 2, &sc->router_id, 4);
      *(u16u *) (v->rd + 6) = clib_host_to_net_u16 (bgp_evpn_rd_number (v));
    }

  v->import_rts = vec_dup (v->cfg.import_rts);
  v->export_rts = vec_dup (v->cfg.export_rts);
  vec_foreach (name, v->cfg.rt_sets)
    if ((set = bgp_evpn_rt_set_find (*name)))
      {
	vec_append (v->import_rts, set->import_rts);
	vec_append (v->export_rts, set->export_rts);
      }
  if (vec_len (v->import_rts) == 0)
    vec_add1 (v->import_rts, rt);
  if (vec_len (v->export_rts) == 0)
    vec_add1 (v->export_rts, rt);

  if (!v->cfg.is_l3)
    bgp_evpn_imet_originate (v);
  bgp_evpn_routes_update (v, 1);
  if (v->cfg.arp_suppress &&
      (l2input_main.bd_configs[bd_index].feature_bitmap & L2INPUT_FEAT_ARP_TERM) == 0)
    bgp_evpn_arp_term_set (v, 1);
  pool_foreach (d, bgp_main.dests)
    if (d->pfx.af == BGP_AF_L2VPN_EVPN && (d->evpn_vni == ~0 || d->evpn_l3vni == ~0))
      bgp_evpn_dest_update (d);

  /* the local addresses come with the next walk */
  em->scan_at = 0;
  bgp_kick ();
}

/* withdraws the routes and removes the tunnels and the addresses */
static void
bgp_evpn_vni_stop (bgp_evpn_vni_t *v)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  u32 vi = v - em->vnis, *tunnels = 0, *ti;
  bgp_evpn_tunnel_t *t;
  bgp_evpn_mac_t *m;
  bgp_prefix_t pfx;
  bgp_dest_t *d;

  if (v->bd_index == ~0)
    return;

  if (v->cfg.is_l3)
    bgp_evpn_ip_stop (v);
  else
    {
      bgp_evpn_imet_prefix (v, &pfx);
      bgp_rib_path_del (&pfx, ~0, 0);
    }
  bgp_evpn_routes_update (v, 0);
  if (v->arp_term_set)
    bgp_evpn_arp_term_set (v, 0);

  pool_foreach (d, bgp_main.dests)
    if (d->evpn_vni == vi)
      d->evpn_vni = ~0;

  pool_foreach (m, v->macs)
    {
      if (m->local_sw_if_index != ~0)
	bgp_evpn_mac_withdraw (v, m);
      if (m->tunnel != ~0 && (t = pool_elt_at_index (v->tunnels, m->tunnel))->sw_if_index != ~0)
	l2fib_del_entry (m->mac, v->bd_index, t->sw_if_index);
      if (m->es_sw_if_index != ~0)
	l2fib_del_entry (m->mac, v->bd_index, m->es_sw_if_index);
      bgp_evpn_mac_ips_update (v, m, 0);
      vec_free (m->dests);
    }
  pool_free (v->macs);
  hash_free (v->mac_by_addr);
  vec_free (v->floods);

  pool_foreach (t, v->tunnels)
    vec_add1 (tunnels, t - v->tunnels);
  vec_foreach (ti, tunnels)
    bgp_evpn_tunnel_delete (v, pool_elt_at_index (v->tunnels, *ti));
  vec_free (tunnels);
  pool_free (v->tunnels);

  vec_free (v->import_rts);
  vec_free (v->export_rts);
  em->vni_by_bd_index[v->bd_index] = ~0;
  v->bd_index = ~0;
  bgp_evpn_es_vni_stop (v);
  bgp_kick ();
}

/* with other route targets */
void
bgp_evpn_vni_restart (bgp_evpn_vni_t *v)
{
  u32 bd_index = v->bd_index;

  if (bd_index == ~0)
    return;
  bgp_evpn_vni_stop (v);
  bgp_evpn_vni_start (v, bd_index);
}

static void
bgp_evpn_vni_free (bgp_evpn_vni_t *v)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;

  bgp_evpn_vni_stop (v);
  hash_unset (em->vni_by_key, bgp_evpn_vni_key (v->cfg.table_id, v->cfg.vni));
  bgp_evpn_vni_config_free (&v->cfg);
  pool_put (em->vnis, v);
}

/* adds the VNI, or replaces its settings, the vectors of cfg are copied */
clib_error_t *
bgp_evpn_vni_set (bgp_evpn_vni_config_t *cfg)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_vni_t *v, *o;
  u8 **s, *name;
  u32 bd_index;

  if (!bgp_main.is_enabled)
    return clib_error_return (0, "BGP is not enabled");
  if (cfg->vni == 0 || cfg->vni > BGP_EVPN_MAX_VNI)
    return clib_error_return (0, "VNI %u is not from 1 to %u", cfg->vni, BGP_EVPN_MAX_VNI);
  if (cfg->bd_id == 0)
    return clib_error_return (0, "bridge domain 0 can not be used");
  if (!cfg->is_l3 && (cfg->redistribute || vec_len (cfg->networks)))
    return clib_error_return (0, "only a VNI of IP routing originates IP prefixes");
  if (cfg->is_l3 && cfg->arp_suppress)
    return clib_error_return (0, "a VNI of IP routing has no hosts to answer");
  vec_foreach (s, cfg->rt_sets)
    if (bgp_evpn_rt_set_find (*s) == 0)
      return clib_error_return (0, "route target set %v not found", *s);

  if (em->vxlan_add_del == 0)
    em->vxlan_add_del = vlib_get_plugin_symbol ("vxlan_plugin.so", "vnet_vxlan_add_del_tunnel");
  if (em->vxlan_add_del == 0)
    return clib_error_return (0, "a VNI needs the vxlan plugin");

  v = bgp_evpn_vni_find (cfg->table_id, cfg->vni);
  pool_foreach (o, em->vnis)
    if (o != v && o->cfg.bd_id == cfg->bd_id)
      return clib_error_return (0, "bridge domain %u has VNI %u", cfg->bd_id, o->cfg.vni);

  if (v)
    {
      bgp_evpn_vni_stop (v);
      bgp_evpn_vni_config_free (&v->cfg);
    }
  else
    {
      pool_get_zero (em->vnis, v);
      v->bd_index = ~0;
      hash_set (em->vni_by_key, bgp_evpn_vni_key (cfg->table_id, cfg->vni), v - em->vnis);
    }

  v->cfg = *cfg;
  v->bvi_sw_if_index = ~0;
  v->cfg.import_rts = vec_dup (cfg->import_rts);
  v->cfg.export_rts = vec_dup (cfg->export_rts);
  v->cfg.networks = vec_dup (cfg->networks);
  v->cfg.rt_sets = 0;
  vec_foreach (s, cfg->rt_sets)
    {
      name = vec_dup (*s);
      vec_add1 (v->cfg.rt_sets, name);
    }

  bd_index = bd_find_index (&bd_main, cfg->bd_id);
  if (bd_index != ~0)
    bgp_evpn_vni_start (v, bd_index);
  bgp_kick ();
  return 0;
}

clib_error_t *
bgp_evpn_vni_del (u32 table_id, u32 vni)
{
  bgp_evpn_vni_t *v = bgp_evpn_vni_find (table_id, vni);

  if (v == 0)
    return clib_error_return (0, "VNI %u not found", vni);
  bgp_evpn_vni_free (v);
  return 0;
}

/* the ASN or the router ID changed, which the defaults of the VNIs have */
void
bgp_evpn_restart (void)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_vni_t *v;

  pool_foreach (v, em->vnis)
    bgp_evpn_vni_restart (v);
}

/* before the RIB is disabled */
void
bgp_evpn_disable (void)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  u32 *indices = 0, *i;
  bgp_evpn_vni_t *v;

  pool_foreach (v, em->vnis)
    vec_add1 (indices, v - em->vnis);
  vec_foreach (i, indices)
    bgp_evpn_vni_free (pool_elt_at_index (em->vnis, *i));
  vec_free (indices);
  pool_free (em->vnis);
  hash_free (em->vni_by_key);
  vec_free (em->vni_by_bd_index);
  clib_bitmap_free (em->tunnel_sw_if_indices);
  bgp_evpn_es_disable ();
  bgp_evpn_routes_disable ();
  em->dup = (bgp_evpn_dup_config_t) {};
  em->scan_at = 0;
}

/* the local MAC addresses */

static int
bgp_evpn_scan_fn (clib_bihash_kv_8_8_t *kv, void *arg)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_local_t **locals = arg, *l;
  l2fib_entry_key_t key = { .raw = kv->key };
  l2fib_entry_result_t r = { .raw = kv->value };
  u32 bd_index = key.fields.bd_index, sw_if_index = r.fields.sw_if_index;

  if (bd_index >= vec_len (em->vni_by_bd_index) || em->vni_by_bd_index[bd_index] == ~0 ||
      em->vnis[em->vni_by_bd_index[bd_index]].cfg.is_l3 || l2fib_entry_result_is_set_BVI (&r) ||
      l2fib_entry_result_is_set_FILTER (&r) || sw_if_index >= vec_len (l2input_main.configs) ||
      clib_bitmap_get (em->tunnel_sw_if_indices, sw_if_index))
    return BIHASH_WALK_CONTINUE;

  /* flushed, but not aged yet */
  if (!l2fib_entry_result_is_set_AGE_NOT (&r) &&
      r.fields.sn != l2_fib_mk_seq_num (l2input_main.bd_configs[bd_index].seq_num,
					l2input_main.configs[sw_if_index].seq_num))
    return BIHASH_WALK_CONTINUE;

  vec_add2 (*locals, l, 1);
  l->vni_index = em->vni_by_bd_index[bd_index];
  l->sw_if_index = sw_if_index;
  clib_memcpy (l->mac, key.fields.mac, sizeof (l->mac));
  l->is_static = l2fib_entry_result_is_set_STATIC (&r) != 0;
  l->is_age_not = l2fib_entry_result_is_set_AGE_NOT (&r) != 0;
  return BIHASH_WALK_CONTINUE;
}

/* the address is on a local port */
static void
bgp_evpn_local_update (bgp_evpn_local_t *l)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_vni_t *v = pool_elt_at_index (em->vnis, l->vni_index);
  bgp_evpn_mac_t *m = bgp_evpn_mac_find_or_create (v, l->mac);
  u8 is_new = m->local_sw_if_index == ~0, is_static = 0;
  bgp_attr_t *best = bgp_evpn_mac_best (m);
  u32 seq = best ? bgp_evpn_mac_mobility (best, &is_static) : 0;
  u8 *port_esi = bgp_evpn_es_port_esi (l->sw_if_index), esi[10] = {};

  if (m->frozen_at)
    return;

  /* the entry of a route of a peer with the same segment */
  if (m->es_sw_if_index == l->sw_if_index && l->is_age_not && l->is_static == m->remote_static)
    return;
  if (port_esi)
    clib_memcpy (esi, port_esi, sizeof (esi));

  /* a static address of a peer does not move, RFC 7432 section 15.2 */
  if (is_new && is_static && !l->is_static)
    {
      l2fib_del_entry (l->mac, v->bd_index, l->sw_if_index);
      bgp_evpn_mac_install (v, m);
      return;
    }

  m->epoch = em->epoch;
  m->local_sw_if_index = l->sw_if_index;
  if (!is_new && m->local_static == l->is_static && memcmp (m->local_esi, esi, sizeof (esi)) == 0)
    return;

  /* it moved here if a peer has it, but not from another PE of the segment,
     RFC 7432 section 15 */
  if (is_new)
    m->local_seq = best ? seq + (port_esi == 0 || memcmp (best->evpn->esi, esi, sizeof (esi))) : 0;
  clib_memcpy (m->local_esi, esi, sizeof (esi));
  m->local_static = l->is_static;
  bgp_evpn_mac_originate (v, m);
  bgp_evpn_mac_update (v, m);
}

/* the settings of the detection of duplicate addresses, the ones there are
   stay until they are cleared, but not without the detection */
clib_error_t *
bgp_evpn_dup_set (bgp_evpn_dup_config_t *cfg)
{
  if (!bgp_main.is_enabled)
    return clib_error_return (0, "BGP is not enabled");
  bgp_evpn_main.dup = *cfg;
  if (cfg->is_disabled)
    bgp_evpn_dup_clear (~0, 0, 0);
  return 0;
}

/* The duplicate addresses are used and originated again, those of all VNIs if
   vni is 0, all of the VNI if mac is 0. Returns how many there were. */
u32
bgp_evpn_dup_clear (u32 table_id, u32 vni, u8 *mac)
{
  u32 *indices = 0, *mi, n = 0;
  u8 was_frozen;
  bgp_evpn_vni_t *v;
  bgp_evpn_mac_t *m;

  pool_foreach (v, bgp_evpn_main.vnis)
    {
      if ((table_id != ~0 && v->cfg.table_id != table_id) || (vni && v->cfg.vni != vni))
	continue;
      vec_reset_length (indices);
      pool_foreach (m, v->macs)
	if ((m->n_moves || m->frozen_at) && (mac == 0 || memcmp (m->mac, mac, 6) == 0))
	  vec_add1 (indices, m - v->macs);
      vec_foreach (mi, indices)
	{
	  m = pool_elt_at_index (v->macs, *mi);
	  was_frozen = m->frozen_at != 0;
	  n += was_frozen;
	  m->n_moves = 0;
	  m->frozen_at = 0;
	  /* the L2 FIB may have learned it on a port in the meantime */
	  if (was_frozen && (m->tunnel != ~0 || m->es_sw_if_index != ~0))
	    bgp_evpn_mac_install (v, m);
	  bgp_evpn_mac_update (v, m);
	}
    }
  vec_free (indices);

  /* the local ones are found by the next walk */
  bgp_evpn_main.scan_at = 0;
  bgp_kick ();
  return n;
}

static void
bgp_evpn_scan (f64 now)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  u32 time = em->dup.time ? em->dup.time : BGP_EVPN_DUP_TIME;
  bgp_evpn_local_t *locals = 0, *l;
  u32 *gone = 0, *mi;
  bgp_evpn_vni_t *v;
  bgp_evpn_mac_t *m;

  em->epoch++;
  if (l2fib_main.mac_table_initialized)
    clib_bihash_foreach_key_value_pair_8_8 (&l2fib_main.mac_table, bgp_evpn_scan_fn, &locals);
  vec_foreach (l, locals)
    bgp_evpn_local_update (l);
  vec_free (locals);

  pool_foreach (v, em->vnis)
    {
      vec_reset_length (gone);
      pool_foreach (m, v->macs)
	if ((m->local_sw_if_index != ~0 && m->epoch != em->epoch) ||
	    (m->n_moves && m->frozen_at == 0 && now - m->moves_at > time))
	  vec_add1 (gone, m - v->macs);
      vec_foreach (mi, gone)
	{
	  m = pool_elt_at_index (v->macs, *mi);
	  if (m->local_sw_if_index != ~0 && m->epoch != em->epoch)
	    bgp_evpn_mac_withdraw (v, m);
	  if (m->frozen_at == 0 && now - m->moves_at > time)
	    m->n_moves = 0;
	  bgp_evpn_mac_update (v, m);
	}
    }
  vec_free (gone);
}

/* the order of the originated prefixes */
int
bgp_evpn_prefix_cmp (void *a, void *b)
{
  return memcmp (a, b, sizeof (bgp_prefix_t));
}

/* returns when it runs next, 0 if there is no VNI */
f64
bgp_evpn_run (f64 now)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_tunnel_t *t;
  bgp_evpn_vni_t *v;

  if (pool_elts (em->vnis) == 0)
    return 0;
  if (now < em->scan_at)
    {
      if (em->segments_dirty)
	bgp_evpn_es_run (now);
      return em->scan_at;
    }

  pool_foreach (v, em->vnis)
    {
      u32 bd_index = bd_find_index (&bd_main, v->cfg.bd_id);

      /* the bridge domain was created, or deleted, which VPP refuses while
	 the tunnels are members of it */
      if (bd_index != v->bd_index)
	{
	  bgp_evpn_vni_stop (v);
	  if (bd_index != ~0)
	    bgp_evpn_vni_start (v, bd_index);
	}
      pool_foreach (t, v->tunnels)
	if (t->sw_if_index == ~0)
	  bgp_evpn_tunnel_create (v, t);
      if (v->cfg.is_l3 && v->bd_index != ~0)
	bgp_evpn_ip_run (v, now);
    }

  bgp_evpn_es_run (now);
  bgp_evpn_scan (now);
  em->scan_at = now + BGP_EVPN_SCAN_INTERVAL;
  return em->scan_at;
}
