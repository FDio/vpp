/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* Multihoming of EVPN, RFC 7432 section 8 and RFC 8365 section 8.
 *
 * A host which is connected to several PEs is on an Ethernet segment. The MAC
 * addresses of a segment of other PEs are spread over those which have Ethernet
 * A-D routes for it, so they move at once when one of them loses the segment.
 *
 * A port of this PE can be on a segment too. The PEs find each other with
 * Ethernet segment routes and elect one designated forwarder for each VNI,
 * which is the only one to send flooded packets of the tunnels to the host.
 * With VXLAN there is no label for the segment a packet is from, so a PE sends
 * the flooded packets of its ports to its other ports itself, and the other PEs
 * of the segment drop them, RFC 8365 section 8.3.1. */

#include <vnet/ethernet/ethernet.h>
#include <vnet/feature/feature.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_fib.h>
#include <vppinfra/xxhash.h>
#include <bgp/evpn.h>

clib_error_t *
bgp_evpn_esi_parse (u8 *s, u8 *esi)
{
  unformat_input_t in;
  u32 b[10], ok;

  unformat_init_string (&in, (char *) s, vec_len (s));
  ok = unformat (&in, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5],
		 &b[6], &b[7], &b[8], &b[9]) &&
       unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);
  for (int i = 0; ok && i < ARRAY_LEN (b); i++)
    {
      ok = b[i] <= 0xff;
      esi[i] = b[i];
    }
  if (!ok)
    return clib_error_return (0, "Ethernet segment %v is not 10 octets, 00:11:..:99", s);
  return 0;
}

u8 *
format_bgp_esi (u8 *s, va_list *args)
{
  u8 *esi = va_arg (*args, u8 *);

  for (int i = 0; i < 10; i++)
    s = format (s, "%s%02x", i ? ":" : "", esi[i]);
  return s;
}

static const char *bgp_evpn_df_alg_names[] = {
#define _(f, s) [BGP_EVPN_DF_##f] = s,
  foreach_bgp_evpn_df_alg
#undef _
};

u8 *
format_bgp_evpn_df_alg (u8 *s, va_list *args)
{
  u32 alg = va_arg (*args, u32);

  return format (s, "%s", alg < BGP_EVPN_N_DF_ALGS ? bgp_evpn_df_alg_names[alg] : "unknown");
}

/* the segments of the routes */

static void
bgp_evpn_segment_key (u32 table_id, u8 *esi, bgp_evpn_segment_key_t *key)
{
  *key = (bgp_evpn_segment_key_t) { .table_id = table_id };
  clib_memcpy (key->esi, esi, sizeof (key->esi));
}

static bgp_evpn_segment_t *
bgp_evpn_segment_find (u32 table_id, u8 *esi)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_segment_key_t key;
  uword *p;

  if (pool_elts (em->segments) == 0)
    return 0;
  bgp_evpn_segment_key (table_id, esi, &key);
  p = mhash_get (&em->segment_by_key, &key);
  return p ? pool_elt_at_index (em->segments, p[0]) : 0;
}

/* its MAC addresses and the designated forwarder are looked at again */
static bgp_evpn_segment_t *
bgp_evpn_segment_touch (u32 table_id, u8 *esi)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_segment_t *s = bgp_evpn_segment_find (table_id, esi);

  if (s == 0)
    {
      if (em->segments == 0)
	mhash_init (&em->segment_by_key, sizeof (uword), sizeof (bgp_evpn_segment_key_t));
      pool_get_zero (em->segments, s);
      bgp_evpn_segment_key (table_id, esi, &s->key);
      mhash_set (&em->segment_by_key, &s->key, s - em->segments, 0);
    }
  s->is_dirty = 1;
  em->segments_dirty = 1;
  bgp_kick ();
  return s;
}

/* the best path of the destination changed */
void
bgp_evpn_es_dest_update (bgp_dest_t *d)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  u32 di = d - bgp_main.dests, i;
  bgp_evpn_segment_t *s;

  if (d->pfx.route_type != BGP_EVPN_ROUTE_AD && d->pfx.route_type != BGP_EVPN_ROUTE_ES)
    return;

  /* without VNIs the segments are not used, the first one looks at all
     routes */
  if (d->best_attr != ~0 && d->best_peer != ~0 && pool_elts (em->vnis) &&
      !bgp_evpn_esi_is_zero (d->pfx.esi))
    {
      s = bgp_evpn_segment_touch (d->pfx.table_id, d->pfx.esi);
      if (d->evpn_segment == ~0)
	vec_add1 (s->dests, di);
      d->evpn_segment = s - em->segments;
    }
  else if (d->evpn_segment != ~0)
    {
      s = bgp_evpn_segment_touch (d->pfx.table_id, d->pfx.esi);
      i = vec_search (s->dests, di);
      if (i != ~0)
	vec_del1 (s->dests, i);
      d->evpn_segment = ~0;
    }
}

static int
bgp_evpn_es_addr_cmp (void *a, void *b)
{
  return ip46_address_cmp (a, b);
}

static int
bgp_evpn_es_addr_find (ip46_address_t *v, ip46_address_t *a)
{
  ip46_address_t *x;

  vec_foreach (x, v)
    if (ip46_address_is_equal (x, a))
      return 1;
  return 0;
}

/* 1 if the ESI Label community says that one PE at a time is used, RFC 7432
   section 7.5 */
static int
bgp_evpn_attr_is_single_active (bgp_attr_t *a)
{
  u64 *c;

  vec_foreach (c, a->ext_communities)
    if (*c >> 48 == (BGP_EXT_COMMUNITY_EVPN << 8 | BGP_EXT_COMMUNITY_ESI_LABEL))
      return *c >> 40 & 1;
  return 0;
}

/* The peers through which the segment can be reached in the VNI, sorted: those
   with an Ethernet A-D route for the segment and one for the VNI, RFC 7432
   section 8.4. Without a VNI those which have the first one. */
ip46_address_t *
bgp_evpn_es_pes (bgp_evpn_vni_t *v, u32 table_id, u8 *esi, u8 *single_active)
{
  bgp_evpn_segment_t *s = bgp_evpn_segment_find (table_id, esi);
  ip46_address_t *per_es = 0, *per_evi = 0, *pes = 0, *x;
  u32 *di;

  *single_active = 0;
  if (s == 0)
    return 0;

  vec_foreach (di, s->dests)
    {
      bgp_dest_t *d = bgp_dest_get (*di);
      bgp_attr_t *a = bgp_attr_get (d->best_attr);

      if (d->pfx.route_type != BGP_EVPN_ROUTE_AD || (v && !bgp_evpn_has_import_rt (v, a)))
	continue;
      if (d->pfx.eth_tag == BGP_EVPN_MAX_ET)
	{
	  if (!bgp_evpn_es_addr_find (per_es, &a->next_hop))
	    vec_add1 (per_es, a->next_hop);
	  *single_active |= bgp_evpn_attr_is_single_active (a);
	}
      else if (v && a->evpn && a->evpn->labels[0] == v->cfg.vni &&
	       bgp_evpn_vtep_is_usable (v, &a->next_hop) &&
	       !bgp_evpn_es_addr_find (per_evi, &a->next_hop))
	vec_add1 (per_evi, a->next_hop);
    }

  vec_foreach (x, per_es)
    if (v == 0 || bgp_evpn_es_addr_find (per_evi, x))
      vec_add1 (pes, *x);
  if (vec_len (pes) > 1)
    vec_sort_with_function (pes, bgp_evpn_es_addr_cmp);

  vec_free (per_es);
  vec_free (per_evi);
  return pes;
}

/* The VTEP of a MAC address, a are the attributes of its best route. The L2 FIB
   has one interface for an address, so the addresses of a segment are spread
   over its PEs and not the flows. */
void
bgp_evpn_es_vtep (bgp_evpn_vni_t *v, bgp_attr_t *a, u8 *mac, ip46_address_t *vtep)
{
  ip46_address_t *pes;
  u8 single_active;
  u64 key = 0;

  *vtep = a->next_hop;
  if (bgp_evpn_esi_is_zero (a->evpn->esi))
    return;

  /* the PE of the route if none of them has the routes of the segment */
  pes = bgp_evpn_es_pes (v, v->cfg.table_id, a->evpn->esi, &single_active);
  if (vec_len (pes) && !single_active)
    {
      clib_memcpy (&key, mac, 6);
      *vtep = pes[clib_xxhash (key) % vec_len (pes)];
    }
  else if (vec_len (pes) && !bgp_evpn_es_addr_find (pes, vtep))
    *vtep = pes[0];
  vec_free (pes);
}

/* the ports of this PE */

static bgp_evpn_es_t *
bgp_evpn_es_find (u32 sw_if_index)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;

  if (sw_if_index >= vec_len (em->es_by_sw_if_index) || em->es_by_sw_if_index[sw_if_index] == ~0)
    return 0;
  return pool_elt_at_index (em->es, em->es_by_sw_if_index[sw_if_index]);
}

/* the port of the segment in the bridge domain of the VNI, ~0 if none */
u32
bgp_evpn_es_port (bgp_evpn_vni_t *v, u8 *esi)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_es_t *es;

  pool_foreach (es, em->es)
    if (es->vni_index == v - em->vnis && memcmp (es->esi, esi, sizeof (es->esi)) == 0)
      return es->sw_if_index;
  return ~0;
}

/* the segment of the port, 0 if it has none */
u8 *
bgp_evpn_es_port_esi (u32 sw_if_index)
{
  bgp_evpn_es_t *es = bgp_evpn_es_find (sw_if_index);

  return es && es->vni_index != ~0 ? es->esi : 0;
}

/* the VNI of the port, ~0 while it is down or not in the bridge domain of one,
   then the other PEs do not send to it */
static u32
bgp_evpn_es_vni_index (bgp_evpn_es_t *es)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  l2_input_config_t *l2;
  u32 vi;

  if (es->sw_if_index >= vec_len (l2input_main.configs) ||
      !vnet_sw_interface_is_up (vnet_get_main (), es->sw_if_index))
    return ~0;
  l2 = vec_elt_at_index (l2input_main.configs, es->sw_if_index);
  if (!l2_input_is_bridge (l2) || l2->bd_index >= vec_len (em->vni_by_bd_index))
    return ~0;
  vi = em->vni_by_bd_index[l2->bd_index];
  return vi != ~0 && em->vnis[vi].cfg.is_l3 ? ~0 : vi;
}

static void
bgp_evpn_es_refresh (bgp_evpn_es_t *es, f64 now)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  u32 vi = bgp_evpn_es_vni_index (es), old = es->vni_index;
  bgp_evpn_es_t *o;

  if (vi == old)
    return;
  es->vni_index = vi;
  es->is_df = 0;
  es->df_at = now + BGP_EVPN_DF_WAIT;

  /* the other PEs know this one by one address */
  if (vi != ~0)
    pool_foreach (o, em->es)
      if (o != es && o->vni_index != ~0 && memcmp (o->esi, es->esi, sizeof (es->esi)) == 0 &&
	  em->vnis[o->vni_index].cfg.table_id == em->vnis[vi].cfg.table_id &&
	  !ip46_address_is_equal (&em->vnis[o->vni_index].local, &em->vnis[vi].local))
	bgp_log_warn ("segment %U: the VNIs %u and %u do not have the same local address",
		      format_bgp_esi, es->esi, em->vnis[o->vni_index].cfg.vni,
		      em->vnis[vi].cfg.vni);
  if (old != ~0)
    bgp_evpn_segment_touch (em->vnis[old].cfg.table_id, es->esi);
  if (vi != ~0)
    bgp_evpn_segment_touch (em->vnis[vi].cfg.table_id, es->esi);
}

/* the designated forwarder */

/* RFC 8584 section 2.2 and RFC 9785 section 3, the default without the
   community */
static void
bgp_evpn_attr_df (bgp_attr_t *a, bgp_evpn_df_t *df)
{
  u64 *c;

  *df = (bgp_evpn_df_t) { .pref = BGP_EVPN_DF_DEFAULT_PREF };
  vec_foreach (c, a->ext_communities)
    if (*c >> 48 == (BGP_EXT_COMMUNITY_EVPN << 8 | BGP_EXT_COMMUNITY_DF_ELECTION))
      {
	df->alg = *c >> 40 & 0x1f;
	df->dont_preempt = *c >> 39 & 1;
	df->ac_df = *c >> 38 & 1;
	df->pref = *c;
	return;
      }
}

/* the CRC-32 of the Ethernet tag and the segment without its high bit, RFC 8584
   section 3.2 */
static u32
bgp_evpn_df_digest (u32 vni, u8 *esi)
{
  u8 b[14] = { vni >> 24, vni >> 16, vni >> 8, vni };
  u32 crc = ~0;

  clib_memcpy (b + 4, esi, 10);
  for (int i = 0; i < ARRAY_LEN (b); i++)
    {
      crc ^= b[i];
      for (int k = 0; k < 8; k++)
	crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
    }
  return ~crc & 0x7fffffff;
}

/* only the low bits of the address matter */
static u32
bgp_evpn_df_weight (u32 digest, ip46_address_t *a)
{
  u32 x = 1103515245 * clib_net_to_host_u32 (a->ip6.as_u32[3]) + 12345;

  return (1103515245 * (x ^ digest) + 12345) & 0x7fffffff;
}

/* the members are sorted, the first one stays if two are equal */
static bgp_evpn_es_member_t *
bgp_evpn_df_choose (bgp_evpn_es_t *es, u32 vni, bgp_evpn_es_member_t *members)
{
  bgp_evpn_es_member_t *m, *best = members;
  u32 digest = bgp_evpn_df_digest (vni, es->esi);

  if (es->df_alg == BGP_EVPN_DF_MODULO)
    return members + vni % vec_len (members);

  vec_foreach (m, members)
    {
      i64 better;

      if (es->df_alg == BGP_EVPN_DF_HRW)
	better = (i64) bgp_evpn_df_weight (digest, &m->addr) -
		 (i64) bgp_evpn_df_weight (digest, &best->addr);
      else
	{
	  better = (i64) m->df.pref - best->df.pref;
	  if (es->df_alg == BGP_EVPN_DF_LOWEST_PREF)
	    better = -better;
	  if (better == 0)
	    better = m->df.dont_preempt - best->df.dont_preempt;
	}
      if (better > 0)
	best = m;
    }
  return best;
}

static bgp_evpn_es_member_t *
bgp_evpn_es_members (bgp_evpn_es_t *es, bgp_evpn_vni_t *v)
{
  bgp_evpn_segment_t *s = bgp_evpn_segment_find (v->cfg.table_id, es->esi);
  bgp_evpn_es_member_t *members = 0, *m, self = { .addr = v->local, .df = es->df };
  u32 *di;

  vec_add1 (members, self);
  if (s)
    vec_foreach (di, s->dests)
      {
	bgp_dest_t *d = bgp_dest_get (*di);
	bgp_evpn_es_member_t n = { .addr = d->pfx.addr };

	if (d->pfx.route_type != BGP_EVPN_ROUTE_ES)
	  continue;
	vec_foreach (m, members)
	  if (ip46_address_is_equal (&m->addr, &n.addr))
	    break;
	if (m < vec_end (members))
	  continue;
	bgp_evpn_attr_df (bgp_attr_get (d->best_attr), &n.df);
	vec_add1 (members, n);
      }

  /* the address is the first field */
  if (vec_len (members) > 1)
    vec_sort_with_function (members, bgp_evpn_es_addr_cmp);
  return members;
}

static void
bgp_evpn_es_elect (bgp_evpn_es_t *es, f64 now)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  vlib_main_t *vm = vlib_get_main ();
  bgp_evpn_es_member_t *members = 0, *m;
  ip46_address_t *addrs = 0;
  uword *peers = 0;
  u8 is_df = 0;

  if (es->vni_index != ~0)
    {
      bgp_evpn_vni_t *v = pool_elt_at_index (em->vnis, es->vni_index);
      bgp_evpn_tunnel_t *t;

      members = bgp_evpn_es_members (es, v);

      /* all of them have the same algorithm, else the default one is used, RFC
	 8584 section 2.2. The state of the attachment circuits is not. */
      es->df_alg = es->df.alg;
      vec_foreach (m, members)
	{
	  vec_add1 (addrs, m->addr);
	  if (m->df.alg != es->df.alg || m->df.ac_df)
	    es->df_alg = BGP_EVPN_DF_MODULO;
	}

      if (es->df_at && now >= es->df_at)
	es->df_at = 0;
      is_df = es->df_at == 0 && ip46_address_is_equal (
				  &bgp_evpn_df_choose (es, v->cfg.vni, members)->addr, &v->local);

      pool_foreach (t, v->tunnels)
	if (t->sw_if_index != ~0 && bgp_evpn_es_addr_find (addrs, &t->addr))
	  peers = clib_bitmap_set (peers, t->sw_if_index, 1);

      if (is_df != es->is_df)
	bgp_log_info ("segment %U VNI %u: %s of %u PEs", format_bgp_esi, es->esi, v->cfg.vni,
		      is_df ? "designated forwarder" : "not the designated forwarder",
		      vec_len (members));
    }

  /* the bits of the interfaces are read by the workers */
  if (!clib_bitmap_is_equal (peers, es->peer_tunnels))
    {
      uword *old = es->peer_tunnels;

      vlib_worker_thread_barrier_sync (vm);
      es->peer_tunnels = peers;
      vlib_worker_thread_barrier_release (vm);
      peers = old;
    }
  clib_bitmap_free (peers);
  es->is_df = is_df;
  vec_free (es->members);
  es->members = addrs;
  vec_free (members);
}

/* the routes of the segments */

typedef struct
{
  bgp_prefix_t pfx;
  u32 attr_index;
} bgp_evpn_es_route_t;

static void
bgp_evpn_es_route_add (bgp_evpn_es_route_t **routes, bgp_prefix_t *pfx, bgp_attr_t *a)
{
  bgp_evpn_es_route_t r = { .pfx = *pfx, .attr_index = bgp_attr_intern (a) }, *o;

  /* two ports of a segment in a bridge domain have one route */
  vec_foreach (o, *routes)
    if (bgp_evpn_prefix_cmp (&o->pfx, pfx) == 0)
      {
	bgp_attr_unlock (r.attr_index);
	return;
      }
  vec_add1 (*routes, r);
}

/* the route targets of all VNIs of the segment */
static u64 *
bgp_evpn_es_rts (u32 table_id, u8 *esi)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  u64 *rts = 0, *rt;
  bgp_evpn_es_t *es;

  pool_foreach (es, em->es)
    if (es->vni_index != ~0 && memcmp (es->esi, esi, sizeof (es->esi)) == 0)
      {
	bgp_evpn_vni_t *v = pool_elt_at_index (em->vnis, es->vni_index);

	if (v->cfg.table_id == table_id)
	  vec_foreach (rt, v->export_rts)
	    if (vec_search (rts, *rt) == ~0)
	      vec_add1 (rts, *rt);
      }
  return rts;
}

static void
bgp_evpn_es_routes (bgp_evpn_es_t *es, bgp_evpn_es_route_t **routes)
{
  bgp_evpn_vni_t *v = pool_elt_at_index (bgp_evpn_main.vnis, es->vni_index);
  bgp_evpn_attr_t evpn = { .n_labels = 1 };
  u64 *rts, esi_mac = 0;
  bgp_prefix_t pfx = {
    .table_id = v->cfg.table_id,
    .af = BGP_AF_L2VPN_EVPN,
  };
  bgp_attr_t a;

  /* <router ID>:0 for the routes which are not of one VNI */
  clib_memcpy (pfx.esi, es->esi, sizeof (pfx.esi));
  pfx.rd[1] = 1;
  clib_memcpy (pfx.rd + 2, &bgp_speaker_config (v->cfg.table_id)->router_id, 4);

  /* the Ethernet segment route, with the ES-Import route target of the
     segment, RFC 7432 section 7.6, and the algorithm if it is not the default
     one */
  pfx.route_type = BGP_EVPN_ROUTE_ES;
  pfx.addr = v->local;
  pfx.len = ip46_address_is_ip4 (&v->local) ? 32 : 128;
  bgp_evpn_attr_init (v, 0, &a);
  clib_memcpy ((u8 *) &esi_mac + 2, es->esi + 1, 6);
  vec_add1 (a.ext_communities, (u64) BGP_EXT_COMMUNITY_EVPN << 56 |
				 (u64) BGP_EXT_COMMUNITY_ES_IMPORT << 48 |
				 clib_net_to_host_u64 (esi_mac));
  if (es->df.alg != BGP_EVPN_DF_MODULO)
    vec_add1 (a.ext_communities, (u64) BGP_EXT_COMMUNITY_EVPN << 56 |
				   (u64) BGP_EXT_COMMUNITY_DF_ELECTION << 48 |
				   (u64) es->df.alg << 40 | es->df.pref);
  bgp_evpn_es_route_add (routes, &pfx, &a);

  /* the Ethernet A-D route of the segment */
  pfx.route_type = BGP_EVPN_ROUTE_AD;
  clib_memset (&pfx.addr, 0, sizeof (pfx.addr));
  pfx.len = 0;
  pfx.eth_tag = BGP_EVPN_MAX_ET;
  rts = bgp_evpn_es_rts (v->cfg.table_id, es->esi);
  bgp_evpn_attr_init (v, rts, &a);
  vec_free (rts);
  vec_add1 (a.ext_communities, (u64) BGP_EXT_COMMUNITY_EVPN << 56 |
				 (u64) BGP_EXT_COMMUNITY_ESI_LABEL << 48 |
				 (u64) es->single_active << 40);
  vec_add1 (a.evpn, evpn);
  bgp_evpn_es_route_add (routes, &pfx, &a);

  /* and the one of the VNI */
  clib_memcpy (pfx.rd, v->rd, sizeof (pfx.rd));
  pfx.eth_tag = 0;
  bgp_evpn_attr_init (v, v->export_rts, &a);
  evpn.labels[0] = v->cfg.vni;
  vec_add1 (a.evpn, evpn);
  bgp_evpn_es_route_add (routes, &pfx, &a);
}

/* the routes which are wanted now are originated, the other ones which were are
   withdrawn */
static void
bgp_evpn_es_originate (void)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_prefix_t *old = em->es_prefixes, *o;
  bgp_evpn_es_route_t *routes = 0, *r;
  bgp_evpn_es_t *es;

  pool_foreach (es, em->es)
    if (es->vni_index != ~0)
      bgp_evpn_es_routes (es, &routes);

  em->es_prefixes = 0;
  vec_foreach (r, routes)
    {
      bgp_rib_path_add (&r->pfx, ~0, 0, r->attr_index);
      vec_add1 (em->es_prefixes, r->pfx);
    }
  vec_foreach (o, old)
    {
      vec_foreach (r, routes)
	if (bgp_evpn_prefix_cmp (&r->pfx, o) == 0)
	  break;
      if (r == vec_end (routes))
	bgp_rib_path_del (o, ~0, 0);
    }
  vec_free (old);
  vec_free (routes);
}

/* the MAC addresses of the segments whose routes or ports changed */
static void
bgp_evpn_segments_update (void)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_segment_t *s;
  u32 *dirty = 0, *si;
  bgp_evpn_vni_t *v;
  bgp_evpn_mac_t *m;

  pool_foreach (s, em->segments)
    if (s->is_dirty)
      vec_add1 (dirty, s - em->segments);
  if (vec_len (dirty) == 0)
    return;

  pool_foreach (v, em->vnis)
    if (v->bd_index != ~0)
      pool_foreach (m, v->macs)
	{
	  bgp_attr_t *best = bgp_evpn_mac_best (m);

	  if (best && !bgp_evpn_esi_is_zero (best->evpn->esi) &&
	      (s = bgp_evpn_segment_find (v->cfg.table_id, best->evpn->esi)) && s->is_dirty)
	    bgp_evpn_mac_update (v, m);
	}

  vec_foreach (si, dirty)
    {
      s = pool_elt_at_index (em->segments, *si);
      s->is_dirty = 0;
      if (vec_len (s->dests) == 0)
	{
	  mhash_unset (&em->segment_by_key, &s->key, 0);
	  vec_free (s->dests);
	  pool_put (em->segments, s);
	}
    }
  vec_free (dirty);
}

/* once a second, and soon after a change of the segments */
void
bgp_evpn_es_run (f64 now)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_es_t *es;

  pool_foreach (es, em->es)
    bgp_evpn_es_refresh (es, now);

  /* a new tunnel sets it again */
  em->segments_dirty = 0;
  bgp_evpn_segments_update ();

  pool_foreach (es, em->es)
    bgp_evpn_es_elect (es, now);
  if (pool_elts (em->es) || vec_len (em->es_prefixes))
    bgp_evpn_es_originate ();
}

/* the VNI stops, or is deleted */
void
bgp_evpn_es_vni_stop (bgp_evpn_vni_t *v)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_es_t *es;
  int found = 0;

  pool_foreach (es, em->es)
    if (es->vni_index == v - em->vnis)
      {
	es->vni_index = ~0;
	es->is_df = 0;
	found = 1;
      }
  if (found)
    bgp_evpn_es_originate ();
}

/* with the workers stopped, the index of the interface is used again */
void
bgp_evpn_es_tunnel_delete (u32 sw_if_index)
{
  bgp_evpn_es_t *es;

  pool_foreach (es, bgp_evpn_main.es)
    es->peer_tunnels = clib_bitmap_set (es->peer_tunnels, sw_if_index, 0);
}

/* the configuration */

static void
bgp_evpn_es_filter_enable (u32 sw_if_index, int enable)
{
  vnet_feature_enable_disable ("interface-output", "bgp-evpn-es-filter", sw_if_index, enable, 0, 0);
}

static void
bgp_evpn_es_free (bgp_evpn_es_t *es)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  vlib_main_t *vm = vlib_get_main ();

  if (es->vni_index != ~0)
    bgp_evpn_segment_touch (em->vnis[es->vni_index].cfg.table_id, es->esi);

  vlib_worker_thread_barrier_sync (vm);
  bgp_evpn_es_filter_enable (es->sw_if_index, 0);
  em->es_by_sw_if_index[es->sw_if_index] = ~0;
  clib_bitmap_free (es->peer_tunnels);
  vec_free (es->members);
  pool_put (em->es, es);
  vlib_worker_thread_barrier_release (vm);
}

/* 0 if the ports of a segment have different peers, which see one PE each */
static int
bgp_evpn_es_is_same_pe (bgp_evpn_es_t *a, bgp_evpn_es_t *b)
{
  bgp_evpn_vni_t *vnis = bgp_evpn_main.vnis;

  return a->vni_index == ~0 || b->vni_index == ~0 ||
	 vnis[a->vni_index].cfg.table_id == vnis[b->vni_index].cfg.table_id;
}

/* The port is on the segment. The other settings are those of the PE in the
   segment, which its last port gives. */
clib_error_t *
bgp_evpn_es_set (u8 *esi, u32 sw_if_index, u8 single_active, u8 df_alg, u16 df_pref)
{
  static const u8 reserved[10] = { [0 ... 9] = 0xff };
  bgp_evpn_main_t *em = &bgp_evpn_main;
  vlib_main_t *vm = vlib_get_main ();
  bgp_evpn_es_t *es, *o;

  if (!bgp_main.is_enabled)
    return clib_error_return (0, "BGP is not enabled");
  if (bgp_evpn_esi_is_zero (esi) || memcmp (esi, reserved, sizeof (reserved)) == 0)
    return clib_error_return (0, "%U is not the identifier of an Ethernet segment", format_bgp_esi,
			      esi);

  es = bgp_evpn_es_find (sw_if_index);
  if (es && memcmp (es->esi, esi, sizeof (es->esi)))
    {
      bgp_evpn_es_free (es);
      es = 0;
    }
  if (es == 0)
    {
      vlib_worker_thread_barrier_sync (vm);
      pool_get_zero (em->es, es);
      clib_memcpy (es->esi, esi, sizeof (es->esi));
      es->sw_if_index = sw_if_index;
      es->vni_index = ~0;
      vec_validate_init_empty (em->es_by_sw_if_index, sw_if_index, ~0);
      em->es_by_sw_if_index[sw_if_index] = es - em->es;
      bgp_evpn_es_filter_enable (sw_if_index, 1);
      vlib_worker_thread_barrier_release (vm);
    }

  bgp_evpn_es_refresh (es, vlib_time_now (vm));
  pool_foreach (o, em->es)
    if (memcmp (o->esi, esi, sizeof (o->esi)) == 0 && bgp_evpn_es_is_same_pe (es, o))
      {
	o->single_active = single_active;
	o->df = (bgp_evpn_df_t) { .alg = df_alg, .pref = df_pref };
      }

  /* the local addresses of the port get the segment with the next walk */
  em->scan_at = 0;
  bgp_kick ();
  return 0;
}

static void
bgp_evpn_es_remove (bgp_evpn_es_t *es)
{
  bgp_evpn_es_free (es);
  bgp_evpn_es_originate ();
  bgp_evpn_main.scan_at = 0;
  bgp_kick ();
}

clib_error_t *
bgp_evpn_es_del (u32 sw_if_index)
{
  bgp_evpn_es_t *es = bgp_evpn_es_find (sw_if_index);

  if (es == 0)
    return clib_error_return (0, "the interface is not on an Ethernet segment");
  bgp_evpn_es_remove (es);
  return 0;
}

void
bgp_evpn_es_interface_delete (u32 sw_if_index)
{
  bgp_evpn_es_t *es = bgp_evpn_es_find (sw_if_index);

  if (es)
    bgp_evpn_es_remove (es);
}

/* after the VNIs are gone, before the RIB is disabled */
void
bgp_evpn_es_disable (void)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  bgp_evpn_segment_t *s;
  bgp_dest_t *d;

  for (u32 i = 0; i < vec_len (em->es_by_sw_if_index); i++)
    if (em->es_by_sw_if_index[i] != ~0)
      bgp_evpn_es_free (bgp_evpn_es_find (i));
  pool_free (em->es);
  vec_free (em->es_by_sw_if_index);
  vec_free (em->es_prefixes);

  pool_foreach (d, bgp_main.dests)
    d->evpn_segment = ~0;
  pool_foreach (s, em->segments)
    vec_free (s->dests);
  if (em->segments)
    mhash_free (&em->segment_by_key);
  pool_free (em->segments);
  em->segments_dirty = 0;
}

/* The filter of the packets which go from the tunnels to a port on a segment.
   A flooded one passes only on the designated forwarder, and not if it is from
   another PE of the segment, which sent it to the host itself. */

#define foreach_bgp_evpn_es_filter_error                                                           \
  _ (NOT_DF, not_df, INFO, "flooded, not designated forwarder")                                    \
  _ (LOCAL_BIAS, local_bias, INFO, "flooded, from a PE of the segment")

typedef enum
{
#define _(f, n, s, d) BGP_EVPN_ES_FILTER_ERROR_##f,
  foreach_bgp_evpn_es_filter_error
#undef _
    BGP_EVPN_ES_FILTER_N_ERROR,
} bgp_evpn_es_filter_error_t;

static vlib_error_desc_t bgp_evpn_es_filter_error_counters[] = {
#define _(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
  foreach_bgp_evpn_es_filter_error
#undef _
};

typedef enum
{
  BGP_EVPN_ES_FILTER_NEXT_DROP,
  BGP_EVPN_ES_FILTER_N_NEXT,
} bgp_evpn_es_filter_next_t;

/* 1 if the address is not on the port in the L2 FIB */
static_always_inline int
bgp_evpn_es_is_flooded (vlib_buffer_t *b, u32 sw_if_index)
{
  ethernet_header_t *eh = vlib_buffer_get_current (b);
  clib_bihash_kv_8_8_t kv;
  l2fib_entry_result_t r;

  if (ethernet_address_cast (eh->dst_address))
    return 1;
  kv.key = l2fib_make_key (eh->dst_address, vnet_buffer (b)->l2.bd_index);
  if (clib_bihash_search_8_8 (&l2fib_main.mac_table, &kv, &kv))
    return 1;
  r.raw = kv.value;
  return r.fields.sw_if_index != sw_if_index;
}

VLIB_NODE_FN (bgp_evpn_es_filter_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bgp_evpn_main_t *em = &bgp_evpn_main;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;

  vlib_get_buffers (vm, from, bufs, n_left);

  for (; n_left; n_left--, b++, next++)
    {
      u32 rx = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
      u32 tx = vnet_buffer (b[0])->sw_if_index[VLIB_TX], next0;
      bgp_evpn_es_t *es;

      vnet_feature_next (&next0, b[0]);
      next[0] = next0;

      if (!clib_bitmap_get (em->tunnel_sw_if_indices, rx) || (es = bgp_evpn_es_find (tx)) == 0 ||
	  !bgp_evpn_es_is_flooded (b[0], tx))
	continue;

      if (clib_bitmap_get (es->peer_tunnels, rx))
	b[0]->error = node->errors[BGP_EVPN_ES_FILTER_ERROR_LOCAL_BIAS];
      else if (!es->is_df)
	b[0]->error = node->errors[BGP_EVPN_ES_FILTER_ERROR_NOT_DF];
      else
	continue;
      next[0] = BGP_EVPN_ES_FILTER_NEXT_DROP;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (bgp_evpn_es_filter_node) = {
  .name = "bgp-evpn-es-filter",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = BGP_EVPN_ES_FILTER_N_ERROR,
  .error_counters = bgp_evpn_es_filter_error_counters,
  .n_next_nodes = BGP_EVPN_ES_FILTER_N_NEXT,
  .next_nodes = {
    [BGP_EVPN_ES_FILTER_NEXT_DROP] = "error-drop",
  },
};

VNET_FEATURE_INIT (bgp_evpn_es_filter_feature, static) = {
  .arc_name = "interface-output",
  .node_name = "bgp-evpn-es-filter",
  .runs_before = VNET_FEATURES ("interface-output-arc-end"),
};
