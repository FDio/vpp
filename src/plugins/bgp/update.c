/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* UPDATE messages, RFC 4271 section 4.3, with the multiprotocol extensions of
 * RFC 4760 and the 4-octet ASNs of RFC 6793. Errors in attributes are
 * handled as RFC 7606 asks: an UPDATE whose attributes are not valid
 * withdraws its routes, only one which can not be parsed closes the
 * session. */

#include <bgp/bgp.h>

typedef struct
{
  bgp_attr_t a;
  u8 seen[256];
  u8 *mp_reach, *mp_unreach, *as4_path;
  u32 mp_reach_len, mp_unreach_len, as4_path_len;
  ip4_address_t next_hop;
  /* the routes are withdrawn, RFC 7606 */
  u8 withdraw;
  /* the session is closed with it if set */
  bgp_error_t err;
} bgp_update_parse_t;

/* the optional and transitive flags of the known attributes */
static const u8 bgp_attr_flags[256] = {
  [BGP_ATTR_ORIGIN] = BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_AS_PATH] = BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_NEXT_HOP] = BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_MED] = BGP_ATTR_F_OPTIONAL,
  [BGP_ATTR_LOCAL_PREF] = BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_ATOMIC_AGGREGATE] = BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_AGGREGATOR] = BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_COMMUNITIES] = BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_EXTENDED_COMMUNITIES] = BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_LARGE_COMMUNITY] = BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_ORIGINATOR_ID] = BGP_ATTR_F_OPTIONAL,
  [BGP_ATTR_CLUSTER_LIST] = BGP_ATTR_F_OPTIONAL,
  [BGP_ATTR_MP_REACH_NLRI] = BGP_ATTR_F_OPTIONAL,
  [BGP_ATTR_MP_UNREACH_NLRI] = BGP_ATTR_F_OPTIONAL,
  [BGP_ATTR_PMSI_TUNNEL] = BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_AS4_PATH] = BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE,
  [BGP_ATTR_AS4_AGGREGATOR] = BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE,
};

/* an AS_PATH of ASNs of as_size octets into one of 4 octets, 0 if it is
   malformed */
static int
bgp_as_path_parse (u8 *v, u32 len, u32 as_size, u8 **as_path)
{
  u8 *end = v + len, *p = 0;

  while (v < end)
    {
      u8 type = v[0], n;

      if (end - v < 2 || type < BGP_AS_SET || type > BGP_AS_CONFED_SET || v[1] == 0)
	goto bad;
      n = v[1];
      if (end - v < 2 + n * as_size)
	goto bad;

      vec_add1 (p, type);
      vec_add1 (p, n);
      for (int i = 0; i < n; i++)
	{
	  u32 asn = as_size == 4 ? clib_net_to_host_u32 (((u32u *) (v + 2))[i]) :
				   clib_net_to_host_u16 (((u16u *) (v + 2))[i]);

	  asn = clib_host_to_net_u32 (asn);
	  vec_add (p, (u8 *) &asn, 4);
	}
      v += 2 + n * as_size;
    }

  *as_path = p;
  return 1;

bad:
  vec_free (p);
  return 0;
}

/* the AS_PATH of a speaker without 4-octet ASNs with its AS4_PATH, RFC
   6793 section 4.2.3 */
static void
bgp_as_path_merge4 (bgp_update_parse_t *u)
{
  u8 *as4 = 0, *path = 0, *seg;
  u32 n, n4;

  if (bgp_as_path_parse (u->as4_path, u->as4_path_len, 4, &as4) == 0)
    return;
  /* AS4_PATH does not carry the segments of a confederation */
  bgp_as_path_strip_confed (&as4);

  n = bgp_as_path_len (u->a.as_path);
  n4 = bgp_as_path_len (as4);
  if (n < n4)
    {
      vec_free (as4);
      return;
    }

  /* the leading ASes of AS_PATH which AS4_PATH does not have, with the
     segments of the confederation, which do not count */
  for (seg = u->a.as_path; n > n4 && seg < vec_end (u->a.as_path); seg += 2 + 4 * seg[1])
    {
      u8 confed = seg[0] == BGP_AS_CONFED_SEQUENCE || seg[0] == BGP_AS_CONFED_SET;
      u32 take = seg[0] != BGP_AS_SEQUENCE ? seg[1] : clib_min (seg[1], n - n4);

      vec_add1 (path, seg[0]);
      vec_add1 (path, take);
      vec_add (path, seg + 2, 4 * take);
      if (!confed)
	n -= seg[0] == BGP_AS_SET ? 1 : take;
    }

  vec_append (path, as4);
  vec_free (as4);
  vec_free (u->a.as_path);
  u->a.as_path = path;
}

static void
bgp_attrs_parse (bgp_conn_t *c, u8 *p, u32 len, bgp_update_parse_t *u)
{
  u8 as4 = (c->caps & BGP_PEER_CAP_AS4) != 0;

  while (len)
    {
      u8 flags, type, *v;
      u32 hdr_len, alen;

      if (len < 3)
	goto bad_list;
      flags = p[0];
      type = p[1];
      hdr_len = flags & BGP_ATTR_F_EXT_LEN ? 4 : 3;
      if (len < hdr_len)
	goto bad_list;
      alen = hdr_len == 4 ? clib_net_to_host_u16 (*(u16u *) (p + 2)) : p[2];
      if (hdr_len + alen > len)
	goto bad_list;
      v = p + hdr_len;
      p += hdr_len + alen;
      len -= hdr_len + alen;

      /* only the first of the same attributes counts, RFC 7606 section 3 */
      if (u->seen[type])
	{
	  if (type == BGP_ATTR_MP_REACH_NLRI || type == BGP_ATTR_MP_UNREACH_NLRI)
	    goto bad_list;
	  continue;
	}
      u->seen[type] = 1;

      if (bgp_attr_flags[type] &&
	  (flags & (BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE)) != bgp_attr_flags[type])
	{
	  if (type == BGP_ATTR_MP_REACH_NLRI || type == BGP_ATTR_MP_UNREACH_NLRI)
	    goto bad_list;
	  u->withdraw = 1;
	  continue;
	}

      switch (type)
	{
	case BGP_ATTR_ORIGIN:
	  if (alen != 1 || v[0] > BGP_ORIGIN_INCOMPLETE)
	    u->withdraw = 1;
	  else
	    u->a.origin = v[0];
	  break;

	case BGP_ATTR_AS_PATH:
	  if (bgp_as_path_parse (v, alen, as4 ? 4 : 2, &u->a.as_path) == 0)
	    u->withdraw = 1;
	  break;

	case BGP_ATTR_NEXT_HOP:
	  if (alen != 4)
	    u->withdraw = 1;
	  else
	    u->next_hop.as_u32 = *(u32u *) v;
	  break;

	case BGP_ATTR_MED:
	  if (alen != 4)
	    u->withdraw = 1;
	  else
	    {
	      u->a.has_med = 1;
	      u->a.med = clib_net_to_host_u32 (*(u32u *) v);
	    }
	  break;

	case BGP_ATTR_LOCAL_PREF:
	  if (alen != 4)
	    u->withdraw = 1;
	  else
	    {
	      u->a.has_local_pref = 1;
	      u->a.local_pref = clib_net_to_host_u32 (*(u32u *) v);
	    }
	  break;

	/* the attribute is discarded if it is malformed, RFC 7606 */
	case BGP_ATTR_ATOMIC_AGGREGATE:
	  u->a.atomic_aggregate = alen == 0;
	  break;

	case BGP_ATTR_AGGREGATOR:
	  if (alen == (as4 ? 8 : 6))
	    {
	      u->a.aggregator_as =
		as4 ? clib_net_to_host_u32 (*(u32u *) v) : clib_net_to_host_u16 (*(u16u *) v);
	      u->a.aggregator_addr.as_u32 = *(u32u *) (v + alen - 4);
	    }
	  break;

	case BGP_ATTR_AS4_AGGREGATOR:
	  if (!as4 && alen == 8 && u->a.aggregator_as == BGP_AS_TRANS)
	    {
	      u->a.aggregator_as = clib_net_to_host_u32 (*(u32u *) v);
	      u->a.aggregator_addr.as_u32 = *(u32u *) (v + 4);
	    }
	  break;

	case BGP_ATTR_COMMUNITIES:
	  if (alen % 4)
	    u->withdraw = 1;
	  else
	    for (int i = 0; i < alen / 4; i++)
	      vec_add1 (u->a.communities, clib_net_to_host_u32 (((u32u *) v)[i]));
	  break;

	case BGP_ATTR_EXTENDED_COMMUNITIES:
	  if (alen % 8)
	    u->withdraw = 1;
	  else
	    for (int i = 0; i < alen / 8; i++)
	      vec_add1 (u->a.ext_communities, clib_net_to_host_u64 (((u64u *) v)[i]));
	  break;

	/* the duplicates are removed, RFC 8092 section 5 */
	case BGP_ATTR_LARGE_COMMUNITY:
	  if (alen % 12)
	    u->withdraw = 1;
	  else
	    for (int i = 0; i < alen / 12; i++)
	      {
		u32u *x = (u32u *) (v + 12 * i);
		bgp_large_community_t c = {
		  .global = clib_net_to_host_u32 (x[0]),
		  .local1 = clib_net_to_host_u32 (x[1]),
		  .local2 = clib_net_to_host_u32 (x[2]),
		};

		if (!bgp_attr_has_large_community (&u->a, &c))
		  vec_add1 (u->a.large_communities, c);
	      }
	  break;

	case BGP_ATTR_ORIGINATOR_ID:
	  if (alen != 4)
	    u->withdraw = 1;
	  else
	    u->a.originator_id.as_u32 = *(u32u *) v;
	  break;

	case BGP_ATTR_CLUSTER_LIST:
	  if (alen % 4)
	    u->withdraw = 1;
	  else
	    vec_add (u->a.cluster_list, (u32u *) v, alen / 4);
	  break;

	/* flags, tunnel type, label and the tunnel, RFC 6514 section 5 */
	case BGP_ATTR_PMSI_TUNNEL:
	  if (alen < 5)
	    u->withdraw = 1;
	  else
	    vec_add (u->a.pmsi, v, alen);
	  break;

	case BGP_ATTR_MP_REACH_NLRI:
	  if (alen < 5)
	    goto bad_list;
	  u->mp_reach = v;
	  u->mp_reach_len = alen;
	  break;

	case BGP_ATTR_MP_UNREACH_NLRI:
	  if (alen < 3)
	    goto bad_list;
	  u->mp_unreach = v;
	  u->mp_unreach_len = alen;
	  break;

	/* a speaker with 4-octet ASNs ignores it, RFC 6793 */
	case BGP_ATTR_AS4_PATH:
	  if (!as4)
	    {
	      u->as4_path = v;
	      u->as4_path_len = alen;
	    }
	  break;

	default:
	  if ((flags & BGP_ATTR_F_OPTIONAL) == 0)
	    {
	      u->err = BGP_ERR_UPDATE_WELL_KNOWN;
	      return;
	    }

	  /* the unknown transitive ones are passed on as partial */
	  if (flags & BGP_ATTR_F_TRANSITIVE)
	    {
	      vec_add1 (u->a.unknown, flags | BGP_ATTR_F_PARTIAL);
	      vec_add (u->a.unknown, v - hdr_len + 1, hdr_len - 1 + alen);
	    }
	  break;
	}
    }

  if (u->as4_path && u->a.as_path)
    bgp_as_path_merge4 (u);
  return;

bad_list:
  u->err = BGP_ERR_UPDATE_ATTR_LIST;
}

/* the prefixes of NLRI with their path identifiers, which precede them if
   add_path, RFC 7911, and of EVPN what the routes have besides their keys, 0
   if they are malformed */
static int
bgp_nlri_parse (u8 *p, u32 len, u32 table_id, bgp_af_t af, int add_path, bgp_prefix_t **prefixes,
		u32 **path_ids, bgp_evpn_attr_t **evpn)
{
  u32 max_len = af == BGP_AF_IP4_UNICAST ? 32 : 128;

  if (af == BGP_AF_L2VPN_EVPN)
    return bgp_evpn_nlri_parse (p, len, table_id, add_path, prefixes, path_ids, evpn);

  while (len)
    {
      u32 path_id = 0;
      bgp_prefix_t *pfx;
      u8 plen, n;

      if (add_path)
	{
	  if (len < 5)
	    return 0;
	  path_id = clib_net_to_host_u32 (*(u32u *) p);
	  p += 4;
	  len -= 4;
	}

      plen = p[0];
      n = (plen + 7) / 8;
      if (plen > max_len || 1 + n > len)
	return 0;

      vec_add1 (*path_ids, path_id);

      vec_add2 (*prefixes, pfx, 1);
      *pfx = (bgp_prefix_t) {
	.table_id = table_id,
	.len = plen,
	.af = af,
      };
      if (af == BGP_AF_IP4_UNICAST)
	{
	  clib_memcpy (&pfx->addr.ip4, p + 1, n);
	  ip4_address_normalize (&pfx->addr.ip4, plen);
	}
      else
	{
	  clib_memcpy (&pfx->addr.ip6, p + 1, n);
	  ip6_address_normalize (&pfx->addr.ip6, plen);
	}

      p += 1 + n;
      len -= 1 + n;
    }

  return 1;
}

static void
bgp_update_error (bgp_conn_t *c, bgp_update_parse_t *u, bgp_error_t err)
{
  bgp_log_info ("peer %U: UPDATE with %U", format_bgp_peer, bgp_peer_get (c->peer_index),
		format_bgp_error, err);
  bgp_attr_free (&u->a);
  bgp_conn_error (c, err, 0, 0);
}

void
bgp_update_input (bgp_conn_t *c, u8 *msg, u32 len)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  bgp_prefix_t *withdrawn = 0, *reach = 0, *pfx;
  u32 *withdrawn_ids = 0, *reach_ids = 0, *cl;
  bgp_evpn_attr_t *evpn = 0;
  u8 *v = msg + BGP_HDR_LEN, *end = msg + len, ibgp = bgp_peer_is_ibgp (p);
  bgp_update_parse_t u = {};
  ip46_address_t mp_next_hop = {};
  ip6_address_t mp_next_hop_ll = {};
  u32 n, table_id = p->cfg.table_id, n_v4_reach;
  int v4_add_path = (c->add_path_rx & 1 << BGP_AF_IP4_UNICAST) != 0;

  bgp_bmp_update (c, msg, len);

  /* withdrawn routes, path attributes and NLRI */
  n = clib_net_to_host_u16 (*(u16u *) v);
  if (v + 2 + n + 2 > end)
    goto bad_list;
  if (bgp_nlri_parse (v + 2, n, table_id, BGP_AF_IP4_UNICAST, v4_add_path, &withdrawn,
		      &withdrawn_ids, 0) == 0)
    goto bad_network;
  v += 2 + n;

  n = clib_net_to_host_u16 (*(u16u *) v);
  if (v + 2 + n > end)
    goto bad_list;
  bgp_attrs_parse (c, v + 2, n, &u);
  if (u.err)
    goto error;
  v += 2 + n;

  if (bgp_nlri_parse (v, end - v, table_id, BGP_AF_IP4_UNICAST, v4_add_path, &reach, &reach_ids,
		      0) == 0)
    goto bad_network;
  n_v4_reach = vec_len (reach);

  /* the NLRI of other families than the negotiated ones are ignored */
  if ((c->afs & 1 << BGP_AF_IP4_UNICAST) == 0)
    {
      vec_reset_length (withdrawn);
      vec_reset_length (withdrawn_ids);
      vec_reset_length (reach);
      vec_reset_length (reach_ids);
      n_v4_reach = 0;
    }

  if (u.mp_unreach)
    {
      bgp_af_t af =
	bgp_af_from_afi_safi (clib_net_to_host_u16 (*(u16u *) u.mp_unreach), u.mp_unreach[2]);

      if (af < BGP_N_AFS && (c->afs & 1 << af) &&
	  bgp_nlri_parse (u.mp_unreach + 3, u.mp_unreach_len - 3, table_id, af,
			  (c->add_path_rx & 1 << af) != 0, &withdrawn, &withdrawn_ids, 0) == 0)
	goto bad_list;
    }

  if (u.mp_reach)
    {
      u8 *r = u.mp_reach, nh_len = r[3];
      bgp_af_t af = bgp_af_from_afi_safi (clib_net_to_host_u16 (*(u16u *) r), r[2]);

      if (5 + nh_len > u.mp_reach_len)
	goto bad_list;

      if (af < BGP_N_AFS && (c->afs & 1 << af))
	{
	  /* an IPv6 next hop of IPv4 unicast, RFC 8950 section 3 */
	  if ((af == BGP_AF_IP4_UNICAST || af == BGP_AF_L2VPN_EVPN) && nh_len == 4)
	    ip46_address_set_ip4 (&mp_next_hop, (ip4_address_t *) (r + 4));
	  else if ((af == BGP_AF_IP6_UNICAST || (af == BGP_AF_IP4_UNICAST && c->ext_nh)) &&
		   (nh_len == 16 || nh_len == 32))
	    {
	      clib_memcpy (&mp_next_hop.ip6, r + 4, 16);
	      if (nh_len == 32)
		clib_memcpy (&mp_next_hop_ll, r + 20, 16);
	    }
	  else if (af == BGP_AF_L2VPN_EVPN && nh_len == 16)
	    clib_memcpy (&mp_next_hop.ip6, r + 4, 16);
	  else
	    goto bad_list;

	  if (bgp_nlri_parse (r + 5 + nh_len, u.mp_reach_len - 5 - nh_len, table_id, af,
			      (c->add_path_rx & 1 << af) != 0, &reach, &reach_ids, &evpn) == 0)
	    goto bad_list;
	}
    }

  if (vec_len (reach))
    {
      /* the mandatory attributes, RFC 7606 section 3 */
      if (!u.seen[BGP_ATTR_ORIGIN] || !u.seen[BGP_ATTR_AS_PATH] ||
	  (n_v4_reach && !u.seen[BGP_ATTR_NEXT_HOP]))
	u.withdraw = 1;

      /* the first AS of a route of an eBGP peer is the AS of the peer, the
	 first one of the segments of the confederation of a peer in another
	 member AS, and a peer outside the confederation does not send its
	 segments, RFC 5065 section 5.3 and RFC 7606 section 7.2 */
      if (p->is_confed)
	{
	  if (bgp_as_path_first_confed (u.a.as_path) != p->cfg.remote_as)
	    u.withdraw = 1;
	}
      else if (!ibgp && ((bgp_as_path_first (u.a.as_path) != p->cfg.remote_as &&
			  !p->cfg.no_first_as_check) ||
			 bgp_as_path_has_confed (u.a.as_path)))
	u.withdraw = 1;

      /* a route whose path has the local AS is a loop, in a confederation
	 the member AS in its segments or the confederation in the others, and
	 so is the AS of the speaker if the peer has its own local AS */
      if (p->confed_id)
	n = bgp_as_path_count_in (u.a.as_path, p->local_as, 1) +
	    bgp_as_path_count_in (u.a.as_path, p->confed_id, 0);
      else
	n = bgp_as_path_count (u.a.as_path, p->local_as);
      if (p->speaker_as && p->speaker_as != p->local_as)
	n += bgp_as_path_count (u.a.as_path, p->speaker_as);
      if (n > p->cfg.allowas_in)
	u.withdraw = 1;
      if (p->cfg.local_as_prepend_in && !ibgp)
	bgp_as_path_prepend (&u.a.as_path, p->local_as);

      /* LOCAL_PREF of an eBGP peer is ignored, RFC 4271 section 5.1.5, so
	 are the attributes of route reflection, RFC 7606 section 7.9, which
	 stay in the member AS of a confederation */
      if (!bgp_peer_is_internal (p))
	{
	  u.a.has_local_pref = 0;
	  u.a.local_pref = 0;
	}
      if (!ibgp)
	{
	  u.a.originator_id.as_u32 = 0;
	  vec_free (u.a.cluster_list);
	}

      /* a route which a route reflector got from the speaker, or which was
	 reflected in the cluster before, is a loop, RFC 4456 section 8 */
      if (u.a.originator_id.as_u32 == p->local_id.as_u32)
	u.withdraw = 1;
      vec_foreach (cl, u.a.cluster_list)
	if (*cl == p->cluster_id.as_u32)
	  u.withdraw = 1;

      if (n_v4_reach && (u.next_hop.as_u32 == 0 || (ip46_address_is_ip4 (&c->lcl_ip) &&
						    u.next_hop.as_u32 == c->lcl_ip.ip4.as_u32)))
	u.withdraw = 1;
    }

  vec_foreach (pfx, withdrawn)
    {
      bgp_damp_withdrawn (pfx, c->peer_index, withdrawn_ids[pfx - withdrawn]);
      bgp_rib_path_del (pfx, c->peer_index, withdrawn_ids[pfx - withdrawn]);
    }

  if (u.withdraw)
    {
      if (vec_len (reach))
	bgp_log_info ("peer %U: UPDATE with invalid attributes, %u routes withdrawn",
		      format_bgp_peer, p, vec_len (reach));
      vec_foreach (pfx, reach)
	bgp_rib_path_del (pfx, c->peer_index, reach_ids[pfx - reach]);
    }
  else if (vec_len (reach))
    {
      /* of the NLRI with NEXT_HOP and of the ones of MP_REACH_NLRI */
      u32 attr_index[2] = { ~0, ~0 };
      bgp_evpn_attr_t *e = 0, *last_e = 0;

      vec_foreach (pfx, reach)
	{
	  int mp = pfx - reach >= n_v4_reach;

	  /* the labels of EVPN routes are attributes of each one */
	  if (mp && vec_len (evpn))
	    {
	      e = vec_elt_at_index (evpn, pfx - reach - n_v4_reach);
	      if (last_e && memcmp (e, last_e, sizeof (*e)))
		{
		  bgp_attr_unlock (attr_index[mp]);
		  attr_index[mp] = ~0;
		}
	      last_e = e;
	    }

	  if (attr_index[mp] == ~0)
	    {
	      bgp_attr_t a = u.a;

	      a.as_path = vec_dup (u.a.as_path);
	      a.communities = vec_dup (u.a.communities);
	      a.ext_communities = vec_dup (u.a.ext_communities);
	      a.large_communities = vec_dup (u.a.large_communities);
	      a.cluster_list = vec_dup (u.a.cluster_list);
	      a.pmsi = vec_dup (u.a.pmsi);
	      a.unknown = vec_dup (u.a.unknown);
	      if (mp)
		{
		  if (e && e->n_labels)
		    vec_add1 (a.evpn, *e);
		  a.next_hop = mp_next_hop;
		  a.next_hop_ll = mp_next_hop_ll;
		}
	      else
		ip46_address_set_ip4 (&a.next_hop, &u.next_hop);
	      attr_index[mp] = bgp_attr_intern (&a);
	    }

	  /* the path gets its own reference, which is gone if it is refused */
	  bgp_attr_lock (attr_index[mp]);
	  bgp_rib_path_add (pfx, c->peer_index, reach_ids[pfx - reach], attr_index[mp]);
	}

      for (int mp = 0; mp < ARRAY_LEN (attr_index); mp++)
	if (attr_index[mp] != ~0)
	  bgp_attr_unlock (attr_index[mp]);
    }

  /* End-of-RIB, RFC 4724 section 2 */
  if (len == BGP_HDR_LEN + 4)
    bgp_peer_eor_input (p, BGP_AF_IP4_UNICAST);
  else if (u.mp_unreach && u.mp_unreach_len == 3 && !u.mp_reach && vec_len (withdrawn) == 0 &&
	   vec_len (reach) == 0)
    {
      bgp_af_t af =
	bgp_af_from_afi_safi (clib_net_to_host_u16 (*(u16u *) u.mp_unreach), u.mp_unreach[2]);

      if (af < BGP_N_AFS)
	bgp_peer_eor_input (p, af);
    }

  bgp_attr_free (&u.a);
  vec_free (withdrawn);
  vec_free (withdrawn_ids);
  vec_free (reach);
  vec_free (reach_ids);
  vec_free (evpn);
  bgp_peer_prefix_check (p);
  return;

bad_network:
  u.err = BGP_ERR_UPDATE_NETWORK;
  goto error;
bad_list:
  u.err = BGP_ERR_UPDATE_ATTR_LIST;
error:
  vec_free (withdrawn);
  vec_free (withdrawn_ids);
  vec_free (reach);
  vec_free (reach_ids);
  vec_free (evpn);
  bgp_update_error (c, &u, u.err);
}

void
bgp_route_refresh_input (bgp_conn_t *c, u8 *msg, u32 len)
{
  u8 *v = msg + BGP_HDR_LEN;
  u8 subtype = c->caps & BGP_PEER_CAP_ENHANCED_ROUTE_REFRESH ? v[2] : BGP_RR_REQUEST;
  bgp_af_t af = bgp_af_from_afi_safi (clib_net_to_host_u16 (*(u16u *) v), v[3]);

  /* RFC 7313 section 5 */
  if (len != BGP_RR_LEN)
    {
      u16 n = clib_host_to_net_u16 (len);

      if (subtype == BGP_RR_BORR || subtype == BGP_RR_EORR)
	bgp_conn_error (c, BGP_ERR_ROUTE_REFRESH_LEN, msg, clib_min (len, 128));
      else
	bgp_conn_error (c, BGP_ERR_HDR_LENGTH, (u8 *) &n, sizeof (n));
      return;
    }

  /* a family which was not negotiated is ignored, RFC 2918 */
  if (af >= BGP_N_AFS || (c->afs & 1 << af) == 0)
    return;

  if (subtype == BGP_RR_BORR)
    bgp_peer_borr_input (c, af);
  else if (subtype == BGP_RR_EORR)
    bgp_peer_eorr_input (c, af);
  else if (subtype == BGP_RR_REQUEST)
    {
      bgp_log_debug ("peer %U: route refresh of %U", format_bgp_peer, bgp_peer_get (c->peer_index),
		     format_bgp_afs, 1 << af);
      bgp_rib_refresh (c, af);
    }
}

void
bgp_route_refresh_send (bgp_conn_t *c, bgp_af_t af, u8 subtype)
{
  u8 *p;

  bgp_msg_start (BGP_MSG_ROUTE_REFRESH);
  p = bgp_msg_put (4);
  *(u16u *) p = clib_host_to_net_u16 (bgp_af_afi (af));
  p[2] = subtype;
  p[3] = bgp_af_safi (af);
  bgp_msg_send (c);
}

static void
bgp_attr_put (u8 **buf, u8 flags, u8 type, void *data, u32 len)
{
  u8 *p;

  if (len > 255)
    {
      vec_add2 (*buf, p, 4);
      p[0] = flags | BGP_ATTR_F_EXT_LEN;
      *(u16u *) (p + 2) = clib_host_to_net_u16 (len);
    }
  else
    {
      vec_add2 (*buf, p, 3);
      p[0] = flags;
      p[2] = len;
    }

  p[1] = type;
  vec_add (*buf, (u8 *) data, len);
}

/* AS_PATH of 2-octet ASNs for a speaker without 4-octet ASNs, 1 if an ASN
   did not fit, the path needs AS4_PATH then, RFC 6793 section 4.2.2 */
static int
bgp_as_path_encode2 (u8 *as_path, u8 **out)
{
  int needs_as4 = 0;

  for (u8 *seg = as_path; seg < vec_end (as_path); seg += 2 + 4 * seg[1])
    {
      vec_add (*out, seg, 2);
      for (int i = 0; i < seg[1]; i++)
	{
	  u32 asn = clib_net_to_host_u32 (((u32u *) (seg + 2))[i]);
	  u16 as2 = clib_host_to_net_u16 (asn > 0xffff ? BGP_AS_TRANS : asn);

	  needs_as4 |= asn > 0xffff;
	  vec_add (*out, (u8 *) &as2, 2);
	}
    }

  return needs_as4;
}

/* the path attributes of the message without the next hop of MP_REACH_NLRI */
static void
bgp_attrs_encode (u8 as4, bgp_attr_t *a, bgp_af_t af, u8 **buf)
{
  u8 *as_path = 0;
  u32 v;

  bgp_attr_put (buf, BGP_ATTR_F_TRANSITIVE, BGP_ATTR_ORIGIN, &a->origin, 1);

  if (as4 || bgp_as_path_encode2 (a->as_path, &as_path) == 0)
    {
      bgp_attr_put (buf, BGP_ATTR_F_TRANSITIVE, BGP_ATTR_AS_PATH, as4 ? a->as_path : as_path,
		    vec_len (as4 ? a->as_path : as_path));
    }
  else
    {
      /* without the segments of a confederation, RFC 6793 section 3 */
      u8 *as4_path = vec_dup (a->as_path);

      bgp_as_path_strip_confed (&as4_path);
      bgp_attr_put (buf, BGP_ATTR_F_TRANSITIVE, BGP_ATTR_AS_PATH, as_path, vec_len (as_path));
      bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE, BGP_ATTR_AS4_PATH, as4_path,
		    vec_len (as4_path));
      vec_free (as4_path);
    }
  vec_free (as_path);

  if (af == BGP_AF_IP4_UNICAST && ip46_address_is_ip4 (&a->next_hop))
    bgp_attr_put (buf, BGP_ATTR_F_TRANSITIVE, BGP_ATTR_NEXT_HOP, &a->next_hop.ip4, 4);

  if (a->has_med)
    {
      v = clib_host_to_net_u32 (a->med);
      bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL, BGP_ATTR_MED, &v, 4);
    }

  if (a->has_local_pref)
    {
      v = clib_host_to_net_u32 (a->local_pref);
      bgp_attr_put (buf, BGP_ATTR_F_TRANSITIVE, BGP_ATTR_LOCAL_PREF, &v, 4);
    }

  if (a->atomic_aggregate)
    bgp_attr_put (buf, BGP_ATTR_F_TRANSITIVE, BGP_ATTR_ATOMIC_AGGREGATE, 0, 0);

  if (a->aggregator_as)
    {
      u8 aggr[8];

      if (as4 || a->aggregator_as <= 0xffff)
	{
	  if (as4)
	    *(u32u *) aggr = clib_host_to_net_u32 (a->aggregator_as);
	  else
	    *(u16u *) aggr = clib_host_to_net_u16 (a->aggregator_as);
	  *(u32u *) (aggr + (as4 ? 4 : 2)) = a->aggregator_addr.as_u32;
	  bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE, BGP_ATTR_AGGREGATOR, aggr,
			as4 ? 8 : 6);
	}
      else
	{
	  *(u16u *) aggr = clib_host_to_net_u16 (BGP_AS_TRANS);
	  *(u32u *) (aggr + 2) = a->aggregator_addr.as_u32;
	  bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE, BGP_ATTR_AGGREGATOR, aggr,
			6);
	  *(u32u *) aggr = clib_host_to_net_u32 (a->aggregator_as);
	  *(u32u *) (aggr + 4) = a->aggregator_addr.as_u32;
	  bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE, BGP_ATTR_AS4_AGGREGATOR,
			aggr, 8);
	}
    }

  if (vec_len (a->communities))
    {
      u32 *comm = 0, *ci;

      vec_foreach (ci, a->communities)
	vec_add1 (comm, clib_host_to_net_u32 (*ci));
      bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE, BGP_ATTR_COMMUNITIES, comm,
		    vec_len (comm) * 4);
      vec_free (comm);
    }

  if (vec_len (a->ext_communities))
    {
      u64 *comm = 0, *ci;

      vec_foreach (ci, a->ext_communities)
	vec_add1 (comm, clib_host_to_net_u64 (*ci));
      bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE, BGP_ATTR_EXTENDED_COMMUNITIES,
		    comm, vec_len (comm) * 8);
      vec_free (comm);
    }

  if (vec_len (a->large_communities))
    {
      bgp_large_community_t *comm = 0, *ci;

      vec_foreach (ci, a->large_communities)
	{
	  bgp_large_community_t c = {
	    .global = clib_host_to_net_u32 (ci->global),
	    .local1 = clib_host_to_net_u32 (ci->local1),
	    .local2 = clib_host_to_net_u32 (ci->local2),
	  };

	  vec_add1 (comm, c);
	}
      bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE, BGP_ATTR_LARGE_COMMUNITY,
		    comm, vec_len (comm) * sizeof (comm[0]));
      vec_free (comm);
    }

  if (vec_len (a->pmsi))
    bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_TRANSITIVE, BGP_ATTR_PMSI_TUNNEL, a->pmsi,
		  vec_len (a->pmsi));

  if (a->originator_id.as_u32)
    bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL, BGP_ATTR_ORIGINATOR_ID, &a->originator_id, 4);
  if (vec_len (a->cluster_list))
    bgp_attr_put (buf, BGP_ATTR_F_OPTIONAL, BGP_ATTR_CLUSTER_LIST, a->cluster_list,
		  vec_len (a->cluster_list) * 4);

  vec_append (*buf, a->unknown);
}

/* of the prefix and of its path identifier, RFC 7911, if add_path. a are the
   attributes of the route, 0 of a withdrawn one. */
static u32
bgp_prefix_len (bgp_prefix_t *pfx, bgp_attr_t *a, int add_path)
{
  u32 len = pfx->af == BGP_AF_L2VPN_EVPN ? bgp_evpn_nlri_len (pfx, a) : 1 + (pfx->len + 7) / 8;

  return (add_path ? 4 : 0) + len;
}

/* 1 if an UPDATE with the route is not too long for the peers of the group */
int
bgp_update_fits (bgp_group_t *g, bgp_prefix_t *pfx, bgp_attr_t *a)
{
  /* the header, the lengths and MP_REACH_NLRI with its next hops */
  u32 fixed = BGP_UPDATE_MIN_LEN + 48 + bgp_prefix_len (pfx, a, 1);
  u32 max = bgp_group_max_msg_len (g), len;
  u8 *attrs = 0;

  /* most routes are far from it, which is found without encoding them. The
     AS path may be there twice, with AS4_PATH. */
  len = fixed + 128 + 2 * vec_len (a->as_path) + 4 * vec_len (a->communities) +
	8 * vec_len (a->ext_communities) + 12 * vec_len (a->large_communities) +
	4 * vec_len (a->cluster_list) + vec_len (a->pmsi) + vec_len (a->unknown);
  if (len <= max)
    return 1;

  bgp_attrs_encode (g->as4, a, pfx->af, &attrs);
  len = fixed + vec_len (attrs);
  vec_free (attrs);
  return len <= max;
}

static void
bgp_prefix_put (bgp_prefix_t *pfx, bgp_attr_t *a, int add_path, u32 path_id)
{
  u8 *p = bgp_msg_put (bgp_prefix_len (pfx, a, add_path));
  u8 *addr = pfx->af == BGP_AF_IP4_UNICAST ? pfx->addr.ip4.as_u8 : pfx->addr.ip6.as_u8;

  if (add_path)
    {
      *(u32u *) p = clib_host_to_net_u32 (path_id);
      p += 4;
    }
  if (pfx->af == BGP_AF_L2VPN_EVPN)
    {
      bgp_evpn_nlri_put (pfx, a, p);
      return;
    }
  p[0] = pfx->len;
  clib_memcpy (p + 1, addr, (pfx->len + 7) / 8);
}

/* starts an UPDATE with the attributes, an IPv6 one with MP_REACH_NLRI or
   MP_UNREACH_NLRI of no NLRI yet, returns the offset of the length of the
   attributes. a gives the next hop of MP_REACH_NLRI, the global and the
   link-local one of RFC 2545 if it has both. */
static u32
bgp_update_start (bgp_af_t af, u8 *attrs, u8 mp_type, bgp_attr_t *a)
{
  bgp_main_t *bm = &bgp_main;
  u32 off;
  u8 *p;

  bgp_msg_start (BGP_MSG_UPDATE);
  p = bgp_msg_put (4);
  p[0] = p[1] = 0;
  *(u16u *) (p + 2) = clib_host_to_net_u16 (vec_len (attrs));
  off = vec_len (bm->msg) - 2;
  vec_append (bm->msg, attrs);

  if (mp_type)
    {
      u8 nh_len = 0;

      if (mp_type == BGP_ATTR_MP_REACH_NLRI)
	{
	  if (af == BGP_AF_L2VPN_EVPN && ip46_address_is_ip4 (&a->next_hop))
	    nh_len = 4;
	  else
	    nh_len = ip6_address_is_zero (&a->next_hop_ll) ? 16 : 32;
	}

      /* the extended length leaves room for the NLRI */
      p = bgp_msg_put (4 + 3 + (nh_len ? 2 + nh_len : 0));
      p[0] = BGP_ATTR_F_OPTIONAL | BGP_ATTR_F_EXT_LEN;
      p[1] = mp_type;
      *(u16u *) (p + 4) = clib_host_to_net_u16 (bgp_af_afi (af));
      p[6] = bgp_af_safi (af);
      if (nh_len)
	{
	  p[7] = nh_len;
	  if (nh_len == 4)
	    clib_memcpy (p + 8, &a->next_hop.ip4, 4);
	  else
	    clib_memcpy (p + 8, &a->next_hop.ip6, 16);
	  if (nh_len == 32)
	    clib_memcpy (p + 24, &a->next_hop_ll, 16);
	  p[8 + nh_len] = 0;
	}
    }

  return off;
}

static void
bgp_update_output (u32 *conns, u32 n_conns)
{
  bgp_main_t *bm = &bgp_main;

  if (bm->msg_tap)
    {
      ((bgp_header_t *) bm->msg)->length = clib_host_to_net_u16 (vec_len (bm->msg));
      bm->msg_tap ();
      return;
    }
  for (u32 i = 0; i < n_conns; i++)
    bgp_msg_send (bgp_conn_get (conns[i]));
}

/* the NLRI of MP_REACH_NLRI or MP_UNREACH_NLRI, the last attribute, are
   in the lengths of it and of the attributes */
static void
bgp_update_finish (u32 *conns, u32 n_conns, u32 attrs_off, u32 mp_off)
{
  bgp_main_t *bm = &bgp_main;
  u32 end = vec_len (bm->msg);

  if (mp_off)
    {
      *(u16u *) (bm->msg + attrs_off) = clib_host_to_net_u16 (end - attrs_off - 2);
      *(u16u *) (bm->msg + mp_off + 2) = clib_host_to_net_u16 (end - mp_off - 4);
    }
  bgp_update_output (conns, n_conns);
}

/* the routes of the Adj-RIB-Out keys with the attributes, to the
   connections of the group, encoded once */
void
bgp_update_send (bgp_group_t *g, u32 *conns, bgp_af_t af, u32 attr_index, u64 *keys)
{
  bgp_main_t *bm = &bgp_main;
  bgp_attr_t *a = bgp_attr_get (attr_index);
  /* IPv4 unicast with an IPv6 next hop, RFC 8950 section 4 */
  u8 mp = af != BGP_AF_IP4_UNICAST || !ip46_address_is_ip4 (&a->next_hop), *attrs = 0;
  int add_path = (g->add_path_tx & 1 << af) != 0;
  u32 attrs_off = 0, mp_off = 0, n_conns = vec_len (conns), max_len = bgp_group_max_msg_len (g);
  u64 *k;

  bgp_attrs_encode (g->as4, a, af, &attrs);

  vec_foreach (k, keys)
    {
      bgp_prefix_t *pfx = &bgp_dest_get (bgp_adj_out_key_dest (*k))->pfx;

      if (attrs_off && vec_len (bm->msg) + bgp_prefix_len (pfx, a, add_path) > max_len)
	{
	  bgp_update_finish (conns, n_conns, attrs_off, mp_off);
	  attrs_off = 0;
	}

      if (attrs_off == 0)
	{
	  attrs_off = bgp_update_start (af, attrs, mp ? BGP_ATTR_MP_REACH_NLRI : 0, a);
	  mp_off = mp ? attrs_off + 2 + vec_len (attrs) : 0;
	}

      bgp_prefix_put (pfx, a, add_path, bgp_adj_out_key_id (*k));
    }

  if (attrs_off)
    bgp_update_finish (conns, n_conns, attrs_off, mp_off);
  vec_free (attrs);
}

static void
bgp_withdraw_finish (u32 *conns, u32 n_conns, u8 mp, u32 off)
{
  bgp_main_t *bm = &bgp_main;
  u8 *p;

  if (mp)
    {
      bgp_update_finish (conns, n_conns, off, off + 2);
      return;
    }

  *(u16u *) (bm->msg + off) = clib_host_to_net_u16 (vec_len (bm->msg) - off - 2);
  p = bgp_msg_put (2);
  p[0] = p[1] = 0;
  bgp_update_output (conns, n_conns);
}

/* the withdrawals of the Adj-RIB-Out keys, to the connections of the group,
   encoded once */
void
bgp_withdraw_send (bgp_group_t *g, u32 *conns, bgp_af_t af, u64 *keys)
{
  bgp_main_t *bm = &bgp_main;
  u8 mp = af != BGP_AF_IP4_UNICAST;
  int add_path = (g->add_path_tx & 1 << af) != 0;
  u32 off = 0, n_conns = vec_len (conns), max_len = bgp_group_max_msg_len (g);
  u64 *k;

  vec_foreach (k, keys)
    {
      bgp_prefix_t *pfx = &bgp_dest_get (bgp_adj_out_key_dest (*k))->pfx;

      /* IPv4 needs the length of the attributes after the prefixes */
      if (off && vec_len (bm->msg) + bgp_prefix_len (pfx, 0, add_path) + 2 > max_len)
	{
	  bgp_withdraw_finish (conns, n_conns, mp, off);
	  off = 0;
	}

      if (off == 0 && mp)
	off = bgp_update_start (af, 0, BGP_ATTR_MP_UNREACH_NLRI, 0);
      else if (off == 0)
	{
	  bgp_msg_start (BGP_MSG_UPDATE);
	  bgp_msg_put (2);
	  off = BGP_HDR_LEN;
	}

      bgp_prefix_put (pfx, 0, add_path, bgp_adj_out_key_id (*k));
    }

  if (off)
    bgp_withdraw_finish (conns, n_conns, mp, off);
}

/* an UPDATE without routes, RFC 4724 section 2 */
void
bgp_eor_send (bgp_conn_t *c, bgp_af_t af)
{
  u32 off, ci = c - bgp_main.conns;

  if (af != BGP_AF_IP4_UNICAST)
    {
      off = bgp_update_start (af, 0, BGP_ATTR_MP_UNREACH_NLRI, 0);
      bgp_update_finish (&ci, 1, off, off + 2);
      return;
    }

  bgp_msg_start (BGP_MSG_UPDATE);
  clib_memset (bgp_msg_put (4), 0, 4);
  bgp_update_output (&ci, 1);
}
