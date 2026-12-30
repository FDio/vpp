/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The sets of path attributes. Paths with the same attributes share one set,
 * found by the encoding of its attributes. */

#include <bgp/bgp.h>

void
bgp_attr_free (bgp_attr_t *a)
{
  vec_free (a->as_path);
  vec_free (a->communities);
  vec_free (a->ext_communities);
  vec_free (a->large_communities);
  vec_free (a->cluster_list);
  vec_free (a->pmsi);
  vec_free (a->evpn);
  vec_free (a->unknown);
  vec_free (a->key);
}

/* the same attributes with their own vectors, which are not in the RIB */
bgp_attr_t
bgp_attr_dup (bgp_attr_t *a)
{
  bgp_attr_t n = *a;

  n.refcount = 0;
  n.key = 0;
  n.as_path = vec_dup (a->as_path);
  n.communities = vec_dup (a->communities);
  n.ext_communities = vec_dup (a->ext_communities);
  n.large_communities = vec_dup (a->large_communities);
  n.cluster_list = vec_dup (a->cluster_list);
  n.pmsi = vec_dup (a->pmsi);
  n.evpn = vec_dup (a->evpn);
  n.unknown = vec_dup (a->unknown);
  return n;
}

static void
bgp_attr_key (bgp_attr_t *a)
{
  u32 n_as_path = vec_len (a->as_path), n_communities = vec_len (a->communities);
  u32 n_cluster_list = vec_len (a->cluster_list), n_ext = vec_len (a->ext_communities);
  u32 n_large = vec_len (a->large_communities), n_pmsi = vec_len (a->pmsi);
  u32 n_evpn = vec_len (a->evpn);
  u8 flags = a->has_med | a->has_local_pref << 1 | a->atomic_aggregate << 2, *k = 0;

  vec_add1 (k, a->origin);
  vec_add1 (k, flags);
  vec_add (k, (u8 *) &a->med, sizeof (a->med));
  vec_add (k, (u8 *) &a->local_pref, sizeof (a->local_pref));
  vec_add (k, (u8 *) &a->next_hop, sizeof (a->next_hop));
  vec_add (k, (u8 *) &a->next_hop_ll, sizeof (a->next_hop_ll));
  vec_add (k, (u8 *) &a->aggregator_as, sizeof (a->aggregator_as));
  vec_add (k, (u8 *) &a->aggregator_addr, sizeof (a->aggregator_addr));
  vec_add (k, (u8 *) &n_as_path, sizeof (n_as_path));
  vec_append (k, a->as_path);
  vec_add (k, (u8 *) &n_communities, sizeof (n_communities));
  vec_add (k, (u8 *) a->communities, n_communities * sizeof (a->communities[0]));
  vec_add (k, (u8 *) &n_ext, sizeof (n_ext));
  vec_add (k, (u8 *) a->ext_communities, n_ext * sizeof (a->ext_communities[0]));
  vec_add (k, (u8 *) &n_large, sizeof (n_large));
  vec_add (k, (u8 *) a->large_communities, n_large * sizeof (a->large_communities[0]));
  vec_add (k, (u8 *) &a->originator_id, sizeof (a->originator_id));
  vec_add (k, (u8 *) &n_cluster_list, sizeof (n_cluster_list));
  vec_add (k, (u8 *) a->cluster_list, n_cluster_list * sizeof (a->cluster_list[0]));
  vec_add (k, (u8 *) &n_pmsi, sizeof (n_pmsi));
  vec_append (k, a->pmsi);
  vec_add (k, (u8 *) &n_evpn, sizeof (n_evpn));
  vec_add (k, (u8 *) a->evpn, n_evpn * sizeof (a->evpn[0]));
  vec_append (k, a->unknown);
  a->key = k;
}

/* returns the index of the set with the attributes of a, which is consumed,
   and a reference of the caller */
u32
bgp_attr_intern (bgp_attr_t *a)
{
  bgp_main_t *bm = &bgp_main;
  bgp_attr_t *n;
  uword *p;

  if (bm->attr_by_key == 0)
    bm->attr_by_key = hash_create_vec (0, sizeof (u8), sizeof (uword));

  a->llgr_stale = bgp_attr_has_community (a, BGP_COMMUNITY_LLGR_STALE);
  bgp_attr_key (a);
  p = hash_get_mem (bm->attr_by_key, a->key);
  if (p)
    {
      bgp_attr_free (a);
      bgp_attr_get (p[0])->refcount++;
      return p[0];
    }

  pool_get (bm->attrs, n);
  *n = *a;
  n->refcount = 1;
  hash_set_mem (bm->attr_by_key, n->key, n - bm->attrs);
  return n - bm->attrs;
}

void
bgp_attr_lock (u32 index)
{
  bgp_attr_get (index)->refcount++;
}

void
bgp_attr_unlock (u32 index)
{
  bgp_main_t *bm = &bgp_main;
  bgp_attr_t *a = bgp_attr_get (index);

  ASSERT (a->refcount);
  if (--a->refcount)
    return;

  hash_unset_mem (bm->attr_by_key, a->key);
  bgp_attr_free (a);
  pool_put (bm->attrs, a);
}

int
bgp_attr_has_community (bgp_attr_t *a, u32 community)
{
  u32 *c;

  vec_foreach (c, a->communities)
    if (*c == community)
      return 1;
  return 0;
}

#define foreach_bgp_as_path_segment(seg, path)                                                     \
  for (u8 *seg = (path); seg < vec_end (path); seg += 2 + 4 * seg[1])

/* the length of RFC 4271 section 9.1.2.2, an AS_SET counts as one */
u32
bgp_as_path_len (u8 *as_path)
{
  u32 len = 0;

  foreach_bgp_as_path_segment (seg, as_path)
  {
    if (seg[0] == BGP_AS_SEQUENCE)
      len += seg[1];
    else if (seg[0] == BGP_AS_SET)
      len++;
  }

  return len;
}

static_always_inline int
bgp_as_path_seg_is_confed (u8 *seg)
{
  return seg[0] == BGP_AS_CONFED_SEQUENCE || seg[0] == BGP_AS_CONFED_SET;
}

/* the AS which sent the route into the confederation, or the one which
   sent it if there is none, 0 if the path does not begin with one */
u32
bgp_as_path_first (u8 *as_path)
{
  foreach_bgp_as_path_segment (seg, as_path)
  {
    if (bgp_as_path_seg_is_confed (seg))
      continue;
    if (seg[0] != BGP_AS_SEQUENCE)
      return 0;
    return clib_net_to_host_u32 (*(u32u *) (seg + 2));
  }

  return 0;
}

/* the AS which originated the route, 0 if it is in an AS_SET, ~0 if the path
   has no AS outside the confederation, RFC 6811 section 2 */
u32
bgp_as_path_origin (u8 *as_path)
{
  u32 origin = ~0;

  foreach_bgp_as_path_segment (seg, as_path)
  {
    if (bgp_as_path_seg_is_confed (seg) || seg[1] == 0)
      continue;
    origin =
      seg[0] == BGP_AS_SEQUENCE ? clib_net_to_host_u32 (*(u32u *) (seg + 2 + 4 * (seg[1] - 1))) : 0;
  }

  return origin;
}

/* the member AS of the confederation which sent the route, 0 if the path
   does not begin with one */
u32
bgp_as_path_first_confed (u8 *as_path)
{
  if (vec_len (as_path) < 6 || as_path[0] != BGP_AS_CONFED_SEQUENCE)
    return 0;
  return clib_net_to_host_u32 (*(u32u *) (as_path + 2));
}

/* times the AS is in the path */
u32
bgp_as_path_count (u8 *as_path, u32 asn)
{
  return bgp_as_path_count_in (as_path, asn, 0) + bgp_as_path_count_in (as_path, asn, 1);
}

int
bgp_as_path_contains (u8 *as_path, u32 asn)
{
  return bgp_as_path_count (as_path, asn) != 0;
}

/* in the segments of the confederation if confed, else in the others */
u32
bgp_as_path_count_in (u8 *as_path, u32 asn, int confed)
{
  u32 n = 0;

  asn = clib_host_to_net_u32 (asn);

  foreach_bgp_as_path_segment (seg, as_path)
  {
    if (bgp_as_path_seg_is_confed (seg) != confed)
      continue;
    for (int i = 0; i < seg[1]; i++)
      n += ((u32u *) (seg + 2))[i] == asn;
  }

  return n;
}

/* the ASNs of RFC 6996 */
static int
bgp_as_is_private (u32 asn)
{
  return (asn >= 64512 && asn <= 65534) || (asn >= 4200000000 && asn <= 4294967294);
}

/* 1 if all the ASNs of the path are private */
int
bgp_as_path_is_private (u8 *as_path)
{
  foreach_bgp_as_path_segment (seg, as_path)
  {
    for (int i = 0; i < seg[1]; i++)
      if (!bgp_as_is_private (clib_net_to_host_u32 (((u32u *) (seg + 2))[i])))
	return 0;
  }

  return 1;
}

void
bgp_as_path_remove_private (u8 **as_path)
{
  u8 *p = 0;

  foreach_bgp_as_path_segment (seg, *as_path)
  {
    u32 off = vec_len (p);

    vec_add (p, seg, 2);
    for (int i = 0; i < seg[1]; i++)
      if (!bgp_as_is_private (clib_net_to_host_u32 (((u32u *) (seg + 2))[i])))
	vec_add (p, seg + 2 + 4 * i, 4);
    p[off + 1] = (vec_len (p) - off - 2) / 4;
    if (p[off + 1] == 0)
      vec_set_len (p, off);
  }

  vec_free (*as_path);
  *as_path = p;
}

int
bgp_as_path_has_confed (u8 *as_path)
{
  foreach_bgp_as_path_segment (seg, as_path)
  {
    if (bgp_as_path_seg_is_confed (seg))
      return 1;
  }

  return 0;
}

/* a route leaves the confederation without its segments, RFC 5065
   section 5.3 */
void
bgp_as_path_strip_confed (u8 **as_path)
{
  u8 *p = *as_path, *seg = p;

  while (seg < vec_end (p))
    {
      u32 len = 2 + 4 * seg[1];

      if (bgp_as_path_seg_is_confed (seg))
	vec_delete (p, len, seg - p);
      else
	seg += len;
    }

  *as_path = p;
}

static void
bgp_as_path_prepend_seg (u8 **as_path, u32 asn, u8 type)
{
  u8 *p = *as_path;

  asn = clib_host_to_net_u32 (asn);

  if (vec_len (p) && p[0] == type && p[1] < 255)
    {
      vec_insert_elts (p, (u8 *) &asn, 4, 2);
      p[1]++;
    }
  else
    {
      u8 seg[6] = { type, 1 };

      *(u32u *) (seg + 2) = asn;
      vec_insert_elts (p, seg, sizeof (seg), 0);
    }

  *as_path = p;
}

void
bgp_as_path_prepend (u8 **as_path, u32 asn)
{
  bgp_as_path_prepend_seg (as_path, asn, BGP_AS_SEQUENCE);
}

/* to a peer of another member AS of the confederation, RFC 5065 section
   5.3 */
void
bgp_as_path_prepend_confed (u8 **as_path, u32 asn)
{
  bgp_as_path_prepend_seg (as_path, asn, BGP_AS_CONFED_SEQUENCE);
}

u8 *
format_bgp_as_path (u8 *s, va_list *args)
{
  u8 *as_path = va_arg (*args, u8 *);
  char *sep = "";

  /* the segments of a confederation in parentheses and brackets */
  static const char *open[] = {
    [BGP_AS_SET] = "{",
    [BGP_AS_CONFED_SEQUENCE] = "(",
    [BGP_AS_CONFED_SET] = "[",
  };
  static const char *close[] = {
    [BGP_AS_SET] = "}",
    [BGP_AS_CONFED_SEQUENCE] = ")",
    [BGP_AS_CONFED_SET] = "]",
  };

  foreach_bgp_as_path_segment (seg, as_path)
  {
    u8 is_set = seg[0] == BGP_AS_SET || seg[0] == BGP_AS_CONFED_SET;
    u8 t = seg[0] < ARRAY_LEN (open) ? seg[0] : 0;

    s = format (s, "%s%s", sep, open[t] ? open[t] : "");
    for (int i = 0; i < seg[1]; i++)
      s = format (s, "%s%u", i ? (is_set ? "," : " ") : "",
		  clib_net_to_host_u32 (((u32u *) (seg + 2))[i]));
    s = format (s, "%s", close[t] ? close[t] : "");
    sep = " ";
  }

  return s;
}

u8 *
format_bgp_origin (u8 *s, va_list *args)
{
  int origin = va_arg (*args, int);
  static const char *names[] = {
    [BGP_ORIGIN_IGP] = "igp",
    [BGP_ORIGIN_EGP] = "egp",
    [BGP_ORIGIN_INCOMPLETE] = "incomplete",
  };

  if (origin < ARRAY_LEN (names))
    return format (s, "%s", names[origin]);
  return format (s, "%d", origin);
}

u8 *
format_bgp_prefix (u8 *s, va_list *args)
{
  bgp_prefix_t *pfx = va_arg (*args, bgp_prefix_t *);

  if (pfx->af == BGP_AF_L2VPN_EVPN)
    return format (s, "%U", format_bgp_evpn_prefix, pfx);
  return format (s, "%U/%u", format_ip46_address, &pfx->addr,
		 pfx->af == BGP_AF_IP4_UNICAST ? IP46_TYPE_IP4 : IP46_TYPE_IP6, pfx->len);
}

static const struct
{
  char *name;
  u32 community;
} bgp_well_known_communities[] = {
  { "no-export", BGP_COMMUNITY_NO_EXPORT },
  { "no-advertise", BGP_COMMUNITY_NO_ADVERTISE },
  { "no-export-subconfed", BGP_COMMUNITY_NO_EXPORT_SUBCONFED },
  { "llgr-stale", BGP_COMMUNITY_LLGR_STALE },
  { "no-llgr", BGP_COMMUNITY_NO_LLGR },
};

/* ASN:value or the name of a well-known community, RFC 1997 */
clib_error_t *
bgp_community_parse (u8 *s, u32 *community)
{
  unformat_input_t in;
  u32 asn, value;
  int ok;

  for (int i = 0; i < ARRAY_LEN (bgp_well_known_communities); i++)
    if (vec_len (s) == strlen (bgp_well_known_communities[i].name) &&
	memcmp (s, bgp_well_known_communities[i].name, vec_len (s)) == 0)
      {
	*community = bgp_well_known_communities[i].community;
	return 0;
      }

  unformat_init_string (&in, (char *) s, vec_len (s));
  ok = unformat (&in, "%u:%u", &asn, &value) && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);

  if (!ok || asn > 0xffff || value > 0xffff)
    return clib_error_return (0, "community %v is not ASN:value or a well-known one", s);

  *community = asn << 16 | value;
  return 0;
}

u8 *
format_bgp_community (u8 *s, va_list *args)
{
  u32 community = va_arg (*args, u32);

  for (int i = 0; i < ARRAY_LEN (bgp_well_known_communities); i++)
    if (bgp_well_known_communities[i].community == community)
      return format (s, "%s", bgp_well_known_communities[i].name);

  return format (s, "%u:%u", community >> 16, community & 0xffff);
}

int
bgp_attr_has_ext_community (bgp_attr_t *a, u64 community)
{
  u64 *c;

  vec_foreach (c, a->ext_communities)
    if (*c == community)
      return 1;
  return 0;
}

/* rt:<asn>:<n>, rt:<ipv4>:<n>, soo: for the route origin, or 0x and the 8
   octets as hex digits */
clib_error_t *
bgp_ext_community_parse (u8 *s, u64 *community)
{
  unformat_input_t in;
  ip4_address_t ip;
  u32 asn, n;
  u64 subtype;
  int ok = 0;

  unformat_init_string (&in, (char *) s, vec_len (s));
  if (unformat (&in, "0x%lx", community))
    {
      ok = unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
      goto done;
    }
  if (unformat (&in, "rt:"))
    subtype = BGP_EXT_COMMUNITY_ROUTE_TARGET;
  else if (unformat (&in, "soo:"))
    subtype = BGP_EXT_COMMUNITY_ROUTE_ORIGIN;
  else
    goto done;

  if (unformat (&in, "%U:%u", unformat_ip4_address, &ip, &n))
    {
      ok = n <= 0xffff;
      *community = (u64) BGP_EXT_COMMUNITY_IP4 << 56 | subtype << 48 |
		   (u64) clib_net_to_host_u32 (ip.as_u32) << 16 | n;
    }
  else if (unformat (&in, "%u:%u", &asn, &n))
    {
      ok = asn <= 0xffff || n <= 0xffff;
      if (asn <= 0xffff)
	*community = (u64) BGP_EXT_COMMUNITY_AS2 << 56 | subtype << 48 | (u64) asn << 32 | n;
      else
	*community = (u64) BGP_EXT_COMMUNITY_AS4 << 56 | subtype << 48 | (u64) asn << 16 | n;
    }
  ok = ok && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;

done:
  unformat_free (&in);
  if (!ok)
    return clib_error_return (0,
			      "extended community %v is not rt:<asn>:<n>, rt:<ipv4>:<n>, "
			      "soo: with them, or 0x<hex>",
			      s);
  return 0;
}

u8 *
format_bgp_ext_community (u8 *s, va_list *args)
{
  u64 c = va_arg (*args, u64);
  u8 type = c >> 56, subtype = c >> 48;
  char *name = 0;
  ip4_address_t ip;

  /* BGP_EVPN_RT_ANY_AS, which is not in a route */
  if (type == 0xff && subtype == BGP_EXT_COMMUNITY_ROUTE_TARGET)
    return format (s, "rt:*:%u", (u32) c);

  if (subtype == BGP_EXT_COMMUNITY_ROUTE_TARGET)
    name = "rt";
  else if (subtype == BGP_EXT_COMMUNITY_ROUTE_ORIGIN)
    name = "soo";

  if (name && type == BGP_EXT_COMMUNITY_AS2)
    return format (s, "%s:%u:%u", name, (u32) (c >> 32) & 0xffff, (u32) c);
  if (name && type == BGP_EXT_COMMUNITY_AS4)
    return format (s, "%s:%u:%u", name, (u32) (c >> 16), (u32) c & 0xffff);
  if (name && type == BGP_EXT_COMMUNITY_IP4)
    {
      ip.as_u32 = clib_host_to_net_u32 (c >> 16);
      return format (s, "%s:%U:%u", name, format_ip4_address, &ip, (u32) c & 0xffff);
    }
  return format (s, "0x%016lx", c);
}

int
bgp_attr_has_large_community (bgp_attr_t *a, bgp_large_community_t *community)
{
  bgp_large_community_t *c;

  vec_foreach (c, a->large_communities)
    if (c->global == community->global && c->local1 == community->local1 &&
	c->local2 == community->local2)
      return 1;
  return 0;
}

/* <asn>:<n>:<n> */
clib_error_t *
bgp_large_community_parse (u8 *s, bgp_large_community_t *community)
{
  unformat_input_t in;
  int ok;

  unformat_init_string (&in, (char *) s, vec_len (s));
  ok = unformat (&in, "%u:%u:%u", &community->global, &community->local1, &community->local2) &&
       unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);

  if (!ok)
    return clib_error_return (0, "large community %v is not <asn>:<n>:<n>", s);
  return 0;
}

u8 *
format_bgp_large_community (u8 *s, va_list *args)
{
  bgp_large_community_t *c = va_arg (*args, bgp_large_community_t *);

  return format (s, "%u:%u:%u", c->global, c->local1, c->local2);
}
