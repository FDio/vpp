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
  vec_free (a->cluster_list);
  vec_free (a->unknown);
  vec_free (a->key);
}

static void
bgp_attr_key (bgp_attr_t *a)
{
  u32 n_as_path = vec_len (a->as_path), n_communities = vec_len (a->communities);
  u32 n_cluster_list = vec_len (a->cluster_list);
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
  vec_add (k, (u8 *) &a->originator_id, sizeof (a->originator_id));
  vec_add (k, (u8 *) &n_cluster_list, sizeof (n_cluster_list));
  vec_add (k, (u8 *) a->cluster_list, n_cluster_list * sizeof (a->cluster_list[0]));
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

/* the AS which sent the route, 0 if the path does not begin with one */
u32
bgp_as_path_first (u8 *as_path)
{
  if (vec_len (as_path) < 6 || as_path[0] != BGP_AS_SEQUENCE)
    return 0;
  return clib_net_to_host_u32 (*(u32u *) (as_path + 2));
}

int
bgp_as_path_contains (u8 *as_path, u32 asn)
{
  asn = clib_host_to_net_u32 (asn);

  foreach_bgp_as_path_segment (seg, as_path) for (int i = 0; i < seg[1];
						  i++) if (((u32u *) (seg + 2))[i] == asn) return 1;

  return 0;
}

void
bgp_as_path_prepend (u8 **as_path, u32 asn)
{
  u8 *p = *as_path;

  asn = clib_host_to_net_u32 (asn);

  if (vec_len (p) && p[0] == BGP_AS_SEQUENCE && p[1] < 255)
    {
      vec_insert_elts (p, (u8 *) &asn, 4, 2);
      p[1]++;
    }
  else
    {
      u8 seg[6] = { BGP_AS_SEQUENCE, 1 };

      *(u32u *) (seg + 2) = asn;
      vec_insert_elts (p, seg, sizeof (seg), 0);
    }

  *as_path = p;
}

u8 *
format_bgp_as_path (u8 *s, va_list *args)
{
  u8 *as_path = va_arg (*args, u8 *);
  char *sep = "";

  foreach_bgp_as_path_segment (seg, as_path)
  {
    u8 is_set = seg[0] == BGP_AS_SET;

    s = format (s, "%s%s", sep, is_set ? "{" : "");
    for (int i = 0; i < seg[1]; i++)
      s = format (s, "%s%u", i ? (is_set ? "," : " ") : "",
		  clib_net_to_host_u32 (((u32u *) (seg + 2))[i]));
    s = format (s, "%s", is_set ? "}" : "");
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
