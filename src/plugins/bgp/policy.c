/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Policies of the routes which come from a peer and go to it. A policy is
 * a list of terms, the first one which matches a route accepts or rejects
 * it and may change its attributes. A change of a policy applies to the
 * routes at once, without a route refresh. */

#include <regex.h>
#include <bgp/bgp.h>

static bgp_policy_t *
bgp_policy_find (u8 *name)
{
  bgp_main_t *bm = &bgp_main;
  uword *p;

  if (bm->policy_by_name == 0)
    return 0;
  p = hash_get_mem (bm->policy_by_name, name);
  return p ? pool_elt_at_index (bm->policies, p[0]) : 0;
}

void
bgp_policy_term_free (bgp_policy_term_t *t)
{
  vec_free (t->prefixes);
  vec_free (t->add_communities);
  vec_free (t->add_ext_communities);
  vec_free (t->add_large_communities);
  vec_free (t->delete_communities);
  vec_free (t->delete_ext_communities);
  vec_free (t->delete_large_communities);
  vec_free (t->as_path_regex);
  if (t->as_path_re)
    {
      regfree (t->as_path_re);
      clib_mem_free (t->as_path_re);
    }
}

/* The regular expression is about the ASNs of the path with a space between
   them, without those of a confederation. "_" is the begin or the end of an
   ASN. */
static clib_error_t *
bgp_policy_regex_compile (bgp_policy_term_t *t)
{
  u8 *s = 0, *c;
  int rv;

  if (vec_len (t->as_path_regex) == 0)
    return 0;

  vec_foreach (c, t->as_path_regex)
    if (*c == '_')
      s = format (s, "(^|[ ,{}]|$)");
    else
      vec_add1 (s, *c);
  vec_add1 (s, 0);

  t->as_path_re = clib_mem_alloc (sizeof (regex_t));
  rv = regcomp (t->as_path_re, (char *) s, REG_EXTENDED | REG_NOSUB);
  vec_free (s);
  if (rv == 0)
    return 0;

  clib_mem_free (t->as_path_re);
  t->as_path_re = 0;
  return clib_error_return (0, "%v is not a regular expression", t->as_path_regex);
}

static int
bgp_policy_regex_match (bgp_policy_term_t *t, bgp_attr_t *a)
{
  u8 *path = vec_dup (a->as_path), *s;
  int match;

  bgp_as_path_strip_confed (&path);
  s = format (0, "%U%c", format_bgp_as_path, path, 0);
  match = regexec (t->as_path_re, (char *) s, 0, 0, 0) == 0;
  vec_free (path);
  vec_free (s);
  return match;
}

clib_error_t *
bgp_policy_next_hop_parse (u8 *s, bgp_policy_term_t *t)
{
  unformat_input_t in;
  int ok = 1;

  unformat_init_string (&in, (char *) s, vec_len (s));
  if (unformat (&in, "self"))
    t->next_hop_type = BGP_POLICY_NEXT_HOP_SELF;
  else if (unformat (&in, "unchanged"))
    t->next_hop_type = BGP_POLICY_NEXT_HOP_UNCHANGED;
  else if (unformat (&in, "peer-address"))
    t->next_hop_type = BGP_POLICY_NEXT_HOP_PEER;
  else if (unformat (&in, "%U", unformat_ip46_address, &t->next_hop, IP46_TYPE_ANY))
    t->next_hop_type = BGP_POLICY_NEXT_HOP_ADDRESS;
  else
    ok = 0;
  ok = ok && unformat_check_input (&in) == UNFORMAT_END_OF_INPUT;
  unformat_free (&in);
  if (!ok ||
      (t->next_hop_type == BGP_POLICY_NEXT_HOP_ADDRESS && ip46_address_is_zero (&t->next_hop)))
    return clib_error_return (0,
			      "%v is not a next hop: an address, self, unchanged or "
			      "peer-address",
			      s);
  return 0;
}

/* the routes of the peers which use the policy are evaluated again */
static void
bgp_policy_changed (u8 *name)
{
  bgp_main_t *bm = &bgp_main;
  bgp_peer_t *p;

  pool_foreach (p, bm->peers)
    {
      if (p->cfg.import_policy && vec_is_equal (p->cfg.import_policy, name))
	bgp_rib_peer_reimport (p - bm->peers);
      if (p->cfg.export_policy && vec_is_equal (p->cfg.export_policy, name))
	bgp_rib_peer_reexport (p - bm->peers);
    }

  bgp_kick ();
}

static int
bgp_policy_term_cmp (void *a, void *b)
{
  bgp_policy_term_t *x = a, *y = b;

  return (x->seq > y->seq) - (x->seq < y->seq);
}

/* adds the term, or replaces the one with its seq, the policy takes its
   vectors */
clib_error_t *
bgp_policy_term_set (u8 *name, bgp_policy_term_t *t)
{
  bgp_main_t *bm = &bgp_main;
  bgp_policy_t *policy = bgp_policy_find (name);
  bgp_policy_term_t *x;
  clib_error_t *err;
  ip_prefix_t *pfx;

  vec_foreach (pfx, t->prefixes)
    {
      u8 max = ip_prefix_version (pfx) == AF_IP4 ? 32 : 128;

      if (t->ge > max || t->le > max || (t->ge && t->ge < pfx->len) ||
	  (t->le && t->le < clib_max (t->ge, pfx->len)))
	{
	  bgp_policy_term_free (t);
	  return clib_error_return (0, "the lengths do not fit %U", format_ip_prefix, pfx);
	}
      ip_prefix_normalize (pfx);
    }

  err = bgp_policy_regex_compile (t);
  if (err)
    {
      bgp_policy_term_free (t);
      return err;
    }

  if (policy == 0)
    {
      if (bm->policy_by_name == 0)
	bm->policy_by_name = hash_create_vec (0, sizeof (u8), sizeof (uword));
      pool_get_zero (bm->policies, policy);
      policy->name = vec_dup (name);
      hash_set_mem (bm->policy_by_name, policy->name, policy - bm->policies);
    }

  vec_foreach (x, policy->terms)
    if (x->seq == t->seq)
      break;

  if (x < vec_end (policy->terms))
    {
      bgp_policy_term_free (x);
      *x = *t;
    }
  else
    {
      vec_add1 (policy->terms, *t);
      vec_sort_with_function (policy->terms, bgp_policy_term_cmp);
    }

  bgp_policy_changed (policy->name);
  return 0;
}

static void
bgp_policy_free (bgp_policy_t *policy)
{
  bgp_main_t *bm = &bgp_main;
  bgp_policy_term_t *t;

  hash_unset_mem (bm->policy_by_name, policy->name);
  vec_foreach (t, policy->terms)
    bgp_policy_term_free (t);
  vec_free (policy->terms);
  vec_free (policy->name);
  pool_put (bm->policies, policy);
}

/* deletes the term with seq, the policy if seq is ~0, a missing policy
   rejects all routes */
clib_error_t *
bgp_policy_del (u8 *name, u32 seq)
{
  bgp_policy_t *policy = bgp_policy_find (name);
  bgp_policy_term_t *t;

  if (policy == 0)
    return clib_error_return (0, "policy %v not found", name);

  if (seq == ~0)
    {
      bgp_policy_free (policy);
      bgp_policy_changed (name);
      return 0;
    }

  vec_foreach (t, policy->terms)
    if (t->seq == seq)
      {
	bgp_policy_term_free (t);
	vec_delete (policy->terms, 1, t - policy->terms);
	bgp_policy_changed (name);
	return 0;
      }

  return clib_error_return (0, "policy %v has no term %u", name, seq);
}

void
bgp_policies_del_all (void)
{
  bgp_main_t *bm = &bgp_main;
  u32 *indices = 0, *i;
  bgp_policy_t *policy;

  pool_foreach (policy, bm->policies)
    vec_add1 (indices, policy - bm->policies);
  vec_foreach (i, indices)
    bgp_policy_free (pool_elt_at_index (bm->policies, *i));
  vec_free (indices);
}

static int
bgp_policy_prefix_match (bgp_policy_term_t *t, ip_prefix_t *pp, bgp_prefix_t *pfx)
{
  u8 is_ip4 = pfx->af == BGP_AF_IP4_UNICAST, ge = t->ge, le = t->le;
  ip46_address_t addr;

  /* an EVPN route is in no prefix */
  if (pfx->af == BGP_AF_L2VPN_EVPN)
    return 0;

  if ((ip_prefix_version (pp) == AF_IP4) != is_ip4)
    return 0;

  if (ge == 0 && le == 0)
    ge = le = pp->len;
  else if (le == 0)
    le = is_ip4 ? 32 : 128;
  else if (ge == 0)
    ge = pp->len;

  if (pfx->len < ge || pfx->len > le)
    return 0;

  /* the route is in the prefix */
  addr = pfx->addr;
  if (is_ip4)
    ip4_address_normalize (&addr.ip4, pp->len);
  else
    ip6_address_normalize (&addr.ip6, pp->len);
  return is_ip4 ? addr.ip4.as_u32 == ip_addr_v4 (&pp->addr).as_u32 :
		  ip6_address_is_equal (&addr.ip6, &ip_addr_v6 (&pp->addr));
}

static int
bgp_policy_term_match (bgp_policy_term_t *t, bgp_prefix_t *pfx, bgp_attr_t *a)
{
  ip_prefix_t *pp;

  if (vec_len (t->prefixes))
    {
      vec_foreach (pp, t->prefixes)
	if (bgp_policy_prefix_match (t, pp, pfx))
	  break;
      if (pp == vec_end (t->prefixes))
	return 0;
    }

  if (t->has_community && !bgp_attr_has_community (a, t->community))
    return 0;
  if (t->has_ext_community && !bgp_attr_has_ext_community (a, t->ext_community))
    return 0;
  if (t->has_large_community && !bgp_attr_has_large_community (a, &t->large_community))
    return 0;
  if (t->as_path_contains && !bgp_as_path_contains (a->as_path, t->as_path_contains))
    return 0;
  if (t->has_rpki && bgp_rpki_route_state (pfx, a) != t->rpki)
    return 0;
  if (t->as_path_re && !bgp_policy_regex_match (t, a))
    return 0;
  return 1;
}

/* the term which accepts the route, 0 if it is rejected */
bgp_policy_term_t *
bgp_policy_eval (u8 *name, bgp_prefix_t *pfx, bgp_attr_t *a)
{
  bgp_policy_t *policy = bgp_policy_find (name);
  bgp_policy_term_t *t;

  if (policy == 0)
    return 0;

  vec_foreach (t, policy->terms)
    if (bgp_policy_term_match (t, pfx, a))
      return t->reject ? 0 : t;

  return 0;
}

int
bgp_policy_term_modifies (bgp_policy_term_t *t)
{
  return t->has_local_pref || t->has_med || t->prepend || vec_len (t->add_communities) ||
	 vec_len (t->add_ext_communities) || vec_len (t->add_large_communities) ||
	 t->delete_all_communities || vec_len (t->delete_communities) ||
	 vec_len (t->delete_ext_communities) || vec_len (t->delete_large_communities) ||
	 t->next_hop_type != BGP_POLICY_NEXT_HOP_NONE;
}

static void
bgp_policy_term_delete (bgp_policy_term_t *t, bgp_attr_t *a)
{
  bgp_large_community_t *lc;
  u64 *ec;
  u32 *c, i;

  if (t->delete_all_communities)
    vec_free (a->communities);
  vec_foreach (c, t->delete_communities)
    if ((i = vec_search (a->communities, *c)) != ~0)
      vec_delete (a->communities, 1, i);
  vec_foreach (ec, t->delete_ext_communities)
    if ((i = vec_search (a->ext_communities, *ec)) != ~0)
      vec_delete (a->ext_communities, 1, i);
  vec_foreach (lc, t->delete_large_communities)
    for (i = 0; i < vec_len (a->large_communities); i++)
      if (memcmp (lc, a->large_communities + i, sizeof (*lc)) == 0)
	{
	  vec_delete (a->large_communities, 1, i);
	  break;
	}
}

/* all but the next hop, which depends on the direction */
void
bgp_policy_term_apply (bgp_policy_term_t *t, bgp_attr_t *a, u32 local_as, u8 confed)
{
  bgp_large_community_t *lc;
  u64 *ec;
  u32 *c;

  if (t->has_local_pref)
    {
      a->has_local_pref = 1;
      a->local_pref = t->local_pref;
    }

  if (t->has_med)
    {
      a->has_med = 1;
      a->med = t->med;
    }

  /* to a peer in another member AS of the confederation in its segment */
  for (int i = 0; i < t->prepend; i++)
    if (confed)
      bgp_as_path_prepend_confed (&a->as_path, local_as);
    else
      bgp_as_path_prepend (&a->as_path, local_as);

  bgp_policy_term_delete (t, a);

  vec_foreach (c, t->add_communities)
    if (!bgp_attr_has_community (a, *c))
      vec_add1 (a->communities, *c);

  vec_foreach (ec, t->add_ext_communities)
    if (!bgp_attr_has_ext_community (a, *ec))
      vec_add1 (a->ext_communities, *ec);

  vec_foreach (lc, t->add_large_communities)
    if (!bgp_attr_has_large_community (a, lc))
      vec_add1 (a->large_communities, *lc);
}
