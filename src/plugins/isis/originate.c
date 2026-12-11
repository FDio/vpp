/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The own LSPs of each level, ISO 10589 section 7.3.7 and 7.3.8: the LSP
 * of the router, in as many fragments as its TLVs need, and the
 * pseudonode LSP of each LAN it is the DIS of. The reachability uses the
 * wide metrics of RFC 5305 and RFC 5308, IPv6 has its own topology with
 * the TLVs of RFC 5120 when multi-topology is on. */

#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "originate",
};

/* an entry of a TLV which can have many, MT TLVs start with the MT id */
typedef struct
{
  u8 type;
  u8 len;
  u16 mt;
  u8 data[24];
} isis_lsp_record_t;

typedef struct
{
  u8 **bodies;
  u8 *body;
  u32 max;
  /* the TLV entries are appended to, ~0 if none is open */
  u32 tlv_offset;
  u8 tlv_type;
  u16 tlv_mt;
} isis_lsp_packer_t;

static int
isis_tlv_has_mt (u8 type)
{
  return type == ISIS_TLV_MT_IS_REACH || type == ISIS_TLV_MT_IP4_REACH ||
	 type == ISIS_TLV_MT_IP6_REACH;
}

static void
isis_packer_fragment (isis_lsp_packer_t *p)
{
  vec_add1 (p->bodies, p->body);
  p->body = 0;
  p->tlv_offset = ~0;
}

/* a TLV which goes as a whole */
static void
isis_packer_tlv (isis_lsp_packer_t *p, u8 type, void *value, u32 len)
{
  if (vec_len (p->body) + sizeof (isis_tlv_t) + len > p->max)
    isis_packer_fragment (p);

  clib_memcpy (isis_tlv_add (&p->body, type, len), value, len);
  p->tlv_offset = ~0;
}

static void
isis_packer_record (isis_lsp_packer_t *p, isis_lsp_record_t *r)
{
  u32 hdr = isis_tlv_has_mt (r->type) ? 2 : 0;
  isis_tlv_t *t;
  u8 *v;

  if (p->tlv_offset != ~0 && p->tlv_type == r->type && p->tlv_mt == r->mt)
    {
      t = (isis_tlv_t *) (p->body + p->tlv_offset);
      if (t->len + r->len <= ISIS_TLV_MAX_LEN && vec_len (p->body) + r->len <= p->max)
	{
	  vec_add (p->body, r->data, r->len);
	  ((isis_tlv_t *) (p->body + p->tlv_offset))->len += r->len;
	  return;
	}
    }

  if (vec_len (p->body) + sizeof (isis_tlv_t) + hdr + r->len > p->max)
    isis_packer_fragment (p);

  p->tlv_offset = vec_len (p->body);
  p->tlv_type = r->type;
  p->tlv_mt = r->mt;
  v = isis_tlv_add (&p->body, r->type, hdr + r->len);
  if (hdr)
    *(u16u *) v = clib_host_to_net_u16 (r->mt);
  clib_memcpy (v + hdr, r->data, r->len);
}

static void
isis_record_is_reach (isis_lsp_record_t **records, u8 type, u16 mt, u8 *node_id, u32 metric)
{
  isis_lsp_record_t r = { .type = type, .mt = mt, .len = sizeof (isis_ext_is_reach_t) };
  isis_ext_is_reach_t *e = (isis_ext_is_reach_t *) r.data;

  clib_memcpy (e->node_id, node_id, ISIS_NODE_ID_LEN);
  isis_put_metric24 (e->metric, clib_min (metric, ISIS_MAX_LINK_METRIC - 1));
  vec_add1 (*records, r);
}

/* RFC 5305 section 4 and RFC 5308 section 2 */
static void
isis_record_prefix (isis_instance_t *inst, isis_lsp_record_t **records, isis_prefix_t *p,
		    u32 metric)
{
  u32 n = (p->plen + 7) / 8;
  isis_lsp_record_t r = { .len = 4 };

  *(u32u *) r.data = clib_host_to_net_u32 (clib_min (metric, ISIS_MAX_PATH_METRIC));

  if (p->is_ip6 == 0)
    {
      r.type = ISIS_TLV_EXT_IP4_REACH;
      r.data[r.len++] = p->plen;
      clib_memcpy (r.data + r.len, &p->addr.ip4, n);
    }
  else
    {
      r.type = ISIS_TLV_IP6_REACH;
      if (inst->multi_topology)
	{
	  r.type = ISIS_TLV_MT_IP6_REACH;
	  r.mt = ISIS_MT_IP6;
	}
      r.data[r.len++] = 0;
      r.data[r.len++] = p->plen;
      clib_memcpy (r.data + r.len, &p->addr.ip6, n);
    }

  r.len += n;
  vec_add1 (*records, r);
}

static int
isis_external_cmp (void *a, void *b)
{
  isis_external_t *x = a, *y = b;
  int c = memcmp (&x->prefix, &y->prefix, sizeof (x->prefix));

  if (c)
    return c;
  return (x->metric > y->metric) - (x->metric < y->metric);
}

/* the prefixes of the level, each once with its lowest metric */
static isis_external_t *
isis_lsp_prefixes (isis_instance_t *inst, u32 li)
{
  isis_external_t *v = 0, *e, *out = 0;

  for (u32 i = 0; i < vec_len (inst->if_indices); i++)
    {
      isis_if_t *iif = isis_if_get (inst->if_indices[i]);
      isis_prefix_t *p;

      if (iif->up == 0 || (isis_if_levels (iif) & (1 << li)) == 0)
	continue;

      vec_foreach (p, iif->prefixes)
	vec_add1 (v, ((isis_external_t) { .prefix = *p, .metric = iif->metric }));
    }

  vec_foreach (e, inst->redistributed)
    if (e->levels & (1 << li))
      vec_add1 (v, *e);

  /* RFC 1195 section 3.2, a level 1-2 router describes its level 1 routes
   * in level 2 */
  if (li == 1)
    vec_append (v, inst->l1_leaks);

  vec_sort_with_function (v, isis_external_cmp);
  vec_foreach (e, v)
    if (vec_len (out) == 0 || memcmp (&vec_end (out)[-1].prefix, &e->prefix, sizeof (e->prefix)))
      vec_add1 (out, *e);

  vec_free (v);
  return out;
}

static int
isis_record_cmp (void *a, void *b)
{
  isis_lsp_record_t *x = a, *y = b;

  if (x->type != y->type)
    return x->type - y->type;
  return x->mt - y->mt;
}

/* the TLVs of the LSP of the router, in fragments */
static u8 **
isis_lsp_bodies (isis_instance_t *inst, u32 li, u32 max)
{
  isis_lsp_packer_t p = { .max = max, .tlv_offset = ~0 };
  isis_lsp_record_t *records = 0, *r;
  isis_external_t *prefixes, *e;
  isis_area_addr_t *a;
  u8 v[ISIS_TLV_MAX_LEN], n = 0;
  ip6_address_t *ip6 = 0;
  ip4_address_t *ip4 = 0;

  vec_foreach (a, inst->areas)
    {
      v[n++] = a->len;
      clib_memcpy (v + n, a->addr, a->len);
      n += a->len;
    }
  isis_packer_tlv (&p, ISIS_TLV_AREA_ADDRS, v, n);

  /* RFC 5120 section 7.1, the attached and overload bits of the IPv6
   * topology are in its entry */
  if (inst->multi_topology)
    {
      u16 mt[2] = {
	clib_host_to_net_u16 (ISIS_MT_STANDARD),
	clib_host_to_net_u16 (ISIS_MT_IP6 | (inst->overload ? ISIS_MT_OVERLOAD : 0) |
			      (li == 0 && inst->attached_mt ? ISIS_MT_ATTACHED : 0)),
      };

      isis_packer_tlv (&p, ISIS_TLV_MT, mt, sizeof (mt));
    }

  v[0] = ISIS_NLPID_IP4;
  v[1] = ISIS_NLPID_IP6;
  isis_packer_tlv (&p, ISIS_TLV_PROTOCOLS, v, 2);

  if (vec_len (inst->hostname))
    isis_packer_tlv (&p, ISIS_TLV_HOSTNAME, inst->hostname, vec_len (inst->hostname));

  /* an address of each family the router is reached at */
  for (u32 i = 0; i < vec_len (inst->if_indices); i++)
    {
      isis_if_t *iif = isis_if_get (inst->if_indices[i]);

      if (iif->up == 0)
	continue;
      if (ip4 == 0 && vec_len (iif->ip4_addrs))
	ip4 = iif->ip4_addrs;
      if (ip6 == 0 && vec_len (iif->ip6_addrs))
	ip6 = iif->ip6_addrs;
    }

  if (ip4)
    isis_packer_tlv (&p, ISIS_TLV_IP4_ADDRS, ip4, sizeof (*ip4));
  if (ip6)
    isis_packer_tlv (&p, ISIS_TLV_IP6_ADDRS, ip6, sizeof (*ip6));

  /* the neighbors, the pseudonode of a LAN with a DIS */
  for (u32 i = 0; i < vec_len (inst->if_indices); i++)
    {
      isis_if_t *iif = isis_if_get (inst->if_indices[i]);

      if (isis_if_is_active (iif) == 0 || (isis_if_levels (iif) & (1 << li)) == 0)
	continue;

      if (isis_if_is_lan (iif))
	{
	  int adjacent = iif->is_dis[li];

	  if (isis_node_id_is_zero (iif->lan_id[li]))
	    continue;

	  for (u32 j = 0; j < vec_len (iif->adj_indices) && adjacent == 0; j++)
	    {
	      isis_adj_t *adj = isis_adj_get (iif->adj_indices[j]);

	      adjacent = isis_adj_is_advertised (adj) && (adj->levels & (1 << li)) &&
			 memcmp (adj->system_id, iif->lan_id[li], ISIS_SYSTEM_ID_LEN) == 0;
	    }

	  if (adjacent == 0)
	    continue;

	  isis_record_is_reach (&records, ISIS_TLV_EXT_IS_REACH, 0, iif->lan_id[li], iif->metric);
	  if (inst->multi_topology)
	    isis_record_is_reach (&records, ISIS_TLV_MT_IS_REACH, ISIS_MT_IP6, iif->lan_id[li],
				  iif->metric);
	  continue;
	}

      for (u32 j = 0; j < vec_len (iif->adj_indices); j++)
	{
	  isis_adj_t *adj = isis_adj_get (iif->adj_indices[j]);
	  u8 node_id[ISIS_NODE_ID_LEN] = {};

	  if (isis_adj_is_advertised (adj) == 0 || (adj->levels & (1 << li)) == 0)
	    continue;

	  clib_memcpy (node_id, adj->system_id, ISIS_SYSTEM_ID_LEN);
	  isis_record_is_reach (&records, ISIS_TLV_EXT_IS_REACH, 0, node_id, iif->metric);
	  if (inst->multi_topology && adj->mt_ip6)
	    isis_record_is_reach (&records, ISIS_TLV_MT_IS_REACH, ISIS_MT_IP6, node_id,
				  iif->metric);
	}
    }

  prefixes = isis_lsp_prefixes (inst, li);
  vec_foreach (e, prefixes)
    isis_record_prefix (inst, &records, &e->prefix, e->metric);
  vec_free (prefixes);

  /* the entries of a TLV type together */
  vec_sort_with_function (records, isis_record_cmp);
  vec_foreach (r, records)
    isis_packer_record (&p, r);
  vec_free (records);

  isis_packer_fragment (&p);
  return p.bodies;
}

/* section 7.3.8, the pseudonode lists the DIS and the routers it is
 * adjacent to on the LAN */
static u8 **
isis_pseudonode_bodies (isis_if_t *iif, u32 li, u32 max)
{
  isis_instance_t *inst = isis_if_instance (iif);
  isis_lsp_packer_t p = { .max = max, .tlv_offset = ~0 };
  isis_lsp_record_t *records = 0, *r;
  u8 node_id[ISIS_NODE_ID_LEN] = {};

  clib_memcpy (node_id, inst->system_id, ISIS_SYSTEM_ID_LEN);
  isis_record_is_reach (&records, ISIS_TLV_EXT_IS_REACH, 0, node_id, 0);

  for (u32 i = 0; i < vec_len (iif->adj_indices); i++)
    {
      isis_adj_t *adj = isis_adj_get (iif->adj_indices[i]);

      if (isis_adj_is_advertised (adj) == 0 || (adj->levels & (1 << li)) == 0)
	continue;

      clib_memcpy (node_id, adj->system_id, ISIS_SYSTEM_ID_LEN);
      isis_record_is_reach (&records, ISIS_TLV_EXT_IS_REACH, 0, node_id, 0);
    }

  vec_foreach (r, records)
    isis_packer_record (&p, r);
  vec_free (records);

  isis_packer_fragment (&p);
  return p.bodies;
}

static u8 *
isis_lsp_build (isis_instance_t *inst, u32 li, isis_lsp_id_t *id, u32 seq, u8 *body)
{
  isis_auth_t *auth = &inst->auth[li];
  u8 *pdu = isis_pdu_header (li ? ISIS_PDU_L2_LSP : ISIS_PDU_L1_LSP, sizeof (isis_lsp_header_t));
  isis_lsp_header_t *h = (isis_lsp_header_t *) pdu;

  h->lifetime = clib_host_to_net_u16 (inst->lsp_lifetime);
  h->lsp_id = *id;
  h->seq = clib_host_to_net_u32 (seq);
  h->flags.is_type = inst->levels == ISIS_LEVEL_1 ? ISIS_LEVEL_1 : ISIS_LEVEL_1_2;

  if (id->pseudonode == 0 && id->fragment == 0)
    {
      h->flags.overload = inst->overload;
      /* section 7.3.9, only the default metric bit of the attached bits */
      h->flags.att = li == 0 && inst->attached;
    }

  isis_auth_tlv_add (auth, &pdu);
  vec_append (pdu, body);
  isis_pdu_set_len (pdu);
  /* coverity[tainted_data] - the PDU is built here */
  isis_auth_sign (auth, pdu);
  /* coverity[tainted_data] - the PDU is built here */
  isis_lsp_checksum (pdu);
  return pdu;
}

/* the LSP goes out with the next sequence number */
static void
isis_lsp_originate_one (isis_instance_t *inst, u32 li, isis_lsp_id_t *id, u32 seq, u8 *body)
{
  isis_lsp_t *lsp;

  if (seq == ISIS_MAX_SEQ)
    {
      log_err ("vrf %u: the sequence number of %U ran out", inst->table_id, format_isis_lsp_id, id);
      vec_free (body);
      return;
    }

  lsp = isis_lsp_install (inst - isis_main.instances, li,
			  isis_lsp_build (inst, li, id, seq + 1, body), 1);
  vec_free (lsp->body);
  lsp->body = body;
  isis_lsp_flood (lsp, 0);
  log_debug ("vrf %u %U: %U seq 0x%x originated", inst->table_id, format_isis_levels, 1 << li,
	     format_isis_lsp_id, id, seq + 1);
}

/* the fragments of a node, an unchanged one keeps its sequence number, the
 * ones which are no longer needed are purged */
static void
isis_node_originate (isis_instance_t *inst, u32 li, u8 pseudonode, u8 **bodies)
{
  u32 n = clib_min (vec_len (bodies), ISIS_MAX_LSP_FRAGMENTS);
  isis_lsp_id_t id = { .pseudonode = pseudonode };

  clib_memcpy (id.system_id, inst->system_id, ISIS_SYSTEM_ID_LEN);

  for (u32 i = 0; i < ISIS_MAX_LSP_FRAGMENTS; i++)
    {
      isis_lsp_t *lsp;
      u32 seq = 0;

      id.fragment = i;
      lsp = isis_lsp_lookup (inst - isis_main.instances, li, &id);
      if (lsp)
	seq = clib_net_to_host_u32 (isis_lsp_hdr (lsp)->seq);

      if (i >= n)
	{
	  if (lsp && lsp->expired == 0)
	    isis_lsp_purge (lsp);
	  continue;
	}

      if (lsp && lsp->is_self && lsp->expired == 0 && vec_is_equal (lsp->body, bodies[i]))
	{
	  vec_free (bodies[i]);
	  continue;
	}

      isis_lsp_originate_one (inst, li, &id, seq, bodies[i]);
    }

  for (u32 i = n; i < vec_len (bodies); i++)
    vec_free (bodies[i]);
  vec_free (bodies);
}

void
isis_lsp_originate (u32 instance_index, u32 li)
{
  isis_instance_t *inst = isis_instance_get (instance_index);
  u32 max = inst->lsp_mtu - sizeof (isis_lsp_header_t) - isis_auth_tlv_len (&inst->auth[li]);
  uword *pseudonodes = 0;

  inst->lsp_gen_time[li] = vlib_time_now (vlib_get_main ());

  if ((inst->levels & (1 << li)) == 0)
    return;

  isis_node_originate (inst, li, 0, isis_lsp_bodies (inst, li, max));

  for (u32 i = 0; i < vec_len (inst->if_indices); i++)
    {
      isis_if_t *iif = isis_if_get (inst->if_indices[i]);

      if (isis_if_is_lan (iif) && isis_if_is_active (iif) && iif->is_dis[li])
	{
	  pseudonodes = clib_bitmap_set (pseudonodes, iif->circuit_id, 1);
	  isis_node_originate (inst, li, iif->circuit_id, isis_pseudonode_bodies (iif, li, max));
	}
    }

  /* the pseudonodes of the LANs the router is no longer DIS of */
  for (u32 i = 0; i < vec_len (inst->lsp_indices[li]); i++)
    {
      isis_lsp_t *lsp = isis_lsp_get (inst->lsp_indices[li][i]);
      isis_lsp_id_t *id = &isis_lsp_hdr (lsp)->lsp_id;

      if (lsp->is_self && lsp->expired == 0 && id->pseudonode &&
	  clib_bitmap_get (pseudonodes, id->pseudonode) == 0)
	isis_lsp_purge (lsp);
    }

  clib_bitmap_free (pseudonodes);
}

/* the LSPs of the level are originated again soon, changes which come
 * together are handled once */
void
isis_lsp_schedule (isis_instance_t *inst, u32 li)
{
  f64 now = vlib_time_now (vlib_get_main ());
  f64 wait = inst->lsp_gen_time[li] + ISIS_LSP_GEN_INTERVAL - now;

  if ((inst->levels & (1 << li)) == 0 || inst->lsp_timer[li] != ~0)
    return;

  isis_timer_start (&inst->lsp_timer[li], ISIS_TIMER_INSTANCE_LSP + li, inst - isis_main.instances,
		    clib_max (wait, ISIS_TIMER_TICK));
}

/* section 7.3.16.1, an own LSP with the next sequence number and the
 * same content */
void
isis_lsp_refresh (isis_lsp_t *lsp)
{
  isis_instance_t *inst = isis_instance_get (lsp->instance_index);
  isis_lsp_header_t *h = isis_lsp_hdr (lsp);
  isis_lsp_id_t id = h->lsp_id;

  if (lsp->body == 0)
    {
      isis_lsp_schedule (inst, lsp->level);
      return;
    }

  isis_lsp_originate_one (inst, lsp->level, &id, clib_net_to_host_u32 (h->seq),
			  vec_dup (lsp->body));
}

/* the authentication of the level changed, the own LSPs go out again with
 * the next sequence number, their content does not change */
void
isis_lsp_auth_changed (isis_instance_t *inst, u32 li)
{
  u32 *indices = vec_dup (inst->lsp_indices[li]);

  for (u32 i = 0; i < vec_len (indices); i++)
    {
      isis_lsp_t *lsp = isis_lsp_get (indices[i]);

      if (lsp->is_self && lsp->expired == 0)
	isis_lsp_refresh (lsp);
    }

  vec_free (indices);
}

/* section 7.3.16.1, a copy of an own LSP with a higher sequence number,
 * from before a restart, is overtaken */
void
isis_self_lsp_received (isis_instance_t *inst, u32 li, isis_lsp_header_t *h)
{
  isis_lsp_t *lsp = isis_lsp_lookup (inst - isis_main.instances, li, &h->lsp_id);
  u32 seq = clib_net_to_host_u32 (h->seq);

  /* coverity[dereference] - the caller has found the LSP */
  if (clib_net_to_host_u32 (isis_lsp_hdr (lsp)->seq) < seq)
    isis_lsp_hdr (lsp)->seq = h->seq;
  isis_lsp_refresh (lsp);
}
