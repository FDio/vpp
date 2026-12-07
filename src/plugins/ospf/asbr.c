/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* AS boundary routers, the networks outside of OSPF which AS-external-LSAs
 * describe, RFC 2328 sections 3.6 and 12.4.4, and NSSA-LSAs in NSSAs, RFC
 * 3101. They are configured, or taken from the FIB, which is walked every
 * OSPF_EXTERNAL_INTERVAL seconds while a source is redistributed. */

#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "asbr",
};

typedef struct
{
  ospf_instance_t *inst;
  ospf_external_t *want;
  uword *seen;
} ospf_external_walk_t;

static_always_inline uword
ospf_external_key (ip4_address_t prefix, u8 plen)
{
  return (uword) prefix.as_u32 << 8 | plen;
}

static void
ospf_external_want (ospf_external_walk_t *w, ospf_external_t *e)
{
  uword key = ospf_external_key (e->prefix, e->plen);

  /* a configured network wins over a redistributed one */
  if (hash_get (w->seen, key))
    return;
  hash_set (w->seen, key, 1);
  vec_add1 (w->want, *e);
}

/* the networks of the interfaces OSPF runs on are in the router-LSAs */
static int
ospf_external_is_ospf_network (ospf_instance_t *inst, fib_node_index_t fei)
{
  ospf_if_t *oif = ospf_if_get_by_sw_if_index (fib_entry_get_resolving_interface (fei));

  return oif && oif->instance_index == inst - ospf_main.instances;
}

static fib_table_walk_rc_t
ospf_external_walk_fn (fib_node_index_t fei, void *arg)
{
  ospf_external_walk_t *w = arg;
  ospf_instance_t *inst = w->inst;
  const fib_prefix_t *pfx = fib_entry_get_prefix (fei);
  fib_entry_flag_t flags = fib_entry_get_flags (fei);
  ospf_redistribute_config_t *cfg = 0;
  ospf_external_t e;

  if (fib_entry_is_sourced (fei, FIB_SOURCE_INTERFACE))
    {
      if ((flags & FIB_ENTRY_FLAG_CONNECTED) && (flags & FIB_ENTRY_FLAG_LOCAL) == 0 &&
	  ospf_external_is_ospf_network (inst, fei) == 0)
	cfg = &inst->redistribute[OSPF_REDISTRIBUTE_CONNECTED];
    }
  else if (fib_entry_is_sourced (fei, FIB_SOURCE_API) || fib_entry_is_sourced (fei, FIB_SOURCE_CLI))
    cfg = &inst->redistribute[OSPF_REDISTRIBUTE_STATIC];

  if (cfg == 0 || cfg->enabled == 0)
    return FIB_TABLE_WALK_CONTINUE;

  e = (ospf_external_t) {
    .prefix = pfx->fp_addr.ip4,
    .plen = pfx->fp_len,
    .type2 = cfg->type2,
    .metric = cfg->metric,
    .tag = cfg->tag,
  };
  /* connected prefixes have the address of the interface */
  e.prefix.as_u32 &= ospf_plen_to_mask (e.plen);
  ospf_external_want (w, &e);
  return FIB_TABLE_WALK_CONTINUE;
}

/* the shorter masks first, appendix E */
static int
ospf_external_cmp (void *a, void *b)
{
  ospf_external_t *x = a, *y = b;
  u32 px = clib_net_to_host_u32 (x->prefix.as_u32), py = clib_net_to_host_u32 (y->prefix.as_u32);

  if (x->plen != y->plen)
    return x->plen < y->plen ? -1 : 1;
  return (px > py) - (px < py);
}

static int
ospf_instance_redistributes (ospf_instance_t *inst)
{
  for (int i = 0; i < OSPF_N_REDISTRIBUTE; i++)
    if (inst->redistribute[i].enabled)
      return 1;

  return 0;
}

static void
ospf_asbr_set (ospf_instance_t *inst, u8 is_asbr)
{
  u32 *ai;

  if (inst->is_asbr == is_asbr)
    return;

  inst->is_asbr = is_asbr;
  log_notice ("vrf %u: %s an AS boundary router", inst->table_id, is_asbr ? "now" : "no longer");

  /* the E bit of the router-LSAs */
  vec_foreach (ai, inst->area_indices)
    ospf_router_lsa_schedule (ospf_area_get (*ai));
}

/* originates the AS-external-LSAs of the networks in want, or the
 * NSSA-LSAs of the area if one is given, and flushes the other ones, returns
 * the time until one of them can go */
static f64
ospf_external_originate (ospf_instance_t *inst, u32 area_index, ospf_external_t *want)
{
  u32 instance_index = inst - ospf_main.instances, *flush = 0, *li, *lsa_indices;
  u8 type = area_index == ~0 ? OSPF_LSA_EXTERNAL : OSPF_LSA_NSSA;
  ospf_external_t *e;
  uword *ls_ids = 0;
  f64 wait = 0;

  vec_sort_with_function (want, ospf_external_cmp);

  vec_foreach (e, want)
    {
      u32 mask = ospf_plen_to_mask (e->plen);
      ip4_address_t ls_id = e->prefix;
      f64 t;

      /* appendix E, the network with the longer mask gets the host bits
       * set in its link state id */
      if (hash_get (ls_ids, ls_id.as_u32))
	ls_id.as_u32 |= ~mask;
      if (hash_get (ls_ids, ls_id.as_u32))
	continue;
      hash_set (ls_ids, ls_id.as_u32, 1);

      t = ospf_external_lsa_originate (instance_index, area_index, ls_id, mask, e);
      if (t > 0 && (wait == 0 || t < wait))
	wait = t;
    }

  if (area_index == ~0)
    lsa_indices = inst->lsa_indices;
  else
    lsa_indices = ospf_area_get (area_index)->lsa_indices;

  vec_foreach (li, lsa_indices)
    {
      ospf_lsa_t *lsa = ospf_lsa_get (*li);
      ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);

      if (lsa->is_self && h->type == type && ospf_lsa_is_maxage (lsa) == 0 &&
	  hash_get (ls_ids, h->ls_id.as_u32) == 0)
	vec_add1 (flush, *li);
    }

  vec_foreach (li, flush)
    ospf_lsa_flush (ospf_lsa_get (*li));

  vec_free (flush);
  hash_free (ls_ids);
  return wait;
}

/* RFC 3101 section 2.4, the networks of the router go into an NSSA it is
 * attached to, with the P bit and an address of the area as the forwarding
 * address, an NSSA border router describes them itself in AS-external-LSAs
 * and can add a default route, section 2.7 */
static ospf_external_t *
ospf_nssa_want (ospf_instance_t *inst, ospf_area_t *area, ospf_external_t *own, u32 n_own,
		ospf_external_t *want)
{
  ip4_address_t fa = {};
  ospf_external_t *e;
  int have_default = 0;
  u32 *ii;

  vec_reset_length (want);
  if (area->nssa == 0)
    return want;

  vec_foreach (ii, area->if_indices)
    {
      ospf_if_t *oif = ospf_if_get (*ii);

      if (oif->state != OSPF_ISM_DOWN)
	{
	  fa = oif->addr;
	  break;
	}
    }

  if (fa.as_u32 == 0)
    return want;

  for (u32 i = 0; i < n_own; i++)
    {
      vec_add2 (want, e, 1);
      *e = own[i];
      have_default |= e->plen == 0;
      if (inst->is_abr == 0)
	e->forwarding_address = fa;
    }

  if (inst->is_abr && area->nssa_default_originate && have_default == 0)
    vec_add1 (want, ((ospf_external_t) {
		      .type2 = 1,
		      .metric = area->default_cost,
		    }));

  return want;
}

/* originates the AS-external-LSAs and NSSA-LSAs of the networks which are
 * described now and flushes the others */
void
ospf_external_update (u32 instance_index)
{
  ospf_instance_t *inst = ospf_instance_get (instance_index);
  ospf_external_walk_t w = { .inst = inst };
  ospf_external_t *e, *nssa_want = 0;
  u32 n_own, *ai;
  f64 wait = 0, next, t;

  vec_foreach (e, inst->externals)
    ospf_external_want (&w, e);

  if (ospf_instance_redistributes (inst))
    fib_table_walk (inst->fib_index, FIB_PROTOCOL_IP4, ospf_external_walk_fn, &w);

  /* the translated NSSA-LSAs go only into AS-external-LSAs, after the
   * networks of the router */
  n_own = vec_len (w.want);
  vec_foreach (e, inst->nssa_translated)
    ospf_external_want (&w, e);

  ospf_asbr_set (inst, vec_len (w.want) > 0);

  vec_foreach (ai, inst->area_indices)
    {
      nssa_want = ospf_nssa_want (inst, ospf_area_get (*ai), w.want, n_own, nssa_want);
      t = ospf_external_originate (inst, *ai, nssa_want);
      if (t > 0 && (wait == 0 || t < wait))
	wait = t;
    }

  t = ospf_external_originate (inst, ~0, w.want);
  if (t > 0 && (wait == 0 || t < wait))
    wait = t;

  vec_free (nssa_want);
  vec_free (w.want);
  hash_free (w.seen);

  /* the FIB has no notification of the routes of a source, it is walked
   * again later */
  next = ospf_instance_redistributes (inst) ? OSPF_EXTERNAL_INTERVAL : 0;
  if (wait > 0 && (next == 0 || wait < next))
    next = wait;
  if (next > 0)
    ospf_timer_start (&inst->external_timer, OSPF_TIMER_INSTANCE_EXTERNAL, instance_index, next);
}

/* the configuration changed, the update comes soon, changes which come
 * together are handled once */
void
ospf_external_schedule (u32 instance_index)
{
  ospf_instance_t *inst = ospf_instance_get (instance_index);

  ospf_timer_stop (&inst->external_timer);
  ospf_timer_start (&inst->external_timer, OSPF_TIMER_INSTANCE_EXTERNAL, instance_index,
		    OSPF_SPF_DELAY);
}

void
ospf_asbr_instance_delete (ospf_instance_t *inst)
{
  ospf_timer_stop (&inst->external_timer);
  vec_free (inst->externals);
  vec_free (inst->nssa_translated);
}

clib_error_t *
ospf_external_add_del (u32 table_id, ospf_external_t *e, int is_add)
{
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  ospf_external_t *x;

  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  vec_foreach (x, inst->externals)
    if (x->prefix.as_u32 == e->prefix.as_u32 && x->plen == e->plen)
      break;

  if (is_add)
    {
      if (x == vec_end (inst->externals))
	vec_add2 (inst->externals, x, 1);
      *x = *e;
    }
  else if (x == vec_end (inst->externals))
    return clib_error_return (0, "no external network %U/%u", format_ip4_address, &e->prefix,
			      e->plen);
  else
    vec_del1 (inst->externals, x - inst->externals);

  ospf_external_schedule (inst - ospf_main.instances);
  return 0;
}

clib_error_t *
ospf_redistribute_set (u32 table_id, ospf_redistribute_t src, ospf_redistribute_config_t *cfg)
{
  ospf_instance_t *inst = ospf_instance_get_by_table_id (table_id);
  if (inst == 0)
    return clib_error_return (0, "ospf is not enabled in vrf %u", table_id);

  inst->redistribute[src] = *cfg;
  ospf_external_schedule (inst - ospf_main.instances);
  return 0;
}
