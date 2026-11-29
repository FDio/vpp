/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#include <vnet/fib/fib_source.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry_track.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/dpo/drop_dpo.h>
#include <vnet/dpo/dpo.h>

#include <cnat/cnat_translation.h>
#include <cnat/cnat_maglev.h>
#include <cnat/cnat_session.h>
#include <cnat/cnat_client.h>

cnat_translation_t *cnat_translation_pool;
clib_bihash_8_8_t cnat_translation_db;
cnat_ep_trk_t *cnat_ep_trk_pool;
addr_resolution_t *tr_resolutions;
cnat_if_addr_add_cb_t *cnat_if_addr_add_cbs;

static fib_node_type_t cnat_translation_fib_node_type;

vlib_combined_counter_main_t cnat_translation_counters = {
  .name = "cnat-translation",
  .stat_segment_name = "/net/cnat-translation",
};

vlib_combined_counter_main_t cnat_translation_tx_counters = {
  .name = "cnat-translation-tx",
  .stat_segment_name = "/net/cnat-translation-tx",
};

vlib_simple_counter_main_t cnat_translation_sessions_created = {
  .name = "cnat-translation-sessions-created",
  .stat_segment_name = "/net/cnat-translation-sessions-created",
};

vlib_simple_counter_main_t cnat_translation_sessions_freed = {
  .name = "cnat-translation-sessions-freed",
  .stat_segment_name = "/net/cnat-translation-sessions-freed",
};

vlib_simple_counter_main_t cnat_translation_drops_no_backends = {
  .name = "cnat-translation-drops-no-backends",
  .stat_segment_name = "/net/cnat-translation-drops-no-backends",
};

vlib_simple_counter_main_t cnat_translation_drops_port_exhausted = {
  .name = "cnat-translation-drops-port-exhausted",
  .stat_segment_name = "/net/cnat-translation-drops-port-exhausted",
};

vlib_simple_counter_main_t cnat_translation_drops_session_oom = {
  .name = "cnat-translation-drops-session-oom",
  .stat_segment_name = "/net/cnat-translation-drops-session-oom",
};

vlib_combined_counter_main_t cnat_backend_rx_counters = {
  .name = "cnat-backend-rx",
  .stat_segment_name = "/net/cnat-backend-rx",
};

vlib_combined_counter_main_t cnat_backend_tx_counters = {
  .name = "cnat-backend-tx",
  .stat_segment_name = "/net/cnat-backend-tx",
};

vlib_simple_counter_main_t cnat_backend_sessions_created = {
  .name = "cnat-backend-sessions-created",
  .stat_segment_name = "/net/cnat-backend-sessions-created",
};

vlib_simple_counter_main_t cnat_backend_sessions_freed = {
  .name = "cnat-backend-sessions-freed",
  .stat_segment_name = "/net/cnat-backend-sessions-freed",
};

u32 *cnat_translation_gen_vec;
u32 *cnat_ep_trk_gen_vec;

static void
cnat_validate_zero_translation_counters (index_t cti)
{
  vec_validate (cnat_translation_gen_vec, cti);
  vlib_validate_combined_counter (&cnat_translation_counters, cti);
  vlib_zero_combined_counter (&cnat_translation_counters, cti);
  vlib_validate_combined_counter (&cnat_translation_tx_counters, cti);
  vlib_zero_combined_counter (&cnat_translation_tx_counters, cti);
  vlib_validate_simple_counter (&cnat_translation_sessions_created, cti);
  vlib_zero_simple_counter (&cnat_translation_sessions_created, cti);
  vlib_validate_simple_counter (&cnat_translation_sessions_freed, cti);
  vlib_zero_simple_counter (&cnat_translation_sessions_freed, cti);
  vlib_validate_simple_counter (&cnat_translation_drops_no_backends, cti);
  vlib_zero_simple_counter (&cnat_translation_drops_no_backends, cti);
  vlib_validate_simple_counter (&cnat_translation_drops_port_exhausted, cti);
  vlib_zero_simple_counter (&cnat_translation_drops_port_exhausted, cti);
  vlib_validate_simple_counter (&cnat_translation_drops_session_oom, cti);
  vlib_zero_simple_counter (&cnat_translation_drops_session_oom, cti);
}

static void
cnat_validate_zero_backend_counters (index_t trk_i)
{
  vec_validate (cnat_ep_trk_gen_vec, trk_i);
  vlib_validate_combined_counter (&cnat_backend_rx_counters, trk_i);
  vlib_zero_combined_counter (&cnat_backend_rx_counters, trk_i);
  vlib_validate_combined_counter (&cnat_backend_tx_counters, trk_i);
  vlib_zero_combined_counter (&cnat_backend_tx_counters, trk_i);
  vlib_validate_simple_counter (&cnat_backend_sessions_created, trk_i);
  vlib_zero_simple_counter (&cnat_backend_sessions_created, trk_i);
  vlib_validate_simple_counter (&cnat_backend_sessions_freed, trk_i);
  vlib_zero_simple_counter (&cnat_backend_sessions_freed, trk_i);
}

void
cnat_translation_watch_addr (index_t cti, u64 opaque, cnat_endpoint_t * ep,
			     cnat_addr_resol_type_t type)
{
  addr_resolution_t *ar;

  if (INDEX_INVALID == ep->ce_sw_if_index)
    return;

  pool_get (tr_resolutions, ar);
  ar->af = ep->ce_ip.version;
  ar->sw_if_index = ep->ce_sw_if_index;
  ar->type = type;
  ar->opaque = opaque;
  ar->cti = cti;
}

static void
cnat_resolve_ep_tuple (cnat_endpoint_tuple_t * path)
{
  cnat_resolve_ep (&path->src_ep);
  cnat_resolve_ep (&path->dst_ep);
}

void
cnat_translation_unwatch_addr (u32 cti, cnat_addr_resol_type_t type)
{
  /* Delete tr resolution entries matching translation index */
  addr_resolution_t *ar;
  index_t *indexes = 0, *ari;
  pool_foreach (ar, tr_resolutions)
    {
      if ((cti == INDEX_INVALID || ar->cti == cti) &&
	  (ar->type == type || CNAT_RESOLV_ADDR_ANY == type))
	vec_add1 (indexes, ar - tr_resolutions);
    }
  vec_foreach (ari, indexes) pool_put_index (tr_resolutions, *ari);

  vec_free (indexes);
}

static void
cnat_tracker_unlock_fibs (cnat_ep_trk_t *trk)
{
  fib_protocol_t fproto =
    ip_address_family_to_fib_proto (ip_addr_version (&trk->ct_ep[VLIB_TX].ce_ip));
  if (trk->ct_fib_locked)
    {
      fib_table_unlock (trk->ct_fib_idx, fproto, cnat_fib_source);
      trk->ct_fib_locked = 0;
    }
  if (trk->ct_src_fib_locked)
    {
      fib_table_unlock (trk->ct_ep[VLIB_RX].ce_fib_idx, fproto, cnat_fib_source);
      trk->ct_src_fib_locked = 0;
    }
}

static void
cnat_tracker_lock_fibs (cnat_ep_trk_t *trk, fib_protocol_t fproto)
{
  if (!trk->ct_fib_locked)
    {
      fib_table_lock (trk->ct_fib_idx, fproto, cnat_fib_source);
      trk->ct_fib_locked = 1;
    }
  if (!trk->ct_src_fib_locked && trk->ct_ep[VLIB_RX].ce_fib_idx != INDEX_INVALID &&
      trk->ct_ep[VLIB_RX].ce_fib_idx != trk->ct_fib_idx)
    {
      fib_table_lock (trk->ct_ep[VLIB_RX].ce_fib_idx, fproto, cnat_fib_source);
      trk->ct_src_fib_locked = 1;
    }
}

static void
cnat_tracker_release (cnat_ep_trk_t * trk)
{
  /* We only track fully resolved endpoints */
  if (!(trk->ct_flags & CNAT_TRK_ACTIVE))
    return;
  if (INDEX_INVALID != trk->ct_src_cci)
    {
      cnat_client_translation_deleted (trk->ct_src_cci, trk->ct_ret_fib_idx);
      trk->ct_src_cci = INDEX_INVALID;
    }
  dpo_reset (&trk->ct_dpo); // undo fib_entry_contribute_forwarding
  fib_entry_untrack (trk->ct_fei, trk->ct_sibling);
  trk->ct_flags &= ~CNAT_TRK_ACTIVE;
}

static void
cnat_tracker_track (index_t cti, cnat_ep_trk_t * trk)
{
  fib_prefix_t pfx;

  if (trk->ct_flags & CNAT_TRK_ACTIVE)
    cnat_tracker_release (trk);

  /* We only track fully resolved endpoints */
  if (trk->ct_ep[VLIB_TX].ce_flags & CNAT_EP_FLAG_RESOLVED &&
      trk->ct_ep[VLIB_RX].ce_flags & CNAT_EP_FLAG_RESOLVED)
    trk->ct_flags |= CNAT_TRK_ACTIVE;
  else
    {
      trk->ct_flags &= ~CNAT_TRK_ACTIVE;
      return;
    }

  ip_address_to_fib_prefix (&trk->ct_ep[VLIB_TX].ce_ip, &pfx);
  trk->ct_fei =
    fib_entry_track (trk->ct_fib_idx, &pfx, cnat_translation_fib_node_type, cti, &trk->ct_sibling);

  fib_entry_contribute_forwarding (trk->ct_fei,
				   fib_forw_chain_type_from_fib_proto
				   (pfx.fp_proto), &trk->ct_dpo);

  if (!ip_address_is_zero (&trk->ct_ep[VLIB_RX].ce_ip))
    {
      u8 tr_flags = cnat_translation_get (cti)->flags;
      u32 ret_fib_idx = (trk->ct_ep[VLIB_RX].ce_fib_idx != INDEX_INVALID) ?
			  trk->ct_ep[VLIB_RX].ce_fib_idx :
			  trk->ct_fib_idx;
      trk->ct_ret_fib_idx = ret_fib_idx;
      trk->ct_src_cci = cnat_client_add (&trk->ct_ep[VLIB_RX].ce_ip, ret_fib_idx,
					 tr_flags & CNAT_TR_FLAG_NO_CLIENT);
      cnat_client_translation_added (trk->ct_src_cci);
    }
}

u8 *
format_cnat_lb_type (u8 *s, va_list *args)
{
  cnat_lb_type_t lb_type = va_arg (*args, int);
  if (CNAT_LB_DEFAULT == lb_type)
    s = format (s, "default");
  else if (CNAT_LB_MAGLEV == lb_type)
    s = format (s, "maglev");
  else
    s = format (s, "unknown");
  return (s);
}

uword
unformat_cnat_lb_type (unformat_input_t *input, va_list *args)
{
  cnat_lb_type_t *a = va_arg (*args, cnat_lb_type_t *);
  if (unformat (input, "default"))
    *a = CNAT_LB_DEFAULT;
  else if (unformat (input, "maglev"))
    *a = CNAT_LB_MAGLEV;
  else
    return 0;
  return 1;
}

/**
 * Add a translation to the bihash
 *
 * @param cci the ID of the parent client (invalid if vip not resolved)
 * @param vip the translation endpoint
 * @param proto the translation proto
 * @param cti the translation index to be used as value
 */
static void
cnat_add_translation_to_db (index_t cci, cnat_endpoint_t * vip,
			    ip_protocol_t proto, index_t cti)
{
  clib_bihash_kv_8_8_t bkey;
  u64 key;
  if (INDEX_INVALID == cci)
    {
      key = proto << 8 | 0x80 | vip->ce_ip.version;
      key = key << 16 | vip->ce_port;
      key = key << 32 | (u32) vip->ce_sw_if_index;
    }
  else
    {
      key = proto << 8;
      key = key << 16 | vip->ce_port;
      key = key << 32 | (u32) cci;
    }

  bkey.key = key;
  bkey.value = cti;

  clib_bihash_add_del_8_8 (&cnat_translation_db, &bkey, 1);
}

/**
 * Remove a translation from the bihash
 *
 * @param cci the ID of the parent client
 * @param vip the translation endpoint
 * @param proto the translation proto
 */
static void
cnat_remove_translation_from_db (index_t cci, cnat_endpoint_t * vip,
				 ip_protocol_t proto)
{
  clib_bihash_kv_8_8_t bkey;
  u64 key;
  if (INDEX_INVALID == cci)
    {
      key = proto << 8 | 0x80 | vip->ce_ip.version;
      key = key << 16 | vip->ce_port;
      key = key << 32 | (u32) vip->ce_sw_if_index;
    }
  else
    {
      key = proto << 8;
      key = key << 16 | vip->ce_port;
      key = key << 32 | (u32) cci;
    }

  bkey.key = key;

  clib_bihash_add_del_8_8 (&cnat_translation_db, &bkey, 0);
}

static u32
cnat_tr_u32_gcd (u32 a, u32 b)
{
  while (b)
    {
      u32 t = a % b;
      a = b;
      b = t;
    }
  return a;
}

static void
cnat_translation_stack (cnat_translation_t * ct)
{
  fib_protocol_t fproto;
  cnat_ep_trk_t *trk;
  index_t *trk_index;
  dpo_proto_t dproto;
  u32 ep_idx = 0;
  index_t lbi;

  fproto = ip_address_family_to_fib_proto (ct->ct_vip.ce_ip.version);
  dproto = fib_proto_to_dpo (fproto);

  vec_reset_length (ct->ct_active_paths_indexes);
  if (CNAT_LB_DEFAULT == ct->lb_type)
    {
      u32 g = 0, sum_w = 0;
      vec_foreach (trk_index, ct->ct_paths_indexes)
	{
	  trk = &cnat_ep_trk_pool[*trk_index];
	  if ((trk->ct_flags & CNAT_TRK_ACTIVE) && !(trk->ct_flags & CNAT_TRK_FLAG_DRAIN))
	    {
	      u32 w = trk->ct_weight ? trk->ct_weight : 1;
	      g = g ? cnat_tr_u32_gcd (g, w) : w;
	    }
	}
      if (g > 0)
	{
	  vec_foreach (trk_index, ct->ct_paths_indexes)
	    {
	      trk = &cnat_ep_trk_pool[*trk_index];
	      if ((trk->ct_flags & CNAT_TRK_ACTIVE) && !(trk->ct_flags & CNAT_TRK_FLAG_DRAIN))
		sum_w += (trk->ct_weight ? trk->ct_weight : 1) / g;
	    }
	  vec_foreach (trk_index, ct->ct_paths_indexes)
	    {
	      trk = &cnat_ep_trk_pool[*trk_index];
	      if ((trk->ct_flags & CNAT_TRK_ACTIVE) && !(trk->ct_flags & CNAT_TRK_FLAG_DRAIN))
		{
		  u32 w_norm = (trk->ct_weight ? trk->ct_weight : 1) / g;
		  u32 slots = (sum_w > 1024) ? clib_max (1u, (w_norm * 1024u) / sum_w) : w_norm;
		  for (u32 w = 0; w < slots; w++)
		    vec_add1 (ct->ct_active_paths_indexes, *trk_index);
		}
	    }
	}
    }
  else
    {
      vec_foreach (trk_index, ct->ct_paths_indexes)
	{
	  trk = &cnat_ep_trk_pool[*trk_index];
	  if ((trk->ct_flags & CNAT_TRK_ACTIVE) && !(trk->ct_flags & CNAT_TRK_FLAG_DRAIN))
	    vec_add1 (ct->ct_active_paths_indexes, *trk_index);
	}
    }
  flow_hash_config_t fhc = IP_FLOW_HASH_DEFAULT;
  if (ct->fhc != 0)
    fhc = ct->fhc;
  lbi = load_balance_create (vec_len (ct->ct_active_paths_indexes), fib_proto_to_dpo (fproto), fhc);

  ep_idx = 0;
  vec_foreach (trk_index, ct->ct_active_paths_indexes)
    {
      trk = &cnat_ep_trk_pool[*trk_index];
      load_balance_set_bucket (lbi, ep_idx++, &trk->ct_dpo);
    }

  if (ep_idx > 0 && CNAT_LB_MAGLEV == ct->lb_type)
    cnat_translation_init_maglev (ct);
  else
    vec_free (ct->lb_maglev);

  dpo_set (&ct->ct_lb, DPO_LOAD_BALANCE, dproto, lbi);
  dpo_stack (cnat_client_dpo, dproto, &ct->ct_lb, &ct->ct_lb);
  ct->flags |= CNAT_TR_FLAG_STACKED;
}

int
cnat_translation_delete (u32 id, u32 fib_index)
{
  cnat_translation_t *ct;
  cnat_ep_trk_t *trk;
  index_t *trk_index;

  if (pool_is_free_index (cnat_translation_pool, id))
    return (VNET_API_ERROR_NO_SUCH_ENTRY);

  ct = pool_elt_at_index (cnat_translation_pool, id);

  if (id < vec_len (cnat_translation_gen_vec))
    cnat_translation_gen_vec[id]++;

  dpo_reset (&ct->ct_lb);

  vec_foreach (trk_index, ct->ct_paths_indexes)
    {
      trk = &cnat_ep_trk_pool[*trk_index];

      if (*trk_index < vec_len (cnat_ep_trk_gen_vec))
	cnat_ep_trk_gen_vec[*trk_index]++;
      cnat_tracker_release (trk);
      cnat_tracker_unlock_fibs (trk);
      trk->ct_flags |= CNAT_TRK_MARKED_FOR_DELETE;
      cnat_ep_trk_delete_notify (trk_index);
    }

  vec_free (ct->ct_paths_indexes);
  vec_free (ct->ct_active_paths_indexes);
  vec_free (ct->lb_maglev);

  u32 vip_fib_index = (fib_index == (u32) ~0) ? ct->ct_vip.ce_fib_idx : fib_index;
  if (ct->ct_in_db)
    {
      cnat_remove_translation_from_db (ct->ct_cci, &ct->ct_vip, ct->ct_proto);
      ct->ct_in_db = 0;
    }
  cnat_client_translation_deleted (ct->ct_cci, vip_fib_index);
  if (ct->ct_vip_fib_locked)
    {
      fib_protocol_t vip_fproto =
	ip_address_family_to_fib_proto (ip_addr_version (&ct->ct_vip.ce_ip));
      fib_table_unlock (ct->ct_vip.ce_fib_idx, vip_fproto, cnat_fib_source);
      ct->ct_vip_fib_locked = 0;
    }
  cnat_translation_unwatch_addr (id, CNAT_RESOLV_ADDR_ANY);
  pool_put (cnat_translation_pool, ct);

  return (0);
}

u32
cnat_translation_update (cnat_endpoint_t *vip, ip_protocol_t proto,
			 cnat_endpoint_tuple_t *paths, u8 flags,
			 cnat_lb_type_t lb_type, flow_hash_config_t fhc)
{
  const dpo_id_t tmp = DPO_INVALID;
  cnat_endpoint_tuple_t *path;
  const cnat_client_t *cc;
  cnat_translation_t *ct;
  index_t *trk_index;
  index_t cci;

  cnat_lazy_init ();
  if (cnat_resolve_ep (vip))
    {
      /* vip only contains a sw_if_index for now */
      ct = cnat_find_translation (vip->ce_sw_if_index, vip->ce_port, proto);
      cci = INDEX_INVALID;
    }
  else
    {
      /* do we know of this ep's vip in its target VRF */
      cci = cnat_client_add (&vip->ce_ip, vip->ce_fib_idx, flags);
      cc = cnat_client_get (cci);

      ct = cnat_find_translation (cc->parent_cci, vip->ce_port, proto);
    }

  if (NULL == ct)
    {
      fib_protocol_t vip_fproto = ip_address_family_to_fib_proto (ip_addr_version (&vip->ce_ip));
      pool_get_zero (cnat_translation_pool, ct);

      clib_memcpy (&ct->ct_vip, vip, sizeof (*vip));
      ct->ct_proto = proto;
      ct->ct_cci = cci;
      ct->ct_index = ct - cnat_translation_pool;
      fib_table_lock (ct->ct_vip.ce_fib_idx, vip_fproto, cnat_fib_source);
      ct->ct_vip_fib_locked = 1;

      cnat_add_translation_to_db (cci, vip, proto, ct->ct_index);
      ct->ct_in_db = 1;
      cnat_client_translation_added (cci);

      cnat_validate_zero_translation_counters (ct->ct_index);
    }
  else
    {
      if (ct->lb_type == CNAT_LB_MAGLEV && lb_type != CNAT_LB_MAGLEV)
	vec_free (ct->lb_maglev);
      if (ct->ct_vip.ce_sw_if_index == vip->ce_sw_if_index &&
	  ct->ct_vip.ce_fib_idx == vip->ce_fib_idx)
	ct->ct_vip.ce_flags =
	  (ct->ct_vip.ce_flags & ~CNAT_EP_FLAG_IF_FIB) | (vip->ce_flags & CNAT_EP_FLAG_IF_FIB);
    }
  if (ct->ct_cci != INDEX_INVALID)
    {
      /* Preserve immutable FIB client mode bits across updates so dump stays truthful */
      flags = (flags & ~(CNAT_TR_FLAG_EXCLUSIVE | CNAT_TR_FLAG_NO_CLIENT)) |
	      (ct->flags & (CNAT_TR_FLAG_EXCLUSIVE | CNAT_TR_FLAG_NO_CLIENT));
    }
  ct->lb_type = lb_type;
  ct->fhc = fhc;
  ct->flags = flags;

  cnat_translation_unwatch_addr (ct->ct_index, CNAT_RESOLV_ADDR_ANY);
  cnat_translation_watch_addr (ct->ct_index, 0, vip, CNAT_RESOLV_ADDR_TRANSLATION);

  /* Resolve sw_if_index-backed endpoints BEFORE matching existing trackers
   * so updates with SrcEP={SwIfIndex: loop<VNI>} reuse trackers cleanly. */
  u32 n_paths = vec_len (paths);
  for (u32 i = 0; i < n_paths; i++)
    {
      cnat_resolve_ep_tuple (&paths[i]);
      if (0 == paths[i].weight)
	paths[i].weight = 1;
    }

  /* Pre-allocate new_paths_indexes indexed by position in paths,
   * initialized to INDEX_INVALID. The first loop below fills in the
   * trk_index for each existing path that still appears in paths. */
  index_t *new_paths_indexes = NULL;
  if (n_paths)
    vec_validate_init_empty (new_paths_indexes, n_paths - 1, INDEX_INVALID);

  vec_foreach (trk_index, ct->ct_paths_indexes)
    {
      cnat_ep_trk_t *trk = &cnat_ep_trk_pool[*trk_index];
      int found_at = -1;
      for (u32 i = 0; i < n_paths; i++)
	{
	  if (new_paths_indexes[i] != INDEX_INVALID)
	    continue;
	  if (!cnat_endpoint_cmp (&trk->ct_ep[VLIB_TX], &paths[i].dst_ep) &&
	      !cnat_endpoint_cmp (&trk->ct_ep[VLIB_RX], &paths[i].src_ep))
	    {
	      found_at = (int) i;
	      break;
	    }
	}
      if (found_at < 0)
	{
	  /* removed backend: release tracker and mark for deferred deletion */
	  if (*trk_index < vec_len (cnat_ep_trk_gen_vec))
	    cnat_ep_trk_gen_vec[*trk_index]++;
	  cnat_tracker_release (trk);
	  cnat_tracker_unlock_fibs (trk);
	  trk->ct_flags |= CNAT_TRK_MARKED_FOR_DELETE;
	  cnat_ep_trk_delete_notify (trk_index);
	}
      else
	/* unchanged backend: record at its position in paths */
	new_paths_indexes[found_at] = *trk_index;
    }

  vec_free (ct->ct_paths_indexes);
  ct->flags &= ~CNAT_TR_FLAG_STACKED;

  /* Build ct_paths_indexes in input order; allocate new trackers where needed */
  for (u32 i = 0; i < n_paths; i++)
    {
      path = &paths[i];
      cnat_translation_watch_addr (ct->ct_index, (u64) i << 32 | VLIB_RX, &path->src_ep,
				   CNAT_RESOLV_ADDR_BACKEND);
      cnat_translation_watch_addr (ct->ct_index, (u64) i << 32 | VLIB_TX, &path->dst_ep,
				   CNAT_RESOLV_ADDR_BACKEND);

      if (new_paths_indexes[i] != INDEX_INVALID)
	{
	  /* unchanged backend: update mutable flags (e.g. DRAIN) and weight */
	  cnat_ep_trk_t *trk = &cnat_ep_trk_pool[new_paths_indexes[i]];
	  u8 active_bit = trk->ct_flags & CNAT_TRK_ACTIVE;
	  trk->ct_flags = (path->ep_flags & (CNAT_TRK_FLAG_NO_NAT | CNAT_TRK_FLAG_DRAIN |
					     CNAT_TRK_FLAG_TEST_DISABLED)) |
			  active_bit;
	  trk->ct_weight = path->weight;
	  vec_add1 (ct->ct_paths_indexes, new_paths_indexes[i]);
	  continue;
	}

      /* new backend: allocate and lock referenced FIBs across the tracker's full lifetime */
      fib_protocol_t trk_fproto =
	ip_address_family_to_fib_proto (ip_addr_version (&path->dst_ep.ce_ip));
      cnat_ep_trk_t *trk;
      pool_get_zero (cnat_ep_trk_pool, trk);
      index_t trk_i = trk - cnat_ep_trk_pool;
      cnat_validate_zero_backend_counters (trk_i);
      clib_memcpy (&trk->ct_ep[VLIB_TX], &path->dst_ep, sizeof (trk->ct_ep[VLIB_TX]));
      clib_memcpy (&trk->ct_ep[VLIB_RX], &path->src_ep, sizeof (trk->ct_ep[VLIB_RX]));
      trk->ct_flags =
	path->ep_flags & (CNAT_TRK_FLAG_NO_NAT | CNAT_TRK_FLAG_DRAIN | CNAT_TRK_FLAG_TEST_DISABLED);
      trk->ct_weight = path->weight;
      trk->ct_fib_idx = path->dst_ep.ce_fib_idx;
      trk->ct_ret_fib_idx = ~0;
      trk->ct_src_cci = INDEX_INVALID;
      trk->ct_dpo = tmp;
      cnat_tracker_lock_fibs (trk, trk_fproto);

      vec_add1 (ct->ct_paths_indexes, trk - cnat_ep_trk_pool);
      cnat_tracker_track (ct->ct_index, trk);
    }
  vec_free (new_paths_indexes);
  cnat_translation_stack (ct);

  return (ct->ct_index);
}

void
cnat_translation_walk (cnat_translation_walk_cb_t cb, void *ctx)
{
  u32 api;

  pool_foreach_index (api, cnat_translation_pool)
   {
    if (!cb(api, ctx))
      break;
  }
}

static u8 *
format_cnat_ep_trk (u8 * s, va_list * args)
{
  cnat_ep_trk_t *ck = va_arg (*args, cnat_ep_trk_t *);
  u32 indent = va_arg (*args, u32);

  s = format (s, "%U->%U", format_cnat_endpoint, &ck->ct_ep[VLIB_RX],
	      format_cnat_endpoint, &ck->ct_ep[VLIB_TX]);
  if (ck->ct_weight > 1)
    s = format (s, " weight:%u", ck->ct_weight);
  if (ck->ct_flags & CNAT_TRK_FLAG_DRAIN)
    s = format (s, " [drain]");
  s = format (s, "\n%Ufib-entry:%d", format_white_space, indent, ck->ct_fei);
  s = format (s, "\n%U%U",
	      format_white_space, indent, format_dpo_id, &ck->ct_dpo, 6);

  return (s);
}

u8 *
format_cnat_translation (u8 * s, va_list * args)
{
  cnat_translation_t *ct = va_arg (*args, cnat_translation_t *);
  cnat_main_t *cm = &cnat_main;
  cnat_ep_trk_t *ck;
  index_t *ck_index;

  s = format (s, "[%d] ", ct->ct_index);
  s = format (s, "%U %U ", format_cnat_endpoint, &ct->ct_vip,
	      format_ip_protocol, ct->ct_proto);
  s = format (s, "lb:%U ", format_cnat_lb_type, ct->lb_type);

  if ((ct->fhc == 0) || (ct->fhc == IP_FLOW_HASH_DEFAULT))
    s = format (s, "fhc:0x%x(default)", IP_FLOW_HASH_DEFAULT);
  else
    s = format (s, "fhc:0x%x", ct->fhc);

  vec_foreach (ck_index, ct->ct_paths_indexes)
    {
    ck = &cnat_ep_trk_pool[*ck_index];
    s = format (s, "\n%U", format_cnat_ep_trk, ck, 2);
    }

  /* If printing a trace, the LB object might be deleted */
  if (!pool_is_free_index (load_balance_pool, ct->ct_lb.dpoi_index))
    {
      s = format (s, "\n via:");
      s = format (s, "\n%U%U",
		  format_white_space, 2, format_dpo_id, &ct->ct_lb, 2);
    }

  u32 bid = 0;
  if (CNAT_LB_MAGLEV == ct->lb_type)
    {
      s = format (s, "\nmaglev backends map");
      uword *bitmap = NULL;
      clib_bitmap_alloc (bitmap, cm->maglev_len);
      vec_foreach (ck_index, ct->ct_active_paths_indexes)
	{
	  clib_bitmap_zero (bitmap);
	  for (u32 i = 0; i < vec_len (ct->lb_maglev); i++)
	    if (ct->lb_maglev[i] == bid)
	      clib_bitmap_set (bitmap, i, 1);
	  s = format (s, "\n  backend#%d: %U", bid, format_bitmap_hex, bitmap);

	  bid++;
	}
      clib_bitmap_free (bitmap);
    }

  return (s);
}

static clib_error_t *
cnat_translation_show (vlib_main_t * vm,
		       unformat_input_t * input, vlib_cli_command_t * cmd)
{
  index_t cti;
  cnat_translation_t *ct;

  cti = INDEX_INVALID;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%d", &cti))
	;
      else
	return (clib_error_return (0, "unknown input '%U'",
				   format_unformat_error, input));
    }

  if (INDEX_INVALID == cti)
    {
      pool_foreach_index (cti, cnat_translation_pool)
       {
	ct = pool_elt_at_index (cnat_translation_pool, cti);
        vlib_cli_output(vm, "%U", format_cnat_translation, ct);
      }
    }
  else
    {
      vlib_cli_output (vm, "Invalid policy ID:%d", cti);
    }

  return (NULL);
}

int
cnat_translation_purge (void)
{
  /* purge all the translations */
  index_t tri, *trp, *trs = NULL;

  pool_foreach_index (tri, cnat_translation_pool)
   {
    vec_add1(trs, tri);
  }

  vec_foreach (trp, trs)
    cnat_translation_delete (*trp, (u32) ~0);

  ASSERT (0 == pool_elts (cnat_translation_pool));

  vec_free (trs);

  return (0);
}

VLIB_CLI_COMMAND (cnat_translation_show_cmd_node, static) = {
  .path = "show cnat translation",
  .function = cnat_translation_show,
  .short_help = "show cnat translation <VIP>",
  .is_mp_safe = 1,
};

static fib_node_t *
cnat_translation_get_node (fib_node_index_t index)
{
  cnat_translation_t *ct = cnat_translation_get (index);
  return (&(ct->ct_node));
}

static void
cnat_translation_last_lock_gone (fib_node_t * node)
{
 /**/}

/*
 * A back walk has reached this ABF policy
 */
static fib_node_back_walk_rc_t
cnat_translation_back_walk_notify (fib_node_t * node,
				   fib_node_back_walk_ctx_t * ctx)
{
  /* Each tracked backend contributes forwarding via trk->ct_dpo (fe_lb),
   * which VPP's FIB updates in-place during back-walk. Rebuilding lb_maglev
   * here without the worker barrier would expose 0xFFFFFFFF transient slots
   * to workers in cnat_load_balance. */
  (void) node;
  (void) ctx;
  return (FIB_NODE_BACK_WALK_CONTINUE);
}

/*
 * The translation's graph node virtual function table
 */
static const fib_node_vft_t cnat_translation_vft = {
  .fnv_get = cnat_translation_get_node,
  .fnv_last_lock = cnat_translation_last_lock_gone,
  .fnv_back_walk = cnat_translation_back_walk_notify,
};

static clib_error_t *
cnat_translation_cli_add_del (vlib_main_t * vm,
			      unformat_input_t * input,
			      vlib_cli_command_t * cmd)
{
  u32 del_index = INDEX_INVALID;
  ip_protocol_t proto = IP_PROTOCOL_TCP;
  cnat_endpoint_t vip;
  u8 flags = CNAT_TR_FLAG_EXCLUSIVE;
  cnat_endpoint_tuple_t tmp, *paths = NULL, *path;
  unformat_input_t _line_input, *line_input = &_line_input;
  clib_error_t *e = 0;
  cnat_lb_type_t lb_type = CNAT_LB_DEFAULT;
  u8 have_vip = 0;

  /* Get a line of input. */
  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "add"))
	del_index = INDEX_INVALID;
      else if (unformat (line_input, "del %d", &del_index))
	;
      else
	if (unformat (line_input, "proto %U", unformat_ip_protocol, &proto))
	;
      else if (unformat (line_input, "noclient"))
	flags |= CNAT_TR_FLAG_NO_CLIENT;
      else if (unformat (line_input, "vip %U", unformat_cnat_ep, &vip))
	{
	  flags |= CNAT_TR_FLAG_EXCLUSIVE;
	  have_vip = 1;
	}
      else if (unformat (line_input, "real %U", unformat_cnat_ep, &vip))
	{
	  flags &= ~CNAT_TR_FLAG_EXCLUSIVE;
	  have_vip = 1;
	}
      else if (unformat (line_input, "to %U", unformat_cnat_ep_tuple, &tmp))
	{
	  vec_add2 (paths, path, 1);
	  clib_memcpy (path, &tmp, sizeof (cnat_endpoint_tuple_t));
	}
      else if (unformat (line_input, "%U", unformat_cnat_lb_type, &lb_type))
	;
      else
	{
	  e = clib_error_return (0, "unknown input '%U'",
				 format_unformat_error, line_input);
	  goto done;
	}
    }

  flow_hash_config_t fhc = 0;
  if (INDEX_INVALID == del_index)
    {
      if (!have_vip)
	{
	  e = clib_error_return (0, "missing vip or real address");
	  goto done;
	}
      cnat_translation_update (&vip, proto, paths, flags, lb_type, fhc);
    }
  else
    cnat_translation_delete (del_index, (u32) ~0);

done:
  vec_free (paths);
  unformat_free (line_input);
  return (e);
}

VLIB_CLI_COMMAND (cnat_translation_cli_add_del_command, static) =
{
  .path = "cnat translation",
  .short_help = "cnat translation [add|del] proto [TCP|UDP] [vip|real] [ip|sw_if_index [v6]] [port] [to [ip|sw_if_index [v6]] [port]->[ip|sw_if_index [v6]] [port]]",
  .function = cnat_translation_cli_add_del,
};

static void
cnat_if_addr_add_del_translation_cb (addr_resolution_t * ar,
				     ip_address_t * address, u8 is_del)
{
  cnat_translation_t *ct;
  ip_address_t resolved_addr;
  const ip_address_t *use_addr = address;

  ct = cnat_translation_get (ar->cti);
  if (!is_del && ct->ct_vip.ce_flags & CNAT_EP_FLAG_RESOLVED)
    return;
  if (is_del && (!(ct->ct_vip.ce_flags & CNAT_EP_FLAG_RESOLVED) ||
		 !cnat_ip_address_equal (&ct->ct_vip.ce_ip, address)))
    return;

  if (ct->ct_in_db)
    {
      cnat_remove_translation_from_db (ct->ct_cci, &ct->ct_vip, ct->ct_proto);
      ct->ct_in_db = 0;
    }

  if (is_del)
    {
      index_t old_cci = ct->ct_cci;
      ct->ct_vip.ce_flags &= ~CNAT_EP_FLAG_RESOLVED;
      ct->ct_cci = INDEX_INVALID;
      cnat_client_translation_deleted (old_cci, ct->ct_vip.ce_fib_idx);
      /* Are there remaining addresses (excluding the one being deleted)? */
      if (0 == cnat_resolve_addr_except (ar->sw_if_index, ar->af, address, &resolved_addr))
	{
	  use_addr = &resolved_addr;
	  is_del = 0;
	}
    }

  if (!is_del)
    {
      ct->ct_cci = cnat_client_add (use_addr, ct->ct_vip.ce_fib_idx, ct->flags);
      cnat_client_translation_added (ct->ct_cci);
      ip_address_copy (&ct->ct_vip.ce_ip, use_addr);
      ct->ct_vip.ce_flags |= CNAT_EP_FLAG_RESOLVED;
    }

  cnat_add_translation_to_db (ct->ct_cci, &ct->ct_vip, ct->ct_proto, ct->ct_index);
  ct->ct_in_db = 1;
}

static void
cnat_if_addr_add_del_backend_cb (addr_resolution_t * ar,
				 ip_address_t * address, u8 is_del)
{
  cnat_translation_t *ct;
  cnat_ep_trk_t *trk;
  index_t *trk_index;
  cnat_endpoint_t *ep;
  ip_address_t resolved_addr;
  const ip_address_t *use_addr = address;

  u8 direction = ar->opaque & 0xf;
  u32 path_idx = ar->opaque >> 32;

  ct = cnat_translation_get (ar->cti);

  trk_index = &ct->ct_paths_indexes[path_idx];
  trk = &cnat_ep_trk_pool[*trk_index];
  ep = &trk->ct_ep[direction];

  if (!is_del && ep->ce_flags & CNAT_EP_FLAG_RESOLVED)
    return;
  if (is_del &&
      (!(ep->ce_flags & CNAT_EP_FLAG_RESOLVED) || !cnat_ip_address_equal (&ep->ce_ip, address)))
    return;

  ASSERT (ep->ce_sw_if_index == ar->sw_if_index);

  if (is_del)
    {
      ep->ce_flags &= ~CNAT_EP_FLAG_RESOLVED;
      /* Are there remaining addresses (excluding the one being deleted)? */
      if (0 == cnat_resolve_addr_except (ar->sw_if_index, ar->af, address, &resolved_addr))
	{
	  use_addr = &resolved_addr;
	  is_del = 0;
	}
    }

  if (!is_del)
    {
      ip_address_copy (&ep->ce_ip, use_addr);
      ep->ce_flags |= CNAT_EP_FLAG_RESOLVED;
    }

  ct->flags &= ~CNAT_TR_FLAG_STACKED;
  cnat_tracker_track (ar->cti, trk);

  cnat_translation_stack (ct);
  ct->flags |= CNAT_TR_FLAG_STACKED;
}

static void
cnat_if_addr_add_del_callback (u32 sw_if_index, ip_address_t * address,
			       u8 is_del)
{
  addr_resolution_t *ar;
  pool_foreach (ar, tr_resolutions)
    {
      if (ar->sw_if_index != sw_if_index)
	continue;
      if (ar->af != ip_addr_version (address))
	continue;
      cnat_if_addr_add_cbs[ar->type](ar, address, is_del);
    }
}

static void
cnat_ip6_if_addr_add_del_callback (struct ip6_main_t *im,
				   uword opaque, u32 sw_if_index,
				   ip6_address_t * address,
				   u32 address_length, u32 if_address_index,
				   u32 is_del)
{
  ip_address_t addr = { 0 };
  ip_address_set (&addr, address, AF_IP6);
  cnat_if_addr_add_del_callback (sw_if_index, &addr, is_del);
}

static void
cnat_ip4_if_addr_add_del_callback (struct ip4_main_t *im,
				   uword opaque, u32 sw_if_index,
				   ip4_address_t * address,
				   u32 address_length, u32 if_address_index,
				   u32 is_del)
{
  ip_address_t addr = { 0 };
  ip_address_set (&addr, address, AF_IP4);
  cnat_if_addr_add_del_callback (sw_if_index, &addr, is_del);
}

void
cnat_translation_register_addr_add_cb (cnat_addr_resol_type_t typ,
				       cnat_if_addr_add_cb_t fn)
{
  vec_validate (cnat_if_addr_add_cbs, CNAT_ADDR_N_RESOLUTIONS);
  cnat_if_addr_add_cbs[typ] = fn;
}

static clib_error_t *
cnat_translation_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  addr_resolution_t *ar;
  index_t *stale_ari = NULL, *ari;

  (void) vnm;
  if (is_add)
    return NULL;

  /* Purge any sw_if_index-based watches before VPP recycles this sw_if_index
   * for another interface/VRF. */
  pool_foreach (ar, tr_resolutions)
    {
      if (ar->sw_if_index == sw_if_index)
	vec_add1 (stale_ari, ar - tr_resolutions);
    }

  vec_foreach (ari, stale_ari)
    {
      ar = pool_elt_at_index (tr_resolutions, *ari);
      if (ar->type == CNAT_RESOLV_ADDR_TRANSLATION)
	{
	  cnat_translation_t *ct = cnat_translation_get (ar->cti);
	  if (ct->ct_in_db)
	    {
	      cnat_remove_translation_from_db (ct->ct_cci, &ct->ct_vip, ct->ct_proto);
	      ct->ct_in_db = 0;
	    }
	  if (ct->ct_vip.ce_flags & CNAT_EP_FLAG_RESOLVED)
	    {
	      index_t old_cci = ct->ct_cci;
	      ct->ct_vip.ce_flags &= ~CNAT_EP_FLAG_RESOLVED;
	      ct->ct_cci = INDEX_INVALID;
	      cnat_client_translation_deleted (old_cci, ct->ct_vip.ce_fib_idx);
	    }
	  ct->ct_vip.ce_flags &= ~CNAT_EP_FLAG_IF_FIB;
	  ct->ct_vip.ce_sw_if_index = INDEX_INVALID;
	}
      else if (ar->type == CNAT_RESOLV_ADDR_BACKEND)
	{
	  u8 direction = ar->opaque & 0xf;
	  u32 path_idx = ar->opaque >> 32;
	  cnat_translation_t *ct = cnat_translation_get (ar->cti);
	  if (path_idx < vec_len (ct->ct_paths_indexes))
	    {
	      cnat_ep_trk_t *trk = &cnat_ep_trk_pool[ct->ct_paths_indexes[path_idx]];
	      trk->ct_ep[direction].ce_flags &= ~(CNAT_EP_FLAG_RESOLVED | CNAT_EP_FLAG_IF_FIB);
	      trk->ct_ep[direction].ce_sw_if_index = INDEX_INVALID;
	      ct->flags &= ~CNAT_TR_FLAG_STACKED;
	      cnat_tracker_track (ar->cti, trk);
	      cnat_translation_stack (ct);
	    }
	}
      pool_put_index (tr_resolutions, *ari);
    }

  vec_free (stale_ari);
  return NULL;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (cnat_translation_sw_interface_add_del);

static void
cnat_if_table_bind_callback (u32 sw_if_index, ip_address_family_t af, u32 new_fib_index,
			     u32 old_fib_index)
{
  addr_resolution_t *ar;
  fib_protocol_t fproto = ip_address_family_to_fib_proto (af);

  if (new_fib_index == old_fib_index || new_fib_index == (u32) ~0)
    return;

  pool_foreach (ar, tr_resolutions)
    {
      if (ar->sw_if_index != sw_if_index || ar->af != af)
	continue;

      if (ar->type == CNAT_RESOLV_ADDR_TRANSLATION)
	{
	  cnat_translation_t *ct = cnat_translation_get (ar->cti);
	  if (!(ct->ct_vip.ce_flags & CNAT_EP_FLAG_IF_FIB) ||
	      ct->ct_vip.ce_fib_idx == new_fib_index)
	    continue;

	  u32 prev_fib_idx = ct->ct_vip.ce_fib_idx;
	  fib_table_lock (new_fib_index, fproto, cnat_fib_source);
	  if (ct->ct_vip_fib_locked)
	    fib_table_unlock (prev_fib_idx, fproto, cnat_fib_source);
	  ct->ct_vip_fib_locked = 1;
	  ct->ct_vip.ce_fib_idx = new_fib_index;

	  if (ct->ct_vip.ce_flags & CNAT_EP_FLAG_RESOLVED)
	    {
	      if (ct->ct_in_db)
		{
		  cnat_remove_translation_from_db (ct->ct_cci, &ct->ct_vip, ct->ct_proto);
		  ct->ct_in_db = 0;
		}
	      index_t old_cci = ct->ct_cci;
	      ct->ct_cci = INDEX_INVALID;
	      cnat_client_translation_deleted (old_cci, prev_fib_idx);

	      ct->ct_cci = cnat_client_add (&ct->ct_vip.ce_ip, new_fib_index, ct->flags);
	      cnat_client_translation_added (ct->ct_cci);
	      cnat_add_translation_to_db (ct->ct_cci, &ct->ct_vip, ct->ct_proto, ct->ct_index);
	      ct->ct_in_db = 1;
	    }
	}
      else if (ar->type == CNAT_RESOLV_ADDR_BACKEND)
	{
	  u8 direction = ar->opaque & 0xf;
	  u32 path_idx = ar->opaque >> 32;
	  cnat_translation_t *ct = cnat_translation_get (ar->cti);
	  if (path_idx >= vec_len (ct->ct_paths_indexes))
	    continue;

	  cnat_ep_trk_t *trk = &cnat_ep_trk_pool[ct->ct_paths_indexes[path_idx]];
	  cnat_endpoint_t *ep = &trk->ct_ep[direction];
	  if (!(ep->ce_flags & CNAT_EP_FLAG_IF_FIB) || ep->ce_fib_idx == new_fib_index)
	    continue;

	  cnat_tracker_release (trk);
	  u32 old_dst_fib = trk->ct_fib_idx;
	  u8 was_dst_locked = trk->ct_fib_locked;
	  u32 old_src_fib = trk->ct_ep[VLIB_RX].ce_fib_idx;
	  u8 was_src_locked = trk->ct_src_fib_locked;
	  trk->ct_fib_locked = 0;
	  trk->ct_src_fib_locked = 0;

	  ep->ce_fib_idx = new_fib_index;
	  if (direction == VLIB_TX)
	    trk->ct_fib_idx = new_fib_index;

	  cnat_tracker_lock_fibs (trk, fproto);
	  if (was_dst_locked)
	    fib_table_unlock (old_dst_fib, fproto, cnat_fib_source);
	  if (was_src_locked)
	    fib_table_unlock (old_src_fib, fproto, cnat_fib_source);

	  ct->flags &= ~CNAT_TR_FLAG_STACKED;
	  cnat_tracker_track (ar->cti, trk);
	  cnat_translation_stack (ct);
	}
    }
}

static void
cnat_ip4_if_table_bind_callback (ip4_main_t *im, uword opaque, u32 sw_if_index, u32 new_fib_index,
				 u32 old_fib_index)
{
  (void) im;
  (void) opaque;
  cnat_if_table_bind_callback (sw_if_index, AF_IP4, new_fib_index, old_fib_index);
}

static void
cnat_ip6_if_table_bind_callback (ip6_main_t *im, uword opaque, u32 sw_if_index, u32 new_fib_index,
				 u32 old_fib_index)
{
  (void) im;
  (void) opaque;
  cnat_if_table_bind_callback (sw_if_index, AF_IP6, new_fib_index, old_fib_index);
}

static clib_error_t *
cnat_translation_init (vlib_main_t *vm)
{
  ip4_main_t *i4m = &ip4_main;
  ip6_main_t *i6m = &ip6_main;
  cnat_main_t *cm = &cnat_main;
  cnat_translation_fib_node_type =
    fib_node_register_new_type ("cnat-translation", &cnat_translation_vft);

  clib_bihash_init_8_8 (&cnat_translation_db, "CNat translation DB",
			cm->translation_hash_buckets,
			cm->translation_hash_memory);

  ip4_add_del_interface_address_callback_t cb4 = { 0 };
  cb4.function = cnat_ip4_if_addr_add_del_callback;
  vec_add1 (i4m->add_del_interface_address_callbacks, cb4);

  ip6_add_del_interface_address_callback_t cb6 = { 0 };
  cb6.function = cnat_ip6_if_addr_add_del_callback;
  vec_add1 (i6m->add_del_interface_address_callbacks, cb6);

  ip4_table_bind_callback_t tb4 = {
    .function = cnat_ip4_if_table_bind_callback,
  };
  vec_add1 (i4m->table_bind_callbacks, tb4);

  ip6_table_bind_callback_t tb6 = {
    .function = cnat_ip6_if_table_bind_callback,
  };
  vec_add1 (i6m->table_bind_callbacks, tb6);

  cnat_translation_register_addr_add_cb (CNAT_RESOLV_ADDR_BACKEND,
					 cnat_if_addr_add_del_backend_cb);
  cnat_translation_register_addr_add_cb (CNAT_RESOLV_ADDR_TRANSLATION,
					 cnat_if_addr_add_del_translation_cb);

  return (NULL);
}

VLIB_INIT_FUNCTION (cnat_translation_init);
