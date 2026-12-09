/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Flooding of the LSPs and the sequence number PDUs, ISO 10589 section
 * 7.3.15. Each LSP has the SRM and SSN flags of section 7.3.15 per
 * interface, and the flag of the LSPs sent on a point-to-point circuit
 * which wait for their acknowledgement. */

#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "flood",
};

/* SNPs and hellos are no larger than an LSP */
static u32
isis_if_pdu_size (isis_if_t *iif)
{
  return clib_min (iif->mtu, isis_if_instance (iif)->lsp_mtu);
}

static int
isis_if_has_adj_up (isis_if_t *iif, u32 li)
{
  for (u32 i = 0; i < vec_len (iif->adj_indices); i++)
    {
      isis_adj_t *adj = isis_adj_get (iif->adj_indices[i]);

      if (adj->state == ISIS_ADJ_UP && (adj->levels & (1 << li)))
	return 1;
    }

  return 0;
}

/* the adjacency a PDU of the level comes from, 0 if there is none which is
 * up */
static isis_adj_t *
isis_pdu_adj (isis_if_t *iif, u32 li, isis_rx_packet_t *rp)
{
  for (u32 i = 0; i < vec_len (iif->adj_indices); i++)
    {
      isis_adj_t *adj = isis_adj_get (iif->adj_indices[i]);

      if (adj->state != ISIS_ADJ_UP || (adj->levels & (1 << li)) == 0)
	continue;
      if (isis_if_is_lan (iif) == 0 || memcmp (adj->mac, rp->src_mac, 6) == 0)
	return adj;
    }

  return 0;
}

void
isis_srm_set (isis_lsp_t *lsp, isis_if_t *iif)
{
  u32 index = isis_if_index (iif);

  lsp->srm = clib_bitmap_set (lsp->srm, index, 1);
  if (iif->timers[ISIS_TIMER_IF_FLOOD] == ~0)
    isis_timer_start (&iif->timers[ISIS_TIMER_IF_FLOOD], ISIS_TIMER_IF_FLOOD, index,
		      ISIS_LSP_TX_INTERVAL);
}

static void
isis_ssn_set (isis_lsp_t *lsp, isis_if_t *iif)
{
  u32 index = isis_if_index (iif), kind = ISIS_TIMER_IF_PSNP + lsp->level;

  lsp->ssn = clib_bitmap_set (lsp->ssn, index, 1);
  if (iif->timers[kind] == ~0)
    isis_timer_start (&iif->timers[kind], kind, index, iif->psnp_interval);
}

static void
isis_flags_clear (isis_lsp_t *lsp, isis_if_t *iif, int srm, int ssn)
{
  u32 index = isis_if_index (iif);

  if (srm)
    {
      lsp->srm = clib_bitmap_set (lsp->srm, index, 0);
      lsp->rxmt = clib_bitmap_set (lsp->rxmt, index, 0);
    }
  if (ssn)
    lsp->ssn = clib_bitmap_set (lsp->ssn, index, 0);
}

/* section 7.3.15.1 e, the LSP goes to all circuits of its level but the
 * one it came from */
void
isis_lsp_flood (isis_lsp_t *lsp, isis_if_t *except)
{
  isis_instance_t *inst = isis_instance_get (lsp->instance_index);

  for (u32 i = 0; i < vec_len (inst->if_indices); i++)
    {
      isis_if_t *iif = isis_if_get (inst->if_indices[i]);

      if (iif == except || isis_if_is_active (iif) == 0 ||
	  (isis_if_levels (iif) & (1 << lsp->level)) == 0)
	continue;

      /* an LSP which is newer than the one sent waits no more for the
       * acknowledgement of the old one */
      isis_flags_clear (lsp, iif, 1, 1);
      if (isis_if_has_adj_up (iif, lsp->level))
	isis_srm_set (lsp, iif);
    }
}

void
isis_if_lsp_flags_clear (isis_if_t *iif)
{
  isis_instance_t *inst = isis_if_instance (iif);

  foreach_isis_level (li) for (u32 i = 0; i < vec_len (inst->lsp_indices[li]); i++)
    isis_flags_clear (isis_lsp_get (inst->lsp_indices[li][i]), iif, 1, 1);
}

static void
isis_lsp_send (isis_if_t *iif, isis_lsp_t *lsp, f64 now)
{
  isis_lsp_header_t *h;
  u8 *pdu;

  if (vec_len (lsp->data) > iif->mtu)
    {
      log_warn ("%U: %U is larger than the MTU", format_vnet_sw_if_index_name, vnet_get_main (),
		iif->sw_if_index, format_isis_lsp_id, &isis_lsp_hdr (lsp)->lsp_id);
      return;
    }

  /* the remaining lifetime is not covered by the checksum */
  pdu = vec_dup (lsp->data);
  h = (isis_lsp_header_t *) pdu;
  h->lifetime = clib_host_to_net_u16 (isis_lsp_lifetime (lsp, now));
  isis_pdu_send (iif, isis_if_dst_mac (iif, lsp->level), pdu);
  vec_free (pdu);
}

/* the LSPs flagged for the interface go out, on a point-to-point circuit
 * they wait for their acknowledgement */
void
isis_if_flood (isis_if_t *iif)
{
  isis_instance_t *inst = isis_if_instance (iif);
  f64 now = vlib_time_now (vlib_get_main ());
  u32 index = isis_if_index (iif);
  int sent = 0;

  if (isis_if_is_active (iif) == 0)
    return;

  foreach_isis_level (li) for (u32 i = 0; i < vec_len (inst->lsp_indices[li]); i++)
  {
    isis_lsp_t *lsp = isis_lsp_get (inst->lsp_indices[li][i]);

    if (clib_bitmap_get (lsp->srm, index) == 0)
      continue;

    isis_lsp_send (iif, lsp, now);
    lsp->srm = clib_bitmap_set (lsp->srm, index, 0);
    if (isis_if_is_lan (iif) == 0)
      {
	lsp->rxmt = clib_bitmap_set (lsp->rxmt, index, 1);
	sent = 1;
      }
  }

  if (sent && iif->timers[ISIS_TIMER_IF_RXMT] == ~0)
    isis_timer_start (&iif->timers[ISIS_TIMER_IF_RXMT], ISIS_TIMER_IF_RXMT, index,
		      iif->rxmt_interval);
}

/* the LSPs a point-to-point neighbor did not acknowledge go again */
void
isis_if_rxmt (isis_if_t *iif)
{
  isis_instance_t *inst = isis_if_instance (iif);
  u32 index = isis_if_index (iif);

  foreach_isis_level (li) for (u32 i = 0; i < vec_len (inst->lsp_indices[li]); i++)
  {
    isis_lsp_t *lsp = isis_lsp_get (inst->lsp_indices[li][i]);

    if (clib_bitmap_get (lsp->rxmt, index))
      {
	lsp->rxmt = clib_bitmap_set (lsp->rxmt, index, 0);
	isis_srm_set (lsp, iif);
      }
  }
}

/* an entry for the next PSNP: an LSP the router does not have, or an
 * acknowledgement of a purge it does not keep */
static void
isis_psnp_entry_add (isis_if_t *iif, u32 li, isis_lsp_entry_t *e)
{
  u32 kind = ISIS_TIMER_IF_PSNP + li;

  vec_add1 (iif->requests[li], *e);
  if (iif->timers[kind] == ~0)
    isis_timer_start (&iif->timers[kind], kind, isis_if_index (iif), iif->psnp_interval);
}

void
isis_lsp_input (isis_if_t *iif, isis_rx_packet_t *rp)
{
  isis_instance_t *inst = isis_if_instance (iif);
  isis_lsp_header_t *h = (isis_lsp_header_t *) rp->data;
  u32 li = h->h.type == ISIS_PDU_L2_LSP, seq;
  u16 lifetime;
  isis_lsp_t *lsp;
  char *reason;
  u8 *data = 0;
  int cmp;

  if ((isis_if_levels (iif) & (1 << li)) == 0)
    {
      isis_pdu_drop (iif, rp, "level mismatch");
      return;
    }

  if (isis_pdu_adj (iif, li, rp) == 0)
    {
      isis_pdu_drop (iif, rp, "not from an adjacency");
      return;
    }

  reason = isis_auth_check (&inst->auth[li], rp->data, rp->len);
  if (reason)
    {
      isis_pdu_drop (iif, rp, reason);
      return;
    }

  seq = clib_net_to_host_u32 (h->seq);
  lifetime = clib_net_to_host_u16 (h->lifetime);

  /* a purge has no checksum, RFC 3719 section 7 */
  if (lifetime && isis_lsp_checksum_ok (rp->data, rp->len) == 0)
    {
      isis_pdu_drop (iif, rp, "bad checksum");
      return;
    }

  if (seq == 0)
    {
      isis_pdu_drop (iif, rp, "sequence number 0");
      return;
    }

  lsp = isis_lsp_lookup (iif->instance_index, li, &h->lsp_id);

  /* section 7.3.16.1, a newer copy of an own LSP is overtaken, an own LSP
   * which the router does not originate any more is purged */
  if (isis_system_id_is_self (inst, h->lsp_id.system_id))
    {
      if (lsp && lsp->is_self && lsp->expired == 0)
	{
	  if (isis_lsp_cmp_entry (lsp, seq, lifetime) < 0)
	    {
	      isis_self_lsp_received (inst, li, h);
	      return;
	    }
	}
      else if (lifetime)
	{
	  vec_add (data, rp->data, rp->len);
	  lsp = isis_lsp_install (iif->instance_index, li, data, 1);
	  isis_lsp_purge (lsp);
	  return;
	}
    }

  if (lsp == 0)
    {
      isis_lsp_entry_t e = {
	.lifetime = h->lifetime,
	.lsp_id = h->lsp_id,
	.seq = h->seq,
	.checksum = h->checksum,
      };

      /* section 7.3.15.1 e 1, a purge of an LSP which is not known is
       * acknowledged and dropped */
      if (lifetime == 0)
	{
	  if (isis_if_is_lan (iif) == 0)
	    isis_psnp_entry_add (iif, li, &e);
	  return;
	}

      cmp = -1;
    }
  else
    cmp = isis_lsp_cmp_entry (lsp, seq, lifetime);

  if (cmp < 0)
    {
      vec_add (data, rp->data, rp->len);
      lsp = isis_lsp_install (iif->instance_index, li, data, 0);
      vec_free (lsp->body);
      isis_lsp_flood (lsp, iif);
      isis_flags_clear (lsp, iif, 1, 1);
      if (isis_if_is_lan (iif) == 0)
	isis_ssn_set (lsp, iif);
      log_debug ("vrf %u %U: %U seq 0x%x installed", inst->table_id, format_isis_levels, 1 << li,
		 format_isis_lsp_id, &h->lsp_id, seq);
    }
  else if (cmp == 0)
    {
      /* an acknowledgement on a point-to-point circuit */
      isis_flags_clear (lsp, iif, 1, 0);
      if (isis_if_is_lan (iif) == 0)
	isis_ssn_set (lsp, iif);
    }
  else
    {
      /* the neighbor gets the newer one */
      isis_flags_clear (lsp, iif, 0, 1);
      isis_srm_set (lsp, iif);
    }
}

/* appends the entries to SNPs which have room for n of them each, a new
 * SNP is started with the header fn builds */
static u8 **
isis_snp_entries_add (u8 **pdus, isis_lsp_entry_t *entries, u32 n_per_pdu,
		      u8 *(*fn) (isis_if_t *, u32), isis_if_t *iif, u32 li)
{
  u32 n = vec_len (entries);

  for (u32 i = 0; i < n; i += n_per_pdu)
    {
      u8 *pdu = fn (iif, li);
      u32 m = clib_min (n - i, n_per_pdu);

      /* 15 entries of 16 bytes to a TLV */
      for (u32 j = 0; j < m; j += 15)
	{
	  u32 k = clib_min (m - j, 15);
	  u8 *v = isis_tlv_add (&pdu, ISIS_TLV_LSP_ENTRIES, k * sizeof (isis_lsp_entry_t));

	  clib_memcpy (v, entries + i + j, k * sizeof (isis_lsp_entry_t));
	}

      vec_add1 (pdus, pdu);
    }

  return pdus;
}

/* the number of LSP entries which fit into an SNP after its header and
 * its authentication */
static u32
isis_snp_room (isis_if_t *iif, u32 li, u32 hdr_len)
{
  isis_auth_t *auth = &isis_if_instance (iif)->auth[li];
  u32 room = isis_if_pdu_size (iif) - hdr_len - isis_auth_tlv_len (auth), n;

  /* full TLVs of 15 entries, then the rest */
  n = room / (sizeof (isis_tlv_t) + 15 * sizeof (isis_lsp_entry_t)) * 15;
  room %= sizeof (isis_tlv_t) + 15 * sizeof (isis_lsp_entry_t);
  if (room > sizeof (isis_tlv_t))
    n += (room - sizeof (isis_tlv_t)) / sizeof (isis_lsp_entry_t);
  return clib_max (n, 1);
}

static u8 *
isis_csnp_header (isis_if_t *iif, u32 li)
{
  isis_instance_t *inst = isis_if_instance (iif);
  u8 *pdu = isis_pdu_header (li ? ISIS_PDU_L2_CSNP : ISIS_PDU_L1_CSNP, sizeof (isis_csnp_t));
  isis_csnp_t *c = (isis_csnp_t *) pdu;

  clib_memcpy (c->source_id, inst->system_id, ISIS_SYSTEM_ID_LEN);
  isis_auth_tlv_add (&inst->auth[li], &pdu);
  return pdu;
}

static u8 *
isis_psnp_header (isis_if_t *iif, u32 li)
{
  isis_instance_t *inst = isis_if_instance (iif);
  u8 *pdu = isis_pdu_header (li ? ISIS_PDU_L2_PSNP : ISIS_PDU_L1_PSNP, sizeof (isis_psnp_t));
  isis_psnp_t *p = (isis_psnp_t *) pdu;

  clib_memcpy (p->source_id, inst->system_id, ISIS_SYSTEM_ID_LEN);
  isis_auth_tlv_add (&inst->auth[li], &pdu);
  return pdu;
}

static void
isis_snps_send (isis_if_t *iif, u32 li, u8 **pdus)
{
  isis_auth_t *auth = &isis_if_instance (iif)->auth[li];

  vec_foreach_pointer (pdu, pdus)
    {
      isis_pdu_set_len (pdu);
      isis_auth_sign (auth, pdu);
      isis_pdu_send (iif, isis_if_dst_mac (iif, li), pdu);
      vec_free (pdu);
    }

  vec_free (pdus);
}

/* section 7.3.15.3, the complete database of the level in ranges of LSP
 * ids, the first one starts with the smallest id and the last one ends with
 * the largest */
void
isis_csnp_send (isis_if_t *iif, u32 li)
{
  f64 now = vlib_time_now (vlib_get_main ());
  u32 *sorted = isis_lsps_sorted (iif->instance_index, li);
  u32 n_per_pdu = isis_snp_room (iif, li, sizeof (isis_csnp_t));
  isis_lsp_entry_t *entries = 0;
  u8 **pdus = 0;

  if (isis_if_is_active (iif) == 0)
    {
      vec_free (sorted);
      return;
    }

  for (u32 i = 0; i < vec_len (sorted); i++)
    {
      isis_lsp_entry_t e;

      isis_lsp_entry_get (isis_lsp_get (sorted[i]), &e, now);
      vec_add1 (entries, e);
    }

  pdus = isis_snp_entries_add (pdus, entries, n_per_pdu, isis_csnp_header, iif, li);
  if (vec_len (pdus) == 0)
    vec_add1 (pdus, isis_csnp_header (iif, li));

  for (u32 i = 0; i < vec_len (pdus); i++)
    {
      isis_csnp_t *c = (isis_csnp_t *) pdus[i];
      u32 last = clib_min ((i + 1) * n_per_pdu, vec_len (entries)) - 1;

      /* the start is all zeros in the first one, the end follows the
       * last entry */
      if (i)
	c->start = entries[i * n_per_pdu].lsp_id;
      if (i == vec_len (pdus) - 1)
	clib_memset (c->end.as_u8, 0xff, ISIS_LSP_ID_LEN);
      else
	c->end = entries[last].lsp_id;
    }

  isis_snps_send (iif, li, pdus);
  vec_free (entries);
  vec_free (sorted);
}

/* the LSPs flagged with SSN and the requests of LSPs the router does not
 * have */
void
isis_psnp_send (isis_if_t *iif, u32 li)
{
  isis_instance_t *inst = isis_if_instance (iif);
  f64 now = vlib_time_now (vlib_get_main ());
  u32 index = isis_if_index (iif);
  isis_lsp_entry_t *entries = iif->requests[li];
  u8 **pdus;

  iif->requests[li] = 0;

  for (u32 i = 0; i < vec_len (inst->lsp_indices[li]); i++)
    {
      isis_lsp_t *lsp = isis_lsp_get (inst->lsp_indices[li][i]);
      isis_lsp_entry_t e;

      if (clib_bitmap_get (lsp->ssn, index) == 0)
	continue;

      lsp->ssn = clib_bitmap_set (lsp->ssn, index, 0);
      isis_lsp_entry_get (lsp, &e, now);
      vec_add1 (entries, e);
    }

  if (vec_len (entries) && isis_if_is_active (iif))
    {
      pdus = isis_snp_entries_add (0, entries, isis_snp_room (iif, li, sizeof (isis_psnp_t)),
				   isis_psnp_header, iif, li);
      isis_snps_send (iif, li, pdus);
    }

  vec_free (entries);
}

static uword
isis_lsp_id_key (isis_lsp_id_t *id)
{
  u64 v;

  clib_memcpy (&v, id->as_u8, sizeof (v));
  return v;
}

/* section 7.3.15.2, an entry of an SNP is compared with the database */
static void
isis_snp_entry_input (isis_if_t *iif, u32 li, isis_lsp_entry_t *e)
{
  u32 seq = clib_net_to_host_u32 (e->seq);
  u16 lifetime = clib_net_to_host_u16 (e->lifetime);
  isis_lsp_t *lsp = isis_lsp_lookup (iif->instance_index, li, &e->lsp_id);
  int cmp;

  if (lsp == 0)
    {
      isis_lsp_entry_t r = { .lsp_id = e->lsp_id };

      /* an LSP the router does not have is asked for with sequence number
       * 0 */
      if (lifetime && seq)
	isis_psnp_entry_add (iif, li, &r);
      return;
    }

  cmp = isis_lsp_cmp_entry (lsp, seq, lifetime);
  if (cmp == 0)
    isis_flags_clear (lsp, iif, 1, 0);
  else if (cmp > 0)
    {
      isis_flags_clear (lsp, iif, 0, 1);
      isis_srm_set (lsp, iif);
    }
  else
    {
      isis_flags_clear (lsp, iif, 1, 0);
      isis_ssn_set (lsp, iif);
    }
}

void
isis_snp_input (isis_if_t *iif, isis_rx_packet_t *rp)
{
  isis_instance_t *inst = isis_if_instance (iif);
  isis_header_t *h = (isis_header_t *) rp->data;
  int is_csnp = h->type == ISIS_PDU_L1_CSNP || h->type == ISIS_PDU_L2_CSNP;
  u32 li = h->type == ISIS_PDU_L2_CSNP || h->type == ISIS_PDU_L2_PSNP;
  uword *seen = 0;
  char *reason;

  if ((isis_if_levels (iif) & (1 << li)) == 0)
    {
      isis_pdu_drop (iif, rp, "level mismatch");
      return;
    }

  if (isis_pdu_adj (iif, li, rp) == 0)
    {
      isis_pdu_drop (iif, rp, "not from an adjacency");
      return;
    }

  /* section 7.3.15.2 a 1, the DIS of a LAN answers the PSNPs */
  if (is_csnp == 0 && isis_if_is_lan (iif) && iif->is_dis[li] == 0)
    return;

  reason = isis_auth_check (&inst->auth[li], rp->data, rp->len);
  if (reason)
    {
      isis_pdu_drop (iif, rp, reason);
      return;
    }

  foreach_isis_tlv_in (t, rp->data + h->hdr_len, rp->data + rp->len)
  {
    if (t->type != ISIS_TLV_LSP_ENTRIES)
      continue;

    for (u32 i = 0; i + sizeof (isis_lsp_entry_t) <= t->len; i += sizeof (isis_lsp_entry_t))
      {
	isis_lsp_entry_t *e = (isis_lsp_entry_t *) (t->value + i);

	isis_snp_entry_input (iif, li, e);
	if (is_csnp)
	  hash_set (seen, isis_lsp_id_key (&e->lsp_id), 1);
      }
  }

  /* section 7.3.15.2 b, the LSPs of the range the neighbor does not have
   * go to it */
  if (is_csnp)
    {
      isis_csnp_t *c = (isis_csnp_t *) rp->data;
      f64 now = vlib_time_now (vlib_get_main ());

      for (u32 i = 0; i < vec_len (inst->lsp_indices[li]); i++)
	{
	  isis_lsp_t *lsp = isis_lsp_get (inst->lsp_indices[li][i]);
	  isis_lsp_id_t *id = &isis_lsp_hdr (lsp)->lsp_id;

	  if (isis_lsp_id_cmp (id, &c->start) < 0 || isis_lsp_id_cmp (id, &c->end) > 0 ||
	      hash_get (seen, isis_lsp_id_key (id)) || isis_lsp_lifetime (lsp, now) == 0)
	    continue;

	  isis_srm_set (lsp, iif);
	}
    }

  hash_free (seen);
}
