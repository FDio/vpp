/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The link state database of each level, ISO 10589 section 7.3.16: the
 * LSPs, their remaining lifetime, purges and the refresh of the own ones. */

#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "lsdb",
};

/* the checksum covers the LSP from its id, annex C of ISO 8473 */
#define ISIS_LSP_CSUM_START STRUCT_OFFSET_OF (isis_lsp_header_t, lsp_id)

static void
isis_fletcher (u8 *data, u32 len, i32 *c0, i32 *c1)
{
  i32 a = 0, b = 0;

  for (u32 i = ISIS_LSP_CSUM_START; i < len; i++)
    {
      a = (a + data[i]) % 255;
      b = (b + a) % 255;
    }

  *c0 = a;
  *c1 = b;
}

void
isis_lsp_checksum (u8 *pdu)
{
  isis_lsp_header_t *h = (isis_lsp_header_t *) pdu;
  u32 len = vec_len (pdu);
  /* position of the checksum in the summed bytes */
  u32 pos = STRUCT_OFFSET_OF (isis_lsp_header_t, checksum) - ISIS_LSP_CSUM_START;
  i32 c0, c1, x, y;

  h->checksum = 0;
  isis_fletcher (pdu, len, &c0, &c1);

  x = ((i32) (len - ISIS_LSP_CSUM_START - pos - 1) * c0 - c1) % 255;
  if (x <= 0)
    x += 255;
  y = 510 - c0 - x;
  if (y > 255)
    y -= 255;

  h->checksum = clib_host_to_net_u16 (x << 8 | y);
}

int
isis_lsp_checksum_ok (u8 *pdu, u32 len)
{
  i32 c0, c1;

  isis_fletcher (pdu, len, &c0, &c1);
  return c0 == 0 && c1 == 0;
}

static isis_lsp_key_t
isis_lsp_key (u32 instance_index, u32 li, isis_lsp_id_t *id)
{
  return (isis_lsp_key_t) {
    .instance_index = instance_index,
    .level = li,
    .lsp_id = *id,
  };
}

isis_lsp_t *
isis_lsp_lookup (u32 instance_index, u32 li, isis_lsp_id_t *id)
{
  isis_lsp_key_t key = isis_lsp_key (instance_index, li, id);
  uword *p = mhash_get (&isis_main.lsp_by_key, &key);

  return p ? isis_lsp_get (p[0]) : 0;
}

int
isis_lsp_id_cmp (isis_lsp_id_t *a, isis_lsp_id_t *b)
{
  return memcmp (a->as_u8, b->as_u8, ISIS_LSP_ID_LEN);
}

u16
isis_lsp_lifetime (isis_lsp_t *lsp, f64 now)
{
  i32 lifetime = clib_net_to_host_u16 (isis_lsp_hdr (lsp)->lifetime);

  if (lsp->expired)
    return 0;
  return clib_max (lifetime - (i32) (now - lsp->install_time), 0);
}

/* section 7.3.16.3, > 0 if the LSP in the database is newer than the one
 * of the entry, < 0 if it is older, an LSP with zero lifetime is newer
 * than one with the same sequence number */
int
isis_lsp_cmp_entry (isis_lsp_t *lsp, u32 seq, u16 lifetime)
{
  u32 own = clib_net_to_host_u32 (isis_lsp_hdr (lsp)->seq);
  int own_zero = isis_lsp_lifetime (lsp, vlib_time_now (vlib_get_main ())) == 0;

  if (own != seq)
    return own > seq ? 1 : -1;
  if (own_zero != (lifetime == 0))
    return own_zero ? 1 : -1;
  return 0;
}

void
isis_lsp_entry_get (isis_lsp_t *lsp, isis_lsp_entry_t *e, f64 now)
{
  isis_lsp_header_t *h = isis_lsp_hdr (lsp);

  *e = (isis_lsp_entry_t) {
    .lifetime = clib_host_to_net_u16 (isis_lsp_lifetime (lsp, now)),
    .lsp_id = h->lsp_id,
    .seq = h->seq,
    .checksum = h->checksum,
  };
}

static void
isis_ager_start (void)
{
  isis_main_t *im = &isis_main;

  if (im->ager_timer == ~0)
    isis_timer_start (&im->ager_timer, ISIS_TIMER_AGER, 0, 1);
}

/* the LSP replaces the one with its id, the data is the LSP's from now on */
isis_lsp_t *
isis_lsp_install (u32 instance_index, u32 li, u8 *data, int is_self)
{
  isis_main_t *im = &isis_main;
  isis_lsp_header_t *h = (isis_lsp_header_t *) data;
  isis_instance_t *inst = isis_instance_get (instance_index);
  isis_lsp_key_t key = isis_lsp_key (instance_index, li, &h->lsp_id);
  uword *p = mhash_get (&im->lsp_by_key, &key);
  isis_lsp_t *lsp;

  if (p)
    {
      lsp = isis_lsp_get (p[0]);
      vec_free (lsp->data);
    }
  else
    {
      pool_get_zero (im->lsps, lsp);
      lsp->instance_index = instance_index;
      lsp->level = li;
      mhash_set (&im->lsp_by_key, &key, isis_lsp_index (lsp), 0);
      vec_add1 (inst->lsp_indices[li], isis_lsp_index (lsp));
    }

  lsp->data = data;
  lsp->install_time = vlib_time_now (vlib_get_main ());
  lsp->is_self = is_self;
  lsp->expired = h->lifetime == 0;
  lsp->expire_time = lsp->install_time;

  isis_ager_start ();
  isis_spf_schedule (inst);
  return lsp;
}

void
isis_lsp_delete (isis_lsp_t *lsp)
{
  isis_main_t *im = &isis_main;
  isis_instance_t *inst = isis_instance_get (lsp->instance_index);
  isis_lsp_key_t key = isis_lsp_key (lsp->instance_index, lsp->level, &isis_lsp_hdr (lsp)->lsp_id);
  u32 index = isis_lsp_index (lsp);

  mhash_unset (&im->lsp_by_key, &key, 0);
  vec_del1 (inst->lsp_indices[lsp->level], vec_search (inst->lsp_indices[lsp->level], index));
  vec_free (lsp->data);
  vec_free (lsp->body);
  clib_bitmap_free (lsp->srm);
  clib_bitmap_free (lsp->ssn);
  clib_bitmap_free (lsp->rxmt);
  pool_put (im->lsps, lsp);
}

/* Section 7.3.16.4, the LSP is purged: its body goes, its lifetime is zero,
 * and it is flooded. It stays ZeroAgeLifetime, so that the purge reaches all
 * routers. With authentication, the purge has the TLV of the level. */
void
isis_lsp_purge (isis_lsp_t *lsp)
{
  isis_instance_t *inst = isis_instance_get (lsp->instance_index);
  isis_auth_t *auth = &inst->auth[lsp->level];
  isis_lsp_header_t *h;
  u8 *pdu = 0;

  vec_add (pdu, lsp->data, sizeof (isis_lsp_header_t));
  h = (isis_lsp_header_t *) pdu;
  h->lifetime = 0;
  h->checksum = 0;
  isis_auth_tlv_add (auth, &pdu);
  isis_pdu_set_len (pdu);
  isis_auth_sign (auth, pdu);

  log_debug ("vrf %u %U: purge %U", inst->table_id, format_isis_levels, 1 << lsp->level,
	     format_isis_lsp_id, &h->lsp_id);

  vec_free (lsp->data);
  vec_free (lsp->body);
  lsp->data = pdu;
  lsp->expired = 1;
  lsp->expire_time = lsp->install_time = vlib_time_now (vlib_get_main ());
  isis_lsp_flood (lsp, 0);
  isis_spf_schedule (inst);
  isis_ager_start ();
}

static int
isis_lsp_id_sort_cmp (void *a, void *b)
{
  isis_lsp_t *x = isis_lsp_get (*(u32 *) a), *y = isis_lsp_get (*(u32 *) b);

  return isis_lsp_id_cmp (&isis_lsp_hdr (x)->lsp_id, &isis_lsp_hdr (y)->lsp_id);
}

/* the LSPs of the level in the order of their ids, for the CSNPs */
u32 *
isis_lsps_sorted (u32 instance_index, u32 li)
{
  u32 *v = vec_dup (isis_instance_get (instance_index)->lsp_indices[li]);

  vec_sort_with_function (v, isis_lsp_id_sort_cmp);
  return v;
}

/* every second while there are LSPs: their lifetime runs out, the purges
 * go after ZeroAgeLifetime and the own LSPs are refreshed */
void
isis_ager (void)
{
  isis_main_t *im = &isis_main;
  f64 now = vlib_time_now (vlib_get_main ());
  u32 *delete = 0, *purge = 0, *refresh = 0;
  isis_lsp_t *lsp;

  pool_foreach (lsp, im->lsps)
    {
      isis_instance_t *inst = isis_instance_get (lsp->instance_index);

      if (lsp->expired)
	{
	  if (now - lsp->expire_time >= ISIS_ZERO_AGE_LIFETIME)
	    vec_add1 (delete, isis_lsp_index (lsp));
	}
      else if (lsp->is_self && now - lsp->install_time >= inst->lsp_refresh)
	vec_add1 (refresh, isis_lsp_index (lsp));
      else if (isis_lsp_lifetime (lsp, now) == 0)
	vec_add1 (purge, isis_lsp_index (lsp));
    }

  for (u32 i = 0; i < vec_len (delete); i++)
    isis_lsp_delete (isis_lsp_get (delete[i]));

  for (u32 i = 0; i < vec_len (purge); i++)
    isis_lsp_purge (isis_lsp_get (purge[i]));

  for (u32 i = 0; i < vec_len (refresh); i++)
    isis_lsp_refresh (isis_lsp_get (refresh[i]));

  vec_free (delete);
  vec_free (purge);
  vec_free (refresh);

  if (pool_elts (im->lsps))
    isis_timer_start (&im->ager_timer, ISIS_TIMER_AGER, 0, 1);
}
