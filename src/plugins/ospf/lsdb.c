/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Link state database, RFC 2328 sections 12, 13.1, 13.2 and 14. */

#include <ospf/ospf.h>

static void
ospf_lsa_key (ospf_lsa_key_t *k, u32 instance_index, u32 area_index, u32 if_index, u8 type,
	      u32 ls_id, u32 adv_router)
{
  ospf_lsa_scope_t scope = ospf_lsa_type_scope (type);

  *k = (ospf_lsa_key_t) {
    .scope = area_index,
    .type = type,
    .ls_id = ls_id,
    .adv_router = adv_router,
  };

  if (scope == OSPF_LSA_SCOPE_AS)
    k->scope = OSPF_SCOPE_AS | instance_index;
  else if (scope == OSPF_LSA_SCOPE_LINK)
    k->scope = OSPF_SCOPE_LINK | if_index;
}

static ospf_lsa_t *
ospf_lsa_lookup_i (u32 instance_index, u32 area_index, u32 if_index, u8 type, u32 ls_id,
		   u32 adv_router)
{
  ospf_lsa_key_t k;
  uword *p;

  ospf_lsa_key (&k, instance_index, area_index, if_index, type, ls_id, adv_router);
  p = mhash_get (&ospf_main.lsa_by_key, &k);
  return p ? ospf_lsa_get (p[0]) : 0;
}

/* an LSA of the area or the AS scope */
ospf_lsa_t *
ospf_lsa_lookup (u32 instance_index, u32 area_index, u8 type, u32 ls_id, u32 adv_router)
{
  ASSERT (ospf_lsa_type_scope (type) != OSPF_LSA_SCOPE_LINK);
  return ospf_lsa_lookup_i (instance_index, area_index, ~0, type, ls_id, adv_router);
}

/* an LSA of any scope the interface is in */
ospf_lsa_t *
ospf_lsa_lookup_if (ospf_if_t *oif, u8 type, u32 ls_id, u32 adv_router)
{
  return ospf_lsa_lookup_i (oif->instance_index, oif->area_index, ospf_if_index (oif), type, ls_id,
			    adv_router);
}

ospf_lsa_t *
ospf_lsa_lookup_hdr (ospf_if_t *oif, ospf_lsa_header_t *h)
{
  return ospf_lsa_lookup_if (oif, h->type, h->ls_id.as_u32, h->adv_router.as_u32);
}

/* the LSAs of the type are exchanged over the interface, RFC 2328 section
 * 10.6, RFC 3101 section 2.3 */
int
ospf_if_lsa_type_ok (ospf_if_t *oif, u8 type)
{
  switch (type)
    {
    case OSPF_LSA_ROUTER:
    case OSPF_LSA_NETWORK:
    case OSPF_LSA_SUMMARY:
    case OSPF_LSA_ASBR_SUMMARY:
    case OSPF_LSA_OPAQUE_LINK:
    case OSPF_LSA_OPAQUE_AREA:
      return 1;

    case OSPF_LSA_NSSA:
      return ospf_if_area (oif)->nssa;

    case OSPF_LSA_EXTERNAL:
    case OSPF_LSA_OPAQUE_AS:
      return ospf_if_floods_as_scope (oif);

    default:
      return 0;
    }
}

/* opaque LSAs go only to neighbors which know them, RFC 5250 section 3.1 */
int
ospf_nbr_lsa_type_ok (ospf_nbr_t *nbr, u8 type)
{
  if (ospf_lsa_type_is_opaque (type) && nbr->options.o == 0)
    return 0;
  return ospf_if_lsa_type_ok (ospf_nbr_if (nbr), type);
}

static u16
ospf_hdr_age (ospf_lsa_header_t *h)
{
  /* the DoNotAge bit of demand circuits is not used */
  return clib_min (clib_net_to_host_u16 (h->age) & 0x7fff, OSPF_MAX_AGE);
}

u16
ospf_lsa_age (ospf_lsa_t *lsa, f64 now)
{
  f64 age = ospf_hdr_age (ospf_lsa_hdr (lsa)) + (now - lsa->install_time);

  return clib_min (age, OSPF_MAX_AGE);
}

int
ospf_lsa_is_maxage (ospf_lsa_t *lsa)
{
  return ospf_lsa_age (lsa, vlib_time_now (vlib_get_main ())) >= OSPF_MAX_AGE;
}

/* section 13.1, > 0 if a is more recent than b */
int
ospf_lsa_cmp_hdr (ospf_lsa_header_t *a, u16 age_a, ospf_lsa_header_t *b, u16 age_b)
{
  i32 seq_a = clib_net_to_host_u32 (a->seq), seq_b = clib_net_to_host_u32 (b->seq);
  u16 ck_a = clib_net_to_host_u16 (a->checksum), ck_b = clib_net_to_host_u16 (b->checksum);

  if (seq_a != seq_b)
    return seq_a > seq_b ? 1 : -1;

  if (ck_a != ck_b)
    return ck_a > ck_b ? 1 : -1;

  if ((age_a == OSPF_MAX_AGE) != (age_b == OSPF_MAX_AGE))
    return age_a == OSPF_MAX_AGE ? 1 : -1;

  if (age_a > age_b + OSPF_MAX_AGE_DIFF)
    return -1;
  if (age_b > age_a + OSPF_MAX_AGE_DIFF)
    return 1;

  return 0;
}

int
ospf_lsa_cmp (ospf_lsa_header_t *h, ospf_lsa_t *lsa)
{
  return ospf_lsa_cmp_hdr (h, ospf_hdr_age (h), ospf_lsa_hdr (lsa),
			   ospf_lsa_age (lsa, vlib_time_now (vlib_get_main ())));
}

/* Fletcher checksum of ISO 8473 annex C over the LSA without the age */
static void
ospf_fletcher (u8 *data, u32 len, i32 *c0, i32 *c1)
{
  i32 a = 0, b = 0;

  for (u32 i = 2; i < len; i++)
    {
      a = (a + data[i]) % 255;
      b = (b + a) % 255;
    }

  *c0 = a;
  *c1 = b;
}

u16
ospf_lsa_checksum (u8 *data, u32 len)
{
  ospf_lsa_header_t *h = (ospf_lsa_header_t *) data;
  /* position of the checksum in the summed bytes, which start after the age */
  u32 pos = STRUCT_OFFSET_OF (ospf_lsa_header_t, checksum) - 2;
  i32 c0, c1, x, y;

  h->checksum = 0;
  ospf_fletcher (data, len, &c0, &c1);

  x = ((i32) (len - 2 - pos - 1) * c0 - c1) % 255;
  if (x <= 0)
    x += 255;
  y = 510 - c0 - x;
  if (y > 255)
    y -= 255;

  h->checksum = clib_host_to_net_u16 (x << 8 | y);
  return h->checksum;
}

int
ospf_lsa_checksum_ok (u8 *data, u32 len)
{
  i32 c0, c1;

  ospf_fletcher (data, len, &c0, &c1);
  return c0 == 0 && c1 == 0;
}

static u32 **
ospf_lsa_scope_vec_ptr (u32 instance_index, u32 area_index, u32 if_index)
{
  if (if_index != ~0)
    return &ospf_if_get (if_index)->lsa_indices;
  if (area_index == ~0)
    return &ospf_instance_get (instance_index)->lsa_indices;
  return &ospf_area_get (area_index)->lsa_indices;
}

/* section 13.4 */
int
ospf_lsa_is_self (u32 instance_index, ospf_lsa_header_t *h)
{
  ospf_main_t *om = &ospf_main;
  ospf_instance_t *inst = ospf_instance_get (instance_index);
  ospf_if_t *oif;

  if (h->adv_router.as_u32 == inst->router_id.as_u32)
    return 1;

  if (h->type != OSPF_LSA_NETWORK)
    return 0;

  pool_foreach (oif, om->interfaces)
    if (oif->instance_index == instance_index && oif->state != OSPF_ISM_DOWN &&
	oif->addr.as_u32 == h->ls_id.as_u32)
      return 1;

  return 0;
}

void
ospf_lsa_header_copy (ospf_lsa_t *lsa, ospf_lsa_header_t *h, f64 now)
{
  *h = *ospf_lsa_hdr (lsa);
  h->age = clib_host_to_net_u16 (ospf_lsa_age (lsa, now));
}

static void
ospf_ager_start (void)
{
  ospf_main_t *om = &ospf_main;

  if (om->ager_timer == ~0)
    ospf_timer_start (&om->ager_timer, OSPF_TIMER_AGER, 0, 1);
}

/* the content of the LSAs differs, the header is not compared, the age of
 * a flushed LSA is */
static int
ospf_lsa_content_differs (u8 *a, u8 *b)
{
  u32 hlen = sizeof (ospf_lsa_header_t);

  if ((ospf_hdr_age ((ospf_lsa_header_t *) a) == OSPF_MAX_AGE) !=
      (ospf_hdr_age ((ospf_lsa_header_t *) b) == OSPF_MAX_AGE))
    return 1;

  if (((ospf_lsa_header_t *) a)->options.as_u8 != ((ospf_lsa_header_t *) b)->options.as_u8 ||
      vec_len (a) != vec_len (b))
    return 1;

  return memcmp (a + hlen, b + hlen, vec_len (a) - hlen) != 0;
}

/* if_index is the interface of an LSA of the link scope, ~0 for the other
 * ones */
ospf_lsa_t *
ospf_lsa_install (u32 instance_index, u32 area_index, u32 if_index, u8 *data)
{
  ospf_main_t *om = &ospf_main;
  ospf_lsa_header_t *h = (ospf_lsa_header_t *) data;
  vlib_main_t *vm = vlib_get_main ();
  ospf_lsa_scope_t scope = ospf_lsa_type_scope (h->type);
  ospf_lsa_t *lsa;
  ospf_lsa_key_t k;
  u32 **vec;
  u8 changed;

  if (scope == OSPF_LSA_SCOPE_AS)
    area_index = ~0;
  if (scope != OSPF_LSA_SCOPE_LINK)
    if_index = ~0;
  ASSERT (scope != OSPF_LSA_SCOPE_LINK || if_index != ~0);

  lsa = ospf_lsa_lookup_i (instance_index, area_index, if_index, h->type, h->ls_id.as_u32,
			   h->adv_router.as_u32);
  if (lsa)
    {
      changed = ospf_lsa_content_differs (lsa->data, data);
      ospf_rxmt_remove_all (lsa);
      vec_free (lsa->data);
    }
  else
    {
      changed = 1;
      pool_get_zero (om->lsas, lsa);
      lsa->instance_index = instance_index;
      lsa->area_index = area_index;
      lsa->if_index = if_index;
      vec = ospf_lsa_scope_vec_ptr (instance_index, area_index, if_index);
      lsa->scope_pos = vec_len (*vec);
      vec_add1 (*vec, ospf_lsa_index (lsa));
      ospf_lsa_key (&k, instance_index, area_index, if_index, h->type, h->ls_id.as_u32,
		    h->adv_router.as_u32);
      mhash_set (&om->lsa_by_key, &k, ospf_lsa_index (lsa), 0);
    }

  lsa->changed = changed;
  lsa->data = data;
  lsa->install_time = vlib_time_now (vm);
  lsa->rx_time = 0;
  lsa->is_self = ospf_lsa_is_self (instance_index, h);
  lsa->maxage_flooded = ospf_hdr_age (h) >= OSPF_MAX_AGE;
  ospf_ager_start ();
  ospf_spf_schedule (instance_index);

  return lsa;
}

void
ospf_lsa_delete (ospf_lsa_t *lsa)
{
  ospf_main_t *om = &ospf_main;
  ospf_lsa_header_t *h = ospf_lsa_hdr (lsa);
  u32 **scope = ospf_lsa_scope_vec_ptr (lsa->instance_index, lsa->area_index, lsa->if_index);
  u32 pos = lsa->scope_pos, last = vec_len (*scope) - 1;
  ospf_lsa_key_t k;

  ospf_rxmt_remove_all (lsa);
  ospf_spf_schedule (lsa->instance_index);

  ASSERT ((*scope)[pos] == ospf_lsa_index (lsa));

  if (pos != last)
    {
      (*scope)[pos] = (*scope)[last];
      ospf_lsa_get ((*scope)[pos])->scope_pos = pos;
    }

  vec_set_len (*scope, last);

  ospf_lsa_key (&k, lsa->instance_index, lsa->area_index, lsa->if_index, h->type, h->ls_id.as_u32,
		h->adv_router.as_u32);
  mhash_unset (&om->lsa_by_key, &k, 0);
  vec_free (lsa->data);
  pool_put (om->lsas, lsa);
}

void
ospf_rxmt_add (ospf_nbr_t *nbr, ospf_lsa_t *lsa)
{
  u32 index = ospf_lsa_index (lsa);

  if (vec_search (nbr->rxmt, index) != ~0)
    return;

  vec_add1 (nbr->rxmt, index);
  lsa->n_rxmt++;

  if (nbr->timers[OSPF_NBR_TIMER_RXMT] == ~0)
    ospf_timer_start (&nbr->timers[OSPF_NBR_TIMER_RXMT], OSPF_TIMER_NBR_RXMT, ospf_nbr_index (nbr),
		      ospf_nbr_if (nbr)->rxmt_interval);
}

int
ospf_rxmt_remove (ospf_nbr_t *nbr, ospf_lsa_t *lsa)
{
  /* coverity[overflow_assign] - ~0 means not found */
  u32 pos = vec_search (nbr->rxmt, ospf_lsa_index (lsa));
  if (pos == ~0)
    return 0;

  vec_del1 (nbr->rxmt, pos);
  lsa->n_rxmt--;
  return 1;
}

void
ospf_rxmt_remove_all (ospf_lsa_t *lsa)
{
  ospf_main_t *om = &ospf_main;
  ospf_nbr_t *nbr;

  if (lsa->n_rxmt == 0)
    return;

  pool_foreach (nbr, om->neighbors)
    if (ospf_rxmt_remove (nbr, lsa) && lsa->n_rxmt == 0)
      break;
}

void
ospf_rxmt_clear (ospf_nbr_t *nbr)
{
  for (u32 i = 0; i < vec_len (nbr->rxmt); i++)
    ospf_lsa_get (nbr->rxmt[i])->n_rxmt--;
  vec_reset_length (nbr->rxmt);
}

/* a neighbor in the scope is in state Exchange or Loading */
int
ospf_any_nbr_exchanging (u32 instance_index, u32 area_index)
{
  ospf_main_t *om = &ospf_main;
  ospf_nbr_t *nbr;

  pool_foreach (nbr, om->neighbors)
    {
      ospf_if_t *oif = ospf_nbr_if (nbr);

      if (oif->instance_index != instance_index ||
	  (area_index != ~0 && oif->area_index != area_index))
	continue;

      if (nbr->state == OSPF_NSM_EXCHANGE || nbr->state == OSPF_NSM_LOADING)
	return 1;
    }

  return 0;
}

/* section 14, called every second */
void
ospf_ager (void)
{
  ospf_main_t *om = &ospf_main;
  f64 now = vlib_time_now (vlib_get_main ());
  u32 *refresh = 0, *expired = 0;
  ospf_lsa_t *lsa;

  pool_foreach (lsa, om->lsas)
    {
      u16 age = ospf_lsa_age (lsa, now);

      if (age >= OSPF_MAX_AGE)
	vec_add1 (expired, ospf_lsa_index (lsa));
      else if (lsa->is_self && age >= OSPF_LS_REFRESH_TIME)
	vec_add1 (refresh, ospf_lsa_index (lsa));
    }

  for (u32 i = 0; i < vec_len (refresh); i++)
    ospf_lsa_refresh (ospf_lsa_get (refresh[i]));

  for (u32 i = 0; i < vec_len (expired); i++)
    {
      lsa = ospf_lsa_get (expired[i]);

      if (lsa->maxage_flooded == 0)
	{
	  lsa->maxage_flooded = 1;
	  ospf_flood (lsa, 0, 0);
	}

      /* section 14: gone once acknowledged by all and not being exchanged */
      if (lsa->n_rxmt == 0 && ospf_any_nbr_exchanging (lsa->instance_index, lsa->area_index) == 0)
	{
	  ospf_lsa_header_t h = *ospf_lsa_hdr (lsa);
	  u32 instance_index = lsa->instance_index, area_index = lsa->area_index;
	  int is_self = lsa->is_self;

	  ospf_lsa_delete (lsa);

	  /* our own LSA which was flushed, e.g. at the wrap of the sequence
	   * number, comes back if it is still wanted */
	  if (is_self &&
	      h.adv_router.as_u32 == ospf_instance_get (instance_index)->router_id.as_u32)
	    {
	      if (h.type == OSPF_LSA_ROUTER)
		ospf_router_lsa_schedule (ospf_area_get (area_index));
	      else if (h.type == OSPF_LSA_NETWORK)
		{
		  ospf_if_t *oif;

		  pool_foreach (oif, om->interfaces)
		    if (oif->instance_index == instance_index &&
			oif->addr.as_u32 == h.ls_id.as_u32 && oif->state != OSPF_ISM_DOWN)
		      ospf_network_lsa_schedule (oif);
		}
	    }
	}
    }

  vec_free (refresh);
  vec_free (expired);

  if (pool_elts (om->lsas))
    ospf_ager_start ();
}
