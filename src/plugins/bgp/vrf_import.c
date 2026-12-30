/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* The routes which a VRF has from the others by their route targets. A route is
   imported with its next hop in the VRF it comes from. An imported route is
   not imported from there again. The received route targets count only in the
   default VRF: a peer of another one can not choose where its routes go. */

#include <bgp/evpn.h>

static bgp_vrf_rts_t *
bgp_vrf_rts_find (u32 table_id)
{
  bgp_vrf_rts_t *r;

  vec_foreach (r, bgp_main.vrf_rts)
    if (r->table_id == table_id)
      return r;
  return 0;
}

/* the attributes of the path outside its VRF, with a reference, ~0 if it does
   not leave it */
static u32
bgp_vrf_export_attr (u32 table_id, u32 attr_index)
{
  bgp_vrf_rts_t *r;
  bgp_attr_t a;
  u64 *ec, *rt;
  u32 n = 0;

  if (table_id == 0)
    {
      bgp_attr_lock (attr_index);
      return attr_index;
    }

  r = bgp_vrf_rts_find (table_id);
  if (r == 0 || vec_len (r->export_rts) == 0)
    return ~0;

  a = bgp_attr_dup (bgp_attr_get (attr_index));
  vec_foreach (ec, a.ext_communities)
    if (*ec >> 56 > BGP_EXT_COMMUNITY_AS4 || (*ec >> 48 & 0xff) != BGP_EXT_COMMUNITY_ROUTE_TARGET)
      a.ext_communities[n++] = *ec;
  if (a.ext_communities)
    vec_set_len (a.ext_communities, n);
  vec_foreach (rt, r->export_rts)
    if (!bgp_attr_has_ext_community (&a, *rt))
      vec_add1 (a.ext_communities, *rt);
  return bgp_attr_intern (&a);
}

static void
bgp_vrf_import_del (u32 table_id, bgp_prefix_t *from, u32 peer_index, u32 path_id)
{
  bgp_prefix_t pfx = *from;
  bgp_dest_t *d;
  bgp_path_t *path;

  pfx.table_id = table_id;
  d = bgp_dest_find (&pfx);
  if (d && (path = bgp_dest_path (d, peer_index, path_id, from->table_id)))
    bgp_dest_path_del (d, path);
}

/* the paths of the destination changed, those which may be used go into the
   other VRFs. It may add destinations, which moves the others. */
void
bgp_vrf_import_run (u32 dest_index)
{
  bgp_main_t *bm = &bgp_main;
  bgp_dest_t *d = bgp_dest_get (dest_index);
  bgp_prefix_t pfx = d->pfx;
  bgp_path_t *paths = d->paths, *path;
  bgp_vrf_rts_t *r;
  u64 *rt;

  if (vec_len (bm->vrf_rts) == 0 || pfx.af == BGP_AF_L2VPN_EVPN)
    return;

  vec_foreach (path, paths)
    {
      u32 attr_index = ~0;

      if (path->from_table != ~0)
	continue;
      if (bgp_path_is_usable (path))
	attr_index = bgp_vrf_export_attr (pfx.table_id, path->attr_index);

      vec_foreach (r, bm->vrf_rts)
	{
	  int match = 0;

	  if (r->table_id == pfx.table_id)
	    continue;
	  if (attr_index != ~0)
	    vec_foreach (rt, r->import_rts)
	      match |= bgp_evpn_rt_match (*rt, bgp_attr_get (attr_index));
	  if (match)
	    {
	      bgp_prefix_t to = pfx;

	      to.table_id = r->table_id;
	      bgp_rib_path_import (&to, path, pfx.table_id, attr_index);
	    }
	  else
	    bgp_vrf_import_del (r->table_id, &pfx, path->peer_index, path->path_id);
	}
      if (attr_index != ~0)
	bgp_attr_unlock (attr_index);
    }
}

/* the path of the peer goes away */
void
bgp_vrf_import_path_del (bgp_prefix_t *pfx, u32 peer_index, u32 path_id)
{
  bgp_vrf_rts_t *r;

  if (pfx->af == BGP_AF_L2VPN_EVPN)
    return;
  vec_foreach (r, bgp_main.vrf_rts)
    if (r->table_id != pfx->table_id)
      bgp_vrf_import_del (r->table_id, pfx, peer_index, path_id);
}

clib_error_t *
bgp_vrf_rts_set (u32 table_id, u64 *import_rts, u64 *export_rts)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vrf_rts_t *r = bgp_vrf_rts_find (table_id);

  if (bm->is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");
  if (table_id == 0 && vec_len (export_rts))
    return clib_error_return (0, "the routes of the default VRF have their own route targets");

  if (r == 0)
    {
      vec_add2 (bm->vrf_rts, r, 1);
      r->table_id = table_id;
    }
  vec_free (r->import_rts);
  vec_free (r->export_rts);
  r->import_rts = vec_dup (import_rts);
  r->export_rts = vec_dup (export_rts);
  /* all paths of all VRFs are looked at again */
  bgp_rib_queue_all ();
  return 0;
}

clib_error_t *
bgp_vrf_rts_del (u32 table_id)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vrf_rts_t *r = bgp_vrf_rts_find (table_id);
  bgp_dest_t *d;

  if (r == 0)
    return clib_error_return (0, "VRF %u has no route targets", table_id);

  pool_foreach (d, bm->dests)
    if (d->pfx.table_id == table_id)
      for (int i = vec_len (d->paths) - 1; i >= 0; i--)
	if (d->paths[i].from_table != ~0)
	  bgp_dest_path_del (d, d->paths + i);

  vec_free (r->import_rts);
  vec_free (r->export_rts);
  vec_del1 (bm->vrf_rts, r - bm->vrf_rts);
  bgp_rib_queue_all ();
  return 0;
}

/* before the RIB is disabled */
void
bgp_vrf_rts_del_all (void)
{
  bgp_main_t *bm = &bgp_main;
  clib_error_t *err;

  while (vec_len (bm->vrf_rts))
    {
      err = bgp_vrf_rts_del (bm->vrf_rts[0].table_id);
      clib_error_free (err);
    }
  vec_free (bm->vrf_rts);
}
