/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

#include <stddef.h>

#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <cnat/cnat_translation.h>
#include <cnat/cnat_session.h>
#include <cnat/cnat_client.h>
#include <cnat/cnat_snat_policy.h>
#include <cnat/cnat_src_policy.h>
#include <cnat/cnat_types.h>

#include <vnet/ip/ip_types_api.h>

#include <vnet/fib/fib_table.h>

#include <vpp/app/version.h>

#include <vlibapi/api.h>
#include <vlibmemory/api.h>

/* define message IDs */
#include <vnet/format_fns.h>
#include <cnat/cnat.api_enum.h>
#include <cnat/cnat.api_types.h>

STATIC_ASSERT ((int) CNAT_TRANSLATION_ALLOC_PORT == (int) CNAT_TR_FLAG_ALLOCATE_PORT,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_TRANSLATION_NO_RETURN_SESSION == (int) CNAT_TR_FLAG_NO_RETURN_SESSION,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_TRANSLATION_NO_CLIENT == (int) CNAT_TR_FLAG_NO_CLIENT,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_TRANSLATION_AUTO_FIB == (int) CNAT_TR_FLAG_AUTO_FIB,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_EPT_NO_NAT == (int) CNAT_TRK_FLAG_NO_NAT, "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_EPT_ACTIVE == (int) CNAT_TRK_ACTIVE, "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_EPT_DRAIN == (int) CNAT_TRK_FLAG_DRAIN, "cnat api enum mismatch");

STATIC_ASSERT ((int) CNAT_METRICS_F_NONE == (int) CNAT_METRICS_NONE, "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_METRICS_F_TRANSLATION == (int) CNAT_METRICS_TRANSLATION,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_METRICS_F_BACKEND == (int) CNAT_METRICS_BACKEND,
	       "cnat api enum mismatch");

STATIC_ASSERT ((int) CNAT_LB_TYPE_DEFAULT == (int) CNAT_LB_DEFAULT, "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_LB_TYPE_MAGLEV == (int) CNAT_LB_MAGLEV, "cnat api enum mismatch");

STATIC_ASSERT ((int) CNAT_POLICY_INCLUDE_V4 == (int) CNAT_SNAT_IF_MAP_INCLUDE_V4,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_POLICY_INCLUDE_V6 == (int) CNAT_SNAT_IF_MAP_INCLUDE_V6,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_POLICY_POD == (int) CNAT_SNAT_IF_MAP_INCLUDE_POD,
	       "cnat api enum mismatch");

STATIC_ASSERT ((int) CNAT_POLICY_NONE == (int) CNAT_SNAT_POLICY_NONE, "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_POLICY_IF_PFX == (int) CNAT_SNAT_POLICY_IF_PFX, "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_POLICY_K8S == (int) CNAT_SNAT_POLICY_K8S, "cnat api enum mismatch");

STATIC_ASSERT ((int) CNAT_SNAT_POLICY_F_NONE == (int) CNAT_SNAT_POLICY_FLAG_NONE,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_SNAT_POLICY_F_BUFFER_NEXT == (int) CNAT_SNAT_POLICY_FLAG_BUFFER_NEXT,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_SNAT_POLICY_F_NO_CLIENT == (int) CNAT_SNAT_POLICY_FLAG_NO_CLIENT,
	       "cnat api enum mismatch");
STATIC_ASSERT ((int) CNAT_SNAT_POLICY_F_USE_AS_DEFAULT ==
		 (int) CNAT_SNAT_POLICY_FLAG_USE_AS_DEFAULT,
	       "cnat api enum mismatch");

/**
 * Base message ID fot the plugin
 */
static u32 cnat_base_msg_id;

#define REPLY_MSG_ID_BASE cnat_base_msg_id

#include <vlibapi/api_helper_macros.h>

static void
vl_api_feature_cnat_enable_disable_t_handler (vl_api_feature_cnat_enable_disable_t *mp)
{
  vl_api_feature_cnat_enable_disable_reply_t *rmp;
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);

  rv = cnat_sw_interface_enable_disable (ntohl (mp->sw_if_index), mp->enable_disable);

  BAD_SW_IF_INDEX_LABEL;

  REPLY_MACRO (VL_API_FEATURE_CNAT_ENABLE_DISABLE_REPLY);
}

static flow_hash_config_t
cnat_flow_hash_config_decode (vl_api_ip_flow_hash_config_v2_t in)
{
  u32 v = clib_net_to_host_u32 (in);
  flow_hash_config_t out = 0;

  if (v & IP_API_V2_FLOW_HASH_SRC_IP)
    out |= IP_FLOW_HASH_SRC_ADDR;
  if (v & IP_API_V2_FLOW_HASH_DST_IP)
    out |= IP_FLOW_HASH_DST_ADDR;
  if (v & IP_API_V2_FLOW_HASH_SRC_PORT)
    out |= IP_FLOW_HASH_SRC_PORT;
  if (v & IP_API_V2_FLOW_HASH_DST_PORT)
    out |= IP_FLOW_HASH_DST_PORT;
  if (v & IP_API_V2_FLOW_HASH_PROTO)
    out |= IP_FLOW_HASH_PROTO;
  if (v & IP_API_V2_FLOW_HASH_REVERSE)
    out |= IP_FLOW_HASH_REVERSE_SRC_DST;
  if (v & IP_API_V2_FLOW_HASH_SYMETRIC)
    out |= IP_FLOW_HASH_SYMMETRIC;
  if (v & IP_API_V2_FLOW_HASH_FLOW_LABEL)
    out |= IP_FLOW_HASH_FL;
  if (v & IP_API_V2_FLOW_HASH_GTPV1_TEID)
    out |= IP_FLOW_HASH_GTPV1_TEID;
  return out;
}

static vl_api_ip_flow_hash_config_v2_t
cnat_flow_hash_config_encode (flow_hash_config_t in)
{
  u32 out = 0;

  if (in & IP_FLOW_HASH_SRC_ADDR)
    out |= IP_API_V2_FLOW_HASH_SRC_IP;
  if (in & IP_FLOW_HASH_DST_ADDR)
    out |= IP_API_V2_FLOW_HASH_DST_IP;
  if (in & IP_FLOW_HASH_SRC_PORT)
    out |= IP_API_V2_FLOW_HASH_SRC_PORT;
  if (in & IP_FLOW_HASH_DST_PORT)
    out |= IP_API_V2_FLOW_HASH_DST_PORT;
  if (in & IP_FLOW_HASH_PROTO)
    out |= IP_API_V2_FLOW_HASH_PROTO;
  if (in & IP_FLOW_HASH_REVERSE_SRC_DST)
    out |= IP_API_V2_FLOW_HASH_REVERSE;
  if (in & IP_FLOW_HASH_SYMMETRIC)
    out |= IP_API_V2_FLOW_HASH_SYMETRIC;
  if (in & IP_FLOW_HASH_FL)
    out |= IP_API_V2_FLOW_HASH_FLOW_LABEL;
  if (in & IP_FLOW_HASH_GTPV1_TEID)
    out |= IP_API_V2_FLOW_HASH_GTPV1_TEID;
  return (vl_api_ip_flow_hash_config_v2_t) clib_host_to_net_u32 (out);
}

static int
cnat_endpoint_decode (const vl_api_cnat_endpoint_t * in,
		      cnat_endpoint_t * out)
{
  int rv = 0;
  clib_memset (out, 0, sizeof (*out));
  out->ce_port = clib_net_to_host_u16 (in->port);
  out->ce_sw_if_index = clib_net_to_host_u32 (in->sw_if_index);
  out->ce_fib_idx = CNAT_FIB_TABLE;
  out->ce_flags = 0;
  if (out->ce_sw_if_index == INDEX_INVALID)
    ip_address_decode2 (&in->addr, &out->ce_ip);
  else
    {
      if (!vnet_sw_if_index_is_api_valid (out->ce_sw_if_index))
	return VNET_API_ERROR_INVALID_SW_IF_INDEX;
      rv = ip_address_family_decode (in->if_af, &out->ce_ip.version);
    }
  return rv;
}

static int
cnat_endpoint_tuple_decode (const vl_api_cnat_endpoint_tuple_t * in,
			    cnat_endpoint_tuple_t * out)
{
  int rv = 0;
  clib_memset (out, 0, sizeof (*out));
  rv = cnat_endpoint_decode (&in->src_ep, &out->src_ep);
  if (rv)
    return rv;
  rv = cnat_endpoint_decode (&in->dst_ep, &out->dst_ep);
  if (out->src_ep.ce_sw_if_index == INDEX_INVALID && ip_address_is_zero (&out->src_ep.ce_ip))
    {
      out->src_ep.ce_ip.version = out->dst_ep.ce_ip.version;
      out->src_ep.ce_fib_idx = INDEX_INVALID;
    }
  out->ep_flags = in->flags & (CNAT_EPT_NO_NAT | CNAT_EPT_DRAIN);
  out->weight = 1;
  return rv;
}

static void
cnat_endpoint_encode (const cnat_endpoint_t * in,
		      vl_api_cnat_endpoint_t * out)
{
  out->port = clib_net_to_host_u16 (in->ce_port);
  out->sw_if_index = clib_net_to_host_u32 (in->ce_sw_if_index);
  out->if_af = ip_address_family_encode (in->ce_ip.version);
  if (in->ce_flags & CNAT_EP_FLAG_RESOLVED)
    ip_address_encode2 (&in->ce_ip, &out->addr);
  else
    clib_memset (&out->addr, 0, sizeof (out->addr));
}

static void
cnat_5tuple_encode (const cnat_5tuple_t *in, vl_api_cnat_5tuple_t *out)
{
  out->port[VLIB_RX] = clib_net_to_host_u16 (in->port[VLIB_RX]);
  out->port[VLIB_TX] = clib_net_to_host_u16 (in->port[VLIB_TX]);
  ip_address_encode (&in->ip[VLIB_RX], IP46_TYPE_ANY, &out->addr[VLIB_RX]);
  ip_address_encode (&in->ip[VLIB_TX], IP46_TYPE_ANY, &out->addr[VLIB_TX]);
  out->ip_proto = ip_proto_encode (in->iproto);
}

static void
vl_api_cnat_translation_update_t_handler (vl_api_cnat_translation_update_t
					  * mp)
{
  vl_api_cnat_translation_update_reply_t *rmp;
  cnat_endpoint_t vip;
  cnat_endpoint_tuple_t *paths = NULL, *path;
  ip_protocol_t ip_proto;
  u32 id = ~0;
  u8 flags;
  int rv = 0;
  u32 pi, n_paths;
  cnat_lb_type_t lb_type;
  flow_hash_config_t flow_hash_config = 0;

  rv = ip_proto_decode (mp->translation.ip_proto, &ip_proto);

  if (rv)
    goto done;

  n_paths = clib_net_to_host_u32 (mp->translation.n_paths);
  vec_validate (paths, n_paths - 1);

  for (pi = 0; pi < n_paths; pi++)
    {
      path = &paths[pi];
      rv = cnat_endpoint_tuple_decode (&mp->translation.paths[pi], path);
      if (rv)
	goto done;
    }

  rv = cnat_endpoint_decode (&mp->translation.vip, &vip);
  if (rv)
    goto done;

  flags = mp->translation.flags;
  if (!mp->translation.is_real_ip)
    flags |= CNAT_TR_FLAG_EXCLUSIVE;

  lb_type = (cnat_lb_type_t) mp->translation.lb_type;
  flow_hash_config = cnat_flow_hash_config_decode (mp->translation.flow_hash_config);
  id = cnat_translation_update (&vip, ip_proto, paths, flags, lb_type,
				flow_hash_config);

  vec_free (paths);

done:
  REPLY_MACRO2 (VL_API_CNAT_TRANSLATION_UPDATE_REPLY,
  ({
    rmp->id = htonl (id);
  }));
}

static int
cnat_endpoint_parse_v2 (const vl_api_cnat_endpoint_v2_t *in, cnat_endpoint_t *out,
			u32 *fib_table_out)
{
  int rv = 0;

  clib_memset (out, 0, sizeof (*out));
  *fib_table_out = clib_net_to_host_u32 (in->fib_table);
  out->ce_port = clib_net_to_host_u16 (in->port);
  out->ce_sw_if_index = clib_net_to_host_u32 (in->sw_if_index);
  out->ce_flags = 0;

  if (out->ce_sw_if_index == INDEX_INVALID)
    ip_address_decode2 (&in->addr, &out->ce_ip);
  else
    {
      if (!vnet_sw_if_index_is_api_valid (out->ce_sw_if_index))
	return VNET_API_ERROR_INVALID_SW_IF_INDEX;
      rv = ip_address_family_decode (in->if_af, &out->ce_ip.version);
    }

  return rv;
}

typedef struct cnat_auto_fib_lock_t_
{
  u32 fib_idx;
  fib_protocol_t fproto;
} cnat_auto_fib_lock_t;

static int
cnat_endpoint_resolve_fib_v2 (cnat_endpoint_t *ep, u32 fib_table, bool auto_fib,
			      cnat_auto_fib_lock_t **auto_locks)
{
  fib_protocol_t fproto = ip_address_family_to_fib_proto (ep->ce_ip.version);

  if (fib_table == (u32) ~0)
    {
      ep->ce_fib_idx = INDEX_INVALID;
      return 0;
    }
  if (fib_table == 0)
    {
      if (ep->ce_sw_if_index != INDEX_INVALID)
	ep->ce_fib_idx = fib_table_get_index_for_sw_if_index (fproto, ep->ce_sw_if_index);
      else
	ep->ce_fib_idx = CNAT_FIB_TABLE;
    }
  else
    {
      u32 fib_idx = fib_table_find (fproto, fib_table);
      if (fib_idx == (u32) ~0)
	{
	  if (!auto_fib)
	    return VNET_API_ERROR_NO_SUCH_FIB;
	  fib_idx = fib_table_find_or_create_and_lock (fproto, fib_table, cnat_fib_source);
	  cnat_auto_fib_lock_t lk = {
	    .fib_idx = fib_idx,
	    .fproto = fproto,
	  };
	  vec_add1 (*auto_locks, lk);
	}
      ep->ce_fib_idx = fib_idx;
    }

  return 0;
}

static void
cnat_endpoint_encode_v2 (const cnat_endpoint_t *in, vl_api_cnat_endpoint_v2_t *out)
{
  fib_protocol_t fproto = ip_address_family_to_fib_proto (in->ce_ip.version);
  u32 fib_table =
    (in->ce_fib_idx == INDEX_INVALID) ? 0 : fib_table_get_table_id (in->ce_fib_idx, fproto);

  out->fib_table = clib_host_to_net_u32 (fib_table);
  out->port = clib_host_to_net_u16 (in->ce_port);
  out->sw_if_index = clib_net_to_host_u32 (in->ce_sw_if_index);
  out->if_af = ip_address_family_encode (in->ce_ip.version);
  if (in->ce_flags & CNAT_EP_FLAG_RESOLVED)
    ip_address_encode2 (&in->ce_ip, &out->addr);
  else
    clib_memset (&out->addr, 0, sizeof (out->addr));
}

#define CNAT_API_TRANSLATION_USER_FLAGS                                                            \
  (CNAT_TRANSLATION_ALLOC_PORT | CNAT_TRANSLATION_NO_RETURN_SESSION | CNAT_TRANSLATION_NO_CLIENT | \
   CNAT_TRANSLATION_AUTO_FIB)

static void
vl_api_cnat_translation_update_v2_t_handler (vl_api_cnat_translation_update_v2_t *mp)
{
  vl_api_cnat_translation_update_v2_reply_t *rmp;
  cnat_endpoint_t vip;
  cnat_endpoint_tuple_t *paths = NULL, *path;
  cnat_auto_fib_lock_t *auto_locks = NULL, *lk;
  u32 vip_fib_table = 0;
  u32 *src_fib_tables = NULL, *dst_fib_tables = NULL;
  ip_protocol_t ip_proto;
  u32 id = ~0;
  u8 flags, api_flags;
  bool auto_fib;
  int rv = 0;
  u32 pi, n_paths;
  cnat_lb_type_t lb_type;
  flow_hash_config_t flow_hash_config = 0;

  rv = ip_proto_decode (mp->translation.ip_proto, &ip_proto);
  if (rv)
    goto done;

  if (mp->translation.lb_type > CNAT_LB_TYPE_MAGLEV)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto done;
    }
  lb_type = (cnat_lb_type_t) mp->translation.lb_type;

  api_flags = mp->translation.flags & CNAT_API_TRANSLATION_USER_FLAGS;
  auto_fib = (api_flags & CNAT_TRANSLATION_AUTO_FIB) != 0;

  rv = cnat_endpoint_parse_v2 (&mp->translation.vip, &vip, &vip_fib_table);
  if (rv)
    goto done;

  n_paths = clib_net_to_host_u32 (mp->translation.n_paths);
  if (n_paths)
    {
      vec_validate (paths, n_paths - 1);
      vec_validate (src_fib_tables, n_paths - 1);
      vec_validate (dst_fib_tables, n_paths - 1);
    }

  for (pi = 0; pi < n_paths; pi++)
    {
      const vl_api_cnat_endpoint_tuple_v2_t *in_p = &mp->translation.paths[pi];
      path = &paths[pi];

      rv = cnat_endpoint_parse_v2 (&in_p->src_ep, &path->src_ep, &src_fib_tables[pi]);
      if (rv)
	goto done;
      rv = cnat_endpoint_parse_v2 (&in_p->dst_ep, &path->dst_ep, &dst_fib_tables[pi]);
      if (rv)
	goto done;

      /* Enforce AF consistency between VIP, backend dst_ep, and non-empty src_ep */
      if (path->dst_ep.ce_ip.version != vip.ce_ip.version)
	{
	  rv = VNET_API_ERROR_INVALID_VALUE;
	  goto done;
	}
      if (path->src_ep.ce_sw_if_index == INDEX_INVALID && ip_address_is_zero (&path->src_ep.ce_ip))
	{
	  /* Normalize omitted src_ep AF and mark ce_fib_idx unset (INDEX_INVALID) */
	  path->src_ep.ce_ip.version = vip.ce_ip.version;
	  src_fib_tables[pi] = (u32) ~0;
	}
      else if (path->src_ep.ce_ip.version != vip.ce_ip.version)
	{
	  rv = VNET_API_ERROR_INVALID_VALUE;
	  goto done;
	}
      /* Fixed non-zero SNAT source port collides across concurrent flows unless return session is
       * disabled */
      if (path->src_ep.ce_port != 0 && !(api_flags & CNAT_TRANSLATION_NO_RETURN_SESSION))
	{
	  rv = VNET_API_ERROR_INVALID_VALUE;
	  goto done;
	}

      path->ep_flags = in_p->flags & (CNAT_EPT_NO_NAT | CNAT_EPT_DRAIN);
      path->weight = in_p->weight ? in_p->weight : 1;
    }

  /* Verify or auto-create (with temporary cnat_fib_source lock) all referenced non-zero FIB tables
   */
  rv = cnat_endpoint_resolve_fib_v2 (&vip, vip_fib_table, auto_fib, &auto_locks);
  if (rv)
    goto done;
  for (pi = 0; pi < n_paths; pi++)
    {
      rv =
	cnat_endpoint_resolve_fib_v2 (&paths[pi].src_ep, src_fib_tables[pi], auto_fib, &auto_locks);
      if (rv)
	goto done;
      rv =
	cnat_endpoint_resolve_fib_v2 (&paths[pi].dst_ep, dst_fib_tables[pi], auto_fib, &auto_locks);
      if (rv)
	goto done;
    }

  flags = api_flags;
  if (!mp->translation.is_real_ip)
    flags |= CNAT_TR_FLAG_EXCLUSIVE;

  flow_hash_config = cnat_flow_hash_config_decode (mp->translation.flow_hash_config);
  id = cnat_translation_update (&vip, ip_proto, paths, flags, lb_type, flow_hash_config);

done:
  vec_foreach (lk, auto_locks)
    fib_table_unlock (lk->fib_idx, lk->fproto, cnat_fib_source);
  vec_free (auto_locks);
  vec_free (src_fib_tables);
  vec_free (dst_fib_tables);
  vec_free (paths);
  REPLY_MACRO2 (VL_API_CNAT_TRANSLATION_UPDATE_V2_REPLY, ({ rmp->id = htonl (id); }));
}

static void
vl_api_cnat_translation_del_t_handler (vl_api_cnat_translation_del_t * mp)
{
  vl_api_cnat_translation_del_reply_t *rmp;
  int rv;

  rv = cnat_translation_delete (ntohl (mp->id), (u32) ~0);

  REPLY_MACRO (VL_API_CNAT_TRANSLATION_DEL_REPLY);
}

typedef struct cnat_dump_walk_ctx_t_
{
  vl_api_registration_t *rp;
  u32 context;
} cnat_dump_walk_ctx_t;

static walk_rc_t
cnat_translation_send_details (u32 cti, void *args)
{
  vl_api_cnat_translation_details_t *mp;
  cnat_dump_walk_ctx_t *ctx;
  cnat_ep_trk_t *trk;
  index_t *trk_index;
  vl_api_cnat_endpoint_tuple_t *path;
  size_t msg_size;
  cnat_translation_t *ct;
  u32 n_paths;

  ctx = args;
  ct = cnat_translation_get (cti);
  n_paths = vec_len (ct->ct_paths_indexes);
  msg_size = sizeof (*mp) + sizeof (mp->translation.paths[0]) * n_paths;

  mp = vl_msg_api_alloc_zero (msg_size);
  mp->_vl_msg_id = ntohs (VL_API_CNAT_TRANSLATION_DETAILS + cnat_base_msg_id);

  /* fill in the message */
  mp->context = ctx->context;
  mp->translation.n_paths = clib_host_to_net_u32 (n_paths);
  mp->translation.id = clib_host_to_net_u32 (cti);
  cnat_endpoint_encode (&ct->ct_vip, &mp->translation.vip);
  mp->translation.ip_proto = ip_proto_encode (ct->ct_proto);
  mp->translation.lb_type = (vl_api_cnat_lb_type_t) ct->lb_type;

  path = mp->translation.paths;
  vec_foreach (trk_index, ct->ct_paths_indexes)
    {
      trk = &cnat_ep_trk_pool[*trk_index];
      cnat_endpoint_encode (&trk->ct_ep[VLIB_TX], &path->dst_ep);
      cnat_endpoint_encode (&trk->ct_ep[VLIB_RX], &path->src_ep);
      path->flags = trk->ct_flags;
      path++;
    }

  vl_api_send_msg (ctx->rp, (u8 *) mp);

  return (WALK_CONTINUE);
}

static void
vl_api_cnat_translation_dump_t_handler (vl_api_cnat_translation_dump_t * mp)
{
  vl_api_registration_t *rp;

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (rp == 0)
    return;

  cnat_dump_walk_ctx_t ctx = {
    .rp = rp,
    .context = mp->context,
  };

  cnat_translation_walk (cnat_translation_send_details, &ctx);
}

static walk_rc_t
cnat_translation_v2_send_details (u32 cti, void *args)
{
  vl_api_cnat_translation_v2_details_t *mp;
  cnat_dump_walk_ctx_t *ctx = args;
  cnat_ep_trk_t *trk;
  index_t *trk_index;
  vl_api_cnat_endpoint_tuple_v2_t *path;
  cnat_translation_t *ct = cnat_translation_get (cti);
  u32 n_paths = vec_len (ct->ct_paths_indexes);
  size_t msg_size = sizeof (*mp) + sizeof (mp->translation.paths[0]) * n_paths;

  mp = vl_msg_api_alloc_zero (msg_size);
  mp->_vl_msg_id = ntohs (VL_API_CNAT_TRANSLATION_V2_DETAILS + cnat_base_msg_id);
  mp->context = ctx->context;
  mp->translation.flags = ct->flags & CNAT_API_TRANSLATION_USER_FLAGS;
  mp->translation.is_real_ip = !(ct->flags & CNAT_TR_FLAG_EXCLUSIVE);
  mp->translation.n_paths = clib_host_to_net_u32 (n_paths);
  mp->translation.id = clib_host_to_net_u32 (cti);
  mp->translation.flow_hash_config = cnat_flow_hash_config_encode (ct->fhc);
  cnat_endpoint_encode_v2 (&ct->ct_vip, &mp->translation.vip);
  mp->translation.ip_proto = ip_proto_encode (ct->ct_proto);
  mp->translation.lb_type = (vl_api_cnat_lb_type_t) ct->lb_type;

  path = mp->translation.paths;
  vec_foreach (trk_index, ct->ct_paths_indexes)
    {
      trk = &cnat_ep_trk_pool[*trk_index];
      cnat_endpoint_encode_v2 (&trk->ct_ep[VLIB_TX], &path->dst_ep);
      cnat_endpoint_encode_v2 (&trk->ct_ep[VLIB_RX], &path->src_ep);
      path->trk_index = clib_host_to_net_u32 (*trk_index);
      path->flags = trk->ct_flags & (CNAT_EPT_NO_NAT | CNAT_EPT_ACTIVE | CNAT_EPT_DRAIN);
      path->weight = trk->ct_weight ? trk->ct_weight : 1;
      path++;
    }

  vl_api_send_msg (ctx->rp, (u8 *) mp);
  return (WALK_CONTINUE);
}

static void
vl_api_cnat_translation_v2_dump_t_handler (vl_api_cnat_translation_v2_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  if (rp == 0)
    return;

  cnat_dump_walk_ctx_t ctx = {
    .rp = rp,
    .context = mp->context,
  };

  cnat_translation_walk (cnat_translation_v2_send_details, &ctx);
}

static walk_rc_t
cnat_session_send_details (const cnat_session_t * session, void *args)
{
  vl_api_cnat_session_details_t *mp;
  cnat_dump_walk_ctx_t *ctx;

  ctx = args;

  mp = vl_msg_api_alloc_zero (sizeof (*mp));
  mp->_vl_msg_id = ntohs (VL_API_CNAT_SESSION_DETAILS + cnat_base_msg_id);

  /* fill in the message */
  mp->context = ctx->context;

  cnat_5tuple_encode (&session->key.cs_5tuple, &mp->session.tuple);
  mp->session.ts_index = clib_host_to_net_u32 (session->value.cs_session_index);
  mp->session.flags = clib_host_to_net_u32 (session->value.cs_flags);

  vl_api_send_msg (ctx->rp, (u8 *) mp);

  return (WALK_CONTINUE);
}

static void
vl_api_cnat_session_dump_t_handler (vl_api_cnat_session_dump_t * mp)
{
  vl_api_registration_t *rp;

  rp = vl_api_client_index_to_registration (mp->client_index);
  if (rp == 0)
    return;

  cnat_dump_walk_ctx_t ctx = {
    .rp = rp,
    .context = mp->context,
  };

  cnat_session_walk (cnat_session_send_details, &ctx);
}

static void
vl_api_cnat_session_purge_t_handler (vl_api_cnat_session_purge_t * mp)
{
  vl_api_cnat_session_purge_reply_t *rmp;
  int rv;

  cnat_client_throttle_pool_process ();
  rv = cnat_session_purge ();

  REPLY_MACRO (VL_API_CNAT_SESSION_PURGE_REPLY);
}

static void
vl_api_cnat_get_snat_addresses_t_handler (vl_api_cnat_get_snat_addresses_t
					  * mp)
{
  vl_api_cnat_get_snat_addresses_reply_t *rmp;
  cnat_snat_policy_entry_t *cpe = cnat_snat_policy_entry_get_default ();
  int rv = cpe ? 0 : VNET_API_ERROR_FEATURE_DISABLED;

  /* clang-format off */
  REPLY_MACRO2 (
    VL_API_CNAT_GET_SNAT_ADDRESSES_REPLY, ({
      if (cpe)
        {
	  ip6_address_encode (&ip_addr_v6 (&cpe->snat_ip6.ce_ip), rmp->snat_ip6);
	  ip4_address_encode (&ip_addr_v4 (&cpe->snat_ip4.ce_ip), rmp->snat_ip4);
	  rmp->sw_if_index = clib_host_to_net_u32 (cpe->snat_ip6.ce_sw_if_index);
	}
    }));
  /* clang-format on */
}

static void
vl_api_cnat_snat_addresses_dump_t_handler (vl_api_cnat_snat_addresses_dump_t *mp)
{
  cnat_snat_policy_main_t *cpm = &cnat_snat_policy_main;
  cnat_snat_policy_entry_t *cpe = 0;
  vl_api_registration_t *reg;

  u16 msg_id;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  msg_id = ntohs (VL_API_CNAT_SNAT_ADDRESSES_DETAILS + cnat_base_msg_id);

  pool_foreach (cpe, cpm->snat_policies_pool)
    {
    vl_api_cnat_snat_addresses_details_t *rmp;
    rmp = vl_msg_api_alloc (sizeof (*rmp));
    if (!rmp)
	break;

    rmp->_vl_msg_id = msg_id;
    rmp->context = mp->context;
    rmp->fwd_table_id4 =
      clib_host_to_net_u32 (fib_table_get_table_id (cpe->fwd_fib_index4, FIB_PROTOCOL_IP4));
    rmp->fwd_table_id6 =
      clib_host_to_net_u32 (fib_table_get_table_id (cpe->fwd_fib_index6, FIB_PROTOCOL_IP6));
    rmp->ret_table_id4 =
      clib_host_to_net_u32 (fib_table_get_table_id (cpe->ret_fib_index4, FIB_PROTOCOL_IP4));
    rmp->ret_table_id6 =
      clib_host_to_net_u32 (fib_table_get_table_id (cpe->ret_fib_index6, FIB_PROTOCOL_IP6));
    ip6_address_encode (&ip_addr_v6 (&cpe->snat_ip6.ce_ip), rmp->snat_ip6);
    ip4_address_encode (&ip_addr_v4 (&cpe->snat_ip4.ce_ip), rmp->snat_ip4);
    rmp->sw_if_index = clib_host_to_net_u32 (cpe->snat_ip6.ce_sw_if_index);
    vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_cnat_set_snat_addresses_t_handler (vl_api_cnat_set_snat_addresses_t *mp)
{
  vl_api_cnat_set_snat_addresses_reply_t *rmp;
  u32 sw_if_index = clib_net_to_host_u32 (mp->sw_if_index);
  ip4_address_t ip4;
  ip6_address_t ip6;
  int rv;

  ip4_address_decode (mp->snat_ip4, &ip4);
  ip6_address_decode (mp->snat_ip6, &ip6);

  rv = cnat_set_snat (CNAT_FIB_TABLE, CNAT_FIB_TABLE, &ip4, 32, &ip6, 128, sw_if_index,
		      CNAT_SNAT_POLICY_FLAG_NONE);

  REPLY_MACRO (VL_API_CNAT_SET_SNAT_ADDRESSES_REPLY);
}

static void
vl_api_cnat_set_snat_addresses_v2_t_handler (vl_api_cnat_set_snat_addresses_v2_t *mp)
{
  vl_api_cnat_set_snat_addresses_v2_reply_t *rmp;
  u32 sw_if_index = clib_net_to_host_u32 (mp->sw_if_index);
  u32 fwd_fib_index = clib_net_to_host_u32 (mp->fwd_fib_index);
  u32 ret_fib_index = clib_net_to_host_u32 (mp->ret_fib_index);
  ip4_address_t ip4;
  ip6_address_t ip6;
  int rv;

  ip4_address_decode (mp->snat_ip4, &ip4);
  ip6_address_decode (mp->snat_ip6, &ip6);

  rv = cnat_set_snat (fwd_fib_index, ret_fib_index, &ip4, 32, &ip6, 128, sw_if_index,
		      (cnat_snat_policy_flags_t) mp->flags);

  REPLY_MACRO (VL_API_CNAT_SET_SNAT_ADDRESSES_V2_REPLY);
}

static void
vl_api_cnat_set_snat_policy_t_handler (vl_api_cnat_set_snat_policy_t *mp)
{
  vl_api_cnat_set_snat_policy_reply_t *rmp;
  int rv = 0;
  cnat_snat_policy_type_t policy = (cnat_snat_policy_type_t) mp->policy;

  cnat_snat_policy_entry_t *cpe = cnat_snat_policy_entry_get_default ();
  if (!cpe)
    rv = VNET_API_ERROR_FEATURE_DISABLED;
  else
    rv = cnat_set_snat_policy (cpe, policy);

  REPLY_MACRO (VL_API_CNAT_SET_SNAT_POLICY_REPLY);
}

static void
vl_api_cnat_snat_policy_add_del_exclude_pfx_t_handler (
  vl_api_cnat_snat_policy_add_del_exclude_pfx_t *mp)
{
  vl_api_cnat_snat_policy_add_del_exclude_pfx_reply_t *rmp;
  ip_prefix_t pfx;
  int rv;

  ip_prefix_decode2 (&mp->prefix, &pfx);
  cnat_snat_policy_entry_t *cpe = cnat_snat_policy_entry_get_default ();
  if (mp->is_add)
    rv = cnat_snat_policy_add_pfx (cpe, &pfx, 0 /* rw */, 0 /* is_src */);
  else
    rv = cnat_snat_policy_del_pfx (cpe, &pfx, 0 /* is_src */);

  REPLY_MACRO (VL_API_CNAT_SNAT_POLICY_ADD_DEL_EXCLUDE_PFX_REPLY);
}

static void
vl_api_cnat_snat_policy_add_del_if_t_handler (
  vl_api_cnat_snat_policy_add_del_if_t *mp)
{
  vl_api_cnat_snat_policy_add_del_if_reply_t *rmp;
  u32 sw_if_index = ntohl (mp->sw_if_index);
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);

  cnat_snat_interface_map_type_t table =
    (cnat_snat_interface_map_type_t) mp->table;

  rv = cnat_snat_policy_add_del_if (sw_if_index, mp->is_add, table);

  BAD_SW_IF_INDEX_LABEL;

  REPLY_MACRO (VL_API_CNAT_SNAT_POLICY_ADD_DEL_IF_REPLY);
}

static void
vl_api_cnat_set_metrics_config_t_handler (vl_api_cnat_set_metrics_config_t *mp)
{
  vl_api_cnat_set_metrics_config_reply_t *rmp;
  int rv = 0;

  if (mp->flags & ~CNAT_METRICS_ALL)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    cnat_main.metrics_flags = mp->flags;

  REPLY_MACRO (VL_API_CNAT_SET_METRICS_CONFIG_REPLY);
}

static void
vl_api_cnat_get_metrics_config_t_handler (vl_api_cnat_get_metrics_config_t *mp)
{
  vl_api_cnat_get_metrics_config_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2 (VL_API_CNAT_GET_METRICS_CONFIG_REPLY, ({ rmp->flags = cnat_main.metrics_flags; }));
}

#include <cnat/cnat.api.c>

static clib_error_t *
cnat_api_init (vlib_main_t * vm)
{
  /* Ask for a correctly-sized block of API message decode slots */
  cnat_base_msg_id = setup_message_id_table ();

  return 0;
}

VLIB_INIT_FUNCTION (cnat_api_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "CNat Translate",
};
