/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* The binary API, see bgp.api */

#include <vnet/vnet.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/ethernet/ethernet_types_api.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <bgp/evpn.h>

#include <bgp/bgp.api_enum.h>
#include <bgp/bgp.api_types.h>

static u16 bgp_msg_id_base;

#define REPLY_MSG_ID_BASE bgp_msg_id_base
#include <vlibapi/api_helper_macros.h>

/* the text of the error is kept, rv is of one which is not that BGP is not
   enabled */
static int
bgp_api_error (clib_error_t *err, int rv)
{
  bgp_main_t *bm = &bgp_main;

  if (err == 0)
    return 0;
  vec_reset_length (bm->api_error);
  bm->api_error = format (bm->api_error, "%U", format_clib_error, err);
  clib_error_free (err);
  return bm->is_enabled ? rv : VNET_API_ERROR_FEATURE_DISABLED;
}

#define BGP_API_SET(err) bgp_api_error (err, VNET_API_ERROR_INVALID_VALUE)
#define BGP_API_DEL(err) bgp_api_error (err, VNET_API_ERROR_NO_SUCH_ENTRY)

/* a string of a message as a vector, 0 if it is empty */
static u8 *
bgp_api_str (u8 *s, u32 size)
{
  u32 len = strnlen ((char *) s, size);
  u8 *v = 0;

  if (len)
    vec_add (v, s, len);
  return v;
}

#define BGP_API_STR(s) bgp_api_str (s, sizeof (s))

/* cut if it is too long, the message is 0 before */
static void
bgp_api_put_str (u8 *to, u32 size, u8 *v)
{
  if (vec_len (v))
    clib_memcpy (to, v, clib_min (vec_len (v), size - 1));
}

#define BGP_API_PUT_STR(to, v) bgp_api_put_str (to, sizeof (to), v)

#define BGP_API_PUT_FMT(to, f, ...)                                                                \
  do                                                                                               \
    {                                                                                              \
      u8 *_s = format (0, f, ##__VA_ARGS__);                                                       \
                                                                                                   \
      BGP_API_PUT_STR (to, _s);                                                                    \
      vec_free (_s);                                                                               \
    }                                                                                              \
  while (0)

/* that of no address is 0, whatever its family is */
static void
bgp_api_address (vl_api_address_t *a, ip_address_t *ip)
{
  clib_memset (ip, 0, sizeof (*ip));
  ip_address_decode2 (a, ip);
  if (ip_address_is_zero (ip))
    clib_memset (ip, 0, sizeof (*ip));
}

static clib_error_t *
bgp_api_prefix (vl_api_prefix_t *p, ip_prefix_t *pfx)
{
  clib_memset (pfx, 0, sizeof (*pfx));
  ip_prefix_decode2 (p, pfx);
  if (p->address.af > ADDRESS_IP6 || pfx->len > (p->address.af == ADDRESS_IP6 ? 128 : 32))
    return clib_error_return (0, "the prefix is not valid");
  return 0;
}

static u64
bgp_api_item_ext_community (vl_api_bgp_item_t *i)
{
  return (u64) i->value[0] << 32 | i->value[1];
}

static clib_error_t *
bgp_api_item_rt (vl_api_bgp_item_t *i, u64 **rts)
{
  u64 rt = bgp_api_item_ext_community (i);
  u8 type = rt >> 56;

  if ((rt >> 48 & 0xff) != BGP_EXT_COMMUNITY_ROUTE_TARGET ||
      (type > BGP_EXT_COMMUNITY_AS4 &&
       !(type == BGP_EVPN_RT_ANY_AS && i->type == BGP_API_ITEM_IMPORT_RT)))
    return clib_error_return (0, "0x%016lx is not a route target which can be used here", rt);
  vec_add1 (*rts, rt);
  return 0;
}

static clib_error_t *
bgp_api_item_unexpected (vl_api_bgp_item_t *i)
{
  return clib_error_return (0, "an item of type %u has no meaning here", i->type);
}

/* only IMPORT_RT and EXPORT_RT */
static clib_error_t *
bgp_api_items_rts (vl_api_bgp_item_t *items, u32 n_items, u64 **import_rts, u64 **export_rts)
{
  clib_error_t *err = 0;

  for (vl_api_bgp_item_t *i = items; i < items + n_items && err == 0; i++)
    if (i->type == BGP_API_ITEM_IMPORT_RT)
      err = bgp_api_item_rt (i, import_rts);
    else if (i->type == BGP_API_ITEM_EXPORT_RT)
      err = bgp_api_item_rt (i, export_rts);
    else
      err = bgp_api_item_unexpected (i);
  return err;
}

static void
vl_api_bgp_get_last_error_t_handler (vl_api_bgp_get_last_error_t *mp)
{
  vl_api_bgp_get_last_error_reply_t *rmp;
  int rv = 0;

  REPLY_MACRO2_ZERO_END (VL_API_BGP_GET_LAST_ERROR_REPLY,
			 ({ BGP_API_PUT_STR (rmp->error, bgp_main.api_error); }));
}

/* the speaker and the limits */

static void
vl_api_bgp_speaker_set_t_handler (vl_api_bgp_speaker_set_t *mp)
{
  vl_api_bgp_speaker_set_reply_t *rmp;
  bgp_speaker_config_t cfg = {
    .asn = mp->asn,
    .maximum_paths = clib_max (mp->maximum_paths, 1),
    .multipath_any_as = mp->multipath_any_as,
    .restart_time = mp->restart_time ? mp->restart_time : BGP_DEFAULT_RESTART_TIME,
    .stale_time = mp->stale_time ? mp->stale_time : BGP_DEFAULT_STALE_TIME,
    .confed_id = mp->confederation_id,
    .n_confed_peers = mp->n_confederation_peers,
  };
  int rv;

  ip4_address_decode (mp->router_id, &cfg.router_id);
  ip4_address_decode (mp->cluster_id, &cfg.cluster_id);
  if (cfg.maximum_paths > 64 || cfg.n_confed_peers > BGP_MAX_CONFED_PEERS || cfg.asn == 0 ||
      cfg.router_id.as_u32 == 0)
    rv =
      BGP_API_SET (clib_error_return (0,
				      "the ASN and the router ID can not be 0, there are at most "
				      "64 paths and %u confederation peers",
				      BGP_MAX_CONFED_PEERS));
  else
    {
      for (int i = 0; i < cfg.n_confed_peers; i++)
	cfg.confed_peers[i] = mp->confederation_peers[i];
      rv = BGP_API_SET (mp->table_id ? bgp_vrf_set (mp->table_id, &cfg) : bgp_enable (&cfg));
    }
  /* that BGP is not enabled is not why it can not be enabled */
  if (rv == VNET_API_ERROR_FEATURE_DISABLED && mp->table_id == 0)
    rv = VNET_API_ERROR_INVALID_VALUE;
  REPLY_MACRO_END (VL_API_BGP_SPEAKER_SET_REPLY);
}

static void
vl_api_bgp_speaker_del_t_handler (vl_api_bgp_speaker_del_t *mp)
{
  vl_api_bgp_speaker_del_reply_t *rmp;
  int rv = 0;

  if (mp->table_id)
    rv = BGP_API_DEL (bgp_vrf_del (mp->table_id));
  else
    bgp_disable ();
  REPLY_MACRO_END (VL_API_BGP_SPEAKER_DEL_REPLY);
}

static void
vl_api_bgp_limits_set_t_handler (vl_api_bgp_limits_set_t *mp)
{
  vl_api_bgp_limits_set_reply_t *rmp;
  bgp_limits_t cfg = {
    .max_routes_per_vni = mp->max_routes_per_vni,
    .max_tunnels = mp->max_tunnels,
    .min_free_memory =
      mp->min_free_memory == ~0 ? bgp_limits_default_min_free () : (u64) mp->min_free_memory << 20,
  };
  int rv;

  for (int af = 0; af < BGP_N_AFS; af++)
    cfg.max_routes[af] = mp->max_routes[af];
  rv = BGP_API_SET (bgp_limits_set (&cfg));
  REPLY_MACRO_END (VL_API_BGP_LIMITS_SET_REPLY);
}

static void
vl_api_bgp_limits_get_t_handler (vl_api_bgp_limits_get_t *mp)
{
  bgp_limits_main_t *lm = &bgp_main.limits;
  vl_api_bgp_limits_get_reply_t *rmp;
  int rv = bgp_main.is_enabled ? 0 : VNET_API_ERROR_FEATURE_DISABLED;

  REPLY_MACRO2_ZERO_END (VL_API_BGP_LIMITS_GET_REPLY, ({
			   for (int af = 0; af < BGP_N_AFS; af++)
			     {
			       rmp->max_routes[af] = lm->cfg.max_routes[af];
			       rmp->n_routes[af] = lm->n_routes[af];
			       rmp->n_refused[af] = lm->n_refused[af];
			     }
			   rmp->max_routes_per_vni = lm->cfg.max_routes_per_vni;
			   rmp->max_tunnels = lm->cfg.max_tunnels;
			   rmp->n_tunnels =
			     clib_bitmap_count_set_bits (bgp_evpn_main.tunnel_sw_if_indices);
			   rmp->min_free_memory = lm->cfg.min_free_memory;
			   rmp->free_memory = lm->mem_free;
			   rmp->low_memory = lm->mem_low;
			 }));
}

/* the message for a dump, n more octets follow it */
#define BGP_API_DETAILS(T, n)                                                                      \
  ({                                                                                               \
    u32 _size = sizeof (*rmp) + (n);                                                               \
                                                                                                   \
    rmp = vl_msg_api_alloc (_size);                                                                \
    clib_memset (rmp, 0, _size);                                                                   \
    rmp->_vl_msg_id = VL_API_##T##_DETAILS + REPLY_MSG_ID_BASE;                                    \
    rmp->context = mp->context;                                                                    \
  })

#define BGP_API_REGISTRATION()                                                                     \
  ({                                                                                               \
    vl_api_registration_t *_r = vl_api_client_index_to_registration (mp->client_index);            \
                                                                                                   \
    if (_r == 0)                                                                                   \
      return;                                                                                      \
    _r;                                                                                            \
  })

static void
vl_api_bgp_config_dump_t_handler (vl_api_bgp_config_dump_t *mp)
{
  vl_api_registration_t *reg = BGP_API_REGISTRATION ();
  vl_api_bgp_config_details_t *rmp;
  u8 **lines = bgp_config_commands (), **l;

  vec_foreach (l, lines)
    {
      BGP_API_DETAILS (BGP_CONFIG, vec_len (*l));
      rmp->is_comment = (*l)[0] == '#';
      vl_api_vec_to_api_string (*l, &rmp->command);
      vl_api_send_msg_end (reg, rmp);
      vec_free (*l);
    }
  vec_free (lines);
}

/* neighbors */

#define foreach_bgp_api_neighbor_flag                                                              \
  _ (PASSIVE, passive)                                                                             \
  _ (SHUTDOWN, shutdown)                                                                           \
  _ (ROUTE_REFLECTOR_CLIENT, route_reflector_client)                                               \
  _ (NO_GRACEFUL_RESTART, no_graceful_restart)                                                     \
  _ (BFD, bfd)                                                                                     \
  _ (NEXT_HOP_SELF, next_hop_self)                                                                 \
  _ (LOCAL_AS_DUAL, local_as_dual)                                                                 \
  _ (LOCAL_AS_PREPEND_INBOUND, local_as_prepend_in)                                                \
  _ (ALLOWAS_OUT, allowas_out)                                                                     \
  _ (NO_FIRST_AS_CHECK, no_first_as_check)

#define foreach_bgp_api_neighbor_value                                                             \
  _ (remote_as)                                                                                    \
  _ (add_path)                                                                                     \
  _ (ttl_security)                                                                                 \
  _ (allowas_in)                                                                                   \
  _ (hold_time)                                                                                    \
  _ (keepalive)                                                                                    \
  _ (connect_retry)                                                                                \
  _ (advertisement_interval)                                                                       \
  _ (maximum_prefix)                                                                               \
  _ (maximum_prefix_restart)                                                                       \
  _ (local_as)                                                                                     \
  _ (bfd_interval)                                                                                 \
  _ (bfd_multiplier)

#define foreach_bgp_api_neighbor_str                                                               \
  _ (description)                                                                                  \
  _ (shutdown_message)                                                                             \
  _ (import_policy)                                                                                \
  _ (export_policy)

static clib_error_t *
bgp_api_neighbor_config (vl_api_bgp_neighbor_options_t *o, vl_api_bgp_key_t *keys, u32 n_keys,
			 bgp_peer_config_t *cfg)
{
  clib_error_t *err = 0;

  *cfg = (bgp_peer_config_t) { .sw_if_index = ~0, .afs = o->families };
  bgp_api_address (&o->local_address, &cfg->local_addr);
  cfg->remove_private_as = (bgp_remove_private_as_t) o->remove_private_as;
#define _(f) cfg->f = o->f;
  foreach_bgp_api_neighbor_value;
#undef _
#define _(f, v) cfg->v = (o->flags & BGP_API_NEIGHBOR_##f) != 0;
  foreach_bgp_api_neighbor_flag;
#undef _
#define _(f) cfg->f = BGP_API_STR (o->f);
  foreach_bgp_api_neighbor_str;
#undef _

  if (o->add_path > BGP_API_ADD_PATH_BOTH || o->remove_private_as > BGP_API_REMOVE_PRIVATE_AS_ALL)
    return clib_error_return (0, "unknown option");

  for (vl_api_bgp_key_t *ak = keys; ak < keys + n_keys && err == 0; ak++)
    {
      transport_ao_key_t *k;
      u8 *secret = 0;

      if (ak->algorithm > BGP_API_KEY_TCP_MD5 || ak->secret_len > sizeof (ak->secret))
	return clib_error_return (0, "the key is not valid");
      vec_add (secret, ak->secret, ak->secret_len);
      vec_add2 (cfg->keys, k, 1);
      err = bgp_key_init (k, (transport_ao_alg_t) ak->algorithm, ak->send_id, ak->recv_id, secret,
			  ak->exclude_options);
      vec_zero (secret);
      vec_free (secret);
    }
  return err;
}

static void
vl_api_bgp_neighbor_set_t_handler (vl_api_bgp_neighbor_set_t *mp)
{
  vl_api_bgp_neighbor_set_reply_t *rmp;
  bgp_peer_config_t cfg;
  clib_error_t *err;
  int rv;

  err = bgp_api_neighbor_config (&mp->options, mp->keys, mp->n_keys, &cfg);
  bgp_api_address (&mp->address, &cfg.addr);
  cfg.table_id = mp->table_id;
  cfg.sw_if_index = mp->sw_if_index;
  cfg.peer_group = BGP_API_STR (mp->peer_group);
  if (err == 0 && cfg.sw_if_index != ~0 && !vnet_sw_if_index_is_api_valid (cfg.sw_if_index))
    err = clib_error_return (0, "there is no interface %u", cfg.sw_if_index);
  if (err == 0)
    err = bgp_peer_add (&cfg);
  bgp_peer_config_free (&cfg);
  rv = BGP_API_SET (err);
  REPLY_MACRO_END (VL_API_BGP_NEIGHBOR_SET_REPLY);
}

static void
vl_api_bgp_neighbor_del_t_handler (vl_api_bgp_neighbor_del_t *mp)
{
  vl_api_bgp_neighbor_del_reply_t *rmp;
  ip_address_t addr;
  int rv;

  bgp_api_address (&mp->address, &addr);
  rv = BGP_API_DEL (bgp_peer_del (&addr, mp->table_id, mp->sw_if_index));
  REPLY_MACRO_END (VL_API_BGP_NEIGHBOR_DEL_REPLY);
}

static void
vl_api_bgp_neighbor_clear_t_handler (vl_api_bgp_neighbor_clear_t *mp)
{
  vl_api_bgp_neighbor_clear_reply_t *rmp;
  u8 *message = BGP_API_STR (mp->message);
  ip_address_t addr;
  int rv;

  bgp_api_address (&mp->address, &addr);
  rv = bgp_peer_find_by_config (&addr, mp->table_id, mp->sw_if_index) ?
	 VNET_API_ERROR_INVALID_VALUE :
	 VNET_API_ERROR_NO_SUCH_ENTRY;
  rv = bgp_api_error (bgp_peer_clear (&addr, mp->table_id, mp->sw_if_index, message), rv);
  vec_free (message);
  REPLY_MACRO_END (VL_API_BGP_NEIGHBOR_CLEAR_REPLY);
}

static void
vl_api_bgp_neighbor_dump_t_handler (vl_api_bgp_neighbor_dump_t *mp)
{
  vl_api_registration_t *reg = BGP_API_REGISTRATION ();
  f64 now = vlib_time_now (vlib_get_main ());
  vl_api_bgp_neighbor_details_t *rmp;
  bgp_peer_t *p;

  pool_foreach (p, bgp_main.peers)
    {
      vl_api_bgp_neighbor_options_t *o;
      bgp_peer_config_t *cfg = &p->cfg;

      BGP_API_DETAILS (BGP_NEIGHBOR, 0);
      ip_address_encode2 (&cfg->addr, &rmp->address);
      rmp->table_id = cfg->table_id;
      rmp->sw_if_index = cfg->sw_if_index;
      BGP_API_PUT_STR (rmp->peer_group, cfg->peer_group);

      o = &rmp->options;
      ip_address_encode2 (&cfg->local_addr, &o->local_address);
      o->families = bgp_peer_afs (p);
      o->remove_private_as = (vl_api_bgp_remove_private_as_t) cfg->remove_private_as;
#define _(f) o->f = cfg->f;
      foreach_bgp_api_neighbor_value;
#undef _
#define _(f, v) o->flags |= cfg->v ? BGP_API_NEIGHBOR_##f : 0;
      foreach_bgp_api_neighbor_flag;
#undef _
#define _(f) BGP_API_PUT_STR (o->f, cfg->f);
      foreach_bgp_api_neighbor_str;
#undef _

      rmp->is_dynamic = p->is_dynamic;
      rmp->state = (vl_api_bgp_neighbor_state_t) bgp_peer_state (p);
      if (p->established_conn != ~0)
	{
	  rmp->uptime = now - p->established_at;
	  rmp->session_families = bgp_conn_get (p->established_conn)->afs;
	}
      rmp->n_established = p->n_established;
      ip4_address_encode (&p->remote_id, rmp->router_id);
      rmp->updates_received = p->n_msgs_in[BGP_MSG_UPDATE];
      rmp->updates_sent = p->n_msgs_out[BGP_MSG_UPDATE];
      for (int i = 0; i < BGP_N_MSG_TYPES; i++)
	{
	  rmp->messages_received += p->n_msgs_in[i];
	  rmp->messages_sent += p->n_msgs_out[i];
	}
      for (int af = 0; af < BGP_N_AFS; af++)
	{
	  rmp->routes_received[af] = p->n_received[af];
	  rmp->routes_accepted[af] = p->n_accepted[af];
	}
      rmp->routes_refused = p->n_refused;
      if (p->last_error)
	{
	  rmp->last_error_code = bgp_error_code (p->last_error);
	  rmp->last_error_subcode = bgp_error_subcode (p->last_error);
	  rmp->last_error_sent = p->last_error_sent;
	  BGP_API_PUT_FMT (rmp->last_error, "%U", format_bgp_error, p->last_error);
	  BGP_API_PUT_STR (rmp->last_message, p->last_message);
	}
      vl_api_send_msg_end (reg, rmp);
    }
}

static void
vl_api_bgp_peer_group_set_t_handler (vl_api_bgp_peer_group_set_t *mp)
{
  vl_api_bgp_peer_group_set_reply_t *rmp;
  u8 *name = BGP_API_STR (mp->name);
  bgp_peer_config_t cfg;
  clib_error_t *err;
  int rv;

  err = bgp_api_neighbor_config (&mp->options, mp->keys, mp->n_keys, &cfg);
  if (err == 0 && name == 0)
    err = clib_error_return (0, "the group needs a name");
  if (err == 0)
    err = bgp_peer_group_set (name, &cfg);
  bgp_peer_config_free (&cfg);
  vec_free (name);
  rv = BGP_API_SET (err);
  REPLY_MACRO_END (VL_API_BGP_PEER_GROUP_SET_REPLY);
}

static void
vl_api_bgp_peer_group_del_t_handler (vl_api_bgp_peer_group_del_t *mp)
{
  vl_api_bgp_peer_group_del_reply_t *rmp;
  u8 *name = BGP_API_STR (mp->name);
  int rv;

  /* one with members is refused */
  rv = bgp_peer_group_find (name) ? VNET_API_ERROR_INVALID_VALUE : VNET_API_ERROR_NO_SUCH_ENTRY;
  rv = bgp_api_error (bgp_peer_group_del (name), rv);
  vec_free (name);
  REPLY_MACRO_END (VL_API_BGP_PEER_GROUP_DEL_REPLY);
}

static void
vl_api_bgp_listen_range_add_del_t_handler (vl_api_bgp_listen_range_add_del_t *mp)
{
  vl_api_bgp_listen_range_add_del_reply_t *rmp;
  u8 *group = BGP_API_STR (mp->peer_group);
  clib_error_t *err;
  ip_prefix_t pfx;
  int rv;

  err = bgp_api_prefix (&mp->prefix, &pfx);
  if (err)
    rv = BGP_API_SET (err);
  else if (mp->is_add)
    rv = BGP_API_SET (bgp_listen_range_set (mp->table_id, &pfx, group,
					    mp->limit ? mp->limit : BGP_DEFAULT_LISTEN_LIMIT));
  else
    rv = BGP_API_DEL (bgp_listen_range_del (mp->table_id, &pfx));
  vec_free (group);
  REPLY_MACRO_END (VL_API_BGP_LISTEN_RANGE_ADD_DEL_REPLY);
}

/* originated routes */

static void
vl_api_bgp_network_add_del_t_handler (vl_api_bgp_network_add_del_t *mp)
{
  vl_api_bgp_network_add_del_reply_t *rmp;
  clib_error_t *err;
  ip_prefix_t pfx;
  int rv = 0;

  err = bgp_api_prefix (&mp->prefix, &pfx);
  if (err == 0 && !bgp_main.is_enabled)
    err = clib_error_return (0, "BGP is not enabled");
  if (err)
    rv = BGP_API_SET (err);
  else if (mp->is_add)
    bgp_network_add (mp->table_id, &pfx);
  else
    rv = BGP_API_DEL (bgp_network_del (mp->table_id, &pfx));
  REPLY_MACRO_END (VL_API_BGP_NETWORK_ADD_DEL_REPLY);
}

static void
vl_api_bgp_aggregate_add_del_t_handler (vl_api_bgp_aggregate_add_del_t *mp)
{
  vl_api_bgp_aggregate_add_del_reply_t *rmp;
  clib_error_t *err;
  ip_prefix_t pfx;
  int rv;

  err = bgp_api_prefix (&mp->prefix, &pfx);
  if (err)
    rv = BGP_API_SET (err);
  else if (mp->is_add)
    rv = BGP_API_SET (bgp_aggregate_set (mp->table_id, &pfx, mp->summary_only));
  else
    rv = BGP_API_DEL (bgp_aggregate_del (mp->table_id, &pfx));
  REPLY_MACRO_END (VL_API_BGP_AGGREGATE_ADD_DEL_REPLY);
}

static void
vl_api_bgp_redistribute_add_del_t_handler (vl_api_bgp_redistribute_add_del_t *mp)
{
  vl_api_bgp_redistribute_add_del_reply_t *rmp;
  int rv;

  if (mp->family > BGP_API_FAMILY_IP6_UNICAST || (u32) mp->source >= BGP_N_REDISTRIBUTE)
    rv = BGP_API_SET (clib_error_return (0, "unknown family or source"));
  else
    rv = bgp_api_error (bgp_redistribute_set (mp->table_id, (bgp_af_t) mp->family,
					      (bgp_redistribute_t) mp->source, mp->is_add,
					      mp->has_med, mp->med),
			mp->is_add ? VNET_API_ERROR_INVALID_VALUE : VNET_API_ERROR_NO_SUCH_ENTRY);
  REPLY_MACRO_END (VL_API_BGP_REDISTRIBUTE_ADD_DEL_REPLY);
}

static void
vl_api_bgp_route_targets_set_t_handler (vl_api_bgp_route_targets_set_t *mp)
{
  vl_api_bgp_route_targets_set_reply_t *rmp;
  u64 *import_rts = 0, *export_rts = 0;
  clib_error_t *err;
  int rv;

  err = bgp_api_items_rts (mp->items, mp->n_items, &import_rts, &export_rts);
  if (err)
    rv = BGP_API_SET (err);
  else if (mp->n_items)
    rv = BGP_API_SET (bgp_vrf_rts_set (mp->table_id, import_rts, export_rts));
  else
    rv = BGP_API_DEL (bgp_vrf_rts_del (mp->table_id));
  vec_free (import_rts);
  vec_free (export_rts);
  REPLY_MACRO_END (VL_API_BGP_ROUTE_TARGETS_SET_REPLY);
}

static void
vl_api_bgp_dampening_set_t_handler (vl_api_bgp_dampening_set_t *mp)
{
  vl_api_bgp_dampening_set_reply_t *rmp;
  bgp_damp_config_t cfg = {
    .is_enabled = mp->enable,
    .half_life = mp->half_life,
    .reuse = mp->reuse,
    .suppress = mp->suppress,
    .max_suppress = mp->max_suppress,
  };
  int rv = BGP_API_SET (bgp_damp_set (&cfg));

  REPLY_MACRO_END (VL_API_BGP_DAMPENING_SET_REPLY);
}

static void
vl_api_bgp_dampening_clear_t_handler (vl_api_bgp_dampening_clear_t *mp)
{
  vl_api_bgp_dampening_clear_reply_t *rmp;
  int rv = 0;

  bgp_damp_clear ();
  REPLY_MACRO_END (VL_API_BGP_DAMPENING_CLEAR_REPLY);
}

/* policies */

static clib_error_t *
bgp_api_term_item (vl_api_bgp_item_t *i, bgp_policy_term_t *t)
{
  bgp_large_community_t large = {
    .global = i->value[0],
    .local1 = i->value[1],
    .local2 = i->value[2],
  };
  u64 ext = bgp_api_item_ext_community (i);
  clib_error_t *err;
  ip_prefix_t pfx;

  switch (i->type)
    {
    case BGP_API_ITEM_PREFIX:
      err = bgp_api_prefix (&i->prefix, &pfx);
      if (err)
	return err;
      vec_add1 (t->prefixes, pfx);
      return 0;
    case BGP_API_ITEM_COMMUNITY:
      if (t->has_community)
	return clib_error_return (0, "a term matches one community");
      t->has_community = 1;
      t->community = i->value[0];
      return 0;
    case BGP_API_ITEM_EXT_COMMUNITY:
      if (t->has_ext_community)
	return clib_error_return (0, "a term matches one extended community");
      t->has_ext_community = 1;
      t->ext_community = ext;
      return 0;
    case BGP_API_ITEM_LARGE_COMMUNITY:
      if (t->has_large_community)
	return clib_error_return (0, "a term matches one large community");
      t->has_large_community = 1;
      t->large_community = large;
      return 0;
    case BGP_API_ITEM_ADD_COMMUNITY:
      vec_add1 (t->add_communities, i->value[0]);
      return 0;
    case BGP_API_ITEM_ADD_EXT_COMMUNITY:
      vec_add1 (t->add_ext_communities, ext);
      return 0;
    case BGP_API_ITEM_ADD_LARGE_COMMUNITY:
      vec_add1 (t->add_large_communities, large);
      return 0;
    case BGP_API_ITEM_DELETE_COMMUNITY:
      vec_add1 (t->delete_communities, i->value[0]);
      return 0;
    case BGP_API_ITEM_DELETE_EXT_COMMUNITY:
      vec_add1 (t->delete_ext_communities, ext);
      return 0;
    case BGP_API_ITEM_DELETE_LARGE_COMMUNITY:
      vec_add1 (t->delete_large_communities, large);
      return 0;
    default:
      return bgp_api_item_unexpected (i);
    }
}

static void
vl_api_bgp_policy_term_set_t_handler (vl_api_bgp_policy_term_set_t *mp)
{
  vl_api_bgp_policy_term_set_reply_t *rmp;
  u8 *name = BGP_API_STR (mp->name), *next_hop = BGP_API_STR (mp->next_hop);
  bgp_policy_term_t t = {
    .seq = mp->term,
    .reject = mp->reject,
    .ge = mp->ge,
    .le = mp->le,
    .as_path_contains = mp->as_path_contains,
    .has_rpki = mp->has_rpki,
    .rpki = (bgp_rpki_state_t) mp->rpki,
    .has_local_pref = mp->has_local_pref,
    .local_pref = mp->local_pref,
    .has_med = mp->has_med,
    .med = mp->med,
    .prepend = mp->prepend,
    .delete_all_communities = mp->delete_all_communities,
  };
  clib_error_t *err = 0;
  int rv;

  if (name == 0 || mp->rpki > BGP_API_RPKI_INVALID)
    err = clib_error_return (0, "the policy has no name, or the RPKI state is unknown");
  for (u32 i = 0; i < mp->n_items && err == 0; i++)
    err = bgp_api_term_item (mp->items + i, &t);
  if (err == 0 && next_hop)
    err = bgp_policy_next_hop_parse (next_hop, &t);
  t.as_path_regex = BGP_API_STR (mp->as_path_regex);

  /* it takes the term, also when it refuses it */
  if (err)
    bgp_policy_term_free (&t);
  else
    err = bgp_policy_term_set (name, &t);
  vec_free (name);
  vec_free (next_hop);
  /* a policy may be there before BGP is enabled */
  rv = BGP_API_SET (err) ? VNET_API_ERROR_INVALID_VALUE : 0;
  REPLY_MACRO_END (VL_API_BGP_POLICY_TERM_SET_REPLY);
}

static void
vl_api_bgp_policy_del_t_handler (vl_api_bgp_policy_del_t *mp)
{
  vl_api_bgp_policy_del_reply_t *rmp;
  u8 *name = BGP_API_STR (mp->name);
  int rv;

  rv = BGP_API_DEL (bgp_policy_del (name, mp->term)) ? VNET_API_ERROR_NO_SUCH_ENTRY : 0;
  vec_free (name);
  REPLY_MACRO_END (VL_API_BGP_POLICY_DEL_REPLY);
}

/* RPKI and BMP */

static void
vl_api_bgp_rpki_cache_add_del_t_handler (vl_api_bgp_rpki_cache_add_del_t *mp)
{
  vl_api_bgp_rpki_cache_add_del_reply_t *rmp;
  ip_address_t addr, local;
  int rv;

  bgp_api_address (&mp->address, &addr);
  bgp_api_address (&mp->local_address, &local);
  if (mp->port == 0 || ip_address_is_zero (&addr))
    rv = BGP_API_SET (clib_error_return (0, "the address and the port can not be 0"));
  else if (mp->is_add)
    rv = BGP_API_SET (bgp_rpki_cache_set (mp->table_id, &addr, mp->port, &local, mp->refresh,
					  mp->retry ? mp->retry : BGP_RPKI_RETRY, mp->expire));
  else
    rv = BGP_API_DEL (bgp_rpki_cache_del (mp->table_id, &addr, mp->port));
  REPLY_MACRO_END (VL_API_BGP_RPKI_CACHE_ADD_DEL_REPLY);
}

static void
vl_api_bgp_rpki_roa_add_del_t_handler (vl_api_bgp_rpki_roa_add_del_t *mp)
{
  vl_api_bgp_rpki_roa_add_del_reply_t *rmp;
  clib_error_t *err;
  ip_prefix_t pfx;
  int rv;

  err = bgp_api_prefix (&mp->prefix, &pfx);
  if (err == 0)
    err = bgp_rpki_roa_set (&pfx, mp->max_length, mp->origin_as, mp->is_add);
  rv =
    bgp_api_error (err, mp->is_add ? VNET_API_ERROR_INVALID_VALUE : VNET_API_ERROR_NO_SUCH_ENTRY);
  REPLY_MACRO_END (VL_API_BGP_RPKI_ROA_ADD_DEL_REPLY);
}

static void
vl_api_bgp_rpki_reject_invalid_set_t_handler (vl_api_bgp_rpki_reject_invalid_set_t *mp)
{
  vl_api_bgp_rpki_reject_invalid_set_reply_t *rmp;
  int rv = BGP_API_SET (bgp_rpki_reject_invalid_set (mp->enable));

  REPLY_MACRO_END (VL_API_BGP_RPKI_REJECT_INVALID_SET_REPLY);
}

static void
vl_api_bgp_rpki_cache_dump_t_handler (vl_api_bgp_rpki_cache_dump_t *mp)
{
  vl_api_registration_t *reg = BGP_API_REGISTRATION ();
  vl_api_bgp_rpki_cache_details_t *rmp;
  bgp_client_t *cl;

  pool_foreach (cl, bgp_main.clients)
    if (cl->type == BGP_CLIENT_RPKI)
      {
	BGP_API_DETAILS (BGP_RPKI_CACHE, 0);
	rmp->table_id = cl->table_id;
	ip_address_encode2 (&cl->addr, &rmp->address);
	rmp->port = cl->port;
	rmp->is_up = cl->is_up;
	rmp->version = cl->rpki.version;
	rmp->has_data = cl->rpki.has_data;
	rmp->serial = cl->rpki.serial;
	rmp->n_vrps = vec_len (cl->rpki.vrps);
	BGP_API_PUT_STR (rmp->last_error, cl->last_error);
	vl_api_send_msg_end (reg, rmp);
      }
}

static void
vl_api_bgp_rpki_validate_t_handler (vl_api_bgp_rpki_validate_t *mp)
{
  vl_api_bgp_rpki_validate_reply_t *rmp;
  bgp_rpki_state_t state = BGP_RPKI_NOT_FOUND;
  ip46_address_t addr;
  ip_prefix_t pfx;
  int rv;

  rv = BGP_API_SET (bgp_api_prefix (&mp->prefix, &pfx)) ? VNET_API_ERROR_INVALID_VALUE : 0;
  if (rv == 0)
    {
      ip_prefix_normalize (&pfx);
      ip_address_to_46 (&pfx.addr, &addr);
      state = bgp_rpki_validate (&addr, ip_prefix_version (&pfx) == AF_IP6, pfx.len, mp->origin_as);
    }
  REPLY_MACRO2_ZERO_END (VL_API_BGP_RPKI_VALIDATE_REPLY,
			 ({ rmp->state = (vl_api_bgp_rpki_state_t) state; }));
}

static void
vl_api_bgp_bmp_station_add_del_t_handler (vl_api_bgp_bmp_station_add_del_t *mp)
{
  vl_api_bgp_bmp_station_add_del_reply_t *rmp;
  ip_address_t addr, local;
  int rv;

  bgp_api_address (&mp->address, &addr);
  bgp_api_address (&mp->local_address, &local);
  if (mp->port == 0 || ip_address_is_zero (&addr))
    rv = BGP_API_SET (clib_error_return (0, "the address and the port can not be 0"));
  else if (mp->is_add)
    rv = BGP_API_SET (bgp_bmp_station_set (mp->table_id, &addr, mp->port, &local, mp->retry));
  else
    rv = BGP_API_DEL (bgp_bmp_station_del (mp->table_id, &addr, mp->port));
  REPLY_MACRO_END (VL_API_BGP_BMP_STATION_ADD_DEL_REPLY);
}

static void
vl_api_bgp_bmp_station_dump_t_handler (vl_api_bgp_bmp_station_dump_t *mp)
{
  vl_api_registration_t *reg = BGP_API_REGISTRATION ();
  vl_api_bgp_bmp_station_details_t *rmp;
  bgp_client_t *cl;

  pool_foreach (cl, bgp_main.clients)
    if (cl->type == BGP_CLIENT_BMP)
      {
	BGP_API_DETAILS (BGP_BMP_STATION, 0);
	rmp->table_id = cl->table_id;
	ip_address_encode2 (&cl->addr, &rmp->address);
	rmp->port = cl->port;
	rmp->is_up = cl->is_up;
	for (int i = 0; i < BGP_BMP_N_MSGS; i++)
	  rmp->n_msgs += cl->bmp.n_msgs[i];
	BGP_API_PUT_STR (rmp->last_error, cl->last_error);
	vl_api_send_msg_end (reg, rmp);
      }
}

/* routes */

static void
bgp_api_add_item (vl_api_bgp_route_item_t **items, u8 type, u32 v0, u32 v1, u32 v2)
{
  vl_api_bgp_route_item_t *i;

  vec_add2 (*items, i, 1);
  *i = (vl_api_bgp_route_item_t) { .type = type, .value = { v0, v1, v2 } };
}

static void
bgp_api_route_items (bgp_attr_t *a, vl_api_bgp_route_item_t **items)
{
  bgp_large_community_t *lc;
  u32 n_segments = 0, *c;
  u64 *ec;

  for (u8 *s = a->as_path; s < vec_end (a->as_path); s += 2 + 4 * s[1])
    {
      for (int i = 0; i < s[1]; i++)
	bgp_api_add_item (items, BGP_API_ITEM_AS, clib_net_to_host_u32 (*(u32u *) (s + 2 + 4 * i)),
			  s[0], n_segments);
      n_segments++;
    }
  vec_foreach (c, a->communities)
    bgp_api_add_item (items, BGP_API_ITEM_COMMUNITY, *c, 0, 0);
  vec_foreach (ec, a->ext_communities)
    bgp_api_add_item (items, BGP_API_ITEM_EXT_COMMUNITY, *ec >> 32, *ec, 0);
  vec_foreach (lc, a->large_communities)
    bgp_api_add_item (items, BGP_API_ITEM_LARGE_COMMUNITY, lc->global, lc->local1, lc->local2);
}

static void
bgp_api_send_route (vl_api_registration_t *reg, vl_api_bgp_route_get_t *mp, bgp_dest_t *d,
		    bgp_path_t *path, u32 attr_index)
{
  bgp_attr_t *a = bgp_attr_get (attr_index);
  vl_api_bgp_route_item_t *items = 0;
  vl_api_bgp_route_details_t *rmp;
  u32 flags = 0;

  bgp_api_route_items (a, &items);
  BGP_API_DETAILS (BGP_ROUTE, vec_len (items) * sizeof (items[0]));
  rmp->table_id = d->pfx.table_id;
  rmp->family = (vl_api_bgp_family_t) d->pfx.af;
  if (d->pfx.af != BGP_AF_L2VPN_EVPN)
    {
      ip46_type_t type = d->pfx.af == BGP_AF_IP4_UNICAST ? IP46_TYPE_IP4 : IP46_TYPE_IP6;

      ip_address_encode (&d->pfx.addr, type, &rmp->prefix.address);
      rmp->prefix.len = d->pfx.len;
      rmp->rpki = (vl_api_bgp_rpki_state_t) bgp_rpki_route_state (&d->pfx, a);
    }
  BGP_API_PUT_FMT (rmp->nlri, "%U", format_bgp_prefix, &d->pfx);

  if (path)
    {
      flags |= path - d->paths == d->best ? BGP_API_ROUTE_BEST : 0;
      flags |= path->rejected ? BGP_API_ROUTE_REJECTED : 0;
      flags |= path->damped ? BGP_API_ROUTE_DAMPED : 0;
      flags |= path->stale ? BGP_API_ROUTE_STALE : 0;
      flags |= bgp_nh_is_reachable (path->nh_index) ? 0 : BGP_API_ROUTE_UNREACHABLE;
      rmp->path_id = path->path_id;
    }
  if (path && path->peer_index != ~0)
    ip_address_encode2 (&bgp_peer_get (path->peer_index)->cfg.addr, &rmp->neighbor);
  else
    flags |= BGP_API_ROUTE_LOCAL;

  ip_address_encode (&a->next_hop, IP46_TYPE_ANY, &rmp->next_hop);
  if (a->evpn && a->evpn->n_labels)
    rmp->vni = a->evpn->labels[0];
  else if (vec_len (a->pmsi) >= 5)
    rmp->vni = a->pmsi[2] << 16 | a->pmsi[3] << 8 | a->pmsi[4];
  flags |= a->has_local_pref ? BGP_API_ROUTE_HAS_LOCAL_PREF : 0;
  flags |= a->has_med ? BGP_API_ROUTE_HAS_MED : 0;
  rmp->flags = flags;
  rmp->local_pref = a->local_pref;
  rmp->med = a->med;
  rmp->origin = a->origin;
  rmp->n_items = vec_len (items);
  if (items)
    clib_memcpy (rmp->items, items, vec_len (items) * sizeof (items[0]));
  vec_free (items);
  vl_api_send_msg_end (reg, rmp);
}

static void
bgp_api_send_dest (vl_api_registration_t *reg, vl_api_bgp_route_get_t *mp, bgp_dest_t *d,
		   bgp_peer_t *p, bgp_group_t *g)
{
  bgp_path_t *path;
  uword *ai;

  if ((!mp->all_families && (u32) d->pfx.af != mp->family) ||
      (!mp->all_tables && d->pfx.table_id != mp->table_id))
    return;

  switch (mp->view)
    {
    case BGP_API_ROUTE_VIEW_BEST:
      if (d->best != ~0)
	bgp_api_send_route (reg, mp, d, d->paths + d->best, d->paths[d->best].attr_index);
      break;

    case BGP_API_ROUTE_VIEW_RECEIVED:
      vec_foreach (path, d->paths)
	if (path->peer_index == p - bgp_main.peers && path->from_table == ~0)
	  bgp_api_send_route (reg, mp, d, path, path->attr_in);
      break;

    case BGP_API_ROUTE_VIEW_ADVERTISED:
      if (g == 0)
	break;
      ai = hash_get (g->adj_out[d->pfx.af], bgp_adj_out_key (d - bgp_main.dests, 0));
      if (ai)
	bgp_api_send_route (reg, mp, d, d->best == ~0 ? 0 : d->paths + d->best, ai[0]);
      vec_foreach (path, d->paths)
	if (path->local_id &&
	    (ai = hash_get (g->adj_out[d->pfx.af],
			    bgp_adj_out_key (d - bgp_main.dests, path->local_id))))
	  bgp_api_send_route (reg, mp, d, path, ai[0]);
      break;

    default:
      vec_foreach (path, d->paths)
	bgp_api_send_route (reg, mp, d, path, path->attr_index);
    }
}

static void
vl_api_bgp_route_get_t_handler (vl_api_bgp_route_get_t *mp)
{
  vl_api_bgp_route_get_reply_t *rmp;
  bgp_main_t *bm = &bgp_main;
  bgp_group_t *g = 0;
  bgp_peer_t *p = 0;
  ip_address_t addr;
  int rv = 0;

  if (mp->view > BGP_API_ROUTE_VIEW_ADVERTISED)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (mp->view == BGP_API_ROUTE_VIEW_RECEIVED || mp->view == BGP_API_ROUTE_VIEW_ADVERTISED)
    {
      bgp_api_address (&mp->neighbor, &addr);
      p = bgp_peer_find_by_config (&addr, mp->table_id, mp->sw_if_index);
      if (p == 0)
	rv = VNET_API_ERROR_NO_SUCH_ENTRY;
      else if (p->established_conn != ~0)
	{
	  bgp_conn_t *c = bgp_conn_get (p->established_conn);

	  if (c->group_index != ~0)
	    g = pool_elt_at_index (bm->groups, c->group_index);
	}
    }
  if (rv || pool_elts (bm->dests) == 0)
    {
      REPLY_MACRO2_ZERO_END (VL_API_BGP_ROUTE_GET_REPLY, ({ rmp->cursor = ~0; }));
      return;
    }

  REPLY_AND_DETAILS_MACRO_END (
    VL_API_BGP_ROUTE_GET_REPLY, bm->dests,
    ({ bgp_api_send_dest (rp, mp, pool_elt_at_index (bm->dests, cursor), p, g); }));
}

/* EVPN */

static void
vl_api_bgp_evpn_vni_set_t_handler (vl_api_bgp_evpn_vni_set_t *mp)
{
  vl_api_bgp_evpn_vni_set_reply_t *rmp;
  bgp_evpn_vni_config_t cfg = {
    .vni = mp->vni,
    .table_id = mp->table_id,
    .bd_id = mp->bd_id,
    .has_rd = mp->has_rd,
    .is_l3 = mp->is_l3,
    .arp_suppress = mp->arp_suppress,
    .redistribute = mp->redistribute,
  };
  clib_error_t *err = 0;
  int rv;

  bgp_api_address (&mp->local_address, &cfg.local_addr);
  clib_memcpy (cfg.rd, mp->rd, sizeof (cfg.rd));
  if (cfg.redistribute >> BGP_N_REDISTRIBUTE || cfg.vni == 0 || cfg.vni > BGP_EVPN_MAX_VNI)
    err = clib_error_return (0, "unknown source of routes, or the VNI is not from 1 to %u",
			     BGP_EVPN_MAX_VNI);
  for (u32 n = 0; n < mp->n_items && err == 0; n++)
    {
      vl_api_bgp_item_t *i = mp->items + n;
      ip_prefix_t pfx;
      u8 *name;

      if (i->type == BGP_API_ITEM_IMPORT_RT)
	err = bgp_api_item_rt (i, &cfg.import_rts);
      else if (i->type == BGP_API_ITEM_EXPORT_RT)
	err = bgp_api_item_rt (i, &cfg.export_rts);
      else if (i->type == BGP_API_ITEM_RT_SET)
	{
	  name = BGP_API_STR (i->name);
	  vec_add1 (cfg.rt_sets, name);
	}
      else if (i->type == BGP_API_ITEM_PREFIX)
	{
	  err = bgp_api_prefix (&i->prefix, &pfx);
	  vec_add1 (cfg.networks, pfx);
	}
      else
	err = bgp_api_item_unexpected (i);
    }
  if (err == 0)
    err = bgp_evpn_vni_set (&cfg);
  bgp_evpn_vni_config_free (&cfg);
  rv = BGP_API_SET (err);
  REPLY_MACRO_END (VL_API_BGP_EVPN_VNI_SET_REPLY);
}

static void
vl_api_bgp_evpn_vni_del_t_handler (vl_api_bgp_evpn_vni_del_t *mp)
{
  vl_api_bgp_evpn_vni_del_reply_t *rmp;
  int rv = BGP_API_DEL (bgp_evpn_vni_del (mp->table_id, mp->vni));

  REPLY_MACRO_END (VL_API_BGP_EVPN_VNI_DEL_REPLY);
}

static void
vl_api_bgp_evpn_vni_dump_t_handler (vl_api_bgp_evpn_vni_dump_t *mp)
{
  vl_api_registration_t *reg = BGP_API_REGISTRATION ();
  vl_api_bgp_evpn_vni_details_t *rmp;
  bgp_evpn_vni_t *v;
  bgp_evpn_mac_t *m;

  pool_foreach (v, bgp_evpn_main.vnis)
    {
      vl_api_bgp_route_item_t *items = 0;
      u64 *rt;

      vec_foreach (rt, v->import_rts)
	bgp_api_add_item (&items, BGP_API_ITEM_IMPORT_RT, *rt >> 32, *rt, 0);
      vec_foreach (rt, v->export_rts)
	bgp_api_add_item (&items, BGP_API_ITEM_EXPORT_RT, *rt >> 32, *rt, 0);

      BGP_API_DETAILS (BGP_EVPN_VNI, vec_len (items) * sizeof (items[0]));
      rmp->table_id = v->cfg.table_id;
      rmp->vni = v->cfg.vni;
      rmp->bd_id = v->cfg.bd_id;
      rmp->is_l3 = v->cfg.is_l3;
      rmp->is_up = v->bd_index != ~0 && (!v->cfg.is_l3 || v->bvi_sw_if_index != ~0);
      ip_address_encode (&v->local, IP46_TYPE_ANY, &rmp->local_address);
      clib_memcpy (rmp->rd, v->rd, sizeof (rmp->rd));
      pool_foreach (m, v->macs)
	{
	  rmp->n_local_macs += m->local_sw_if_index != ~0;
	  rmp->n_remote_macs += m->tunnel != ~0 || m->es_sw_if_index != ~0;
	}
      rmp->n_tunnels = pool_elts (v->tunnels);
      rmp->n_items = vec_len (items);
      if (items)
	clib_memcpy (rmp->items, items, vec_len (items) * sizeof (items[0]));
      vec_free (items);
      vl_api_send_msg_end (reg, rmp);
    }
}

static void
vl_api_bgp_evpn_tunnel_dump_t_handler (vl_api_bgp_evpn_tunnel_dump_t *mp)
{
  vl_api_registration_t *reg = BGP_API_REGISTRATION ();
  vl_api_bgp_evpn_tunnel_details_t *rmp;
  bgp_evpn_tunnel_t *t;
  bgp_evpn_vni_t *v;

  pool_foreach (v, bgp_evpn_main.vnis)
    pool_foreach (t, v->tunnels)
      {
	BGP_API_DETAILS (BGP_EVPN_TUNNEL, 0);
	rmp->table_id = v->cfg.table_id;
	rmp->vni = v->cfg.vni;
	ip_address_encode (&t->addr, IP46_TYPE_ANY, &rmp->vtep);
	rmp->sw_if_index = t->sw_if_index;
	rmp->n_macs = t->n_macs;
	rmp->n_prefixes = t->n_prefixes;
	rmp->flood = t->n_floods != 0;
	vl_api_send_msg_end (reg, rmp);
      }
}

static void
vl_api_bgp_evpn_mac_dump_t_handler (vl_api_bgp_evpn_mac_dump_t *mp)
{
  vl_api_registration_t *reg = BGP_API_REGISTRATION ();
  vl_api_bgp_evpn_mac_details_t *rmp;
  bgp_evpn_vni_t *v;
  bgp_evpn_mac_t *m;

  pool_foreach (v, bgp_evpn_main.vnis)
    {
      if (!mp->all_vnis && (v->cfg.table_id != mp->table_id || v->cfg.vni != mp->vni))
	continue;
      pool_foreach (m, v->macs)
	{
	  int is_local = m->local_sw_if_index != ~0;
	  u32 sw_if_index = m->local_sw_if_index, seq = m->local_seq;
	  bgp_attr_t *best = is_local ? 0 : bgp_evpn_mac_best (m);
	  bgp_evpn_tunnel_t *t = 0;
	  u8 is_static = m->local_static;

	  if (m->frozen_at)
	    seq = m->last_seq;
	  else if (!is_local)
	    {
	      if (best == 0 || (m->tunnel == ~0 && m->es_sw_if_index == ~0))
		continue;
	      sw_if_index = m->es_sw_if_index;
	      if (m->tunnel != ~0)
		{
		  t = pool_elt_at_index (v->tunnels, m->tunnel);
		  sw_if_index = t->sw_if_index;
		}
	      seq = bgp_evpn_mac_mobility (best, &is_static);
	    }

	  BGP_API_DETAILS (BGP_EVPN_MAC, 0);
	  rmp->table_id = v->cfg.table_id;
	  rmp->vni = v->cfg.vni;
	  mac_address_encode ((mac_address_t *) m->mac, rmp->mac);
	  rmp->is_local = is_local;
	  rmp->is_static = is_static;
	  rmp->is_duplicate = m->frozen_at != 0;
	  rmp->sequence = seq;
	  rmp->n_moves = m->n_moves;
	  rmp->sw_if_index = sw_if_index;
	  if (t)
	    ip_address_encode (&t->addr, IP46_TYPE_ANY, &rmp->vtep);
	  vl_api_send_msg_end (reg, rmp);
	}
    }
}

static void
vl_api_bgp_evpn_rt_set_set_t_handler (vl_api_bgp_evpn_rt_set_set_t *mp)
{
  vl_api_bgp_evpn_rt_set_set_reply_t *rmp;
  u64 *import_rts = 0, *export_rts = 0;
  u8 *name = BGP_API_STR (mp->name);
  clib_error_t *err;
  int rv;

  err = bgp_api_items_rts (mp->items, mp->n_items, &import_rts, &export_rts);
  if (err == 0 && name == 0)
    err = clib_error_return (0, "the set needs a name");
  if (err)
    rv = BGP_API_SET (err);
  else if (mp->n_items)
    rv = BGP_API_SET (bgp_evpn_rt_set_add (name, import_rts, export_rts));
  else
    {
      /* one which a VNI has is refused */
      rv =
	bgp_evpn_rt_set_find (name) ? VNET_API_ERROR_INVALID_VALUE : VNET_API_ERROR_NO_SUCH_ENTRY;
      rv = bgp_api_error (bgp_evpn_rt_set_del (name), rv);
    }
  vec_free (import_rts);
  vec_free (export_rts);
  vec_free (name);
  REPLY_MACRO_END (VL_API_BGP_EVPN_RT_SET_SET_REPLY);
}

static void
vl_api_bgp_evpn_segment_set_t_handler (vl_api_bgp_evpn_segment_set_t *mp)
{
  vl_api_bgp_evpn_segment_set_reply_t *rmp;
  int rv;

  VALIDATE_SW_IF_INDEX_END (mp);
  if ((u32) mp->df_algorithm >= BGP_EVPN_N_DF_ALGS || bgp_evpn_esi_is_zero (mp->esi))
    rv = BGP_API_SET (clib_error_return (0, "the algorithm is unknown or the segment is 0"));
  else
    rv = BGP_API_SET (bgp_evpn_es_set (mp->esi, mp->sw_if_index, mp->single_active,
				       mp->df_algorithm, mp->df_preference));
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO_END (VL_API_BGP_EVPN_SEGMENT_SET_REPLY);
}

static void
vl_api_bgp_evpn_segment_del_t_handler (vl_api_bgp_evpn_segment_del_t *mp)
{
  vl_api_bgp_evpn_segment_del_reply_t *rmp;
  int rv = BGP_API_DEL (bgp_evpn_es_del (mp->sw_if_index));

  REPLY_MACRO_END (VL_API_BGP_EVPN_SEGMENT_DEL_REPLY);
}

static void
vl_api_bgp_evpn_segment_dump_t_handler (vl_api_bgp_evpn_segment_dump_t *mp)
{
  vl_api_registration_t *reg = BGP_API_REGISTRATION ();
  vl_api_bgp_evpn_segment_details_t *rmp;
  bgp_evpn_es_t *es;

  pool_foreach (es, bgp_evpn_main.es)
    {
      BGP_API_DETAILS (BGP_EVPN_SEGMENT, vec_len (es->members) * sizeof (rmp->pes[0]));
      rmp->sw_if_index = es->sw_if_index;
      clib_memcpy (rmp->esi, es->esi, sizeof (rmp->esi));
      rmp->single_active = es->single_active;
      rmp->is_used = es->vni_index != ~0;
      rmp->is_waiting = es->df_at != 0;
      rmp->is_df = es->vni_index != ~0 && es->df_at == 0 && es->is_df;
      rmp->df_algorithm = (vl_api_bgp_evpn_df_algorithm_t) es->df_alg;
      rmp->n_pes = vec_len (es->members);
      for (u32 i = 0; i < vec_len (es->members); i++)
	ip_address_encode (es->members + i, IP46_TYPE_ANY, &rmp->pes[i]);
      vl_api_send_msg_end (reg, rmp);
    }
}

static void
vl_api_bgp_evpn_route_add_del_t_handler (vl_api_bgp_evpn_route_add_del_t *mp)
{
  vl_api_bgp_evpn_route_add_del_reply_t *rmp;
  bgp_evpn_route_t r = {
    .table_id = mp->table_id,
    .vni = mp->vni,
    .is_static = mp->is_static,
  };
  ip_address_t ip;
  int rv;

  clib_memcpy (r.mac, mp->mac, sizeof (r.mac));
  if (mp->has_ip)
    {
      bgp_api_address (&mp->ip, &ip);
      ip_address_to_46 (&ip, &r.addr);
      r.len = ip_addr_version (&ip) == AF_IP4 ? 32 : 128;
    }
  if (mp->is_add)
    rv = BGP_API_SET (bgp_evpn_route_add (&r));
  else
    rv = BGP_API_DEL (bgp_evpn_route_del (&r));
  REPLY_MACRO_END (VL_API_BGP_EVPN_ROUTE_ADD_DEL_REPLY);
}

static void
vl_api_bgp_evpn_duplicate_macs_set_t_handler (vl_api_bgp_evpn_duplicate_macs_set_t *mp)
{
  vl_api_bgp_evpn_duplicate_macs_set_reply_t *rmp;
  bgp_evpn_dup_config_t cfg = {
    .is_disabled = !mp->enable,
    .max_moves = mp->max_moves,
    .time = mp->time,
  };
  int rv = BGP_API_SET (bgp_evpn_dup_set (&cfg));

  REPLY_MACRO_END (VL_API_BGP_EVPN_DUPLICATE_MACS_SET_REPLY);
}

static void
vl_api_bgp_evpn_duplicate_macs_clear_t_handler (vl_api_bgp_evpn_duplicate_macs_clear_t *mp)
{
  vl_api_bgp_evpn_duplicate_macs_clear_reply_t *rmp;
  int rv = 0;
  u32 n;

  n = bgp_evpn_dup_clear (mp->all_vnis ? ~0 : mp->table_id, mp->all_vnis ? 0 : mp->vni,
			  mp->all_macs ? 0 : mp->mac);
  REPLY_MACRO2_ZERO_END (VL_API_BGP_EVPN_DUPLICATE_MACS_CLEAR_REPLY, ({ rmp->n_macs = n; }));
}

/* events */

static void
vl_api_want_bgp_events_t_handler (vl_api_want_bgp_events_t *mp)
{
  vl_api_want_bgp_events_reply_t *rmp;
  bgp_main_t *bm = &bgp_main;
  int rv = 0;

  if (bm->api_event_clients == 0)
    bm->api_event_clients = hash_create (0, sizeof (uword));
  if (mp->enable_disable)
    hash_set (bm->api_event_clients, mp->client_index, mp->pid);
  else if (hash_get (bm->api_event_clients, mp->client_index))
    hash_unset (bm->api_event_clients, mp->client_index);
  else
    rv = VNET_API_ERROR_INVALID_REGISTRATION;
  REPLY_MACRO_END (VL_API_WANT_BGP_EVENTS_REPLY);
}

static clib_error_t *
want_bgp_events_reaper (u32 client_index)
{
  if (bgp_main.api_event_clients)
    hash_unset (bgp_main.api_event_clients, client_index);
  return 0;
}

VL_MSG_API_REAPER_FUNCTION (want_bgp_events_reaper);

/* the event for each of the clients which can take it, a slow one misses it */
#define foreach_bgp_api_event_client(T, body)                                                      \
  do                                                                                               \
    {                                                                                              \
      u32 _client, _pid;                                                                           \
                                                                                                   \
      hash_foreach (_client, _pid, bgp_main.api_event_clients, ({                                  \
		      vl_api_registration_t *_r = vl_api_client_index_to_registration (_client);   \
                                                                                                   \
		      if (_r && vl_api_can_send_msg (_r))                                          \
			{                                                                          \
			  rmp = vl_msg_api_alloc (sizeof (*rmp));                                  \
			  clib_memset (rmp, 0, sizeof (*rmp));                                     \
			  rmp->_vl_msg_id = VL_API_##T + REPLY_MSG_ID_BASE;                        \
			  rmp->client_index = _client;                                             \
			  rmp->pid = _pid;                                                         \
			  body;                                                                    \
			  vl_api_send_msg_end (_r, rmp);                                           \
			}                                                                          \
		    }));                                                                           \
    }                                                                                              \
  while (0)

/* the session is established, or it goes away */
void
bgp_api_neighbor_event (bgp_conn_t *c, int is_up)
{
  bgp_peer_t *p = bgp_peer_get (c->peer_index);
  vl_api_bgp_neighbor_event_t *rmp;

  if (bgp_main.api_event_clients == 0)
    return;

  foreach_bgp_api_event_client (BGP_NEIGHBOR_EVENT, ({
				  ip_address_encode2 (&p->cfg.addr, &rmp->address);
				  rmp->table_id = p->cfg.table_id;
				  rmp->sw_if_index = p->cfg.sw_if_index;
				  rmp->is_up = is_up;
				  rmp->remote_as = c->remote_as;
				  if (!is_up && vec_len (c->notification) >= BGP_HDR_LEN + 2)
				    {
				      rmp->error_code = c->notification[BGP_HDR_LEN];
				      rmp->error_subcode = c->notification[BGP_HDR_LEN + 1];
				      rmp->error_sent = c->notification_sent;
				      if (!c->notification_sent)
					BGP_API_PUT_STR (rmp->message, p->last_message);
				    }
				}));
}

/* as often as the log has it */
void
bgp_api_route_refused_event (bgp_peer_t *p, bgp_prefix_t *pfx, char *reason)
{
  vl_api_bgp_route_refused_event_t *rmp;

  if (bgp_main.api_event_clients == 0)
    return;

  foreach_bgp_api_event_client (BGP_ROUTE_REFUSED_EVENT, ({
				  ip_address_encode2 (&p->cfg.addr, &rmp->address);
				  rmp->table_id = p->cfg.table_id;
				  rmp->sw_if_index = p->cfg.sw_if_index;
				  rmp->family = (vl_api_bgp_family_t) pfx->af;
				  BGP_API_PUT_FMT (rmp->nlri, "%U", format_bgp_prefix, pfx);
				  BGP_API_PUT_FMT (rmp->reason, "%s", reason);
				  rmp->n_refused = bgp_main.limits.n_refused[pfx->af];
				}));
}

#include <bgp/bgp.api.c>

static clib_error_t *
bgp_api_init (vlib_main_t *vm)
{
  bgp_msg_id_base = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (bgp_api_init);
