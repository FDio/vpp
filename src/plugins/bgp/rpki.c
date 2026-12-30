/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Russell McConnachie
 */

/* RPKI origin validation, RFC 6811, with the VRPs of RTR caches, RFC 8210, or
   RFC 6810 when a cache does not have version 1, and static ones. The state of
   a route is found when a policy looks at it, the policies run again when the
   VRPs change. */

#include <bgp/bgp.h>

/* PDU types */
#define BGP_RTR_SERIAL_NOTIFY  0
#define BGP_RTR_SERIAL_QUERY   1
#define BGP_RTR_RESET_QUERY    2
#define BGP_RTR_CACHE_RESPONSE 3
#define BGP_RTR_IP4_PREFIX     4
#define BGP_RTR_IP6_PREFIX     6
#define BGP_RTR_END_OF_DATA    7
#define BGP_RTR_CACHE_RESET    8
#define BGP_RTR_ERROR	       10

#define BGP_RTR_ERR_CORRUPT	0
#define BGP_RTR_ERR_NO_DATA	2
#define BGP_RTR_ERR_BAD_VERSION 4

#define BGP_RTR_HDR_LEN 8
#define BGP_RTR_MAX_LEN 65536

/* seconds for the response to a query, and for all of it */
#define BGP_RTR_RESPONSE_TIME 60
#define BGP_RTR_DATA_TIME     600

u8 *
format_bgp_rpki_state (u8 *s, va_list *args)
{
  static const char *names[] = {
#define _(f, n) [BGP_RPKI_##f] = n,
    foreach_bgp_rpki_state
#undef _
  };

  return format (s, "%s", names[va_arg (*args, int)]);
}

static int
bgp_vrp_cmp (void *a, void *b)
{
  return memcmp (a, b, sizeof (bgp_vrp_t));
}

/* the policies run again if they depend on the VRPs */
static void
bgp_rpki_revalidate (void)
{
  bgp_main_t *bm = &bgp_main;
  int used = bm->rpki.reject_invalid;
  bgp_policy_term_t *t;
  bgp_policy_t *p;

  pool_foreach (p, bm->policies)
    vec_foreach (t, p->terms)
      used |= t->has_rpki;
  if (!used)
    return;
  bgp_rib_reimport_all ();
  bgp_rib_reexport_all ();
}

/* the VRPs of a cache or the static ones changed */
static void
bgp_rpki_rebuild (void)
{
  bgp_main_t *bm = &bgp_main;
  bgp_rpki_main_t *rm = &bm->rpki;
  bgp_vrp_t *v, *vrps;
  bgp_client_t *cl;
  u32 n = 0;

  hash_free (rm->by_prefix);
  vec_free (rm->vrps);
  clib_memset (rm->lens, 0, sizeof (rm->lens));

  vrps = vec_dup (rm->static_vrps);
  pool_foreach (cl, bm->clients)
    if (cl->type == BGP_CLIENT_RPKI)
      vec_append (vrps, cl->rpki.vrps);
  vec_sort_with_function (vrps, bgp_vrp_cmp);
  vec_foreach (v, vrps)
    if (n == 0 || bgp_vrp_cmp (&vrps[n - 1], v))
      vrps[n++] = *v;
  if (vrps)
    vec_set_len (vrps, n);

  rm->vrps = vrps;
  rm->by_prefix = hash_create_mem (n, BGP_VRP_KEY_LEN, sizeof (uword));
  vec_foreach (v, vrps)
    if (v == vrps || memcmp (v - 1, v, BGP_VRP_KEY_LEN))
      {
	hash_set_mem (rm->by_prefix, v, v - vrps);
	rm->lens[v->is_ip6][v->len / 64] |= 1ULL << v->len % 64;
      }

  bgp_rpki_revalidate ();
}

/* valid if a VRP has the AS and allows the length, invalid if there are only
   others for the prefix. ASN 0 is never valid. */
bgp_rpki_state_t
bgp_rpki_validate (ip46_address_t *addr, u8 is_ip6, u8 len, u32 asn)
{
  bgp_rpki_main_t *rm = &bgp_main.rpki;
  bgp_rpki_state_t state = BGP_RPKI_NOT_FOUND;

  if (vec_len (rm->vrps) == 0)
    return BGP_RPKI_NOT_FOUND;

  for (u32 l = 0; l <= len; l++)
    {
      bgp_vrp_t key = { .addr = *addr, .is_ip6 = is_ip6, .len = l }, *v;
      uword *p;

      if ((rm->lens[is_ip6][l / 64] & 1ULL << l % 64) == 0)
	continue;
      if (is_ip6)
	ip6_address_normalize (&key.addr.ip6, l);
      else
	ip4_address_normalize (&key.addr.ip4, l);
      p = hash_get_mem (rm->by_prefix, &key);
      if (p == 0)
	continue;
      for (v = rm->vrps + p[0]; v < vec_end (rm->vrps) && !memcmp (v, &key, BGP_VRP_KEY_LEN); v++)
	if (asn && v->asn == asn && len <= v->max_len)
	  return BGP_RPKI_VALID;
      state = BGP_RPKI_INVALID;
    }
  return state;
}

bgp_rpki_state_t
bgp_rpki_route_state (bgp_prefix_t *pfx, bgp_attr_t *a)
{
  u32 asn;

  if (pfx->af == BGP_AF_L2VPN_EVPN || vec_len (bgp_main.rpki.vrps) == 0)
    return BGP_RPKI_NOT_FOUND;

  /* a route of the own AS has none in its path */
  asn = bgp_as_path_origin (a->as_path);
  if (asn == ~0)
    {
      bgp_speaker_config_t *cfg = bgp_speaker_config (pfx->table_id);

      asn = cfg->confed_id ? cfg->confed_id : cfg->asn;
    }
  return bgp_rpki_validate (&pfx->addr, pfx->af == BGP_AF_IP6_UNICAST, pfx->len, asn);
}

/* a PDU without data, or a serial query */
static void
bgp_rtr_query (bgp_client_t *cl)
{
  bgp_rpki_cache_t *r = &cl->rpki;
  int is_serial = r->has_data && !r->need_all;
  u32 len = is_serial ? 12 : BGP_RTR_HDR_LEN;
  u8 m[12] = { r->version, is_serial ? BGP_RTR_SERIAL_QUERY : BGP_RTR_RESET_QUERY };

  if (is_serial)
    {
      *(u16u *) (m + 2) = clib_host_to_net_u16 (r->session_id);
      *(u32u *) (m + 8) = clib_host_to_net_u32 (r->serial);
    }
  *(u32u *) (m + 4) = clib_host_to_net_u32 (len);
  bgp_client_send (cl, m, len);
  r->n_queries++;
  r->query_at = vlib_time_now (vlib_get_main ());
  r->next_query_at = 0;
  r->is_waiting = 1;
}

/* the error goes to the cache and the connection away */
static void
bgp_rtr_error (bgp_client_t *cl, u16 code, char *text)
{
  u32 text_len = strlen (text);
  u8 *m = 0;

  vec_validate (m, 15);
  m[0] = cl->rpki.version;
  m[1] = BGP_RTR_ERROR;
  *(u16u *) (m + 2) = clib_host_to_net_u16 (code);
  *(u32u *) (m + 4) = clib_host_to_net_u32 (16 + text_len);
  /* it does not have the PDU */
  *(u32u *) (m + 12) = clib_host_to_net_u32 (text_len);
  vec_add (m, text, text_len);
  bgp_client_send (cl, m, vec_len (m));
  vec_free (m);
  bgp_client_drop (cl, text);
}

static void
bgp_rtr_reset (bgp_rpki_cache_t *r)
{
  vec_free (r->changes);
  r->in_response = r->is_waiting = r->is_all = 0;
}

static void
bgp_rpki_up (bgp_client_t *cl)
{
  bgp_rtr_reset (&cl->rpki);
  cl->rpki.version_seen = 0;
  bgp_rtr_query (cl);
}

/* the VRPs stay until they expire */
static void
bgp_rpki_down (bgp_client_t *cl)
{
  bgp_rtr_reset (&cl->rpki);
}

static void
bgp_rpki_free (bgp_client_t *cl)
{
  bgp_rtr_reset (&cl->rpki);
  vec_free (cl->rpki.vrps);
}

static void
bgp_rtr_prefix (bgp_rpki_cache_t *r, u8 *pdu, u8 is_ip6)
{
  bgp_vrp_change_t ch = { .is_add = pdu[8] & 1, .seq = vec_len (r->changes) };
  bgp_vrp_t *v = &ch.vrp;
  u8 max = is_ip6 ? 128 : 32;

  v->is_ip6 = is_ip6;
  v->len = pdu[9];
  v->max_len = pdu[10];
  if (v->len > max || v->max_len > max || v->max_len < v->len)
    return;
  if (is_ip6)
    {
      clib_memcpy (&v->addr.ip6, pdu + 12, 16);
      ip6_address_normalize (&v->addr.ip6, v->len);
      v->asn = clib_net_to_host_u32 (*(u32u *) (pdu + 28));
    }
  else
    {
      clib_memcpy (&v->addr.ip4, pdu + 12, 4);
      ip4_address_normalize (&v->addr.ip4, v->len);
      v->asn = clib_net_to_host_u32 (*(u32u *) (pdu + 16));
    }
  vec_add1 (r->changes, ch);
}

static int
bgp_vrp_change_cmp (void *a, void *b)
{
  bgp_vrp_change_t *x = a, *y = b;
  int rv = bgp_vrp_cmp (&x->vrp, &y->vrp);

  return rv ? rv : (x->seq > y->seq) - (x->seq < y->seq);
}

/* the response is complete, its last change of a VRP counts */
static void
bgp_rtr_apply (bgp_rpki_cache_t *r)
{
  bgp_vrp_t *old = r->is_all ? 0 : r->vrps, *o = old, *new = 0;
  bgp_vrp_change_t *ch, *end = vec_end (r->changes);

  if (vec_len (r->changes) == 0 && !r->is_all)
    return;

  vec_sort_with_function (r->changes, bgp_vrp_change_cmp);
  vec_foreach (ch, r->changes)
    {
      if (ch + 1 < end && bgp_vrp_cmp (&ch->vrp, &ch[1].vrp) == 0)
	continue;
      for (; o < vec_end (old) && bgp_vrp_cmp (o, &ch->vrp) < 0; o++)
	vec_add1 (new, *o);
      if (o < vec_end (old) && bgp_vrp_cmp (o, &ch->vrp) == 0)
	o++;
      if (ch->is_add)
	vec_add1 (new, ch->vrp);
    }
  for (; o < vec_end (old); o++)
    vec_add1 (new, *o);

  vec_free (r->vrps);
  r->vrps = new;
  bgp_rpki_rebuild ();
}

static void
bgp_rtr_end_of_data (bgp_client_t *cl, u8 *pdu, u32 len, f64 now)
{
  bgp_rpki_cache_t *r = &cl->rpki;

  r->serial = clib_net_to_host_u32 (*(u32u *) (pdu + 8));
  /* the intervals of the cache in the limits of RFC 8210 section 6 */
  if (r->version && len >= 24)
    {
      r->refresh = clib_clamp (clib_net_to_host_u32 (*(u32u *) (pdu + 12)), 1, 86400);
      r->retry = clib_clamp (clib_net_to_host_u32 (*(u32u *) (pdu + 16)), 1, 7200);
      r->expire = clib_clamp (clib_net_to_host_u32 (*(u32u *) (pdu + 20)), 600, 172800);
    }
  bgp_rtr_apply (r);
  bgp_rtr_reset (r);
  r->has_data = 1;
  r->need_all = 0;
  r->n_updates++;
  r->data_at = now;
  /* before the data expires */
  r->next_query_at = now + clib_min (r->refresh, clib_max (r->expire / 2, 1));
  bgp_log_info ("RPKI cache %U: serial %u, %u VRPs", format_ip_address, &cl->addr, r->serial,
		vec_len (r->vrps));
}

/* returns 0 if the connection is gone */
static int
bgp_rtr_error_input (bgp_client_t *cl, u8 *pdu, u32 len, u16 code, f64 now)
{
  bgp_rpki_cache_t *r = &cl->rpki;
  /* the length of the PDU it is about, and the one of its text */
  u32 pdu_len = len >= 16 ? clib_net_to_host_u32 (*(u32u *) (pdu + 8)) : ~0, text_len = 0;

  if (len >= 16 && pdu_len <= len - 16)
    text_len = clib_net_to_host_u32 (*(u32u *) (pdu + 12 + pdu_len));

  vec_free (cl->last_error);
  cl->last_error = format (0, "the cache sent the error %u", code);
  if (text_len && text_len <= len - 16 - pdu_len)
    {
      cl->last_error = format (cl->last_error, ": ");
      for (u32 i = 0; i < clib_min (text_len, 200); i++)
	{
	  u8 ch = pdu[16 + pdu_len + i];

	  vec_add1 (cl->last_error, ch >= ' ' && ch < 0x7f ? ch : '.');
	}
    }

  if (code == BGP_RTR_ERR_NO_DATA)
    {
      r->is_waiting = 0;
      r->next_query_at = now + r->retry;
      return 1;
    }

  bgp_client_drop (cl, 0);
  /* the cache may have version 0 only, RFC 8210 section 7 */
  if (code == BGP_RTR_ERR_BAD_VERSION && r->version)
    {
      r->version = 0;
      cl->connect_at = now;
    }
  return 0;
}

/* returns 0 if the connection is gone */
static int
bgp_rtr_input (bgp_client_t *cl, u8 *pdu, u32 len)
{
  bgp_rpki_cache_t *r = &cl->rpki;
  u8 version = pdu[0], type = pdu[1];
  u16 session_id = clib_net_to_host_u16 (*(u16u *) (pdu + 2));
  f64 now = vlib_time_now (vlib_get_main ());
  static const u8 min_len[] = {
    [BGP_RTR_IP4_PREFIX] = 20,
    [BGP_RTR_IP6_PREFIX] = 32,
    [BGP_RTR_END_OF_DATA] = 12,
  };

  if (type == BGP_RTR_ERROR)
    return bgp_rtr_error_input (cl, pdu, len, session_id, now);

  if (type < ARRAY_LEN (min_len) && len < min_len[type])
    {
      bgp_rtr_error (cl, BGP_RTR_ERR_CORRUPT, "a PDU is too short");
      return 0;
    }

  if (version != r->version)
    {
      /* the first PDU of the cache has the version of both */
      if (r->version_seen || version > r->version)
	{
	  bgp_rtr_error (cl, BGP_RTR_ERR_BAD_VERSION, "unexpected version");
	  return 0;
	}
      r->version = version;
    }
  r->version_seen = 1;

  switch (type)
    {
    case BGP_RTR_SERIAL_NOTIFY:
      if (!r->in_response && !r->is_waiting)
	bgp_rtr_query (cl);
      break;

    case BGP_RTR_CACHE_RESPONSE:
      bgp_rtr_reset (r);
      r->in_response = 1;
      /* the old data is used until the new one is complete */
      if (!r->has_data || r->need_all || session_id != r->session_id)
	{
	  r->is_all = r->need_all = 1;
	  r->session_id = session_id;
	}
      break;

    case BGP_RTR_IP4_PREFIX:
    case BGP_RTR_IP6_PREFIX:
      if (!r->in_response)
	break;
      if (bgp_main.limits.mem_low)
	{
	  bgp_client_drop (cl, "the memory is low");
	  return 0;
	}
      bgp_rtr_prefix (r, pdu, type == BGP_RTR_IP6_PREFIX);
      break;

    case BGP_RTR_END_OF_DATA:
      if (r->in_response)
	bgp_rtr_end_of_data (cl, pdu, len, now);
      break;

    case BGP_RTR_CACHE_RESET:
      r->need_all = 1;
      bgp_rtr_query (cl);
      break;

    default:
      /* router keys are not used */
      break;
    }
  return 1;
}

static void
bgp_rpki_input (bgp_client_t *cl, bgp_conn_t *c)
{
  u32 off = 0;

  while (vec_len (c->rx) - off >= BGP_RTR_HDR_LEN)
    {
      u8 *pdu = c->rx + off;
      u32 len = clib_net_to_host_u32 (*(u32u *) (pdu + 4));

      if (len < BGP_RTR_HDR_LEN || len > BGP_RTR_MAX_LEN)
	{
	  bgp_rtr_error (cl, BGP_RTR_ERR_CORRUPT, "the length of a PDU is wrong");
	  return;
	}
      if (vec_len (c->rx) - off < len)
	break;
      if (bgp_rtr_input (cl, pdu, len) == 0)
	return;
      off += len;
    }
  vec_delete (c->rx, off, 0);
}

static f64
bgp_rpki_timer (bgp_client_t *cl, f64 now)
{
  bgp_rpki_cache_t *r = &cl->rpki;
  f64 response_at = 0, expire_at = r->has_data ? r->data_at + r->expire : 0;

  if (cl->is_up)
    {
      if (r->is_waiting || r->in_response)
	response_at = r->query_at + (r->in_response ? BGP_RTR_DATA_TIME : BGP_RTR_RESPONSE_TIME);
      if (response_at && now >= response_at)
	{
	  bgp_client_drop (cl, "it does not answer");
	  response_at = 0;
	}
      else if (r->next_query_at && now >= r->next_query_at)
	{
	  bgp_rtr_query (cl);
	  response_at = now + BGP_RTR_RESPONSE_TIME;
	}
    }

  if (expire_at && now >= expire_at)
    {
      bgp_log_warn ("RPKI cache %U: its VRPs expired", format_ip_address, &cl->addr);
      r->has_data = 0;
      expire_at = 0;
      vec_free (r->vrps);
      bgp_rpki_rebuild ();
    }

  return bgp_timer_min (bgp_timer_min (response_at, expire_at), cl->is_up ? r->next_query_at : 0);
}

const bgp_client_vft_t bgp_rpki_client_vft = {
  .up = bgp_rpki_up,
  .down = bgp_rpki_down,
  .input = bgp_rpki_input,
  .timer = bgp_rpki_timer,
  .free = bgp_rpki_free,
};

/* a setting which is 0 has its default */
clib_error_t *
bgp_rpki_cache_set (u32 table_id, ip_address_t *addr, u16 port, ip_address_t *local_addr,
		    u32 refresh, u32 retry, u32 expire)
{
  bgp_client_t *cl;

  if (bgp_main.is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");

  port = port ? port : BGP_RPKI_PORT;
  retry = retry ? retry : BGP_RPKI_RETRY;
  cl = bgp_client_find (BGP_CLIENT_RPKI, table_id, addr, port);
  if (cl && ip_address_cmp (&cl->local_addr, local_addr))
    {
      cl->local_addr = *local_addr;
      bgp_client_conn_free (cl);
      cl->connect_at = 0;
    }
  if (cl == 0)
    {
      /* a failed connect is tried again earlier than a query */
      cl = bgp_client_add (BGP_CLIENT_RPKI, table_id, addr, port, local_addr, 30);
      cl->rpki.version = 1;
    }
  cl->retry = clib_min (retry, 30);
  cl->rpki.refresh = cl->rpki.cfg_refresh = refresh ? refresh : BGP_RPKI_REFRESH;
  cl->rpki.retry = cl->rpki.cfg_retry = retry;
  cl->rpki.expire = cl->rpki.cfg_expire = expire ? expire : BGP_RPKI_EXPIRE;
  bgp_kick ();
  return 0;
}

clib_error_t *
bgp_rpki_cache_del (u32 table_id, ip_address_t *addr, u16 port)
{
  bgp_client_t *cl;

  cl = bgp_client_find (BGP_CLIENT_RPKI, table_id, addr, port ? port : BGP_RPKI_PORT);
  if (cl == 0)
    return clib_error_return (0, "RPKI cache %U not found", format_ip_address, addr);
  bgp_client_del (cl);
  bgp_rpki_rebuild ();
  return 0;
}

/* max_len 0 is the length of the prefix */
clib_error_t *
bgp_rpki_roa_set (ip_prefix_t *ip, u32 max_len, u32 asn, int is_add)
{
  bgp_rpki_main_t *rm = &bgp_main.rpki;
  ip_prefix_t pfx = *ip;
  bgp_vrp_t vrp = { .asn = asn }, *v;

  if (bgp_main.is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");

  ip_prefix_normalize (&pfx);
  ip_address_to_46 (&pfx.addr, &vrp.addr);
  vrp.is_ip6 = ip_prefix_version (&pfx) == AF_IP6;
  vrp.len = pfx.len;
  vrp.max_len = max_len ? max_len : pfx.len;
  if (max_len && (max_len < pfx.len || max_len > (vrp.is_ip6 ? 128 : 32)))
    return clib_error_return (0, "the maximum length does not fit %U", format_ip_prefix, &pfx);

  vec_foreach (v, rm->static_vrps)
    if (bgp_vrp_cmp (v, &vrp) == 0)
      break;
  if (is_add == (v < vec_end (rm->static_vrps)))
    return is_add ? 0 : clib_error_return (0, "there is no such ROA");
  if (is_add)
    vec_add1 (rm->static_vrps, vrp);
  else
    vec_del1 (rm->static_vrps, v - rm->static_vrps);
  bgp_rpki_rebuild ();
  return 0;
}

clib_error_t *
bgp_rpki_reject_invalid_set (u8 reject_invalid)
{
  if (bgp_main.is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");
  if (bgp_main.rpki.reject_invalid != reject_invalid)
    {
      bgp_main.rpki.reject_invalid = reject_invalid;
      bgp_rib_reimport_all ();
      bgp_kick ();
    }
  return 0;
}

/* after the servers are gone */
void
bgp_rpki_del_all (void)
{
  bgp_rpki_main_t *rm = &bgp_main.rpki;

  hash_free (rm->by_prefix);
  vec_free (rm->vrps);
  vec_free (rm->static_vrps);
  *rm = (bgp_rpki_main_t) {};
}
