/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The TCP Authentication Option, RFC 5925, with the algorithms of RFC 5926,
   and the TCP MD5 signature option, RFC 2385 */

#include <vnet/tcp/tcp_inlines.h>

#define TCP_AO_MAC_LEN (TCP_OPTION_LEN_AO - 4)
#define TCP_MD5_LEN    (TCP_OPTION_LEN_MD5 - 2)

tcp_ao_main_t tcp_ao_main;

typedef struct
{
  const char *name;
  vnet_crypto_alg_t crypto_alg;
  /* length of the traffic keys, the output of the KDF */
  u8 key_len;
} tcp_ao_alg_data_t;

static const tcp_ao_alg_data_t tcp_ao_algs[] = {
  [TRANSPORT_AO_ALG_HMAC_SHA1_96] = {
    .name = "hmac-sha-1-96",
    .crypto_alg = VNET_CRYPTO_ALG_SHA1_160,
    .key_len = 20,
  },
  [TRANSPORT_AO_ALG_AES_128_CMAC_96] = {
    .name = "aes-128-cmac-96",
    .crypto_alg = VNET_CRYPTO_ALG_AES_128_CMAC,
    .key_len = 16,
  },
  [TRANSPORT_AO_ALG_TCP_MD5] = {
    .name = "tcp-md5",
  },
};

static vnet_crypto_ctx_t *
tcp_ao_ctx_create (transport_ao_alg_t alg, const u8 *key, u32 key_len)
{
  vnet_crypto_ctx_t *ctx = vnet_crypto_ctx_create (tcp_ao_algs[alg].crypto_alg);

  if (ctx && !vnet_crypto_ctx_set_auth_key (ctx, key, key_len))
    {
      vnet_crypto_ctx_destroy (vlib_get_main (), ctx);
      return 0;
    }
  return ctx;
}

static int
tcp_ao_crypto (vlib_main_t *vm, vnet_crypto_ctx_t *ctx, u8 *src, u32 len, u8 *out, u8 out_len)
{
  vnet_crypto_op_t op = {};

  vnet_crypto_op_init (ctx, &op);
  op.type = VNET_CRYPTO_OP_TYPE_HMAC;
  op.auth_src = src;
  op.auth_src_len = len;
  op.auth = out;
  op.auth_len = out_len;
  /* coverity[overrun-buffer-val] - n_ops is 1, ops[1] is never read */
  vnet_crypto_process_ops (vm, &op, 0, 1);
  return op.status == VNET_CRYPTO_OP_STATUS_COMPLETED ? 0 : -1;
}

static u8 *
tcp_ao_addr (ip46_address_t *a, u8 is_ip4)
{
  return is_ip4 ? a->ip4.as_u8 : a->ip6.as_u8;
}

/* The traffic key of a direction of the connection, RFC 5926 section 3.1.1, written to key.
   The ISNs are in host order, the one of the receiving end is 0 for a SYN. */
static int
tcp_ao_traffic_key (vlib_main_t *vm, tcp_ao_key_t *k, tcp_connection_t *tc, int is_rx, u32 lcl_isn,
		    u32 rmt_isn, u8 *key)
{
  u8 in[1 + 6 + 2 * 16 + 2 * 2 + 2 * 4 + 2], *p = in;
  u8 alen = tc->c_is_ip4 ? 4 : 16, key_len = tcp_ao_algs[k->cfg.alg].key_len;
  ip46_address_t *src = &tc->c_lcl_ip, *dst = &tc->c_rmt_ip;
  u16 sport = tc->c_lcl_port, dport = tc->c_rmt_port;
  u32 sisn = lcl_isn, disn = rmt_isn;

  if (is_rx)
    {
      src = &tc->c_rmt_ip;
      dst = &tc->c_lcl_ip;
      sport = tc->c_rmt_port;
      dport = tc->c_lcl_port;
      sisn = rmt_isn;
      disn = lcl_isn;
    }

  *p++ = 1;
  clib_memcpy (p, "TCP-AO", 6);
  p += 6;
  clib_memcpy (p, tcp_ao_addr (src, tc->c_is_ip4), alen);
  p += alen;
  clib_memcpy (p, tcp_ao_addr (dst, tc->c_is_ip4), alen);
  p += alen;
  *(u16u *) p = sport;
  *(u16u *) (p + 2) = dport;
  *(u32u *) (p + 4) = clib_host_to_net_u32 (sisn);
  *(u32u *) (p + 8) = clib_host_to_net_u32 (disn);
  *(u16u *) (p + 12) = clib_host_to_net_u16 (key_len << 3);
  p += 14;

  if (k->kdf_ctx == 0)
    return -1;
  return tcp_ao_crypto (vm, k->kdf_ctx, in, p - in, key, key_len);
}

/* The traffic ctx a connection keeps, once both ISNs are known */
static vnet_crypto_ctx_t *
tcp_ao_traffic_ctx (vlib_main_t *vm, tcp_ao_key_t *k, tcp_connection_t *tc, int is_rx, u32 lcl_isn,
		    u32 rmt_isn)
{
  vnet_crypto_ctx_t *ctx = 0;
  u8 key[20];

  if (tcp_ao_traffic_key (vm, k, tc, is_rx, lcl_isn, rmt_isn, key) == 0)
    ctx = tcp_ao_ctx_create (k->cfg.alg, key, tcp_ao_algs[k->cfg.alg].key_len);
  clib_memset (key, 0, sizeof (key));
  return ctx;
}

/* The traffic ctx of a segment with a SYN, or of a half-open connection, which all threads read.
   It is the ctx of the thread for the algorithm, keyed again for each segment: one created and
   destroyed for each would only be freed at the next barrier, so forged SYNs would grow memory */
static vnet_crypto_ctx_t *
tcp_ao_tmp_ctx (vlib_main_t *vm, tcp_ao_key_t *k, tcp_connection_t *tc, int is_rx, u32 lcl_isn,
		u32 rmt_isn)
{
  tcp_ao_per_thread_t *ptd = vec_elt_at_index (tcp_ao_main.per_thread, vm->thread_index);
  vnet_crypto_ctx_t **ctx = ptd->tmp_ctx + k->cfg.alg;
  u8 key[20], key_len = tcp_ao_algs[k->cfg.alg].key_len;
  int rv;

  rv = tcp_ao_traffic_key (vm, k, tc, is_rx, lcl_isn, rmt_isn, key);
  if (rv == 0)
    {
      if (*ctx == 0)
	*ctx = tcp_ao_ctx_create (k->cfg.alg, key, key_len);
      else if (!vnet_crypto_ctx_set_auth_key (*ctx, key, key_len))
	rv = -1;
    }

  clib_memset (key, 0, sizeof (key));
  return rv == 0 ? *ctx : 0;
}

/* 1 if the key is for the peer, a key for any peer has a prefix of length 0 */
static int
tcp_ao_key_matches (transport_ao_key_t *cfg, ip46_address_t *peer, u8 is_ip4)
{
  u8 *a, *b, n_bytes = cfg->peer_len >> 3, n_bits = cfg->peer_len & 7;

  if (cfg->peer_len == 0)
    return 1;
  if (cfg->is_ip4 != is_ip4)
    return 0;

  a = tcp_ao_addr (peer, is_ip4);
  b = tcp_ao_addr (&cfg->peer, is_ip4);
  if (memcmp (a, b, n_bytes) != 0)
    return 0;
  return n_bits == 0 || ((a[n_bytes] ^ b[n_bytes]) & (u8) (0xff << (8 - n_bits))) == 0;
}

/* Checks the config of a key and makes the KDF of k with it. The KDF of
   AES-128-CMAC takes a key of 16 bytes, a key of another length is reduced
   to it, RFC 5926 section 3.1.1.2. */
static int
tcp_ao_key_init (tcp_ao_key_t *k, transport_ao_key_t *cfg)
{
  vlib_main_t *vm = vlib_get_main ();
  u8 zero[16] = {}, cmac_key[16];
  vnet_crypto_ctx_t *ctx;
  int rv = -1;

  if (cfg->alg >= ARRAY_LEN (tcp_ao_algs) || cfg->key_len == 0 ||
      cfg->key_len > TRANSPORT_AO_MAX_KEY_LEN || cfg->peer_len > (cfg->is_ip4 ? 32 : 128))
    return -1;

  *k = (tcp_ao_key_t) { .cfg = *cfg };

  /* MD5 has no KDF, the key is hashed with each segment */
  if (cfg->alg == TRANSPORT_AO_ALG_TCP_MD5)
    return tcp_ao_main.md5_ctx ? 0 : -1;

  if (cfg->alg == TRANSPORT_AO_ALG_AES_128_CMAC_96 && cfg->key_len != sizeof (cmac_key))
    {
      ctx = tcp_ao_ctx_create (cfg->alg, zero, sizeof (zero));
      if (ctx)
	{
	  rv = tcp_ao_crypto (vm, ctx, cfg->key, cfg->key_len, cmac_key, sizeof (cmac_key));
	  vnet_crypto_ctx_destroy (vm, ctx);
	}
      clib_memset (k->cfg.key, 0, sizeof (k->cfg.key));
      clib_memcpy (k->cfg.key, cmac_key, sizeof (cmac_key));
      k->cfg.key_len = sizeof (cmac_key);
      clib_memset (cmac_key, 0, sizeof (cmac_key));
      if (rv)
	goto done;
    }

  k->kdf_ctx = tcp_ao_ctx_create (cfg->alg, k->cfg.key, k->cfg.key_len);
  rv = k->kdf_ctx ? 0 : -1;

done:
  if (rv)
    clib_memset (k, 0, sizeof (*k));
  return rv;
}

static void
tcp_ao_key_free (vlib_main_t *vm, tcp_ao_key_t *k)
{
  vnet_crypto_ctx_t *ctxs[] = { k->kdf_ctx, k->tx_ctx, k->rx_ctx };

  for (u32 i = 0; i < ARRAY_LEN (ctxs); i++)
    if (ctxs[i])
      vnet_crypto_ctx_destroy (vm, ctxs[i]);
  clib_memset (k, 0, sizeof (*k));
}

/* k is a copy of cfg, a key which is checked already, with its KDF */
static int
tcp_ao_key_copy (tcp_ao_key_t *k, transport_ao_key_t *cfg)
{
  *k = (tcp_ao_key_t) { .cfg = *cfg };
  if (cfg->alg == TRANSPORT_AO_ALG_TCP_MD5)
    return 0;
  k->kdf_ctx = tcp_ao_ctx_create (cfg->alg, cfg->key, cfg->key_len);
  return k->kdf_ctx ? 0 : -1;
}

/* the index of the key with the SendID or the RecvID, ~0 if there is none */
static u32
tcp_ao_key_find (tcp_protect_t *ao, int by_send_id, u8 id)
{
  for (u32 i = 0; i < vec_len (ao->keys); i++)
    if ((by_send_id ? ao->keys[i].cfg.send_id : ao->keys[i].cfg.recv_id) == id)
      return i;
  return ~0;
}

void
tcp_protect_free_keys (tcp_protect_t *p)
{
  vlib_main_t *vm = vlib_get_main ();
  tcp_ao_key_t *k;

  vec_foreach (k, p->keys)
    tcp_ao_key_free (vm, k);
  vec_free (p->keys);
}

void
tcp_protect_attach (tcp_connection_t *tc, tcp_protect_t *p)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  tcp_protect_t *e;

  ASSERT (!(tc->cfg_flags & TCP_CFG_F_PROTECTED));
  if (p->keys == 0 && p->min_ttl == 0)
    return;

  pool_get_aligned_safe (wrk->protect, e, 0);
  *e = *p;
  tc->protect_index = e - wrk->protect;
  tc->cfg_flags |= TCP_CFG_F_PROTECTED;
  if (p->keys)
    __atomic_add_fetch (&tcp_ao_main.n_conns, 1, __ATOMIC_RELAXED);
}

void
tcp_protect_free (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  tcp_protect_t *p = tcp_protect_get (tc);

  if (p->keys)
    __atomic_sub_fetch (&tcp_ao_main.n_conns, 1, __ATOMIC_RELAXED);
  tcp_protect_free_keys (p);
  pool_put (wrk->protect, p);
  tc->cfg_flags &= ~TCP_CFG_F_PROTECTED;
}

void
tcp_protect_set_min_ttl (tcp_connection_t *tc, u8 min_ttl)
{
  tcp_protect_t protect = { .min_ttl = min_ttl }, *p;

  if (!(tc->cfg_flags & TCP_CFG_F_PROTECTED))
    {
      tcp_protect_attach (tc, &protect);
      return;
    }

  p = tcp_protect_get (tc);
  p->min_ttl = min_ttl;
  /* nothing is left to check */
  if (min_ttl == 0 && p->keys == 0)
    tcp_protect_free (tc);
}

/* the keys flagged current and rnext, the first one if none is */
static void
tcp_ao_conn_select_keys (tcp_protect_t *ao)
{
  u8 rnext = ~0;

  ao->cur = 0;
  for (u32 i = 0; i < vec_len (ao->keys); i++)
    {
      if (ao->keys[i].cfg.flags & TRANSPORT_AO_KEY_F_CURRENT)
	ao->cur = i;
      if (ao->keys[i].cfg.flags & TRANSPORT_AO_KEY_F_RNEXT)
	rnext = i;
    }
  ao->rnext_is_set = rnext != (u8) ~0;
  ao->rnext = ao->rnext_is_set ? rnext : ao->cur;
  ao->is_md5 = ao->keys[0].cfg.alg == TRANSPORT_AO_ALG_TCP_MD5;
}

int
tcp_protect_init_keys (tcp_protect_t *p, transport_ao_key_t *keys, u32 n_keys, ip46_address_t *peer,
		       u8 is_ip4, u8 is_listen)
{
  transport_ao_key_t *cfg, *md5 = 0;
  tcp_ao_key_t k;

  for (u32 i = 0; i < n_keys; i++)
    {
      cfg = keys + i;

      /* a listener keeps the keys of all its peers */
      if (!is_listen && !tcp_ao_key_matches (cfg, peer, is_ip4))
	continue;

      if (!is_listen && cfg->alg == TRANSPORT_AO_ALG_TCP_MD5)
	{
	  if (!md5 || cfg->peer_len > md5->peer_len)
	    md5 = cfg;
	  continue;
	}

      /* the KeyIDs tell the keys of a connection apart */
      if (!is_listen && (tcp_ao_key_find (p, 1, cfg->send_id) != ~0 ||
			 tcp_ao_key_find (p, 0, cfg->recv_id) != ~0))
	goto error;
      if (tcp_ao_key_init (&k, cfg))
	goto error;
      vec_add1 (p->keys, k);
    }

  /* a connection uses TCP-AO or MD5, not both, RFC 5925 section 1 */
  if (md5)
    {
      if (vec_len (p->keys) || tcp_ao_key_init (&k, md5))
	goto error;
      vec_add1 (p->keys, k);
    }

  /* a connection which is configured with TCP-AO does not go without it */
  if (vec_len (p->keys) == 0)
    goto error;

  tcp_ao_conn_select_keys (p);
  return 0;

error:
  tcp_protect_free_keys (p);
  return SESSION_E_INVALID;
}

int
tcp_protect_init (tcp_protect_t *p, transport_endpoint_cfg_t *tep, u8 is_listen)
{
  transport_endpt_ext_cfg_t *ext_cfg;
  transport_ao_key_t *keys = 0, *key;
  u32 n_keys, key_index;
  int rv = 0;

  clib_memset (p, 0, sizeof (*p));
  ASSERT (tep->transport_flags & TRANSPORT_CFG_F_PROTECTED);
  /* an app that asks for protection without a cfg gets no unprotected connection */
  ext_cfg = transport_endpoint_get_ext_cfg (tep, TRANSPORT_ENDPT_EXT_CFG_TCP_AO);
  if (ext_cfg == 0 || ext_cfg->len < sizeof (transport_endpt_tcp_ao_cfg_t))
    return SESSION_E_INVALID;

  p->min_ttl = ext_cfg->tcp_ao.min_ttl;
  n_keys = (ext_cfg->len - sizeof (transport_endpt_tcp_ao_cfg_t)) / sizeof (u32);
  /* a minimum TTL protects without keys, a cfg with neither does not */
  if (n_keys == 0)
    return p->min_ttl != 0 ? 0 : SESSION_E_INVALID;

  /* the keys of the app crypto of the app, by their indices */
  vec_validate (keys, n_keys - 1);
  for (u32 i = 0; i < n_keys; i++)
    {
      clib_memcpy (&key_index, ext_cfg->tcp_ao.key_indices + i, sizeof (u32));
      key = transport_endpoint_get_tcp_ao_key (tep, key_index);
      if (!key)
	{
	  rv = SESSION_E_INVALID;
	  goto done;
	}
      keys[i] = *key;
    }

  rv = tcp_protect_init_keys (p, keys, n_keys, &tep->ip, tep->is_ip4, is_listen);

done:
  clib_memset (keys, 0, vec_len (keys) * sizeof (keys[0]));
  vec_free (keys);
  return rv;
}

int
tcp_protect_init_from_endpoint (tcp_connection_t *tc, transport_endpoint_cfg_t *tep)
{
  tcp_protect_t p;
  int rv;

  rv = tcp_protect_init (&p, tep, tc->state == TCP_STATE_LISTEN);
  if (rv)
    return rv;

  tcp_protect_attach (tc, &p);
  return 0;
}

/* The keys of p get KDFs of their own, in place of those of the listener */
static int
tcp_ao_keys_own_kdfs (tcp_protect_t *p)
{
  tcp_ao_key_t *k;

  vec_foreach (k, p->keys)
    {
      if (k->cfg.alg == TRANSPORT_AO_ALG_TCP_MD5)
	continue;

      k->kdf_ctx = tcp_ao_ctx_create (k->cfg.alg, k->cfg.key, k->cfg.key_len);
      if (k->kdf_ctx == 0)
	{
	  /* the keys after k still have those of the listener */
	  for (; k < vec_end (p->keys); k++)
	    k->kdf_ctx = 0;
	  tcp_protect_free_keys (p);
	  return -1;
	}
    }
  return 0;
}

static u32 tcp_ao_verify_inline (tcp_connection_t *tc, tcp_protect_t *ao, vlib_buffer_t *b);

u32
tcp_protect_init_from_listener (tcp_connection_t *child, tcp_connection_t *lc, vlib_buffer_t *b)
{
  u8 *opt = tcp_ao_option (tcp_buffer_hdr (b)), is_md5 = opt && opt[0] == TCP_OPTION_MD5;
  tcp_protect_t *lp = tcp_protect_get (lc), p = { .min_ttl = lp->min_ttl };
  tcp_ao_key_t *lk, *md5 = 0, k = {};
  u32 error;

  /* A SYN which reuses a connection in TIME_WAIT or CLOSED was checked against that connection
     only, see tcp_input_dispatch_exception */
  if (lp->min_ttl != 0 && tcp_buffer_ttl (b, child->c_is_ip4) < lp->min_ttl)
    return TCP_ERROR_MIN_TTL;

  /* The keys for the peer use the KDFs of the listener until the SYN is checked, so a forged SYN
     costs no ctx. A destroyed ctx is only freed at a barrier, never while the SYN is checked */
  vec_foreach (lk, lp->keys)
    {
      if (!tcp_ao_key_matches (&lk->cfg, &child->c_rmt_ip, child->c_is_ip4))
	continue;

      if (lk->cfg.alg == TRANSPORT_AO_ALG_TCP_MD5)
	{
	  if (md5 == 0 || lk->cfg.peer_len > md5->cfg.peer_len)
	    md5 = lk;
	  continue;
	}

      if (is_md5 || tcp_ao_key_find (&p, 1, lk->cfg.send_id) != ~0 ||
	  tcp_ao_key_find (&p, 0, lk->cfg.recv_id) != ~0)
	continue;

      k.cfg = lk->cfg;
      k.kdf_ctx = lk->kdf_ctx;
      vec_add1 (p.keys, k);
    }

  /* the MD5 key if the SYN has the option, or if there are no TCP-AO keys,
     then the SYN without it fails the check */
  if (md5 && (is_md5 || p.keys == 0))
    {
      k.cfg = md5->cfg;
      k.kdf_ctx = 0;
      vec_add1 (p.keys, k);
    }

  if (p.keys == 0)
    {
      /* a SYN with the MD5 option from a peer without an MD5 key, RFC 2385 */
      if (is_md5)
	return TCP_ERROR_AO_KEY;

      tcp_protect_attach (child, &p);
      return TCP_ERROR_NONE;
    }

  tcp_ao_conn_select_keys (&p);
  error = tcp_ao_verify_inline (child, &p, b);
  if (error != TCP_ERROR_NONE)
    {
      /* the KDFs are those of the listener */
      vec_free (p.keys);
      return error;
    }

  if (tcp_ao_keys_own_kdfs (&p))
    return TCP_ERROR_AO_KEY;

  tcp_protect_attach (child, &p);
  return TCP_ERROR_NONE;
}

void
tcp_protect_dup (tcp_connection_t *tc, clib_thread_index_t base_thread)
{
  tcp_protect_t p = *pool_elt_at_index (tcp_get_worker (base_thread)->protect, tc->protect_index);
  tcp_ao_key_t *k;

  p.keys = vec_dup (p.keys);
  /* without a KDF the key fails all checks */
  vec_foreach (k, p.keys)
    tcp_ao_key_copy (k, &k->cfg);
  tc->cfg_flags &= ~TCP_CFG_F_PROTECTED;
  tcp_protect_attach (tc, &p);
}

/* The SNE of the segment with seq, RFC 5925 section 6.2. sne is the one of
   ref, snd_una or rcv_nxt, sne_seq the ref it was last updated with. */
static u32
tcp_ao_sne (u32 *sne, u32 *sne_seq, u32 ref, u32 seq)
{
  if (ref < *sne_seq && seq_gt (ref, *sne_seq))
    *sne += 1;
  *sne_seq = ref;

  if (seq_lt (seq, ref) && seq > ref)
    return *sne - 1;
  if (seq_geq (seq, ref) && seq < ref)
    return *sne + 1;
  return *sne;
}

u8 *
tcp_ao_option (tcp_header_t *th)
{
  u8 *p = (u8 *) (th + 1), *end = (u8 *) th + tcp_header_bytes (th);

  while (p < end && p[0] != TCP_OPTION_EOL)
    {
      if (p[0] == TCP_OPTION_NOOP)
	{
	  p++;
	  continue;
	}
      if (p + 2 > end || p[1] < 2 || p + p[1] > end)
	return 0;
      if (p[0] == TCP_OPTION_AO || p[0] == TCP_OPTION_MD5)
	return p;
      p += p[1];
    }
  return 0;
}

/* The MD5 digest of the chunks and the key, RFC 2385 section 2.0, checked
   against or written to digest */
static int
tcp_ao_md5 (vlib_main_t *vm, vnet_crypto_op_chunk_t **chunks, tcp_ao_key_t *k, u8 *digest,
	    int check)
{
  vnet_crypto_op_chunk_t *c;
  vnet_crypto_hash_op_t op = {};
  u8 d[TCP_MD5_LEN], diff = 0;

  vec_add2 (*chunks, c, 1);
  c->src = k->cfg.key;
  c->len = k->cfg.key_len;

  vnet_crypto_hash_op_init (&op);
  op.ctx = tcp_ao_main.md5_ctx;
  op.flags = VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS;
  op.chunk_index = 0;
  op.n_chunks = vec_len (*chunks);
  op.digest = check ? d : digest;
  /* coverity[overrun-buffer-val] - n_ops is 1, ops[1] is never read */
  vnet_crypto_process_hash_ops (vm, &op, *chunks, 1);
  if (op.status != VNET_CRYPTO_OP_STATUS_COMPLETED)
    return -1;
  if (!check)
    return 0;

  for (u32 i = 0; i < TCP_MD5_LEN; i++)
    diff |= d[i] ^ digest[i];
  return diff ? -1 : 0;
}

/* The MAC of a segment, RFC 5925 section 5.1, checked against or written to
   the MAC of its option opt. The payload of data_len bytes starts at data in
   b and continues in the buffers which follow b. With an MD5 key it is the
   digest of RFC 2385, which has no SNE and does not cover the options. */
static int
tcp_ao_mac (vlib_main_t *vm, tcp_connection_t *tc, vnet_crypto_ctx_t *ctx, tcp_ao_key_t *k,
	    int is_rx, u32 sne, tcp_header_t *th, u8 *opt, vlib_buffer_t *b, u8 *data, u32 data_len,
	    int check)
{
  vnet_crypto_op_chunk_t **chunks = &vec_elt (tcp_ao_main.per_thread, vm->thread_index).chunks, *c;
  u8 hdr[4 + 40 + 60], *p = hdr, alen = tc->c_is_ip4 ? 4 : 16, *hdr_th;
  u32 hdr_len = tcp_header_bytes (th), tcp_len = hdr_len + data_len;
  ip46_address_t *src = is_rx ? &tc->c_rmt_ip : &tc->c_lcl_ip;
  ip46_address_t *dst = is_rx ? &tc->c_lcl_ip : &tc->c_rmt_ip;
  u8 is_md5 = k->cfg.alg == TRANSPORT_AO_ALG_TCP_MD5;
  vnet_crypto_op_t op = {};

  if (!is_md5)
    {
      *(u32u *) p = clib_host_to_net_u32 (sne);
      p += 4;
    }
  clib_memcpy (p, tcp_ao_addr (src, tc->c_is_ip4), alen);
  p += alen;
  clib_memcpy (p, tcp_ao_addr (dst, tc->c_is_ip4), alen);
  p += alen;
  if (tc->c_is_ip4)
    {
      p[0] = 0;
      p[1] = IP_PROTOCOL_TCP;
      *(u16u *) (p + 2) = clib_host_to_net_u16 (tcp_len);
      p += 4;
    }
  else
    {
      *(u32u *) p = clib_host_to_net_u32 (tcp_len);
      p[4] = p[5] = p[6] = 0;
      p[7] = IP_PROTOCOL_TCP;
      p += 8;
    }

  hdr_th = p;
  if (is_md5)
    {
      clib_memcpy (p, th, sizeof (*th));
      p += sizeof (*th);
    }
  else
    {
      if (k->cfg.flags & TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS)
	{
	  clib_memcpy (p, th, sizeof (*th));
	  clib_memcpy (p + sizeof (*th), opt, TCP_OPTION_LEN_AO);
	  p += sizeof (*th);
	}
      else
	{
	  clib_memcpy (p, th, hdr_len);
	  p += opt - (u8 *) th;
	}
      /* p is the option in the copy, the checksum and the MAC are 0 */
      clib_memset (p + 4, 0, TCP_AO_MAC_LEN);
      if (k->cfg.flags & TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS)
	p += TCP_OPTION_LEN_AO;
      else
	p = hdr_th + hdr_len;
    }
  ((tcp_header_t *) hdr_th)->checksum = 0;

  vec_reset_length (*chunks);
  vec_add2 (*chunks, c, 1);
  c->src = hdr;
  c->len = p - hdr;

  while (data_len)
    {
      u32 n = clib_min (data_len, vlib_buffer_get_tail (b) - data);

      if (n)
	{
	  vec_add2 (*chunks, c, 1);
	  c->src = data;
	  c->len = n;
	  data_len -= n;
	}

      if (data_len == 0)
	break;

      /* the buffers are shorter than the length of the IP header */
      if (!(b->flags & VLIB_BUFFER_NEXT_PRESENT))
	return -1;
      b = vlib_get_buffer (vm, b->next_buffer);
      data = vlib_buffer_get_current (b);
    }

  if (is_md5)
    return tcp_ao_md5 (vm, chunks, k, opt + 2, check);

  vnet_crypto_op_init (ctx, &op);
  op.type = VNET_CRYPTO_OP_TYPE_HMAC;
  op.flags = VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS;
  if (check)
    op.flags |= VNET_CRYPTO_OP_FLAG_HMAC_CHECK;
  op.auth_chunk_index = 0;
  op.auth_n_chunks = vec_len (*chunks);
  op.auth = opt + 4;
  op.auth_len = TCP_AO_MAC_LEN;
  /* coverity[overrun-buffer-val] - n_ops is 1, ops[1] is never read */
  vnet_crypto_process_ops (vm, &op, *chunks, 1);
  return op.status == VNET_CRYPTO_OP_STATUS_COMPLETED ? 0 : -1;
}

void
tcp_ao_sign (tcp_connection_t *tc, vlib_buffer_t *b)
{
  vlib_main_t *vm = vlib_get_main ();
  tcp_protect_t *ao = tcp_protect_get (tc);
  tcp_header_t *th = vlib_buffer_get_current (b);
  u8 *opt = tcp_ao_option (th), syn_only = tcp_syn (th) && !tcp_ack (th);
  u32 hdr_len = tcp_header_bytes (th), sne = 0;
  tcp_ao_key_t *k = ao->keys + ao->cur;
  vnet_crypto_ctx_t *ctx;

  /* a segment without the option goes out unsigned, the peer drops it */
  if (ao->is_md5)
    {
      if (opt && opt[0] == TCP_OPTION_MD5 && opt[1] == TCP_OPTION_LEN_MD5)
	tcp_ao_mac (vm, tc, 0, k, 0, 0, th, opt, b, (u8 *) th + hdr_len,
		    vlib_buffer_length_in_chain (vm, b) - hdr_len, 0);
      return;
    }
  if (opt == 0 || opt[0] != TCP_OPTION_AO || opt[1] != TCP_OPTION_LEN_AO)
    return;

  opt[2] = k->cfg.send_id;
  opt[3] = ao->keys[ao->rnext].cfg.recv_id;

  if (!tcp_syn (th) && tc->state != TCP_STATE_SYN_SENT)
    sne = tcp_ao_sne (&ao->snd_sne, &ao->snd_sne_seq, tc->snd_una,
		      clib_net_to_host_u32 (th->seq_number));

  /* the traffic key of a connection is kept once both ISNs are known. A
     half-open connection is read by all threads, it does not change. */
  if (syn_only || tc->state == TCP_STATE_SYN_SENT)
    ctx = tcp_ao_tmp_ctx (vm, k, tc, 0, tc->iss, syn_only ? 0 : tc->irs);
  else
    {
      if (k->tx_ctx == 0)
	k->tx_ctx = tcp_ao_traffic_ctx (vm, k, tc, 0, tc->iss, tc->irs);
      ctx = k->tx_ctx;
    }
  if (ctx == 0)
    return;

  tcp_ao_mac (vm, tc, ctx, k, 0, sne, th, opt, b, (u8 *) th + hdr_len,
	      vlib_buffer_length_in_chain (vm, b) - hdr_len, 0);
}

static u32
tcp_ao_verify_inline (tcp_connection_t *tc, tcp_protect_t *ao, vlib_buffer_t *b)
{
  vlib_main_t *vm = vlib_get_main ();
  tcp_header_t *th = tcp_buffer_hdr (b);
  u8 *opt = tcp_ao_option (th), syn_only = tcp_syn (th) && !tcp_ack (th);
  u8 is_ho = tc->state == TCP_STATE_SYN_SENT, is_tmp = is_ho || tcp_syn (th);
  u32 seq = vnet_buffer (b)->tcp.seq_number, sne = 0, rmt_isn, lcl_isn, i;
  vnet_crypto_ctx_t *ctx;
  tcp_ao_key_t *k;
  int rv;

  if (opt == 0 || opt[0] != (ao->is_md5 ? TCP_OPTION_MD5 : TCP_OPTION_AO))
    {
      ao->n_missing++;
      return TCP_ERROR_AO_MISSING;
    }

  if (ao->is_md5)
    {
      if (opt[1] != TCP_OPTION_LEN_MD5 ||
	  tcp_ao_mac (vm, tc, 0, ao->keys, 1, 0, th, opt, b,
		      (u8 *) vlib_buffer_get_current (b) + vnet_buffer (b)->tcp.data_offset,
		      vnet_buffer (b)->tcp.data_len, 1))
	{
	  ao->n_bad++;
	  return TCP_ERROR_AO_MAC;
	}
      ao->n_good++;
      return TCP_ERROR_NONE;
    }

  i = opt[1] == TCP_OPTION_LEN_AO ? tcp_ao_key_find (ao, 0, opt[2]) : ~0;
  if (i == ~0)
    {
      ao->n_no_key++;
      return TCP_ERROR_AO_KEY;
    }
  k = ao->keys + i;

  rmt_isn = tcp_syn (th) ? seq : tc->irs;
  lcl_isn = syn_only ? 0 : tc->iss;
  if (!tcp_syn (th) && !is_ho)
    sne = tcp_ao_sne (&ao->rcv_sne, &ao->rcv_sne_seq, tc->rcv_nxt, seq);

  /* see tcp_ao_sign */
  if (is_tmp)
    ctx = tcp_ao_tmp_ctx (vm, k, tc, 1, lcl_isn, rmt_isn);
  else
    {
      if (k->rx_ctx == 0)
	k->rx_ctx = tcp_ao_traffic_ctx (vm, k, tc, 1, lcl_isn, rmt_isn);
      ctx = k->rx_ctx;
    }
  if (ctx == 0)
    {
      ao->n_no_key++;
      return TCP_ERROR_AO_KEY;
    }

  rv = tcp_ao_mac (vm, tc, ctx, k, 1, sne, th, opt, b,
		   (u8 *) vlib_buffer_get_current (b) + vnet_buffer (b)->tcp.data_offset,
		   vnet_buffer (b)->tcp.data_len, 1);
  if (rv)
    {
      ao->n_bad++;
      return TCP_ERROR_AO_MAC;
    }
  ao->n_good++;

  if (!is_ho && !ao->rnext_is_set)
    ao->rnext = k - ao->keys;

  /* RNextKeyID is the RecvID of the key the peer wants, the one with it as
     the SendID is used from now on, RFC 5925 section 7.5.2 */
  if (!is_ho && ao->keys[ao->cur].cfg.send_id != opt[3] &&
      (i = tcp_ao_key_find (ao, 1, opt[3])) != ~0)
    ao->cur = i;

  return TCP_ERROR_NONE;
}

u32
tcp_ao_verify (tcp_connection_t *tc, vlib_buffer_t *b)
{
  return tcp_ao_verify_inline (tc, tcp_protect_get (tc), b);
}

int
tcp_ao_key_add (tcp_connection_t *tc, transport_ao_key_t *cfg)
{
  tcp_protect_t *ao = tcp_ao_get (tc);
  u32 i, j;
  tcp_ao_key_t k;

  /* the MD5 key of a connection does not change */
  if (ao == 0 || ao->is_md5 || cfg->alg == TRANSPORT_AO_ALG_TCP_MD5 ||
      tc->state == TCP_STATE_LISTEN || tc->state == TCP_STATE_SYN_SENT)
    return -1;

  i = tcp_ao_key_find (ao, 1, cfg->send_id);
  j = tcp_ao_key_find (ao, 0, cfg->recv_id);

  /* the key exists, only its flags are applied */
  if (i != ~0 && i == j)
    goto flags;
  if (i != ~0 || j != ~0)
    return -1;

  if (tcp_ao_key_init (&k, cfg))
    return -1;
  i = vec_len (ao->keys);
  vec_add1 (ao->keys, k);

flags:
  if (cfg->flags & TRANSPORT_AO_KEY_F_CURRENT)
    ao->cur = i;
  if (cfg->flags & TRANSPORT_AO_KEY_F_RNEXT)
    {
      ao->rnext = i;
      ao->rnext_is_set = 1;
    }
  return 0;
}

int
tcp_ao_key_del (tcp_connection_t *tc, transport_ao_key_id_t *id)
{
  tcp_protect_t *ao = tcp_ao_get (tc);
  u32 i;

  if (ao == 0 || ao->is_md5 || tc->state == TCP_STATE_LISTEN || tc->state == TCP_STATE_SYN_SENT)
    return -1;

  /* the keys in use stay */
  i = tcp_ao_key_find (ao, 1, id->send_id);
  if (i == ~0 || ao->keys[i].cfg.recv_id != id->recv_id || i == ao->cur || i == ao->rnext)
    return -1;

  tcp_ao_key_free (vlib_get_main (), ao->keys + i);
  vec_delete (ao->keys, 1, i);
  ao->cur -= ao->cur > i;
  ao->rnext -= ao->rnext > i;
  return 0;
}

void
tcp_ao_info (tcp_connection_t *tc, transport_ao_info_t *info)
{
  tcp_protect_t *ao = tcp_ao_get (tc);

  if (ao == 0 || tc->state == TCP_STATE_LISTEN)
    {
      *info = (transport_ao_info_t) {};
      return;
    }

  *info = (transport_ao_info_t) {
    .is_enabled = 1,
    .current_send_id = ao->keys[ao->cur].cfg.send_id,
    .rnext_id = ao->keys[ao->rnext].cfg.recv_id,
    .n_keys = vec_len (ao->keys),
    .alg = ao->keys[ao->cur].cfg.alg,
    .n_good = ao->n_good,
    .n_bad = ao->n_bad,
    .n_no_key = ao->n_no_key,
    .n_missing = ao->n_missing,
  };
}

u8 *
format_tcp_ao_conn (u8 *s, va_list *args)
{
  tcp_protect_t *ao = va_arg (*args, tcp_protect_t *);
  transport_ao_key_t *cur = &ao->keys[ao->cur].cfg;

  if (ao->is_md5)
    return format (s, "tcp-md5 good %u bad-digest %u missing %u", ao->n_good, ao->n_bad,
		   ao->n_missing);
  return format (s,
		 "keys %u send-id %u recv-id %u rnext %u %s good %u bad-mac %u no-key %u "
		 "missing %u",
		 vec_len (ao->keys), cur->send_id, cur->recv_id, ao->keys[ao->rnext].cfg.recv_id,
		 tcp_ao_algs[cur->alg].name, ao->n_good, ao->n_bad, ao->n_no_key, ao->n_missing);
}

static clib_error_t *
tcp_ao_main_loop_enter (vlib_main_t *vm)
{
  u8 digest[TCP_MD5_LEN];
  vnet_crypto_op_chunk_t chunk = {
    .src = digest,
  };
  vnet_crypto_hash_op_t op;

  vec_validate (tcp_ao_main.per_thread, vlib_get_n_threads () - 1);

  /* keeps the MD5 ctx if an engine computes the digest of chunks */
  tcp_ao_main.md5_ctx = vnet_crypto_hash_ctx_create (VNET_CRYPTO_HASH_ALG_MD5);
  vnet_crypto_hash_op_init (&op);
  op.ctx = tcp_ao_main.md5_ctx;
  op.flags = VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS;
  op.chunk_index = 0;
  op.n_chunks = 1;
  op.digest = digest;
  vnet_crypto_process_hash_ops (vm, &op, &chunk, 1);
  if (op.status != VNET_CRYPTO_OP_STATUS_COMPLETED)
    {
      vnet_crypto_hash_ctx_destroy (tcp_ao_main.md5_ctx);
      tcp_ao_main.md5_ctx = 0;
    }
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (tcp_ao_main_loop_enter);
