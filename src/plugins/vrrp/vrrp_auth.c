/*
 * vrrp_auth.c - VRRPv3 authentication trailer
 *
 * Copyright (c) 2026 Rubicon Communications, LLC d/b/a Netgate
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */

#include <vlib/vlib.h>
#include <vnet/crypto/crypto.h>
#include <vppinfra/math.h>
#include <vppinfra/time.h>
#include <vrrp/vrrp.h>
#include <vrrp/vrrp_auth.h>

/* Largest VRRP message: header + 255 IPv6 addresses. */
#define VRRP_AUTH_MAX_INPUT                                                                        \
  (VRRP_AUTH_PSEUDO_LEN + sizeof (vrrp_header_t) + 255 * 16 + VRRP_AUTH_TRAILER_LEN)

static void
vrrp_auth_pseudo (u8 *ph, u8 is_ipv6, u8 vr_id, const void *src)
{
  clib_memset (ph, 0, VRRP_AUTH_PSEUDO_LEN);
  ph[0] = is_ipv6 ? 6 : 4;
  ph[1] = 3;
  ph[2] = vr_id;
  clib_memcpy (ph + 4, src, is_ipv6 ? 16 : 4);
}

/*
 * HMAC over pseudo-header || message (checksum zero) || trailer (HMAC
 * zero). The message is copied so the packet is never modified.
 */
static int
vrrp_auth_compute (vlib_main_t *vm, vrrp_auth_key_t *k, const vrrp_header_t *msg, u16 msglen,
		   const vrrp_auth_trailer_t *t, const void *src, u8 is_ipv6,
		   u8 out[VRRP_AUTH_HMAC_LEN])
{
  u8 buf[VRRP_AUTH_MAX_INPUT];
  vrrp_header_t *h;
  vrrp_auth_trailer_t *bt;
  vnet_crypto_op_t op;
  u32 len;

  if (msglen > VRRP_AUTH_MAX_INPUT - VRRP_AUTH_PSEUDO_LEN - VRRP_AUTH_TRAILER_LEN)
    return -1;

  vrrp_auth_pseudo (buf, is_ipv6, msg->vr_id, src);
  h = (vrrp_header_t *) (buf + VRRP_AUTH_PSEUDO_LEN);
  clib_memcpy (h, msg, msglen);
  h->checksum = 0;
  bt = (vrrp_auth_trailer_t *) ((u8 *) h + msglen);
  clib_memcpy (bt, t, sizeof (*bt));
  clib_memset (bt->hmac, 0, sizeof (bt->hmac));
  len = VRRP_AUTH_PSEUDO_LEN + msglen + VRRP_AUTH_TRAILER_LEN;

  vnet_crypto_op_init (k->ctx, &op);
  op.type = VNET_CRYPTO_OP_TYPE_HMAC;
  op.auth_src = buf;
  op.auth_src_len = len;
  op.auth = out;
  op.auth_len = VRRP_AUTH_HMAC_LEN;
  vnet_crypto_process_ops (vm, &op, 0, 1);

  return (op.status == VNET_CRYPTO_OP_STATUS_COMPLETED) ? 0 : -1;
}

static int
vrrp_auth_equal (const u8 *a, const u8 *b)
{
  u8 d = 0;
  int i;

  for (i = 0; i < VRRP_AUTH_HMAC_LEN; i++)
    d |= a[i] ^ b[i];
  return d == 0;
}

/* Next transmit sequence: wall clock in the high 48 bits, never backwards. */
static u64
vrrp_auth_next_seq (vrrp_vr_t *vr)
{
  f64 now = unix_time_now ();
  u64 sec = (u64) now;
  u64 sub = (u64) ((now - (f64) sec) * 65536.0) & 0xffff;
  u64 seq = (sec << 32) | (sub << 16);

  if ((i64) (seq - vr->auth.tx_seq) <= 0)
    seq = vr->auth.tx_seq + 1;
  vr->auth.tx_seq = seq;
  return seq;
}

int
vrrp_auth_sign (vlib_main_t *vm, vrrp_vr_t *vr, vrrp_header_t *msg, u16 msglen, const void *src,
		u8 is_ipv6)
{
  vrrp_auth_key_t *k = vrrp_auth_key_find (vr, vr->auth.tx_key_id);
  vrrp_auth_trailer_t *t = (vrrp_auth_trailer_t *) ((u8 *) msg + msglen);

  if (!k || !k->ctx)
    return -1;

  t->type = VRRP_AUTH_TYPE_HMAC_SHA256_128;
  t->key_id = k->id;
  t->reserved = 0;
  t->seq = clib_host_to_net_u64 (vrrp_auth_next_seq (vr));
  clib_memset (t->hmac, 0, sizeof (t->hmac));

  return vrrp_auth_compute (vm, k, msg, msglen, t, src, is_ipv6, t->hmac);
}

vrrp_auth_result_t
vrrp_auth_verify (vlib_main_t *vm, vrrp_vr_t *vr, vrrp_header_t *msg, u16 payload_len,
		  const void *src, u8 is_ipv6, u64 *seq)
{
  u16 msglen = sizeof (*msg) + msg->n_addrs * (is_ipv6 ? 16 : 4);
  vrrp_auth_trailer_t *t;
  vrrp_auth_key_t *k;
  u8 want[VRRP_AUTH_HMAC_LEN];

  if (payload_len == msglen)
    return VRRP_AUTH_NONE;
  if (payload_len != msglen + VRRP_AUTH_TRAILER_LEN)
    return VRRP_AUTH_LEN;

  t = (vrrp_auth_trailer_t *) ((u8 *) msg + msglen);
  if (t->type != VRRP_AUTH_TYPE_HMAC_SHA256_128 || t->reserved != 0)
    return VRRP_AUTH_TYPE;
  /* unauthenticated data, so this can only reject */
  if (fabs (unix_time_now () - vrrp_auth_seq_time (clib_net_to_host_u64 (t->seq))) >
      vrrp_auth_window (vr))
    return VRRP_AUTH_STALE;
  if (!(k = vrrp_auth_key_find (vr, t->key_id)) || !k->ctx)
    return VRRP_AUTH_KEY_ID;
  if (vrrp_auth_compute (vm, k, msg, msglen, t, src, is_ipv6, want) ||
      !vrrp_auth_equal (want, t->hmac))
    return VRRP_AUTH_HMAC;

  *seq = clib_net_to_host_u64 (t->seq);
  return VRRP_AUTH_OK;
}

int
vrrp_auth_replay_ok (vrrp_vr_t *vr, const ip46_address_t *src, u8 is_ipv6, u64 seq)
{
  vrrp_auth_peer_t *p, *victim = 0;
  u8 a[16];
  int i;

  clib_memset (a, 0, sizeof (a));
  clib_memcpy (a, is_ipv6 ? (void *) &src->ip6 : (void *) &src->ip4, is_ipv6 ? 16 : 4);
  vr->auth.clock++;

  for (i = 0; i < VRRP_AUTH_MAX_PEERS; i++)
    {
      p = &vr->auth.peers[i];
      if (p->valid && !memcmp (p->addr, a, sizeof (a)))
	{
	  /* the mark expires once its timestamp leaves the window, so a
	   * sender whose clock stepped back is not locked out for good */
	  if ((i64) (seq - p->hwm) <= 0 &&
	      vrrp_auth_seq_time (p->hwm) >= unix_time_now () - vrrp_auth_window (vr))
	    return 0;
	  p->hwm = seq;
	  p->used = vr->auth.clock;
	  return 1;
	}
      if (!victim || !p->valid || (victim->valid && p->used < victim->used))
	victim = p;
    }

  clib_memcpy (victim->addr, a, sizeof (a));
  victim->hwm = seq;
  victim->used = vr->auth.clock;
  victim->valid = 1;
  return 1;
}

/* Configuration, main thread */

static void
vrrp_auth_key_clear (vlib_main_t *vm, vrrp_auth_key_t *k)
{
  if (k->ctx)
    vnet_crypto_ctx_destroy (vm, k->ctx);
  clib_memset (k, 0, sizeof (*k));
}

int
vrrp_vr_auth_key_add_del (vrrp_vr_key_t *key, u8 is_add, u8 key_id, const u8 *key_data, u8 key_len)
{
  vlib_main_t *vm = vlib_get_main ();
  vrrp_vr_t *vr = vrrp_vr_lookup (key->sw_if_index, key->vr_id, key->is_ipv6);
  vrrp_auth_key_t *k;
  vnet_crypto_ctx_t *ctx;
  int i;

  if (!vr)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (key_id == 0)
    return VNET_API_ERROR_INVALID_VALUE;

  k = vrrp_auth_key_find (vr, key_id);

  if (!is_add)
    {
      if (!k)
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      /* never strand a signing VR without its key */
      if (key_id == vr->auth.tx_key_id && vrrp_auth_signs (vr))
	return VNET_API_ERROR_RSRC_IN_USE;
      if (key_id == vr->auth.tx_key_id)
	vr->auth.tx_key_id = 0;
      vrrp_auth_key_clear (vm, k);
      return 0;
    }

  if (key_len < VRRP_AUTH_KEY_MINLEN || key_len > VRRP_AUTH_KEY_MAXLEN)
    return VNET_API_ERROR_INVALID_VALUE_2;

  for (i = 0; !k && i < VRRP_AUTH_MAX_KEYS; i++)
    if (vr->auth.keys[i].id == 0)
      k = &vr->auth.keys[i];
  if (!k)
    return VNET_API_ERROR_TABLE_TOO_BIG;

  ctx = vnet_crypto_ctx_create (VNET_CRYPTO_ALG_SHA2_256_ICV16);
  if (!ctx || !vnet_crypto_ctx_set_auth_key (ctx, key_data, key_len))
    {
      if (ctx)
	vnet_crypto_ctx_destroy (vm, ctx);
      return VNET_API_ERROR_KEY_LENGTH;
    }

  /* replacing a key: workers may still use the old context until it is
   * released by the barrier, which vnet_crypto_ctx_destroy waits for */
  vrrp_auth_key_clear (vm, k);
  k->id = key_id;
  k->len = key_len;
  clib_memcpy (k->key, key_data, key_len);
  k->ctx = ctx;
  return 0;
}

int
vrrp_vr_auth_set (vrrp_vr_key_t *key, vrrp_auth_mode_t mode, u8 tx_key_id, u16 window)
{
  vrrp_vr_t *vr = vrrp_vr_lookup (key->sw_if_index, key->vr_id, key->is_ipv6);

  if (!vr)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (mode > VRRP_AUTH_MODE_ENFORCE)
    return VNET_API_ERROR_INVALID_VALUE;
  if (window && (window < VRRP_AUTH_WINDOW_MIN || window > VRRP_AUTH_WINDOW_MAX))
    return VNET_API_ERROR_INVALID_VALUE_4;
  if (tx_key_id && !vrrp_auth_key_find (vr, tx_key_id))
    return VNET_API_ERROR_INVALID_VALUE_3;
  if ((mode == VRRP_AUTH_MODE_PERMISSIVE || mode == VRRP_AUTH_MODE_ENFORCE) && !tx_key_id)
    return VNET_API_ERROR_INVALID_VALUE_2; /* signing needs a key */

  vr->auth.mode = mode;
  vr->auth.tx_key_id = tx_key_id;
  vr->auth.window = window;
  return 0;
}

void
vrrp_vr_auth_free (vrrp_vr_t *vr)
{
  vlib_main_t *vm = vlib_get_main ();
  int i;

  for (i = 0; i < VRRP_AUTH_MAX_KEYS; i++)
    vrrp_auth_key_clear (vm, &vr->auth.keys[i]);
  clib_memset (&vr->auth, 0, sizeof (vr->auth));
}

u8 *
format_vrrp_auth_mode (u8 *s, va_list *args)
{
  vrrp_auth_mode_t mode = va_arg (*args, vrrp_auth_mode_t);

  switch (mode)
    {
#define _(v, f, n)                                                                                 \
  case VRRP_AUTH_MODE_##f:                                                                         \
    return format (s, "%s", n);
      foreach_vrrp_auth_mode
#undef _
    }
  return format (s, "unknown(%u)", mode);
}

uword
unformat_vrrp_auth_mode (unformat_input_t *input, va_list *args)
{
  vrrp_auth_mode_t *mode = va_arg (*args, vrrp_auth_mode_t *);

#define _(v, f, n)                                                                                 \
  if (unformat (input, n))                                                                         \
    {                                                                                              \
      *mode = VRRP_AUTH_MODE_##f;                                                                  \
      return 1;                                                                                    \
    }
  foreach_vrrp_auth_mode
#undef _
    return 0;
}
