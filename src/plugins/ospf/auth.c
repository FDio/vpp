/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Authentication of the packets, RFC 2328 appendix D: a simple password,
 * or cryptographic authentication with the HMAC-SHA algorithms of
 * RFC 5709 instead of the keyed MD5 of appendix D.3. */

#include <vppinfra/time.h>
#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "auth",
};

static const struct
{
  char *name;
  clib_sha2_type_t type;
} ospf_auth_algs[] = {
#define _(f, s, t) [OSPF_AUTH_ALG_##f] = { s, t },
  foreach_ospf_auth_alg
#undef _
};

static u32
ospf_auth_digest_len (ospf_auth_key_t *k)
{
  return clib_sha2_variants[ospf_auth_algs[k->alg].type].digest_size;
}

/* the key which signs the packets, the one added last */
static ospf_auth_key_t *
ospf_auth_tx_key (ospf_auth_t *a)
{
  return vec_end (a->keys) - 1;
}

/* bytes after the packet, the digest of cryptographic authentication */
u32
ospf_auth_trailer_len (ospf_if_t *oif)
{
  if (oif->auth.type != OSPF_AUTH_CRYPTO)
    return 0;
  return ospf_auth_digest_len (ospf_auth_tx_key (&oif->auth));
}

/* RFC 5709 section 3.3, the HMAC of the packet followed by Apad, which
 * has the length of the digest */
static void
ospf_auth_digest (ospf_auth_key_t *k, u8 *pkt, u32 len, u8 *digest)
{
  u32 apad = clib_host_to_net_u32 (OSPF_HMAC_APAD), n = ospf_auth_digest_len (k);
  clib_sha2_hmac_ctx_t ctx;

  clib_sha2_hmac_init (&ctx, ospf_auth_algs[k->alg].type, &k->key_data);
  clib_sha2_hmac_update (&ctx, pkt, len);
  for (u32 i = 0; i < n; i += sizeof (apad))
    clib_sha2_hmac_update (&ctx, (u8 *) &apad, sizeof (apad));
  clib_sha2_hmac_final (&ctx, digest);
}

/* Fills the authentication field of the packet, which has its type,
 * length and checksum set. Returns the packet to send, for cryptographic
 * authentication a copy with the digest after it. */
u8 *
ospf_auth_sign (ospf_if_t *oif, u8 *pkt)
{
  ospf_header_t *h = (ospf_header_t *) pkt;
  ospf_auth_crypto_t *c = (ospf_auth_crypto_t *) h->auth_data;
  ospf_auth_t *a = &oif->auth;
  ospf_auth_key_t *k;
  u8 *out, *digest;

  if (a->type == OSPF_AUTH_SIMPLE)
    clib_memcpy (h->auth_data, a->password, OSPF_AUTH_DATA_LEN);

  if (a->type != OSPF_AUTH_CRYPTO)
    return pkt;

  k = ospf_auth_tx_key (a);
  *c = (ospf_auth_crypto_t) {
    .key_id = k->id,
    .auth_len = ospf_auth_digest_len (k),
    .seq = clib_host_to_net_u32 (a->seq++),
  };

  out = vec_dup (pkt);
  vec_add2 (out, digest, c->auth_len);
  ospf_auth_digest (k, out, vec_len (pkt), digest);
  return out;
}

/* Appendix D, the authentication of a received packet of len bytes,
 * returns why it is rejected, or 0 with the cryptographic sequence number
 * in seq. */
char *
ospf_auth_check (ospf_if_t *oif, ospf_rx_packet_t *rp, u32 len, u32 *seq)
{
  ospf_header_t *h = (ospf_header_t *) rp->data;
  ospf_auth_crypto_t *c = (ospf_auth_crypto_t *) h->auth_data;
  u8 digest[SHA2_MAX_DIGEST_SIZE], diff = 0;
  ospf_auth_t *a = &oif->auth;
  ospf_auth_key_t *k;
  u32 n;

  if (clib_net_to_host_u16 (h->auth_type) != a->type)
    return "authentication type mismatch";

  if (a->type == OSPF_AUTH_NULL)
    return 0;

  if (a->type == OSPF_AUTH_SIMPLE)
    return memcmp (h->auth_data, a->password, OSPF_AUTH_DATA_LEN) ? "wrong password" : 0;

  vec_foreach (k, a->keys)
    if (k->id == c->key_id)
      break;

  if (k == vec_end (a->keys))
    return "unknown key id";

  n = ospf_auth_digest_len (k);
  if (c->auth_len != n || len + n > rp->len)
    return "bad digest length";

  /* the digests are compared in constant time */
  ospf_auth_digest (k, rp->data, len, digest);
  for (u32 i = 0; i < n; i++)
    diff |= digest[i] ^ rp->data[len + i];
  if (diff)
    return "wrong digest";

  *seq = clib_net_to_host_u32 (c->seq);
  return 0;
}

static void
ospf_auth_keys_free (ospf_auth_t *a)
{
  /* no copy of the keys stays in freed memory */
  clib_memset (a->keys, 0, vec_bytes (a->keys));
  vec_free (a->keys);
}

void
ospf_auth_free (ospf_auth_t *a)
{
  ospf_auth_keys_free (a);
  *a = (ospf_auth_t) {};
}

void
ospf_auth_clear (ospf_if_t *oif)
{
  u32 seq = oif->auth.seq;

  ospf_auth_free (&oif->auth);
  oif->auth.seq = seq;
  log_info ("%U: authentication off", format_ospf_if_name, oif);
}

clib_error_t *
ospf_auth_password_set (ospf_if_t *oif, u8 *password)
{
  ospf_auth_t *a = &oif->auth;

  if (vec_len (password) == 0 || vec_len (password) > OSPF_AUTH_DATA_LEN)
    return clib_error_return (0, "the password has 1 to %u characters", OSPF_AUTH_DATA_LEN);

  ospf_auth_keys_free (a);
  clib_memset (a->password, 0, sizeof (a->password));
  clib_memcpy (a->password, password, vec_len (password));
  a->type = OSPF_AUTH_SIMPLE;
  log_info ("%U: simple password authentication", format_ospf_if_name, oif);
  return 0;
}

/* a new key signs the packets from now on, a key with the same id is
 * replaced */
clib_error_t *
ospf_auth_key_add (ospf_if_t *oif, u8 id, ospf_auth_alg_t alg, u8 *key)
{
  clib_sha2_type_t type = ospf_auth_algs[alg].type;
  u32 len = clib_sha2_variants[type].digest_size;
  ospf_auth_t *a = &oif->auth;
  u8 hashed[SHA2_MAX_DIGEST_SIZE];
  ospf_auth_key_t *k;

  if (vec_len (key) == 0)
    return clib_error_return (0, "the key is empty");

  vec_foreach (k, a->keys)
    if (k->id == id)
      {
	clib_memset (k, 0, sizeof (*k));
	vec_del1 (a->keys, k - a->keys);
	break;
      }

  vec_add2 (a->keys, k, 1);
  k->id = id;
  k->alg = alg;

  /* RFC 5709 section 3.3, a key longer than the digest is hashed */
  if (vec_len (key) > len)
    {
      clib_sha2 (type, key, vec_len (key), hashed);
      clib_sha2_hmac_key_data (type, hashed, len, &k->key_data);
      clib_memset (hashed, 0, sizeof (hashed));
    }
  else
    clib_sha2_hmac_key_data (type, key, vec_len (key), &k->key_data);

  /* the sequence numbers keep growing over restarts */
  if (a->type != OSPF_AUTH_CRYPTO && a->seq == 0)
    a->seq = unix_time_now ();

  clib_memset (a->password, 0, sizeof (a->password));
  a->type = OSPF_AUTH_CRYPTO;
  log_info ("%U: %s authentication with key %u", format_ospf_if_name, oif, ospf_auth_algs[alg].name,
	    id);
  return 0;
}

clib_error_t *
ospf_auth_key_del (ospf_if_t *oif, u8 id)
{
  ospf_auth_t *a = &oif->auth;
  ospf_auth_key_t *k;

  vec_foreach (k, a->keys)
    if (k->id == id)
      {
	clib_memset (k, 0, sizeof (*k));
	vec_del1 (a->keys, k - a->keys);
	if (vec_len (a->keys) == 0)
	  ospf_auth_clear (oif);
	return 0;
      }

  return clib_error_return (0, "%U has no key %u", format_ospf_if_name, oif, id);
}

u8 *
format_ospf_auth (u8 *s, va_list *args)
{
  ospf_auth_t *a = va_arg (*args, ospf_auth_t *);
  ospf_auth_key_t *k;

  if (a->type == OSPF_AUTH_NULL)
    return format (s, "-");
  if (a->type == OSPF_AUTH_SIMPLE)
    return format (s, "simple");

  k = ospf_auth_tx_key (a);
  return format (s, "%s key %u", ospf_auth_algs[k->alg].name, k->id);
}
