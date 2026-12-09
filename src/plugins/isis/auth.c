/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Authentication of the PDUs with the authentication TLV: a cleartext
 * password, ISO 10589 section 7.3.7, or the generic cryptographic
 * authentication of RFC 5310 with the HMAC-SHA algorithms. The keyed MD5 of
 * RFC 5304 is not supported. The hellos are authenticated with the keys of
 * their interface, the LSPs and SNPs with the ones of their level. */

#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "auth",
};

static const struct
{
  char *name;
  clib_sha2_type_t type;
} isis_auth_algs[] = {
#define _(f, s, t) [ISIS_AUTH_ALG_##f] = { s, t },
  foreach_isis_auth_alg
#undef _
};

static u32
isis_auth_digest_len (isis_auth_key_t *k)
{
  return clib_sha2_variants[isis_auth_algs[k->alg].type].digest_size;
}

/* the key which signs the PDUs, the one added last */
static isis_auth_key_t *
isis_auth_tx_key (isis_auth_t *a)
{
  return vec_end (a->keys) - 1;
}

/* the length of the value of the authentication TLV */
static u32
isis_auth_value_len (isis_auth_t *a)
{
  if (a->type == ISIS_AUTH_CLEARTEXT)
    return 1 + vec_len (a->password);
  if (a->type == ISIS_AUTH_CRYPTO)
    return 1 + sizeof (u16) + isis_auth_digest_len (isis_auth_tx_key (a));
  return 0;
}

u32
isis_auth_tlv_len (isis_auth_t *a)
{
  if (a->type == ISIS_AUTH_NONE)
    return 0;
  return sizeof (isis_tlv_t) + isis_auth_value_len (a);
}

/* appends the authentication TLV, it is the first one of a PDU, the
 * digest is filled in when the PDU is complete */
void
isis_auth_tlv_add (isis_auth_t *a, u8 **pdu)
{
  u8 *v;

  if (a->type == ISIS_AUTH_NONE)
    return;

  v = isis_tlv_add (pdu, ISIS_TLV_AUTH, isis_auth_value_len (a));
  v[0] = a->type;

  if (a->type == ISIS_AUTH_CLEARTEXT)
    clib_memcpy (v + 1, a->password, vec_len (a->password));
  else
    *(u16u *) (v + 1) = clib_host_to_net_u16 (isis_auth_tx_key (a)->id);
}

static isis_tlv_t *
isis_auth_tlv_find (u8 *pdu, u32 len)
{
  isis_header_t *h = (isis_header_t *) pdu;

  foreach_isis_tlv_in (t, pdu + h->hdr_len, pdu + len) if (t->type == ISIS_TLV_AUTH) return t;

  return 0;
}

/* RFC 5310 section 3.3, the HMAC of the PDU with the digest, and for
 * LSPs the remaining lifetime and the checksum, set to zero */
static void
isis_auth_digest (isis_auth_key_t *k, u8 *pdu, u32 len, u8 *digest_field, u8 *digest)
{
  isis_header_t *h = (isis_header_t *) pdu;
  u32 n = isis_auth_digest_len (k);
  clib_sha2_hmac_ctx_t ctx;
  u8 *copy = 0;

  vec_add (copy, pdu, len);
  clib_memset (copy + (digest_field - pdu), 0, n);

  if (h->type == ISIS_PDU_L1_LSP || h->type == ISIS_PDU_L2_LSP)
    {
      isis_lsp_header_t *lh = (isis_lsp_header_t *) copy;

      lh->lifetime = 0;
      lh->checksum = 0;
    }

  clib_sha2_hmac_init (&ctx, isis_auth_algs[k->alg].type, &k->key_data);
  clib_sha2_hmac_update (&ctx, copy, len);
  clib_sha2_hmac_final (&ctx, digest);
  vec_free (copy);
}

/* fills the digest of a PDU which has its length set */
void
isis_auth_sign (isis_auth_t *a, u8 *pdu)
{
  isis_tlv_t *t;

  if (a->type != ISIS_AUTH_CRYPTO)
    return;

  t = isis_auth_tlv_find (pdu, vec_len (pdu));
  ASSERT (t);
  isis_auth_digest (isis_auth_tx_key (a), pdu, vec_len (pdu), t->value + 3, t->value + 3);
}

/* returns why the PDU of len bytes is rejected, or 0, a PDU with
 * authentication is accepted when none is configured */
char *
isis_auth_check (isis_auth_t *a, u8 *pdu, u32 len)
{
  u8 digest[SHA2_MAX_DIGEST_SIZE], diff = 0;
  isis_auth_key_t *k;
  isis_tlv_t *t;
  u16 id;
  u32 n;

  if (a->type == ISIS_AUTH_NONE)
    return 0;

  t = isis_auth_tlv_find (pdu, len);
  if (t == 0 || t->len < 1)
    return "no authentication";

  if (t->value[0] != a->type)
    return "authentication type mismatch";

  if (a->type == ISIS_AUTH_CLEARTEXT)
    {
      if (t->len - 1 != vec_len (a->password) ||
	  memcmp (t->value + 1, a->password, vec_len (a->password)))
	return "wrong password";
      return 0;
    }

  if (t->len < 3)
    return "bad authentication";

  id = clib_net_to_host_u16 (*(u16u *) (t->value + 1));
  vec_foreach (k, a->keys)
    if (k->id == id)
      break;

  if (k == vec_end (a->keys))
    return "unknown key id";

  n = isis_auth_digest_len (k);
  if (t->len != 3 + n)
    return "bad digest length";

  /* the digests are compared in constant time */
  isis_auth_digest (k, pdu, len, t->value + 3, digest);
  for (u32 i = 0; i < n; i++)
    diff |= digest[i] ^ t->value[3 + i];

  return diff ? "wrong digest" : 0;
}

static void
isis_auth_keys_free (isis_auth_t *a)
{
  /* no copy of the keys stays in freed memory */
  if (a->keys)
    clib_memset (a->keys, 0, vec_bytes (a->keys));
  vec_free (a->keys);
}

static void
isis_auth_password_free (isis_auth_t *a)
{
  if (a->password)
    clib_memset (a->password, 0, vec_len (a->password));
  vec_free (a->password);
}

void
isis_auth_free (isis_auth_t *a)
{
  isis_auth_keys_free (a);
  isis_auth_password_free (a);
  *a = (isis_auth_t) {};
}

clib_error_t *
isis_auth_password_set (isis_auth_t *a, u8 *password)
{
  if (vec_len (password) == 0 || vec_len (password) > ISIS_TLV_MAX_LEN - 1)
    return clib_error_return (0, "the password has 1 to %u characters", ISIS_TLV_MAX_LEN - 1);

  isis_auth_free (a);
  a->password = vec_dup (password);
  a->type = ISIS_AUTH_CLEARTEXT;
  log_info ("cleartext authentication");
  return 0;
}

/* a new key signs the PDUs from now on, a key with the same id is
 * replaced */
clib_error_t *
isis_auth_key_add (isis_auth_t *a, u16 id, isis_auth_alg_t alg, u8 *key)
{
  clib_sha2_type_t type = isis_auth_algs[alg].type;
  u32 len = clib_sha2_variants[type].digest_size;
  u8 hashed[SHA2_MAX_DIGEST_SIZE];
  isis_auth_key_t *k;

  if (vec_len (key) == 0)
    return clib_error_return (0, "the key is empty");

  isis_auth_password_free (a);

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

  /* RFC 5310 section 3.3, a key longer than the digest is hashed */
  if (vec_len (key) > len)
    {
      clib_sha2 (type, key, vec_len (key), hashed);
      clib_sha2_hmac_key_data (type, hashed, len, &k->key_data);
      clib_memset (hashed, 0, sizeof (hashed));
    }
  else
    clib_sha2_hmac_key_data (type, key, vec_len (key), &k->key_data);

  a->type = ISIS_AUTH_CRYPTO;
  log_info ("%s authentication with key %u", isis_auth_algs[alg].name, id);
  return 0;
}

clib_error_t *
isis_auth_key_del (isis_auth_t *a, u16 id)
{
  isis_auth_key_t *k;

  vec_foreach (k, a->keys)
    if (k->id == id)
      {
	clib_memset (k, 0, sizeof (*k));
	vec_del1 (a->keys, k - a->keys);
	if (vec_len (a->keys) == 0)
	  isis_auth_free (a);
	return 0;
      }

  return clib_error_return (0, "no key %u", id);
}

u8 *
format_isis_auth (u8 *s, va_list *args)
{
  isis_auth_t *a = va_arg (*args, isis_auth_t *);
  isis_auth_key_t *k;

  if (a->type == ISIS_AUTH_NONE)
    return format (s, "-");
  if (a->type == ISIS_AUTH_CLEARTEXT)
    return format (s, "cleartext");

  k = isis_auth_tx_key (a);
  return format (s, "%s key %u", isis_auth_algs[k->alg].name, k->id);
}
