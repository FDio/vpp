/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#include <unittest/crypto_test.h>
#ifdef UNITTEST_HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/err.h>
#endif

static int
crypto_test_fips_enabled (void)
{
#if defined(UNITTEST_HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x30000000L
  return EVP_default_properties_is_fips_enabled (NULL);
#else
  return 0;
#endif
}

/* Query the provider in VPP's process; do not infer policy from the host OS
   or from Python, which may use a different libcrypto. */
static int
crypto_test_fips_available (const char *name, int is_cipher)
{
  int supported = 0;

  if (!VPP_BUILD_NON_FIPS_COMPONENTS &&
      (!strcmp (name, "MD5") || !strcmp (name, "DES-CBC") || !strcmp (name, "DES-EDE3-CBC") ||
       !strcmp (name, "CHACHA20-POLY1305")))
    return 0;
#if defined(UNITTEST_HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x30000000L
  int marked = ERR_set_mark ();
  if (is_cipher)
    {
      EVP_CIPHER *cipher = EVP_CIPHER_fetch (NULL, name, NULL);
      supported = cipher != NULL;
      EVP_CIPHER_free (cipher);
    }
  else
    {
      EVP_MD *md = EVP_MD_fetch (NULL, name, NULL);
      supported = md != NULL;
      EVP_MD_free (md);
    }
  if (marked)
    ERR_pop_to_mark ();
  else
    ERR_clear_error ();
#elif defined(UNITTEST_HAVE_OPENSSL)
  supported = is_cipher ? EVP_get_cipherbyname (name) != NULL : EVP_get_digestbyname (name) != NULL;
#endif
  return supported;
}

int
crypto_test_fips_alg_supported (vnet_crypto_alg_t alg)
{
  vnet_crypto_alg_data_t *ad = crypto_main.algs + alg;
  const char *mode = NULL, *cipher = NULL, *digest = NULL;
  u8 *name = NULL;
  int supported = 1;

  if (VPP_BUILD_NON_FIPS_COMPONENTS)
    return 1;

  switch (ad->cipher_family)
    {
    case VNET_CRYPTO_ALG_FAMILY_AES_CBC:
      mode = "CBC";
      break;
    case VNET_CRYPTO_ALG_FAMILY_AES_CTR:
      mode = "CTR";
      break;
    case VNET_CRYPTO_ALG_FAMILY_AES_GCM:
    case VNET_CRYPTO_ALG_FAMILY_AES_NULL_GMAC:
      mode = "GCM";
      break;
    case VNET_CRYPTO_ALG_FAMILY_DES_CBC:
      cipher = "DES-CBC";
      break;
    case VNET_CRYPTO_ALG_FAMILY_TDES_CBC:
      cipher = "DES-EDE3-CBC";
      break;
    case VNET_CRYPTO_ALG_FAMILY_CHACHA20_POLY1305:
      cipher = "CHACHA20-POLY1305";
      break;
    default:
      break;
    }
  if (mode)
    {
      name = format (0, "AES-%u-%s%c", ad->cipher_key_len * 8, mode, 0);
      cipher = (char *) name;
    }
  if (cipher)
    supported = crypto_test_fips_available (cipher, 1);
  vec_free (name);

  switch (ad->auth_family)
    {
    case VNET_CRYPTO_ALG_FAMILY_MD5:
      digest = "MD5";
      break;
    case VNET_CRYPTO_ALG_FAMILY_SHA1:
      digest = "SHA1";
      break;
    case VNET_CRYPTO_ALG_FAMILY_SHA2:
      if (strstr (ad->name, "sha2-224"))
	digest = "SHA224";
      else if (strstr (ad->name, "sha2-256"))
	digest = "SHA256";
      else if (strstr (ad->name, "sha2-384"))
	digest = "SHA384";
      else if (strstr (ad->name, "sha2-512"))
	digest = "SHA512";
      break;
    case VNET_CRYPTO_ALG_FAMILY_AES_CMAC:
      supported &= crypto_test_fips_available ("AES-128-CBC", 1);
      break;
    default:
      break;
    }
  if (digest)
    supported &= crypto_test_fips_available (digest, 0);
  return supported;
}

static clib_error_t *
crypto_test_fips_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  const char *ciphers[] = { "AES-128-CBC", "AES-192-CBC", "AES-256-CBC",  "AES-128-CTR",
			    "AES-192-CTR", "AES-256-CTR", "AES-128-GCM",  "AES-192-GCM",
			    "AES-256-GCM", "DES-CBC",	  "DES-EDE3-CBC", "CHACHA20-POLY1305" };
  const char *digests[] = { "MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512" };
  int enabled = crypto_test_fips_enabled ();

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error, input);

  vlib_cli_output (vm, "{\"enabled\": %s, \"build_non_fips_components\": %s, \"ciphers\": {",
		   enabled ? "true" : "false", VPP_BUILD_NON_FIPS_COMPONENTS ? "true" : "false");
  for (u32 i = 0; i < ARRAY_LEN (ciphers); i++)
    vlib_cli_output (vm, "\"%s\": %s%s", ciphers[i],
		     crypto_test_fips_available (ciphers[i], 1) ? "true" : "false",
		     i + 1 == ARRAY_LEN (ciphers) ? "" : ",");
  vlib_cli_output (vm, "}, \"digests\": {");
  for (u32 i = 0; i < ARRAY_LEN (digests); i++)
    vlib_cli_output (vm, "\"%s\": %s%s", digests[i],
		     crypto_test_fips_available (digests[i], 0) ? "true" : "false",
		     i + 1 == ARRAY_LEN (digests) ? "" : ",");
  vlib_cli_output (vm, "}}");
  return 0;
}

VLIB_CLI_COMMAND (crypto_test_fips_command, static) = {
  .path = "test crypto fips",
  .short_help = "test crypto fips - show the OpenSSL FIPS policy and provider capabilities",
  .function = crypto_test_fips_command_fn,
};
