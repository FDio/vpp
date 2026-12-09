/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Test vectors published in RFC4493 */

#include <vppinfra/clib.h>
#include <vnet/crypto/crypto.h>
#include <unittest/crypto/crypto.h>

static u8 key[] = {
  0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
};

static u8 msg[] = {
  0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
  0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
  0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
  0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
};

static u8 ex0_mac[] = {
  0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46,
};

static u8 ex16_mac[] = {
  0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c,
};

static u8 ex40_mac[] = {
  0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27,
};

static u8 ex64_mac[] = {
  0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe,
};

static u8 ex64_mac96[] = {
  0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17,
};

UNITTEST_REGISTER_CRYPTO_TEST (rfc4493_ex0) = {
  .name = "RFC4493 Example 1",
  .alg = VNET_CRYPTO_ALG_AES_128_CMAC,
  .key = TEST_DATA (key),
  .plaintext = { .data = msg, .length = 0, },
  .digest = TEST_DATA (ex0_mac),
};

UNITTEST_REGISTER_CRYPTO_TEST (rfc4493_ex16) = {
  .name = "RFC4493 Example 2",
  .alg = VNET_CRYPTO_ALG_AES_128_CMAC,
  .key = TEST_DATA (key),
  .plaintext = { .data = msg, .length = 16, },
  .digest = TEST_DATA (ex16_mac),
};

UNITTEST_REGISTER_CRYPTO_TEST (rfc4493_ex40) = {
  .name = "RFC4493 Example 3",
  .alg = VNET_CRYPTO_ALG_AES_128_CMAC,
  .key = TEST_DATA (key),
  .plaintext = { .data = msg, .length = 40, },
  .digest = TEST_DATA (ex40_mac),
};

UNITTEST_REGISTER_CRYPTO_TEST (rfc4493_ex64) = {
  .name = "RFC4493 Example 4",
  .alg = VNET_CRYPTO_ALG_AES_128_CMAC,
  .key = TEST_DATA (key),
  .plaintext = { .data = msg, .length = 64, },
  .digest = TEST_DATA (ex64_mac),
};

UNITTEST_REGISTER_CRYPTO_TEST (rfc4493_ex64_mac96) = {
  .name = "RFC4493 Example 4, 96-bit MAC",
  .alg = VNET_CRYPTO_ALG_AES_128_CMAC,
  .key = TEST_DATA (key),
  .plaintext = TEST_DATA (msg),
  .digest = TEST_DATA (ex64_mac96),
};

/* OpenSSL computes the MAC of these, other engines are compared with it */
#define _(n)                                                                                       \
  UNITTEST_REGISTER_CRYPTO_TEST (aes_128_cmac_inc##n) = {                                          \
    .name = "AES-128-CMAC incremental (" #n " B)",                                                 \
    .alg = VNET_CRYPTO_ALG_AES_128_CMAC,                                                           \
    .plaintext_incremental = n,                                                                    \
    .key.length = 16,                                                                              \
    .digest.length = 16,                                                                           \
  };

_ (1)
_ (15)
_ (17)
_ (1023)
#undef _
