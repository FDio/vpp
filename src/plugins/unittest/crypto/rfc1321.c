/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* MD5, the test suite of RFC 1321 appendix A.5 */

#include <vnet/crypto/crypto.h>
#include <unittest/crypto/crypto.h>

static char md5_tc1_data[14] = "message digest";

static u8 md5_tc1_digest[] = {
  0xf9, 0x6b, 0x69, 0x7d, 0x7c, 0xb7, 0x93, 0x8d, 0x52, 0x5a, 0x2f, 0x31, 0xaa, 0xf1, 0x61, 0xd0,
};

UNITTEST_REGISTER_CRYPTO_TEST (rfc1321_md5_tc1) = {
  .name = "RFC1321 MD5 TC1",
  .alg = VNET_CRYPTO_ALG_MD5,
  .plaintext = TEST_DATA (md5_tc1_data),
  .hash = TEST_DATA (md5_tc1_digest),
};

/* longer than a block */
static char md5_tc2_data[80] =
  "1234567890123456789012345678901234567890123456789012345678901234567890"
  "1234567890";

static u8 md5_tc2_digest[] = {
  0x57, 0xed, 0xf4, 0xa2, 0x2b, 0xe3, 0xc9, 0x55, 0xac, 0x49, 0xda, 0x2e, 0x21, 0x07, 0xb6, 0x7a,
};

UNITTEST_REGISTER_CRYPTO_TEST (rfc1321_md5_tc2) = {
  .name = "RFC1321 MD5 TC2",
  .alg = VNET_CRYPTO_ALG_MD5,
  .plaintext = TEST_DATA (md5_tc2_data),
  .hash = TEST_DATA (md5_tc2_digest),
};
