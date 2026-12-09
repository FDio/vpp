/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vppinfra/error.h>
#include <plugins/ikev2/ikev2.h>
#include <plugins/ikev2/ikev2_priv.h>
#include <openssl/cmac.h>
#include <openssl/obj_mac.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/bn.h>
#include <openssl/dh.h>

/* from RFC7296 */
static const char modp_dh_768_prime[] =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
  "E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF";
static const char modp_dh_768_generator[] = "02";

static const char modp_dh_1024_prime[] =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" "FFFFFFFFFFFFFFFF";
static const char modp_dh_1024_generator[] = "02";

/* from RFC3526 */
static const char modp_dh_1536_prime[] =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
  "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";
static const char modp_dh_1536_generator[] = "02";

static const char modp_dh_2048_prime[] =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
  "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
  "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
  "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
  "15728E5A8AACAA68FFFFFFFFFFFFFFFF";
static const char modp_dh_2048_generator[] = "02";

static const char modp_dh_3072_prime[] =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
  "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
  "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
  "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
  "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
  "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
  "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
  "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
  "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
  "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";
static const char modp_dh_3072_generator[] = "02";

static const char modp_dh_4096_prime[] =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
  "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
  "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
  "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
  "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
  "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
  "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
  "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
  "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
  "43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"
  "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA"
  "2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6"
  "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED"
  "1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
  "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199" "FFFFFFFFFFFFFFFF";
static const char modp_dh_4096_generator[] = "02";

static const char modp_dh_6144_prime[] =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08"
  "8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B"
  "302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9"
  "A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6"
  "49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8"
  "FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D"
  "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C"
  "180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
  "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D"
  "04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D"
  "B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D226"
  "1AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
  "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFC"
  "E0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B26"
  "99C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB"
  "04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2"
  "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127"
  "D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934028492"
  "36C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BDF8FF9406"
  "AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918"
  "DA3EDBEBCF9B14ED44CE6CBACED4BB1BDB7F1447E6CC254B33205151"
  "2BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03"
  "F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E59E7C97F"
  "BEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA"
  "CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58B"
  "B7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632"
  "387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E"
  "6DCC4024FFFFFFFFFFFFFFFF";
static const char modp_dh_6144_generator[] = "02";

static const char modp_dh_8192_prime[] =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
  "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
  "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
  "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
  "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
  "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
  "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
  "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
  "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
  "43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"
  "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA"
  "2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6"
  "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED"
  "1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
  "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934028492"
  "36C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BD"
  "F8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831"
  "179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B"
  "DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF"
  "5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6"
  "D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F3"
  "23A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA"
  "CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE328"
  "06A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55C"
  "DA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE"
  "12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E4"
  "38777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300"
  "741FA7BF8AFC47ED2576F6936BA424663AAB639C5AE4F568"
  "3423B4742BF1C978238F16CBE39D652DE3FDB8BEFC848AD9"
  "22222E04A4037C0713EB57A81A23F0C73473FC646CEA306B"
  "4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A"
  "062B3CF5B3A278A66D2A13F83F44F82DDF310EE074AB6A36"
  "4597E899A0255DC164F31CC50846851DF9AB48195DED7EA1"
  "B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F92"
  "4009438B481C6CD7889A002ED5EE382BC9190DA6FC026E47"
  "9558E4475677E9AA9E3050E2765694DFC81F56E880B96E71"
  "60C980DD98EDD3DFFFFFFFFFFFFFFFFF";
static const char modp_dh_8192_generator[] = "02";

/* from RFC5114 */
static const char modp_dh_1024_160_prime[] =
  "B10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C6"
  "9A6A9DCA52D23B616073E28675A23D189838EF1E2EE652C0"
  "13ECB4AEA906112324975C3CD49B83BFACCBDD7D90C4BD70"
  "98488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0"
  "A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708" "DF1FB2BC2E4A4371";
static const char modp_dh_1024_160_generator[] =
  "A4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507F"
  "D6406CFF14266D31266FEA1E5C41564B777E690F5504F213"
  "160217B4B01B886A5E91547F9E2749F4D7FBD7D3B9A92EE1"
  "909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28A"
  "D662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24" "855E6EEB22B3B2E5";

static const char modp_dh_2048_224_prime[] =
  "AD107E1E9123A9D0D660FAA79559C51FA20D64E5683B9FD1"
  "B54B1597B61D0A75E6FA141DF95A56DBAF9A3C407BA1DF15"
  "EB3D688A309C180E1DE6B85A1274A0A66D3F8152AD6AC212"
  "9037C9EDEFDA4DF8D91E8FEF55B7394B7AD5B7D0B6C12207"
  "C9F98D11ED34DBF6C6BA0B2C8BBC27BE6A00E0A0B9C49708"
  "B3BF8A317091883681286130BC8985DB1602E714415D9330"
  "278273C7DE31EFDC7310F7121FD5A07415987D9ADC0A486D"
  "CDF93ACC44328387315D75E198C641A480CD86A1B9E587E8"
  "BE60E69CC928B2B9C52172E413042E9B23F10B0E16E79763"
  "C9B53DCF4BA80A29E3FB73C16B8E75B97EF363E2FFA31F71"
  "CF9DE5384E71B81C0AC4DFFE0C10E64F";
static const char modp_dh_2048_224_generator[] =
  "AC4032EF4F2D9AE39DF30B5C8FFDAC506CDEBE7B89998CAF"
  "74866A08CFE4FFE3A6824A4E10B9A6F0DD921F01A70C4AFA"
  "AB739D7700C29F52C57DB17C620A8652BE5E9001A8D66AD7"
  "C17669101999024AF4D027275AC1348BB8A762D0521BC98A"
  "E247150422EA1ED409939D54DA7460CDB5F6C6B250717CBE"
  "F180EB34118E98D119529A45D6F834566E3025E316A330EF"
  "BB77A86F0C1AB15B051AE3D428C8F8ACB70A8137150B8EEB"
  "10E183EDD19963DDD9E263E4770589EF6AA21E7F5F2FF381"
  "B539CCE3409D13CD566AFBB48D6C019181E1BCFE94B30269"
  "EDFE72FE9B6AA4BD7B5A0F1C71CFFF4C19C418E1F6EC0179"
  "81BC087F2A7065B384B890D3191F2BFA";

static const char modp_dh_2048_256_prime[] =
  "87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F2"
  "5D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA30"
  "16C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD"
  "5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B"
  "6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C"
  "4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0E"
  "F13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D9"
  "67E144E5140564251CCACB83E6B486F6B3CA3F7971506026"
  "C0B857F689962856DED4010ABD0BE621C3A3960A54E710C3"
  "75F26375D7014103A4B54330C198AF126116D2276E11715F"
  "693877FAD7EF09CADB094AE91E1A1597";
static const char modp_dh_2048_256_generator[] =
  "3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF2054"
  "07F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555"
  "BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18"
  "A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B"
  "777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC83"
  "1D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55"
  "A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14"
  "C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915"
  "B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6"
  "184B523D1DB246C32F63078490F00EF8D647D148D4795451"
  "5E2327CFEF98C582664B4C0F6CC41659";

v8 *
ikev2_calc_prf (ikev2_sa_transform_t * tr, v8 * key, v8 * data)
{
  v8 *prf;
  unsigned int len = 0;

  prf = vec_new (u8, tr->key_trunc);
  if (tr->prf_type == IKEV2_TRANSFORM_PRF_TYPE_PRF_AES128_CMAC)
    {
      u8 cmac_key[16];
      u8 zero_key[16] = {};
      size_t cmac_len = 0;
      CMAC_CTX *ctx = CMAC_CTX_new ();
      u8 *key_data = key;

      if (vec_len (key) != tr->key_len)
	{
	  CMAC_Init (ctx, zero_key, sizeof (zero_key), tr->cipher, NULL);
	  CMAC_Update (ctx, key, vec_len (key));
	  CMAC_Final (ctx, cmac_key, &cmac_len);
	  key_data = cmac_key;
	}

      CMAC_Init (ctx, key_data, tr->key_len, tr->cipher, NULL);
      CMAC_Update (ctx, data, vec_len (data));
      CMAC_Final (ctx, prf, &cmac_len);
      CMAC_CTX_free (ctx);
      len = cmac_len;
    }
  else
    {
      ikev2_main_t *km = &ikev2_main;
      HMAC_CTX *ctx = km->hmac_ctx;

      HMAC_Init_ex (ctx, key, vec_len (key), tr->md, NULL);
      HMAC_Update (ctx, data, vec_len (data));
      HMAC_Final (ctx, prf, &len);
    }
  ASSERT (len == tr->key_trunc);

  return prf;
}

u8 *
ikev2_calc_prfplus (ikev2_sa_transform_t * tr, u8 * key, u8 * seed, int len)
{
  v8 *t = 0, *s = 0, *tmp = 0, *ret = 0;
  u8 x = 0;

  /* prf+ (K,S) = T1 | T2 | T3 | T4 | ...

     where:
     T1 = prf (K, S | 0x01)
     T2 = prf (K, T1 | S | 0x02)
     T3 = prf (K, T2 | S | 0x03)
     T4 = prf (K, T3 | S | 0x04)
   */

  while (vec_len (ret) < len && x < 255)
    {
      if (t)
	{
	  vec_append (s, t);
	  vec_free (t);
	}

      vec_append (s, seed);
      vec_add2 (s, tmp, 1);
      *tmp = x + 1;
      t = ikev2_calc_prf (tr, key, s);
      vec_append (ret, t);
      vec_free (s);
      x++;
    }

  vec_free (t);

  if (x == 255)
    {
      vec_free (ret);
    }

  return ret;
}

v8 *
ikev2_calc_integr (ikev2_sa_transform_t * tr, v8 * key, u8 * data, int len)
{
  v8 *r;
  unsigned int l;

  ASSERT (tr->type == IKEV2_TRANSFORM_TYPE_INTEG);

  r = vec_new (u8, tr->key_len);

  /*
   * Fetched OpenSSL 3.x providers return non-static pointers, so a
   * direct `tr->md == EVP_sha1 ()` would re-fetch and compare
   * provider pointers that need not stay equal. Switch to the
   * stable integ_type enum.
   */
  if (tr->integ_type == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA1_96 ||
      tr->integ_type == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA1_160)
    {
      log_debug ("integrity checking with sha1");
    }
  else if (tr->integ_type == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA2_256_128)
    {
      log_debug ("integrity checking with sha256");
    }

  if (tr->integ_type == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_CMAC_96)
    {
      size_t cmac_len = 0;
      CMAC_CTX *ctx = CMAC_CTX_new ();

      CMAC_Init (ctx, key, vec_len (key), tr->cipher, NULL);
      CMAC_Update (ctx, (const u8 *) data, len);
      CMAC_Final (ctx, r, &cmac_len);
      CMAC_CTX_free (ctx);
      l = cmac_len;
    }
  else
    {
      ikev2_main_t *km = &ikev2_main;
      HMAC_CTX *ctx = km->hmac_ctx;

      /* verify integrity of data */
      HMAC_Init_ex (ctx, key, vec_len (key), tr->md, NULL);
      HMAC_Update (ctx, (const u8 *) data, len);
      HMAC_Final (ctx, r, &l);
    }
  ASSERT (l == tr->key_len);

  return r;
}

static_always_inline void
ikev2_init_gcm_nonce (u8 * nonce, u8 * salt, u8 * iv)
{
  clib_memcpy (nonce, salt, IKEV2_GCM_SALT_SIZE);
  clib_memcpy (nonce + IKEV2_GCM_SALT_SIZE, iv, IKEV2_GCM_IV_SIZE);
}

int
ikev2_decrypt_aead_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_encr, u8 *data, int data_len,
			 u8 *aad, u32 aad_len, u8 *tag, u32 *out_len)
{
  ikev2_main_t *km = &ikev2_main;
  EVP_CIPHER_CTX *ctx = km->evp_ctx;
  int len = 0;
  u8 *key = sa->is_initiator ? sa->sk_er : sa->sk_ei;
  u8 nonce[IKEV2_GCM_NONCE_SIZE];

  if (data_len <= IKEV2_GCM_IV_SIZE)
    /* runt data */
    return 0;

  /* extract salt from the end of the key */
  u8 *salt = key + vec_len (key) - IKEV2_GCM_SALT_SIZE;
  ikev2_init_gcm_nonce (nonce, salt, data);

  data += IKEV2_GCM_IV_SIZE;
  data_len -= IKEV2_GCM_IV_SIZE;

  EVP_DecryptInit_ex (ctx, tr_encr->cipher, 0, 0, 0);
  EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, 0);
  EVP_DecryptInit_ex (ctx, 0, 0, key, nonce);
  EVP_DecryptUpdate (ctx, 0, &len, aad, aad_len);
  EVP_DecryptUpdate (ctx, data, &len, data, data_len);
  EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_SET_TAG, IKEV2_GCM_ICV_SIZE, tag);

  if (EVP_DecryptFinal_ex (ctx, data + len, &len) > 0)
    {
      *out_len = data_len - data[data_len - 1] - 1;
      return 1;
    }

  return 0;
}

int
ikev2_decrypt_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_encr, u8 *data, int len, u32 *out_len)
{
  ikev2_main_t *km = &ikev2_main;
  EVP_CIPHER_CTX *ctx = km->evp_ctx;
  int tmp_len = 0, block_size;
  u8 *key = sa->is_initiator ? sa->sk_er : sa->sk_ei;
  block_size = tr_encr->block_size;
  u8 *iv = data;

  /* check if data is multiplier of cipher block size */
  if (len % block_size)
    {
      log_err ("wrong data length");
      return 0;
    }
  data += block_size;
  len -= block_size;

  EVP_DecryptInit_ex (ctx, tr_encr->cipher, NULL, key, iv);
  EVP_CIPHER_CTX_set_padding (ctx, 0);
  EVP_DecryptUpdate (ctx, data, &tmp_len, data, len);

  if (EVP_DecryptFinal_ex (ctx, data + tmp_len, &tmp_len) > 0)
    {
      *out_len = len - data[len - 1] - 1;
      return 1;
    }

  return 0;
}

int
ikev2_encrypt_aead_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_encr, v8 *src, u8 *dst, u8 *aad,
			 u32 aad_len, u8 *tag)
{
  ikev2_main_t *km = &ikev2_main;
  EVP_CIPHER_CTX *ctx = km->evp_ctx;
  int out_len = 0, len = 0;
  u8 nonce[IKEV2_GCM_NONCE_SIZE];
  u8 *key = sa->is_initiator ? sa->sk_ei : sa->sk_er;
  if (!key)
    return 0;

  /* generate IV; its length must be 8 octets for aes-gcm (rfc5282) */
  RAND_bytes (dst, IKEV2_GCM_IV_SIZE);
  ikev2_init_gcm_nonce (nonce, key + vec_len (key) - IKEV2_GCM_SALT_SIZE,
			dst);
  dst += IKEV2_GCM_IV_SIZE;

  EVP_EncryptInit_ex (ctx, tr_encr->cipher, 0, 0, 0);
  EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
  EVP_EncryptInit_ex (ctx, 0, 0, key, nonce);
  EVP_EncryptUpdate (ctx, NULL, &out_len, aad, aad_len);
  EVP_EncryptUpdate (ctx, dst, &out_len, src, vec_len (src));
  EVP_EncryptFinal_ex (ctx, dst + out_len, &len);
  EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
  out_len += len;
  ASSERT (vec_len (src) == out_len);

  return out_len + IKEV2_GCM_IV_SIZE;
}

int
ikev2_encrypt_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_encr, v8 *src, u8 *dst)
{
  ikev2_main_t *km = &ikev2_main;
  EVP_CIPHER_CTX *ctx = km->evp_ctx;
  int out_len = 0, len = 0;
  int bs = tr_encr->block_size;
  u8 *key = sa->is_initiator ? sa->sk_ei : sa->sk_er;
  if (!key)
    return 0;

  /* generate IV */
  u8 *iv = dst;
  RAND_bytes (iv, bs);
  dst += bs;

  EVP_EncryptInit_ex (ctx, tr_encr->cipher, NULL, key, iv);
  /* disable padding as pad data were added before */
  EVP_CIPHER_CTX_set_padding (ctx, 0);
  EVP_EncryptUpdate (ctx, dst, &out_len, src, vec_len (src));
  EVP_EncryptFinal_ex (ctx, dst + out_len, &len);

  out_len += len;
  ASSERT (vec_len (src) == out_len);

  return out_len + bs;
}

#if OPENSSL_VERSION_NUMBER < 0x10100000L
int
BN_bn2binpad (const BIGNUM * a, unsigned char *to, int tolen)
{
  int r = BN_num_bytes (a);
  ASSERT (tolen >= r);
  int pad = tolen - r;
  if (pad)
    {
      clib_memset (to, 0, pad);
    }
  BN_bn2bin (a, to + pad);
  return tolen;
}
#endif

int
ikev2_generate_dh (ikev2_sa_t *sa, ikev2_sa_transform_t *t)
{
  int r;

  if (t->dh_group == IKEV2_DH_GROUP_MODP)
    {
      DH *dh = DH_new ();
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
      BIGNUM *p = NULL;
      BIGNUM *g = NULL;
      const BIGNUM *pub_key, *priv_key;

      BN_hex2bn (&p, t->dh_p);
      BN_hex2bn (&g, t->dh_g);
      DH_set0_pqg (dh, p, NULL, g);
#else
      BN_hex2bn (&dh->p, t->dh_p);
      BN_hex2bn (&dh->g, t->dh_g);
#endif
      DH_generate_key (dh);

      if (sa->is_initiator)
	{
	  sa->i_dh_data = vec_new (u8, t->key_len);
	  sa->dh_private_key = vec_new (u8, t->key_len);
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
	  DH_get0_key (dh, &pub_key, &priv_key);
	  r = BN_bn2binpad (pub_key, sa->i_dh_data, t->key_len);
	  ASSERT (r == t->key_len);
	  r = BN_bn2binpad (priv_key, sa->dh_private_key, t->key_len);
#else
	  r = BN_bn2binpad (dh->pub_key, sa->i_dh_data, t->key_len);
	  ASSERT (r == t->key_len);
	  r = BN_bn2binpad (dh->priv_key, sa->dh_private_key, t->key_len);
#endif
	  ASSERT (r == t->key_len);
	}
      else
	{
	  sa->r_dh_data = vec_new (u8, t->key_len);
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
	  DH_get0_key (dh, &pub_key, &priv_key);
	  r = BN_bn2binpad (pub_key, sa->r_dh_data, t->key_len);
#else
	  r = BN_bn2binpad (dh->pub_key, sa->r_dh_data, t->key_len);
#endif
	  ASSERT (r == t->key_len);

	  BIGNUM *ex;
	  sa->dh_shared_key = vec_new (u8, t->key_len);
	  ex = BN_bin2bn (sa->i_dh_data, vec_len (sa->i_dh_data), NULL);
	  r = DH_compute_key (sa->dh_shared_key, ex, dh);
	  BN_clear_free (ex);
	  /* DH_compute_key() returns -1 on failure and never more than the
	     group size. A negative or oversized length would make pad exceed
	     the key_len buffer and drive an out-of-bounds write from a peer
	     controlled KE payload. Report the failure to the caller instead
	     of leaving an all-zero shared secret: a zero secret still lets
	     the caller derive deterministic IKE keys and continue the
	     exchange, which the peer can precompute. */
	  if (r < 0 || r > t->key_len)
	    {
	      vec_free (sa->dh_shared_key);
	      DH_free (dh);
	      return -1;
	    }
	  int pad = t->key_len - r;
	  if (pad)
	    {
	      memmove (sa->dh_shared_key + pad, sa->dh_shared_key, r);
	      clib_memset (sa->dh_shared_key, 0, pad);
	    }
	}
      DH_free (dh);
    }
  else if (t->dh_group == IKEV2_DH_GROUP_ECP)
    {
      EC_KEY *ec = EC_KEY_new_by_curve_name (t->nid);
      ASSERT (ec);

      EC_KEY_generate_key (ec);

      const EC_POINT *r_point = EC_KEY_get0_public_key (ec);
      const EC_GROUP *group = EC_KEY_get0_group (ec);
      BIGNUM *x = NULL, *y = NULL;
      BN_CTX *bn_ctx = BN_CTX_new ();
      u16 x_off, y_off, len;
      int rv = -1;
      EC_POINT *i_point = EC_POINT_new (group);
      EC_POINT *shared_point = EC_POINT_new (group);

      x = BN_new ();
      y = BN_new ();
      len = t->key_len / 2;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
      EC_POINT_get_affine_coordinates (group, r_point, x, y, bn_ctx);
#else
      EC_POINT_get_affine_coordinates_GFp (group, r_point, x, y, bn_ctx);
#endif

      if (sa->is_initiator)
	{
	  sa->i_dh_data = vec_new (u8, t->key_len);
	  x_off = len - BN_num_bytes (x);
	  clib_memset (sa->i_dh_data, 0, x_off);
	  BN_bn2bin (x, sa->i_dh_data + x_off);
	  y_off = t->key_len - BN_num_bytes (y);
	  clib_memset (sa->i_dh_data + len, 0, y_off - len);
	  BN_bn2bin (y, sa->i_dh_data + y_off);

	  const BIGNUM *prv = EC_KEY_get0_private_key (ec);
	  sa->dh_private_key = vec_new (u8, BN_num_bytes (prv));
	  r = BN_bn2bin (prv, sa->dh_private_key);
	  ASSERT (r == BN_num_bytes (prv));
	}
      else
	{
	  sa->r_dh_data = vec_new (u8, t->key_len);
	  x_off = len - BN_num_bytes (x);
	  clib_memset (sa->r_dh_data, 0, x_off);
	  BN_bn2bin (x, sa->r_dh_data + x_off);
	  y_off = t->key_len - BN_num_bytes (y);
	  clib_memset (sa->r_dh_data + len, 0, y_off - len);
	  BN_bn2bin (y, sa->r_dh_data + y_off);

	  /* RFC 5903 section 7: require exactly two group-sized coordinates. */
	  if (vec_len (sa->i_dh_data) != t->key_len)
	    goto ecp_done;

	  x = BN_bin2bn (sa->i_dh_data, len, x);
	  y = BN_bin2bn (sa->i_dh_data + len, len, y);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	  r = EC_POINT_set_affine_coordinates (group, i_point, x, y, bn_ctx);
#else
	  r = EC_POINT_set_affine_coordinates_GFp (group, i_point, x, y, bn_ctx);
#endif
	  if (r != 1 || EC_POINT_mul (group, shared_point, NULL, i_point,
				      EC_KEY_get0_private_key (ec), NULL) != 1)
	    goto ecp_done;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	  r = EC_POINT_get_affine_coordinates (group, shared_point, x, y, bn_ctx);
#else
	  r = EC_POINT_get_affine_coordinates_GFp (group, shared_point, x, y, bn_ctx);
#endif
	  if (r != 1)
	    goto ecp_done;
	  sa->dh_shared_key = vec_new (u8, len);
	  /* RFC 5903 section 7: the shared secret is the x coordinate */
	  x_off = len - BN_num_bytes (x);
	  clib_memset (sa->dh_shared_key, 0, x_off);
	  BN_bn2bin (x, sa->dh_shared_key + x_off);
	}
      rv = 0;
    ecp_done:
      EC_KEY_free (ec);
      BN_free (x);
      BN_free (y);
      BN_CTX_free (bn_ctx);
      EC_POINT_free (i_point);
      EC_POINT_free (shared_point);
      return rv;
    }
  else if (t->dh_group == IKEV2_DH_GROUP_CURVE)
    {
      EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id (t->nid, NULL);
      EVP_PKEY_CTX *dctx = NULL;
      EVP_PKEY *pkey = NULL, *peer = NULL;
      size_t key_len = t->key_len;
      u8 **pub = sa->is_initiator ? &sa->i_dh_data : &sa->r_dh_data;
      int rv = -1;

      if (pctx == 0 || EVP_PKEY_keygen_init (pctx) <= 0 || EVP_PKEY_keygen (pctx, &pkey) <= 0)
	goto curve_done;

      *pub = vec_new (u8, t->key_len);
      if (EVP_PKEY_get_raw_public_key (pkey, *pub, &key_len) <= 0 || key_len != t->key_len)
	goto curve_done;

      if (sa->is_initiator)
	{
	  sa->dh_private_key = vec_new (u8, t->key_len);
	  key_len = t->key_len;
	  if (EVP_PKEY_get_raw_private_key (pkey, sa->dh_private_key, &key_len) <= 0 ||
	      key_len != t->key_len)
	    goto curve_done;
	}
      else
	{
	  if (vec_len (sa->i_dh_data) != t->key_len)
	    goto curve_done;

	  peer = EVP_PKEY_new_raw_public_key (t->nid, NULL, sa->i_dh_data, t->key_len);
	  dctx = peer ? EVP_PKEY_CTX_new (pkey, NULL) : 0;
	  if (dctx == 0 || EVP_PKEY_derive_init (dctx) <= 0 ||
	      EVP_PKEY_derive_set_peer (dctx, peer) <= 0)
	    goto curve_done;

	  sa->dh_shared_key = vec_new (u8, t->key_len);
	  key_len = t->key_len;
	  if (EVP_PKEY_derive (dctx, sa->dh_shared_key, &key_len) <= 0 || key_len != t->key_len)
	    {
	      vec_free (sa->dh_shared_key);
	      goto curve_done;
	    }
	}
      rv = 0;
    curve_done:
      EVP_PKEY_CTX_free (dctx);
      EVP_PKEY_free (peer);
      EVP_PKEY_free (pkey);
      EVP_PKEY_CTX_free (pctx);
      return rv;
    }
  return 0;
}

int
ikev2_complete_dh (ikev2_sa_t *sa, ikev2_sa_transform_t *t)
{
  int r;

  if (t->dh_group == IKEV2_DH_GROUP_MODP)
    {
      DH *dh = DH_new ();
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
      BIGNUM *p = NULL;
      BIGNUM *g = NULL;
      BIGNUM *priv_key;

      BN_hex2bn (&p, t->dh_p);
      BN_hex2bn (&g, t->dh_g);
      DH_set0_pqg (dh, p, NULL, g);

      priv_key =
	BN_bin2bn (sa->dh_private_key, vec_len (sa->dh_private_key), NULL);
      DH_set0_key (dh, NULL, priv_key);
#else
      BN_hex2bn (&dh->p, t->dh_p);
      BN_hex2bn (&dh->g, t->dh_g);

      dh->priv_key =
	BN_bin2bn (sa->dh_private_key, vec_len (sa->dh_private_key), NULL);
#endif
      BIGNUM *ex;
      sa->dh_shared_key = vec_new (u8, t->key_len);
      ex = BN_bin2bn (sa->r_dh_data, vec_len (sa->r_dh_data), NULL);
      r = DH_compute_key (sa->dh_shared_key, ex, dh);
      BN_clear_free (ex);
      DH_free (dh);
      /* See ikev2_generate_dh(): guard against a negative or oversized
	 DH_compute_key() result before computing the leading-zero pad.
	 Report failure so the caller can abort the exchange — a zeroed
	 shared secret still lets the derived IKE keys be precomputed by
	 the peer. */
      if (r < 0 || r > t->key_len)
	{
	  vec_free (sa->dh_shared_key);
	  return -1;
	}
      int pad = t->key_len - r;
      if (pad)
	{
	  vec_insert (sa->dh_shared_key, pad, 0);
	  clib_memset (sa->dh_shared_key, 0, pad);
	  vec_dec_len (sa->dh_shared_key, pad);
	}
    }
  else if (t->dh_group == IKEV2_DH_GROUP_ECP)
    {
      EC_KEY *ec = EC_KEY_new_by_curve_name (t->nid);
      ASSERT (ec);

      const EC_GROUP *group = EC_KEY_get0_group (ec);
      BIGNUM *x = NULL, *y = NULL;
      BN_CTX *bn_ctx = BN_CTX_new ();
      u16 x_off, len;
      BIGNUM *prv;
      EC_POINT *r_point = NULL, *shared_point = NULL;
      int rv = -1;

      prv =
	BN_bin2bn (sa->dh_private_key, vec_len (sa->dh_private_key), NULL);
      EC_KEY_set_private_key (ec, prv);

      x = BN_new ();
      y = BN_new ();
      len = t->key_len / 2;

      /* RFC 5903 section 7: require exactly two group-sized coordinates. */
      if (vec_len (sa->r_dh_data) != t->key_len)
	goto ecp_done;

      x = BN_bin2bn (sa->r_dh_data, len, x);
      y = BN_bin2bn (sa->r_dh_data + len, len, y);
      r_point = EC_POINT_new (group);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
      r = EC_POINT_set_affine_coordinates (group, r_point, x, y, bn_ctx);
#else
      r = EC_POINT_set_affine_coordinates_GFp (group, r_point, x, y, bn_ctx);
#endif
      if (r != 1)
	goto ecp_done;
      shared_point = EC_POINT_new (group);
      if (EC_POINT_mul (group, shared_point, NULL, r_point, EC_KEY_get0_private_key (ec), NULL) !=
	  1)
	goto ecp_done;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
      r = EC_POINT_get_affine_coordinates (group, shared_point, x, y, bn_ctx);
#else
      r = EC_POINT_get_affine_coordinates_GFp (group, shared_point, x, y, bn_ctx);
#endif
      if (r != 1)
	goto ecp_done;
      sa->dh_shared_key = vec_new (u8, len);
      /* RFC 5903 section 7: the shared secret is the x coordinate only */
      x_off = len - BN_num_bytes (x);
      clib_memset (sa->dh_shared_key, 0, x_off);
      BN_bn2bin (x, sa->dh_shared_key + x_off);

      rv = 0;
    ecp_done:
      EC_POINT_free (r_point);
      EC_POINT_free (shared_point);

      EC_KEY_free (ec);
      BN_free (x);
      BN_free (y);
      BN_free (prv);
      BN_CTX_free (bn_ctx);
      return rv;
    }
  else if (t->dh_group == IKEV2_DH_GROUP_CURVE)
    {
      EVP_PKEY_CTX *pctx = NULL;
      EVP_PKEY *pkey, *peer;
      size_t key_len = t->key_len;
      int rv = -1;

      if (vec_len (sa->r_dh_data) != t->key_len)
	return -1;

      pkey = EVP_PKEY_new_raw_private_key (t->nid, NULL, sa->dh_private_key,
					   vec_len (sa->dh_private_key));
      peer = EVP_PKEY_new_raw_public_key (t->nid, NULL, sa->r_dh_data, t->key_len);
      if (pkey && peer)
	pctx = EVP_PKEY_CTX_new (pkey, NULL);

      if (pctx && EVP_PKEY_derive_init (pctx) > 0 && EVP_PKEY_derive_set_peer (pctx, peer) > 0)
	{
	  sa->dh_shared_key = vec_new (u8, t->key_len);
	  if (EVP_PKEY_derive (pctx, sa->dh_shared_key, &key_len) > 0 && key_len == t->key_len)
	    rv = 0;
	  else
	    vec_free (sa->dh_shared_key);
	}

      EVP_PKEY_CTX_free (pctx);
      EVP_PKEY_free (peer);
      EVP_PKEY_free (pkey);
      return rv;
    }
  return 0;
}

int
ikev2_verify_sign (EVP_PKEY * pkey, u8 * sigbuf, u8 * data)
{
  int verify = 0;
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
  EVP_MD_CTX *md_ctx = EVP_MD_CTX_new ();
#else
  EVP_MD_CTX md_ctx_storage, *md_ctx = &md_ctx_storage;
  EVP_MD_CTX_init (md_ctx);
#endif

  /* any failure is reported as a signature that does not verify */
  if (pkey && md_ctx && EVP_VerifyInit (md_ctx, EVP_sha1 ()) == 1 &&
      EVP_VerifyUpdate (md_ctx, data, vec_len (data)) == 1)
    verify = EVP_VerifyFinal (md_ctx, sigbuf, vec_len (sigbuf), pkey);

#if OPENSSL_VERSION_NUMBER >= 0x10100000L
  EVP_MD_CTX_free (md_ctx);
#else
  EVP_MD_CTX_cleanup (md_ctx);
#endif
  return verify;
}

/* returns the signature, or 0 when it could not be produced */
u8 *
ikev2_calc_sign (EVP_PKEY * pkey, u8 * data)
{
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
  EVP_MD_CTX *md_ctx = EVP_MD_CTX_new ();
#else
  EVP_MD_CTX md_ctx_storage, *md_ctx = &md_ctx_storage;
  EVP_MD_CTX_init (md_ctx);
#endif
  unsigned int sig_len = 0;
  u8 *sign = 0;

  if (!pkey || !md_ctx || EVP_SignInit (md_ctx, EVP_sha1 ()) != 1 ||
      EVP_SignUpdate (md_ctx, data, vec_len (data)) != 1)
    goto done;

  /* the buffer must hold the largest signature the key can produce */
  sig_len = EVP_PKEY_size (pkey);
  if ((int) sig_len <= 0)
    goto done;
  sign = vec_new (u8, sig_len);
  if (EVP_SignFinal (md_ctx, sign, &sig_len, pkey) != 1 || sig_len == 0)
    vec_free (sign);
  else
    vec_set_len (sign, sig_len);

done:
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
  EVP_MD_CTX_free (md_ctx);
#else
  EVP_MD_CTX_cleanup (md_ctx);
#endif
  return sign;
}

/*
 * Digital Signature authentication, RFC 7427.
 *
 * The Authentication Data is a length octet, a DER AlgorithmIdentifier and
 * the signature. Section 3 allows comparing the identifier with known
 * encodings as octet strings, so no ASN.1 is parsed here. Hash identifiers
 * are those of the IKEv2 "Hash Algorithms" registry: 2 SHA2-256, 3 SHA2-384,
 * 4 SHA2-512. SHA-1 (1) is not accepted, RFC 8247 section 3.2.
 */
typedef struct
{
  u8 hash_id;
  u8 is_pss;
  u8 len;
  u8 der[72];
} ikev2_sig_scheme_t;

/* Entries below IKEV2_SIG_SCHEME_N_SENT are the encodings this plugin signs
 * with; the rest are other encodings of the same schemes, accepted only. */
#define IKEV2_SIG_SCHEME_PSS_SHA256 0
#define IKEV2_SIG_SCHEME_N_SENT	    4

static const ikev2_sig_scheme_t ikev2_sig_schemes[] = {
  /* RSASSA-PSS with SHA-256, MGF1 SHA-256, salt length 32. trailerField has
   * its default value and is left out, RFC 4055 section 3.1. */
  { 2, 1, 67, { 0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30,
		0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
		0x02, 0x01, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
		0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
		0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20 } },
  /* RFC 7427 A.1.2 to A.1.4: sha256, sha384, sha512 WithRSAEncryption */
  { 2,
    0,
    15,
    { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00 } },
  { 3,
    0,
    15,
    { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00 } },
  { 4,
    0,
    15,
    { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00 } },
  /* RFC 7427 A.4.3: the RSASSA-PSS parameters above with an explicit
   * trailerField */
  { 2, 1, 72, { 0x30, 0x46, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
		0x0a, 0x30, 0x39, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48,
		0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a,
		0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30,
		0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
		0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20, 0xa3, 0x03, 0x02, 0x01, 0x01 } },
  /* sha256, sha384, sha512 WithRSAEncryption without the NULL parameters,
   * which RFC 4055 section 5 requires to be accepted as well */
  { 2, 0, 13, { 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b } },
  { 3, 0, 13, { 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c } },
  { 4, 0, 13, { 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d } },
};

static const EVP_MD *
ikev2_sig_hash_md (u8 hash_id)
{
  switch (hash_id)
    {
    case 2:
      return EVP_sha256 ();
    case 3:
      return EVP_sha384 ();
    case 4:
      return EVP_sha512 ();
    }
  return 0;
}

/* the hash identifiers this plugin announces and accepts */
u8 *
ikev2_sig_hashes_notify_data (void)
{
  u8 *data = 0;
  for (u8 id = 2; id <= 4; id++)
    {
      vec_add1 (data, 0);
      vec_add1 (data, id);
    }
  return data;
}

/* returns 0 for a malformed list; unknown identifiers are skipped */
int
ikev2_parse_sig_hashes (u8 *data, u8 *hashes)
{
  u32 i, len = vec_len (data);

  if (len & 1)
    return 0;

  *hashes = IKEV2_SIG_HASH_NOTIFY;
  for (i = 0; i < len; i += 2)
    if (data[i] == 0 && ikev2_sig_hash_md (data[i + 1]))
      *hashes |= IKEV2_SIG_HASH_BIT (data[i + 1]);
  return 1;
}

static int
ikev2_sig_ctx_setup (EVP_PKEY_CTX *pctx, const ikev2_sig_scheme_t *s, const EVP_MD *md)
{
  if (!s->is_pss)
    return 1;
  return EVP_PKEY_CTX_set_rsa_padding (pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
	 EVP_PKEY_CTX_set_rsa_mgf1_md (pctx, md) > 0 &&
	 EVP_PKEY_CTX_set_rsa_pss_saltlen (pctx, EVP_MD_size (md)) > 0;
}

/* 1 when the Authentication Data of method 14 verifies, 0 otherwise */
int
ikev2_verify_digital_sign (EVP_PKEY *pkey, u8 *auth_data, u8 *data)
{
  const ikev2_sig_scheme_t *s = 0;
  const EVP_MD *md;
  EVP_PKEY_CTX *pctx;
  EVP_MD_CTX *ctx;
  u32 i, alen, len = vec_len (auth_data);
  int rv = 0;

  /* a length octet, the identifier it announces, at least one signature
   * octet */
  if (!pkey || len < 2)
    return 0;
  alen = auth_data[0];
  if (alen == 0 || 1 + alen >= len)
    return 0;

  for (i = 0; i < ARRAY_LEN (ikev2_sig_schemes); i++)
    if (ikev2_sig_schemes[i].len == alen &&
	!clib_memcmp (ikev2_sig_schemes[i].der, auth_data + 1, alen))
      s = &ikev2_sig_schemes[i];
  /* every scheme in the table needs an RSA key */
  if (!s || EVP_PKEY_base_id (pkey) != EVP_PKEY_RSA)
    return 0;

  md = ikev2_sig_hash_md (s->hash_id);
  ctx = EVP_MD_CTX_new ();
  if (ctx && EVP_DigestVerifyInit (ctx, &pctx, md, NULL, pkey) == 1 &&
      ikev2_sig_ctx_setup (pctx, s, md))
    rv = EVP_DigestVerify (ctx, auth_data + 1 + alen, len - 1 - alen, data, vec_len (data)) == 1;
  EVP_MD_CTX_free (ctx);
  return rv;
}

/* Authentication Data of method 14, or 0 when it could not be produced.
 * With pss, RSASSA-PSS with SHA-256, the scheme RFC 8247 section 3.2
 * requires, when the peer accepts SHA2-256. Otherwise RSASSA-PKCS1-v1_5,
 * which implementations without RSASSA-PSS (Cisco IOS XE) verify, with
 * SHA2-256 or the next hash the peer listed. */
u8 *
ikev2_calc_digital_sign (EVP_PKEY *pkey, u8 peer_hashes, int pss, u8 *data)
{
  const ikev2_sig_scheme_t *s = 0;
  const EVP_MD *md;
  EVP_PKEY_CTX *pctx;
  EVP_MD_CTX *ctx;
  size_t sig_len = 0;
  u8 *auth_data = 0;
  int i;

  if (!pkey || EVP_PKEY_base_id (pkey) != EVP_PKEY_RSA)
    return 0;

  if (pss && peer_hashes & IKEV2_SIG_HASH_BIT (2))
    s = &ikev2_sig_schemes[IKEV2_SIG_SCHEME_PSS_SHA256];
  else
    for (i = 0; i < IKEV2_SIG_SCHEME_N_SENT && !s; i++)
      if (!ikev2_sig_schemes[i].is_pss &&
	  peer_hashes & IKEV2_SIG_HASH_BIT (ikev2_sig_schemes[i].hash_id))
	s = &ikev2_sig_schemes[i];
  if (!s)
    return 0;

  md = ikev2_sig_hash_md (s->hash_id);
  ctx = EVP_MD_CTX_new ();
  if (!ctx || EVP_DigestSignInit (ctx, &pctx, md, NULL, pkey) != 1 ||
      !ikev2_sig_ctx_setup (pctx, s, md) ||
      EVP_DigestSign (ctx, NULL, &sig_len, data, vec_len (data)) != 1 || sig_len == 0)
    goto done;

  vec_validate (auth_data, s->len + sig_len);
  auth_data[0] = s->len;
  clib_memcpy (auth_data + 1, s->der, s->len);
  if (EVP_DigestSign (ctx, auth_data + 1 + s->len, &sig_len, data, vec_len (data)) != 1 ||
      sig_len == 0)
    vec_free (auth_data);
  else
    vec_set_len (auth_data, 1 + s->len + sig_len);

done:
  EVP_MD_CTX_free (ctx);
  return auth_data;
}

EVP_PKEY *
ikev2_load_cert_file (u8 * file)
{
  FILE *fp;
  X509 *x509;
  EVP_PKEY *pkey = NULL;

  fp = fopen ((char *) file, "r");
  if (!fp)
    {
      log_err ("open %s failed", file);
      goto end;
    }

  x509 = PEM_read_X509 (fp, NULL, NULL, NULL);
  fclose (fp);
  if (x509 == NULL)
    {
      log_err ("read cert %s failed", file);
      goto end;
    }

  pkey = X509_get_pubkey (x509);
  X509_free (x509);
  if (pkey == NULL)
    log_err ("get pubkey %s failed", file);

end:
  return pkey;
}

u8 *
ikev2_load_cert_der (u8 *file)
{
  FILE *fp = fopen ((char *) file, "r");
  u8 *der = 0, *p;
  X509 *x509;
  int len;

  if (!fp)
    {
      log_err ("open %s failed", file);
      return 0;
    }

  x509 = PEM_read_X509 (fp, NULL, NULL, NULL);
  fclose (fp);
  if (!x509)
    {
      log_err ("read cert %s failed", file);
      return 0;
    }

  len = i2d_X509 (x509, 0);
  if (len > 0)
    {
      vec_validate (der, len - 1);
      p = der;
      i2d_X509 (x509, &p);
    }

  X509_free (x509);
  return der;
}

X509_STORE *
ikev2_load_ca_file (u8 *file)
{
  FILE *fp = fopen ((char *) file, "r");
  X509_STORE *store;
  int n_certs = 0;
  X509 *x509;

  if (!fp)
    {
      log_err ("open %s failed", file);
      return 0;
    }

  store = X509_STORE_new ();
  while (store && (x509 = PEM_read_X509 (fp, NULL, NULL, NULL)))
    {
      if (X509_STORE_add_cert (store, x509) == 1)
	n_certs++;
      X509_free (x509);
    }
  fclose (fp);

  if (store && !n_certs)
    {
      log_err ("read CA %s failed", file);
      X509_STORE_free (store);
      store = 0;
    }

  return store;
}

/* RFC 4945 section 3.1: the identity is in the subjectAltName */
static int
ikev2_cert_matches_id (X509 *x509, ikev2_id_t *id)
{
  switch (id->type)
    {
    case IKEV2_ID_TYPE_ID_FQDN:
      return X509_check_host (x509, (char *) id->data, vec_len (id->data), 0, 0) == 1;
    case IKEV2_ID_TYPE_ID_RFC822_ADDR:
      return X509_check_email (x509, (char *) id->data, vec_len (id->data), 0) == 1;
    case IKEV2_ID_TYPE_ID_IPV4_ADDR:
    case IKEV2_ID_TYPE_ID_IPV6_ADDR:
      return X509_check_ip (x509, id->data, vec_len (id->data), 0) == 1;
    default:
      return 0;
    }
}

/* the public key of the end entity certificate of the peer, when it chains
   to a CA of the store and names the identity of the peer */
EVP_PKEY *
ikev2_verify_peer_cert (X509_STORE *store, u8 **certs, ikev2_id_t *id)
{
  STACK_OF (X509) *chain = sk_X509_new_null ();
  X509_STORE_CTX *ctx = X509_STORE_CTX_new ();
  EVP_PKEY *key = 0;
  X509 *leaf = 0;
  u8 **c;

  if (!chain || !ctx)
    goto done;

  if (!vec_len (certs))
    {
      log_err ("CERT: the peer sent no certificate");
      goto done;
    }

  vec_foreach (c, certs)
    {
      const u8 *der = c[0];
      X509 *x509 = d2i_X509 (0, &der, vec_len (c[0]));

      if (!x509)
	{
	  log_err ("CERT: invalid X.509 certificate");
	  goto done;
	}
      if (!leaf)
	leaf = x509;
      else
	sk_X509_push (chain, x509);
    }

  if (X509_STORE_CTX_init (ctx, store, leaf, chain) != 1 || X509_verify_cert (ctx) != 1)
    {
      log_err ("CERT: %s", X509_verify_cert_error_string (X509_STORE_CTX_get_error (ctx)));
      goto done;
    }

  if (!ikev2_cert_matches_id (leaf, id))
    {
      log_err ("CERT: the certificate does not name the identity of the peer");
      goto done;
    }

  key = X509_get_pubkey (leaf);

done:
  X509_STORE_CTX_free (ctx);
  X509_free (leaf);
  sk_X509_pop_free (chain, X509_free);
  return key;
}

EVP_PKEY *
ikev2_load_key_file (u8 * file)
{
  FILE *fp;
  EVP_PKEY *pkey = NULL;

  fp = fopen ((char *) file, "r");
  if (!fp)
    {
      log_err ("open %s failed", file);
      goto end;
    }

  pkey = PEM_read_PrivateKey (fp, NULL, NULL, NULL);
  fclose (fp);
  if (pkey == NULL)
    log_err ("read %s failed", file);

end:
  return pkey;
}

/*
 * On OpenSSL 3.x, each legacy accessor (EVP_aes_256_cbc, EVP_sha256,
 * ...) returns a static legacy pointer whose first use through the
 * EVP_CipherInit/EVP_SignInit/HMAC_Init_ex family triggers an
 * implicit algorithm fetch through the method-store property cache.
 * The implicit fetch takes the global per-OSSL_LIB_CTX property
 * lock, reads/updates the per-algorithm QUERY LHASH, and is
 * repeated on every (Init, Decrypt, Encrypt, Sign, Verify) call
 * that was prepared from a legacy pointer. For an ikev2 responder
 * with K active SAs taking rekeys and auxiliary exchanges, the
 * property cache sees O(K) QUERY_LHASH mutations per second even
 * though the resolved implementation never changes.
 *
 * Fetch-once stores the OpenSSL 3.x provider cipher/MD at crypto
 * init time (plugin lifetime). The fetched pointer bypasses the
 * per-call property-cache path in EVP_CipherInit/EVP_SignInit/
 * HMAC_Init_ex/CMAC_Init: these call sites take the provider
 * pointer directly, no lookup. Memory for fetched pointers lives
 * for process lifetime; VPP never unloads the plugin, so an
 * explicit EVP_CIPHER_free/EVP_MD_free is unnecessary (atexit).
 *
 * On OpenSSL 1.1.x the legacy accessors return the only
 * representation that exists; fall back to them unchanged.
 */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static inline const EVP_CIPHER *
ikev2_cipher_fetch_once (const char *name)
{
  const EVP_CIPHER *c = EVP_CIPHER_fetch (NULL, name, NULL);
  if (PREDICT_FALSE (c == NULL))
    log_warn ("IKEv2: EVP_CIPHER_fetch(\"%s\") returned NULL; "
	      "proposals using this cipher will not be accepted",
	      name);
  return c;
}

static inline const EVP_MD *
ikev2_md_fetch_once (const char *name)
{
  const EVP_MD *m = EVP_MD_fetch (NULL, name, NULL);
  if (PREDICT_FALSE (m == NULL))
    log_warn ("IKEv2: EVP_MD_fetch(\"%s\") returned NULL; "
	      "proposals using this digest will not be accepted",
	      name);
  return m;
}

#define IKEV2_CIPHER(ssl3_name, legacy_fn) ikev2_cipher_fetch_once (ssl3_name)
#define IKEV2_MD(ssl3_name, legacy_fn)	   ikev2_md_fetch_once (ssl3_name)
#else
#define IKEV2_CIPHER(ssl3_name, legacy_fn) legacy_fn ()
#define IKEV2_MD(ssl3_name, legacy_fn)	   legacy_fn ()
#endif

/*
 * Assign tr->cipher/tr->md to the last entry of km->supported_transforms
 * and roll the entry back if the fetch returned NULL. Keeps transform
 * selection free of entries whose crypto handle cannot be used.
 */
#define IKEV2_SET_CIPHER(km, tr, ssl3_name, legacy_fn)                                             \
  do                                                                                               \
    {                                                                                              \
      (tr)->cipher = IKEV2_CIPHER (ssl3_name, legacy_fn);                                          \
      if (PREDICT_FALSE ((tr)->cipher == NULL))                                                    \
	vec_dec_len ((km)->supported_transforms, 1);                                               \
    }                                                                                              \
  while (0)

#define IKEV2_SET_MD(km, tr, ssl3_name, legacy_fn)                                                 \
  do                                                                                               \
    {                                                                                              \
      (tr)->md = IKEV2_MD (ssl3_name, legacy_fn);                                                  \
      if (PREDICT_FALSE ((tr)->md == NULL))                                                        \
	vec_dec_len ((km)->supported_transforms, 1);                                               \
    }                                                                                              \
  while (0)

void
ikev2_crypto_init (ikev2_main_t * km)
{
  ikev2_sa_transform_t *tr;

  /* vector of supported transforms - in order of preference */

  //Encryption

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_NULL;
  tr->key_len = 0;
  tr->block_size = 0;
  tr->cipher = 0;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_CBC;
  tr->key_len = 256 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-256-CBC", EVP_aes_256_cbc);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_CTR;
  tr->key_len = 256 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-256-CTR", EVP_aes_256_ctr);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_CBC;
  tr->key_len = 192 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-192-CBC", EVP_aes_192_cbc);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_CTR;
  tr->key_len = 192 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-192-CTR", EVP_aes_192_ctr);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_CBC;
  tr->key_len = 128 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-128-CBC", EVP_aes_128_cbc);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_CTR;
  tr->key_len = 128 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-128-CTR", EVP_aes_128_ctr);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_GCM_16;
  tr->key_len = 256 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-256-GCM", EVP_aes_256_gcm);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_GCM_16;
  tr->key_len = 192 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-192-GCM", EVP_aes_192_gcm);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_AES_GCM_16;
  tr->key_len = 128 / 8;
  tr->block_size = 128 / 8;
  IKEV2_SET_CIPHER (km, tr, "AES-128-GCM", EVP_aes_128_gcm);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ENCR;
  tr->encr_type = IKEV2_TRANSFORM_ENCR_TYPE_CHACHA20_POLY1305;
  tr->key_len = 256 / 8;
  tr->block_size = 1;
  IKEV2_SET_CIPHER (km, tr, "ChaCha20-Poly1305", EVP_chacha20_poly1305);

  //PRF
  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_PRF;
  tr->prf_type = IKEV2_TRANSFORM_PRF_TYPE_PRF_HMAC_SHA2_256;
  tr->key_len = 256 / 8;
  tr->key_trunc = 256 / 8;
  IKEV2_SET_MD (km, tr, "SHA2-256", EVP_sha256);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_PRF;
  tr->prf_type = IKEV2_TRANSFORM_PRF_TYPE_PRF_HMAC_SHA2_384;
  tr->key_len = 384 / 8;
  tr->key_trunc = 384 / 8;
  IKEV2_SET_MD (km, tr, "SHA2-384", EVP_sha384);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_PRF;
  tr->prf_type = IKEV2_TRANSFORM_PRF_TYPE_PRF_HMAC_SHA2_512;
  tr->key_len = 512 / 8;
  tr->key_trunc = 512 / 8;
  IKEV2_SET_MD (km, tr, "SHA2-512", EVP_sha512);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_PRF;
  tr->prf_type = IKEV2_TRANSFORM_PRF_TYPE_PRF_HMAC_SHA1;
  tr->key_len = 160 / 8;
  tr->key_trunc = 160 / 8;
  IKEV2_SET_MD (km, tr, "SHA1", EVP_sha1);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_PRF;
  tr->prf_type = IKEV2_TRANSFORM_PRF_TYPE_PRF_AES128_CMAC;
  tr->key_len = 128 / 8;
  tr->key_trunc = 128 / 8;
  tr->md = 0;
  IKEV2_SET_CIPHER (km, tr, "AES-128-CBC", EVP_aes_128_cbc);

  //Integrity
  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA2_256_128;
  tr->key_len = 256 / 8;
  tr->key_trunc = 128 / 8;
  IKEV2_SET_MD (km, tr, "SHA2-256", EVP_sha256);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA2_384_192;
  tr->key_len = 384 / 8;
  tr->key_trunc = 192 / 8;
  IKEV2_SET_MD (km, tr, "SHA2-384", EVP_sha384);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA2_512_256;
  tr->key_len = 512 / 8;
  tr->key_trunc = 256 / 8;
  IKEV2_SET_MD (km, tr, "SHA2-512", EVP_sha512);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA1_160;
  tr->key_len = 160 / 8;
  tr->key_trunc = 160 / 8;
  IKEV2_SET_MD (km, tr, "SHA1", EVP_sha1);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA1_96;
  tr->key_len = 160 / 8;
  tr->key_trunc = 96 / 8;
  IKEV2_SET_MD (km, tr, "SHA1", EVP_sha1);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_CMAC_96;
  tr->key_len = 128 / 8;
  tr->key_trunc = 96 / 8;
  tr->md = 0;
  IKEV2_SET_CIPHER (km, tr, "AES-128-CBC", EVP_aes_128_cbc);

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_256_GMAC;
  tr->key_len = 256 / 8;
  tr->key_trunc = 128 / 8;
  tr->md = 0;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_192_GMAC;
  tr->key_len = 192 / 8;
  tr->key_trunc = 128 / 8;
  tr->md = 0;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_INTEG;
  tr->integ_type = IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_128_GMAC;
  tr->key_len = 128 / 8;
  tr->key_trunc = 128 / 8;
  tr->md = 0;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_BRAINPOOL_512;
  tr->key_len = (512 * 2) / 8;
  tr->nid = NID_brainpoolP512r1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_BRAINPOOL_384;
  tr->key_len = (384 * 2) / 8;
  tr->nid = NID_brainpoolP384r1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_BRAINPOOL_256;
  tr->key_len = (256 * 2) / 8;
  tr->nid = NID_brainpoolP256r1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_BRAINPOOL_224;
  tr->key_len = (224 * 2) / 8;
  tr->nid = NID_brainpoolP224r1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_ECP_224;
  tr->key_len = (224 * 2) / 8;
  tr->nid = NID_secp224r1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_ECP_521;
  tr->key_len = (528 * 2) / 8;
  tr->nid = NID_secp521r1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_ECP_384;
  tr->key_len = (384 * 2) / 8;
  tr->nid = NID_secp384r1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_ECP_256;
  tr->key_len = (256 * 2) / 8;
  tr->nid = NID_X9_62_prime256v1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_ECP_192;
  tr->key_len = (192 * 2) / 8;
  tr->nid = NID_X9_62_prime192v1;
  tr->dh_group = IKEV2_DH_GROUP_ECP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_CURVE448;
  tr->key_len = 56;
  tr->nid = EVP_PKEY_X448;
  tr->dh_group = IKEV2_DH_GROUP_CURVE;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_CURVE25519;
  tr->key_len = 32;
  tr->nid = EVP_PKEY_X25519;
  tr->dh_group = IKEV2_DH_GROUP_CURVE;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_2048_256;
  tr->key_len = 2048 / 8;
  tr->dh_p = (const char *) &modp_dh_2048_256_prime;
  tr->dh_g = (const char *) &modp_dh_2048_256_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_2048_224;
  tr->key_len = 2048 / 8;
  tr->dh_p = (const char *) &modp_dh_2048_224_prime;
  tr->dh_g = (const char *) &modp_dh_2048_224_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_1024_160;
  tr->key_len = 1024 / 8;
  tr->dh_p = (const char *) &modp_dh_1024_160_prime;
  tr->dh_g = (const char *) &modp_dh_1024_160_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_8192;
  tr->key_len = 8192 / 8;
  tr->dh_p = (const char *) &modp_dh_8192_prime;
  tr->dh_g = (const char *) &modp_dh_8192_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_6144;
  tr->key_len = 6144 / 8;
  tr->dh_p = (const char *) &modp_dh_6144_prime;
  tr->dh_g = (const char *) &modp_dh_6144_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_4096;
  tr->key_len = 4096 / 8;
  tr->dh_p = (const char *) &modp_dh_4096_prime;
  tr->dh_g = (const char *) &modp_dh_4096_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_3072;
  tr->key_len = 3072 / 8;
  tr->dh_p = (const char *) &modp_dh_3072_prime;
  tr->dh_g = (const char *) &modp_dh_3072_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_2048;
  tr->key_len = 2048 / 8;
  tr->dh_p = (const char *) &modp_dh_2048_prime;
  tr->dh_g = (const char *) &modp_dh_2048_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_1536;
  tr->key_len = 1536 / 8;
  tr->dh_p = (const char *) &modp_dh_1536_prime;
  tr->dh_g = (const char *) &modp_dh_1536_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_1024;
  tr->key_len = 1024 / 8;
  tr->dh_p = (const char *) &modp_dh_1024_prime;
  tr->dh_g = (const char *) &modp_dh_1024_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_DH;
  tr->dh_type = IKEV2_TRANSFORM_DH_TYPE_MODP_768;
  tr->key_len = 768 / 8;
  tr->dh_p = (const char *) &modp_dh_768_prime;
  tr->dh_g = (const char *) &modp_dh_768_generator;
  tr->dh_group = IKEV2_DH_GROUP_MODP;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ESN;
  tr->esn_type = IKEV2_TRANSFORM_ESN_TYPE_ESN;

  vec_add2 (km->supported_transforms, tr, 1);
  tr->type = IKEV2_TRANSFORM_TYPE_ESN;
  tr->esn_type = IKEV2_TRANSFORM_ESN_TYPE_NO_ESN;
}
