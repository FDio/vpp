/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2024 Cisco Systems, Inc.
 */

#include <vlib/unix/plugin.h>
#include <vnet/tcp/tcp.h>
#include <vpp/app/version.h>
#include <http/http.h>
#include <http/http_header_names.h>
#include <http/http_private.h>
#include <http/http_timer.h>
#include <http/http1/chunked.h>
#include <http/http2/http2_inlines.h>
#include <http/http2/hpack_inlines.h>
#include <http/http2/hpack.h>
#include <http/http2/frame.h>
#include <http/http3/frame.h>

#define HTTP_TEST_I(_cond, _comment, _args...)                                                     \
  ({                                                                                               \
    int _evald = (_cond);                                                                          \
    if (!(_evald))                                                                                 \
      {                                                                                            \
	vlib_cli_output (vm, "FAIL:%d: " _comment "\n", __LINE__, ##_args);                        \
      }                                                                                            \
    else                                                                                           \
      {                                                                                            \
	vlib_cli_output (vm, "PASS:%d: " _comment "\n", __LINE__, ##_args);                        \
      }                                                                                            \
    _evald;                                                                                        \
  })

#define HTTP_TEST(_cond, _comment, _args...)                                                       \
  {                                                                                                \
    if (!HTTP_TEST_I (_cond, _comment, ##_args))                                                   \
      {                                                                                            \
	return 1;                                                                                  \
      }                                                                                            \
  }

static int
http_test_parse_ip6 (vlib_main_t *vm)
{
  const struct
  {
    const char *text;
    u8 valid;
    u16 quads[8];
  } cases[] = {
    { "::", 1, {} },
    { "::1", 1, { 0, 0, 0, 0, 0, 0, 0, 1 } },
    { "1::", 1, { 1 } },
    { "2001:DB8::a:B", 1, { 0x2001, 0xdb8, 0, 0, 0, 0, 0xa, 0xb } },
    { "1:2:3:4:5:6:7:8", 1, { 1, 2, 3, 4, 5, 6, 7, 8 } },
    { "1:2:3:4:5:6:7::", 1, { 1, 2, 3, 4, 5, 6, 7 } },
    { "::ffff:192.0.2.1", 1, { 0, 0, 0, 0, 0, 0xffff, 0xc000, 0x201 } },
    { "1:2:3:4:5:6:192.0.2.1", 1, { 1, 2, 3, 4, 5, 6, 0xc000, 0x201 } },
    { "1:2:3:4:5::192.0.2.1", 1, { 1, 2, 3, 4, 5, 0, 0xc000, 0x201 } },
    { "::0.0.0.0", 1, {} },
    { "::255.255.255.255", 1, { 0, 0, 0, 0, 0, 0, 0xffff, 0xffff } },
    { "", 0, {} },
    { ":", 0, {} },
    { ":1:2:3:4:5:6:7:8", 0, {} },
    { "1:2:3:4:5:6:7:8:", 0, {} },
    { "1:2:3:4:5:6:7:8::", 0, {} },
    { "1::2:3:4:5:6:7:8", 0, {} },
    { "1:2:3:4:5:6:7", 0, {} },
    { "1:2:3:4:5:6:7:8:9", 0, {} },
    { ":::1", 0, {} },
    { ":::", 0, {} },
    { "1::2::3", 0, {} },
    { "12345::1", 0, {} },
    { "gg::1", 0, {} },
    { "fe80::1%eth0", 0, {} },
    { "::1junk", 0, {} },
    { "192.0.2.1", 0, {} },
    { "::ffff:192.0.2", 0, {} },
    { "::ffff:192.0.2.1.2", 0, {} },
    { "::ffff:192.0.2.1:", 0, {} },
    { "::ffff:256.0.2.1", 0, {} },
    { "::ffff:192.00.2.1", 0, {} },
    { "::ffff:0192.0.2.1", 0, {} },
    { "::ffff:192..2.1", 0, {} },
    { "::ffff:c0.0.2.1", 0, {} },
    { "1:2:3:4:5:6::192.0.2.1", 0, {} },
    { "1:2:3:4:5:6:7:192.0.2.1", 0, {} },
  };
  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      u8 *p = (u8 *) cases[i].text;
      u32 len = strlen (cases[i].text);
      ip6_address_t ip6;
      int rv = _http_parse_ip6 (&p, p + len, &ip6);
      HTTP_TEST ((rv == 0 && p == (u8 *) cases[i].text + len) == cases[i].valid, "IPv6 '%s' syntax",
		 cases[i].text);
      if (cases[i].valid)
	{
	  for (u32 j = 0; j < ARRAY_LEN (cases[i].quads); j++)
	    HTTP_TEST (ip6.as_u16[j] == clib_host_to_net_u16 (cases[i].quads[j]),
		       "IPv6 '%s' quad %u", cases[i].text, j);
	}

      u8 *authority = format (0, "[%s]:443", cases[i].text);
      http_target_authority_t parsed;
      u8 valid = http_target_authority_parse (authority, vec_len (authority), 1, 0, &parsed);
      HTTP_TEST (valid == cases[i].valid, "pseudo-header authority '%v' syntax", authority);
      if (valid)
	HTTP_TEST (parsed.is_ip6 && !memcmp (&parsed.ip6, &ip6, sizeof (ip6)),
		   "pseudo-header authority '%v' address", authority);

      http_uri_authority_t uri;
      rv = http_parse_authority (authority, vec_len (authority), &uri);
      HTTP_TEST ((rv == 0) == cases[i].valid, "URI authority '%v' syntax", authority);
      vec_free (authority);
    }
  return 0;
}

static int
http_test_parse_authority (vlib_main_t *vm)
{
  u8 *authority = 0, *formated = 0;
  http_uri_authority_t parsed;
  int rv;

  if (http_test_parse_ip6 (vm))
    return 1;

  /* IPv4 address */
  authority = format (0, "10.10.2.45:20");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_IP4),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_IP4);
  HTTP_TEST ((clib_net_to_host_u16 (parsed.port) == 20),
	     "port=%u should be 20", clib_net_to_host_u16 (parsed.port));
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  authority = format (0, "10.255.2.1");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_IP4),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_IP4);
  HTTP_TEST ((parsed.port == 0), "port=%u should be 0", parsed.port);
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  /* IPv6 address */
  authority = format (0, "[dead:beef::1234]:443");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_IP6),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_IP6);
  HTTP_TEST ((clib_net_to_host_u16 (parsed.port) == 443),
	     "port=%u should be 443", clib_net_to_host_u16 (parsed.port));
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  authority = format (0, "[DEAD:BEEF::1234]:443");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_IP6),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_IP6);
  HTTP_TEST ((parsed.ip.as_u8[0] == 0xDE && parsed.ip.as_u8[1] == 0xAD &&
	      parsed.ip.as_u8[2] == 0xBE && parsed.ip.as_u8[3] == 0xEF),
	     "not parsed correctly");
  vec_free (authority);

  /* registered name */
  authority = format (0, "example.com:80");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_REG_NAME),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_REG_NAME);
  HTTP_TEST ((clib_net_to_host_u16 (parsed.port) == 80),
	     "port=%u should be 80", clib_net_to_host_u16 (parsed.port));
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  authority = format (0, "3xample.com:80");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_REG_NAME),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_REG_NAME);
  HTTP_TEST ((clib_net_to_host_u16 (parsed.port) == 80),
	     "port=%u should be 80", clib_net_to_host_u16 (parsed.port));
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  /* 'invalid IPv4 address' is recognized as registered name */
  authority = format (0, "1000.10.2.45:80");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_REG_NAME),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_REG_NAME);
  HTTP_TEST ((clib_net_to_host_u16 (parsed.port) == 80),
	     "port=%u should be 80", clib_net_to_host_u16 (parsed.port));
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  authority = format (0, "10.10.20:80");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_REG_NAME),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_REG_NAME);
  HTTP_TEST ((clib_net_to_host_u16 (parsed.port) == 80),
	     "port=%u should be 80", clib_net_to_host_u16 (parsed.port));
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  authority = format (0, "10.10.10.10.2");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_REG_NAME),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_REG_NAME);
  HTTP_TEST ((parsed.port == 0), "port=%u should be 0", parsed.port);
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  authority = format (0, "1e.com");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == 0), "'%v' should be valid", authority);
  HTTP_TEST ((parsed.host_type == HTTP_URI_HOST_TYPE_REG_NAME),
	     "host_type=%d should be %d", parsed.host_type,
	     HTTP_URI_HOST_TYPE_REG_NAME);
  HTTP_TEST ((parsed.port == 0), "port=%u should be 0", parsed.port);
  formated = http_serialize_authority (&parsed);
  rv = vec_cmp (authority, formated);
  HTTP_TEST ((rv == 0), "'%v' should match '%v'", authority, formated);
  vec_free (authority);
  vec_free (formated);

  const char *connect_hosts[] = { "example_service.test", "1~!$&'()*+,;=%C3%A9.example" };
  for (u32 i = 0; i < ARRAY_LEN (connect_hosts); i++)
    {
      const char *host = connect_hosts[i];
      authority = format (0, "%s:443", host);
      rv = http_parse_authority (authority, vec_len (authority), &parsed);
      HTTP_TEST (rv == 0 && parsed.host_type == HTTP_URI_HOST_TYPE_REG_NAME &&
		   http_token_is (parsed.reg_name.base, parsed.reg_name.len, host, strlen (host)) &&
		   clib_net_to_host_u16 (parsed.port) == 443,
		 "parse URI authority '%v'", authority);
      http_target_authority_t target;
      HTTP_TEST (http_target_authority_parse (authority, vec_len (authority), 1, 0, &target),
		 "validate CONNECT authority '%v'", authority);
      rv = http_parse_connect_authority (authority, vec_len (authority), &parsed);
      HTTP_TEST (rv == 0 && parsed.host_type == HTTP_URI_HOST_TYPE_REG_NAME &&
		   parsed.reg_name.base == (char *) target.host &&
		   parsed.reg_name.len == target.host_len &&
		   clib_net_to_host_u16 (parsed.port) == target.port,
		 "parse validated CONNECT authority '%v'", authority);
      vec_free (authority);
    }

  const struct
  {
    const char *text;
    u8 valid_uri;
  } invalid_connect[] = {
    { "example%:443", 0 },	   { "example%2:443", 0 },	  { "example%G0:443", 0 },
    { "user@example.com:443", 0 }, { "example_service.test", 1 }, { "example_service.test:", 1 },
  };
  for (u32 i = 0; i < ARRAY_LEN (invalid_connect); i++)
    {
      authority = format (0, "%s", invalid_connect[i].text);
      http_target_authority_t target;
      HTTP_TEST (!http_target_authority_parse (authority, vec_len (authority), 1, 0, &target),
		 "reject CONNECT authority '%v'", authority);
      rv = http_parse_authority (authority, vec_len (authority), &parsed);
      HTTP_TEST ((rv == 0) == invalid_connect[i].valid_uri, "URI authority '%v' syntax", authority);
      vec_free (authority);
    }

  /* invalid port */
  authority = format (0, "example.com:80000000");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* An empty port is equivalent to an omitted port in a URI. */
  const char *hosts[] = { "example.com", "10.255.2.1", "[dead:beef::1234]" };
  for (u32 i = 0; i < ARRAY_LEN (hosts); i++)
    {
      authority = format (0, "%s:", hosts[i]);
      rv = http_parse_authority (authority, vec_len (authority), &parsed);
      HTTP_TEST (rv == 0 && parsed.port == 0, "'%v' should have an unspecified port", authority);
      formated = http_serialize_authority (&parsed);
      HTTP_TEST (http_token_is ((char *) formated, vec_len (formated), hosts[i], strlen (hosts[i])),
		 "'%v' should serialize as '%s'", authority, hosts[i]);
      vec_free (authority);
      vec_free (formated);
    }

  /* An empty port still requires a host. */
  authority = format (0, ":");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* invalid character in registered name */
  authority = format (0, "bad#example.com");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* invalid IPv6 address not terminated with ']' */
  authority = format (0, "[dead:beef::1234");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* empty IPv6 address */
  authority = format (0, "[]");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* invalid IPv6 address too few hex quads */
  authority = format (0, "[dead:beef]:80");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* invalid IPv6 address more than one :: */
  authority = format (0, "[dead::beef::1]:80");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* invalid IPv6 address too much hex quads */
  authority = format (0, "[d:e:a:d:b:e:e:f:1:2]:80");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* invalid character in IPv6 address */
  authority = format (0, "[xyz0::1234]:443");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* invalid IPv6 address */
  authority = format (0, "[deadbeef::1234");
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  /* registered name too long */
  vec_validate_init_empty (authority, 257, 'a');
  rv = http_parse_authority (authority, vec_len (authority), &parsed);
  HTTP_TEST ((rv == -1), "'%v' should be invalid", authority);
  vec_free (authority);

  return 0;
}

static int
http_test_parse_masque_host_port (vlib_main_t *vm)
{
  u8 *path = 0;
  http_uri_authority_t target;
  int rv;

  path = format (0, "10.10.2.45/443/");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv == 0), "'%v' should be valid", path);
  HTTP_TEST ((target.host_type == HTTP_URI_HOST_TYPE_IP4),
	     "host_type=%d should be %d", target.host_type,
	     HTTP_URI_HOST_TYPE_IP4);
  HTTP_TEST ((clib_net_to_host_u16 (target.port) == 443),
	     "port=%u should be 443", clib_net_to_host_u16 (target.port));
  HTTP_TEST ((target.ip.ip4.data[0] == 10 && target.ip.ip4.data[1] == 10 &&
	      target.ip.ip4.data[2] == 2 && target.ip.ip4.data[3] == 45),
	     "target.ip=%U should be 10.10.2.45", format_ip4_address,
	     &target.ip.ip4);
  vec_free (path);

  path = format (0, "dead%%3Abeef%%3A%%3A1234/80/");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv == 0), "'%v' should be valid", path);
  HTTP_TEST ((target.host_type == HTTP_URI_HOST_TYPE_IP6),
	     "host_type=%d should be %d", target.host_type,
	     HTTP_URI_HOST_TYPE_IP6);
  HTTP_TEST ((clib_net_to_host_u16 (target.port) == 80),
	     "port=%u should be 80", clib_net_to_host_u16 (target.port));
  HTTP_TEST ((clib_net_to_host_u16 (target.ip.ip6.as_u16[0]) == 0xdead &&
	      clib_net_to_host_u16 (target.ip.ip6.as_u16[1]) == 0xbeef &&
	      target.ip.ip6.as_u16[2] == 0 && target.ip.ip6.as_u16[3] == 0 &&
	      target.ip.ip6.as_u16[4] == 0 && target.ip.ip6.as_u16[5] == 0 &&
	      target.ip.ip6.as_u16[6] == 0 &&
	      clib_net_to_host_u16 (target.ip.ip6.as_u16[7]) == 0x1234),
	     "target.ip=%U should be dead:beef::1234", format_ip6_address,
	     &target.ip.ip6);
  vec_free (path);

  path = format (0, "example.com/443/");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv == 0), "'%v' should be valid", path);
  vec_free (path);

  /* A port in the registered-name segment is invalid. */
  path = format (0, "example.com%%3A443/443/");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv != 0), "'%v' should be invalid", path);
  vec_free (path);

  path = format (0, "10.10.2.45/443443/");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv != 0), "'%v' should be invalid", path);
  vec_free (path);

  path = format (0, "/443/");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv != 0), "'%v' should be invalid", path);
  vec_free (path);

  path = format (0, "10.10.2.45/");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv != 0), "'%v' should be invalid", path);
  vec_free (path);

  path = format (0, "10.10.2.45");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv != 0), "'%v' should be invalid", path);
  vec_free (path);

  path = format (0, "10.10.2.45/443");
  rv = http_parse_masque_host_port (path, vec_len (path), &target);
  HTTP_TEST ((rv != 0), "'%v' should be invalid", path);
  vec_free (path);

  return 0;
}

static int
http_test_udp_payload_datagram (vlib_main_t *vm)
{
  int rv;
  u8 payload_offset;
  u64 payload_len;

  /* Type = 0x00, Len = 15293,  Context ID = 0x00 */
  u8 valid_input[] = { 0x00, 0x7B, 0xBD, 0x00, 0x12, 0x34, 0x56 };
  rv = http_decap_udp_payload_datagram (valid_input, sizeof (valid_input), &payload_offset,
					&payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_NO_ERROR), "'%U' should be valid", format_hex_bytes, valid_input,
	     (int) sizeof (valid_input));
  HTTP_TEST ((payload_len == 15292), "payload_len=%llu should be 15292",
	     payload_len);
  HTTP_TEST ((payload_offset == 4), "payload_offset=%u should be 4",
	     payload_offset);

  /* Context ID zero encoded in 2, 4 and 8 bytes. */
  u8 wide_context_id[][11] = {
    { 0x00, 0x03, 0x40, 0x00, 0x12 },
    { 0x00, 0x05, 0x80, 0x00, 0x00, 0x00, 0x12 },
    { 0x00, 0x09, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12 },
  };
  for (int i = 0; i < ARRAY_LEN (wide_context_id); i++)
    {
      u8 *capsule = wide_context_id[i];
      int capsule_len = capsule[1] + 2;

      rv = http_decap_udp_payload_datagram (capsule, capsule_len, &payload_offset, &payload_len, 0);
      HTTP_TEST (
	(rv == HTTP_CAPSULE_NO_ERROR && payload_offset == capsule_len - 1 && payload_len == 1),
	"'%U' should contain a one-byte UDP payload, offset=%u length=%llu", format_hex_bytes,
	capsule, capsule_len, payload_offset, payload_len);

      rv = http_decap_udp_payload_datagram (capsule, capsule_len - 2, &payload_offset, &payload_len,
					    0);
      HTTP_TEST ((rv == HTTP_CAPSULE_INCOMPLETE), "'%U' has an incomplete context ID",
		 format_hex_bytes, capsule, capsule_len - 2);
    }

  /* The first capsule's Context ID extends past its declared length. */
  u8 short_capsule[] = { 0x00, 0x01, 0x40, 0x00, 0x02, 0x00, 0x12 };
  rv = http_decap_udp_payload_datagram (short_capsule, sizeof (short_capsule), &payload_offset,
					&payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_SKIP && payload_len == 3), "'%U' should skip the first capsule",
	     format_hex_bytes, short_capsule, (int) sizeof (short_capsule));

  u8 empty_capsule[] = { 0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x12 };
  rv = http_decap_udp_payload_datagram (empty_capsule, sizeof (empty_capsule), &payload_offset,
					&payload_len, 0);
  HTTP_TEST (rv == HTTP_CAPSULE_SKIP && payload_len == 3,
	     "skip exactly the capsule with an empty UDP payload");

  u8 *next_capsule = empty_capsule + payload_len;
  rv = http_decap_udp_payload_datagram (next_capsule, sizeof (empty_capsule) - payload_len,
					&payload_offset, &payload_len, 0);
  HTTP_TEST (rv == HTTP_CAPSULE_NO_ERROR && payload_len == 1 &&
	       next_capsule[payload_offset] == 0x12,
	     "decapsulate the datagram after the empty UDP payload");

  /* Type = 0x00, Len = incomplete */
  u8 invalid_input[] = { 0x00, 0x7B };
  rv = http_decap_udp_payload_datagram (invalid_input, sizeof (invalid_input), &payload_offset,
					&payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_INCOMPLETE), "'%U' should be invalid (length incomplete)",
	     format_hex_bytes, invalid_input, (int) sizeof (invalid_input));

  /* Type = 0x00, Len = missing */
  u8 invalid_input2[] = { 0x00 };
  rv = http_decap_udp_payload_datagram (invalid_input2, sizeof (invalid_input2), &payload_offset,
					&payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_INCOMPLETE), "'%U' should be invalid (length missing)",
	     format_hex_bytes, invalid_input2, (int) sizeof (invalid_input2));

  /* Type = 0x00, Len = 15293,  Context ID = missing */
  u8 invalid_input3[] = { 0x00, 0x7B, 0xBD };
  rv = http_decap_udp_payload_datagram (invalid_input3, sizeof (invalid_input3), &payload_offset,
					&payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_INCOMPLETE), "'%U' should be invalid (context id missing)",
	     format_hex_bytes, invalid_input3, (int) sizeof (invalid_input3));

  /* masque-draft-03: Type = 0x00, Len = 15293 */
  u8 draft03_input[] = { 0x00, 0x7B, 0xBD };
  rv = http_decap_udp_payload_datagram (draft03_input, sizeof (draft03_input), &payload_offset,
					&payload_len, 1);
  HTTP_TEST ((rv == HTTP_CAPSULE_NO_ERROR),
	     "'%U' should be valid (no context id in masque-draft03)", format_hex_bytes,
	     draft03_input, (int) sizeof (draft03_input));

  /* Type = 0x00, Len = 494878333,  Context ID = 0x00 */
  u8 long_payload_input[] = { 0x00, 0x9D, 0x7F, 0x3E, 0x7D, 0x00, 0x12 };
  rv = http_decap_udp_payload_datagram (long_payload_input, sizeof (long_payload_input),
					&payload_offset, &payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_INVALID),
	     "'%U' should be invalid (payload exceeded maximum value)", format_hex_bytes,
	     long_payload_input, (int) sizeof (long_payload_input));

  /* Type = 0x01, Len = 37,  Context ID = 0x00 */
  u8 unknown_type_input[] = { 0x01, 0x25, 0x00, 0x12, 0x34, 0x56, 0x78 };
  rv = http_decap_udp_payload_datagram (unknown_type_input, sizeof (unknown_type_input),
					&payload_offset, &payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_SKIP), "'%U' should be skipped (unknown capsule type)",
	     format_hex_bytes, unknown_type_input, (int) sizeof (unknown_type_input));
  HTTP_TEST ((payload_len == 39), "payload_len=%llu should be 39",
	     payload_len);

  /* Type = 0x00, Len = 37,  Context ID = 0x01 */
  u8 nonzero_context_id[] = { 0x00, 0x25, 0x01, 0x12, 0x34, 0x56, 0x78 };
  rv = http_decap_udp_payload_datagram (nonzero_context_id, sizeof (nonzero_context_id),
					&payload_offset, &payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_SKIP), "'%U' should be skipped (context id is not zero)",
	     format_hex_bytes, nonzero_context_id, (int) sizeof (nonzero_context_id));
  HTTP_TEST ((payload_len == 39), "payload_len=%llu should be 39",
	     payload_len);

  u8 *buffer = 0, *ret;
  vec_validate_init_empty (buffer, HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD + 2, 0xFF);
  ret = http_encap_udp_payload_datagram (buffer, 15292, 0);
  payload_offset = ret - buffer;
  HTTP_TEST ((payload_offset == 4), "payload_offset=%u should be 4", payload_offset);
  HTTP_TEST ((buffer[0] == HTTP_CAPSULE_TYPE_DATAGRAM), "capsule_type=%u should be %u", buffer[0],
	     HTTP_CAPSULE_TYPE_DATAGRAM);
  HTTP_TEST ((buffer[1] == 0x7B && buffer[2] == 0xBD), "capsule_len=0x%x%x should be 0x7bbd",
	     buffer[1], buffer[2]);
  HTTP_TEST ((buffer[3] == 0), "context_id=%u should be 0", buffer[3]);
  vec_free (buffer);

  vec_validate_init_empty (buffer, HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD + 2, 0xFF);
  ret = http_encap_udp_payload_datagram (buffer, 15292, 1);
  payload_offset = ret - buffer;
  HTTP_TEST ((payload_offset == 3), "payload_offset=%u should be 3", payload_offset);
  HTTP_TEST ((buffer[0] == HTTP_CAPSULE_TYPE_DATAGRAM),
	     "capsule_type=%u should be %u", buffer[0],
	     HTTP_CAPSULE_TYPE_DATAGRAM);
  HTTP_TEST ((buffer[1] == 0x7B && buffer[2] == 0xBC), "capsule_len=0x%x%x should be 0x7bbc",
	     buffer[1], buffer[2]);
  HTTP_TEST ((buffer[3] == 0xFF), "context_id should not be set");
  vec_free (buffer);

  /* Largest payload needs a 4 byte length, so the capsule header takes the whole overhead */
  vec_validate_init_empty (buffer, HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD + 2, 0xFF);
  ret = http_encap_udp_payload_datagram (buffer, HTTP_UDP_PAYLOAD_MAX_LEN, 0);
  payload_offset = ret - buffer;
  HTTP_TEST ((payload_offset == 6), "payload_offset=%u should be 6", payload_offset);
  HTTP_TEST ((payload_offset <= HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD),
	     "capsule header %u should fit in the overhead %u", payload_offset,
	     HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD);
  rv = http_decap_udp_payload_datagram (buffer, payload_offset, &payload_offset, &payload_len, 0);
  HTTP_TEST ((rv == HTTP_CAPSULE_NO_ERROR && payload_len == HTTP_UDP_PAYLOAD_MAX_LEN),
	     "max payload capsule should decap, payload_len=%llu", payload_len);
  vec_free (buffer);

  return 0;
}

static int
http_test_capsule_rx (vlib_main_t *vm)
{
  /* Eight-byte type, length and Context ID, followed by one UDP byte. */
  u8 capsule[] = { [0] = 0xc0, [8] = 0xc0, [15] = 9, [16] = 0xc0, [24] = 0x12 };
  u8 *end = capsule + sizeof (capsule);
  for (u32 split = 0; split < sizeof (capsule) - 1; split++)
    {
      http_capsule_rx_ctx_t rx = {};
      u8 *p = capsule;
      http_capsule_error_t rv = http_capsule_parse_header (&rx, &p, capsule + split, 0);
      HTTP_TEST (rv == HTTP_CAPSULE_INCOMPLETE && p == capsule + split,
		 "capsule header incomplete at byte %u", split);

      rv = http_capsule_parse_header (&rx, &p, end, 0);
      HTTP_TEST (rv == HTTP_CAPSULE_NO_ERROR && rx.state == HTTP_CAPSULE_RX_PAYLOAD &&
		   rx.varint_len == 0 && p == end - 1 && rx.value_left == 1,
		 "capsule payload after a header split at byte %u", split);
    }

  http_capsule_rx_ctx_t rx = {};
  u8 *p = capsule;
  for (u8 *frame_end = capsule + 1; frame_end < end - 1; frame_end++)
    {
      http_capsule_error_t rv = http_capsule_parse_header (&rx, &p, frame_end, 0);
      HTTP_TEST (rv == HTTP_CAPSULE_INCOMPLETE && p == frame_end,
		 "capsule header accepts a one-byte frame at offset %u",
		 (u32) (frame_end - capsule - 1));
    }
  http_capsule_error_t rv = http_capsule_parse_header (&rx, &p, end - 1, 0);
  HTTP_TEST (rv == HTTP_CAPSULE_NO_ERROR && p == end - 1 && rx.value_left == 1,
	     "capsule header completes before the payload frame");

  /* The second Context ID byte must come from within the first capsule. */
  u8 short_capsule[] = { 0x00, 0x01, 0x40, 0x00, 0x02, 0x00, 0x12 };
  rx = (http_capsule_rx_ctx_t) {};
  p = short_capsule;
  rv = http_capsule_parse_header (&rx, &p, short_capsule + sizeof (short_capsule), 0);
  HTTP_TEST (rv == HTTP_CAPSULE_SKIP && rx.state == HTTP_CAPSULE_RX_SKIP && rx.varint_len == 0 &&
	       p == short_capsule + 3 && rx.value_left == 0,
	     "capsule with a short Context ID leaves the next capsule available");

  /* Split the two-byte Context ID of an empty datagram across frames. */
  u8 empty_capsule[] = { 0x00, 0x02, 0x40, 0x00, 0x00, 0x02, 0x00, 0x12 };
  end = empty_capsule + sizeof (empty_capsule);
  rx = (http_capsule_rx_ctx_t) {};
  p = empty_capsule;
  rv = http_capsule_parse_header (&rx, &p, empty_capsule + 3, 0);
  HTTP_TEST (rv == HTTP_CAPSULE_INCOMPLETE && p == empty_capsule + 3,
	     "empty datagram has a partial Context ID");
  rv = http_capsule_parse_header (&rx, &p, end, 0);
  HTTP_TEST (rv == HTTP_CAPSULE_SKIP && rx.state == HTTP_CAPSULE_RX_SKIP && rx.value_left == 0 &&
	       p == empty_capsule + 4,
	     "skip the empty datagram after the Context ID completes");

  rx.state = HTTP_CAPSULE_RX_TYPE;
  rv = http_capsule_parse_header (&rx, &p, end, 0);
  HTTP_TEST (rv == HTTP_CAPSULE_NO_ERROR && rx.value_left == 1 && p == end - 1 && *p == 0x12,
	     "parse the datagram after the empty UDP payload");

  u8 draft03[] = { 0x00, 0x01, 0xc0 };
  rx = (http_capsule_rx_ctx_t) {};
  p = draft03;
  rv = http_capsule_parse_header (&rx, &p, draft03 + sizeof (draft03), 1);
  HTTP_TEST (rv == HTTP_CAPSULE_NO_ERROR && p == draft03 + 2 && rx.value_left == 1,
	     "draft-03 capsule payload starts after the capsule length");

  return 0;
}

static bool
http_test_h2_reset_has_code (const http2_frame_header_t *fh, const u8 *frame, http2_error_t code)
{
  return fh->type == HTTP2_FRAME_TYPE_RST_STREAM && fh->length == HTTP2_RST_STREAM_LENGTH &&
	 clib_net_to_host_u32 (clib_mem_unaligned (frame + HTTP2_FRAME_HEADER_SIZE, u32)) == code;
}

static int
http_test_h2_closed_tunnel_tx (vlib_main_t *vm, http_ctx_t *hc, http_ctx_t *req, session_t *ts,
			       application_t *http_app, session_update_time_fn run_scheduler,
			       typeof (http2_frame_write_data_header) *write_data_header,
			       typeof (http2_frame_header_read) *read_frame_header)
{
  u8 settings[HTTP2_FRAME_HEADER_SIZE + sizeof (http2_settings_entry_t)] = {
    [2] = sizeof (http2_settings_entry_t),
    [3] = HTTP2_FRAME_TYPE_SETTINGS,
    [HTTP2_FRAME_HEADER_SIZE + 1] = HTTP2_SETTINGS_INITIAL_WINDOW_SIZE,
  };
  u32 initial_window = hc->peer_settings.initial_window_size;
  i32 stream_window = req->peer_stream_window;
  const transport_proto_vft_t *vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  int result = 1;

  hc->peer_settings.initial_window_size = req->peer_stream_window = 1;
  for (u32 window = 0; window <= 1; window++)
    {
      clib_mem_unaligned (settings + HTTP2_FRAME_HEADER_SIZE + sizeof (u16), u32) =
	clib_host_to_net_u32 (window);
      if (!HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, sizeof (settings), settings) ==
			  sizeof (settings),
			"receive SETTINGS_INITIAL_WINDOW_SIZE %u after tunnel FIN", window))
	goto done;
      http_app->cb_fns.builtin_app_rx_callback (ts);
      if (!HTTP_TEST_I (
	    req->peer_stream_window == window && !clib_llist_elt_is_linked (req, stream_sched_list),
	    "SETTINGS_INITIAL_WINDOW_SIZE %u leaves the tunnel off the DATA queue", window))
	goto done;
    }
  if (!HTTP_TEST_I (!(req->req_flags & HTTP_REQ_F_NEED_WINDOW_UPDATE),
		    "a locally closed tunnel never waits for DATA credit"))
    goto done;

  transport_send_params_t sp = { .max_burst_size = 1 };
  const u8 late_byte = 'x';
  if (!HTTP_TEST_I (svm_fifo_enqueue (as->tx_fifo, sizeof (late_byte), &late_byte) ==
		      sizeof (late_byte),
		    "queue a late app TX event after tunnel FIN"))
    goto done;
  vft->custom_tx (as, &sp);
  vft->half_close (req->hr_req_handle, vm->thread_index, 0);
  if (!HTTP_TEST_I (!clib_llist_elt_is_linked (req, stream_sched_list) &&
		      svm_fifo_is_empty (as->tx_fifo),
		    "late app TX and repeated shutdown leave the tunnel off the DATA queue"))
    goto done;

  run_scheduler (vlib_time_now (vm), vm->thread_index);
  for (u32 i = 0; i < 2; i++)
    {
      http2_frame_header_t fh;
      if (!HTTP_TEST_I (svm_fifo_dequeue (ts->tx_fifo, HTTP2_FRAME_HEADER_SIZE, settings) ==
			  HTTP2_FRAME_HEADER_SIZE,
			"acknowledge SETTINGS after tunnel FIN"))
	goto done;
      read_frame_header (settings, &fh);
      if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_SETTINGS && fh.flags == HTTP2_FRAME_FLAG_ACK &&
			  !fh.length && !fh.stream_id,
			"send SETTINGS ACK without tunnel DATA"))
	goto done;
    }
  if (!HTTP_TEST_I (svm_fifo_is_empty (ts->tx_fifo), "send no second tunnel FIN"))
    goto done;

  /* Finish the capsule that was partially received before acceptance. */
  write_data_header (1, req->stream_id, 0, settings);
  settings[HTTP2_FRAME_HEADER_SIZE] = 'd';
  if (!HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, HTTP2_FRAME_HEADER_SIZE + 1, settings) ==
		      HTTP2_FRAME_HEADER_SIZE + 1,
		    "receive the remaining capsule byte after local FIN"))
    goto done;
  http_app->cb_fns.builtin_app_rx_callback (ts);
  app_session_transport_t transport;
  u8 datagram[2];
  if (!HTTP_TEST_I (app_recv_dgram_raw (as->rx_fifo, datagram, sizeof (datagram), &transport, 0,
					0) == sizeof (datagram) &&
		      !memcmp (datagram, "cd", sizeof (datagram)) &&
		      req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED,
		    "the tunnel receive side still delivers datagrams"))
    goto done;

  /* The fixture owns session cleanup when the app abandons the receive side. */
  as->session_state = SESSION_STATE_TRANSPORT_DELETED;
  hc->req_num++;
  vft->close (req->hr_req_handle, vm->thread_index);
  if (!HTTP_TEST_I (!clib_llist_elt_is_linked (req, stream_sched_list) &&
		      !hash_get (hc->req_by_stream_id, req->stream_id),
		    "full disconnect retires the tunnel without scheduling DATA"))
    goto done;
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  http2_frame_header_t fh;
  if (!HTTP_TEST_I (svm_fifo_dequeue (ts->tx_fifo, HTTP2_RST_STREAM_FRAME_SIZE, settings) ==
		      HTTP2_RST_STREAM_FRAME_SIZE,
		    "full disconnect sends a reset after the local FIN"))
    goto done;
  read_frame_header (settings, &fh);
  if (!HTTP_TEST_I (http_test_h2_reset_has_code (&fh, settings, HTTP2_ERROR_NO_ERROR) &&
		      fh.stream_id == req->stream_id && svm_fifo_is_empty (ts->tx_fifo),
		    "send RST_STREAM(NO_ERROR) without a second tunnel FIN"))
    goto done;
  hash_set (hc->req_by_stream_id, req->stream_id,
	    ((http_req_handle_t) req->hr_req_handle).req_index);
  result = 0;

done:
  hc->peer_settings.initial_window_size = initial_window;
  req->peer_stream_window = stream_window;
  return result;
}

static int
http_test_h2_resume_capsule_tx (vlib_main_t *vm, session_t *as)
{
  session_worker_t *swrk = &session_main.wrk[vm->thread_index];
  session_evt_elt_t *head = clib_llist_elt (swrk->event_elts, swrk->new_head), *elt;
  transport_send_params_t sp = { .max_burst_size = 1 };
  u32 events = 0;

  /* Consume the application TX event queued when the response headers finish. */
  clib_llist_foreach_safe (swrk->event_elts, evt_list, head, elt, ({
			     if (elt->evt.event_type == SESSION_IO_EVT_TX &&
				 elt->evt.session_index == as->session_index)
			       {
				 events++;
				 clib_llist_remove (swrk->event_elts, evt_list, elt);
				 clib_llist_put (swrk->event_elts, elt);
			       }
			   }));
  HTTP_TEST (events == 1, "response headers resume queued UDP tunnel TX");
  tp_vfts[TRANSPORT_PROTO_HTTP].custom_tx (as, &sp);
  return 0;
}

static int
http_test_h2_pending_capsules (vlib_main_t *vm, http_ctx_t *hc, http_ctx_t *req, session_t *ts,
			       http_worker_t *wrk, application_t *http_app,
			       session_update_time_fn run_scheduler,
			       typeof (http2_frame_write_data_header) *write_data_header,
			       typeof (http2_frame_header_read) *read_frame_header)
{
  static const u8 rfc[] = { 0, 2, 0, 'a', 0, 2, 0, 'b', 0, 4, 0, 'x', 'y', 'z', 0, 3, 0, 'c' };
  static const u8 draft03[] = { 0, 1, 'a', 0, 1, 'b', 0, 3, 'x', 'y', 'z', 0, 2, 'c' };
  static const u8 partial_type[] = { 0, 2, 0, 'a', 0x40 };
  static const struct
  {
    const char *name;
    const u8 *wire;
    u32 wire_len;
    http_req_state_t next_state;
    http_status_code_t status;
    enum
    {
      OPEN,
      CLEAN_FIN,
      RESET_QUEUED_FIN,
      TRUNCATED_FIN,
      TRUNCATED_EMPTY_FIN,
      TRUNCATED_DURING_HEADERS,
      SHUTDOWN_DURING_HEADERS,
    } ending;
    bool reply_datagrams;
    bool access_log;
  } cases[] = {
    { "RFC", rfc, sizeof (rfc), HTTP_REQ_STATE_UDP_TUNNEL, HTTP_STATUS_OK, OPEN },
    { "203 acceptance", rfc, sizeof (rfc), HTTP_REQ_STATE_UDP_TUNNEL,
      HTTP_STATUS_NON_UTHORITATIVE_INFORMATION, OPEN },
    { "draft-03", draft03, sizeof (draft03), HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03, HTTP_STATUS_OK,
      OPEN },
    /* End at the boundary before the four bytes of the partial capsule. */
    { "early END_STREAM", rfc, sizeof (rfc) - 4, HTTP_REQ_STATE_UDP_TUNNEL, HTTP_STATUS_OK,
      CLEAN_FIN },
    { "reset after queuing END_STREAM", rfc, sizeof (rfc) - 4, HTTP_REQ_STATE_UDP_TUNNEL,
      HTTP_STATUS_OK, RESET_QUEUED_FIN },
    { "logged END_STREAM blocked by a full FIFO", rfc, sizeof (rfc) - 4, HTTP_REQ_STATE_UDP_TUNNEL,
      HTTP_STATUS_OK, CLEAN_FIN, .access_log = true },
    { "logged END_STREAM canceled by reset", rfc, sizeof (rfc) - 4, HTTP_REQ_STATE_UDP_TUNNEL,
      HTTP_STATUS_OK, RESET_QUEUED_FIN, .access_log = true },
    { "rejection", rfc, sizeof (rfc), HTTP_REQ_STATE_UDP_TUNNEL, HTTP_STATUS_FORBIDDEN, OPEN },
    { "truncated payload", rfc, sizeof (rfc), HTTP_REQ_STATE_UDP_TUNNEL, HTTP_STATUS_OK,
      TRUNCATED_FIN },
    { "truncated type before empty END_STREAM", partial_type, sizeof (partial_type),
      HTTP_REQ_STATE_UDP_TUNNEL, HTTP_STATUS_OK, TRUNCATED_EMPTY_FIN },
    { "truncated capsule during response headers", rfc, sizeof (rfc), HTTP_REQ_STATE_UDP_TUNNEL,
      HTTP_STATUS_OK, TRUNCATED_DURING_HEADERS },
    { "app shutdown during response headers", rfc, sizeof (rfc), HTTP_REQ_STATE_UDP_TUNNEL,
      HTTP_STATUS_OK, SHUTDOWN_DURING_HEADERS },
    { "shutdown with pending UDP replies", rfc, sizeof (rfc), HTTP_REQ_STATE_UDP_TUNNEL,
      HTTP_STATUS_OK, SHUTDOWN_DURING_HEADERS, true },
    { "shutdown with pending draft-03 UDP replies and an empty datagram", draft03, sizeof (draft03),
      HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03, HTTP_STATUS_OK, SHUTDOWN_DURING_HEADERS, true },
  };
  const transport_proto_vft_t *vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  const http_req_handle_t req_handle = { .as_u32 = req->hr_req_handle };
  session_t *as = session_get (req->c_s_index, req->c_thread_index);
  svm_fifo_t *app_rx = as->rx_fifo;
  u32 fifo_size = svm_fifo_size (app_rx);
  u32 staged_len = 2 * (sizeof (session_dgram_hdr_t) + 1);
  http_conn_flags_t saved_flags = hc->flags;
  http_listener_metadata_t listener_metadata = {};
  http_listener_metadata_t *saved_metadata = hc->hc_listener_metadata;
  session_state_t saved_state = as->session_state;
  u32 max_frame_size = hc->peer_settings.max_frame_size;
  u32 peer_window = hc->peer_window;
  u64 access_log_connection_id = hc->access_log_connection_id;
  int result = 1;

  hc->flags |= HTTP_CONN_F_IS_SERVER | HTTP_CONN_F_UDP_TUNNEL_DGRAM;
  hc->hc_listener_metadata = &listener_metadata;
  /* Fit two one-byte records and one two-byte record. The three-byte record
   * must be skipped while the first two records still have a hidden tail. */
  svm_fifo_set_size (app_rx, staged_len + sizeof (session_dgram_hdr_t) + 2);
  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      const typeof (cases[0]) *test = &cases[i];
      bool accepted = test->status != HTTP_STATUS_FORBIDDEN;
      bool shutdown_during_headers = test->ending == SHUTDOWN_DURING_HEADERS;
      bool truncate_during_headers = test->ending == TRUNCATED_DURING_HEADERS;
      bool reset_queued_fin = test->ending == RESET_QUEUED_FIN;
      bool clean_fin = test->ending == CLEAN_FIN || reset_queued_fin;
      bool block_headers = clean_fin || truncate_during_headers || shutdown_during_headers;
      bool empty_fin = test->ending == TRUNCATED_EMPTY_FIN;
      bool truncated = test->ending == TRUNCATED_FIN || empty_fin;
      bool is_draft03 = test->next_state == HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03;
      u32 capsule_len = is_draft03 ? 3 : 4;
      u8 frame[HTTP2_FRAME_HEADER_SIZE + sizeof (rfc)];
      u32 frame_len = HTTP2_FRAME_HEADER_SIZE + test->wire_len;
      req->req_state = HTTP_REQ_STATE_WAIT_APP_REPLY;
      req->app_reply_next_state = test->next_state;
      req->req_flags = HTTP_REQ_F_IS_TUNNEL;
      req->stream_state = HTTP2_STREAM_STATE_OPEN;
      req->our_stream_window = test->wire_len;
      req->tunnel_rx_staged_len = 0;
      req->capsule_rx = (http_capsule_rx_ctx_t) {};
      /* The fixture owns cleanup and uses ACCEPTING to observe clean EOF. */
      as->session_state = truncated ? SESSION_STATE_TRANSPORT_DELETED : SESSION_STATE_ACCEPTING;
      if (truncated)
	hc->req_num++;

      write_data_header (
	test->wire_len, req->stream_id,
	clean_fin || test->ending == TRUNCATED_FIN ? HTTP2_FRAME_FLAG_END_STREAM : 0, frame);
      clib_memcpy_fast (frame + HTTP2_FRAME_HEADER_SIZE, test->wire, test->wire_len);
      if (!HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, frame_len, frame) == frame_len,
			"%s: receive early capsules", test->name))
	goto done;
      if (empty_fin)
	{
	  write_data_header (0, req->stream_id, HTTP2_FRAME_FLAG_END_STREAM, frame);
	  if (!HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, HTTP2_FRAME_HEADER_SIZE, frame) ==
			      HTTP2_FRAME_HEADER_SIZE,
			    "%s: receive empty END_STREAM", test->name))
	    goto done;
	}
      http_app->cb_fns.builtin_app_rx_callback (ts);
      if (truncated)
	{
	  http2_frame_header_t fh;
	  run_scheduler (vlib_time_now (vm), vm->thread_index);
	  if (!HTTP_TEST_I (svm_fifo_dequeue (ts->tx_fifo, HTTP2_RST_STREAM_FRAME_SIZE, frame) ==
			      HTTP2_RST_STREAM_FRAME_SIZE,
			    "%s: send RST_STREAM for an incomplete capsule", test->name))
	    goto done;
	  read_frame_header (frame, &fh);
	  if (!HTTP_TEST_I (
		http_test_h2_reset_has_code (&fh, frame, HTTP2_ERROR_PROTOCOL_ERROR) &&
		  fh.stream_id == req->stream_id &&
		  req->stream_state == HTTP2_STREAM_STATE_CLOSED &&
		  !hash_get (hc->req_by_stream_id, req->stream_id) &&
		  hc->state == HTTP_CONN_STATE_ESTABLISHED && svm_fifo_is_empty (app_rx),
		"%s: reset only the stream and keep staged datagrams unpublished", test->name))
	    goto done;
	  hash_set (hc->req_by_stream_id, req->stream_id, req_handle.req_index);
	  continue;
	}
      vft->app_rx_evt (&req->connection);
      run_scheduler (vlib_time_now (vm), vm->thread_index);
      if (!HTTP_TEST_I (hc->state == HTTP_CONN_STATE_ESTABLISHED &&
			  svm_fifo_is_empty (ts->rx_fifo) && svm_fifo_is_empty (ts->tx_fifo) &&
			  svm_fifo_is_empty (app_rx) && !req->our_stream_window &&
			  req->tunnel_rx_staged_len == staged_len &&
			  (clean_fin ? req->capsule_rx.state == HTTP_CAPSULE_RX_TYPE &&
					 !req->capsule_rx.varint_len :
				       req->capsule_rx.state == HTTP_CAPSULE_RX_PAYLOAD &&
					 req->capsule_rx.value_left == 1) &&
			  as->session_state == SESSION_STATE_ACCEPTING,
			"%s: hold early capsule data without credit or close", test->name))
	goto done;

      http_msg_t msg = { .type = HTTP_MSG_REPLY,
			 .code = test->status,
			 .data.type = accepted ? HTTP_MSG_DATA_INLINE : HTTP_MSG_DATA_STREAMING };
      if (!HTTP_TEST_I (svm_fifo_enqueue (as->tx_fifo, sizeof (msg), (u8 *) &msg) == sizeof (msg),
			"%s: enqueue CONNECT reply", test->name))
	goto done;
      transport_send_params_t sp = { .max_burst_size = 1 };
      if (block_headers)
	{
	  u32 fill = svm_fifo_size (ts->tx_fifo);
	  if (!HTTP_TEST_I (!svm_fifo_provision_chunks (ts->tx_fifo, 0, 0, fill),
			    "provision a full transport TX FIFO"))
	    goto done;
	  svm_fifo_enqueue_nocopy (ts->tx_fifo, fill);
	}
      vft->custom_tx (as, &sp);
      run_scheduler (vlib_time_now (vm), vm->thread_index);
      if (block_headers)
	{
	  if (!HTTP_TEST_I ((hc->flags & HTTP_CONN_F_TS_DESCHED) &&
			      svm_fifo_max_dequeue_cons (as->tx_fifo) == sizeof (msg) &&
			      as->session_state == SESSION_STATE_ACCEPTING,
			    "defer peer EOF while the response is blocked in app TX"))
	    goto done;

	  /* Leave just enough space to resume and emit one fragment. */
	  u32 space = HTTP_FIFO_THRESH;
	  if (!clean_fin)
	    space += HTTP2_WINDOW_UPDATE_FRAME_SIZE;
	  svm_fifo_dequeue_drop (ts->tx_fifo, space);
	  http_app->cb_fns.builtin_app_tx_callback (ts);
	  /* Force a CONTINUATION so the first HEADERS frame cannot release EOF. */
	  hc->peer_settings.max_frame_size = 1;
	  run_scheduler (vlib_time_now (vm), vm->thread_index);
	  if (!HTTP_TEST_I (hc->unsent_headers && svm_fifo_is_empty (as->tx_fifo) &&
			      as->session_state == SESSION_STATE_ACCEPTING,
			    "defer peer EOF until the final response header fragment"))
	    goto done;
	  svm_fifo_dequeue_drop_all (ts->tx_fifo);
	  if (shutdown_during_headers || truncate_during_headers)
	    {
	      if (shutdown_during_headers)
		{
		  if (test->reply_datagrams)
		    {
		      app_session_transport_t transport;
		      u8 byte;
		      for (u32 j = 0; j < 2; j++)
			if (!HTTP_TEST_I (app_recv_dgram_raw (app_rx, &byte, sizeof (byte),
							      &transport, 0, 0) == 1 &&
					    app_send_dgram_raw (as->tx_fifo, &transport, 0, &byte,
								sizeof (byte), SESSION_IO_EVT_TX,
								0 /* do_evt */, 0) == 1,
					  "%s: reply to a staged datagram before END_HEADERS",
					  test->name))
			  goto done;
		      if (is_draft03 && !HTTP_TEST_I (app_send_dgram_raw (
							as->tx_fifo, &transport, 0, &byte, 0,
							SESSION_IO_EVT_TX, 0 /* do_evt */, 0) == 0,
						      "queue an empty datagram after the replies"))
			goto done;
		      /* The replies exhaust connection credit before END_STREAM is sent. */
		      hc->peer_window = 2 * capsule_len;
		      req->peer_stream_window = hc->peer_settings.initial_window_size;
		    }
		  else
		    {
		      svm_fifo_dequeue_drop_all (app_rx);
		      hc->peer_window = 0;
		    }
		  req->dispatch_data_cb = 0;
		  vft->half_close (req->hr_req_handle, vm->thread_index, 0);
		}
	      else
		{
		  /* The fixture owns cleanup when the reset retires this stream. */
		  as->session_state = SESSION_STATE_TRANSPORT_DELETED;
		  hc->req_num++;
		  write_data_header (0, req->stream_id, HTTP2_FRAME_FLAG_END_STREAM, frame);
		  if (!HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, HTTP2_FRAME_HEADER_SIZE,
						      frame) == HTTP2_FRAME_HEADER_SIZE,
				    "enqueue END_STREAM during the response header block"))
		    goto done;
		  http_app->cb_fns.builtin_app_rx_callback (ts);
		}
	    }
	  http_app->cb_fns.builtin_app_tx_callback (ts);
	  hc->peer_settings.max_frame_size = max_frame_size;
	  run_scheduler (vlib_time_now (vm), vm->thread_index);
	  if (test->reply_datagrams)
	    {
	      if (http_test_h2_resume_capsule_tx (vm, as))
		goto done;
	      /* Send the capsules, discard any empty datagram, then flush the queued FIN. */
	      for (u32 j = 0; j < 3; j++)
		run_scheduler (vlib_time_now (vm), vm->thread_index);
	    }
	  if (shutdown_during_headers || truncate_during_headers)
	    {
	      http2_frame_header_t fh;
	      if (!HTTP_TEST_I (svm_fifo_dequeue (ts->tx_fifo, HTTP2_FRAME_HEADER_SIZE, frame) ==
				  HTTP2_FRAME_HEADER_SIZE,
				"%s: send the last header fragment", test->name))
		goto done;
	      read_frame_header (frame, &fh);
	      if (!HTTP_TEST_I (
		    fh.type == HTTP2_FRAME_TYPE_CONTINUATION && fh.stream_id == req->stream_id &&
		      (fh.flags & HTTP2_FRAME_FLAG_END_HEADERS) &&
		      svm_fifo_dequeue_drop (ts->tx_fifo, fh.length) == fh.length,
		    "%s: finish the header block before closing the stream", test->name))
		goto done;

	      if (test->reply_datagrams)
		{
		  for (u32 j = 0; j < 2; j++)
		    {
		      u32 len = HTTP2_FRAME_HEADER_SIZE + capsule_len;
		      if (!HTTP_TEST_I (svm_fifo_dequeue (ts->tx_fifo, len, frame) == len,
					"send the queued UDP reply"))
			goto done;
		      read_frame_header (frame, &fh);
		      if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_DATA &&
					  fh.stream_id == req->stream_id &&
					  fh.length == capsule_len && !fh.flags &&
					  !memcmp (frame + HTTP2_FRAME_HEADER_SIZE,
						   test->wire + j * capsule_len, capsule_len),
					"send complete UDP replies in order before END_STREAM"))
			goto done;
		    }
		  if (!HTTP_TEST_I (svm_fifo_is_empty (as->tx_fifo) && !hc->peer_window,
				    "drain the UDP reply queue and exhaust DATA credit"))
		    goto done;
		}
	      u32 tail_len =
		truncate_during_headers ? HTTP2_RST_STREAM_FRAME_SIZE : HTTP2_FRAME_HEADER_SIZE;
	      if (!HTTP_TEST_I (svm_fifo_dequeue (ts->tx_fifo, tail_len, frame) == tail_len,
				"%s: send the deferred close frame", test->name))
		goto done;
	      read_frame_header (frame, &fh);
	      if (!HTTP_TEST_I (
		    fh.stream_id == req->stream_id &&
		      (truncate_during_headers ?
			 http_test_h2_reset_has_code (&fh, frame, HTTP2_ERROR_PROTOCOL_ERROR) &&
			   !hash_get (hc->req_by_stream_id, req->stream_id) :
			 fh.type == HTTP2_FRAME_TYPE_DATA && !fh.length &&
			   (fh.flags & HTTP2_FRAME_FLAG_END_STREAM) &&
			   req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED &&
			   !(req->req_flags & HTTP_REQ_F_PEER_CLOSED)) &&
		      hc->state == HTTP_CONN_STATE_ESTABLISHED && svm_fifo_is_empty (app_rx) &&
		      svm_fifo_is_empty (ts->tx_fifo),
		    "%s: close only the affected stream after END_HEADERS", test->name))
		goto done;
	      if (truncate_during_headers)
		hash_set (hc->req_by_stream_id, req->stream_id, req_handle.req_index);
	      hc->peer_window = peer_window;
	      if (shutdown_during_headers &&
		  http_test_h2_closed_tunnel_tx (vm, hc, req, ts, http_app, run_scheduler,
						 write_data_header, read_frame_header))
		goto done;
	      continue;
	    }
	}
      if (!HTTP_TEST_I (!req->tunnel_rx_staged_len && !req->dispatch_headers_cb &&
			  svm_fifo_max_dequeue (app_rx) == (accepted ? staged_len : 0) &&
			  as->session_state ==
			    (clean_fin ? SESSION_STATE_TRANSPORT_CLOSING : SESSION_STATE_ACCEPTING),
			"%s: publish only accepted records and then apply END_STREAM", test->name))
	goto done;
      svm_fifo_dequeue_drop_all (ts->tx_fifo);
      if (!accepted)
	{
	  if (!HTTP_TEST_I (req->req_flags & HTTP_REQ_F_TUNNEL_REJECTED,
			    "%s: discard pending records on rejection", test->name))
	    goto done;
	  http_buffer_free (&req->tx_buf);
	  continue;
	}

      if (!clean_fin)
	{
	  if (!HTTP_TEST_I (req->our_stream_window == 1,
			    "%s: grant the remaining capsule byte at acceptance", test->name))
	    goto done;
	  write_data_header (1, req->stream_id, 0, frame);
	  frame[HTTP2_FRAME_HEADER_SIZE] = 'd';
	  if (!HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, HTTP2_FRAME_HEADER_SIZE + 1, frame) ==
			      HTTP2_FRAME_HEADER_SIZE + 1,
			    "%s: receive the rest of the capsule", test->name))
	    goto done;
	  http_app->cb_fns.builtin_app_rx_callback (ts);
	}

      app_session_transport_t transport;
      u8 datagram[2];
      if (!HTTP_TEST_I (
	    app_recv_dgram_raw (app_rx, datagram, sizeof (datagram), &transport, 0, 0) == 1 &&
	      datagram[0] == 'a' &&
	      app_recv_dgram_raw (app_rx, datagram, sizeof (datagram), &transport, 0, 0) == 1 &&
	      datagram[0] == 'b' &&
	      (clean_fin ||
	       (app_recv_dgram_raw (app_rx, datagram, sizeof (datagram), &transport, 0, 0) == 2 &&
		!memcmp (datagram, "cd", 2))) &&
	      svm_fifo_is_empty (app_rx),
	    "%s: receive complete records in order and skip the datagram that did not fit",
	    test->name))
	goto done;

      if (clean_fin)
	{
	  u8 ping[HTTP2_PING_FRAME_SIZE] = {
	    0, 0, HTTP2_PING_PAYLOAD_LEN, HTTP2_FRAME_TYPE_PING, 0, 0, 0, 0, 0, 'p', 'i', 'n', 'g'
	  };
	  u8 fin[HTTP2_FRAME_HEADER_SIZE];
	  write_data_header (0, req->stream_id, HTTP2_FRAME_FLAG_END_STREAM, fin);
	  /* Simulate the app responding to EOF. The fixture owns session cleanup. */
	  as->session_state = SESSION_STATE_TRANSPORT_DELETED;
	  hc->req_num++;
	  hc->peer_window = 0;
	  if (test->access_log)
	    {
	      req->access_log = clib_mem_alloc (sizeof (*req->access_log));
	      *req->access_log = (http_access_log_t) { .record = { .status_code = 200 } };
	      req->access_log_start_time = vlib_time_now (vm);
	      hc->access_log_connection_id = 1;
	    }
	  bool block_fin = reset_queued_fin || test->access_log;
	  if (block_fin)
	    {
	      u32 fill = svm_fifo_size (ts->tx_fifo);
	      if (!HTTP_TEST_I (!svm_fifo_provision_chunks (ts->tx_fifo, 0, 0, fill),
				"provision a full transport TX FIFO for the queued FIN"))
		goto done;
	      svm_fifo_enqueue_nocopy (ts->tx_fifo, fill);
	    }
	  if (reset_queued_fin)
	    {
	      if (!HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, sizeof (ping), ping) ==
				  sizeof (ping),
				"receive PING while the transport FIFO is full"))
		goto done;
	      http_app->cb_fns.builtin_app_rx_callback (ts);
	    }
	  vft->half_close (req->hr_req_handle, vm->thread_index, 0);
	  run_scheduler (vlib_time_now (vm), vm->thread_index);
	  if (test->access_log &&
	      !HTTP_TEST_I (
		req->access_log && (req->req_flags & HTTP_REQ_F_H2_TUNNEL_CLOSE_PENDING) &&
		  hash_get (hc->req_by_stream_id, req->stream_id) &&
		  hash_elts (wrk->h2_pending_end_streams) == 1 && svm_fifo_is_full (ts->tx_fifo),
		"%s: retain the access record until END_STREAM is written", test->name))
	    goto done;
	  if (reset_queued_fin)
	    {
	      if (!test->access_log &&
		  !HTTP_TEST_I (req->stream_state == HTTP2_STREAM_STATE_CLOSED &&
				  !hash_get (hc->req_by_stream_id, req->stream_id) &&
				  hash_elts (wrk->h2_pending_end_streams) == 1 &&
				  svm_fifo_is_full (ts->tx_fifo),
				"retire the stream while the transport FIFO blocks its FIN"))
		goto done;
	      typeof (http2_frame_write_rst_stream) *write_reset =
		vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_write_rst_stream");
	      if (!HTTP_TEST_I (write_reset != 0, "HTTP/2 reset writer resolved"))
		goto done;
	      u8 *reset = 0;
	      write_reset (HTTP2_ERROR_CANCEL, req->stream_id, &reset);
	      int enqueued = svm_fifo_enqueue (ts->rx_fifo, vec_len (reset), reset);
	      vec_free (reset);
	      if (!HTTP_TEST_I (enqueued == HTTP2_RST_STREAM_FRAME_SIZE,
				"receive RST_STREAM while the FIN is queued"))
		goto done;
	      http_app->cb_fns.builtin_app_rx_callback (ts);
	      if (!HTTP_TEST_I (
		    !hash_elts (wrk->h2_pending_end_streams) && !req->access_log &&
		      !hash_get (hc->req_by_stream_id, req->stream_id),
		    "peer reset retires the stream and its pending FIN and access record"))
		goto done;
	      svm_fifo_dequeue_drop_all (ts->tx_fifo);
	      http_app->cb_fns.builtin_app_tx_callback (ts);
	      run_scheduler (vlib_time_now (vm), vm->thread_index);
	      u8 pong[sizeof (ping)];
	      ping[4] = HTTP2_FRAME_FLAG_ACK;
	      if (!HTTP_TEST_I (
		    hc->state == HTTP_CONN_STATE_ESTABLISHED && svm_fifo_is_empty (ts->rx_fifo) &&
		      svm_fifo_dequeue (ts->tx_fifo, sizeof (pong), pong) == sizeof (pong) &&
		      !memcmp (ping, pong, sizeof (ping)) && svm_fifo_is_empty (ts->tx_fifo),
		    "peer reset cancels the queued END_STREAM and preserves the PING ACK"))
		goto done;
	    }
	  else
	    {
	      if (block_fin)
		{
		  svm_fifo_dequeue_drop_all (ts->tx_fifo);
		  http_app->cb_fns.builtin_app_tx_callback (ts);
		  run_scheduler (vlib_time_now (vm), vm->thread_index);
		}
	      if (!HTTP_TEST_I (
		    svm_fifo_dequeue (ts->tx_fifo, sizeof (fin), frame) == sizeof (fin) &&
		      !memcmp (frame, fin, sizeof (fin)) && svm_fifo_is_empty (ts->tx_fifo) &&
		      !hash_elts (wrk->h2_pending_end_streams) && hc->peer_window == 0 &&
		      req->stream_state == HTTP2_STREAM_STATE_CLOSED && !req->access_log &&
		      !hash_get (hc->req_by_stream_id, req->stream_id),
		    "%s: retire the tunnel and access record after writing END_STREAM", test->name))
		goto done;
	    }
	  hc->peer_window = peer_window;
	  hash_set (hc->req_by_stream_id, req->stream_id, req_handle.req_index);
	}
    }
  result = 0;

done:
  hc->peer_settings.max_frame_size = max_frame_size;
  hc->peer_window = peer_window;
  hc->access_log_connection_id = access_log_connection_id;
  if (req->access_log)
    {
      clib_mem_free (req->access_log);
      req->access_log = 0;
    }
  vec_free (hc->unsent_headers);
  hc->tx_continuation_stream_id = 0;
  req->tunnel_rx_staged_len = 0;
  svm_fifo_set_size (app_rx, fifo_size);
  hc->flags = saved_flags;
  hc->hc_listener_metadata = saved_metadata;
  as->session_state = saved_state;
  return result;
}

static int
http_test_h2_capsule_rx_credit (vlib_main_t *vm)
{
  enum
  {
    fifo_size = 4096,
    payload_len = 19,
  };
  static const struct
  {
    const char *name;
    u8 payload[23];
    u8 len;
    u8 update;
    u8 flags;
    u8 initial_window;
    u8 target_window;
    u8 app_bytes;
  } frames[] = {
    { "partial unknown type exhausts stream credit", { 0x40 }, 1, 1, .initial_window = 1 },
    { "unknown type and length", { 0x01, 0x02 }, 2, 1 },
    { "first byte of unknown capsule value", { 0x12 }, 1, 1 },
    { "last skipped byte followed by a partial header", { 0x34, 0x00 }, 2, 1 },
    { "length and partial Context ID", { 0x03, 0x40 }, 2, 0 },
    { "unsupported Context ID and payload", { 0x01, 0x56 }, 2, 1 },
    { "empty datagram with a partial Context ID", { 0x00, 0x02, 0x40 }, 3, 0 },
    { "end of empty datagram", { 0x00 }, 1, 1 },
    { "zero-length capsule", { 0x00, 0x00 }, 2, 1 },
    { "datagram fits FIFO capacity but exceeds available space", { 0x00, 0x19, 0x00, 0xff }, 4, 1 },
    { "discard remaining payload across DATA frames", { 0xff }, 23, 1 },
    { "padding-only DATA", { 0x01, 0x00 }, 2, 1, .flags = HTTP2_FRAME_FLAG_PADED },
    { "unpublished datagram exhausts stream credit",
      { 0x00, payload_len + 1, 0x00, 0x12 },
      4,
      1,
      .initial_window = 4,
      .target_window = payload_len - 1 },
    { "publish the complete datagram using the remaining credit",
      { 0x34, [payload_len - 2] = 0x56 },
      payload_len - 1,
      0,
      .app_bytes = sizeof (session_dgram_hdr_t) + payload_len },
  };
  session_enable_disable_args_t session_args = { .is_en = 1 };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http2-capsule-rx-credit",
  };
  http_main_t *hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  session_update_time_fn run_scheduler =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_update_time_callback");
  typeof (http2_frame_write_data_header) *write_data_header =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_write_data_header");
  typeof (http2_frame_write_headers_header) *write_headers_header =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_write_headers_header");
  typeof (http2_frame_header_read) *read_frame_header =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_header_read");
  typeof (hpack_parse_response) *parse_response =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_response");
  http_field_line_t *response_headers = 0;
  u32 thread_index = vm->thread_index;
  u8 buffered[fifo_size - sizeof (session_dgram_hdr_t) - payload_len] = {};
  const u8 expected[payload_len] = { 0x12, 0x34, [payload_len - 1] = 0x56 };
  u8 datagram[payload_len];
  app_session_transport_t transport;
  int result = 1;

  HTTP_TEST (hm && run_scheduler && write_data_header && write_headers_header &&
	       read_frame_header && parse_response,
	     "HTTP/2 capsule RX test symbols resolved");
  clib_error_t *error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  fifo_segment_main_init (&fsm, 0);
  if (!HTTP_TEST_I (!fifo_segment_create (&fsm, &args), "capsule RX FIFO segment allocated"))
    goto free_segment_pool;
  fifo_segment_t *fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  svm_fifo_t *rx = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  svm_fifo_t *tx =
    fifo_segment_alloc_fifo_w_slice (fs, 0, 2 * HTTP_FIFO_THRESH, FIFO_SEGMENT_TX_FIFO);
  svm_fifo_t *app_rx = fifo_segment_alloc_fifo_w_slice (fs, 0, fifo_size, FIFO_SEGMENT_RX_FIFO);
  svm_fifo_t *app_tx = fifo_segment_alloc_fifo_w_slice (fs, 0, fifo_size, FIFO_SEGMENT_TX_FIFO);
  svm_fifo_t *sibling_rx = fifo_segment_alloc_fifo_w_slice (fs, 0, fifo_size, FIFO_SEGMENT_RX_FIFO);
  if (!HTTP_TEST_I (rx && tx && app_rx && app_tx && sibling_rx, "capsule FIFOs allocated"))
    goto free_fifos;
  if (!HTTP_TEST_I (svm_fifo_enqueue (app_rx, sizeof (buffered), buffered) == sizeof (buffered),
		    "app RX FIFO has unread bytes"))
    goto free_fifos;
  u32 window = svm_fifo_max_enqueue_prod (app_rx) >> 1;

  u32 as_index = session_alloc (thread_index)->session_index;
  u32 sibling_as_index = session_alloc (thread_index)->session_index;
  session_t *ts = session_alloc (thread_index);
  session_t *as = session_get (as_index, thread_index);
  session_t *sibling_as = session_get (sibling_as_index, thread_index);
  as->rx_fifo = app_rx;
  as->tx_fifo = app_tx;
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1 /* is_ip4 */);
  as->app_wrk_index = APP_INVALID_INDEX;
  sibling_as->rx_fifo = sibling_rx;
  sibling_as->app_wrk_index = APP_INVALID_INDEX;
  sibling_as->session_state = SESSION_STATE_TRANSPORT_DELETED;
  svm_fifo_set_event (app_tx); /* Drive application writes directly. */
  ts->rx_fifo = rx;
  ts->tx_fifo = tx;
  svm_fifo_set_event (tx); /* Keep frames in the transport FIFO. */
  application_t *http_app = application_get (hm->app_index);
  vlib_worker_thread_barrier_sync (vm);
  http_worker_t *wrk = &hm->wrk[thread_index], saved_worker = *wrk;
  *wrk = (http_worker_t) { .timebase = saved_worker.timebase };
  wrk->sched_head = clib_llist_make_head (wrk->ctx_pool, sched_list);
  u32 new_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  u32 old_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  http_ctx_t *hc, *req, *sibling;
  pool_get_aligned_zero (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
  u32 hc_index = hc - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
  u32 req_index = req - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, sibling, CLIB_CACHE_LINE_BYTES);
  hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  req = pool_elt_at_index (wrk->ctx_pool, req_index);
  hc->hc_hc_index = hc_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->c_thread_index = thread_index;
  hc->version = HTTP_VERSION_2;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->timer_handle = ~0;
  hc->flags = HTTP_CONN_F_HAS_REQUEST | HTTP_CONN_F_UDP_TUNNEL_DGRAM;
  hc->rx_expect = HTTP2_RX_EXPECT_DEFAULT;
  hc->settings.max_frame_size = 16384;
  hc->our_window = 65535;
  hc->sched_list.next = hc->sched_list.prev = CLIB_LLIST_INVALID_INDEX;
  hc->new_tx_streams = new_head;
  hc->old_tx_streams = old_head;
  hc->pending_ctrl_frames = clib_llist_make_head (wrk->ctrl_msg_pool, sched_list);
  hc->req_by_stream_id = hash_create (0, sizeof (uword));
  ts->opaque = ((http_conn_handle_t) { .version = HTTP_VERSION_2, .conn_index = hc_index }).as_u32;
  req->c_s_index = as_index;
  req->c_thread_index = thread_index;
  req->stream_id = clib_host_to_net_u32 (1);
  req->stream_state = HTTP2_STREAM_STATE_OPEN;
  req->req_flags = HTTP_REQ_F_IS_TUNNEL | HTTP_REQ_F_RX_HEADERS_RECEIVED;
  req->status_code = HTTP_STATUS_OK;
  req->req_state = HTTP_REQ_STATE_UDP_TUNNEL;
  hash_set (hc->req_by_stream_id, req->stream_id, req - wrk->ctx_pool);

  for (u32 i = 0; i < ARRAY_LEN (frames); i++)
    {
      const typeof (frames[0]) *test = &frames[i];
      if (test->initial_window)
	req->our_stream_window = test->initial_window;
      u8 frame[HTTP2_FRAME_HEADER_SIZE + sizeof (test->payload)];
      u32 data_len = HTTP2_FRAME_HEADER_SIZE + test->len;
      u32 remaining = req->our_stream_window - test->len;
      write_data_header (test->len, req->stream_id, test->flags, frame);
      clib_memcpy_fast (frame + HTTP2_FRAME_HEADER_SIZE, test->payload, test->len);
      if (!HTTP_TEST_I (svm_fifo_enqueue (rx, data_len, frame) == data_len,
			"%s: receive DATA frame", test->name))
	goto done;
      http_app->cb_fns.builtin_app_rx_callback (ts);
      if (!HTTP_TEST_I (req->our_stream_window == remaining &&
			  svm_fifo_max_dequeue (app_rx) == sizeof (buffered) + test->app_bytes &&
			  svm_fifo_is_empty (rx),
			"%s: drain transport DATA and account for credit and app RX bytes",
			test->name))
	goto done;

      run_scheduler (vlib_time_now (vm), thread_index);
      if (test->update)
	{
	  http2_frame_header_t fh;
	  u32 target = test->target_window ? test->target_window : window;
	  if (!HTTP_TEST_I (svm_fifo_dequeue (tx, HTTP2_WINDOW_UPDATE_FRAME_SIZE, frame) ==
			      HTTP2_WINDOW_UPDATE_FRAME_SIZE,
			    "%s: send stream WINDOW_UPDATE", test->name))
	    goto done;
	  read_frame_header (frame, &fh);
	  u32 increment =
	    clib_net_to_host_u32 (clib_mem_unaligned (frame + HTTP2_FRAME_HEADER_SIZE, u32));
	  if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_WINDOW_UPDATE &&
			      fh.stream_id == req->stream_id && increment == target - remaining &&
			      req->our_stream_window == target,
			    "%s: restore credit up to available RX FIFO space", test->name))
	    goto done;
	}
      if (!HTTP_TEST_I (!svm_fifo_max_dequeue (tx), "%s: no extra frames", test->name))
	goto done;
    }
  svm_fifo_dequeue_drop (app_rx, sizeof (buffered));
  if (!HTTP_TEST_I (app_recv_dgram_raw (app_rx, datagram, sizeof (datagram), &transport, 0, 0) ==
			sizeof (datagram) &&
		      !memcmp (datagram, expected, sizeof (expected)) && svm_fifo_is_empty (app_rx),
		    "app dequeues the complete datagram after the window update"))
    goto done;

  hc->flags &= ~HTTP_CONN_F_UDP_TUNNEL_DGRAM;
  hc->peer_settings.initial_window_size = fifo_size;
  hc->peer_settings.max_frame_size = hc->settings.max_frame_size;
  hc->settings.max_header_list_size = fifo_size;
  hc->peer_window = req->our_stream_window = fifo_size;
  vec_validate (wrk->header_list, fifo_size - 1);
  req->hr_hc_index = hc_index;
  req->hr_req_handle =
    ((http_req_handle_t) { .version = HTTP_VERSION_2, .req_index = req - wrk->ctx_pool }).as_u32;
  as->connection_index = req->hr_req_handle;
  req->req_flags = 0;
  req->req_state = HTTP_REQ_STATE_WAIT_APP_METHOD;
  req->stream_state = HTTP2_STREAM_STATE_IDLE;
  req->stream_sched_list.next = req->stream_sched_list.prev = CLIB_LLIST_INVALID_INDEX;

  static const u8 authority[] = "127.0.0.1:443";
  http_msg_t msg = { .type = HTTP_MSG_REQUEST,
		     .method_type = HTTP_REQ_CONNECT_UDP,
		     .data = { .target_path_len = sizeof (authority) - 1 } };
  if (!HTTP_TEST_I (svm_fifo_enqueue (app_tx, sizeof (msg), (u8 *) &msg) == sizeof (msg) &&
		      svm_fifo_enqueue (app_tx, sizeof (authority) - 1, authority) ==
			sizeof (authority) - 1,
		    "enqueue a legacy CONNECT-UDP request in capsule mode"))
    goto done;
  const transport_proto_vft_t *vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  transport_send_params_t sp = { .max_burst_size = 1, .flags = TRANSPORT_SND_F_FLUSH };
  vft->custom_tx (as, &sp);
  if (!HTTP_TEST_I (req->req_flags & HTTP_REQ_F_TX_FLUSH_PENDING,
		    "FLUSH can be the first event for queued metadata"))
    goto done;
  run_scheduler (vlib_time_now (vm), thread_index);
  if (!HTTP_TEST_I (req->req_state == HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY &&
		      !(req->req_flags & HTTP_REQ_F_TX_FLUSH_PENDING) &&
		      svm_fifo_max_dequeue (tx) > HTTP2_FRAME_HEADER_SIZE,
		    "bodyless CONNECT-UDP consumes FLUSH"))
    goto done;
  svm_fifo_dequeue_drop_all (tx);

  u8 reply[HTTP2_FRAME_HEADER_SIZE + 1];
  write_headers_header (1, req->stream_id, HTTP2_FRAME_FLAG_END_HEADERS, reply);
  reply[HTTP2_FRAME_HEADER_SIZE] = 0x88; /* HPACK static entry for :status 200. */
  if (!HTTP_TEST_I (svm_fifo_enqueue (rx, sizeof (reply), reply) == sizeof (reply),
		    "receive the legacy CONNECT-UDP response"))
    goto done;
  http_app->cb_fns.builtin_app_rx_callback (ts);
  if (!HTTP_TEST_I (svm_fifo_dequeue (app_rx, sizeof (msg), (u8 *) &msg) == sizeof (msg) &&
		      msg.code == HTTP_STATUS_OK && req->req_state == HTTP_REQ_STATE_TUNNEL,
		    "legacy CONNECT-UDP uses raw capsules after a successful response"))
    goto done;
  svm_fifo_dequeue_drop (app_rx, msg.data.len);

  u8 padded[HTTP2_FRAME_HEADER_SIZE + 2] = { [HTTP2_FRAME_HEADER_SIZE] = 1 };
  req->our_stream_window = sizeof (padded) - HTTP2_FRAME_HEADER_SIZE;
  write_data_header (req->our_stream_window, req->stream_id, HTTP2_FRAME_FLAG_PADED, padded);
  if (!HTTP_TEST_I (svm_fifo_enqueue (rx, sizeof (padded), padded) == sizeof (padded),
		    "receive padding-only DATA on a raw tunnel"))
    goto done;
  http_app->cb_fns.builtin_app_rx_callback (ts);
  if (!HTTP_TEST_I (!req->our_stream_window && svm_fifo_is_empty (app_rx) && svm_fifo_is_empty (rx),
		    "padding uses the remaining stream credit without publishing app bytes"))
    goto done;
  run_scheduler (vlib_time_now (vm), thread_index);
  u8 update[HTTP2_WINDOW_UPDATE_FRAME_SIZE];
  if (!HTTP_TEST_I (svm_fifo_dequeue (tx, sizeof (update), update) == sizeof (update),
		    "raw tunnel sends WINDOW_UPDATE without an app dequeue"))
    goto done;
  http2_frame_header_t fh;
  read_frame_header (update, &fh);
  u32 increment = clib_net_to_host_u32 (clib_mem_unaligned (update + HTTP2_FRAME_HEADER_SIZE, u32));
  if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_WINDOW_UPDATE && fh.stream_id == req->stream_id &&
		      req->our_stream_window == fifo_size && increment == fifo_size,
		    "discarding padding restores the full raw tunnel stream window"))
    goto done;

  const u8 capsule[] = { 0x40, 0x40, 0x01, 0x56 }; /* Unknown type and one-byte value. */
  u8 data[HTTP2_FRAME_HEADER_SIZE + sizeof (capsule)];
  write_data_header (sizeof (capsule), req->stream_id, 0, data);
  clib_memcpy_fast (data + HTTP2_FRAME_HEADER_SIZE, capsule, sizeof (capsule));
  if (!HTTP_TEST_I (svm_fifo_enqueue (rx, sizeof (data), data) == sizeof (data),
		    "receive a raw capsule"))
    goto done;
  http_app->cb_fns.builtin_app_rx_callback (ts);
  u8 received[sizeof (capsule)];
  if (!HTTP_TEST_I (svm_fifo_dequeue (app_rx, sizeof (received), received) == sizeof (received) &&
		      !memcmp (received, capsule, sizeof (capsule)) && svm_fifo_is_empty (app_rx),
		    "legacy CONNECT-UDP receives the capsule byte for byte"))
    goto done;
  vft->app_rx_evt (&req->connection);
  run_scheduler (vlib_time_now (vm), thread_index);
  if (!HTTP_TEST_I (req->our_stream_window == fifo_size &&
		      svm_fifo_max_dequeue (tx) == HTTP2_WINDOW_UPDATE_FRAME_SIZE,
		    "raw capsule dequeue restores the full FIFO window"))
    goto done;
  svm_fifo_dequeue_drop_all (tx);
  if (!HTTP_TEST_I (svm_fifo_enqueue (app_tx, sizeof (capsule), capsule) == sizeof (capsule),
		    "enqueue a raw capsule from the app"))
    goto done;
  http2_req_update_peer_window (wrk, hc, req, -1 - req->peer_stream_window);
  sp = (transport_send_params_t) { .max_burst_size = 1 };
  vft->custom_tx (as, &sp);
  run_scheduler (vlib_time_now (vm), thread_index);
  if (!HTTP_TEST_I (req->peer_stream_window == -1 && svm_fifo_is_empty (tx) &&
		      svm_fifo_max_dequeue (app_tx) == sizeof (capsule),
		    "legacy CONNECT-UDP waits while stream credit is negative"))
    goto done;
  http2_req_update_peer_window (wrk, hc, req, 1 + sizeof (capsule));
  run_scheduler (vlib_time_now (vm), thread_index);
  u8 sent[sizeof (data)];
  if (!HTTP_TEST_I (svm_fifo_dequeue (tx, sizeof (sent), sent) == sizeof (sent) &&
		      !memcmp (sent, data, sizeof (data)) && svm_fifo_is_empty (app_tx),
		    "legacy CONNECT-UDP transmits the capsule byte for byte"))
    goto done;

  u32 peer_window = hc->peer_window;
  u8 fin[HTTP2_FRAME_HEADER_SIZE];
  write_data_header (0, req->stream_id, HTTP2_FRAME_FLAG_END_STREAM, fin);
  hc->peer_window = 0;
  http2_req_schedule_data_tx_w_worker (wrk, hc, req);
  vft->half_close (req->hr_req_handle, thread_index, 0);
  run_scheduler (vlib_time_now (vm), thread_index);
  if (!HTTP_TEST_I (svm_fifo_dequeue (tx, sizeof (fin), sent) == sizeof (fin) &&
		      !memcmp (sent, fin, sizeof (fin)) && svm_fifo_is_empty (tx) &&
		      !hc->peer_window && !req->peer_stream_window &&
		      http2_req_tunnel_tx_closed (req) &&
		      !clib_llist_elt_is_linked (req, stream_sched_list),
		    "empty tunnel sends END_STREAM without credit and leaves the DATA queue"))
    goto done;
  hc->peer_window = peer_window;
  req->req_flags = HTTP_REQ_F_IS_TUNNEL;
  req->stream_state = HTTP2_STREAM_STATE_OPEN;

  static const struct
  {
    const char *name;
    http_req_method_t method;
    http_upgrade_proto_t upgrade_proto;
    http_req_state_t next_state;
    u32 expected_window;
  } pending_replies[] = {
    { "UDP tunnel", HTTP_REQ_CONNECT, HTTP_UPGRADE_PROTO_CONNECT_UDP, HTTP_REQ_STATE_UDP_TUNNEL,
      fifo_size / 4 },
    { "draft-03 UDP tunnel", HTTP_REQ_CONNECT_UDP, HTTP_UPGRADE_PROTO_NA,
      HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03, fifo_size / 4 },
    { "raw CONNECT-UDP tunnel", HTTP_REQ_CONNECT_UDP, HTTP_UPGRADE_PROTO_NA, HTTP_REQ_STATE_TUNNEL,
      fifo_size },
  };

  /* Simulate the dequeue notification after the app has read the CONNECT request. */
  req->req_state = HTTP_REQ_STATE_WAIT_APP_REPLY;
  for (u32 i = 0; i < ARRAY_LEN (pending_replies); i++)
    {
      req->method = pending_replies[i].method;
      req->upgrade_proto = pending_replies[i].upgrade_proto;
      req->app_reply_next_state = pending_replies[i].next_state;
      req->our_stream_window = fifo_size / 4;
      vft->app_rx_evt (&req->connection);
      run_scheduler (vlib_time_now (vm), thread_index);
      u32 expected_bytes =
	pending_replies[i].expected_window == fifo_size / 4 ? 0 : HTTP2_WINDOW_UPDATE_FRAME_SIZE;
      if (!HTTP_TEST_I (req->our_stream_window == pending_replies[i].expected_window &&
			  svm_fifo_max_dequeue (tx) == expected_bytes,
			"pending %s reply advertises window %u", pending_replies[i].name,
			pending_replies[i].expected_window))
	goto done;
      svm_fifo_dequeue_drop_all (tx);
    }

  if (http_test_h2_pending_capsules (vm, hc, req, ts, wrk, http_app, run_scheduler,
				     write_data_header, read_frame_header))
    goto done;
  req->req_flags = HTTP_REQ_F_IS_TUNNEL;
  req->stream_state = HTTP2_STREAM_STATE_OPEN;

  svm_fifo_shared_t large_rx_shared = { .size = 1U << 31 };
  svm_fifo_t large_rx = { .shr = &large_rx_shared, .signals = app_rx->signals };
  as->rx_fifo = &large_rx;
  hc->flags |= HTTP_CONN_F_UDP_TUNNEL_DGRAM;
  req->req_state = HTTP_REQ_STATE_TUNNEL;
  req->our_stream_window = HTTP2_WIN_SIZE_MAX - 1;
  vft->app_rx_evt (&req->connection);
  run_scheduler (vlib_time_now (vm), thread_index);
  as->rx_fifo = app_rx;
  if (!HTTP_TEST_I (
	req->our_stream_window == HTTP2_WIN_SIZE_MAX &&
	  svm_fifo_dequeue (tx, sizeof (update), update) == sizeof (update) &&
	  clib_net_to_host_u32 (clib_mem_unaligned (update + HTTP2_FRAME_HEADER_SIZE, u32)) == 1,
	"empty 2 GiB FIFO grants credit up to the HTTP/2 window limit"))
    goto done;

  http_listener_metadata_t listener_metadata = {
    .endpt_flags = HTTP_ENDPT_CFG_F_TCP_CONNECT_RX_WATERMARK,
    .tcp_connect_rx_deq_threshold = fifo_size / 2,
  };
  hc->hc_listener_metadata = &listener_metadata;
  hc->flags |= HTTP_CONN_F_IS_SERVER;
  req->method = HTTP_REQ_CONNECT;
  req->upgrade_proto = HTTP_UPGRADE_PROTO_NA;
  req->our_stream_window = fifo_size / 2;
  svm_fifo_add_want_deq_ntf (app_rx,
			     SVM_FIFO_WANT_DEQ_NOTIF_IF_FULL | SVM_FIFO_WANT_DEQ_NOTIF_IF_EMPTY);
  vft->app_rx_evt (&req->connection);
  if (!HTTP_TEST_I ((req->req_flags & HTTP_REQ_F_PENDING_SND_WIN_UPDATE) && svm_fifo_is_empty (tx),
		    "TCP CONNECT queues a stream window update before the scheduler runs"))
    goto done;

  /* Deliver an app dequeue event while the first window update is still queued. */
  svm_fifo_clear_deq_ntf (app_rx);
  vft->app_rx_evt (&req->connection);
  if (!HTTP_TEST_I (!svm_fifo_has_deq_ntf (app_rx),
		    "TCP CONNECT acknowledges dequeue notifications with a pending window update"))
    goto done;
  run_scheduler (vlib_time_now (vm), thread_index);
  if (!HTTP_TEST_I (req->our_stream_window == fifo_size &&
		      svm_fifo_max_dequeue (tx) == HTTP2_WINDOW_UPDATE_FRAME_SIZE,
		    "TCP CONNECT sends a single window update for both dequeue events"))
    goto done;
  svm_fifo_dequeue_drop_all (tx);

  listener_metadata.tcp_connect_rx_deq_threshold = 3;
  u8 padded_data[HTTP2_FRAME_HEADER_SIZE + 3] = { [HTTP2_FRAME_HEADER_SIZE] = 1,
						  [HTTP2_FRAME_HEADER_SIZE + 1] = 0x12 };
  write_data_header (3, req->stream_id, HTTP2_FRAME_FLAG_PADED, padded_data);
  for (u32 i = 0; i < 2; i++)
    {
      if (!HTTP_TEST_I (svm_fifo_enqueue (rx, sizeof (padded_data), padded_data) ==
			  sizeof (padded_data),
			"receive padded TCP CONNECT DATA"))
	goto done;
      http_app->cb_fns.builtin_app_rx_callback (ts);
      run_scheduler (vlib_time_now (vm), thread_index);
      if (!HTTP_TEST_I (svm_fifo_max_dequeue (app_rx) == i + 1 &&
			  req->our_stream_window == (i ? fifo_size - 2 : fifo_size - 3) &&
			  svm_fifo_max_dequeue (tx) == i * HTTP2_WINDOW_UPDATE_FRAME_SIZE,
			"TCP CONNECT batches padding credit after accounting for payload"))
	goto done;
    }
  svm_fifo_dequeue_drop_all (tx);
  svm_fifo_dequeue_drop_all (app_rx);

  listener_metadata.tcp_connect_rx_deq_threshold = fifo_size / 2;
  if (!HTTP_TEST_I (!svm_fifo_provision_chunks (app_rx, 0, 0, fifo_size - 2),
		    "provision app RX data for the zero-credit cases"))
    goto done;
  svm_fifo_enqueue_nocopy (app_rx, fifo_size - 2);
  req->our_stream_window = 2;
  if (!HTTP_TEST_I (svm_fifo_enqueue (rx, sizeof (padded), padded) == sizeof (padded),
		    "receive padding-only DATA that exhausts stream credit"))
    goto done;
  http_app->cb_fns.builtin_app_rx_callback (ts);
  run_scheduler (vlib_time_now (vm), thread_index);
  if (!HTTP_TEST_I (req->our_stream_window == 2 && svm_fifo_max_dequeue (app_rx) == fifo_size - 2 &&
		      svm_fifo_max_dequeue (tx) == HTTP2_WINDOW_UPDATE_FRAME_SIZE,
		    "padding-only DATA restores credit at zero window without an app dequeue"))
    goto done;
  svm_fifo_dequeue_drop_all (tx);

  for (u32 i = 0; i < 2; i++)
    {
      u32 payload = i ? 1 : 2;
      u32 frame_len = HTTP2_FRAME_HEADER_SIZE + payload;
      write_data_header (payload, req->stream_id, 0, padded_data);
      if (!HTTP_TEST_I (svm_fifo_enqueue (rx, frame_len, padded_data) == frame_len,
			"receive the last bytes of TCP CONNECT stream credit"))
	goto done;
      http_app->cb_fns.builtin_app_rx_callback (ts);
      if (!HTTP_TEST_I (!req->our_stream_window && !svm_fifo_max_enqueue_prod (app_rx),
			"TCP CONNECT reaches zero credit with a full FIFO"))
	goto done;

      u32 drained = i ? fifo_size : 1;
      u32 credit = i ? fifo_size / 4 : 1;
      svm_fifo_dequeue_drop (app_rx, drained);
      if (i)
	svm_fifo_set_size (app_rx, credit);
      if (!HTTP_TEST_I (svm_fifo_needs_deq_ntf (app_rx, drained),
			"TCP CONNECT wakes at zero window after %s",
			i ? "a drain and shrink" : "one byte drains"))
	goto done;
      svm_fifo_clear_deq_ntf (app_rx);
      vft->app_rx_evt (&req->connection);
      run_scheduler (vlib_time_now (vm), thread_index);
      if (!HTTP_TEST_I (req->our_stream_window == credit &&
			  svm_fifo_max_dequeue (tx) == HTTP2_WINDOW_UPDATE_FRAME_SIZE,
			"zero-window fallback restores available stream credit"))
	goto done;
      svm_fifo_dequeue_drop_all (tx);
    }
  svm_fifo_set_size (app_rx, fifo_size);
  req->our_stream_window = fifo_size;

  /* Model the raw CONNECT-UDP request after delivery to the server app. */
  listener_metadata.endpt_flags = 0;
  hc->flags = HTTP_CONN_F_HAS_REQUEST | HTTP_CONN_F_IS_SERVER | HTTP_CONN_F_CONNECT_UDP_DRAFT03;
  hc->hc_parent_req_index = SESSION_INVALID_INDEX;
  hc->req_num = 2;
  hc->last_opened_stream_id = 3;
  as->session_state = SESSION_STATE_TRANSPORT_DELETED; /* The fixture owns cleanup. */
  req->method = HTTP_REQ_CONNECT_UDP;
  req->app_reply_next_state = HTTP_REQ_STATE_TUNNEL;
  req->peer_stream_window = fifo_size;

  /* A sibling POST is waiting for its request body. */
  sibling->c_s_index = sibling_as_index;
  sibling->c_thread_index = thread_index;
  sibling->stream_id = clib_host_to_net_u32 (3);
  sibling->stream_state = HTTP2_STREAM_STATE_OPEN;
  sibling->req_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
  sibling->req_flags = HTTP_REQ_F_RX_HEADERS_RECEIVED;
  sibling->method = HTTP_REQ_POST;
  sibling->our_stream_window = fifo_size;
  sibling->to_recv = 1;
  hash_set (hc->req_by_stream_id, sibling->stream_id, sibling - wrk->ctx_pool);

  u8 pending_data[2][HTTP2_FRAME_HEADER_SIZE + 1] = {
    { [HTTP2_FRAME_HEADER_SIZE] = 0x12 },
    { [HTTP2_FRAME_HEADER_SIZE] = 0x34 },
  };
  const http_status_code_t statuses[] = { HTTP_STATUS_OK, HTTP_STATUS_FORBIDDEN };
  for (u32 i = 0; i < ARRAY_LEN (statuses); i++)
    {
      u8 accepted = statuses[i] == HTTP_STATUS_OK;
      req->req_state = HTTP_REQ_STATE_WAIT_APP_REPLY;
      req->req_flags = HTTP_REQ_F_IS_TUNNEL;
      msg = (http_msg_t) {
	.type = HTTP_MSG_REPLY,
	.code = statuses[i],
	.data.type = accepted ? HTTP_MSG_DATA_INLINE : HTTP_MSG_DATA_STREAMING,
      };
      if (!HTTP_TEST_I (svm_fifo_enqueue (app_tx, sizeof (msg), (u8 *) &msg) == sizeof (msg),
			"enqueue legacy CONNECT-UDP %s", accepted ? "acceptance" : "rejection"))
	goto done;
      sp = (transport_send_params_t) { .max_burst_size = 1 };
      vft->custom_tx (as, &sp);
      if (!accepted)
	{
	  u32 conn_window = hc->our_window, stream_window = req->our_stream_window;
	  write_data_header (1, req->stream_id, 0, pending_data[0]);
	  write_data_header (1, sibling->stream_id, HTTP2_FRAME_FLAG_END_STREAM, pending_data[1]);
	  if (!HTTP_TEST_I (svm_fifo_enqueue (rx, sizeof (pending_data), (u8 *) pending_data) ==
			      sizeof (pending_data),
			    "receive tunnel and sibling DATA while rejection HEADERS are queued"))
	    goto done;
	  http_app->cb_fns.builtin_app_rx_callback (ts);
	  if (!HTTP_TEST_I (hc->state == HTTP_CONN_STATE_ESTABLISHED && svm_fifo_is_empty (rx) &&
			      svm_fifo_is_empty (tx) && svm_fifo_is_empty (app_rx) &&
			      hc->our_window == conn_window - 2 &&
			      req->our_stream_window == stream_window - 1,
			    "discard rejected tunnel DATA and account for flow control"))
	    goto done;
	  u8 byte;
	  if (!HTTP_TEST_I (sibling->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY &&
			      svm_fifo_dequeue (sibling_rx, 1, &byte) == 1 &&
			      byte == pending_data[1][HTTP2_FRAME_HEADER_SIZE],
			    "deliver the sibling request body"))
	    goto done;
	}
      run_scheduler (vlib_time_now (vm), thread_index);
      if (!HTTP_TEST_I (
	    (req->req_flags & HTTP_REQ_F_IS_TUNNEL) == (accepted ? HTTP_REQ_F_IS_TUNNEL : 0) &&
	      req->req_state ==
		(accepted ? HTTP_REQ_STATE_TUNNEL : HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA),
	    "legacy CONNECT-UDP enters raw tunnel state only on acceptance"))
	goto done;
      u8 frame[HTTP2_FRAME_HEADER_SIZE], block[256], decoded[256];
      hpack_response_control_data_t response = {};
      if (!HTTP_TEST_I (svm_fifo_dequeue (tx, sizeof (frame), frame) == sizeof (frame),
			"legacy CONNECT-UDP sends response HEADERS"))
	goto done;
      read_frame_header (frame, &fh);
      if (!HTTP_TEST_I (
	    fh.type == HTTP2_FRAME_TYPE_HEADERS && fh.stream_id == req->stream_id &&
	      fh.flags == HTTP2_FRAME_FLAG_END_HEADERS && fh.length <= sizeof (block) &&
	      svm_fifo_dequeue (tx, fh.length, block) == fh.length &&
	      parse_response (block, fh.length, decoded, sizeof (decoded), &response,
			      &response_headers,
			      &hc->decoder_dynamic_table) == HTTP2_ERROR_NO_ERROR &&
	      response.wire_status == (accepted ? 200 : 403) &&
	      response.content_len_header_index == (uword) ~0 && svm_fifo_is_empty (tx),
	    "legacy CONNECT-UDP response sends the expected status and leaves the stream open"))
	goto done;
      vec_reset_length (response_headers);
    }

  write_data_header (1, req->stream_id, HTTP2_FRAME_FLAG_END_STREAM, pending_data[0]);
  if (!HTTP_TEST_I (svm_fifo_enqueue (rx, sizeof (pending_data[0]), pending_data[0]) ==
		      sizeof (pending_data[0]),
		    "receive final tunnel DATA while the rejection body is pending"))
    goto done;
  http_app->cb_fns.builtin_app_rx_callback (ts);
  if (!HTTP_TEST_I (req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED &&
		      (req->req_flags & HTTP_REQ_F_PEER_CLOSED) && svm_fifo_is_empty (app_rx) &&
		      svm_fifo_is_empty (rx),
		    "discard final tunnel DATA and record END_STREAM"))
    goto done;

  static const u8 body[] = "tunnel forbidden";
  if (!HTTP_TEST_I (svm_fifo_enqueue (app_tx, sizeof (body) - 1, body) == sizeof (body) - 1,
		    "enqueue streamed rejection body after HEADERS"))
    goto done;
  vft->half_close (req->hr_req_handle, thread_index, 0);
  run_scheduler (vlib_time_now (vm), thread_index);
  u8 rejection[HTTP2_FRAME_HEADER_SIZE + sizeof (body) - 1];
  if (!HTTP_TEST_I (svm_fifo_dequeue (tx, sizeof (rejection), rejection) == sizeof (rejection),
		    "legacy CONNECT-UDP sends the rejection body"))
    goto done;
  read_frame_header (rejection, &fh);
  if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_DATA && fh.stream_id == req->stream_id &&
		      fh.flags == HTTP2_FRAME_FLAG_END_STREAM && fh.length == sizeof (body) - 1 &&
		      !memcmp (rejection + HTTP2_FRAME_HEADER_SIZE, body, fh.length) &&
		      svm_fifo_is_empty (tx) && svm_fifo_is_empty (app_tx) && hc->req_num == 1,
		    "legacy CONNECT-UDP sends the streamed rejection body and ends the stream"))
    goto done;
  result = 0;

done:
  vec_free (response_headers);
  vec_free (req->target);
  vec_free (wrk->header_list);
  hash_free (hc->req_by_stream_id);
  hash_free (wrk->h2_pending_end_streams);
  pool_free (wrk->ctx_pool);
  pool_free (wrk->ctrl_msg_pool);
  *wrk = saved_worker;
  vlib_worker_thread_barrier_release (vm);
  session_free (session_get (as_index, thread_index));
  session_free (session_get (sibling_as_index, thread_index));
  session_free (ts);
free_fifos:
  if (sibling_rx)
    fifo_segment_free_fifo (fs, sibling_rx);
  if (app_tx)
    fifo_segment_free_fifo (fs, app_tx);
  if (app_rx)
    fifo_segment_free_fifo (fs, app_rx);
  if (tx)
    fifo_segment_free_fifo (fs, tx);
  if (rx)
    fifo_segment_free_fifo (fs, rx);
  fifo_segment_delete (&fsm, fs);
free_segment_pool:
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
}

static int
http_test_empty_udp_tunnel_tx (vlib_main_t *vm)
{
  const u8 h1_capsule[] = { 0x00, 0x02, 0x00, 0x12 };
  const u8 h2_capsule[] = { 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
			    0x00, 0x01, 0x00, 0x02, 0x00, 0x12 };
  const u8 h3_capsule[] = { 0x00, 0x04, 0x00, 0x02, 0x00, 0x12 };
  const struct
  {
    http_version_t version;
    const u8 *wire;
    u32 len;
  } cases[] = {
    { HTTP_VERSION_1, h1_capsule, sizeof (h1_capsule) },
    { HTTP_VERSION_2, h2_capsule, sizeof (h2_capsule) },
    { HTTP_VERSION_3, h3_capsule, sizeof (h3_capsule) },
  };
  session_enable_disable_args_t session_args = { .is_en = 1 };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http-udp-tunnel-tx",
  };
  http_main_t *hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  session_update_time_fn run_scheduler =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_update_time_callback");
  typeof (((http_ctx_t *) 0)->dispatch_headers_cb) dispatch_headers =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_sched_dispatch_postponed_headers");
  const transport_proto_vft_t *vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  u32 thread_index = vm->thread_index;
  session_dgram_hdr_t empty = {}, datagram = { .data_length = 1 };
  u8 payload = 0x12, wire[sizeof (h2_capsule)];
  svm_fifo_seg_t segs[] = { { (u8 *) &datagram, sizeof (datagram) }, { &payload, 1 } };
  fifo_segment_t *fs = 0;
  svm_fifo_t *app_fifo = 0, *second_fifo = 0, *transport_fifo = 0;
  int result = 1;

  HTTP_TEST (hm && run_scheduler && dispatch_headers, "UDP tunnel TX test symbols resolved");
  clib_error_t *error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  fifo_segment_main_init (&fsm, 0);
  if (!HTTP_TEST_I (!fifo_segment_create (&fsm, &args), "UDP tunnel TX FIFO segment allocated"))
    goto free_segment;
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  app_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  second_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  transport_fifo =
    fifo_segment_alloc_fifo_w_slice (fs, 0, 2 * HTTP_FIFO_THRESH, FIFO_SEGMENT_TX_FIFO);
  if (!HTTP_TEST_I (app_fifo && second_fifo && transport_fifo, "UDP tunnel TX FIFOs allocated"))
    goto free_segment;

  u32 as_index = session_alloc (thread_index)->session_index;
  u32 second_as_index = session_alloc (thread_index)->session_index;
  session_t *ts = session_alloc (thread_index);
  session_t *as = session_get (as_index, thread_index);
  session_t *second_as = session_get (second_as_index, thread_index);
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1);
  as->tx_fifo = app_fifo;
  second_as->session_type = as->session_type;
  second_as->tx_fifo = second_fifo;
  ts->tx_fifo = transport_fifo;
  svm_fifo_set_event (transport_fifo); /* Keep wire data in the mock transport FIFO. */

  vlib_worker_thread_barrier_sync (vm);
  http_worker_t *wrk = &hm->wrk[thread_index], saved_worker = *wrk;
  *wrk = (http_worker_t) {};
  wrk->sched_head = clib_llist_make_head (wrk->ctx_pool, sched_list);
  u32 new_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  u32 old_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  http_ctx_t *hc, *req, *second_req;
  pool_get_aligned_zero (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
  u32 hc_index = hc - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
  u32 req_index = req - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, second_req, CLIB_CACHE_LINE_BYTES);
  u32 second_req_index = second_req - wrk->ctx_pool;
  hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  req = pool_elt_at_index (wrk->ctx_pool, req_index);
  hc->hc_hc_index = hc_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->c_thread_index = thread_index;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->timer_handle = ~0;
  hc->flags = HTTP_CONN_F_HAS_REQUEST | HTTP_CONN_F_IS_SERVER;
  hc->sched_list.next = hc->sched_list.prev = CLIB_LLIST_INVALID_INDEX;
  hc->new_tx_streams = new_head;
  hc->old_tx_streams = old_head;
  hc->pending_ctrl_frames = clib_llist_make_head (wrk->ctrl_msg_pool, sched_list);
  hc->peer_settings.max_frame_size = hc->peer_window = 16384;
  req->c_s_index = as_index;
  req->c_thread_index = thread_index;
  req->c_proto = TRANSPORT_PROTO_HTTP;
  req->hr_hc_index = hc_index;
  req->peer_stream_window = 16384;
  req->stream_id = clib_host_to_net_u32 (1);
  req->stream_state = HTTP2_STREAM_STATE_OPEN;
  req->req_flags = HTTP_REQ_F_IS_TUNNEL;
  req->req_state = req->app_reply_next_state = HTTP_REQ_STATE_UDP_TUNNEL;

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      http_version_t version = cases[i].version;
      hc->version = version;
      as->connection_index = req->hr_req_handle =
	((http_req_handle_t) { .version = version, .req_index = req_index }).as_u32;
      if (version == HTTP_VERSION_2)
	{
	  const u8 status = 0x88; /* HPACK :status 200. */
	  vec_add_ha (hc->unsent_headers, &status, 1, sizeof (u32), 0);
	  req->dispatch_headers_cb = dispatch_headers;
	  clib_llist_add_tail (wrk->ctx_pool, stream_sched_list, req,
			       clib_llist_elt (wrk->ctx_pool, new_head));
	  http2_conn_schedule_w_worker (wrk, hc);
	  run_scheduler (vlib_time_now (vm), thread_index);
	  svm_fifo_dequeue_drop_all (transport_fifo);
	}

      for (u32 following = 0; following < 2; following++)
	{
	  transport_send_params_t sp = { .max_burst_size = 1 };
	  if (!HTTP_TEST_I (svm_fifo_enqueue (app_fifo, sizeof (empty), (u8 *) &empty) ==
			      sizeof (empty),
			    "enqueue empty UDP datagram for HTTP version %u", version))
	    goto done;
	  if (following &&
	      !HTTP_TEST_I (svm_fifo_enqueue_segments (app_fifo, segs, ARRAY_LEN (segs), 0) ==
			      sizeof (datagram) + 1,
			    "enqueue UDP payload after the empty datagram"))
	    goto done;
	  vft->custom_tx (as, &sp);
	  if (version == HTTP_VERSION_2)
	    {
	      u32 peer_window = hc->peer_window;
	      i32 stream_window = req->peer_stream_window;
	      i32 capsule_len = following ? sizeof (h1_capsule) : 0;
	      run_scheduler (vlib_time_now (vm), thread_index);
	      run_scheduler (vlib_time_now (vm), thread_index);
	      if (!HTTP_TEST_I (hc->peer_window == peer_window - capsule_len &&
				  req->peer_stream_window == stream_window - capsule_len,
				"charge HTTP/2 flow control only for the nonempty capsule"))
		goto done;
	    }
	  if (!HTTP_TEST_I (!svm_fifo_max_dequeue (app_fifo), "consume queued UDP entries") ||
	      !HTTP_TEST_I (svm_fifo_max_dequeue (transport_fifo) == (following ? cases[i].len : 0),
			    "emit wire bytes only for the nonempty datagram"))
	    goto done;
	  if (following &&
	      !HTTP_TEST_I (svm_fifo_dequeue (transport_fifo, cases[i].len, wire) == cases[i].len &&
			      !memcmp (wire, cases[i].wire, cases[i].len),
			    "send the expected datagram capsule and framing"))
	    goto done;
	  if (version != HTTP_VERSION_2 &&
	      !HTTP_TEST_I (sp.bytes_dequeued ==
			      sizeof (empty) + following * (sizeof (datagram) + 1),
			    "account for all application FIFO bytes consumed"))
	    goto done;
	}

      if (version != HTTP_VERSION_2)
	{
	  const session_dgram_hdr_t empty_batch[33] = {};
	  const u32 remaining = sizeof (empty) + sizeof (datagram) + 1;
	  const u32 wire_len = cases[i].len;
	  transport_send_params_t sp = { .max_burst_size = 1 };
	  u32 transport_fill = 0;
	  if (version == HTTP_VERSION_1)
	    {
	      transport_fill = svm_fifo_size (transport_fifo);
	      if (!HTTP_TEST_I (!svm_fifo_provision_chunks (transport_fifo, 0, 0, transport_fill),
				"provision a full HTTP/1 transport FIFO"))
		goto done;
	      svm_fifo_enqueue_nocopy (transport_fifo, transport_fill);
	    }

	  int n_enq = svm_fifo_enqueue (app_fifo, sizeof (empty_batch), (const u8 *) empty_batch);
	  if (!HTTP_TEST_I (n_enq == sizeof (empty_batch), "enqueue 33 empty HTTP/%u datagrams",
			    version + 1))
	    goto done;
	  n_enq = svm_fifo_enqueue_segments (app_fifo, segs, ARRAY_LEN (segs), 0);
	  if (!HTTP_TEST_I (n_enq == sizeof (datagram) + 1,
			    "enqueue payload after the empty batch"))
	    goto done;

	  vft->custom_tx (as, &sp);
	  if (!HTTP_TEST_I (sp.bytes_dequeued == 32 * sizeof (empty) &&
			      (sp.flags & TRANSPORT_SND_F_POSTPONE) &&
			      !(sp.flags & TRANSPORT_SND_F_DESCHED) &&
			      svm_fifo_max_dequeue (app_fifo) == remaining,
			    "HTTP/%u TX yields after discarding 32 datagrams", version + 1) ||
	      !HTTP_TEST_I (svm_fifo_max_dequeue (transport_fifo) == transport_fill,
			    "empty batch emits no wire bytes"))
	    goto done;

	  if (transport_fill)
	    svm_fifo_dequeue_drop_all (transport_fifo);
	  sp = (transport_send_params_t) { .max_burst_size = 1 };
	  vft->custom_tx (as, &sp);
	  if (!HTTP_TEST_I (!svm_fifo_max_dequeue (app_fifo) && sp.bytes_dequeued == remaining,
			    "next HTTP/%u TX call drains the remaining entries", version + 1) ||
	      !HTTP_TEST_I (svm_fifo_max_dequeue (transport_fifo) == wire_len &&
			      svm_fifo_dequeue (transport_fifo, wire_len, wire) == wire_len &&
			      !memcmp (wire, cases[i].wire, wire_len),
			    "next HTTP/%u TX call emits the queued payload", version + 1))
	    goto done;
	  continue;
	}

      const struct
      {
	u32 connection_window;
	u8 close_stream_window;
	u8 leading_payload;
      } blocked[] = {
	{ 0, 0, 0 },
	{ 16384, 1, 0 },
	{ sizeof (h1_capsule), 0, 1 },
      };
      const session_dgram_hdr_t empty_pair[2] = {};
      for (u32 j = 0; j < ARRAY_LEN (blocked); j++)
	{
	  const u8 leading = blocked[j].leading_payload;
	  const i32 capsule_len = leading ? sizeof (h1_capsule) : 0;
	  const i32 stream_window = blocked[j].close_stream_window ? 0 : 16384;
	  transport_send_params_t sp = { .max_burst_size = 1 };
	  hc->peer_window = blocked[j].connection_window;
	  req->peer_stream_window = 16384;
	  req->req_flags &= ~HTTP_REQ_F_NEED_WINDOW_UPDATE;

	  if (leading)
	    {
	      int n_enq = svm_fifo_enqueue_segments (app_fifo, segs, ARRAY_LEN (segs), 0);
	      if (!HTTP_TEST_I (n_enq == sizeof (datagram) + 1,
				"enqueue payload that uses the remaining connection credit"))
		goto done;
	    }
	  int n_enq = svm_fifo_enqueue (app_fifo, sizeof (empty_pair), (const u8 *) empty_pair);
	  if (!HTTP_TEST_I (n_enq == sizeof (empty_pair),
			    "enqueue empty HTTP/2 datagrams for flow control case %u", j))
	    goto done;
	  vft->custom_tx (as, &sp);
	  if (blocked[j].close_stream_window)
	    http2_req_update_peer_window (wrk, hc, req, -req->peer_stream_window);

	  for (u32 pass = 0; pass < 3; pass++)
	    run_scheduler (vlib_time_now (vm), thread_index);

	  if (!HTTP_TEST_I (!svm_fifo_max_dequeue (app_fifo),
			    "drain empty HTTP/2 datagrams in flow control case %u", j) ||
	      !HTTP_TEST_I (hc->peer_window == blocked[j].connection_window - capsule_len &&
			      req->peer_stream_window == stream_window - capsule_len,
			    "preserve HTTP/2 send credit when discarding datagrams") ||
	      !HTTP_TEST_I (svm_fifo_max_dequeue (transport_fifo) == leading * sizeof (h2_capsule),
			    "send only the leading payload, if present"))
	    goto done;
	  svm_fifo_dequeue_drop_all (transport_fifo);
	}

      const i32 capsule_credit = datagram.data_length + HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD;
      const u32 fifo_fill = svm_fifo_size (transport_fifo) - HTTP_FIFO_THRESH + 1;
      u64 *backpressure = wrk->stats.backpressure[HTTP_VERSION_2];
      u64 conn_stalls = backpressure[HTTP_BACKPRESSURE_STAT_CONNECTION_WINDOW_STALL];
      u64 fifo_stalls = backpressure[HTTP_BACKPRESSURE_STAT_TS_FIFO_EFULL];
      hc->peer_window = 0;
      hc->h2_conn_window_blocked = 0;
      req->peer_stream_window = capsule_credit - 1;
      req->req_flags &= ~HTTP_REQ_F_NEED_WINDOW_UPDATE;
      transport_send_params_t fragment_sp = { .max_burst_size = 1 };
      if (!HTTP_TEST_I (
	    svm_fifo_enqueue_segments (app_fifo, segs, ARRAY_LEN (segs), 0) ==
	      sizeof (datagram) + 1,
	    "queue a datagram with stream credit one byte short of the capsule requirement"))
	goto done;
      vft->custom_tx (as, &fragment_sp);

      for (u32 enough_credit = 0; enough_credit <= 1; enough_credit++)
	{
	  req->peer_stream_window = capsule_credit - 1 + enough_credit;
	  hc->peer_window = 0;
	  http2_conn_schedule_w_worker (wrk, hc);
	  run_scheduler (vlib_time_now (vm), thread_index);
	  if (!HTTP_TEST_I (
		backpressure[HTTP_BACKPRESSURE_STAT_CONNECTION_WINDOW_STALL] ==
		  conn_stalls + enough_credit,
		"count a connection window stall only with enough stream credit for the capsule"))
	    goto done;

	  hc->peer_window = 1;
	  hc->h2_conn_window_blocked = 0;
	  if (!HTTP_TEST_I (!svm_fifo_provision_chunks (transport_fifo, 0, 0, fifo_fill),
			    "provision an HTTP/2 transport FIFO at the write threshold"))
	    goto done;
	  svm_fifo_enqueue_nocopy (transport_fifo, fifo_fill);
	  http2_conn_schedule_w_worker (wrk, hc);
	  run_scheduler (vlib_time_now (vm), thread_index);
	  if (!HTTP_TEST_I (
		backpressure[HTTP_BACKPRESSURE_STAT_TS_FIFO_EFULL] == fifo_stalls + enough_credit,
		"count a transport FIFO stall only with enough stream credit for the capsule") ||
	      !HTTP_TEST_I (svm_fifo_max_dequeue (transport_fifo) == fifo_fill &&
			      svm_fifo_max_dequeue (app_fifo) == sizeof (datagram) + 1,
			    "leave the queued datagram untouched while the transport FIFO blocks"))
	    goto done;
	  svm_fifo_dequeue_drop_all (transport_fifo);
	  hc->flags &= ~HTTP_CONN_F_TS_DESCHED;
	}

      /* Start the capsule with one byte of connection credit, then reduce the stream window. */
      req->peer_stream_window = -1;
      http2_conn_schedule_w_worker (wrk, hc);
      run_scheduler (vlib_time_now (vm), thread_index);
      if (!HTTP_TEST_I (req->peer_stream_window == -1 && svm_fifo_is_empty (transport_fifo) &&
			  svm_fifo_max_dequeue (app_fifo) == sizeof (datagram) + 1,
			"wait for stream credit before starting the capsule"))
	goto done;
      http2_req_update_peer_window (wrk, hc, req, capsule_credit + 1);

      const u8 fragment_lengths[] = { 1, 1, 2 };
      u32 capsule_offset = 0;
      for (u32 j = 0; j < ARRAY_LEN (fragment_lengths); j++)
	{
	  u32 len = fragment_lengths[j];
	  u32 frame_len = HTTP2_FRAME_HEADER_SIZE + len;
	  run_scheduler (vlib_time_now (vm), thread_index);
	  if (!HTTP_TEST_I (
		svm_fifo_max_dequeue (transport_fifo) == frame_len &&
		  svm_fifo_dequeue (transport_fifo, frame_len, wire) == frame_len &&
		  wire[2] == len &&
		  !memcmp (wire + HTTP2_FRAME_HEADER_SIZE, h1_capsule + capsule_offset, len),
		"send capsule fragment %u within current credit", j))
	    goto done;
	  capsule_offset += len;
	  if (j == 0)
	    {
	      hc->peer_window = 16384;
	      http2_req_update_peer_window (wrk, hc, req, 1 - req->peer_stream_window);
	      http2_conn_schedule_w_worker (wrk, hc);
	    }
	  else if (j == 1)
	    http2_req_update_peer_window (wrk, hc, req, 2);
	}

      hc->peer_window = req->peer_stream_window = second_req->peer_stream_window = 16384;
      second_as->connection_index = second_req->hr_req_handle =
	((http_req_handle_t) { .version = version, .req_index = second_req_index }).as_u32;
      second_req->c_s_index = second_as_index;
      second_req->c_thread_index = thread_index;
      second_req->c_proto = TRANSPORT_PROTO_HTTP;
      second_req->hr_hc_index = hc_index;
      second_req->stream_id = clib_host_to_net_u32 (3);
      second_req->stream_state = HTTP2_STREAM_STATE_OPEN;
      second_req->req_flags = HTTP_REQ_F_IS_TUNNEL;
      second_req->req_state = HTTP_REQ_STATE_UDP_TUNNEL;
      second_req->dispatch_data_cb = req->dispatch_data_cb;
      second_req->capsule_ctx_tx.state = HTTP2_CAPSULE_TX_START;
      second_req->stream_sched_list.next = second_req->stream_sched_list.prev =
	CLIB_LLIST_INVALID_INDEX;

      const session_dgram_hdr_t empty_batch[33] = {};
      int n_enq = svm_fifo_enqueue (app_fifo, sizeof (empty_batch), (const u8 *) empty_batch);
      if (!HTTP_TEST_I (n_enq == sizeof (empty_batch), "enqueue a batch of empty HTTP/2 datagrams"))
	goto done;
      n_enq = svm_fifo_enqueue_segments (second_fifo, segs, ARRAY_LEN (segs), 0);
      if (!HTTP_TEST_I (n_enq == sizeof (datagram) + 1, "enqueue UDP payload on the second stream"))
	goto done;

      transport_send_params_t sp = { .max_burst_size = 1 };
      vft->custom_tx (as, &sp);
      sp = (transport_send_params_t) { .max_burst_size = 1 };
      vft->custom_tx (second_as, &sp);
      run_scheduler (vlib_time_now (vm), thread_index);
      if (!HTTP_TEST_I (!svm_fifo_max_dequeue (second_fifo) &&
			  svm_fifo_max_dequeue (transport_fifo) == sizeof (h2_capsule),
			"an empty HTTP/2 datagram does not delay another ready stream") ||
	  !HTTP_TEST_I (svm_fifo_max_dequeue (app_fifo) == 3 * sizeof (empty),
			"empty datagrams use one unit each of the HTTP/2 scheduler budget"))
	goto done;

      run_scheduler (vlib_time_now (vm), thread_index);
      if (!HTTP_TEST_I (!svm_fifo_max_dequeue (app_fifo) &&
			  svm_fifo_max_dequeue (transport_fifo) == sizeof (h2_capsule),
			"next HTTP/2 pass discards the remaining entries without wire bytes"))
	goto done;
      svm_fifo_dequeue_drop_all (transport_fifo);
    }
  result = 0;

done:
  vec_free (hc->unsent_headers);
  pool_free (wrk->ctx_pool);
  pool_free (wrk->ctrl_msg_pool);
  *wrk = saved_worker;
  vlib_worker_thread_barrier_release (vm);
  session_free (ts);
  session_free (second_as);
  session_free (as);
free_segment:
  if (transport_fifo)
    fifo_segment_free_fifo (fs, transport_fifo);
  if (app_fifo)
    fifo_segment_free_fifo (fs, app_fifo);
  if (second_fifo)
    fifo_segment_free_fifo (fs, second_fifo);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
}

static int
http_test_http_token_is_case (vlib_main_t *vm)
{
  static const char eq_1[] = "content-length";
  static const char eq_2[] = "CONtENT-lenGth";
  static const char eq_3[] = "caPsulE-ProtOcol";
  static const char eq_4[] = "ACCESS-CONTROL-REQUEST-METHOD";
  static const char ne_1[] = "content_length";
  static const char ne_2[] = "content-lengXh";
  static const char ne_3[] = "coNtent-lengXh";
  static const char ne_4[] = "content-len";
  static const char ne_5[] = "comtent-length";
  static const char ne_6[] = "content-lengtR";
  _Alignas (uword) static const char actual[] = "xHTTPS://";
  _Alignas (uword) static const char expected[] = "xxhttps://";
  u8 rv;

  rv = http_token_is_case (
    eq_1, strlen (eq_1), http_header_name_token (HTTP_HEADER_CONTENT_LENGTH));
  HTTP_TEST ((rv == 1), "'%s' and '%s' are equal", eq_1,
	     http_header_name_str (HTTP_HEADER_CONTENT_LENGTH))

  rv = http_token_is_case (
    eq_2, strlen (eq_2), http_header_name_token (HTTP_HEADER_CONTENT_LENGTH));
  HTTP_TEST ((rv == 1), "'%s' and '%s' are equal", eq_2,
	     http_header_name_str (HTTP_HEADER_CONTENT_LENGTH))

  rv =
    http_token_is_case (eq_3, strlen (eq_3),
			http_header_name_token (HTTP_HEADER_CAPSULE_PROTOCOL));
  HTTP_TEST ((rv == 1), "'%s' and '%s' are equal", eq_3,
	     http_header_name_str (HTTP_HEADER_CAPSULE_PROTOCOL))

  rv = http_token_is_case (
    eq_4, strlen (eq_4),
    http_header_name_token (HTTP_HEADER_ACCESS_CONTROL_REQUEST_METHOD));
  HTTP_TEST ((rv == 1), "'%s' and '%s' are equal", eq_4,
	     http_header_name_str (HTTP_HEADER_ACCESS_CONTROL_REQUEST_METHOD))

  rv = http_token_is_case (
    ne_1, strlen (ne_1), http_header_name_token (HTTP_HEADER_CONTENT_LENGTH));
  HTTP_TEST ((rv == 0), "'%s' and '%s' are not equal", ne_1,
	     http_header_name_str (HTTP_HEADER_CONTENT_LENGTH))

  rv = http_token_is_case (
    ne_2, strlen (ne_2), http_header_name_token (HTTP_HEADER_CONTENT_LENGTH));
  HTTP_TEST ((rv == 0), "'%s' and '%s' are not equal", ne_2,
	     http_header_name_str (HTTP_HEADER_CONTENT_LENGTH))

  rv = http_token_is_case (
    ne_3, strlen (ne_3), http_header_name_token (HTTP_HEADER_CONTENT_LENGTH));
  HTTP_TEST ((rv == 0), "'%s' and '%s' are not equal", ne_3,
	     http_header_name_str (HTTP_HEADER_CONTENT_LENGTH))

  rv = http_token_is_case (
    ne_4, strlen (ne_4), http_header_name_token (HTTP_HEADER_CONTENT_LENGTH));
  HTTP_TEST ((rv == 0), "'%s' and '%s' are not equal", ne_4,
	     http_header_name_str (HTTP_HEADER_CONTENT_LENGTH))

  rv = http_token_is_case (
    ne_5, strlen (ne_5), http_header_name_token (HTTP_HEADER_CONTENT_LENGTH));
  HTTP_TEST ((rv == 0), "'%s' and '%s' are not equal", ne_5,
	     http_header_name_str (HTTP_HEADER_CONTENT_LENGTH))

  rv = http_token_is_case (
    ne_6, strlen (ne_6), http_header_name_token (HTTP_HEADER_CONTENT_LENGTH));
  HTTP_TEST ((rv == 0), "'%s' and '%s' are not equal", ne_6,
	     http_header_name_str (HTTP_HEADER_CONTENT_LENGTH))

  rv = http_token_is_case (actual + 1, sizeof (actual) - 2, expected + 2, sizeof (expected) - 3);
  HTTP_TEST (rv == 1, "case comparison accepts unaligned tokens");

  const char long_expected[] = "ab12CdEf[gHiJkLmNoPqRsTuVwXyZ12345";
  char long_actual[] = "AB12cDeF[GhIjKlMnOpQrStUvWxYz12345";
  uword len = sizeof (long_actual) - 1;
  HTTP_TEST (http_token_is_case (long_actual, len, long_expected, len),
	     "case comparison matches mixed-case tokens across blocks and tail");
  long_actual[8] = '{';
  HTTP_TEST (!http_token_is_case (long_actual, len, long_expected, len),
	     "case comparison preserves punctuation within a block");
  long_actual[8] = '[';
  long_actual[len - 1] = '6';
  HTTP_TEST (!http_token_is_case (long_actual, len, long_expected, len),
	     "case comparison detects a mismatch in the tail");

  const struct
  {
    const char *value;
    u8 options;
  } cases[] = {
    { "close", HTTP1_CONNECTION_CLOSE },
    { "Upgrade, \tClOsE\t", HTTP1_CONNECTION_CLOSE | HTTP1_CONNECTION_UPGRADE },
    { "ClOsE, UpGrAdE, keep-alive", HTTP1_CONNECTION_CLOSE | HTTP1_CONNECTION_UPGRADE },
    { " , ClOsE , keep-alive", HTTP1_CONNECTION_CLOSE },
    { "\tUpGrAdE \t", HTTP1_CONNECTION_UPGRADE },
    { "Upgrade, keep-alive", HTTP1_CONNECTION_UPGRADE },
    { "keep-alive, Upgrade", HTTP1_CONNECTION_UPGRADE },
    { " ,Upgrade", HTTP1_CONNECTION_UPGRADE },
    { "x-close, closed", 0 },
    { "\"close\"", 0 },
    { "cl ose, keep-alive\tclose", 0 },
    { "up grade, upgraded, \"Upgrade\"", 0 },
    { " ,\t, ", 0 },
  };
  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      const u8 *value = (const u8 *) cases[i].value;
      u32 value_len = strlen (cases[i].value);
      for (u32 split = 0; split <= value_len; split++)
	{
	  http1_connection_value_t state = {};
	  http1_connection_value_parse (&state, value, split);
	  http1_connection_value_parse (&state, value + split, value_len - split);
	  HTTP_TEST (http1_connection_value_options (&state) == cases[i].options,
		     "Connection field '%s' has options %u when split at %u", cases[i].value,
		     cases[i].options, split);
	}
    }

  return 0;
}

static int
http_test_http_header_table (vlib_main_t *vm)
{
  http_header_table_t ht = HTTP_HEADER_TABLE_NULL;
  const char buf[] = "daTe: Wed, 15 Jan 2025 16:17:33 GMT"
		     "conTent-tYpE: text/html; charset=utf-8"
		     "STRICT-transport-security: max-age=31536000"
		     "sAnDwich: Eggs"
		     "CONTENT-ENCODING: GZIP"
		     "sandwich: Spam";
  http_msg_t msg = {};
  http_field_line_t *headers = 0, *field_line;
  const http_token_t *value;
  u8 rv;

  /* daTe */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 0;
  field_line->name_len = 4;
  field_line->value_offset = 6;
  field_line->value_len = 29;
  /* conTent-tYpE */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 35;
  field_line->name_len = 12;
  field_line->value_offset = 49;
  field_line->value_len = 24;
  /* STRICT-transport-security */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 73;
  field_line->name_len = 25;
  field_line->value_offset = 100;
  field_line->value_len = 16;
  /* sAnDwich */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 116;
  field_line->name_len = 8;
  field_line->value_offset = 126;
  field_line->value_len = 4;
  /* CONTENT-ENCODING */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 130;
  field_line->name_len = 16;
  field_line->value_offset = 148;
  field_line->value_len = 4;
  /* sandwich */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 152;
  field_line->name_len = 8;
  field_line->value_offset = 162;
  field_line->value_len = 4;

  msg.data.headers_ctx = pointer_to_uword (headers);
  msg.data.headers_len = strlen (buf);

  http_init_header_table_buf (&ht, msg);
  memcpy (ht.buf, buf, strlen (buf));
  http_build_header_table (&ht, msg);

  vlib_cli_output (vm, "%U", format_hash, ht.value_by_name, 1);

  value = http_get_header (
    &ht, http_header_name_token (HTTP_HEADER_CONTENT_ENCODING));
  HTTP_TEST ((value != 0), "'%s' is in headers",
	     http_header_name_str (HTTP_HEADER_CONTENT_ENCODING));
  rv = http_token_is (value->base, value->len, http_token_lit ("GZIP"));
  HTTP_TEST ((rv == 1), "header value '%U' should be 'GZIP'",
	     format_http_bytes, value->base, value->len);
  rv =
    http_token_contains (value->base, value->len, http_token_lit ("deflate"));
  HTTP_TEST ((rv == 0), "header value '%U' doesn't contain 'deflate'",
	     format_http_bytes, value->base, value->len);

  value =
    http_get_header (&ht, http_header_name_token (HTTP_HEADER_CONTENT_TYPE));
  HTTP_TEST ((value != 0), "'%s' is in headers",
	     http_header_name_str (HTTP_HEADER_CONTENT_TYPE));

  value = http_get_header (&ht, http_header_name_token (HTTP_HEADER_DATE));
  HTTP_TEST ((value != 0), "'%s' is in headers",
	     http_header_name_str (HTTP_HEADER_DATE));

  value = http_get_header (
    &ht, http_header_name_token (HTTP_HEADER_STRICT_TRANSPORT_SECURITY));
  HTTP_TEST ((value != 0), "'%s' is in headers",
	     http_header_name_str (HTTP_HEADER_STRICT_TRANSPORT_SECURITY));

  value = http_get_header (&ht, http_token_lit ("DATE"));
  HTTP_TEST ((value != 0), "'DATE' is in headers");

  value = http_get_header (&ht, http_token_lit ("date"));
  HTTP_TEST ((value != 0), "'date' is in headers");

  /* repeated header */
  value = http_get_header (&ht, http_token_lit ("sandwich"));
  HTTP_TEST ((value != 0), "'sandwich' is in headers");
  rv = http_token_is (value->base, value->len, http_token_lit ("Spam"));
  HTTP_TEST ((rv == 0), "header value '%U' should be 'Eggs, Spam'",
	     format_http_bytes, value->base, value->len);
  rv = http_token_is (value->base, value->len, http_token_lit ("Eggs, Spam"));
  HTTP_TEST ((rv == 1), "header value '%U' should be 'Eggs, Spam'",
	     format_http_bytes, value->base, value->len);
  rv = http_token_contains (value->base, value->len, http_token_lit ("Spam"));
  HTTP_TEST ((rv == 1), "header value '%U' contains 'Spam'", format_http_bytes,
	     value->base, value->len);
  rv = http_token_contains (value->base, value->len, http_token_lit ("spam"));
  HTTP_TEST ((rv == 0), "header value '%U' doesn't contain 'spam'",
	     format_http_bytes, value->base, value->len);

  value = http_get_header (&ht, http_token_lit ("Jade"));
  HTTP_TEST ((value == 0), "'Jade' is not in headers");

  value = http_get_header (&ht, http_token_lit ("CONTENT"));
  HTTP_TEST ((value == 0), "'CONTENT' is not in headers");

  value =
    http_get_header (&ht, http_header_name_token (HTTP_HEADER_ACCEPT_CHARSET));
  HTTP_TEST ((value == 0), "'%s' is not in headers",
	     http_header_name_str (HTTP_HEADER_ACCEPT_CHARSET));

  http_free_header_table (&ht);
  vec_free (headers);
  return 0;
}

static int
http_test_parse_request (const char *first_req, uword first_req_len,
			 const char *second_req, uword second_req_len,
			 const char *third_req, uword third_req_len,
			 hpack_dynamic_table_t *dynamic_table)
{
  http2_error_t rv;
  u8 *buf = 0;
  hpack_request_control_data_t control_data;
  http_field_line_t *headers = 0;
  u16 parsed_bitmap = 0;

  static http2_error_t (*_hpack_parse_request) (
    u8 * src, u32 src_len, u8 * dst, u32 dst_len,
    hpack_request_control_data_t * control_data, http_field_line_t * *headers,
    hpack_dynamic_table_t * dynamic_table);

  _hpack_parse_request =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_request");

  parsed_bitmap =
    HPACK_PSEUDO_HEADER_METHOD_PARSED | HPACK_PSEUDO_HEADER_SCHEME_PARSED |
    HPACK_PSEUDO_HEADER_PATH_PARSED | HPACK_PSEUDO_HEADER_AUTHORITY_PARSED;

  /* first request */
  vec_validate_init_empty (buf, 254, 0);
  memset (&control_data, 0, sizeof (control_data));
  rv = _hpack_parse_request ((u8 *) first_req, (u32) first_req_len, buf, 254,
			     &control_data, &headers, dynamic_table);
  if (rv != HTTP2_ERROR_NO_ERROR ||
      control_data.parsed_bitmap != parsed_bitmap ||
      control_data.method != HTTP_REQ_GET ||
      control_data.scheme != HTTP_URL_SCHEME_HTTP ||
      control_data.path_len != 1 || control_data.authority_len != 15 ||
      dynamic_table->used != 57 || vec_len (headers) != 0)
    return 1;
  if (memcmp (control_data.path, "/", 1))
    return 1;
  if (memcmp (control_data.authority, "www.example.com", 15))
    return 1;
  vec_free (headers);
  vec_free (buf);

  /* second request */
  vec_validate_init_empty (buf, 254, 0);
  memset (&control_data, 0, sizeof (control_data));
  rv = _hpack_parse_request ((u8 *) second_req, (u32) second_req_len, buf, 254,
			     &control_data, &headers, dynamic_table);
  if (rv != HTTP2_ERROR_NO_ERROR ||
      control_data.parsed_bitmap != parsed_bitmap ||
      control_data.method != HTTP_REQ_GET ||
      control_data.scheme != HTTP_URL_SCHEME_HTTP ||
      control_data.path_len != 1 || control_data.authority_len != 15 ||
      dynamic_table->used != 110 || vec_len (headers) != 1 ||
      control_data.headers_len != 21)
    return 2;
  if (memcmp (control_data.path, "/", 1))
    return 2;
  if (memcmp (control_data.authority, "www.example.com", 15))
    return 2;
  if (headers[0].name_len != 13 || headers[0].value_len != 8)
    return 2;
  if (memcmp (control_data.headers + headers[0].name_offset, "cache-control",
	      13))
    return 2;
  if (memcmp (control_data.headers + headers[0].value_offset, "no-cache", 8))
    return 2;
  vec_free (headers);
  vec_free (buf);

  /* third request */
  vec_validate_init_empty (buf, 254, 0);
  memset (&control_data, 0, sizeof (control_data));
  rv = _hpack_parse_request ((u8 *) third_req, (u32) third_req_len, buf, 254,
			     &control_data, &headers, dynamic_table);
  if (rv != HTTP2_ERROR_NO_ERROR ||
      control_data.parsed_bitmap != parsed_bitmap ||
      control_data.method != HTTP_REQ_GET ||
      control_data.scheme != HTTP_URL_SCHEME_HTTPS ||
      control_data.path_len != 11 || control_data.authority_len != 15 ||
      dynamic_table->used != 164 || vec_len (headers) != 1 ||
      control_data.headers_len != 22)
    return 3;
  if (memcmp (control_data.path, "/index.html", 11))
    return 3;
  if (memcmp (control_data.authority, "www.example.com", 15))
    return 3;
  if (headers[0].name_len != 10 || headers[0].value_len != 12)
    return 3;
  if (memcmp (control_data.headers + headers[0].name_offset, "custom-key", 10))
    return 3;
  if (memcmp (control_data.headers + headers[0].value_offset, "custom-value",
	      12))
    return 3;
  vec_free (headers);
  vec_free (buf);

  return 0;
}

static int
http_test_parse_response (const char *first_resp, uword first_resp_len,
			  const char *second_resp, uword second_resp_len,
			  const char *third_resp, uword third_resp_len,
			  hpack_dynamic_table_t *dynamic_table)
{
  http2_error_t rv;
  u8 *buf = 0;
  hpack_response_control_data_t control_data;
  http_field_line_t *headers = 0;
  u16 parsed_bitmap;

  static http2_error_t (*_hpack_parse_response) (
    u8 * src, u32 src_len, u8 * dst, u32 dst_len,
    hpack_response_control_data_t * control_data, http_field_line_t * *headers,
    hpack_dynamic_table_t * dynamic_table);

  _hpack_parse_response =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_response");

  parsed_bitmap = HPACK_PSEUDO_HEADER_STATUS_PARSED;

  /* first request */
  vec_validate_init_empty (buf, 254, 0);
  memset (&control_data, 0, sizeof (control_data));
  rv = _hpack_parse_response ((u8 *) first_resp, (u32) first_resp_len, buf,
			      254, &control_data, &headers, dynamic_table);
  if (rv != HTTP2_ERROR_NO_ERROR || control_data.parsed_bitmap != parsed_bitmap ||
      control_data.wire_status != 302 || vec_len (headers) != 3 || dynamic_table->used != 222)
    return 1;
  if (headers[0].name_len != 13 || headers[0].value_len != 7)
    return 1;
  if (memcmp (control_data.headers + headers[0].name_offset, "cache-control",
	      13))
    return 1;
  if (memcmp (control_data.headers + headers[0].value_offset, "private", 7))
    return 1;
  if (headers[1].name_len != 4 || headers[1].value_len != 29)
    return 1;
  if (memcmp (control_data.headers + headers[1].name_offset, "date", 4))
    return 1;
  if (memcmp (control_data.headers + headers[1].value_offset,
	      "Mon, 21 Oct 2013 20:13:21 GMT", 29))
    return 1;
  if (headers[2].name_len != 8 || headers[2].value_len != 23)
    return 1;
  if (memcmp (control_data.headers + headers[2].name_offset, "location", 8))
    return 1;
  if (memcmp (control_data.headers + headers[2].value_offset,
	      "https://www.example.com", 23))
    return 1;
  vec_free (headers);
  vec_free (buf);

  /* second request */
  vec_validate_init_empty (buf, 254, 0);
  memset (&control_data, 0, sizeof (control_data));
  rv = _hpack_parse_response ((u8 *) second_resp, (u32) second_resp_len, buf,
			      254, &control_data, &headers, dynamic_table);
  if (rv != HTTP2_ERROR_NO_ERROR || control_data.parsed_bitmap != parsed_bitmap ||
      control_data.wire_status != 307 || vec_len (headers) != 3 || dynamic_table->used != 222)
    return 2;
  if (headers[0].name_len != 13 || headers[0].value_len != 7)
    return 1;
  if (memcmp (control_data.headers + headers[0].name_offset, "cache-control",
	      13))
    return 1;
  if (memcmp (control_data.headers + headers[0].value_offset, "private", 7))
    return 1;
  if (headers[1].name_len != 4 || headers[1].value_len != 29)
    return 1;
  if (memcmp (control_data.headers + headers[1].name_offset, "date", 4))
    return 1;
  if (memcmp (control_data.headers + headers[1].value_offset,
	      "Mon, 21 Oct 2013 20:13:21 GMT", 29))
    return 1;
  if (headers[2].name_len != 8 || headers[2].value_len != 23)
    return 1;
  if (memcmp (control_data.headers + headers[2].name_offset, "location", 8))
    return 1;
  if (memcmp (control_data.headers + headers[2].value_offset,
	      "https://www.example.com", 23))
    return 1;
  vec_free (headers);
  vec_free (buf);

  /* third request */
  vec_validate_init_empty (buf, 254, 0);
  memset (&control_data, 0, sizeof (control_data));
  rv = _hpack_parse_response ((u8 *) third_resp, (u32) third_resp_len, buf,
			      254, &control_data, &headers, dynamic_table);
  if (rv != HTTP2_ERROR_NO_ERROR || control_data.parsed_bitmap != parsed_bitmap ||
      control_data.wire_status != 200 || vec_len (headers) != 5 || dynamic_table->used != 215)
    return 3;
  if (headers[0].name_len != 13 || headers[0].value_len != 7)
    return 1;
  if (memcmp (control_data.headers + headers[0].name_offset, "cache-control",
	      13))
    return 1;
  if (memcmp (control_data.headers + headers[0].value_offset, "private", 7))
    return 1;
  if (headers[1].name_len != 4 || headers[1].value_len != 29)
    return 1;
  if (memcmp (control_data.headers + headers[1].name_offset, "date", 4))
    return 1;
  if (memcmp (control_data.headers + headers[1].value_offset,
	      "Mon, 21 Oct 2013 20:13:22 GMT", 29))
    return 1;
  if (headers[2].name_len != 8 || headers[2].value_len != 23)
    return 1;
  if (memcmp (control_data.headers + headers[2].name_offset, "location", 8))
    return 1;
  if (memcmp (control_data.headers + headers[2].value_offset,
	      "https://www.example.com", 23))
    return 1;
  if (headers[3].name_len != 16 || headers[3].value_len != 4)
    return 1;
  if (memcmp (control_data.headers + headers[3].name_offset,
	      "content-encoding", 16))
    return 1;
  if (memcmp (control_data.headers + headers[3].value_offset, "gzip", 4))
    return 1;
  if (headers[4].name_len != 10 || headers[4].value_len != 56)
    return 1;
  if (memcmp (control_data.headers + headers[4].name_offset, "set-cookie", 10))
    return 1;
  if (memcmp (control_data.headers + headers[4].value_offset,
	      "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1", 56))
    return 1;
  vec_free (headers);
  vec_free (buf);

  return 0;
}

static u8 *
http_test_literal_field (u8 *dst, const char *name, const char *value, u8 qpack)
{
  u32 n = strlen (name), v = strlen (value);
  if (qpack)
    {
      vec_add1 (dst, 0x20 | clib_min (n, 7));
      if (n >= 7)
	vec_add1 (dst, n - 7);
    }
  else
    {
      vec_add1 (dst, 0);
      vec_add1 (dst, n);
    }
  vec_add (dst, name, n);
  vec_add1 (dst, v);
  vec_add (dst, value, v);
  return dst;
}

static int
http_test_trailers (vlib_main_t *vm)
{
  http2_error_t (*parse_h2) (u8 *, u32, u8 *, u32, hpack_dynamic_table_t *);
  http3_error_t (*parse_h3) (u8 *, u32, u8 *, u32, qpack_decoder_ctx_t *);
  void (*table_init) (hpack_dynamic_table_t *, u32);
  void (*table_free) (hpack_dynamic_table_t *);
  parse_h2 = vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_trailers");
  parse_h3 = vlib_get_plugin_symbol ("http_plugin.so", "qpack_parse_trailers");
  table_init = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_init");
  table_free = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_free");
  HTTP_TEST (parse_h2 && parse_h3 && table_init && table_free, "trailer parser symbols");
  const struct
  {
    const char *name, *value;
    u8 valid;
  } cases[] = {
    { "x-checksum", "abc123", 1 },
    { "server-timing", "total;dur=12", 1 },
    { "x-empty", "", 1 },
    { ":status", "200", 0 },
    { ":method", "GET", 0 },
    { "X-Upper", "value", 0 },
    { "bad name", "value", 0 },
    { "", "value", 0 },
    { "x-test", "bad\r\nvalue", 0 },
    { "x-test", " leading", 0 },
    { "content-length", "0", 0 },
    { "transfer-encoding", "chunked", 0 },
    { "connection", "close", 0 },
    { "upgrade", "h2c", 0 },
  };
  u8 buf[256], *input = 0;
  for (u32 qpack = 0; qpack < 2; qpack++)
    for (u32 i = 0; i < ARRAY_LEN (cases); i++)
      {
	hpack_dynamic_table_t table;
	qpack_decoder_ctx_t decoder = {};
	table_init (&table, 4096);
	vec_reset_length (input);
	if (qpack)
	  {
	    vec_add1 (input, 0);
	    vec_add1 (input, 0);
	  }
	input = http_test_literal_field (input, cases[i].name, cases[i].value, qpack);
	u32 rv = qpack ? parse_h3 (input, vec_len (input), buf, sizeof (buf), &decoder) :
			 parse_h2 (input, vec_len (input), buf, sizeof (buf), &table);
	u32 expected = cases[i].valid ?
			 (qpack ? HTTP3_ERROR_NO_ERROR : HTTP2_ERROR_NO_ERROR) :
			 (qpack ? HTTP3_ERROR_MESSAGE_ERROR : HTTP2_ERROR_PROTOCOL_ERROR);
	table_free (&table);
	HTTP_TEST (rv == expected, "%s trailer %s: %u expected %u", qpack ? "QPACK" : "HPACK",
		   cases[i].name, rv, expected);
	// Decoded size, rather than compressed size, bounds field sections.
	if (cases[i].valid)
	  {
	    table_init (&table, 4096);
	    rv = qpack ? parse_h3 (input, vec_len (input), buf, 1, &decoder) :
			 parse_h2 (input, vec_len (input), buf, 1, &table);
	    table_free (&table);
	    HTTP_TEST (
	      rv == (qpack ? HTTP3_ERROR_DECODED_HEADER_LIMIT : HTTP2_ERROR_DECODED_HEADER_LIMIT),
	      "%s decoded trailer size limit", qpack ? "QPACK" : "HPACK");
	  }
      }
  vec_free (input);

  hpack_dynamic_table_t table;
  qpack_decoder_ctx_t decoder = {};
  table_init (&table, 4096);
  HTTP_TEST (parse_h2 (buf, 0, buf, sizeof (buf), &table) == HTTP2_ERROR_NO_ERROR,
	     "empty HPACK trailers");
  u8 empty_qpack[] = { 0, 0 };
  HTTP_TEST (parse_h3 (empty_qpack, sizeof (empty_qpack), buf, sizeof (buf), &decoder) ==
	       HTTP3_ERROR_NO_ERROR,
	     "empty QPACK trailers");
  // Insert a field after an invalid pseudo-header, then reference it in another block.
  u8 indexed[] = { 0x88, 0x40, 6, 'x', '-', 's', 'y', 'n', 'c', 2, 'o', 'k' };
  HTTP_TEST (parse_h2 (indexed, sizeof (indexed), buf, sizeof (buf), &table) ==
	       HTTP2_ERROR_PROTOCOL_ERROR,
	     "invalid trailer still decodes following fields");
  u8 reference[] = { 0xbe };
  HTTP_TEST (parse_h2 (reference, sizeof (reference), buf, sizeof (buf), &table) ==
		 HTTP2_ERROR_NO_ERROR &&
	       !memcmp (buf, "x-syncok", 8),
	     "trailer HPACK dynamic table remains synchronized");
  u8 size_only[] = { 0x20 };
  HTTP_TEST (parse_h2 (size_only, sizeof (size_only), buf, sizeof (buf), &table) ==
		 HTTP2_ERROR_NO_ERROR &&
	       table.used == 0 && table.size == 0,
	     "empty trailer with table size update evicts entries");
  HTTP_TEST (parse_h2 (reference, sizeof (reference), buf, sizeof (buf), &table) ==
	       HTTP2_ERROR_COMPRESSION_ERROR,
	     "evicted trailer index is invalid");
  u8 mid_update[] = { 0x90, 0x20 };
  HTTP_TEST (parse_h2 (mid_update, sizeof (mid_update), buf, sizeof (buf), &table) ==
	       HTTP2_ERROR_COMPRESSION_ERROR,
	     "table size update after field is invalid");
  u8 bad_hpack[] = { 0x88, 0x80 };
  HTTP_TEST (parse_h2 (bad_hpack, sizeof (bad_hpack), buf, sizeof (buf), &table) ==
	       HTTP2_ERROR_COMPRESSION_ERROR,
	     "HPACK compression error after semantic error");
  table_free (&table);
  const u8 bad_qpack[][4] = { { 1, 0, 0, 0 }, { 0, 0x80, 0, 0 }, { 0, 0, 0xd9, 0xff } };
  for (u32 i = 0; i < ARRAY_LEN (bad_qpack); i++)
    HTTP_TEST (parse_h3 ((u8 *) bad_qpack[i], sizeof (bad_qpack[i]), buf, sizeof (buf), &decoder) ==
		 HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED,
	       "invalid QPACK trailer %u", i);
  HTTP_TEST (parse_h3 (empty_qpack, 1, buf, sizeof (buf), &decoder) ==
	       HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED,
	     "truncated QPACK prefix");
  return 0;
}

static int
http_test_validation (vlib_main_t *vm)
{
  const char token_chars[] =
    "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const char reg_name_chars[] =
    "-._~!$&'()*+,;=0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const char *component_chars[] = { "", ":", ":@/", ":@/?" };
  u8 value[] = { 'x', 0, 'y' };
  u32 token_failure = ~0U, name_failure = ~0U;
  for (u32 byte = 0; byte < 256; byte++)
    {
      value[1] = byte;
      u8 expected = memchr (token_chars, byte, sizeof (token_chars) - 1) != 0;
      if (http_token_char_is_valid (byte) != expected ||
	  http_token_is_valid (value, sizeof (value)) != expected)
	token_failure = byte;
      expected = expected && !(byte >= 'A' && byte <= 'Z');
      if (hpack_header_name_is_valid (value, sizeof (value)) != expected)
	name_failure = byte;
    }
  HTTP_TEST (token_failure == ~0U, "all 256 token bytes (failure 0x%x)", token_failure);
  HTTP_TEST (name_failure == ~0U, "all 256 lowercase field-name bytes (failure 0x%x)",
	     name_failure);
  HTTP_TEST (!http_token_is_valid (value, 0) && !hpack_header_name_is_valid (value, 0),
	     "empty tokens and field names are invalid");

  const struct
  {
    const char *value;
    u8 has_continue;
  } expectations[] = {
    { "", 0 },
    { " , \t100-ConTinue \t,", 1 },
    { "100-continue=value", 0 },
    { "x-other=\"before, 100-continue, after\"", 0 },
    { "x-other=value; p=\"before, 100-continue, after\"", 0 },
    { "x-other=\"escaped\\\", 100-continue, text\"", 0 },
    { "x-other=\"escaped\\\", 100-continue, text\", 100-continue", 1 },
    { "x-other=\"escaped\\\\\", 100-continue", 1 },
    { "x-other=\"open, 100-continue, trailing escape\\", 0 },
  };
  for (u32 i = 0; i < ARRAY_LEN (expectations); i++)
    HTTP_TEST (http_expect_has_continue (expectations[i].value, strlen (expectations[i].value)) ==
		 expectations[i].has_continue,
	       "Expect value '%s'", expectations[i].value);

  u8 long_value[33];
  memset (long_value, 'x', sizeof (long_value));
  for (u32 component = 0; component < ARRAY_LEN (component_chars); component++)
    {
      u32 failed_byte = ~0U;
      for (u32 byte = 0; byte < 256; byte++)
	{
	  value[1] = byte;
	  long_value[15] = byte;
	  u8 expected =
	    memchr (reg_name_chars, byte, sizeof (reg_name_chars) - 1) ||
	    memchr (component_chars[component], byte, strlen (component_chars[component]));
	  int encoded = -1, long_encoded = -1;
	  int rv = http_validate_uri_component (value, sizeof (value), component, &encoded);
	  int long_rv =
	    http_validate_uri_component (long_value, sizeof (long_value), component, &long_encoded);
	  if ((rv == 0) != expected || long_rv != rv || long_encoded != encoded ||
	      (rv == 0 && encoded != 0))
	    failed_byte = byte;
	}
      HTTP_TEST (failed_byte == ~0U, "all 256 URI component %u bytes (failure 0x%x)", component,
		 failed_byte);
    }

  const struct
  {
    const char *text;
    u8 valid, encoded;
  } escaped[] = {
    { "plain", 1, 0 }, { "%00", 1, 1 }, { "%ff%2F%7e", 1, 1 }, { "x%3Ay", 1, 1 }, { "%", 0, 0 },
    { "%0", 0, 0 },    { "%0g", 0, 0 }, { "%g0", 0, 0 },       { "%%20", 0, 0 },
  };
  for (u32 i = 0; i < ARRAY_LEN (escaped); i++)
    for (u32 component = 0; component < ARRAY_LEN (component_chars); component++)
      {
	int encoded = -1;
	int rv = http_validate_uri_component ((u8 *) escaped[i].text, strlen (escaped[i].text),
					      component, &encoded);
	HTTP_TEST ((rv == 0) == escaped[i].valid &&
		     encoded == (escaped[i].valid ? escaped[i].encoded : -1),
		   "URI component %u percent syntax '%s'", component, escaped[i].text);
      }
  u8 target[] = "/path?query/?%2f";
  int encoded = 0;
  HTTP_TEST (http_validate_target_syntax (target, sizeof (target) - 1, 0, 0) != 0 &&
	       !http_validate_target_syntax (target, sizeof (target) - 1, 1, &encoded) && encoded,
	     "path and combined path/query delimiters remain distinct");

  for (u32 pos = 14; pos <= 16; pos++)
    {
      u8 target[37];
      u32 query;
      memset (target, 'x', sizeof (target));
      target[0] = '/';
      clib_memcpy_fast (target + pos, "%3F??%2F", 8);
      HTTP_TEST (!_http_validate_uri_component (target, sizeof (target), HTTP_URI_COMPONENT_QUERY,
						&encoded, &query) &&
		   encoded && query == pos + 3,
		 "find first literal query delimiter after escape at offset %u", pos);
      http_ctx_t req;
      http_set_target_path (&req, target, target, sizeof (target), query);
      HTTP_TEST (req.target_path_offset == 1 && req.target_path_len == query - 1 &&
		   req.target_query_offset == query + 1 &&
		   req.target_query_len == sizeof (target) - query - 1,
		 "split target with escape at offset %u", pos);
      target[pos + 2] = 'G';
      HTTP_TEST (_http_validate_uri_component (target, sizeof (target), HTTP_URI_COMPONENT_QUERY, 0,
					       &query) == -1,
		 "reject invalid escape at offset %u", pos);
    }

  const u8 empty_query[] = "/?";
  http_ctx_t req;
  http_set_target_path (&req, empty_query, empty_query, 2, 1);
  HTTP_TEST (req.target_path_offset == 1 && req.target_path_len == 0 &&
	       req.target_query_offset == 2 && req.target_query_len == 0,
	     "retain the offset of an empty query");

  const struct
  {
    const char *text;
    u32 consumed;
    u16 port;
    u8 valid;
  } ports[] = {
    { "", 0, 0, 0 },	      { "0", 1, 0, 1 },	     { "443", 3, 443, 1 },
    { "65535", 5, 65535, 1 }, { "65536", 0, 0, 0 },  { "00000000000000443", 17, 443, 1 },
    { "443/", 3, 443, 1 },    { "443x", 3, 443, 1 }, { "-1", 0, 0, 0 },
    { " 443", 0, 0, 0 },
  };
  for (u32 i = 0; i < ARRAY_LEN (ports); i++)
    {
      u8 *p = (u8 *) ports[i].text;
      u32 len = strlen (ports[i].text);
      u16 port;
      int rv = _http_parse_port (&p, p + len, &port);
      HTTP_TEST ((rv == 0) == ports[i].valid &&
		   (!ports[i].valid || (p == (u8 *) ports[i].text + ports[i].consumed &&
					clib_net_to_host_u16 (port) == ports[i].port)),
		 "port '%s' bounds, byte order and delimiter", ports[i].text);
      u8 *authority = format (0, "example.com:%s", ports[i].text);
      for (u32 required = 0; required < 2; required++)
	{
	  http_target_authority_t parsed;
	  u8 expected = len ? ports[i].valid && ports[i].consumed == len : !required;
	  u8 valid =
	    http_target_authority_parse (authority, vec_len (authority), required, 0, &parsed);
	  HTTP_TEST (valid == expected &&
		       (!valid || (parsed.has_port == (len != 0) && parsed.port == ports[i].port)),
		     "authority '%v' port policy %u", authority, required);
	}
      vec_free (authority);
    }
  return 0;
}

static int
http_test_path_iter (vlib_main_t *vm)
{
  const struct
  {
    const char *path;
    const char *segments[8];
    u8 encoded;
  } cases[] = {
    { "", { 0 }, 0 },
    { "/a//", { "", "a", "", "" }, 0 },
    { "0123456789abcde/", { "0123456789abcde", "" }, 0 },
    { "/%20/ab//12345678901%2F/yz/",
      { "", "%20", "ab", "", "12345678901%2F", "yz", "" },
      (1 << 1) | (1 << 4) },
    { "12345678901234%2F/a/bcdefghijklmnop/%25",
      { "12345678901234%2F", "a", "bcdefghijklmnop", "%25" },
      (1 << 0) | (1 << 3) },
  };

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      const char *path = cases[i].path;
      http_path_iter_t iter = http_path_iter_init ((const u8 *) path, strlen (path));
      http_path_segment_t segment;

      for (u32 j = 0; j < ARRAY_LEN (cases[i].segments) && cases[i].segments[j]; j++)
	{
	  const char *expected = cases[i].segments[j];
	  HTTP_TEST (http_path_iter_next (&iter, &segment) && segment.len == strlen (expected) &&
		       !memcmp (segment.data, expected, segment.len) &&
		       segment.is_encoded == ((cases[i].encoded >> j) & 1),
		     "path '%s' segment %u and encoding flag", path, j);
	}
      HTTP_TEST (!http_path_iter_next (&iter, &segment), "path '%s' iteration ends", path);
    }

  u8 data[] = "prea%2Fb%252F%00%ff";
  const u8 expected[] = { 'a', '/', 'b', '%', '2', 'F', 0, 0xff };
  u32 len = http_percent_decode_to (data, data + 3, sizeof (data) - 4);
  HTTP_TEST (len == sizeof (expected) && !memcmp (data, expected, len),
	     "decode overlapping buffers and preserve decoded bytes");
  return 0;
}

static int
http_test_schemes (vlib_main_t *vm)
{
  const char first_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const char later_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-.";
  u8 name[] = ":scheme", value[2] = { 'a', 'a' };
  for (u32 position = 0; position < 2; position++)
    {
      u32 failed_byte = ~0;
      for (u32 byte = 0; byte < 256; byte++)
	{
	  hpack_request_control_data_t cd = {};
	  value[0] = position ? 'a' : byte;
	  value[1] = byte;
	  const char *allowed = position ? later_chars : first_chars;
	  u8 expected = memchr (allowed, byte, strlen (allowed)) != 0;
	  hpack_error_t rv =
	    hpack_parse_req_pseudo_header (name, sizeof (name) - 1, value, position + 1, &cd);
	  if ((rv == HPACK_ERROR_NONE) != expected ||
	      (expected && cd.scheme != HTTP_URL_SCHEME_UNKNOWN))
	    {
	      failed_byte = byte;
	      break;
	    }
	}
      HTTP_TEST (
	failed_byte == ~0U,
	"scheme %s character: all 256 byte values classified before enum mapping (failure 0x%x)",
	position ? "continuation" : "initial", failed_byte);
    }

  static http2_error_t (*parse_h2) (u8 *, u32, u8 *, u32, hpack_request_control_data_t *,
				    http_field_line_t **, hpack_dynamic_table_t *);
  static http3_error_t (*parse_h3) (u8 *, u32, u8 *, u32, hpack_request_control_data_t *,
				    http_field_line_t **, qpack_decoder_ctx_t *);
  static void (*table_init) (hpack_dynamic_table_t *, u32);
  static void (*table_free) (hpack_dynamic_table_t *);
  parse_h2 = vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_request");
  parse_h3 = vlib_get_plugin_symbol ("http_plugin.so", "qpack_parse_request");
  table_init = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_init");
  table_free = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_free");
  const struct
  {
    const char *value;
    http_url_scheme_t scheme;
    u8 malformed;
  } cases[] = {
    { "http", HTTP_URL_SCHEME_HTTP, 0 },	{ "https", HTTP_URL_SCHEME_HTTPS, 0 },
    { "masque", HTTP_URL_SCHEME_MASQUE, 0 },	{ "HtTp", HTTP_URL_SCHEME_HTTP, 0 },
    { "HTTPS", HTTP_URL_SCHEME_HTTPS, 0 },	{ "MaSqUe", HTTP_URL_SCHEME_MASQUE, 0 },
    { "web+demo", HTTP_URL_SCHEME_UNKNOWN, 0 }, { "x", HTTP_URL_SCHEME_UNKNOWN, 0 },
    { "A0+.-", HTTP_URL_SCHEME_UNKNOWN, 0 },	{ "", HTTP_URL_SCHEME_UNKNOWN, 1 },
    { "1https", HTTP_URL_SCHEME_UNKNOWN, 1 },	{ "ht:tps", HTTP_URL_SCHEME_UNKNOWN, 1 },
    { "http_", HTTP_URL_SCHEME_UNKNOWN, 1 },	{ "https ", HTTP_URL_SCHEME_UNKNOWN, 1 },
    { "+http", HTTP_URL_SCHEME_UNKNOWN, 1 },	{ 0, HTTP_URL_SCHEME_UNKNOWN, 1 },
  };
  for (u32 qpack = 0; qpack < 2; qpack++)
    for (u32 i = 0; i < ARRAY_LEN (cases); i++)
      {
	u8 *input = 0, *buf = 0;
	http_field_line_t *headers = 0;
	hpack_request_control_data_t cd;
	hpack_dynamic_table_t table;
	qpack_decoder_ctx_t decoder = {};
	if (qpack)
	  {
	    vec_add1 (input, 0);
	    vec_add1 (input, 0);
	  }
	input = http_test_literal_field (input, ":method", "GET", qpack);
	if (cases[i].value)
	  input = http_test_literal_field (input, ":scheme", cases[i].value, qpack);
	input = http_test_literal_field (input, ":authority", "example.com", qpack);
	input = http_test_literal_field (input, ":path", "/", qpack);
	vec_validate (buf, 1023);
	table_init (&table, 4096);
	u32 rv = qpack ?
		   parse_h3 (input, vec_len (input), buf, vec_len (buf), &cd, &headers, &decoder) :
		   parse_h2 (input, vec_len (input), buf, vec_len (buf), &cd, &headers, &table);
	u32 no_error = qpack ? HTTP3_ERROR_NO_ERROR : HTTP2_ERROR_NO_ERROR;
	u32 message_error = qpack ? HTTP3_ERROR_MESSAGE_ERROR : HTTP2_ERROR_PROTOCOL_ERROR;
	if (rv == no_error && hpack_validate_request_pseudo_headers (&cd, 1))
	  rv = message_error;
	u8 ok = rv == (cases[i].malformed ? message_error : no_error) &&
		(cases[i].malformed || cd.scheme == cases[i].scheme);
	table_free (&table);
	vec_free (input);
	vec_free (buf);
	vec_free (headers);
	HTTP_TEST (ok, "%s scheme '%s': syntax and support classified independently (error %u)",
		   qpack ? "QPACK" : "HPACK", cases[i].value ? cases[i].value : "(missing)", rv);
      }
  return 0;
}

static int
http_test_pseudo_headers (vlib_main_t *vm)
{
  const struct
  {
    char *method, *scheme, *authority, *path, *protocol;
    u8 enable_connect, valid;
  } requests[] = {
    { "GET", "https", "example.com", "/", 0, 0, 1 },
    { "GET", "HTTPS", "example.com", "/?q=%2f", 0, 0, 1 },
    { "OPTIONS", "https", "example.com", "*", 0, 0, 1 },
    { "X-NEW", "new+scheme", 0, "/", 0, 0, 1 },
    { "CONNECT", 0, "example.com:443", 0, 0, 0, 1 },
    { "CONNECT", 0, "[::1]:443", 0, 0, 0, 1 },
    { "CONNECT", "https", "example.com", "/", "websocket", 1, 1 },
    { "CONNECT", "https", "example.com", "/", "unknown", 1, 1 },
    { "CONNECT", "https", "example.com", "/", "websocket", 0, 0 },
    { "CONNECT", 0, "example.com:443", "/", 0, 1, 0 },
    { "CONNECT", "https", "example.com:443", 0, 0, 1, 0 },
    { "CONNECT", "https", "example.com", 0, "websocket", 1, 0 },
    { "CONNECT", 0, "example.com", "/", "websocket", 1, 0 },
    { "CONNECT", 0, "example.com", 0, 0, 0, 0 },
    { "CONNECT", 0, "x", 0, 0, 0, 0 },
    { "CONNECT", 0, "", 0, 0, 0, 0 },
    { "CONNECT", 0, ":443", 0, 0, 0, 0 },
    { "GET", "https", "user@example.com", "/", 0, 0, 0 },
    { "GET", "https", "example.com", "relative", 0, 0, 0 },
    { "GET", "https", "example.com", "*", 0, 0, 0 },
    { "GET", "https", "example.com", "/#fragment", 0, 0, 0 },
    { "GET", "https", "example.com", "/%XX", 0, 0, 0 },
    { "GET", "https", "example.com", "/", "websocket", 1, 0 },
    { "GET", "1https", "example.com", "/", 0, 0, 0 },
    { "GET", "", "example.com", "/", 0, 0, 0 },
    { "GET", "https", "", "/", 0, 0, 0 },
    { "", "https", "example.com", "/", 0, 0, 0 },
    { 0, "https", "example.com", "/", 0, 0, 0 },
    { "CONNECT-UDP", "masque", "example.com:443", "/", 0, 0, 1 },
    { "CONNECT-UDP", 0, "example.com:443", "/", 0, 0, 0 },
  };
  const char *names[] = { ":method", ":scheme", ":authority", ":path", ":protocol" };
  for (u32 i = 0; i < ARRAY_LEN (requests); i++)
    {
      hpack_request_control_data_t cd = {};
      cd.method = HTTP_REQ_UNKNOWN;
      cd.scheme = HTTP_URL_SCHEME_UNKNOWN;
      const char *values[] = { requests[i].method, requests[i].scheme, requests[i].authority,
			       requests[i].path, requests[i].protocol };
      hpack_error_t rv = HPACK_ERROR_NONE;
      for (u32 j = 0; j < ARRAY_LEN (names); j++)
	if (values[j])
	  {
	    rv = hpack_parse_req_pseudo_header ((u8 *) names[j], strlen (names[j]),
						(u8 *) values[j], strlen (values[j]), &cd);
	    if (rv)
	      break;
	  }
      if (!rv)
	rv = hpack_validate_request_pseudo_headers (&cd, requests[i].enable_connect);
      HTTP_TEST ((rv == HPACK_ERROR_NONE) == requests[i].valid,
		 "request pseudo-header presence/value rules, case %u", i);
    }

  const struct
  {
    u32 path_len, query_len;
    hpack_error_t expected;
  } target_lengths[] = {
    { UINT16_MAX, 0, HPACK_ERROR_NONE },
    { UINT16_MAX, UINT16_MAX, HPACK_ERROR_NONE },
    { UINT16_MAX + 1, 0, HPACK_ERROR_PROTOCOL },
    { 1, UINT16_MAX + 1, HPACK_ERROR_PROTOCOL },
  };
  for (u32 i = 0; i < ARRAY_LEN (target_lengths); i++)
    {
      u32 path_len = target_lengths[i].path_len, query_len = target_lengths[i].query_len;
      u32 len = 1 + path_len + (query_len ? 1 + query_len : 0);
      u8 *target = 0;
      vec_validate_init_empty (target, len - 1, 'a');
      target[0] = '/';
      if (query_len)
	target[1 + path_len] = '?';
      hpack_request_control_data_t cd = {
	.parsed_bitmap = HPACK_PSEUDO_HEADER_METHOD_PARSED | HPACK_PSEUDO_HEADER_SCHEME_PARSED |
			 HPACK_PSEUDO_HEADER_AUTHORITY_PARSED | HPACK_PSEUDO_HEADER_PATH_PARSED,
	.method = HTTP_REQ_GET,
	.scheme = HTTP_URL_SCHEME_HTTPS,
	.authority = (u8 *) "example.com",
	.authority_len = sizeof ("example.com") - 1,
	.path = target,
	.path_len = len,
      };
      hpack_error_t rv = hpack_validate_request_pseudo_headers (&cd, 0);
      vec_free (target);
      HTTP_TEST (rv == target_lengths[i].expected, "target with path length %u and query length %u",
		 path_len, query_len);
    }

  static http2_error_t (*parse_h2) (u8 *, u32, u8 *, u32, hpack_response_control_data_t *,
				    http_field_line_t **, hpack_dynamic_table_t *);
  static http3_error_t (*parse_h3) (u8 *, u32, u8 *, u32, hpack_response_control_data_t *,
				    http_field_line_t **, qpack_decoder_ctx_t *);
  static void (*table_init) (hpack_dynamic_table_t *, u32);
  static void (*table_free) (hpack_dynamic_table_t *);
  parse_h2 = vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_response");
  parse_h3 = vlib_get_plugin_symbol ("http_plugin.so", "qpack_parse_response");
  table_init = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_init");
  table_free = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_free");
  const struct
  {
    char *name, *value, *extra_name, *extra_value;
    u16 status_code;
    u8 bad_index;
    u8 missing_status;
  } responses[] = {
    { ":status", "200", 0, 0, 200, 0 },
    { ":status", "100", 0, 0, 100, 0 },
    { ":status", "103", 0, 0, 103, 0 },
    { ":status", "199", 0, 0, 199, 0 },
    { ":status", "599", "server", "", 599, 0 },
    { .missing_status = 1 },
    { .name = "server", .value = "", .missing_status = 1 },
    { ":status", "", 0, 0, 0, 0 },
    { ":status", "20", 0, 0, 0, 0 },
    { ":status", "2000", 0, 0, 0, 0 },
    { ":status", "2x0", 0, 0, 0, 0 },
    { ":status", "099", 0, 0, 0, 0 },
    { ":status", "600", 0, 0, 0, 0 },
    { ":status", "101", 0, 0, 0, 0 },
    { ":status", "200", ":status", "200", 0, 0 },
    { ":status", "200", ":method", "GET", 0, 0 },
    { ":method", "GET", 0, 0, 0, 0 },
    { ":foobar", "200", 0, 0, 0, 0 },
    { ":abcdefgh", "", 0, 0, 0, 0 },
    { "server", "", ":status", "200", 0, 0 },
    { ":foobar", "200", 0, 0, 0, 1 },
  };
  for (u32 qpack = 0; qpack < 2; qpack++)
    for (u32 i = 0; i < ARRAY_LEN (responses); i++)
      {
	u8 *input = 0, *buf = 0;
	http_field_line_t *headers = 0;
	hpack_response_control_data_t cd;
	hpack_dynamic_table_t table;
	qpack_decoder_ctx_t decoder = {};
	vec_validate (input, 1);
	vec_reset_length (input);
	vec_validate (buf, 1023);
	if (qpack)
	  {
	    vec_add1 (input, 0);
	    vec_add1 (input, 0);
	  }
	if (responses[i].name)
	  input = http_test_literal_field (input, responses[i].name, responses[i].value, qpack);
	if (responses[i].extra_name)
	  input = http_test_literal_field (input, responses[i].extra_name, responses[i].extra_value,
					   qpack);
	if (responses[i].bad_index)
	  {
	    vec_add1 (input, qpack ? 0xff : 0x80);
	    if (qpack)
	      vec_add1 (input, 0x24);
	  }
	table_init (&table, 4096);
	u32 rv = qpack ?
		   parse_h3 (input, vec_len (input), buf, vec_len (buf), &cd, &headers, &decoder) :
		   parse_h2 (input, vec_len (input), buf, vec_len (buf), &cd, &headers, &table);
	/* QPACK rejects a field section with only its prefix. */
	u8 decoded = responses[i].status_code ||
		     (responses[i].missing_status && (!qpack || responses[i].name));
	u32 expected;
	if (decoded)
	  expected = qpack ? HTTP3_ERROR_NO_ERROR : HTTP2_ERROR_NO_ERROR;
	else if (responses[i].bad_index)
	  expected = qpack ? HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED : HTTP2_ERROR_COMPRESSION_ERROR;
	else
	  expected = qpack ? HTTP3_ERROR_MESSAGE_ERROR : HTTP2_ERROR_PROTOCOL_ERROR;
	table_free (&table);
	vec_free (input);
	vec_free (buf);
	vec_free (headers);
	HTTP_TEST (rv == expected, "%s response pseudo-header case %u: %u, expected %u",
		   qpack ? "QPACK" : "HPACK", i, rv, expected);
	if (decoded)
	  {
	    u16 bitmap = responses[i].status_code ? HPACK_PSEUDO_HEADER_STATUS_PARSED : 0;
	    HTTP_TEST (cd.parsed_bitmap == bitmap && cd.wire_status == responses[i].status_code,
		       "%s decoded status %u with bitmap 0x%x", qpack ? "QPACK" : "HPACK",
		       cd.wire_status, cd.parsed_bitmap);
	  }
      }
  return 0;
}

static int
http_test_hpack (vlib_main_t *vm)
{
  if (http_test_validation (vm))
    return 1;
  if (http_test_schemes (vm))
    return 1;
  if (http_test_pseudo_headers (vm))
    return 1;
  vlib_cli_output (vm, "method syntax and mapping");

  hpack_request_control_data_t method_cd;
  hpack_error_t method_rv;
  u8 method_name[] = ":method";
  u8 method_value[] = "X?Y";
  const char token_chars[] =
    "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

  /* Exercise every byte inside a method, including NUL and non-ASCII. */
  for (u32 i = 0; i < 256; i++)
    {
      method_value[1] = i;
      clib_memset (&method_cd, 0, sizeof (method_cd));
      method_rv = hpack_parse_req_pseudo_header (
	method_name, sizeof (method_name) - 1, method_value, sizeof (method_value) - 1, &method_cd);
      u8 valid = memchr (token_chars, i, sizeof (token_chars) - 1) != 0;
      HTTP_TEST (method_rv == (valid ? HPACK_ERROR_NONE : HPACK_ERROR_PROTOCOL),
		 "method containing byte 0x%02x: %s", i, valid ? "valid" : "invalid");
      if (valid)
	HTTP_TEST (method_cd.method == HTTP_REQ_UNKNOWN, "valid extension method");
    }
  clib_memset (&method_cd, 0, sizeof (method_cd));
  method_rv = hpack_parse_req_pseudo_header (method_name, sizeof (method_name) - 1, method_value, 0,
					     &method_cd);
  HTTP_TEST (method_rv == HPACK_ERROR_PROTOCOL, "empty method is invalid");

#define _(sym, str)                                                                                \
  clib_memset (&method_cd, 0, sizeof (method_cd));                                                 \
  method_rv = hpack_parse_req_pseudo_header (method_name, sizeof (method_name) - 1, (u8 *) str,    \
					     sizeof (str) - 1, &method_cd);                        \
  HTTP_TEST (method_rv == HPACK_ERROR_NONE && method_cd.method == HTTP_REQ_##sym,                  \
	     "method mapping: %s", str);
  foreach_http_method
#undef _

    vlib_cli_output (vm, "hpack_decode_int");

  u8 *pos, *end, *input = 0;
  uword value;
#define TEST(i, pl, e)                                                                             \
  vec_validate (input, sizeof (i) - 2);                                                            \
  memcpy (input, i, sizeof (i) - 1);                                                               \
  pos = input;                                                                                     \
  end = vec_end (input);                                                                           \
  value = hpack_decode_int (&pos, end, (u8) pl);                                                   \
  HTTP_TEST ((value == (uword) e && pos == end), "%U with prefix length %u is %wu",                \
	     format_hex_bytes, input, vec_len (input), (u8) pl, value);                            \
  vec_free (input);

  TEST ("\x00", 8, 0);
  TEST ("\x2A", 8, 42);
  TEST ("\x72", 4, 2);
  TEST ("\x7F\x00", 7, 127);
  TEST ("\x7F\x01", 7, 128);
  TEST ("\x9F\x9A\x0A", 5, 1337);
  TEST ("\xFF\x80\x01", 7, 255);
  /* max value to decode is CLIB_WORD_MAX, CLIB_UWORD_MAX is error */
  TEST ("\x7F\x80\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x7F", 7, CLIB_WORD_MAX);

#undef TEST

#define N_TEST(i, pl)                                                         \
  vec_validate (input, sizeof (i) - 2);                                       \
  memcpy (input, i, sizeof (i) - 1);                                          \
  pos = input;                                                                \
  end = vec_end (input);                                                      \
  value = hpack_decode_int (&pos, end, (u8) pl);                              \
  HTTP_TEST ((value == HPACK_INVALID_INT),                                    \
	     "%U with prefix length %u should be invalid", format_hex_bytes,  \
	     input, vec_len (input), (u8) pl);                                \
  vec_free (input);

  /* incomplete */
  N_TEST ("\x7F", 7);
  N_TEST ("\x0F\xFF\xFF", 4);
  /* overflow */
  N_TEST ("\x0F\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00", 4);
  N_TEST ("\x0F\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00", 4);

#undef N_TEST

  vlib_cli_output (vm, "hpack_encode_int");

  u8 *buf = 0;
  u8 *p;

#define TEST(v, pl, e)                                                                             \
  vec_validate_init_empty (buf, 15, 0);                                                            \
  p = hpack_encode_int (buf, v, (u8) pl);                                                          \
  HTTP_TEST (((p - buf) == (sizeof (e) - 1) && !memcmp (buf, e, p - buf)),                         \
	     "%wu with prefix length %u is encoded as %U", (uword) (v), (u8) pl, format_hex_bytes, \
	     buf, (int) (p - buf));                                                                \
  vec_free (buf);

  TEST (0, 8, "\x00");
  TEST (2, 4, "\x02");
  TEST (42, 8, "\x2A");
  TEST (127, 7, "\x7F\x00");
  TEST (128, 7, "\x7F\x01");
  TEST (255, 7, "\x7F\x80\x01");
  TEST (1337, 5, "\x1F\x9A\x0A");
  TEST (CLIB_WORD_MAX, 7, "\x7F\x80\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x7F");
#undef TEST

  vlib_cli_output (vm, "hpack_decode_string");

  static hpack_error_t (*_hpack_decode_string) (u8 * *src, u8 * end, u8 * *buf,
						uword * buf_len);
  _hpack_decode_string =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_decode_string");

  u8 *bp;
  uword blen, len;
  hpack_error_t rv;

#define TEST(i, e)                                                            \
  vec_validate (input, sizeof (i) - 2);                                       \
  memcpy (input, i, sizeof (i) - 1);                                          \
  pos = input;                                                                \
  vec_validate_init_empty (buf, 63, 0);                                       \
  bp = buf;                                                                   \
  blen = vec_len (buf);                                                       \
  rv = _hpack_decode_string (&pos, vec_end (input), &bp, &blen);              \
  len = vec_len (buf) - blen;                                                 \
  HTTP_TEST ((len == strlen (e) && !memcmp (buf, e, len) &&                   \
	      pos == vec_end (input) && bp == buf + len &&                    \
	      rv == HPACK_ERROR_NONE),                                        \
	     "%U is decoded as %U", format_hex_bytes, input, vec_len (input), \
	     format_http_bytes, buf, len);                                    \
  vec_free (input);                                                           \
  vec_free (buf);

  /* raw coding */
  TEST ("\x07private", "private");
  /* Huffman coding */
  TEST ("\x85\xAE\xC3\x77\x1A\x4B", "private");
  TEST ("\x86\xA8\xEB\x10\x64\x9C\xBF", "no-cache");
  TEST ("\x8C\xF1\xE3\xC2\xE5\xF2\x3A\x6B\xA0\xAB\x90\xF4\xFF",
	"www.example.com");
  TEST ("\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04\x0B\x81\x66"
	"\xE0\x82\xA6\x2D\x1B\xFF",
	"Mon, 21 Oct 2013 20:13:21 GMT")
  TEST ("\xAD\x94\xE7\x82\x1D\xD7\xF2\xE6\xC7\xB3\x35\xDF\xDF\xCD\x5B\x39\x60"
	"\xD5\xAF\x27\x08\x7F\x36\x72\xC1\xAB\x27\x0F\xB5\x29\x1F\x95\x87\x31"
	"\x60\x65\xC0\x03\xED\x4E\xE5\xB1\x06\x3D\x50\x07",
	"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1");
  TEST ("\x8A\x9C\xB4\x50\x75\x3C\x1E\xCA\x24\xFE\x3F", "hello world!")
  TEST ("\x8A\xFF\xFE\x03\x18\xC6\x31\x8C\x63\x18\xC7", "\\aaaaaaaaaaaa");
  TEST ("\x8C\x1F\xFF\xF0\x18\xC6\x31\x80\x03\x18\xC6\x31\x8F",
	"a\\aaaaa00aaaaaaa");
  TEST ("\x87\x1F\xFF\xF0\xFF\xFE\x11\xFF", "a\\\\b");
  TEST ("\x84\x1F\xF9\xFE\xA3", "a?'b");
  TEST ("\x84\x1F\xFA\xFF\x23", "a'?b");
  TEST ("\x8D\x1F\xFF\xFF\xFF\x0C\x63\x18\xC0\x01\x8C\x63\x18\xC7",
	"\x61\xF9\x61\x61\x61\x61\x61\x30\x30\x61\x61\x61\x61\x61\x61\x61")
#undef TEST

#define N_TEST(i, e)                                                          \
  vec_validate (input, sizeof (i) - 2);                                       \
  memcpy (input, i, sizeof (i) - 1);                                          \
  pos = input;                                                                \
  vec_validate_init_empty (buf, 15, 0);                                       \
  bp = buf;                                                                   \
  blen = vec_len (buf);                                                       \
  rv = _hpack_decode_string (&pos, vec_end (input), &bp, &blen);              \
  HTTP_TEST ((rv == e), "%U should be invalid (%U)", format_hex_bytes, input, \
	     vec_len (input), format_http2_error, rv);                        \
  vec_free (input);                                                           \
  vec_free (buf);

  /* incomplete */
  N_TEST ("\x87", HPACK_ERROR_COMPRESSION);
  N_TEST ("\x07priv", HPACK_ERROR_COMPRESSION);
  /* invalid length */
  N_TEST ("\x7Fprivate", HPACK_ERROR_COMPRESSION);
  /* invalid EOF */
  N_TEST ("\x81\x8C", HPACK_ERROR_COMPRESSION);
  N_TEST ("\x84\xFF\xFF\xFF\xFF", HPACK_ERROR_COMPRESSION);
  N_TEST ("\x98\xDC\x53\xFF\xFF\xFF\xDF\xFF\xFF\xFF\x14\xFF\xFF\xFF\xF7\xFF"
	  "\xFF\xFF\xC5\x3F\xFF\xFF\xFD\xFF\xFF",
	  HPACK_ERROR_COMPRESSION);
  /* not enough space for decoding */
  N_TEST ("\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04\x0B\x81\x66"
	  "\xE0\x82\xA6\x2D\x1B\xFF",
	  HPACK_ERROR_NO_SPACE);
#undef N_TEST

  vlib_cli_output (vm, "hpack_encode_string");

  static u8 *(*_hpack_encode_string) (u8 * dst, const u8 *value,
				      uword value_len);
  _hpack_encode_string =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_encode_string");

#define TEST(i, e)                                                                                 \
  vec_validate (input, sizeof (i) - 2);                                                            \
  memcpy (input, i, sizeof (i) - 1);                                                               \
  pos = input;                                                                                     \
  vec_validate_init_empty (buf, 63, 0);                                                            \
  p = _hpack_encode_string (buf, input, vec_len (input));                                          \
  HTTP_TEST (((p - buf) == (sizeof (e) - 1) && !memcmp (buf, e, p - buf)), "%v is encoded as %U",  \
	     input, format_hex_bytes, buf, (int) (p - buf));                                       \
  vec_free (input);                                                                                \
  vec_free (buf);

  /* Huffman coding */
  TEST ("private", "\x85\xAE\xC3\x77\x1A\x4B");
  TEST ("no-cache", "\x86\xA8\xEB\x10\x64\x9C\xBF");
  TEST ("www.example.com",
	"\x8C\xF1\xE3\xC2\xE5\xF2\x3A\x6B\xA0\xAB\x90\xF4\xFF");
  TEST ("Mon, 21 Oct 2013 20:13:21 GMT",
	"\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04\x0B\x81\x66"
	"\xE0\x82\xA6\x2D\x1B\xFF")
  TEST ("foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
	"\xAD\x94\xE7\x82\x1D\xD7\xF2\xE6\xC7\xB3\x35\xDF\xDF\xCD\x5B\x39\x60"
	"\xD5\xAF\x27\x08\x7F\x36\x72\xC1\xAB\x27\x0F\xB5\x29\x1F\x95\x87\x31"
	"\x60\x65\xC0\x03\xED\x4E\xE5\xB1\x06\x3D\x50\x07");
  TEST ("hello world!", "\x8A\x9C\xB4\x50\x75\x3C\x1E\xCA\x24\xFE\x3F")
  TEST ("\\aaaaaaaaaaaa", "\x8A\xFF\xFE\x03\x18\xC6\x31\x8C\x63\x18\xC7");
  /* raw coding */
  TEST ("[XZ]", "\x4[XZ]");
#undef TEST

  vlib_cli_output (vm, "hpack_decode_header");

  static hpack_header_decoder_fn *_hpack_decode_header;

  _hpack_decode_header =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_decode_header");

  static void (*_hpack_dynamic_table_init) (hpack_dynamic_table_t * table,
					    u32 max_size);

  _hpack_dynamic_table_init =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_init");

  static void (*_hpack_dynamic_table_free) (hpack_dynamic_table_t * table);

  _hpack_dynamic_table_free =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_free");

  u32 name_len, value_len;
  hpack_dynamic_table_t table;
  u8 never_index;

  _hpack_dynamic_table_init (&table, 128);

#define TEST(i, e_name, e_value, dt_size, e_never_index)                                           \
  vec_validate (input, sizeof (i) - 2);                                                            \
  memcpy (input, i, sizeof (i) - 1);                                                               \
  pos = input;                                                                                     \
  vec_validate_init_empty (buf, 63, 0);                                                            \
  bp = buf;                                                                                        \
  blen = vec_len (buf);                                                                            \
  never_index = 0;                                                                                 \
  rv = _hpack_decode_header (&pos, vec_end (input), &bp, &blen, &name_len, &value_len, &table,     \
			     &never_index);                                                        \
  len = vec_len (buf) - blen;                                                                      \
  HTTP_TEST ((rv == HPACK_ERROR_NONE && table.used == (dt_size) && name_len == strlen (e_name) &&  \
	      value_len == strlen (e_value) && !memcmp (buf, e_name, name_len) &&                  \
	      !memcmp (buf + name_len, e_value, value_len) &&                                      \
	      vec_len (buf) == (blen + name_len + value_len) && pos == vec_end (input) &&          \
	      bp == buf + name_len + value_len && (e_never_index) == never_index),                 \
	     "%U is decoded as '%U: %U'", format_hex_bytes, input, vec_len (input),                \
	     format_http_bytes, buf, (uword) name_len, format_http_bytes, buf + name_len,          \
	     (uword) value_len);                                                                   \
  vec_free (input);                                                                                \
  vec_free (buf);

  /* C.2.1. Literal Header Field with Indexing */
  TEST ("\x40\x0A\x63\x75\x73\x74\x6F\x6D\x2D\x6B\x65\x79\x0D\x63\x75\x73\x74"
	"\x6F\x6D\x2D\x68\x65\x61\x64\x65\x72",
	"custom-key", "custom-header", 55, 0);
  /* C.2.2. Literal Header Field without Indexing */
  TEST ("\x04\x0C\x2F\x73\x61\x6D\x70\x6C\x65\x2F\x70\x61\x74\x68", ":path", "/sample/path", 55, 0);
  /* C.2.3. Literal Header Field Never Indexed */
  TEST ("\x10\x08\x70\x61\x73\x73\x77\x6F\x72\x64\x06\x73\x65\x63\x72\x65\x74", "password",
	"secret", 55, 1);
  /* C.2.4. Indexed Header Field */
  TEST ("\x82", ":method", "GET", 55, 0);
  TEST ("\xBE", "custom-key", "custom-header", 55, 0);
  /* Literal Header Field with Indexing - enough space in dynamic table */
  TEST ("\x41\x0F\x77\x77\x77\x2E\x65\x78\x61\x6D\x70\x6C\x65\x2E\x63\x6F\x6D", ":authority",
	"www.example.com", 112, 0);
  /* verification */
  TEST ("\xBE", ":authority", "www.example.com", 112, 0);
  TEST ("\xBF", "custom-key", "custom-header", 112, 0);
  /* Literal Header Field with Indexing - eviction */
  TEST ("\x58\x08\x6E\x6F\x2D\x63\x61\x63\x68\x65", "cache-control", "no-cache", 110, 0);
  /* verification */
  TEST ("\xBE", "cache-control", "no-cache", 110, 0);
  TEST ("\xBF", ":authority", "www.example.com", 110, 0);
  /* Literal Header Field with Indexing - eviction */
  TEST ("\x40\x0A\x63\x75\x73\x74\x6F\x6D\x2D\x6B\x65\x79\x0D\x63\x75\x73\x74"
	"\x6F\x6D\x2D\x68\x65\x61\x64\x65\x72",
	"custom-key", "custom-header", 108, 0);
  /* verification */
  TEST ("\xBE", "custom-key", "custom-header", 108, 0);
  TEST ("\xBF", "cache-control", "no-cache", 108, 0);
  /* Literal Header Field with Indexing - eviction */
  TEST ("\x41\x0F\x77\x77\x77\x2E\x65\x78\x61\x6D\x70\x6C\x65\x2E\x63\x6F\x6D", ":authority",
	"www.example.com", 112, 0);
  /* verification */
  TEST ("\xBE", ":authority", "www.example.com", 112, 0);
  TEST ("\xBF", "custom-key", "custom-header", 112, 0);
  /* Literal Header Field with Indexing - eviction with reference */
  TEST ("\x7F\x00\x0C\x63\x75\x73\x74\x6F\x6D\x2D\x76\x61\x6C\x75\x65", "custom-key",
	"custom-value", 111, 0);
  /* verification */
  TEST ("\xBE", "custom-key", "custom-value", 111, 0);
  TEST ("\xBF", ":authority", "www.example.com", 111, 0);
#undef TEST

  _hpack_dynamic_table_free (&table);

  vlib_cli_output (vm, "hpack_parse_request");

  int result;
  /* C.3. Request Examples without Huffman Coding */
  _hpack_dynamic_table_init (&table, HPACK_DEFAULT_HEADER_TABLE_SIZE);
  result = http_test_parse_request (
    http_token_lit ("\x82\x86\x84\x41\x0F\x77\x77\x77\x2E\x65\x78\x61"
		    "\x6D\x70\x6C\x65\x2E\x63\x6F\x6D"),
    http_token_lit (
      "\x82\x86\x84\xBE\x58\x08\x6E\x6F\x2D\x63\x61\x63\x68\x65"),
    http_token_lit (
      "\x82\x87\x85\xBF\x40\x0A\x63\x75\x73\x74\x6F\x6D\x2D\x6B"
      "\x65\x79\x0C\x63\x75\x73\x74\x6F\x6D\x2D\x76\x61\x6C\x75\x65"),
    &table);
  _hpack_dynamic_table_free (&table);
  HTTP_TEST ((result == 0), "request without Huffman Coding (result=%d)",
	     result);
  /* C.4. Request Examples with Huffman Coding */
  _hpack_dynamic_table_init (&table, HPACK_DEFAULT_HEADER_TABLE_SIZE);
  result = http_test_parse_request (
    http_token_lit (
      "\x82\x86\x84\x41\x8C\xF1\xE3\xC2\xE5\xF2\x3A\x6B\xA0\xAB\x90\xF4\xFF"),
    http_token_lit ("\x82\x86\x84\xBE\x58\x86\xA8\xEB\x10\x64\x9C\xBF"),
    http_token_lit ("\x82\x87\x85\xBF\x40\x88\x25\xA8\x49\xE9\x5B\xA9\x7D\x7F"
		    "\x89\x25\xA8\x49\xE9\x5B\xB8\xE8\xB4\xBF"),
    &table);
  _hpack_dynamic_table_free (&table);
  HTTP_TEST ((result == 0), "request with Huffman Coding (result=%d)", result);

  vlib_cli_output (vm, "hpack_parse_response");

  /* C.5. Response Examples without Huffman Coding */
  _hpack_dynamic_table_init (&table, 256);
  result = http_test_parse_response (
    http_token_lit (
      "\x48\x03\x33\x30\x32\x58\x07\x70\x72\x69\x76\x61\x74\x65"
      "\x61\x1D\x4D\x6F\x6E\x2C\x20\x32\x31\x20\x4F\x63\x74\x20\x32\x30\x31"
      "\x33\x20\x32\x30\x3A\x31\x33\x3A\x32\x31\x20\x47\x4D\x54\x6E\x17\x68"
      "\x74\x74\x70\x73\x3A\x2F\x2F\x77\x77\x77\x2E\x65\x78\x61\x6D\x70\x6C"
      "\x65\x2E\x63\x6F\x6D"),
    http_token_lit ("\x48\x03\x33\x30\x37\xC1\xC0\xBF"),
    http_token_lit (
      "\x88\xC1\x61\x1D\x4D\x6F\x6E\x2C\x20\x32\x31\x20\x4F\x63\x74\x20\x32"
      "\x30\x31\x33\x20\x32\x30\x3A\x31\x33\x3A\x32\x32\x20\x47\x4D\x54\xC0"
      "\x5A\x04\x67\x7A\x69\x70\x77\x38\x66\x6F\x6F\x3D\x41\x53\x44\x4A\x4B"
      "\x48\x51\x4B\x42\x5A\x58\x4F\x51\x57\x45\x4F\x50\x49\x55\x41\x58\x51"
      "\x57\x45\x4F\x49\x55\x3B\x20\x6D\x61\x78\x2D\x61\x67\x65\x3D\x33\x36"
      "\x30\x30\x3B\x20\x76\x65\x72\x73\x69\x6F\x6E\x3D\x31"),
    &table);
  _hpack_dynamic_table_free (&table);
  HTTP_TEST ((result == 0), "response without Huffman Coding (result=%d)",
	     result);

  /* C.6. Response Examples with Huffman Coding */
  _hpack_dynamic_table_init (&table, 256);
  result = http_test_parse_response (
    http_token_lit ("\x48\x82\x64\x02\x58\x85\xAE\xC3\x77\x1A\x4B\x61\x96\xD0"
		    "\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04\x0B\x81"
		    "\x66\xE0\x82\xA6\x2D\x1B\xFF\x6E\x91\x9D\x29\xAD\x17\x18"
		    "\x63\xC7\x8F\x0B\x97\xC8\xE9\xAE\x82\xAE\x43\xD3"),
    http_token_lit ("\x48\x83\x64\x0E\xFF\xC1\xC0\xBF"),
    http_token_lit (
      "\x88\xC1\x61\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04"
      "\x0B\x81\x66\xE0\x84\xA6\x2D\x1B\xFF\xC0\x5A\x83\x9B\xD9\xAB\x77\xAD"
      "\x94\xE7\x82\x1D\xD7\xF2\xE6\xC7\xB3\x35\xDF\xDF\xCD\x5B\x39\x60\xD5"
      "\xAF\x27\x08\x7F\x36\x72\xC1\xAB\x27\x0F\xB5\x29\x1F\x95\x87\x31\x60"
      "\x65\xC0\x03\xED\x4E\xE5\xB1\x06\x3D\x50\x07"),
    &table);
  _hpack_dynamic_table_free (&table);
  HTTP_TEST ((result == 0), "response with Huffman Coding (result=%d)",
	     result);

  static http2_error_t (*parse_response) (
    u8 *src, u32 src_len, u8 *dst, u32 dst_len, hpack_response_control_data_t *control_data,
    http_field_line_t **headers, hpack_dynamic_table_t *dynamic_table);
  hpack_response_control_data_t response_data;
  http_field_line_t *response_headers = 0;
  u8 leading_update[] = { 0x3f, 0x61, 0x88 }; /* Set table size to 128, then :status. */
  u8 late_update[] = { 0x88, 0x20, 0x90 };    /* :status, size update, accept-encoding. */
  u8 response_fields[] = { 0x88, 0x90 };      /* :status, accept-encoding. */
  u8 response_buf[64];
  http2_error_t response_error;

  parse_response = vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_response");
  _hpack_dynamic_table_init (&table, 256);
  response_error =
    parse_response (leading_update, sizeof (leading_update), response_buf, sizeof (response_buf),
		    &response_data, &response_headers, &table);
  HTTP_TEST (response_error == HTTP2_ERROR_NO_ERROR && table.size == 128,
	     "response accepts a leading table size update");
  response_error =
    parse_response (late_update, sizeof (late_update), response_buf, sizeof (response_buf),
		    &response_data, &response_headers, &table);
  HTTP_TEST (response_error == HTTP2_ERROR_COMPRESSION_ERROR && table.size == 128,
	     "response rejects a table size update after :status");
  response_error = parse_response (response_fields, sizeof (response_fields), response_buf, 16,
				   &response_data, &response_headers, &table);
  HTTP_TEST (response_error == HTTP2_ERROR_DECODED_HEADER_LIMIT,
	     "response exceeds the decoded header size limit");
  _hpack_dynamic_table_free (&table);
  vec_free (response_headers);

  vlib_cli_output (vm, "hpack_serialize_response");

  hpack_response_control_data_t resp_cd = {};
  u8 *server_name;
  u8 *date;

  static void (*_hpack_serialize_response) (
    u8 * app_headers, u32 app_headers_len,
    hpack_response_control_data_t * control_data, u8 * *dst);

  _hpack_serialize_response =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_serialize_response");

  server_name = format (0, "http unit tests");
  date = format (0, "Mon, 21 Oct 2013 20:13:21 GMT");

  vec_validate (buf, 127);
  vec_reset_length (buf);
  resp_cd.sc = HTTP_STATUS_GATEWAY_TIMEOUT;
  resp_cd.server_name = server_name;
  resp_cd.server_name_len = vec_len (server_name);
  resp_cd.date = date;
  resp_cd.date_len = vec_len (date);
  u8 expected1[] =
    "\x08\x03\x35\x30\x34\x0F\x27\x8B\x9D\x29\xAD\x4B\x6A\x32\x54\x49\x50\x94"
    "\x7F\x0F\x12\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04\x0B"
    "\x81\x66\xE0\x82\xA6\x2D\x1B\xFF";
  _hpack_serialize_response (0, 0, &resp_cd, &buf);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected1) - 1) &&
	      !memcmp (buf, expected1, sizeof (expected1) - 1)),
	     "response encoded as %U", format_hex_bytes, buf, vec_len (buf));
  vec_reset_length (buf);

  resp_cd.sc = HTTP_STATUS_OK;
  resp_cd.content_len = 1024;
  resp_cd.send_content_length = 1;
  http_headers_ctx_t headers;
  u8 *headers_buf = 0;
  vec_validate (headers_buf, 127);
  http_init_headers_ctx (&headers, headers_buf, vec_len (headers_buf));
  http_add_header (&headers, HTTP_HEADER_CONTENT_TYPE,
		   http_token_lit ("text/plain"));
  http_add_header (&headers, HTTP_HEADER_CACHE_STATUS,
		   http_token_lit ("ExampleCache; hit"));
  http_add_custom_header (&headers, http_token_lit ("sandwich"),
			  http_token_lit ("spam"));
  u8 expected2[] =
    "\x88\x0F\x27\x8B\x9D\x29\xAD\x4B\x6A\x32\x54\x49\x50\x94\x7F\x0F\x12\x96"
    "\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04\x0B\x81\x66\xE0\x82"
    "\xA6\x2D\x1B\xFF\x0F\x0D\x83\x08\x04\xD7\x0F\x10\x87\x49\x7C\xA5\x8A\xE8"
    "\x19\xAA\x00\x88\x20\xC9\x39\x56\x42\x46\x9B\x51\x8D\xC1\xE4\x74\xD7\x41"
    "\x6F\x0C\x93\x97\xED\x49\xCC\x9F\x00\x86\x40\xEA\x93\xC1\x89\x3F\x83\x45"
    "\x63\xA7";
  _hpack_serialize_response (headers_buf, headers.tail_offset, &resp_cd, &buf);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected2) - 1) &&
	      !memcmp (buf, expected2, sizeof (expected2) - 1)),
	     "response encoded as %U", format_hex_bytes, buf, vec_len (buf));
  vec_reset_length (buf);
  vec_free (headers_buf);
  vec_free (date);

  vlib_cli_output (vm, "hpack_serialize_request");

  hpack_request_control_data_t req_cd;
  u8 *authority, *path;

  static void (*_hpack_serialize_request) (
    u8 * app_headers, u32 app_headers_len,
    hpack_request_control_data_t * control_data, u8 * *dst);

  _hpack_serialize_request =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_serialize_request");

  authority = format (0, "www.example.com");
  path = format (0, "/");

  vec_validate (buf, 127);
  vec_reset_length (buf);

  req_cd.method = HTTP_REQ_GET;
  req_cd.parsed_bitmap = HPACK_PSEUDO_HEADER_SCHEME_PARSED;
  req_cd.scheme = HTTP_URL_SCHEME_HTTP;
  req_cd.parsed_bitmap |= HPACK_PSEUDO_HEADER_PATH_PARSED;
  req_cd.path = path;
  req_cd.path_len = vec_len (path);
  req_cd.parsed_bitmap |= HPACK_PSEUDO_HEADER_AUTHORITY_PARSED;
  req_cd.authority = authority;
  req_cd.authority_len = vec_len (authority);
  req_cd.user_agent_len = 0;
  req_cd.content_len = HPACK_ENCODER_SKIP_CONTENT_LEN;
  u8 expected3[] =
    "\x82\x86\x84\x01\x8C\xF1\xE3\xC2\xE5\xF2\x3A\x6B\xA0\xAB\x90\xF4\xFF";
  _hpack_serialize_request (0, 0, &req_cd, &buf);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected3) - 1) &&
	      !memcmp (buf, expected3, sizeof (expected3) - 1)),
	     "request encoded as %U", format_hex_bytes, buf, vec_len (buf));
  vec_reset_length (buf);
  vec_free (authority);
  vec_free (path);
  memset (&req_cd, 0, sizeof (req_cd));

  authority = format (0, "example.org:123");

  req_cd.method = HTTP_REQ_CONNECT;
  req_cd.parsed_bitmap |= HPACK_PSEUDO_HEADER_AUTHORITY_PARSED;
  req_cd.authority = authority;
  req_cd.authority_len = vec_len (authority);
  req_cd.user_agent = server_name;
  req_cd.user_agent_len = vec_len (server_name);
  req_cd.content_len = HPACK_ENCODER_SKIP_CONTENT_LEN;

  vec_validate (headers_buf, 127);
  http_init_headers_ctx (&headers, headers_buf, vec_len (headers_buf));
  http_add_custom_header (&headers, http_token_lit ("sandwich"),
			  http_token_lit ("spam"));

  u8 expected4[] =
    "\x02\x07\x43\x4F\x4E\x4E\x45\x43\x54\x01\x8B\x2F\x91\xD3\x5D\x05\x5C\xF6"
    "\x4D\x70\x22\x67\x0F\x2B\x8B\x9D\x29\xAD\x4B\x6A\x32\x54\x49\x50\x94\x7f"
    "\x00\x86\x40\xEA\x93\xC1\x89\x3F\x83\x45\x63\xA7";
  _hpack_serialize_request (headers_buf, headers.tail_offset, &req_cd, &buf);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected4) - 1) &&
	      !memcmp (buf, expected4, sizeof (expected4) - 1)),
	     "request encoded as %U", format_hex_bytes, buf, vec_len (buf));
  vec_free (buf);
  vec_free (server_name);
  vec_free (authority);

  return 0;
}

static int
http_test_hpack_too_large (vlib_main_t *vm)
{
  static http2_error_t (*parse) (u8 *src, u32 src_len, u8 *dst, u32 dst_len,
				 hpack_request_control_data_t *control_data,
				 http_field_line_t **headers, hpack_dynamic_table_t *dynamic_table);
  static void (*table_init) (hpack_dynamic_table_t *table, u32 max_size);
  static void (*table_free) (hpack_dynamic_table_t *table);
  /* GET http://www.example.com/ with the authority added to the dynamic table */
  u8 req_start[] = { 0x82, 0x86, 0x84, 0x41, 0x0f, 'w', 'w', 'w', '.', 'e',
		     'x',  'a',	 'm',  'p',  'l',  'e', '.', 'c', 'o', 'm' };
  /* never indexed x-big with a 300 byte value */
  u8 big_start[] = { 0x10, 0x05, 'x', '-', 'b', 'i', 'g', 0x7f, 0xad, 0x01 };
  /* x-sync: ok added to the dynamic table */
  u8 sync[] = { 0x40, 0x06, 'x', '-', 's', 'y', 'n', 'c', 0x02, 'o', 'k' };
  /* the authority and x-sync from the dynamic table */
  u8 next_req[] = { 0x82, 0x86, 0x84, 0xbf, 0xbe };
  u8 late_update[] = { 0x82, 0x20, 0x84 };	     /* :method, size update, :path. */
  u8 bad_index[] = { 0x82, 0xc0 };		     /* :method, missing dynamic table entry. */
  u8 leading_updates[] = { 0x20, 0x3f, 0x61, 0x82 }; /* Set size to 0, then 128, then :method. */
  hpack_request_control_data_t control_data;
  http_field_line_t *headers = 0;
  hpack_dynamic_table_t table;
  u8 *req = 0, *buf = 0;
  http2_error_t rv;

  parse = vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_request");
  table_init = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_init");
  table_free = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_free");

  vec_add (req, req_start, sizeof (req_start));
  vec_add (req, big_start, sizeof (big_start));
  vec_validate_init_empty (req, vec_len (req) + 299, 'a');
  vec_add (req, sync, sizeof (sync));
  vec_add1 (req, 0xbe); /* Reference x-sync while draining. */
  vec_validate (buf, 254);
  table_init (&table, 4096);

  rv = parse (req, vec_len (req), buf, vec_len (buf), &control_data, &headers, &table);
  HTTP_TEST ((rv == HTTP2_ERROR_DECODED_HEADER_LIMIT), "headers too large (rv %U)",
	     format_http2_error, rv);
  HTTP_TEST ((table.used == 57 + 40),
	     "fields after the one that doesn't fit still added to the dynamic table (used %u)",
	     table.used);

  vec_reset_length (headers);
  rv = parse (next_req, sizeof (next_req), buf, vec_len (buf), &control_data, &headers, &table);
  HTTP_TEST ((rv == HTTP2_ERROR_NO_ERROR && control_data.authority_len == 15 &&
	      vec_len (headers) == 1 && headers[0].name_len == 6 &&
	      !memcmp (control_data.headers + headers[0].name_offset, "x-sync", 6)),
	     "next request decodes the dynamic table entries (rv %U)", format_http2_error, rv);

  vec_reset_length (headers);
  rv =
    parse (late_update, sizeof (late_update), buf, vec_len (buf), &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_COMPRESSION_ERROR && table.size == 4096,
	     "request rejects a table size update after :method");
  rv = parse (late_update, sizeof (late_update), buf, 1, &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_COMPRESSION_ERROR && table.size == 4096,
	     "oversized request rejects a table size update after :method");

  rv = parse (bad_index, sizeof (bad_index), buf, 1, &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_COMPRESSION_ERROR,
	     "oversized request rejects an invalid dynamic table index");

  rv = parse (leading_updates, sizeof (leading_updates), buf, 1, &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_DECODED_HEADER_LIMIT && table.size == 128 && table.used == 0,
	     "oversized request applies leading table size updates");

  /* After :method, insert Huffman-coded private: no-cache, then reference its name without
   * indexing the Huffman-coded value. */
  u8 huffman_fields[] = { 0x82, 0x40, 0x85, 0xae, 0xc3, 0x77, 0x1a, 0x4b, 0x86, 0xa8,
			  0xeb, 0x10, 0x64, 0x9c, 0xbf, 0x0f, 0x2f, 0x81, 0x1f };
  rv = parse (huffman_fields, sizeof (huffman_fields), buf, 1, &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_DECODED_HEADER_LIMIT && table.used == 47,
	     "request discard inserts only the incrementally indexed Huffman field");

  u8 huffman_ref[] = { 0xbe };
  rv =
    parse (huffman_ref, sizeof (huffman_ref), buf, vec_len (buf), &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_NO_ERROR && control_data.headers_len == 15 &&
	       !memcmp (buf, "privateno-cache", 15),
	     "the Huffman name and value survive request discard");
  vec_reset_length (headers);

  u8 bad_name_index[] = { 0x82, 0x0f, 0x31, 0 };
  rv = parse (bad_name_index, sizeof (bad_name_index), buf, 1, &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_COMPRESSION_ERROR,
	     "request discard rejects an invalid name index in a literal without indexing");

  /* Set the table size to 50, then try to insert private: www.example.com (54 bytes). */
  u8 oversized_entry[] = { 0x3f, 0x13, 0x82, 0x7e, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5,
			   0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
  oversized_entry[sizeof (oversized_entry) - 1] = 0xfe;
  rv = parse (oversized_entry, sizeof (oversized_entry), buf, 1, &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_COMPRESSION_ERROR && table.used == 47,
	     "request discard rejects invalid Huffman padding beyond the insertion limit");
  oversized_entry[sizeof (oversized_entry) - 1] = 0xff;
  rv = parse (oversized_entry, sizeof (oversized_entry), buf, 1, &control_data, &headers, &table);
  HTTP_TEST (rv == HTTP2_ERROR_DECODED_HEADER_LIMIT && table.used == 0,
	     "discarded valid entry that exceeds the insertion limit empties the table");

  table_free (&table);
  vec_free (headers);
  vec_free (req);
  vec_free (buf);
  return 0;
}

static int
http_test_h2_frame (vlib_main_t *vm)
{
  static void (*_http2_frame_header_read) (u8 * src,
					   http2_frame_header_t * fh);

  _http2_frame_header_read =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_header_read");

  vlib_cli_output (vm, "http2_frame_read_settings");

  static http2_error_t (*_http2_frame_read_settings) (http_conn_settings_t * settings, u8 * payload,
						      u32 payload_len);

  _http2_frame_read_settings =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_read_settings");

  http2_error_t rv;
  http2_frame_header_t fh = { 0 };
  http_conn_settings_t conn_settings = http2_default_conn_settings;

  u8 settings[] = { 0x0, 0x0, 0x12, 0x4, 0x0, 0x0,  0x0, 0x0, 0x0,
		    0x0, 0x3, 0x0,  0x0, 0x0, 0x64, 0x0, 0x4, 0x40,
		    0x0, 0x0, 0x0,  0x0, 0x2, 0x0,  0x0, 0x0, 0x0 };
  _http2_frame_header_read (settings, &fh);
  HTTP_TEST ((fh.flags == 0 && fh.type == HTTP2_FRAME_TYPE_SETTINGS &&
	      fh.stream_id == 0 && fh.length == 18),
	     "frame identified as SETTINGS");

  rv = _http2_frame_read_settings (
    &conn_settings, settings + HTTP2_FRAME_HEADER_SIZE, fh.length);
  HTTP_TEST ((rv == HTTP2_ERROR_NO_ERROR &&
	      conn_settings.max_concurrent_streams == 100 &&
	      conn_settings.initial_window_size == 1073741824 &&
	      conn_settings.enable_push == 0),
	     "SETTINGS frame payload parsed")

  u8 settings_ack[] = { 0x0, 0x0, 0x0, 0x4, 0x1, 0x0, 0x0, 0x0, 0x0 };
  _http2_frame_header_read (settings_ack, &fh);
  HTTP_TEST ((fh.flags == HTTP2_FRAME_FLAG_ACK &&
	      fh.type == HTTP2_FRAME_TYPE_SETTINGS && fh.stream_id == 0 &&
	      fh.length == 0),
	     "frame identified as SETTINGS ACK");

  vlib_cli_output (vm, "http2_frame_write_settings_ack");

  static void (*_http2_frame_write_settings_ack) (u8 * *dst);

  _http2_frame_write_settings_ack = vlib_get_plugin_symbol (
    "http_plugin.so", "http2_frame_write_settings_ack");

  u8 *buf = 0;

  _http2_frame_write_settings_ack (&buf);
  HTTP_TEST ((vec_len (buf) == sizeof (settings_ack)) &&
	       !memcmp (buf, settings_ack, sizeof (settings_ack)),
	     "SETTINGS ACK frame written");
  vec_free (buf);

  vlib_cli_output (vm, "http2_frame_write_settings");

  static void (*_http2_frame_write_settings) (
    http2_settings_entry_t * settings, u8 * *dst);

  _http2_frame_write_settings =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_write_settings");

  http2_settings_entry_t *settings_list = 0;
  vec_validate (settings_list, 2);
  settings_list[0].identifier = HTTP2_SETTINGS_MAX_CONCURRENT_STREAMS;
  settings_list[0].value = 100;
  settings_list[1].identifier = HTTP2_SETTINGS_INITIAL_WINDOW_SIZE;
  settings_list[1].value = 1073741824;
  settings_list[2].identifier = HTTP2_SETTINGS_ENABLE_PUSH;
  settings_list[2].value = 0;

  _http2_frame_write_settings (settings_list, &buf);
  HTTP_TEST ((vec_len (buf) == sizeof (settings) &&
	      !memcmp (buf, settings, sizeof (settings))),
	     "SETTINGS frame written");
  vec_free (settings_list);
  vec_free (buf);

  vlib_cli_output (vm, "http2_frame_read_window_update");

  static http2_error_t (*_http2_frame_read_window_update) (
    u32 * increment, u8 * payload, u32 payload_len);

  _http2_frame_read_window_update = vlib_get_plugin_symbol (
    "http_plugin.so", "http2_frame_read_window_update");

  u32 win_increment;
  u8 win_update[] = { 0x0, 0x0, 0x4,  0x8,  0x0, 0x0, 0x0,
		      0x0, 0x0, 0x3f, 0xff, 0x0, 0x1 };
  _http2_frame_header_read (win_update, &fh);
  HTTP_TEST ((fh.flags == 0 && fh.type == HTTP2_FRAME_TYPE_WINDOW_UPDATE &&
	      fh.stream_id == 0 && fh.length == 4),
	     "frame identified as WINDOW_UPDATE");

  rv = _http2_frame_read_window_update (
    &win_increment, win_update + HTTP2_FRAME_HEADER_SIZE, fh.length);
  HTTP_TEST ((rv == HTTP2_ERROR_NO_ERROR && win_increment == 1073676289),
	     "WINDOW_UPDATE frame payload parsed")

  vlib_cli_output (vm, "http2_frame_write_window_update");

  static void (*_http2_frame_write_window_update) (u32 increment,
						   u32 stream_id, u8 * *dst);

  _http2_frame_write_window_update = vlib_get_plugin_symbol (
    "http_plugin.so", "http2_frame_write_window_update");

  _http2_frame_write_window_update (1073676289, 0, &buf);
  HTTP_TEST ((vec_len (buf) == sizeof (win_update) &&
	      !memcmp (buf, win_update, sizeof (win_update))),
	     "WINDOW_UPDATE frame written");
  vec_free (buf);

  u8 rst_stream[] = { 0x0, 0x0, 0x4, 0x3, 0x0, 0x0, 0x0,
		      0x0, 0x5, 0x0, 0x0, 0x0, 0x01 };
  _http2_frame_header_read (rst_stream, &fh);
  HTTP_TEST ((fh.flags == 0 && fh.type == HTTP2_FRAME_TYPE_RST_STREAM &&
	      clib_net_to_host_u32 (fh.stream_id) == 5 && fh.length == 4),
	     "frame identified as RST_STREAM");

  vlib_cli_output (vm, "http2_frame_write_rst_stream");

  static typeof (http2_frame_write_rst_stream) *_http2_frame_write_rst_stream;

  _http2_frame_write_rst_stream =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_write_rst_stream");

  _http2_frame_write_rst_stream (HTTP2_ERROR_PROTOCOL_ERROR, clib_host_to_net_u32 (5), &buf);
  HTTP_TEST ((vec_len (buf) == sizeof (rst_stream) &&
	      !memcmp (buf, rst_stream, sizeof (rst_stream))),
	     "RST_STREAM frame written");
  vec_free (buf);

  vlib_cli_output (vm, "http2_frame_read_goaway");

  static http2_error_t (*_http2_frame_read_goaway) (
    u32 * error_code, u32 * last_stream_id, u8 * payload, u32 payload_len);

  _http2_frame_read_goaway =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_read_goaway");

  u32 error_code, last_stream_id;
  u8 goaway[] = { 0x0, 0x0, 0x8, 0x7, 0x0, 0x0, 0x0, 0x0, 0x0,
		  0x0, 0x0, 0x0, 0x5, 0x0, 0x0, 0x0, 0x2 };

  _http2_frame_header_read (goaway, &fh);
  HTTP_TEST ((fh.flags == 0 && fh.type == HTTP2_FRAME_TYPE_GOAWAY &&
	      fh.stream_id == 0 && fh.length == 8),
	     "frame identified as GOAWAY");

  rv = _http2_frame_read_goaway (&error_code, &last_stream_id,
				 goaway + HTTP2_FRAME_HEADER_SIZE, fh.length);
  HTTP_TEST ((rv == HTTP2_ERROR_NO_ERROR &&
	      error_code == HTTP2_ERROR_INTERNAL_ERROR && last_stream_id == 5),
	     "GOAWAY frame payload parsed")

  vlib_cli_output (vm, "http2_frame_write_goaway");

  static void (*_http2_frame_write_goaway) (http2_error_t error_code,
					    u32 last_stream_id, u8 * *dst);

  _http2_frame_write_goaway =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_write_goaway");

  _http2_frame_write_goaway (HTTP2_ERROR_INTERNAL_ERROR, clib_host_to_net_u32 (5), &buf);
  HTTP_TEST ((vec_len (buf) == sizeof (goaway) &&
	      !memcmp (buf, goaway, sizeof (goaway))),
	     "GOAWAY frame written");
  vec_free (buf);

  vlib_cli_output (vm, "http2_frame_read_headers");

  static http2_error_t (*_http2_frame_read_headers) (
    u8 * *headers, u32 * headers_len, u8 * payload, u32 payload_len, u8 flags);

  _http2_frame_read_headers =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_read_headers");

  u8 *h;
  u32 h_len;
  u8 headers[] = { 0x0,	 0x0,  0x28, 0x1,  0x5,	 0x0,  0x0,  0x0,  0x3,	 0x3f,
		   0xe1, 0x1f, 0x82, 0x4,  0x88, 0x62, 0x7b, 0x69, 0x1d, 0x48,
		   0x5d, 0x3e, 0x53, 0x86, 0x41, 0x88, 0xaa, 0x69, 0xd2, 0x9a,
		   0xc4, 0xb9, 0xec, 0x9b, 0x7a, 0x88, 0x25, 0xb6, 0x50, 0xc3,
		   0xab, 0xb8, 0x15, 0xc1, 0x53, 0x3,  0x2a, 0x2f, 0x2a };

  _http2_frame_header_read (headers, &fh);
  HTTP_TEST ((fh.flags == (HTTP2_FRAME_FLAG_END_HEADERS | HTTP2_FRAME_FLAG_END_STREAM) &&
	      fh.type == HTTP2_FRAME_TYPE_HEADERS && clib_net_to_host_u32 (fh.stream_id) == 3 &&
	      fh.length == 40),
	     "frame identified as HEADERS");

  rv = _http2_frame_read_headers (
    &h, &h_len, headers + HTTP2_FRAME_HEADER_SIZE, fh.length, fh.flags);
  HTTP_TEST ((rv == HTTP2_ERROR_NO_ERROR && h_len == 40 &&
	      *h == headers[HTTP2_FRAME_HEADER_SIZE]),
	     "HEADERS frame payload parsed")

  vlib_cli_output (vm, "http2_frame_write_headers_header");

  static void (*_http2_frame_write_headers_header) (
    u32 headers_len, u32 stream_id, u8 flags, u8 * dst);

  _http2_frame_write_headers_header = vlib_get_plugin_symbol (
    "http_plugin.so", "http2_frame_write_headers_header");

  u8 *p = http2_frame_header_alloc (&buf);
  _http2_frame_write_headers_header (40, clib_host_to_net_u32 (3),
				     HTTP2_FRAME_FLAG_END_HEADERS | HTTP2_FRAME_FLAG_END_STREAM, p);
  HTTP_TEST ((vec_len (buf) == HTTP2_FRAME_HEADER_SIZE &&
	      !memcmp (buf, headers, HTTP2_FRAME_HEADER_SIZE)),
	     "HEADERS frame header written");
  vec_free (buf);

  vlib_cli_output (vm, "http2_frame_read_data");

  static http2_error_t (*_http2_frame_read_data) (
    u8 * *data, u32 * data_len, u8 * payload, u32 payload_len, u8 flags);

  _http2_frame_read_data =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_read_data");

  u8 *d;
  u32 d_len;
  u8 data[] = { 0x0,  0x0,  0x9,  0x0,	0x1,  0x0,  0x0,  0x0,	0x3,
		0x6e, 0x6f, 0x74, 0x20, 0x66, 0x6f, 0x75, 0x6e, 0x64 };

  _http2_frame_header_read (data, &fh);
  HTTP_TEST ((fh.flags == HTTP2_FRAME_FLAG_END_STREAM && fh.type == HTTP2_FRAME_TYPE_DATA &&
	      clib_net_to_host_u32 (fh.stream_id) == 3 && fh.length == 9),
	     "frame identified as DATA");

  rv = _http2_frame_read_data (&d, &d_len, data + HTTP2_FRAME_HEADER_SIZE,
			       fh.length, fh.flags);
  HTTP_TEST ((rv == HTTP2_ERROR_NO_ERROR && d_len == 9 &&
	      *d == data[HTTP2_FRAME_HEADER_SIZE]),
	     "DATA frame payload parsed")

  vlib_cli_output (vm, "http2_frame_write_data_header");

  static void (*_http2_frame_write_data_header) (
    u32 headers_len, u32 stream_id, u8 flags, u8 * dst);

  _http2_frame_write_data_header =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_write_data_header");

  p = http2_frame_header_alloc (&buf);
  _http2_frame_write_data_header (9, clib_host_to_net_u32 (3), HTTP2_FRAME_FLAG_END_STREAM, p);
  HTTP_TEST ((vec_len (buf) == HTTP2_FRAME_HEADER_SIZE &&
	      !memcmp (buf, data, HTTP2_FRAME_HEADER_SIZE)),
	     "DATA frame header written");
  vec_free (buf);

  return 0;
}

static int
http_test_qpack (vlib_main_t *vm)
{
  vlib_cli_output (vm, "qpack_decode_header");

  static hpack_error_t (*_qpack_decode_header) (u8 * *src, u8 * end, u8 * *buf, uword * buf_len,
						u32 * name_len, u32 * value_len, void *decoder_ctx,
						u8 *never_index);

  _qpack_decode_header =
    vlib_get_plugin_symbol ("http_plugin.so", "qpack_decode_header");

  u8 *pos, *bp, *buf = 0, *input = 0;
  uword blen;
  u32 name_len, value_len;
  hpack_error_t rv;
  u8 never_index;

#define TEST(i, e_name, e_value, e_never_index)                                                    \
  vec_validate (input, sizeof (i) - 2);                                                            \
  memcpy (input, i, sizeof (i) - 1);                                                               \
  pos = input;                                                                                     \
  vec_validate_init_empty (buf, 63, 0);                                                            \
  bp = buf;                                                                                        \
  blen = vec_len (buf);                                                                            \
  never_index = 0;                                                                                 \
  rv = _qpack_decode_header (&pos, vec_end (input), &bp, &blen, &name_len, &value_len, 0,          \
			     &never_index);                                                        \
  HTTP_TEST (                                                                                      \
    (rv == HPACK_ERROR_NONE && name_len == strlen (e_name) && value_len == strlen (e_value) &&     \
     !memcmp (buf, e_name, name_len) && !memcmp (buf + name_len, e_value, value_len) &&            \
     vec_len (buf) == (blen + name_len + value_len) && pos == vec_end (input) &&                   \
     bp == buf + name_len + value_len && (e_never_index) == never_index),                          \
    "%U is decoded as '%U: %U'", format_hex_bytes, input, vec_len (input), format_http_bytes, buf, \
    (uword) name_len, format_http_bytes, buf + name_len, (uword) value_len);                       \
  vec_free (input);                                                                                \
  vec_free (buf);

  /* literal field line with name reference, static table */
  TEST ("\x51\x0B\x2F\x69\x6E\x64\x65\x78\x2E\x68\x74\x6D\x6C", ":path", "/index.html", 0);
  /* literal field line with name reference, never indexed, static table */
  TEST ("\x71\x0B\x2F\x69\x6E\x64\x65\x78\x2E\x68\x74\x6D\x6C", ":path", "/index.html", 1);
  /* indexed field line, static table */
  TEST ("\xC1", ":path", "/", 0);
  /* Empty static values are valid indexed field lines, including index zero
   * and entries whose indices require an extension byte (RFC 9204, Appendix A). */
  TEST ("\xC0", ":authority", "", 0);
  TEST ("\xC5", "cookie", "", 0);
  TEST ("\xC6", "date", "", 0);
  TEST ("\xC7", "etag", "", 0);
  TEST ("\xFF\x09", "accept-language", "", 0);
  TEST ("\xFF\x1D", "server", "", 0);
  TEST ("\xFF\x20", "user-agent", "", 0);
  /* literal field line with literal name */
  TEST ("\x23\x61\x62\x63\x01\x5A", "abc", "Z", 0);
  /* literal field line with literal name, never indexed */
  TEST ("\x33\x61\x62\x63\x01\x5A", "abc", "Z", 1);

  vlib_cli_output (vm, "qpack_parse_request");

  static http3_error_t (*_qpack_parse_request) (
    u8 * src, u32 src_len, u8 * dst, u32 dst_len,
    hpack_request_control_data_t * control_data, http_field_line_t * *headers,
    qpack_decoder_ctx_t * decoder_ctx);

  _qpack_parse_request =
    vlib_get_plugin_symbol ("http_plugin.so", "qpack_parse_request");

  http3_error_t err;
  http_field_line_t *headers = 0;
  qpack_decoder_ctx_t decoder_ctx = {};
  hpack_request_control_data_t req_control_data = {};
  u8 req[] = { 0x00, 0x00, 0xD1, 0xD7, 0x50, 0x01, 0x61,
	       0xC1, 0x23, 0x61, 0x62, 0x63, 0x01, 0x5A };
  u16 parsed_bitmap =
    HPACK_PSEUDO_HEADER_METHOD_PARSED | HPACK_PSEUDO_HEADER_SCHEME_PARSED |
    HPACK_PSEUDO_HEADER_PATH_PARSED | HPACK_PSEUDO_HEADER_AUTHORITY_PARSED;

  vec_validate_init_empty (buf, 254, 0);
  err = _qpack_parse_request (req, 14, buf, vec_len (buf), &req_control_data,
			      &headers, &decoder_ctx);
  HTTP_TEST (
    (err == HTTP3_ERROR_NO_ERROR &&
     req_control_data.parsed_bitmap == parsed_bitmap &&
     req_control_data.method == HTTP_REQ_GET &&
     req_control_data.scheme == HTTP_URL_SCHEME_HTTPS &&
     req_control_data.path_len == 1 && req_control_data.path[0] == '/' &&
     req_control_data.authority_len == 1 &&
     req_control_data.authority[0] == 'a' && vec_len (headers) == 1 &&
     req_control_data.headers_len == 4 && headers[0].name_len == 3 &&
     headers[0].value_len == 1 &&
     !memcmp (req_control_data.headers + headers[0].name_offset, "abc", 3) &&
     !memcmp (req_control_data.headers + headers[0].value_offset, "Z", 1)),
    "decoder result: %U", format_http3_error, err);

  vec_reset_length (headers);
  err = _qpack_parse_request (req, sizeof (req), buf, req_control_data.control_data_len - 1,
			      &req_control_data, &headers, &decoder_ctx);
  HTTP_TEST (err == HTTP3_ERROR_DECODED_HEADER_LIMIT,
	     "QPACK request exceeds the decoded header size limit");

  vec_free (buf);
  vec_free (headers);
  memset (&decoder_ctx, 0, sizeof (decoder_ctx));

  /* Compression must preserve an indexed empty authority for HTTP validation. */
  u8 empty_authority[] = { 0x00, 0x00, 0xd1, 0xd7, 0xc0, 0xc1 };
  vec_validate_init_empty (buf, 254, 0);
  clib_memset (&req_control_data, 0, sizeof (req_control_data));
  err = _qpack_parse_request (empty_authority, sizeof (empty_authority), buf, vec_len (buf),
			      &req_control_data, &headers, &decoder_ctx);
  HTTP_TEST (err == HTTP3_ERROR_NO_ERROR && req_control_data.parsed_bitmap == parsed_bitmap &&
	       req_control_data.authority_len == 0,
	     "indexed empty authority decodes without a compression error");
  vec_free (headers);

  /* The first index beyond the static table still causes a connection error. */
  u8 invalid_static_index[] = { 0x00, 0x00, 0xff, 0x24 };
  err = _qpack_parse_request (invalid_static_index, sizeof (invalid_static_index), buf,
			      vec_len (buf), &req_control_data, &headers, &decoder_ctx);
  HTTP_TEST (err == HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED,
	     "static index 99 remains a compression error");
  vec_free (buf);
  vec_free (headers);

  /* Empty method values are valid QPACK strings, with or without Huffman
   * encoding, but invalid HTTP methods. Keep the error scoped to the stream. */
  u8 empty_method[] = { 0x00, 0x00, 0x5f, 0x00, 0x00, 0xd7, 0x50, 0x01, 0x61, 0xc1 };
  vec_validate_init_empty (buf, 254, 0);
  for (u8 huffman = 0; huffman < 2; huffman++)
    {
      empty_method[4] = huffman ? 0x80 : 0;
      err = _qpack_parse_request (empty_method, sizeof (empty_method), buf, vec_len (buf),
				  &req_control_data, &headers, &decoder_ctx);
      HTTP_TEST (err == HTTP3_ERROR_MESSAGE_ERROR, "empty %s method is a message error",
		 huffman ? "Huffman" : "literal");
    }
  vec_free (buf);
  vec_free (headers);

  vlib_cli_output (vm, "qpack_parse_response");

  static http3_error_t (*_qpack_parse_response) (
    u8 * src, u32 src_len, u8 * dst, u32 dst_len,
    hpack_response_control_data_t * control_data, http_field_line_t * *headers,
    qpack_decoder_ctx_t * decoder_ctx);

  _qpack_parse_response =
    vlib_get_plugin_symbol ("http_plugin.so", "qpack_parse_response");

  hpack_response_control_data_t resp_control_data = {};
  u8 resp[] = { 0x00, 0x00, 0xD9 };

  vec_validate_init_empty (buf, 63, 0);
  err = _qpack_parse_response (resp, 3, buf, vec_len (buf), &resp_control_data,
			       &headers, &decoder_ctx);
  HTTP_TEST ((err == HTTP3_ERROR_NO_ERROR &&
	      resp_control_data.parsed_bitmap == HPACK_PSEUDO_HEADER_STATUS_PARSED &&
	      resp_control_data.wire_status == 200 && vec_len (headers) == 0),
	     "decoder result: %U", format_http3_error, err);
  vec_add (input, resp, sizeof (resp));
  input = http_test_literal_field (input, "abc", "Z", 1);
  err = _qpack_parse_response (input, vec_len (input), buf, resp_control_data.control_data_len,
			       &resp_control_data, &headers, &decoder_ctx);
  HTTP_TEST (err == HTTP3_ERROR_DECODED_HEADER_LIMIT,
	     "QPACK response exceeds the decoded header size limit");
  vec_free (input);
  vec_free (buf);
  vec_free (headers);

  vlib_cli_output (vm, "qpack field section prefix");

  const struct
  {
    char *name;
    u8 *prefix;
    u32 prefix_len;
    u8 append_fields;
    http3_error_t error;
    uword delta_base;
  } prefix_tests[] = {
#define _(name, prefix, fields, error, base)                                                       \
  { name, (u8 *) prefix, sizeof (prefix) - 1, fields, error, base }
    /* Empty initial sections lack mandatory pseudo-headers. */
    _ ("empty initial section, zero Base", "\x00\x00", 0, HTTP3_ERROR_MESSAGE_ERROR, 0),
    _ ("empty initial section, nonzero Base", "\x00\x01", 0, HTTP3_ERROR_MESSAGE_ERROR, 0),
    _ ("empty initial section, extended Base", "\x00\x7f\x00", 0, HTTP3_ERROR_MESSAGE_ERROR, 0),
    _ ("empty initial section, redundant Base encoding", "\x00\x7f\x80\x00", 0,
       HTTP3_ERROR_MESSAGE_ERROR, 0),
    _ ("empty initial section, multi-byte Base", "\x00\x7f\x81\x01", 0, HTTP3_ERROR_MESSAGE_ERROR,
       0),
    /* Invalid prefixes take precedence even without any field lines. */
    _ ("nonzero Required Insert Count without fields", "\x01\x00", 0,
       HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("negative Base without fields", "\x00\x80", 0, HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("negative extended Base without fields", "\x00\xff\x00", 0,
       HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("truncated Delta Base without extension byte", "\x00\x7f", 0,
       HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("zero Base", "\x00\x00", 1, HTTP3_ERROR_NO_ERROR, 0),
    _ ("nonzero Base", "\x00\x01", 1, HTTP3_ERROR_NO_ERROR, 1),
    _ ("largest single-byte Base", "\x00\x7e", 1, HTTP3_ERROR_NO_ERROR, 126),
    _ ("extended Base", "\x00\x7f\x00", 1, HTTP3_ERROR_NO_ERROR, 127),
    _ ("multi-byte Base", "\x00\x7f\x81\x01", 1, HTTP3_ERROR_NO_ERROR, 256),
    _ ("nonzero Required Insert Count", "\x01\x00", 1, HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("extended Required Insert Count", "\xff\x00\x00", 1, HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED,
       0),
    _ ("negative Base with zero Delta Base", "\x00\x80", 1, HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED,
       0),
    _ ("negative Base with nonzero Delta Base", "\x00\x81", 1,
       HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("negative Base with extended Delta Base", "\x00\xff\x00", 1,
       HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("missing prefix", "", 0, HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("missing Delta Base", "\x00", 0, HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("truncated Required Insert Count", "\xff\x80\x80", 0, HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED,
       0),
    _ ("missing Delta Base after extended integer", "\xff\x80\x00", 0,
       HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("truncated Delta Base", "\x00\x7f\x80", 0, HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
    _ ("overflowing Delta Base", "\x00\x7f\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01", 0,
       HTTP3_ERROR_QPACK_DECOMPRESSION_FAILED, 0),
#undef _
  };

  vec_validate_init_empty (buf, 254, 0);
  for (u32 i = 0; i < ARRAY_LEN (prefix_tests); i++)
    {
      vec_add (input, prefix_tests[i].prefix, prefix_tests[i].prefix_len);
      if (prefix_tests[i].append_fields)
	vec_add (input, req + 2, sizeof (req) - 2);
      memset (&decoder_ctx, 0, sizeof (decoder_ctx));
      /* Error classification must not depend on the previous decoder output. */
      memset (&req_control_data, 0xa5, sizeof (req_control_data));
      err = _qpack_parse_request (input, vec_len (input), buf, vec_len (buf), &req_control_data,
				  &headers, &decoder_ctx);
      HTTP_TEST (err == prefix_tests[i].error, "request %s: %U", prefix_tests[i].name,
		 format_http3_error, err);
      if (err == HTTP3_ERROR_NO_ERROR)
	HTTP_TEST (req_control_data.parsed_bitmap == parsed_bitmap &&
		     decoder_ctx.delta_base == prefix_tests[i].delta_base,
		   "request fields decoded with %s", prefix_tests[i].name);
      vec_free (headers);
      vec_reset_length (input);

      vec_add (input, prefix_tests[i].prefix, prefix_tests[i].prefix_len);
      if (prefix_tests[i].append_fields)
	vec_add (input, resp + 2, sizeof (resp) - 2);
      memset (&decoder_ctx, 0, sizeof (decoder_ctx));
      /* Error classification must not depend on the previous decoder output. */
      memset (&resp_control_data, 0xa5, sizeof (resp_control_data));
      err = _qpack_parse_response (input, vec_len (input), buf, vec_len (buf), &resp_control_data,
				   &headers, &decoder_ctx);
      HTTP_TEST (err == prefix_tests[i].error, "response %s: %U", prefix_tests[i].name,
		 format_http3_error, err);
      if (err == HTTP3_ERROR_NO_ERROR)
	HTTP_TEST (resp_control_data.parsed_bitmap == HPACK_PSEUDO_HEADER_STATUS_PARSED &&
		     resp_control_data.wire_status == 200 &&
		     decoder_ctx.delta_base == prefix_tests[i].delta_base,
		   "response fields decoded with %s", prefix_tests[i].name);
      vec_free (headers);
      vec_reset_length (input);
    }
  vec_free (input);
  vec_free (buf);

  vlib_cli_output (vm, "qpack_encode_header");

  static u8 *(*_qpack_encode_header) (u8 * dst, http_header_name_t name, const u8 *value,
				      u32 value_len, u8 never_index);
  _qpack_encode_header =
    vlib_get_plugin_symbol ("http_plugin.so", "qpack_encode_header");

  /* indexed field line, static table */
  buf = _qpack_encode_header (buf, HTTP_HEADER_CACHE_CONTROL, (const u8 *) "no-cache", 8, 0);
  HTTP_TEST ((vec_len (buf) == 1 && buf[0] == 0xE7),
	     "'cache-control: no-cache' encoded as: %U", format_hex_bytes, buf,
	     vec_len (buf));
  vec_free (buf);

  /* literal field line with name reference, static table */
  u8 expected1[] = "\x56\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95"
		   "\x04\x0B\x81\x66\xE0\x82\xA6\x2D\x1B\xFF";
  buf = _qpack_encode_header (buf, HTTP_HEADER_DATE, (const u8 *) "Mon, 21 Oct 2013 20:13:21 GMT",
			      29, 0);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected1) - 1) &&
	      !memcmp (buf, expected1, vec_len (buf))),
	     "'date: Mon, 21 Oct 2013 20:13:21 GMT' encoded as: %U",
	     format_hex_bytes, buf, vec_len (buf));
  vec_free (buf);

  /* literal field line with literal name */
  u8 expected2[] = "\x2F\x01\x20\xC9\x39\x56\x42\x46\x9B\x51\x8D\xC1\xE4\x74"
		   "\xD7\x41\x6F\x0C\x93\x97\xED\x49\xCC\x9F";
  buf =
    _qpack_encode_header (buf, HTTP_HEADER_CACHE_STATUS, (const u8 *) "ExampleCache; hit", 17, 0);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected2) - 1) && !memcmp (buf, expected2, vec_len (buf))),
	     "'cache-status: ExampleCache; hit' encoded as: %U", format_hex_bytes, buf,
	     vec_len (buf));
  vec_free (buf);

  /* literal field line with name reference, never indexed, static table */
  u8 expected3[] = "\x76\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95"
		   "\x04\x0B\x81\x66\xE0\x82\xA6\x2D\x1B\xFF";
  buf = _qpack_encode_header (buf, HTTP_HEADER_DATE, (const u8 *) "Mon, 21 Oct 2013 20:13:21 GMT",
			      29, 1);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected3) - 1) && !memcmp (buf, expected3, vec_len (buf))),
	     "'date: Mon, 21 Oct 2013 20:13:21 GMT' encoded as: %U", format_hex_bytes, buf,
	     vec_len (buf));
  vec_free (buf);

  /* literal field line with literal name, never indexed */
  u8 expected4[] = "\x3F\x01\x20\xC9\x39\x56\x42\x46\x9B\x51\x8D\xC1\xE4\x74"
		   "\xD7\x41\x6F\x0C\x93\x97\xED\x49\xCC\x9F";
  buf =
    _qpack_encode_header (buf, HTTP_HEADER_CACHE_STATUS, (const u8 *) "ExampleCache; hit", 17, 1);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected4) - 1) && !memcmp (buf, expected4, vec_len (buf))),
	     "'cache-status: ExampleCache; hit' encoded as: %U", format_hex_bytes, buf,
	     vec_len (buf));
  vec_free (buf);

  vlib_cli_output (vm, "qpack_encode_custom_header");

  static u8 *(*_qpack_encode_custom_header) (u8 * dst, const u8 *name, u32 name_len,
					     const u8 *value, u32 value_len, u8 never_index);
  _qpack_encode_custom_header =
    vlib_get_plugin_symbol ("http_plugin.so", "qpack_encode_custom_header");

  u8 expected5[] = "\x2E\x40\xEA\x93\xC1\x89\x3F\x83\x45\x63\xA7";
  buf = _qpack_encode_custom_header (buf, (const u8 *) "sandwich", 8, (const u8 *) "spam", 4, 0);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected5) - 1) && !memcmp (buf, expected5, vec_len (buf))),
	     "'sandwich: spam' encoded as: %U", format_hex_bytes, buf, vec_len (buf));
  vec_free (buf);

  u8 expected6[] = "\x3E\x40\xEA\x93\xC1\x89\x3F\x83\x45\x63\xA7";
  buf = _qpack_encode_custom_header (buf, (const u8 *) "sandwich", 8, (const u8 *) "spam", 4, 1);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected6) - 1) && !memcmp (buf, expected6, vec_len (buf))),
	     "'sandwich: spam' encoded as: %U", format_hex_bytes, buf, vec_len (buf));
  vec_free (buf);

  vlib_cli_output (vm, "qpack_serialize_response");

  static void (*_qpack_serialize_response) (
    u8 * app_headers, u32 app_headers_len,
    hpack_response_control_data_t * control_data, u8 * *dst);
  _qpack_serialize_response =
    vlib_get_plugin_symbol ("http_plugin.so", "qpack_serialize_response");

  u8 *server_name = format (0, "http unit tests");
  u8 *date = format (0, "Mon, 21 Oct 2013 20:13:21 GMT");

  memset (&resp_control_data, 0, sizeof (resp_control_data));
  vec_validate_init_empty (buf, 127, 0xFF);
  vec_reset_length (buf);
  resp_control_data.sc = HTTP_STATUS_GATEWAY_TIMEOUT;
  resp_control_data.send_content_length = 1;
  resp_control_data.server_name = server_name;
  resp_control_data.server_name_len = vec_len (server_name);
  resp_control_data.date = date;
  resp_control_data.date_len = vec_len (date);
  u8 expected7[] = "\x00\x00\x5F\x09\x03\x35\x30\x34\x5F\x4D\x8B\x9D\x29\xAD\x4B\x6A\x32\x54"
		   "\x49\x50\x94\x7F\x56\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95"
		   "\x04\x0B\x81\x66\xE0\x82\xA6\x2D\x1B\xFF\xC4";
  _qpack_serialize_response (0, 0, &resp_control_data, &buf);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected7) - 1) && !memcmp (buf, expected7, vec_len (buf))),
	     "response encoded as: %U", format_hex_bytes, buf, vec_len (buf));
  vec_free (buf);

  /* Static index 67 needs a continuation byte after the 6-bit prefix. */
  resp_control_data.sc = HTTP_STATUS_BAD_REQUEST;
  u8 expected_bad_request[] =
    "\x00\x00\xFF\x04\x5F\x4D\x8B\x9D\x29\xAD\x4B\x6A\x32\x54\x49\x50\x94\x7F\x56"
    "\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04\x0B\x81\x66\xE0\x82"
    "\xA6\x2D\x1B\xFF\xC4";
  _qpack_serialize_response (0, 0, &resp_control_data, &buf);
  HTTP_TEST ((vec_len (buf) == sizeof (expected_bad_request) - 1 &&
	      !memcmp (buf, expected_bad_request, vec_len (buf))),
	     "400 response encoded as: %U", format_hex_bytes, buf, vec_len (buf));
  vec_free (buf);

  resp_control_data.sc = HTTP_STATUS_OK;
  resp_control_data.content_len = 1024;
  http_headers_ctx_t headers_ctx;
  u8 *headers_buf __clib_vec_auto_free = 0;
  vec_validate_init_empty (headers_buf, 127, 0xFF);
  http_init_headers_ctx (&headers_ctx, headers_buf, vec_len (headers_buf));
  http_add_header (&headers_ctx, HTTP_HEADER_CONTENT_TYPE,
		   http_token_lit ("text/plain"));
  http_add_header (&headers_ctx, HTTP_HEADER_CACHE_STATUS,
		   http_token_lit ("ExampleCache; hit"));
  http_add_custom_header (&headers_ctx, http_token_lit ("sandwich"),
			  http_token_lit ("spam"));
  u8 expected8[] = "\x00\x00\xD9\x5F\x4D\x8B\x9D\x29\xAD\x4B\x6A\x32\x54\x49\x50\x94\x7F\x56"
		   "\x96\xD0\x7A\xBE\x94\x10\x54\xD4\x44\xA8\x20\x05\x95\x04\x0B\x81\x66\xE0"
		   "\x82\xA6\x2D\x1B\xFF\x54\x83\x08\x04\xD7\xF5\x2F\x01\x20\xC9\x39\x56\x42"
		   "\x46\x9B\x51\x8D\xC1\xE4\x74\xD7\x41\x6F\x0C\x93\x97\xED\x49\xCC\x9F\x2E"
		   "\x40\xEA\x93\xC1\x89\x3F\x83\x45\x63\xA7";
  _qpack_serialize_response (headers_buf, headers_ctx.tail_offset,
			     &resp_control_data, &buf);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected8) - 1) && !memcmp (buf, expected8, vec_len (buf))),
	     "response encoded as: %U", format_hex_bytes, buf, vec_len (buf));
  vec_free (headers_buf);
  vec_free (buf);
  vec_free (date);

  vlib_cli_output (vm, "qpack_serialize_request");

  static void (*_qpack_serialize_request) (
    u8 * app_headers, u32 app_headers_len,
    hpack_request_control_data_t * control_data, u8 * *dst);
  _qpack_serialize_request =
    vlib_get_plugin_symbol ("http_plugin.so", "qpack_serialize_request");

  u8 *authority = format (0, "www.example.com");
  u8 *path = format (0, "/");
  memset (&req_control_data, 0, sizeof (req_control_data));
  vec_validate_init_empty (headers_buf, 127, 0xFF);
  req_control_data.method = HTTP_REQ_GET;
  req_control_data.parsed_bitmap = HPACK_PSEUDO_HEADER_SCHEME_PARSED;
  req_control_data.scheme = HTTP_URL_SCHEME_HTTPS;
  req_control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_PATH_PARSED;
  req_control_data.path = path;
  req_control_data.path_len = vec_len (path);
  req_control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_AUTHORITY_PARSED;
  req_control_data.authority = authority;
  req_control_data.authority_len = vec_len (authority);
  req_control_data.user_agent_len = 0;
  req_control_data.content_len = HPACK_ENCODER_SKIP_CONTENT_LEN;
  u8 expected9[] = "\x00\x00\xD1\xD7\xC1\x50\x8C\xF1\xE3\xC2\xE5\xF2\x3A\x6B"
		   "\xA0\xAB\x90\xF4\xFF";
  _qpack_serialize_request (0, 0, &req_control_data, &buf);
  HTTP_TEST ((vec_len (buf) == (sizeof (expected9) - 1) && !memcmp (buf, expected9, vec_len (buf))),
	     "request encoded as: %U", format_hex_bytes, buf, vec_len (buf));
  vec_free (buf);
  vec_free (authority);
  vec_free (path);

  authority = format (0, "example.org:123");
  memset (&req_control_data, 0, sizeof (req_control_data));
  vec_validate_init_empty (headers_buf, 127, 0xFF);
  req_control_data.method = HTTP_REQ_CONNECT;
  req_control_data.parsed_bitmap |= HPACK_PSEUDO_HEADER_AUTHORITY_PARSED;
  req_control_data.authority = authority;
  req_control_data.authority_len = vec_len (authority);
  req_control_data.user_agent = server_name;
  req_control_data.user_agent_len = vec_len (server_name);
  req_control_data.content_len = HPACK_ENCODER_SKIP_CONTENT_LEN;
  vec_validate (headers_buf, 127);
  http_init_headers_ctx (&headers_ctx, headers_buf, vec_len (headers_buf));
  http_add_custom_header (&headers_ctx, http_token_lit ("sandwich"),
			  http_token_lit ("spam"));
  u8 expected10[] = "\x00\x00\xCF\x50\x8B\x2F\x91\xD3\x5D\x05\x5C\xF6\x4D\x70\x22\x67\x5F\x50"
		    "\x8B\x9D\x29\xAD\x4B\x6A\x32\x54\x49\x50\x94\x7f\x2E\x40\xEA\x93\xC1\x89"
		    "\x3F\x83\x45\x63\xA7";
  _qpack_serialize_request (headers_buf, headers_ctx.tail_offset,
			    &req_control_data, &buf);
  HTTP_TEST (
    (vec_len (buf) == (sizeof (expected10) - 1) && !memcmp (buf, expected10, vec_len (buf))),
    "request encoded as: %U", format_hex_bytes, buf, vec_len (buf));

  vec_free (server_name);
  vec_free (buf);
  vec_free (authority);

  return 0;
}

static int
http_test_h3_frame (vlib_main_t *vm)
{
  vlib_cli_output (vm, "http3_frame_header_read");

  static http3_error_t (*_http3_frame_header_read) (
    u8 * src, u64 src_len, http3_stream_type_t stream_type,
    http3_frame_header_t * fh);
  _http3_frame_header_read =
    vlib_get_plugin_symbol ("http_plugin.so", "http3_frame_header_read");

  http3_error_t rv;
  http3_frame_header_t fh = {};
  u8 data[] = {
    0x00, 0x09, 0x6e, 0x6f, 0x74, 0x20, 0x66, 0x6f, 0x75, 0x6e, 0x64,
  };
  rv = _http3_frame_header_read (data, sizeof (data),
				 HTTP3_STREAM_TYPE_REQUEST, &fh);
  HTTP_TEST ((rv == HTTP3_ERROR_NO_ERROR && fh.type == HTTP3_FRAME_TYPE_DATA &&
	      fh.length == 9 && fh.payload[0] == data[2]),
	     "frame identified as DATA");

  rv = _http3_frame_header_read (data, 1, HTTP3_STREAM_TYPE_REQUEST, &fh);
  HTTP_TEST ((rv == HTTP3_ERROR_INCOMPLETE), "frame is incomplete (rv=%d)",
	     rv);

  rv = _http3_frame_header_read (data, sizeof (data),
				 HTTP3_STREAM_TYPE_CONTROL, &fh);
  HTTP_TEST ((rv == HTTP3_ERROR_FRAME_UNEXPECTED),
	     "frame is on wrong stream (rv=0x%04x)", rv);

  u8 short_headers[][3] = { { 0x01, 0x00 }, { 0x01, 0x01, 0x00 } };
  for (u32 i = 0; i < ARRAY_LEN (short_headers); i++)
    {
      rv = _http3_frame_header_read (short_headers[i], i + 2, HTTP3_STREAM_TYPE_REQUEST, &fh);
      HTTP_TEST (rv == HTTP3_ERROR_FRAME_ERROR, "HEADERS with %u prefix bytes rejected (rv=0x%04x)",
		 i, rv);
      rv = _http3_frame_header_read (short_headers[i], i + 2, HTTP3_STREAM_TYPE_PUSH, &fh);
      HTTP_TEST (rv == HTTP3_ERROR_FRAME_ERROR,
		 "pushed HEADERS with %u prefix bytes rejected (rv=0x%04x)", i, rv);
      rv = _http3_frame_header_read (short_headers[i], i + 2, HTTP3_STREAM_TYPE_CONTROL, &fh);
      HTTP_TEST (rv == HTTP3_ERROR_FRAME_UNEXPECTED,
		 "short HEADERS on control stream rejected as unexpected (rv=0x%04x)", rv);
    }

  u8 empty_section[] = { 0x01, 0x02, 0x00, 0x00 };
  rv = _http3_frame_header_read (empty_section, sizeof (empty_section), HTTP3_STREAM_TYPE_REQUEST,
				 &fh);
  HTTP_TEST (rv == HTTP3_ERROR_NO_ERROR && fh.length == 2,
	     "complete QPACK prefix reaches HTTP field validation (rv=0x%04x)", rv);

  u8 empty_data[] = { 0x00, 0x00 };
  rv = _http3_frame_header_read (empty_data, sizeof (empty_data), HTTP3_STREAM_TYPE_REQUEST, &fh);
  HTTP_TEST (rv == HTTP3_ERROR_NO_ERROR && fh.length == 0, "empty DATA remains valid (rv=0x%04x)",
	     rv);

  vlib_cli_output (vm, "http3_frame_header_write");

  u8 header_buf[HTTP3_FRAME_HEADER_MAX_LEN] = {};
  u8 header_len =
    http3_frame_header_write (HTTP3_FRAME_TYPE_DATA, 9, header_buf);
  HTTP_TEST ((header_len == 2 && !memcmp (header_buf, data, header_len)),
	     "DATA frame header written: %U", format_http_bytes, header_buf, (uword) header_len);

  vlib_cli_output (vm, "http3_frame_goaway_read");

  static http3_error_t (*_http3_frame_goaway_read) (u8 * payload, u64 len,
						    u64 * stream_or_push_id);
  _http3_frame_goaway_read =
    vlib_get_plugin_symbol ("http_plugin.so", "http3_frame_goaway_read");

  u8 goaway[] = {
    0x07, 0x02, 0x7B, 0xBD, 0xFE,
  };
  u64 stream_id;
  rv = _http3_frame_header_read (goaway, 4, HTTP3_STREAM_TYPE_CONTROL, &fh);
  HTTP_TEST ((rv == HTTP3_ERROR_NO_ERROR &&
	      fh.type == HTTP3_FRAME_TYPE_GOAWAY && fh.length == 2 &&
	      fh.payload[0] == goaway[2]),
	     "frame identified as GOAWAY");
  rv = _http3_frame_goaway_read (fh.payload, fh.length, &stream_id);
  HTTP_TEST ((rv == HTTP3_ERROR_NO_ERROR && stream_id == 15293),
	     "GOAWAY stream ID %lu (rv=0x%04x)", stream_id, rv);

  rv = _http3_frame_goaway_read (fh.payload, 1, &stream_id);
  HTTP_TEST ((rv == HTTP3_ERROR_FRAME_ERROR),
	     "GOAWAY frame payload is corrupted (rv=0x%04x)", rv);

  rv = _http3_frame_goaway_read (fh.payload, 3, &stream_id);
  HTTP_TEST ((rv == HTTP3_ERROR_FRAME_ERROR),
	     "GOAWAY frame payload has extra bytes (rv=0x%04x)", rv);

  vlib_cli_output (vm, "http3_frame_goaway_write");
  static void (*_http3_frame_goaway_write) (u64 stream_or_push_id, u8 * *dst);
  _http3_frame_goaway_write =
    vlib_get_plugin_symbol ("http_plugin.so", "http3_frame_goaway_write");

  u8 *buf = 0;
  _http3_frame_goaway_write (15293, &buf);
  HTTP_TEST ((vec_len (buf) == 4 && !memcmp (buf, goaway, 4)),
	     "GOAWAY frame written: %U", format_hex_bytes, buf, vec_len (buf));
  vec_reset_length (buf);

  vlib_cli_output (vm, "http3_frame_settings_read");

  static http3_error_t (*_http3_frame_settings_read) (u8 * payload, u64 len,
						      http_conn_settings_t * settings);

  _http3_frame_settings_read =
    vlib_get_plugin_symbol ("http_plugin.so", "http3_frame_settings_read");

  http_conn_settings_t h3_settings = {};
  u8 settings[] = {
    0x04, 0x04, 0x07, 0x05, 0x08, 0x01, 0x33, 0x02,
  };
  rv = _http3_frame_header_read (settings, 6, HTTP3_STREAM_TYPE_CONTROL, &fh);
  HTTP_TEST ((rv == HTTP3_ERROR_NO_ERROR &&
	      fh.type == HTTP3_FRAME_TYPE_SETTINGS && fh.length == 4 &&
	      fh.payload[0] == settings[2]),
	     "frame identified as SETTINGS");
  rv = _http3_frame_settings_read (fh.payload, fh.length, &h3_settings);
  HTTP_TEST (
    (rv == HTTP3_ERROR_NO_ERROR && h3_settings.qpack_blocked_streams == 5 &&
     h3_settings.enable_connect_protocol == 1 &&
     h3_settings.h3_datagram == 0 && h3_settings.max_field_section_size == 0 &&
     h3_settings.qpack_max_table_capacity == 0),
    "SETTINGS frame payload parsed (rv=0x%04x)", rv);
  rv = _http3_frame_settings_read (fh.payload, 6, &h3_settings);
  HTTP_TEST ((rv == HTTP3_ERROR_SETTINGS_ERROR),
	     "invalid setting value (rv=0x%04x)", rv);

  vlib_cli_output (vm, "http3_frame_settings_write");

  static void (*_http3_frame_settings_write) (http_conn_settings_t * settings, u8 * *dst);
  _http3_frame_settings_write =
    vlib_get_plugin_symbol ("http_plugin.so", "http3_frame_settings_write");
  h3_settings = http3_default_conn_settings;
  h3_settings.enable_connect_protocol = 1;
  h3_settings.qpack_blocked_streams = 5;
  _http3_frame_settings_write (&h3_settings, &buf);
  HTTP_TEST ((vec_len (buf) == 6 && !memcmp (buf, settings, 6)),
	     "SETTINGS frame written: %U", format_hex_bytes, buf,
	     vec_len (buf));

  vec_free (buf);
  return 0;
}

static int
http_test_http_lookup_header_name (vlib_main_t *vm)
{
  http_header_name_t name;
  char actual[80], expected[80];

  /* Exercise short loads, vector boundaries and unaligned input. Different
   * padding also checks that bytes outside the token do not affect equality. */
  for (u32 len = 0; len <= 64; len++)
    for (u32 offset = 0; offset < 16; offset++)
      {
	clib_memset (actual, '!', sizeof (actual));
	clib_memset (expected, '?', sizeof (expected));
	for (u32 i = 0; i < len; i++)
	  {
	    actual[offset + i] = (i & 1 ? 'a' : 'A') + i % 26;
	    expected[offset + i] = 'a' + i % 26;
	  }
	if (_http_memcmp_case (actual + offset, expected + offset, len))
	  HTTP_TEST (0, "case-insensitive comparison len %u offset %u", len, offset);
	for (u32 i = 0; i < len; i++)
	  {
	    expected[offset + i] ^= 1;
	    if (!_http_memcmp_case (actual + offset, expected + offset, len))
	      HTTP_TEST (0, "mismatch at byte %u len %u offset %u", i, len, offset);
	    expected[offset + i] ^= 1;
	  }
      }

  /* Folding must preserve punctuation and bytes outside ASCII A..Z. */
  for (u32 a = 0; a < 256; a++)
    for (u32 e = 0; e < 256; e++)
      {
	u8 folded = a >= 'A' && a <= 'Z' ? a + ('a' - 'A') : a;
	actual[0] = a;
	expected[0] = e;
	if (_http_memcmp_case (actual, expected, 1) != (folded != e))
	  HTTP_TEST (0, "case folding byte 0x%02x compared with 0x%02x", a, e);
      }

  for (u32 h = 0; h < ARRAY_LEN (http_header_names); h++)
    {
      uword len = http_header_names[h].buf.len;
      HTTP_TEST (len <= sizeof (actual), "header name %u fits test buffer", h);
      for (u32 upper = 0; upper < 2; upper++)
	{
	  for (u32 i = 0; i < len; i++)
	    {
	      u8 c = http_header_names[h].buf.base[i];
	      if (upper && c >= 'a' && c <= 'z')
		c -= 'a' - 'A';
	      else if (!upper && c >= 'A' && c <= 'Z')
		c += 'a' - 'A';
	      actual[i] = c;
	    }
	  if (http_lookup_header_name (actual, len) != h)
	    HTTP_TEST (0, "%s header name %u lookup", upper ? "uppercase" : "lowercase", h);
	}
    }

#define _(sym, str_canonical, str_lower, hpack_index, flags)                                       \
  name = http_lookup_header_name (http_token_lit (str_canonical));                                 \
  if (name != HTTP_HEADER_##sym)                                                                   \
    {                                                                                              \
      vlib_cli_output (vm, "FAIL:%d: %s != %u", __LINE__, str_lower, name);                        \
      return 1;                                                                                    \
    }
  foreach_http_header_name
#undef _

    vlib_cli_output (vm, "PASS:%d: http_lookup_header_name", __LINE__);
  return 0;
}

static int
http_test_http_headers_rx_to_tx (vlib_main_t *vm)
{
  const char buf[] = "daTe: Wed, 15 Jan 2025 16:17:33 GMT"
		     "conTent-tYpE: text/html; charset=utf-8"
		     "STRICT-transport-security: max-age=31536000"
		     "Sandwich: Eggs"
		     "CONTENT-ENCODING: GZIP"
		     "Content-Length: 1001"
		     "Proxy-Authorization: spam";
  http_headers_ctx_t headers_ctx, expected_ctx;
  u8 *headers_buf = 0, *expected_buf = 0;
  http_msg_t msg = {};
  http_field_line_t *headers = 0, *field_line;
  int rv;

  /* daTe */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 0;
  field_line->name_len = 4;
  field_line->value_offset = 6;
  field_line->value_len = 29;
  /* conTent-tYpE */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 35;
  field_line->name_len = 12;
  field_line->value_offset = 49;
  field_line->value_len = 24;
  /* STRICT-transport-security */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 73;
  field_line->name_len = 25;
  field_line->value_offset = 100;
  field_line->value_len = 16;
  /* Sandwich */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 116;
  field_line->name_len = 8;
  field_line->value_offset = 126;
  field_line->value_len = 4;
  /* CONTENT-ENCODING */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 130;
  field_line->name_len = 16;
  field_line->value_offset = 148;
  field_line->value_len = 4;
  /* Content-Length */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 152;
  field_line->name_len = 14;
  field_line->value_offset = 168;
  field_line->value_len = 4;
  /* Proxy-Authorization */
  vec_add2 (headers, field_line, 1);
  field_line->name_offset = 172;
  field_line->name_len = 19;
  field_line->value_offset = 193;
  field_line->value_len = 4;

  msg.data.headers_ctx = pointer_to_uword (headers);
  msg.data.headers_len = strlen (buf);

  vec_validate (headers_buf, 511);
  http_init_headers_ctx (&headers_ctx, headers_buf, vec_len (headers_buf));

  vec_validate (expected_buf, 511);
  http_init_headers_ctx (&expected_ctx, expected_buf, vec_len (expected_buf));
  http_add_header (&expected_ctx, HTTP_HEADER_CONTENT_TYPE,
		   http_token_lit ("text/html; charset=utf-8"));
  http_add_header (&expected_ctx, HTTP_HEADER_STRICT_TRANSPORT_SECURITY,
		   http_token_lit ("max-age=31536000"));
  http_add_custom_header (&expected_ctx, http_token_lit ("sandwich"), http_token_lit ("Eggs"));
  http_add_header (&expected_ctx, HTTP_HEADER_CONTENT_ENCODING, http_token_lit ("GZIP"));

  rv = http_headers_rx_to_tx (msg, (const u8 *) buf, &headers_ctx);
  HTTP_TEST ((rv == 0 && headers_ctx.tail_offset == expected_ctx.tail_offset &&
	      !memcmp (headers_buf, expected_buf, headers_ctx.tail_offset)),
	     "rx headers converted to tx headers as: %U", format_hex_bytes, headers_buf,
	     headers_ctx.tail_offset);

  vec_free (headers);

  const struct
  {
    http_token_t name, value;
    u8 never_index;
  } fields[] = {
    { { http_token_lit ("conTent-tYpE") }, { http_token_lit ("text/html") }, 0 },
    { { http_token_lit ("X-Private") }, { http_token_lit ("first private value") }, 0 },
    { { http_token_lit ("x-pRIVATE") }, { http_token_lit ("second private value") }, 1 },
    { { http_token_lit ("Content-Type") }, { http_token_lit ("text/plain") }, 1 },
    { { http_token_lit ("CONTENT-ENCODING") }, { http_token_lit ("gzip") }, 0 },
    { { http_token_lit ("X-XSS-Protection") }, { http_token_lit ("1; mode=block") }, 0 },
    { { http_token_lit ("Close") }, { http_token_lit ("private") }, 0 },
    { { http_token_lit ("X-Second") }, { http_token_lit ("also private") }, 0 },
    { { http_token_lit ("X-Privat") }, { http_token_lit ("shorter name") }, 0 },
    { { http_token_lit ("X-Private-Extra") }, { http_token_lit ("longer name") }, 0 },
    { { http_token_lit ("X-Keep") }, { http_token_lit ("First") }, 0 },
    { { http_token_lit ("x-kEeP") }, { http_token_lit ("sEcOnD, Third") }, 1 },
    { { http_token_lit ("Set-Cookie") }, { http_token_lit ("a=1") }, 0 },
    { { http_token_lit ("Set-Cookie") }, { http_token_lit ("b=2") }, 1 },
    { { http_token_lit ("X-Request-Id") }, { http_token_lit ("AbC123-XyZ") }, 0 },
    { { http_token_lit ("x-request-id") }, { http_token_lit ("Second-ID") }, 1 },
    { { http_token_lit ("X-MTP-PROBE") }, { http_token_lit ("MiXeD-Value") }, 1 },
    { { http_token_lit ("X^Tag_9-With-A-Long-Custom-Name") },
      { http_token_lit ("Keep^Value_9") },
      0 },
    { { http_token_lit ("X-Name-123456789") }, { http_token_lit ("Sixteen-Bytes") }, 0 },
    { { http_token_lit ("X-Name-1234567890") }, { http_token_lit ("Seventeen-Bytes") }, 1 },
    { { http_token_lit ("Keep-Alive") }, { http_token_lit ("timeout=5") }, 0 },
    { { http_token_lit ("Transfer-Encoding") }, { http_token_lit ("chunked") }, 0 },
    { { http_token_lit ("Host") }, { http_token_lit ("example.com") }, 0 },
  };
  const struct
  {
    const char *description;
    http_token_t connection[3];
  } cases[] = {
    { "comma-separated options",
      { { http_token_lit ("keep-alive, X-Private, Content-Type, X-Second, Content-Encoding, "
			  "X-XSS-Protection, close") },
	{ http_token_lit ("") },
	{ http_token_lit (" \t ") } } },
    { "whitespace and case-insensitive options",
      { { http_token_lit (" \tKeEp-AlIvE\t, \tx-pRIVATE \t,\tCONTENT-type, x-SECOND\t, "
			  "CoNtEnT-EnCoDiNg \t, X-Xss-Protection, CLOSE") },
	{ http_token_lit ("") },
	{ http_token_lit ("") } } },
    { "repeated Connection fields",
      { { http_token_lit ("keep-alive, X-Private") },
	{ http_token_lit ("\tcontent-TYPE, X-Second\t") },
	{ http_token_lit ("CONTENT-encoding, X-XSS-Protection, close") } } },
    { "empty list elements",
      { { http_token_lit (", ,\t,X-Private,, Content-Type, ") },
	{ http_token_lit (", X-Second, ,") },
	{ http_token_lit (" ,Content-Encoding, X-XSS-Protection, close, \t") } } },
    { "names and whitespace split across vector chunks",
      { { http_token_lit ("               X-Private, Content-Type") },
	{ http_token_lit (
	  "    X-Second                 ,CONTENT-encoding, X-XSS-Protection, close") },
	{ http_token_lit (
	  "                                \t                                ") } } },
    { "commas at vector boundaries",
      { { http_token_lit ("       X-Private,Content-Type") },
	{ http_token_lit ("       X-Second,Content-Encoding") },
	{ http_token_lit ("               X-XSS-Protection,close,   ") } } },
    { "embedded whitespace does not split names",
      { { http_token_lit ("X-Keep \t X-Private, keep-alive, X-Private") },
	{ http_token_lit ("Content-Type, X-Second") },
	{ http_token_lit ("Content-Encoding, X-XSS-Protection, close") } } },
    { "chunks containing only empty elements",
      { { http_token_lit (" ,\t, , ,\t, , ,\t, , ,\t, , ,\t, , ,\t, , ,\t, , ,\t, ") },
	{ http_token_lit ("X-Private, Content-Type, X-Second") },
	{ http_token_lit ("Content-Encoding, X-XSS-Protection, close") } } },
  };
  const char *connection_names[] = { "cOnNeCtIoN", "CONNECTION", "connection" };
  u8 *rx_buf = 0, *rx_copy __clib_vec_auto_free = 0;

  for (u32 i = 0; i < ARRAY_LEN (fields); i++)
    {
      vec_add2 (headers, field_line, 1);
      *field_line = (http_field_line_t) {
	.name_offset = vec_len (rx_buf),
	.name_len = fields[i].name.len,
	.value_offset = vec_len (rx_buf) + fields[i].name.len,
	.value_len = fields[i].value.len,
	.flags = fields[i].never_index ? HTTP_FIELD_LINE_F_NEVER_INDEX : 0,
      };
      vec_add (rx_buf, fields[i].name.base, fields[i].name.len);
      vec_add (rx_buf, fields[i].value.base, fields[i].value.len);
    }

  http_init_headers_ctx (&expected_ctx, expected_buf, vec_len (expected_buf));
  http_add_custom_header (&expected_ctx, http_token_lit ("x-privat"),
			  http_token_lit ("shorter name"));
  http_add_custom_header (&expected_ctx, http_token_lit ("x-private-extra"),
			  http_token_lit ("longer name"));
  http_add_custom_header (&expected_ctx, http_token_lit ("x-keep"), http_token_lit ("First"));
  http_add_custom_header2 (&expected_ctx, http_token_lit ("x-keep"),
			   http_token_lit ("sEcOnD, Third"), 1);
  http_add_header (&expected_ctx, HTTP_HEADER_SET_COOKIE, http_token_lit ("a=1"));
  http_add_header2 (&expected_ctx, HTTP_HEADER_SET_COOKIE, http_token_lit ("b=2"), 1);
  http_add_custom_header (&expected_ctx, http_token_lit ("x-request-id"),
			  http_token_lit ("AbC123-XyZ"));
  http_add_custom_header2 (&expected_ctx, http_token_lit ("x-request-id"),
			   http_token_lit ("Second-ID"), 1);
  http_add_custom_header2 (&expected_ctx, http_token_lit ("x-mtp-probe"),
			   http_token_lit ("MiXeD-Value"), 1);
  http_add_custom_header (&expected_ctx, http_token_lit ("x^tag_9-with-a-long-custom-name"),
			  http_token_lit ("Keep^Value_9"));
  http_add_custom_header (&expected_ctx, http_token_lit ("x-name-123456789"),
			  http_token_lit ("Sixteen-Bytes"));
  http_add_custom_header2 (&expected_ctx, http_token_lit ("x-name-1234567890"),
			   http_token_lit ("Seventeen-Bytes"), 1);

  u32 fields_len = vec_len (headers), rx_len = vec_len (rx_buf);
  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      vec_set_len (headers, fields_len);
      vec_set_len (rx_buf, rx_len);
      for (u32 j = 0; j < ARRAY_LEN (connection_names); j++)
	{
	  vec_add2 (headers, field_line, 1);
	  *field_line = (http_field_line_t) {
	    .name_offset = vec_len (rx_buf),
	    .name_len = strlen (connection_names[j]),
	    .value_offset = vec_len (rx_buf) + strlen (connection_names[j]),
	    .value_len = cases[i].connection[j].len,
	  };
	  vec_add (rx_buf, connection_names[j], strlen (connection_names[j]));
	  vec_add (rx_buf, cases[i].connection[j].base, cases[i].connection[j].len);
	}

      http_init_headers_ctx (&headers_ctx, headers_buf, vec_len (headers_buf));
      msg.data.headers_ctx = pointer_to_uword (headers);
      msg.data.headers_len = vec_len (rx_buf);
      rx_copy = vec_dup (rx_buf);
      rv = http_headers_rx_to_tx (msg, rx_buf, &headers_ctx);
      HTTP_TEST ((rv == 0 && headers_ctx.tail_offset == expected_ctx.tail_offset &&
		  !memcmp (headers_buf, expected_buf, headers_ctx.tail_offset)),
		 "Connection filtering with %s preserves unrelated repeated values and flags",
		 cases[i].description);
      HTTP_TEST (!memcmp (rx_buf, rx_copy, vec_len (rx_buf)),
		 "custom name normalization preserves RX bytes with %s", cases[i].description);
      vec_free (rx_copy);
    }

  vec_free (rx_buf);
  vec_free (headers);
  vec_free (headers_buf);
  vec_free (expected_buf);
  return 0;
}

static int
http_test_custom_header_name_len (vlib_main_t *vm)
{
  http_app_header_name_t *name_token;
  http_headers_ctx_t ctx;
  u8 *buf = 0, *name = 0;
  u32 expected_len;
  int rv;

  vec_validate_init_empty (name, CLIB_U16_MAX, 'a');
  vec_validate (buf, 2 * CLIB_U16_MAX);
  http_init_headers_ctx (&ctx, buf, vec_len (buf));

  rv = http_add_custom_header (&ctx, (char *) name, vec_len (name), http_token_lit ("v"));
  HTTP_TEST ((rv == -1 && ctx.tail_offset == 0),
	     "custom header name of %u bytes rejected (rv %d, tail_offset %u)", vec_len (name), rv,
	     ctx.tail_offset);

  rv = http_add_custom_header (&ctx, (char *) name, CLIB_U16_MAX, http_token_lit ("v"));
  name_token = (http_app_header_name_t *) buf;
  expected_len = sizeof (http_app_header_name_t) + CLIB_U16_MAX + sizeof (http_custom_token_t) + 1;
  HTTP_TEST ((rv == 0 && name_token->len == CLIB_U16_MAX && ctx.tail_offset == expected_len),
	     "custom header name of %u bytes added (rv %d, len %u, tail_offset %u)", CLIB_U16_MAX,
	     rv, name_token->len, ctx.tail_offset);

  vec_free (name);
  vec_free (buf);
  return 0;
}

static int
http_test_rx_publication (vlib_main_t *vm)
{
  session_enable_disable_args_t session_args = {
    .is_en = 1,
    .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
  };
  clib_error_t *error;
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http-rx-publication",
  };
  fifo_segment_t *fs = 0;
  svm_fifo_t *fifo = 0, *transport_fifo = 0;
  session_t *as = 0, *ts = 0;
  http_ctx_t req = {}, hc = {};
  http_msg_t msg = {}, received;
  svm_fifo_seg_t segs[2];
  u8 expected[9000], actual[sizeof (msg) + sizeof (expected)], marker = 0xa5;
  u32 tail, copied = 0, limit, n_src, moved;
  int n_read, result = 1;

#define RX_TEST(_cond, _comment)                                                                   \
  do                                                                                               \
    {                                                                                              \
      if (!HTTP_TEST_I ((_cond), _comment))                                                        \
	goto done;                                                                                 \
    }                                                                                              \
  while (0)

  /* session_alloc() needs session workers even when no HTTP app is attached. */
  error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }

  fifo_segment_main_init (&fsm, 0);
  RX_TEST (!fifo_segment_create (&fsm, &args), "RX test segment allocated");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  RX_TEST (fifo != 0, "RX test FIFO allocated");
  svm_fifo_set_size (fifo, 16 << 10);
  /* Exercise producer-index wraparound and metadata crossing a chunk boundary. */
  f_head_cptr (fifo)->start_byte = 0u - f_head_cptr (fifo)->length;
  svm_fifo_init_pointers (fifo, ~0u - 64, ~0u - 64);
  as = session_alloc (vm->thread_index);
  as->rx_fifo = fifo;
  req.c_s_index = as->session_index;
  req.c_thread_index = as->thread_index;
  ts = session_alloc (vm->thread_index);
  /* Allocating the transport session may relocate the session pool. */
  as = session_get (req.c_s_index, req.c_thread_index);
  transport_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  RX_TEST (transport_fifo != 0, "transport RX test FIFO allocated");
  svm_fifo_set_size (transport_fifo, 16 << 10);
  ts->rx_fifo = transport_fifo;
  hc.hc_tc_session_handle = session_handle (ts);
  for (u32 i = 0; i < sizeof (expected); i++)
    expected[i] = (i * 17 + 3) & 0xff;
  /* Grow the source in 4K chunks, so two segment slots cannot map it all. */
  for (u32 offset = 0; offset < sizeof (expected); offset += moved)
    {
      moved = clib_min (4096, sizeof (expected) - offset);
      RX_TEST (svm_fifo_enqueue (transport_fifo, moved, expected + offset) == moved,
	       "transport RX bytes queued");
    }
  n_src = ARRAY_LEN (segs);
  n_read = svm_fifo_segments (transport_fifo, 0, segs, &n_src, sizeof (expected));
  RX_TEST (n_src == ARRAY_LEN (segs) && n_read > 0 && n_read < sizeof (expected),
	   "two source segments map fewer bytes than the requested transfer");

  RX_TEST (svm_fifo_enqueue (fifo, 1, &marker) == 1, "previous message is readable");
  tail = fifo->shr->tail;
  for (u32 fragment = 0; fragment < 2; fragment++)
    {
      limit = fragment ? sizeof (expected) : 1;
      moved = http_io_ts_move_to_as (&hc, &req, sizeof (msg) + copied, limit - copied);
      RX_TEST (moved == limit - copied, "transfer completes across partial source mappings");
      copied += moved;
      RX_TEST (svm_fifo_max_dequeue_cons (transport_fifo) == sizeof (expected) - copied,
	       "transport FIFO drains exactly the successfully staged bytes");
      RX_TEST (fifo->shr->tail == tail, "staging leaves the producer tail unchanged");
      if (!fragment)
	RX_TEST (svm_fifo_dequeue (fifo, 1, actual) == 1 && actual[0] == marker,
		 "consumer can drain the previous message during staging");
      RX_TEST (svm_fifo_max_dequeue_cons (fifo) == 0,
	       "polling consumer cannot read partial headers or metadata");
      RX_TEST (svm_fifo_dequeue (fifo, 1, actual) == SVM_FIFO_EEMPTY,
	       "partial headers remain unreadable without relying on notifications");
      http_io_as_rx_peek (&req, sizeof (msg), copied, actual);
      RX_TEST (!memcmp (actual, expected, copied), "parser can read unpublished fragments");
    }

  msg.type = HTTP_MSG_REPLY;
  msg.code = HTTP_STATUS_OK;
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.len = sizeof (expected);
  RX_TEST (!http_io_as_rx_publish (&req, &msg, copied), "complete message published");
  RX_TEST (svm_fifo_max_dequeue_cons (fifo) == sizeof (actual),
	   "metadata and all staged bytes become readable together");
  RX_TEST (svm_fifo_dequeue (fifo, sizeof (actual), actual) == sizeof (actual),
	   "consumer reads the complete message");
  clib_memcpy_fast (&received, actual, sizeof (received));
  RX_TEST (!memcmp (&received, &msg, sizeof (msg)), "published metadata is intact");
  RX_TEST (!memcmp (actual + sizeof (msg), expected, sizeof (expected)),
	   "published headers are intact across FIFO chunks and index wraparound");
  result = 0;

done:
  if (ts)
    session_free (ts);
  if (as)
    session_free (as);
  if (transport_fifo)
    fifo_segment_free_fifo (fs, transport_fifo);
  if (fifo)
    fifo_segment_free_fifo (fs, fifo);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
#undef RX_TEST
}

static int
http_test_streaming_lifecycle (vlib_main_t *vm)
{
  session_enable_disable_args_t session_args = {
    .is_en = 1,
    .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
  };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http-streaming-lifecycle",
  };
  void (*init_tx_buffer) (http_ctx_t *, const http_msg_t *);
  clib_error_t *error;
  fifo_segment_t *fs = 0;
  svm_fifo_t *fifo = 0;
  session_t *as = 0;
  http_ctx_t req = {};
  http_msg_t msg = {}, original;
  u8 body[] = "body";
  uword body_ptr = pointer_to_uword (body);
  http_req_flags_t flags;
  int result = 1;

#define STREAM_TEST(_cond, _comment)                                                               \
  do                                                                                               \
    {                                                                                              \
      if (!HTTP_TEST_I ((_cond), _comment))                                                        \
	goto done;                                                                                 \
    }                                                                                              \
  while (0)

  init_tx_buffer = vlib_get_plugin_symbol ("http_plugin.so", "http_req_tx_buffer_init");
  STREAM_TEST (init_tx_buffer != 0, "TX buffer initializer resolved");
  error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  fifo_segment_main_init (&fsm, 0);
  STREAM_TEST (!fifo_segment_create (&fsm, &args), "streaming test segment allocated");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  STREAM_TEST (fifo != 0, "streaming test FIFO allocated");
  as = session_alloc (vm->thread_index);
  as->tx_fifo = fifo;
  req.c_s_index = as->session_index;
  req.c_thread_index = as->thread_index;

  msg.data.type = HTTP_MSG_DATA_STREAMING;
  original = msg;
  init_tx_buffer (&req, &msg);
  STREAM_TEST (!memcmp (&msg, &original, sizeof (msg)), "streaming preserves app metadata");
  STREAM_TEST (req.tx_buf.type == HTTP_BUFFER_FIFO &&
		 http_buffer_bytes_left (&req.tx_buf) == CLIB_U64_MAX,
	       "streaming uses a FIFO buffer with an internal unlimited length");
  STREAM_TEST (svm_fifo_enqueue (fifo, 4, body) == 4, "body bytes enqueued");
  http_req_app_close (&req, 1 /* is_shutdown */);
  STREAM_TEST ((req.req_flags & HTTP_REQ_F_TX_EOF) && !(req.req_flags & HTTP_REQ_F_APP_CLOSED),
	       "TX shutdown records EOF without full application close");
  STREAM_TEST (svm_fifo_max_dequeue_cons (fifo) == 4 && req.tx_buf.vft,
	       "TX shutdown keeps queued body bytes available for draining");
  http_buffer_drain (&req.tx_buf, 4);
  STREAM_TEST (svm_fifo_max_dequeue_cons (fifo) == 0, "streaming buffer drains after EOF");
  http_buffer_free (&req.tx_buf);

  /* EOF may be queued before the transport processes even an empty message. */
  init_tx_buffer (&req, &msg);
  STREAM_TEST (req.req_flags & HTTP_REQ_F_TX_EOF, "buffer initialization preserves pending EOF");
  http_buffer_free (&req.tx_buf);

  req.req_flags |= HTTP_REQ_F_RX_STREAMING | HTTP_REQ_F_PEER_CLOSED;
  STREAM_TEST (!(req.req_flags & HTTP_REQ_F_RX_EOF), "peer close does not imply delivered RX EOF");
  STREAM_TEST (http_req_rx_mark_eof (&req), "validated and delivered RX completes once");
  STREAM_TEST (!http_req_rx_mark_eof (&req), "repeated RX completion does not notify again");
  STREAM_TEST (!(req.req_flags & HTTP_REQ_F_APP_CLOSED), "RX completion leaves the response open");
  http_req_app_close (&req, 0 /* is_shutdown */);
  STREAM_TEST (req.req_flags & HTTP_REQ_F_APP_CLOSED, "full close remains possible after shutdown");
  flags = req.req_flags;
  http_req_app_close (&req, 1 /* is_shutdown */);
  STREAM_TEST (req.req_flags == flags, "late shutdown does not undo full close");

  req.req_flags = 0;
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.body_len = 4;
  init_tx_buffer (&req, &msg);
  STREAM_TEST (req.tx_buf.type == HTTP_BUFFER_FIFO && http_buffer_bytes_left (&req.tx_buf) == 4 &&
		 !(req.req_flags & HTTP_REQ_F_TX_STREAMING),
	       "known-length inline buffer uses its declared length");
  http_buffer_free (&req.tx_buf);

  msg.data.body_len = 0;
  init_tx_buffer (&req, &msg);
  STREAM_TEST (http_buffer_bytes_left (&req.tx_buf) == 0, "known empty buffer has zero length");
  http_buffer_free (&req.tx_buf);

  msg.data.type = HTTP_MSG_DATA_PTR;
  msg.data.body_len = 4;
  STREAM_TEST (svm_fifo_enqueue (fifo, sizeof (body_ptr), (u8 *) &body_ptr) == sizeof (body_ptr),
	       "body pointer is enqueued before buffer initialization");
  init_tx_buffer (&req, &msg);
  STREAM_TEST (req.tx_buf.type == HTTP_BUFFER_PTR && http_buffer_bytes_left (&req.tx_buf) == 4,
	       "known-length pointer buffer uses its declared length");
  svm_fifo_seg_t *segs;
  u32 n_segs;
  STREAM_TEST (http_buffer_get_segs (&req.tx_buf, 2, &segs, &n_segs) == 2 && n_segs == 1 &&
		 segs[0].data == body,
	       "initialized pointer produces the first body chunk");
  STREAM_TEST (http_buffer_drain (&req.tx_buf, 2) == 0 &&
		 svm_fifo_max_dequeue_cons (fifo) == sizeof (body_ptr),
	       "partial body transfer retains the pointer");
  STREAM_TEST (http_buffer_get_segs (&req.tx_buf, 4, &segs, &n_segs) == 2 && n_segs == 1 &&
		 segs[0].data == body + 2,
	       "pointer advances to the remaining body bytes");
  STREAM_TEST (http_buffer_drain (&req.tx_buf, 2) == sizeof (body_ptr) &&
		 svm_fifo_max_dequeue_cons (fifo) == 0,
	       "completed pointer body releases its pointer");
  result = 0;

done:
  http_buffer_free (&req.tx_buf);
  if (as)
    session_free (as);
  if (fifo)
    fifo_segment_free_fifo (fs, fifo);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
#undef STREAM_TEST
}

static int
http_test_http1_reply_close_case (vlib_main_t *vm, http_req_method_t method,
				  http_req_state_t reply_state, bool complete_rejection)
{
  http_main_t *hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  clib_thread_index_t ti = vm->thread_index;
  http_conn_handle_t handle = { .version = HTTP_VERSION_1 };
  http_req_handle_t req_handle = { .version = HTTP_VERSION_1 };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http1-reply-close",
  };
  svm_fifo_t *app_tx_fifo, *transport_rx_fifo, *transport_tx_fifo;
  http_listener_metadata_t listener_metadata = {};
  session_event_t event;
  http_ctx_t *hc, *req;
  session_t *as, *ts;
  u32 as_index, req_index;
  const bool abort_upload = method == HTTP_REQ_POST;
  int result = 1;

  HTTP_TEST (hm && hm->app_index != APP_INVALID_INDEX, "HTTP transport is enabled");
  application_t *app = application_get (hm->app_index);
  app_worker_t *app_wrk = application_get_default_worker (app);
  http_worker_t *wrk = &hm->wrk[ti];
  session_worker_t *swrk = session_main_get_worker (ti);

  fifo_segment_main_init (&fsm, 0);
  HTTP_TEST (!fifo_segment_create (&fsm, &args), "reply close test segment allocated");
  fifo_segment_t *fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  app_tx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  transport_rx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  transport_tx_fifo =
    fifo_segment_alloc_fifo_w_slice (fs, 0, 2 * HTTP_FIFO_THRESH, FIFO_SEGMENT_TX_FIFO);
  if (!HTTP_TEST_I (app_tx_fifo && transport_rx_fifo && transport_tx_fifo,
		    "reply close test FIFOs allocated"))
    goto free_fifos;

  vlib_worker_thread_barrier_sync (vm);
  as = session_alloc (ti);
  as_index = as->session_index;
  ts = session_alloc (ti);
  as = session_get (as_index, ti);
  as->app_wrk_index = ts->app_wrk_index = app_wrk->wrk_index;
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1 /* is_ip4 */);
  as->session_state = SESSION_STATE_READY;
  as->tx_fifo = app_tx_fifo;
  ts->session_state = SESSION_STATE_TRANSPORT_CLOSING;
  ts->rx_fifo = transport_rx_fifo;
  ts->tx_fifo = transport_tx_fifo;
  svm_fifo_set_event (ts->tx_fifo); /* The fixture handles transport TX. */

  pool_get_aligned_zero (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
  handle.conn_index = hc - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
  req_index = req - wrk->ctx_pool;
  hc = pool_elt_at_index (wrk->ctx_pool, handle.conn_index);
  hc->hc_hc_index = handle.conn_index;
  hc->hc_parent_req_index = req_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->c_thread_index = ti;
  hc->version = HTTP_VERSION_1;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->flags = HTTP_CONN_F_HAS_REQUEST | HTTP_CONN_F_IS_SERVER;
  hc->hc_listener_metadata = &listener_metadata;
  hc->timer_handle = HTTP_TIMER_HANDLE_INVALID;
  ts->opaque = handle.as_u32;
  req_handle.req_index = req_index;
  as->connection_index = req->hr_req_handle = req_handle.as_u32;
  req->hr_hc_index = hc->hc_hc_index;
  req->c_s_index = as_index;
  req->c_thread_index = ti;
  req->method = method;
  req->http1_minor_version = 1;
  if (method == HTTP_REQ_CONNECT)
    req->req_flags |= HTTP_REQ_F_IS_TUNNEL;
  req->upgrade_proto = HTTP_UPGRADE_PROTO_NA;
  req->req_state = HTTP_REQ_STATE_WAIT_APP_REPLY;

  /* Capture application events without dispatching them to the HTTP app. */
  session_event_t *saved_events = app_wrk->wrk_evts[ti];
  u8 was_pending = clib_bitmap_get (swrk->app_wrks_pending_ntf, app_wrk->wrk_index);
  app_wrk->wrk_evts[ti] = 0;
  if (abort_upload)
    {
      req->req_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
      req->to_recv = 8;
    }
  else
    {
      if (complete_rejection && !HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, 1, (u8 *) "x") == 1,
					      "early CONNECT data arrives before receive EOF"))
	goto done;
      app->cb_fns.session_disconnect_callback (ts);
      if (!HTTP_TEST_I (hc->state == HTTP_CONN_STATE_TRANSPORT_CLOSED &&
			  req->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY &&
			  as->session_state == SESSION_STATE_READY && !app_wrk->wrk_evts[ti],
			"receive EOF leaves the pending reply open and queues no disconnect"))
	goto done;
    }

  if (complete_rejection && !abort_upload)
    {
      http_msg_t interim = { .type = HTTP_MSG_REPLY,
			     .code = HTTP_STATUS_CONTINUE,
			     .data = { .type = HTTP_MSG_DATA_INLINE } };
      transport_send_params_t sp = { .max_burst_size = 4 };
      if (!HTTP_TEST_I (svm_fifo_enqueue (as->tx_fifo, sizeof (interim), (u8 *) &interim) ==
			  sizeof (interim),
			"app queues an informational response"))
	goto done;
      tp_vfts[TRANSPORT_PROTO_HTTP].custom_tx (as, &sp);
      if (!HTTP_TEST_I (req->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY &&
			  svm_fifo_max_dequeue_cons (ts->rx_fifo) == 1 && !app_wrk->wrk_evts[ti],
			"informational response leaves the tunnel and early data pending"))
	goto done;
    }

  if (reply_state != HTTP_REQ_STATE_WAIT_APP_REPLY)
    {
      u8 body[] = { 'a', 'b', 'c' };
      http_msg_t msg = { .type = HTTP_MSG_REPLY,
			 .code = method == HTTP_REQ_GET ? HTTP_STATUS_OK : HTTP_STATUS_FORBIDDEN,
			 .data = { .type = HTTP_MSG_DATA_INLINE, .body_len = sizeof (body) } };
      transport_send_params_t sp = { .max_burst_size = 4 };

      if (reply_state == HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA)
	{
	  msg.data.type = HTTP_MSG_DATA_STREAMING;
	  msg.data.body_len = 0;
	}
      else if (reply_state == HTTP_REQ_STATE_APP_IO_MORE_DATA)
	msg.data.body_len += 1;

      if (!HTTP_TEST_I (svm_fifo_enqueue (as->tx_fifo, sizeof (msg), (u8 *) &msg) == sizeof (msg) &&
			  svm_fifo_enqueue (as->tx_fifo, sizeof (body), body) == sizeof (body),
			"app queues reply data"))
	goto done;
      tp_vfts[TRANSPORT_PROTO_HTTP].custom_tx (as, &sp);
      if (!HTTP_TEST_I (req->req_state == reply_state, "reply advances to state %u", reply_state))
	goto done;

      if (reply_state == HTTP_REQ_STATE_WAIT_TRANSPORT_METHOD)
	{
	  u8 received[sizeof (body)];
	  u32 len = svm_fifo_max_dequeue_cons (ts->tx_fifo);
	  if (!HTTP_TEST_I (len > sizeof (body) &&
			      svm_fifo_peek (ts->tx_fifo, len - sizeof (body), sizeof (body),
					     received) == sizeof (body) &&
			      !memcmp (received, body, sizeof (body)),
			    "complete response reaches the transport after receive EOF"))
	    goto done;
	  if (!HTTP_TEST_I (clib_fifo_elts (app_wrk->wrk_evts[ti]) == 1,
			    "reply completion queues a single app notification"))
	    goto done;
	  clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
	  result = !HTTP_TEST_I (event.event_type == SESSION_CTRL_EVT_DISCONNECTED &&
				   event.session_index == as_index,
				 "disconnect follows reply completion");
	  goto done;
	}
      if (!HTTP_TEST_I (as->session_state == SESSION_STATE_READY && !app_wrk->wrk_evts[ti],
			"pending response body still defers disconnect"))
	goto done;
    }

  if (complete_rejection)
    {
      char response[1024];
      const char *expected_body;
      u32 len;

      if (!HTTP_TEST_I (!svm_fifo_max_dequeue_cons (ts->rx_fifo),
			"rejection drops the initial input"))
	goto done;
      if (abort_upload &&
	  !HTTP_TEST_I (svm_fifo_enqueue (ts->rx_fifo, 1, (u8 *) "x") == 1,
			"another upload byte arrives before the reply body is complete"))
	goto done;

      /* The fixture owns the lifecycle of the underlying transport session. */
      ts->session_state = SESSION_STATE_TRANSPORT_DELETED;
      ts->flags |= SESSION_F_APP_CLOSED;
      if (reply_state == HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA)
	{
	  expected_body = "3\r\nabc\r\n0\r\n\r\n";
	  tp_vfts[TRANSPORT_PROTO_HTTP].half_close (as->connection_index, ti, 0);
	}
      else
	{
	  expected_body = "abcd";
	  transport_send_params_t sp = { .max_burst_size = 4 };
	  if (!HTTP_TEST_I (svm_fifo_enqueue (as->tx_fifo, 1, (u8 *) "d") == 1,
			    "app queues the rest of the fixed-length rejection"))
	    goto done;
	  tp_vfts[TRANSPORT_PROTO_HTTP].custom_tx (as, &sp);
	}

      len = svm_fifo_max_dequeue_cons (ts->tx_fifo);
      if (!HTTP_TEST_I (len < sizeof (response) &&
			  svm_fifo_peek (ts->tx_fifo, 0, len, (u8 *) response) == len,
			"the full reply is queued on the transport"))
	goto done;
      if (!HTTP_TEST_I (!svm_fifo_max_dequeue_cons (ts->rx_fifo),
			"reply completion discards unread upload bytes before closing"))
	goto done;
      response[len] = 0;
      const char *final_reply = strstr (response, "HTTP/1.1 403");
      const char *reply_body = final_reply ? strstr (final_reply, "\r\n\r\n") : 0;
      result = !HTTP_TEST_I (
	hc->state == HTTP_CONN_STATE_CLOSED && req->req_state == HTTP_REQ_STATE_IDLE &&
	  as->session_state == SESSION_STATE_TRANSPORT_CLOSED && reply_body &&
	  strstr (final_reply, "\r\nConnection: close\r\n") &&
	  !strcmp (reply_body + 4, expected_body),
	"rejection advertises closure and queues its complete body before closing");
      goto done;
    }

  /* The fixture owns transport cleanup. */
  ts->session_state = SESSION_STATE_TRANSPORT_DELETED;
  ts->flags |= SESSION_F_APP_CLOSED;
  app->cb_fns.session_transport_closed_callback (ts);
  if (!HTTP_TEST_I (as->session_state == SESSION_STATE_TRANSPORT_CLOSED &&
		      clib_fifo_elts (app_wrk->wrk_evts[ti]) == 2,
		    "full closure queues disconnect and transport closed for the pending reply"))
    goto done;
  clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
  if (!HTTP_TEST_I (event.event_type == SESSION_CTRL_EVT_DISCONNECTED &&
		      event.session_index == as_index,
		    "disconnect is the first notification for the CONNECT session"))
    goto done;
  clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
  result = !HTTP_TEST_I (event.event_type == SESSION_CTRL_EVT_TRANSPORT_CLOSED &&
			   event.session_index == as_index && hc->state == HTTP_CONN_STATE_CLOSED,
			 "full closure follows disconnect and closes the HTTP transport");

done:
  clib_fifo_free (app_wrk->wrk_evts[ti]);
  app_wrk->wrk_evts[ti] = saved_events;
  swrk->app_wrks_pending_ntf =
    clib_bitmap_set (swrk->app_wrks_pending_ntf, app_wrk->wrk_index, was_pending);
  http_buffer_free (&req->tx_buf);
  pool_put (wrk->ctx_pool, req);
  pool_put (wrk->ctx_pool, hc);
  session_free (ts);
  session_free (as);
  vlib_worker_thread_barrier_release (vm);

free_fifos:
  if (app_tx_fifo)
    fifo_segment_free_fifo (fs, app_tx_fifo);
  if (transport_rx_fifo)
    fifo_segment_free_fifo (fs, transport_rx_fifo);
  if (transport_tx_fifo)
    fifo_segment_free_fifo (fs, transport_tx_fifo);
  fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
}

static int
http_test_http1_reply_close (vlib_main_t *vm)
{
  return http_test_http1_reply_close_case (vm, HTTP_REQ_GET, HTTP_REQ_STATE_WAIT_TRANSPORT_METHOD,
					   false) ||
	 http_test_http1_reply_close_case (vm, HTTP_REQ_CONNECT, HTTP_REQ_STATE_WAIT_APP_REPLY,
					   false) ||
	 http_test_http1_reply_close_case (vm, HTTP_REQ_CONNECT, HTTP_REQ_STATE_APP_IO_MORE_DATA,
					   false) ||
	 http_test_http1_reply_close_case (vm, HTTP_REQ_CONNECT,
					   HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA, false) ||
	 http_test_http1_reply_close_case (vm, HTTP_REQ_CONNECT, HTTP_REQ_STATE_APP_IO_MORE_DATA,
					   true) ||
	 http_test_http1_reply_close_case (vm, HTTP_REQ_CONNECT,
					   HTTP_REQ_STATE_APP_IO_MORE_STREAMING_DATA, true) ||
	 http_test_http1_reply_close_case (vm, HTTP_REQ_POST, HTTP_REQ_STATE_APP_IO_MORE_DATA,
					   true);
}

static u32
http_test_take_session_event (session_worker_t *wrk, session_evt_type_t type, u32 session_index,
			      session_event_t *event)
{
  svm_msg_q_t *mq = wrk->vpp_event_queue;
  svm_msg_q_msg_t msg, *saved = 0, *saved_msg;
  session_event_t *evt;
  u32 count = svm_msg_q_size (mq), found = 0;

  /* Leave unrelated messages intact, including their ring storage. */
  for (u32 i = 0; i < count; i++)
    {
      svm_msg_q_sub_raw (mq, &msg);
      evt = svm_msg_q_msg_data (mq, &msg);
      if (evt->event_type == type &&
	  (type == SESSION_CTRL_EVT_RPC ?
	     pointer_to_uword (evt->rpc_args.arg) ==
	       session_make_handle (session_index, wrk->vm->thread_index) :
	     evt->session_index == session_index))
	{
	  found++;
	  if (event)
	    *event = *evt;
	  svm_msg_q_free_msg (mq, &msg);
	}
      else
	vec_add1 (saved, msg);
    }
  vec_foreach (saved_msg, saved)
    svm_msg_q_add (mq, saved_msg, 0 /* nowait */);
  vec_free (saved);
  return found;
}

typedef enum
{
  HTTP_TEST_H1_HEADER_RPC,
  HTTP_TEST_H1_HEADER_DEADLINE,
  HTTP_TEST_H1_HEADER_TIMEOUT,
  HTTP_TEST_H1_KEEPALIVE_HEADER_TIMEOUT,
  HTTP_TEST_H1_HEADER_EOF,
  HTTP_TEST_H1_KEEPALIVE_HEADER_EOF,
  HTTP_TEST_H1_HEADER_WORKER_DETACH,
  HTTP_TEST_H1_INITIAL_BODY,
} http_test_h1_header_retry_t;

static bool
http_test_dispatch_http_timer (http_worker_t *wrk, app_worker_t *app_wrk,
			       session_update_time_fn tick, u32 elapsed)
{
  vlib_main_t *vm = wrk->vm;
  clib_thread_index_t ti = vm->thread_index;
  f64 now = wrk->timer_wheel.last_run_time + elapsed;
  tick (now, ti);
  if (!HTTP_TEST_I (wrk->n_pending_timers == 1, "HTTP timer expires"))
    return false;
  wrk->timer_dispatch_loop = vm->main_loop_count - 1;
  tick (now, ti);
  if (wrk->timer_dispatch_queued)
    {
      session_event_t event;
      clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
      if (!HTTP_TEST_I (event.event_type == SESSION_CTRL_EVT_RPC,
			"Timer dispatch runs on the HTTP worker"))
	return false;
      ((void (*) (void *)) event.rpc_args.fp) (event.rpc_args.arg);
    }
  return true;
}

static svm_fifo_t **
http_test_hold_fifo_chunks (fifo_segment_t *fs)
{
  svm_fifo_t *fifo, **held_fifos = 0;

  while ((fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, FIFO_SEGMENT_MIN_FIFO_SIZE,
						  FIFO_SEGMENT_TX_FIFO)))
    vec_add1 (held_fifos, fifo);
  return held_fifos;
}

static svm_msg_q_shared_t *
http_test_init_session_event_queue (svm_msg_q_t *mq, const svm_msg_q_t *worker_mq)
{
  svm_msg_q_ring_cfg_t rings[SESSION_MQ_N_RINGS];
  for (u32 i = 0; i < ARRAY_LEN (rings); i++)
    rings[i] = (svm_msg_q_ring_cfg_t) {
      .nitems = worker_mq->rings[i].nitems,
      .elsize = worker_mq->rings[i].elsize,
    };
  svm_msg_q_cfg_t cfg = {
    .q_nitems = worker_mq->q.shr->maxsize,
    .n_rings = ARRAY_LEN (rings),
    .ring_cfgs = rings,
  };
  svm_msg_q_shared_t *storage = svm_msg_q_alloc (&cfg);
  if (storage)
    svm_msg_q_attach (mq, storage);
  return storage;
}

static bool
http_test_take_header_retry (svm_msg_q_t *mq, session_t *ts, session_event_t *event)
{
  if (svm_msg_q_size (mq) != 1)
    return false;

  svm_msg_q_msg_t msg;
  svm_msg_q_sub_raw (mq, &msg);
  *event = *(session_event_t *) svm_msg_q_msg_data (mq, &msg);
  svm_msg_q_free_msg (mq, &msg);
  return event->event_type == SESSION_CTRL_EVT_RPC &&
	 pointer_to_uword (event->rpc_args.arg) == session_handle (ts);
}

static int
http_test_http1_message_rx_retry (vlib_main_t *vm, http_test_h1_header_retry_t test, bool is_reply,
				  bool expect_continue)
{
  static const u8 interim[] = "HTTP/1.1 100 Continue\r\n\r\n";
  const u32 interim_len = expect_continue ? sizeof (interim) - 1 : 0;
  const u32 ti = vm->thread_index, fragment_len = expect_continue ? 0 : 2048, chunk_len = 4096;
  const bool has_body = test == HTTP_TEST_H1_INITIAL_BODY;
  const bool is_head = is_reply && test == HTTP_TEST_H1_HEADER_RPC;
  const bool long_target = !is_reply && test == HTTP_TEST_H1_HEADER_RPC;
  const bool fragmented = test == HTTP_TEST_H1_HEADER_RPC || test == HTTP_TEST_H1_HEADER_EOF;
  const bool keepalive =
    test == HTTP_TEST_H1_KEEPALIVE_HEADER_TIMEOUT || test == HTTP_TEST_H1_KEEPALIVE_HEADER_EOF;
  const bool times_out =
    test == HTTP_TEST_H1_HEADER_TIMEOUT || test == HTTP_TEST_H1_KEEPALIVE_HEADER_TIMEOUT;
  const char *prefix;
  if (is_reply)
    prefix = has_body || is_head ? "HTTP/1.1 200 OK\r\nContent-Length: 512\r\nX-Pad: " :
				   "HTTP/1.1 200 OK\r\nX-Pad: ";
  else if (long_target)
    prefix = "GET /";
  else
    prefix = has_body ? "POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 512\r\nX-Pad: " :
			"GET / HTTP/1.1\r\nHost: test\r\nX-Pad: ";
  http_msg_t msg;
  const u32 header_len = has_body ? chunk_len - sizeof (msg) : chunk_len + 128;
  const u32 body_len = has_body ? 512 : 0;
  u8 wire[8192], received[sizeof (wire)];
  http_main_t *hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http1-message-rx-retry",
  };
  svm_fifo_t *app_rx, *transport_rx, *transport_tx = 0, **held_fifos = 0, **fifo;
  http_listener_metadata_t listener_metadata = { .refcnt = 2 };
  int result = 1;

#define MESSAGE_RX_TEST(cond, message)                                                             \
  do                                                                                               \
    {                                                                                              \
      if (!HTTP_TEST_I ((cond), message))                                                          \
	goto done;                                                                                 \
    }                                                                                              \
  while (0)

  HTTP_TEST (hm && hm->app_index != APP_INVALID_INDEX, "HTTP transport is enabled");
  http_worker_t *wrk = &hm->wrk[ti];
  HTTP_TEST (!wrk->n_timers && !wrk->n_pending_timers && !wrk->timer_dispatch_queued,
	     "Timer fixture can advance the worker clock in isolation");
  fifo_segment_main_init (&fsm, 0);
  HTTP_TEST (!fifo_segment_create (&fsm, &args), "Message retry segment allocated");
  fifo_segment_t *fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  app_rx = fifo_segment_alloc_fifo_w_slice (fs, 0, chunk_len, FIFO_SEGMENT_RX_FIFO);
  transport_rx = fifo_segment_alloc_fifo_w_slice (fs, 0, sizeof (wire), FIFO_SEGMENT_RX_FIFO);
  if (!HTTP_TEST_I (app_rx && transport_rx, "Message retry FIFOs allocated"))
    goto free_fifos;
  if (long_target)
    {
      transport_tx = fifo_segment_alloc_fifo_w_slice (fs, 0, chunk_len, FIFO_SEGMENT_TX_FIFO);
      if (!HTTP_TEST_I (transport_tx != 0, "Transport FIFO allocated for a possible error reply"))
	goto free_fifos;
    }
  svm_fifo_set_size (app_rx, 16 << 10);
  clib_memset (wire, 'a', header_len);
  clib_memcpy_fast (wire, prefix, strlen (prefix));
  const char *suffix = long_target ? " HTTP/1.1\r\nHost: test\r\n\r\n" : "\r\n\r\n";
  clib_memcpy_fast (wire + header_len - strlen (suffix), suffix, strlen (suffix));
  for (u32 i = 0; i < body_len; i++)
    wire[header_len + i] = i;

  application_t *app = application_get (hm->app_index);
  app_worker_t *app_wrk = application_get_default_worker (app);
  session_worker_t *swrk = session_main_get_worker (ti);
  svm_msg_q_t *saved_mq = swrk->vpp_event_queue, test_mq = {};
  svm_msg_q_shared_t *mq_storage = http_test_init_session_event_queue (&test_mq, saved_mq);
  if (!HTTP_TEST_I (mq_storage != 0, "Private session event queue allocated"))
    goto free_fifos;

  vlib_worker_thread_barrier_sync (vm);
  /* Capture fixture events without consuming any pending worker messages. */
  swrk->vpp_event_queue = &test_mq;
  u32 listener_index = session_alloc (ti)->session_index;
  u32 as_index = session_alloc (ti)->session_index;
  session_t *ts = session_alloc (ti);
  session_t *as = session_get (as_index, ti);
  session_t *listener = session_get (listener_index, ti);
  listener->session_state = SESSION_STATE_LISTENING;
  as->app_wrk_index = ts->app_wrk_index = app_wrk->wrk_index;
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1);
  as->session_state = is_reply || keepalive ? SESSION_STATE_READY : SESSION_STATE_ACCEPTING;
  as->listener_handle = session_handle (listener);
  as->rx_fifo = app_rx;
  ts->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_TCP, 1);
  ts->session_state = SESSION_STATE_READY;
  ts->rx_fifo = transport_rx;
  ts->tx_fifo = transport_tx;
  tcp_connection_t *tc = tcp_connection_alloc (ti);
  ts->connection_index = tc->c_c_index;
  tc->c_s_index = ts->session_index;
  tc->c_proto = TRANSPORT_PROTO_TCP;

  http_ctx_t *hc, *req;
  pool_get_aligned_zero (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
  http_conn_handle_t handle = { .version = HTTP_VERSION_1, .conn_index = hc - wrk->ctx_pool };
  pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
  http_req_handle_t req_handle = { .version = HTTP_VERSION_1, .req_index = req - wrk->ctx_pool };
  hc = pool_elt_at_index (wrk->ctx_pool, handle.conn_index);
  hc->hc_hc_index = handle.conn_index;
  hc->hc_parent_req_index = req_handle.req_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->hc_pa_session_handle = session_handle (as);
  hc->hc_listener_metadata = &listener_metadata;
  /* The long request fits in the actual FIFO even though it exceeds the configured size. */
  hc->hc_app_rx_fifo_size = long_target ? chunk_len : svm_fifo_size (app_rx);
  hc->hc_timeout = HTTP_CONN_TIMEOUT;
  hc->c_thread_index = ti;
  hc->version = HTTP_VERSION_1;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->flags = HTTP_CONN_F_HAS_REQUEST;
  if (!is_reply)
    hc->flags |= HTTP_CONN_F_IS_SERVER;
  hc->timer_handle = HTTP_TIMER_HANDLE_INVALID;
  ts->opaque = handle.as_u32;
  as->connection_index = req->hr_req_handle = req_handle.as_u32;
  req->hr_hc_index = hc->hc_hc_index;
  req->c_s_index = as_index;
  req->c_thread_index = ti;
  req->req_state =
    is_reply ? HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY : HTTP_REQ_STATE_WAIT_TRANSPORT_METHOD;
  req->method = is_head ? HTTP_REQ_HEAD : HTTP_REQ_GET;

  session_event_t *saved_events = app_wrk->wrk_evts[ti], event;
  u8 was_pending = clib_bitmap_get (swrk->app_wrks_pending_ntf, app_wrk->wrk_index);
  app_wrk->wrk_evts[ti] = 0;
  http_wrk_stats_t saved_stats = wrk->stats;
  u64 *pressure = wrk->stats.backpressure[HTTP_VERSION_1];
  u64 egrow = pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW];
  u64 *responses = &wrk->stats.messages[HTTP_VERSION_1][HTTP_MESSAGE_STAT_RESPONSES_RECEIVED_2XX];
  u64 *informational =
    &wrk->stats.messages[HTTP_VERSION_1][HTTP_MESSAGE_STAT_RESPONSES_RECEIVED_1XX];
  u64 replies_received = *responses;
  u64 informational_received = *informational;
  u32 n_time_fns = vec_len (swrk->update_time_fns);
  u32 remaining = header_len + body_len - fragment_len - fragmented;

  if (test == HTTP_TEST_H1_KEEPALIVE_HEADER_EOF)
    {
      MESSAGE_RX_TEST (svm_fifo_enqueue (transport_rx, 2, (const u8 *) "GE") == 2,
		       "The next request starts with a partial method");
      app->cb_fns.builtin_app_rx_callback (ts);
      MESSAGE_RX_TEST (svm_fifo_max_dequeue_cons (transport_rx) == 2 &&
			 !clib_fifo_elts (app_wrk->wrk_evts[ti]),
		       "The partial method remains buffered before FIN");
      ts->session_state = SESSION_STATE_TRANSPORT_CLOSING;
      app->cb_fns.session_disconnect_callback (ts);
      MESSAGE_RX_TEST (!svm_fifo_max_dequeue_cons (transport_rx) &&
			 !svm_fifo_max_dequeue_cons (app_rx) &&
			 clib_fifo_elts (app_wrk->wrk_evts[ti]) == 1,
		       "FIN discards the truncated keep-alive request and queues one app event");
      clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
      MESSAGE_RX_TEST (event.event_type == SESSION_CTRL_EVT_DISCONNECTED &&
			 event.session_index == as_index,
		       "The accepted app session receives the disconnect");
      result = 0;
      goto done;
    }

  if (expect_continue)
    {
      /* Simulate a reused, empty FIFO with too little backing for a new record. */
      u32 earlier_len = chunk_len - sizeof (msg) + 1;
      svm_fifo_enqueue_nocopy (app_rx, earlier_len);
      MESSAGE_RX_TEST (svm_fifo_dequeue_drop (app_rx, earlier_len) == earlier_len &&
			 svm_fifo_enqueue (transport_rx, interim_len, interim) == interim_len,
		       "100 buffered with room for its record only after app FIFO growth");
      req->req_flags |= HTTP_REQ_F_TX_EXPECT_CONTINUE;
    }
  else
    {
      MESSAGE_RX_TEST (svm_fifo_enqueue (transport_rx, fragment_len, wire) == fragment_len,
		       "First header fragment buffered");
      /* Install the fixture's pending session instead of allocating one from the listener. */
      app->cb_fns.builtin_app_rx_callback (ts);
      if (!is_reply && !keepalive)
	hc->flags |= HTTP_CONN_F_NO_APP_SESSION;
      MESSAGE_RX_TEST (req->http1_rx_staged_len == fragment_len &&
			 !svm_fifo_max_dequeue_cons (app_rx) &&
			 !svm_fifo_max_dequeue_cons (transport_rx),
		       "First fragment staged without publication");
    }
  MESSAGE_RX_TEST (svm_fifo_enqueue (transport_rx, remaining, wire + fragment_len) == remaining,
		   "Remaining message data buffered");
  held_fifos = http_test_hold_fifo_chunks (fs);
  MESSAGE_RX_TEST (vec_len (held_fifos), "FIFO segment exhausted by held chunks");

  app->cb_fns.builtin_app_rx_callback (ts);
  MESSAGE_RX_TEST (pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow + 1,
		   "RX reports an app FIFO growth failure");
  if (!has_body)
    {
      MESSAGE_RX_TEST (
	hc->rx_headers_blocked && hc->timer_handle != HTTP_TIMER_HANDLE_INVALID &&
	  req->http1_rx_staged_len == fragment_len &&
	  svm_fifo_max_dequeue_cons (transport_rx) == interim_len + remaining &&
	  !svm_fifo_max_dequeue_cons (app_rx) && !clib_fifo_elts (app_wrk->wrk_evts[ti]) &&
	  *responses == replies_received && *informational == informational_received &&
	  !(req->req_flags & HTTP_REQ_F_RX_CONTINUE_REPORTED),
	"Header growth failure leaves the message unpublished with a deadline");
      MESSAGE_RX_TEST (http_test_take_header_retry (&test_mq, ts, &event),
		       "Header pressure queues one forced RPC on the transport worker");
      if (test == HTTP_TEST_H1_HEADER_WORKER_DETACH)
	{
	  /* Detach leaves the shared listener running while the app close is queued. */
	  as->session_state = SESSION_STATE_CLOSING;
	  as->flags |= SESSION_F_APP_CLOSED;
	  as->app_wrk_index = APP_INVALID_INDEX;
	  fifo_segment_free_fifo (fs, vec_pop (held_fifos));
	  ((void (*) (void *)) event.rpc_args.fp) (event.rpc_args.arg);
	  MESSAGE_RX_TEST (
	    hc->rx_headers_blocked && !req->http1_header_retry_pending &&
	      svm_fifo_max_dequeue_cons (transport_rx) == remaining &&
	      !svm_fifo_max_dequeue_cons (app_rx) && !clib_fifo_elts (app_wrk->wrk_evts[ti]),
	    "The RPC skips a detached worker even after FIFO memory becomes available");
	  ts->flags |= SESSION_F_APP_CLOSED; /* The fixture owns transport cleanup. */
	  session_update_time_fn tick = swrk->update_time_fns[n_time_fns];
	  if (!http_test_dispatch_http_timer (wrk, app_wrk, tick, HTTP_RX_HEADER_TIMEOUT + 1))
	    goto done;
	  MESSAGE_RX_TEST (hc->state == HTTP_CONN_STATE_CLOSED &&
			     !clib_fifo_elts (app_wrk->wrk_evts[ti]) &&
			     !svm_fifo_max_dequeue_cons (app_rx),
			   "The deadline closes without delivering headers to the detached worker");
	  result = 0;
	  goto done;
	}
      if (test == HTTP_TEST_H1_HEADER_EOF)
	{
	  ts->flags |= SESSION_F_APP_CLOSED; /* The fixture owns transport cleanup. */
	  ts->session_state = SESSION_STATE_TRANSPORT_CLOSING;
	  app->cb_fns.session_disconnect_callback (ts);
	  ((void (*) (void *)) event.rpc_args.fp) (event.rpc_args.arg);
	  MESSAGE_RX_TEST (hc->state == HTTP_CONN_STATE_CLOSED && !hc->rx_headers_blocked &&
			     pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow + 1 &&
			     !svm_fifo_max_dequeue_cons (transport_rx) &&
			     clib_fifo_elts (app_wrk->wrk_evts[ti]) == (is_reply ? 2 : 0),
			   "FIN closes a truncated message and cancels its pending retry");
	  result = 0;
	  goto done;
	}
      if (fragmented)
	fifo_segment_free_fifo (fs, vec_pop (held_fifos));
      ((void (*) (void *)) event.rpc_args.fp) (event.rpc_args.arg);
      MESSAGE_RX_TEST (!svm_msg_q_size (&test_mq), "Forced RPC does not requeue itself");
      if (fragmented)
	{
	  MESSAGE_RX_TEST (!hc->rx_headers_blocked && req->http1_rx_staged_len == header_len - 1 &&
			     !svm_fifo_max_dequeue_cons (app_rx) &&
			     svm_fifo_enqueue (transport_rx, 1, wire + header_len - 1) == 1,
			   "RPC resumes fragmented staging and restores the idle timer");
	  app->cb_fns.builtin_app_rx_callback (ts);
	}
      else
	{
	  MESSAGE_RX_TEST (pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow + 2 &&
			     hc->rx_headers_blocked &&
			     vec_len (swrk->update_time_fns) == n_time_fns + 1,
			   "Persistent pressure leaves the deadline armed after the RPC");
	  if (test == HTTP_TEST_H1_HEADER_DEADLINE)
	    fifo_segment_free_fifo (fs, vec_pop (held_fifos));
	  else
	    ts->flags |= SESSION_F_APP_CLOSED; /* The fixture owns transport cleanup. */

	  session_update_time_fn tick = swrk->update_time_fns[n_time_fns];
	  if (!http_test_dispatch_http_timer (wrk, app_wrk, tick, HTTP_RX_HEADER_TIMEOUT + 1))
	    goto done;
	  if (times_out)
	    {
	      u32 expected_events = is_reply || keepalive ? 2 : 0;
	      MESSAGE_RX_TEST (hc->state == HTTP_CONN_STATE_CLOSED &&
				 pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow + 3 &&
				 hc->timer_handle == HTTP_TIMER_HANDLE_INVALID &&
				 !svm_fifo_max_dequeue_cons (app_rx) &&
				 clib_fifo_elts (app_wrk->wrk_evts[ti]) == expected_events,
			       "Final failed attempt closes without publishing the message");
	      if (keepalive)
		{
		  clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
		  MESSAGE_RX_TEST (event.event_type == SESSION_CTRL_EVT_DISCONNECTED &&
				     as->session_state == SESSION_STATE_TRANSPORT_CLOSED,
				   "Header timeout notifies the accepted keep-alive session");
		}
	      result = 0;
	      goto done;
	    }
	  MESSAGE_RX_TEST (hc->state == HTTP_CONN_STATE_ESTABLISHED &&
			     hc->timer_handle != HTTP_TIMER_HANDLE_INVALID,
			   "Final attempt recovers the blocked message and rearms the timer");
	  if (expect_continue)
	    {
	      MESSAGE_RX_TEST (
		hc->rx_headers_blocked && req->status_code == HTTP_STATUS_OK &&
		  (req->req_flags & HTTP_REQ_F_RX_CONTINUE_REPORTED) &&
		  *informational == informational_received + 1 && *responses == replies_received &&
		  svm_fifo_dequeue (app_rx, sizeof (msg), (u8 *) &msg) == sizeof (msg) &&
		  msg.type == HTTP_MSG_REPLY && msg.code == HTTP_STATUS_CONTINUE && !msg.data.len &&
		  !svm_fifo_max_dequeue_cons (app_rx) &&
		  svm_fifo_max_dequeue_cons (transport_rx) == remaining,
		"100 publishes once at its deadline and the buffered final reply awaits growth");
	      MESSAGE_RX_TEST (http_test_take_header_retry (&test_mq, ts, &event),
			       "Final reply gets its own forced RPC and deadline");
	      fifo_segment_free_fifo (fs, vec_pop (held_fifos));
	      ((void (*) (void *)) event.rpc_args.fp) (event.rpc_args.arg);
	    }
	}
    }

  /* The fixture's app worker also queues RX events for the transport session. */
  u32 app_rx_events = 0;
  session_event_t *evt;
  clib_fifo_foreach (evt, app_wrk->wrk_evts[ti], ({
		       if (evt->event_type == SESSION_IO_EVT_RX && evt->session_index == as_index)
			 app_rx_events++;
		     }));
  MESSAGE_RX_TEST (
    !(hc->flags & HTTP_CONN_F_NO_APP_SESSION) && !hc->rx_headers_blocked && app_rx_events == 1 &&
      (is_reply || clib_fifo_elts (app_wrk->wrk_evts[ti]) == 2) &&
      svm_fifo_dequeue (app_rx, sizeof (msg), (u8 *) &msg) == sizeof (msg) &&
      msg.type == (is_reply ? HTTP_MSG_REPLY : HTTP_MSG_REQUEST) &&
      (!is_reply || msg.code == HTTP_STATUS_OK) && msg.data.len == header_len &&
      msg.data.body_len == (is_head ? 512 : body_len) &&
      svm_fifo_dequeue (app_rx, header_len, received) == header_len &&
      !memcmp (wire, received, header_len) && *responses == replies_received + is_reply &&
      *informational == informational_received + expect_continue,
    "Headers publish intact with one RX event and replies are counted once");
  if (has_body)
    {
      MESSAGE_RX_TEST (
	req->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA && req->to_recv == body_len &&
	  svm_fifo_needs_deq_ntf (app_rx, header_len) &&
	  svm_fifo_max_dequeue_cons (transport_rx) == body_len,
	"Initial body growth failure leaves payload for normal RX after app dequeue");
      fifo_segment_free_fifo (fs, vec_pop (held_fifos));
      svm_fifo_clear_deq_ntf (app_rx);
      as->session_state = SESSION_STATE_READY;
      transport_app_rx_evt (TRANSPORT_PROTO_HTTP, as->connection_index, ti);
      MESSAGE_RX_TEST (!req->to_recv && svm_fifo_dequeue (app_rx, body_len, received) == body_len &&
			 !memcmp (wire + header_len, received, body_len),
		       "App dequeue resumes the initial body without losing payload");
    }
  MESSAGE_RX_TEST (
    req->req_state == (is_reply ? HTTP_REQ_STATE_WAIT_APP_METHOD : HTTP_REQ_STATE_WAIT_APP_REPLY) &&
      !svm_fifo_max_dequeue_cons (transport_rx) && !svm_fifo_max_dequeue_cons (app_rx),
    "Message completes and advances to the next app state");
  result = 0;

done:
  if (transport_tx)
    {
      session_evt_elt_t *elt, *head = clib_llist_elt (swrk->event_elts, swrk->ctrl_head);
      clib_llist_foreach_safe (swrk->event_elts, evt_list, head, elt, ({
				 if (elt->evt.event_type == SESSION_CTRL_EVT_HALF_CLOSE &&
				     elt->evt.session_handle == session_handle (ts))
				   {
				     clib_llist_remove (swrk->event_elts, evt_list, elt);
				     clib_llist_put (swrk->event_elts, elt);
				   }
			       }));
    }
  hc->flags &= ~HTTP_CONN_F_HAS_REQUEST;
  app->cb_fns.session_cleanup_callback (ts, SESSION_CLEANUP_SESSION);
  clib_fifo_free (app_wrk->wrk_evts[ti]);
  app_wrk->wrk_evts[ti] = saved_events;
  swrk->app_wrks_pending_ntf =
    clib_bitmap_set (swrk->app_wrks_pending_ntf, app_wrk->wrk_index, was_pending);
  wrk->stats = saved_stats;
  vec_free (req->headers);
  vec_free (req->target);
  pool_put (wrk->ctx_pool, req);
  tcp_connection_free (tc);
  session_free (ts);
  session_free (as);
  session_free (listener);
  swrk->vpp_event_queue = saved_mq;
  vlib_worker_thread_barrier_release (vm);
  svm_msg_q_cleanup (&test_mq);
  clib_mem_free (mq_storage);

free_fifos:
  vec_foreach (fifo, held_fifos)
    fifo_segment_free_fifo (fs, *fifo);
  vec_free (held_fifos);
  if (app_rx)
    fifo_segment_free_fifo (fs, app_rx);
  if (transport_rx)
    fifo_segment_free_fifo (fs, transport_rx);
  if (transport_tx)
    fifo_segment_free_fifo (fs, transport_tx);
  fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
#undef MESSAGE_RX_TEST
}

static int
http_test_http1_message_rx_retries (vlib_main_t *vm, bool is_reply)
{
  return http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_HEADER_RPC, is_reply, false) ||
	 http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_HEADER_DEADLINE, is_reply, false) ||
	 http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_HEADER_TIMEOUT, is_reply, false) ||
	 (!is_reply &&
	  (http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_KEEPALIVE_HEADER_TIMEOUT, false,
					     false) ||
	   http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_KEEPALIVE_HEADER_EOF, false, false) ||
	   http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_HEADER_WORKER_DETACH, false,
					     false))) ||
	 http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_HEADER_EOF, is_reply, false) ||
	 http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_INITIAL_BODY, is_reply, false) ||
	 (is_reply &&
	  (http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_HEADER_DEADLINE, true, true) ||
	   http_test_http1_message_rx_retry (vm, HTTP_TEST_H1_HEADER_TIMEOUT, true, true)));
}

typedef enum
{
  HTTP_TEST_H1_RX_DEQUEUE,
  HTTP_TEST_H1_RX_TIMER,
  HTTP_TEST_H1_RX_TIMEOUT,
} http_test_h1_rx_retry_t;

static int
http_test_http1_rx_retry_case (vlib_main_t *vm, http_req_state_t state,
			       http_test_h1_rx_retry_t test)
{
  http_main_t *hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  clib_thread_index_t ti = vm->thread_index;
  const bool empty_app_fifo = test != HTTP_TEST_H1_RX_DEQUEUE;
  const bool is_udp = http_req_state_is_udp_tunnel (state);
  const bool is_draft03 = state == HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03;
  const bool is_chunked = state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA;
  static const u8 chunk_header[] = "101\r\n", chunk_end[] = "\r\n0\r\n\r\n";
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http1-rx-retry",
  };
  svm_fifo_t *app_rx, *transport_rx, **held_fifos = 0, **fifo;
  u8 data[257], received[sizeof (data)];
  u8 capsule[HTTP_UDP_PROXY_DATAGRAM_CAPSULE_OVERHEAD + sizeof (data)];
  u8 chunked[sizeof (chunk_header) + sizeof (data) + sizeof (chunk_end) - 2];
  const u8 *wire = data;
  u32 wire_len = sizeof (data);
  u32 first_write = 0, wire_consumed = 0;
  u32 app_len = sizeof (data);
  u32 queued_len = (8 << 10) - sizeof (data);
  http_listener_metadata_t listener_metadata = { .refcnt = 2 };
  tcp_connection_t *tc = 0;
  int result = 1;

  if (is_udp)
    app_len += sizeof (session_dgram_hdr_t);
  else
    queued_len++;
  if (empty_app_fifo)
    queued_len = 4096;

  HTTP_TEST (hm && hm->app_index != APP_INVALID_INDEX, "HTTP transport is enabled");
  http_worker_t *wrk = &hm->wrk[ti];
  HTTP_TEST (!wrk->n_timers && !wrk->n_pending_timers && !wrk->timer_dispatch_queued,
	     "Timer fixture can advance the worker clock in isolation");
  fifo_segment_main_init (&fsm, 0);
  HTTP_TEST (!fifo_segment_create (&fsm, &args), "RX retry segment allocated");
  fifo_segment_t *fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  app_rx = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  transport_rx = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  if (!HTTP_TEST_I (app_rx && transport_rx, "RX FIFOs allocated"))
    goto free_fifos;

  /* Put the tail near a chunk boundary so a write can need more backing storage. */
  svm_fifo_set_size (app_rx, 16 << 10);
  if (!HTTP_TEST_I (!svm_fifo_provision_chunks (app_rx, 0, 0, queued_len),
		    "App FIFO storage provisioned for earlier data"))
    goto free_fifos;
  svm_fifo_enqueue_nocopy (app_rx, queued_len);
  if (empty_app_fifo)
    {
      if (!HTTP_TEST_I (svm_fifo_dequeue_drop (app_rx, queued_len) == queued_len,
			"App has already drained the FIFO up to the end of its backing chunk"))
	goto free_fifos;
      queued_len = 0;
    }
  held_fifos = http_test_hold_fifo_chunks (fs);
  if (is_udp && !empty_app_fifo &&
      !HTTP_TEST_I (!svm_fifo_provision_chunks (app_rx, 0, 0, sizeof (data)),
		    "UDP payload alone fits in the allocated storage"))
    goto free_fifos;
  if (!HTTP_TEST_I (vec_len (held_fifos) &&
		      svm_fifo_provision_chunks (app_rx, 0, 0, app_len) == SVM_FIFO_EGROW,
		    "App FIFO has logical space but cannot grow"))
    goto free_fifos;
  for (u32 i = 0; i < sizeof (data); i++)
    data[i] = (i * 17 + 3) & 0xff;
  if (is_udp)
    {
      u8 *payload = http_encap_udp_payload_datagram (capsule, sizeof (data), is_draft03);
      clib_memcpy_fast (payload, data, sizeof (data));
      wire = capsule;
      wire_len = payload - capsule + sizeof (data);
    }
  else if (is_chunked)
    {
      u32 header_len = sizeof (chunk_header) - 1;
      clib_memcpy_fast (chunked, chunk_header, header_len);
      clib_memcpy_fast (chunked + header_len, data, sizeof (data));
      clib_memcpy_fast (chunked + header_len + sizeof (data), chunk_end, sizeof (chunk_end) - 1);
      wire = chunked;
      wire_len = sizeof (chunked);
      first_write = empty_app_fifo ? 0 : (8 << 10) - queued_len;
      wire_consumed = header_len + first_write;
    }
  if (!HTTP_TEST_I (svm_fifo_enqueue (transport_rx, wire_len, wire) == wire_len,
		    "Data buffered in transport"))
    goto free_fifos;

  application_t *app = application_get (hm->app_index);
  app_worker_t *app_wrk = application_get_default_worker (app);
  session_worker_t *swrk = session_main_get_worker (ti);
  svm_msg_q_t *saved_mq = swrk->vpp_event_queue, test_mq = {};
  svm_msg_q_shared_t *mq_storage = http_test_init_session_event_queue (&test_mq, saved_mq);
  if (!HTTP_TEST_I (mq_storage != 0, "Private session event queue allocated"))
    goto free_fifos;

  u32 n_time_fns = vec_len (swrk->update_time_fns);
  bool eof = !is_udp && (!is_chunked || empty_app_fifo);
  vlib_worker_thread_barrier_sync (vm);
  swrk->vpp_event_queue = &test_mq;
  u32 as_index = session_alloc (ti)->session_index;
  session_t *ts = session_alloc (ti);
  session_t *as = session_get (as_index, ti);
  as->app_wrk_index = ts->app_wrk_index = app_wrk->wrk_index;
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1 /* is_ip4 */);
  as->session_state = SESSION_STATE_READY;
  as->rx_fifo = app_rx;
  ts->session_state = eof ? SESSION_STATE_TRANSPORT_CLOSING : SESSION_STATE_READY;
  ts->rx_fifo = transport_rx;
  if (test == HTTP_TEST_H1_RX_TIMEOUT)
    {
      ts->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_TCP, 1);
      tc = tcp_connection_alloc (ti);
      ts->connection_index = tc->c_c_index;
      tc->c_s_index = ts->session_index;
      tc->c_proto = TRANSPORT_PROTO_TCP;
    }

  http_ctx_t *hc, *req;
  pool_get_aligned_zero (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
  http_conn_handle_t handle = { .version = HTTP_VERSION_1, .conn_index = hc - wrk->ctx_pool };
  pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
  http_req_handle_t req_handle = { .version = HTTP_VERSION_1, .req_index = req - wrk->ctx_pool };
  hc = pool_elt_at_index (wrk->ctx_pool, handle.conn_index);
  hc->hc_hc_index = handle.conn_index;
  hc->hc_parent_req_index = req_handle.req_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->hc_listener_metadata = &listener_metadata;
  hc->hc_timeout = HTTP_CONN_TIMEOUT;
  hc->c_thread_index = ti;
  hc->version = HTTP_VERSION_1;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->flags = HTTP_CONN_F_HAS_REQUEST | HTTP_CONN_F_IS_SERVER;
  hc->timer_handle = HTTP_TIMER_HANDLE_INVALID;
  ts->opaque = handle.as_u32;
  as->connection_index = req->hr_req_handle = req_handle.as_u32;
  req->hr_hc_index = hc->hc_hc_index;
  req->c_s_index = as_index;
  req->c_thread_index = ti;
  req->req_state = state;
  if (state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA)
    {
      req->req_flags = HTTP_REQ_F_RX_BODY_PENDING;
      req->to_recv = sizeof (data);
    }
  else if (is_chunked)
    {
      req->method = HTTP_REQ_POST;
      req->req_flags = HTTP_REQ_F_RX_STREAMING | HTTP_REQ_F_RX_BODY_PENDING;
    }
  else
    {
      req->method = is_draft03 ? HTTP_REQ_CONNECT_UDP : HTTP_REQ_CONNECT;
      req->upgrade_proto =
	is_udp && !is_draft03 ? HTTP_UPGRADE_PROTO_CONNECT_UDP : HTTP_UPGRADE_PROTO_NA;
      req->req_flags = HTTP_REQ_F_IS_TUNNEL;
    }
  u32 to_recv = req->to_recv;

  session_event_t *saved_events = app_wrk->wrk_evts[ti];
  u8 was_pending = clib_bitmap_get (swrk->app_wrks_pending_ntf, app_wrk->wrk_index);
  app_wrk->wrk_evts[ti] = 0;
  http_wrk_stats_t saved_stats = wrk->stats;
  u64 *pressure = wrk->stats.backpressure[HTTP_VERSION_1];
  u64 egrow = pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW];
  u64 efull = pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EFULL];
  u64 *stats = wrk->stats.bodies[HTTP_VERSION_1][HTTP_BODY_REQUEST_RECEIVED];
  u64 bytes = stats[HTTP_BODY_STAT_BYTES], completed = stats[HTTP_BODY_STAT_COMPLETED];
  u64 aborted = stats[HTTP_BODY_STAT_ABORTED];

  http_conn_state_t conn_state =
    eof ? HTTP_CONN_STATE_TRANSPORT_CLOSED : HTTP_CONN_STATE_ESTABLISHED;
  bool test_fifo_full = is_udp && !empty_app_fifo;
  if (test_fifo_full)
    {
      u32 capacity = svm_fifo_size (app_rx);
      svm_fifo_set_size (app_rx, queued_len + app_len - 1);
      app->cb_fns.builtin_app_rx_callback (ts);
      svm_fifo_set_size (app_rx, capacity);
      if (!HTTP_TEST_I (pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EFULL] == efull + 1 &&
			  pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow &&
			  (svm_fifo_get_want_deq_ntf (app_rx) & SVM_FIFO_WANT_DEQ_NOTIF) &&
			  svm_fifo_max_dequeue_cons (transport_rx) == wire_len &&
			  !svm_msg_q_size (&test_mq) && !clib_fifo_elts (app_wrk->wrk_evts[ti]),
			"A datagram one byte over the available capacity waits for app dequeue"))
	goto done;

      svm_fifo_clear_deq_ntf (app_rx);
    }
  if (eof)
    app->cb_fns.session_disconnect_callback (ts);
  else
    app->cb_fns.builtin_app_rx_callback (ts);
  if (!HTTP_TEST_I (hc->state == conn_state &&
		      (svm_fifo_get_want_deq_ntf (app_rx) & SVM_FIFO_WANT_DEQ_NOTIF) &&
		      !svm_msg_q_size (&test_mq) &&
		      pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow + 1 &&
		      pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EFULL] == efull + test_fifo_full &&
		      hc->http1_rx_fifo_retry_deadline && wrk->n_timers == 1,
		    "Growth failure arms a timer and a dequeue notification"))
    goto done;

  if (!HTTP_TEST_I (svm_fifo_max_dequeue_cons (app_rx) == queued_len + first_write &&
		      svm_fifo_max_dequeue_cons (transport_rx) == wire_len - wire_consumed &&
		      as->session_state == SESSION_STATE_READY && req->to_recv == to_recv &&
		      stats[HTTP_BODY_STAT_BYTES] == bytes + first_write &&
		      clib_fifo_elts (app_wrk->wrk_evts[ti]) == !!first_write,
		    "Growth failure preserves unwritten data and notifies the app only for writes"))
    goto done;

  if (is_chunked && !empty_app_fifo)
    {
      session_event_t event;
      clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
      if (!HTTP_TEST_I (event.event_type == SESSION_IO_EVT_RX,
			"The first part of the chunk is available to the app"))
	goto done;
      as->flags &= ~SESSION_F_RX_EVT;

      ts->session_state = SESSION_STATE_TRANSPORT_CLOSING;
      app->cb_fns.session_disconnect_callback (ts);
      if (!HTTP_TEST_I (pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow + 2 &&
			  hc->state == HTTP_CONN_STATE_TRANSPORT_CLOSED &&
			  as->session_state == SESSION_STATE_READY &&
			  (svm_fifo_get_want_deq_ntf (app_rx) & SVM_FIFO_WANT_DEQ_NOTIF) &&
			  req->chunked_decoder.chunk_bytes_left == sizeof (data) - first_write &&
			  svm_fifo_max_dequeue_cons (transport_rx) == wire_len - wire_consumed &&
			  stats[HTTP_BODY_STAT_BYTES] == bytes + first_write &&
			  !svm_msg_q_size (&test_mq) && !clib_fifo_elts (app_wrk->wrk_evts[ti]),
			"Zero-byte enqueue at transport EOF keeps the rest of the chunk pending"))
	goto done;
    }

  if (empty_app_fifo)
    {
      session_update_time_fn tick = swrk->update_time_fns[n_time_fns];
      f64 deadline = hc->http1_rx_fifo_retry_deadline;
      if (!http_test_dispatch_http_timer (wrk, app_wrk, tick, 2))
	goto done;
      if (!HTTP_TEST_I (
	    hc->http1_rx_fifo_retry_deadline == deadline && hc->http1_rx_fifo_retry_delay == 4 &&
	      pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow + 2 &&
	      svm_fifo_max_dequeue_cons (transport_rx) == wire_len - wire_consumed &&
	      !svm_fifo_max_dequeue_cons (app_rx) && !clib_fifo_elts (app_wrk->wrk_evts[ti]),
	    "Persistent pressure backs off with the original deadline and no data loss"))
	goto done;
      if (test == HTTP_TEST_H1_RX_TIMEOUT)
	{
	  /* Expire the deadline while the segment remains exhausted. */
	  hc->http1_rx_fifo_retry_deadline = vlib_time_now (vm);
	  ts->flags |= SESSION_F_APP_CLOSED; /* The fixture owns transport cleanup. */
	}
      else
	fifo_segment_free_fifo (fs, vec_pop (held_fifos));
      if (!http_test_dispatch_http_timer (wrk, app_wrk, tick, 3))
	goto done;
      if (test == HTTP_TEST_H1_RX_TIMEOUT)
	{
	  session_event_t event;
	  if (!HTTP_TEST_I (hc->state == HTTP_CONN_STATE_CLOSED && !wrk->n_timers &&
			      as->session_state == SESSION_STATE_TRANSPORT_CLOSED &&
			      clib_fifo_elts (app_wrk->wrk_evts[ti]) == 2 &&
			      pressure[HTTP_BACKPRESSURE_STAT_AS_FIFO_EGROW] == egrow + 3 &&
			      stats[HTTP_BODY_STAT_ABORTED] == aborted + 1,
			    "Persistent body pressure closes at the deadline and notifies the app"))
	    goto done;
	  clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
	  if (!HTTP_TEST_I (event.event_type ==
			      (is_chunked ? SESSION_CTRL_EVT_RESET : SESSION_CTRL_EVT_DISCONNECTED),
			    "Body timeout sends an application %s",
			    is_chunked ? "reset" : "disconnect"))
	    goto done;
	  clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
	  result = !HTTP_TEST_I (event.event_type == SESSION_CTRL_EVT_TRANSPORT_CLOSED,
				 "Transport closure follows the body timeout notification");
	  goto done;
	}
    }
  else
    {
      if (!HTTP_TEST_I (svm_fifo_dequeue_drop (app_rx, queued_len) == queued_len &&
			  svm_fifo_needs_deq_ntf (app_rx, queued_len),
			"App dequeue releases a chunk and triggers the RX wakeup"))
	goto done;
      svm_fifo_clear_deq_ntf (app_rx);
      transport_app_rx_evt (TRANSPORT_PROTO_HTTP, as->connection_index, ti);
    }

  if (!HTTP_TEST_I (!svm_fifo_max_dequeue_cons (transport_rx) && !req->to_recv &&
		      !hc->http1_rx_fifo_retry_deadline && wrk->n_timers == 1,
		    "Retry drains the transport data and restores the idle timer"))
    goto done;

  if (is_udp)
    {
      session_dgram_hdr_t hdr;
      if (!HTTP_TEST_I (req->req_state == state && as->session_state == SESSION_STATE_READY &&
			  clib_fifo_elts (app_wrk->wrk_evts[ti]) == 1 &&
			  svm_fifo_max_dequeue_cons (app_rx) == app_len,
			"Retry publishes one complete UDP datagram"))
	goto done;
      if (!HTTP_TEST_I (svm_fifo_dequeue (app_rx, sizeof (hdr), (u8 *) &hdr) == sizeof (hdr) &&
			  hdr.data_length == sizeof (data) && !hdr.data_offset && !hdr.gso_size,
			"App receives the UDP datagram header"))
	goto done;
    }
  else if (state == HTTP_REQ_STATE_TUNNEL)
    {
      session_event_t event;
      if (!HTTP_TEST_I (req->req_state == HTTP_REQ_STATE_TUNNEL &&
			  as->session_state == SESSION_STATE_TRANSPORT_CLOSING &&
			  clib_fifo_elts (app_wrk->wrk_evts[ti]) == 2,
			"Tunnel retry delivers the data and reports peer EOF"))
	goto done;
      clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
      if (!HTTP_TEST_I (event.event_type == SESSION_IO_EVT_RX,
			"Tunnel data notification comes first"))
	goto done;
      clib_fifo_sub1 (app_wrk->wrk_evts[ti], event);
      if (!HTTP_TEST_I (event.event_type == SESSION_CTRL_EVT_DISCONNECTED,
			"Tunnel close notification follows the data"))
	goto done;
    }
  else if (!HTTP_TEST_I (req->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY &&
			   stats[HTTP_BODY_STAT_BYTES] == bytes + sizeof (data) &&
			   stats[HTTP_BODY_STAT_COMPLETED] == completed + 1 &&
			   (!is_chunked || (req->req_flags & HTTP_REQ_F_RX_EOF)) &&
			   clib_fifo_elts (app_wrk->wrk_evts[ti]) == 1 + is_chunked,
			 "Retry delivers the body and completes it exactly once"))
    goto done;

  result = !HTTP_TEST_I (svm_fifo_dequeue (app_rx, sizeof (received), received) == sizeof (data) &&
			   !memcmp (data, received, sizeof (data)),
			 "App receives an exact copy of the buffered data");

done:
  hc->flags &= ~HTTP_CONN_F_HAS_REQUEST;
  app->cb_fns.session_cleanup_callback (ts, SESSION_CLEANUP_SESSION);
  wrk->stats = saved_stats;
  clib_fifo_free (app_wrk->wrk_evts[ti]);
  app_wrk->wrk_evts[ti] = saved_events;
  swrk->app_wrks_pending_ntf =
    clib_bitmap_set (swrk->app_wrks_pending_ntf, app_wrk->wrk_index, was_pending);
  pool_put (wrk->ctx_pool, req);
  if (tc)
    tcp_connection_free (tc);
  session_free (ts);
  session_free (as);
  swrk->vpp_event_queue = saved_mq;
  vlib_worker_thread_barrier_release (vm);
  svm_msg_q_cleanup (&test_mq);
  clib_mem_free (mq_storage);

free_fifos:
  vec_foreach (fifo, held_fifos)
    fifo_segment_free_fifo (fs, *fifo);
  vec_free (held_fifos);
  if (app_rx)
    fifo_segment_free_fifo (fs, app_rx);
  if (transport_rx)
    fifo_segment_free_fifo (fs, transport_rx);
  fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
}

static int
http_test_http1_rx_retry (vlib_main_t *vm, http_req_state_t state)
{
  return http_test_http1_rx_retry_case (vm, state, HTTP_TEST_H1_RX_DEQUEUE) ||
	 http_test_http1_rx_retry_case (vm, state, HTTP_TEST_H1_RX_TIMER) ||
	 ((state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA ||
	   state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA) &&
	  http_test_http1_rx_retry_case (vm, state, HTTP_TEST_H1_RX_TIMEOUT));
}

static int
http_test_encode_u64_decimal (vlib_main_t *vm)
{
  static const struct
  {
    u64 value;
    http_token_t expected;
  } tests[] = {
    { 0, { http_token_lit ("0") } },
    { 1, { http_token_lit ("1") } },
    { 9, { http_token_lit ("9") } },
    { 10, { http_token_lit ("10") } },
    { 99, { http_token_lit ("99") } },
    { 100, { http_token_lit ("100") } },
    { CLIB_U32_MAX, { http_token_lit ("4294967295") } },
    { (u64) 1 << 63, { http_token_lit ("9223372036854775808") } },
    { CLIB_U64_MAX, { http_token_lit ("18446744073709551615") } },
  };
  u8 buf[HTTP_U64_MAX_DECIMAL_DIGITS + 2];
  u8 *end = buf + sizeof (buf) - 1, *digits;

  for (u32 i = 0; i < ARRAY_LEN (tests); i++)
    {
      clib_memset (buf, 0xA5, sizeof (buf));
      digits = http_encode_u64_decimal (end, tests[i].value);
      HTTP_TEST ((end - digits == tests[i].expected.len &&
		  !memcmp (digits, tests[i].expected.base, tests[i].expected.len)),
		 "decimal encoding of %llu", tests[i].value);
      HTTP_TEST ((buf[0] == 0xA5 && *end == 0xA5), "decimal encoding stays within its buffer");
    }
  return 0;
}

typedef struct
{
  http1_chunked_decoder_t decoder;
  http1_chunked_result_t result;
  u32 consumed;
  u32 body_len;
  u8 body[128];
} http_chunked_test_result_t;

static http1_chunked_result_t (*_http1_chunked_decode) (http1_chunked_decoder_t *, const u8 *, u32,
							u32 *, u32 *);

static int
http_test_chunked_run (http_token_t input, u32 split, u32 fragment_size, u32 write_limit,
		       http_chunked_test_result_t *test)
{
  u32 end = 0, consumed, data_len, n, iterations = 0;
  http1_chunked_result_t result;

  clib_memset (test, 0, sizeof (*test));
  for (;;)
    {
      if (++iterations > input.len * 3 + 4)
	return 1;
      if (test->consumed == end && end < input.len)
	{
	  end = fragment_size ? clib_min (end + fragment_size, input.len) : input.len;
	  if (test->consumed < split)
	    end = clib_min (end, split);
	}
      result = _http1_chunked_decode (&test->decoder, (const u8 *) input.base + test->consumed,
				      end - test->consumed, &consumed, &data_len);
      if (consumed > end - test->consumed)
	return 1;
      test->consumed += consumed;
      if (result == HTTP1_CHUNKED_DATA)
	{
	  if (!data_len || data_len > end - test->consumed ||
	      data_len > test->decoder.chunk_bytes_left)
	    return 1;
	  n = clib_min (data_len, write_limit);
	  if (test->body_len + n > sizeof (test->body))
	    return 1;
	  clib_memcpy_fast (test->body + test->body_len, input.base + test->consumed, n);
	  test->body_len += n;
	  test->consumed += n;
	  http1_chunked_consume_data (&test->decoder, n);
	}
      else
	{
	  if (data_len)
	    return 1;
	  if (result != HTTP1_CHUNKED_MORE || end == input.len)
	    break;
	  if (test->consumed != end)
	    return 1;
	}
    }
  test->result = result;
  /* Empty input must preserve completion, failure, or incomplete status. */
  return _http1_chunked_decode (&test->decoder, 0, 0, &consumed, &data_len) != result || consumed ||
	 data_len;
}

static int
http_test_chunked_valid (vlib_main_t *vm)
{
  static const struct
  {
    const char *name;
    http_token_t input;
    http_token_t body;
    u32 extra;
  } tests[] = {
    { "empty", { http_token_lit ("0\r\n\r\n") }, { http_token_lit ("") }, 0 },
    { "multiple zero digits", { http_token_lit ("0000\r\n\r\n") }, { http_token_lit ("") }, 0 },
    { "one chunk", { http_token_lit ("4\r\nWiki\r\n0\r\n\r\n") }, { http_token_lit ("Wiki") }, 0 },
    { "several chunks",
      { http_token_lit ("4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n") },
      { http_token_lit ("Wikipedia") },
      0 },
    { "mixed case hex",
      { http_token_lit ("a\r\n0123456789\r\nA\r\nabcdefghij\r\n0\r\n\r\n") },
      { http_token_lit ("0123456789abcdefghij") },
      0 },
    { "leading zeros",
      { http_token_lit ("0001\r\nx\r\n000\r\n\r\n") },
      { http_token_lit ("x") },
      0 },
    { "binary payload",
      { http_token_lit ("5\r\n\0\r\n\377x\r\n0\r\n\r\n") },
      { http_token_lit ("\0\r\n\377x") },
      0 },
    { "extensions",
      { http_token_lit ("1;foo;bar=baz\r\nx\r\n0;end=yes\r\n\r\n") },
      { http_token_lit ("x") },
      0 },
    { "extension whitespace",
      { http_token_lit ("1 \t; \tfoo \t= \tbar \t; baz\r\nx\r\n0\r\n\r\n") },
      { http_token_lit ("x") },
      0 },
    { "quoted extensions",
      { http_token_lit ("1;x=\"\";y=\"a;= \\\"\\\\\t\200\";z=\"\\\200\"\r\nx\r\n0\r\n\r\n") },
      { http_token_lit ("x") },
      0 },
    { "token punctuation",
      { http_token_lit ("0;!#$%&'*+-.^_`|~=!#$%&'*+-.^_`|~\r\n\r\n") },
      { http_token_lit ("") },
      0 },
    { "trailers",
      { http_token_lit ("1\r\nx\r\n0\r\nX-Checksum: abc\r\nOther:\r\n\r\n") },
      { http_token_lit ("x") },
      0 },
    { "trailer values",
      { http_token_lit ("0\r\nX: \t!\"\\:;\200\377 \t\r\n\r\n") },
      { http_token_lit ("") },
      0 },
    { "empty with following input",
      { http_token_lit ("0\r\n\r\nNEXT") },
      { http_token_lit ("") },
      4 },
    { "trailers with following input",
      { http_token_lit ("1\r\nx\r\n0\r\nX: v\r\n\r\nNEXT") },
      { http_token_lit ("x") },
      4 },
  };
  http_chunked_test_result_t test;
  int failed;

  for (u32 i = 0; i < ARRAY_LEN (tests); i++)
    {
      failed = 0;
      for (u32 split = 0; split <= tests[i].input.len && !failed; split++)
	for (u32 mode = 0; mode < 3; mode++)
	  {
	    failed = http_test_chunked_run (tests[i].input, split, mode == 2 ? 1 : 0,
					    mode ? 1 : CLIB_U32_MAX, &test);
	    failed |= test.result != HTTP1_CHUNKED_DONE ||
		      test.consumed != tests[i].input.len - tests[i].extra ||
		      test.body_len != tests[i].body.len ||
		      memcmp (test.body, tests[i].body.base, tests[i].body.len);
	    if (failed)
	      {
		vlib_cli_output (vm,
				 "chunked case %s, split %u, mode %u: result %d, consumed %u, "
				 "body length %u",
				 tests[i].name, split, mode, test.result, test.consumed,
				 test.body_len);
		break;
	      }
	  }
      HTTP_TEST (!failed, "chunked: %s across all fragment boundaries", tests[i].name);
    }
  return 0;
}

static int
http_test_chunked_invalid (vlib_main_t *vm)
{
  static const http_token_t tests[] = {
    { http_token_lit ("\r\n") },
    { http_token_lit ("\n") },
    { http_token_lit (" 1\r\n") },
    { http_token_lit ("\t1\r\n") },
    { http_token_lit ("+1\r\n") },
    { http_token_lit ("-1\r\n") },
    { http_token_lit ("0x1\r\n") },
    { http_token_lit ("g\r\n") },
    { http_token_lit ("1G\r\n") },
    { http_token_lit ("1\n") },
    { http_token_lit ("1\rx") },
    { http_token_lit ("1 \r\n") },
    { http_token_lit ("1\tX\r\n") },
    { http_token_lit ("1\r\naX") },
    { http_token_lit ("1\r\na\rX") },
    { http_token_lit ("1\r\na\n") },
    { http_token_lit ("1\r\na\r\n\r\n") },
    { http_token_lit ("0\r\n\n") },
    { http_token_lit ("0\r\n\rX") },
    { http_token_lit ("0\r\nMissing-colon\r\n\r\n") },
    { http_token_lit ("0\r\n: value\r\n\r\n") },
    { http_token_lit ("0\r\nX : value\r\n\r\n") },
    { http_token_lit ("0\r\n X: value\r\n\r\n") },
    { http_token_lit ("0\r\nX: value\n\r\n") },
    { http_token_lit ("0\r\nX: value\rX") },
    { http_token_lit ("0\r\nX: value\r\n folded\r\n\r\n") },
    { http_token_lit ("0\r\nX: \1\r\n\r\n") },
    { http_token_lit ("0\r\nX: \177\r\n\r\n") },
    { http_token_lit ("0\r\nX: \0\r\n\r\n") },
    { http_token_lit ("0;\r\n\r\n") },
    { http_token_lit ("0;;x\r\n\r\n") },
    { http_token_lit ("0;=v\r\n\r\n") },
    { http_token_lit ("0;x=\r\n\r\n") },
    { http_token_lit ("0;x=\"unclosed\r\n\r\n") },
    { http_token_lit ("0;x=\"a\\\r\n") },
    { http_token_lit ("0;x=\"a\"b\r\n\r\n") },
    { http_token_lit ("0;x=v w\r\n\r\n") },
    { http_token_lit ("0;x=v \r\n\r\n") },
    { http_token_lit ("0;x \r\n\r\n") },
    { http_token_lit ("0;x=(v)\r\n\r\n") },
    { http_token_lit ("0;\200=v\r\n\r\n") },
    { http_token_lit ("0;x=\200\r\n\r\n") },
    { http_token_lit ("0;x=\"\177\"\r\n\r\n") },
    { http_token_lit ("0;x=\"\0\"\r\n\r\n") },
    { http_token_lit ("10000000000000000\r\n") },
    { http_token_lit ("ffffffffffffffff0\r\n") },
    { http_token_lit ("80000000000000000\r\n") },
    { http_token_lit ("00010000000000000000\r\n") },
  };
  http_chunked_test_result_t test;
  int failed;

  for (u32 i = 0; i < ARRAY_LEN (tests); i++)
    {
      failed = 0;
      for (u32 split = 0; split <= tests[i].len && !failed; split++)
	for (u32 mode = 0; mode < 2; mode++)
	  {
	    failed = http_test_chunked_run (tests[i], split, mode, 1, &test);
	    failed |= test.result != HTTP1_CHUNKED_INVALID || test.consumed >= tests[i].len;
	    if (failed)
	      {
		vlib_cli_output (vm,
				 "invalid chunked case %u, split %u, mode %u: result %d, "
				 "consumed %u",
				 i, split, mode, test.result, test.consumed);
		break;
	      }
	  }
      HTTP_TEST (!failed, "chunked: malformed input %u rejected across all fragment boundaries", i);
    }
  return 0;
}

static int
http_test_chunked_incremental (vlib_main_t *vm)
{
  static const struct
  {
    http_token_t input;
    u64 size;
  } sizes[] = {
    { { http_token_lit ("0\r\n") }, 0 },
    { { http_token_lit ("1\r\n") }, 1 },
    { { http_token_lit ("a\r\n") }, 10 },
    { { http_token_lit ("F\r\n") }, 15 },
    { { http_token_lit ("10\r\n") }, 16 },
    { { http_token_lit ("FFFFFFFF\r\n") }, CLIB_U32_MAX },
    { { http_token_lit ("100000000\r\n") }, (u64) CLIB_U32_MAX + 1 },
    { { http_token_lit ("7fffffffffffffff\r\n") }, CLIB_U64_MAX >> 1 },
    { { http_token_lit ("8000000000000000\r\n") }, (u64) 1 << 63 },
    { { http_token_lit ("ffffffffffffffff\r\n") }, CLIB_U64_MAX },
    { { http_token_lit ("000FFFFFFFFFFFFFFFF\r\n") }, CLIB_U64_MAX },
  };
  http_token_t input = { http_token_lit ("4;ext=\"a\\\"b\"\r\ndata\r\n0;end\r\nX: value\r\n\r\n") };
  http_token_t huge = { http_token_lit ("ffffffffffffffff\r\nx") };
  http1_chunked_decoder_t decoder = {};
  http_chunked_test_result_t test;
  http1_chunked_result_t result;
  u32 consumed, data_len;

  for (u32 i = 0; i < ARRAY_LEN (sizes); i++)
    {
      for (u32 mode = 0; mode < 2; mode++)
	{
	  HTTP_TEST (!http_test_chunked_run (sizes[i].input, 0, mode, 1, &test) &&
		       test.result == HTTP1_CHUNKED_MORE && test.consumed == sizes[i].input.len &&
		       test.decoder.chunk_bytes_left == sizes[i].size,
		     "chunked: size %llu accepted (fragment size %u)", sizes[i].size, mode);
	}
    }
  HTTP_TEST (!http_test_chunked_run (huge, 0, 1, 1, &test) && test.result == HTTP1_CHUNKED_MORE &&
	       test.decoder.chunk_bytes_left == CLIB_U64_MAX - 1 && test.body_len == 1 &&
	       test.body[0] == 'x',
	     "chunked: large chunk streamed without buffering");

  for (u32 len = 0; len < input.len; len++)
    {
      http_token_t prefix = { input.base, len };
      HTTP_TEST (!http_test_chunked_run (prefix, 0, 1, 1, &test) &&
		   test.result == HTTP1_CHUNKED_MORE && test.consumed == len,
		 "chunked: prefix %u remains incomplete at EOF", len);
    }

  input = (http_token_t) { http_token_lit ("4\r\ndata\r\n0\r\n\r\nNEXT") };
  result =
    _http1_chunked_decode (&decoder, (const u8 *) input.base, input.len, &consumed, &data_len);
  HTTP_TEST (result == HTTP1_CHUNKED_DATA && consumed == 3 && data_len == 4,
	     "chunked: payload returned separately from framing");
  http1_chunked_consume_data (&decoder, 0);
  result = _http1_chunked_decode (&decoder, (const u8 *) input.base + 3, input.len - 3, &consumed,
				  &data_len);
  HTTP_TEST (result == HTTP1_CHUNKED_DATA && !consumed && data_len == 4 &&
	       decoder.chunk_bytes_left == 4,
	     "chunked: full app FIFO leaves payload pending");
  http1_chunked_consume_data (&decoder, 1);
  result = _http1_chunked_decode (&decoder, (const u8 *) input.base + 4, input.len - 4, &consumed,
				  &data_len);
  HTTP_TEST (result == HTTP1_CHUNKED_DATA && !consumed && data_len == 3 &&
	       decoder.chunk_bytes_left == 3,
	     "chunked: partial app write resumes at remaining payload");
  http1_chunked_consume_data (&decoder, 3);
  result = _http1_chunked_decode (&decoder, (const u8 *) input.base + 7, input.len - 7, &consumed,
				  &data_len);
  HTTP_TEST (result == HTTP1_CHUNKED_DONE && consumed == 7 && !data_len,
	     "chunked: completion leaves following input untouched");
  result = _http1_chunked_decode (&decoder, (const u8 *) input.base + 14, 4, &consumed, &data_len);
  HTTP_TEST (result == HTTP1_CHUNKED_DONE && !consumed && !data_len,
	     "chunked: completed decoder does not consume a subsequent message");
  return 0;
}

static int
http_test_chunked_limits (vlib_main_t *vm)
{
  http_chunked_test_result_t test;
  http1_chunked_result_t expected;
  http_token_t input;
  u8 *buf = 0;
  u32 size;
  int failed;

  for (u32 excess = 0; excess < 2; excess++)
    {
      size = HTTP1_CHUNKED_MAX_LINE_SIZE + excess;
      vec_validate (buf, size + 1);
      clib_memcpy_fast (buf, "0;x=", 4);
      clib_memset (buf + 4, 'a', size - 6);
      clib_memcpy_fast (buf + size - 2, "\r\n\r\n", 4);
      input = (http_token_t) { (char *) buf, size + 2 };
      expected = excess ? HTTP1_CHUNKED_TOO_LARGE : HTTP1_CHUNKED_DONE;
      failed = 0;
      for (u32 mode = 0; mode < 2; mode++)
	{
	  failed |= http_test_chunked_run (input, 0, mode, 1, &test);
	  failed |= test.result != expected || test.body_len ||
		    test.consumed != (excess ? HTTP1_CHUNKED_MAX_LINE_SIZE : input.len);
	}
      vec_free (buf);
      HTTP_TEST (!failed, "chunked: size line limit %u (excess %u)", HTTP1_CHUNKED_MAX_LINE_SIZE,
		 excess);

      size = HTTP1_CHUNKED_MAX_TRAILER_SIZE + excess;
      vec_validate (buf, size + 2);
      clib_memcpy_fast (buf, "0\r\nX:", 5);
      clib_memset (buf + 5, 'a', size - 6);
      clib_memcpy_fast (buf + size - 1, "\r\n\r\n", 4);
      input = (http_token_t) { (char *) buf, size + 3 };
      expected = excess ? HTTP1_CHUNKED_TRAILERS_TOO_LARGE : HTTP1_CHUNKED_DONE;
      failed = 0;
      for (u32 mode = 0; mode < 2; mode++)
	{
	  failed |= http_test_chunked_run (input, 0, mode, 1, &test);
	  failed |= test.result != expected || test.body_len ||
		    test.consumed != (excess ? 3 + HTTP1_CHUNKED_MAX_TRAILER_SIZE : input.len);
	}
      vec_free (buf);
      HTTP_TEST (!failed, "chunked: trailer section limit %u (excess %u)",
		 HTTP1_CHUNKED_MAX_TRAILER_SIZE, excess);
    }

  /* Leading zeros cannot bypass the size-line bound without overflowing u64. */
  size = HTTP1_CHUNKED_MAX_LINE_SIZE + 1;
  vec_validate (buf, size + 1);
  clib_memset (buf, '0', size - 2);
  clib_memcpy_fast (buf + size - 2, "\r\n\r\n", 4);
  input = (http_token_t) { (char *) buf, size + 2 };
  failed = http_test_chunked_run (input, 0, 1, 1, &test) || test.result != HTTP1_CHUNKED_TOO_LARGE;
  vec_free (buf);
  HTTP_TEST (!failed, "chunked: excessive leading zeros rejected");

  /* The trailer bound applies to the whole section, including short fields. */
  vec_validate (buf, HTTP1_CHUNKED_MAX_TRAILER_SIZE + 4);
  clib_memcpy_fast (buf, "0\r\n", 3);
  for (u32 i = 0; i < HTTP1_CHUNKED_MAX_TRAILER_SIZE; i += 4)
    clib_memcpy_fast (buf + 3 + i, "X:\r\n", 4);
  clib_memcpy_fast (buf + 3 + HTTP1_CHUNKED_MAX_TRAILER_SIZE, "\r\n", 2);
  input = (http_token_t) { (char *) buf, vec_len (buf) };
  failed = http_test_chunked_run (input, 0, 1, 1, &test) ||
	   test.result != HTTP1_CHUNKED_TRAILERS_TOO_LARGE ||
	   test.consumed != 3 + HTTP1_CHUNKED_MAX_TRAILER_SIZE;
  vec_free (buf);
  HTTP_TEST (!failed, "chunked: aggregate trailer limit enforced");
  return 0;
}

static int
http_test_decode_chunked (vlib_main_t *vm)
{
  _http1_chunked_decode = vlib_get_plugin_symbol ("http_plugin.so", "http1_chunked_decode");
  HTTP_TEST (_http1_chunked_decode != 0, "chunked decoder symbol resolved");
  return http_test_chunked_valid (vm) || http_test_chunked_invalid (vm) ||
	 http_test_chunked_incremental (vm) || http_test_chunked_limits (vm);
}

static int
http_test_parse_content_length (vlib_main_t *vm)
{
  http_ctx_t req = {};
  http_field_line_t *field_line;
  int rv;

#define SETUP_CL(_str)                                                                             \
  do                                                                                               \
    {                                                                                              \
      vec_reset_length (req.headers);                                                              \
      vec_add2 (req.headers, field_line, 1);                                                       \
      field_line->value_offset = 0;                                                                \
      field_line->value_len = sizeof (_str) - 1;                                                   \
      req.content_len_header_index = 0;                                                            \
      req.headers_offset = 0;                                                                      \
      req.body_len = 0;                                                                            \
    }                                                                                              \
  while (0)

  /* valid value */
  SETUP_CL ("1234");
  rv = http_parse_content_length (&req, (u8 *) "1234");
  HTTP_TEST ((rv == 0 && req.body_len == 1234), "body_len=1234");

  /* zero */
  SETUP_CL ("0");
  rv = http_parse_content_length (&req, (u8 *) "0");
  HTTP_TEST ((rv == 0 && req.body_len == 0), "body_len=0");

  /* non-digit character */
  SETUP_CL ("123abc");
  rv = http_parse_content_length (&req, (u8 *) "123abc");
  HTTP_TEST ((rv == -1), "non-digit rejected");

  /* UINT64_MAX: fits exactly in u64, must be accepted */
  SETUP_CL ("18446744073709551615");
  rv = http_parse_content_length (&req, (u8 *) "18446744073709551615");
  HTTP_TEST ((rv == 0 && req.body_len == CLIB_U64_MAX), "UINT64_MAX accepted");

  /* UINT64_MAX + 1: must be rejected */
  SETUP_CL ("18446744073709551616");
  rv = http_parse_content_length (&req, (u8 *) "18446744073709551616");
  HTTP_TEST ((rv == -1), "UINT64_MAX+1 rejected");

  /* wrap-around overflow not caught by the old body_len*10+digit < body_len
   * check: after parsing "2049638230412172402", body_len*10 wraps to a value
   * greater than body_len, so the old check passes silently */
  SETUP_CL ("20496382304121724020");
  rv = http_parse_content_length (&req, (u8 *) "20496382304121724020");
  HTTP_TEST ((rv == -1), "wrap-around overflow rejected");

  vec_free (req.headers);
#undef SETUP_CL
  return 0;
}

typedef struct
{
  http_worker_t worker;
  u32 order[4];
  u32 count;
} http_test_h2_data_scheduler_t;

static http_test_h2_data_scheduler_t *http_test_h2_data_scheduler;

static int
http_test_h2_data_dispatch (http_ctx_t *req, http_ctx_t *hc, u8 *n_emissions)
{
  http_test_h2_data_scheduler_t *test = http_test_h2_data_scheduler;

  test->order[test->count++] = req->stream_id;
  ++*n_emissions;
  ++req->payload_len;
  if (hc->peer_window)
    --hc->peer_window;
  if (--req->body_len)
    http2_req_schedule_data_tx_w_worker (&test->worker, hc, req);
  return 0;
}

static int
http_test_h2_data_scheduling (vlib_main_t *vm)
{
  http_test_h2_data_scheduler_t test = {};
  http_worker_t *wrk = &test.worker;
  session_enable_disable_args_t args = { .is_en = 1 };
  svm_fifo_shared_t shared = { .size = 2 * HTTP_FIFO_THRESH };
  svm_fifo_t fifo = { .shr = &shared };
  http_buffer_vft_t vft = {};
  session_t *ts = NULL;
  http_ctx_t *hc, *req, *first, *second;
  u32 hc_index, head_index, indices[2];
  clib_error_t *error;
  u8 emissions, retry;
  int result = 1;

#define SCHED_TEST(_cond, _comment)                                                                \
  do                                                                                               \
    {                                                                                              \
      if (!HTTP_TEST_I ((_cond), _comment))                                                        \
	goto done;                                                                                 \
    }                                                                                              \
  while (0)

  error = vnet_session_enable_disable (vm, &args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  ts = session_alloc (vm->thread_index);
  ts->tx_fifo = &fifo;
  pool_get_zero (wrk->ctx_pool, hc);
  hc_index = hc - wrk->ctx_pool;
  head_index = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  for (u32 i = 0; i < ARRAY_LEN (indices); i++)
    {
      pool_get_zero (wrk->ctx_pool, req);
      indices[i] = req - wrk->ctx_pool;
      req->stream_id = 1 + 2 * i;
      req->c_s_index = ts->session_index;
      req->c_thread_index = ts->thread_index;
      req->stream_sched_list.next = CLIB_LLIST_INVALID_INDEX;
      req->stream_sched_list.prev = CLIB_LLIST_INVALID_INDEX;
      req->dispatch_data_cb = http_test_h2_data_dispatch;
    }
  hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  hc->old_tx_streams = head_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->flags = HTTP_CONN_F_HAS_REQUEST;
  first = pool_elt_at_index (wrk->ctx_pool, indices[0]);
  second = pool_elt_at_index (wrk->ctx_pool, indices[1]);
  http_test_h2_data_scheduler = &test;
  SCHED_TEST (!http_io_ts_check_write_thresh (hc), "transport FIFO has room for DATA");

  hc->peer_window = 8;
  first->body_len = 8;
  http2_req_schedule_data_tx_w_worker (wrk, hc, first);
  emissions = 0;
  retry = http2_sched_dispatch_data_queue (wrk, hc, &emissions, 4);
  vlib_cli_output (vm, "single stream: %u emissions, %u dispatches", emissions, first->payload_len);
  SCHED_TEST (emissions == 4 && first->payload_len == 4 && first->body_len == 4,
	      "single active stream uses the emission budget in one scheduler pass");
  SCHED_TEST (retry, "unfinished DATA requests another scheduler pass");
  clib_llist_remove (wrk->ctx_pool, stream_sched_list, first);

  test.count = 0;
  hc->peer_window = 8;
  first->body_len = second->body_len = 8;
  first->payload_len = second->payload_len = 0;
  http2_req_schedule_data_tx_w_worker (wrk, hc, first);
  http2_req_schedule_data_tx_w_worker (wrk, hc, second);
  emissions = 0;
  retry = http2_sched_dispatch_data_queue (wrk, hc, &emissions, 4);
  SCHED_TEST (retry && emissions == 4 && first->payload_len == 2 && second->payload_len == 2 &&
		test.order[0] == 1 && test.order[1] == 3 && test.order[2] == 1 &&
		test.order[3] == 3,
	      "active streams share the emission budget round-robin");
  clib_llist_remove (wrk->ctx_pool, stream_sched_list, first);
  clib_llist_remove (wrk->ctx_pool, stream_sched_list, second);

  test.count = 0;
  hc->peer_window = 0;
  first->body_len = second->body_len = 1;
  first->payload_len = second->payload_len = 0;
  second->req_flags = HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_EOF;
  second->tx_buf.vft = &vft;
  http2_req_schedule_data_tx_w_worker (wrk, hc, first);
  http2_req_schedule_data_tx_w_worker (wrk, hc, second);
  emissions = 0;
  retry = http2_sched_dispatch_data_queue (wrk, hc, &emissions, 4);
  SCHED_TEST (!retry && emissions == 1 && !first->payload_len && second->payload_len == 1,
	      "zero-credit scan skips blocked payload, sends EOF and then stops");
  clib_llist_remove (wrk->ctx_pool, stream_sched_list, first);

  test.count = 0;
  first->body_len = second->body_len = 1;
  first->req_flags = second->req_flags;
  first->tx_buf.vft = &vft;
  http2_req_schedule_data_tx_w_worker (wrk, hc, first);
  http2_req_schedule_data_tx_w_worker (wrk, hc, second);
  emissions = 0;
  retry = http2_sched_dispatch_data_queue (wrk, hc, &emissions, 1);
  SCHED_TEST (retry && emissions == 1 && test.count == 1,
	      "budget exhaustion preserves queued EOF work with zero connection credit");
  emissions = 0;
  retry = http2_sched_dispatch_data_queue (wrk, hc, &emissions, 1);
  SCHED_TEST (!retry && emissions == 1 && test.count == 2,
	      "next scheduler pass finishes the remaining EOF");
  result = 0;

done:
  http_test_h2_data_scheduler = NULL;
  pool_free (wrk->ctx_pool);
  if (ts)
    session_free (ts);
  return result;
#undef SCHED_TEST
}

static int
http_test_h2_continuation_scheduling (vlib_main_t *vm)
{
  static const struct
  {
    const char *name;
    http_ctrl_msg_type_t msg_type;
    u8 frame_type;
    u8 frame_size;
    u8 flags;
  } control_frames[] = {
    { "SETTINGS ACK", HTTP_CTRL_MSG_ACK_SETTINGS, HTTP2_FRAME_TYPE_SETTINGS,
      HTTP2_FRAME_HEADER_SIZE, HTTP2_FRAME_FLAG_ACK },
    { "PING ACK", HTTP_CTRL_MSG_PING_RESPONSE, HTTP2_FRAME_TYPE_PING, HTTP2_PING_FRAME_SIZE,
      HTTP2_FRAME_FLAG_ACK },
    { "RST_STREAM", HTTP_CTRL_MSG_RST_STREAM, HTTP2_FRAME_TYPE_RST_STREAM,
      HTTP2_RST_STREAM_FRAME_SIZE, 0 },
    { "END_STREAM", HTTP_CTRL_MSG_END_STREAM, HTTP2_FRAME_TYPE_DATA, HTTP2_FRAME_HEADER_SIZE,
      HTTP2_FRAME_FLAG_END_STREAM },
    { "WINDOW_UPDATE", HTTP_CTRL_MSG_WIN_UPDATE, HTTP2_FRAME_TYPE_WINDOW_UPDATE,
      HTTP2_WINDOW_UPDATE_FRAME_SIZE, 0 },
  };
  session_enable_disable_args_t session_args = { .is_en = 1 };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http2-continuation-scheduling",
  };
  session_update_time_fn run_scheduler;
  typeof (((http_ctx_t *) 0)->dispatch_headers_cb) dispatch_headers;
  typeof (http2_frame_header_read) *read_frame_header;
  http_main_t *hm;
  http_worker_t *wrk, saved_worker;
  fifo_segment_t *fs;
  svm_fifo_t *fifo, *held_fifo, **held_fifos = 0;
  session_t *ts;
  application_t *http_app;
  http_ctx_t *hc, *req;
  http_ctrl_msg_t *ctrl_msg;
  clib_llist_index_t new_head, old_head, hc_index;
  clib_error_t *error;
  /* HPACK for CONNECT x:1. Use a small frame payload to split the block. */
  static const u8 headers[] = { 0x02, 0x07, 'C',  'O',	'N', 'N', 'E',
				'C',  'T',  0x01, 0x03, 'x', ':', '1' };
  u8 ping_payload[HTTP2_PING_PAYLOAD_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  u8 fragment[HTTP2_FRAME_HEADER_SIZE + sizeof (headers) / 2], ping[HTTP2_PING_FRAME_SIZE];
  /* HPACK for a 404 response with content-type: text/plain. */
  static const u8 response_headers[] = { 0x8d, 0x0f, 0x10, 0x0a, 't', 'e', 'x',
					 't',  '/',  'p',  'l',	 'a', 'i', 'n' };
  http2_frame_header_t fh;
  int result = 1;

  hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  run_scheduler = vlib_get_plugin_symbol ("http_plugin.so", "http2_update_time_callback");
  dispatch_headers =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_sched_dispatch_postponed_headers");
  read_frame_header = vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_header_read");
  HTTP_TEST (hm && run_scheduler && dispatch_headers && read_frame_header,
	     "HTTP/2 scheduler test symbols resolved");
  error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  fifo_segment_main_init (&fsm, 0);
  if (!HTTP_TEST_I (!fifo_segment_create (&fsm, &args), "scheduler test segment allocated"))
    goto free_segment_pool;
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, HTTP_FIFO_THRESH, FIFO_SEGMENT_TX_FIFO);
  if (!HTTP_TEST_I (fifo != 0, "scheduler test TX FIFO allocated"))
    goto free_segment;

  ts = session_alloc (vm->thread_index);
  ts->tx_fifo = fifo;
  /* The fixture drains the FIFO directly. Suppress transport TX events. */
  svm_fifo_set_event (fifo);
  vlib_worker_thread_barrier_sync (vm);
  wrk = &hm->wrk[vm->thread_index];
  saved_worker = *wrk;
  *wrk = (http_worker_t) {};
  u64 *message_stats = wrk->stats.messages[HTTP_VERSION_2];
  u64 *backpressure = wrk->stats.backpressure[HTTP_VERSION_2];
  wrk->sched_head = clib_llist_make_head (wrk->ctx_pool, sched_list);
  new_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  old_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  pool_get_zero (wrk->ctx_pool, hc);
  hc_index = hc - wrk->ctx_pool;
  pool_get_zero (wrk->ctx_pool, req);
  hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  hc->c_thread_index = vm->thread_index;
  hc->hc_hc_index = hc_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->version = HTTP_VERSION_2;
  ts->opaque = ((http_conn_handle_t) { .version = HTTP_VERSION_2, .conn_index = hc_index }).as_u32;
  hc->flags = HTTP_CONN_F_HAS_REQUEST;
  hc->peer_settings.max_frame_size = sizeof (headers) / 2;
  hc->sched_list.next = hc->sched_list.prev = CLIB_LLIST_INVALID_INDEX;
  hc->new_tx_streams = new_head;
  hc->old_tx_streams = old_head;
  hc->pending_ctrl_frames = clib_llist_make_head (wrk->ctrl_msg_pool, sched_list);
  vec_add_ha (hc->unsent_headers, headers, sizeof (headers), sizeof (u32), 0);
  req->stream_id = clib_host_to_net_u32 (1);
  req->req_flags = HTTP_REQ_F_IS_TUNNEL;
  req->stream_state = HTTP2_STREAM_STATE_OPEN;
  req->dispatch_headers_cb = dispatch_headers;
  clib_llist_add_tail (wrk->ctx_pool, stream_sched_list, req,
		       clib_llist_elt (wrk->ctx_pool, new_head));
  http2_conn_schedule_w_worker (wrk, hc);

  /* One fragment drops free FIFO space below the scheduler's threshold. */
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  if (!HTTP_TEST_I (svm_fifo_dequeue (fifo, sizeof (fragment), fragment) == sizeof (fragment),
		    "first scheduler pass emitted a header fragment"))
    goto done;
  read_frame_header (fragment, &fh);
  if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_HEADERS && fh.stream_id == req->stream_id &&
		      !(fh.flags & (HTTP2_FRAME_FLAG_END_HEADERS | HTTP2_FRAME_FLAG_END_STREAM)) &&
		      !svm_fifo_max_dequeue (fifo) && (hc->flags & HTTP_CONN_F_TS_DESCHED) &&
		      !message_stats[HTTP_MESSAGE_STAT_REQUESTS_SENT],
		    "request HEADERS remain open and uncounted after the first scheduler pass"))
    goto done;
  if (!HTTP_TEST_I (backpressure[HTTP_BACKPRESSURE_STAT_TS_FIFO_EFULL] == 1,
		    "pending CONTINUATION records a transport FIFO stall"))
    goto done;
  req->peer_stream_window = 1;
  if (!HTTP_TEST_I (!http2_req_update_peer_window (wrk, hc, req, -1) && !req->peer_stream_window &&
		      clib_llist_elt_is_linked (req, stream_sched_list),
		    "zero DATA credit preserves the queued CONTINUATION"))
    goto done;

  clib_llist_get (wrk->ctrl_msg_pool, ctrl_msg);
  ctrl_msg->msg_type = HTTP_CTRL_MSG_PING_RESPONSE;
  clib_memcpy (ctrl_msg->ping_payload, ping_payload, sizeof (ping_payload));
  clib_llist_add_tail (wrk->ctrl_msg_pool, sched_list, ctrl_msg,
		       clib_llist_elt (wrk->ctrl_msg_pool, hc->pending_ctrl_frames));
  /* Resume after the transport FIFO drain. */
  hc->flags &= ~HTTP_CONN_F_TS_DESCHED;
  http2_conn_schedule_w_worker (wrk, hc);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  if (!HTTP_TEST_I (svm_fifo_dequeue (fifo, sizeof (fragment), fragment) == sizeof (fragment),
		    "second scheduler pass emitted a frame"))
    goto done;
  read_frame_header (fragment, &fh);
  if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_CONTINUATION && fh.stream_id == req->stream_id &&
		      (fh.flags & HTTP2_FRAME_FLAG_END_HEADERS) &&
		      message_stats[HTTP_MESSAGE_STAT_REQUESTS_SENT] == 1,
		    "final CONTINUATION counts the request and precedes the queued PING ACK"))
    goto done;
  if (!HTTP_TEST_I (svm_fifo_dequeue (fifo, sizeof (ping), ping) == sizeof (ping),
		    "PING ACK follows END_HEADERS"))
    goto done;
  read_frame_header (ping, &fh);
  if (!HTTP_TEST_I (
	fh.type == HTTP2_FRAME_TYPE_PING && fh.flags == HTTP2_FRAME_FLAG_ACK && !fh.stream_id &&
	  fh.length == sizeof (ping_payload) &&
	  !memcmp (ping + HTTP2_FRAME_HEADER_SIZE, ping_payload, sizeof (ping_payload)) &&
	  !svm_fifo_max_dequeue (fifo),
	"queued PING acknowledged after the header block"))
    goto done;
  if (!HTTP_TEST_I (req->stream_state == HTTP2_STREAM_STATE_OPEN &&
		      req->req_state == HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY,
		    "fragmented client CONNECT leaves its send side open"))
    goto done;

  hc->flags = HTTP_CONN_F_HAS_REQUEST | HTTP_CONN_F_IS_SERVER;
  req->status_code = HTTP_STATUS_NOT_FOUND;
  req->dispatch_headers_cb = dispatch_headers;
  vec_add_ha (hc->unsent_headers, response_headers, sizeof (response_headers), sizeof (u32), 0);
  clib_llist_add_tail (wrk->ctx_pool, stream_sched_list, req,
		       clib_llist_elt (wrk->ctx_pool, new_head));
  http2_conn_schedule_w_worker (wrk, hc);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  if (!HTTP_TEST_I (svm_fifo_dequeue (fifo, sizeof (fragment), fragment) == sizeof (fragment),
		    "first response header fragment queued"))
    goto done;
  read_frame_header (fragment, &fh);
  if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_HEADERS &&
		      !(fh.flags & HTTP2_FRAME_FLAG_END_HEADERS) && !svm_fifo_max_dequeue (fifo) &&
		      (hc->flags & HTTP_CONN_F_TS_DESCHED) &&
		      message_stats[HTTP_MESSAGE_STAT_RESPONSES_SENT_4XX] == 1,
		    "first HEADERS counts the 4xx before the response block is complete"))
    goto done;

  /* Finish the active header block without a request on the schedule. */
  clib_llist_remove (wrk->ctx_pool, stream_sched_list, req);
  req->dispatch_headers_cb = 0;
  hc->flags &= ~HTTP_CONN_F_TS_DESCHED;
  http2_conn_schedule_w_worker (wrk, hc);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  if (!HTTP_TEST_I (svm_fifo_dequeue (fifo, sizeof (fragment), fragment) == sizeof (fragment),
		    "final response header fragment queued"))
    goto done;
  read_frame_header (fragment, &fh);
  if (!HTTP_TEST_I (fh.type == HTTP2_FRAME_TYPE_CONTINUATION &&
		      (fh.flags & HTTP2_FRAME_FLAG_END_HEADERS) &&
		      message_stats[HTTP_MESSAGE_STAT_RESPONSES_SENT_4XX] == 1,
		    "final CONTINUATION leaves the 4xx count at one"))
    goto done;
  if (!HTTP_TEST_I (backpressure[HTTP_BACKPRESSURE_STAT_TS_FIFO_EFULL] == 2,
		    "transport progress allows a second FIFO stall to count"))
    goto done;
  hc->flags &= ~HTTP_CONN_F_IS_SERVER;

  http_app = application_get (hm->app_index);
  const u32 conn_window_size = 10 << 20;
  u32 remaining_credit = 65535 - 256;
  hc->our_window = remaining_credit;
  http_app->cb_fns.builtin_app_tx_callback (ts);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  if (!HTTP_TEST_I (!(hc->flags & HTTP_CONN_F_TS_DESCHED) && !svm_fifo_max_dequeue (fifo) &&
		      hc->our_window == remaining_credit,
		    "transport TX retry cannot grant connection credit before SETTINGS ACK"))
    goto done;

  hc->flags |= HTTP_CONN_F_H2_SETTINGS_ACKED;
  for (uword i = 0; i < ARRAY_LEN (control_frames); i++)
    {
      const typeof (control_frames[0]) *test = &control_frames[i];
      u8 frame[HTTP2_PING_FRAME_SIZE];
      u32 expected_credit = remaining_credit;
      u8 has_stream =
	test->msg_type == HTTP_CTRL_MSG_RST_STREAM || test->msg_type == HTTP_CTRL_MSG_END_STREAM;
      u32 stream_id = has_stream ? req->stream_id : 0;

      /* Leave room for only a frame prefix and exhaust the segment. */
      svm_fifo_chunk_t *chunk = f_end_cptr (fifo);
      u32 filler_len = chunk->start_byte + chunk->length - fifo->shr->tail - test->frame_size + 1;
      svm_fifo_enqueue_nocopy (fifo, filler_len);
      while ((held_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, FIFO_SEGMENT_MIN_FIFO_SIZE,
							   FIFO_SEGMENT_TX_FIFO)))
	vec_add1 (held_fifos, held_fifo);
      if (!HTTP_TEST_I (vec_len (held_fifos) && svm_fifo_provision_chunks (
						  fifo, 0, 0, test->frame_size) == SVM_FIFO_EGROW,
			"%s: FIFO chunk growth fails despite logical space", test->name))
	goto done;

      clib_llist_get (wrk->ctrl_msg_pool, ctrl_msg);
      ctrl_msg->msg_type = test->msg_type;
      ctrl_msg->stream_id = stream_id;
      if (test->msg_type == HTTP_CTRL_MSG_PING_RESPONSE)
	clib_memcpy (ctrl_msg->ping_payload, ping_payload, sizeof (ping_payload));
      else if (test->msg_type == HTTP_CTRL_MSG_RST_STREAM)
	ctrl_msg->error = HTTP2_ERROR_FLOW_CONTROL_ERROR;
      http_ctrl_msg_t *ctrl_head = clib_llist_elt (wrk->ctrl_msg_pool, hc->pending_ctrl_frames);
      clib_llist_add_tail (wrk->ctrl_msg_pool, sched_list, ctrl_msg, ctrl_head);
      http2_conn_schedule_w_worker (wrk, hc);
      if (!HTTP_TEST_I (clib_llist_elt_is_linked (hc, sched_list), "%s: connection scheduled",
			test->name))
	goto done;
      run_scheduler (vlib_time_now (vm), vm->thread_index);
      if (!HTTP_TEST_I (
	    svm_fifo_max_dequeue (fifo) == filler_len && hc->our_window == remaining_credit &&
	      (hc->flags & HTTP_CONN_F_TS_DESCHED) &&
	      clib_llist_next (wrk->ctrl_msg_pool, sched_list, ctrl_head) == ctrl_msg,
	    "%s: failed enqueue preserves FIFO contents, credit, and pending frame", test->name))
	goto done;
      if (!HTTP_TEST_I (backpressure[HTTP_BACKPRESSURE_STAT_TS_FIFO_EGROW] == i + 1 &&
			  backpressure[HTTP_BACKPRESSURE_STAT_TS_FIFO_EFULL] == 2,
			"%s: allocation failure increments only the growth counter", test->name))
	goto done;

      if (test->msg_type == HTTP_CTRL_MSG_WIN_UPDATE)
	{
	  /* More DATA can consume credit while the update is pending. */
	  remaining_credit -= 17;
	  hc->our_window = remaining_credit;
	  expected_credit = conn_window_size;
	}
      fifo_segment_free_fifo (fs, vec_pop (held_fifos));
      svm_fifo_dequeue_drop_all (fifo);
      svm_fifo_clear_deq_ntf (fifo);
      http_app->cb_fns.builtin_app_tx_callback (ts);
      run_scheduler (vlib_time_now (vm), vm->thread_index);
      if (!HTTP_TEST_I (svm_fifo_dequeue (fifo, test->frame_size, frame) == test->frame_size,
			"%s: retry queues a full frame", test->name))
	goto done;
      read_frame_header (frame, &fh);
      if (!HTTP_TEST_I (fh.type == test->frame_type && fh.flags == test->flags &&
			  fh.stream_id == stream_id &&
			  fh.length == test->frame_size - HTTP2_FRAME_HEADER_SIZE &&
			  hc->our_window == expected_credit && !svm_fifo_max_dequeue (fifo) &&
			  clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list, ctrl_head),
			"%s: successful retry sends one frame and accounts for credit", test->name))
	goto done;
      if (test->msg_type == HTTP_CTRL_MSG_WIN_UPDATE)
	{
	  u32 increment =
	    clib_net_to_host_u32 (clib_mem_unaligned (frame + HTTP2_FRAME_HEADER_SIZE, u32));
	  if (!HTTP_TEST_I (increment == conn_window_size - remaining_credit,
			    "WINDOW_UPDATE uses the remaining credit at dispatch"))
	    goto done;
	}
      if (test->msg_type == HTTP_CTRL_MSG_PING_RESPONSE &&
	  !HTTP_TEST_I (
	    !memcmp (frame + HTTP2_FRAME_HEADER_SIZE, ping_payload, sizeof (ping_payload)),
	    "retried PING ACK preserves payload"))
	goto done;
      if (test->msg_type == HTTP_CTRL_MSG_RST_STREAM &&
	  !HTTP_TEST_I (clib_net_to_host_u32 (clib_mem_unaligned (
			  frame + HTTP2_FRAME_HEADER_SIZE, u32)) == HTTP2_ERROR_FLOW_CONTROL_ERROR,
			"retried RST_STREAM preserves error code"))
	goto done;

      svm_fifo_clear_deq_ntf (fifo);
      http_app->cb_fns.builtin_app_tx_callback (ts);
    }
  result = 0;

done:
  while (vec_len (held_fifos))
    fifo_segment_free_fifo (fs, vec_pop (held_fifos));
  vec_free (held_fifos);
  vec_free (hc->unsent_headers);
  pool_free (wrk->ctx_pool);
  pool_free (wrk->ctrl_msg_pool);
  *wrk = saved_worker;
  vlib_worker_thread_barrier_release (vm);
  session_free (ts);
  fifo_segment_free_fifo (fs, fifo);
free_segment:
  fifo_segment_delete (&fsm, fs);
free_segment_pool:
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
}

/* Exercise the real app callbacks through the registered HTTP transport. */
static int
http_test_h2_app_cancel_close (vlib_main_t *vm)
{
  session_enable_disable_args_t session_args = { .is_en = 1 };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http2-app-cancel-close",
  };
  const transport_proto_vft_t *vft;
  http_main_t *hm;
  http_worker_t *wrk = 0;
  http_wrk_stats_t saved_stats = {};
  fifo_segment_t *fs = 0;
  svm_fifo_t *fifo = 0;
  svm_fifo_t *rx_fifo = 0;
  svm_fifo_t *refused_fifo = 0;
  svm_fifo_t *wire_tx_fifo = 0;
  session_t *as = 0, *ts = 0, *idle_session = 0, *parent_session = 0;
  application_t *http_app;
  void (*init_tx_buffer) (http_ctx_t *, const http_msg_t *);
  http_ctx_t *hc, *req;
  http_ctrl_msg_t *ctrl_head, *ctrl_msg;
  http_field_line_t *wire_response_headers = 0;
  http_req_handle_t handle = { .version = HTTP_VERSION_2 };
  http_msg_t msg = {};
  clib_error_t *error;
  u32 hc_index = ~0, req_index = ~0, transport_index = ~0;
  u32 ctrl_head_index = ~0;
  clib_llist_index_t headers_head = CLIB_LLIST_INVALID_INDEX;
  clib_llist_index_t data_head = CLIB_LLIST_INVALID_INDEX;
  http_req_handle_t children[2];
  u32 n_children = 0;
  u8 body[128];
  int result = 1;

#define APP_TEST(_cond, _comment)                                                                  \
  do                                                                                               \
    {                                                                                              \
      if (!HTTP_TEST_I ((_cond), _comment))                                                        \
	goto done;                                                                                 \
    }                                                                                              \
  while (0)

  hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  APP_TEST (hm != 0, "HTTP main resolved");
  error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  fifo_segment_main_init (&fsm, 0);
  APP_TEST (!fifo_segment_create (&fsm, &args), "app callback test segment allocated");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  APP_TEST (fifo != 0, "app callback test FIFO allocated");
  as = session_alloc (vm->thread_index);
  u32 as_index = as->session_index;
  ts = session_alloc (vm->thread_index);
  as = session_get (as_index, vm->thread_index);
  as->tx_fifo = fifo;
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1 /* is_ip4 */);
  /* Suppress app notifications; the fixture owns session/context cleanup. */
  as->session_state = SESSION_STATE_TRANSPORT_DELETED;
  as->app_wrk_index = APP_INVALID_INDEX;
  wrk = &hm->wrk[vm->thread_index];
  saved_stats = wrk->stats;
  pool_get_aligned_zero (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
  hc_index = hc - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
  req_index = req - wrk->ctx_pool;
  hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  hc->hc_hc_index = hc_index;
  hc->c_thread_index = vm->thread_index;
  hc->version = HTTP_VERSION_2;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->sched_list.next = hc->sched_list.prev = CLIB_LLIST_INVALID_INDEX;
  handle.req_index = req_index;
  as->connection_index = handle.as_u32;
  req->hr_req_handle = handle.as_u32;
  req->hr_hc_index = hc_index;
  req->c_s_index = as->session_index;
  req->c_thread_index = as->thread_index;
  req->stream_sched_list.next = req->stream_sched_list.prev = CLIB_LLIST_INVALID_INDEX;

  /* Raw upload bytes must be discarded both during RX and after response
   * completion resets the request to WAIT_APP_METHOD/IDLE. */
  clib_memset (body, 0xa5, sizeof (body));
  req->req_flags = HTTP_REQ_F_TX_CANCELLED;
  req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
  for (u32 i = 0; i < 2; i++)
    {
      transport_send_params_t sp = { .max_burst_size = 1 };
      http_req_state_t state =
	i ? HTTP_REQ_STATE_WAIT_APP_METHOD : HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
      req->req_state = state;
      if (i)
	req->stream_state = HTTP2_STREAM_STATE_IDLE;
      APP_TEST (svm_fifo_enqueue (fifo, sizeof (body), body) == sizeof (body),
		"late upload bytes enqueued");
      vft->custom_tx (as, &sp);
      APP_TEST (!svm_fifo_max_dequeue (fifo) && req->req_state == state &&
		  req->stream_state ==
		    (i ? HTTP2_STREAM_STATE_IDLE : HTTP2_STREAM_STATE_HALF_CLOSED) &&
		  (req->req_flags & HTTP_REQ_F_TX_CANCELLED),
		"late TX drains bytes without changing response state or parsing metadata");
      req->req_flags |= HTTP_REQ_F_IS_PARENT;
      hc->hc_parent_req_index = req_index;
      hc->req_num = 2;
      vft->half_close (handle.as_u32, as->thread_index, 0 /* is_rx */);
      APP_TEST ((req->req_flags & HTTP_REQ_F_TX_CANCELLED) &&
		  !(req->req_flags & HTTP_REQ_F_APP_CLOSED) && req->req_state == state &&
		  hc->state == HTTP_CONN_STATE_ESTABLISHED && hc->req_num == 2 &&
		  hc->hc_parent_req_index == req_index,
		"TX shutdown after upload cancellation preserves the parent and its children");
      req->req_flags &= ~HTTP_REQ_F_IS_PARENT;
      hc->hc_parent_req_index = SESSION_INVALID_INDEX;
    }

  for (u32 i = 0; i < 4; i++)
    {
      msg.data.type = i < 3 ? i : HTTP_MSG_DATA_STREAMING;
      req->req_flags = i == 3 ? HTTP_REQ_F_TX_CANCELLED : 0;
      req->stream_state = HTTP2_STREAM_STATE_IDLE;
      hc->req_num = 1;
      APP_TEST (svm_fifo_enqueue (fifo, sizeof (msg), (u8 *) &msg) == sizeof (msg),
		"request metadata enqueued before close");
      vft->close (handle.as_u32, as->thread_index);
      APP_TEST ((req->req_flags & HTTP_REQ_F_APP_CLOSED) &&
		  (i == HTTP_MSG_DATA_STREAMING ?
		     req->stream_state == HTTP2_STREAM_STATE_IDLE && hc->req_num == 1 :
		     req->stream_state == HTTP2_STREAM_STATE_CLOSED && hc->req_num == 0),
		"pre-metadata disconnect defers only streaming requests");
      svm_fifo_dequeue_drop_all (fifo);
    }

  ctrl_head_index = clib_llist_make_head (wrk->ctrl_msg_pool, sched_list);
  hc->pending_ctrl_frames = ctrl_head_index;
  const http_req_state_t rx_states[] = { HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY,
					 HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA,
					 HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA };
  for (u32 i = 0; i < ARRAY_LEN (rx_states); i++)
    {
      req->req_flags = HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_EOF;
      req->req_state = rx_states[i];
      req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
      req->stream_id = clib_host_to_net_u32 (3);
      hc->req_num = 2;
      hash_set (hc->req_by_stream_id, req->stream_id, req_index);
      vft->half_close (handle.as_u32, as->thread_index, 0 /* is_rx */);
      APP_TEST (!(req->req_flags & HTTP_REQ_F_APP_CLOSED) && hc->req_num == 2 &&
		  req->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED &&
		  req->req_state == rx_states[i] &&
		  clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list,
				       clib_llist_elt (wrk->ctrl_msg_pool, ctrl_head_index)),
		"repeated TX shutdown after upload EOF preserves the response");

      vft->close (handle.as_u32, as->thread_index);
      APP_TEST ((req->req_flags & HTTP_REQ_F_APP_CLOSED) &&
		  req->stream_state == HTTP2_STREAM_STATE_CLOSED && hc->req_num == 1 &&
		  !hash_get (hc->req_by_stream_id, req->stream_id) &&
		  hc->state == HTTP_CONN_STATE_ESTABLISHED,
		"disconnect after upload EOF releases the child and preserves its connection");
      ctrl_head = clib_llist_elt (wrk->ctrl_msg_pool, ctrl_head_index);
      APP_TEST (!clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list, ctrl_head),
		"disconnect after upload EOF queues peer cancellation");
      ctrl_msg = clib_llist_next (wrk->ctrl_msg_pool, sched_list, ctrl_head);
      APP_TEST (ctrl_msg->msg_type == HTTP_CTRL_MSG_RST_STREAM &&
		  ctrl_msg->stream_id == req->stream_id && ctrl_msg->error == HTTP2_ERROR_CANCEL,
		"unfinished response is cancelled with RST_STREAM(CANCEL)");
      clib_llist_remove (wrk->ctrl_msg_pool, sched_list, ctrl_msg);
      clib_llist_put (wrk->ctrl_msg_pool, ctrl_msg);
    }

  /* Invoke the registered transport reset callback without a TCP timing race. */
  http_app = application_get (hm->app_index);
  session_update_time_fn run_scheduler =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_update_time_callback");
  typeof (http2_frame_header_read) *read_frame_header =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_frame_header_read");
  typeof (hpack_parse_response) *parse_wire_response =
    vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_response");
  APP_TEST (run_scheduler && read_frame_header && parse_wire_response,
	    "HTTP/2 scheduler test symbols resolved");
  ts->app_wrk_index = application_get_default_worker (http_app)->wrk_index;
  ts->opaque = ((http_conn_handle_t) { .version = HTTP_VERSION_2, .conn_index = hc_index }).as_u32;
  /* The fixture owns this mock transport session; suppress queued cleanup. */
  ts->flags = SESSION_F_APP_CLOSED;
  ts->session_state = SESSION_STATE_READY;
  hc->hc_tc_session_handle = session_handle (ts);
  rx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  APP_TEST (rx_fifo != 0, "TCP reset test RX FIFO allocated");
  as->rx_fifo = rx_fifo;
  APP_TEST (svm_fifo_enqueue (rx_fifo, sizeof (body), body) == sizeof (body),
	    "completed response bytes await application consumption");
  init_tx_buffer = vlib_get_plugin_symbol ("http_plugin.so", "http_req_tx_buffer_init");
  APP_TEST (init_tx_buffer != 0, "TX buffer initialization resolved");

  /* Give the mock transport a connection for debug session validation. */
  http_ctx_t *transport;
  pool_get_aligned_zero (wrk->ctx_pool, transport, CLIB_CACHE_LINE_BYTES);
  transport_index = transport - wrk->ctx_pool;
  ts->session_type = as->session_type;
  ts->connection_index =
    ((http_req_handle_t) { .version = HTTP_VERSION_2, .req_index = transport_index }).as_u32;
  transport->hr_req_handle = ts->connection_index;
  transport->c_s_index = ts->session_index;
  transport->c_thread_index = ts->thread_index;
  headers_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  data_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
  hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  req = pool_elt_at_index (wrk->ctx_pool, req_index);
  hc->new_tx_streams = headers_head;
  hc->old_tx_streams = data_head;
  hc->rx_expect = HTTP2_RX_EXPECT_DEFAULT;
  hc->timer_handle = HTTP_TIMER_HANDLE_INVALID;
  wire_tx_fifo =
    fifo_segment_alloc_fifo_w_slice (fs, 0, 2 * HTTP_FIFO_THRESH, FIFO_SEGMENT_TX_FIFO);
  APP_TEST (wire_tx_fifo != 0, "wire TX FIFO allocated");
  ts->tx_fifo = wire_tx_fifo;
  svm_fifo_set_event (wire_tx_fifo);

  typeof (req->dispatch_headers_cb) dispatch_headers =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_sched_dispatch_postponed_headers");
  APP_TEST (dispatch_headers != 0, "postponed header dispatch resolved");
  const u8 held_headers[] = { 0x82, 0x86, 0x84, 0x01, 0x01, 'x' };
  u8 wire_header[HTTP2_FRAME_HEADER_SIZE];
  http2_frame_header_t fh;
  uword body_ptr = pointer_to_uword (body);
  enum
  {
    HEADERS_SENT,
    HEADERS_POSTPONED,
    HEADERS_FRAGMENTED,
  };
  const struct
  {
    http_msg_data_type_t type;
    u8 is_parent;
    u32 inline_bytes;
  } pending_uploads[] = {
    { HTTP_MSG_DATA_PTR, 0, 0 },
    { HTTP_MSG_DATA_PTR, 1, 0 },
    { HTTP_MSG_DATA_INLINE, 0, 0 },
    { HTTP_MSG_DATA_INLINE, 0, sizeof (body) / 2 },
  };
  for (u32 pending_headers = HEADERS_SENT; pending_headers <= HEADERS_FRAGMENTED; pending_headers++)
    for (u32 i = 0; i < ARRAY_LEN (pending_uploads); i++)
      {
	u8 is_parent = pending_uploads[i].is_parent;
	bool pointer = pending_uploads[i].type == HTTP_MSG_DATA_PTR;
	u32 queued = pointer ? sizeof (body_ptr) : pending_uploads[i].inline_bytes;
	const u8 *data = pointer ? (u8 *) &body_ptr : body;
	vlib_cli_output (vm, "Continue disconnect: body type %u, parent %u, queued %u, headers %u",
			 pending_uploads[i].type, is_parent, queued, pending_headers);
	req->req_flags = HTTP_REQ_F_TX_EXPECT_CONTINUE |
			 (pointer ? HTTP_REQ_F_TX_PTR_WAIT_CONTINUE : 0) |
			 (is_parent ? HTTP_REQ_F_IS_PARENT : 0);
	req->req_state = HTTP_REQ_STATE_APP_IO_MORE_DATA;
	req->stream_state = HTTP2_STREAM_STATE_OPEN;
	req->peer_stream_window = 0;
	hc->flags = HTTP_CONN_F_HAS_REQUEST;
	hc->state = HTTP_CONN_STATE_ESTABLISHED;
	hc->is_draining = 0;
	hc->peer_window = 0;
	hc->peer_settings.max_frame_size = sizeof (held_headers) / 2;
	hc->hc_parent_req_index = is_parent ? req_index : SESSION_INVALID_INDEX;
	hc->req_num = 2;
	hash_set (hc->req_by_stream_id, req->stream_id, req_index);
	APP_TEST (!queued || svm_fifo_enqueue (fifo, queued, data) == queued,
		  "queue the held pointer or any available inline body bytes");
	http_msg_t held_upload = { .data = { .type = pending_uploads[i].type,
					     .body_len = sizeof (body) } };
	init_tx_buffer (req, &held_upload);
	if (pending_headers != HEADERS_SENT)
	  {
	    vec_add_ha (hc->unsent_headers, held_headers, sizeof (held_headers), sizeof (u32), 0);
	    req->dispatch_headers_cb = dispatch_headers;
	    clib_llist_add_tail (wrk->ctx_pool, stream_sched_list, req,
				 clib_llist_elt (wrk->ctx_pool, headers_head));
	    http2_conn_schedule_w_worker (wrk, hc);
	  }
	if (pending_headers == HEADERS_FRAGMENTED)
	  {
	    svm_fifo_enqueue_nocopy (wire_tx_fifo, HTTP_FIFO_THRESH);
	    run_scheduler (vlib_time_now (vm), vm->thread_index);
	    svm_fifo_dequeue_drop (wire_tx_fifo, HTTP_FIFO_THRESH);
	    APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
			sizeof (wire_header),
		      "first HEADERS fragment reaches the transport");
	    read_frame_header (wire_header, &fh);
	    APP_TEST (fh.type == HTTP2_FRAME_TYPE_HEADERS && fh.stream_id == req->stream_id &&
			!(fh.flags & HTTP2_FRAME_FLAG_END_HEADERS) &&
			svm_fifo_max_dequeue (wire_tx_fifo) == fh.length &&
			(hc->flags & HTTP_CONN_F_TS_DESCHED),
		      "backpressure holds the stream before its final CONTINUATION");
	    svm_fifo_dequeue_drop_all (wire_tx_fifo);
	  }
	vft->half_close (handle.as_u32, as->thread_index, 0 /* is_rx */);
	APP_TEST (req->tx_buf.vft && svm_fifo_max_dequeue (fifo) == queued &&
		    !!(req->req_flags & HTTP_REQ_F_TX_PTR_WAIT_CONTINUE) == pointer &&
		    !(req->req_flags & (HTTP_REQ_F_APP_CLOSED | HTTP_REQ_F_TX_CANCELLED)) &&
		    req->stream_state == HTTP2_STREAM_STATE_OPEN && hc->req_num == 2,
		  "TX shutdown preserves the pending Continue upload and open stream");
	vft->close (handle.as_u32, as->thread_index);
	APP_TEST (!req->tx_buf.vft && !svm_fifo_max_dequeue (fifo) &&
		    !(req->req_flags & HTTP_REQ_F_TX_PTR_WAIT_CONTINUE) &&
		    (req->req_flags & HTTP_REQ_F_TX_CANCELLED),
		  "full disconnect cancels the pending Continue upload");
	if (pending_headers == HEADERS_FRAGMENTED && !is_parent)
	  {
	    APP_TEST (req->stream_state == HTTP2_STREAM_STATE_OPEN && hc->req_num == 2 &&
			req->dispatch_headers_cb && hc->unsent_headers &&
			clib_llist_elt_is_linked (req, stream_sched_list),
		      "child close preserves the queued header block after discarding the body");
	    vft->close (handle.as_u32, as->thread_index);
	    http_app->cb_fns.builtin_app_tx_callback (ts);
	    run_scheduler (vlib_time_now (vm), vm->thread_index);
	    APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
			sizeof (wire_header),
		      "cancelled child finishes its header block");
	    read_frame_header (wire_header, &fh);
	    APP_TEST (fh.type == HTTP2_FRAME_TYPE_CONTINUATION && fh.stream_id == req->stream_id &&
			fh.flags == HTTP2_FRAME_FLAG_END_HEADERS &&
			fh.length == sizeof (held_headers) / 2,
		      "END_HEADERS precedes the child cancellation");
	    svm_fifo_dequeue_drop (wire_tx_fifo, fh.length);
	  }
	APP_TEST (req->stream_state == HTTP2_STREAM_STATE_CLOSED && hc->req_num == 1 &&
		    !hash_get (hc->req_by_stream_id, req->stream_id) &&
		    hc->state ==
		      (is_parent ? HTTP_CONN_STATE_CLOSED : HTTP_CONN_STATE_ESTABLISHED) &&
		    !hc->unsent_headers && !clib_llist_elt_is_linked (req, stream_sched_list),
		  "full disconnect closes the parent connection or just the child stream");
	ctrl_head = clib_llist_elt (wrk->ctrl_msg_pool, ctrl_head_index);
	ctrl_msg = clib_llist_next (wrk->ctrl_msg_pool, sched_list, ctrl_head);
	if (is_parent || pending_headers == HEADERS_POSTPONED)
	  APP_TEST (ctrl_msg == ctrl_head && !svm_fifo_max_dequeue (wire_tx_fifo),
		    "transport close and unsent HEADERS leave no stream cancellation to send");
	else
	  {
	    run_scheduler (vlib_time_now (vm), vm->thread_index);
	    u8 reset[HTTP2_RST_STREAM_FRAME_SIZE];
	    APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (reset), reset) == sizeof (reset),
		      "child disconnect sends cancellation without window credit");
	    read_frame_header (reset, &fh);
	    APP_TEST (fh.type == HTTP2_FRAME_TYPE_RST_STREAM && fh.stream_id == req->stream_id &&
			clib_net_to_host_u32 (clib_mem_unaligned (reset + sizeof (wire_header),
								  u32)) == HTTP2_ERROR_CANCEL &&
			!svm_fifo_max_dequeue (wire_tx_fifo),
		      "child sends only RST_STREAM(CANCEL) after its headers");
	  }
      }

  req->req_flags = HTTP_REQ_F_TX_EXPECT_CONTINUE | HTTP_REQ_F_TX_BODY_STARTED | HTTP_REQ_F_RX_EOF |
		   HTTP_REQ_F_PEER_CLOSED;
  req->req_state = HTTP_REQ_STATE_WAIT_APP_METHOD;
  req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->is_draining = 0;
  hc->req_num = 2;
  hc->hc_parent_req_index = SESSION_INVALID_INDEX;
  hash_set (hc->req_by_stream_id, req->stream_id, req_index);
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.body_len = sizeof (body);
  init_tx_buffer (req, &msg);
  vft->half_close (handle.as_u32, as->thread_index, 0 /* is_rx */);
  APP_TEST (req->tx_buf.vft && hc->req_num == 2,
	    "TX shutdown preserves a started fixed upload after response END_STREAM");
  vft->close (handle.as_u32, as->thread_index);
  ctrl_head = clib_llist_elt (wrk->ctrl_msg_pool, ctrl_head_index);
  ctrl_msg = clib_llist_next (wrk->ctrl_msg_pool, sched_list, ctrl_head);
  APP_TEST (!req->tx_buf.vft && req->stream_state == HTTP2_STREAM_STATE_CLOSED &&
	      hc->state == HTTP_CONN_STATE_ESTABLISHED && hc->req_num == 1 &&
	      ctrl_msg != ctrl_head && ctrl_msg->msg_type == HTTP_CTRL_MSG_RST_STREAM &&
	      ctrl_msg->stream_id == req->stream_id && ctrl_msg->error == HTTP2_ERROR_CANCEL,
	    "disconnect cancels a started fixed upload after response END_STREAM");
  clib_llist_remove (wrk->ctrl_msg_pool, sched_list, ctrl_msg);
  clib_llist_put (wrk->ctrl_msg_pool, ctrl_msg);

  const struct
  {
    u8 is_server, rx_eof, is_parent;
  } reset_cases[] = { { 0, 1, 1 }, { 0, 1, 0 }, { 0, 0, 0 }, { 1, 1, 0 } };
  for (u32 i = 0; i < ARRAY_LEN (reset_cases); i++)
    {
      u8 preserve_rx = !reset_cases[i].is_server && reset_cases[i].rx_eof;
      as->session_state = SESSION_STATE_ACCEPTING;
      req->connection.flags &= ~TRANSPORT_CONNECTION_F_ERROR;
      req->req_flags = (reset_cases[i].rx_eof ? HTTP_REQ_F_RX_EOF : 0) |
		       (reset_cases[i].is_parent ? HTTP_REQ_F_IS_PARENT : 0);
      req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
      req->req_state = HTTP_REQ_STATE_WAIT_APP_METHOD;
      hc->flags = reset_cases[i].is_server ? HTTP_CONN_F_IS_SERVER : 0;
      hc->hc_parent_req_index = reset_cases[i].is_parent ? req_index : SESSION_INVALID_INDEX;
      hc->state = HTTP_CONN_STATE_ESTABLISHED;
      hash_set (hc->req_by_stream_id, req->stream_id, req_index);
      msg.data.type = HTTP_MSG_DATA_STREAMING;
      init_tx_buffer (req, &msg);
      APP_TEST (svm_fifo_enqueue (fifo, sizeof (body), body) == sizeof (body),
		"upload bytes remain pending before TCP reset");
      http_app->cb_fns.session_reset_callback (ts);
      if (preserve_rx)
	{
	  APP_TEST (as->session_state == SESSION_STATE_ACCEPTING &&
		      !(req->connection.flags & TRANSPORT_CONNECTION_F_ERROR) &&
		      svm_fifo_max_dequeue (rx_fifo) == sizeof (body),
		    "TCP reset preserves completed client RX for parent and child streams");
	  APP_TEST (!req->tx_buf.vft && !svm_fifo_max_dequeue (fifo) &&
		      (req->req_flags & HTTP_REQ_F_TX_CANCELLED) &&
		      req->stream_state == HTTP2_STREAM_STATE_CLOSED,
		    "TCP reset cancels unfinished upload after completed response");
	}
      else
	APP_TEST (req->connection.flags & TRANSPORT_CONNECTION_F_ERROR,
		  "TCP reset still fails incomplete client RX and completed server requests");
      http_buffer_free (&req->tx_buf);
      svm_fifo_dequeue_drop_all (fifo);
      hash_unset (hc->req_by_stream_id, req->stream_id);
    }

  hc->flags = HTTP_CONN_F_HAS_REQUEST;
  hc->rx_expect = HTTP2_RX_EXPECT_DEFAULT;
  hc->timer_handle = HTTP_TIMER_HANDLE_INVALID;

  refused_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  APP_TEST (refused_fifo != 0, "transport RX test FIFO allocated");
  ts->rx_fifo = refused_fifo;
  hc->hc_parent_req_index = req_index;
  hc->req_num = 1;
  hc->peer_settings.initial_window_size = 65535;
  hc->peer_settings.max_frame_size = 16384;
  hc->settings.initial_window_size = 65535;
  hc->settings.max_frame_size = 16384;
  hc->settings.max_header_list_size = 1024;
  vec_add1 (hc->host, 'x');
  const u8 reuse_target[] = "/";
  http_msg_t next_request = { .type = HTTP_MSG_REQUEST,
			      .method_type = HTTP_REQ_GET,
			      .data = {
				.type = HTTP_MSG_DATA_INLINE, .target_path_len = 1, .len = 1 } };
  for (http_msg_data_type_t type = HTTP_MSG_DATA_INLINE; type <= HTTP_MSG_DATA_STREAMING; type++)
    for (u8 end_in_headers = 0; end_in_headers <= 1; end_in_headers++)
      {
	as->session_state = SESSION_STATE_ACCEPTING;
	req->connection.flags &= ~TRANSPORT_CONNECTION_F_ERROR;
	hc->state = HTTP_CONN_STATE_ESTABLISHED;
	hc->last_opened_stream_id = 3;
	hc->peer_window = 65535;
	hc->our_window = 65535;
	req->stream_id = clib_host_to_net_u32 (3);
	req->our_stream_window = 65535;
	vlib_cli_output (vm, "cancelled upload reuse: type %u, END_STREAM in headers %u", type,
			 end_in_headers);
	req->stream_state = HTTP2_STREAM_STATE_OPEN;
	req->req_state = HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY;
	req->method = HTTP_REQ_POST;
	req->req_flags = HTTP_REQ_F_IS_PARENT | HTTP_REQ_F_TX_EXPECT_CONTINUE;
	if (type == HTTP_MSG_DATA_PTR)
	  req->req_flags |= HTTP_REQ_F_TX_PTR_WAIT_CONTINUE;
	hash_set (hc->req_by_stream_id, req->stream_id, req_index);
	svm_fifo_dequeue_drop_all (rx_fifo);
	u32 queued = type == HTTP_MSG_DATA_PTR ? sizeof (body_ptr) : sizeof (body);
	const u8 *data = type == HTTP_MSG_DATA_PTR ? (u8 *) &body_ptr : body;
	APP_TEST (svm_fifo_enqueue (fifo, queued, data) == queued,
		  "upload body queued before a final response cancels it");
	http_msg_t upload = { .data = { .type = type, .body_len = sizeof (body) } };
	init_tx_buffer (req, &upload);
	u8 rejection[] = { 0,
			   0,
			   9,
			   HTTP2_FRAME_TYPE_HEADERS,
			   HTTP2_FRAME_FLAG_END_HEADERS |
			     (end_in_headers ? HTTP2_FRAME_FLAG_END_STREAM : 0),
			   0,
			   0,
			   0,
			   3,
			   0x08,
			   3,
			   '4',
			   '1',
			   '7',
			   0x0f,
			   0x0d,
			   1,
			   end_in_headers ? '0' : '1' };
	APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (rejection), rejection) ==
		    sizeof (rejection),
		  "receive a final response before the upload starts");
	http_app->cb_fns.builtin_app_rx_callback (ts);
	if (!end_in_headers)
	  {
	    APP_TEST ((req->req_flags & HTTP_REQ_F_TX_CANCELLED) && !req->tx_buf.vft &&
			!svm_fifo_max_dequeue (fifo),
		      "cancellation drains the upload while the final response remains open");
	    u8 final_data[] = { 0, 0, 1,  HTTP2_FRAME_TYPE_DATA, HTTP2_FRAME_FLAG_END_STREAM, 0, 0,
				0, 3, 'x' };
	    APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (final_data), final_data) ==
			sizeof (final_data),
		      "finish the final response in a separate RX callback");
	    http_app->cb_fns.builtin_app_rx_callback (ts);
	  }
	bool pointer = type == HTTP_MSG_DATA_PTR;
	APP_TEST (
	  req->req_state == (pointer ? HTTP_REQ_STATE_WAIT_APP_METHOD : HTTP_REQ_STATE_IDLE) &&
	    req->stream_state == HTTP2_STREAM_STATE_IDLE && !req->tx_buf.vft &&
	    !svm_fifo_max_dequeue (fifo) &&
	    !!(req->req_flags & HTTP_REQ_F_TX_CANCELLED) == !pointer &&
	    as->session_state ==
	      (pointer ? SESSION_STATE_ACCEPTING : SESSION_STATE_TRANSPORT_CLOSING),
	  "pointer uploads permit reuse and cancelled FIFO uploads close after the response");
	http_msg_t cancelled_reply;
	APP_TEST (svm_fifo_dequeue (rx_fifo, sizeof (cancelled_reply), (u8 *) &cancelled_reply) ==
		      sizeof (cancelled_reply) &&
		    cancelled_reply.code == HTTP_STATUS_EXPECTATION_FAILED,
		  "the application receives the final response before reusing the session");
	svm_fifo_dequeue_drop_all (rx_fifo);
	if (type == HTTP_MSG_DATA_PTR)
	  APP_TEST (svm_fifo_enqueue (fifo, sizeof (next_request), (u8 *) &next_request) ==
			sizeof (next_request) &&
		      svm_fifo_enqueue (fifo, 1, reuse_target) == 1,
		    "queue a new request on the same application session");
	else
	  APP_TEST (svm_fifo_enqueue (fifo, sizeof (body), body) == sizeof (body),
		    "FIFO producer queues late body bytes after cancellation");
	transport_send_params_t reuse_tx = { .max_burst_size = 1 };
	vft->custom_tx (as, &reuse_tx);
	run_scheduler (vlib_time_now (vm), vm->thread_index);
	APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
		    sizeof (wire_header),
		  "the cancelled upload ends before another request is emitted");
	read_frame_header (wire_header, &fh);
	APP_TEST (fh.stream_id == clib_host_to_net_u32 (3) &&
		    fh.type == (type == HTTP_MSG_DATA_STREAMING ? HTTP2_FRAME_TYPE_DATA :
								  HTTP2_FRAME_TYPE_RST_STREAM),
		  "cancelled uploads use their existing stream termination path");
	svm_fifo_dequeue_drop (wire_tx_fifo, fh.length);
	if (type == HTTP_MSG_DATA_PTR)
	  {
	    APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
			sizeof (wire_header),
		      "the reused application session emits the next request HEADERS");
	    read_frame_header (wire_header, &fh);
	    APP_TEST (fh.type == HTTP2_FRAME_TYPE_HEADERS &&
			fh.stream_id == clib_host_to_net_u32 (5) &&
			fh.flags == (HTTP2_FRAME_FLAG_END_HEADERS | HTTP2_FRAME_FLAG_END_STREAM) &&
			svm_fifo_max_dequeue (wire_tx_fifo) == fh.length,
		      "the next request uses a new wire stream without sending the cancelled body");
	    svm_fifo_dequeue_drop_all (wire_tx_fifo);
	    u8 success[] = { 0,
			     0,
			     1,
			     HTTP2_FRAME_TYPE_HEADERS,
			     HTTP2_FRAME_FLAG_END_HEADERS | HTTP2_FRAME_FLAG_END_STREAM,
			     0,
			     0,
			     0,
			     5,
			     0x88 };
	    APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (success), success) == sizeof (success),
		      "the peer completes the request on the reused application session");
	    http_app->cb_fns.builtin_app_rx_callback (ts);
	    http_msg_t next_reply;
	    APP_TEST (req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD &&
			req->stream_state == HTTP2_STREAM_STATE_IDLE &&
			!svm_fifo_max_dequeue (fifo) &&
			svm_fifo_dequeue (rx_fifo, sizeof (next_reply), (u8 *) &next_reply) ==
			  sizeof (next_reply) &&
			next_reply.code == HTTP_STATUS_OK,
		      "the application session is ready after the second response");
	  }
	else
	  APP_TEST (!svm_fifo_max_dequeue (fifo) && !svm_fifo_max_dequeue (wire_tx_fifo) &&
		      req->req_state == HTTP_REQ_STATE_IDLE && hc->last_opened_stream_id == 3,
		    "late FIFO body bytes are drained without creating a new stream");
	hash_unset (hc->req_by_stream_id, req->stream_id);
      }

  hc->last_opened_stream_id = 3;
  hc->peer_window = hc->our_window = 65535;
  req->stream_id = clib_host_to_net_u32 (3);
  req->peer_stream_window = 0;
  req->our_stream_window = 65535;
  req->stream_state = HTTP2_STREAM_STATE_OPEN;
  req->req_state = HTTP_REQ_STATE_APP_IO_MORE_DATA;
  req->method = HTTP_REQ_POST;
  req->req_flags = HTTP_REQ_F_IS_PARENT | HTTP_REQ_F_TX_EXPECT_CONTINUE |
		   HTTP_REQ_F_TX_BODY_STARTED | HTTP_REQ_F_NEED_WINDOW_UPDATE;
  hash_set (hc->req_by_stream_id, req->stream_id, req_index);
  APP_TEST (svm_fifo_enqueue (fifo, sizeof (body_ptr), (u8 *) &body_ptr) == sizeof (body_ptr),
	    "the outstanding fixed upload retains its body pointer at zero credit");
  http_msg_t pointer_upload = { .data = { .type = HTTP_MSG_DATA_PTR, .body_len = sizeof (body) } };
  init_tx_buffer (req, &pointer_upload);
  u8 completed_response[] = {
    0,
    0,
    5,
    HTTP2_FRAME_TYPE_HEADERS,
    HTTP2_FRAME_FLAG_END_HEADERS,
    0,
    0,
    0,
    3,
    0x88,
    0x0f,
    0x0d,
    1,
    '1',
    0,
    0,
    1,
    HTTP2_FRAME_TYPE_DATA,
    HTTP2_FRAME_FLAG_END_STREAM,
    0,
    0,
    0,
    3,
    'x',
  };
  APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (completed_response), completed_response) ==
	      sizeof (completed_response),
	    "queue a complete 200 response while the pointer upload is pending");
  http_app->cb_fns.builtin_app_rx_callback (ts);
  APP_TEST (req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD &&
	      (req->req_flags & HTTP_REQ_F_RX_EOF) && req->tx_buf.vft &&
	      svm_fifo_max_dequeue (fifo) == sizeof (body_ptr),
	    "response END_STREAM leaves the pointer upload pending");
  svm_fifo_dequeue_drop_all (rx_fifo);
  APP_TEST (svm_fifo_enqueue (fifo, sizeof (next_request), (u8 *) &next_request) ==
		sizeof (next_request) &&
	      svm_fifo_enqueue (fifo, 1, reuse_target) == 1,
	    "the app queues its next request before the peer resets the old stream");
  u8 no_error_reset[] = { 0, 0, 4, HTTP2_FRAME_TYPE_RST_STREAM, 0, 0, 0, 0, 3, 0, 0, 0, 0 };
  APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (no_error_reset), no_error_reset) ==
	      sizeof (no_error_reset),
	    "queue RST_STREAM(NO_ERROR) after response END_STREAM");
  http_app->cb_fns.builtin_app_rx_callback (ts);
  APP_TEST (req->stream_state == HTTP2_STREAM_STATE_IDLE && !req->tx_buf.vft &&
	      svm_fifo_max_dequeue (fifo) == sizeof (next_request) + 1,
	    "peer reset releases the old pointer and preserves the queued request");
  transport_send_params_t reset_reuse_tx = { .max_burst_size = 1 };
  vft->custom_tx (as, &reset_reuse_tx);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
	      sizeof (wire_header),
	    "the app session sends HEADERS after the peer reset");
  read_frame_header (wire_header, &fh);
  APP_TEST (fh.type == HTTP2_FRAME_TYPE_HEADERS && fh.stream_id == clib_host_to_net_u32 (5) &&
	      fh.flags == (HTTP2_FRAME_FLAG_END_HEADERS | HTTP2_FRAME_FLAG_END_STREAM) &&
	      svm_fifo_max_dequeue (wire_tx_fifo) == fh.length && !svm_fifo_max_dequeue (fifo),
	    "the queued request opens the next wire stream on the same app session");
  svm_fifo_dequeue_drop_all (wire_tx_fifo);
  hash_unset (hc->req_by_stream_id, req->stream_id);

  static const struct
  {
    const char *name;
    u8 backpressure, body_complete, complete_while_queued, control_frames;
  } continue_cases[] = {
    { .name = "request body outstanding" },
    { .name = "control frame budget", .control_frames = 32 },
    { .name = "transport backpressure", .backpressure = 1 },
    { .name = "request body already complete", .body_complete = 1 },
    { .name = "request body completes before dispatch",
      .backpressure = 1,
      .complete_while_queued = 1 },
  };
  http_listener_metadata_t server_metadata = {};
  for (u32 i = 0; i < ARRAY_LEN (continue_cases); i++)
    for (u8 streaming = 0; streaming <= 1; streaming++)
      {
	const typeof (continue_cases[0]) *test = &continue_cases[i];
	vlib_cli_output (vm, "queued 100 and final reply: %s, streaming request %u", test->name,
			 streaming);
	as->session_state = SESSION_STATE_TRANSPORT_DELETED;
	hc->state = HTTP_CONN_STATE_ESTABLISHED;
	hc->flags = HTTP_CONN_F_HAS_REQUEST | HTTP_CONN_F_IS_SERVER;
	hc->hc_listener_metadata = &server_metadata;
	hc->hc_parent_req_index = SESSION_INVALID_INDEX;
	hc->req_num = 1;
	hc->peer_window = hc->our_window = 65535;
	req->peer_stream_window = req->our_stream_window = 65535;
	req->stream_id = clib_host_to_net_u32 (3);
	req->stream_state =
	  test->body_complete ? HTTP2_STREAM_STATE_HALF_CLOSED : HTTP2_STREAM_STATE_OPEN;
	req->req_state = test->body_complete ? HTTP_REQ_STATE_WAIT_APP_REPLY :
			 streaming	     ? HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA :
					       HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
	req->app_reply_next_state = HTTP_REQ_STATE_APP_IO_MORE_DATA;
	req->method = HTTP_REQ_POST;
	req->req_flags = HTTP_REQ_F_RX_EXPECT_CONTINUE;
	if (streaming)
	  req->req_flags |= HTTP_REQ_F_RX_STREAMING;
	if (test->body_complete)
	  req->req_flags |= HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_RX_EOF;
	req->to_recv = streaming || test->body_complete ? 0 : 8;
	hash_set (hc->req_by_stream_id, req->stream_id, req_index);
	http_msg_t replies[] = {
	  { .type = HTTP_MSG_REPLY, .code = HTTP_STATUS_CONTINUE },
	  { .type = HTTP_MSG_REPLY,
	    .code = HTTP_STATUS_OK,
	    .data = { .type = HTTP_MSG_DATA_INLINE, .body_len = 1, .len = 1 } },
	};
	const u8 final_body = 'x';
	for (u32 n = 0; n < test->control_frames; n++)
	  {
	    clib_llist_get (wrk->ctrl_msg_pool, ctrl_msg);
	    ctrl_msg->msg_type = HTTP_CTRL_MSG_ACK_SETTINGS;
	    ctrl_head = clib_llist_elt (wrk->ctrl_msg_pool, ctrl_head_index);
	    clib_llist_add_tail (wrk->ctrl_msg_pool, sched_list, ctrl_msg, ctrl_head);
	  }
	APP_TEST (svm_fifo_enqueue (fifo, sizeof (replies), (u8 *) replies) == sizeof (replies) &&
		    svm_fifo_enqueue (fifo, 1, &final_body) == 1,
		  "application queues both reply records before its TX callback");
	transport_send_params_t replies_tx = { .max_burst_size = 1 };
	vft->custom_tx (as, &replies_tx);
	APP_TEST (svm_fifo_max_dequeue (fifo) == sizeof (http_msg_t) + 1 &&
		    req->dispatch_headers_cb && clib_llist_elt_is_linked (req, stream_sched_list),
		  "one TX callback consumes 100 and queues the final reply for serialization");
	if (test->control_frames)
	  {
	    run_scheduler (vlib_time_now (vm), vm->thread_index);
	    APP_TEST (svm_fifo_max_dequeue (wire_tx_fifo) ==
			  test->control_frames * HTTP2_FRAME_HEADER_SIZE &&
			(req->req_flags & HTTP_REQ_F_RX_CONTINUE_PENDING) &&
			svm_fifo_max_dequeue (fifo) == sizeof (http_msg_t) + 1,
		      "the control frame budget holds final HEADERS behind Continue");
	    svm_fifo_dequeue_drop_all (wire_tx_fifo);
	  }
	if (test->backpressure)
	  {
	    u32 capacity = svm_fifo_size (wire_tx_fifo);
	    svm_fifo_enqueue_nocopy (wire_tx_fifo, capacity);
	    run_scheduler (vlib_time_now (vm), vm->thread_index);
	    APP_TEST (svm_fifo_max_dequeue (wire_tx_fifo) == capacity &&
			(req->req_flags & HTTP_REQ_F_RX_CONTINUE_PENDING) &&
			svm_fifo_max_dequeue (fifo) == sizeof (http_msg_t) + 1,
		      "backpressure preserves both queued responses and the pending Continue");
	    if (test->complete_while_queued)
	      {
		u8 request_end[] = { 0,
				     0,
				     8,
				     HTTP2_FRAME_TYPE_DATA,
				     HTTP2_FRAME_FLAG_END_STREAM,
				     0,
				     0,
				     0,
				     3,
				     '1',
				     '2',
				     '3',
				     '4',
				     '5',
				     '6',
				     '7',
				     '8' };
		APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (request_end), request_end) ==
			    sizeof (request_end),
			  "request body finishes while the reply queue is blocked");
		http_app->cb_fns.builtin_app_rx_callback (ts);
		APP_TEST (req->req_flags & HTTP_REQ_F_PEER_CLOSED,
			  "request END_STREAM is observed before Continue dispatch");
	      }
	    svm_fifo_dequeue_drop_all (wire_tx_fifo);
	    http_app->cb_fns.builtin_app_tx_callback (ts);
	  }
	run_scheduler (vlib_time_now (vm), vm->thread_index);
	u8 suppress_continue = test->body_complete || test->complete_while_queued;
	for (u32 reply = suppress_continue; reply < 2; reply++)
	  {
	    u8 encoded[256], decoded[256];
	    hpack_response_control_data_t control = {};
	    hpack_dynamic_table_t decoder = {};
	    APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
			sizeof (wire_header),
		      "queued reply HEADERS reach the transport");
	    read_frame_header (wire_header, &fh);
	    APP_TEST (fh.type == HTTP2_FRAME_TYPE_HEADERS && fh.stream_id == req->stream_id &&
			fh.flags == HTTP2_FRAME_FLAG_END_HEADERS && fh.length <= sizeof (encoded) &&
			svm_fifo_dequeue (wire_tx_fifo, fh.length, encoded) == fh.length,
		      "reply headers preserve the stream and leave their response body open");
	    vec_reset_length (wire_response_headers);
	    APP_TEST (parse_wire_response (encoded, fh.length, decoded, sizeof (decoded), &control,
					   &wire_response_headers,
					   &decoder) == HTTP2_ERROR_NO_ERROR &&
			control.wire_status == (reply ? 200 : 100),
		      "queued 100 precedes final 200 while the request body is outstanding");
	  }
	APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
		    sizeof (wire_header),
		  "the final response body follows the final HEADERS");
	read_frame_header (wire_header, &fh);
	u8 received;
	APP_TEST (fh.type == HTTP2_FRAME_TYPE_DATA && fh.stream_id == req->stream_id &&
		    fh.flags == HTTP2_FRAME_FLAG_END_STREAM && fh.length == 1 &&
		    svm_fifo_dequeue (wire_tx_fifo, 1, &received) == 1 && received == final_body,
		  "the final reply keeps its body and END_STREAM");
	run_scheduler (vlib_time_now (vm), vm->thread_index);
	if (!suppress_continue)
	  {
	    APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
			sizeof (wire_header),
		      "early final reply terminates the unfinished request");
	    read_frame_header (wire_header, &fh);
	    APP_TEST (fh.type == HTTP2_FRAME_TYPE_RST_STREAM && fh.stream_id == req->stream_id,
		      "the request reset follows both responses");
	    svm_fifo_dequeue_drop (wire_tx_fifo, fh.length);
	  }
	APP_TEST (!svm_fifo_max_dequeue (wire_tx_fifo) && !svm_fifo_max_dequeue (fifo) &&
		    !(req->req_flags & HTTP_REQ_F_RX_CONTINUE_PENDING) && hc->req_num == 0,
		  "queued replies finish without duplicate interim responses or retained streams");
      }
  hc->flags = HTTP_CONN_F_HAS_REQUEST;
  hc->hc_listener_metadata = 0;
  svm_fifo_dequeue_drop_all (rx_fifo);
  APP_TEST (svm_fifo_enqueue (rx_fifo, sizeof (body), body) == sizeof (body),
	    "completed response bytes remain available for the retirement tests");

  /* Model an exhausted connection after all child streams have drained. */
  const u32 last_stream_id = 0x7fffffff;
  u32 rejected_index;
  session_endpoint_cfg_t sep = { .parent_handle = session_handle (as) };
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->last_opened_stream_id = last_stream_id;
  hc->hc_parent_req_index = req_index;
  hc->req_num = 1;
  req->stream_id = 0;
  req->stream_state = HTTP2_STREAM_STATE_IDLE;
  req->req_flags = HTTP_REQ_F_IS_PARENT;
  req->req_state = HTTP_REQ_STATE_WAIT_APP_METHOD;
  as->session_state = SESSION_STATE_ACCEPTING;
  ts->rx_fifo = fifo;
  /* Record the disconnect request without dispatching a transport close. */
  ts->flags &= ~SESSION_F_APP_CLOSED;
  ts->session_state = SESSION_STATE_CLOSED;
  APP_TEST (vft->connect_stream (session_endpoint_to_transport_cfg (&sep), 0, &rejected_index) ==
	      SESSION_E_REFUSED,
	    "exhaustion refuses new streams from an idle parent");
  http_app->cb_fns.builtin_app_rx_callback (ts);
  APP_TEST (hc->state == HTTP_CONN_STATE_CLOSED && (ts->flags & SESSION_F_APP_CLOSED) &&
	      as->session_state == SESSION_STATE_TRANSPORT_CLOSING,
	    "retiring a drained connection notifies its idle parent");

  ts->session_state = SESSION_STATE_READY;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->last_opened_stream_id = 0;
  hc->peer_settings.max_concurrent_streams = ARRAY_LEN (children) + 1;
  hc->peer_settings.initial_window_size = 65535;
  as->session_state = SESSION_STATE_ACCEPTING;
  for (; n_children < ARRAY_LEN (children); n_children++)
    APP_TEST (vft->connect_stream (session_endpoint_to_transport_cfg (&sep), 0,
				   &children[n_children].as_u32) == SESSION_E_NONE,
	      "client can open an idle HTTP/2 stream session");

  hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  hc->new_tx_streams = headers_head;
  hc->old_tx_streams = data_head;
  http_ctx_t *idle = pool_elt_at_index (wrk->ctx_pool, children[0].req_index);
  http_ctx_t *used = pool_elt_at_index (wrk->ctx_pool, children[1].req_index);
  u32 used_key = clib_host_to_net_u32 (0x80000000u | children[1].req_index);
  APP_TEST (!idle->stream_id && !used->stream_id && hash_elts (hc->req_by_stream_id) == 2,
	    "idle client streams are tracked before wire IDs are assigned");

  u32 ts_index = ts->session_index;
  parent_session = session_alloc (vm->thread_index);
  u32 parent_index = parent_session->session_index;
  idle_session = session_alloc (vm->thread_index);
  as = session_get (as_index, vm->thread_index);
  ts = session_get (ts_index, vm->thread_index);
  parent_session = session_get (parent_index, vm->thread_index);
  /* Use ACCEPTING so the test can observe session teardown without app events. */
  idle_session->session_state = as->session_state = SESSION_STATE_ACCEPTING;
  idle_session->app_wrk_index = APP_INVALID_INDEX;
  idle_session->session_type = as->session_type;
  idle_session->connection_index = children[0].as_u32;
  idle->c_s_index = idle_session->session_index;
  as->connection_index = children[1].as_u32;
  used->c_s_index = as->session_index;
  hc->peer_settings.max_frame_size = 16384;
  hc->settings.max_frame_size = 16384;
  hc->settings.max_header_list_size = 1024;
  hc->peer_window = 65535;
  hc->last_opened_stream_id = last_stream_id - 2;
  transport_send_params_t first_tx = { .max_burst_size = 1 };
  http_msg_t request = {
    .type = HTTP_MSG_REQUEST,
    .method_type = HTTP_REQ_POST,
    .data = { .type = HTTP_MSG_DATA_PTR,
	      .flags = HTTP_MSG_DATA_F_EXPECT_CONTINUE,
	      .target_path_len = 1,
	      .body_offset = 1,
	      .body_len = 1,
	      .len = 2 },
  };
  const u8 target[] = "/", request_body[] = "x";
  uword request_data[] = { pointer_to_uword (target), pointer_to_uword (request_body) };
  u32 request_len = sizeof (request) + sizeof (request_data);
  APP_TEST (svm_fifo_enqueue (fifo, sizeof (request), (u8 *) &request) == sizeof (request) &&
	      svm_fifo_enqueue (fifo, sizeof (request_data), (u8 *) request_data) ==
		sizeof (request_data),
	    "submit the second opened stream first with a held body pointer");
  vft->custom_tx (as, &first_tx);
  APP_TEST (!idle->stream_id && used->stream_id == clib_host_to_net_u32 (last_stream_id) &&
	      hash_elts (hc->req_by_stream_id) == 2 && !hash_get (hc->req_by_stream_id, used_key) &&
	      hash_get (hc->req_by_stream_id, used->stream_id),
	    "first submitted request takes the last wire ID");
  transport_send_params_t flush = { .max_burst_size = 1, .flags = TRANSPORT_SND_F_FLUSH };
  vft->custom_tx (as, &flush);
  APP_TEST ((flush.flags & TRANSPORT_SND_F_DESCHED) && used->dispatch_headers_cb &&
	      svm_fifo_max_dequeue (fifo) == request_len,
	    "single FLUSH arrives after TX but before the scheduler reads metadata");

  parent_session->session_state = SESSION_STATE_ACCEPTING;
  parent_session->session_type = as->session_type;
  parent_session->app_wrk_index = APP_INVALID_INDEX;
  parent_session->connection_index = handle.as_u32;
  parent_session->tx_fifo = refused_fifo;
  parent_session->rx_fifo = rx_fifo;
  req = pool_elt_at_index (wrk->ctx_pool, req_index);
  req->c_s_index = parent_index;
  req->c_flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
  req->req_flags = HTTP_REQ_F_IS_PARENT;
  req->req_state = HTTP_REQ_STATE_WAIT_APP_METHOD;
  req->stream_state = HTTP2_STREAM_STATE_IDLE;
  req->stream_id = clib_host_to_net_u32 (1);
  hc->hc_parent_req_index = req_index;
  hash_set (hc->req_by_stream_id, req->stream_id, req_index);

  transport_send_params_t refused_tx = { .max_burst_size = 1 };
  APP_TEST (svm_fifo_enqueue (refused_fifo, sizeof (msg), (u8 *) &msg) == sizeof (msg),
	    "submit a new request on the parent after assigning the last ID");
  vft->custom_tx (parent_session, &refused_tx);
  APP_TEST (pool_is_free_index (wrk->ctx_pool, req_index),
	    "exhaustion releases the parent request context");
  req_index = ~0;
  APP_TEST (parent_session->session_state == SESSION_STATE_TRANSPORT_DELETED &&
	      !svm_fifo_max_dequeue (refused_fifo) &&
	      hc->hc_parent_req_index == SESSION_INVALID_INDEX,
	    "exhaustion rejects the parent request and discards its queued bytes");
  u8 response[sizeof (body)];
  APP_TEST (svm_fifo_dequeue (rx_fifo, sizeof (response), response) == sizeof (response) &&
	      !memcmp (response, body, sizeof (body)),
	    "exhaustion preserves the previous response in the parent RX FIFO");
  sep.parent_handle = session_handle (parent_session);
  APP_TEST (vft->connect_stream (session_endpoint_to_transport_cfg (&sep), 0, &rejected_index) ==
	      SESSION_E_REFUSED,
	    "a queued stream open against the retired parent is refused");
  APP_TEST (hc->state == HTTP_CONN_STATE_ESTABLISHED &&
	      hc->last_opened_stream_id == last_stream_id &&
	      clib_llist_elt_is_linked (hc, sched_list) &&
	      clib_llist_elt_is_linked (used, stream_sched_list) &&
	      svm_fifo_max_dequeue (fifo) == request_len && hash_elts (hc->req_by_stream_id) == 2 &&
	      hash_get (hc->req_by_stream_id, used->stream_id) &&
	      clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list,
				   clib_llist_elt (wrk->ctrl_msg_pool, ctrl_head_index)),
	    "exhaustion preserves the last queued stream without queuing control frames");

  ts->rx_fifo = refused_fifo;
  u8 settings[] = { 0, 0, 6, HTTP2_FRAME_TYPE_SETTINGS,		 0, 0, 0,
		    0, 0, 0, HTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 0, 0, 0,
		    0 };
  APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (settings), settings) == sizeof (settings),
	    "peer reduces stream credit to zero before the final request opens");
  http_app->cb_fns.builtin_app_rx_callback (ts);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
	      sizeof (wire_header),
	    "SETTINGS ACK reaches the transport");
  read_frame_header (wire_header, &fh);
  APP_TEST (
    fh.type == HTTP2_FRAME_TYPE_SETTINGS && fh.flags == HTTP2_FRAME_FLAG_ACK && !fh.length &&
      svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) == sizeof (wire_header),
    "the final request HEADERS follow the SETTINGS ACK");
  read_frame_header (wire_header, &fh);
  APP_TEST (
    fh.type == HTTP2_FRAME_TYPE_HEADERS && fh.stream_id == used->stream_id &&
      fh.flags == HTTP2_FRAME_FLAG_END_HEADERS &&
      svm_fifo_max_dequeue (wire_tx_fifo) == fh.length &&
      hc->state == HTTP_CONN_STATE_ESTABLISHED && !used->peer_stream_window &&
      (used->req_flags & HTTP_REQ_F_NEED_WINDOW_UPDATE) &&
      !(used->req_flags & (HTTP_REQ_F_TX_PTR_WAIT_CONTINUE | HTTP_REQ_F_TX_FLUSH_PENDING)) &&
      svm_fifo_max_dequeue (fifo) == sizeof (uword),
    "metadata honors the early FLUSH and DATA waits for credit");
  svm_fifo_dequeue_drop_all (wire_tx_fifo);
  u8 window_update[] = { 0, 0, 4, HTTP2_FRAME_TYPE_WINDOW_UPDATE, 0, 0x7f, 0xff, 0xff, 0xff, 0,
			 0, 0, 1 };
  APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (window_update), window_update) ==
	      sizeof (window_update),
	    "peer grants the final stream credit for its request body");
  http_app->cb_fns.builtin_app_rx_callback (ts);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
	      sizeof (wire_header),
	    "DATA reaches the transport after WINDOW_UPDATE");
  read_frame_header (wire_header, &fh);
  u8 payload;
  APP_TEST (fh.type == HTTP2_FRAME_TYPE_DATA && fh.stream_id == used->stream_id &&
	      fh.flags == HTTP2_FRAME_FLAG_END_STREAM && fh.length == 1 &&
	      svm_fifo_dequeue (wire_tx_fifo, 1, &payload) == 1 && payload == 'x' &&
	      used->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED &&
	      used->req_state == HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY,
	    "the final request body ends the local side of the stream");

  /* Keep TX writable and record disconnect requests without dispatching close events. */
  ts->session_state = SESSION_STATE_CLOSING;
  enum
  {
    END_IN_HEADERS,
    END_AFTER_PADDING,
    END_IN_DATA,
    END_IN_TRAILERS,
  };
  enum
  {
    TX_ALREADY_COMPLETE,
    TX_INLINE_PENDING,
    TX_POINTER_PENDING,
  };
  for (u32 tx = TX_ALREADY_COMPLETE; tx <= TX_POINTER_PENDING; tx++)
    for (u32 end = END_IN_HEADERS; end <= END_IN_TRAILERS; end++)
      {
	bool ends_in_headers = end == END_IN_HEADERS;
	bool has_body = end >= END_IN_DATA;
	ts->flags &= ~SESSION_F_APP_CLOSED;
	as->session_state = idle_session->session_state = SESSION_STATE_ACCEPTING;
	hc->state = HTTP_CONN_STATE_ESTABLISHED;
	hc->our_window = 32;
	used->method = HTTP_REQ_GET;
	used->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
	used->req_state = HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY;
	used->req_flags = 0;
	used->our_stream_window = 32;
	if (tx != TX_ALREADY_COMPLETE)
	  {
	    used->method = HTTP_REQ_POST;
	    used->stream_state = HTTP2_STREAM_STATE_OPEN;
	    used->req_flags = HTTP_REQ_F_TX_EXPECT_CONTINUE | HTTP_REQ_F_TX_BODY_STARTED;
	    used->peer_stream_window = 0;
	    hc->peer_window = sizeof (body);
	    http_msg_t upload = { .data = { .type = tx == TX_INLINE_PENDING ? HTTP_MSG_DATA_INLINE :
									      HTTP_MSG_DATA_PTR,
					    .body_len = sizeof (body) } };
	    u32 queued = tx == TX_INLINE_PENDING ? sizeof (body) : sizeof (body_ptr);
	    const u8 *data = tx == TX_INLINE_PENDING ? body : (u8 *) &body_ptr;
	    APP_TEST (svm_fifo_enqueue (fifo, queued, data) == queued,
		      "a started fixed-length upload still has pending body bytes");
	    init_tx_buffer (used, &upload);
	  }

	u8 reply_headers[] = { 0,
			       0,
			       0,
			       HTTP2_FRAME_TYPE_HEADERS,
			       ends_in_headers ? HTTP2_FRAME_FLAG_END_STREAM : 0,
			       0x7f,
			       0xff,
			       0xff,
			       0xff };
	APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (reply_headers), reply_headers) ==
		    sizeof (reply_headers),
		  "receive the last stream's initial HEADERS fragment");
	http_app->cb_fns.builtin_app_rx_callback (ts);
	APP_TEST (hc->state == HTTP_CONN_STATE_ESTABLISHED && !(ts->flags & SESSION_F_APP_CLOSED) &&
		    !svm_fifo_max_dequeue (rx_fifo),
		  "retirement waits for the rest of the final response header block");
	u8 reply_continuation[] = {
	  0,
	  0,
	  ends_in_headers ? 1 : 5,
	  HTTP2_FRAME_TYPE_CONTINUATION,
	  HTTP2_FRAME_FLAG_END_HEADERS,
	  0x7f,
	  0xff,
	  0xff,
	  0xff,
	  0x88 /* :status 200 */,
	  0x0f,
	  0x0d,
	  1,
	  has_body ? '1' : '0',
	};
	u32 frame_len = HTTP2_FRAME_HEADER_SIZE + reply_continuation[2];
	APP_TEST (svm_fifo_enqueue (ts->rx_fifo, frame_len, reply_continuation) == frame_len,
		  "receive the last stream's CONTINUATION in a separate RX callback");
	http_app->cb_fns.builtin_app_rx_callback (ts);
	http_msg_t reply;
	APP_TEST (svm_fifo_dequeue (rx_fifo, sizeof (reply), (u8 *) &reply) == sizeof (reply) &&
		    reply.type == HTTP_MSG_REPLY && reply.code == HTTP_STATUS_OK &&
		    reply.data.body_len == has_body,
		  "the last stream's response reaches the application");
	svm_fifo_dequeue_drop_all (rx_fifo);

	if (end == END_AFTER_PADDING)
	  {
	    u8 padded_data[] = {
	      0, 0, 2, HTTP2_FRAME_TYPE_DATA, HTTP2_FRAME_FLAG_PADED, 0x7f, 0xff, 0xff, 0xff, 1, 0
	    };
	    APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (padded_data), padded_data) ==
			sizeof (padded_data),
		      "receive padding-only DATA after a Content-Length: 0 response");
	    http_app->cb_fns.builtin_app_rx_callback (ts);
	    if (tx == TX_ALREADY_COMPLETE)
	      {
		APP_TEST (svm_fifo_enqueue (fifo, sizeof (request), (u8 *) &request) ==
			    sizeof (request),
			  "queue a follow-up request before END_STREAM");
		transport_send_params_t follow_up = { .max_burst_size = 1,
						      .flags = TRANSPORT_SND_F_FLUSH };
		vft->custom_tx (as, &follow_up);
		APP_TEST ((follow_up.flags & TRANSPORT_SND_F_DESCHED) &&
			    (used->req_flags & HTTP_REQ_F_TX_FLUSH_PENDING) &&
			    used->req_state == HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA &&
			    used->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED &&
			    svm_fifo_max_dequeue (fifo) == sizeof (request),
			  "follow-up FLUSH waits for the zero-length response stream to end");
		http_io_as_drain_all (used);
		APP_TEST (!(used->req_flags & HTTP_REQ_F_TX_FLUSH_PENDING),
			  "discarding the queued request clears its FLUSH");
	      }
	  }
	if (!ends_in_headers)
	  {
	    if (has_body)
	      {
		u8 body_frame[] = {
		  0, 0, 1, HTTP2_FRAME_TYPE_DATA, 0, 0x7f, 0xff, 0xff, 0xff, 'x'
		};
		APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (body_frame), body_frame) ==
			    sizeof (body_frame),
			  "receive the advertised body before END_STREAM");
		http_app->cb_fns.builtin_app_rx_callback (ts);
		APP_TEST (svm_fifo_dequeue (rx_fifo, 1, &payload) == 1 && payload == 'x',
			  "deliver the full body before END_STREAM");
	      }
	    APP_TEST (hc->state == HTTP_CONN_STATE_ESTABLISHED &&
			!(ts->flags & SESSION_F_APP_CLOSED),
		      "body delivery does not retire the wire stream");

	    bool trailers = end == END_IN_TRAILERS;
	    u8 end_frame[] = {
	      0,
	      0,
	      trailers ? 5 : 0,
	      trailers ? HTTP2_FRAME_TYPE_HEADERS : HTTP2_FRAME_TYPE_DATA,
	      HTTP2_FRAME_FLAG_END_STREAM | (trailers ? HTTP2_FRAME_FLAG_END_HEADERS : 0),
	      0x7f,
	      0xff,
	      0xff,
	      0xff,
	      0,
	      1,
	      'x',
	      1,
	      'y' /* x: y */
	    };
	    frame_len = HTTP2_FRAME_HEADER_SIZE + end_frame[2];
	    APP_TEST (svm_fifo_enqueue (ts->rx_fifo, frame_len, end_frame) == frame_len,
		      "receive the last stream's END_STREAM in a separate RX callback");
	    http_app->cb_fns.builtin_app_rx_callback (ts);
	  }
	if (tx != TX_ALREADY_COMPLETE)
	  {
	    APP_TEST (hc->state == HTTP_CONN_STATE_ESTABLISHED && used->tx_buf.vft &&
			used->stream_state == HTTP2_STREAM_STATE_HALF_CLOSED &&
			(used->req_flags & HTTP_REQ_F_RX_EOF) &&
			!(used->req_flags & HTTP_REQ_F_TX_CANCELLED),
		      "response EOF preserves the fixed upload and keeps its connection active");
	    transport_send_params_t resume = { .max_burst_size = 1 };
	    vft->custom_tx (as, &resume);
	    used->peer_stream_window = sizeof (body);
	    run_scheduler (vlib_time_now (vm), vm->thread_index);
	    APP_TEST (svm_fifo_dequeue (wire_tx_fifo, sizeof (wire_header), wire_header) ==
			sizeof (wire_header),
		      "pending fixed upload resumes after response EOF");
	    read_frame_header (wire_header, &fh);
	    u8 sent[sizeof (body)];
	    APP_TEST (fh.type == HTTP2_FRAME_TYPE_DATA && fh.stream_id == used->stream_id &&
			fh.flags == HTTP2_FRAME_FLAG_END_STREAM && fh.length == sizeof (body) &&
			svm_fifo_dequeue (wire_tx_fifo, sizeof (sent), sent) == sizeof (sent) &&
			!memcmp (sent, body, sizeof (body)) && !used->tx_buf.vft &&
			!svm_fifo_max_dequeue (fifo) && !svm_fifo_max_dequeue (wire_tx_fifo),
		      "request TX completes independently after all response bytes are received");
	  }
	APP_TEST (hc->state == HTTP_CONN_STATE_CLOSED && (ts->flags & SESSION_F_APP_CLOSED) &&
		    !clib_llist_elt_is_linked (hc, sched_list),
		  "the exhausted transport closes after its last wire stream finishes");
      }
  /* Deliver an app read notification queued before the final END_STREAM. */
  transport_app_rx_evt (TRANSPORT_PROTO_HTTP, as->connection_index, as->thread_index);
  APP_TEST (!clib_llist_elt_is_linked (hc, sched_list) &&
	      clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list,
				   clib_llist_elt (wrk->ctrl_msg_pool, ctrl_head_index)),
	    "late app RX notification leaves the exhausted connection retired");

  /* A peer FIN can arrive during the drain after an error GOAWAY. */
  hc->is_draining = 1;
  ts->flags &= ~SESSION_F_APP_CLOSED;
  u8 oversized_frame[] = { 0, 0x40, 1, HTTP2_FRAME_TYPE_DATA, 0, 0x7f, 0xff, 0xff, 0xff };
  APP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (oversized_frame), oversized_frame) ==
	      sizeof (oversized_frame),
	    "leave an oversized frame buffered during drain");
  for (u8 streaming = 0; streaming < 2; streaming++)
    {
      as->session_state = SESSION_STATE_ACCEPTING;
      used->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
      used->req_flags = streaming ? HTTP_REQ_F_RX_STREAMING : 0;
      used->c_flags &= ~TRANSPORT_CONNECTION_F_ERROR;
      http_app->cb_fns.session_disconnect_callback (ts);
      APP_TEST (streaming ? (as->session_state == SESSION_STATE_TRANSPORT_CLOSED &&
			     (used->c_flags & TRANSPORT_CONNECTION_F_ERROR)) :
			    as->session_state == SESSION_STATE_TRANSPORT_CLOSING,
		"peer FIN during drain notifies the active child stream");
    }
  http_app->cb_fns.session_disconnect_callback (ts);
  APP_TEST (hc->is_draining && !(ts->flags & SESSION_F_APP_CLOSED) &&
	      svm_fifo_max_dequeue (ts->rx_fifo) == sizeof (oversized_frame) &&
	      svm_fifo_is_empty (wire_tx_fifo),
	    "transport close leaves buffered input untouched and preserves the drain");
  wrk->h2_n_sessions++;
  http_app->cb_fns.session_cleanup_callback (ts, SESSION_CLEANUP_SESSION);
  hc_index = ctrl_head_index = ~0;
  headers_head = data_head = CLIB_LLIST_INVALID_INDEX;
  APP_TEST (pool_is_free_index (wrk->ctx_pool, children[0].req_index) &&
	      pool_is_free_index (wrk->ctx_pool, children[1].req_index) &&
	      idle_session->session_state == SESSION_STATE_TRANSPORT_DELETED &&
	      as->session_state == SESSION_STATE_TRANSPORT_DELETED,
	    "connection cleanup retires both the idle and wire stream sessions");
  result = 0;

done:
  vec_free (wire_response_headers);
  if (req_index != ~0)
    http_buffer_free (&pool_elt_at_index (wrk->ctx_pool, req_index)->tx_buf);
  if (ctrl_head_index != ~0)
    {
      ctrl_head = clib_llist_elt (wrk->ctrl_msg_pool, ctrl_head_index);
      while (!clib_llist_is_empty (wrk->ctrl_msg_pool, sched_list, ctrl_head))
	{
	  ctrl_msg = clib_llist_next (wrk->ctrl_msg_pool, sched_list, ctrl_head);
	  clib_llist_remove (wrk->ctrl_msg_pool, sched_list, ctrl_msg);
	  clib_llist_put (wrk->ctrl_msg_pool, ctrl_msg);
	}
      clib_llist_put (wrk->ctrl_msg_pool, ctrl_head);
    }
  if (hc_index != ~0)
    {
      hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
      if (clib_llist_elt_is_linked (hc, sched_list))
	clib_llist_remove (wrk->ctx_pool, sched_list, hc);
      hash_free (hc->req_by_stream_id);
      vec_free (hc->host);
      vec_free (hc->unparsed_headers);
      vec_free (hc->unsent_headers);
    }
  if (req_index != ~0)
    pool_put_index (wrk->ctx_pool, req_index);
  while (n_children)
    {
      u32 child_index = children[--n_children].req_index;
      if (!pool_is_free_index (wrk->ctx_pool, child_index))
	{
	  http_ctx_t *child = pool_elt_at_index (wrk->ctx_pool, child_index);
	  http_buffer_free (&child->tx_buf);
	  vec_free (child->target);
	  vec_free (child->headers);
	  pool_put_index (wrk->ctx_pool, child_index);
	}
    }
  if (headers_head != CLIB_LLIST_INVALID_INDEX)
    pool_put_index (wrk->ctx_pool, headers_head);
  if (data_head != CLIB_LLIST_INVALID_INDEX)
    pool_put_index (wrk->ctx_pool, data_head);
  if (transport_index != ~0)
    pool_put_index (wrk->ctx_pool, transport_index);
  if (hc_index != ~0)
    pool_put_index (wrk->ctx_pool, hc_index);
  if (wrk)
    wrk->stats = saved_stats;
  if (as)
    session_free (as);
  if (idle_session)
    session_free (idle_session);
  if (parent_session)
    session_free (parent_session);
  if (ts)
    {
      session_worker_t *swrk = session_main_get_worker (vm->thread_index);
      session_evt_elt_t *head = clib_llist_elt (swrk->event_elts, swrk->ctrl_head), *event;
      clib_llist_foreach_safe (swrk->event_elts, evt_list, head, event, ({
				 if (event->evt.event_type == SESSION_CTRL_EVT_HALF_CLOSE &&
				     event->evt.session_handle == session_handle (ts))
				   {
				     clib_llist_remove (swrk->event_elts, evt_list, event);
				     clib_llist_put (swrk->event_elts, event);
				   }
			       }));
      session_free (ts);
    }
  if (fifo)
    fifo_segment_free_fifo (fs, fifo);
  if (rx_fifo)
    fifo_segment_free_fifo (fs, rx_fifo);
  if (refused_fifo)
    fifo_segment_free_fifo (fs, refused_fifo);
  if (wire_tx_fifo)
    fifo_segment_free_fifo (fs, wire_tx_fifo);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  return result;
#undef APP_TEST
}

static int
http_test_h2_close_with_settings (vlib_main_t *vm, http_main_t *hm, application_t *app,
				  session_t *ts)
{
  /* SETTINGS_MAX_CONCURRENT_STREAMS = 1 */
  const u8 settings[] = {
    0, 0, 6, HTTP2_FRAME_TYPE_SETTINGS, 0, 0, 0, 0, 0, 0, HTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 0,
    0, 0, 1
  };
  http_worker_t *wrk = &hm->wrk[ts->thread_index];
  http_worker_t *ho_wrk = &hm->wrk[transport_cl_thread ()];
  http_wrk_stats_t saved_stats = wrk->stats;
  http_ctx_t *ho, *hc;
  session_worker_t *swrk = session_main_get_worker (ts->thread_index);
  tcp_connection_t *tc = tcp_connection_alloc (ts->thread_index);
  int result = 1;

  /* Use the production connect callback to initialize a client whose app detached. */
  pool_get_aligned_zero (ho_wrk->ctx_pool, ho, CLIB_CACHE_LINE_BYTES);
  u32 ho_index = ho - ho_wrk->ctx_pool;
  ho->version = HTTP_VERSION_2;
  ho->state = HTTP_CONN_STATE_CONNECTING;
  ho->flags = HTTP_CONN_F_NO_APP_SESSION;
  ho->hc_pa_wrk_index = APP_INVALID_INDEX;
  ho->hc_app_rx_fifo_size = 4096;
  ho->hc_timeout = HTTP_CONN_TIMEOUT;
  ts->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_TCP, 1);
  ts->connection_index = tc->c_c_index;
  tc->c_s_index = ts->session_index;
  tc->c_proto = TRANSPORT_PROTO_TCP;
  tc->c_is_ip4 = 1;
  ts->app_wrk_index = application_get_default_worker (app)->wrk_index;
  ts->flags = SESSION_F_APP_CLOSED;
  ts->opaque = ~0;

  int rv = app->cb_fns.session_connected_callback (hm->app_index, ho_index, ts, 0);
  if (!HTTP_TEST_I (!rv, "HTTP/2 client setup is waiting for peer SETTINGS"))
    goto done;
  http_conn_handle_t handle = { .as_u32 = ts->opaque };
  hc = pool_elt_at_index (wrk->ctx_pool, handle.conn_index);
  if (!HTTP_TEST_I ((hc->flags & HTTP_CONN_F_EXPECT_SERVER_SETTINGS) &&
		      svm_fifo_enqueue (ts->rx_fifo, sizeof (settings), settings) ==
			sizeof (settings),
		    "complete peer SETTINGS is buffered before the close callback"))
    goto done;

  /* Take the disconnect path with no intervening transport RX notification. */
  ts->session_state = SESSION_STATE_TRANSPORT_CLOSING;
  app->cb_fns.session_disconnect_callback (ts);
  hc = pool_elt_at_index (wrk->ctx_pool, handle.conn_index);
  result = !HTTP_TEST_I (
    svm_fifo_is_empty (ts->rx_fifo) && hc->peer_settings.max_concurrent_streams == 1 &&
      !(hc->flags & HTTP_CONN_F_EXPECT_SERVER_SETTINGS) &&
      wrk->stats.connections[HTTP_VERSION_2][HTTP_CONN_STAT_SETUP_FAILED_HTTP] ==
	saved_stats.connections[HTTP_VERSION_2][HTTP_CONN_STAT_SETUP_FAILED_HTTP],
    "peer FIN processes buffered SETTINGS before classifying HTTP/2 setup failure");

done:
  if (ts->opaque != ~0)
    app->cb_fns.session_cleanup_callback (ts, SESSION_CLEANUP_SESSION);
  /* A parsed SETTINGS can queue a half-close after discovering the missing app. */
  session_evt_elt_t *event, *head = clib_llist_elt (swrk->event_elts, swrk->ctrl_head);
  clib_llist_foreach_safe (swrk->event_elts, evt_list, head, event, ({
			     if (event->evt.event_type == SESSION_CTRL_EVT_HALF_CLOSE &&
				 event->evt.session_handle == session_handle (ts))
			       {
				 clib_llist_remove (swrk->event_elts, evt_list, event);
				 clib_llist_put (swrk->event_elts, event);
			       }
			   }));
  pool_put_index (ho_wrk->ctx_pool, ho_index);
  wrk->stats = saved_stats;
  tcp_connection_free (tc);
  return result;
}

static int
http_test_h2_response_after_fin (vlib_main_t *vm, http_worker_t *wrk, application_t *app,
				 session_update_time_fn run_scheduler, http_ctx_t *hc,
				 http_ctx_t *req, session_t *as, session_t *ts)
{
  static const u8 frame[] = { 0, 0, 1,	HTTP2_FRAME_TYPE_DATA, HTTP2_FRAME_FLAG_END_STREAM, 0, 0,
			      0, 1, 'x' };
  http_msg_t reply = { .type = HTTP_MSG_REPLY,
		       .code = HTTP_STATUS_OK,
		       .data = { .type = HTTP_MSG_DATA_INLINE, .body_len = 1 } };
  transport_send_params_t sp = { .max_burst_size = 1 };
  u64 *stats = wrk->stats.bodies[HTTP_VERSION_2][HTTP_BODY_RESPONSE_SENT];
  u8 received[sizeof (frame)];

  hc->flags = HTTP_CONN_F_IS_SERVER | HTTP_CONN_F_HAS_REQUEST;
  hc->peer_settings.max_frame_size = 16384;
  hc->peer_window = 65535;
  req->req_state = HTTP_REQ_STATE_WAIT_APP_REPLY;
  req->app_reply_next_state = HTTP_REQ_STATE_APP_IO_MORE_DATA;
  req->method = HTTP_REQ_GET;
  req->req_flags = HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_RX_EOF;
  HTTP_TEST (svm_fifo_enqueue (as->tx_fifo, sizeof (reply), (u8 *) &reply) == sizeof (reply) &&
	       svm_fifo_enqueue (as->tx_fifo, 1, frame + sizeof (frame) - 1) == 1,
	     "queue a response with a body");
  tp_vfts[TRANSPORT_PROTO_HTTP].custom_tx (as, &sp);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  HTTP_TEST ((req->req_flags & HTTP_REQ_F_TX_BODY_PENDING) && !svm_fifo_is_empty (ts->tx_fifo) &&
	       svm_fifo_max_dequeue (as->tx_fifo) == 1,
	     "send response headers while the body waits for stream credit");
  svm_fifo_dequeue_drop_all (ts->tx_fifo);
  HTTP_TEST (!http2_req_update_peer_window (wrk, hc, req, 1), "grant credit before peer FIN");
  ts->session_state = SESSION_STATE_TRANSPORT_CLOSING;
  app->cb_fns.session_disconnect_callback (ts);
  run_scheduler (vlib_time_now (vm), vm->thread_index);
  HTTP_TEST (svm_fifo_dequeue (ts->tx_fifo, sizeof (received), received) == sizeof (received) &&
	       !memcmp (received, frame, sizeof (frame)),
	     "send the response body with END_STREAM after peer FIN");
  HTTP_TEST (stats[HTTP_BODY_STAT_COMPLETED] == 1 && stats[HTTP_BODY_STAT_ABORTED] == 0,
	     "count the response body as completed after peer FIN");
  return 0;
}

static int
http_test_h2_transport_cleanup (vlib_main_t *vm)
{
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http2-transport-cleanup",
  };
  http_main_t *hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  session_update_time_fn run_scheduler =
    vlib_get_plugin_symbol ("http_plugin.so", "http2_update_time_callback");
  HTTP_TEST (session_main_is_enabled (), "enable the session layer before running this test");
  HTTP_TEST (hm && run_scheduler, "HTTP/2 cleanup test symbols resolved");

  int result = 1;
  fifo_segment_main_init (&fsm, 0);
  if (!HTTP_TEST_I (!fifo_segment_create (&fsm, &args), "cleanup test segment allocated"))
    goto free_segment_pool;
  fifo_segment_t *fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  svm_fifo_t *fifo =
    fifo_segment_alloc_fifo_w_slice (fs, 0, 2 * HTTP_FIFO_THRESH, FIFO_SEGMENT_TX_FIFO);
  svm_fifo_t *rx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
  svm_fifo_t *app_tx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  if (!HTTP_TEST_I (fifo && rx_fifo && app_tx_fifo, "cleanup test FIFOs allocated"))
    goto free_segment;
  svm_fifo_set_event (fifo);

  const transport_proto_vft_t *vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  application_t *app = application_get (hm->app_index);
  clib_thread_index_t thread_index = vm->thread_index;
  session_t *as = session_alloc (thread_index);
  u32 as_index = as->session_index;
  session_t *ts = session_alloc (thread_index);
  as = session_get (as_index, thread_index);
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1);
  as->app_wrk_index = APP_INVALID_INDEX;
  as->tx_fifo = app_tx_fifo;
  ts->tx_fifo = fifo;
  ts->rx_fifo = rx_fifo;

  vlib_worker_thread_barrier_sync (vm);
  http_worker_t *wrk = &hm->wrk[thread_index];
  http_worker_t saved_worker = *wrk;
  *wrk = (http_worker_t) { .timebase = saved_worker.timebase };
  wrk->sched_head = clib_llist_make_head (wrk->ctx_pool, sched_list);

  enum
  {
    QUEUED_FIN,
    SCHEDULER_AFTER_DELETE,
    LATE_APP_CLOSE,
    APP_CLOSE_AFTER_DELETE,
    LIVE_DRAIN,
    RESPONSE_AFTER_FIN,
  };
  result = 0;
  for (u32 test = QUEUED_FIN; test <= RESPONSE_AFTER_FIN; test++)
    {
      http_ctx_t *hc, *req;
      http_listener_metadata_t metadata = { .refcnt = 2 };
      clib_llist_index_t new_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
      clib_llist_index_t old_head = clib_llist_make_head (wrk->ctx_pool, stream_sched_list);
      pool_get_aligned_zero (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
      u32 hc_index = hc - wrk->ctx_pool;
      pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
      http_req_handle_t handle = { .version = HTTP_VERSION_2, .req_index = req - wrk->ctx_pool };
      hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
      hc->version = HTTP_VERSION_2;
      hc->state = HTTP_CONN_STATE_ESTABLISHED;
      hc->c_thread_index = thread_index;
      hc->hc_hc_index = hc_index;
      hc->hc_tc_session_handle = session_handle (ts);
      hc->hc_parent_req_index = SESSION_INVALID_INDEX;
      hc->timer_handle = HTTP_TIMER_HANDLE_INVALID;
      hc->new_tx_streams = new_head;
      hc->old_tx_streams = old_head;
      hc->sched_list.next = hc->sched_list.prev = CLIB_LLIST_INVALID_INDEX;
      hc->pending_ctrl_frames = clib_llist_make_head (wrk->ctrl_msg_pool, sched_list);
      hc->req_num = 1;
      wrk->h2_n_sessions++;

      ts->opaque =
	((http_conn_handle_t) { .version = HTTP_VERSION_2, .conn_index = hc_index }).as_u32;
      ts->session_state = SESSION_STATE_READY;
      as->connection_index = handle.as_u32;
      as->session_state = SESSION_STATE_ACCEPTING;
      req->c_s_index = as_index;
      req->c_thread_index = thread_index;
      req->c_flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
      req->hr_req_handle = handle.as_u32;
      req->hr_hc_index = hc_index;
      req->req_flags = HTTP_REQ_F_IS_TUNNEL | HTTP_REQ_F_PEER_CLOSED;
      req->stream_state = HTTP2_STREAM_STATE_HALF_CLOSED;
      req->stream_id = clib_host_to_net_u32 (1);
      req->stream_sched_list.next = req->stream_sched_list.prev = CLIB_LLIST_INVALID_INDEX;
      hash_set (hc->req_by_stream_id, req->stream_id, handle.req_index);

      if (test == LATE_APP_CLOSE || test == APP_CLOSE_AFTER_DELETE)
	{
	  ts->session_state = SESSION_STATE_TRANSPORT_CLOSING;
	  app->cb_fns.session_disconnect_callback (ts);
	  result |= !HTTP_TEST_I (hc->state == HTTP_CONN_STATE_TRANSPORT_CLOSED &&
				    as->session_state == SESSION_STATE_TRANSPORT_CLOSING,
				  "transport close notifies the active tunnel");
	}
      if (test == APP_CLOSE_AFTER_DELETE)
	ts->session_state = SESSION_STATE_TRANSPORT_DELETED;
      if (test == RESPONSE_AFTER_FIN)
	{
	  hc->hc_listener_metadata = &metadata;
	  result |= http_test_h2_response_after_fin (vm, wrk, app, run_scheduler, hc, req, as, ts);
	}
      else
	{
	  vft->close (handle.as_u32, thread_index);
	  result |= !HTTP_TEST_I (hc->req_num == 0, "app close retires the tunnel");
	  if (test == APP_CLOSE_AFTER_DELETE)
	    result |=
	      !HTTP_TEST_I (!clib_llist_elt_is_linked (hc, sched_list) &&
			      !hash_elts (wrk->h2_pending_end_streams),
			    "app close after transport deletion leaves no pending END_STREAM");
	  else
	    result |= !HTTP_TEST_I (clib_llist_elt_is_linked (hc, sched_list) &&
				      hash_elts (wrk->h2_pending_end_streams) == 1,
				    "app close queues END_STREAM while transport is live");
	}

      if (test == LIVE_DRAIN)
	{
	  hc->state = HTTP_CONN_STATE_CLOSED;
	  hc->is_draining = 1;
	  if (clib_llist_elt_is_linked (hc, sched_list))
	    clib_llist_remove (wrk->ctx_pool, sched_list, hc);
	  hc->flags |= HTTP_CONN_F_TS_DESCHED;
	  app->cb_fns.builtin_app_tx_callback (ts);
	}
      if (test == LATE_APP_CLOSE || test == LIVE_DRAIN)
	{
	  run_scheduler (vlib_time_now (vm), thread_index);
	  const u8 end_stream[] = { 0, 0, 0, HTTP2_FRAME_TYPE_DATA, HTTP2_FRAME_FLAG_END_STREAM, 0,
				    0, 0, 1 };
	  u8 frame[sizeof (end_stream)];
	  result |= !HTTP_TEST_I (
	    svm_fifo_dequeue (fifo, sizeof (frame), frame) == sizeof (frame) &&
	      !memcmp (frame, end_stream, sizeof (frame)) &&
	      !hash_elts (wrk->h2_pending_end_streams),
	    "%s sends END_STREAM to the transport FIFO",
	    test == LATE_APP_CLOSE ? "App close after peer FIN" : "TX retry during drain");
	}

      if (test == QUEUED_FIN)
	hc->state = HTTP_CONN_STATE_CLOSED;
      ts->session_state = SESSION_STATE_TRANSPORT_DELETED;
      if (test == SCHEDULER_AFTER_DELETE)
	{
	  run_scheduler (vlib_time_now (vm), thread_index);
	  result |=
	    !HTTP_TEST_I (svm_fifo_is_empty (fifo) && hash_elts (wrk->h2_pending_end_streams) == 1,
			  "scheduler leaves pending END_STREAM for transport cleanup");
	}
      app->cb_fns.session_cleanup_callback (ts, SESSION_CLEANUP_SESSION);
      result |=
	!HTTP_TEST_I (pool_is_free_index (wrk->ctx_pool, hc_index) &&
			clib_llist_is_empty (wrk->ctx_pool, sched_list,
					     clib_llist_elt (wrk->ctx_pool, wrk->sched_head)) &&
			!hash_elts (wrk->h2_pending_end_streams) && !pool_elts (wrk->ctrl_msg_pool),
		      "transport cleanup frees the connection and pending control work");
    }

  pool_free (wrk->ctx_pool);
  pool_free (wrk->ctrl_msg_pool);
  *wrk = saved_worker;
  if (wrk->h2_n_sessions)
    session_register_update_time_fn_w_thread (run_scheduler, 1, thread_index);
  result |= http_test_h2_close_with_settings (vm, hm, app, ts);
  vlib_worker_thread_barrier_release (vm);
  session_free (ts);
  session_free (as);
free_segment:
  if (fifo)
    fifo_segment_free_fifo (fs, fifo);
  if (rx_fifo)
    fifo_segment_free_fifo (fs, rx_fifo);
  if (app_tx_fifo)
    fifo_segment_free_fifo (fs, app_tx_fifo);
  fifo_segment_delete (&fsm, fs);
free_segment_pool:
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
}

typedef struct
{
  http_main_t *hm;
  http_ctx_t *retired_contexts;
  session_t *retired_sessions;
  transport_connection_t connection;
  u32 app_session_index, old_stream_index, new_session_index;
  u32 rx_cancellations;
  u32 rx_calls;
  u32 failed_connects;
  u64 peer_error_code;
  u64 local_error_code;
  u8 initializing;
  session_error_t connect_error;
} http_test_h3_lifecycle_t;

static http_test_h3_lifecycle_t *http_test_h3_lifecycle;

static int
http_test_h3_connect_stream (transport_endpoint_cfg_t *tep, session_t *s, u32 *conn_index)
{
  http_test_h3_lifecycle_t *test = http_test_h3_lifecycle;
  clib_thread_index_t ti = s->thread_index;
  http_worker_t *wrk = &test->hm->wrk[ti];
  session_worker_t *swrk = &session_main.wrk[ti];

  if (test->connect_error)
    {
      test->failed_connects++;
      return test->connect_error;
    }
  test->new_session_index = s->session_index;
  test->connection = (transport_connection_t) {
    .c_index = 0,
    .s_index = s->session_index,
    .thread_index = ti,
    .proto = TRANSPORT_PROTO_QUIC,
    .is_ip4 = 1,
  };
  /* The stream-opening caller has not attached the transport connection yet. */
  s->session_state = SESSION_STATE_CREATED;
  if (test->initializing)
    {
      *conn_index = 0;
      return 0;
    }
  test->retired_contexts = wrk->ctx_pool;
  wrk->ctx_pool = pool_dup_aligned (wrk->ctx_pool, CLIB_CACHE_LINE_BYTES);
  test->retired_sessions = swrk->sessions;
  swrk->sessions = pool_dup_aligned (swrk->sessions, CLIB_CACHE_LINE_BYTES);
  /* Make stale accesses fail deterministically while keeping retired storage
   * allocated until the callback returns. */
  test->retired_contexts[test->old_stream_index].hc_tc_session_handle = SESSION_INVALID_HANDLE;
  test->retired_contexts[test->old_stream_index].state = HTTP_CONN_STATE_TRANSPORT_CLOSED;
  test->retired_sessions[test->app_session_index].thread_index = (clib_thread_index_t) ~0;
  test->retired_sessions[test->app_session_index].flags |= SESSION_F_CUSTOM_TX;
  *conn_index = 0;
  return 0;
}

static transport_connection_t *
http_test_h3_get_connection (u32 index, clib_thread_index_t thread_index)
{
  return &http_test_h3_lifecycle->connection;
}

static int
http_test_h3_attribute (u32 index, clib_thread_index_t thread_index, u8 is_get,
			transport_endpt_attr_t *attr)
{
  if (attr->type == TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE)
    {
      if (is_get)
	attr->app_proto_err_code = http_test_h3_lifecycle->peer_error_code;
      else
	http_test_h3_lifecycle->local_error_code = attr->app_proto_err_code;
      return 0;
    }
  if (is_get || attr->type != TRANSPORT_ENDPT_ATTR_APP_PROTO_ERR_CODE_RX ||
      attr->app_proto_err_code_rx != HTTP3_ERROR_NO_ERROR)
    return -1;
  http_test_h3_lifecycle->rx_cancellations++;
  return 0;
}

static void
http_test_h3_app_closed (http_ctx_t *req, http_ctx_t *stream, u8 is_shutdown)
{
  stream->state = HTTP_CONN_STATE_CLOSED;
}

static u32
http_test_h3_count_rx (http_ctx_t *req, http_ctx_t *stream)
{
  http_test_h3_lifecycle->rx_calls++;
  return 0;
}

static int
http_test_h3_app_conn_reset (vlib_main_t *vm)
{
  http_main_t *hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  session_enable_disable_args_t session_args = { .is_en = 1 };
  clib_thread_index_t thread_index = vm->thread_index;
  http_test_h3_lifecycle_t test = {};
  http_ctx_t *hc, *req;
  session_t *as, *ts;
  session_evt_elt_t *head, *event;

  HTTP_TEST (hm != 0, "HTTP main resolved for HTTP/3 application reset");
  clib_error_t *error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }

  http_worker_t *wrk = &hm->wrk[thread_index];
  session_worker_t *swrk = &session_main.wrk[thread_index];
  http_wrk_stats_t saved_stats = wrk->stats;
  ts = session_alloc (thread_index);
  u32 ts_index = ts->session_index;
  as = session_alloc (thread_index);
  ts = session_get (ts_index, thread_index);
  ts->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  ts->session_state = SESSION_STATE_READY;
  ts->app_wrk_index = application_get_default_worker (application_get (hm->app_index))->wrk_index;
  ts->connection_index = 0;
  test.connection = (transport_connection_t) {
    .c_index = ts->connection_index,
    .s_index = ts_index,
    .thread_index = thread_index,
    .proto = TRANSPORT_PROTO_QUIC,
    .is_ip4 = 1,
  };
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1);
  as->session_state = SESSION_STATE_APP_CLOSED;
  as->app_wrk_index = APP_INVALID_INDEX;

  pool_get_aligned_zero (wrk->ctx_pool, hc, CLIB_CACHE_LINE_BYTES);
  u32 hc_index = hc - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
  hc = pool_elt_at_index (wrk->ctx_pool, hc_index);
  http_req_handle_t handle = { .version = HTTP_VERSION_3, .req_index = req - wrk->ctx_pool };
  hc->version = HTTP_VERSION_3;
  hc->state = HTTP_CONN_STATE_ESTABLISHED;
  hc->flags = HTTP_CONN_F_IS_SERVER;
  hc->hc_hc_index = hc_index;
  hc->hc_tc_session_handle = session_handle (ts);
  hc->hc_http_conn_index = hc_index;
  hc->hc_parent_req_index = handle.req_index;
  hc->c_thread_index = thread_index;
  as->connection_index = req->hr_req_handle = handle.as_u32;
  req->hr_hc_index = hc_index;
  req->c_s_index = as->session_index;
  req->c_thread_index = thread_index;
  req->c_proto = TRANSPORT_PROTO_HTTP;
  req->c_flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
  req->req_flags = HTTP_REQ_F_IS_PARENT;

  vlib_worker_thread_barrier_sync (vm);
  transport_proto_vft_t saved_quic = tp_vfts[TRANSPORT_PROTO_QUIC];
  tp_vfts[TRANSPORT_PROTO_QUIC].get_connection = http_test_h3_get_connection;
  tp_vfts[TRANSPORT_PROTO_QUIC].attribute = http_test_h3_attribute;
  http_test_h3_lifecycle = &test;
  clib_llist_index_t saved_head = swrk->ctrl_head;
  swrk->ctrl_head = clib_llist_make_head (swrk->event_elts, evt_list);
  tp_vfts[TRANSPORT_PROTO_HTTP].reset (handle.as_u32, thread_index);
  tp_vfts[TRANSPORT_PROTO_HTTP].reset (handle.as_u32, thread_index);

  u64 *connection_stats = wrk->stats.connections[HTTP_VERSION_3];
  u64 *stream_stats = wrk->stats.streams[HTTP_VERSION_3 - HTTP_VERSION_2];
  int result = !HTTP_TEST_I (
    hc->state == HTTP_CONN_STATE_CLOSED && as->session_state == SESSION_STATE_CLOSED &&
      test.local_error_code == HTTP3_ERROR_INTERNAL_ERROR &&
      connection_stats[HTTP_CONN_STAT_RESET_BY_APP] ==
	saved_stats.connections[HTTP_VERSION_3][HTTP_CONN_STAT_RESET_BY_APP] + 1 &&
      wrk->stats.h3_close[HTTP_STAT_SENT][HTTP3_STAT_INTERNAL_ERROR] ==
	saved_stats.h3_close[HTTP_STAT_SENT][HTTP3_STAT_INTERNAL_ERROR] + 1 &&
      stream_stats[HTTP_STREAM_STAT_STREAM_RESET_BY_APP] ==
	saved_stats.streams[HTTP_VERSION_3 - HTTP_VERSION_2][HTTP_STREAM_STAT_STREAM_RESET_BY_APP],
    "resetting an HTTP/3 server parent counts one connection reset and one close error");

  head = clib_llist_elt (swrk->event_elts, swrk->ctrl_head);
  clib_llist_foreach (swrk->event_elts, evt_list, head, event, ({
			clib_llist_remove (swrk->event_elts, evt_list, event);
			clib_llist_put (swrk->event_elts, event);
		      }));
  clib_llist_put (swrk->event_elts, head);
  swrk->ctrl_head = saved_head;
  http_test_h3_lifecycle = 0;
  tp_vfts[TRANSPORT_PROTO_QUIC] = saved_quic;
  wrk->stats = saved_stats;
  vlib_worker_thread_barrier_release (vm);
  pool_put (wrk->ctx_pool, req);
  pool_put (wrk->ctx_pool, hc);
  session_free (as);
  session_free (ts);
  return result;
}

static int
http_test_h3_goaway (vlib_main_t *vm)
{
  void (*send_goaway) (http_ctx_t *) =
    vlib_get_plugin_symbol ("http_plugin.so", "http3_send_goaway");
  http_main_t *hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  session_enable_disable_args_t session_args = { .is_en = 1 };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http3-goaway",
  };
  const u8 frame[] = { HTTP3_FRAME_TYPE_GOAWAY, 1, 0 };
  u8 filler[4096] = {}, received[sizeof (frame)];
  clib_thread_index_t thread_index = vm->thread_index;
  int result = 1;

  HTTP_TEST (send_goaway && hm, "HTTP/3 GOAWAY symbols resolved");
  clib_error_t *error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  fifo_segment_main_init (&fsm, 0);
  if (!HTTP_TEST_I (!fifo_segment_create (&fsm, &args), "GOAWAY FIFO segment allocated"))
    goto free_segment_pool;
  fifo_segment_t *fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  svm_fifo_t *fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, sizeof (filler), FIFO_SEGMENT_TX_FIFO);
  if (!HTTP_TEST_I (fifo != 0, "GOAWAY FIFO allocated"))
    goto free_segment;

  http_worker_t *wrk = &hm->wrk[thread_index];
  session_worker_t *swrk = &session_main.wrk[thread_index];
  session_t *ts = session_alloc (thread_index);
  ts->tx_fifo = fifo;
  http_ctx_t *ctrl_stream;
  pool_get_aligned_zero (wrk->ctx_pool, ctrl_stream, CLIB_CACHE_LINE_BYTES);
  ctrl_stream->hc_tc_session_handle = session_handle (ts);
  ctrl_stream->c_thread_index = thread_index;
  ctrl_stream->version = HTTP_VERSION_3;
  ctrl_stream->state = HTTP_CONN_STATE_ESTABLISHED;
  http_ctx_t hc = {
    .c_thread_index = thread_index,
    .our_ctrl_stream_index = ctrl_stream - wrk->ctx_pool,
  };
  u64 *sent = &wrk->stats.h3_goaway[HTTP_STAT_SENT];
  u64 before = *sent;
  u32 fill = svm_fifo_max_enqueue (fifo) - sizeof (frame) + 1;
  if (!HTTP_TEST_I (svm_fifo_enqueue (fifo, fill, filler) == fill, "GOAWAY FIFO nearly full"))
    goto done;
  send_goaway (&hc);
  if (!HTTP_TEST_I (svm_fifo_max_dequeue (fifo) == fill && *sent == before &&
		      !svm_fifo_has_event (fifo),
		    "GOAWAY skips a FIFO with room for only part of the frame"))
    goto done;
  svm_fifo_dequeue_drop_all (fifo);
  send_goaway (&hc);
  result = !HTTP_TEST_I (
    svm_fifo_dequeue (fifo, sizeof (received), received) == sizeof (received) &&
      !memcmp (frame, received, sizeof (frame)) && *sent == before + 1 &&
      http_test_take_session_event (swrk, SESSION_IO_EVT_TX_FLUSH, ts->session_index, 0) == 1,
    "GOAWAY queues a complete frame, counts it once, and schedules a flush");

done:
  http_test_take_session_event (swrk, SESSION_IO_EVT_TX_FLUSH, ts->session_index, 0);
  *sent = before;
  pool_put (wrk->ctx_pool, ctrl_stream);
  session_free (ts);
  fifo_segment_free_fifo (fs, fifo);
free_segment:
  fifo_segment_delete (&fsm, fs);
free_segment_pool:
  vec_free (args.new_segment_indices);
  pool_free (fsm.segments);
  return result;
}

typedef enum
{
  H3_CLEANUP_STREAM_AFTER_APP_CLOSE,
  H3_CLEANUP_STREAM_BEFORE_APP_CLOSE,
  H3_CLEANUP_CONNECTION_FIRST,
} http_test_h3_cleanup_order_t;

static int
http_test_h3_tunnel_shutdown (vlib_main_t *vm, application_t *app, http_ctx_t *req,
			      http_ctx_t *stream, session_t *as, session_t *ts, u8 queue_data)
{
  const transport_proto_vft_t *vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  session_worker_t *swrk = &session_main.wrk[vm->thread_index];
  const u8 frame[] = { HTTP3_FRAME_TYPE_DATA, 4, 'b', 'o', 'd', 'y' };
  const u8 payload[] = { 'r', 'e', 'p', 'l', 'y' };
  http_msg_t reply = { .type = HTTP_MSG_REPLY,
		       .code = HTTP_STATUS_OK,
		       .data.type = HTTP_MSG_DATA_INLINE };
  transport_send_params_t sp = { .max_burst_size = 1 };
  session_evt_elt_t *elt, *head;
  u32 tx_shutdowns = 0;
  u8 received[4];

  /* The initialized request RX handler shares DATA processing with the server. */
  stream->flags |= HTTP_CONN_F_IS_SERVER;
  req->req_state = HTTP_REQ_STATE_WAIT_APP_REPLY;
  req->req_flags = HTTP_REQ_F_IS_TUNNEL | HTTP_REQ_F_RX_HEADERS_RECEIVED;
  req->method = HTTP_REQ_CONNECT;
  req->upgrade_proto = HTTP_UPGRADE_PROTO_NA;
  HTTP_TEST (svm_fifo_enqueue (ts->rx_fifo, sizeof (frame), frame) == sizeof (frame),
	     "queue early HTTP/3 tunnel DATA");
  app->cb_fns.session_disconnect_callback (ts);
  HTTP_TEST (
    (req->req_flags & HTTP_REQ_F_PEER_CLOSED) && !(stream->flags & HTTP_CONN_F_TUNNEL_RX_CLOSED) &&
      svm_fifo_max_dequeue (ts->rx_fifo) == sizeof (frame) && svm_fifo_is_empty (as->rx_fifo),
    "early FIN leaves HTTP/3 tunnel DATA pending the reply");

  HTTP_TEST (svm_fifo_enqueue (as->tx_fifo, sizeof (reply), (u8 *) &reply) == sizeof (reply),
	     "queue the HTTP/3 CONNECT success reply");
  vft->custom_tx (as, &sp);
  u32 rx_events = http_test_take_session_event (swrk, SESSION_IO_EVT_RX, as->session_index, 0);
  u32 headers_len = svm_fifo_max_dequeue (ts->tx_fifo);
  HTTP_TEST (req->req_state == HTTP_REQ_STATE_TUNNEL && headers_len &&
	       svm_fifo_is_empty (as->rx_fifo) && rx_events == 1,
	     "CONNECT queues the response and defers reading early DATA");

  if (queue_data)
    HTTP_TEST (svm_fifo_enqueue (as->tx_fifo, sizeof (payload), payload) == sizeof (payload),
	       "queue HTTP/3 tunnel output before shutting down TX");
  vft->half_close (req->hr_req_handle, vm->thread_index, 0 /* is_rx */);
  head = clib_llist_elt (swrk->event_elts, swrk->ctrl_head);
  clib_llist_foreach_safe (swrk->event_elts, evt_list, head, elt, ({
			     if (elt->evt.event_type == SESSION_CTRL_EVT_HALF_CLOSE &&
				 elt->evt.session_handle == session_handle (ts))
			       {
				 tx_shutdowns += elt->evt.as_u64[1] == 0;
				 clib_llist_remove (swrk->event_elts, evt_list, elt);
				 clib_llist_put (swrk->event_elts, elt);
			       }
			   }));
  HTTP_TEST (stream->state != HTTP_CONN_STATE_CLOSED &&
	       !(stream->flags & HTTP_CONN_F_TUNNEL_RX_CLOSED) &&
	       (queue_data ? stream->state == HTTP_CONN_STATE_APP_CLOSED && !tx_shutdowns :
			     tx_shutdowns == 1),
	     "HTTP/3 shutdown preserves RX and waits for any queued tunnel output");

  vft->app_rx_evt (&req->connection);
  HTTP_TEST (svm_fifo_dequeue (as->rx_fifo, sizeof (received), received) == sizeof (received) &&
	       !memcmp (received, frame + 2, sizeof (received)) &&
	       svm_fifo_is_empty (ts->rx_fifo) && (stream->flags & HTTP_CONN_F_TUNNEL_RX_CLOSED),
	     "deferred RX delivers early DATA and records HTTP/3 tunnel EOF");
  if (queue_data)
    {
      HTTP_TEST (stream->state == HTTP_CONN_STATE_APP_CLOSED &&
		   svm_fifo_max_dequeue (as->tx_fifo) == sizeof (payload) &&
		   as->session_state == SESSION_STATE_READY,
		 "peer FIN leaves queued app TX available to drain");

      /* Leave room for only part of the response DATA on the first TX pass. */
      u32 fifo_size = svm_fifo_size (ts->tx_fifo);
      svm_fifo_set_size (ts->tx_fifo, headers_len + HTTP3_FRAME_HEADER_MAX_LEN + 2);
      sp = (transport_send_params_t) { .max_burst_size = 1 };
      vft->custom_tx (as, &sp);
      svm_fifo_set_size (ts->tx_fifo, fifo_size);
      HTTP_TEST (stream->state == HTTP_CONN_STATE_APP_CLOSED &&
		   svm_fifo_max_dequeue (as->tx_fifo) == sizeof (payload) - 2,
		 "partial TX keeps the HTTP/3 tunnel open");

      sp = (transport_send_params_t) { .max_burst_size = 1 };
      vft->custom_tx (as, &sp);
      const u8 expected[] = {
	HTTP3_FRAME_TYPE_DATA, 2, 'r', 'e', HTTP3_FRAME_TYPE_DATA, 3, 'p', 'l', 'y'
      };
      u8 sent[sizeof (expected)];
      HTTP_TEST (svm_fifo_is_empty (as->tx_fifo) &&
		   svm_fifo_max_dequeue (ts->tx_fifo) == headers_len + sizeof (expected) &&
		   svm_fifo_peek (ts->tx_fifo, headers_len, sizeof (sent), sent) == sizeof (sent) &&
		   !memcmp (sent, expected, sizeof (sent)),
		 "write the full queued HTTP/3 response DATA to QUIC before closure");
    }
  HTTP_TEST (stream->state == HTTP_CONN_STATE_CLOSED &&
	       as->session_state == SESSION_STATE_TRANSPORT_CLOSED,
	     "close the HTTP/3 tunnel after both directions drain");
  return 0;
}

static int
http_test_h3_stream_closed (vlib_main_t *vm, http_test_h3_lifecycle_t *test, http_ctx_t *req,
			    http_ctx_t *stream, session_t *as, session_t *ts,
			    http_test_h3_cleanup_order_t cleanup_order)
{
  static const struct
  {
    const char *name;
    http_req_state_t state;
    u64 error_code;
    u8 ignored;
    u8 after_fin;
    u8 tx_pending;
    http_req_flags_t flags;
  } tests[] = {
    { "idle NO_ERROR", HTTP_REQ_STATE_WAIT_APP_METHOD, HTTP3_ERROR_NO_ERROR, 1 },
    { "idle REQUEST_REJECTED", HTTP_REQ_STATE_WAIT_APP_METHOD, HTTP3_ERROR_REQUEST_REJECTED, 1 },
    { "idle INTERNAL_ERROR", HTTP_REQ_STATE_WAIT_APP_METHOD, HTTP3_ERROR_INTERNAL_ERROR },
    { "active NO_ERROR", HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY, HTTP3_ERROR_NO_ERROR },
    { "active REQUEST_REJECTED", HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY,
      HTTP3_ERROR_REQUEST_REJECTED },
    { "active cancellation after FIN", HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA,
      HTTP3_ERROR_NO_ERROR, 0, 1 },
    { "idle NO_ERROR after upload", HTTP_REQ_STATE_WAIT_APP_METHOD, HTTP3_ERROR_NO_ERROR, 1, 0, 0,
      HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_EOF },
    { "idle REQUEST_REJECTED after upload", HTTP_REQ_STATE_WAIT_APP_METHOD,
      HTTP3_ERROR_REQUEST_REJECTED, 1, 0, 0, HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_EOF },
    { "upload NO_ERROR after known-length response", HTTP_REQ_STATE_WAIT_APP_METHOD,
      HTTP3_ERROR_NO_ERROR, 0, 0, 1 },
    { "upload REQUEST_REJECTED after known-length response", HTTP_REQ_STATE_WAIT_APP_METHOD,
      HTTP3_ERROR_REQUEST_REJECTED, 0, 0, 1 },
    { "upload REQUEST_REJECTED after known-length response FIN", HTTP_REQ_STATE_WAIT_APP_METHOD,
      HTTP3_ERROR_REQUEST_REJECTED, 0, 1, 1 },
    { "upload NO_ERROR after known-length response FIN", HTTP_REQ_STATE_WAIT_APP_METHOD,
      HTTP3_ERROR_NO_ERROR, 0, 1, 1 },
  };
  application_t *app = application_get (test->hm->app_index);
  app_worker_t *app_wrk = application_get_default_worker (app);
  session_event_t *saved_events = app_wrk->wrk_evts[vm->thread_index];
  u32 saved_app_wrk = as->app_wrk_index;
  http_ctx_t *parent =
    pool_elt_at_index (test->hm->wrk[vm->thread_index].ctx_pool, stream->hc_http_conn_index);
  http_worker_t *wrk = &test->hm->wrk[vm->thread_index];
  session_worker_t *swrk = &session_main.wrk[vm->thread_index];
  u32 as_index = as->session_index, stream_index = stream->hc_hc_index;
  u32 req_index = ((http_req_handle_t) req->hr_req_handle).req_index;
  u32 parent_index = parent->hc_hc_index;
  u32 saved_heads[3] = {}, heads[3] = {};
  u8 isolated_queues = 0;
  session_evt_elt_t *head, *elt;
  session_t *parent_ts;
  vlib_node_t *node;
  void (*init_tx_buffer) (http_ctx_t *, const http_msg_t *) =
    vlib_get_plugin_symbol ("http_plugin.so", "http_req_tx_buffer_init");
  http_msg_t msg = { .data.type = HTTP_MSG_DATA_STREAMING };
  session_event_t event;
  int result = 1;

#define CLOSED_TEST(_cond, _comment)                                                               \
  do                                                                                               \
    {                                                                                              \
      if (!HTTP_TEST_I ((_cond), _comment))                                                        \
	goto done;                                                                                 \
    }                                                                                              \
  while (0)

  /* The lifecycle fixture holds the worker barrier. Capture notifications so
   * the real HTTP app never receives events for these synthetic sessions. */
  app_wrk->wrk_evts[vm->thread_index] = 0;
  as->app_wrk_index = app_wrk->wrk_index;
  CLOSED_TEST (init_tx_buffer != 0, "stream-reset TX buffer initialization resolved");

  /* Model a server that has received the request and is preparing its reply. */
  typeof (req->transport_rx_cb) saved_rx_cb = req->transport_rx_cb;
  req->transport_rx_cb = http_test_h3_count_rx;
  req->req_state = HTTP_REQ_STATE_WAIT_APP_REPLY;
  req->req_flags = HTTP_REQ_F_RX_HEADERS_RECEIVED;
  stream->flags |= HTTP_CONN_F_IS_SERVER;
  stream->state = HTTP_CONN_STATE_ESTABLISHED;
  app->cb_fns.session_disconnect_callback (ts);
  CLOSED_TEST (stream->state == HTTP_CONN_STATE_HALF_CLOSED &&
		 (req->req_flags & HTTP_REQ_F_PEER_CLOSED) &&
		 req->req_state == HTTP_REQ_STATE_WAIT_APP_REPLY && test->rx_calls == 1,
	       "request FIN leaves the HTTP/3 server ready to send a reply");
  tp_vfts[TRANSPORT_PROTO_HTTP].app_rx_evt (&req->connection);
  CLOSED_TEST (stream->state == HTTP_CONN_STATE_HALF_CLOSED && test->rx_calls == 2,
	       "app RX dequeue does not run the stream close handler again");
  stream->flags &= ~HTTP_CONN_F_IS_SERVER;
  req->transport_rx_cb = saved_rx_cb;

  for (u32 is_parent = 0; is_parent < 2; is_parent++)
    for (u32 i = 0; i < ARRAY_LEN (tests); i++)
      {
	session_state_t initial_state = tests[i].after_fin && !tests[i].tx_pending ?
					  SESSION_STATE_TRANSPORT_CLOSING :
					  SESSION_STATE_READY;
	vlib_cli_output (vm, "%s request: %s", is_parent ? "parent" : "child", tests[i].name);
	http_buffer_free (&req->tx_buf);
	stream->state = HTTP_CONN_STATE_ESTABLISHED;
	req->req_state = tests[i].state;
	req->req_flags = tests[i].flags | (is_parent ? HTTP_REQ_F_IS_PARENT : 0) |
			 (tests[i].after_fin ?
			    HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_RX_EOF | HTTP_REQ_F_TX_STREAMING :
			    0);
	if (tests[i].tx_pending)
	  {
	    req->req_flags |= HTTP_REQ_F_RX_HEADERS_RECEIVED | HTTP_REQ_F_RX_EOF;
	    init_tx_buffer (req, &msg);
	    CLOSED_TEST (req->tx_buf.vft && !svm_fifo_max_dequeue (as->tx_fifo) &&
			   !svm_fifo_max_dequeue (ts->tx_fifo) &&
			   !(req->req_flags & HTTP_REQ_F_TX_EOF),
			 "upload awaits producer EOF with empty application and QUIC TX FIFOs");
	  }
	req->c_flags &= ~TRANSPORT_CONNECTION_F_ERROR;
	as->session_state = initial_state;
	ts->flags = SESSION_F_APP_CLOSED;
	test->peer_error_code = tests[i].error_code;
	/* QUIC suppresses reset_notify after FIN, so exercise full-close
	 * delivery alone in that case. Other cases receive reset then closed. */
	if (!tests[i].after_fin)
	  app->cb_fns.session_reset_callback (ts);
	CLOSED_TEST (as->session_state == (tests[i].ignored || tests[i].after_fin ?
					     initial_state :
					     SESSION_STATE_TRANSPORT_CLOSED),
		     "reset notification preserves idle sessions and fails active requests");
	app->cb_fns.session_transport_closed_callback (ts);
	CLOSED_TEST (as->session_state ==
		       (tests[i].ignored ? SESSION_STATE_READY : SESSION_STATE_TRANSPORT_CLOSED),
		     "full closure preserves ignored idle resets but reaches active requests");
	CLOSED_TEST (
	  !!(req->req_flags & HTTP_REQ_F_APP_CLOSED) == (is_parent && !tests[i].ignored),
	  "terminal parent ownership is finalized without closing idle or child requests");
	CLOSED_TEST (parent->state == HTTP_CONN_STATE_ESTABLISHED &&
		       stream->http_req_index ==
			 ((http_req_handle_t) req->hr_req_handle).req_index &&
		       req->hr_hc_index == stream->hc_hc_index,
		     "stream closure preserves the parent connection and request association");
	if (tests[i].ignored)
	  CLOSED_TEST (clib_fifo_elts (app_wrk->wrk_evts[vm->thread_index]) == 0,
		       "idle stream reset queues no application close or reset notification");
	else
	  {
	    u8 closing_notification = !tests[i].after_fin || tests[i].tx_pending;
	    CLOSED_TEST (
	      clib_fifo_elts (app_wrk->wrk_evts[vm->thread_index]) ==
		(closing_notification ? 2 : 1),
	      "active stream cancellation queues the expected application notifications");
	    if (closing_notification)
	      {
		clib_fifo_sub1 (app_wrk->wrk_evts[vm->thread_index], event);
		CLOSED_TEST (
		  event.event_type ==
		    (tests[i].tx_pending ? SESSION_CTRL_EVT_DISCONNECTED : SESSION_CTRL_EVT_RESET),
		  "completed response is preserved while upload cancellation reaches app");
	      }
	    clib_fifo_sub1 (app_wrk->wrk_evts[vm->thread_index], event);
	    CLOSED_TEST (event.event_type == SESSION_CTRL_EVT_TRANSPORT_CLOSED,
			 "active request receives full closure even after receive EOF");
	  }
      }

  /* The last case is a streaming parent cancelled after response FIN. Drive
   * its real session-node close confirmation and both transport cleanups. */
  parent->hc_parent_req_index = req_index;
  parent->hc_http_conn_index = parent_index;
  parent->timer_handle = ~0; /* No timer was allocated for this mock connection. */
  parent_ts = session_get_from_handle (parent->hc_tc_session_handle);
  parent_ts->opaque =
    ((http_conn_handle_t) { .version = HTTP_VERSION_3, .conn_index = parent_index }).as_u32;
  saved_heads[0] = swrk->ctrl_head;
  saved_heads[1] = swrk->new_head;
  saved_heads[2] = swrk->old_head;
  for (u32 i = 0; i < ARRAY_LEN (heads); i++)
    heads[i] = clib_llist_make_head (swrk->event_elts, evt_list);
  swrk->ctrl_head = heads[0];
  swrk->new_head = heads[1];
  swrk->old_head = heads[2];
  isolated_queues = 1;
  if (cleanup_order == H3_CLEANUP_STREAM_BEFORE_APP_CLOSE)
    app->cb_fns.session_cleanup_callback (ts, SESSION_CLEANUP_SESSION);
  node = vlib_get_node (vm, session_queue_node.index);
  session_half_close (as, 0 /* is_rx */);
  node->function (vm, vlib_node_get_runtime (vm, node->index), 0);
  CLOSED_TEST (as->session_state == SESSION_STATE_TRANSPORT_CLOSED && req->tx_buf.vft &&
		 !(as->flags & SESSION_F_APP_CLOSED),
	       "late producer EOF is ignored after upload cancellation, even after stream cleanup");
  session_close (as);
  node->function (vm, vlib_node_get_runtime (vm, node->index), 0);
  CLOSED_TEST (as->session_state == SESSION_STATE_CLOSED && (as->flags & SESSION_F_APP_CLOSED),
	       "session node confirms application close after full transport closure");
  if (cleanup_order == H3_CLEANUP_STREAM_AFTER_APP_CLOSE)
    app->cb_fns.session_cleanup_callback (ts, SESSION_CLEANUP_SESSION);
  if (cleanup_order == H3_CLEANUP_CONNECTION_FIRST)
    parent->state = HTTP_CONN_STATE_CLOSED;
  else
    CLOSED_TEST (pool_is_free_index (wrk->ctx_pool, stream_index) &&
		   req->hr_hc_index == parent_index && parent->state == HTTP_CONN_STATE_CLOSED,
		 "stream cleanup retires the stream and disconnects the terminal parent");
  app->cb_fns.session_cleanup_callback (parent_ts, SESSION_CLEANUP_SESSION);
  CLOSED_TEST (!pool_is_free_index (wrk->ctx_pool, req_index) &&
		 pool_is_free_index (wrk->ctx_pool, parent_index),
	       "connection cleanup releases the connection and retains the parent request");
  if (cleanup_order == H3_CLEANUP_CONNECTION_FIRST)
    {
      CLOSED_TEST (!pool_is_free_index (wrk->ctx_pool, stream_index) &&
		     stream->http_req_index == SESSION_INVALID_INDEX,
		   "connection-first cleanup detaches the live stream from the parent request");
      app->cb_fns.session_cleanup_callback (ts, SESSION_CLEANUP_SESSION);
      CLOSED_TEST (pool_is_free_index (wrk->ctx_pool, stream_index),
		   "stream cleanup releases the detached stream");
    }
  CLOSED_TEST (as->session_state == SESSION_STATE_TRANSPORT_DELETED &&
		 clib_fifo_elts (app_wrk->wrk_evts[vm->thread_index]) == 2,
	       "parent deletion queues transport and session cleanup after application close");
  clib_fifo_sub1 (app_wrk->wrk_evts[vm->thread_index], event);
  CLOSED_TEST (event.event_type == SESSION_CTRL_EVT_CLEANUP &&
		 event.as_u64[0] >> 32 == SESSION_CLEANUP_TRANSPORT && event.as_u64[1] &&
		 session_get_transport (as) == &req->connection,
	       "application transport cleanup can still inspect the parent request");
  transport_cleanup_cb (uword_to_pointer (event.as_u64[1], void *), session_get_transport (as));
  CLOSED_TEST (pool_is_free_index (wrk->ctx_pool, req_index),
	       "the deferred transport cleanup releases the parent request");
  clib_fifo_sub1 (app_wrk->wrk_evts[vm->thread_index], event);
  CLOSED_TEST (event.event_type == SESSION_CTRL_EVT_CLEANUP &&
		 event.as_u64[0] >> 32 == SESSION_CLEANUP_SESSION && event.as_u64[1],
	       "application session cleanup carries the session destructor");
  /* The fixture owns its private FIFO segment; as->rx_fifo is null. */
  uword_to_pointer (event.as_u64[1], void (*) (session_t *)) (as);
  CLOSED_TEST (pool_is_free_index (swrk->sessions, as_index),
	       "application session is released after parent cancellation");
  result = 0;

done:
  if (isolated_queues)
    {
      for (u32 i = 0; i < ARRAY_LEN (heads); i++)
	{
	  head = clib_llist_elt (swrk->event_elts, heads[i]);
	  while (!clib_llist_is_empty (swrk->event_elts, evt_list, head))
	    {
	      elt = clib_llist_next (swrk->event_elts, evt_list, head);
	      clib_llist_remove (swrk->event_elts, evt_list, elt);
	      clib_llist_put (swrk->event_elts, elt);
	    }
	  clib_llist_put (swrk->event_elts, head);
	}
      swrk->ctrl_head = saved_heads[0];
      swrk->new_head = saved_heads[1];
      swrk->old_head = saved_heads[2];
    }
  clib_fifo_free (app_wrk->wrk_evts[vm->thread_index]);
  app_wrk->wrk_evts[vm->thread_index] = saved_events;
  if (!pool_is_free_index (swrk->sessions, as_index))
    session_get (as_index, vm->thread_index)->app_wrk_index = saved_app_wrk;
  return result;
#undef CLOSED_TEST
}

typedef enum
{
  HTTP_TEST_H3_BODY,
  HTTP_TEST_H3_HEAD,
  HTTP_TEST_H3_TUNNEL,
} http_test_h3_rx_case_t;

typedef enum
{
  HTTP_TEST_H3_TX_SHUTDOWN,
  HTTP_TEST_H3_TX_QUEUED,
  HTTP_TEST_H3_TX_FLUSH,
} http_test_h3_tx_case_t;

static int
http_test_h3_streaming_lifecycle_case (vlib_main_t *vm, http_test_h3_tx_case_t tx_case,
				       http_test_h3_cleanup_order_t cleanup_order,
				       http_test_h3_rx_case_t rx_case, session_error_t reuse_error)
{
  http_test_h3_lifecycle_t test = { .new_session_index = ~0 };
  session_enable_disable_args_t session_args = { .is_en = 1 };
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http3-streaming-lifecycle",
  };
  transport_proto_vft_t saved_quic;
  const transport_proto_vft_t *vft;
  fifo_segment_t *fs = 0;
  svm_fifo_t *app_fifo = 0, *app_rx_fifo = 0, *transport_fifo = 0, *transport_rx_fifo = 0;
  app_worker_t *app_wrk = 0;
  session_event_t *saved_events = 0;
  http_worker_t *wrk = 0;
  session_worker_t *swrk = 0;
  session_tx_context_t saved_tx_ctx = {};
  session_evt_elt_t *elt, *ctrl_head, *ctrl_elt;
  session_event_t reuse_rpc = {};
  void (*reuse_cb) (void *);
  clib_llist_index_t event_index = CLIB_LLIST_INVALID_INDEX;
  http_wrk_stats_t saved_stats = {};
  http_ctx_t *parent, *stream, *req, *spare_context;
  session_t *as, *ts, *spare_session;
  http_req_handle_t handle = { .version = HTTP_VERSION_3 };
  void (*init_tx_buffer) (http_ctx_t *, const http_msg_t *);
  http_msg_t msg = { .data.type = HTTP_MSG_DATA_STREAMING };
  clib_error_t *error;
  u32 parent_index = ~0, stream_index = ~0, req_index = ~0, as_index = ~0, ts_index = ~0;
  u32 parent_session_index = ~0;
  u8 body[] = { 'b', 'o', 'd', 'y' }, frame[6], mocked = 0, tx_scheduled = 0;
  const u8 target[] = "/echo", next_body[] = { 'n', 'e', 'x', 't' };
  u8 *host __clib_vec_auto_free = 0;
  bool queue_data = tx_case != HTTP_TEST_H3_TX_SHUTDOWN;
  bool head = rx_case == HTTP_TEST_H3_HEAD;
  int result = 1, n_tx_packets = 0;

#define H3_TEST(_cond, _comment)                                                                   \
  do                                                                                               \
    {                                                                                              \
      if (!HTTP_TEST_I ((_cond), _comment))                                                        \
	goto done;                                                                                 \
    }                                                                                              \
  while (0)

  test.hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  H3_TEST (test.hm != 0, "HTTP main resolved for HTTP/3 lifecycle");
  error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  init_tx_buffer = vlib_get_plugin_symbol ("http_plugin.so", "http_req_tx_buffer_init");
  H3_TEST (init_tx_buffer != 0, "HTTP/3 TX buffer initialization resolved");
  fifo_segment_main_init (&fsm, 0);
  H3_TEST (!fifo_segment_create (&fsm, &args), "HTTP/3 lifecycle FIFO segment allocated");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  app_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  transport_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  H3_TEST (app_fifo && transport_fifo, "HTTP/3 lifecycle FIFOs allocated");
  if (rx_case != HTTP_TEST_H3_BODY)
    {
      app_rx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
      transport_rx_fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_RX_FIFO);
      H3_TEST (app_rx_fifo && transport_rx_fifo, "HTTP/3 receive FIFOs allocated");
    }
  as = session_alloc (vm->thread_index);
  as_index = as->session_index;
  ts = session_alloc (vm->thread_index);
  ts_index = ts->session_index;
  /* Relocation is forced inside the deferred connect_stream callback. */
  spare_session = session_alloc (vm->thread_index);
  session_free (spare_session);
  as = session_get (as_index, vm->thread_index);
  ts = session_get (ts_index, vm->thread_index);
  as->session_state = SESSION_STATE_READY;
  as->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1 /* is_ip4 */);
  as->app_wrk_index = APP_INVALID_INDEX;
  as->tx_fifo = app_fifo;
  as->rx_fifo = app_rx_fifo;
  ts->session_state = SESSION_STATE_TRANSPORT_DELETED;
  ts->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  ts->app_wrk_index =
    application_get_default_worker (application_get (test.hm->app_index))->wrk_index;
  ts->flags = SESSION_F_APP_CLOSED;
  ts->tx_fifo = transport_fifo;
  svm_fifo_set_event (transport_fifo); /* Suppress asynchronous TX on the mock transport. */
  wrk = &test.hm->wrk[vm->thread_index];
  saved_stats = wrk->stats;
  pool_get_aligned_zero (wrk->ctx_pool, parent, CLIB_CACHE_LINE_BYTES);
  parent_index = parent - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, stream, CLIB_CACHE_LINE_BYTES);
  stream_index = stream - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, req, CLIB_CACHE_LINE_BYTES);
  req_index = req - wrk->ctx_pool;
  pool_get_aligned_zero (wrk->ctx_pool, spare_context, CLIB_CACHE_LINE_BYTES);
  pool_put (wrk->ctx_pool, spare_context);
  parent = pool_elt_at_index (wrk->ctx_pool, parent_index);
  stream = pool_elt_at_index (wrk->ctx_pool, stream_index);
  req = pool_elt_at_index (wrk->ctx_pool, req_index);
  parent->hc_hc_index = parent_index;
  parent->c_thread_index = vm->thread_index;
  parent->version = HTTP_VERSION_3;
  parent->state = HTTP_CONN_STATE_ESTABLISHED;
  parent->hc_tc_session_handle = session_handle (ts);
  if (tx_case == HTTP_TEST_H3_TX_FLUSH)
    parent->host = host = format (0, "example.test");
  stream->hc_hc_index = stream_index;
  stream->hc_http_conn_index = parent_index;
  stream->c_thread_index = vm->thread_index;
  stream->version = HTTP_VERSION_3;
  stream->flags = HTTP_CONN_F_BIDIRECTIONAL_STREAM;
  stream->state = HTTP_CONN_STATE_TRANSPORT_CLOSED;
  stream->hc_tc_session_handle = session_handle (ts);
  stream->http_req_index = req_index;
  handle.req_index = req_index;
  as->connection_index = req->hr_req_handle = handle.as_u32;
  req->hr_hc_index = stream_index;
  req->c_flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
  req->c_s_index = as_index;
  req->c_thread_index = vm->thread_index;
  test.app_session_index = as_index;
  test.old_stream_index = stream_index;
  vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  vlib_worker_thread_barrier_sync (vm);
  saved_quic = tp_vfts[TRANSPORT_PROTO_QUIC];
  tp_vfts[TRANSPORT_PROTO_QUIC].connect_stream = http_test_h3_connect_stream;
  tp_vfts[TRANSPORT_PROTO_QUIC].get_connection = http_test_h3_get_connection;
  tp_vfts[TRANSPORT_PROTO_QUIC].attribute = http_test_h3_attribute;
  http_test_h3_lifecycle = &test;
  mocked = 1;
  if (rx_case != HTTP_TEST_H3_BODY)
    {
      session_endpoint_cfg_t sep = { .parent_handle = session_handle (as) };
      http_conn_handle_t stream_handle = { .version = HTTP_VERSION_3 };
      /* Initialize the real client RX handler without relocating the pools yet. */
      test.initializing = 1;
      H3_TEST (!vft->connect_stream ((transport_endpoint_cfg_t *) &sep, 0, &handle.as_u32),
	       "HTTP/3 request stream initialized");
      test.initializing = 0;
      pool_put_index (wrk->ctx_pool, req_index);
      pool_put_index (wrk->ctx_pool, stream_index);
      req_index = handle.req_index;
      req = pool_elt_at_index (wrk->ctx_pool, req_index);
      stream_index = req->hr_hc_index;
      stream = pool_elt_at_index (wrk->ctx_pool, stream_index);
      parent_session_index = ts_index;
      ts_index = test.new_session_index;
      test.new_session_index = ~0;
      test.old_stream_index = stream_index;
      ts = session_get (ts_index, vm->thread_index);
      segment_manager_dealloc_fifos (ts->rx_fifo, ts->tx_fifo);
      ts->rx_fifo = transport_rx_fifo;
      ts->tx_fifo = transport_fifo;
      ts->session_state = SESSION_STATE_TRANSPORT_DELETED;
      ts->flags = SESSION_F_APP_CLOSED;
      stream_handle.conn_index = stream_index;
      ts->opaque = stream_handle.as_u32;
    }
  as = pool_elt_at_index (session_main.wrk[vm->thread_index].sessions, as_index);
  handle.req_index = req_index;
  as->connection_index = req->hr_req_handle = handle.as_u32;
  req->hr_hc_index = stream_index;
  req->c_flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
  req->c_s_index = as_index;
  req->c_thread_index = vm->thread_index;
  if (rx_case == HTTP_TEST_H3_TUNNEL)
    {
      application_t *app = application_get (test.hm->app_index);
      app_wrk = application_get_default_worker (app);
      saved_events = app_wrk->wrk_evts[vm->thread_index];
      app_wrk->wrk_evts[vm->thread_index] = 0;
      as->app_wrk_index = app_wrk->wrk_index;
      result = http_test_h3_tunnel_shutdown (vm, app, req, stream, as, ts, queue_data);
      goto done;
    }
  req->req_state = HTTP_REQ_STATE_WAIT_APP_METHOD;
  req->req_flags = HTTP_REQ_F_RX_HEADERS_RECEIVED | HTTP_REQ_F_RX_EOF | HTTP_REQ_F_PEER_CLOSED |
		   (queue_data ? HTTP_REQ_F_TX_EOF : 0);
  if (!reuse_error)
    {
      init_tx_buffer (req, &msg);
      H3_TEST (svm_fifo_enqueue (app_fifo, sizeof (body), body) == sizeof (body),
	       "final upload bytes queued after a completed known-length response");
    }
  if (head || tx_case == HTTP_TEST_H3_TX_FLUSH)
    {
      app_wrk = application_get_default_worker (application_get (test.hm->app_index));
      saved_events = app_wrk->wrk_evts[vm->thread_index];
      app_wrk->wrk_evts[vm->thread_index] = 0;
      as->app_wrk_index = app_wrk->wrk_index;
    }
  if (head)
    {
      const u8 headers[] = "content-length42";
      http_msg_t reply;
      session_event_t event;

      req->method = HTTP_REQ_HEAD;
      req->status_code = HTTP_STATUS_OK;
      req->body_len = 42;
      req->control_data_len = req->headers_len = sizeof (headers) - 1;
      H3_TEST (!http_stage_bodyless_reply (req, headers) && !svm_fifo_max_dequeue (app_rx_fifo),
	       "completed HEAD headers remain unpublished before FIN");
      req->req_state = HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA;
      req->req_flags &= ~(HTTP_REQ_F_RX_EOF | HTTP_REQ_F_PEER_CLOSED);
      test.connect_error = reuse_error;
      application_get (test.hm->app_index)->cb_fns.session_disconnect_callback (ts);
      req = pool_elt_at_index (wrk->ctx_pool, req_index);
      stream = pool_elt_at_index (wrk->ctx_pool, stream_index);
      as = session_get (as_index, vm->thread_index);
      H3_TEST (!(req->req_flags & HTTP_REQ_F_RX_REPLY_PENDING) &&
		 svm_fifo_dequeue (app_rx_fifo, sizeof (reply), (u8 *) &reply) == sizeof (reply) &&
		 reply.type == HTTP_MSG_REPLY && reply.code == HTTP_STATUS_OK &&
		 reply.data.body_len == 42 && reply.data.len == sizeof (headers) - 1,
	       "HEAD FIN publishes the valid response even when replacement stream opening fails");
      u8 received[sizeof (headers) - 1];
      H3_TEST (svm_fifo_dequeue (app_rx_fifo, sizeof (received), received) == sizeof (received) &&
		 !memcmp (received, headers, sizeof (received)) &&
		 !svm_fifo_max_dequeue (app_rx_fifo),
	       "published HEAD response contains exact headers and no body bytes");
      H3_TEST (clib_fifo_elts (app_wrk->wrk_evts[vm->thread_index]) == (reuse_error ? 3 : 1),
	       "HEAD completion queues RX before any reuse failure notifications");
      clib_fifo_sub1 (app_wrk->wrk_evts[vm->thread_index], event);
      H3_TEST (event.event_type == SESSION_IO_EVT_RX && event.session_index == as_index,
	       "application receives the completed HEAD reply first");
      as->rx_fifo = 0;
      if (reuse_error)
	{
	  u32 version = HTTP_VERSION_3 - HTTP_VERSION_2;
	  http_stream_stat_t stat = HTTP_STREAM_STAT_STREAM_OPEN_BLOCKED;
	  H3_TEST (wrk->stats.streams[version][stat] ==
		     saved_stats.streams[version][stat] +
		       (reuse_error == SESSION_E_MAX_STREAMS_HIT),
		   "only a QUIC peer limit failure counts as a blocked HTTP/3 stream open");
	  clib_fifo_sub1 (app_wrk->wrk_evts[vm->thread_index], event);
	  H3_TEST (event.event_type == SESSION_CTRL_EVT_RESET,
		   "replacement failure follows RX with session reset");
	  clib_fifo_sub1 (app_wrk->wrk_evts[vm->thread_index], event);
	  H3_TEST (
	    event.event_type == SESSION_CTRL_EVT_TRANSPORT_CLOSED &&
	      as->session_state == SESSION_STATE_TRANSPORT_CLOSED && test.failed_connects == 1 &&
	      !req->tx_buf.vft && stream->http_req_index == SESSION_INVALID_INDEX,
	    "failed replacement leaves the completed session closed and its old stream detached");
	  result = 0;
	  goto done;
	}
      H3_TEST (
	!test.retired_contexts && !test.retired_sessions && req->hr_hc_index == stream_index &&
	  req->tx_buf.vft && (req->req_flags & HTTP_REQ_F_RX_EOF) &&
	  req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD &&
	  svm_fifo_max_dequeue (app_fifo) == sizeof (body),
	"HEAD response FIN preserves the original stream and pending upload, marking RX EOF");
    }
  swrk = &session_main.wrk[vm->thread_index];
  saved_tx_ctx = swrk->ctx;
  clib_llist_get (swrk->event_elts, elt);
  elt->evt_list.next = elt->evt_list.prev = CLIB_LLIST_INVALID_INDEX;
  event_index = clib_llist_entry_index (swrk->event_elts, elt);
  elt->evt.event_type = SESSION_IO_EVT_TX;
  elt->evt.session_index = as_index;
  swrk->ctx.s = as;
  svm_fifo_set_event (app_fifo);
  session_tx_event_dispatch (swrk, 0, elt, &n_tx_packets);
  as = session_get (as_index, vm->thread_index);
  if (!queue_data)
    vft->half_close (handle.as_u32, vm->thread_index, 0 /* is_rx */);
  req = pool_elt_at_index (wrk->ctx_pool, req_index);
  elt = clib_llist_elt (swrk->event_elts, event_index);
  H3_TEST (swrk->ctx.s == as && !clib_llist_elt_is_linked (elt, evt_list) &&
	     svm_fifo_has_event (app_fifo) &&
	     transport_connection_is_descheduled (&req->connection) && n_tx_packets > 0,
	   "EOF during TX and after FIFO drain holds the producer event while descheduled");
  stream = pool_elt_at_index (wrk->ctx_pool, stream_index);
  H3_TEST (!test.retired_contexts && !test.retired_sessions && req->stream_reuse_pending &&
	     req->req_state == HTTP_REQ_STATE_IDLE && req->hr_hc_index == stream_index,
	   "TX completion defers pool allocation and keeps the old stream attached");
  H3_TEST (http_test_take_session_event (swrk, SESSION_CTRL_EVT_RPC, as_index, &reuse_rpc) == 1,
	   "TX completion queues one forced RPC for deferred stream reuse");
  reuse_cb = reuse_rpc.rpc_args.fp;
  if (queue_data)
    {
      u32 queued = sizeof (body);
      if (tx_case == HTTP_TEST_H3_TX_FLUSH)
	{
	  http_msg_t post = {
	    .type = HTTP_MSG_REQUEST,
	    .method_type = HTTP_REQ_POST,
	    .data = { .type = HTTP_MSG_DATA_PTR,
		      .flags = HTTP_MSG_DATA_F_EXPECT_CONTINUE,
		      .target_path_len = sizeof (target) - 1,
		      .body_offset = sizeof (target) - 1,
		      .body_len = sizeof (next_body),
		      .len = sizeof (target) - 1 + sizeof (next_body) },
	  };
	  uword pointers[] = { pointer_to_uword (target), pointer_to_uword (next_body) };
	  svm_fifo_seg_t segments[] = { { (u8 *) &post, sizeof (post) },
					{ (u8 *) pointers, sizeof (pointers) } };
	  queued = sizeof (post) + sizeof (pointers);
	  H3_TEST (svm_fifo_enqueue_segments (app_fifo, segments, ARRAY_LEN (segments), 0) ==
		     queued,
		   "follow-up pointer request queued before deferred stream reuse");
	}
      else
	H3_TEST (svm_fifo_enqueue (app_fifo, queued, body) == queued,
		 "new application data queued before deferred stream reuse");
      H3_TEST (!svm_fifo_set_event (app_fifo) && svm_fifo_max_dequeue (app_fifo) == queued &&
		 !test.retired_contexts,
	       "new producer data stays buffered without queuing another TX event");
      stream->state = HTTP_CONN_STATE_CLOSED;
      reuse_cb (reuse_rpc.rpc_args.arg);
      H3_TEST (!test.retired_contexts && req->stream_reuse_pending,
	       "a deferred RPC cannot reopen a closed stream");
      stream->state = HTTP_CONN_STATE_TRANSPORT_CLOSED;
      as->session_state = SESSION_STATE_CLOSING;
      reuse_cb (reuse_rpc.rpc_args.arg);
      H3_TEST (!test.retired_contexts && req->stream_reuse_pending,
	       "a deferred RPC cannot reuse a closing application session");
      as->session_state = SESSION_STATE_READY;
      if (tx_case == HTTP_TEST_H3_TX_FLUSH)
	{
	  elt = clib_llist_elt (swrk->event_elts, event_index);
	  elt->evt.event_type = SESSION_IO_EVT_TX_FLUSH;
	  session_tx_event_dispatch (swrk, 0, elt, &n_tx_packets);
	  H3_TEST (as->session_state == SESSION_STATE_READY && req->stream_reuse_pending &&
		     req->hr_hc_index == stream_index && svm_fifo_max_dequeue (app_fifo) == queued,
		   "a FLUSH during deferred reuse leaves the old stream and follow-up FIFO intact");
	}
    }
  reuse_cb (reuse_rpc.rpc_args.arg);
  req = pool_elt_at_index (wrk->ctx_pool, req_index);
  stream = pool_elt_at_index (wrk->ctx_pool, stream_index);
  as = session_get (as_index, vm->thread_index);
  H3_TEST (test.retired_contexts && test.retired_sessions,
	   "deferred stream reuse relocates context and session pools after TX returns");
  H3_TEST (req->hr_hc_index != stream_index && stream->http_req_index == SESSION_INVALID_INDEX,
	   "completed upload reuses its request on a replacement stream");
  ctrl_head = clib_llist_elt (swrk->event_elts, swrk->new_head);
  clib_llist_foreach (swrk->event_elts, evt_list, ctrl_head, ctrl_elt, ({
			if (ctrl_elt->evt.event_type == SESSION_IO_EVT_TX &&
			    ctrl_elt->evt.session_index == as_index)
			  tx_scheduled = 1;
		      }));
  H3_TEST (!req->stream_reuse_pending && req->req_state == HTTP_REQ_STATE_WAIT_APP_METHOD &&
	     !transport_connection_is_descheduled (&req->connection) &&
	     tx_scheduled == queue_data && svm_fifo_has_event (app_fifo) == queue_data,
	   "RPC reactivates TX and queues an event only when application data is waiting");
  H3_TEST (stream->state == HTTP_CONN_STATE_CLOSED,
	   "deferred stream reuse acknowledges the earlier peer FIN before retiring the stream");
  H3_TEST (svm_fifo_peek (transport_fifo, 0, sizeof (frame), frame) == sizeof (frame) &&
	     frame[0] == HTTP3_FRAME_TYPE_DATA && frame[1] == sizeof (body) &&
	     !memcmp (frame + 2, body, sizeof (body)),
	   "final DATA remains on the old stream after pool relocation");
  stream = pool_elt_at_index (wrk->ctx_pool, req->hr_hc_index);
  ts = session_get (test.new_session_index, vm->thread_index);
  H3_TEST (stream->hc_tc_session_handle == session_handle (ts) &&
	     !svm_fifo_max_dequeue (ts->tx_fifo) && !req->tx_buf.vft,
	   "replacement stream retains its own transport after pool relocation");
  if (tx_case == HTTP_TEST_H3_TX_FLUSH)
    {
      transport_send_params_t tx = { .max_burst_size = 1 };
      u8 frame_type;
      svm_fifo_set_event (ts->tx_fifo);
      vft->custom_tx (as, &tx);
      u32 sent = svm_fifo_max_dequeue (ts->tx_fifo);
      H3_TEST (svm_fifo_is_empty (app_fifo) && !req->tx_buf.vft && sent > sizeof (frame) &&
		 svm_fifo_peek (ts->tx_fifo, 0, sizeof (frame_type), &frame_type) ==
		   sizeof (frame_type) &&
		 frame_type == HTTP3_FRAME_TYPE_HEADERS &&
		 svm_fifo_peek (ts->tx_fifo, sent - sizeof (frame), sizeof (frame), frame) ==
		   sizeof (frame) &&
		 frame[0] == HTTP3_FRAME_TYPE_DATA && frame[1] == sizeof (next_body) &&
		 !memcmp (frame + 2, next_body, sizeof (next_body)),
	       "the single FLUSH releases all follow-up DATA on the replacement stream");
      result = 0;
      goto done;
    }
  if (!queue_data)
    {
      result = http_test_h3_stream_closed (vm, &test, req, stream, as, ts, cleanup_order);
      goto done;
    }
  as->session_state = SESSION_STATE_TRANSPORT_DELETED;
  for (u32 headers = 0; headers < 2; headers++)
    {
      stream->state = HTTP_CONN_STATE_ESTABLISHED;
      stream->flags = HTTP_CONN_F_BIDIRECTIONAL_STREAM;
      ts->flags = SESSION_F_APP_CLOSED;
      req->req_flags = HTTP_REQ_F_TX_STREAMING | HTTP_REQ_F_TX_EOF |
		       (headers ? HTTP_REQ_F_RX_HEADERS_RECEIVED : 0);
      req->req_state = headers ? HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA :
				 HTTP_REQ_STATE_WAIT_TRANSPORT_REPLY;
      req->app_closed_cb = http_test_h3_app_closed;
      vft->half_close (handle.as_u32, vm->thread_index, 0 /* is_rx */);
      H3_TEST (test.rx_cancellations == headers && stream->state == HTTP_CONN_STATE_ESTABLISHED,
	       "TX shutdown preserves unfinished child RX before and after headers");
      vft->close (handle.as_u32, vm->thread_index);
      parent = pool_elt_at_index (wrk->ctx_pool, parent_index);
      H3_TEST (
	test.rx_cancellations == headers + 1 && (stream->flags & HTTP_CONN_F_RX_CANCELLED) &&
	  stream->state == HTTP_CONN_STATE_CLOSED && parent->state == HTTP_CONN_STATE_ESTABLISHED,
	"full disconnect cancels child RX before and after headers and preserves its parent");
    }
  result = 0;

done:
  if (app_wrk)
    {
      clib_fifo_free (app_wrk->wrk_evts[vm->thread_index]);
      app_wrk->wrk_evts[vm->thread_index] = saved_events;
    }
  if (swrk)
    {
      http_test_take_session_event (swrk, SESSION_CTRL_EVT_RPC, as_index, 0);
      elt = clib_llist_elt (swrk->event_elts, event_index);
      if (clib_llist_elt_is_linked (elt, evt_list))
	clib_llist_remove (swrk->event_elts, evt_list, elt);
      clib_llist_put (swrk->event_elts, elt);
      swrk->ctx = saved_tx_ctx;
      u32 io_heads[] = { swrk->new_head, swrk->old_head };
      for (u32 i = 0; i < ARRAY_LEN (io_heads); i++)
	{
	  ctrl_head = clib_llist_elt (swrk->event_elts, io_heads[i]);
	  clib_llist_foreach_safe (swrk->event_elts, evt_list, ctrl_head, ctrl_elt, ({
				     if (ctrl_elt->evt.event_type == SESSION_IO_EVT_TX &&
					 ctrl_elt->evt.session_index == as_index)
				       {
					 clib_llist_remove (swrk->event_elts, evt_list, ctrl_elt);
					 clib_llist_put (swrk->event_elts, ctrl_elt);
				       }
				   }));
	}
      /* Discard mock half-close events before restoring the real QUIC transport. */
      ctrl_head = clib_llist_elt (swrk->event_elts, swrk->ctrl_head);
      clib_llist_foreach_safe (
	swrk->event_elts, evt_list, ctrl_head, ctrl_elt, ({
	  if (ctrl_elt->evt.event_type == SESSION_CTRL_EVT_HALF_CLOSE &&
	      (ctrl_elt->evt.session_handle == session_make_handle (ts_index, vm->thread_index) ||
	       (test.new_session_index != ~0 &&
		ctrl_elt->evt.session_handle ==
		  session_make_handle (test.new_session_index, vm->thread_index))))
	    {
	      clib_llist_remove (swrk->event_elts, evt_list, ctrl_elt);
	      clib_llist_put (swrk->event_elts, ctrl_elt);
	    }
	}));
    }
  if (as_index != ~0 && !pool_is_free_index (session_main.wrk[vm->thread_index].sessions, as_index))
    session_get_from_handle (session_make_handle (as_index, vm->thread_index))->session_state =
      SESSION_STATE_TRANSPORT_DELETED;
  if (req_index != ~0 && !pool_is_free_index (wrk->ctx_pool, req_index))
    {
      req = pool_elt_at_index (wrk->ctx_pool, req_index);
      http_buffer_free (&req->tx_buf);
      if (req->hr_hc_index != stream_index && req->hr_hc_index != parent_index &&
	  !pool_is_free_index (wrk->ctx_pool, req->hr_hc_index))
	pool_put_index (wrk->ctx_pool, req->hr_hc_index);
      pool_put_index (wrk->ctx_pool, req_index);
    }
  if (stream_index != ~0 && !pool_is_free_index (wrk->ctx_pool, stream_index))
    pool_put_index (wrk->ctx_pool, stream_index);
  if (parent_index != ~0 && !pool_is_free_index (wrk->ctx_pool, parent_index))
    pool_put_index (wrk->ctx_pool, parent_index);
  if (wrk)
    wrk->stats = saved_stats;
  if (test.new_session_index != ~0)
    {
      ts = session_get (test.new_session_index, vm->thread_index);
      segment_manager_dealloc_fifos (ts->rx_fifo, ts->tx_fifo);
      session_free (ts);
    }
  if (as_index != ~0 && !pool_is_free_index (session_main.wrk[vm->thread_index].sessions, as_index))
    session_free (session_get (as_index, vm->thread_index));
  if (ts_index != ~0)
    session_free (session_get (ts_index, vm->thread_index));
  if (parent_session_index != ~0)
    session_free (session_get (parent_session_index, vm->thread_index));
  if (mocked)
    {
      tp_vfts[TRANSPORT_PROTO_QUIC] = saved_quic;
      http_test_h3_lifecycle = 0;
      vlib_worker_thread_barrier_release (vm);
    }
  pool_free (test.retired_contexts);
  pool_free (test.retired_sessions);
  if (app_fifo)
    fifo_segment_free_fifo (fs, app_fifo);
  if (app_rx_fifo)
    fifo_segment_free_fifo (fs, app_rx_fifo);
  if (transport_fifo)
    fifo_segment_free_fifo (fs, transport_fifo);
  if (transport_rx_fifo)
    fifo_segment_free_fifo (fs, transport_rx_fifo);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  vec_free (args.new_segment_indices);
  return result;
#undef H3_TEST
}

static int
http_test_h3_streaming_lifecycle (vlib_main_t *vm)
{
  return http_test_h3_streaming_lifecycle_case (
	   vm, HTTP_TEST_H3_TX_SHUTDOWN, H3_CLEANUP_STREAM_AFTER_APP_CLOSE, HTTP_TEST_H3_BODY, 0) ||
	 http_test_h3_streaming_lifecycle_case (vm, HTTP_TEST_H3_TX_SHUTDOWN,
						H3_CLEANUP_STREAM_BEFORE_APP_CLOSE,
						HTTP_TEST_H3_BODY, 0) ||
	 http_test_h3_streaming_lifecycle_case (
	   vm, HTTP_TEST_H3_TX_SHUTDOWN, H3_CLEANUP_CONNECTION_FIRST, HTTP_TEST_H3_BODY, 0) ||
	 http_test_h3_streaming_lifecycle_case (
	   vm, HTTP_TEST_H3_TX_QUEUED, H3_CLEANUP_STREAM_AFTER_APP_CLOSE, HTTP_TEST_H3_BODY, 0) ||
	 http_test_h3_streaming_lifecycle_case (
	   vm, HTTP_TEST_H3_TX_SHUTDOWN, H3_CLEANUP_STREAM_AFTER_APP_CLOSE, HTTP_TEST_H3_HEAD, 0) ||
	 http_test_h3_streaming_lifecycle_case (
	   vm, HTTP_TEST_H3_TX_QUEUED, H3_CLEANUP_STREAM_AFTER_APP_CLOSE, HTTP_TEST_H3_HEAD, 0) ||
	 http_test_h3_streaming_lifecycle_case (vm, HTTP_TEST_H3_TX_SHUTDOWN,
						H3_CLEANUP_STREAM_AFTER_APP_CLOSE,
						HTTP_TEST_H3_HEAD, SESSION_E_ALLOC) ||
	 http_test_h3_streaming_lifecycle_case (vm, HTTP_TEST_H3_TX_SHUTDOWN,
						H3_CLEANUP_STREAM_AFTER_APP_CLOSE,
						HTTP_TEST_H3_HEAD, SESSION_E_MAX_STREAMS_HIT) ||
	 http_test_h3_streaming_lifecycle_case (vm, HTTP_TEST_H3_TX_SHUTDOWN,
						H3_CLEANUP_STREAM_AFTER_APP_CLOSE,
						HTTP_TEST_H3_TUNNEL, 0) ||
	 http_test_h3_streaming_lifecycle_case (
	   vm, HTTP_TEST_H3_TX_QUEUED, H3_CLEANUP_STREAM_AFTER_APP_CLOSE, HTTP_TEST_H3_TUNNEL, 0) ||
	 http_test_h3_streaming_lifecycle_case (
	   vm, HTTP_TEST_H3_TX_FLUSH, H3_CLEANUP_STREAM_AFTER_APP_CLOSE, HTTP_TEST_H3_BODY, 0);
}

static int
http_test_h2_window_update_scheduling (vlib_main_t *vm)
{
  typedef struct
  {
    const char *name;
    i32 initial_window;
    i64 delta;
    i32 connection_window;
    int expected_rv;
    i32 expected_window;
    u8 initial_flags;
    u8 expected_flags;
    http2_stream_state_t stream_state;
    u8 request_linked;
    u8 expected_request_linked;
    u8 expected_connection_linked;
  } http2_window_update_test_t;
  static const http2_window_update_test_t tests[] = {
    {
      .name = "linked request resumes without duplicate",
      .initial_window = 0,
      .delta = 1,
      .initial_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
      .request_linked = 1,
      .expected_window = 1,
      .expected_request_linked = 1,
    },
    {
      .name = "unlinked request resumes and schedules",
      .initial_window = 0,
      .delta = 1,
      .initial_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
      .expected_window = 1,
      .expected_request_linked = 1,
    },
    {
      .name = "partial recovery remains blocked",
      .initial_window = -2,
      .delta = 1,
      .initial_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
      .expected_window = -1,
      .expected_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
    },
    {
      .name = "zero window deschedules linked request",
      .initial_window = 1,
      .delta = -1,
      .request_linked = 1,
      .expected_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
    },
    {
      .name = "negative window leaves unlinked request blocked",
      .initial_window = 1,
      .delta = -2,
      .expected_window = -1,
      .expected_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
    },
    {
      .name = "overflow preserves state",
      .initial_window = HTTP2_WIN_SIZE_MAX,
      .delta = 1,
      .connection_window = 1,
      .expected_rv = -1,
      .expected_window = HTTP2_WIN_SIZE_MAX,
      .initial_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
      .expected_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
      .request_linked = 1,
      .expected_request_linked = 1,
    },
    {
      .name = "exact maximum is accepted",
      .initial_window = HTTP2_WIN_SIZE_MAX - 1,
      .delta = 1,
      .connection_window = 1,
      .expected_window = HTTP2_WIN_SIZE_MAX,
      .request_linked = 1,
      .expected_request_linked = 1,
    },
    {
      .name = "positive update without blocked flag leaves scheduler unchanged",
      .initial_window = 1,
      .delta = 1,
      .connection_window = 1,
      .expected_window = 2,
    },
    {
      .name = "stream recovery schedules connection",
      .initial_window = 0,
      .delta = 1,
      .connection_window = 1,
      .initial_flags = HTTP_REQ_F_NEED_WINDOW_UPDATE,
      .expected_window = 1,
      .expected_request_linked = 1,
      .expected_connection_linked = 1,
    },
    {
      .name = "local tunnel FIN prevents DATA scheduling even with a callback installed",
      .initial_window = 0,
      .delta = 1,
      .connection_window = 1,
      .initial_flags = HTTP_REQ_F_IS_TUNNEL,
      .expected_flags = HTTP_REQ_F_IS_TUNNEL,
      .stream_state = HTTP2_STREAM_STATE_HALF_CLOSED,
      .expected_window = 1,
    },
    {
      .name = "peer tunnel FIN leaves the local DATA sender eligible for credit",
      .initial_window = 0,
      .delta = 1,
      .connection_window = 1,
      .initial_flags =
	HTTP_REQ_F_IS_TUNNEL | HTTP_REQ_F_PEER_CLOSED | HTTP_REQ_F_NEED_WINDOW_UPDATE,
      .expected_flags = HTTP_REQ_F_IS_TUNNEL | HTTP_REQ_F_PEER_CLOSED,
      .stream_state = HTTP2_STREAM_STATE_HALF_CLOSED,
      .expected_window = 1,
      .expected_request_linked = 1,
      .expected_connection_linked = 1,
    },
  };
  const http2_window_update_test_t *tc;
  u32 i;

  for (i = 0; i < ARRAY_LEN (tests); i++)
    {
      http_worker_t wrk = {};
      http_ctx_t *ctx_pool = 0;
      http_ctx_t *hc, *stream_head, *sched_head, *req;
      u32 hc_index, stream_head_index, sched_head_index, req_index;
      i32 stream_window;
      int rv;
      u8 flags, request_linked, request_list_valid, connection_linked, connection_list_valid;

      tc = &tests[i];

      pool_get_zero (ctx_pool, hc);
      hc_index = hc - ctx_pool;
      pool_get_zero (ctx_pool, stream_head);
      stream_head_index = stream_head - ctx_pool;
      pool_get_zero (ctx_pool, sched_head);
      sched_head_index = sched_head - ctx_pool;
      pool_get_zero (ctx_pool, req);
      req_index = req - ctx_pool;
      hc = pool_elt_at_index (ctx_pool, hc_index);
      stream_head = pool_elt_at_index (ctx_pool, stream_head_index);
      sched_head = pool_elt_at_index (ctx_pool, sched_head_index);
      req = pool_elt_at_index (ctx_pool, req_index);
      wrk.ctx_pool = ctx_pool;
      wrk.sched_head = sched_head_index;

      req->c_s_index = SESSION_INVALID_INDEX;
      hc->old_tx_streams = stream_head_index;
      hc->peer_window = tc->connection_window;
      hc->sched_list.next = CLIB_LLIST_INVALID_INDEX;
      hc->sched_list.prev = CLIB_LLIST_INVALID_INDEX;
      clib_llist_anchor_init (wrk.ctx_pool, stream_sched_list, stream_head);
      clib_llist_anchor_init (wrk.ctx_pool, sched_list, sched_head);
      req->stream_sched_list.next = CLIB_LLIST_INVALID_INDEX;
      req->stream_sched_list.prev = CLIB_LLIST_INVALID_INDEX;
      if (tc->request_linked)
	clib_llist_add_tail (wrk.ctx_pool, stream_sched_list, req, stream_head);
      req->req_flags = tc->initial_flags;
      req->peer_stream_window = tc->initial_window;
      req->stream_state = tc->stream_state;
      req->dispatch_data_cb = http_test_h2_data_dispatch;

      rv = http2_req_update_peer_window (&wrk, hc, req, tc->delta);
      request_linked = clib_llist_elt_is_linked (req, stream_sched_list);
      request_list_valid = request_linked ?
			     (stream_head->stream_sched_list.next == req_index &&
			      stream_head->stream_sched_list.prev == req_index &&
			      req->stream_sched_list.next == stream_head_index &&
			      req->stream_sched_list.prev == stream_head_index) :
			     (stream_head->stream_sched_list.next == stream_head_index &&
			      stream_head->stream_sched_list.prev == stream_head_index &&
			      req->stream_sched_list.next == CLIB_LLIST_INVALID_INDEX &&
			      req->stream_sched_list.prev == CLIB_LLIST_INVALID_INDEX);
      connection_linked = clib_llist_elt_is_linked (hc, sched_list);
      connection_list_valid =
	connection_linked ?
	  (sched_head->sched_list.next == hc_index && sched_head->sched_list.prev == hc_index &&
	   hc->sched_list.next == sched_head_index && hc->sched_list.prev == sched_head_index) :
	  (sched_head->sched_list.next == sched_head_index &&
	   sched_head->sched_list.prev == sched_head_index &&
	   hc->sched_list.next == CLIB_LLIST_INVALID_INDEX &&
	   hc->sched_list.prev == CLIB_LLIST_INVALID_INDEX);
      stream_window = req->peer_stream_window;
      flags = req->req_flags;

      if (request_linked)
	clib_llist_remove (wrk.ctx_pool, stream_sched_list, req);
      if (connection_linked)
	clib_llist_remove (wrk.ctx_pool, sched_list, hc);
      pool_free (ctx_pool);

      HTTP_TEST (rv == tc->expected_rv, "%s: return value %d should be %d", tc->name, rv,
		 tc->expected_rv);
      HTTP_TEST (stream_window == tc->expected_window, "%s: stream window %d should be %d",
		 tc->name, stream_window, tc->expected_window);
      HTTP_TEST (flags == tc->expected_flags, "%s: flags 0x%x should be 0x%x", tc->name, flags,
		 tc->expected_flags);
      HTTP_TEST (request_list_valid && request_linked == tc->expected_request_linked,
		 "%s: request scheduler state should be linked=%u", tc->name,
		 tc->expected_request_linked);
      HTTP_TEST (connection_list_valid && connection_linked == tc->expected_connection_linked,
		 "%s: connection scheduler state should be linked=%u", tc->name,
		 tc->expected_connection_linked);
    }
  return 0;
}

static int
http_test_decode_varint (vlib_main_t *vm)
{
  u8 *p, *end;
  u64 res;

  u8 input1[] = { 0x00, 0xFF };
  p = input1;
  end = p + 1;
  res = http_decode_varint (&p, end);
  HTTP_TEST ((res == 0 && *p == *end), "varint decoded as %lu, expected 0", res);

  u8 input2[] = { 0x25, 0xFF };
  p = input2;
  end = p + 1;
  res = http_decode_varint (&p, end);
  HTTP_TEST ((res == 0x25 && *p == *end), "varint decoded as %lu", res);

  u8 input3[] = { 0x46, 0x65, 0xFF };
  p = input3;
  end = p + 2;
  res = http_decode_varint (&p, end);
  HTTP_TEST ((res == 0x665 && *p == *end), "varint decoded as %lu", res);

  end = p;
  res = http_decode_varint (&p, end);
  HTTP_TEST ((res == HTTP_INVALID_VARINT), "varint decoded is invalid");

  u8 input4[] = { 0x86, 0xAB, 0x65, 0xAD, 0xFF };
  p = input4;
  end = p + 4;
  res = http_decode_varint (&p, end);
  HTTP_TEST ((res == 0x6AB65AD && *p == *end), "varint decoded as %lu", res);

  end = p + 2;
  res = http_decode_varint (&p, end);
  HTTP_TEST ((res == HTTP_INVALID_VARINT), "varint decoded is invalid");

  u8 input5[] = { 0xC0, 0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xFF };
  p = input5;
  end = p + 8;
  res = http_decode_varint (&p, end);
  HTTP_TEST ((res == 0x1234567890ABCD && *p == *end), "varint decoded as %lu", res);

  end = p + 3;
  res = http_decode_varint (&p, end);
  HTTP_TEST ((res == HTTP_INVALID_VARINT), "varint decoded is invalid");

  return 0;
}

typedef struct
{
  const session_cb_vft_t *callbacks;
  session_handle_t handle;
  bool cleanup;
  int rv;
  u8 done;
} http_test_listener_session_call_t;

static void
http_test_listener_session_rpc (void *arg)
{
  http_test_listener_session_call_t *call = arg;
  session_t *s = session_get_from_handle (call->handle);

  if (call->cleanup)
    call->callbacks->session_cleanup_callback (s, SESSION_CLEANUP_SESSION);
  else
    call->rv = call->callbacks->session_accept_callback (s);

  if (call->cleanup || call->rv)
    session_free (session_get_from_handle (call->handle));
  clib_atomic_store_rel_n (&call->done, 1);
}

static int
http_test_listener_session_call (vlib_main_t *vm, const session_cb_vft_t *callbacks,
				 session_handle_t handle, bool cleanup)
{
  http_test_listener_session_call_t call = {
    .callbacks = callbacks,
    .handle = handle,
    .cleanup = cleanup,
  };
  clib_thread_index_t thread_index = session_thread_from_handle (handle);

  if (thread_index == vm->thread_index)
    http_test_listener_session_rpc (&call);
  else
    {
      /* Let the owning worker run the callback, then inspect its pool under
       * the CLI's worker barrier again. */
      session_send_rpc_evt_to_thread (thread_index, http_test_listener_session_rpc, &call);
      vlib_worker_thread_barrier_release (vm);
      while (!clib_atomic_load_acq_n (&call.done))
	vlib_process_suspend (vm, 1e-3);
      vlib_worker_thread_barrier_sync (vm);
    }
  return call.rv;
}

/*
 * Http cleans up its half-open when its app detaches while the transport connects. If the
 * transport's half-open is already past connecting, e.g., tcp failed to connect and deleted its
 * half-open, its connect and half-open cleanup notifications to http are still pending, so http
 * must leave its half-open to them
 */
static int
http_test_ho_cleanup_pending (vlib_main_t *vm)
{
  session_enable_disable_args_t session_args = { .is_en = 1 };
  const transport_proto_vft_t *vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  u32 cl_thread = transport_cl_thread (), ho_hc_index;
  application_t *http_app;
  clib_error_t *error;
  http_worker_t *wrk;
  http_main_t *hm;
  http_ctx_t *ho_hc;
  session_t *ts;
  int result = 1;

  hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  HTTP_TEST (hm != 0, "http_main resolved");
  error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  HTTP_TEST (hm->app_index != APP_INVALID_INDEX, "http app attached");
  http_app = application_get (hm->app_index);

  vlib_worker_thread_barrier_sync (vm);

  /* Transport half-open that failed to connect and was deleted on the ctrl thread */
  ts = session_alloc (cl_thread);
  ts->flags |= SESSION_F_HALF_OPEN;
  ts->session_state = SESSION_STATE_TRANSPORT_DELETED;
  ts->app_wrk_index = application_get_default_worker (http_app)->wrk_index;

  /* Http's half-open for it, of an app worker that's being freed */
  wrk = &hm->wrk[cl_thread];
  pool_get_aligned_zero (wrk->ctx_pool, ho_hc, CLIB_CACHE_LINE_BYTES);
  ho_hc_index = ho_hc - wrk->ctx_pool;
  ho_hc->hc_hc_index = ho_hc_index;
  ho_hc->c_thread_index = cl_thread;
  ho_hc->state = HTTP_CONN_STATE_CONNECTING;
  ho_hc->hc_pa_wrk_index = APP_INVALID_INDEX;
  ho_hc->hc_tc_session_handle = session_handle (ts);
  ts->opaque = ho_hc_index;

  /* Session layer cleans up http's half-open, as the app detaches */
  vft->cleanup_ho (ho_hc_index);
  if (!HTTP_TEST_I (!pool_is_free_index (wrk->ctx_pool, ho_hc_index),
		    "half-open should be left to the transport's notifications"))
    goto done;
  ho_hc = pool_elt_at_index (wrk->ctx_pool, ho_hc_index);
  if (!HTTP_TEST_I (ho_hc->flags & HTTP_CONN_F_NO_APP_SESSION, "half-open should have no app"))
    goto done;

  /* Transport's connect and half-open cleanup notifications free http's half-open */
  http_app->cb_fns.session_connected_callback (hm->app_index, ho_hc_index, 0, SESSION_E_REFUSED);
  http_app->cb_fns.half_open_cleanup_callback (ts);
  if (!HTTP_TEST_I (pool_is_free_index (wrk->ctx_pool, ho_hc_index),
		    "notifications should free the half-open"))
    goto done;
  result = 0;

done:
  if (!pool_is_free_index (wrk->ctx_pool, ho_hc_index))
    pool_put_index (wrk->ctx_pool, ho_hc_index);
  session_free (ts);
  vlib_worker_thread_barrier_release (vm);
  return result;
}

static int
http_test_listener_metadata (vlib_main_t *vm)
{
  session_enable_disable_args_t session_args = { .is_en = 1 };
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  fifo_segment_main_t fsm = {};
  fifo_segment_create_args_t args = {
    .segment_type = SSVM_SEGMENT_PRIVATE,
    .segment_size = 1 << 20,
    .segment_name = "http-listener-metadata",
  };
  const transport_proto_vft_t *vft = &tp_vfts[TRANSPORT_PROTO_HTTP];
  http_listener_metadata_t **metadata = 0;
  session_handle_t *connections = 0,
		   streams[2] = { SESSION_INVALID_HANDLE, SESSION_INVALID_HANDLE };
  session_handle_t listener = SESSION_INVALID_HANDLE, tcp_listener, parent_handle;
  session_cb_vft_t callbacks = {};
  http_main_t *hm;
  http_ctx_t *lhc, *hc;
  session_t *s;
  fifo_segment_t *fs = 0;
  svm_fifo_t *fifo = 0;
  transport_endpt_ext_cfg_t *ext_cfg;
  transport_endpt_cfg_http_t http_cfg = {
    .udp_tunnel_mode = HTTP_UDP_TUNNEL_DGRAM,
    .flags =
      HTTP_ENDPT_CFG_F_TCP_CONNECT_RX_WATERMARK | HTTP_ENDPT_CFG_F_ENABLE_CONNECT_UDP_DRAFT03,
    .h3_alt_svc_port = 8443,
    .tcp_connect_rx_deq_threshold = 16 << 10,
  };
  http_wrk_stats_t saved_stats = {};
  clib_error_t *error;
  u32 lhc_index = SESSION_INVALID_INDEX;
  clib_thread_index_t ti = 0;
  int result = 1;
  u8 stats_saved = 0;

#define METADATA_TEST(_cond, _comment)                                                             \
  do                                                                                               \
    {                                                                                              \
      if (!HTTP_TEST_I ((_cond), _comment))                                                        \
	goto done;                                                                                 \
    }                                                                                              \
  while (0)

  hm = vlib_get_plugin_symbol ("http_plugin.so", "http_main");
  METADATA_TEST (hm != 0, "HTTP main resolved for listener metadata");
  error = vnet_session_enable_disable (vm, &session_args);
  if (error)
    {
      clib_error_report (error);
      return 1;
    }
  callbacks = application_get (hm->app_index)->cb_fns;
  sep.is_ip4 = 1;
  sep.transport_proto = TRANSPORT_PROTO_HTTP;
  sep.app_wrk_index = application_get_default_worker (application_get (hm->app_index))->wrk_index;
  ext_cfg = session_endpoint_add_ext_cfg (&sep, TRANSPORT_ENDPT_EXT_CFG_HTTP, sizeof (http_cfg));
  clib_memcpy (ext_cfg->data, &http_cfg, sizeof (http_cfg));
  fifo_segment_main_init (&fsm, 0);
  METADATA_TEST (!fifo_segment_create (&fsm, &args), "listener metadata test segment allocated");
  fs = fifo_segment_get_segment (&fsm, args.new_segment_indices[0]);
  fifo = fifo_segment_alloc_fifo_w_slice (fs, 0, 4096, FIFO_SEGMENT_TX_FIFO);
  METADATA_TEST (fifo != 0, "listener metadata test FIFO allocated");

  ASSERT (vlib_thread_is_main_w_barrier ());
  s = listen_session_alloc (0, session_type_from_proto_and_ip (TRANSPORT_PROTO_HTTP, 1));
  listener = session_handle (s);
  u32 listener_index = s->session_index;
  lhc_index = vft->start_listen (listener_index, (transport_endpoint_cfg_t *) &sep);
  METADATA_TEST (lhc_index != SESSION_INVALID_INDEX, "HTTP listener created with zero timeout");
  lhc = (http_ctx_t *) vft->get_listener (lhc_index);
  METADATA_TEST (!(lhc->flags & (HTTP_CONN_F_UDP_TUNNEL_DGRAM | HTTP_CONN_F_CONNECT_UDP_DRAFT03)) &&
		   !lhc->hl_metadata_by_thread[0]->h3_alt_svc_port,
		 "zero timeout preserves legacy CONNECT-UDP and Alt-Svc defaults");
  METADATA_TEST (
    (lhc->hl_metadata_by_thread[0]->endpt_flags & HTTP_ENDPT_CFG_F_TCP_CONNECT_RX_WATERMARK) &&
      lhc->hl_metadata_by_thread[0]->tcp_connect_rx_deq_threshold ==
	http_cfg.tcp_connect_rx_deq_threshold,
    "zero timeout allows TCP CONNECT dequeue watermark configuration");
  METADATA_TEST (!vft->stop_listen (lhc_index), "HTTP listener stopped");
  lhc_index = SESSION_INVALID_INDEX;

  http_cfg.timeout = 60;
  clib_memcpy (ext_cfg->data, &http_cfg, sizeof (http_cfg));
  lhc_index = vft->start_listen (listener_index, (transport_endpoint_cfg_t *) &sep);
  METADATA_TEST (lhc_index != SESSION_INVALID_INDEX, "HTTP listener created");
  lhc = (http_ctx_t *) vft->get_listener (lhc_index);
  metadata = vec_dup (lhc->hl_metadata_by_thread);
  METADATA_TEST (vec_len (metadata) == vec_len (hm->wrk), "each HTTP worker has listener metadata");
  tcp_listener =
    session_handle (app_listener_get_session (app_listener_get_w_handle (lhc->hc_tl_handle_tcp)));
  for (u32 i = 0; i < vec_len (metadata); i++)
    {
      METADATA_TEST (metadata[i]->refcnt == 1 && !((uword) metadata[i] % CLIB_CACHE_LINE_BYTES) &&
		       (!i || (metadata[i]->app_name != metadata[0]->app_name &&
			       metadata[i]->h3_alt_svc_port != metadata[0]->h3_alt_svc_port)),
		     "worker metadata has a listener reference and private cache-aligned storage");
      s = session_alloc (i);
      s->listener_handle = tcp_listener;
      s->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_TCP, 1);
      s->tx_fifo = fifo;
      session_handle_t handle = session_handle (s);
      METADATA_TEST (!http_test_listener_session_call (vm, &callbacks, handle, false),
		     "HTTP connection accepted");
      vec_add1 (connections, handle);
      s = session_get_from_handle (connections[i]);
      hc = pool_elt_at_index (hm->wrk[i].ctx_pool, ((http_conn_handle_t) s->opaque).conn_index);
      METADATA_TEST (hc->hc_listener_metadata == metadata[i] && metadata[i]->refcnt == 2 &&
		       hc->app_name == metadata[i]->app_name,
		     "accepted connection references its worker's metadata");
      METADATA_TEST (hc->hc_listener_metadata->endpt_flags == http_cfg.flags,
		     "accepted connection inherits its listener endpoint flags");
      METADATA_TEST (hc->hc_listener_metadata->tcp_connect_rx_deq_threshold ==
		       http_cfg.tcp_connect_rx_deq_threshold,
		     "accepted connection inherits its TCP CONNECT RX dequeue threshold");
    }

  ti = vec_len (hm->wrk) - 1;
  saved_stats = hm->wrk[ti].stats;
  stats_saved = 1;
  parent_handle = connections[ti];
  s = session_get_from_handle (parent_handle);
  /* Reuse the accepted context as a QUIC parent; unidirectional stream
   * acceptance needs no app session or QUIC handshake. */
  s->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
  hc = pool_elt_at_index (hm->wrk[ti].ctx_pool, ((http_conn_handle_t) s->opaque).conn_index);
  hc->version = HTTP_VERSION_3;
  hc->hc_parent_req_index = SESSION_INVALID_INDEX;
  for (u32 i = 0; i < ARRAY_LEN (streams); i++)
    {
      s = session_alloc (ti);
      s->listener_handle = parent_handle;
      s->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_QUIC, 1);
      s->flags = SESSION_F_STREAM | SESSION_F_UNIDIRECTIONAL;
      s->tx_fifo = fifo;
      session_handle_t handle = session_handle (s);
      METADATA_TEST (!http_test_listener_session_call (vm, &callbacks, handle, false),
		     "HTTP/3 stream accepted");
      streams[i] = handle;
      METADATA_TEST (metadata[ti]->refcnt == 3, "HTTP/3 stream owns an independent reference");
      if (!i)
	{
	  METADATA_TEST (!vft->stop_listen (lhc_index),
			 "HTTP listener stopped with live connections");
	  lhc_index = SESSION_INVALID_INDEX;
	  METADATA_TEST (metadata[ti]->refcnt == 2, "unlisten drops only the listener reference");
	}
    }

  http_test_listener_session_call (vm, &callbacks, parent_handle, true);
  connections[ti] = SESSION_INVALID_HANDLE;
  METADATA_TEST (metadata[ti]->refcnt == 2, "streams retain metadata after parent cleanup");
  for (u32 i = 0; i < ARRAY_LEN (streams); i++)
    {
      s = session_get_from_handle (streams[i]);
      hc = pool_elt_at_index (hm->wrk[ti].ctx_pool, ((http_conn_handle_t) s->opaque).conn_index);
      METADATA_TEST (
	vec_is_equal (hc->app_name, application_get (hm->app_index)->name) &&
	  vec_len (hc->hc_h3_alt_svc_port) == sizeof ("h3=\":8443\"") - 1 &&
	  !memcmp (hc->hc_h3_alt_svc_port, "h3=\":8443\"", sizeof ("h3=\":8443\"") - 1),
	"server name and Alt-Svc remain valid after unlisten and parent cleanup");
      http_test_listener_session_call (vm, &callbacks, streams[i], true);
      streams[i] = SESSION_INVALID_HANDLE;
    }
  result = 0;

done:
  for (u32 i = 0; i < ARRAY_LEN (streams); i++)
    if (streams[i] != SESSION_INVALID_HANDLE)
      http_test_listener_session_call (vm, &callbacks, streams[i], true);
  for (u32 i = 0; i < vec_len (connections); i++)
    if (connections[i] != SESSION_INVALID_HANDLE)
      http_test_listener_session_call (vm, &callbacks, connections[i], true);
  if (lhc_index != SESSION_INVALID_INDEX)
    vft->stop_listen (lhc_index);
  if (listener != SESSION_INVALID_HANDLE)
    listen_session_free (session_get_from_handle (listener));
  if (stats_saved)
    hm->wrk[ti].stats = saved_stats;
  if (fifo)
    fifo_segment_free_fifo (fs, fifo);
  if (fs)
    fifo_segment_delete (&fsm, fs);
  session_endpoint_free_ext_cfgs (&sep);
  vec_free (args.new_segment_indices);
  vec_free (connections);
  vec_free (metadata);
  return result;
#undef METADATA_TEST
}

static int
http_test_reply_framing (vlib_main_t *vm)
{
  const struct
  {
    const char *name;
    http_req_method_t method;
    http_status_code_t status;
    http_msg_data_type_t type;
    u64 body_len;
    http_req_flags_t flags;
    u8 valid;
    http_reply_framing_t expected;
  } cases[] = {
    { "fixed GET", HTTP_REQ_GET, HTTP_STATUS_OK, HTTP_MSG_DATA_INLINE, 42, 0, 1, { 1, 0, 1 } },
    { "empty GET", HTTP_REQ_GET, HTTP_STATUS_OK, HTTP_MSG_DATA_INLINE, 0, 0, 1, { 0, 0, 1 } },
    { "streamed GET", HTTP_REQ_GET, HTTP_STATUS_OK, HTTP_MSG_DATA_STREAMING, 0, 0, 1, { 1, 1, 0 } },
    { "pointer GET", HTTP_REQ_GET, HTTP_STATUS_OK, HTTP_MSG_DATA_PTR, 42, 0, 1, { 1, 0, 1 } },
    { "fixed HEAD", HTTP_REQ_HEAD, HTTP_STATUS_OK, HTTP_MSG_DATA_INLINE, 42, 0, 1, { 0, 0, 1 } },
    { "empty HEAD", HTTP_REQ_HEAD, HTTP_STATUS_OK, HTTP_MSG_DATA_INLINE, 0, 0, 1, { 0, 0, 1 } },
    { "pointer HEAD", HTTP_REQ_HEAD, HTTP_STATUS_OK, HTTP_MSG_DATA_PTR, 42, 0, 1, { 0, 0, 1 } },
    { "large HEAD",
      HTTP_REQ_HEAD,
      HTTP_STATUS_OK,
      HTTP_MSG_DATA_PTR,
      CLIB_U64_MAX - 1,
      0,
      1,
      { 0, 0, 1 } },
    { "maximum HEAD",
      HTTP_REQ_HEAD,
      HTTP_STATUS_OK,
      HTTP_MSG_DATA_INLINE,
      CLIB_U64_MAX,
      0,
      1,
      { 0, 0, 1 } },
    { "maximum pointer HEAD 304",
      HTTP_REQ_HEAD,
      HTTP_STATUS_NOT_MODIFIED,
      HTTP_MSG_DATA_PTR,
      CLIB_U64_MAX,
      0,
      1,
      { 0, 0, 1 } },
    { "unknown HEAD",
      HTTP_REQ_HEAD,
      HTTP_STATUS_OK,
      HTTP_MSG_DATA_STREAMING,
      0,
      0,
      1,
      { 0, 0, 0 } },
    { "unknown HEAD 304",
      HTTP_REQ_HEAD,
      HTTP_STATUS_NOT_MODIFIED,
      HTTP_MSG_DATA_STREAMING,
      0,
      0,
      1,
      { 0, 0, 0 } },
    { "fixed HEAD 304",
      HTTP_REQ_HEAD,
      HTTP_STATUS_NOT_MODIFIED,
      HTTP_MSG_DATA_INLINE,
      42,
      0,
      1,
      { 0, 0, 1 } },
    { "pointer HEAD 304",
      HTTP_REQ_HEAD,
      HTTP_STATUS_NOT_MODIFIED,
      HTTP_MSG_DATA_PTR,
      42,
      0,
      1,
      { 0, 0, 1 } },
    { "fixed GET 304",
      HTTP_REQ_GET,
      HTTP_STATUS_NOT_MODIFIED,
      HTTP_MSG_DATA_INLINE,
      42,
      0,
      1,
      { 0, 0, 1 } },
    { "streamed GET 304",
      HTTP_REQ_GET,
      HTTP_STATUS_NOT_MODIFIED,
      HTTP_MSG_DATA_STREAMING,
      0,
      0,
      0,
      {} },
    { "HEAD 204",
      HTTP_REQ_HEAD,
      HTTP_STATUS_NO_CONTENT,
      HTTP_MSG_DATA_INLINE,
      0,
      0,
      1,
      { 0, 0, 0 } },
    { "unknown HEAD 204",
      HTTP_REQ_HEAD,
      HTTP_STATUS_NO_CONTENT,
      HTTP_MSG_DATA_STREAMING,
      0,
      0,
      1,
      { 0, 0, 0 } },
    { "GET 204", HTTP_REQ_GET, HTTP_STATUS_NO_CONTENT, HTTP_MSG_DATA_INLINE, 0, 0, 1, { 0, 0, 0 } },
    { "nonempty GET 204",
      HTTP_REQ_GET,
      HTTP_STATUS_NO_CONTENT,
      HTTP_MSG_DATA_INLINE,
      42,
      0,
      0,
      {} },
    { "nonempty HEAD 204",
      HTTP_REQ_HEAD,
      HTTP_STATUS_NO_CONTENT,
      HTTP_MSG_DATA_INLINE,
      42,
      0,
      0,
      {} },
    { "streamed GET 204",
      HTTP_REQ_GET,
      HTTP_STATUS_NO_CONTENT,
      HTTP_MSG_DATA_STREAMING,
      0,
      0,
      0,
      {} },
    { "GET 205",
      HTTP_REQ_GET,
      HTTP_STATUS_RESET_CONTENT,
      HTTP_MSG_DATA_INLINE,
      0,
      0,
      1,
      { 0, 0, 1 } },
    { "nonempty GET 205",
      HTTP_REQ_GET,
      HTTP_STATUS_RESET_CONTENT,
      HTTP_MSG_DATA_INLINE,
      42,
      0,
      0,
      {} },
    { "streamed GET 205",
      HTTP_REQ_GET,
      HTTP_STATUS_RESET_CONTENT,
      HTTP_MSG_DATA_STREAMING,
      0,
      0,
      0,
      {} },
    { "informational",
      HTTP_REQ_GET,
      HTTP_STATUS_EARLY_HINTS,
      HTTP_MSG_DATA_INLINE,
      0,
      0,
      1,
      { 0, 0, 0 } },
    { "nonempty informational",
      HTTP_REQ_HEAD,
      HTTP_STATUS_EARLY_HINTS,
      HTTP_MSG_DATA_INLINE,
      42,
      0,
      0,
      {} },
    { "streamed informational",
      HTTP_REQ_HEAD,
      HTTP_STATUS_EARLY_HINTS,
      HTTP_MSG_DATA_STREAMING,
      0,
      0,
      0,
      {} },
    { "nonzero unknown length",
      HTTP_REQ_HEAD,
      HTTP_STATUS_OK,
      HTTP_MSG_DATA_STREAMING,
      42,
      0,
      0,
      {} },
    { "CONNECT",
      HTTP_REQ_CONNECT,
      HTTP_STATUS_OK,
      HTTP_MSG_DATA_INLINE,
      0,
      HTTP_REQ_F_IS_TUNNEL,
      1,
      { 0, 0, 0 } },
    { "CONNECT 201",
      HTTP_REQ_CONNECT,
      HTTP_STATUS_CREATED,
      HTTP_MSG_DATA_PTR,
      0,
      HTTP_REQ_F_IS_TUNNEL,
      1,
      { 0, 0, 0 } },
    { "CONNECT-UDP",
      HTTP_REQ_CONNECT_UDP,
      HTTP_STATUS_SWITCHING_PROTOCOLS,
      HTTP_MSG_DATA_INLINE,
      0,
      HTTP_REQ_F_IS_TUNNEL,
      1,
      { 0, 0, 0 } },
    { "streamed CONNECT",
      HTTP_REQ_CONNECT,
      HTTP_STATUS_OK,
      HTTP_MSG_DATA_STREAMING,
      0,
      HTTP_REQ_F_IS_TUNNEL,
      0,
      {} },
    { "nonempty CONNECT",
      HTTP_REQ_CONNECT,
      HTTP_STATUS_OK,
      HTTP_MSG_DATA_INLINE,
      42,
      HTTP_REQ_F_IS_TUNNEL,
      0,
      {} },
    { "failed CONNECT",
      HTTP_REQ_CONNECT,
      HTTP_STATUS_BAD_GATEWAY,
      HTTP_MSG_DATA_INLINE,
      42,
      HTTP_REQ_F_IS_TUNNEL,
      1,
      { 1, 0, 1 } },
    { "streamed failed CONNECT",
      HTTP_REQ_CONNECT,
      HTTP_STATUS_BAD_GATEWAY,
      HTTP_MSG_DATA_STREAMING,
      0,
      HTTP_REQ_F_IS_TUNNEL,
      1,
      { 1, 1, 0 } },
  };

  static const u16 status_codes[] = {
#define _(c, s, str) [HTTP_STATUS_##s] = c,
    foreach_http_status_code
#undef _
  };
  void (*serialize[2]) (u8 *, u32, hpack_response_control_data_t *, u8 **);
  http2_error_t (*parse_h2) (u8 *, u32, u8 *, u32, hpack_response_control_data_t *,
			     http_field_line_t **, hpack_dynamic_table_t *);
  http3_error_t (*parse_h3) (u8 *, u32, u8 *, u32, hpack_response_control_data_t *,
			     http_field_line_t **, qpack_decoder_ctx_t *);
  void (*table_init) (hpack_dynamic_table_t *, u32);
  void (*table_free) (hpack_dynamic_table_t *);
  serialize[0] = vlib_get_plugin_symbol ("http_plugin.so", "hpack_serialize_response");
  serialize[1] = vlib_get_plugin_symbol ("http_plugin.so", "qpack_serialize_response");
  parse_h2 = vlib_get_plugin_symbol ("http_plugin.so", "hpack_parse_response");
  parse_h3 = vlib_get_plugin_symbol ("http_plugin.so", "qpack_parse_response");
  table_init = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_init");
  table_free = vlib_get_plugin_symbol ("http_plugin.so", "hpack_dynamic_table_free");

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      http_ctx_t req = { .method = cases[i].method, .req_flags = cases[i].flags };
      http_msg_t msg = {
	.type = HTTP_MSG_REPLY,
	.code = cases[i].status,
	.data = { .type = cases[i].type, .body_len = cases[i].body_len },
      };
      http_reply_framing_t framing;
      int rv = http_reply_get_framing (&req, &msg, &framing);

      HTTP_TEST ((rv == 0) == cases[i].valid, "%s: validity", cases[i].name);
      if (cases[i].valid)
	HTTP_TEST (framing.has_body == cases[i].expected.has_body &&
		     framing.streaming == cases[i].expected.streaming &&
		     framing.send_content_length == cases[i].expected.send_content_length,
		   "%s: payload and Content-Length framing", cases[i].name);
      HTTP_TEST (msg.data.body_len == cases[i].body_len && msg.data.type == cases[i].type &&
		   msg.code == cases[i].status,
		 "%s: message metadata preserved", cases[i].name);

      if (cases[i].valid && cases[i].method == HTTP_REQ_HEAD)
	for (u32 qpack = 0; qpack < 2; qpack++)
	  {
	    u8 *encoded = 0, *expected = format (0, "%llu", msg.data.body_len);
	    u8 decoded_headers[512];
	    http_field_line_t *headers = 0;
	    hpack_response_control_data_t decoded;
	    hpack_response_control_data_t control_data = {
	      .sc = msg.code,
	      .content_len = msg.data.body_len,
	      .send_content_length = framing.send_content_length,
	      .server_name = (u8 *) "http unit tests",
	      .server_name_len = sizeof ("http unit tests") - 1,
	      .date = (u8 *) "Mon, 21 Oct 2013 20:13:21 GMT",
	      .date_len = sizeof ("Mon, 21 Oct 2013 20:13:21 GMT") - 1,
	    };
	    hpack_dynamic_table_t table;
	    qpack_decoder_ctx_t decoder = {};
	    table_init (&table, 4096);
	    serialize[qpack](0, 0, &control_data, &encoded);
	    u32 parse_rv = qpack ?
			     parse_h3 (encoded, vec_len (encoded), decoded_headers,
				       sizeof (decoded_headers), &decoded, &headers, &decoder) :
			     parse_h2 (encoded, vec_len (encoded), decoded_headers,
				       sizeof (decoded_headers), &decoded, &headers, &table);
	    u8 ok = parse_rv == (qpack ? HTTP3_ERROR_NO_ERROR : HTTP2_ERROR_NO_ERROR) &&
		    decoded.wire_status == status_codes[msg.code] &&
		    (decoded.content_len_header_index != (uword) ~0) == framing.send_content_length;
	    if (ok && framing.send_content_length)
	      {
		http_field_line_t *field =
		  vec_elt_at_index (headers, decoded.content_len_header_index);
		ok = field->value_len == vec_len (expected) &&
		     !memcmp (decoded.headers + field->value_offset, expected, vec_len (expected));
	      }
	    table_free (&table);
	    vec_free (encoded);
	    vec_free (expected);
	    vec_free (headers);
	    HTTP_TEST (ok, "%s: %s serializes Content-Length presence and full u64 value",
		       cases[i].name, qpack ? "QPACK" : "HPACK");
	  }
    }
  return 0;
}

static clib_error_t *
test_http_command_fn (vlib_main_t *vm, unformat_input_t *input,
		      vlib_cli_command_t *cmd)
{
  int res = 0;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "reply-framing"))
	res = http_test_reply_framing (vm);
      else if (unformat (input, "parse-authority"))
	res = http_test_parse_authority (vm);
      else if (unformat (input, "path-iter"))
	res = http_test_path_iter (vm);
      else if (unformat (input, "parse-masque-host-port"))
	res = http_test_parse_masque_host_port (vm);
      else if (unformat (input, "udp-payload-datagram"))
	res = http_test_udp_payload_datagram (vm);
      else if (unformat (input, "empty-udp-tunnel-tx"))
	res = http_test_empty_udp_tunnel_tx (vm);
      else if (unformat (input, "token-is-case"))
	res = http_test_http_token_is_case (vm);
      else if (unformat (input, "header-table"))
	res = http_test_http_header_table (vm);
      else if (unformat (input, "hpack-too-large"))
	res = http_test_hpack_too_large (vm);
      else if (unformat (input, "hpack"))
	res = http_test_hpack (vm);
      else if (unformat (input, "h2-frame"))
	res = http_test_h2_frame (vm);
      else if (unformat (input, "h2-capsule-rx"))
	res = http_test_capsule_rx (vm);
      else if (unformat (input, "h2-discarded-capsule-credit"))
	res = http_test_h2_capsule_rx_credit (vm);
      else if (unformat (input, "h2-window-update-scheduling"))
	res = http_test_h2_window_update_scheduling (vm);
      else if (unformat (input, "h2-data-scheduling"))
	res = http_test_h2_data_scheduling (vm);
      else if (unformat (input, "h2-continuation-scheduling"))
	res = http_test_h2_continuation_scheduling (vm);
      else if (unformat (input, "h2-app-cancel-close"))
	res = http_test_h2_app_cancel_close (vm);
      else if (unformat (input, "h2-transport-cleanup"))
	res = http_test_h2_transport_cleanup (vm);
      else if (unformat (input, "h3-streaming-lifecycle"))
	res = http_test_h3_streaming_lifecycle (vm);
      else if (unformat (input, "h3-goaway"))
	res = http_test_h3_goaway (vm);
      else if (unformat (input, "h3-app-conn-reset"))
	res = http_test_h3_app_conn_reset (vm);
      else if (unformat (input, "qpack"))
	res = http_test_qpack (vm);
      else if (unformat (input, "trailers"))
	res = http_test_trailers (vm);
      else if (unformat (input, "h3-frame"))
	res = http_test_h3_frame (vm);
      else if (unformat (input, "lookup-header-name"))
	res = http_test_http_lookup_header_name (vm);
      else if (unformat (input, "headers-rx-to-tx"))
	res = http_test_http_headers_rx_to_tx (vm);
      else if (unformat (input, "custom-header-name-len"))
	res = http_test_custom_header_name_len (vm);
      else if (unformat (input, "parse-content-length"))
	res = http_test_parse_content_length (vm);
      else if (unformat (input, "decode-chunked"))
	res = http_test_decode_chunked (vm);
      else if (unformat (input, "encode-u64-decimal"))
	res = http_test_encode_u64_decimal (vm);
      else if (unformat (input, "rx-publication"))
	res = http_test_rx_publication (vm);
      else if (unformat (input, "streaming-lifecycle"))
	res = http_test_streaming_lifecycle (vm);
      else if (unformat (input, "http1-reply-close"))
	res = http_test_http1_reply_close (vm);
      else if (unformat (input, "http1-request-rx-retry"))
	res = http_test_http1_message_rx_retries (vm, false);
      else if (unformat (input, "http1-reply-rx-retry"))
	res = http_test_http1_message_rx_retries (vm, true);
      else if (unformat (input, "http1-body-rx-retry"))
	res = http_test_http1_rx_retry (vm, HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA);
      else if (unformat (input, "http1-chunked-rx-retry"))
	res = http_test_http1_rx_retry (vm, HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA);
      else if (unformat (input, "http1-tunnel-rx-retry"))
	res = http_test_http1_rx_retry (vm, HTTP_REQ_STATE_TUNNEL);
      else if (unformat (input, "http1-udp-tunnel-rx-retry"))
	res = http_test_http1_rx_retry (vm, HTTP_REQ_STATE_UDP_TUNNEL) ||
	      http_test_http1_rx_retry (vm, HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03);
      else if (unformat (input, "decode-varint"))
	res = http_test_decode_varint (vm);
      else if (unformat (input, "listener-metadata"))
	res = http_test_listener_metadata (vm);
      else if (unformat (input, "ho-cleanup-pending"))
	res = http_test_ho_cleanup_pending (vm);
      else if (unformat (input, "all"))
	{
	  if ((res = http_test_reply_framing (vm)))
	    goto done;
	  if ((res = http_test_listener_metadata (vm)))
	    goto done;
	  if ((res = http_test_ho_cleanup_pending (vm)))
	    goto done;
	  if ((res = http_test_rx_publication (vm)))
	    goto done;
	  if ((res = http_test_streaming_lifecycle (vm)))
	    goto done;
	  if ((res = http_test_http1_reply_close (vm)))
	    goto done;
	  if ((res = http_test_http1_message_rx_retries (vm, false)))
	    goto done;
	  if ((res = http_test_http1_message_rx_retries (vm, true)))
	    goto done;
	  if ((res = http_test_http1_rx_retry (vm, HTTP_REQ_STATE_TRANSPORT_IO_MORE_DATA)))
	    goto done;
	  if ((res =
		 http_test_http1_rx_retry (vm, HTTP_REQ_STATE_TRANSPORT_IO_MORE_STREAMING_DATA)))
	    goto done;
	  if ((res = http_test_http1_rx_retry (vm, HTTP_REQ_STATE_TUNNEL)))
	    goto done;
	  if ((res = http_test_http1_rx_retry (vm, HTTP_REQ_STATE_UDP_TUNNEL)))
	    goto done;
	  if ((res = http_test_http1_rx_retry (vm, HTTP_REQ_STATE_UDP_TUNNEL_DRAFT03)))
	    goto done;
	  if ((res = http_test_decode_varint (vm)))
	    goto done;
	  if ((res = http_test_parse_authority (vm)))
	    goto done;
	  if ((res = http_test_path_iter (vm)))
	    goto done;
	  if ((res = http_test_parse_masque_host_port (vm)))
	    goto done;
	  if ((res = http_test_udp_payload_datagram (vm)))
	    goto done;
	  if ((res = http_test_empty_udp_tunnel_tx (vm)))
	    goto done;
	  if ((res = http_test_http_token_is_case (vm)))
	    goto done;
	  if ((res = http_test_http_header_table (vm)))
	    goto done;
	  if ((res = http_test_hpack (vm)))
	    goto done;
	  if ((res = http_test_hpack_too_large (vm)))
	    goto done;
	  if ((res = http_test_h2_frame (vm)))
	    goto done;
	  if ((res = http_test_capsule_rx (vm)))
	    goto done;
	  if ((res = http_test_h2_capsule_rx_credit (vm)))
	    goto done;
	  if ((res = http_test_h2_window_update_scheduling (vm)))
	    goto done;
	  if ((res = http_test_h2_data_scheduling (vm)))
	    goto done;
	  if ((res = http_test_h2_continuation_scheduling (vm)))
	    goto done;
	  if ((res = http_test_h2_app_cancel_close (vm)))
	    goto done;
	  if ((res = http_test_h2_transport_cleanup (vm)))
	    goto done;
	  if ((res = http_test_h3_streaming_lifecycle (vm)))
	    goto done;
	  if ((res = http_test_h3_goaway (vm)))
	    goto done;
	  if ((res = http_test_h3_app_conn_reset (vm)))
	    goto done;
	  if ((res = http_test_qpack (vm)))
	    goto done;
	  if ((res = http_test_trailers (vm)))
	    goto done;
	  if ((res = http_test_h3_frame (vm)))
	    goto done;
	  if ((res = http_test_http_lookup_header_name (vm)))
	    goto done;
	  if ((res = http_test_http_headers_rx_to_tx (vm)))
	    goto done;
	  if ((res = http_test_custom_header_name_len (vm)))
	    goto done;
	  if ((res = http_test_parse_content_length (vm)))
	    goto done;
	  if ((res = http_test_decode_chunked (vm)))
	    goto done;
	  if ((res = http_test_encode_u64_decimal (vm)))
	    goto done;
	}
      else
	return clib_error_return (0, "unknown input `%U'", format_unformat_error, input);
    }

done:
  if (res)
    return clib_error_return (0, "FAILED");

  vlib_cli_output (vm, "SUCCESS");
  return 0;
}

VLIB_CLI_COMMAND (test_http_command) = {
  .path = "test http",
  .short_help = "http unit tests",
  .function = test_http_command_fn,
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "HTTP - Unit Test",
  .default_disabled = 1,
};
