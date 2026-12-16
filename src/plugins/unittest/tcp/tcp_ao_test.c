/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Unit tests of TCP-AO: the test vectors of RFC 9235, and connections between
   two applications */

#include <vnet/tcp/tcp.h>
#include <vnet/tcp/tcp_inlines.h>
#include <unittest/session/test_session_helpers.h>
#include <unittest/tcp/tcp_e2e_helpers.h>
#include <unittest/tcp/tcp_ao_test.h>

#define TCP_AO_TEST(_cond, _comment, _args...)                                                     \
  ({                                                                                               \
    int _ok = (_cond);                                                                             \
    if (!_ok)                                                                                      \
      fformat (stderr, "FAIL:%d: " _comment "\n", __LINE__, ##_args);                              \
    _ok;                                                                                           \
  })

/* the KeyIDs of the client of RFC 9235, the server has them swapped */
#define TCP_AO_TEST_CLIENT_SEND_ID 61
#define TCP_AO_TEST_CLIENT_RECV_ID 84

/* RFC 9235: the ISNs of the client and the server of each section */
static const u32 tcp_ao_test_isns[][2] = {
  { 0xfbfbab5a, 0x11c14261 }, /* 4.1 */
  { 0xcb0efbee, 0xacd5b5e1 }, /* 4.2 */
  { 0x787a1ddf, 0xfadd6de9 }, /* 5.1 */
  { 0x389bed71, 0xd3844a6f }, /* 5.2 */
  { 0x176a833f, 0x3f51994b }, /* 6.1 */
  { 0x020c1e69, 0xeba3734d }, /* 6.2 */
  { 0x193cccec, 0xa6744ecb }, /* 7.1 */
  { 0xb01da74a, 0xa6246145 }, /* 7.2 */
};

/* RFC 9235: the SYN, the SYN-ACK and the first data segment of each section */
static const char *tcp_ao_test_packets[] = {
  /* 4.1.1 */
  "45e0004cdd0f4000ff06bf6b0a0b0c0dac1b1c1de9d700b3fbfbab5a00000000"
  "e002ffffcac40000020405b4010303080402080a00155ab7000000001d103d54"
  "2ee437c6f8ede6d7c4d602e7",
  /* 4.1.2 */
  "45e0004c65064000ff063775ac1b1c1d0a0b0c0d00b3e9d711c14261fbfbab5b"
  "e012ffff37760000020405b4010303080402080a84a50beb00155ab71d10543d"
  "eeab0fe24c3010815116b3be",
  /* 4.1.3 */
  "45e0008736a14000ff06659f0a0b0c0dac1b1c1de9d700b3fbfbab5b11c14262"
  "c0180104a16200000101080a00155ac184a50beb1d103d547064cf998cc6c315"
  "c2c2e2bfffffffffffffffffffffffffffffffff00430104dabf00b40a0b0c0d"
  "260206010400010001020280000202020002024200020641040000dabf020840"
  "06006400010100",
  /* 4.2.1 */
  "45e0004c53994000ff0648e20a0b0c0dac1b1c1dff1200b3cb0efbee00000000"
  "e002ffff541f0000020405b4010303080402080a00024cce000000001d103d54"
  "80af3cfeb85368937b8f9ec2",
  /* 4.2.2 */
  "45e0004c32844000ff0669f7ac1b1c1d0a0b0c0d00b3ff12acd5b5e1cb0efbef"
  "e012ffff388e0000020405b4010303080402080a576772f300024cce1d10543d"
  "09306f9acea63a8c68cb9a70",
  /* 4.2.3 */
  "45e00087a8f54000ff06f34a0a0b0c0dac1b1c1dff1200b3cb0efbefacd5b5e2"
  "c01801046c4500000101080a00024cce576772f31d103d54710608cc696c03a2"
  "71c93aa5ffffffffffffffffffffffffffffffff00430104dabf00b40a0b0c0d"
  "260206010400010001020280000202020002024200020641040000dabf020840"
  "06006400010100",
  /* 5.1.1 */
  "45e0004c7b9f4000ff0620dc0a0b0c0dac1b1c1dc4fa00b3787a1ddf00000000"
  "e002ffff5a0f0000020405b4010303080402080a00017ed0000000001d103d54"
  "e477e99c8040765498e55091",
  /* 5.1.2 */
  "45e0004c4bad4000ff0650ceac1b1c1d0a0b0c0d00b3c4fafadd6de9787a1de0"
  "e012fffff3f20000020405b4010303080402080a93f4e9e800017ed01d10543d"
  "d6ada7bc4cdd536d1769db5f",
  /* 5.1.3 */
  "45e00087fb4f4000ff06a0f00a0b0c0dac1b1c1dc4fa00b3787a1de0fadd6dea"
  "c0180104950500000101080a00017ed093f4e9e81d103d5477412742fa4dc433"
  "eff0973effffffffffffffffffffffffffffffff00430104dabf00b40a0b0c0d"
  "260206010400010001020280000202020002024200020641040000dabf020840"
  "06006400010100",
  /* 5.2.1 */
  "45e0004cf22e4000ff06aa4c0a0b0c0dac1b1c1dda1c00b3389bed7100000000"
  "e002ffff70bf0000020405b4010303080402080a000185e1000000001d103d54"
  "c44e60cb31f7c0b1de3d2749",
  /* 5.2.2 */
  "45e0004c6cc04000ff062fbbac1b1c1d0a0b0c0d00b3da1cd3844a6f389bed72"
  "e012ffffe4450000020405b4010303080402080ace459838000185e11d10543d"
  "3a6abb207e49b1be7136db90",
  /* 5.2.3 */
  "45e00087ee914000ff06adae0a0b0c0dac1b1c1dda1c00b3389bed72d3844a70"
  "c0180104885100000101080a000185e1ce4598381d103d547585e9e9d5c3ec85"
  "7b96f837ffffffffffffffffffffffffffffffff00430104dabf00b40a0b0c0d"
  "260206010400010001020280000202020002024200020641040000dabf020840"
  "06006400010100",
  /* 6.1.1 */
  "6e0891dc00380640fd000000000000000000000000000001fd00000000000000"
  "0000000000000002f7e400b3176a833f00000000e002ffff47210000020405a0"
  "010303080402080a0041d087000000001d103d549033ec3d7334b64c5edd039f",
  /* 6.1.2 */
  "6e01009e00380640fd000000000000000000000000000002fd00000000000000"
  "000000000000000100b3f7e43f51994b176a8340e012ffffbfec0000020405a0"
  "010303080402080abd33129b0041d0871d10543df1cba346c3526163f71f1f55",
  /* 6.1.3 */
  "6e0891dc00730640fd000000000000000000000000000001fd00000000000000"
  "0000000000000002f7e400b3176a83403f51994cc0180100329c00000101080a"
  "0041d091bd33129b1d103d54bf0805feb4ac7b163d6fcdf2ffffffffffffffff"
  "ffffffffffffffff00430104fde800b401010179260206010400010001020280"
  "000202020002024200020641040000fde802084006006400010100",
  /* 6.2.1 */
  "6e078fcd00380640fd000000000000000000000000000001fd00000000000000"
  "0000000000000002c6cd00b3020c1e6900000000e002ffffa41a0000020405a0"
  "010303080402080a009db95b000000001d103d54885698b0530ed4d5a15f8346",
  /* 6.2.2 */
  "6e0a7e1f00380640fd000000000000000000000000000002fd00000000000000"
  "000000000000000100b3c6cdeba3734d020c1e6ae012ffff774d0000020405a0"
  "010303080402080a5ec99b70009db95b1d10543d3c546bad9743f12df8b8010d",
  /* 6.2.3 */
  "6e078fcd00730640fd000000000000000000000000000001fd00000000000000"
  "0000000000000002c6cd00b3020c1e6aeba3734ec018010083e600000101080a"
  "009db9655ec99b701d103d5448bd093b1924e001192f5bf0ffffffffffffffff"
  "ffffffffffffffff00430104fde800b401010179260206010400010001020280"
  "000202020002024200020641040000fde802084006006400010100",
  /* 7.1.1 */
  "6e04a70600380640fd000000000000000000000000000001fd00000000000000"
  "0000000000000002f85a00b3193cccec00000000e002ffffde5d0000020405a0"
  "010303080402080a13e4ab99000000001d103d5459b588107481ac6dc3927040",
  /* 7.1.2 */
  "6e06152000380640fd000000000000000000000000000002fd00000000000000"
  "000000000000000100b3f85aa6744ecb193cccede012ffffeabb0000020405a0"
  "010303080402080a71daabc813e4ab991d10543ddc2843a84e78a6bcfdc5ed80",
  /* 7.1.3 */
  "6e04a70600730640fd000000000000000000000000000001fd00000000000000"
  "0000000000000002f85a00b3193ccceda6744eccc0180100328000000101080a"
  "13e4aba371daabc81d103d547b6a455c0d4f5f01835baab3ffffffffffffffff"
  "ffffffffffffffff00430104fde800b401010179260206010400010001020280"
  "000202020002024200020641040000fde802084006006400010100",
  /* 7.2.1 */
  "6e093d7600380640fd000000000000000000000000000001fd00000000000000"
  "0000000000000002f28800b3b01da74a00000000e002ffff75ff0000020405a0"
  "010303080402080a14275b3b000000001d103d543d45b4342de8bb1530847898",
  /* 7.2.2 */
  "6e0c600a00380640fd000000000000000000000000000002fd00000000000000"
  "000000000000000100b3f288a6246145b01da74be012ffffa70c0000020405a0"
  "010303080402080a1782245b14275b3b1d10543d1d01f6c87c6f93acffa9d4b5",
  /* 7.2.3 */
  "6e093d7600730640fd000000000000000000000000000001fd00000000000000"
  "0000000000000002f28800b3b01da74ba6246146c0180100c36d00000101080a"
  "14275b4f1782245b1d103d54290cf414ccb47a333276e7f8ffffffffffffffff"
  "ffffffffffffffff00430104fde800b401010179260206010400010001020280"
  "000202020002024200020641040000fde802084006006400010100",
};

static transport_ao_key_t
tcp_ao_test_key (u8 send_id, u8 recv_id, transport_ao_alg_t alg, const char *secret, u8 flags)
{
  transport_ao_key_t key = {
    .is_ip4 = 1,
    .send_id = send_id,
    .recv_id = recv_id,
    .alg = alg,
    .flags = flags,
    .key_len = strlen (secret),
  };

  clib_memcpy (key.key, secret, key.key_len);
  return key;
}

/* the key for the peers of the IPv4 prefix, the address is in host order */
static transport_ao_key_t
tcp_ao_test_key_for (transport_ao_key_t key, u32 addr, u8 len)
{
  key.peer.ip4.as_u32 = clib_host_to_net_u32 (addr);
  key.peer_len = len;
  return key;
}

/* The connection of a side of a segment of RFC 9235, the receiver or the
   sender, without keys */
static tcp_connection_t *
tcp_ao_test_vector_tc (u8 *pkt, u32 section, u32 n, int is_sender)
{
  tcp_connection_t *tc = clib_mem_alloc_aligned (sizeof (*tc), CLIB_CACHE_LINE_BYTES);
  u8 is_ip4 = pkt[0] >> 4 == 4, from_client = n != 1, is_client = from_client == is_sender;
  u32 ip_hlen = is_ip4 ? (pkt[0] & 0xf) << 2 : sizeof (ip6_header_t), alen = is_ip4 ? 4 : 16;
  u8 *src = pkt + (is_ip4 ? 12 : 8), *dst = src + alen;
  tcp_header_t *th = (tcp_header_t *) (pkt + ip_hlen);

  *tc = (tcp_connection_t) {
    .c_is_ip4 = is_ip4,
    .c_lcl_port = is_sender ? th->src_port : th->dst_port,
    .c_rmt_port = is_sender ? th->dst_port : th->src_port,
    .iss = tcp_ao_test_isns[section][!is_client],
    .irs = tcp_ao_test_isns[section][is_client],
    .rcv_nxt = clib_net_to_host_u32 (th->seq_number),
    .snd_una = clib_net_to_host_u32 (th->seq_number),
  };
  clib_memcpy (tc->c_lcl_ip.as_u8 + (is_ip4 ? 12 : 0), is_sender ? src : dst, alen);
  clib_memcpy (tc->c_rmt_ip.as_u8 + (is_ip4 ? 12 : 0), is_sender ? dst : src, alen);

  if (n == 2)
    tc->state = TCP_STATE_ESTABLISHED;
  else if (n == 0)
    tc->state = is_sender ? TCP_STATE_SYN_SENT : TCP_STATE_SYN_RCVD;
  else
    tc->state = is_sender ? TCP_STATE_SYN_RCVD : TCP_STATE_SYN_SENT;

  return tc;
}

/* The connection of a side of a segment of RFC 9235 with the key of RFC 9235 */
static tcp_connection_t *
tcp_ao_test_vector_conn (u8 *pkt, u32 section, u32 n, int is_sender)
{
  tcp_connection_t *tc = tcp_ao_test_vector_tc (pkt, section, n, is_sender);
  u8 from_client = n != 1, is_client = from_client == is_sender;
  u8 is_sha1 = section / 2 == 0 || section / 2 == 2;
  tcp_protect_t protect = {};
  transport_ao_key_t key;

  key = tcp_ao_test_key (TCP_AO_TEST_CLIENT_SEND_ID, TCP_AO_TEST_CLIENT_RECV_ID,
			 is_sha1 ? TRANSPORT_AO_ALG_HMAC_SHA1_96 : TRANSPORT_AO_ALG_AES_128_CMAC_96,
			 "testvector", section & 1 ? TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS : 0);
  if (!is_client)
    {
      key.send_id = TCP_AO_TEST_CLIENT_RECV_ID;
      key.recv_id = TCP_AO_TEST_CLIENT_SEND_ID;
    }
  if (tcp_protect_init_keys (&protect, &key, 1, &tc->c_rmt_ip, tc->c_is_ip4, 0 /* is_listen */) ==
      0)
    tcp_protect_attach (tc, &protect);
  return tc;
}

static void
tcp_ao_test_vector_conn_free (tcp_connection_t *tc)
{
  if (tc->cfg_flags & TCP_CFG_F_PROTECTED)
    tcp_protect_free (tc);
  clib_mem_free (tc);
}

/* The segment of RFC 9235 with the index, 0 if it does not parse */
static u8 *
tcp_ao_test_vector_pkt (u32 index)
{
  const char *hex = tcp_ao_test_packets[index];
  unformat_input_t input;
  u8 *pkt = 0;

  unformat_init_string (&input, hex, strlen (hex));
  if (!unformat (&input, "%U", unformat_hex_string, &pkt))
    pkt = 0;
  unformat_free (&input);
  return pkt;
}

/* A buffer with the segment, its IP header at the current data as in tcp-input */
static vlib_buffer_t *
tcp_ao_test_vector_buffer (vlib_main_t *vm, u8 *pkt, u32 *bi)
{
  u32 ip_hlen, tcp_len, len = vec_len (pkt);
  tcp_header_t *th;
  vlib_buffer_t *b;

  if (pkt[0] >> 4 == 4)
    {
      ip_hlen = (pkt[0] & 0xf) << 2;
      tcp_len = clib_net_to_host_u16 (((ip4_header_t *) pkt)->length) - ip_hlen;
    }
  else
    {
      ip_hlen = sizeof (ip6_header_t);
      tcp_len = clib_net_to_host_u16 (((ip6_header_t *) pkt)->payload_length);
    }
  th = (tcp_header_t *) (pkt + ip_hlen);

  if (vlib_buffer_alloc (vm, bi, 1) != 1)
    return 0;

  b = vlib_get_buffer (vm, *bi);
  clib_memcpy (vlib_buffer_get_current (b), pkt, len);
  b->current_length = len;
  vnet_buffer (b)->tcp.seq_number = clib_net_to_host_u32 (th->seq_number);
  vnet_buffer (b)->tcp.hdr_offset = ip_hlen;
  vnet_buffer (b)->tcp.data_offset = ip_hlen + tcp_header_bytes (th);
  vnet_buffer (b)->tcp.data_len = tcp_len - tcp_header_bytes (th);
  return b;
}

/* Checks the segment of RFC 9235 with the receiver of the segment, once as
   it is and once with a changed bit, and signs it with the sender */
static int
tcp_ao_test_vector (vlib_main_t *vm, u32 index)
{
  u32 section = index / 3, n = index % 3, bi, ip_hlen;
  tcp_connection_t *rx_tc = 0, *tx_tc = 0;
  u8 *pkt = tcp_ao_test_vector_pkt (index), *opt, *mac;
  tcp_header_t *th;
  vlib_buffer_t *b;
  int rv = 1;
  u32 error;

  if (!pkt)
    return 1;

  ip_hlen = pkt[0] >> 4 == 4 ? (pkt[0] & 0xf) << 2 : sizeof (ip6_header_t);
  th = (tcp_header_t *) (pkt + ip_hlen);
  opt = tcp_ao_option (th);

  if (!(b = tcp_ao_test_vector_buffer (vm, pkt, &bi)))
    goto done;

  rx_tc = tcp_ao_test_vector_conn (pkt, section, n, 0 /* is_sender */);
  tx_tc = tcp_ao_test_vector_conn (pkt, section, n, 1 /* is_sender */);
  if (!TCP_AO_TEST (tcp_ao_get (rx_tc) && tcp_ao_get (tx_tc) && opt, "vector %u: keys", index))
    goto free;

  error = tcp_ao_verify (rx_tc, b);
  if (!TCP_AO_TEST (error == TCP_ERROR_NONE, "vector %u: verify (error %u)", index, error))
    goto free;

  /* the window is covered also if the options are not */
  tcp_buffer_hdr (b)->window ^= clib_host_to_net_u16 (1);
  error = tcp_ao_verify (rx_tc, b);
  tcp_buffer_hdr (b)->window ^= clib_host_to_net_u16 (1);
  if (!TCP_AO_TEST (error == TCP_ERROR_AO_MAC, "vector %u: changed segment (error %u)", index,
		    error))
    goto free;

  vlib_buffer_advance (b, ip_hlen);
  mac = (u8 *) vlib_buffer_get_current (b) + (opt - (u8 *) th) + 4;
  clib_memset (mac, 0, TCP_OPTION_LEN_AO - 4);
  tcp_ao_sign (tx_tc, b);
  if (!TCP_AO_TEST (memcmp (mac, opt + 4, TCP_OPTION_LEN_AO - 4) == 0, "vector %u: sign", index))
    goto free;

  rv = 0;

free:
  vlib_buffer_free (vm, &bi, 1);
  if (rx_tc)
    tcp_ao_test_vector_conn_free (rx_tc);
  if (tx_tc)
    tcp_ao_test_vector_conn_free (tx_tc);
done:
  vec_free (pkt);
  return rv;
}

static int
tcp_ao_test_vectors (vlib_main_t *vm)
{
  int rv = 0;

  STATIC_ASSERT (ARRAY_LEN (tcp_ao_test_packets) == 3 * ARRAY_LEN (tcp_ao_test_isns),
		 "three segments of each section");
  for (u32 i = 0; i < ARRAY_LEN (tcp_ao_test_packets); i++)
    rv |= tcp_ao_test_vector (vm, i);
  return rv;
}

/* The SYN of RFC 9235 section 4.1 to a listener with the key of the server, which is for any
   peer */
static int
tcp_ao_test_listener (vlib_main_t *vm)
{
  tcp_connection_t *lc = 0, *child;
  u8 *pkt = tcp_ao_test_vector_pkt (0), ttl, *opt;
  u32 bi, error, n_ctxs, i;
  vlib_buffer_t *b;
  ip4_header_t *ip;
  int rv = 1, ok;

  if (!pkt || !(b = tcp_ao_test_vector_buffer (vm, pkt, &bi)))
    goto done;

  lc = tcp_ao_test_vector_conn (pkt, 0, 0, 0 /* is_sender */);
  lc->state = TCP_STATE_LISTEN;
  ip = vlib_buffer_get_current (b);
  ttl = ip->ttl;

  /* the minimum TTL of the listener, also for a SYN which reuses a connection in TIME_WAIT */
  tcp_protect_get (lc)->min_ttl = ttl;
  ip->ttl = ttl - 1;
  child = tcp_ao_test_vector_tc (pkt, 0, 0, 0 /* is_sender */);
  error = tcp_protect_init_from_listener (child, lc, b);
  tcp_ao_test_vector_conn_free (child);
  ip->ttl = ttl;
  if (!TCP_AO_TEST (error == TCP_ERROR_MIN_TTL, "listener: SYN below the minimum TTL (error %u)",
		    error))
    goto free;

  /* the child has a KDF of its own, it may outlive the listener */
  child = tcp_ao_test_vector_tc (pkt, 0, 0, 0 /* is_sender */);
  error = tcp_protect_init_from_listener (child, lc, b);
  ok = error == TCP_ERROR_NONE && tcp_ao_get (child) != 0 &&
       tcp_ao_get (child)->keys[0].kdf_ctx != tcp_ao_get (lc)->keys[0].kdf_ctx;
  tcp_ao_test_vector_conn_free (child);
  if (!TCP_AO_TEST (ok, "listener: SYN (error %u)", error))
    goto free;

  /* forged SYNs create no crypto ctx, a destroyed one is only freed at a barrier */
  opt = tcp_ao_option (tcp_buffer_hdr (b));
  opt[4] ^= 1;
  n_ctxs = pool_elts (crypto_main.ctxs);
  for (i = 0; i < 100; i++)
    {
      child = tcp_ao_test_vector_tc (pkt, 0, 0, 0 /* is_sender */);
      error = tcp_protect_init_from_listener (child, lc, b);
      tcp_ao_test_vector_conn_free (child);
      if (error != TCP_ERROR_AO_MAC)
	break;
    }

  opt[4] ^= 1;
  if (!TCP_AO_TEST (i == 100 && pool_elts (crypto_main.ctxs) <= n_ctxs,
		    "listener: forged SYNs (error %u, crypto ctxs %u -> %u)", error, n_ctxs,
		    (u32) pool_elts (crypto_main.ctxs)))
    goto free;

  rv = 0;

free:
  vlib_buffer_free (vm, &bi, 1);
  tcp_ao_test_vector_conn_free (lc);
done:
  vec_free (pkt);
  return rv;
}

static int
tcp_ao_test_rx_callback (session_t *s __clib_unused)
{
  return 0;
}

/* the errors of the listen node of all threads */
static u64
tcp_ao_test_listen_errors (vlib_main_t *vm, u32 code)
{
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "tcp4-listen");
  u64 sum = 0;

  for (u32 i = 0; i < vlib_get_n_threads (); i++)
    sum += vlib_get_main_by_index (i)->error_main.counters[n->error_heap_index + code];
  return sum;
}

/* Sends from one session to the other, returns 0 once all has arrived */
static int
tcp_ao_test_xfer (vlib_main_t *vm, session_handle_t from, session_handle_t to)
{
  if (tcp_e2e_send (vm, from))
    return -1;
  return tcp_e2e_wait_rx (vm, to, 100);
}

typedef struct
{
  session_handle_t sh;
  transport_endpt_attr_t attr;
  u8 is_get;
} tcp_ao_test_attr_args_t;

/* Runs on the session's thread, see tcp_e2e_call_on_thread */
static int
tcp_ao_test_attr (void *arg)
{
  tcp_ao_test_attr_args_t *a = arg;
  session_t *s = session_get_from_handle_if_valid (a->sh);

  return s ? session_transport_attribute (s, a->is_get, &a->attr) : -1;
}

static int
tcp_ao_test_info (vlib_main_t *vm, session_handle_t sh, transport_ao_info_t *info)
{
  tcp_ao_test_attr_args_t a = {
    .sh = sh,
    .attr.type = TRANSPORT_ENDPT_ATTR_AO_INFO,
    .is_get = 1,
  };
  int rv = tcp_e2e_call_on_thread (vm, session_thread_from_handle (sh), tcp_ao_test_attr, &a);

  *info = a.attr.ao_info;
  return rv;
}

static int
tcp_ao_test_key_attr (vlib_main_t *vm, session_handle_t sh, transport_endpt_attr_type_t type,
		      transport_ao_key_t *key)
{
  tcp_ao_test_attr_args_t a = { .sh = sh, .attr.type = type };
  session_t *s = session_get_from_handle_if_valid (sh);

  if (!s)
    return -1;

  /* a key is added to the app crypto of the app, then to the connection by its index, and
     deleted from the connection by its KeyIDs */
  if (type == TRANSPORT_ENDPT_ATTR_AO_KEY_ADD)
    {
      if (app_crypto_add_tcp_ao_key (app_worker_get (s->app_wrk_index)->app_index, key,
				     &a.attr.ao_key_add.index))
	return -1;
    }
  else
    {
      a.attr.ao_key_del.send_id = key->send_id;
      a.attr.ao_key_del.recv_id = key->recv_id;
    }

  return tcp_e2e_call_on_thread (vm, session_thread_from_handle (sh), tcp_ao_test_attr, &a);
}

typedef enum
{
  /* the connection comes up and carries data both ways */
  TCP_AO_TEST_E2E_OK,
  /* as above, also changes the keys */
  TCP_AO_TEST_E2E_ROLLOVER,
  /* the listener drops the SYN with the error */
  TCP_AO_TEST_E2E_DROP,
} tcp_ao_test_e2e_expect_t;

typedef struct
{
  const char *name;
  transport_ao_key_t client_keys[2], server_keys[2];
  u8 n_client_keys, n_server_keys;
  tcp_ao_test_e2e_expect_t expect;
  /* the connection uses TCP-AO, or the error of the drop */
  u32 ao_or_error;
  /* the connection uses MD5 instead of TCP-AO */
  u8 is_md5;
} tcp_ao_test_e2e_t;

static int
tcp_ao_test_rollover (vlib_main_t *vm, session_handle_t client_sh, session_handle_t server_sh)
{
  transport_ao_key_t key = tcp_ao_test_key (62, 85, TRANSPORT_AO_ALG_HMAC_SHA1_96, "second", 0);
  transport_ao_info_t info;
  int rv;

  /* the keys in use stay */
  key.send_id = TCP_AO_TEST_CLIENT_SEND_ID;
  key.recv_id = TCP_AO_TEST_CLIENT_RECV_ID;
  rv = tcp_ao_test_key_attr (vm, client_sh, TRANSPORT_ENDPT_ATTR_AO_KEY_DEL, &key);
  if (!TCP_AO_TEST (rv != 0, "rollover: the current key is not deleted"))
    return 1;

  /* the client asks the server to send with the second key */
  key.send_id = 62;
  key.recv_id = 85;
  key.flags = TRANSPORT_AO_KEY_F_RNEXT;
  rv = tcp_ao_test_key_attr (vm, client_sh, TRANSPORT_ENDPT_ATTR_AO_KEY_ADD, &key);
  if (!TCP_AO_TEST (rv == 0, "rollover: client asks for the second key"))
    return 1;

  if (!TCP_AO_TEST (tcp_ao_test_xfer (vm, client_sh, server_sh) == 0 &&
		      tcp_ao_test_xfer (vm, server_sh, client_sh) == 0,
		    "rollover: data after the switch"))
    return 1;

  tcp_ao_test_info (vm, server_sh, &info);
  if (!TCP_AO_TEST (info.current_send_id == 85, "rollover: server sends with %u",
		    info.current_send_id))
    return 1;
  tcp_ao_test_info (vm, client_sh, &info);
  if (!TCP_AO_TEST (info.current_send_id == TCP_AO_TEST_CLIENT_SEND_ID && info.rnext_id == 85 &&
		      info.n_bad == 0,
		    "rollover: client sends with %u rnext %u bad %u", info.current_send_id,
		    info.rnext_id, info.n_bad))
    return 1;

  /* the first key is no longer used by the server, the client keeps sending
     with it, the server deletes the other one */
  key.send_id = TCP_AO_TEST_CLIENT_RECV_ID;
  key.recv_id = TCP_AO_TEST_CLIENT_SEND_ID;
  rv = tcp_ao_test_key_attr (vm, server_sh, TRANSPORT_ENDPT_ATTR_AO_KEY_DEL, &key);
  if (!TCP_AO_TEST (rv != 0, "rollover: the key the client sends with is not deleted"))
    return 1;
  return 0;
}

static int
tcp_ao_test_e2e_one (vlib_main_t *vm, tcp_ao_test_e2e_t *t, u16 port)
{
  tcp_e2e_params_t params = {
    .name = "ao",
    .client_addr = 0x3e3e3e01,
    .server_addr = 0x3f3f3f01,
    .client_vrf = 0,
    .server_vrf = 2,
    .server_port = port,
    .secret = 2310,
    .client_ao_keys = t->client_keys,
    .server_ao_keys = t->server_keys,
    .n_client_ao_keys = t->n_client_keys,
    .n_server_ao_keys = t->n_server_keys,
    .no_wait = t->expect == TCP_AO_TEST_E2E_DROP,
  };
  u64 n_errors =
    t->expect == TCP_AO_TEST_E2E_DROP ? tcp_ao_test_listen_errors (vm, t->ao_or_error) : 0;
  u32 n_ports = transport_port_local_in_use ();
  session_handle_t client_sh, server_sh;
  tcp_e2e_ctx_t _ctx, *ctx = &_ctx;
  transport_ao_info_t info, client_info;
  application_t *app;
  int rv = 1, setup_rv, rnext_ok;

  setup_rv = tcp_e2e_setup (vm, ctx, &params);

  if (t->expect == TCP_AO_TEST_E2E_DROP)
    {
      /* until the listener drops the SYN */
      for (u32 tries = 0; setup_rv == 0 && tries < 100 &&
			  tcp_ao_test_listen_errors (vm, t->ao_or_error) == n_errors;
	   tries++)
	tcp_e2e_pump (vm, 10e-3);

      if (TCP_AO_TEST (setup_rv == 0 && tcp_ao_test_listen_errors (vm, t->ao_or_error) > n_errors,
		       "%s: listener drops the SYN", t->name) &&
	  TCP_AO_TEST (connected_session_index == ~0 && accepted_session_index == ~0,
		       "%s: no connection", t->name))
	rv = 0;
      goto done;
    }

  if (!TCP_AO_TEST (setup_rv == 0, "%s: e2e setup", t->name))
    goto done;

  app = application_get (ctx->client_index);
  app->cb_fns.builtin_app_rx_callback = tcp_ao_test_rx_callback;
  app = application_get (ctx->server_index);
  app->cb_fns.builtin_app_rx_callback = tcp_ao_test_rx_callback;
  client_sh = session_handle (ctx->client_s);
  server_sh = session_make_handle (accepted_session_index, accepted_session_thread);

  if (!TCP_AO_TEST (tcp_ao_test_xfer (vm, client_sh, server_sh) == 0 &&
		      tcp_ao_test_xfer (vm, server_sh, client_sh) == 0,
		    "%s: data both ways", t->name))
    goto done;

  tcp_ao_test_info (vm, client_sh, &info);
  client_info = info;
  if (!TCP_AO_TEST (info.is_enabled == t->ao_or_error, "%s: client uses TCP-AO %u", t->name,
		    info.is_enabled))
    goto done;
  if (t->ao_or_error && !TCP_AO_TEST ((info.alg == TRANSPORT_AO_ALG_TCP_MD5) == t->is_md5,
				      "%s: client alg %u", t->name, info.alg))
    goto done;
  if (t->ao_or_error &&
      !TCP_AO_TEST (info.n_good > 0 && info.n_bad + info.n_no_key + info.n_missing == 0,
		    "%s: client good %u bad %u no-key %u missing %u", t->name, info.n_good,
		    info.n_bad, info.n_no_key, info.n_missing))
    goto done;
  tcp_ao_test_info (vm, server_sh, &info);
  if (!TCP_AO_TEST (info.is_enabled == t->ao_or_error, "%s: server uses TCP-AO %u", t->name,
		    info.is_enabled))
    goto done;
  if (t->ao_or_error && !TCP_AO_TEST ((info.alg == TRANSPORT_AO_ALG_TCP_MD5) == t->is_md5,
				      "%s: server alg %u", t->name, info.alg))
    goto done;
  if (t->ao_or_error &&
      !TCP_AO_TEST (info.n_good > 0 && info.n_bad + info.n_no_key + info.n_missing == 0,
		    "%s: server good %u bad %u no-key %u missing %u", t->name, info.n_good,
		    info.n_bad, info.n_no_key, info.n_missing))
    goto done;

  /* each end asks for the key the other one sends with */
  rnext_ok =
    info.rnext_id == client_info.current_send_id && client_info.rnext_id == info.current_send_id;
  if (t->ao_or_error &&
      !TCP_AO_TEST (rnext_ok, "%s: server sends %u rnext %u, client sends %u rnext %u", t->name,
		    info.current_send_id, info.rnext_id, client_info.current_send_id,
		    client_info.rnext_id))
    goto done;

  if (t->expect == TCP_AO_TEST_E2E_ROLLOVER && tcp_ao_test_rollover (vm, client_sh, server_sh))
    goto done;

  rv = 0;

done:
  if (!tcp_e2e_teardown (vm, ctx))
    rv = 1;
  /* also the port of a connect the listener dropped, which the client's detach cleans up */
  if (!TCP_AO_TEST (transport_port_local_in_use () == n_ports, "%s: local ports %u -> %u", t->name,
		    n_ports, transport_port_local_in_use ()))
    rv = 1;
  return rv;
}

/* Probe the chained hash API used by TCP-MD5 without depending on private TCP state. */
static int
tcp_ao_test_md5_available (vlib_main_t *vm)
{
  u8 digest[TCP_OPTION_LEN_MD5 - 2] = {};
  vnet_crypto_op_chunk_t chunk = { .src = digest, .len = sizeof (digest) };
  vnet_crypto_hash_ctx_t *ctx = vnet_crypto_hash_ctx_create (VNET_CRYPTO_HASH_ALG_MD5);
  vnet_crypto_hash_op_t op;

  if (ctx == 0)
    return 0;
  vnet_crypto_hash_op_init (&op);
  op.ctx = ctx;
  op.flags = VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS;
  op.chunk_index = 0;
  op.n_chunks = 1;
  op.digest = digest;
  vnet_crypto_process_hash_ops (vm, &op, &chunk, 1);
  vnet_crypto_hash_ctx_destroy (ctx);
  return op.status == VNET_CRYPTO_OP_STATUS_COMPLETED;
}

static clib_error_t *
tcp_ao_test_md5_available_command_fn (vlib_main_t *vm, unformat_input_t *input,
				      vlib_cli_command_t *cmd)
{
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error, input);

  vlib_cli_output (vm, "MD5 %s", tcp_ao_test_md5_available (vm) ? "available" : "unavailable");
  return 0;
}

VLIB_CLI_COMMAND (tcp_ao_test_md5_available_command, static) = {
  .path = "test tcp md5-available",
  .short_help = "test tcp md5-available",
  .function = tcp_ao_test_md5_available_command_fn,
};

static int
tcp_ao_test_e2e (vlib_main_t *vm)
{
  const transport_ao_alg_t sha1 = TRANSPORT_AO_ALG_HMAC_SHA1_96;
  const transport_ao_alg_t cmac = TRANSPORT_AO_ALG_AES_128_CMAC_96;
  const transport_ao_alg_t md5 = TRANSPORT_AO_ALG_TCP_MD5;
  const u8 excl = TRANSPORT_AO_KEY_F_EXCLUDE_OPTIONS, cl_s = TCP_AO_TEST_CLIENT_SEND_ID,
	   cl_r = TCP_AO_TEST_CLIENT_RECV_ID;
  tcp_ao_test_e2e_t tests[] = {
    {
      .name = "hmac-sha-1-96",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, sha1, "first", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, sha1, "first", 0) },
      .n_client_keys = 1,
      .n_server_keys = 1,
      .ao_or_error = 1,
    },
    {
      .name = "aes-128-cmac-96 exclude-options",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, cmac, "a key which is not 16 bytes", excl) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, cmac, "a key which is not 16 bytes", excl) },
      .n_client_keys = 1,
      .n_server_keys = 1,
      .ao_or_error = 1,
    },
    {
      .name = "second listener key",
      .client_keys = { tcp_ao_test_key (63, 86, cmac, "second", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, sha1, "first", 0),
		       tcp_ao_test_key (86, 63, cmac, "second", 0) },
      .n_client_keys = 1,
      .n_server_keys = 2,
      .ao_or_error = 1,
    },
    {
      .name = "rollover",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, sha1, "first", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, sha1, "first", 0),
		       tcp_ao_test_key (85, 62, sha1, "second", 0) },
      .n_client_keys = 1,
      .n_server_keys = 2,
      .expect = TCP_AO_TEST_E2E_ROLLOVER,
      .ao_or_error = 1,
    },
    {
      .name = "listener key of another peer",
      .server_keys = { tcp_ao_test_key_for (tcp_ao_test_key (cl_r, cl_s, sha1, "first", 0),
					    0x0a000000, 8) },
      .n_server_keys = 1,
    },
    {
      .name = "wrong key",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, sha1, "first", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, sha1, "other", 0) },
      .n_client_keys = 1,
      .n_server_keys = 1,
      .expect = TCP_AO_TEST_E2E_DROP,
      .ao_or_error = TCP_ERROR_AO_MAC,
    },
    {
      .name = "unknown KeyID",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, sha1, "first", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s + 1, sha1, "first", 0) },
      .n_client_keys = 1,
      .n_server_keys = 1,
      .expect = TCP_AO_TEST_E2E_DROP,
      .ao_or_error = TCP_ERROR_AO_KEY,
    },
    {
      .name = "no TCP-AO from the client",
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, sha1, "first", 0) },
      .n_server_keys = 1,
      .expect = TCP_AO_TEST_E2E_DROP,
      .ao_or_error = TCP_ERROR_AO_MISSING,
    },
    {
      .name = "tcp-md5",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, md5, "md5 secret", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, md5, "md5 secret", 0) },
      .n_client_keys = 1,
      .n_server_keys = 1,
      .ao_or_error = 1,
      .is_md5 = 1,
    },
    {
      .name = "tcp-md5 listener with TCP-AO and MD5 keys",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, md5, "md5 secret", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, sha1, "first", 0),
		       tcp_ao_test_key (cl_r, cl_s, md5, "md5 secret", 0) },
      .n_client_keys = 1,
      .n_server_keys = 2,
      .ao_or_error = 1,
      .is_md5 = 1,
    },
    {
      .name = "tcp-md5 key of the longest prefix",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, md5, "md5 secret", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, md5, "other", 0),
		       tcp_ao_test_key_for (tcp_ao_test_key (cl_r, cl_s, md5, "md5 secret", 0),
					    0x3e3e3e00, 24) },
      .n_client_keys = 1,
      .n_server_keys = 2,
      .ao_or_error = 1,
      .is_md5 = 1,
    },
    {
      .name = "tcp-md5 wrong key",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, md5, "md5 secret", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, md5, "other", 0) },
      .n_client_keys = 1,
      .n_server_keys = 1,
      .expect = TCP_AO_TEST_E2E_DROP,
      .ao_or_error = TCP_ERROR_AO_MAC,
    },
    {
      .name = "tcp-md5 to a TCP-AO listener",
      .client_keys = { tcp_ao_test_key (cl_s, cl_r, md5, "md5 secret", 0) },
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, sha1, "first", 0) },
      .n_client_keys = 1,
      .n_server_keys = 1,
      .expect = TCP_AO_TEST_E2E_DROP,
      .ao_or_error = TCP_ERROR_AO_KEY,
    },
    {
      .name = "no MD5 from the client",
      .server_keys = { tcp_ao_test_key (cl_r, cl_s, md5, "md5 secret", 0) },
      .n_server_keys = 1,
      .expect = TCP_AO_TEST_E2E_DROP,
      .ao_or_error = TCP_ERROR_AO_MISSING,
    },
  };
  int rv = 0, md5_available = tcp_ao_test_md5_available (vm);

  for (u32 i = 0; i < ARRAY_LEN (tests); i++)
    {
      tcp_ao_test_e2e_t *t = tests + i;
      int needs_md5 = 0;

      for (u32 j = 0; j < t->n_client_keys; j++)
	needs_md5 |= t->client_keys[j].alg == TRANSPORT_AO_ALG_TCP_MD5;
      for (u32 j = 0; j < t->n_server_keys; j++)
	needs_md5 |= t->server_keys[j].alg == TRANSPORT_AO_ALG_TCP_MD5;
      if (needs_md5 && !md5_available)
	{
	  vlib_cli_output (vm, "SKIP: %s (MD5 unavailable)", t->name);
	  continue;
	}
      rv |= tcp_ao_test_e2e_one (vm, t, 2310 + i);
    }
  return rv;
}

int
tcp_test_ao (vlib_main_t *vm, unformat_input_t *input)
{
  int rv = 0;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      vlib_cli_output (vm, "parse error: '%U'", format_unformat_error, input);
      return -1;
    }

  rv |= tcp_ao_test_vectors (vm);
  rv |= tcp_ao_test_listener (vm);
  rv |= tcp_ao_test_e2e (vm);
  return rv;
}
