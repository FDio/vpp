/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Doc.ai and/or its affiliates.
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#include <vnet/vnet.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/fib/fib_table.h>
#include <vppinfra/error.h>
#include <vlib/api/api.h>
#include <wireguard/wireguard.h>
#include <wireguard/wireguard_send.h>

static int
ip46_enqueue_packet (vlib_main_t *vm, u32 bi0, int is_ip4)
{
  vlib_frame_t *f = 0;
  u32 lookup_node_index =
    is_ip4 ? ip4_lookup_node.index : ip6_lookup_node.index;

  f = vlib_get_frame_to_node (vm, lookup_node_index);
  /* f can not be NULL here - frame allocation failure causes panic */

  u32 *to_next = vlib_frame_vector_args (f);
  f->n_vectors = 1;
  to_next[0] = bi0;

  vlib_put_frame_to_node (vm, lookup_node_index, f);

  return f->n_vectors;
}

static void
wg_buffer_prepend_rewrite (vlib_main_t *vm, vlib_buffer_t *b0,
			   const u8 *rewrite, u8 is_ip4)
{
  if (is_ip4)
    {
      ip4_udp_header_t *hdr4;

      vlib_buffer_advance (b0, -sizeof (*hdr4));

      hdr4 = vlib_buffer_get_current (b0);

      /* copy only ip4 and udp header; wireguard header not needed */
      clib_memcpy (hdr4, rewrite, sizeof (ip4_udp_header_t));

      hdr4->udp.length =
	clib_host_to_net_u16 (b0->current_length - sizeof (ip4_header_t));
      ip4_header_set_len_w_chksum (&hdr4->ip4,
				   clib_host_to_net_u16 (b0->current_length));
    }
  else
    {
      ip6_udp_header_t *hdr6;

      vlib_buffer_advance (b0, -sizeof (*hdr6));

      hdr6 = vlib_buffer_get_current (b0);

      /* copy only ip6 and udp header; wireguard header not needed */
      clib_memcpy (hdr6, rewrite, sizeof (ip6_udp_header_t));

      hdr6->ip6.payload_length = hdr6->udp.length =
	clib_host_to_net_u16 (b0->current_length - sizeof (ip6_header_t));

      /* IPv6 UDP checksum is mandatory */
      int bogus = 0;
      ip6_header_t *ip6_0 = &(hdr6->ip6);
      hdr6->udp.checksum =
	ip6_tcp_udp_icmp_compute_checksum (vm, b0, ip6_0, &bogus);
      ASSERT (bogus == 0);
      if (hdr6->udp.checksum == 0)
	hdr6->udp.checksum = 0xffff;
    }
}

static u32
wg_peer_fib_index (const wg_peer_t *peer, u8 *is_ip4)
{
  if (!wg_peer_get_outer_af (peer, is_ip4))
    return ~0;

  return fib_table_find (*is_ip4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6, peer->table_id);
}

static bool
wg_create_buffer (vlib_main_t *vm, const u8 *rewrite, const u8 *packet, u32 packet_len, u32 *bi,
		  u8 is_ip4, u32 fib_index)
{
  u32 n_buf0 = 0;
  vlib_buffer_t *b0;

  /* An unknown or deleted table is a send failure, never the default FIB */
  if (pool_is_free_index (is_ip4 ? ip4_main.fibs : ip6_main.fibs, fib_index))
    return false;

  /* So is a missing rewrite, or one built for the other address family */
  if (vec_len (rewrite) != (is_ip4 ? sizeof (ip4_udp_wg_header_t) : sizeof (ip6_udp_wg_header_t)))
    return false;

  n_buf0 = vlib_buffer_alloc (vm, bi, 1);
  if (!n_buf0)
    {
      wg_log_warn ("no buffer for a message of type %u", ((message_header_t *) packet)->type);
      return false;
    }

  b0 = vlib_get_buffer (vm, *bi);

  u8 *payload = vlib_buffer_get_current (b0);
  clib_memcpy (payload, packet, packet_len);

  b0->current_length = packet_len;

  wg_buffer_prepend_rewrite (vm, b0, rewrite, is_ip4);

  /* Tell ip[46]-lookup which FIB to use; RX stays local0 (default FIB) */
  vnet_buffer (b0)->sw_if_index[VLIB_TX] = fib_index;

  return true;
}

u8 *
wg_build_rewrite (ip46_address_t *src_addr, u16 src_port,
		  ip46_address_t *dst_addr, u16 dst_port, u8 is_ip4)
{
  if (ip46_address_is_zero (dst_addr) || 0 == dst_port)
    return NULL;

  u8 *rewrite = NULL;
  if (is_ip4)
    {
      ip4_udp_header_t *hdr;

      /* reserve space for ip4, udp and wireguard headers */
      vec_validate (rewrite, sizeof (ip4_udp_wg_header_t) - 1);
      hdr = (ip4_udp_header_t *) rewrite;

      hdr->ip4.ip_version_and_header_length = 0x45;
      hdr->ip4.ttl = 64;
      hdr->ip4.src_address = src_addr->ip4;
      hdr->ip4.dst_address = dst_addr->ip4;
      hdr->ip4.protocol = IP_PROTOCOL_UDP;
      hdr->ip4.checksum = ip4_header_checksum (&hdr->ip4);

      hdr->udp.src_port = clib_host_to_net_u16 (src_port);
      hdr->udp.dst_port = clib_host_to_net_u16 (dst_port);
      hdr->udp.checksum = 0;
    }
  else
    {
      ip6_udp_header_t *hdr;

      /* reserve space for ip6, udp and wireguard headers */
      vec_validate (rewrite, sizeof (ip6_udp_wg_header_t) - 1);
      hdr = (ip6_udp_header_t *) rewrite;

      hdr->ip6.ip_version_traffic_class_and_flow_label = 0x60;
      ip6_address_copy (&hdr->ip6.src_address, &src_addr->ip6);
      ip6_address_copy (&hdr->ip6.dst_address, &dst_addr->ip6);
      hdr->ip6.protocol = IP_PROTOCOL_UDP;
      hdr->ip6.hop_limit = 64;

      hdr->udp.src_port = clib_host_to_net_u16 (src_port);
      hdr->udp.dst_port = clib_host_to_net_u16 (dst_port);
      hdr->udp.checksum = 0;
    }

  return (rewrite);
}

bool
wg_send_handshake (vlib_main_t * vm, wg_peer_t * peer, bool is_retry)
{
  ASSERT (vm->thread_index == 0);

  if (!wg_peer_can_send (peer))
    return false;

  message_handshake_initiation_t packet;

  if (!is_retry)
    peer->timer_handshake_attempts = 0;

  if (!wg_birthdate_has_expired (peer->last_sent_handshake, REKEY_TIMEOUT) ||
      wg_peer_is_dead (peer))
    return true;

  if (noise_create_initiation (vm,
			       &peer->remote,
			       &packet.sender_index,
			       packet.unencrypted_ephemeral,
			       packet.encrypted_static,
			       packet.encrypted_timestamp))
    {
      packet.header.type = MESSAGE_HANDSHAKE_INITIATION;
      cookie_maker_mac (&peer->cookie_maker, &packet.macs, &packet,
			sizeof (packet));
      wg_timers_any_authenticated_packet_sent (peer);
      wg_timers_handshake_initiated (peer);
      wg_timers_any_authenticated_packet_traversal (peer);

      peer->last_sent_handshake = vlib_time_now (vm);
    }
  else
    {
      wg_log_err ("peer %wd: handshake initiation not created", peer - wg_peer_pool);
      return false;
    }

  wg_log_debug ("peer %wd: sending handshake initiation to %U port %u", peer - wg_peer_pool,
		format_ip46_address, &peer->dst.addr, IP46_TYPE_ANY, peer->dst.port);

  u8 is_ip4;
  u32 fib_index = wg_peer_fib_index (peer, &is_ip4);
  u32 bi0 = 0;
  if (!wg_create_buffer (vm, peer->rewrite, (u8 *) &packet, sizeof (packet), &bi0, is_ip4,
			 fib_index))
    return false;

  ip46_enqueue_packet (vm, bi0, is_ip4);
  return true;
}

typedef struct
{
  u32 peer_idx;
  bool is_retry;
} wg_send_args_t;

static void *
wg_send_handshake_thread_fn (void *arg)
{
  wg_send_args_t *a = arg;

  wg_main_t *wmp = &wg_main;
  wg_peer_t *peer = wg_peer_get (a->peer_idx);
  bool handshake;

  wg_send_handshake (wmp->vlib_main, peer, a->is_retry);
  handshake = false;
  __atomic_store_n (&peer->handshake_is_sent, handshake, __ATOMIC_RELEASE);
  return 0;
}

void
wg_send_handshake_from_mt (u32 peer_idx, bool is_retry)
{
  wg_send_args_t a = {
    .peer_idx = peer_idx,
    .is_retry = is_retry,
  };

  wg_peer_t *peer = wg_peer_get (peer_idx);

  bool handshake =
    __atomic_load_n (&peer->handshake_is_sent, __ATOMIC_ACQUIRE);

  if (handshake == false)
    {
      handshake = true;
      __atomic_store_n (&peer->handshake_is_sent, handshake, __ATOMIC_RELEASE);
      vlib_rpc_call_main_thread (wg_send_handshake_thread_fn, (u8 *) &a, sizeof (a));
    }
}

bool
wg_send_keepalive (vlib_main_t * vm, wg_peer_t * peer)
{
  ASSERT (vm->thread_index == 0);

  if (!wg_peer_can_send (peer))
    return false;

  u32 size_of_packet = message_data_len (0);
  message_data_t *packet =
    (message_data_t *) wg_main.per_thread_data[vm->thread_index].data;
  u32 bi0 = 0;
  bool ret = true;
  enum noise_state_crypt state;

  if (!peer->remote.r_current)
    {
      wg_log_debug ("peer %wd: no session for a keepalive, new handshake", peer - wg_peer_pool);
      wg_send_handshake (vm, peer, false);
      goto out;
    }

  state =
    noise_remote_encrypt (vm,
			  &peer->remote,
			  &packet->receiver_index,
			  &packet->counter, NULL, 0, packet->encrypted_data);

  if (PREDICT_FALSE (state == SC_KEEP_KEY_FRESH))
    {
      wg_log_debug ("peer %wd: keys are old, new handshake", peer - wg_peer_pool);
      wg_send_handshake (vm, peer, false);
    }
  else if (PREDICT_FALSE (state == SC_FAILED))
    {
      wg_log_debug ("peer %wd: keepalive not encrypted, session is not valid, new handshake",
		    peer - wg_peer_pool);
      /* As the output node does for a data packet. No packet was sent, so
       * without a handshake nothing starts the persistent keepalive timer
       * again and a peer with no traffic stays down. */
      wg_send_handshake (vm, peer, false);
      wg_peer_update_flags (peer - wg_peer_pool, WG_PEER_ESTABLISHED, false);
      ret = false;
      goto out;
    }

  u8 is_ip4;
  u32 fib_index = wg_peer_fib_index (peer, &is_ip4);
  packet->header.type = MESSAGE_DATA;

  if (!wg_create_buffer (vm, peer->rewrite, (u8 *) packet, size_of_packet, &bi0, is_ip4, fib_index))
    {
      ret = false;
      goto out;
    }

  ip46_enqueue_packet (vm, bi0, is_ip4);
  wg_log_debug ("peer %wd: keepalive sent", peer - wg_peer_pool);

  wg_timers_any_authenticated_packet_sent (peer);
  wg_timers_any_authenticated_packet_traversal (peer);

out:
  return ret;
}

bool
wg_send_handshake_response (vlib_main_t * vm, wg_peer_t * peer)
{
  message_handshake_response_t packet;

  if (!wg_peer_can_send (peer))
    return false;

  if (noise_create_response (vm,
			     &peer->remote,
			     &packet.sender_index,
			     &packet.receiver_index,
			     packet.unencrypted_ephemeral,
			     packet.encrypted_nothing))
    {
      packet.header.type = MESSAGE_HANDSHAKE_RESPONSE;
      cookie_maker_mac (&peer->cookie_maker, &packet.macs, &packet,
			sizeof (packet));

      if (noise_remote_begin_session (vm, &peer->remote))
	{
	  wg_timers_session_derived (peer);
	  wg_timers_any_authenticated_packet_sent (peer);
	  wg_timers_any_authenticated_packet_traversal (peer);

	  u32 bi0 = 0;
	  u8 is_ip4;
	  u32 fib_index = wg_peer_fib_index (peer, &is_ip4);
	  if (!wg_create_buffer (vm, peer->rewrite, (u8 *) &packet, sizeof (packet), &bi0, is_ip4,
				 fib_index))
	    return false;

	  ip46_enqueue_packet (vm, bi0, is_ip4);
	  wg_log_debug ("peer %wd: handshake response sent to %U port %u", peer - wg_peer_pool,
			format_ip46_address, &peer->dst.addr, IP46_TYPE_ANY, peer->dst.port);
	  return true;
	}
      wg_log_debug ("peer %wd: session not derived from the handshake", peer - wg_peer_pool);
      return false;
    }
  wg_log_debug ("peer %wd: handshake response not created", peer - wg_peer_pool);
  return false;
}

bool
wg_send_handshake_cookie (vlib_main_t *vm, u32 sender_index, cookie_checker_t *cookie_checker,
			  message_macs_t *macs, ip46_address_t *wg_if_addr, u16 wg_if_port,
			  ip46_address_t *remote_addr, u16 remote_port, u8 is_ip4, u32 fib_index)
{
  message_handshake_cookie_t packet;
  u8 *rewrite;

  packet.header.type = MESSAGE_HANDSHAKE_COOKIE;
  packet.receiver_index = sender_index;

  cookie_checker_create_payload (vm, cookie_checker, macs, packet.nonce,
				 packet.encrypted_cookie, remote_addr,
				 remote_port);

  u32 bi0 = 0;
  bool ret;
  rewrite = wg_build_rewrite (wg_if_addr, wg_if_port, remote_addr, remote_port,
			      is_ip4);

  ret = wg_create_buffer (vm, rewrite, (u8 *) &packet, sizeof (packet), &bi0, is_ip4, fib_index);
  vec_free (rewrite);
  if (!ret)
    return false;

  ip46_enqueue_packet (vm, bi0, is_ip4);
  wg_log_debug ("cookie reply sent to %U port %u, the interface is under load", format_ip46_address,
		remote_addr, IP46_TYPE_ANY, remote_port);

  return true;
}
