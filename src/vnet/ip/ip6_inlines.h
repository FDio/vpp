/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2016 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* ip/ip6.h: ip6 main include file */

#ifndef included_ip_ip6_inlines_h
#define included_ip_ip6_inlines_h

#include <vnet/ip/ip6_packet.h>
#include <vnet/ip/ip6_hop_by_hop_packet.h>

/**
 * Compute flow hash for an IPv6 packet.
 *
 * @param ip - pointer to ip6 header
 * @param flow_hash_config - flow hash configuration
 * @param length - length of the remaining buffer in bytes including the IP header. Must be at least
 * sizeof(ip6_header_t).
 * @return flow hash
 */
always_inline u32
ip6_compute_flow_hash (const ip6_header_t *ip, flow_hash_config_t flow_hash_config, u16 length)
{
  const tcp_header_t *tcp;
  const udp_header_t *udp = (void *) (ip + 1);
  const gtpv1u_header_t *gtpu = (void *) (udp + 1);
  u64 a, b, c;
  u64 t1, t2;
  u32 t3;
  uword is_tcp_udp = 0;
  u8 protocol;
  uword is_udp;

  ASSERT (length >= sizeof (ip6_header_t));

  protocol = ip->protocol;
  is_udp = protocol == IP_PROTOCOL_UDP && length >= sizeof (ip6_header_t) + sizeof (udp_header_t);

  if (PREDICT_TRUE (
	(protocol == IP_PROTOCOL_TCP && length >= sizeof (ip6_header_t) + sizeof (tcp_header_t)) ||
	is_udp))
    {
      is_tcp_udp = 1;
      tcp = (void *) (ip + 1);
    }
  else
    {
      const void *cur = ip + 1;
      u16 rem_length = length - sizeof (ip6_header_t);
      if (protocol == IP_PROTOCOL_IP6_HOP_BY_HOP_OPTIONS &&
	  rem_length >= sizeof (ip6_hop_by_hop_header_t))
	{
	  const ip6_hop_by_hop_header_t *hbh = cur;
	  if (rem_length >= (hbh->length + 1) * 8)
	    {
	      protocol = hbh->protocol;
	      cur += (hbh->length + 1) * 8;
	      rem_length -= (hbh->length + 1) * 8;
	    }
	}
      if (protocol == IP_PROTOCOL_IPV6_FRAGMENTATION && rem_length >= sizeof (ip6_frag_hdr_t))
	{
	  const ip6_frag_hdr_t *frag = cur;
	  protocol = frag->next_hdr;
	}
      else if ((protocol == IP_PROTOCOL_TCP && rem_length >= sizeof (tcp_header_t)) ||
	       (protocol == IP_PROTOCOL_UDP && rem_length >= sizeof (udp_header_t)))
	{
	  is_tcp_udp = 1;
	  tcp = cur;
	}
    }

  t1 = (ip->src_address.as_u64[0] ^ ip->src_address.as_u64[1]);
  t1 = (flow_hash_config & IP_FLOW_HASH_SRC_ADDR) ? t1 : 0;

  t2 = (ip->dst_address.as_u64[0] ^ ip->dst_address.as_u64[1]);
  t2 = (flow_hash_config & IP_FLOW_HASH_DST_ADDR) ? t2 : 0;

  a = (flow_hash_config & IP_FLOW_HASH_REVERSE_SRC_DST) ? t2 : t1;
  b = (flow_hash_config & IP_FLOW_HASH_REVERSE_SRC_DST) ? t1 : t2;

  t1 = is_tcp_udp ? tcp->src : 0;
  t2 = is_tcp_udp ? tcp->dst : 0;

  t1 = (flow_hash_config & IP_FLOW_HASH_SRC_PORT) ? t1 : 0;
  t2 = (flow_hash_config & IP_FLOW_HASH_DST_PORT) ? t2 : 0;

  if (flow_hash_config & IP_FLOW_HASH_SYMMETRIC)
    {
      if (b < a)
	{
	  c = a;
	  a = b;
	  b = c;
	}
      if (t2 < t1)
	{
	  t2 += t1;
	  t1 = t2 - t1;
	  t2 = t2 - t1;
	}
    }

  b ^= (flow_hash_config & IP_FLOW_HASH_PROTO) ? protocol : 0;
  c = ((flow_hash_config & IP_FLOW_HASH_REVERSE_SRC_DST) ? ((t1 << 16) | t2) :
							   ((t2 << 16) | t1));
  t1 = ((u64) ip_flow_hash_router_id << 32);
  t1 |=
    ((flow_hash_config & IP_FLOW_HASH_FL) ? ip6_flow_label_network_order (ip) :
					    0);
  c ^= t1;
  if (PREDICT_TRUE (is_udp) &&
      PREDICT_FALSE (
	(flow_hash_config & IP_FLOW_HASH_GTPV1_TEID) && udp->dst_port == GTPV1_PORT_BE &&
	length >= sizeof (ip6_header_t) + sizeof (udp_header_t) + sizeof (gtpv1u_header_t)))
    {
      t3 = gtpu->teid;
      a ^= t3;
    }
  hash_mix64 (a, b, c);
  return (u32) c;
}

/* ip6_locate_header
 *
 * This function is to search for the header specified by the protocol number
 * in find_hdr_type.
 * This is used to locate a specific IPv6 extension header
 * or to find transport layer header.
 *   1. If the find_hdr_type < 0 then it finds and returns the protocol number and
 *   offset stored in *offset of the transport or ESP header in the chain if
 *   found.
 *   2. If a header with find_hdr_type > 0 protocol number is found then the
 *      offset is stored in *offset and protocol number of the header is
 *      returned.
 *   3. If find_hdr_type is not found or packet is malformed or
 *      it is a non-first fragment -1 is returned.
 */
always_inline int
ip6_locate_header (vlib_buffer_t *b, ip6_header_t *ip, int find_hdr_type,
		   u32 *offset)
{
  ip6_ext_hdr_chain_t hdr_chain;
  int res = ip6_ext_header_walk (b, ip, find_hdr_type, &hdr_chain);
  if (res >= 0)
    {
      *offset = hdr_chain.eh[res].offset;
      return hdr_chain.eh[res].protocol;
    }
  return -1;
}

/**
 * Push IPv6 header to buffer
 *
 * @param vm - vlib_main
 * @param b - buffer to write the header to
 * @param src - source IP
 * @param dst - destination IP
 * @param prot - payload proto
 * @param flow_label - flow label
 * @param dscp - differentiated services code point
 *
 * @return - pointer to start of IP header
 */
always_inline void *
vlib_buffer_push_ip6_custom (vlib_main_t *vm, vlib_buffer_t *b, ip6_address_t *src,
			     ip6_address_t *dst, int proto, u32 flow_label, u8 dscp)
{
  ip6_header_t *ip6h;
  u16 payload_length;

  /* make some room */
  ip6h = vlib_buffer_push_uninit (b, sizeof (ip6_header_t));
  ASSERT (flow_label < 1 << 20 && dscp < 1 << 6);
  /* the dscp is the top 6 bits of the traffic class, after the version */
  ip6h->ip_version_traffic_class_and_flow_label =
    clib_host_to_net_u32 ((0x6 << 28) | ((u32) dscp << 22) | flow_label);

  /* calculate ip6 payload length */
  payload_length = vlib_buffer_length_in_chain (vm, b);
  payload_length -= sizeof (*ip6h);

  ip6h->payload_length = clib_host_to_net_u16 (payload_length);

  ip6h->hop_limit = 0xff;
  ip6h->protocol = proto;
  clib_memcpy_fast (ip6h->src_address.as_u8, src->as_u8,
		    sizeof (ip6h->src_address));
  clib_memcpy_fast (ip6h->dst_address.as_u8, dst->as_u8,
		    sizeof (ip6h->src_address));
  vnet_buffer (b)->l3_hdr_offset = (u8 *) ip6h - b->data;
  b->flags |= VNET_BUFFER_F_IS_IP6 | VNET_BUFFER_F_L3_HDR_OFFSET_VALID;

  return ip6h;
}

/**
 * Push IPv6 header to buffer
 *
 * @param vm - vlib_main
 * @param b - buffer to write the header to
 * @param src - source IP
 * @param dst - destination IP
 * @param prot - payload proto
 *
 * @return - pointer to start of IP header
 */
always_inline void *
vlib_buffer_push_ip6 (vlib_main_t * vm, vlib_buffer_t * b,
		      ip6_address_t * src, ip6_address_t * dst, int proto)
{
  return vlib_buffer_push_ip6_custom (vm, b, src, dst, proto, 0 /* flow label */, 0 /* dscp */);
}

#endif /* included_ip_ip6_h */
