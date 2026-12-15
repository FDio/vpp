/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* interface_output.c: interface output node */

#ifndef __INTERFACE_INLINES_H__
#define __INTERFACE_INLINES_H__

#include <vnet/vnet.h>
#include <vnet/tcp/tcp_packet.h>

#define VNET_INTERFACE_OUTPUT_OFFLOAD_FLAGS (VNET_BUFFER_F_OFFLOAD | VNET_BUFFER_F_GSO)

static_always_inline void
vnet_hw_if_tx_frame_set_bitmaps (vlib_main_t *vm, vnet_hw_if_tx_frame_t *tf, u32 *bi, u32 n)
{
  vlib_frame_bitmap_clear (tf->chained_buffer);
  vlib_frame_bitmap_clear (tf->traced_buffer);
  vlib_frame_bitmap_clear (tf->offload_buffer);

  for (u32 i = 0; i < n; i++)
    {
      u32 flags = vlib_get_buffer (vm, bi[i])->flags;

      if (flags & VLIB_BUFFER_NEXT_PRESENT)
	vlib_frame_bitmap_set_bit_at_index (tf->chained_buffer, i);
      if (flags & VLIB_BUFFER_IS_TRACED)
	vlib_frame_bitmap_set_bit_at_index (tf->traced_buffer, i);
      if (flags & VNET_INTERFACE_OUTPUT_OFFLOAD_FLAGS)
	vlib_frame_bitmap_set_bit_at_index (tf->offload_buffer, i);
    }
}

static_always_inline void
vnet_calc_ip4_checksums (vlib_main_t *vm, vlib_buffer_t *b, ip4_header_t *ip4,
			 tcp_header_t *th, udp_header_t *uh,
			 vnet_buffer_oflags_t oflags)
{
  if (oflags & VNET_BUFFER_OFFLOAD_F_IP_CKSUM)
    ip4->checksum = ip4_header_checksum (ip4);
  if (oflags & VNET_BUFFER_OFFLOAD_F_TCP_CKSUM)
    {
      th->checksum = 0;
      th->checksum = ip4_tcp_udp_compute_checksum (vm, b, ip4);
    }
  if (oflags & VNET_BUFFER_OFFLOAD_F_UDP_CKSUM)
    {
      uh->checksum = 0;
      uh->checksum = ip4_tcp_udp_compute_checksum (vm, b, ip4);
    }
}

static_always_inline void
vnet_calc_ip6_checksums (vlib_main_t *vm, vlib_buffer_t *b, ip6_header_t *ip6,
			 tcp_header_t *th, udp_header_t *uh,
			 vnet_buffer_oflags_t oflags)
{
  int bogus;
  if (oflags & VNET_BUFFER_OFFLOAD_F_TCP_CKSUM)
    {
      th->checksum = 0;
      th->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip6, &bogus);
    }
  if (oflags & VNET_BUFFER_OFFLOAD_F_UDP_CKSUM)
    {
      uh->checksum = 0;
      uh->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip6, &bogus);
    }
}

static_always_inline void
vnet_calc_checksums_inline (vlib_main_t * vm, vlib_buffer_t * b,
			    int is_ip4, int is_ip6)
{
  ip4_header_t *ip4;
  ip6_header_t *ip6;
  tcp_header_t *th;
  udp_header_t *uh;
  vnet_buffer_oflags_t oflags;

  if (!(b->flags & VNET_BUFFER_F_OFFLOAD))
    return;

  ASSERT (!(is_ip4 && is_ip6));

  ip4 = (ip4_header_t *) (b->data + vnet_buffer (b)->l3_hdr_offset);
  ip6 = (ip6_header_t *) (b->data + vnet_buffer (b)->l3_hdr_offset);
  th = (tcp_header_t *) (b->data + vnet_buffer (b)->l4_hdr_offset);
  uh = (udp_header_t *) (b->data + vnet_buffer (b)->l4_hdr_offset);
  oflags = vnet_buffer (b)->oflags;

  if (is_ip4)
    {
      vnet_calc_ip4_checksums (vm, b, ip4, th, uh, oflags);
    }
  else if (is_ip6)
    {
      vnet_calc_ip6_checksums (vm, b, ip6, th, uh, oflags);
    }

  vnet_buffer_offload_flags_clear (b, (VNET_BUFFER_OFFLOAD_F_IP_CKSUM |
				       VNET_BUFFER_OFFLOAD_F_UDP_CKSUM |
				       VNET_BUFFER_OFFLOAD_F_TCP_CKSUM));
}

static_always_inline void
vnet_calc_outer_checksums_inline (vlib_main_t *vm, vlib_buffer_t *b)
{

  if (!(b->flags & VNET_BUFFER_F_OFFLOAD))
    return;

  vnet_buffer_oflags_t oflags = vnet_buffer (b)->oflags;
  if (oflags & VNET_BUFFER_OFFLOAD_F_OUTER_IP_CKSUM)
    {
      ip4_header_t *ip4;
      ip4 = (ip4_header_t *) (b->data + vnet_buffer2 (b)->outer_l3_hdr_offset);
      ip4->checksum = ip4_header_checksum (ip4);
      vnet_buffer_offload_flags_clear (b,
				       VNET_BUFFER_OFFLOAD_F_OUTER_IP_CKSUM);
    }
  else if (oflags & VNET_BUFFER_OFFLOAD_F_OUTER_UDP_CKSUM)
    {
      int bogus;
      ip6_header_t *ip6;
      udp_header_t *uh;

      ip6 = (ip6_header_t *) (b->data + vnet_buffer2 (b)->outer_l3_hdr_offset);
      uh = (udp_header_t *) (b->data + vnet_buffer2 (b)->outer_l4_hdr_offset);
      uh->checksum = 0;
      uh->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip6, &bogus);
      vnet_buffer_offload_flags_clear (b,
				       VNET_BUFFER_OFFLOAD_F_OUTER_UDP_CKSUM);
    }
  vnet_buffer_offload_flags_clear (b, VNET_BUFFER_OFFLOAD_F_TNL_MASK);
}
#endif
