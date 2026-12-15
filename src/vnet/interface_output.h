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

/* bitmap of the n_flags elements which have any of the bits of m set */
static_always_inline uword
vnet_if_output_flags_bitmap (u32 *flags, u32 n_flags, u32 m)
{
  uword bmp = 0;
#if defined(CLIB_HAVE_VEC512)
  u32x16u *fv = (u32x16u *) flags;
  u32x16 m16 = u32x16_splat (m), zero = {};

  /* collects elements with none of the bits set, inverted below */
  for (u32 i = 0; i < n_flags; i += 16, fv++)
    bmp |= (uword) u32x16_is_equal_mask (fv[0] & m16, zero) << i;
  bmp = ~bmp;
#elif defined(CLIB_HAVE_VEC256)
  u32x8u *fv = (u32x8u *) flags;
  u32x8 m8 = u32x8_splat (m);

  for (u32 i = 0; i < n_flags; i += 8, fv++)
    bmp |= (uword) u32x8_compare_mask ((fv[0] & m8) != 0) << i;
#elif defined(CLIB_HAVE_VEC128_COMPARE_MASK)
  u32x4u *fv = (u32x4u *) flags;
  u32x4 m4 = u32x4_splat (m);

  for (u32 i = 0; i < n_flags; i += 4, fv++)
    bmp |= (uword) u32x4_compare_mask ((fv[0] & m4) != 0) << i;
#else
  for (u32 i = 0; i < n_flags; i++)
    if (flags[i] & m)
      bmp |= (uword) 1 << i;
#endif
  if (n_flags < uword_bits)
    bmp &= pow2_mask (n_flags);
  return bmp;
}

static_always_inline void
vnet_hw_if_tx_frame_set_bitmaps (vlib_main_t *vm, vnet_hw_if_tx_frame_t *tf, u32 *bi, u32 n)
{
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE + 4], **b = bufs;
  u32 flags[VLIB_FRAME_SIZE], *f = flags, n_left = n, flags_or = 0;

  vlib_get_buffers (vm, bi, bufs, n);
  vlib_buffers_prefetch_pad (bufs, n, 4);

  for (; n_left >= 4; n_left -= 4, b += 4, f += 4)
    {
      vlib_prefetch_buffer_header (b[4], LOAD);
      vlib_prefetch_buffer_header (b[5], LOAD);
      vlib_prefetch_buffer_header (b[6], LOAD);
      vlib_prefetch_buffer_header (b[7], LOAD);

      flags_or |= f[0] = b[0]->flags;
      flags_or |= f[1] = b[1]->flags;
      flags_or |= f[2] = b[2]->flags;
      flags_or |= f[3] = b[3]->flags;
    }

  for (; n_left; n_left--, b++, f++)
    flags_or |= f[0] = b[0]->flags;

  vlib_frame_bitmap_clear (tf->chained_buffer);
  vlib_frame_bitmap_clear (tf->traced_buffer);
  vlib_frame_bitmap_clear (tf->offload_buffer);

  for (u32 i = 0, w = 0; i < n; i += uword_bits, w++)
    {
      u32 n_flags = clib_min (n - i, uword_bits);

      if (flags_or & VLIB_BUFFER_NEXT_PRESENT)
	tf->chained_buffer[w] =
	  vnet_if_output_flags_bitmap (flags + i, n_flags, VLIB_BUFFER_NEXT_PRESENT);
      if (flags_or & VLIB_BUFFER_IS_TRACED)
	tf->traced_buffer[w] =
	  vnet_if_output_flags_bitmap (flags + i, n_flags, VLIB_BUFFER_IS_TRACED);
      if (flags_or & VNET_INTERFACE_OUTPUT_OFFLOAD_FLAGS)
	tf->offload_buffer[w] =
	  vnet_if_output_flags_bitmap (flags + i, n_flags, VNET_INTERFACE_OUTPUT_OFFLOAD_FLAGS);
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
