/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2021 Cisco and/or its affiliates.
 */

#ifndef included_pnat_node_h
#define included_pnat_node_h

#include "pnat.h"
#include <pnat/pnat.api_enum.h>
#include <vnet/feature/feature.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/ip/format.h>

/* PNAT next-nodes */
typedef enum { PNAT_NEXT_DROP, PNAT_N_NEXT } pnat_next_t;

u8 *format_pnat_match_tuple(u8 *s, va_list *args);
u8 *format_pnat_rewrite_tuple(u8 *s, va_list *args);
static inline u8 *format_pnat_trace(u8 *s, va_list *args) {
    CLIB_UNUSED(vlib_main_t * vm) = va_arg(*args, vlib_main_t *);
    CLIB_UNUSED(vlib_node_t * node) = va_arg(*args, vlib_node_t *);
    pnat_trace_t *t = va_arg(*args, pnat_trace_t *);

    s = format(s, "pnat: index %d\n", t->pool_index);
    if (t->pool_index != ~0) {
        s = format(s, "        match: %U\n", format_pnat_match_tuple,
                   &t->match);
        s = format(s, "        rewrite: %U", format_pnat_rewrite_tuple,
                   &t->rewrite);
    }
    return s;
}

static inline bool pnat_icmp4_is_error_message(u8 icmp_type) {
    switch (icmp_type) {
    case ICMP4_destination_unreachable:
    case ICMP4_source_quench:
    case ICMP4_redirect:
    case ICMP4_time_exceeded:
    case ICMP4_parameter_problem:
        return true;
    default:
        return false;
    }
}

static inline u32 pnat_rewrite_icmp4_error(const pnat_translation_t *t,
                                           ip4_address_t old_outer_sa,
                                           ip4_address_t old_outer_da,
                                           icmp46_header_t *icmp,
                                           u32 icmp_avail_len) {
    if (!pnat_icmp4_is_error_message(icmp->type))
        return PNAT_ERROR_NONE;

    if (icmp_avail_len < 8 + sizeof(ip4_header_t))
        return PNAT_ERROR_TOOSHORT;

    ip4_header_t *inner_ip = (ip4_header_t *)((u8 *)icmp + 8);
    if ((inner_ip->ip_version_and_header_length >> 4) != 4)
        return PNAT_ERROR_NONE;

    u32 inner_ip_hdr_len = ip4_header_bytes(inner_ip);
    if (inner_ip_hdr_len < sizeof(ip4_header_t) ||
        icmp_avail_len < 8 + inner_ip_hdr_len)
        return PNAT_ERROR_TOOSHORT;

    ip_csum_t outer_icmp_sum = icmp->checksum;
    ip_csum_t inner_csumd = 0;

    /*
     * The embedded packet inside an ICMP error travelled in the opposite
     * direction of the outer ICMP packet: an outer destination rewrite
     * corresponds to the inner source address, and an outer source rewrite
     * corresponds to the inner destination address.
     */
    if ((t->instructions & PNAT_INSTR_DESTINATION_ADDRESS) &&
        inner_ip->src_address.as_u32 == old_outer_da.as_u32) {
        u32 old_addr = inner_ip->src_address.as_u32;
        u32 new_addr = t->post_da.as_u32;
        inner_csumd = ip_csum_sub_even(inner_csumd, old_addr);
        inner_csumd = ip_csum_add_even(inner_csumd, new_addr);
        outer_icmp_sum = ip_csum_update(outer_icmp_sum, old_addr, new_addr,
                                        ip4_header_t, src_address);
        inner_ip->src_address = t->post_da;
    }
    if ((t->instructions & PNAT_INSTR_SOURCE_ADDRESS) &&
        inner_ip->dst_address.as_u32 == old_outer_sa.as_u32) {
        u32 old_addr = inner_ip->dst_address.as_u32;
        u32 new_addr = t->post_sa.as_u32;
        inner_csumd = ip_csum_sub_even(inner_csumd, old_addr);
        inner_csumd = ip_csum_add_even(inner_csumd, new_addr);
        outer_icmp_sum = ip_csum_update(outer_icmp_sum, old_addr, new_addr,
                                        ip4_header_t, dst_address);
        inner_ip->dst_address = t->post_sa;
    }

    if (inner_csumd) {
        u16 old_inner_ip_sum = inner_ip->checksum;
        u16 new_inner_ip_sum =
            ip_csum_fold(ip_csum_sub_even(old_inner_ip_sum, inner_csumd));
        if (new_inner_ip_sum == 0xffff)
            new_inner_ip_sum = 0;
        inner_ip->checksum = new_inner_ip_sum;
        outer_icmp_sum =
            ip_csum_update(outer_icmp_sum, old_inner_ip_sum, new_inner_ip_sum,
                           ip4_header_t, checksum);
    }

    u32 inner_l4_avail = icmp_avail_len - 8 - inner_ip_hdr_len;
    u8 *inner_l4 = (u8 *)inner_ip + inner_ip_hdr_len;

    if (!ip4_get_fragment_offset(inner_ip)) {
        if (inner_ip->protocol == IP_PROTOCOL_TCP && inner_l4_avail >= 4) {
            tcp_header_t *inner_tcp = (tcp_header_t *)inner_l4;
            ip_csum_t l4_delta = inner_csumd;

            if (t->instructions & PNAT_INSTR_DESTINATION_PORT) {
                u16 old_sp = inner_tcp->src_port;
                u16 new_sp = clib_host_to_net_u16(t->post_dp);
                l4_delta = ip_csum_sub_even(l4_delta, old_sp);
                l4_delta = ip_csum_add_even(l4_delta, new_sp);
                outer_icmp_sum = ip_csum_update(outer_icmp_sum, old_sp, new_sp,
                                                tcp_header_t, src_port);
                inner_tcp->src_port = new_sp;
            }
            if (t->instructions & PNAT_INSTR_SOURCE_PORT) {
                u16 old_dp = inner_tcp->dst_port;
                u16 new_dp = clib_host_to_net_u16(t->post_sp);
                l4_delta = ip_csum_sub_even(l4_delta, old_dp);
                l4_delta = ip_csum_add_even(l4_delta, new_dp);
                outer_icmp_sum = ip_csum_update(outer_icmp_sum, old_dp, new_dp,
                                                tcp_header_t, dst_port);
                inner_tcp->dst_port = new_dp;
            }
            if (l4_delta &&
                inner_l4_avail >= STRUCT_OFFSET_OF(tcp_header_t, checksum) +
                                      sizeof(inner_tcp->checksum)) {
                u16 old_tcp_sum = inner_tcp->checksum;
                u16 new_tcp_sum =
                    ip_csum_fold(ip_csum_sub_even(old_tcp_sum, l4_delta));
                inner_tcp->checksum = new_tcp_sum;
                outer_icmp_sum =
                    ip_csum_update(outer_icmp_sum, old_tcp_sum, new_tcp_sum,
                                   tcp_header_t, checksum);
            }
        } else if (inner_ip->protocol == IP_PROTOCOL_UDP &&
                   inner_l4_avail >= sizeof(udp_header_t)) {
            udp_header_t *inner_udp = (udp_header_t *)inner_l4;
            ip_csum_t l4_delta = inner_csumd;

            if (t->instructions & PNAT_INSTR_DESTINATION_PORT) {
                u16 old_sp = inner_udp->src_port;
                u16 new_sp = clib_host_to_net_u16(t->post_dp);
                l4_delta = ip_csum_sub_even(l4_delta, old_sp);
                l4_delta = ip_csum_add_even(l4_delta, new_sp);
                outer_icmp_sum = ip_csum_update(outer_icmp_sum, old_sp, new_sp,
                                                udp_header_t, src_port);
                inner_udp->src_port = new_sp;
            }
            if (t->instructions & PNAT_INSTR_SOURCE_PORT) {
                u16 old_dp = inner_udp->dst_port;
                u16 new_dp = clib_host_to_net_u16(t->post_sp);
                l4_delta = ip_csum_sub_even(l4_delta, old_dp);
                l4_delta = ip_csum_add_even(l4_delta, new_dp);
                outer_icmp_sum = ip_csum_update(outer_icmp_sum, old_dp, new_dp,
                                                udp_header_t, dst_port);
                inner_udp->dst_port = new_dp;
            }
            if (l4_delta && inner_udp->checksum) {
                u16 old_udp_sum = inner_udp->checksum;
                u16 new_udp_sum =
                    ip_csum_fold(ip_csum_sub_even(old_udp_sum, l4_delta));
                if (new_udp_sum == 0)
                    new_udp_sum = 0xffff;
                inner_udp->checksum = new_udp_sum;
                outer_icmp_sum =
                    ip_csum_update(outer_icmp_sum, old_udp_sum, new_udp_sum,
                                   udp_header_t, checksum);
            }
        }
    }

    icmp->checksum = ip_csum_fold(outer_icmp_sum);
    if (icmp->checksum == 0xffff)
        icmp->checksum = 0;
    return PNAT_ERROR_NONE;
}

static inline bool pnat_lookup_icmp4_error(pnat_main_t *pm, u32 sw_if_index,
                                           pnat_attachment_point_t attachment,
                                           pnat_mask_fast_t mask,
                                           ip4_header_t *ip, u32 avail_len,
                                           clib_bihash_kv_16_8_t *value,
                                           ip4_address_t *inner_sa_out,
                                           ip4_address_t *inner_da_out) {
    u32 ip_hdr_len = ip4_header_bytes(ip);
    if (ip_hdr_len < sizeof(ip4_header_t) ||
        avail_len < ip_hdr_len + 8 + sizeof(ip4_header_t))
        return false;

    icmp46_header_t *icmp = (icmp46_header_t *)((u8 *)ip + ip_hdr_len);
    if (!pnat_icmp4_is_error_message(icmp->type))
        return false;

    ip4_header_t *inner_ip = (ip4_header_t *)((u8 *)icmp + 8);
    if ((inner_ip->ip_version_and_header_length >> 4) != 4)
        return false;

    u32 inner_ip_hdr_len = ip4_header_bytes(inner_ip);
    if (inner_ip_hdr_len < sizeof(ip4_header_t) ||
        avail_len < ip_hdr_len + 8 + inner_ip_hdr_len)
        return false;

    u16 rev_sport = 0, rev_dport = 0;
    if (!ip4_get_fragment_offset(inner_ip) &&
        (inner_ip->protocol == IP_PROTOCOL_TCP ||
         inner_ip->protocol == IP_PROTOCOL_UDP) &&
        avail_len >= ip_hdr_len + 8 + inner_ip_hdr_len + 4) {
        udp_header_t *inner_l4 =
            (udp_header_t *)((u8 *)inner_ip + inner_ip_hdr_len);
        rev_sport = inner_l4->dst_port;
        rev_dport = inner_l4->src_port;
    }

    clib_bihash_kv_16_8_t kv;
    pnat_calc_key(sw_if_index, attachment, inner_ip->dst_address,
                  inner_ip->src_address, inner_ip->protocol, rev_sport,
                  rev_dport, mask, &kv);
    if (clib_bihash_search_16_8(&pm->flowhash, &kv, value) != 0)
        return false;

    if (pool_is_free_index(pm->translations, value->value))
        return false;
    pnat_translation_t *t = pool_elt_at_index(pm->translations, value->value);
    if ((t->match.mask & PNAT_DA) &&
        ip->dst_address.as_u32 != inner_ip->src_address.as_u32)
        return false;

    *inner_sa_out = inner_ip->src_address;
    *inner_da_out = inner_ip->dst_address;
    return true;
}

/*
 * Given a packet and rewrite instructions from a translation modify packet.
 */
// TODO: Generalize to write with mask
static u32 pnat_rewrite_ip4(u32 pool_index, ip4_header_t *ip, u32 buf_len,
                            bool matched_by_icmp_inner,
                            ip4_address_t inner_sa_ref,
                            ip4_address_t inner_da_ref) {
    pnat_main_t *pm = &pnat_main;
    if (pool_is_free_index(pm->translations, pool_index))
        return PNAT_ERROR_REWRITE;
    pnat_translation_t *t = pool_elt_at_index(pm->translations, pool_index);

    u16 plen = clib_net_to_host_u16(ip->length);
    u32 avail_len = clib_min((u32)plen, buf_len);
    u32 ip_hdr_len = ip4_header_bytes(ip);
    if (ip_hdr_len < sizeof(ip4_header_t) || avail_len < ip_hdr_len)
        return PNAT_ERROR_TOOSHORT;

    ip4_address_t old_sa = ip->src_address;
    ip4_address_t old_da = ip->dst_address;
    ip_csum_t csumd = 0;

    if ((t->instructions & PNAT_INSTR_DESTINATION_ADDRESS) &&
        (!matched_by_icmp_inner ||
         ip->dst_address.as_u32 == inner_sa_ref.as_u32)) {
        csumd = ip_csum_sub_even(csumd, ip->dst_address.as_u32);
        csumd = ip_csum_add_even(csumd, t->post_da.as_u32);
        ip->dst_address = t->post_da;
    }
    if ((t->instructions & PNAT_INSTR_SOURCE_ADDRESS) &&
        (!matched_by_icmp_inner ||
         ip->src_address.as_u32 == inner_da_ref.as_u32)) {
        csumd = ip_csum_sub_even(csumd, ip->src_address.as_u32);
        csumd = ip_csum_add_even(csumd, t->post_sa.as_u32);
        ip->src_address = t->post_sa;
    }

    if (csumd) {
        ip_csum_t csum = ip->checksum;
        csum = ip_csum_sub_even(csum, csumd);
        ip->checksum = ip_csum_fold(csum);
        if (ip->checksum == 0xffff)
            ip->checksum = 0;
        ASSERT(ip->checksum == ip4_header_checksum(ip));
    }

    /* Non-first fragments do not carry an L4 header. */
    if (ip4_get_fragment_offset(ip))
        return PNAT_ERROR_NONE;

    /* L4 ports / ICMP error payload */
    if (ip->protocol == IP_PROTOCOL_TCP) {
        if (avail_len < ip_hdr_len + sizeof(tcp_header_t))
            return PNAT_ERROR_TOOSHORT;

        tcp_header_t *tcp = ip4_next_header(ip);
        ip_csum_t l4csum = tcp->checksum;
        if (t->instructions & PNAT_INSTR_DESTINATION_PORT) {
            l4csum = ip_csum_sub_even(l4csum, tcp->dst_port);
            l4csum = ip_csum_add_even(l4csum, clib_net_to_host_u16(t->post_dp));
            tcp->dst_port = clib_net_to_host_u16(t->post_dp);
        }
        if (t->instructions & PNAT_INSTR_SOURCE_PORT) {
            l4csum = ip_csum_sub_even(l4csum, tcp->src_port);
            l4csum = ip_csum_add_even(l4csum, clib_net_to_host_u16(t->post_sp));
            tcp->src_port = clib_net_to_host_u16(t->post_sp);
        }
        l4csum = ip_csum_sub_even(l4csum, csumd);
        tcp->checksum = ip_csum_fold(l4csum);
    } else if (ip->protocol == IP_PROTOCOL_UDP) {
        if (avail_len < ip_hdr_len + sizeof(udp_header_t))
            return PNAT_ERROR_TOOSHORT;
        udp_header_t *udp = ip4_next_header(ip);
        ip_csum_t l4csum = udp->checksum;
        if (t->instructions & PNAT_INSTR_DESTINATION_PORT) {
            l4csum = ip_csum_sub_even(l4csum, udp->dst_port);
            l4csum = ip_csum_add_even(l4csum, clib_net_to_host_u16(t->post_dp));
            udp->dst_port = clib_net_to_host_u16(t->post_dp);
        }
        if (t->instructions & PNAT_INSTR_SOURCE_PORT) {
            l4csum = ip_csum_sub_even(l4csum, udp->src_port);
            l4csum = ip_csum_add_even(l4csum, clib_net_to_host_u16(t->post_sp));
            udp->src_port = clib_net_to_host_u16(t->post_sp);
        }
        if (udp->checksum) {
            l4csum = ip_csum_sub_even(l4csum, csumd);
            udp->checksum = ip_csum_fold(l4csum);
            if (udp->checksum == 0)
                udp->checksum = 0xffff;
        }
    } else if (ip->protocol == IP_PROTOCOL_ICMP) {
        if (avail_len < ip_hdr_len + sizeof(icmp46_header_t))
            return PNAT_ERROR_TOOSHORT;
        icmp46_header_t *icmp = ip4_next_header(ip);
        ip4_address_t err_sa = matched_by_icmp_inner ? inner_da_ref : old_sa;
        ip4_address_t err_da = matched_by_icmp_inner ? inner_sa_ref : old_da;
        u32 rv = pnat_rewrite_icmp4_error(t, err_sa, err_da, icmp,
                                          avail_len - ip_hdr_len);
        if (PREDICT_FALSE(rv))
            return rv;
    }
    if (t->instructions & PNAT_INSTR_COPY_BYTE) {
        /* Copy byte from somewhere in packet to elsewhere */

        if (t->to_offset >= avail_len || t->from_offset >= avail_len) {
            return PNAT_ERROR_TOOSHORT;
        }
        u8 *p = (u8 *)ip;
        p[t->to_offset] = p[t->from_offset];
        ip->checksum = ip4_header_checksum(ip);
        // TODO: L4 checksum
    }
    if (t->instructions & PNAT_INSTR_CLEAR_BYTE) {
        /* Clear byte at offset */
        if (t->clear_offset >= avail_len) {
            return PNAT_ERROR_TOOSHORT;
        }
        u8 *p = (u8 *)ip;
        p[t->clear_offset] = 0;
        ip->checksum = ip4_header_checksum(ip);
        // TODO: L4 checksum
    }

    return PNAT_ERROR_NONE;
}

/*
 * Lookup the packet tuple in the flow cache, given the lookup mask.
 * If a binding is found, rewrite the packet according to instructions,
 * otherwise follow configured default action (forward, punt or drop)
 */
// TODO: Make use of SVR configurable
static_always_inline uword pnat_node_inline(vlib_main_t *vm,
                                            vlib_node_runtime_t *node,
                                            vlib_frame_t *frame,
                                            pnat_attachment_point_t attachment,
                                            int dir) {
    pnat_main_t *pm = &pnat_main;
    u32 n_left_from, *from;
    u16 nexts[VLIB_FRAME_SIZE] = {0}, *next = nexts;
    u32 pool_indicies[VLIB_FRAME_SIZE], *pi = pool_indicies;
    vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
    clib_bihash_kv_16_8_t kv, value;
    ip4_header_t *ip0;

    from = vlib_frame_vector_args(frame);
    n_left_from = frame->n_vectors;
    vlib_get_buffers(vm, from, b, n_left_from);
    pnat_interface_t *interface;

    /* Stage 1: build vector of flow hash (based on lookup mask) */
    while (n_left_from > 0) {
        u32 sw_if_index0 = vnet_buffer(b[0])->sw_if_index[dir];
        u16 sport0 = vnet_buffer(b[0])->ip.reass.l4_src_port;
        u16 dport0 = vnet_buffer(b[0])->ip.reass.l4_dst_port;
        u32 iph_offset =
            dir == VLIB_TX ? vnet_buffer(b[0])->ip.save_rewrite_length : 0;
        u32 buf_len = b[0]->current_length > iph_offset
                          ? (u32)(b[0]->current_length - iph_offset)
                          : 0;
        ip0 = (ip4_header_t *)(vlib_buffer_get_current(b[0]) + iph_offset);
        interface = pnat_interface_by_sw_if_index(sw_if_index0);
        ASSERT(interface);
        pnat_mask_fast_t mask = interface->lookup_mask_fast[attachment];
        pnat_calc_key(sw_if_index0, attachment, ip0->src_address,
                      ip0->dst_address, ip0->protocol, sport0, dport0, mask,
                      &kv);
        /* By default pass packet to next node in the feature chain */
        vnet_feature_next_u16(next, b[0]);

        ip4_address_t inner_sa = {0}, inner_da = {0};
        bool matched_by_icmp_inner = false;
        int found = clib_bihash_search_16_8(&pm->flowhash, &kv, &value);
        if (PREDICT_FALSE(found != 0 && ip0->protocol == IP_PROTOCOL_ICMP &&
                          buf_len >= sizeof(ip4_header_t) &&
                          !ip4_get_fragment_offset(ip0))) {
            u16 plen0 = clib_net_to_host_u16(ip0->length);
            u32 avail0 = clib_min((u32)plen0, buf_len);
            if (pnat_lookup_icmp4_error(pm, sw_if_index0, attachment, mask, ip0,
                                        avail0, &value, &inner_sa, &inner_da)) {
                found = 0;
                matched_by_icmp_inner = true;
            }
        }

        if (found == 0) {
            /* Cache hit */
            *pi = value.value;
            u32 errno0 =
                pnat_rewrite_ip4(value.value, ip0, buf_len,
                                 matched_by_icmp_inner, inner_sa, inner_da);
            if (PREDICT_FALSE(errno0)) {
                next[0] = PNAT_NEXT_DROP;
                b[0]->error = node->errors[errno0];
            }
        } else {
            /* Cache miss */
            *pi = ~0;
        }

        /*next: */
        next += 1;
        n_left_from -= 1;
        b += 1;
        pi += 1;
    }

    /* Packet trace */
    if (PREDICT_FALSE((node->flags & VLIB_NODE_FLAG_TRACE))) {
        u32 i;
        b = bufs;
        pi = pool_indicies;
        for (i = 0; i < frame->n_vectors; i++) {
            if (b[0]->flags & VLIB_BUFFER_IS_TRACED) {
                pnat_trace_t *t = vlib_add_trace(vm, node, b[0], sizeof(*t));
                if (*pi != ~0) {
                    if (!pool_is_free_index(pm->translations, *pi)) {
                        pnat_translation_t *tr =
                            pool_elt_at_index(pm->translations, *pi);
                        t->match = tr->match;
                        t->rewrite = tr->rewrite;
                    }
                }
                t->pool_index = *pi;
                b += 1;
                pi += 1;
            } else
                break;
        }
    }

    vlib_buffer_enqueue_to_next(vm, node, from, nexts, frame->n_vectors);

    return frame->n_vectors;
}
#endif
