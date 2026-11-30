/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2021 Cisco and/or its affiliates.
 */

#include <stdbool.h>
#include <assert.h>
#include <vlib/vlib.h>
#include <vnet/feature/feature.h>
#include <vppinfra/clib_error.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/udp/udp.h>
#include <vppinfra/bihash_16_8.h>
#include <vppinfra/bihash_template.c>
#include <vnet/fib/ip4_fib.h>
#include "../pnat.h"
#include <pnat/pnat.api_enum.h> /* For error counters */
#ifdef __FreeBSD__
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#endif /* __FreeBSD__ */
#include <arpa/inet.h>
#include "pnat_test_stubs.h"

/*
** Buffer management in test setup
** Allocate buffers return vector of buffer indicies.
**
** Setup frame with buffers when calling function.
** Global vector of all buffers with their indicies?
** Convert buffer index to pointer?
*/
struct buffers {
    u8 data[2048];
};
struct buffers buffers[256];
struct buffers expected[256];
u32 *buffers_vector = 0;

static u32 *buffer_init(u32 *vector, int count) {
    int i;
    for (i = 0; i < count; i++) {
        vec_add1(vector, i);
    }
    return vector;
}

u32 *results_bi = 0; /* global vector of result buffers */
u16 *results_next = 0;

vlib_node_runtime_t *node;

#define log_info(M, ...)                                                       \
    fprintf(stderr, "\033[32;1m[OK] " M "\033[0m\n", ##__VA_ARGS__)
#define log_error(M, ...)                                                      \
    fprintf(stderr, "\033[31;1m[ERROR] (%s:%d:) " M "\033[0m\n", __FILE__,     \
            __LINE__, ##__VA_ARGS__)
#define test_assert_log(A, M, ...)                                             \
    if (!(A)) {                                                                \
        log_error(M, ##__VA_ARGS__);                                           \
        assert(A);                                                             \
    } else {                                                                   \
        log_info(M, ##__VA_ARGS__);                                            \
    }
#define test_assert(A, M, ...)                                                 \
    if (!(A)) {                                                                \
        log_error(M, ##__VA_ARGS__);                                           \
        assert(A);                                                             \
    }

/*
 * Always return the frame of generated packets
 */
#define vlib_frame_vector_args test_vlib_frame_vector_args
void *test_vlib_frame_vector_args(vlib_frame_t *f) { return buffers_vector; }

/* Synthetic value for vnet_feature_next  */
#define NEXT_PASSTHROUGH 4242

#define vnet_feature_next_u16 test_vnet_feature_next_u16
void vnet_feature_next_u16(u16 *next0, vlib_buffer_t *b0) {
    *next0 = NEXT_PASSTHROUGH;
}

/* Gather output packets */
#define vlib_buffer_enqueue_to_next test_vlib_buffer_enqueue_to_next
void test_vlib_buffer_enqueue_to_next(vlib_main_t *vm,
                                      vlib_node_runtime_t *node, u32 *buffers,
                                      u16 *nexts, uword count) {
    vec_add(results_next, nexts, count);
    vec_add(results_bi, buffers, count);
}

pnat_trace_t trace = {0};
#define vlib_add_trace test_vlib_add_trace
void *test_vlib_add_trace(vlib_main_t *vm, vlib_node_runtime_t *r,
                          vlib_buffer_t *b, u32 n_data_bytes) {
    return &trace;
}

#define vlib_get_buffers test_vlib_get_buffers
void test_vlib_get_buffers(vlib_main_t *vm, u32 *bi, vlib_buffer_t **b,
                           int count) {
    int i;
    for (i = 0; i < count; i++) {
        b[i] = (vlib_buffer_t *)&buffers[bi[i]];
    }
}

vlib_buffer_t *test_vlib_get_buffer(u32 bi) {
    return (vlib_buffer_t *)&buffers[bi];
}

/* Must be included here to allow the above functions to override */
#include "../pnat_node.h"

/*** TESTS ***/

typedef struct {
    char *name;
    int nsend;
    char *send;
    int nexpect;
    char *expect;
    u32 expect_next_index;
} test_t;
#include "test_packets.h"

/* Rules */
typedef struct {
    char *src;
    char *dst;
    u8 proto;
    u16 sport;
    u16 dport;
    u8 from_offset;
    u8 to_offset;
    u8 clear_offset;
} test_5tuple_t;

typedef struct {
    test_5tuple_t match;
    test_5tuple_t rewrite;
    bool in;
    u32 index;
} rule_t;

rule_t rules[] = {
    {
        .match = {.dst = "2.2.2.2", .proto = 17, .dport = 6871},
        .rewrite = {.dst = "1.2.3.4"},
        .in = true,
    },
    {
        .match = {.dst = "2.2.2.2", .proto = 6, .dport = 6871},
        .rewrite = {.dst = "1.2.3.4"},
        .in = true,
    },
    {
        .match = {.dst = "2.2.2.2", .proto = 6, .dport = 6872},
        .rewrite = {.dst = "1.2.3.4", .sport = 53, .dport = 8000},
        .in = true,
    },
    {
        .match = {.dst = "2.2.2.2", .proto = 6, .dport = 6873},
        .rewrite = {.dst = "1.2.3.4", .sport = 53, .dport = 8000},
        .in = true,
    },
    {
        .match = {.dst = "2.2.2.2", .proto = 17, .dport = 6874},
        .rewrite = {.from_offset = 15, .to_offset = 19},
        .in = true,
    },
    {
        .match = {.dst = "2.2.2.2", .proto = 17, .dport = 6875},
        .rewrite = {.from_offset = 15, .to_offset = 50},
        .in = true,
    },
    {
        .match = {.dst = "2.2.2.2", .proto = 17, .dport = 6877},
        .rewrite = {.dst = "1.2.3.4", .from_offset = 15, .to_offset = 35},
        .in = true,
    },
    {
        .match = {.dst = "2.2.2.2", .proto = 17, .dport = 6876},
        .rewrite = {.clear_offset = 22},
        .in = true,
    },
};

static int fill_packets(vlib_main_t *vm, vlib_buffer_t *b, int n, char *test) {
    b->flags |= VLIB_BUFFER_IS_TRACED;

    ip4_header_t *ip = (ip4_header_t *)vlib_buffer_get_current(b);

    memcpy(ip, test, n);

    /* Do the work of SVR */
    vnet_buffer(b)->ip.reass.l4_src_port = 0;
    vnet_buffer(b)->ip.reass.l4_dst_port = 0;
    b->current_length = n;

    if (ip4_get_fragment_offset(ip))
        return 0;
    if (ip->protocol == IP_PROTOCOL_UDP) {
        udp_header_t *udp = ip4_next_header(ip);
        vnet_buffer(b)->ip.reass.l4_src_port = udp->src_port;
        vnet_buffer(b)->ip.reass.l4_dst_port = udp->dst_port;
    } else if (ip->protocol == IP_PROTOCOL_TCP) {
        tcp_header_t *tcp = ip4_next_header(ip);
        vnet_buffer(b)->ip.reass.l4_src_port = tcp->src_port;
        vnet_buffer(b)->ip.reass.l4_dst_port = tcp->dst_port;
    }
    return 0;
}

static void ruletomatch(test_5tuple_t *r, pnat_match_tuple_t *t) {
    if (r->src) {
        inet_pton(AF_INET, r->src, &t->src);
        t->mask |= PNAT_SA;
    }
    if (r->dst) {
        inet_pton(AF_INET, r->dst, &t->dst);
        t->mask |= PNAT_DA;
    }
    if (r->dport) {
        t->dport = r->dport;
        t->mask |= PNAT_DPORT;
    }
    if (r->sport) {
        t->sport = r->sport;
        t->mask |= PNAT_SPORT;
    }
    if (r->proto) {
        t->proto = r->proto;
        t->mask |= PNAT_PROTO;
    }
}

static void ruletorewrite(test_5tuple_t *r, pnat_rewrite_tuple_t *t) {
    if (r->src) {
        inet_pton(AF_INET, r->src, &t->src);
        t->mask |= PNAT_SA;
    }
    if (r->dst) {
        inet_pton(AF_INET, r->dst, &t->dst);
        t->mask |= PNAT_DA;
    }
    if (r->dport) {
        t->dport = r->dport;
        t->mask |= PNAT_DPORT;
    }
    if (r->sport) {
        t->sport = r->sport;
        t->mask |= PNAT_SPORT;
    }
    if (r->to_offset || r->from_offset) {
        t->to_offset = r->to_offset;
        t->from_offset = r->from_offset;
        t->mask |= PNAT_COPY_BYTE;
    }
    if (r->clear_offset) {
        t->clear_offset = r->clear_offset;
        t->mask |= PNAT_CLEAR_BYTE;
    }
}

static void add_translation(rule_t *r) {
    pnat_match_tuple_t match = {0};
    pnat_rewrite_tuple_t rewrite = {0};

    ruletomatch(&r->match, &match);
    ruletorewrite(&r->rewrite, &rewrite);

    int rv = pnat_binding_add(&match, &rewrite, &r->index);
    assert(rv == 0);

    rv = pnat_binding_attach(0, PNAT_IP4_INPUT, r->index);
    assert(rv == 0);
}

static void del_translation(rule_t *r) {
    int rv = pnat_binding_detach(0, PNAT_IP4_INPUT, r->index);
    assert(rv == 0);

    rv = pnat_binding_del(r->index);
    assert(rv == 0);
}

static void validate_packet(vlib_main_t *vm, char *name, u32 bi,
                            vlib_buffer_t *expected_b) {
    vlib_buffer_t *b = test_vlib_get_buffer(bi);
    assert(b);

    ip4_header_t *ip = (ip4_header_t *)vlib_buffer_get_current(b);
    ip4_header_t *expected_ip =
        (ip4_header_t *)vlib_buffer_get_current(expected_b);

    if (ip->protocol == IP_PROTOCOL_UDP || ip->protocol == IP_PROTOCOL_TCP) {
        u32 flags = ip4_tcp_udp_validate_checksum(vm, b);
        test_assert((flags & VNET_BUFFER_F_L4_CHECKSUM_CORRECT) != 0, "%s",
                    name);
        flags = ip4_tcp_udp_validate_checksum(vm, expected_b);
        test_assert((flags & VNET_BUFFER_F_L4_CHECKSUM_CORRECT) != 0, "%s",
                    name);
    }
    test_assert(b->current_length == expected_b->current_length, "%s %d vs %d",
                name, b->current_length, expected_b->current_length);

    if (memcmp(ip, expected_ip, b->current_length) != 0) {
        if (ip->protocol == IP_PROTOCOL_UDP) {
            udp_header_t *udp = ip4_next_header(ip);
            clib_warning("Received: IP: %U UDP: %U", format_ip4_header, ip,
                         (u32)sizeof(*ip), format_udp_header, udp,
                         (u32)sizeof(*udp));
            udp = ip4_next_header(expected_ip);
            clib_warning("%U", format_hexdump, ip, b->current_length);
            clib_warning("Expected: IP: %U UDP: %U", format_ip4_header,
                         expected_ip, (u32)sizeof(*ip), format_udp_header, udp,
                         (u32)sizeof(*udp));
            clib_warning("%U", format_hexdump, expected_ip,
                         expected_b->current_length);
        } else if (ip->protocol == IP_PROTOCOL_TCP) {
            tcp_header_t *tcp = ip4_next_header(ip);
            clib_warning("Received IP: %U TCP: %U", format_ip4_header, ip,
                         (u32)sizeof(*ip), format_tcp_header, tcp,
                         (u32)sizeof(*tcp));
            tcp = ip4_next_header(expected_ip);
            clib_warning("Expected IP: %U TCP: %U", format_ip4_header,
                         expected_ip, (u32)sizeof(*ip), format_tcp_header, tcp,
                         (u32)sizeof(*tcp));
        } else {
            clib_warning("Received: IP: %U", format_ip4_header, ip,
                         (u32)sizeof(*ip));
            clib_warning("Expected: IP: %U", format_ip4_header, expected_ip,
                         (u32)sizeof(*ip));
        }
        test_assert_log(0, "%s", name);
    } else {
        test_assert_log(1, "%s", name);
    }
}

extern vlib_node_registration_t pnat_input_node;

static void test_table(test_t *t, int no_tests) {
    // walk through table of tests
    int i;
    vlib_main_init();
    vlib_main_t *vm = vlib_get_first_main();

    /* Generate packet data */
    for (i = 0; i < no_tests; i++) {
        // create input buffer(s)
        fill_packets(vm, (vlib_buffer_t *)&buffers[i], t[i].nsend, t[i].send);
        fill_packets(vm, (vlib_buffer_t *)&expected[i], t[i].nexpect,
                     t[i].expect);
    }

    /* send packets through graph node */
    vlib_frame_t frame = {.n_vectors = no_tests};
    node->flags |= VLIB_NODE_FLAG_TRACE;

    pnat_node_inline(vm, node, &frame, PNAT_IP4_INPUT, VLIB_RX);

    /* verify tests */
    for (i = 0; i < no_tests; i++) {
        test_assert(t[i].expect_next_index == results_next[i], "%s", t[i].name);
        validate_packet(vm, t[i].name, results_bi[i],
                        (vlib_buffer_t *)&expected[i]);
    }
    vec_free(results_next);
    vec_free(results_bi);
}

void test_performance(void) {
    pnat_main_t *pm = &pnat_main;
    int i;
    vlib_main_t *vm = vlib_get_first_main();

    for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        add_translation(&rules[i]);
    }
    assert(pool_elts(pm->translations) == sizeof(rules) / sizeof(rules[0]));

    int no_tests = sizeof(tests_packets) / sizeof(tests_packets[0]);
    /* Generate packet data */
    for (i = 0; i < VLIB_FRAME_SIZE; i++) {
        // create input buffer(s)
        fill_packets(vm, (vlib_buffer_t *)&buffers[i],
                     tests_packets[i % no_tests].nsend,
                     tests_packets[i % no_tests].send);
        // fill_packets(vm, (vlib_buffer_t *)&expected[i], &tests[i %
        // no_tests].expect);
    }

    /* send packets through graph node */
    vlib_frame_t frame = {.n_vectors = VLIB_FRAME_SIZE};
    node->flags &= ~VLIB_NODE_FLAG_TRACE;

    int j;
    for (j = 0; j < 10000; j++) {
        pnat_node_inline(vm, node, &frame, PNAT_IP4_INPUT, VLIB_RX);

#if 0
    for (i = 0; i < VLIB_FRAME_SIZE; i++) {
        assert(tests[i % no_tests].expect_next_index == results_next[i]);
        validate_packet(vm, tests[i % no_tests].name, results_bi[i], (vlib_buffer_t *)&expected[i]);
    }
#endif
        vec_free(results_next);
        vec_free(results_bi);
    }

    for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        del_translation(&rules[i]);
    }
    assert(pool_elts(pm->translations) == 0);
    assert(pool_elts(pm->interfaces) == 0);
}

void test_packets(void) {
    pnat_main_t *pm = &pnat_main;
    int i;
    for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        add_translation(&rules[i]);
    }
    assert(pool_elts(pm->translations) == sizeof(rules) / sizeof(rules[0]));

    test_table(tests_packets, sizeof(tests_packets) / sizeof(tests_packets[0]));

    for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        del_translation(&rules[i]);
    }
    assert(pool_elts(pm->translations) == 0);
    assert(pool_elts(pm->interfaces) == 0);
}

static void test_attach(void) {
    pnat_attachment_point_t attachment = PNAT_IP4_INPUT;
    u32 binding_index = 0;
    u32 sw_if_index = 0;
    int rv = pnat_binding_attach(sw_if_index, attachment, binding_index);
    test_assert(rv == -1, "binding_attach - nothing to attach");

    rv = pnat_binding_detach(sw_if_index, attachment, 1234);
    test_assert(rv == -1, "binding_detach - nothing to detach");

    pnat_match_tuple_t match = {.mask = PNAT_SA};
    pnat_rewrite_tuple_t rewrite = {.mask = PNAT_SA};
    rv = pnat_binding_add(&match, &rewrite, &binding_index);
    assert(rv == 0);

    rv = pnat_binding_attach(sw_if_index, attachment, binding_index);
    test_assert(rv == 0, "binding_attach - rule");

    rv = pnat_binding_detach(sw_if_index, attachment, binding_index);
    test_assert(rv == 0, "binding_detach - rule");

    rv = pnat_binding_del(binding_index);
    assert(rv == 0);
}

static void test_del_before_detach(void) {
    pnat_attachment_point_t attachment = PNAT_IP4_INPUT;
    u32 binding_index = 0;
    u32 sw_if_index = 0;

    /* Ensure 5-tuple here will not duplicate with other tests cause this will
     * not be removed from flow cache */
    rule_t rule = {
        .match = {.dst = "123.123.123.123", .proto = 17, .dport = 6871},
        .rewrite = {.dst = "1.2.3.4"},
        .in = true,
    };

    add_translation(&rule);

    int rv = pnat_binding_del(binding_index);
    assert(rv == 0);

    test_table(&tests_missing_rule[0], 1);

    /* For now if you have deleted before detach, can't find key */
    rv = pnat_binding_detach(sw_if_index, attachment, binding_index);
    test_assert(rv == -1, "binding_detach - failure");

    /* Re-add the rule and try again */
    pnat_match_tuple_t match = {0};
    pnat_rewrite_tuple_t rewrite = {0};
    ruletomatch(&rule.match, &match);
    ruletorewrite(&rule.rewrite, &rewrite);
    rv = pnat_binding_add(&match, &rewrite, &binding_index);
    assert(rv == 0);
    rv = pnat_binding_detach(sw_if_index, attachment, binding_index);
    test_assert(rv == 0, "binding_detach - pass");
    rv = pnat_binding_del(binding_index);
    assert(rv == 0);
}

void test_api(void) {
    test_attach();
    test_del_before_detach();
}

void test_checksum(void) {
    int i;
    vlib_main_t *vm = vlib_get_first_main();
    pnat_main_t *pm = &pnat_main;

    test_t test = {
        .name = "checksum",
        .nsend = 28,
        .send =
            (char[]){0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11,
                     0x74, 0xcb, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                     0x00, 0x50, 0x1a, 0xd7, 0x00, 0x08, 0xde, 0xb1},
    };

    for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        add_translation(&rules[i]);
    }
    assert(pool_elts(pm->translations) == sizeof(rules) / sizeof(rules[0]));

    /* send packets through graph node */
    vlib_frame_t frame = {.n_vectors = 1};
    node->flags |= VLIB_NODE_FLAG_TRACE;

    ip4_header_t *ip =
        (ip4_header_t *)vlib_buffer_get_current((vlib_buffer_t *)&buffers[0]);

    for (i = 0; i < 65535; i++) {

        /* Get a buffer. Loop through 64K variations of it to check checksum */
        memset(&buffers[0], 0, 2048);
        fill_packets(vm, (vlib_buffer_t *)&buffers[0], test.nsend, test.send);

        ip->src_address.as_u32 = i;
        ip->checksum = 0;
        ip->checksum = ip4_header_checksum(ip);
        pnat_node_inline(vm, node, &frame, PNAT_IP4_INPUT, VLIB_RX);
    }

    test_assert_log(1, "%s", test.name);

    for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        del_translation(&rules[i]);
    }
}

static u16 compute_icmp_csum(const void *data, u32 len) {
    ip_csum_t sum = ip_incremental_checksum(0, (void *)data, len);
    u16 folded = ~ip_csum_fold(sum);
    return folded;
}

static void test_fragments_and_icmp_errors(void) {
    vlib_main_t *vm = vlib_get_first_main();

    /* 1. Fragmented UDP over 1:1 destination rewrite (SVR provides ports) */
    pnat_match_tuple_t match_da = {.mask = PNAT_DA};
    pnat_rewrite_tuple_t rewrite_da = {.mask = PNAT_DA};
    inet_pton(AF_INET, "203.0.113.81", &match_da.dst);
    inet_pton(AF_INET, "10.164.10.11", &rewrite_da.dst);
    u32 bind_da = ~0;
    assert(pnat_binding_add(&match_da, &rewrite_da, &bind_da) == 0);
    assert(pnat_binding_attach(0, PNAT_IP4_INPUT, bind_da) == 0);

    /* Build full 52B IPv4+UDP packet (20B IP + 8B UDP + 24B payload) */
    memset(&buffers[2], 0, sizeof(buffers[2]));
    vlib_buffer_t *full_b = (vlib_buffer_t *)&buffers[2];
    ip4_header_t *full_ip = (ip4_header_t *)vlib_buffer_get_current(full_b);
    full_ip->ip_version_and_header_length = 0x45;
    full_ip->ttl = 64;
    full_ip->protocol = IP_PROTOCOL_UDP;
    full_ip->length = clib_host_to_net_u16(52);
    full_ip->fragment_id = clib_host_to_net_u16(0x4242);
    inet_pton(AF_INET, "198.18.200.2", &full_ip->src_address);
    inet_pton(AF_INET, "203.0.113.81", &full_ip->dst_address);
    udp_header_t *full_udp = ip4_next_header(full_ip);
    full_udp->src_port = clib_host_to_net_u16(51000);
    full_udp->dst_port = clib_host_to_net_u16(53);
    full_udp->length = clib_host_to_net_u16(32);
    u8 *full_payload = (u8 *)(full_udp + 1);
    for (int k = 0; k < 24; k++)
        full_payload[k] = (u8)(0xa0 + k);
    full_b->current_length = 52;
    full_udp->checksum = ip4_tcp_udp_compute_checksum(vm, full_b, full_ip);
    full_ip->checksum = ip4_header_checksum(full_ip);

    /* Split into Frag #0 (20B IP + 16B = 8B UDP + 8B data, MF=1, off=0)
     * and Frag #1 (20B IP + 16B data, MF=0, off=2 = 16 bytes) */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    memset(&buffers[1], 0, sizeof(buffers[1]));
    vlib_buffer_t *f0 = (vlib_buffer_t *)&buffers[0];
    vlib_buffer_t *f1 = (vlib_buffer_t *)&buffers[1];
    ip4_header_t *ip0 = (ip4_header_t *)vlib_buffer_get_current(f0);
    ip4_header_t *ip1 = (ip4_header_t *)vlib_buffer_get_current(f1);

    memcpy(ip0, full_ip, 36);
    ip0->length = clib_host_to_net_u16(36);
    ip0->flags_and_fragment_offset =
        clib_host_to_net_u16(IP4_HEADER_FLAG_MORE_FRAGMENTS);
    ip0->checksum = 0;
    ip0->checksum = ip4_header_checksum(ip0);
    f0->current_length = 36;
    vnet_buffer(f0)->ip.reass.l4_src_port = full_udp->src_port;
    vnet_buffer(f0)->ip.reass.l4_dst_port = full_udp->dst_port;

    memcpy(ip1, full_ip, 20);
    memcpy((u8 *)ip1 + 20, (u8 *)full_ip + 36, 16);
    ip1->length = clib_host_to_net_u16(36);
    ip1->flags_and_fragment_offset = clib_host_to_net_u16(2); /* 16 / 8 */
    ip1->checksum = 0;
    ip1->checksum = ip4_header_checksum(ip1);
    f1->current_length = 36;
    vnet_buffer(f1)->ip.reass.l4_src_port = full_udp->src_port;
    vnet_buffer(f1)->ip.reass.l4_dst_port = full_udp->dst_port;

    vlib_frame_t frame2 = {.n_vectors = 2};
    pnat_node_inline(vm, node, &frame2, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    test_assert(ip4_header_checksum_is_valid(ip0), "frag0 ip4 checksum");
    test_assert(ip4_header_checksum_is_valid(ip1), "frag1 ip4 checksum");
    test_assert(memcmp(&ip0->dst_address, &rewrite_da.dst, 4) == 0,
                "frag0 dst rewritten");
    test_assert(memcmp(&ip1->dst_address, &rewrite_da.dst, 4) == 0,
                "frag1 dst rewritten");

    /* Reassemble f0 + f1 and verify end-to-end UDP checksum! */
    memset(&buffers[3], 0, sizeof(buffers[3]));
    vlib_buffer_t *reass_b = (vlib_buffer_t *)&buffers[3];
    ip4_header_t *reass_ip = (ip4_header_t *)vlib_buffer_get_current(reass_b);
    memcpy(reass_ip, ip0, 36);
    memcpy((u8 *)reass_ip + 36, (u8 *)ip1 + 20, 16);
    reass_ip->length = clib_host_to_net_u16(52);
    reass_ip->flags_and_fragment_offset = 0;
    reass_ip->checksum = 0;
    reass_ip->checksum = ip4_header_checksum(reass_ip);
    reass_b->current_length = 52;
    u32 l4_flags = ip4_tcp_udp_validate_checksum(vm, reass_b);
    test_assert_log((l4_flags & VNET_BUFFER_F_L4_CHECKSUM_CORRECT) != 0,
                    "reassembled fragmented UDP L4 checksum valid");

    /* 2. Inbound ICMP Type 3 Code 4 (Fragmentation Needed) quoting full TCP */
    memset(&buffers[4], 0, sizeof(buffers[4]));
    vlib_buffer_t *orig_tcp_b = (vlib_buffer_t *)&buffers[4];
    ip4_header_t *orig_ip = (ip4_header_t *)vlib_buffer_get_current(orig_tcp_b);
    orig_ip->ip_version_and_header_length = 0x45;
    orig_ip->ttl = 63;
    orig_ip->protocol = IP_PROTOCOL_TCP;
    orig_ip->length = clib_host_to_net_u16(40);
    inet_pton(AF_INET, "203.0.113.81", &orig_ip->src_address);
    inet_pton(AF_INET, "198.18.200.2", &orig_ip->dst_address);
    tcp_header_t *orig_tcp = ip4_next_header(orig_ip);
    orig_tcp->src_port = clib_host_to_net_u16(443);
    orig_tcp->dst_port = clib_host_to_net_u16(54321);
    orig_tcp->data_offset_and_reserved = (5 << 4);
    orig_tcp_b->current_length = 40;
    orig_tcp->checksum = ip4_tcp_udp_compute_checksum(vm, orig_tcp_b, orig_ip);
    orig_ip->checksum = ip4_header_checksum(orig_ip);

    memset(&buffers[0], 0, sizeof(buffers[0]));
    vlib_buffer_t *ptb_b = (vlib_buffer_t *)&buffers[0];
    ip4_header_t *ptb_ip = (ip4_header_t *)vlib_buffer_get_current(ptb_b);
    ptb_ip->ip_version_and_header_length = 0x45;
    ptb_ip->ttl = 62;
    ptb_ip->protocol = IP_PROTOCOL_ICMP;
    ptb_ip->length = clib_host_to_net_u16(20 + 8 + 40);
    inet_pton(AF_INET, "198.18.199.2", &ptb_ip->src_address);
    inet_pton(AF_INET, "203.0.113.81", &ptb_ip->dst_address);
    icmp46_header_t *ptb_icmp = ip4_next_header(ptb_ip);
    ptb_icmp->type = ICMP4_destination_unreachable;
    ptb_icmp->code =
        ICMP4_destination_unreachable_fragmentation_needed_and_dont_fragment_set;
    *((u16 *)((u8 *)ptb_icmp + 6)) = clib_host_to_net_u16(1350);
    memcpy((u8 *)ptb_icmp + 8, orig_ip, 40);
    ptb_icmp->checksum = compute_icmp_csum(ptb_icmp, 8 + 40);
    ptb_ip->checksum = ip4_header_checksum(ptb_ip);
    ptb_b->current_length = 20 + 8 + 40;

    vlib_frame_t frame1 = {.n_vectors = 1};
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    ip4_header_t *inner_after = (ip4_header_t *)((u8 *)ptb_icmp + 8);
    test_assert(ip4_header_checksum_is_valid(ptb_ip), "outer ICMP IP csum");
    test_assert(ip4_header_checksum_is_valid(inner_after), "inner IP csum");
    test_assert(memcmp(&ptb_ip->dst_address, &rewrite_da.dst, 4) == 0,
                "outer dst translated");
    test_assert(memcmp(&inner_after->src_address, &rewrite_da.dst, 4) == 0,
                "inner quoted src translated");
    test_assert(compute_icmp_csum(ptb_icmp, 8 + 40) == 0,
                "outer ICMP checksum valid after inner translation");

    memset(&buffers[5], 0, sizeof(buffers[5]));
    vlib_buffer_t *inner_chk_b = (vlib_buffer_t *)&buffers[5];
    memcpy(vlib_buffer_get_current(inner_chk_b), inner_after, 40);
    inner_chk_b->current_length = 40;
    u32 inner_l4_flags = ip4_tcp_udp_validate_checksum(vm, inner_chk_b);
    test_assert_log((inner_l4_flags & VNET_BUFFER_F_L4_CHECKSUM_CORRECT) != 0,
                    "ICMP PTB inner TCP checksum & outer ICMP checksum valid");

    assert(pnat_binding_detach(0, PNAT_IP4_INPUT, bind_da) == 0);
    assert(pnat_binding_del(bind_da) == 0);

    /* 3. Inbound ICMP PTB matching 5-tuple port-rewrite rule (rules[2]) */
    add_translation(&rules[2]);
    memset(orig_ip, 0, 40);
    orig_ip->ip_version_and_header_length = 0x45;
    orig_ip->ttl = 63;
    orig_ip->protocol = IP_PROTOCOL_TCP;
    orig_ip->length = clib_host_to_net_u16(40);
    inet_pton(AF_INET, "2.2.2.2", &orig_ip->src_address);
    inet_pton(AF_INET, "1.1.1.1", &orig_ip->dst_address);
    orig_tcp = ip4_next_header(orig_ip);
    orig_tcp->src_port = clib_host_to_net_u16(6872);
    orig_tcp->dst_port = clib_host_to_net_u16(80);
    orig_tcp->data_offset_and_reserved = (5 << 4);
    orig_tcp_b->current_length = 40;
    orig_tcp->checksum = ip4_tcp_udp_compute_checksum(vm, orig_tcp_b, orig_ip);
    orig_ip->checksum = ip4_header_checksum(orig_ip);

    memset(&buffers[0], 0, sizeof(buffers[0]));
    ptb_ip->ip_version_and_header_length = 0x45;
    ptb_ip->ttl = 62;
    ptb_ip->protocol = IP_PROTOCOL_ICMP;
    ptb_ip->length = clib_host_to_net_u16(20 + 8 + 40);
    inet_pton(AF_INET, "9.9.9.9", &ptb_ip->src_address);
    inet_pton(AF_INET, "2.2.2.2", &ptb_ip->dst_address);
    ptb_icmp->type = ICMP4_destination_unreachable;
    ptb_icmp->code =
        ICMP4_destination_unreachable_fragmentation_needed_and_dont_fragment_set;
    *((u16 *)((u8 *)ptb_icmp + 6)) = clib_host_to_net_u16(1400);
    memcpy((u8 *)ptb_icmp + 8, orig_ip, 40);
    ptb_icmp->checksum = compute_icmp_csum(ptb_icmp, 8 + 40);
    ptb_ip->checksum = ip4_header_checksum(ptb_ip);
    ptb_b->current_length = 20 + 8 + 40;

    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    tcp_header_t *inner_tcp_after = ip4_next_header(inner_after);
    ip4_address_t exp_dst;
    inet_pton(AF_INET, "1.2.3.4", &exp_dst);
    test_assert(ptb_ip->dst_address.as_u32 == exp_dst.as_u32,
                "5-tuple PTB outer dst");
    test_assert(inner_after->src_address.as_u32 == exp_dst.as_u32,
                "5-tuple PTB inner src");
    test_assert(clib_net_to_host_u16(inner_tcp_after->src_port) == 8000 &&
                    clib_net_to_host_u16(inner_tcp_after->dst_port) == 53,
                "5-tuple PTB inner ports rewritten");
    test_assert_log(compute_icmp_csum(ptb_icmp, 8 + 40) == 0,
                    "5-tuple port-rewrite ICMP PTB checksum valid");

    /* 4. RFC 792 truncated 8-byte TCP quote (no inner TCP checksum present) */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    ptb_ip->ip_version_and_header_length = 0x45;
    ptb_ip->ttl = 62;
    ptb_ip->protocol = IP_PROTOCOL_ICMP;
    ptb_ip->length = clib_host_to_net_u16(20 + 8 + 28);
    inet_pton(AF_INET, "9.9.9.9", &ptb_ip->src_address);
    inet_pton(AF_INET, "2.2.2.2", &ptb_ip->dst_address);
    ptb_icmp->type = ICMP4_destination_unreachable;
    ptb_icmp->code =
        ICMP4_destination_unreachable_fragmentation_needed_and_dont_fragment_set;
    *((u16 *)((u8 *)ptb_icmp + 6)) = clib_host_to_net_u16(1350);
    memcpy((u8 *)ptb_icmp + 8, orig_ip, 28);
    ptb_icmp->checksum = compute_icmp_csum(ptb_icmp, 8 + 28);
    ptb_ip->checksum = ip4_header_checksum(ptb_ip);
    ptb_b->current_length = 20 + 8 + 28;

    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    test_assert(ptb_ip->dst_address.as_u32 == exp_dst.as_u32,
                "8B truncated TCP PTB outer dst");
    test_assert(clib_net_to_host_u16(inner_tcp_after->src_port) == 8000 &&
                    clib_net_to_host_u16(inner_tcp_after->dst_port) == 53,
                "8B truncated TCP PTB inner ports");
    test_assert_log(compute_icmp_csum(ptb_icmp, 8 + 28) == 0,
                    "8B truncated TCP PTB outer ICMP checksum valid");

    /* 5. Spoofed outer.dst != inner.src MUST NOT match 5-tuple fallback */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    ptb_ip->ip_version_and_header_length = 0x45;
    ptb_ip->ttl = 62;
    ptb_ip->protocol = IP_PROTOCOL_ICMP;
    ptb_ip->length = clib_host_to_net_u16(20 + 8 + 40);
    inet_pton(AF_INET, "9.9.9.9", &ptb_ip->src_address);
    inet_pton(AF_INET, "8.8.8.8", &ptb_ip->dst_address);
    ptb_icmp->type = ICMP4_destination_unreachable;
    ptb_icmp->code =
        ICMP4_destination_unreachable_fragmentation_needed_and_dont_fragment_set;
    memcpy((u8 *)ptb_icmp + 8, orig_ip, 40);
    ptb_icmp->checksum = compute_icmp_csum(ptb_icmp, 8 + 40);
    ptb_ip->checksum = ip4_header_checksum(ptb_ip);
    ptb_b->current_length = 20 + 8 + 40;

    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    ip4_address_t untouched_dst;
    inet_pton(AF_INET, "8.8.8.8", &untouched_dst);
    test_assert_log(ptb_ip->dst_address.as_u32 == untouched_dst.as_u32 &&
                        clib_net_to_host_u16(inner_tcp_after->src_port) == 6872,
                    "spoofed outer.dst != inner.src rejected");

    del_translation(&rules[2]);

    /* 6. Quoted non-first fragment inside 1:1 PNAT_DA ICMP error (ports NOT
     * touched) */
    assert(pnat_binding_add(&match_da, &rewrite_da, &bind_da) == 0);
    assert(pnat_binding_attach(0, PNAT_IP4_INPUT, bind_da) == 0);

    memset(&buffers[0], 0, sizeof(buffers[0]));
    ptb_ip->ip_version_and_header_length = 0x45;
    ptb_ip->ttl = 62;
    ptb_ip->protocol = IP_PROTOCOL_ICMP;
    ptb_ip->length = clib_host_to_net_u16(20 + 8 + 28);
    inet_pton(AF_INET, "198.18.199.2", &ptb_ip->src_address);
    inet_pton(AF_INET, "203.0.113.81", &ptb_ip->dst_address);
    ptb_icmp->type = ICMP4_time_exceeded;
    ptb_icmp->code = 1; /* fragment reassembly time exceeded */
    ip4_header_t *qfrag = (ip4_header_t *)((u8 *)ptb_icmp + 8);
    qfrag->ip_version_and_header_length = 0x45;
    qfrag->ttl = 1;
    qfrag->protocol = IP_PROTOCOL_UDP;
    qfrag->length = clib_host_to_net_u16(28);
    qfrag->flags_and_fragment_offset = clib_host_to_net_u16(2); /* offset 16B */
    inet_pton(AF_INET, "203.0.113.81", &qfrag->src_address);
    inet_pton(AF_INET, "198.18.200.2", &qfrag->dst_address);
    qfrag->checksum = ip4_header_checksum(qfrag);
    u8 *qpayload = (u8 *)(qfrag + 1);
    for (int k = 0; k < 8; k++)
        qpayload[k] = (u8)(0x55 + k);
    ptb_icmp->checksum = compute_icmp_csum(ptb_icmp, 8 + 28);
    ptb_ip->checksum = ip4_header_checksum(ptb_ip);
    ptb_b->current_length = 20 + 8 + 28;

    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    test_assert(memcmp(&qfrag->src_address, &rewrite_da.dst, 4) == 0,
                "quoted non-first frag inner src translated");
    test_assert(qpayload[0] == 0x55 && qpayload[7] == 0x5c,
                "quoted non-first frag payload bytes untouched");
    test_assert_log(compute_icmp_csum(ptb_icmp, 8 + 28) == 0,
                    "quoted non-first frag outer ICMP checksum valid");

    assert(pnat_binding_detach(0, PNAT_IP4_INPUT, bind_da) == 0);
    assert(pnat_binding_del(bind_da) == 0);
}

static void build_udp_ip4_pkt(vlib_main_t *vm, u8 *buf, u32 l3_len,
                              const char *src, const char *dst, u16 sport,
                              u16 dport) {
    ip4_header_t *ip = (ip4_header_t *)buf;
    ip->ip_version_and_header_length = 0x45;
    ip->ttl = 64;
    ip->protocol = IP_PROTOCOL_UDP;
    ip->length = clib_host_to_net_u16((u16)l3_len);
    inet_pton(AF_INET, src, &ip->src_address);
    inet_pton(AF_INET, dst, &ip->dst_address);
    ip->checksum = ip4_header_checksum(ip);

    if (l3_len >= sizeof(ip4_header_t) + sizeof(udp_header_t)) {
        udp_header_t *udp = (udp_header_t *)(ip + 1);
        udp->src_port = clib_host_to_net_u16(sport);
        udp->dst_port = clib_host_to_net_u16(dport);
        udp->length = clib_host_to_net_u16((u16)(l3_len - sizeof(*ip)));
        udp->checksum = 0;
    }
}

static void test_metrics(void) {
    pnat_main_t *pm = &pnat_main;
    vlib_main_t *vm = vlib_get_first_main();
    vlib_frame_t frame1 = {.n_vectors = 1};
    vlib_counter_t c;

    /* 1. Default OFF: zero statseg allocation, traffic does not init/count */
    test_assert_log(pm->metrics_enabled == 0 && pm->metrics_initialized == 0 &&
                        pm->binding_rx_counters.counters == NULL &&
                        pm->binding_tx_counters.counters == NULL &&
                        pm->binding_epoch_map.counters == NULL,
                    "metrics disabled and uninitialized by default");

    pnat_match_tuple_t m_rx = {.mask = PNAT_DA};
    pnat_rewrite_tuple_t r_rx = {.mask = PNAT_DA};
    inet_pton(AF_INET, "203.0.113.10", &m_rx.dst);
    inet_pton(AF_INET, "10.0.0.10", &r_rx.dst);
    u32 rx_idx = ~0;
    assert(pnat_binding_add(&m_rx, &r_rx, &rx_idx) == 0);
    assert(pnat_binding_attach(0, PNAT_IP4_INPUT, rx_idx) == 0);

    pnat_match_tuple_t m_tx = {.mask = PNAT_SA};
    pnat_rewrite_tuple_t r_tx = {.mask = PNAT_SA};
    inet_pton(AF_INET, "10.0.0.10", &m_tx.src);
    inet_pton(AF_INET, "203.0.113.10", &r_tx.src);
    u32 tx_idx = ~0;
    assert(pnat_binding_add(&m_tx, &r_tx, &tx_idx) == 0);
    assert(pnat_binding_attach(0, PNAT_IP4_OUTPUT, tx_idx) == 0);

    /* Send pre-enable RX & TX traffic */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    vlib_buffer_t *b0 = (vlib_buffer_t *)&buffers[0];
    build_udp_ip4_pkt(vm, vlib_buffer_get_current(b0), 60, "198.51.100.2",
                      "203.0.113.10", 12345, 80);
    b0->current_length = 60;
    vnet_buffer(b0)->sw_if_index[VLIB_RX] = 0;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    memset(&buffers[0], 0, sizeof(buffers[0]));
    build_udp_ip4_pkt(vm, (u8 *)vlib_buffer_get_current(b0) + 14, 52,
                      "10.0.0.10", "198.51.100.2", 80, 12345);
    b0->current_length = 14 + 52;
    vnet_buffer(b0)->sw_if_index[VLIB_TX] = 0;
    vnet_buffer(b0)->ip.save_rewrite_length = 14;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_OUTPUT, VLIB_TX);
    vec_free(results_next);
    vec_free(results_bi);

    test_assert_log(pm->metrics_initialized == 0 &&
                        pm->binding_rx_counters.counters == NULL,
                    "pre-enable traffic leaves statseg unallocated");

    /* 2. Enable with pre-existing bindings -> epoch >= 1 and zeroed counters
     */
    assert(pnat_set_metrics_config(true) == 0);
    test_assert_log(pm->metrics_enabled == 1 && pm->metrics_initialized == 1,
                    "metrics enabled via pnat_set_metrics_config(true)");
    u64 rx_epoch0 = pm->binding_epoch_map.counters[0][rx_idx];
    u64 tx_epoch0 = pm->binding_epoch_map.counters[0][tx_idx];
    test_assert(rx_epoch0 >= 1 && tx_epoch0 >= 1 && rx_epoch0 != tx_epoch0,
                "pre-existing bindings assigned nonzero epochs");
    vlib_get_combined_counter(&pm->binding_rx_counters, rx_idx, &c);
    test_assert(c.packets == 0 && c.bytes == 0,
                "rx counter starts at zero on enable");
    vlib_get_combined_counter(&pm->binding_tx_counters, tx_idx, &c);
    test_assert(c.packets == 0 && c.bytes == 0,
                "tx counter starts at zero on enable");

    /* 3a. Single-buffer RX packet (60B L3) */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    build_udp_ip4_pkt(vm, vlib_buffer_get_current(b0), 60, "198.51.100.2",
                      "203.0.113.10", 12345, 80);
    b0->current_length = 60;
    vnet_buffer(b0)->sw_if_index[VLIB_RX] = 0;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    /* 3b. Chained multi-buffer RX packet (40B + 44B = 84B L3, slow path) */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    memset(&buffers[1], 0, sizeof(buffers[1]));
    vlib_buffer_t *b1 = (vlib_buffer_t *)&buffers[1];
    build_udp_ip4_pkt(vm, vlib_buffer_get_current(b0), 84, "198.51.100.2",
                      "203.0.113.10", 12346, 80);
    b0->current_length = 40;
    b0->flags = VLIB_BUFFER_NEXT_PRESENT;
    b0->next_buffer = 1;
    b1->current_length = 44;
    vnet_buffer(b0)->sw_if_index[VLIB_RX] = 0;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    vlib_get_combined_counter(&pm->binding_rx_counters, rx_idx, &c);
    test_assert_log(c.packets == 2 && c.bytes == 144,
                    "RX counts single + chained multi-buffer L3 bytes (2/144)");

    /* 3c. TX packet with 14B L2 rewrite header excluded (52B L3) */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    memset(vlib_buffer_get_current(b0), 0xaa, 14);
    build_udp_ip4_pkt(vm, (u8 *)vlib_buffer_get_current(b0) + 14, 52,
                      "10.0.0.10", "198.51.100.2", 80, 12345);
    b0->current_length = 14 + 52;
    vnet_buffer(b0)->sw_if_index[VLIB_TX] = 0;
    vnet_buffer(b0)->ip.save_rewrite_length = 14;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_OUTPUT, VLIB_TX);
    vec_free(results_next);
    vec_free(results_bi);

    vlib_get_combined_counter(&pm->binding_tx_counters, tx_idx, &c);
    test_assert_log(c.packets == 1 && c.bytes == 52,
                    "TX excludes 14B L2 rewrite header (1/52)");

    /* 3d. Chained multi-buffer TX with VLIB_BUFFER_TOTAL_LENGTH_VALID fast
     * path */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    memset(&buffers[1], 0, sizeof(buffers[1]));
    memset(vlib_buffer_get_current(b0), 0xaa, 14);
    build_udp_ip4_pkt(vm, (u8 *)vlib_buffer_get_current(b0) + 14, 76,
                      "10.0.0.10", "198.51.100.2", 80, 12346);
    b0->current_length = 14 + 40;
    b0->flags = VLIB_BUFFER_NEXT_PRESENT | VLIB_BUFFER_TOTAL_LENGTH_VALID;
    b0->total_length_not_including_first_buffer = 36;
    b0->next_buffer = 1;
    b1->current_length = 36;
    vnet_buffer(b0)->sw_if_index[VLIB_TX] = 0;
    vnet_buffer(b0)->ip.save_rewrite_length = 14;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_OUTPUT, VLIB_TX);
    vec_free(results_next);
    vec_free(results_bi);

    vlib_get_combined_counter(&pm->binding_tx_counters, tx_idx, &c);
    test_assert_log(
        c.packets == 2 && c.bytes == 128,
        "TX chained multi-buf TOTAL_LENGTH_VALID excludes rewrite (2/128)");

    /* 3e. tot_len <= iph_offset underflow guard (no wrap, 0 L3 bytes) */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    b0->current_length = 14;
    pnat_metrics_count_packet(vm, pm, PNAT_IP4_OUTPUT, b0, 14, tx_idx);
    b0->current_length = 10;
    pnat_metrics_count_packet(vm, pm, PNAT_IP4_OUTPUT, b0, 14, tx_idx);
    vlib_get_combined_counter(&pm->binding_tx_counters, tx_idx, &c);
    test_assert_log(c.packets == 4 && c.bytes == 128,
                    "tot_len <= iph_offset underflow guard counts 0 bytes");

    /* 4. Dropped (tooshort) & miss packets are NOT counted */
    memset(&buffers[0], 0, sizeof(buffers[0]));
    build_udp_ip4_pkt(vm, vlib_buffer_get_current(b0), 28, "198.51.100.2",
                      "203.0.113.10", 12345, 80);
    b0->current_length = 22; /* < 20+8 UDP header -> PNAT_ERROR_TOOSHORT */
    vnet_buffer(b0)->sw_if_index[VLIB_RX] = 0;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    test_assert(results_next[0] == PNAT_NEXT_DROP, "tooshort dropped");
    vec_free(results_next);
    vec_free(results_bi);

    memset(&buffers[0], 0, sizeof(buffers[0]));
    build_udp_ip4_pkt(vm, vlib_buffer_get_current(b0), 48, "198.51.100.2",
                      "198.51.100.99", 12345, 80);
    b0->current_length = 48;
    vnet_buffer(b0)->sw_if_index[VLIB_RX] = 0;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    test_assert(results_next[0] == NEXT_PASSTHROUGH, "miss passthrough");
    vec_free(results_next);
    vec_free(results_bi);

    vlib_get_combined_counter(&pm->binding_rx_counters, rx_idx, &c);
    test_assert_log(c.packets == 2 && c.bytes == 144,
                    "drop and miss packets excluded from counters");

    /* 5. ICMPv4 error miss-rewrite fallback IS counted */
    pnat_match_tuple_t m_5t = {.mask = PNAT_DA | PNAT_PROTO | PNAT_DPORT,
                               .proto = IP_API_PROTO_TCP,
                               .dport = 8443};
    pnat_rewrite_tuple_t r_5t = {.mask = PNAT_DA | PNAT_DPORT, .dport = 8080};
    inet_pton(AF_INET, "203.0.113.20", &m_5t.dst);
    inet_pton(AF_INET, "10.0.0.20", &r_5t.dst);
    u32 idx_5t = ~0;
    assert(pnat_binding_add(&m_5t, &r_5t, &idx_5t) == 0);
    assert(pnat_binding_attach(1, PNAT_IP4_INPUT, idx_5t) == 0);

    memset(&buffers[4], 0, sizeof(buffers[4]));
    vlib_buffer_t *orig_b = (vlib_buffer_t *)&buffers[4];
    ip4_header_t *orig_ip = (ip4_header_t *)vlib_buffer_get_current(orig_b);
    orig_ip->ip_version_and_header_length = 0x45;
    orig_ip->ttl = 64;
    orig_ip->protocol = IP_PROTOCOL_TCP;
    orig_ip->length = clib_host_to_net_u16(40);
    inet_pton(AF_INET, "203.0.113.20", &orig_ip->src_address);
    inet_pton(AF_INET, "198.51.100.3", &orig_ip->dst_address);
    tcp_header_t *orig_tcp = (tcp_header_t *)(orig_ip + 1);
    orig_tcp->src_port = clib_host_to_net_u16(8443);
    orig_tcp->dst_port = clib_host_to_net_u16(55111);
    orig_b->current_length = 40;
    orig_tcp->checksum = ip4_tcp_udp_compute_checksum(vm, orig_b, orig_ip);
    orig_ip->checksum = ip4_header_checksum(orig_ip);

    memset(&buffers[0], 0, sizeof(buffers[0]));
    ip4_header_t *ptb_ip = (ip4_header_t *)vlib_buffer_get_current(b0);
    ptb_ip->ip_version_and_header_length = 0x45;
    ptb_ip->ttl = 62;
    ptb_ip->protocol = IP_PROTOCOL_ICMP;
    ptb_ip->length = clib_host_to_net_u16(20 + 8 + 40);
    inet_pton(AF_INET, "198.18.199.2", &ptb_ip->src_address);
    inet_pton(AF_INET, "203.0.113.20", &ptb_ip->dst_address);
    icmp46_header_t *ptb_icmp = (icmp46_header_t *)(ptb_ip + 1);
    ptb_icmp->type = ICMP4_destination_unreachable;
    ptb_icmp->code =
        ICMP4_destination_unreachable_fragmentation_needed_and_dont_fragment_set;
    memcpy((u8 *)ptb_icmp + 8, orig_ip, 40);
    ptb_icmp->checksum = compute_icmp_csum(ptb_icmp, 8 + 40);
    ptb_ip->checksum = ip4_header_checksum(ptb_ip);
    b0->current_length = 68;
    vnet_buffer(b0)->sw_if_index[VLIB_RX] = 1;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    test_assert(results_next[0] == NEXT_PASSTHROUGH, "5t ICMP error rewritten");
    vec_free(results_next);
    vec_free(results_bi);

    vlib_get_combined_counter(&pm->binding_rx_counters, idx_5t, &c);
    test_assert_log(c.packets == 1 && c.bytes == 68,
                    "ICMPv4 error miss-rewrite fallback counted (1/68)");

    /* 5b. TX (PNAT_IP4_OUTPUT) ICMPv4 error miss-rewrite excludes L2 rewrite */
    pnat_match_tuple_t m_tx5t = {.mask = PNAT_SA | PNAT_PROTO | PNAT_SPORT,
                                 .proto = IP_API_PROTO_TCP,
                                 .sport = 8080};
    pnat_rewrite_tuple_t r_tx5t = {.mask = PNAT_SA | PNAT_SPORT, .sport = 8443};
    inet_pton(AF_INET, "10.0.0.20", &m_tx5t.src);
    inet_pton(AF_INET, "203.0.113.20", &r_tx5t.src);
    u32 idx_tx5t = ~0;
    assert(pnat_binding_add(&m_tx5t, &r_tx5t, &idx_tx5t) == 0);
    assert(pnat_binding_attach(1, PNAT_IP4_OUTPUT, idx_tx5t) == 0);

    memset(&buffers[4], 0, sizeof(buffers[4]));
    orig_ip = (ip4_header_t *)vlib_buffer_get_current(orig_b);
    orig_ip->ip_version_and_header_length = 0x45;
    orig_ip->ttl = 64;
    orig_ip->protocol = IP_PROTOCOL_TCP;
    orig_ip->length = clib_host_to_net_u16(40);
    inet_pton(AF_INET, "198.51.100.3", &orig_ip->src_address);
    inet_pton(AF_INET, "10.0.0.20", &orig_ip->dst_address);
    orig_tcp = (tcp_header_t *)(orig_ip + 1);
    orig_tcp->src_port = clib_host_to_net_u16(55111);
    orig_tcp->dst_port = clib_host_to_net_u16(8080);
    orig_b->current_length = 40;
    orig_tcp->checksum = ip4_tcp_udp_compute_checksum(vm, orig_b, orig_ip);
    orig_ip->checksum = ip4_header_checksum(orig_ip);

    memset(&buffers[0], 0, sizeof(buffers[0]));
    memset(vlib_buffer_get_current(b0), 0xaa, 14);
    ptb_ip = (ip4_header_t *)((u8 *)vlib_buffer_get_current(b0) + 14);
    ptb_ip->ip_version_and_header_length = 0x45;
    ptb_ip->ttl = 62;
    ptb_ip->protocol = IP_PROTOCOL_ICMP;
    ptb_ip->length = clib_host_to_net_u16(20 + 8 + 40);
    inet_pton(AF_INET, "10.0.0.20", &ptb_ip->src_address);
    inet_pton(AF_INET, "198.51.100.3", &ptb_ip->dst_address);
    ptb_icmp = (icmp46_header_t *)(ptb_ip + 1);
    ptb_icmp->type = ICMP4_destination_unreachable;
    ptb_icmp->code =
        ICMP4_destination_unreachable_fragmentation_needed_and_dont_fragment_set;
    memcpy((u8 *)ptb_icmp + 8, orig_ip, 40);
    ptb_icmp->checksum = compute_icmp_csum(ptb_icmp, 8 + 40);
    ptb_ip->checksum = ip4_header_checksum(ptb_ip);
    b0->current_length = 14 + 68;
    vnet_buffer(b0)->sw_if_index[VLIB_TX] = 1;
    vnet_buffer(b0)->ip.save_rewrite_length = 14;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_OUTPUT, VLIB_TX);
    test_assert(results_next[0] == NEXT_PASSTHROUGH,
                "TX 5t ICMP error rewritten");
    vec_free(results_next);
    vec_free(results_bi);

    vlib_get_combined_counter(&pm->binding_tx_counters, idx_tx5t, &c);
    test_assert_log(c.packets == 1 && c.bytes == 68,
                    "TX ICMPv4 error miss-rewrite excludes rewrite (1/68)");

    /* 6. Runtime disable freezes counters */
    assert(pnat_set_metrics_config(false) == 0);
    memset(&buffers[0], 0, sizeof(buffers[0]));
    build_udp_ip4_pkt(vm, vlib_buffer_get_current(b0), 60, "198.51.100.2",
                      "203.0.113.10", 12345, 80);
    b0->current_length = 60;
    vnet_buffer(b0)->sw_if_index[VLIB_RX] = 0;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    vlib_get_combined_counter(&pm->binding_rx_counters, rx_idx, &c);
    test_assert_log(c.packets == 2 && c.bytes == 144,
                    "disable freezes counters");

    /* 7. Slot reuse across disable -> del -> add -> enable AND while enabled */
    assert(pnat_binding_detach(0, PNAT_IP4_INPUT, rx_idx) == 0);
    assert(pnat_binding_del(rx_idx) == 0);
    test_assert(pm->binding_epoch_map.counters[0][rx_idx] == 0,
                "del clears epoch to 0 while disabled");

    u32 reused_idx = ~0;
    assert(pnat_binding_add(&m_rx, &r_rx, &reused_idx) == 0);
    assert(reused_idx == rx_idx);
    assert(pnat_binding_attach(0, PNAT_IP4_INPUT, reused_idx) == 0);
    test_assert(pm->binding_epoch_map.counters[0][reused_idx] > rx_epoch0,
                "reused slot gets strictly higher epoch");
    vlib_get_combined_counter(&pm->binding_rx_counters, reused_idx, &c);
    test_assert(c.packets == 0 && c.bytes == 0, "reused slot counters zeroed");

    assert(pnat_set_metrics_config(true) == 0);
    memset(&buffers[0], 0, sizeof(buffers[0]));
    build_udp_ip4_pkt(vm, vlib_buffer_get_current(b0), 48, "198.51.100.2",
                      "203.0.113.10", 12345, 80);
    b0->current_length = 48;
    vnet_buffer(b0)->sw_if_index[VLIB_RX] = 0;
    pnat_node_inline(vm, node, &frame1, PNAT_IP4_INPUT, VLIB_RX);
    vec_free(results_next);
    vec_free(results_bi);

    vlib_get_combined_counter(&pm->binding_rx_counters, reused_idx, &c);
    test_assert_log(c.packets == 1 && c.bytes == 48,
                    "reused slot counts fresh traffic after re-enable (1/48)");
    test_assert(pm->binding_epoch_map.counters[0][tx_idx] == tx_epoch0,
                "untouched binding epoch preserved across disable->enable");
    vlib_get_combined_counter(&pm->binding_tx_counters, tx_idx, &c);
    test_assert_log(
        c.packets == 4 && c.bytes == 128,
        "untouched binding counters preserved across disable->enable");

    u64 rx_epoch1 = pm->binding_epoch_map.counters[0][reused_idx];
    assert(pnat_binding_detach(0, PNAT_IP4_INPUT, reused_idx) == 0);
    assert(pnat_binding_del(reused_idx) == 0);
    test_assert(pm->binding_epoch_map.counters[0][reused_idx] == 0,
                "del clears epoch to 0 while enabled");

    u32 reused_idx2 = ~0;
    assert(pnat_binding_add(&m_rx, &r_rx, &reused_idx2) == 0);
    assert(reused_idx2 == reused_idx);
    test_assert_log(pm->binding_epoch_map.counters[0][reused_idx2] > rx_epoch1,
                    "slot reuse while enabled bumps epoch and resets");
    vlib_get_combined_counter(&pm->binding_rx_counters, reused_idx2, &c);
    test_assert(c.packets == 0 && c.bytes == 0,
                "slot reuse while enabled zeroes rx");

    /* Cleanup */
    assert(pnat_binding_del(reused_idx2) == 0);
    assert(pnat_binding_detach(0, PNAT_IP4_OUTPUT, tx_idx) == 0);
    assert(pnat_binding_del(tx_idx) == 0);
    assert(pnat_binding_detach(1, PNAT_IP4_INPUT, idx_5t) == 0);
    assert(pnat_binding_del(idx_5t) == 0);
    assert(pnat_binding_detach(1, PNAT_IP4_OUTPUT, idx_tx5t) == 0);
    assert(pnat_binding_del(idx_tx5t) == 0);
    assert(pnat_set_metrics_config(false) == 0);
}

/*
 * Unit testing:
 * 1) Table of packets and expected outcomes. Run through
 * 2) Performance tests. Measure instructions, cache behaviour etc.
 */
clib_error_t *ip_checksum_init(vlib_main_t *vm);

int main(int argc, char **argv) {

    clib_mem_init(0, 3ULL << 30);

    vlib_main_init();
    vlib_main_t *vm = vlib_get_first_main();

    buffers_vector = buffer_init(buffers_vector, 256);

    clib_error_t *err = ip_checksum_init(vm);
    if (err) {
        clib_error_report(err);
        return -1;
    }

    static u16 dummy_errors[PNAT_N_ERROR];
    static vlib_node_runtime_t dummy_node;
    dummy_node.errors = dummy_errors;
    node = &dummy_node;

    /* Test API */
    test_api();
    test_packets();
    test_checksum();
    test_fragments_and_icmp_errors();
    test_metrics();
    test_performance();
}

/*
 * NEW TESTS:
 * - Chained buffers. Only do rewrite in first buffer
 * - No interface. Can that really happen?
 * - IP length shorter than buffer.
 * - IP length longer than buffer.
 */
