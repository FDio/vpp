/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 IPng Networks GmbH
 */

/*
 * Point-to-multipoint VXLAN tunnels. A P2MP tunnel is a vxlan_tunnel_t with
 * is_p2mp set and no dst of its own. Its remote VTEPs are endpoints, added
 * and removed at runtime without creating interfaces. Everything here is
 * reached only for tunnels created with is_p2mp; P2P tunnels do not change.
 */

#ifndef included_vxlan_p2mp_h
#define included_vxlan_p2mp_h

#include <vxlan/vxlan.h>
#include <vppinfra/cli.h>

/*
 * One remote VTEP of a P2MP tunnel. The encap node reads next_dpo and the
 * rewrite header and data, which come first: one cache line for an IPv4
 * underlay, two for IPv6. FIB tracking state is only used by the control
 * plane and comes after.
 */
typedef struct
{
  /* Required for pool_get_aligned */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* FIB DPO for IP forwarding of VXLAN encap packet */
  dpo_id_t next_dpo;

  /* ip4/ip6 + udp + vxlan header of this endpoint */
  VNET_DECLARE_REWRITE;

  /* remote VTEP address */
  ip46_address_t dst;

  /* the l2_remote_t that L2FIB entries for MACs behind this VTEP point at */
  u32 remote_index;

  /* Linkage into the FIB object graph, as a child of the FIB entry for dst */
  fib_node_t node;
  fib_node_index_t fib_entry_index;
  u32 sibling_index;
} vxlan_endpoint_t;

typedef struct
{
  /* Remote VTEPs of all P2MP tunnels. Allocated when the first P2MP tunnel
   * is created, then grown by endpoint_pool_chunk endpoints, under the
   * barrier, whenever it is full. */
  vxlan_endpoint_t *endpoint_pool;

  /* startup.conf "vxlan { endpoints <n> }" */
  u32 endpoint_pool_chunk;

  fib_node_type_t fib_node_type;
} vxlan_p2mp_main_t;

extern vxlan_p2mp_main_t vxlan_p2mp_main;

extern vlib_node_registration_t vxlan4_p2mp_encap_node;
extern vlib_node_registration_t vxlan6_p2mp_encap_node;

/* Called from vnet_vxlan_add_del_tunnel for P2MP tunnels only */
void vxlan_p2mp_tunnel_add (vxlan_tunnel_t *t);
void vxlan_p2mp_tunnel_del (vxlan_tunnel_t *t);

format_function_t format_vxlan_p2mp_endpoints;

/* Add or delete a remote VTEP of a P2MP tunnel. An add returns its l2_remote_t
 * index, a delete ~0. */
int vnet_vxlan_add_del_endpoint (u32 sw_if_index, const ip46_address_t *dst, bool is_add,
				 u32 *remote_indexp);

/* Delete all remote VTEPs of a P2MP tunnel */
int vnet_vxlan_flush_endpoints (u32 sw_if_index);

/* shared with vxlan.c */
void vxlan_cli_address (cli_value_t *v, ip46_address_t *a);

#endif /* included_vxlan_p2mp_h */
