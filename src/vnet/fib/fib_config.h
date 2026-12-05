/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vnet/fib/fib_table.h>
#include <vnet/ip/config_types.h>

/* A path of a route of a YAML config */
typedef struct
{
  ip_address_t via;
  u32 action, resolve, weight, preference, *labels;
  u8 *interface, *via_vrf, *lookup_vrf;
} fib_path_config_t;

extern clib_config_choice_t fib_path_config_actions[];
extern clib_config_choice_t fib_path_config_resolves[];
extern clib_config_field_t fib_path_config_fields[];

/* The fields of a path in a struct, m gives the member of the struct which
   has the path, e.g. #define M(x) path.x */
#define FIB_CONFIG_PATH_FIELDS(S, M)                                                               \
  CLIB_CONFIG_VALUE ("via", S, M (via), vnet_config_type_ip_address, .help = "next hop address"),  \
    CLIB_CONFIG_VALUE ("via-vrf", S, M (via_vrf), clib_config_type_string,                         \
		       .help = "VRF of the next hop address, the VRF of the route if absent"),     \
    CLIB_CONFIG_VALUE ("interface", S, M (interface), clib_config_type_string,                     \
		       .help = "next hop interface"),                                              \
    CLIB_CONFIG_VALUE ("weight", S, M (weight), clib_config_type_uint, .def = "1", .min = 1,       \
		       .max = 255, .help = "share of the traffic of the path"),                    \
    CLIB_CONFIG_VALUE ("preference", S, M (preference), clib_config_type_uint, .def = "0",         \
		       .max = 255,                                                                 \
		       .help = "paths with the lowest preference are used, the others only when "  \
			       "they are unresolved, e.g. a floating static route"),               \
    CLIB_CONFIG_VALUE ("resolve", S, M (resolve), clib_config_type_enum, .absent_is_ones = 1,      \
		       .choices = fib_path_config_resolves,                                        \
		       .help = "how a next hop address is resolved: via the host route of the "    \
			       "address or via an attached prefix, a recursion if absent"),        \
    CLIB_CONFIG_VALUE ("lookup-vrf", S, M (lookup_vrf), clib_config_type_string,                   \
		       .help = "instead of a next hop: continue the lookup of the packets in "     \
			       "the table of this VRF"),                                           \
    CLIB_CONFIG_LIST ("labels", S, M (labels), u32, clib_config_type_uint, .max = 1048575,         \
		      .help = "MPLS labels pushed on the packets, outermost first"),               \
    CLIB_CONFIG_VALUE ("action", S, M (action), clib_config_type_enum, .absent_is_ones = 1,        \
		       .choices = fib_path_config_actions,                                         \
		       .help = "instead of a next hop: drop the packets, answer with an ICMP "     \
			       "error, or deliver them to VPP")

/* table id of the VRF of the router section with the name, 0 for default,
   ~0 if there is none */
u32 fib_router_vrf_table_id (const u8 *name);

/* 1 if the path has something set */
int fib_path_config_is_set (const fib_path_config_t *c);

/* Adds the paths to the entry of the table, proto is the protocol of the
   paths which have no address. fib_proto and vrf give the table which the
   next hops are looked up in if via-vrf is not set. */
clib_error_t *fib_config_paths_add (fib_protocol_t fib_proto, u32 fib_index, const fib_prefix_t *pfx,
				    dpo_proto_t payload_proto, fib_path_config_t *paths);

/* The router section has the address families ip4 and ip6 of the default
   VRF, ip4 and ip6 of each VRF of vrfs, and keys of its own which modules
   add. */

/* applies a key of ip4 or ip6 of a VRF */
typedef clib_error_t *(fib_router_af_config_fn_t) (vlib_main_t *vm, u32 vrf, void *data);

/* A key of ip4 or ip6 is either a setting of the table, e.g. flow-hash, or a
   routing protocol which adds routes to it, e.g. static. The settings are
   applied first. Protocols are peers, a plugin adds ospf or isis the same
   way as static is added. The ops are the opaque of the variant. */
typedef struct
{
  fib_router_af_config_fn_t *apply;
  u8 is_protocol;
} fib_router_af_config_ops_t;

/* keys of ip4 or ip6 */
extern clib_config_variant_t *fib_router_ip4_config_extensions;
extern clib_config_variant_t *fib_router_ip6_config_extensions;

#define FIB_ROUTER_IP4_CONFIG_EXTENSION(x)                                                         \
  CLIB_CONFIG_REGISTER_VARIANT (fib_router_ip4_config_extensions, x)
#define FIB_ROUTER_IP6_CONFIG_EXTENSION(x)                                                         \
  CLIB_CONFIG_REGISTER_VARIANT (fib_router_ip6_config_extensions, x)

/* The functions of a key of the router section. pre is called before the
   interfaces are configured, e.g. to create tables, late after the other
   sections and the routes of the router. */
typedef struct
{
  clib_error_t *(*pre) (vlib_main_t *vm, void *data);
  clib_error_t *(*late) (vlib_main_t *vm, void *data);
} fib_router_config_ops_t;

/* keys of the router section, the ops are the opaque of the variant */
extern clib_config_variant_t *fib_router_config_extensions;

#define FIB_ROUTER_CONFIG_EXTENSION(x) CLIB_CONFIG_REGISTER_VARIANT (fib_router_config_extensions, x)
