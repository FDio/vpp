/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#ifndef __IPSEC_SPD_H__
#define __IPSEC_SPD_H__

#include <vppinfra/bihash_40_8.h>
#include <vppinfra/bihash_16_8.h>
#include <vlib/vlib.h>

#define foreach_ipsec_spd_policy_type                 \
  _(IP4_OUTBOUND, "ip4-outbound")                     \
  _(IP6_OUTBOUND, "ip6-outbound")                     \
  _(IP4_INBOUND_PROTECT, "ip4-inbound-protect")       \
  _(IP6_INBOUND_PROTECT, "ip6-inbound-protect")       \
  _(IP4_INBOUND_BYPASS,  "ip4-inbound-bypass")        \
  _(IP6_INBOUND_BYPASS,  "ip6-inbound-bypass")	      \
  _(IP4_INBOUND_DISCARD,  "ip4-inbound-discard")      \
  _(IP6_INBOUND_DISCARD,  "ip6-inbound-discard")

typedef enum ipsec_spd_policy_t_
{
#define _(s,v) IPSEC_SPD_POLICY_##s,
  foreach_ipsec_spd_policy_type
#undef _
    IPSEC_SPD_POLICY_N_TYPES,
} ipsec_spd_policy_type_t;

#define FOR_EACH_IPSEC_SPD_POLICY_TYPE(_t)      \
  for (_t = 0; _t < IPSEC_SPD_POLICY_N_TYPES; _t++)

extern u8 *format_ipsec_policy_type (u8 *s, va_list *args) __clib_va_args ("u32");

typedef struct
{
  /* index in the mask types pool */
  u32 mask_type_idx;
  /* counts references correspond to given mask type index */
  u32 refcount;
} ipsec_fp_mask_id_t;

typedef union
{
  struct
  {
    u32 laddr;
    u32 raddr;
  };
  u64 as_u64;
} ipsec_policy_ip4_addr_pair_t;

typedef struct
{
  union
  {
    ipsec_policy_ip4_addr_pair_t pair[4];
    u32x4 as_u32x4[2];
    u32x8 as_u32x8;
  } start;
  union
  {
    ipsec_policy_ip4_addr_pair_t pair[4];
    u32x4 as_u32x4[2];
    u32x8 as_u32x8;
  } stop;
} __clib_aligned (64)
ipsec_policy_ip4_match4_t;

STATIC_ASSERT_SIZEOF (ipsec_policy_ip4_match4_t, 64);

typedef struct
{
  u32 policy_index;
  u32 spi;
  u32 sa;
  u32 da;
} ipsec_tun_protect4_t;

/**
 * @brief A fast path Security Policy Database
 */
typedef struct
{
  ipsec_fp_mask_id_t *fp_mask_ids[IPSEC_SPD_POLICY_N_TYPES];
  /* names of bihash tables */
  u8 *name4_out;
  u8 *name4_in;
  u8 *name6_out;
  u8 *name6_in;
  u32 ip6_out_lookup_hash_idx; /* fp ip6 lookup hash out index in the pool */
  u32 ip4_out_lookup_hash_idx; /* fp ip4 lookup hash out index in the pool */
  u32 ip6_in_lookup_hash_idx;  /* fp ip6 lookup hash in index in the pool */
  u32 ip4_in_lookup_hash_idx;  /* fp ip4 lookup hash in index in the pool */
} ipsec_spd_fp_t;

/**
 * @brief A Security Policy Database
 */
typedef struct
{
  /** the User's ID for this policy */
  u32 id;
  /** vectors for each of the policy types */
  u32 *policies[IPSEC_SPD_POLICY_N_TYPES];
  ipsec_policy_ip4_match4_t *ip4_policies[IPSEC_SPD_POLICY_N_TYPES];
  ipsec_tun_protect4_t *ip4_inbound_tun_protect_policies;
  ipsec_spd_fp_t fp_spd;
} ipsec_spd_t;

/**
 * @brief Add/Delete a SPD
 */
__clib_export extern int ipsec_add_del_spd (vlib_main_t *vm, u32 spd_id, int is_add);

/**
 * @brief Bind/attach a SPD to an interface
 */
extern int ipsec_set_interface_spd (vlib_main_t * vm,
				    u32 sw_if_index, u32 spd_id, int is_add);

extern u8 *format_ipsec_spd (u8 *s, va_list *args) __clib_va_args ("u32");

extern u8 *format_ipsec_out_spd_flow_cache (u8 *s, va_list *args) __clib_va_args ("");
extern u8 *format_ipsec_in_spd_flow_cache (u8 *s, va_list *args) __clib_va_args ("");

#endif /* __IPSEC_SPD_H__ */
