/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Intel and/or its affiliates.
 */

#ifndef _PPPOE_H
#define _PPPOE_H

#include <vnet/plugin/plugin.h>
#include <vppinfra/lock.h>
#include <vppinfra/error.h>
#include <vppinfra/hash.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/dpo/dpo.h>
#include <vnet/adj/adj_types.h>
#include <vnet/fib/fib_table.h>
#include <vlib/vlib.h>
/* Include 16_8 before 8_8: the template macros (BVT/BV) are left pointing
 * at 8_8, which the AC link table and pppoe.c's bihash_template.c
 * instantiation rely on. */
#include <vppinfra/bihash_16_8.h>
#include <vppinfra/bihash_8_8.h>

/*
 * Canonical on-the-wire PPPoE header (RFC 2516 section 4):
 *
 *   0                   1                   2                   3
 *   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |  VER  |  TYPE |    CODE       |          SESSION_ID           |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |            LENGTH             |          PPP PROTOCOL         |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * LENGTH covers the 2-byte PPP protocol field plus the PPP payload; the
 * protocol field itself is *not* part of this structure.  Both the AC and
 * the client paths use this definition; code that needs the protocol
 * reads it with pppoe_ppp_proto().
 */
typedef CLIB_PACKED (struct {
  u8 ver_type;
  u8 code;
  u16 session_id;
  u16 length;
}) pppoe_header_t;

/* Size of the fixed header, without the PPP protocol field. */
#define PPPOE_HEADER_LEN 6
/* Bytes between the Ethernet payload and the inner PPP payload. */
#define PPPOE_SESSION_OVERHEAD (PPPOE_HEADER_LEN + 2)

static_always_inline u16
pppoe_ppp_proto (const pppoe_header_t *pppoe)
{
  return clib_net_to_host_u16 (clib_mem_unaligned ((u8 *) (pppoe + 1), u16));
}

static_always_inline void
pppoe_set_ppp_proto (pppoe_header_t *pppoe, u16 proto)
{
  u16 net = clib_host_to_net_u16 (proto);
  clib_memcpy_fast ((u8 *) (pppoe + 1), &net, sizeof (net));
}

/* Rewind an ingress buffer to the start of the Ethernet header.  Nodes that
 * run after ethernet-input get current_data past the (possibly tagged) L2
 * header; l2_hdr_offset is authoritative when set, vlib_buffer_reset() is
 * the fallback for buffers that lost the flag. */
static_always_inline void
pppoe_buffer_rewind_l2 (vlib_buffer_t *b)
{
  if (b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID)
    {
      u32 l2_off = vnet_buffer (b)->l2_hdr_offset;

      if (l2_off < b->current_data)
	{
	  vlib_buffer_advance (b, -((i32) (b->current_data - l2_off)));
	  return;
	}
    }
  vlib_buffer_reset (b);
}

/* Truncate a buffer (possibly chained) to target_len bytes from current_data,
 * freeing any trailing segments.  Used by the AC and client branches of
 * pppoe-input to honour the PPPoE length field and strip Ethernet padding. */
static_always_inline void
pppoe_trim_buffer_chain (vlib_main_t *vm, vlib_buffer_t *b, u32 target_len)
{
  vlib_buffer_t *cur;
  u32 rem;

  if (PREDICT_TRUE (!(b->flags & VLIB_BUFFER_NEXT_PRESENT)))
    {
      b->current_length = (u16) target_len;
      return;
    }

  cur = b;
  rem = target_len;
  while (cur)
    {
      if (cur->current_length >= rem)
	{
	  cur->current_length = (u16) rem;
	  if (cur->flags & VLIB_BUFFER_NEXT_PRESENT)
	    {
	      u32 tail = cur->next_buffer;
	      cur->flags &= ~VLIB_BUFFER_NEXT_PRESENT;
	      cur->next_buffer = 0;
	      vlib_buffer_free_one (vm, tail);
	    }
	  if (cur == b)
	    {
	      b->flags &= ~VLIB_BUFFER_TOTAL_LENGTH_VALID;
	      b->total_length_not_including_first_buffer = 0;
	    }
	  else
	    {
	      b->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
	      b->total_length_not_including_first_buffer = target_len - b->current_length;
	    }
	  return;
	}
      rem -= cur->current_length;
      if (!(cur->flags & VLIB_BUFFER_NEXT_PRESENT))
	return;
      cur = vlib_get_buffer (vm, cur->next_buffer);
    }
}

/* Discovery tag header: 16-bit type, 16-bit length, then value. */
typedef CLIB_PACKED (struct {
  u16 type;
  u16 length;
  u8 value[0];
}) pppoe_tag_header_t;

/* Protocol version/type byte: version 1, type 1. */
#define PPPOE_VER_TYPE 0x11

/* Discovery codes (RFC 2516 section 5). */
#define PPPOE_PADI 0x09
#define PPPOE_PADO 0x07
#define PPPOE_PADR 0x19
#define PPPOE_PADS 0x65
#define PPPOE_PADT 0xa7

/* Session traffic uses code 0x00. */
#define PPPOE_SESSION_DATA 0x00

/* Discovery tags (RFC 2516 section 5.1). */
#define PPPOE_TAG_END_OF_LIST	     0x0000
#define PPPOE_TAG_SERVICE_NAME	     0x0101
#define PPPOE_TAG_AC_NAME	     0x0102
#define PPPOE_TAG_HOST_UNIQ	     0x0103
#define PPPOE_TAG_AC_COOKIE	     0x0104
#define PPPOE_TAG_VENDOR_SPECIFIC    0x0105
#define PPPOE_TAG_RELAY_SESSION_ID   0x0110
#define PPPOE_TAG_PPP_MAX_PAYLOAD    0x0120
#define PPPOE_TAG_SERVICE_NAME_ERROR 0x0201
#define PPPOE_TAG_AC_SYSTEM_ERROR    0x0202
#define PPPOE_TAG_GENERIC_ERROR	     0x0203

/* PPP protocol numbers used by both roles.  src/plugins/ppp defines the
 * same values; the guards keep the two plugins includable side by side. */
#ifndef PPP_LCP
#define PPP_LCP 0xc021
#endif
#ifndef PPP_PAP
#define PPP_PAP 0xc023
#endif
#ifndef PPP_CHAP
#define PPP_CHAP 0xc223
#endif
#ifndef PPP_IPCP
#define PPP_IPCP 0x8021
#endif
#ifndef PPP_IPV6CP
#define PPP_IPV6CP 0x8057
#endif
#ifndef PPP_IP
#define PPP_IP 0x0021
#endif
#ifndef PPP_IPV6
#define PPP_IPV6 0x0057
#endif

typedef struct
{
  /* Required for pool_get_aligned  */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* pppoe session_id in HOST byte order */
  u16 session_id;

  /* session client addresses */
  ip46_address_t client_ip;

  /* the index of tx interface for pppoe encaped packet */
  u32 encap_if_index;

  /** FIB indices - inner IP packet lookup here */
  u32 decap_fib_index;

  u8 local_mac[6];
  u8 client_mac[6];

  /* vnet intfc index */
  u32 sw_if_index;
  u32 hw_if_index;

} pppoe_session_t;

#define foreach_pppoe_input_next                                                                   \
  _ (DROP, "error-drop")                                                                           \
  _ (IP4_INPUT, "ip4-input")                                                                       \
  _ (IP6_INPUT, "ip6-input")                                                                       \
  _ (DISCOVERY, "pppoe-discovery-input")

typedef enum
{
#define _(s, n) PPPOE_INPUT_NEXT_##s,
  foreach_pppoe_input_next
#undef _
    PPPOE_INPUT_N_NEXT,
} pppoe_input_next_t;

typedef enum
{
#define pppoe_error(n, s) PPPOE_ERROR_##n,
#include <pppoe/pppoe_error.def>
#undef pppoe_error
  PPPOE_N_ERROR,
} pppoe_input_error_t;

extern char *pppoe_error_strings[];

#define MTU 1500
#define MTU_BUFFERS                                                                                \
  ((MTU + vlib_buffer_get_default_data_size (vm) - 1) / vlib_buffer_get_default_data_size (vm))
#define NUM_BUFFERS_TO_ALLOC 32

/*
 * The size of pppoe session table
 */
#define PPPOE_NUM_BUCKETS (64 * 1024)
#define PPPOE_MEMORY_SIZE (8 << 20)

/*
 * Link-table key: MAC address only (the CP path calls it with session_id 0).
 * Kept 8 bytes wide for the discovery node MAC learning table.
 */
typedef struct
{
  union
  {
    struct
    {
      u16 session_id;
      u8 mac[6];
    } fields;
    struct
    {
      u32 w0;
      u32 w1;
    } words;
    u64 raw;
  };
} pppoe_entry_key_t;

/*
 * The link-table result (MAC -> ingress sw_if_index).
 */
typedef struct
{
  union
  {
    struct
    {
      u32 sw_if_index;
      u32 session_index;
    } fields;
    u64 raw;
  };
} pppoe_entry_result_t;

/*
 * Unified PPPoE session table key (16 bytes).
 *
 * Both roles live in the same table.  The role byte makes an AC entry and a
 * client entry non-overlapping even if every other field happens to match:
 *
 *   AC:     mac = subscriber (client) MAC, sw_if_index unused (0)
 *   client: mac = access concentrator MAC, sw_if_index = access interface
 *
 * session_id is stored in HOST byte order for both roles; the wire value is
 * converted by the caller.
 */
#define PPPOE_SESSION_ROLE_AC	  0
#define PPPOE_SESSION_ROLE_CLIENT 1

typedef struct
{
  union
  {
    struct
    {
      u16 session_id;
      u8 role;
      u8 rsv0;
      u32 sw_if_index;
      u8 mac[6];
      u16 rsv1;
    } fields;
    u64 raw[2];
  };
} pppoe_session_key_t;

STATIC_ASSERT_SIZEOF (pppoe_session_key_t, 16);
STATIC_ASSERT_OFFSET_OF (pppoe_session_key_t, fields.role, 2);
STATIC_ASSERT_OFFSET_OF (pppoe_session_key_t, fields.sw_if_index, 4);
STATIC_ASSERT_OFFSET_OF (pppoe_session_key_t, fields.mac, 8);
STATIC_ASSERT_OFFSET_OF (pppoe_session_key_t, fields.rsv1, 14);

/*
 * Unified session-table value.
 *
 *   AC:     fields.ac.sw_if_index = encap interface, ac.session_index = pool index
 *   client: fields.client.client_index = pppoeclient pool index
 */
typedef struct
{
  union
  {
    struct
    {
      u32 sw_if_index;
      u32 session_index;
    } ac;
    struct
    {
      u32 client_index;
      u32 rsv;
    } client;
    u64 raw;
  };
} pppoe_session_value_t;

static_always_inline void
pppoe_session_make_key (pppoe_session_key_t *key0, u8 role, u16 session_id, u32 sw_if_index,
			const u8 *mac)
{
  key0->fields.session_id = session_id;
  key0->fields.role = role;
  key0->fields.rsv0 = 0;
  key0->fields.sw_if_index = sw_if_index;
  clib_memcpy_fast (key0->fields.mac, mac, sizeof (key0->fields.mac));
  key0->fields.rsv1 = 0;
}

static_always_inline void
pppoe_session_lookup (clib_bihash_16_8_t *table, const pppoe_session_key_t *key0,
		      pppoe_session_value_t *result0)
{
  clib_bihash_kv_16_8_t kv;

  kv.key[0] = key0->raw[0];
  kv.key[1] = key0->raw[1];
  kv.value = ~0ULL;
  clib_bihash_search_inline_16_8 (table, &kv);
  result0->raw = kv.value;
}

static_always_inline int
pppoe_session_update (clib_bihash_16_8_t *table, const pppoe_session_key_t *key0,
		      const pppoe_session_value_t *result0)
{
  clib_bihash_kv_16_8_t kv;

  kv.key[0] = key0->raw[0];
  kv.key[1] = key0->raw[1];
  kv.value = result0->raw;
  return clib_bihash_add_del_16_8 (table, &kv, 1 /* is_add */);
}

static_always_inline void
pppoe_session_delete (clib_bihash_16_8_t *table, const pppoe_session_key_t *key0)
{
  clib_bihash_kv_16_8_t kv;

  kv.key[0] = key0->raw[0];
  kv.key[1] = key0->raw[1];
  kv.value = 0;
  clib_bihash_add_del_16_8 (table, &kv, 0 /* is_add */);
}

typedef struct
{
  /* Vector of encap session instances, */
  pppoe_session_t *sessions;

  /* For CP:  MAC learning table (MAC -> ingress sw_if_index) */
  clib_bihash_8_8_t link_table;

  /* For DP:  unified AC/client session table, keyed by role */
  clib_bihash_16_8_t session_table;

  /* Free vlib hw_if_indices */
  u32 *free_pppoe_session_hw_if_indices;

  /* Mapping from sw_if_index to session index */
  u32 *session_index_by_sw_if_index;

  /* used for pppoe cp path */
  u32 cp_if_index;

  /* API message ID base */
  u16 msg_id_base;

  /* convenience */
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

} pppoe_main_t;

extern pppoe_main_t pppoe_main;

extern vlib_node_registration_t pppoe_input_node;
extern vlib_node_registration_t pppoe_discovery_input_node;

typedef struct
{
  u8 is_add;
  u8 is_ip6;
  u16 session_id;
  ip46_address_t client_ip;
  u32 encap_if_index;
  u32 decap_fib_index;
  u8 local_mac[6];
  u8 client_mac[6];
} vnet_pppoe_add_del_session_args_t;

int vnet_pppoe_add_del_session (vnet_pppoe_add_del_session_args_t *a, u32 *sw_if_indexp);

typedef struct
{
  u8 is_add;
  u32 client_if_index;
  u32 cp_if_index;
} vnet_pppoe_add_del_tap_args_t;

int pppoe_add_del_cp (u32 cp_if_index, u8 is_add);

always_inline u64
pppoe_make_key (u8 *mac_address, u16 session_id)
{
  u64 temp;

  /*
   * The mac address in memory is A:B:C:D:E:F
   * The session_id in register is H:L
   */
#if CLIB_ARCH_IS_LITTLE_ENDIAN
  /*
   * Create the in-register key as F:E:D:C:B:A:H:L
   * In memory the key is L:H:A:B:C:D:E:F
   */
  temp = *((u64 *) (mac_address)) << 16;
  temp = (temp & ~0xffff) | (u64) (session_id);
#else
  /*
   * Create the in-register key as H:L:A:B:C:D:E:F
   * In memory the key is H:L:A:B:C:D:E:F
   */
  temp = *((u64 *) (mac_address)) >> 16;
  temp = temp | (((u64) session_id) << 48);
#endif

  return temp;
}

/**
 * Perform learning on one packet based on the mac table lookup result.
 * */
static_always_inline void
pppoe_learn_process (clib_bihash_8_8_t *table, u32 sw_if_index0, pppoe_entry_key_t *key0,
		     pppoe_entry_key_t *cached_key, u32 *bucket0, pppoe_entry_result_t *result0)
{
  /* Check mac table lookup result */
  if (PREDICT_TRUE (result0->fields.sw_if_index == sw_if_index0))
    {
      /*
       * The entry was in the table, and the sw_if_index matched, the normal case
       */
      return;
    }
  else if (result0->fields.sw_if_index == ~0)
    {
      /* The entry was not in table, so add it  */
      result0->fields.sw_if_index = sw_if_index0;
      result0->fields.session_index = ~0;
      cached_key->raw = ~0; /* invalidate the cache */
    }
  else
    {
      /* The entry was in the table, but with the wrong sw_if_index mapping (mac move) */
      result0->fields.sw_if_index = sw_if_index0;
    }

  /* Update the entry */
  clib_bihash_kv_8_8_t kv;
  kv.key = key0->raw;
  kv.value = result0->raw;
  clib_bihash_add_del_8_8 (table, &kv, 1 /* is_add */);
}

static_always_inline void
pppoe_lookup_1 (clib_bihash_8_8_t *table, pppoe_entry_key_t *cached_key,
		pppoe_entry_result_t *cached_result, u8 *mac0, u16 session_id0,
		pppoe_entry_key_t *key0, u32 *bucket0, pppoe_entry_result_t *result0)
{
  /* set up key */
  key0->raw = pppoe_make_key (mac0, session_id0);
  *bucket0 = ~0;

  if (key0->raw == cached_key->raw)
    {
      /* Hit in the one-entry cache */
      result0->raw = cached_result->raw;
    }
  else
    {
      /* Do a regular session table lookup */
      clib_bihash_kv_8_8_t kv;

      kv.key = key0->raw;
      kv.value = ~0ULL;
      clib_bihash_search_inline_8_8 (table, &kv);
      result0->raw = kv.value;

      /* Update one-entry cache */
      cached_key->raw = key0->raw;
      cached_result->raw = result0->raw;
    }
}

static_always_inline void
pppoe_update_1 (clib_bihash_8_8_t *table, u8 *mac0, u16 session_id0, pppoe_entry_key_t *key0,
		u32 *bucket0, pppoe_entry_result_t *result0)
{
  /* set up key */
  key0->raw = pppoe_make_key (mac0, session_id0);
  *bucket0 = ~0;

  /* Update the entry */
  clib_bihash_kv_8_8_t kv;
  kv.key = key0->raw;
  kv.value = result0->raw;
  clib_bihash_add_del_8_8 (table, &kv, 1 /* is_add */);
}
#endif /* _PPPOE_H */
