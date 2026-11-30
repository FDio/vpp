/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017-2019 Cisco and/or its affiliates.
 */

#ifndef SRC_VNET_SESSION_SESSION_TABLE_H_
#define SRC_VNET_SESSION_SESSION_TABLE_H_

#include <vppinfra/bihash_16_8.h>
#include <vppinfra/bihash_48_8.h>

typedef struct _session_lookup_table
{
  /**
   * Lookup tables for established sessions and listeners
   */
  clib_bihash_16_8_t v4_session_hash;
  clib_bihash_48_8_t v6_session_hash;

  /**
   * Lookup tables for half-open sessions
   */
  clib_bihash_16_8_t v4_half_open_hash;
  clib_bihash_48_8_t v6_half_open_hash;

  /**
   * Per fib proto and transport proto session rules tables
   */
  u32 srtg_handle;

  /** Flag that indicates if table has local scope */
  u8 is_local;

  /** Namespace this table belongs to */
  u32 *appns_index;

  /** For global tables only one fib proto is active. This is a
   * byproduct of fib table ids not necessarily being the same for
   * identical fib indices of v4 and v6 fib protos */
  u8 active_fib_proto;
  /* Required for pool_get_aligned(...) */
    CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
} session_table_t;

#define SESSION_TABLE_INVALID_INDEX ((u32)~0)
#define SESSION_LOCAL_TABLE_PREFIX ((u32)~0)
#define SESSION_DROP_HANDLE (((u64)~0) - 1)

typedef int (*ip4_session_table_walk_fn_t) (clib_bihash_kv_16_8_t * kvp,
					    void *ctx);

void ip4_session_table_walk (clib_bihash_16_8_t * hash,
			     ip4_session_table_walk_fn_t fn, void *arg);

__clib_export session_table_t *session_table_alloc (void);
u32 session_table_index (session_table_t * slt);
__clib_export void session_table_init (session_table_t *slt, u8 fib_proto);
__clib_export void session_table_free (session_table_t *slt, u8 fib_proto);

u32 session_table_memory_size (session_table_t *st);
u8 *format_session_table (u8 *s, va_list *args) __clib_va_args ("session_table_t *");

extern session_table_t *lookup_tables;

always_inline session_table_t *
session_table_get (u32 table_index)
{
    session_table_t *rv = 0;
    if (table_index != SESSION_TABLE_INVALID_INDEX)
      rv = pool_elt_at_index (lookup_tables, table_index);
    return rv;
}

#define session_table_foreach(VAR, BODY)                                                           \
  pool_foreach (VAR, lookup_tables)                                                                \
  BODY

void session_lookup_table_cleanup (u32 fib_proto, u32 fib_index, u32 ns_index);

#endif /* SRC_VNET_SESSION_SESSION_TABLE_H_ */
