/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* error.h: drop/punt error packets */

#ifndef included_vlib_error_h
#define included_vlib_error_h

#include <vppinfra/format.h>

typedef u16 vlib_error_t;

enum vl_counter_severity_e
{
  VL_COUNTER_SEVERITY_ERROR,
  VL_COUNTER_SEVERITY_WARN,
  VL_COUNTER_SEVERITY_INFO,
};

#define foreach_vlib_node_counter_unit                                                             \
  _ (UNKNOWN, "unknown")                                                                           \
  _ (PACKETS, "packets")                                                                           \
  _ (BYTES, "bytes")                                                                               \
  _ (ALLOCS, "allocs")                                                                             \
  _ (EVENTS, "events")                                                                             \
  _ (FRAMES, "frames")

typedef enum
{
#define _(u, s) VLIB_NODE_COUNTER_UNIT_##u,
  foreach_vlib_node_counter_unit
#undef _
} vlib_node_counter_unit_t;

STATIC_ASSERT (VLIB_NODE_COUNTER_UNIT_UNKNOWN == 0, "counters without a unit have unit unknown");

typedef struct
{
  char *name;
  char *desc;
  enum vl_counter_severity_e severity;
  vlib_node_counter_unit_t unit;
  u32 stats_entry_index;
  /* the name is the upper case enum symbol, vlib makes it lower case */
  u8 name_is_symbol;
} vlib_error_desc_t;

typedef vlib_error_desc_t vlib_node_counters_t[];

/* error counters defined in C, as a list of
 *   _ (SEVERITY, UNIT, SYMBOL, "description")
 * items, where SEVERITY is E (error), W (warning) or I (info), UNIT is
 * what the counter counts, PACKETS, BYTES, ALLOCS, EVENTS or FRAMES, and the
 * name of the counter is the SYMBOL in lower case. More fields of the
 * counter can follow the description, like .name = "no-session" for a
 * name which is not the SYMBOL in lower case:
 *
 *   #define foo_errors(_) _ (I, PACKETS, NONE, "packets processed") ...
 *   VLIB_NODE_COUNTERS_ENUM (FOO_ERROR, foo_errors);
 *
 * makes the enum values FOO_ERROR_NONE, ... The registration of the node
 * makes the array of the counters in place
 *
 *   .counters = VLIB_NODE_COUNTERS (foo_errors),
 *
 * and nodes which share the counters register a named array instead,
 * which one source file defines with
 *
 *   vlib_node_counters_t foo_counters = VLIB_NODE_COUNTERS (foo_errors);
 *
 * the array ends with an empty item, so a node which registers it does not
 * have to give the number of counters. VLIB_NODE_NUM_COUNTERS (foo_errors)
 * is the number of counters, for code which needs it.
 */
#define VLIB_ERROR_SEVERITY_E		      VL_COUNTER_SEVERITY_ERROR
#define VLIB_ERROR_SEVERITY_W		      VL_COUNTER_SEVERITY_WARN
#define VLIB_ERROR_SEVERITY_I		      VL_COUNTER_SEVERITY_INFO
#define VLIB_ERROR_ENUM(p, x)		      VLIB_ERROR_ENUM_ (p, CLIB_PP_UNPAREN x)
#define VLIB_ERROR_ENUM_(p, ...)	      VLIB_ERROR_ENUM__ (p, __VA_ARGS__)
#define VLIB_ERROR_ENUM__(p, s, u, f, d, ...) p##_##f,
#define VLIB_ERROR_DESC(p, x)		      VLIB_ERROR_DESC_ (CLIB_PP_UNPAREN x)
#define VLIB_ERROR_DESC_(...)		      VLIB_ERROR_DESC__ (__VA_ARGS__)
#define VLIB_ERROR_DESC__(s, u, f, d, ...)                                                         \
  VLIB_ERROR_DESC_SYMBOL##__VA_OPT__ (_FIELDS) (s, u, f, d __VA_OPT__ (, ) __VA_ARGS__)
#define VLIB_ERROR_DESC_SYMBOL(s, u, f, d)                                                         \
  {                                                                                                \
    .name = (char[]) { #f },                                                                       \
    .desc = d,                                                                                     \
    .severity = VLIB_ERROR_SEVERITY_##s,                                                           \
    .unit = VLIB_NODE_COUNTER_UNIT_##u,                                                            \
    .name_is_symbol = 1,                                                                           \
  },
#define VLIB_ERROR_DESC_SYMBOL_FIELDS(s, u, f, d, ...)                                             \
  {                                                                                                \
    .desc = d,                                                                                     \
    .severity = VLIB_ERROR_SEVERITY_##s,                                                           \
    .unit = VLIB_NODE_COUNTER_UNIT_##u,                                                            \
    __VA_ARGS__,                                                                                   \
  },

#define VLIB_NODE_COUNTERS_ENUM(p, list)                                                           \
  enum                                                                                             \
  {                                                                                                \
    CLIB_FOR_EACH_LIST (VLIB_ERROR_ENUM, p, list)                                                  \
  }
#define VLIB_ERROR_ONE(p, x)	     +1
#define VLIB_NODE_NUM_COUNTERS(list) (0 CLIB_FOR_EACH_LIST (VLIB_ERROR_ONE, 0, list))
#define VLIB_NODE_COUNTERS(list)                                                                   \
  ((vlib_node_counters_t) {                                                                        \
    CLIB_FOR_EACH_LIST (VLIB_ERROR_DESC, 0, list){},                                               \
  })

typedef struct
{
  /* Error counters. */
  u64 *counters;

  /* Counter values as of last counter clear. */
  u64 *counters_last_clear;

  /* Counter structures in heap. Heap index
     indexes counter vector. */
  vlib_error_desc_t *counters_heap;

  /* stats segment entry index */
  u32 stats_err_entry_index;
} vlib_error_main_t;

/* Per node error registration. */
void vlib_register_errors (struct vlib_main_t *vm, u32 node_index,
			   u32 n_errors, char *error_strings[],
			   vlib_error_desc_t counters[]);
void vlib_unregister_errors (struct vlib_main_t *vm, u32 node_index);
void vlib_node_update_runtime_errors (struct vlib_main_t *vm, u32 node_index);

unformat_function_t unformat_vlib_error __clib_va_args ("vlib_main_t *, vlib_error_t *");

#endif /* included_vlib_error_h */
