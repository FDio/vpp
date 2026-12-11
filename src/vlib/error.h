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

typedef struct
{
  char *name;
  char *desc;
  enum vl_counter_severity_e severity;
  u32 stats_entry_index;
  /* the name is the upper case enum symbol, vlib makes it lower case */
  u8 name_is_symbol;
} vlib_error_desc_t;

/* error counters defined in C, as a list of
 *   _ (SEVERITY, SYMBOL, "description")
 * items, where SEVERITY is E (error), W (warning) or I (info), and the
 * name of the counter is the SYMBOL in lower case. More fields of the
 * counter can follow the description, like .name = "no-session" for a
 * name which is not the SYMBOL in lower case:
 *
 *   #define foreach_foo_error(_) _ (I, NONE, "packets processed") ...
 *   VLIB_NODE_COUNTERS_DECLARE (foo_error, FOO_ERROR, foreach_foo_error);
 *
 * declares the enum foo_error_t of FOO_ERROR_NONE, ... The
 * registration of the node makes the array of the counters in place
 *
 *   .error_counters = VLIB_NODE_COUNTERS (foreach_foo_error),
 *
 * and nodes which share the counters register the foo_error_counters array
 * instead, which one source file defines with
 *
 *   VLIB_NODE_COUNTERS_DEFINE (foo_error, foreach_foo_error);
 *
 * the array ends with an empty item, so a node which registers it does not
 * have to give the number of counters.
 */
#define VLIB_ERROR_SEVERITY_E		   VL_COUNTER_SEVERITY_ERROR
#define VLIB_ERROR_SEVERITY_W		   VL_COUNTER_SEVERITY_WARN
#define VLIB_ERROR_SEVERITY_I		   VL_COUNTER_SEVERITY_INFO
#define VLIB_ERROR_ENUM(p, x)		   VLIB_ERROR_ENUM_ (p, CLIB_PP_UNPAREN x)
#define VLIB_ERROR_ENUM_(p, ...)	   VLIB_ERROR_ENUM__ (p, __VA_ARGS__)
#define VLIB_ERROR_ENUM__(p, s, f, d, ...) p##_##f,
#define VLIB_ERROR_DESC(p, x)		   VLIB_ERROR_DESC_ (CLIB_PP_UNPAREN x)
#define VLIB_ERROR_DESC_(...)		   VLIB_ERROR_DESC__ (__VA_ARGS__)
#define VLIB_ERROR_DESC__(s, f, d, ...)                                                            \
  VLIB_ERROR_DESC_SYMBOL##__VA_OPT__ (_FIELDS) (s, f, d __VA_OPT__ (, ) __VA_ARGS__)
#define VLIB_ERROR_DESC_SYMBOL(s, f, d)                                                            \
  {                                                                                                \
    .name = (char[]) { #f },                                                                       \
    .desc = d,                                                                                     \
    .severity = VLIB_ERROR_SEVERITY_##s,                                                           \
    .name_is_symbol = 1,                                                                           \
  },
#define VLIB_ERROR_DESC_SYMBOL_FIELDS(s, f, d, ...)                                                \
  {                                                                                                \
    .desc = d,                                                                                     \
    .severity = VLIB_ERROR_SEVERITY_##s,                                                           \
    __VA_ARGS__,                                                                                   \
  },

#define VLIB_NODE_COUNTERS_DECLARE(t, p, list)                                                     \
  typedef enum                                                                                     \
  {                                                                                                \
    CLIB_FOR_EACH_LIST (VLIB_ERROR_ENUM, p, list)                                                  \
  } t##_t;                                                                                         \
  extern vlib_error_desc_t t##_counters[]
#define VLIB_NODE_COUNTERS_ITEMS(list)                                                             \
  {                                                                                                \
    CLIB_FOR_EACH_LIST (VLIB_ERROR_DESC, 0, list){},                                               \
  }
#define VLIB_NODE_COUNTERS(list) ((vlib_error_desc_t[]) VLIB_NODE_COUNTERS_ITEMS (list))
#define VLIB_NODE_COUNTERS_DEFINE(t, list)                                                         \
  vlib_error_desc_t t##_counters[] = VLIB_NODE_COUNTERS_ITEMS (list)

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
