/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/format.h>

/* A strict subset of YAML 1.2: block and flow mappings and sequences, plain,
 * single and double quoted scalars and comments. Everything else (anchors,
 * aliases, tags, block scalars, multi-line scalars, complex keys, merge keys,
 * directives, multiple documents, tabs outside of quoted scalars and
 * comments, duplicate keys) is rejected with an error, so a document is
 * never read differently than a full YAML parser would read it.
 *
 * Scalars are not typed: 'true', '10' and 'null' are all strings, the user of
 * the document gives them meaning. An empty value, e.g. 'key:', is an empty
 * plain scalar. */

#define CLIB_YAML_INVALID_INDEX (~0U)

typedef enum
{
  CLIB_YAML_NODE_SCALAR = 0,
  CLIB_YAML_NODE_MAP,
  CLIB_YAML_NODE_SEQ,
} clib_yaml_node_type_t;

typedef enum
{
  CLIB_YAML_STYLE_PLAIN = 0,
  CLIB_YAML_STYLE_SINGLE_QUOTED,
  CLIB_YAML_STYLE_DOUBLE_QUOTED,
} clib_yaml_style_t;

typedef struct
{
  u32 key;
  u32 value;
} clib_yaml_pair_t;

typedef struct
{
  clib_yaml_node_type_t type : 8;
  clib_yaml_style_t style : 8;
  u8 is_key : 1;
  /* 1-based, column counts characters */
  u32 line, col;
  /* parent map or sequence, CLIB_YAML_INVALID_INDEX for the root */
  u32 parent;
  /* key of a map value, CLIB_YAML_INVALID_INDEX otherwise */
  u32 key;
  union
  {
    /* vector, not NUL terminated, 0 if empty */
    u8 *scalar;
    clib_yaml_pair_t *pairs;
    u32 *items;
  };
} clib_yaml_node_t;

typedef struct
{
  clib_yaml_node_t *nodes;
  /* CLIB_YAML_INVALID_INDEX if the document is empty */
  u32 root;
} clib_yaml_doc_t;

clib_error_t *clib_yaml_parse (clib_yaml_doc_t *d, u8 *text, uword len);
clib_error_t *clib_yaml_parse_file (clib_yaml_doc_t *d, char *path);
void clib_yaml_free (clib_yaml_doc_t *d);

/* value of the key in the map, CLIB_YAML_INVALID_INDEX if there is none or
 * if map is not a map */
u32 clib_yaml_map_get (clib_yaml_doc_t *d, u32 map, char *key);

static_always_inline clib_yaml_node_t *
clib_yaml_node (clib_yaml_doc_t *d, u32 index)
{
  return vec_elt_at_index (d->nodes, index);
}

/* args: clib_yaml_doc_t *, u32 node index; writes the node in block style */
format_function_t format_clib_yaml_node __clib_va_args ("clib_yaml_doc_t *, u32");
/* args: clib_yaml_doc_t * */
format_function_t format_clib_yaml_doc __clib_va_args ("clib_yaml_doc_t *");
/* args: u8 * vector; writes it plain if that reads back the same, otherwise
 * double quoted */
format_function_t format_clib_yaml_scalar __clib_va_args ("u8 *");
/* args: clib_yaml_doc_t *, u32 node index; e.g. dpdk.dev[1].name */
format_function_t format_clib_yaml_path __clib_va_args ("clib_yaml_doc_t *, u32");
