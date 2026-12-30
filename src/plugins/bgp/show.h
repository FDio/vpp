/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* What the commands of the files of the plugin share */

#pragma once

#include <vppinfra/format_table.h>
#include <bgp/bgp.h>

/* the output of the show commands, JSON if structured output is asked for, a
 * table otherwise, cells are given by the key of their column */
typedef struct
{
  cli_ctx_t *ctx;
  const cli_column_t *cols;
  int structured;
  clib_json_text_t j;
  table_t t;
  int row;
} bgp_show_t;

void bgp_show_init (bgp_show_t *s, cli_ctx_t *ctx, const cli_column_t *cols);
void bgp_show_row (bgp_show_t *s);
void bgp_show_row_end (bgp_show_t *s);
void bgp_show_str (bgp_show_t *s, char *key, char *fmt, ...);
void bgp_show_num (bgp_show_t *s, char *key, u64 n);
clib_error_t *bgp_show_emit (vlib_main_t *vm, bgp_show_t *s);
void bgp_cli_address (cli_value_t *v, ip_address_t *a);
format_function_t format_bgp_ext_communities __clib_va_args ("u64 *");
format_function_t format_bgp_duration __clib_va_args ("f64");
