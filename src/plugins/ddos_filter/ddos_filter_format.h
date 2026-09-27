/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 */

#ifndef __included_ddos_filter_format_h__
#define __included_ddos_filter_format_h__

#include <ddos_filter/ddos_filter_types.h>

format_function_t format_ddos_filter_pps;
format_function_t format_ddos_filter_bps;
format_function_t format_ddos_filter_count_si;
format_function_t format_ddos_filter_bytes_si;

const char *ddos_filter_action_type_name (u8 type);
void ddos_filter_show_one_rule (vlib_main_t *vm, ddos_filter_rule_t *rule);

#endif
