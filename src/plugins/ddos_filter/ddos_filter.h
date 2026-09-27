/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 */

#ifndef __included_ddos_filter_h__
#define __included_ddos_filter_h__

#include <vppinfra/bitmap.h>

#include <ddos_filter/ddos_filter_types.h>
#include <ddos_filter/ddos_filter_tss.h>
#include <ddos_filter/ddos_filter_match_inline.h>
#include <ddos_filter/ddos_filter_flowspec.h>

struct ddos_filter_main_t_
{
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

  ddos_filter_rule_t *rules;

  ddos_filter_per_worker_t *per_worker;

  ddos_filter_aggregate_counters_t counters;

  vlib_combined_counter_main_t rule_counters;

  u32 rule_counter_len;

  u32 rule_gen_stat_index;
  u32 rule_gen_len;

  uword *enabled_interfaces;

  u8 psample_enabled;
  u32 n_sample_rules;
  ddos_filter_psample_main_t psample;

  ddos_filter_tuple_t *tuples;
  uword *tuple_by_mask;
  u32 *tuple_index_v4;
  u32 *tuple_index_v6;
  ddos_filter_chain_t *chains;

  u32 tss_buckets;
  u8 rule_stats_enabled;
  u8 tss_bulk_mode;
  u8 tuple_merge;

  u16 msg_id_base;

  vlib_log_class_t log_class;
};

extern ddos_filter_main_t ddos_filter_main;

static inline int
ddos_filter_rule_order_cmp (const void *a, const void *b)
{
  ddos_filter_main_t *fsm = &ddos_filter_main;
  u32 ai = *(const u32 *) a, bi = *(const u32 *) b;
  return ddos_filter_rule_precedence_cmp (pool_elt_at_index (fsm->rules, ai), ai,
					  pool_elt_at_index (fsm->rules, bi), bi);
}

extern vlib_node_registration_t ddos_filter_filter_node;
extern vlib_node_registration_t ddos_filter_filter_l2_node;

typedef enum
{
  DDOS_FILTER_NEXT_DROP,
  DDOS_FILTER_N_NEXT,
} ddos_filter_next_t;

int ddos_filter_psample_init (void);
int ddos_filter_psample_enable_disable (int enable);
int ddos_filter_psample_worker_open (ddos_filter_psample_worker_t *w);
void ddos_filter_psample_worker_close (ddos_filter_psample_worker_t *w);
int ddos_filter_psample_send (ddos_filter_psample_worker_t *w, u32 group, u32 rate, u32 iifindex,
			      u32 origsize, const u8 *data, u32 len);

int ddos_filter_rule_check (const ddos_filter_match_t *match, const ddos_filter_action_t *action);
int ddos_filter_rule_add (u32 order, const ddos_filter_match_t *match,
			  const ddos_filter_action_t *action, u32 *rule_index_out);
u32 ddos_filter_rule_add_batch (const u32 *orders, const ddos_filter_match_t *matches,
				const ddos_filter_action_t *actions, u32 count);
int ddos_filter_rule_del (u32 rule_index);
int ddos_filter_rule_del_all (void);
void ddos_filter_clear_counters (void);
void ddos_filter_update_rates (vlib_main_t *vm);
void ddos_filter_update_aggregate_rates (vlib_main_t *vm);

#define foreach_ddos_filter_per_worker(pw, fsm)                                                    \
  for (ddos_filter_per_worker_t * (pw) = (fsm)->per_worker; (pw) < vec_end ((fsm)->per_worker);    \
       (pw)++)

void ddos_filter_per_worker_rule_vecs_validate (ddos_filter_main_t *fsm, u32 max_index);
void ddos_filter_per_worker_rule_reset (ddos_filter_main_t *fsm, u32 rule_index);
void ddos_filter_rule_gen_bump (ddos_filter_main_t *fsm, u32 rule_index);
u64 ddos_filter_rule_gen_get (ddos_filter_main_t *fsm, u32 rule_index);
void ddos_filter_per_worker_rule_sample_sum (ddos_filter_main_t *fsm, u32 rule_index, u64 *sampled,
					     u64 *missed);

int ddos_filter_interface_enable_disable (u32 sw_if_index, int enable_disable);

#endif
