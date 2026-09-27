/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 */

#include <ddos_filter/ddos_filter.h>
#include <vlib/stats/stats.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>

extern int vnet_l2_feature_enable_disable (const char *arc_name, const char *node_name,
					   u32 sw_if_index, int enable_disable,
					   void *feature_config, u32 n_feature_config_bytes);

ddos_filter_main_t ddos_filter_main;

static clib_error_t *
ddos_filter_config (vlib_main_t *vm, unformat_input_t *input)
{
  ddos_filter_main_t *fsm = &ddos_filter_main;
  u32 buckets_val;
  u32 memory_mb_val;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "tss-bihash-buckets %u", &buckets_val))
	fsm->tss_buckets = clib_max (buckets_val, DDOS_FILTER_TSS_BUCKETS_MIN);
      else if (unformat (input, "tuple-merge on"))
	fsm->tuple_merge = 1;
      else if (unformat (input, "tuple-merge off"))
	fsm->tuple_merge = 0;
      else if (unformat (input, "tss-bihash-memory-mb %u", &memory_mb_val))
	vlib_log_warn (fsm->log_class, "tss-bihash-memory-mb is accepted for configuration "
				       "compatibility and has no effect: the classifier tables "
				       "allocate from the VPP main heap");
      else if (unformat_skip_white_space (input) &&
	       unformat_check_input (input) == UNFORMAT_END_OF_INPUT)
	break;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  return 0;
}

VLIB_CONFIG_FUNCTION (ddos_filter_config, "ddos-filter");

static clib_error_t *
ddos_filter_init (vlib_main_t *vm)
{
  ddos_filter_main_t *fsm = &ddos_filter_main;
  fsm->vlib_main = vm;
  fsm->vnet_main = vnet_get_main ();

  fsm->tuple_by_mask = hash_create_mem (0, sizeof (ddos_filter_tuple_mask_t), sizeof (uword));

  fsm->tss_buckets = DDOS_FILTER_TSS_BUCKETS_DEFAULT;
  fsm->tuple_merge = DDOS_FILTER_TUPLE_MERGE_DEFAULT;
  fsm->rule_stats_enabled = 1;

  vec_validate (fsm->per_worker, vlib_num_workers ());

  fsm->log_class = vlib_log_register_class ("ddos-filter", 0);

  fsm->rule_counters.stat_segment_name = "/ddos-filter/rule";

  fsm->rule_gen_stat_index = ~0u;

  return 0;
}

static clib_error_t *
ddos_filter_counters_main_loop_enter (vlib_main_t *vm)
{
  ddos_filter_main_t *fsm = &ddos_filter_main;

  vlib_validate_combined_counter (&fsm->rule_counters, 0);
  if (fsm->rule_counter_len == 0)
    fsm->rule_counter_len = 1;

  fsm->rule_gen_stat_index = vlib_stats_add_counter_vector ("/ddos-filter/rule/gen");
  if (fsm->rule_gen_stat_index != ~0u)
    {
      vlib_stats_validate (fsm->rule_gen_stat_index, 0, 0);
      fsm->rule_gen_len = 1;
    }

  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (ddos_filter_counters_main_loop_enter);

static void
ddos_filter_psample_close_all (ddos_filter_main_t *fsm)
{
  fsm->psample_enabled = 0;
  foreach_ddos_filter_per_worker (pw, fsm) { ddos_filter_psample_worker_close (&pw->psample); }
}

static int
ddos_filter_psample_open_all (ddos_filter_main_t *fsm)
{
  foreach_ddos_filter_per_worker (pw, fsm)
  {
    if (ddos_filter_psample_worker_open (&pw->psample) < 0)
      return VNET_API_ERROR_SYSCALL_ERROR_1;
  }

  fsm->psample_enabled = 1;
  return 0;
}

int
ddos_filter_psample_enable_disable (int enable)
{
  ddos_filter_main_t *fsm = &ddos_filter_main;

  if (!enable)
    {
      ddos_filter_psample_close_all (fsm);
      return 0;
    }

  if (ddos_filter_psample_init () < 0)
    return VNET_API_ERROR_FEATURE_DISABLED;

  return ddos_filter_psample_open_all (fsm);
}

VLIB_INIT_FUNCTION (ddos_filter_init);

VNET_FEATURE_INIT (ddos_filter_filter_ip4, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "ddos-filter",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};
VNET_FEATURE_INIT (ddos_filter_filter_ip6, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "ddos-filter",
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};
VNET_FEATURE_INIT (ddos_filter_filter_l2_ip4, static) = {
  .arc_name = "l2-input-ip4",
  .node_name = "ddos-filter-l2",
};
VNET_FEATURE_INIT (ddos_filter_filter_l2_ip6, static) = {
  .arc_name = "l2-input-ip6",
  .node_name = "ddos-filter-l2",
};

static const struct
{
  const char *arc_name;
  const char *node_name;
  u8 is_l2;
} ddos_filter_filter_arcs[] = {
  { "ip4-unicast", "ddos-filter", 0 },
  { "ip6-unicast", "ddos-filter", 0 },
  { "l2-input-ip4", "ddos-filter-l2", 1 },
  { "l2-input-ip6", "ddos-filter-l2", 1 },
};

static int
ddos_filter_arc_enable_disable (u32 i, u32 sw_if_index, int enable_disable)
{
  if (ddos_filter_filter_arcs[i].is_l2)
    return vnet_l2_feature_enable_disable (ddos_filter_filter_arcs[i].arc_name,
					   ddos_filter_filter_arcs[i].node_name, sw_if_index,
					   enable_disable, 0, 0);
  return vnet_feature_enable_disable (ddos_filter_filter_arcs[i].arc_name,
				      ddos_filter_filter_arcs[i].node_name, sw_if_index,
				      enable_disable, 0, 0);
}

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "DDoS Filter",
};

static int
ddos_filter_interface_apply_arcs (ddos_filter_main_t *fsm, u32 sw_if_index, int enable_disable)
{
  u32 i;
  int rv = 0;

  for (i = 0; i < ARRAY_LEN (ddos_filter_filter_arcs); i++)
    if ((rv = ddos_filter_arc_enable_disable (i, sw_if_index, enable_disable)))
      break;

  if (rv)
    {
      while (i--)
	ddos_filter_arc_enable_disable (i, sw_if_index, !enable_disable);
      return rv;
    }

  fsm->enabled_interfaces = clib_bitmap_set (fsm->enabled_interfaces, sw_if_index, enable_disable);

  return 0;
}

int
ddos_filter_interface_enable_disable (u32 sw_if_index, int enable_disable)
{
  ddos_filter_main_t *fsm = &ddos_filter_main;

  if (!!clib_bitmap_get (fsm->enabled_interfaces, sw_if_index) == !!enable_disable)
    return 0;

  return ddos_filter_interface_apply_arcs (fsm, sw_if_index, enable_disable);
}

static clib_error_t *
ddos_filter_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  ddos_filter_main_t *fsm = &ddos_filter_main;

  if (!is_add)
    fsm->enabled_interfaces = clib_bitmap_set (fsm->enabled_interfaces, sw_if_index, 0);

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (ddos_filter_sw_interface_add_del);
