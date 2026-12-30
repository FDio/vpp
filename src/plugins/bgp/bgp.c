/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <bgp/bgp.h>

VLIB_REGISTER_LOG_CLASS (bgp_log) = {
  .class_name = "bgp",
};

bgp_main_t bgp_main = {
  .app_index = APP_INVALID_INDEX,
};

void
bgp_kick (void)
{
  bgp_main_t *bm = &bgp_main;

  vlib_process_signal_event (vlib_get_main (), bm->process_node_index, 0, 0);
}

static uword
bgp_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  bgp_main_t *bm = &bgp_main;
  uword *event_data = 0;
  f64 next = 0, now, t, t_evpn, t_limits;
  int rib_more = 0;

  while (1)
    {
      /* a connection which has more to read, or the RIB with more to do,
	 lets the others run first */
      if (vec_len (bm->rx_queue) || rib_more)
	vlib_process_yield (vm);
      else if (next == 0)
	vlib_process_wait_for_event (vm);
      else
	vlib_process_wait_for_event_or_clock (vm, next - vlib_time_now (vm));

      vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      now = vlib_time_now (vm);
      bgp_session_events_run ();
      t = bgp_redist_run (now);
      t_evpn = bgp_evpn_run (now);
      t = bgp_timer_min (t, t_evpn);
      t_limits = bgp_limits_run (now);
      t = bgp_timer_min (t, t_limits);
      t = bgp_timer_min (t, bgp_rib_held_run (now));
      t = bgp_timer_min (t, bgp_damp_run (now));
      t = bgp_timer_min (t, bgp_clients_run (now));
      t = bgp_timer_min (t, bgp_stats_run (now));
      bgp_peers_dynamic_run ();
      rib_more = bgp_rib_run ();
      /* the flush may have held some back */
      t = bgp_timer_min (t, bgp_rib_held_run (now));
      next = bgp_timer_min (bgp_timers_run (now), t);
    }

  return 0;
}

VLIB_REGISTER_NODE (bgp_process_node) = {
  .function = bgp_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "bgp-process",
};

static bgp_vrf_t *
bgp_vrf_find (u32 table_id)
{
  bgp_vrf_t *v;

  vec_foreach (v, bgp_main.vrfs)
    if (v->table_id == table_id)
      return v;
  return 0;
}

bgp_speaker_config_t *
bgp_speaker_config (u32 table_id)
{
  bgp_vrf_t *v = bgp_vrf_find (table_id);

  return v ? &v->cfg : &bgp_main.cfg;
}

ip4_address_t
bgp_cluster_id (bgp_speaker_config_t *cfg)
{
  return cfg->cluster_id.as_u32 ? cfg->cluster_id : cfg->router_id;
}

static clib_error_t *
bgp_check_config (bgp_speaker_config_t *cfg)
{
  if (cfg->asn == 0 || cfg->asn == BGP_AS_TRANS)
    return clib_error_return (0, "ASN %u can not be used", cfg->asn);
  if (cfg->router_id.as_u32 == 0)
    return clib_error_return (0, "the router ID can not be 0.0.0.0");
  if (cfg->confed_id == BGP_AS_TRANS)
    return clib_error_return (0, "ASN %u can not be used", cfg->confed_id);
  if (cfg->n_confed_peers && cfg->confed_id == 0)
    return clib_error_return (0, "the confederation peers need a confederation ID");
  return 0;
}

/* the peers restart with a new ASN, router ID or cluster ID, the other
   settings change without a restart */
static void
bgp_config_changed (bgp_speaker_config_t *old, bgp_speaker_config_t *new)
{
  if (old->asn != new->asn || old->router_id.as_u32 != new->router_id.as_u32 ||
      bgp_cluster_id (old).as_u32 != bgp_cluster_id (new).as_u32 ||
      old->confed_id != new->confed_id || old->n_confed_peers != new->n_confed_peers ||
      memcmp (old->confed_peers, new->confed_peers, sizeof (old->confed_peers)))
    {
      bgp_peers_update_local ();
      bgp_evpn_restart ();
      bgp_aggregates_update ();
    }
  if (old->maximum_paths != new->maximum_paths || old->multipath_any_as != new->multipath_any_as)
    bgp_rib_queue_all ();
}

clib_error_t *
bgp_enable (bgp_speaker_config_t *cfg)
{
  bgp_main_t *bm = &bgp_main;
  bgp_speaker_config_t old = bm->cfg;
  clib_error_t *err;

  err = bgp_check_config (cfg);
  if (err)
    return err;

  if (bm->is_enabled == 0)
    {
      err = bgp_session_attach ();
      if (err)
	return err;
      bm->is_enabled = 1;
      bm->cfg = *cfg;
      bgp_limits_enable ();
      bgp_rib_enable ();
      bgp_redist_schedule ();
      bgp_log_info ("enabled, AS %u router ID %U", cfg->asn, format_ip4_address, &cfg->router_id);
      return 0;
    }

  bm->cfg = *cfg;
  bgp_config_changed (&old, cfg);
  return 0;
}

void
bgp_disable (void)
{
  bgp_main_t *bm = &bgp_main;

  if (bm->is_enabled == 0)
    return;

  bgp_stats_disable ();
  /* their connections are in the pool of those of the peers */
  bgp_clients_del_all ();
  bgp_peers_del_all ();
  bgp_peer_groups_del_all ();
  bgp_rpki_del_all ();
  bgp_bfd_disable ();
  bgp_policies_del_all ();
  bgp_redist_disable ();
  bgp_evpn_disable ();
  bgp_vrf_rts_del_all ();
  bgp_aggregates_del_all ();
  bgp_damp_clear ();
  bm->damp = (bgp_damp_main_t) {};
  bgp_rib_disable ();
  bgp_limits_disable ();
  bgp_session_detach ();
  vec_free (bm->vrfs);
  bm->is_enabled = 0;
  bgp_log_info ("disabled");
}

clib_error_t *
bgp_vrf_set (u32 table_id, bgp_speaker_config_t *cfg)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vrf_t *v = bgp_vrf_find (table_id);
  bgp_speaker_config_t old;
  clib_error_t *err;

  if (bm->is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");

  err = bgp_check_config (cfg);
  if (err)
    return err;

  if (v == 0)
    {
      vec_add2 (bm->vrfs, v, 1);
      v->table_id = table_id;
      v->cfg = bm->cfg;
    }

  old = v->cfg;
  v->cfg = *cfg;
  bgp_config_changed (&old, cfg);
  return 0;
}

clib_error_t *
bgp_vrf_del (u32 table_id)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vrf_t *v = bgp_vrf_find (table_id);
  bgp_speaker_config_t old;

  if (v == 0)
    return clib_error_return (0, "VRF %u does not have its own ASN", table_id);

  old = v->cfg;
  vec_del1 (bm->vrfs, v - bm->vrfs);
  bgp_config_changed (&old, &bm->cfg);
  return 0;
}

static clib_error_t *
bgp_init (vlib_main_t *vm)
{
  bgp_main_t *bm = &bgp_main;

  bm->process_node_index = bgp_process_node.index;
  bgp_fib_init ();
  return 0;
}

VLIB_INIT_FUNCTION (bgp_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Border Gateway Protocol (BGP-4)",
};
