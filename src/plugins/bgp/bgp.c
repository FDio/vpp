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
  f64 next = 0, now, t;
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
      rib_more = bgp_rib_run ();
      next = bgp_timers_run (now);
      if (t > 0 && (next == 0 || t < next))
	next = t;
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

void
bgp_vrf_local (u32 table_id, u32 *asn, ip4_address_t *router_id)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vrf_t *v = bgp_vrf_find (table_id);

  *asn = v ? v->asn : bm->asn;
  *router_id = v ? v->router_id : bm->router_id;
}

static clib_error_t *
bgp_check_ids (u32 asn, ip4_address_t router_id)
{
  if (asn == 0 || asn == BGP_AS_TRANS)
    return clib_error_return (0, "ASN %u can not be used", asn);
  if (router_id.as_u32 == 0)
    return clib_error_return (0, "the router ID can not be 0.0.0.0");
  return 0;
}

clib_error_t *
bgp_enable (u32 asn, ip4_address_t router_id)
{
  bgp_main_t *bm = &bgp_main;
  clib_error_t *err;

  err = bgp_check_ids (asn, router_id);
  if (err)
    return err;

  if (bm->is_enabled == 0)
    {
      err = bgp_session_attach ();
      if (err)
	return err;
      bm->is_enabled = 1;
      bgp_rib_enable ();
      bgp_redist_schedule ();
      bgp_log_info ("enabled, AS %u router ID %U", asn, format_ip4_address, &router_id);
    }
  else if (bm->asn == asn && bm->router_id.as_u32 == router_id.as_u32)
    return 0;

  bm->asn = asn;
  bm->router_id = router_id;
  bgp_peers_update_local ();
  return 0;
}

void
bgp_disable (void)
{
  bgp_main_t *bm = &bgp_main;

  if (bm->is_enabled == 0)
    return;

  bgp_peers_del_all ();
  bgp_policies_del_all ();
  bgp_redist_disable ();
  bgp_rib_disable ();
  bgp_session_detach ();
  vec_free (bm->vrfs);
  bm->is_enabled = 0;
  bgp_log_info ("disabled");
}

clib_error_t *
bgp_vrf_set (u32 table_id, u32 asn, ip4_address_t router_id)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vrf_t *v = bgp_vrf_find (table_id);
  clib_error_t *err;

  if (bm->is_enabled == 0)
    return clib_error_return (0, "BGP is not enabled");

  err = bgp_check_ids (asn, router_id);
  if (err)
    return err;

  if (v == 0)
    vec_add2 (bm->vrfs, v, 1);
  else if (v->asn == asn && v->router_id.as_u32 == router_id.as_u32)
    return 0;

  *v = (bgp_vrf_t) {
    .table_id = table_id,
    .asn = asn,
    .router_id = router_id,
  };
  bgp_peers_update_local ();
  return 0;
}

clib_error_t *
bgp_vrf_del (u32 table_id)
{
  bgp_main_t *bm = &bgp_main;
  bgp_vrf_t *v = bgp_vrf_find (table_id);

  if (v == 0)
    return clib_error_return (0, "VRF %u does not have its own ASN", table_id);

  vec_del1 (bm->vrfs, v - bm->vrfs);
  bgp_peers_update_local ();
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
