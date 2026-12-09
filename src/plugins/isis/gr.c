/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The helper side of the graceful restart of RFC 8706. A neighbor which
 * restarts sets the restart request bit in its hellos: its adjacency stays
 * up, the hellos acknowledge the request, and the neighbor gets the CSNPs
 * to bring its database up to date. A neighbor which asks for it with the
 * suppress adjacency bit is not advertised until it is ready. */

#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "gr",
};

void
isis_gr_helper_exit (isis_adj_t *adj, char *reason)
{
  isis_if_t *iif = isis_adj_if (adj);

  if (adj->gr_restarting == 0)
    return;

  adj->gr_restarting = 0;
  adj->gr_planned = 0;
  log_notice ("%U: helping %U ends, %s", format_vnet_sw_if_index_name, vnet_get_main (),
	      iif->sw_if_index, format_isis_system_id, adj->system_id, reason);
}

/* RFC 8706 section 3.2.2, the restart TLV of a hello of the neighbor, 0
 * if there is none */
void
isis_gr_iih_restart (isis_adj_t *adj, isis_restart_tlv_t *rt, int is_new)
{
  isis_if_t *iif = isis_adj_if (adj);
  isis_instance_t *inst = isis_if_instance (iif);
  isis_gr_helper_config_t *cfg = &inst->gr_helper;
  u8 suppressed = rt && rt->flags.sa;

  if (suppressed != adj->suppressed)
    {
      adj->suppressed = suppressed;
      foreach_isis_level (li) if (adj->levels & (1 << li)) isis_lsp_schedule (inst, li);
    }

  if (rt && rt->flags.pr)
    adj->gr_planned = 1;

  if (rt == 0 || rt->flags.rr == 0)
    {
      isis_gr_helper_exit (adj, "the neighbor is back");
      return;
    }

  if (adj->gr_restarting || cfg->disabled || (cfg->planned_only && adj->gr_planned == 0))
    return;

  /* an adjacency which was not up before the restart starts as usual */
  if (is_new || adj->state != ISIS_ADJ_UP)
    return;

  adj->gr_restarting = 1;
  log_notice ("%U: helping %U, which restarts%s", format_vnet_sw_if_index_name, vnet_get_main (),
	      iif->sw_if_index, format_isis_system_id, adj->system_id,
	      adj->gr_planned ? " as planned" : "");

  /* the neighbor gets the database at once, on a LAN from the DIS */
  foreach_isis_level (li) if ((adj->levels & (1 << li)) &&
			      (isis_if_is_lan (iif) == 0 || iif->is_dis[li]))
    isis_csnp_send (iif, li);

  /* and the acknowledgement */
  foreach_isis_level (li) if (adj->levels & (1 << li)) isis_timer_start (
    &iif->timers[ISIS_TIMER_IF_HELLO + (isis_if_is_lan (iif) ? li : 0)],
    ISIS_TIMER_IF_HELLO + (isis_if_is_lan (iif) ? li : 0), isis_if_index (iif), ISIS_TIMER_TICK);
}

/* RFC 8706 section 3.1, the restart TLV of our hellos, it acknowledges
 * the restart of a neighbor which is helped */
void
isis_gr_iih_tlv_add (isis_if_t *iif, u32 li, u8 **pdu)
{
  isis_instance_t *inst = isis_if_instance (iif);
  isis_restart_tlv_t *t;
  isis_adj_t *helped = 0;
  u32 len = 1;

  if (inst->gr_helper.disabled)
    return;

  for (u32 i = 0; i < vec_len (iif->adj_indices); i++)
    {
      isis_adj_t *adj = isis_adj_get (iif->adj_indices[i]);

      if (adj->gr_restarting && (isis_if_is_lan (iif) == 0 || (adj->levels & (1 << li))))
	helped = adj;
    }

  if (helped)
    len = sizeof (isis_restart_tlv_t);

  t = (isis_restart_tlv_t *) isis_tlv_add (pdu, ISIS_TLV_RESTART, len);
  if (helped == 0)
    return;

  t->flags.ra = 1;
  t->remaining_time = clib_host_to_net_u16 (helped->holding_time);
  clib_memcpy (t->neighbor_id, helped->system_id, ISIS_SYSTEM_ID_LEN);
}

clib_error_t *
isis_gr_helper_set (u32 table_id, isis_gr_helper_config_t *cfg)
{
  isis_main_t *im = &isis_main;
  isis_instance_t *inst = isis_instance_get_by_table_id (table_id);
  isis_adj_t *adj;

  if (inst == 0)
    return clib_error_return (0, "isis is not enabled in vrf %u", table_id);

  inst->gr_helper = *cfg;

  if (cfg->disabled)
    pool_foreach (adj, im->adjs)
      if (isis_adj_if (adj)->instance_index == inst - im->instances)
	isis_gr_helper_exit (adj, "the help is disabled");

  return 0;
}
