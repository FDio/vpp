/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The connected and static routes of the FIB described in the LSPs, the
 * FIB is walked every ISIS_REDIST_INTERVAL seconds while a source is
 * redistributed, as it does not notify about the routes of a source. */

#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <isis/isis.h>

typedef struct
{
  isis_instance_t *inst;
  isis_external_t *want;
} isis_redist_walk_t;

/* the networks of the interfaces IS-IS runs on are in the LSPs already */
static int
isis_redist_is_isis_network (isis_instance_t *inst, fib_node_index_t fei)
{
  isis_if_t *iif = isis_if_get_by_sw_if_index (fib_entry_get_resolving_interface (fei));

  return iif && iif->instance_index == inst - isis_main.instances;
}

static fib_table_walk_rc_t
isis_redist_walk_fn (fib_node_index_t fei, void *arg)
{
  isis_redist_walk_t *w = arg;
  isis_instance_t *inst = w->inst;
  const fib_prefix_t *pfx = fib_entry_get_prefix (fei);
  fib_entry_flag_t flags = fib_entry_get_flags (fei);
  isis_redistribute_config_t *cfg = 0;
  isis_external_t e;

  if (fib_entry_is_sourced (fei, FIB_SOURCE_INTERFACE))
    {
      if ((flags & FIB_ENTRY_FLAG_CONNECTED) && (flags & FIB_ENTRY_FLAG_LOCAL) == 0 &&
	  isis_redist_is_isis_network (inst, fei) == 0)
	cfg = &inst->redistribute[ISIS_REDISTRIBUTE_CONNECTED];
    }
  else if (fib_entry_is_sourced (fei, FIB_SOURCE_API) || fib_entry_is_sourced (fei, FIB_SOURCE_CLI))
    cfg = &inst->redistribute[ISIS_REDISTRIBUTE_STATIC];

  if (cfg == 0 || cfg->enabled == 0)
    return FIB_TABLE_WALK_CONTINUE;

  /* the link-local and multicast routes of IPv6 stay */
  if (pfx->fp_proto == FIB_PROTOCOL_IP6 && (ip6_address_is_link_local_unicast (&pfx->fp_addr.ip6) ||
					    ip6_address_is_multicast (&pfx->fp_addr.ip6)))
    return FIB_TABLE_WALK_CONTINUE;

  e = (isis_external_t) {
    .prefix = {
      .addr = pfx->fp_addr,
      .plen = pfx->fp_len,
      .is_ip6 = pfx->fp_proto == FIB_PROTOCOL_IP6,
    },
    .metric = cfg->metric,
    .levels = cfg->levels,
  };

  /* connected prefixes have the address of the interface */
  if (e.prefix.is_ip6)
    ip6_address_normalize (&e.prefix.addr.ip6, e.prefix.plen);
  else
    ip4_address_normalize (&e.prefix.addr.ip4, e.prefix.plen);

  vec_add1 (w->want, e);
  return FIB_TABLE_WALK_CONTINUE;
}

static int
isis_redist_cmp (void *a, void *b)
{
  return memcmp (a, b, sizeof (isis_external_t));
}

static int
isis_instance_redistributes (isis_instance_t *inst)
{
  for (int i = 0; i < ISIS_N_REDISTRIBUTE; i++)
    if (inst->redistribute[i].enabled)
      return 1;

  return 0;
}

void
isis_redistribute_update (u32 instance_index)
{
  isis_instance_t *inst = isis_instance_get (instance_index);
  isis_redist_walk_t w = { .inst = inst };

  if (isis_instance_redistributes (inst))
    for (fib_protocol_t fp = FIB_PROTOCOL_IP4; fp <= FIB_PROTOCOL_IP6; fp++)
      fib_table_walk (inst->fib_index[fp], fp, isis_redist_walk_fn, &w);

  vec_sort_with_function (w.want, isis_redist_cmp);

  if (vec_len (w.want) != vec_len (inst->redistributed) ||
      memcmp (w.want, inst->redistributed, vec_bytes (w.want)))
    {
      vec_free (inst->redistributed);
      inst->redistributed = w.want;
      foreach_isis_level (li) isis_lsp_schedule (inst, li);
    }
  else
    vec_free (w.want);

  if (isis_instance_redistributes (inst))
    isis_timer_start (&inst->redist_timer, ISIS_TIMER_INSTANCE_REDIST, instance_index,
		      ISIS_REDIST_INTERVAL);
}

void
isis_redistribute_schedule (isis_instance_t *inst)
{
  isis_timer_start (&inst->redist_timer, ISIS_TIMER_INSTANCE_REDIST, inst - isis_main.instances,
		    ISIS_SPF_DELAY);
}

clib_error_t *
isis_redistribute_set (u32 table_id, isis_redistribute_t src, isis_redistribute_config_t *cfg)
{
  isis_instance_t *inst = isis_instance_get_by_table_id (table_id);

  if (inst == 0)
    return clib_error_return (0, "isis is not enabled in vrf %u", table_id);

  inst->redistribute[src] = *cfg;
  isis_redistribute_schedule (inst);
  return 0;
}
