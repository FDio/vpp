/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* BFD of the peers with the bfd plugin, RFC 5882 */

#include <vlib/unix/plugin.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <bgp/bgp.h>

/* BFD calls it on the main thread, also while a session is added or
   deleted, so it only marks the peer whose session went down */
static void
bgp_bfd_listener (u32 sw_if_index, const ip46_address_t *local_addr,
		  const ip46_address_t *peer_addr, bfd_export_state_t state)
{
  bgp_peer_t *p;

  pool_foreach (p, bgp_main.peers)
    {
      ip46_address_t a;

      if (!p->bfd_active || p->bfd_sw_if_index != sw_if_index ||
	  ip46_address_cmp (&p->bfd_local, local_addr))
	continue;
      ip_address_to_46 (&p->cfg.addr, &a);
      if (ip46_address_cmp (&a, peer_addr))
	continue;

      if (state == BFD_EXPORT_STATE_UP)
	{
	  if (!p->bfd_up)
	    bgp_log_info ("peer %U: BFD is up", format_bgp_peer, p);
	  p->bfd_up = 1;
	}
      else if (p->bfd_up)
	{
	  p->bfd_up = 0;
	  p->bfd_failed = 1;
	  bgp_kick ();
	}
    }
}

/* takes the functions of the bfd plugin when the first peer gets BFD */
clib_error_t *
bgp_bfd_enable (void)
{
  bgp_main_t *bm = &bgp_main;
  bfd_export_listener_register_fn_t *listener_register;

  if (bm->bfd_session_add)
    return 0;

  bm->bfd_session_add = vlib_get_plugin_symbol ("bfd_plugin.so", "bfd_export_session_add");
  bm->bfd_session_del = vlib_get_plugin_symbol ("bfd_plugin.so", "bfd_export_session_del");
  bm->bfd_listener_unregister =
    vlib_get_plugin_symbol ("bfd_plugin.so", "bfd_export_listener_unregister");
  listener_register = vlib_get_plugin_symbol ("bfd_plugin.so", "bfd_export_listener_register");

  if (bm->bfd_session_add == 0 || bm->bfd_session_del == 0 || bm->bfd_listener_unregister == 0 ||
      listener_register == 0)
    {
      bm->bfd_session_add = 0;
      return clib_error_return (0, "BFD needs the bfd plugin");
    }

  listener_register (bgp_bfd_listener);
  return 0;
}

void
bgp_bfd_disable (void)
{
  bgp_main_t *bm = &bgp_main;

  if (bm->bfd_session_add == 0)
    return;
  bm->bfd_listener_unregister (bgp_bfd_listener);
  bm->bfd_session_add = 0;
}

/* the interface of a peer on an attached network, ~0 for one which is
   further away */
static u32
bgp_bfd_interface (bgp_peer_t *p, ip46_address_t *addr)
{
  fib_protocol_t proto = ip46_address_is_ip4 (addr) ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;
  fib_node_index_t fei;
  fib_prefix_t pfx;

  if (p->cfg.sw_if_index != ~0)
    return p->cfg.sw_if_index;

  fib_prefix_from_ip46_addr (proto, addr, &pfx);
  fei = fib_table_lookup (p->fib_index, &pfx);
  if (fib_entry_get_flags (fei) & FIB_ENTRY_FLAG_ATTACHED)
    return fib_entry_get_resolving_interface (fei);
  return ~0;
}

/* A single-hop session with a peer on an attached network, else a multihop
   one, which the bfd plugin has only in the table 0. A session which
   exists already is used, but not deleted. */
void
bgp_peer_bfd_start (bgp_peer_t *p, bgp_conn_t *c)
{
  bgp_main_t *bm = &bgp_main;
  u32 interval = (p->cfg.bfd_interval ? p->cfg.bfd_interval : BGP_DEFAULT_BFD_INTERVAL) * 1000;
  bfd_export_session_add_args_t args = {
    .local_addr = c->lcl_ip,
    .desired_min_tx_usec = interval,
    .required_min_rx_usec = interval,
    .detect_mult = p->cfg.bfd_multiplier ? p->cfg.bfd_multiplier : BGP_DEFAULT_BFD_MULTIPLIER,
  };
  vnet_api_error_t rv;

  if (!p->cfg.bfd || bm->bfd_session_add == 0)
    return;

  ip_address_to_46 (&p->cfg.addr, &args.peer_addr);
  args.sw_if_index = bgp_bfd_interface (p, &args.peer_addr);
  if (args.sw_if_index == ~0 && p->fib_index != 0)
    {
      bgp_log_warn ("peer %U: no BFD, a peer which is not attached needs the table 0",
		    format_bgp_peer, p);
      return;
    }

  p->bfd_active = 1;
  p->bfd_sw_if_index = args.sw_if_index;
  p->bfd_local = c->lcl_ip;
  rv = bm->bfd_session_add (&args);
  if (rv && rv != VNET_API_ERROR_BFD_EEXIST)
    {
      bgp_log_warn ("peer %U: no BFD, error %d", format_bgp_peer, p, rv);
      p->bfd_active = 0;
      return;
    }
  p->bfd_own = rv == 0;
}

void
bgp_peer_bfd_stop (bgp_peer_t *p)
{
  bgp_main_t *bm = &bgp_main;
  bfd_export_session_del_args_t args = {
    .sw_if_index = p->bfd_sw_if_index,
    .local_addr = p->bfd_local,
  };
  u8 own = p->bfd_active && p->bfd_own;

  /* the session is deleted without the peer, which is not up any more */
  p->bfd_active = p->bfd_own = p->bfd_up = p->bfd_failed = 0;
  if (own && bm->bfd_session_add)
    {
      ip_address_to_46 (&p->cfg.addr, &args.peer_addr);
      bm->bfd_session_del (&args);
    }
}
