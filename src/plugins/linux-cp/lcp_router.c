/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2019 Cisco and/or its affiliates.
 */

#include <sys/socket.h>
#include <linux/if.h>
#include <linux/mpls.h>

#include <vlib/unix/plugin.h>
#include <linux-cp/lcp_nl.h>
#include <linux-cp/lcp_interface.h>

#include <netlink/msg.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>
#include <netlink/route/link.h>
#include <netlink/route/route.h>
#include <netlink/route/neighbour.h>
#include <netlink/route/nexthop.h>
#include <netlink/route/addr.h>
#include <netlink/route/link/vlan.h>

#include <vnet/fib/fib_entry_src.h>
#include <vnet/fib/fib_path_list.h>
#include <vnet/fib/fib_table.h>
#include <vnet/mfib/mfib_entry.h>
#include <vnet/mfib/mfib_table.h>
#include <vnet/ip/ip6_ll_table.h>
#include <vnet/ip-neighbor/ip_neighbor.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/interface_types.api_types.h>

typedef struct lcp_router_table_t_
{
  uint32_t nlt_id;
  fib_protocol_t nlt_proto;
  u32 nlt_fib_index;
  u32 nlt_mfib_index;
  u32 nlt_refs;
} lcp_router_table_t;

static uword *lcp_router_table_db[FIB_PROTOCOL_MAX];
static lcp_router_table_t *lcp_router_table_pool;
static vlib_log_class_t lcp_router_logger;

const static fib_prefix_t pfx_all1s = {
  .fp_addr = {
    .ip4 = {
      .as_u32 = 0xffffffff,
    }
  },
  .fp_proto = FIB_PROTOCOL_IP4,
  .fp_len = 32,
};

static fib_source_t lcp_rt_fib_src;
static fib_source_t lcp_rt_fib_src_dynamic;

#define LCP_ROUTER_DBG(...) vlib_log_debug (lcp_router_logger, __VA_ARGS__);

#define LCP_ROUTER_INFO(...) vlib_log_notice (lcp_router_logger, __VA_ARGS__);

#define LCP_ROUTER_ERROR(...) vlib_log_err (lcp_router_logger, __VA_ARGS__);

static const mfib_prefix_t ip4_specials[] = {
  /* ALL prefixes are in network order */
  {
   /* (*,224.0.0.0)/24 - all local subnet */
   .fp_grp_addr = {
		   .ip4.data_u32 = 0x000000e0,
		   },
   .fp_len = 24,
   .fp_proto = FIB_PROTOCOL_IP4,
   },
};

static const mfib_prefix_t ip6_specials[] = {
  /* ALL prefixes are in network order */
  {
   /* (*,ff00::)/8 - all local subnet */
   .fp_grp_addr = {
		   .ip6.as_u64[0] = 0x00000000000000ff,
		   },
   .fp_len = 8,
   .fp_proto = FIB_PROTOCOL_IP6,
   },
};

/* VIF to PHY DB of managed interfaces */
static uword *lcp_routing_itf_db;

static u32
lcp_router_intf_h2p (u32 host)
{
  lcp_itf_pair_t *lip;
  index_t lipi;
  uword *p;

  /*
   * first check the linux side created interface (i.e. vlans, tunnels etc)
   */
  p = hash_get (lcp_routing_itf_db, host);

  if (p)
    return p[0];

  /*
   * then check the paired phys
   */
  lipi = lcp_itf_pair_find_by_vif (host);

  if (INDEX_INVALID == lipi)
    return (~0);

  lip = lcp_itf_pair_get (lipi);

  return lip->lip_phy_sw_if_index;
}

/*
 * Check timestamps on netlink message and interface pair to decide whether
 * the message should be applied. See the declaration of nl_msg_info_t for
 * an explanation on why this is necessary.
 * If timestamps are good (message ts is newer than intf pair ts), return 0.
 * Else, return -1.
 */
static int
lcp_router_lip_ts_check (nl_msg_info_t *msg_info, lcp_itf_pair_t *lip)
{
  if (!msg_info)
    return 0;

  if (msg_info->ts > lip->lip_create_ts)
    return 0;

  LCP_ROUTER_INFO ("Early message received for %U",
		   format_vnet_sw_if_index_name, vnet_get_main (),
		   lip->lip_phy_sw_if_index);
  return -1;
}

static void
lcp_router_link_del (struct rtnl_link *rl, void *ctx)
{
  index_t lipi;

  if (!lcp_auto_subint ())
    return;

  lipi = lcp_itf_pair_find_by_vif (rtnl_link_get_ifindex (rl));

  if (INDEX_INVALID != lipi)
    {
      lcp_itf_pair_t *lip;

      lip = lcp_itf_pair_get (lipi);

      if (lcp_router_lip_ts_check ((nl_msg_info_t *) ctx, lip))
	return;

      u32 phy_sw_if_index = lip->lip_phy_sw_if_index;
      u32 host_sw_if_index = lip->lip_host_sw_if_index;

      LCP_ROUTER_INFO ("delete link: %s - %U", rtnl_link_get_type (rl),
		       format_vnet_sw_if_index_name, vnet_get_main (), phy_sw_if_index);
      lcp_itf_pair_delete (phy_sw_if_index);

      if (rtnl_link_is_vlan (rl))
	{
	  LCP_ROUTER_INFO ("delete vlan: %s -> %U", rtnl_link_get_name (rl),
			   format_vnet_sw_if_index_name, vnet_get_main (), phy_sw_if_index);
	  vnet_delete_sub_interface (phy_sw_if_index);
	  vnet_delete_sub_interface (host_sw_if_index);
	}
    }
  else
    LCP_ROUTER_INFO ("ignore link del: %s - %s", rtnl_link_get_type (rl),
		     rtnl_link_get_name (rl));
}

static void
lcp_router_ip4_mroutes_add_del (u32 sw_if_index, u8 is_add)
{
  const fib_route_path_t path = {
    .frp_proto = DPO_PROTO_IP4,
    .frp_addr = zero_addr,
    .frp_sw_if_index = sw_if_index,
    .frp_fib_index = ~0,
    .frp_weight = 1,
    .frp_mitf_flags = MFIB_ITF_FLAG_ACCEPT,
  };
  u32 mfib_index;
  int ii;

  mfib_index =
    mfib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw_if_index);

  for (ii = 0; ii < ARRAY_LEN (ip4_specials); ii++)
    {
      if (is_add)
	{
	  mfib_table_entry_path_update (mfib_index, &ip4_specials[ii], MFIB_SOURCE_SPECIAL,
					MFIB_ENTRY_FLAG_NONE, &path);
	}
      else
	{
	  mfib_table_entry_path_remove (mfib_index, &ip4_specials[ii], MFIB_SOURCE_SPECIAL, &path);
	}
    }
}

static void
lcp_router_ip6_mroutes_add_del (u32 sw_if_index, u8 is_add)
{
  const fib_route_path_t path = {
    .frp_proto = DPO_PROTO_IP6,
    .frp_addr = zero_addr,
    .frp_sw_if_index = sw_if_index,
    .frp_fib_index = ~0,
    .frp_weight = 1,
    .frp_mitf_flags = MFIB_ITF_FLAG_ACCEPT,
  };
  u32 mfib_index;
  int ii;

  mfib_index =
    mfib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP6, sw_if_index);

  for (ii = 0; ii < ARRAY_LEN (ip6_specials); ii++)
    {
      if (is_add)
	{
	  mfib_table_entry_path_update (mfib_index, &ip6_specials[ii], MFIB_SOURCE_SPECIAL,
					MFIB_ENTRY_FLAG_NONE, &path);
	}
      else
	{
	  mfib_table_entry_path_remove (mfib_index, &ip6_specials[ii], MFIB_SOURCE_SPECIAL, &path);
	}
    }
}

static void
lcp_router_link_mtu (struct rtnl_link *rl, u32 sw_if_index)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 mtu;
  vnet_sw_interface_t *sw;
  vnet_hw_interface_t *hw;

  mtu = rtnl_link_get_mtu (rl);
  if (!mtu)
    return;

  sw = vnet_get_sw_interface (vnm, sw_if_index);
  hw = vnet_get_sup_hw_interface (vnm, sw_if_index);

  /* If HW interface, try to change hw link */
  if ((sw->sw_if_index == sw->sup_sw_if_index) &&
      (hw->hw_class_index == ethernet_hw_interface_class.index))
    vnet_hw_interface_set_mtu (vnm, hw->hw_if_index, mtu);
  else
    vnet_sw_interface_set_mtu (vnm, sw->sw_if_index, mtu);
}

static walk_rc_t
lcp_router_link_addr_adj_upd_cb (vnet_main_t *vnm, u32 sw_if_index, void *arg)
{
  lcp_itf_pair_t *lip;

  lip = lcp_itf_pair_get (lcp_itf_pair_find_by_phy (sw_if_index));
  if (!lip)
    {
      return WALK_CONTINUE;
    }

  vnet_update_adjacency_for_sw_interface (vnm, lip->lip_phy_sw_if_index,
					  lip->lip_phy_adjs.adj_index[AF_IP4]);
  vnet_update_adjacency_for_sw_interface (vnm, lip->lip_phy_sw_if_index,
					  lip->lip_phy_adjs.adj_index[AF_IP6]);

  return WALK_CONTINUE;
}

static void
lcp_router_link_addr (struct rtnl_link *rl, lcp_itf_pair_t *lip)
{
  vnet_main_t *vnm = vnet_get_main ();
  struct nl_addr *mac_addr;
  vnet_sw_interface_t *sw;
  vnet_hw_interface_t *hw;
  void *mac_addr_bytes;

  mac_addr = rtnl_link_get_addr (rl);
  if (!mac_addr || (nl_addr_get_family (mac_addr) != AF_LLC))
    return;

  sw = vnet_get_sw_interface (vnm, lip->lip_phy_sw_if_index);

  /* can only change address on hw interface */
  if (sw->sw_if_index != sw->sup_sw_if_index)
    return;

  hw = vnet_get_sup_hw_interface (vnm, lip->lip_phy_sw_if_index);
  if (!vec_len (hw->hw_address))
    return;

  mac_addr_bytes = nl_addr_get_binary_addr (mac_addr);
  if (clib_memcmp (mac_addr_bytes, hw->hw_address, nl_addr_get_len (mac_addr)))
    vnet_hw_interface_change_mac_address (vnm, hw->hw_if_index,
					  mac_addr_bytes);

  /* mcast adjacencies need to be updated */
  vnet_hw_interface_walk_sw (vnm, hw->hw_if_index,
			     lcp_router_link_addr_adj_upd_cb, NULL);
}

static void lcp_router_table_flush (lcp_router_table_t *nlt,
				    u32 *sw_if_index_to_bool,
				    fib_source_t source);

static void
lcp_router_link_add (struct rtnl_link *rl, void *ctx)
{
  index_t lipi;
  int up;
  vnet_main_t *vnm = vnet_get_main ();

  lipi = lcp_itf_pair_find_by_vif (rtnl_link_get_ifindex (rl));
  up = IFF_UP & rtnl_link_get_flags (rl);

  if (INDEX_INVALID != lipi)
    {
      lcp_itf_pair_t *lip;
      u32 sw_if_flags;
      u32 sw_if_up;

      lip = lcp_itf_pair_get (lipi);
      if (!vnet_get_sw_interface (vnm, lip->lip_phy_sw_if_index))
	return;

      if (lcp_router_lip_ts_check ((nl_msg_info_t *) ctx, lip))
	return;

      sw_if_flags =
	vnet_sw_interface_get_flags (vnm, lip->lip_phy_sw_if_index);
      sw_if_up = (sw_if_flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP);

      if (!sw_if_up && up)
	{
	  vnet_sw_interface_admin_up (vnet_get_main (),
				      lip->lip_phy_sw_if_index);
	}
      else if (!up && (sw_if_up || (lip->lip_flags & LIP_FLAG_FLUSH_PATHS)))
	{
	  /* With lcp-sync, an admin-down in VPP takes the host link down first
	   * and asks for this flush, so VPP is already down here.
	   */
	  lip->lip_flags &= ~LIP_FLAG_FLUSH_PATHS;
	  if (sw_if_up)
	    vnet_sw_interface_admin_down (vnet_get_main (), lip->lip_phy_sw_if_index);

	  /* When an interface is brought down administratively, the kernel
	   * removes routes which resolve through that interface. For IPv4
	   * routes, the kernel will not send any explicit RTM_DELROUTE
	   * messages about removing them. In order to synchronize with the
	   * kernel, affected IPv4 routes need to be manually removed from the
	   * FIB. The behavior is different for IPv6 routes. Explicit
	   * RTM_DELROUTE messages are sent about IPv6 routes being removed.
	   */
	  u32 fib_index;
	  lcp_router_table_t *nlt;

	  fib_index = fib_table_get_index_for_sw_if_index (
	    FIB_PROTOCOL_IP4, lip->lip_phy_sw_if_index);

	  pool_foreach (nlt, lcp_router_table_pool)
	    {
	      if (fib_index == nlt->nlt_fib_index &&
		  FIB_PROTOCOL_IP4 == nlt->nlt_proto)
		{
		  u32 *sw_if_index_to_bool = NULL;

		  vec_validate_init_empty (sw_if_index_to_bool,
					   lip->lip_phy_sw_if_index, false);
		  sw_if_index_to_bool[lip->lip_phy_sw_if_index] = true;

		  lcp_router_table_flush (nlt, sw_if_index_to_bool,
					  lcp_rt_fib_src);
		  lcp_router_table_flush (nlt, sw_if_index_to_bool,
					  lcp_rt_fib_src_dynamic);

		  vec_free (sw_if_index_to_bool);
		  break;
		}
	    }
	}

      LCP_ROUTER_DBG ("link: %s (%d) -> %U/%U %s", rtnl_link_get_name (rl),
		      rtnl_link_get_ifindex (rl), format_vnet_sw_if_index_name,
		      vnm, lip->lip_phy_sw_if_index,
		      format_vnet_sw_if_index_name, vnm,
		      lip->lip_host_sw_if_index, (up ? "up" : "down"));

      lcp_router_link_mtu (rl, lip->lip_phy_sw_if_index);
      lcp_router_link_addr (rl, lip);
    }
  else if (lcp_auto_subint () && rtnl_link_is_vlan (rl))
    {
      /* Find the pair based on the parent VIF */
      lipi = lcp_itf_pair_find_by_vif (rtnl_link_get_link (rl));

      if (INDEX_INVALID != lipi)
	{
	  u32 sub_phy_sw_if_index, sub_host_sw_if_index;
	  const lcp_itf_pair_t *lip;
	  u32 flags, sub_id;
	  u16 outer_vlan = 0, inner_vlan = 0;
	  u32 phy_parent_sw_if_index, host_parent_sw_if_index;
	  u8 *ns = 0;

	  lip = lcp_itf_pair_get (lipi);
	  ns = lip->lip_namespace;

	  vnet_sw_interface_t *sw = vnet_get_sw_interface (vnm, lip->lip_phy_sw_if_index);
	  if (sw->type == VNET_SW_INTERFACE_TYPE_SUB)
	    {
	      /* The parent pair's phy is itself a vlan sub-interface, so this
	       * is a QinQ (vlan-on-vlan) link. Derive both tags: the outer
	       * tag from the parent sub-interface, the inner tag from the
	       * new link.
	       */
	      outer_vlan = sw->sub.eth.outer_vlan_id;
	      inner_vlan = (u16) rtnl_link_vlan_get_id (rl);

	      flags = SUB_IF_API_FLAG_TWO_TAGS | SUB_IF_API_FLAG_EXACT_MATCH;
	      if (sw->sub.eth.flags.dot1ad)
		flags |= SUB_IF_API_FLAG_DOT1AD;

	      /* Composite id keeps the QinQ sub-interface distinct from
	       * single-tag sub-interfaces sharing the same HW parent.
	       */
	      sub_id = ((u32) outer_vlan * 10000) + inner_vlan;

	      phy_parent_sw_if_index = sw->sup_sw_if_index;
	      host_parent_sw_if_index =
		vnet_get_sw_interface (vnm, lip->lip_host_sw_if_index)->sup_sw_if_index;

	      LCP_ROUTER_INFO (
		"create qinq: %s -> outer %u inner %u on %U", rtnl_link_get_name (rl), outer_vlan,
		inner_vlan, format_vnet_sw_if_index_name, vnet_get_main (), phy_parent_sw_if_index);
	    }
	  else
	    {
	      outer_vlan = (u16) rtnl_link_vlan_get_id (rl);
	      inner_vlan = 0;

	      flags = SUB_IF_API_FLAG_ONE_TAG | SUB_IF_API_FLAG_EXACT_MATCH;
	      sub_id = outer_vlan;

	      phy_parent_sw_if_index = lip->lip_phy_sw_if_index;
	      host_parent_sw_if_index = lip->lip_host_sw_if_index;
	    }

	  /* create the vlan interface on the parent phy */
	  if (vnet_create_sub_interface (phy_parent_sw_if_index, sub_id, flags, inner_vlan,
					 outer_vlan, &sub_phy_sw_if_index))
	    {
	      LCP_ROUTER_INFO ("failed create phy vlan: %s on %U", rtnl_link_get_name (rl),
			       format_vnet_sw_if_index_name, vnet_get_main (),
			       phy_parent_sw_if_index);
	      return;
	    }

	  /* pool could grow during the previous operation */
	  lip = lcp_itf_pair_get (lipi);

	  /* create the vlan interface on the parent host */
	  if (vnet_create_sub_interface (host_parent_sw_if_index, sub_id, flags, inner_vlan,
					 outer_vlan, &sub_host_sw_if_index))
	    {
	      LCP_ROUTER_INFO ("failed create vlan: %s on %U", rtnl_link_get_name (rl),
			       format_vnet_sw_if_index_name, vnet_get_main (),
			       host_parent_sw_if_index);
	      return;
	    }

	  char *if_name;
	  u8 *if_namev = 0;

	  LCP_ROUTER_INFO (
	    "create vlan: %s -> (%U, %U) : (%U, %U)", rtnl_link_get_name (rl),
	    format_vnet_sw_if_index_name, vnet_get_main (),
	    lip->lip_phy_sw_if_index, format_vnet_sw_if_index_name,
	    vnet_get_main (), sub_phy_sw_if_index,
	    format_vnet_sw_if_index_name, vnet_get_main (),
	    lip->lip_host_sw_if_index, format_vnet_sw_if_index_name,
	    vnet_get_main (), sub_host_sw_if_index);

	  if ((if_name = rtnl_link_get_name (rl)) != NULL)
	    vec_validate_init_c_string (if_namev, if_name,
					strnlen (if_name, IFNAMSIZ));
	  lcp_itf_pair_add (sub_host_sw_if_index, sub_phy_sw_if_index,
			    if_namev, rtnl_link_get_ifindex (rl),
			    lip->lip_host_type, ns);
	  if (up)
	    vnet_sw_interface_admin_up (vnet_get_main (), sub_phy_sw_if_index);
	  vnet_sw_interface_admin_up (vnet_get_main (), sub_host_sw_if_index);

	  vec_free (if_namev);
	}
      else
	{
	  LCP_ROUTER_INFO ("ignore parent-link add: %s - %s",
			   rtnl_link_get_type (rl), rtnl_link_get_name (rl));
	}
    }
  else
    LCP_ROUTER_INFO ("ignore link add: %s - %s", rtnl_link_get_type (rl),
		     rtnl_link_get_name (rl));
}

static void
lcp_router_link_sync_begin (void)
{
  LCP_ROUTER_INFO ("Begin synchronization of interface configurations");
}

static void
lcp_router_link_sync_end (void)
{
  LCP_ROUTER_INFO ("End synchronization of interface configurations");
}

static clib_error_t *
lcp_router_link_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  vnet_hw_interface_t *hi;
  index_t lipi;

  hi = vnet_get_hw_interface_or_null (vnm, hw_if_index);
  if (!hi)
    return 0;

  lipi = lcp_itf_pair_find_by_phy (hi->sw_if_index);
  if (lipi == INDEX_INVALID)
    return 0;

  /* When the link goes down on an interface, the kernel processes routes which
   * resolve through that interface depending on how they were created:
   *   - Legacy Route API: the kernel retains the routes and marks them as
   *     "linkdown";
   *   - Nexthop API: the kernel removes the next-hop objects and the routes
   *     which reference them.
   *
   * For IPv4 routes created with Nexthop API, the kernel will not send any
   * explicit RTM_DELROUTE messages about removing them. In order to
   * synchronize with the kernel, affected routes need to be manually removed
   * from the FIB.
   *
   * The behavior is different for IPv6 routes created with Nexthop API. The
   * kernel will send explicit RTM_DELROUTE messages about IPv6 routes being
   * removed.
   */
  if (!(flags & VNET_HW_INTERFACE_FLAG_LINK_UP) &&
      (lcp_get_del_static_on_link_down () ||
       lcp_get_del_dynamic_on_link_down ()))
    {
      u32 fib_index;
      u32 **fib_index_to_sw_if_index_to_bool = NULL;
      u32 id, sw_if_index;
      lcp_router_table_t *nlt;

      fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4,
						       hi->sw_if_index);

      vec_validate_init_empty (fib_index_to_sw_if_index_to_bool, fib_index,
			       NULL);
      vec_validate_init_empty (fib_index_to_sw_if_index_to_bool[fib_index],
			       hi->sw_if_index, false);
      fib_index_to_sw_if_index_to_bool[fib_index][hi->sw_if_index] = true;

      /* clang-format off */
      hash_foreach (id, sw_if_index, hi->sub_interface_sw_if_index_by_id,
      ({
	fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4,
							 sw_if_index);
	vec_validate_init_empty (fib_index_to_sw_if_index_to_bool, fib_index,
				 NULL);
	vec_validate_init_empty (fib_index_to_sw_if_index_to_bool[fib_index],
				 sw_if_index, false);
	fib_index_to_sw_if_index_to_bool[fib_index][sw_if_index] = true;
      }));
      /* clang-format on */

      vec_foreach_index (fib_index, fib_index_to_sw_if_index_to_bool)
	{
	  u32 *sw_if_index_to_bool;

	  sw_if_index_to_bool = fib_index_to_sw_if_index_to_bool[fib_index];
	  if (NULL == sw_if_index_to_bool)
	    continue;

	  pool_foreach (nlt, lcp_router_table_pool)
	    {
	      if (fib_index == nlt->nlt_fib_index &&
		  FIB_PROTOCOL_IP4 == nlt->nlt_proto)
		{
		  if (lcp_get_del_static_on_link_down ())
		    lcp_router_table_flush (nlt, sw_if_index_to_bool,
					    lcp_rt_fib_src);
		  if (lcp_get_del_dynamic_on_link_down ())
		    lcp_router_table_flush (nlt, sw_if_index_to_bool,
					    lcp_rt_fib_src_dynamic);
		  break;
		}
	    }

	  vec_free (sw_if_index_to_bool);
	}

      vec_free (fib_index_to_sw_if_index_to_bool);
    }

  return 0;
}

VNET_HW_INTERFACE_LINK_UP_DOWN_FUNCTION (lcp_router_link_up_down);

static fib_protocol_t
lcp_router_proto_k2f (uint32_t k)
{
  switch (k)
    {
    case AF_INET6:
      return FIB_PROTOCOL_IP6;
    case AF_INET:
      return FIB_PROTOCOL_IP4;
    case AF_MPLS:
      return FIB_PROTOCOL_MPLS;
    default:
      ASSERT (0);
      return FIB_PROTOCOL_NONE;
    }
}

static void
lcp_router_mk_addr (const struct nl_addr *rna, ip_address_t *ia)
{
  fib_protocol_t fproto;

  ip_address_reset (ia);
  fproto = lcp_router_proto_k2f (nl_addr_get_family (rna));
  ASSERT (FIB_PROTOCOL_MPLS != fproto);

  ip_address_set (ia, nl_addr_get_binary_addr (rna),
		  FIB_PROTOCOL_IP4 == fproto ? AF_IP4 : AF_IP6);
}

/*
 * Convert a libnl address into an ip46_address_t and report its family.
 * Returns true on success. Returns false when the raw address length
 * exceeds the destination (an oversized attribute from a malformed
 * netlink message) — the caller must reject the record instead of
 * continuing with a reset ip46_address_t that would be interpreted as
 * 0.0.0.0 / ::.
 */
static bool
lcp_router_mk_addr46 (const struct nl_addr *rna, ip46_address_t *ia, fib_protocol_t *out_fproto)
{
  fib_protocol_t fproto;
  unsigned int alen;

  fproto = lcp_router_proto_k2f (nl_addr_get_family (rna));
  ASSERT (FIB_PROTOCOL_MPLS != fproto);

  ip46_address_reset (ia);
  alen = nl_addr_get_len (rna);
  if (FIB_PROTOCOL_IP4 == fproto)
    {
      if (PREDICT_FALSE (alen > sizeof (ia->ip4)))
	return false;
      memcpy (&ia->ip4, nl_addr_get_binary_addr (rna), alen);
    }
  else
    {
      if (PREDICT_FALSE (alen > sizeof (ia->ip6)))
	return false;
      memcpy (&ia->ip6, nl_addr_get_binary_addr (rna), alen);
    }

  *out_fproto = fproto;
  return true;
}

static u32
lcp_router_count_interface_addresses (u32 sw_if_index, u8 address_family)
{
  ip_lookup_main_t *lm = NULL;
  ip_interface_address_t *ia = NULL;
  u32 count = 0;

  if (address_family == AF_IP4)
    lm = &ip4_main.lookup_main;
  else if (address_family == AF_IP6)
    lm = &ip6_main.lookup_main;
  else
    return 0;

  foreach_ip_interface_address (lm, ia, sw_if_index, 1 /* honor unnumbered */,
				({
				  (void) ia;
				  count++;
				}));

  return count;
}

static void
lcp_router_link_addr_add_del (struct rtnl_addr *rla, int is_del)
{
  u32 sw_if_index;

  sw_if_index = lcp_router_intf_h2p (rtnl_addr_get_ifindex (rla));

  if (~0 != sw_if_index)
    {
      ip_address_t nh;

      lcp_router_mk_addr (rtnl_addr_get_local (rla), &nh);

      if (AF_IP4 == ip_addr_version (&nh))
	{
	  ip4_add_del_interface_address (
	    vlib_get_main (), sw_if_index, &ip_addr_v4 (&nh),
	    rtnl_addr_get_prefixlen (rla), is_del);
	  if (!is_del ||
	      !lcp_router_count_interface_addresses (sw_if_index, AF_IP4))
	    lcp_router_ip4_mroutes_add_del (sw_if_index, !is_del);
	}
      else if (AF_IP6 == ip_addr_version (&nh))
	{
	  if (ip6_address_is_link_local_unicast (&ip_addr_v6 (&nh)))
	    if (is_del)
	      ip6_link_disable (sw_if_index);
	    else
	      {
		ip6_link_enable (sw_if_index, NULL);
		ip6_link_set_local_address (sw_if_index, &ip_addr_v6 (&nh));
	      }
	  else
	    ip6_add_del_interface_address (
	      vlib_get_main (), sw_if_index, &ip_addr_v6 (&nh),
	      rtnl_addr_get_prefixlen (rla), is_del);
	  if (!is_del ||
	      !lcp_router_count_interface_addresses (sw_if_index, AF_IP6))
	    lcp_router_ip6_mroutes_add_del (sw_if_index, !is_del);
	}

      LCP_ROUTER_DBG ("link-addr: %U %U/%d", format_vnet_sw_if_index_name,
		      vnet_get_main (), sw_if_index, format_ip_address, &nh,
		      rtnl_addr_get_prefixlen (rla));
    }
}

static void
lcp_router_link_addr_del (struct rtnl_addr *la)
{
  lcp_router_link_addr_add_del (la, 1);
}

static void
lcp_router_link_addr_add (struct rtnl_addr *la)
{
  lcp_router_link_addr_add_del (la, 0);
}

static walk_rc_t
lcp_router_address_mark (index_t index, void *ctx)
{
  vnet_main_t *vnm = vnet_get_main ();

  lcp_itf_pair_t *lip = lcp_itf_pair_get (index);
  if (!lip)
    return WALK_CONTINUE;

  ip_interface_address_mark_one_interface (
    vnm, vnet_get_sw_interface (vnm, lip->lip_phy_sw_if_index), 0);

  return WALK_CONTINUE;
}

static void
lcp_router_link_addr_sync_begin (void)
{
  lcp_itf_pair_walk (lcp_router_address_mark, 0);

  LCP_ROUTER_INFO ("Begin synchronization of interface addresses");
}

static void
lcp_router_link_addr_sync_end (void)
{
  ip_interface_address_sweep ();

  LCP_ROUTER_INFO ("End synchronization of interface addresses");
}

static void
lcp_router_mk_mac_addr (const struct nl_addr *rna, mac_address_t *mac)
{
  mac_address_from_bytes (mac, nl_addr_get_binary_addr (rna));
}

static void
lcp_router_neigh_del (struct rtnl_neigh *rn)
{
  u32 sw_if_index;

  sw_if_index = lcp_router_intf_h2p (rtnl_neigh_get_ifindex (rn));

  if (~0 != sw_if_index)
    {
      ip_address_t nh;
      int rv;
      struct nl_addr *rna;

      if ((rna = rtnl_neigh_get_dst (rn)) == NULL)
	return;
      lcp_router_mk_addr (rna, &nh);

      if (ip46_address_is_multicast (&ip_addr_46 (&nh)))
	{
	  LCP_ROUTER_DBG ("ignore neighbor del: %U %U", format_ip_address, &nh,
			  format_vnet_sw_if_index_name, vnet_get_main (),
			  sw_if_index);
	  return;
	}

      rv = ip_neighbor_del (&nh, sw_if_index);

      /* ip_neighbor_del() only ever fails with
       * VNET_API_ERROR_NO_SUCH_ENTRY, so a plain if (rv) covers every
       * error case - log at debug level to tolerate neighbors that are
       * already gone. */
      if (rv)
	{
	  LCP_ROUTER_DBG ("ignore neighbor del missing: %U %U", format_ip_address, &nh,
			  format_vnet_sw_if_index_name, vnet_get_main (), sw_if_index);
	}
      else
	{
	  LCP_ROUTER_DBG ("neighbor del: %U %U", format_ip_address, &nh,
			  format_vnet_sw_if_index_name, vnet_get_main (),
			  sw_if_index);
	}
    }
  else
    LCP_ROUTER_INFO ("ignore neighbour del on: %d",
		     rtnl_neigh_get_ifindex (rn));
}

#ifndef NUD_VALID
#define NUD_VALID                                                             \
  (NUD_PERMANENT | NUD_NOARP | NUD_REACHABLE | NUD_PROBE | NUD_STALE |        \
   NUD_DELAY)
#endif

static void
lcp_router_neigh_add (struct rtnl_neigh *rn)
{
  u32 sw_if_index;

  sw_if_index = lcp_router_intf_h2p (rtnl_neigh_get_ifindex (rn));

  if (~0 != sw_if_index)
    {
      struct nl_addr *ll;
      ip_address_t nh;
      int state;
      struct nl_addr *rna;

      if ((rna = rtnl_neigh_get_dst (rn)) == NULL)
	return;
      lcp_router_mk_addr (rna, &nh);

      if (ip46_address_is_multicast (&ip_addr_46 (&nh)))
	{
	  LCP_ROUTER_DBG ("ignore neighbor add: %U %U", format_ip_address, &nh,
			  format_vnet_sw_if_index_name, vnet_get_main (),
			  sw_if_index);
	  return;
	}

      ll = rtnl_neigh_get_lladdr (rn);
      state = rtnl_neigh_get_state (rn);

      if (ll && (state & NUD_VALID))
	{
	  mac_address_t mac;
	  ip_neighbor_flags_t flags;
	  int rv;

	  lcp_router_mk_mac_addr (ll, &mac);

	  if (state & (NUD_NOARP | NUD_PERMANENT))
	    flags = IP_NEIGHBOR_FLAG_STATIC;
	  else
	    flags = IP_NEIGHBOR_FLAG_DYNAMIC;

	  rv = ip_neighbor_add (&nh, &mac, sw_if_index, flags, NULL);

	  if (rv)
	    {
	      LCP_ROUTER_ERROR (
		"Failed to create neighbor: %U %U", format_ip_address, &nh,
		format_vnet_sw_if_index_name, vnet_get_main (), sw_if_index);
	    }
	  else
	    {
	      LCP_ROUTER_DBG ("neighbor add: %U %U", format_ip_address, &nh,
			      format_vnet_sw_if_index_name, vnet_get_main (),
			      sw_if_index);
	    }
	}
      else
	/* It's a delete */
	lcp_router_neigh_del (rn);
    }
  else
    LCP_ROUTER_INFO ("ignore neighbour add on: %d",
		     rtnl_neigh_get_ifindex (rn));
}

static walk_rc_t
lcp_router_neighbor_mark (index_t index, void *ctx)
{
  lcp_itf_pair_t *lip = lcp_itf_pair_get (index);
  if (!lip)
    return WALK_CONTINUE;

  ip_neighbor_walk (AF_IP4, lip->lip_phy_sw_if_index, ip_neighbor_mark_one, 0);
  ip_neighbor_walk (AF_IP6, lip->lip_phy_sw_if_index, ip_neighbor_mark_one, 0);

  return WALK_CONTINUE;
}

static void
lcp_router_neigh_sync_begin (void)
{
  lcp_itf_pair_walk (lcp_router_neighbor_mark, 0);

  LCP_ROUTER_INFO ("Begin synchronization of neighbors");
}

static void
lcp_router_neigh_sync_end (void)
{
  ip_neighbor_sweep (AF_IP4);
  ip_neighbor_sweep (AF_IP6);

  LCP_ROUTER_INFO ("End synchronization of neighbors");
}

static lcp_router_table_t *
lcp_router_table_find (uint32_t id, fib_protocol_t fproto)
{
  uword *p;

  p = hash_get (lcp_router_table_db[fproto], id);

  if (p)
    return pool_elt_at_index (lcp_router_table_pool, p[0]);

  return (NULL);
}

static uint32_t
lcp_router_table_k2f (uint32_t k)
{
  // the kernel's table ID 255 is the default table
  if (k == 255 || k == 254)
    return 0;
  return k;
}

static void
lcp_router_table_add_del_special_routes (lcp_router_table_t *nlt, u8 is_add)
{
  if (FIB_PROTOCOL_IP4 == nlt->nlt_proto)
    {
      /* Set the all 1s address in this table to punt */
      if (is_add)
	fib_table_entry_special_add (nlt->nlt_fib_index, &pfx_all1s, FIB_SOURCE_SPECIAL,
				     FIB_ENTRY_FLAG_LOCAL);
      else
	fib_table_entry_special_remove (nlt->nlt_fib_index, &pfx_all1s, FIB_SOURCE_SPECIAL);

      const fib_route_path_t path = {
	.frp_proto = DPO_PROTO_IP4,
	.frp_addr = zero_addr,
	.frp_sw_if_index = ~0,
	.frp_fib_index = ~0,
	.frp_weight = 1,
	.frp_mitf_flags = MFIB_ITF_FLAG_FORWARD,
	.frp_flags = FIB_ROUTE_PATH_LOCAL,
      };
      int ii;

      for (ii = 0; ii < ARRAY_LEN (ip4_specials); ii++)
	{
	  if (is_add)
	    mfib_table_entry_path_update (nlt->nlt_mfib_index, &ip4_specials[ii],
					  MFIB_SOURCE_SPECIAL, MFIB_ENTRY_FLAG_NONE, &path);
	  else
	    mfib_table_entry_path_remove (nlt->nlt_mfib_index, &ip4_specials[ii],
					  MFIB_SOURCE_SPECIAL, &path);
	}
    }
  else if (FIB_PROTOCOL_IP6 == nlt->nlt_proto)
    {
      const fib_route_path_t path = {
	.frp_proto = DPO_PROTO_IP6,
	.frp_addr = zero_addr,
	.frp_sw_if_index = ~0,
	.frp_fib_index = ~0,
	.frp_weight = 1,
	.frp_mitf_flags = MFIB_ITF_FLAG_FORWARD,
	.frp_flags = FIB_ROUTE_PATH_LOCAL,
      };
      int ii;

      for (ii = 0; ii < ARRAY_LEN (ip6_specials); ii++)
	{
	  if (is_add)
	    mfib_table_entry_path_update (nlt->nlt_mfib_index, &ip6_specials[ii],
					  MFIB_SOURCE_SPECIAL, MFIB_ENTRY_FLAG_NONE, &path);
	  else
	    mfib_table_entry_path_remove (nlt->nlt_mfib_index, &ip6_specials[ii],
					  MFIB_SOURCE_SPECIAL, &path);
	}
    }
}

static u32
lcp_router_table_owned_routes (lcp_router_table_t *nlt)
{
  u32 n_routes;

  n_routes = fib_table_get_num_entries (nlt->nlt_fib_index, nlt->nlt_proto, lcp_rt_fib_src) +
	     fib_table_get_num_entries (nlt->nlt_fib_index, nlt->nlt_proto, lcp_rt_fib_src_dynamic);

  return n_routes;
}

static u32
lcp_router_table_owned_mroutes (lcp_router_table_t *nlt)
{
  u32 n_routes;

  if (nlt->nlt_proto == FIB_PROTOCOL_MPLS)
    return 0;

  n_routes =
    mfib_table_get_num_entries (nlt->nlt_mfib_index, nlt->nlt_proto, MFIB_SOURCE_PLUGIN_LOW);

  return n_routes;
}

static void
lcp_router_table_free_if_unused (lcp_router_table_t *nlt)
{
  if (nlt->nlt_refs > 0)
    return;

  if (lcp_router_table_owned_routes (nlt) > 0 || lcp_router_table_owned_mroutes (nlt) > 0)
    return;

  LCP_ROUTER_DBG ("table %u removed", nlt->nlt_id);

  lcp_router_table_add_del_special_routes (nlt, 0);

  fib_table_unlock (nlt->nlt_fib_index, nlt->nlt_proto, lcp_rt_fib_src);
  /* MPLS has no mfib: find_or_create_and_lock returned ~0 */
  if (FIB_PROTOCOL_MPLS != nlt->nlt_proto)
    mfib_table_unlock (nlt->nlt_mfib_index, nlt->nlt_proto, MFIB_SOURCE_PLUGIN_LOW);

  hash_unset (lcp_router_table_db[nlt->nlt_proto], nlt->nlt_id);
  pool_put (lcp_router_table_pool, nlt);
}

static lcp_router_table_t *
lcp_router_table_find_or_create (uint32_t id, fib_protocol_t fproto)
{
  lcp_router_table_t *nlt;

  id = lcp_router_table_k2f (id);
  nlt = lcp_router_table_find (id, fproto);

  if (NULL == nlt)
    {
      pool_get_zero (lcp_router_table_pool, nlt);

      nlt->nlt_id = id;
      nlt->nlt_proto = fproto;

      nlt->nlt_fib_index = fib_table_find_or_create_and_lock (
	nlt->nlt_proto, nlt->nlt_id, lcp_rt_fib_src);
      nlt->nlt_mfib_index = mfib_table_find_or_create_and_lock (
	nlt->nlt_proto, nlt->nlt_id, MFIB_SOURCE_PLUGIN_LOW);

      hash_set (lcp_router_table_db[fproto], nlt->nlt_id,
		nlt - lcp_router_table_pool);

      lcp_router_table_add_del_special_routes (nlt, 1);
    }

  return (nlt);
}

static lcp_router_table_t *
lcp_router_table_add_or_lock (uint32_t id, fib_protocol_t fproto)
{
  lcp_router_table_t *nlt;

  nlt = lcp_router_table_find_or_create (id, fproto);

  nlt->nlt_refs++;

  return (nlt);
}

static void
lcp_router_table_unlock (lcp_router_table_t *nlt)
{
  ASSERT (nlt->nlt_refs > 0);
  nlt->nlt_refs--;

  lcp_router_table_free_if_unused (nlt);
}

/*
 * Build the fib_prefix_t for the destination of a netlink route. Returns
 * true on success. Returns false when the netlink destination address is
 * longer than the destination family can hold — the caller must drop the
 * record instead of defaulting fp_len to 0, which would otherwise hijack
 * 0.0.0.0/0 or ::/0 with no next hop.
 */
static bool
lcp_router_route_mk_prefix (struct rtnl_route *r, fib_prefix_t *p)
{
  const struct nl_addr *addr = rtnl_route_get_dst (r);
  u32 *baddr = nl_addr_get_binary_addr (addr);
  u32 blen = nl_addr_get_len (addr);
  ip46_address_t *paddr = &p->fp_addr;
  u32 entry;

  ip46_address_reset (paddr);
  p->fp_proto = lcp_router_proto_k2f (nl_addr_get_family (addr));

  switch (p->fp_proto)
    {
    case FIB_PROTOCOL_MPLS:
      entry = ntohl (*baddr);
      p->fp_label = (entry & MPLS_LS_LABEL_MASK) >> MPLS_LS_LABEL_SHIFT;
      p->fp_len = 21;
      p->fp_eos = MPLS_NON_EOS;
      return true;
    case FIB_PROTOCOL_IP4:
      if (PREDICT_FALSE (blen > sizeof (paddr->ip4)))
	return false;
      memcpy (&paddr->ip4, baddr, blen);
      break;
    case FIB_PROTOCOL_IP6:
      if (PREDICT_FALSE (blen > sizeof (paddr->ip6)))
	return false;
      memcpy (&paddr->ip6, baddr, blen);
      break;
    }

  p->fp_len = nl_addr_get_prefixlen (addr);
  return true;
}

/*
 * Build the mfib_prefix_t for a multicast netlink route. Returns true on
 * success. Returns false when either group or source address is oversized.
 */
static bool
lcp_router_route_mk_mprefix (struct rtnl_route *r, mfib_prefix_t *p)
{
  const struct nl_addr *addr;
  fib_protocol_t fproto;

  addr = rtnl_route_get_dst (r);

  p->fp_len = nl_addr_get_prefixlen (addr);
  if (!lcp_router_mk_addr46 (addr, &p->fp_grp_addr, &fproto))
    return false;
  p->fp_proto = fproto;

  addr = rtnl_route_get_src (r);
  if (addr)
    {
      if (!lcp_router_mk_addr46 (addr, &p->fp_src_addr, &fproto))
	return false;
      p->fp_proto = fproto;
    }
  return true;
}

static int
lcp_router_mpls_nladdr_to_path (fib_route_path_t *path, struct nl_addr *addr)
{
  if (!addr)
    return 0;

  struct mpls_label *stack = nl_addr_get_binary_addr (addr);
  u32 entry, label;
  u8 exp, ttl;
  int label_count = 0;

  while (1)
    {
      entry = ntohl (stack[label_count++].entry);
      label = (entry & MPLS_LS_LABEL_MASK) >> MPLS_LS_LABEL_SHIFT;
      exp = (entry & MPLS_LS_TC_MASK) >> MPLS_LS_TC_SHIFT;
      ttl = (entry & MPLS_LS_TTL_MASK) >> MPLS_LS_TTL_SHIFT;

      fib_mpls_label_t fml = {
	.fml_value = label,
	.fml_exp = exp,
	.fml_ttl = ttl,
      };
      vec_add1 (path->frp_label_stack, fml);

      if (entry & MPLS_LS_S_MASK)
	break;
    }
  return label_count;
}

typedef struct lcp_router_route_path_parse_t_
{
  fib_route_path_t *paths;
  fib_protocol_t route_proto;
  bool is_mcast;
  bool invalid;
  fib_route_path_flags_t type_flags;
  u8 preference;
} lcp_router_route_path_parse_t;

static void
lcp_router_route_path_parse (struct rtnl_nexthop *rnh, void *arg)
{
  lcp_router_route_path_parse_t *ctx = arg;
  fib_route_path_t *path;
  u32 sw_if_index;
  int label_count = 0;

  if (ctx->invalid)
    return;

  sw_if_index = lcp_router_intf_h2p (rtnl_route_nh_get_ifindex (rnh));

  if (~0 != sw_if_index)
    {
      fib_protocol_t fproto;
      struct nl_addr *addr;

      vec_add2 (ctx->paths, path, 1);

      path->frp_flags = FIB_ROUTE_PATH_FLAG_NONE | ctx->type_flags;
      path->frp_sw_if_index = sw_if_index;
      path->frp_preference = ctx->preference;

      /*
       * FIB Path Weight of 0 is meaningless and replaced with 1 further along.
       * See fib_path_create. fib_path_cmp_w_route_path would fail to match
       * such a fib_route_path_t with any fib_path_t, because a fib_path_t's
       * fp_weight can never be 0.
       */
      path->frp_weight = clib_max (1, rtnl_route_nh_get_weight (rnh));

      addr = rtnl_route_nh_get_gateway (rnh);
      if (!addr)
	addr = rtnl_route_nh_get_via (rnh);

      if (addr)
	{
	  if (!lcp_router_mk_addr46 (addr, &path->frp_addr, &fproto))
	    {
	      LCP_ROUTER_ERROR ("invalid nexthop address: oversized netlink attribute");
	      ctx->invalid = true;
	      vec_dec_len (ctx->paths, 1);
	      return;
	    }
	}
      else
	fproto = ctx->route_proto;

      path->frp_proto = fib_proto_to_dpo (fproto);

      if (ctx->route_proto == FIB_PROTOCOL_MPLS)
	{
	  addr = rtnl_route_nh_get_newdst (rnh);
	  label_count = lcp_router_mpls_nladdr_to_path (path, addr);
	  if (label_count)
	    {
	      LCP_ROUTER_DBG (" is label swap to %u",
			      path->frp_label_stack[0].fml_value);
	    }
	  else
	    {
	      fib_mpls_label_t fml = {
		.fml_value = MPLS_LABEL_POP,
	      };
	      vec_add1 (path->frp_label_stack, fml);
	      LCP_ROUTER_DBG (" is label pop");
	    }
	}

#ifdef NL_CAPABILITY_VERSION_3_6_0
      addr = rtnl_route_nh_get_encap_mpls_dst (rnh);
      label_count = lcp_router_mpls_nladdr_to_path (path, addr);
      if (label_count)
	LCP_ROUTER_DBG (" has encap mpls, %d labels", label_count);
#endif

      if (ctx->is_mcast)
	path->frp_mitf_flags = MFIB_ITF_FLAG_FORWARD;

      LCP_ROUTER_DBG (" path:[%U]", format_fib_route_path, path);
    }
}

/* Rejected paths have not transferred label ownership to the FIB. */
static void
lcp_router_route_paths_discard (fib_route_path_t *paths)
{
  fib_route_path_t *path;

  vec_foreach (path, paths)
    vec_free (path->frp_label_stack);
  vec_free (paths);
}

/*
 * blackhole, unreachable, prohibit will not have a next hop in an
 * RTM_NEWROUTE. Add a path for them.
 */
static void
lcp_router_route_path_add_special (struct rtnl_route *rr,
				   lcp_router_route_path_parse_t *ctx)
{
  fib_route_path_t *path;

  if (rtnl_route_get_type (rr) < RTN_BLACKHOLE)
    return;

  /* if it already has a path, it does not need us to add one */
  if (vec_len (ctx->paths) > 0)
    return;

  vec_add2 (ctx->paths, path, 1);

  path->frp_flags = FIB_ROUTE_PATH_FLAG_NONE | ctx->type_flags;
  path->frp_sw_if_index = ~0;
  path->frp_proto = fib_proto_to_dpo (ctx->route_proto);
  path->frp_preference = ctx->preference;

  LCP_ROUTER_DBG (" path:[%U]", format_fib_route_path, path);
}

/*
 * Map of supported route types. Some types are omitted:
 * RTN_LOCAL - interface address addition creates these automatically
 * RTN_BROADCAST - same as RTN_LOCAL
 * RTN_UNSPEC, RTN_ANYCAST, RTN_THROW, RTN_NAT, RTN_XRESOLVE -
 *   There's not a VPP equivalent for these currently.
 */
static const u8 lcp_router_route_type_valid[__RTN_MAX] = {
  [RTN_UNICAST] = 1,	 [RTN_MULTICAST] = 1, [RTN_BLACKHOLE] = 1,
  [RTN_UNREACHABLE] = 1, [RTN_PROHIBIT] = 1,
};

/* Map of fib entry flags by route type */
static const fib_entry_flag_t lcp_router_route_type_feflags[__RTN_MAX] = {
  [RTN_LOCAL] = FIB_ENTRY_FLAG_LOCAL | FIB_ENTRY_FLAG_CONNECTED,
  [RTN_BROADCAST] = FIB_ENTRY_FLAG_DROP | FIB_ENTRY_FLAG_LOOSE_URPF_EXEMPT,
  [RTN_BLACKHOLE] = FIB_ENTRY_FLAG_DROP,
};

/* Map of fib route path flags by route type */
static const fib_route_path_flags_t
  lcp_router_route_type_frpflags[__RTN_MAX] = {
    [RTN_UNREACHABLE] = FIB_ROUTE_PATH_ICMP_UNREACH,
    [RTN_PROHIBIT] = FIB_ROUTE_PATH_ICMP_PROHIBIT,
    [RTN_BLACKHOLE] = FIB_ROUTE_PATH_DROP,
  };

static inline fib_source_t
lcp_router_proto_fib_source (u8 rt_proto)
{
  return (rt_proto <= RTPROT_STATIC) ? lcp_rt_fib_src : lcp_rt_fib_src_dynamic;
}

static fib_entry_flag_t
lcp_router_route_mk_entry_flags (uint8_t rtype, int table_id, uint8_t rproto)
{
  fib_entry_flag_t fef = FIB_ENTRY_FLAG_NONE;

  fef |= lcp_router_route_type_feflags[rtype];
  if ((rproto == RTPROT_KERNEL) || PREDICT_FALSE (255 == table_id))
    /* kernel proto is interface prefixes, 255 is linux's 'local' table */
    fef |= FIB_ENTRY_FLAG_ATTACHED | FIB_ENTRY_FLAG_CONNECTED;

  return (fef);
}

/*
 * IPv4 routes that refer to a kernel nexthop object. The kernel removes
 * such a route together with the object and sends no RTM_DELROUTE for it,
 * so the object's RTM_DELNEXTHOP is what removes the route here. For IPv6
 * the kernel does send RTM_DELROUTE.
 */
typedef struct lcp_router_nh_route_t_
{
  u32 nh_id;
  u32 table_id;
  u32 fib_index;
  fib_source_t src;
  ip4_address_t addr;
  u8 len;
  fib_route_path_t *paths;
} lcp_router_nh_route_t;

static lcp_router_nh_route_t *lcp_router_nh_route_pool;
/* table and prefix to pool index */
static uword *lcp_router_nh_route_db;
/* nexthop object id to the number of routes that use it */
static uword *lcp_router_nh_refs;

static u64
lcp_router_nh_route_key (u32 fib_index, const fib_prefix_t *pfx)
{
  return ((u64) fib_index << 40) | ((u64) pfx->fp_len << 32) | pfx->fp_addr.ip4.as_u32;
}

static lcp_router_nh_route_t *
lcp_router_nh_route_find (u32 fib_index, const fib_prefix_t *pfx)
{
  uword *p;

  if (FIB_PROTOCOL_IP4 != pfx->fp_proto)
    return (NULL);

  p = hash_get (lcp_router_nh_route_db, lcp_router_nh_route_key (fib_index, pfx));

  return (p ? pool_elt_at_index (lcp_router_nh_route_pool, p[0]) : NULL);
}

static void
lcp_router_nh_route_free (lcp_router_nh_route_t *nr)
{
  fib_prefix_t pfx = {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = nr->len,
    .fp_addr.ip4 = nr->addr,
  };
  uword *refs;

  refs = hash_get (lcp_router_nh_refs, nr->nh_id);
  ASSERT (refs && refs[0] > 0);
  if (0 == --refs[0])
    hash_unset (lcp_router_nh_refs, nr->nh_id);

  hash_unset (lcp_router_nh_route_db, lcp_router_nh_route_key (nr->fib_index, &pfx));
  lcp_router_route_paths_discard (nr->paths);
  pool_put (lcp_router_nh_route_pool, nr);
}

/* Forget the record of a route that is no longer in the FIB: a link that
 * goes down takes its routes away without a message for them. */
static void
lcp_router_nh_route_expire (u32 fib_index, const fib_prefix_t *pfx)
{
  lcp_router_nh_route_t *nr;
  fib_node_index_t fei;

  nr = lcp_router_nh_route_find (fib_index, pfx);
  if (!nr)
    return;

  fei = fib_table_lookup_exact_match (fib_index, pfx);
  if (FIB_NODE_INDEX_INVALID == fei || !fib_entry_is_sourced (fei, nr->src))
    lcp_router_nh_route_free (nr);
}

/* Takes the ownership of paths. */
static void
lcp_router_nh_route_set (const lcp_router_table_t *nlt, const fib_prefix_t *pfx, fib_source_t src,
			 u32 nh_id, fib_route_path_t *paths)
{
  lcp_router_nh_route_t *nr;
  uword *refs;

  nr = lcp_router_nh_route_find (nlt->nlt_fib_index, pfx);
  if (nr)
    lcp_router_nh_route_free (nr);

  if (0 == nh_id || FIB_PROTOCOL_IP4 != pfx->fp_proto)
    {
      lcp_router_route_paths_discard (paths);
      return;
    }

  pool_get_zero (lcp_router_nh_route_pool, nr);
  nr->nh_id = nh_id;
  nr->table_id = nlt->nlt_id;
  nr->fib_index = nlt->nlt_fib_index;
  nr->src = src;
  nr->addr = pfx->fp_addr.ip4;
  nr->len = pfx->fp_len;
  nr->paths = paths;

  hash_set (lcp_router_nh_route_db, lcp_router_nh_route_key (nr->fib_index, pfx),
	    nr - lcp_router_nh_route_pool);
  refs = hash_get (lcp_router_nh_refs, nh_id);
  if (refs)
    refs[0]++;
  else
    hash_set (lcp_router_nh_refs, nh_id, 1);
}

static void
lcp_router_nh_route_flush (void)
{
  lcp_router_nh_route_t *nr;

  pool_foreach (nr, lcp_router_nh_route_pool)
    lcp_router_route_paths_discard (nr->paths);
  pool_free (lcp_router_nh_route_pool);
  hash_free (lcp_router_nh_route_db);
  hash_free (lcp_router_nh_refs);
}

static void
lcp_router_nexthop_del (u32 nh_id)
{
  lcp_router_nh_route_t *nr;
  u32 *indices = NULL, *index;

  /* an object that no route uses, which is what a routing daemon deletes */
  if (!hash_get (lcp_router_nh_refs, nh_id))
    return;

  /* ponytail: scans every route that uses any nexthop object; keep a list
   * per object if deleting referenced objects shows up in profiles */
  pool_foreach (nr, lcp_router_nh_route_pool)
    if (nr->nh_id == nh_id)
      vec_add1 (indices, nr - lcp_router_nh_route_pool);

  vec_foreach (index, indices)
    {
      fib_node_index_t fei;
      lcp_router_table_t *nlt;

      nr = pool_elt_at_index (lcp_router_nh_route_pool, *index);
      fib_prefix_t pfx = {
	.fp_proto = FIB_PROTOCOL_IP4,
	.fp_len = nr->len,
	.fp_addr.ip4 = nr->addr,
      };

      /* The route may be gone already: a link that goes down takes its
       * routes away without a message for the nexthop object. */
      nlt = lcp_router_table_find (nr->table_id, FIB_PROTOCOL_IP4);
      if (nlt && nlt->nlt_fib_index == nr->fib_index)
	{
	  fei = fib_table_lookup_exact_match (nr->fib_index, &pfx);
	  if (FIB_NODE_INDEX_INVALID != fei && fib_entry_is_sourced (fei, nr->src))
	    {
	      LCP_ROUTER_DBG ("nexthop %u del: route %d:%U", nh_id, nr->table_id, format_fib_prefix,
			      &pfx);
	      fib_table_entry_path_remove2 (nr->fib_index, &pfx, nr->src, nr->paths);
	      lcp_router_table_free_if_unused (nlt);
	    }
	}

      lcp_router_nh_route_free (nr);
    }

  vec_free (indices);
}

static void
lcp_router_route_del (struct rtnl_route *rr)
{
  fib_entry_flag_t entry_flags;
  uint32_t table_id;
  fib_prefix_t pfx;
  mfib_prefix_t mpfx = {};
  lcp_router_table_t *nlt;
  uint8_t rtype, rproto;

  rtype = rtnl_route_get_type (rr);
  table_id = rtnl_route_get_table (rr);
  rproto = rtnl_route_get_protocol (rr);

  /* skip unsupported route types and local table */
  if (!lcp_router_route_type_valid[rtype] || (table_id == 255))
    return;

  if (!lcp_router_route_mk_prefix (rr, &pfx) ||
      (rtype == RTN_MULTICAST && !lcp_router_route_mk_mprefix (rr, &mpfx)))
    {
      LCP_ROUTER_ERROR ("route del: invalid destination: oversized netlink attribute");
      return;
    }
  entry_flags = lcp_router_route_mk_entry_flags (rtype, table_id, rproto);

  /* Skip any kernel routes and IPv6 LL or multicast routes */
  if (rproto == RTPROT_KERNEL ||
      (FIB_PROTOCOL_IP6 == pfx.fp_proto && (ip6_address_is_multicast (&pfx.fp_addr.ip6) ||
					    ip6_address_is_link_local_unicast (&pfx.fp_addr.ip6))))
    {
      LCP_ROUTER_DBG ("route del skip: %d:%U %U", rtnl_route_get_table (rr), format_fib_prefix,
		      &pfx, format_fib_entry_flags, entry_flags);
      return;
    }

  nlt = lcp_router_table_find (lcp_router_table_k2f (table_id), pfx.fp_proto);

  LCP_ROUTER_DBG ("route del: %d:%U %U", rtnl_route_get_table (rr),
		  format_fib_prefix, &pfx, format_fib_entry_flags,
		  entry_flags);

  if (NULL == nlt)
    return;

  lcp_router_route_path_parse_t np = {
    .route_proto = pfx.fp_proto,
    .type_flags = lcp_router_route_type_frpflags[rtype],
  };

  rtnl_route_foreach_nexthop (rr, lcp_router_route_path_parse, &np);
  if (np.invalid)
    {
      lcp_router_route_paths_discard (np.paths);
      return;
    }
  lcp_router_route_path_add_special (rr, &np);

  if (0 != vec_len (np.paths))
    {
      if (RTN_MULTICAST == rtype)
	{
	  fib_node_index_t mfei;

	  mfib_table_entry_paths_remove (nlt->nlt_mfib_index, &mpfx, MFIB_SOURCE_PLUGIN_LOW,
					 np.paths);

	  mfei = mfib_table_lookup_exact_match (nlt->nlt_mfib_index, &mpfx);

	  if (FIB_NODE_INDEX_INVALID != mfei &&
	      mfib_entry_is_sourced (mfei, MFIB_SOURCE_PLUGIN_LOW) &&
	      0 == mfib_entry_get_n_paths (mfei, MFIB_SOURCE_PLUGIN_LOW))
	    mfib_table_entry_delete (nlt->nlt_mfib_index, &mpfx, MFIB_SOURCE_PLUGIN_LOW);
	}
      else
	{
	  fib_source_t fib_src;
	  lcp_router_nh_route_t *nr;

	  fib_src = lcp_router_proto_fib_source (rproto);

	  nr = lcp_router_nh_route_find (nlt->nlt_fib_index, &pfx);
	  if (nr && nr->nh_id == lcp_nl_route_msg_nhid ())
	    lcp_router_nh_route_free (nr);

	  switch (pfx.fp_proto)
	    {
	    case FIB_PROTOCOL_IP6:
	      fib_table_entry_delete (nlt->nlt_fib_index, &pfx, fib_src);
	      break;
	    case FIB_PROTOCOL_MPLS:
	      fib_table_entry_path_remove2 (nlt->nlt_fib_index, &pfx, fib_src, np.paths);
	      /* delete the EOS route in addition to NEOS - fallthrough */
	      pfx.fp_eos = MPLS_EOS;
	    default:
	      fib_table_entry_path_remove2 (nlt->nlt_fib_index, &pfx, fib_src, np.paths);
	    }
	}
    }

  vec_free (np.paths);
  lcp_router_table_free_if_unused (nlt);
}

static fib_route_path_t *
lcp_router_fib_route_path_dup (fib_route_path_t *old)
{
  int idx;
  fib_route_path_t *p;

  fib_route_path_t *new = vec_dup (old);
  if (!new)
    return NULL;

  for (idx = 0; idx < vec_len (new); idx++)
    {
      p = &new[idx];
      if (p->frp_label_stack)
	p->frp_label_stack = vec_dup (p->frp_label_stack);
    }

  return new;
}

static void
lcp_router_route_add (struct rtnl_route *rr, int is_replace)
{
  fib_entry_flag_t entry_flags;
  uint32_t table_id;
  fib_prefix_t pfx;
  mfib_prefix_t mpfx = {};
  lcp_router_table_t *nlt;
  uint8_t rtype, rproto;

  rtype = rtnl_route_get_type (rr);
  table_id = rtnl_route_get_table (rr);
  rproto = rtnl_route_get_protocol (rr);

  /* skip unsupported route types and local table */
  if (!lcp_router_route_type_valid[rtype] || (table_id == 255))
    return;

  if (!lcp_router_route_mk_prefix (rr, &pfx))
    {
      LCP_ROUTER_ERROR ("route add: invalid destination: oversized netlink attribute");
      return;
    }
  entry_flags = lcp_router_route_mk_entry_flags (rtype, table_id, rproto);

  /* Skip any kernel routes and IPv6 LL or multicast routes */
  if (rproto == RTPROT_KERNEL ||
      (FIB_PROTOCOL_IP6 == pfx.fp_proto &&
       (ip6_address_is_multicast (&pfx.fp_addr.ip6) ||
	ip6_address_is_link_local_unicast (&pfx.fp_addr.ip6))))
    {
      LCP_ROUTER_DBG ("route add skip: %d:%U %U", rtnl_route_get_table (rr), format_fib_prefix,
		      &pfx, format_fib_entry_flags, entry_flags);
      return;
    }
  LCP_ROUTER_DBG ("route %s: %d:%U %U", is_replace ? "replace" : "add",
		  rtnl_route_get_table (rr), format_fib_prefix, &pfx,
		  format_fib_entry_flags, entry_flags);

  if (rtype == RTN_MULTICAST && !lcp_router_route_mk_mprefix (rr, &mpfx))
    {
      LCP_ROUTER_ERROR ("route add: invalid mcast prefix: oversized netlink attribute");
      return;
    }

  lcp_router_route_path_parse_t np = {
    .route_proto = pfx.fp_proto,
    .is_mcast = (rtype == RTN_MULTICAST),
    .type_flags = lcp_router_route_type_frpflags[rtype],
    .preference = (u8) rtnl_route_get_priority (rr),
  };

  rtnl_route_foreach_nexthop (rr, lcp_router_route_path_parse, &np);
  if (np.invalid)
    {
      lcp_router_route_paths_discard (np.paths);
      return;
    }
  lcp_router_route_path_add_special (rr, &np);

  if (0 != vec_len (np.paths))
    {
      nlt = lcp_router_table_find_or_create (table_id, pfx.fp_proto);

      if (rtype == RTN_MULTICAST)
	{
	  /* it's not clear to me how linux expresses the RPF paramters
	   * so we'll allow from all interfaces and hope for the best */
	  mfib_table_entry_update (nlt->nlt_mfib_index, &mpfx,
				   MFIB_SOURCE_PLUGIN_LOW, MFIB_RPF_ID_NONE,
				   MFIB_ENTRY_FLAG_ACCEPT_ALL_ITF);

	  mfib_table_entry_paths_update (nlt->nlt_mfib_index, &mpfx,
					 MFIB_SOURCE_PLUGIN_LOW,
					 MFIB_ENTRY_FLAG_NONE, np.paths);
	}
      else
	{
	  fib_source_t fib_src;
	  const fib_route_path_t *rpath;

	  vec_foreach (rpath, np.paths)
	    {
	      if (fib_route_path_is_attached (rpath))
		{
		  entry_flags |= FIB_ENTRY_FLAG_ATTACHED;
		  break;
		}
	    }

	  fib_src = lcp_router_proto_fib_source (rproto);

	  if (pfx.fp_proto == FIB_PROTOCOL_MPLS)
	    {
	      /* in order to avoid double-frees, we duplicate the paths. */
	      fib_route_path_t *pathdup =
		lcp_router_fib_route_path_dup (np.paths);
	      if (is_replace)
		fib_table_entry_update (nlt->nlt_fib_index, &pfx, fib_src,
					entry_flags, pathdup);
	      else
		fib_table_entry_path_add2 (nlt->nlt_fib_index, &pfx, fib_src,
					   entry_flags, pathdup);
	      vec_free (pathdup);

	      /* install EOS route in addition to NEOS */
	      pfx.fp_eos = MPLS_EOS;
	      pfx.fp_payload_proto = np.paths[0].frp_proto;
	    }

	  /* A replace always redefines which object the route uses. An add
	   * without one leaves another route to the prefix as it was. */
	  u32 nh_id = lcp_nl_route_msg_nhid ();
	  fib_route_path_t *nh_paths = NULL;

	  lcp_router_nh_route_expire (nlt->nlt_fib_index, &pfx);

	  if (nh_id && FIB_PROTOCOL_IP4 == pfx.fp_proto)
	    nh_paths = lcp_router_fib_route_path_dup (np.paths);

	  if (is_replace)
	    fib_table_entry_update (nlt->nlt_fib_index, &pfx, fib_src,
				    entry_flags, np.paths);
	  else
	    fib_table_entry_path_add2 (nlt->nlt_fib_index, &pfx, fib_src,
				       entry_flags, np.paths);

	  if (nh_id || is_replace)
	    lcp_router_nh_route_set (nlt, &pfx, fib_src, nh_id, nh_paths);
	}
    }
  else
    {
      LCP_ROUTER_DBG ("no paths for route: %d:%U %U",
		      rtnl_route_get_table (rr), format_fib_prefix, &pfx,
		      format_fib_entry_flags, entry_flags);
    }
  vec_free (np.paths);
}

static void
lcp_router_route_sync_begin (void)
{
  lcp_router_table_t *nlt;

  /* the dump that follows names the nexthop object of every route again */
  lcp_router_nh_route_flush ();

  pool_foreach (nlt, lcp_router_table_pool)
    {
      fib_table_mark (nlt->nlt_fib_index, nlt->nlt_proto, lcp_rt_fib_src);
      fib_table_mark (nlt->nlt_fib_index, nlt->nlt_proto,
		      lcp_rt_fib_src_dynamic);

      LCP_ROUTER_INFO ("Begin synchronization of %U routes in table %u",
		       format_fib_protocol, nlt->nlt_proto,
		       nlt->nlt_fib_index);
    }
}

static void
lcp_router_route_sync_end (void)
{
  lcp_router_table_t *nlt;
  u32 *stale = NULL;
  u32 *nlti;

  pool_foreach (nlt, lcp_router_table_pool)
    {
      fib_table_sweep (nlt->nlt_fib_index, nlt->nlt_proto, lcp_rt_fib_src);
      fib_table_sweep (nlt->nlt_fib_index, nlt->nlt_proto,
		       lcp_rt_fib_src_dynamic);

      LCP_ROUTER_INFO ("End synchronization of %U routes in table %u",
		       format_fib_protocol, nlt->nlt_proto,
		       nlt->nlt_fib_index);

      if (0 == nlt->nlt_refs)
	vec_add1 (stale, nlt - lcp_router_table_pool);
    }

  vec_foreach (nlti, stale)
    lcp_router_table_free_if_unused (pool_elt_at_index (lcp_router_table_pool, *nlti));

  vec_free (stale);
}

typedef struct lcp_router_table_flush_entry_t
{
  const fib_prefix_t *lrtfe_pfx;
  fib_route_path_t *rpaths;
} lcp_router_table_flush_entry_t;

typedef struct lcp_router_table_flush_ctx_t_
{
  lcp_router_table_flush_entry_t *lrtf_entries;
  u32 *lrtf_sw_if_index_to_bool;
  fib_source_t lrtf_source;
  fib_path_encode_ctx_t path_ctx;
} lcp_router_table_flush_ctx_t;

fib_path_list_walk_rc_t
lcp_router_path_filter_and_encode (fib_node_index_t path_list_index,
				   fib_node_index_t path_index, void *arg)
{
  lcp_router_table_flush_ctx_t *ctx = arg;
  u32 sw_if_index;

  sw_if_index = fib_path_get_resolving_interface (path_index);

  if (~0 != sw_if_index &&
      sw_if_index < vec_len (ctx->lrtf_sw_if_index_to_bool) &&
      ctx->lrtf_sw_if_index_to_bool[sw_if_index])
    {
      return fib_path_encode (path_list_index, path_index, NULL,
			      &ctx->path_ctx);
    }

  return (FIB_PATH_LIST_WALK_CONTINUE);
}

static fib_table_walk_rc_t
lcp_router_table_flush_cb (fib_node_index_t fib_entry_index, void *arg)
{
  lcp_router_table_flush_ctx_t *ctx = arg;
  fib_entry_t *fib_entry;
  fib_entry_src_t *esrc;

  ctx->path_ctx.rpaths = NULL;

  fib_entry = fib_entry_get (fib_entry_index);

  esrc = fib_entry_src_find (fib_entry, ctx->lrtf_source);

  if (NULL == esrc || FIB_NODE_INDEX_INVALID == esrc->fes_pl)
    {
      return (FIB_TABLE_WALK_CONTINUE);
    }

  fib_path_list_walk (esrc->fes_pl, lcp_router_path_filter_and_encode, ctx);

  if (0 != vec_len (ctx->path_ctx.rpaths))
    {
      lcp_router_table_flush_entry_t *lrtfe;
      vec_add2 (ctx->lrtf_entries, lrtfe, 1);
      lrtfe->lrtfe_pfx = fib_entry_get_prefix (fib_entry_index);
      lrtfe->rpaths = ctx->path_ctx.rpaths;
    }

  return (FIB_TABLE_WALK_CONTINUE);
}

static void
lcp_router_table_flush (lcp_router_table_t *nlt, u32 *sw_if_index_to_bool,
			fib_source_t source)
{
  lcp_router_table_flush_ctx_t ctx = {
    .lrtf_entries = NULL,
    .lrtf_sw_if_index_to_bool = sw_if_index_to_bool,
    .lrtf_source = source,
  };
  lcp_router_table_flush_entry_t *lrtfe;

  LCP_ROUTER_DBG (
    "Flush table: proto %U, fib-index %u, max sw_if_index %u, source %U",
    format_fib_protocol, nlt->nlt_proto, nlt->nlt_fib_index,
    vec_len (sw_if_index_to_bool) - 1, format_fib_source, source);

  fib_table_walk (nlt->nlt_fib_index, nlt->nlt_proto,
		  lcp_router_table_flush_cb, &ctx);

  LCP_ROUTER_DBG ("Flush table: entries number to delete %u",
		  vec_len (ctx.lrtf_entries));

  vec_foreach (lrtfe, ctx.lrtf_entries)
    {
      fib_table_entry_path_remove2 (nlt->nlt_fib_index, lrtfe->lrtfe_pfx,
				    source, lrtfe->rpaths);
      vec_free (lrtfe->rpaths);
    }

  vec_free (ctx.lrtf_entries);
}

__clib_export const nl_vft_t lcp_router_vft = {
  .nvl_rt_link_add = { .is_mp_safe = 0, .cb = lcp_router_link_add },
  .nvl_rt_link_del = { .is_mp_safe = 0, .cb = lcp_router_link_del },
  .nvl_rt_link_sync_begin = { .is_mp_safe = 0, .cb = lcp_router_link_sync_begin },
  .nvl_rt_link_sync_end = { .is_mp_safe = 0, .cb = lcp_router_link_sync_end },
  .nvl_rt_addr_add = { .is_mp_safe = 0, .cb = lcp_router_link_addr_add },
  .nvl_rt_addr_del = { .is_mp_safe = 0, .cb = lcp_router_link_addr_del },
  .nvl_rt_addr_sync_begin = { .is_mp_safe = 0, .cb = lcp_router_link_addr_sync_begin },
  .nvl_rt_addr_sync_end = { .is_mp_safe = 0, .cb = lcp_router_link_addr_sync_end },
  .nvl_rt_neigh_add = { .is_mp_safe = 0, .cb = lcp_router_neigh_add },
  .nvl_rt_neigh_del = { .is_mp_safe = 0, .cb = lcp_router_neigh_del },
  .nvl_rt_neigh_sync_begin = { .is_mp_safe = 0, .cb = lcp_router_neigh_sync_begin },
  .nvl_rt_neigh_sync_end = { .is_mp_safe = 0, .cb = lcp_router_neigh_sync_end },
  .nvl_rt_route_add = { .is_mp_safe = 1, .cb = lcp_router_route_add },
  .nvl_rt_route_del = { .is_mp_safe = 1, .cb = lcp_router_route_del },
  .nvl_rt_route_sync_begin = { .is_mp_safe = 0, .cb = lcp_router_route_sync_begin },
  .nvl_rt_route_sync_end = { .is_mp_safe = 0, .cb = lcp_router_route_sync_end },
  .nvl_rt_nexthop_del = { .is_mp_safe = 1, .cb = lcp_router_nexthop_del },
};

static void
lcp_router_interface_add_cb (lcp_itf_pair_t *lip)
{
  u32 table_id;
  fib_protocol_t proto;

  FOR_EACH_FIB_IP_PROTOCOL (proto)
  {
    table_id = fib_table_get_table_id_for_sw_if_index (proto, lip->lip_phy_sw_if_index);
    if (table_id != ~0)
      lcp_router_table_add_or_lock (table_id, proto);
  }
}

static void
lcp_router_interface_del_cb (lcp_itf_pair_t *lip)
{
  u32 table_id;
  fib_protocol_t proto;
  lcp_router_table_t *nlt;

  lcp_router_ip4_mroutes_add_del (lip->lip_phy_sw_if_index, 0);
  lcp_router_ip6_mroutes_add_del (lip->lip_phy_sw_if_index, 0);

  FOR_EACH_FIB_IP_PROTOCOL (proto)
  {
    table_id = fib_table_get_table_id_for_sw_if_index (proto, lip->lip_phy_sw_if_index);
    nlt = lcp_router_table_find (table_id, proto);
    if (nlt)
      lcp_router_table_unlock (nlt);
  }
}

static void
lcp_router_table_bind (u32 sw_if_index, fib_protocol_t fproto, u32 new_fib_index, u32 old_fib_index)
{
  u32 new_table_id, old_table_id;
  lcp_router_table_t *nlt;

  if (INDEX_INVALID == lcp_itf_pair_find_by_phy (sw_if_index))
    return;

  if (new_fib_index == old_fib_index)
    return;

  new_table_id = fib_table_get_table_id (new_fib_index, fproto);
  if (new_table_id != ~0)
    {
      lcp_router_table_add_or_lock (new_table_id, fproto);
    }

  old_table_id = fib_table_get_table_id (old_fib_index, fproto);
  if (old_table_id != ~0)
    {
      nlt = lcp_router_table_find (old_table_id, fproto);
      if (nlt)
	lcp_router_table_unlock (nlt);
    }
}

static void
lcp_router_table_bind_v4 (ip4_main_t *im, uword opaque, u32 sw_if_index, u32 new_fib_index,
			  u32 old_fib_index)
{
  lcp_router_table_bind (sw_if_index, FIB_PROTOCOL_IP4, new_fib_index, old_fib_index);
}

static void
lcp_router_table_bind_v6 (ip6_main_t *im, uword opaque, u32 sw_if_index, u32 new_fib_index,
			  u32 old_fib_index)
{
  lcp_router_table_bind (sw_if_index, FIB_PROTOCOL_IP6, new_fib_index, old_fib_index);
}

static clib_error_t *
lcp_router_init (vlib_main_t *vm)
{
  lcp_router_logger = vlib_log_register_class ("linux-cp", "router");

  nl_register_vft (&lcp_router_vft);

  lcp_itf_pair_vft_t lcp_router_interface_pair_vft = {
    .pair_add_fn = lcp_router_interface_add_cb,
    .pair_del_fn = lcp_router_interface_del_cb,
  };

  lcp_itf_pair_register_vft (&lcp_router_interface_pair_vft);

  VNET_SW_INTERFACE_TABLE_BIND_V4_CB (lcp_router_table_bind_v4);
  VNET_SW_INTERFACE_TABLE_BIND_V6_CB (lcp_router_table_bind_v6);

  /*
   * allocate 2 route sources. The low priority source will be for
   * dynamic routes. If a dynamic route daemon (FRR) tries to remove its
   * route, it will use the low priority source to ensure it will not
   * remove static routes which were added with the higher priority source.
   */
  lcp_rt_fib_src =
    fib_source_allocate ("lcp-rt", FIB_SOURCE_PRIORITY_HI, FIB_SOURCE_BH_API);

  lcp_rt_fib_src_dynamic = fib_source_allocate (
    "lcp-rt-dynamic", FIB_SOURCE_PRIORITY_HI + 1, FIB_SOURCE_BH_API);

  return (NULL);
}

VLIB_INIT_FUNCTION (lcp_router_init) = {
  .runs_before = VLIB_INITS ("lcp_nl_init"),
};
