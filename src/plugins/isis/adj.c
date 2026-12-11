/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Hellos and adjacencies, ISO 10589 section 8.2 for point-to-point
 * circuits with the three-way handshake of RFC 5303, section 8.4 for LANs
 * with the election of the designated IS. */

#include <vnet/ethernet/ethernet.h>
#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "adj",
};

/* the content of a hello */
typedef struct
{
  u8 circuit_type;
  u8 *source_id;
  u16 holding_time;
  u8 priority;
  u8 *lan_id;
  isis_area_addr_t *areas;
  /* our address is among the IS neighbors of a LAN hello */
  u8 lists_us;
  ip4_address_t *ip4_addrs;
  ip6_address_t ip6_ll;
  u8 has_ip6_ll;
  u8 mt_ip6;
  isis_restart_tlv_t *restart;
  isis_p2p_adj_tlv_t *p2p;
  u32 p2p_len;
} isis_iih_t;

static void
isis_iih_tlvs_add (isis_if_t *iif, u32 li, u8 **pdu)
{
  isis_instance_t *inst = isis_if_instance (iif);
  isis_area_addr_t *a;
  u32 n, i;
  u8 *v;

  isis_auth_tlv_add (&iif->auth, pdu);

  n = 0;
  vec_foreach (a, inst->areas)
    n += 1 + a->len;
  v = isis_tlv_add (pdu, ISIS_TLV_AREA_ADDRS, n);
  vec_foreach (a, inst->areas)
    {
      *v++ = a->len;
      clib_memcpy (v, a->addr, a->len);
      v += a->len;
    }

  v = isis_tlv_add (pdu, ISIS_TLV_PROTOCOLS, 2);
  v[0] = ISIS_NLPID_IP4;
  v[1] = ISIS_NLPID_IP6;

  /* the neighbors of a LAN which were heard, 42 to a TLV */
  if (isis_if_is_lan (iif))
    {
      u8 *macs = 0;

      for (i = 0; i < vec_len (iif->adj_indices); i++)
	{
	  isis_adj_t *adj = isis_adj_get (iif->adj_indices[i]);

	  if (adj->levels & (1 << li))
	    vec_add (macs, adj->mac, 6);
	}

      for (i = 0; i < vec_len (macs); i += 252)
	{
	  n = clib_min (vec_len (macs) - i, 252);
	  v = isis_tlv_add (pdu, ISIS_TLV_IS_NEIGHBORS, n);
	  clib_memcpy (v, macs + i, n);
	}
      vec_free (macs);
    }

  n = clib_min (vec_len (iif->ip4_addrs), ISIS_TLV_MAX_LEN / 4);
  if (n)
    {
      v = isis_tlv_add (pdu, ISIS_TLV_IP4_ADDRS, n * 4);
      clib_memcpy (v, iif->ip4_addrs, n * 4);
    }

  /* RFC 5308 section 2.3, the link-local address of the interface */
  if (iif->has_ip6_ll)
    {
      v = isis_tlv_add (pdu, ISIS_TLV_IP6_ADDRS, sizeof (ip6_address_t));
      clib_memcpy (v, &iif->ip6_ll, sizeof (ip6_address_t));
    }

  if (inst->multi_topology)
    {
      v = isis_tlv_add (pdu, ISIS_TLV_MT, 4);
      *(u16u *) v = clib_host_to_net_u16 (ISIS_MT_STANDARD);
      *(u16u *) (v + 2) = clib_host_to_net_u16 (ISIS_MT_IP6);
    }

  isis_gr_iih_tlv_add (iif, li, pdu);
}

/* RFC 5303 section 3.1, the state of the adjacency and what is known of
 * the neighbor */
static void
isis_p2p_adj_tlv_add (isis_if_t *iif, u8 **pdu)
{
  isis_adj_t *adj = vec_len (iif->adj_indices) ? isis_adj_get (iif->adj_indices[0]) : 0;
  isis_p2p_adj_tlv_t *t;
  u32 len = 5;

  if (adj)
    len = sizeof (isis_p2p_adj_tlv_t);

  t = (isis_p2p_adj_tlv_t *) isis_tlv_add (pdu, ISIS_TLV_P2P_ADJ_STATE, len);
  t->local_circuit_id = clib_host_to_net_u32 (iif->sw_if_index);

  if (adj == 0)
    {
      t->state = ISIS_P2P_STATE_DOWN;
      return;
    }

  t->state = adj->state == ISIS_ADJ_UP ? ISIS_P2P_STATE_UP : ISIS_P2P_STATE_INIT;
  clib_memcpy (t->neighbor_id, adj->system_id, ISIS_SYSTEM_ID_LEN);
  t->neighbor_circuit_id = clib_host_to_net_u32 (adj->circuit_id);
}

/* section 8.2.3, the hellos are padded to the largest PDU, so that a
 * neighbor which can not receive it does not become adjacent */
static void
isis_iih_pad (isis_if_t *iif, u8 **pdu)
{
  u32 size = clib_min (iif->mtu, isis_if_instance (iif)->lsp_mtu);

  while (vec_len (*pdu) + sizeof (isis_tlv_t) <= size)
    isis_tlv_add (pdu, ISIS_TLV_PADDING,
		  clib_min (size - vec_len (*pdu) - sizeof (isis_tlv_t), ISIS_TLV_MAX_LEN));
}

void
isis_iih_send (isis_if_t *iif, u32 li)
{
  isis_instance_t *inst = isis_if_instance (iif);
  u8 *pdu;

  isis_if_addrs_check (iif);

  if (isis_if_is_lan (iif))
    {
      isis_lan_iih_t *h;

      pdu = isis_pdu_header (li ? ISIS_PDU_L2_LAN_IIH : ISIS_PDU_L1_LAN_IIH, sizeof (*h));
      h = (isis_lan_iih_t *) pdu;
      h->circuit_type = isis_if_levels (iif);
      clib_memcpy (h->source_id, inst->system_id, ISIS_SYSTEM_ID_LEN);
      h->holding_time = clib_host_to_net_u16 (isis_if_holding_time (iif, li));
      h->priority = iif->priority;

      /* section 8.4.1, our own LAN id until a DIS is known */
      if (isis_node_id_is_zero (iif->lan_id[li]) == 0)
	clib_memcpy (h->lan_id, iif->lan_id[li], ISIS_NODE_ID_LEN);
      else
	{
	  clib_memcpy (h->lan_id, inst->system_id, ISIS_SYSTEM_ID_LEN);
	  h->lan_id[ISIS_SYSTEM_ID_LEN] = iif->circuit_id;
	}

      isis_iih_tlvs_add (iif, li, &pdu);
    }
  else
    {
      isis_p2p_iih_t *h;

      pdu = isis_pdu_header (ISIS_PDU_P2P_IIH, sizeof (*h));
      h = (isis_p2p_iih_t *) pdu;
      h->circuit_type = isis_if_levels (iif);
      clib_memcpy (h->source_id, inst->system_id, ISIS_SYSTEM_ID_LEN);
      h->holding_time = clib_host_to_net_u16 (isis_if_holding_time (iif, 0));
      h->local_circuit_id = iif->circuit_id;
      isis_iih_tlvs_add (iif, 0, &pdu);
      isis_p2p_adj_tlv_add (iif, &pdu);
    }

  isis_iih_pad (iif, &pdu);
  isis_pdu_set_len (pdu);
  /* coverity[tainted_data] - the PDU is built here */
  isis_auth_sign (&iif->auth, pdu);
  isis_pdu_send (iif, isis_if_dst_mac (iif, li), pdu);
  vec_free (pdu);
}

static char *
isis_iih_parse (isis_if_t *iif, isis_rx_packet_t *rp, isis_iih_t *iih)
{
  isis_header_t *h = (isis_header_t *) rp->data;
  u8 *end = rp->data + rp->len;

  if (h->type == ISIS_PDU_P2P_IIH)
    {
      isis_p2p_iih_t *p = (isis_p2p_iih_t *) rp->data;

      iih->circuit_type = p->circuit_type & 3;
      iih->source_id = p->source_id;
      iih->holding_time = clib_net_to_host_u16 (p->holding_time);
    }
  else
    {
      isis_lan_iih_t *l = (isis_lan_iih_t *) rp->data;

      iih->circuit_type = l->circuit_type & 3;
      iih->source_id = l->source_id;
      iih->holding_time = clib_net_to_host_u16 (l->holding_time);
      iih->priority = l->priority & ISIS_MAX_PRIORITY;
      iih->lan_id = l->lan_id;
    }

  if (iih->circuit_type == 0)
    return "bad circuit type";

  foreach_isis_tlv_in (t, rp->data + h->hdr_len, end)
  {
    switch (t->type)
      {
      case ISIS_TLV_AREA_ADDRS:
	for (u32 i = 0; i < t->len; i += 1 + t->value[i])
	  {
	    isis_area_addr_t a = { .len = t->value[i] };

	    if (a.len == 0 || a.len > ISIS_AREA_ADDR_MAX_LEN || i + 1 + a.len > t->len)
	      return "bad area address";
	    clib_memcpy (a.addr, t->value + i + 1, a.len);
	    vec_add1 (iih->areas, a);
	  }
	break;

      case ISIS_TLV_IS_NEIGHBORS:
	for (u32 i = 0; i + 6 <= t->len; i += 6)
	  if (memcmp (t->value + i, iif->mac, 6) == 0)
	    iih->lists_us = 1;
	break;

      case ISIS_TLV_IP4_ADDRS:
	for (u32 i = 0; i + 4 <= t->len; i += 4)
	  vec_add1 (iih->ip4_addrs, *(ip4_address_t *) (t->value + i));
	break;

      case ISIS_TLV_IP6_ADDRS:
	for (u32 i = 0; i + 16 <= t->len; i += 16)
	  {
	    ip6_address_t *a = (ip6_address_t *) (t->value + i);

	    if (iih->has_ip6_ll == 0 && ip6_address_is_link_local_unicast (a))
	      {
		clib_memcpy (&iih->ip6_ll, a, sizeof (*a));
		iih->has_ip6_ll = 1;
	      }
	  }
	break;

      case ISIS_TLV_MT:
	for (u32 i = 0; i + 2 <= t->len; i += 2)
	  if ((clib_net_to_host_u16 (*(u16u *) (t->value + i)) & ISIS_MT_ID_MASK) == ISIS_MT_IP6)
	    iih->mt_ip6 = 1;
	break;

      case ISIS_TLV_RESTART:
	if (t->len >= 1)
	  iih->restart = (isis_restart_tlv_t *) t->value;
	break;

      case ISIS_TLV_P2P_ADJ_STATE:
	if (t->len >= 1)
	  {
	    iih->p2p = (isis_p2p_adj_tlv_t *) t->value;
	    iih->p2p_len = t->len;
	  }
	break;
      }
  }

  if (vec_len (iih->areas) == 0)
    return "no area addresses";

  return 0;
}

static isis_adj_t *
isis_adj_create (isis_if_t *iif, u8 levels, u8 *system_id, u8 *mac)
{
  isis_main_t *im = &isis_main;
  isis_adj_t *adj;

  pool_get_zero (im->adjs, adj);
  adj->if_index = isis_if_index (iif);
  adj->levels = levels;
  adj->state = ISIS_ADJ_DOWN;
  adj->hold_timer = ~0;
  adj->state_change_time = vlib_time_now (vlib_get_main ());
  clib_memcpy (adj->system_id, system_id, ISIS_SYSTEM_ID_LEN);
  clib_memcpy (adj->mac, mac, 6);
  vec_add1 (iif->adj_indices, isis_adj_index (adj));
  return adj;
}

/* an adjacency is in the LSPs while it is up, unless a restarting neighbor
 * asks not to be, RFC 8706 section 3.2.2 */
int
isis_adj_is_advertised (isis_adj_t *adj)
{
  return adj->state == ISIS_ADJ_UP && adj->suppressed == 0;
}

isis_adj_t *
isis_adj_find_up (isis_if_t *iif, u32 li, u8 *system_id)
{
  for (u32 i = 0; i < vec_len (iif->adj_indices); i++)
    {
      isis_adj_t *adj = isis_adj_get (iif->adj_indices[i]);

      if (adj->state == ISIS_ADJ_UP && (adj->levels & (1 << li)) &&
	  memcmp (adj->system_id, system_id, ISIS_SYSTEM_ID_LEN) == 0)
	return adj;
    }

  return 0;
}

/* the LSPs, the SPF and the DIS of the levels follow a change of an
 * adjacency */
static void
isis_adj_changed (isis_adj_t *adj, u8 levels)
{
  isis_if_t *iif = isis_adj_if (adj);
  isis_instance_t *inst = isis_if_instance (iif);

  foreach_isis_level (li) if (levels & (1 << li))
  {
    isis_lsp_schedule (inst, li);
    if (isis_if_is_lan (iif))
      isis_dis_elect (iif, li);
  }

  isis_spf_schedule (inst);
}

static void
isis_adj_state_set (isis_adj_t *adj, isis_adj_state_t state)
{
  isis_if_t *iif = isis_adj_if (adj);
  isis_adj_state_t old = adj->state;

  if (state == old)
    return;

  adj->state = state;
  adj->state_change_time = vlib_time_now (vlib_get_main ());
  log_info ("%U: adjacency %U %U %U -> %U", format_vnet_sw_if_index_name, vnet_get_main (),
	    iif->sw_if_index, format_isis_system_id, adj->system_id, format_isis_levels,
	    adj->levels, format_isis_adj_state, old, format_isis_adj_state, state);

  /* section 7.3.17, a new point-to-point adjacency gets the CSNPs, the
   * neighbor asks for what it misses */
  if (state == ISIS_ADJ_UP && isis_if_is_lan (iif) == 0)
    foreach_isis_level (li) if (adj->levels & (1 << li)) isis_csnp_send (iif, li);

  if (state == ISIS_ADJ_UP || old == ISIS_ADJ_UP)
    isis_adj_changed (adj, adj->levels);
}

void
isis_adj_delete (isis_adj_t *adj)
{
  isis_main_t *im = &isis_main;
  isis_if_t *iif = isis_adj_if (adj);
  u8 was_up = adj->state == ISIS_ADJ_UP, levels = adj->levels;

  isis_timer_stop (&adj->hold_timer);
  if (adj->state != ISIS_ADJ_DOWN)
    log_info ("%U: adjacency %U %U down", format_vnet_sw_if_index_name, vnet_get_main (),
	      iif->sw_if_index, format_isis_system_id, adj->system_id, format_isis_levels,
	      adj->levels);

  vec_del1 (iif->adj_indices, vec_search (iif->adj_indices, isis_adj_index (adj)));
  vec_free (adj->areas);
  vec_free (adj->ip4_addrs);
  pool_put (im->adjs, adj);

  /* what was flooded to the neighbor of a point-to-point circuit is not
   * acknowledged any more */
  if (isis_if_is_lan (iif) == 0)
    isis_if_lsp_flags_clear (iif);

  if (was_up)
    {
      isis_instance_t *inst = isis_if_instance (iif);

      foreach_isis_level (li) if (levels & (1 << li))
      {
	isis_lsp_schedule (inst, li);
	if (isis_if_is_lan (iif))
	  isis_dis_elect (iif, li);
      }
      isis_spf_schedule (inst);
    }
}

void
isis_if_adjs_delete (isis_if_t *iif)
{
  while (vec_len (iif->adj_indices))
    isis_adj_delete (isis_adj_get (iif->adj_indices[0]));
}

void
isis_adj_hold_expired (isis_adj_t *adj)
{
  if (adj->gr_restarting)
    isis_gr_helper_exit (adj, "the holding time ran out");
  isis_adj_delete (adj);
}

/* the neighbor is known from its hello, with its addresses and
 * topologies */
static int
isis_adj_update (isis_adj_t *adj, isis_iih_t *iih)
{
  int changed;

  changed = adj->priority != iih->priority || adj->mt_ip6 != iih->mt_ip6 ||
	    (iih->lan_id && memcmp (adj->lan_id, iih->lan_id, ISIS_NODE_ID_LEN)) ||
	    vec_len (adj->ip4_addrs) != vec_len (iih->ip4_addrs) ||
	    memcmp (adj->ip4_addrs, iih->ip4_addrs, vec_bytes (iih->ip4_addrs)) ||
	    adj->has_ip6_ll != iih->has_ip6_ll ||
	    ip6_address_is_equal (&adj->ip6_ll, &iih->ip6_ll) == 0;

  adj->circuit_type = iih->circuit_type;
  adj->priority = iih->priority;
  if (iih->lan_id)
    clib_memcpy (adj->lan_id, iih->lan_id, ISIS_NODE_ID_LEN);
  vec_free (adj->areas);
  adj->areas = iih->areas;
  iih->areas = 0;
  vec_free (adj->ip4_addrs);
  adj->ip4_addrs = iih->ip4_addrs;
  iih->ip4_addrs = 0;
  adj->ip6_ll = iih->ip6_ll;
  adj->has_ip6_ll = iih->has_ip6_ll;
  adj->mt_ip6 = iih->mt_ip6;
  adj->holding_time = iih->holding_time;
  adj->last_hello_time = vlib_time_now (vlib_get_main ());
  isis_timer_start (&adj->hold_timer, ISIS_TIMER_ADJ_HOLD, isis_adj_index (adj),
		    clib_max (iih->holding_time, 1));
  return changed;
}

static void
isis_lan_iih_input (isis_if_t *iif, isis_rx_packet_t *rp, isis_iih_t *iih)
{
  isis_instance_t *inst = isis_if_instance (iif);
  u32 li = ((isis_header_t *) rp->data)->type == ISIS_PDU_L2_LAN_IIH;
  isis_adj_t *adj = 0;
  int is_new = 0, changed;
  isis_adj_state_t state;

  if ((isis_if_levels (iif) & (1 << li)) == 0 || (iih->circuit_type & (1 << li)) == 0)
    {
      isis_pdu_drop (iif, rp, "level mismatch");
      return;
    }

  if (li == 0 && isis_areas_match (inst, iih->areas) == 0)
    {
      isis_pdu_drop (iif, rp, "area mismatch");
      return;
    }

  for (u32 i = 0; i < vec_len (iif->adj_indices); i++)
    {
      isis_adj_t *a = isis_adj_get (iif->adj_indices[i]);

      if (a->levels == 1 << li && memcmp (a->mac, rp->src_mac, 6) == 0)
	adj = a;
    }

  /* a different system behind the same address starts again */
  if (adj && memcmp (adj->system_id, iih->source_id, ISIS_SYSTEM_ID_LEN))
    {
      isis_adj_delete (adj);
      adj = 0;
    }

  if (adj == 0)
    {
      adj = isis_adj_create (iif, 1 << li, iih->source_id, rp->src_mac);
      is_new = 1;
    }

  changed = isis_adj_update (adj, iih);
  isis_gr_iih_restart (adj, iih->restart, is_new);

  /* section 8.4.2.5, up once the neighbor lists us, a restarting neighbor
   * which is helped stays up */
  state = iih->lists_us ? ISIS_ADJ_UP : ISIS_ADJ_INIT;
  if (adj->gr_restarting)
    state = ISIS_ADJ_UP;

  if (state != adj->state)
    isis_adj_state_set (adj, state);
  else if (changed && adj->state == ISIS_ADJ_UP)
    isis_adj_changed (adj, adj->levels);

  /* our next hello lists the new neighbor */
  if (is_new)
    isis_timer_start (&iif->timers[ISIS_TIMER_IF_HELLO + li], ISIS_TIMER_IF_HELLO + li,
		      isis_if_index (iif), ISIS_TIMER_TICK);
}

/* RFC 5303 section 3.2, the next state from the one the neighbor sees */
static isis_adj_state_t
isis_p2p_next_state (isis_adj_state_t state, u8 rx_state)
{
  if (rx_state == ISIS_P2P_STATE_DOWN)
    return ISIS_ADJ_INIT;
  if (rx_state == ISIS_P2P_STATE_INIT)
    return ISIS_ADJ_UP;
  /* the neighbor is up, which is right only if we were initializing */
  return state == ISIS_ADJ_DOWN ? ISIS_ADJ_DOWN : ISIS_ADJ_UP;
}

static void
isis_p2p_iih_input (isis_if_t *iif, isis_rx_packet_t *rp, isis_iih_t *iih)
{
  isis_instance_t *inst = isis_if_instance (iif);
  isis_adj_t *adj = vec_len (iif->adj_indices) ? isis_adj_get (iif->adj_indices[0]) : 0;
  u8 levels = isis_if_levels (iif) & iih->circuit_type, old_levels;
  isis_p2p_adj_tlv_t *p2p = iih->p2p;
  isis_adj_state_t state;
  int is_new = 0, changed;

  /* section 8.2.5.2, without a common area only level 2 */
  if ((levels & ISIS_LEVEL_1) && isis_areas_match (inst, iih->areas) == 0)
    levels &= ~ISIS_LEVEL_1;

  if (adj && (levels == 0 || memcmp (adj->system_id, iih->source_id, ISIS_SYSTEM_ID_LEN)))
    {
      isis_adj_delete (adj);
      adj = 0;
    }

  if (levels == 0)
    {
      isis_pdu_drop (iif, rp, "no common level");
      return;
    }

  if (adj == 0)
    {
      adj = isis_adj_create (iif, levels, iih->source_id, rp->src_mac);
      is_new = 1;
    }

  old_levels = adj->levels;
  adj->levels = levels;
  changed = isis_adj_update (adj, iih) || old_levels != levels;
  isis_gr_iih_restart (adj, iih->restart, is_new);

  if (p2p && iih->p2p_len >= 5)
    adj->circuit_id = clib_net_to_host_u32 (p2p->local_circuit_id);

  /* a neighbor which sees another system, or another circuit of ours, is
   * down for us */
  if (p2p == 0)
    state = ISIS_ADJ_UP;
  else if (iih->p2p_len >= 11 &&
	   (isis_system_id_is_self (inst, p2p->neighbor_id) == 0 ||
	    (iih->p2p_len >= 15 &&
	     clib_net_to_host_u32 (p2p->neighbor_circuit_id) != iif->sw_if_index)))
    state = isis_p2p_next_state (adj->state, ISIS_P2P_STATE_DOWN);
  else
    state = isis_p2p_next_state (adj->state, p2p->state);

  if (adj->gr_restarting)
    state = ISIS_ADJ_UP;

  if (state != adj->state)
    isis_adj_state_set (adj, state);
  else if (changed && adj->state == ISIS_ADJ_UP)
    isis_adj_changed (adj, old_levels | levels);

  /* the neighbor learns our state at once */
  if (is_new || state != ISIS_ADJ_UP)
    isis_timer_start (&iif->timers[ISIS_TIMER_IF_HELLO], ISIS_TIMER_IF_HELLO, isis_if_index (iif),
		      ISIS_TIMER_TICK);
}

void
isis_iih_input (isis_if_t *iif, isis_rx_packet_t *rp)
{
  isis_instance_t *inst = isis_if_instance (iif);
  isis_iih_t iih = {};
  char *reason;

  reason = isis_auth_check (&iif->auth, rp->data, rp->len);
  if (reason == 0)
    reason = isis_iih_parse (iif, rp, &iih);

  if (reason == 0 && isis_system_id_is_self (inst, iih.source_id))
    reason = "duplicate system id";

  if (reason)
    isis_pdu_drop (iif, rp, reason);
  else if (isis_if_is_lan (iif))
    isis_lan_iih_input (iif, rp, &iih);
  else
    isis_p2p_iih_input (iif, rp, &iih);

  vec_free (iih.areas);
  vec_free (iih.ip4_addrs);
}

/* section 8.4.5, the highest priority, then the highest address, among
 * the router and its neighbors which are up */
void
isis_dis_elect (isis_if_t *iif, u32 li)
{
  isis_instance_t *inst = isis_if_instance (iif);
  u8 lan_id[ISIS_NODE_ID_LEN] = {}, priority = iif->priority, *mac = iif->mac;
  u8 was_dis = iif->is_dis[li], have_adj = 0;
  isis_adj_t *dis = 0;

  for (u32 i = 0; i < vec_len (iif->adj_indices); i++)
    {
      isis_adj_t *adj = isis_adj_get (iif->adj_indices[i]);

      if (adj->state != ISIS_ADJ_UP || (adj->levels & (1 << li)) == 0)
	continue;

      have_adj = 1;
      if (adj->priority > priority || (adj->priority == priority && memcmp (adj->mac, mac, 6) > 0))
	{
	  dis = adj;
	  priority = adj->priority;
	  mac = adj->mac;
	}
    }

  /* a LAN without neighbors has no pseudonode */
  if (have_adj && dis == 0)
    {
      clib_memcpy (lan_id, inst->system_id, ISIS_SYSTEM_ID_LEN);
      lan_id[ISIS_SYSTEM_ID_LEN] = iif->circuit_id;
    }
  else if (dis && memcmp (dis->lan_id, dis->system_id, ISIS_SYSTEM_ID_LEN) == 0)
    /* the LAN id is the one the DIS announces, once it knows it is DIS */
    clib_memcpy (lan_id, dis->lan_id, ISIS_NODE_ID_LEN);

  iif->is_dis[li] = have_adj && dis == 0;

  if (memcmp (lan_id, iif->lan_id[li], ISIS_NODE_ID_LEN) == 0 && was_dis == iif->is_dis[li])
    return;

  clib_memcpy (iif->lan_id[li], lan_id, ISIS_NODE_ID_LEN);
  log_info ("%U: %U DIS %U%s", format_vnet_sw_if_index_name, vnet_get_main (), iif->sw_if_index,
	    format_isis_levels, 1 << li, format_isis_node_id, lan_id,
	    iif->is_dis[li] ? " (self)" : "");

  /* the DIS sends the CSNPs and its hellos more often */
  if (iif->is_dis[li])
    isis_timer_start (&iif->timers[ISIS_TIMER_IF_CSNP + li], ISIS_TIMER_IF_CSNP + li,
		      isis_if_index (iif), ISIS_TIMER_TICK);
  else
    isis_timer_stop (&iif->timers[ISIS_TIMER_IF_CSNP + li]);

  if (was_dis != iif->is_dis[li])
    isis_timer_start (&iif->timers[ISIS_TIMER_IF_HELLO + li], ISIS_TIMER_IF_HELLO + li,
		      isis_if_index (iif), ISIS_TIMER_TICK);

  isis_lsp_schedule (inst, li);
  isis_spf_schedule (inst);
}
