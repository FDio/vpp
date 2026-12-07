/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Sending OSPF packets and the checks of received ones, RFC 2328
 * sections 8.1 and 8.2. */

#include <ospf/ospf.h>
#include <vnet/adj/adj_mcast.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "packet",
};

static u16
ospf_packet_checksum (u8 *p, u32 len)
{
  ip_csum_t sum;

  /* the authentication field is not covered */
  sum = ip_incremental_checksum (0, p, STRUCT_OFFSET_OF (ospf_header_t, auth_data));
  sum = ip_incremental_checksum (sum, p + sizeof (ospf_header_t), len - sizeof (ospf_header_t));
  return ~ip_csum_fold (sum);
}

u8 *
ospf_packet_header (ospf_if_t *oif, ospf_packet_type_t type)
{
  u8 *pkt = 0;
  ospf_header_t *h = ospf_pkt_add (&pkt, sizeof (ospf_header_t));

  *h = (ospf_header_t) {
    .version = OSPF_VERSION,
    .type = type,
    .router_id = ospf_if_instance (oif)->router_id,
    .area_id = clib_host_to_net_u32 (ospf_if_area (oif)->area_id),
  };
  return pkt;
}

static adj_index_t
ospf_mcast_adj (u32 sw_if_index)
{
  ospf_main_t *om = &ospf_main;

  vec_validate_init_empty (om->mcast_adj_by_sw_if_index, sw_if_index, ADJ_INDEX_INVALID);

  if (om->mcast_adj_by_sw_if_index[sw_if_index] == ADJ_INDEX_INVALID)
    om->mcast_adj_by_sw_if_index[sw_if_index] =
      adj_mcast_add_or_lock (FIB_PROTOCOL_IP4, VNET_LINK_IP4, sw_if_index);

  return om->mcast_adj_by_sw_if_index[sw_if_index];
}

void
ospf_packet_send (ospf_if_t *oif, ip4_address_t dst, u8 *pkt)
{
  vlib_main_t *vm = vlib_get_main ();
  ospf_header_t *h = (ospf_header_t *) pkt;
  ip4_header_t ip = {
    .ip_version_and_header_length = 0x45,
    .tos = OSPF_IP_TOS,
    .ttl = 1,
    .protocol = IP_PROTOCOL_OSPF,
    .src_address = oif->addr,
    .dst_address = dst,
  };
  u32 bi = ~0, next_index, *to_next;
  vlib_buffer_t *b;
  vlib_frame_t *f;
  u8 *data;

  /* the packets of a virtual link go to the other end, routed through the
   * transit area */
  if (oif->type == OSPF_IF_TYPE_VIRTUAL)
    {
      ip.ttl = OSPF_VLINK_TTL;
      ip.dst_address = ip4_address_is_multicast (&dst) ? oif->vlink_peer_addr : dst;
      dst = ip.dst_address;
    }

  /* appendix D, cryptographic authentication has no checksum */
  h->length = clib_host_to_net_u16 (vec_len (pkt));
  h->auth_type = clib_host_to_net_u16 (oif->auth.type);
  clib_memset (h->auth_data, 0, OSPF_AUTH_DATA_LEN);
  h->checksum = 0;
  if (oif->auth.type != OSPF_AUTH_CRYPTO)
    h->checksum = ospf_packet_checksum (pkt, vec_len (pkt));
  data = ospf_auth_sign (oif, pkt);

  ip.length = clib_host_to_net_u16 (sizeof (ip4_header_t) + vec_len (data));
  ip.checksum = ip4_header_checksum (&ip);

  if (vlib_buffer_add_data (vm, &bi, &ip, sizeof (ip)) ||
      vlib_buffer_add_data (vm, &bi, data, vec_len (data)))
    {
      if (bi != ~0)
	vlib_buffer_free (vm, &bi, 1);
      if (data != pkt)
	vec_free (data);
      log_err ("buffer allocation failed");
      return;
    }

  if (data != pkt)
    vec_free (data);

  b = vlib_get_buffer (vm, bi);
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;

  if (ip4_address_is_multicast (&dst))
    {
      vnet_buffer (b)->sw_if_index[VLIB_TX] = oif->sw_if_index;
      vnet_buffer (b)->ip.adj_index[VLIB_TX] = ospf_mcast_adj (oif->sw_if_index);
      next_index = ip4_rewrite_mcast_node.index;
    }
  else
    {
      vnet_buffer (b)->sw_if_index[VLIB_TX] = ospf_if_instance (oif)->fib_index;
      next_index = ip4_lookup_node.index;
    }

  f = vlib_get_frame_to_node (vm, next_index);
  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, next_index, f);

  oif->counters.tx[h->type]++;
}

void
ospf_packet_send_to_nbr (ospf_nbr_t *nbr, u8 *pkt)
{
  ospf_packet_send (ospf_nbr_if (nbr), nbr->addr, pkt);
}

/* section 13.3, to all routers of the network: its multicast group, the
 * DR and BDR of a broadcast network are AllDRouters for the others, and
 * on NBMA networks each adjacent neighbor gets its own copy */
void
ospf_packet_send_to_all (ospf_if_t *oif, u8 *pkt)
{
  ip4_address_t dst = { .as_u32 = clib_host_to_net_u32 (OSPF_ALL_SPF_ROUTERS) };

  if (oif->type == OSPF_IF_TYPE_NBMA)
    {
      for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
	{
	  ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

	  if (nbr->state >= OSPF_NSM_EXCHANGE)
	    ospf_packet_send (oif, nbr->addr, pkt);
	}

      return;
    }

  if (oif->type == OSPF_IF_TYPE_BROADCAST && ospf_if_is_dr_or_bdr (oif) == 0)
    dst.as_u32 = clib_host_to_net_u32 (OSPF_ALL_D_ROUTERS);
  ospf_packet_send (oif, dst, pkt);
}

u32
ospf_packet_max_len (ospf_if_t *oif)
{
  return oif->mtu - sizeof (ip4_header_t) - ospf_auth_trailer_len (oif);
}

static ospf_nbr_t *
ospf_packet_find_nbr (ospf_if_t *oif, ospf_header_t *h, ip4_address_t src)
{
  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

      /* section 8.2, neighbors on point-to-point networks are known by their
       * router id, elsewhere by their address */
      if (ospf_if_is_p2p (oif))
	{
	  if (nbr->router_id.as_u32 == h->router_id.as_u32)
	    return nbr;
	}
      else if (nbr->addr.as_u32 == src.as_u32)
	return nbr;
    }

  return 0;
}

/* the neighbor can be created by the hello or gone after the packet */
static void
ospf_packet_crypto_seq (ospf_if_t *oif, ospf_header_t *h, ip4_address_t src, u32 seq)
{
  ospf_nbr_t *nbr;

  if (oif->auth.type != OSPF_AUTH_CRYPTO)
    return;

  nbr = ospf_packet_find_nbr (oif, h, src);
  if (nbr)
    {
      nbr->crypto_seq = seq;
      nbr->have_crypto_seq = 1;
    }
}

static int
ospf_packet_drop (ospf_if_t *oif, ospf_rx_packet_t *rp, char *reason)
{
  if (oif)
    oif->counters.rx_errors++;
  log_debug ("%U: packet from %U dropped: %s", format_vnet_sw_if_index_name, vnet_get_main (),
	     rp->sw_if_index, format_ip4_address, &rp->src, reason);
  return -1;
}

int
ospf_packet_input (ospf_rx_packet_t *rp)
{
  ospf_if_t *oif = ospf_if_get_by_sw_if_index (rp->sw_if_index);
  ospf_header_t *h = (ospf_header_t *) rp->data;
  u32 len, mask, area_id, seq = 0;
  ospf_nbr_t *nbr;
  char *reason;

  if (oif == 0 || oif->state == OSPF_ISM_DOWN || oif->passive)
    return ospf_packet_drop (0, rp, "ospf is not running on the interface");

  len = clib_net_to_host_u16 (h->length);
  if (len < sizeof (ospf_header_t) || len > rp->len)
    return ospf_packet_drop (oif, rp, "bad length");

  if (h->type == 0 || h->type >= OSPF_N_PACKET_TYPES)
    return ospf_packet_drop (oif, rp, "unknown packet type");

  /* section 8.2, a packet of the backbone in a transit area comes over a
   * virtual link */
  area_id = clib_net_to_host_u32 (h->area_id);
  if (area_id != ospf_if_area (oif)->area_id)
    {
      ospf_if_t *vl = 0;

      if (area_id == 0)
	vl = ospf_vlink_find (oif->instance_index, ospf_if_area (oif)->area_id, h->router_id);
      if (vl == 0 || vl->state == OSPF_ISM_DOWN)
	return ospf_packet_drop (oif, rp, "area mismatch");
      oif = vl;
      if (rp->dst.as_u32 != oif->addr.as_u32)
	return ospf_packet_drop (oif, rp, "wrong destination");
    }
  else if (rp->dst.as_u32 == clib_host_to_net_u32 (OSPF_ALL_D_ROUTERS))
    {
      if (ospf_if_is_dr_or_bdr (oif) == 0)
	return ospf_packet_drop (oif, rp, "sent to AllDRouters");
    }
  else if (rp->dst.as_u32 != clib_host_to_net_u32 (OSPF_ALL_SPF_ROUTERS) &&
	   rp->dst.as_u32 != oif->addr.as_u32)
    return ospf_packet_drop (oif, rp, "wrong destination");

  if (rp->src.as_u32 == oif->addr.as_u32)
    return ospf_packet_drop (oif, rp, "sent by us");

  mask = ospf_plen_to_mask (oif->plen);
  if (ospf_if_is_p2p (oif) == 0 && ((rp->src.as_u32 ^ oif->addr.as_u32) & mask))
    return ospf_packet_drop (oif, rp, "source is not on the network of the interface");

  if (h->router_id.as_u32 == ospf_if_instance (oif)->router_id.as_u32)
    return ospf_packet_drop (oif, rp, "router-id is ours");

  if (clib_net_to_host_u16 (h->auth_type) != OSPF_AUTH_CRYPTO &&
      ospf_packet_checksum (rp->data, len) != 0)
    return ospf_packet_drop (oif, rp, "bad checksum");

  reason = ospf_auth_check (oif, rp, len, &seq);
  if (reason)
    return ospf_packet_drop (oif, rp, reason);

  /* appendix D.3, the sequence numbers of a neighbor never go back */
  nbr = ospf_packet_find_nbr (oif, h, rp->src);
  if (oif->auth.type == OSPF_AUTH_CRYPTO && nbr && nbr->have_crypto_seq && seq < nbr->crypto_seq)
    return ospf_packet_drop (oif, rp, "cryptographic sequence number went back");

  rp->len = len;
  oif->counters.rx[h->type]++;

  if (h->type == OSPF_PACKET_HELLO)
    {
      ospf_hello_input (oif, rp);
      ospf_packet_crypto_seq (oif, h, rp->src, seq);
      return 0;
    }

  if (nbr == 0)
    return ospf_packet_drop (oif, rp, "not from a neighbor");

  switch (h->type)
    {
    case OSPF_PACKET_DD:
      ospf_dd_input (nbr, rp);
      break;
    case OSPF_PACKET_LSR:
      ospf_lsr_input (nbr, rp);
      break;
    case OSPF_PACKET_LSU:
      ospf_lsu_input (nbr, rp);
      break;
    case OSPF_PACKET_LSACK:
      ospf_lsack_input (nbr, rp);
      break;
    }

  ospf_packet_crypto_seq (oif, h, rp->src, seq);
  return 0;
}
