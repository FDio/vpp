/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* The hello protocol, RFC 2328 sections 9.5 and 10.5. */

#include <ospf/ospf.h>

VLIB_REGISTER_LOG_CLASS (ospf_log, static) = {
  .class_name = "ospf",
  .subclass_name = "hello",
};

static u8 *
ospf_hello_build (ospf_if_t *oif)
{
  u8 *pkt = ospf_packet_header (oif, OSPF_PACKET_HELLO);
  ospf_hello_t *hello = ospf_pkt_add (&pkt, sizeof (ospf_hello_t));

  *hello = (ospf_hello_t) {
    .netmask.as_u32 = ospf_plen_to_mask (oif->plen),
    .hello_interval = clib_host_to_net_u16 (oif->hello_interval),
    .options.e = ospf_area_is_external (ospf_if_area (oif)),
    .options.np = ospf_if_area (oif)->nssa,
    .priority = oif->priority,
    .dead_interval = clib_host_to_net_u32 (oif->dead_interval),
    .dr = oif->dr,
    .bdr = oif->bdr,
  };

  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);
      ip4_address_t *a;

      if (nbr->state < OSPF_NSM_INIT)
	continue;

      a = ospf_pkt_add (&pkt, sizeof (ip4_address_t));
      *a = nbr->router_id;
    }

  return pkt;
}

void
ospf_hello_send_to (ospf_if_t *oif, ip4_address_t dst)
{
  u8 *pkt = ospf_hello_build (oif);

  ospf_packet_send (oif, dst, pkt);
  vec_free (pkt);
}

/* section 9.5.1, the neighbors an NBMA interface sends its hellos to */
static int
ospf_hello_nbma_wants (ospf_if_t *oif, ospf_nbr_t *nbr)
{
  if (ospf_if_is_dr_or_bdr (oif))
    return 1;
  if (oif->priority)
    return nbr->priority > 0;
  return nbr->addr.as_u32 == oif->dr.as_u32 || nbr->addr.as_u32 == oif->bdr.as_u32;
}

void
ospf_hello_send (ospf_if_t *oif)
{
  ip4_address_t dst = { .as_u32 = clib_host_to_net_u32 (OSPF_ALL_SPF_ROUTERS) };
  f64 now = vlib_time_now (vlib_get_main ());
  u8 *pkt = ospf_hello_build (oif);

  if (oif->type != OSPF_IF_TYPE_NBMA)
    {
      ospf_packet_send (oif, dst, pkt);
      vec_free (pkt);
      return;
    }

  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

      if (ospf_hello_nbma_wants (oif, nbr) == 0)
	continue;

      /* neighbors which are down are polled less often */
      if (nbr->state == OSPF_NSM_DOWN)
	{
	  if (nbr->last_poll_time && now - nbr->last_poll_time < oif->poll_interval)
	    continue;
	  nbr->last_poll_time = now;
	}

      ospf_packet_send (oif, nbr->addr, pkt);
    }

  vec_free (pkt);
}

static ospf_nbr_t *
ospf_hello_find_nbr (ospf_if_t *oif, ospf_header_t *h, ip4_address_t src)
{
  for (u32 i = 0; i < vec_len (oif->nbr_indices); i++)
    {
      ospf_nbr_t *nbr = ospf_nbr_get (oif->nbr_indices[i]);

      /* on point-to-point networks the address of the neighbor can change,
       * elsewhere it is the router-id which can */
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

void
ospf_hello_input (ospf_if_t *oif, ospf_rx_packet_t *rp)
{
  ospf_header_t *h = (ospf_header_t *) rp->data;
  ospf_hello_t *hello = (ospf_hello_t *) (h + 1);
  ip4_address_t self = ospf_if_instance (oif)->router_id;
  u32 n_nbrs, old_dr, old_bdr, src = rp->src.as_u32;
  int seen_self = 0, declares_dr, declares_bdr;
  u8 old_priority;
  ospf_nbr_t *nbr;

  if (rp->len < sizeof (ospf_header_t) + sizeof (ospf_hello_t))
    {
      oif->counters.rx_errors++;
      return;
    }

  n_nbrs = (rp->len - sizeof (ospf_header_t) - sizeof (ospf_hello_t)) / sizeof (ip4_address_t);

  if ((ospf_if_is_p2p (oif) == 0 && hello->netmask.as_u32 != ospf_plen_to_mask (oif->plen)) ||
      clib_net_to_host_u16 (hello->hello_interval) != oif->hello_interval ||
      clib_net_to_host_u32 (hello->dead_interval) != oif->dead_interval ||
      hello->options.e != ospf_area_is_external (ospf_if_area (oif)) ||
      hello->options.np != ospf_if_area (oif)->nssa)
    {
      log_debug ("%U: hello from %U does not match the interface parameters", format_ospf_if_name,
		 oif, format_ip4_address, &rp->src);
      oif->counters.rx_errors++;
      return;
    }

  nbr = ospf_hello_find_nbr (oif, h, rp->src);
  if (nbr == 0)
    nbr = ospf_nbr_create (oif, h->router_id, rp->src);

  nbr->router_id = h->router_id;
  nbr->addr = rp->src;
  old_priority = nbr->priority;
  old_dr = nbr->dr.as_u32;
  old_bdr = nbr->bdr.as_u32;
  nbr->priority = hello->priority;
  nbr->dr = hello->dr;
  nbr->bdr = hello->bdr;

  ospf_nsm_event (nbr, OSPF_NSM_EV_HELLO_RECEIVED);

  /* section 9.5.1, a router which can not become DR answers the eligible
   * neighbors of an NBMA network, the DR and BDR hear from it anyway */
  if (oif->type == OSPF_IF_TYPE_NBMA && oif->priority == 0 && nbr->priority &&
      src != oif->dr.as_u32 && src != oif->bdr.as_u32)
    ospf_hello_send_to (oif, rp->src);

  for (u32 i = 0; i < n_nbrs; i++)
    if (hello->neighbors[i].as_u32 == self.as_u32)
      seen_self = 1;

  if (seen_self == 0)
    {
      ospf_nsm_event (nbr, OSPF_NSM_EV_ONE_WAY);
      return;
    }

  ospf_nsm_event (nbr, OSPF_NSM_EV_TWO_WAY_RECEIVED);

  if (ospf_if_elects_dr (oif) == 0)
    return;

  if (old_priority != nbr->priority)
    ospf_ism_event (oif, OSPF_ISM_EV_NEIGHBOR_CHANGE);

  declares_dr = hello->dr.as_u32 == src;
  declares_bdr = hello->bdr.as_u32 == src;

  if (declares_dr && hello->bdr.as_u32 == 0 && oif->state == OSPF_ISM_WAITING)
    ospf_ism_event (oif, OSPF_ISM_EV_BACKUP_SEEN);
  else if (declares_dr != (old_dr == src))
    ospf_ism_event (oif, OSPF_ISM_EV_NEIGHBOR_CHANGE);

  if (declares_bdr && oif->state == OSPF_ISM_WAITING)
    ospf_ism_event (oif, OSPF_ISM_EV_BACKUP_SEEN);
  else if (declares_bdr != (old_bdr == src))
    ospf_ism_event (oif, OSPF_ISM_EV_NEIGHBOR_CHANGE);
}
