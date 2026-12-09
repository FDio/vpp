/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* Sending IS-IS PDUs in 802.3 frames with an LLC header, and the checks of
 * the fixed header of received ones, ISO 10589 section 8.4.2.2. */

#include <vnet/ethernet/ethernet.h>
#include <isis/isis.h>

VLIB_REGISTER_LOG_CLASS (isis_log, static) = {
  .class_name = "isis",
  .subclass_name = "packet",
};

/* length of the fixed header of each PDU type, 0 for unknown types */
static const u8 isis_pdu_hdr_len[ISIS_N_PDU_TYPES] = {
  [ISIS_PDU_L1_LAN_IIH] = sizeof (isis_lan_iih_t), [ISIS_PDU_L2_LAN_IIH] = sizeof (isis_lan_iih_t),
  [ISIS_PDU_P2P_IIH] = sizeof (isis_p2p_iih_t),	   [ISIS_PDU_L1_LSP] = sizeof (isis_lsp_header_t),
  [ISIS_PDU_L2_LSP] = sizeof (isis_lsp_header_t),  [ISIS_PDU_L1_CSNP] = sizeof (isis_csnp_t),
  [ISIS_PDU_L2_CSNP] = sizeof (isis_csnp_t),	   [ISIS_PDU_L1_PSNP] = sizeof (isis_psnp_t),
  [ISIS_PDU_L2_PSNP] = sizeof (isis_psnp_t),
};

/* the PDU length field follows the fixed part of the hellos, and the
 * common header in the other PDUs */
static u16 *
isis_pdu_len_field (u8 *pdu)
{
  isis_header_t *h = (isis_header_t *) pdu;

  if (h->type == ISIS_PDU_P2P_IIH)
    return &((isis_p2p_iih_t *) pdu)->pdu_len;
  if (h->type == ISIS_PDU_L1_LAN_IIH || h->type == ISIS_PDU_L2_LAN_IIH)
    return &((isis_lan_iih_t *) pdu)->pdu_len;
  return (u16 *) (pdu + sizeof (isis_header_t));
}

u8 *
isis_pdu_header (u8 type, u32 hdr_len)
{
  u8 *pdu = 0;
  isis_header_t *h = isis_pdu_add (&pdu, hdr_len);

  *h = (isis_header_t) {
    .irpd = ISIS_IRPD,
    .hdr_len = hdr_len,
    .version = ISIS_VERSION,
    .type = type,
    .version2 = ISIS_VERSION,
  };
  return pdu;
}

void
isis_pdu_set_len (u8 *pdu)
{
  *isis_pdu_len_field (pdu) = clib_host_to_net_u16 (vec_len (pdu));
}

const u8 *
isis_if_dst_mac (isis_if_t *iif, u32 li)
{
  if (isis_if_is_lan (iif) == 0)
    return isis_macs[ISIS_MAC_ALL];
  return isis_macs[li ? ISIS_MAC_ALL_L2 : ISIS_MAC_ALL_L1];
}

static void
isis_pdu_count_tx (isis_if_t *iif, u8 type)
{
  if (type == ISIS_PDU_L1_LSP || type == ISIS_PDU_L2_LSP)
    iif->counters.tx_lsp++;
  else if (type == ISIS_PDU_L1_CSNP || type == ISIS_PDU_L2_CSNP)
    iif->counters.tx_csnp++;
  else if (type == ISIS_PDU_L1_PSNP || type == ISIS_PDU_L2_PSNP)
    iif->counters.tx_psnp++;
  else
    iif->counters.tx_iih++;
}

/* sends the PDU, which has its length set, in a frame to dst */
void
isis_pdu_send (isis_if_t *iif, const u8 *dst, u8 *pdu)
{
  vlib_main_t *vm = vlib_get_main ();
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, iif->sw_if_index);
  u8 llc[ISIS_LLC_LEN] = { ISIS_LLC_SAP, ISIS_LLC_SAP, ISIS_LLC_CONTROL };
  u8 *rewrite = ethernet_build_rewrite (vnm, iif->sw_if_index, VNET_LINK_ARP, dst);
  u32 bi = ~0, *to_next;
  vlib_buffer_t *b;
  vlib_frame_t *f;

  if (rewrite == 0)
    return;

  /* an 802.3 frame, the type is the length of the LLC and the PDU */
  *(u16 *) (vec_end (rewrite) - 2) = clib_host_to_net_u16 (sizeof (llc) + vec_len (pdu));

  if (vlib_buffer_add_data (vm, &bi, rewrite, vec_len (rewrite)) ||
      vlib_buffer_add_data (vm, &bi, llc, sizeof (llc)) ||
      vlib_buffer_add_data (vm, &bi, pdu, vec_len (pdu)))
    {
      if (bi != ~0)
	vlib_buffer_free (vm, &bi, 1);
      vec_free (rewrite);
      log_err ("buffer allocation failed");
      return;
    }

  vec_free (rewrite);
  b = vlib_get_buffer (vm, bi);
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = iif->sw_if_index;

  f = vlib_get_frame_to_node (vm, hw->output_node_index);
  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, hw->output_node_index, f);

  isis_pdu_count_tx (iif, ((isis_header_t *) pdu)->type);
}

int
isis_pdu_drop (isis_if_t *iif, isis_rx_packet_t *rp, char *reason)
{
  if (iif)
    iif->counters.rx_errors++;
  log_debug ("%U: PDU from %U dropped: %s", format_vnet_sw_if_index_name, vnet_get_main (),
	     rp->sw_if_index, format_ethernet_address, rp->src_mac, reason);
  return -1;
}

int
isis_pdu_input (isis_rx_packet_t *rp)
{
  isis_if_t *iif = isis_if_get_by_sw_if_index (rp->sw_if_index);
  isis_header_t *h = (isis_header_t *) rp->data;
  u8 type = h->type & 0x1f;
  u32 len;

  if (iif == 0 || isis_if_is_active (iif) == 0)
    return isis_pdu_drop (0, rp, "isis is not running on the interface");

  if (isis_pdu_hdr_len[type] == 0)
    return isis_pdu_drop (iif, rp, "unknown PDU type");

  if (h->hdr_len != isis_pdu_hdr_len[type] || rp->len < h->hdr_len)
    return isis_pdu_drop (iif, rp, "bad header length");

  if (h->id_len != 0 && h->id_len != ISIS_SYSTEM_ID_LEN)
    return isis_pdu_drop (iif, rp, "system id length mismatch");

  if (h->max_area_addrs != 0 && h->max_area_addrs != ISIS_MAX_AREA_ADDRS)
    return isis_pdu_drop (iif, rp, "maximum area addresses mismatch");

  h->type = type;
  len = clib_net_to_host_u16 (*isis_pdu_len_field (rp->data));
  if (len < h->hdr_len || len > rp->len)
    return isis_pdu_drop (iif, rp, "bad PDU length");
  rp->len = len;

  if (memcmp (rp->src_mac, iif->mac, sizeof (iif->mac)) == 0)
    return isis_pdu_drop (iif, rp, "sent by us");

  switch (type)
    {
    case ISIS_PDU_L1_LAN_IIH:
    case ISIS_PDU_L2_LAN_IIH:
      if (isis_if_is_lan (iif) == 0)
	return isis_pdu_drop (iif, rp, "LAN hello on a point-to-point circuit");
      iif->counters.rx_iih++;
      isis_iih_input (iif, rp);
      break;

    case ISIS_PDU_P2P_IIH:
      if (isis_if_is_lan (iif))
	return isis_pdu_drop (iif, rp, "point-to-point hello on a LAN");
      iif->counters.rx_iih++;
      isis_iih_input (iif, rp);
      break;

    case ISIS_PDU_L1_LSP:
    case ISIS_PDU_L2_LSP:
      iif->counters.rx_lsp++;
      isis_lsp_input (iif, rp);
      break;

    case ISIS_PDU_L1_CSNP:
    case ISIS_PDU_L2_CSNP:
      iif->counters.rx_csnp++;
      isis_snp_input (iif, rp);
      break;

    default:
      iif->counters.rx_psnp++;
      isis_snp_input (iif, rp);
      break;
    }

  return 0;
}
