/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <vnet/dev/bus/pci.h>
#include <rge.h>
#include <vnet/ethernet/ethernet.h>

VLIB_REGISTER_LOG_CLASS (rge_log, static) = {
  .class_name = "rge",
  .subclass_name = "port",
};

#define RGE_TDFNR 0x10

static u32
rge_phy_status_speed (rge_reg_phy_status_t s)
{
  if (s.speed_10000)
    return 10000000;
  if (s.speed_5000)
    return 5000000;
  if (s.speed_2500)
    return 2500000;
  if (s.speed_1000)
    return 1000000;
  if (s.speed_100)
    return 100000;
  return 10000;
}

static void
rge_port_status_poll (vlib_main_t *vm, vnet_dev_port_t *port)
{
  rge_reg_phy_status_t s = { .as_u32 = rge_reg_rd16 (port->dev, RGE_REG_PHY_STATUS) };
  vnet_dev_port_state_changes_t changes = {};
  u32 speed = s.link_up ? rge_phy_status_speed (s) : 0;

  if (s.link_up != port->link_up)
    {
      changes.change.link_state = 1;
      changes.link_state = s.link_up;
    }

  if (speed != port->speed)
    {
      changes.change.link_speed = 1;
      changes.link_speed = speed;
    }

  if (s.link_up && s.full_duplex != port->full_duplex)
    {
      changes.change.link_duplex = 1;
      changes.full_duplex = s.full_duplex;
    }

  if (!changes.change.any)
    return;

  if (s.link_up)
    log_debug (port->dev, "link up, speed %U, %s duplex", format_vnet_hw_interface_link_speed,
	       speed, s.full_duplex ? "full" : "half");
  else
    log_debug (port->dev, "link down");

  vnet_dev_port_state_change (vm, port, changes);
}

static void
rge_set_hw_addr (vnet_dev_t *dev, const vnet_dev_hw_addr_t *hw_addr)
{
  u32 lo = 0, hi = 0;

  clib_memcpy (&lo, hw_addr->eth_mac, 4);
  clib_memcpy (&hi, hw_addr->eth_mac + 4, 2);

  rge_cfg_unlock (dev);
  rge_reg_wr32 (dev, RGE_REG_MAC4, hi);
  rge_reg_wr32 (dev, RGE_REG_MAC0, lo);
  rge_cfg_lock (dev);
}

static void
rge_set_rx_config (vnet_dev_port_t *port)
{
  const rge_chip_info_t *ci = rge_get_chip_info (port->dev);
  rge_reg_rx_config_t rc = {
    .accept_all_phys = port->promisc,
    .accept_my_phys = 1,
    .accept_multicast = 1,
    .accept_broadcast = 1,
    .dma_burst = ci->rx_dma_burst,
    .pause_slot_en = ci->rx_pause_slot_en,
    .close_multiple = ci->rx_close_multiple,
    .fetch_number = ci->rx_fetch_number,
  };

  rge_reg_wr32 (port->dev, RGE_REG_RX_CONFIG, rc.as_u32);
}

static void
rge_txq_init (vlib_main_t *vm, vnet_dev_tx_queue_t *txq)
{
  vnet_dev_t *dev = txq->port->dev;
  const rge_chip_info_t *ci = rge_get_chip_info (dev);
  rge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
  u64 dma_addr = vnet_dev_get_dma_addr (vm, dev, tq->descs);
  u16 q = txq->queue_id;

  clib_memset (tq->descs, 0, txq->size * sizeof (rge_tx_desc_t));
  tq->descs[txq->size - 1].opts1.eor = 1;
  tq->head = tq->tail = 0;
  tq->ptr_16bit = ci->tx_ptr_16bit;
  tq->ptr_mask = ci->tx_ptr_16bit ? CLIB_U16_MAX : CLIB_I32_MAX;
  tq->tail_reg = ci->tx_tail_reg + q * ci->tx_ptr_stride;
  tq->close_reg = ci->tx_close_reg + q * ci->tx_ptr_stride;

  if (q == 0)
    {
      rge_reg_wr32 (dev, RGE_REG_TX_DESC_ADDR_HI, dma_addr >> 32);
      rge_reg_wr32 (dev, RGE_REG_TX_DESC_ADDR_LO, dma_addr);
    }
  else
    {
      rge_reg_wr32 (dev, RGE_REG_TX_DESC_ADDR_Q1_LO + (q - 1) * 8 + 4, dma_addr >> 32);
      rge_reg_wr32 (dev, RGE_REG_TX_DESC_ADDR_Q1_LO + (q - 1) * 8, dma_addr);
    }
}

static vnet_dev_rv_t
rge_rxq_init (vlib_main_t *vm, vnet_dev_rx_queue_t *rxq)
{
  vnet_dev_t *dev = rxq->port->dev;
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  u64 dma_addr = vnet_dev_get_dma_addr (vm, dev, rq->descs);
  u32 buffer_size = vnet_dev_get_rx_queue_buffer_data_size (vm, rxq);
  u8 bpi = vnet_dev_get_rx_queue_buffer_pool_index (rxq);
  u32 n;

  rq->buffer_size = clib_min (buffer_size, pow2_mask (14));
  rq->head = rq->tail = 0;

  n = vlib_buffer_alloc_from_pool (vm, rq->buffer_indices, rxq->size, bpi);
  if (n != rxq->size)
    {
      if (n)
	vlib_buffer_free (vm, rq->buffer_indices, n);
      log_err (dev, "rx buffer alloc failed (%u of %u)", n, rxq->size);
      return VNET_DEV_ERR_BUFFER_ALLOC_FAIL;
    }

  for (u32 i = 0; i < rxq->size; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, rq->buffer_indices[i]);
      rge_rx_desc_post (rq->descs + i,
			dev->va_dma ? vlib_buffer_get_va (b) : vlib_buffer_get_pa (vm, b),
			rq->buffer_size, i == rxq->size - 1, rge_get_chip_info (dev)->rx_desc_v4);
    }

  rq->tail = rxq->size;

  if (rxq->queue_id == 0)
    {
      rge_reg_wr32 (dev, RGE_REG_RX_DESC_ADDR_HI, dma_addr >> 32);
      rge_reg_wr32 (dev, RGE_REG_RX_DESC_ADDR_LO, dma_addr);
    }
  else
    {
      rge_reg_wr32 (dev, RGE_REG_RX_DESC_ADDR_QN_LO (rxq->queue_id) + 4, dma_addr >> 32);
      rge_reg_wr32 (dev, RGE_REG_RX_DESC_ADDR_QN_LO (rxq->queue_id), dma_addr);
    }
  return VNET_DEV_OK;
}

static void
rge_rxq_release (vlib_main_t *vm, vnet_dev_rx_queue_t *rxq)
{
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  u16 n = rq->tail - rq->head;

  if (n)
    vlib_buffer_free_from_ring_no_next (vm, rq->buffer_indices, rq->head & (rxq->size - 1),
					rxq->size, n);
  rq->head = rq->tail = 0;
}

static void
rge_txq_release (vlib_main_t *vm, vnet_dev_tx_queue_t *txq)
{
  rge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
  u32 n = tq->tail - tq->head;

  if (n)
    vlib_buffer_free_from_ring_no_next (vm, tq->buffer_indices, tq->head & (txq->size - 1),
					txq->size, n);
  tq->head = tq->tail = 0;
}

void
rge_rxq_rdu_ack (vnet_dev_t *dev, u16 queue_id)
{
  if (queue_id == 0)
    rge_reg_wr32 (dev, RGE_REG_ISR0,
		  (rge_reg_isr0_t) { .rx_ok = 1, .rx_err = 1, .rx_desc_unavail = 1 }.as_u32);
  else
    rge_reg_wr8 (dev, RGE_REG_ISRN (queue_id),
		 (rge_reg_isr_queue_t) { .rx_ok = 1, .rx_desc_unavail = 1 }.as_u32);
}

static const vnet_dev_rss_tuple_types_t rge_rss_supported_types = {
  .ip4 = 1,
  .ip4_tcp = 1,
  .ip4_udp = 1,
  .ip6 = 1,
  .ip6_tcp = 1,
  .ip6_udp = 1,
};

static vnet_dev_rv_t
rge_rss_validate (vnet_dev_port_t *port, const vnet_dev_rss_config_t *config)
{
  vnet_dev_rss_config_t merged = port->rss_config;
  vnet_dev_rss_tuple_types_t types;

  if ((config->set_key && config->key_len != RGE_RSS_KEY_SIZE) ||
      (config->set_lut && config->lut_len != RGE_RSS_LUT_SIZE))
    return VNET_DEV_ERR_INVALID_DATA;

  vnet_dev_rss_config_merge (&merged, config);
  if (!vnet_dev_rss_tuple_types (&merged, rge_rss_supported_types, &types))
    return VNET_DEV_ERR_UNSUPPORTED_CONFIG;

  if (config->set_lut)
    for (u32 i = 0; i < RGE_RSS_LUT_SIZE; i++)
      {
	vnet_dev_rx_queue_t *rxq = vnet_dev_get_port_rx_queue_by_id (port, config->lut[i]);

	if (!rxq || !rxq->enabled)
	  return VNET_DEV_ERR_INVALID_VALUE;
      }

  return VNET_DEV_OK;
}

static u32
rge_port_n_rx_queues (vnet_dev_port_t *port)
{
  u32 n = 0;

  foreach_vnet_dev_port_rx_queue (q, port)
    n = clib_max (n, q->queue_id + 1U);

  return n;
}

static u32
rge_port_n_tx_queues (vnet_dev_port_t *port)
{
  u32 n = 0;

  foreach_vnet_dev_port_tx_queue (q, port)
    n = clib_max (n, q->queue_id + 1U);

  return n;
}

static rge_reg_rss_ctrl_t
rge_rss_ctrl (vnet_dev_port_t *port, const vnet_dev_rss_config_t *config)
{
  vnet_dev_rss_tuple_types_t t;
  u32 n_queues = rge_port_n_rx_queues (port);

  if (!vnet_dev_rss_tuple_types (config, rge_rss_supported_types, &t))
    t = rge_rss_supported_types;

  return (rge_reg_rss_ctrl_t) {
    .ipv4 = t.ip4,
    .ipv4_tcp = t.ip4_tcp,
    .ipv4_udp = t.ip4_udp,
    .ipv6 = t.ip6,
    .ipv6_tcp = t.ip6_tcp,
    .ipv6_udp = t.ip6_udp,
    .indir_tbl_bits = min_log2 (RGE_RSS_LUT_SIZE),
    .rx_queue_bits = max_log2 (n_queues),
  };
}

static void
rge_rss_apply (vnet_dev_port_t *port, const vnet_dev_rss_config_t *config)
{
  vnet_dev_t *dev = port->dev;

  if (config->set_key)
    for (u32 i = 0; i < RGE_RSS_KEY_SIZE; i += 4)
      rge_reg_wr32 (dev, RGE_REG_RSS_KEY + i, *(u32u *) (config->key + i));

  if (config->set_lut)
    for (u32 i = 0; i < RGE_RSS_LUT_SIZE; i += 4)
      rge_reg_wr32 (dev, RGE_REG_RSS_INDIR_TBL + i,
		    config->lut[i] | config->lut[i + 1] << 8 | config->lut[i + 2] << 16 |
		      (u32) config->lut[i + 3] << 24);
}

static void
rge_rss_start (vnet_dev_port_t *port)
{
  vnet_dev_rss_config_t config = port->rss_config;
  u16 queue_ids[RGE_RSS_LUT_SIZE];
  u32 n_queues = 0;

  foreach_vnet_dev_port_rx_queue (q, port)
    if (q->enabled)
      queue_ids[n_queues++] = q->queue_id;

  if (config.set_lut && rge_rss_validate (port, &config) != VNET_DEV_OK)
    config.set_lut = 0;

  if (!config.set_lut)
    {
      for (u32 i = 0; i < RGE_RSS_LUT_SIZE; i++)
	config.lut[i] = queue_ids[i % n_queues];
      config.set_lut = 1;
    }

  rge_rss_apply (port, &config);
  rge_reg_wr32 (port->dev, RGE_REG_RSS_CTRL, rge_rss_ctrl (port, &config).as_u32);
}

static void
rge_rx_irq_apply (vnet_dev_port_t *port, vnet_dev_rx_queue_t *target, int override)
{
  vnet_dev_t *dev = port->dev;

  foreach_vnet_dev_port_rx_queue (q, port)
    {
      int is_intr = q->interrupt_mode;

      if (override >= 0 && (target == 0 || target == q))
	is_intr = override;

      if (q->queue_id == 0)
	rge_reg_wr32 (dev, RGE_REG_IMR0,
		      (rge_reg_isr0_t) { .rx_ok = is_intr, .rx_desc_unavail = is_intr }.as_u32);
      else
	rge_reg_wr16 (
	  dev, RGE_REG_IMRN (q->queue_id),
	  (rge_reg_isr_queue_t) { .rx_ok = is_intr, .rx_desc_unavail = is_intr }.as_u32);
    }
}

static void
rge_rx_irq_disable (vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;

  rge_reg_wr32 (dev, RGE_REG_IMR0, 0);
  for (u32 q = 1; q < rge_get_chip_info (dev)->max_rx_queues; q++)
    rge_reg_wr16 (dev, RGE_REG_IMRN (q), 0);
}

/* MSI-X vector N signals RX queue N */
static void
rge_msix_handler (vlib_main_t *vm, vnet_dev_t *dev, u16 line)
{
  vnet_dev_port_t *port = vnet_dev_get_port_by_id (dev, 0);
  vnet_dev_rx_queue_t *rxq;

  if (line == 0)
    rge_reg_wr32 (dev, RGE_REG_ISR0,
		  (rge_reg_isr0_t) { .rx_ok = 1, .rx_err = 1, .rx_desc_unavail = 1 }.as_u32);
  else
    rge_reg_wr8 (dev, RGE_REG_ISRN (line),
		 (rge_reg_isr_queue_t) { .rx_ok = 1, .rx_desc_unavail = 1 }.as_u32);

  if (!port || !port->interfaces || !port->rx_node_assigned)
    return;

  rxq = vnet_dev_get_port_rx_queue_by_id (port, line);
  if (rxq && rxq->interrupt_mode)
    vlib_node_set_interrupt_pending (vlib_get_main_by_index (rxq->rx_thread_index),
				     vnet_dev_get_port_rx_node_index (port));
}

vnet_dev_rv_t
rge_port_init (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  rge_port_t *rp = vnet_dev_get_port_data (port);
  u16 n_vectors = rge_get_chip_info (dev)->max_rx_queues;
  vnet_dev_rv_t rv;

  rv = rge_port_counters_init (vm, port);
  if (rv != VNET_DEV_OK)
    return rv;

  if (port->attr.caps.interrupt_mode)
    {
      rv = vnet_dev_pci_msix_add_handler (vm, dev, rge_msix_handler, 0, n_vectors);
      if (rv != VNET_DEV_OK)
	return rv;

      rp->irq_registered = 1;

      rv = vnet_dev_pci_msix_enable (vm, dev, 0, n_vectors);
      if (rv != VNET_DEV_OK)
	return rv;
    }

  return VNET_DEV_OK;
}

void
rge_port_deinit (vlib_main_t *vm, vnet_dev_port_t *port)
{
  rge_port_t *rp = vnet_dev_get_port_data (port);
  u16 n_vectors = rge_get_chip_info (port->dev)->max_rx_queues;
  vnet_dev_rv_t rv;

  if (!rp->irq_registered)
    return;

  rv = vnet_dev_pci_msix_disable (vm, port->dev, 0, n_vectors);
  if (rv == VNET_DEV_OK)
    rv = vnet_dev_pci_msix_remove_handler (vm, port->dev, 0, n_vectors);

  if (rv != VNET_DEV_OK)
    log_err (port->dev, "RX interrupt cleanup failed: %U", format_vnet_dev_rv, rv);
  else
    rp->irq_registered = 0;
}

vnet_dev_rv_t
rge_port_start (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  rge_port_t *rp = vnet_dev_get_port_data (port);
  const rge_chip_info_t *ci = rge_get_chip_info (dev);
  rge_reg_q_num_ctrl_t qn;
  rge_reg_chip_cmd_t cmd;
  rge_reg_ppsw_t ppsw;
  rge_reg_cplus_cmd_t cplus;
  vnet_dev_rv_t rv;

  log_debug (dev, "port %u", port->port_id);

  rv = rge_phy_power_up (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = rge_ephy_config (vm, dev);
  if (rv != VNET_DEV_OK)
    goto error;

  rv = rge_phy_config (vm, dev);
  if (rv != VNET_DEV_OK)
    goto error;

  /* restarting autonegotiation disables TX and RX, do it before enabling them */
  rv = rge_phy_set_link (vm, dev, rp->link_speed);
  if (rv != VNET_DEV_OK)
    goto error;

  rge_hw_config (vm, dev);
  rge_set_hw_addr (dev, &port->primary_hw_addr);

  foreach_vnet_dev_port_tx_queue (txq, port)
    rge_txq_init (vm, txq);

  rge_cfg_unlock (dev);
  rge_mac_ocp_modify (dev, 0xe614, ci->tx_tag_num > 7 ? 0x0f00 : 0x0700, ci->tx_tag_num << 8);
  rge_reg_wr8 (dev, RGE_REG_TDFNR, RGE_TDFNR);
  rge_cfg_lock (dev);

  rge_mac_ocp_modify (dev, 0xe63e, 0x0c00, max_log2 (rge_port_n_tx_queues (port)) << 10);

  foreach_vnet_dev_port_rx_queue (rxq, port)
    {
      rv = rge_rxq_init (vm, rxq);
      if (rv != VNET_DEV_OK)
	goto error;
    }

  rge_reg_wr16 (dev, RGE_REG_RX_MAX_SIZE, port->max_rx_frame_size);

  rge_cfg_unlock (dev);
  if (port->attr.caps.rss)
    rge_rss_start (port);
  else
    rge_reg_wr32 (dev, RGE_REG_RSS_CTRL, 0);

  qn.as_u32 = rge_reg_rd16 (dev, RGE_REG_Q_NUM_CTRL);
  qn.rx_q_num = max_log2 (rge_port_n_rx_queues (port));
  rge_reg_wr16 (dev, RGE_REG_Q_NUM_CTRL, qn.as_u32);

  ppsw.as_u32 = rge_reg_rd8 (dev, RGE_REG_PPSW);
  ppsw.rxdv_gate = 0;
  rge_reg_wr8 (dev, RGE_REG_PPSW, ppsw.as_u32);

  rge_set_rx_config (port);
  cplus.as_u32 = rge_reg_rd16 (dev, RGE_REG_CPLUS_CMD);
  cplus.rx_chksum = 1;
  cplus.rx_vlan = 0;
  rge_reg_wr16 (dev, RGE_REG_CPLUS_CMD, cplus.as_u32);
  rge_reg_wr32 (dev, RGE_REG_MAR0, ~0U);
  rge_reg_wr32 (dev, RGE_REG_MAR4, ~0U);
  rge_cfg_lock (dev);

  cmd.as_u32 = rge_reg_rd8 (dev, RGE_REG_CHIP_CMD);
  cmd.tx_enable = cmd.rx_enable = 1;
  rge_reg_wr8 (dev, RGE_REG_CHIP_CMD, cmd.as_u32);

  rge_port_counters_start (vm, port);

  if (port->attr.caps.interrupt_mode)
    {
      foreach_vnet_dev_port_rx_queue (q, port)
	vnet_dev_pci_msix_set_polling_thread (vm, dev, q->queue_id, q->rx_thread_index);
      rge_rx_irq_apply (port, 0, -1);
    }

  vnet_dev_poll_port_add (vm, port, 1, rge_port_status_poll);
  vnet_dev_poll_port_add (vm, port, 3, rge_port_counter_poll);
  return VNET_DEV_OK;

error:
  rge_nic_reset (vm, dev);
  foreach_vnet_dev_port_rx_queue (rxq, port)
    rge_rxq_release (vm, rxq);
  rge_phy_power_down (vm, dev);
  return rv;
}

void
rge_port_stop (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;

  log_debug (dev, "port %u", port->port_id);

  vnet_dev_poll_port_remove (vm, port, rge_port_status_poll);
  vnet_dev_poll_port_remove (vm, port, rge_port_counter_poll);

  if (port->attr.caps.interrupt_mode)
    rge_rx_irq_disable (port);

  rge_nic_reset (vm, dev);

  foreach_vnet_dev_port_rx_queue (rxq, port)
    rge_rxq_release (vm, rxq);

  foreach_vnet_dev_port_tx_queue (txq, port)
    rge_txq_release (vm, txq);

  rge_phy_power_down (vm, dev);
}

vnet_dev_rv_t
rge_port_cfg_change_validate (vlib_main_t *vm, vnet_dev_port_t *port,
			      vnet_dev_port_cfg_change_req_t *req)
{
  switch (req->type)
    {
    case VNET_DEV_PORT_CFG_MAX_RX_FRAME_SIZE:
      return port->started ? VNET_DEV_ERR_PORT_STARTED : VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_SET_LINK_SPEED:
      if (req->link_speed == 0 ||
	  (port->attr.speed_caps & vnet_hw_if_speed_from_kbps (req->link_speed)))
	return VNET_DEV_OK;
      return VNET_DEV_ERR_NOT_SUPPORTED;

    case VNET_DEV_PORT_CFG_SET_RSS_CONFIG:
      if (port->attr.caps.rss)
	return rge_rss_validate (port, &req->rss_config);
      return VNET_DEV_ERR_NOT_SUPPORTED;

    case VNET_DEV_PORT_CFG_RXQ_INTR_MODE_ENABLE:
    case VNET_DEV_PORT_CFG_RXQ_INTR_MODE_DISABLE:
      if (port->attr.caps.interrupt_mode)
	return VNET_DEV_OK;
      return VNET_DEV_ERR_NOT_SUPPORTED;

    case VNET_DEV_PORT_CFG_PROMISC_MODE:
    case VNET_DEV_PORT_CFG_CHANGE_PRIMARY_HW_ADDR:
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_ADD_SECONDARY_HW_ADDR:
    case VNET_DEV_PORT_CFG_REMOVE_SECONDARY_HW_ADDR:
      /* all multicast is accepted, there is no unicast filter table */
      if (ethernet_address_cast (req->addr.eth_mac))
	return VNET_DEV_OK;
      return VNET_DEV_ERR_NOT_SUPPORTED;

    default:
      return VNET_DEV_ERR_NOT_SUPPORTED;
    }
}

vnet_dev_rv_t
rge_port_cfg_change (vlib_main_t *vm, vnet_dev_port_t *port, vnet_dev_port_cfg_change_req_t *req)
{
  vnet_dev_t *dev = port->dev;
  rge_port_t *rp = vnet_dev_get_port_data (port);
  rge_reg_rx_config_t rc;

  switch (req->type)
    {
    case VNET_DEV_PORT_CFG_MAX_RX_FRAME_SIZE:
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_SET_LINK_SPEED:
      rp->link_speed = req->link_speed;
      if (port->started)
	return rge_phy_set_link (vm, dev, rp->link_speed);
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_SET_RSS_CONFIG:
      if (port->started)
	{
	  vnet_dev_rss_config_t config = port->rss_config;

	  vnet_dev_rss_config_merge (&config, &req->rss_config);
	  rge_cfg_unlock (dev);
	  rge_rss_apply (port, &req->rss_config);
	  rge_reg_wr32 (dev, RGE_REG_RSS_CTRL, rge_rss_ctrl (port, &config).as_u32);
	  rge_cfg_lock (dev);
	}
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_RXQ_INTR_MODE_ENABLE:
    case VNET_DEV_PORT_CFG_RXQ_INTR_MODE_DISABLE:
      if (port->started)
	{
	  vnet_dev_rx_queue_t *rxq = 0;

	  if (!req->all_queues)
	    rxq = vnet_dev_get_port_rx_queue_by_id (port, req->queue_id);

	  rge_rx_irq_apply (port, rxq, req->type == VNET_DEV_PORT_CFG_RXQ_INTR_MODE_ENABLE);
	}
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_PROMISC_MODE:
      rc.as_u32 = rge_reg_rd32 (dev, RGE_REG_RX_CONFIG);
      rc.accept_all_phys = req->promisc;
      rge_reg_wr32 (dev, RGE_REG_RX_CONFIG, rc.as_u32);
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_CHANGE_PRIMARY_HW_ADDR:
      rge_set_hw_addr (dev, &req->addr);
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_ADD_SECONDARY_HW_ADDR:
    case VNET_DEV_PORT_CFG_REMOVE_SECONDARY_HW_ADDR:
      return VNET_DEV_OK;

    default:
      return VNET_DEV_ERR_NOT_SUPPORTED;
    }
}
