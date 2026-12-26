/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025-2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vppinfra/ring.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <ixge.h>
#include <vnet/ethernet/ethernet.h>

VLIB_REGISTER_LOG_CLASS (ixge_log, static) = {
  .class_name = "ixge",
  .subclass_name = "port",
};

#define IXGE_TX_PB_SIZE_KB	 160
#define IXGE_TX_PB_MAX_PACKET_KB 10

static const u32 ixge_link_speeds[2][4] = {
  /* standard speeds */
  { 0, 100000, 1000000, 10000000 },
  /* LINKS.speed_non_std is set */
  { 0, 5000000, 0, 2500000 },
};

static void
ixge_port_link_poll (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  ixge_device_t *id = vnet_dev_get_data (dev);
  vnet_dev_port_state_changes_t changes = {};
  ixge_reg_links_t links;
  u32 speed = 0;

  ixge_reg_rd (dev, IXGE_REG_LINKS, &links.as_u32);

  if (id->config.has_non_std_speeds == 0)
    links.speed_non_std = 0;

  if (id->config.link->poll && !id->config.link->poll (vm, dev))
    links.link_up = 0;

  if (links.link_up)
    {
      speed = ixge_link_speeds[links.speed_non_std][links.speed];

      if (speed == 0)
	log_warn (dev, "unknown link speed (speed %u speed_non_std %u)", links.speed,
		  links.speed_non_std);
    }

  if (port->link_up != links.link_up)
    {
      changes.change.link_state = 1;
      changes.link_state = links.link_up;
      /* only full duplex is supported */
      changes.change.link_duplex = 1;
      changes.full_duplex = 1;
    }

  if (port->speed != speed)
    {
      changes.change.link_speed = 1;
      changes.link_speed = speed;
    }

  if (changes.change.any)
    {
      log_debug (dev, "%U", format_ixge_reg_read, IXGE_REG_LINKS, links.as_u32);
      vnet_dev_port_state_change (vm, port, changes);
    }
}

static const vnet_dev_rss_tuple_types_t ixge_rss_supported_types = {
  .ip4 = 1,
  .ip4_tcp = 1,
  .ip4_udp = 1,
  .ip6 = 1,
  .ip6_tcp = 1,
  .ip6_udp = 1,
};

static vnet_dev_rv_t
ixge_rss_validate (vnet_dev_port_t *port, const vnet_dev_rss_config_t *config)
{
  vnet_dev_rss_config_t merged = port->rss_config;
  vnet_dev_rss_tuple_types_t types;

  if ((config->set_key && config->key_len != IXGE_RSS_KEY_SIZE) ||
      (config->set_lut && config->lut_len != IXGE_RSS_LUT_SIZE))
    return VNET_DEV_ERR_INVALID_DATA;

  vnet_dev_rss_config_merge (&merged, config);
  if (!vnet_dev_rss_tuple_types (&merged, ixge_rss_supported_types, &types))
    return VNET_DEV_ERR_UNSUPPORTED_CONFIG;

  if (config->set_lut)
    for (u32 i = 0; i < IXGE_RSS_LUT_SIZE; i++)
      {
	vnet_dev_rx_queue_t *rxq = vnet_dev_get_port_rx_queue_by_id (port, config->lut[i]);

	if (!rxq || !rxq->enabled)
	  return VNET_DEV_ERR_INVALID_VALUE;
      }

  return VNET_DEV_OK;
}

static ixge_reg_mrqc_t
ixge_rss_mrqc (const vnet_dev_rss_config_t *config)
{
  vnet_dev_rss_tuple_types_t t;

  if (!vnet_dev_rss_tuple_types (config, ixge_rss_supported_types, &t))
    t = ixge_rss_supported_types;

  return (ixge_reg_mrqc_t) {
    .mrqe = 1, /* RSS */
    .ipv4 = t.ip4,
    .ipv4_tcp = t.ip4_tcp,
    .ipv4_udp = t.ip4_udp,
    .ipv6 = t.ip6,
    .ipv6_tcp = t.ip6_tcp,
    .ipv6_udp = t.ip6_udp,
  };
}

static void
ixge_rss_apply (vnet_dev_port_t *port, const vnet_dev_rss_config_t *config)
{
  vnet_dev_t *dev = port->dev;
  ixge_device_t *id = vnet_dev_get_data (dev);
  const u32 n_regs = IXGE_RSS_LUT_SIZE / 4;

  if (config->set_key)
    for (u32 i = 0; i < IXGE_RSS_KEY_SIZE / 4; i++)
      ixge_reg_wr (dev, IXGE_REG_RSSRK (i), *(u32u *) (config->key + i * 4));

  if (!config->set_lut)
    return;

  for (u32 i = 0; i < n_regs; i++)
    {
      const u16 *e = config->lut + i * 4;
      u32 val = e[0] | e[1] << 8 | e[2] << 16 | (u32) e[3] << 24;

      ixge_reg_wr (dev, IXGE_REG_RETA (i), val);

      /* the hardware table has 512 entries, repeat ours to fill it */
      if (id->config.has_ereta)
	for (u32 j = 0; j < 3; j++)
	  ixge_reg_wr (dev, IXGE_REG_ERETA (j * n_regs + i), val);
    }
}

static void
ixge_rss_start (vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  vnet_dev_rss_config_t config = port->rss_config;
  u16 queue_ids[IXGE_RSS_LUT_SIZE];
  u32 n_queues = 0;
  ixge_reg_rxcsum_t rxcsum;

  foreach_vnet_dev_port_rx_queue (q, port)
    if (q->enabled && n_queues < ARRAY_LEN (queue_ids))
      queue_ids[n_queues++] = q->queue_id;

  if (n_queues == 0)
    return;

  if (config.set_lut && ixge_rss_validate (port, &config) != VNET_DEV_OK)
    config.set_lut = 0;

  if (!config.set_lut)
    {
      for (u32 i = 0; i < IXGE_RSS_LUT_SIZE; i++)
	config.lut[i] = queue_ids[i % n_queues];

      config.set_lut = 1;
    }

  ixge_rss_apply (port, &config);

  /* the descriptor carries either the RSS hash or the packet checksum */
  ixge_reg_rd (dev, IXGE_REG_RXCSUM, &rxcsum.as_u32);
  rxcsum.pcsd = 1;
  ixge_reg_wr (dev, IXGE_REG_RXCSUM, rxcsum.as_u32);
  ixge_reg_wr (dev, IXGE_REG_MRQC, ixge_rss_mrqc (&config).as_u32);
}

vnet_dev_rv_t
ixge_port_init (vlib_main_t *vm, vnet_dev_port_t *port)
{
  log_debug (port->dev, "port %u", port->port_id);
  ixge_port_counters_init (vm, port);
  return VNET_DEV_OK;
}

static void
ixge_set_hw_addr (vnet_dev_t *dev, u32 slot, const u8 *mac)
{
  ixge_receive_addr_t ra = {};

  if (mac)
    {
      clib_memcpy (ra.hw_addr, mac, sizeof (ra.hw_addr));
      ra.av = 1;
    }

  ixge_reg_wr (dev, IXGE_REG_RAL (slot), ra.ral);
  ixge_reg_wr (dev, IXGE_REG_RAH (slot), ra.rah);
}

static u32
ixge_find_hw_addr (vnet_dev_t *dev, const u8 *mac, u32 *free_slot)
{
  ixge_receive_addr_t ra;

  *free_slot = ~0;

  for (u32 i = 0; i < IXGE_N_RECEIVE_ADDR; i++)
    {
      ixge_reg_rd (dev, IXGE_REG_RAL (i), &ra.ral);
      ixge_reg_rd (dev, IXGE_REG_RAH (i), &ra.rah);

      if (ra.av && memcmp (ra.hw_addr, mac, sizeof (ra.hw_addr)) == 0)
	return i;

      /* slot 0 is for the primary address */
      if (ra.av == 0 && i > 0 && *free_slot == ~0)
	*free_slot = i;
    }

  return ~0;
}

/* The receive path has to be empty while the receiver is switched on or off,
 * the security block in front of it can be told to stop passing packets */
static vnet_dev_rv_t
ixge_set_rx_enable (vlib_main_t *vm, vnet_dev_t *dev, int enable)
{
  ixge_reg_secrxctrl_t secrxctrl;
  ixge_reg_secrxstat_t rdy = { .secrx_rdy = 1 };
  ixge_reg_rxctrl_t rxctrl;
  vnet_dev_rv_t rv = VNET_DEV_OK;

  ixge_reg_rd (dev, IXGE_REG_SECRXCTRL, &secrxctrl.as_u32);
  secrxctrl.rx_dis = 1;
  ixge_reg_wr (dev, IXGE_REG_SECRXCTRL, secrxctrl.as_u32);

  if (!ixge_reg_poll (vm, dev, IXGE_REG_SECRXSTAT, rdy.as_u32, rdy.as_u32, 1e-5, 1e-2))
    {
      log_err (dev, "receive path did not drain");
      rv = VNET_DEV_ERR_TIMEOUT;
    }

  ixge_reg_rd (dev, IXGE_REG_RXCTRL, &rxctrl.as_u32);
  rxctrl.rx_enable = enable;
  ixge_reg_wr (dev, IXGE_REG_RXCTRL, rxctrl.as_u32);

  secrxctrl.rx_dis = 0;
  ixge_reg_wr (dev, IXGE_REG_SECRXCTRL, secrxctrl.as_u32);
  return rv;
}

static void
ixge_port_mac_config (vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  ixge_device_t *id = vnet_dev_get_data (dev);
  ixge_reg_hlreg0_t hlreg0;
  ixge_reg_maxfrs_t maxfrs;
  ixge_reg_vlnctrl_t vlnctrl;
  ixge_reg_fctrl_t fctrl = {
    .bcast_accept_mode = 1,
    .mc_promisc_ena = 1,
    .uc_promisc_ena = port->promisc,
  };

  /* single traffic class owns the whole packet buffer */
  for (u32 i = 0; i < IXGE_N_PACKET_BUFFERS; i++)
    {
      ixge_reg_pbsize_t rx = { .size_kb = i ? 0 : id->config.rx_pb_size_kb };
      ixge_reg_pbsize_t tx = { .size_kb = i ? 0 : IXGE_TX_PB_SIZE_KB };
      u32 thresh = i ? 0 : IXGE_TX_PB_SIZE_KB - IXGE_TX_PB_MAX_PACKET_KB;

      ixge_reg_wr (dev, IXGE_REG_RXPBSIZE (i), rx.as_u32);
      ixge_reg_wr (dev, IXGE_REG_TXPBSIZE (i), tx.as_u32);
      ixge_reg_wr (dev, IXGE_REG_TXPBTHRESH (i), thresh);
    }

  ixge_reg_rd (dev, IXGE_REG_HLREG0, &hlreg0.as_u32);
  hlreg0.tx_crc_ena = 1;
  hlreg0.rx_crc_strip = 1;
  hlreg0.tx_pad_ena = 1;
  /* max frame size is honored only when jumbo frames are enabled */
  hlreg0.jumbo_ena = 1;
  hlreg0.loopback = 0;
  ixge_reg_wr (dev, IXGE_REG_HLREG0, hlreg0.as_u32);

  if (id->config.set_dma_crc_strip)
    {
      ixge_reg_rdrxctl_t rdrxctl;

      ixge_reg_rd (dev, IXGE_REG_RDRXCTL, &rdrxctl.as_u32);
      rdrxctl.crc_strip = 1;
      ixge_reg_wr (dev, IXGE_REG_RDRXCTL, rdrxctl.as_u32);
    }

  ixge_reg_rd (dev, IXGE_REG_MAXFRS, &maxfrs.as_u32);
  maxfrs.max_frame_size = port->max_rx_frame_size;
  ixge_reg_wr (dev, IXGE_REG_MAXFRS, maxfrs.as_u32);

  /* no flow control */
  ixge_reg_wr (dev, IXGE_REG_FCCFG, 0);
  ixge_reg_wr (dev, IXGE_REG_MFLCN, (ixge_reg_mflcn_t) { .discard_pause_frames = 1 }.as_u32);

  ixge_reg_rd (dev, IXGE_REG_VLNCTRL, &vlnctrl.as_u32);
  vlnctrl.vlan_filter_ena = 0;
  ixge_reg_wr (dev, IXGE_REG_VLNCTRL, vlnctrl.as_u32);

  ixge_reg_wr (dev, IXGE_REG_FCTRL, fctrl.as_u32);
}

static vnet_dev_rv_t
ixge_rx_queue_start (vlib_main_t *vm, vnet_dev_rx_queue_t *rxq)
{
  vnet_dev_t *dev = rxq->port->dev;
  ixge_device_t *id = vnet_dev_get_data (dev);
  ixge_rxq_t *iq = vnet_dev_get_rx_queue_data (rxq);
  u32 buf_size = vnet_dev_get_rx_queue_buffer_data_size (vm, rxq);
  u16 q = rxq->queue_id;
  u64 dma_addr = vnet_dev_get_dma_addr (vm, dev, iq->descs);
  ixge_reg_rxdctl_t rxdctl = { .enable = 1 };
  ixge_reg_srrctl_t srrctl = {
    .drop_en = 1,
    .desc_type = 1, /* advanced, one buffer */
    .bsizepacket = clib_min (buf_size / 1024, 16),
  };

  if (buf_size < 1024)
    {
      log_err (dev, "rx buffer data size %u is too small (min 1024)", buf_size);
      return VNET_DEV_ERR_BUFFER_ALLOC_FAIL;
    }

  iq->head = 0;
  iq->reg_rdt = (u32 *) ((u8 *) id->bar0 + IXGE_REG_RDT (q));
  iq->tail =
    ixge_rxq_refill_no_wrap (vm, iq->buffer_indices, iq->descs, rxq->size - IXGE_RXQ_REFILL_BATCH,
			     vnet_dev_get_rx_queue_buffer_pool_index (rxq), dev->va_dma);

  if (iq->tail == 0)
    return VNET_DEV_ERR_BUFFER_ALLOC_FAIL;

  ixge_reg_wr (dev, IXGE_REG_RDBAL (q), dma_addr);
  ixge_reg_wr (dev, IXGE_REG_RDBAH (q), dma_addr >> 32);
  ixge_reg_wr (dev, IXGE_REG_RDLEN (q), rxq->size * sizeof (ixge_rx_desc_t));
  ixge_reg_wr (dev, IXGE_REG_RDH (q), 0);
  ixge_reg_wr (dev, IXGE_REG_RDT (q), 0);
  ixge_reg_wr (dev, IXGE_REG_SRRCTL (q), srrctl.as_u32);
  ixge_reg_wr (dev, IXGE_REG_RXDCTL (q), rxdctl.as_u32);

  if (!ixge_reg_poll (vm, dev, IXGE_REG_RXDCTL (q), rxdctl.as_u32, rxdctl.as_u32, 1e-5, 1e-2))
    {
      log_err (dev, "rx queue %u failed to start", q);
      return VNET_DEV_ERR_TIMEOUT;
    }

  __atomic_store_n (iq->reg_rdt, iq->tail, __ATOMIC_RELEASE);
  return VNET_DEV_OK;
}

static vnet_dev_rv_t
ixge_tx_queue_start (vlib_main_t *vm, vnet_dev_tx_queue_t *txq)
{
  vnet_dev_t *dev = txq->port->dev;
  ixge_device_t *id = vnet_dev_get_data (dev);
  ixge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
  u16 q = txq->queue_id;
  u64 dma_addr = vnet_dev_get_dma_addr (vm, dev, tq->descs);
  ixge_reg_txdctl_t enable = { .enable = 1 };
  ixge_reg_txdctl_t txdctl = {
    .pthresh = 32,
    .hthresh = 1,
    .enable = 1,
  };

  tq->head = tq->tail = 0;
  tq->reg_tdt = (u32 *) ((u8 *) id->bar0 + IXGE_REG_TDT (q));

  ixge_reg_wr (dev, IXGE_REG_TDBAL (q), dma_addr);
  ixge_reg_wr (dev, IXGE_REG_TDBAH (q), dma_addr >> 32);
  ixge_reg_wr (dev, IXGE_REG_TDLEN (q), txq->size * sizeof (ixge_tx_desc_t));
  ixge_reg_wr (dev, IXGE_REG_TDH (q), 0);
  ixge_reg_wr (dev, IXGE_REG_TDT (q), 0);
  ixge_reg_wr (dev, IXGE_REG_TXDCTL (q), txdctl.as_u32);

  if (!ixge_reg_poll (vm, dev, IXGE_REG_TXDCTL (q), enable.as_u32, enable.as_u32, 1e-5, 1e-2))
    {
      log_err (dev, "tx queue %u failed to start", q);
      return VNET_DEV_ERR_TIMEOUT;
    }

  return VNET_DEV_OK;
}

static void
ixge_port_stop_queues (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  ixge_reg_rxdctl_t rx_ena = { .enable = 1 };
  ixge_reg_txdctl_t tx_ena = { .enable = 1 };

  foreach_vnet_dev_port_rx_queue (rxq, port)
    {
      ixge_reg_rxdctl_t rxdctl;

      ixge_reg_rd (dev, IXGE_REG_RXDCTL (rxq->queue_id), &rxdctl.as_u32);
      rxdctl.enable = 0;
      ixge_reg_wr (dev, IXGE_REG_RXDCTL (rxq->queue_id), rxdctl.as_u32);
    }

  foreach_vnet_dev_port_rx_queue (rxq, port)
    if (!ixge_reg_poll (vm, dev, IXGE_REG_RXDCTL (rxq->queue_id), rx_ena.as_u32, 0, 1e-5, 1e-2))
      log_err (dev, "rx queue %u failed to stop", rxq->queue_id);

  ixge_set_rx_enable (vm, dev, 0);

  foreach_vnet_dev_port_tx_queue (txq, port)
    {
      ixge_reg_txdctl_t txdctl;

      ixge_reg_rd (dev, IXGE_REG_TXDCTL (txq->queue_id), &txdctl.as_u32);
      txdctl.enable = 0;
      ixge_reg_wr (dev, IXGE_REG_TXDCTL (txq->queue_id), txdctl.as_u32);
    }

  foreach_vnet_dev_port_tx_queue (txq, port)
    if (!ixge_reg_poll (vm, dev, IXGE_REG_TXDCTL (txq->queue_id), tx_ena.as_u32, 0, 1e-5, 1e-2))
      log_err (dev, "tx queue %u failed to stop", txq->queue_id);

  ixge_reg_wr (dev, IXGE_REG_DMATXCTL, 0);

  foreach_vnet_dev_port_rx_queue (rxq, port)
    {
      ixge_rxq_t *iq = vnet_dev_get_rx_queue_data (rxq);
      u16 n_buffers = iq->tail - iq->head;

      if (n_buffers)
	vlib_buffer_free_from_ring_no_next (vm, iq->buffer_indices, iq->head & (rxq->size - 1),
					    rxq->size, n_buffers);

      iq->head = iq->tail = 0;
    }

  foreach_vnet_dev_port_tx_queue (txq, port)
    {
      ixge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
      u16 n_buffers = tq->tail - tq->head;

      if (n_buffers)
	vlib_buffer_free_from_ring_no_next (vm, tq->buffer_indices, tq->head & (txq->size - 1),
					    txq->size, n_buffers);

      tq->head = tq->tail = 0;
      clib_ring_reset (tq->rs_slots);
    }
}

vnet_dev_rv_t
ixge_port_start (vlib_main_t *vm, vnet_dev_port_t *port)
{
  ixge_device_t *id = vnet_dev_get_data (port->dev);
  vnet_dev_t *dev = port->dev;
  vnet_dev_rv_t rv;

  log_debug (dev, "port %u", port->port_id);

  ixge_set_hw_addr (dev, 0, port->primary_hw_addr.eth_mac);
  ixge_port_mac_config (port);
  ixge_rss_start (port);

  ixge_reg_wr (dev, IXGE_REG_DMATXCTL, (ixge_reg_dmatxctl_t) { .tx_enable = 1 }.as_u32);

  foreach_vnet_dev_port_tx_queue (txq, port)
    {
      rv = ixge_tx_queue_start (vm, txq);
      if (rv != VNET_DEV_OK)
	return rv;
    }

  foreach_vnet_dev_port_rx_queue (rxq, port)
    {
      rv = ixge_rx_queue_start (vm, rxq);
      if (rv != VNET_DEV_OK)
	return rv;
    }

  rv = ixge_set_rx_enable (vm, dev, 1);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = id->config.link->start (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  vnet_dev_poll_port_add (vm, port, 3, ixge_port_counter_poll);
  vnet_dev_poll_port_add (vm, port, 1, ixge_port_link_poll);
  return VNET_DEV_OK;
}

void
ixge_port_stop (vlib_main_t *vm, vnet_dev_port_t *port)
{
  ixge_device_t *id = vnet_dev_get_data (port->dev);

  log_debug (port->dev, "port %u", port->port_id);

  vnet_dev_poll_port_remove (vm, port, ixge_port_link_poll);
  vnet_dev_poll_port_remove (vm, port, ixge_port_counter_poll);

  ixge_port_stop_queues (vm, port);

  /* link partner has to see link down */
  id->config.link->stop (vm, port->dev);
}

static void
ixge_set_promisc_mode (vnet_dev_port_t *port, int enabled)
{
  vnet_dev_t *dev = port->dev;
  ixge_reg_fctrl_t fctrl;

  ixge_reg_rd (dev, IXGE_REG_FCTRL, &fctrl.as_u32);
  fctrl.uc_promisc_ena = enabled;
  ixge_reg_wr (dev, IXGE_REG_FCTRL, fctrl.as_u32);
}

static vnet_dev_rv_t
ixge_add_secondary_hw_addr (vnet_dev_port_t *port, const vnet_dev_hw_addr_t *hw_addr)
{
  vnet_dev_t *dev = port->dev;
  u32 free_slot;

  /* all multicast is accepted, it does not need a slot */
  if (ethernet_address_cast (hw_addr->eth_mac))
    return VNET_DEV_OK;

  if (ixge_find_hw_addr (dev, hw_addr->eth_mac, &free_slot) != ~0)
    {
      log_err (dev, "address %U already exists in table", format_ethernet_address,
	       hw_addr->eth_mac);
      return VNET_DEV_ERR_ALREADY_EXISTS;
    }

  if (free_slot == ~0)
    {
      log_err (dev, "failed to add secondary hw addr %U, table full", format_ethernet_address,
	       hw_addr->eth_mac);
      return VNET_DEV_ERR_RESOURCE_NOT_AVAILABLE;
    }

  ixge_set_hw_addr (dev, free_slot, hw_addr->eth_mac);
  log_debug (dev, "receive addr table:\n%U", format_ixge_receive_addr_table, dev);
  return VNET_DEV_OK;
}

static vnet_dev_rv_t
ixge_remove_secondary_hw_addr (vnet_dev_port_t *port, const vnet_dev_hw_addr_t *hw_addr)
{
  vnet_dev_t *dev = port->dev;
  u32 slot, free_slot;

  if (ethernet_address_cast (hw_addr->eth_mac))
    return VNET_DEV_OK;

  slot = ixge_find_hw_addr (dev, hw_addr->eth_mac, &free_slot);

  if (slot == 0 || slot == ~0)
    {
      log_err (dev, "failed to remove secondary hw addr %U, not found", format_ethernet_address,
	       hw_addr->eth_mac);
      return VNET_DEV_ERR_NOT_FOUND;
    }

  ixge_set_hw_addr (dev, slot, 0);
  log_debug (dev, "receive addr table:\n%U", format_ixge_receive_addr_table, dev);
  return VNET_DEV_OK;
}

vnet_dev_rv_t
ixge_port_cfg_change_validate (vlib_main_t *vm __clib_unused, vnet_dev_port_t *port,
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
      return ixge_rss_validate (port, &req->rss_config);

    case VNET_DEV_PORT_CFG_PROMISC_MODE:
    case VNET_DEV_PORT_CFG_CHANGE_PRIMARY_HW_ADDR:
    case VNET_DEV_PORT_CFG_ADD_SECONDARY_HW_ADDR:
    case VNET_DEV_PORT_CFG_REMOVE_SECONDARY_HW_ADDR:
      return VNET_DEV_OK;

    default:
      return VNET_DEV_ERR_NOT_SUPPORTED;
    }
}

vnet_dev_rv_t
ixge_port_cfg_change (vlib_main_t *vm, vnet_dev_port_t *port, vnet_dev_port_cfg_change_req_t *req)
{
  ixge_device_t *id = vnet_dev_get_data (port->dev);

  switch (req->type)
    {
    case VNET_DEV_PORT_CFG_MAX_RX_FRAME_SIZE:
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_SET_LINK_SPEED:
      id->link_speed = req->link_speed;
      if (port->started)
	return id->config.link->set_speed (vm, port->dev, req->link_speed);
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_SET_RSS_CONFIG:
      if (port->started)
	{
	  vnet_dev_rss_config_t config = port->rss_config;

	  vnet_dev_rss_config_merge (&config, &req->rss_config);
	  ixge_rss_apply (port, &req->rss_config);
	  ixge_reg_wr (port->dev, IXGE_REG_MRQC, ixge_rss_mrqc (&config).as_u32);
	}
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_PROMISC_MODE:
      ixge_set_promisc_mode (port, req->promisc);
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_CHANGE_PRIMARY_HW_ADDR:
      ixge_set_hw_addr (port->dev, 0, req->addr.eth_mac);
      return VNET_DEV_OK;

    case VNET_DEV_PORT_CFG_ADD_SECONDARY_HW_ADDR:
      return ixge_add_secondary_hw_addr (port, &req->addr);

    case VNET_DEV_PORT_CFG_REMOVE_SECONDARY_HW_ADDR:
      return ixge_remove_secondary_hw_addr (port, &req->addr);

    default:
      return VNET_DEV_ERR_NOT_SUPPORTED;
    }
}

vnet_dev_rv_t
ixge_port_get_eth_link_info (vlib_main_t *vm, vnet_dev_port_t *port, void *p)
{
  ixge_device_t *id = vnet_dev_get_data (port->dev);
  vnet_dev_eth_link_info_t *li = p;
  ixge_reg_fccfg_t fccfg;
  ixge_reg_mflcn_t mflcn;
  vnet_dev_rv_t rv;

  rv = id->config.link->get_eth_link_info (vm, port, li);
  if (rv != VNET_DEV_OK)
    return rv;

  ixge_reg_rd (port->dev, IXGE_REG_MFLCN, &mflcn.as_u32);
  ixge_reg_rd (port->dev, IXGE_REG_FCCFG, &fccfg.as_u32);
  li->pause_rx = mflcn.rx_flow_ctrl_ena;
  li->pause_tx = fccfg.tx_link_flow_ctrl_ena;
  li->pause_resolved_known = 1;
  return VNET_DEV_OK;
}
