/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025-2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <vnet/dev/bus/pci.h>
#include <ixge.h>
#include <vnet/ethernet/ethernet.h>

VLIB_REGISTER_LOG_CLASS (ixge_log, static) = {
  .class_name = "ixge",
  .subclass_name = "init",
};

vnet_dev_node_t ixge_rx_node = {
  .format_trace = format_ixge_rx_trace,
  .counters = VLIB_NODE_COUNTERS (ixge_rx_node_counters),
};

vnet_dev_node_t ixge_tx_node = {
  .format_trace = format_ixge_tx_trace,
  .counters = VLIB_NODE_COUNTERS (ixge_tx_node_counters),
};

static const u8 ixge_default_rss_key[IXGE_RSS_KEY_SIZE] = {
  0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3,
  0x8f, 0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3,
  0x80, 0x30, 0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
};

static const ixge_mac_config_t config_by_mac_type[] = {
  [IXGE_MAC_TYPE_82599] = {
    .link = &ixge_sfp_link_ops,
    .speed_caps = VNET_HW_IF_SPEED_10G,
    .pmd_supported = VNET_DEV_ETH_LINK_PMDS (10GBASE_CR, 10GBASE_SR, 10GBASE_LR),
    .el_if_supported = VNET_DEV_ETH_LINK_EL_IFS (SFI),
    .rx_pb_size_kb = 512,
    .max_rx_queues = 16,
    .max_tx_queues = 64,
    .set_dma_crc_strip = 1,
  },
  [IXGE_MAC_TYPE_X550] = {
    .link = &ixge_phy_link_ops,
    .speed_caps = VNET_HW_IF_SPEED_100M | VNET_HW_IF_SPEED_1G | VNET_HW_IF_SPEED_2_5G |
		  VNET_HW_IF_SPEED_5G | VNET_HW_IF_SPEED_10G,
    .pmd_supported = VNET_DEV_ETH_LINK_PMDS (100BASE_TX, 1000BASE_T, 2500BASE_T, 5GBASE_T,
					     10GBASE_T),
    .rx_pb_size_kb = 384,
    .max_rx_queues = 64,
    .max_tx_queues = 64,
    .has_ereta = 1,
    .has_reg_smp = 1,
    .has_non_std_speeds = 1,
  },
};

static const struct
{
  u16 device_id;
  ixge_mac_type_t mac_type;
  char *description;
} ixge_dev_types[] = {
  { 0x10fb, IXGE_MAC_TYPE_82599, "Intel(R) 82599ES 10 Gigabit SFI/SFP+" },
  { 0x1563, IXGE_MAC_TYPE_X550, "Intel(R) Ethernet Controller X550-T2" },
};

static u8 *
ixge_probe (vlib_main_t *vm __clib_unused, vnet_dev_probe_args_t *a)
{
  vnet_dev_bus_pci_device_info_t *di = a->device_info;

  if (di->vendor_id != 0x8086)
    return 0;

  FOREACH_ARRAY_ELT (dt, ixge_dev_types)
    if (dt->device_id == di->device_id)
      return format (0, "%s", dt->description);

  return 0;
}

/* Function level reset is not used as it also resets the PCI config space, which
 * is restored by vfio but not by uio drivers */
static vnet_dev_rv_t
ixge_reset (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_reg_ctrl_t rst = { .reset = 1 };
  ixge_reg_eec_t eec = { .auto_read_done = 1 };
  ixge_reg_rdrxctl_t rdrxctl = { .dma_init_done = 1 };
  ixge_reg_ctrl_t ctrl;
  vnet_dev_rv_t rv;

  /* firmware must not access the PHY during reset */
  rv = ixge_phy_acquire (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  ixge_reg_rd (dev, IXGE_REG_CTRL, &ctrl.as_u32);
  ctrl.reset = 1;
  ixge_reg_wr (dev, IXGE_REG_CTRL, ctrl.as_u32);

  if (!ixge_reg_poll (vm, dev, IXGE_REG_CTRL, rst.as_u32, 0, 1e-5, 1e-1) ||
      !ixge_reg_poll (vm, dev, IXGE_REG_EEC, eec.as_u32, eec.as_u32, 1e-4, 1) ||
      !ixge_reg_poll (vm, dev, IXGE_REG_RDRXCTL, rdrxctl.as_u32, rdrxctl.as_u32, 1e-4, 1))
    {
      log_err (dev, "reset timeout");
      rv = VNET_DEV_ERR_TIMEOUT;
    }

  ixge_phy_release (vm, dev);
  return rv;
}

static void
ixge_disable_interrupts (vnet_dev_t *dev)
{
  u32 eicr;

  ixge_reg_wr (dev, IXGE_REG_EIMC, 0xffffffff);
  ixge_reg_wr (dev, IXGE_REG_EIMC_EX0, 0xffffffff);
  ixge_reg_wr (dev, IXGE_REG_EIMC_EX1, 0xffffffff);
  ixge_reg_rd (dev, IXGE_REG_EICR, &eicr);
}

static void
ixge_set_driver_loaded (vnet_dev_t *dev, int loaded)
{
  ixge_reg_ctrl_ext_t ctrl_ext;

  ixge_reg_rd (dev, IXGE_REG_CTRL_EXT, &ctrl_ext.as_u32);
  ctrl_ext.driver_loaded = loaded;
  ixge_reg_wr (dev, IXGE_REG_CTRL_EXT, ctrl_ext.as_u32);
}

/* no snoop writes leave stale data in the CPU caches */
static void
ixge_disable_no_snoop (vnet_dev_t *dev)
{
  ixge_reg_ctrl_ext_t ctrl_ext;

  ixge_reg_rd (dev, IXGE_REG_CTRL_EXT, &ctrl_ext.as_u32);
  ctrl_ext.no_snoop_dis = 1;
  ixge_reg_wr (dev, IXGE_REG_CTRL_EXT, ctrl_ext.as_u32);
}

static vnet_dev_rv_t
ixge_init (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  vlib_pci_config_hdr_t pci_hdr;
  ixge_reg_status_t status;
  ixge_receive_addr_t ra;
  vnet_dev_rv_t rv;

  rv = vnet_dev_pci_read_config_header (vm, dev, &pci_hdr);
  if (rv != VNET_DEV_OK)
    return rv;

  if (pci_hdr.vendor_id != 0x8086)
    return VNET_DEV_ERR_UNSUPPORTED_DEVICE;

  rv = VNET_DEV_ERR_UNSUPPORTED_DEVICE;

  FOREACH_ARRAY_ELT (dt, ixge_dev_types)
    if (dt->device_id == pci_hdr.device_id)
      {
	id->mac_type = dt->mac_type;
	id->config = config_by_mac_type[dt->mac_type];
	rv = VNET_DEV_OK;
	break;
      }

  if (rv != VNET_DEV_OK)
    return rv;

  rv = vnet_dev_pci_map_region (vm, dev, 0, &id->bar0);
  if (rv != VNET_DEV_OK)
    return rv;

  /* PHY semaphore is per LAN id, which can differ from the PCI function */
  ixge_reg_rd (dev, IXGE_REG_STATUS, &status.as_u32);
  id->lan_id = status.lan_id;

  if (id->lan_id > 1)
    {
      log_err (dev, "unexpected LAN id %u", id->lan_id);
      return VNET_DEV_ERR_UNSUPPORTED_DEVICE;
    }

  ixge_disable_interrupts (dev);

  rv = ixge_reset (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = vnet_dev_pci_bus_master_enable (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  ixge_disable_interrupts (dev);
  ixge_disable_no_snoop (dev);
  ixge_set_driver_loaded (dev, 1);

  /* reset keeps the addresses programmed by the previous user of the device */
  for (u32 i = 1; i < IXGE_N_RECEIVE_ADDR; i++)
    {
      ixge_reg_wr (dev, IXGE_REG_RAL (i), 0);
      ixge_reg_wr (dev, IXGE_REG_RAH (i), 0);
    }

  rv = id->config.link->init (vm, dev);
  if (rv != VNET_DEV_OK)
    {
      log_err (dev, "link init failed: %U", format_vnet_dev_rv, rv);
      return rv;
    }

  vnet_dev_port_add_args_t port = {
    .port = {
      .attr = {
        .type = VNET_DEV_PORT_TYPE_ETHERNET,
        .max_rx_queues = id->config.max_rx_queues,
        .max_tx_queues = id->config.max_tx_queues,
        .max_supported_rx_frame_size = 9728,
        .caps = {
          .change_max_rx_frame_size = 1,
          .rss = 1,
          .mac_filter = 1,
        },
        .rss_caps = {
	  .classes = {
	    [VNET_DEV_RSS_CLASS_IP4] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
	    [VNET_DEV_RSS_CLASS_IP4_TCP] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
	    [VNET_DEV_RSS_CLASS_IP4_UDP] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
	    [VNET_DEV_RSS_CLASS_IP6] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
	    [VNET_DEV_RSS_CLASS_IP6_TCP] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
	    [VNET_DEV_RSS_CLASS_IP6_UDP] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
	  },
	  .functions = VNET_DEV_RSS_FUNCTION (TOEPLITZ),
	},
        .rx_offloads = {
          .ip4_cksum = 1,
          .l4_cksum = 1,
        },
        .tx_offloads = {
          .ip4_cksum = 1,
          .tcp_cksum = 1,
          .udp_cksum = 1,
          .tcp_gso = 1,
        },
        .speed_caps = id->config.speed_caps,
        .pmd_supported = id->config.pmd_supported,
        .el_if_supported = id->config.el_if_supported,
      },
      .ops = {
        .init = ixge_port_init,
        .start = ixge_port_start,
        .stop = ixge_port_stop,
        .styled_format_status = styled_format_ixge_port_status,
        .get_eth_link_info = ixge_port_get_eth_link_info,
        .config_change = ixge_port_cfg_change,
        .config_change_validate = ixge_port_cfg_change_validate,
      },
      .default_rss_config = {
        .key_len = IXGE_RSS_KEY_SIZE,
        .set_key = 1,
      },
    },
    .rx_node = &ixge_rx_node,
    .tx_node = &ixge_tx_node,
    .rx_queue = {
      .config = {
        .data_size = sizeof (ixge_rxq_t),
        .default_size = 1024,
        .size_is_power_of_two = 1,
        .min_size = 512,
        .max_size = 4096,
      },
      .ops = {
        .alloc = ixge_rx_queue_alloc,
        .free = ixge_rx_queue_free,
      },
    },
    .tx_queue = {
      .config = {
        .data_size = sizeof (ixge_txq_t),
        .default_size = 1024,
        .size_is_power_of_two = 1,
        .min_size = 512,
        .max_size = 4096,
      },
      .ops = {
        .alloc = ixge_tx_queue_alloc,
        .free = ixge_tx_queue_free,
      },
    },
  };

  clib_memcpy (port.port.default_rss_config.key, ixge_default_rss_key, IXGE_RSS_KEY_SIZE);

  ixge_reg_rd (dev, IXGE_REG_RAL (0), &ra.ral);
  ixge_reg_rd (dev, IXGE_REG_RAH (0), &ra.rah);
  clib_memcpy (port.port.attr.hw_addr.eth_mac, ra.hw_addr, sizeof (ra.hw_addr));
  log_info (dev, "LAN id %u MAC address %U", id->lan_id, format_ethernet_address, ra.hw_addr);

  id->avail_rxq_bmp = pow2_mask (id->config.max_rx_queues);
  id->avail_txq_bmp = pow2_mask (id->config.max_tx_queues);
  return vnet_dev_port_add (vm, dev, 0, &port);
}

static void
ixge_deinit (vlib_main_t *vm __clib_unused, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);

  if (id->bar0)
    ixge_set_driver_loaded (dev, 0);
}

VNET_DEV_REGISTER_DRIVER (ixge) = {
  .name = "ixge",
  .description = "Intel 10 Gigabit Ethernet controllers (82599, X550)",
  .bus = "pci",
  .device = {
    .data_sz = sizeof (ixge_device_t),
    .ops = {
      .init = ixge_init,
      .deinit = ixge_deinit,
      .probe = ixge_probe,
      .styled_format_info = styled_format_ixge_dev_info,
    },
  },
};
