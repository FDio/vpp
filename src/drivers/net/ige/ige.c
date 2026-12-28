/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025-2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <vnet/dev/bus/pci.h>
#include <ige.h>
#include <vnet/ethernet/ethernet.h>

VLIB_REGISTER_LOG_CLASS (ige_log, static) = {
  .class_name = "ige",
  .subclass_name = "init",
};

vnet_dev_node_t ige_rx_node = {
  .format_trace = format_ige_rx_trace,
  .counters = VLIB_NODE_COUNTERS (ige_rx_node_counters),
};

vnet_dev_node_t ige_tx_node = {
  .counters = VLIB_NODE_COUNTERS (ige_tx_node_counters),
  .format_trace = format_ige_tx_trace,
};

static const u8 ige_default_rss_key[IGE_RSS_KEY_SIZE] = {
  0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3,
  0x8f, 0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3,
  0x80, 0x30, 0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
};

#define IGE_PMDS_1G 10BASE_T, 100BASE_TX, 1000BASE_T

static ige_dev_config_t config_by_type[] = {
  [IGE_DEV_TYPE_I210] = {
    .phy_type = IGE_PHY_TYPE_I210_INTERNAL,
    .n_queues = 4,
    .pmd_supported = VNET_DEV_ETH_LINK_PMDS (IGE_PMDS_1G),
    .pmd_supported_half_duplex = VNET_DEV_ETH_LINK_PMDS (10BASE_T, 100BASE_TX),
  },
  [IGE_DEV_TYPE_I211] = {
    .phy_type = IGE_PHY_TYPE_I210_INTERNAL,
    .n_queues = 2,
    .pmd_supported = VNET_DEV_ETH_LINK_PMDS (IGE_PMDS_1G),
    .pmd_supported_half_duplex = VNET_DEV_ETH_LINK_PMDS (10BASE_T, 100BASE_TX),
  },
  [IGE_DEV_TYPE_I225] = {
    .phy_type = IGE_PHY_TYPE_GPY211,
    .n_queues = 4,
    .supports_2_5g = 1,
    .pmd_supported = VNET_DEV_ETH_LINK_PMDS (IGE_PMDS_1G, 2500BASE_T),
    .pmd_supported_half_duplex = VNET_DEV_ETH_LINK_PMDS (10BASE_T, 100BASE_TX),
  },
  [IGE_DEV_TYPE_I226] = {
    .phy_type = IGE_PHY_TYPE_GPY211,
    .n_queues = 4,
    .supports_2_5g = 1,
    .pmd_supported = VNET_DEV_ETH_LINK_PMDS (IGE_PMDS_1G, 2500BASE_T),
    .pmd_supported_half_duplex = VNET_DEV_ETH_LINK_PMDS (10BASE_T, 100BASE_TX),
  },
  [IGE_DEV_TYPE_I350] = {
    .phy_type = IGE_PHY_TYPE_I350_INTERNAL,
    .n_queues = 8,
    .phy_addr = 1,
    .check_link_mode = 1,
    .pmd_supported = VNET_DEV_ETH_LINK_PMDS (IGE_PMDS_1G),
    .pmd_supported_half_duplex = VNET_DEV_ETH_LINK_PMDS (10BASE_T, 100BASE_TX),
  },
};

/* SW_FW_SYNC PHY semaphores by PCI function, multi port controllers have one
   per port */
static const struct
{
  ige_reg_sw_fw_sync_t sw, fw;
} ige_phy_sm_by_func[4] = {
  {
    .sw.sw_phy0_sm = 1,
    .fw.fw_phy0_sm = 1,
  },
  {
    .sw.sw_phy1_sm = 1,
    .fw.fw_phy1_sm = 1,
  },
  {
    .sw.sw_phy2_sm = 1,
    .fw.fw_phy2_sm = 1,
  },
  {
    .sw.sw_phy3_sm = 1,
    .fw.fw_phy3_sm = 1,
  },
};

static struct
{
  u16 device_id;
  ige_dev_type_t type;
  char *description;
} ige_dev_types[] = {

#define _(id, t, desc)                                                        \
  {                                                                           \
    .device_id = (id), .type = IGE_DEV_TYPE_##t, .description = (desc)        \
  }

  _ (0x1533, I210, "Intel(R) Ethernet Controller I210"),
  _ (0x1534, I210, "Intel(R) Ethernet Controller I210"),
  _ (0x1535, I210, "Intel(R) Ethernet Controller I210-IT"),
  _ (0x157b, I210, "Intel(R) Ethernet Controller I210 (no flash)"),
  _ (0x1539, I211, "Intel(R) Ethernet Controller I211"),
  _ (0x15f2, I225, "Intel(R) Ethernet Controller I225-LM"),
  _ (0x15f3, I225, "Intel(R) Ethernet Controller I225-V"),
  _ (0x0d9f, I225, "Intel(R) Ethernet Controller I225-IT"),
  _ (0x125b, I226, "Intel(R) Ethernet Controller I226-LM"),
  _ (0x125c, I226, "Intel(R) Ethernet Controller I226-V"),
  _ (0x125d, I226, "Intel(R) Ethernet Controller I226-IT"),
  _ (0x1521, I350, "Intel(R) Ethernet Controller I350"),
  _ (0x1546, I350, "Intel(R) Ethernet Controller I350 DA4"),
#undef _
};

static u8 *
ige_probe (vlib_main_t *vm, vnet_dev_probe_args_t *a)
{
  vnet_dev_bus_pci_device_info_t *di = a->device_info;

  if (di->vendor_id != 0x8086)
    return 0;

  FOREACH_ARRAY_ELT (dt, ige_dev_types)
    {
      if (dt->device_id == di->device_id)
	return format (0, "%s", dt->description);
    }

  return 0;
}

static vnet_dev_rv_t
ige_init (vlib_main_t *vm, vnet_dev_t *dev)
{
  ige_device_t *id = vnet_dev_get_data (dev);
  vlib_pci_config_hdr_t pci_hdr;
  vnet_dev_rv_t rv;
  u32 match, mask, tmp;
  u32 speed_caps = VNET_HW_IF_SPEED_10M | VNET_HW_IF_SPEED_100M | VNET_HW_IF_SPEED_1G;
  u32 interrupt_mode;

  rv = vnet_dev_pci_read_config_header (vm, dev, &pci_hdr);
  if (rv != VNET_DEV_OK)
    return rv;

  if (pci_hdr.vendor_id != 0x8086)
    return VNET_DEV_ERR_UNSUPPORTED_DEVICE;

  rv = VNET_DEV_ERR_UNSUPPORTED_DEVICE;

  FOREACH_ARRAY_ELT (dt, ige_dev_types)
    if (dt->device_id == pci_hdr.device_id)
      {
	id->config = config_by_type[dt->type];
	rv = VNET_DEV_OK;
	break;
      }

  if (rv != VNET_DEV_OK)
    return rv;

  /* map BAR0 */
  if (id->bar0 == 0)
    {
      rv = vnet_dev_pci_map_region (vm, dev, 0, &id->bar0);
      if (rv != VNET_DEV_OK)
	return rv;
    }

  /* disable interrupts */
  ige_reg_wr (dev, IGE_REG_IMC, 0xffffffff);
  ige_reg_rd (dev, IGE_REG_ICR, &tmp);

  rv = vnet_dev_pci_function_level_reset (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = vnet_dev_pci_bus_master_enable (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  mask = (ige_reg_status_t){ .rst_done = 1 }.as_u32;
  match = mask;

  if (ige_reg_poll (vm, dev, IGE_REG_STATUS, mask, match, 1e-5, 1e-1) == 0)
    {
      log_err (dev, "reset timeout");
      return VNET_DEV_ERR_TIMEOUT;
    }

  /* disable interrupts again */
  ige_reg_wr (dev, IGE_REG_IMC, 0xffffffff);
  ige_reg_rd (dev, IGE_REG_ICR, &tmp);

  /* notify ME that driver is loaded */
  ige_reg_ctrl_ext_t ctrl_ext;
  ige_reg_rd (dev, IGE_REG_CTRL_EXT, &ctrl_ext.as_u32);

  /* only the internal copper PHY (link mode 0) is supported */
  if (id->config.check_link_mode && ctrl_ext.link_mode != 0)
    {
      log_err (dev, "unsupported link mode %u, only internal PHY is supported", ctrl_ext.link_mode);
      return VNET_DEV_ERR_UNSUPPORTED_DEVICE;
    }

  ige_reg_status_t status;
  ige_reg_rd (dev, IGE_REG_STATUS, &status.as_u32);
  id->sw_phy_sm = ige_phy_sm_by_func[status.func_id].sw;
  id->fw_phy_sm = ige_phy_sm_by_func[status.func_id].fw;

  ctrl_ext.driver_loaded = 1;
  ige_reg_wr (dev, IGE_REG_CTRL_EXT, ctrl_ext.as_u32);

  if (id->config.supports_2_5g)
    speed_caps |= VNET_HW_IF_SPEED_2_5G;

  interrupt_mode = vlib_get_n_threads () <= vnet_dev_get_pci_n_msix_interrupts (dev) - 1;
  if (!interrupt_mode)
    log_notice (dev,
		"number of threads (%u) exceeds number of available interrupt vectors (%u), "
		"RX interrupt-mode capability disabled",
		vlib_get_n_threads (), vnet_dev_get_pci_n_msix_interrupts (dev));

  rv = ige_phy_init (vm, dev);

  if (rv != VNET_DEV_OK)
    {
      log_err (dev, "failed to read PHY ID");
      return rv;
    }

  vnet_dev_port_add_args_t port = {
    .port = {
      .attr = {
        .type = VNET_DEV_PORT_TYPE_ETHERNET,
        .max_rx_queues = id->config.n_queues,
        .max_tx_queues = id->config.n_queues,
        .max_supported_rx_frame_size = 9728,
        .caps = {
          .change_max_rx_frame_size = 1,
          .interrupt_mode = interrupt_mode,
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
        .speed_caps = speed_caps,
        .pmd_supported = id->config.pmd_supported,
        .pmd_supported_half_duplex = id->config.pmd_supported_half_duplex,
      },
      .ops = {
        .init = ige_port_init,
        .deinit = ige_port_deinit,
        .start = ige_port_start,
        .stop = ige_port_stop,
        .styled_format_status = styled_format_ige_port_status,
        .get_eth_link_info = ige_port_get_eth_link_info,
        .config_change = ige_port_cfg_change,
        .config_change_validate = ige_port_cfg_change_validate,
      },
      .data_size = sizeof (ige_port_t),
      .default_rss_config = {
        .key_len = IGE_RSS_KEY_SIZE,
        .set_key = 1,
      },
    },
    .rx_node = &ige_rx_node,
    .tx_node = &ige_tx_node,
    .rx_queue = {
      .config = {
        .data_size = sizeof (ige_rxq_t),
        .default_size = 512,
        .size_is_power_of_two = 1,
        .min_size = 512,
        .max_size = 32768,
      },
      .ops = {
        .alloc = ige_rx_queue_alloc,
        .free = ige_rx_queue_free,
      },
    },
    .tx_queue = {
      .config = {
        .data_size = sizeof (ige_txq_t),
        .default_size = 512,
        .size_is_power_of_two = 1,
        .min_size = 512,
        .max_size = 32768,
      },
      .ops = {
        .alloc = ige_tx_queue_alloc,
        .free = ige_tx_queue_free,
      },
    },
  };

  ige_reg_rd (dev, IGE_REG_RAL0, &tmp);
  clib_memcpy (port.port.default_rss_config.key, ige_default_rss_key, IGE_RSS_KEY_SIZE);
  clib_memcpy (&port.port.attr.hw_addr.eth_mac[0], &tmp, 4);
  ige_reg_rd (dev, IGE_REG_RAH0, &tmp);
  clib_memcpy (&port.port.attr.hw_addr.eth_mac[4], &tmp, 2);
  log_info (dev, "MAC address is %U", format_ethernet_address,
	    port.port.attr.hw_addr.eth_mac);

  id->avail_rxq_bmp = pow2_mask (id->config.n_queues);
  id->avail_txq_bmp = pow2_mask (id->config.n_queues);
  return vnet_dev_port_add (vm, dev, 0, &port);
}

VNET_DEV_REGISTER_DRIVER (ige) = {
  .name = "ige",
  .description = "Intel Gigabit Ethernet controllers (i210, i211, i225, i226, i350)",
  .bus = "pci",
  .device = {
    .data_sz = sizeof (ige_device_t),
    .ops = {
      .init = ige_init,
      .probe = ige_probe,
    },
  },
};
