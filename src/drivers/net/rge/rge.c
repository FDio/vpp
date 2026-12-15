/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/bus/pci.h>
#include <rge.h>
#include <vnet/ethernet/ethernet.h>

VLIB_REGISTER_LOG_CLASS (rge_log, static) = {
  .class_name = "rge",
  .subclass_name = "init",
};

#define RGE_PCI_VENDOR_ID_REALTEK 0x10ec

vnet_dev_node_t rge_rx_node = {
  .format_trace = format_rge_rx_trace,
  .counters = VLIB_NODE_COUNTERS (rge_rx_node_counters),
};

vnet_dev_node_t rge_tx_node = {
  .format_trace = format_rge_tx_trace,
  .counters = VLIB_NODE_COUNTERS (rge_tx_node_counters),
};

/* Microsoft RSS verification suite key */
static const u8 rge_default_rss_key[RGE_RSS_KEY_SIZE] = {
  0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3,
  0x8f, 0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3,
  0x80, 0x30, 0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
};

static clib_arg_t rge_dev_args[] = {
  CLIB_ARG_STRING (0, "firmware_dir", "directory with the PHY firmware files",
		   .default_val.string = (u8 *) "/lib/firmware/rtl_nic"),
  CLIB_ARG_BOOL (0, "no_hw_fcs_strip", "remove the FCS in software"),
  CLIB_ARG_END (),
};

static struct
{
  u16 device_id;
  char *description;
} rge_dev_types[] = {
  { 0x8125, "Realtek RTL8125 2.5GbE Controller" },
  { 0x8126, "Realtek RTL8126 5GbE Controller" },
  { 0x8127, "Realtek RTL8127 10GbE Controller" },
  { 0x0e10, "Realtek RTL8127 10GbE Controller" },
};

/* TX_CONFIG xid (bits 30:26 and 23) and ic_ver (bits 22:20) to chip */
static struct
{
  u8 xid;
  u8 ic_ver_mask;
  rge_chip_t chip;
} rge_chip_ids[] = {
  { 0x31, 0x03, RGE_CHIP_8125A }, { 0x32, 0x03, RGE_CHIP_8125B }, { 0x34, 0x03, RGE_CHIP_8125BP },
  { 0x35, 0x03, RGE_CHIP_8125D }, { 0x35, 0x04, RGE_CHIP_8125K }, { 0x39, 0x01, RGE_CHIP_8125CP },
  { 0x33, 0x06, RGE_CHIP_8126A }, { 0x37, 0x02, RGE_CHIP_8127A },
};

static u8 *
rge_probe (vlib_main_t *vm, vnet_dev_probe_args_t *a)
{
  vnet_dev_bus_pci_device_info_t *di = a->device_info;

  if (di->vendor_id != RGE_PCI_VENDOR_ID_REALTEK)
    return 0;

  FOREACH_ARRAY_ELT (dt, rge_dev_types)
    if (dt->device_id == di->device_id)
      return format (0, "%s", dt->description);

  return 0;
}

static vnet_dev_rv_t
rge_detect_chip (vnet_dev_t *dev)
{
  rge_device_t *rd = rge_get_device (dev);
  rge_reg_tx_config_t tc = { .as_u32 = rge_reg_rd32 (dev, RGE_REG_TX_CONFIG) };
  u8 xid = tc.xid_hi << 1 | tc.xid_lo;

  if (tc.as_u32 == ~0U)
    {
      log_err (dev, "device not responding");
      return VNET_DEV_ERR_NOT_READY;
    }

  rd->ic_ver = tc.ic_ver;

  FOREACH_ARRAY_ELT (ci, rge_chip_ids)
    if (ci->xid == xid && (ci->ic_ver_mask & (1 << tc.ic_ver)))
      {
	rd->chip = ci->chip;
	log_debug (dev, "chip %s (xid 0x%02x ic_ver %u)", rge_chip_info[rd->chip].name, xid,
		   tc.ic_ver);

	/* RTL8127ATF (SFP+) reports package type 7 in OCP 0xd006 */
	if (rd->chip == RGE_CHIP_8127A && (rge_mac_ocp_rd (dev, 0xd006) & 0xff) == 0x07)
	  {
	    log_err (dev, "RTL8127ATF (fiber) is not supported");
	    return VNET_DEV_ERR_UNSUPPORTED_DEVICE;
	  }

	return VNET_DEV_OK;
      }

  log_err (dev, "unsupported chip (xid 0x%02x ic_ver %u)", xid, tc.ic_ver);
  return VNET_DEV_ERR_UNSUPPORTED_DEVICE;
}

static vnet_dev_rv_t
rge_init (vlib_main_t *vm, vnet_dev_t *dev)
{
  rge_device_t *rd = rge_get_device (dev);
  const rge_chip_info_t *ci;
  vlib_pci_config_hdr_t pci_hdr;
  vnet_dev_rv_t rv;
  u32 lo;
  u16 hi;

  rv = vnet_dev_pci_read_config_header (vm, dev, &pci_hdr);
  if (rv != VNET_DEV_OK)
    return rv;

  if (pci_hdr.vendor_id != RGE_PCI_VENDOR_ID_REALTEK)
    return VNET_DEV_ERR_UNSUPPORTED_DEVICE;

  if (rd->bar == 0)
    {
      rv = vnet_dev_pci_map_region (vm, dev, 2, &rd->bar);
      if (rv != VNET_DEV_OK)
	return rv;
    }

  rv = rge_detect_chip (dev);
  if (rv != VNET_DEV_OK)
    return rv;

  ci = rge_get_chip_info (dev);
  rd->hw_cfg = rge_hw_cfg_get (rd->chip, rd->ic_ver);
  rd->pci_func = vnet_dev_get_pci_addr (dev).function;
  rd->hw_crc_strip =
    ci->has_rx_desc_cfg && !clib_args_get_bool_val_by_name (dev->args, "no_hw_fcs_strip");

  /* stop DMA left running by a previous owner before enabling bus mastering */
  rge_reg_wr8 (dev, RGE_REG_CHIP_CMD, 0);
  rge_reg_wr32 (dev, RGE_REG_IMR0, 0);
  rge_reg_wr32 (dev, RGE_REG_ISR0, rge_reg_rd32 (dev, RGE_REG_ISR0));

  rv = vnet_dev_pci_bus_master_enable (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  rge_hw_init (vm, dev);
  if (rd->hw_cfg->mdi_swap_check)
    rd->mdi_swap = rge_8125a_mdi_swap_needed (dev);
  rge_fw_load (vm, dev);
  rd->avail_rxq_bmp = pow2_mask (ci->max_rx_queues);
  rd->avail_txq_bmp = pow2_mask (ci->max_tx_queues);

  rv = vnet_dev_dma_mem_alloc (vm, dev, sizeof (rge_tally_counters_t), CLIB_CACHE_LINE_BYTES,
			       (void **) &rd->tally, "tally counters");
  if (rv != VNET_DEV_OK)
    return rv;

  vnet_dev_port_add_args_t port = {
    .port = {
      .attr = {
        .type = VNET_DEV_PORT_TYPE_ETHERNET,
        .max_rx_queues = ci->max_rx_queues,
        .max_tx_queues = ci->max_tx_queues,
        .max_supported_rx_frame_size = ci->max_rx_frame_size,
        .caps = {
          .change_max_rx_frame_size = 1,
          .mac_filter = 1,
          .rss = ci->rss,
          .interrupt_mode = vnet_dev_get_pci_n_msix_interrupts (dev) >= ci->max_rx_queues,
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
        .speed_caps = ci->speed_caps,
      },
      .ops = {
        .init = rge_port_init,
        .deinit = rge_port_deinit,
        .start = rge_port_start,
        .stop = rge_port_stop,
        .styled_format_status = styled_format_rge_port_status,
        .config_change = rge_port_cfg_change,
        .config_change_validate = rge_port_cfg_change_validate,
      },
      .data_size = sizeof (rge_port_t),
      .default_rss_config = {
        .key_len = RGE_RSS_KEY_SIZE,
        .set_key = 1,
      },
    },
    .rx_node = &rge_rx_node,
    .tx_node = &rge_tx_node,
    .rx_queue = {
      .config = {
        .data_size = sizeof (rge_rxq_t),
        .default_size = 1024,
        .size_is_power_of_two = 1,
        .min_size = RGE_RX_QUEUE_MIN_SIZE,
        .max_size = 4096,
      },
      .ops = {
        .alloc = rge_rx_queue_alloc,
        .free = rge_rx_queue_free,
      },
    },
    .tx_queue = {
      .config = {
        .data_size = sizeof (rge_txq_t),
        .default_size = 1024,
        .size_is_power_of_two = 1,
        .min_size = 64,
        .max_size = 4096,
      },
      .ops = {
        .alloc = rge_tx_queue_alloc,
        .free = rge_tx_queue_free,
      },
    },
  };

  if (ci->rss)
    port.port.attr.rss_caps = (vnet_dev_rss_caps_t){
      .classes = {
        [VNET_DEV_RSS_CLASS_IP4] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
        [VNET_DEV_RSS_CLASS_IP4_TCP] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
        [VNET_DEV_RSS_CLASS_IP4_UDP] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
        [VNET_DEV_RSS_CLASS_IP6] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
        [VNET_DEV_RSS_CLASS_IP6_TCP] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
        [VNET_DEV_RSS_CLASS_IP6_UDP] = VNET_DEV_RSS_CLASS_CAPS_TUPLES,
      },
      .functions = VNET_DEV_RSS_FUNCTION (TOEPLITZ),
    };

  clib_memcpy (port.port.default_rss_config.key, rge_default_rss_key, RGE_RSS_KEY_SIZE);
  lo = rge_reg_rd32 (dev, RGE_REG_BACKUP_ADDR0);
  hi = rge_reg_rd16 (dev, RGE_REG_BACKUP_ADDR4);
  clib_memcpy (port.port.attr.hw_addr.eth_mac, &lo, 4);
  clib_memcpy (port.port.attr.hw_addr.eth_mac + 4, &hi, 2);
  log_info (dev, "%s, MAC address %U", ci->name, format_ethernet_address,
	    port.port.attr.hw_addr.eth_mac);

  return vnet_dev_port_add (vm, dev, 0, &port);
}

static void
rge_deinit (vlib_main_t *vm, vnet_dev_t *dev)
{
  rge_device_t *rd = rge_get_device (dev);

  if (rd->tally)
    {
      vnet_dev_dma_mem_free (vm, dev, rd->tally);
      rd->tally = 0;
    }

  rge_fw_free (dev);
}

VNET_DEV_REGISTER_DRIVER (rge) = {
  .name = "rge",
  .description = "Realtek 2.5/5/10 Gigabit Ethernet controllers (RTL8125, RTL8126, RTL8127)",
  .bus = "pci",
  .device = {
    .data_sz = sizeof (rge_device_t),
    /* the chip drops DMA address bits above 39 */
    .dma_address_space_bits = 40,
    .args = rge_dev_args,
    .ops = {
      .init = rge_init,
      .deinit = rge_deinit,
      .probe = rge_probe,
      .styled_format_info = styled_format_rge_dev_info,
    },
  },
};
