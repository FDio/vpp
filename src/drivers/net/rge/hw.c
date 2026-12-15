/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <rge.h>

VLIB_REGISTER_LOG_CLASS (rge_log, static) = {
  .class_name = "rge",
  .subclass_name = "hw",
};

#define RGE_SPEED_CAPS_2_5G                                                                        \
  (VNET_HW_IF_SPEED_10M | VNET_HW_IF_SPEED_100M | VNET_HW_IF_SPEED_1G | VNET_HW_IF_SPEED_2_5G)

#define RGE_DMA_BURST_256	4
#define RGE_DMA_BURST_512	5
#define RGE_DMA_BURST_UNLIMITED 7

#define RGE_RX_FETCH_8	1
#define RGE_RX_FETCH_12 3
#define RGE_RX_FETCH_20 5

#define RGE_IFG_SHORTEST 3

const rge_chip_info_t rge_chip_info[RGE_N_CHIPS] = {
  [RGE_CHIP_8125A] = {
    .name = "RTL8125A",
    .speed_caps = RGE_SPEED_CAPS_2_5G,
    .max_rx_frame_size = 16361,
    .tx_desc_fmt_disable_mask = 0x1,
    .tx_tag_num = 3,
    .int_miti_ver = 3,
    .rx_fetch_number = RGE_RX_FETCH_8,
    .rx_dma_burst = RGE_DMA_BURST_256,
    .max_rx_queues = 1,
    .max_tx_queues = 1,
    .tx_tail_reg = RGE_REG_SW_TAIL_PTR0,
    .tx_close_reg = RGE_REG_HW_CLO_PTR0,
    .tx_ptr_stride = 4,
    .tx_ptr_16bit = 1,
    .has_tcam_cfg = 1,
    .stop_req_poll = 1,
    .mcu_cmd_bit0 = 1,
  },
  [RGE_CHIP_8125B] = {
    .name = "RTL8125B",
    .speed_caps = RGE_SPEED_CAPS_2_5G,
    .max_rx_frame_size = 16362,
    .tx_desc_fmt_disable_mask = 0x1,
    .tx_tag_num = 2,
    .int_miti_ver = 4,
    .rx_fetch_number = RGE_RX_FETCH_8,
    .rx_dma_burst = RGE_DMA_BURST_256,
    .max_rx_queues = 1,
    .max_tx_queues = 1,
    .tx_tail_reg = RGE_REG_SW_TAIL_PTR0,
    .tx_close_reg = RGE_REG_HW_CLO_PTR0,
    .tx_ptr_stride = 4,
    .tx_ptr_16bit = 1,
    .rx_pause_slot_en = 1,
    .has_tcam_cfg = 1,
    .wait_intr_miti_idle = 1,
  },
  [RGE_CHIP_8125BP] = {
    .name = "RTL8125BP",
    .speed_caps = RGE_SPEED_CAPS_2_5G,
    .max_rx_frame_size = 16362,
    .tx_desc_fmt_disable_mask = 0x1,
    .tx_tag_num = 3,
    .int_miti_ver = 6,
    .rx_fetch_number = RGE_RX_FETCH_8,
    .rx_dma_burst = RGE_DMA_BURST_256,
    .max_rx_queues = 1,
    .max_tx_queues = 1,
    .tx_tail_reg = RGE_REG_SW_TAIL_PTR0_V2,
    .tx_close_reg = RGE_REG_HW_CLO_PTR0_V2,
    .tx_ptr_stride = 8,
    .rx_close_multiple = 1,
    .rx_pause_slot_en = 1,
    .has_rx_desc_cfg = 1,
    .wait_intr_miti_idle = 1,
  },
  [RGE_CHIP_8125D] = {
    .name = "RTL8125D",
    .speed_caps = RGE_SPEED_CAPS_2_5G,
    .max_rx_frame_size = 16362,
    .tx_desc_fmt_disable_mask = 0x1,
    .tx_tag_num = 3,
    .int_miti_ver = 6,
    .rx_fetch_number = RGE_RX_FETCH_8,
    .rx_dma_burst = RGE_DMA_BURST_256,
    .max_rx_queues = 1,
    .max_tx_queues = 1,
    .tx_tail_reg = RGE_REG_SW_TAIL_PTR0_V2,
    .tx_close_reg = RGE_REG_HW_CLO_PTR0_V2,
    .tx_ptr_stride = 8,
    .rx_close_multiple = 1,
    .rx_pause_slot_en = 1,
    .has_rx_desc_cfg = 1,
    .wait_intr_miti_idle = 1,
  },
  [RGE_CHIP_8125CP] = {
    .name = "RTL8125CP",
    .speed_caps = RGE_SPEED_CAPS_2_5G,
    .max_rx_frame_size = 16362,
    .tx_desc_fmt_disable_mask = 0x1,
    .tx_tag_num = 3,
    .int_miti_ver = 6,
    .rx_fetch_number = RGE_RX_FETCH_8,
    .rx_dma_burst = RGE_DMA_BURST_256,
    .max_rx_queues = 1,
    .max_tx_queues = 1,
    .tx_tail_reg = RGE_REG_SW_TAIL_PTR0_V2,
    .tx_close_reg = RGE_REG_HW_CLO_PTR0_V2,
    .tx_ptr_stride = 8,
    .rx_close_multiple = 1,
    .rx_pause_slot_en = 1,
    .has_rx_desc_cfg = 1,
    .clkreq_in_int_cfg0 = 1,
    .wait_intr_miti_idle = 1,
  },
  [RGE_CHIP_8125K] = {
    .name = "RTL8125K",
    .speed_caps = RGE_SPEED_CAPS_2_5G,
    .max_rx_frame_size = 16362,
    .tx_desc_fmt_disable_mask = 0x1,
    .tx_tag_num = 3,
    .int_miti_ver = 6,
    .rx_fetch_number = RGE_RX_FETCH_8,
    .rx_dma_burst = RGE_DMA_BURST_256,
    .max_rx_queues = 1,
    .max_tx_queues = 1,
    .tx_tail_reg = RGE_REG_SW_TAIL_PTR0_V2,
    .tx_close_reg = RGE_REG_HW_CLO_PTR0_V2,
    .tx_ptr_stride = 8,
    .rx_close_multiple = 1,
    .rx_pause_slot_en = 1,
    .has_rx_desc_cfg = 1,
    .wait_intr_miti_idle = 1,
  },
  [RGE_CHIP_8126A] = {
    .name = "RTL8126A",
    .speed_caps = RGE_SPEED_CAPS_2_5G | VNET_HW_IF_SPEED_5G,
    .max_rx_frame_size = 16362,
    .tx_desc_fmt_disable_mask = 0x3,
    .tx_tag_num = 4,
    .int_miti_ver = 5,
    .rx_fetch_number = RGE_RX_FETCH_20,
    .rx_dma_burst = RGE_DMA_BURST_512,
    .max_rx_queues = 4,
    .max_tx_queues = 2,
    .tx_tail_reg = RGE_REG_SW_TAIL_PTR0,
    .tx_close_reg = RGE_REG_SW_TAIL_PTR0,
    .tx_ptr_stride = 4,
    .rss = 1,
    .rx_desc_v4 = 1,
    .rx_close_multiple = 1,
    .rx_pause_slot_en = 1,
    .has_rx_desc_cfg = 1,
    .has_l1_timeout = 1,
    .clkreq_in_int_cfg0 = 1,
    .wait_intr_miti_idle = 1,
  },
  [RGE_CHIP_8127A] = {
    .name = "RTL8127A",
    .speed_caps = RGE_SPEED_CAPS_2_5G | VNET_HW_IF_SPEED_5G | VNET_HW_IF_SPEED_10G,
    .max_rx_frame_size = 16362,
    .tx_desc_fmt_disable_mask = 0x3,
    .tx_tag_num = 15,
    .int_miti_ver = 6,
    .rx_fetch_number = RGE_RX_FETCH_12,
    .rx_dma_burst = RGE_DMA_BURST_512,
    .max_rx_queues = 4,
    .max_tx_queues = 2,
    .tx_tail_reg = RGE_REG_SW_TAIL_PTR0_V2,
    .tx_close_reg = RGE_REG_HW_CLO_PTR0_V2,
    .tx_ptr_stride = 8,
    .rss = 1,
    .rx_desc_v4 = 1,
    .rx_close_multiple = 1,
    .rx_pause_slot_en = 1,
    .has_rx_desc_cfg = 1,
    .has_l1_timeout = 1,
    .clkreq_in_int_cfg0 = 1,
    .wait_intr_miti_idle = 1,
    .keep_pll_on_power_down = 1,
    .ephy_ext_addr = 1,
  },
};

#define RGE_ALL_CHIPS ((1U << RGE_N_CHIPS) - 1)

/* vendor init values for undocumented MAC OCP registers, applied in order */
typedef struct
{
  u16 addr;
  u16 clear;
  u16 set;
  u16 chips;
} rge_mac_ocp_init_t;

static const rge_mac_ocp_init_t rge_mac_ocp_init_pre[] = {
  { 0xc140, 0xffff, 0xffff, RGE_ALL_CHIPS },
  { 0xc142, 0xffff, 0xffff, RGE_ALL_CHIPS },
};

static const rge_mac_ocp_init_t rge_mac_ocp_init_main[] = {
  { 0xe00c, 0x1000, 0x0000, RGE_CHIP_F (8125CP) | RGE_CHIP_F (8127A) },
  { 0xc0c2, 0x0040, 0x0000, RGE_CHIP_F (8125CP) | RGE_CHIP_F (8127A) },
  { 0xe63e, 0x0030, 0x0020, RGE_ALL_CHIPS },
  { 0xc0b4, 0x0001, 0x0000, RGE_ALL_CHIPS },
  { 0xc0b4, 0x0000, 0x0001, RGE_ALL_CHIPS },
  { 0xc0b4, 0x0000, 0x000c, RGE_ALL_CHIPS },
  { 0xeb6a, 0x00ff, 0x0033, RGE_ALL_CHIPS },
  { 0xeb50, 0x03e0, 0x0040, RGE_ALL_CHIPS },
  { 0xe056, 0x00f0, 0x0000, RGE_ALL_CHIPS },
  { 0xe040, 0x1000, 0x0000, RGE_ALL_CHIPS },
  { 0xea1c, 0x0003, 0x0001, RGE_ALL_CHIPS },
  { 0xe0c0, 0xffff, 0x4403, RGE_CHIP_F (8125D) | RGE_CHIP_F (8125K) },
  { 0xe0c0, 0xffff, 0x4000, RGE_ALL_CHIPS & ~(RGE_CHIP_F (8125D) | RGE_CHIP_F (8125K)) },
  { 0xe052, 0x0000, 0x0060, RGE_ALL_CHIPS },
  { 0xe052, 0x0088, 0x0000, RGE_ALL_CHIPS },
  { 0xc0ac, 0x0000, 0x1f80, RGE_ALL_CHIPS },
  { 0xd430, 0x0fff, 0x045f, RGE_ALL_CHIPS },
};

static const rge_mac_ocp_init_t rge_mac_ocp_init_post[] = {
  { 0xe080, 0x0002, 0x0000, RGE_ALL_CHIPS },
  { 0xea1c, 0x0004, 0x0000, RGE_ALL_CHIPS },
  { 0xea1c, 0x0300, 0x0000, RGE_CHIP_F (8126A) | RGE_CHIP_F (8127A) },
  { 0xeb54, 0x0000, 0x0001, RGE_ALL_CHIPS },
  { 0xeb54, 0x0001, 0x0000, RGE_ALL_CHIPS },
  { 0xd40c, 0xe038, 0x8020, RGE_CHIP_F (8127A) },
  { 0xe098, 0xffff, 0xc302, RGE_ALL_CHIPS },
};

static void
rge_mac_ocp_init (vnet_dev_t *dev, const rge_mac_ocp_init_t *t, u32 n)
{
  u32 chip_bit = 1U << rge_get_device (dev)->chip;

  for (u32 i = 0; i < n; i++)
    if (t[i].chips & chip_bit)
      rge_mac_ocp_modify (dev, t[i].addr, t[i].clear, t[i].set);
}

void
rge_cfg_unlock (vnet_dev_t *dev)
{
  rge_reg_cfg9346_t c = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_CFG9346) };

  c.eem = 3;
  rge_reg_wr8 (dev, RGE_REG_CFG9346, c.as_u32);
}

void
rge_cfg_lock (vnet_dev_t *dev)
{
  rge_reg_cfg9346_t c = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_CFG9346) };

  c.eem = 0;
  rge_reg_wr8 (dev, RGE_REG_CFG9346, c.as_u32);
}

static void
rge_disable_rx_filter (vnet_dev_t *dev)
{
  rge_reg_rx_config_t rc = { .as_u32 = rge_reg_rd32 (dev, RGE_REG_RX_CONFIG) };

  rc.accept_all_phys = rc.accept_my_phys = rc.accept_multicast = 0;
  rc.accept_broadcast = rc.accept_runt = rc.accept_err = 0;
  rge_reg_wr32 (dev, RGE_REG_RX_CONFIG, rc.as_u32);
}

static void
rge_set_rxdv_gate (vnet_dev_t *dev, int enable)
{
  rge_reg_ppsw_t p = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_PPSW) };

  p.rxdv_gate = enable;
  rge_reg_wr8 (dev, RGE_REG_PPSW, p.as_u32);
}

void
rge_nic_reset (vlib_main_t *vm, vnet_dev_t *dev)
{
  const rge_chip_info_t *ci = rge_get_chip_info (dev);
  rge_reg_chip_cmd_t cmd;
  rge_reg_mcu_cmd_t mcu_empty = { .rx_fifo_empty = 1, .tx_fifo_empty = 1 };
  rge_reg_intr_mitigate_t miti_idle = { .fifo_idle = 3, .fifo_idle_8 = 1 };

  rge_disable_rx_filter (dev);
  rge_set_rxdv_gate (dev, 1);

  cmd.as_u32 = rge_reg_rd8 (dev, RGE_REG_CHIP_CMD);
  cmd.stop_req = 1;
  rge_reg_wr8 (dev, RGE_REG_CHIP_CMD, cmd.as_u32);

  if (ci->stop_req_poll &&
      rge_reg_poll (vm, dev, RGE_REG_CHIP_CMD, 8, (rge_reg_chip_cmd_t) { .stop_req = 1 }.as_u32, 0,
		    1e-5, 1e-3) != VNET_DEV_OK)
    log_warn (dev, "stop request timeout");

  if (rge_reg_poll (vm, dev, RGE_REG_MCU_CMD, 8, mcu_empty.as_u32, mcu_empty.as_u32, 5e-5, 0.15) !=
      VNET_DEV_OK)
    log_warn (dev, "tx/rx fifo empty timeout");

  if (ci->wait_intr_miti_idle && rge_reg_poll (vm, dev, RGE_REG_INTR_MITIGATE, 16, miti_idle.as_u32,
					       miti_idle.as_u32, 5e-5, 0.15) != VNET_DEV_OK)
    log_warn (dev, "fifo idle timeout");

  cmd.as_u32 = rge_reg_rd8 (dev, RGE_REG_CHIP_CMD);
  cmd = (rge_reg_chip_cmd_t) { .tx_enable = cmd.tx_enable, .rx_enable = cmd.rx_enable };
  rge_reg_wr8 (dev, RGE_REG_CHIP_CMD, cmd.as_u32);

  rge_reg_wr8 (dev, RGE_REG_CHIP_CMD, (rge_reg_chip_cmd_t) { .reset = 1 }.as_u32);

  if (rge_reg_poll (vm, dev, RGE_REG_CHIP_CMD, 8, (rge_reg_chip_cmd_t) { .reset = 1 }.as_u32, 0,
		    1e-4, 1e-2) != VNET_DEV_OK)
    log_err (dev, "reset timeout");
}

static void
rge_set_aspm_clkreq (vnet_dev_t *dev, int enable)
{
  const rge_chip_info_t *ci = rge_get_chip_info (dev);
  rge_reg_clkreq_t ck = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_CLKREQ) };
  rge_reg_config5_t c5 = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_CONFIG5) };

  ck.force_clkreq = 0;
  rge_reg_wr8 (dev, RGE_REG_CLKREQ, ck.as_u32);

  rge_cfg_unlock (dev);

  if (ci->clkreq_in_int_cfg0)
    {
      rge_reg_int_cfg0_t ic = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_INT_CFG0) };
      ic.clkreq_en = enable;
      rge_reg_wr8 (dev, RGE_REG_INT_CFG0, ic.as_u32);
    }
  else
    {
      rge_reg_config2_t c2 = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_CONFIG2) };
      c2.clkreq_en = enable;
      rge_reg_wr8 (dev, RGE_REG_CONFIG2, c2.as_u32);
    }

  c5.aspm_en = enable;
  rge_reg_wr8 (dev, RGE_REG_CONFIG5, c5.as_u32);

  rge_cfg_lock (dev);
}

static u16
rge_fifo_nf (rge_chip_t chip, u32 mtu)
{
  u32 v;

  if (chip == RGE_CHIP_8127A)
    v = mtu < 9500 ? 17171 + mtu : 7671 + 2 * mtu;
  else if (chip == RGE_CHIP_8126A)
    v = mtu < 9500 ? 14447 + mtu : 4947 + 2 * mtu;
  else if (mtu < 9500)
    v = 14215 + mtu;
  else
    return 0x5ca;

  return v >> 4;
}

static u16
rge_fifo_ne (rge_chip_t chip, u32 mtu)
{
  if (chip == RGE_CHIP_8127A)
    return mtu < 9500 ? 0x2c4a : (190910 - mtu) >> 4;
  if (chip == RGE_CHIP_8126A)
    return mtu < 9500 ? 0x107c : (77033 - mtu) >> 4;
  return 0x6be;
}

static void
rge_wait_ll_share_fifo_ready (vlib_main_t *vm, vnet_dev_t *dev)
{
  rge_reg_misc_d2_t ready = { .ll_share_fifo_ready = 1 };

  if (rge_reg_poll (vm, dev, RGE_REG_MISC_D2, 16, ready.as_u32, ready.as_u32, 1e-4, 1e-3) !=
      VNET_DEV_OK)
    log_warn (dev, "ll share fifo not ready");
}

static void
rge_exit_oob (vlib_main_t *vm, vnet_dev_t *dev)
{
  rge_device_t *rd = rge_get_device (dev);
  rge_reg_mcu_cmd_t mcu;

  rge_disable_rx_filter (dev);

  /* disable realwow */
  rge_mac_ocp_wr (dev, 0xc0bc, 0x00ff);

  rge_nic_reset (vm, dev);

  mcu.as_u32 = rge_reg_rd8 (dev, RGE_REG_MCU_CMD);
  mcu.now_is_oob = 0;
  rge_reg_wr8 (dev, RGE_REG_MCU_CMD, mcu.as_u32);

  rge_mac_ocp_modify (dev, 0xe8de, 0x4000, 0);
  rge_wait_ll_share_fifo_ready (vm, dev);

  rge_mac_ocp_wr (dev, 0xc0a6, rge_fifo_nf (rd->chip, 1500));
  rge_mac_ocp_wr (dev, 0xc0aa, rge_fifo_ne (rd->chip, 1500));
  rge_mac_ocp_wr (dev, 0xc01e, 0x5555);
  rge_wait_ll_share_fifo_ready (vm, dev);
}

#define RGE_MAC_MCU_LOG2_PAGE_SIZE 8
#define RGE_MAC_MCU_PAGE_SIZE	   (1 << RGE_MAC_MCU_LOG2_PAGE_SIZE)
#define RGE_MAC_MCU_VERSION_PAGE   2
/* patch code ends with its version, also kept in the version registers */
#define RGE_MAC_MCU_VERSION_LEN 4

static void
rge_mac_mcu_page (vnet_dev_t *dev, u16 page)
{
  rge_mac_ocp_modify (dev, RGE_MAC_OCP_MCU_PAGE, (rge_mac_mcu_page_t) { .page = 3 }.as_u16,
		      (rge_mac_mcu_page_t) { .page = page }.as_u16);
}

void
rge_mac_mcu_config (vlib_main_t *vm, vnet_dev_t *dev)
{
  const rge_mac_mcu_t *mm = rge_get_device (dev)->hw_cfg->mac_mcu;
  const u16 *ver;
  int loaded = 1;

  rge_mac_ocp_wr (dev, RGE_MAC_OCP_MCU_BP_EN, 0);
  for (u32 i = 0; i < RGE_MAC_MCU_N_BP; i++)
    rge_mac_ocp_wr (dev, RGE_MAC_OCP_MCU_BP_ADDR + 2 * i, 0);

  /* vendor drivers wait 3 ms before turning breakpoints off */
  vlib_process_suspend (vm, 3e-3);
  rge_mac_ocp_wr (dev, RGE_MAC_OCP_MCU_BP_CTRL, 0);

  if (mm == 0)
    return;

  ver = mm->code + mm->n_code - RGE_MAC_MCU_VERSION_LEN;
  rge_mac_mcu_page (dev, RGE_MAC_MCU_VERSION_PAGE);
  for (u32 i = 0; i < RGE_MAC_MCU_VERSION_LEN; i++)
    if (rge_mac_ocp_rd (dev, RGE_MAC_OCP_MCU_VERSION + 2 * i) != ver[i])
      loaded = 0;

  if (loaded == 0)
    {
      for (u32 i = 0; i < mm->n_code; i++)
	{
	  u32 off = i & (RGE_MAC_MCU_PAGE_SIZE - 1);

	  if (off == 0)
	    rge_mac_mcu_page (dev, i >> RGE_MAC_MCU_LOG2_PAGE_SIZE);
	  rge_mac_ocp_wr (dev, RGE_MAC_OCP_MCU_RAM + 2 * off, mm->code[i]);
	}

      rge_mac_mcu_page (dev, RGE_MAC_MCU_VERSION_PAGE);
      for (u32 i = 0; i < RGE_MAC_MCU_VERSION_LEN; i++)
	rge_mac_ocp_wr (dev, RGE_MAC_OCP_MCU_VERSION + 2 * i, ver[i]);
    }

  rge_mac_mcu_page (dev, 0);

  rge_mac_ocp_wr (dev, RGE_MAC_OCP_MCU_BP_CTRL, (rge_mac_mcu_bp_ctrl_t) { .enable = 1 }.as_u16);
  for (u32 i = 0; i < RGE_MAC_MCU_N_BP; i++)
    rge_mac_ocp_wr (dev, RGE_MAC_OCP_MCU_BP_ADDR + 2 * i, mm->bp[i]);
  rge_mac_ocp_wr (dev, RGE_MAC_OCP_MCU_BP_EN, mm->bp_en);

  log_debug (dev, "MAC MCU patch %04x%04x%04x%04x %s", ver[0], ver[1], ver[2], ver[3],
	     loaded ? "already loaded" : "loaded");
}

void
rge_hw_init (vlib_main_t *vm, vnet_dev_t *dev)
{
  u32 v;

  rge_exit_oob (vm, dev);
  rge_set_aspm_clkreq (dev, 0);

  /* disable UPS */
  rge_mac_ocp_modify (dev, 0xd40a, 0x0010, 0);

  rge_mac_mcu_config (vm, dev);

  /* mask PCIe uncorrectable error status bit 20 (unsupported request) */
  if (rge_csi_rd (dev, 0x108, &v) == VNET_DEV_OK)
    rge_csi_wr (dev, 0x108, v | (1 << 20));

  rge_nic_reset (vm, dev);
}

static void
rge_clear_int_miti (vnet_dev_t *dev)
{
  const rge_chip_info_t *ci = rge_get_chip_info (dev);
  u32 end = RGE_REG_INT_MITI0 + (ci->int_miti_ver == 4 || ci->int_miti_ver == 5 ? 0x80 : 0x100);
  rge_reg_int_cfg0_t ic;

  for (u32 r = RGE_REG_INT_MITI0; r < end; r += 4)
    rge_reg_wr32 (dev, r, 0);

  if (ci->int_miti_ver != 4 && ci->int_miti_ver != 5)
    return;

  ic.as_u32 = rge_reg_rd8 (dev, RGE_REG_INT_CFG0);
  ic.timeout0_bypass = ic.mitigation_bypass = 0;
  if (ci->int_miti_ver == 5)
    ic.rdu_bypass = 0;
  rge_reg_wr8 (dev, RGE_REG_INT_CFG0, ic.as_u32);
  rge_reg_wr16 (dev, RGE_REG_INT_CFG1, 0);
}

void
rge_hw_config (vlib_main_t *vm, vnet_dev_t *dev)
{
  const rge_chip_info_t *ci = rge_get_chip_info (dev);
  rge_reg_config1_t c1;
  rge_reg_misc_d0_t d0;
  rge_reg_ppsw_t ppsw;
  rge_reg_int_cfg0_t ic;
  rge_reg_misc_1880_t m1880;

  rge_nic_reset (vm, dev);
  rge_set_aspm_clkreq (dev, 0);

  rge_cfg_unlock (dev);

  /* disable magic packet */
  rge_mac_ocp_wr (dev, 0xc0b6, 0);

  rge_reg_wr32 (dev, RGE_REG_TX_CONFIG,
		(rge_reg_tx_config_t) {
		  .tx_no_close = 1,
		  .dma_burst = RGE_DMA_BURST_UNLIMITED,
		  .ifg = RGE_IFG_SHORTEST,
		}
		  .as_u32);

  if (ci->has_tcam_cfg)
    rge_reg_wr16 (dev, RGE_REG_TCAM_CFG, 0x221b);

  if (ci->has_l1_timeout)
    {
      u32 v;
      if (rge_csi_rd (dev, 0x890, &v) == VNET_DEV_OK)
	rge_csi_wr (dev, 0x890, v & ~1);
    }

  c1.as_u32 = rge_reg_rd8 (dev, RGE_REG_CONFIG1);
  c1.speed_down = 0;
  rge_reg_wr8 (dev, RGE_REG_CONFIG1, c1.as_u32);

  rge_mac_ocp_init (dev, rge_mac_ocp_init_pre, ARRAY_LEN (rge_mac_ocp_init_pre));

  /* disable new TX descriptor format */
  rge_mac_ocp_modify (dev, 0xeb58, ci->tx_desc_fmt_disable_mask, 0);

  if (rge_get_device (dev)->chip == RGE_CHIP_8127A)
    {
      rge_reg_misc_20e4_t m = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_MISC_20E4) };
      m.tx_no_close = 1;
      rge_reg_wr8 (dev, RGE_REG_MISC_20E4, m.as_u32);
    }

  if (ci->has_rx_desc_cfg)
    {
      rge_reg_rx_desc_cfg_t d = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_RX_DESC_CFG) };
      d.rx_desc_v4 = ci->rx_desc_v4;
      d.rx_crc_drop = rge_get_device (dev)->hw_crc_strip;
      rge_reg_wr8 (dev, RGE_REG_RX_DESC_CFG, d.as_u32);
    }

  rge_mac_ocp_init (dev, rge_mac_ocp_init_main, ARRAY_LEN (rge_mac_ocp_init_main));

  d0.as_u32 = rge_reg_rd8 (dev, RGE_REG_MISC_D0);
  d0.no_dash_6 = 1;
  rge_reg_wr8 (dev, RGE_REG_MISC_D0, d0.as_u32);
  ppsw.as_u32 = rge_reg_rd8 (dev, RGE_REG_PPSW);
  ppsw.no_dash_6 = 1;
  rge_reg_wr8 (dev, RGE_REG_PPSW, ppsw.as_u32);
  d0.as_u32 = rge_reg_rd8 (dev, RGE_REG_MISC_D0);
  d0.no_dash_7 = 1;
  rge_reg_wr8 (dev, RGE_REG_MISC_D0, d0.as_u32);

  if (ci->mcu_cmd_bit0)
    {
      rge_reg_mcu_cmd_t mcu = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_MCU_CMD) };
      mcu.mcu_bit0 = 1;
      rge_reg_wr8 (dev, RGE_REG_MCU_CMD, mcu.as_u32);
    }

  rge_mac_ocp_init (dev, rge_mac_ocp_init_post, ARRAY_LEN (rge_mac_ocp_init_post));

  m1880.as_u32 = rge_reg_rd16 (dev, RGE_REG_MISC_1880);
  m1880.clear_on_init = 0;
  rge_reg_wr16 (dev, RGE_REG_MISC_1880, m1880.as_u32);

  rge_reg_wr32 (dev, RGE_REG_TIMER_INT0, 0);
  rge_reg_wr32 (dev, RGE_REG_TIMER_INT1, 0);
  rge_reg_wr32 (dev, RGE_REG_TIMER_INT2, 0);
  rge_reg_wr32 (dev, RGE_REG_TIMER_INT3, 0);

  rge_clear_int_miti (dev);

  ic.as_u32 = rge_reg_rd8 (dev, RGE_REG_INT_CFG0);
  ic.msix_enable = 0;
  rge_reg_wr8 (dev, RGE_REG_INT_CFG0, ic.as_u32);

  rge_cfg_lock (dev);
}
