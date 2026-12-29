/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/error_bootstrap.h>

#define rge_reg_counter_addr_lo_t_fields                                                           \
  __ (1, reset)                                                                                    \
  __ (2, _reserved1)                                                                               \
  __ (1, dump)                                                                                     \
  __ (2, _reserved4)                                                                               \
  __ (26, addr_lo)

#define rge_reg_int_cfg0_t_fields                                                                  \
  __ (1, msix_enable)                                                                              \
  __ (1, timeout0_bypass)                                                                          \
  __ (1, mitigation_bypass)                                                                        \
  __ (1, clkreq_en)                                                                                \
  __ (1, rdu_bypass)                                                                               \
  __ (1, msix_entry_num_mode)                                                                      \
  __ (26, _reserved6)

#define rge_reg_chip_cmd_t_fields                                                                  \
  __ (1, rx_buf_empty)                                                                             \
  __ (1, _reserved1)                                                                               \
  __ (1, tx_enable)                                                                                \
  __ (1, rx_enable)                                                                                \
  __ (1, reset)                                                                                    \
  __ (2, _reserved5)                                                                               \
  __ (1, stop_req)                                                                                 \
  __ (24, _reserved8)

#define rge_reg_isr0_t_fields                                                                      \
  __ (1, rx_ok)                                                                                    \
  __ (1, rx_err)                                                                                   \
  __ (1, tx_ok)                                                                                    \
  __ (1, tx_err)                                                                                   \
  __ (1, rx_desc_unavail)                                                                          \
  __ (1, link_chg)                                                                                 \
  __ (1, rx_fifo_over)                                                                             \
  __ (1, tx_desc_unavail)                                                                          \
  __ (1, sw_int)                                                                                   \
  __ (5, _reserved9)                                                                               \
  __ (1, pcs_timeout)                                                                              \
  __ (1, sys_err)                                                                                  \
  __ (16, _reserved16)

#define rge_reg_tx_config_t_fields                                                                 \
  __ (6, _reserved0)                                                                               \
  __ (1, tx_no_close)                                                                              \
  __ (1, _reserved7)                                                                               \
  __ (3, dma_burst)                                                                                \
  __ (6, _reserved11)                                                                              \
  __ (1, mac_loopback)                                                                             \
  __ (2, _reserved18)                                                                              \
  __ (3, ic_ver)                                                                                   \
  __ (1, xid_lo)                                                                                   \
  __ (2, ifg)                                                                                      \
  __ (5, xid_hi)                                                                                   \
  __ (1, _reserved31)

#define rge_reg_rx_config_t_fields                                                                 \
  __ (1, accept_all_phys)                                                                          \
  __ (1, accept_my_phys)                                                                           \
  __ (1, accept_multicast)                                                                         \
  __ (1, accept_broadcast)                                                                         \
  __ (1, accept_runt)                                                                              \
  __ (1, accept_err)                                                                               \
  __ (2, _reserved6)                                                                               \
  __ (3, dma_burst)                                                                                \
  __ (1, pause_slot_en)                                                                            \
  __ (1, _reserved12)                                                                              \
  __ (1, half_refetch)                                                                             \
  __ (1, fetch_multi)                                                                              \
  __ (1, int_128)                                                                                  \
  __ (5, _reserved16)                                                                              \
  __ (1, close_multiple)                                                                           \
  __ (1, inner_vlan)                                                                               \
  __ (1, outer_vlan)                                                                               \
  __ (1, desc_v3)                                                                                  \
  __ (4, _reserved25)                                                                              \
  __ (3, fetch_number)

#define rge_reg_cfg9346_t_fields                                                                   \
  __ (6, _reserved0)                                                                               \
  __ (2, eem)                                                                                      \
  __ (24, _reserved8)

#define rge_reg_config1_t_fields                                                                   \
  __ (1, pm_enable)                                                                                \
  __ (1, vpd)                                                                                      \
  __ (1, iomap)                                                                                    \
  __ (1, memmap)                                                                                   \
  __ (1, speed_down)                                                                               \
  __ (1, _reserved5)                                                                               \
  __ (1, leds0)                                                                                    \
  __ (1, leds1)                                                                                    \
  __ (24, _reserved8)

#define rge_reg_config2_t_fields                                                                   \
  __ (7, _reserved0)                                                                               \
  __ (1, clkreq_en)                                                                                \
  __ (24, _reserved8)

#define rge_reg_config5_t_fields                                                                   \
  __ (1, aspm_en)                                                                                  \
  __ (31, _reserved1)

#define rge_reg_csiar_t_fields                                                                     \
  __ (12, addr)                                                                                    \
  __ (4, byte_en)                                                                                  \
  __ (3, func)                                                                                     \
  __ (12, _reserved19)                                                                             \
  __ (1, flag)

#define rge_reg_phy_status_t_fields                                                                \
  __ (1, full_duplex)                                                                              \
  __ (1, link_up)                                                                                  \
  __ (1, speed_10)                                                                                 \
  __ (1, speed_100)                                                                                \
  __ (1, speed_1000)                                                                               \
  __ (1, rx_flow_ctrl)                                                                             \
  __ (1, tx_flow_ctrl)                                                                             \
  __ (1, phy_ready)                                                                                \
  __ (1, _reserved8)                                                                               \
  __ (1, speed_2500_lite)                                                                          \
  __ (1, speed_2500)                                                                               \
  __ (1, speed_5000_lite)                                                                          \
  __ (1, speed_5000)                                                                               \
  __ (1, speed_10000_lite)                                                                         \
  __ (1, speed_10000)                                                                              \
  __ (17, _reserved15)

#define rge_reg_pmch_t_fields                                                                      \
  __ (6, _reserved0)                                                                               \
  __ (1, d3hot_no_pll_down)                                                                        \
  __ (1, d3cold_no_pll_down)                                                                       \
  __ (24, _reserved8)

#define rge_reg_ocp_t_fields                                                                       \
  __ (16, data)                                                                                    \
  __ (15, addr)                                                                                    \
  __ (1, flag)

#define rge_reg_ephyar_t_fields                                                                    \
  __ (16, data)                                                                                    \
  __ (7, addr)                                                                                     \
  __ (8, _reserved23)                                                                              \
  __ (1, flag)

#define rge_reg_misc_d0_t_fields                                                                   \
  __ (6, _reserved0)                                                                               \
  __ (1, no_dash_6)                                                                                \
  __ (1, no_dash_7)                                                                                \
  __ (24, _reserved8)

#define rge_reg_misc_d2_t_fields                                                                   \
  __ (9, _reserved0)                                                                               \
  __ (1, ll_share_fifo_ready)                                                                      \
  __ (22, _reserved10)

#define rge_reg_mcu_cmd_t_fields                                                                   \
  __ (1, mcu_bit0)                                                                                 \
  __ (3, _reserved1)                                                                               \
  __ (1, rx_fifo_empty)                                                                            \
  __ (1, tx_fifo_empty)                                                                            \
  __ (1, _reserved6)                                                                               \
  __ (1, now_is_oob)                                                                               \
  __ (24, _reserved8)

#define rge_reg_rx_desc_cfg_t_fields                                                               \
  __ (1, rx_crc_drop)                                                                              \
  __ (1, rx_desc_v4)                                                                               \
  __ (30, _reserved2)

#define rge_reg_intr_mitigate_t_fields                                                             \
  __ (2, fifo_idle)                                                                                \
  __ (6, _reserved2)                                                                               \
  __ (1, fifo_idle_8)                                                                              \
  __ (23, _reserved9)

#define rge_reg_clkreq_t_fields                                                                    \
  __ (7, _reserved0)                                                                               \
  __ (1, force_clkreq)                                                                             \
  __ (24, _reserved8)

#define rge_reg_ppsw_t_fields                                                                      \
  __ (3, _reserved0)                                                                               \
  __ (1, rxdv_gate)                                                                                \
  __ (2, _reserved4)                                                                               \
  __ (1, no_dash_6)                                                                                \
  __ (25, _reserved7)

#define rge_reg_q_num_ctrl_t_fields                                                                \
  __ (2, _reserved0)                                                                               \
  __ (3, rx_q_num)                                                                                 \
  __ (27, _reserved5)

#define rge_reg_misc_1880_t_fields                                                                 \
  __ (4, _reserved0)                                                                               \
  __ (2, clear_on_init)                                                                            \
  __ (26, _reserved6)

#define rge_reg_misc_20e4_t_fields                                                                 \
  __ (2, _reserved0)                                                                               \
  __ (1, tx_no_close)                                                                              \
  __ (29, _reserved3)

#define rge_reg_rss_ctrl_t_fields                                                                  \
  __ (1, ipv4_tcp)                                                                                 \
  __ (1, ipv4)                                                                                     \
  __ (1, ipv6_tcp)                                                                                 \
  __ (1, ipv6)                                                                                     \
  __ (1, ipv6_ext)                                                                                 \
  __ (1, ipv6_tcp_ext)                                                                             \
  __ (1, _reserved6)                                                                               \
  __ (1, half_supp)                                                                                \
  __ (3, indir_tbl_bits)                                                                           \
  __ (1, ipv4_udp)                                                                                 \
  __ (1, ipv6_udp)                                                                                 \
  __ (1, ipv6_udp_ext)                                                                             \
  __ (2, _reserved14)                                                                              \
  __ (3, rx_queue_bits)                                                                            \
  __ (12, _reserved19)                                                                             \
  __ (1, hq_q_sup)

#define rge_reg_isr_queue_t_fields                                                                 \
  __ (1, rx_ok)                                                                                    \
  __ (1, rx_desc_unavail)                                                                          \
  __ (30, _reserved2)

#define rge_reg_cplus_cmd_t_fields                                                                 \
  __ (5, _reserved0)                                                                               \
  __ (1, rx_chksum)                                                                                \
  __ (1, rx_vlan)                                                                                  \
  __ (25, _reserved7)

#define RGE_REG_STRUCT(n)                                                                          \
  typedef union                                                                                    \
  {                                                                                                \
    struct                                                                                         \
    {                                                                                              \
      n##_fields;                                                                                  \
    };                                                                                             \
    u32 as_u32;                                                                                    \
  } n;                                                                                             \
  STATIC_ASSERT_SIZEOF (n, 4);

#define __(n, f) u32 f : n;
RGE_REG_STRUCT (rge_reg_counter_addr_lo_t);
RGE_REG_STRUCT (rge_reg_int_cfg0_t);
RGE_REG_STRUCT (rge_reg_chip_cmd_t);
RGE_REG_STRUCT (rge_reg_isr0_t);
RGE_REG_STRUCT (rge_reg_tx_config_t);
RGE_REG_STRUCT (rge_reg_rx_config_t);
RGE_REG_STRUCT (rge_reg_cfg9346_t);
RGE_REG_STRUCT (rge_reg_config1_t);
RGE_REG_STRUCT (rge_reg_config2_t);
RGE_REG_STRUCT (rge_reg_config5_t);
RGE_REG_STRUCT (rge_reg_csiar_t);
RGE_REG_STRUCT (rge_reg_phy_status_t);
RGE_REG_STRUCT (rge_reg_pmch_t);
RGE_REG_STRUCT (rge_reg_ocp_t);
RGE_REG_STRUCT (rge_reg_ephyar_t);
RGE_REG_STRUCT (rge_reg_misc_d0_t);
RGE_REG_STRUCT (rge_reg_misc_d2_t);
RGE_REG_STRUCT (rge_reg_mcu_cmd_t);
RGE_REG_STRUCT (rge_reg_rx_desc_cfg_t);
RGE_REG_STRUCT (rge_reg_intr_mitigate_t);
RGE_REG_STRUCT (rge_reg_clkreq_t);
RGE_REG_STRUCT (rge_reg_ppsw_t);
RGE_REG_STRUCT (rge_reg_q_num_ctrl_t);
RGE_REG_STRUCT (rge_reg_misc_1880_t);
RGE_REG_STRUCT (rge_reg_misc_20e4_t);
RGE_REG_STRUCT (rge_reg_rss_ctrl_t);
RGE_REG_STRUCT (rge_reg_cplus_cmd_t);
RGE_REG_STRUCT (rge_reg_isr_queue_t);
#undef __

/* offset, name, width, fields */
#define foreach_rge_reg                                                                            \
  _ (0x0000, MAC0, 32, )                                                                           \
  _ (0x0004, MAC4, 32, )                                                                           \
  _ (0x0008, MAR0, 32, )                                                                           \
  _ (0x000c, MAR4, 32, )                                                                           \
  _ (0x0010, COUNTER_ADDR_LO, 32, rge_reg_counter_addr_lo_t_fields)                                \
  _ (0x0014, COUNTER_ADDR_HI, 32, )                                                                \
  _ (0x0020, TX_DESC_ADDR_LO, 32, )                                                                \
  _ (0x0024, TX_DESC_ADDR_HI, 32, )                                                                \
  _ (0x0034, INT_CFG0, 8, rge_reg_int_cfg0_t_fields)                                               \
  _ (0x0037, CHIP_CMD, 8, rge_reg_chip_cmd_t_fields)                                               \
  _ (0x0038, IMR0, 32, rge_reg_isr0_t_fields)                                                      \
  _ (0x003c, ISR0, 32, rge_reg_isr0_t_fields)                                                      \
  _ (0x0040, TX_CONFIG, 32, rge_reg_tx_config_t_fields)                                            \
  _ (0x0044, RX_CONFIG, 32, rge_reg_rx_config_t_fields)                                            \
  _ (0x0050, CFG9346, 8, rge_reg_cfg9346_t_fields)                                                 \
  _ (0x0052, CONFIG1, 8, rge_reg_config1_t_fields)                                                 \
  _ (0x0053, CONFIG2, 8, rge_reg_config2_t_fields)                                                 \
  _ (0x0056, CONFIG5, 8, rge_reg_config5_t_fields)                                                 \
  _ (0x0057, TDFNR, 8, )                                                                           \
  _ (0x0058, TIMER_INT0, 32, )                                                                     \
  _ (0x005c, TIMER_INT1, 32, )                                                                     \
  _ (0x0064, CSIDR, 32, )                                                                          \
  _ (0x0068, CSIAR, 32, rge_reg_csiar_t_fields)                                                    \
  _ (0x006c, PHY_STATUS, 16, rge_reg_phy_status_t_fields)                                          \
  _ (0x006f, PMCH, 8, rge_reg_pmch_t_fields)                                                       \
  _ (0x007a, INT_CFG1, 16, )                                                                       \
  _ (0x0080, EPHYAR, 32, rge_reg_ephyar_t_fields)                                                  \
  _ (0x008c, TIMER_INT2, 32, )                                                                     \
  _ (0x00b0, MAC_OCP, 32, rge_reg_ocp_t_fields)                                                    \
  _ (0x00b8, PHY_OCP, 32, rge_reg_ocp_t_fields)                                                    \
  _ (0x00d0, MISC_D0, 8, rge_reg_misc_d0_t_fields)                                                 \
  _ (0x00d2, MISC_D2, 16, rge_reg_misc_d2_t_fields)                                                \
  _ (0x00d3, MCU_CMD, 8, rge_reg_mcu_cmd_t_fields)                                                 \
  _ (0x00d8, RX_DESC_CFG, 8, rge_reg_rx_desc_cfg_t_fields)                                         \
  _ (0x00da, RX_MAX_SIZE, 16, )                                                                    \
  _ (0x00e0, CPLUS_CMD, 16, rge_reg_cplus_cmd_t_fields)                                            \
  _ (0x00e2, INTR_MITIGATE, 16, rge_reg_intr_mitigate_t_fields)                                    \
  _ (0x00e4, RX_DESC_ADDR_LO, 32, )                                                                \
  _ (0x00e8, RX_DESC_ADDR_HI, 32, )                                                                \
  _ (0x00f1, CLKREQ, 8, rge_reg_clkreq_t_fields)                                                   \
  _ (0x00f2, PPSW, 8, rge_reg_ppsw_t_fields)                                                       \
  _ (0x00f4, TIMER_INT3, 32, )                                                                     \
  _ (0x0382, TCAM_CFG, 16, )                                                                       \
  _ (0x0a00, INT_MITI0, 32, )                                                                      \
  _ (0x1880, MISC_1880, 16, rge_reg_misc_1880_t_fields)                                            \
  _ (0x19e0, BACKUP_ADDR0, 32, )                                                                   \
  _ (0x19e4, BACKUP_ADDR4, 16, )                                                                   \
  _ (0x2100, TX_DESC_ADDR_Q1_LO, 32, )                                                             \
  _ (0x20e4, MISC_20E4, 8, rge_reg_misc_20e4_t_fields)                                             \
  _ (0x2800, SW_TAIL_PTR0, 16, )                                                                   \
  _ (0x2802, HW_CLO_PTR0, 16, )                                                                    \
  _ (0x0d30, SW_TAIL_PTR0_V2, 32, )                                                                \
  _ (0x0d34, HW_CLO_PTR0_V2, 32, )                                                                 \
  _ (0x0800, IMR1, 16, rge_reg_isr_queue_t_fields)                                                 \
  _ (0x0802, ISR1, 8, rge_reg_isr_queue_t_fields)                                                  \
  _ (0x4000, RX_DESC_ADDR_Q1_LO, 32, )                                                             \
  _ (0x4500, RSS_CTRL, 32, rge_reg_rss_ctrl_t_fields)                                              \
  _ (0x4600, RSS_KEY, 32, )                                                                        \
  _ (0x4700, RSS_INDIR_TBL, 32, )                                                                  \
  _ (0x4800, Q_NUM_CTRL, 16, rge_reg_q_num_ctrl_t_fields)

typedef enum
{
#define _(o, n, w, f) RGE_REG_##n = (o),
  foreach_rge_reg
#undef _
} rge_reg_t;

/* queue 0 uses RX_DESC_ADDR_LO and ISR0 */
#define RGE_REG_RX_DESC_ADDR_QN_LO(q) (RGE_REG_RX_DESC_ADDR_Q1_LO + ((q) - 1) * 8)
#define RGE_REG_ISRN(q)		      (RGE_REG_ISR1 + ((q) - 1) * 4)
#define RGE_REG_IMRN(q)		      (RGE_REG_IMR1 + ((q) - 1) * 4)

/* standard MII registers, reached through PHY OCP at 0xa400 + 2 * reg */
#define RGE_PHY_OCP_MII(r) (0xa400 + 2 * (r))

#define foreach_rge_phy_ocp_reg                                                                    \
  _ (RGE_PHY_OCP_MII (0x00), BMCR)                                                                 \
  _ (RGE_PHY_OCP_MII (0x01), BMSR)                                                                 \
  _ (RGE_PHY_OCP_MII (0x04), ADVERTISE)                                                            \
  _ (RGE_PHY_OCP_MII (0x05), LPA)                                                                  \
  _ (RGE_PHY_OCP_MII (0x06), EXPANSION)                                                            \
  _ (RGE_PHY_OCP_MII (0x09), CTRL1000)                                                             \
  _ (RGE_PHY_OCP_MII (0x0a), STAT1000)                                                             \
  _ (0xa420, PHY_STATE)                                                                            \
  _ (0xa428, GIGA_LITE)                                                                            \
  _ (0xa430, PHY_CTRL1)                                                                            \
  _ (0xa5b4, LEGACY_CTRL)                                                                          \
  _ (0xa5d4, ADV_MGBASE)                                                                           \
  _ (0xa5d6, LPA_MGBASE)                                                                           \
  _ (0xa5ea, MGBASE_LITE)                                                                          \
  _ (0xb800, PATCH_STATUS)                                                                         \
  _ (0xb820, PATCH_CTRL)

typedef enum
{
#define _(o, n) RGE_PHY_OCP_##n = (o),
  foreach_rge_phy_ocp_reg
#undef _
} rge_phy_ocp_reg_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 6;
    u16 speed_1000 : 1;
    u16 collision_test : 1;
    u16 full_duplex : 1;
    u16 an_restart : 1;
    u16 isolate : 1;
    u16 power_down : 1;
    u16 an_enable : 1;
    u16 speed_100 : 1;
    u16 loopback : 1;
    u16 reset : 1;
  };
  u16 as_u16;
} rge_phy_bmcr_t;

typedef union
{
  struct
  {
    u16 extended_caps : 1;
    u16 jabber : 1;
    u16 link_status : 1;
    u16 an_ability : 1;
    u16 remote_fault : 1;
    u16 an_complete : 1;
    u16 _reserved6 : 10;
  };
  u16 as_u16;
} rge_phy_bmsr_t;

typedef union
{
  struct
  {
    u16 selector : 5;
    u16 adv_10_half : 1;
    u16 adv_10_full : 1;
    u16 adv_100_half : 1;
    u16 adv_100_full : 1;
    u16 adv_100_base4 : 1;
    u16 pause_cap : 1;
    u16 pause_asym : 1;
    u16 _reserved12 : 4;
  };
  u16 as_u16;
} rge_phy_advertise_t;

typedef union
{
  struct
  {
    u16 selector : 5;
    u16 lp_10_half : 1;
    u16 lp_10_full : 1;
    u16 lp_100_half : 1;
    u16 lp_100_full : 1;
    u16 lp_100_base4 : 1;
    u16 pause_cap : 1;
    u16 pause_asym : 1;
    u16 _reserved12 : 1;
    u16 remote_fault : 1;
    u16 ack : 1;
    u16 next_page : 1;
  };
  u16 as_u16;
} rge_phy_lpa_t;

typedef union
{
  struct
  {
    u16 lp_an_able : 1;
    u16 _reserved1 : 15;
  };
  u16 as_u16;
} rge_phy_expansion_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 8;
    u16 adv_1000_half : 1;
    u16 adv_1000_full : 1;
    u16 _reserved10 : 6;
  };
  u16 as_u16;
} rge_phy_ctrl1000_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 10;
    u16 lp_1000_half : 1;
    u16 lp_1000_full : 1;
    u16 _reserved12 : 4;
  };
  u16 as_u16;
} rge_phy_stat1000_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 7;
    u16 adv_2500_full : 1;
    u16 adv_5000_full : 1;
    u16 _reserved9 : 3;
    u16 adv_10000_full : 1;
    u16 _reserved13 : 3;
  };
  u16 as_u16;
} rge_phy_adv_mgbase_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 5;
    u16 lp_2500_full : 1;
    u16 lp_5000_full : 1;
    u16 _reserved7 : 4;
    u16 lp_10000_full : 1;
    u16 _reserved12 : 4;
  };
  u16 as_u16;
} rge_phy_lpa_mgbase_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 9;
    u16 enable : 1;
    u16 _reserved10 : 6;
  };
  u16 as_u16;
} rge_phy_giga_lite_t;

typedef union
{
  struct
  {
    u16 lite_2500 : 1;
    u16 lite_5000 : 1;
    u16 lite_10000 : 1;
    u16 _reserved3 : 13;
  };
  u16 as_u16;
} rge_phy_mgbase_lite_t;

typedef union
{
  struct
  {
    u16 state : 3;
    u16 _reserved3 : 13;
  };
  u16 as_u16;
} rge_phy_state_t;

#define RGE_PHY_STATE_LAN_ON 3

typedef union
{
  struct
  {
    u16 _reserved0 : 2;
    u16 aldps_en : 1;
    u16 _reserved3 : 13;
  };
  u16 as_u16;
} rge_phy_ctrl1_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 15;
    u16 legacy_force_en : 1;
  };
  u16 as_u16;
} rge_phy_legacy_ctrl_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 6;
    u16 patch_ready : 1;
    u16 _reserved7 : 9;
  };
  u16 as_u16;
} rge_phy_patch_status_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 4;
    u16 patch_req : 1;
    u16 _reserved5 : 11;
  };
  u16 as_u16;
} rge_phy_patch_ctrl_t;

/* MAC MCU patch RAM and breakpoints, reached through MAC OCP */
#define foreach_rge_mac_ocp_reg                                                                    \
  _ (0xe446, MCU_PAGE)                                                                             \
  _ (0xf800, MCU_RAM)                                                                              \
  _ (0xf9f8, MCU_VERSION)                                                                          \
  _ (0xfc26, MCU_BP_CTRL)                                                                          \
  _ (0xfc28, MCU_BP_ADDR)                                                                          \
  _ (0xfc48, MCU_BP_EN)

typedef enum
{
#define _(o, n) RGE_MAC_OCP_##n = (o),
  foreach_rge_mac_ocp_reg
#undef _
} rge_mac_ocp_reg_t;

typedef union
{
  struct
  {
    u16 page : 2;
    u16 _reserved2 : 14;
  };
  u16 as_u16;
} rge_mac_mcu_page_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 15;
    u16 enable : 1;
  };
  u16 as_u16;
} rge_mac_mcu_bp_ctrl_t;
