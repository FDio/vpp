/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/error_bootstrap.h>
#include <vppinfra/format.h>
#include <vnet/vnet.h>
#include <vnet/dev/dev.h>

#define ixge_reg_ctrl_t_fields                                                                     \
  __ (2, _reserved0)                                                                               \
  __ (1, pcie_master_dis)                                                                          \
  __ (1, link_reset)                                                                               \
  __ (22, _reserved4)                                                                              \
  __ (1, reset)                                                                                    \
  __ (5, _reserved27)

#define ixge_reg_status_t_fields                                                                   \
  __ (2, _reserved0)                                                                               \
  __ (2, lan_id)                                                                                   \
  __ (15, _reserved4)                                                                              \
  __ (1, pcie_master_ena)                                                                          \
  __ (12, _reserved20)

#define ixge_reg_ctrl_ext_t_fields                                                                 \
  __ (14, _reserved0)                                                                              \
  __ (1, pf_reset_done)                                                                            \
  __ (1, _reserved15)                                                                              \
  __ (1, no_snoop_dis)                                                                             \
  __ (1, relaxed_ordering_dis)                                                                     \
  __ (10, _reserved18)                                                                             \
  __ (1, driver_loaded)                                                                            \
  __ (3, _reserved29)

#define ixge_reg_srrctl_t_fields                                                                   \
  __ (7, bsizepacket)                                                                              \
  __ (1, _reserved7)                                                                               \
  __ (6, bsizeheader)                                                                              \
  __ (8, _reserved14)                                                                              \
  __ (3, rdmts)                                                                                    \
  __ (3, desc_type)                                                                                \
  __ (1, drop_en)                                                                                  \
  __ (3, _reserved29)

#define ixge_reg_rxdctl_t_fields                                                                   \
  __ (14, rlpml)                                                                                   \
  __ (1, _reserved14)                                                                              \
  __ (1, rlpml_en)                                                                                 \
  __ (9, _reserved16)                                                                              \
  __ (1, enable)                                                                                   \
  __ (1, sw_flush)                                                                                 \
  __ (3, _reserved27)                                                                              \
  __ (1, vlan_strip)                                                                               \
  __ (1, _reserved31)

#define ixge_reg_rdrxctl_t_fields                                                                  \
  __ (1, _reserved0)                                                                               \
  __ (1, crc_strip)                                                                                \
  __ (1, _reserved2)                                                                               \
  __ (1, dma_init_done)                                                                            \
  __ (28, _reserved4)

#define ixge_reg_rxctrl_t_fields                                                                   \
  __ (1, rx_enable)                                                                                \
  __ (31, _reserved1)

#define ixge_reg_pbsize_t_fields                                                                   \
  __ (10, _reserved0)                                                                              \
  __ (10, size_kb)                                                                                 \
  __ (12, _reserved20)

#define ixge_reg_hlreg0_t_fields                                                                   \
  __ (1, tx_crc_ena)                                                                               \
  __ (1, rx_crc_strip)                                                                             \
  __ (1, jumbo_ena)                                                                                \
  __ (7, _reserved3)                                                                               \
  __ (1, tx_pad_ena)                                                                               \
  __ (4, _reserved11)                                                                              \
  __ (1, loopback)                                                                                 \
  __ (1, mdc_speed)                                                                                \
  __ (1, cont_mdc)                                                                                 \
  __ (2, _reserved18)                                                                              \
  __ (4, prepend)                                                                                  \
  __ (3, _reserved24)                                                                              \
  __ (1, rx_len_err_ena)                                                                           \
  __ (1, rx_pad_strip_ena)                                                                         \
  __ (3, _reserved29)

#define ixge_reg_msca_t_fields                                                                     \
  __ (16, addr)                                                                                    \
  __ (5, dev_type)                                                                                 \
  __ (5, phy_addr)                                                                                 \
  __ (2, opcode)                                                                                   \
  __ (2, st_code)                                                                                  \
  __ (1, mdi_command)                                                                              \
  __ (1, mdi_in_progress_ena)

#define ixge_reg_msrwd_t_fields                                                                    \
  __ (16, write_data)                                                                              \
  __ (16, read_data)

#define ixge_reg_maxfrs_t_fields                                                                   \
  __ (16, _reserved0)                                                                              \
  __ (16, max_frame_size)

#define ixge_reg_mflcn_t_fields                                                                    \
  __ (1, pass_mac_ctrl_frames)                                                                     \
  __ (1, discard_pause_frames)                                                                     \
  __ (1, rx_prio_flow_ctrl_ena)                                                                    \
  __ (1, rx_flow_ctrl_ena)                                                                         \
  __ (28, _reserved4)

#define ixge_reg_fccfg_t_fields                                                                    \
  __ (3, _reserved0)                                                                               \
  __ (1, tx_link_flow_ctrl_ena)                                                                    \
  __ (1, tx_prio_flow_ctrl_ena)                                                                    \
  __ (27, _reserved5)

#define ixge_reg_links_t_fields                                                                    \
  __ (27, _reserved0)                                                                              \
  __ (1, speed_non_std)                                                                            \
  __ (2, speed)                                                                                    \
  __ (1, link_up)                                                                                  \
  __ (1, kx_an_completed)

#define ixge_reg_mmngc_t_fields                                                                    \
  __ (1, mng_veto)                                                                                 \
  __ (31, _reserved1)

#define ixge_reg_dmatxctl_t_fields                                                                 \
  __ (1, tx_enable)                                                                                \
  __ (31, _reserved1)

#define ixge_reg_rxcsum_t_fields                                                                   \
  __ (12, _reserved0)                                                                              \
  __ (1, ippcse)                                                                                   \
  __ (1, pcsd)                                                                                     \
  __ (18, _reserved14)

#define ixge_reg_fctrl_t_fields                                                                    \
  __ (1, _reserved0)                                                                               \
  __ (1, store_bad_packets)                                                                        \
  __ (6, _reserved2)                                                                               \
  __ (1, mc_promisc_ena)                                                                           \
  __ (1, uc_promisc_ena)                                                                           \
  __ (1, bcast_accept_mode)                                                                        \
  __ (21, _reserved11)

#define ixge_reg_vlnctrl_t_fields                                                                  \
  __ (16, vlan_ether_type)                                                                         \
  __ (12, _reserved16)                                                                             \
  __ (1, cfi)                                                                                      \
  __ (1, cfi_ena)                                                                                  \
  __ (1, vlan_filter_ena)                                                                          \
  __ (1, _reserved31)

#define ixge_reg_mrqc_t_fields                                                                     \
  __ (4, mrqe)                                                                                     \
  __ (12, _reserved4)                                                                              \
  __ (1, ipv4_tcp)                                                                                 \
  __ (1, ipv4)                                                                                     \
  __ (1, ipv6_ex_tcp)                                                                              \
  __ (1, ipv6_ex)                                                                                  \
  __ (1, ipv6)                                                                                     \
  __ (1, ipv6_tcp)                                                                                 \
  __ (1, ipv4_udp)                                                                                 \
  __ (1, ipv6_udp)                                                                                 \
  __ (1, ipv6_ex_udp)                                                                              \
  __ (7, _reserved25)

#define ixge_reg_dca_txctrl_t_fields                                                               \
  __ (9, _reserved0)                                                                               \
  __ (1, desc_rd_relax_order_en)                                                                   \
  __ (1, _reserved10)                                                                              \
  __ (1, desc_wb_relax_order_en)                                                                   \
  __ (1, _reserved12)                                                                              \
  __ (1, data_rd_relax_order_en)                                                                   \
  __ (18, _reserved14)

#define ixge_reg_txdctl_t_fields                                                                   \
  __ (7, pthresh)                                                                                  \
  __ (1, _reserved7)                                                                               \
  __ (7, hthresh)                                                                                  \
  __ (1, _reserved15)                                                                              \
  __ (7, wthresh)                                                                                  \
  __ (2, _reserved23)                                                                              \
  __ (1, enable)                                                                                   \
  __ (1, sw_flush)                                                                                 \
  __ (5, _reserved27)

#define ixge_reg_secrxctrl_t_fields                                                                \
  __ (1, secrx_dis)                                                                                \
  __ (1, rx_dis)                                                                                   \
  __ (30, _reserved2)

#define ixge_reg_secrxstat_t_fields                                                                \
  __ (1, secrx_rdy)                                                                                \
  __ (31, _reserved1)

#define ixge_reg_eec_t_fields                                                                      \
  __ (8, _reserved0)                                                                               \
  __ (1, ee_present)                                                                               \
  __ (1, auto_read_done)                                                                           \
  __ (22, _reserved10)

#define ixge_reg_esdp_t_fields                                                                     \
  __ (2, _reserved0)                                                                               \
  __ (1, sfp_present)                                                                              \
  __ (1, sfp_tx_dis)                                                                               \
  __ (7, _reserved4)                                                                               \
  __ (1, sfp_tx_dis_dir)                                                                           \
  __ (20, _reserved12)

#define ixge_reg_i2cctl_t_fields                                                                   \
  __ (1, clk_in)                                                                                   \
  __ (1, clk_out)                                                                                  \
  __ (1, data_in)                                                                                  \
  __ (1, data_out)                                                                                 \
  __ (28, _reserved4)

#define ixge_reg_autoc_t_fields                                                                    \
  __ (7, _reserved0)                                                                               \
  __ (2, pma_pmd_10g)                                                                              \
  __ (1, pma_pmd_1g)                                                                               \
  __ (2, _reserved10)                                                                              \
  __ (1, an_restart)                                                                               \
  __ (3, link_mode)                                                                                \
  __ (16, _reserved16)

#define ixge_reg_autoc2_t_fields                                                                   \
  __ (16, _reserved0)                                                                              \
  __ (2, serial_pma_pmd_10g)                                                                       \
  __ (10, _reserved18)                                                                             \
  __ (3, link_dis)                                                                                 \
  __ (1, _reserved31)

#define ixge_reg_anlp1_t_fields                                                                    \
  __ (16, _reserved0)                                                                              \
  __ (4, an_state)                                                                                 \
  __ (12, _reserved20)

#define ixge_reg_eerd_t_fields                                                                     \
  __ (1, start)                                                                                    \
  __ (1, done)                                                                                     \
  __ (14, addr)                                                                                    \
  __ (16, data)

#define ixge_reg_swsm_t_fields                                                                     \
  __ (1, smbi)                                                                                     \
  __ (1, swesmbi)                                                                                  \
  __ (30, _reserved2)

#define ixge_reg_sw_fw_sync_t_fields                                                               \
  __ (1, sw_nvm_sm)                                                                                \
  __ (2, sw_phy_sm)                                                                                \
  __ (1, sw_mac_csr_sm)                                                                            \
  __ (1, hw_flash_sm)                                                                              \
  __ (1, fw_nvm_sm)                                                                                \
  __ (2, fw_phy_sm)                                                                                \
  __ (1, fw_mac_csr_sm)                                                                            \
  __ (22, _reserved9)                                                                              \
  __ (1, reg_smp)

#define foreach_ixge_reg                                                                           \
  _ (0x00000, CTRL, ixge_reg_ctrl_t_fields)                                                        \
  _ (0x00008, STATUS, ixge_reg_status_t_fields)                                                    \
  _ (0x00018, CTRL_EXT, ixge_reg_ctrl_ext_t_fields)                                                \
  _ (0x00020, ESDP, ixge_reg_esdp_t_fields)                                                        \
  _ (0x00028, I2CCTL, ixge_reg_i2cctl_t_fields)                                                    \
  _ (0x00800, EICR, )                                                                              \
  _ (0x00888, EIMC, )                                                                              \
  _ (0x00ab0, EIMC_EX0, )                                                                          \
  _ (0x00ab4, EIMC_EX1, )                                                                          \
  _ (0x01000, RDBAL0, )                                                                            \
  _ (0x01004, RDBAH0, )                                                                            \
  _ (0x01008, RDLEN0, )                                                                            \
  _ (0x01010, RDH0, )                                                                              \
  _ (0x01014, SRRCTL0, ixge_reg_srrctl_t_fields)                                                   \
  _ (0x01018, RDT0, )                                                                              \
  _ (0x01028, RXDCTL0, ixge_reg_rxdctl_t_fields)                                                   \
  _ (0x02300, RQSMR0, )                                                                            \
  _ (0x02f00, RDRXCTL, ixge_reg_rdrxctl_t_fields)                                                  \
  _ (0x03000, RXCTRL, ixge_reg_rxctrl_t_fields)                                                    \
  _ (0x03c00, RXPBSIZE0, ixge_reg_pbsize_t_fields)                                                 \
  _ (0x03d00, FCCFG, ixge_reg_fccfg_t_fields)                                                      \
  _ (0x04240, HLREG0, ixge_reg_hlreg0_t_fields)                                                    \
  _ (0x0425c, MSCA, ixge_reg_msca_t_fields)                                                        \
  _ (0x04260, MSRWD, ixge_reg_msrwd_t_fields)                                                      \
  _ (0x04268, MAXFRS, ixge_reg_maxfrs_t_fields)                                                    \
  _ (0x04294, MFLCN, ixge_reg_mflcn_t_fields)                                                      \
  _ (0x042a0, AUTOC, ixge_reg_autoc_t_fields)                                                      \
  _ (0x042a4, LINKS, ixge_reg_links_t_fields)                                                      \
  _ (0x042a8, AUTOC2, ixge_reg_autoc2_t_fields)                                                    \
  _ (0x042b0, ANLP1, ixge_reg_anlp1_t_fields)                                                      \
  _ (0x042d0, MMNGC, ixge_reg_mmngc_t_fields)                                                      \
  _ (0x04950, TXPBTHRESH0, )                                                                       \
  _ (0x04a80, DMATXCTL, ixge_reg_dmatxctl_t_fields)                                                \
  _ (0x05000, RXCSUM, ixge_reg_rxcsum_t_fields)                                                    \
  _ (0x05080, FCTRL, ixge_reg_fctrl_t_fields)                                                      \
  _ (0x05088, VLNCTRL, ixge_reg_vlnctrl_t_fields)                                                  \
  _ (0x05400, RAL0, )                                                                              \
  _ (0x05404, RAH0, )                                                                              \
  _ (0x05818, MRQC, ixge_reg_mrqc_t_fields)                                                        \
  _ (0x05c00, RETA0, )                                                                             \
  _ (0x05c80, RSSRK0, )                                                                            \
  _ (0x06000, TDBAL0, )                                                                            \
  _ (0x06004, TDBAH0, )                                                                            \
  _ (0x06008, TDLEN0, )                                                                            \
  _ (0x0600c, DCA_TXCTRL0, ixge_reg_dca_txctrl_t_fields)                                           \
  _ (0x06010, TDH0, )                                                                              \
  _ (0x06018, TDT0, )                                                                              \
  _ (0x06028, TXDCTL0, ixge_reg_txdctl_t_fields)                                                   \
  _ (0x06038, TDWBAL0, )                                                                           \
  _ (0x0603c, TDWBAH0, )                                                                           \
  _ (0x08600, TQSM0, )                                                                             \
  _ (0x08d00, SECRXCTRL, ixge_reg_secrxctrl_t_fields)                                              \
  _ (0x08d04, SECRXSTAT, ixge_reg_secrxstat_t_fields)                                              \
  _ (0x0cc00, TXPBSIZE0, ixge_reg_pbsize_t_fields)                                                 \
  _ (0x0ee80, ERETA0, )                                                                            \
  _ (0x10010, EEC, ixge_reg_eec_t_fields)                                                          \
  _ (0x10014, EERD, ixge_reg_eerd_t_fields)                                                        \
  _ (0x10140, SWSM, ixge_reg_swsm_t_fields)                                                        \
  _ (0x10160, SW_FW_SYNC, ixge_reg_sw_fw_sync_t_fields)                                            \
  _ (0x14f00, CORECTL, )

#define IXGE_REG_STRUCT(n)                                                                         \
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
IXGE_REG_STRUCT (ixge_reg_ctrl_t);
IXGE_REG_STRUCT (ixge_reg_status_t);
IXGE_REG_STRUCT (ixge_reg_ctrl_ext_t);
IXGE_REG_STRUCT (ixge_reg_srrctl_t);
IXGE_REG_STRUCT (ixge_reg_rxdctl_t);
IXGE_REG_STRUCT (ixge_reg_rdrxctl_t);
IXGE_REG_STRUCT (ixge_reg_rxctrl_t);
IXGE_REG_STRUCT (ixge_reg_pbsize_t);
IXGE_REG_STRUCT (ixge_reg_hlreg0_t);
IXGE_REG_STRUCT (ixge_reg_msca_t);
IXGE_REG_STRUCT (ixge_reg_msrwd_t);
IXGE_REG_STRUCT (ixge_reg_maxfrs_t);
IXGE_REG_STRUCT (ixge_reg_fccfg_t);
IXGE_REG_STRUCT (ixge_reg_mflcn_t);
IXGE_REG_STRUCT (ixge_reg_links_t);
IXGE_REG_STRUCT (ixge_reg_mmngc_t);
IXGE_REG_STRUCT (ixge_reg_dmatxctl_t);
IXGE_REG_STRUCT (ixge_reg_rxcsum_t);
IXGE_REG_STRUCT (ixge_reg_fctrl_t);
IXGE_REG_STRUCT (ixge_reg_vlnctrl_t);
IXGE_REG_STRUCT (ixge_reg_mrqc_t);
IXGE_REG_STRUCT (ixge_reg_dca_txctrl_t);
IXGE_REG_STRUCT (ixge_reg_txdctl_t);
IXGE_REG_STRUCT (ixge_reg_secrxctrl_t);
IXGE_REG_STRUCT (ixge_reg_secrxstat_t);
IXGE_REG_STRUCT (ixge_reg_eec_t);
IXGE_REG_STRUCT (ixge_reg_esdp_t);
IXGE_REG_STRUCT (ixge_reg_i2cctl_t);
IXGE_REG_STRUCT (ixge_reg_autoc_t);
IXGE_REG_STRUCT (ixge_reg_autoc2_t);
IXGE_REG_STRUCT (ixge_reg_anlp1_t);
IXGE_REG_STRUCT (ixge_reg_eerd_t);
IXGE_REG_STRUCT (ixge_reg_swsm_t);
IXGE_REG_STRUCT (ixge_reg_sw_fw_sync_t);
#undef __

typedef enum
{
#define _(o, n, f) IXGE_REG_##n = (o),
  foreach_ixge_reg
#undef _
} ixge_reg_t;

/* per queue registers, queues 0-63 */
#define IXGE_REG_RDBAL(n)      (IXGE_REG_RDBAL0 + (n) * 0x40)
#define IXGE_REG_RDBAH(n)      (IXGE_REG_RDBAH0 + (n) * 0x40)
#define IXGE_REG_RDLEN(n)      (IXGE_REG_RDLEN0 + (n) * 0x40)
#define IXGE_REG_RDH(n)	       (IXGE_REG_RDH0 + (n) * 0x40)
#define IXGE_REG_SRRCTL(n)     (IXGE_REG_SRRCTL0 + (n) * 0x40)
#define IXGE_REG_RDT(n)	       (IXGE_REG_RDT0 + (n) * 0x40)
#define IXGE_REG_RXDCTL(n)     (IXGE_REG_RXDCTL0 + (n) * 0x40)
#define IXGE_REG_TDBAL(n)      (IXGE_REG_TDBAL0 + (n) * 0x40)
#define IXGE_REG_TDBAH(n)      (IXGE_REG_TDBAH0 + (n) * 0x40)
#define IXGE_REG_TDLEN(n)      (IXGE_REG_TDLEN0 + (n) * 0x40)
#define IXGE_REG_DCA_TXCTRL(n) (IXGE_REG_DCA_TXCTRL0 + (n) * 0x40)
#define IXGE_REG_TDH(n)	       (IXGE_REG_TDH0 + (n) * 0x40)
#define IXGE_REG_TDT(n)	       (IXGE_REG_TDT0 + (n) * 0x40)
#define IXGE_REG_TXDCTL(n)     (IXGE_REG_TXDCTL0 + (n) * 0x40)
#define IXGE_REG_TDWBAL(n)     (IXGE_REG_TDWBAL0 + (n) * 0x40)
#define IXGE_REG_TDWBAH(n)     (IXGE_REG_TDWBAH0 + (n) * 0x40)

#define IXGE_REG_RQSMR(n)      (IXGE_REG_RQSMR0 + (n) * 4)
#define IXGE_REG_TQSM(n)       (IXGE_REG_TQSM0 + (n) * 4)
#define IXGE_REG_RXPBSIZE(n)   (IXGE_REG_RXPBSIZE0 + (n) * 4)
#define IXGE_REG_TXPBSIZE(n)   (IXGE_REG_TXPBSIZE0 + (n) * 4)
#define IXGE_REG_TXPBTHRESH(n) (IXGE_REG_TXPBTHRESH0 + (n) * 4)
#define IXGE_REG_RSSRK(n)      (IXGE_REG_RSSRK0 + (n) * 4)
#define IXGE_REG_RETA(n)       (IXGE_REG_RETA0 + (n) * 4)
#define IXGE_REG_ERETA(n)      (IXGE_REG_ERETA0 + (n) * 4)
#define IXGE_REG_RAL(n)	       (IXGE_REG_RAL0 + (n) * 8)
#define IXGE_REG_RAH(n)	       (IXGE_REG_RAH0 + (n) * 8)

typedef union
{
  struct
  {
    u32 ral;
    u32 rah;
  };
  struct
  {
    u8 hw_addr[6];
    u16 _reserved48 : 15;
    u16 av : 1;
  };
} ixge_receive_addr_t;

STATIC_ASSERT_SIZEOF (ixge_receive_addr_t, 8);
