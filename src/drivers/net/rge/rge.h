/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/error_bootstrap.h>
#include <vppinfra/format.h>
#include <vnet/vnet.h>
#include <vnet/dev/types.h>

#include <rge_regs.h>

/* RX descriptor status, opts1 in the low and opts2 in the high 32 bits; the
 * v1 descriptor stores it in qword 0 and the buffer address in qword 1, the v4
 * descriptor stores the address (RSS result on writeback) in qword 0 and the
 * status with opts1 and opts2 swapped in qword 1 */
typedef struct
{
  u32 len : 14;
  u32 tcp_cksum_err : 1;
  u32 udp_cksum_err : 1;
  u32 ip_cksum_err : 1;
  u32 proto : 2;
  u32 crc_err : 1;
  u32 runt : 1;
  u32 rx_err : 1;
  u32 rwt : 1;
  u32 _reserved23 : 5;
  u32 ls : 1;
  u32 fs : 1;
  u32 eor : 1;
  u32 own : 1;

  u32 vlan_tag : 16;
  u32 vlan_present : 1;
  u32 _reserved49 : 13;
  u32 ipv4 : 1;
  u32 ipv6 : 1;
} rge_rx_status_v1_t;

typedef struct
{
  u32 len : 14;
  u32 _reserved14 : 1;
  u32 tcp_cksum_err : 1;
  u32 udp_cksum_err : 1;
  u32 ip_cksum_err : 1;
  u32 is_tcp : 1;
  u32 is_udp : 1;
  u32 crc_err : 1;
  u32 runt : 1;
  u32 rx_err : 1;
  u32 _reserved23 : 5;
  u32 ls : 1;
  u32 fs : 1;
  u32 eor : 1;
  u32 own : 1;

  u32 vlan_tag : 16;
  u32 vlan_present : 1;
  u32 _reserved49 : 13;
  u32 ipv4 : 1;
  u32 ipv6 : 1;
} rge_rx_status_v4_t;

typedef union
{
  rge_rx_status_v1_t v1;
  rge_rx_status_v4_t v4;
  u64 as_u64;
} rge_rx_status_t;

STATIC_ASSERT_SIZEOF (rge_rx_status_t, 8);

typedef union
{
  struct
  {
    u32 rss_info;
    u32 rss_hash;
  } v4_wb;
  u64 qwords[2];
} rge_rx_desc_t;

STATIC_ASSERT_SIZEOF (rge_rx_desc_t, 16);

typedef union
{
  struct
  {
    u32 len : 16;
    u32 _reserved16 : 2;
    u32 gso_l4_offset : 7;
    u32 gso_ipv6 : 1;
    u32 gso_ipv4 : 1;
    u32 lso : 1;
    u32 ls : 1;
    u32 fs : 1;
    u32 eor : 1;
    u32 own : 1;
  };
  u32 as_u32;
} rge_tx_opts1_t;

typedef union
{
  struct
  {
    u32 vlan_tag : 16;
    u32 _reserved16 : 1;
    u32 vlan_insert : 1;
    u32 l4_offset : 10;
    u32 ipv6 : 1;
    u32 ip_cksum : 1;
    u32 tcp_cksum : 1;
    u32 udp_cksum : 1;
  };
  struct
  {
    u32 _reserved0 : 18;
    u32 mss : 11;
    u32 _reserved29 : 3;
  };
  u32 as_u32;
} rge_tx_opts2_t;

typedef union
{
  struct
  {
    rge_tx_opts1_t opts1;
    rge_tx_opts2_t opts2;
    u64 addr;
  };
  u64 qwords[2];
} rge_tx_desc_t;

STATIC_ASSERT_SIZEOF (rge_tx_desc_t, 16);

typedef struct
{
  u64 tx_packets;
  u64 rx_packets;
  u64 tx_errors;
  u32 rx_errors;
  u16 rx_missed;
  u16 align_errors;
  u32 tx_one_collision;
  u32 tx_multi_collision;
  u64 rx_unicast;
  u64 rx_broadcast;
  u32 rx_multicast;
  u16 tx_aborted;
  u16 tx_underrun;
} rge_tally_counters_t;

STATIC_ASSERT_SIZEOF (rge_tally_counters_t, 64);

#define foreach_rge_chip                                                                           \
  _ (8125A, "RTL8125A")                                                                            \
  _ (8125B, "RTL8125B")                                                                            \
  _ (8125BP, "RTL8125BP")                                                                          \
  _ (8125D, "RTL8125D")                                                                            \
  _ (8125CP, "RTL8125CP")                                                                          \
  _ (8125K, "RTL8125K")                                                                            \
  _ (8126A, "RTL8126A")                                                                            \
  _ (8127A, "RTL8127A")

typedef enum
{
#define _(c, n) RGE_CHIP_##c,
  foreach_rge_chip
#undef _
    RGE_N_CHIPS,
} __clib_packed rge_chip_t;

#define RGE_CHIP_F(c) (1U << RGE_CHIP_##c)

typedef struct
{
  char *name;
  u32 speed_caps;
  u16 max_rx_frame_size;
  u16 tx_desc_fmt_disable_mask;
  u8 tx_tag_num;
  u8 int_miti_ver;
  u8 rx_fetch_number;
  u8 rx_dma_burst;
  u8 max_rx_queues;
  u8 max_tx_queues;
  u16 tx_tail_reg;
  u16 tx_close_reg;
  u8 tx_ptr_stride;
  u8 tx_ptr_16bit : 1;
  u8 rss : 1;
  u8 rx_desc_v4 : 1;
  u8 rx_close_multiple : 1;
  u8 rx_pause_slot_en : 1;
  u8 has_rx_desc_cfg : 1;
  u8 has_tcam_cfg : 1;
  u8 has_l1_timeout : 1;
  u8 clkreq_in_int_cfg0 : 1;
  u8 stop_req_poll : 1;
  u8 wait_intr_miti_idle : 1;
  u8 mcu_cmd_bit0 : 1;
  u8 keep_pll_on_power_down : 1;
  u8 ephy_ext_addr : 1;
} rge_chip_info_t;

extern const rge_chip_info_t rge_chip_info[RGE_N_CHIPS];

typedef enum
{
  RGE_HW_OP_PHY,
  RGE_HW_OP_PHY_READ,
  RGE_HW_OP_EPHY,
  RGE_HW_OP_PHY_PATCH_REQ,
  RGE_HW_OP_PHY_PATCH_REL,
  RGE_HW_OP_8125A_MDI_SWAP,
} __clib_packed rge_hw_op_type_t;

/* clear == RGE_HW_OP_WRITE writes set without reading the register first */
#define RGE_HW_OP_WRITE 0xffff

typedef struct
{
  rge_hw_op_type_t type;
  u8 if_fw : 1; /* only when PHY firmware was applied */
  u16 addr;
  u16 clear;
  u16 set;
} rge_hw_op_t;

typedef struct
{
  const rge_hw_op_t *ops;
  u16 n_ops;
} rge_hw_ops_t;

#define RGE_MAC_MCU_N_BP 16

typedef struct
{
  const u16 *code;
  u16 n_code;
  u16 bp[RGE_MAC_MCU_N_BP];
  u16 bp_en;
} rge_mac_mcu_t;

typedef struct
{
  rge_chip_t chip;
  u8 ic_ver;
  u8 mdi_swap_check : 1;
  rge_hw_ops_t ephy;
  rge_hw_ops_t phy_pre_fw;
  rge_hw_ops_t phy;
  const rge_mac_mcu_t *mac_mcu;
} rge_hw_cfg_t;

typedef struct
{
  void *bar;
  rge_chip_t chip;
  u8 ic_ver;
  u8 pci_func;
  u8 avail_rxq_bmp;
  u8 avail_txq_bmp;
  rge_tally_counters_t *tally;
  u32 *fw_ops;
  u8 *fw_version;
  const rge_hw_cfg_t *hw_cfg;
  u8 mdi_swap : 1;
  u8 hw_crc_strip : 1;
} rge_device_t;

#define RGE_RX_QUEUE_MIN_SIZE	 64
#define RGE_RX_REFILL_BATCH_SIZE 32

/* power of two ring sizes: a refill batch never crosses the ring end */
STATIC_ASSERT (RGE_RX_QUEUE_MIN_SIZE % RGE_RX_REFILL_BATCH_SIZE == 0, "");

#define RGE_RSS_KEY_SIZE 40
#define RGE_RSS_LUT_SIZE 128

typedef struct
{
  u32 link_speed;
  u8 irq_registered : 1;
} rge_port_t;

typedef struct
{
  u32 *buffer_indices;
  rge_rx_desc_t *descs;
  u16 head;
  u16 tail;
  u16 buffer_size;
  u8 hw_crc_strip : 1;
} rge_rxq_t;

typedef struct
{
  u32 *buffer_indices;
  rge_tx_desc_t *descs;
  u32 head;
  u32 tail;
  u32 ptr_mask;
  u16 tail_reg;
  u16 close_reg;
  u8 ptr_16bit : 1;
} rge_txq_t;

typedef struct
{
  u32 buffer_index;
  u32 hw_if_index;
  u32 packet_length;
  u16 queue_id;
  u16 next_index;
  u16 n_desc;
  u8 desc_v4;
  rge_rx_desc_t desc[];
} rge_rx_trace_t;

typedef struct
{
  u32 buffer_index;
  u32 hw_if_index;
  u16 queue_id;
  u16 n_desc;
  vlib_error_t error;
  rge_tx_desc_t desc[];
} rge_tx_trace_t;

/* counters.c */
vnet_dev_rv_t rge_port_counters_init (vlib_main_t *, vnet_dev_port_t *);
void rge_port_counters_start (vlib_main_t *, vnet_dev_port_t *);
void rge_port_counter_poll (vlib_main_t *, vnet_dev_port_t *);

/* format.c */
format_function_t format_rge_reg_read __clib_va_args ("u32, u32");
format_function_t format_rge_reg_write __clib_va_args ("u32, u32");
styled_format_fn_t styled_format_rge_dev_info;
format_function_t format_rge_rx_desc __clib_va_args ("const rge_rx_desc_t *, int");
format_function_t
  format_rge_rx_trace __clib_va_args ("vlib_main_t *, vlib_node_t *, rge_rx_trace_t *");
format_function_t format_rge_tx_desc __clib_va_args ("const rge_tx_desc_t *");
format_function_t
  format_rge_tx_trace __clib_va_args ("vlib_main_t *, vlib_node_t *, rge_tx_trace_t *");

/* firmware.c */
void rge_fw_load (vlib_main_t *, vnet_dev_t *);
void rge_fw_free (vnet_dev_t *);
vnet_dev_rv_t rge_fw_apply (vlib_main_t *, vnet_dev_t *);

/* hw.c */
void rge_mac_mcu_config (vlib_main_t *, vnet_dev_t *);
void rge_hw_init (vlib_main_t *, vnet_dev_t *);
void rge_hw_config (vlib_main_t *, vnet_dev_t *);
void rge_nic_reset (vlib_main_t *, vnet_dev_t *);
void rge_cfg_unlock (vnet_dev_t *);
void rge_cfg_lock (vnet_dev_t *);

/* hwcfg.c */
const rge_hw_cfg_t *rge_hw_cfg_get (rge_chip_t, u8);
int rge_8125a_mdi_swap_needed (vnet_dev_t *);
vnet_dev_rv_t rge_8125a_mdi_swap (vnet_dev_t *);

/* phy.c */
vnet_dev_rv_t rge_ephy_config (vlib_main_t *, vnet_dev_t *);
vnet_dev_rv_t rge_phy_power_up (vlib_main_t *, vnet_dev_t *);
vnet_dev_rv_t rge_phy_power_down (vlib_main_t *, vnet_dev_t *);
vnet_dev_rv_t rge_phy_set_link (vlib_main_t *, vnet_dev_t *, u32);
vnet_dev_rv_t rge_phy_config (vlib_main_t *, vnet_dev_t *);
vnet_dev_port_op_with_ptr_t rge_port_get_eth_link_info;

/* port.c */
vnet_dev_rv_t rge_port_init (vlib_main_t *, vnet_dev_port_t *);
void rge_port_deinit (vlib_main_t *, vnet_dev_port_t *);
void rge_rxq_rdu_ack (vnet_dev_t *, u16);
vnet_dev_rv_t rge_port_start (vlib_main_t *, vnet_dev_port_t *);
void rge_port_stop (vlib_main_t *, vnet_dev_port_t *);
vnet_dev_rv_t rge_port_cfg_change_validate (vlib_main_t *, vnet_dev_port_t *,
					    vnet_dev_port_cfg_change_req_t *);
vnet_dev_rv_t rge_port_cfg_change (vlib_main_t *, vnet_dev_port_t *,
				   vnet_dev_port_cfg_change_req_t *);

/* queue.c */
vnet_dev_rv_t rge_rx_queue_alloc (vlib_main_t *, vnet_dev_rx_queue_t *);
vnet_dev_rv_t rge_tx_queue_alloc (vlib_main_t *, vnet_dev_tx_queue_t *);
void rge_rx_queue_free (vlib_main_t *, vnet_dev_rx_queue_t *);
void rge_tx_queue_free (vlib_main_t *, vnet_dev_tx_queue_t *);

/* reg.c */
vnet_dev_rv_t rge_reg_poll (vlib_main_t *, vnet_dev_t *, u32, u32, u32, u32, f64, f64);
u16 rge_mac_ocp_rd (vnet_dev_t *, u16);
void rge_mac_ocp_wr (vnet_dev_t *, u16, u16);
void rge_mac_ocp_modify (vnet_dev_t *, u16, u16, u16);
vnet_dev_rv_t rge_phy_ocp_rd (vnet_dev_t *, u16, u16 *);
vnet_dev_rv_t rge_phy_ocp_wr (vnet_dev_t *, u16, u16);
vnet_dev_rv_t rge_phy_ocp_modify (vnet_dev_t *, u16, u16, u16);
vnet_dev_rv_t rge_csi_rd (vnet_dev_t *, u16, u32 *);
vnet_dev_rv_t rge_csi_wr (vnet_dev_t *, u16, u32);
vnet_dev_rv_t rge_ephy_rd (vnet_dev_t *, u16, u16 *);
vnet_dev_rv_t rge_ephy_wr (vnet_dev_t *, u16, u16);

/* inlines */
static_always_inline rge_rx_status_t
rge_rx_desc_status (const rge_rx_desc_t *d, int v4)
{
  if (v4)
    {
      u64 qw = __atomic_load_n (&d->qwords[1], __ATOMIC_ACQUIRE);
      return (rge_rx_status_t) { .as_u64 = qw << 32 | qw >> 32 };
    }
  return (rge_rx_status_t) { .as_u64 = __atomic_load_n (&d->qwords[0], __ATOMIC_ACQUIRE) };
}

static_always_inline void
rge_rx_desc_post (rge_rx_desc_t *d, u64 addr, u16 buffer_size, int eor, int v4, int release)
{
  rge_rx_status_t s = { .v1 = { .len = buffer_size, .eor = eor, .own = 1 } };
  u64 *status = d->qwords + (v4 ? 1 : 0);

  if (v4)
    {
      d->qwords[0] = addr;
      s.as_u64 = s.as_u64 << 32 | s.as_u64 >> 32;
    }
  else
    d->qwords[1] = addr;

  if (release)
    __atomic_store_n (status, s.as_u64, __ATOMIC_RELEASE);
  else
    *status = s.as_u64;
}

static_always_inline rge_device_t *
rge_get_device (vnet_dev_t *dev)
{
  return vnet_dev_get_data (dev);
}

static_always_inline const rge_chip_info_t *
rge_get_chip_info (vnet_dev_t *dev)
{
  return rge_chip_info + rge_get_device (dev)->chip;
}

static_always_inline void *
rge_reg_ptr (vnet_dev_t *dev, u32 reg)
{
  return (u8 *) rge_get_device (dev)->bar + reg;
}

static_always_inline u8
rge_reg_rd8 (vnet_dev_t *dev, u32 reg)
{
  return __atomic_load_n ((u8 *) rge_reg_ptr (dev, reg), __ATOMIC_ACQUIRE);
}

static_always_inline u16
rge_reg_rd16 (vnet_dev_t *dev, u32 reg)
{
  return __atomic_load_n ((u16 *) rge_reg_ptr (dev, reg), __ATOMIC_ACQUIRE);
}

static_always_inline u32
rge_reg_rd32 (vnet_dev_t *dev, u32 reg)
{
  return __atomic_load_n ((u32 *) rge_reg_ptr (dev, reg), __ATOMIC_ACQUIRE);
}

static_always_inline void
rge_reg_wr8 (vnet_dev_t *dev, u32 reg, u8 val)
{
  __atomic_store_n ((u8 *) rge_reg_ptr (dev, reg), val, __ATOMIC_RELEASE);
}

static_always_inline void
rge_reg_wr16 (vnet_dev_t *dev, u32 reg, u16 val)
{
  __atomic_store_n ((u16 *) rge_reg_ptr (dev, reg), val, __ATOMIC_RELEASE);
}

static_always_inline void
rge_reg_wr32 (vnet_dev_t *dev, u32 reg, u32 val)
{
  __atomic_store_n ((u32 *) rge_reg_ptr (dev, reg), val, __ATOMIC_RELEASE);
}

#define log_debug(dev, f, ...)                                                                     \
  vlib_log (VLIB_LOG_LEVEL_DEBUG, rge_log.class, "%U" f, format_vnet_dev_log, (dev),               \
	    clib_string_skip_prefix (__func__, "rge_"), ##__VA_ARGS__)
#define log_info(dev, f, ...)                                                                      \
  vlib_log (VLIB_LOG_LEVEL_INFO, rge_log.class, "%U: " f, format_vnet_dev_addr, dev, ##__VA_ARGS__)
#define log_notice(dev, f, ...)                                                                    \
  vlib_log (VLIB_LOG_LEVEL_NOTICE, rge_log.class, "%U: " f, format_vnet_dev_addr, dev,             \
	    ##__VA_ARGS__)
#define log_warn(dev, f, ...)                                                                      \
  vlib_log (VLIB_LOG_LEVEL_WARNING, rge_log.class, "%U: " f, format_vnet_dev_addr, dev,            \
	    ##__VA_ARGS__)
#define log_err(dev, f, ...)                                                                       \
  vlib_log (VLIB_LOG_LEVEL_ERR, rge_log.class, "%U: " f, format_vnet_dev_addr, dev, ##__VA_ARGS__)

#define rge_tx_node_counters(_)                                                                    \
  _ (E, PACKETS, NO_FREE_SLOTS, "no free tx slots")                                                \
  _ (E, PACKETS, BUFFER_CHAIN_TOO_LONG, "buffer chain too long")

#define rge_rx_node_counters(_)                                                                    \
  _ (E, ALLOCS, BUFFER_ALLOC, "buffer allocation failed")                                          \
  _ (E, PACKETS, DESC_ERROR, "receive descriptor error")

VLIB_NODE_COUNTERS_ENUM (RGE_RX_NODE_CTR, rge_rx_node_counters);

VLIB_NODE_COUNTERS_ENUM (RGE_TX_NODE_CTR, rge_tx_node_counters);
