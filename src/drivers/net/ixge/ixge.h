/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025-2026 Damjan Marion
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/error_bootstrap.h>
#include <vppinfra/format.h>
#include <vnet/vnet.h>
#include <vnet/dev/types.h>

#include <ixge_regs.h>

typedef union
{
  u64 qwords[2];
  struct
  {
    u64 pkt_addr;
    u64 hdr_addr;
  };
  struct
  {
    u64 rss_type : 4;

    /* packet type */
    u64 ipv4 : 1;
    u64 ipv4e : 1;
    u64 ipv6 : 1;
    u64 ipv6e : 1;
    u64 tcp : 1;
    u64 udp : 1;
    u64 sctp : 1;
    u64 nfs : 1;
    u64 esp : 1;
    u64 ah : 1;
    u64 linksec : 1;
    u64 etqf : 1;
    u64 tunnel : 1;

    u64 rsc_cnt : 4;
    u64 hdr_len : 10;
    u64 sph : 1;
    u64 rss_hash : 32;

    /* ext status */
    u64 dd : 1;
    u64 eop : 1;
    u64 flm : 1;
    u64 vp : 1;
    u64 udpcs : 1;
    u64 l4i : 1;
    u64 ipcs : 1;
    u64 pif : 1;
    u64 _rsv8 : 1;
    u64 vext : 1;
    u64 udpv : 1;
    u64 llint : 1;
    u64 _rsv12 : 3;
    u64 tsip : 1;
    u64 ts : 1;
    u64 secp : 1;
    u64 lb : 1;
    u64 _rsv19 : 1;

    /* ext error */
    u64 fdir_err : 3;
    u64 hbo : 1;
    u64 _rsv24 : 5;
    u64 rxe : 1;
    u64 l4e : 1;
    u64 ipe : 1;

    u64 pkt_len : 16;
    u64 vlan_tag : 16;
  };
} ixge_rx_desc_t;

STATIC_ASSERT_SIZEOF (ixge_rx_desc_t, 16);

typedef union
{
  u64 qwords[2];
  struct
  {
    u64 addr;
    u64 dtalen : 16;
    u64 _reserved_16_17 : 2;
    u64 mac : 2;
    u64 dtyp : 4;

    u64 eop : 1;
    u64 ifcs : 1;
    u64 _reserved_26 : 1;
    u64 rs : 1;
    u64 _reserved_28 : 1;
    u64 dext : 1;
    u64 vle : 1;
    u64 tse : 1;

    u64 dd : 1;
    u64 _reserved_97_99 : 3;
    u64 idx : 3;
    u64 cc : 1;
    u64 popts : 6;
    u64 paylen : 18;
  };
} ixge_tx_desc_t;

STATIC_ASSERT_SIZEOF (ixge_tx_desc_t, 16);

typedef union
{
  u64 qwords[2];
  struct
  {
    u64 iplen : 9;
    u64 maclen : 7;
    u64 vlan : 16;
    u64 _reserved_32_63 : 32;

    u64 _reserved_64_73 : 10;
    u64 ipv4 : 1;
    u64 l4t : 2;
    u64 _reserved_77_83 : 7;
    u64 dtyp : 4;
    u64 _reserved_88_92 : 5;
    u64 dext : 1;
    u64 _reserved_94_95 : 2;

    u64 _reserved_96_99 : 4;
    u64 idx : 3;
    u64 _reserved_103 : 1;
    u64 l4len : 8;
    u64 mss : 16;
  };
} ixge_tx_ctx_desc_t;

STATIC_ASSERT_SIZEOF (ixge_tx_ctx_desc_t, 16);

typedef enum
{
  IXGE_MAC_TYPE_82599,
  IXGE_MAC_TYPE_X550,
} __clib_packed ixge_mac_type_t;

typedef struct
{
  /* leaves the link down */
  vnet_dev_rv_t (*init) (vlib_main_t *, vnet_dev_t *);
  vnet_dev_rv_t (*start) (vlib_main_t *, vnet_dev_t *);
  void (*stop) (vlib_main_t *, vnet_dev_t *);
  vnet_dev_rv_t (*set_speed) (vlib_main_t *, vnet_dev_t *, u32);
  /* optional, called periodically on a started port, returns 0 when the link
   * can not be up */
  int (*poll) (vlib_main_t *, vnet_dev_t *);
  /* fills what the PHY or the module tells about the link */
  vnet_dev_rv_t (*get_eth_link_info) (vlib_main_t *, vnet_dev_port_t *, vnet_dev_eth_link_info_t *);
} ixge_link_ops_t;

typedef struct
{
  const ixge_link_ops_t *link;
  u32 speed_caps;
  u128 pmd_supported;
  u64 el_if_supported;
  u16 rx_pb_size_kb;
  u8 max_rx_queues;
  u8 max_tx_queues;
  u8 has_ereta : 1;
  u8 has_reg_smp : 1;	     /* SW_FW_SYNC.reg_smp instead of SWSM.swesmbi */
  u8 has_non_std_speeds : 1; /* LINKS.speed_non_std */
  u8 set_dma_crc_strip : 1;  /* RDRXCTL.crc_strip has to match HLREG0 */
} ixge_mac_config_t;

/* IEEE 802.3 clause 45 autonegotiation status (7.1) */
typedef union
{
  struct
  {
    u16 lp_an_able : 1;
    u16 _reserved1 : 1;
    u16 link_up : 1;
    u16 an_able : 1;
    u16 remote_fault : 1;
    u16 an_complete : 1;
    u16 page_received : 1;
    u16 _reserved7 : 9;
  };
  u16 as_u16;
} ixge_phy_an_status_t;

/* link partner base page ability (7.19), clause 28 base page */
typedef union
{
  struct
  {
    u16 selector : 5;
    u16 lp_10bt : 1;
    u16 lp_10bt_fd : 1;
    u16 lp_100tx : 1;
    u16 lp_100tx_fd : 1;
    u16 lp_100t4 : 1;
    u16 pause : 1;
    u16 asym_pause : 1;
    u16 _reserved12 : 1;
    u16 remote_fault : 1;
    u16 ack : 1;
    u16 next_page : 1;
  };
  u16 as_u16;
} ixge_phy_an_lp_base_t;

/* 10GBASE-T autonegotiation status (7.33) */
typedef union
{
  struct
  {
    u16 _reserved0 : 5;
    u16 lp_2_5gbt : 1;
    u16 lp_5gbt : 1;
    u16 _reserved7 : 2;
    u16 lp_training_reset_req : 1;
    u16 lp_loop_timing : 1;
    u16 lp_10gbt : 1;
    u16 remote_rx_ok : 1;
    u16 local_rx_ok : 1;
    u16 master : 1;
    u16 ms_config_fault : 1;
  };
  u16 as_u16;
} ixge_phy_an_10gbt_status_t;

typedef struct
{
  ixge_phy_an_status_t an;
  ixge_phy_an_lp_base_t lp;
  ixge_phy_an_10gbt_status_t mg;
  u8 low_power : 1;
} ixge_phy_status_t;

typedef enum
{
  IXGE_SFP_STATE_NOT_READY,
  IXGE_SFP_STATE_READY,
  IXGE_SFP_STATE_UNSUPPORTED,
} __clib_packed ixge_sfp_state_t;

typedef struct
{
  void *bar0;
  u64 avail_rxq_bmp;
  u64 avail_txq_bmp;
  ixge_mac_config_t config;
  ixge_mac_type_t mac_type;
  u8 lan_id;
  u8 phy_addr;
  ixge_sfp_state_t sfp_state;
  u32 link_speed; /* kbps, 0 for autonegotiation */
} ixge_device_t;

#define IXGE_RSS_KEY_SIZE     40
#define IXGE_RSS_LUT_SIZE     128
#define IXGE_N_RECEIVE_ADDR   128
#define IXGE_N_QUEUE_COUNTERS 16
#define IXGE_N_PACKET_BUFFERS 8
#define IXGE_DESC_RING_ALIGN  128

/* the hardware treats head == tail as an empty ring, and prefers the tail to
 * move in multiples of 8 */
#define IXGE_RXQ_REFILL_BATCH 8

typedef struct
{
  u32 *buffer_indices;
  ixge_rx_desc_t *descs;
  u16 head;
  u16 tail;
  u32 *reg_rdt;
} ixge_rxq_t;

typedef struct
{
  u32 *buffer_indices;
  ixge_tx_desc_t *descs;
  u16 head;
  u16 tail;
  u32 *reg_tdt;
  u16 *rs_slots;
} ixge_txq_t;

typedef struct
{
  u32 buffer_index;
  u32 hw_if_index;
  u32 packet_length;
  u16 queue_id;
  u16 next_index;
  u16 n_desc;
  ixge_rx_desc_t desc[];
} ixge_rx_trace_t;

typedef struct
{
  u32 buffer_index;
  u32 hw_if_index;
  u16 queue_id;
  u16 n_desc;
  vlib_error_t error;
  ixge_tx_desc_t desc[];
} ixge_tx_trace_t;

/* counters.c */
void ixge_port_counters_init (vlib_main_t *, vnet_dev_port_t *);
void ixge_port_counter_poll (vlib_main_t *, vnet_dev_port_t *);

/* format.c */
format_function_t format_ixge_reg_read __clib_va_args ("u32, u32");
styled_format_fn_t styled_format_ixge_dev_info;
styled_format_fn_t styled_format_ixge_port_status;
format_function_t format_ixge_rx_desc __clib_va_args ("const ixge_rx_desc_t *");
format_function_t
  format_ixge_rx_trace __clib_va_args ("vlib_main_t *, vlib_node_t *, ixge_rx_trace_t *");
format_function_t format_ixge_tx_desc __clib_va_args ("const ixge_tx_desc_t *");
format_function_t
  format_ixge_tx_trace __clib_va_args ("vlib_main_t *, vlib_node_t *, ixge_tx_trace_t *");
format_function_t format_ixge_receive_addr_table __clib_va_args ("vnet_dev_t *");

/* phy.c */
extern const ixge_link_ops_t ixge_phy_link_ops;
vnet_dev_rv_t ixge_phy_read_id (vlib_main_t *, vnet_dev_t *, u32 *);
vnet_dev_rv_t ixge_phy_read_status (vlib_main_t *, vnet_dev_t *, ixge_phy_status_t *);

/* port.c */
vnet_dev_rv_t ixge_port_init (vlib_main_t *, vnet_dev_port_t *);
vnet_dev_rv_t ixge_port_start (vlib_main_t *, vnet_dev_port_t *);
void ixge_port_stop (vlib_main_t *, vnet_dev_port_t *);
vnet_dev_rv_t ixge_port_cfg_change_validate (vlib_main_t *, vnet_dev_port_t *,
					     vnet_dev_port_cfg_change_req_t *);
vnet_dev_port_op_with_ptr_t ixge_port_get_eth_link_info;
vnet_dev_rv_t ixge_port_cfg_change (vlib_main_t *, vnet_dev_port_t *,
				    vnet_dev_port_cfg_change_req_t *);

/* queue.c */
vnet_dev_rv_t ixge_rx_queue_alloc (vlib_main_t *, vnet_dev_rx_queue_t *);
vnet_dev_rv_t ixge_tx_queue_alloc (vlib_main_t *, vnet_dev_tx_queue_t *);
void ixge_rx_queue_free (vlib_main_t *, vnet_dev_rx_queue_t *);
void ixge_tx_queue_free (vlib_main_t *, vnet_dev_tx_queue_t *);

static_always_inline u16
ixge_rxq_refill_no_wrap (vlib_main_t *vm, u32 *buffer_indices, ixge_rx_desc_t *descs, u16 n_refill,
			 u8 buffer_pool_index, int use_va_dma)
{
  u16 n_alloc;
  vlib_buffer_t *b;

  n_alloc = vlib_buffer_alloc_from_pool (vm, buffer_indices, n_refill, buffer_pool_index);

  if (use_va_dma)
    for (u32 i = 0; i < n_alloc; i++)
      {
	b = vlib_get_buffer (vm, buffer_indices[i]);
	descs[i].pkt_addr = vlib_buffer_get_va (b);
	descs[i].hdr_addr = 0;
      }
  else
    for (u32 i = 0; i < n_alloc; i++)
      {
	b = vlib_get_buffer (vm, buffer_indices[i]);
	descs[i].pkt_addr = vlib_buffer_get_pa (vm, b);
	descs[i].hdr_addr = 0;
      }

  return n_alloc;
}

/* reg.c */
int ixge_reg_poll (vlib_main_t *, vnet_dev_t *, u32, u32, u32, f64, f64);
vnet_dev_rv_t ixge_sem_acquire (vlib_main_t *, vnet_dev_t *, ixge_reg_sw_fw_sync_t);
void ixge_sem_release (vlib_main_t *, vnet_dev_t *, ixge_reg_sw_fw_sync_t);
vnet_dev_rv_t ixge_phy_acquire (vlib_main_t *, vnet_dev_t *);
void ixge_phy_release (vlib_main_t *, vnet_dev_t *);
vnet_dev_rv_t ixge_nvm_read (vlib_main_t *, vnet_dev_t *, u16, u16 *);

/* sfp.c */
extern const ixge_link_ops_t ixge_sfp_link_ops;

/* inlines */
static_always_inline void
ixge_reg_rd (vnet_dev_t *dev, u32 reg, u32 *val)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  *val = __atomic_load_n ((u32 *) ((u8 *) id->bar0 + reg), __ATOMIC_ACQUIRE);
}

static_always_inline void
ixge_reg_wr (vnet_dev_t *dev, u32 reg, u32 val)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  __atomic_store_n ((u32 *) ((u8 *) id->bar0 + reg), val, __ATOMIC_RELEASE);
}

#define log_debug(dev, f, ...)                                                                     \
  vlib_log (VLIB_LOG_LEVEL_DEBUG, ixge_log.class, "%U" f, format_vnet_dev_log, (dev),              \
	    clib_string_skip_prefix (__func__, "ixge_"), ##__VA_ARGS__)
#define log_info(dev, f, ...)                                                                      \
  vlib_log (VLIB_LOG_LEVEL_INFO, ixge_log.class, "%U: " f, format_vnet_dev_addr, dev, ##__VA_ARGS__)
#define log_warn(dev, f, ...)                                                                      \
  vlib_log (VLIB_LOG_LEVEL_WARNING, ixge_log.class, "%U: " f, format_vnet_dev_addr, dev,           \
	    ##__VA_ARGS__)
#define log_err(dev, f, ...)                                                                       \
  vlib_log (VLIB_LOG_LEVEL_ERR, ixge_log.class, "%U: " f, format_vnet_dev_addr, dev, ##__VA_ARGS__)

#define ixge_tx_node_counters(_)                                                                   \
  _ (E, PACKETS, NO_FREE_SLOTS, "no free tx slots")                                                \
  _ (E, PACKETS, BUFFER_CHAIN_TOO_LONG, "buffer chain too long")

#define ixge_rx_node_counters(_)                                                                   \
  _ (E, ALLOCS, BUFFER_ALLOC, "buffer allocation failed")                                          \
  _ (E, PACKETS, DESC_ERROR, "receive descriptor error")

VLIB_NODE_COUNTERS_ENUM (IXGE_RX_NODE_CTR, ixge_rx_node_counters);

VLIB_NODE_COUNTERS_ENUM (IXGE_TX_NODE_CTR, ixge_tx_node_counters);
