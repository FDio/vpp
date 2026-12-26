/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025-2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <ixge.h>

/* layout of the counter user_data, all counters are cleared by the hardware on read */
typedef union
{
  struct
  {
    u32 reg;
    u16 stride;	   /* distance between registers of consecutive queues */
    u16 is_64 : 1; /* upper bits are in the next register */
  };
  u64 as_u64;
} ixge_counter_reg_t;

STATIC_ASSERT_SIZEOF (ixge_counter_reg_t, 8);

#define _(r)		((u64) (r))
#define _64(r)		((u64) (r) | 1ULL << 48)
#define _q(r, stride)	((u64) (r) | (u64) (stride) << 32)
#define _q64(r, stride) (_64 (r) | (u64) (stride) << 32)

static vnet_dev_counter_t ixge_port_counters[] = {
  VNET_DEV_CTR_RX_BYTES (_64 (0x4088)),
  VNET_DEV_CTR_TX_BYTES (_64 (0x4090)),
  VNET_DEV_CTR_RX_PACKETS (_ (0x4074)),
  VNET_DEV_CTR_TX_PACKETS (_ (0x4080)),
  VNET_DEV_CTR_RX_DROPS (_ (0x3fa0)),
  VNET_DEV_CTR_VENDOR (_64 (0x40c0), RX, BYTES, "total"),
  VNET_DEV_CTR_VENDOR (_ (0x40d0), RX, PACKETS, "total"),
  VNET_DEV_CTR_VENDOR (_ (0x4000), RX, PACKETS, "CRC error"),
  VNET_DEV_CTR_VENDOR (_ (0x4004), RX, PACKETS, "illegal byte error"),
  VNET_DEV_CTR_VENDOR (_ (0x4040), RX, PACKETS, "length error"),
  VNET_DEV_CTR_VENDOR (_ (0x40a4), RX, PACKETS, "undersize"),
  VNET_DEV_CTR_VENDOR (_ (0x40a8), RX, PACKETS, "fragment"),
  VNET_DEV_CTR_VENDOR (_ (0x40ac), RX, PACKETS, "oversize"),
  VNET_DEV_CTR_VENDOR (_ (0x40b0), RX, PACKETS, "jabber"),
  VNET_DEV_CTR_VENDOR (_ (0x4120), RX, PACKETS, "checksum error"),
  VNET_DEV_CTR_VENDOR (_ (0x4034), NA, NA, "MAC local faults"),
  VNET_DEV_CTR_VENDOR (_ (0x4038), NA, NA, "MAC remote faults"),
  VNET_DEV_CTR_VENDOR (_ (0x405c), RX, PACKETS, "64 bytes"),
  VNET_DEV_CTR_VENDOR (_ (0x4060), RX, PACKETS, "65-127 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x4064), RX, PACKETS, "128-255 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x4068), RX, PACKETS, "256-511 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x406c), RX, PACKETS, "512-1023 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x4070), RX, PACKETS, ">=1024 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x4078), RX, PACKETS, "broadcast"),
  VNET_DEV_CTR_VENDOR (_ (0x407c), RX, PACKETS, "multicast"),
  VNET_DEV_CTR_VENDOR (_ (0x40d4), TX, PACKETS, "total"),
  VNET_DEV_CTR_VENDOR (_ (0x40d8), TX, PACKETS, "64 bytes"),
  VNET_DEV_CTR_VENDOR (_ (0x40dc), TX, PACKETS, "65-127 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x40e0), TX, PACKETS, "128-255 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x40e4), TX, PACKETS, "256-511 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x40e8), TX, PACKETS, "512-1023 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x40ec), TX, PACKETS, ">=1024 byte"),
  VNET_DEV_CTR_VENDOR (_ (0x40f0), TX, PACKETS, "multicast"),
  VNET_DEV_CTR_VENDOR (_ (0x40f4), TX, PACKETS, "broadcast"),
};

static vnet_dev_counter_t ixge_rxq_counters[] = {
  VNET_DEV_CTR_RX_PACKETS (_q (0x1030, 0x40)),
  VNET_DEV_CTR_RX_BYTES (_q64 (0x1034, 0x40)),
  VNET_DEV_CTR_RX_DROPS (_q (0x1430, 0x40)),
};

static vnet_dev_counter_t ixge_txq_counters[] = {
  VNET_DEV_CTR_TX_PACKETS (_q (0x6030, 0x40)),
  VNET_DEV_CTR_TX_BYTES (_q64 (0x8700, 0x8)),
};
#undef _q64
#undef _q
#undef _64
#undef _

void
ixge_port_counters_init (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;

  vnet_dev_port_add_counters (vm, port, ixge_port_counters, ARRAY_LEN (ixge_port_counters));

  /* the hardware has 16 sets of counters for each direction, with more queues
   * they would be shared and the values would not be per queue */
  if (pool_elts (port->rx_queues) <= IXGE_N_QUEUE_COUNTERS)
    foreach_vnet_dev_port_rx_queue (rxq, port)
      vnet_dev_rx_queue_add_counters (vm, rxq, ixge_rxq_counters, ARRAY_LEN (ixge_rxq_counters));

  if (pool_elts (port->tx_queues) <= IXGE_N_QUEUE_COUNTERS)
    foreach_vnet_dev_port_tx_queue (txq, port)
      vnet_dev_tx_queue_add_counters (vm, txq, ixge_txq_counters, ARRAY_LEN (ixge_txq_counters));

  /* counter set N counts queue N, each map register covers 4 queues */
  for (u32 i = 0; i < IXGE_N_QUEUE_COUNTERS / 4; i++)
    {
      u32 map = 0x03020100 + i * 0x04040404;

      ixge_reg_wr (dev, IXGE_REG_RQSMR (i), map);
      ixge_reg_wr (dev, IXGE_REG_TQSM (i), map);
    }
}

static void
ixge_counter_poll (vlib_main_t *vm, vnet_dev_t *dev, vnet_dev_counter_t *c, u32 index)
{
  ixge_counter_reg_t r = { .as_u64 = c->user_data };
  u32 reg = r.reg + r.stride * index;
  u32 lo, hi = 0;

  ixge_reg_rd (dev, reg, &lo);
  if (r.is_64)
    ixge_reg_rd (dev, reg + 4, &hi);

  vnet_dev_counter_value_add (vm, c, (u64) hi << 32 | lo);
}

void
ixge_port_counter_poll (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;

  foreach_vnet_dev_counter (c, port->counter_main)
    ixge_counter_poll (vm, dev, c, 0);

  foreach_vnet_dev_port_rx_queue (rxq, port)
    if (rxq->started)
      foreach_vnet_dev_counter (c, rxq->counter_main)
	ixge_counter_poll (vm, dev, c, rxq->queue_id);

  foreach_vnet_dev_port_tx_queue (txq, port)
    if (txq->started)
      foreach_vnet_dev_counter (c, txq->counter_main)
	ixge_counter_poll (vm, dev, c, txq->queue_id);
}
