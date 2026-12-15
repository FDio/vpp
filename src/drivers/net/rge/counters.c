/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <rge.h>

#define _(f)                                                                                       \
  (STRUCT_OFFSET_OF (rge_tally_counters_t, f) | STRUCT_SIZE_OF (rge_tally_counters_t, f) << 8)
static vnet_dev_counter_t rge_port_counters[] = {
  VNET_DEV_CTR_RX_PACKETS (_ (rx_packets)),
  VNET_DEV_CTR_TX_PACKETS (_ (tx_packets)),
  VNET_DEV_CTR_VENDOR (_ (tx_errors), TX, PACKETS, "errors"),
  VNET_DEV_CTR_VENDOR (_ (rx_errors), RX, PACKETS, "errors"),
  VNET_DEV_CTR_VENDOR (_ (rx_missed), RX, PACKETS, "missed"),
  VNET_DEV_CTR_VENDOR (_ (align_errors), RX, PACKETS, "alignment errors"),
  VNET_DEV_CTR_VENDOR (_ (tx_one_collision), TX, PACKETS, "single collision"),
  VNET_DEV_CTR_VENDOR (_ (tx_multi_collision), TX, PACKETS, "multiple collisions"),
  VNET_DEV_CTR_VENDOR (_ (rx_unicast), RX, PACKETS, "unicast"),
  VNET_DEV_CTR_VENDOR (_ (rx_broadcast), RX, PACKETS, "broadcast"),
  VNET_DEV_CTR_VENDOR (_ (rx_multicast), RX, PACKETS, "multicast"),
  VNET_DEV_CTR_VENDOR (_ (tx_aborted), TX, PACKETS, "aborted"),
  VNET_DEV_CTR_VENDOR (_ (tx_underrun), TX, PACKETS, "underrun"),
};
#undef _

vnet_dev_rv_t
rge_port_counters_init (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_port_add_counters (vm, port, rge_port_counters, ARRAY_LEN (rge_port_counters));
  return VNET_DEV_OK;
}

static void
rge_tally_cmd (vlib_main_t *vm, vnet_dev_t *dev, rge_reg_counter_addr_lo_t cmd)
{
  rge_device_t *rd = rge_get_device (dev);
  u64 pa = vnet_dev_get_dma_addr (vm, dev, rd->tally);

  cmd.addr_lo = (u32) pa >> 6;
  rge_reg_wr32 (dev, RGE_REG_COUNTER_ADDR_HI, pa >> 32);
  rge_reg_wr32 (dev, RGE_REG_COUNTER_ADDR_LO, cmd.as_u32);
}

void
rge_port_counters_start (vlib_main_t *vm, vnet_dev_port_t *port)
{
  rge_device_t *rd = rge_get_device (port->dev);

  clib_memset (rd->tally, 0, sizeof (*rd->tally));
  rge_tally_cmd (vm, port->dev, (rge_reg_counter_addr_lo_t) { .reset = 1 });
}

void
rge_port_counter_poll (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  rge_device_t *rd = rge_get_device (dev);
  rge_reg_counter_addr_lo_t c = { .as_u32 = rge_reg_rd32 (dev, RGE_REG_COUNTER_ADDR_LO) };

  /* dump requested on the previous poll is still running */
  if (c.dump || c.reset)
    return;

  foreach_vnet_dev_counter (ctr, port->counter_main)
    {
      u8 *p = (u8 *) rd->tally + (ctr->user_data & 0xff);
      u32 sz = ctr->user_data >> 8;
      u64 val;

      if (sz == 8)
	val = *(u64 *) p;
      else if (sz == 4)
	val = *(u32 *) p;
      else
	val = *(u16 *) p;

      vnet_dev_counter_value_update (vm, ctr, val);
    }

  rge_tally_cmd (vm, dev, (rge_reg_counter_addr_lo_t) { .dump = 1 });
}
