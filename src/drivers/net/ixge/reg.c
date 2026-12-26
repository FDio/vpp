/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025-2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <ixge.h>

VLIB_REGISTER_LOG_CLASS (ixge_log, static) = {
  .class_name = "ixge",
  .subclass_name = "reg",
};

int
ixge_reg_poll (vlib_main_t *vm, vnet_dev_t *dev, u32 reg, u32 mask, u32 match, f64 initial_delay,
	       f64 timeout)
{
  u32 val;

  for (f64 delay = initial_delay, total_time = delay; total_time < timeout;
       delay *= 2, total_time += delay)
    {
      ixge_reg_rd (dev, reg, &val);

      if ((val & mask) == match)
	return 1;

      vlib_process_suspend (vm, delay);
    }

  ixge_reg_rd (dev, reg, &val);
  if ((val & mask) == match)
    return 1;

  log_debug (dev, "reg %05x timeout, last value 0x%08x", reg, val);
  return 0;
}

/* SMBI is set by the hardware when a read returns 0. It arbitrates between
 * drivers of the two ports, the second bit between software and firmware. */
static int
ixge_sync_acquire (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  ixge_reg_swsm_t swsm = { .smbi = 1 };

  if (!ixge_reg_poll (vm, dev, IXGE_REG_SWSM, swsm.as_u32, 0, 5e-5, 1e-1))
    {
      log_err (dev, "timeout acquiring driver semaphore");
      return 0;
    }

  if (id->config.has_reg_smp)
    {
      /* set by the hardware when a read returns 0 */
      if (ixge_reg_poll (vm, dev, IXGE_REG_SW_FW_SYNC,
			 (ixge_reg_sw_fw_sync_t) { .reg_smp = 1 }.as_u32, 0, 5e-5, 1e-1))
	return 1;
    }
  else
    {
      f64 deadline = vlib_time_now (vm) + 1e-1;

      /* the write is ignored while the firmware owns it */
      swsm.swesmbi = 1;

      while (vlib_time_now (vm) < deadline)
	{
	  ixge_reg_swsm_t val;

	  ixge_reg_wr (dev, IXGE_REG_SWSM, swsm.as_u32);
	  ixge_reg_rd (dev, IXGE_REG_SWSM, &val.as_u32);
	  if (val.swesmbi)
	    return 1;

	  vlib_process_suspend (vm, 5e-5);
	}
    }

  log_err (dev, "timeout acquiring firmware semaphore");
  ixge_reg_wr (dev, IXGE_REG_SWSM, 0);
  return 0;
}

static void
ixge_sync_release (vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  ixge_reg_sw_fw_sync_t sync;
  ixge_reg_swsm_t swsm;

  if (id->config.has_reg_smp)
    {
      ixge_reg_rd (dev, IXGE_REG_SW_FW_SYNC, &sync.as_u32);
      sync.reg_smp = 0;
      ixge_reg_wr (dev, IXGE_REG_SW_FW_SYNC, sync.as_u32);
    }

  ixge_reg_rd (dev, IXGE_REG_SWSM, &swsm.as_u32);
  swsm.smbi = 0;
  swsm.swesmbi = 0;
  ixge_reg_wr (dev, IXGE_REG_SWSM, swsm.as_u32);
}

/* sm has the software bits of the wanted semaphores set */
vnet_dev_rv_t
ixge_sem_acquire (vlib_main_t *vm, vnet_dev_t *dev, ixge_reg_sw_fw_sync_t sm)
{
  f64 deadline = vlib_time_now (vm) + 1;
  ixge_reg_sw_fw_sync_t busy = sm;

  busy.fw_nvm_sm = sm.sw_nvm_sm;
  busy.fw_phy_sm = sm.sw_phy_sm;
  busy.fw_mac_csr_sm = sm.sw_mac_csr_sm;

  while (vlib_time_now (vm) < deadline)
    {
      ixge_reg_sw_fw_sync_t sync;

      if (!ixge_sync_acquire (vm, dev))
	return VNET_DEV_ERR_TIMEOUT;

      ixge_reg_rd (dev, IXGE_REG_SW_FW_SYNC, &sync.as_u32);

      if ((sync.as_u32 & busy.as_u32) == 0)
	{
	  sync.as_u32 |= sm.as_u32;
	  ixge_reg_wr (dev, IXGE_REG_SW_FW_SYNC, sync.as_u32);
	  ixge_sync_release (dev);
	  return VNET_DEV_OK;
	}

      ixge_sync_release (dev);
      vlib_process_suspend (vm, 5e-3);
    }

  log_err (dev, "timeout acquiring semaphore 0x%x", sm.as_u32);
  return VNET_DEV_ERR_TIMEOUT;
}

void
ixge_sem_release (vlib_main_t *vm, vnet_dev_t *dev, ixge_reg_sw_fw_sync_t sm)
{
  ixge_reg_sw_fw_sync_t sync;

  if (!ixge_sync_acquire (vm, dev))
    {
      log_err (dev, "failed to release semaphore 0x%x", sm.as_u32);
      return;
    }

  ixge_reg_rd (dev, IXGE_REG_SW_FW_SYNC, &sync.as_u32);
  sync.as_u32 &= ~sm.as_u32;
  ixge_reg_wr (dev, IXGE_REG_SW_FW_SYNC, sync.as_u32);
  ixge_sync_release (dev);
}

vnet_dev_rv_t
ixge_phy_acquire (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);

  return ixge_sem_acquire (vm, dev, (ixge_reg_sw_fw_sync_t) { .sw_phy_sm = 1 << id->lan_id });
}

void
ixge_phy_release (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);

  ixge_sem_release (vm, dev, (ixge_reg_sw_fw_sync_t) { .sw_phy_sm = 1 << id->lan_id });
}

vnet_dev_rv_t
ixge_nvm_read (vlib_main_t *vm, vnet_dev_t *dev, u16 addr, u16 *data)
{
  ixge_reg_eerd_t eerd = { .start = 1, .addr = addr };
  ixge_reg_eerd_t done = { .done = 1 };

  ixge_reg_wr (dev, IXGE_REG_EERD, eerd.as_u32);

  if (!ixge_reg_poll (vm, dev, IXGE_REG_EERD, done.as_u32, done.as_u32, 1e-5, 1e-1))
    {
      log_err (dev, "NVM read timeout (address 0x%04x)", addr);
      return VNET_DEV_ERR_TIMEOUT;
    }

  ixge_reg_rd (dev, IXGE_REG_EERD, &eerd.as_u32);
  *data = eerd.data;
  return VNET_DEV_OK;
}
