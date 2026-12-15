/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <rge.h>

VLIB_REGISTER_LOG_CLASS (rge_log, static) = {
  .class_name = "rge",
  .subclass_name = "reg",
};

/* OCP and CSI channels complete within microseconds; the vendor driver polls
 * up to 20000 times before giving up */
#define RGE_CHANNEL_MAX_POLLS 20000

static u32
rge_reg_rd (vnet_dev_t *dev, u32 reg, u32 width)
{
  if (width == 8)
    return rge_reg_rd8 (dev, reg);
  if (width == 16)
    return rge_reg_rd16 (dev, reg);
  return rge_reg_rd32 (dev, reg);
}

vnet_dev_rv_t
rge_reg_poll (vlib_main_t *vm, vnet_dev_t *dev, u32 reg, u32 width, u32 mask, u32 match,
	      f64 initial_delay, f64 timeout)
{
  f64 t0 = vlib_time_now (vm);

  for (f64 delay = initial_delay, total_time = 0; total_time < timeout;
       total_time += delay, delay *= 2)
    {
      if ((rge_reg_rd (dev, reg, width) & mask) == match)
	{
	  log_debug (dev, "reg %04x (suspend %.6f)", reg, vlib_time_now (vm) - t0);
	  return VNET_DEV_OK;
	}
      vlib_process_suspend (vm, delay);
    }

  if ((rge_reg_rd (dev, reg, width) & mask) == match)
    return VNET_DEV_OK;

  log_debug (dev, "reg %04x timeout", reg);
  return VNET_DEV_ERR_TIMEOUT;
}

u16
rge_mac_ocp_rd (vnet_dev_t *dev, u16 addr)
{
  rge_reg_ocp_t ocp = { .addr = addr >> 1 };

  rge_reg_wr32 (dev, RGE_REG_MAC_OCP, ocp.as_u32);
  ocp.as_u32 = rge_reg_rd32 (dev, RGE_REG_MAC_OCP);
  return ocp.data;
}

void
rge_mac_ocp_wr (vnet_dev_t *dev, u16 addr, u16 val)
{
  rge_reg_ocp_t ocp = { .addr = addr >> 1, .data = val, .flag = 1 };

  rge_reg_wr32 (dev, RGE_REG_MAC_OCP, ocp.as_u32);
}

void
rge_mac_ocp_modify (vnet_dev_t *dev, u16 addr, u16 clear, u16 set)
{
  rge_mac_ocp_wr (dev, addr, (rge_mac_ocp_rd (dev, addr) & ~clear) | set);
}

static vnet_dev_rv_t
rge_channel_wait (vnet_dev_t *dev, u32 reg, u32 flag_set, rge_reg_ocp_t *ocp)
{
  for (u32 i = 0; i < RGE_CHANNEL_MAX_POLLS; i++)
    {
      ocp->as_u32 = rge_reg_rd32 (dev, reg);
      if (ocp->flag == flag_set)
	return VNET_DEV_OK;
      CLIB_PAUSE ();
    }

  log_err (dev, "reg %04x channel timeout", reg);
  return VNET_DEV_ERR_TIMEOUT;
}

vnet_dev_rv_t
rge_phy_ocp_rd (vnet_dev_t *dev, u16 addr, u16 *val)
{
  rge_reg_ocp_t ocp = { .addr = addr >> 1 };
  vnet_dev_rv_t rv;

  rge_reg_wr32 (dev, RGE_REG_PHY_OCP, ocp.as_u32);

  rv = rge_channel_wait (dev, RGE_REG_PHY_OCP, 1, &ocp);
  if (rv != VNET_DEV_OK)
    return rv;

  *val = ocp.data;
  return VNET_DEV_OK;
}

vnet_dev_rv_t
rge_phy_ocp_wr (vnet_dev_t *dev, u16 addr, u16 val)
{
  rge_reg_ocp_t ocp = { .addr = addr >> 1, .data = val, .flag = 1 };

  rge_reg_wr32 (dev, RGE_REG_PHY_OCP, ocp.as_u32);
  return rge_channel_wait (dev, RGE_REG_PHY_OCP, 0, &ocp);
}

vnet_dev_rv_t
rge_phy_ocp_modify (vnet_dev_t *dev, u16 addr, u16 clear, u16 set)
{
  vnet_dev_rv_t rv;
  u16 val;

  rv = rge_phy_ocp_rd (dev, addr, &val);
  if (rv != VNET_DEV_OK)
    return rv;

  return rge_phy_ocp_wr (dev, addr, (val & ~clear) | set);
}

vnet_dev_rv_t
rge_csi_rd (vnet_dev_t *dev, u16 addr, u32 *val)
{
  rge_reg_csiar_t csiar = {
    .addr = addr,
    .byte_en = 0xf,
    .func = rge_get_device (dev)->pci_func,
  };
  rge_reg_ocp_t ocp;
  vnet_dev_rv_t rv;

  rge_reg_wr32 (dev, RGE_REG_CSIAR, csiar.as_u32);

  /* CSIAR and OCP registers share the position of the flag bit */
  rv = rge_channel_wait (dev, RGE_REG_CSIAR, 1, &ocp);
  if (rv != VNET_DEV_OK)
    return rv;

  *val = rge_reg_rd32 (dev, RGE_REG_CSIDR);
  return VNET_DEV_OK;
}

vnet_dev_rv_t
rge_csi_wr (vnet_dev_t *dev, u16 addr, u32 val)
{
  rge_reg_csiar_t csiar = {
    .addr = addr,
    .byte_en = 0xf,
    .func = rge_get_device (dev)->pci_func,
    .flag = 1,
  };
  rge_reg_ocp_t ocp;

  rge_reg_wr32 (dev, RGE_REG_CSIDR, val);
  rge_reg_wr32 (dev, RGE_REG_CSIAR, csiar.as_u32);
  return rge_channel_wait (dev, RGE_REG_CSIAR, 0, &ocp);
}

static vnet_dev_rv_t
rge_ephyar_wr (vnet_dev_t *dev, u16 addr, u16 val)
{
  rge_reg_ephyar_t e = { .addr = addr, .data = val, .flag = 1 };
  rge_reg_ocp_t ocp;

  rge_reg_wr32 (dev, RGE_REG_EPHYAR, e.as_u32);

  /* EPHYAR and OCP registers share the position of the flag bit */
  return rge_channel_wait (dev, RGE_REG_EPHYAR, 0, &ocp);
}

/* chips with paged PCIe PHY registers take address bits 15:12 as the page,
 * the EPHYAR address field keeps the low 7 bits of the rest */
#define RGE_EPHY_PAGE_REG 0x7e

static vnet_dev_rv_t
rge_ephy_page (vnet_dev_t *dev, u16 page)
{
  if (rge_get_chip_info (dev)->ephy_ext_addr == 0)
    return VNET_DEV_OK;

  return rge_ephyar_wr (dev, RGE_EPHY_PAGE_REG, page);
}

vnet_dev_rv_t
rge_ephy_rd (vnet_dev_t *dev, u16 addr, u16 *val)
{
  rge_reg_ephyar_t e = { .addr = addr & 0xfff };
  rge_reg_ocp_t ocp;
  vnet_dev_rv_t rv;

  rv = rge_ephy_page (dev, addr >> 12);
  if (rv != VNET_DEV_OK)
    return rv;

  rge_reg_wr32 (dev, RGE_REG_EPHYAR, e.as_u32);

  rv = rge_channel_wait (dev, RGE_REG_EPHYAR, 1, &ocp);
  if (rv != VNET_DEV_OK)
    return rv;

  *val = ocp.data;
  return addr >> 12 ? rge_ephy_page (dev, 0) : VNET_DEV_OK;
}

vnet_dev_rv_t
rge_ephy_wr (vnet_dev_t *dev, u16 addr, u16 val)
{
  vnet_dev_rv_t rv;

  rv = rge_ephy_page (dev, addr >> 12);
  if (rv == VNET_DEV_OK)
    rv = rge_ephyar_wr (dev, addr & 0xfff, val);

  if (rv == VNET_DEV_OK && addr >> 12)
    rv = rge_ephy_page (dev, 0);

  return rv;
}
