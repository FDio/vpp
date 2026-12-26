/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <ixge.h>

VLIB_REGISTER_LOG_CLASS (ixge_log, static) = {
  .class_name = "ixge",
  .subclass_name = "phy",
};

typedef enum
{
  IXGE_MDIO_OP_ADDRESS = 0,
  IXGE_MDIO_OP_WRITE = 1,
  IXGE_MDIO_OP_READ = 3,
} ixge_mdio_op_t;

/* MDIO device in the upper and register in the lower 16 bits */
#define IXGE_PHY_REG(mmd, reg) ((mmd) << 16 | (reg))

typedef enum
{
  IXGE_PHY_REG_ID1 = IXGE_PHY_REG (1, 0x2),
  IXGE_PHY_REG_ID2 = IXGE_PHY_REG (1, 0x3),
  IXGE_PHY_REG_AN_CTRL = IXGE_PHY_REG (7, 0x0),
  IXGE_PHY_REG_AN_ADV = IXGE_PHY_REG (7, 0x10),
  IXGE_PHY_REG_AN_10GBT_CTRL = IXGE_PHY_REG (7, 0x20),
  IXGE_PHY_REG_AN_VENDOR_PROV1 = IXGE_PHY_REG (7, 0xc400),
  IXGE_PHY_REG_GLOBAL_CTRL = IXGE_PHY_REG (30, 0x0),
} ixge_phy_reg_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 9;
    u16 restart : 1;
    u16 _reserved10 : 2;
    u16 enable : 1;
    u16 _reserved13 : 3;
  };
  u16 as_u16;
} ixge_phy_an_ctrl_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 7;
    u16 adv_100m_half : 1;
    u16 adv_100m_full : 1;
    u16 _reserved9 : 7;
  };
  u16 as_u16;
} ixge_phy_an_adv_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 12;
    u16 adv_10g : 1;
    u16 _reserved13 : 3;
  };
  u16 as_u16;
} ixge_phy_an_10gbt_ctrl_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 10;
    u16 adv_2_5g : 1;
    u16 adv_5g : 1;
    u16 _reserved12 : 3;
    u16 adv_1g : 1;
  };
  u16 as_u16;
} ixge_phy_an_vendor_prov1_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 11;
    u16 low_power : 1;
    u16 _reserved12 : 4;
  };
  u16 as_u16;
} ixge_phy_global_ctrl_t;

STATIC_ASSERT_SIZEOF (ixge_phy_an_ctrl_t, 2);
STATIC_ASSERT_SIZEOF (ixge_phy_an_adv_t, 2);
STATIC_ASSERT_SIZEOF (ixge_phy_an_10gbt_ctrl_t, 2);
STATIC_ASSERT_SIZEOF (ixge_phy_an_vendor_prov1_t, 2);
STATIC_ASSERT_SIZEOF (ixge_phy_global_ctrl_t, 2);

static vnet_dev_rv_t
ixge_phy_mdio_op (vlib_main_t *vm, vnet_dev_t *dev, ixge_phy_reg_t reg, ixge_mdio_op_t op)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  ixge_reg_msca_t msca = {
    .addr = reg & 0xffff,
    .dev_type = reg >> 16,
    .phy_addr = id->phy_addr,
    .opcode = op,
    .mdi_command = 1,
  };

  ixge_reg_wr (dev, IXGE_REG_MSCA, msca.as_u32);

  if (ixge_reg_poll (vm, dev, IXGE_REG_MSCA, (ixge_reg_msca_t) { .mdi_command = 1 }.as_u32, 0, 1e-5,
		     1e-2))
    return VNET_DEV_OK;

  log_err (dev, "MDIO timeout (device %u reg 0x%04x)", reg >> 16, reg & 0xffff);
  return VNET_DEV_ERR_TIMEOUT;
}

static vnet_dev_rv_t
ixge_phy_read (vlib_main_t *vm, vnet_dev_t *dev, ixge_phy_reg_t reg, u16 *data)
{
  ixge_reg_msrwd_t msrwd;
  vnet_dev_rv_t rv;

  rv = ixge_phy_mdio_op (vm, dev, reg, IXGE_MDIO_OP_ADDRESS);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = ixge_phy_mdio_op (vm, dev, reg, IXGE_MDIO_OP_READ);
  if (rv != VNET_DEV_OK)
    return rv;

  ixge_reg_rd (dev, IXGE_REG_MSRWD, &msrwd.as_u32);
  *data = msrwd.read_data;
  log_debug (dev, "device %u reg 0x%04x data 0x%04x", reg >> 16, reg & 0xffff, *data);
  return VNET_DEV_OK;
}

static vnet_dev_rv_t
ixge_phy_write (vlib_main_t *vm, vnet_dev_t *dev, ixge_phy_reg_t reg, u16 data)
{
  vnet_dev_rv_t rv;

  log_debug (dev, "device %u reg 0x%04x data 0x%04x", reg >> 16, reg & 0xffff, data);
  ixge_reg_wr (dev, IXGE_REG_MSRWD, (ixge_reg_msrwd_t) { .write_data = data }.as_u32);

  rv = ixge_phy_mdio_op (vm, dev, reg, IXGE_MDIO_OP_ADDRESS);
  if (rv != VNET_DEV_OK)
    return rv;

  return ixge_phy_mdio_op (vm, dev, reg, IXGE_MDIO_OP_WRITE);
}

static vnet_dev_rv_t
ixge_phy_probe (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  vnet_dev_rv_t rv;
  u16 id1, id2;

  for (u32 i = 0; i < 32; i++)
    {
      id->phy_addr = i;

      rv = ixge_phy_read (vm, dev, IXGE_PHY_REG_ID1, &id1);
      if (rv != VNET_DEV_OK)
	return rv;

      if (id1 == 0 || id1 == 0xffff)
	continue;

      rv = ixge_phy_read (vm, dev, IXGE_PHY_REG_ID2, &id2);
      if (rv != VNET_DEV_OK)
	return rv;

      log_info (dev, "PHY id 0x%04x%04x at address %u", id1, id2, i);
      return VNET_DEV_OK;
    }

  log_err (dev, "PHY not found");
  return VNET_DEV_ERR_UNSUPPORTED_DEVICE;
}

static vnet_dev_rv_t
ixge_phy_set_power (vlib_main_t *vm, vnet_dev_t *dev, int up)
{
  ixge_phy_global_ctrl_t ctrl;
  ixge_reg_mmngc_t mmngc;
  vnet_dev_rv_t rv;

  ixge_reg_rd (dev, IXGE_REG_MMNGC, &mmngc.as_u32);

  if (!up && mmngc.mng_veto)
    {
      log_warn (dev, "firmware does not allow the PHY to be powered down, link stays up");
      return VNET_DEV_OK;
    }

  rv = ixge_phy_acquire (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = ixge_phy_read (vm, dev, IXGE_PHY_REG_GLOBAL_CTRL, &ctrl.as_u16);
  if (rv == VNET_DEV_OK)
    {
      ctrl.low_power = !up;
      rv = ixge_phy_write (vm, dev, IXGE_PHY_REG_GLOBAL_CTRL, ctrl.as_u16);
    }

  ixge_phy_release (vm, dev);
  return rv;
}

static vnet_dev_rv_t
ixge_phy_set_speed (vlib_main_t *vm, vnet_dev_t *dev, u32 speed_kbps)
{
  ixge_phy_an_10gbt_ctrl_t ctrl_10g;
  ixge_phy_an_vendor_prov1_t prov;
  ixge_phy_an_adv_t adv;
  ixge_phy_an_ctrl_t ctrl;
  vnet_dev_rv_t rv;

  rv = ixge_phy_acquire (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  if ((rv = ixge_phy_read (vm, dev, IXGE_PHY_REG_AN_10GBT_CTRL, &ctrl_10g.as_u16)) ||
      (rv = ixge_phy_read (vm, dev, IXGE_PHY_REG_AN_VENDOR_PROV1, &prov.as_u16)) ||
      (rv = ixge_phy_read (vm, dev, IXGE_PHY_REG_AN_ADV, &adv.as_u16)) ||
      (rv = ixge_phy_read (vm, dev, IXGE_PHY_REG_AN_CTRL, &ctrl.as_u16)))
    goto done;

  /* some link partners fail to negotiate when 2.5G and 5G are advertised, so
   * they are advertised only when explicitly requested */
  ctrl_10g.adv_10g = speed_kbps == 0 || speed_kbps == 10000000;
  prov.adv_5g = speed_kbps == 5000000;
  prov.adv_2_5g = speed_kbps == 2500000;
  prov.adv_1g = speed_kbps == 0 || speed_kbps == 1000000;
  adv.adv_100m_full = speed_kbps == 0 || speed_kbps == 100000;
  adv.adv_100m_half = 0;
  ctrl.enable = 1;
  ctrl.restart = 1;

  if ((rv = ixge_phy_write (vm, dev, IXGE_PHY_REG_AN_10GBT_CTRL, ctrl_10g.as_u16)) ||
      (rv = ixge_phy_write (vm, dev, IXGE_PHY_REG_AN_VENDOR_PROV1, prov.as_u16)) ||
      (rv = ixge_phy_write (vm, dev, IXGE_PHY_REG_AN_ADV, adv.as_u16)))
    goto done;

  rv = ixge_phy_write (vm, dev, IXGE_PHY_REG_AN_CTRL, ctrl.as_u16);

done:
  ixge_phy_release (vm, dev);
  return rv;
}

static vnet_dev_rv_t
ixge_phy_init (vlib_main_t *vm, vnet_dev_t *dev)
{
  vnet_dev_rv_t rv;

  rv = ixge_phy_acquire (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = ixge_phy_probe (vm, dev);
  ixge_phy_release (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  /* PHY is powered up and speed is set when the port is started, restarting
   * autonegotiation wakes up a powered down PHY */
  return ixge_phy_set_power (vm, dev, 0);
}

static vnet_dev_rv_t
ixge_phy_start (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  vnet_dev_rv_t rv;

  rv = ixge_phy_set_power (vm, dev, 1);
  if (rv != VNET_DEV_OK)
    return rv;

  return ixge_phy_set_speed (vm, dev, id->link_speed);
}

static void
ixge_phy_stop (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_phy_set_power (vm, dev, 0);
}

const ixge_link_ops_t ixge_phy_link_ops = {
  .init = ixge_phy_init,
  .start = ixge_phy_start,
  .stop = ixge_phy_stop,
  .set_speed = ixge_phy_set_speed,
};
