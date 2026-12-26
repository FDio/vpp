/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <ixge.h>

VLIB_REGISTER_LOG_CLASS (ixge_log, static) = {
  .class_name = "ixge",
  .subclass_name = "sfp",
};

#define IXGE_I2C_ADDR_SFP	   0xa0
#define IXGE_I2C_HALF_CLOCK	   5e-6 /* 100 kHz */
#define IXGE_I2C_CLOCK_STRETCH_MAX 5e-4

#define IXGE_LINK_MODE_10G_PARALLEL 1
#define IXGE_LINK_MODE_10G_SERIAL   3

#define IXGE_NVM_SFP_INIT_LIST_PTR 0x2b
#define IXGE_NVM_SFP_LIST_MAX	   64
#define IXGE_NVM_SFP_INIT_MAX	   1024

/* identifiers used by the list in NVM, followed by the one for LAN 1 */
typedef enum
{
  IXGE_NVM_SFP_ID_DA_CU = 3,
  IXGE_NVM_SFP_ID_SR_LR = 5,
} ixge_nvm_sfp_id_t;

/* SFF-8472 */
typedef enum
{
  IXGE_SFP_REG_IDENTIFIER = 0,
  IXGE_SFP_REG_10G_COMPLIANCE = 3,
  IXGE_SFP_REG_CABLE_TECH = 8,
  IXGE_SFP_REG_CABLE_SPEC = 60,
} ixge_sfp_reg_t;

typedef union
{
  struct
  {
    u8 _reserved0 : 4;
    u8 sr : 1;
    u8 lr : 1;
    u8 _reserved6 : 2;
  };
  u8 as_u8;
} ixge_sfp_10g_compliance_t;

typedef union
{
  struct
  {
    u8 _reserved0 : 2;
    u8 passive : 1;
    u8 active : 1;
    u8 _reserved4 : 4;
  };
  u8 as_u8;
} ixge_sfp_cable_tech_t;

typedef union
{
  struct
  {
    u8 _reserved0 : 2;
    u8 active_limiting : 1;
    u8 _reserved3 : 5;
  };
  u8 as_u8;
} ixge_sfp_cable_spec_t;

static void
ixge_i2c_set (vlib_main_t *vm, vnet_dev_t *dev, int clk, int data)
{
  ixge_reg_i2cctl_t ctl;
  f64 deadline;

  ixge_reg_rd (dev, IXGE_REG_I2CCTL, &ctl.as_u32);
  ctl.clk_out = clk;
  ctl.data_out = data;
  ixge_reg_wr (dev, IXGE_REG_I2CCTL, ctl.as_u32);

  /* module is allowed to hold the clock low */
  deadline = vlib_time_now (vm) + IXGE_I2C_CLOCK_STRETCH_MAX;

  do
    ixge_reg_rd (dev, IXGE_REG_I2CCTL, &ctl.as_u32);
  while (clk && ctl.clk_in == 0 && vlib_time_now (vm) < deadline);

  vlib_time_wait (vm, IXGE_I2C_HALF_CLOCK);
}

static void
ixge_i2c_start (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_i2c_set (vm, dev, 0, 1);
  ixge_i2c_set (vm, dev, 1, 1);
  ixge_i2c_set (vm, dev, 1, 0);
  ixge_i2c_set (vm, dev, 0, 0);
}

static void
ixge_i2c_stop (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_i2c_set (vm, dev, 0, 0);
  ixge_i2c_set (vm, dev, 1, 0);
  ixge_i2c_set (vm, dev, 1, 1);
}

static int
ixge_i2c_bit (vlib_main_t *vm, vnet_dev_t *dev, int out)
{
  ixge_reg_i2cctl_t ctl;

  ixge_i2c_set (vm, dev, 0, out);
  ixge_i2c_set (vm, dev, 1, out);
  ixge_reg_rd (dev, IXGE_REG_I2CCTL, &ctl.as_u32);
  ixge_i2c_set (vm, dev, 0, out);
  return ctl.data_in;
}

/* returns 1 if acknowledged */
static int
ixge_i2c_write_byte (vlib_main_t *vm, vnet_dev_t *dev, u8 byte)
{
  for (int i = 7; i >= 0; i--)
    ixge_i2c_bit (vm, dev, (byte >> i) & 1);

  return ixge_i2c_bit (vm, dev, 1) == 0;
}

static int
ixge_sfp_read (vlib_main_t *vm, vnet_dev_t *dev, ixge_sfp_reg_t reg, u8 *val)
{
  int ok;

  /* release the bus if a module still drives an interrupted transfer */
  for (u32 i = 0; i < 9; i++)
    ixge_i2c_bit (vm, dev, 1);

  ixge_i2c_start (vm, dev);
  ok = ixge_i2c_write_byte (vm, dev, IXGE_I2C_ADDR_SFP) && ixge_i2c_write_byte (vm, dev, reg);

  if (ok)
    {
      ixge_i2c_start (vm, dev);
      ok = ixge_i2c_write_byte (vm, dev, IXGE_I2C_ADDR_SFP | 1);
    }

  if (ok)
    {
      *val = 0;
      /* the last bit is not acknowledged, that ends the transfer */
      for (u32 i = 0; i < 9; i++)
	{
	  int bit = ixge_i2c_bit (vm, dev, 1);

	  if (i < 8)
	    *val = *val << 1 | bit;
	}
    }

  ixge_i2c_stop (vm, dev);
  log_debug (dev, "reg %u val 0x%02x%s", reg, ok ? *val : 0, ok ? "" : " no ack");
  return ok;
}

/* pmd is optional, the module's PMD or UNKNOWN for active cables */
static vnet_dev_rv_t
ixge_sfp_identify (vlib_main_t *vm, vnet_dev_t *dev, ixge_nvm_sfp_id_t *sfp_id,
		   vnet_dev_eth_link_pmd_t *pmd)
{
  ixge_sfp_10g_compliance_t comp;
  ixge_sfp_cable_spec_t spec = {};
  ixge_sfp_cable_tech_t tech;
  vnet_dev_rv_t rv;
  u8 identifier;
  int ok;

  rv = ixge_phy_acquire (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  ok = ixge_sfp_read (vm, dev, IXGE_SFP_REG_IDENTIFIER, &identifier) &&
       ixge_sfp_read (vm, dev, IXGE_SFP_REG_10G_COMPLIANCE, &comp.as_u8) &&
       ixge_sfp_read (vm, dev, IXGE_SFP_REG_CABLE_TECH, &tech.as_u8);

  if (ok && tech.active)
    ok = ixge_sfp_read (vm, dev, IXGE_SFP_REG_CABLE_SPEC, &spec.as_u8);

  ixge_phy_release (vm, dev);

  if (!ok)
    return VNET_DEV_ERR_NOT_READY;

  if (identifier == 3 && tech.passive)
    {
      *sfp_id = IXGE_NVM_SFP_ID_DA_CU;
      if (pmd)
	*pmd = VNET_DEV_ETH_LINK_PMD_10GBASE_CR;
    }
  /* active cables are driven like optical modules */
  else if (identifier == 3 && (tech.active ? spec.active_limiting : comp.sr || comp.lr))
    {
      *sfp_id = IXGE_NVM_SFP_ID_SR_LR;
      if (pmd && tech.active == 0)
	*pmd = comp.sr ? VNET_DEV_ETH_LINK_PMD_10GBASE_SR : VNET_DEV_ETH_LINK_PMD_10GBASE_LR;
    }
  else
    {
      log_warn (dev,
		"unsupported SFP module (identifier 0x%02x 10G compliance 0x%02x cable 0x%02x)",
		identifier, comp.as_u8, tech.as_u8);
      return VNET_DEV_ERR_NOT_SUPPORTED;
    }

  return VNET_DEV_OK;
}

/* NVM has a list of module identifiers, each with a pointer to the values which
 * set up the SerDes for that module */
static vnet_dev_rv_t
ixge_sfp_serdes_init (vlib_main_t *vm, vnet_dev_t *dev, u16 sfp_id)
{
  ixge_reg_sw_fw_sync_t sm = { .sw_mac_csr_sm = 1 };
  vnet_dev_rv_t rv;
  u16 list, id, ptr = 0, val;
  u32 n = 0;

  rv = ixge_nvm_read (vm, dev, IXGE_NVM_SFP_INIT_LIST_PTR, &list);
  if (rv != VNET_DEV_OK)
    return rv;

  if (list == 0 || list == 0xffff)
    goto not_found;

  for (u32 i = 0; i < IXGE_NVM_SFP_LIST_MAX; i++)
    {
      rv = ixge_nvm_read (vm, dev, list + 1 + i * 2, &id);
      if (rv != VNET_DEV_OK)
	return rv;

      if (id == 0xffff)
	break;

      if (id != sfp_id)
	continue;

      rv = ixge_nvm_read (vm, dev, list + 2 + i * 2, &ptr);
      if (rv != VNET_DEV_OK)
	return rv;

      break;
    }

  if (ptr == 0 || ptr == 0xffff)
    goto not_found;

  rv = ixge_sem_acquire (vm, dev, sm);
  if (rv != VNET_DEV_OK)
    return rv;

  for (; n < IXGE_NVM_SFP_INIT_MAX; n++)
    {
      rv = ixge_nvm_read (vm, dev, ptr + 1 + n, &val);
      if (rv != VNET_DEV_OK || val == 0xffff)
	break;

      ixge_reg_wr (dev, IXGE_REG_CORECTL, val);
    }

  ixge_sem_release (vm, dev, sm);
  log_debug (dev, "module type %u, %u SerDes values written", sfp_id, n);
  return rv;

not_found:
  log_warn (dev, "no SerDes setup for module type %u in NVM", sfp_id);
  return VNET_DEV_ERR_NOT_SUPPORTED;
}

/* The link state machine restarts only when it sees a link mode change */
static vnet_dev_rv_t
ixge_sfp_link_restart (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_reg_sw_fw_sync_t sm = { .sw_mac_csr_sm = 1 };
  ixge_reg_autoc_t autoc, toggled;
  ixge_reg_autoc2_t autoc2;
  vnet_dev_rv_t rv;
  int left_idle = 0;

  rv = ixge_sem_acquire (vm, dev, sm);
  if (rv != VNET_DEV_OK)
    return rv;

  ixge_reg_rd (dev, IXGE_REG_AUTOC2, &autoc2.as_u32);
  /* can be set by NVM */
  autoc2.link_dis = 0;
  ixge_reg_wr (dev, IXGE_REG_AUTOC2, autoc2.as_u32);

  ixge_reg_rd (dev, IXGE_REG_AUTOC, &autoc.as_u32);
  autoc.link_mode = IXGE_LINK_MODE_10G_SERIAL;
  autoc.an_restart = 1;
  toggled = autoc;
  toggled.link_mode ^= 4;
  ixge_reg_wr (dev, IXGE_REG_AUTOC, toggled.as_u32);

  for (f64 deadline = vlib_time_now (vm) + 0.1; !left_idle && vlib_time_now (vm) < deadline;)
    {
      ixge_reg_anlp1_t anlp1;

      ixge_reg_rd (dev, IXGE_REG_ANLP1, &anlp1.as_u32);
      left_idle = anlp1.an_state != 0;
      if (!left_idle)
	vlib_process_suspend (vm, 1e-3);
    }

  if (!left_idle)
    {
      log_err (dev, "link state machine did not restart");
      rv = VNET_DEV_ERR_TIMEOUT;
    }

  ixge_reg_wr (dev, IXGE_REG_AUTOC, autoc.as_u32);
  ixge_sem_release (vm, dev, sm);
  return rv;
}

static void
ixge_sfp_set_tx (vnet_dev_t *dev, int enable)
{
  ixge_reg_esdp_t esdp;

  ixge_reg_rd (dev, IXGE_REG_ESDP, &esdp.as_u32);
  esdp.sfp_tx_dis = !enable;
  esdp.sfp_tx_dis_dir = 1;
  ixge_reg_wr (dev, IXGE_REG_ESDP, esdp.as_u32);
}

/* Called until the module is set up, and again after it was replaced */
static int
ixge_sfp_poll (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  ixge_nvm_sfp_id_t sfp_id;
  ixge_reg_esdp_t esdp;
  vnet_dev_rv_t rv;

  ixge_reg_rd (dev, IXGE_REG_ESDP, &esdp.as_u32);

  if (esdp.sfp_present == 0)
    {
      id->sfp_state = IXGE_SFP_STATE_NOT_READY;
      return 0;
    }

  if (id->sfp_state != IXGE_SFP_STATE_NOT_READY)
    return id->sfp_state == IXGE_SFP_STATE_READY;

  rv = ixge_sfp_identify (vm, dev, &sfp_id, 0);

  if (rv == VNET_DEV_OK)
    rv = ixge_sfp_serdes_init (vm, dev, sfp_id + id->lan_id);

  if (rv == VNET_DEV_OK)
    rv = ixge_sfp_link_restart (vm, dev);

  if (rv == VNET_DEV_OK)
    id->sfp_state = IXGE_SFP_STATE_READY;
  else if (rv == VNET_DEV_ERR_NOT_SUPPORTED)
    id->sfp_state = IXGE_SFP_STATE_UNSUPPORTED;

  /* link needs time to come up, next poll will report it */
  return 0;
}

static void
ixge_sfp_stop (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_device_t *id = vnet_dev_get_data (dev);
  ixge_reg_sw_fw_sync_t sm = { .sw_mac_csr_sm = 1 };
  ixge_reg_autoc_t autoc;
  ixge_reg_mmngc_t mmngc;

  id->sfp_state = IXGE_SFP_STATE_NOT_READY;
  ixge_reg_rd (dev, IXGE_REG_MMNGC, &mmngc.as_u32);

  if (mmngc.mng_veto)
    {
      log_warn (dev, "firmware does not allow the link to be disabled, link stays up");
      return;
    }

  ixge_sfp_set_tx (dev, 0);

  if (ixge_sem_acquire (vm, dev, sm) != VNET_DEV_OK)
    return;

  /* Direct attach cables have no transmitter to disable, and AUTOC2.link_dis
   * keeps the link down only for a short time. Parallel lanes are not connected
   * to the SFP cage. */
  ixge_reg_rd (dev, IXGE_REG_AUTOC, &autoc.as_u32);
  autoc.link_mode = IXGE_LINK_MODE_10G_PARALLEL;
  autoc.an_restart = 1;
  ixge_reg_wr (dev, IXGE_REG_AUTOC, autoc.as_u32);
  ixge_sem_release (vm, dev, sm);
}

static vnet_dev_rv_t
ixge_sfp_init (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_sfp_stop (vm, dev);
  return VNET_DEV_OK;
}

static vnet_dev_rv_t
ixge_sfp_start (vlib_main_t *vm, vnet_dev_t *dev)
{
  ixge_sfp_set_tx (dev, 1);
  ixge_sfp_poll (vm, dev);
  return VNET_DEV_OK;
}

static vnet_dev_rv_t
ixge_sfp_set_speed (vlib_main_t *vm __clib_unused, vnet_dev_t *dev __clib_unused,
		    u32 speed_kbps __clib_unused)
{
  /* 10G is the only supported speed */
  return VNET_DEV_OK;
}

static vnet_dev_rv_t
ixge_sfp_get_eth_link_info (vlib_main_t *vm, vnet_dev_port_t *port, vnet_dev_eth_link_info_t *li)
{
  vnet_dev_eth_link_pmd_t pmd = VNET_DEV_ETH_LINK_PMD_UNKNOWN;
  vnet_dev_t *dev = port->dev;
  ixge_nvm_sfp_id_t sfp_id;
  ixge_reg_esdp_t esdp;
  vnet_dev_rv_t rv;

  /* 10G serial has no autonegotiation */
  li->autoneg_known = 1;

  ixge_reg_rd (dev, IXGE_REG_ESDP, &esdp.as_u32);
  li->module_present = esdp.sfp_present;
  li->module_known = 1;

  if (esdp.sfp_present == 0)
    return VNET_DEV_OK;

  rv = ixge_sfp_identify (vm, dev, &sfp_id, &pmd);
  if (rv == VNET_DEV_ERR_NOT_READY)
    return VNET_DEV_OK;

  li->module_qualified = rv == VNET_DEV_OK;
  li->module_qualified_known = 1;

  if (pmd != VNET_DEV_ETH_LINK_PMD_UNKNOWN)
    {
      li->pmd_supported = (u128) 1 << pmd;
      li->pmd_supported_known = 1;
    }

  if (port->link_up)
    {
      li->pmd_active = pmd;
      li->el_if_active = VNET_DEV_ETH_LINK_EL_IF_SFI;
    }

  return VNET_DEV_OK;
}

const ixge_link_ops_t ixge_sfp_link_ops = {
  .init = ixge_sfp_init,
  .start = ixge_sfp_start,
  .stop = ixge_sfp_stop,
  .set_speed = ixge_sfp_set_speed,
  .poll = ixge_sfp_poll,
  .get_eth_link_info = ixge_sfp_get_eth_link_info,
};
