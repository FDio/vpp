/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <ige.h>
#include <vnet/ethernet/ethernet.h>

VLIB_REGISTER_LOG_CLASS (ige_log, static) = {
  .class_name = "ige",
  .subclass_name = "phy",
};

#define foreach_ige_phy_reg                                                                        \
  _ (0x00, CTRL)                                                                                   \
  _ (0x01, STAT)                                                                                   \
  _ (0x02, PHYID1)                                                                                 \
  _ (0x03, PHYID2)                                                                                 \
  _ (0x04, AN_ADV)                                                                                 \
  _ (0x05, AN_LP)                                                                                  \
  _ (0x06, AN_EXP)                                                                                 \
  _ (0x09, GCTRL)                                                                                  \
  _ (0x0a, GSTAT)                                                                                  \
  _ (0x0d, MMDCTRL)                                                                                \
  _ (0x0e, MMDDATA)                                                                                \
  _ (0x0f, XSTAT)

typedef enum
{
#define _(n, v) IGE_PHY_REG_##v = (n),
  foreach_ige_phy_reg
#undef _
} ige_phy_reg_t;

static char *phy_reg_names[] = {
#define _(n, v) [n] = #v,
  foreach_ige_phy_reg
#undef _
};

static vnet_dev_rv_t
ige_phy_acquire (vlib_main_t *vm, vnet_dev_t *dev)
{
  ige_device_t *id = vnet_dev_get_data (dev);
  ige_reg_sw_fw_sync_t sw_fw_sync;
  /* management firmware can hold the PHY for milliseconds */
  f64 t_end = vlib_time_now (vm) + 1;

  log_debug (dev, "phy_acquire:");

  while (vlib_time_now (vm) < t_end)
    {
      if (ige_reg_sw_fw_sync_acquire (vm, dev))
	{
	  ige_reg_rd (dev, IGE_REG_SW_FW_SYNC, &sw_fw_sync.as_u32);
	  log_debug (dev, "phy_acquire: sw_fw_sync 0x%08x", sw_fw_sync.as_u32);

	  if ((sw_fw_sync.as_u32 & id->fw_phy_sm.as_u32) == 0)
	    {
	      sw_fw_sync.as_u32 |= id->sw_phy_sm.as_u32;
	      ige_reg_wr (dev, IGE_REG_SW_FW_SYNC, sw_fw_sync.as_u32);
	      ige_reg_sw_fw_sync_release (vm, dev);
	      return 0;
	    }

	  ige_reg_sw_fw_sync_release (vm, dev);
	}
      vlib_process_suspend (vm, 1e-3);
    }

  log_err (dev, "failed to acquire PHY");
  return VNET_DEV_ERR_TIMEOUT;
}

static vnet_dev_rv_t
ige_phy_release (vlib_main_t *vm, vnet_dev_t *dev)
{
  ige_device_t *id = vnet_dev_get_data (dev);
  ige_reg_sw_fw_sync_t sw_fw_sync;

  log_debug (dev, "phy_release:");

  /* release phy */
  if (ige_reg_sw_fw_sync_acquire (vm, dev) == 0)
    {
      log_err (dev, "sw_fw_sync ownership timeout");
      return VNET_DEV_ERR_TIMEOUT;
    }

  ige_reg_rd (dev, IGE_REG_SW_FW_SYNC, &sw_fw_sync.as_u32);
  sw_fw_sync.as_u32 &= ~id->sw_phy_sm.as_u32;
  ige_reg_wr (dev, IGE_REG_SW_FW_SYNC, sw_fw_sync.as_u32);
  ige_reg_sw_fw_sync_release (vm, dev);

  return 0;
}

static vnet_dev_rv_t
ige_phy_read (vlib_main_t *vm, vnet_dev_t *dev, u16 addr, u16 *data)
{
  ige_device_t *id = vnet_dev_get_data (dev);
  ige_reg_mdic_t mdic = { .regadd = addr, .phyadd = id->config.phy_addr, .opcode = 2 };
  int n_tries = 10;
  f64 t;

  t = vlib_time_now (vm);
  ige_reg_wr (dev, IGE_REG_MDIC, mdic.as_u32);
  vlib_process_suspend (vm, 5e-5);
  ige_reg_rd (dev, IGE_REG_MDIC, &mdic.as_u32);

  while (mdic.ready == 0 && n_tries-- > 0)
    {
      vlib_process_suspend (vm, 2e-5);
      ige_reg_rd (dev, IGE_REG_MDIC, &mdic.as_u32);
    }

  t = vlib_time_now (vm) - t;
  if (t > 1e-4)
    log_warn (dev, "phy_read: register read took %.06f sec", t);

  if (mdic.ready == 0)
    {
      log_err (dev, "phy read timeout");
      return VNET_DEV_ERR_TIMEOUT;
    }

  if (addr < ARRAY_LEN (phy_reg_names) && phy_reg_names[addr])
    log_debug (dev, "reg %s data 0x%04x", phy_reg_names[addr], mdic.data);
  else
    log_debug (dev, "addr 0x%02x data 0x%04x", addr, mdic.data);

  *data = mdic.data;
  return 0;
}

static vnet_dev_rv_t
ige_phy_write (vlib_main_t *vm, vnet_dev_t *dev, u16 addr, u16 data)
{
  ige_device_t *id = vnet_dev_get_data (dev);
  ige_reg_mdic_t mdic = {
    .regadd = addr,
    .phyadd = id->config.phy_addr,
    .opcode = 1,
    .data = data,
  };
  int n_tries = 10;
  f64 t;

  t = vlib_time_now (vm);
  ige_reg_wr (dev, IGE_REG_MDIC, mdic.as_u32);
  vlib_process_suspend (vm, 5e-5);
  ige_reg_rd (dev, IGE_REG_MDIC, &mdic.as_u32);

  while (mdic.ready == 0 && n_tries-- > 0)
    {
      vlib_process_suspend (vm, 2e-5);
      ige_reg_rd (dev, IGE_REG_MDIC, &mdic.as_u32);
    }

  t = vlib_time_now (vm) - t;
  if (t > 1e-4)
    log_warn (dev, "phy_write: register write took %.06f sec", t);

  if (mdic.ready == 0)
    {
      log_err (dev, "phy write timeout");
      return VNET_DEV_ERR_TIMEOUT;
    }

  if (addr < ARRAY_LEN (phy_reg_names) && phy_reg_names[addr])
    log_debug (dev, "reg %s data 0x%04x", phy_reg_names[addr], mdic.data);
  else
    log_debug (dev, "addr 0x%02x data 0x%04x", addr, mdic.data);

  return 0;
}

#define foreach_ige_phy_type                                                  \
  _ (0x67c9dc00, GPY211, "Foxville LM B.1")                                   \
  _ (0x67c9dc80, GPY211, "Foxville LM B.2")                                   \
  _ (0x67c9dcc0, GPY211, "Foxville LM B.3 / Foxville Dock")                   \
  _ (0x67c9dc02, GPY211, "Foxville V B.1")                                    \
  _ (0x67c9dc82, GPY211, "Foxville V B.2")                                    \
  _ (0x67c9dcc2, GPY211, "Foxville V B.3")                                    \
  _ (0x67c9dc83, GPY211, "Foxville IT B.2")                                   \
  _ (0x67c9dcc3, GPY211, "Foxville IT B.3")                                   \
  _ (0x67c9dc18, GPY211, "FoxvilleC LM / Dock")                               \
  _ (0x67c9dc58, GPY211, "FoxvilleC V")                                       \
  _ (0x67c9dcd8, GPY211, "FoxvilleC IT")

static struct
{
  u32 phy_id;
  ige_phy_type_t type;
  char *name;
} phy_types[] = {
#define _(i, t, s)                                                            \
  {                                                                           \
    .phy_id = i,                                                              \
    .type = IGE_PHY_TYPE_##t,                                                 \
    .name = s,                                                                \
  },
  foreach_ige_phy_type
#undef _
};

vnet_dev_rv_t
ige_phy_mmd_write (vlib_main_t *vm, vnet_dev_t *dev, u8 dad, u16 addr,
		   u16 data)
{
  vnet_dev_rv_t rv;
  struct
  {
    u16 reg;
    u16 val;
  } seq[] = {
    { IGE_PHY_REG_MMDCTRL, dad },
    { IGE_PHY_REG_MMDDATA, addr },
    { IGE_PHY_REG_MMDCTRL, 0x4000 | dad },
    { IGE_PHY_REG_MMDDATA, data },
    { IGE_PHY_REG_MMDCTRL, 0 },
  };

  FOREACH_ARRAY_ELT (e, seq)
    {
      rv = ige_phy_write (vm, dev, e->reg, e->val);
      if (rv != VNET_DEV_OK)
	return rv;
    }

#if 0
  ige_phy_rw_t rw2[5] = { { .addr = 0xd, .data = 7, .wr = 1 },
			  { .addr = 0xe, .data = 0x20, .wr = 1 },
			  { .addr = 0xd, .data = 0x4007, .wr = 1 },
			  { .addr = 0xe, .data = 0x82, .wr = 1 },
			  { .addr = 0xd, .data = 0, .wr = 1 } };
#endif
  return VNET_DEV_OK;
}

typedef struct
{
  union
  {
    struct
    {
      u16 phy_id2;
      u16 phy_id1;
    };
    u32 phy_id;
    struct
    {
      u32 revision : 4;
      u32 model : 6;
      u32 oui : 22;
    };
  };
} ige_phy_id_t;

vnet_dev_rv_t
ige_phy_set_power (vlib_main_t *vm, vnet_dev_t *dev, int up)
{
  u16 ctrl;
  vnet_dev_rv_t rv;

  if ((rv = ige_phy_acquire (vm, dev)) != VNET_DEV_OK)
    return rv;

  if ((rv = ige_phy_read (vm, dev, IGE_PHY_REG_CTRL, &ctrl)) != VNET_DEV_OK)
    goto done;

  if (up)
    ctrl = (ctrl & ~0x0800) | 0x1000 | 0x0200;
  else
    ctrl |= 0x0800;

  rv = ige_phy_write (vm, dev, IGE_PHY_REG_CTRL, ctrl);

done:
  ige_phy_release (vm, dev);
  return rv;
}

vnet_dev_rv_t
ige_phy_init (vlib_main_t *vm, vnet_dev_t *dev)
{
  ige_device_t *id = vnet_dev_get_data (dev);
  vnet_dev_rv_t rv;
  u16 reg;
  ige_phy_id_t phyid;

  if ((rv = ige_phy_acquire (vm, dev)) != VNET_DEV_OK)
    return rv;

  if ((rv = ige_phy_read (vm, dev, IGE_PHY_REG_PHYID1, &phyid.phy_id1)) !=
      VNET_DEV_OK)
    goto done;

  if ((rv = ige_phy_read (vm, dev, IGE_PHY_REG_PHYID2, &phyid.phy_id2)) !=
      VNET_DEV_OK)
    goto done;

  if (id->config.phy_type == IGE_PHY_TYPE_UNKNOWN)
    {
      FOREACH_ARRAY_ELT (e, phy_types)
	if (e->phy_id == phyid.phy_id)
	  {
	    log_debug (dev, "PHY is '%s' (oui 0x%x model 0x%x revision 0x%x)",
		       e->name, phyid.oui, phyid.model, phyid.revision);
	    id->config.phy_type = e->type;
	    break;
	  }
    }

  if (id->config.phy_type == IGE_PHY_TYPE_UNKNOWN)
    {
      log_err (dev, "Unsupported phy 0x%08x", phyid.phy_id);
      rv = VNET_DEV_ERR_UNSUPPORTED_DEVICE;
      goto done;
    }

  /* enable "1000BASE-T Full-Duplex" in GCTRL */
  if ((rv = ige_phy_read (vm, dev, IGE_PHY_REG_GCTRL, &reg)) != VNET_DEV_OK)
    goto done;
  log_debug (dev, "GCTRL was set to 0x%04x", reg);
  reg |= 0x200;
  if ((rv = ige_phy_write (vm, dev, IGE_PHY_REG_GCTRL, reg)) != VNET_DEV_OK)
    goto done;

  if (id->config.phy_type == IGE_PHY_TYPE_GPY211)
    {
      /* modify ANEG[7] device register ANEG_MGBT_AN_CTRL[0x20]:
       *   AB_2G5BT[7]  - 2.5 G BASE-T ability
       *   FR_2G5BT[5]  - 2.5 G BASE-T Fast Retrain Ability
       *   FR[1]        - Fast Retrain Ability
       */
      rv = ige_phy_mmd_write (vm, dev, 7, 0x20, 0xa2);
      if (rv != VNET_DEV_OK)
	goto done;
    }

done:
  ige_phy_release (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  /* PHY is powered up when the port is started */
  return ige_phy_set_power (vm, dev, 0);
}

vnet_dev_rv_t
ige_phy_set_speed (vlib_main_t *vm, vnet_dev_t *dev, u32 speed_kbps)
{
  ige_device_t *id = vnet_dev_get_data (dev);
  u16 anar, gctrl, ctrl;
  u16 adv_10_100 = 0, adv_1g = 0, adv_2g5 = 0;
  vnet_dev_rv_t rv;

  switch (speed_kbps)
    {
    case 0:
      adv_10_100 = 0x1e0;
      adv_1g = 0x200;
      adv_2g5 = 1;
      break;
    case 10000:
      adv_10_100 = 0x40;
      break;
    case 100000:
      adv_10_100 = 0x100;
      break;
    case 1000000:
      adv_1g = 0x200;
      break;
    case 2500000:
      if (!id->config.supports_2_5g)
	return VNET_DEV_ERR_NOT_SUPPORTED;
      adv_2g5 = 1;
      break;
    default:
      return VNET_DEV_ERR_NOT_SUPPORTED;
    }

  if (adv_2g5 && !id->config.supports_2_5g)
    adv_2g5 = 0;

  if ((rv = ige_phy_acquire (vm, dev)) != VNET_DEV_OK)
    return rv;

  if ((rv = ige_phy_read (vm, dev, IGE_PHY_REG_AN_ADV, &anar)) != VNET_DEV_OK)
    goto done;
  anar = (anar & ~0x1e0) | adv_10_100;
  if ((rv = ige_phy_write (vm, dev, IGE_PHY_REG_AN_ADV, anar)) != VNET_DEV_OK)
    goto done;

  if ((rv = ige_phy_read (vm, dev, IGE_PHY_REG_GCTRL, &gctrl)) != VNET_DEV_OK)
    goto done;
  gctrl = (gctrl & ~0x300) | adv_1g;
  if ((rv = ige_phy_write (vm, dev, IGE_PHY_REG_GCTRL, gctrl)) != VNET_DEV_OK)
    goto done;

  if (id->config.phy_type == IGE_PHY_TYPE_GPY211)
    {
      rv = ige_phy_mmd_write (vm, dev, 7, 0x20, 0x22 | (adv_2g5 ? 0x80 : 0));
      if (rv != VNET_DEV_OK)
	goto done;
    }

  if ((rv = ige_phy_read (vm, dev, IGE_PHY_REG_CTRL, &ctrl)) != VNET_DEV_OK)
    goto done;
  ctrl |= 0x1000 | 0x0200;
  rv = ige_phy_write (vm, dev, IGE_PHY_REG_CTRL, ctrl);

done:
  ige_phy_release (vm, dev);
  return rv;
}

/* IEEE 802.3 clause 22 registers, and clause 45 7.32/7.33 of the GPY211 */
typedef union
{
  struct
  {
    u16 _reserved0 : 11;
    u16 power_down : 1;
    u16 an_enable : 1;
    u16 _reserved13 : 3;
  };
  u16 as_u16;
} ige_phy_ctrl_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 4;
    u16 remote_fault : 1;
    u16 an_complete : 1;
    u16 _reserved6 : 10;
  };
  u16 as_u16;
} ige_phy_stat_t;

/* advertisement (register 4) and link partner ability (register 5) */
typedef union
{
  struct
  {
    u16 selector : 5;
    u16 adv_10_half : 1;
    u16 adv_10_full : 1;
    u16 adv_100_half : 1;
    u16 adv_100_full : 1;
    u16 adv_100_t4 : 1;
    u16 pause : 1;
    u16 asym_pause : 1;
    u16 _reserved12 : 1;
    u16 remote_fault : 1;
    u16 ack : 1;
    u16 next_page : 1;
  };
  u16 as_u16;
} ige_phy_an_page_t;

typedef union
{
  struct
  {
    u16 lp_an_able : 1;
    u16 _reserved1 : 15;
  };
  u16 as_u16;
} ige_phy_an_exp_t;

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
} ige_phy_gctrl_t;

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
} ige_phy_gstat_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 7;
    u16 adv_2500 : 1;
    u16 _reserved8 : 8;
  };
  u16 as_u16;
} ige_phy_mgbt_ctrl_t;

typedef union
{
  struct
  {
    u16 _reserved0 : 5;
    u16 lp_2500 : 1;
    u16 _reserved6 : 10;
  };
  u16 as_u16;
} ige_phy_mgbt_stat_t;

enum
{
  IGE_PHY_MMD_AN = 7,
  IGE_PHY_MMD_AN_MGBT_CTRL = 0x20,
  IGE_PHY_MMD_AN_MGBT_STAT = 0x21,
};

static vnet_dev_rv_t
ige_phy_mmd_read (vlib_main_t *vm, vnet_dev_t *dev, u8 dad, u16 addr, u16 *data)
{
  vnet_dev_rv_t rv;

  if ((rv = ige_phy_write (vm, dev, IGE_PHY_REG_MMDCTRL, dad)) ||
      (rv = ige_phy_write (vm, dev, IGE_PHY_REG_MMDDATA, addr)) ||
      (rv = ige_phy_write (vm, dev, IGE_PHY_REG_MMDCTRL, 0x4000 | dad)))
    return rv;

  rv = ige_phy_read (vm, dev, IGE_PHY_REG_MMDDATA, data);
  ige_phy_write (vm, dev, IGE_PHY_REG_MMDCTRL, 0);
  return rv;
}

typedef struct
{
  ige_phy_ctrl_t ctrl;
  ige_phy_stat_t stat;
  ige_phy_an_page_t adv;
  ige_phy_an_page_t lp;
  ige_phy_an_exp_t exp;
  ige_phy_gctrl_t gctrl;
  ige_phy_gstat_t gstat;
  ige_phy_mgbt_ctrl_t mgbt_ctrl;
  ige_phy_mgbt_stat_t mgbt_stat;
} ige_phy_link_regs_t;

static vnet_dev_rv_t
ige_phy_read_link_regs (vlib_main_t *vm, vnet_dev_t *dev, ige_phy_link_regs_t *r)
{
  ige_device_t *id = vnet_dev_get_data (dev);
  vnet_dev_rv_t rv;

  if ((rv = ige_phy_acquire (vm, dev)) != VNET_DEV_OK)
    return rv;

  if ((rv = ige_phy_read (vm, dev, IGE_PHY_REG_CTRL, &r->ctrl.as_u16)) ||
      (rv = ige_phy_read (vm, dev, IGE_PHY_REG_STAT, &r->stat.as_u16)) ||
      (rv = ige_phy_read (vm, dev, IGE_PHY_REG_AN_ADV, &r->adv.as_u16)) ||
      (rv = ige_phy_read (vm, dev, IGE_PHY_REG_AN_LP, &r->lp.as_u16)) ||
      (rv = ige_phy_read (vm, dev, IGE_PHY_REG_AN_EXP, &r->exp.as_u16)) ||
      (rv = ige_phy_read (vm, dev, IGE_PHY_REG_GCTRL, &r->gctrl.as_u16)) ||
      (rv = ige_phy_read (vm, dev, IGE_PHY_REG_GSTAT, &r->gstat.as_u16)))
    goto done;

  if (id->config.phy_type == IGE_PHY_TYPE_GPY211 &&
      (rv = ige_phy_mmd_read (vm, dev, IGE_PHY_MMD_AN, IGE_PHY_MMD_AN_MGBT_CTRL,
			      &r->mgbt_ctrl.as_u16)) == VNET_DEV_OK)
    rv = ige_phy_mmd_read (vm, dev, IGE_PHY_MMD_AN, IGE_PHY_MMD_AN_MGBT_STAT, &r->mgbt_stat.as_u16);

done:
  ige_phy_release (vm, dev);
  return rv;
}

static void
ige_phy_page_to_pmds (ige_phy_an_page_t p, u128 *full, u128 *half)
{
  if (p.adv_10_half)
    *half |= VNET_DEV_ETH_LINK_PMDS (10BASE_T);
  if (p.adv_10_full)
    *full |= VNET_DEV_ETH_LINK_PMDS (10BASE_T);
  if (p.adv_100_half)
    *half |= VNET_DEV_ETH_LINK_PMDS (100BASE_TX);
  if (p.adv_100_full)
    *full |= VNET_DEV_ETH_LINK_PMDS (100BASE_TX);
}

vnet_dev_rv_t
ige_port_get_eth_link_info (vlib_main_t *vm, vnet_dev_port_t *port, void *p)
{
  vnet_dev_eth_link_info_t *li = p;
  vnet_dev_t *dev = port->dev;
  ige_reg_status_t status;
  ige_reg_ctrl_t ctrl;
  ige_phy_link_regs_t r = {};
  vnet_dev_rv_t rv;

  rv = ige_phy_read_link_regs (vm, dev, &r);
  if (rv != VNET_DEV_OK)
    return rv;

  ige_phy_page_to_pmds (r.adv, &li->pmd_advertised, &li->pmd_advertised_half_duplex);
  if (r.gctrl.adv_1000_half)
    li->pmd_advertised_half_duplex |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
  if (r.gctrl.adv_1000_full)
    li->pmd_advertised |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
  if (r.mgbt_ctrl.adv_2500)
    li->pmd_advertised |= VNET_DEV_ETH_LINK_PMDS (2500BASE_T);
  li->pmd_advertised_known = 1;
  li->pause_advertised.symmetric = r.adv.pause;
  li->pause_advertised.asymmetric = r.adv.asym_pause;
  li->pause_advertised_known = 1;

  /* a powered down PHY keeps the last autonegotiation results */
  if (r.ctrl.power_down)
    goto mac;

  li->autoneg_enabled = r.ctrl.an_enable;
  li->autoneg_complete = r.stat.an_complete;
  li->autoneg_partner_capable = r.exp.lp_an_able;
  li->autoneg_known = 1;

  if (r.stat.an_complete)
    {
      ige_phy_page_to_pmds (r.lp, &li->pmd_partner, &li->pmd_partner_half_duplex);
      if (r.gstat.lp_1000_half)
	li->pmd_partner_half_duplex |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
      if (r.gstat.lp_1000_full)
	li->pmd_partner |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
      if (r.mgbt_stat.lp_2500)
	li->pmd_partner |= VNET_DEV_ETH_LINK_PMDS (2500BASE_T);
      li->pmd_partner_known = 1;
      li->pause_partner.symmetric = r.lp.pause;
      li->pause_partner.asymmetric = r.lp.asym_pause;
      li->pause_partner_known = 1;
      li->fault_remote = r.stat.remote_fault;
      li->faults_known = 1;
    }

mac:
  ige_reg_rd (dev, IGE_REG_STATUS, &status.as_u32);
  ige_reg_rd (dev, IGE_REG_CTRL, &ctrl.as_u32);

  if (status.link_up)
    {
      static const vnet_dev_eth_link_pmd_t pmds[] = {
	VNET_DEV_ETH_LINK_PMD_10BASE_T,
	VNET_DEV_ETH_LINK_PMD_100BASE_TX,
	VNET_DEV_ETH_LINK_PMD_1000BASE_T,
      };

      if (status.speed_2p5)
	li->pmd_active = VNET_DEV_ETH_LINK_PMD_2500BASE_T;
      else if (status.speed < ARRAY_LEN (pmds))
	li->pmd_active = pmds[status.speed];
      li->half_duplex = status.full_duplex == 0;
    }

  li->pause_rx = ctrl.rx_flow_ctl_en;
  li->pause_tx = ctrl.tx_flow_ctl_en;
  li->pause_resolved_known = 1;
  return VNET_DEV_OK;
}

void
styled_format_ige_port_status (styled_text_t *st, va_list *args)
{
  vnet_dev_format_args_t __clib_unused *a = va_arg (*args, vnet_dev_format_args_t *);
  vnet_dev_port_t *port = va_arg (*args, vnet_dev_port_t *);
  vlib_main_t *vm = vlib_get_main ();
  ige_phy_ctrl_t ctrl;
  vnet_dev_rv_t rv;

  if (ige_phy_acquire (vm, port->dev) != VNET_DEV_OK)
    return;

  rv = ige_phy_read (vm, port->dev, IGE_PHY_REG_CTRL, &ctrl.as_u16);
  ige_phy_release (vm, port->dev);

  if (rv == VNET_DEV_OK && ctrl.power_down)
    styled_text_add_marked (st, ST_R_VALUE, "PHY %{powered down%}");
}
