/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <rge.h>

VLIB_REGISTER_LOG_CLASS (rge_log, static) = {
  .class_name = "rge",
  .subclass_name = "phy",
};

static vnet_dev_rv_t
rge_phy_wait_state (vlib_main_t *vm, vnet_dev_t *dev, u8 state)
{
  rge_phy_state_t ps;
  vnet_dev_rv_t rv;

  for (f64 delay = 1e-4, total = 0; total < 0.1; total += delay, delay *= 2)
    {
      rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_PHY_STATE, &ps.as_u16);
      if (rv != VNET_DEV_OK)
	return rv;
      if (ps.state == state)
	return VNET_DEV_OK;
      vlib_process_suspend (vm, delay);
    }

  log_err (dev, "phy state %u timeout", state);
  return VNET_DEV_ERR_TIMEOUT;
}

vnet_dev_rv_t
rge_phy_power_up (vlib_main_t *vm, vnet_dev_t *dev)
{
  rge_reg_pmch_t pmch = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_PMCH) };
  rge_phy_bmcr_t bmcr = { .an_enable = 1 };
  rge_reg_phy_status_t ready = { .phy_ready = 1 };
  vnet_dev_rv_t rv;

  pmch.d3hot_no_pll_down = pmch.d3cold_no_pll_down = 1;
  rge_reg_wr8 (dev, RGE_REG_PMCH, pmch.as_u32);

  rv = rge_phy_ocp_wr (dev, RGE_PHY_OCP_BMCR, bmcr.as_u16);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = rge_phy_wait_state (vm, dev, RGE_PHY_STATE_LAN_ON);
  if (rv != VNET_DEV_OK)
    return rv;

  /* the MAC disables TX and RX when it sees the PHY come up, wait for it;
   * takes ~1.1 s when the chip comes out of D3 */
  rv = rge_reg_poll (vm, dev, RGE_REG_PHY_STATUS, 16, ready.as_u32, ready.as_u32, 1e-3, 5);
  if (rv != VNET_DEV_OK)
    log_err (dev, "phy ready timeout");

  return rv;
}

vnet_dev_rv_t
rge_phy_power_down (vlib_main_t *vm, vnet_dev_t *dev)
{
  rge_phy_bmcr_t bmcr = { .an_enable = 1, .power_down = 1 };
  vnet_dev_rv_t rv;

  rv = rge_phy_ocp_wr (dev, RGE_PHY_OCP_BMCR, bmcr.as_u16);

  if (rge_get_chip_info (dev)->keep_pll_on_power_down == 0)
    {
      rge_reg_pmch_t pmch = { .as_u32 = rge_reg_rd8 (dev, RGE_REG_PMCH) };
      pmch.d3cold_no_pll_down = 0;
      rge_reg_wr8 (dev, RGE_REG_PMCH, pmch.as_u32);
    }

  return rv;
}

static vnet_dev_rv_t
rge_phy_patch_request (vlib_main_t *vm, vnet_dev_t *dev, int enable)
{
  rge_phy_patch_ctrl_t req = { .patch_req = 1 };
  rge_phy_patch_status_t st;
  vnet_dev_rv_t rv;

  rv = rge_phy_ocp_modify (dev, RGE_PHY_OCP_PATCH_CTRL, req.as_u16, enable ? req.as_u16 : 0);
  if (rv != VNET_DEV_OK)
    return rv;

  for (f64 delay = 1e-4, total = 0; total < 0.1; total += delay, delay *= 2)
    {
      rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_PATCH_STATUS, &st.as_u16);
      if (rv != VNET_DEV_OK)
	return rv;
      if (st.patch_ready == enable)
	return VNET_DEV_OK;
      vlib_process_suspend (vm, delay);
    }

  log_err (dev, "phy patch %s timeout", enable ? "request" : "release");
  return VNET_DEV_ERR_TIMEOUT;
}

static vnet_dev_rv_t
rge_hw_ops_run (vlib_main_t *vm, vnet_dev_t *dev, rge_hw_ops_t t)
{
  rge_device_t *rd = rge_get_device (dev);
  vnet_dev_rv_t rv = VNET_DEV_OK;
  u16 val;

  for (u32 i = 0; i < t.n_ops && rv == VNET_DEV_OK; i++)
    {
      const rge_hw_op_t *op = t.ops + i;

      if (op->if_fw && rd->fw_ops == 0)
	continue;

      switch (op->type)
	{
	case RGE_HW_OP_PHY:
	  if (op->clear == RGE_HW_OP_WRITE)
	    rv = rge_phy_ocp_wr (dev, op->addr, op->set);
	  else
	    rv = rge_phy_ocp_modify (dev, op->addr, op->clear, op->set);
	  break;
	case RGE_HW_OP_PHY_READ:
	  rv = rge_phy_ocp_rd (dev, op->addr, &val);
	  break;
	case RGE_HW_OP_EPHY:
	  if (op->clear != RGE_HW_OP_WRITE)
	    {
	      rv = rge_ephy_rd (dev, op->addr, &val);
	      if (rv == VNET_DEV_OK)
		rv = rge_ephy_wr (dev, op->addr, (val & ~op->clear) | op->set);
	    }
	  else
	    rv = rge_ephy_wr (dev, op->addr, op->set);
	  break;
	case RGE_HW_OP_PHY_PATCH_REQ:
	  rv = rge_phy_patch_request (vm, dev, 1);
	  break;
	case RGE_HW_OP_PHY_PATCH_REL:
	  rv = rge_phy_patch_request (vm, dev, 0);
	  break;
	case RGE_HW_OP_8125A_MDI_SWAP:
	  if (rd->mdi_swap)
	    rv = rge_8125a_mdi_swap (dev);
	  break;
	}
    }

  return rv;
}

vnet_dev_rv_t
rge_ephy_config (vlib_main_t *vm, vnet_dev_t *dev)
{
  return rge_hw_ops_run (vm, dev, rge_get_device (dev)->hw_cfg->ephy);
}

vnet_dev_rv_t
rge_phy_config (vlib_main_t *vm, vnet_dev_t *dev)
{
  const rge_hw_cfg_t *hc = rge_get_device (dev)->hw_cfg;
  rge_phy_bmcr_t bmcr;
  vnet_dev_rv_t rv;

  rv = rge_hw_ops_run (vm, dev, hc->phy_pre_fw);
  if (rv != VNET_DEV_OK)
    return rv;

  rv = rge_fw_apply (vm, dev);
  if (rv != VNET_DEV_OK)
    return rv;

  /* firmware may leave a PHY soft reset in progress */
  for (f64 delay = 1e-3, total = 0; total < 0.6; total += delay, delay *= 2)
    {
      rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_BMCR, &bmcr.as_u16);
      if (rv != VNET_DEV_OK || bmcr.reset == 0)
	break;
      vlib_process_suspend (vm, delay);
    }

  if (rv == VNET_DEV_OK && bmcr.reset)
    {
      log_err (dev, "phy reset timeout");
      return VNET_DEV_ERR_TIMEOUT;
    }

  if (rv == VNET_DEV_OK)
    rv = rge_hw_ops_run (vm, dev, hc->phy);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_modify (dev, RGE_PHY_OCP_PHY_CTRL1, (rge_phy_ctrl1_t) { .aldps_en = 1 }.as_u16,
			     0);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_modify (dev, RGE_PHY_OCP_LEGACY_CTRL,
			     (rge_phy_legacy_ctrl_t) { .legacy_force_en = 1 }.as_u16, 0);

  return rv;
}

vnet_dev_rv_t
rge_phy_set_link (vlib_main_t *vm, vnet_dev_t *dev, u32 link_speed)
{
  const rge_chip_info_t *ci = rge_get_chip_info (dev);
  u32 caps = ci->speed_caps;
  rge_phy_advertise_t adv;
  rge_phy_ctrl1000_t c1000;
  rge_phy_adv_mgbase_t mg;
  rge_phy_mgbase_lite_t lite = {
    .lite_2500 = 1,
    .lite_5000 = (caps & VNET_HW_IF_SPEED_5G) != 0,
    .lite_10000 = (caps & VNET_HW_IF_SPEED_10G) != 0,
  };
  rge_phy_bmcr_t bmcr = { .an_enable = 1, .an_restart = 1 };
  vnet_dev_rv_t rv;

  if (link_speed)
    caps &= vnet_hw_if_speed_from_kbps (link_speed);

  rv = rge_phy_ocp_modify (dev, RGE_PHY_OCP_GIGA_LITE, (rge_phy_giga_lite_t) { .enable = 1 }.as_u16,
			   0);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_modify (dev, RGE_PHY_OCP_MGBASE_LITE, lite.as_u16, 0);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_ADVERTISE, &adv.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_CTRL1000, &c1000.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_ADV_MGBASE, &mg.as_u16);
  if (rv != VNET_DEV_OK)
    return rv;

  adv.adv_10_half = adv.adv_10_full = (caps & VNET_HW_IF_SPEED_10M) != 0;
  adv.adv_100_half = adv.adv_100_full = (caps & VNET_HW_IF_SPEED_100M) != 0;
  adv.pause_cap = adv.pause_asym = 1;
  c1000.adv_1000_half = 0;
  c1000.adv_1000_full = (caps & VNET_HW_IF_SPEED_1G) != 0;
  mg.adv_2500_full = (caps & VNET_HW_IF_SPEED_2_5G) != 0;
  mg.adv_5000_full = (caps & VNET_HW_IF_SPEED_5G) != 0;
  mg.adv_10000_full = (caps & VNET_HW_IF_SPEED_10G) != 0;

  log_debug (dev, "advertise 0x%04x ctrl1000 0x%04x mgbase 0x%04x", adv.as_u16, c1000.as_u16,
	     mg.as_u16);

  rv = rge_phy_ocp_wr (dev, RGE_PHY_OCP_ADVERTISE, adv.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_wr (dev, RGE_PHY_OCP_CTRL1000, c1000.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_wr (dev, RGE_PHY_OCP_ADV_MGBASE, mg.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_wr (dev, RGE_PHY_OCP_BMCR, bmcr.as_u16);

  return rv;
}

static u128
rge_speed_caps_to_pmds (u32 caps)
{
  u128 pmds = 0;

  if (caps & VNET_HW_IF_SPEED_10M)
    pmds |= VNET_DEV_ETH_LINK_PMDS (10BASE_T);
  if (caps & VNET_HW_IF_SPEED_100M)
    pmds |= VNET_DEV_ETH_LINK_PMDS (100BASE_TX);
  if (caps & VNET_HW_IF_SPEED_1G)
    pmds |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
  if (caps & VNET_HW_IF_SPEED_2_5G)
    pmds |= VNET_DEV_ETH_LINK_PMDS (2500BASE_T);
  if (caps & VNET_HW_IF_SPEED_5G)
    pmds |= VNET_DEV_ETH_LINK_PMDS (5GBASE_T);
  if (caps & VNET_HW_IF_SPEED_10G)
    pmds |= VNET_DEV_ETH_LINK_PMDS (10GBASE_T);

  return pmds;
}

vnet_dev_rv_t
rge_port_get_eth_link_info (vlib_main_t *vm __clib_unused, vnet_dev_port_t *port, void *p)
{
  vnet_dev_eth_link_info_t *li = p;
  vnet_dev_t *dev = port->dev;
  rge_reg_phy_status_t ps = { .as_u32 = rge_reg_rd16 (dev, RGE_REG_PHY_STATUS) };
  rge_phy_bmcr_t bmcr;
  rge_phy_bmsr_t bmsr;
  rge_phy_advertise_t adv;
  rge_phy_ctrl1000_t c1000;
  rge_phy_adv_mgbase_t mg;
  rge_phy_lpa_t lpa;
  rge_phy_expansion_t exp;
  rge_phy_stat1000_t s1000;
  rge_phy_lpa_mgbase_t lpa_mg;
  vnet_dev_rv_t rv;

  /* 1000BASE-T half duplex is never advertised */
  li->pmd_supported = rge_speed_caps_to_pmds (rge_get_chip_info (dev)->speed_caps);
  li->pmd_supported_half_duplex = VNET_DEV_ETH_LINK_PMDS (10BASE_T, 100BASE_TX);
  li->pmd_supported_known = 1;

  if (ps.link_up)
    {
      if (ps.speed_10000)
	li->pmd_active = VNET_DEV_ETH_LINK_PMD_10GBASE_T;
      else if (ps.speed_5000)
	li->pmd_active = VNET_DEV_ETH_LINK_PMD_5GBASE_T;
      else if (ps.speed_2500)
	li->pmd_active = VNET_DEV_ETH_LINK_PMD_2500BASE_T;
      else if (ps.speed_1000)
	li->pmd_active = VNET_DEV_ETH_LINK_PMD_1000BASE_T;
      else if (ps.speed_100)
	li->pmd_active = VNET_DEV_ETH_LINK_PMD_100BASE_TX;
      else
	li->pmd_active = VNET_DEV_ETH_LINK_PMD_10BASE_T;
      li->half_duplex = ps.full_duplex == 0;
    }

  li->pause_rx = ps.rx_flow_ctrl;
  li->pause_tx = ps.tx_flow_ctrl;
  li->pause_resolved_known = 1;

  rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_BMCR, &bmcr.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_BMSR, &bmsr.as_u16);
  if (rv != VNET_DEV_OK)
    return rv;

  li->pmd_advertised_known = 1;
  li->pause_advertised_known = 1;
  li->autoneg_known = 1;

  /* the PHY is powered down while the port is stopped */
  if (bmcr.power_down)
    return VNET_DEV_OK;

  rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_ADVERTISE, &adv.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_CTRL1000, &c1000.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_ADV_MGBASE, &mg.as_u16);
  if (rv != VNET_DEV_OK)
    return rv;

  if (adv.adv_10_full)
    li->pmd_advertised |= VNET_DEV_ETH_LINK_PMDS (10BASE_T);
  if (adv.adv_10_half)
    li->pmd_advertised_half_duplex |= VNET_DEV_ETH_LINK_PMDS (10BASE_T);
  if (adv.adv_100_full)
    li->pmd_advertised |= VNET_DEV_ETH_LINK_PMDS (100BASE_TX);
  if (adv.adv_100_half)
    li->pmd_advertised_half_duplex |= VNET_DEV_ETH_LINK_PMDS (100BASE_TX);
  if (c1000.adv_1000_full)
    li->pmd_advertised |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
  if (c1000.adv_1000_half)
    li->pmd_advertised_half_duplex |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
  if (mg.adv_2500_full)
    li->pmd_advertised |= VNET_DEV_ETH_LINK_PMDS (2500BASE_T);
  if (mg.adv_5000_full)
    li->pmd_advertised |= VNET_DEV_ETH_LINK_PMDS (5GBASE_T);
  if (mg.adv_10000_full)
    li->pmd_advertised |= VNET_DEV_ETH_LINK_PMDS (10GBASE_T);
  li->pause_advertised.symmetric = adv.pause_cap;
  li->pause_advertised.asymmetric = adv.pause_asym;

  li->autoneg_enabled = bmcr.an_enable;
  li->autoneg_complete = bmsr.an_complete;
  li->fault_remote = bmsr.remote_fault;
  li->faults_known = 1;

  rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_EXPANSION, &exp.as_u16);
  if (rv != VNET_DEV_OK)
    return rv;

  li->autoneg_partner_capable = exp.lp_an_able;

  if (bmsr.an_complete == 0)
    return VNET_DEV_OK;

  rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_LPA, &lpa.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_STAT1000, &s1000.as_u16);
  if (rv == VNET_DEV_OK)
    rv = rge_phy_ocp_rd (dev, RGE_PHY_OCP_LPA_MGBASE, &lpa_mg.as_u16);
  if (rv != VNET_DEV_OK)
    return rv;

  if (lpa.lp_10_full)
    li->pmd_partner |= VNET_DEV_ETH_LINK_PMDS (10BASE_T);
  if (lpa.lp_10_half)
    li->pmd_partner_half_duplex |= VNET_DEV_ETH_LINK_PMDS (10BASE_T);
  if (lpa.lp_100_full)
    li->pmd_partner |= VNET_DEV_ETH_LINK_PMDS (100BASE_TX);
  if (lpa.lp_100_half)
    li->pmd_partner_half_duplex |= VNET_DEV_ETH_LINK_PMDS (100BASE_TX);
  if (s1000.lp_1000_full)
    li->pmd_partner |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
  if (s1000.lp_1000_half)
    li->pmd_partner_half_duplex |= VNET_DEV_ETH_LINK_PMDS (1000BASE_T);
  if (lpa_mg.lp_2500_full)
    li->pmd_partner |= VNET_DEV_ETH_LINK_PMDS (2500BASE_T);
  if (lpa_mg.lp_5000_full)
    li->pmd_partner |= VNET_DEV_ETH_LINK_PMDS (5GBASE_T);
  if (lpa_mg.lp_10000_full)
    li->pmd_partner |= VNET_DEV_ETH_LINK_PMDS (10GBASE_T);
  li->pmd_partner_known = 1;
  li->pause_partner.symmetric = lpa.pause_cap;
  li->pause_partner.asymmetric = lpa.pause_asym;
  li->pause_partner_known = 1;

  return VNET_DEV_OK;
}
