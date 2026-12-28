/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <ice.h>

vnet_dev_rv_t
ice_phy_type_for_speed (u32 link_speed_kbps, ice_phy_type_low_t *low, ice_phy_type_high_t *high)
{
  *low = (ice_phy_type_low_t) {};
  *high = (ice_phy_type_high_t) {};

  switch (link_speed_kbps)
    {
    case 0: /* Auto */
      break;
    case 100000: /* 100M */
      *low = (ice_phy_type_low_t) { .base_100_tx = 1, .sgmii_100m = 1 };
      break;
    case 1000000: /* 1G */
      *low = (ice_phy_type_low_t) {
	.base_1000_t = 1,
	.base_1000_sx = 1,
	.base_1000_lx = 1,
	.base_1000_kx = 1,
	.sgmii_1g = 1,
      };
      break;
    case 2500000: /* 2.5G */
      *low = (ice_phy_type_low_t) { .base_2500_t = 1, .base_2500_x = 1, .base_2500_kx = 1 };
      break;
    case 5000000: /* 5G */
      *low = (ice_phy_type_low_t) { .base_5g_t = 1, .base_5g_kr = 1 };
      break;
    case 10000000: /* 10G */
      *low = (ice_phy_type_low_t) {
	.base_10g_t = 1,
	.sfi_10g_da = 1,
	.base_10g_sr = 1,
	.base_10g_lr = 1,
	.base_10g_kr_cr1 = 1,
	.sfi_10g_aoc_acc = 1,
	.sfi_10g_c2c = 1,
      };
      break;
    case 25000000: /* 25G */
      *low = (ice_phy_type_low_t) {
	.base_25g_t = 1,
	.base_25g_cr = 1,
	.base_25g_cr_s = 1,
	.base_25g_cr1 = 1,
	.base_25g_sr = 1,
	.base_25g_lr = 1,
	.base_25g_kr = 1,
	.base_25g_kr_s = 1,
	.base_25g_kr1 = 1,
	.aui_25g_aoc_acc = 1,
	.aui_25g_c2c = 1,
      };
      break;
    case 40000000: /* 40G */
      *low = (ice_phy_type_low_t) {
	.base_40g_cr4 = 1,
	.base_40g_sr4 = 1,
	.base_40g_lr4 = 1,
	.base_40g_kr4 = 1,
	.xlaui_40g_aoc_acc = 1,
	.xlaui_40g = 1,
      };
      break;
    case 50000000: /* 50G */
      *low = (ice_phy_type_low_t) {
	.base_50g_cr2 = 1,
	.base_50g_sr2 = 1,
	.base_50g_lr2 = 1,
	.base_50g_kr2 = 1,
	.laui2_50g_aoc_acc = 1,
	.laui2_50g = 1,
	.aui2_50g_aoc_acc = 1,
	.aui2_50g = 1,
	.base_50g_cp = 1,
	.base_50g_sr = 1,
	.base_50g_fr = 1,
	.base_50g_lr = 1,
	.base_50g_kr_pam4 = 1,
	.aui1_50g_aoc_acc = 1,
	.aui1_50g = 1,
      };
      break;
    case 100000000: /* 100G */
      *low = (ice_phy_type_low_t) {
	.base_100g_cr4 = 1,
	.base_100g_sr4 = 1,
	.base_100g_lr4 = 1,
	.base_100g_kr4 = 1,
	.caui4_100g_aoc_acc = 1,
	.caui4_100g = 1,
	.aui4_100g_aoc_acc = 1,
	.aui4_100g = 1,
	.base_100g_cr_pam4 = 1,
	.base_100g_kr_pam4 = 1,
	.base_100g_cp2 = 1,
	.base_100g_sr2 = 1,
	.base_100g_dr = 1,
      };
      *high = (ice_phy_type_high_t) {
	.base_100g_kr2_pam4 = 1,
	.caui2_100g_aoc_acc = 1,
	.caui2_100g = 1,
	.aui2_100g_aoc_acc = 1,
	.aui2_100g = 1,
      };
      break;
    case 200000000:
      *high = (ice_phy_type_high_t) {
	.base_200g_cr4_pam4 = 1,
	.base_200g_sr4 = 1,
	.base_200g_fr4 = 1,
	.base_200g_lr4 = 1,
	.base_200g_dr4 = 1,
	.base_200g_kr4_pam4 = 1,
	.aui4_200g_aoc_acc = 1,
	.aui4_200g = 1,
	.aui8_200g_aoc_acc = 1,
	.aui8_200g = 1,
      };
      break;
    default:
      return VNET_DEV_ERR_NOT_SUPPORTED;
    }
  return VNET_DEV_OK;
}

/* PHY type bit (high word bits from 64) to PMD and electrical interface,
 * 100GBASE-CR-PAM4 and 100GBASE-KR-PAM4 (59, 60) match no IEEE PMD */
#define foreach_ice_phy_type_eth_link                                                              \
  _ (0, 100BASE_TX, UNKNOWN)                                                                       \
  _ (1, UNKNOWN, SGMII)                                                                            \
  _ (2, 1000BASE_T, UNKNOWN)                                                                       \
  _ (3, 1000BASE_SX, UNKNOWN)                                                                      \
  _ (4, 1000BASE_LX, UNKNOWN)                                                                      \
  _ (5, 1000BASE_KX, UNKNOWN)                                                                      \
  _ (6, UNKNOWN, SGMII)                                                                            \
  _ (7, 2500BASE_T, UNKNOWN)                                                                       \
  _ (8, UNKNOWN, 2500BASE_X)                                                                       \
  _ (9, 2500BASE_KX, UNKNOWN)                                                                      \
  _ (10, 5GBASE_T, UNKNOWN)                                                                        \
  _ (11, 5GBASE_KR, UNKNOWN)                                                                       \
  _ (12, 10GBASE_T, UNKNOWN)                                                                       \
  _ (13, 10GBASE_CR, SFI)                                                                          \
  _ (14, 10GBASE_SR, UNKNOWN)                                                                      \
  _ (15, 10GBASE_LR, UNKNOWN)                                                                      \
  _ (16, 10GBASE_KR, UNKNOWN)                                                                      \
  _ (17, UNKNOWN, SFI)                                                                             \
  _ (18, UNKNOWN, 10G_C2C)                                                                         \
  _ (19, 25GBASE_T, UNKNOWN)                                                                       \
  _ (20, 25GBASE_CR, UNKNOWN)                                                                      \
  _ (21, 25GBASE_CR_S, UNKNOWN)                                                                    \
  _ (22, 25GBASE_CR, UNKNOWN)                                                                      \
  _ (23, 25GBASE_SR, UNKNOWN)                                                                      \
  _ (24, 25GBASE_LR, UNKNOWN)                                                                      \
  _ (25, 25GBASE_KR, UNKNOWN)                                                                      \
  _ (26, 25GBASE_KR_S, UNKNOWN)                                                                    \
  _ (27, 25GBASE_KR, UNKNOWN)                                                                      \
  _ (28, UNKNOWN, 25GAUI_C2M)                                                                      \
  _ (29, UNKNOWN, 25GAUI_C2C)                                                                      \
  _ (30, 40GBASE_CR4, UNKNOWN)                                                                     \
  _ (31, 40GBASE_SR4, UNKNOWN)                                                                     \
  _ (32, 40GBASE_LR4, UNKNOWN)                                                                     \
  _ (33, 40GBASE_KR4, UNKNOWN)                                                                     \
  _ (34, UNKNOWN, XLPPI)                                                                           \
  _ (35, UNKNOWN, XLAUI)                                                                           \
  _ (36, 50GBASE_CR2, UNKNOWN)                                                                     \
  _ (37, 50GBASE_SR2, UNKNOWN)                                                                     \
  _ (38, 50GBASE_LR2, UNKNOWN)                                                                     \
  _ (39, 50GBASE_KR2, UNKNOWN)                                                                     \
  _ (40, UNKNOWN, LAUI_2_C2M)                                                                      \
  _ (41, UNKNOWN, LAUI_2_C2C)                                                                      \
  _ (42, UNKNOWN, 50GAUI_2_C2M)                                                                    \
  _ (43, UNKNOWN, 50GAUI_2_C2C)                                                                    \
  _ (44, 50GBASE_CR, UNKNOWN)                                                                      \
  _ (45, 50GBASE_SR, UNKNOWN)                                                                      \
  _ (46, 50GBASE_FR, UNKNOWN)                                                                      \
  _ (47, 50GBASE_LR, UNKNOWN)                                                                      \
  _ (48, 50GBASE_KR, UNKNOWN)                                                                      \
  _ (49, UNKNOWN, 50GAUI_1_C2M)                                                                    \
  _ (50, UNKNOWN, 50GAUI_1_C2C)                                                                    \
  _ (51, 100GBASE_CR4, UNKNOWN)                                                                    \
  _ (52, 100GBASE_SR4, UNKNOWN)                                                                    \
  _ (53, 100GBASE_LR4, UNKNOWN)                                                                    \
  _ (54, 100GBASE_KR4, UNKNOWN)                                                                    \
  _ (55, UNKNOWN, CAUI_4_C2M)                                                                      \
  _ (56, UNKNOWN, CAUI_4_C2C)                                                                      \
  _ (57, UNKNOWN, 100GAUI_4_C2M)                                                                   \
  _ (58, UNKNOWN, 100GAUI_4_C2C)                                                                   \
  _ (61, 100GBASE_CR2, UNKNOWN)                                                                    \
  _ (62, 100GBASE_SR2, UNKNOWN)                                                                    \
  _ (63, 100GBASE_DR, UNKNOWN)                                                                     \
  _ (64, 100GBASE_KR2, UNKNOWN)                                                                    \
  _ (65, UNKNOWN, CAUI_2_C2M)                                                                      \
  _ (66, UNKNOWN, CAUI_2_C2C)                                                                      \
  _ (67, UNKNOWN, 100GAUI_2_C2M)                                                                   \
  _ (68, UNKNOWN, 100GAUI_2_C2C)                                                                   \
  _ (69, 200GBASE_CR4, UNKNOWN)                                                                    \
  _ (70, 200GBASE_SR4, UNKNOWN)                                                                    \
  _ (71, 200GBASE_FR4, UNKNOWN)                                                                    \
  _ (72, 200GBASE_LR4, UNKNOWN)                                                                    \
  _ (73, 200GBASE_DR4, UNKNOWN)                                                                    \
  _ (74, 200GBASE_KR4, UNKNOWN)                                                                    \
  _ (75, UNKNOWN, 200GAUI_4_C2M)                                                                   \
  _ (76, UNKNOWN, 200GAUI_4_C2C)                                                                   \
  _ (77, UNKNOWN, 200GAUI_8_C2M)                                                                   \
  _ (78, UNKNOWN, 200GAUI_8_C2C)

static const struct
{
  vnet_dev_eth_link_pmd_t pmd;
  vnet_dev_eth_link_el_if_t ei;
} ice_phy_type_eth_link[128] = {
#define _(b, p, e)                                                                                 \
  [b] = {                                                                                          \
    .pmd = VNET_DEV_ETH_LINK_PMD_##p,                                                              \
    .ei = VNET_DEV_ETH_LINK_EL_IF_##e,                                                             \
  },
  foreach_ice_phy_type_eth_link
#undef _
};

/* adds the PMDs and electrical interfaces of a set of PHY types, pmds or
 * eis may be 0; with active set the last one found is stored there */
void
ice_phy_types_to_eth_link (u64 low, u64 high, u128 *pmds, u64 *eis,
			   vnet_dev_eth_link_info_t *active)
{
  u64 types[2] = { low, high };

  for (u32 i = 0; i < ARRAY_LEN (ice_phy_type_eth_link); i++)
    {
      vnet_dev_eth_link_pmd_t pmd = ice_phy_type_eth_link[i].pmd;
      vnet_dev_eth_link_el_if_t ei = ice_phy_type_eth_link[i].ei;

      if ((types[i >> 6] & (1ULL << (i & 63))) == 0)
	continue;

      if (pmd && pmds)
	*pmds |= (u128) 1 << pmd;
      if (ei && eis)
	*eis |= 1ULL << ei;
      if (pmd && active)
	active->pmd_active = pmd;
      if (ei && active)
	active->el_if_active = ei;
    }
}
