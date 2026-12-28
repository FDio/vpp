/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/format.h>
#include <vppinfra/styled_text.h>

/*
 * Ethernet link description reported by drivers of Ethernet ports. A PMD (physical medium
 * dependent sublayer) is what runs on the medium, an electrical interface
 * connects the MAC to the next chip or to a pluggable module. A link has
 * one of each, but a NIC with a pluggable module often knows only the
 * electrical interface. Lanes are serdes or optical lanes, BASE-T counts as
 * a single lane.
 */

#define foreach_vnet_dev_eth_link_media                                                            \
  _ (TWISTED_PAIR, "twisted pair")                                                                 \
  _ (DIRECT_ATTACH, "direct attach copper")                                                        \
  _ (FIBER_MM, "multimode fiber")                                                                  \
  _ (FIBER_SM, "single-mode fiber")                                                                \
  _ (BACKPLANE, "backplane")

typedef enum
{
  VNET_DEV_ETH_LINK_MEDIA_UNKNOWN = 0,
#define _(n, s) VNET_DEV_ETH_LINK_MEDIA_##n,
  foreach_vnet_dev_eth_link_media
#undef _
} __clib_packed vnet_dev_eth_link_media_t;

#define foreach_vnet_dev_eth_link_modulation                                                       \
  _ (MANCHESTER, "Manchester")                                                                     \
  _ (MLT3, "MLT-3")                                                                                \
  _ (PAM5, "PAM5")                                                                                 \
  _ (PAM16, "PAM16")                                                                               \
  _ (NRZ, "NRZ")                                                                                   \
  _ (PAM4, "PAM4")

typedef enum
{
  VNET_DEV_ETH_LINK_MODULATION_UNKNOWN = 0,
#define _(n, s) VNET_DEV_ETH_LINK_MODULATION_##n,
  foreach_vnet_dev_eth_link_modulation
#undef _
} __clib_packed vnet_dev_eth_link_modulation_t;

/* name, string, speed in Mbps, lanes, modulation, media */
#define foreach_vnet_dev_eth_link_pmd                                                              \
  _ (10BASE_T, "10BASE-T", 10, 1, MANCHESTER, TWISTED_PAIR)                                        \
  _ (100BASE_TX, "100BASE-TX", 100, 1, MLT3, TWISTED_PAIR)                                         \
  _ (1000BASE_T, "1000BASE-T", 1000, 1, PAM5, TWISTED_PAIR)                                        \
  _ (1000BASE_SX, "1000BASE-SX", 1000, 1, NRZ, FIBER_MM)                                           \
  _ (1000BASE_LX, "1000BASE-LX", 1000, 1, NRZ, FIBER_SM)                                           \
  _ (1000BASE_KX, "1000BASE-KX", 1000, 1, NRZ, BACKPLANE)                                          \
  _ (2500BASE_T, "2.5GBASE-T", 2500, 1, PAM16, TWISTED_PAIR)                                       \
  _ (2500BASE_KX, "2.5GBASE-KX", 2500, 1, NRZ, BACKPLANE)                                          \
  _ (5GBASE_T, "5GBASE-T", 5000, 1, PAM16, TWISTED_PAIR)                                           \
  _ (5GBASE_KR, "5GBASE-KR", 5000, 1, NRZ, BACKPLANE)                                              \
  _ (10GBASE_T, "10GBASE-T", 10000, 1, PAM16, TWISTED_PAIR)                                        \
  _ (10GBASE_KX4, "10GBASE-KX4", 10000, 4, NRZ, BACKPLANE)                                         \
  _ (10GBASE_KR, "10GBASE-KR", 10000, 1, NRZ, BACKPLANE)                                           \
  _ (10GBASE_CR, "10GBASE-CR", 10000, 1, NRZ, DIRECT_ATTACH)                                       \
  _ (10GBASE_SR, "10GBASE-SR", 10000, 1, NRZ, FIBER_MM)                                            \
  _ (10GBASE_LR, "10GBASE-LR", 10000, 1, NRZ, FIBER_SM)                                            \
  _ (20GBASE_KR2, "20GBASE-KR2", 20000, 2, NRZ, BACKPLANE)                                         \
  _ (25GBASE_T, "25GBASE-T", 25000, 1, PAM16, TWISTED_PAIR)                                        \
  _ (25GBASE_CR, "25GBASE-CR", 25000, 1, NRZ, DIRECT_ATTACH)                                       \
  _ (25GBASE_CR_S, "25GBASE-CR-S", 25000, 1, NRZ, DIRECT_ATTACH)                                   \
  _ (25GBASE_KR, "25GBASE-KR", 25000, 1, NRZ, BACKPLANE)                                           \
  _ (25GBASE_KR_S, "25GBASE-KR-S", 25000, 1, NRZ, BACKPLANE)                                       \
  _ (25GBASE_SR, "25GBASE-SR", 25000, 1, NRZ, FIBER_MM)                                            \
  _ (25GBASE_LR, "25GBASE-LR", 25000, 1, NRZ, FIBER_SM)                                            \
  _ (40GBASE_CR4, "40GBASE-CR4", 40000, 4, NRZ, DIRECT_ATTACH)                                     \
  _ (40GBASE_KR4, "40GBASE-KR4", 40000, 4, NRZ, BACKPLANE)                                         \
  _ (40GBASE_SR4, "40GBASE-SR4", 40000, 4, NRZ, FIBER_MM)                                          \
  _ (40GBASE_LR4, "40GBASE-LR4", 40000, 4, NRZ, FIBER_SM)                                          \
  _ (50GBASE_CR2, "50GBASE-CR2", 50000, 2, NRZ, DIRECT_ATTACH)                                     \
  _ (50GBASE_KR2, "50GBASE-KR2", 50000, 2, NRZ, BACKPLANE)                                         \
  _ (50GBASE_SR2, "50GBASE-SR2", 50000, 2, NRZ, FIBER_MM)                                          \
  _ (50GBASE_LR2, "50GBASE-LR2", 50000, 2, NRZ, FIBER_SM)                                          \
  _ (50GBASE_CR, "50GBASE-CR", 50000, 1, PAM4, DIRECT_ATTACH)                                      \
  _ (50GBASE_KR, "50GBASE-KR", 50000, 1, PAM4, BACKPLANE)                                          \
  _ (50GBASE_SR, "50GBASE-SR", 50000, 1, PAM4, FIBER_MM)                                           \
  _ (50GBASE_FR, "50GBASE-FR", 50000, 1, PAM4, FIBER_SM)                                           \
  _ (50GBASE_LR, "50GBASE-LR", 50000, 1, PAM4, FIBER_SM)                                           \
  _ (100GBASE_CR4, "100GBASE-CR4", 100000, 4, NRZ, DIRECT_ATTACH)                                  \
  _ (100GBASE_KR4, "100GBASE-KR4", 100000, 4, NRZ, BACKPLANE)                                      \
  _ (100GBASE_SR4, "100GBASE-SR4", 100000, 4, NRZ, FIBER_MM)                                       \
  _ (100GBASE_LR4, "100GBASE-LR4", 100000, 4, NRZ, FIBER_SM)                                       \
  _ (100GBASE_CR2, "100GBASE-CR2", 100000, 2, PAM4, DIRECT_ATTACH)                                 \
  _ (100GBASE_KR2, "100GBASE-KR2", 100000, 2, PAM4, BACKPLANE)                                     \
  _ (100GBASE_SR2, "100GBASE-SR2", 100000, 2, PAM4, FIBER_MM)                                      \
  _ (100GBASE_DR, "100GBASE-DR", 100000, 1, PAM4, FIBER_SM)                                        \
  _ (200GBASE_CR4, "200GBASE-CR4", 200000, 4, PAM4, DIRECT_ATTACH)                                 \
  _ (200GBASE_KR4, "200GBASE-KR4", 200000, 4, PAM4, BACKPLANE)                                     \
  _ (200GBASE_SR4, "200GBASE-SR4", 200000, 4, PAM4, FIBER_MM)                                      \
  _ (200GBASE_DR4, "200GBASE-DR4", 200000, 4, PAM4, FIBER_SM)                                      \
  _ (200GBASE_FR4, "200GBASE-FR4", 200000, 4, PAM4, FIBER_SM)                                      \
  _ (200GBASE_LR4, "200GBASE-LR4", 200000, 4, PAM4, FIBER_SM)

typedef enum
{
  VNET_DEV_ETH_LINK_PMD_UNKNOWN = 0,
#define _(n, s, sp, l, m, md) VNET_DEV_ETH_LINK_PMD_##n,
  foreach_vnet_dev_eth_link_pmd
#undef _
    VNET_DEV_ETH_LINK_N_PMD,
} __clib_packed vnet_dev_eth_link_pmd_t;

/* name, string, speed in Mbps, lanes, modulation */
#define foreach_vnet_dev_eth_link_el_if                                                            \
  _ (SGMII, "SGMII", 1000, 1, NRZ)                                                                 \
  _ (1000BASE_X, "1000BASE-X", 1000, 1, NRZ)                                                       \
  _ (2500BASE_X, "2500BASE-X", 2500, 1, NRZ)                                                       \
  _ (XAUI, "XAUI", 10000, 4, NRZ)                                                                  \
  _ (XFI, "XFI", 10000, 1, NRZ)                                                                    \
  _ (SFI, "SFI", 10000, 1, NRZ)                                                                    \
  _ (10G_C2C, "10G C2C", 10000, 1, NRZ)                                                            \
  _ (25GAUI_C2C, "25GAUI C2C", 25000, 1, NRZ)                                                      \
  _ (25GAUI_C2M, "25GAUI C2M", 25000, 1, NRZ)                                                      \
  _ (XLAUI, "XLAUI", 40000, 4, NRZ)                                                                \
  _ (XLPPI, "XLPPI", 40000, 4, NRZ)                                                                \
  _ (LAUI_2_C2C, "LAUI-2 C2C", 50000, 2, NRZ)                                                      \
  _ (LAUI_2_C2M, "LAUI-2 C2M", 50000, 2, NRZ)                                                      \
  _ (50GAUI_2_C2C, "50GAUI-2 C2C", 50000, 2, PAM4)                                                 \
  _ (50GAUI_2_C2M, "50GAUI-2 C2M", 50000, 2, PAM4)                                                 \
  _ (50GAUI_1_C2C, "50GAUI-1 C2C", 50000, 1, PAM4)                                                 \
  _ (50GAUI_1_C2M, "50GAUI-1 C2M", 50000, 1, PAM4)                                                 \
  _ (CAUI_4_C2C, "CAUI-4 C2C", 100000, 4, NRZ)                                                     \
  _ (CAUI_4_C2M, "CAUI-4 C2M", 100000, 4, NRZ)                                                     \
  _ (100GAUI_4_C2C, "100GAUI-4 C2C", 100000, 4, PAM4)                                              \
  _ (100GAUI_4_C2M, "100GAUI-4 C2M", 100000, 4, PAM4)                                              \
  _ (CAUI_2_C2C, "CAUI-2 C2C", 100000, 2, PAM4)                                                    \
  _ (CAUI_2_C2M, "CAUI-2 C2M", 100000, 2, PAM4)                                                    \
  _ (100GAUI_2_C2C, "100GAUI-2 C2C", 100000, 2, PAM4)                                              \
  _ (100GAUI_2_C2M, "100GAUI-2 C2M", 100000, 2, PAM4)                                              \
  _ (200GAUI_4_C2C, "200GAUI-4 C2C", 200000, 4, PAM4)                                              \
  _ (200GAUI_4_C2M, "200GAUI-4 C2M", 200000, 4, PAM4)                                              \
  _ (200GAUI_8_C2C, "200GAUI-8 C2C", 200000, 8, NRZ)                                               \
  _ (200GAUI_8_C2M, "200GAUI-8 C2M", 200000, 8, NRZ)

typedef enum
{
  VNET_DEV_ETH_LINK_EL_IF_UNKNOWN = 0,
#define _(n, s, sp, l, m) VNET_DEV_ETH_LINK_EL_IF_##n,
  foreach_vnet_dev_eth_link_el_if
#undef _
    VNET_DEV_ETH_LINK_N_EL_IF,
} __clib_packed vnet_dev_eth_link_el_if_t;

/* sets of PMDs (u128) and electrical interfaces (u64) are bitmaps indexed by
 * the enum, VNET_DEV_ETH_LINK_PMDS (10GBASE_T, 10GBASE_SR) builds one */
#define VNET_DEV_ETH_LINK_PMD_BIT_(a, n) | ((u128) 1 << VNET_DEV_ETH_LINK_PMD_##n)
#define VNET_DEV_ETH_LINK_PMDS(...)                                                                \
  ((u128) 0 CLIB_FOR_EACH (VNET_DEV_ETH_LINK_PMD_BIT_, _, __VA_ARGS__))
#define VNET_DEV_ETH_LINK_EL_IF_BIT_(a, n) | (1ULL << VNET_DEV_ETH_LINK_EL_IF_##n)
#define VNET_DEV_ETH_LINK_EL_IFS(...)                                                              \
  (0ULL CLIB_FOR_EACH (VNET_DEV_ETH_LINK_EL_IF_BIT_, _, __VA_ARGS__))

STATIC_ASSERT (VNET_DEV_ETH_LINK_N_PMD <= 128, "PMDs do not fit in u128");
STATIC_ASSERT (VNET_DEV_ETH_LINK_N_EL_IF <= 64, "electrical interfaces do not fit in u64");

typedef union
{
  struct
  {
    u8 base_r : 1;
    u8 rs_528 : 1;
    u8 rs_544 : 1;
    u8 rs_272 : 1;
  };
  u8 as_u8;
} vnet_dev_eth_link_fec_t;

typedef union
{
  struct
  {
    u8 symmetric : 1;
    u8 asymmetric : 1;
  };
  u8 as_u8;
} vnet_dev_eth_link_pause_t;

/*
 * Filled by the driver's get_eth_link_info port op from the hardware. Bitmaps
 * and flags are reported only when their known bit is set; an active PMD
 * or electrical interface of UNKNOWN means the hardware does not tell.
 * PMD sets are full duplex, the _half_duplex sets hold the PMDs which are
 * also (or only) supported, advertised or offered in half duplex; their
 * known bit is the one of the full duplex set.
 */
typedef struct
{
  u128 pmd_supported;
  u128 pmd_supported_half_duplex;
  u128 pmd_advertised;
  u128 pmd_advertised_half_duplex;
  u128 pmd_partner;
  u128 pmd_partner_half_duplex;
  u64 el_if_supported;
  vnet_dev_eth_link_pmd_t pmd_active;
  vnet_dev_eth_link_el_if_t el_if_active;
  vnet_dev_eth_link_fec_t fec_supported;
  vnet_dev_eth_link_fec_t fec_advertised; /* requested in autonegotiation */
  vnet_dev_eth_link_fec_t fec_partner;	  /* requested by the link partner */
  vnet_dev_eth_link_fec_t fec_active;
  vnet_dev_eth_link_pause_t pause_advertised;
  vnet_dev_eth_link_pause_t pause_partner;

  u32 pmd_supported_known : 1;
  u32 pmd_advertised_known : 1;
  u32 pmd_partner_known : 1;
  u32 el_if_supported_known : 1;
  u32 fec_supported_known : 1;
  u32 fec_advertised_known : 1;
  u32 fec_partner_known : 1;
  u32 fec_active_known : 1;
  u32 pause_advertised_known : 1;
  u32 pause_partner_known : 1;
  u32 pause_resolved_known : 1;
  u32 autoneg_known : 1;
  u32 faults_known : 1;
  u32 module_known : 1;
  u32 module_qualified_known : 1;

  u32 half_duplex : 1; /* of the active PMD */
  u32 pause_rx : 1;
  u32 pause_tx : 1;
  u32 autoneg_enabled : 1;
  u32 autoneg_complete : 1;
  u32 autoneg_partner_capable : 1;
  u32 fault_tx : 1;
  u32 fault_rx : 1;
  u32 fault_remote : 1;
  u32 module_present : 1;
  u32 module_qualified : 1;
} vnet_dev_eth_link_info_t;

__clib_export vnet_dev_eth_link_modulation_t
vnet_dev_eth_link_pmd_modulation (vnet_dev_eth_link_pmd_t pmd);
__clib_export vnet_dev_eth_link_pmd_t vnet_dev_eth_link_pmd_find (u128 pmds, u32 speed_mbps,
								  u32 media_mask);
format_function_t format_vnet_dev_eth_link_pmd __clib_va_args ("u32");
format_function_t format_vnet_dev_eth_link_el_if __clib_va_args ("u32");
