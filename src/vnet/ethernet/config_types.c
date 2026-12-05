/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/ethernet/mac_address.h>
#include <vnet/ethernet/config_types.h>

static u8 *
ethernet_config_parse_mac_address (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  ASSERT (size == sizeof (mac_address_t));
  if (!clib_config_unformat (text, vec_len (text), "%U", unformat_mac_address_t, dst))
    return format (0, "'%v' is not a MAC address, e.g. 02:fe:00:00:00:01", text);
  return 0;
}

static u8 *
ethernet_config_format_mac_address (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%U", format_mac_address_t, src);
}

__clib_export const clib_config_type_t vnet_config_type_mac_address = {
  .name = "mac-address",
  .help = "MAC address, e.g. 02:fe:00:00:00:01",
  .parse = ethernet_config_parse_mac_address,
  .format = ethernet_config_format_mac_address,
};
