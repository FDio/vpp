/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the ethernet key of the interfaces of a YAML config */

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/config_types.h>
#include <vnet/interface/config.h>

typedef struct
{
  mac_address_t mac_address;
  mac_address_t *secondary;
  u32 max_frame_size;
  u8 promiscuous;
} ethernet_config_t;

static clib_config_field_t ethernet_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("address", ethernet_config_t, mac_address, vnet_config_type_mac_address,
		     .help = "MAC address of the interface, not for sub-interfaces"),
  CLIB_CONFIG_LIST ("sec-addrs", ethernet_config_t, secondary, mac_address_t,
		    vnet_config_type_mac_address,
		    .help = "MAC addresses received in addition to the one of the interface, "
			    "not for sub-interfaces"),
  CLIB_CONFIG_VALUE ("max-frame-size", ethernet_config_t, max_frame_size, clib_config_type_uint,
		     .absent_is_ones = 1, .min = 64, .max = 65535,
		     .help = "largest frame of the interface including the L2 header, as 802.3 "
			     "knows it, if the driver can set it, not for sub-interfaces"),
  CLIB_CONFIG_VALUE ("promiscuous", ethernet_config_t, promiscuous, clib_config_type_bool,
		     .absent_is_ones = 1,
		     .help = "receive packets of any destination MAC address, not for "
			     "sub-interfaces"));

static clib_error_t *
ethernet_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ethernet_config_t *c = data;
  vnet_main_t *vnm = vnet_get_main ();
  vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
  vnet_hw_interface_t *hi = vnet_get_sup_hw_interface (vnm, sw_if_index);
  vnet_hw_interface_class_t *hc = vnet_get_hw_interface_class (vnm, hi->hw_class_index);
  clib_error_t *err;
  mac_address_t *mac;

  if (hc->link_encap != VNET_LINK_ENCAP_ETHERNET)
    return clib_error_return (0, "the interface has %U link encapsulation, not Ethernet",
			      format_vnet_link_encap, hc->link_encap);

  if (mac_address_is_zero (&c->mac_address) && !vec_len (c->secondary) &&
      c->promiscuous == (u8) ~0 && c->max_frame_size == ~0)
    return 0;

  if (si->type != VNET_SW_INTERFACE_TYPE_HARDWARE)
    return clib_error_return (0, "the keys of ethernet are not for sub-interfaces");

  if (c->max_frame_size != ~0 &&
      (err = vnet_hw_interface_set_max_frame_size (vnm, hi->hw_if_index, c->max_frame_size)))
    return clib_error_return (0, "max-frame-size: %v", err->what);

  if (!mac_address_is_zero (&c->mac_address))
    {
      err = vnet_hw_interface_change_mac_address (vnm, hi->hw_if_index, c->mac_address.bytes);
      if (err)
	return clib_error_return (0, "address: %v", err->what);
    }

  vec_foreach (mac, c->secondary)
    {
      err = vnet_hw_interface_add_del_mac_address (vnm, hi->hw_if_index, mac->bytes, 1);
      if (err)
	return clib_error_return (0, "sec-addrs: %U: %v", format_mac_address_t, mac, err->what);
    }

  if (c->promiscuous != (u8) ~0)
    ethernet_set_flags (vnm, hi->hw_if_index,
			c->promiscuous ? ETHERNET_INTERFACE_FLAG_ACCEPT_ALL : 0);
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (ethernet_config_extension) = {
  .name = "ethernet",
  .help = "Ethernet settings of the interface",
  .fields = ethernet_config_fields,
  .data_size = sizeof (ethernet_config_t),
  .opaque = ethernet_config_apply,
  .flags = VNET_INTERFACE_CONFIG_LINK,
};
