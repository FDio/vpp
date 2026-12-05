/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <soft-rss/soft_rss.h>

typedef struct
{
  soft_rss_config_t config;
  u8 with_main_thread;
  u8 enable;
} soft_rss_interface_config_t;

static clib_config_choice_t soft_rss_config_type_choices[] = {
#define _(sym, str) { str, SOFT_RSS_TYPE_##sym },
  foreach_soft_rss_type
#undef _
  {},
};

static clib_config_field_t soft_rss_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("type", soft_rss_interface_config_t, config.type, clib_config_type_enum,
		     .choices = soft_rss_config_type_choices,
		     .help = "hash type, for IPv4 and IPv6 unless they have their own"),
  CLIB_CONFIG_VALUE ("ipv4-type", soft_rss_interface_config_t, config.ipv4_type,
		     clib_config_type_enum, .choices = soft_rss_config_type_choices,
		     .help = "hash type of IPv4 packets"),
  CLIB_CONFIG_VALUE ("ipv6-type", soft_rss_interface_config_t, config.ipv6_type,
		     clib_config_type_enum, .choices = soft_rss_config_type_choices,
		     .help = "hash type of IPv6 packets"),
  CLIB_CONFIG_VALUE ("l2-offset", soft_rss_interface_config_t, config.l2_hdr_offset,
		     clib_config_type_uint, .help = "bytes before the L2 header, e.g. of DSA"),
  CLIB_CONFIG_VALUE ("threads", soft_rss_interface_config_t, config.threads,
		     clib_config_type_bitmap,
		     .help = "threads which receive the packets, all if not given"),
  CLIB_CONFIG_VALUE ("with-main-thread", soft_rss_interface_config_t, with_main_thread,
		     clib_config_type_bool, .help = "the main thread is one of all the threads"),
  CLIB_CONFIG_VALUE ("handoff-queue-size", soft_rss_interface_config_t, config.handoff_queue_size,
		     clib_config_type_uint, .help = "size of the handoff queues, a power of 2"),
  CLIB_CONFIG_VALUE ("rss-key", soft_rss_interface_config_t, config.key, clib_config_type_hex,
		     .help = "hash key, at least 8 bytes"),
  CLIB_CONFIG_VALUE ("enable", soft_rss_interface_config_t, enable, clib_config_type_bool,
		     .def = "true", .help = "enable it, otherwise it is only configured"));

static clib_error_t *
soft_rss_interface_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  soft_rss_interface_config_t *c = data;
  vnet_main_t *vnm = vnet_get_main ();
  soft_rss_config_t config = c->config;
  u32 hw_if_index;
  clib_error_t *err;

  if (vnet_get_sw_interface (vnm, sw_if_index)->type != VNET_SW_INTERFACE_TYPE_HARDWARE)
    return clib_error_return (0, "only on hardware interfaces");
  if (config.key && vec_len (config.key) < 8)
    return clib_error_return (0, "rss-key must be at least 8 bytes");

  config.with_main_thread = c->with_main_thread;
  hw_if_index = vnet_get_sup_hw_interface (vnm, sw_if_index)->hw_if_index;

  if ((err = soft_rss_config (vm, &config, hw_if_index)))
    return err;
  return c->enable ? soft_rss_enable (vm, hw_if_index) : 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (soft_rss_interface_config_extension) = {
  .name = "soft-rss",
  .help = "software RSS of the packets received on the interface",
  .fields = soft_rss_interface_config_fields,
  .data_size = sizeof (soft_rss_interface_config_t),
  .opaque = soft_rss_interface_config_apply,
};
