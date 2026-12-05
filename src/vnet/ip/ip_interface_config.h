/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vnet/vnet.h>
#include <vppinfra/config_schema.h>

/* Applies a key added to the ip4 or ip6 section of an interface, after its addresses are
   added. data was decoded with the fields of the key. */
typedef clib_error_t *(ip_interface_config_extension_fn_t) (vlib_main_t *vm, u32 sw_if_index,
							    void *data);

/* keys added to the ip4 and ip6 sections of the interfaces by modules, the apply function is
   the opaque of the variant, e.g.
   IP4_INTERFACE_CONFIG_EXTENSION (x) = { .name = "proxy-arp", .fields = ..., .opaque = fn, }; */
extern clib_config_variant_t *ip4_interface_config_extensions;
extern clib_config_variant_t *ip6_interface_config_extensions;

#define IP4_INTERFACE_CONFIG_EXTENSION(x)                                                          \
  CLIB_CONFIG_REGISTER_VARIANT (ip4_interface_config_extensions, x)
#define IP6_INTERFACE_CONFIG_EXTENSION(x)                                                          \
  CLIB_CONFIG_REGISTER_VARIANT (ip6_interface_config_extensions, x)
