/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vlib/vlib.h>
#include <vppinfra/config_schema.h>

/* Creates an interface of a type of the interfaces section of a YAML config.
   data was decoded with the fields of the type. The interface is renamed to
   name afterwards if it is created with another name. */
typedef clib_error_t *(vnet_interface_config_create_fn_t) (vlib_main_t *vm, char *name, void *data,
							   u32 *sw_if_index);

/* types of interfaces which can be created by the interfaces section, the
   create function is the opaque of the variant */
extern clib_config_variant_t *vnet_interface_config_types;

/* the fields of a type are given under a key named after the type, which
   is required if one of the fields is, e.g. for type foo:
     foo0: { type: foo, foo: { ... } }
 *
 * VNET_INTERFACE_CONFIG_TYPE (foo_interface_config_type) = {
 *   .name = "foo",
 *   .fields = foo_config_fields,
 *   .data_size = sizeof (foo_config_t),
 *   .opaque = foo_config_create,
 * };
 */
#define VNET_INTERFACE_CONFIG_TYPE(x)                                                              \
  clib_config_variant_t x;                                                                         \
  static clib_config_field_t __vnet_interface_config_type_fields_##x[2];                           \
  static void __vnet_interface_config_type_nest_##x (void) __attribute__ ((__constructor__));      \
  static void __vnet_interface_config_type_nest_##x (void)                                         \
  {                                                                                                \
    clib_config_field_t *f = __vnet_interface_config_type_fields_##x;                              \
    f[0] = (clib_config_field_t) {                                                                 \
      .kind = CLIB_CONFIG_KIND_SECTION,                                                            \
      .name = x.name,                                                                              \
      .help = x.help,                                                                              \
      .fields = x.fields,                                                                          \
    };                                                                                             \
    for (const clib_config_field_t *uf = x.fields; uf && uf->name; uf++)                           \
      f[0].required |= uf->required;                                                               \
    x.fields = f;                                                                                  \
  }                                                                                                \
  CLIB_CONFIG_REGISTER_VARIANT (vnet_interface_config_types, x)

/* Applies a key added to the interfaces of the interfaces section to the
   interface. data was decoded with the fields of the key. */
typedef clib_error_t *(vnet_interface_config_extension_fn_t) (vlib_main_t *vm, u32 sw_if_index,
							      void *data);

/* flags of an extension or a type, one without them is accepted on every
   interface. A key which is for interfaces in L3 mode, e.g. ip4, is refused
   on an interface which has mode l2, and one for interfaces in L2 mode the
   other way round. External modules mark their keys to get the same check. */
#define VNET_INTERFACE_CONFIG_L2_ONLY (1 << 0)
#define VNET_INTERFACE_CONFIG_L3_ONLY (1 << 1)

/* the key sets up the link, it is applied before the keys of the other extensions */
#define VNET_INTERFACE_CONFIG_LINK (1 << 2)

/* the key binds the interface to tables, it is applied after the keys of the link and
   before the other keys, which can not change the tables once the interface has addresses */
#define VNET_INTERFACE_CONFIG_BIND (1 << 3)

/* keys added to interfaces by modules, the apply function is the opaque of
   the variant; they are applied after the frame size and before the state, in the
   order of the config */
extern clib_config_variant_t *vnet_interface_config_extensions;

/*
 * VNET_INTERFACE_CONFIG_EXTENSION (foo_interface_config_extension) = {
 *   .name = "foo",
 *   .fields = foo_config_fields,
 *   .data_size = sizeof (foo_config_t),
 *   .opaque = foo_config_apply,
 *   .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
 * };
 */
#define VNET_INTERFACE_CONFIG_EXTENSION(x)                                                         \
  CLIB_CONFIG_REGISTER_VARIANT (vnet_interface_config_extensions, x)

/* sw_if_index of the interfaces which have mode l2, set when the interfaces are applied */
extern u32 *vnet_interface_config_l2_interfaces;

/* sets the MTU of one protocol of the interface, the others are kept */
void vnet_interface_config_set_protocol_mtu (u32 sw_if_index, vnet_mtu_t proto, u32 mtu);
