/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/format.h>
#include <vppinfra/yaml.h>
#include <vppinfra/styled_text.h>
#include <vppinfra/json.h>

/* Configuration schema: a list of fields describes how a YAML mapping is
 * decoded into a C struct. Each field names a key, the member it fills and,
 * for values, the type which parses the scalar. Sections are nested structs,
 * lists and maps are vectors. Unknown keys, values of the wrong kind and
 * values which do not parse are errors which point to the YAML node.
 *
 *   typedef struct
 *   {
 *     u32 n_buffers;
 *     u8 *name;
 *   } foo_config_t;
 *
 *   static clib_config_field_t foo_fields[] = CLIB_CONFIG_FIELDS (
 *     CLIB_CONFIG_VALUE ("buffers", foo_config_t, n_buffers,
 *                        clib_config_type_uint, .def = "16384"),
 *     CLIB_CONFIG_VALUE ("name", foo_config_t, name,
 *                        clib_config_type_string));
 */

/* Errors about a config are about its text, not about the code which found
 * them, so they are created without the function name. */
#define clib_config_error_return(...) _clib_error_return (0, 0, 0, 0, __VA_ARGS__)

typedef struct clib_config_field_t clib_config_field_t;

/* JSON types a scalar of a config type can be written as, for the JSON
 * Schema of a config */
typedef enum
{
  CLIB_CONFIG_JSON_STRING = 1 << 0,
  CLIB_CONFIG_JSON_INTEGER = 1 << 1,
  CLIB_CONFIG_JSON_NUMBER = 1 << 2,
  CLIB_CONFIG_JSON_BOOLEAN = 1 << 3,
} clib_config_json_type_t;

typedef struct
{
  const char *name;
  const char *help;
  /* clib_config_json_type_t bits, 0 is a string */
  u8 json_types;
  /* Parses text into the 'size' bytes at dst. Returns 0 on success,
   * otherwise an error message vector. */
  u8 *(*parse) (const clib_config_field_t *f, u8 *text, void *dst, u32 size);
  /* Appends the value at src as it would be written in the config. */
  u8 *(*format) (u8 *s, const clib_config_field_t *f, void *src, u32 size);
  /* Frees what parse allocated, e.g. a vector. */
  void (*free) (void *dst);
} clib_config_type_t;

typedef enum
{
  /* a scalar parsed by 'type' into the member */
  CLIB_CONFIG_KIND_VALUE = 0,
  /* a mapping decoded with 'fields' into the member, which is a struct */
  CLIB_CONFIG_KIND_SECTION,
  /* a sequence of scalars parsed by 'type' into the member, which is a
   * vector of elt_size elements */
  CLIB_CONFIG_KIND_LIST,
  /* a mapping of mappings, each decoded with 'fields' into an element of the
   * member, which is a vector of elt_size structs; the key is parsed by
   * 'type' into the element at key_offset */
  CLIB_CONFIG_KIND_MAP,
  /* a scalar naming one of 'variants', the member is a
   * clib_config_variant_value_t; the fields of the variant are given in the
   * same mapping as this field and are decoded into its data */
  CLIB_CONFIG_KIND_VARIANT,
  /* keys added by modules to the mapping, the list 'variants' has one entry
   * for each, which describes a mapping given under its name; the member is
   * a vector of the clib_config_variant_value_t of those given, the name of
   * the field is not a key */
  CLIB_CONFIG_KIND_EXTENSIONS,
} clib_config_kind_t;

typedef struct
{
  const char *name;
  u64 value;
} clib_config_choice_t;

/* One of the alternatives of a variant field, e.g. an interface type, or a
 * key of an extensions field. They are kept in a list, so modules can add
 * their own with CLIB_CONFIG_REGISTER_VARIANT. */
typedef struct clib_config_variant_t
{
  const char *name;
  const char *help;
  /* fields given next to the variant field, decoded into data_size bytes */
  const clib_config_field_t *fields;
  u32 data_size;
  /* free for the user of the variant, e.g. a function which applies it */
  void *opaque;
  /* name of the module of the variant if it is not the shared object it is
   * in, see format_clib_config_module */
  const char *module;
  /* free for the user of the variant, e.g. properties of it */
  u32 flags;
  struct clib_config_variant_t *next;
} clib_config_variant_t;

typedef struct
{
  /* 0 if the variant field was not given */
  const clib_config_variant_t *variant;
  void *data;
} clib_config_variant_value_t;

/* Defines variant x and adds it to the end of the list at head. */
#define CLIB_CONFIG_REGISTER_VARIANT(head, x)                                                      \
  clib_config_variant_t x;                                                                         \
  static void __clib_config_add_variant_##x (void) __attribute__ ((__constructor__));              \
  static void __clib_config_add_variant_##x (void)                                                 \
  {                                                                                                \
    clib_config_variant_t **p = &head;                                                             \
    while (*p)                                                                                     \
      p = &(*p)->next;                                                                             \
    *p = &x;                                                                                       \
  }                                                                                                \
  clib_config_variant_t x

struct clib_config_field_t
{
  clib_config_kind_t kind;
  const char *name;
  const char *help;
  const clib_config_type_t *type;
  /* member in the parent struct */
  u32 offset, size;
  /* elements of lists and maps */
  u32 elt_size, key_offset, key_size;
  const clib_config_field_t *fields;
  /* value used when the key is not given, as it would be written */
  const char *def;
  /* range of integer types, max == 0 means the maximum of the member; of
   * a map, the range of its keys */
  u64 min, max;
  /* names of an enum type, terminated by an empty choice; of a map, names
   * of keys in addition to the ones its key type parses */
  const clib_config_choice_t *choices;
  /* a map which is given a scalar instead of a mapping has one entry with
   * this key, e.g. "default" for both 'x: 1' and 'x: { default: 1 }' */
  const char *scalar_key;
  /* list of the alternatives of a variant field */
  clib_config_variant_t **variants;
  u8 required : 1;
  /* the map field is the whole mapping instead of the value of a key, e.g.
   * a section which is a map of names; it is the only field of its list */
  u8 whole : 1;
  /* when the key is not given, all bytes of the member are set, e.g. ~0
   * meaning unset; such values are not written */
  u8 absent_is_ones : 1;
};

#define CLIB_CONFIG_FIELDS(...)                                                                    \
  {                                                                                                \
    __VA_ARGS__, {}                                                                                \
  }

#define CLIB_CONFIG_VALUE(n, t, m, ty, ...)                                                        \
  { .kind = CLIB_CONFIG_KIND_VALUE,                                                                \
    .name = n,                                                                                     \
    .type = &ty,                                                                                   \
    .offset = STRUCT_OFFSET_OF (t, m),                                                             \
    .size = STRUCT_SIZE_OF (t, m),                                                                 \
    __VA_ARGS__ }

#define CLIB_CONFIG_SECTION(n, t, m, f, ...)                                                       \
  { .kind = CLIB_CONFIG_KIND_SECTION,                                                              \
    .name = n,                                                                                     \
    .fields = f,                                                                                   \
    .offset = STRUCT_OFFSET_OF (t, m),                                                             \
    .size = STRUCT_SIZE_OF (t, m),                                                                 \
    __VA_ARGS__ }

/* m is a vector of et */
#define CLIB_CONFIG_LIST(n, t, m, et, ty, ...)                                                     \
  { .kind = CLIB_CONFIG_KIND_LIST,                                                                 \
    .name = n,                                                                                     \
    .type = &ty,                                                                                   \
    .offset = STRUCT_OFFSET_OF (t, m),                                                             \
    .size = STRUCT_SIZE_OF (t, m),                                                                 \
    .elt_size = sizeof (et),                                                                       \
    __VA_ARGS__ }

/* m is a vector of et, each element is a mapping decoded with fields f */
#define CLIB_CONFIG_LIST_OF_SECTIONS(n, t, m, et, f, ...)                                          \
  { .kind = CLIB_CONFIG_KIND_LIST,                                                                 \
    .name = n,                                                                                     \
    .fields = f,                                                                                   \
    .offset = STRUCT_OFFSET_OF (t, m),                                                             \
    .size = STRUCT_SIZE_OF (t, m),                                                                 \
    .elt_size = sizeof (et),                                                                       \
    __VA_ARGS__ }

/* m is a vector of et, the key of each element is parsed by kty into et.km */
#define CLIB_CONFIG_MAP(n, t, m, et, km, kty, f, ...)                                              \
  { .kind = CLIB_CONFIG_KIND_MAP,                                                                  \
    .name = n,                                                                                     \
    .type = &kty,                                                                                  \
    .fields = f,                                                                                   \
    .offset = STRUCT_OFFSET_OF (t, m),                                                             \
    .size = STRUCT_SIZE_OF (t, m),                                                                 \
    .elt_size = sizeof (et),                                                                       \
    .key_offset = STRUCT_OFFSET_OF (et, km),                                                       \
    .key_size = STRUCT_SIZE_OF (et, km),                                                           \
    __VA_ARGS__ }

/* m is a clib_config_variant_value_t, v points to the list of variants */
#define CLIB_CONFIG_VARIANT(n, t, m, v, ...)                                                       \
  { .kind = CLIB_CONFIG_KIND_VARIANT,                                                              \
    .name = n,                                                                                     \
    .variants = &v,                                                                                \
    .offset = STRUCT_OFFSET_OF (t, m),                                                             \
    .size = STRUCT_SIZE_OF (t, m),                                                                 \
    __VA_ARGS__ }

/* keys added by modules with CLIB_CONFIG_REGISTER_VARIANT (v, x), each is
 * a mapping given under the name of x */
#define CLIB_CONFIG_EXTENSIONS(n, t, m, v, ...)                                                    \
  { .kind = CLIB_CONFIG_KIND_EXTENSIONS,                                                           \
    .name = n,                                                                                     \
    .variants = &v,                                                                                \
    .offset = STRUCT_OFFSET_OF (t, m),                                                             \
    .size = STRUCT_SIZE_OF (t, m),                                                                 \
    .elt_size = sizeof (clib_config_variant_value_t),                                              \
    __VA_ARGS__ }

typedef struct
{
  u32 start, stop;
} clib_config_range_t;

/* 1 if the whole of the len bytes at p match the unformat format, for
 * parse functions of types */
int clib_config_unformat (u8 *p, uword len, char *fmt, ...) __clib_unformat_fn (3);

/* unsigned integer of the size of the member, decimal or 0x hex */
extern const clib_config_type_t clib_config_type_uint;
/* clib_config_range_t, two unsigned integers, e.g. 1000-1999, or one of
   them, both within the range of the field */
extern const clib_config_type_t clib_config_type_range;
/* true or false */
extern const clib_config_type_t clib_config_type_bool;
/* u8 * vector */
extern const clib_config_type_t clib_config_type_string;
/* amount of memory, e.g. 512K, 2M, 1G, into an unsigned integer member */
extern const clib_config_type_t clib_config_type_size;
/* clib_mem_page_sz_t, e.g. 4K, 2M, default, default-hugepage */
extern const clib_config_type_t clib_config_type_page_size;
/* f64, e.g. 10, 0.5 or 1e-3 */
extern const clib_config_type_t clib_config_type_float;
/* one of the names in 'choices', the value is stored in an integer member */
extern const clib_config_type_t clib_config_type_enum;
/* u8 * vector of the bytes given as hex digits, e.g. 6d5a56da */
extern const clib_config_type_t clib_config_type_hex;
/* clib_bitmap_t *, a list of numbers and ranges, e.g. 1-3,5 */
extern const clib_config_type_t clib_config_type_bitmap;
/* u32 * vector of numbers and ranges kept in the given order, e.g. 7,3,5-8;
 * no number is given twice and a range is ascending */
extern const clib_config_type_t clib_config_type_cpu_list;

/* Fills the struct at dst, which has to be zeroed, from the mapping node of
 * the document. Keys which are not given get their default, node can be
 * CLIB_YAML_INVALID_INDEX if there are no keys at all. On an error, dst can
 * be partially filled and has to be freed with clib_config_free (). */
clib_error_t *clib_config_decode (const clib_config_field_t *fields, clib_yaml_doc_t *d, u32 node,
				  void *dst);

/* frees the vectors of the struct at dst, which was filled by
 * clib_config_decode () */
void clib_config_free (const clib_config_field_t *fields, void *dst);

/* args: const clib_config_field_t *fields, void *src; writes the values of
 * the struct as a YAML mapping */
format_function_t format_clib_config __clib_va_args ("const clib_config_field_t *, void *");
/* as format_clib_config, the values which are the default are not written */
format_function_t format_clib_config_changed __clib_va_args ("const clib_config_field_t *, void *");

/* 1 if format_clib_config writes any key of src, i.e. a key is given or
   has a default, with changed 1 if format_clib_config_changed writes any */
int clib_config_is_set (const clib_config_field_t *fields, void *src, int changed);
/* The name of the module of the data at the address addr: name if it is not
 * 0, as the data gives it, otherwise the shared object which contains addr,
 * e.g. vlib of libvlib.so, or bfd of bfd_plugin.so. args: const void *addr,
 * const char *name */
format_function_t format_clib_config_module __clib_va_args ("const void *, const char *");

/* 1 if the data at addr, with the name of its module, is in the module */
int clib_config_module_is (const void *addr, const char *name, const char *module);

/* 1 if the fields have a variant or an extension of the module, at any level */
int clib_config_schema_has_module (const clib_config_field_t *fields, const char *module);

/* adds the name of the module of addr to the vector of strings names, if it
 * is not in it yet */
void clib_config_add_module (char ***names, const void *addr, const char *name);

/* adds the names of the modules of the variants and extensions in the
 * fields, with clib_config_add_module */
void clib_config_schema_add_modules (const clib_config_field_t *fields, char ***names);

typedef struct
{
  /* show the help of the keys */
  u8 help;
  /* if not 0, the name of a module, only the variants and the extensions
   * of the module are shown */
  const char *module;
  /* with a module: the fields themselves are shown too, otherwise only the
   * ones which lead to a variant or an extension of the module */
  u8 owned;
} clib_config_schema_opts_t;

/* the keys of a schema with their types and help, %T of styled_text_add ()
 * with const clib_config_field_t *fields, const clib_config_schema_opts_t *o */
styled_format_fn_t styled_format_clib_config_schema;
/* args: fields, src, u32 indent, int changed, the config as YAML */
styled_format_fn_t styled_format_clib_config;

/* Adds the JSON Schema of a mapping decoded with fields as a member named
 * name of the current object of j, or as an element of the current array
 * if name is 0. Editors use it to complete and check a YAML config. */
void clib_config_schema_to_json (clib_json_text_t *j, char *name,
				 const clib_config_field_t *fields);
