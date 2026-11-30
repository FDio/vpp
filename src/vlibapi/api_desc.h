/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* api_desc.h: API descriptors.
 *
 * vppapigen emits, for every .api file which defines messages, a const
 * description of its messages and types and registers it with
 * vl_api_desc_register (). It carries the binary layout of the C structures
 * (packed, field offsets, array and VLA rules) and the metadata of the .api
 * file, so that generic code can convert messages from and to JSON, and can
 * render the .api.json text when it is needed, without per message
 * generated functions or an embedded copy of that text.
 *
 * A descriptor is self contained: all the types of the files it imports are
 * included in it (marked imported), exactly as in the .api.json file, it does
 * not depend on other files being registered.
 */

#pragma once

#include <vppinfra/clib.h>
#include <vppinfra/json.h>

struct api_main_t;

/* Kind of a field (of its element type for arrays) */
typedef enum
{
  VL_API_DK_U8,
  VL_API_DK_I8,
  VL_API_DK_U16,
  VL_API_DK_I16,
  VL_API_DK_U32,
  VL_API_DK_I32,
  VL_API_DK_U64,
  VL_API_DK_I64,
  VL_API_DK_F64,
  VL_API_DK_BOOL,
  VL_API_DK_STRING,  /* vl_api_string_t, variable length */
  VL_API_DK_FSTRING, /* u8 [N], nul terminated */
  VL_API_DK_ENUM,
  VL_API_DK_ENUMFLAG,
  VL_API_DK_STRUCT,
  VL_API_DK_UNION,
  VL_API_DK_NAMED, /* alias which is not a base type, see ref */
} vl_api_desc_field_kind_t;

/* Field flags */
#define VL_API_DF_ARRAY	     (1 << 0) /* fixed (length) or variable (VLA) array */
#define VL_API_DF_VLA	     (1 << 1) /* length is in the field which related is the index of */
#define VL_API_DF_MODERN_VLA (1 << 2) /* string, vl_api_string_t */
#define VL_API_DF_LENGTH     (1 << 3) /* this is the length field of a VLA */
/* a union selected by the field which related is the index of, the union is tagged */
#define VL_API_DF_TAGGED (1 << 4)
/* the arm of a union which is selected when the tag is the value of case_name */
#define VL_API_DF_CASE (1 << 5)
/* not converted to and from network byte order */
#define VL_API_DF_NO_ENDIAN (1 << 6)

typedef enum
{
  VL_API_DT_MESSAGE,
  VL_API_DT_TYPEDEF,
  VL_API_DT_UNION,
  VL_API_DT_ENUM,
  VL_API_DT_ENUMFLAG,
  VL_API_DT_ALIAS,
} vl_api_desc_type_kind_t;

/* Type flags */
#define VL_API_DTF_MANUAL_ENDIAN (1 << 0)
#define VL_API_DTF_VLA		 (1 << 1) /* ends with a variable length part */
#define VL_API_DTF_DONT_TRACE	 (1 << 2)
#define VL_API_DTF_AUTOENDIAN	 (1 << 3)
#define VL_API_DTF_SERVICE	 (1 << 4) /* a request, it has a reply and maybe details */
#define VL_API_DTF_STREAM	 (1 << 5) /* the reply is a stream of details */

struct vl_api_desc_type;

/* What a value of a type can be written as a string for, see the options "text"
 * and "json" of the types in the .api files */
typedef enum
{
  VL_API_DS_TEXT, /* the API trace */
  VL_API_DS_JSON,
  VL_API_DS_N,
} vl_api_desc_string_t;

/* Notations of byte arrays */
typedef enum
{
  VL_API_DN_NONE,
  VL_API_DN_IP6,
  VL_API_DN_DEC8_DOT,
  VL_API_DN_HEX8_COLON,
  VL_API_DN_HEX16_DOT,
  VL_API_DN_N,
} vl_api_desc_notation_t;

/* What a field of a template has, besides its type */
typedef enum
{
  VL_API_DC_NONE,
  /* an f64 with the seconds since Sunday midnight, written as day and time */
  VL_API_DC_WEEKTIME,
} vl_api_desc_check_t;

/* A part of a template: a literal, and the field which follows it */
typedef struct
{
  const char *literal; /* 0 if there is none */
  u16 field;	       /* one more than the index of the field in the type, 0 for none */
  u8 check;	       /* vl_api_desc_check_t */
} vl_api_desc_part_t;

/* How a value of a type is written as a string: the template of a typedef, or
 * the notations of a byte array */
typedef struct
{
  /* the typedef whose fields the parts name, one more than its index in the
   * types of the file */
  u16 type;
  /* the template, in the parts of the file, n_parts is 0 for a byte array */
  u16 first_part;
  u16 n_parts;
  /* a value is written in the first and read in any of them, VL_API_DN_NONE
   * ends the list */
  u8 notations[VL_API_DN_N - 1];
} vl_api_desc_format_t;

/* name and value of an option of a file or a message, the value is 0 for an
 * option which has none */
typedef struct
{
  const char *name;
  const char *value;
} vl_api_desc_option_t;

/* The kind of the default value of a field */
typedef enum
{
  VL_API_DD_NONE,
  VL_API_DD_INT,
  VL_API_DD_BOOL,
  VL_API_DD_FLOAT,
  VL_API_DD_STRING,
} vl_api_desc_default_kind_t;

/* The options "min" and "max" of an integer field, the smallest and the largest
 * value which can be parsed for it */
#define VL_API_DR_MIN (1 << 0)
#define VL_API_DR_MAX (1 << 1)

typedef struct
{
  i64 min, max;
  u8 flags; /* VL_API_DR_*, which of them the field has */
} vl_api_desc_range_t;

typedef struct vl_api_desc_field
{
  const char *name;
  /* the value of the field when it is not given, see default_kind */
  union
  {
    i64 i; /* an integer, 1 or 0 for a bool */
    f64 f;
    const char *s;
  } default_value;
  /* the name of the enum value for which this is the arm, for VL_API_DF_CASE */
  const char *case_name;
  /* the value of the tag for which this is the arm, for VL_API_DF_CASE */
  i64 case_value;
  /* what the comment of the message or the type says about the field */
  const char *description;
  const vl_api_desc_range_t *range; /* 0 if the field has no "min" or "max" */
  u32 length; /* number of elements of a fixed array */
  u16 offset; /* offset in the packed C structure */
  u16 size;   /* size of one element */
  /* index of the field which has the tag of a tagged union, or the length of
   * a VLA */
  u16 related;
  /* type of the field (of the elements for arrays), for kinds which have
   * one: enum, enumflag, struct, union, alias. One more than its index in the
   * types of the file, 0 if there is none, see vl_api_desc_ref (). */
  u16 ref;
  u8 kind;	   /* vl_api_desc_field_kind_t */
  u8 flags;	   /* VL_API_DF_* */
  u8 default_kind; /* vl_api_desc_default_kind_t */
} vl_api_desc_field_t;

typedef struct
{
  const char *name;
  i64 value;
} vl_api_desc_enum_val_t;

typedef struct vl_api_desc_type
{
  const char *name; /* without vl_api_ and _t */
  const char *brief;
  u32 alias_length; /* alias of an array, 0 if not */
  u32 crc;	    /* messages */
  u32 size;	    /* size of the fixed part of the C structure */
  u16 id;	    /* message id, relative to the first id of the file */
  /* the first of the n_fields fields of a message, a typedef or a union, or
   * of the values of an enum, in the arrays of the file */
  u16 first;
  /* the first of the n_options options of a message, a typedef or an alias in
   * the options of the file */
  u16 first_option;
  /* of a request message, VL_API_DTF_SERVICE: the message which answers it,
   * and the message of the details of a stream or a dump. One more than their
   * index in the messages of the file, 0 if there is none, see
   * vl_api_desc_reply () and vl_api_desc_details (). */
  u16 reply;
  u16 details;
  u16 n_fields;
  u16 n_options;
  /* of a typedef or an alias which is written as a string, per
   * vl_api_desc_string_t: one more than the index in the formats of the file,
   * 0 if it is not */
  u16 formats[VL_API_DS_N];
  /* of an alias of a type, one more than the index of that type in the types of
   * the file, 0 for an alias of a base type, see base */
  u16 alias_ref;
  u8 kind;     /* vl_api_desc_type_kind_t */
  u8 flags;    /* VL_API_DTF_* */
  u8 base;     /* enums and aliases of a base type: kind of that type */
  u8 imported; /* defined in another file */
} vl_api_desc_type_t;

typedef struct vl_api_desc_file
{
  u32 file_crc; /* of the file, it covers the imported files too */
  const char *module;
  /* types of the file in the order of the .api file, the messages */
  const vl_api_desc_type_t *types;
  const vl_api_desc_type_t *msgs;
  u32 n_types;
  u32 n_msgs;
  /* the fields of all the messages, typedefs and unions, a type has its own
   * range of it, and the values of all the enums */
  const vl_api_desc_field_t *fields;
  const vl_api_desc_enum_val_t *values;
  /* the first n_options are the options of the file, then the ones of the
   * types and of the messages follow */
  const vl_api_desc_option_t *options;
  u32 n_options;
  /* the formats of the types, and the parts of their templates */
  const vl_api_desc_format_t *formats;
  const vl_api_desc_part_t *parts;
} vl_api_desc_file_t;

/* A message with the file it is in, which has what the descriptor refers to */
typedef struct vl_api_desc_msg
{
  const vl_api_desc_file_t *file;
  const vl_api_desc_type_t *type;
} vl_api_desc_msg_t;

/* The fields of a message, a typedef or a union, the values of an enum, and
 * the options of a type or a message, of the file which the type is in. */
static inline const vl_api_desc_field_t *
vl_api_desc_fields (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t)
{
  return df->fields + t->first;
}

static inline const vl_api_desc_enum_val_t *
vl_api_desc_values (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t)
{
  return df->values + t->first;
}

/* The type of a field, 0 if it has none. */
static inline const vl_api_desc_type_t *
vl_api_desc_ref (const vl_api_desc_file_t *df, const vl_api_desc_field_t *f)
{
  return f->ref ? &df->types[f->ref - 1] : 0;
}

/* The smallest and the largest value of an integer field: of its options "min"
 * and "max", or of its type. Of a signed field they are i64. */
static inline void
vl_api_desc_field_limits (const vl_api_desc_field_t *f, u64 *min, u64 *max)
{
  u64 all = ~0ULL >> (64 - 8 * f->size);
  int is_signed = f->kind & 1;

  *max = is_signed ? all >> 1 : all;
  *min = is_signed ? ~*max : 0;

  if (f->range && (f->range->flags & VL_API_DR_MIN))
    *min = f->range->min;

  if (f->range && (f->range->flags & VL_API_DR_MAX))
    *max = f->range->max;
}

/* The message which answers a request, 0 if there is none. */
static inline const vl_api_desc_type_t *
vl_api_desc_reply (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t)
{
  return t->reply ? &df->msgs[t->reply - 1] : 0;
}

/* The message of the details of a stream or a dump, 0 if there is none. */
static inline const vl_api_desc_type_t *
vl_api_desc_details (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t)
{
  return t->details ? &df->msgs[t->details - 1] : 0;
}

static inline const vl_api_desc_option_t *
vl_api_desc_options (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t)
{
  return df->options + t->first_option;
}

struct api_main_t;

/* The type of a field as it is written in the .api file, u32, string,
 * vl_api_address_t..., for the field which is the argument, arguments are the
 * file and the field. */
format_function_t format_vl_api_desc_field_type;

/* The type which an alias stands for, as it is written in the .api file,
 * arguments are the file and the alias. */
format_function_t format_vl_api_desc_alias_type;

/* The name of the field which has the length of a variable length array. */
static inline const char *
vl_api_desc_len_field_name (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
			    const vl_api_desc_field_t *f)
{
  return vl_api_desc_fields (df, t)[f->related].name;
}

/* The elements of the array are the bytes of the type u8, and not of an alias
 * of it. */
static inline int
vl_api_desc_field_is_u8 (const vl_api_desc_field_t *f)
{
  return f->kind == VL_API_DK_U8 && !f->ref;
}

/* Registers the descriptor of a file, msg_id_base is the first message id
 * of the file. */
void vl_api_desc_register (struct api_main_t *am, const vl_api_desc_file_t *f, u16 msg_id_base);

/* Registers the descriptor of one message of a file whose message ids are not
 * a range which starts at a base, for the files which are registered by hand. */
void vl_api_desc_register_msg (struct api_main_t *am, const vl_api_desc_file_t *f, const char *name,
			       u32 msg_id);

/* Descriptor of the message with the given id, 0 if none. */
const vl_api_desc_msg_t *vl_api_desc_find_msg (struct api_main_t *am, u32 msg_id);

/* Renders the content of the .api.json file of a file into j, as a
 * single object. Returns 0 or a negative value on error. */
int vl_api_desc_schema_to_json (const vl_api_desc_file_t *f, clib_json_text_t *j);

/* The same with what one request message needs: the message, the ones which
 * answer it and the types which they use. With help it also has the summaries
 * and the descriptions of the fields from the comments. A message which is
 * loaded from it has another id than in its file, only name and CRC tell what
 * it is. */
int vl_api_desc_msg_schema_to_json (const vl_api_desc_file_t *f, const vl_api_desc_type_t *msg,
				    int help, clib_json_text_t *j);

/* Converts a message in host byte order to JSON, the same JSON as the
 * generated vl_api_<msg>_t_tojson function creates. t is the descriptor of
 * the message. Returns 0 or a negative value on error. */
int vl_api_desc_msg_to_json (const vl_api_desc_msg_t *m, const void *msg, clib_json_text_t *j);

/* Converts a JSON object to a message in host byte order, as the generated
 * vl_api_<msg>_t_fromjson function does. Returns a vector with the
 * message, or 0 if the JSON does not match the message. */
u8 *vl_api_desc_msg_from_json (const vl_api_desc_msg_t *m, clib_json_text_t *j, int value_index);

/* Appends the text of a message in host byte order, the same text as the
 * generated vl_api_<msg>_t_format function creates. */
u8 *vl_api_desc_msg_format (u8 *s, const vl_api_desc_msg_t *m, const void *msg);

/* The size of a message in network byte order, including its variable length
 * parts, the same as the generated vl_api_<msg>_t_calc_size function. */
uword vl_api_desc_msg_calc_size (const vl_api_desc_msg_t *m, const void *msg);

/* Converts a message to network byte order, or from it, in place, the same as
 * the generated vl_api_<msg>_t_endian function does. Fields of types which are
 * not tagged unions are converted by their kind, a tagged union by the arm
 * which its tag selects. Does nothing on a big endian host. */
void vl_api_desc_msg_endian (const vl_api_desc_msg_t *m, void *msg, int to_net);

/* Converts the message with the id to or from network byte order, by its
 * descriptor, or by the endian handler it was registered with if it has no
 * descriptor. Does nothing for an unknown id. */
/* Whether vl_api_msg_endian converts the message of the id. */
int vl_api_msg_has_endian (struct api_main_t *am, u32 msg_id);
void vl_api_msg_endian (struct api_main_t *am, u32 msg_id, void *msg, int to_net);

/* For the code which does not register the API descriptors of its files, a
 * message or a type of a file by its name. The conversions are the same as the
 * ones above, they do nothing if the file has no such message or type. */
const vl_api_desc_msg_t *vl_api_desc_file_find (const vl_api_desc_file_t *f, const char *name,
						vl_api_desc_msg_t *m);
void vl_api_desc_file_endian (const vl_api_desc_file_t *f, const char *name, void *msg, int to_net);
uword vl_api_desc_file_calc_size (const vl_api_desc_file_t *f, const char *name, const void *msg);
u8 *vl_api_desc_file_format (u8 *s, const vl_api_desc_file_t *f, const char *name, const void *msg);

/* The value of a string, as the option "text" or "json" of the type has it.
 * Returns 0 if all of the string is a value of the type, p is the zeroed value
 * in host byte order. Fails if the type does not have the format, see
 * vl_api_desc_type_t.formats. */
int vl_api_desc_parse_string (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t, u8 *p,
			      const u8 *str, u32 len, vl_api_desc_string_t string);

/* Creates the descriptors of a file from its .api.json text, the JSON object
 * with the "messages", "types"... which get_api_json returns for each file.
 * It is for the programs which do not have the descriptors compiled in. The
 * descriptors are the same as the ones vppapigen creates, except for what the
 * JSON does not have: the manual_endian flag of the types, which types were
 * imported and which messages use autoendian. Free the result with
 * vl_api_desc_file_free (). */
clib_error_t *vl_api_desc_file_from_json (clib_json_text_t *j, int value_index,
					  const vl_api_desc_file_t **file);
void vl_api_desc_file_free (const vl_api_desc_file_t *f);
