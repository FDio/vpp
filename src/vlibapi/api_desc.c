/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlibapi/api_common.h>
#include <vlibapi/api_desc.h>

void
vl_api_desc_register (api_main_t *am, const vl_api_desc_file_t *f, u16 msg_id_base)
{
  vec_add1 (am->desc_files, f);

  for (u32 i = 0; i < f->n_msgs; i++)
    {
      u32 id = f->msgs[i].id + msg_id_base;

      vec_validate (am->desc_by_msg_id, id);
      am->desc_by_msg_id[id] = (vl_api_desc_msg_t) { .file = f, .type = &f->msgs[i] };
    }
}

void
vl_api_desc_register_msg (api_main_t *am, const vl_api_desc_file_t *f, const char *name, u32 msg_id)
{
  for (u32 i = 0; i < f->n_msgs; i++)
    if (!strcmp (f->msgs[i].name, name))
      {
	vec_validate (am->desc_by_msg_id, msg_id);
	am->desc_by_msg_id[msg_id] = (vl_api_desc_msg_t) { .file = f, .type = &f->msgs[i] };
	break;
      }

  for (u32 i = 0; i < vec_len (am->desc_files); i++)
    if (am->desc_files[i] == f)
      return;

  vec_add1 (am->desc_files, f);
}

/* ---- the messages and the types of a file by name */

const vl_api_desc_msg_t *
vl_api_desc_file_find (const vl_api_desc_file_t *f, const char *name, vl_api_desc_msg_t *m)
{
  for (u32 i = 0; i < f->n_msgs; i++)
    if (!strcmp (f->msgs[i].name, name))
      {
	m->file = f;
	m->type = &f->msgs[i];
	return m;
      }

  for (u32 i = 0; i < f->n_types; i++)
    if (!strcmp (f->types[i].name, name))
      {
	m->file = f;
	m->type = &f->types[i];
	return m;
      }

  return 0;
}

void
vl_api_desc_file_endian (const vl_api_desc_file_t *f, const char *name, void *msg, int to_net)
{
  vl_api_desc_msg_t m;

  if (vl_api_desc_file_find (f, name, &m))
    vl_api_desc_msg_endian (&m, msg, to_net);
}

uword
vl_api_desc_file_calc_size (const vl_api_desc_file_t *f, const char *name, const void *msg)
{
  vl_api_desc_msg_t m;

  return vl_api_desc_file_find (f, name, &m) ? vl_api_desc_msg_calc_size (&m, msg) : 0;
}

u8 *
vl_api_desc_file_format (u8 *s, const vl_api_desc_file_t *f, const char *name, const void *msg)
{
  vl_api_desc_msg_t m;

  return vl_api_desc_file_find (f, name, &m) ? vl_api_desc_msg_format (s, &m, msg) : s;
}

/* ---- the type of a field or of an alias */

/* a base type, or the type of the file which ref is one more than the index of */
static u8 *
desc_format_type (u8 *s, const vl_api_desc_file_t *df, u16 ref, u8 kind)
{
  static const char *base_names[] = {
    [VL_API_DK_U8] = "u8",     [VL_API_DK_I8] = "i8",	      [VL_API_DK_U16] = "u16",
    [VL_API_DK_I16] = "i16",   [VL_API_DK_U32] = "u32",	      [VL_API_DK_I32] = "i32",
    [VL_API_DK_U64] = "u64",   [VL_API_DK_I64] = "i64",	      [VL_API_DK_F64] = "f64",
    [VL_API_DK_BOOL] = "bool", [VL_API_DK_STRING] = "string", [VL_API_DK_FSTRING] = "string",
  };

  if (ref)
    return format (s, "vl_api_%s_t", df->types[ref - 1].name);

  return format (s, "%s", kind < ARRAY_LEN (base_names) ? base_names[kind] : "?");
}

u8 *
format_vl_api_desc_field_type (u8 *s, va_list *args)
{
  const vl_api_desc_file_t *df = va_arg (*args, const vl_api_desc_file_t *);
  const vl_api_desc_field_t *f = va_arg (*args, const vl_api_desc_field_t *);

  return desc_format_type (s, df, f->ref, f->kind);
}

u8 *
format_vl_api_desc_alias_type (u8 *s, va_list *args)
{
  const vl_api_desc_file_t *df = va_arg (*args, const vl_api_desc_file_t *);
  const vl_api_desc_type_t *t = va_arg (*args, const vl_api_desc_type_t *);

  return desc_format_type (s, df, t->alias_ref, t->base);
}

const vl_api_desc_msg_t *
vl_api_desc_find_msg (api_main_t *am, u32 msg_id)
{
  if (msg_id >= vec_len (am->desc_by_msg_id) || !am->desc_by_msg_id[msg_id].type)
    return 0;

  return &am->desc_by_msg_id[msg_id];
}

/* ---- .api.json rendering */

/* an object with the options */
static void
desc_add_options (clib_json_text_t *j, char *name, const vl_api_desc_option_t *o, u32 n)
{
  clib_json_add_object (j, name ? "%s" : 0, name);

  for (u32 i = 0; i < n; i++)
    if (o[i].value)
      clib_json_add_string (j, "%s", "%s", o[i].name, o[i].value);
    else
      clib_json_add_null (j, "%s", o[i].name);

  clib_json_parent (j);
}

static int
desc_add_field (clib_json_text_t *j, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		const vl_api_desc_field_t *f, int help)
{
  const char *description = help ? f->description : 0;

  if (clib_json_add_array (j, 0) < 0)
    return -1;

  clib_json_add_string (j, 0, "%U", format_vl_api_desc_field_type, df, f);
  clib_json_add_string (j, 0, "%s", f->name);

  if (f->flags & VL_API_DF_ARRAY)
    {
      clib_json_add_number (j, 0, f->length);

      if (f->flags & VL_API_DF_VLA)
	clib_json_add_string (j, 0, "%s", vl_api_desc_len_field_name (df, t, f));

      if (description)
	{
	  clib_json_add_object (j, 0);
	  clib_json_add_string (j, "description", "%s", description);
	  clib_json_parent (j);
	}
    }
  else if (f->default_kind != VL_API_DD_NONE || f->range ||
	   (f->flags & (VL_API_DF_TAGGED | VL_API_DF_CASE)) || description)
    {
      clib_json_add_object (j, 0);

      switch (f->default_kind)
	{
	case VL_API_DD_INT:
	  clib_json_add_number (j, "default", (f64) f->default_value.i);
	  break;
	case VL_API_DD_BOOL:
	  if (f->default_value.i)
	    clib_json_add_true (j, "default");
	  else
	    clib_json_add_false (j, "default");
	  break;
	case VL_API_DD_FLOAT:
	  clib_json_add_number (j, "default", f->default_value.f);
	  break;
	case VL_API_DD_STRING:
	  clib_json_add_string (j, "default", "%s", f->default_value.s);
	  break;
	}

      if (f->range && (f->range->flags & VL_API_DR_MIN))
	clib_json_add_number (j, "min", (f64) f->range->min);

      if (f->range && (f->range->flags & VL_API_DR_MAX))
	clib_json_add_number (j, "max", (f64) f->range->max);

      if (f->flags & VL_API_DF_TAGGED)
	clib_json_add_string (j, "discriminator", "%s",
			      vl_api_desc_fields (df, t)[f->related].name);

      if (f->flags & VL_API_DF_CASE)
	clib_json_add_string (j, "case", "%s", f->case_name);

      if (description)
	clib_json_add_string (j, "description", "%s", description);

      clib_json_parent (j);
    }

  clib_json_parent (j);
  return 0;
}

/* [name, fields..., {meta}] */
static int
desc_add_def (clib_json_text_t *j, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
	      int help)
{
  const char *brief = help ? t->brief : 0;

  if (clib_json_add_array (j, 0) < 0)
    return -1;

  clib_json_add_string (j, 0, "%s", t->name);

  for (u32 i = 0; i < t->n_fields; i++)
    desc_add_field (j, df, t, &vl_api_desc_fields (df, t)[i], help);

  if (t->kind == VL_API_DT_MESSAGE || t->n_options || brief)
    {
      clib_json_add_object (j, 0);
      if (t->kind == VL_API_DT_MESSAGE)
	clib_json_add_string (j, "crc", "0x%08x", t->crc);
      desc_add_options (j, "options", vl_api_desc_options (df, t), t->n_options);
      if (brief)
	clib_json_add_string (j, "brief", "%s", brief);
      clib_json_parent (j);
    }

  clib_json_parent (j);
  return 0;
}

/* [name, [id, value]..., {"enumtype": T}] */
static int
desc_add_enum (clib_json_text_t *j, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t)
{
  static const char *base_name[] = {
    [VL_API_DK_U8] = "u8",   [VL_API_DK_I8] = "i8",   [VL_API_DK_U16] = "u16",
    [VL_API_DK_I16] = "i16", [VL_API_DK_U32] = "u32", [VL_API_DK_I32] = "i32",
    [VL_API_DK_U64] = "u64", [VL_API_DK_I64] = "i64",
  };

  if (clib_json_add_array (j, 0) < 0)
    return -1;

  clib_json_add_string (j, 0, "%s", t->name);

  for (u32 i = 0; i < t->n_fields; i++)
    {
      clib_json_add_array (j, 0);
      clib_json_add_string (j, 0, "%s", vl_api_desc_values (df, t)[i].name);
      clib_json_add_number (j, 0, vl_api_desc_values (df, t)[i].value);
      clib_json_parent (j);
    }

  clib_json_add_object (j, 0);
  clib_json_add_string (j, "enumtype", "%s",
			t->base < ARRAY_LEN (base_name) && base_name[t->base] ? base_name[t->base] :
										"u32");
  clib_json_parent (j);
  clib_json_parent (j);
  return 0;
}

/* The part of a file which is rendered */
typedef struct
{
  /* the types and the messages which are in it, by their index, 0 for all */
  u8 *types;
  u8 *msgs;
  /* the only service, 0 for all */
  const vl_api_desc_type_t *request;
  int help; /* with the summaries and the descriptions of the comments */
} desc_select_t;

static int
desc_selected (const u8 *selected, u32 i)
{
  return !selected || selected[i];
}

/* selects the enum which has the value of the name, the arm of a tagged union
 * names it, the tag may be outside of the selected types */
static void
desc_select_enum_of (const vl_api_desc_file_t *f, desc_select_t *sel, const char *name)
{
  for (u32 i = 0; i < f->n_types; i++)
    {
      const vl_api_desc_type_t *t = &f->types[i];

      if (t->kind != VL_API_DT_ENUM)
	continue;

      for (u32 k = 0; k < t->n_fields; k++)
	if (!strcmp (vl_api_desc_values (f, t)[k].name, name))
	  {
	    sel->types[i] = 1;
	    return;
	  }
    }
}

/* selects the types which the fields of a message, a typedef or a union use, and
 * the type which an alias stands for */
static void
desc_select_refs (const vl_api_desc_file_t *f, desc_select_t *sel, const vl_api_desc_type_t *t)
{
  u32 n = 0;

  if (t->kind == VL_API_DT_MESSAGE || t->kind == VL_API_DT_TYPEDEF || t->kind == VL_API_DT_UNION)
    n = t->n_fields;

  for (u32 i = 0; i <= n; i++)
    {
      const vl_api_desc_type_t *r = 0;

      if (i < n)
	{
	  const vl_api_desc_field_t *field = &vl_api_desc_fields (f, t)[i];

	  if (field->flags & VL_API_DF_CASE)
	    desc_select_enum_of (f, sel, field->case_name);

	  r = vl_api_desc_ref (f, field);
	}
      else if (t->kind == VL_API_DT_ALIAS && t->alias_ref)
	r = &f->types[t->alias_ref - 1];

      if (r && !sel->types[r - f->types])
	{
	  sel->types[r - f->types] = 1;
	  desc_select_refs (f, sel, r);
	}
    }
}

static void
desc_select_msg (const vl_api_desc_file_t *f, desc_select_t *sel, const vl_api_desc_type_t *m)
{
  if (!m)
    return;

  sel->msgs[m - f->msgs] = 1;
  desc_select_refs (f, sel, m);
}

static int
desc_schema_to_json (const vl_api_desc_file_t *f, const desc_select_t *sel, clib_json_text_t *j)
{
  u32 i;

  clib_json_init (j);

  if (clib_json_add_object (j, 0) < 0)
    return -1;

  clib_json_add_string (j, "module", "%s", f->module);

  /* typedefs, messages, unions, enums, enumflags, services, options,
   * aliases, ... in the order of the .api.json files */
  clib_json_add_array (j, "types");

  for (i = 0; i < f->n_types; i++)
    if (f->types[i].kind == VL_API_DT_TYPEDEF && desc_selected (sel->types, i))
      desc_add_def (j, f, &f->types[i], sel->help);

  clib_json_parent (j);

  clib_json_add_array (j, "messages");

  for (i = 0; i < f->n_msgs; i++)
    if (desc_selected (sel->msgs, i))
      desc_add_def (j, f, &f->msgs[i], sel->help);

  clib_json_parent (j);

  clib_json_add_array (j, "unions");

  for (i = 0; i < f->n_types; i++)
    if (f->types[i].kind == VL_API_DT_UNION && desc_selected (sel->types, i))
      desc_add_def (j, f, &f->types[i], sel->help);

  clib_json_parent (j);

  clib_json_add_array (j, "enums");

  for (i = 0; i < f->n_types; i++)
    if (f->types[i].kind == VL_API_DT_ENUM && desc_selected (sel->types, i))
      desc_add_enum (j, f, &f->types[i]);

  clib_json_parent (j);

  clib_json_add_array (j, "enumflags");

  for (i = 0; i < f->n_types; i++)
    if (f->types[i].kind == VL_API_DT_ENUMFLAG && desc_selected (sel->types, i))
      desc_add_enum (j, f, &f->types[i]);

  clib_json_parent (j);

  clib_json_add_object (j, "services");

  for (i = 0; i < f->n_msgs; i++)
    {
      const vl_api_desc_type_t *m = &f->msgs[i];

      if (!(m->flags & VL_API_DTF_SERVICE) || (sel->request && m != sel->request))
	continue;

      clib_json_add_object (j, "%s", m->name);
      clib_json_add_string (j, "reply", "%s", m->reply ? vl_api_desc_reply (f, m)->name : "null");

      if (m->flags & VL_API_DTF_STREAM)
	clib_json_add_true (j, "stream");

      if (m->details)
	clib_json_add_string (j, "stream_msg", "%s", vl_api_desc_details (f, m)->name);

      clib_json_parent (j);
    }

  clib_json_parent (j);

  desc_add_options (j, "options", f->options, f->n_options);

  clib_json_add_object (j, "aliases");

  for (i = 0; i < f->n_types; i++)
    {
      const vl_api_desc_type_t *t = &f->types[i];

      if (t->kind != VL_API_DT_ALIAS || !desc_selected (sel->types, i))
	continue;

      /* an alias which is imported by more than one file is listed
       * more than once, the JSON has it once */
      if (clib_json_find_object_value_by_name (j, j->current_value, "%s", t->name) >= 0)
	continue;

      clib_json_add_object (j, "%s", t->name);
      clib_json_add_string (j, "type", "%U", format_vl_api_desc_alias_type, f, t);

      if (t->alias_length)
	clib_json_add_number (j, "length", t->alias_length);

      if (t->n_options)
	desc_add_options (j, "options", vl_api_desc_options (f, t), t->n_options);

      clib_json_parent (j);
    }

  clib_json_parent (j);

  clib_json_add_string (j, "vl_api_version", "0x%x", f->file_crc);
  clib_json_parent (j);
  return 0;
}

int
vl_api_desc_schema_to_json (const vl_api_desc_file_t *f, clib_json_text_t *j)
{
  desc_select_t sel = {};

  return desc_schema_to_json (f, &sel, j);
}

int
vl_api_desc_msg_schema_to_json (const vl_api_desc_file_t *f, const vl_api_desc_type_t *msg,
				int help, clib_json_text_t *j)
{
  desc_select_t sel = {
    .request = msg,
    .help = help,
  };
  int rv;

  vec_validate (sel.types, f->n_types);
  vec_validate (sel.msgs, f->n_msgs);
  desc_select_msg (f, &sel, msg);
  desc_select_msg (f, &sel, msg->reply ? vl_api_desc_reply (f, msg) : 0);
  desc_select_msg (f, &sel, msg->details ? vl_api_desc_details (f, msg) : 0);
  rv = desc_schema_to_json (f, &sel, j);

  vec_free (sel.types);
  vec_free (sel.msgs);
  return rv;
}
