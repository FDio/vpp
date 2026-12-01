/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* api_desc_cli.c: the command of a request message, from its API descriptor.
 * The fields are the arguments of the command, a struct is a group of them,
 * the ones which are not given get a default value. */

#include <errno.h>
#include <vppinfra/hash.h>
#include <vlibapi/api_desc_cli.h>

/* the group of the fields which have no arguments, see cli_value_t.group */
#define DCLI_NO_GROUP ((u32) ~0)

typedef struct
{
  cli_arg_t *args;
  char *help;
} dcli_msg_args_t;

/* what an argument is */
typedef struct
{
  const vl_api_desc_field_t *f;
  /* how the value is stored: as bytes, as the API type below, or else as the
   * kind of the field says */
  u8 is_bytes;
  /* the API type, whose "text" option says how the value is typed */
  const vl_api_desc_file_t *df;
  const vl_api_desc_type_t *type;
} dcli_arg_info_t;

/* a message which is made from the arguments */
typedef struct
{
  cli_ctx_t *ctx;
  u8 *msg;
  u8 *error;
} dcli_build_t;

typedef struct
{
  /* what the arguments of the commands are, by the pointer of the argument */
  uword *info_by_arg;
  /* the arguments of the messages which were used, by their type */
  uword *msg_by_type;
} dcli_main_t;

static dcli_main_t dcli_main;

static int
dcli_is_header_field (const char *name)
{
  return !strcmp (name, "_vl_msg_id") || !strcmp (name, "client_index") ||
	 !strcmp (name, "context");
}

const vl_api_desc_field_t *
vl_api_desc_find_field (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t, const char *name)
{
  for (u32 i = 0; i < t->n_fields; i++)
    if (!strcmp (vl_api_desc_fields (df, t)[i].name, name))
      return &vl_api_desc_fields (df, t)[i];

  return 0;
}

/* The type which an alias of a type stands for, t itself if it is not one */
static const vl_api_desc_type_t *
dcli_underlying (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t)
{
  while (t && t->kind == VL_API_DT_ALIAS && !t->alias_length && t->alias_ref)
    t = &df->types[t->alias_ref - 1];

  return t;
}

static int
dcli_is_struct (const vl_api_desc_type_t *t)
{
  return t && (t->kind == VL_API_DT_TYPEDEF || t->kind == VL_API_DT_UNION);
}

/* A string or an array of bytes, which is one value */
static int
dcli_is_bytes (const vl_api_desc_field_t *f)
{
  return (f->flags & VL_API_DF_ARRAY) &&
	 ((f->flags & VL_API_DF_MODERN_VLA) || f->kind == VL_API_DK_FSTRING ||
	  vl_api_desc_field_is_u8 (f));
}

/* ---- the message, from the values of the arguments */

static void
dcli_store (u8 *p, u32 size, u64 value)
{
  clib_memcpy (p, &value, size);
}

/* the indices of the values of the arguments of a field in a group */
static u32 *
dcli_find_values (dcli_build_t *b, const vl_api_desc_field_t *f, u32 group)
{
  u32 *found = 0;
  cli_value_t *v;

  vec_foreach (v, b->ctx->values)
    if (v->group == group)
      {
	uword *p = hash_get (dcli_main.info_by_arg, v->arg);

	if (p && ((dcli_arg_info_t *) p[0])->f == f)
	  vec_add1 (found, v - b->ctx->values);
      }

  return found;
}

static const dcli_arg_info_t *
dcli_arg_info (const cli_arg_t *a)
{
  /* coverity[dereference] - every argument which gets here has its info */
  return (dcli_arg_info_t *) hash_get (dcli_main.info_by_arg, a)[0];
}

/* writes a value, which is not a group, to p */
static void
dcli_write_value (u8 *p, const vl_api_desc_field_t *f, const cli_value_t *v)
{
  const dcli_arg_info_t *info = dcli_arg_info (v->arg);

  if (info->type)
    clib_memcpy (p, v->str, info->type->size);
  else if (info->is_bytes)
    clib_memcpy (p, v->str, vec_len (v->str));
  else if (f->kind == VL_API_DK_BOOL || f->kind == VL_API_DK_ENUM)
    dcli_store (p, f->size, v->index);
  else if (f->kind == VL_API_DK_F64)
    clib_memcpy (p, &v->f64, sizeof (v->f64));
  else
    dcli_store (p, f->size, v->u64);
}

/* writes the default of a scalar field, or of an element of an array, to p,
 * which is zeroed */
static void
dcli_write_default (u8 *p, const vl_api_desc_file_t *df, const vl_api_desc_field_t *f)
{
  const vl_api_desc_type_t *r = vl_api_desc_ref (df, f);
  const vl_api_desc_enum_val_t *e;

  if (!(f->flags & VL_API_DF_ARRAY) && f->default_kind != VL_API_DD_NONE)
    {
      f64 d = f->default_value.f;

      if (f->default_kind == VL_API_DD_INT || f->default_kind == VL_API_DD_BOOL)
	d = f->default_value.i;

      if (f->default_kind == VL_API_DD_STRING)
	{
	  /* the name of an enum value */
	  for (u32 i = 0; f->kind == VL_API_DK_ENUM && i < r->n_fields; i++)
	    if (!strcmp (vl_api_desc_values (df, r)[i].name, f->default_value.s))
	      dcli_store (p, f->size, vl_api_desc_values (df, r)[i].value);
	}
      else if (f->kind == VL_API_DK_F64)
	clib_memcpy (p, &d, sizeof (d));
      else if (f->default_kind == VL_API_DD_FLOAT)
	dcli_store (p, f->size, (i64) d);
      else
	dcli_store (p, f->size, f->default_value.i);

      return;
    }

  if (f->kind != VL_API_DK_ENUM || !r->n_fields)
    return;

  /* the value 0, the first one if the enum does not have it */
  e = vl_api_desc_values (df, r);

  for (u32 i = 0; i < r->n_fields; i++)
    if (e[i].value == 0)
      return;

  dcli_store (p, f->size, e[0].value);
}

/* Appends a variable length array of n elements, which is the end of the message,
 * and sets the field which has its length. Returns the offset of the array. */
static u32
dcli_add_array (dcli_build_t *b, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		const vl_api_desc_field_t *f, u32 off, u32 n)
{
  const vl_api_desc_field_t *len = &vl_api_desc_fields (df, t)[f->related];
  u32 at = vec_len (b->msg);

  if (len->size < sizeof (n) && n >> (8 * len->size))
    b->error = format (0, "'%s' has too many values", f->name);

  dcli_store (b->msg + off + len->offset, len->size, n);

  if (n)
    vec_validate (b->msg, at + n * f->size - 1);

  return at;
}

/* writes a string or an array of bytes */
static void
dcli_write_bytes (dcli_build_t *b, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		  const vl_api_desc_field_t *f, u32 off, const u32 *values)
{
  u32 foff = off + f->offset, n = 0, max;
  const u8 *s = 0;

  if (vec_len (values))
    {
      s = b->ctx->values[values[0]].str;
      n = vec_len (s);
    }
  else if (f->default_kind == VL_API_DD_STRING)
    {
      s = (const u8 *) f->default_value.s;
      n = strlen (f->default_value.s);
    }

  if (f->flags & VL_API_DF_MODERN_VLA)
    {
      /* the length of a string is always in network byte order */
      u32 be = clib_host_to_net_u32 (n);

      clib_memcpy (b->msg + foff, &be, sizeof (be));
      vec_add (b->msg, s, n);
      return;
    }

  if (f->flags & VL_API_DF_VLA)
    {
      u32 at = dcli_add_array (b, df, t, f, off, n);

      if (n)
	clib_memcpy (b->msg + at, s, n);

      return;
    }

  /* a fixed string ends with a zero */
  max = f->kind == VL_API_DK_FSTRING ? f->length - 1 : f->length;

  if (n > max)
    b->error = format (0, "'%s' is longer than %u bytes", f->name, max);
  else if (n)
    clib_memcpy (b->msg + foff, s, n);
}

/* The tag of a tagged union is the one of the member which was given. The group
 * of the union is union_group, the one of the union and its tag is group. */
static void
dcli_write_tag (dcli_build_t *b, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		const vl_api_desc_field_t *f, const vl_api_desc_type_t *u, u32 off, u32 union_group,
		u32 group)
{
  const vl_api_desc_field_t *tag = &vl_api_desc_fields (df, t)[f->related];

  for (u32 i = 0; i < u->n_fields; i++)
    {
      const vl_api_desc_field_t *m = &vl_api_desc_fields (df, u)[i];
      u32 *found = dcli_find_values (b, m, union_group);
      u32 *typed = dcli_find_values (b, tag, group);
      u8 *p = b->msg + off + tag->offset;

      if (vec_len (found) && (m->flags & VL_API_DF_CASE))
	{
	  if (vec_len (typed) && memcmp (p, &m->case_value, tag->size))
	    b->error = format (0, "'%s' needs '%s %s'", m->name, tag->name, m->case_name);

	  dcli_store (p, tag->size, m->case_value);
	}

      vec_free (found);
      vec_free (typed);
    }
}

/* Writes the fields of a message, a typedef or a union at off. Their values are
 * the ones of the arguments of the group, DCLI_NO_GROUP if there are none and
 * only the defaults are written. */
static void
dcli_write_fields (dcli_build_t *b, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		   u32 off, u32 group)
{
  const vl_api_desc_field_t *member = 0;

  for (u32 i = 0; i < t->n_fields && !b->error; i++)
    {
      const vl_api_desc_field_t *f = &vl_api_desc_fields (df, t)[i];
      const vl_api_desc_type_t *sub = dcli_underlying (df, vl_api_desc_ref (df, f));
      u32 foff = off + f->offset, *values;

      if ((f->flags & VL_API_DF_LENGTH) ||
	  (t->kind == VL_API_DT_MESSAGE && dcli_is_header_field (f->name)))
	continue;

      values = dcli_find_values (b, f, group);

      if (t->kind == VL_API_DT_UNION)
	{
	  /* only the member which was given is written */
	  if (!vec_len (values))
	    continue;

	  if (member)
	    b->error = format (0, "'%s' and '%s' can not both be given", member->name, f->name);

	  member = f;
	}

      if (dcli_is_bytes (f))
	dcli_write_bytes (b, df, t, f, off, values);
      else if (f->flags & VL_API_DF_ARRAY)
	{
	  u32 n = vec_len (values), k = 0, base = foff, total = f->length;

	  if (f->flags & VL_API_DF_VLA)
	    {
	      base = dcli_add_array (b, df, t, f, off, n);
	      total = n;
	    }
	  else if (n > total)
	    b->error = format (0, "'%s' has at most %u values", f->name, total);

	  for (u32 j = 0; j < vec_len (values) && !b->error; j++)
	    {
	      const cli_value_t *v = &b->ctx->values[values[j]];

	      if (v->arg->kind == CLI_K_GROUP)
		dcli_write_fields (b, df, sub, base + k++ * f->size, values[j] + 1);
	      else
		dcli_write_value (b->msg + base + k++ * f->size, f, v);
	    }

	  for (; k < total && !b->error; k++)
	    if (dcli_is_struct (sub))
	      dcli_write_fields (b, df, sub, base + k * f->size, DCLI_NO_GROUP);
	    else
	      dcli_write_default (b->msg + base + k * f->size, df, f);
	}
      else if (vec_len (values) && b->ctx->values[values[0]].arg->kind != CLI_K_GROUP)
	{
	  dcli_write_value (b->msg + foff, f, &b->ctx->values[values[0]]);
	}
      else if (dcli_is_struct (sub))
	{
	  u32 g = vec_len (values) ? values[0] + 1 : DCLI_NO_GROUP;

	  dcli_write_fields (b, df, sub, foff, g);

	  if (g != DCLI_NO_GROUP && (f->flags & VL_API_DF_TAGGED))
	    dcli_write_tag (b, df, t, f, sub, off, g, group);
	}
      else
	dcli_write_default (b->msg + foff, df, f);

      vec_free (values);
    }
}

static u8 *
dcli_parse_signed (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  const dcli_arg_info_t *info = dcli_arg_info (a);
  u8 *z = format (0, "%v%c", tok, 0), *err = 0;
  u64 min, max;
  i64 value;
  char *end;

  vl_api_desc_field_limits (info->f, &min, &max);
  errno = 0;
  value = strtoll ((char *) z, &end, 10);

  if (!vec_len (tok) || *end || errno || value > (i64) max || value < (i64) min)
    err = format (0, "'%v' is not a number from %lld to %lld", tok, min, max);
  else
    v->u64 = value;

  vec_free (z);
  return err;
}

CLIB_CLI_TYPE (dcli_type_signed, static) = {
  .name = "number",
  .help = "integer",
  .parse = dcli_parse_signed,
};

/* the parse of the CLI types of the API types which have the "text" option */
static u8 *
dcli_parse_text (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  const dcli_arg_info_t *info = dcli_arg_info (a);
  u8 *value = 0;

  vec_validate (value, info->type->size - 1);

  if (vl_api_desc_parse_string (info->df, info->type, value, tok, vec_len (tok), VL_API_DS_TEXT))
    {
      vec_free (value);
      return format (0, "'%v' is not a valid %s", tok, info->type->name);
    }

  v->str = value;
  return 0;
}

static const cli_choice_t *
dcli_choices (const vl_api_desc_file_t *df, const vl_api_desc_type_t *r)
{
  cli_choice_t *c = clib_mem_alloc ((r->n_fields + 1) * sizeof (*c));

  clib_memset (c, 0, (r->n_fields + 1) * sizeof (*c));

  for (u32 i = 0; i < r->n_fields; i++)
    {
      c[i].name = vl_api_desc_values (df, r)[i].name;
      c[i].value = vl_api_desc_values (df, r)[i].value;
    }

  return c;
}

/* the help of an argument: what the comment of the message says about the
 * field, and its type */
static char *
dcli_field_help (const vl_api_desc_file_t *df, const vl_api_desc_field_t *f)
{
  u8 *s = 0;

  if (f->description)
    s = format (s, "%s (%U)", f->description, format_vl_api_desc_field_type, df, f);
  else
    s = format (s, "%U", format_vl_api_desc_field_type, df, f);

  vec_add1 (s, 0);
  return (char *) s;
}

/* Sets the CLI type of an argument for an API type which has the "text" option,
 * the value is typed as the option says. Returns 0 if it does not have it. */
static int
dcli_set_api_type (const vl_api_desc_file_t *df, const vl_api_desc_type_t *r, cli_arg_t *a,
		   dcli_arg_info_t *info)
{
  cli_type_t *text;

  if (!r->formats[VL_API_DS_TEXT])
    return 0;

  /* one per argument, the usage shows it by the name of the API type */
  text = clib_mem_alloc (sizeof (*text));
  *text = (cli_type_t) {
    .name = r->name,
    .owns_str = 1,
    .parse = dcli_parse_text,
  };
  a->type = text;
  info->df = df;
  info->type = r;
  return 1;
}

/* sets the CLI type of an argument which is a number or a name */
static void
dcli_set_scalar_type (const vl_api_desc_file_t *df, const vl_api_desc_field_t *f, cli_arg_t *a)
{
  const vl_api_desc_type_t *r = vl_api_desc_ref (df, f);

  switch (f->kind)
    {
    case VL_API_DK_U8:
      a->type = &cli_type_u32;
      a->max = 0xff;
      break;
    case VL_API_DK_U16:
      a->type = &cli_type_u32;
      a->max = 0xffff;
      break;
    case VL_API_DK_U32:
      a->type = &cli_type_u32;
      break;
    case VL_API_DK_U64:
      a->type = &cli_type_u64;
      break;
    case VL_API_DK_F64:
      a->type = &cli_type_f64;
      break;
    case VL_API_DK_BOOL:
      a->type = &cli_type_bool;
      break;
    case VL_API_DK_ENUM:
      a->type = &cli_type_enum;
      a->choices = dcli_choices (df, r);
      break;
    case VL_API_DK_ENUMFLAG:
      a->type = &cli_type_flags;
      a->choices = dcli_choices (df, r);
      break;
    default:
      /* the signed integers */
      a->type = &dcli_type_signed;
      break;
    }

  /* the options "min" and "max", dcli_parse_signed takes them from the field */
  if (f->range && a->type != &dcli_type_signed)
    vl_api_desc_field_limits (f, &a->min, &a->max);
}

/* The arguments of the fields of a message, a typedef or a union */
static cli_arg_t *
dcli_build_args (const vl_api_desc_file_t *df, dcli_main_t *bm, const vl_api_desc_type_t *t)
{
  cli_arg_t *args = clib_mem_alloc ((t->n_fields + 1) * sizeof (*args));
  u32 n = 0;

  clib_memset (args, 0, (t->n_fields + 1) * sizeof (*args));

  /* a command has at most 64 arguments */
  for (u32 i = 0; i < t->n_fields && n < 64; i++)
    {
      const vl_api_desc_field_t *f = &vl_api_desc_fields (df, t)[i];
      const vl_api_desc_type_t *r = vl_api_desc_ref (df, f);
      const vl_api_desc_type_t *sub = dcli_underlying (df, r);
      cli_arg_t *a = &args[n];
      dcli_arg_info_t *info;

      if ((f->flags & VL_API_DF_LENGTH) ||
	  (t->kind == VL_API_DT_MESSAGE && dcli_is_header_field (f->name)))
	continue;

      info = clib_mem_alloc (sizeof (*info));
      *info = (dcli_arg_info_t) {
	.f = f,
      };
      *a = (cli_arg_t) {
	.kind = CLI_K_KEYWORD,
	.name = f->name,
	.flags = CLI_F_OPTIONAL,
	.help = dcli_field_help (df, f),
      };

      if ((f->flags & VL_API_DF_ARRAY) && !dcli_is_bytes (f))
	a->flags |= CLI_F_REPEAT;

      if (dcli_is_bytes (f))
	{
	  if (vl_api_desc_field_is_u8 (f))
	    {
	      a->type = &cli_type_hex;
	      a->max = (f->flags & VL_API_DF_VLA) ? 0 : f->length;
	    }
	  else
	    a->type = &cli_type_string;
	}
      else if (r && dcli_set_api_type (df, r, a, info))
	;
      else if (dcli_is_struct (sub))
	{
	  a->kind = CLI_K_GROUP;
	  a->children = dcli_build_args (df, bm, sub);
	}
      else if (f->kind == VL_API_DK_NAMED)
	{
	  /* an alias of an array of bytes which has no CLI type */
	  a->type = &cli_type_hex;
	  /* coverity[var_deref_op] - a named field always refers to its type */
	  a->max = r->size;
	  info->is_bytes = 1;
	}
      else
	dcli_set_scalar_type (df, f, a);

      hash_set (bm->info_by_arg, a, info);
      n++;
    }

  return args;
}

/* what the message does and what answers it */
static char *
dcli_long_help (const vl_api_desc_file_t *df, const vl_api_desc_type_t *d)
{
  u8 *s = 0;

  if (d->brief)
    s = format (s, "%s\n", d->brief);

  s = format (s, "reply: %s", d->reply ? vl_api_desc_reply (df, d)->name : "null");

  if (d->details)
    s = format (s, ", details: %s", vl_api_desc_details (df, d)->name);

  vec_add1 (s, 0);
  return (char *) s;
}

const cli_arg_t *
vl_api_desc_cli_args (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t, const char **help)
{
  dcli_main_t *bm = &dcli_main;
  dcli_msg_args_t *m;
  uword *p;

  if (!bm->info_by_arg)
    {
      bm->info_by_arg = hash_create (0, sizeof (uword));
      bm->msg_by_type = hash_create (0, sizeof (uword));
    }

  p = hash_get (bm->msg_by_type, pointer_to_uword (t));

  if (p)
    m = (dcli_msg_args_t *) p[0];
  else
    {
      m = clib_mem_alloc (sizeof (*m));
      m->help = dcli_long_help (df, t);
      m->args = dcli_build_args (df, bm, t);
      hash_set (bm->msg_by_type, pointer_to_uword (t), (uword) m);
    }

  if (help)
    *help = m->help;

  return m->args;
}

clib_error_t *
vl_api_desc_cli_msg (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t, cli_ctx_t *ctx,
		     u8 **msg)
{
  dcli_build_t b = {
    .ctx = ctx,
  };
  clib_error_t *err = 0;

  vec_validate (b.msg, t->size - 1);
  dcli_write_fields (&b, df, t, 0, 0);

  if (b.error)
    {
      err = clib_error_return (0, "%v", b.error);
      vec_free (b.error);
      vec_free (b.msg);
    }

  *msg = b.msg;
  return err;
}
