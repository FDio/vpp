/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* binary-api: calls the binary API from the CLI. The messages and their fields are
 * known from the API descriptors, so there is nothing per plugin. The fields
 * are the arguments of the command, a struct is a group of them, the ones which
 * are not given get a default value. */

#include <errno.h>
#include <vlib/vlib.h>
#include <vlib/cli_decl.h>
#include <vlibapi/api.h>
#include <vlibapi/api_desc.h>
#include <vlibapi/memclnt.api_types.h>
#include <vlib/api/api.h>
#include <vpp/app/version.h>

#define BAPI_TIMEOUT 5.0
/* the group of the fields which have no arguments, see cli_value_t.group */
#define BAPI_NO_GROUP ((u32) ~0)

typedef struct
{
  u16 id;
  void *handler;
} bapi_saved_handler_t;

typedef struct
{
  cli_arg_t *args;
  char *help;
} bapi_msg_args_t;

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
} bapi_arg_info_t;

typedef struct
{
  /* handle of the in-process client, ~0 until it is created */
  u32 client_index;
  u32 context;

  /* request in progress */
  u8 active;
  u8 done;
  /* the CLI process which waits for the reply */
  u32 process_index;
  u8 is_dump;
  u16 reply_id;
  u32 ping_reply_id;
  /* the text of the replies */
  u8 *replies;
  bapi_saved_handler_t *saved;
  /* what the arguments of the commands are, by the pointer of the argument */
  uword *info_by_arg;
  /* the arguments of the messages which were used, by the value of their name */
  uword *msg_by_value;
} bapi_test_main_t;

/* a message which is made from the arguments */
typedef struct
{
  cli_ctx_t *ctx;
  u8 *msg;
  u8 *error;
} bapi_build_t;

static bapi_test_main_t bapi_test_main = {
  .client_index = ~0,
};

static int
bapi_is_header_field (const char *name)
{
  return !strcmp (name, "_vl_msg_id") || !strcmp (name, "client_index") ||
	 !strcmp (name, "context");
}

static const vl_api_desc_field_t *
bapi_field (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t, const char *name)
{
  for (u32 i = 0; i < t->n_fields; i++)
    if (!strcmp (vl_api_desc_fields (df, t)[i].name, name))
      return &vl_api_desc_fields (df, t)[i];

  return 0;
}

static const vl_api_desc_msg_t *
bapi_find_msg (api_main_t *am, const char *name, u32 *id)
{
  for (u32 i = 0; i < vec_len (am->desc_by_msg_id); i++)
    {
      const vl_api_desc_msg_t *d = &am->desc_by_msg_id[i];

      if (d->type && !strcmp (d->type->name, name))
	{
	  *id = i;
	  return d;
	}
    }

  return 0;
}

/* The type which an alias of a type stands for, t itself if it is not one */
static const vl_api_desc_type_t *
bapi_underlying (const vl_api_desc_file_t *df, const vl_api_desc_type_t *t)
{
  while (t && t->kind == VL_API_DT_ALIAS && !t->alias_length && t->alias_ref)
    t = &df->types[t->alias_ref - 1];

  return t;
}

static int
bapi_is_struct (const vl_api_desc_type_t *t)
{
  return t && (t->kind == VL_API_DT_TYPEDEF || t->kind == VL_API_DT_UNION);
}

/* A string or an array of bytes, which is one value */
static int
bapi_is_bytes (const vl_api_desc_field_t *f)
{
  return (f->flags & VL_API_DF_ARRAY) &&
	 ((f->flags & VL_API_DF_MODERN_VLA) || f->kind == VL_API_DK_FSTRING ||
	  vl_api_desc_field_is_u8 (f));
}

/* ---- the in-process client */

static void
bapi_register_client (api_main_t *am, bapi_test_main_t *bm)
{
  vl_api_registration_t **regpp, *regp;
  void *oldheap;

  if (bm->client_index != ~0)
    return;

  pool_get (am->vl_clients, regpp);
  oldheap = vl_msg_push_heap ();
  *regpp = clib_mem_alloc (sizeof (vl_api_registration_t));
  regp = *regpp;
  clib_memset (regp, 0, sizeof (*regp));
  regp->registration_type = REGISTRATION_TYPE_SHMEM;
  regp->vl_api_registration_pool_index = regpp - am->vl_clients;
  regp->vlib_rp = am->vlib_rp;
  regp->shmem_hdr = am->shmem_hdr;
  /* the replies are sent to the queue of VPP, where they are handled */
  regp->vl_input_queue = am->shmem_hdr->vl_input_queue;
  regp->name = format (0, "binary-api");
  vec_add1 (regp->name, 0);
  vl_msg_pop_heap (oldheap);

  bm->client_index = vl_msg_api_handle_from_index_and_epoch (regp->vl_api_registration_pool_index,
							     am->shmem_hdr->application_restarts);
}

static void
bapi_done (bapi_test_main_t *bm)
{
  bm->done = 1;
  vlib_process_signal_event (vlib_get_main (), bm->process_index, 1, 0);
}

static void
bapi_reply_handler (void *mp)
{
  bapi_test_main_t *bm = &bapi_test_main;
  api_main_t *am = vlibapi_get_main ();
  u16 raw = *(u16 *) mp, id = clib_net_to_host_u16 (raw);
  vl_api_msg_data_t *m = vl_api_get_msg_data (am, id);
  const vl_api_desc_msg_t *d;
  const vl_api_desc_field_t *cf;
  u8 *copy = 0;

  /* messages which are converted to host byte order before the handler
   * have the message id in host byte order */
  if (!m || m->is_autoendian)
    {
      id = raw;
      m = vl_api_get_msg_data (am, id);
    }

  if (bm->active && bm->is_dump && m && id == bm->ping_reply_id)
    {
      u32 ctx = ((vl_api_control_ping_reply_t *) mp)->context;

      if (!m->is_autoendian)
	ctx = clib_net_to_host_u32 (ctx);

      if (ctx == bm->context)
	bapi_done (bm);

      return;
    }

  d = vl_api_desc_find_msg (am, id);
  if (!bm->active || !m || !d)
    return;

  vec_add (copy, mp, vl_msg_api_get_msg_length (mp));

  if (!m->is_autoendian)
    vl_api_msg_endian (am, id, copy, 0 /* to host */);

  cf = bapi_field (d->file, d->type, "context");
  if (cf)
    {
      u32 ctx;

      memcpy (&ctx, copy + cf->offset, sizeof (ctx));

      if (ctx != bm->context)
	{
	  vec_free (copy);
	  return;
	}
    }

  if (vec_len (bm->replies))
    vec_add1 (bm->replies, '\n');

  bm->replies = vl_api_desc_msg_format (bm->replies, d, copy);

  if (id == bm->reply_id && !bm->is_dump)
    bapi_done (bm);

  vec_free (copy);
}

static void
bapi_hook (api_main_t *am, bapi_test_main_t *bm, u16 id)
{
  vl_api_msg_data_t *m = vl_api_get_msg_data (am, id);
  bapi_saved_handler_t s = {
    .id = id,
  };

  if (!m)
    return;

  s.handler = m->handler;
  vec_add1 (bm->saved, s);
  m->handler = bapi_reply_handler;
}

static void
bapi_unhook (api_main_t *am, bapi_test_main_t *bm)
{
  bapi_saved_handler_t *s;

  vec_foreach (s, bm->saved)
    {
      vl_api_msg_data_t *m = vl_api_get_msg_data (am, s->id);

      if (m)
	m->handler = s->handler;
    }
  vec_reset_length (bm->saved);
}

/* sends a message, msg is in host byte order */
static void
bapi_send (api_main_t *am, bapi_test_main_t *bm, u16 id, u8 *msg, const vl_api_desc_msg_t *d)
{
  vl_api_msg_data_t *m = vl_api_get_msg_data (am, id);
  const vl_api_desc_field_t *f;
  void *mp;

  f = bapi_field (d->file, d->type, "_vl_msg_id");
  memcpy (msg + f->offset, &id, sizeof (id));

  f = bapi_field (d->file, d->type, "client_index");
  if (f)
    memcpy (msg + f->offset, &bm->client_index, sizeof (bm->client_index));

  f = bapi_field (d->file, d->type, "context");
  if (f)
    memcpy (msg + f->offset, &bm->context, sizeof (bm->context));

  mp = vl_msg_api_alloc_as_if_client (vec_len (msg));
  clib_memcpy (mp, msg, vec_len (msg));

  if (m)
    vl_api_msg_endian (am, id, mp, 1 /* to network */);

  vl_msg_api_send_shmem (am->shmem_hdr->vl_input_queue, (u8 *) &mp);
}

static void
bapi_send_ping (api_main_t *am, bapi_test_main_t *bm, u16 id)
{
  vl_api_control_ping_t *mp = vl_msg_api_alloc_as_if_client (sizeof (*mp));

  clib_memset (mp, 0, sizeof (*mp));
  mp->_vl_msg_id = clib_host_to_net_u16 (id);
  mp->client_index = bm->client_index;
  mp->context = clib_host_to_net_u32 (bm->context);
  vl_msg_api_send_shmem (am->shmem_hdr->vl_input_queue, (u8 *) &mp);
}

/* ---- the message, from the values of the arguments */

static void
bapi_store (u8 *p, u32 size, u64 value)
{
  clib_memcpy (p, &value, size);
}

/* the indices of the values of the arguments of a field in a group */
static u32 *
bapi_find_values (bapi_build_t *b, const vl_api_desc_field_t *f, u32 group)
{
  u32 *found = 0;
  cli_value_t *v;

  vec_foreach (v, b->ctx->values)
    if (v->group == group)
      {
	uword *p = hash_get (bapi_test_main.info_by_arg, v->arg);

	if (p && ((bapi_arg_info_t *) p[0])->f == f)
	  vec_add1 (found, v - b->ctx->values);
      }

  return found;
}

static const bapi_arg_info_t *
bapi_arg_info (const cli_arg_t *a)
{
  /* coverity[dereference] - every argument which gets here has its info */
  return (bapi_arg_info_t *) hash_get (bapi_test_main.info_by_arg, a)[0];
}

/* writes a value, which is not a group, to p */
static void
bapi_write_value (u8 *p, const vl_api_desc_field_t *f, const cli_value_t *v)
{
  const bapi_arg_info_t *info = bapi_arg_info (v->arg);

  if (info->type)
    clib_memcpy (p, v->str, info->type->size);
  else if (info->is_bytes)
    clib_memcpy (p, v->str, vec_len (v->str));
  else if (f->kind == VL_API_DK_BOOL || f->kind == VL_API_DK_ENUM)
    bapi_store (p, f->size, v->index);
  else if (f->kind == VL_API_DK_F64)
    clib_memcpy (p, &v->f64, sizeof (v->f64));
  else
    bapi_store (p, f->size, v->u64);
}

/* writes the default of a scalar field, or of an element of an array, to p,
 * which is zeroed */
static void
bapi_write_default (u8 *p, const vl_api_desc_file_t *df, const vl_api_desc_field_t *f)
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
	      bapi_store (p, f->size, vl_api_desc_values (df, r)[i].value);
	}
      else if (f->kind == VL_API_DK_F64)
	clib_memcpy (p, &d, sizeof (d));
      else if (f->default_kind == VL_API_DD_FLOAT)
	bapi_store (p, f->size, (i64) d);
      else
	bapi_store (p, f->size, f->default_value.i);

      return;
    }

  if (f->kind != VL_API_DK_ENUM || !r->n_fields)
    return;

  /* the value 0, the first one if the enum does not have it */
  e = vl_api_desc_values (df, r);

  for (u32 i = 0; i < r->n_fields; i++)
    if (e[i].value == 0)
      return;

  bapi_store (p, f->size, e[0].value);
}

/* Appends a variable length array of n elements, which is the end of the message,
 * and sets the field which has its length. Returns the offset of the array. */
static u32
bapi_add_array (bapi_build_t *b, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		const vl_api_desc_field_t *f, u32 off, u32 n)
{
  const vl_api_desc_field_t *len = &vl_api_desc_fields (df, t)[f->related];
  u32 at = vec_len (b->msg);

  if (len->size < sizeof (n) && n >> (8 * len->size))
    b->error = format (0, "'%s' has too many values", f->name);

  bapi_store (b->msg + off + len->offset, len->size, n);

  if (n)
    vec_validate (b->msg, at + n * f->size - 1);

  return at;
}

/* writes a string or an array of bytes */
static void
bapi_write_bytes (bapi_build_t *b, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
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
      u32 at = bapi_add_array (b, df, t, f, off, n);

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
bapi_write_tag (bapi_build_t *b, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		const vl_api_desc_field_t *f, const vl_api_desc_type_t *u, u32 off, u32 union_group,
		u32 group)
{
  const vl_api_desc_field_t *tag = &vl_api_desc_fields (df, t)[f->related];

  for (u32 i = 0; i < u->n_fields; i++)
    {
      const vl_api_desc_field_t *m = &vl_api_desc_fields (df, u)[i];
      u32 *found = bapi_find_values (b, m, union_group);
      u32 *typed = bapi_find_values (b, tag, group);
      u8 *p = b->msg + off + tag->offset;

      if (vec_len (found) && (m->flags & VL_API_DF_CASE))
	{
	  if (vec_len (typed) && memcmp (p, &m->case_value, tag->size))
	    b->error = format (0, "'%s' needs '%s %s'", m->name, tag->name, m->case_name);

	  bapi_store (p, tag->size, m->case_value);
	}

      vec_free (found);
      vec_free (typed);
    }
}

/* Writes the fields of a message, a typedef or a union at off. Their values are
 * the ones of the arguments of the group, BAPI_NO_GROUP if there are none and
 * only the defaults are written. */
static void
bapi_write_fields (bapi_build_t *b, const vl_api_desc_file_t *df, const vl_api_desc_type_t *t,
		   u32 off, u32 group)
{
  const vl_api_desc_field_t *member = 0;

  for (u32 i = 0; i < t->n_fields && !b->error; i++)
    {
      const vl_api_desc_field_t *f = &vl_api_desc_fields (df, t)[i];
      const vl_api_desc_type_t *sub = bapi_underlying (df, vl_api_desc_ref (df, f));
      u32 foff = off + f->offset, *values;

      if ((f->flags & VL_API_DF_LENGTH) ||
	  (t->kind == VL_API_DT_MESSAGE && bapi_is_header_field (f->name)))
	continue;

      values = bapi_find_values (b, f, group);

      if (t->kind == VL_API_DT_UNION)
	{
	  /* only the member which was given is written */
	  if (!vec_len (values))
	    continue;

	  if (member)
	    b->error = format (0, "'%s' and '%s' can not both be given", member->name, f->name);

	  member = f;
	}

      if (bapi_is_bytes (f))
	bapi_write_bytes (b, df, t, f, off, values);
      else if (f->flags & VL_API_DF_ARRAY)
	{
	  u32 n = vec_len (values), k = 0, base = foff, total = f->length;

	  if (f->flags & VL_API_DF_VLA)
	    {
	      base = bapi_add_array (b, df, t, f, off, n);
	      total = n;
	    }
	  else if (n > total)
	    b->error = format (0, "'%s' has at most %u values", f->name, total);

	  for (u32 j = 0; j < vec_len (values) && !b->error; j++)
	    {
	      const cli_value_t *v = &b->ctx->values[values[j]];

	      if (v->arg->kind == CLI_K_GROUP)
		bapi_write_fields (b, df, sub, base + k++ * f->size, values[j] + 1);
	      else
		bapi_write_value (b->msg + base + k++ * f->size, f, v);
	    }

	  for (; k < total && !b->error; k++)
	    if (bapi_is_struct (sub))
	      bapi_write_fields (b, df, sub, base + k * f->size, BAPI_NO_GROUP);
	    else
	      bapi_write_default (b->msg + base + k * f->size, df, f);
	}
      else if (vec_len (values) && b->ctx->values[values[0]].arg->kind != CLI_K_GROUP)
	{
	  bapi_write_value (b->msg + foff, f, &b->ctx->values[values[0]]);
	}
      else if (bapi_is_struct (sub))
	{
	  u32 g = vec_len (values) ? values[0] + 1 : BAPI_NO_GROUP;

	  bapi_write_fields (b, df, sub, foff, g);

	  if (g != BAPI_NO_GROUP && (f->flags & VL_API_DF_TAGGED))
	    bapi_write_tag (b, df, t, f, sub, off, g, group);
	}
      else
	bapi_write_default (b->msg + foff, df, f);

      vec_free (values);
    }
}

/* ---- the commands, one per request message, from the descriptors */

static u8 *
bapi_parse_signed (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  const bapi_arg_info_t *info = bapi_arg_info (a);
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

CLIB_CLI_TYPE (bapi_type_signed, static) = {
  .name = "number",
  .help = "integer",
  .parse = bapi_parse_signed,
};

/* the parse of the CLI types of the API types which have the "text" option */
static u8 *
bapi_parse_text (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  const bapi_arg_info_t *info = bapi_arg_info (a);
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
bapi_choices (const vl_api_desc_file_t *df, const vl_api_desc_type_t *r)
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
bapi_field_help (const vl_api_desc_file_t *df, const vl_api_desc_field_t *f)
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
bapi_set_api_type (const vl_api_desc_file_t *df, const vl_api_desc_type_t *r, cli_arg_t *a,
		   bapi_arg_info_t *info)
{
  cli_type_t *text;

  if (!r->formats[VL_API_DS_TEXT])
    return 0;

  /* one per argument, the usage shows it by the name of the API type */
  text = clib_mem_alloc (sizeof (*text));
  *text = (cli_type_t) {
    .name = r->name,
    .owns_str = 1,
    .parse = bapi_parse_text,
  };
  a->type = text;
  info->df = df;
  info->type = r;
  return 1;
}

/* sets the CLI type of an argument which is a number or a name */
static void
bapi_set_scalar_type (const vl_api_desc_file_t *df, const vl_api_desc_field_t *f, cli_arg_t *a)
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
      a->choices = bapi_choices (df, r);
      break;
    case VL_API_DK_ENUMFLAG:
      a->type = &cli_type_flags;
      a->choices = bapi_choices (df, r);
      break;
    default:
      /* the signed integers */
      a->type = &bapi_type_signed;
      break;
    }

  /* the options "min" and "max", bapi_parse_signed takes them from the field */
  if (f->range && a->type != &bapi_type_signed)
    vl_api_desc_field_limits (f, &a->min, &a->max);
}

/* The arguments of the fields of a message, a typedef or a union */
static cli_arg_t *
bapi_build_args (const vl_api_desc_file_t *df, bapi_test_main_t *bm, const vl_api_desc_type_t *t)
{
  cli_arg_t *args = clib_mem_alloc ((t->n_fields + 1) * sizeof (*args));
  u32 n = 0;

  clib_memset (args, 0, (t->n_fields + 1) * sizeof (*args));

  /* a command has at most 64 arguments */
  for (u32 i = 0; i < t->n_fields && n < 64; i++)
    {
      const vl_api_desc_field_t *f = &vl_api_desc_fields (df, t)[i];
      const vl_api_desc_type_t *r = vl_api_desc_ref (df, f);
      const vl_api_desc_type_t *sub = bapi_underlying (df, r);
      cli_arg_t *a = &args[n];
      bapi_arg_info_t *info;

      if ((f->flags & VL_API_DF_LENGTH) ||
	  (t->kind == VL_API_DT_MESSAGE && bapi_is_header_field (f->name)))
	continue;

      info = clib_mem_alloc (sizeof (*info));
      *info = (bapi_arg_info_t) {
	.f = f,
      };
      *a = (cli_arg_t) {
	.kind = CLI_K_KEYWORD,
	.name = f->name,
	.flags = CLI_F_OPTIONAL,
	.help = bapi_field_help (df, f),
      };

      if ((f->flags & VL_API_DF_ARRAY) && !bapi_is_bytes (f))
	a->flags |= CLI_F_REPEAT;

      if (bapi_is_bytes (f))
	{
	  if (vl_api_desc_field_is_u8 (f))
	    {
	      a->type = &cli_type_hex;
	      a->max = (f->flags & VL_API_DF_VLA) ? 0 : f->length;
	    }
	  else
	    a->type = &cli_type_string;
	}
      else if (r && bapi_set_api_type (df, r, a, info))
	;
      else if (bapi_is_struct (sub))
	{
	  a->kind = CLI_K_GROUP;
	  a->children = bapi_build_args (df, bm, sub);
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
	bapi_set_scalar_type (df, f, a);

      hash_set (bm->info_by_arg, a, info);
      n++;
    }

  return args;
}

static clib_error_t *
bapi_execute (vlib_main_t *vm, const vl_api_desc_msg_t *dm, u32 id, u8 *msg)
{
  bapi_test_main_t *bm = &bapi_test_main;
  api_main_t *am = vlibapi_get_main ();
  const vl_api_desc_file_t *df = dm->file;
  const vl_api_desc_type_t *d = dm->type;
  const vl_api_desc_type_t *reply, *stream_msg;
  u32 ping_id, ping_reply_id, base = id - d->id, rid;
  int is_stream;
  f64 deadline;

  reply = vl_api_desc_reply (df, d);
  stream_msg = vl_api_desc_details (df, d);
  is_stream = !!(d->flags & VL_API_DTF_STREAM);

  /* what ends the request */
  if (!reply || !bapi_find_msg (am, reply->name, &rid))
    return clib_error_return (0, "'%s' has no reply", d->name);

  bm->reply_id = rid;
  bm->is_dump = is_stream && !stream_msg;
  ping_id = vl_msg_api_get_msg_index ((u8 *) VL_API_CONTROL_PING_CRC);
  ping_reply_id = vl_msg_api_get_msg_index ((u8 *) VL_API_CONTROL_PING_REPLY_CRC);
  if (bm->is_dump && (ping_id == (u16) ~0 || ping_reply_id == (u16) ~0))
    return clib_error_return (0, "control_ping is not available");

  bm->ping_reply_id = bm->is_dump ? ping_reply_id : ~0;

  bapi_register_client (am, bm);
  bm->context++;
  vec_reset_length (bm->replies);
  bm->done = 0;
  bm->process_index = vlib_get_current_process_node_index (vm);
  bm->active = 1;

  bapi_hook (am, bm, bm->reply_id);

  if (stream_msg)
    {
      u32 sid;

      if (bapi_find_msg (am, stream_msg->name, &sid))
	bapi_hook (am, bm, sid);
    }

  /* the details messages of a dump are the reply of the service, the end
   * is the reply of the control ping */
  if (bm->is_dump)
    bapi_hook (am, bm, ping_reply_id);

  bapi_send (am, bm, base + d->id, msg, dm);

  if (bm->is_dump)
    bapi_send_ping (am, bm, ping_id);

  deadline = vlib_time_now (vm) + BAPI_TIMEOUT;
  while (!bm->done && vlib_time_now (vm) < deadline)
    {
      vlib_process_wait_for_event_or_clock (vm, deadline - vlib_time_now (vm));
      vlib_process_get_events (vm, 0);
    }

  bapi_unhook (am, bm);
  bm->active = 0;

  if (vec_len (bm->replies))
    vlib_cli_output (vm, "%v", bm->replies);

  if (!bm->done)
    vlib_cli_output (vm, "no reply in %.0f seconds", BAPI_TIMEOUT);

  return 0;
}

static const vl_api_desc_type_t *
bapi_request (u32 value, const vl_api_desc_file_t **df)
{
  *df = vlibapi_get_main ()->desc_files[value >> 16];
  return &(*df)->msgs[value & 0xffff];
}

static clib_error_t *
bapi_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  bapi_test_main_t *bm = &bapi_test_main;
  api_main_t *am = vlibapi_get_main ();
  const vl_api_desc_file_t *df;
  const vl_api_desc_type_t *d = bapi_request (cli_get (ctx, "message")->index, &df);
  const vl_api_desc_msg_t *dm;
  bapi_build_t b = {
    .ctx = ctx,
  };
  clib_error_t *err;
  u32 id;

  /* the replies are text, there is nothing for the filters of structured output,
   * so the request is not sent when one of them is asked for */
  err = cli_check_output (ctx);
  if (err)
    return err;

  /* the API process runs the command for the CLI messages, it also delivers the
   * reply, so there is no way to wait for it */
  if (vlib_get_current_process_node_index (vm) ==
      vlib_get_node_by_name (vm, (u8 *) "api-rx-from-ring")->index)
    return clib_error_return (0, "not supported");

  if (!am->shmem_hdr)
    return clib_error_return (0, "the shared memory API is not enabled");

  if (bm->active)
    return clib_error_return (0, "a request is in progress");

  dm = bapi_find_msg (am, d->name, &id);
  if (!dm || dm->type != d)
    return clib_error_return (0, "'%s' has no message id", d->name);

  vec_validate (b.msg, d->size - 1);
  bapi_write_fields (&b, df, d, 0, 0);

  if (b.error)
    err = clib_error_return (0, "%v", b.error);
  else
    err = bapi_execute (vm, dm, id, b.msg);

  vec_free (b.error);
  vec_free (b.msg);
  return err;
}

/* what the message does and what answers it */
static char *
bapi_long_help (const vl_api_desc_file_t *df, const vl_api_desc_type_t *d)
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

/* The arguments of a request message are made when it is first used, the
 * descriptors of every file are there by then, whenever they were added. */
static const cli_arg_t *
bapi_request_args (const cli_arg_t *a __clib_unused, const cli_value_t *v, const char **help)
{
  bapi_test_main_t *bm = &bapi_test_main;
  const vl_api_desc_file_t *df;
  const vl_api_desc_type_t *d;
  bapi_msg_args_t *m;
  uword *p;

  if (!bm->info_by_arg)
    {
      bm->info_by_arg = hash_create (0, sizeof (uword));
      bm->msg_by_value = hash_create (0, sizeof (uword));
    }

  p = hash_get (bm->msg_by_value, v->index);

  if (p)
    m = (bapi_msg_args_t *) p[0];
  else
    {
      d = bapi_request (v->index, &df);
      m = clib_mem_alloc (sizeof (*m));
      m->help = bapi_long_help (df, d);
      m->args = bapi_build_args (df, bm, d);
      hash_set (bm->msg_by_value, v->index, (uword) m);
    }

  if (help)
    *help = m->help;

  return m->args;
}

/* The names of the request messages, the value of one is the index of its file
 * and its index in the file */
static const char *
bapi_next_request (const cli_arg_t *a __clib_unused, u32 *iter, u32 *value,
		   const char **help __clib_unused)
{
  api_main_t *am = vlibapi_get_main ();

  for (u32 i = *iter >> 16, k = *iter & 0xffff; i < vec_len (am->desc_files); i++, k = 0)
    for (; k < am->desc_files[i]->n_msgs; k++)
      if (am->desc_files[i]->msgs[k].flags & VL_API_DTF_SERVICE)
	{
	  *value = i << 16 | k;
	  *iter = *value + 1;
	  return am->desc_files[i]->msgs[k].name;
	}

  return 0;
}

CLIB_CLI_TYPE (bapi_type_request, static) = {
  .name = "request",
  .help = "the name of an API request message",
  .usage = "<message> [<field> <value> ...]",
  .next_name = bapi_next_request,
  .parse = cli_names_parse,
  .complete = cli_names_complete,
  .next_args = bapi_request_args,
};

VLIB_CLI_COMMAND (bapi_command, static) = {
  .path = "binary-api",
  .short_help = "Send a binary API message and show the replies",
  .args = CLI_ARGS (CLI_VALUE ("message", bapi_type_request)),
  .handler = bapi_command_fn,
  .is_mp_safe = 1,
};
