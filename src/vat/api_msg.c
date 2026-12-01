/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* api_msg.c: sends any request message of VPP. The names of the messages and
 * their descriptions come from VPP, see vlibapi/api_desc_cli.h for the
 * arguments of the commands. */

#include <vat/vat.h>
#include <vlibapi/api_desc_cli.h>
#include <vppinfra/json.h>
#include <vppinfra/lock.h>

/* the longest wait for the next reply */
#define VAT_API_MSG_TIMEOUT 1.0

typedef struct
{
  /* 0 until the message is first used */
  const vl_api_desc_file_t *file;
  const vl_api_desc_type_t *type;
} vat_api_msg_t;

typedef struct
{
  vat_api_msg_t *msgs;
  /* index in msgs */
  uword *msg_by_name;
  u32 context;
  volatile u32 n_received;

  /* the answer of get_api_msg_list and get_api_msg_json */
  u8 *description;
  i32 description_retval;

  /* the replies of the request in progress, the lock protects them as they can
   * be handled by the receive thread */
  clib_spinlock_t lock;
  u8 active;
  u8 end_is_ping;
  u16 end_id, details_id;
  vl_api_desc_msg_t end, details;
  u8 **replies;
  i32 retval;
} vat_api_msg_main_t;

static vat_api_msg_main_t vat_api_msg_main;

static void
vat_api_msg_set_field (const vl_api_desc_msg_t *m, u8 *msg, const char *name, const void *value,
		       u32 size)
{
  const vl_api_desc_field_t *f = vl_api_desc_find_field (m->file, m->type, name);

  if (f)
    clib_memcpy (msg + f->offset, value, size);
}

static u32
vat_api_msg_get_u32 (const vl_api_desc_msg_t *m, const void *msg, const char *name)
{
  const vl_api_desc_field_t *f = vl_api_desc_find_field (m->file, m->type, name);

  return f ? *(u32u *) ((u8 *) msg + f->offset) : 0;
}

/* Returns the handler which the message had, 0 if it had none. */
static void *
vat_api_msg_hook (u16 id, const char *name, void *handler)
{
  vl_api_msg_data_t *m = vl_api_get_msg_data (vlibapi_get_main (), id);
  void *old = m ? m->handler : 0;

  if (old)
    m->handler = handler;
  else
    vl_msg_api_config (&(vl_msg_api_msg_config_t) {
      .id = id,
      .name = (char *) name,
      .handler = handler,
      .is_mp_safe = 1,
    });

  return old;
}

/* A handler which had none before stays, so late replies are ignored */
static void
vat_api_msg_unhook (u16 id, void *old)
{
  if (old)
    vl_api_get_msg_data (vlibapi_get_main (), id)->handler = old;
}

static int
vat_api_msg_id (const char *name, u32 crc, u16 *id)
{
  u8 *s = format (0, "%s_%08x%c", name, crc, 0);
  u32 index = vl_msg_api_get_msg_index (s);

  vec_free (s);
  *id = index;
  return index == ~0 ? -1 : 0;
}

/* msg is in network byte order */
static void
vat_api_msg_send (vat_main_t *vam, const void *msg, u32 len)
{
  socket_client_main_t *scm = vam->socket_client_main;
  void *mp;

  if (scm && scm->socket_enable)
    {
      vec_validate (scm->socket_tx_buffer, len - 1);
      mp = vl_socket_client_msg_alloc (len);
      clib_memcpy (mp, msg, len);
      vl_socket_client_write ();
    }
  else
    {
      mp = vl_msg_api_alloc_as_if_client (len);
      clib_memcpy (mp, msg, len);
      vl_msg_api_send_shmem (vam->vl_input_queue, (u8 *) &mp);
    }
}

static int
vat_api_msg_wait (vat_main_t *vam)
{
  vat_api_msg_main_t *am = &vat_api_msg_main;
  socket_client_main_t *scm = vam->socket_client_main;
  f64 deadline = vat_time_now (vam) + VAT_API_MSG_TIMEOUT;
  u32 n_received = am->n_received;

  while (!vam->result_ready && vat_time_now (vam) < deadline)
    {
      if (scm && scm->socket_enable && vl_socket_client_read (5))
	break;

      if (n_received != am->n_received)
	{
	  n_received = am->n_received;
	  deadline = vat_time_now (vam) + VAT_API_MSG_TIMEOUT;
	}
    }

  return vam->result_ready ? 0 : -1;
}

/* Sends msg, which is in network byte order, and waits for the handler of the
 * reply to set the result */
int
vat_api_msg_send_and_wait (vat_main_t *vam, const void *msg, u32 len)
{
  vam->result_ready = 0;
  vat_api_msg_send (vam, msg, len);

  if (vat_api_msg_wait (vam))
    return -99;

  return vam->retval;
}

/* ---- the descriptions of the messages, from VPP */

/* the replies of get_api_msg_list and get_api_msg_json have the same layout */
static void
vat_api_msg_description_handler (vl_api_get_api_msg_json_reply_t *mp)
{
  vat_api_msg_main_t *am = &vat_api_msg_main;

  if (clib_net_to_host_u32 (mp->context) != am->context)
    return;

  am->description_retval = clib_net_to_host_u32 (mp->retval);
  vec_reset_length (am->description);
  vec_add (am->description, mp->json.buf, clib_net_to_host_u32 (mp->json.length));
  vat_main.result_ready = 1;
}

/* Sends a request for a description and parses the JSON which answers it */
static int
vat_api_msg_describe (vat_main_t *vam, const void *msg, u32 len, const char *reply_name,
		      const char *reply_name_and_crc, clib_json_text_t *j)
{
  vat_api_msg_main_t *am = &vat_api_msg_main;
  u32 id = vl_msg_api_get_msg_index ((u8 *) reply_name_and_crc);
  clib_error_t *error;
  void *old;
  int rv;

  if (id == ~0)
    {
      errmsg ("VPP does not have the message '%s'", reply_name);
      return -1;
    }

  vl_api_desc_register_msg (vlibapi_get_main (), vl_memclnt_api_desc (), reply_name, id);
  old = vat_api_msg_hook (id, reply_name, vat_api_msg_description_handler);

  vam->result_ready = 0;
  vat_api_msg_send (vam, msg, len);
  rv = vat_api_msg_wait (vam);
  vat_api_msg_unhook (id, old);

  if (rv || am->description_retval)
    {
      errmsg ("no description from VPP");
      return -1;
    }

  error = clib_json_init_from_string (j, (char *) am->description, vec_len (am->description));

  if (error)
    {
      clib_error_report (error);
      return -1;
    }

  return 0;
}

int
vat_api_msg_init (vat_main_t *vam)
{
  vat_api_msg_main_t *am = &vat_api_msg_main;
  api_main_t *api = vlibapi_get_main ();
  vl_api_get_api_msg_list_t mp = {};
  clib_json_text_t j;
  hash_pair_t *p;
  u32 id, max_id = 0;
  int *v;

  clib_spinlock_init (&am->lock);
  am->msg_by_name = hash_create_string (0, sizeof (uword));

  /* the receive thread reads these tables, they must not move later */
  hash_foreach_pair (p, api->msg_index_by_name_and_crc,
		     ({ max_id = clib_max (max_id, p->value[0]); }));
  vec_validate (api->msg_data, max_id);
  vec_validate (api->desc_by_msg_id, max_id);

  id = vl_msg_api_get_msg_index ((u8 *) VL_API_GET_API_MSG_LIST_CRC);

  if (id == ~0)
    {
      errmsg ("VPP does not have the message 'get_api_msg_list'");
      return -1;
    }

  mp._vl_msg_id = clib_host_to_net_u16 (id);
  mp.client_index = vam->my_client_index;
  mp.context = clib_host_to_net_u32 (++am->context);

  if (vat_api_msg_describe (vam, &mp, sizeof (mp), "get_api_msg_list_reply",
			    VL_API_GET_API_MSG_LIST_REPLY_CRC, &j))
    return -1;

  if (!clib_json_value_is_array (&j, j.root_value))
    {
      errmsg ("unexpected list of messages from VPP");
      clib_json_free (&j);
      return -1;
    }

  vec_foreach (v, pool_elt_at_index (j.values, j.root_value)->array_val_indices)
    {
      u8 *name;

      if (!clib_json_value_is_string (&j, *v))
	continue;

      name = format (0, "%v%c", pool_elt_at_index (j.values, *v)->string, 0);
      hash_set_mem (am->msg_by_name, name, vec_len (am->msgs));
      vec_add1 (am->msgs, (vat_api_msg_t) {});
    }

  clib_json_free (&j);
  return 0;
}

int
vat_api_msg_exists (const char *name)
{
  return hash_get_mem (vat_api_msg_main.msg_by_name, name) != 0;
}

/* The names of the messages which are not the names of other commands */
u8 **
vat_api_msg_add_names (vat_main_t *vam, u8 **names)
{
  hash_pair_t *p;

  hash_foreach_pair (p, vat_api_msg_main.msg_by_name, ({
		       if (!hash_get_mem (vam->function_by_name, (u8 *) p->key))
			 vec_add1 (names, (u8 *) p->key);
		     }));

  return names;
}

/* The message with its description, which is read from VPP on the first use */
static vat_api_msg_t *
vat_api_msg_load (vat_main_t *vam, const char *name)
{
  vat_api_msg_main_t *am = &vat_api_msg_main;
  uword *p = hash_get_mem (am->msg_by_name, name);
  vl_api_get_api_msg_json_t *mp;
  const vl_api_desc_file_t *file;
  vat_api_msg_t *m;
  clib_json_text_t j;
  clib_error_t *error;
  u32 id, len = strlen (name);
  u8 *buf = 0;
  int rv;

  if (!p)
    return 0;

  m = &am->msgs[p[0]];

  if (m->file)
    return m;

  id = vl_msg_api_get_msg_index ((u8 *) VL_API_GET_API_MSG_JSON_CRC);

  if (id == ~0)
    {
      errmsg ("VPP does not have the message 'get_api_msg_json'");
      return 0;
    }

  vec_validate (buf, sizeof (*mp) + len - 1);
  mp = (void *) buf;
  mp->_vl_msg_id = clib_host_to_net_u16 (id);
  mp->client_index = vam->my_client_index;
  mp->context = clib_host_to_net_u32 (++am->context);
  mp->with_help = 1;
  vl_api_c_string_to_api_string (name, &mp->msg_name);

  rv = vat_api_msg_describe (vam, buf, vec_len (buf), "get_api_msg_json_reply",
			     VL_API_GET_API_MSG_JSON_REPLY_CRC, &j);
  vec_free (buf);

  if (rv)
    return 0;

  error = vl_api_desc_file_from_json (&j, j.root_value, &file);
  clib_json_free (&j);

  if (error)
    {
      clib_error_report (error);
      return 0;
    }

  for (u32 i = 0; i < file->n_msgs; i++)
    if (!strcmp (file->msgs[i].name, name))
      {
	m->file = file;
	m->type = &file->msgs[i];
	return m;
      }

  errmsg ("VPP did not describe '%s'", name);
  vl_api_desc_file_free (file);
  return 0;
}

/* ---- requests */

static void
vat_api_msg_reply_handler (void *mp)
{
  vat_api_msg_main_t *am = &vat_api_msg_main;
  vat_main_t *vam = &vat_main;
  socket_client_main_t *scm = vam->socket_client_main;
  u16 id = clib_net_to_host_u16 (*(u16 *) mp);
  const vl_api_desc_msg_t *dm;
  int is_end;
  u8 *s = 0;

  clib_spinlock_lock (&am->lock);

  is_end = id == am->end_id;

  if (!am->active || (!is_end && id != am->details_id))
    goto done;

  dm = is_end ? &am->end : &am->details;
  vl_api_desc_msg_endian (dm, mp, 0 /* to host */);

  if (is_end && vat_api_msg_get_u32 (dm, mp, "context") != am->context)
    goto done;

  am->n_received++;

  if (!is_end || !am->end_is_ping)
    {
      if (vam->json_output)
	{
	  clib_json_text_t j;

	  if (vl_api_desc_msg_to_json (dm, mp, &j) == 0)
	    {
	      s = format (s, "%U", format_clib_json_text, &j);
	      clib_json_free (&j);
	    }
	}
      else
	s = vl_api_desc_msg_format (s, dm, mp);

      vec_add1 (am->replies, s);
    }

  if (!is_end)
    goto done;

  am->retval = vat_api_msg_get_u32 (dm, mp, "retval");
  am->active = 0;

  if (am->end_is_ping && scm && scm->socket_enable)
    scm->control_pings_outstanding--;

  vam->result_ready = 1;

done:
  clib_spinlock_unlock (&am->lock);
}

static void
vat_api_msg_send_ping (vat_main_t *vam, u16 id)
{
  socket_client_main_t *scm = vam->socket_client_main;
  vl_api_control_ping_t mp = {
    ._vl_msg_id = clib_host_to_net_u16 (id),
    .client_index = vam->my_client_index,
    .context = clib_host_to_net_u32 (vat_api_msg_main.context),
  };

  if (scm && scm->socket_enable)
    scm->control_pings_outstanding++;

  vat_api_msg_send (vam, &mp, sizeof (mp));
}

/* Sends the message, msg is in host byte order, and prints what answers it */
static int
vat_api_msg_request (vat_main_t *vam, const vat_api_msg_t *m, u8 *msg)
{
  vat_api_msg_main_t *am = &vat_api_msg_main;
  api_main_t *api = vlibapi_get_main ();
  vl_api_desc_msg_t request = { .file = m->file, .type = m->type }, end, details = {};
  const vl_api_desc_type_t *reply, *stream_msg;
  const char *name = m->type->name;
  u16 id, end_id, details_id = ~0, ping_id = 0, net_id;
  void *old_end, *old_details = 0;
  int is_stream, is_dump, rv;
  u32 net_context, n_replies;
  u8 **replies;

  reply = vl_api_desc_reply (m->file, m->type);
  stream_msg = vl_api_desc_details (m->file, m->type);
  is_stream = !!(m->type->flags & VL_API_DTF_STREAM);
  is_dump = is_stream && !stream_msg;

  if (!reply)
    {
      errmsg ("'%s' has no reply", name);
      return -99;
    }

  end = (vl_api_desc_msg_t) { .file = m->file, .type = reply };

  if (stream_msg)
    details = (vl_api_desc_msg_t) { .file = m->file, .type = stream_msg };

  /* the reply of a dump is its details, the reply of a control ping ends it */
  if (is_dump)
    {
      details = end;

      ping_id = vl_msg_api_get_msg_index ((u8 *) VL_API_CONTROL_PING_CRC);

      if (ping_id == (u16) ~0 ||
	  !vl_api_desc_file_find (vl_memclnt_api_desc (), "control_ping_reply", &end))
	{
	  errmsg ("control_ping is not available");
	  return -99;
	}
    }

  if (vat_api_msg_id (name, m->type->crc, &id) ||
      vat_api_msg_id (end.type->name, end.type->crc, &end_id) ||
      (details.type && vat_api_msg_id (details.type->name, details.type->crc, &details_id)))
    {
      errmsg ("'%s' has no message id", name);
      return -99;
    }

  clib_spinlock_lock (&am->lock);
  am->context++;
  am->active = 1;
  am->end = end;
  am->end_id = end_id;
  am->end_is_ping = is_dump;
  am->details = details;
  am->details_id = details_id;
  am->retval = 0;
  clib_spinlock_unlock (&am->lock);

  vl_api_desc_register_msg (api, end.file, end.type->name, end_id);
  old_end = vat_api_msg_hook (end_id, end.type->name, vat_api_msg_reply_handler);

  if (details.type)
    {
      vl_api_desc_register_msg (api, details.file, details.type->name, details_id);
      old_details = vat_api_msg_hook (details_id, details.type->name, vat_api_msg_reply_handler);
    }

  vl_api_desc_msg_endian (&request, msg, 1 /* to network */);
  net_id = clib_host_to_net_u16 (id);
  net_context = clib_host_to_net_u32 (am->context);
  vat_api_msg_set_field (&request, msg, "_vl_msg_id", &net_id, sizeof (net_id));
  vat_api_msg_set_field (&request, msg, "client_index", &vam->my_client_index,
			 sizeof (vam->my_client_index));
  vat_api_msg_set_field (&request, msg, "context", &net_context, sizeof (net_context));

  vam->result_ready = 0;
  vat_api_msg_send (vam, msg, vec_len (msg));

  if (is_dump)
    vat_api_msg_send_ping (vam, ping_id);

  rv = vat_api_msg_wait (vam);

  clib_spinlock_lock (&am->lock);
  am->active = 0;
  replies = am->replies;
  am->replies = 0;
  clib_spinlock_unlock (&am->lock);

  vat_api_msg_unhook (end_id, old_end);

  if (details.type)
    vat_api_msg_unhook (details_id, old_details);

  n_replies = vec_len (replies);

  if (vam->json_output && is_stream)
    print (vam->ofp, "[");

  for (u32 i = 0; i < n_replies; i++)
    {
      char *sep = vam->json_output && is_stream && i + 1 < n_replies ? "," : "";

      print (vam->ofp, "%v%s", replies[i], sep);
      vec_free (replies[i]);
    }

  if (vam->json_output && is_stream)
    print (vam->ofp, "]");

  vec_free (replies);

  if (rv)
    {
      errmsg ("'%s': no reply", name);
      return -99;
    }

  return am->retval;
}

/* The usage of the command of a message */
static void
vat_api_msg_print_help (vat_main_t *vam, const vat_api_msg_t *m)
{
  const char *filters = "\noutput can be filtered", *long_help;
  const cli_arg_t *args = vl_api_desc_cli_args (m->file, m->type, &long_help);
  u8 *s = format (0, "%U%c", format_cli_help, m->type->name, (char *) 0, long_help, args, 0);
  char *end = strstr ((char *) s, filters);

  /* there are no output filters here */
  if (end)
    *end = 0;

  print (vam->ofp, "%s", s);
  vec_free (s);
}

/* The command of a message, the rest of the line has its arguments */
int
vat_api_msg_call (vat_main_t *vam, const char *name)
{
  vat_api_msg_t *m = vat_api_msg_load (vam, name);
  const cli_arg_t *args;
  cli_ctx_t ctx = {};
  clib_error_t *error;
  u8 *line, *msg = 0;
  int rv = -99;

  if (!m)
    return -99;

  /* an error shows the line with a marker below it */
  line = vec_dup (vam->input->buffer);

  while (vec_len (line) &&
	 (vec_elt (line, vec_len (line) - 1) == '\n' || vec_elt (line, vec_len (line) - 1) == '\r'))
    vec_dec_len (line, 1);

  args = vl_api_desc_cli_args (m->file, m->type, 0);
  error = cli_parse_line (args, line, &ctx);

  if (error)
    goto done;

  if (ctx.help)
    {
      vat_api_msg_print_help (vam, m);
      rv = 0;
      goto done;
    }

  if (ctx.json || vec_len (ctx.filters))
    {
      error = clib_error_return (0, "output filters are not supported");
      goto done;
    }

  error = vl_api_desc_cli_msg (m->file, m->type, &ctx, &msg);

  if (!error)
    rv = vat_api_msg_request (vam, m, msg);

done:
  if (error)
    {
      errmsg ("'%s': %v", name, error->what);
      clib_error_free (error);
    }

  vec_free (line);
  vec_free (msg);
  cli_ctx_free (&ctx);
  return rv;
}

void
vat_api_msg_help (vat_main_t *vam, const char *name)
{
  vat_api_msg_t *m = vat_api_msg_load (vam, name);

  if (m)
    vat_api_msg_print_help (vam, m);
}
