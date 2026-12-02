/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* binary-api: calls the binary API from the CLI. The messages and their fields are
 * known from the API descriptors, so there is nothing per plugin, see
 * vlibapi/api_desc_cli.h for the arguments of the commands. */

#include <vlib/vlib.h>
#include <vlib/cli_decl.h>
#include <vlibapi/api.h>
#include <vlibapi/api_desc_cli.h>
#include <vlibapi/memclnt.api_types.h>
#include <vlib/api/api.h>
#include <vpp/app/version.h>

#define BAPI_TIMEOUT 5.0

typedef struct
{
  u16 id;
  void *handler;
} bapi_saved_handler_t;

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
} bapi_test_main_t;

static bapi_test_main_t bapi_test_main = {
  .client_index = ~0,
};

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

  cf = vl_api_desc_find_field (d->file, d->type, "context");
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

  f = vl_api_desc_find_field (d->file, d->type, "_vl_msg_id");
  /* coverity[dereference] - every message has the _vl_msg_id field */
  memcpy (msg + f->offset, &id, sizeof (id));

  f = vl_api_desc_find_field (d->file, d->type, "client_index");
  if (f)
    memcpy (msg + f->offset, &bm->client_index, sizeof (bm->client_index));

  f = vl_api_desc_find_field (d->file, d->type, "context");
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

/* ---- the commands, one per request message, from the descriptors */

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
  clib_error_t *err;
  u8 *msg = 0;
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

  err = vl_api_desc_cli_msg (df, d, ctx, &msg);

  if (!err)
    err = bapi_execute (vm, dm, id, msg);

  vec_free (msg);
  return err;
}

/* The arguments of a request message are made when it is first used, the
 * descriptors of every file are there by then, whenever they were added. */
static const cli_arg_t *
bapi_request_args (const cli_arg_t *a __clib_unused, const cli_value_t *v, const char **help)
{
  const vl_api_desc_file_t *df;
  const vl_api_desc_type_t *d = bapi_request (v->index, &df);

  return vl_api_desc_cli_args (df, d, help);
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
