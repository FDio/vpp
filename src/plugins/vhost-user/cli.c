/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2014-2018 Cisco and/or its affiliates.
 */

#include <vlib/vlib.h>
#include <vlib/file.h>

#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/cli_types.h>
#include <vnet/interface/cli_types.h>
#include <vnet/interface/tx_queue_funcs.h>
#include <vnet/api_errno.h>

#include <vppinfra/format_table.h>

#include <vhost-user/vhost_user.h>
#include <vhost-user/inline.h>

static const char *vhost_user_tx_placement_names[] = {
#define _(n, v, s, h) [v] = s,
  foreach_vnet_tx_queue_balance
#undef _
};

static void
vhost_user_add_table (styled_text_t *st, table_t *t)
{
  styled_text_add (st, "%T\n", format_styled_table, t);
  table_free (t);
}

static void
vhost_user_desc_row (table_t *t, u32 row, vhost_user_intf_t *vui, u32 *mem_hint, u8 is_indirect,
		     u32 idx, u64 addr, u32 len, u32 flags, u32 next)
{
  table_format_cell (t, row, 0, is_indirect ? ">%u" : "%u", idx);
  table_format_cell (t, row, 1, "0x%016lx", addr);
  table_format_cell (t, row, 2, "%u", len);
  table_format_cell (t, row, 3, "0x%04x", flags);
  table_format_cell (t, row, 4, "%u", next);
  table_format_cell (t, row, 5, "0x%016lx",
		     pointer_to_uword (map_guest_mem (vui, addr, 0 /* len */, mem_hint)));
  for (u32 col = 0; col < 6; col++)
    table_set_cell_align (t, row, col, TTAA_RIGHT);
}

static void
vhost_user_show_fds (styled_text_t *st, vhost_user_vring_t *vq)
{
  int kickfd = UNIX_GET_FD (vq->kickfd_idx);
  int callfd = UNIX_GET_FD (vq->callfd_idx);

  styled_text_add_marked (st, ST_R_VALUE, "  kickfd %{%d%} callfd %{%d%} errfd %{%d%}\n", kickfd,
			  callfd, vq->errfd);
}

static void
vhost_user_show_desc (styled_text_t *st, vhost_user_intf_t *vui, int q, int show_descr,
		      int show_verbose)
{
  u32 mem_hint = 0;
  vhost_user_vring_t *vq = &vui->vrings[q];

  if (vq->avail && vq->used)
    styled_text_add_marked (st, ST_R_VALUE,
			    "  avail.flags %{%x%} avail event idx %{%u%} avail.idx %{%d%} "
			    "used.flags %{%x%} used event idx %{%u%} used.idx %{%d%}\n",
			    vq->avail->flags, vhost_user_avail_event_idx (vq), vq->avail->idx,
			    vq->used->flags, vhost_user_used_event_idx (vq), vq->used->idx);

  vhost_user_show_fds (st, vq);

  if (show_descr)
    {
      table_t table = {}, *t = &table;
      u32 row = 0, n_skipped = 0;

      table_add_hdr_row (t, 6, "slot", "addr", "len", "flags", "next", "user_addr");

      for (u32 j = 0; j < vq->qsz_mask + 1; j++)
	{
	  vnet_virtio_vring_desc_t *desc_table = vq->desc;

	  vhost_user_desc_row (t, row++, vui, &mem_hint, 0, j, desc_table[j].addr,
			       desc_table[j].len, desc_table[j].flags, desc_table[j].next);

	  if (show_verbose && (desc_table[j].flags & VRING_DESC_F_INDIRECT))
	    {
	      u32 n_entries = desc_table[j].len / sizeof (vnet_virtio_vring_desc_t);

	      desc_table = map_guest_mem (vui, desc_table[j].addr, desc_table[j].len, &mem_hint);
	      if (desc_table)
		{
		  for (u32 idx = 0; idx < clib_min (20, n_entries); idx++)
		    vhost_user_desc_row (t, row++, vui, &mem_hint, 1, idx, desc_table[idx].addr,
					 desc_table[idx].len, desc_table[idx].flags,
					 desc_table[idx].next);
		  if (n_entries >= 20)
		    n_skipped += n_entries - 20;
		}
	    }
	}

      styled_text_add_role (st, ST_R_HEADING, "\n  descriptor table\n");
      vhost_user_add_table (st, t);
      if (n_skipped)
	styled_text_add (st, "  %u indirect entries not shown (20 per descriptor)\n", n_skipped);
    }
}

static u8 *
format_vhost_user_event_idx_flags (u8 *s, va_list *args)
{
  u32 flags = va_arg (*args, u32);
  typedef struct
  {
    u8 value;
    char *str;
  } event_idx_flags;
  static event_idx_flags event_idx_array[] = {
#define _(s, v)                                                                                    \
  {                                                                                                \
    .str = #s,                                                                                     \
    .value = v,                                                                                    \
  },
    foreach_virtio_event_idx_flags
#undef _
  };
  u32 num_entries = sizeof (event_idx_array) / sizeof (event_idx_flags);

  if (flags < num_entries)
    s = format (s, "%s", event_idx_array[flags].str);
  else
    s = format (s, "%u", flags);
  return s;
}

static void
vhost_user_show_desc_packed (styled_text_t *st, vhost_user_intf_t *vui, int q, int show_descr,
			     int show_verbose)
{
  u32 mem_hint = 0;
  vhost_user_vring_t *vq = &vui->vrings[q];
  u16 off_wrap, event_idx;

  off_wrap = vq->avail_event->off_wrap;
  event_idx = off_wrap & 0x7fff;
  styled_text_add_marked (st, ST_R_VALUE,
			  "  avail_event.flags %{%U%} avail_event.off_wrap %{%u%} "
			  "avail event idx %{%u%}\n",
			  format_vhost_user_event_idx_flags, (u32) vq->avail_event->flags, off_wrap,
			  event_idx);

  off_wrap = vq->used_event->off_wrap;
  event_idx = off_wrap & 0x7fff;
  styled_text_add_marked (st, ST_R_VALUE,
			  "  used_event.flags %{%U%} used_event.off_wrap %{%u%} "
			  "used event idx %{%u%}\n",
			  format_vhost_user_event_idx_flags, (u32) vq->used_event->flags, off_wrap,
			  event_idx);

  styled_text_add_marked (st, ST_R_VALUE, "  avail wrap counter %{%u%}, used wrap counter %{%u%}\n",
			  vq->avail_wrap_counter, vq->used_wrap_counter);

  vhost_user_show_fds (st, vq);

  if (show_descr)
    {
      table_t table = {}, *t = &table;
      u32 row = 0, n_skipped = 0;

      table_add_hdr_row (t, 6, "slot", "addr", "len", "flags", "id", "user_addr");

      for (u32 j = 0; j < vq->qsz_mask + 1; j++)
	{
	  vnet_virtio_vring_packed_desc_t *desc_table = vq->packed_desc;

	  vhost_user_desc_row (t, row++, vui, &mem_hint, 0, j, desc_table[j].addr,
			       desc_table[j].len, desc_table[j].flags, desc_table[j].id);

	  if (show_verbose && (desc_table[j].flags & VRING_DESC_F_INDIRECT))
	    {
	      u32 n_entries = desc_table[j].len >> 4;

	      desc_table = map_guest_mem (vui, desc_table[j].addr, desc_table[j].len, &mem_hint);
	      if (desc_table)
		{
		  for (u32 idx = 0; idx < clib_min (20, n_entries); idx++)
		    vhost_user_desc_row (t, row++, vui, &mem_hint, 1, idx, desc_table[idx].addr,
					 desc_table[idx].len, desc_table[idx].flags,
					 desc_table[idx].id);
		  if (n_entries >= 20)
		    n_skipped += n_entries - 20;
		}
	    }
	}

      styled_text_add_role (st, ST_R_HEADING, "\n  descriptor table\n");
      vhost_user_add_table (st, t);
      if (n_skipped)
	styled_text_add (st, "  %u indirect entries not shown (20 per descriptor)\n", n_skipped);
    }
}

static const cli_column_t show_vhost_user_columns[] = {
  { "interface", "interface" }, { "if_index", "idx" },	{ "type", "type" },
  { "state", "state" },		{ "queues", "queues" }, { "regions", "regions" },
  { "features", "features" },	{ "socket", "socket" }, {},
};

static clib_error_t *
show_vhost_user_summary (vlib_main_t *vm, cli_ctx_t *ctx, u32 *hw_if_indices)
{
  vnet_main_t *vnm = vnet_get_main ();
  vhost_user_main_t *vum = &vhost_user_main;
  int structured = cli_is_structured (ctx);
  table_t table = {}, *t = &table;
  clib_json_text_t j;

  if (structured)
    {
      clib_json_init (&j);
      clib_json_add_array (&j, 0);
    }
  else
    {
      table_add_hdr_row (t, 8, "interface", "idx", "type", "state", "queues", "regions", "features",
			 "socket");
      for (u32 col = 0; col < 8; col++)
	table_set_cell_align (t, -1, col, TTAA_LEFT);
    }

  for (u32 i = 0; i < vec_len (hw_if_indices); i++)
    {
      vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, hw_if_indices[i]);
      vhost_user_intf_t *vui = pool_elt_at_index (vum->vhost_user_interfaces, hi->dev_instance);
      const char *type = vui->unix_server_index != ~0 ? "server" : "client";
      const char *state = "disconnected";
      u8 *features = 0;

      if (vui->is_ready)
	state = "ready";
      else if (vui->clib_file_index != ~0)
	state = "connected";

      if (vui->enable_gso)
	features = format (features, "gso ");
      if (vui->enable_packed)
	features = format (features, "packed ");
      if (vui->enable_event_idx)
	features = format (features, "event-idx ");
      if (vui->enable_in_order)
	features = format (features, "in-order ");
      if (vec_len (features))
	vec_dec_len (features, 1);
      vec_add1 (features, 0);

      if (structured)
	{
	  clib_json_add_object (&j, 0);
	  clib_json_add_string (&j, "interface", "%U", format_vnet_hw_if_index_name, vnm,
				hw_if_indices[i]);
	  clib_json_add_number (&j, "if_index", hw_if_indices[i]);
	  clib_json_add_string (&j, "type", "%s", type);
	  clib_json_add_string (&j, "state", "%s", state);
	  clib_json_add_number (&j, "queues", vui->num_qid >> 1);
	  clib_json_add_number (&j, "regions", vui->nregions);
	  clib_json_add_string (&j, "features", "%s", features);
	  clib_json_add_string (&j, "socket", "%s", vui->sock_filename);
	  clib_json_parent (&j);
	}
      else
	{
	  table_format_cell (t, i, 0, "%U", format_vnet_hw_if_index_name, vnm, hw_if_indices[i]);
	  table_format_cell (t, i, 1, "%u", hw_if_indices[i]);
	  table_format_cell (t, i, 2, "%s", type);
	  table_format_cell (t, i, 3, "%s", state);
	  table_format_cell (t, i, 4, "%u", vui->num_qid >> 1);
	  table_format_cell (t, i, 5, "%u", vui->nregions);
	  table_format_cell (t, i, 6, "%s", features);
	  table_format_cell (t, i, 7, "%s", vui->sock_filename);
	  for (u32 col = 0; col < 8; col++)
	    table_set_cell_align (t, i, col, TTAA_LEFT);
	}

      vec_free (features);
    }

  if (structured)
    {
      clib_json_parent (&j);
      return cli_emit_table (ctx, &j, show_vhost_user_columns);
    }

  if (vec_len (hw_if_indices) == 0)
    vlib_cli_output (vm, "no vhost-user interfaces");
  else
    {
      styled_text_t st = { .output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN };

      styled_text_add (&st, "%T", format_styled_table, t);
      vlib_cli_output (vm, "%U", format_styled_text, &st);
      styled_text_free (&st);
    }

  table_free (t);

  return 0;
}

static clib_error_t *
show_vhost_user_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vnet_main_t *vnm = vnet_get_main ();
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;
  u32 *hw_if_indices = 0;
  vnet_hw_interface_t *hi;
  clib_error_t *error = 0;
  cli_value_t *v;
  u16 qid;
  int i, j, q;
  int show_descr = cli_flag (ctx, "descriptors");
  int show_verbose = cli_flag (ctx, "verbose");
  styled_text_t st = { .output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN };
  struct feat_struct
  {
    u8 bit;
    char *str;
  };
  struct feat_struct *feat_entry;

  static struct feat_struct feat_array[] = {
#define _(s, b)                                                                                    \
  {                                                                                                \
    .str = #s,                                                                                     \
    .bit = b,                                                                                      \
  },
    foreach_virtio_net_features
#undef _
    { .str = NULL }
  };

#define foreach_protocol_feature                                                                   \
  _ (VHOST_USER_PROTOCOL_F_MQ)                                                                     \
  _ (VHOST_USER_PROTOCOL_F_LOG_SHMFD)                                                              \
  _ (VHOST_USER_PROTOCOL_F_REPLY_ACK)                                                              \
  _ (VHOST_USER_PROTOCOL_F_CONFIGURE_MEM_SLOTS)

  static struct feat_struct proto_feat_array[] = {
#define _(s) { .str = #s, .bit = s },
    foreach_protocol_feature
#undef _
    { .str = NULL }
  };

  cli_foreach (v, ctx, "interface") vec_add1 (hw_if_indices, v->index);

  if (vec_len (hw_if_indices) == 0)
    {
      pool_foreach (vui, vum->vhost_user_interfaces)
	vec_add1 (hw_if_indices, vui->hw_if_index);
    }
  /* the details are for the interfaces which were asked for */
  if (cli_is_structured (ctx) || !(cli_get (ctx, "interface") || show_descr || show_verbose))
    {
      error = show_vhost_user_summary (vm, ctx, hw_if_indices);
      goto done;
    }

  st.width = ctx->terminal_width;
  styled_text_add_role (&st, ST_R_HEADING, "Virtio vhost-user interfaces\n");
  styled_text_add_marked (&st, ST_R_VALUE, "Global:\n  coalesce frames %{%d%} time %{%e%}\n",
			  vum->coalesce_frames, vum->coalesce_time);
  styled_text_add_marked (&st, ST_R_VALUE,
			  "  Number of rx virtqueues in interrupt mode: %{%d%}\n"
			  "  Number of GSO interfaces: %{%d%}\n",
			  vum->ifq_count, vum->gso_count);
  for (u32 tid = 0; tid <= vlib_num_workers (); tid++)
    {
      vhost_cpu_t *cpu = vec_elt_at_index (vum->cpus, tid);
      styled_text_add_marked (&st, ST_R_VALUE, "  Thread %{%u%}: Polling queue count %{%u%}\n", tid,
			      cpu->polling_q_count);
    }

  for (i = 0; i < vec_len (hw_if_indices); i++)
    {
      styled_text_role_t state_role = ST_R_ERROR;
      const char *state = "disconnected";

      hi = vnet_get_hw_interface (vnm, hw_if_indices[i]);
      vui = pool_elt_at_index (vum->vhost_user_interfaces, hi->dev_instance);

      if (vui->is_ready)
	{
	  state = "ready";
	  state_role = ST_R_SUCCESS;
	}
      else if (vui->clib_file_index != ~0)
	{
	  state = "connected";
	  state_role = ST_R_WARNING;
	}

      styled_text_add_role (&st, ST_R_HEADING, "\nInterface: %U (ifindex %d)\n",
			    format_vnet_hw_if_index_name, vnm, hw_if_indices[i], hw_if_indices[i]);
      styled_text_add (&st, "  state ");
      styled_text_add_role (&st, state_role, "%s\n", state);
      styled_text_add_marked (
	&st, ST_R_VALUE, "  socket %{%s%} type %{%s%} errno \"%{%s%}\"\n", vui->sock_filename,
	(vui->unix_server_index != ~0) ? "server" : "client", strerror (vui->sock_errno));
      styled_text_add_marked (&st, ST_R_VALUE, "  Number of qids %{%u%}\n", vui->num_qid);
      if (vui->enable_gso)
	styled_text_add (&st, "  GSO enable\n");
      if (vui->enable_packed)
	styled_text_add (&st, "  Packed ring enable\n");
      if (vui->enable_event_idx)
	styled_text_add (&st, "  Event index enable\n");
      if (vui->enable_in_order)
	styled_text_add (&st, "  In order enable\n");
      if (vui->tx_placement)
	styled_text_add (&st, "  TX placement %s\n",
			 vhost_user_tx_placement_names[vui->tx_placement]);

      styled_text_add_marked (&st, ST_R_VALUE,
			      "  virtio_net_hdr_sz %{%d%}\n  features mask (%{0x%llx%})\n"
			      "  features (%{0x%llx%}):\n",
			      vui->virtio_net_hdr_sz, vui->feature_mask, vui->features);

      feat_entry = (struct feat_struct *) &feat_array;
      while (feat_entry->str)
	{
	  if (vui->features & (1ULL << feat_entry->bit))
	    styled_text_add (&st, "   %s (%d)\n", feat_entry->str, feat_entry->bit);
	  feat_entry++;
	}

      styled_text_add_marked (&st, ST_R_VALUE, "  protocol features (%{0x%llx%})\n",
			      vui->protocol_features);
      feat_entry = (struct feat_struct *) &proto_feat_array;
      while (feat_entry->str)
	{
	  if (vui->protocol_features & (1ULL << feat_entry->bit))
	    styled_text_add (&st, "   %s (%d)\n", feat_entry->str, feat_entry->bit);
	  feat_entry++;
	}

      styled_text_add_role (&st, ST_R_HEADING, "\n  rx placement\n");

      FOR_ALL_VHOST_TXQ (qid, vui)
      {
	vhost_user_vring_t *txvq = &vui->vrings[qid];

	if (txvq->qid == -1)
	  continue;
	styled_text_add_marked (&st, ST_R_VALUE, "   thread %{%d%} on vring %{%d%}, %U\n",
				txvq->thread_index, qid, format_vnet_hw_if_rx_mode, txvq->mode);
      }

      styled_text_add_role (&st, ST_R_HEADING, "\n  tx placement\n");

      FOR_ALL_VHOST_RXQ (qid, vui)
      {
	vhost_user_vring_t *rxvq = &vui->vrings[qid];
	vnet_hw_if_tx_queue_t *txq;

	if (rxvq->queue_index == ~0)
	  continue;
	txq = vnet_hw_if_get_tx_queue (vnm, rxvq->queue_index);
	if (txq->threads)
	  styled_text_add_marked (&st, ST_R_VALUE, "   threads %{%U%} on vring %{%u%}: %s\n",
				  format_bitmap_list, txq->threads, qid,
				  txq->shared_queue ? "spin-lock" : "lock-free");
      }

      styled_text_add_role (&st, ST_R_HEADING, "\n  Memory regions (total %d)\n", vui->nregions);

      if (vui->nregions)
	{
	  table_t table = {}, *t = &table;

	  table_add_hdr_row (t, 7, "region", "fd", "guest_phys_addr", "memory_size",
			     "userspace_addr", "mmap_offset", "mmap_addr");
	  for (j = 0; j < vui->nregions; j++)
	    {
	      table_format_cell (t, j, 0, "%d", j);
	      table_format_cell (t, j, 1, "%d", vui->region_mmap_fd[j]);
	      table_format_cell (t, j, 2, "0x%016lx", vui->regions[j].guest_phys_addr);
	      table_format_cell (t, j, 3, "0x%016lx", vui->regions[j].memory_size);
	      table_format_cell (t, j, 4, "0x%016lx", vui->regions[j].userspace_addr);
	      table_format_cell (t, j, 5, "0x%016lx", vui->regions[j].mmap_offset);
	      table_format_cell (t, j, 6, "0x%016lx", pointer_to_uword (vui->region_mmap_addr[j]));
	      for (u32 col = 0; col < 7; col++)
		table_set_cell_align (t, j, col, TTAA_RIGHT);
	    }
	  vhost_user_add_table (&st, t);
	}
      FOR_ALL_VHOST_RX_TXQ (q, vui)
      {
	if (!vui->vrings[q].started)
	  continue;

	styled_text_add_role (&st, ST_R_HEADING, "\n  Virtqueue %d (%s%s)\n", q,
			      (q & 1) ? "RX" : "TX", vui->vrings[q].enabled ? "" : " disabled");
	styled_text_add_marked (&st, ST_R_VALUE, "  global %s queue index %{%u%}\n",
				(q & 1) ? "RX" : "TX", vui->vrings[q].queue_index);

	styled_text_add_marked (&st, ST_R_VALUE,
				"  qsz %{%d%} last_avail_idx %{%d%} last_used_idx %{%d%}"
				" last_kick %{%u%}\n",
				vui->vrings[q].qsz_mask + 1, vui->vrings[q].last_avail_idx,
				vui->vrings[q].last_used_idx, vui->vrings[q].last_kick);

	styled_text_add_marked (&st, ST_R_VALUE,
				"  packets %{%lu%} drops %{%lu%} kicks %{%lu%} calls %{%lu%}\n",
				vui->vrings[q].n_packets, vui->vrings[q].n_drops,
				vui->vrings[q].n_kicks, vui->vrings[q].n_calls);

	if (vhost_user_is_packed_ring_supported (vui))
	  vhost_user_show_desc_packed (&st, vui, q, show_descr, show_verbose);
	else
	  vhost_user_show_desc (&st, vui, q, show_descr, show_verbose);
      }
    }

  vlib_cli_output (vm, "%U", format_styled_text, &st);
done:
  styled_text_free (&st);
  vec_free (hw_if_indices);
  return error;
}

static u8 *
parse_vhost_hw_interface (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  vnet_main_t *vnm = vnet_get_main ();
  u8 *err = cli_type_hw_interface.parse (a, tok, v);

  if (err)
    return err;

  if (vnet_get_hw_interface (vnm, v->index)->dev_class_index != vhost_user_device_class.index)
    return format (0, "'%v' is not a vhost-user interface", tok);

  return 0;
}

static u8 *
parse_vhost_sw_interface (const cli_arg_t *a, u8 *tok, cli_value_t *v)
{
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hi;
  u8 *err = cli_type_sw_interface.parse (a, tok, v);

  if (err)
    return err;

  hi = vnet_get_sup_hw_interface_api_visible_or_null (vnm, v->index);
  if (hi == 0 || hi->dev_class_index != vhost_user_device_class.index)
    return format (0, "'%v' is not a vhost-user interface", tok);

  return 0;
}

static void
complete_vhost_interface (const cli_arg_t *a, u8 *prefix, cli_candidate_t **out)
{
  vnet_main_t *vnm = vnet_get_main ();
  vhost_user_main_t *vum = &vhost_user_main;
  vhost_user_intf_t *vui;

  pool_foreach (vui, vum->vhost_user_interfaces)
    {
      vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, vui->hw_if_index);
      u8 *name = format (0, "%v%c", hi->name, 0);

      if (cli_prefix_match ((char *) name, prefix))
	cli_candidate_add (out, (char *) name, vui->sock_filename);
      vec_free (name);
    }
}

CLIB_CLI_TYPE (cli_type_vhost_hw_interface, static) = {
  .name = "vhost-user-interface",
  .help = "name of a vhost-user interface",
  .parse = parse_vhost_hw_interface,
  .complete = complete_vhost_interface,
};

CLIB_CLI_TYPE (cli_type_vhost_sw_interface, static) = {
  .name = "vhost-user-interface",
  .help = "name of a vhost-user interface",
  .parse = parse_vhost_sw_interface,
  .complete = complete_vhost_interface,
};

static clib_error_t *
vhost_user_connect_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vnet_main_t *vnm = vnet_get_main ();
  vhost_user_create_if_args_t args = {
    .sock_filename = vec_dup (cli_get (ctx, "socket")->str),
    .is_server = cli_flag (ctx, "server"),
    .enable_gso = cli_flag (ctx, "gso"),
    .enable_packed = cli_flag (ctx, "packed"),
    .enable_event_idx = cli_flag (ctx, "event-idx"),
    .enable_in_order = cli_flag (ctx, "in-order"),
    .custom_dev_instance = cli_index (ctx, "renumber"),
    .renumber = cli_flag (ctx, "renumber"),
    .feature_mask = ~0ULL,
  };
  cli_value_t *v;
  clib_error_t *error = 0;
  int rv;

  if (cli_flag (ctx, "distribute-tx-placement"))
    args.tx_placement = VNET_TX_QUEUE_BALANCE_DISTRIBUTED;
  else if (cli_flag (ctx, "full-tx-placement"))
    args.tx_placement = VNET_TX_QUEUE_BALANCE_FULL;

  /* GSO, packed-ring and event_idx features are disabled by default */
  args.feature_mask &= ~FEATURE_VIRTIO_NET_F_HOST_GUEST_TSO_FEATURE_BITS;
  args.feature_mask &= ~VIRTIO_FEATURE (VIRTIO_F_RING_PACKED);
  args.feature_mask &= ~VIRTIO_FEATURE (VIRTIO_RING_F_EVENT_IDX);

  if ((v = cli_get (ctx, "feature-mask")))
    args.feature_mask = v->u64;

  if ((v = cli_get (ctx, "name")))
    {
      if (args.renumber)
	{
	  vec_free (args.sock_filename);
	  return clib_error_return (0, "name and renumber cannot be used together");
	}
      args.name = vec_dup (v->str);
      if (vec_len (args.name) && vec_end (args.name)[-1] == 0)
	vec_dec_len (args.name, 1);
    }

  if ((v = cli_get (ctx, "hwaddr")))
    {
      clib_memcpy (args.hwaddr, v->prefix.addr, sizeof (args.hwaddr));
      args.use_custom_mac = 1;
    }

  if ((rv = vhost_user_create_if (vnm, vm, &args)))
    error = clib_error_return (0, "%U", format_vnet_api_errno, rv);
  else
    vlib_cli_output (vm, "%U\n", format_vnet_sw_if_index_name, vnm, args.sw_if_index);

  vec_free (args.sock_filename);
  vec_free (args.name);

  return error;
}

static clib_error_t *
vhost_user_delete_command_fn (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index = cli_index (ctx, "interface");
  vnet_hw_interface_t *hwif;

  hwif = vnet_get_sup_hw_interface_api_visible_or_null (vnm, sw_if_index);
  if (hwif == NULL || vhost_user_device_class.index != hwif->dev_class_index)
    return clib_error_return (0, "not a vhost-user interface");

  vhost_user_delete_if (vnm, vm, sw_if_index);

  return 0;
}

/*?
 * Create a vHost User interface. Once created, a new virtual interface
 * will exist with the name '<em>vhost-user<n></em>', where <em>n</em>
 * is the next free index.
 *
 * There are several parameters associated with a vHost interface:
 *
 * - <b>socket <socket-filename></b> - Name of the linux socket used by
 * hypervisor and VPP to manage the vHost interface. If in <em>server</em>
 * mode, VPP will create the socket if it does not already exist. If in
 * <em>client</em> mode, hypervisor will create the socket if it does not
 * already exist. The VPP code is indifferent to the file location. However,
 * if SELinux is enabled, then the socket needs to be created in
 * <em>/var/run/vpp/</em>.
 *
 * - <b>server</b> - Optional flag to indicate that VPP should be the server
 * for the linux socket. If not provided, VPP will be the client. In
 * <em>server</em> mode, the VM can be reset without tearing down the vHost
 * Interface. In <em>client</em> mode, VPP can be reset without bringing down
 * the VM and tearing down the vHost Interface.
 *
 * - <b>feature-mask <hex></b> - Optional virtio/vhost feature set negotiated
 * at startup. <b>This is intended for degugging only.</b> It is recommended
 * that this parameter not be used except by experienced users. By default,
 * all supported features will be advertised. Otherwise, provide the set of
 * features desired.
 *   - 0x000008000 (15) - VIRTIO_NET_F_MRG_RXBUF
 *   - 0x000020000 (17) - VIRTIO_NET_F_CTRL_VQ
 *   - 0x000200000 (21) - VIRTIO_NET_F_GUEST_ANNOUNCE
 *   - 0x000400000 (22) - VIRTIO_NET_F_MQ
 *   - 0x004000000 (26) - VHOST_F_LOG_ALL
 *   - 0x008000000 (27) - VIRTIO_F_ANY_LAYOUT
 *   - 0x010000000 (28) - VIRTIO_F_INDIRECT_DESC
 *   - 0x040000000 (30) - VHOST_USER_F_PROTOCOL_FEATURES
 *   - 0x100000000 (32) - VIRTIO_F_VERSION_1
 *
 * - <b>hwaddr <mac-addr></b> - Optional ethernet address, can be in either
 * X:X:X:X:X:X unix or X.X.X cisco format.
 *
 * - <b>distribute-tx-placement</b> - Optional flag to distribute the workers
 * evenly over the guest rx queues when the default placement would load them
 * unevenly. It cannot be used together with <b>full-tx-placement</b>.
 *
 * - <b>full-tx-placement</b> - Optional flag to place all workers on all guest
 * rx queues.
 *
 * - <b>name <name></b> - Optional name of the interface, instead of
 * '<em>vhost-user<n></em>'. It cannot be used together with <b>renumber</b>.
 *
 * - <b>renumber <dev_instance></b> - Optional parameter which allows the
 * instance in the name to be specified. If instance already exists, name
 * will be used anyway and multiple instances will have the same name. Use
 * with caution.
 *
 * @cliexpar
 * Example of how to create a vhost interface with VPP as the client and all
 * features enabled:
 * @cliexstart{create vhost-user socket /var/run/vpp/vhost1.sock}
 * vhost-user0
 * @cliexend
 * Example of how to create a vhost interface with VPP as the server and with
 * just multiple queues enabled:
 * @cliexstart{create vhost-user socket /var/run/vpp/vhost2.sock server
 * feature-mask 0x40400000}
 * vhost-user1
 * @cliexend
 * Once the vHost interface is created, enable the interface using:
 * @cliexcmd{set interface state vhost-user0 up}
?*/
VLIB_CLI_COMMAND (vhost_user_connect_command, static) = {
  .path = "create vhost-user",
  .short_help = "Create a vhost-user interface",
  .args = CLI_ARGS (CLI_KEYWORD ("socket", cli_type_string, .help = "socket filename"),
		    CLI_FLAG ("server", .help = "VPP is the server of the socket"),
		    CLI_OPT_KEYWORD ("feature-mask", cli_type_u64,
				     .help = "features to offer, 0x..."),
		    CLI_OPT_KEYWORD ("hwaddr", cli_type_mac_address, .help = "MAC address"),
		    CLI_OPT_KEYWORD ("renumber", cli_type_u32, .help = "device instance"),
		    CLI_OPT_KEYWORD ("name", cli_type_string, .help = "name of the interface"),
		    CLI_FLAG ("gso"), CLI_FLAG ("packed"), CLI_FLAG ("event-idx"),
		    CLI_FLAG ("in-order", .help = "offer in order use of the buffers"),
		    CLI_FLAG ("distribute-tx-placement", .excludes = "full-tx-placement",
			      .help = "distribute the workers evenly over the guest rx queues"),
		    CLI_FLAG ("full-tx-placement", .help = "all workers use all guest rx queues")),
  .handler = vhost_user_connect_command_fn,
  .is_mp_safe = 1,
};

/*?
 * Delete a vHost User interface using the interface name or the
 * software interface index. Use the '<em>show interface</em>'
 * command to determine the software interface index. On deletion,
 * the linux socket will not be deleted.
 *
 * @cliexpar
 * Example of how to delete a vhost interface by name:
 * @cliexcmd{delete vhost-user vhost-user1}
 * Example of how to delete a vhost interface by software interface index:
 * @cliexcmd{delete vhost-user sw_if_index 1}
?*/
VLIB_CLI_COMMAND (vhost_user_delete_command, static) = {
  .path = "delete vhost-user",
  .short_help = "Delete a vhost-user interface",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_vhost_sw_interface,
			       .alt_keyword = "sw_if_index")),
  .handler = vhost_user_delete_command_fn,
};

/*?
 * Display the attributes of a single vHost User interface (provide interface
 * name), multiple vHost User interfaces (provide a list of interface names
 * separated by spaces) or all Vhost User interfaces (omit an interface name
 * to display all vHost interfaces).
 *
 * @cliexpar
 * @parblock
 * Example of how to display a vhost interface:
 * @cliexstart{show vhost-user vhost-user0}
 * Virtio vhost-user interfaces
 * Global:
 *   coalesce frames 32 time 1e-3
 * Interface: vhost-user0 (ifindex 1)
 * virtio_net_hdr_sz 12
 *  features mask (0xffffffffffffffff):
 *  features (0x50408000):
 *    VIRTIO_NET_F_MRG_RXBUF (15)
 *    VIRTIO_NET_F_MQ (22)
 *    VIRTIO_F_INDIRECT_DESC (28)
 *    VHOST_USER_F_PROTOCOL_FEATURES (30)
 *   protocol features (0x3)
 *    VHOST_USER_PROTOCOL_F_MQ (0)
 *    VHOST_USER_PROTOCOL_F_LOG_SHMFD (1)
 *
 *  socket filename /var/run/vpp/vhost1.sock type client errno "Success"
 *
 * rx placement:
 *    thread 1 on vring 1
 *    thread 1 on vring 5
 *    thread 2 on vring 3
 *    thread 2 on vring 7
 *  tx placement: spin-lock
 *    thread 0 on vring 0
 *    thread 1 on vring 2
 *    thread 2 on vring 0
 *
 * Memory regions (total 2)
 * region fd guest_phys_addr memory_size userspace_addr mmap_offset mmap_addr
 * ====== == =============== =========== ============== =========== ==========
 *   0    60  0x00000000     0x000a0000  0xaac00000     0x00000000  0x2b400000
 *   1    61  0x000c0000     0x3ff40000  0xaacc0000     0x000c0000  0xabcc0000
 *
 *  Virtqueue 0 (TX)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *   avail.flags 1 avail.idx 128 used.flags 1 used.idx 0
 *   kickfd 62 callfd 64 errfd -1
 *
 *  Virtqueue 1 (RX)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *   avail.flags 1 avail.idx 0 used.flags 1 used.idx 0
 *   kickfd 65 callfd 66 errfd -1
 *
 *  Virtqueue 2 (TX)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *   avail.flags 1 avail.idx 128 used.flags 1 used.idx 0
 *   kickfd 63 callfd 70 errfd -1
 *
 *  Virtqueue 3 (RX)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *   avail.flags 1 avail.idx 0 used.flags 1 used.idx 0
 *   kickfd 72 callfd 74 errfd -1
 *
 *  Virtqueue 4 (TX disabled)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *   avail.flags 1 avail.idx 0 used.flags 1 used.idx 0
 *   kickfd 76 callfd 78 errfd -1
 *
 *  Virtqueue 5 (RX disabled)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *   avail.flags 1 avail.idx 0 used.flags 1 used.idx 0
 *   kickfd 80 callfd 82 errfd -1
 *
 *  Virtqueue 6 (TX disabled)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *  avail.flags 1 avail.idx 0 used.flags 1 used.idx 0
 *   kickfd 84 callfd 86 errfd -1
 *
 *  Virtqueue 7 (RX disabled)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *   avail.flags 1 avail.idx 0 used.flags 1 used.idx 0
 *   kickfd 88 callfd 90 errfd -1
 *
 * @cliexend
 *
 * The optional '<em>descriptors</em>' parameter will display the same output
 * as the previous example but will include the descriptor table for each
 * queue.
 * The output is truncated below:
 * @cliexstart{show vhost-user vhost-user0 descriptors}
 * Virtio vhost-user interfaces
 * Global:
 *   coalesce frames 32 time 1e-3
 * Interface: vhost-user0 (ifindex 1)
 * virtio_net_hdr_sz 12
 *  features mask (0xffffffffffffffff):
 *  features (0x50408000):
 *    VIRTIO_NET_F_MRG_RXBUF (15)
 *    VIRTIO_NET_F_MQ (22)
 * :
 *  Virtqueue 0 (TX)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 *   avail.flags 1 avail.idx 128 used.flags 1 used.idx 0
 *   kickfd 62 callfd 64 errfd -1
 *
 *   descriptor table:
 *    id          addr         len  flags  next      user_addr
 *   ===== ================== ===== ====== ===== ==================
 *   0     0x0000000010b6e974 2060  0x0002 1     0x00002aabbc76e974
 *   1     0x0000000010b6e034 2060  0x0002 2     0x00002aabbc76e034
 *   2     0x0000000010b6d6f4 2060  0x0002 3     0x00002aabbc76d6f4
 *   3     0x0000000010b6cdb4 2060  0x0002 4     0x00002aabbc76cdb4
 *   4     0x0000000010b6c474 2060  0x0002 5     0x00002aabbc76c474
 *   5     0x0000000010b6bb34 2060  0x0002 6     0x00002aabbc76bb34
 *   6     0x0000000010b6b1f4 2060  0x0002 7     0x00002aabbc76b1f4
 *   7     0x0000000010b6a8b4 2060  0x0002 8     0x00002aabbc76a8b4
 *   8     0x0000000010b69f74 2060  0x0002 9     0x00002aabbc769f74
 *   9     0x0000000010b69634 2060  0x0002 10    0x00002aabbc769634
 *   10    0x0000000010b68cf4 2060  0x0002 11    0x00002aabbc768cf4
 * :
 *   249   0x0000000000000000 0     0x0000 250   0x00002aab2b400000
 *   250   0x0000000000000000 0     0x0000 251   0x00002aab2b400000
 *   251   0x0000000000000000 0     0x0000 252   0x00002aab2b400000
 *   252   0x0000000000000000 0     0x0000 253   0x00002aab2b400000
 *   253   0x0000000000000000 0     0x0000 254   0x00002aab2b400000
 *   254   0x0000000000000000 0     0x0000 255   0x00002aab2b400000
 *   255   0x0000000000000000 0     0x0000 32768 0x00002aab2b400000
 *
 *  Virtqueue 1 (RX)
 *   qsz 256 last_avail_idx 0 last_used_idx 0
 * :
 * @cliexend
 * @endparblock
?*/
VLIB_CLI_COMMAND (show_vhost_user_command, static) = {
  .path = "show vhost-user",
  .short_help = "Show vhost-user interfaces",
  .args = CLI_ARGS (CLI_VALUE ("interface", cli_type_vhost_hw_interface,
			       .flags = CLI_F_OPTIONAL | CLI_F_REPEAT),
		    CLI_FLAG ("descriptors", .alias = "desc", .help = "show the descriptors"),
		    CLI_FLAG ("verbose")),
  .handler = show_vhost_user_command_fn,
  .is_structured = 1,
};
