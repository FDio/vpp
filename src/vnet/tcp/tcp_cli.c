/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#include <vnet/tcp/tcp.h>
#include <vnet/tcp/tcp_inlines.h>
#include <vnet/tcp/tcp_rack.h>
#include <vnet/dpo/receive_dpo.h>
#include <vnet/ip-neighbor/ip_neighbor.h>

const char *tcp_fsm_states[] = {
#define _(sym, str) str,
  foreach_tcp_fsm_state
#undef _
};

u8 *
format_tcp_state (u8 * s, va_list * args)
{
  u32 state = va_arg (*args, u32);

  if (state < TCP_N_STATES)
    s = format (s, "%s", tcp_fsm_states[state]);
  else
    s = format (s, "UNKNOWN (%d (0x%x))", state, state);
  return s;
}

const char *tcp_cfg_flags_str[] = {
#define _(sym, str) str,
  foreach_tcp_cfg_flag
#undef _
};

static u8 *
format_tcp_cfg_flags (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  int i, last = -1;

  for (i = 0; i < TCP_CFG_N_FLAG_BITS; i++)
    if (tc->cfg_flags & (1 << i))
      last = i;
  for (i = 0; i < last; i++)
    {
      if (tc->cfg_flags & (1 << i))
	s = format (s, "%s, ", tcp_cfg_flags_str[i]);
    }
  if (last >= 0)
    s = format (s, "%s", tcp_cfg_flags_str[last]);
  return s;
}

const char *tcp_connection_flags_str[] = {
#define _(sym, str) str,
  foreach_tcp_connection_flag
#undef _
};

static u8 *
format_tcp_connection_flags (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  int i, last = -1;

  for (i = 0; i < TCP_CONN_N_FLAG_BITS; i++)
    if (tc->flags & (1 << i))
      last = i;
  for (i = 0; i < last; i++)
    {
      if (tc->flags & (1 << i))
	s = format (s, "%s, ", tcp_connection_flags_str[i]);
    }
  if (last >= 0)
    s = format (s, "%s", tcp_connection_flags_str[last]);
  return s;
}

const char *tcp_conn_timers[] = {
#define _(sym, str) str,
  foreach_tcp_timer
#undef _
};

static u8 *
format_tcp_timers (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  int i, last = -1;

  for (i = 0; i < TCP_N_TIMERS; i++)
    if (tc->timers[i] != TCP_TIMER_HANDLE_INVALID)
      last = i;

  for (i = 0; i < last; i++)
    {
      if (tc->timers[i] != TCP_TIMER_HANDLE_INVALID)
	s = format (s, "%s,", tcp_conn_timers[i]);
    }

  if (last >= 0)
    s = format (s, "%s", tcp_conn_timers[i]);

  return s;
}

static u8 *
format_tcp_congestion_status (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  if (tcp_in_recovery (tc))
    s = format (s, "recovery");
  else if (tcp_in_fastrecovery (tc))
    s = format (s, "fastrecovery");
  else
    s = format (s, "none");
  return s;
}

static i32
tcp_rcv_wnd_available (tcp_connection_t * tc)
{
  return (i32) tc->rcv_wnd - (tc->rcv_nxt - tc->rcv_las);
}

static u8 *
format_tcp_congestion (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  u32 indent = format_get_indent (s), prr_space = 0;

  s = format (s, "%U ", format_tcp_congestion_status, tc);
  s = format (s, "algo %s cwnd %u ssthresh %u\n", tc->cc_algo->name, tc->cwnd, tc->ssthresh);
  s = format (s, "%Ucc space %u prev_cwnd %u prev_ssthresh %u\n",
	      format_white_space, indent, tcp_available_cc_snd_space (tc),
	      tc->prev_cwnd, tc->prev_ssthresh);
  s = format (s, "%Usnd_cong %u dupack %u\n", format_white_space, indent,
	      tc->snd_congestion - tc->iss, tc->rcv_dupacks);
  s = format (s, "%Urxt_bytes %u rxt_delivered %u prev_prr_delivered %u rxt_ts %u\n",
	      format_white_space, indent, tc->snd_rxt_bytes, tc->rxt_delivered,
	      tc->prev_prr_delivered, tcp_tstamp (tc) - tc->snd_rxt_ts);
  if (tcp_in_fastrecovery (tc))
    prr_space = tcp_fastrecovery_prr_snd_space (tc);
  s = format (s, "%Uprr_start %u prr_delivered %u prr space %u\n",
	      format_white_space, indent, tc->prr_start - tc->iss,
	      tc->prr_delivered, prr_space);
  if (tc->cc_algo->format)
    s = format (s, "%U%s: %U\n", format_white_space, indent, tc->cc_algo->name, tc->cc_algo->format,
		tc);
  return s;
}

static u8 *
format_tcp_stats (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  u32 indent = format_get_indent (s);
  s = format (s, "in segs %lu dsegs %lu bytes %lu dupacks %u\n",
	      tc->segs_in, tc->data_segs_in, tc->bytes_in, tc->dupacks_in);
  s = format (s, "%Uout segs %lu dsegs %lu bytes %lu dupacks %u\n",
	      format_white_space, indent, tc->segs_out,
	      tc->data_segs_out, tc->bytes_out, tc->dupacks_out);
  s = format (s, "%Ufr %u tr %u rxt segs %lu bytes %lu duration %.3f\n",
	      format_white_space, indent, tc->fr_occurences,
	      tc->tr_occurences, tc->segs_retrans, tc->bytes_retrans,
	      tcp_time_now_us (tc->c_thread_index) - tc->start_ts);
  s = format (s, "%Uerr wnd data below %u above %u ack below %u above %u",
	      format_white_space, indent, tc->errors.below_data_wnd,
	      tc->errors.above_data_wnd, tc->errors.below_ack_wnd,
	      tc->errors.above_ack_wnd);
  return s;
}

static u8 *
format_tcp_vars (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  s = format (s, " index: %u cfg: %U flags: %U timers: %U\n", tc->c_c_index,
	      format_tcp_cfg_flags, tc, format_tcp_connection_flags, tc,
	      format_tcp_timers, tc);
  s = format (s, " snd_una %u snd_nxt %u", tc->snd_una - tc->iss,
	      tc->snd_nxt - tc->iss);
  s = format (s, " rcv_nxt %u rcv_las %u\n",
	      tc->rcv_nxt - tc->irs, tc->rcv_las - tc->irs);
  s = format (s, " snd_wnd %u rcv_wnd %u rcv_wscale %u ",
	      tc->snd_wnd, tc->rcv_wnd, tc->rcv_wscale);
  s = format (s, "snd_wl1 %u snd_wl2 %u\n", tc->snd_wl1 - tc->irs,
	      tc->snd_wl2 - tc->iss);
  s = format (s, " flight size %u out space %u rcv_wnd_av %u",
	      tcp_flight_size (tc), tcp_available_output_snd_space (tc),
	      tcp_rcv_wnd_available (tc));
  s = format (s, " tsval_recent %u\n", tc->tsval_recent);
  s = format (s, " tsecr %u tsecr_last_ack %u tsval_recent_age %u",
	      tc->rcv_opts.tsecr, tc->tsecr_last_ack,
	      tcp_time_tstamp (tc->c_thread_index) - tc->tsval_recent_age);
  s = format (s, " snd_mss %u\n", tc->snd_mss);
  s = format (s, " rto %u rto_boff %u srtt %.1f us %.3f rttvar %.1f",
	      tc->rto / 1000, tc->rto_boff, tc->srtt / 1000.0,
	      tc->mrtt_us * 1e3, tc->rttvar / 1000.0);
  s = format (s, " rtt_ts %.4f rtt_seq %u\n", tc->rtt_ts,
	      tc->rtt_seq - tc->iss);
  s = format (s, " next_node %u opaque 0x%x fib_index %u sw_if_index %d\n",
	      tc->next_node_index, tc->next_node_opaque, tc->c_fib_index,
	      tc->sw_if_index);
  s = format (s, " cong:   %U", format_tcp_congestion, tc);

  if (tc->state >= TCP_STATE_ESTABLISHED)
    {
      s = format (s, " sboard: %U\n", format_tcp_scoreboard, &tc->sack_sb,
		  tc);
      if (tc->bt)
	{
	  s = format (s, " bt:     %U\n", format_tcp_bt_stats, tc);
	  if (tcp_rack_enabled (tc))
	    {
	      tcp_rack_state_t *rack = tcp_rack_get_state (tc);

	      s = format (s,
			  "         rack: end %u rtt %.3fms min_rtt %.3fms reo_wnd "
			  "%.3fms reo_mult %u reo_persist %u reo_seen %u\n",
			  rack->rtt > 0.0 ? rack->end_seq - tc->iss : 0, rack->rtt * 1e3,
			  rack->min_rtt * 1e3, tcp_rack_reo_wnd (tc) * 1e3, rack->reo_wnd_mult,
			  rack->reo_wnd_persist, tcp_rack_reordered (tc));
	      s = format (s, "         tlp: end %u pending %u retrans %u\n",
			  rack->tlp_end_seq ? rack->tlp_end_seq - tc->iss : 0,
			  !!(tc->flags & TCP_CONN_TLP_PENDING),
			  !!(rack->flags & TCP_RACK_F_TLP_IS_RXT));
	    }
	}
      s = format (s, " stats: %U\n", format_tcp_stats, tc);
    }
  if (tcp_sack_has_blocks (tc))
    s = format (s, " sacks tx: %U\n", format_tcp_sacks, tc);
  else if (tc->state < TCP_STATE_ESTABLISHED)
    s = format (s, "\n");

  return s;
}

u8 *
format_tcp_connection_id (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  if (!tc)
    return s;
  if (tc->c_is_ip4)
    {
      s = format (s, "[%d:%d][%s] %U:%d->%U:%d", tc->c_thread_index,
		  tc->c_s_index, "T", format_ip4_address, &tc->c_lcl_ip4,
		  clib_net_to_host_u16 (tc->c_lcl_port), format_ip4_address,
		  &tc->c_rmt_ip4, clib_net_to_host_u16 (tc->c_rmt_port));
    }
  else
    {
      s = format (s, "[%d:%d][%s] %U:%d->%U:%d", tc->c_thread_index,
		  tc->c_s_index, "T", format_ip6_address, &tc->c_lcl_ip6,
		  clib_net_to_host_u16 (tc->c_lcl_port), format_ip6_address,
		  &tc->c_rmt_ip6, clib_net_to_host_u16 (tc->c_rmt_port));
    }

  return s;
}

u8 *
format_tcp_listener_connection (u8 *s, va_list *args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);

  s = format (s, " index: %u cfg_flags: %U cong_algo: %s snd_mss: %u\n",
	      tc->c_c_index, format_tcp_cfg_flags, tc, tc->cc_algo->name,
	      tc->snd_mss);
  s = format (s, " next_node %u opaque 0x%x fib_index %u sw_if_index %d\n", tc->next_node_index,
	      tc->next_node_opaque, tc->c_fib_index, tc->sw_if_index);

  return s;
}

u8 *
format_tcp_connection (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  transport_fmt_req_t fmt = { .as_u32 = va_arg (*args, u32) };

  if (!tc)
    return s;

  if (!transport_fmt_req_is_explicit (fmt))
    {
      s = format (s, "%-" SESSION_CLI_ID_LEN "U", format_tcp_connection_id, tc);
      if (fmt.level)
	{
	  s = format (s, "%-" SESSION_CLI_STATE_LEN "U", format_tcp_state, tc->state);
	  if (fmt.level > 1)
	    s = format (s, "\n%U", format_tcp_vars, tc);
	}
      return s;
    }

  if (fmt.conn_id)
    s = format (s, "%U", format_tcp_connection_id, tc);
  if (fmt.transport_state)
    {
      if (fmt.conn_id)
	s = format (s, "\t");
      s = format (s, "%U", format_tcp_state, tc->state);
    }
  if (fmt.transport_detail)
    s = format (s, "\n%U", format_tcp_vars, tc);

  return s;
}

u8 *
format_tcp_sacks (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);

  sack_block_t *kept = tcp_snd_kept_sacks (tc);
  u32 i;

  /* As acks report them, newest first */
  for (i = 0; i < tc->n_snd_sacks; i++)
    s = format (s, "%s[%u, %u)", i ? " " : " newest ", kept[i].start - tc->irs,
		kept[i].end - tc->irs);
  if (tcp_dsack_is_pending (tc))
    s = format (s, " dsack [%u, %u)", tcp_snd_dsack (tc)->start - tc->irs,
		tcp_snd_dsack (tc)->end - tc->irs);
  return s;
}

u8 *
format_tcp_rcv_sacks (u8 * s, va_list * args)
{
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  sack_block_t *sacks = tc->rcv_opts.sacks;
  sack_block_t *block;
  int i, len = 0;

  len = vec_len (sacks);
  for (i = 0; i < len - 1; i++)
    {
      block = &sacks[i];
      s = format (s, " start %u end %u\n", block->start - tc->iss,
		  block->end - tc->iss);
    }
  if (len)
    {
      block = &sacks[len - 1];
      s = format (s, " start %u end %u", block->start - tc->iss,
		  block->end - tc->iss);
    }
  return s;
}

static u8 *
format_tcp_sack_hole (u8 * s, va_list * args)
{
  sack_scoreboard_hole_t *hole = va_arg (*args, sack_scoreboard_hole_t *);
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  if (tc)
    s = format (s, "  [%u, %u]", hole->start - tc->iss, hole->end - tc->iss);
  else
    s = format (s, "  [%u, %u]", hole->start, hole->end);
  return s;
}

u8 *
format_tcp_scoreboard (u8 * s, va_list * args)
{
  sack_scoreboard_t *sb = va_arg (*args, sack_scoreboard_t *);
  tcp_connection_t *tc = va_arg (*args, tcp_connection_t *);
  sack_scoreboard_hole_t *hole;
  u32 indent = format_get_indent (s);

  s = format (s, "sacked %u lost %u high_sacked %u is_reneging %u reorder %u\n", sb->sacked_bytes,
	      sb->lost_bytes, sb->high_sacked - tc->iss, tcp_scoreboard_is_reneging (sb),
	      sb->reorder);
  s = format (s, "%Ucur_rxt_hole %u high_rxt %u rxt_frontier %u rescue_rxt %u", format_white_space,
	      indent, sb->cur_rxt_hole, sb->high_rxt - tc->iss, sb->rxt_frontier - tc->iss,
	      sb->rescue_rxt - tc->iss);

  hole = scoreboard_first_hole (sb);
  if (hole)
    s = format (s, "\n%Uhead %u tail %u %u holes:\n%U", format_white_space,
		indent, sb->head, sb->tail, pool_elts (sb->holes),
		format_white_space, indent);

  while (hole)
    {
      s = format (s, "%U", format_tcp_sack_hole, hole, tc);
      hole = scoreboard_next_hole (sb, hole);
    }

  return s;
}

/**
 * \brief Configure an ipv4 source address range
 * @param vm vlib_main_t pointer
 * @param start first ipv4 address in the source address range
 * @param end last ipv4 address in the source address range
 * @param table_id VRF / table ID, 0 for the default FIB
 * @return 0 if all OK, else an error indication from api_errno.h
 */

int
tcp_configure_v4_source_address_range (vlib_main_t * vm,
				       ip4_address_t * start,
				       ip4_address_t * end, u32 table_id)
{
  u32 start_host_byte_order, end_host_byte_order;
  fib_prefix_t prefix;
  fib_node_index_t fei;
  u32 fib_index = 0;
  u32 sw_if_index;
  int rv;

  clib_memset (&prefix, 0, sizeof (prefix));

  fib_index = fib_table_find (FIB_PROTOCOL_IP4, table_id);

  if (fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;

  start_host_byte_order = clib_net_to_host_u32 (start->as_u32);
  end_host_byte_order = clib_net_to_host_u32 (end->as_u32);

  /* sanity check for reversed args or some such */
  if ((end_host_byte_order - start_host_byte_order) > (10 << 10))
    return VNET_API_ERROR_INVALID_ARGUMENT;

  /* Lookup the last address, to identify the interface involved */
  prefix.fp_len = 32;
  prefix.fp_proto = FIB_PROTOCOL_IP4;
  memcpy (&prefix.fp_addr.ip4, end, sizeof (ip4_address_t));

  fei = fib_table_lookup (fib_index, &prefix);

  /* Couldn't find route to destination. Bail out. */
  if (fei == FIB_NODE_INDEX_INVALID)
    return VNET_API_ERROR_NEXT_HOP_NOT_IN_FIB;

  sw_if_index = fib_entry_get_resolving_interface (fei);
  if (sw_if_index == (u32) ~0)
    return VNET_API_ERROR_NO_MATCHING_INTERFACE;

  /* Configure proxy arp across the range */
  rv = ip4_neighbor_proxy_add (fib_index, start, end);

  if (rv)
    return rv;

  rv = ip4_neighbor_proxy_enable (sw_if_index);

  if (rv)
    return rv;

  do
    {
      dpo_id_t dpo = DPO_INVALID;

      vec_add1 (tcp_cfg.ip4_src_addrs, start[0]);

      /* Add local adjacencies for the range */

      receive_dpo_add_or_lock (DPO_PROTO_IP4, sw_if_index /* sw_if_index */,
			       NULL, &dpo);
      prefix.fp_len = 32;
      prefix.fp_proto = FIB_PROTOCOL_IP4;
      prefix.fp_addr.ip4.as_u32 = start->as_u32;

      fib_table_entry_special_dpo_update (fib_index,
					  &prefix,
					  FIB_SOURCE_API,
					  FIB_ENTRY_FLAG_EXCLUSIVE, &dpo);
      dpo_reset (&dpo);

      start_host_byte_order++;
      start->as_u32 = clib_host_to_net_u32 (start_host_byte_order);
    }
  while (start_host_byte_order <= end_host_byte_order);

  return 0;
}

/**
 * \brief Configure an ipv6 source address range
 * @param vm vlib_main_t pointer
 * @param start first ipv6 address in the source address range
 * @param end last ipv6 address in the source address range
 * @param table_id VRF / table ID, 0 for the default FIB
 * @return 0 if all OK, else an error indication from api_errno.h
 */

int
tcp_configure_v6_source_address_range (vlib_main_t * vm,
				       ip6_address_t * start,
				       ip6_address_t * end, u32 table_id)
{
  fib_prefix_t prefix;
  u32 fib_index = 0;
  fib_node_index_t fei;
  u32 sw_if_index;

  clib_memset (&prefix, 0, sizeof (prefix));

  fib_index = fib_table_find (FIB_PROTOCOL_IP6, table_id);

  if (fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;

  while (1)
    {
      int i;
      ip6_address_t tmp;
      dpo_id_t dpo = DPO_INVALID;

      /* Remember this address */
      vec_add1 (tcp_cfg.ip6_src_addrs, start[0]);

      /* Lookup the prefix, to identify the interface involved */
      prefix.fp_len = 128;
      prefix.fp_proto = FIB_PROTOCOL_IP6;
      memcpy (&prefix.fp_addr.ip6, start, sizeof (ip6_address_t));

      fei = fib_table_lookup (fib_index, &prefix);

      /* Couldn't find route to destination. Bail out. */
      if (fei == FIB_NODE_INDEX_INVALID)
	return VNET_API_ERROR_NEXT_HOP_NOT_IN_FIB;

      sw_if_index = fib_entry_get_resolving_interface (fei);

      if (sw_if_index == (u32) ~ 0)
	return VNET_API_ERROR_NO_MATCHING_INTERFACE;

      /* Add a proxy neighbor discovery entry for this address */
      ip6_neighbor_proxy_add (sw_if_index, start);

      /* Add a receive adjacency for this address */
      receive_dpo_add_or_lock (DPO_PROTO_IP6, sw_if_index /* sw_if_index */,
			       NULL, &dpo);

      fib_table_entry_special_dpo_update (fib_index,
					  &prefix,
					  FIB_SOURCE_API,
					  FIB_ENTRY_FLAG_EXCLUSIVE, &dpo);
      dpo_reset (&dpo);

      /* Done with the entire range? */
      if (!memcmp (start, end, sizeof (start[0])))
	break;

      /* Increment the address. DGMS. */
      tmp = start[0];
      for (i = 15; i >= 0; i--)
	{
	  tmp.as_u8[i] += 1;
	  if (tmp.as_u8[i] != 0)
	    break;
	}
      start[0] = tmp;
    }
  return 0;
}

static clib_error_t *
tcp_src_address_fn (vlib_main_t * vm,
		    unformat_input_t * input, vlib_cli_command_t * cmd_arg)
{
  ip4_address_t v4start, v4end;
  ip6_address_t v6start, v6end;
  u32 table_id = 0;
  int v4set = 0;
  int v6set = 0;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U - %U", unformat_ip4_address, &v4start,
		    unformat_ip4_address, &v4end))
	v4set = 1;
      else if (unformat (input, "%U", unformat_ip4_address, &v4start))
	{
	  memcpy (&v4end, &v4start, sizeof (v4start));
	  v4set = 1;
	}
      else if (unformat (input, "%U - %U", unformat_ip6_address, &v6start,
			 unformat_ip6_address, &v6end))
	v6set = 1;
      else if (unformat (input, "%U", unformat_ip6_address, &v6start))
	{
	  memcpy (&v6end, &v6start, sizeof (v6start));
	  v6set = 1;
	}
      else if (unformat (input, "fib-table %d", &table_id))
	;
      else
	break;
    }

  if (!v4set && !v6set)
    return clib_error_return (0, "at least one v4 or v6 address required");

  if (v4set)
    {
      rv = tcp_configure_v4_source_address_range (vm, &v4start, &v4end,
						  table_id);
      switch (rv)
	{
	case 0:
	  break;

	case VNET_API_ERROR_NO_SUCH_FIB:
	  return clib_error_return (0, "Invalid table-id %d", table_id);

	case VNET_API_ERROR_INVALID_ARGUMENT:
	  return clib_error_return (0, "Invalid address range %U - %U",
				    format_ip4_address, &v4start,
				    format_ip4_address, &v4end);
	default:
	  return clib_error_return (0, "error %d", rv);
	  break;
	}
    }
  if (v6set)
    {
      rv = tcp_configure_v6_source_address_range (vm, &v6start, &v6end,
						  table_id);
      switch (rv)
	{
	case 0:
	  break;

	case VNET_API_ERROR_NO_SUCH_FIB:
	  return clib_error_return (0, "Invalid table-id %d", table_id);

	default:
	  return clib_error_return (0, "error %d", rv);
	  break;
	}
    }
  return 0;
}

VLIB_CLI_COMMAND (tcp_src_address_command, static) =
{
  .path = "tcp src-address",
  .short_help = "tcp src-address <ip-addr> [- <ip-addr>] add src address range",
  .function = tcp_src_address_fn,
};

static u8 *
tcp_scoreboard_dump_trace (u8 * s, sack_scoreboard_t * sb)
{
#if TCP_SCOREBOARD_TRACE

  scoreboard_trace_elt_t *block;
  int i = 0;

  if (!sb->trace)
    return s;

  s = format (s, "scoreboard trace:");
  vec_foreach (block, sb->trace)
    {
      s = format (s, "{%u, %u, %u, %u, %u}, ", block->start, block->end, block->ack, block->snd_nxt,
		  block->group);
      if ((++i % 3) == 0)
	s = format (s, "\n");
    }
  return s;
#else
  return 0;
#endif
}

static clib_error_t *
tcp_show_scoreboard_trace_fn (vlib_main_t * vm, unformat_input_t * input,
			      vlib_cli_command_t * cmd_arg)
{
  transport_connection_t *tconn = 0;
  tcp_connection_t *tc;
  u8 *s = 0;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_transport_connection, &tconn,
		    TRANSPORT_PROTO_TCP))
	;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (!TCP_SCOREBOARD_TRACE)
    {
      vlib_cli_output (vm, "scoreboard tracing not enabled");
      return 0;
    }

  tc = tcp_get_connection_from_transport (tconn);
  s = tcp_scoreboard_dump_trace (s, &tc->sack_sb);
  vlib_cli_output (vm, "%v", s);
  return 0;
}

VLIB_CLI_COMMAND (tcp_show_scoreboard_trace_command, static) =
{
  .path = "show tcp scoreboard trace",
  .short_help = "show tcp scoreboard trace <connection>",
  .function = tcp_show_scoreboard_trace_fn,
};

u8 *
tcp_scoreboard_replay (u8 * s, tcp_connection_t * tc, u8 verbose)
{
  int i, trace_len;
  scoreboard_trace_elt_t *trace;
  u32 next_ack, left, group, has_new_ack = 0;
  tcp_connection_t _placeholder_tc, *placeholder_tc = &_placeholder_tc;
  tcp_ack_ctx_t ac = {};
  sack_block_t *block;

  if (!TCP_SCOREBOARD_TRACE)
    {
      s = format (s, "scoreboard tracing not enabled");
      return s;
    }

  if (!tc)
    return s;

  clib_memset (placeholder_tc, 0, sizeof (*placeholder_tc));
  tcp_connection_timers_init (placeholder_tc);
  scoreboard_init (&placeholder_tc->sack_sb);

#if TCP_SCOREBOARD_TRACE
  trace = tc->sack_sb.trace;
  trace_len = vec_len (tc->sack_sb.trace);
#endif

  for (i = 0; i < trace_len; i++)
    {
      if (trace[i].ack != 0)
	{
	  placeholder_tc->snd_una = trace[i].ack - 1448;
	  placeholder_tc->snd_nxt = trace[i].ack;
	}
    }

  left = 0;
  while (left < trace_len)
    {
      group = trace[left].group;
      vec_reset_length (placeholder_tc->rcv_opts.sacks);
      has_new_ack = 0;
      while (trace[left].group == group)
	{
	  if (trace[left].ack != 0)
	    {
	      if (verbose)
		s = format (s, "Adding ack %u, snd_nxt %u, segs: ", trace[left].ack,
			    trace[left].snd_nxt);
	      placeholder_tc->snd_nxt = trace[left].snd_nxt;
	      next_ack = trace[left].ack;
	      has_new_ack = 1;
	    }
	  else
	    {
	      if (verbose)
		s = format (s, "[%u, %u], ", trace[left].start,
			    trace[left].end);
	      vec_add2 (placeholder_tc->rcv_opts.sacks, block, 1);
	      block->start = trace[left].start;
	      block->end = trace[left].end;
	    }
	  left++;
	}

      /* Push segments */
      if (vec_len (placeholder_tc->rcv_opts.sacks))
	placeholder_tc->rcv_opts.flags |= TCP_OPTS_FLAG_SACK;
      else
	placeholder_tc->rcv_opts.flags &= ~TCP_OPTS_FLAG_SACK;
      placeholder_tc->rcv_opts.n_sack_blocks = vec_len (placeholder_tc->rcv_opts.sacks);
      clib_memset (&ac, 0, sizeof (ac));
      tcp_ack_handle_feedback (placeholder_tc, next_ack, &ac);
      if (ac.ack_flags & TCP_ACK_F_DETECT_LOSS)
	tcp_loss_on_ack (placeholder_tc, &ac);
      if (has_new_ack)
	placeholder_tc->snd_una = next_ack;

      if (verbose)
	s =
	  format (s, "result: %U", format_tcp_scoreboard, &placeholder_tc->sack_sb, placeholder_tc);
    }
  s = format (s, "result: %U", format_tcp_scoreboard, &placeholder_tc->sack_sb, placeholder_tc);

  return s;
}

static clib_error_t *
tcp_scoreboard_trace_fn (vlib_main_t * vm, unformat_input_t * input,
			 vlib_cli_command_t * cmd_arg)
{
  transport_connection_t *tconn = 0;
  tcp_connection_t *tc = 0;
  u8 *str = 0;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_transport_connection, &tconn,
		    TRANSPORT_PROTO_TCP))
	;
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }

  if (!TCP_SCOREBOARD_TRACE)
    {
      vlib_cli_output (vm, "scoreboard tracing not enabled");
      return 0;
    }

  tc = tcp_get_connection_from_transport (tconn);
  if (!tc)
    {
      vlib_cli_output (vm, "connection not found");
      return 0;
    }
  str = tcp_scoreboard_replay (str, tc, 1);
  vlib_cli_output (vm, "%v", str);
  return 0;
}

VLIB_CLI_COMMAND (tcp_replay_scoreboard_command, static) =
{
  .path = "tcp replay scoreboard",
  .short_help = "tcp replay scoreboard <connection>",
  .function = tcp_scoreboard_trace_fn,
};

static clib_error_t *
show_tcp_punt_fn (vlib_main_t * vm, unformat_input_t * input,
		  vlib_cli_command_t * cmd_arg)
{
  tcp_main_t *tm = vnet_get_tcp_main ();
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);
  vlib_cli_output (vm, "IPv4 TCP punt: %s",
		   tm->punt_unknown4 ? "enabled" : "disabled");
  vlib_cli_output (vm, "IPv6 TCP punt: %s",
		   tm->punt_unknown6 ? "enabled" : "disabled");
  return 0;
}
VLIB_CLI_COMMAND (show_tcp_punt_command, static) =
{
  .path = "show tcp punt",
  .short_help = "show tcp punt",
  .function = show_tcp_punt_fn,
};

static u8 *
format_tcp_cfg (u8 *s, va_list *args)
{
  tcp_configuration_t tm_cfg = va_arg (*args, tcp_configuration_t);

  s = format (s, "max rx fifo size: %U\n", format_memory_size, (uword) tm_cfg.max_rx_fifo);
  s = format (s, "min rx fifo size: %U\n", format_memory_size, (uword) tm_cfg.min_rx_fifo);
  s = format (s, "default mtu: %u\n", tm_cfg.default_mtu);
  s = format (s, "initial cwnd multiplier: %u\n", tm_cfg.initial_cwnd_multiplier);
  s = format (s, "tx pacing: %s\n",
	      tm_cfg.enable_tx_pacing ? "enabled" : "disabled");
  s = format (s, "rack loss detection: %s\n", tm_cfg.enable_rack ? "enabled" : "disabled");
  s = format (s, "tso: %s\n", tm_cfg.allow_tso ? "allowed" : "disallowed");
  s = format (s, "checksum offload: %s\n",
	      tm_cfg.csum_offload ? "enabled" : "disabled");
  s = format (s, "dsack: %s\n", tm_cfg.enable_dsack ? "enabled" : "disabled");
  s = format (s, "byte tracker: %s\n", tm_cfg.enable_byte_tracker ? "enabled" : "disabled");
  s = format (s, "congestion control algorithm: %s\n",
	      tcp_cc_algo_get (tm_cfg.cc_algo)->name);
  s = format (s, "min rwnd update ack: %u\n", tm_cfg.rwnd_min_update_ack);
  s = format (s, "max gso packet size: %U\n", format_memory_size, (uword) tm_cfg.max_gso_size);
  s = format (s, "close_wait time: %u sec\n",
	      (u32) (tm_cfg.closewait_time * TCP_TIMER_TICK));
  s = format (s, "time_wait time: %u sec\n",
	      (u32) (tm_cfg.timewait_time * TCP_TIMER_TICK));
  s = format (s, "fin_wait1 time: %u sec\n",
	      (u32) (tm_cfg.finwait1_time * TCP_TIMER_TICK));
  s = format (s, "fin_wait2 time: %u sec\n",
	      (u32) (tm_cfg.finwait2_time * TCP_TIMER_TICK));
  s = format (s, "last_ack time: %u sec\n",
	      (u32) (tm_cfg.lastack_time * TCP_TIMER_TICK));
  s = format (s, "fin_ack time: %u sec\n",
	      (u32) (tm_cfg.closing_time * TCP_TIMER_TICK));
  s = format (s, "syn_rcvd time: %u sec\n",
	      (u32) (tm_cfg.syn_rcvd_time * TCP_TICK));
  s = format (s, "syn_sent time: %u sec\n", (u32) (tm_cfg.syn_sent_time * TCP_TICK));
  s = format (s, "max rto backoffs: %u\n", tm_cfg.max_rto_backoffs);
  s = format (s, "tcp allocation error cleanup time: %0.2f sec\n",
	      (f32) (tm_cfg.alloc_err_timeout * TCP_TIMER_TICK));
  s = format (s, "connection cleanup time: %.2f sec\n", tm_cfg.cleanup_time);
  s = format (s, "tcp preallocated connections: %u\n", tm_cfg.preallocated_connections);
  s = format (s, "tcp initial connections per worker: %u", tm_cfg.initial_connections_per_worker);

  return s;
}

static clib_error_t *
show_tcp_cfg_fn (vlib_main_t *vm, unformat_input_t *input,
		 vlib_cli_command_t *cmd)
{
  tcp_main_t *tm = vnet_get_tcp_main ();

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);
  vlib_cli_output (vm, "-----------");
  vlib_cli_output (vm, "tcp config");
  vlib_cli_output (vm, "-----------");
  vlib_cli_output (vm, "%U\n", format_tcp_cfg, tm->cfg);

  return 0;
}

VLIB_CLI_COMMAND (show_tcp_cfg_command, static) = {
  .path = "show tcp config",
  .short_help = "show tcp config",
  .function = show_tcp_cfg_fn,
};

uword
unformat_tcp_cc_algo (unformat_input_t *input, va_list *va)
{
  tcp_cc_algorithm_type_e *result = va_arg (*va, tcp_cc_algorithm_type_e *);
  tcp_main_t *tm = &tcp_main;
  char *cc_algo_name;
  u8 found = 0;
  uword *p;

  if (unformat (input, "%s", &cc_algo_name) &&
      ((p = hash_get_mem (tm->cc_algo_by_name, cc_algo_name))))
    {
      *result = *p;
      found = 1;
    }

  vec_free (cc_algo_name);
  return found;
}

static clib_error_t *
tcp_set_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u8 byte_tracker_set = 0;
  u8 csum_offload_set = 0;
  u8 dsack_set = 0;
  u8 mtu_set = 0;
  u8 initial_cwnd_set = 0;
  u8 rack_set = 0;
  u8 cc_algo_set = 0;
  u8 max_rto_backoffs_set = 0;
  u32 mtu, min_mtu = 1280, initial_cwnd_multiplier, max_rto_backoffs;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "csum-offload"))
	{
	  if (unformat (input, "enable") || unformat (input, "on"))
	    tcp_cfg.csum_offload = 1;
	  else if (unformat (input, "disable") || unformat (input, "off"))
	    tcp_cfg.csum_offload = 0;
	  else
	    return clib_error_return (0, "expected enable or disable for "
					 "csum-offload");
	  csum_offload_set = 1;
	}
      else if (unformat (input, "rack"))
	{
	  /* Apply to new connections. */
	  tcp_cfg.enable_rack = 1;
	  rack_set = 1;
	}
      else if (unformat (input, "no-rack"))
	{
	  tcp_cfg.enable_rack = 0;
	  rack_set = 1;
	}
      else if (unformat (input, "byte-tracker"))
	{
	  if (unformat (input, "enable") || unformat (input, "on"))
	    tcp_cfg.enable_byte_tracker = 1;
	  else if (unformat (input, "disable") || unformat (input, "off"))
	    tcp_cfg.enable_byte_tracker = 0;
	  else
	    return clib_error_return (0, "expected enable or disable for "
					 "byte-tracker");

	  byte_tracker_set = 1;
	}
      else if (unformat (input, "dsack"))
	{
	  if (unformat (input, "enable") || unformat (input, "on"))
	    tcp_cfg.enable_dsack = 1;
	  else if (unformat (input, "disable") || unformat (input, "off"))
	    tcp_cfg.enable_dsack = 0;
	  else
	    return clib_error_return (0, "expected enable or disable for "
					 "dsack");

	  dsack_set = 1;
	}
      else if (unformat (input, "mtu %u", &mtu))
	{
	  if (mtu < min_mtu)
	    return clib_error_return (0, "mtu must be at least %u", min_mtu);
	  if (mtu > CLIB_U16_MAX)
	    return clib_error_return (0, "mtu must not exceed %u", CLIB_U16_MAX);
	  tcp_cfg.default_mtu = mtu;
	  mtu_set = 1;
	}
      else if (unformat (input, "initial-cwnd-multiplier %u", &initial_cwnd_multiplier))
	{
	  if (initial_cwnd_multiplier > CLIB_U16_MAX)
	    return clib_error_return (0,
				      "initial cwnd multiplier must not "
				      "exceed %u",
				      CLIB_U16_MAX);
	  tcp_cfg.initial_cwnd_multiplier = initial_cwnd_multiplier;
	  initial_cwnd_set = 1;
	}
      else if (unformat (input, "cc-algo %U", unformat_tcp_cc_algo, &tcp_cfg.cc_algo))
	{
	  cc_algo_set = 1;
	}
      else if (unformat (input, "max-rto-backoffs %u", &max_rto_backoffs))
	{
	  if (!max_rto_backoffs)
	    return clib_error_return (0, "max-rto-backoffs must be positive");
	  tcp_cfg.max_rto_backoffs = max_rto_backoffs;
	  max_rto_backoffs_set = 1;
	}
      else
	return clib_error_return (0, "unknown input `%U'", format_unformat_error, input);
    }

  if (!byte_tracker_set && !csum_offload_set && !dsack_set && !mtu_set && !initial_cwnd_set &&
      !rack_set && !cc_algo_set && !max_rto_backoffs_set)
    return clib_error_return (0, "expected byte-tracker, csum-offload, "
				 "dsack, mtu, initial-cwnd-multiplier, [no-]rack, "
				 "cc-algo or max-rto-backoffs");

  if (byte_tracker_set)
    vlib_cli_output (vm, "TCP byte tracker for new connections: %s",
		     tcp_cfg.enable_byte_tracker ? "enabled" : "disabled");
  if (csum_offload_set)
    vlib_cli_output (vm, "TCP checksum offload: %s", tcp_cfg.csum_offload ? "enabled" : "disabled");
  if (dsack_set)
    vlib_cli_output (vm, "TCP D-SACK for new connections: %s",
		     tcp_cfg.enable_dsack ? "enabled" : "disabled");
  if (mtu_set)
    vlib_cli_output (vm, "TCP default mtu: %u", tcp_cfg.default_mtu);
  if (initial_cwnd_set)
    vlib_cli_output (vm, "TCP initial cwnd multiplier for new connections: %u",
		     tcp_cfg.initial_cwnd_multiplier);
  if (rack_set)
    vlib_cli_output (vm, "TCP RACK loss detection: %s",
		     tcp_cfg.enable_rack ? "enabled" : "disabled");
  if (cc_algo_set)
    vlib_cli_output (vm, "TCP congestion control for new connections: %s",
		     tcp_cc_algo_get (tcp_cfg.cc_algo)->name);
  if (max_rto_backoffs_set)
    vlib_cli_output (vm, "TCP max rto backoffs: %u", tcp_cfg.max_rto_backoffs);
  return 0;
}

VLIB_CLI_COMMAND (tcp_set_command, static) = {
  .path = "set tcp",
  .short_help = "set tcp [byte-tracker [enable|disable]] "
		"[csum-offload [enable|disable]] [dsack [enable|disable]] "
		"[mtu <mtu>] [initial-cwnd-multiplier <n>] [rack|no-rack] "
		"[cc-algo <name>] [max-rto-backoffs <n>]",
  .function = tcp_set_fn,
};

static clib_error_t *
show_tcp_stats_fn (vlib_main_t * vm, unformat_input_t * input,
		   vlib_cli_command_t * cmd)
{
  tcp_main_t *tm = vnet_get_tcp_main ();
  tcp_worker_ctx_t *wrk;
  u32 thread;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);
  for (thread = 0; thread < vec_len (tm->wrk); thread++)
    {
      wrk = tcp_get_worker (thread);
      vlib_cli_output (vm, "Thread %u:\n", thread);

      if (clib_fifo_elts (wrk->pending_timers))
	vlib_cli_output (vm, " %lu pending timers",
			 clib_fifo_elts (wrk->pending_timers));

#define _(name, type, str)                                                                         \
  if (wrk->stats.name)                                                                             \
    vlib_cli_output (vm, " %llu %s", (u64) wrk->stats.name, str);
      foreach_tcp_wrk_stat
#undef _
    }

  return 0;
}

VLIB_CLI_COMMAND (show_tcp_stats_command, static) =
{
  .path = "show tcp stats",
  .short_help = "show tcp stats",
  .function = show_tcp_stats_fn,
};

static clib_error_t *
clear_tcp_stats_fn (vlib_main_t * vm, unformat_input_t * input,
		    vlib_cli_command_t * cmd)
{
  tcp_main_t *tm = vnet_get_tcp_main ();
  tcp_worker_ctx_t *wrk;
  u32 thread;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);

  for (thread = 0; thread < vec_len (tm->wrk); thread++)
    {
      wrk = tcp_get_worker (thread);
      clib_memset (&wrk->stats, 0, sizeof (wrk->stats));
    }

  return 0;
}

VLIB_CLI_COMMAND (clear_tcp_stats_command, static) =
{
  .path = "clear tcp stats",
  .short_help = "clear tcp stats",
  .function = clear_tcp_stats_fn,
};

uword
unformat_tcp_cc_algo_cfg (unformat_input_t * input, va_list * va)
{
  tcp_main_t *tm = vnet_get_tcp_main ();
  tcp_cc_algorithm_t *cc_alg;
  unformat_input_t sub_input;
  int found = 0;

  vec_foreach (cc_alg, tm->cc_algos)
  {
    if (!unformat (input, cc_alg->name))
      continue;

    if (cc_alg->unformat_cfg
	&& unformat (input, "%U", unformat_vlib_cli_sub_input, &sub_input))
      {
	if (cc_alg->unformat_cfg (&sub_input))
	  found = 1;
      }
  }
  return found;
}

static clib_error_t *
tcp_config_fn (vlib_main_t * vm, unformat_input_t * input)
{
  u32 cwnd_multiplier, tmp_time, mtu, max_gso_size, tmp;
  uword memory_size;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "preallocated-connections %d",
		    &tcp_cfg.preallocated_connections))
	;
      else if (unformat (input, "initial-connections-per-worker %u",
			 &tcp_cfg.initial_connections_per_worker))
	;
      /* Config deprecated. Will be removed in a later release */
      else if (unformat (input, "preallocated-half-open-connections %d", &tmp))
	;
      else if (unformat (input, "buffer-fail-fraction %f",
			 &tcp_cfg.buffer_fail_fraction))
	;
      else if (unformat (input, "max-rx-fifo %U", unformat_memory_size,
			 &memory_size))
	{
	  if (memory_size >= 0x100000000)
	    {
	      return clib_error_return
		(0, "max-rx-fifo %llu (0x%llx) too large", memory_size,
		 memory_size);
	    }
	  tcp_cfg.max_rx_fifo = memory_size;
	}
      else if (unformat (input, "min-rx-fifo %U", unformat_memory_size,
			 &memory_size))
	{
	  if (memory_size >= 0x100000000)
	    {
	      return clib_error_return
		(0, "min-rx-fifo %llu (0x%llx) too large", memory_size,
		 memory_size);
	    }
	  tcp_cfg.min_rx_fifo = memory_size;
	}
      else if (unformat (input, "mtu %u", &mtu))
	{
	  if (mtu > CLIB_U16_MAX)
	    return clib_error_return (0, "mtu must not exceed %u", CLIB_U16_MAX);
	  tcp_cfg.default_mtu = mtu;
	}
      else if (unformat (input, "rwnd-min-update-ack %d",
			 &tcp_cfg.rwnd_min_update_ack))
	;
      else if (unformat (input, "initial-cwnd-multiplier %u", &cwnd_multiplier))
	tcp_cfg.initial_cwnd_multiplier = cwnd_multiplier;
      else if (unformat (input, "no-tx-pacing"))
	tcp_cfg.enable_tx_pacing = 0;
      else if (unformat (input, "rack"))
	tcp_cfg.enable_rack = 1;
      else if (unformat (input, "no-rack"))
	tcp_cfg.enable_rack = 0;
      else if (unformat (input, "tso"))
	tcp_cfg.allow_tso = 1;
      else if (unformat (input, "no-csum-offload"))
	tcp_cfg.csum_offload = 0;
      else if (unformat (input, "no-dsack"))
	tcp_cfg.enable_dsack = 0;
      else if (unformat (input, "byte-tracker"))
	tcp_cfg.enable_byte_tracker = 1;
      else if (unformat (input, "postponed-acks-per-connection %u", &tmp))
	{
	  /* Counted by a u8, see tcp_connection_t */
	  if (tmp > CLIB_U8_MAX)
	    return clib_error_return (0, "postponed-acks-per-connection must not exceed %u",
				      CLIB_U8_MAX);
	  tcp_cfg.max_postponed_acks = tmp;
	}
      else if (unformat (input, "postponed-acks-per-worker %u", &tmp))
	{
	  /* Linked by u16 indices, see tcp_postponed_ack_t */
	  if (tmp >= TCP_INVALID_POSTPONED_ACK)
	    return clib_error_return (0, "postponed-acks-per-worker must be less than %u",
				      TCP_INVALID_POSTPONED_ACK);
	  tcp_cfg.postponed_acks_per_wrk = tmp;
	}
      else if (unformat (input, "max-gso-size %u", &max_gso_size))
	tcp_cfg.max_gso_size = clib_min (max_gso_size, TCP_MAX_GSO_SZ);
      else if (unformat (input, "cc-algo %U", unformat_tcp_cc_algo,
			 &tcp_cfg.cc_algo))
	;
      else if (unformat (input, "%U", unformat_tcp_cc_algo_cfg))
	;
      else if (unformat (input, "closewait-time %u", &tmp_time))
	tcp_cfg.closewait_time = tmp_time / TCP_TIMER_TICK;
      else if (unformat (input, "timewait-time %u", &tmp_time))
	tcp_cfg.timewait_time = tmp_time / TCP_TIMER_TICK;
      else if (unformat (input, "finwait1-time %u", &tmp_time))
	tcp_cfg.finwait1_time = tmp_time / TCP_TIMER_TICK;
      else if (unformat (input, "finwait2-time %u", &tmp_time))
	tcp_cfg.finwait2_time = tmp_time / TCP_TIMER_TICK;
      else if (unformat (input, "lastack-time %u", &tmp_time))
	tcp_cfg.lastack_time = tmp_time / TCP_TIMER_TICK;
      else if (unformat (input, "closing-time %u", &tmp_time))
	tcp_cfg.closing_time = tmp_time / TCP_TIMER_TICK;
      else if (unformat (input, "alloc-err-timeout %u", &tmp_time))
	tcp_cfg.alloc_err_timeout = tmp_time / TCP_TIMER_TICK;
      else if (unformat (input, "cleanup-time %u", &tmp_time))
	tcp_cfg.cleanup_time = tmp_time / 1000.0;
      else if (unformat (input, "syn-rcvd-time %u", &tmp_time))
	tcp_cfg.syn_rcvd_time = tmp_time * THZ;
      else if (unformat (input, "syn-sent-time %u", &tmp_time))
	/* rto is capped so syn-sent timeout is estimated up to 2 * TCP_RTO_MAX */
	tcp_cfg.syn_sent_time = clib_min ((u64) tmp_time * THZ, 2 * TCP_RTO_MAX);
      else if (unformat (input, "max-rto-backoffs %u", &tmp))
	{
	  if (!tmp)
	    return clib_error_return (0, "max-rto-backoffs must be positive");
	  tcp_cfg.max_rto_backoffs = tmp;
	}
      else
	return clib_error_return (0, "unknown input `%U'",
				  format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (tcp_config_fn, "tcp");

static clib_error_t *
tcp_fast_open_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  clib_error_t *error = 0;
  u8 enable = tcp_cfg.enable_fast_open;

  /* No arguments: print current state and return. */
  if (!unformat_user (input, unformat_line_input, line_input))
    {
      vlib_cli_output (vm, "TCP Fast Open is currently %s",
		       tcp_cfg.enable_fast_open ? "enabled" : "disabled");
      return 0;
    }

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "on"))
	enable = 1;
      else if (unformat (line_input, "off"))
	enable = 0;
      else
	{
	  error = clib_error_return (0, "unknown input `%U'", format_unformat_error, line_input);
	  goto done;
	}
    }

  tcp_cfg.enable_fast_open = enable;
  vlib_cli_output (vm, "TCP Fast Open %s", enable ? "enabled" : "disabled");

done:
  unformat_free (line_input);
  return error;
}

VLIB_CLI_COMMAND (tcp_fast_open_command, static) = {
  .path = "tcp fast-open",
  .short_help = "tcp fast-open [on|off]",
  .function = tcp_fast_open_fn,
};

static clib_error_t *
tcp_fast_open_clear_cache_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  tcp_main_t *tm = &tcp_main;
  u32 n_cache, n_bh;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error, input);

  if (!tm->tfo_lock)
    {
      vlib_cli_output (vm, "TFO cache not initialized, nothing to flush");
      return 0;
    }

  tcp_tfo_cache_flush (&n_cache, &n_bh);
  vlib_cli_output (vm,
		   "Flushed %u TFO cookie cache entries and "
		   "%u blackhole entries",
		   n_cache, n_bh);
  return 0;
}

VLIB_CLI_COMMAND (tcp_fast_open_clear_cache_command, static) = {
  .path = "tcp fast-open clear-cache",
  .short_help = "tcp fast-open clear-cache",
  .function = tcp_fast_open_clear_cache_fn,
};
