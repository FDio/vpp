/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#ifndef SRC_VNET_TCP_TCP_INLINES_H_
#define SRC_VNET_TCP_TCP_INLINES_H_

#include <vnet/tcp/tcp.h>

always_inline void
tcp_node_inc_counter_i (vlib_main_t *vm, u32 tcp4_node, u32 tcp6_node,
			u8 is_ip4, u32 evt, u32 val)
{
  if (is_ip4)
    vlib_node_increment_counter (vm, tcp4_node, evt, val);
  else
    vlib_node_increment_counter (vm, tcp6_node, evt, val);
}

#define tcp_inc_counter(node_id, err, count)                                  \
  tcp_node_inc_counter_i (vm, tcp4_##node_id##_node.index,                    \
			  tcp6_##node_id##_node.index, is_ip4, err, count)

/* Per-node frame error counters. */
typedef struct
{
  /* Mask of non-zero counters. */
  u64 valid_mask;
  /* One counter for each error. 16-bits plenty since counts over max 256 packets per frame. */
  u16 counts[TCP_N_ERROR];
} tcp_error_counters_t;

always_inline void
tcp_inc_err_counter (tcp_error_counters_t *c, tcp_error_t e, u16 n)
{
  c->counts[e] += n;
  c->valid_mask |= (u64) (n != 0) << e;
}

always_inline void
tcp_store_err_counters (vlib_main_t *vm, tcp_error_counters_t *c, u32 node_index)
{
  u64 v = c->valid_mask;
  while (v != 0)
    {
      uword f = first_set (v);
      uword i = min_log2 (f);
      v ^= f;
      vlib_node_increment_counter (vm, node_index, i, c->counts[i]);
    }
}

always_inline tcp_header_t *
tcp_buffer_hdr (vlib_buffer_t * b)
{
  ASSERT ((signed) b->current_data >= (signed) -VLIB_BUFFER_PRE_DATA_SIZE);
  return (tcp_header_t *) (b->data + b->current_data
			   + vnet_buffer (b)->tcp.hdr_offset);
}

/* the TTL or the hop limit of a received segment, the current data of b is
   its IP header */
always_inline u8
tcp_buffer_ttl (vlib_buffer_t *b, u8 is_ip4)
{
  if (is_ip4)
    return ((ip4_header_t *) vlib_buffer_get_current (b))->ttl;
  return ((ip6_header_t *) vlib_buffer_get_current (b))->hop_limit;
}

always_inline tcp_connection_t *
tcp_worker_connection_get (tcp_worker_ctx_t *wrk, u32 conn_index)
{
  return pool_elt_at_index (wrk->connections, conn_index);
}

always_inline tcp_connection_t *
tcp_connection_get (u32 conn_index, clib_thread_index_t thread_index)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (thread_index);
  return pool_elt_at_index (wrk->connections, conn_index);
}

always_inline tcp_connection_t *
tcp_worker_connection_get_if_valid (tcp_worker_ctx_t *wrk, u32 conn_index)
{
  if (pool_is_free_index (wrk->connections, conn_index))
    return 0;
  return pool_elt_at_index (wrk->connections, conn_index);
}

always_inline tcp_connection_t *
tcp_connection_get_if_valid (u32 conn_index, clib_thread_index_t thread_index)
{
  return tcp_worker_connection_get_if_valid (tcp_get_worker (thread_index), conn_index);
}

always_inline void
tcp_connection_set_state (tcp_connection_t * tc, tcp_state_t state)
{
  tc->state = state;
  TCP_EVT (TCP_EVT_STATE_CHANGE, tc);
}

always_inline tcp_connection_t *
tcp_listener_get (u32 tli)
{
  return tcp_connection_get (tli, 0);
}

/* the protection of a connection with the PROTECTED flag */
always_inline tcp_protect_t *
tcp_protect_get (tcp_connection_t *tc)
{
  return pool_elt_at_index (tcp_get_worker (tc->c_thread_index)->protect, tc->protect_index);
}

/* the protection of a connection with TCP-AO or MD5 keys, 0 if it has
   none */
always_inline tcp_protect_t *
tcp_ao_get (tcp_connection_t *tc)
{
  tcp_protect_t *p;

  if (PREDICT_TRUE (!(tc->cfg_flags & TCP_CFG_F_PROTECTED)))
    return 0;
  p = tcp_protect_get (tc);
  return p->keys ? p : 0;
}

always_inline tcp_connection_t *
tcp_ho_connection_get_if_valid (u32 conn_index)
{
  return tcp_connection_get_if_valid (conn_index, transport_cl_thread ());
}

always_inline tcp_connection_t *
tcp_ho_connection_get (u32 conn_index)
{
  return tcp_connection_get (conn_index, transport_cl_thread ());
}

/**
 * Our estimate of the number of bytes that have left the network
 */
always_inline u32
tcp_bytes_out (const tcp_connection_t * tc)
{
  if (tcp_opts_sack_permitted (&tc->rcv_opts))
    return tc->sack_sb.sacked_bytes + tc->sack_sb.lost_bytes;
  else
    return clib_min (tc->rcv_dupacks * tc->snd_mss,
		     tc->snd_nxt - tc->snd_una);
}

static_always_inline u32
tcp_old_ack_wnd (const tcp_connection_t *tc)
{
  u64 data_sent, data_acked;
  u32 outstanding;

  /* bytes_out includes retransmissions. Subtract those and the currently outstanding sequence
   * space to avoid accepting ACKs for data that has never been cumulatively acknowledged */
  data_sent = tc->bytes_out >= tc->bytes_retrans ? tc->bytes_out - tc->bytes_retrans : 0;
  outstanding = tc->snd_nxt - tc->snd_una;
  data_acked = data_sent > outstanding ? data_sent - outstanding : 0;

  return (u32) clib_min (data_acked, (u64) tc->snd_wnd_max);
}

/**
 * Our estimate of the number of bytes in flight (pipe size)
 */
always_inline u32
tcp_flight_size (const tcp_connection_t * tc)
{
  int flight_size;

  flight_size = (int) (tc->snd_nxt - tc->snd_una) - tcp_bytes_out (tc)
    + tc->snd_rxt_bytes - tc->rxt_delivered;

  ASSERT (flight_size >= 0);

  return flight_size;
}

/**
 * Bytes in the tx fifo not yet sent
 */
always_inline u32
tcp_unsent_bytes (tcp_connection_t *tc)
{
  u32 n_bytes = transport_max_tx_dequeue (&tc->connection), flight = tc->snd_nxt - tc->snd_una;
  return n_bytes > flight ? n_bytes - flight : 0;
}

/**
 * Initial cwnd as per RFC 6928, min (10 * MSS, max (2 * MSS, 14600))
 */
always_inline u32
tcp_initial_cwnd (const tcp_connection_t *tc)
{
  if (tcp_cfg.initial_cwnd_multiplier > 0)
    return tcp_cfg.initial_cwnd_multiplier * tc->snd_mss;

  return clib_min (TCP_IW_N_SEGMENTS * tc->snd_mss, clib_max (2 * tc->snd_mss, 14600));
}

/*
 * Accumulate acked bytes for cwnd increase
 *
 * Once threshold bytes are accumulated, snd_mss bytes are added
 * to the cwnd.
 */
always_inline void
tcp_cwnd_accumulate (tcp_connection_t * tc, u32 thresh, u32 bytes)
{
  /* In 64 bits, so credit close to a u32 threshold does not wrap */
  u64 acc = (u64) tc->cwnd_acc_bytes + bytes;

  if (acc >= thresh)
    {
      u64 inc = acc / thresh;
      acc -= inc * thresh;
      tc->cwnd = clib_min ((u64) tc->cwnd + inc * tc->snd_mss, tc->tx_fifo_size);
    }
  tc->cwnd_acc_bytes = acc;
}

always_inline u32
tcp_loss_wnd (const tcp_connection_t * tc)
{
  /* Whatever we have in flight + the packet we're about to send */
  return tcp_flight_size (tc) + tc->snd_mss;
}

always_inline u32
tcp_available_snd_wnd (const tcp_connection_t * tc)
{
  return clib_min (tc->cwnd, tc->snd_wnd);
}

always_inline u32
tcp_available_output_snd_space (const tcp_connection_t * tc)
{
  u32 available_wnd = tcp_available_snd_wnd (tc);
  int flight_size = (int) (tc->snd_nxt - tc->snd_una);

  if (available_wnd <= flight_size)
    return 0;

  return available_wnd - flight_size;
}

/**
 * Estimate of how many bytes we can still push into the network
 */
always_inline u32
tcp_available_cc_snd_space (const tcp_connection_t * tc)
{
  u32 available_wnd = tcp_available_snd_wnd (tc);
  u32 flight_size = tcp_flight_size (tc);

  if (available_wnd <= flight_size)
    return 0;

  return available_wnd - flight_size;
}

/**
 * Record the end of a flight that permits congestion window growth.
 *
 * Only a flight that used cwnd earns growth. The flight is the pipe, not
 * snd_nxt - snd_una: sacked and lost bytes do not use cwnd. Queued data does
 * not count, whether the pacer, the cpu or output scheduling holds it back,
 * so a sender that cannot keep up with cwnd does not grow it.
 *
 * @param tc		TCP connection
 * @param max_dequeue	TX fifo bytes at burst start, including outstanding data
 */
always_inline void
tcp_cc_update_cwnd_limited (tcp_connection_t *tc, u32 max_dequeue)
{
  u32 outstanding, pipe, unsent, rwnd_room;

  /* Keep an expired marker close to snd_una across sequence wrap. */
  if (seq_lt (tc->cwnd_limited_seq, tc->snd_una))
    tc->cwnd_limited_seq = tc->snd_una;

  /* A smaller receive window, rather than cwnd, constrained the sender. */
  if (tc->cwnd > tc->snd_wnd)
    return;

  /* The flight used cwnd. RFC 7661 also allows standard slow-start growth
   * once the sender has validated more than half of cwnd. */
  pipe = tcp_flight_size (tc);
  if (pipe >= tc->cwnd || (tcp_in_slowstart (tc) && pipe > tc->cwnd / 2))
    {
      tc->cwnd_limited_seq = tc->snd_nxt;
      return;
    }

  /* Or cwnd has less than a segment left for queued data. Queued data counts
   * only if, as for sending, the receive window has room for a segment. A
   * sent fin counts in snd_nxt but not in the fifo */
  outstanding = tc->snd_nxt - tc->snd_una;
  unsent = max_dequeue > outstanding ? max_dequeue - outstanding : 0;
  rwnd_room = tc->snd_wnd > outstanding ? tc->snd_wnd - outstanding : 0;
  if (unsent && rwnd_room >= tc->snd_mss && tc->cwnd - pipe < tc->snd_mss)
    tc->cwnd_limited_seq = tc->snd_nxt;
}

/**
 * Record whether cwnd or the application limited a send burst.
 *
 * Apps enqueue without notifying tcp, so it cannot check app-limited state at each write. Running
 * dry after a burst sets the same marker the next write would, because acks move bytes from flight
 * to delivered until more data is sent.
 *
 * @param tc		tcp connection
 * @param max_dequeue	tx fifo bytes at burst start, including outstanding data
 */
always_inline void
tcp_cc_check_limited (tcp_connection_t *tc, u32 max_dequeue)
{
  tcp_cc_update_cwnd_limited (tc, max_dequeue);
  if (tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER)
    tcp_bt_check_app_limited (tc, max_dequeue - (tc->snd_nxt - tc->snd_una));
}

always_inline u32
tcp_round_snd_space (tcp_connection_t *tc, u32 snd_space)
{
  if (PREDICT_FALSE (tc->snd_wnd < tc->snd_mss))
    {
      if (!tc->snd_wnd || tc->snd_wnd > snd_space)
	return 0;
      /* Sender SWS avoidance, as per RFC9293 sec. 3.8.6.2.1: fill a window smaller than an mss
       * only if it is at least half of the max window offered or all unsent data fits. If not,
       * nothing is in flight, so set the persist timer, which sends what fits */
      if (tc->snd_wnd < tc->snd_wnd_max / 2 && tcp_unsent_bytes (tc) > tc->snd_wnd)
	{
	  if (!tcp_timer_is_active (tc, TCP_TIMER_PERSIST))
	    tcp_persist_timer_set (&tcp_get_worker (tc->c_thread_index)->timer_wheel, tc);
	  return 0;
	}
      /* Sending, so stop a persist timer set while the window was too small to send into, or
       * zero. Once data is in flight, the retransmit timer covers the connection */
      if (PREDICT_FALSE (tcp_timer_is_active (tc, TCP_TIMER_PERSIST)))
	tcp_persist_timer_reset (&tcp_get_worker (tc->c_thread_index)->timer_wheel, tc);
      return tc->snd_wnd;
    }

  /* If not snd_wnd constrained and we can't write at least a segment,
   * don't try at all */
  if (PREDICT_FALSE (snd_space < tc->snd_mss))
    return snd_space < tc->cwnd ? 0 : snd_space;

  /* round down to mss multiple */
  return snd_space - (snd_space % tc->snd_mss);
}

/**
 * Compute tx window session is allowed to fill.
 *
 * Takes into account available send space, snd_mss and the congestion
 * state of the connection. If possible, the value returned is a multiple
 * of snd_mss.
 *
 * @param tc tcp connection
 * @return number of bytes session is allowed to write
 */
always_inline u32
tcp_snd_space_inline (tcp_connection_t *tc)
{
  int snd_space;

  /* Fast path is disabled when recovery is on. @ref tcp_session_custom_tx
   * controls both retransmits and the sending of new data while congested
   */
  if (PREDICT_FALSE (tcp_in_cong_recovery (tc) || tc->state == TCP_STATE_CLOSED))
    return 0;

  snd_space = tcp_available_output_snd_space (tc);

  /* Limited transmit. Before recovery, segments that left the network make
   * room for as many new ones within the peer's window: those sacked, as per
   * RFC 6675, or without sack, one per dupack for the first two, as per
   * RFC 3042
   */
  if (PREDICT_FALSE (tc->rcv_dupacks || tc->sack_sb.sacked_bytes))
    {
      int rcv_space = (int) tc->snd_wnd - (int) (tc->snd_nxt - tc->snd_una);
      int pipe_space = tcp_available_cc_snd_space (tc);

      snd_space = clib_max (snd_space, clib_min (pipe_space, rcv_space));
    }
  return tcp_round_snd_space (tc, snd_space);
}

always_inline u8
tcp_is_lost_fin (tcp_connection_t * tc)
{
  if ((tc->flags & TCP_CONN_FINSNT) && (tc->snd_nxt - tc->snd_una == 1))
    return 1;
  return 0;
}

/**
 * Time used to generate timestamps, not the timestamp
 */
always_inline u32
tcp_time_tstamp (clib_thread_index_t thread_index)
{
  return tcp_main.wrk[thread_index].time_tstamp;
}

/**
 * Generate timestamp for tcp connection
 */
always_inline u32
tcp_tstamp (tcp_connection_t * tc)
{
  return (tcp_main.wrk[tc->c_thread_index].time_tstamp - tc->timestamp_delta);
}

always_inline f64
tcp_time_now_us (clib_thread_index_t thread_index)
{
  return tcp_main.wrk[thread_index].time_us;
}

always_inline void
tcp_set_time_now (tcp_worker_ctx_t *wrk, f64 now)
{
  /* TCP internal cache of time reference. Could use @ref transport_time_now
   * but because @ref tcp_time_now_us is used per packet, caching might
   * slightly improve efficiency. */
  wrk->time_us = now;
  wrk->time_tstamp = (u64) (now * TCP_TSTP_HZ);
}

always_inline void
tcp_update_time_now (tcp_worker_ctx_t *wrk)
{
  f64 now = vlib_time_now (wrk->vm);

  /* Both pacer and tcp us time need to be updated */
  transport_update_pacer_time (wrk->vm->thread_index, now);
  tcp_set_time_now (wrk, now);
}

always_inline tcp_connection_t *
tcp_input_lookup_buffer (vlib_buffer_t * b, u8 thread_index, u32 * error,
			 u8 is_ip4, u8 is_nolookup)
{
  u32 fib_index = vnet_buffer (b)->ip.fib_index;
  int n_advance_bytes, n_data_bytes, tcp_hdr_bytes;
  transport_connection_t *tc;
  tcp_header_t *tcp;
  u8 result = 0;

  if (is_ip4)
    {
      ip4_header_t *ip4 = vlib_buffer_get_current (b);
      int ip_hdr_bytes = ip4_header_bytes (ip4);
      if (PREDICT_FALSE (b->current_length < ip_hdr_bytes + sizeof (*tcp)))
	{
	  *error = TCP_ERROR_LENGTH;
	  return 0;
	}
      tcp = ip4_next_header (ip4);
      vnet_buffer (b)->tcp.hdr_offset = (u8 *) tcp - (u8 *) ip4;
      tcp_hdr_bytes = tcp_header_bytes (tcp);
      n_advance_bytes = ip_hdr_bytes + tcp_hdr_bytes;
      n_data_bytes = clib_net_to_host_u16 (ip4->length) - n_advance_bytes;

      /* Length check. Checksum computed by ipx_local no need to compute again */
      if (PREDICT_FALSE ((tcp_hdr_bytes < (int) sizeof (*tcp)) | (n_data_bytes < 0)))
	{
	  *error = TCP_ERROR_LENGTH;
	  return 0;
	}

      if (!is_nolookup)
	tc = session_lookup_connection_wt4 (fib_index, &ip4->dst_address,
					    &ip4->src_address, tcp->dst_port,
					    tcp->src_port,
					    TRANSPORT_PROTO_TCP, thread_index,
					    &result);
    }
  else
    {
      ip6_header_t *ip6 = vlib_buffer_get_current (b);
      if (PREDICT_FALSE (b->current_length < sizeof (*ip6) + sizeof (*tcp)))
	{
	  *error = TCP_ERROR_LENGTH;
	  return 0;
	}
      tcp = ip6_next_header (ip6);
      vnet_buffer (b)->tcp.hdr_offset = (u8 *) tcp - (u8 *) ip6;
      tcp_hdr_bytes = tcp_header_bytes (tcp);
      n_data_bytes = clib_net_to_host_u16 (ip6->payload_length) - tcp_hdr_bytes;
      n_advance_bytes = tcp_hdr_bytes + sizeof (ip6[0]);

      if (PREDICT_FALSE ((tcp_hdr_bytes < (int) sizeof (*tcp)) | (n_data_bytes < 0)))
	{
	  *error = TCP_ERROR_LENGTH;
	  return 0;
	}

      if (!is_nolookup)
	{
	  if (PREDICT_FALSE
	      (ip6_address_is_link_local_unicast (&ip6->dst_address)))
	    {
	      ip6_main_t *im = &ip6_main;
	      fib_index = vec_elt (im->fib_index_by_sw_if_index,
				   vnet_buffer (b)->ip.rx_sw_if_index);
	    }

	  tc = session_lookup_connection_wt6 (fib_index, &ip6->dst_address,
					      &ip6->src_address,
					      tcp->dst_port, tcp->src_port,
					      TRANSPORT_PROTO_TCP,
					      thread_index, &result);
	}
    }

  /* Set the sw_if_index[VLIB_RX] to the interface we received
   * the connection on (the local interface) */
  vnet_buffer (b)->sw_if_index[VLIB_RX] = vnet_buffer (b)->ip.rx_sw_if_index;

  if (is_nolookup)
    tc = (transport_connection_t *) tcp_connection_get_if_valid (
      vnet_buffer (b)->tcp.connection_index, thread_index);

  vnet_buffer (b)->tcp.seq_number = clib_net_to_host_u32 (tcp->seq_number);
  vnet_buffer (b)->tcp.ack_number = clib_net_to_host_u32 (tcp->ack_number);
  vnet_buffer (b)->tcp.data_offset = n_advance_bytes;
  vnet_buffer (b)->tcp.data_len = n_data_bytes;
  vnet_buffer (b)->tcp.seq_end = vnet_buffer (b)->tcp.seq_number
    + n_data_bytes;

  *error = result ? TCP_ERROR_NONE + result : *error;

  return tcp_get_connection_from_transport (tc);
}

/**
 * Initialize connection by gleaning network and rcv params from buffer
 *
 * @param tc		connection to initialize
 * @param b		buffer whose current data is pointing at ip
 * @param is_ip4	flag set to 1 if using ip4
 */
always_inline void
tcp_init_w_buffer (tcp_connection_t * tc, vlib_buffer_t * b, u8 is_ip4)
{
  tcp_header_t *th = tcp_buffer_hdr (b);

  tc->c_lcl_port = th->dst_port;
  tc->c_rmt_port = th->src_port;
  tc->c_is_ip4 = is_ip4;

  if (is_ip4)
    {
      ip4_header_t *ip4 = vlib_buffer_get_current (b);
      tc->c_lcl_ip4.as_u32 = ip4->dst_address.as_u32;
      tc->c_rmt_ip4.as_u32 = ip4->src_address.as_u32;
    }
  else
    {
      ip6_header_t *ip6 = vlib_buffer_get_current (b);
      clib_memcpy_fast (&tc->c_lcl_ip6, &ip6->dst_address,
			sizeof (ip6_address_t));
      clib_memcpy_fast (&tc->c_rmt_ip6, &ip6->src_address,
			sizeof (ip6_address_t));
    }

  tc->irs = vnet_buffer (b)->tcp.seq_number;
  tc->rcv_nxt = vnet_buffer (b)->tcp.seq_number + 1;
  tc->rcv_las = tc->rcv_nxt;
  tc->sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  tc->snd_wl1 = vnet_buffer (b)->tcp.seq_number;
  tc->snd_wl2 = vnet_buffer (b)->tcp.ack_number;

  /* RFC1323: TSval timestamps sent on {SYN} and {SYN,ACK}
   * segments are used to initialize PAWS. */
  if (tcp_opts_tstamp (&tc->rcv_opts))
    {
      tc->tsval_recent = tc->rcv_opts.tsval;
      tc->tsval_recent_age = tcp_time_tstamp (tc->c_thread_index);
    }

  if (tcp_opts_wscale (&tc->rcv_opts))
    tc->snd_wscale = tc->rcv_opts.wscale;

  tc->snd_wnd = clib_net_to_host_u16 (th->window) << tc->snd_wscale;
  /* RFC 7323: SYN windows are never scaled. */
  tc->snd_wnd_max = clib_net_to_host_u16 (th->window);
}

always_inline void
tcp_update_rto (tcp_connection_t * tc)
{
  tc->rto = clib_min (tc->srtt + (tc->rttvar << 2), TCP_RTO_MAX);
  tc->rto = clib_max (tc->rto, TCP_RTO_MIN);
}

always_inline u8
tcp_is_descheduled (tcp_connection_t * tc)
{
  return (transport_connection_is_descheduled (&tc->connection) ? 1 : 0);
}

/* Compute TCP checksum in software when offloading is disabled for a connection */
static inline u16
ip6_tcp_compute_checksum_custom (vlib_main_t *vm, vlib_buffer_t *p0, ip46_address_t *src,
				 ip46_address_t *dst)
{
  ip_csum_t sum0;
  u16 payload_length_host_byte_order;
  u32 i;

  /* Initialize checksum with ip header. */
  sum0 = clib_host_to_net_u16 (vlib_buffer_length_in_chain (vm, p0)) +
	 clib_host_to_net_u16 (IP_PROTOCOL_TCP);
  payload_length_host_byte_order = vlib_buffer_length_in_chain (vm, p0);

  for (i = 0; i < ARRAY_LEN (src->ip6.as_uword); i++)
    {
      sum0 = ip_csum_with_carry (sum0, clib_mem_unaligned (&src->ip6.as_uword[i], uword));
      sum0 = ip_csum_with_carry (sum0, clib_mem_unaligned (&dst->ip6.as_uword[i], uword));
    }

  return ip_calculate_l4_checksum (vm, p0, sum0, payload_length_host_byte_order, NULL, 0, NULL);
}

static inline u16
ip4_tcp_compute_checksum_custom (vlib_main_t *vm, vlib_buffer_t *p0, ip46_address_t *src,
				 ip46_address_t *dst)
{
  ip_csum_t sum0;
  u32 payload_length_host_byte_order;

  payload_length_host_byte_order = vlib_buffer_length_in_chain (vm, p0);
  sum0 = clib_host_to_net_u32 (payload_length_host_byte_order + (IP_PROTOCOL_TCP << 16));

  sum0 = ip_csum_with_carry (sum0, clib_mem_unaligned (&src->ip4, u32));
  sum0 = ip_csum_with_carry (sum0, clib_mem_unaligned (&dst->ip4, u32));

  return ip_calculate_l4_checksum (vm, p0, sum0, payload_length_host_byte_order, NULL, 0, NULL);
}

/**
 * Compute TCP checksum for a segment without ip header, or request offload
 */
static_always_inline u16
tcp_compute_checksum_inline (tcp_connection_t *tc, vlib_buffer_t *b)
{
  u16 checksum = 0;

  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_NO_CSUM_OFFLOAD))
    {
      tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
      vlib_main_t *vm = wrk->vm;

      if (tc->c_is_ip4)
	checksum = ip4_tcp_compute_checksum_custom (vm, b, &tc->c_lcl_ip, &tc->c_rmt_ip);
      else
	checksum = ip6_tcp_compute_checksum_custom (vm, b, &tc->c_lcl_ip, &tc->c_rmt_ip);
    }
  else
    {
      vnet_buffer_offload_flags_set (b, VNET_BUFFER_OFFLOAD_F_TCP_CKSUM);
    }
  return checksum;
}

/* the checksum covers the MAC */
static never_inline u16
tcp_compute_checksum_protected (tcp_connection_t *tc, vlib_buffer_t *b)
{
  if (tcp_protect_get (tc)->keys != 0)
    tcp_ao_sign (tc, b);
  return tcp_compute_checksum_inline (tc, b);
}

/* out of line for the protected connections, else the call of tcp_ao_sign
   costs the others the saving of registers */
static inline u16
tcp_compute_checksum (tcp_connection_t *tc, vlib_buffer_t *b)
{
  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_PROTECTED))
    return tcp_compute_checksum_protected (tc, b);
  return tcp_compute_checksum_inline (tc, b);
}

/**
 * Push TCP header to buffer
 *
 * @param vm - vlib_main
 * @param b - buffer to write the header to
 * @param sp_net - source port net order
 * @param dp_net - destination port net order
 * @param seq - sequence number net order
 * @param ack - ack number net order
 * @param tcp_hdr_opts_len - header and options length in bytes
 * @param flags - header flags
 * @param wnd - window size
 *
 * @return - pointer to start of TCP header
 */
always_inline void *
vlib_buffer_push_tcp_net_order (vlib_buffer_t * b, u16 sp, u16 dp, u32 seq,
				u32 ack, u8 tcp_hdr_opts_len, u8 flags,
				u16 wnd)
{
  tcp_header_t *th;

  th = vlib_buffer_push_uninit (b, tcp_hdr_opts_len);

  th->src_port = sp;
  th->dst_port = dp;
  th->seq_number = seq;
  th->ack_number = ack;
  th->data_offset_and_reserved = (tcp_hdr_opts_len >> 2) << 4;
  th->flags = flags;
  th->window = wnd;
  th->checksum = 0;
  th->urgent_pointer = 0;
  vnet_buffer (b)->l4_hdr_offset = (u8 *) th - b->data;
  b->flags |= VNET_BUFFER_F_L4_HDR_OFFSET_VALID;
  return th;
}

/**
 * Push TCP header to buffer
 *
 * @param b - buffer to write the header to
 * @param sp_net - source port net order
 * @param dp_net - destination port net order
 * @param seq - sequence number host order
 * @param ack - ack number host order
 * @param tcp_hdr_opts_len - header and options length in bytes
 * @param flags - header flags
 * @param wnd - window size
 *
 * @return - pointer to start of TCP header
 */
always_inline void *
vlib_buffer_push_tcp (vlib_buffer_t * b, u16 sp_net, u16 dp_net, u32 seq,
		      u32 ack, u8 tcp_hdr_opts_len, u8 flags, u16 wnd)
{
  return vlib_buffer_push_tcp_net_order (b, sp_net, dp_net,
					 clib_host_to_net_u32 (seq),
					 clib_host_to_net_u32 (ack),
					 tcp_hdr_opts_len, flags,
					 clib_host_to_net_u16 (wnd));
}

#endif /* SRC_VNET_TCP_TCP_INLINES_H_ */
