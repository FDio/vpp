/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016-2019 Cisco and/or its affiliates.
 */

#include <vnet/tcp/tcp.h>
#include <vnet/tcp/tcp_inlines.h>
#include <vnet/tcp/tcp_tlp.h>
#include <math.h>
#include <vnet/ip/ip4_inlines.h>
#include <vnet/ip/ip6_inlines.h>
#include <vnet/session/session_rules_table.h>

typedef enum _tcp_output_next
{
  TCP_OUTPUT_NEXT_DROP,
  TCP_OUTPUT_NEXT_IP_LOOKUP,
  TCP_OUTPUT_NEXT_IP_REWRITE,
  TCP_OUTPUT_NEXT_IP_ARP,
  TCP_OUTPUT_N_NEXT
} tcp_output_next_t;

typedef enum tcp_push_hdr_flags_
{
  TCP_PUSH_HDR_F_COMPUTE_OPTS = 1 << 0,
  TCP_PUSH_HDR_F_BURST = 1 << 1,
  TCP_PUSH_HDR_F_UPDATE_SND_NXT = 1 << 2,
  TCP_PUSH_HDR_F_MAYBE_GSO = 1 << 3,
} tcp_push_hdr_flags_t;

#define foreach_tcp4_output_next              	\
  _ (DROP, "error-drop")                        \
  _ (IP_LOOKUP, "ip4-lookup")			\
  _ (IP_REWRITE, "ip4-rewrite")			\
  _ (IP_ARP, "ip4-arp")

#define foreach_tcp6_output_next              	\
  _ (DROP, "error-drop")                        \
  _ (IP_LOOKUP, "ip6-lookup")			\
  _ (IP_REWRITE, "ip6-rewrite")			\
  _ (IP_ARP, "ip6-discover-neighbor")

static vlib_error_desc_t tcp_output_error_counters[] = {
#define tcp_error(f, n, s, d) { #n, d, VL_COUNTER_SEVERITY_##s },
#include <vnet/tcp/tcp_error.def>
#undef tcp_error
};

typedef struct
{
  tcp_header_t tcp_header;
  tcp_connection_t tcp_connection;
} tcp_tx_trace_t;

static u8 *
format_tcp_tx_trace (u8 * s, va_list * args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  tcp_tx_trace_t *t = va_arg (*args, tcp_tx_trace_t *);
  tcp_connection_t *tc = &t->tcp_connection;
  u32 indent = format_get_indent (s);

  s = format (s, "%U state %U\n%U%U", format_tcp_connection_id, tc,
	      format_tcp_state, tc->state, format_white_space, indent,
	      format_tcp_header, &t->tcp_header, 128);

  return s;
}

#ifndef CLIB_MARCH_VARIANT
static u8
tcp_window_compute_scale (u32 window)
{
  u8 wnd_scale = 0;
  while (wnd_scale < TCP_MAX_WND_SCALE && (window >> wnd_scale) > TCP_WND_MAX)
    wnd_scale++;
  return wnd_scale;
}

/**
 * TCP's initial window
 */
always_inline u32
tcp_initial_wnd_unscaled (tcp_connection_t *tc)
{
  /* In SYN_RCVD the session and its rx fifo already exist, so advertise the fifo size. An active
   * open sends the SYN before fifos are allocated, so advertise the smallest fifo size. The peer
   * learns the real window from the ACK that completes the handshake, before it sends any data. */
  if (tc->state == TCP_STATE_SYN_RCVD)
    return transport_rx_fifo_size (&tc->connection);
  return tcp_cfg.min_rx_fifo;
}

/**
 * Compute initial window and scale factor. As per RFC1323, window field in
 * SYN and SYN-ACK segments is never scaled.
 */
u32
tcp_initial_window_to_advertise (tcp_connection_t * tc)
{
  /* Compute rcv wscale only if peer advertised support for it */
  if (tc->state != TCP_STATE_SYN_RCVD || tcp_opts_wscale (&tc->rcv_opts))
    tc->rcv_wscale = tcp_window_compute_scale (tcp_cfg.max_rx_fifo);

  tc->rcv_wnd = clib_min (tcp_initial_wnd_unscaled (tc), TCP_WND_MAX);

  return tc->rcv_wnd;
}

/**
 * Compute rcv window to advertise
 *
 * The window is not rounded and never moves the right edge rcv_las + rcv_wnd left. The header
 * carries rcv_wnd >> rcv_wscale, so the advertised edge may fall short of it, and retract, by less
 * than 1 << rcv_wscale, but never goes past it. Accepting segments up to rcv_las + rcv_wnd thus
 * accepts any segment in window for an ack sent, as per RFC7323 sec. 2.4.
 */
static inline u32
tcp_rcv_wnd_compute (tcp_connection_t *tc)
{
  u32 available_space, wnd;
  i32 observed_wnd;

  /*
   * Figure out how much space we have available
   */
  available_space = transport_max_rx_enqueue (&tc->connection);

  /* Receiver SWS avoidance: offer new space only if at least an mss of it can be advertised */
  wnd = available_space;
  if (PREDICT_FALSE (round_down_pow2 (wnd, (uword) 1 << tc->rcv_wscale) < tc->rcv_opts.mss))
    wnd = 0;

  /* Do not move the right edge left of what we already advertised, as per RFC9293 sec. 3.8.6. That
   * space was available when advertised */
  observed_wnd = (i32) tc->rcv_wnd - (tc->rcv_nxt - tc->rcv_las);
  if (PREDICT_FALSE ((i32) wnd < observed_wnd))
    {
      if ((i32) available_space < observed_wnd)
	TCP_EVT (TCP_EVT_RCV_WND_SHRUNK, tc, observed_wnd, available_space);
      wnd = observed_wnd;
    }

  return clib_min (wnd, TCP_WND_MAX << tc->rcv_wscale);
}

/**
 * Record rcv window about to be advertised
 *
 * Must be called only when sending the window, so rcv_las and rcv_wnd describe the last window
 * advertised.
 */
static inline void
tcp_rcv_wnd_commit (tcp_connection_t *tc, u32 wnd)
{
  /* Peer may wait for a window update if the window is less than an mss. Ask the app to notify
   * once it dequeues, then compute the window again, as the app may have dequeued before the
   * request and not do so again */
  if (PREDICT_FALSE (round_down_pow2 (wnd, (uword) 1 << tc->rcv_wscale) < tc->rcv_opts.mss))
    {
      transport_rx_fifo_req_deq_ntf (&tc->connection);
      wnd = tcp_rcv_wnd_compute (tc);
      if (round_down_pow2 (wnd, (uword) 1 << tc->rcv_wscale) < tc->rcv_opts.mss)
	tcp_small_rwnd_sent_on (tc);
      else
	tcp_small_rwnd_sent_off (tc);
    }
  else
    tcp_small_rwnd_sent_off (tc);

  tc->rcv_wnd = wnd;
  tc->rcv_las = tc->rcv_nxt;
}

/**
 * Compute and return window to advertise, scaled as per RFC1323
 */
static inline u32
tcp_window_to_advertise (tcp_connection_t * tc, tcp_state_t state)
{
  if (state < TCP_STATE_ESTABLISHED)
    return tcp_initial_window_to_advertise (tc);

  tcp_rcv_wnd_commit (tc, tcp_rcv_wnd_compute (tc));
  return tc->rcv_wnd >> tc->rcv_wscale;
}

static int
tcp_make_syn_options (tcp_connection_t * tc, tcp_options_t * opts)
{
  u8 len = 0;

  opts->flags |= TCP_OPTS_FLAG_MSS;
  opts->mss = tc->mss;
  len += TCP_OPTION_LEN_MSS;

  opts->flags |= TCP_OPTS_FLAG_WSCALE;
  opts->wscale = tc->rcv_wscale;
  len += TCP_OPTION_LEN_WINDOW_SCALE;

  opts->flags |= TCP_OPTS_FLAG_TSTAMP;
  opts->tsval = tcp_time_tstamp (tc->c_thread_index);
  opts->tsecr = 0;
  len += TCP_OPTION_LEN_TIMESTAMP;

  if (TCP_USE_SACKS)
    {
      opts->flags |= TCP_OPTS_FLAG_SACK_PERMITTED;
      len += TCP_OPTION_LEN_SACK_PERMITTED;
    }

  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_PROTECTED))
    len += tcp_ao_opts_add (tcp_protect_get (tc), opts);

  /* Align to needed boundary */
  len += (TCP_OPTS_ALIGN - len % TCP_OPTS_ALIGN) % TCP_OPTS_ALIGN;
  return len;
}

static int
tcp_make_synack_options (tcp_connection_t * tc, tcp_options_t * opts)
{
  u8 len = 0;

  opts->flags |= TCP_OPTS_FLAG_MSS;
  opts->mss = tc->mss;
  len += TCP_OPTION_LEN_MSS;

  if (tcp_opts_wscale (&tc->rcv_opts))
    {
      opts->flags |= TCP_OPTS_FLAG_WSCALE;
      opts->wscale = tc->rcv_wscale;
      len += TCP_OPTION_LEN_WINDOW_SCALE;
    }

  if (tcp_opts_tstamp (&tc->rcv_opts))
    {
      opts->flags |= TCP_OPTS_FLAG_TSTAMP;
      opts->tsval = tcp_time_tstamp (tc->c_thread_index);
      opts->tsecr = tc->tsval_recent;
      len += TCP_OPTION_LEN_TIMESTAMP;
    }

  if (tcp_opts_sack_permitted (&tc->rcv_opts))
    {
      opts->flags |= TCP_OPTS_FLAG_SACK_PERMITTED;
      len += TCP_OPTION_LEN_SACK_PERMITTED;
    }

  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_PROTECTED))
    len += tcp_ao_opts_add (tcp_protect_get (tc), opts);

  /* Align to needed boundary */
  len += (TCP_OPTS_ALIGN - len % TCP_OPTS_ALIGN) % TCP_OPTS_ALIGN;
  return len;
}

always_inline int
tcp_make_established_options (tcp_connection_t *tc, tcp_options_t *opts, u8 is_ack)
{
  u8 len = 0;

  opts->flags = 0;

  if (tcp_opts_tstamp (&tc->rcv_opts))
    {
      opts->flags |= TCP_OPTS_FLAG_TSTAMP;
      opts->tsval = tcp_tstamp (tc);
      opts->tsecr = tc->tsval_recent;
      len += TCP_OPTION_LEN_TIMESTAMP;
    }
  if (tcp_opts_sack_permitted (&tc->rcv_opts))
    {
      tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);

      /* An ack of stored blocks reports those, see tcp_postpone_ack */
      if (PREDICT_FALSE (wrk->n_postponed_sacks))
	{
	  opts->flags |= TCP_OPTS_FLAG_SACK;
	  opts->sacks = wrk->ack_sacks;
	  opts->n_sack_blocks = wrk->n_postponed_sacks;
	  len += 2 + TCP_OPTION_LEN_SACK_BLOCK * opts->n_sack_blocks;
	}
      /* Every report programs a dupack. Burst options are reused by all
       * segments, so only acks carry dsacks */
      else if (PREDICT_FALSE (is_ack && tc->pending_dupacks && tcp_dsack_is_pending (tc)))
	{
	  opts->flags |= TCP_OPTS_FLAG_SACK;
	  opts->sacks = wrk->ack_sacks;
	  opts->n_sack_blocks = tcp_dsack_make_sacks (tc, wrk->ack_sacks);
	  len += 2 + TCP_OPTION_LEN_SACK_BLOCK * opts->n_sack_blocks;
	}
      else if (tcp_sack_has_blocks (tc))
	{
	  /* Options are written before the blocks change, so no copy */
	  opts->flags |= TCP_OPTS_FLAG_SACK;
	  opts->sacks = tcp_snd_kept_sacks (tc);
	  opts->n_sack_blocks = tc->n_snd_sacks;
	  len += 2 + TCP_OPTION_LEN_SACK_BLOCK * opts->n_sack_blocks;
	  /* Acks, unlike burst options, are always sent, so the peer sees all kept blocks */
	  if (is_ack)
	    tc->snd_sack_changes = 0;
	}
    }

  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_PROTECTED))
    {
      u8 ao_len = tcp_ao_opts_add (tcp_protect_get (tc), opts);
      /* the blocks which fit in the 40 bytes of options next to TCP-AO or
	 MD5 */
      u8 max_blocks = tcp_opts_tstamp (opts) ? 1 : 2;

      len += ao_len;
      if (ao_len && tcp_opts_sack (opts) && opts->n_sack_blocks > max_blocks)
	{
	  len -= TCP_OPTION_LEN_SACK_BLOCK * (opts->n_sack_blocks - max_blocks);
	  opts->n_sack_blocks = max_blocks;
	}
    }

  /* Align to needed boundary */
  len += (TCP_OPTS_ALIGN - len % TCP_OPTS_ALIGN) % TCP_OPTS_ALIGN;
  return len;
}

always_inline int
tcp_make_options (tcp_connection_t * tc, tcp_options_t * opts,
		  tcp_state_t state)
{
  switch (state)
    {
    case TCP_STATE_ESTABLISHED:
    case TCP_STATE_CLOSE_WAIT:
    case TCP_STATE_FIN_WAIT_1:
    case TCP_STATE_LAST_ACK:
    case TCP_STATE_CLOSING:
    case TCP_STATE_FIN_WAIT_2:
    case TCP_STATE_TIME_WAIT:
    case TCP_STATE_CLOSED:
      return tcp_make_established_options (tc, opts, 0 /* is_ack */);
    case TCP_STATE_SYN_RCVD:
      return tcp_make_synack_options (tc, opts);
    case TCP_STATE_SYN_SENT:
      return tcp_make_syn_options (tc, opts);
    default:
      clib_warning ("State not handled! %d", state);
      return 0;
    }
}

/**
 * Update burst send vars
 *
 * - Updates snd_mss to reflect the effective segment size that we can send
 * by taking into account all TCP options, including SACKs.
 * - Cache 'on the wire' options for reuse
 *
 * This should *only* be called when doing bursts
 */
static void
tcp_update_burst_snd_vars (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);

  /* Compute options to be used for connection. These may be reused when
   * sending data or to compute the effective mss (snd_mss) */
  tc->snd_opts_len = tcp_make_options (tc, &tc->snd_opts,
				       TCP_STATE_ESTABLISHED);

  /* XXX check if MTU has been updated */
  tc->snd_mss = clib_min (tc->mss, tc->rcv_opts.mss) - tc->snd_opts_len;
  ASSERT (tc->snd_mss > 0);

  tcp_options_write2 (wrk->cached_opts, &tc->snd_opts);

  if (tc->snd_una == tc->snd_nxt)
    {
      tcp_cc_event (tc, TCP_CC_EVT_START_TX);
      if (transport_connection_is_tx_paced (&tc->connection))
	transport_connection_tx_pacer_reset_bucket (&tc->connection, 0);
    }

  if (tc->flags & TCP_CONN_PSH_PENDING)
    {
      u32 max_deq = transport_max_tx_dequeue (&tc->connection);
      /* Last byte marked for push */
      tc->psh_seq = tc->snd_una + max_deq - 1;
    }
}

static u16
tcp_session_cal_goal_size (tcp_connection_t *tc)
{
  u16 goal_size = tc->snd_mss;

  goal_size = tcp_cfg.max_gso_size - tcp_cfg.max_gso_size % tc->snd_mss;
  goal_size = clib_min (goal_size, tc->snd_wnd / 2);

  return goal_size > tc->snd_mss ? goal_size : tc->snd_mss;
}

static void
tcp_session_send_params (tcp_connection_t *tc, transport_send_params_t *sp)
{
  /* Ensure snd_mss does accurately reflect the amount of data we can push
   * in a segment. This also makes sure that options are updated according to
   * the current state of the connection. */
  tcp_update_burst_snd_vars (tc);

  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_TSO))
    sp->snd_mss = tcp_session_cal_goal_size (tc);
  else
    sp->snd_mss = tc->snd_mss;

  sp->snd_space = clib_min (tcp_snd_space_inline (tc), tc->snd_wnd - (tc->snd_nxt - tc->snd_una));

  ASSERT (seq_geq (tc->snd_nxt, tc->snd_una));
  /* This still works if fast retransmit is on */
  sp->tx_offset = tc->snd_nxt - tc->snd_una;
}

static void *
tcp_init_buffer (vlib_main_t * vm, vlib_buffer_t * b)
{
  ASSERT ((b->flags & VLIB_BUFFER_NEXT_PRESENT) == 0);
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  b->total_length_not_including_first_buffer = 0;
  b->current_data = 0;
  vnet_buffer (b)->tcp.flags = 0;
  /* Leave enough space for headers */
  return vlib_buffer_make_headroom (b, TRANSPORT_MAX_HDRS_LEN);
}

/**
 * Prepare ACK
 */
static inline void
tcp_make_ack_i (tcp_connection_t * tc, vlib_buffer_t * b, tcp_state_t state,
		u8 flags)
{
  tcp_options_t _snd_opts = {}, *snd_opts = &_snd_opts;
  u8 tcp_opts_len, tcp_hdr_opts_len;
  tcp_header_t *th;
  u16 wnd;

  wnd = tcp_window_to_advertise (tc, state);

  /* Make and write options */
  tcp_opts_len = tcp_make_established_options (tc, snd_opts, 1 /* is_ack */);
  tcp_hdr_opts_len = tcp_opts_len + sizeof (tcp_header_t);

  th = vlib_buffer_push_tcp (b, tc->c_lcl_port, tc->c_rmt_port, tc->snd_nxt,
			     tc->rcv_nxt, tcp_hdr_opts_len, flags, wnd);

  tcp_options_write2 ((u8 *) (th + 1), snd_opts);

  th->checksum = tcp_compute_checksum (tc, b);

  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
}

/**
 * Convert buffer to ACK
 */
static inline void
tcp_make_ack (tcp_connection_t * tc, vlib_buffer_t * b)
{
  u32 __clib_unused prev_las = tc->rcv_las;

  tcp_make_ack_i (tc, b, TCP_STATE_ESTABLISHED, TCP_FLAG_ACK);
  TCP_EVT (TCP_EVT_ACK_SENT, tc, prev_las);
}

/**
 * Convert buffer to FIN-ACK
 */
static void
tcp_make_fin (tcp_connection_t * tc, vlib_buffer_t * b)
{
  tcp_make_ack_i (tc, b, TCP_STATE_ESTABLISHED, TCP_FLAG_FIN | TCP_FLAG_ACK);
}

static void
tcp_make_wnd_probe (tcp_connection_t *tc, vlib_buffer_t *b)
{
  tcp_options_t _snd_opts = {}, *snd_opts = &_snd_opts;
  u8 tcp_opts_len, tcp_hdr_opts_len;
  tcp_header_t *th;
  u16 wnd;

  wnd = tcp_window_to_advertise (tc, TCP_STATE_ESTABLISHED);

  tcp_opts_len = tcp_make_established_options (tc, snd_opts, 0 /* is_ack */);
  tcp_hdr_opts_len = tcp_opts_len + sizeof (tcp_header_t);

  th = vlib_buffer_push_tcp (b, tc->c_lcl_port, tc->c_rmt_port, tc->snd_una - 1, tc->rcv_nxt,
			     tcp_hdr_opts_len, TCP_FLAG_ACK, wnd);

  tcp_options_write2 ((u8 *) (th + 1), snd_opts);
  th->checksum = tcp_compute_checksum (tc, b);
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
}

/**
 * Convert buffer to SYN
 */
void
tcp_make_syn (tcp_connection_t * tc, vlib_buffer_t * b)
{
  u8 tcp_hdr_opts_len, tcp_opts_len;
  tcp_header_t *th;
  u16 initial_wnd;
  tcp_options_t snd_opts;

  initial_wnd = tcp_initial_window_to_advertise (tc);

  /* Make and write options */
  clib_memset (&snd_opts, 0, sizeof (snd_opts));
  tcp_opts_len = tcp_make_syn_options (tc, &snd_opts);
  tcp_hdr_opts_len = tcp_opts_len + sizeof (tcp_header_t);

  th = vlib_buffer_push_tcp (b, tc->c_lcl_port, tc->c_rmt_port, tc->iss,
			     tc->rcv_nxt, tcp_hdr_opts_len, TCP_FLAG_SYN,
			     initial_wnd);
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
  tcp_options_write ((u8 *) (th + 1), &snd_opts);
  th->checksum = tcp_compute_checksum (tc, b);
}

/**
 * Convert buffer to SYN-ACK
 */
static void
tcp_make_synack (tcp_connection_t * tc, vlib_buffer_t * b)
{
  tcp_options_t _snd_opts, *snd_opts = &_snd_opts;
  u8 tcp_opts_len, tcp_hdr_opts_len;
  tcp_header_t *th;
  u16 initial_wnd;

  clib_memset (snd_opts, 0, sizeof (*snd_opts));
  initial_wnd = tcp_initial_window_to_advertise (tc);
  tcp_opts_len = tcp_make_synack_options (tc, snd_opts);
  tcp_hdr_opts_len = tcp_opts_len + sizeof (tcp_header_t);

  th = vlib_buffer_push_tcp (b, tc->c_lcl_port, tc->c_rmt_port, tc->iss,
			     tc->rcv_nxt, tcp_hdr_opts_len,
			     TCP_FLAG_SYN | TCP_FLAG_ACK, initial_wnd);
  tcp_options_write ((u8 *) (th + 1), snd_opts);

  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
  th->checksum = tcp_compute_checksum (tc, b);
}

static void
tcp_enqueue_half_open (tcp_worker_ctx_t *wrk, tcp_connection_t *tc,
		       vlib_buffer_t *b, u32 bi)
{
  vlib_main_t *vm = wrk->vm;

  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  b->error = 0;

  session_add_pending_tx_buffer (vm->thread_index, bi,
				 wrk->tco_next_node[!tc->c_is_ip4]);

  if (vm->thread_index == 0 && vlib_num_workers ())
    session_queue_run_on_main_thread (vm);
}

static void
tcp_enqueue_to_output (tcp_worker_ctx_t * wrk, vlib_buffer_t * b, u32 bi,
		       u8 is_ip4)
{
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  b->error = 0;

  session_add_pending_tx_buffer (wrk->vm->thread_index, bi,
				 wrk->tco_next_node[!is_ip4]);
}

int
tcp_buffer_make_reset (vlib_main_t *vm, vlib_buffer_t *b, u8 is_ip4)
{
  ip4_address_t src_ip4 = {}, dst_ip4 = {};
  ip6_address_t src_ip6, dst_ip6;
  u16 src_port, dst_port;
  u32 tmp, len, seq, ack;
  ip4_header_t *ih4;
  ip6_header_t *ih6;
  tcp_header_t *th;
  u8 flags;

  /*
   * Find IP and TCP headers and glean information from them. Assumes
   * buffer was parsed by something like @ref tcp_input_lookup_buffer
   */
  th = tcp_buffer_hdr (b);

  if (is_ip4)
    {
      ih4 = vlib_buffer_get_current (b);
      ASSERT ((ih4->ip_version_and_header_length & 0xF0) == 0x40);
      src_ip4.as_u32 = ih4->src_address.as_u32;
      dst_ip4.as_u32 = ih4->dst_address.as_u32;
    }
  else
    {
      ih6 = vlib_buffer_get_current (b);
      ASSERT ((ih6->ip_version_traffic_class_and_flow_label & 0xF0) == 0x60);
      clib_memcpy_fast (&src_ip6, &ih6->src_address, sizeof (ip6_address_t));
      clib_memcpy_fast (&dst_ip6, &ih6->dst_address, sizeof (ip6_address_t));
    }

  src_port = th->src_port;
  dst_port = th->dst_port;
  flags = TCP_FLAG_RST;

  /*
   * RFC 793. If the ACK bit is off, sequence number zero is used,
   *   <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
   * If the ACK bit is on,
   *   <SEQ=SEG.ACK><CTL=RST>
   */
  if (tcp_ack (th))
    {
      seq = th->ack_number;
      ack = 0;
    }
  else
    {
      flags |= TCP_FLAG_ACK;
      tmp = clib_net_to_host_u32 (th->seq_number);
      len = vnet_buffer (b)->tcp.data_len + tcp_is_syn (th) + tcp_is_fin (th);
      ack = clib_host_to_net_u32 (tmp + len);
      seq = 0;
    }

  /*
   * Clear and reuse current buffer for reset
   */
  if (b->flags & VLIB_BUFFER_NEXT_PRESENT)
    vlib_buffer_free_one (vm, b->next_buffer);

  /* Zero all flags but free list index and trace flag */
  b->flags &= VLIB_BUFFER_NEXT_PRESENT - 1;
  /* Make sure new tcp header comes after current ip */
  b->current_data = ((u8 *) th - b->data) + sizeof (tcp_header_t);
  b->current_length = 0;
  b->total_length_not_including_first_buffer = 0;
  vnet_buffer (b)->tcp.flags = 0;

  /*
   * Add TCP and IP headers
   */
  th = vlib_buffer_push_tcp_net_order (b, dst_port, src_port, seq, ack,
				       sizeof (tcp_header_t), flags, 0);

  if (is_ip4)
    {
      ih4 = vlib_buffer_push_ip4 (vm, b, &dst_ip4, &src_ip4,
				  IP_PROTOCOL_TCP, 1);
      th->checksum = ip4_tcp_udp_compute_checksum (vm, b, ih4);
    }
  else
    {
      int bogus = ~0;
      ih6 = vlib_buffer_push_ip6 (vm, b, &dst_ip6, &src_ip6, IP_PROTOCOL_TCP);
      th->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ih6, &bogus);
      ASSERT (!bogus);
    }

  return 0;
}

/**
 *  Send reset without reusing existing buffer
 *
 *  It extracts connection info out of original packet
 */
void
tcp_send_reset_w_pkt (tcp_connection_t *tc, vlib_buffer_t *pkt,
		      clib_thread_index_t thread_index, u8 is_ip4)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (thread_index);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b;
  u8 tcp_hdr_len, flags = 0;
  tcp_header_t *th, *pkt_th;
  u32 seq, ack, bi;
  ip4_header_t *pkt_ih4;
  ip6_header_t *pkt_ih6;
  tcp_options_t ao_opts = {};

  if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
    {
      tcp_worker_stats_inc (wrk, no_buffer, 1);
      return;
    }

  b = vlib_get_buffer (vm, bi);
  tcp_init_buffer (vm, b);
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;

  /* Make and write options */
  tcp_hdr_len = sizeof (tcp_header_t);
  /* the keys of a listener are for its children */
  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_PROTECTED) && tc->state != TCP_STATE_LISTEN)
    tcp_hdr_len += round_pow2 (tcp_ao_opts_add (tcp_protect_get (tc), &ao_opts), 4);

  if (is_ip4)
    {
      pkt_ih4 = vlib_buffer_get_current (pkt);
      pkt_th = ip4_next_header (pkt_ih4);
    }
  else
    {
      pkt_ih6 = vlib_buffer_get_current (pkt);
      pkt_th = ip6_next_header (pkt_ih6);
    }

  if (tcp_ack (pkt_th))
    {
      flags = TCP_FLAG_RST;
      seq = pkt_th->ack_number;
      ack = (tc->state >= TCP_STATE_SYN_RCVD) ? tc->rcv_nxt : 0;
      ack = clib_host_to_net_u32 (ack);
    }
  else
    {
      flags = TCP_FLAG_RST | TCP_FLAG_ACK;
      seq = 0;
      ack = clib_host_to_net_u32 (vnet_buffer (pkt)->tcp.seq_end);
    }

  th = vlib_buffer_push_tcp_net_order (b, pkt_th->dst_port, pkt_th->src_port,
				       seq, ack, tcp_hdr_len, flags, 0);
  if (PREDICT_FALSE (ao_opts.flags != 0))
    tcp_options_write ((u8 *) (th + 1), &ao_opts);
  th->checksum = tcp_compute_checksum (tc, b);

  tcp_enqueue_half_open (wrk, tc, b, bi);
  TCP_EVT (TCP_EVT_RST_SENT, tc);
  vlib_node_increment_counter (vm, tcp_node_index (output, tc->c_is_ip4),
			       TCP_ERROR_RST_SENT, 1);
}

/**
 * Build and set reset packet for connection
 */
void
tcp_send_reset (tcp_connection_t * tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b;
  u32 bi, seq, wnd_end;
  tcp_header_t *th;
  u16 tcp_hdr_opts_len, advertise_wnd, opts_write_len;
  u8 flags;

  if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
    {
      tcp_worker_stats_inc (wrk, no_buffer, 1);
      return;
    }
  b = vlib_get_buffer (vm, bi);
  tcp_init_buffer (vm, b);

  /* A peer that shrank its window may have dropped what was sent past its new right edge, and it
   * ignores resets outside its window (RFC 5961 section 3.2). So send at the edge, unless snd_nxt
   * is past it by less than the window scale, i.e., by what rounding of the window could hide */
  seq = tc->snd_nxt;
  wnd_end = tc->snd_una + tc->snd_wnd;
  if (seq_gt (seq, wnd_end) && seq - wnd_end >= (1 << tc->snd_wscale))
    seq = wnd_end;

  tc->snd_opts_len = tcp_make_options (tc, &tc->snd_opts, tc->state);
  tcp_hdr_opts_len = tc->snd_opts_len + sizeof (tcp_header_t);
  advertise_wnd = tc->rcv_wnd >> tc->rcv_wscale;
  flags = TCP_FLAG_RST | TCP_FLAG_ACK;
  th = vlib_buffer_push_tcp (b, tc->c_lcl_port, tc->c_rmt_port, seq, tc->rcv_nxt, tcp_hdr_opts_len,
			     flags, advertise_wnd);
  opts_write_len = tcp_options_write ((u8 *) (th + 1), &tc->snd_opts);
  th->checksum = tcp_compute_checksum (tc, b);
  ASSERT (opts_write_len == tc->snd_opts_len);
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
  tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
  TCP_EVT (TCP_EVT_RST_SENT, tc);
  vlib_node_increment_counter (vm, tcp_node_index (output, tc->c_is_ip4),
			       TCP_ERROR_RST_SENT, 1);
}

/**
 *  Send SYN
 *
 *  Builds a SYN packet for a half-open connection and sends it to tcp-output.
 *  The packet is handled by main thread and because half-open and established
 *  connections use the same pool the connection can be retrieved without
 *  additional logic.
 */
void
tcp_send_syn (tcp_connection_t * tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b;
  u32 bi;

  /*
   * Setup retransmit and establish timers before requesting buffer
   * such that we can return if we've ran out.
   */
  tcp_timer_update (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT_SYN,
		    (u32) tc->rto * TCP_TO_TIMER_TICK);

  if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
    {
      tcp_timer_update (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT_SYN,
			tcp_cfg.alloc_err_timeout);
      tcp_worker_stats_inc (wrk, no_buffer, 1);
      return;
    }

  b = vlib_get_buffer (vm, bi);
  tcp_init_buffer (vm, b);
  tcp_make_syn (tc, b);

  /* Measure RTT with this. tcp_init_snd_vars updated the clock */
  tc->rtt_ts = tcp_time_now_us (tc->c_thread_index);
  tc->rtt_seq = tc->snd_nxt;
  tc->rto_boff = 0;

  tcp_enqueue_half_open (wrk, tc, b, bi);
  TCP_EVT (TCP_EVT_SYN_SENT, tc);
}

void
tcp_send_synack (tcp_connection_t * tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b;
  u32 bi;

  ASSERT (tc->snd_una != tc->snd_nxt);
  tcp_retransmit_timer_update (&wrk->timer_wheel, tc);

  if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
    {
      tcp_retransmit_timer_reschedule (&wrk->timer_wheel, tc, tcp_cfg.alloc_err_timeout);
      tcp_worker_stats_inc (wrk, no_buffer, 1);
      return;
    }

  tc->rtt_ts = tcp_time_now_us (tc->c_thread_index);
  b = vlib_get_buffer (vm, bi);
  tcp_init_buffer (vm, b);
  tcp_make_synack (tc, b);
  tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
  TCP_EVT (TCP_EVT_SYNACK_SENT, tc);
}

/**
 *  Send FIN
 */
void
tcp_send_fin (tcp_connection_t * tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b;
  u32 bi;
  u8 fin_snt = 0;

  fin_snt = tc->flags & TCP_CONN_FINSNT;
  if (fin_snt)
    tc->snd_nxt -= 1;

  if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
    {
      /* Out of buffers so program fin retransmit ASAP */
      tcp_retransmit_timer_reschedule (&wrk->timer_wheel, tc, tcp_cfg.alloc_err_timeout);
      tc->snd_nxt += 1;
      /* Make sure retransmit retries a fin not data with right snd_nxt */
      if (!fin_snt)
	tc->flags |= TCP_CONN_FINSNT;
      tcp_worker_stats_inc (wrk, no_buffer, 1);
      return;
    }

  /* If we have non-dupacks programmed, no need to send them */
  if ((tc->flags & TCP_CONN_SNDACK) && !tc->pending_dupacks && !tc->n_postponed_acks)
    tc->flags &= ~TCP_CONN_SNDACK;

  b = vlib_get_buffer (vm, bi);
  tcp_init_buffer (vm, b);
  tcp_make_fin (tc, b);
  tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
  TCP_EVT (TCP_EVT_FIN_SENT, tc);
  /* Account for the FIN */
  tc->snd_nxt += 1;
  tcp_retransmit_timer_update (&wrk->timer_wheel, tc);
  if (!fin_snt)
    {
      tc->flags |= TCP_CONN_FINSNT;
      tc->flags &= ~TCP_CONN_FINPNDG;
    }
}

/**
 * Push TCP header and update connection variables. Should only be called
 * for segments with data, not for 'control' packets.
 */
always_inline void
tcp_push_hdr_i (tcp_connection_t *tc, vlib_buffer_t *b, u32 snd_nxt,
		tcp_push_hdr_flags_t push_hdr_flags)
{
  u8 tcp_hdr_opts_len, flags = TCP_FLAG_ACK;
  u32 advertise_wnd, data_len;
  tcp_header_t *th;

  data_len = b->current_length;
  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_NEXT_PRESENT))
    data_len += b->total_length_not_including_first_buffer;

  vnet_buffer (b)->tcp.flags = 0;
  vnet_buffer (b)->tcp.connection_index = tc->c_c_index;

  if (push_hdr_flags & TCP_PUSH_HDR_F_COMPUTE_OPTS)
    tc->snd_opts_len = tcp_make_options (tc, &tc->snd_opts, tc->state);

  tcp_hdr_opts_len = tc->snd_opts_len + sizeof (tcp_header_t);

  if (PREDICT_FALSE ((push_hdr_flags & TCP_PUSH_HDR_F_MAYBE_GSO) && data_len > tc->snd_mss))
    {
      b->flags |= VNET_BUFFER_F_GSO;
      vnet_buffer2 (b)->gso_l4_hdr_sz = tcp_hdr_opts_len;
      vnet_buffer2 (b)->gso_size = tc->snd_mss;
    }

  if (push_hdr_flags & TCP_PUSH_HDR_F_BURST)
    advertise_wnd = tc->rcv_wnd >> tc->rcv_wscale;
  else
    advertise_wnd = tcp_window_to_advertise (tc, TCP_STATE_ESTABLISHED);

  if (PREDICT_FALSE (tc->flags & TCP_CONN_PSH_PENDING))
    {
      if (seq_geq (tc->psh_seq, snd_nxt)
	  && seq_lt (tc->psh_seq, snd_nxt + data_len))
	flags |= TCP_FLAG_PSH;
    }
  th = vlib_buffer_push_tcp (b, tc->c_lcl_port, tc->c_rmt_port, snd_nxt,
			     tc->rcv_nxt, tcp_hdr_opts_len, flags,
			     advertise_wnd);

  if (push_hdr_flags & TCP_PUSH_HDR_F_BURST)
    {
      tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
      clib_memcpy_fast ((u8 *) (th + 1), wrk->cached_opts, tc->snd_opts_len);
    }
  else
    {
      u8 len = tcp_options_write2 ((u8 *) (th + 1), &tc->snd_opts);
      ASSERT (len == tc->snd_opts_len);
    }

  /*
   * Update connection variables
   */

  if (push_hdr_flags & TCP_PUSH_HDR_F_UPDATE_SND_NXT)
    tc->snd_nxt += data_len;

  tc->bytes_out += data_len;
  tc->data_segs_out += 1;

  th->checksum = tcp_compute_checksum (tc, b);

  TCP_EVT (TCP_EVT_PKTIZE, tc);
}

always_inline u32
tcp_buffer_len (vlib_buffer_t * b)
{
  u32 data_len = b->current_length;
  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_NEXT_PRESENT))
    data_len += b->total_length_not_including_first_buffer;
  return data_len;
}

always_inline u32
tcp_push_one_header (tcp_connection_t *tc, vlib_buffer_t *b, tcp_push_hdr_flags_t push_hdr_flags)
{
  if (tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER)
    tcp_bt_track_tx (tc, tcp_buffer_len (b));

  tcp_push_hdr_i (tc, b, tc->snd_nxt, push_hdr_flags);

  tcp_validate_txf_size (tc, tc->snd_nxt - tc->snd_una);
  return 0;
}

/**
 * Start rtt tracking and retransmit timer after sending new data
 */
always_inline void
tcp_new_data_sent (tcp_connection_t *tc)
{
  /* If not tracking an ACK, start tracking */
  if (tc->rtt_ts == 0 && !tcp_in_cong_recovery (tc))
    {
      tc->rtt_ts = tcp_time_now_us (tc->c_thread_index);
      tc->rtt_seq = tc->snd_nxt;
    }
  if (PREDICT_FALSE (tcp_rack_enabled (tc) || !tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT)))
    {
      if (tcp_rack_enabled (tc))
	tcp_rack_timer_update_on_new_data (tc);
      else
	{
	  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
	  tcp_retransmit_timer_set (&wrk->timer_wheel, tc);
	  tc->rto_boff = 0;
	}
    }
}

u32
tcp_session_push_header (transport_connection_t *tconn, vlib_buffer_t **bs, u32 n_bufs,
			 u32 available_bytes)
{
  tcp_connection_t *tc = (tcp_connection_t *) tconn;
  tcp_push_hdr_flags_t push_hdr_flags = TCP_PUSH_HDR_F_BURST | TCP_PUSH_HDR_F_UPDATE_SND_NXT;
  u32 max_dequeue = tc->snd_nxt - tc->snd_una + available_bytes;

  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_TSO))
    push_hdr_flags |= TCP_PUSH_HDR_F_MAYBE_GSO;

  /* All segments in the burst advertise the same window */
  tcp_rcv_wnd_commit (tc, tcp_rcv_wnd_compute (tc));

  while (n_bufs >= 4)
    {
      vlib_prefetch_buffer_header (bs[2], STORE);
      vlib_prefetch_buffer_header (bs[3], STORE);

      tcp_push_one_header (tc, bs[0], push_hdr_flags);
      tcp_push_one_header (tc, bs[1], push_hdr_flags);

      n_bufs -= 2;
      bs += 2;
    }
  while (n_bufs)
    {
      if (n_bufs > 1)
	vlib_prefetch_buffer_header (bs[1], STORE);

      tcp_push_one_header (tc, bs[0], push_hdr_flags);

      n_bufs -= 1;
      bs += 1;
    }

  tcp_cc_check_limited (tc, max_dequeue);
  tcp_new_data_sent (tc);

  return 0;
}

/* Fast recovery uses PRR, unless the cc algo supplies its own paced allowance */
static inline u32
tcp_cc_recovery_snd_space (tcp_connection_t *tc)
{
  if (tcp_in_recovery (tc))
    return tcp_available_cc_snd_space (tc);

  if (PREDICT_FALSE (tc->cc_algo->get_recovery_snd_space != 0))
    return tc->cc_algo->get_recovery_snd_space (tc);

  return (u32) tcp_fastrecovery_prr_snd_space (tc);
}

/* Check if recovery space and the peer's window fit the next segment: up to an mss of unsent
 * data, or a byte if none is queued, as tcp_n_segs_fit counts in the retransmit paths */
static inline u8
tcp_recovery_can_send_app_data (tcp_connection_t *tc, u32 unsent)
{
  u32 outstanding = tc->snd_nxt - tc->snd_una, seg = unsent ? clib_min (unsent, tc->snd_mss) : 1;
  u32 av_wnd = tc->snd_wnd > outstanding ? tc->snd_wnd - outstanding : 0;

  if (seg > av_wnd)
    return 0;
  return tcp_cc_recovery_snd_space (tc) >= seg;
}

/* Send new data in up to max_burst segments and use the send params flags
 * to ask the session layer for rescheduling. queued is the tx fifo length
 * custom tx read in recovery, before the retransmit path ran */
static u32
tcp_session_send_data (tcp_connection_t *tc, u32 max_burst, transport_send_params_t *sp, u32 queued)
{
  transport_connection_t *tconn = &tc->connection;
  session_tx_burst_t burst, *b = &burst;
  u32 max_dequeue, n_bytes;
  int n_segs;

  tcp_session_send_params (tc, sp);

  /* No room to send, remove the connection from the scheduler. Tcp
   * reschedules it once it can send again. */
  if (!sp->snd_space)
    {
      /* In recovery, if nothing is unsent or the app wrote after custom tx read the fifo, and
       * recovery could send it, don't DESCHED, which keeps the fifo event set and mutes app writes
       * until an ack. The session layer clears the event and rechecks the fifo */
      if (tcp_in_cong_recovery (tc))
	{
	  u32 fifo_bytes = transport_max_tx_dequeue (tconn), flight = tc->snd_nxt - tc->snd_una;
	  u32 unsent = fifo_bytes > flight ? fifo_bytes - flight : 0;
	  if ((!unsent || fifo_bytes > queued) && tcp_recovery_can_send_app_data (tc, unsent))
	    return 0;
	}
      transport_connection_deschedule (tconn);
      sp->flags |= TRANSPORT_SND_F_DESCHED;
      return 0;
    }

  if (transport_connection_is_tx_paced (tconn))
    {
      u32 snd_space = transport_connection_tx_pacer_burst (tconn);
      if (snd_space < TRANSPORT_PACER_MIN_BURST)
	{
	  sp->flags |= TRANSPORT_SND_F_RETRY;
	  return 0;
	}
      snd_space = clib_min (sp->snd_space, snd_space);
      sp->snd_space = snd_space >= sp->snd_mss ? snd_space - snd_space % sp->snd_mss : snd_space;
    }

  /* Data ready after what was already sent. Read the fifo only once the
   * window and the pacer allow sending */
  max_dequeue = session_tx_max_dequeue (sp);
  if (PREDICT_FALSE (sp->tx_offset >= max_dequeue))
    {
      transport_connection_tx_pacer_reset_bucket (tconn, 0);
      return 0;
    }
  max_dequeue -= sp->tx_offset;

  /* Ensure we're not writing more than the window allows */
  if (max_dequeue < sp->snd_space)
    {
      /* Constrained by tx queue. Try to send only fully formed segments */
      n_bytes = max_dequeue > sp->snd_mss ? max_dequeue - max_dequeue % sp->snd_mss : max_dequeue;
      /* TODO Nagle ? */
    }
  else
    {
      /* Expectation is that snd_space is already a multiple of snd_mss */
      n_bytes = sp->snd_space;
    }

  /* Check if we're tx constrained by the burst */
  n_bytes = clib_min (n_bytes, max_burst * sp->snd_mss);

  b->n_bytes = n_bytes;
  b->next_node = tcp_get_worker (tc->c_thread_index)->tco_next_node[!tc->c_is_ip4];
  n_segs = session_tx_burst_stream (sp, b);
  if (PREDICT_FALSE (n_segs < 0))
    {
      sp->flags |= TRANSPORT_SND_F_NO_BUFFERS;
      return 0;
    }
  n_bytes = b->n_bytes;

  /* Deferred tx can wait for room to send a chain whole */
  if (PREDICT_FALSE (!n_segs))
    {
      sp->flags |= TRANSPORT_SND_F_POSTPONE;
      return 0;
    }

  if (transport_connection_is_tx_paced (tconn))
    transport_connection_tx_pacer_update_bytes (tconn, n_bytes);

  tcp_session_push_header (tconn, b->bufs, n_segs, max_dequeue);

  /* If we couldn't send all bytes, reschedule as old flow */
  if (n_bytes < max_dequeue)
    sp->flags |= TRANSPORT_SND_F_POSTPONE;

  return n_segs;
}

void
tcp_send_ack (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b;
  u32 bi;

  if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
    {
      tcp_worker_stats_inc (wrk, no_buffer, 1);
      return;
    }
  b = vlib_get_buffer (vm, bi);
  tcp_init_buffer (vm, b);
  tcp_make_ack (tc, b);
  tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
}

/**
 * Send the postponed acks, oldest first, until max_acks. Blocks rcv_nxt passed were delivered,
 * so the acks leave them out, but not dsacks, which a first block below the ack signals. Blocks
 * that merged since, see tcp_postponed_acks_merge, are reported once. An ack that finds no
 * buffer is lost, like one lost on the wire
 *
 * @return number of acks sent
 */
static u32
tcp_send_postponed_acks (tcp_connection_t *tc, u32 max_acks)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  tcp_postponed_ack_t *tail, *pa;
  u32 i, k, n, n_acks = 0;
  sack_block_t blk;
  u16 pai;

  tail = &wrk->postponed_acks[tc->postponed_acks_tail];
  while (tc->n_postponed_acks && n_acks < max_acks)
    {
      pai = tail->next;
      pa = &wrk->postponed_acks[pai];

      i = n = pa->is_dsack;
      if (n)
	wrk->ack_sacks[0] = pa->blks[0];
      for (; i < pa->n_blks; i++)
	{
	  blk = pa->blks[i];
	  if (!seq_gt (blk.start, tc->rcv_nxt))
	    continue;

	  for (k = pa->is_dsack; k < n; k++)
	    if (wrk->ack_sacks[k].start == blk.start)
	      break;
	  if (k == n)
	    wrk->ack_sacks[n++] = blk;
	}

      if (n)
	{
	  wrk->n_postponed_sacks = n;
	  tcp_send_ack (tc);
	  wrk->n_postponed_sacks = 0;
	  n_acks += 1;
	}

      /* Move the first to the free list */
      tail->next = pa->next;
      pa->next = wrk->postponed_acks_free;
      wrk->postponed_acks_free = pai;
      tc->n_postponed_acks -= 1;
    }

  return n_acks;
}

/**
 * Keep the blocks an ack would report now, and the pending dsack if is_dsack. The connection's
 * dupacks send it first when the session layer schedules them, in order. Without room in the
 * connection or the worker, the connection's oldest postponed ack leaves now to make some, or,
 * if it has none, so does this one. So acks keep their order and none is lost
 */
void
tcp_postpone_ack (tcp_connection_t *tc, u8 is_dsack)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  tcp_postponed_ack_t *pa, *tail;
  u16 pai = wrk->postponed_acks_free;
  u8 no_room, n_blks;
  sack_block_t *blks;

  no_room = tc->n_postponed_acks >= tcp_cfg.max_postponed_acks || pai == TCP_INVALID_POSTPONED_ACK;
  if (PREDICT_FALSE (no_room && tc->n_postponed_acks))
    {
      tc->dupacks_out += tcp_send_postponed_acks (tc, 1);
      pai = wrk->postponed_acks_free;
      ASSERT (pai != TCP_INVALID_POSTPONED_ACK);
      no_room = 0;
    }

  /* Without room the ack leaves now with the blocks it would keep */
  blks = PREDICT_FALSE (no_room) ? wrk->ack_sacks : wrk->postponed_acks[pai].blks;
  n_blks = is_dsack ? tcp_dsack_make_sacks (tc, blks) : tcp_make_sacks (tc, blks);
  if (!is_dsack)
    tc->snd_sack_changes = 0;

  if (PREDICT_FALSE (no_room))
    {
      wrk->n_postponed_sacks = n_blks;
      tcp_send_ack (tc);
      wrk->n_postponed_sacks = 0;
      tc->dupacks_out += 1;
      return;
    }

  pa = &wrk->postponed_acks[pai];
  wrk->postponed_acks_free = pa->next;

  /* Circular list, so the tail links to the first */
  if (tc->n_postponed_acks)
    {
      tail = &wrk->postponed_acks[tc->postponed_acks_tail];
      pa->next = tail->next;
      tail->next = pai;
    }
  else
    pa->next = pai;

  tc->postponed_acks_tail = pai;
  tc->n_postponed_acks += 1;
  pa->is_dsack = is_dsack;
  pa->n_blks = n_blks;
}

/** The newest postponed ack already reports the kept blocks: each is inside one of its sack
 * blocks, which merges may have grown past the kept ones */
static u8
tcp_postponed_acks_report_kept (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  sack_block_t *kept = tcp_snd_kept_sacks (tc);
  tcp_postponed_ack_t *pa;
  u32 i, j;

  if (!tc->n_postponed_acks)
    return 0;

  pa = &wrk->postponed_acks[tc->postponed_acks_tail];
  for (j = 0; j < tc->n_snd_sacks; j++)
    {
      for (i = pa->is_dsack; i < pa->n_blks; i++)
	if (tcp_sack_block_contains (pa->blks[i], kept[j]))
	  break;
      if (i == pa->n_blks)
	return 0;
    }
  return 1;
}

/**
 * Report the kept blocks, and the pending dsack if any, as they are now, in an ack postponed until
 * the connection is scheduled, see tcp_postpone_ack. It replaces the pending dupack of earlier
 * arrivals, unless something is left to report: an ack with a dsack has room for only two other
 * blocks. No ack is added if the newest postponed one already reports the blocks, unless it
 * signals loss, as the first acks for a hole do
 */
void
tcp_ack_sacks (tcp_connection_t *tc, u8 signals_loss)
{
  u8 is_dsack = tcp_dsack_is_pending (tc);

  if (!signals_loss && !is_dsack && tcp_postponed_acks_report_kept (tc))
    tc->snd_sack_changes = 0;
  else
    tcp_postpone_ack (tc, is_dsack);

  tc->pending_dupacks = tc->snd_sack_changes != 0 || tcp_dsack_is_pending (tc);
  if (tc->pending_dupacks || tc->n_postponed_acks)
    tcp_program_ack (tc);
  else
    /* No postponed ack means it was sent now, without room. It reported all, so drop any ack
     * programmed earlier */
    tc->flags &= ~TCP_CONN_SNDACK;
}

/* Report [start, end), received again, and blk, the block that held it if it was out of order.
 * A duplicate that touches the pending one extends it. Others replace it once its ack is
 * postponed or, without room, sent, see tcp_postpone_ack. Callers check that reporting is enabled
 * and that the range is not empty */
static void
tcp_dsack_add (tcp_connection_t *tc, u32 start, u32 end, sack_block_t blk)
{
  sack_block_t *dsack = tcp_snd_dsack (tc);

  /* Sized at connection init, see tcp_connection_init_vars */
  ASSERT (tc->snd_sacks);

  if (tcp_dsack_is_pending (tc))
    {
      if (seq_leq (start, dsack->end) && seq_leq (dsack->start, end))
	{
	  dsack->start = seq_min (dsack->start, start);
	  dsack->end = seq_max (dsack->end, end);
	  if (blk.start != blk.end)
	    *tcp_snd_dsack_blk (tc) = blk;
	  return;
	}
      tcp_postpone_ack (tc, 1 /* is_dsack */);
    }

  dsack->start = start;
  dsack->end = end;
  *tcp_snd_dsack_blk (tc) = blk;
}

void
tcp_dsack_report (tcp_connection_t *tc, u32 start, u32 end)
{
  sack_block_t none = {};

  if (tcp_dsack_report_enabled (tc) && seq_lt (start, end))
    tcp_dsack_add (tc, start, end, none);
}

void
tcp_dsack_report_ooo (tcp_connection_t *tc, u32 start, u32 end, sack_block_t blk)
{
  if (tcp_dsack_report_enabled (tc) && seq_lt (start, end))
    tcp_dsack_add (tc, start, end, blk);
}

/** blk, the block of an out-of-order arrival, replaces the blocks it grew from or joined in
 * the postponed acks, so they report it as received */
void
tcp_postponed_acks_merge (tcp_connection_t *tc, sack_block_t blk)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  tcp_postponed_ack_t *pa;
  u16 pai = wrk->postponed_acks[tc->postponed_acks_tail].next;
  u32 i, j;

  for (i = 0; i < tc->n_postponed_acks; i++, pai = pa->next)
    {
      pa = &wrk->postponed_acks[pai];
      for (j = pa->is_dsack; j < pa->n_blks; j++)
	if (tcp_sack_block_contains (blk, pa->blks[j]))
	  pa->blks[j] = blk;
    }
}

/** Return the connection's postponed acks to the worker's free list */
void
tcp_postponed_acks_free (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk;
  tcp_postponed_ack_t *tail;
  u16 first;

  if (!tc->n_postponed_acks)
    return;

  ASSERT (tc->c_thread_index == vlib_get_thread_index ());
  wrk = tcp_get_worker (tc->c_thread_index);
  tail = &wrk->postponed_acks[tc->postponed_acks_tail];

  /* Splice the whole list, the tail links to the first */
  first = tail->next;
  tail->next = wrk->postponed_acks_free;
  wrk->postponed_acks_free = first;
  tc->n_postponed_acks = 0;
}

void
tcp_program_ack (tcp_connection_t * tc)
{
  if (!(tc->flags & TCP_CONN_SNDACK))
    {
      session_add_self_custom_tx_evt (&tc->connection, 1);
      tc->flags |= TCP_CONN_SNDACK;
    }
}

void
tcp_program_dupack (tcp_connection_t * tc)
{
  if (!(tc->flags & TCP_CONN_SNDACK))
    {
      session_add_self_custom_tx_evt (&tc->connection, 1);
      tc->flags |= TCP_CONN_SNDACK;
    }
  tc->pending_dupacks = 1;
}

void
tcp_program_retransmit (tcp_connection_t * tc)
{
  if (!(tc->flags & TCP_CONN_RXT_PENDING))
    {
      session_add_self_custom_tx_evt (&tc->connection, 0);
      tc->flags |= TCP_CONN_RXT_PENDING;
    }
}

/**
 * Send window update ack
 *
 * Ensures that it will be sent only once, after a rwnd smaller than an mss has been advertised in
 * a previous ack, and only if rwnd has grown beyond a configurable value.
 */
void
tcp_send_window_update_ack (tcp_connection_t * tc)
{
  if (tcp_small_rwnd_sent (tc))
    {
      if (tcp_rcv_wnd_compute (tc) >= tcp_cfg.rwnd_min_update_ack * tc->snd_mss)
	{
	  tcp_small_rwnd_sent_off (tc);
	  tcp_program_ack (tc);
	}
    }
}

/**
 * Allocate a new buffer and build a new tcp segment
 *
 * @param wrk		tcp worker
 * @param tc		connection for which the segment will be allocated
 * @param offset	offset of the first byte in the tx fifo
 * @param max_deq_byte	segment size
 * @param[out] b	pointer to buffer allocated
 *
 * @return 	the number of bytes in the segment or 0 if buffer cannot be
 * 		allocated or no data available
 */
static int
tcp_prepare_segment (tcp_worker_ctx_t * wrk, tcp_connection_t * tc,
		     u32 offset, u32 max_deq_bytes, vlib_buffer_t ** b)
{
  u32 bytes_per_buffer = vnet_get_tcp_main ()->bytes_per_buffer;
  vlib_main_t *vm = wrk->vm;
  u32 bi, seg_size;
  int n_bytes = 0;
  u8 *data;

  seg_size = max_deq_bytes + TRANSPORT_MAX_HDRS_LEN;

  /*
   * Prepare options
   */
  tc->snd_opts_len = tcp_make_options (tc, &tc->snd_opts, tc->state);

  /*
   * Allocate and fill in buffer(s)
   */

  /* Easy case, buffer size greater than mss */
  if (PREDICT_TRUE (seg_size <= bytes_per_buffer))
    {
      if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
	{
	  tcp_worker_stats_inc (wrk, no_buffer, 1);
	  return 0;
	}
      *b = vlib_get_buffer (vm, bi);
      data = tcp_init_buffer (vm, *b);
      n_bytes = session_tx_fifo_peek_bytes (&tc->connection, data, offset,
					    max_deq_bytes);
      ASSERT (n_bytes > 0);
      b[0]->current_length = n_bytes;
      tcp_push_hdr_i (tc, *b, tc->snd_una + offset, 0 /* push hdr flags */);
    }
  /* Split mss into multiple buffers */
  else
    {
      u32 chain_bi = ~0, n_bufs_per_seg, n_bufs;
      u16 len_to_deq;
      vlib_buffer_t *chain_b, *prev_b;
      int i, n_peeked;

      /* Make sure we have enough buffers */
      n_bufs_per_seg = ceil ((double) seg_size / bytes_per_buffer);
      vec_validate_aligned (wrk->tx_buffers, n_bufs_per_seg - 1,
			    CLIB_CACHE_LINE_BYTES);
      n_bufs = vlib_buffer_alloc (vm, wrk->tx_buffers, n_bufs_per_seg);
      if (PREDICT_FALSE (n_bufs != n_bufs_per_seg))
	{
	  if (n_bufs)
	    vlib_buffer_free (vm, wrk->tx_buffers, n_bufs);
	  tcp_worker_stats_inc (wrk, no_buffer, 1);
	  return 0;
	}

      *b = vlib_get_buffer (vm, wrk->tx_buffers[--n_bufs]);
      data = tcp_init_buffer (vm, *b);
      len_to_deq = bytes_per_buffer - TRANSPORT_MAX_HDRS_LEN;
      n_bytes = session_tx_fifo_peek_bytes (&tc->connection, data, offset, len_to_deq);
      ASSERT (n_bytes > 0);
      b[0]->current_length = n_bytes;
      b[0]->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
      b[0]->total_length_not_including_first_buffer = 0;
      max_deq_bytes -= n_bytes;

      /* Only chain if the first buffer was fully filled */
      if (n_bytes == len_to_deq)
	{
	  chain_b = *b;
	  for (i = 1; i < n_bufs_per_seg; i++)
	    {
	      prev_b = chain_b;
	      len_to_deq = clib_min (max_deq_bytes, bytes_per_buffer);
	      chain_bi = wrk->tx_buffers[n_bufs - 1];
	      chain_b = vlib_get_buffer (vm, chain_bi);
	      chain_b->current_data = 0;
	      data = vlib_buffer_get_current (chain_b);
	      n_peeked =
		session_tx_fifo_peek_bytes (&tc->connection, data, offset + n_bytes, len_to_deq);
	      if (n_peeked <= 0)
		break;
	      n_bufs--;
	      n_bytes += n_peeked;
	      chain_b->current_length = n_peeked;
	      chain_b->next_buffer = 0;

	      /* update previous buffer */
	      prev_b->next_buffer = chain_bi;
	      prev_b->flags |= VLIB_BUFFER_NEXT_PRESENT;

	      max_deq_bytes -= n_peeked;
	      b[0]->total_length_not_including_first_buffer += n_peeked;
	      if (n_peeked < len_to_deq)
		break;
	    }
	}

      tcp_push_hdr_i (tc, *b, tc->snd_una + offset, 0 /* push hdr flags */);

      if (PREDICT_FALSE (n_bufs))
	vlib_buffer_free (vm, wrk->tx_buffers, n_bufs);
    }

  ASSERT (n_bytes > 0);
  ASSERT (((*b)->current_data + (*b)->current_length) <= bytes_per_buffer);

  return n_bytes;
}

/**
 * Build a retransmit segment
 *
 * @return the number of bytes in the segment or 0 if there's nothing to
 *         retransmit
 */
static u32
tcp_prepare_retransmit_segment (tcp_worker_ctx_t * wrk,
				tcp_connection_t * tc, u32 offset,
				u32 max_deq_bytes, vlib_buffer_t ** b)
{
  u32 start, available_bytes;
  int n_bytes = 0;

  ASSERT (tc->state >= TCP_STATE_ESTABLISHED);
  ASSERT (max_deq_bytes != 0);

  /*
   * Make sure we can retransmit something
   */
  available_bytes = transport_max_tx_dequeue (&tc->connection);
  ASSERT (available_bytes >= offset);
  available_bytes -= offset;
  if (!available_bytes)
    return 0;

  max_deq_bytes = clib_min (tc->snd_mss, max_deq_bytes);
  max_deq_bytes = clib_min (available_bytes, max_deq_bytes);

  start = tc->snd_una + offset;
  ASSERT (seq_leq (start + max_deq_bytes, tc->snd_nxt));

  n_bytes = tcp_prepare_segment (wrk, tc, offset, max_deq_bytes, b);
  if (!n_bytes)
    return 0;

  tc->snd_rxt_bytes += n_bytes;
  tc->rxt_snd_nxt = tc->snd_nxt;
  tcp_track_rxt (tc, start, start + n_bytes);

  tc->bytes_retrans += n_bytes;
  tc->segs_retrans += 1;
  tcp_worker_stats_inc (wrk, rxt_segs, 1);
  TCP_EVT (TCP_EVT_CC_RTX, tc, offset, n_bytes);

  return n_bytes;
}

static void
tcp_check_syn_flood (tcp_connection_t *tc)
{
  tcp_main_t *tm = &tcp_main;
  auto_sdl_track_prefix_args_t args = {};

  if (tm->sdl_cb == 0)
    return;

  args.prefix.fp_addr = tc->c_rmt_ip;
  if (tc->c_is_ip4)
    {
      args.prefix.fp_proto = FIB_PROTOCOL_IP4;
      args.prefix.fp_len = 32;
    }
  else
    {
      args.prefix.fp_proto = FIB_PROTOCOL_IP6;
      args.prefix.fp_len = 128;
    }
  args.fib_index = tc->c_fib_index;
  args.action_index = SESSION_RULES_TABLE_ACTION_DROP;
  args.tag = 0;
  tm->sdl_cb (&args);
}

void
tcp_tlp_send_probe (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  tcp_rack_state_t *rack = tcp_rack_get_state (tc);
  u32 outstanding, max_deq, available, offset, n_bytes = 0;
  u32 interval = clib_max ((u32) tc->rto * TCP_TO_TIMER_TICK, 1);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b = 0;
  u8 is_retrans = 0;
  u32 bi;

  outstanding = tc->snd_nxt - tc->snd_una;
  max_deq = transport_max_tx_dequeue (&tc->connection);

  /* Prefer one unsent segment when the peer's receive window permits it.
   * A TLP may exceed cwnd by one segment (RFC 8985, section 7.3). */
  if (max_deq > outstanding && tc->snd_wnd > outstanding)
    {
      available = clib_min (max_deq - outstanding, tc->snd_wnd - outstanding);
      available = clib_min (available, (u32) tc->snd_mss);
      n_bytes = tcp_prepare_segment (wrk, tc, outstanding, available, &b);
    }

  if (n_bytes)
    {
      bi = vlib_get_buffer_index (vm, b);
      tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
      tcp_bt_track_tx (tc, n_bytes);
      tc->snd_nxt += n_bytes;
      tcp_validate_txf_size (tc, tc->snd_nxt - tc->snd_una);
      tcp_cc_check_limited (tc, max_deq);
      if (tc->rtt_ts == 0)
	{
	  tc->rtt_ts = tcp_time_now_us (tc->c_thread_index);
	  tc->rtt_seq = tc->snd_nxt;
	}
    }
  else if (outstanding)
    {
      u32 probe_len = clib_min ((u32) tc->snd_mss, outstanding);

      offset = outstanding - probe_len;
      n_bytes = tcp_prepare_retransmit_segment (wrk, tc, offset, probe_len, &b);
      if (n_bytes)
	{
	  tcp_tlp_retransmit_disarm_rtt (tc, tc->snd_una + offset, tc->snd_una + offset + n_bytes);
	  bi = vlib_get_buffer_index (vm, b);
	  tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
	  is_retrans = 1;
	}
    }

  if (n_bytes)
    {
      if (transport_connection_is_tx_paced (&tc->connection))
	transport_connection_tx_pacer_update_bytes (&tc->connection, n_bytes);
      rack->flags = (rack->flags & ~(TCP_RACK_F_TLP_RTT | TCP_RACK_F_TLP_IS_RXT)) |
		    (is_retrans ? TCP_RACK_F_TLP_IS_RXT : 0);
      tc->flags |= TCP_CONN_TLP_PENDING;
      rack->tlp_end_seq = tc->snd_nxt;
    }

  /* A PTO always gives way to a fresh RTO, whether or not probe allocation
   * or transmission succeeded. */
  tcp_retransmit_timer_reschedule (&wrk->timer_wheel, tc, interval);
}

void
tcp_timer_retransmit_handler (tcp_connection_t *tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b = 0;
  u32 bi, n_bytes;

  tcp_worker_stats_inc (wrk, tr_events, 1);

  /* Should be handled by a different handler */
  if (PREDICT_FALSE (tc->state == TCP_STATE_SYN_SENT))
    return;

  /* Wait-close and retransmit could pop at the same time */
  if (tc->state == TCP_STATE_CLOSED)
    return;

  if (tc->state >= TCP_STATE_ESTABLISHED)
    {
      if (PREDICT_FALSE (tcp_loss_retransmit_timer_expired (tc)))
	return;

      TCP_EVT (TCP_EVT_CC_EVT, tc, 2);

      /* Lost FIN, retransmit and return */
      if (tc->flags & TCP_CONN_FINSNT)
	{
	  tcp_send_fin (tc);
	  tc->rto_boff += 1;
	  tc->rto = clib_min (tc->rto << 1, TCP_RTO_MAX);
	  return;
	}

      /* Shouldn't be here */
      if (tc->snd_una == tc->snd_nxt)
	{
	  ASSERT (!tcp_in_recovery (tc));
	  tc->rto_boff = 0;
	  return;
	}

      /* We're not in recovery so make sure rto_boff is 0. Can be non 0 due
       * to persist timer timeout */
      if (!tcp_in_recovery (tc) && tc->rto_boff > 0)
	{
	  tc->rto_boff = 0;
	  tcp_update_rto (tc);
	}

      /* Peer is dead or network connectivity is lost. Close connection.
       * RFC 1122 section 4.2.3.5 recommends a value of at least 100s. For
       * a min rto of 0.2s we need to retry about 8 times. */
      if (tc->rto_boff >= tcp_cfg.max_rto_backoffs)
	{
	  tcp_send_reset (tc);
	  tcp_connection_set_state (tc, TCP_STATE_CLOSED);
	  session_transport_reset_notify (&tc->connection);
	  session_transport_closed_notify (&tc->connection);
	  tcp_connection_timers_reset (tc);
	  tcp_program_cleanup (wrk, tc);
	  tcp_worker_stats_inc (wrk, tr_abort, 1);
	  return;
	}

      n_bytes = tcp_loss_on_rto (tc);

      /* Send the first unacked segment, up to the first sacked byte. If we're
       * short on buffers, return as soon as possible */
      n_bytes = tcp_prepare_retransmit_segment (wrk, tc, 0, n_bytes, &b);
      if (!n_bytes)
	{
	  /* Allocation failed. Copies below high_rxt were retired, so rewind it */
	  tcp_loss_rto_retransmit_failed (tc);
	  tcp_retransmit_timer_reschedule (&wrk->timer_wheel, tc, tcp_cfg.alloc_err_timeout);
	  return;
	}

      bi = vlib_get_buffer_index (vm, b);
      tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);

      tc->rto = clib_min (tc->rto << 1, TCP_RTO_MAX);
      tcp_retransmit_timer_update (&wrk->timer_wheel, tc);
      tc->rto_boff += 1;

      if (tcp_opts_sack_permitted (&tc->rcv_opts))
	tcp_sack_init_rxt (tc, tc->snd_una + n_bytes);

      tcp_program_retransmit (tc);
    }
  /* Retransmit SYN-ACK */
  else if (tc->state == TCP_STATE_SYN_RCVD)
    {
      TCP_EVT (TCP_EVT_CC_EVT, tc, 2);

      tc->rtt_ts = 0;

      /* Passive open establish timeout */
      if (tc->rto > tcp_cfg.syn_rcvd_time >> 1)
	{
	  tcp_connection_set_state (tc, TCP_STATE_CLOSED);
	  tcp_connection_timers_reset (tc);
	  tcp_program_cleanup (wrk, tc);
	  tcp_worker_stats_inc (wrk, tr_abort, 1);

	  tcp_check_syn_flood (tc);
	  return;
	}

      if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
	{
	  tcp_retransmit_timer_reschedule (&wrk->timer_wheel, tc, tcp_cfg.alloc_err_timeout);
	  tcp_worker_stats_inc (wrk, no_buffer, 1);
	  return;
	}

      tc->rto_boff += 1;
      if (tc->rto_boff > TCP_RTO_SYN_RETRIES)
	tc->rto = clib_min (tc->rto << 1, TCP_RTO_MAX);

      ASSERT (tc->snd_una != tc->snd_nxt);
      tcp_retransmit_timer_update (&wrk->timer_wheel, tc);

      b = vlib_get_buffer (vm, bi);
      tcp_init_buffer (vm, b);
      tcp_make_synack (tc, b);
      TCP_EVT (TCP_EVT_SYN_RXT, tc, 1);

      /* Retransmit timer already updated, just enqueue to output */
      tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
    }
  else
    {
      ASSERT (tc->state == TCP_STATE_CLOSED);
      return;
    }
}

/**
 * Time since first syn. RTO doubles only after the first retries, so it's
 * (rto_boff + 1) * rto_init until then and 2 * (rto + rto_init) afterwards
 */
static u32
tcp_syn_sent_elapsed_time (tcp_connection_t *tc)
{
  if (tc->rto_boff < TCP_RTO_SYN_RETRIES)
    return (tc->rto_boff + 1) * TCP_RTO_INIT;
  return 2 * (tc->rto + TCP_RTO_INIT);
}

/**
 * SYN retransmit timer handler. Active open only.
 */
void
tcp_timer_retransmit_syn_handler (tcp_connection_t * tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b = 0;
  u32 bi;

  /* Note: the connection may have transitioned to ESTABLISHED... */
  if (PREDICT_FALSE (tc->state != TCP_STATE_SYN_SENT))
    return;

  /* Half-open connection actually moved to established but we were
   * waiting for syn retransmit to pop to call cleanup from the right
   * thread. */
  if (tc->flags & TCP_CONN_HALF_OPEN_DONE)
    {
      if (tcp_half_open_connection_cleanup (tc))
	TCP_DBG ("could not remove half-open connection");
      return;
    }

  TCP_EVT (TCP_EVT_CC_EVT, tc, 2);
  tc->rtt_ts = 0;

  tcp_worker_stats_inc (wrk, to_establish, 1);

  /* Active open establish timeout */
  if (tcp_syn_sent_elapsed_time (tc) >= tcp_cfg.syn_sent_time)
    {
      session_stream_connect_notify (&tc->connection, SESSION_E_TIMEDOUT);
      tcp_connection_cleanup (tc);
      return;
    }

  if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
    {
      tcp_timer_update (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT_SYN,
			tcp_cfg.alloc_err_timeout);
      tcp_worker_stats_inc (wrk, no_buffer, 1);
      return;
    }

  /* Try without increasing RTO a number of times. If this fails,
   * start growing RTO exponentially */
  tc->rto_boff += 1;
  if (tc->rto_boff > TCP_RTO_SYN_RETRIES)
    tc->rto = clib_min (tc->rto << 1, TCP_RTO_MAX);

  b = vlib_get_buffer (vm, bi);
  tcp_init_buffer (vm, b);
  tcp_make_syn (tc, b);

  TCP_EVT (TCP_EVT_SYN_RXT, tc, 0);

  tcp_enqueue_half_open (wrk, tc, b, bi);

  tcp_timer_update (&wrk->timer_wheel, tc, TCP_TIMER_RETRANSMIT_SYN,
		    (u32) tc->rto * TCP_TO_TIMER_TICK);
}

/**
 * Send what fits in a peer window too small to send into, see tcp_round_snd_space
 */
static u32
tcp_send_small_wnd_data (tcp_worker_ctx_t *wrk, tcp_connection_t *tc)
{
  u32 offset = tc->snd_nxt - tc->snd_una, n_bytes;
  vlib_buffer_t *b;

  n_bytes = transport_max_tx_dequeue (&tc->connection);
  if (n_bytes <= offset || tc->snd_wnd <= offset)
    return 0;

  n_bytes = tcp_prepare_segment (wrk, tc, offset, clib_min (n_bytes, tc->snd_wnd) - offset, &b);
  if (!n_bytes)
    return 0;

  if (tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER)
    tcp_bt_track_tx (tc, n_bytes);
  tc->snd_nxt += n_bytes;
  tcp_enqueue_to_output (wrk, b, vlib_get_buffer_index (wrk->vm, b), tc->c_is_ip4);
  tcp_new_data_sent (tc);

  /* The segment carries the ack, if one is programmed, but not postponed ones */
  if ((tc->flags & TCP_CONN_SNDACK) && !tc->pending_dupacks && !tc->n_postponed_acks)
    tc->flags &= ~TCP_CONN_SNDACK;

  return n_bytes;
}

/**
 * Got 0 snd_wnd from peer, or one too small to send into, try to do something about it.
 */
void
tcp_timer_persist_handler (tcp_connection_t * tc)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (tc->c_thread_index);
  u32 bi, available_bytes, offset;
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b;

  tcp_worker_stats_inc (wrk, to_persist, 1);

  if (tc->state == TCP_STATE_CLOSED)
    return;

  /* Problem already solved or worse */
  if (tc->snd_wnd || (tc->flags & TCP_CONN_FINSNT))
    {
      /* Window too small to send into, see tcp_round_snd_space */
      if (tc->snd_wnd && tc->snd_wnd < tc->snd_mss && tc->snd_una == tc->snd_nxt &&
	  !(tc->flags & TCP_CONN_FINSNT) && tcp_send_small_wnd_data (wrk, tc))
	return;
      goto update_scheduler;
    }

  available_bytes = transport_max_tx_dequeue (&tc->connection);
  offset = tc->snd_nxt - tc->snd_una;

  /* Reprogram persist if no new bytes available to send. We may have data
   * next time */
  if (!available_bytes)
    {
      tcp_persist_timer_set (&wrk->timer_wheel, tc);
      return;
    }

  if (available_bytes <= offset)
    goto update_scheduler;

  /* Increment RTO backoff */
  tc->rto_boff += 1;
  tc->rto = clib_min (tc->rto << 1, TCP_RTO_MAX);

  /*
   * Send a synthetic zero-length probe with an old sequence number.
   */
  if (PREDICT_FALSE (!vlib_buffer_alloc (vm, &bi, 1)))
    {
      tcp_persist_timer_set (&wrk->timer_wheel, tc);
      tcp_worker_stats_inc (wrk, no_buffer, 1);
      return;
    }

  b = vlib_get_buffer (vm, bi);
  tcp_init_buffer (vm, b);
  tcp_make_wnd_probe (tc, b);
  tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);

  tcp_persist_timer_set (&wrk->timer_wheel, tc);

  return;

update_scheduler:

  if (tcp_is_descheduled (tc))
    transport_connection_reschedule (&tc->connection);
}

/**
 * Retransmit first unacked segment
 */
int
tcp_retransmit_first_unacked (tcp_worker_ctx_t * wrk, tcp_connection_t * tc)
{
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b;
  u32 bi, n_bytes;

  TCP_EVT (TCP_EVT_CC_EVT, tc, 1);

  n_bytes = tcp_prepare_retransmit_segment (wrk, tc, 0, tc->snd_mss, &b);
  if (!n_bytes)
    return -1;

  bi = vlib_get_buffer_index (vm, b);
  tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);

  return 0;
}

/* Segments of up to one mss that send bytes within space: all the bytes, the
 * last segment possibly short, if they fit, else as many full segments as fit */
static inline u32
tcp_n_segs_fit (tcp_connection_t *tc, u32 bytes, u32 space)
{
  if (bytes <= space)
    return (bytes + tc->snd_mss - 1) / tc->snd_mss;
  return space / tc->snd_mss;
}

static int
tcp_transmit_unsent (tcp_worker_ctx_t *wrk, tcp_connection_t *tc, u32 burst_size,
		     u32 available_bytes)
{
  u32 offset, max_dequeue, n_segs = 0, n_written, bi, available_wnd, max_bytes;
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b = 0;

  offset = tc->snd_nxt - tc->snd_una;
  max_dequeue = offset + available_bytes;
  available_wnd = tc->snd_wnd > offset ? tc->snd_wnd - offset : 0;
  burst_size = clib_min (burst_size, tcp_n_segs_fit (tc, available_bytes, available_wnd));

  while (n_segs < burst_size && available_bytes)
    {
      /* The burst fits the data counted above. Data the app adds meanwhile
       * waits, else a short last segment could grow past the window */
      max_bytes = clib_min (tc->snd_mss, available_bytes);
      n_written = tcp_prepare_segment (wrk, tc, offset, max_bytes, &b);
      if (!n_written)
	goto done;

      bi = vlib_get_buffer_index (vm, b);
      tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
      offset += n_written;
      available_bytes -= n_written;
      n_segs += 1;

      if (tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER)
	tcp_bt_track_tx (tc, n_written);

      tc->snd_nxt += n_written;
    }

done:
  if (n_segs)
    tcp_cc_check_limited (tc, max_dequeue);
  return n_segs;
}

/**
 * Estimate send space using proportional rate reduction (RFC6937)
 *
 * As RFC 9937, size it when data is delivered and keep it as a cwnd, pipe plus space. Sends spend
 * it until more is delivered and losses marked meanwhile leave room for their retransmits.
 */
int
tcp_fastrecovery_prr_snd_space (tcp_connection_t * tc)
{
  u32 pipe, prr_out;
  int space;

  pipe = tcp_flight_size (tc);
  if (tc->prr_cwnd && tc->prr_delivered == tc->prev_prr_delivered)
    {
      /* As below, nothing in flight allows a segment, e.g., if rack's reorder timer marked the rest
       * lost between acks */
      space = (int) (tc->prr_cwnd - pipe);
      return pipe ? clib_max (space, 0) : clib_max (space, (int) tc->snd_mss);
    }

  prr_out = tc->snd_rxt_bytes + (tc->snd_nxt - tc->snd_congestion);

  if (pipe > tc->ssthresh)
    {
      /* The share of what was delivered, rounded up as RFC 9937. The cwnd before the reduction
       * approximates RecoverFS, which shifts the reduction within the round, not where it ends */
      u32 recover_fs = clib_max (tc->prev_cwnd, 1);
      u64 out = ((u64) tc->prr_delivered * tc->ssthresh + recover_fs - 1) / recover_fs;
      space = (i64) out - prr_out;
    }
  else
    {
      /* Conservation, plus a segment for each safe ack since the last sizing, the slow start
       * reduction bound, so the pipe re-inflates to ssthresh (RFC 9937) */
      int delivered_data = tc->prr_delivered - tc->prev_prr_delivered;
      int limit = clib_max ((int) (tc->prr_delivered - prr_out), delivered_data) +
		  tc->prr_safe_acks * tc->snd_mss;
      space = clib_min ((int) tc->ssthresh - pipe, limit);
    }
  /* Nothing sent yet, or nothing in flight to bring the next ack, e.g., after an unsafe ack that
   * delivered less than an mss and emptied the pipe. Allow a segment, else only the rto sends */
  if (!prr_out || !pipe)
    space = clib_max (space, (int) tc->snd_mss);
  /* Without sack, the head a partial ack showed lost goes out whatever the share (RFC 6582), as
   * nothing else may bring an ack. The share is charged for it */
  else if (tcp_fastrecovery_first (tc))
    space = clib_max (space, (int) clib_min (tc->snd_mss, tc->snd_congestion - tc->snd_una));
  /* A negative share is debt, which losses marked before the next delivery pay first, as RFC
   * 9937. At least 1, as 0 means unsized */
  tc->prr_cwnd = clib_max ((int) pipe + space, 1);
  tc->prev_prr_delivered = tc->prr_delivered;
  tc->prr_safe_acks = 0;
  return clib_max (space, 0);
}

#define scoreboard_rescue_rxt_valid(_sb, _tc)			\
    (seq_geq (_sb->rescue_rxt, _tc->snd_una) 			\
	&& seq_leq (_sb->rescue_rxt, _tc->snd_congestion))

typedef enum
{
  TCP_RXT_BACKEND_SCOREBOARD,
  TCP_RXT_BACKEND_BT,
  TCP_RXT_BACKEND_RACK,
} tcp_rxt_backend_t;

typedef struct
{
  sack_scoreboard_hole_t *hole;
  tcp_rxt_range_t bt_range;
} tcp_rxt_cursor_t;

static_always_inline tcp_rxt_range_t *
tcp_rxt_next_range (tcp_connection_t *tc, tcp_rxt_backend_t backend, tcp_rxt_cursor_t *cursor,
		    u8 have_unsent, u8 *can_rescue, u8 *snd_limited)
{
  if (backend == TCP_RXT_BACKEND_BT)
    {
      if (!tcp_bt_next_rxt_range (tc, have_unsent, can_rescue, snd_limited, &cursor->bt_range))
	return 0;
      return &cursor->bt_range;
    }
  if (backend == TCP_RXT_BACKEND_RACK)
    {
      if (!tcp_bt_next_rack_rxt_range (tc, &cursor->bt_range))
	return 0;
      return &cursor->bt_range;
    }

  cursor->hole =
    scoreboard_next_rxt_hole (&tc->sack_sb, cursor->hole, have_unsent, can_rescue, snd_limited);
  return cursor->hole ? &cursor->hole->range : 0;
}

static_always_inline tcp_rxt_range_t *
tcp_rxt_last_range (tcp_connection_t *tc, tcp_rxt_backend_t backend, tcp_rxt_cursor_t *cursor)
{
  if (backend == TCP_RXT_BACKEND_BT)
    {
      if (!tcp_bt_last_rxt_range (tc, &cursor->bt_range))
	return 0;
      return &cursor->bt_range;
    }

  cursor->hole = scoreboard_last_hole (&tc->sack_sb);
  return cursor->hole ? &cursor->hole->range : 0;
}

/**
 * Do retransmit with SACKs
 */
static_always_inline int
tcp_retransmit_sack_inline (tcp_worker_ctx_t *wrk, tcp_connection_t *tc, u32 burst_size,
			    tcp_rxt_backend_t backend)
{
  u32 n_written = 0, offset, max_bytes, n_segs = 0;
  u8 snd_limited = 0, can_rescue = 0, cc_limited = 0, have_unsent, short_room;
  u32 bi, max_deq, burst_bytes, sent_bytes = 0, av_wnd, outstanding;
  tcp_rxt_cursor_t cursor = {};
  tcp_rxt_range_t *range = 0;
  vlib_main_t *vm = wrk->vm;
  vlib_buffer_t *b = 0;
  sack_scoreboard_t *sb = &tc->sack_sb;
  u32 snd_space;

  ASSERT (tcp_in_cong_recovery (tc));

  if (transport_connection_is_tx_paced (&tc->connection))
    burst_bytes = transport_connection_tx_pacer_burst (&tc->connection);
  else
    burst_bytes = burst_size * tc->snd_mss;
  burst_size = clib_min (burst_size, burst_bytes / tc->snd_mss);
  if (!burst_size)
    {
      tcp_program_retransmit (tc);
      return 0;
    }

  snd_space = tcp_cc_recovery_snd_space (tc);
  cc_limited = snd_space < burst_bytes;

  /* Less than an mss of room sends only a segment that fits whole */
  if (!snd_space)
    goto done;
  short_room = snd_space < tc->snd_mss;

  TCP_EVT (TCP_EVT_CC_EVT, tc, 0);
  if (backend == TCP_RXT_BACKEND_SCOREBOARD)
    cursor.hole = scoreboard_get_hole (sb, sb->cur_rxt_hole);

  outstanding = tc->snd_nxt - tc->snd_una;
  max_deq = transport_max_tx_dequeue (&tc->connection);
  /* A sent fin counts in snd_nxt but not in the fifo */
  max_deq = max_deq > outstanding ? max_deq - outstanding : 0;

  /* NextSeg Rule (2) sends new data only if the peer's window allows its
   * next segment, of up to one mss (RFC 6675) */
  av_wnd = tc->snd_wnd > outstanding ? tc->snd_wnd - outstanding : 0;
  have_unsent = tcp_n_segs_fit (tc, max_deq, av_wnd) != 0;

  while (snd_space > 0 && n_segs < burst_size)
    {
      range = tcp_rxt_next_range (tc, backend, &cursor, have_unsent, &can_rescue, &snd_limited);
      if (!range)
	{
	  /* We are out of lost holes to retransmit so send some new data. */
	  if (have_unsent)
	    {
	      u32 n_segs_new, n_bytes_new, n_segs_fit;

	      /* tcp_transmit_unsent also keeps the burst within the window. If nothing fits the
	       * room, wait for an ack */
	      n_segs_fit = tcp_n_segs_fit (tc, max_deq, snd_space);
	      burst_size = clib_min (burst_size - n_segs, n_segs_fit);
	      if (!burst_size)
		goto done;
	      /* A model-owned recovery allowance is already bounded by the pacer. */
	      if (!tc->cc_algo->get_recovery_snd_space)
		burst_size = clib_min (burst_size, TCP_RXT_MAX_BURST);
	      n_segs_new = tcp_transmit_unsent (wrk, tc, burst_size, max_deq);
	      n_bytes_new = n_segs_new * tc->snd_mss;
	      sent_bytes += clib_min (max_deq, n_bytes_new);
	      /* Rerun if data left fits the room. Else wait for an ack, which brings room */
	      if (max_deq > n_bytes_new && n_segs_new < n_segs_fit)
		tcp_program_retransmit (tc);

	      n_segs += n_segs_new;
	      goto done;
	    }

	  if (!can_rescue || scoreboard_rescue_rxt_valid (sb, tc))
	    break;

	  /* Once an ack passed RescueRxt, one segment of up to SMSS octets
	   * that MUST include the highest outstanding unSACKed sequence number
	   * SHOULD be returned, and RescueRxt set to RecoveryPoint. HighRxt
	   * MUST NOT be updated.
	   */
	  range = tcp_rxt_last_range (tc, backend, &cursor);
	  if (!range)
	    break;
	  max_bytes = clib_min (tc->snd_mss, range->end - range->start);
	  /* With less than an mss of room at the start, send the rescue only whole */
	  if (max_bytes > snd_space)
	    {
	      if (short_room)
		goto done;
	      max_bytes = snd_space;
	    }
	  offset = range->end - tc->snd_una - max_bytes;
	  n_written = tcp_prepare_retransmit_segment (wrk, tc, offset, max_bytes, &b);
	  if (!n_written)
	    goto done;

	  sb->rescue_rxt = tc->snd_congestion;
	  bi = vlib_get_buffer_index (vm, b);
	  tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
	  n_segs += 1;
	  sent_bytes += n_written;
	  goto done;
	}

      max_bytes = range->end - sb->high_rxt;
      /* Avoid retransmitting less than an mss if possible. Wait for an ack, which brings room */
      if (snd_space < tc->snd_mss && max_bytes > snd_space)
	{
	  range = 0;
	  break;
	}
      max_bytes = clib_min (max_bytes, snd_space);
      max_bytes = snd_limited ? clib_min (max_bytes, tc->snd_mss) : max_bytes;
      if (max_bytes == 0)
	break;

      offset = sb->high_rxt - tc->snd_una;
      n_written = tcp_prepare_retransmit_segment (wrk, tc, offset, max_bytes,
						  &b);
      ASSERT (n_written <= snd_space);

      /* Nothing left to retransmit */
      if (n_written == 0)
	break;

      bi = vlib_get_buffer_index (vm, b);
      tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
      sent_bytes += n_written;

      sb->high_rxt += n_written;
      ASSERT (seq_leq (sb->high_rxt, tc->snd_nxt));

      /* The recovery's first retransmit holds off the rescue until an ack
       * passes its end (RFC 6675, 4.3) */
      if (tc->snd_rxt_bytes == n_written)
	sb->rescue_rxt = sb->high_rxt;

      snd_space -= n_written;
      n_segs += 1;
    }

  /* Ranges and room left, so the burst ran out. Else an ack brings room */
  if (range && snd_space)
    tcp_program_retransmit (tc);

done:

  sent_bytes = clib_min (sent_bytes, burst_bytes);
  sent_bytes = cc_limited ? burst_bytes : sent_bytes;
  if (transport_connection_is_tx_paced (&tc->connection))
    transport_connection_tx_pacer_update_bytes (&tc->connection, sent_bytes);
  return n_segs;
}

static int
tcp_retransmit_sack (tcp_worker_ctx_t *wrk, tcp_connection_t *tc, u32 burst_size)
{
  return tcp_retransmit_sack_inline (wrk, tc, burst_size, TCP_RXT_BACKEND_SCOREBOARD);
}

/**
 * Do SACK retransmits using byte-tracker ranges
 */
static int
tcp_retransmit_bt (tcp_worker_ctx_t *wrk, tcp_connection_t *tc, u32 burst_size)
{
  return tcp_retransmit_sack_inline (wrk, tc, burst_size, TCP_RXT_BACKEND_BT);
}

static int
tcp_retransmit_rack (tcp_worker_ctx_t *wrk, tcp_connection_t *tc, u32 burst_size)
{
  return tcp_retransmit_sack_inline (wrk, tc, burst_size, TCP_RXT_BACKEND_RACK);
}

/**
 * Fast retransmit without SACK info
 */
static int
tcp_retransmit_no_sack (tcp_worker_ctx_t * wrk, tcp_connection_t * tc,
			u32 burst_size)
{
  u32 n_written = 0, offset = 0, bi, max_deq, n_segs_now, max_bytes, max_rxt_segs;
  u32 burst_bytes, sent_bytes = 0;
  vlib_main_t *vm = wrk->vm;
  u32 snd_space;
  int n_segs = 0;
  u8 cc_limited = 0, rxt_waits = 0;
  vlib_buffer_t *b;

  ASSERT (tcp_in_cong_recovery (tc));
  TCP_EVT (TCP_EVT_CC_EVT, tc, 0);

  if (transport_connection_is_tx_paced (&tc->connection))
    burst_bytes = transport_connection_tx_pacer_burst (&tc->connection);
  else
    burst_bytes = burst_size * tc->snd_mss;
  burst_size = clib_min (burst_size, burst_bytes / tc->snd_mss);
  if (!burst_size)
    {
      tcp_program_retransmit (tc);
      return 0;
    }

  snd_space = tcp_cc_recovery_snd_space (tc);
  cc_limited = snd_space < burst_bytes;

  if (!tcp_fastrecovery_first (tc))
    goto send_unsent;

  /* RFC 6582: [If a partial ack], retransmit the first unacknowledged segment. Fast recovery
   * resends only that one, as acks can't tell whether the data after it arrived, and spends the
   * rest of the space on new data. After an rto all of it is presumed lost, so resend as much
   * as the space allows */
  max_rxt_segs = tcp_in_recovery (tc) ? burst_size : 1;
  while (snd_space > 0 && n_segs < max_rxt_segs)
    {
      max_bytes = clib_min (tc->snd_mss,
			    tc->snd_congestion - tc->snd_una - offset);
      if (!max_bytes)
	break;
      /* As with sacks, stay within the space, which is unsigned, and avoid retransmitting less
       * than an mss if possible. If the first segment waits, new data waits too */
      if (snd_space < tc->snd_mss && max_bytes > snd_space)
	{
	  rxt_waits = !n_segs;
	  break;
	}
      max_bytes = clib_min (max_bytes, snd_space);
      n_written = tcp_prepare_retransmit_segment (wrk, tc, offset, max_bytes,
						  &b);

      /* Nothing left to retransmit, or, if data was left, out of buffers. Retry the first segment
       * then, with the room kept for it, not spent on new data */
      if (n_written == 0)
	{
	  if (!n_segs && transport_max_tx_dequeue (&tc->connection) > offset)
	    {
	      tcp_program_retransmit (tc);
	      rxt_waits = 1;
	    }
	  break;
	}

      bi = vlib_get_buffer_index (vm, b);
      tcp_enqueue_to_output (wrk, b, bi, tc->c_is_ip4);
      snd_space -= n_written;
      offset += n_written;
      sent_bytes += n_written;
      n_segs += 1;
    }

  if (n_segs)
    tcp_fastrecovery_first_off (tc);

  if (n_segs == burst_size || rxt_waits)
    goto done;

send_unsent:

  /* RFC 6582: Send a new segment if permitted by the new value of cwnd. Less than an mss of room
   * sends a short one, if it fits, see tcp_n_segs_fit */
  if (!snd_space || tc->snd_mss == 0)
    goto done;

  /* A sent fin counts in snd_nxt but not in the fifo */
  max_deq = transport_max_tx_dequeue (&tc->connection);
  max_deq = max_deq > tc->snd_nxt - tc->snd_una ? max_deq - (tc->snd_nxt - tc->snd_una) : 0;
  if (max_deq)
    {
      u32 outstanding = tc->snd_nxt - tc->snd_una;
      u32 av_wnd = tc->snd_wnd > outstanding ? tc->snd_wnd - outstanding : 0;

      /* Fewer segments than fit the room and window means no buffers. Retry, as with data left */
      burst_size = clib_min (burst_size - n_segs, tcp_n_segs_fit (tc, max_deq, snd_space));
      burst_size = clib_min (burst_size, tcp_n_segs_fit (tc, max_deq, av_wnd));
      if (!burst_size)
	goto done;
      n_segs_now = tcp_transmit_unsent (wrk, tc, burst_size, max_deq);
      if (n_segs_now < burst_size || (n_segs_now && max_deq > n_segs_now * tc->snd_mss))
	tcp_program_retransmit (tc);
      sent_bytes += clib_min (max_deq, n_segs_now * tc->snd_mss);
      n_segs += n_segs_now;
    }

done:
  sent_bytes = clib_min (sent_bytes, burst_bytes);
  sent_bytes = cc_limited ? burst_bytes : sent_bytes;
  if (transport_connection_is_tx_paced (&tc->connection))
    transport_connection_tx_pacer_update_bytes (&tc->connection, sent_bytes);

  return n_segs;
}

/**
 * Send the programmed acks: the postponed ones first, oldest first, each with its stored blocks,
 * then the pending dupack, with the kept blocks as they are now, or a plain ack
 */
static int
tcp_send_acks (tcp_connection_t * tc, u32 max_burst_size)
{
  int n_acks, n_post = 0;

  /* Postponed acks are the oldest, so they go first */
  if (PREDICT_FALSE (tc->n_postponed_acks))
    {
      n_post = tcp_send_postponed_acks (tc, max_burst_size);
      tc->dupacks_out += n_post;

      /* Constrained by burst size, send the rest, and the pending dupack, later */
      if (tc->n_postponed_acks || (n_post == max_burst_size && tc->pending_dupacks))
	{
	  tcp_program_ack (tc);
	  return n_post;
	}

      max_burst_size -= n_post;
    }

  if (!tc->pending_dupacks)
    {
      /* The postponed acks acked all data */
      if (n_post)
	return n_post;

      /* Data, if any, carries the ack, unless it cannot be sent now */
      if (tcp_in_cong_recovery (tc) || !tcp_unsent_bytes (tc) ||
	  tc->state != TCP_STATE_ESTABLISHED || !tcp_snd_space (tc))
	{
	  tcp_send_ack (tc);
	  return 1;
	}
      return 0;
    }

  /* The pending dupack reports the kept blocks, and the pending dsack, as they are now, see
   * tcp_program_sack_ack. Without either, the postponed acks, if any, acked all data */
  n_acks = !n_post || tcp_sack_has_blocks (tc) || tcp_dsack_is_pending (tc);
  if (n_acks)
    tcp_send_ack (tc);
  tc->pending_dupacks = 0;

  /* An ack with a dsack holds two other blocks. Once it is out, report the changed blocks it
   * left out, now or once scheduled again */
  if (tc->snd_sack_changes && !tcp_dsack_is_pending (tc))
    {
      if (n_acks < max_burst_size)
	{
	  tcp_send_ack (tc);
	  n_acks += 1;
	}
      else
	{
	  tc->pending_dupacks = 1;
	  tcp_program_ack (tc);
	}
    }
  tc->dupacks_out += n_acks;

  /* A dsack whose ack found no buffer */
  if (tcp_dsack_is_pending (tc))
    tcp_program_dupack (tc);

  return n_acks + n_post;
}

static int
tcp_do_retransmit (tcp_connection_t * tc, u32 max_burst_size)
{
  tcp_worker_ctx_t *wrk;
  u32 n_segs;

  if (PREDICT_FALSE (tc->state == TCP_STATE_CLOSED))
    return 0;

  wrk = tcp_get_worker (tc->c_thread_index);

  if (tcp_opts_sack_permitted (&tc->rcv_opts))
    {
      if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_BYTE_TRACKER))
	{
	  if (PREDICT_FALSE (tc->cfg_flags & TCP_CFG_F_RACK))
	    n_segs = tcp_retransmit_rack (wrk, tc, max_burst_size);
	  else
	    n_segs = tcp_retransmit_bt (wrk, tc, max_burst_size);
	}
      else
	n_segs = tcp_retransmit_sack (wrk, tc, max_burst_size);
    }
  else
    n_segs = tcp_retransmit_no_sack (wrk, tc, max_burst_size);

  return n_segs;
}

static void
tcp_session_flush_data (tcp_connection_t *tc)
{
  if (tc->flags & TCP_CONN_PSH_PENDING)
    return;
  tc->flags |= TCP_CONN_PSH_PENDING;
  tc->psh_seq = tc->snd_una + transport_max_tx_dequeue (&tc->connection) - 1;
}

/* Retransmits or acks programmed since the last custom tx */
static_always_inline u8
tcp_has_programmed (tcp_connection_t *tc)
{
  return ((tc->flags & TCP_CONN_SNDACK) ||
	  (tcp_in_cong_recovery (tc) && (tc->flags & TCP_CONN_RXT_PENDING)));
}

/* Retransmit and send acks programmed since the last custom tx */
static u32
tcp_send_programmed (tcp_connection_t *tc, u32 max_burst_size)
{
  u32 n_segs = 0;

  if (tcp_in_cong_recovery (tc) && (tc->flags & TCP_CONN_RXT_PENDING))
    {
      tc->flags &= ~TCP_CONN_RXT_PENDING;
      n_segs = tcp_do_retransmit (tc, max_burst_size);
    }

  if (!(tc->flags & TCP_CONN_SNDACK))
    return n_segs;

  tc->flags &= ~TCP_CONN_SNDACK;

  /* We have retransmitted packets and no dupack */
  if (n_segs && !tc->pending_dupacks && !tc->n_postponed_acks)
    return n_segs;

  if (max_burst_size <= n_segs)
    {
      tcp_program_ack (tc);
      return n_segs;
    }

  n_segs += tcp_send_acks (tc, max_burst_size - n_segs);

  return n_segs;
}

int
tcp_session_custom_tx (void *conn, transport_send_params_t *sp)
{
  tcp_connection_t *tc = (tcp_connection_t *) conn;
  u32 n_segs = 0, queued = 0;

  if (PREDICT_FALSE (sp->flags & TRANSPORT_SND_F_FLUSH))
    tcp_session_flush_data (tc);

  if (PREDICT_FALSE (tc->flags & (TCP_CONN_RXT_PENDING | TCP_CONN_SNDACK | TCP_CONN_FAST_RECOVERY |
				  TCP_CONN_RECOVERY)))
    {
      /* In recovery the retransmit path sends new data. Program it if recovery can send the
       * unsent data, and note the fifo length for tcp_session_send_data */
      if (tcp_in_cong_recovery (tc) && !(sp->flags & TRANSPORT_SND_F_CTRL_ONLY))
	{
	  u32 flight = tc->snd_nxt - tc->snd_una, unsent;

	  queued = transport_max_tx_dequeue (&tc->connection);
	  unsent = queued > flight ? queued - flight : 0;
	  if (!(tc->flags & TCP_CONN_RXT_PENDING) && unsent &&
	      tcp_recovery_can_send_app_data (tc, unsent))
	    tc->flags |= TCP_CONN_RXT_PENDING;
	}

      n_segs = tcp_send_programmed (tc, sp->max_burst_size);

      if (PREDICT_FALSE (sp->flags & TRANSPORT_SND_F_CTRL_ONLY))
	return n_segs;

      /* Out of burst or more programmed, send new data later */
      if (n_segs >= sp->max_burst_size || tcp_has_programmed (tc))
	{
	  sp->flags |= TRANSPORT_SND_F_POSTPONE;
	  return n_segs;
	}
    }
  else if (PREDICT_FALSE (sp->flags & TRANSPORT_SND_F_CTRL_ONLY))
    return 0;

  return n_segs + tcp_session_send_data (tc, sp->max_burst_size - n_segs, sp, queued);
}
#endif /* CLIB_MARCH_VARIANT */

static void
tcp_output_handle_link_local (tcp_connection_t * tc0, vlib_buffer_t * b0,
			      u16 * next0, u32 * error0)
{
  ip_adjacency_t *adj;
  adj_index_t ai;

  /* Not thread safe but as long as the connection exists the adj should
   * not be removed */
  ai = adj_nbr_find (FIB_PROTOCOL_IP6, VNET_LINK_IP6, &tc0->c_rmt_ip,
		     tc0->sw_if_index);
  if (ai == ADJ_INDEX_INVALID)
    {
      vnet_buffer (b0)->sw_if_index[VLIB_TX] = ~0;
      *next0 = TCP_OUTPUT_NEXT_DROP;
      *error0 = TCP_ERROR_LINK_LOCAL_RW;
      return;
    }

  adj = adj_get (ai);
  if (PREDICT_TRUE (adj->lookup_next_index == IP_LOOKUP_NEXT_REWRITE))
    *next0 = TCP_OUTPUT_NEXT_IP_REWRITE;
  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_ARP)
    *next0 = TCP_OUTPUT_NEXT_IP_ARP;
  else
    {
      *next0 = TCP_OUTPUT_NEXT_DROP;
      *error0 = TCP_ERROR_LINK_LOCAL_RW;
    }
  vnet_buffer (b0)->ip.adj_index[VLIB_TX] = ai;
}

static void
tcp46_output_trace_frame (vlib_main_t * vm, vlib_node_runtime_t * node,
			  u32 * to_next, u32 n_bufs)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (vm->thread_index);
  tcp_connection_t *tc;
  tcp_tx_trace_t *t;
  vlib_buffer_t *b;
  tcp_header_t *th;
  int i;

  for (i = 0; i < n_bufs; i++)
    {
      b = vlib_get_buffer (vm, to_next[i]);
      if (!(b->flags & VLIB_BUFFER_IS_TRACED))
	continue;
      th = vlib_buffer_get_current (b);
      tc = tcp_worker_connection_get (wrk, vnet_buffer (b)->tcp.connection_index);
      t = vlib_add_trace (vm, node, b, sizeof (*t));
      clib_memcpy_fast (&t->tcp_header, th, sizeof (t->tcp_header));
      clib_memcpy_fast (&t->tcp_connection, tc, sizeof (t->tcp_connection));
    }
}

always_inline void
tcp_output_push_ip (vlib_main_t * vm, vlib_buffer_t * b0,
		    tcp_connection_t * tc0, u8 is_ip4)
{
  TCP_EVT (TCP_EVT_OUTPUT, tc0,
	   ((tcp_header_t *) vlib_buffer_get_current (b0))->flags,
	   b0->current_length);

  if (is_ip4)
    vlib_buffer_push_ip4_custom (vm, b0, &tc0->c_lcl_ip4, &tc0->c_rmt_ip4, IP_PROTOCOL_TCP,
				 tcp_csum_offload (tc0), 1 /* is_df */, 0 /* id */, tc0->c_dscp);
  else
    vlib_buffer_push_ip6_custom (vm, b0, &tc0->c_lcl_ip6, &tc0->c_rmt_ip6, IP_PROTOCOL_TCP,
				 tc0->c_flow_label, tc0->c_dscp);
}

always_inline void
tcp_output_handle_packet (tcp_connection_t * tc0, vlib_buffer_t * b0,
			  vlib_node_runtime_t * error_node, u16 * next0,
			  u8 is_ip4)
{
  /* If next_index is not drop use it */
  if (tc0->next_node_index)
    {
      *next0 = tc0->next_node_index;
      vnet_buffer (b0)->tcp.next_node_opaque = tc0->next_node_opaque;
    }
  else
    {
      *next0 = TCP_OUTPUT_NEXT_IP_LOOKUP;
    }

  vnet_buffer (b0)->sw_if_index[VLIB_TX] = tc0->c_fib_index;
  vnet_buffer (b0)->sw_if_index[VLIB_RX] = tc0->sw_if_index;

  if (!is_ip4)
    {
      u32 error0 = 0;

      if (PREDICT_FALSE (ip6_address_is_link_local_unicast (&tc0->c_rmt_ip6)))
	tcp_output_handle_link_local (tc0, b0, next0, &error0);

      if (PREDICT_FALSE (error0))
	{
	  b0->error = error_node->errors[error0];
	  return;
	}
    }

  tc0->segs_out += 1;
}

always_inline uword
tcp46_output_inline (vlib_main_t * vm, vlib_node_runtime_t * node,
		     vlib_frame_t * frame, int is_ip4)
{
  tcp_worker_ctx_t *wrk = tcp_get_worker (vm->thread_index);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b;
  u16 nexts[VLIB_FRAME_SIZE], *next;
  tcp_error_counters_t err_counters = { 0 };
  u32 n_left_from, *from;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  tcp_update_time_now (wrk);

  if (PREDICT_FALSE (node->flags & VLIB_NODE_FLAG_TRACE))
    tcp46_output_trace_frame (vm, node, from, n_left_from);

  vlib_get_buffers (vm, from, bufs, n_left_from);
  b = bufs;
  next = nexts;

  while (n_left_from >= 4)
    {
      tcp_connection_t *tc0, *tc1;

      {
	vlib_prefetch_buffer_header (b[2], STORE);
	CLIB_PREFETCH (b[2]->data, 2 * CLIB_CACHE_LINE_BYTES, STORE);

	vlib_prefetch_buffer_header (b[3], STORE);
	CLIB_PREFETCH (b[3]->data, 2 * CLIB_CACHE_LINE_BYTES, STORE);
      }

      tc0 = tcp_worker_connection_get_if_valid (wrk, vnet_buffer (b[0])->tcp.connection_index);
      tc1 = tcp_worker_connection_get_if_valid (wrk, vnet_buffer (b[1])->tcp.connection_index);

      if (PREDICT_TRUE (!tc0 + !tc1 == 0))
	{
	  tcp_output_push_ip (vm, b[0], tc0, is_ip4);
	  tcp_output_push_ip (vm, b[1], tc1, is_ip4);

	  tcp_output_handle_packet (tc0, b[0], node, &next[0], is_ip4);
	  tcp_output_handle_packet (tc1, b[1], node, &next[1], is_ip4);
	}
      else
	{
	  if (tc0 != 0)
	    {
	      tcp_output_push_ip (vm, b[0], tc0, is_ip4);
	      tcp_output_handle_packet (tc0, b[0], node, &next[0], is_ip4);
	    }
	  else
	    {
	      tcp_inc_err_counter (&err_counters, TCP_ERROR_INVALID_CONNECTION, 1);
	      next[0] = TCP_OUTPUT_NEXT_DROP;
	    }
	  if (tc1 != 0)
	    {
	      tcp_output_push_ip (vm, b[1], tc1, is_ip4);
	      tcp_output_handle_packet (tc1, b[1], node, &next[1], is_ip4);
	    }
	  else
	    {
	      tcp_inc_err_counter (&err_counters, TCP_ERROR_INVALID_CONNECTION, 1);
	      next[1] = TCP_OUTPUT_NEXT_DROP;
	    }
	}

      b += 2;
      next += 2;
      n_left_from -= 2;
    }
  while (n_left_from > 0)
    {
      tcp_connection_t *tc0;

      if (n_left_from > 1)
	{
	  vlib_prefetch_buffer_header (b[1], STORE);
	  CLIB_PREFETCH (b[1]->data, 2 * CLIB_CACHE_LINE_BYTES, STORE);
	}

      tc0 = tcp_worker_connection_get_if_valid (wrk, vnet_buffer (b[0])->tcp.connection_index);

      if (PREDICT_TRUE (tc0 != 0))
	{
	  tcp_output_push_ip (vm, b[0], tc0, is_ip4);
	  tcp_output_handle_packet (tc0, b[0], node, &next[0], is_ip4);
	}
      else
	{
	  tcp_inc_err_counter (&err_counters, TCP_ERROR_INVALID_CONNECTION, 1);
	  next[0] = TCP_OUTPUT_NEXT_DROP;
	}

      b += 1;
      next += 1;
      n_left_from -= 1;
    }

  tcp_store_err_counters (vm, &err_counters, node->node_index);
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  vlib_node_increment_counter (vm, tcp_node_index (output, is_ip4),
			       TCP_ERROR_PKTS_SENT, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (tcp4_output_node) (vlib_main_t * vm, vlib_node_runtime_t * node,
				 vlib_frame_t * from_frame)
{
  return tcp46_output_inline (vm, node, from_frame, 1 /* is_ip4 */ );
}

VLIB_NODE_FN (tcp6_output_node) (vlib_main_t * vm, vlib_node_runtime_t * node,
				 vlib_frame_t * from_frame)
{
  return tcp46_output_inline (vm, node, from_frame, 0 /* is_ip4 */ );
}

VLIB_REGISTER_NODE (tcp4_output_node) =
{
  .name = "tcp4-output",
  /* Takes a vector of packets. */
  .vector_size = sizeof (u32),
  .n_errors = TCP_N_ERROR,
  .protocol_hint = VLIB_NODE_PROTO_HINT_TCP,
  .error_counters = tcp_output_error_counters,
  .n_next_nodes = TCP_OUTPUT_N_NEXT,
  .next_nodes = {
#define _(s,n) [TCP_OUTPUT_NEXT_##s] = n,
    foreach_tcp4_output_next
#undef _
  },
  .format_buffer = format_tcp_header,
  .format_trace = format_tcp_tx_trace,
};

VLIB_REGISTER_NODE (tcp6_output_node) =
{
  .name = "tcp6-output",
    /* Takes a vector of packets. */
  .vector_size = sizeof (u32),
  .n_errors = TCP_N_ERROR,
  .protocol_hint = VLIB_NODE_PROTO_HINT_TCP,
  .error_counters = tcp_output_error_counters,
  .n_next_nodes = TCP_OUTPUT_N_NEXT,
  .next_nodes = {
#define _(s,n) [TCP_OUTPUT_NEXT_##s] = n,
    foreach_tcp6_output_next
#undef _
  },
  .format_buffer = format_tcp_header,
  .format_trace = format_tcp_tx_trace,
};

typedef enum _tcp_reset_next
{
  TCP_RESET_NEXT_DROP,
  TCP_RESET_NEXT_IP_LOOKUP,
  TCP_RESET_N_NEXT
} tcp_reset_next_t;

#define foreach_tcp4_reset_next        	\
  _(DROP, "error-drop")                 \
  _(IP_LOOKUP, "ip4-lookup")

#define foreach_tcp6_reset_next        	\
  _(DROP, "error-drop")                 \
  _(IP_LOOKUP, "ip6-lookup")

static void
tcp_reset_trace_frame (vlib_main_t *vm, vlib_node_runtime_t *node,
		       vlib_buffer_t **bs, u32 n_bufs, u8 is_ip4)
{
  tcp_header_t *tcp;
  tcp_tx_trace_t *t;
  int i;

  for (i = 0; i < n_bufs; i++)
    {
      if (bs[i]->flags & VLIB_BUFFER_IS_TRACED)
	{
	  tcp = vlib_buffer_get_current (bs[i]);
	  t = vlib_add_trace (vm, node, bs[i], sizeof (*t));

	  if (is_ip4)
	    {
	      ip4_header_t *ih4 = vlib_buffer_get_current (bs[i]);
	      tcp = ip4_next_header (ih4);
	      t->tcp_connection.c_lcl_ip.ip4 = ih4->dst_address;
	      t->tcp_connection.c_rmt_ip.ip4 = ih4->src_address;
	      t->tcp_connection.c_is_ip4 = 1;
	    }
	  else
	    {
	      ip6_header_t *ih6 = vlib_buffer_get_current (bs[i]);
	      tcp = ip6_next_header (ih6);
	      t->tcp_connection.c_lcl_ip.ip6 = ih6->dst_address;
	      t->tcp_connection.c_rmt_ip.ip6 = ih6->src_address;
	    }
	  t->tcp_connection.c_lcl_port = tcp->dst_port;
	  t->tcp_connection.c_rmt_port = tcp->src_port;
	  t->tcp_connection.c_proto = TRANSPORT_PROTO_TCP;
	  clib_memcpy_fast (&t->tcp_header, tcp, sizeof (t->tcp_header));
	}
    }
}

static uword
tcp46_reset_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
		    vlib_frame_t *frame, u8 is_ip4)
{
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b;
  u16 nexts[VLIB_FRAME_SIZE], *next;
  u32 n_left_from, *from, n_ao_rst = 0;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left_from);

  b = bufs;
  next = nexts;

  while (n_left_from > 0)
    {
      /* the sender of a segment with TCP-AO drops a reset without it, RFC
	 5925 section 7.7, and one with MD5 does the same, RFC 2385 */
      if (PREDICT_FALSE (tcp_ao_is_enabled ()) && tcp_ao_option (tcp_buffer_hdr (b[0])))
	{
	  next[0] = TCP_RESET_NEXT_DROP;
	  b[0]->error = node->errors[TCP_ERROR_AO_RST];
	  n_ao_rst++;
	  goto next;
	}

      tcp_buffer_make_reset (vm, b[0], is_ip4);

      /* IP lookup in fib where it was received. Previous value
       * was overwritten by tcp-input */
      if (is_ip4)
	vnet_buffer (b[0])->sw_if_index[VLIB_TX] =
	  vec_elt (ip4_main.fib_index_by_sw_if_index,
		   vnet_buffer (b[0])->sw_if_index[VLIB_RX]);
      else
	vnet_buffer (b[0])->sw_if_index[VLIB_TX] =
	  vec_elt (ip6_main.fib_index_by_sw_if_index,
		   vnet_buffer (b[0])->sw_if_index[VLIB_RX]);

      b[0]->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
      next[0] = TCP_RESET_NEXT_IP_LOOKUP;

    next:
      b += 1;
      next += 1;
      n_left_from -= 1;
    }

  if (PREDICT_FALSE (node->flags & VLIB_NODE_FLAG_TRACE))
    tcp_reset_trace_frame (vm, node, bufs, frame->n_vectors, is_ip4);

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);

  vlib_node_increment_counter (vm, node->node_index, TCP_ERROR_RST_SENT,
			       frame->n_vectors - n_ao_rst);

  return frame->n_vectors;
}

VLIB_NODE_FN (tcp4_reset_node) (vlib_main_t * vm, vlib_node_runtime_t * node,
				vlib_frame_t * from_frame)
{
  return tcp46_reset_inline (vm, node, from_frame, 1);
}

VLIB_NODE_FN (tcp6_reset_node) (vlib_main_t * vm, vlib_node_runtime_t * node,
				vlib_frame_t * from_frame)
{
  return tcp46_reset_inline (vm, node, from_frame, 0);
}

VLIB_REGISTER_NODE (tcp4_reset_node) = {
  .name = "tcp4-reset",
  .vector_size = sizeof (u32),
  .n_errors = TCP_N_ERROR,
  .error_counters = tcp_output_error_counters,
  .n_next_nodes = TCP_RESET_N_NEXT,
  .next_nodes = {
#define _(s,n) [TCP_RESET_NEXT_##s] = n,
    foreach_tcp4_reset_next
#undef _
  },
  .format_trace = format_tcp_tx_trace,
};

VLIB_REGISTER_NODE (tcp6_reset_node) = {
  .name = "tcp6-reset",
  .vector_size = sizeof (u32),
  .n_errors = TCP_N_ERROR,
  .error_counters = tcp_output_error_counters,
  .n_next_nodes = TCP_RESET_N_NEXT,
  .next_nodes = {
#define _(s,n) [TCP_RESET_NEXT_##s] = n,
    foreach_tcp6_reset_next
#undef _
  },
  .format_trace = format_tcp_tx_trace,
};
