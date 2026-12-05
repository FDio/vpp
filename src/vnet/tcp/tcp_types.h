/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Cisco and/or its affiliates.
 */

#ifndef SRC_VNET_TCP_TCP_TYPES_H_
#define SRC_VNET_TCP_TCP_TYPES_H_

#include <vppinfra/clib.h>
#include <vppinfra/rbtree.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/session/transport.h>

#define TCP_TICK 0.000001			/**< TCP tick period (s) */
#define THZ (u32) (1/TCP_TICK)			/**< TCP tick frequency */

#define TCP_TSTP_TICK 0.001			/**< Timestamp tick (s) */
#define TCP_TSTP_HZ (u32) (1/TCP_TSTP_TICK)	/**< Timestamp freq */
#define TCP_PAWS_IDLE (24 * 86400 * TCP_TSTP_HZ)/**< 24 days */
#define TCP_TSTP_TO_HZ (u32) (TCP_TSTP_TICK * THZ)

#define TCP_FIB_RECHECK_PERIOD	1 * THZ	/**< Recheck every 1s */
#define TCP_MAX_OPTION_SPACE 40
#define TCP_CC_DATA_SZ 24
#define TCP_RXT_MAX_BURST 10

#define TCP_DUPACK_THRESHOLD 	3
#define TCP_IW_N_SEGMENTS 	10
#define TCP_ALWAYS_ACK		1	/**< On/off delayed acks */
#define TCP_USE_SACKS		1	/**< Disable only for testing */

/** TCP FSM state definitions as per RFC793. */
#define foreach_tcp_fsm_state   \
  _(CLOSED, "CLOSED")           \
  _(LISTEN, "LISTEN")           \
  _(SYN_SENT, "SYN_SENT")       \
  _(SYN_RCVD, "SYN_RCVD")       \
  _(ESTABLISHED, "ESTABLISHED") \
  _(CLOSE_WAIT, "CLOSE_WAIT")   \
  _(FIN_WAIT_1, "FIN_WAIT_1")   \
  _(LAST_ACK, "LAST_ACK")       \
  _(CLOSING, "CLOSING")         \
  _(FIN_WAIT_2, "FIN_WAIT_2")   \
  _(TIME_WAIT, "TIME_WAIT")

typedef enum _tcp_state
{
#define _(sym, str) TCP_STATE_##sym,
  foreach_tcp_fsm_state
#undef _
  TCP_N_STATES
} tcp_state_t;

/** TCP timers */
#define foreach_tcp_timer               \
  _(RETRANSMIT, "RETRANSMIT")           \
  _(PERSIST, "PERSIST")                 \
  _(WAITCLOSE, "WAIT CLOSE")            \
  _(RETRANSMIT_SYN, "RETRANSMIT SYN")   \

typedef enum _tcp_timers
{
#define _(sym, str) TCP_TIMER_##sym,
  foreach_tcp_timer
#undef _
  TCP_N_TIMERS
} __clib_packed tcp_timers_e;

#define TCP_TIMER_HANDLE_INVALID ((u32) ~0)

#define TCP_TIMER_TICK		0.0001		/**< Timer tick in seconds */
#define TCP_TO_TIMER_TICK       TCP_TICK*10000	/**< Factor for converting
						     ticks to timer ticks */

#define TCP_RTO_MAX 60 * THZ	/* Min max RTO (60s) as per RFC6298 */
#define TCP_RTO_MIN 0.2 * THZ	/* Min RTO (200ms) - lower than standard */
#define TCP_RTT_MAX 30 * THZ	/* 30s (probably too much) */
#define TCP_RTO_SYN_RETRIES 3	/* SYN retries without doubling RTO */
#define TCP_RTO_INIT 1 * THZ	/* Initial retransmit timer */
#define TCP_RTO_BOFF_MAX 8	/* Max number of retries before reset */
#define TCP_ESTABLISH_TIME (60 * THZ)	/* Connection establish timeout */

/** Pacing rate over cwnd / rtt, past early slow start */
#define TCP_PACING_GAIN 1.1

/** Connection configuration flags */
#define foreach_tcp_cfg_flag                                                                       \
  _ (BYTE_TRACKER, "Byte tracker")                                                                 \
  _ (NO_CSUM_OFFLOAD, "No csum offload")                                                           \
  _ (NO_TSO, "TSO off")                                                                            \
  _ (TSO, "TSO")                                                                                   \
  _ (NO_ENDPOINT, "No endpoint")                                                                   \
  _ (TRACKED, "Tracked connection")                                                                \
  _ (RACK, "RACK")                                                                                 \
  _ (PROTECTED, "Protected")

typedef enum tcp_cfg_flag_bits_
{
#define _(sym, str) TCP_CFG_F_##sym##_BIT,
  foreach_tcp_cfg_flag
#undef _
  TCP_CFG_N_FLAG_BITS
} tcp_cfg_flag_bits_e;

typedef enum tcp_cfg_flag_
{
#define _(sym, str) TCP_CFG_F_##sym = 1 << TCP_CFG_F_##sym##_BIT,
  foreach_tcp_cfg_flag
#undef _
  TCP_CFG_N_FLAGS
} tcp_cfg_flags_e;

/** TCP connection flags */
#define foreach_tcp_connection_flag                                                                \
  _ (SNDACK, "Send ACK")                                                                           \
  _ (FINSNT, "FIN sent")                                                                           \
  _ (RECOVERY, "Recovery")                                                                         \
  _ (FAST_RECOVERY, "Fast Recovery")                                                               \
  _ (DCNT_PENDING, "Disconnect pending")                                                           \
  _ (HALF_OPEN_DONE, "Half-open completed")                                                        \
  _ (FINPNDG, "FIN pending")                                                                       \
  _ (RXT_PENDING, "Retransmit pending")                                                            \
  _ (FRXT_FIRST, "Retransmit first")                                                               \
  _ (DEQ_PENDING, "Dequeue pending ")                                                              \
  _ (PSH_PENDING, "PSH pending")                                                                   \
  _ (FINRCVD, "FIN received")                                                                      \
  _ (SMALL_RWND_SENT, "Small RWND sent")                                                           \
  _ (TLP_PENDING, "TLP outcome pending")                                                           \
  _ (HALF_CLOSED, "App half-closed")

typedef enum tcp_connection_flag_bits_
{
#define _(sym, str) TCP_CONN_##sym##_BIT,
  foreach_tcp_connection_flag
#undef _
  TCP_CONN_N_FLAG_BITS
} tcp_connection_flag_bits_e;

typedef enum tcp_connection_flag_
{
#define _(sym, str) TCP_CONN_##sym = 1 << TCP_CONN_##sym##_BIT,
  foreach_tcp_connection_flag
#undef _
  TCP_CONN_N_FLAGS
} tcp_connection_flags_e;

#define TCP_SCOREBOARD_TRACE	    (0)
/* snd_sacks layout: the pending dsack, the kept blocks newest first and the block that held the
 * dsack. Use tcp_snd_dsack, tcp_snd_kept_sacks and tcp_snd_dsack_blk */
#define TCP_SND_SACKS_DSACK	    0
#define TCP_SND_SACKS_KEPT	    1
#define TCP_SND_SACKS_DSACK_BLK	    (TCP_SND_SACKS_KEPT + TCP_OPTS_MAX_SACK_BLOCKS)
#define TCP_SND_SACKS_LEN	    (TCP_SND_SACKS_DSACK_BLK + 1)
#define TCP_MAX_POSTPONED_ACKS	    16	 /**< Default max postponed acks per connection */
#define TCP_POSTPONED_ACKS_PER_WRK  2048 /**< Default postponed acks per worker */
#define TCP_INVALID_POSTPONED_ACK   ((u16) ~0)
#define TCP_INVALID_SACK_HOLE_INDEX ((u32)~0)
#define TCP_MAX_SACK_REORDER 300
STATIC_ASSERT (TCP_MAX_SACK_REORDER <= CLIB_U16_MAX, "reorder estimate must fit its u16");
#define TCP_SEQ_HALF_SPACE	    (1ULL << 31) /**< Half the 32-bit TCP sequence space */

typedef struct _scoreboard_trace_elt
{
  u32 start;
  u32 end;
  u32 ack;
  u32 snd_nxt;
  u32 group;
} scoreboard_trace_elt_t;

typedef struct tcp_rxt_range_
{
  u32 start;  /**< Start sequence number */
  u32 end;    /**< End sequence number */
  u8 is_lost; /**< Range is considered lost */
} tcp_rxt_range_t;

/** The sack blocks of an ack postponed until the session layer schedules the connection. If
 * is_dsack, the first is a dsack. Each is in a connection's circular list or the worker's free
 * list */
typedef struct
{
  sack_block_t blks[TCP_OPTS_MAX_SACK_BLOCKS];
  u16 next;
  u8 n_blks;
  u8 is_dsack;
} tcp_postponed_ack_t;

typedef struct _sack_scoreboard_hole
{
  union
  {
    tcp_rxt_range_t range; /**< Retransmission range */
    struct
    {
      u32 start;
      u32 end;
      u8 is_lost;
    };
  };
  u32 next;		/**< Index for next entry in linked list */
  u32 prev;		/**< Index for previous entry in linked list */
} sack_scoreboard_hole_t;

STATIC_ASSERT (STRUCT_OFFSET_OF (sack_scoreboard_hole_t, range.start) ==
		 STRUCT_OFFSET_OF (sack_scoreboard_hole_t, start),
	       "scoreboard range and start offsets must match");
STATIC_ASSERT (STRUCT_OFFSET_OF (sack_scoreboard_hole_t, range.end) ==
		 STRUCT_OFFSET_OF (sack_scoreboard_hole_t, end),
	       "scoreboard range and end offsets must match");
STATIC_ASSERT (STRUCT_OFFSET_OF (sack_scoreboard_hole_t, range.is_lost) ==
		 STRUCT_OFFSET_OF (sack_scoreboard_hole_t, is_lost),
	       "scoreboard range and is_lost offsets must match");

typedef enum tcp_scoreboard_flag_
{
  TCP_DSACK_INELIGIBLE = 1,
  TCP_DSACK_UNDO_DISABLED = 1 << 1, /**< Disabled by configuration, not incoming reports */
  TCP_DSACK_UNDO_ACTIVE = 1 << 2,
  TCP_DSACK_RXT_SEEN = 1 << 3,
  TCP_DSACK_RXT_UNCHARGED = 1 << 4, /**< Copy sent outside recovery */
  TCP_SCOREBOARD_F_RENEGING = 1 << 5,
} __clib_packed tcp_scoreboard_flag_t;

STATIC_ASSERT_SIZEOF (tcp_scoreboard_flag_t, 1);

typedef struct _sack_scoreboard
{
  sack_scoreboard_hole_t *holes;	/**< Pool of holes */
  u32 head;				/**< Index of first entry */
  u32 tail;				/**< Index of last entry */
  u32 sacked_bytes;			/**< Number of bytes sacked in sb */
  u32 high_sacked;			/**< Highest byte sacked (fack) */
  u32 high_rxt;				/**< Highest retransmitted sequence */
  u32 rescue_rxt;			/**< Rescue sequence number */
  u32 lost_bytes;			/**< Bytes lost as per RFC6675 */
  u32 cur_rxt_hole;			/**< Retransmitting from this hole */
  u16 reorder;				/**< Estimate of segment reordering */
  tcp_scoreboard_flag_t flags;		/**< Scoreboard and D-SACK state */
  u32 rxt_frontier;			/**< Highest sequence retransmitted in this recovery */

#if TCP_SCOREBOARD_TRACE
  scoreboard_trace_elt_t *trace;
#endif

} sack_scoreboard_t;

static_always_inline u8
tcp_scoreboard_is_reneging (const sack_scoreboard_t *sb)
{
  return (sb->flags & TCP_SCOREBOARD_F_RENEGING) != 0;
}

/** D-SACK report budget and saved congestion undo state. */
typedef struct tcp_dsack_undo_
{
  u64 snapshot_bytes_out;  /**< bytes_out minus snapshot flight, baseline for expiring bounds */
  u32 lifetime_unreported; /**< Connection-wide report budget, in bytes */
  u32 pending_bytes;	   /**< Episode copy bytes awaiting duplicate proof */
  u32 start;		   /**< snd_una at the snapshot */
  u32 end;		   /**< End of the highest copy it covers */
} tcp_dsack_undo_t;

typedef enum tcp_ack_flag_
{
  TCP_ACK_F_DUPACK = 1,
  TCP_ACK_F_DSACK = 1 << 1,
  TCP_ACK_F_DSACK_SPURIOUS = 1 << 2,
  TCP_ACK_F_EIFEL_SPURIOUS = 1 << 3,
  TCP_ACK_F_SACK = 1 << 4,
  TCP_ACK_F_DETECT_LOSS = 1 << 5,
  TCP_ACK_F_REO_WND_UPDATED = 1 << 7,
  TCP_ACK_F_TLP_RECOVERY = 1 << 8,
  TCP_ACK_F_REPEATED = 1 << 9,
  TCP_ACK_F_TLP_DSACK = 1 << 10,
  TCP_ACK_F_DSACK_VALID = 1 << 11, /**< Plausible feedback for RACK, independent of undo */
  TCP_ACK_F_SPURIOUS = TCP_ACK_F_DSACK_SPURIOUS | TCP_ACK_F_EIFEL_SPURIOUS,
} __clib_packed tcp_ack_flag_t;

#define TCP_BTS_INVALID_INDEX	((u32)~0)

typedef struct
{
  u32 next;
  u32 prev;
} tcp_bt_tx_link_t;

/** Optional index of byte-tracker samples ordered by transmission time.
 *
 * For a connection that requires transmit ordering from initialization, a
 * null links vector means no retransmission has required building the
 * index and the byte tracker's sequence list is also in transmission order.
 * Once built, the index tracks non-SACKed samples unless a consumer
 * explicitly removes them, and its storage remains allocated until byte
 * tracker cleanup.
 */
typedef struct
{
  tcp_bt_tx_link_t *links;
  u32 head;
  u32 tail;
} tcp_bt_tx_order_t;

typedef enum tcp_bts_flags_
{
  TCP_BTS_IS_RXT = 1,
  TCP_BTS_IS_APP_LIMITED = 1 << 1,
  TCP_BTS_IS_SACKED = 1 << 2,
  TCP_BTS_IS_RXT_LOST = 1 << 3,
  TCP_BTS_IS_DELIVERED = 1 << 4,
  TCP_BTS_IS_LOST = 1 << 5,
  TCP_BTS_TX_LOST = 1 << 6,
} __clib_packed tcp_bts_flags_t;

typedef struct tcp_bt_sample_
{
  u32 next;			/**< Next sample index in list */
  u32 prev;			/**< Previous sample index in list */
  u32 min_seq;			/**< Min seq number in sample */
  u32 max_seq;			/**< Max seq number. Set for rxt samples */
  u64 delivered;		/**< Total delivered bytes for sample */
  f64 delivered_time;		/**< Delivered time when sample taken */
  f64 tx_time;			/**< Transmit time for the burst */
  f64 first_tx_time;		/**< Connection first tx time at tx */
  u64 tx_in_flight;		/**< In flight immediately after tx */
  u64 tx_lost;			/**< Lost at tx time */
  tcp_bts_flags_t flags;	/**< Sample flag */
} tcp_bt_sample_t;

typedef struct
{
  u64 tx_in_flight;	 /**< In flight immediately after transmit */
  u64 tx_lost;		 /**< Lifetime loss at transmit */
  u32 bytes;		 /**< Bytes newly marked lost */
  tcp_bts_flags_t flags; /**< Transmit sample flags */
} tcp_cc_loss_sample_t;

typedef struct tcp_ack_ctx_
{
  /* Feedback updated while processing every ACK */
  u32 bytes_acked;	    /**< Bytes cumulatively acknowledged now */
  u32 acked_and_sacked;	    /**< Bytes acked + sacked now */
  u32 last_sacked_bytes;    /**< Number of bytes newly sacked */
  u32 last_bytes_delivered; /**< Previously delivered bytes acked/sacked now */
  u32 rxt_sacked;	    /**< Retransmitted bytes newly delivered */
  u32 last_lost;	    /**< Bytes lost now */
  tcp_ack_flag_t ack_flags; /**< Flags describing the current ACK */
  tcp_bts_flags_t flags;    /**< Rate sample flags from bt sample */

  /* RTT and delivery-rate sample (rate fields require byte tracking) */
  u64 prior_delivered;		/**< Delivered of sample used for rate, i.e.,
				     total bytes delivered at prior_time */
  f64 prior_time;		/**< Delivered time of sample used for rate */
  f64 interval_time;		/**< Time to ack the bytes delivered */
  f64 rtt_time;			/**< Per-ack RTT sample (s), 0 if none. Byte tracker: latest sent,
				     non-retransmitted segment. Else: tcp_update_rtt's sample */
  u64 tx_in_flight;		/**< In flight immediately after (re)transmit */
  u64 tx_lost;			/**< Lost over interval */
  u32 delivered;		/**< Bytes delivered in interval_time */
  u32 lost;			/**< Number of bytes lost over interval */
} tcp_ack_ctx_t;

static_always_inline void
tcp_scoreboard_set_reneging (sack_scoreboard_t *sb, u8 is_reneging, tcp_ack_ctx_t *ac)
{
  is_reneging = is_reneging != 0;
  sb->flags = (sb->flags & ~TCP_SCOREBOARD_F_RENEGING) | (is_reneging * TCP_SCOREBOARD_F_RENEGING);
  if (is_reneging)
    {
      /* Retracted SACK evidence makes D-SACK undo ambiguous. */
      sb->flags |= TCP_DSACK_INELIGIBLE;
      if (ac)
	ac->ack_flags &= ~TCP_ACK_F_DSACK_SPURIOUS;
    }
}

typedef struct tcp_byte_tracker_
{
  tcp_bt_sample_t *samples;	/**< Pool of samples */
  rb_tree_t sample_lookup;	/**< Rbtree for sample lookup by min_seq */
  u32 head;			/**< Head of samples linked list */
  u32 tail;			/**< Tail of samples linked list */
  u32 last_ooo;			/**< Cached last ooo sample */
  u32 cur_rxt;			/**< Current retransmission sample */
  u32 cur_rxt_end;		/**< Cached range end; mutations reset to high_rxt */
  u32 sack_loss_high;		/**< Upper edge of SACK-derived lost prefix */
  f64 min_rtt;			/**< Minimum RTT observed by rate sampling */
  tcp_bt_tx_order_t tx_order;	/**< Optional transmission-order index */
} tcp_byte_tracker_t;

typedef enum _tcp_cc_algorithm_type
{
  TCP_CC_NEWRENO,
  TCP_CC_CUBIC,
  TCP_CC_BBR,
  TCP_CC_LAST = TCP_CC_BBR
} tcp_cc_algorithm_type_e;

typedef struct _tcp_cc_algorithm tcp_cc_algorithm_t;

typedef enum _tcp_cc_ack_t
{
  TCP_CC_ACK,
  TCP_CC_DUPACK,
  TCP_CC_PARTIALACK,
  TCP_CC_TLP_RECOVERY,
} tcp_cc_ack_t;

typedef enum tcp_cc_event_
{
  TCP_CC_EVT_START_TX,
} tcp_cc_event_t;

/*
 * As per RFC4898 tcpEStatsStackSoftErrors
 */
typedef struct tcp_errors_
{
  u32 below_data_wnd;	/**< All data in seg is below snd_una */
  u32 above_data_wnd;	/**< Some data in segment is above snd_wnd */
  u32 below_ack_wnd;	/**< Acks for data below snd_una */
  u32 above_ack_wnd;	/**< Acks for data not sent */
} tcp_errors_t;

typedef struct _tcp_connection
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  transport_connection_t connection;  /**< Common transport data. First! */

  u8 state;			/**< TCP state as per tcp_state_t */
  u8 cfg_flags;			/**< Connection configuration flags */
  u16 flags;			/**< Connection flags (see tcp_conn_flags_e) */
  u32 timers[TCP_N_TIMERS];	/**< Timer handles into timer wheel */
  u32 pending_timers;		/**< Expired timers not yet handled */

  u64 segs_in;		/** RFC4022/4898 tcpHCInSegs/tcpEStatsPerfSegsIn */
  u64 bytes_in;		/** RFC4898 tcpEStatsPerfHCDataOctetsIn */
  u64 segs_out;		/** RFC4898 tcpEStatsPerfSegsOut */
  u64 bytes_out;	/** RFC4898 tcpEStatsPerfHCDataOctetsOut */

  /** Send sequence variables RFC793 */
  u32 snd_una;		/**< oldest unacknowledged sequence number */
  u32 snd_wnd;		/**< send window */
  u32 snd_wl1;		/**< seq number used for last snd.wnd update */
  u32 snd_wl2;		/**< ack number used for last snd.wnd update */
  u32 snd_nxt;		/**< next seq number to be sent */
  u16 snd_mss;		/**< Effective send max seg (data) size */

  u64 data_segs_in;	/** RFC4898 tcpEStatsPerfDataSegsIn */
  u64 data_segs_out;	/** RFC4898 tcpEStatsPerfDataSegsOut */

  /** Receive sequence variables RFC793 */
  u32 rcv_nxt;		/**< next sequence number expected */
  u32 rcv_wnd;		/**< receive window advertised, not rounded to scale */

  u32 rcv_las;		/**< rcv_nxt at last ack sent/rcv_wnd update */

  /* Options */
  u8 snd_opts_len;		/**< Tx options len */
  u8 snd_sack_changes;		/**< Changed blocks, those with arrivals since an ack last reported
				  them, are all among this many newest kept ones. 0 once reported */
  u8 rcv_wscale;		/**< Window scale to advertise to peer */
  u8 snd_wscale;		/**< Window scale to use when sending */
  u32 tsval_recent;		/**< Last timestamp received */
  u32 tsval_recent_age;		/**< When last updated tstamp_recent*/
  u32 timestamp_delta;		/**< Offset for timestamp */
  u32 snd_wnd_max;		/**< RFC 5961 MAX.SND.WND */
  tcp_options_t snd_opts;	/**< Tx options for connection */
  tcp_options_t rcv_opts;	/**< Rx options for connection */

  sack_block_t *snd_sacks;	/**< Pending dsack and kept sack blocks, see TCP_SND_SACKS_LEN */
  u8 n_snd_sacks;		/**< Kept sack blocks, see tcp_snd_kept_sacks */
  u8 n_postponed_acks;		/**< Postponed acks, see tcp_postpone_ack */
  u16 postponed_acks_tail;	/**< Last postponed ack, it links to the first */
  sack_scoreboard_t sack_sb;	/**< SACK "scoreboard" that tracks holes */

  u16 rcv_dupacks;	/**< Number of recent DUPACKs received */
  u16 prr_safe_acks;	/**< Safe acks since prr_cwnd was last set, see RFC 9937 */
  u32 dupacks_in;	/**< RFC4898 tcpEStatsStackDupAcksIn*/
  u8 pending_dupacks;	/**< A dupack is owed, it reports the kept blocks once scheduled */
  u8 rcv_nxt_dupacks;	/**< Acks that signaled the hole at rcv_nxt, see tcp_program_sack_ack */
  u32 dupacks_out;	/**< RFC4898 tcpEStatsPathDupAcksOut */

  /* Congestion control */
  u32 cwnd;		/**< Congestion window */
  u32 cwnd_limited_seq; /**< End of last flight eligible for cwnd growth */
  u32 cwnd_acc_bytes;	/**< Bytes accumulated for cwnd increment */
  u32 ssthresh;		/**< Slow-start threshold */
  u32 prev_ssthresh;	/**< ssthresh before congestion */
  u32 prev_cwnd;	/**< ssthresh before congestion */
  u32 burst_acked;	/**< Bytes acknowledged in current burst */
  u32 snd_rxt_bytes;	/**< Retransmitted bytes during current cc event */
  u32 snd_rxt_ts;	/**< Timestamp when first packet is retransmitted */
  u32 prr_delivered;	/**< RFC6937 bytes delivered during current event */
  u32 prr_cwnd;		/**< Pipe prr allows until more is delivered, 0 until set */
  u32 rxt_delivered;	/**< Rxt bytes delivered during current cc event */
  u32 prev_prr_delivered; /**< prr_delivered when prr_cwnd was last set */
  u32 tsecr_last_ack;	/**< Timestamp echoed to us in last healthy ACK */
  u32 snd_congestion;	/**< snd_nxt when congestion is detected */
  u32 tx_fifo_size;	/**< Tx fifo size. Used to constrain cwnd */
  tcp_cc_algorithm_t *cc_algo;	/**< Congestion control algorithm */
  u8 cc_data[TCP_CC_DATA_SZ];	/**< Congestion control algo private data */

  u32 fr_occurences;	/**< fast-retransmit occurrences RFC4898
			     tcpEStatsStackFastRetran */
  u32 tr_occurences;	/**< timer-retransmit occurrences */
  u64 bytes_retrans;	/**< RFC4898 tcpEStatsPerfOctetsRetrans */
  u64 segs_retrans;	/**< RFC4898 tcpEStatsPerfSegsRetrans*/

  /* RTT and RTO */
  u32 rto;		/**< Retransmission timeout */
  u32 rto_boff;		/**< Index for RTO backoff */
  u32 srtt;		/**< Smoothed RTT measured in @ref TCP_TICK */
  u32 rttvar;		/**< Smoothed mean RTT difference. Approximates variance */
  u32 rtt_seq;		/**< Sequence number for tracked ACK */
  f64 rtt_ts;		/**< Timestamp for tracked ACK */
  f64 mrtt_us;		/**< High precision mrtt from tracked acks */

  u32 psh_seq;		/**< Add psh header for seg that includes this */
  u32 next_node_index;	/**< Can be used to control next node in output */
  u32 next_node_opaque;	/**< Opaque to pass to next node */
  u32 rxt_snd_nxt;	/**< snd_nxt when the last retransmit was sent */
  u32 sw_if_index;	/**< Interface for the connection */

  /* Delivery rate estimation */
  u64 delivered;		/**< Total bytes delivered to peer */
  u64 app_limited;		/**< Delivered when app-limited detected */
  f64 delivered_time;		/**< Time last bytes were acked */
  f64 first_tx_time;		/**< Send time for recently delivered/sent */
  u64 lost;			/**< Total bytes lost */
  tcp_byte_tracker_t *bt;	/**< Tx byte tracker */

  tcp_errors_t errors;	/**< Soft connection errors */

  tcp_dsack_undo_t dsack_undo; /**< Retransmit budget for D-SACK undo */
  u32 protect_index;	       /**< in the protect pool of the thread, if PROTECTED */
  u32 unused2;		       /**< Unused, keeps the layout */

  u32 iss;		/**< initial sent sequence */
  u32 irs;		/**< initial remote sequence */
  f64 start_ts;		/**< Timestamp when connection initialized */
  u32 last_fib_check;	/**< Last time we checked fib route for peer */
  u16 mss;		/**< Our max seg size that includes options */
  u32 ipv6_flow_label;	/**< flow label for ipv6 header */

#define rst_state snd_wl1
/* Send window is no longer updated once our FIN is acked */
#define finwait2_rcv_nxt snd_wl1
/* Initial remote sequence is only displayed once established, and nothing is received after the
 * peer's FIN */
#define closewait_snd_una irs
} tcp_connection_t;

struct _tcp_cc_algorithm
{
  const char *name;
  format_function_t *format;
  uword (*unformat_cfg) (unformat_input_t *input);
  int (*init) (tcp_connection_t *tc);
  void (*cleanup) (tcp_connection_t * tc);
  void (*rcv_ack) (tcp_connection_t *tc, tcp_ack_ctx_t *ac);
  void (*rcv_cong_ack) (tcp_connection_t *tc, tcp_cc_ack_t ack, tcp_ack_ctx_t *ac);
  void (*congestion) (tcp_connection_t * tc);
  void (*loss) (tcp_connection_t * tc);
  void (*recovered) (tcp_connection_t * tc);
  void (*undo_recovery) (tcp_connection_t * tc);
  void (*event) (tcp_connection_t *tc, tcp_cc_event_t evt);
  void (*lost_sample) (tcp_connection_t *tc, const tcp_cc_loss_sample_t *sample);
  u64 (*get_pacing_rate) (tcp_connection_t *tc);
  /* Optional paced fast-recovery send-space override. */
  u32 (*get_recovery_snd_space) (tcp_connection_t *tc);
};

#define tcp_fastrecovery_on(tc) (tc)->flags |= TCP_CONN_FAST_RECOVERY
#define tcp_fastrecovery_off(tc) (tc)->flags &= ~TCP_CONN_FAST_RECOVERY
#define tcp_recovery_on(tc) (tc)->flags |= TCP_CONN_RECOVERY
#define tcp_recovery_off(tc) (tc)->flags &= ~TCP_CONN_RECOVERY
#define tcp_in_fastrecovery(tc) ((tc)->flags & TCP_CONN_FAST_RECOVERY)
#define tcp_in_recovery(tc) ((tc)->flags & (TCP_CONN_RECOVERY))
#define tcp_in_slowstart(tc) (tc->cwnd < tc->ssthresh)
#define tcp_disconnect_pending(tc) ((tc)->flags & TCP_CONN_DCNT_PENDING)
#define tcp_disconnect_pending_on(tc) ((tc)->flags |= TCP_CONN_DCNT_PENDING)
#define tcp_disconnect_pending_off(tc) ((tc)->flags &= ~TCP_CONN_DCNT_PENDING)
#define tcp_fastrecovery_first(tc) ((tc)->flags & TCP_CONN_FRXT_FIRST)
#define tcp_fastrecovery_first_on(tc) ((tc)->flags |= TCP_CONN_FRXT_FIRST)
#define tcp_fastrecovery_first_off(tc) ((tc)->flags &= ~TCP_CONN_FRXT_FIRST)

#define tcp_in_cong_recovery(tc) ((tc)->flags & 		\
	  (TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY))

always_inline void
tcp_cong_recovery_off (tcp_connection_t * tc)
{
  tc->flags &= ~(TCP_CONN_FAST_RECOVERY | TCP_CONN_RECOVERY);
  tc->prr_safe_acks = 0;
  tcp_fastrecovery_first_off (tc);
}

#define tcp_csum_offload(tc) (!((tc)->cfg_flags & TCP_CFG_F_NO_CSUM_OFFLOAD))

#define tcp_small_rwnd_sent(tc)	    ((tc)->flags & TCP_CONN_SMALL_RWND_SENT)
#define tcp_small_rwnd_sent_on(tc)  (tc)->flags |= TCP_CONN_SMALL_RWND_SENT
#define tcp_small_rwnd_sent_off(tc) (tc)->flags &= ~TCP_CONN_SMALL_RWND_SENT

#define tcp_dsack_has_undo(tc) (((tc)->sack_sb.flags & TCP_DSACK_RXT_SEEN) != 0)

static_always_inline u32
tcp_dsack_pending_bytes (const tcp_connection_t *tc)
{
  return tc->dsack_undo.pending_bytes;
}

/** Check if earlier D-SACKs discharged the undo budget */
static_always_inline u8
tcp_dsack_undo_discharged (const tcp_connection_t *tc)
{
  return (tc->sack_sb.flags & (TCP_DSACK_RXT_SEEN | TCP_DSACK_INELIGIBLE |
			       TCP_DSACK_UNDO_DISABLED)) == TCP_DSACK_RXT_SEEN &&
	 !tcp_dsack_pending_bytes (tc);
}

always_inline tcp_connection_t *
tcp_get_connection_from_transport (transport_connection_t * tconn)
{
  return (tcp_connection_t *) tconn;
}

/*
 * Define custom timer wheel geometry
 */

#undef TW_TIMER_WHEELS
#undef TW_SLOTS_PER_RING
#undef TW_RING_SHIFT
#undef TW_RING_MASK
#undef TW_TIMERS_PER_OBJECT
#undef LOG2_TW_TIMERS_PER_OBJECT
#undef TW_SUFFIX
#undef TW_OVERFLOW_VECTOR
#undef TW_FAST_WHEEL_BITMAP
#undef TW_TIMER_ALLOW_DUPLICATE_STOP
#undef TW_START_STOP_TRACE_SIZE

#define TW_TIMER_WHEELS 2
#define TW_SLOTS_PER_RING 1024
#define TW_RING_SHIFT 10
#define TW_RING_MASK (TW_SLOTS_PER_RING -1)
#define TW_TIMERS_PER_OBJECT 16
#define LOG2_TW_TIMERS_PER_OBJECT 4
#define TW_SUFFIX _tcp_twsl
#define TW_FAST_WHEEL_BITMAP 0
#define TW_TIMER_ALLOW_DUPLICATE_STOP 1

#include <vppinfra/tw_timer_template.h>

typedef tw_timer_wheel_tcp_twsl_t tcp_timer_wheel_t;

#endif /* SRC_VNET_TCP_TCP_TYPES_H_ */
