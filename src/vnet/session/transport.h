/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017-2019 Cisco and/or its affiliates.
 */

#ifndef SRC_VNET_SESSION_TRANSPORT_H_
#define SRC_VNET_SESSION_TRANSPORT_H_

#include <vnet/vnet.h>
#include <vnet/session/session_types.h>
#include <vnet/session/transport_types.h>

#define TRANSPORT_PACER_MIN_MSS 	1460
#define TRANSPORT_PACER_MIN_BURST 	TRANSPORT_PACER_MIN_MSS
#define TRANSPORT_PACER_MAX_BURST	(43 * TRANSPORT_PACER_MIN_MSS)
#define TRANSPORT_PACER_MAX_BURST_PKTS	43
#define TRANSPORT_PACER_BURSTS_PER_RTT	20
#define TRANSPORT_PACER_MIN_IDLE	100
#define TRANSPORT_PACER_IDLE_FACTOR	0.05

STATIC_ASSERT (TRANSPORT_PACER_MAX_BURST <= CLIB_U16_MAX, "pacer burst sizes must fit in u16");

typedef struct _transport_options_t
{
  char *name;
  char *short_name;
  transport_tx_fn_type_t tx_type;
  transport_service_type_t service_type;
} transport_options_t;

typedef enum transport_snd_flags_
{
  TRANSPORT_SND_F_DESCHED = 1 << 0,    /**< transport reschedules connection */
  TRANSPORT_SND_F_POSTPONE = 1 << 1,   /**< retry after sessions with data */
  TRANSPORT_SND_F_RETRY = 1 << 2,      /**< retry before sessions with data */
  TRANSPORT_SND_F_NO_BUFFERS = 1 << 3, /**< retry, buffer alloc failed */
  TRANSPORT_SND_F_CTRL_ONLY = 1 << 4,  /**< input, no new data allowed */
  TRANSPORT_SND_F_FLUSH = 1 << 5,      /**< input, app asked for a flush */
  TRANSPORT_SND_N_FLAGS
} __clib_packed transport_snd_flags_t;

typedef struct transport_send_params_
{
  /* Transport's tx window and progress */
  u32 snd_space;
  u32 tx_offset; /**< tx fifo offset of first unsent byte */
  /* Custom tx burst limit and what it dequeued from the tx fifo */
  u32 max_burst_size;
  u32 bytes_dequeued;
  u16 snd_mss; /**< transport's segment size */
  transport_snd_flags_t flags;
} transport_send_params_t;

/*
 * Transport protocol virtual function table
 */
typedef struct _transport_proto_vft
{
  /*
   * Setup
   */
  u32 (*start_listen) (u32 session_index, transport_endpoint_cfg_t *lcl);
  u32 (*stop_listen) (u32 conn_index);
  int (*connect) (transport_endpoint_cfg_t * rmt);
  int (*connect_stream) (transport_endpoint_cfg_t *rmt,
			 session_t *session_index, u32 *conn_index);
  void (*half_close) (u32 conn_index, clib_thread_index_t thread_index, u8 is_rx);
  void (*close) (u32 conn_index, clib_thread_index_t thread_index);
  void (*reset) (u32 conn_index, clib_thread_index_t thread_index);
  void (*cleanup) (u32 conn_index, clib_thread_index_t thread_index);
  void (*cleanup_ho) (u32 conn_index);
  /* the app closes a half-open, which fails its connect if it still
     connects */
  void (*close_ho) (u32 conn_index);
  clib_error_t *(*enable) (vlib_main_t * vm, u8 is_en);

  /*
   * Transmission
   */

  u32 (*push_header) (transport_connection_t *tconn, vlib_buffer_t **b, u32 n_bufs,
		      u32 available_bytes);
  void (*update_time) (f64 time_now, u8 thread_index);
  /** Send control packets and new data, required. Peek and dgram transports
   * get their connection and build data bursts with session_tx_burst_stream
   * or session_tx_burst_dgram, internal transports get the session */
  int (*custom_tx) (void *conn_or_session, transport_send_params_t *sp);
  int (*app_rx_evt) (transport_connection_t *tconn);

  /*
   * Connection retrieval
   */
  transport_connection_t *(*get_connection) (u32 conn_idx,
					     clib_thread_index_t thread_idx);
  transport_connection_t *(*get_listener) (u32 conn_index);
  transport_connection_t *(*get_half_open) (u32 conn_index);

  /*
   * Format
   */
  u8 *(*format_connection) (u8 * s, va_list * args);
  u8 *(*format_listener) (u8 * s, va_list * args);
  u8 *(*format_half_open) (u8 * s, va_list * args);

  /*
   *  Properties retrieval/setting
   */
  void (*get_transport_endpoint) (u32 conn_index,
				  clib_thread_index_t thread_index,
				  transport_endpoint_t *tep_rmt,
				  transport_endpoint_t *tep_lcl);
  void (*get_transport_listener_endpoint) (u32 conn_index,
					   transport_endpoint_t *tep_rmt,
					   transport_endpoint_t *tep_lcl);
  int (*attribute) (u32 conn_index, clib_thread_index_t thread_index,
		    u8 is_get, transport_endpt_attr_t *attr);

  /*
   * Properties
   */
  transport_options_t transport_options;
} transport_proto_vft_t;

__clib_export extern transport_proto_vft_t *tp_vfts;

#define transport_proto_foreach(VAR, VAR_ALLOW_BM)                            \
  for (VAR = 0; VAR < vec_len (tp_vfts); VAR++)                               \
    if (tp_vfts[VAR].push_header != 0)                                        \
      if (VAR_ALLOW_BM & (1 << VAR))

int transport_connect (transport_proto_t tp, transport_endpoint_cfg_t * tep);
int transport_connect_stream (transport_proto_t tp,
			      transport_endpoint_cfg_t *tep,
			      session_t *stream_session, u32 *conn_index);
void transport_half_close (transport_proto_t tp, u32 conn_index, u8 thread_index, u8 is_rx);
void transport_close (transport_proto_t tp, u32 conn_index, u8 thread_index);
__clib_export void transport_reset (transport_proto_t tp, u32 conn_index, u8 thread_index);
u32 transport_start_listen (transport_proto_t tp, u32 session_index,
			    transport_endpoint_cfg_t *tep);
u32 transport_stop_listen (transport_proto_t tp, u32 conn_index);
__clib_export void transport_cleanup (transport_proto_t tp, u32 conn_index, u8 thread_index);
void transport_cleanup_half_open (transport_proto_t tp, u32 conn_index);
void transport_close_half_open (transport_proto_t tp, u32 conn_index);
void transport_get_endpoint (transport_proto_t tp, u32 conn_index,
			     clib_thread_index_t thread_index,
			     transport_endpoint_t *tep_rmt,
			     transport_endpoint_t *tep_lcl);
void transport_get_listener_endpoint (transport_proto_t tp, u32 conn_index,
				      transport_endpoint_t *tep_rmt,
				      transport_endpoint_t *tep_lcl);
__clib_export int transport_connection_attribute (transport_proto_t tp, u32 conn_index,
						  clib_thread_index_t thread_index, u8 is_get,
						  transport_endpt_attr_t *attr);

static inline transport_connection_t *
transport_get_connection (transport_proto_t tp, u32 conn_index, clib_thread_index_t thread_index)
{
  return tp_vfts[tp].get_connection (conn_index, thread_index);
}

static inline transport_connection_t *
transport_get_listener (transport_proto_t tp, u32 conn_index)
{
  return tp_vfts[tp].get_listener (conn_index);
}

static inline transport_connection_t *
transport_get_half_open (transport_proto_t tp, u32 conn_index)
{
  return tp_vfts[tp].get_half_open (conn_index);
}

static inline int
transport_custom_tx (transport_proto_t tp, void *s,
		     transport_send_params_t * sp)
{
  return tp_vfts[tp].custom_tx (s, sp);
}

static inline int
transport_app_rx_evt (transport_proto_t tp, u32 conn_index,
		      clib_thread_index_t thread_index)
{
  transport_connection_t *tc;
  if (!tp_vfts[tp].app_rx_evt)
    return 0;
  tc = transport_get_connection (tp, conn_index, thread_index);
  return tp_vfts[tp].app_rx_evt (tc);
}

static inline u8
transport_connection_is_descheduled (transport_connection_t * tc)
{
  return ((tc->flags & TRANSPORT_CONNECTION_F_DESCHED) ? 1 : 0);
}

static inline void
transport_connection_deschedule (transport_connection_t * tc)
{
  tc->flags |= TRANSPORT_CONNECTION_F_DESCHED;
}

static inline u8
transport_connection_is_cless (transport_connection_t * tc)
{
  return ((tc->flags & TRANSPORT_CONNECTION_F_CLESS) ? 1 : 0);
}

/* The ext config of the type of a connect or a listen endpoint, 0 if there is none. The session
 * layer passes transports the endpoint of a session_endpoint_cfg_t, which has the configs */
static inline transport_endpt_ext_cfg_t *
transport_endpoint_get_ext_cfg (transport_endpoint_cfg_t *tep, transport_endpt_ext_cfg_type_t type)
{
  return transport_endpt_ext_cfgs_get (&((session_endpoint_cfg_t *) tep)->ext_cfgs, type);
}

/* The TCP-AO key with the index in the app crypto of the app of a connect or a listen endpoint, 0
 * if there is none */
__clib_export transport_ao_key_t *transport_endpoint_get_tcp_ao_key (transport_endpoint_cfg_t *tep,
								     u32 key_index);

__clib_export void transport_connection_reschedule (transport_connection_t *tc);
__clib_export void transport_fifos_init_ooo (transport_connection_t *tc);

/**
 * Register transport virtual function table.
 *
 * @param transport_proto - transport protocol type (i.e., TCP, UDP ..)
 * @param vft - virtual function table for transport proto
 * @param fib_proto - network layer protocol
 * @param output_node - output node index that session layer will hand off
 * 			buffers to, for requested fib proto
 */
__clib_export void transport_register_protocol (transport_proto_t transport_proto,
						const transport_proto_vft_t *vft,
						fib_protocol_t fib_proto, u32 output_node);
transport_proto_t
transport_register_new_protocol (const transport_proto_vft_t * vft,
				 fib_protocol_t fib_proto, u32 output_node);
const transport_proto_vft_t *transport_protocol_get_vft (transport_proto_t tp);
void transport_update_time (clib_time_type_t time_now, u8 thread_index);

int transport_alloc_local_port (u8 proto, ip46_address_t *ip,
				transport_endpoint_cfg_t *rmt);
int transport_alloc_local_endpoint (u8 proto, transport_endpoint_cfg_t *rmt,
				    ip46_address_t *lcl_addr, u16 *lcl_port);
void transport_share_local_endpoint (u8 proto, u32 fib_index,
				     ip46_address_t *lcl_ip, u16 port);
int transport_mark_used_local_endpoint (u8 proto, u32 fib_index, ip46_address_t *ip, u16 port);
int transport_release_local_endpoint (u8 proto, u32 fib_index, ip46_address_t *lcl_ip, u16 port);
u16 transport_port_alloc_max_tries ();
__clib_export u32 transport_port_local_in_use ();
void transport_clear_stats ();
void transport_enable_disable (vlib_main_t * vm, u8 is_en);
void transport_init (void);

always_inline u32
transport_elog_track_index (transport_connection_t * tc)
{
#if TRANSPORT_DEBUG
  return tc->elog_track.track_index_plus_one - 1;
#else
  return ~0;
#endif
}

__clib_export void transport_connection_tx_pacer_reset (transport_connection_t *tc,
							u64 rate_bytes_per_sec, u32 initial_bucket,
							clib_us_time_t rtt);
/**
 * Initialize tx pacer for connection
 *
 * @param tc			transport connection
 * @param rate_bytes_per_sec	initial byte rate
 * @param initial_bucket	initial credit in bytes
 * @param min_burst		minimum burst size in bytes
 */
__clib_export void transport_connection_tx_pacer_init (transport_connection_t *tc,
						       u64 rate_bytes_per_sec, u32 initial_bucket,
						       u32 min_burst);

/**
 * Set tx pacer burst boundaries
 *
 * @param tc		transport connection
 * @param min_burst	minimum nominal burst in bytes
 * @param burst_cap	hard burst limit in bytes
 */
__clib_export void transport_connection_tx_pacer_set_burst_limits (transport_connection_t *tc,
								   u32 min_burst, u32 burst_cap);

/**
 * Update tx pacer pacing rate
 *
 * @param tc			transport connection
 * @param bytes_per_sec		new pacing rate
 * @param rtt			connection RTT used to size the nominal burst
 */
__clib_export void transport_connection_tx_pacer_update (transport_connection_t *tc,
							 u64 bytes_per_sec, clib_us_time_t rtt);

/**
 * Get tx pacer max burst
 *
 * @param tc		transport connection
 * @return		max burst for connection
 */
__clib_export u32 transport_connection_tx_pacer_burst (transport_connection_t *tc);

/**
 * Get tx pacer current rate
 *
 * @param tc		transport connection
 * @return		rate for connection in bytes/s
 */
u64 transport_connection_tx_pacer_rate (transport_connection_t * tc);

/**
 * Reset tx pacer bucket
 *
 * @param tc		transport connection
 * @param bucket	value the bucket will be reset to
 */
void transport_connection_tx_pacer_reset_bucket (transport_connection_t * tc,
						 u32 bucket);

/**
 * Clear accumulated tx pacer credit without forgiving debt
 */
__clib_export void transport_connection_tx_pacer_clear_credit (transport_connection_t *tc);

/**
 * Check if transport connection is paced
 */
always_inline u8
transport_connection_is_tx_paced (transport_connection_t * tc)
{
  return (tc->flags & TRANSPORT_CONNECTION_F_IS_TX_PACED);
}

/**
 * Reactivate a descheduled transport connection
 *
 * Clears descheduled state and pacer credit without forgiving debt. Does not
 * enqueue tx work; use @ref transport_connection_reschedule for that.
 */
always_inline void
transport_connection_tx_reactivate (transport_connection_t *tc)
{
  ASSERT (transport_connection_is_descheduled (tc));

  tc->flags &= ~TRANSPORT_CONNECTION_F_DESCHED;
  if (transport_connection_is_tx_paced (tc))
    transport_connection_tx_pacer_clear_credit (tc);
}

u8 *format_transport_pacer (u8 *s, va_list *args) __clib_va_args ("spacer_t *, int");

/**
 * Update tx bytes for paced transport connection
 *
 * If tx pacing is enabled, this update pacer bucket to account for the
 * amount of bytes that have been sent.
 *
 * @param tc		transport connection
 * @param bytes		bytes recently sent
 */
void transport_connection_update_tx_bytes (transport_connection_t * tc,
					   u32 bytes);

__clib_export void transport_connection_tx_pacer_update_bytes (transport_connection_t *tc,
							       u32 bytes);

/**
 * Request pacer time update
 *
 * @param thread_index	thread for which time is updated
 * @param now		time now
 */
void transport_update_pacer_time (clib_thread_index_t thread_index,
				  clib_time_type_t now);

#endif /* SRC_VNET_SESSION_TRANSPORT_H_ */
