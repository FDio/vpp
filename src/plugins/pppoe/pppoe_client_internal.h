/* SPDX-License-Identifier: Apache-2.0 */
/*
 *------------------------------------------------------------------
 * Copyright (c) 2017 RaydoNetworks.
 * Copyright (c) 2026 Jiajun Liang.
 *------------------------------------------------------------------
 */
/*
 * Modified 2026: consolidated into src/plugins/pppoe and adapted to the
 * in-tree VPP plugin; see PROVENANCE.md.
 */

/* Declarations shared by the PPPoE client translation units:
 *   pppoe_client.c            core: lifecycle, FSM, timers, session I/O
 *   pppoe_client_discovery.c  discovery packet parsing and control history
 *   pppoe_client_show.c       show/format helpers
 *   pppoe_client_cli.c        declarative CLI
 * Nothing here is public to other plugins. */

#ifndef included_pppoe_client_internal_h
#define included_pppoe_client_internal_h

#include <pppoe/pppoe_client.h>
#include <pppoe/pppox/pppox.h>

extern vlib_log_class_t pppoeclient_log_class;

#define PPPOECLIENT_MAX_INLINE_SERVICE_NAMES 16

/* BAS/RADIUS typically needs 10-30 seconds to fully clear a PPPoE session
 * after PADT.  If we retry too quickly, RADIUS still sees the old session
 * and rejects CHAP with "TOO MANY CONNECTIONS".  30s is conservative but
 * reliable for China Telecom / China Mobile BAS equipment. */
#define PPPOECLIENT_REDISCOVERY_COOLDOWN       30.0
#define PPPOECLIENT_NEXT_TRANSMIT_PARKED       1e18
#define PPPOECLIENT_NEXT_TRANSMIT_IS_PARKED(t) ((t) >= 1e17)
#define PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN    5.0

typedef struct
{
  u32 max_events;
  u8 filter_code;
  u8 code;
  u8 parse_errors_only;
  u8 filter_disposition;
  u8 disposition;
  u8 filter_match_reason;
  u8 match_reason;
} pppoeclient_history_cli_filter_t;

static_always_inline int
pppoeclient_history_cli_filter_active (pppoeclient_history_cli_filter_t *filter)
{
  return filter->filter_code || filter->parse_errors_only || filter->filter_disposition ||
	 filter->filter_match_reason;
}

typedef struct
{
  const u8 *data;
  u16 len;
} pppoeclient_tag_slice_t;

typedef struct
{
  pppoeclient_tag_slice_t service_names[PPPOECLIENT_MAX_INLINE_SERVICE_NAMES];
  pppoeclient_tag_slice_t *extra_service_names;
  u32 service_name_count;
  u8 has_service_name;
  const u8 *ac_name;
  u16 ac_name_len;
  u8 has_ac_name;
  const u8 *cookie;
  u16 cookie_len;
  u8 has_cookie;
  const u8 *relay_session_id;
  u16 relay_session_id_len;
  u8 has_relay_session_id;
  u16 max_payload;
  u8 has_max_payload;
  u8 silent;
  u32 discovery_error;
} pppoeclient_parsed_tags_t;

static_always_inline void
pppoeclient_parsed_tags_free (pppoeclient_parsed_tags_t *tags)
{
  if (tags)
    vec_free (tags->extra_service_names);
}

typedef enum
{
  PPPOECLIENT_MATCH_FLAG_AC_NAME = 1 << 0,
  PPPOECLIENT_MATCH_FLAG_SERVICE_NAME = 1 << 1,
  PPPOECLIENT_MATCH_FLAG_AC_MAC = 1 << 2,
  PPPOECLIENT_MATCH_FLAG_COOKIE = 1 << 3,
} pppoeclient_match_flags_t;

typedef struct
{
  pppoeclient_t *selected_candidate;
  pppoeclient_t *unique_candidate;
  pppoeclient_control_match_reason_t selected_reason;
  pppoeclient_control_match_reason_t top_match_reason;
  u32 candidate_count;
  u32 top_match_count;
  u8 selected_score;
  u8 top_match_score;
} pppoeclient_fallback_selection_t;

static_always_inline void
pppoeclient_fallback_selection_init (pppoeclient_fallback_selection_t *selection)
{
  clib_memset (selection, 0, sizeof (*selection));
}

/* core -> discovery / cli / show */
int parse_pppoe_packet (pppoe_header_t *pppoe, u32 available_len, parse_func *func, void *extra);
f64 pppoeclient_effective_cooldown (const pppoeclient_t *c);
u8 pppoeclient_is_wildcard_client (const pppoeclient_t *c);
u8 pppoeclient_ac_name_compatible (pppoeclient_t *c, const pppoeclient_parsed_tags_t *tags);
u8 pppoeclient_service_name_compatible (pppoeclient_t *c, const pppoeclient_parsed_tags_t *tags,
					u8 is_pads);
void pppoeclient_fill_direct_match_summary (pppoeclient_control_event_t *summary,
					    pppoeclient_control_match_reason_t reason);
void pppoeclient_fill_fallback_selection_summary (pppoeclient_control_event_t *summary,
						  pppoeclient_fallback_selection_t *selection);
pppoeclient_t *pppoeclient_select_hostuniqless_candidate (
  pppoeclient_main_t *pem, u8 packet_code, u32 sw_if_index, const u8 *peer_mac,
  const pppoeclient_parsed_tags_t *tags, pppoeclient_fallback_selection_t *selection);
void pppoeclient_reset_request_offer (pppoeclient_t *c);
void pppoeclient_update_tx_l2_template (pppoeclient_t *c);
void pppoeclient_lower_ppp (pppoeclient_t *c);
void pppoeclient_teardown_session (pppoeclient_t *c, u8 send_padt);
void pppoeclient_schedule_discovery (pppoeclient_t *c, f64 next_transmit);
int sync_pppoe_client_live_auth (pppoeclient_t *c);
int sync_pppoe_client_live_default_route4 (pppoeclient_t *c);
int sync_pppoe_client_live_default_route6 (pppoeclient_t *c);
int sync_pppoe_client_live_use_peer_dns (pppoeclient_t *c);
u32 pppoeclient_access_max_ppp_payload (vnet_main_t *vnm, const pppoeclient_t *c);
u32 pppoeclient_padr_encoded_len (u16 l2_len, const pppoeclient_t *c, u16 cookie_len, u16 relay_len,
				  u16 max_payload);
u16 pppoeclient_requested_max_payload (vnet_main_t *vnm, const pppoeclient_t *c);
int send_pppoe_pkt (pppoeclient_main_t *pem, pppoeclient_t *c, u8 packet_code, u16 session_id,
		    int is_broadcast);
void pppoeclient_wakeup (uword client_index);
void pppoeclient_cli_trim_c_string (u8 **s);
int pppoeclient_get_linux_ifname (vnet_main_t *vnm, u32 sw_if_index, char *buf, size_t buf_len,
				  u8 noisy);
u8 *format_pppoeclient_control_match_reason (u8 *s, va_list *args);
u8 *format_pppoeclient_control_disposition (u8 *s, va_list *args);
u8 *format_pppoeclient_control_host_uniq (u8 *s, va_list *args);
pppoeclient_control_client_state_t
pppoeclient_control_client_state_from_client_state (pppoeclient_state_t state);
u8 *format_pppoeclient_control_client_state (u8 *s, va_list *args);

/* discovery -> core / cli / show */
int pppoeclient_control_event_matches_cli_filter (pppoeclient_control_event_t *event,
						  pppoeclient_history_cli_filter_t *filter);
u8 pppoeclient_collect_control_history_cli_matches (pppoeclient_control_event_t *history, u8 count,
						    u8 next,
						    pppoeclient_history_cli_filter_t *filter,
						    u8 *match_indices);
void pppoeclient_show_control_history_summary (vlib_main_t *vm, const char *prefix,
					       const char *label,
					       pppoeclient_control_event_t *history, u8 count,
					       u8 next);
void pppoeclient_show_filtered_control_history_summary (vlib_main_t *vm, const char *prefix,
							const char *label,
							pppoeclient_control_event_t *history,
							u8 count, u8 next,
							pppoeclient_history_cli_filter_t *filter);
void pppoeclient_show_control_history_entries (vlib_main_t *vm, const char *prefix,
					       const char *label,
					       pppoeclient_control_event_t *history, u8 count,
					       u8 next, u8 show_sw_if_index);
void pppoeclient_show_filtered_control_history_entries (vlib_main_t *vm, const char *prefix,
							const char *label,
							pppoeclient_control_event_t *history,
							u8 count, u8 next, u8 show_sw_if_index,
							pppoeclient_history_cli_filter_t *filter);
f64 pppoeclient_backoff_jitter_factor (f64 fraction, u32 *seed);

/* show -> core / discovery / cli */
u8 *format_pppoe_client_state (u8 *s, va_list *va);
u8 *format_pppoe_packet_code_name (u8 *s, va_list *args);
void show_pppoeclient_detail_one (vlib_main_t *vm, pppoeclient_t *c);
void show_pppoeclient_debug_one (vlib_main_t *vm, pppoeclient_t *c,
				 pppoeclient_history_cli_filter_t *filter);
void show_pppoeclient_orphan_control_history (vlib_main_t *vm);
void show_pppoeclient_summary_filtered_one (vlib_main_t *vm, pppoeclient_t *c,
					    pppoeclient_history_cli_filter_t *filter);
void show_pppoeclient_orphan_control_summary_filtered (vlib_main_t *vm,
						       pppoeclient_history_cli_filter_t *filter);
void show_pppoeclient_history_filtered_one (vlib_main_t *vm, pppoeclient_t *c,
					    pppoeclient_history_cli_filter_t *filter);
void show_pppoeclient_orphan_control_history_filtered (vlib_main_t *vm,
						       pppoeclient_history_cli_filter_t *filter);
u8 *format_pppoe_client (u8 *s, va_list *args);

#endif /* included_pppoe_client_internal_h */
