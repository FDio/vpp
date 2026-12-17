/* SPDX-License-Identifier: Apache-2.0 */
/*
 *------------------------------------------------------------------
 * Copyright (c) 2017 RaydoNetworks.
 *
 * Copyright (c) 2026 Jiajun Liang.
 *------------------------------------------------------------------
 */
/*
 * Modified 2026: consolidated into src/plugins/pppoe and adapted to the
 * in-tree VPP plugin; see PROVENANCE.md.
 */
#include <stdint.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <inttypes.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#ifdef __linux__
#include <net/if_arp.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#endif

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vlib/log.h>
#include <vlib/handoff.h>
#include <vlib/unix/unix.h>
#include <vlib/unix/plugin.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/ip/ip_interface.h>
#include <vnet/interface/cli_types.h>
#include <vnet/ethernet/cli_types.h>
#include <dhcp/dhcp6_ia_na_client_dp.h>
#include <dhcp/dhcp6_pd_client_dp.h>
#include <ppp/packet.h>
#include <pppoe/pppox/ppp_proto.h>
#include <pppoe/pppox/pppox.h>
#include <pppoe/pppoe_client.h>

#include <vppinfra/hash.h>
#include <vppinfra/random.h>
#include <vppinfra/time.h>

#include "pppoe_client_internal.h"

int
parse_pppoe_packet (pppoe_header_t *pppoe, u32 available_len, parse_func *func, void *extra)
{
  int len = clib_net_to_host_u16 (pppoe->length);
  unsigned char *payload, *cur_tag;
  u16 tag_type, tag_len;

  if (pppoe->ver_type != PPPOE_VER_TYPE)
    {
      return -1;
    }

  /* Never parse past the bytes that are really in the buffer: a peer can
   * declare a length far larger than the frame it sent. */
  if ((u32) len > available_len)
    {
      return -1;
    }

  cur_tag = payload = (unsigned char *) (pppoe + 1);
  while ((u32) (cur_tag - payload) + sizeof (pppoe_tag_header_t) <= (u32) len)
    {
      tag_type = clib_net_to_host_u16 (clib_mem_unaligned (cur_tag, u16));
      tag_len = clib_net_to_host_u16 (clib_mem_unaligned (cur_tag + 2, u16));
      if (tag_type == PPPOE_TAG_END_OF_LIST)
	{
	  if (tag_len != 0)
	    return -1;
	  return 0;
	}

      if (tag_len > (u16) (len - (cur_tag - payload) - sizeof (pppoe_tag_header_t)))
	{
	  return -1;
	}
      func (tag_type, tag_len, cur_tag + sizeof (pppoe_tag_header_t), extra);
      cur_tag = cur_tag + sizeof (pppoe_tag_header_t) + tag_len;
    }

  if (cur_tag - payload != len)
    return -1;

  return 0;
}

void
parse_for_host_uniq (u16 type, u16 len, unsigned char *data, void *extra)
{
  u32 *host_uniq = (u32 *) extra;

  if (type == PPPOE_TAG_HOST_UNIQ && len == sizeof (u32))
    {
      *host_uniq = clib_net_to_host_u32 (clib_mem_unaligned (data, u32));
    }
}

static void
pppoeclient_log_error_tag (const char *tag_name, const unsigned char *data, u16 len)
{
  char sanitized[256];
  u16 n, i;

  if (len == 0 || data == 0)
    return;

  n = clib_min (len, (u16) (sizeof (sanitized) - 1));
  for (i = 0; i < n; i++)
    {
      unsigned char ch = data[i];
      sanitized[i] = (ch >= 0x20 && ch < 0x7f) ? (char) ch : '.';
    }
  sanitized[n] = '\0';

  vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class, "%s: %s", tag_name, sanitized);
}

static void
parse_discovery_tag_views (u16 type, u16 len, unsigned char *data, void *extra)
{
  pppoeclient_parsed_tags_t *tags = (pppoeclient_parsed_tags_t *) extra;

  switch (type)
    {
    case PPPOE_TAG_SERVICE_NAME:
      {
	pppoeclient_tag_slice_t slice = { .data = data, .len = len };
	if (tags->service_name_count < PPPOECLIENT_MAX_INLINE_SERVICE_NAMES)
	  tags->service_names[tags->service_name_count] = slice;
	else
	  vec_add1 (tags->extra_service_names, slice);
	tags->service_name_count++;
	tags->has_service_name = 1;
      }
      break;
    case PPPOE_TAG_AC_NAME:
      tags->ac_name = data;
      tags->ac_name_len = len;
      tags->has_ac_name = 1;
      break;
    case PPPOE_TAG_AC_COOKIE:
      tags->cookie = data;
      tags->cookie_len = len;
      tags->has_cookie = 1;
      break;
    case PPPOE_TAG_RELAY_SESSION_ID:
      tags->relay_session_id = data;
      tags->relay_session_id_len = len;
      tags->has_relay_session_id = 1;
      break;
    case PPPOE_TAG_PPP_MAX_PAYLOAD:
      if (len == sizeof (u16))
	{
	  tags->max_payload = clib_net_to_host_u16 (clib_mem_unaligned (data, u16));
	  tags->has_max_payload = 1;
	}
      break;
    case PPPOE_TAG_SERVICE_NAME_ERROR:
      if (!tags->silent)
	pppoeclient_log_error_tag ("Service-Name-Error", data, len);
      tags->discovery_error = PPPOECLIENT_ERROR_SERVICE_NAME_ERROR;
      break;
    case PPPOE_TAG_AC_SYSTEM_ERROR:
      if (!tags->silent)
	pppoeclient_log_error_tag ("AC-System-Error", data, len);
      tags->discovery_error = PPPOECLIENT_ERROR_AC_SYSTEM_ERROR;
      break;
    case PPPOE_TAG_GENERIC_ERROR:
      if (!tags->silent)
	pppoeclient_log_error_tag ("Generic-Error", data, len);
      tags->discovery_error = PPPOECLIENT_ERROR_GENERIC_ERROR;
      break;
    default:
      break;
    }
}

static void
parse_control_event_tags (u16 type, u16 len, unsigned char *data, void *extra)
{
  pppoeclient_control_event_t *event = extra;

  switch (type)
    {
    case PPPOE_TAG_HOST_UNIQ:
      if (len == sizeof (u32))
	{
	  event->host_uniq_present = 1;
	  event->host_uniq = clib_net_to_host_u32 (clib_mem_unaligned (data, u32));
	}
      break;
    case PPPOE_TAG_SERVICE_NAME:
      event->service_name_len = clib_min (len, (u16) PPPOECLIENT_CONTROL_SERVICE_NAME_LEN);
      if (event->service_name_len)
	clib_memcpy (event->service_name, data, event->service_name_len);
      event->service_name_truncated = (len > PPPOECLIENT_CONTROL_SERVICE_NAME_LEN);
      break;
    case PPPOE_TAG_AC_NAME:
      event->ac_name_len = clib_min (len, (u16) PPPOECLIENT_CONTROL_AC_NAME_LEN);
      if (event->ac_name_len)
	clib_memcpy (event->ac_name, data, event->ac_name_len);
      event->ac_name_truncated = (len > PPPOECLIENT_CONTROL_AC_NAME_LEN);
      break;
    case PPPOE_TAG_AC_COOKIE:
      event->cookie_len = len;
      event->cookie_value_len = clib_min (len, (u16) PPPOECLIENT_CONTROL_COOKIE_LEN);
      event->cookie_value_truncated = (len > PPPOECLIENT_CONTROL_COOKIE_LEN);
      if (event->cookie_value_len > 0)
	clib_memcpy (event->cookie_value, data, event->cookie_value_len);
      break;
    case PPPOE_TAG_SERVICE_NAME_ERROR:
    case PPPOE_TAG_AC_SYSTEM_ERROR:
    case PPPOE_TAG_GENERIC_ERROR:
      event->error_tag_type = type;
      break;
    default:
      break;
    }
}

static void
pppoeclient_control_event_capture_raw_tags (pppoeclient_control_event_t *event,
					    pppoe_header_t *pppoe, uword available_payload_len)
{
  u16 packet_payload_len;
  u16 copied_len;

  if (event == 0)
    return;

  /* Callers routinely derive available_payload_len as
   * b->current_length - sizeof(pppoe_header_t); if the buffer is shorter
   * than the PPPoE header that subtraction underflows into a huge uword
   * and we would memcpy out of bounds.  Any payload length larger than
   * a jumbo Ethernet frame is nonsensical for a discovery packet, so
   * treat it as "no payload available" rather than trust the caller. */
  if (available_payload_len > 0xffff)
    available_payload_len = 0;

  packet_payload_len = clib_net_to_host_u16 (pppoe->length);
  copied_len = clib_min ((u16) available_payload_len, packet_payload_len);
  copied_len = clib_min (copied_len, (u16) PPPOECLIENT_CONTROL_RAW_TAGS_LEN);

  if (copied_len > 0)
    clib_memcpy (event->raw_tags, (u8 *) (pppoe + 1), copied_len);

  event->raw_tags_len = copied_len;
  if (packet_payload_len > copied_len || available_payload_len < packet_payload_len)
    event->raw_tags_truncated = 1;
}

static void
pppoeclient_control_event_copy_summary (pppoeclient_control_event_t *dst,
					pppoeclient_control_event_t *src)
{
  if (src == 0 || dst == 0)
    return;

  dst->disposition = src->disposition;
  dst->client_state = src->client_state;
  dst->parse_error = src->parse_error;
  dst->match_reason = src->match_reason;
  dst->match_score = src->match_score;
  dst->candidate_count = src->candidate_count;
  dst->top_match_count = src->top_match_count;
  dst->top_match_reason = src->top_match_reason;
  dst->top_match_score = src->top_match_score;
  dst->host_uniq_present = src->host_uniq_present;
  dst->host_uniq = src->host_uniq;
  dst->cookie_len = src->cookie_len;
  dst->error_tag_type = src->error_tag_type;

  dst->ac_name_len = src->ac_name_len;
  dst->ac_name_truncated = src->ac_name_truncated;
  if (src->ac_name_len)
    clib_memcpy (dst->ac_name, src->ac_name, src->ac_name_len);

  dst->service_name_len = src->service_name_len;
  dst->service_name_truncated = src->service_name_truncated;
  if (src->service_name_len)
    clib_memcpy (dst->service_name, src->service_name, src->service_name_len);

  dst->cookie_value_len = src->cookie_value_len;
  dst->cookie_value_truncated = src->cookie_value_truncated;
  if (src->cookie_value_len)
    clib_memcpy (dst->cookie_value, src->cookie_value, src->cookie_value_len);

  dst->raw_tags_len = src->raw_tags_len;
  dst->raw_tags_truncated = src->raw_tags_truncated;
  if (src->raw_tags_len)
    clib_memcpy (dst->raw_tags, src->raw_tags, src->raw_tags_len);
}

void
pppoeclient_control_history_summary_accumulate (pppoeclient_control_history_summary_t *summary,
						pppoeclient_control_event_t *event)
{
  f64 now = vlib_time_now (pppoeclient_main.vlib_main);
  u32 age_msec = (u32) clib_max (0.0, (now - event->event_time) * 1000.0);

  if (summary->matched_events == 0)
    {
      summary->min_age_msec = age_msec;
      summary->max_age_msec = age_msec;
    }
  else
    {
      summary->min_age_msec = clib_min (summary->min_age_msec, age_msec);
      summary->max_age_msec = clib_max (summary->max_age_msec, age_msec);
    }

  summary->matched_events++;
  summary->max_match_score = clib_max (summary->max_match_score, (u32) event->match_score);
  summary->max_candidate_count =
    clib_max (summary->max_candidate_count, (u32) event->candidate_count);
  summary->max_top_match_score =
    clib_max (summary->max_top_match_score, (u32) event->top_match_score);
  summary->max_top_match_count =
    clib_max (summary->max_top_match_count, (u32) event->top_match_count);

  switch (event->code)
    {
    case PPPOE_PADO:
      summary->pado_count++;
      break;
    case PPPOE_PADS:
      summary->pads_count++;
      break;
    case PPPOE_PADT:
      summary->padt_count++;
      break;
    default:
      break;
    }

  switch (event->disposition)
    {
    case PPPOECLIENT_CONTROL_DISPOSITION_ACCEPTED:
      summary->accepted_count++;
      break;
    case PPPOECLIENT_CONTROL_DISPOSITION_IGNORED:
      summary->ignored_count++;
      break;
    case PPPOECLIENT_CONTROL_DISPOSITION_ERROR:
      summary->error_count++;
      break;
    case PPPOECLIENT_CONTROL_DISPOSITION_ORPHAN:
      summary->orphan_count++;
      break;
    default:
      break;
    }

  switch (event->client_state)
    {
    case PPPOECLIENT_CONTROL_CLIENT_STATE_DISCOVERY:
      summary->discovery_state_count++;
      break;
    case PPPOECLIENT_CONTROL_CLIENT_STATE_REQUEST:
      summary->request_state_count++;
      break;
    case PPPOECLIENT_CONTROL_CLIENT_STATE_SESSION:
      summary->session_state_count++;
      break;
    default:
      summary->unknown_state_count++;
      break;
    }

  switch (event->match_reason)
    {
    case PPPOECLIENT_CONTROL_MATCH_NONE:
      summary->match_none_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_HOST_UNIQ:
      summary->match_host_uniq_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_AC_NAME:
      summary->match_ac_name_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_SERVICE_NAME:
      summary->match_service_name_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_ANY:
      summary->match_any_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_COOKIE:
      summary->match_cookie_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_UNIQUE:
      summary->match_unique_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_SESSION:
      summary->match_session_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_AC_AND_SERVICE:
      summary->match_ac_and_service_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_AC_MAC:
      summary->match_ac_mac_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_AC_MAC_AND_SERVICE:
      summary->match_ac_mac_and_service_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_COOKIE_AND_SERVICE:
      summary->match_cookie_and_service_count++;
      break;
    default:
      break;
    }

  switch (event->top_match_reason)
    {
    case PPPOECLIENT_CONTROL_MATCH_NONE:
      summary->top_match_none_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_HOST_UNIQ:
      summary->top_match_host_uniq_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_AC_NAME:
      summary->top_match_ac_name_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_SERVICE_NAME:
      summary->top_match_service_name_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_ANY:
      summary->top_match_any_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_COOKIE:
      summary->top_match_cookie_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_UNIQUE:
      summary->top_match_unique_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_SESSION:
      summary->top_match_session_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_AC_AND_SERVICE:
      summary->top_match_ac_and_service_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_AC_MAC:
      summary->top_match_ac_mac_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_AC_MAC_AND_SERVICE:
      summary->top_match_ac_mac_and_service_count++;
      break;
    case PPPOECLIENT_CONTROL_MATCH_COOKIE_AND_SERVICE:
      summary->top_match_cookie_and_service_count++;
      break;
    default:
      break;
    }

  if (event->top_match_count > 1)
    summary->ambiguous_events_count++;

  if (event->parse_error)
    summary->parse_error_count++;

  if (event->host_uniq_present)
    summary->host_uniq_present_count++;
  if (event->cookie_len)
    summary->cookie_present_count++;
  if (event->service_name_len)
    summary->service_name_count++;
  if (event->ac_name_len)
    summary->ac_name_count++;
  if (event->raw_tags_len)
    summary->raw_tags_count++;
  if (event->error_tag_type)
    summary->error_tag_count++;
  if (event->service_name_truncated)
    summary->service_name_truncated_count++;
  if (event->ac_name_truncated)
    summary->ac_name_truncated_count++;
  if (event->cookie_value_truncated)
    summary->cookie_value_truncated_count++;
  if (event->raw_tags_truncated)
    summary->raw_tags_truncated_count++;
}

void
pppoeclient_clear_control_history (pppoeclient_control_event_t *history, u8 *count, u8 *next)
{
  /* history can be NULL when a per-client vec was never allocated because no
   * event ever fired; the count / next trackers are still valid targets. */
  if (history)
    clib_memset (history, 0,
		 PPPOECLIENT_CONTROL_HISTORY_LEN * sizeof (pppoeclient_control_event_t));
  *count = 0;
  *next = 0;
}

static void
pppoeclient_control_history_summarize (pppoeclient_control_event_t *history, u8 count, u8 next,
				       pppoeclient_control_history_summary_t *summary)
{
  u8 i;
  u8 first;

  clib_memset (summary, 0, sizeof (*summary));
  if (count == 0)
    return;

  first = (next + PPPOECLIENT_CONTROL_HISTORY_LEN - count) % PPPOECLIENT_CONTROL_HISTORY_LEN;
  for (i = 0; i < count; i++)
    pppoeclient_control_history_summary_accumulate (
      summary, &history[(first + i) % PPPOECLIENT_CONTROL_HISTORY_LEN]);
}

int
pppoeclient_control_event_matches_cli_filter (pppoeclient_control_event_t *event,
					      pppoeclient_history_cli_filter_t *filter)
{
  if (filter->filter_code && event->code != filter->code)
    return 0;

  if (filter->parse_errors_only && !event->parse_error)
    return 0;

  if (filter->filter_disposition && event->disposition != filter->disposition)
    return 0;

  if (filter->filter_match_reason && event->match_reason != filter->match_reason)
    return 0;

  return 1;
}

u8
pppoeclient_collect_control_history_cli_matches (pppoeclient_control_event_t *history, u8 count,
						 u8 next, pppoeclient_history_cli_filter_t *filter,
						 u8 *match_indices)
{
  u8 i;
  u8 matched = 0;
  u8 first = (next + PPPOECLIENT_CONTROL_HISTORY_LEN - count) % PPPOECLIENT_CONTROL_HISTORY_LEN;

  for (i = 0; i < count; i++)
    {
      u8 index = (first + i) % PPPOECLIENT_CONTROL_HISTORY_LEN;
      if (!pppoeclient_control_event_matches_cli_filter (&history[index], filter))
	continue;
      match_indices[matched++] = index;
    }

  return matched;
}

static void
pppoeclient_print_control_history_summary (vlib_main_t *vm, const char *prefix, const char *label,
					   const pppoeclient_control_history_summary_t *summary)
{
  vlib_cli_output (vm,
		   "%s%s total %u age-window %u..%u ms accepted %u ignored %u error %u orphan %u "
		   "parse-error %u ambiguous %u",
		   prefix, label, summary->matched_events, summary->min_age_msec,
		   summary->max_age_msec, summary->accepted_count, summary->ignored_count,
		   summary->error_count, summary->orphan_count, summary->parse_error_count,
		   summary->ambiguous_events_count);
  vlib_cli_output (vm,
		   "%s%s codes pado %u pads %u padt %u states discovery %u request %u session %u "
		   "unknown %u",
		   prefix, label, summary->pado_count, summary->pads_count, summary->padt_count,
		   summary->discovery_state_count, summary->request_state_count,
		   summary->session_state_count, summary->unknown_state_count);
  vlib_cli_output (vm,
		   "%s%s fields host-uniq %u cookie %u service-name %u ac-name %u raw-tags %u "
		   "error-tag %u",
		   prefix, label, summary->host_uniq_present_count, summary->cookie_present_count,
		   summary->service_name_count, summary->ac_name_count, summary->raw_tags_count,
		   summary->error_tag_count);
  vlib_cli_output (vm,
		   "%s%s matches host-uniq %u session %u none %u any %u cookie %u unique %u "
		   "top-any %u top-host-uniq %u top-session %u",
		   prefix, label, summary->match_host_uniq_count, summary->match_session_count,
		   summary->match_none_count, summary->match_any_count, summary->match_cookie_count,
		   summary->match_unique_count, summary->top_match_any_count,
		   summary->top_match_host_uniq_count, summary->top_match_session_count);
  vlib_cli_output (vm, "%s%s max match-score %u candidates %u top-score %u top-count %u", prefix,
		   label, summary->max_match_score, summary->max_candidate_count,
		   summary->max_top_match_score, summary->max_top_match_count);
}

void
pppoeclient_show_control_history_summary (vlib_main_t *vm, const char *prefix, const char *label,
					  pppoeclient_control_event_t *history, u8 count, u8 next)
{
  pppoeclient_control_history_summary_t summary;

  pppoeclient_control_history_summarize (history, count, next, &summary);
  if (summary.matched_events == 0)
    return;

  pppoeclient_print_control_history_summary (vm, prefix, label, &summary);
}

void
pppoeclient_show_filtered_control_history_summary (vlib_main_t *vm, const char *prefix,
						   const char *label,
						   pppoeclient_control_event_t *history, u8 count,
						   u8 next,
						   pppoeclient_history_cli_filter_t *filter)
{
  pppoeclient_control_history_summary_t summary;
  u8 i, matched, send_start;
  u8 match_indices[PPPOECLIENT_CONTROL_HISTORY_LEN];

  matched =
    pppoeclient_collect_control_history_cli_matches (history, count, next, filter, match_indices);
  if (matched == 0)
    {
      vlib_cli_output (vm, "%s%s <empty>", prefix, label);
      return;
    }

  clib_memset (&summary, 0, sizeof (summary));
  send_start =
    (filter->max_events > 0 && matched > filter->max_events) ? (matched - filter->max_events) : 0;
  for (i = send_start; i < matched; i++)
    pppoeclient_control_history_summary_accumulate (&summary, &history[match_indices[i]]);

  pppoeclient_print_control_history_summary (vm, prefix, label, &summary);
}

void
pppoeclient_show_control_history_entries (vlib_main_t *vm, const char *prefix, const char *label,
					  pppoeclient_control_event_t *history, u8 count, u8 next,
					  u8 show_sw_if_index)
{
  f64 now = vlib_time_now (vm);
  u8 i;
  u8 first;

  if (count == 0)
    return;

  first = (next + PPPOECLIENT_CONTROL_HISTORY_LEN - count) % PPPOECLIENT_CONTROL_HISTORY_LEN;
  vlib_cli_output (vm, "%s%s", prefix, label);
  for (i = 0; i < count; i++)
    {
      pppoeclient_control_event_t *event = &history[(first + i) % PPPOECLIENT_CONTROL_HISTORY_LEN];
      u8 *ac_name = 0;
      u8 *service_name = 0;

      if (event->ac_name_len)
	ac_name = format (0, "%.*s%s", event->ac_name_len, event->ac_name,
			  event->ac_name_truncated ? "..." : "");
      else
	ac_name = format (0, "<none>");

      if (event->service_name_len)
	service_name = format (0, "%.*s%s", event->service_name_len, event->service_name,
			       event->service_name_truncated ? "..." : "");
      else
	service_name = format (0, "<none>");

      if (show_sw_if_index)
	vlib_cli_output (
	  vm,
	  "%s  age %.2fs %U sw-if-index %u client-state %U peer %U session-id %u disposition %U "
	  "match %U score %u candidates %u top %U x%u score %u host-uniq %U service-name %v "
	  "ac-name %v cookie-len %u error-tag 0x%04x parse-error %u",
	  prefix, now - event->event_time, format_pppoe_packet_code_name, event->code,
	  event->sw_if_index, format_pppoeclient_control_client_state, event->client_state,
	  format_ethernet_address, event->peer_mac, event->session_id,
	  format_pppoeclient_control_disposition, event->disposition,
	  format_pppoeclient_control_match_reason, event->match_reason, event->match_score,
	  event->candidate_count, format_pppoeclient_control_match_reason, event->top_match_reason,
	  event->top_match_count, event->top_match_score, format_pppoeclient_control_host_uniq,
	  event->host_uniq, event->host_uniq_present, service_name, ac_name, event->cookie_len,
	  event->error_tag_type, event->parse_error);
      else
	vlib_cli_output (
	  vm,
	  "%s  age %.2fs %U client-state %U peer %U session-id %u disposition %U match %U score "
	  "%u candidates %u top %U x%u score %u host-uniq %U service-name %v ac-name %v "
	  "cookie-len %u error-tag 0x%04x parse-error %u",
	  prefix, now - event->event_time, format_pppoe_packet_code_name, event->code,
	  format_pppoeclient_control_client_state, event->client_state, format_ethernet_address,
	  event->peer_mac, event->session_id, format_pppoeclient_control_disposition,
	  event->disposition, format_pppoeclient_control_match_reason, event->match_reason,
	  event->match_score, event->candidate_count, format_pppoeclient_control_match_reason,
	  event->top_match_reason, event->top_match_count, event->top_match_score,
	  format_pppoeclient_control_host_uniq, event->host_uniq, event->host_uniq_present,
	  service_name, ac_name, event->cookie_len, event->error_tag_type, event->parse_error);

      if (event->raw_tags_len)
	vlib_cli_output (vm, "%s    raw-tags %U%s", prefix, format_hex_bytes, event->raw_tags,
			 event->raw_tags_len, event->raw_tags_truncated ? " ..." : "");
      vec_free (ac_name);
      vec_free (service_name);
    }
}

void
pppoeclient_show_filtered_control_history_entries (vlib_main_t *vm, const char *prefix,
						   const char *label,
						   pppoeclient_control_event_t *history, u8 count,
						   u8 next, u8 show_sw_if_index,
						   pppoeclient_history_cli_filter_t *filter)
{
  f64 now = vlib_time_now (vm);
  u8 i, matched, send_start;
  u8 match_indices[PPPOECLIENT_CONTROL_HISTORY_LEN];

  matched =
    pppoeclient_collect_control_history_cli_matches (history, count, next, filter, match_indices);
  if (matched == 0)
    return;

  vlib_cli_output (vm, "%s%s", prefix, label);
  send_start =
    (filter->max_events > 0 && matched > filter->max_events) ? (matched - filter->max_events) : 0;
  for (i = send_start; i < matched; i++)
    {
      pppoeclient_control_event_t *event = &history[match_indices[i]];
      u8 *ac_name = 0;
      u8 *service_name = 0;

      if (event->ac_name_len)
	ac_name = format (0, "%.*s%s", event->ac_name_len, event->ac_name,
			  event->ac_name_truncated ? "..." : "");
      else
	ac_name = format (0, "<none>");

      if (event->service_name_len)
	service_name = format (0, "%.*s%s", event->service_name_len, event->service_name,
			       event->service_name_truncated ? "..." : "");
      else
	service_name = format (0, "<none>");

      if (show_sw_if_index)
	vlib_cli_output (
	  vm,
	  "%s  age %.2fs %U sw-if-index %u client-state %U peer %U session-id %u disposition %U "
	  "match %U score %u candidates %u top %U x%u score %u host-uniq %U service-name %v "
	  "ac-name %v cookie-len %u error-tag 0x%04x parse-error %u",
	  prefix, now - event->event_time, format_pppoe_packet_code_name, event->code,
	  event->sw_if_index, format_pppoeclient_control_client_state, event->client_state,
	  format_ethernet_address, event->peer_mac, event->session_id,
	  format_pppoeclient_control_disposition, event->disposition,
	  format_pppoeclient_control_match_reason, event->match_reason, event->match_score,
	  event->candidate_count, format_pppoeclient_control_match_reason, event->top_match_reason,
	  event->top_match_count, event->top_match_score, format_pppoeclient_control_host_uniq,
	  event->host_uniq, event->host_uniq_present, service_name, ac_name, event->cookie_len,
	  event->error_tag_type, event->parse_error);
      else
	vlib_cli_output (
	  vm,
	  "%s  age %.2fs %U client-state %U peer %U session-id %u disposition %U match %U score "
	  "%u candidates %u top %U x%u score %u host-uniq %U service-name %v ac-name %v "
	  "cookie-len %u error-tag 0x%04x parse-error %u",
	  prefix, now - event->event_time, format_pppoe_packet_code_name, event->code,
	  format_pppoeclient_control_client_state, event->client_state, format_ethernet_address,
	  event->peer_mac, event->session_id, format_pppoeclient_control_disposition,
	  event->disposition, format_pppoeclient_control_match_reason, event->match_reason,
	  event->match_score, event->candidate_count, format_pppoeclient_control_match_reason,
	  event->top_match_reason, event->top_match_count, event->top_match_score,
	  format_pppoeclient_control_host_uniq, event->host_uniq, event->host_uniq_present,
	  service_name, ac_name, event->cookie_len, event->error_tag_type, event->parse_error);

      if (event->raw_tags_len)
	vlib_cli_output (vm, "%s    raw-tags %U%s", prefix, format_hex_bytes, event->raw_tags,
			 event->raw_tags_len, event->raw_tags_truncated ? " ..." : "");
      vec_free (ac_name);
      vec_free (service_name);
    }
}

static void
pppoeclient_record_control_event (pppoeclient_t *c, u8 code, u16 session_id, const u8 *peer_mac,
				  pppoeclient_control_event_t *summary)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_control_event_t *event;
  u8 index;

  if (!c->control_history)
    vec_validate (c->control_history, PPPOECLIENT_CONTROL_HISTORY_LEN - 1);

  index = c->control_history_next % PPPOECLIENT_CONTROL_HISTORY_LEN;
  event = &c->control_history[index];
  clib_memset (event, 0, sizeof (*event));

  event->sw_if_index = c->sw_if_index;
  event->event_time = vlib_time_now (pem->vlib_main);
  event->code = code;
  event->session_id = session_id;
  if (peer_mac)
    clib_memcpy (event->peer_mac, peer_mac, sizeof (event->peer_mac));
  if (summary)
    pppoeclient_control_event_copy_summary (event, summary);
  /* The caller's summary is zero-initialized for fields it doesn't set
   * (e.g. the malformed-discovery path), so assign client_state after the
   * copy so that a live client's actual state wins over a summary default. */
  event->client_state = pppoeclient_control_client_state_from_client_state (c->state);

  c->control_history_next = (index + 1) % PPPOECLIENT_CONTROL_HISTORY_LEN;
  if (c->control_history_count < PPPOECLIENT_CONTROL_HISTORY_LEN)
    c->control_history_count++;
}

static void
pppoeclient_record_orphan_control_event (pppoeclient_main_t *pem, u32 sw_if_index, u8 code,
					 u16 session_id, const u8 *peer_mac,
					 pppoeclient_control_event_t *summary)
{
  pppoeclient_control_event_t *event;
  u8 index;

  index = pem->orphan_control_history_next % PPPOECLIENT_CONTROL_HISTORY_LEN;
  event = &pem->orphan_control_history[index];
  clib_memset (event, 0, sizeof (*event));

  event->sw_if_index = sw_if_index;
  event->event_time = vlib_time_now (pem->vlib_main);
  event->code = code;
  event->session_id = session_id;
  if (peer_mac)
    clib_memcpy (event->peer_mac, peer_mac, sizeof (event->peer_mac));
  if (summary)
    pppoeclient_control_event_copy_summary (event, summary);
  /* Orphan events have no owning client; pin client_state to UNKNOWN after
   * copy_summary so a stray non-zero value in the caller's summary cannot
   * mislabel it (symmetric with the client-bound path above). */
  event->client_state = PPPOECLIENT_CONTROL_CLIENT_STATE_UNKNOWN;

  /* disposition classifies packet fate along the ownership axis and is pinned
   * to ORPHAN here on purpose.  Malformedness is an orthogonal property that
   * the caller conveys via event_summary->parse_error (copied above) and that
   * "parse-errors-only" filters on independently, so a malformed orphan shows
   * up under both "disposition orphan" and "parse-errors-only" without losing
   * either axis.  Do not replace this with the caller's disposition; that
   * would make ERROR win for malformed discovery orphans and hide them from
   * the ORPHAN filter. */
  event->disposition = PPPOECLIENT_CONTROL_DISPOSITION_ORPHAN;

  pem->orphan_control_history_next = (index + 1) % PPPOECLIENT_CONTROL_HISTORY_LEN;
  if (pem->orphan_control_history_count < PPPOECLIENT_CONTROL_HISTORY_LEN)
    pem->orphan_control_history_count++;
}

static void
pppoeclient_update_latest_control_disposition (pppoeclient_t *c,
					       pppoeclient_control_disposition_t disposition)
{
  pppoeclient_control_event_t *event;
  u8 index;

  if (c == 0 || c->control_history_count == 0)
    return;

  index = (c->control_history_next + PPPOECLIENT_CONTROL_HISTORY_LEN - 1) %
	  PPPOECLIENT_CONTROL_HISTORY_LEN;
  event = &c->control_history[index];
  event->disposition = disposition;
}

static pppoeclient_t *
pppoeclient_find_unique_candidate (pppoeclient_main_t *pem, u32 sw_if_index,
				   pppoeclient_state_t expected_state, const u8 *peer_mac)
{
  pppoeclient_t *candidate = 0;
  pppoeclient_t *it;

  pool_foreach (it, pem->clients)
    {
      if (it->sw_if_index != sw_if_index || it->state != expected_state)
	continue;
      if (peer_mac && clib_memcmp (it->ac_mac_address, peer_mac, sizeof (it->ac_mac_address)) != 0)
	continue;

      if (candidate)
	return 0;

      candidate = it;
    }

  return candidate;
}

static_always_inline ethernet_header_t *
pppoeclient_get_rx_eth_header (vlib_buffer_t *b)
{
  i16 l2_off = vnet_buffer (b)->l2_hdr_offset;
  word end_off = (word) b->current_data + (word) b->current_length;

  if (PREDICT_FALSE (l2_off < -VLIB_BUFFER_PRE_DATA_SIZE ||
		     (word) l2_off + (word) sizeof (ethernet_header_t) > end_off))
    return 0;

  return (ethernet_header_t *) (b->data + l2_off);
}

static void
pppoeclient_record_malformed_discovery_event (pppoeclient_main_t *pem, u8 packet_code,
					      u32 sw_if_index, pppoe_header_t *pppoe,
					      u32 avail_payload_len, vlib_buffer_t *b)
{
  pppoeclient_control_event_t event_summary;
  pppoeclient_t *malformed_client = 0;
  ethernet_header_t *eth_hdr;
  const u8 *peer_mac = 0;
  pppoeclient_state_t expected_state =
    (packet_code == PPPOE_PADO) ? PPPOE_CLIENT_DISCOVERY : PPPOE_CLIENT_REQUEST;

  clib_memset (&event_summary, 0, sizeof (event_summary));
  event_summary.disposition = PPPOECLIENT_CONTROL_DISPOSITION_ERROR;
  event_summary.parse_error = 1;
  pppoeclient_control_event_capture_raw_tags (&event_summary, pppoe, avail_payload_len);

  eth_hdr = pppoeclient_get_rx_eth_header (b);
  if (eth_hdr)
    peer_mac = eth_hdr->src_address;

  if (packet_code == PPPOE_PADS && peer_mac)
    malformed_client =
      pppoeclient_find_unique_candidate (pem, sw_if_index, expected_state, peer_mac);

  if (malformed_client == 0)
    malformed_client = pppoeclient_find_unique_candidate (pem, sw_if_index, expected_state, 0);

  if (malformed_client)
    {
      pppoeclient_record_control_event (malformed_client, packet_code,
					clib_net_to_host_u16 (pppoe->session_id), peer_mac,
					&event_summary);
      return;
    }

  pppoeclient_record_orphan_control_event (pem, sw_if_index, packet_code,
					   clib_net_to_host_u16 (pppoe->session_id), peer_mac,
					   &event_summary);
}

static int
pppoeclient_parse_and_record_client_control_event (pppoeclient_t *c, u8 packet_code,
						   pppoe_header_t *pppoe, u32 avail_payload_len,
						   vlib_buffer_t *b,
						   pppoeclient_control_event_t *event_summary,
						   ethernet_header_t **eth_hdr)
{
  int parse_result;
  u16 session_id = (packet_code == PPPOE_PADO) ? 0 : clib_net_to_host_u16 (pppoe->session_id);
  pppoeclient_control_event_t preserved = { 0 };
  const u8 *peer_mac = 0;

  if (event_summary)
    {
      preserved.disposition = event_summary->disposition;
      preserved.match_reason = event_summary->match_reason;
      preserved.match_score = event_summary->match_score;
      preserved.candidate_count = event_summary->candidate_count;
      preserved.top_match_count = event_summary->top_match_count;
      preserved.top_match_reason = event_summary->top_match_reason;
      preserved.top_match_score = event_summary->top_match_score;
    }

  clib_memset (event_summary, 0, sizeof (*event_summary));
  event_summary->disposition = preserved.disposition;
  event_summary->match_reason = preserved.match_reason;
  event_summary->match_score = preserved.match_score;
  event_summary->candidate_count = preserved.candidate_count;
  event_summary->top_match_count = preserved.top_match_count;
  event_summary->top_match_reason = preserved.top_match_reason;
  event_summary->top_match_score = preserved.top_match_score;
  pppoeclient_control_event_capture_raw_tags (event_summary, pppoe, avail_payload_len);
  parse_result =
    parse_pppoe_packet (pppoe, avail_payload_len, parse_control_event_tags, event_summary);
  *eth_hdr = pppoeclient_get_rx_eth_header (b);
  if (*eth_hdr)
    peer_mac = (*eth_hdr)->src_address;

  if (parse_result < 0)
    {
      event_summary->parse_error = 1;
      pppoeclient_record_control_event (c, packet_code, session_id, peer_mac, event_summary);
      return parse_result;
    }

  pppoeclient_record_control_event (c, packet_code, session_id, peer_mac, event_summary);
  return 0;
}

static void
pppoeclient_learn_vlan_from_buffer (pppoeclient_t *c, vlib_buffer_t *b)
{
  pppoeclient_l2_tags_t rx_tags = { 0 };
  i16 l2_off = vnet_buffer (b)->l2_hdr_offset;
  i16 saved_data = b->current_data;
  u16 saved_len = b->current_length;
  word end_off = (word) saved_data + (word) saved_len;

  if (!pppoeclient_is_wildcard_client (c))
    return;
  if (PREDICT_FALSE (l2_off < -VLIB_BUFFER_PRE_DATA_SIZE ||
		     (word) l2_off + (word) sizeof (ethernet_header_t) > end_off))
    return;

  b->current_data = l2_off;
  b->current_length = (u16) (end_off - (word) l2_off);
  (void) pppoeclient_get_l2_info (b, 0, 0, 0, 0, &rx_tags);
  b->current_data = saved_data;
  b->current_length = saved_len;

  c->session_vlan.n_tags = rx_tags.n_tags;
  c->session_vlan.dot1ad = rx_tags.dot1ad;
  c->session_vlan.outer_vlan_id = rx_tags.outer_vlan_id;
  c->session_vlan.inner_vlan_id = rx_tags.inner_vlan_id;
  c->session_vlan.valid = 1;
}

static u16
pppoeclient_rx_l2_len_from_buffer (vnet_main_t *vnm, const pppoeclient_t *c, vlib_buffer_t *b)
{
  pppoeclient_l2_tags_t rx_tags = { 0 };
  i16 l2_off = vnet_buffer (b)->l2_hdr_offset;
  i16 saved_data = b->current_data;
  u16 saved_len = b->current_length;
  word end_off = (word) saved_data + (word) saved_len;

  if (!pppoeclient_is_wildcard_client (c))
    return pppoeclient_get_client_tx_l2_len (vnm, c);

  if (PREDICT_FALSE (l2_off < -VLIB_BUFFER_PRE_DATA_SIZE ||
		     (word) l2_off + (word) sizeof (ethernet_header_t) > end_off))
    return pppoeclient_get_client_tx_l2_len (vnm, c);

  b->current_data = l2_off;
  b->current_length = (u16) (end_off - (word) l2_off);
  (void) pppoeclient_get_l2_info (b, 0, 0, 0, 0, &rx_tags);
  b->current_data = saved_data;
  b->current_length = saved_len;

  return (u16) (sizeof (ethernet_header_t) + rx_tags.n_tags * sizeof (ethernet_vlan_header_t));
}

/* Return a multiplier in [1 - fraction, 1 + fraction] using the plugin RNG.
 * fraction <= 0 disables jitter (returns 1.0 exactly). Larger than 0.5 is
 * clamped because a factor <= 0 would cause instant retry. */
f64
pppoeclient_backoff_jitter_factor (f64 fraction, u32 *seed)
{
  f64 r;

  if (fraction <= 0.0)
    return 1.0;
  if (fraction > 0.5)
    fraction = 0.5;

  r = ((f64) random_u32 (seed) / (f64) 0xffffffffu) * 2.0 - 1.0;
  return 1.0 + r * fraction;
}

int
consume_pppoe_discovery_pkt (u32 bi, vlib_buffer_t *b, pppoe_header_t *pppoe, u32 pppoe_total_len)
{
  pppoeclient_main_t *pem = &pppoeclient_main;
  pppoeclient_t *c;
  f64 now = vlib_time_now (pem->vlib_main);
  u32 sw_if_index = ~0;
  u32 host_uniq = 0;
  pppoeclient_result_t result;
  u8 packet_code;
  ethernet_header_t *eth_hdr = 0;
  uword client_id = ~0;
  int parse_result;
  u32 avail_payload_len;
  pppoeclient_control_event_t event_summary = { 0 };
  pppoeclient_parsed_tags_t parsed_tags = { 0 };

  (void) bi;
  if (PREDICT_FALSE (!pem->lazy_initialized))
    return PPPOECLIENT_ERROR_NO_SUCH_CLIENT;

  avail_payload_len =
    (pppoe_total_len >= sizeof (*pppoe)) ? (pppoe_total_len - (u32) sizeof (*pppoe)) : 0;

  eth_hdr = pppoeclient_get_rx_eth_header (b);
  if (PREDICT_FALSE (eth_hdr == 0))
    return PPPOECLIENT_ERROR_BAD_VER_TYPE;

  {
    vnet_hw_interface_t *sup_hw =
      vnet_get_sup_hw_interface (pem->vnet_main, vnet_buffer (b)->sw_if_index[VLIB_RX]);

    if (PREDICT_FALSE (sup_hw && clib_memcmp (eth_hdr->dst_address, sup_hw->hw_address, 6) != 0))
      return PPPOECLIENT_ERROR_BAD_VER_TYPE;
  }

  /* for pado/pads we locate client through sw_if_index+host_uniq.
   * for padt we locate the established session through ingress if + AC MAC + session id. */
  packet_code = pppoe->code;
  switch (pppoe->code)
    {
    case PPPOE_PADO:
    case PPPOE_PADS: /* for pads, we still have to lookup client by sw_if_index and host_uniq. */
      sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
      parse_result = parse_pppoe_packet (pppoe, avail_payload_len, parse_for_host_uniq, &host_uniq);
      if (parse_result < 0)
	{
	  pppoeclient_record_malformed_discovery_event (pem, packet_code, sw_if_index, pppoe,
							avail_payload_len, b);
	  return PPPOECLIENT_ERROR_MALFORMED_TAGS;
	}
      pppoeclient_lookup_1 (&pem->client_table, sw_if_index, host_uniq, &result);
      if (PREDICT_FALSE (result.fields.client_index == ~0))
	{
	  /* Some BAS implementations (common in China) do not echo the
	   * Host-Uniq tag in PADO/PADS.  When host_uniq is 0 (meaning
	   * the tag was absent or unparseable), fall back to a linear
	   * scan: find the single client on this interface that is in
	   * the expected state for the incoming packet type.
	   *   - PADO -> client should be in DISCOVERY
	   *   - PADS -> client should be in REQUEST
	   * If multiple candidates exist we bail out to avoid misrouting.
	   */
	  if (host_uniq == 0)
	    {
	      pppoeclient_fallback_selection_t selection;
	      pppoeclient_parsed_tags_t candidate_tags = { .silent = 1 };

	      clib_memset (&event_summary, 0, sizeof (event_summary));
	      pppoeclient_control_event_capture_raw_tags (&event_summary, pppoe, avail_payload_len);
	      parse_result = parse_pppoe_packet (pppoe, avail_payload_len, parse_control_event_tags,
						 &event_summary);
	      if (parse_result < 0)
		{
		  pppoeclient_record_malformed_discovery_event (pem, packet_code, sw_if_index,
								pppoe, avail_payload_len, b);
		  return PPPOECLIENT_ERROR_MALFORMED_TAGS;
		}
	      (void) parse_pppoe_packet (pppoe, avail_payload_len, parse_discovery_tag_views,
					 &candidate_tags);

	      c = pppoeclient_select_hostuniqless_candidate (
		pem, pppoe->code, sw_if_index,
		(pppoe->code == PPPOE_PADS) ? eth_hdr->src_address : 0, &candidate_tags,
		&selection);
	      pppoeclient_parsed_tags_free (&candidate_tags);

	      pppoeclient_fill_fallback_selection_summary (&event_summary, &selection);

	      if (c)
		{
		  event_summary.match_reason = selection.selected_reason;
		  event_summary.match_score = selection.selected_score;
		  result.fields.client_index = c - pem->clients;
		  break;
		}

	      pppoeclient_record_orphan_control_event (pem, sw_if_index, packet_code,
						       clib_net_to_host_u16 (pppoe->session_id),
						       eth_hdr->src_address, &event_summary);
	    }

	  return PPPOECLIENT_ERROR_NO_SUCH_CLIENT;
	}

      /* client may be freed by interface type change */
      if (pool_is_free_index (pem->clients, result.fields.client_index))
	{
	  return PPPOECLIENT_ERROR_NO_SUCH_CLIENT;
	}

      c = pool_elt_at_index (pem->clients, result.fields.client_index);
      pppoeclient_fill_direct_match_summary (&event_summary, PPPOECLIENT_CONTROL_MATCH_HOST_UNIQ);
      break;
    case PPPOE_PADT:
      pppoeclient_lookup_session_1 (vnet_buffer (b)->sw_if_index[VLIB_RX], eth_hdr->src_address,
				    clib_net_to_host_u16 (pppoe->session_id), &result);
      if (result.fields.client_index == ~0)
	{
	  clib_memset (&event_summary, 0, sizeof (event_summary));
	  pppoeclient_record_orphan_control_event (
	    pem, vnet_buffer (b)->sw_if_index[VLIB_RX], packet_code,
	    clib_net_to_host_u16 (pppoe->session_id), eth_hdr->src_address, &event_summary);
	  return PPPOECLIENT_ERROR_NO_SUCH_SESSION;
	}

      /* client may be freed by interface type change */
      if (pool_is_free_index (pem->clients, result.fields.client_index))
	{
	  return PPPOECLIENT_ERROR_NO_SUCH_SESSION;
	}

      c = pool_elt_at_index (pem->clients, result.fields.client_index);
      clib_memset (&event_summary, 0, sizeof (event_summary));
      pppoeclient_fill_direct_match_summary (&event_summary, PPPOECLIENT_CONTROL_MATCH_SESSION);
      break;
    default:
      return PPPOECLIENT_ERROR_BAD_CODE_IN_DISCOVERY;
    }

  switch (c->state)
    {
    case PPPOE_CLIENT_DISCOVERY:
      /* A stopped client ignores discovery packets until an explicit
       * open/restart; otherwise a late PADO would clear the park and redial
       * behind the operator's back. */
      if (c->admin_stopped)
	break;

      if (packet_code != PPPOE_PADO)
	{
	  /* Never postpone an already-future deadline: a spoofed
	   * PADS/PADT stream would otherwise keep re-arming the cooldown
	   * and starve the dialer indefinitely. */
	  if (c->next_transmit <= now)
	    {
	      c->next_transmit = now + PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN;
	      pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY,
				    (u32) (c - pem->clients), PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN);
	    }
	  break;
	}

      parse_result = pppoeclient_parse_and_record_client_control_event (
	c, packet_code, pppoe, avail_payload_len, b, &event_summary, &eth_hdr);
      if (parse_result < 0 || PREDICT_FALSE (eth_hdr == 0))
	return PPPOECLIENT_ERROR_MALFORMED_TAGS;

      clib_memset (&parsed_tags, 0, sizeof (parsed_tags));
      parse_result =
	parse_pppoe_packet (pppoe, avail_payload_len, parse_discovery_tag_views, &parsed_tags);
      if (parse_result < 0)
	{
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  return PPPOECLIENT_ERROR_MALFORMED_TAGS;
	}

      /* Drop PADO that carried an error tag (RFC 2516 section 5.4) */
      if (parsed_tags.discovery_error)
	{
	  c->discovery_error = parsed_tags.discovery_error;
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  pppoeclient_update_latest_control_disposition (c, PPPOECLIENT_CONTROL_DISPOSITION_ERROR);
	  return c->discovery_error;
	}

      if (vec_len (c->ac_name_filter) > 0 && !pppoeclient_ac_name_compatible (c, &parsed_tags))
	{
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  pppoeclient_update_latest_control_disposition (c,
							 PPPOECLIENT_CONTROL_DISPOSITION_IGNORED);
	  break;
	}

      if (vec_len (c->service_name) > 0 &&
	  !pppoeclient_service_name_compatible (c, &parsed_tags, 0 /* is_pads */))
	{
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  pppoeclient_update_latest_control_disposition (c,
							 PPPOECLIENT_CONTROL_DISPOSITION_IGNORED);
	  break;
	}

      /* Reject PADO whose echoed Cookie + Relay-Session-Id cannot fit into a
       * single PADR buffer, so REQUEST cannot spin on permanent encode errors. */
      {
	u16 req_payload = pppoeclient_requested_max_payload (pem->vnet_main, c);
	u16 offer_max_payload = 0;
	u16 pado_cookie_len = parsed_tags.has_cookie ? parsed_tags.cookie_len : 0;
	u16 pado_relay_len =
	  parsed_tags.has_relay_session_id ? parsed_tags.relay_session_id_len : 0;
	u32 padr_len;

	if (req_payload > PPPOECLIENT_MTU_DEFAULT && parsed_tags.has_max_payload &&
	    parsed_tags.max_payload > PPPOECLIENT_MTU_DEFAULT)
	  offer_max_payload = clib_min (parsed_tags.max_payload, req_payload);

	u16 rx_l2_len = pppoeclient_rx_l2_len_from_buffer (pem->vnet_main, c, b);
	padr_len = pppoeclient_padr_encoded_len (rx_l2_len, c, pado_cookie_len, pado_relay_len,
						 offer_max_payload);
	if (PREDICT_FALSE (padr_len > vlib_buffer_get_default_data_size (pem->vlib_main)))
	  {
	    vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class,
		      "PADO cookie/relay too large for PADR (%u > %u), rejecting offer", padr_len,
		      vlib_buffer_get_default_data_size (pem->vlib_main));
	    pppoeclient_parsed_tags_free (&parsed_tags);
	    pppoeclient_update_latest_control_disposition (c,
							   PPPOECLIENT_CONTROL_DISPOSITION_ERROR);
	    return PPPOECLIENT_ERROR_BAD_LENGTH;
	  }

	/* Commit PADO tags only after passing all admission filters. */
	c->discovery_error = 0;
	c->negotiated_max_payload = offer_max_payload;
      }

      if (c->cookie_value)
	clib_memset (c->cookie_value, 0, vec_len (c->cookie_value));
      vec_reset_length (c->cookie_value);
      if (parsed_tags.has_cookie && parsed_tags.cookie_len > 0)
	{
	  vec_validate (c->cookie_value, parsed_tags.cookie_len - 1);
	  clib_memcpy (c->cookie_value, parsed_tags.cookie, parsed_tags.cookie_len);
	}

      if (c->relay_session_id)
	clib_memset (c->relay_session_id, 0, vec_len (c->relay_session_id));
      vec_reset_length (c->relay_session_id);
      if (parsed_tags.has_relay_session_id && parsed_tags.relay_session_id_len > 0)
	{
	  vec_validate (c->relay_session_id, parsed_tags.relay_session_id_len - 1);
	  clib_memcpy (c->relay_session_id, parsed_tags.relay_session_id,
		       parsed_tags.relay_session_id_len);
	}

      vec_free (c->ac_name);
      if (parsed_tags.has_ac_name && parsed_tags.ac_name_len > 0)
	{
	  vec_validate (c->ac_name, parsed_tags.ac_name_len - 1);
	  clib_memcpy (c->ac_name, parsed_tags.ac_name, parsed_tags.ac_name_len);
	}
      pppoeclient_parsed_tags_free (&parsed_tags);

      /* Record the selected AC MAC address and learned VLAN (for wildcard
       * sub-interfaces) so PADR/session frames use the exact AC and VLAN. */
      clib_memcpy (c->ac_mac_address, eth_hdr->src_address, 6);
      pppoeclient_learn_vlan_from_buffer (c, b);

      __atomic_store_n (&c->state, PPPOE_CLIENT_REQUEST, __ATOMIC_RELEASE);
      pppoeclient_tw_stop (&c->discovery_timer_handle);
      c->retry_count = 0;
      c->next_transmit = 0; /* send immediately. */
      /* Poke the client process, which will send the request */
      client_id = c - pem->clients;
      pppoeclient_wakeup (client_id);
      pppoeclient_update_latest_control_disposition (c, PPPOECLIENT_CONTROL_DISPOSITION_ACCEPTED);
      break;
    case PPPOE_CLIENT_REQUEST:
      if (packet_code == PPPOE_PADO)
	{
	  if (clib_memcmp (eth_hdr->src_address, c->ac_mac_address, sizeof (c->ac_mac_address)) ==
	      0)
	    break;

	  parse_result = pppoeclient_parse_and_record_client_control_event (
	    c, packet_code, pppoe, avail_payload_len, b, &event_summary, &eth_hdr);
	  if (parse_result < 0)
	    return PPPOECLIENT_ERROR_MALFORMED_TAGS;
	  pppoeclient_update_latest_control_disposition (c,
							 PPPOECLIENT_CONTROL_DISPOSITION_IGNORED);
	  return PPPOECLIENT_ERROR_REQUEST_UNSELECTED_AC_PADO;
	}

      if (packet_code != PPPOE_PADS)
	{
	  if (c->next_transmit <= now)
	    {
	      c->next_transmit = now + PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN;
	      pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY,
				    (u32) (c - pem->clients), PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN);
	    }
	  break;
	}

      parse_result = pppoeclient_parse_and_record_client_control_event (
	c, packet_code, pppoe, avail_payload_len, b, &event_summary, &eth_hdr);
      if (parse_result < 0 || PREDICT_FALSE (eth_hdr == 0))
	return PPPOECLIENT_ERROR_MALFORMED_TAGS;

      /*
       * REQUEST is bound to the AC selected from the accepted PADO. Ignore a
       * PADS that arrives from a different source MAC so a stray offer cannot
       * complete the session for the wrong AC.
       */
      if (clib_memcmp (eth_hdr->src_address, c->ac_mac_address, sizeof (c->ac_mac_address)) != 0)
	{
	  pppoeclient_update_latest_control_disposition (c,
							 PPPOECLIENT_CONTROL_DISPOSITION_IGNORED);
	  break;
	}

      clib_memset (&parsed_tags, 0, sizeof (parsed_tags));
      parse_result =
	parse_pppoe_packet (pppoe, avail_payload_len, parse_discovery_tag_views, &parsed_tags);
      if (parse_result < 0)
	{
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  return PPPOECLIENT_ERROR_MALFORMED_TAGS;
	}

      /* RFC 2516 section 6.1.1 (0x0104): verify AC-Cookie against the full
       * un-truncated wire tag when present in PADS. */
      if (parsed_tags.has_cookie && parsed_tags.cookie_len > 0 &&
	  (vec_len (c->cookie_value) != parsed_tags.cookie_len ||
	   clib_memcmp (c->cookie_value, parsed_tags.cookie, parsed_tags.cookie_len) != 0))
	{
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  pppoeclient_update_latest_control_disposition (c,
							 PPPOECLIENT_CONTROL_DISPOSITION_IGNORED);
	  break;
	}

      /* Check for error tags in PADS BEFORE requiring Service-Name (RFC 2516
       * section 5.4: error PADS carries an error tag and need not echo
       * Service-Name). */
      if (parsed_tags.discovery_error)
	{
	  c->discovery_error = parsed_tags.discovery_error;
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  pppoeclient_reset_request_offer (c);
	  pppoeclient_update_latest_control_disposition (c, PPPOECLIENT_CONTROL_DISPOSITION_ERROR);
	  __atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
	  c->retry_count = 0;
	  if (c->next_transmit <= now)
	    c->next_transmit = now + PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN;
	  pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY,
				(u32) (c - pem->clients),
				clib_max (pem->tw.timer_interval, c->next_transmit - now));
	  return c->discovery_error;
	}

      if (!pppoeclient_service_name_compatible (c, &parsed_tags, 1 /* is_pads */))
	{
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  pppoeclient_update_latest_control_disposition (c,
							 PPPOECLIENT_CONTROL_DISPOSITION_IGNORED);
	  break;
	}

      c->session_id = clib_net_to_host_u16 (pppoe->session_id);
      /* RFC 2516 says session id MUST NOT be zero or 0xFFFF. */
      if (c->session_id == 0 || c->session_id == 0xFFFF)
	{
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  pppoeclient_update_latest_control_disposition (c, PPPOECLIENT_CONTROL_DISPOSITION_ERROR);
	  c->session_id = 0;
	  if (c->next_transmit <= now)
	    c->next_transmit = now + PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN;
	  pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY,
				(u32) (c - pem->clients),
				clib_max (pem->tw.timer_interval, c->next_transmit - now));
	  return PPPOECLIENT_ERROR_INVALID_SESSION_ID;
	}

      pppoeclient_lookup_session_1 (c->sw_if_index, c->ac_mac_address, c->session_id, &result);
      if (PREDICT_FALSE (result.fields.client_index != ~0))
	{
	  pppoeclient_parsed_tags_free (&parsed_tags);
	  pppoeclient_update_latest_control_disposition (c, PPPOECLIENT_CONTROL_DISPOSITION_ERROR);
	  c->session_id = 0;
	  __atomic_store_n (&c->state, PPPOE_CLIENT_REQUEST, __ATOMIC_RELEASE);
	  pppoeclient_tw_stop (&c->discovery_timer_handle);
	  c->retry_count = 0;
	  c->next_transmit = 0; /* send immediately. */
	  pppoeclient_wakeup (c - pem->clients);
	  return PPPOECLIENT_ERROR_SESSION_ID_COLLISION;
	}

      c->discovery_error = 0;
      if (parsed_tags.has_ac_name && parsed_tags.ac_name_len > 0)
	{
	  vec_free (c->ac_name);
	  vec_validate (c->ac_name, parsed_tags.ac_name_len - 1);
	  clib_memcpy (c->ac_name, parsed_tags.ac_name, parsed_tags.ac_name_len);
	}

      /* RFC 4638: confirm PPP-Max-Payload > 1492 only when requested, offered
       * by PADO, echoed by PADS, and supported by the underlying access link. */
      u16 session_max_payload;
      {
	u32 carrier_max = pppoeclient_access_max_ppp_payload (pem->vnet_main, c);
	u16 req_payload = pppoeclient_requested_max_payload (pem->vnet_main, c);

	if (carrier_max < PPP_MIN_MRU)
	  {
	    vlib_log (VLIB_LOG_LEVEL_WARNING, pppoeclient_log_class,
		      "access interface MTU too small for PPPoE on sw_if_index %u, rejecting PADS",
		      c->sw_if_index);
	    pppoeclient_parsed_tags_free (&parsed_tags);
	    (void) send_pppoe_pkt (pem, c, PPPOE_PADT, c->session_id, 0 /* is_broadcast */);
	    c->session_id = 0;
	    pppoeclient_reset_request_offer (c);
	    pppoeclient_update_latest_control_disposition (c,
							   PPPOECLIENT_CONTROL_DISPOSITION_ERROR);
	    __atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
	    c->retry_count = 0;
	    if (c->next_transmit <= now)
	      c->next_transmit = now + PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN;
	    pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY,
				  (u32) (c - pem->clients),
				  clib_max (pem->tw.timer_interval, c->next_transmit - now));
	    return PPPOECLIENT_ERROR_BAD_LENGTH;
	  }

	session_max_payload = (u16) clib_min ((u32) PPPOECLIENT_MTU_DEFAULT, carrier_max);
	if (req_payload > PPPOECLIENT_MTU_DEFAULT &&
	    c->negotiated_max_payload > PPPOECLIENT_MTU_DEFAULT && parsed_tags.has_max_payload &&
	    parsed_tags.max_payload > PPPOECLIENT_MTU_DEFAULT)
	  {
	    u16 confirmed =
	      clib_min (parsed_tags.max_payload, clib_min (c->negotiated_max_payload, req_payload));
	    if (confirmed > PPPOECLIENT_MTU_DEFAULT)
	      session_max_payload = confirmed;
	  }
	c->negotiated_max_payload =
	  (session_max_payload > PPPOECLIENT_MTU_DEFAULT) ? session_max_payload : 0;
      }
      pppoeclient_parsed_tags_free (&parsed_tags);

      /* Build session_vlan and L2 template BEFORE publishing SESSION state
       * and inserting into session_table so workers never observe a zero MAC. */
      pppoeclient_learn_vlan_from_buffer (c, b);
      pppoeclient_update_tx_l2_template (c);

      result.fields.client_index = c - pem->clients;
      if (PREDICT_FALSE (pppoeclient_update_session_1 (c->sw_if_index, c->ac_mac_address,
						       c->session_id, &result) != 0))
	{
	  (void) send_pppoe_pkt (pem, c, PPPOE_PADT, c->session_id, 0 /* is_broadcast */);
	  c->session_id = 0;
	  pppoeclient_reset_request_offer (c);
	  pppoeclient_update_latest_control_disposition (c, PPPOECLIENT_CONTROL_DISPOSITION_ERROR);
	  __atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
	  c->retry_count = 0;
	  if (c->next_transmit <= now)
	    c->next_transmit = now + PPPOECLIENT_UNEXPECTED_PKT_COOLDOWN;
	  pppoeclient_tw_start (&c->discovery_timer_handle, PPPOE_TW_KIND_DISCOVERY,
				(u32) (c - pem->clients),
				clib_max (pem->tw.timer_interval, c->next_transmit - now));
	  return PPPOECLIENT_ERROR_NO_SUCH_SESSION;
	}

      __atomic_store_n (&c->session_max_payload, session_max_payload, __ATOMIC_RELEASE);
      {
	u32 init_tx_mtu =
	  (c->mtu > 0) ? clib_min ((u32) session_max_payload, c->mtu) : (u32) session_max_payload;
	__atomic_store_n (&c->effective_tx_mtu, (u16) init_tx_mtu, __ATOMIC_RELEASE);
      }
      c->session_start_time = now;
      c->discovery_start_time = 0;
      c->pending_disconnect_reason = PPPOECLIENT_DISCONNECT_NONE;
      c->next_transmit = PPPOECLIENT_NEXT_TRANSMIT_PARKED;
      pppoeclient_tw_stop (&c->discovery_timer_handle);
      __atomic_store_n (&c->state, PPPOE_CLIENT_SESSION, __ATOMIC_RELEASE);

      pppoeclient_save_session_to_file (c);
      pppoeclient_update_latest_control_disposition (c, PPPOECLIENT_CONTROL_DISPOSITION_ACCEPTED);
      /* Apply session PPPoE payload cap (1492 default or RFC 4638) before LCP starts. */
      pppox_set_max_payload (c->pppox_sw_if_index, session_max_payload);
      /* notify pppoe session up. */
      pppox_lower_up (c->pppox_sw_if_index);
      break;

    case PPPOE_CLIENT_SESSION:
      if (pppoe->code != PPPOE_PADT)
	{
	  break;
	}
      pppoeclient_record_control_event (c, packet_code, clib_net_to_host_u16 (pppoe->session_id),
					eth_hdr->src_address, &event_summary);
      pppoeclient_update_latest_control_disposition (c, PPPOECLIENT_CONTROL_DISPOSITION_ACCEPTED);
      {
	f64 cooldown =
	  pppoeclient_effective_cooldown (c) *
	  pppoeclient_backoff_jitter_factor (pem->auth_backoff_jitter_fraction, &pem->rng_seed);

	c->last_disconnect_reason = PPPOECLIENT_DISCONNECT_PADT;
	c->total_reconnects++;
	/* Pre-arm DISCOVERY + cooldown so synchronous pppox cleanup_callback
	 * inside pppoeclient_lower_ppp() does not re-enter as PPP_DEAD. */
	__atomic_store_n (&c->state, PPPOE_CLIENT_DISCOVERY, __ATOMIC_RELEASE);
	c->next_transmit = now + cooldown;
	pppoeclient_lower_ppp (c);
	pppoeclient_teardown_session (c, 0 /* send_padt */);
	pppoeclient_schedule_discovery (c, now + cooldown);
      }
      return PPPOECLIENT_ERROR_PADT_RECEIVED;
    default:
      break;
    }

  return 0;
}
