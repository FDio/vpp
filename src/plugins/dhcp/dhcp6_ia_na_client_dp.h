/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2018 Cisco and/or its affiliates.
 */

#ifndef included_vnet_dhcp6_client_dp_h
#define included_vnet_dhcp6_client_dp_h

#include <stdbool.h>

#include <dhcp/dhcp6_client_common_dp.h>

typedef struct
{
  u32 preferred_lt;
  u32 valid_lt;
  ip6_address_t address;
} dhcp6_send_client_message_params_address_t;

typedef struct
{
  u32 sw_if_index;
  u32 server_index;
  u32 irt;
  u32 mrt;
  u32 mrc;
  u32 mrd;
  u8 msg_type;
  u32 T1;
  u32 T2;
  dhcp6_send_client_message_params_address_t *addresses;
} dhcp6_send_client_message_params_t;

typedef struct
{
  u8 entry_valid;
  u8 keep_sending_client_message; /* when true then next fields are valid */
  u8 missing_lladdr_warned;
  dhcp6_send_client_message_params_t params;
  f64 transaction_start;
  f64 sleep_interval;
  f64 due_time;
  u32 n_left;
  f64 start_time;
  u32 transaction_id;
  vlib_buffer_t *buffer;
  u32 elapsed_pos;
  u32 adj_index;
  u8 dns_server_count;
  ip6_address_t dns_servers[DHCP6_MAX_LEARNED_DNS_SERVERS];
} dhcp6_ia_na_client_state_t;

typedef struct
{
  dhcp6_ia_na_client_state_t *client_state_by_sw_if_index;

  uword publisher_node;
  uword publisher_et;

  u32 seed;

  /* convenience */
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} dhcp6_ia_na_client_main_t;

extern dhcp6_ia_na_client_main_t dhcp6_ia_na_client_main;

typedef struct
{
  ip6_address_t address;
  u32 valid_time;
  u32 preferred_time;
  u16 status_code;
} dhcp6_address_info_t;

typedef struct
{
  dhcp6_report_common_t body;
  u32 n_addresses;
  dhcp6_address_info_t *addresses;
} address_report_t;

typedef struct
{
  u8 enabled;
  u8 rebinding;
  u32 server_index;
  u32 T1;
  u32 T2;
  u32 address_count;
  u32 t1_remaining;
  u32 t2_remaining;
  u8 first_address_present;
  ip6_address_t first_address;
  u32 first_address_preferred_lt;
  u32 first_address_valid_lt;
  u8 dns_server_count;
  ip6_address_t dns_servers[DHCP6_MAX_LEARNED_DNS_SERVERS];
} dhcp6_ia_na_client_runtime_t;

void dhcp6_send_client_message (vlib_main_t *vm, u32 sw_if_index, u8 stop,
				dhcp6_send_client_message_params_t *params);
void dhcp6_set_publisher_node (uword node_index, uword event_type);
int dhcp6_publish_report (address_report_t *r);
int dhcp6_client_enable_disable (u32 sw_if_index, u8 enable);

/* Snapshot the DHCPv6 IA_NA client state.  Must be called from the main
 * thread: this reads pool state that the DHCPv6 client process node mutates
 * on main thread without locking.
 *
 * Returns 0 on success with rt->enabled == 1; the caller may rely on every
 * other field of *rt in that case.  Returns non-zero when the client is
 * disabled, sw_if_index is unknown, or rt is NULL.
 * On non-zero, *rt is zeroed when non-NULL and no field other than
 * rt->enabled (== 0) is meaningful. */
__clib_export u8 dhcp6_ia_na_client_get_runtime (u32 sw_if_index, dhcp6_ia_na_client_runtime_t *rt);

extern vlib_node_registration_t dhcp6_reply_process_node;

enum
{
  DHCP6_DP_REPLY_REPORT,
  DHCP6_DP_REPORT_MAX
};

#include <dhcp/dhcp.api_types.h>

typedef struct _vnet_dhcp6_reply_function_list_elt
{
  struct _vnet_dhcp6_reply_function_list_elt *next_dhcp6_reply_event_function;
  clib_error_t *(*fp) (vl_api_dhcp6_reply_event_t * mp);
} _vnet_dhcp6_reply_event_function_list_elt_t;

typedef struct
{
  _vnet_dhcp6_reply_event_function_list_elt_t *functions;
} dhcp6_ia_na_client_public_main_t;

extern dhcp6_ia_na_client_public_main_t dhcp6_ia_na_client_public_main;

#define VNET_DHCP6_REPLY_EVENT_FUNCTION(f)                                \
                                                                          \
static void __vnet_dhcp6_reply_event_function_init_##f (void)             \
    __attribute__((__constructor__)) ;                                    \
                                                                          \
static void __vnet_dhcp6_reply_event_function_init_##f (void)             \
{                                                                         \
 dhcp6_ia_na_client_public_main_t * nm = &dhcp6_ia_na_client_public_main; \
 static _vnet_dhcp6_reply_event_function_list_elt_t init_function;        \
 init_function.next_dhcp6_reply_event_function = nm->functions;           \
 nm->functions = &init_function;                                          \
 init_function.fp = (void *) &f;                                          \
}                                                                         \
                                                                          \
static void __vnet_dhcp6_reply_event_function_deinit_##f (void)           \
    __attribute__((__destructor__)) ;                                     \
                                                                          \
static void __vnet_dhcp6_reply_event_function_deinit_##f (void)           \
{                                                                         \
 dhcp6_ia_na_client_public_main_t * nm = &dhcp6_ia_na_client_public_main; \
 _vnet_dhcp6_reply_event_function_list_elt_t *next;                       \
 if (nm->functions->fp == (void *) &f)                                    \
    {                                                                     \
      nm->functions =                                                     \
        nm->functions->next_dhcp6_reply_event_function;                   \
      return;                                                             \
    }                                                                     \
  next = nm->functions;                                                   \
  while (next->next_dhcp6_reply_event_function)                           \
    {                                                                     \
      if (next->next_dhcp6_reply_event_function->fp == (void *) &f)       \
        {                                                                 \
          next->next_dhcp6_reply_event_function =                         \
            next->next_dhcp6_reply_event_function->next_dhcp6_reply_event_function; \
          return;                                                         \
        }                                                                 \
      next = next->next_dhcp6_reply_event_function;                       \
    }                                                                     \
}

#endif /* included_vnet_dhcp6_client_dp_h */
