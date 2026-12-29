/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2018 Cisco and/or its affiliates.
 * Copyright (c) 2026 Jiajun Liang.
 */

#pragma once

#include <vlib/vlib.h>
#include <vlib/unix/plugin.h>
#include <vnet/ip/ip6_packet.h>

/* Max DNS servers (RFC 3646) learned from a DHCPv6 IA_NA reply. Two is
 * sufficient for typical operator deployments; extras are dropped with a
 * debug log. */
#define DHCP6_MAX_LEARNED_DNS_SERVERS 2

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

typedef struct
{
  u8 enabled;
  u8 rebinding;
  u32 server_index;
  u32 T1;
  u32 T2;
  u32 prefix_count;
  u32 t1_remaining;
  u32 t2_remaining;
  char prefix_group[65];
} dhcp6_pd_client_runtime_t;

typedef struct
{
  u8 present;
  ip6_address_t prefix;
  u8 prefix_length;
  u32 preferred_lt;
  u32 valid_lt;
  u32 valid_remaining;
} dhcp6_pd_active_prefix_runtime_t;

typedef struct
{
  u8 present;
  u32 consumer_count;
  u32 sw_if_index;
  ip6_address_t address;
  u8 prefix_length;
} dhcp6_pd_consumer_runtime_t;

/* Snapshot the DHCPv6 IA_NA client state.  Must be called from the main
 * thread: this reads pool state that the DHCPv6 client process node mutates
 * on main thread without locking.
 *
 * Returns 0 on success with rt->enabled == 1; the caller may rely on every
 * other field of *rt in that case.  Returns non-zero when the client is
 * disabled, sw_if_index is unknown, or rt is NULL.
 * On non-zero, *rt is zeroed when non-NULL and no field other than
 * rt->enabled (== 0) is meaningful. */

/* Snapshot the DHCPv6 PD client state.  All three _get_runtime helpers must
 * be called from the main thread: the pools and per-sw_if_index state are
 * mutated by the DHCPv6 PD client process node on main thread without
 * locking.
 *
 * Each helper returns 0 only when the runtime is fully populated and
 * usable: dhcp6_pd_client_get_runtime additionally guarantees rt->enabled
 * == 1, _get_active_prefix_runtime guarantees rt->present == 1, and
 * _get_consumer_runtime guarantees the prefix_group is bound to an enabled
 * client.  All helpers return non-zero when their precondition is not met
 * or rt is NULL; in that case *rt has been zeroed when non-NULL. */

/* When dhcp_plugin.so is not loaded, the external static inline wrappers
 * below follow the same contract: if rt != NULL they zero *rt and return 1. */

typedef u8 (dhcp6_ia_na_client_get_runtime_fn_t) (u32 sw_if_index,
						  dhcp6_ia_na_client_runtime_t *rt);
typedef u8 (dhcp6_pd_client_get_runtime_fn_t) (u32 sw_if_index, dhcp6_pd_client_runtime_t *rt);
typedef u8 (dhcp6_pd_client_get_active_prefix_runtime_fn_t) (u32 sw_if_index,
							     dhcp6_pd_active_prefix_runtime_t *rt);
typedef u8 (dhcp6_pd_client_get_consumer_runtime_fn_t) (u32 sw_if_index,
							dhcp6_pd_consumer_runtime_t *rt);

#ifdef DHCP_PLUGIN_INTERNAL

__clib_export dhcp6_ia_na_client_get_runtime_fn_t dhcp6_ia_na_client_get_runtime;
__clib_export dhcp6_pd_client_get_runtime_fn_t dhcp6_pd_client_get_runtime;
__clib_export dhcp6_pd_client_get_active_prefix_runtime_fn_t
  dhcp6_pd_client_get_active_prefix_runtime;
__clib_export dhcp6_pd_client_get_consumer_runtime_fn_t dhcp6_pd_client_get_consumer_runtime;

#else /* DHCP_PLUGIN_INTERNAL */

static inline u8
dhcp6_ia_na_client_get_runtime (u32 sw_if_index, dhcp6_ia_na_client_runtime_t *rt)
{
  dhcp6_ia_na_client_get_runtime_fn_t *fn =
    (dhcp6_ia_na_client_get_runtime_fn_t *) vlib_get_plugin_symbol (
      "dhcp_plugin.so", "dhcp6_ia_na_client_get_runtime");
  if (!fn)
    {
      if (rt)
	clib_memset (rt, 0, sizeof (*rt));
      return 1;
    }
  return fn (sw_if_index, rt);
}

static inline u8
dhcp6_pd_client_get_runtime (u32 sw_if_index, dhcp6_pd_client_runtime_t *rt)
{
  dhcp6_pd_client_get_runtime_fn_t *fn =
    (dhcp6_pd_client_get_runtime_fn_t *) vlib_get_plugin_symbol ("dhcp_plugin.so",
								 "dhcp6_pd_client_get_runtime");
  if (!fn)
    {
      if (rt)
	clib_memset (rt, 0, sizeof (*rt));
      return 1;
    }
  return fn (sw_if_index, rt);
}

static inline u8
dhcp6_pd_client_get_active_prefix_runtime (u32 sw_if_index, dhcp6_pd_active_prefix_runtime_t *rt)
{
  dhcp6_pd_client_get_active_prefix_runtime_fn_t *fn =
    (dhcp6_pd_client_get_active_prefix_runtime_fn_t *) vlib_get_plugin_symbol (
      "dhcp_plugin.so", "dhcp6_pd_client_get_active_prefix_runtime");
  if (!fn)
    {
      if (rt)
	clib_memset (rt, 0, sizeof (*rt));
      return 1;
    }
  return fn (sw_if_index, rt);
}

static inline u8
dhcp6_pd_client_get_consumer_runtime (u32 sw_if_index, dhcp6_pd_consumer_runtime_t *rt)
{
  dhcp6_pd_client_get_consumer_runtime_fn_t *fn =
    (dhcp6_pd_client_get_consumer_runtime_fn_t *) vlib_get_plugin_symbol (
      "dhcp_plugin.so", "dhcp6_pd_client_get_consumer_runtime");
  if (!fn)
    {
      if (rt)
	clib_memset (rt, 0, sizeof (*rt));
      return 1;
    }
  return fn (sw_if_index, rt);
}

#endif /* DHCP_PLUGIN_INTERNAL */
