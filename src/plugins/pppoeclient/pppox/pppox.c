/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2017 RaydoNetworks.
 * Copyright (c) 2026 Jiajun Liang.
 */
#include <stdint.h>
#include <string.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <inttypes.h>
#include <syslog.h>
#include <openssl/crypto.h>

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vlib/unix/unix.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

#include <pppoeclient/pppox/pppd/pppd.h>
#include <pppoeclient/pppox/pppd/fsm.h>
#include <pppoeclient/pppox/pppd/lcp.h>
#include <pppoeclient/pppox/pppd/ipcp.h>
#include <pppoeclient/pppox/pppd/ipv6cp.h>
#include <pppoeclient/pppox/pppd/upap.h>
#include <pppoeclient/pppox/pppd/chap-md5.h>
#include <pppoeclient/pppox/pppd/chap-new.h>
#include <pppoeclient/pppox/pppd/magic.h>

#define PPP_PROTOCOL_IP4      0x0021
#define PPP_PROTOCOL_IP6      0x0057
#define PPP_PROTOCOL_IPX      0x002B
#define PPP_PROTOCOL_VJ_COMP  0x002D
#define PPP_PROTOCOL_VJ_UCOMP 0x002F
extern void pppd_calltimeout (void);

#include <pppoeclient/pppox/pppox.h>

#include <vppinfra/hash.h>
#include <vppinfra/bihash_template.c>

#define PPPOX_PPPOECLIENT_DISCONNECT_PPP_DEAD  4
#define PPPOX_PPPOECLIENT_DISCONNECT_AUTH_FAIL 5

pppox_main_t pppox_main;

double
pppox_time_now (void)
{
  vlib_main_t *vm = pppox_main.vlib_main ? pppox_main.vlib_main : vlib_get_main ();
  return vlib_time_now (vm);
}

void
pppox_pppd_log_write (int level, const char *buf)
{
  pppox_main_t *pom = &pppox_main;
  vlib_log_level_t vlevel;

  switch (level)
    {
    case LOG_EMERG:
    case LOG_ALERT:
    case LOG_CRIT:
      vlevel = VLIB_LOG_LEVEL_CRIT;
      break;
    case LOG_ERR:
      vlevel = VLIB_LOG_LEVEL_ERR;
      break;
    case LOG_WARNING:
      vlevel = VLIB_LOG_LEVEL_WARNING;
      break;
    case LOG_NOTICE:
      vlevel = VLIB_LOG_LEVEL_NOTICE;
      break;
    case LOG_DEBUG:
      vlevel = VLIB_LOG_LEVEL_DEBUG;
      break;
    case LOG_INFO:
    default:
      vlevel = VLIB_LOG_LEVEL_INFO;
      break;
    }

  vlib_log (vlevel, pom->log_class, "%s", buf ? buf : "");
}

static_always_inline u8
pppox_unit_is_valid (u32 unit)
{
  return unit != ~0 && unit < NUM_PPP;
}

/* Sticky per-unit flag set by the imported pppd auth.c on CHAP / PAP
 * rejection; consumed (and cleared) by the pppox cleanup / restart paths so
 * the pppoeclient side can distinguish authentication denial from a generic
 * PPP teardown and lengthen its rediscovery backoff accordingly. */
static u8 pppox_auth_failed_flag[NUM_PPP];

void
pppox_note_auth_failure (int unit)
{
  if (unit < 0 || !pppox_unit_is_valid ((u32) unit))
    return;
  pppox_auth_failed_flag[unit] = 1;
}

void
pppox_note_network_phase (int unit)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;

  if (unit < 0 || !pppox_unit_is_valid ((u32) unit))
    return;
  if (pool_is_free_index (pom->virtual_interfaces, (u32) unit))
    return;
  t = pool_elt_at_index (pom->virtual_interfaces, (u32) unit);
  pppoeclient_clear_auth_failures (t->pppoeclient_index);
}

static u8
pppox_consume_auth_failed_flag (int unit)
{
  u8 was_set;

  if (unit < 0 || !pppox_unit_is_valid ((u32) unit))
    return 0;
  was_set = pppox_auth_failed_flag[unit];
  pppox_auth_failed_flag[unit] = 0;
  return was_set;
}

static char *
pppox_dup_c_string_vec (u8 *src)
{
  char *dst = 0;
  u32 len;

  if (src == 0)
    return 0;

  /* CLI input arrives as a NUL-terminated vec (unformat %s) while API
   * input is a bare byte vector - measure with strnlen so both paths
   * produce identical (NUL-free, strlen-sized) strings.  The previous
   * vec_len() copy counted the trailing NUL, inflating the PAP/CHAP
   * length bytes on the wire by one for CLI-configured credentials. */
  len = clib_strnlen ((const char *) src, vec_len (src));
  vec_validate (dst, len);
  clib_memcpy (dst, src, len);
  dst[len] = 0;
  return dst;
}

static void pppox_clear_allocated_runtime_state (pppox_virtual_interface_t *t);
static_always_inline void pppox_main_thread_effect (void *callback, u8 *args, u32 arg_size);

static pppox_virtual_interface_t *
pppox_get_virtual_interface_by_unit (pppox_main_t *pom, u32 unit)
{
  if (!pppox_unit_is_valid (unit) || unit >= vec_len (pom->virtual_interfaces) ||
      pool_is_free_index (pom->virtual_interfaces, unit))
    return 0;

  return pool_elt_at_index (pom->virtual_interfaces, unit);
}

static pppox_virtual_interface_t *
pppox_get_virtual_interface_by_sw_if_index (pppox_main_t *pom, u32 sw_if_index, u32 *unit)
{
  pppox_virtual_interface_t *t;
  u32 pool_index;

  if (unit)
    *unit = ~0;

  if (sw_if_index >= vec_len (pom->virtual_interface_index_by_sw_if_index))
    return 0;

  pool_index = pom->virtual_interface_index_by_sw_if_index[sw_if_index];
  t = pppox_get_virtual_interface_by_unit (pom, pool_index);
  if (t && unit)
    *unit = pool_index;

  return t;
}

/* This function is adapted to oss pppd main.c:get_input.
 * refer to pppoeclient_session_input to see what packets can
 * be delivered here, if new protocol enabled, should modify
 * there too. */
int
consume_pppox_ctrl_pkt (u32 bi, vlib_buffer_t *b)
{
  pppox_main_t *pom = &pppox_main;
  u32 sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  pppox_virtual_interface_t *t = 0;
  u8 *p = 0;
  int i = 0;
  u16 protocol = 0;
  struct protent *protp;
  int len = pppox_buffer (b)->len;
  u32 unit;

  /* If instance is deleted, simple return. */
  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0 || !pppox_unit_is_valid (unit))
    return 1;

  clib_spinlock_lock_if_init (&pom->ctrl_lock);

  p = vlib_buffer_get_current (b);

  if (len < 2)
    {
      clib_spinlock_unlock_if_init (&pom->ctrl_lock);
      return 1;
    }

  GETSHORT (protocol, p);
  /* Our pppox frame will only have a 16B protocol field. */
  len -= 2;

  if (protocol != PPP_LCP && lcp_fsm[unit].state != OPENED)
    {
      clib_spinlock_unlock_if_init (&pom->ctrl_lock);
      return 1;
    }

  if (phase[unit] <= PHASE_AUTHENTICATE &&
      !(protocol == PPP_LCP || protocol == PPP_PAP || protocol == PPP_CHAP))
    {
      clib_spinlock_unlock_if_init (&pom->ctrl_lock);
      return 1;
    }

  for (i = 0; (protp = protocols[i]) != NULL; ++i)
    {
      if (protp->protocol == protocol && protp->enabled_flag)
	{
	  (*protp->input) (unit, p, len);
	  clib_spinlock_unlock_if_init (&pom->ctrl_lock);
	  return 0;
	}
      if (protocol == (protp->protocol & ~0x8000) && protp->enabled_flag &&
	  protp->datainput != NULL)
	{
	  (*protp->datainput) (unit, p, len);
	  clib_spinlock_unlock_if_init (&pom->ctrl_lock);
	  return 0;
	}
    }

  lcp_sprotrej (unit, p - PPP_HDRLEN, len + PPP_HDRLEN);
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  return 1;
}

/*
 * restart_dead_client - restart dead pppoe client to reconnect.
 */
static void
pppox_restart_dead_client (void)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *vif;

  if (pom->is_shutting_down)
    return;

  pool_foreach (vif, pom->virtual_interfaces)
    {
      u32 unit = vif - pom->virtual_interfaces;

      if (!pppox_unit_is_valid (unit))
	continue;

      if (phase[unit] == PHASE_DEAD && vif->pppoe_session_allocated && !vif->delete_pending)
	{
	  u8 reason = pppox_consume_auth_failed_flag ((int) unit) ?
			PPPOX_PPPOECLIENT_DISCONNECT_AUTH_FAIL :
			PPPOX_PPPOECLIENT_DISCONNECT_PPP_DEAD;
	  pppoeclient_restart_session_with_reason (vif->pppoeclient_index, reason);
	}
    }
}

static void
pppox_cleanup_virtual_interface (u32 unit)
{
  if (!pppox_unit_is_valid (unit))
    return;

  /* pap client. */
  if (upap[unit].us_user)
    {
      vec_free (upap[unit].us_user);
      upap[unit].us_user = NULL;
      upap[unit].us_userlen = 0;
    }
  if (upap[unit].us_passwd)
    {
      OPENSSL_cleanse (upap[unit].us_passwd, vec_len (upap[unit].us_passwd));
      vec_free (upap[unit].us_passwd);
      upap[unit].us_passwd = NULL;
      upap[unit].us_passwdlen = 0;
    }

  /* chap client. */
  if (chap_client[unit].us_user)
    {
      vec_free (chap_client[unit].us_user);
      chap_client[unit].us_user = NULL;
      chap_client[unit].us_userlen = 0;
    }
  if (chap_client[unit].us_passwd)
    {
      OPENSSL_cleanse (chap_client[unit].us_passwd, vec_len (chap_client[unit].us_passwd));
      vec_free (chap_client[unit].us_passwd);
      chap_client[unit].us_passwd = NULL;
      chap_client[unit].us_passwdlen = 0;
    }
}

static void
pppox_apply_ipv4_address_and_peer_route (vlib_main_t *vm, u32 sw_if_index, u32 our_addr,
					 u32 his_addr, u8 is_add)
{
  if (our_addr != 0)
    {
      ip4_address_t our_adr_ipv4 = {
	.as_u32 = our_addr,
      };
      clib_error_t *err;

      err = ip4_add_del_interface_address (vm, sw_if_index, &our_adr_ipv4, 32, !is_add);
      if (err)
	clib_error_free (err);
    }

  if (his_addr != 0)
    {
      fib_prefix_t pfx = {
	.fp_len = 32,
	.fp_proto = FIB_PROTOCOL_IP4,
	.fp_addr.ip4.as_u32 = his_addr,
      };
      u32 fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw_if_index);

      if (is_add)
	fib_table_entry_path_add (fib_index, &pfx, FIB_SOURCE_API, FIB_ENTRY_FLAG_NONE,
				  fib_proto_to_dpo (pfx.fp_proto), &pfx.fp_addr, sw_if_index, ~0, 1,
				  NULL, FIB_ROUTE_PATH_FLAG_NONE);
      else
	fib_table_entry_path_remove (fib_index, &pfx, FIB_SOURCE_API,
				     fib_proto_to_dpo (pfx.fp_proto), &pfx.fp_addr, sw_if_index, ~0,
				     1, FIB_ROUTE_PATH_FLAG_NONE);
    }
}

static void
pppox_apply_ipv4_default_route (u32 sw_if_index, u32 gateway, u8 is_add)
{
  fib_prefix_t all_0s = {
    .fp_len = 0,
    .fp_proto = FIB_PROTOCOL_IP4,
  };
  ip46_address_t nh = {
    .ip4.as_u32 = gateway,
  };
  u32 fib_index;

  if (gateway == 0)
    return;

  fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP4, sw_if_index);
  if (is_add)
    fib_table_entry_path_add (fib_index, &all_0s, FIB_SOURCE_API, FIB_ENTRY_FLAG_NONE,
			      DPO_PROTO_IP4, &nh, sw_if_index, ~0, 1, NULL,
			      FIB_ROUTE_PATH_FLAG_NONE);
  else
    fib_table_entry_path_remove (fib_index, &all_0s, FIB_SOURCE_API, DPO_PROTO_IP4, &nh,
				 sw_if_index, ~0, 1, FIB_ROUTE_PATH_FLAG_NONE);
}

#define PPPOX_IPV6CP_PREFIX_LEN 64

static_always_inline void
pppox_make_ipv6_link_local_address (ip6_address_t *addr, const u8 *ifaceid)
{
  clib_memset (addr, 0, sizeof (*addr));
  addr->as_u64[0] = clib_host_to_net_u64 (0xFE80000000000000ULL);
  clib_memcpy (&addr->as_u8[8], ifaceid, 8);
}

static void
pppox_apply_ipv6_address_and_peer_route (vlib_main_t *vm, u32 sw_if_index,
					 const ip6_address_t *our_ipv6,
					 const ip6_address_t *his_ipv6, u8 is_add)
{
  if (!ip6_address_is_zero (our_ipv6))
    {
      clib_error_t *err;

      err = ip6_add_del_interface_address (vm, sw_if_index, (ip6_address_t *) our_ipv6,
					   PPPOX_IPV6CP_PREFIX_LEN, !is_add);
      if (err)
	clib_error_free (err);
    }

  if (!ip6_address_is_zero (his_ipv6))
    {
      fib_prefix_t peer_pfx = {
	.fp_len = 128,
	.fp_proto = FIB_PROTOCOL_IP6,
	.fp_addr.ip6 = *his_ipv6,
      };
      ip46_address_t nh = {
	.ip6 = *his_ipv6,
      };
      u32 fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP6, sw_if_index);

      if (is_add)
	fib_table_entry_path_add (fib_index, &peer_pfx, FIB_SOURCE_API, FIB_ENTRY_FLAG_NONE,
				  DPO_PROTO_IP6, &nh, sw_if_index, ~0, 1, NULL,
				  FIB_ROUTE_PATH_FLAG_NONE);
      else
	fib_table_entry_path_remove (fib_index, &peer_pfx, FIB_SOURCE_API, DPO_PROTO_IP6, &nh,
				     sw_if_index, ~0, 1, FIB_ROUTE_PATH_FLAG_NONE);
    }
}

static void
pppox_apply_ipv6_default_route (u32 sw_if_index, const ip6_address_t *gateway, u8 is_add)
{
  fib_prefix_t default_pfx = {
    .fp_len = 0,
    .fp_proto = FIB_PROTOCOL_IP6,
  };
  ip46_address_t nh;
  u32 fib_index;

  if (ip6_address_is_zero (gateway))
    return;

  clib_memset (&nh, 0, sizeof (nh));
  nh.ip6 = *gateway;
  fib_index = fib_table_get_index_for_sw_if_index (FIB_PROTOCOL_IP6, sw_if_index);
  if (is_add)
    fib_table_entry_path_add (fib_index, &default_pfx, FIB_SOURCE_API, FIB_ENTRY_FLAG_NONE,
			      DPO_PROTO_IP6, &nh, sw_if_index, ~0, 1, NULL,
			      FIB_ROUTE_PATH_FLAG_NONE);
  else
    fib_table_entry_path_remove (fib_index, &default_pfx, FIB_SOURCE_API, DPO_PROTO_IP6, &nh,
				 sw_if_index, ~0, 1, FIB_ROUTE_PATH_FLAG_NONE);
}

static void
pppox_clear_allocated_runtime_state (pppox_virtual_interface_t *t)
{
  pppox_main_t *pom = &pppox_main;
  ip6_address_t zero_addr = { 0 };

  if (t->ipv4_default_route_installed)
    {
      pppox_apply_ipv4_default_route (t->sw_if_index, t->his_addr, 0);
      t->ipv4_default_route_installed = 0;
    }

  if (t->ipv4_installed)
    {
      pppox_apply_ipv4_address_and_peer_route (pom->vlib_main, t->sw_if_index, t->our_addr,
					       t->his_addr, 0);
      t->ipv4_installed = 0;
    }
  t->our_addr = 0;
  t->his_addr = 0;

  if (t->default_route6_installed)
    {
      pppox_apply_ipv6_default_route (t->sw_if_index, &t->his_ipv6, 0);
      t->default_route6_installed = 0;
    }

  if (t->ipv6_installed)
    {
      pppox_apply_ipv6_address_and_peer_route (pom->vlib_main, t->sw_if_index, &t->our_ipv6,
					       &t->his_ipv6, 0);
      t->ipv6_installed = 0;
      pppoeclient_set_ipv6_state (t->sw_if_index, &zero_addr, &zero_addr, 0);
    }
  ip6_address_set_zero (&t->our_ipv6);
  ip6_address_set_zero (&t->his_ipv6);
}

static uword
pppox_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  pppox_main_t *pom = &pppox_main;
  uword event_type;
  uword *event_data = 0;

  while (1)
    {
      /* Suspend completely with zero wakeups while no PPPoX interfaces exist;
       * once active interfaces are allocated, tick at 1s granularity. */
      if (pool_elts (pom->virtual_interfaces) == 0)
	vlib_process_wait_for_event (vm);
      else
	vlib_process_wait_for_event_or_clock (vm, 1.0);

      event_type = vlib_process_get_events (vm, &event_data);
      vec_reset_length (event_data);

      if (pool_elts (pom->virtual_interfaces) == 0)
	continue;

      if (event_type == ~0)
	{
	  clib_spinlock_lock_if_init (&pom->ctrl_lock);
	  pppd_calltimeout ();
	  clib_spinlock_unlock_if_init (&pom->ctrl_lock);
	  /* We need restart dead client due to various reason. */
	  pppox_restart_dead_client ();
	}
    }

  /* NOTREACHED */
  return 0;
}

VLIB_REGISTER_NODE (pppox_process_node, static) = {
  .function = pppox_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "pppox-process",
  .process_log2_n_stack_bytes = 16,
};

void
pppox_lazy_init (vlib_main_t *vm)
{
  pppox_main_t *pom = &pppox_main;

  if (vm == 0)
    vm = pom->vlib_main ? pom->vlib_main : vlib_get_main ();

  if (pom->input_fq_index == ~0)
    {
      vlib_handoff_alloc_queues_args_t args = {
	.node_index = pppox_input_node.index,
	.queue_size = 1024,
      };
      pom->input_fq_index = vlib_handoff_alloc_queues (&args);
    }

  vlib_process_signal_event (vm, pppox_process_node.index, 1, 0);
}

static u8 *
format_pppox_name (u8 *s, va_list *args)
{
  u32 dev_instance = va_arg (*args, u32);
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;

  if (!pool_is_free_index (pom->virtual_interfaces, dev_instance))
    {
      t = pool_elt_at_index (pom->virtual_interfaces, dev_instance);
      if (vec_len (t->custom_name))
	return format (s, "%v", t->custom_name);
    }
  return format (s, "pppox%d", dev_instance);
}

static clib_error_t *
pppox_interface_admin_up_down (vnet_main_t *vnm, u32 hw_if_index, u32 flags)
{
  u32 hw_flags = (flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) ? VNET_HW_INTERFACE_FLAG_LINK_UP : 0;
  vnet_hw_interface_set_flags (vnm, hw_if_index, hw_flags);

  return /* no error */ 0;
}

static u8 *
pppox_build_rewrite (vnet_main_t *vnm, u32 sw_if_index, vnet_link_t link_type,
		     const void *dst_address)
{
  /* only need append a 16B protocol filed. */
  int len = 2;
  u8 *rw = 0;

  vec_validate (rw, len - 1);

  switch (link_type)
    {
    case VNET_LINK_IP4:
      *((u16 *) rw) = clib_host_to_net_u16 (PPP_PROTOCOL_IP4);
      break;
    case VNET_LINK_IP6:
      *((u16 *) rw) = clib_host_to_net_u16 (PPP_PROTOCOL_IP6);
      break;
    default:
      vec_free (rw);
      return NULL;
    }

  return rw;
}
VNET_DEVICE_CLASS (pppox_device_class, static) = {
  .name = "PPPOX",
  .format_device_name = format_pppox_name,
  /* Deliberately no tx_function/tx_fn_registrations: vnet_register_interface()
   * then takes the no_output_nodes path and does not register a per-interface
   * "<name>-output"/"<name>-tx" node pair.  PPPoX TX always enters the shared
   * pppoeclient-session-output node via hi->output_node_index, so those nodes
   * would be orphaned -- and registering them dominates session setup time
   * (two graph nodes per session, never reclaimed). */
  .admin_up_down_function = pppox_interface_admin_up_down,
};
VNET_HW_INTERFACE_CLASS (pppox_hw_class, static) = {
  .name = "PPPOX",
  .build_rewrite = pppox_build_rewrite,
  /* Do not need leverage adj, use default update adj with
   * our own rewrite to insert the ppp protocol field. */
  /*.update_adjacency = pppox_update_adj,*/
  .flags = VNET_HW_INTERFACE_CLASS_FLAG_P2P,
};

u32
pppox_allocate_interface (u32 pppoeclient_index)
{
  pppox_main_t *pom = &pppox_main;
  u32 hw_if_index = ~0;
  u32 sw_if_index = ~0;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si;
  vnet_main_t *vnm = pom->vnet_main;
  pppox_virtual_interface_t *t = 0;
  u32 unit;

  pppox_lazy_init (pom->vlib_main);

  pool_get_aligned (pom->virtual_interfaces, t, CLIB_CACHE_LINE_BYTES);
  clib_memset (t, 0, sizeof (*t));

  unit = t - pom->virtual_interfaces;
  if (!pppox_unit_is_valid (unit))
    {
      pool_put (pom->virtual_interfaces, t);
      clib_warning ("pppox: unit %u exceeds NUM_PPP (%d) limit", unit, NUM_PPP);
      return ~0;
    }

  pppox_auth_failed_flag[unit] = 0;
  phase[unit] = PHASE_DEAD;
  t->pppoeclient_index = pppoeclient_index;

  if (vec_len (pom->free_pppox_hw_if_indices) > 0)
    {
      vnet_interface_main_t *im = &vnm->interface_main;
      u8 *default_name;
      hw_if_index = pom->free_pppox_hw_if_indices[vec_len (pom->free_pppox_hw_if_indices) - 1];
      vec_pop (pom->free_pppox_hw_if_indices);

      hi = vnet_get_hw_interface (vnm, hw_if_index);
      hi->dev_instance = unit;
      hi->hw_instance = unit;

      /* clear old stats and MTU of freed interface before reuse */
      sw_if_index = hi->sw_if_index;
      vnet_sw_interface_set_mtu (vnm, sw_if_index, 0);
      vnet_interface_counter_lock (im);
      vlib_zero_combined_counter (&im->combined_sw_if_counters[VNET_INTERFACE_COUNTER_TX],
				  sw_if_index);
      vlib_zero_combined_counter (&im->combined_sw_if_counters[VNET_INTERFACE_COUNTER_RX],
				  sw_if_index);
      vlib_zero_simple_counter (&im->sw_if_counters[VNET_INTERFACE_COUNTER_DROP], sw_if_index);
      vnet_interface_counter_unlock (im);

      default_name = format (0, "pppox%u", unit);
      vec_terminate_c_string (default_name);
      if (vec_len (hi->name) != vec_len (default_name) ||
	  clib_memcmp (hi->name, default_name, vec_len (default_name)) != 0)
	{
	  clib_error_t *err = vnet_rename_interface (vnm, hw_if_index, (char *) default_name);
	  if (err)
	    clib_error_free (err);
	}
      vec_free (default_name);
    }
  else
    {
      hw_if_index =
	vnet_register_interface (vnm, pppox_device_class.index, unit, pppox_hw_class.index, unit);
      hi = vnet_get_hw_interface (vnm, hw_if_index);
    }

  /* Bypass the per-interface output node and feed pppoeclient-session-output
   * directly; it encapsulates the frame and forwards it to the physical port.
   * Set on both the fresh-registration and hw_if_index-reuse paths. */
  hi->output_node_index = pppox_get_tx_node_index ();

  t->hw_if_index = hw_if_index;
  t->sw_if_index = sw_if_index = hi->sw_if_index;

  vec_validate_init_empty (pom->virtual_interface_index_by_sw_if_index, sw_if_index, ~0);
  pom->virtual_interface_index_by_sw_if_index[sw_if_index] = unit;

  si = vnet_get_sw_interface (vnm, sw_if_index);
  si->flags &= ~VNET_SW_INTERFACE_FLAG_HIDDEN;
  vnet_sw_interface_set_flags (vnm, sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP);

  /* pap client. */
  upap[unit].us_user = NULL;
  upap[unit].us_userlen = 0;
  upap[unit].us_passwd = NULL;
  upap[unit].us_passwdlen = 0;

  /* chap client. */
  chap_client[unit].us_user = NULL;
  chap_client[unit].us_userlen = 0;
  chap_client[unit].us_passwd = NULL;
  chap_client[unit].us_passwdlen = 0;

  return hw_if_index;
}

void
pppox_free_interface (u32 hw_if_index)
{
  pppox_main_t *pom = &pppox_main;
  vlib_main_t *vm = pom->vlib_main ? pom->vlib_main : vlib_get_main ();
  vnet_main_t *vnm = pom->vnet_main;
  vnet_hw_interface_t *hi;
  pppox_virtual_interface_t *t = 0;
  u32 unit = ~0;
  u8 need_barrier = 0;

  if (vlib_get_thread_index () == 0 && vlib_num_workers () > 0 &&
      !vlib_worker_thread_barrier_held ())
    {
      vlib_worker_thread_barrier_sync (vm);
      need_barrier = 1;
    }

  hi = vnet_get_hw_interface (vnm, hw_if_index);

  t = pppox_get_virtual_interface_by_sw_if_index (pom, hi->sw_if_index, &unit);
  if (t == 0 || !pppox_unit_is_valid (unit))
    {
      if (need_barrier)
	vlib_worker_thread_barrier_release (vm);
      return;
    }

  t->delete_pending = 1;

  /* Steal the custom name before the lock so the hw-interface rename can
   * run outside it (vnet_rename_interface is a main-thread graph op). */
  u8 *custom_name = t->custom_name;
  t->custom_name = 0;

  /* Turn down LCP and cancel every pending FSM timer.  Without lcp_lowerdown
   * a peer-Terminate-Request-armed fsm_timeout survives the free and fires
   * into whatever session later reuses this unit.  All shared-state
   * mutations (mapping, credentials, pool) happen under the lock so worker
   * threads reading them via consume_pppox_ctrl_pkt cannot
   * observe freed or half-torn-down state. */
  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  lcp_lowerdown (unit);
  phase[unit] = PHASE_DEAD;
  pppox_auth_failed_flag[unit] = 0;

  /* Make explicit delete robust even if PPP cleanup callbacks arrive after
   * the interface mapping has been torn down. */
  pppox_clear_allocated_runtime_state (t);
  t->pppoe_session_allocated = 0;

  vec_add1 (pom->free_pppox_hw_if_indices, hw_if_index);
  pom->virtual_interface_index_by_sw_if_index[hi->sw_if_index] = ~0;
  pppox_cleanup_virtual_interface (unit);
  pool_put (pom->virtual_interfaces, t);
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  vnet_sw_interface_set_mtu (vnm, hi->sw_if_index, 0);
  vnet_sw_interface_set_flags (vnm, hi->sw_if_index, 0 /* down */);
  {
    vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, hi->sw_if_index);
    si->flags |= VNET_SW_INTERFACE_FLAG_HIDDEN;
  }

  if (vec_len (custom_name))
    {
      /* Revert hw->name to the default "pppoxN" so the recycled hw_if_index
       * doesn't carry a stale custom name into the next allocation. */
      u8 *default_name = format (0, "pppox%u", unit);
      vec_terminate_c_string (default_name);
      clib_error_t *err = vnet_rename_interface (vnm, hw_if_index, (char *) default_name);
      vec_free (default_name);
      if (err)
	clib_error_free (err);
    }
  vec_free (custom_name);

  if (need_barrier)
    vlib_worker_thread_barrier_release (vm);
}

/* Assign an operator-supplied interface name to the PPPoX virtual
 * interface owning sw_if_index. Passing NULL or an empty vector reverts
 * to the default "pppoxN" formatting.
 *
 * vnet_register_interface caches the default "pppoxN" in hw->name at
 * allocate time, so we must rename the hw interface too -- format_device_name
 * is only consulted once. */
int
pppox_set_interface_name (u32 sw_if_index, const u8 *name)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  vnet_hw_interface_t *hw;
  u32 unit = ~0;
  u32 raw_len, len, i;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0 || !pppox_unit_is_valid (unit))
    return VNET_API_ERROR_INVALID_INTERFACE;

  raw_len = name ? vec_len (name) : 0;
  len = raw_len;
  if (len > 0 && name[len - 1] == 0)
    len--;

  hw = vnet_get_hw_interface (pom->vnet_main, t->hw_if_index);

  if (len == 0)
    {
      if (vec_len (t->custom_name) > 0)
	{
	  u8 *default_name = format (0, "pppox%u", unit);
	  u8 *old_custom = t->custom_name;
	  clib_error_t *err;

	  vec_terminate_c_string (default_name);
	  t->custom_name = 0;
	  err = vnet_rename_interface (pom->vnet_main, t->hw_if_index, (char *) default_name);
	  vec_free (default_name);
	  if (err)
	    {
	      clib_error_free (err);
	      t->custom_name = old_custom;
	      return VNET_API_ERROR_INVALID_VALUE;
	    }
	  vec_free (old_custom);
	}
      else
	{
	  vec_free (t->custom_name);
	}
      return 0;
    }

  if (len > 63)
    return VNET_API_ERROR_INVALID_VALUE;

  for (i = 0; i < len; i++)
    {
      u8 ch = name[i];

      if (ch <= 0x20 || ch == 0x7f || ch == '/')
	return VNET_API_ERROR_INVALID_VALUE;
    }

  {
    u8 *key_vec = 0;
    u8 *c_name = 0;
    u8 *old_custom;
    u8 same_as_current;

    vec_add (key_vec, name, len);
    vec_add (c_name, name, len);
    vec_terminate_c_string (c_name);

    if (strncmp ((const char *) c_name, "pppox", 5) == 0)
      {
	vec_free (key_vec);
	vec_free (c_name);
	return VNET_API_ERROR_INVALID_VALUE;
      }

    same_as_current =
      (hw && vec_len (hw->name) == len && clib_memcmp (hw->name, key_vec, len) == 0);
    if (!same_as_current)
      {
	unformat_input_t _in;
	u32 existing_sw_if_index = ~0;
	u8 exists =
	  (hash_get_mem (pom->vnet_main->interface_main.hw_interface_by_name, key_vec) != NULL);

	if (!exists)
	  {
	    unformat_init_vector (&_in, vec_dup (key_vec));
	    if (unformat (&_in, "%U", unformat_vnet_sw_interface, pom->vnet_main,
			  &existing_sw_if_index) &&
		unformat_check_input (&_in) == UNFORMAT_END_OF_INPUT &&
		existing_sw_if_index != sw_if_index)
	      exists = 1;
	    unformat_free (&_in);
	  }

	if (exists)
	  {
	    vec_free (key_vec);
	    vec_free (c_name);
	    return VNET_API_ERROR_VALUE_EXIST;
	  }
      }

    old_custom = t->custom_name;
    t->custom_name = key_vec;

    if (!same_as_current)
      {
	clib_error_t *err = vnet_rename_interface (pom->vnet_main, t->hw_if_index, (char *) c_name);
	if (err)
	  {
	    clib_warning ("pppox: rename to %v failed: %U", t->custom_name, format_clib_error, err);
	    clib_error_free (err);
	    vec_free (t->custom_name);
	    t->custom_name = old_custom;
	    vec_free (c_name);
	    return VNET_API_ERROR_INVALID_VALUE;
	  }
      }

    vec_free (old_custom);
    vec_free (c_name);
  }

  return 0;
}

void
pppox_lower_up (u32 sw_if_index)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t = 0;
  u32 unit = ~0;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t && pppox_unit_is_valid (unit))
    {
      struct protent *protp;

      clib_spinlock_lock_if_init (&pom->ctrl_lock);
      t->session_seq++;
      if (t->session_seq == 0)
	t->session_seq = 1;
      t->pppoe_session_allocated = 1;
      t->delete_pending = 0;
      t->negotiated_l3_mtu = 0;
      pppox_auth_failed_flag[unit] = 0;

      new_phase (unit, PHASE_INITIALIZE);
      for (int i = 0; (protp = protocols[i]) != NULL; ++i)
	{
	  if (protp->init != NULL)
	    (*protp->init) (unit);
	}
      init_auth_context (unit);
      ipcp_wantoptions[unit].default_route = t->add_default_route4;
      ipcp_set_use_peer_dns (unit, t->use_peer_dns);

      /* Apply operator-configured MRU to LCP wantoptions.
       * lcp_init() sets wo->mru = DEFMRU (1500); override here if the
       * operator specified a smaller value via `set pppoe client ... mru`. */
      if (t->configured_mru > 0)
	{
	  lcp_wantoptions[unit].mru = t->configured_mru;
	  lcp_wantoptions[unit].neg_mru = 1;
	}

      lcp_open (unit);
      start_link (unit);
      clib_spinlock_unlock_if_init (&pom->ctrl_lock);
    }
}

void
pppox_lower_down (u32 sw_if_index)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t = 0;
  u32 unit = ~0;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t && pppox_unit_is_valid (unit))
    {
      t->pppoe_session_allocated = 0;
      clib_spinlock_lock_if_init (&pom->ctrl_lock);
      lcp_lowerdown (unit);
      clib_spinlock_unlock_if_init (&pom->ctrl_lock);
    }
}

/* Send an LCP Terminate-Request on a still-open session.  The delete path
 * calls this BEFORE freeing the interface so the pppox mapping and the
 * client's SESSION state are still intact and the frame actually goes out
 * (pppoeclient_output_ctrl_pkt drops control output for non-SESSION
 * clients). */
void
pppox_lcp_terminate (u32 sw_if_index)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0 || !pppox_unit_is_valid (unit))
    return;

  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  t->delete_pending = 1;
  lcp_close ((int) unit, "pppoeclient delete");
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);
}

static int
pppox_set_auth_internal (u32 sw_if_index, u8 *username, u8 *password, u8 trigger_open)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t = 0;
  u32 client_index;
  int unit;

  if (sw_if_index >= vec_len (pom->virtual_interface_index_by_sw_if_index))
    return VNET_API_ERROR_INVALID_INTERFACE;

  unit = pom->virtual_interface_index_by_sw_if_index[sw_if_index];
  if (!pppox_unit_is_valid ((u32) unit) || pool_is_free_index (pom->virtual_interfaces, unit))
    return VNET_API_ERROR_INVALID_INTERFACE;

  t = pool_elt_at_index (pom->virtual_interfaces, unit);

  /* PAP/CHAP carry the credential length in a single byte; oversized
   * values would also overflow the 332-byte CHAP response buffer and the
   * 1504-byte PAP packet buffer.  Reject before copying anything. */
  if (username && clib_strnlen ((const char *) username, vec_len (username)) > 255)
    return VNET_API_ERROR_INVALID_VALUE;
  if (password && clib_strnlen ((const char *) password, vec_len (password)) > 255)
    return VNET_API_ERROR_INVALID_VALUE;

  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  client_index = t->pppoeclient_index;

  /* PAP client credentials -- cleanse old password before freeing */
  vec_free (upap[unit].us_user);
  upap[unit].us_user = pppox_dup_c_string_vec (username);
  upap[unit].us_userlen = upap[unit].us_user ? vec_len (upap[unit].us_user) - 1 : 0;
  if (upap[unit].us_passwd)
    OPENSSL_cleanse (upap[unit].us_passwd, vec_len (upap[unit].us_passwd));
  vec_free (upap[unit].us_passwd);
  upap[unit].us_passwd = pppox_dup_c_string_vec (password);
  upap[unit].us_passwdlen = upap[unit].us_passwd ? vec_len (upap[unit].us_passwd) - 1 : 0;

  /* CHAP client credentials -- cleanse old password before freeing */
  vec_free (chap_client[unit].us_user);
  chap_client[unit].us_user = pppox_dup_c_string_vec (username);
  chap_client[unit].us_userlen =
    chap_client[unit].us_user ? vec_len (chap_client[unit].us_user) - 1 : 0;
  if (chap_client[unit].us_passwd)
    OPENSSL_cleanse (chap_client[unit].us_passwd, vec_len (chap_client[unit].us_passwd));
  vec_free (chap_client[unit].us_passwd);
  chap_client[unit].us_passwd = pppox_dup_c_string_vec (password);
  chap_client[unit].us_passwdlen =
    chap_client[unit].us_passwd ? vec_len (chap_client[unit].us_passwd) - 1 : 0;

  /* Release ctrl_lock BEFORE calling pppoeclient_open_session(), which may
   * call pppox_lower_down() on a live session and re-acquire ctrl_lock. */
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  pppoeclient_set_auth (client_index, username, password);
  if (trigger_open)
    pppoeclient_open_session (client_index);

  return 0;
}

int
pppox_set_auth (u32 sw_if_index, u8 *username, u8 *password)
{
  return pppox_set_auth_internal (sw_if_index, username, password, 1);
}

int
pppox_set_auth_no_open (u32 sw_if_index, u8 *username, u8 *password)
{
  return pppox_set_auth_internal (sw_if_index, username, password, 0);
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  int is_add;
  u32 gateway;
} default_route_arg_t;

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  int is_add;
  ip6_address_t gateway;
} default_route6_arg_t;

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  u32 mtu;
} mtu_arg_t;

static void *default_route_callback (void *arg);
static void *default_route6_callback (void *arg);
static void *mtu_callback (void *arg);

int
pppox_set_add_default_route4 (u32 sw_if_index, u8 enabled)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;
  u8 want = !!enabled;
  default_route_arg_t a;
  u8 apply_now = 0;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  clib_memset (&a, 0, sizeof (a));
  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  t->add_default_route4 = want;
  ipcp_wantoptions[unit].default_route = want;
  if (t->ipv4_installed && t->his_addr != 0 && t->ipv4_default_route_installed != want)
    {
      a.unit = (int) unit;
      a.sw_if_index = sw_if_index;
      a.pppoeclient_index = t->pppoeclient_index;
      a.session_seq = t->session_seq;
      a.is_add = want;
      a.gateway = t->his_addr;
      apply_now = 1;
    }
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  if (apply_now)
    pppox_main_thread_effect ((void *) default_route_callback, (u8 *) &a, sizeof (a));

  return 0;
}

int
pppox_set_add_default_route6 (u32 sw_if_index, u8 enabled)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;
  u8 want = !!enabled;
  default_route6_arg_t a;
  u8 apply_now = 0;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  clib_memset (&a, 0, sizeof (a));
  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  t->add_default_route6 = want;
  if (t->ipv6_installed && !ip6_address_is_zero (&t->his_ipv6) &&
      t->default_route6_installed != want)
    {
      a.unit = (int) unit;
      a.sw_if_index = sw_if_index;
      a.pppoeclient_index = t->pppoeclient_index;
      a.session_seq = t->session_seq;
      a.is_add = want;
      a.gateway = t->his_ipv6;
      apply_now = 1;
    }
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  if (apply_now)
    pppox_main_thread_effect ((void *) default_route6_callback, (u8 *) &a, sizeof (a));

  return 0;
}

/* Convenience: set both IPv4 and IPv6 default route flags at once. */
int
pppox_set_add_default_route (u32 sw_if_index, u8 enabled)
{
  int rv;
  rv = pppox_set_add_default_route4 (sw_if_index, enabled);
  if (rv)
    return rv;
  return pppox_set_add_default_route6 (sw_if_index, enabled);
}

int
pppox_set_use_peer_dns (u32 sw_if_index, u8 enabled)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  t->use_peer_dns = !!enabled;
  ipcp_set_use_peer_dns (unit, t->use_peer_dns);
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  return 0;
}

int
pppox_set_configured_mru (u32 sw_if_index, u16 mru)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  t->configured_mru = mru;
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  return 0;
}

int
pppox_set_configured_mtu (u32 sw_if_index, u32 mtu)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;
  mtu_arg_t a;
  u8 apply_now = 0;

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0)
    return VNET_API_ERROR_INVALID_INTERFACE;

  clib_memset (&a, 0, sizeof (a));
  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  t->configured_mtu = mtu;
  if (t->negotiated_l3_mtu > 0)
    {
      a.unit = (int) unit;
      a.sw_if_index = sw_if_index;
      a.pppoeclient_index = t->pppoeclient_index;
      a.session_seq = t->session_seq;
      a.mtu = t->negotiated_l3_mtu;
      apply_now = 1;
    }
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  if (apply_now)
    pppox_main_thread_effect ((void *) mtu_callback, (u8 *) &a, sizeof (a));

  return 0;
}

u8
pppox_get_ppp_debug_runtime (u32 sw_if_index, pppox_ppp_debug_runtime_t *rt)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  u32 unit;

  if (rt == 0)
    return 0;

  clib_memset (rt, 0, sizeof (*rt));

  t = pppox_get_virtual_interface_by_sw_if_index (pom, sw_if_index, &unit);
  if (t == 0 || !pppox_unit_is_valid (unit))
    return 0;

  clib_spinlock_lock_if_init (&pom->ctrl_lock);
  rt->present = 1;
  rt->phase = phase[unit];
  rt->lcp_state = lcp_fsm[unit].state;
  rt->ipcp_state = ipcp_fsm[unit].state;
  rt->ipv6cp_state = ipv6cp_fsm[unit].state;
  rt->lcp_timeout = lcp_fsm[unit].timeouttime;
  rt->ipcp_timeout = ipcp_fsm[unit].timeouttime;
  rt->ipv6cp_timeout = ipv6cp_fsm[unit].timeouttime;
  rt->req_dns1 = ipcp_wantoptions[unit].req_dns1;
  rt->req_dns2 = ipcp_wantoptions[unit].req_dns2;
  rt->default_route4 = ipcp_wantoptions[unit].default_route;
  rt->negotiated_dns1 = ipcp_gotoptions[unit].dnsaddr[0];
  rt->negotiated_dns2 = ipcp_gotoptions[unit].dnsaddr[1];
  if (lcp_fsm[unit].state == OPENED)
    {
      lcp_options *go = &lcp_gotoptions[unit];
      lcp_options *ho = &lcp_hisoptions[unit];
      lcp_options *wo = &lcp_wantoptions[unit];
      rt->negotiated_mtu = ho->neg_mru ? ho->mru : PPP_MRU;
      rt->negotiated_mru = go->neg_mru ? clib_max (wo->mru, go->mru) : PPP_MRU;
    }
  clib_spinlock_unlock_if_init (&pom->ctrl_lock);

  return 1;
}

clib_error_t *
pppox_init (vlib_main_t *vm)
{
  pppox_main_t *pom = &pppox_main;

  pom->vnet_main = vnet_get_main ();
  pom->vlib_main = vm;
  pom->log_class = vlib_log_register_class ("pppoeclient", "pppd");
  pom->is_shutting_down = 0;
  clib_spinlock_init (&pom->ctrl_lock);
  magic_init ();
  chap_md5_init ();

  /* Resolve the pppox TX target node before any interface is created. */
  pppox_resolve_tx_node (vm);

  /* Handoff queue is allocated on demand by pppox_lazy_init() when the first
   * PPPoE client / PPPoX interface is created. */
  pom->input_fq_index = ~0;

  return 0;
}

VLIB_INIT_FUNCTION (pppox_init);

static clib_error_t *
pppox_exit (vlib_main_t *vm)
{
  pppox_main_t *pom = &pppox_main;
  u32 unit;

  (void) vm;
  pom->is_shutting_down = 1;
  for (unit = 0; unit < NUM_PPP; unit++)
    pppox_cleanup_virtual_interface (unit);
  OPENSSL_cleanse (passwd, sizeof (passwd));
  return 0;
}

VLIB_MAIN_LOOP_EXIT_FUNCTION (pppox_exit);
/* Plugin registration moved to pppoeclient.c; pppox is now compiled into
 * pppoeclient_plugin.so as of the pppox/pppoeclient merge. */
/* pppd-->vpp interaction. */

/********************************************************************
 *
 * output - Output PPP packet.
 *
 * Uses pppoeclient_output_ctrl_pkt() to build the complete PPPoE session
 * frame and send it directly to the physical interface, bypassing the
 * pppoeclient-session-output vector-node path.  The old path drops packets
 * when called from the main-thread process-node context.
 */
void
output (int unit, u8 *p, int len)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t = 0;

  if (unit < 0)
    return;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return;

  /* PPPoE removes the PPP address/control bytes (0xff03) before Ethernet
   * encapsulation; skip them and pass just PPP protocol + payload.
   * A well-formed pppd frame always carries the 2-byte address/control
   * header, but refuse to underflow len if a caller ever hands us less
   * than that. */
  if (PREDICT_FALSE (len < 2))
    return;
  p += 2;
  len -= 2;

  pppoeclient_output_ctrl_pkt (t->sw_if_index, p, len);
}

static pppox_virtual_interface_t *
pppox_match_callback_session (pppox_main_t *pom, int unit, u32 sw_if_index, u32 pppoeclient_index)
{
  pppox_virtual_interface_t *t;

  if (unit < 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0 || t->sw_if_index != sw_if_index || t->pppoeclient_index != pppoeclient_index)
    return 0;

  return t;
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  int is_add;
  u32 our_adr;
  u32 his_adr;
  u32 net_mask;
} ifaddr_arg_t;

static void *
ifaddr_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  ifaddr_arg_t *a = arg;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0)
    return 0;

  if (a->is_add)
    {
      if (t->delete_pending || !t->pppoe_session_allocated || t->session_seq != a->session_seq)
	return 0;

      if (t->ipv4_installed)
	{
	  pppox_apply_ipv4_address_and_peer_route (pom->vlib_main, t->sw_if_index, t->our_addr,
						   t->his_addr, 0);
	  t->ipv4_installed = 0;
	}

      t->our_addr = a->our_adr;
      t->his_addr = a->his_adr;
      pppox_apply_ipv4_address_and_peer_route (pom->vlib_main, t->sw_if_index, t->our_addr,
					       t->his_addr, 1);
      t->ipv4_installed = (t->our_addr != 0 || t->his_addr != 0);
    }
  else
    {
      u32 del_our = a->our_adr ? a->our_adr : t->our_addr;
      u32 del_his = a->his_adr ? a->his_adr : t->his_addr;

      if (t->ipv4_default_route_installed)
	{
	  pppox_apply_ipv4_default_route (a->sw_if_index, t->his_addr ? t->his_addr : del_his, 0);
	  t->ipv4_default_route_installed = 0;
	}

      if (t->ipv4_installed)
	{
	  pppox_apply_ipv4_address_and_peer_route (pom->vlib_main, a->sw_if_index, del_our, del_his,
						   0);
	  t->ipv4_installed = 0;
	}

      t->our_addr = 0;
      t->his_addr = 0;
    }

  return 0;
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  int is_add;
  ip6_address_t our_ipv6;
  ip6_address_t his_ipv6;
} if6addr_arg_t;

static void *
if6addr_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  if6addr_arg_t *a = arg;
  ip6_address_t zero_addr = { 0 };

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0)
    return 0;

  if (a->is_add)
    {
      if (t->delete_pending || !t->pppoe_session_allocated || t->session_seq != a->session_seq)
	return 0;

      if (t->default_route6_installed)
	{
	  pppox_apply_ipv6_default_route (t->sw_if_index, &t->his_ipv6, 0);
	  t->default_route6_installed = 0;
	}
      if (t->ipv6_installed)
	{
	  pppox_apply_ipv6_address_and_peer_route (pom->vlib_main, t->sw_if_index, &t->our_ipv6,
						   &t->his_ipv6, 0);
	  t->ipv6_installed = 0;
	}

      t->our_ipv6 = a->our_ipv6;
      t->his_ipv6 = a->his_ipv6;
      pppox_apply_ipv6_address_and_peer_route (pom->vlib_main, t->sw_if_index, &t->our_ipv6,
					       &t->his_ipv6, 1);
      t->ipv6_installed =
	(!ip6_address_is_zero (&t->our_ipv6) || !ip6_address_is_zero (&t->his_ipv6));

      if (t->add_default_route6 && !ip6_address_is_zero (&t->his_ipv6))
	{
	  pppox_apply_ipv6_default_route (t->sw_if_index, &t->his_ipv6, 1);
	  t->default_route6_installed = 1;
	}

      pppoeclient_set_ipv6_state (t->sw_if_index, &a->our_ipv6, &a->his_ipv6,
				  PPPOX_IPV6CP_PREFIX_LEN);
    }
  else
    {
      ip6_address_t del_our = !ip6_address_is_zero (&a->our_ipv6) ? a->our_ipv6 : t->our_ipv6;
      ip6_address_t del_his = !ip6_address_is_zero (&a->his_ipv6) ? a->his_ipv6 : t->his_ipv6;

      if (t->default_route6_installed)
	{
	  pppox_apply_ipv6_default_route (a->sw_if_index, &del_his, 0);
	  t->default_route6_installed = 0;
	}

      if (t->ipv6_installed)
	{
	  pppox_apply_ipv6_address_and_peer_route (pom->vlib_main, a->sw_if_index, &del_our,
						   &del_his, 0);
	  t->ipv6_installed = 0;
	}

      ip6_address_set_zero (&t->our_ipv6);
      ip6_address_set_zero (&t->his_ipv6);
      pppoeclient_set_ipv6_state (a->sw_if_index, &zero_addr, &zero_addr, 0);
    }

  return 0;
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
  u32 dns1;
  u32 dns2;
} dns_arg_t;

static void *
dns_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  dns_arg_t *a = arg;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0 || t->delete_pending)
    return 0;

  if ((a->dns1 != 0 || a->dns2 != 0) &&
      (!t->pppoe_session_allocated || t->session_seq != a->session_seq))
    return 0;

  pppoeclient_set_peer_dns (t->sw_if_index, a->dns1, a->dns2);

  return 0;
}

/* Execute a main-thread effect callback safely across single-core and
 * multi-worker setups: invoke directly only on the main thread when no
 * workers exist or the worker barrier is already held; otherwise enqueue an
 * asynchronous main-thread RPC via vlib_force_rpc_call_main_thread() so FIB,
 * adjacency, and interface mutations always run under the worker barrier
 * without deadlocking ctrl_lock. */
static_always_inline void
pppox_main_thread_effect (void *callback, u8 *args, u32 arg_size)
{
  if (vlib_get_thread_index () == 0 &&
      (vlib_num_workers () == 0 || vlib_worker_thread_barrier_held ()))
    {
      ((void (*) (void *)) callback) (args);
      return;
    }
  vlib_force_rpc_call_main_thread (callback, args, arg_size);
}

int
sifdns (int unit, u32 dns1, u32 dns2)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  dns_arg_t a;

  if (unit < 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.dns1 = dns1;
  a.dns2 = dns2;

  pppox_main_thread_effect ((void *) dns_callback, (u8 *) &a, sizeof (a));
  return 1;
}

int
cifdns (int unit)
{
  return sifdns (unit, 0, 0);
}

static void *
mtu_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  mtu_arg_t *a = arg;
  u32 effective_mtu;

  if (a->mtu == 0)
    return 0;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0 || t->delete_pending || !t->pppoe_session_allocated ||
      t->session_seq != a->session_seq)
    return 0;

  t->negotiated_l3_mtu = a->mtu;
  effective_mtu = (t->configured_mtu > 0) ? clib_min (a->mtu, t->configured_mtu) : a->mtu;
  vnet_sw_interface_set_mtu (pom->vnet_main, t->sw_if_index, effective_mtu);
  return 0;
}

void
pppox_set_interface_mtu (int unit, int mtu)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  mtu_arg_t a;

  if (unit < 0 || mtu <= 0)
    return;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.mtu = (u32) mtu;

  pppox_main_thread_effect ((void *) mtu_callback, (u8 *) &a, sizeof (a));
}

static void *
default_route_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  default_route_arg_t *a = arg;

  if (a->gateway == 0)
    return 0;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0)
    return 0;

  if (a->is_add)
    {
      if (t->delete_pending || !t->pppoe_session_allocated || t->session_seq != a->session_seq ||
	  !t->add_default_route4)
	return 0;

      if (!t->ipv4_default_route_installed)
	{
	  pppox_apply_ipv4_default_route (t->sw_if_index, a->gateway, 1);
	  t->ipv4_default_route_installed = 1;
	}
    }
  else
    {
      if (t->ipv4_default_route_installed)
	{
	  pppox_apply_ipv4_default_route (a->sw_if_index, a->gateway, 0);
	  t->ipv4_default_route_installed = 0;
	}
    }

  return 0;
}

static void *
default_route6_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  default_route6_arg_t *a = arg;

  if (ip6_address_is_zero (&a->gateway))
    return 0;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0)
    return 0;

  if (a->is_add)
    {
      if (t->delete_pending || !t->pppoe_session_allocated || t->session_seq != a->session_seq ||
	  !t->add_default_route6)
	return 0;

      if (!t->default_route6_installed)
	{
	  pppox_apply_ipv6_default_route (t->sw_if_index, &a->gateway, 1);
	  t->default_route6_installed = 1;
	}
    }
  else
    {
      if (t->default_route6_installed)
	{
	  pppox_apply_ipv6_default_route (a->sw_if_index, &a->gateway, 0);
	  t->default_route6_installed = 0;
	}
    }

  return 0;
}

/********************************************************************
 *
 * sifdefaultroute - assign a default route through the peer address.
 */
int
sifdefaultroute (int unit, u_int32_t ouraddr, u_int32_t gateway)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  default_route_arg_t a;

  (void) ouraddr;

  if (unit < 0 || gateway == 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.is_add = 1;
  a.gateway = gateway;

  pppox_main_thread_effect ((void *) default_route_callback, (u8 *) &a, sizeof (a));
  return 1;
}

/********************************************************************
 *
 * cifdefaultroute - remove the default route through the peer address.
 */
int
cifdefaultroute (int unit, u_int32_t ouraddr, u_int32_t gateway)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  default_route_arg_t a;

  (void) ouraddr;

  if (unit < 0 || gateway == 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.is_add = 0;
  a.gateway = gateway;

  pppox_main_thread_effect ((void *) default_route_callback, (u8 *) &a, sizeof (a));
  return 1;
}

/********************************************************************
 *
 * sifaddr - Config the interface IP addresses and netmask.
 */
int
sifaddr (int unit, u32 our_adr, u32 his_adr, u32 net_mask)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  ifaddr_arg_t a;

  (void) net_mask;
  if (unit < 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  /* NB: oss-pppd pass network endian u32 here, and vpp fib
   * parameter require u32 too, so not conversion here. */
  a.our_adr = our_adr;
  a.his_adr = his_adr;
  a.net_mask = 32;
  a.is_add = 1;

  pppox_main_thread_effect ((void *) ifaddr_callback, (u8 *) &a, sizeof (a));

  return 1;
}

/********************************************************************
 *
 * cifaddr - Clear the interface IP addresses, and delete routes
 * through the interface if possible.
 */

int
cifaddr (int unit, u32 our_adr, u32 his_adr)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  ifaddr_arg_t a;

  if (unit < 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.our_adr = our_adr ? our_adr : t->our_addr;
  a.his_adr = his_adr ? his_adr : t->his_addr;
  a.net_mask = 32;
  a.is_add = 0;

  pppox_main_thread_effect ((void *) ifaddr_callback, (u8 *) &a, sizeof (a));

  return 1;
}

int
sif6up (int unit)
{
  return (unit >= 0);
}

int
sif6down (int unit)
{
  return (unit >= 0);
}

int
sif6addr (int unit, const u8 *ourid, const u8 *hisid)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  if6addr_arg_t a;

  if (unit < 0 || ourid == 0 || hisid == 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.is_add = 1;
  pppox_make_ipv6_link_local_address (&a.our_ipv6, ourid);
  pppox_make_ipv6_link_local_address (&a.his_ipv6, hisid);

  pppox_main_thread_effect ((void *) if6addr_callback, (u8 *) &a, sizeof (a));

  return 1;
}

int
cif6addr (int unit, const u8 *ourid, const u8 *hisid)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  if6addr_arg_t a;

  if (unit < 0 || ourid == 0 || hisid == 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;
  a.is_add = 0;
  pppox_make_ipv6_link_local_address (&a.our_ipv6, ourid);
  pppox_make_ipv6_link_local_address (&a.his_ipv6, hisid);

  pppox_main_thread_effect ((void *) if6addr_callback, (u8 *) &a, sizeof (a));

  return 1;
}

typedef struct
{
  int unit;
  u32 sw_if_index;
  u32 pppoeclient_index;
  u32 session_seq;
} cleanup_arg_t;

static void *
cleanup_callback (void *arg)
{
  pppox_main_t *pom = &pppox_main;
  cleanup_arg_t *a = arg;
  pppox_virtual_interface_t *t;
  u32 client_index;
  u8 delete_pending;

  t = pppox_match_callback_session (pom, a->unit, a->sw_if_index, a->pppoeclient_index);
  if (t == 0 || t->session_seq != a->session_seq)
    return 0;

  client_index = t->pppoeclient_index;
  delete_pending = t->delete_pending;
  t->pppoe_session_allocated = 0;
  t->negotiated_l3_mtu = 0;

  if (client_index == ~0 || pom->is_shutting_down)
    return 0;

  /* Admin delete already performs a synchronous stop/teardown from the
   * pppoeclient side before freeing the PPPoX interface. The cleanup
   * callback should only trigger automatic reconnect for unexpected PPP
   * death, and must stay quiet while an explicit delete is in progress. */
  if (!delete_pending)
    {
      u8 reason = pppox_consume_auth_failed_flag (a->unit) ?
		    PPPOX_PPPOECLIENT_DISCONNECT_AUTH_FAIL :
		    PPPOX_PPPOECLIENT_DISCONNECT_PPP_DEAD;
      pppoeclient_restart_session_with_reason (client_index, reason);
    }

  return 0;
}

int
channel_cleanup (int unit)
{
  pppox_main_t *pom = &pppox_main;
  pppox_virtual_interface_t *t;
  cleanup_arg_t a;

  if (unit < 0)
    return 0;

  t = pppox_get_virtual_interface_by_unit (pom, (u32) unit);
  if (t == 0)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.unit = unit;
  a.sw_if_index = t->sw_if_index;
  a.pppoeclient_index = t->pppoeclient_index;
  a.session_seq = t->session_seq;

  /* Might be called in worker thread or without barrier, so marshal safely. */
  pppox_main_thread_effect ((void *) cleanup_callback, (u8 *) &a, sizeof (a));

  return 1;
}
