/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/ip/ip_types.h>
#include <tap/tap.h>
#include <vnet/ip/config_types.h>
#include <vnet/ethernet/config_types.h>
#include <vnet/interface/config.h>

typedef struct
{
  u8 *name, *namespace, *bridge;
  mac_address_t mac;
  u32 mtu;
  ip_prefix_t ip4, ip6;
  ip_address_t ip4_gw, ip6_gw;
} tap_host_config_t;

typedef struct
{
  u32 num_rx_queues, num_tx_queues, rx_queue_size, tx_queue_size;
  u32 *flags;
  tap_host_config_t host;
  u8 *vdpa;
} tap_interface_config_t;

static clib_config_choice_t tap_config_flag_choices[] = {
  { "gso", TAP_FLAG_GSO },
  { "gro-coalesce", TAP_FLAG_GRO_COALESCE },
  { "csum-offload", TAP_FLAG_CSUM_OFFLOAD },
  { "persist", TAP_FLAG_PERSIST },
  { "attach", TAP_FLAG_ATTACH },
  { "packed", TAP_FLAG_PACKED },
  { "in-order", TAP_FLAG_IN_ORDER },
  { "consistent-qp", TAP_FLAG_CONSISTENT_QP },
  {},
};

#define TAP_HOST_CONFIG_NAMES                                                                      \
  CLIB_CONFIG_VALUE ("name", tap_host_config_t, name, clib_config_type_string,                     \
		     .help = "name of the host interface"),                                        \
    CLIB_CONFIG_VALUE ("namespace", tap_host_config_t, namespace, clib_config_type_string,         \
		       .help = "network namespace of the host interface")

#define TAP_HOST_CONFIG_ETHERNET                                                                   \
  CLIB_CONFIG_VALUE ("bridge", tap_host_config_t, bridge, clib_config_type_string,                 \
		     .help = "bridge the host interface is added to"),                             \
    CLIB_CONFIG_VALUE ("mac-address", tap_host_config_t, mac, vnet_config_type_mac_address,        \
		       .help = "MAC address of the host interface")

#define TAP_HOST_CONFIG_IP                                                                         \
  CLIB_CONFIG_VALUE ("mtu", tap_host_config_t, mtu, clib_config_type_uint, .min = 64,              \
		     .help = "MTU of the host interface"),                                         \
    CLIB_CONFIG_VALUE ("ip4", tap_host_config_t, ip4, vnet_config_type_ip4_interface_address,      \
		       .help = "IPv4 address of the host interface, e.g. 10.0.0.2/24"),            \
    CLIB_CONFIG_VALUE ("ip6", tap_host_config_t, ip6, vnet_config_type_ip6_interface_address,      \
		       .help = "IPv6 address of the host interface"),                              \
    CLIB_CONFIG_VALUE ("ip4-gw", tap_host_config_t, ip4_gw, vnet_config_type_ip_address,           \
		       .help = "IPv4 default gateway of the host"),                                \
    CLIB_CONFIG_VALUE ("ip6-gw", tap_host_config_t, ip6_gw, vnet_config_type_ip_address,           \
		       .help = "IPv6 default gateway of the host")

/* a tun has no MAC address and is not added to a bridge */
static clib_config_field_t tap_host_config_fields[] =
  CLIB_CONFIG_FIELDS (TAP_HOST_CONFIG_NAMES, TAP_HOST_CONFIG_ETHERNET, TAP_HOST_CONFIG_IP);

static clib_config_field_t tun_host_config_fields[] =
  CLIB_CONFIG_FIELDS (TAP_HOST_CONFIG_NAMES, TAP_HOST_CONFIG_IP);

#define TAP_INTERFACE_CONFIG_FIELDS(host_fields)                                                   \
  CLIB_CONFIG_VALUE ("num-rx-queues", tap_interface_config_t, num_rx_queues,                       \
		     clib_config_type_uint, .def = "1", .min = 1, .max = CLIB_U16_MAX,             \
		     .help = "number of receive queues"),                                          \
    CLIB_CONFIG_VALUE ("num-tx-queues", tap_interface_config_t, num_tx_queues,                     \
		       clib_config_type_uint, .def = "1", .min = 1, .max = CLIB_U16_MAX,           \
		       .help = "number of transmit queues"),                                       \
    CLIB_CONFIG_VALUE ("rx-queue-size", tap_interface_config_t, rx_queue_size,                     \
		       clib_config_type_uint, .max = CLIB_U16_MAX,                                 \
		       .help = "size of the receive queues"),                                      \
    CLIB_CONFIG_VALUE ("tx-queue-size", tap_interface_config_t, tx_queue_size,                     \
		       clib_config_type_uint, .max = CLIB_U16_MAX,                                 \
		       .help = "size of the transmit queues"),                                     \
    CLIB_CONFIG_LIST ("flags", tap_interface_config_t, flags, u32, clib_config_type_enum,          \
		      .choices = tap_config_flag_choices, .help = "features of the interface"),    \
    CLIB_CONFIG_SECTION ("host", tap_interface_config_t, host, host_fields,                        \
			 .help = "the interface on the host side")

/* vhost-vdpa has no tun mode */
static clib_config_field_t tap_interface_config_fields[] = CLIB_CONFIG_FIELDS (
  TAP_INTERFACE_CONFIG_FIELDS (tap_host_config_fields),
  CLIB_CONFIG_VALUE ("vdpa", tap_interface_config_t, vdpa, clib_config_type_string,
		     .help = "vhost-vdpa device used as the backend instead of vhost-net, "
			     "e.g. /dev/vhost-vdpa-0"));

static clib_config_field_t tun_interface_config_fields[] =
  CLIB_CONFIG_FIELDS (TAP_INTERFACE_CONFIG_FIELDS (tun_host_config_fields));
/* the tap code takes C strings in vectors */
static u8 *
tap_config_cstring (u8 *s)
{
  return s ? format (0, "%v%c", s, 0) : 0;
}

static clib_error_t *
tap_config_create (vlib_main_t *vm, char *name, void *data, u32 tap_flags, u32 *sw_if_index)
{
  tap_interface_config_t *c = data;
  tap_host_config_t *h = &c->host;
  tap_create_if_args_t args = {
    .id = ~0,
    .num_rx_queues = c->num_rx_queues,
    .num_tx_queues = c->num_tx_queues,
    .rx_ring_sz = c->rx_queue_size,
    .tx_ring_sz = c->tx_queue_size,
    .if_name = format (0, "%s%c", name, 0),
    .host_if_name = tap_config_cstring (h->name),
    .host_namespace = tap_config_cstring (h->namespace),
    .host_bridge = tap_config_cstring (h->bridge),
    .vdpa_path = tap_config_cstring (c->vdpa),
    .host_mac_addr = h->mac,
    .host_mtu_set = h->mtu != 0,
    .host_mtu_size = h->mtu,
    .tap_flags = tap_flags,
  };
  clib_error_t *err = 0;
  u32 *f;

  vec_foreach (f, c->flags)
    args.tap_flags |= *f;

  if (h->ip4.len)
    {
      args.host_ip4_addr = ip_addr_v4 (&h->ip4.addr);
      args.host_ip4_prefix_len = h->ip4.len;
    }
  if (h->ip6.len)
    {
      args.host_ip6_addr = ip_addr_v6 (&h->ip6.addr);
      args.host_ip6_prefix_len = h->ip6.len;
    }

  if (h->bridge && (h->ip4.len || h->ip6.len))
    {
      err = clib_error_return (0, "host bridge and host addresses can not be given together");
      goto done;
    }

  if (!ip_address_is_zero (&h->ip4_gw))
    {
      if (ip_addr_version (&h->ip4_gw) != AF_IP4)
	{
	  err = clib_error_return (0, "host ip4-gw is not an IPv4 address");
	  goto done;
	}
      args.host_ip4_gw = ip_addr_v4 (&h->ip4_gw);
      args.host_ip4_gw_set = 1;
    }
  if (!ip_address_is_zero (&h->ip6_gw))
    {
      if (ip_addr_version (&h->ip6_gw) != AF_IP6)
	{
	  err = clib_error_return (0, "host ip6-gw is not an IPv6 address");
	  goto done;
	}
      args.host_ip6_gw = ip_addr_v6 (&h->ip6_gw);
      args.host_ip6_gw_set = 1;
    }

  vlib_worker_thread_barrier_sync (vm);
  tap_create_if (vm, &args);
  vlib_worker_thread_barrier_release (vm);
  if (args.rv)
    {
      err = args.error ?
	      args.error :
	      clib_error_return (0, "failed to create the tap: %U", format_vnet_api_errno, args.rv);
      goto done;
    }
  *sw_if_index = args.sw_if_index;

done:
  vec_free (args.if_name);
  vec_free (args.host_if_name);
  vec_free (args.host_namespace);
  vec_free (args.host_bridge);
  vec_free (args.vdpa_path);
  return err;
}

static clib_error_t *
tap_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  return tap_config_create (vm, name, data, 0, sw_if_index);
}

static clib_error_t *
tun_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  return tap_config_create (vm, name, data, TAP_FLAG_TUN, sw_if_index);
}

VNET_INTERFACE_CONFIG_TYPE (tap_interface_config_type) = {
  .name = "tap",
  .help = "tap interface, with a host interface in the kernel",
  .fields = tap_interface_config_fields,
  .data_size = sizeof (tap_interface_config_t),
  .opaque = tap_interface_config_create,
};

VNET_INTERFACE_CONFIG_TYPE (tun_interface_config_type) = {
  .name = "tun",
  .help = "tun interface, which carries IP packets, with a host interface in the kernel",
  .fields = tun_interface_config_fields,
  .data_size = sizeof (tap_interface_config_t),
  .opaque = tun_interface_config_create,
};
