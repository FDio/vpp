/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <af_xdp/af_xdp.h>

/* the interfaces of type af_xdp of a YAML config */

typedef struct
{
  u8 *host_if, *prog, *netns;
  u32 mode;
  u32 rx_queue_size, tx_queue_size, num_rx_queues, busy_poll_usecs, busy_poll_budget;
  u8 mac_reuse, multi_buffer, syscall_lock;
} af_xdp_config_interface_t;

/* a number of queues, or all the queues of the host interface */
static u8 *
af_xdp_config_parse_queues (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  if (vec_is_cstr (text, "all"))
    {
      *(u32 *) dst = AF_XDP_NUM_RX_QUEUES_ALL;
      return 0;
    }
  return clib_config_type_uint.parse (f, text, dst, size);
}

static u8 *
af_xdp_config_format_queues (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  if (*(u32 *) src == AF_XDP_NUM_RX_QUEUES_ALL)
    return format (s, "all");
  return clib_config_type_uint.format (s, f, src, size);
}

static const clib_config_type_t af_xdp_config_type_queues = {
  .name = "queues",
  .json_types = CLIB_CONFIG_JSON_STRING | CLIB_CONFIG_JSON_INTEGER,
  .help = "a number or 'all'",
  .parse = af_xdp_config_parse_queues,
  .format = af_xdp_config_format_queues,
};

static clib_config_field_t af_xdp_config_interface_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("host-if", af_xdp_config_interface_t, host_if, clib_config_type_string,
		     .required = 1, .help = "name of the interface on the host"),
  CLIB_CONFIG_VALUE ("netns", af_xdp_config_interface_t, netns, clib_config_type_string,
		     .help = "network namespace of the host interface"),
  CLIB_CONFIG_VALUE ("prog", af_xdp_config_interface_t, prog, clib_config_type_string,
		     .help = "XDP program, a file name which libxdp finds or a path"),
  CLIB_CONFIG_VALUE ("mode", af_xdp_config_interface_t, mode, clib_config_type_enum, .def = "auto",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "auto", AF_XDP_MODE_AUTO },
			 { "copy", AF_XDP_MODE_COPY },
			 { "zero-copy", AF_XDP_MODE_ZERO_COPY },
			 {},
		       },
		     .help = "copy or zero copy, auto uses what the driver of the host supports"),
  CLIB_CONFIG_VALUE ("num-rx-queues", af_xdp_config_interface_t, num_rx_queues,
		     af_xdp_config_type_queues, .def = "1", .min = 1, .max = CLIB_U16_MAX,
		     .help = "number of receive queues, or all of the host interface"),
  CLIB_CONFIG_VALUE ("rx-queue-size", af_xdp_config_interface_t, rx_queue_size,
		     clib_config_type_uint, .max = CLIB_U16_MAX,
		     .help = "size of the receive queues, a power of 2"),
  CLIB_CONFIG_VALUE ("tx-queue-size", af_xdp_config_interface_t, tx_queue_size,
		     clib_config_type_uint, .max = CLIB_U16_MAX,
		     .help = "size of the transmit queues, a power of 2"),
  CLIB_CONFIG_VALUE ("busy-poll-usecs", af_xdp_config_interface_t, busy_poll_usecs,
		     clib_config_type_uint, .help = "enable busy polling, with this timeout"),
  CLIB_CONFIG_VALUE ("busy-poll-budget", af_xdp_config_interface_t, busy_poll_budget,
		     clib_config_type_uint, .max = CLIB_U16_MAX,
		     .help = "packets of a busy poll, enables busy polling"),
  CLIB_CONFIG_VALUE ("mac-reuse", af_xdp_config_interface_t, mac_reuse, clib_config_type_bool,
		     .help = "use the MAC address of the host interface"),
  CLIB_CONFIG_VALUE ("multi-buffer", af_xdp_config_interface_t, multi_buffer, clib_config_type_bool,
		     .help = "receive and send packets in several buffers"),
  CLIB_CONFIG_VALUE ("syscall-lock", af_xdp_config_interface_t, syscall_lock, clib_config_type_bool,
		     .def = "true",
		     .help = "lock the system calls of the queues shared by the threads"));

static u8 *
af_xdp_config_cstring (u8 *s)
{
  return s ? format (0, "%v%c", s, 0) : 0;
}

static clib_error_t *
af_xdp_config_interface_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  af_xdp_config_interface_t *c = data;
  af_xdp_create_if_args_t args = {
    .linux_ifname = (char *) af_xdp_config_cstring (c->host_if),
    .name = (char *) format (0, "%s%c", name, 0),
    .prog = (char *) af_xdp_config_cstring (c->prog),
    .netns = (char *) af_xdp_config_cstring (c->netns),
    .mode = c->mode,
    .rxq_size = c->rx_queue_size,
    .txq_size = c->tx_queue_size,
    .rxq_num = c->num_rx_queues,
    .busy_poll_usecs = c->busy_poll_usecs,
    .busy_poll_budget = c->busy_poll_budget,
  };
  clib_error_t *err;

  if (c->mac_reuse)
    args.flags |= AF_XDP_CREATE_FLAGS_MAC_REUSE;
  if (c->multi_buffer)
    args.flags |= AF_XDP_CREATE_FLAGS_MULTI_BUFFER;
  if (!c->syscall_lock)
    args.flags |= AF_XDP_CREATE_FLAGS_NO_SYSCALL_LOCK;

  af_xdp_create_if (vm, &args);
  err = args.error;
  if (!err && args.rv)
    err = clib_error_return (0, "failed to create the interface: %d", args.rv);
  if (!err)
    *sw_if_index = args.sw_if_index;

  vec_free (args.linux_ifname);
  vec_free (args.name);
  vec_free (args.prog);
  vec_free (args.netns);
  return err;
}

VNET_INTERFACE_CONFIG_TYPE (af_xdp_interface_config_type) = {
  .name = "af_xdp",
  .help = "interface which sends and receives with AF_XDP sockets on an interface of the host",
  .fields = af_xdp_config_interface_fields,
  .data_size = sizeof (af_xdp_config_interface_t),
  .opaque = af_xdp_config_interface_create,
};
