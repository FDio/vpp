/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <vnet/api_errno.h>
#include <af_packet/af_packet.h>

/* the interfaces of type af_packet of a YAML config */

typedef struct
{
  u8 *host_if;
  u32 mode;
  u32 num_rx_queues, num_tx_queues;
  u32 rx_frame_size, tx_frame_size, rx_frames_per_block, tx_frames_per_block;
  u8 qdisc_bypass, cksum_gso, tpacket_v2;
} af_packet_config_interface_t;

static clib_config_field_t af_packet_config_interface_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("host-if", af_packet_config_interface_t, host_if, clib_config_type_string,
		     .required = 1, .help = "name of the interface on the host"),
  CLIB_CONFIG_VALUE ("mode", af_packet_config_interface_t, mode, clib_config_type_enum,
		     .def = "ethernet",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "ethernet", AF_PACKET_IF_MODE_ETHERNET },
			 { "ip", AF_PACKET_IF_MODE_IP },
			 {},
		       },
		     .help = "ethernet frames or IP packets, for a host interface without L2"),
  CLIB_CONFIG_VALUE ("num-rx-queues", af_packet_config_interface_t, num_rx_queues,
		     clib_config_type_uint, .def = "1", .min = 1, .max = CLIB_U8_MAX,
		     .help = "number of receive queues"),
  CLIB_CONFIG_VALUE ("num-tx-queues", af_packet_config_interface_t, num_tx_queues,
		     clib_config_type_uint, .def = "1", .min = 1, .max = CLIB_U8_MAX,
		     .help = "number of transmit queues"),
  CLIB_CONFIG_VALUE ("rx-frame-size", af_packet_config_interface_t, rx_frame_size,
		     clib_config_type_uint, .help = "size of a frame of the receive ring"),
  CLIB_CONFIG_VALUE ("tx-frame-size", af_packet_config_interface_t, tx_frame_size,
		     clib_config_type_uint, .help = "size of a frame of the transmit ring"),
  CLIB_CONFIG_VALUE ("rx-frames-per-block", af_packet_config_interface_t, rx_frames_per_block,
		     clib_config_type_uint, .help = "frames in a block of the receive ring"),
  CLIB_CONFIG_VALUE ("tx-frames-per-block", af_packet_config_interface_t, tx_frames_per_block,
		     clib_config_type_uint, .help = "frames in a block of the transmit ring"),
  CLIB_CONFIG_VALUE ("qdisc-bypass", af_packet_config_interface_t, qdisc_bypass,
		     clib_config_type_bool, .def = "true",
		     .help = "send packets past the queueing discipline of the kernel"),
  CLIB_CONFIG_VALUE ("cksum-gso", af_packet_config_interface_t, cksum_gso, clib_config_type_bool,
		     .def = "true", .help = "checksum and segmentation offload"),
  CLIB_CONFIG_VALUE ("tpacket-v2", af_packet_config_interface_t, tpacket_v2, clib_config_type_bool,
		     .help = "use the version 2 of the packet socket rings, not 3"));

static clib_error_t *
af_packet_config_interface_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  af_packet_config_interface_t *c = data;
  af_packet_create_if_arg_t args = {
    .host_if_name = format (0, "%v%c", c->host_if, 0),
    .mode = c->mode,
    .num_rxqs = c->num_rx_queues,
    .num_txqs = c->num_tx_queues,
    .rx_frame_size = c->rx_frame_size,
    .tx_frame_size = c->tx_frame_size,
    .rx_frames_per_block = c->rx_frames_per_block,
    .tx_frames_per_block = c->tx_frames_per_block,
    .is_v2 = c->tpacket_v2,
  };
  clib_error_t *err = 0;
  int rv;

  if (c->qdisc_bypass)
    args.flags |= AF_PACKET_IF_FLAGS_QDISC_BYPASS;
  if (c->cksum_gso)
    args.flags |= AF_PACKET_IF_FLAGS_CKSUM_GSO;

  rv = af_packet_create_if (&args);
  if (rv == VNET_API_ERROR_SYSCALL_ERROR_1)
    err = clib_error_return_unix (0, "host interface %v", c->host_if);
  else if (rv)
    err = clib_error_return (0, "host interface %v: %U", c->host_if, format_vnet_api_errno, rv);
  else
    *sw_if_index = args.sw_if_index;

  vec_free (args.host_if_name);
  return err;
}

VNET_INTERFACE_CONFIG_TYPE (af_packet_interface_config_type) = {
  .name = "af_packet",
  .help = "interface which sends and receives with a packet socket on an interface of the host",
  .fields = af_packet_config_interface_fields,
  .data_size = sizeof (af_packet_config_interface_t),
  .opaque = af_packet_config_interface_create,
};
