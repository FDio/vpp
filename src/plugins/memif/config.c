/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/config_types.h>
#include <vnet/interface/config.h>
#include <memif/memif.h>
#include <memif/private.h>

/* the memif section and the interfaces of type memif of a YAML config */

typedef struct
{
  u32 id;
  u8 *filename;
} memif_config_socket_t;

typedef struct
{
  memif_config_socket_t *sockets;
} memif_config_t;

static clib_config_field_t memif_config_socket_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE (
  "filename", memif_config_socket_t, filename, clib_config_type_string, .required = 1,
  .help = "path of the socket file, 'abstract:<name>' for an abstract socket"));

static clib_config_field_t memif_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_MAP ("sockets", memif_config_t, sockets, memif_config_socket_t, id,
		   clib_config_type_uint, memif_config_socket_fields, .min = 1,
		   .help = "sockets of the interfaces keyed by their ids, the socket 0 is "
			   "memif.sock of the runtime directory"));

static clib_error_t *
memif_config_apply (vlib_main_t *vm, void *data)
{
  memif_config_t *c = data;
  memif_config_socket_t *s;
  clib_error_t *err;

  vec_foreach (s, c->sockets)
    {
      u8 *filename = format (0, "%v%c", s->filename, 0);

      err = memif_socket_filename_add_del (1, s->id, (char *) filename);
      vec_free (filename);
      if (err)
	return clib_error_return (0, "socket %u: %U", s->id, format_clib_error, err);
    }
  return 0;
}

VLIB_YAML_CONFIG (memif_config_registration, "memif", .fields = memif_config_fields,
		  .data_size = sizeof (memif_config_t), .handler = memif_config_apply,
		  .in_main_loop = 1, .apply_before = (const char *[]) { "interfaces", 0 });

typedef struct
{
  u32 id, socket;
  u8 master;
  u32 mode;
  u32 ring_size, buffer_size, rx_queues, tx_queues;
  u8 *secret;
  u8 zero_copy, use_dma;
} memif_config_interface_t;

static clib_config_field_t memif_config_interface_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("id", memif_config_interface_t, id, clib_config_type_uint,
		     .help = "id of the interface on the socket, the peer has the same one"),
  CLIB_CONFIG_VALUE ("socket", memif_config_interface_t, socket, clib_config_type_uint,
		     .help = "id of the socket, 0 or one of memif.sockets"),
  CLIB_CONFIG_VALUE ("role", memif_config_interface_t, master, clib_config_type_enum,
		     .def = "slave",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "slave", 0 },
			 { "master", 1 },
			 {},
		       },
		     .help = "master listens on the socket, slave connects to it"),
  CLIB_CONFIG_VALUE ("mode", memif_config_interface_t, mode, clib_config_type_enum,
		     .def = "ethernet",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "ethernet", MEMIF_INTERFACE_MODE_ETHERNET },
			 { "ip", MEMIF_INTERFACE_MODE_IP },
			 { "punt-inject", MEMIF_INTERFACE_MODE_PUNT_INJECT },
			 {},
		       },
		     .help = "ethernet frames, IP packets, or packets punted and injected"),
  CLIB_CONFIG_VALUE ("ring-size", memif_config_interface_t, ring_size, clib_config_type_uint,
		     .def = "1024", .min = 1, .max = 32768, .help = "power of 2"),
  CLIB_CONFIG_VALUE ("buffer-size", memif_config_interface_t, buffer_size, clib_config_type_uint,
		     .def = "2048", .min = 1, .max = 65535, .help = "size of a buffer"),
  CLIB_CONFIG_VALUE ("rx-queues", memif_config_interface_t, rx_queues, clib_config_type_uint,
		     .def = "1", .min = 1, .max = 255, .help = "receive queues"),
  CLIB_CONFIG_VALUE ("tx-queues", memif_config_interface_t, tx_queues, clib_config_type_uint,
		     .def = "1", .min = 1, .max = 255, .help = "transmit queues"),
  CLIB_CONFIG_VALUE ("secret", memif_config_interface_t, secret, clib_config_type_string,
		     .help = "secret the peer has to give"),
  CLIB_CONFIG_VALUE ("zero-copy", memif_config_interface_t, zero_copy, clib_config_type_bool,
		     .def = "true", .help = "use the buffers of the ring without copying them"),
  CLIB_CONFIG_VALUE ("use-dma", memif_config_interface_t, use_dma, clib_config_type_bool,
		     .help = "copy with a DMA engine"));

static clib_error_t *
memif_config_interface_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  memif_config_interface_t *c = data;
  memif_create_if_args_t args = {
    .id = c->id,
    .socket_id = c->socket,
    .is_master = c->master,
    .is_zero_copy = c->zero_copy,
    .use_dma = c->use_dma,
    .mode = c->mode,
    .buffer_size = c->buffer_size,
    .rx_queues = c->rx_queues,
    .tx_queues = c->tx_queues,
  };
  clib_error_t *err;

  if (!is_pow2 (c->ring_size))
    return clib_error_return (0, "ring-size must be a power of 2");
  args.log2_ring_size = min_log2 (c->ring_size);

  /* The secret keeps its NUL, as the API and the peer's copy of it do. */
  if (c->secret)
    args.secret = format (0, "%v%c", c->secret, 0);

  err = memif_create_if (vm, &args);
  vec_free (args.secret);
  if (err)
    return err;

  *sw_if_index = args.sw_if_index;
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (memif_interface_config_type) = {
  .name = "memif",
  .help = "shared memory interface",
  .fields = memif_config_interface_fields,
  .data_size = sizeof (memif_config_interface_t),
  .opaque = memif_config_interface_create,
};
