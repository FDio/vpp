/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/config_types.h>
#include <vnet/interface/config.h>
#include <memif/memif.h>
#include <memif/private.h>

/* the interfaces of type memif of a YAML config */

typedef struct
{
  u32 id;
  u8 *socket;
  u8 master;
  u32 mode;
  u32 ring_size, buffer_size, rx_queues, tx_queues;
  u8 *secret;
  u8 zero_copy, use_dma;
} memif_config_interface_t;

static clib_config_field_t memif_config_interface_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("id", memif_config_interface_t, id, clib_config_type_uint,
		     .help = "id of the interface on the socket, the peer has the same one"),
  CLIB_CONFIG_VALUE ("socket", memif_config_interface_t, socket, clib_config_type_string,
		     .help = "socket file, relative to the runtime directory unless it starts "
			     "with '/', 'abstract:<name>' for an abstract socket, memif.sock "
			     "if absent"),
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

/* The id of the socket of the file, the API and the interfaces refer to
   sockets by ids. Interfaces with the same file share the socket. */
static clib_error_t *
memif_config_socket_id (u8 *file, u32 *socket_id)
{
  memif_main_t *mm = &memif_main;
  memif_socket_file_t *msf;
  clib_error_t *err = 0;
  u8 *name, *c_file;
  u32 id = 1;

  if (!file)
    {
      *socket_id = 0;
      return 0;
    }

  c_file = format (0, "%v%c", file, 0);
  if (clib_socket_prefix_is_valid ((char *) c_file) || file[0] == '/')
    name = vec_dup (c_file);
  else
    name = format (0, "%s/%v%c", vlib_unix_get_runtime_dir (), file, 0);

  pool_foreach (msf, mm->socket_files)
    if (strcmp ((char *) msf->filename, (char *) name) == 0)
      {
	*socket_id = msf->socket_id;
	goto done;
      }

  while (hash_get (mm->socket_file_index_by_sock_id, id))
    id++;

  err = memif_socket_filename_add_del (1, id, (char *) c_file);
  if (!err)
    *socket_id = id;

done:
  vec_free (name);
  vec_free (c_file);
  return err;
}

static clib_error_t *
memif_config_interface_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  memif_config_interface_t *c = data;
  memif_create_if_args_t args = {
    .id = c->id,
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

  if ((err = memif_config_socket_id (c->socket, &args.socket_id)))
    return err;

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
