/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco Systems, Inc.
 */

#include <strings.h>
#include <vnet/vnet.h>
#include <vnet/interface/config.h>
#include <dpdk/device/dpdk.h>

/* the dpdk section of a YAML config, and the interfaces of type dpdk */

typedef struct
{
  /* the number of the port when it is the entry of a map */
  u32 id;
  u32 num_rx_queues, num_tx_queues, num_rx_desc, num_tx_desc, max_lro_pkt_size;
  clib_bitmap_t *workers, *rss_queues;
  u64 *rss;
  u8 rx_interrupts, tso;
} dpdk_port_yaml_t;

typedef struct
{
  u8 *id, *devargs, *bind;
  /* the config of all the ports of the device, a port overrides it */
  dpdk_port_yaml_t base;
  dpdk_port_yaml_t *ports;
} dpdk_device_yaml_t;

typedef struct
{
  u8 hugetlb, telemetry;
  u8 tcp_udp_checksum, outer_checksum_offload, tx_checksum_offload, multi_seg;
  u8 mbuf_fast_free, lro;
  u32 max_simd_bitwidth;
  f64 link_state_poll_interval, stats_poll_interval;
  u8 **eal_args;
  dpdk_device_yaml_t *devices;
} dpdk_yaml_config_t;

typedef struct
{
  u8 *device;
  u32 port;
} dpdk_interface_yaml_t;

static const clib_config_choice_t dpdk_yaml_rss_choices[] = {
#define _(n, f, s) { s, f },
  foreach_dpdk_rss_hf
#undef _
  {},
};

#define DPDK_PORT_MEMBER(x)   x
#define DPDK_DEVICE_MEMBER(x) base.x

#define DPDK_PORT_YAML_FIELDS(T, M)                                                                \
  CLIB_CONFIG_VALUE ("num-rx-queues", T, M (num_rx_queues), clib_config_type_uint,                 \
		     .help = "number of receive queues"),                                          \
    CLIB_CONFIG_VALUE ("num-tx-queues", T, M (num_tx_queues), clib_config_type_uint,               \
		       .help = "number of transmit queues"),                                       \
    CLIB_CONFIG_VALUE ("num-rx-desc", T, M (num_rx_desc), clib_config_type_uint,                   \
		       .help = "size of the receive queues"),                                      \
    CLIB_CONFIG_VALUE ("num-tx-desc", T, M (num_tx_desc), clib_config_type_uint,                   \
		       .help = "size of the transmit queues"),                                     \
    CLIB_CONFIG_VALUE ("workers", T, M (workers), clib_config_type_bitmap,                         \
		       .help = "workers which the receive queues are assigned to, one each"),      \
    CLIB_CONFIG_LIST ("rss", T, M (rss), u64, clib_config_type_enum,                               \
		      .choices = dpdk_yaml_rss_choices,                                            \
		      .help = "packets hashed to the receive queues, e.g. ipv4-tcp"),              \
    CLIB_CONFIG_VALUE ("rss-queues", T, M (rss_queues), clib_config_type_bitmap,                   \
		       .help = "receive queues which the hash selects from"),                      \
    CLIB_CONFIG_VALUE ("rx-interrupts", T, M (rx_interrupts), clib_config_type_bool,               \
		       .absent_is_ones = 1,                                                        \
		       .help = "interrupts of the receive queues, if the driver has them"),        \
    CLIB_CONFIG_VALUE ("tso", T, M (tso), clib_config_type_bool, .absent_is_ones = 1,              \
		       .help = "TCP segmentation offload, if the driver has it"),                  \
    CLIB_CONFIG_VALUE ("max-lro-pkt-size", T, M (max_lro_pkt_size), clib_config_type_uint,         \
		       .help = "largest packet of large receive offload")

static clib_config_field_t dpdk_port_yaml_fields[] =
  CLIB_CONFIG_FIELDS (DPDK_PORT_YAML_FIELDS (dpdk_port_yaml_t, DPDK_PORT_MEMBER));

static clib_config_field_t dpdk_device_yaml_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("bind", dpdk_device_yaml_t, bind, clib_config_type_string,
		     .help = "kernel driver a PCI device is bound to, e.g. vfio-pci or "
			     "uio_pci_generic; it is not bound if absent"),
  CLIB_CONFIG_VALUE ("devargs", dpdk_device_yaml_t, devargs, clib_config_type_string,
		     .help = "arguments of EAL for the device"),
  DPDK_PORT_YAML_FIELDS (dpdk_device_yaml_t, DPDK_DEVICE_MEMBER),
  CLIB_CONFIG_MAP ("ports", dpdk_device_yaml_t, ports, dpdk_port_yaml_t, id, clib_config_type_uint,
		   dpdk_port_yaml_fields, .max = CLIB_U16_MAX,
		   .help = "settings of the ports of the device, keyed by their numbers among "
			   "the ports of the device; they are used by the interface of the "
			   "port and replace the settings of the device"));

static clib_config_field_t dpdk_yaml_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("hugetlb", dpdk_yaml_config_t, hugetlb, clib_config_type_bool, .def = "true",
		     .help = "EAL uses hugepages"),
  CLIB_CONFIG_VALUE ("telemetry", dpdk_yaml_config_t, telemetry, clib_config_type_bool,
		     .help = "telemetry thread of DPDK"),
  CLIB_CONFIG_VALUE ("tcp-udp-checksum", dpdk_yaml_config_t, tcp_udp_checksum,
		     clib_config_type_bool, .help = "offload of the TCP and UDP checksums"),
  CLIB_CONFIG_VALUE ("outer-checksum-offload", dpdk_yaml_config_t, outer_checksum_offload,
		     clib_config_type_bool,
		     .help = "offload of the outer checksums, needs tcp-udp-checksum"),
  CLIB_CONFIG_VALUE ("tx-checksum-offload", dpdk_yaml_config_t, tx_checksum_offload,
		     clib_config_type_bool, .def = "true",
		     .help = "offload of the checksums on tx"),
  CLIB_CONFIG_VALUE ("multi-seg", dpdk_yaml_config_t, multi_seg, clib_config_type_bool,
		     .def = "true", .help = "packets of several buffers"),
  CLIB_CONFIG_VALUE ("mbuf-fast-free", dpdk_yaml_config_t, mbuf_fast_free, clib_config_type_bool,
		     .help = "fast free of the buffers sent"),
  CLIB_CONFIG_VALUE ("lro", dpdk_yaml_config_t, lro, clib_config_type_bool,
		     .help = "large receive offload"),
  CLIB_CONFIG_VALUE ("max-simd-bitwidth", dpdk_yaml_config_t, max_simd_bitwidth,
		     clib_config_type_enum, .def = "default",
		     .choices =
		       (clib_config_choice_t[]) { { "default", DPDK_MAX_SIMD_BITWIDTH_DEFAULT },
						  { "256", DPDK_MAX_SIMD_BITWIDTH_256 },
						  { "512", DPDK_MAX_SIMD_BITWIDTH_512 },
						  {} },
		     .help = "widest SIMD of the drivers"),
  CLIB_CONFIG_VALUE ("link-state-poll-interval", dpdk_yaml_config_t, link_state_poll_interval,
		     clib_config_type_float, .help = "seconds between the polls of the link state"),
  CLIB_CONFIG_VALUE ("stats-poll-interval", dpdk_yaml_config_t, stats_poll_interval,
		     clib_config_type_float, .help = "seconds between the polls of the counters"),
  CLIB_CONFIG_LIST ("eal-args", dpdk_yaml_config_t, eal_args, u8 *, clib_config_type_string,
		    .help = "arguments which EAL gets as they are"),
  CLIB_CONFIG_MAP ("devices", dpdk_yaml_config_t, devices, dpdk_device_yaml_t, id,
		   clib_config_type_string, dpdk_device_yaml_fields,
		   .help = "devices keyed by bus/name: pci/0000:01:00.0, vmbus/<uuid> or "
			   "vdev/<name>; if there is a pci or vmbus device, only these are "
			   "probed"));

/* the key of a device as DPDK writes it: bus/name, with the address of a PCI
   or VMBus device in its canonical form; 0 and an error if it is not */
static u8 *
dpdk_yaml_device_key (u8 *key, dpdk_device_addr_type_t *type, void *addr, clib_error_t **error)
{
  unformat_input_t in;
  u8 *s = 0, *name = 0;

  *error = 0;
  unformat_init_string (&in, (char *) key, vec_len (key));
  if (unformat (&in, "pci/%U", unformat_vlib_pci_addr, addr))
    {
      *type = VNET_DEV_ADDR_PCI;
      s = format (0, "pci/%U", format_vlib_pci_addr, addr);
    }
  else if (unformat (&in, "vmbus/%U", unformat_vlib_vmbus_addr, addr))
    {
      *type = VNET_DEV_ADDR_VMBUS;
      s = format (0, "vmbus/%U", format_vlib_vmbus_addr, addr);
    }
  else if (unformat (&in, "vdev/%v", &name))
    {
      *type = VNET_DEV_ADDR_ANY;
      s = vec_dup (key);
    }
  else
    *error =
      clib_error_return (0, "device '%v' is not pci/<address>, vmbus/<uuid> or vdev/<name>", key);

  if (s && unformat_check_input (&in) != UNFORMAT_END_OF_INPUT)
    {
      *error = clib_error_return (0, "device '%v' has more than its address", key);
      vec_free (s);
    }
  vec_free (name);
  unformat_free (&in);
  return s;
}

static int
dpdk_yaml_key_is (u8 *a, u8 *b)
{
  return vec_len (a) == vec_len (b) && !strncasecmp ((char *) a, (char *) b, vec_len (a));
}

static u8 *
dpdk_yaml_rte_device_key (const struct rte_device *dev)
{
  return format (0, "%s/%s", rte_bus_name (rte_dev_bus (dev)), rte_dev_name (dev));
}

/* the number of the port among the ports of its device */
static u32
dpdk_yaml_port_index (u16 port_id, const struct rte_device *dev)
{
  u32 n = 0;
  u16 p;

  RTE_ETH_FOREACH_DEV_OF (p, dev)
  {
    if (p == port_id)
      return n;
    n++;
  }
  return ~0;
}

dpdk_device_config_t *
dpdk_port_config_find (u16 port_id, struct rte_eth_dev_info *di)
{
  dpdk_config_main_t *conf = &dpdk_config_main;
  dpdk_port_config_t *pc, *all = 0, *found = 0;
  u32 index;
  u8 *key;

  if (!conf->yaml || !di->device)
    return 0;

  key = dpdk_yaml_rte_device_key (di->device);
  index = dpdk_yaml_port_index (port_id, di->device);
  vec_foreach (pc, conf->port_confs)
    {
      if (!dpdk_yaml_key_is (pc->device, key))
	continue;
      if (pc->index == index)
	found = pc;
      else if (pc->index == ~0)
	all = pc;
    }
  vec_free (key);

  found = found ? found : all;
  return found ? &found->conf : 0;
}

/* the config of a port: its settings, or those of its device */
static clib_error_t *
dpdk_yaml_port_config (dpdk_device_config_t *c, dpdk_port_yaml_t *dev, dpdk_port_yaml_t *port,
		       u8 *key)
{
  clib_bitmap_t *workers = port->workers ? port->workers : dev->workers;
  clib_bitmap_t *rss_queues = port->rss_queues ? port->rss_queues : dev->rss_queues;
  u64 *rss = port->rss ? port->rss : dev->rss;
  u8 rx_interrupts = port->rx_interrupts != 0xff ? port->rx_interrupts : dev->rx_interrupts;
  u8 tso = port->tso != 0xff ? port->tso : dev->tso;
  u64 *r;

#define _(x) c->x = port->x ? port->x : dev->x;
  _ (num_rx_queues)
  _ (num_tx_queues)
  _ (num_rx_desc)
  _ (num_tx_desc)
  _ (max_lro_pkt_size)
#undef _
  c->workers = clib_bitmap_dup (workers);
  c->rss_queues = clib_bitmap_dup (rss_queues);
  vec_foreach (r, rss)
    c->rss_fn |= *r;
  c->disable_rxq_int = rx_interrupts == 0;
  if (tso == 0xff)
    c->tso = DPDK_DEVICE_TSO_DEFAULT;
  else
    c->tso = tso ? DPDK_DEVICE_TSO_ON : DPDK_DEVICE_TSO_OFF;

  if (c->workers && c->num_rx_queues == 0)
    c->num_rx_queues = clib_bitmap_count_set_bits (c->workers);
  else if (c->workers && clib_bitmap_count_set_bits (c->workers) != c->num_rx_queues)
    return clib_error_return (0,
			      "%v: the number of workers must be equal to the number of "
			      "receive queues",
			      key);
  return 0;
}

static void
dpdk_yaml_add_eal_arg (char *arg)
{
  dpdk_config_main_t *conf = &dpdk_config_main;

  vec_add1 (conf->eal_init_args, format (0, "%s%c", arg, 0));
}

static clib_error_t *
dpdk_yaml_device (dpdk_device_yaml_t *d, dpdk_config_state_t *st)
{
  dpdk_config_main_t *conf = &dpdk_config_main;
  dpdk_device_addr_type_t type;
  dpdk_device_config_t *devconf;
  dpdk_port_yaml_t none = { .rx_interrupts = 0xff, .tso = 0xff };
  dpdk_port_config_t *pc;
  dpdk_port_yaml_t *p;
  clib_error_t *error;
  union
  {
    vlib_pci_addr_t pci;
    vlib_vmbus_addr_t vmbus;
  } addr = {};
  u8 *key = dpdk_yaml_device_key (d->id, &type, &addr, &error);

  if (error)
    return error;

  vec_foreach (pc, conf->port_confs)
    if (dpdk_yaml_key_is (pc->device, key))
      {
	error = clib_error_return (0, "device '%v' is given twice", key);
	goto done;
      }

  if (type == VNET_DEV_ADDR_ANY)
    {
      u8 *arg = format (0, "%.*s", vec_len (d->id) - 5, d->id + 5);

      if (d->devargs)
	arg = format (arg, ",%v", d->devargs);
      vec_add1 (arg, 0);
      dpdk_yaml_add_eal_arg ("--vdev");
      vec_add1 (conf->eal_init_args, arg);
    }
  else
    {
      if ((error = dpdk_device_config (conf, &addr, type, 0, 0)))
	goto done;
      st->num_whitelisted++;
      if (type == VNET_DEV_ADDR_PCI)
	st->no_pci = 0;
      else
	st->no_vmbus = 0;
      if (d->bind)
	{
	  if (type != VNET_DEV_ADDR_PCI)
	    {
	      error = clib_error_return (0, "'%v': bind is for PCI devices", key);
	      goto done;
	    }
	  vec_add1 (d->bind, 0);
	  error = vlib_pci_bind_to_uio (vlib_get_main (), &addr.pci, (char *) d->bind, 0);
	  if (error)
	    goto done;
	}
      devconf =
	type == VNET_DEV_ADDR_PCI ?
	  pool_elt_at_index (conf->dev_confs,
			     hash_get (conf->device_config_index_by_pci_addr, addr.pci.as_u32)[0]) :
	  pool_elt_at_index (conf->dev_confs,
			     mhash_get (&conf->device_config_index_by_vmbus_addr, &addr.vmbus)[0]);
      if (d->devargs)
	devconf->devargs = format (0, "%v%c", d->devargs, 0);
    }

  /* the ports which have no config of their own */
  vec_add2 (conf->port_confs, pc, 1);
  pc->device = vec_dup (key);
  pc->index = ~0;
  if ((error = dpdk_yaml_port_config (&pc->conf, &d->base, &none, key)))
    goto done;

  vec_foreach (p, d->ports)
    {
      vec_add2 (conf->port_confs, pc, 1);
      pc->device = vec_dup (key);
      pc->index = p->id;
      if ((error = dpdk_yaml_port_config (&pc->conf, &d->base, p, key)))
	goto done;
    }

done:
  vec_free (key);
  return error;
}

static clib_error_t *
dpdk_yaml_config_apply (vlib_main_t *vm, void *data)
{
  dpdk_main_t *dm = &dpdk_main;
  dpdk_config_main_t *conf = &dpdk_config_main;
  dpdk_yaml_config_t *c = data;
  dpdk_config_state_t st = {
    .eal_no_hugetlb = !c->hugetlb,
    .no_pci = 1,
    .no_vmbus = 1,
  };
  dpdk_device_yaml_t *d;
  clib_error_t *error;
  u8 **a;

  conf->yaml = 1;
  conf->device_config_index_by_pci_addr = hash_create (0, sizeof (uword));
  mhash_init (&conf->device_config_index_by_vmbus_addr, sizeof (uword), sizeof (vlib_vmbus_addr_t));

  if (!c->hugetlb)
    vec_add1 (conf->eal_init_args, (u8 *) "--no-huge");
  if (c->outer_checksum_offload && !c->tcp_udp_checksum)
    return clib_error_return (0, "outer-checksum-offload needs tcp-udp-checksum");

  conf->enable_telemetry = c->telemetry;
  conf->max_simd_bitwidth = c->max_simd_bitwidth;
  dm->default_port_conf.enable_tcp_udp_checksum = c->tcp_udp_checksum;
  dm->default_port_conf.enable_outer_checksum_offload = c->outer_checksum_offload;
  dm->default_port_conf.disable_tx_checksum_offload = !c->tx_checksum_offload;
  dm->default_port_conf.disable_multi_seg = !c->multi_seg;
  dm->default_port_conf.enable_mbuf_fast_free = c->mbuf_fast_free;
  dm->default_port_conf.enable_lro = c->lro;

  if (c->link_state_poll_interval != 0 &&
      (error = dpdk_set_link_state_poll_interval (c->link_state_poll_interval)))
    return error;
  if (c->stats_poll_interval != 0 && (error = dpdk_set_stat_poll_interval (c->stats_poll_interval)))
    return error;

  vec_foreach (a, c->eal_args)
    {
      u8 *arg = vec_dup (*a);

      vec_add1 (arg, 0);
      vec_add1 (conf->eal_init_args, arg);
    }

  vec_foreach (d, c->devices)
    if ((error = dpdk_yaml_device (d, &st)))
      return clib_error_return (0, "devices: %U", format_clib_error, error);

  /* only the devices which are given are probed */
  if (st.no_pci)
    dpdk_yaml_add_eal_arg ("--no-pci");
  return dpdk_config_finish (vm, &st);
}

/* after the interfaces: ports with settings which no interface uses, and
   ports which have no interface */
static clib_error_t *
dpdk_yaml_config_late (vlib_main_t *vm, void *data)
{
  dpdk_main_t *dm = &dpdk_main;
  dpdk_config_main_t *conf = &dpdk_config_main;
  dpdk_port_config_t *pc;
  dpdk_device_t *xd;
  u16 port_id;

  vec_foreach (pc, conf->port_confs)
    if (pc->index != ~0 && !pc->used)
      return clib_error_return (0, "port %u of device %v has settings, but no interface uses it",
				pc->index, pc->device);

  RTE_ETH_FOREACH_DEV (port_id)
    {
      struct rte_eth_dev_info di;

      vec_foreach (xd, dm->devices)
	if (xd->port_id == port_id)
	  goto next;
      if (rte_eth_dev_info_get (port_id, &di) == 0 && di.device)
	dpdk_log_notice ("port %u of device %s has no interface",
			 dpdk_yaml_port_index (port_id, di.device), rte_dev_name (di.device));
    next:;
    }
  return 0;
}

VLIB_YAML_CONFIG (dpdk_yaml_config_registration, "dpdk", .replaces = "dpdk",
		  .fields = dpdk_yaml_fields, .data_size = sizeof (dpdk_yaml_config_t),
		  .handler = dpdk_yaml_config_apply, .main_loop_handler = dpdk_yaml_config_late,
		  .apply_after = (const char *[]) { "interfaces", 0 });

static clib_config_field_t dpdk_interface_yaml_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("device", dpdk_interface_yaml_t, device, clib_config_type_string,
		     .required = 1, .help = "device, e.g. pci/0000:01:00.0, as in dpdk.devices"),
  CLIB_CONFIG_VALUE ("port", dpdk_interface_yaml_t, port, clib_config_type_uint,
		     .help = "number of the port among the ports of the device"));

static clib_error_t *
dpdk_interface_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  dpdk_main_t *dm = &dpdk_main;
  dpdk_config_main_t *conf = &dpdk_config_main;
  dpdk_interface_yaml_t *c = data;
  dpdk_device_addr_type_t type;
  dpdk_port_config_t *pc;
  dpdk_device_t *xd;
  clib_error_t *error;
  union
  {
    vlib_pci_addr_t pci;
    vlib_vmbus_addr_t vmbus;
  } addr = {};
  struct rte_eth_dev_info di;
  u16 port_id, found = ~0;
  u8 *key = dpdk_yaml_device_key (c->device, &type, &addr, &error);

  if (error)
    return error;

  RTE_ETH_FOREACH_DEV (port_id)
    {
      u8 *k;
      int match;

      if (rte_eth_dev_info_get (port_id, &di) || !di.device)
	continue;
      k = dpdk_yaml_rte_device_key (di.device);
      match = dpdk_yaml_key_is (k, key) && dpdk_yaml_port_index (port_id, di.device) == c->port;
      vec_free (k);
      if (match)
	{
	  found = port_id;
	  break;
	}
    }

  if (found == (u16) ~0)
    {
      error = clib_error_return (0, "device %v has no port %u", key, c->port);
      goto done;
    }

  vec_foreach (xd, dm->devices)
    if (xd->port_id == found)
      {
	error =
	  clib_error_return (0, "port %u of device %v has an interface already", c->port, key);
	goto done;
      }

  vlib_worker_thread_barrier_sync (vm);
  dpdk_ports_init (dm);
  *sw_if_index = ~0;
  error = dpdk_port_create (dm, found, name, sw_if_index);
  if (!error && *sw_if_index == ~0)
    error = clib_error_return (0, "port %u of device %v is not used, e.g. it is blacklisted",
			       c->port, key);
  if (!error)
    {
      xd = vec_elt_at_index (dm->devices, vec_len (dm->devices) - 1);
      vnet_hw_if_update_runtime_data (vnet_get_main (), xd->hw_if_index);
      dpdk_update_link_state (xd, vlib_time_now (vm));
    }
  vlib_worker_thread_barrier_release (vm);

  vec_foreach (pc, conf->port_confs)
    if (pc->index == c->port && dpdk_yaml_key_is (pc->device, key))
      pc->used = 1;

done:
  vec_free (key);
  return error;
}

VNET_INTERFACE_CONFIG_TYPE (dpdk_interface_config_type) = {
  .name = "dpdk",
  .help = "port of a device of DPDK",
  .fields = dpdk_interface_yaml_fields,
  .data_size = sizeof (dpdk_interface_yaml_t),
  .opaque = dpdk_interface_config_create,
};
