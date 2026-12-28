/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2023-2026 Cisco Systems, Inc.
 */

#ifndef _VNET_DEV_H_
#define _VNET_DEV_H_

#include <vppinfra/clib.h>
#include <vppinfra/error_bootstrap.h>
#include <vppinfra/format.h>
#include <vppinfra/styled_text.h>
#include <vnet/vnet.h>
#include <vnet/dev/types.h>
#include <vnet/dev/eth_link.h>
#include <vnet/crypto/crypto.h>
#include <vppinfra/args.h>

#define VNET_DEV_DEVICE_ID_PREFIX_DELIMITER "/"

#define foreach_vnet_dev_port_type                                            \
  _ (0, UNKNOWN)                                                              \
  _ (1, ETHERNET)

typedef enum
{
#define _(b, n) VNET_DEV_PORT_TYPE_##n = (1U << (b)),
  foreach_vnet_dev_port_type
#undef _
} vnet_dev_port_type_t;

#define foreach_vnet_dev_port_caps                                            \
  _ (interrupt_mode)                                                          \
  _ (rss)                                                                     \
  _ (change_max_rx_frame_size)                                                \
  _ (mac_filter)                                                              \
  _ (secondary_interfaces)

#define foreach_vnet_dev_port_rx_offloads _ (ip4_cksum) _ (l4_cksum)

#define foreach_vnet_dev_port_tx_offloads                                                          \
  _ (ip4_cksum)                                                                                    \
  _ (tcp_cksum)                                                                                    \
  _ (udp_cksum)                                                                                    \
  _ (tcp_gso)                                                                                      \
  _ (udp_gso)

typedef union
{
  struct
  {
#define _(n) u8 n : 1;
    foreach_vnet_dev_port_caps
#undef _
  };
  u8 as_number;
} vnet_dev_port_caps_t;

typedef union
{
  struct
  {
#define _(n) u8 n : 1;
    foreach_vnet_dev_port_rx_offloads
#undef _
  };
  u8 as_number;
} vnet_dev_port_rx_offloads_t;

typedef union
{
  struct
  {
#define _(n) u8 n : 1;
    foreach_vnet_dev_port_tx_offloads
#undef _
  };
  u8 as_number;
} vnet_dev_port_tx_offloads_t;

typedef union
{
  u8 eth_mac[6];
  u8 raw[8];
} vnet_dev_hw_addr_t;

typedef struct vnet_dev_bus_registration vnet_dev_bus_registration_t;
typedef struct vnet_dev_driver_registration vnet_dev_driver_registration_t;

typedef struct vnet_dev_driver vnet_dev_driver_t;
typedef struct vnet_dev vnet_dev_t;
typedef struct vnet_dev_port vnet_dev_port_t;
typedef struct vnet_dev_rx_queue vnet_dev_rx_queue_t;
typedef struct vnet_dev_tx_queue vnet_dev_tx_queue_t;
typedef struct vnet_dev_crypto_queue vnet_dev_crypto_queue_t;
typedef struct vnet_dev_bus_registration vnet_dev_bus_registration_t;
typedef struct vnet_dev_driver_registration vnet_dev_driver_registration_t;
typedef struct vnet_dev_counter vnet_dev_counter_t;
typedef struct vnet_dev_counter_main vnet_dev_counter_main_t;
typedef struct vnet_dev_port_cfg_change_req vnet_dev_port_cfg_change_req_t;

typedef vnet_dev_rv_t (vnet_dev_drv_op_t) (vlib_main_t *, vnet_dev_driver_t *);
typedef void (vnet_dev_drv_op_no_rv_t) (vlib_main_t *, vnet_dev_driver_t *);
typedef vnet_dev_rv_t (vnet_dev_op_t) (vlib_main_t *, vnet_dev_t *);
typedef vnet_dev_rv_t (vnet_dev_port_op_t) (vlib_main_t *, vnet_dev_port_t *);
typedef vnet_dev_rv_t (vnet_dev_port_cfg_change_op_t) (
  vlib_main_t *, vnet_dev_port_t *, vnet_dev_port_cfg_change_req_t *);
typedef vnet_dev_rv_t (vnet_dev_rx_queue_op_t) (vlib_main_t *,
						vnet_dev_rx_queue_t *);
typedef vnet_dev_rv_t (vnet_dev_tx_queue_op_t) (vlib_main_t *,
						vnet_dev_tx_queue_t *);
typedef void (vnet_dev_op_no_rv_t) (vlib_main_t *, vnet_dev_t *);
typedef void (vnet_dev_port_op_no_rv_t) (vlib_main_t *, vnet_dev_port_t *);
typedef void (vnet_dev_rx_queue_op_no_rv_t) (vlib_main_t *,
					     vnet_dev_rx_queue_t *);
typedef void (vnet_dev_tx_queue_op_no_rv_t) (vlib_main_t *,
					     vnet_dev_tx_queue_t *);
typedef vnet_dev_rv_t (vnet_dev_op_with_ptr_t) (vlib_main_t *, vnet_dev_t *,
						void *);
typedef vnet_dev_rv_t (vnet_dev_port_op_with_ptr_t) (vlib_main_t *,
						     vnet_dev_port_t *,
						     void *);

typedef u16 vnet_dev_queue_id_t;
typedef u16 vnet_dev_bus_index_t;
typedef u16 vnet_dev_driver_index_t;

typedef struct
{
  vnet_dev_rx_queue_op_t *alloc;
  vnet_dev_rx_queue_op_t *start;
  vnet_dev_rx_queue_op_no_rv_t *stop;
  vnet_dev_rx_queue_op_no_rv_t *free;
  vnet_dev_rx_queue_op_no_rv_t *clear_counters;
  format_function_t *format_info;
  styled_format_fn_t *styled_format_info; /* preferred over format_info */
} vnet_dev_rx_queue_ops_t;

typedef struct
{
  vnet_dev_tx_queue_op_t *alloc;
  vnet_dev_tx_queue_op_t *start;
  vnet_dev_tx_queue_op_no_rv_t *stop;
  vnet_dev_tx_queue_op_no_rv_t *free;
  vnet_dev_tx_queue_op_no_rv_t *clear_counters;
  format_function_t *format_info;
  styled_format_fn_t *styled_format_info; /* preferred over format_info */
} vnet_dev_tx_queue_ops_t;

typedef struct
{
  u16 data_size;
  u16 min_size;
  u16 max_size;
  u16 default_size;
  u8 multiplier;
  u8 size_is_power_of_two : 1;
} vnet_dev_queue_config_t;

#define foreach_vnet_dev_port_cfg_type                                                             \
  _ (PROMISC_MODE)                                                                                 \
  _ (MAX_RX_FRAME_SIZE)                                                                            \
  _ (CHANGE_PRIMARY_HW_ADDR)                                                                       \
  _ (ADD_SECONDARY_HW_ADDR)                                                                        \
  _ (REMOVE_SECONDARY_HW_ADDR)                                                                     \
  _ (RXQ_INTR_MODE_ENABLE)                                                                         \
  _ (RXQ_INTR_MODE_DISABLE)                                                                        \
  _ (ADD_RX_FLOW)                                                                                  \
  _ (DEL_RX_FLOW)                                                                                  \
  _ (GET_RX_FLOW_COUNTER)                                                                          \
  _ (RESET_RX_FLOW_COUNTER)                                                                        \
  _ (SET_RSS_CONFIG)                                                                               \
  _ (SET_LINK_SPEED)

typedef enum
{
  VNET_DEV_PORT_CFG_UNKNOWN,
#define _(n) VNET_DEV_PORT_CFG_##n,
  foreach_vnet_dev_port_cfg_type
#undef _
} __clib_packed vnet_dev_port_cfg_type_t;

typedef struct vnet_dev_port_cfg_change_req
{
  vnet_dev_port_cfg_type_t type;
  u8 validated : 1;
  u8 all_queues : 1;

  union
  {
    u8 promisc : 1;
    vnet_dev_hw_addr_t addr;
    u16 max_rx_frame_size;
    vnet_dev_queue_id_t queue_id;
    vnet_dev_rss_config_t rss_config;
    u32 link_speed;
    u32 flow_index;
  };

} vnet_dev_port_cfg_change_req_t;

/* raw SFP/QSFP module EEPROM read request, i2c_address in 7-bit form
 * (0x50 = module/page data, 0x51 = SFP A2h diagnostic page), page/bank
 * select the upper memory page for modules that support paging (QSFP) */
typedef struct
{
  u8 i2c_address;
  u8 page;
  u8 bank;
  u16 offset;
  u16 length;
  u8 *data;
} vnet_dev_port_module_eeprom_req_t;

#define VNET_DEV_RSS_MAX_FIELD_SETS 4

/* rss hash fields a class can use: any non-empty combination of fields, or only
 * the listed sets, and no_hash if the class can be set to no-hash. A class without
 * fields and without no-hash can't be set. */
typedef struct
{
  vnet_dev_rss_fields_t fields;
  u8 any : 1;
  u8 no_hash : 1;
  u8 n_sets;
  vnet_dev_rss_fields_t sets[VNET_DEV_RSS_MAX_FIELD_SETS];
} vnet_dev_rss_class_caps_t;

typedef struct
{
  vnet_dev_rss_class_caps_t classes[VNET_DEV_RSS_N_CLASSES];
  u8 functions;
} vnet_dev_rss_caps_t;

/* class caps for any non-empty combination of fields f */
#define VNET_DEV_RSS_CLASS_CAPS_ANY(f, nh)                                                         \
  {                                                                                                \
    .fields.as_u32 = (f),                                                                          \
    .any = 1,                                                                                      \
    .no_hash = (nh),                                                                               \
  }
/* class caps of devices which switch hashing per type on addresses or addresses and ports */
#define VNET_DEV_RSS_CLASS_CAPS_TUPLES                                                             \
  {                                                                                                \
    .fields.as_u32 = VNET_DEV_RSS_FIELDS_4_TUPLE,                                                  \
    .no_hash = 1,                                                                                  \
    .n_sets = 2,                                                                                   \
    .sets = {                                                                                      \
      { .as_u32 = VNET_DEV_RSS_FIELDS_2_TUPLE },                                                   \
      { .as_u32 = VNET_DEV_RSS_FIELDS_4_TUPLE },                                                   \
    },                                                                                             \
  }
#define VNET_DEV_RSS_FUNCTION(f) (1 << VNET_DEV_RSS_FUNCTION_##f)

typedef struct
{
  vnet_dev_hw_addr_t hw_addr;
  u16 max_rx_queues;
  u16 max_tx_queues;
  u16 max_supported_rx_frame_size;
  vnet_dev_port_type_t type;
  vnet_dev_port_caps_t caps;
  vnet_dev_port_rx_offloads_t rx_offloads;
  vnet_dev_port_tx_offloads_t tx_offloads;
  u32 speed_caps;
  vnet_dev_rss_caps_t rss_caps;
  /* Ethernet PMDs and electrical interfaces of the port, used when the
   * get_eth_link_info op does not report them */
  u128 pmd_supported;
  u128 pmd_supported_half_duplex;
  u64 el_if_supported;
} vnet_dev_port_attr_t;

typedef enum
{
  VNET_DEV_PERIODIC_OP_TYPE_DEV = 1,
  VNET_DEV_PERIODIC_OP_TYPE_PORT = 2,
} __clib_packed vnet_dev_periodic_op_type_t;

typedef struct
{
  f64 interval;
  f64 last_run;
  vnet_dev_periodic_op_type_t type;
  union
  {
    vnet_dev_t *dev;
    vnet_dev_port_t *port;
    void *arg;
  };
  union
  {
    vnet_dev_op_no_rv_t *dev_op;
    vnet_dev_port_op_no_rv_t *port_op;
    void *op;
  };
} vnet_dev_periodic_op_t;

typedef struct
{
  char *name; /* crypto enqueue nodes, appended to the engine name */
  struct _vlib_node_fn_registration *registrations;
  format_function_t *format_trace;
  vlib_error_desc_t *counters;
} vnet_dev_node_t;

typedef struct
{
  vnet_dev_bus_index_t bus_index;
  void *device_info;
  u64 probe_handle;
} vnet_dev_probe_args_t;

typedef struct
{
  vnet_dev_drv_op_t *config_args;
  vnet_dev_op_t *alloc;
  vnet_dev_op_t *init;
  vnet_dev_op_no_rv_t *deinit;
  vnet_dev_op_t *reset;
  vnet_dev_op_no_rv_t *free;
  u8 *(*probe) (vlib_main_t *, vnet_dev_probe_args_t *);
  format_function_t *format_info;
  styled_format_fn_t *styled_format_info; /* preferred over format_info */
  styled_format_fn_t *styled_format_capabilities;
} vnet_dev_ops_t;

typedef struct
{
  vnet_dev_port_op_t *alloc;
  vnet_dev_port_op_t *init;
  vnet_dev_port_cfg_change_op_t *config_change;
  vnet_dev_port_cfg_change_op_t *config_change_validate;
  vnet_dev_port_op_t *start;
  vnet_dev_port_op_no_rv_t *stop;
  vnet_dev_port_op_no_rv_t *deinit;
  vnet_dev_port_op_no_rv_t *free;
  vnet_dev_port_op_no_rv_t *clear_counters;
  vnet_dev_port_op_with_ptr_t *add_sec_if;
  vnet_dev_port_op_with_ptr_t *del_sec_if;
  vnet_dev_port_op_with_ptr_t *get_module_eeprom;
  vnet_dev_port_op_with_ptr_t *get_eth_link_info; /* fills vnet_dev_eth_link_info_t */
  format_function_t *format_status;
  format_function_t *format_flow;
  styled_format_fn_t *styled_format_status; /* preferred over format_status */
  styled_format_fn_t *styled_format_flow;   /* preferred over format_flow */
  styled_format_fn_t *styled_format_rss;
} vnet_dev_port_ops_t;

typedef vnet_dev_rv_t (vnet_dev_crypto_queue_op_t) (vlib_main_t *, vnet_dev_crypto_queue_t *);
typedef void (vnet_dev_crypto_queue_op_no_rv_t) (vlib_main_t *, vnet_dev_crypto_queue_t *);

typedef struct
{
  vnet_dev_crypto_queue_op_t *init;
  vnet_dev_crypto_queue_op_no_rv_t *deinit;
  vnet_dev_crypto_queue_op_t *start;
  vnet_dev_crypto_queue_op_no_rv_t *stop;
  format_function_t *format_queue_info;
  styled_format_fn_t *styled_format_queue_info; /* preferred over format_queue_info */
} vnet_dev_crypto_queue_ops_t;

typedef void (vnet_dev_crypto_free_fn_t) (vlib_main_t *, void *);

typedef struct
{
  vnet_dev_crypto_queue_t *queue;
  u64 enq_req;
} vnet_dev_crypto_queue_mark_t;

typedef struct
{
  void *ptr;
  vnet_dev_crypto_free_fn_t *free_fn;
  vnet_dev_crypto_queue_mark_t *marks;
} vnet_dev_crypto_deferred_free_t;

typedef struct
{
  vnet_crypto_alg_t alg;
  vnet_dev_node_t *enc_node;
  vnet_dev_node_t *dec_node;
} vnet_dev_crypto_alg_handlers_t;

typedef struct
{
  char *name; /* <driver>-<queue group> */
  vnet_crypto_engine_id_t id;
  u8 index;
  u32 driver_index;
  u32 deq_node_index;
  u8 multi_queue_per_thread : 1;
  vnet_dev_crypto_alg_handlers_t *alg_handlers;
  u32 enq_node_index[VNET_CRYPTO_N_ALGS][VNET_CRYPTO_OP_N_TYPES];
  vnet_crypto_key_change_fn_t *key_change;
  u16 key_data_sz;
  clib_bitmap_t *algs;			    /* algorithms of the started queues */
  vnet_dev_crypto_queue_t ***thread_queues; /* queues of each thread */
  u64 *enq_no_queue;			    /* per thread, requests of threads without a queue */
  vnet_dev_crypto_deferred_free_t *deferred_frees;
} vnet_dev_crypto_engine_t;

/* requested crypto queue configuration, 0 means driver default */
typedef struct
{
  u16 size;
  clib_bitmap_t *threads;
} vnet_dev_crypto_queue_config_t;

typedef struct
{
  u16 num_queues;
  u16 queue_size;
  vnet_dev_crypto_queue_config_t *queues;
} vnet_dev_crypto_config_t;

/* crypto queues of a driver with the same capabilities and limits */
typedef struct
{
  u8 *name;			  /* NUL terminated */
  u8 engine_index;		  /* CLIB_U8_MAX until a device using the group is attached */
  vnet_dev_queue_config_t config; /* data size and size limits of the queues */
  clib_bitmap_t *algs;		  /* algorithms the queues can do */
  vnet_dev_crypto_queue_ops_t ops;

  /* for creating the crypto engine */
  char *engine_desc;
  int engine_priority;
  vnet_dev_crypto_alg_handlers_t *alg_handlers;
  vnet_dev_node_t *deq_node;
  vnet_crypto_key_change_fn_t *key_change;
  u16 key_data_sz;
  u8 multi_queue_per_thread : 1;
} vnet_dev_crypto_queue_group_t;

typedef struct
{
  char *engine_desc;
  int engine_priority;
  vnet_dev_crypto_alg_handlers_t *alg_handlers; /* vector, the queues can do these algorithms */
  vnet_dev_node_t *deq_node;
  vnet_crypto_key_change_fn_t *key_change;
  u16 key_data_sz;
  /* a thread may use more than one queue of the group */
  u8 multi_queue_per_thread : 1;

  vnet_dev_queue_config_t config;
  vnet_dev_crypto_queue_ops_t ops;
} vnet_dev_crypto_queue_group_add_args_t;

typedef struct
{
  char *group;	      /* name of the queue group of the driver */
  void *initial_data; /* copied into the queue private data */
  u16 max_size;	      /* 0 = queue group limit */
  u16 default_size;   /* 0 = queue group default */
} vnet_dev_crypto_queue_add_args_t;

typedef union
{
  struct
  {
    u8 update_next_index : 1;
    u8 update_feature_arc : 1;
    u8 suspend_off : 1;
    u8 suspend_on : 1;
  };
  u8 as_number;
} vnet_dev_rx_queue_rt_req_t;

typedef struct
{
  vlib_buffer_template_t buffer_template;
  u32 sw_if_index;
  u16 next_index;
  u16 sec_if_index;
} vnet_dev_rx_queue_if_rt_data_t;

typedef struct vnet_dev_rx_queue
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  vnet_dev_port_t *port;
  u16 rx_thread_index;
  u16 index;
  u16 size;
  u8 interrupt_mode : 1;
  u8 enabled : 1;
  u8 started : 1;
  u8 suspended : 1;
  vnet_dev_rx_queue_rt_req_t runtime_request;
  vnet_dev_counter_main_t *counter_main;
  vnet_dev_rx_queue_t *next_on_thread;
  vnet_dev_queue_id_t queue_id;
  vnet_dev_rx_queue_if_rt_data_t **sec_if_rt_data;
  CLIB_CACHE_LINE_ALIGN_MARK (runtime1);
  vnet_dev_rx_queue_if_rt_data_t if_rt_data;
  CLIB_CACHE_LINE_ALIGN_MARK (driver_data);
  u8 data[];
} vnet_dev_rx_queue_t;

#if CLIB_CACHE_LINE_BYTES > 64
STATIC_ASSERT_SIZEOF (vnet_dev_rx_queue_t, 2 * CLIB_CACHE_LINE_BYTES);
#else
STATIC_ASSERT_SIZEOF (vnet_dev_rx_queue_t, 3 * CLIB_CACHE_LINE_BYTES);
#endif

typedef struct vnet_dev_tx_queue
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  vnet_dev_port_t *port;
  clib_bitmap_t *assigned_threads;
  u16 index;
  vnet_dev_counter_main_t *counter_main;
  CLIB_CACHE_LINE_ALIGN_MARK (runtime0);
  vnet_dev_queue_id_t queue_id;
  u8 started : 1;
  u8 enabled : 1;
  u8 lock_needed : 1;
  u8 lock;
  u16 size;
  CLIB_ALIGN_MARK (private_data, 16);
  u8 data[];
} vnet_dev_tx_queue_t;

STATIC_ASSERT_SIZEOF (vnet_dev_tx_queue_t, 2 * CLIB_CACHE_LINE_BYTES);

typedef struct
{
  vnet_dev_if_name_t name;
  u8 interface_created : 1;
  u8 feature_arc : 1;
  u8 redirect_to_node : 1;
  u8 feature_arc_index;
  u16 rx_next_index;
  u32 index;
  u32 sw_if_index;
  u32 hw_if_index;
  u32 dev_instance;
  u32 tx_node_index;
  u32 next_index;
  u32 current_config_index;
  u16 redirect_to_node_next_index;
  u32 user_data;
  clib_args_handle_t args;
} vnet_dev_port_interface_t;

typedef struct
{
  u32 rx_node_index;
  u8 default_is_intr_mode : 1;
  u16 num_rx_queues;
  u16 num_tx_queues;
  u16 txq_sz;
  u16 rxq_sz;
  vnet_dev_port_interface_t primary_interface;
  vnet_dev_port_interface_t **secondary_interfaces;
} vnet_dev_port_interfaces_t;

typedef struct vnet_dev_port
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  vnet_dev_t *dev;
  vnet_dev_port_id_t port_id;
  vnet_dev_driver_index_t driver_index;
  u8 initialized : 1;
  u8 started : 1;
  u8 link_up : 1;
  u8 duplex_known : 1;
  u8 full_duplex : 1;
  u8 promisc : 1;
  u8 rx_node_assigned : 1;
  vnet_dev_counter_main_t *counter_main;
  vnet_dev_queue_config_t rx_queue_config;
  vnet_dev_queue_config_t tx_queue_config;
  vnet_dev_port_attr_t attr;
  u32 max_rx_frame_size;
  vnet_dev_hw_addr_t primary_hw_addr;
  vnet_dev_hw_addr_t *secondary_hw_addr;
  u32 index;
  u32 speed;
  vnet_dev_rx_queue_t **rx_queues;
  vnet_dev_tx_queue_t **tx_queues;
  vnet_dev_port_ops_t port_ops;
  clib_args_handle_t args;
  clib_args_handle_t sec_if_args;
  vnet_dev_rx_queue_ops_t rx_queue_ops;
  vnet_dev_tx_queue_ops_t tx_queue_ops;
  vnet_dev_node_t rx_node;
  vnet_dev_node_t tx_node;
  vnet_dev_port_interfaces_t *interfaces;
  vnet_dev_rss_config_t rss_config;

  CLIB_CACHE_LINE_ALIGN_MARK (data0);
  u8 data[];
} vnet_dev_port_t;

#define foreach_vnet_dev_crypto_queue_counter                                                      \
  _ (enq_req, "enqueued requests")                                                                 \
  _ (enq_bytes, "enqueued bytes")                                                                  \
  _ (enq_full, "queue full")                                                                       \
  _ (enq_err, "enqueue errors")                                                                    \
  _ (deq_req, "completed requests")                                                                \
  _ (deq_err, "engine errors")                                                                     \
  _ (deq_auth_fail, "auth failures")

typedef struct vnet_dev_crypto_queue
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  vnet_dev_t *dev;
  clib_bitmap_t *assigned_threads;
  vnet_dev_crypto_queue_group_t *group;
  u16 index;
  u16 size;
  u16 max_size;
  u16 default_size;
  /* counters stay monotonic as enq_req and deq_req track requests in flight */
  struct
  {
#define _(f, d) u64 f;
    foreach_vnet_dev_crypto_queue_counter
#undef _
  } counters_at_clear;
  CLIB_CACHE_LINE_ALIGN_MARK (runtime0);
  u8 initialized : 1;
  u8 started : 1;
  u8 stopping : 1; /* takes no new requests, requests in flight are still dequeued */
  u8 abort : 1;	   /* hardware is stopped, the dequeue node fails requests in flight */
  u64 enq_req, enq_bytes, enq_full, enq_err;
  u64 deq_req, deq_err, deq_auth_fail;
  CLIB_ALIGN_MARK (private_data, 16);
  u8 data[];
} vnet_dev_crypto_queue_t;

typedef struct
{
  void *va;
  u64 pa;
  u32 size;
  u32 align;
  u8 *description;
} vnet_dev_dma_mem_alloc_t;

typedef struct vnet_dev
{
  vnet_dev_device_id_t device_id;
  u16 initialized : 1;
  u16 not_first_init : 1;
  u16 va_dma : 1;
  u16 process_node_quit : 1;
  u16 process_node_periodic : 1;
  u16 poll_stats : 1;
  u16 bus_index;
  u8 numa_node;
  u16 max_rx_queues;
  u16 max_tx_queues;
  vnet_dev_driver_index_t driver_index;
  u32 index;
  u64 probe_handle;
  u32 process_node_index;
  u8 bus_data[32] __clib_aligned (16);
  vnet_dev_ops_t ops;
  vnet_dev_port_t **ports;
  vnet_dev_crypto_queue_t **crypto_queues;
  vnet_dev_crypto_config_t crypto_config;
  vnet_dev_periodic_op_t *periodic_ops;
  u8 *description;
  clib_args_handle_t args;
  vnet_dev_dma_mem_alloc_t *dma_allocs;
  u8 __clib_aligned (16)
  data[];
} vnet_dev_t;

typedef struct
{
  u16 vendor_id, device_id;
  char *description;
} vnet_dev_match_t;

#define VNET_DEV_MATCH(...)                                                   \
  (vnet_dev_match_t[])                                                        \
  {                                                                           \
    __VA_ARGS__, {}                                                           \
  }

typedef struct
{
  vnet_dev_op_t *device_open;
  vnet_dev_op_no_rv_t *device_close;
  vnet_dev_rv_t (*dma_mem_map_fn) (vlib_main_t *, vnet_dev_t *, void *);
  void *(*get_device_info) (vlib_main_t *, char *);
  void (*free_device_info) (vlib_main_t *, void *);
  format_function_t *format_device_info;
  /* used instead of format_device_info when set, for styled output */
  styled_format_fn_t *styled_format_device_info;
  format_function_t *format_device_addr;
} vnet_dev_bus_ops_t;

struct vnet_dev_bus_registration
{
  vnet_dev_bus_registration_t *next_registration;
  vnet_dev_driver_name_t name;
  u16 device_data_size;
  vnet_dev_bus_ops_t ops;
};

struct vnet_dev_driver_registration
{
  vnet_dev_driver_registration_t *next_registration;
  u8 bus_master_enable : 1;
  u8 passive : 1;
  vnet_dev_driver_name_t name;
  char *description;
  vnet_dev_bus_name_t bus;
  u16 runtime_temp_space_sz;
  vnet_dev_match_t *match;
  int priority;
  struct
  {
    vnet_dev_ops_t ops;
    clib_arg_t *args;
    u16 data_sz;
    u8 dma_address_space_bits;
  } device;
  struct
  {
    struct
    {
      vnet_dev_drv_op_t *init;
      vnet_dev_drv_op_no_rv_t *deinit;
    } ops;
    clib_arg_t *args;
    u16 data_sz;
  } driver;
};

typedef struct
{
  u32 index;
  vnet_dev_bus_registration_t *registration;
  vnet_dev_bus_ops_t ops;
} vnet_dev_bus_t;

typedef struct vnet_dev_driver
{
  u32 index;
  void *data;
  vnet_dev_driver_registration_t *registration;
  char *description;
  u32 dev_class_index;
  vnet_dev_bus_index_t bus_index;
  vnet_dev_ops_t ops;
  clib_args_handle_t args;
  vnet_dev_crypto_queue_group_t **crypto_queue_groups;
  u8 initialized;
} vnet_dev_driver_t;

typedef struct
{
  vnet_dev_port_t *port;
  u32 sec_if_index;
  u8 is_primary_if : 1;
} vnet_dev_instance_t;

typedef struct
{
  vnet_dev_bus_t *buses;
  vnet_dev_driver_t *drivers;
  vnet_dev_t **devices;
  vnet_dev_instance_t *dev_instances;
  vnet_dev_bus_registration_t *bus_registrations;
  vnet_dev_driver_registration_t *driver_registrations;
  void *runtime_temp_spaces;
  u32 log2_runtime_temp_space_sz;
  u32 *free_process_node_indices;
  u32 *free_rx_node_indices;
  uword *device_index_by_id;
  vnet_dev_crypto_engine_t **crypto_engines;
  u8 *crypto_engine_index_by_id;

  /* startup config */
  u8 *startup_config;
  u32 *process_nodes_waiting_for_startup_conf;
  u8 startup_config_completed;

  u16 next_rx_queue_thread;
  u8 eth_port_rx_feature_arc_index;
} vnet_dev_main_t;

__clib_export extern vnet_dev_main_t vnet_dev_main;

typedef struct
{
  struct
  {
    vnet_dev_port_attr_t attr;
    vnet_dev_port_ops_t ops;
    clib_arg_t *args;
    clib_arg_t *sec_if_args;
    u16 data_size;
    void *initial_data;
    vnet_dev_rss_config_t default_rss_config;
  } port;

  vnet_dev_node_t *rx_node;
  vnet_dev_node_t *tx_node;

  struct
  {
    vnet_dev_queue_config_t config;
    vnet_dev_rx_queue_ops_t ops;
  } rx_queue;

  struct
  {
    vnet_dev_queue_config_t config;
    vnet_dev_tx_queue_ops_t ops;
  } tx_queue;
} vnet_dev_port_add_args_t;

typedef struct
{
  union
  {
    struct
    {
      u8 link_speed : 1;
      u8 link_state : 1;
      u8 link_duplex : 1;
    };
    u8 any;
  } change;
  u8 link_state : 1;
  u8 full_duplex : 1;
  u32 link_speed;
} vnet_dev_port_state_changes_t;

/* config.c */
void vnet_dev_wait_for_startup_config_complete (vlib_main_t *);

/* crypto.c */
vnet_dev_op_t vnet_dev_crypto_init;
vnet_dev_op_no_rv_t vnet_dev_crypto_deinit;
__clib_export vnet_dev_rv_t vnet_dev_crypto_queue_group_add (
  vlib_main_t *, vnet_dev_driver_t *, vnet_dev_crypto_queue_group_add_args_t *, char *, ...)
  __clib_format_fn (4);
__clib_export void vnet_dev_crypto_defer_free (vlib_main_t *, vnet_crypto_engine_id_t, void *,
					       vnet_dev_crypto_free_fn_t *);
__clib_export vnet_dev_rv_t vnet_dev_crypto_queue_add (vlib_main_t *, vnet_dev_t *,
						       vnet_dev_crypto_queue_add_args_t *);
format_function_t format_vnet_dev_crypto_queue_info
  __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_crypto_queue_t *");
format_function_t format_vnet_dev_crypto_queue_counters
  __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_crypto_queue_t *");
void vnet_dev_crypto_queue_clear_counters (vnet_dev_crypto_queue_t *cq);
format_function_t format_vnet_dev_crypto_queue_group_info
  __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_crypto_queue_group_t *");
unformat_function_t unformat_vnet_dev_crypto_config __clib_va_args ("vnet_dev_crypto_config_t *");
void vnet_dev_crypto_config_copy (vnet_dev_crypto_config_t *, vnet_dev_crypto_config_t *);
void vnet_dev_crypto_config_free (vnet_dev_crypto_config_t *);

/* dev.c */
vnet_dev_t *vnet_dev_alloc (vlib_main_t *, vnet_dev_device_id_t, vnet_dev_driver_t *);
vnet_dev_op_no_rv_t vnet_dev_free;
vnet_dev_op_no_rv_t vnet_dev_discard;
vnet_dev_op_t vnet_dev_init;
vnet_dev_op_no_rv_t vnet_dev_deinit;
vnet_dev_op_t vnet_dev_reset;
vnet_dev_op_no_rv_t vnet_dev_detach;
__clib_export vnet_dev_rv_t vnet_dev_port_add (vlib_main_t *, vnet_dev_t *, vnet_dev_port_id_t,
					       vnet_dev_port_add_args_t *);
__clib_export vnet_dev_rv_t vnet_dev_dma_mem_alloc (vlib_main_t *, vnet_dev_t *, u32, u32, void **,
						    char *, ...) __clib_format_fn (6);
__clib_export void vnet_dev_dma_mem_free (vlib_main_t *, vnet_dev_t *, void *);
vnet_dev_bus_t *vnet_dev_find_device_bus (vlib_main_t *, vnet_dev_device_id_t);
void *vnet_dev_get_device_info (vlib_main_t *, vnet_dev_device_id_t);

/* slab.c */
__clib_export void *vnet_dev_dma_slab_alloc (vlib_main_t *, vnet_dev_t *, u32, u32);
__clib_export void vnet_dev_dma_slab_free (vlib_main_t *, vnet_dev_t *, void *);
__clib_export u64 vnet_dev_dma_slab_get_dma_addr (vlib_main_t *, vnet_dev_t *, void *);
format_function_t format_vnet_dev_dma_slabs __clib_va_args ("");

/* error.c */
clib_error_t *vnet_dev_port_err (vlib_main_t *, vnet_dev_port_t *, vnet_dev_rv_t, char *, ...)
  __clib_format_fn (4);
int vnet_dev_flow_err (vlib_main_t *, vnet_dev_rv_t);

/* handlers.c */
clib_error_t *vnet_dev_port_set_max_frame_size (vnet_main_t *,
						vnet_hw_interface_t *, u32);
clib_error_t *vnet_dev_port_set_link_speed (struct vnet_main_t *, u32, vnet_hw_if_speed_t);
u32 vnet_dev_port_eth_flag_change (vnet_main_t *, vnet_hw_interface_t *, u32);
clib_error_t *vnet_dev_port_mac_change (vnet_hw_interface_t *, const u8 *,
					const u8 *);
clib_error_t *vnet_dev_add_del_mac_address (vnet_hw_interface_t *, const u8 *,
					    u8);
int vnet_dev_flow_ops_fn (vnet_main_t *, vnet_flow_dev_op_t, u32, u32);
clib_error_t *vnet_dev_interface_set_rss_queues (vnet_main_t *,
						 vnet_hw_interface_t *,
						 clib_bitmap_t *);
void vnet_dev_clear_hw_interface_counters (u32);
void vnet_dev_set_interface_next_node (vnet_main_t *, u32, u32);
clib_error_t *vnet_dev_port_eeprom_read (vnet_main_t *, vnet_hw_interface_t *,
					 vnet_interface_eeprom_t **);
int vnet_dev_port_has_eth_link_info (vnet_dev_port_t *);
vnet_dev_rv_t vnet_dev_port_get_eth_link_info (vlib_main_t *, vnet_dev_port_t *,
					       vnet_dev_eth_link_info_t *);
styled_format_fn_t styled_format_vnet_dev_port_eth_link_info
  __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_port_t *");
styled_format_fn_t styled_format_vnet_dev_port_eth_link_caps
  __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_port_t *");
vnet_dev_rv_t vnet_dev_port_get_module_eeprom (vlib_main_t *, vnet_dev_port_t *,
					       vnet_interface_eeprom_t *);

/* port.c */

typedef struct
{
  vnet_dev_if_name_t name;
  u16 num_rx_queues;
  u16 num_tx_queues;
  u16 rxq_sz;
  u16 txq_sz;
  u8 default_is_intr_mode : 1;
  u8 consistent_qp : 1;
  vnet_dev_rx_queue_assignment_t rx_queue_assignment;

  /* return */
  u32 sw_if_index;
} vnet_dev_port_if_create_args_t;

typedef struct
{
  vnet_dev_if_name_t name;
  u8 *args;

  /* return */
  u32 sw_if_index;
} vnet_dev_port_sec_if_create_args_t;

typedef struct
{
  u32 sw_if_index;
} vnet_dev_port_del_sec_if_args_t;

vnet_dev_port_op_t vnet_dev_port_start;
vnet_dev_port_op_t vnet_dev_port_start_all_rx_queues;
vnet_dev_port_op_t vnet_dev_port_start_all_tx_queues;
vnet_dev_port_op_no_rv_t vnet_dev_port_stop;
vnet_dev_port_op_no_rv_t vnet_dev_port_deinit;
vnet_dev_port_op_no_rv_t vnet_dev_port_free;
vnet_dev_port_op_with_ptr_t vnet_dev_port_add_sec_if;
vnet_dev_port_op_with_ptr_t vnet_dev_port_del_sec_if;

__clib_export void vnet_dev_port_set_rx_node (vlib_main_t *, vnet_dev_port_t *, vnet_dev_node_t *);
__clib_export void vnet_dev_port_add_counters (vlib_main_t *, vnet_dev_port_t *,
					       vnet_dev_counter_t *, u16);
vnet_dev_port_op_no_rv_t vnet_dev_port_free_counters;
vnet_dev_port_op_no_rv_t vnet_dev_port_update_tx_node_runtime;
__clib_export void vnet_dev_port_state_change (vlib_main_t *, vnet_dev_port_t *,
					       vnet_dev_port_state_changes_t);
vnet_dev_port_op_no_rv_t vnet_dev_port_clear_counters;
vnet_dev_rv_t
vnet_dev_port_cfg_change_req_validate (vlib_main_t *, vnet_dev_port_t *,
				       vnet_dev_port_cfg_change_req_t *);
vnet_dev_rv_t vnet_dev_port_cfg_change (vlib_main_t *, vnet_dev_port_t *,
					vnet_dev_port_cfg_change_req_t *);
vnet_dev_port_op_with_ptr_t vnet_dev_port_if_create;
vnet_dev_port_op_t vnet_dev_port_if_remove;

/* queue.c */
vnet_dev_rv_t vnet_dev_rx_queue_alloc (vlib_main_t *, vnet_dev_port_t *, u16,
				       vnet_dev_queue_id_t,
				       clib_thread_index_t);
vnet_dev_rv_t vnet_dev_tx_queue_alloc (vlib_main_t *, vnet_dev_port_t *, u16,
				       vnet_dev_queue_id_t);
vnet_dev_rx_queue_op_no_rv_t vnet_dev_rx_queue_free;
vnet_dev_tx_queue_op_no_rv_t vnet_dev_tx_queue_free;
__clib_export void vnet_dev_rx_queue_add_counters (vlib_main_t *, vnet_dev_rx_queue_t *,
						   vnet_dev_counter_t *, u16);
vnet_dev_rx_queue_op_no_rv_t vnet_dev_rx_queue_free_counters;
__clib_export void vnet_dev_tx_queue_add_counters (vlib_main_t *, vnet_dev_tx_queue_t *,
						   vnet_dev_counter_t *, u16);
vnet_dev_tx_queue_op_no_rv_t vnet_dev_tx_queue_free_counters;
vnet_dev_rx_queue_op_t vnet_dev_rx_queue_start;
vnet_dev_tx_queue_op_t vnet_dev_tx_queue_start;
vnet_dev_rx_queue_op_no_rv_t vnet_dev_rx_queue_stop;
vnet_dev_tx_queue_op_no_rv_t vnet_dev_tx_queue_stop;

/* process.c */
vnet_dev_op_t vnet_dev_process_create;
vnet_dev_rv_t vnet_dev_process_call_op (vlib_main_t *, vnet_dev_t *,
					vnet_dev_op_t *);
vnet_dev_rv_t vnet_dev_process_call_op_no_rv (vlib_main_t *, vnet_dev_t *,
					      vnet_dev_op_no_rv_t *);
__clib_export vnet_dev_rv_t vnet_dev_process_call_op_with_ptr (vlib_main_t *, vnet_dev_t *,
							       vnet_dev_op_with_ptr_t *, void *);
__clib_export void vnet_dev_process_call_op_no_wait (vlib_main_t *, vnet_dev_t *,
						     vnet_dev_op_no_rv_t *);
vnet_dev_rv_t vnet_dev_process_call_port_op (vlib_main_t *, vnet_dev_port_t *,
					     vnet_dev_port_op_t *);
vnet_dev_rv_t vnet_dev_process_call_port_op_no_rv (vlib_main_t *vm,
						   vnet_dev_port_t *,
						   vnet_dev_port_op_no_rv_t *);
vnet_dev_rv_t
vnet_dev_process_call_port_op_with_ptr (vlib_main_t *, vnet_dev_port_t *,
					vnet_dev_port_op_with_ptr_t *, void *);
__clib_export void vnet_dev_process_call_port_op_no_wait (vlib_main_t *, vnet_dev_port_t *,
							  vnet_dev_port_op_no_rv_t *);
vnet_dev_rv_t
vnet_dev_process_port_cfg_change_req (vlib_main_t *, vnet_dev_port_t *,
				      vnet_dev_port_cfg_change_req_t *);
vnet_dev_op_no_rv_t vnet_dev_process_quit;
__clib_export void vnet_dev_poll_dev_add (vlib_main_t *, vnet_dev_t *, f64, vnet_dev_op_no_rv_t *);
__clib_export void vnet_dev_poll_dev_remove (vlib_main_t *, vnet_dev_t *, vnet_dev_op_no_rv_t *);
__clib_export void vnet_dev_poll_port_add (vlib_main_t *, vnet_dev_port_t *, f64,
					   vnet_dev_port_op_no_rv_t *);
__clib_export void vnet_dev_poll_port_remove (vlib_main_t *, vnet_dev_port_t *,
					      vnet_dev_port_op_no_rv_t *);

typedef struct
{
  clib_thread_index_t thread_index;
  u8 completed;
  u8 in_order;
  u8 disable_rx_node;
  vnet_dev_port_t *port;
} vnet_dev_rt_op_t;

vnet_dev_rv_t vnet_dev_rt_exec_ops (vlib_main_t *, vnet_dev_t *,
				    vnet_dev_rt_op_t *, u32);

/* format.c */

typedef struct
{
  u8 counters : 1;
  u8 show_zero_counters : 1;
  u8 clear : 1;
  u8 plain_text : 1;
  u8 debug : 3;
  u8 rss : 1;
  u8 capabilities : 1;
  u8 arguments : 1;
  u8 module : 1;
  u8 info : 1;
  u8 status : 1;
  u8 queues : 1;
  u16 width;
} vnet_dev_format_args_t;

__clib_export format_function_t format_vnet_dev_addr __clib_va_args ("vnet_dev_t *");
format_function_t format_vnet_dev_flags __clib_va_args ("vnet_dev_flags_t *");
__clib_export format_function_t format_vnet_dev_hw_addr __clib_va_args ("vnet_dev_hw_addr_t *");
__clib_export u8 *vnet_dev_format_in_process (u8 *, vnet_dev_t *, char *, ...) __clib_format_fn (3);
u8 *vnet_dev_styled_format_in_process (u8 *, vnet_dev_format_args_t *, vnet_dev_t *,
				       styled_format_fn_t *, ...);
format_function_t format_vnet_dev_info __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_t *");
format_function_t format_vnet_dev_value;
format_function_t format_vnet_dev_interface_info __clib_va_args ("u32");
format_function_t format_vnet_dev_interface_name __clib_va_args ("u32");
__clib_export format_function_t format_vnet_dev_log __clib_va_args ("vnet_dev_t *, char *");
format_function_t format_vnet_dev_port_caps __clib_va_args ("vnet_dev_port_caps_t *");
format_function_t format_vnet_dev_port_flags __clib_va_args ("vnet_dev_port_flags_t *");
format_function_t
  format_vnet_dev_port_info __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_port_t *");
format_function_t format_vnet_dev_port_rx_offloads __clib_va_args ("vnet_dev_port_rx_offloads_t *");
format_function_t format_vnet_dev_port_tx_offloads __clib_va_args ("vnet_dev_port_tx_offloads_t *");
format_function_t format_vnet_dev_port_primary_intf_name __clib_va_args ("vnet_dev_port_t *");
__clib_export format_function_t format_vnet_dev_rv __clib_va_args ("vnet_dev_rv_t");
format_function_t
  format_vnet_dev_rx_queue_info __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_rx_queue_t *");
format_function_t
  format_vnet_dev_tx_queue_info __clib_va_args ("vnet_dev_format_args_t *, vnet_dev_tx_queue_t *");
format_function_t format_vnet_dev_flow __clib_va_args ("u32, u32, uword");
unformat_function_t unformat_vnet_dev_vector __clib_va_args ("vnet_dev_t ** *");
unformat_function_t unformat_vnet_dev_flags __clib_va_args ("vnet_dev_flags_t *");
unformat_function_t unformat_vnet_dev_port_flags __clib_va_args ("vnet_dev_port_flags_t *");
unformat_function_t
  unformat_vnet_dev_rx_queue_assignment __clib_va_args ("vnet_dev_rx_queue_assignment_t *");
unformat_function_t unformat_vnet_dev_rss_key __clib_va_args ("vnet_dev_rss_config_t *");
unformat_function_t unformat_vnet_dev_rss_lut __clib_va_args ("vnet_dev_rss_config_t *");

/* rss.c */
/* not a field, the class goes back to the fields of its parent */
#define VNET_DEV_RSS_FIELDS_INHERIT (1U << 31)
__clib_export void vnet_dev_rss_config_merge (vnet_dev_rss_config_t *cfg,
					      const vnet_dev_rss_config_t *req);
void vnet_dev_rss_config_set_class (vnet_dev_rss_config_t *cfg, vnet_dev_rss_class_t class,
				    u32 fields);
vnet_dev_rv_t vnet_dev_rss_config_validate (vnet_dev_port_t *port, const vnet_dev_rss_config_t *req,
					    u8 **errp);
void vnet_dev_rss_config_set_defaults (vnet_dev_port_t *port);
__clib_export int vnet_dev_rss_tuple_types (const vnet_dev_rss_config_t *cfg,
					    vnet_dev_rss_tuple_types_t supported,
					    vnet_dev_rss_tuple_types_t *types);
__clib_export format_function_t format_vnet_dev_rss_class __clib_va_args ("u32");
__clib_export format_function_t format_vnet_dev_rss_fields __clib_va_args ("u32");
__clib_export format_function_t format_vnet_dev_rss_function __clib_va_args ("u32");
unformat_function_t unformat_vnet_dev_rss_class __clib_va_args ("u32 *");
unformat_function_t unformat_vnet_dev_rss_fields __clib_va_args ("u32 *");
unformat_function_t unformat_vnet_dev_rss_function __clib_va_args ("u32 *");

typedef struct
{
  vnet_dev_rx_queue_t *first_rx_queue;
} vnet_dev_rx_node_runtime_t;

STATIC_ASSERT (sizeof (vnet_dev_rx_node_runtime_t) <=
		 VLIB_NODE_RUNTIME_DATA_SIZE,
	       "must fit into runtime data");

#define foreach_vnet_dev_port_rx_next                                         \
  _ (ETH_INPUT, "ethernet-input")                                             \
  _ (DROP, "error-drop")

typedef enum
{
#define _(n, s) VNET_DEV_ETH_RX_PORT_NEXT_##n,
  foreach_vnet_dev_port_rx_next
#undef _
    VNET_DEV_ETH_RX_PORT_N_NEXTS
} vnet_dev_eth_port_rx_next_t;

extern u16 vnet_dev_default_next_index_by_port_type[];
extern vlib_node_registration_t port_rx_eth_node;

typedef vnet_interface_output_runtime_t vnet_dev_tx_node_runtime_t;

STATIC_ASSERT (sizeof (vnet_dev_tx_node_runtime_t) <=
		 VLIB_NODE_RUNTIME_DATA_SIZE,
	       "must fit into runtime data");

#define VNET_DEV_REGISTER_BUS(x, ...)                                         \
  __VA_ARGS__ vnet_dev_bus_registration_t __vnet_dev_bus_registration_##x;    \
  static void __clib_constructor __vnet_dev_bus_registration_fn_##x (void)    \
  {                                                                           \
    vnet_dev_main_t *dm = &vnet_dev_main;                                     \
    __vnet_dev_bus_registration_##x.next_registration =                       \
      dm->bus_registrations;                                                  \
    dm->bus_registrations = &__vnet_dev_bus_registration_##x;                 \
  }                                                                           \
  __VA_ARGS__ vnet_dev_bus_registration_t __vnet_dev_bus_registration_##x

#define VNET_DEV_REGISTER_DRIVER(x, ...)                                      \
  __VA_ARGS__ vnet_dev_driver_registration_t                                  \
    __vnet_dev_driver_registration_##x;                                       \
  static void __clib_constructor __vnet_dev_driver_registration_fn_##x (void) \
  {                                                                           \
    vnet_dev_main_t *dm = &vnet_dev_main;                                     \
    __vnet_dev_driver_registration_##x.next_registration =                    \
      dm->driver_registrations;                                               \
    dm->driver_registrations = &__vnet_dev_driver_registration_##x;           \
  }                                                                           \
  __VA_ARGS__ vnet_dev_driver_registration_t __vnet_dev_driver_registration_##x

#define VNET_DEV_NODE_FN(node)                                                \
  uword CLIB_MARCH_SFX (node##_fn) (vlib_main_t *, vlib_node_runtime_t *,     \
				    vlib_frame_t *);                          \
  static vlib_node_fn_registration_t CLIB_MARCH_SFX (                         \
    node##_fn_registration) = {                                               \
    .function = &CLIB_MARCH_SFX (node##_fn),                                  \
  };                                                                          \
                                                                              \
  static void __clib_constructor CLIB_MARCH_SFX (                             \
    node##_fn_multiarch_register) (void)                                      \
  {                                                                           \
    extern vnet_dev_node_t node;                                              \
    vlib_node_fn_registration_t *r;                                           \
    r = &CLIB_MARCH_SFX (node##_fn_registration);                             \
    r->march_variant = CLIB_MARCH_SFX (CLIB_MARCH_VARIANT_TYPE);              \
    r->next_registration = (node).registrations;                              \
    (node).registrations = r;                                                 \
  }                                                                           \
  uword CLIB_MARCH_SFX (node##_fn)

#define foreach_vnet_dev_port(p, d) pool_foreach_pointer (p, d->ports)
#define foreach_vnet_dev_port_rx_queue(q, p)                                  \
  pool_foreach_pointer (q, p->rx_queues)
#define foreach_vnet_dev_port_tx_queue(q, p)                                  \
  pool_foreach_pointer (q, p->tx_queues)

#include <vnet/dev/dev_funcs.h>
#include <vnet/dev/dev_crypto_funcs.h>

#endif /* _VNET_DEV_H_ */
