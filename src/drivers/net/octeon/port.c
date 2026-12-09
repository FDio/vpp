/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2023-2026 Cisco Systems, Inc.
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <octeon.h>
#include <vnet/ethernet/ethernet.h>
#include <tm.h>

#define OCT_FLOW_PREALLOC_SIZE	1
#define OCT_FLOW_MAX_PRIORITY	7
#define OCT_ETH_LINK_SPEED_100G 100000 /**< 100 Gbps */

vnet_tm_system_t vnet_tm_system_ops;

VLIB_REGISTER_LOG_CLASS (oct_log, static) = {
  .class_name = "octeon",
  .subclass_name = "port",
};

static const u64 rxq_cfg =
  ROC_NIX_LF_RX_CFG_DIS_APAD | ROC_NIX_LF_RX_CFG_IP6_UDP_OPT |
  ROC_NIX_LF_RX_CFG_L2_LEN_ERR | ROC_NIX_LF_RX_CFG_DROP_RE |
  ROC_NIX_LF_RX_CFG_CSUM_OL4 | ROC_NIX_LF_RX_CFG_CSUM_IL4 |
  ROC_NIX_LF_RX_CFG_LEN_OL3 | ROC_NIX_LF_RX_CFG_LEN_OL4 |
  ROC_NIX_LF_RX_CFG_LEN_IL3 | ROC_NIX_LF_RX_CFG_LEN_IL4;

static int
oct_init_tm_args (vnet_tm_system_t *tm)
{
  *tm = oct_tm_ops;
  /* Initialize flow_id -> tm_node_id mapping hash early */
  if (oct_tm_flow_id_to_node_id_hash == 0)
    oct_tm_flow_id_to_node_id_hash = hash_create (0, sizeof (uword));
  return 0;
}

static __clib_format_fn (3) vnet_dev_rv_t oct_roc_err (vnet_dev_t *dev, int rv, char *fmt, ...)
{
  u8 *s = 0;
  va_list va;

  va_start (va, fmt);
  s = va_format (s, fmt, &va);
  va_end (va);

  log_err (dev, "%v - ROC error %s (%d)", s, roc_error_msg_get (rv), rv);

  vec_free (s);
  return VNET_DEV_ERR_INTERNAL;
}

static u32
oct_rss_fields_flowkey (vnet_dev_rss_fields_t f)
{
  u32 key = 0;

  if (f.src_ip || f.dst_ip)
    key |= FLOW_KEY_TYPE_IPV4 | FLOW_KEY_TYPE_IPV6;
  if (f.src_ip && !f.dst_ip)
    key |= FLOW_KEY_TYPE_L3_SRC;
  if (f.dst_ip && !f.src_ip)
    key |= FLOW_KEY_TYPE_L3_DST;
  if (f.src_port || f.dst_port)
    key |= FLOW_KEY_TYPE_TCP | FLOW_KEY_TYPE_UDP | FLOW_KEY_TYPE_SCTP;
  if (f.src_port && !f.dst_port)
    key |= FLOW_KEY_TYPE_L4_SRC;
  if (f.dst_port && !f.src_port)
    key |= FLOW_KEY_TYPE_L4_DST;
  if (f.spi)
    key |= FLOW_KEY_TYPE_ESP;

  return key;
}

/* flow key of the default rss group, the one of ipv4 */
static u32
oct_rss_flowkey (const vnet_dev_rss_config_t *config)
{
  return oct_rss_fields_flowkey (vnet_dev_rss_class_fields (config, VNET_DEV_RSS_CLASS_IP4));
}

static void
oct_port_rss_rules_del (vnet_dev_port_t *port)
{
  oct_port_t *cp = vnet_dev_get_port_data (port);
  int rrv;

  vec_foreach_pointer (f, cp->rss_flows)
    if ((rrv = roc_npc_flow_destroy (&cp->npc, f)))
      oct_roc_err (port->dev, rrv, "roc_npc_flow_destroy() failed");
  vec_reset_length (cp->rss_flows);
}

static const struct
{
  vnet_dev_rss_class_t class, parent;
  enum roc_npc_item_type l3, l4;
} oct_rss_rules[] = {
  { VNET_DEV_RSS_CLASS_IP6, VNET_DEV_RSS_CLASS_IP4, ROC_NPC_ITEM_TYPE_IPV6, ROC_NPC_ITEM_TYPE_END },
  { VNET_DEV_RSS_CLASS_IP4_TCP, VNET_DEV_RSS_CLASS_IP4, ROC_NPC_ITEM_TYPE_IPV4,
    ROC_NPC_ITEM_TYPE_TCP },
  { VNET_DEV_RSS_CLASS_IP4_UDP, VNET_DEV_RSS_CLASS_IP4, ROC_NPC_ITEM_TYPE_IPV4,
    ROC_NPC_ITEM_TYPE_UDP },
  { VNET_DEV_RSS_CLASS_IP4_SCTP, VNET_DEV_RSS_CLASS_IP4, ROC_NPC_ITEM_TYPE_IPV4,
    ROC_NPC_ITEM_TYPE_SCTP },
  { VNET_DEV_RSS_CLASS_IP6_TCP, VNET_DEV_RSS_CLASS_IP6, ROC_NPC_ITEM_TYPE_IPV6,
    ROC_NPC_ITEM_TYPE_TCP },
  { VNET_DEV_RSS_CLASS_IP6_UDP, VNET_DEV_RSS_CLASS_IP6, ROC_NPC_ITEM_TYPE_IPV6,
    ROC_NPC_ITEM_TYPE_UDP },
  { VNET_DEV_RSS_CLASS_IP6_SCTP, VNET_DEV_RSS_CLASS_IP6, ROC_NPC_ITEM_TYPE_IPV6,
    ROC_NPC_ITEM_TYPE_SCTP },
};

/* The default rss group hashes with the flow key of ipv4. A class hashing differently from its
 * parent gets npc rules on the primary mac and multicast, or on any mac in promiscuous mode. They
 * are created with a queue action, which takes no rss group, and rewritten to rss on the default
 * group, so all share the port lut, with the flow key algorithm of the class. */
static vnet_dev_rv_t
oct_port_rss_rules_add (vnet_dev_port_t *port, const vnet_dev_rss_config_t *cfg, const u8 *mac,
			int promisc)
{
  oct_port_t *cp = vnet_dev_get_port_data (port);
  struct roc_nix *nix = cp->npc.roc_nix;
  struct roc_npc_flow_item_eth spec[2] = {}, mask[2] = {};
  struct roc_npc_action_queue queue = {};
  struct roc_npc_action actions[] = {
    { .type = ROC_NPC_ACTION_TYPE_QUEUE, .conf = &queue },
    { .type = ROC_NPC_ACTION_TYPE_END },
  };
  u64 default_action = 0;
  u32 n_macs = 0;
  int rrv;

  if (!promisc)
    {
      clib_memcpy (spec[0].dst.addr_bytes, mac, 6);
      clib_memset (mask[0].dst.addr_bytes, 0xff, 6);
      spec[1].dst.addr_bytes[0] = mask[1].dst.addr_bytes[0] = 0x01;
      n_macs = 2;
    }

  rrv = roc_npc_mcam_default_rule_action_get (&cp->npc, &default_action);
  if (rrv)
    return oct_roc_err (port->dev, rrv, "roc_npc_mcam_default_rule_action_get() failed");

  for (u32 i = 0; i < ARRAY_LEN (oct_rss_rules); i++)
    {
      vnet_dev_rss_fields_t f = vnet_dev_rss_class_fields (cfg, oct_rss_rules[i].class);
      struct roc_npc_attr attr = { .priority = OCT_FLOW_MAX_PRIORITY - 1, .ingress = 1 };
      u8 alg;

      if (f.as_u32 == vnet_dev_rss_class_fields (cfg, oct_rss_rules[i].parent).as_u32)
	continue;

      if (oct_rss_rules[i].l4 != ROC_NPC_ITEM_TYPE_END)
	attr.priority--;

      /* a non-default group without mcam index only looks the algorithm up */
      rrv = roc_nix_rss_flowkey_set (nix, &alg, oct_rss_fields_flowkey (f),
				     ROC_NIX_RSS_GROUP_DEFAULT + 1, -1);
      if (rrv)
	goto err_flowkey;

      for (u32 m = 0; m < clib_max (n_macs, 1); m++)
	{
	  struct roc_npc_item_info items[] = {
	    { .type = ROC_NPC_ITEM_TYPE_ETH, .size = sizeof (spec[0]) },
	    { .type = oct_rss_rules[i].l3 },
	    { .type = oct_rss_rules[i].l4 },
	    { .type = ROC_NPC_ITEM_TYPE_END },
	  };
	  struct roc_npc_flow *flow, e;
	  struct nix_rx_action_s *a = (struct nix_rx_action_s *) &e.npc_action;

	  if (n_macs)
	    {
	      items[0].spec = spec + m;
	      items[0].mask = mask + m;
	    }

	  flow = roc_npc_flow_create (&cp->npc, &attr, items, actions, cp->npc.pf_func,
				      default_action, &rrv);
	  if (rrv)
	    goto err_create;
	  vec_add1 (cp->rss_flows, flow);

	  /* the flow keeps its queue action, roc_npc_flow_destroy() rejects rss on the default
	   * group */
	  e = *flow;
	  a->op = NIX_RX_ACTIONOP_RSS;
	  a->index = ROC_NIX_RSS_GROUP_DEFAULT;
	  a->flow_key_alg = alg;
	  e.enable = 1;
	  rrv = roc_npc_mcam_write_entry (&cp->npc, &e);
	  if (rrv)
	    goto err_write;
	}
    }

  return VNET_DEV_OK;

err_flowkey:
  oct_port_rss_rules_del (port);
  return oct_roc_err (port->dev, rrv, "roc_nix_rss_flowkey_set() failed");
err_create:
  oct_port_rss_rules_del (port);
  return oct_roc_err (port->dev, rrv, "roc_npc_flow_create() failed");
err_write:
  oct_port_rss_rules_del (port);
  return oct_roc_err (port->dev, rrv, "roc_npc_mcam_write_entry() failed");
}

/* rules follow the rss config, the primary mac and promiscuous mode */
static vnet_dev_rv_t
oct_port_rss_rules_update (vnet_dev_port_t *port, const vnet_dev_rss_config_t *cfg, const u8 *mac,
			   int promisc)
{
  oct_port_rss_rules_del (port);
  if (!port->started)
    return VNET_DEV_OK;
  return oct_port_rss_rules_add (port, cfg, mac, promisc);
}

static vnet_dev_rv_t
oct_port_rss_setup (vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  struct roc_nix *nix = cd->nix;
  int rrv;

  cp->rss_flowkey = oct_rss_flowkey (&port->rss_config);

  rrv = roc_nix_rss_default_setup (nix, cp->rss_flowkey);
  if (rrv)
    return oct_roc_err (dev, rrv, "roc_nix_rss_default_setup() failed");

  roc_nix_rss_key_set (nix, port->rss_config.key);

  if (port->rss_config.set_lut)
    {
      rrv = roc_nix_rss_reta_set (nix, 0, port->rss_config.lut);
      if (rrv)
	return oct_roc_err (dev, rrv, "roc_nix_rss_reta_set() failed");
    }

  return VNET_DEV_OK;
}

/* only a physical function owns the MAC link, a VF cannot control it */
static vnet_dev_rv_t
oct_port_link_enable (vnet_dev_port_t *port, int enable)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  int rrv;

  if (roc_nix_is_vf_or_sdp (nix) || roc_nix_is_lbk (nix))
    return VNET_DEV_OK;

  rrv = roc_nix_mac_link_state_set (nix, enable);
  if (rrv)
    return oct_roc_err (dev, rrv, "roc_nix_mac_link_state_set(%u) failed", enable);

  return VNET_DEV_OK;
}

vnet_dev_rv_t
oct_port_pause_flow_control_init (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  struct roc_nix_fc_cfg fc_cfg;
  struct roc_nix_sq *sq;
  struct roc_nix_cq *cq;
  struct roc_nix_rq *rq;
  int rrv;

  /* pause flow control is not supported on SDP/LBK devices */
  if (roc_nix_is_sdp (nix) || roc_nix_is_lbk (nix))
    {
      log_notice (dev,
		  "pause flow control is not supported on SDP/LBK devices");
      return VNET_DEV_OK;
    }

  fc_cfg.type = ROC_NIX_FC_RXCHAN_CFG;
  fc_cfg.rxchan_cfg.enable = true;
  rrv = roc_nix_fc_config_set (nix, &fc_cfg);
  if (rrv)
    return oct_roc_err (dev, rrv, "roc_nix_fc_config_set failed");

  memset (&fc_cfg, 0, sizeof (struct roc_nix_fc_cfg));
  fc_cfg.type = ROC_NIX_FC_RQ_CFG;
  fc_cfg.rq_cfg.enable = true;
  fc_cfg.rq_cfg.tc = 0;

  foreach_vnet_dev_port_rx_queue (rxq, port)
    {
      oct_rxq_t *crq = vnet_dev_get_rx_queue_data (rxq);

      rq = &crq->rq;
      cq = &crq->cq;

      fc_cfg.rq_cfg.rq = rq->qid;
      fc_cfg.rq_cfg.cq_drop = cq->drop_thresh;

      rrv = roc_nix_fc_config_set (nix, &fc_cfg);
      if (rrv)
	return oct_roc_err (dev, rrv, "roc_nix_fc_config_set failed");
    }

  memset (&fc_cfg, 0, sizeof (struct roc_nix_fc_cfg));
  fc_cfg.type = ROC_NIX_FC_TM_CFG;
  fc_cfg.tm_cfg.tc = 0;
  fc_cfg.tm_cfg.enable = true;

  foreach_vnet_dev_port_tx_queue (txq, port)
    {
      oct_txq_t *ctq = vnet_dev_get_tx_queue_data (txq);

      sq = &ctq->sq;

      fc_cfg.tm_cfg.sq = sq->qid;
      rrv = roc_nix_fc_config_set (nix, &fc_cfg);
      if (rrv)
	return oct_roc_err (dev, rrv, "roc_nix_fc_config_set failed");
    }

  /* By default, enable pause flow control */
  rrv = roc_nix_fc_mode_set (nix, ROC_NIX_FC_FULL);
  if (rrv)
    return oct_roc_err (dev, rrv, "roc_nix_fc_mode_set failed");

  return VNET_DEV_OK;
}

static int
oct_port_is_arg_valid (clib_args_handle_t h, char *fmt, ...)
{
  va_list va;
  int idx;

  va_start (va, fmt);
  idx = clib_args_find_arg_by_name (h, fmt, &va);
  va_end (va);

  if (idx >= 0)
    return true;

  return false;
}

static void
oct_cq_irq_handler (void *arg)
{
  oct_cq_irq_t *ci = arg;
  vnet_dev_port_t *port = ci->port;
  oct_device_t *cd = vnet_dev_get_data (port->dev);
  vnet_dev_rx_queue_t *rxq = vnet_dev_get_port_rx_queue_by_id (port, ci->queue_id);

  ci->fn (ci->data);
  roc_nix_rx_queue_intr_disable (cd->nix, ci->queue_id);

  if (!rxq || !port->rx_node_assigned)
    return;

  vlib_node_set_interrupt_pending (vlib_get_main_by_index (rxq->rx_thread_index),
				   vnet_dev_get_port_rx_node_index (port));
}

static void
oct_port_cq_irqs_unregister (vnet_dev_port_t *port)
{
  oct_device_t *cd = vnet_dev_get_data (port->dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);

  if (cp->cq_irqs_registered)
    roc_nix_unregister_cq_irqs (cd->nix);

  cp->cq_irqs_registered = 0;
  vec_free (cp->cq_irq);
}

/* ROC registers its own handler for each CQ vector, which only clears the interrupt. Replace
 * them with ones which also disable the queue interrupt and wake up the RX node. */
static void
oct_port_cq_irqs_register (vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  oct_msix_handler_info_t *h = cd->common.msix_handler;
  u32 n_vec = cd->common.plt_pci_dev.intr_handle->max_intr;
  u16 n_rxq = port->interfaces->num_rx_queues, q = 0;
  clib_bitmap_t *used = 0;
  int rrv;

  if (h == 0 || cd->nix->cints < n_rxq)
    return;

  for (u32 v = 0; v < n_vec; v++)
    if (h[v].fn)
      used = clib_bitmap_set (used, v, 1);

  rrv = roc_nix_register_cq_irqs (cd->nix);
  if (rrv)
    {
      oct_roc_err (dev, rrv, "roc_nix_register_cq_irqs() failed");
      goto done;
    }

  cp->cq_irqs_registered = 1;
  vec_validate (cp->cq_irq, n_rxq - 1);

  for (u32 v = 0; v < n_vec && q < n_rxq; v++)
    {
      if (h[v].fn == 0 || clib_bitmap_get (used, v))
	continue;

      cp->cq_irq[q] = (oct_cq_irq_t) {
	.port = port,
	.fn = h[v].fn,
	.data = h[v].data,
	.queue_id = q,
      };
      h[v].fn = oct_cq_irq_handler;
      h[v].data = &cp->cq_irq[q];
      /* called from the main loop, not deferred to the device process like ROC handlers */
      cd->common.msix_direct = clib_bitmap_set (cd->common.msix_direct, v, 1);
      q++;
    }

  if (q != n_rxq)
    {
      log_warn (dev, "found %u of %u CQ interrupt vectors, RX interrupt mode disabled", q, n_rxq);
      oct_port_cq_irqs_unregister (port);
      goto done;
    }

  port->attr.caps.interrupt_mode = 1;

done:
  clib_bitmap_free (used);
}

static void
oct_port_rx_intr_disarm (vnet_dev_port_t *port, vnet_dev_rx_queue_t *only)
{
  oct_device_t *cd = vnet_dev_get_data (port->dev);

  foreach_vnet_dev_port_rx_queue (q, port)
    if (only == 0 || only == q)
      roc_nix_rx_queue_intr_disable (cd->nix, q->queue_id);
}

vnet_dev_rv_t
oct_port_init (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  vnet_dev_port_interfaces_t *ifs = port->interfaces;
  u8 mac_addr[PLT_ETHER_ADDR_LEN];
  struct roc_nix *nix = cd->nix;
  bool is_pause_frame_enable = false;
  vnet_dev_rv_t rv;
  int rrv;

  log_debug (dev, "port init: port %u", port->port_id);

  if (port->args)
    {
      if (oct_port_is_arg_valid (port->args, "eth_pause_frame") &&
	  clib_args_get_bool_val_by_name (port->args, "eth_pause_frame"))
	is_pause_frame_enable = true;
      if (oct_port_is_arg_valid (port->args, "switch_header_type"))
	cp->switch_header_type = clib_args_get_enum_val_by_name (port->args, "switch_header_type");
    }

  if ((rrv = roc_nix_lf_alloc (nix, ifs->num_rx_queues, ifs->num_tx_queues,
			       rxq_cfg)))
    {
      oct_port_deinit (vm, port);
      return oct_roc_err (
	dev, rrv,
	"roc_nix_lf_alloc(nb_rxq = %u, nb_txq = %d, rxq_cfg=0x%lx) failed",
	ifs->num_rx_queues, ifs->num_tx_queues, rxq_cfg);
    }
  cp->lf_allocated = 1;

  if (!roc_nix_is_vf_or_sdp (nix))
    {
      if ((rrv = roc_nix_npc_mac_addr_get (nix, mac_addr)))
	{
	  oct_port_deinit (vm, port);
	  return oct_roc_err (dev, rrv, "roc_nix_npc_mac_addr_get failed");
	}

      /* Sync MAC address to CGX/RPM table */
      if ((rrv = roc_nix_mac_addr_set (nix, mac_addr)))
	{
	  oct_port_deinit (vm, port);
	  return oct_roc_err (dev, rrv, "roc_nix_mac_addr_set failed");
	}
    }

  if ((rrv = roc_nix_tm_init (nix)))
    {
      oct_port_deinit (vm, port);
      return oct_roc_err (dev, rrv, "roc_nix_tm_init() failed");
    }
  cp->tm_initialized = 1;

  if ((rrv = roc_nix_tm_hierarchy_enable (nix, ROC_NIX_TM_DEFAULT,
					  /* xmit_enable */ 0)))
    {
      oct_port_deinit (vm, port);
      return oct_roc_err (dev, rrv, "roc_nix_tm_hierarchy_enable() failed");
    }

  if ((rv = oct_port_rss_setup (port)))
    {
      oct_port_deinit (vm, port);
      return rv;
    }

  cp->npc.roc_nix = nix;
  cp->npc.flow_prealloc_size = OCT_FLOW_PREALLOC_SIZE;
  cp->npc.flow_max_priority = OCT_FLOW_MAX_PRIORITY;
  if ((rrv = roc_npc_init (&cp->npc)))
    {
      oct_port_deinit (vm, port);
      return oct_roc_err (dev, rrv, "roc_npc_init() failed");
    }
  cp->npc_initialized = 1;

  if ((rrv = roc_nix_switch_hdr_set (nix, cp->switch_header_type, 0, 0, 0, 0)))
    {
      oct_port_deinit (vm, port);
      return oct_roc_err (dev, rrv, "roc_nix_switch_hdr_set() failed");
    }

  foreach_vnet_dev_port_rx_queue (q, port)
    if (q->enabled)
      if ((rv = oct_rxq_init (vm, q)))
	{
	  oct_port_deinit (vm, port);
	  return rv;
	}

  cd->ctqs =
    clib_mem_alloc_aligned (sizeof (oct_txq_t *) * ifs->num_tx_queues, CLIB_CACHE_LINE_BYTES);
  if (!cd->ctqs)
    {
      oct_port_deinit (vm, port);
      return VNET_DEV_ERR_INTERNAL;
    }

  foreach_vnet_dev_port_tx_queue (q, port)
    if (q->enabled)
      if ((rv = oct_txq_init (vm, q)))
	{
	  oct_port_deinit (vm, port);
	  return rv;
	}

  oct_port_add_counters (vm, port);

  if ((rrv = roc_nix_mac_mtu_set (nix, port->max_rx_frame_size - VNET_DEV_ETH_FCS_LEN)))
    {
      rv = oct_roc_err (dev, rrv, "roc_nix_mac_mtu_set() failed");
      oct_port_deinit (vm, port);
      return rv;
    }

  /* Configure pause frame flow control*/

  if (is_pause_frame_enable &&
      (rv = oct_port_pause_flow_control_init (vm, port)))
    {
      oct_port_deinit (vm, port);
      return rv;
    }

  if ((rrv = roc_nix_register_queue_irqs (nix)))
    {
      rv = oct_roc_err (dev, rrv, "roc_nix_register_queue_irqs() failed");
      oct_port_deinit (vm, port);
      return rv;
    }
  cp->q_intr_enabled = 1;

  oct_port_cq_irqs_register (port);

  if (cd->egress_tm)
    {
      oct_init_tm_args (&vnet_tm_system_ops);
      vnet_tm_system_register (&vnet_tm_system_ops, ifs->primary_interface.hw_if_index);
    }

  rv = oct_port_link_enable (port, 0);
  if (rv != VNET_DEV_OK)
    oct_port_deinit (vm, port);

  return rv;
}

void
oct_port_deinit (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  struct roc_nix *nix = cd->nix;
  int rrv;

  foreach_vnet_dev_port_rx_queue (q, port)
    oct_rxq_deinit (vm, q);
  foreach_vnet_dev_port_tx_queue (q, port)
    oct_txq_deinit (vm, q);

  /* Disable switch hdr pkind */
  roc_nix_switch_hdr_set (nix, 0, 0, 0, 0, 0);

  if (cp->npc_initialized)
    {
      vec_free (cp->rss_flows);
      if ((rrv = roc_npc_fini (&cp->npc)))
	oct_roc_err (dev, rrv, "roc_npc_fini() failed");
      cp->npc_initialized = 0;
    }

  if (cp->tm_initialized)
    {
      roc_nix_tm_fini (nix);
      cp->tm_initialized = 0;
    }

  vec_free (cp->xstats);

  oct_port_cq_irqs_unregister (port);

  /* Unregister queue irqs */
  if (cp->q_intr_enabled)
    {
      roc_nix_unregister_queue_irqs (nix);
      cp->q_intr_enabled = 0;
    }

  if (cp->lf_allocated)
    {
      if ((rrv = roc_nix_lf_free (nix)))
	oct_roc_err (dev, rrv, "roc_nix_lf_free() failed");
      cp->lf_allocated = 0;
    }
}

void
oct_port_poll (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  struct roc_nix_link_info link_info = {};
  vnet_dev_port_state_changes_t changes = {};
  u32 speed;
  int rrv;

  if (oct_port_get_stats (vm, port))
    return;

  foreach_vnet_dev_port_rx_queue (q, port)
    {
      if (oct_rxq_get_stats (vm, port, q))
	return;
    }

  foreach_vnet_dev_port_tx_queue (q, port)
    {
      if (oct_txq_get_stats (vm, port, q))
	return;
    }

  if (roc_nix_is_lbk (nix) || roc_nix_is_sdp (nix))
    {
      link_info.status = 1;
      link_info.full_duplex = 1;
      link_info.autoneg = 0;
      link_info.speed = OCT_ETH_LINK_SPEED_100G;
    }
  else
    {
      rrv = roc_nix_mac_link_info_get (nix, &link_info);
      if (rrv)
	return;
    }

  speed = link_info.status ? link_info.speed * 1000 : 0;

  if (port->link_up != link_info.status)
    {
      changes.change.link_state = 1;
      changes.link_state = link_info.status;
    }

  if (port->speed != speed)
    {
      changes.change.link_speed = 1;
      changes.link_speed = speed;
    }

  if (link_info.status && (!port->duplex_known || port->full_duplex != link_info.full_duplex))
    {
      changes.change.link_duplex = 1;
      changes.full_duplex = link_info.full_duplex;
    }

  if (changes.change.any == 0)
    return;

  log_debug (dev,
	     "status %u full_duplex %u speed %u port %u lmac_type_id %u "
	     "fec %u aautoneg %u",
	     link_info.status, link_info.full_duplex, link_info.speed,
	     link_info.port, link_info.lmac_type_id, link_info.fec,
	     link_info.autoneg);
  vnet_dev_port_state_change (vm, port, changes);
}

vnet_dev_rv_t
oct_rxq_start (vlib_main_t *vm, vnet_dev_rx_queue_t *rxq)
{
  vnet_dev_t *dev = rxq->port->dev;
  oct_rxq_t *crq = vnet_dev_get_rx_queue_data (rxq);
  u32 buffer_indices[rxq->size], n_alloc;
  u8 bpi = vnet_dev_get_rx_queue_buffer_pool_index (rxq);
  int rrv;

  n_alloc = vlib_buffer_alloc_from_pool (vm, buffer_indices, rxq->size, bpi);

  for (int i = 0; i < n_alloc; i++)
    roc_npa_aura_op_free (
      crq->aura_handle, 0,
      pointer_to_uword (vlib_get_buffer (vm, buffer_indices[i])) -
	crq->hdr_off);

  crq->n_enq = n_alloc;

  if (roc_npa_aura_op_available (crq->aura_handle) != rxq->size)
    log_warn (rxq->port->dev, "rx queue %u aura not filled completelly",
	      rxq->queue_id);

  if ((rrv = roc_nix_rq_ena_dis (&crq->rq, 1)))
    return oct_roc_err (dev, rrv, "roc_nix_rq_ena_dis() failed");

  return VNET_DEV_OK;
}
void
oct_rxq_stop (vlib_main_t *vm, vnet_dev_rx_queue_t *rxq)
{
  vnet_dev_t *dev = rxq->port->dev;
  oct_rxq_t *crq = vnet_dev_get_rx_queue_data (rxq);
  int rrv;
  u32 n;

  if ((rrv = roc_nix_rq_ena_dis (&crq->rq, 0)))
    oct_roc_err (dev, rrv, "roc_nix_rq_ena_dis() failed");

  n = oct_drain_queue (vm, rxq);
  n += oct_aura_free_all_buffers (vm, crq->aura_handle, crq->hdr_off,
				  crq->n_enq - n);

  if (crq->n_enq - n > 0)
    log_err (dev, "%u buffers leaked on rx queue %u stop", crq->n_enq - n,
	     rxq->queue_id);
  else
    log_debug (dev, "%u buffers freed from rx queue %u", n, rxq->queue_id);

  crq->n_enq = 0;
}

void
oct_txq_stop (vlib_main_t *vm, vnet_dev_tx_queue_t *txq)
{
}

static vnet_dev_rv_t
oct_port_rx_mode_set (vnet_dev_port_t *port, int promisc)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  int rrv;

  rrv = roc_nix_npc_mcast_config (nix, true, promisc);
  if (rrv)
    return oct_roc_err (dev, rrv, "roc_nix_npc_mcast_config failed");

  if (!roc_nix_is_pf (nix))
    return VNET_DEV_OK;

  rrv = roc_nix_mac_promisc_mode_enable (nix, promisc);
  if (rrv)
    return oct_roc_err (dev, rrv, "roc_nix_mac_promisc_mode_enable(%s) failed",
			promisc ? "true" : "false");

  return VNET_DEV_OK;
}

vnet_dev_rv_t
oct_port_start (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  struct roc_nix *nix = cd->nix;
  struct roc_nix_eeprom_info eeprom_info = {};
  vnet_dev_rv_t rv = VNET_DEV_OK;
  int rrv;

  log_debug (port->dev, "port start: port %u", port->port_id);

  foreach_vnet_dev_port_rx_queue (q, port)
    if ((rv = oct_rxq_start (vm, q)) != VNET_DEV_OK)
      goto done;

  if ((rrv = roc_nix_npc_rx_ena_dis (nix, true)))
    {
      rv = oct_roc_err (dev, rrv, "roc_nix_npc_rx_ena_dis() failed");
      goto done;
    }

  if ((rrv = roc_npc_mcam_enable_all_entries (&cp->npc, true)))
    {
      rv = oct_roc_err (dev, rrv, "roc_npc_mcam_enable_all_entries() failed");
      goto done;
    }

  if (!(roc_nix_is_sdp (nix) || roc_nix_is_lbk (nix)))
    {
      rv = oct_port_rx_mode_set (port, port->promisc);
      if (rv != VNET_DEV_OK)
	goto done;
    }

  rv =
    oct_port_rss_rules_add (port, &port->rss_config, port->primary_hw_addr.eth_mac, port->promisc);
  if (rv != VNET_DEV_OK)
    goto done;

  rv = oct_port_link_enable (port, 1);
  if (rv != VNET_DEV_OK)
    goto done;

  vnet_dev_poll_port_add (vm, port, 0.5, oct_port_poll);

  if (roc_nix_eeprom_info_get (nix, &eeprom_info) == 0)
    {
      log_debug (dev, "sff_id %u data %U", eeprom_info.sff_id, format_hexdump,
		 eeprom_info.buf, sizeof (eeprom_info.buf));
    }
done:
  if (rv != VNET_DEV_OK)
    oct_port_stop (vm, port);
  return rv;
}

void
oct_port_stop (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  struct roc_nix *nix = cd->nix;
  int rrv;

  log_debug (port->dev, "port stop: port %u", port->port_id);

  vnet_dev_poll_port_remove (vm, port, oct_port_poll);

  oct_port_rss_rules_del (port);

  /* Disable all the NPC entries */
  rrv = roc_npc_mcam_enable_all_entries (&cp->npc, false);
  if (rrv)
    {
      oct_roc_err (dev, rrv, "roc_npc_mcam_enable_all_entries() failed");
      return;
    }

  rrv = roc_nix_npc_rx_ena_dis (nix, false);
  if (rrv)
    {
      oct_roc_err (dev, rrv, "roc_nix_npc_rx_ena_dis() failed");
      return;
    }

  if (port->attr.caps.interrupt_mode)
    oct_port_rx_intr_disarm (port, 0);

  foreach_vnet_dev_port_rx_queue (q, port)
    oct_rxq_stop (vm, q);

  foreach_vnet_dev_port_tx_queue (q, port)
    oct_txq_stop (vm, q);

  oct_port_link_enable (port, 0);
}

vnet_dev_rv_t
oct_validate_config_link_speed (vnet_dev_port_t *port, u32 link_speed)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;

  if (roc_nix_is_sdp (nix) || !roc_nix_is_pf (nix))
    return VNET_DEV_ERR_UNSUPPORTED_DEVICE;

  return VNET_DEV_OK;
}

vnet_dev_rv_t
oct_op_config_link_speed (vlib_main_t *vm, vnet_dev_port_t *port, u32 link_speed_kbps)
{
  /* Per speed: 'adv' bit drives the CGX mode; 'cgx_mode' checks port support.
   * Variants ordered CR, KR, optical; first supported one wins. */
  static const struct
  {
    u32 speed_mbps;
    u64 adv;
    u8 cgx_mode;
  } link_modes[] = {
    { 10, ROC_NIX_LINK_MODE_10BASET_FD, ETH_MODE_SGMII_10M_BIT },
    { 100, ROC_NIX_LINK_MODE_100BASET_FD, ETH_MODE_SGMII_100M_BIT },
    { 1000, ROC_NIX_LINK_MODE_1000BASEX_FD, CGX_MODE_1000_BASEX },
    { 1000, ROC_NIX_LINK_MODE_1000BASEKX_FD, CGX_MODE_SFI_1G_BIT },
    { 1000, ROC_NIX_LINK_MODE_1000BASET_FD, CGX_MODE_SGMII },
    { 2500, ROC_NIX_LINK_MODE_2500BASEX_FD, ETH_MODE_2500_BASEX_BIT },
    { 5000, ROC_NIX_LINK_MODE_5000BASET_FD, ETH_MODE_5000_BASEX_BIT },
    { 10000, ROC_NIX_LINK_MODE_10000BASESR_FD, CGX_MODE_10G_C2C },
    { 10000, ROC_NIX_LINK_MODE_10000BASELR_FD, CGX_MODE_10G_C2M },
    { 10000, ROC_NIX_LINK_MODE_10000BASEKR_FD, CGX_MODE_10G_KR },
    { 20000, ROC_NIX_LINK_MODE_20000BASEMLD2_FD, CGX_MODE_20G_C2C },
    { 25000, ROC_NIX_LINK_MODE_25000BASECR_FD, CGX_MODE_25G_CR },
    { 25000, ROC_NIX_LINK_MODE_25000BASECR_FD, CGX_MODE_25GBASE_CR_C_BIT },
    { 25000, ROC_NIX_LINK_MODE_25000BASEKR_FD, CGX_MODE_25G_KR },
    { 25000, ROC_NIX_LINK_MODE_25000BASEKR_FD, CGX_MODE_25GBASE_KR_C_BIT },
    { 25000, ROC_NIX_LINK_MODE_25000BASESR_FD, CGX_MODE_25G_C2C },
    { 25000, ROC_NIX_LINK_MODE_25000BASESR_FD, CGX_MODE_25G_C2M },
    { 40000, ROC_NIX_LINK_MODE_40000BASECR4_FD, CGX_MODE_40G_CR4 },
    { 40000, ROC_NIX_LINK_MODE_40000BASEKR4_FD, CGX_MODE_40G_KR4 },
    { 40000, ROC_NIX_LINK_MODE_40000BASESR4_FD, CGX_MODE_40G_C2C },
    { 40000, ROC_NIX_LINK_MODE_40000BASELR4_FD, CGX_MODE_40G_C2M },
    { 50000, ROC_NIX_LINK_MODE_50000BASECR2_FD, CGX_MODE_50G_CR },
    { 50000, ROC_NIX_LINK_MODE_50000BASEKR2_FD, CGX_MODE_50G_KR },
    { 50000, ROC_NIX_LINK_MODE_50000BASESR2_FD, CGX_MODE_50G_C2C },
    { 50000, ROC_NIX_LINK_MODE_50000BASEDR_FD, CGX_MODE_50G_C2M },
    { 50000, ROC_NIX_LINK_MODE_50000BASECR_FD, CGX_MODE_50GBASE_CR2_C_BIT },
    { 50000, ROC_NIX_LINK_MODE_50000BASEKR_FD, CGX_MODE_50GBASE_KR2_C_BIT },
    { 50000, ROC_NIX_LINK_MODE_50000BASESR_FD, CGX_MODE_LAUI_2_C2C_BIT },
    { 100000, ROC_NIX_LINK_MODE_100000BASECR4_FD, CGX_MODE_100G_CR4 },
    { 100000, ROC_NIX_LINK_MODE_100000BASEKR4_FD, CGX_MODE_100G_KR4 },
    { 100000, ROC_NIX_LINK_MODE_100000BASESR4_FD, CGX_MODE_100G_C2C },
    { 100000, ROC_NIX_LINK_MODE_100000BASECR2_FD, CGX_MODE_100GBASE_CR2_BIT },
    { 100000, ROC_NIX_LINK_MODE_100000BASEKR2_FD, CGX_MODE_100GBASE_KR2_BIT },
    { 100000, ROC_NIX_LINK_MODE_100000BASESR2_FD, CGX_MODE_100GAUI_2_C2C_BIT },
  };

  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  struct roc_nix_link_info link_info = {};
  struct roc_nix_mac_fwdata fwdata = {};
  u32 speed_mbps;
  int rrv;

  rrv = roc_nix_mac_fwdata_get (nix, &fwdata);
  if (rrv)
    return oct_roc_err (dev, rrv, "roc_nix_mac_fwdata_get failed");

  /* Speed is stored in kbps; ROC MAC link API expects Mbps */
  speed_mbps = link_speed_kbps / 1000;

  /* 1000BASE-X uses clause-37 autoneg. Enable it for 1G to match the peer. */
  link_info.autoneg = (speed_mbps == 1000) ? 1 : 0;
  link_info.speed = speed_mbps;
  link_info.full_duplex = ROC_NIX_LINK_DUPLEX_FULL;

  for (u32 i = 0; i < ARRAY_LEN (link_modes); i++)
    {
      if (link_modes[i].speed_mbps != speed_mbps)
	continue;
      if (fwdata.supported_link_modes & BIT_ULL (link_modes[i].cgx_mode))
	{
	  link_info.advertising = link_modes[i].adv;
	  break;
	}
    }

  if (!link_info.advertising)
    {
      log_err (dev, "no supported link mode for speed %u Mbps", speed_mbps);
      return VNET_DEV_ERR_NOT_SUPPORTED;
    }

  log_debug (dev,
	     "link config: speed %u Mbps autoneg %u duplex %u "
	     "advertising 0x%lx",
	     link_info.speed, link_info.autoneg, link_info.full_duplex, link_info.advertising);

  /* Bounce the CGX link so the SerDes retrains at the new rate. */
  rrv = roc_nix_mac_link_state_set (nix, 0);
  if (rrv)
    oct_roc_err (dev, rrv, "roc_nix_mac_link_state_set(down) failed");

  rrv = roc_nix_mac_link_info_set (nix, &link_info);
  if (rrv)
    {
      vnet_dev_rv_t rv = oct_roc_err (dev, rrv, "roc_nix_mac_link_info_set() failed");
      if (port->started)
	roc_nix_mac_link_state_set (nix, 1);
      return rv;
    }

  if (port->started)
    {
      rrv = roc_nix_mac_link_state_set (nix, 1);
      if (rrv)
	oct_roc_err (dev, rrv, "roc_nix_mac_link_state_set(up) failed");
    }

  return VNET_DEV_OK;
}

vnet_dev_rv_t
oct_validate_config_promisc_mode (vnet_dev_port_t *port, int enable)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;

  if (roc_nix_is_sdp (nix) || roc_nix_is_lbk (nix))
    return VNET_DEV_ERR_UNSUPPORTED_DEVICE;

  return VNET_DEV_OK;
}

vnet_dev_rv_t
oct_op_config_promisc_mode (vlib_main_t *vm, vnet_dev_port_t *port, int enable)
{
  vnet_dev_rv_t rv = oct_port_rx_mode_set (port, enable);

  if (rv == VNET_DEV_OK)
    rv = oct_port_rss_rules_update (port, &port->rss_config, port->primary_hw_addr.eth_mac, enable);
  return rv;
}

static vnet_dev_rv_t
oct_port_add_del_eth_addr (vlib_main_t *vm, vnet_dev_port_t *port,
			   vnet_dev_hw_addr_t *addr, int is_add,
			   int is_primary)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  vnet_dev_rv_t rv = VNET_DEV_OK, rss_rv;
  i32 rrv;

  if (is_primary)
    {
      if (is_add)
	{
	  /* Update mac address at NPC */
	  rrv = roc_nix_npc_mac_addr_set (nix, (u8 *) addr);
	  if (rrv)
	    rv = oct_roc_err (dev, rrv, "roc_nix_npc_mac_addr_set() failed");

	  /* Update mac address at CGX for PFs only */
	  if (!roc_nix_is_vf_or_sdp (nix))
	    {
	      rrv = roc_nix_mac_addr_set (nix, (u8 *) addr);
	      if (rrv)
		{
		  /* Rollback to previous mac address */
		  roc_nix_npc_mac_addr_set (nix,
					    (u8 *) &port->primary_hw_addr);
		  rv = oct_roc_err (dev, rrv, "roc_nix_mac_addr_set() failed");
		}
	    }

	  rss_rv = oct_port_rss_setup (port);
	  if (rss_rv)
	    rv = rss_rv;

	  rss_rv = oct_port_rss_rules_update (port, &port->rss_config, (u8 *) addr, port->promisc);
	  if (rss_rv)
	    rv = rss_rv;
	}
    }

  return rv;
}

vnet_dev_rv_t
oct_op_config_max_rx_len (vlib_main_t *vm, vnet_dev_port_t *port,
			  u32 rx_frame_size)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  vnet_dev_rv_t rv = VNET_DEV_OK;
  i32 rrv;

  rrv = roc_nix_mac_max_rx_len_set (nix, rx_frame_size);
  if (rrv)
    rv = oct_roc_err (dev, rrv, "roc_nix_mac_max_rx_len_set() failed");

  return rv;
}

vnet_dev_rv_t
oct_op_config_set_rss_config (vlib_main_t *vm, vnet_dev_port_t *port, vnet_dev_rss_config_t *config)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  vnet_dev_rss_config_t merged = port->rss_config;
  vnet_dev_rv_t rv = VNET_DEV_OK;
  u32 flowkey;
  u8 alg_idx;
  i32 rrv;

  if (config->set_key)
    roc_nix_rss_key_set (cd->nix, config->key);

  if (config->set_lut)
    {
      rrv = roc_nix_rss_reta_set (cd->nix, 0, config->lut);
      if (rrv)
	{
	  if (config->set_key)
	    roc_nix_rss_key_set (cd->nix, port->rss_config.key);
	  rv = oct_roc_err (dev, rrv, "roc_nix_rss_reta_set() failed");
	}
    }

  vnet_dev_rss_config_merge (&merged, config);
  flowkey = oct_rss_flowkey (&merged);
  if (rv == VNET_DEV_OK && flowkey != cp->rss_flowkey)
    {
      rrv = roc_nix_rss_flowkey_set (cd->nix, &alg_idx, flowkey, ROC_NIX_RSS_GROUP_DEFAULT, -1);
      if (rrv)
	rv = oct_roc_err (dev, rrv, "roc_nix_rss_flowkey_set() failed");
      else
	cp->rss_flowkey = flowkey;
    }

  if (rv == VNET_DEV_OK)
    rv = oct_port_rss_rules_update (port, &merged, port->primary_hw_addr.eth_mac, port->promisc);
  return rv;
}

vnet_dev_rv_t
oct_port_cfg_change_validate (vlib_main_t *vm, vnet_dev_port_t *port,
			      vnet_dev_port_cfg_change_req_t *req)
{
  vnet_dev_rv_t rv = VNET_DEV_OK;

  switch (req->type)
    {
    case VNET_DEV_PORT_CFG_SET_LINK_SPEED:
      rv = oct_validate_config_link_speed (port, req->link_speed);
      break;

    case VNET_DEV_PORT_CFG_MAX_RX_FRAME_SIZE:
      if (port->started)
	rv = VNET_DEV_ERR_PORT_STARTED;
      break;

    case VNET_DEV_PORT_CFG_PROMISC_MODE:
      rv = oct_validate_config_promisc_mode (port, req->promisc);
      break;
    case VNET_DEV_PORT_CFG_RXQ_INTR_MODE_ENABLE:
    case VNET_DEV_PORT_CFG_RXQ_INTR_MODE_DISABLE:
      if (!port->attr.caps.interrupt_mode)
	rv = VNET_DEV_ERR_NOT_SUPPORTED;
      break;

    case VNET_DEV_PORT_CFG_CHANGE_PRIMARY_HW_ADDR:
    case VNET_DEV_PORT_CFG_ADD_SECONDARY_HW_ADDR:
    case VNET_DEV_PORT_CFG_REMOVE_SECONDARY_HW_ADDR:
    case VNET_DEV_PORT_CFG_SET_RSS_CONFIG:
      if ((req->rss_config.set_key && req->rss_config.key_len != ROC_NIX_RSS_KEY_LEN) ||
	  (req->rss_config.set_lut && req->rss_config.lut_len != ROC_NIX_RSS_RETA_MAX))
	rv = VNET_DEV_ERR_INVALID_DATA;
      break;

    case VNET_DEV_PORT_CFG_ADD_RX_FLOW:
    case VNET_DEV_PORT_CFG_DEL_RX_FLOW:
    case VNET_DEV_PORT_CFG_GET_RX_FLOW_COUNTER:
    case VNET_DEV_PORT_CFG_RESET_RX_FLOW_COUNTER:
      rv = oct_flow_validate_params (vm, port, req->type, req->flow_index);
      break;

    default:
      rv = VNET_DEV_ERR_NOT_SUPPORTED;
    };

  return rv;
}

vnet_dev_rv_t
oct_port_cfg_change (vlib_main_t *vm, vnet_dev_port_t *port,
		     vnet_dev_port_cfg_change_req_t *req)
{
  vnet_dev_rv_t rv = VNET_DEV_OK;

  switch (req->type)
    {
    case VNET_DEV_PORT_CFG_SET_LINK_SPEED:
      rv = oct_op_config_link_speed (vm, port, req->link_speed);
      break;

    case VNET_DEV_PORT_CFG_PROMISC_MODE:
      rv = oct_op_config_promisc_mode (vm, port, req->promisc);
      break;

    case VNET_DEV_PORT_CFG_CHANGE_PRIMARY_HW_ADDR:
      rv = oct_port_add_del_eth_addr (vm, port, &req->addr,
				      /* is_add */ 1,
				      /* is_primary */ 1);
      break;

    case VNET_DEV_PORT_CFG_RXQ_INTR_MODE_ENABLE:
      /* the RX node arms the queue interrupt when it finds the queue empty */
      break;

    case VNET_DEV_PORT_CFG_RXQ_INTR_MODE_DISABLE:
      if (req->all_queues)
	oct_port_rx_intr_disarm (port, 0);
      else
	oct_port_rx_intr_disarm (port, vnet_dev_get_port_rx_queue_by_id (port, req->queue_id));
      break;

    case VNET_DEV_PORT_CFG_ADD_SECONDARY_HW_ADDR:
      break;

    case VNET_DEV_PORT_CFG_REMOVE_SECONDARY_HW_ADDR:
      break;

    case VNET_DEV_PORT_CFG_MAX_RX_FRAME_SIZE:
      rv = oct_op_config_max_rx_len (vm, port, req->max_rx_frame_size - VNET_DEV_ETH_FCS_LEN);
      break;

    case VNET_DEV_PORT_CFG_SET_RSS_CONFIG:
      rv = oct_op_config_set_rss_config (vm, port, &req->rss_config);
      break;

    case VNET_DEV_PORT_CFG_ADD_RX_FLOW:
    case VNET_DEV_PORT_CFG_DEL_RX_FLOW:
    case VNET_DEV_PORT_CFG_GET_RX_FLOW_COUNTER:
    case VNET_DEV_PORT_CFG_RESET_RX_FLOW_COUNTER:
      rv = oct_flow_ops_fn (vm, port, req->type, req->flow_index);

      break;

    default:
      return VNET_DEV_ERR_NOT_SUPPORTED;
    };

  return rv;
}
