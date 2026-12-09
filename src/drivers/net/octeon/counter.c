/*
 * Copyright (c) 2024 Marvell.
 * SPDX-License-Identifier: Apache-2.0
 * https://spdx.org/licenses/Apache-2.0.html
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vnet/dev/counters.h>
#include <octeon.h>

VLIB_REGISTER_LOG_CLASS (oct_log, static) = {
  .class_name = "oct",
  .subclass_name = "counters",
};

typedef enum
{
  OCT_PORT_CTR_RX_BYTES,
  OCT_PORT_CTR_TX_BYTES,
  OCT_PORT_CTR_RX_PACKETS,
  OCT_PORT_CTR_TX_PACKETS,
  OCT_PORT_CTR_RX_DROPS,
  OCT_PORT_CTR_TX_DROPS,
  OCT_PORT_CTR_RX_DROP_BYTES,
  OCT_PORT_CTR_RX_UCAST,
  OCT_PORT_CTR_TX_UCAST,
  OCT_PORT_CTR_RX_MCAST,
  OCT_PORT_CTR_TX_MCAST,
  OCT_PORT_CTR_RX_BCAST,
  OCT_PORT_CTR_TX_BCAST,
  OCT_PORT_CTR_RX_FCS,
  OCT_PORT_CTR_RX_ERR,
  OCT_PORT_CTR_RX_DROP_MCAST,
  OCT_PORT_CTR_RX_DROP_BCAST,
  OCT_PORT_CTR_RX_DROP_L3_MCAST,
  OCT_PORT_CTR_RX_DROP_L3_BCAST,
  OCT_PORT_CTR_XSTAT,
} oct_port_counter_id_t;

#define foreach_oct_rpm_counter                                                                    \
  _ (RX, BYTES, "MAC total", "rx_etherStatsOctets")                                                \
  _ (RX, BYTES, "MAC OK", "rx_OctetsReceivedOK")                                                   \
  _ (RX, PACKETS, "MAC total", "rx_etherStatsPkts")                                                \
  _ (RX, PACKETS, "MAC OK", "rx_aFramesReceivedOK")                                                \
  _ (RX, PACKETS, "MAC unicast", "rx_ifInUcastPkts")                                               \
  _ (RX, PACKETS, "MAC multicast", "rx_ifInMulticastPkts")                                         \
  _ (RX, PACKETS, "MAC broadcast", "rx_ifInBroadcastPkts")                                         \
  _ (RX, PACKETS, "MAC VLAN", "rx_VLANReceivedOK")                                                 \
  _ (RX, PACKETS, "MAC errors", "rx_ifInErrors")                                                   \
  _ (RX, PACKETS, "MAC drop events", "rx_etherStatsDropEvents")                                    \
  _ (RX, PACKETS, "CRC errors", "rx_aFrameCheckSequenceErrors")                                    \
  _ (RX, PACKETS, "alignment errors", "rx_aAlignmentErrors")                                       \
  _ (RX, PACKETS, "length errors", "rx_aInRangeLengthErrors")                                      \
  _ (RX, PACKETS, "too long errors", "rx_aFrameTooLongErrors")                                     \
  _ (RX, PACKETS, "undersize errors", "rx_etherStatsUndersizePkts")                                \
  _ (RX, PACKETS, "oversize errors", "rx_etherStatsOversizePkts")                                  \
  _ (RX, PACKETS, "fragment errors", "rx_etherStatsFragments")                                     \
  _ (RX, PACKETS, "jabber errors", "rx_etherStatsJabbers")                                         \
  _ (RX, PACKETS, "pause", "rx_aPAUSEMACCtrlFramesReceived")                                       \
  _ (RX, PACKETS, "MAC control", "rx_aMACControlFramesReceived")                                   \
  _ (RX, PACKETS, "64 byte", "rx_etherStatsPkts64Octets")                                          \
  _ (RX, PACKETS, "65-127 byte", "rx_etherStatsPkts65to127Octets")                                 \
  _ (RX, PACKETS, "128-255 byte", "rx_etherStatsPkts128to255Octets")                               \
  _ (RX, PACKETS, "256-511 byte", "rx_etherStatsPkts256to511Octets")                               \
  _ (RX, PACKETS, "512-1023 byte", "rx_etherStatsPkts512to1023Octets")                             \
  _ (RX, PACKETS, "1024-1518 byte", "rx_etherStatsPkts1024to1518Octets")                           \
  _ (RX, PACKETS, "1519-max byte", "rx_etherStatsPkts1519toMaxOctets")                             \
  _ (TX, BYTES, "MAC total", "tx_etherStatsOctets")                                                \
  _ (TX, BYTES, "MAC OK", "tx_OctetsTransmittedOK")                                                \
  _ (TX, PACKETS, "MAC total", "tx_etherStatsPkts")                                                \
  _ (TX, PACKETS, "MAC OK", "tx_aFramesTransmittedOK")                                             \
  _ (TX, PACKETS, "MAC unicast", "tx_ifOutUcastPkts")                                              \
  _ (TX, PACKETS, "MAC multicast", "tx_ifOutMulticastPkts")                                        \
  _ (TX, PACKETS, "MAC broadcast", "tx_ifOutBroadcastPkts")                                        \
  _ (TX, PACKETS, "MAC VLAN", "tx_VLANTransmittedOK")                                              \
  _ (TX, PACKETS, "MAC errors", "tx_ifOutErrors")                                                  \
  _ (TX, PACKETS, "pause", "tx_aPAUSEMACCtrlFramesTransmitted")                                    \
  _ (TX, PACKETS, "MAC control", "tx_aMACControlFramesTransmitted")                                \
  _ (TX, PACKETS, "64 byte", "tx_etherStatsPkts64Octets")                                          \
  _ (TX, PACKETS, "65-127 byte", "tx_etherStatsPkts65to127Octets")                                 \
  _ (TX, PACKETS, "128-255 byte", "tx_etherStatsPkts128to255Octets")                               \
  _ (TX, PACKETS, "256-511 byte", "tx_etherStatsPkts256to511Octets")                               \
  _ (TX, PACKETS, "512-1023 byte", "tx_etherStatsPkts512to1023Octets")                             \
  _ (TX, PACKETS, "1024-1518 byte", "tx_etherStatsPkts1024to1518Octets")                           \
  _ (TX, PACKETS, "1519-max byte", "tx_etherStatsPkts1519toMaxOctets")

#define foreach_oct_rpm_cbfc_class                                                                 \
  _ (0)                                                                                            \
  _ (1) _ (2) _ (3) _ (4) _ (5) _ (6) _ (7) _ (8) _ (9) _ (10) _ (11) _ (12) _ (13) _ (14) _ (15)

static const struct
{
  vnet_dev_counter_t counter;
  char *xstat_name;
} oct_rpm_counters[] = {
#define _(d, u, n, x) { VNET_DEV_CTR_VENDOR (0, d, u, n), "rpm_" x },
  foreach_oct_rpm_counter
#undef _
#define _(c)                                                                                       \
  { VNET_DEV_CTR_VENDOR (0, RX, PACKETS, "class " #c " pause"),                                    \
    "rpm_rx_CBFC_pause_frames_class_" #c },
    foreach_oct_rpm_cbfc_class
#undef _
#define _(c)                                                                                       \
  { VNET_DEV_CTR_VENDOR (0, TX, PACKETS, "class " #c " pause"),                                    \
    "rpm_tx_CBFC_pause_frames_class_" #c },
      foreach_oct_rpm_cbfc_class
#undef _
};

vnet_dev_counter_t oct_port_counters[] = {
  VNET_DEV_CTR_RX_BYTES (OCT_PORT_CTR_RX_BYTES),
  VNET_DEV_CTR_RX_PACKETS (OCT_PORT_CTR_RX_PACKETS),
  VNET_DEV_CTR_RX_DROPS (OCT_PORT_CTR_RX_DROPS),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_DROP_BYTES, RX, BYTES, "drop bytes"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_UCAST, RX, PACKETS, "unicast"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_MCAST, RX, PACKETS, "multicast"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_BCAST, RX, PACKETS, "broadcast"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_FCS, RX, PACKETS, "fcs"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_ERR, RX, PACKETS, "error"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_DROP_MCAST, RX, PACKETS,
		       "drop multicast"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_DROP_BCAST, RX, PACKETS,
		       "drop broadcast"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_DROP_L3_MCAST, RX, PACKETS,
		       "drop L3 multicast"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_RX_DROP_L3_BCAST, RX, PACKETS,
		       "drop L3 broadcast"),

  VNET_DEV_CTR_TX_BYTES (OCT_PORT_CTR_TX_BYTES),
  VNET_DEV_CTR_TX_PACKETS (OCT_PORT_CTR_TX_PACKETS),
  VNET_DEV_CTR_TX_DROPS (OCT_PORT_CTR_TX_DROPS),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_TX_UCAST, TX, PACKETS, "unicast"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_TX_MCAST, TX, PACKETS, "multicast"),
  VNET_DEV_CTR_VENDOR (OCT_PORT_CTR_TX_BCAST, TX, PACKETS, "broadcast"),
};

typedef enum
{
  OCT_RXQ_CTR_BYTES,
  OCT_RXQ_CTR_PKTS,
  OCT_RXQ_CTR_DROPS,
  OCT_RXQ_CTR_DROP_BYTES,
  OCT_RXQ_CTR_ERR,
} oct_rxq_counter_id_t;

vnet_dev_counter_t oct_rxq_counters[] = {
  VNET_DEV_CTR_RX_BYTES (OCT_RXQ_CTR_BYTES),
  VNET_DEV_CTR_RX_PACKETS (OCT_RXQ_CTR_PKTS),
  VNET_DEV_CTR_RX_DROPS (OCT_RXQ_CTR_DROPS),
  VNET_DEV_CTR_VENDOR (OCT_RXQ_CTR_DROP_BYTES, RX, BYTES, "drop bytes"),
  VNET_DEV_CTR_VENDOR (OCT_RXQ_CTR_ERR, RX, PACKETS, "error"),
};

typedef enum
{
  OCT_TXQ_CTR_BYTES,
  OCT_TXQ_CTR_PKTS,
  OCT_TXQ_CTR_DROPS,
  OCT_TXQ_CTR_DROP_BYTES,
} oct_txq_counter_id_t;

vnet_dev_counter_t oct_txq_counters[] = {
  VNET_DEV_CTR_TX_BYTES (OCT_TXQ_CTR_BYTES),
  VNET_DEV_CTR_TX_PACKETS (OCT_TXQ_CTR_PKTS),
  VNET_DEV_CTR_TX_DROPS (OCT_TXQ_CTR_DROPS),
  VNET_DEV_CTR_VENDOR (OCT_TXQ_CTR_DROP_BYTES, TX, BYTES, "drop bytes"),
};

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

void
oct_port_add_counters (vlib_main_t *vm, vnet_dev_port_t *port)
{
  oct_device_t *cd = vnet_dev_get_data (port->dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  vnet_dev_counter_t *counters = 0, *c;
  struct roc_nix_xstat_name *names = 0;
  int n_xstats;

  vec_add (counters, oct_port_counters, ARRAY_LEN (oct_port_counters));
  vec_reset_length (cp->xstats);

  if ((n_xstats = roc_nix_xstats_names_get (cd->nix, 0, 0)) > 0)
    {
      vec_validate (names, n_xstats - 1);
      roc_nix_xstats_names_get (cd->nix, names, n_xstats);

      for (u32 i = 0; i < ARRAY_LEN (oct_rpm_counters); i++)
	for (int j = 0; j < n_xstats; j++)
	  if (strcmp (names[j].name, oct_rpm_counters[i].xstat_name) == 0)
	    {
	      vec_add2 (counters, c, 1);
	      *c = oct_rpm_counters[i].counter;
	      c->user_data = OCT_PORT_CTR_XSTAT + j;
	      break;
	    }

      if (vec_len (counters) > ARRAY_LEN (oct_port_counters))
	vec_validate (cp->xstats, n_xstats - 1);
      vec_free (names);
    }

  vnet_dev_port_add_counters (vm, port, counters, vec_len (counters));
  vec_free (counters);

  foreach_vnet_dev_port_rx_queue (rxq, port)
    {
      vnet_dev_rx_queue_add_counters (vm, rxq, oct_rxq_counters,
				      ARRAY_LEN (oct_rxq_counters));
    }

  foreach_vnet_dev_port_tx_queue (txq, port)
    {
      vnet_dev_tx_queue_add_counters (vm, txq, oct_txq_counters,
				      ARRAY_LEN (oct_txq_counters));
    }
}

vnet_dev_rv_t
oct_port_get_stats (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  oct_port_t *cp = vnet_dev_get_port_data (port);
  struct roc_nix *nix = cd->nix;
  int rrv;
  struct roc_nix_stats stats;

  if ((rrv = roc_nix_stats_get (nix, &stats)))
    return oct_roc_err (dev, rrv, "roc_nix_stats_get() failed");

  if (vec_len (cp->xstats))
    {
      rrv = roc_nix_xstats_get (nix, cp->xstats, vec_len (cp->xstats));
      if (rrv != vec_len (cp->xstats))
	return oct_roc_err (dev, rrv, "roc_nix_xstats_get() failed");
    }

  foreach_vnet_dev_counter (c, port->counter_main)
    {
      switch (c->user_data)
	{
	case OCT_PORT_CTR_RX_BYTES:
	  vnet_dev_counter_value_update (vm, c, stats.rx_octs);
	  break;
	case OCT_PORT_CTR_TX_BYTES:
	  vnet_dev_counter_value_update (vm, c, stats.tx_octs);
	  break;
	case OCT_PORT_CTR_RX_PACKETS:
	  vnet_dev_counter_value_update (
	    vm, c, stats.rx_ucast + stats.rx_bcast + stats.rx_mcast);
	  break;
	case OCT_PORT_CTR_TX_PACKETS:
	  vnet_dev_counter_value_update (
	    vm, c, stats.tx_ucast + stats.tx_bcast + stats.tx_mcast);
	  break;
	case OCT_PORT_CTR_RX_DROPS:
	  vnet_dev_counter_value_update (vm, c, stats.rx_drop);
	  break;
	case OCT_PORT_CTR_TX_DROPS:
	  vnet_dev_counter_value_update (vm, c, stats.tx_drop);
	  break;
	case OCT_PORT_CTR_RX_DROP_BYTES:
	  vnet_dev_counter_value_update (vm, c, stats.rx_drop_octs);
	  break;
	case OCT_PORT_CTR_RX_UCAST:
	  vnet_dev_counter_value_update (vm, c, stats.rx_ucast);
	  break;
	case OCT_PORT_CTR_TX_UCAST:
	  vnet_dev_counter_value_update (vm, c, stats.tx_ucast);
	  break;
	case OCT_PORT_CTR_RX_MCAST:
	  vnet_dev_counter_value_update (vm, c, stats.rx_mcast);
	  break;
	case OCT_PORT_CTR_TX_MCAST:
	  vnet_dev_counter_value_update (vm, c, stats.tx_mcast);
	  break;
	case OCT_PORT_CTR_RX_BCAST:
	  vnet_dev_counter_value_update (vm, c, stats.rx_bcast);
	  break;
	case OCT_PORT_CTR_TX_BCAST:
	  vnet_dev_counter_value_update (vm, c, stats.tx_bcast);
	  break;
	case OCT_PORT_CTR_RX_FCS:
	  vnet_dev_counter_value_update (vm, c, stats.rx_fcs);
	  break;
	case OCT_PORT_CTR_RX_ERR:
	  vnet_dev_counter_value_update (vm, c, stats.rx_err);
	  break;
	case OCT_PORT_CTR_RX_DROP_MCAST:
	  vnet_dev_counter_value_update (vm, c, stats.rx_drop_mcast);
	  break;
	case OCT_PORT_CTR_RX_DROP_BCAST:
	  vnet_dev_counter_value_update (vm, c, stats.rx_drop_bcast);
	  break;
	case OCT_PORT_CTR_RX_DROP_L3_MCAST:
	  vnet_dev_counter_value_update (vm, c, stats.rx_drop_l3_mcast);
	  break;
	case OCT_PORT_CTR_RX_DROP_L3_BCAST:
	  vnet_dev_counter_value_update (vm, c, stats.rx_drop_l3_bcast);
	  break;
	default:
	  ASSERT (c->user_data >= OCT_PORT_CTR_XSTAT);
	  vnet_dev_counter_value_update (vm, c,
					 cp->xstats[c->user_data - OCT_PORT_CTR_XSTAT].value);
	}
    }

  return VNET_DEV_OK;
}

vnet_dev_rv_t
oct_rxq_get_stats (vlib_main_t *vm, vnet_dev_port_t *port,
		   vnet_dev_rx_queue_t *rxq)
{
  oct_rxq_t *crq = vnet_dev_get_rx_queue_data (rxq);
  struct roc_nix_stats_queue qstats;
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  int rrv;

  if ((rrv = roc_nix_stats_queue_get (nix, crq->rq.qid, 1, &qstats)))
    return oct_roc_err (dev, rrv, "roc_nix_stats_queue_get() failed");

  foreach_vnet_dev_counter (c, rxq->counter_main)
    {
      switch (c->user_data)
	{
	case OCT_RXQ_CTR_BYTES:
	  vnet_dev_counter_value_update (vm, c, qstats.rx_octs);
	  break;
	case OCT_RXQ_CTR_PKTS:
	  vnet_dev_counter_value_update (vm, c, qstats.rx_pkts);
	  break;
	case OCT_RXQ_CTR_DROPS:
	  vnet_dev_counter_value_update (vm, c, qstats.rx_drop_pkts);
	  break;
	case OCT_RXQ_CTR_DROP_BYTES:
	  vnet_dev_counter_value_update (vm, c, qstats.rx_drop_octs);
	  break;
	case OCT_RXQ_CTR_ERR:
	  vnet_dev_counter_value_update (vm, c, qstats.rx_error_pkts);
	  break;
	default:
	  ASSERT (0);
	}
    }

  return VNET_DEV_OK;
}

vnet_dev_rv_t
oct_txq_get_stats (vlib_main_t *vm, vnet_dev_port_t *port,
		   vnet_dev_tx_queue_t *txq)
{
  oct_txq_t *ctq = vnet_dev_get_tx_queue_data (txq);
  struct roc_nix_stats_queue qstats;
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  int rrv;

  if ((rrv = roc_nix_stats_queue_get (nix, ctq->sq.qid, 0, &qstats)))
    return oct_roc_err (dev, rrv, "roc_nix_stats_queue_get() failed");

  foreach_vnet_dev_counter (c, txq->counter_main)
    {
      switch (c->user_data)
	{
	case OCT_TXQ_CTR_BYTES:
	  vnet_dev_counter_value_update (vm, c, qstats.tx_octs);
	  break;
	case OCT_TXQ_CTR_PKTS:
	  vnet_dev_counter_value_update (vm, c, qstats.tx_pkts);
	  break;
	case OCT_TXQ_CTR_DROPS:
	  vnet_dev_counter_value_update (vm, c, qstats.tx_drop_pkts);
	  break;
	case OCT_TXQ_CTR_DROP_BYTES:
	  vnet_dev_counter_value_update (vm, c, qstats.tx_drop_octs);
	  break;
	default:
	  ASSERT (0);
	}
    }

  return VNET_DEV_OK;
}

void
oct_port_clear_counters (vlib_main_t *vm, vnet_dev_port_t *port)
{
  vnet_dev_t *dev = port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  int rrv;

  if ((rrv = roc_nix_stats_reset (nix)))
    oct_roc_err (dev, rrv, "roc_nix_stats_reset() failed");
}

void
oct_rxq_clear_counters (vlib_main_t *vm, vnet_dev_rx_queue_t *rxq)
{
  oct_rxq_t *crq = vnet_dev_get_rx_queue_data (rxq);
  vnet_dev_t *dev = rxq->port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  int rrv;

  if ((rrv = roc_nix_stats_queue_reset (nix, crq->rq.qid, 1)))
    oct_roc_err (dev, rrv,
		 "roc_nix_stats_queue_reset() failed for rx queue %u",
		 rxq->queue_id);
}

void
oct_txq_clear_counters (vlib_main_t *vm, vnet_dev_tx_queue_t *txq)
{
  oct_txq_t *ctq = vnet_dev_get_tx_queue_data (txq);
  vnet_dev_t *dev = txq->port->dev;
  oct_device_t *cd = vnet_dev_get_data (dev);
  struct roc_nix *nix = cd->nix;
  int rrv;

  if ((rrv = roc_nix_stats_queue_reset (nix, ctq->sq.qid, 0)))
    oct_roc_err (dev, rrv,
		 "roc_nix_stats_queue_reset() failed for tx queue %u",
		 txq->queue_id);
}
