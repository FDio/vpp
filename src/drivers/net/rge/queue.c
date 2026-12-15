/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <rge.h>

VLIB_REGISTER_LOG_CLASS (rge_log, static) = {
  .class_name = "rge",
  .subclass_name = "queue",
};

#define RGE_RING_ALIGN 256

vnet_dev_rv_t
rge_rx_queue_alloc (vlib_main_t *vm, vnet_dev_rx_queue_t *rxq)
{
  vnet_dev_t *dev = rxq->port->dev;
  rge_device_t *rd = rge_get_device (dev);
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);
  vnet_dev_rv_t rv;

  if (rd->avail_rxq_bmp == 0)
    {
      log_err (dev, "no free RX queues");
      return VNET_DEV_ERR_RESOURCE_NOT_AVAILABLE;
    }

  rxq->queue_id = get_lowest_set_bit_index (rd->avail_rxq_bmp);
  rd->avail_rxq_bmp ^= 1 << rxq->queue_id;

  rq->buffer_indices =
    clib_mem_alloc_aligned (rxq->size * sizeof (rq->buffer_indices[0]), CLIB_CACHE_LINE_BYTES);

  rv = vnet_dev_dma_mem_alloc (vm, dev, sizeof (rge_rx_desc_t) * rxq->size, RGE_RING_ALIGN,
			       (void **) &rq->descs, "RX queue %u descriptors", rxq->queue_id);
  if (rv != VNET_DEV_OK)
    {
      clib_mem_free (rq->buffer_indices);
      rq->buffer_indices = 0;
      rd->avail_rxq_bmp |= 1 << rxq->queue_id;
      log_err (dev, "rx queue %u descriptor alloc failed", rxq->queue_id);
      return rv;
    }

  log_debug (dev, "rx queue %u allocated (size %u)", rxq->queue_id, rxq->size);
  return VNET_DEV_OK;
}

vnet_dev_rv_t
rge_tx_queue_alloc (vlib_main_t *vm, vnet_dev_tx_queue_t *txq)
{
  vnet_dev_t *dev = txq->port->dev;
  rge_device_t *rd = rge_get_device (dev);
  rge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);
  vnet_dev_rv_t rv;

  if (rd->avail_txq_bmp == 0)
    {
      log_err (dev, "no free TX queues");
      return VNET_DEV_ERR_RESOURCE_NOT_AVAILABLE;
    }

  txq->queue_id = get_lowest_set_bit_index (rd->avail_txq_bmp);
  rd->avail_txq_bmp ^= 1 << txq->queue_id;

  tq->buffer_indices =
    clib_mem_alloc_aligned (txq->size * sizeof (tq->buffer_indices[0]), CLIB_CACHE_LINE_BYTES);

  rv = vnet_dev_dma_mem_alloc (vm, dev, sizeof (rge_tx_desc_t) * txq->size, RGE_RING_ALIGN,
			       (void **) &tq->descs, "TX queue %u descriptors", txq->queue_id);
  if (rv != VNET_DEV_OK)
    {
      clib_mem_free (tq->buffer_indices);
      tq->buffer_indices = 0;
      rd->avail_txq_bmp |= 1 << txq->queue_id;
      log_err (dev, "tx queue %u descriptor alloc failed", txq->queue_id);
      return rv;
    }

  log_debug (dev, "tx queue %u allocated (size %u)", txq->queue_id, txq->size);
  return VNET_DEV_OK;
}

void
rge_rx_queue_free (vlib_main_t *vm, vnet_dev_rx_queue_t *rxq)
{
  rge_rxq_t *rq = vnet_dev_get_rx_queue_data (rxq);

  rge_get_device (rxq->port->dev)->avail_rxq_bmp |= 1 << rxq->queue_id;
  vnet_dev_dma_mem_free (vm, rxq->port->dev, rq->descs);
  clib_mem_free (rq->buffer_indices);
  rq->descs = 0;
  rq->buffer_indices = 0;
}

void
rge_tx_queue_free (vlib_main_t *vm, vnet_dev_tx_queue_t *txq)
{
  rge_txq_t *tq = vnet_dev_get_tx_queue_data (txq);

  rge_get_device (txq->port->dev)->avail_txq_bmp |= 1 << txq->queue_id;
  vnet_dev_dma_mem_free (vm, txq->port->dev, tq->descs);
  clib_mem_free (tq->buffer_indices);
  tq->descs = 0;
  tq->buffer_indices = 0;
}
