/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#pragma once

#include <vlib/vlib.h>
#include <vlib/unix/plugin.h>

typedef int (crypto_sw_scheduler_set_worker_crypto_fn_t) (u32 worker_idx, u8 enabled);

#ifdef CRYPTO_SW_SCHEDULER_PLUGIN_INTERNAL

__clib_export crypto_sw_scheduler_set_worker_crypto_fn_t crypto_sw_scheduler_set_worker_crypto;

#else /* CRYPTO_SW_SCHEDULER_PLUGIN_INTERNAL */

#include <errno.h>

static inline int
crypto_sw_scheduler_set_worker_crypto (u32 worker_idx, u8 enabled)
{
  crypto_sw_scheduler_set_worker_crypto_fn_t *fn =
    (crypto_sw_scheduler_set_worker_crypto_fn_t *) vlib_get_plugin_symbol (
      "crypto_sw_scheduler_plugin.so", "crypto_sw_scheduler_set_worker_crypto");
  if (!fn)
    return -ENOPKG;
  return fn (worker_idx, enabled);
}

#endif /* CRYPTO_SW_SCHEDULER_PLUGIN_INTERNAL */
