/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#include <vlib/vlib.h>
#include <vnet/l2/l2_input.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/feature/feature.h>

/* Make dynamic entries stale without scheduling an age scan. This lets
 * tests exercise the packet-before-scanner ordering without a timing race.
 * The CLI's default worker barrier protects the sequence-number update. */
static clib_error_t *
test_l2fib_invalidate (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 sw_if_index;
  vnet_main_t *vnm = vnet_get_main ();

  if (!unformat (input, "%U", unformat_vnet_sw_interface, vnm, &sw_if_index) ||
      unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected one interface");

  if (sw_if_index >= vec_len (l2input_main.configs))
    return clib_error_return (0, "interface has no L2 configuration");

  l2_input_config_t *config = vec_elt_at_index (l2input_main.configs, sw_if_index);
  if (!l2_input_is_bridge (config))
    return clib_error_return (0, "interface is not in a bridge domain");

  config->seq_num++;
  return 0;
}

VLIB_CLI_COMMAND (test_l2fib_invalidate_cli, static) = {
  .path = "test l2fib invalidate",
  .short_help = "test l2fib invalidate <interface>",
  .function = test_l2fib_invalidate,
};

/* Compute an L2 FIB timestamp from the given time in seconds and store it
 * next to a learned entry's sequence number, mirroring l2learn_process(). */
static clib_error_t *
test_l2fib_timestamp (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  f64 seconds;
  l2fib_entry_result_t result;

  if (!unformat (input, "%f", &seconds) || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected time in seconds");

  result.raw = 0;
  result.fields.sw_if_index = 1;
  result.fields.sn = 0x1234;
  result.fields.timestamp = l2fib_time_to_timestamp (seconds);

  vlib_cli_output (vm, "timestamp %u raw 0x%016llx", (u32) result.fields.timestamp,
		   (unsigned long long) result.raw);
  return 0;
}

VLIB_CLI_COMMAND (test_l2fib_timestamp_cli, static) = {
  .path = "test l2fib timestamp",
  .short_help = "test l2fib timestamp <seconds>",
  .function = test_l2fib_timestamp,
};

/* Remote that frames on an interface claim to come from, by sw_if_index */
static u32 *l2_remote_rx_test;

/* Stand in for the decap node of a P2MP tunnel */
static uword
l2_remote_rx_test_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  u32 i;

  for (i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);

      vnet_buffer (b)->l2.remote = l2_remote_rx_test[vnet_buffer (b)->sw_if_index[VLIB_RX]];
      b->flags |= VNET_BUFFER_F_L2_REMOTE_RX;
      vnet_feature_next_u16 (nexts + i, b);
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (l2_remote_rx_test_node) = {
  .function = l2_remote_rx_test_fn,
  .name = "l2-remote-rx-test",
  .vector_size = sizeof (u32),
};

VNET_FEATURE_INIT (l2_remote_rx_test_feature, static) = {
  .arc_name = "device-input",
  .node_name = "l2-remote-rx-test",
  .runs_before = VNET_FEATURES ("ethernet-input"),
};

static clib_error_t *
test_l2fib_rx_remote (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index, index = ~0;

  if (!unformat (input, "%U", unformat_vnet_sw_interface, vnm, &sw_if_index) ||
      !(unformat (input, "disable") || unformat (input, "%u", &index)))
    return clib_error_return (0, "expected <interface> {<index> | disable}");

  vec_validate_init_empty (l2_remote_rx_test, sw_if_index, ~0);
  l2_remote_rx_test[sw_if_index] = index;
  vnet_feature_enable_disable ("device-input", "l2-remote-rx-test", sw_if_index, index != ~0, 0, 0);
  return 0;
}

VLIB_CLI_COMMAND (test_l2fib_rx_remote_cli, static) = {
  .path = "test l2fib rx-remote",
  .short_help = "test l2fib rx-remote <interface> {<index> | disable}",
  .function = test_l2fib_rx_remote,
};
