/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 IPng Networks GmbH
 */

/* l2_remote.c : next-hops behind a point-to-multipoint interface */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/l2/l2_remote.h>

l2_remote_main_t l2_remote_main = {
  .pool_size = L2_REMOTE_POOL_SIZE,
};

VLIB_REGISTER_LOG_CLASS (l2_remote_log, static) = {
  .class_name = "l2",
  .subclass_name = "remote",
};

static int
l2_remote_is_valid (u32 remote_index)
{
  l2_remote_main_t *rm = &l2_remote_main;

  return !pool_is_free_index (rm->remotes, remote_index) &&
	 !(l2_remote_get (remote_index)->flags & L2_REMOTE_F_FREED);
}

u32
l2_remote_alloc (u32 sw_if_index, u32 opaque)
{
  l2_remote_main_t *rm = &l2_remote_main;
  u32 n_used = pool_len (rm->remotes);
  l2_remote_t *r;

  if (pool_get_will_expand (rm->remotes))
    {
      vlib_main_t *vm = vlib_get_main ();

      vlib_log_warn (l2_remote_log.class,
		     "remote pool full at %u, growing by %u; consider raising l2fib "
		     "{ remote-pool-size <n> } in startup.conf",
		     n_used, rm->pool_size);
      vlib_worker_thread_barrier_sync (vm);
      pool_alloc (rm->remotes, rm->pool_size);
      vlib_worker_thread_barrier_release (vm);
    }

  pool_get (rm->remotes, r);
  if (r - rm->remotes >= n_used)
    r->seq_num = 0;
  r->sw_if_index = sw_if_index;
  r->opaque = opaque;
  r->flags = 0;
  r->reserved = 0;
  return r - rm->remotes;
}

void
l2fib_flush_remote (u32 remote_index)
{
  l2_remote_get (remote_index)->seq_num++;
  l2fib_start_ager_scan (vlib_get_main ());
}

void
l2_remote_free (u32 remote_index)
{
  l2_remote_main_t *rm = &l2_remote_main;

  ASSERT (l2_remote_is_valid (remote_index));

  l2_remote_get (remote_index)->flags |= L2_REMOTE_F_FREED;
  vec_add1 (rm->quarantine, remote_index);
  l2fib_flush_remote (remote_index);
}

u32
l2_remote_scan_start (void)
{
  return vec_len (l2_remote_main.quarantine);
}

void
l2_remote_scan_done (u32 n_quarantined)
{
  l2_remote_main_t *rm = &l2_remote_main;
  u32 i;

  if (n_quarantined == 0)
    return;

  /* a worker may have looked up an entry just before the scan deleted it */
  vlib_worker_wait_one_loop ();

  for (i = 0; i < n_quarantined; i++)
    pool_put_index (rm->remotes, rm->quarantine[i]);
  vec_delete (rm->quarantine, n_quarantined, 0);
}

u32
l2fib_del_remote_entry (const u8 *mac, u32 bd_index, u32 remote_index)
{
  l2fib_main_t *fm = &l2fib_main;
  l2fib_entry_result_t result;
  BVT (clib_bihash_kv) kv;

  if (fm->mac_table_initialized == 0)
    return 1;

  kv.key = l2fib_make_key (mac, bd_index);
  if (BV (clib_bihash_search) (&fm->mac_table, &kv, &kv))
    return 1;

  result.raw = kv.value;
  if (!l2fib_entry_result_is_set_REMOTE (&result) || result.fields.sw_if_index != remote_index)
    return 1;

  return l2fib_del_entry (mac, bd_index, 0);
}

int
l2_remote_validate (u32 remote_index)
{
  u32 sw_if_index;

  if (!l2_remote_is_valid (remote_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  sw_if_index = l2_remote_get (remote_index)->sw_if_index;
  if (sw_if_index >= vec_len (l2input_main.configs) ||
      !l2_input_is_bridge (vec_elt_at_index (l2input_main.configs, sw_if_index)))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  return 0;
}

void
l2_remote_register_format (u32 dev_class_index, format_function_t *fn)
{
  l2_remote_main_t *rm = &l2_remote_main;

  vec_validate (rm->format_opaque, dev_class_index);
  rm->format_opaque[dev_class_index] = fn;
}

u8 *
format_l2_remote (u8 *s, va_list *args)
{
  vnet_main_t *vnm = va_arg (*args, vnet_main_t *);
  u32 remote_index = va_arg (*args, u32);
  l2_remote_main_t *rm = &l2_remote_main;
  l2_remote_t *r = l2_remote_get (remote_index);
  format_function_t *fn = 0;

  s = format (s, "%U@%u", format_vnet_sw_if_index_name_with_NA, vnm, r->sw_if_index, remote_index);

  /* the owner no longer knows a freed remote */
  if (r->flags & L2_REMOTE_F_FREED)
    return format (s, " (freed)");

  if (vnet_get_sw_interface_or_null (vnm, r->sw_if_index))
    {
      u32 dci = vnet_get_sup_hw_interface (vnm, r->sw_if_index)->dev_class_index;
      if (dci < vec_len (rm->format_opaque))
	fn = rm->format_opaque[dci];
    }

  if (fn)
    s = format (s, " (%U)", fn, r->opaque);
  return s;
}

static void
l2_remote_show_one (vlib_main_t *vm, u32 remote_index)
{
  l2_remote_t *r = l2_remote_get (remote_index);

  vlib_cli_output (vm, "%8u%5u%12u  %-8s%U", remote_index, r->seq_num, r->opaque,
		   r->flags & L2_REMOTE_F_FREED ? "freed" : "active", format_l2_remote,
		   vnet_get_main (), remote_index);
}

int
l2_remote_show (vlib_main_t *vm, u32 remote_index)
{
  l2_remote_main_t *rm = &l2_remote_main;
  u32 i;

  if (remote_index != ~0 && pool_is_free_index (rm->remotes, remote_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  if (pool_elts (rm->remotes) == 0)
    {
      vlib_cli_output (vm, "no l2fib remotes");
      return 0;
    }

  vlib_cli_output (vm, "%8s%5s%12s  %-8s%s", "Index", "Seq", "Opaque", "State", "Remote");
  if (remote_index != ~0)
    l2_remote_show_one (vm, remote_index);
  else
    pool_foreach_index (i, rm->remotes)
      l2_remote_show_one (vm, i);
  return 0;
}

static clib_error_t *
l2_remote_enter (vlib_main_t *vm)
{
  l2_remote_main_t *rm = &l2_remote_main;

  if (rm->remotes == 0)
    pool_alloc (rm->remotes, rm->pool_size);
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (l2_remote_enter);

static clib_error_t *
test_l2_remote (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index, i, index, opaque = 0, count = 1;
  clib_bitmap_t *seen = 0;

  if (unformat (input, "add %U", unformat_vnet_sw_interface, vnm, &sw_if_index))
    {
      unformat (input, "opaque %u", &opaque);
      vlib_cli_output (vm, "%u", l2_remote_alloc (sw_if_index, opaque));
    }
  else if (unformat (input, "flap %U count %u", unformat_vnet_sw_interface, vnm, &sw_if_index,
		     &count))
    {
      /* one CLI call, so no scan runs in between */
      for (i = 0; i < count; i++)
	{
	  index = l2_remote_alloc (sw_if_index, opaque);
	  seen = clib_bitmap_set (seen, index, 1);
	  l2_remote_free (index);
	}
      vlib_cli_output (vm, "%u distinct", (u32) clib_bitmap_count_set_bits (seen));
      clib_bitmap_free (seen);
    }
  else if (unformat (input, "del %u", &index) && l2_remote_is_valid (index))
    l2_remote_free (index);
  else if (unformat (input, "flush %u", &index) && l2_remote_is_valid (index))
    l2fib_flush_remote (index);
  else
    return clib_error_return (0, "unknown input or remote `%U'", format_unformat_error, input);

  return 0;
}

/*?
 * Add, delete, flush or flap L2 remotes on any interface, to test L2FIB
 * entries that point at a remote.
 *
 * @cliexpar
 * @cliexcmd{test l2fib remote add GigabitEthernet0/8/0 opaque 1}
?*/
VLIB_CLI_COMMAND (test_l2_remote_cli, static) = {
  .path = "test l2fib remote",
  .short_help = "test l2fib remote {add <interface> [opaque <n>] | del <index> | flush <index> | "
		"flap <interface> count <n>}",
  .function = test_l2_remote,
};
