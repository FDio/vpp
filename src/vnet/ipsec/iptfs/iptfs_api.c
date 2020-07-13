/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020, LabN Consulting, L.L.C
 * January 10 2020, Christian E. Hopps <chopps@labn.net>
 */
#include <vlib/vlib.h>
#include <vlib/unix/unix.h>

#include <vlibapi/api.h>
#include <vlib/api/api.h>

#include <vnet/ipsec/iptfs/ipsec_iptfs.h>

/* Declare message IDs */
#include <vnet/ipsec/iptfs/iptfs.api_enum.h>
#include <vnet/ipsec/iptfs/iptfs.api_types.h>

#define REPLY_MSG_ID_BASE ipsec_iptfs_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

#define foreach_iptfs_plugin_api_msg _ (IPTFS_CLEAR_COUNTERS, iptfs_clear_counters)

static void
vl_api_iptfs_clear_counters_t_handler (vl_api_iptfs_clear_counters_t *mp)
{
  vl_api_iptfs_clear_counters_reply_t *rmp;
  int rv = 0;
  iptfs_clear_counters ();
  REPLY_MACRO_END (VL_API_IPTFS_CLEAR_COUNTERS_REPLY);
}

#define vl_msg_name_crc_list
#include <vnet/ipsec/iptfs/iptfs_all_api_h.h>
#undef vl_msg_name_crc_list

#include <vnet/ipsec/iptfs/iptfs.api.c>

clib_error_t *
iptfs_api_hookup (vlib_main_t *vm)
{
  REPLY_MSG_ID_BASE = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (iptfs_api_hookup);
