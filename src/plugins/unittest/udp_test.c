/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <vnet/udp/udp.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>

#define UDP_TEST_I(_cond, _comment, _args...)                                 \
  ({                                                                          \
    int _evald = (_cond);                                                     \
    if (!(_evald))                                                            \
      {                                                                       \
	fformat (stderr, "FAIL:%d: " _comment "\n", __LINE__, ##_args);       \
      }                                                                       \
    else                                                                      \
      {                                                                       \
	fformat (stderr, "PASS:%d: " _comment "\n", __LINE__, ##_args);       \
      }                                                                       \
    _evald;                                                                   \
  })

#define UDP_TEST(_cond, _comment, _args...)                                   \
  {                                                                           \
    if (!UDP_TEST_I (_cond, _comment, ##_args))                               \
      {                                                                       \
	return 1;                                                             \
      }                                                                       \
  }

int
udp_test_connected_callback (u32 app_index, u32 api_context, session_t *s,
			     session_error_t err)
{
  return 0;
}

int
udp_test_add_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

int
udp_test_del_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static u32 udp_test_n_accepts;

int
udp_test_accept_callback (session_t *s)
{
  udp_test_n_accepts++;
  clib_warning ("called...");
  return 0;
}

int
udp_test_server_rx_callback (session_t *s)
{
  clib_warning ("called...");
  return -1;
}

void
udp_test_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  clib_warning ("called...");
}

void
udp_test_disconnect_callback (session_t *s)
{
  vnet_disconnect_args_t da = {
    .handle = session_handle (s),
    .app_index = app_worker_get (s->app_wrk_index)->app_index
  };
  vnet_disconnect_session (&da);
}

void
udp_test_reset_callback (session_t *s)
{
  clib_warning ("called...");
}

static session_cb_vft_t udp_test_session_cbs = {
  .session_connected_callback = udp_test_connected_callback,
  .session_accept_callback = udp_test_accept_callback,
  .session_disconnect_callback = udp_test_disconnect_callback,
  .session_reset_callback = udp_test_reset_callback,
  .session_cleanup_callback = udp_test_cleanup_callback,
  .builtin_app_rx_callback = udp_test_server_rx_callback,
  .add_segment_callback = udp_test_add_segment_callback,
  .del_segment_callback = udp_test_del_segment_callback,
};

static int
udp_create_lookpback (u32 table_id, u32 *sw_if_index, ip4_address_t *intf_addr)
{
  u8 intf_mac[6];

  clib_memset (intf_mac, 0, sizeof (intf_mac));

  if (vnet_create_loopback_interface (sw_if_index, intf_mac, 0, 0))
    {
      clib_warning ("couldn't create loopback. stopping the test!");
      return -1;
    }

  if (table_id != 0)
    {
      ip_table_create (FIB_PROTOCOL_IP4, table_id, 0 /* is_api */,
		       1 /* create_mfib */, 0);
      ip_table_bind (FIB_PROTOCOL_IP4, *sw_if_index, table_id);
    }

  vnet_error_report (
    vnet_sw_interface_set_flags (vnet_get_main (), *sw_if_index, VNET_SW_INTERFACE_FLAG_ADMIN_UP));

  if (ip4_add_del_interface_address (vlib_get_main (), *sw_if_index, intf_addr,
				     24, 0))
    {
      clib_warning ("couldn't assign loopback ip %U", format_ip4_address,
		    intf_addr);
      return -1;
    }

  return 0;
}

static void
udp_delete_loopback (u32 sw_if_index)
{
  /* loopback interface deletion fails */
  /* vnet_delete_loopback_interface (sw_if_index); */

  vnet_error_report (vnet_sw_interface_set_flags (vnet_get_main (), sw_if_index, 0));
}

#define UDP_TEST_NO_RESULT 1e6
static volatile int udp_test_connect_rpc_result = UDP_TEST_NO_RESULT;

static void
udp_test_connect_rpc (void *args)
{
  vnet_connect_args_t *a = (vnet_connect_args_t *) args;
  udp_test_connect_rpc_result = vnet_connect (a);
  clib_mem_free (a);
}

static session_error_t
udp_test_do_connect (vlib_main_t *vm, vnet_connect_args_t *args)
{
  if (vlib_num_workers ())
    {
      vnet_connect_args_t *rpc_args = clib_mem_alloc (sizeof (*args));
      clib_memcpy_fast (rpc_args, args, sizeof (*args));
      session_send_rpc_evt_to_thread (transport_cl_thread (),
				      udp_test_connect_rpc, rpc_args);

      while (udp_test_connect_rpc_result == UDP_TEST_NO_RESULT)
	{
	  vlib_worker_thread_barrier_release (vm);
	  vlib_process_suspend (vm, 100e-3);
	  vlib_worker_thread_barrier_sync (vm);
	}
      return udp_test_connect_rpc_result;
    }
  else
    {
      return vnet_connect (args);
    }
}

static int
udp_test_binds (vlib_main_t *vm, unformat_input_t *input)
{
  session_endpoint_cfg_t server_sep1 = SESSION_ENDPOINT_CFG_NULL;
  session_endpoint_cfg_t server_sep2 = SESSION_ENDPOINT_CFG_NULL;
  u64 options[APP_OPTIONS_N_OPTIONS];
  session_error_t error;
  u32 server_index;
  u16 port = 1234;
  int rv = 0;

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 16 << 20;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_FLAGS] |= APP_OPTIONS_FLAGS_USE_LOCAL_SCOPE;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &udp_test_session_cbs,
    .name = format (0, "udp_test"),
  };

  error = vnet_application_attach (&attach_args);
  UDP_TEST ((error == 0), "app attached");
  server_index = attach_args.app_index;
  vec_free (attach_args.name);

  /* Set up first IP address (20.1.1.1) */
  server_sep1.is_ip4 = 1;
  server_sep1.ip.ip4.as_u32 = clib_host_to_net_u32 (0x14010101);
  udp_create_lookpback (0, &server_sep1.sw_if_index,
			(ip4_address_t *) &server_sep1.ip.ip4);
  server_sep1.port = clib_host_to_net_u16 (port);
  server_sep1.is_ip4 = 1;
  server_sep1.transport_proto = TRANSPORT_PROTO_UDP;

  vnet_listen_args_t bind_args1 = {
    .sep_ext = server_sep1,
    .app_index = server_index,
    .wrk_map_index = 0,
  };

  /* Set up second IP address (21.1.1.1) */
  server_sep2.ip.ip4.as_u32 = clib_host_to_net_u32 (0x15020202);
  udp_create_lookpback (0, &server_sep2.sw_if_index,
			(ip4_address_t *) &server_sep2.ip.ip4);
  server_sep2.port = clib_host_to_net_u16 (port);
  server_sep2.is_ip4 = 1;
  server_sep2.transport_proto = TRANSPORT_PROTO_UDP;

  vnet_listen_args_t bind_args2 = {
    .sep_ext = server_sep2,
    .app_index = server_index,
    .wrk_map_index = 0,
  };

  /* Test server1 ip:port bind */
  error = vnet_listen (&bind_args1);
  UDP_TEST ((error == 0), "server1 bind should work: %U", format_session_error,
	    error);

  /* Subsequent bind to same ip1:port pair should fail */
  error = vnet_listen (&bind_args1);
  UDP_TEST ((error == SESSION_E_ALREADY_LISTENING),
	    "second server1 bind should fail: %U", format_session_error,
	    error);

  /* Try connecting using server1 as lcl ip1:port */
  vnet_connect_args_t connect_args = {
    .sep_ext = server_sep2,
    .app_index = server_index,
  };
  connect_args.sep_ext.peer.ip = server_sep1.ip;
  connect_args.sep_ext.peer.port = server_sep1.port;
  connect_args.sep_ext.peer.is_ip4 = 1;
  error = udp_test_do_connect (vm, &connect_args);
  UDP_TEST ((error == 0), "connect using lcl ip1:port should work: %U",
	    format_session_error, error);

  /* Test server2 bind ip2:port */
  error = vnet_listen (&bind_args2);
  UDP_TEST ((error == 0), "server2 bind should work: %U", format_session_error,
	    error);

  /* Start cleanup by detaching */
  vnet_app_detach_args_t detach_args = {
    .app_index = server_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);

  /* Cleanup loopbacks */
  udp_delete_loopback (server_sep1.sw_if_index);
  udp_delete_loopback (server_sep2.sw_if_index);

  return rv;
}

static int
udp_test_send_dgram (vlib_main_t *vm, u32 sw_if_index, ip4_address_t *src, ip4_address_t *dst,
		     u16 src_port, u16 dst_port)
{
  u16 len = sizeof (ip4_header_t) + sizeof (udp_header_t) + 1;
  ip4_header_t *ip;
  udp_header_t *udp;
  vlib_buffer_t *b;
  vlib_frame_t *f;
  u32 bi, *to;

  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return -1;

  b = vlib_get_buffer (vm, bi);
  ip = vlib_buffer_get_current (b);
  clib_memset (ip, 0, len);
  ip->ip_version_and_header_length = 0x45;
  ip->ttl = 64;
  ip->protocol = IP_PROTOCOL_UDP;
  ip->length = clib_host_to_net_u16 (len);
  ip->src_address.as_u32 = src->as_u32;
  ip->dst_address.as_u32 = dst->as_u32;
  ip->checksum = ip4_header_checksum (ip);
  udp = (udp_header_t *) (ip + 1);
  udp->src_port = src_port;
  udp->dst_port = dst_port;
  udp->length = clib_host_to_net_u16 (len - sizeof (*ip));
  b->current_length = len;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = sw_if_index;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;

  f = vlib_get_frame_to_node (vm, ip4_lookup_node.index);
  to = vlib_frame_vector_args (f);
  to[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, ip4_lookup_node.index, f);

  return 0;
}

static int
udp_test_port_refcnt (vlib_main_t *vm)
{
  session_endpoint_cfg_t sep = SESSION_ENDPOINT_CFG_NULL;
  u32 n_extra = 65534, server_index, sw_if_index, i;
  u16 port = 4321, port_ne = clib_host_to_net_u16 (port);
  u64 options[APP_OPTIONS_N_OPTIONS], *handles __clib_vec_auto_free = 0;
  ip4_address_t lcl_ip, rmt_ip;
  udp_main_t *um = &udp_main;
  session_error_t error;
  int registered;

  UDP_TEST (!um->transport_ports_refcnt[1][port_ne] && !udp_is_valid_dst_port (port, 1),
	    "port %u should not be in use", port);

  clib_memset (options, 0, sizeof (options));
  options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE;
  options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 16 << 20;
  vnet_app_attach_args_t attach_args = {
    .api_client_index = ~0,
    .options = options,
    .namespace_id = 0,
    .session_cb_vft = &udp_test_session_cbs,
    .name = format (0, "udp_test_refcnt"),
  };
  error = vnet_application_attach (&attach_args);
  vec_free (attach_args.name);
  UDP_TEST ((error == 0), "app attached");
  server_index = attach_args.app_index;

  lcl_ip.as_u32 = clib_host_to_net_u32 (0x1e010101);
  rmt_ip.as_u32 = clib_host_to_net_u32 (0x1e010102);
  if (udp_create_lookpback (0, &sw_if_index, &lcl_ip))
    return 1;

  /* Connected listener that accepts the sessions, plus enough proxy listeners on non-local ips with
   * the same port to bring the port's consumers one short of 65536 */
  sep.is_ip4 = 1;
  sep.port = port_ne;
  sep.transport_proto = TRANSPORT_PROTO_UDP;
  sep.transport_flags = TRANSPORT_CFG_F_CONNECTED;
  for (i = 0; i <= n_extra; i++)
    {
      vnet_listen_args_t bind_args = { .app_index = server_index };

      sep.ip.ip4.as_u32 = i ? clib_host_to_net_u32 (0x0a000000 + i) : lcl_ip.as_u32;
      sep.flags = i ? SESSION_ENDPT_CFG_F_PROXY_LISTEN : 0;
      bind_args.sep_ext = sep;
      if ((error = vnet_listen (&bind_args)))
	break;
      if (i)
	vec_add1 (handles, bind_args.handle);
    }
  UDP_TEST ((error == 0), "%u listeners on port %u should work: %U", n_extra + 1, port,
	    format_session_error, error);

  /* Two accepts share the port and take its consumers past 65536 */
  udp_test_n_accepts = 0;
  for (i = 0; i < 2; i++)
    UDP_TEST (!udp_test_send_dgram (vm, sw_if_index, &rmt_ip, &lcl_ip,
				    clib_host_to_net_u16 (1000 + i), port_ne),
	      "datagram %u sent", i);
  for (i = 0; i < 100 && udp_test_n_accepts < 2; i++)
    vlib_process_suspend (vm, 10e-3);
  UDP_TEST ((udp_test_n_accepts == 2), "two sessions should be accepted, got %u",
	    udp_test_n_accepts);

  /* Drop one consumer. Port must stay registered while the others still use it */
  vnet_unlisten_args_t unlisten_args = { .handle = handles[0], .app_index = server_index };
  UDP_TEST ((vnet_unlisten (&unlisten_args) == 0), "unlisten should work");
  registered = UDP_TEST_I (udp_is_valid_dst_port (port, 1),
			   "port %u should stay registered with %u consumers", port, n_extra + 2);

  vnet_app_detach_args_t detach_args = {
    .app_index = server_index,
    .api_client_index = ~0,
  };
  vnet_application_detach (&detach_args);
  for (i = 0; i < 100 && um->transport_ports_refcnt[1][port_ne]; i++)
    vlib_process_suspend (vm, 10e-3);

  (void) ip4_add_del_interface_address (vm, sw_if_index, &lcl_ip, 24, 1 /* is_del */);
  udp_delete_loopback (sw_if_index);

  if (!registered)
    return 1;

  UDP_TEST ((!um->transport_ports_refcnt[1][port_ne] && !udp_is_valid_dst_port (port, 1)),
	    "port %u should be released once all consumers are gone", port);

  return 0;
}

static int
udp_test_dst_port_tables (vlib_main_t *vm)
{
  udp_main_t *um = &udp_main;
  session_enable_disable_args_t args = {
    .is_en = 1,
    .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
  };
  clib_error_t *error;
  u8 was_dense = um->next_by_dst_port_is_dense;
  struct
  {
    u16 port;
    u16 next4;
    u16 next6;
    u16 old_next4;
    u16 old_next6;
  } cases[] = {
    /* Insert out of order to exercise sparse-vector element relocation. */
    { 64, 0, 1 },
    { 42, 1, 2 },
    /* Exercise the boundary ports omitted by the old conversion. */
    { 0, 2, 0 },
    { (u16) ~0, 1, 2 },
  };

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      cases[i].old_next4 =
	udp_dst_port_lookup (um->next_by_dst_port4, cases[i].port, um->next_by_dst_port_is_dense);
      cases[i].old_next6 =
	udp_dst_port_lookup (um->next_by_dst_port6, cases[i].port, um->next_by_dst_port_is_dense);
      *udp_dst_port_get_slot (um, cases[i].port, 1 /* is_ip4 */) = cases[i].next4;
      *udp_dst_port_get_slot (um, cases[i].port, 0 /* is_ip4 */) = cases[i].next6;
    }

  if (!was_dense)
    for (u32 i = 0; i < ARRAY_LEN (cases); i++)
      {
	UDP_TEST (udp_dst_port_lookup (um->next_by_dst_port4, cases[i].port, 0) == cases[i].next4,
		  "IPv4 sparse port %u should retain its value", cases[i].port);
	UDP_TEST (udp_dst_port_lookup (um->next_by_dst_port6, cases[i].port, 0) == cases[i].next6,
		  "IPv6 sparse port %u should retain its value", cases[i].port);
      }

  error = vnet_session_enable_disable (vm, &args);
  UDP_TEST (error == 0, "session enable should work");
  UDP_TEST (um->next_by_dst_port_is_dense, "UDP destination port tables should be dense");
  UDP_TEST (vec_len (um->next_by_dst_port4) == 1 << 16,
	    "IPv4 destination port table should cover all ports");
  UDP_TEST (vec_len (um->next_by_dst_port6) == 1 << 16,
	    "IPv6 destination port table should cover all ports");

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      UDP_TEST (udp_dst_port_lookup (um->next_by_dst_port4, cases[i].port,
				     um->next_by_dst_port_is_dense) == cases[i].next4,
		"IPv4 port %u should survive dense conversion", cases[i].port);
      UDP_TEST (udp_dst_port_lookup (um->next_by_dst_port6, cases[i].port,
				     um->next_by_dst_port_is_dense) == cases[i].next6,
		"IPv6 port %u should survive dense conversion", cases[i].port);
      UDP_TEST (um->next_by_dst_port4[cases[i].port] == cases[i].next4,
		"IPv4 port %u should be directly indexed", cases[i].port);
      UDP_TEST (um->next_by_dst_port6[cases[i].port] == cases[i].next6,
		"IPv6 port %u should be directly indexed", cases[i].port);
    }

  for (u32 i = 0; i < ARRAY_LEN (cases); i++)
    {
      *udp_dst_port_get_slot (um, cases[i].port, 1 /* is_ip4 */) = cases[i].old_next4;
      *udp_dst_port_get_slot (um, cases[i].port, 0 /* is_ip4 */) = cases[i].old_next6;
    }

  return 0;
}

static int
udp_test_enable_sessions (vlib_main_t *vm)
{
  session_enable_disable_args_t args = {
    .is_en = 1,
    .rt_engine_type = RT_BACKEND_ENGINE_RULE_TABLE,
  };
  clib_error_t *error = vnet_session_enable_disable (vm, &args);

  UDP_TEST (error == 0, "session enable should work");
  return 0;
}

static clib_error_t *
udp_test (vlib_main_t *vm, unformat_input_t *input,
	  vlib_cli_command_t *cmd_arg)
{
  int res = 0;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "dst-port-tables"))
	{
	  res = udp_test_dst_port_tables (vm);
	}
      else if (unformat (input, "binds"))
	{
	  if ((res = udp_test_enable_sessions (vm)))
	    goto done;
	  res = udp_test_binds (vm, input);
	}
      else if (unformat (input, "port-refcnt"))
	{
	  if ((res = udp_test_enable_sessions (vm)))
	    goto done;
	  res = udp_test_port_refcnt (vm);
	}
      else if (unformat (input, "all"))
	{
	  if ((res = udp_test_dst_port_tables (vm)))
	    goto done;
	  if ((res = udp_test_binds (vm, input)))
	    goto done;
	  if ((res = udp_test_port_refcnt (vm)))
	    goto done;
	}
      else
	break;
    }

done:
  if (res)
    return clib_error_return (0, "UDP unit test failed");

  vlib_cli_output (vm, "SUCCESS");
  return 0;
}

VLIB_CLI_COMMAND (udp_test_command, static) = {
  .path = "test udp",
  .short_help = "test udp [dst-port-tables|binds|port-refcnt|all]",
  .function = udp_test,
};
