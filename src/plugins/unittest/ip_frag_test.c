/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/ip/ip.h>
#include <vnet/ip/ip_frag.h>
#include <vnet/udp/udp_packet.h>

/* Inject at ip4-frag because ip4-rewrite handles DF before reaching it. */
static clib_error_t *
test_ip4_frag (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  enum
  {
    payload_len = 8,
    packet_len = sizeof (ip4_header_t) + sizeof (udp_header_t) + payload_len,
  };
  ip4_address_t src, dst;
  u32 sw_if_index, mtu, bi;

  if (!unformat (input, "%U %U %U %u", unformat_vnet_sw_interface, vnet_get_main (), &sw_if_index,
		 unformat_ip4_address, &src, unformat_ip4_address, &dst, &mtu) ||
      mtu >= packet_len)
    {
      return clib_error_return (0, "expected interface, source, destination and MTU below %u",
				packet_len);
    }

  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    {
      return clib_error_return (0, "cannot allocate input buffer");
    }

  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  ip4_header_t *ip = vlib_buffer_put_uninit (b, packet_len);
  clib_memset (ip, 0, packet_len);
  ip->ip_version_and_header_length = IP4_VERSION_AND_HEADER_LENGTH_NO_OPTIONS;
  ip->length = clib_host_to_net_u16 (packet_len);
  ip->ttl = ip4_main.host_config.ttl;
  ip->protocol = IP_PROTOCOL_UDP;
  ip->src_address = src;
  ip->dst_address = dst;
  if (unformat (input, "df"))
    {
      ip4_header_set_df (ip);
    }
  ip->checksum = ip4_header_checksum (ip);
  udp_header_t *udp = (udp_header_t *) (ip + 1);
  udp->length = clib_host_to_net_u16 (packet_len - sizeof (*ip));

  vnet_buffer (b)->sw_if_index[VLIB_RX] = sw_if_index;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
  vnet_buffer (b)->ip_frag.mtu = mtu;
  vnet_buffer (b)->ip_frag.next_index = IP_FRAG_NEXT_DROP;

  vlib_node_t *node = vlib_get_node_by_name (vm, (u8 *) IP4_FRAG_NODE_NAME);
  vlib_frame_t *f = vlib_get_frame_to_node (vm, node->index);
  u32 *to = vlib_frame_vector_args (f);
  to[0] = bi;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, node->index, f);
  return 0;
}

VLIB_CLI_COMMAND (test_ip4_frag_cmd, static) = {
  .path = "test ip4 fragment",
  .short_help = "test ip4 fragment <interface> <src> <dst> <mtu> [df]",
  .function = test_ip4_frag,
};
