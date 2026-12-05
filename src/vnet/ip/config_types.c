/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/ip/ip_types.h>
#include <vnet/ip/config_types.h>

static u8 *
ip_config_parse_address (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  ASSERT (size == sizeof (ip_address_t));
  if (!clib_config_unformat (text, vec_len (text), "%U", unformat_ip_address, dst))
    return format (0, "'%v' is not an IP address", text);
  return 0;
}

static u8 *
ip_config_format_address (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  return format (s, "%U", format_ip_address, src);
}

__clib_export const clib_config_type_t vnet_config_type_ip_address = {
  .name = "ip-address",
  .help = "IPv4 or IPv6 address",
  .parse = ip_config_parse_address,
  .format = ip_config_format_address,
};

static u8 *
ip_config_parse_interface_address (u8 *text, void *dst, ip_address_family_t af)
{
  ip_prefix_t *p = dst;
  u32 len;

  if (!clib_config_unformat (text, vec_len (text), "%U/%u", unformat_ip_address, &p->addr, &len) ||
      ip_addr_version (&p->addr) != af || len > (af == AF_IP4 ? 32 : 128))
    return format (0, "'%v' is not an %s address with a prefix length, e.g. %s", text,
		   af == AF_IP4 ? "IPv4" : "IPv6", af == AF_IP4 ? "10.0.0.1/24" : "2001:db8::1/64");

  p->len = len;
  return 0;
}

static u8 *
ip4_config_parse_interface_address (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  ASSERT (size == sizeof (ip_prefix_t));
  return ip_config_parse_interface_address (text, dst, AF_IP4);
}

static u8 *
ip6_config_parse_interface_address (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  ASSERT (size == sizeof (ip_prefix_t));
  return ip_config_parse_interface_address (text, dst, AF_IP6);
}

static u8 *
ip_config_format_interface_address (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  ip_prefix_t *p = src;

  return format (s, "%U/%u", format_ip_address, &p->addr, p->len);
}

__clib_export const clib_config_type_t vnet_config_type_ip4_interface_address = {
  .name = "ip4-interface-address",
  .help = "IPv4 address with a prefix length, e.g. 10.0.0.1/24",
  .parse = ip4_config_parse_interface_address,
  .format = ip_config_format_interface_address,
};

__clib_export const clib_config_type_t vnet_config_type_ip6_interface_address = {
  .name = "ip6-interface-address",
  .help = "IPv6 address with a prefix length, e.g. 2001:db8::1/64",
  .parse = ip6_config_parse_interface_address,
  .format = ip_config_format_interface_address,
};

static u8 *
ip_config_parse_prefix (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  ip_prefix_t *p = dst, n;
  u32 len;

  ASSERT (size == sizeof (ip_prefix_t));
  if (!clib_config_unformat (text, vec_len (text), "%U/%u", unformat_ip_address, &p->addr, &len) ||
      len > (ip_addr_version (&p->addr) == AF_IP4 ? 32 : 128))
    return format (0, "'%v' is not an IP prefix, e.g. 10.0.0.0/8", text);

  p->len = len;
  n = *p;
  ip_prefix_normalize (&n);
  if (ip_address_cmp (&n.addr, &p->addr) != 0)
    return format (0, "'%v' has host bits set, the prefix is %U", text, format_ip_prefix, &n);
  return 0;
}

__clib_export const clib_config_type_t vnet_config_type_ip_prefix = {
  .name = "ip-prefix",
  .help = "IPv4 or IPv6 prefix, e.g. 10.0.0.0/8",
  .parse = ip_config_parse_prefix,
  .format = ip_config_format_interface_address,
};

static u8 *
ip_config_parse_range (const clib_config_field_t *f, u8 *text, void *dst, u32 size)
{
  vnet_config_ip_range_t *r = dst;
  ip_prefix_t p;
  u32 len;

  ASSERT (size == sizeof (vnet_config_ip_range_t));
  if (clib_config_unformat (text, vec_len (text), "%U-%U", unformat_ip_address, &r->start,
			    unformat_ip_address, &r->stop))
    {
      if (ip_addr_version (&r->start) != ip_addr_version (&r->stop) ||
	  ip46_address_cmp (&ip_addr_46 (&r->start), &ip_addr_46 (&r->stop)) > 0)
	return format (0, "'%v' is not a range from low to high", text);
      return 0;
    }

  if (clib_config_unformat (text, vec_len (text), "%U", unformat_ip_address, &r->start))
    {
      r->stop = r->start;
      return 0;
    }

  if (!clib_config_unformat (text, vec_len (text), "%U/%u", unformat_ip_address, &p.addr, &len) ||
      len > (ip_addr_version (&p.addr) == AF_IP4 ? 32 : 128))
    return format (0, "'%v' is not an IP range, address or prefix, e.g. 10.0.0.0-10.0.0.9", text);

  /* the prefix covers all of its addresses */
  p.len = len;
  ip_prefix_normalize (&p);
  r->start = r->stop = p.addr;
  if (ip_addr_version (&p.addr) == AF_IP4)
    {
      if (len < 32)
	r->stop.ip.ip4.as_u32 |= clib_host_to_net_u32 (pow2_mask (32 - len));
    }
  else
    for (u32 i = len; i < 128; i++)
      r->stop.ip.ip6.as_u8[i / 8] |= 0x80 >> (i % 8);
  return 0;
}

static u8 *
ip_config_format_range (u8 *s, const clib_config_field_t *f, void *src, u32 size)
{
  vnet_config_ip_range_t *r = src;

  if (!ip_address_cmp (&r->start, &r->stop))
    return format (s, "%U", format_ip_address, &r->start);
  return format (s, "%U-%U", format_ip_address, &r->start, format_ip_address, &r->stop);
}

__clib_export const clib_config_type_t vnet_config_type_ip_range = {
  .name = "ip-range",
  .help = "range of IPv4 or IPv6 addresses, e.g. 10.0.0.0-10.0.0.9, an address or a prefix",
  .parse = ip_config_parse_range,
  .format = ip_config_format_range,
};
