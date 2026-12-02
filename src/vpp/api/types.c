/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2018 Cisco and/or its affiliates.
 */

#include <vlib/vlib.h>
#include <vpp/api/types.h>
#include <vat/vat.h>

const vl_api_mac_address_t VL_API_ZERO_MAC_ADDRESS;
const vl_api_address_t VL_API_ZERO_ADDRESS;

u8 *
format_vl_api_address_family (u8 * s, va_list * args)
{
  vl_api_address_family_t af = va_arg (*args, int);

  if (ADDRESS_IP6 == af)
      s = format (s, "ip4");
  else
      s = format (s, "ip6");

  return s;
}

u8 *
format_vl_api_address (u8 * s, va_list * args)
{
  const vl_api_address_t *addr = va_arg (*args, vl_api_address_t *);

  if (ADDRESS_IP6 == addr->af)
    s = format (s, "%U", format_ip6_address, addr->un.ip6);
  else
    s = format (s, "%U", format_ip4_address, addr->un.ip4);

  return s;
}

u8 *
format_vl_api_ip4_address (u8 * s, va_list * args)
{
  const vl_api_ip4_address_t *addr = va_arg (*args, vl_api_ip4_address_t *);

  s = format (s, "%U", format_ip4_address, addr);

  return s;
}

u8 *
format_vl_api_ip6_address (u8 * s, va_list * args)
{
  const vl_api_ip6_address_t *addr = va_arg (*args, vl_api_ip6_address_t *);

  s = format (s, "%U", format_ip6_address, addr);

  return s;
}

u8 *
format_vl_api_prefix (u8 * s, va_list * args)
{
  const vl_api_prefix_t *pfx = va_arg (*args, vl_api_prefix_t *);

  s = format (s, "%U/%u", format_vl_api_address, &pfx->address, pfx->len);

  return s;
}

u8 *
format_vl_api_mac_address (u8 * s, va_list * args)
{
  vl_api_mac_address_t *mac = va_arg (*args, vl_api_mac_address_t *);

  return (format (s, "%U", format_ethernet_address, mac));
}

u8 *
format_vl_api_version (u8 * s, va_list * args)
{
  vl_api_version_t *ver = va_arg (*args, vl_api_version_t *);
  s = format (s, "%u.%u.%u", ver->major, ver->minor, ver->patch);
  if (ver->pre_release[0] != 0)
  {
    s = format (s, "-%s", ver->pre_release);
    if (ver->build_metadata[0] != 0)
      s = format (s, "+%s", ver->build_metadata);
    }
  return s;
}

uword
unformat_vl_api_mac_address (unformat_input_t * input, va_list * args)
{
  vl_api_mac_address_t *mac = va_arg (*args, vl_api_mac_address_t *);

  return (unformat (input, "%U",unformat_ethernet_address, mac));
}

uword
unformat_vl_api_address (unformat_input_t * input, va_list * args)
{
  vl_api_address_t *ip = va_arg (*args, vl_api_address_t *);

  if (unformat (input, "%U", unformat_ip4_address, &ip->un.ip4))
      ip->af = ADDRESS_IP4;
  else if (unformat (input, "%U", unformat_ip6_address, &ip->un.ip6))
      ip->af = ADDRESS_IP6;
  else
      return (0);

  return (1);
}

uword
unformat_vl_api_address_family (unformat_input_t * input,
                                va_list * args)
{
  vl_api_address_family_t *af = va_arg (*args, vl_api_address_family_t *);

  if (unformat (input, "ip4") || unformat (input, "ipv4"))
      *af = ADDRESS_IP4;
  else if (unformat (input, "ip6") || unformat (input, "ipv6"))
      *af = ADDRESS_IP6;
  else
      return (0);

  return (1);
}

uword
unformat_vl_api_ip4_address (unformat_input_t * input, va_list * args)
{
  vl_api_ip4_address_t *ip = va_arg (*args, vl_api_ip4_address_t *);

  if (unformat (input, "%U", unformat_ip4_address, ip))
      return (1);
  return (0);
}

uword
unformat_vl_api_ip6_address (unformat_input_t * input, va_list * args)
{
  vl_api_ip6_address_t *ip = va_arg (*args, vl_api_ip6_address_t *);

  if (unformat (input, "%U", unformat_ip6_address, ip))
      return (1);
  return (0);
}

uword
unformat_vl_api_prefix (unformat_input_t *input, va_list *args)
{
  vl_api_prefix_t *pfx = va_arg (*args, vl_api_prefix_t *);

  if (unformat (input, "%U/%U", unformat_vl_api_address, &pfx->address,
		unformat_u8, &pfx->len))
    return (1);

  return (0);
}

uword
unformat_vl_api_mprefix (unformat_input_t * input, va_list * args)
{
   vl_api_mprefix_t *pfx = va_arg (*args, vl_api_mprefix_t *);

   if (unformat (input, "%U/%U", unformat_vl_api_ip4_address,
		 &pfx->grp_address.ip4, unformat_u16,
		 &pfx->grp_address_length))
     pfx->af = ADDRESS_IP4;
   else if (unformat (input, "%U/%U", unformat_vl_api_ip6_address,
		      &pfx->grp_address.ip6, unformat_u16,
		      &pfx->grp_address_length))
     pfx->af = ADDRESS_IP6;
   else if (unformat (input, "%U %U",
                      unformat_vl_api_ip4_address, &pfx->src_address.ip4,
                      unformat_vl_api_ip4_address, &pfx->grp_address.ip4))
   {
       pfx->af = ADDRESS_IP4;
       pfx->grp_address_length = 64;
   }
   else if (unformat (input, "%U %U",
                      unformat_vl_api_ip6_address, &pfx->src_address.ip6,
                      unformat_vl_api_ip6_address, &pfx->grp_address.ip6))
   {
       pfx->af = ADDRESS_IP6;
       pfx->grp_address_length = 256;
   }
   else if (unformat (input, "%U",
                      unformat_vl_api_ip4_address, &pfx->grp_address.ip4))
   {
       pfx->af = ADDRESS_IP4;
       pfx->grp_address_length = 32;
       clib_memset(&pfx->src_address, 0, sizeof(pfx->src_address));
   }
   else if (unformat (input, "%U",
                      unformat_vl_api_ip6_address, &pfx->grp_address.ip6))
   {
       pfx->af = ADDRESS_IP6;
       pfx->grp_address_length = 128;
       clib_memset(&pfx->src_address, 0, sizeof(pfx->src_address));
   }
   else
       return (0);

   return (1);
}

/* copy a string read by unformat () into a fixed size field */
static void
copy_version_string (u8 *dst, u32 size, u8 *src)
{
  u32 len = clib_min (vec_len (src), size - 1);

  clib_memcpy (dst, src, len);
  dst[len] = 0;
}

uword
unformat_vl_api_version (unformat_input_t *input, va_list *args)
{
  vl_api_version_t *ver = va_arg (*args, vl_api_version_t *);
  u8 *pre_release = 0, *build_metadata = 0;
  uword rv = 1;

  if (unformat (input, "%u.%u.%u-%s+%s", &ver->major, &ver->minor, &ver->patch, &pre_release,
		&build_metadata))
    {
      copy_version_string (ver->pre_release, sizeof (ver->pre_release), pre_release);
      copy_version_string (ver->build_metadata, sizeof (ver->build_metadata), build_metadata);
    }
  else if (unformat (input, "%u.%u.%u-%s", &ver->major, &ver->minor, &ver->patch, &pre_release))
    copy_version_string (ver->pre_release, sizeof (ver->pre_release), pre_release);
  else if (!unformat (input, "%u.%u.%u", &ver->major, &ver->minor, &ver->patch))
    rv = 0;

  vec_free (pre_release);
  vec_free (build_metadata);
  return rv;
}
