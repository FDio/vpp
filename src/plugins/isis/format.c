/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <ctype.h>
#include <isis/isis.h>

u8 *
format_isis_system_id (u8 *s, va_list *args)
{
  u8 *id = va_arg (*args, u8 *);

  return format (s, "%02x%02x.%02x%02x.%02x%02x", id[0], id[1], id[2], id[3], id[4], id[5]);
}

u8 *
format_isis_node_id (u8 *s, va_list *args)
{
  u8 *id = va_arg (*args, u8 *);

  return format (s, "%U.%02x", format_isis_system_id, id, id[ISIS_SYSTEM_ID_LEN]);
}

u8 *
format_isis_lsp_id (u8 *s, va_list *args)
{
  isis_lsp_id_t *id = va_arg (*args, isis_lsp_id_t *);

  return format (s, "%U-%02x", format_isis_node_id, id->as_u8, id->fragment);
}

/* the AFI, then groups of two octets, 49.0001 */
u8 *
format_isis_area_addr (u8 *s, va_list *args)
{
  isis_area_addr_t *a = va_arg (*args, isis_area_addr_t *);

  if (a->len == 0)
    return s;

  s = format (s, "%02x", a->addr[0]);
  for (u32 i = 1; i < a->len; i += 2)
    {
      s = format (s, ".%02x", a->addr[i]);
      if (i + 1 < a->len)
	s = format (s, "%02x", a->addr[i + 1]);
    }

  return s;
}

u8 *
format_isis_levels (u8 *s, va_list *args)
{
  u32 levels = va_arg (*args, u32);

  switch (levels)
    {
#define _(l, n)                                                                                    \
  case l:                                                                                          \
    return format (s, "%s", n);
      foreach_isis_circuit_type
#undef _
    }
  return format (s, "-");
}

u8 *
format_isis_is_type (u8 *s, va_list *args)
{
  u32 levels = va_arg (*args, u32);

  switch (levels)
    {
#define _(l, n)                                                                                    \
  case l:                                                                                          \
    return format (s, "%s", n);
      foreach_isis_is_type
#undef _
    }
  return format (s, "-");
}

u8 *
format_isis_if_type (u8 *s, va_list *args)
{
  isis_if_type_t t = va_arg (*args, u32);
  static char *names[] = {
#define _(f, n) [ISIS_IF_TYPE_##f] = n,
    foreach_isis_if_type
#undef _
  };

  return format (s, "%s", names[t]);
}

u8 *
format_isis_adj_state (u8 *s, va_list *args)
{
  isis_adj_state_t st = va_arg (*args, u32);
  static char *names[] = {
#define _(f, n) [ISIS_ADJ_##f] = n,
    foreach_isis_adj_state
#undef _
  };

  return format (s, "%s", names[st]);
}

u8 *
format_isis_pdu_type (u8 *s, va_list *args)
{
  u32 type = va_arg (*args, u32);

  switch (type)
    {
#define _(n, f, str)                                                                               \
  case n:                                                                                          \
    return format (s, "%s", str);
      foreach_isis_pdu_type
#undef _
    }
  return format (s, "unknown-%u", type);
}

u8 *
format_isis_header (u8 *s, va_list *args)
{
  isis_header_t *h = va_arg (*args, isis_header_t *);

  return format (s, "%U header-length %u", format_isis_pdu_type, h->type & 0x1f, h->hdr_len);
}

u8 *
format_isis_prefix (u8 *s, va_list *args)
{
  isis_prefix_t *p = va_arg (*args, isis_prefix_t *);

  if (p->is_ip6)
    return format (s, "%U/%u", format_ip6_address, &p->addr.ip6, p->plen);
  return format (s, "%U/%u", format_ip4_address, &p->addr.ip4, p->plen);
}

static char *
isis_tlv_name (u8 type)
{
  switch (type)
    {
#define _(n, f, str)                                                                               \
  case n:                                                                                          \
    return str;
      foreach_isis_tlv
#undef _
    }
  return 0;
}

/* the prefixes of a reachability TLV, from offset i */
static u8 *
isis_format_reach (u8 *s, u32 indent, isis_tlv_t *t, u32 i, int is_ip6)
{
  while (i + 5 <= t->len)
    {
      u32 metric = clib_net_to_host_u32 (*(u32u *) (t->value + i));
      isis_prefix_t p = { .is_ip6 = is_ip6 };
      u8 flags = t->value[i + 4], sub;
      u32 n;

      if (is_ip6)
	{
	  if (i + 6 > t->len)
	    break;
	  p.plen = clib_min (t->value[i + 5], 128);
	  sub = flags & ISIS_IP6_REACH_SUBTLV;
	  i += 6;
	}
      else
	{
	  p.plen = flags & ISIS_IP4_REACH_PLEN;
	  sub = flags & ISIS_IP4_REACH_SUBTLV;
	  i += 5;
	}

      n = (p.plen + 7) / 8;
      if (i + n > t->len)
	break;
      clib_memcpy (p.addr.as_u8 + (is_ip6 ? 0 : 12), t->value + i, n);
      i += n;
      if (sub && i < t->len)
	i += 1 + t->value[i];

      s = format_newline (s, indent);
      s = format (s, "  %U metric %u%s", format_isis_prefix, &p, metric,
		  flags & ISIS_IP4_REACH_DOWN ? " down" : "");
    }

  return s;
}

/* the LSP with its TLVs, the current lifetime is given */
u8 *
format_isis_lsp (u8 *s, va_list *args)
{
  u8 *pdu = va_arg (*args, u8 *);
  u32 lifetime = va_arg (*args, u32);
  isis_lsp_header_t *h = (isis_lsp_header_t *) pdu;
  u32 indent = format_get_indent (s), len = clib_net_to_host_u16 (h->pdu_len);

  s = format (s, "%U seq 0x%08x lifetime %u checksum 0x%04x%s%s%s", format_isis_lsp_id, &h->lsp_id,
	      clib_net_to_host_u32 (h->seq), lifetime, clib_net_to_host_u16 (h->checksum),
	      h->flags.att ? " att" : "", h->flags.overload ? " overload" : "",
	      h->flags.partition ? " partition" : "");

  foreach_isis_tlv_in (t, pdu + sizeof (*h), pdu + len)
  {
    char *name = isis_tlv_name (t->type);
    u32 mt = 0, start = 0;

    s = format_newline (s, indent + 2);
    if (name)
      s = format (s, "%s", name);
    else
      s = format (s, "tlv %u", t->type);

    if ((t->type == ISIS_TLV_MT_IS_REACH || t->type == ISIS_TLV_MT_IP4_REACH ||
	 t->type == ISIS_TLV_MT_IP6_REACH) &&
	t->len >= 2)
      {
	mt = clib_net_to_host_u16 (*(u16u *) t->value) & ISIS_MT_ID_MASK;
	s = format (s, " mt %u", mt);
	start = 2;
      }

    switch (t->type)
      {
      case ISIS_TLV_AREA_ADDRS:
	/* coverity[tainted_data] - the TLV fits in the PDU */
	for (u32 i = 0; i < t->len && i + 1 + t->value[i] <= t->len; i += 1 + t->value[i])
	  {
	    isis_area_addr_t a = { .len = clib_min (t->value[i], ISIS_AREA_ADDR_MAX_LEN) };

	    clib_memcpy (a.addr, t->value + i + 1, a.len);
	    s = format (s, " %U", format_isis_area_addr, &a);
	  }
	break;

      case ISIS_TLV_HOSTNAME:
	vec_add1 (s, ' ');
	vec_add (s, t->value, t->len);
	break;

      case ISIS_TLV_PROTOCOLS:
	for (u32 i = 0; i < t->len; i++)
	  if (t->value[i] == ISIS_NLPID_IP4)
	    s = format (s, " ipv4");
	  else if (t->value[i] == ISIS_NLPID_IP6)
	    s = format (s, " ipv6");
	  else
	    s = format (s, " 0x%02x", t->value[i]);
	break;

      case ISIS_TLV_IP4_ADDRS:
	for (u32 i = 0; i + 4 <= t->len; i += 4)
	  s = format (s, " %U", format_ip4_address, t->value + i);
	break;

      case ISIS_TLV_IP6_ADDRS:
	for (u32 i = 0; i + 16 <= t->len; i += 16)
	  s = format (s, " %U", format_ip6_address, t->value + i);
	break;

      case ISIS_TLV_MT:
	for (u32 i = 0; i + 2 <= t->len; i += 2)
	  {
	    u16 v = clib_net_to_host_u16 (*(u16u *) (t->value + i));

	    s = format (s, " %u%s%s", v & ISIS_MT_ID_MASK, v & ISIS_MT_ATTACHED ? " att" : "",
			v & ISIS_MT_OVERLOAD ? " overload" : "");
	  }
	break;

      case ISIS_TLV_EXT_IS_REACH:
      case ISIS_TLV_MT_IS_REACH:
	for (u32 i = start; i + sizeof (isis_ext_is_reach_t) <= t->len;)
	  {
	    isis_ext_is_reach_t *e = (isis_ext_is_reach_t *) (t->value + i);

	    s = format_newline (s, indent + 2);
	    s = format (s, "  %U metric %u", format_isis_node_id, e->node_id,
			isis_get_metric24 (e->metric));
	    i += sizeof (*e) + e->subtlv_len;
	  }
	break;

      case ISIS_TLV_EXT_IP4_REACH:
      case ISIS_TLV_MT_IP4_REACH:
	s = isis_format_reach (s, indent + 2, t, start, 0);
	break;

      case ISIS_TLV_IP6_REACH:
      case ISIS_TLV_MT_IP6_REACH:
	s = isis_format_reach (s, indent + 2, t, start, 1);
	break;

      default:
	s = format (s, " length %u", t->len);
      }
  }

  return s;
}

/* the hostname of a system from its LSPs, RFC 5301, 0 if it has none */
u8 *
isis_hostname_lookup (u32 instance_index, u8 *system_id)
{
  isis_lsp_id_t id = {};

  clib_memcpy (id.system_id, system_id, ISIS_SYSTEM_ID_LEN);

  foreach_isis_level (li)
  {
    isis_lsp_t *lsp = isis_lsp_lookup (instance_index, li, &id);

    if (lsp == 0)
      continue;

    foreach_isis_tlv_in (t, lsp->data + sizeof (isis_lsp_header_t),
			 lsp->data + isis_lsp_len (lsp)) if (t->type == ISIS_TLV_HOSTNAME && t->len)
    {
      u8 *name = 0;

      vec_add (name, t->value, t->len);
      return name;
    }
  }

  return 0;
}

/* a NET, the area address, the system id and the selector 00, in hex
 * digits with dots between them, 49.0001.1921.6800.1001.00 */
uword
unformat_isis_net (unformat_input_t *input, va_list *args)
{
  u8 **net = va_arg (*args, u8 **);
  u8 *v = 0, *digits = 0;
  uword c;

  while ((c = unformat_get_input (input)) != UNFORMAT_END_OF_INPUT)
    {
      if (c == '.')
	continue;
      if (!isxdigit (c))
	{
	  unformat_put_input (input);
	  break;
	}
      vec_add1 (digits, c);
    }

  if (vec_len (digits) % 2 || vec_len (digits) / 2 < ISIS_SYSTEM_ID_LEN + 2 ||
      vec_len (digits) / 2 > ISIS_AREA_ADDR_MAX_LEN + ISIS_SYSTEM_ID_LEN + 1)
    {
      vec_free (digits);
      return 0;
    }

  for (u32 i = 0; i < vec_len (digits); i += 2)
    {
      u8 hex[3] = { digits[i], digits[i + 1], 0 };

      vec_add1 (v, strtoul ((char *) hex, 0, 16));
    }
  vec_free (digits);

  /* the selector of the NET of a router is 0 */
  if (vec_end (v)[-1])
    {
      vec_free (v);
      return 0;
    }

  *net = v;
  return 1;
}
