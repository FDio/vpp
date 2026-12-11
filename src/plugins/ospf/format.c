/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <ospf/ospf.h>

static u8 *
format_ospf_name (u8 *s, u32 v, char **names, u32 n_names)
{
  if (v < n_names && names[v])
    return format (s, "%s", names[v]);
  return format (s, "unknown(%u)", v);
}

u8 *
format_ospf_if_type (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(f, n) [OSPF_IF_TYPE_##f] = n,
    foreach_ospf_if_type
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

/* a virtual link has no interface of its own */
u8 *
format_ospf_if_name (u8 *s, va_list *args)
{
  ospf_if_t *oif = va_arg (*args, ospf_if_t *);

  if (oif->type == OSPF_IF_TYPE_VIRTUAL)
    return format (s, "vlink-%U", format_ip4_address, &oif->vlink_peer);
  return format (s, "%U", format_vnet_sw_if_index_name, vnet_get_main (), oif->sw_if_index);
}

u8 *
format_ospf_ism_state (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(f, n) [OSPF_ISM_##f] = n,
    foreach_ospf_ism_state
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

u8 *
format_ospf_ism_event (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(f, n) [OSPF_ISM_EV_##f] = n,
    foreach_ospf_ism_event
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

u8 *
format_ospf_nsm_state (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(f, n) [OSPF_NSM_##f] = n,
    foreach_ospf_nsm_state
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

u8 *
format_ospf_nsm_event (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(f, n) [OSPF_NSM_EV_##f] = n,
    foreach_ospf_nsm_event
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

u8 *
format_ospf_packet_type (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(n, f, str) [n] = str,
    foreach_ospf_packet_type
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

u8 *
format_ospf_grace_reason (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(n, f, str) [n] = str,
    foreach_ospf_grace_reason
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

/* area id in host byte order, shown dotted as it is usually written */
u8 *
format_ospf_area_id (u8 *s, va_list *args)
{
  u32 id = va_arg (*args, u32);

  return format (s, "%u.%u.%u.%u", id >> 24, (id >> 16) & 0xff, (id >> 8) & 0xff, id & 0xff);
}

u8 *
format_ospf_options (u8 *s, va_list *args)
{
  ospf_options_t o = { .as_u8 = va_arg (*args, u32) };
  char *sep = "";

#define _(f, n)                                                                                    \
  if (o.f)                                                                                         \
    {                                                                                              \
      s = format (s, "%s%s", sep, n);                                                              \
      sep = "|";                                                                                   \
    }
  _ (dn, "DN")
  _ (o, "O")
  _ (dc, "DC")
  _ (ea, "EA")
  _ (np, "NP")
  _ (mc, "MC")
  _ (e, "E")
  _ (mt, "MT")
#undef _

  if (sep[0] == 0)
    s = format (s, "none");
  return s;
}

u8 *
format_ospf_header (u8 *s, va_list *args)
{
  ospf_header_t *h = va_arg (*args, ospf_header_t *);

  return format (s, "ospf v%u %U length %u router-id %U area %U auth-type %u", h->version,
		 format_ospf_packet_type, h->type, clib_net_to_host_u16 (h->length),
		 format_ip4_address, &h->router_id, format_ospf_area_id,
		 clib_net_to_host_u32 (h->area_id), clib_net_to_host_u16 (h->auth_type));
}

u8 *
format_ospf_lsa_type (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(n, f, str) [n] = str,
    foreach_ospf_lsa_type
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

u8 *
format_ospf_lsa_header (u8 *s, va_list *args)
{
  ospf_lsa_header_t *h = va_arg (*args, ospf_lsa_header_t *);

  return format (s, "%U ls-id %U adv-router %U seq 0x%08x age %u", format_ospf_lsa_type, h->type,
		 format_ip4_address, &h->ls_id, format_ip4_address, &h->adv_router,
		 clib_net_to_host_u32 (h->seq), clib_net_to_host_u16 (h->age));
}

static u8 *
format_ospf_link_type (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(n, f, str) [n] = str,
    foreach_ospf_link_type
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

static u8 *
format_ospf_router_lsa (u8 *s, va_list *args)
{
  ospf_router_lsa_t *r = va_arg (*args, ospf_router_lsa_t *);
  u32 len = va_arg (*args, u32), indent = format_get_indent (s);
  u8 *p = (u8 *) r->links, *end = (u8 *) r + len;

  s = format (s, "flags%s%s%s%s links %u", r->flags.b ? " B" : "", r->flags.e ? " E" : "",
	      r->flags.v ? " V" : "", r->flags.nt ? " Nt" : "", clib_net_to_host_u16 (r->n_links));

  for (u32 i = 0; i < clib_net_to_host_u16 (r->n_links); i++)
    {
      ospf_router_link_t *l = (ospf_router_link_t *) p;

      if (p + sizeof (*l) > end)
	break;

      s = format_newline (s, indent);
      s =
	format (s, "%U id %U data %U metric %u", format_ospf_link_type, l->type, format_ip4_address,
		&l->link_id, format_ip4_address, &l->link_data, clib_net_to_host_u16 (l->metric));
      p += sizeof (*l) + l->n_tos * sizeof (ospf_tos_metric_t);
    }

  return s;
}

static u8 *
format_ospf_network_lsa (u8 *s, va_list *args)
{
  ospf_network_lsa_t *n = va_arg (*args, ospf_network_lsa_t *);
  u32 len = va_arg (*args, u32), n_routers;

  if (len < sizeof (*n))
    return format (s, "truncated");

  n_routers = (len - sizeof (*n)) / sizeof (ip4_address_t);
  s = format (s, "mask %U routers", format_ip4_address, &n->mask);
  for (u32 i = 0; i < n_routers; i++)
    s = format (s, " %U", format_ip4_address, &n->routers[i]);
  return s;
}

static u8 *
format_ospf_summary_lsa (u8 *s, va_list *args)
{
  ospf_summary_lsa_t *sl = va_arg (*args, ospf_summary_lsa_t *);
  u32 len = va_arg (*args, u32);

  if (len < sizeof (*sl))
    return format (s, "truncated");
  return format (s, "mask %U metric %u", format_ip4_address, &sl->mask,
		 clib_net_to_host_u32 (sl->metric) & OSPF_LS_INFINITY);
}

static u8 *
format_ospf_external_lsa (u8 *s, va_list *args)
{
  ospf_external_lsa_t *x = va_arg (*args, ospf_external_lsa_t *);
  u32 len = va_arg (*args, u32), metric;

  if (len < sizeof (*x))
    return format (s, "truncated");
  metric = clib_net_to_host_u32 (x->metric);
  return format (s, "mask %U metric %u type %u forwarding-address %U tag %u", format_ip4_address,
		 &x->mask, metric & OSPF_LS_INFINITY, metric & OSPF_EXTERNAL_E_BIT ? 2 : 1,
		 format_ip4_address, &x->forwarding_address, clib_net_to_host_u32 (x->tag));
}

/* the TLVs of a grace-LSA, RFC 3623 appendix A */
static u8 *
format_ospf_grace_lsa (u8 *s, va_list *args)
{
  ospf_lsa_header_t *h = va_arg (*args, ospf_lsa_header_t *);
  u32 len = va_arg (*args, u32);
  u8 *p = (u8 *) (h + 1), *end = (u8 *) h + len;
  char *sep = "";

  while (p + sizeof (ospf_tlv_t) <= end)
    {
      ospf_tlv_t *t = (ospf_tlv_t *) p;
      u16 tlen = clib_net_to_host_u16 (t->length);

      if (t->value + tlen > end)
	return format (s, "%struncated", sep);

      switch (clib_net_to_host_u16 (t->type))
	{
	case OSPF_GRACE_TLV_PERIOD:
	  if (tlen == sizeof (u32))
	    s = format (s, "%sgrace-period %u", sep, clib_net_to_host_u32 (*(u32u *) t->value));
	  break;

	case OSPF_GRACE_TLV_REASON:
	  if (tlen == 1)
	    s = format (s, "%sreason %U", sep, format_ospf_grace_reason, t->value[0]);
	  break;

	case OSPF_GRACE_TLV_IF_ADDR:
	  if (tlen == sizeof (ip4_address_t))
	    s = format (s, "%sinterface-address %U", sep, format_ip4_address, t->value);
	  break;

	default:
	  s = format (s, "%stlv %u length %u", sep, clib_net_to_host_u16 (t->type), tlen);
	}

      sep = " ";
      p = t->value + round_pow2 (tlen, 4);
    }

  return s;
}

/* the link state id of an opaque LSA is its opaque type and opaque id */
static u8 *
format_ospf_opaque_lsa (u8 *s, va_list *args)
{
  ospf_lsa_header_t *h = va_arg (*args, ospf_lsa_header_t *);
  u32 len = va_arg (*args, u32), id = clib_net_to_host_u32 (h->ls_id.as_u32);
  u32 opaque_id = id & pow2_mask (OSPF_OPAQUE_TYPE_SHIFT);

  s = format (s, "opaque-type %u opaque-id %u ", id >> OSPF_OPAQUE_TYPE_SHIFT, opaque_id);

  if (ospf_lsa_is_grace (h))
    return format (s, "%U", format_ospf_grace_lsa, h, len);
  return format (s, "%U", format_hex_bytes, (u8 *) (h + 1), (int) (len - sizeof (*h)));
}

u8 *
format_ospf_nssa_translate (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(f, n) [OSPF_NSSA_TRANSLATE_##f] = n,
    foreach_ospf_nssa_translate
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

u8 *
format_ospf_path_type (u8 *s, va_list *args)
{
  static char *names[] = {
#define _(f, n) [OSPF_PATH_##f] = n,
    foreach_ospf_path_type
#undef _
  };
  return format_ospf_name (s, va_arg (*args, u32), names, ARRAY_LEN (names));
}

/* the contents of the LSA, which go below its header */
u8 *
format_ospf_lsa_body (u8 *s, va_list *args)
{
  ospf_lsa_header_t *h = va_arg (*args, ospf_lsa_header_t *);
  u32 indent = format_get_indent (s), len = clib_net_to_host_u16 (h->length);

  s = format (s, "options %U checksum 0x%04x length %u", format_ospf_options, h->options.as_u8,
	      clib_net_to_host_u16 (h->checksum), len);
  s = format_newline (s, indent);

  switch (h->type)
    {
    case OSPF_LSA_ROUTER:
      return format (s, "%U", format_ospf_router_lsa, (ospf_router_lsa_t *) h, len);
    case OSPF_LSA_NETWORK:
      return format (s, "%U", format_ospf_network_lsa, (ospf_network_lsa_t *) h, len);
    case OSPF_LSA_SUMMARY:
    case OSPF_LSA_ASBR_SUMMARY:
      return format (s, "%U", format_ospf_summary_lsa, (ospf_summary_lsa_t *) h, len);
    case OSPF_LSA_EXTERNAL:
    case OSPF_LSA_NSSA:
      return format (s, "%U", format_ospf_external_lsa, (ospf_external_lsa_t *) h, len);
    case OSPF_LSA_OPAQUE_LINK:
    case OSPF_LSA_OPAQUE_AREA:
    case OSPF_LSA_OPAQUE_AS:
      return format (s, "%U", format_ospf_opaque_lsa, h, len);
    default:
      return format (s, "%U", format_hex_bytes, (u8 *) (h + 1), (int) (len - sizeof (*h)));
    }
}

/* the header of the LSA as a heading, its contents below it */
void
format_styled_ospf_lsa (styled_text_t *st, va_list *args)
{
  ospf_lsa_header_t *h = va_arg (*args, ospf_lsa_header_t *);

  styled_text_add_role (st, ST_R_HEADING, "%U\n", format_ospf_lsa_header, h);
  styled_text_add (st, "  %U\n", format_ospf_lsa_body, h);
}
