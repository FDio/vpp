/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025-2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dev/dev.h>
#include <ixge.h>

typedef struct
{
  u8 n_bits;
  char *name;
} ixge_reg_field_t;

#define __(n, f) { n, #f },
#define _(o, rn, m)                                                                                \
  static const ixge_reg_field_t ixge_reg_##rn##_fields[] = {                                       \
    m{ 0, 0 },                                                                                     \
  };
foreach_ixge_reg
#undef _
#undef __

  static const struct
{
  u32 offset;
  char *name;
  const ixge_reg_field_t *fields;
} ixge_regs[] = {
#define _(o, rn, m) { o, #rn, ixge_reg_##rn##_fields },
  foreach_ixge_reg
#undef _
};

u8 *
format_ixge_reg_read (u8 *s, va_list *args)
{
  u32 offset = va_arg (*args, u32);
  u32 val = va_arg (*args, u32);
  u32 indent = format_get_indent (s);

  FOREACH_ARRAY_ELT (r, ixge_regs)
    {
      u32 shift = 0;

      if (r->offset != offset)
	continue;

      s = format (s, "[0x%05x] %s = 0x%08x", offset, r->name, val);

      for (const ixge_reg_field_t *f = r->fields; f->n_bits; f++)
	{
	  if (f->name[0] != '_')
	    {
	      u32 v = (val >> shift) & pow2_mask (f->n_bits);

	      s = format_newline (s, indent + 2);
	      s = format (s, "[%2u:%2u] %s = 0x%x", shift + f->n_bits - 1, shift, f->name, v);
	    }

	  shift += f->n_bits;
	}

      return s;
    }

  return format (s, "[0x%05x] = 0x%08x", offset, val);
}

static u8 *
format_ixge_rss_type (u8 *s, va_list *args)
{
  static const char *rss_type_names[] = {
    [0x0] = "none",
    [0x1] = "HASH_TCP_IPV4",
    [0x2] = "HASH_IPV4",
    [0x3] = "HASH_TCP_IPV6",
    [0x4] = "HASH_IPV6_EX",
    [0x5] = "HASH_IPV6",
    [0x6] = "HASH_TCP_IPV6_EX",
    [0x7] = "HASH_UDP_IPV4",
    [0x8] = "HASH_UDP_IPV6",
    [0x9] = "HASH_UDP_IPV6_EX",
  };

  u32 rss_type = va_arg (*args, u32);

  if (rss_type < ARRAY_LEN (rss_type_names))
    return format (s, "%s", rss_type_names[rss_type]);

  return format (s, "0x%x", rss_type);
}

void
styled_format_ixge_port_status (styled_text_t *st, va_list *args)
{
  vnet_dev_format_args_t __clib_unused *a = va_arg (*args, vnet_dev_format_args_t *);
  vnet_dev_port_t *port = va_arg (*args, vnet_dev_port_t *);

  if (port->link_up)
    styled_text_add_marked (st, ST_R_VALUE, "Link %{up%}, speed %{%u Mbps%}, duplex %{full%}",
			    port->speed / 1000);
  else
    styled_text_add_marked (st, ST_R_VALUE, "Link %{down%}");
}

u8 *
format_ixge_rx_desc (u8 *s, va_list *args)
{
  const ixge_rx_desc_t *d = va_arg (*args, const ixge_rx_desc_t *);
  u32 indent = format_get_indent (s) + 2;

#define _(b) ((b) ? '+' : '-')

  s = format (s, "pkt_len %u vlan %u hdr_len %u sph%c rss_type %U rss_hash 0x%08x", d->pkt_len,
	      d->vlan_tag, d->hdr_len, _ (d->sph), format_ixge_rss_type, d->rss_type, d->rss_hash);
  s = format_newline (s, indent);
  s = format (s, "packet_type: ip4%c ip4e%c ip6%c ip6e%c tcp%c udp%c sctp%c nfs%c", _ (d->ipv4),
	      _ (d->ipv4e), _ (d->ipv6), _ (d->ipv6e), _ (d->tcp), _ (d->udp), _ (d->sctp),
	      _ (d->nfs));
  s = format (s, " esp%c ah%c linksec%c etqf%c tunnel%c", _ (d->esp), _ (d->ah), _ (d->linksec),
	      _ (d->etqf), _ (d->tunnel));
  s = format_newline (s, indent);
  s = format (s, "ext_status: dd%c eop%c", _ (d->dd), _ (d->eop));

  if (d->eop)
    {
      s = format (s, " flm%c vp%c udpcs%c l4i%c ipcs%c pif%c", _ (d->flm), _ (d->vp), _ (d->udpcs),
		  _ (d->l4i), _ (d->ipcs), _ (d->pif));
      s = format (s, " vext%c udpv%c llint%c tsip%c ts%c secp%c lb%c", _ (d->vext), _ (d->udpv),
		  _ (d->llint), _ (d->tsip), _ (d->ts), _ (d->secp), _ (d->lb));
      s = format_newline (s, indent);
      s = format (s, "ext_error: rxe%c l4e%c ipe%c", _ (d->rxe), _ (d->l4e), _ (d->ipe));
    }

#undef _

  return s;
}

u8 *
format_ixge_rx_trace (u8 *s, va_list *args)
{
  vlib_main_t *vm = va_arg (*args, vlib_main_t *);
  vlib_node_t *node = va_arg (*args, vlib_node_t *);
  ixge_rx_trace_t *t = va_arg (*args, ixge_rx_trace_t *);
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, t->hw_if_index);
  u32 indent = format_get_indent (s);

  s =
    format (s, "ixge: %v (%u) qid %u next-node %U buffer %u", hi->name, t->hw_if_index, t->queue_id,
	    format_vlib_next_node_name, vm, node->index, t->next_index, t->buffer_index);
  s = format_newline (s, indent + 2);
  s = format (s, "packet length %u descriptors %u", t->packet_length, t->n_desc);

  for (u32 i = 0; i < t->n_desc; i++)
    {
      s = format_newline (s, indent + 2);
      s = format (s, "descriptor %u: %U", i, format_ixge_rx_desc, &t->desc[i]);
    }

  return s;
}

u8 *
format_ixge_tx_desc (u8 *s, va_list *args)
{
  const ixge_tx_desc_t *d = va_arg (*args, const ixge_tx_desc_t *);
  u32 indent = format_get_indent (s) + 2;

#define _(b) ((b) ? '+' : '-')

  if (d->dtyp == 2)
    {
      ixge_tx_ctx_desc_t c = {
	.qwords = { d->qwords[0], d->qwords[1], },
      };

      return format (s, "context maclen %u iplen %u ipv4%c l4t %u l4len %u mss %u idx %u", c.maclen,
		     c.iplen, _ (c.ipv4), c.l4t, c.l4len, c.mss, c.idx);
    }

  s = format (s, "addr 0x%016llx dtalen %u paylen %u dtyp 0x%x popts 0x%x", d->addr, d->dtalen,
	      d->paylen, d->dtyp, d->popts);
  s = format_newline (s, indent);
  s = format (s, "flags: eop%c ifcs%c rs%c dext%c vle%c tse%c idx %u cc%c", _ (d->eop), _ (d->ifcs),
	      _ (d->rs), _ (d->dext), _ (d->vle), _ (d->tse), d->idx, _ (d->cc));

#undef _

  return s;
}

u8 *
format_ixge_tx_trace (u8 *s, va_list *args)
{
  vlib_main_t *vm = va_arg (*args, vlib_main_t *);
  vlib_node_t *node __clib_unused = va_arg (*args, vlib_node_t *);
  ixge_tx_trace_t *t = va_arg (*args, ixge_tx_trace_t *);
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, t->hw_if_index);
  u32 indent = format_get_indent (s);

  s = format (s, "ixge-tx: %v (%u) qid %u buffer %u", hi->name, t->hw_if_index, t->queue_id,
	      t->buffer_index);
  s = format_newline (s, indent + 2);
  if (t->n_desc == 0)
    s = format (s, "dropped (%s)", vm->error_main.counters_heap[t->error].name);
  else
    s = format (s, "descriptors %u", t->n_desc);

  for (u32 i = 0; i < t->n_desc; i++)
    {
      s = format_newline (s, indent + 2);
      s = format (s, "descriptor %u: %U", i, format_ixge_tx_desc, &t->desc[i]);
    }

  return s;
}

u8 *
format_ixge_receive_addr_table (u8 *s, va_list *args)
{
  vnet_dev_t *dev = va_arg (*args, vnet_dev_t *);
  u32 indent = format_get_indent (s);
  u32 n = 0;

  for (u32 i = 0; i < IXGE_N_RECEIVE_ADDR; i++)
    {
      ixge_receive_addr_t ra;

      ixge_reg_rd (dev, IXGE_REG_RAL (i), &ra.ral);
      ixge_reg_rd (dev, IXGE_REG_RAH (i), &ra.rah);

      if (ra.av == 0)
	continue;

      if (n++)
	s = format_newline (s, indent);
      s = format (s, "[%u] %U", i, format_ethernet_address, ra.hw_addr);
    }

  return s;
}
