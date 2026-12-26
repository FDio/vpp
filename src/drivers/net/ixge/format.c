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

enum
{
  IXGE_NVM_PBA_0 = 0x15,
  IXGE_NVM_PBA_1 = 0x16,
  IXGE_NVM_OROM_PTR = 0x17,
  IXGE_NVM_ETRACK_LO = 0x2d,
  IXGE_NVM_ETRACK_HI = 0x2e,
  /* in the option ROM block */
  IXGE_NVM_OROM_BLK_LO = 0x83,
  IXGE_NVM_OROM_BLK_HI = 0x84,
};

#define IXGE_NVM_PBA_PTR_GUARD	 0xfafa
#define IXGE_NVM_ETRACK_HI_FIRST 0x8000
#define IXGE_NVM_PBA_MAX_WORDS	 16

static void
styled_format_ixge_nvm_version (styled_text_t *st, vlib_main_t *vm, vnet_dev_t *dev)
{
  u16 lo, hi, ptr;

  if (ixge_nvm_read (vm, dev, IXGE_NVM_ETRACK_LO, &lo) ||
      ixge_nvm_read (vm, dev, IXGE_NVM_ETRACK_HI, &hi))
    return;

  /* bit 15 of the high word tells the word order */
  styled_text_add_marked (st, ST_R_VALUE, "NVM ETrack ID %{0x%08x%}",
			  hi & IXGE_NVM_ETRACK_HI_FIRST ? hi << 16 | lo : lo << 16 | hi);

  if (ixge_nvm_read (vm, dev, IXGE_NVM_OROM_PTR, &ptr) || ptr == 0 || ptr == 0xffff ||
      ixge_nvm_read (vm, dev, ptr + IXGE_NVM_OROM_BLK_LO, &lo) ||
      ixge_nvm_read (vm, dev, ptr + IXGE_NVM_OROM_BLK_HI, &hi) || (lo | hi) == 0 || lo == 0xffff ||
      hi == 0xffff)
    return;

  styled_text_add_marked (st, ST_R_VALUE, ", option ROM %{%u.%u.%u%}", lo >> 8,
			  (u16) (lo << 8 | hi >> 8), hi & 0xff);
}

static void
styled_format_ixge_nvm_pba (styled_text_t *st, vlib_main_t *vm, vnet_dev_t *dev)
{
  u16 w, ptr, len;
  u8 *pba = 0;

  if (ixge_nvm_read (vm, dev, IXGE_NVM_PBA_0, &w) || ixge_nvm_read (vm, dev, IXGE_NVM_PBA_1, &ptr))
    return;

  /* legacy format keeps the number in the two words, otherwise the second
   * word points to a string whose first word is its length in words */
  if (w != IXGE_NVM_PBA_PTR_GUARD)
    pba = format (0, "%04X%02X-0%02X", w, ptr >> 8, ptr & 0xff);
  else if (ixge_nvm_read (vm, dev, ptr, &len) == VNET_DEV_OK && len >= 2 &&
	   len <= IXGE_NVM_PBA_MAX_WORDS)
    for (u16 i = 1; i < len; i++)
      {
	if (ixge_nvm_read (vm, dev, ptr + i, &w))
	  {
	    vec_free (pba);
	    return;
	  }

	vec_add1 (pba, w >> 8);
	vec_add1 (pba, w & 0xff);
      }

  if (pba)
    styled_text_add_marked (st, ST_R_VALUE, ", PBA %{%v%}", pba);
  vec_free (pba);
}

void
styled_format_ixge_dev_info (styled_text_t *st, va_list *args)
{
  vnet_dev_format_args_t __clib_unused *a = va_arg (*args, vnet_dev_format_args_t *);
  vnet_dev_t *dev = va_arg (*args, vnet_dev_t *);
  ixge_device_t *id = vnet_dev_get_data (dev);
  vlib_main_t *vm = vlib_get_main ();
  u32 phy_id;

  styled_format_ixge_nvm_version (st, vm, dev);
  styled_format_ixge_nvm_pba (st, vm, dev);

  if (id->config.link == &ixge_phy_link_ops && ixge_phy_read_id (vm, dev, &phy_id) == VNET_DEV_OK)
    styled_text_add_marked (st, ST_R_VALUE, "\nPHY id %{0x%08x%}", phy_id);
}

static void
styled_format_ixge_phy_status (styled_text_t *st, vnet_dev_port_t *port)
{
  ixge_phy_status_t ps;

  if (ixge_phy_read_status (vlib_get_main (), port->dev, &ps))
    return;

  /* a powered down PHY keeps the last autonegotiation result */
  if (ps.low_power)
    {
      styled_text_add_marked (st, ST_R_VALUE, "PHY %{low power%}");
      return;
    }

  /* master/slave resolution and receiver state of a 10GBASE-T link */
  if (ps.an.an_complete && port->link_up && ps.mg.lp_10gbt)
    styled_text_add_marked (st, ST_R_VALUE,
			    "PHY %{%s%}, local receiver %{%s%}, remote receiver %{%s%}%s",
			    ps.mg.master ? "master" : "slave", ps.mg.local_rx_ok ? "ok" : "not ok",
			    ps.mg.remote_rx_ok ? "ok" : "not ok",
			    ps.mg.ms_config_fault ? ", master/slave configuration fault" : "");
}

static void
styled_format_ixge_mac_link_mode (styled_text_t *st, vnet_dev_t *dev)
{
  static const char *link_modes[] = {
    "1G without autonegotiation",	"10G without autonegotiation",
    "1G with autonegotiation",		"10G serial",
    "KX4/KX/KR autonegotiation",	"SGMII 1G/100M",
    "KX4/KX/KR and 1G autonegotiation", "KX4/KX/KR and SGMII",
  };
  static const char *serial_pma_pmd[] = { "KR", "XFI", "SFI", "unknown" };
  ixge_reg_autoc_t autoc;
  ixge_reg_autoc2_t autoc2;
  ixge_reg_links_t links;

  ixge_reg_rd (dev, IXGE_REG_AUTOC, &autoc.as_u32);
  ixge_reg_rd (dev, IXGE_REG_AUTOC2, &autoc2.as_u32);
  ixge_reg_rd (dev, IXGE_REG_LINKS, &links.as_u32);

  styled_text_add_marked (st, ST_R_VALUE, "MAC link mode %{%s%}", link_modes[autoc.link_mode]);

  if (autoc.link_mode == 3)
    styled_text_add_marked (st, ST_R_VALUE, " %{%s%}", serial_pma_pmd[autoc2.serial_pma_pmd_10g]);

  if (autoc.link_mode >= 4)
    styled_text_add_marked (st, ST_R_VALUE, ", backplane autonegotiation %{%s%}",
			    links.kx_an_completed ? "complete" : "not complete");
}

void
styled_format_ixge_port_status (styled_text_t *st, va_list *args)
{
  vnet_dev_format_args_t __clib_unused *a = va_arg (*args, vnet_dev_format_args_t *);
  vnet_dev_port_t *port = va_arg (*args, vnet_dev_port_t *);
  ixge_device_t *id = vnet_dev_get_data (port->dev);

  /* the X550 MAC is wired to its internal PHY, the PHY has the details */
  if (id->config.link == &ixge_phy_link_ops)
    styled_format_ixge_phy_status (st, port);
  else
    styled_format_ixge_mac_link_mode (st, port->dev);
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
