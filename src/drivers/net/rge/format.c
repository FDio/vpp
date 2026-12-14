/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/dev/dev.h>
#include <rge.h>

static u8 *
_format_rge_reg (u8 *s, u32 offset, u32 val, int no_zero)
{
  u32 indent = format_get_indent (s);
  u32 rv = 0, f, v;
  u8 *s2 = 0;
  int line = 0;

#define _(o, rn, w, m)                                                                             \
  if (offset == o)                                                                                 \
    {                                                                                              \
      if (line++)                                                                                  \
	s = format_newline (s, indent);                                                            \
      vec_reset_length (s2);                                                                       \
      s2 = format (s2, "[0x%04x] %s:", o, #rn);                                                    \
      rv = val;                                                                                    \
      s = format (s, "%-32v = 0x%08x", s2, rv);                                                    \
      f = 0;                                                                                       \
      m                                                                                            \
    }

#define __(l, fn)                                                                                  \
  v = (rv >> f) & pow2_mask (l);                                                                   \
  if (v || (!no_zero && #fn[0] != '_'))                                                            \
    {                                                                                              \
      vec_reset_length (s2);                                                                       \
      s = format_newline (s, indent + 2);                                                          \
      s2 = format (s2, "[%2u:%2u] %s", f + l - 1, f, #fn);                                         \
      s = format (s, "%-30v = ", s2);                                                              \
      if (l < 3)                                                                                   \
	s = format (s, "%u", v);                                                                   \
      else if (l <= 8)                                                                             \
	s = format (s, "0x%02x (%u)", v, v);                                                       \
      else if (l <= 16)                                                                            \
	s = format (s, "0x%04x", v);                                                               \
      else                                                                                         \
	s = format (s, "0x%08x", v);                                                               \
    }                                                                                              \
  f += l;

  foreach_rge_reg;
#undef _
#undef __

  vec_free (s2);

  return s;
}

u8 *
format_rge_reg_read (u8 *s, va_list *args)
{
  u32 offset = va_arg (*args, u32);
  u32 val = va_arg (*args, u32);
  return _format_rge_reg (s, offset, val, 0);
}

u8 *
format_rge_reg_write (u8 *s, va_list *args)
{
  u32 offset = va_arg (*args, u32);
  u32 val = va_arg (*args, u32);
  return _format_rge_reg (s, offset, val, 1);
}

void
styled_format_rge_dev_info (styled_text_t *st, va_list *args)
{
  vnet_dev_format_args_t __clib_unused *a = va_arg (*args, vnet_dev_format_args_t *);
  vnet_dev_t *dev = va_arg (*args, vnet_dev_t *);
  rge_device_t *rd = rge_get_device (dev);

  styled_text_add_marked (st, ST_R_VALUE, "Chip %{%s%}, IC version %{%u%}",
			  rge_chip_info[rd->chip].name, rd->ic_ver);
  if (rd->fw_version)
    styled_text_add_marked (st, ST_R_VALUE, ", PHY firmware %{%v%}", rd->fw_version);
  else
    styled_text_add_marked (st, ST_R_VALUE, ", PHY firmware %{not loaded%}");
}

void
styled_format_rge_port_status (styled_text_t *st, va_list *args)
{
  vnet_dev_format_args_t __clib_unused *a = va_arg (*args, vnet_dev_format_args_t *);
  vnet_dev_port_t *port = va_arg (*args, vnet_dev_port_t *);
  rge_reg_phy_status_t ps = { .as_u32 = rge_reg_rd16 (port->dev, RGE_REG_PHY_STATUS) };

  if (ps.link_up)
    styled_text_add_marked (st, ST_R_VALUE,
			    "Link %{up%}, speed %{%U%}, duplex %{%s%}, flow control rx %{%s%} "
			    "tx %{%s%}",
			    format_vnet_hw_interface_link_speed, port->speed,
			    ps.full_duplex ? "full" : "half", ps.rx_flow_ctrl ? "on" : "off",
			    ps.tx_flow_ctrl ? "on" : "off");
  else
    styled_text_add_marked (st, ST_R_VALUE, "Link %{down%}");
}

u8 *
format_rge_rx_desc (u8 *s, va_list *args)
{
  const rge_rx_desc_t *d = va_arg (*args, const rge_rx_desc_t *);
  int v4 = va_arg (*args, int);
  rge_rx_status_t st = rge_rx_desc_status (d, v4);
  u32 indent = format_get_indent (s);

#define _(b) ((b) ? '+' : '-')
  s = format (s, "len %u ipv4%c ipv6%c vlan%c tag 0x%04x", st.v1.len, _ (st.v1.ipv4),
	      _ (st.v1.ipv6), _ (st.v1.vlan_present), st.v1.vlan_tag);
  if (v4)
    s = format (s, " rss_hash 0x%08x rss_info 0x%08x", d->v4_wb.rss_hash, d->v4_wb.rss_info);
  s = format_newline (s, indent);
  s = format (s, "flags: own%c eor%c fs%c ls%c", _ (st.v1.own), _ (st.v1.eor), _ (st.v1.fs),
	      _ (st.v1.ls));
  if (v4)
    s = format (s,
		" rx_err%c crc_err%c runt%c tcp%c udp%c ip_cksum_err%c tcp_cksum_err%c "
		"udp_cksum_err%c",
		_ (st.v4.rx_err), _ (st.v4.crc_err), _ (st.v4.runt), _ (st.v4.is_tcp),
		_ (st.v4.is_udp), _ (st.v4.ip_cksum_err), _ (st.v4.tcp_cksum_err),
		_ (st.v4.udp_cksum_err));
  else
    s = format (s,
		" rx_err%c crc_err%c runt%c rwt%c proto %u ip_cksum_err%c tcp_cksum_err%c "
		"udp_cksum_err%c",
		_ (st.v1.rx_err), _ (st.v1.crc_err), _ (st.v1.runt), _ (st.v1.rwt), st.v1.proto,
		_ (st.v1.ip_cksum_err), _ (st.v1.tcp_cksum_err), _ (st.v1.udp_cksum_err));
#undef _

  return s;
}

u8 *
format_rge_rx_trace (u8 *s, va_list *args)
{
  vlib_main_t *vm = va_arg (*args, vlib_main_t *);
  vlib_node_t *node = va_arg (*args, vlib_node_t *);
  rge_rx_trace_t *t = va_arg (*args, rge_rx_trace_t *);
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, t->hw_if_index);
  u32 indent = format_get_indent (s);

  s =
    format (s, "rge: %v (%u) qid %u next-node %U buffer %u", hi->name, t->hw_if_index, t->queue_id,
	    format_vlib_next_node_name, vm, node->index, t->next_index, t->buffer_index);
  s = format_newline (s, indent + 2);
  s = format (s, "packet length %u (including FCS) descriptors %u", t->packet_length, t->n_desc);

  for (u32 i = 0; i < t->n_desc; i++)
    {
      s = format_newline (s, indent + 2);
      s = format (s, "descriptor %u: %U", i, format_rge_rx_desc, &t->desc[i], t->desc_v4);
    }

  return s;
}

u8 *
format_rge_tx_desc (u8 *s, va_list *args)
{
  const rge_tx_desc_t *d = va_arg (*args, const rge_tx_desc_t *);
  u32 indent = format_get_indent (s);

#define _(b) ((b) ? '+' : '-')
  s = format (s, "addr 0x%016llx len %u", d->addr, d->opts1.len);
  s = format_newline (s, indent);
  s = format (s, "flags: own%c eor%c fs%c ls%c", _ (d->opts1.own), _ (d->opts1.eor),
	      _ (d->opts1.fs), _ (d->opts1.ls));
  if (d->opts1.gso_ipv4 || d->opts1.gso_ipv6)
    s = format (s, " gso_ipv4%c gso_ipv6%c l4_offset %u mss %u", _ (d->opts1.gso_ipv4),
		_ (d->opts1.gso_ipv6), d->opts1.gso_l4_offset, d->opts2.mss);
  else
    s = format (s, " ip_cksum%c tcp_cksum%c udp_cksum%c ipv6%c l4_offset %u", _ (d->opts2.ip_cksum),
		_ (d->opts2.tcp_cksum), _ (d->opts2.udp_cksum), _ (d->opts2.ipv6),
		d->opts2.l4_offset);
#undef _

  return s;
}

u8 *
format_rge_tx_trace (u8 *s, va_list *args)
{
  vlib_main_t *vm = va_arg (*args, vlib_main_t *);
  vlib_node_t *node __clib_unused = va_arg (*args, vlib_node_t *);
  rge_tx_trace_t *t = va_arg (*args, rge_tx_trace_t *);
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hi = vnet_get_hw_interface (vnm, t->hw_if_index);
  u32 indent = format_get_indent (s);

  s = format (s, "rge-tx: %v (%u) qid %u buffer %u", hi->name, t->hw_if_index, t->queue_id,
	      t->buffer_index);
  s = format_newline (s, indent + 2);
  if (t->n_desc == 0)
    s = format (s, "dropped (%s)", vm->error_main.counters_heap[t->error].name);
  else
    s = format (s, "descriptors %u", t->n_desc);

  for (u32 i = 0; i < t->n_desc; i++)
    {
      s = format_newline (s, indent + 2);
      s = format (s, "descriptor %u: %U", i, format_rge_tx_desc, &t->desc[i]);
    }

  return s;
}
