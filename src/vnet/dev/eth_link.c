/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/dev/dev.h>
#include <vppinfra/format_table.h>

typedef struct
{
  char *name;
  u32 speed;
  u8 lanes;
  vnet_dev_eth_link_modulation_t modulation;
  vnet_dev_eth_link_media_t media;
} vnet_dev_eth_link_mode_desc_t;

static const vnet_dev_eth_link_mode_desc_t pmd_descs[VNET_DEV_ETH_LINK_N_PMD] = {
#define _(n, s, sp, l, m, md)                                                                      \
  [VNET_DEV_ETH_LINK_PMD_##n] = {                                                                  \
    .name = s,                                                                                     \
    .speed = sp,                                                                                   \
    .lanes = l,                                                                                    \
    .modulation = VNET_DEV_ETH_LINK_MODULATION_##m,                                                \
    .media = VNET_DEV_ETH_LINK_MEDIA_##md,                                                         \
  },
  foreach_vnet_dev_eth_link_pmd
#undef _
};

static const vnet_dev_eth_link_mode_desc_t el_if_descs[VNET_DEV_ETH_LINK_N_EL_IF] = {
#define _(n, s, sp, l, m)                                                                          \
  [VNET_DEV_ETH_LINK_EL_IF_##n] = {                                                                \
    .name = s,                                                                                     \
    .speed = sp,                                                                                   \
    .lanes = l,                                                                                    \
    .modulation = VNET_DEV_ETH_LINK_MODULATION_##m,                                                \
  },
  foreach_vnet_dev_eth_link_el_if
#undef _
};

static char *media_names[] = { [VNET_DEV_ETH_LINK_MEDIA_UNKNOWN] = "unknown media",
#define _(n, s) [VNET_DEV_ETH_LINK_MEDIA_##n] = s,
			       foreach_vnet_dev_eth_link_media
#undef _
};

static char *modulation_names[] = { [VNET_DEV_ETH_LINK_MODULATION_UNKNOWN] = "unknown modulation",
#define _(n, s) [VNET_DEV_ETH_LINK_MODULATION_##n] = s,
				    foreach_vnet_dev_eth_link_modulation
#undef _
};

vnet_dev_eth_link_modulation_t
vnet_dev_eth_link_pmd_modulation (vnet_dev_eth_link_pmd_t pmd)
{
  if (pmd >= VNET_DEV_ETH_LINK_N_PMD)
    return VNET_DEV_ETH_LINK_MODULATION_UNKNOWN;
  return pmd_descs[pmd].modulation;
}

/* the only PMD of the set with this speed and one of the media in the mask
 * of (1 << media), a mask of 0 takes any media */
vnet_dev_eth_link_pmd_t
vnet_dev_eth_link_pmd_find (u128 pmds, u32 speed_mbps, u32 media_mask)
{
  vnet_dev_eth_link_pmd_t found = VNET_DEV_ETH_LINK_PMD_UNKNOWN;

  for (u32 i = 1; i < VNET_DEV_ETH_LINK_N_PMD; i++)
    {
      if ((pmds & ((u128) 1 << i)) == 0 || pmd_descs[i].speed != speed_mbps)
	continue;
      if (media_mask && (media_mask & (1 << pmd_descs[i].media)) == 0)
	continue;
      if (found)
	return VNET_DEV_ETH_LINK_PMD_UNKNOWN;
      found = i;
    }

  return found;
}

u8 *
format_vnet_dev_eth_link_pmd (u8 *s, va_list *args)
{
  u32 pmd = va_arg (*args, u32);

  if (pmd == VNET_DEV_ETH_LINK_PMD_UNKNOWN || pmd >= VNET_DEV_ETH_LINK_N_PMD)
    return format (s, "unknown");

  return format (s, "%s", pmd_descs[pmd].name);
}

u8 *
format_vnet_dev_eth_link_el_if (u8 *s, va_list *args)
{
  u32 ei = va_arg (*args, u32);

  if (ei == VNET_DEV_ETH_LINK_EL_IF_UNKNOWN || ei >= VNET_DEV_ETH_LINK_N_EL_IF)
    return format (s, "unknown");

  return format (s, "%s", el_if_descs[ei].name);
}

/* lanes are shown only for multi-lane modes, with the speed of one lane */
static void
styled_add_link_mode_desc (styled_text_t *st, const vnet_dev_eth_link_mode_desc_t *d)
{
  if (d->media)
    styled_text_add (st, ", %s", media_names[d->media]);

  if (d->lanes > 1)
    styled_text_add (st, ", %u lanes of %U %s", d->lanes, format_vnet_hw_interface_link_speed,
		     d->speed * 1000 / d->lanes, modulation_names[d->modulation]);
}

static void
styled_add_el_ifs (styled_text_t *st, char *title, u64 set)
{
  styled_text_add (st, "%s:\n ", title);

  for (u32 i = 1; i < VNET_DEV_ETH_LINK_N_EL_IF; i++)
    if (set & (1ULL << i))
      styled_text_add_marked (st, ST_R_VALUE, " %{%s%}", el_if_descs[i].name);
}

static void
styled_add_link_fec (styled_text_t *st, vnet_dev_eth_link_fec_t fec)
{
  if (fec.as_u8 == 0)
    styled_text_add_marked (st, ST_R_VALUE, " %{none%}");
  if (fec.base_r)
    styled_text_add_marked (st, ST_R_VALUE, " %{BASE-R%}");
  if (fec.rs_528)
    styled_text_add_marked (st, ST_R_VALUE, " %{RS-528%}");
  if (fec.rs_544)
    styled_text_add_marked (st, ST_R_VALUE, " %{RS-544%}");
  if (fec.rs_272)
    styled_text_add_marked (st, ST_R_VALUE, " %{RS-272%}");
}

static void
styled_add_link_pause (styled_text_t *st, vnet_dev_eth_link_pause_t pause)
{
  if (pause.as_u8 == 0)
    styled_text_add_marked (st, ST_R_VALUE, " %{none%}");
  if (pause.symmetric)
    styled_text_add_marked (st, ST_R_VALUE, " %{symmetric%}");
  if (pause.asymmetric)
    styled_text_add_marked (st, ST_R_VALUE, " %{asymmetric%}");
}

static void
styled_format_vnet_dev_eth_link_info (styled_text_t *st, vnet_dev_eth_link_info_t *li)
{
  styled_text_add (st, "PMD ");
  if (li->pmd_active)
    {
      styled_text_add_marked (st, ST_R_VALUE, "%{%s%}", pmd_descs[li->pmd_active].name);
      styled_add_link_mode_desc (st, pmd_descs + li->pmd_active);
      if (li->half_duplex)
	styled_text_add_marked (st, ST_R_VALUE, ", %{half duplex%}");
    }
  else
    styled_text_add_marked (st, ST_R_VALUE, "%{unknown%}");

  if (li->el_if_active)
    {
      const vnet_dev_eth_link_mode_desc_t *d = el_if_descs + li->el_if_active;

      styled_text_add_marked (st, ST_R_VALUE, "\nElectrical interface %{%s%}", d->name);
      styled_add_link_mode_desc (st, d);
    }

  if (li->autoneg_known)
    {
      styled_text_add (st, "\nAutonegotiation ");
      if (li->autoneg_enabled == 0)
	styled_text_add_marked (st, ST_R_VALUE, "%{disabled%}");
      else
	styled_text_add_marked (st, ST_R_VALUE, "%{%s%}, link partner %{%s%}",
				li->autoneg_complete ? "complete" : "not complete",
				li->autoneg_partner_capable ? "capable" : "not capable");
    }

  if (li->fec_active_known)
    {
      styled_text_add (st, "\nFEC");
      styled_add_link_fec (st, li->fec_active);
    }

  if (li->pause_advertised_known || li->pause_partner_known || li->pause_resolved_known)
    {
      char *sep = " ";

      styled_text_add (st, "\nPause");
      if (li->pause_resolved_known)
	{
	  styled_text_add_marked (st, ST_R_VALUE, " RX %{%s%} TX %{%s%}",
				  li->pause_rx ? "on" : "off", li->pause_tx ? "on" : "off");
	  sep = ", ";
	}
      if (li->pause_advertised_known)
	{
	  styled_text_add (st, "%sadvertised", sep);
	  styled_add_link_pause (st, li->pause_advertised);
	  sep = ", ";
	}
      if (li->pause_partner_known)
	{
	  styled_text_add (st, "%slink partner", sep);
	  styled_add_link_pause (st, li->pause_partner);
	}
    }

  if (li->module_known)
    {
      styled_text_add_marked (st, ST_R_VALUE, "\nModule %{%s%}",
			      li->module_present ? "present" : "not present");
      if (li->module_present && li->module_qualified_known)
	styled_text_add_marked (st, ST_R_VALUE, ", %{%s%}",
				li->module_qualified ? "qualified" : "not qualified");
    }

  if (li->faults_known && (li->fault_tx || li->fault_rx || li->fault_remote))
    {
      styled_text_add (st, "\nFaults");
      if (li->fault_tx)
	styled_text_add_marked (st, ST_R_ERROR, " %{TX%}");
      if (li->fault_rx)
	styled_text_add_marked (st, ST_R_ERROR, " %{RX%}");
      if (li->fault_remote)
	styled_text_add_marked (st, ST_R_ERROR, " %{remote%}");
    }
}

/* the supported sets given at port add, unless the driver reported them */
static void
vnet_dev_port_eth_link_info_set_supported (vnet_dev_port_t *port, vnet_dev_eth_link_info_t *li)
{
  vnet_dev_port_attr_t *attr = &port->attr;

  if (attr->pmd_supported && li->pmd_supported_known == 0)
    {
      li->pmd_supported = attr->pmd_supported;
      li->pmd_supported_half_duplex = attr->pmd_supported_half_duplex;
      li->pmd_supported_known = 1;
    }

  if (attr->el_if_supported && li->el_if_supported_known == 0)
    {
      li->el_if_supported = attr->el_if_supported;
      li->el_if_supported_known = 1;
    }
}

static vnet_dev_rv_t
vnet_dev_port_eth_link_info_op (vlib_main_t *vm, vnet_dev_port_t *port, void *p)
{
  vnet_dev_eth_link_info_t *li = p;
  vnet_dev_rv_t rv = VNET_DEV_OK;

  if (port->port_ops.get_eth_link_info)
    rv = port->port_ops.get_eth_link_info (vm, port, li);
  if (rv == VNET_DEV_OK)
    vnet_dev_port_eth_link_info_set_supported (port, li);
  return rv;
}

/* runs in the device process, the driver op reads the hardware */
void
styled_format_vnet_dev_port_eth_link_info (styled_text_t *st, va_list *args)
{
  vnet_dev_format_args_t *a __clib_unused = va_arg (*args, vnet_dev_format_args_t *);
  vnet_dev_port_t *port = va_arg (*args, vnet_dev_port_t *);
  vnet_dev_eth_link_info_t li = {};
  vnet_dev_rv_t rv;

  rv = vnet_dev_port_eth_link_info_op (vlib_get_main (), port, &li);
  if (rv != VNET_DEV_OK)
    {
      styled_text_add_marked (st, ST_R_ERROR, "%{not available: %U%}", format_vnet_dev_rv, rv);
      return;
    }

  styled_format_vnet_dev_eth_link_info (st, &li);
}

/* one row of a capabilities table, a cell for each of supported, advertised
 * and link partner */
typedef struct
{
  char *name;
  u8 half_duplex;
  u8 set[3];
} vnet_dev_eth_link_caps_row_t;

static void
styled_add_caps_table (styled_text_t *st, char *title, char *what, const u8 known[3],
		       vnet_dev_eth_link_caps_row_t *rows, u32 n_rows)
{
  static char *col_names[3] = { "Supported", "Advertised", "Link Partner" };
  char *hdr[4] = { what };
  u32 cols[3], n_cols = 0, row = 0;
  table_t t = {};

  for (u32 c = 0; c < 3; c++)
    if (known[c])
      {
	cols[n_cols] = c;
	hdr[++n_cols] = col_names[c];
      }

  /* format_table names the leading columns header rows */
  t.n_header_rows = 1;
  table_add_hdr_row (&t, n_cols + 1, hdr[0], hdr[1], hdr[2], hdr[3]);

  for (u32 i = 0; i < n_rows; i++)
    {
      u8 any = 0;

      for (u32 c = 0; c < n_cols; c++)
	any |= rows[i].set[cols[c]];

      if (any == 0)
	continue;

      table_format_cell (&t, row, -1, "%s%s", rows[i].name, rows[i].half_duplex ? " (HD)" : "");
      for (u32 c = 0; c < n_cols; c++)
	table_format_cell (&t, row, c, "%s", rows[i].set[cols[c]] ? "yes" : "-");
      row++;
    }

  if (row)
    styled_text_add (st, "%s%s:\n  %T", vec_len (st->string) ? "\n" : "", title,
		     format_styled_table, &t);

  table_free (&t);
}

static void
styled_add_pmd_caps (styled_text_t *st, vnet_dev_eth_link_info_t *li)
{
  const u8 known[3] = { li->pmd_supported_known, li->pmd_advertised_known, li->pmd_partner_known };
  u128 full[3] = { li->pmd_supported, li->pmd_advertised, li->pmd_partner };
  u128 half[3] = { li->pmd_supported_half_duplex, li->pmd_advertised_half_duplex,
		   li->pmd_partner_half_duplex };
  vnet_dev_eth_link_caps_row_t rows[2 * VNET_DEV_ETH_LINK_N_PMD];
  u32 n_rows = 0;

  /* a row for each PMD in full duplex, then one for it in half duplex */
  for (u32 i = 1; i < VNET_DEV_ETH_LINK_N_PMD; i++)
    for (u32 h = 0; h < 2; h++)
      {
	vnet_dev_eth_link_caps_row_t *r = rows + n_rows++;
	u128 bit = (u128) 1 << i;

	*r = (vnet_dev_eth_link_caps_row_t) { .name = pmd_descs[i].name, .half_duplex = h };
	for (u32 c = 0; c < 3; c++)
	  r->set[c] = ((h ? half[c] : full[c]) & bit) != 0;
      }

  styled_add_caps_table (st, "Physical Medium Dependent (PMD)", "PMD", known, rows, n_rows);
}

static void
styled_add_fec_caps (styled_text_t *st, vnet_dev_eth_link_info_t *li)
{
  const u8 known[3] = { li->fec_supported_known, li->fec_advertised_known, li->fec_partner_known };
  vnet_dev_eth_link_fec_t fec[3] = { li->fec_supported, li->fec_advertised, li->fec_partner };
  vnet_dev_eth_link_caps_row_t rows[] = {
    { .name = "BASE-R" },
    { .name = "RS-528" },
    { .name = "RS-544" },
    { .name = "RS-272" },
  };

  for (u32 c = 0; c < 3; c++)
    {
      rows[0].set[c] = fec[c].base_r;
      rows[1].set[c] = fec[c].rs_528;
      rows[2].set[c] = fec[c].rs_544;
      rows[3].set[c] = fec[c].rs_272;
    }

  styled_add_caps_table (st, "Forward Error Correction (FEC)", "FEC", known, rows,
			 ARRAY_LEN (rows));
}

void
styled_format_vnet_dev_port_eth_link_caps (styled_text_t *st, va_list *args)
{
  vnet_dev_format_args_t *a __clib_unused = va_arg (*args, vnet_dev_format_args_t *);
  vnet_dev_port_t *port = va_arg (*args, vnet_dev_port_t *);
  vnet_dev_eth_link_info_t li = {};
  vnet_dev_rv_t rv;

  rv = vnet_dev_port_eth_link_info_op (vlib_get_main (), port, &li);
  if (rv != VNET_DEV_OK)
    {
      styled_text_add_marked (st, ST_R_ERROR, "%{not available: %U%}", format_vnet_dev_rv, rv);
      return;
    }

  if (li.el_if_supported_known && li.el_if_supported)
    styled_add_el_ifs (st, "Supported Electrical Interface", li.el_if_supported);

  styled_add_pmd_caps (st, &li);
  styled_add_fec_caps (st, &li);
}

int
vnet_dev_port_has_eth_link_info (vnet_dev_port_t *port)
{
  return port->attr.type == VNET_DEV_PORT_TYPE_ETHERNET &&
	 (port->port_ops.get_eth_link_info || port->attr.pmd_supported ||
	  port->attr.el_if_supported);
}

vnet_dev_rv_t
vnet_dev_port_get_eth_link_info (vlib_main_t *vm, vnet_dev_port_t *port,
				 vnet_dev_eth_link_info_t *li)
{
  if (!vnet_dev_port_has_eth_link_info (port))
    return VNET_DEV_ERR_NOT_SUPPORTED;

  *li = (vnet_dev_eth_link_info_t) {};
  return vnet_dev_process_call_port_op_with_ptr (vm, port, vnet_dev_port_eth_link_info_op, li);
}
