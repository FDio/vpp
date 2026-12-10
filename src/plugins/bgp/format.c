/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <bgp/bgp.h>

u8 *
format_bgp_state (u8 *s, va_list *args)
{
  int state = va_arg (*args, int);
  static const char *names[] = {
#define _(f, n) [BGP_STATE_##f] = n,
    foreach_bgp_state
#undef _
  };

  if (state < BGP_N_STATES)
    return format (s, "%s", names[state]);
  return format (s, "unknown %d", state);
}

u8 *
format_bgp_afs (u8 *s, va_list *args)
{
  int afs = va_arg (*args, int);
  static const char *names[] = {
#define _(f, n, afi, safi) [BGP_AF_##f] = n,
    foreach_bgp_af
#undef _
  };
  char *sep = "";

  if (afs == 0)
    return format (s, "-");

  for (int af = 0; af < BGP_N_AFS; af++)
    if (afs & 1 << af)
      {
	s = format (s, "%s%s", sep, names[af]);
	sep = " ";
      }

  return s;
}

u8 *
format_bgp_error (u8 *s, va_list *args)
{
  int err = va_arg (*args, int);

  switch (err)
    {
#define _(c, sc, f, n)                                                                             \
  case BGP_ERR_##f:                                                                                \
    return format (s, "%s (%u/%u)", n, c, sc);
      foreach_bgp_error
#undef _
    }

  return format (s, "error %u/%u", bgp_error_code (err), bgp_error_subcode (err));
}

u8 *
format_bgp_peer (u8 *s, va_list *args)
{
  bgp_peer_t *p = va_arg (*args, bgp_peer_t *);

  s = format (s, "%U", format_ip_address, &p->cfg.addr);
  if (p->cfg.sw_if_index != ~0)
    s = format (s, "%%%U", format_vnet_sw_if_index_name, vnet_get_main (), p->cfg.sw_if_index);
  if (p->cfg.table_id)
    s = format (s, " vrf %u", p->cfg.table_id);
  return s;
}
